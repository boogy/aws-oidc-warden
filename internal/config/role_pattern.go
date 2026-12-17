package config

import (
	"errors"
	"fmt"
	"log/slog"
	"math"
	"regexp/syntax"
	"slices"
	"sort"
	"strings"
	"sync"
	"unicode"

	"github.com/boogy/aws-oidc-warden/internal/utils"
)

// rolePattern is a compiled role_pattern: literal partition, optional account allow-list, then account/path/name matchers.
type rolePattern struct {
	label     string
	logName   string // label plus allowed_accounts, for decisions and logs
	partition string
	accounts  map[string]struct{} // nil = no allow-list
	account   *matcher
	path      *matcher // request path without its outer slashes; "" literal when the pattern has none
	pathFixed bool     // path matches one string up to case
	pathLit   string   // that string, when pathFixed
	name      *matcher
	// namePrefix and nameSuffix are literal text every name match starts and ends with.
	namePrefix, nameSuffix []rune
	// nameEdges holds literal texts one of which every name match starts (or, if edgeSuffix, ends) with; empty when unknown.
	nameEdges  [][]rune
	edgeSuffix bool
}

// roleRef is a requested role ARN split into the fields a rolePattern matches.
type roleRef struct {
	partition, account, path, name string
}

// mappedKey is mappedRoleKey for a parsed role.
func (r roleRef) mappedKey() string { return r.account + "/" + strings.ToLower(r.name) }

// identityKey is roleIdentityKey for a parsed role.
func (r roleRef) identityKey() string { return r.partition + ":" + r.mappedKey() }

// RoleRef is a requested role ARN parsed once, at entry, into the fields IAM can hold.
type RoleRef struct {
	arn   string
	ref   roleRef
	valid bool
}

// ParseRoleARN parses arn with the same strict rules role_pattern matching uses; false when IAM cannot hold such a role.
func ParseRoleARN(arn string) (RoleRef, bool) {
	ref, ok := parseRoleRef(arn)
	return RoleRef{arn: arn, ref: ref, valid: ok}, ok
}

// ARN returns the ARN as requested.
func (r RoleRef) ARN() string { return r.arn }

const (
	maxRoleARNLen  = 2048
	maxRoleNameLen = 64
	maxRolePathLen = 510 // IAM's 512 minus the outer slashes
)

// partitions is every official AWS partition (aws-sdk-go-v2 partitions.json).
var partitions = []string{"aws", "aws-cn", "aws-eusc", "aws-iso", "aws-iso-b", "aws-iso-e", "aws-iso-f", "aws-us-gov"}

// Partitions returns every AWS partition a role ARN may name.
func Partitions() []string { return slices.Clone(partitions) }

// minNameLiteral is how many characters at the start or end of every name match the regex must fix.
const minNameLiteral = 3

// maxFixedClass is the most characters a class may hold and still count as one fixed character.
const maxFixedClass = 8

func isRoleNameChar(c byte) bool {
	return 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' || strings.IndexByte("_+=,.@-", c) >= 0
}

// parseRoleRef splits an IAM role ARN, refusing anything outside IAM's documented name, path and account formats.
func parseRoleRef(s string) (roleRef, bool) {
	var r roleRef
	if len(s) > maxRoleARNLen {
		return r, false
	}
	rest, ok := strings.CutPrefix(s, "arn:")
	if !ok {
		return r, false
	}
	var service, region, resource string
	if r.partition, rest, ok = strings.Cut(rest, ":"); !ok || !slices.Contains(partitions, r.partition) {
		return r, false
	}
	if service, rest, ok = strings.Cut(rest, ":"); !ok || service != "iam" {
		return r, false
	}
	if region, rest, ok = strings.Cut(rest, ":"); !ok || region != "" {
		return r, false
	}
	if r.account, resource, ok = strings.Cut(rest, ":"); !ok || !accountIDPattern.MatchString(r.account) {
		return r, false
	}
	if resource, ok = strings.CutPrefix(resource, "role/"); !ok {
		return r, false
	}
	r.name = resource
	if i := strings.LastIndexByte(resource, '/'); i >= 0 {
		r.path, r.name = resource[:i], resource[i+1:]
		if r.path == "" || len(r.path) > maxRolePathLen {
			return r, false
		}
		for i := 0; i < len(r.path); i++ {
			if r.path[i] < '!' || r.path[i] > 0x7f {
				return r, false
			}
		}
	}
	if r.name == "" || len(r.name) > maxRoleNameLen {
		return r, false
	}
	for i := 0; i < len(r.name); i++ {
		if !isRoleNameChar(r.name[i]) {
			return r, false
		}
	}
	return r, true
}

// matches reports whether ref is a role this pattern grants.
func (p *rolePattern) matches(r roleRef) bool {
	return r.partition == p.partition && p.coversName(r) && p.path.match(r.path)
}

func anyPatternMatches(patterns []*rolePattern, r roleRef) bool {
	for _, p := range patterns {
		if p.matches(r) {
			return true
		}
	}
	return false
}

// coversName ignores the path and partition: GetRole looks a role up by account and name alone.
func (p *rolePattern) coversName(r roleRef) bool {
	return p.coversAccount(r.account) && p.name.match(r.name)
}

// coversAccount reports whether p can grant a role in account.
func (p *rolePattern) coversAccount(account string) bool {
	if p.accounts != nil {
		if _, ok := p.accounts[account]; !ok {
			return false
		}
	}
	return p.account.match(account)
}

// literalEdge returns how many leading (or trailing) characters re fixes in every match, and whether it fixes all of them.
func literalEdge(re *syntax.Regexp, suffix bool) (int, bool) {
	n, whole, _ := edge(re, suffix, true)
	return n, whole
}

// edge is literalEdge counting at most one small class, so classes cannot stand in for literals.
func edge(re *syntax.Regexp, suffix, classOK bool) (n int, whole, usedClass bool) {
	switch re.Op {
	case syntax.OpLiteral:
		return len(re.Rune), true, false
	case syntax.OpEmptyMatch, syntax.OpBeginLine, syntax.OpEndLine, syntax.OpBeginText, syntax.OpEndText:
		return 0, true, false
	case syntax.OpCharClass:
		if classOK && smallClass(re.Rune) {
			return 1, true, true
		}
		return 0, false, false
	case syntax.OpCapture:
		return edge(re.Sub[0], suffix, classOK)
	case syntax.OpPlus:
		n, _, used := edge(re.Sub[0], suffix, classOK)
		return n, false, used
	case syntax.OpAlternate:
		n = math.MaxInt
		for _, sub := range re.Sub {
			sn, _, su := edge(sub, suffix, classOK)
			n = min(n, sn)
			usedClass = usedClass || su
		}
		return n, false, usedClass // stacked alternations fix no characters in common
	case syntax.OpConcat:
		for i := range re.Sub {
			sub := re.Sub[i]
			if suffix {
				sub = re.Sub[len(re.Sub)-1-i]
			}
			sn, sw, su := edge(sub, suffix, classOK && !usedClass)
			n += sn
			usedClass = usedClass || su
			if !sw {
				return n, false, usedClass
			}
		}
		return n, true, usedClass
	}
	return 0, false, false
}

// smallClass reports whether a class holds at most maxFixedClass characters, case folded; the parser factors (app|apx) into ap[px].
func smallClass(ranges []rune) bool {
	seen := map[rune]struct{}{}
	for i := 0; i+1 < len(ranges); i += 2 {
		if ranges[i+1]-ranges[i] >= 2*maxFixedClass {
			return false
		}
		for c := ranges[i]; c <= ranges[i+1]; c++ {
			seen[unicode.ToLower(c)] = struct{}{}
			if len(seen) > maxFixedClass {
				return false
			}
		}
	}
	return true
}

// literalAffix returns the literal text every match of re starts (or ends) with, and whether that is all of re.
func literalAffix(re *syntax.Regexp, suffix bool) ([]rune, bool) {
	switch re.Op {
	case syntax.OpLiteral:
		return re.Rune, true
	case syntax.OpEmptyMatch, syntax.OpBeginLine, syntax.OpEndLine, syntax.OpBeginText, syntax.OpEndText:
		return nil, true
	case syntax.OpCapture:
		return literalAffix(re.Sub[0], suffix)
	case syntax.OpPlus:
		a, _ := literalAffix(re.Sub[0], suffix)
		return a, false
	case syntax.OpConcat:
		var out []rune
		for i := range re.Sub {
			sub := re.Sub[i]
			if suffix {
				sub = re.Sub[len(re.Sub)-1-i]
			}
			a, whole := literalAffix(sub, suffix)
			if suffix {
				out = append(slices.Clone(a), out...)
			} else {
				out = append(out, a...)
			}
			if !whole {
				return out, false
			}
		}
		return out, true
	}
	return nil, false
}

// satisfiable reports whether re matches some role name: at most maxRoleNameLen role-name characters; word boundaries are assumed satisfiable.
func satisfiable(re *syntax.Regexp) bool {
	prog, err := syntax.Compile(re)
	if err != nil {
		return false
	}
	type state struct {
		pc              uint32
		n               int
		consumed, ended bool
	}
	seen := make(map[state]bool)
	stack := []state{{pc: uint32(prog.Start)}}
	for len(stack) > 0 {
		s := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if seen[s] {
			continue
		}
		seen[s] = true
		in := prog.Inst[s.pc]
		switch in.Op {
		case syntax.InstMatch:
			return true
		case syntax.InstAlt, syntax.InstAltMatch:
			stack = append(stack, state{in.Out, s.n, s.consumed, s.ended}, state{in.Arg, s.n, s.consumed, s.ended})
		case syntax.InstCapture, syntax.InstNop:
			stack = append(stack, state{in.Out, s.n, s.consumed, s.ended})
		case syntax.InstEmptyWidth:
			op := syntax.EmptyOp(in.Arg)
			if op&(syntax.EmptyBeginText|syntax.EmptyBeginLine) != 0 && s.consumed {
				continue
			}
			stack = append(stack, state{in.Out, s.n, s.consumed, s.ended || op&(syntax.EmptyEndText|syntax.EmptyEndLine) != 0})
		case syntax.InstRune, syntax.InstRune1, syntax.InstRuneAny, syntax.InstRuneAnyNotNL:
			if !s.ended && s.n < maxRoleNameLen && acceptsNameChar(&in) {
				stack = append(stack, state{in.Out, s.n + 1, true, false})
			}
		}
	}
	return false
}

func acceptsNameChar(in *syntax.Inst) bool {
	if in.Op == syntax.InstRuneAny || in.Op == syntax.InstRuneAnyNotNL {
		return true
	}
	for c := range byte(0x80) {
		if isRoleNameChar(c) && in.MatchRune(rune(c)) {
			return true
		}
	}
	return false
}

// maxEdgeAlternates caps how many index keys one pattern's name alternation may add.
const maxEdgeAlternates = 16

// literalAffixes returns literal texts one of which every match of re starts (or ends) with; nil when some match may start with none.
func literalAffixes(re *syntax.Regexp, suffix bool) [][]rune {
	if a, _ := literalAffix(re, suffix); len(a) > 0 {
		return [][]rune{a}
	}
	switch re.Op {
	case syntax.OpCapture, syntax.OpPlus:
		return literalAffixes(re.Sub[0], suffix)
	case syntax.OpConcat:
		for i := range re.Sub {
			sub := re.Sub[i]
			if suffix {
				sub = re.Sub[len(re.Sub)-1-i]
			}
			if _, whole := literalAffix(sub, suffix); !whole {
				return literalAffixes(sub, suffix)
			}
		}
	case syntax.OpAlternate:
		var out [][]rune
		for _, sub := range re.Sub {
			a := literalAffixes(sub, suffix)
			if a == nil {
				return nil
			}
			out = append(out, a...)
		}
		if len(out) <= maxEdgeAlternates {
			return out
		}
	}
	return nil
}

// shortest returns the length of the shortest edge, or 0 for none.
func shortest(edges [][]rune) int {
	if len(edges) == 0 {
		return 0
	}
	return len(slices.MinFunc(edges, func(a, b []rune) int { return len(a) - len(b) }))
}

// foldCompatible reports whether a and b agree, case-folded, over their shorter length at the given end.
func foldCompatible(a, b []rune, suffix bool) bool {
	n := min(len(a), len(b))
	if suffix {
		a, b = a[len(a)-n:], b[len(b)-n:]
	} else {
		a, b = a[:n], b[:n]
	}
	return strings.EqualFold(string(a), string(b))
}

// literalGrant is a literal role grant parsed once for pattern coverage checks.
type literalGrant struct {
	role string
	ref  roleRef
	key  string // case-folded name, reversed in literalIndex.bySuffix
}

// literalIndex holds one issuer's distinct literal role grants sorted by folded name and by its reverse.
type literalIndex struct {
	byPrefix, bySuffix []literalGrant
}

// literalsByIssuer indexes each issuer's distinct literal role grants by name.
func literalsByIssuer(effective []*RoleMapping) map[string]*literalIndex {
	out := make(map[string]*literalIndex)
	seen := make(map[string]bool)
	for _, m := range effective {
		for _, role := range m.grantedRoles {
			if k := m.Issuer + "\x00" + role; !seen[k] {
				seen[k] = true
				if ref, ok := parseRoleRef(role); ok {
					if out[m.Issuer] == nil {
						out[m.Issuer] = &literalIndex{}
					}
					idx, key := out[m.Issuer], foldKey([]rune(ref.name))
					idx.byPrefix = append(idx.byPrefix, literalGrant{role, ref, key})
					idx.bySuffix = append(idx.bySuffix, literalGrant{role, ref, reverse(key)})
				}
			}
		}
	}
	for _, idx := range out {
		for _, s := range [][]literalGrant{idx.byPrefix, idx.bySuffix} {
			slices.SortFunc(s, func(a, b literalGrant) int { return strings.Compare(a.key, b.key) })
		}
	}
	return out
}

// namesCovered returns the literal grants whose partition, account and name p covers, at any path.
func (p *rolePattern) namesCovered(idx *literalIndex) []literalGrant {
	if idx == nil {
		return nil
	}
	list, edges := idx.byPrefix, p.nameEdges
	if p.edgeSuffix {
		list = idx.bySuffix
	}
	if len(edges) == 0 {
		edges = [][]rune{nil}
	}
	var out []literalGrant
	seen := make(map[string]bool)
	for _, edge := range edges {
		affix := foldKey(edge)
		if p.edgeSuffix {
			affix = reverse(affix)
		}
		i, _ := slices.BinarySearchFunc(list, affix, func(l literalGrant, t string) int { return strings.Compare(l.key, t) })
		for ; i < len(list) && strings.HasPrefix(list[i].key, affix); i++ {
			if l := list[i]; l.ref.partition == p.partition && p.coversName(l.ref) && !seen[l.role] {
				seen[l.role] = true
				out = append(out, l)
			}
		}
	}
	return out
}

// foldKey maps each rune to the smallest rune of its case-folding orbit.
func foldKey(rs []rune) string {
	out := make([]rune, len(rs))
	for i, r := range rs {
		m := r
		for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
			m = min(m, f)
		}
		out[i] = m
	}
	return string(out)
}

func reverse(s string) string {
	rs := []rune(s)
	slices.Reverse(rs)
	return string(rs)
}

// disjoint reports whether no role can match both p and q.
func (p *rolePattern) disjoint(q *rolePattern) bool {
	if p.partition != q.partition {
		return true
	}
	if p.accountsDisjoint(q) || q.accountsDisjoint(p) {
		return true
	}
	if p.pathFixed && q.pathFixed && !strings.EqualFold(p.pathLit, q.pathLit) {
		return true
	}
	return !foldCompatible(p.namePrefix, q.namePrefix, false) || !foldCompatible(p.nameSuffix, q.nameSuffix, true)
}

// accountsDisjoint reports whether p is limited to accounts q cannot match.
func (p *rolePattern) accountsDisjoint(q *rolePattern) bool {
	pk := p.accountKeys()
	if pk == nil {
		return false
	}
	return !slices.ContainsFunc(pk, func(a string) bool { return q.coversAccount(a) })
}

// logLabel is the pattern text plus its allowed_accounts, if any.
func (p *rolePattern) logLabel() string { return p.logName }

// accountKeys returns the accounts this pattern is limited to, or nil when it can match any account.
func (p *rolePattern) accountKeys() []string {
	if p.accounts != nil {
		return utils.SortedKeys(p.accounts)
	}
	if p.account.re == nil {
		return []string{p.account.lit}
	}
	return nil
}

// foldsCase reports whether every literal in re folds case and every character class is closed under case folding.
func foldsCase(re *syntax.Regexp) bool {
	switch re.Op {
	case syntax.OpLiteral:
		if re.Flags&syntax.FoldCase == 0 && slices.ContainsFunc(re.Rune, func(r rune) bool { return unicode.SimpleFold(r) != r }) {
			return false
		}
	case syntax.OpCharClass:
		if !classFoldClosed(re.Rune) {
			return false
		}
	}
	return !slices.ContainsFunc(re.Sub, func(sub *syntax.Regexp) bool { return !foldsCase(sub) })
}

// maxFoldingRune is the highest rune with a case fold; TestMaxFoldingRune checks it.
const maxFoldingRune = 0x1E943

var foldingRunes = sync.OnceValue(func() []rune {
	var rs []rune
	for r := rune(0); r <= maxFoldingRune; r++ {
		if unicode.SimpleFold(r) != r {
			rs = append(rs, r)
		}
	}
	return rs
})

// classFoldClosed reports whether the class holds the case fold of every rune it holds.
func classFoldClosed(ranges []rune) bool {
	fr := foldingRunes()
	for i := 0; i+1 < len(ranges); i += 2 {
		j, _ := slices.BinarySearch(fr, ranges[i])
		for ; j < len(fr) && fr[j] <= ranges[i+1]; j++ {
			if !inClass(ranges, unicode.SimpleFold(fr[j])) {
				return false
			}
		}
	}
	return true
}

func inClass(ranges []rune, r rune) bool {
	n := len(ranges) / 2
	i := sort.Search(n, func(i int) bool { return ranges[2*i+1] >= r })
	return i < n && ranges[2*i] <= r
}

// compileFolded compiles field as a case-insensitive anchored matcher, rejecting a regex that turns folding off.
func compileFolded(field, re, resource string, rc regexCache) (*matcher, error) {
	if _, err := parsePattern(re); err != nil {
		if _, whole := parsePattern(resource); whole == nil {
			return nil, fmt.Errorf("role_pattern %s %q: %w (the last / in %q splits path from name, so it cannot sit inside a group or class)", field, re, err, resource)
		}
		return nil, fmt.Errorf("role_pattern %s %q: %w", field, re, err)
	}
	folded := "(?i:" + re + ")"
	tree, err := parsePattern(folded)
	if err != nil {
		return nil, fmt.Errorf("role_pattern %s %q: %w", field, re, err)
	}
	if !foldsCase(tree) {
		return nil, fmt.Errorf("role_pattern %s %q must not turn off case folding", field, re)
	}
	_, seen := rc[folded]
	m, err := rc.anchor(folded)
	if err != nil {
		return nil, fmt.Errorf("role_pattern %s %q: %w", field, re, err)
	}
	if !seen {
		warnUnescapedDot(re, slog.String("field", "role_pattern "+field))
	}
	return m, nil
}

// isLiteralPattern reports whether s, parsed as a regex, matches exactly one string up to case.
func isLiteralPattern(s string) bool {
	tree, err := parsePattern(s)
	if err != nil {
		return false
	}
	return literalTree(tree)
}

func literalTree(re *syntax.Regexp) bool {
	switch re.Op {
	case syntax.OpCapture:
		return literalTree(re.Sub[0])
	case syntax.OpConcat:
		return !slices.ContainsFunc(re.Sub, func(sub *syntax.Regexp) bool { return !literalTree(sub) })
	case syntax.OpEmptyMatch, syntax.OpLiteral:
		return true
	}
	return false
}

// parseRolePattern compiles a role_pattern and its optional allowed_accounts.
func parseRolePattern(pattern string, allowed []string, rc regexCache) (*rolePattern, error) {
	if strings.ContainsFunc(pattern, unicode.IsControl) {
		return nil, fmt.Errorf("role_pattern %q must not contain control characters", pattern)
	}
	rest, ok := strings.CutPrefix(pattern, "arn:")
	if !ok {
		return nil, errors.New("role_pattern must start with arn:<partition>:iam:: and name a role")
	}
	partition, rest, _ := strings.Cut(rest, ":")
	if !slices.Contains(partitions, partition) {
		return nil, fmt.Errorf("role_pattern partition %q must be one of %s", partition, strings.Join(partitions, ", "))
	}
	rest, ok = strings.CutPrefix(rest, "iam::")
	if !ok {
		return nil, errors.New("role_pattern must start with arn:<partition>:iam:: (service iam, empty region)")
	}
	accountRe, resource, ok := strings.Cut(rest, ":role/")
	if !ok {
		return nil, errors.New("role_pattern must contain :role/ after the account")
	}
	if accountRe == "" || strings.ContainsAny(strings.ReplaceAll(accountRe, "(?:", ""), ":/") {
		return nil, fmt.Errorf("role_pattern account %q must be non-empty and contain no : or /", accountRe)
	}
	pathRe, nameRe := "", resource
	if before, after, ok := strings.CutLast(resource, "/"); ok {
		pathRe, nameRe = before, after
		if pathRe == "" || strings.HasPrefix(pathRe, "/") || strings.HasSuffix(pathRe, "/") {
			return nil, errors.New("role_pattern path must not be empty or start or end with /; write role/<path>/<name> or role/<name>")
		}
	}
	if nameRe == "" {
		return nil, errors.New("role_pattern name must not be empty")
	}

	p := &rolePattern{label: pattern, partition: partition}
	var err error
	if p.account, err = rc.anchor(accountRe); err != nil {
		return nil, fmt.Errorf("role_pattern account %q: %w", accountRe, err)
	}
	if p.account.re == nil && !accountIDPattern.MatchString(p.account.lit) {
		return nil, fmt.Errorf("role_pattern account %q must be a 12-digit account ID or a regex", accountRe)
	}
	if p.name, err = compileFolded("name", nameRe, resource, rc); err != nil {
		return nil, err
	}
	nameTree, _ := parsePattern(nameRe)
	p.namePrefix, _ = literalAffix(nameTree, false)
	p.nameSuffix, _ = literalAffix(nameTree, true)
	p.nameEdges = literalAffixes(nameTree, false)
	if suf := literalAffixes(nameTree, true); shortest(suf) > shortest(p.nameEdges) {
		p.nameEdges, p.edgeSuffix = suf, true
	}
	p.path = &matcher{}
	p.pathFixed = pathRe == "" || isLiteralPattern(pathRe)
	if p.pathFixed && pathRe != "" {
		pathTree, _ := parsePattern(pathRe)
		lit, _ := literalAffix(pathTree, false)
		p.pathLit = string(lit)
	}
	if pathRe != "" {
		if p.path, err = compileFolded("path", pathRe, resource, rc); err != nil {
			return nil, err
		}
	}
	if folded, _ := parsePattern("(?i:" + nameRe + ")"); !satisfiable(folded) {
		return nil, fmt.Errorf("role_pattern name %q matches no role name", nameRe)
	}
	if pre, _ := literalEdge(nameTree, false); pre < minNameLiteral {
		if suf, _ := literalEdge(nameTree, true); suf < minNameLiteral {
			return nil, fmt.Errorf("role_pattern name %q is too broad: it needs a literal prefix or suffix of at least %d characters", nameRe, minNameLiteral)
		}
	}
	if isLiteralPattern(accountRe) && isLiteralPattern(nameRe) && (pathRe == "" || isLiteralPattern(pathRe)) {
		return nil, errors.New("role_pattern has no regex; use role: for a single ARN")
	}

	if allowed != nil {
		if len(allowed) == 0 {
			return nil, errors.New("allowed_accounts must not be empty")
		}
		p.accounts = make(map[string]struct{}, len(allowed))
		for _, acct := range allowed {
			acct = strings.TrimSpace(acct)
			if !accountIDPattern.MatchString(acct) {
				return nil, fmt.Errorf("allowed_accounts entry %q is not a 12-digit AWS account ID", acct)
			}
			if _, dup := p.accounts[acct]; dup {
				return nil, fmt.Errorf("allowed_accounts lists %q twice", acct)
			}
			if !p.account.match(acct) {
				return nil, fmt.Errorf("allowed_accounts entry %q does not match the role_pattern account %q, so it can never be granted", acct, accountRe)
			}
			p.accounts[acct] = struct{}{}
		}
	}
	p.logName = p.label
	if p.accounts != nil {
		p.logName += " allowed_accounts=" + strings.Join(utils.SortedKeys(p.accounts), ",")
	}
	return p, nil
}
