package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"regexp/syntax"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/boogy/aws-oidc-warden/internal/types"
	"github.com/boogy/aws-oidc-warden/internal/utils"
)

// Condition engine: shape, clone/compile at Validate() time, and claim evaluation.

// Condition holds claim predicates that must all hold for a role to be assumed; non-reserved keys name raw verified claims.
type Condition struct {
	Ref               Patterns `mapstructure:"ref"                json:"ref,omitempty"`                // Patterns against the 'ref' claim (e.g., "refs/heads/main", "refs/tags/v.*")
	RefType           Patterns `mapstructure:"ref_type"           json:"ref_type,omitempty"`           // Patterns against 'ref_type' (e.g., "branch", "tag")
	EventName         Patterns `mapstructure:"event_name"         json:"event_name,omitempty"`         // Patterns against 'event_name' (e.g., "push", "pull_request")
	WorkflowRef       Patterns `mapstructure:"workflow_ref"       json:"workflow_ref,omitempty"`       // Patterns against 'workflow_ref' (e.g., "owner/repo/.github/workflows/release.yml@.*")
	Actor             Patterns `mapstructure:"actor"              json:"actor,omitempty"`              // Patterns against 'actor' (the principal that triggered the run)
	RunnerEnvironment Patterns `mapstructure:"runner_environment" json:"runner_environment,omitempty"` // Patterns against 'runner_environment' ("github-hosted", "self-hosted")
	Environment       Patterns `mapstructure:"environment"        json:"environment,omitempty"`        // Patterns against 'environment' (the deployment environment a job declares)

	// Boolean groups, AND'd with the flat fields; reserved under `conditions:` (use `claims:` for a claim with that name).
	AllOf  []*Condition `mapstructure:"all_of"  json:"all_of,omitempty"`  // every member must be satisfied
	AnyOf  []*Condition `mapstructure:"any_of"  json:"any_of,omitempty"`  // at least one member must be satisfied
	NoneOf []*Condition `mapstructure:"none_of" json:"none_of,omitempty"` // no member may be satisfied

	// ExplicitClaims: entries under `claims:`, for claim names colliding with reserved keys.
	ExplicitClaims map[string]Patterns `mapstructure:"claims" json:"explicit_claims,omitempty"`

	// Claims: claimName->patterns entries not covered by a named field (mapstructure remain).
	Claims map[string]Patterns `mapstructure:",remain" json:"claims,omitempty"`

	// Cached compiled patterns (not serialized): one entry per claim, AND'd.
	compiled []compiledCondition `mapstructure:"-" json:"-"`
}

// compiledCondition is one claim's compiled predicate: patterns OR'd, predicates on a node AND'd.
type compiledCondition struct {
	claim    string
	patterns []*matcher
}

const (
	// maxConditionDepth bounds boolean-group nesting; top level is depth 1.
	maxConditionDepth = 5

	// maxConditionNodes bounds total condition nodes in one mapping's tree.
	maxConditionNodes = 64
)

// compileCondition compiles a condition tree (nil = unconditional) at Validate() time; rc may be nil.
func compileCondition(cond *Condition, rc regexCache) error {
	budget := 0
	return compileConditionAt(cond, "conditions", 1, &budget, rc)
}

// matcher is one anchored pattern; a pure literal (re == nil) compares with ==.
type matcher struct {
	re  *regexp.Regexp
	lit string
}

func (m *matcher) match(s string) bool {
	if m.re == nil {
		return s == m.lit
	}
	return m.re.MatchString(s)
}

// regexCache memoizes anchored-pattern compilation within one Validate() pass.
type regexCache map[string]*matcher

// parsePattern parses and simplifies pattern with the flags regexp.Compile uses.
func parsePattern(pattern string) (*syntax.Regexp, error) {
	re, err := syntax.Parse(pattern, syntax.Perl)
	if err != nil {
		return nil, err
	}
	return re.Simplify(), nil
}

// literalOf returns the one string re matches when it is a case-sensitive literal; U+FFFD is excluded (== would differ from the regexp engine).
func literalOf(re *syntax.Regexp) (string, bool) {
	if re.Op != syntax.OpLiteral || re.Flags&syntax.FoldCase != 0 {
		return "", false
	}
	lit := string(re.Rune)
	if strings.ContainsRune(lit, utf8.RuneError) {
		return "", false
	}
	return lit, true
}

// anchor compiles pattern as "^(?:pattern)$"; callers run the empty guard first.
func (rc regexCache) anchor(pattern string) (*matcher, error) {
	if m, ok := rc[pattern]; ok {
		return m, nil
	}
	// Unbalanced parens (`x)|(y`) compile once wrapped and escape the anchor.
	tree, err := parsePattern(pattern)
	if err != nil {
		return nil, err
	}
	if isUniversal(tree) {
		return nil, errUniversalPattern
	}
	m := &matcher{}
	if lit, ok := literalOf(tree); ok {
		m.lit = lit
	} else if m.re, err = regexp.Compile("^(?:" + pattern + ")$"); err != nil {
		return nil, err
	}
	if rc != nil {
		rc[pattern] = m
	}
	return m, nil
}

// anchorWarn is anchor for an operator-written subject or condition pattern: it warns once per cache miss.
func (rc regexCache) anchorWarn(pattern string) (*matcher, error) {
	_, seen := rc[pattern]
	m, err := rc.anchor(pattern)
	if err == nil && !seen && m.re != nil {
		warnUnescapedDot(pattern)
	}
	return m, err
}

// namedPatterns pairs a shorthand condition key with its patterns.
type namedPatterns struct {
	claim    string
	patterns Patterns
}

// namedClaimPatterns returns the shorthand condition keys in a fixed compile order.
func (c *Condition) namedClaimPatterns() []namedPatterns {
	return []namedPatterns{
		{"ref", c.Ref},
		{"ref_type", c.RefType},
		{"event_name", c.EventName},
		{"workflow_ref", c.WorkflowRef},
		{"actor", c.Actor},
		{"runner_environment", c.RunnerEnvironment},
		{"environment", c.Environment},
	}
}

// compileConditionAt compiles one node and recurses into its groups; path locates it in errors, budget counts nodes tree-wide.
func compileConditionAt(cond *Condition, path string, depth int, budget *int, rc regexCache) error {
	if cond == nil {
		return nil
	}
	if depth > maxConditionDepth {
		return fmt.Errorf("%s: exceeds the maximum condition nesting depth of %d levels; flatten the expression", path, maxConditionDepth)
	}
	*budget++
	if *budget > maxConditionNodes {
		return fmt.Errorf("%s: more than %d condition nodes in one mapping; split it across mappings or simplify the expression", path, maxConditionNodes)
	}

	cond.compiled = cond.compiled[:0]
	// key and claim differ only under claims: (key "claims.x", claim "x").
	add := func(key, claim string, patterns Patterns) error {
		if patterns == nil {
			return nil
		}
		if claim == "" {
			return fmt.Errorf("%s: a condition key must name a claim; the empty key is not a claim name", path)
		}
		if len(patterns) == 0 {
			return fmt.Errorf("%s: %q must list at least one pattern", path, key)
		}
		compiled := make([]*matcher, 0, len(patterns))
		for _, pattern := range patterns {
			re, err := compileAnchoredCondition(pattern, rc)
			if err != nil {
				return fmt.Errorf("%s: invalid pattern for %q: %w", path, key, err)
			}
			compiled = append(compiled, re)
		}
		cond.compiled = append(cond.compiled, compiledCondition{claim: claim, patterns: compiled})
		return nil
	}

	for _, np := range cond.namedClaimPatterns() {
		if err := add(np.claim, np.claim, np.patterns); err != nil {
			return err
		}
	}

	// Sorted for reproducible errors; a nil-valued key is checked here because add() treats nil as unwritten.
	for _, claim := range utils.SortedKeys(cond.Claims) {
		if cond.Claims[claim] == nil {
			return errNoPatternForKey(path, claim)
		}
		if err := add(claim, claim, cond.Claims[claim]); err != nil {
			return err
		}
	}
	for _, claim := range utils.SortedKeys(cond.ExplicitClaims) {
		if cond.ExplicitClaims[claim] == nil {
			return errNoPatternForKey(path, "claims."+claim)
		}
		if err := add("claims."+claim, claim, cond.ExplicitClaims[claim]); err != nil {
			return err
		}
	}

	if err := compileGroup("all_of", cond.AllOf, path, depth, budget, rc); err != nil {
		return err
	}
	if err := compileGroup("any_of", cond.AnyOf, path, depth, budget, rc); err != nil {
		return err
	}
	if err := compileGroup("none_of", cond.NoneOf, path, depth, budget, rc); err != nil {
		return err
	}

	// A top-level node gating nothing would authorize unconditionally; check the aggregate.
	if depth == 1 && conditionIsEmpty(cond) {
		return fmt.Errorf("%s: declares no predicate, so it would authorize every request that reaches it; remove the `conditions` key if the mapping is meant to be unconditional, or give the key you wrote a pattern", path)
	}
	return nil
}

// errNoPatternForKey reports a condition key written with no value.
func errNoPatternForKey(path, key string) error {
	return fmt.Errorf("%s: %q has no value; a condition key with no pattern gates nothing — give it a pattern or remove the key", path, key)
}

// compileGroup compiles a group's members, rejecting an empty list and members that declare no predicate.
func compileGroup(name string, nodes []*Condition, path string, depth int, budget *int, rc regexCache) error {
	if nodes == nil {
		return nil
	}
	if len(nodes) == 0 {
		return fmt.Errorf("%s.%s: must list at least one condition", path, name)
	}
	for i, child := range nodes {
		childPath := fmt.Sprintf("%s.%s[%d]", path, name, i)
		if child == nil {
			return fmt.Errorf("%s: declares no predicate; an empty condition is always true and would defeat the %s it is in", childPath, name)
		}
		if err := compileConditionAt(child, childPath, depth+1, budget, rc); err != nil {
			return err
		}
		if conditionIsEmpty(child) {
			return fmt.Errorf("%s: declares no predicate; an empty condition is always true and would defeat the %s it is in", childPath, name)
		}
	}
	return nil
}

// conditionIsEmpty reports whether the compiled c gates nothing.
func conditionIsEmpty(c *Condition) bool {
	return len(c.compiled) == 0 &&
		len(c.AllOf) == 0 &&
		len(c.AnyOf) == 0 &&
		len(c.NoneOf) == 0
}

// cloneCondition returns a deep copy of c with fresh compiled state, nil for nil; deep is load-bearing, see TestCloneConditionDeepCopiesNestedGroups.
func cloneCondition(c *Condition) *Condition {
	if c == nil {
		return nil
	}
	nc := *c
	nc.compiled = nil
	nc.Ref = clonePatterns(c.Ref)
	nc.RefType = clonePatterns(c.RefType)
	nc.EventName = clonePatterns(c.EventName)
	nc.WorkflowRef = clonePatterns(c.WorkflowRef)
	nc.Actor = clonePatterns(c.Actor)
	nc.RunnerEnvironment = clonePatterns(c.RunnerEnvironment)
	nc.Environment = clonePatterns(c.Environment)
	nc.Claims = cloneClaimMap(c.Claims)
	nc.ExplicitClaims = cloneClaimMap(c.ExplicitClaims)
	nc.AllOf = cloneConditions(c.AllOf)
	nc.AnyOf = cloneConditions(c.AnyOf)
	nc.NoneOf = cloneConditions(c.NoneOf)
	return &nc
}

// cloneConditions deep-copies a group's members, preserving nil (absent) vs empty (`any_of: []`, rejected).
func cloneConditions(in []*Condition) []*Condition {
	if in == nil {
		return nil
	}
	out := make([]*Condition, len(in))
	for i, c := range in {
		out[i] = cloneCondition(c)
	}
	return out
}

// cloneClaimMap deep-copies a claim map, preserving nil vs empty.
func cloneClaimMap(in map[string]Patterns) map[string]Patterns {
	if in == nil {
		return nil
	}
	out := make(map[string]Patterns, len(in))
	for k, v := range in {
		out[k] = clonePatterns(v)
	}
	return out
}

// clonePatterns copies a pattern list, preserving nil (absent) vs empty slice.
func clonePatterns(in Patterns) Patterns {
	if in == nil {
		return nil
	}
	// make+copy, not append(nil, ...): nil would turn a rejected `ref: []` into an absent key.
	out := make(Patterns, len(in))
	copy(out, in)
	return out
}

// errUniversalPattern marks a pattern that matches every string.
var errUniversalPattern = errors.New("pattern matches every value")

// isUniversal reports whether parse tree re matches every string (newlines aside); not complete, and it errs toward true by assuming an anchor inside a group can match.
func isUniversal(re *syntax.Regexp) bool {
	switch re.Op {
	case syntax.OpCapture, syntax.OpQuest:
		return isUniversal(re.Sub[0])
	case syntax.OpStar, syntax.OpPlus:
		return isAnyChar(re.Sub[0]) || isUniversal(re.Sub[0])
	case syntax.OpRepeat:
		return re.Min <= 1 && re.Max == -1 && (isAnyChar(re.Sub[0]) || isUniversal(re.Sub[0]))
	case syntax.OpAlternate:
		return slices.ContainsFunc(re.Sub, isUniversal)
	case syntax.OpConcat:
		universal, ended, minLen := false, false, 0
		for _, sub := range re.Sub {
			switch {
			case isUniversal(sub):
				if ended {
					return false
				}
				universal = true
				if !isNullable(sub) {
					minLen++
				}
			case sub.Op == syntax.OpBeginLine || sub.Op == syntax.OpBeginText:
				if universal || minLen > 0 {
					return false
				}
			case sub.Op == syntax.OpEndLine || sub.Op == syntax.OpEndText:
				ended = true
			case isAnyChar(sub):
				if ended {
					return false
				}
				minLen++
			case !isNullable(sub):
				return false
			}
		}
		// Requiring two or more chars, like `.{2,}`, is not universal.
		return universal && minLen <= 1
	}
	return false
}

// isNullable reports whether re matches the empty string at any position.
func isNullable(re *syntax.Regexp) bool {
	switch re.Op {
	case syntax.OpEmptyMatch, syntax.OpStar, syntax.OpQuest:
		return true
	case syntax.OpRepeat:
		return re.Min == 0 || isNullable(re.Sub[0])
	case syntax.OpPlus, syntax.OpCapture:
		return isNullable(re.Sub[0])
	case syntax.OpConcat:
		return !slices.ContainsFunc(re.Sub, func(s *syntax.Regexp) bool { return !isNullable(s) })
	case syntax.OpAlternate:
		return slices.ContainsFunc(re.Sub, isNullable)
	}
	return false
}

// isAnyChar reports whether re matches any single character, or any except \n.
func isAnyChar(re *syntax.Regexp) bool {
	switch re.Op {
	case syntax.OpAnyChar, syntax.OpAnyCharNotNL:
		return true
	case syntax.OpCapture:
		return isAnyChar(re.Sub[0])
	case syntax.OpAlternate:
		return slices.ContainsFunc(re.Sub, isAnyChar)
	case syntax.OpCharClass:
		r := re.Rune
		switch len(r) {
		case 2:
			return r[0] == 0 && r[1] >= unicode.MaxRune
		case 4:
			return r[0] == 0 && r[1] == '\n'-1 && r[2] == '\n'+1 && r[3] >= unicode.MaxRune
		}
	}
	return false
}

// compileAnchoredCondition compiles pattern as an auto-anchored regex, rejecting empty and match-anything patterns.
func compileAnchoredCondition(pattern string, rc regexCache) (*matcher, error) {
	if pattern == "" {
		return nil, errors.New("pattern must not be empty")
	}
	m, err := rc.anchorWarn(pattern)
	if errors.Is(err, errUniversalPattern) {
		return nil, fmt.Errorf("pattern %q is too permissive; use a specific pattern", pattern)
	}
	return m, err
}

// valueMatches reports whether a claim value's canonical text, or any array element's, matches pattern.
func valueMatches(v any, pattern *matcher) bool {
	switch t := v.(type) {
	case nil:
		return false
	case []any:
		for _, el := range t {
			if s, ok := claimText(el); ok && pattern.match(s) {
				return true
			}
		}
		return false
	default:
		s, ok := claimText(v)
		return ok && pattern.match(s)
	}
}

// foldedClaim is a case-folded index entry: the value and how many raw claims fold to the name (n > 1 denies).
type foldedClaim struct {
	value any
	n     int
}

// claimResolver resolves a condition key (lower-cased by viper) to a claim value: fold collision denies, then exact match, then case-folded.
type claimResolver struct {
	raw    map[string]any
	folded map[string]foldedClaim // nil unless some claim name is mixed-case
	built  bool                   // folded has been computed (it may stay nil)
	// ambiguous is sticky for the whole walk; see satisfiesConditions.
	ambiguous bool
}

func newClaimResolver(claims map[string]any) claimResolver {
	return claimResolver{raw: claims}
}

// lookup returns the value for name or nil; a fold collision sets r.ambiguous, denying the evaluation.
func (r *claimResolver) lookup(name string) any {
	if !r.built {
		r.buildFolded()
	}
	if r.folded != nil {
		// Collision check precedes the exact match: an exact hit beside a differently-cased twin is still ambiguous.
		if e := r.folded[strings.ToLower(name)]; e.n > 1 {
			r.ambiguous = true
		}
	}
	if v, ok := r.raw[name]; ok {
		return v
	}
	if r.folded == nil {
		return nil
	}
	if e := r.folded[strings.ToLower(name)]; e.n == 1 {
		return e.value
	}
	return nil
}

// buildFolded indexes claims by lower-cased name with counts; folded stays nil when no name has an upper-case letter.
func (r *claimResolver) buildFolded() {
	r.built = true
	mixed := false
	for name := range r.raw {
		// ToLower returns its argument unchanged when already lower-case, so this scan allocates nothing.
		if strings.ToLower(name) != name {
			mixed = true
			break
		}
	}
	if !mixed {
		return
	}
	r.folded = make(map[string]foldedClaim, len(r.raw))
	for name, v := range r.raw {
		lowered := strings.ToLower(name)
		e := r.folded[lowered]
		e.n++
		if e.n == 1 {
			e.value = v
		}
		r.folded[lowered] = e
	}
}

// claimText renders a scalar claim value via utils.FormatClaimValue; false for a structural shape or an inexact number.
func claimText(v any) (string, bool) {
	switch t := v.(type) {
	case types.OpaqueClaim:
		return utils.FormatClaimValue(string(t)), true
	case float64:
		if utils.IsInexactNumber(t) {
			return "", false
		}
		return utils.FormatClaimValue(t), true
	case string, bool, float32,
		int, int8, int16, int32, int64,
		uint, uint8, uint16, uint32, uint64,
		json.Number:
		return utils.FormatClaimValue(v), true
	}
	return "", false
}

// valueIsUndecidable reports whether a negated leaf must treat v as matched so none_of fails closed; see TestOpaqueClaimPositiveAndNoneOfAreNotComplements.
func valueIsUndecidable(v any) bool {
	switch t := v.(type) {
	case nil:
		return false
	case types.OpaqueClaim:
		// Must precede default, which defers to claimText and finds it readable.
		return true
	case []any:
		for _, el := range t {
			if _, opaque := el.(types.OpaqueClaim); opaque {
				return true
			}
			if text, ok := claimText(el); !ok || strings.Contains(text, "\n") {
				return true
			}
		}
		return false
	default:
		text, ok := claimText(v)
		return !ok || strings.Contains(text, "\n")
	}
}

// claimMatches reports whether ANY pattern matches the claim; negated (odd none_of nesting) matters only for undecidable values.
func claimMatches(res *claimResolver, cc compiledCondition, negated bool) bool {
	v := res.lookup(cc.claim)
	for _, pattern := range cc.patterns {
		if valueMatches(v, pattern) {
			return true
		}
	}
	return negated && valueIsUndecidable(v)
}

// satisfiesConditions reports whether claims satisfy cond (nil always does); an absent none_of claim passes, an undecidable value vetoes.
func satisfiesConditions(cond *Condition, claims map[string]any) bool {
	res := newClaimResolver(claims)
	return res.satisfies(cond)
}

// satisfies evaluates cond against r's claims; r may be reused across mappings of one request.
func (r *claimResolver) satisfies(cond *Condition) bool {
	if cond == nil {
		return true
	}
	r.ambiguous = false
	ok := satisfiesConditionsWith(cond, r, false)
	// An ambiguous claim denies the whole mapping, checked after the walk: a leaf-only deny would let none_of vetoes fail open.
	return ok && !r.ambiguous
}

// satisfiesConditionsWith is the recursive walk; negated flips on each none_of descent and is read only for valueIsUndecidable claims.
func satisfiesConditionsWith(cond *Condition, res *claimResolver, negated bool) bool {
	if cond == nil {
		return true
	}

	for _, cc := range cond.compiled {
		if !claimMatches(res, cc, negated) {
			return false
		}
	}

	for _, child := range cond.AllOf {
		if !satisfiesConditionsWith(child, res, negated) {
			return false
		}
	}

	if len(cond.AnyOf) > 0 {
		matched := false
		for _, child := range cond.AnyOf {
			if satisfiesConditionsWith(child, res, negated) {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}

	for _, child := range cond.NoneOf {
		if satisfiesConditionsWith(child, res, !negated) {
			return false
		}
	}

	return true
}
