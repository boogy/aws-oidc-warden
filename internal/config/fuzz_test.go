package config

import (
	"encoding/json"
	"fmt"
	"maps"
	"regexp"
	"regexp/syntax"
	"slices"
	"strings"
	"testing"
	"unicode"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/boogy/aws-oidc-warden/internal/utils"
)

func FuzzIsUniversalIsSound(f *testing.F) {
	for _, p := range []string{".*", ".+", "(?s).*", `[\s\S]*`, "(.*)", "^.*$", "a|.*", "a*", "[^\n]*", `\C*`, "(?i).*x", "x?.*", ".*|", "..*", ".*.", ".^.*", ".|.^.*", "(.*$)?."} {
		f.Add(p, "abc")
	}
	f.Fuzz(func(t *testing.T, pattern, s string) {
		tree, err := parsePattern(pattern)
		if err != nil || hasGroupedAnchor(tree) || !isUniversal(tree) {
			return
		}
		re, err := regexp.Compile("^(?:" + pattern + ")$")
		if err != nil {
			return
		}
		for _, in := range []string{s, s + strings.Repeat("x", len(pattern)), "repo:org/r:ref:refs/heads/main"} {
			if len(in) >= len(pattern) && !strings.Contains(in, "\n") && !re.MatchString(in) {
				t.Fatalf("isUniversal(%q) but it rejects %q", pattern, in)
			}
		}
	})
}

// hasGroupedAnchor reports whether an anchor sits below re's top-level concatenation.
func hasGroupedAnchor(re *syntax.Regexp) bool {
	subs := []*syntax.Regexp{re}
	if re.Op == syntax.OpConcat {
		subs = re.Sub
	}
	return slices.ContainsFunc(subs, func(s *syntax.Regexp) bool { return slices.ContainsFunc(s.Sub, hasAnchor) })
}

func hasAnchor(re *syntax.Regexp) bool {
	switch re.Op {
	case syntax.OpBeginLine, syntax.OpBeginText, syntax.OpEndLine, syntax.OpEndText:
		return true
	}
	return slices.ContainsFunc(re.Sub, hasAnchor)
}

func FuzzLiteralEdgeComesFromLiterals(f *testing.F) {
	for _, s := range [][2]string{
		{"ci-.+", "CI-ab"}, {"(?:ab)+c", "ababc"}, {".*-deployer", "x-deployer"}, {"(ab|abcd)-.+", "abcd-y"},
		{"x(?:yz)?w", "xyzw"}, {"[^x]cd.*", "acdx"}, {".*ab[^x]", "zabq"},
	} {
		f.Add(s[0], s[1])
	}
	f.Fuzz(func(t *testing.T, pattern, s string) {
		tree, err := parsePattern(pattern)
		if err != nil {
			return
		}
		re, err := regexp.Compile("^(?:" + pattern + ")$")
		if err != nil || !re.MatchString(s) {
			return
		}
		lits := map[rune]bool{}
		var walk func(*syntax.Regexp)
		addFolds := func(c rune) {
			for fc := unicode.SimpleFold(c); ; fc = unicode.SimpleFold(fc) {
				lits[fc] = true
				if fc == c {
					break
				}
			}
		}
		walk = func(r *syntax.Regexp) {
			switch r.Op {
			case syntax.OpLiteral:
				for _, c := range r.Rune {
					addFolds(c)
				}
			case syntax.OpCharClass:
				for i := 0; i+1 < len(r.Rune); i += 2 {
					for c := r.Rune[i]; c <= r.Rune[i+1] && c <= 0xE001; c++ {
						addFolds(c)
					}
				}
			}
			for _, sub := range r.Sub {
				walk(sub)
			}
		}
		walk(tree)
		sentinel := rune(-1)
		for _, c := range []rune{0x01, 0x02, 0xE000, 0xE001} {
			if !lits[c] {
				sentinel = c
				break
			}
		}
		if sentinel < 0 {
			return
		}
		rs := []rune(s)
		for _, suffix := range []bool{false, true} {
			n, _ := literalEdge(tree, suffix)
			if n > len(rs) {
				t.Fatalf("literalEdge(%q, %v) = %d, longer than match %q", pattern, suffix, n, s)
			}
			for i := range n {
				pos := i
				if suffix {
					pos = len(rs) - 1 - i
				}
				mut := slices.Clone(rs)
				mut[pos] = sentinel
				if re.MatchString(string(mut)) {
					t.Fatalf("literalEdge(%q, %v) = %d, but %q still matches with a non-literal at %d", pattern, suffix, n, string(mut), pos)
				}
			}
		}
	})
}

func FuzzLiteralAffixIsShared(f *testing.F) {
	for _, s := range [][2]string{{"ci-.+", "CI-ab"}, {".*-deployer", "x-Deployer"}, {"(ab|ac)d", "acd"}, {"x(?:yz)?w", "xw"}, {"a(b)c.*", "abcz"}, {"a.*bc", "azbc"}, {"(build|deploy)-.+", "Deploy-x"}, {".+-(api|web)", "x-WEB"}, {"(?:ci-)+x", "ci-CI-x"}, {".*(?:-run)+", "a-run-RUN"}, {"(?:a|b)+c", "bac"}} {
		f.Add(s[0], s[1])
	}
	f.Fuzz(func(t *testing.T, pattern, s string) {
		tree, err := parsePattern(pattern)
		if err != nil {
			return
		}
		re, err := regexp.Compile("^(?i:" + pattern + ")$")
		if err != nil || !re.MatchString(s) {
			return
		}
		rs := []rune(s)
		for _, suffix := range []bool{false, true} {
			a, _ := literalAffix(tree, suffix)
			if len(a) > len(rs) || !foldCompatible(a, rs, suffix) {
				t.Fatalf("literalAffix(%q, %v) = %q, but match %q does not carry it", pattern, suffix, string(a), s)
			}
			if alts := literalAffixes(tree, suffix); alts != nil && !slices.ContainsFunc(alts, func(a []rune) bool { return len(a) <= len(rs) && foldCompatible(a, rs, suffix) }) {
				t.Fatalf("literalAffixes(%q, %v) = %q, but match %q carries none", pattern, suffix, alts, s)
			}
		}
	})
}

func FuzzAuthorizeRolesMatchesLinearScan(f *testing.F) {
	for _, seed := range [][2]string{
		{"owner0/.*", "owner0/repo"},
		{"owner0/special|owner1/special", "owner1/special"},
		{"owner0/?opt-.*", "owner0opt-x"},
		{"owner0/*star-.*", "owner0star-y"},
		{"(owner1|owner2)/anything", "owner2/anything"},
		{".*/shared-repo", "x/shared-repo"},
		{"o(?i)WNER0/x", "owner0/X"},
	} {
		f.Add(seed[0], seed[1])
	}
	const iss = "https://issuer0.example.com"
	f.Fuzz(func(t *testing.T, pattern, subject string) {
		cfg := &Config{
			Issuers:         []IssuerConfig{{Issuer: iss, Provider: "github", Audiences: []string{"aud"}}},
			RoleSessionName: "test",
			RoleMappings: []RoleMapping{
				{Issuer: iss, Subject: Patterns{pattern}, Roles: roleEntries("arn:aws:iam::123456789012:role/fuzz")},
				{Issuer: iss, Subject: Patterns{"owner0/repo"}, Roles: roleEntries("arn:aws:iam::123456789012:role/exact")},
				{Issuer: iss, Subject: Patterns{"owner1/.*"}, Roles: roleEntries("arn:aws:iam::123456789012:role/owner")},
				{Issuer: iss, Subject: Patterns{pattern}, Roles: []RoleEntry{
					{Role: "arn:aws:iam::123456789012:role/plain"},
					{Role: "arn:aws:iam::123456789012:role/gated", Conditions: &Condition{Ref: Patterns{"refs/heads/main"}}},
				}},
			},
		}
		if cfg.Validate() != nil {
			return
		}
		subjectMatches := subjectOracle(&RoleMapping{resolvedSubject: pattern}).MatchString(subject)
		for _, claims := range []map[string]any{nil, {"ref": "refs/heads/main"}, {"ref": "refs/heads/dev"}} {
			wantMatched, wantRoles := linearAuthorizeRoles(cfg, iss, subject, claims)
			gotMatched, gotRoles := cfg.AuthorizeRoles(iss, subject, claims)
			assert.Equal(t, wantMatched, gotMatched, "pattern=%q subject=%q claims=%v", pattern, subject, claims)
			assert.ElementsMatch(t, wantRoles, gotRoles, "pattern=%q subject=%q claims=%v", pattern, subject, claims)
			wantGated := subjectMatches && claims["ref"] == "refs/heads/main"
			assert.Equal(t, wantGated, slices.Contains(gotRoles, "arn:aws:iam::123456789012:role/gated"), "pattern=%q subject=%q claims=%v", pattern, subject, claims)
		}
	})
}

func FuzzParseFragmentOnlyAllowedKeys(f *testing.F) {
	for _, seed := range []string{
		`{"role_mappings":[{"subject":"org/repo","roles":["arn:aws:iam::123456789012:role/r"]}]}`,
		`{"role_sets":{"a":["arn:aws:iam::123456789012:role/r"]},"default_issuer":"https://x"}`,
		`{"Issuers":[{"issuer":"https://evil"}]}`,
		`{"TAG_AUTH":{"enabled":true}}`,
		`{"role_sets":{},"idp":{"enabled":true}}`,
		`{"role_mappings":[{"subject":"org/repo","roles":["arn:aws:iam::123456789012:role/r",{"role":"arn:aws:iam::123456789012:role/s","conditions":{"ref":"refs/heads/main"},"idp_token":false}]}]}`,
		`{"role_mappings":[{"subject":"org/repo","roles":[{"role":"arn:aws:iam::123456789012:role/s","session_tags":{},"max_session_duration":null}]}]}`,
		`{"role_mappings":[{"subject":"org/repo","roles":[{"role":"arn:aws:iam::123456789012:role/s","subject":"x"}]}]}`,
	} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		if _, err := parseFragment(data, "json", "fuzz"); err != nil {
			return
		}
		var top map[string]any
		if json.Unmarshal(data, &top) != nil {
			return
		}
		for k, v := range top {
			if hasNoLeaves(v) {
				continue // viper drops such objects; nothing is contributed
			}
			// viper reads "role_sets.x" as x under role_sets.
			section, _, _ := strings.Cut(strings.ToLower(k), ".")
			if !fragmentAllowedKeys[section] {
				t.Fatalf("fragment accepted base-only key %q", k)
			}
		}
	})
}

func hasNoLeaves(v any) bool {
	obj, ok := v.(map[string]any)
	if !ok {
		return false
	}
	for _, child := range obj {
		if !hasNoLeaves(child) {
			return false
		}
	}
	return true
}

func FuzzTagAuthMayGrantMappedRole(f *testing.F) {
	for _, seed := range []string{
		"arn:aws:iam::123456789012:role/Name",
		"arn:aws:iam::123456789012:role/ci/team/NAME",
		"arn:aws-cn:iam:us-east-1:123456789012:role/name",
		"arn:aws:iam::123456789012:role/Name2",
		"arn:aws:iam::210987654321:role/Name",
		"arn:aws:iam::123456789012:role/Name/",
	} {
		f.Add(seed)
	}
	const iss = "https://issuer0.example.com"
	cfg := &Config{
		Issuers:         []IssuerConfig{{Issuer: iss, Provider: "github", Audiences: []string{"aud"}}},
		RoleSessionName: "test",
		TagAuth:         &TagAuth{Enabled: true},
		RoleMappings:    []RoleMapping{{Issuer: iss, Subject: Patterns{"org/repo"}, Roles: roleEntries("arn:aws:iam::123456789012:role/Name")}},
	}
	require.NoError(f, cfg.Validate())
	f.Fuzz(func(t *testing.T, role string) {
		account, name, err := utils.ParseRoleARN(role)
		if err != nil {
			return
		}
		_, valid := ParseRoleARN(role)
		want := valid && (account != "123456789012" || strings.ToLower(name) != "name")
		if cfg.TagAuthMayGrant(role) != want {
			t.Fatalf("TagAuthMayGrant(%q) = %v for account %q name %q", role, !want, account, name)
		}
	})
}

func FuzzTagAuthUnknownKeyDenies(f *testing.F) {
	for _, seed := range [][2]string{
		{"aow/Branch", "main"}, {"aow/brnach", "main"}, {"aow/", "x"}, {"aow/branch", "dev"}, {"aow/claim.repository", "acme/api"},
		{"aow/gh/subject", "acme/api"}, {"aow/gh/x", "y"}, {"AOW/x", "y"}, {"Team", "platform"}, {"aow/subject", "acme/api"},
	} {
		f.Add(seed[0], seed[1])
	}
	const iss, iss2 = "https://issuer0.example.com", "https://issuer1.example.com"
	cfg := &Config{
		RoleSessionName: "test",
		Issuers: []IssuerConfig{
			{Issuer: iss, Provider: "github", Audiences: []string{"aud"}},
			{Issuer: iss2, Provider: "github", Audiences: []string{"aud"}, TagPrefix: "aow/gh/"},
		},
		TagAuth: &TagAuth{Enabled: true, TagPrefix: "aow/"},
	}
	require.NoError(f, cfg.Validate())
	claims := map[string]any{"repository": "acme/api", "ref": "refs/heads/main"}
	base := map[string]string{"aow/issuer": iss, "aow/repo": "acme/api"}
	require.True(f, cfg.TagAuth.Authorize(base, claims, iss, "acme/api"))
	f.Fuzz(func(t *testing.T, key, val string) {
		if _, dup := base[key]; dup {
			return
		}
		tags := maps.Clone(base)
		tags[key] = val
		got := cfg.TagAuth.Authorize(tags, claims, iss, "acme/api")
		suffix, under := strings.CutPrefix(key, "aow/")
		nested, isNested := strings.CutPrefix(suffix, "gh/")
		unknown := under && !validTagSuffix(suffix) && (!isNested || !validTagSuffix(nested))
		miscased := !under && len(key) >= 4 && strings.EqualFold(key[:4], "aow/")
		unknown = unknown || miscased
		if got && unknown {
			t.Fatalf("unknown tag key %q did not deny", key)
		}
	})
}

func FuzzFoldsCaseIsCaseInsensitive(f *testing.F) {
	for _, seed := range [][2]string{
		{"ci-.+", "ci-Build"}, {"(?-i)ci-.+", "ci-x"}, {"ci-(?-i:P)", "ci-p"}, {"[a-z]+-x", "Ab-X"},
		{"(?-i)[0-9]+", "12"}, {"(?-i)[a-z]", "q"}, {`\pL+`, "Ab"}, {"k", "K"}, {"ci-(?:[a-c]|(?-i:d))", "CI-D"},
	} {
		f.Add(seed[0], seed[1])
	}
	f.Fuzz(func(t *testing.T, pattern, s string) {
		tree, err := parsePattern("(?i:" + pattern + ")")
		if err != nil || !foldsCase(tree) {
			return
		}
		re, err := regexp.Compile("^(?i:" + pattern + ")$")
		if err != nil {
			return
		}
		upper := asciiUpper(s)
		lower := asciiLower(s)
		if re.MatchString(s) != re.MatchString(lower) || re.MatchString(s) != re.MatchString(upper) {
			t.Fatalf("%q passes foldsCase but matches %q, %q, %q differently", pattern, s, lower, upper)
		}
	})
}

func FuzzClassFoldClosedMatchesFullScan(f *testing.F) {
	for _, s := range [][4]rune{{'a', 'z', '0', '9'}, {'A', 'Z', 0, 0}, {'k', 'k', 0x212A, 0x212A}, {'s', 's', 0x17F, 0x17F}, {0xB5, 0xB5, 0x3BC, 0x3BC}, {0, '.', '0', 0x10FFFF}} {
		f.Add(s[0], s[1], s[2], s[3])
	}
	f.Fuzz(func(t *testing.T, a, b, c, d rune) {
		re, err := syntax.Parse(fmt.Sprintf(`[\x{%x}-\x{%x}\x{%x}-\x{%x}]`, min(a, b)&0x1FFFFF, max(a, b)&0x1FFFFF, min(c, d)&0x1FFFFF, max(c, d)&0x1FFFFF), syntax.Perl)
		if err != nil || re.Op != syntax.OpCharClass {
			return
		}
		want := !slices.ContainsFunc(foldingRunes(), func(r rune) bool { return inClass(re.Rune, r) != inClass(re.Rune, unicode.SimpleFold(r)) })
		if got := classFoldClosed(re.Rune); got != want {
			t.Fatalf("classFoldClosed(%v) = %v, full scan says %v", re.Rune, got, want)
		}
	})
}

func FuzzSatisfiableIsSound(f *testing.F) {
	for _, s := range [][2]string{{"deploy(?:$|-.+)", "deploy"}, {"(?:^abc|xyz)def.*", "abcdef"}, {`\Aab\z`, "ab"}, {"a*$", ""}} {
		f.Add(s[0], s[1])
	}
	f.Fuzz(func(t *testing.T, pattern, s string) {
		tree, err := parsePattern(pattern)
		if err != nil || strings.ContainsFunc(s, func(r rune) bool { return r >= 0x80 || !isRoleNameChar(byte(r)) }) {
			return
		}
		re, err := regexp.Compile(`^(?:` + pattern + `)$`)
		if err != nil || !re.MatchString(s) {
			return
		}
		if !satisfiable(tree) {
			t.Fatalf("satisfiable(%q) = false, but it matches %q", pattern, s)
		}
	})
}
