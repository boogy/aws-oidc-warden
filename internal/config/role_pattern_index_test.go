package config

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// rpScaleCfg has nRoles literal-role mappings and nPatterns role_pattern mappings, every pattern matching some role.
func rpScaleCfg(tb testing.TB, nRoles, nPatterns int) *Config {
	cfg := &Config{}
	require.NoError(tb, cfg.MergeBytes([]byte(rpScaleYAML(nRoles, nPatterns)), "yaml"))
	return cfg
}

func rpScaleYAML(nRoles, nPatterns int) string {
	var sb strings.Builder
	sb.WriteString(`
role_session_name: "aow"
issuers:
  - issuer: "` + bIss + `"
    provider: "github"
    audiences: ["sts.amazonaws.com"]
    claim_mappings: {subject: "sub"}
default_issuer: "` + bIss + `"
tag_auth: {enabled: true}
role_mappings:
`)
	for i := range nRoles {
		fmt.Fprintf(&sb, "  - subject: \"acme/repo%d\"\n    roles: [\"arn:aws:iam::123456789012:role/team%d-app%d\"]\n", i, i%max(nPatterns, 1), i)
	}
	for i := range nPatterns {
		fmt.Fprintf(&sb, "  - subject: \"acme/team%d\"\n    roles: [{role_pattern: \"arn:aws:iam::[0-9]{12}:role/team%d-.*\"}]\n    session_policy: \"{}\"\n", i, i)
	}
	return sb.String()
}

// rpIndexFillers surround the fuzzed pattern so every index bucket holds other patterns.
var rpIndexFillers = []string{
	"arn:aws:iam::[0-9]{12}:role/ci-.*",
	"arn:aws:iam::111111111111:role/.*-deploy",
	"arn:aws:iam::[0-9]{12}:role/(build|test)-x",
	"arn:aws:iam::222222222222:role/app/web-.*",
}

func FuzzPatternIndexFindsEveryCover(f *testing.F) {
	for _, s := range [][3]string{
		{"arn:aws:iam::[0-9]{12}:role/team1-.*", "", "arn:aws:iam::123456789012:role/TEAM1-app"},
		{"arn:aws:iam::[0-9]{12}:role/\u212aube-.*", "", "arn:aws:iam::123456789012:role/kube-a"},
		{"arn:aws:iam::[0-9]{12}:role/.*-\u017Fvc", "", "arn:aws:iam::123456789012:role/a-SVC"},
		{"arn:aws:iam::[0-9]{12}:role/.*-deploy", "", "arn:aws:iam::123456789012:role/x-Deploy"},
		{"arn:aws:iam::[0-9]{12}:role/(ci|cd)-run", "", "arn:aws:iam::123456789012:role/cd-run"},
		{"arn:aws:iam::[0-9]{12}:role/(abc|def)-[a-z]+", "", "arn:aws:iam::123456789012:role/DEF-q"},
		{"arn:aws:iam::[0-9]{12}:role/svc-.*", "333333333333,444444444444", "arn:aws:iam::444444444444:role/svc-a"},
		{"arn:aws:iam::123456789012:role/p/q/abc-.*", "", "arn:aws:iam::123456789012:role/p/q/ABC-1"},
		{"arn:aws:iam::12345678901[0-9]:role/(?i:ab)c.*d", "", "arn:aws:iam::123456789012:role/aBcxD"},
	} {
		f.Add(s[0], s[1], s[2])
	}
	f.Fuzz(func(t *testing.T, pattern, allowed, role string) {
		var accts []string
		if allowed != "" {
			accts = strings.Split(allowed, ",")
		}
		rc := regexCache{}
		var all []*rolePattern
		for _, src := range append(slices.Clone(rpIndexFillers), pattern) {
			p, err := parseRolePattern(src, nil, rc)
			if src == pattern {
				p, err = parseRolePattern(src, accts, rc)
			}
			if err != nil {
				continue
			}
			all = append(all, p)
		}
		ref, ok := parseRoleRef(role)
		if !ok {
			return
		}
		var x patternIndex
		for _, p := range all {
			x.add(p)
		}
		found := make(map[*rolePattern]bool)
		x.find(ref, func(p *rolePattern) bool { found[p] = true; return false })
		for _, p := range all {
			if p.coversName(ref) && !found[p] {
				t.Fatalf("index misses %q for %q", p.logLabel(), role)
			}
		}
	})
}

func BenchmarkValidateRolePatterns(b *testing.B) {
	for _, s := range [][2]int{{10000, 250}, {40000, 1000}, {100000, 2500}} {
		b.Run(fmt.Sprintf("roles=%d,patterns=%d", s[0], s[1]), func(b *testing.B) {
			cfg := rpScaleCfg(b, s[0], s[1])
			b.ReportAllocs()
			b.ResetTimer()
			for b.Loop() {
				require.NoError(b, cfg.Validate())
			}
		})
	}
}

func BenchmarkTagAuthMayGrantPatterns(b *testing.B) {
	for _, n := range []int{100, 1000, 10000} {
		b.Run(fmt.Sprintf("patterns=%d", n), func(b *testing.B) {
			cfg := rpScaleCfg(b, 0, n)
			role := "arn:aws:iam::123456789012:role/unmapped-role"
			b.ReportAllocs()
			b.ResetTimer()
			for b.Loop() {
				if !cfg.TagAuthMayGrant(role) {
					b.Fatal("unmapped role must stay tag-authorizable")
				}
			}
		})
	}
}

func TestAlternationPatternsAreIndexed(t *testing.T) {
	for _, src := range []string{
		"arn:aws:iam::[0-9]{12}:role/(build|deploy)-.+",
		"arn:aws:iam::[0-9]{12}:role/.+-(api|worker)",
		"arn:aws:iam::[0-9]{12}:role/(ci-(lint|test)|cd-ship)-.*",
	} {
		t.Run(src, func(t *testing.T) {
			p, err := parseRolePattern(src, nil, regexCache{})
			require.NoError(t, err)
			var n nameIndex
			n.add(p)
			require.Empty(t, n.rest)
		})
	}
}

func TestRolePatternNameMustBeSatisfiable(t *testing.T) {
	for _, tc := range []struct {
		name string
		ok   bool
	}{
		{`$abc.*`, false},
		{`abc$x.*`, false},
		{`.*x^abc`, false},
		{`abc\zdef`, false},
		{`deploy .*`, false},
		{`deploy\n.*`, false},
		{`deploy[# ]x.*`, false},
		{`deploy[ a].*`, true},
		{`^deploy-.+$`, true},
		{`\Adeploy-.*\z`, true},
		{`deploy(?:$|-.+)`, true},
		{`(?:^abc|xyz)def.*`, true},
		{`deploy-.+\b`, true},
		{`deploy-.{70}`, false},
		{`deploy-[a-z]{57}`, true},
		{`deploy-[a-z]{58}`, false},
		{`deploy-(?:.{70}|x)`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := parseRolePattern("arn:aws:iam::[0-9]{12}:role/"+tc.name, nil, regexCache{})
			if tc.ok {
				require.NoError(t, err)
			} else {
				require.ErrorContains(t, err, "matches no role name")
			}
		})
	}
}
