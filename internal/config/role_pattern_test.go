package config

import (
	"regexp"
	"slices"
	"strings"
	"testing"
	"unicode"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const rpMappings = `role_mappings:
  - subject: "acme/app"
    roles:
      - role_pattern: 'arn:aws:iam::\d{12}:role/ci-[^p].*'
      - role_pattern: 'arn:aws:iam::\d{12}:role/github-deploy'
        allowed_accounts: ["111111111111", "222222222222"]
      - role_pattern: 'arn:aws:iam::(333333333333|444444444444):role/team-a/deploy-.+'
      - role_pattern: 'arn:aws:iam::555555555555:role/svc/[a-z]+/runner-.+'
      - role_pattern: 'arn:aws:iam::121212121212:role/[^ ]*/anypath-.+'
      - role_pattern: 'arn:aws:iam::666666666666:role/app-.+'
        session_policy: '{"Version":"2012-10-17"}'
`

func rpLoad(t *testing.T) *Config {
	t.Helper()
	cfg, err := rsLoad(t, rpMappings, false)
	require.NoError(t, err)
	return cfg
}

func TestRolePatternAuthorize(t *testing.T) {
	cfg := rpLoad(t)
	tests := []struct {
		name string
		role string
		want bool
	}{
		{"any account name prefix", "arn:aws:iam::999988887777:role/ci-build", true},
		{"excluded name", "arn:aws:iam::999988887777:role/ci-prod", false},
		{"excluded name case variant", "arn:aws:iam::999988887777:role/ci-Prod", false},
		{"kelvin sign in name", "arn:aws:iam::999988887777:role/ci-Key", false},
		{"name over 64 chars", "arn:aws:iam::999988887777:role/ci-" + strings.Repeat("a", 62), false},
		{"pathless pattern vs request path", "arn:aws:iam::999988887777:role/x/ci-build", false},
		{"any-path pattern vs root path", "arn:aws:iam::121212121212:role/anypath-x", true},
		{"any-path pattern vs nested path", "arn:aws:iam::121212121212:role/a/b/anypath-x", true},
		{"listed account", "arn:aws:iam::222222222222:role/github-deploy", true},
		{"unlisted account the regex matches", "arn:aws:iam::777777777777:role/github-deploy", false},
		{"account alternation", "arn:aws:iam::444444444444:role/team-a/deploy-web", true},
		{"account outside alternation", "arn:aws:iam::555555555555:role/team-a/deploy-web", false},
		{"path case variant", "arn:aws:iam::333333333333:role/TEAM-A/deploy-web", true},
		{"path mismatch", "arn:aws:iam::333333333333:role/team-b/deploy-web", false},
		{"pattern path vs pathless request", "arn:aws:iam::333333333333:role/deploy-web", false},
		{"multi-segment path", "arn:aws:iam::555555555555:role/svc/linux/runner-1", true},
		{"kelvin sign in path", "arn:aws:iam::555555555555:role/svc/linu\u212A/runner-1", false},
		{"extra path segment", "arn:aws:iam::555555555555:role/svc/linux/x/runner-1", false},
		{"partition mismatch", "arn:aws-cn:iam::999988887777:role/ci-build", false},
		{"suffix junk", "arn:aws:iam::999988887777:role/ci-build:x", false},
		{"short account", "arn:aws:iam::99998888777:role/ci-build", false},
		{"region set", "arn:aws:iam:us-east-1:999988887777:role/ci-build", false},
		{"service other than iam", "arn:aws:sts::999988887777:role/ci-build", false},
		{"not a role", "arn:aws:iam::999988887777:user/ci-build", false},
		{"invalid ARN", "ci-build", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, cfg.Authorize(vIss, "acme/app", tc.role, nil).Allows())
		})
	}
}

func TestRolePatternAnyPathClassCoversRootPath(t *testing.T) {
	cfg, err := rsLoad(t, `role_mappings:
  - subject: "acme/app"
    roles:
      - role_pattern: 'arn:aws:iam::111111111111:role/[^ ]*/deploy-.+'
`, false)
	require.NoError(t, err)
	for _, role := range []string{
		"arn:aws:iam::111111111111:role/deploy-web",
		"arn:aws:iam::111111111111:role/a/deploy-web",
		"arn:aws:iam::111111111111:role/a/b/deploy-web",
	} {
		assert.True(t, cfg.Authorize(vIss, "acme/app", role, nil).Allows(), role)
	}
}

func TestRolePatternDecisionCarriesOverrides(t *testing.T) {
	cfg := rpLoad(t)
	d := cfg.Authorize(vIss, "acme/app", "arn:aws:iam::666666666666:role/app-web", nil)
	require.True(t, d.Allows())
	policy, _ := d.SessionPolicy()
	require.NotNil(t, policy)
	assert.Contains(t, *policy, "2012-10-17")

	d = cfg.Authorize(vIss, "acme/app", "arn:aws:iam::999988887777:role/ci-build", nil)
	require.True(t, d.Allows())
	policy, _ = d.SessionPolicy()
	assert.Nil(t, policy)
	assert.Contains(t, d.RolePatterns, `arn:aws:iam::\d{12}:role/ci-[^p].*`)
}

func TestRolePatternDecisionListsEachPatternOnce(t *testing.T) {
	cfg, err := rsLoad(t, `role_mappings:
  - subject: "acme/app"
    roles:
      - role_pattern: 'arn:aws:iam::\d{12}:role/ci-.+'
  - subject: "acme/.+"
    roles:
      - role_pattern: 'arn:aws:iam::\d{12}:role/ci-.+'
`, false)
	require.NoError(t, err)
	d := cfg.Authorize(vIss, "acme/app", "arn:aws:iam::111122223333:role/other", nil)
	assert.Equal(t, []string{`arn:aws:iam::\d{12}:role/ci-.+`}, d.RolePatterns)
}

func TestRolePatternDecisionKeepsAllowedAccountsApart(t *testing.T) {
	cfg, err := rsLoad(t, `role_mappings:
  - subject: "acme/app"
    roles:
      - role_pattern: 'arn:aws:iam::\d{12}:role/ci-.+'
        allowed_accounts: ["222222222222", "111111111111"]
  - subject: "acme/.+"
    roles:
      - role_pattern: 'arn:aws:iam::\d{12}:role/ci-.+'
        allowed_accounts: ["333333333333"]
`, false)
	require.NoError(t, err)
	d := cfg.Authorize(vIss, "acme/app", "arn:aws:iam::444444444444:role/ci-build", nil)
	require.False(t, d.Allows())
	assert.ElementsMatch(t, []string{
		`arn:aws:iam::\d{12}:role/ci-.+ allowed_accounts=111111111111,222222222222`,
		`arn:aws:iam::\d{12}:role/ci-.+ allowed_accounts=333333333333`,
	}, d.RolePatterns)
}

func TestRolePatternAllowedAccountsCommaStringTrimsEntries(t *testing.T) {
	cfg, err := rsLoad(t, `role_mappings:
  - subject: "acme/app"
    roles:
      - role_pattern: 'arn:aws:iam::\d{12}:role/ci-.+'
        allowed_accounts: "111111111111, 222222222222"
`, false)
	require.NoError(t, err)
	assert.True(t, cfg.Authorize(vIss, "acme/app", "arn:aws:iam::222222222222:role/ci-build", nil).Allows())
}

func TestRolePatternStringIsTrimmed(t *testing.T) {
	cfg, err := rsLoad(t, rsMapping("    roles:\n      - role_pattern: ' arn:aws:iam::\\d{12}:role/ci-.+ '\n"), false)
	require.NoError(t, err)
	assert.True(t, cfg.Authorize(vIss, "acme/app", "arn:aws:iam::222222222222:role/ci-build", nil).Allows())
}

func TestRoleLiteralStringIsTrimmed(t *testing.T) {
	const role = "arn:aws:iam::111111111111:role/deploy"
	for _, roles := range []string{
		"    roles:\n      - role: ' " + role + " '\n",
		"    roles:\n      - ' " + role + " '\n",
		"    roles: '" + role + " , arn:aws:iam::111111111111:role/other'\n",
	} {
		cfg, err := rsLoad(t, rsMapping(roles), false)
		require.NoError(t, err, roles)
		assert.True(t, cfg.Authorize(vIss, "acme/app", role, nil).Allows(), roles)
	}
}

func TestRolePatternCaseVariantKeepsEarlierLiteralScoping(t *testing.T) {
	const literal = `role_mappings:
  - subject: "acme/app"
    roles:
      - role: "arn:aws:iam::111111111111:role/deploy-prod"
        session_policy: '{"Version":"2012-10-17"}'
`
	tests := []struct {
		name       string
		yaml       string
		role       string
		wantAllow  bool
		wantPolicy bool
	}{
		{"exact spelling", literal + rsPatternTail, "arn:aws:iam::111111111111:role/deploy-prod", true, true},
		{"case variant via later pattern", literal + rsPatternTail, "arn:aws:iam::111111111111:role/DEPLOY-prod", true, true},
		{"path variant via later pattern", literal + rsPatternTail, "arn:aws:iam::111111111111:role/x/deploy-prod", false, false},
		{"other role via later pattern", literal + rsPatternTail, "arn:aws:iam::111111111111:role/deploy-dev", true, false},
		{"case variant without patterns", literal, "arn:aws:iam::111111111111:role/DEPLOY-prod", false, false},
		{"later literal with the exact spelling", `role_mappings:
  - subject: "acme/app"
    roles: ["arn:aws:iam::111111111111:role/deploy-web"]
  - subject: "acme/app"
    session_policy: '{"Version":"2012-10-17"}'
    roles: ["arn:aws:iam::111111111111:role/Deploy-web"]
` + rsPatternTail, "arn:aws:iam::111111111111:role/Deploy-web", true, true},
		{"earlier case variant before a later exact literal", `role_mappings:
  - subject: "acme/app"
    session_policy: '{"Version":"2012-10-17"}'
    roles: ["arn:aws:iam::111111111111:role/Deploy-web"]
` + rsPatternTail + `  - subject: "acme/app"
    roles: ["arn:aws:iam::111111111111:role/deploy-web"]
`, "arn:aws:iam::111111111111:role/deploy-web", true, true},
		{"earlier literal in another partition", `role_mappings:
  - subject: "acme/app"
    roles:
      - "arn:aws-cn:iam::111111111111:role/deploy-web"
` + rsPolicyPatternTail, "arn:aws:iam::111111111111:role/deploy-web", true, true},
		{"earlier literal under another path", `role_mappings:
  - subject: "acme/app"
    roles:
      - "arn:aws:iam::111111111111:role/x/deploy-web"
` + rsPolicyPatternTail, "arn:aws:iam::111111111111:role/deploy-web", true, false},
		{"earlier literal with a region", `role_mappings:
  - subject: "acme/app"
    roles:
      - "arn:aws:iam:us-east-1:111111111111:role/Deploy-web"
` + rsPolicyPatternTail, "arn:aws:iam::111111111111:role/deploy-web", true, true},
		{"path variant of an earlier scoped literal", `role_mappings:
  - subject: "acme/app"
    session_policy: '{"Version":"2012-10-17"}'
    roles: ["arn:aws:iam::111111111111:role/deploy-web"]
  - subject: "acme/.+"
    roles:
      - role_pattern: 'arn:aws:iam::111111111111:role/[^ ]*/deploy-.+'
`, "arn:aws:iam::111111111111:role/x/deploy-web", true, true},
		{"earlier wide-subject case variant before a later exact-subject pattern", `role_mappings:
  - subject: "acme/.+"
    session_policy: '{"Version":"2012-10-17"}'
    roles: ["arn:aws:iam::111111111111:role/Deploy-web"]
  - subject: "acme/app"
    roles:
      - role_pattern: 'arn:aws:iam::111111111111:role/deploy-.+'
`, "arn:aws:iam::111111111111:role/deploy-web", true, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := rsLoad(t, tc.yaml, false)
			require.NoError(t, err)
			d := cfg.Authorize(vIss, "acme/app", tc.role, nil)
			assert.Equal(t, tc.wantAllow, d.Allows())
			policy, _ := d.SessionPolicy()
			assert.Equal(t, tc.wantPolicy, policy != nil)
		})
	}
}

const rsPolicyPatternTail = `  - subject: "acme/.+"
    roles:
      - role_pattern: 'arn:aws:iam::111111111111:role/deploy-.+'
        session_policy: '{"Version":"2012-10-17"}'
`

const rsPatternTail = `  - subject: "acme/.+"
    roles:
      - role_pattern: 'arn:aws:iam::111111111111:role/deploy-.+'
`

func TestRolePatternWarningsUseRolePatternAttr(t *testing.T) {
	const re = `arn:aws:iam::\d{12}:role/ci-.+`
	logs := captureWarnings(t, func() {
		_, err := rsLoad(t, `role_mappings:
  - subject: "acme/.+"
    roles:
      - role_pattern: '`+re+`'
      - role: "arn:aws:iam::111122223333:role/Audit"
        conditions: {ref: "main"}
  - subject: "acme/app"
    roles:
      - role_pattern: '`+re+`'
        max_session_duration: 30m
`, false)
		require.NoError(t, err)
	})
	var codes []string
	for _, w := range parseWarnLines(t, logs) {
		if w.Warning == "unconditional_role_beside_conditioned" || w.Warning == "role_override_shadowed" {
			assert.Empty(t, w.Role, w.Warning)
			assert.Equal(t, re, w.Pattern, w.Warning)
			codes = append(codes, w.Warning)
		}
	}
	assert.ElementsMatch(t, []string{"unconditional_role_beside_conditioned", "role_override_shadowed"}, codes)
}

func TestMaxFoldingRune(t *testing.T) {
	for r := rune(maxFoldingRune + 1); r <= unicode.MaxRune; r++ {
		require.Equal(t, r, unicode.SimpleFold(r), "rune %U folds; raise maxFoldingRune", r)
	}
	assert.NotEqual(t, rune(maxFoldingRune), unicode.SimpleFold(maxFoldingRune))
}

func TestRolePatternNeverTagAuthorized(t *testing.T) {
	cfg := rpLoad(t)
	cfg.TagAuth = &TagAuth{Enabled: true}
	tests := []struct {
		name string
		role string
		want bool
	}{
		{"any-account bucket", "arn:aws:iam::999988887777:role/ci-build", false},
		{"any-account bucket under a path", "arn:aws:iam::999988887777:role/x/ci-build", false},
		{"allowed_accounts bucket", "arn:aws:iam::111111111111:role/github-deploy", false},
		{"allowed_accounts bucket case variant", "arn:aws:iam::111111111111:role/GitHub-Deploy", false},
		{"literal-account bucket other path", "arn:aws:iam::666666666666:role/other/app-web", false},
		{"alternation bucket pathless", "arn:aws:iam::333333333333:role/deploy-web", false},
		{"other partition prefix", "arn:aws-cn:iam::999988887777:role/ci-build", false},
		{"unparseable ARN", "arn:aws:iam::999988887777:role/ci-Key", false},
		{"unlisted account is tag-eligible", "arn:aws:iam::777777777777:role/github-deploy", true},
		{"unrelated name is tag-eligible", "arn:aws:iam::999988887777:role/tagged", true},
		{"unrelated name under a DEL path is tag-eligible", "arn:aws:iam::999988887777:role/a\x7f/tagged", true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, cfg.TagAuthMayGrant(tc.role))
		})
	}
}

func TestRolePatternSurvivesClone(t *testing.T) {
	cfg := rpLoad(t)
	clone, err := cloneConfig(cfg)
	require.NoError(t, err)
	require.NoError(t, clone.Validate())
	assert.True(t, clone.Authorize(vIss, "acme/app", "arn:aws:iam::222222222222:role/github-deploy", nil).Allows())
	assert.False(t, clone.Authorize(vIss, "acme/app", "arn:aws:iam::777777777777:role/github-deploy", nil).Allows())
}

func TestRolePatternLoadErrors(t *testing.T) {
	tests := []struct {
		name    string
		roles   string
		wantErr string
	}{
		{"role and role_pattern", `- role: "` + rsPlan + `"
        role_pattern: 'arn:aws:iam::\d{12}:role/ci-.+'`, "exactly one of"},
		{"allowed_accounts on role", `- role: "` + rsPlan + `"
        allowed_accounts: ["111111111111"]`, "allowed_accounts requires role_pattern"},
		{"empty role_pattern", `- role_pattern: ""
        allowed_accounts: ["111111111111"]`, "role_pattern must not be empty"},
		{"name .+", `- role_pattern: 'arn:aws:iam::\d{12}:role/.+'`, "matches every value"},
		{"name .+ under a path", `- role_pattern: 'arn:aws:iam::\d{12}:role/team-a/.+'`, "matches every value"},
		{"name charset class", `- role_pattern: 'arn:aws:iam::\d{12}:role/[\w+=,.@-]+'`, "too broad"},
		{"name not slash", `- role_pattern: 'arn:aws:iam::\d{12}:role/[^/]+'`, "cannot sit inside a group or class"},
		{"slash inside name class", `- role_pattern: 'arn:aws:iam::\d{12}:role/deploy-[^/]+'`, "cannot sit inside a group or class"},
		{"name turns off case folding", `- role_pattern: 'arn:aws:iam::\d{12}:role/(?-i)ci-.+'`, "must not turn off case folding"},
		{"name scoped case-sensitive group", `- role_pattern: 'arn:aws:iam::\d{12}:role/ci-(?-i:Prod).*'`, "must not turn off case folding"},
		{"name case-sensitive class", `- role_pattern: 'arn:aws:iam::\d{12}:role/ci-(?-i)[a-z].*'`, "must not turn off case folding"},
		{"name class merged with case-sensitive literal", `- role_pattern: 'arn:aws:iam::\d{12}:role/deploy-(?:[a-c]|(?-i:x)).*'`, "must not turn off case folding"},
		{"path turns off case folding", `- role_pattern: 'arn:aws:iam::\d{12}:role/(?-i)team/ci-.+'`, "must not turn off case folding"},
		{"name bounded any", `- role_pattern: 'arn:aws:iam::\d{12}:role/.{1,64}'`, "too broad"},
		{"name word", `- role_pattern: 'arn:aws:iam::\d{12}:role/\w+'`, "too broad"},
		{"name any hyphenated", `- role_pattern: 'arn:aws:iam::\d{12}:role/.*-.*'`, "too broad"},
		{"name any digit suffix", `- role_pattern: 'arn:aws:iam::\d{12}:role/.*[0-9]'`, "too broad"},
		{"name two-character prefix", `- role_pattern: 'arn:aws:iam::\d{12}:role/qa.+'`, "too broad"},
		{"name wide class after short prefix", `- role_pattern: 'arn:aws:iam::\d{12}:role/ab[a-z]-.*'`, "too broad"},
		{"name small classes for a prefix", `- role_pattern: 'arn:aws:iam::\d{12}:role/[a-h][a-h][a-h].*'`, "too broad"},
		{"name repeated small class", `- role_pattern: 'arn:aws:iam::\d{12}:role/[a-h]{3}.*'`, "too broad"},
		{"name small classes for a suffix", `- role_pattern: 'arn:aws:iam::\d{12}:role/.*[a-h][a-h][a-h]'`, "too broad"},
		{"name alternation of class triples", `- role_pattern: 'arn:aws:iam::\d{12}:role/(?:[q-x][a-h][a-h]|[a-h][i-p][a-h]|[i-p][a-h][q-x]).*'`, "too broad"},
		{"name short branch", `- role_pattern: 'arn:aws:iam::\d{12}:role/(deploy-.+|x.*)'`, "too broad"},
		{"unbalanced name escapes case folding", `- role_pattern: 'arn:aws:iam::\d{12}:role/ci-x)|(ci-[^p].*'`, "role_pattern name"},
		{"unbalanced path escapes case folding", `- role_pattern: 'arn:aws:iam::\d{12}:role/a)|(b/ci-.+'`, "role_pattern path"},
		{"plain pattern covers a role object", `- role_pattern: 'arn:aws:iam::\d{12}:role/Aud.+'
      - role: "` + rsAudit + `"
        max_session_duration: 30m`, "also covered by role_pattern"},
		{"pattern under another path covers a role object", `- role_pattern: 'arn:aws:iam::\d{12}:role/ci/Aud.+'
      - role: "arn:aws:iam::111122223333:role/prod/Audit"
        max_session_duration: 30m`, "also covered by role_pattern"},
		{"pattern object overlaps a plain pattern", `- role_pattern: 'arn:aws:iam::\d{12}:role/.*-deployer'
      - role_pattern: 'arn:aws:iam::\d{12}:role/app-.+'
        max_session_duration: 30m`, "may cover the same role"},
		{"same pattern on overlapping accounts with settings", `- role_pattern: 'arn:aws:iam::\d{12}:role/ci-.+'
        allowed_accounts: ["111111111111"]
      - role_pattern: 'arn:aws:iam::\d{12}:role/ci-.+'
        allowed_accounts: ["111111111111", "222222222222"]
        max_session_duration: 30m`, "may cover the same role"},
		{"literal account inside the other's account regex", `- role_pattern: 'arn:aws:iam::222222222222:role/ci-.+'
        max_session_duration: 30m
      - role_pattern: 'arn:aws:iam::(222222222222|333333333333):role/ci-.+'`, "may cover the same role"},
		{"pattern object covers a plain role", `- role: "` + rsAudit + `"
      - role_pattern: 'arn:aws:iam::\d{12}:role/Aud.+'
        max_session_duration: 30m`, "also covered by role_pattern"},
		{"all literal", `- role_pattern: 'arn:aws:iam::111122223333:role/Plan'`, "no regex"},
		{"all literal in groups", `- role_pattern: 'arn:aws:iam::111122223333:role/(deploy)-(prod)'`, "no regex"},
		{"all literal case-folded", `- role_pattern: 'arn:aws:iam::111122223333:role/(?i)deploy'`, "no regex"},
		{"all literal with a grouped account", `- role_pattern: 'arn:aws:iam::(111122223333):role/deploy'`, "no regex"},
		{"stacked single-character alternations", `- role_pattern: 'arn:aws:iam::\d{12}:role/(?:a|zz|b|zz)(?:a|zz|b|zz)(?:a|zz|b|zz).*'`, "too broad"},
		{"non-digit literal account", `- role_pattern: 'arn:aws:iam::acme:role/ci-.+'`, "12-digit"},
		{"colon in account", `- role_pattern: 'arn:aws:iam::\d{12}:x:role/ci-.+'`, "contain no"},
		{"colon inside a non-capturing account group", `- role_pattern: 'arn:aws:iam::(?:\d{12}:x):role/ci-.+'`, "contain no"},
		{"slash in account", `- role_pattern: 'arn:aws:iam::\d/{12}:role/ci-.+'`, "contain no"},
		{"regex partition", `- role_pattern: 'arn:aws.*:iam::\d{12}:role/ci-.+'`, "partition"},
		{"universal path", `- role_pattern: 'arn:aws:iam::\d{12}:role/.*/deploy-app'`, "matches every value"},
		{"unofficial partition", `- role_pattern: 'arn:aws-iso-z:iam::\d{12}:role/ci-.+'`, "partition"},
		{"not iam", `- role_pattern: 'arn:aws:sts::\d{12}:role/ci-.+'`, "iam::"},
		{"control character", `- role_pattern: "arn:aws:iam::\\d{12}:role/ci-.+|\0x"`, "control characters"},
		{"empty path", `- role_pattern: 'arn:aws:iam::\d{12}:role//ci-.+'`, "path must not be empty"},
		{"path with leading slash", `- role_pattern: 'arn:aws:iam::\d{12}:role//ci/deploy-.+'`, "start or end with /"},
		{"path with trailing slash", `- role_pattern: 'arn:aws:iam::\d{12}:role/team//deploy-.+'`, "start or end with /"},
		{"empty name", `- role_pattern: 'arn:aws:iam::\d{12}:role/team/'`, "name must not be empty"},
		{"invalid regex", `- role_pattern: 'arn:aws:iam::\d{12}:role/ci-(.+'`, "role_pattern name"},
		{"duplicate pattern with settings", `- role_pattern: 'arn:aws:iam::\d{12}:role/ci-.+'
      - role_pattern: 'arn:aws:iam::\d{12}:role/ci-.+'
        max_session_duration: 30m`, "more than once"},
		{"duplicate pattern beside conditioned copy", `- role_pattern: 'arn:aws:iam::\d{12}:role/ci-.+'
      - role_pattern: 'arn:aws:iam::\d{12}:role/ci-.+'
        conditions:
          ref: "refs/heads/main"`, "more than once"},
		{"empty allowed_accounts", `- role_pattern: 'arn:aws:iam::\d{12}:role/ci-.+'
        allowed_accounts: []`, "must not be empty"},
		{"bad allowed account", `- role_pattern: 'arn:aws:iam::\d{12}:role/ci-.+'
        allowed_accounts: ["1234"]`, "12-digit"},
		{"duplicate allowed account", `- role_pattern: 'arn:aws:iam::\d{12}:role/ci-.+'
        allowed_accounts: ["111111111111", "111111111111"]`, "twice"},
		{"allowed account the regex cannot match", `- role_pattern: 'arn:aws:iam::1\d{11}:role/ci-.+'
        allowed_accounts: ["211111111111"]`, "never be granted"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := rsLoad(t, rsMapping("    roles:\n      "+tc.roles+"\n"), false)
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.wantErr)
		})
	}
}

func TestRolePatternDuplicateWithoutSettingsLoads(t *testing.T) {
	cfg, err := rsLoad(t, rsMapping("    roles:\n      - role_pattern: 'arn:aws:iam::\\d{12}:role/ci-.+'\n      - role_pattern: 'arn:aws:iam::\\d{12}:role/ci-.+'\n"), false)
	require.NoError(t, err)
	assert.True(t, cfg.Authorize(vIss, "acme/app", "arn:aws:iam::111122223333:role/ci-app", nil).Allows())
}

func TestTagPatternIndexHoldsEachPatternOnce(t *testing.T) {
	cfg, err := rsLoad(t, `role_mappings:
  - subject: "acme/app"
    roles:
      - role_pattern: 'arn:aws:iam::\d{12}:role/ci-.+'
  - subject: "acme/web"
    roles:
      - role_pattern: 'arn:aws:iam::\d{12}:role/ci-.+'
`, false)
	require.NoError(t, err)
	n := 0
	for _, ps := range cfg.tagPatterns.anyAccount.prefix {
		n += len(ps)
	}
	assert.Equal(t, 1, n)
}

func TestRolePatternNameAcceptsLiteralEdge(t *testing.T) {
	for _, name := range []string{"ci-.+", ".*-deployer", "(build|deploy)-.+", "ci-[^p].*", "app-[0-9]+-runner", "(?:svc-)+.+", "(app|apx)-.+", ".*-(dev|dex)"} {
		t.Run(name, func(t *testing.T) {
			_, err := rsLoad(t, rsMapping("    roles:\n      - role_pattern: 'arn:aws:iam::\\d{12}:role/"+name+"'\n"), false)
			require.NoError(t, err)
		})
	}
}

func TestRolePatternAccountAcceptsNonCapturingGroup(t *testing.T) {
	cfg, err := rsLoad(t, rsMapping("    roles:\n      - role_pattern: 'arn:aws:iam::(?:111111111111|222222222222):role/deploy-.+'\n"), false)
	require.NoError(t, err)
	assert.True(t, cfg.Authorize(vIss, "acme/app", "arn:aws:iam::222222222222:role/deploy-web", nil).Allows())
	assert.False(t, cfg.Authorize(vIss, "acme/app", "arn:aws:iam::333333333333:role/deploy-web", nil).Allows())
}

func TestRolePatternObjectBesideDisjointPatternLoads(t *testing.T) {
	tests := []struct{ name, roles string }{
		{"different prefixes", `- role_pattern: 'arn:aws:iam::\d{12}:role/ci-.+'
      - role_pattern: 'arn:aws:iam::\d{12}:role/app-.+'
        max_session_duration: 30m`},
		{"different repeated prefixes", `- role_pattern: 'arn:aws:iam::\d{12}:role/(?:ci-)+.+'
      - role_pattern: 'arn:aws:iam::\d{12}:role/(?:app-)+.+'
        max_session_duration: 30m`},
		{"different suffixes", `- role_pattern: 'arn:aws:iam::\d{12}:role/.*-deployer'
      - role_pattern: 'arn:aws:iam::\d{12}:role/.*-reader'
        max_session_duration: 30m`},
		{"disjoint accounts", `- role_pattern: 'arn:aws:iam::\d{12}:role/ci-.+'
        allowed_accounts: ["111111111111"]
      - role_pattern: 'arn:aws:iam::\d{12}:role/ci-.+'
        allowed_accounts: ["222222222222"]
        max_session_duration: 30m`},
		{"literal account outside the other's account regex", `- role_pattern: 'arn:aws:iam::111111111111:role/ci-.+'
        max_session_duration: 30m
      - role_pattern: 'arn:aws:iam::(222222222222|333333333333):role/ci-.+'`},
		{"role in another partition", `- role_pattern: 'arn:aws:iam::\d{12}:role/deploy-.+'
        max_session_duration: 30m
      - role: "arn:aws-us-gov:iam::111111111111:role/deploy-x"`},
		{"allowed_accounts outside the other's account regex", `- role_pattern: 'arn:aws:iam::(222222222222|333333333333):role/ci-.+'
      - role_pattern: 'arn:aws:iam::\d{12}:role/ci-.+'
        allowed_accounts: ["111111111111"]
        max_session_duration: 30m`},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := rsLoad(t, rsMapping("    roles:\n      "+tc.roles+"\n"), false)
			require.NoError(t, err)
		})
	}
}

func BenchmarkAuthorizeRolePattern(b *testing.B) {
	var sb strings.Builder
	sb.WriteString("role_mappings:\n")
	for i := range 100 {
		sb.WriteString("  - subject: \"acme/app" + strings.Repeat("x", i) + "\"\n    roles:\n      - \"" + rsPlan + "\"\n      - role_pattern: 'arn:aws:iam::\\d{12}:role/ci-.+'\n        allowed_accounts: [\"111111111111\"]\n")
	}
	cfg, err := rsLoad(b, sb.String(), false)
	if err != nil {
		b.Fatal(err)
	}
	for _, bc := range []struct{ name, role string }{
		{"literal", rsPlan},
		{"pattern", "arn:aws:iam::111111111111:role/ci-build"},
		{"miss", "arn:aws:iam::222222222222:role/ci-build"},
	} {
		b.Run(bc.name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				cfg.Authorize(vIss, "acme/app", bc.role, nil)
			}
		})
	}
}

type rpOracle struct {
	partition       string
	account, path   *regexp.Regexp
	name            *regexp.Regexp
	allowedAccounts []string
}

var (
	rpOracleARN = regexp.MustCompile(`^arn:([^:]*):iam::(\d{12}):role/(?:([!-~]{1,510})/)?([A-Za-z0-9_+=,.@-]{1,64})$`)
	rpOracles   = []rpOracle{
		{"aws", regexp.MustCompile(`^\d{12}$`), regexp.MustCompile(`^$`), regexp.MustCompile(`(?i)^ci-[^p].*$`), nil},
		{"aws", regexp.MustCompile(`^\d{12}$`), regexp.MustCompile(`^$`), regexp.MustCompile(`(?i)^github-deploy$`), []string{"111111111111", "222222222222"}},
		{"aws", regexp.MustCompile(`^(333333333333|444444444444)$`), regexp.MustCompile(`(?i)^team-a$`), regexp.MustCompile(`(?i)^deploy-.+$`), nil},
		{"aws", regexp.MustCompile(`^555555555555$`), regexp.MustCompile(`(?i)^svc/[a-z]+$`), regexp.MustCompile(`(?i)^runner-.+$`), nil},
		{"aws", regexp.MustCompile(`^666666666666$`), regexp.MustCompile(`^$`), regexp.MustCompile(`(?i)^app-.+$`), nil},
	}
)

func rpOracleAllows(role string) bool {
	m := rpOracleARN.FindStringSubmatch(role)
	if m == nil || len(role) > maxRoleARNLen {
		return false
	}
	for _, o := range rpOracles {
		if m[1] == o.partition && (o.allowedAccounts == nil || slices.Contains(o.allowedAccounts, m[2])) &&
			o.account.MatchString(m[2]) && o.path.MatchString(m[3]) && o.name.MatchString(m[4]) {
			return true
		}
	}
	return false
}

func asciiUpper(s string) string {
	b := []byte(s)
	for i, c := range b {
		if 'a' <= c && c <= 'z' {
			b[i] = c - 'a' + 'A'
		}
	}
	return string(b)
}

func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if 'A' <= c && c <= 'Z' {
			b[i] = c - 'A' + 'a'
		}
	}
	return string(b)
}

func FuzzRolePatternAuthorize(f *testing.F) {
	for _, seed := range []string{
		"arn:aws:iam::999988887777:role/ci-build",
		"arn:aws:iam::999988887777:role/ci-Prod",
		"arn:aws:iam::999988887777:role/ci-ſx",
		"arn:aws:iam::222222222222:role/github-deploy",
		"arn:aws:iam::777777777777:role/github-deploy",
		"arn:aws:iam::333333333333:role/team-a/deploy-web",
		"arn:aws:iam::555555555555:role/svc/linux/runner-1",
		"arn:aws:iam::666666666666:role/x/app-web",
	} {
		f.Add(seed)
	}
	cfg, err := rsLoad(f, rpMappings, false)
	require.NoError(f, err)
	cfg.TagAuth = &TagAuth{Enabled: true}
	allows := func(role string) bool { return cfg.Authorize(vIss, "acme/app", role, nil).Allows() }
	f.Fuzz(func(t *testing.T, role string) {
		got := allows(role)
		if want := rpOracleAllows(role); got != want {
			t.Fatalf("Authorize(%q).Allows() = %v, oracle %v", role, got, want)
		}
		if got && cfg.TagAuthMayGrant(role) {
			t.Fatalf("pattern-granted %q is also tag-authorizable", role)
		}
		prefix, resource, ok := strings.Cut(role, ":role/")
		if !ok {
			return
		}
		if variant := prefix + ":role/" + asciiUpper(resource); allows(variant) != got {
			t.Fatalf("case variant %q flips decision of %q", variant, role)
		}
		if _, after, ok := strings.CutLast(resource, "/"); ok {
			name := prefix + ":role/" + after
			if !cfg.TagAuthMayGrant(name) && cfg.TagAuthMayGrant(role) {
				t.Fatalf("path variant %q is tag-authorizable while %q is pattern-covered", role, name)
			}
		}
	})
}

func TestNamesCoveredMatchesFullScan(t *testing.T) {
	roles := []string{
		"arn:aws:iam::111111111111:role/deploy-web",
		"arn:aws:iam::111111111111:role/ci/DEPLOY-api",
		"arn:aws:iam::111111111111:role/Kit-runner",
		"arn:aws:iam::111111111111:role/kit-runner2",
		"arn:aws:iam::111111111111:role/ssh-deployer",
		"arn:aws:iam::111111111111:role/build-x",
		"arn:aws:iam::222222222222:role/deploy-db",
		"arn:aws-cn:iam::111111111111:role/deploy-cn",
		"arn:aws:iam::111111111111:role/dep",
	}
	mappings := []*RoleMapping{{Issuer: vIss, grantedRoles: roles}}
	idx := literalsByIssuer(mappings)[vIss]
	for _, pattern := range []string{
		`arn:aws:iam::111111111111:role/deploy-.+`,
		`arn:aws:iam::\d{12}:role/DEPLOY-.+`,
		`arn:aws:iam::\d{12}:role/\x{212A}it-.+`,
		`arn:aws:iam::111111111111:role/.*-deployer`,
		`arn:aws:iam::111111111111:role/(build|deploy)-.+`,
		`arn:aws-cn:iam::111111111111:role/deploy-.+`,
	} {
		t.Run(pattern, func(t *testing.T) {
			p, err := parseRolePattern(pattern, nil, regexCache{})
			require.NoError(t, err)
			var want []string
			for _, role := range roles {
				if ref, ok := parseRoleRef(role); ok && ref.partition == p.partition && p.coversName(ref) {
					want = append(want, role)
				}
			}
			var got []string
			for _, l := range p.namesCovered(idx) {
				got = append(got, l.role)
			}
			assert.ElementsMatch(t, want, got)
			assert.NotEmpty(t, want)
		})
	}
}

func TestRolePatternAcceptsEveryPartition(t *testing.T) {
	for _, p := range []string{"aws", "aws-cn", "aws-eusc", "aws-iso", "aws-iso-b", "aws-iso-e", "aws-iso-f", "aws-us-gov"} {
		t.Run(p, func(t *testing.T) {
			rp, err := parseRolePattern("arn:"+p+`:iam::\d{12}:role/ci-.+`, nil, regexCache{})
			require.NoError(t, err)
			ref, ok := parseRoleRef("arn:" + p + ":iam::123456789012:role/ci-x")
			require.True(t, ok)
			require.True(t, rp.matches(ref))
		})
	}
}

func TestRolePatternSettingsAcceptDisjointFixedPaths(t *testing.T) {
	tests := []struct {
		name    string
		roles   string
		wantErr bool
	}{
		{"different fixed paths", `- role_pattern: 'arn:aws:iam::\d{12}:role/a/deploy-.+'
        max_session_duration: 30m
      - role_pattern: 'arn:aws:iam::\d{12}:role/b/deploy-.+'
        max_session_duration: 45m`, false},
		{"fixed path against no path", `- role_pattern: 'arn:aws:iam::\d{12}:role/a/deploy-.+'
        max_session_duration: 30m
      - role_pattern: 'arn:aws:iam::\d{12}:role/deploy-.+'
        max_session_duration: 45m`, false},
		{"fixed paths differing only in case", `- role_pattern: 'arn:aws:iam::\d{12}:role/a/deploy-.+'
        max_session_duration: 30m
      - role_pattern: 'arn:aws:iam::\d{12}:role/A/deploy-.+'
        max_session_duration: 45m`, true},
		{"fixed path against a path regex that matches it", `- role_pattern: 'arn:aws:iam::\d{12}:role/a/deploy-.+'
        max_session_duration: 30m
      - role_pattern: 'arn:aws:iam::\d{12}:role/(a|b)/deploy-.+'
        max_session_duration: 45m`, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := rsLoad(t, rsMapping("    roles:\n      "+tc.roles+"\n"), false)
			if tc.wantErr {
				require.ErrorContains(t, err, "may cover the same role")
				return
			}
			require.NoError(t, err)
		})
	}
}

func TestRoleObjectIgnoresNullRoleKeys(t *testing.T) {
	const pat = `'arn:aws:iam::\d{12}:role/ci-.+'`
	tests := []struct {
		name    string
		roles   string
		wantErr string
	}{
		{"role with null role_pattern", `- role: "` + rsPlan + `"
        role_pattern: null`, ""},
		{"role_pattern with null role", `- role_pattern: ` + pat + `
        role: null`, ""},
		{"both null", `- role: null
        role_pattern: null
        max_session_duration: 30m`, "exactly one of"},
		{"both set", `- role: "` + rsPlan + `"
        role_pattern: ` + pat, "exactly one of"},
		{"other null setting", `- role: "` + rsPlan + `"
        role_pattern: null
        conditions:`, "present but empty"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := rsLoad(t, rsMapping("    roles:\n      "+tc.roles+"\n"), false)
			if tc.wantErr != "" {
				require.ErrorContains(t, err, tc.wantErr)
				return
			}
			require.NoError(t, err)
		})
	}
}

func TestSuffixRolePatternNeverTagAuthorized(t *testing.T) {
	cfg, err := rsLoad(t, rsMapping(`    roles: [{role_pattern: 'arn:aws:iam::\d{12}:role/.*-deployer'}]
`), false)
	require.NoError(t, err)
	cfg.TagAuth = &TagAuth{Enabled: true}
	assert.False(t, cfg.TagAuthMayGrant("arn:aws:iam::111122223333:role/prod-deployer"))
	assert.True(t, cfg.TagAuthMayGrant("arn:aws:iam::111122223333:role/prod-reader"))
}
