package config

import (
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-viper/mapstructure/v2"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	rsPlan  = "arn:aws:iam::111122223333:role/Plan"
	rsApply = "arn:aws:iam::111122223333:role/Apply"
	rsAudit = "arn:aws:iam::111122223333:role/Audit"
)

const rsHeader = `
issuers:
  - issuer: "` + vIss + `"
    provider: "generic"
    audiences: ["aud"]
    claim_mappings:
      subject: "sub"
default_issuer: "` + vIss + `"
role_session_name: "test"
role_sets:
  pair:
    - "` + rsPlan + `"
    - "` + rsApply + `"
  dup:
    - "` + rsPlan + `"
    - "` + rsApply + `"
    - "` + rsPlan + `"
`

func rsLoad(t testing.TB, mappings string, withIdP bool) (*Config, error) {
	t.Helper()
	if !withIdP {
		return rsLoadIdP(t, mappings, nil)
	}
	return rsLoadIdP(t, mappings, validIdP())
}

func rsLoadIdP(t testing.TB, mappings string, idp *IdPConfig) (*Config, error) {
	t.Helper()
	v := viper.New()
	v.SetConfigType("yaml")
	require.NoError(t, v.ReadConfig(strings.NewReader(rsHeader+mappings)))
	var c Config
	var md mapstructure.Metadata
	if err := v.Unmarshal(&c, decoderOptions(&md)...); err != nil {
		return nil, err
	}
	if err := rejectUnusedKeys(v, md.Unused, "test"); err != nil {
		return nil, err
	}
	c.IdP = idp
	return &c, c.Validate()
}

func rsMapping(entry string) string {
	return "role_mappings:\n  - subject: \"acme/app\"\n" + entry
}

func TestRoleConditionsReplaceEntryConditions(t *testing.T) {
	const doc = `    conditions:
      ref: "refs/heads/main"
    roles:
      - "` + rsAudit + `"
      - role: "` + rsPlan + `"
        conditions:
          event_name: ["pull_request", "push"]
      - role: "` + rsApply + `"
        conditions:
          all_of:
            - event_name: "push"
            - any_of:
                - ref: "refs/heads/main"
                - environment: "production"
            - none_of:
                - actor: "mallory"
`
	cfg, err := rsLoad(t, rsMapping(doc), false)
	require.NoError(t, err)

	pr := map[string]any{"event_name": "pull_request", "ref": "refs/pull/1/merge"}
	push := map[string]any{"event_name": "push", "ref": "refs/heads/main"}
	pushEnv := map[string]any{"event_name": "push", "ref": "refs/heads/dev", "environment": "production"}
	mallory := map[string]any{"event_name": "push", "ref": "refs/heads/main", "actor": "mallory"}

	tests := []struct {
		name   string
		claims map[string]any
		want   []string
	}{
		{"pr gets plan only", pr, []string{rsPlan}},
		{"main push gets everything", push, []string{rsAudit, rsPlan, rsApply}},
		{"env alone satisfies nested any_of", pushEnv, []string{rsPlan, rsApply}},
		{"none_of denies apply", mallory, []string{rsAudit, rsPlan}},
		{"nothing matches", map[string]any{"event_name": "schedule"}, nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, got := cfg.AuthorizeRoles(vIss, "acme/app", tc.claims)
			assert.ElementsMatch(t, tc.want, got)
		})
	}
}

func TestRoleKeyGroupsReplaceIndependently(t *testing.T) {
	const doc = `    session_policy: '{"Version":"2012-10-17","Statement":[]}'
    allow_session_name: true
    max_session_duration: 30m
    session_duration: 20m
    session_tags:
      who: "actor"
    roles:
      - "` + rsAudit + `"
      - role: "` + rsPlan + `"
        session_policy_file: "policies/plan.json"
        role_session_name: "plan"
        session_duration: 25m
      - role: "` + rsApply + `"
        allow_session_name: false
        max_session_duration: 45m
        session_tags:
          env: "environment"
`
	cfg, err := rsLoad(t, rsMapping(doc), false)
	require.NoError(t, err)
	claims := map[string]any{}
	const inline = `{"Version":"2012-10-17","Statement":[]}`

	tests := []struct {
		name         string
		role         string
		wantInline   string
		wantFile     string
		wantName     string
		wantAllow    bool
		wantDuration time.Duration
		wantDefault  time.Duration
		wantTags     map[string]string
	}{
		{"inherits all", rsAudit, inline, "", "", true, 30 * time.Minute, 20 * time.Minute, map[string]string{"who": "actor"}},
		{"policy pair replaced, name pair replaced, session_duration only on role, limit inherited", rsPlan, "", "policies/plan.json", "plan", false, 30 * time.Minute, 25 * time.Minute, map[string]string{"who": "actor"}},
		{"explicit false and tags replace; limit only on role, default inherited", rsApply, inline, "", "", false, 45 * time.Minute, 20 * time.Minute, map[string]string{"env": "environment"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			d := cfg.Authorize(vIss, "acme/app", tc.role, claims)
			require.True(t, d.Matched)
			in, file := d.SessionPolicy()
			assert.Equal(t, tc.wantInline, valueOf(in))
			assert.Equal(t, tc.wantFile, valueOf(file))
			assert.Equal(t, tc.wantName, d.RoleSessionName())
			assert.Equal(t, tc.wantAllow, d.SessionNameAllowed())
			assert.Equal(t, tc.wantDuration, d.MaxSessionDuration())
			assert.Equal(t, tc.wantDefault, d.SessionDuration())
			assert.Equal(t, tc.wantTags, cfg.EffectiveSessionTags(vIss, d))
		})
	}
}

func TestRoleOverridesSurviveClone(t *testing.T) {
	const doc = `    allow_session_name: true
    idp_token: true
    max_session_duration: 2h
    session_duration: 90m
    roles:
      - "` + rsAudit + `"
      - role: "` + rsApply + `"
        allow_session_name: false
        idp_token: false
        max_session_duration: 30m
        session_duration: 20m
        conditions:
          ref: "refs/heads/main"
`
	cfg, err := rsLoad(t, rsMapping(doc), true)
	require.NoError(t, err)
	clone, err := cloneConfig(cfg)
	require.NoError(t, err)
	require.NoError(t, clone.Validate())

	got := clone.RoleMappings[0].Roles[1]
	require.NotNil(t, got.AllowSessionName)
	require.NotNil(t, got.IDPToken)
	assert.False(t, *got.AllowSessionName)
	assert.False(t, *got.IDPToken)

	main := map[string]any{"ref": "refs/heads/main"}
	for name, c := range map[string]*Config{"source": cfg, "clone": clone} {
		t.Run(name, func(t *testing.T) {
			d := c.Authorize(vIss, "acme/app", rsApply, main)
			assert.False(t, d.SessionNameAllowed())
			assert.False(t, d.IDPTokenAllowed())
			assert.Equal(t, 30*time.Minute, d.MaxSessionDuration())
			assert.Equal(t, 20*time.Minute, d.SessionDuration())
			assert.NotContains(t, c.Authorize(vIss, "acme/app", rsApply, map[string]any{"ref": "refs/heads/dev"}).Roles, rsApply)
		})
	}
}

func TestEmptySessionTagsOverrideSurvivesClone(t *testing.T) {
	cfg := &Config{
		Issuers:         []IssuerConfig{{Issuer: vIss, Provider: "generic", Audiences: []string{"aud"}}},
		RoleSessionName: "t",
		RoleMappings: []RoleMapping{{
			Subject: Patterns{"a/b"}, SessionTags: map[string]string{"x": "actor"},
			Roles: []RoleEntry{{Role: rsAudit}, {Role: rsApply, SessionTags: map[string]string{}}},
		}},
	}
	clone, err := cloneConfig(cfg)
	require.NoError(t, err)
	assert.NotNil(t, clone.RoleMappings[0].Roles[1].SessionTags)
	assert.Nil(t, clone.RoleMappings[0].Roles[0].SessionTags)
}

func TestRoleConditionsClonedBeforeCompile(t *testing.T) {
	const doc = `    roles:
      - role: "` + rsApply + `"
        conditions:
          ref: "refs/heads/main"
`
	cfg, err := rsLoad(t, rsMapping(doc), false)
	require.NoError(t, err)
	assert.Nil(t, cfg.RoleMappings[0].Roles[0].Conditions.compiled)
	require.NotNil(t, cfg.effective[0].Conditions.compiled)
}

func TestRoleSettingLoadErrors(t *testing.T) {
	tests := []struct {
		name    string
		entry   string
		idp     bool
		wantErr string
	}{
		{"role object without role names its index", `    roles:
      - "` + rsAudit + `"
      - session_policy_file: "p.json"
`, false, "roles[1]' role object needs exactly one of"},
		{"empty conditions key", `    roles:
      - role: "` + rsApply + `"
        conditions:
`, false, "present but empty"},
		{"empty conditions map", `    roles:
      - role: "` + rsApply + `"
        conditions: {}
`, false, "conditions"},
		{"empty session_policy", `    roles:
      - role: "` + rsApply + `"
        session_policy: ""
`, false, "session_policy must not be empty"},
		{"malformed session_policy", `    roles:
      - role: "` + rsApply + `"
        session_policy: '{"Version":"2012-10-17"'
`, false, "session_policy is not a valid JSON object"},
		{"non-object session_policy", `    roles:
      - role: "` + rsApply + `"
        session_policy: '[]'
`, false, "session_policy is not a valid JSON object"},
		{"null session_policy", `    roles:
      - role: "` + rsApply + `"
        session_policy: 'null'
`, false, "session_policy is not a valid JSON object"},
		{"malformed entry session_policy", `    session_policy: 'not json'
    roles:
      - "` + rsApply + `"
`, false, "session_policy is not a valid JSON object"},
		{"empty session_policy_file", `    roles:
      - role: "` + rsApply + `"
        session_policy_file: ""
`, false, "session_policy_file must not be empty"},
		{"space session_policy", `    roles:
      - role: "` + rsApply + `"
        session_policy: " "
`, false, "session_policy must not be empty"},
		{"tab session_policy", `    roles:
      - role: "` + rsApply + `"
        session_policy: "\t"
`, false, "session_policy must not be empty"},
		{"newline session_policy", `    roles:
      - role: "` + rsApply + `"
        session_policy: "\n"
`, false, "session_policy must not be empty"},
		{"space session_policy_file", `    roles:
      - role: "` + rsApply + `"
        session_policy_file: " "
`, false, "session_policy_file must not be empty"},
		{"tab session_policy_file", `    roles:
      - role: "` + rsApply + `"
        session_policy_file: "\t"
`, false, "session_policy_file must not be empty"},
		{"newline session_policy_file", `    roles:
      - role: "` + rsApply + `"
        session_policy_file: "\n"
`, false, "session_policy_file must not be empty"},
		{"empty role_session_name", `    roles:
      - role: "` + rsApply + `"
        role_session_name: ""
`, false, "role_session_name must not be empty"},
		{"empty session_tags", `    roles:
      - role: "` + rsApply + `"
        session_tags: {}
`, false, "session_tags must not be empty"},
		{"zero duration", `    roles:
      - role: "` + rsApply + `"
        max_session_duration: 0
`, false, "max_session_duration must not be 0"},
		{"null key", `    roles:
      - role: "` + rsApply + `"
        session_policy:
`, false, "present but empty"},
		{"duplicate override role", `    roles:
      - "` + rsApply + `"
      - role: "` + rsApply + `"
        max_session_duration: 30m
`, false, "more than once"},
		{"override role inside overlapping set", `    roles:
      - "@pair"
      - role: "` + rsApply + `"
        max_session_duration: 30m
`, false, "more than once"},
		{"duplicate override role differing in case", `    roles:
      - "arn:aws:iam::111122223333:role/apply"
      - role: "` + rsApply + `"
        max_session_duration: 30m
`, false, "more than once"},
		{"duplicate override role differing in path", `    roles:
      - "arn:aws:iam::111122223333:role/ci/Apply"
      - role: "` + rsApply + `"
        max_session_duration: 30m
`, false, "more than once"},
		{"override error names the role", `    roles:
      - "` + rsAudit + `"
      - role: "` + rsApply + `"
        role_session_name: "a/b"
`, false, "role " + rsApply + ": role_session_name"},
		{"set override error names the set", `    roles:
      - role: "@pair"
        role_session_name: "a/b"
`, false, "role @pair: role_session_name"},
		{"entry-level error on a single role names no role", `    role_session_name: "a/b"
    roles:
      - "` + rsApply + `"
`, false, "(acme/app): role_session_name"},
		{"entry conditions no role inherits", `    conditions:
      ref: "refs/heads/main"
    roles:
      - role: "` + rsApply + `"
        conditions:
          ref: "refs/heads/dev"
`, false, "no role inherits"},
		{"entry policy no role inherits", `    session_policy: '{"Version":"2012-10-17","Statement":[]}'
    roles:
      - role: "` + rsApply + `"
        session_policy: '{"Version":"2012-10-17","Statement":[]}'
`, false, "no role inherits"},
		{"entry name no role inherits", `    role_session_name: "ent"
    roles:
      - role: "` + rsApply + `"
        role_session_name: "own"
`, false, "no role inherits"},
		{"entry duration no role inherits", `    max_session_duration: 30m
    roles:
      - role: "` + rsApply + `"
        max_session_duration: 15m
`, false, "no role inherits"},
		{"entry idp_token no role inherits", `    idp_token: true
    roles:
      - role: "` + rsApply + `"
        idp_token: false
`, true, "no role inherits"},
		{"entry tags no role inherits", `    session_tags:
      a: "actor"
    roles:
      - role: "` + rsApply + `"
        session_tags:
          b: "actor"
`, false, "no role inherits"},
		{"idp_token false over 1h", `    max_session_duration: 2h
    idp_token: true
    roles:
      - "` + rsAudit + `"
      - role: "` + rsApply + `"
        idp_token: false
`, true, "idp_token: false"},
		{"policy and file after overlay", `    session_policy: '{"Version":"2012-10-17","Statement":[]}'
    roles:
      - "` + rsAudit + `"
      - role: "` + rsApply + `"
        session_policy: '{"Version":"2012-10-17","Statement":[]}'
        session_policy_file: "p.json"
`, false, "session_policy"},
		{"bad session name on role", `    roles:
      - role: "` + rsApply + `"
        role_session_name: "bad name!"
`, false, "role_session_name"},
		{"allow_session_name with entry name", `    roles:
      - role: "` + rsApply + `"
        allow_session_name: true
        role_session_name: "fixed"
`, false, "allow_session_name"},
		{"zero session_duration", `    roles:
      - role: "` + rsApply + `"
        session_duration: 0
`, false, "session_duration must not be 0"},
		{"session_duration over default limit", `    session_duration: 2h
    roles:
      - "` + rsApply + `"
`, true, "session_duration 2h0m0s exceeds max_session_duration 1h0m0s (default)"},
		{"session_duration error names the role", `    roles:
      - "` + rsAudit + `"
      - role: "` + rsApply + `"
        session_duration: 2h
`, true, "role " + rsApply + ": session_duration 2h0m0s exceeds"},
		{"role session_duration over inherited limit", `    max_session_duration: 2h
    roles:
      - role: "` + rsApply + `"
        session_duration: 3h
`, true, "exceeds max_session_duration"},
		{"role limit drops below inherited session_duration", `    max_session_duration: 3h
    session_duration: 2h
    roles:
      - "` + rsAudit + `"
      - role: "` + rsApply + `"
        max_session_duration: 1h
`, true, "exceeds max_session_duration"},
		{"session_duration out of bounds", `    roles:
      - role: "` + rsApply + `"
        session_duration: 1m
`, false, "session_duration"},
		{"entry session_duration no role inherits", `    max_session_duration: 30m
    session_duration: 20m
    roles:
      - role: "` + rsApply + `"
        session_duration: 25m
`, false, "no role inherits"},
		{"duration out of bounds", `    roles:
      - role: "` + rsApply + `"
        max_session_duration: 1m
`, false, "max_session_duration"},
		{"subject on role", `    roles:
      - role: "` + rsApply + `"
        subject: "other/repo"
`, false, "unknown key"},
		{"issuer on role", `    roles:
      - role: "` + rsApply + `"
        issuer: "` + vIss + `"
`, false, "unknown key"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := rsLoad(t, rsMapping(tc.entry), tc.idp)
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.wantErr)
		})
	}
}

func TestRoleEntryHookReportsFirstEmptyKeyInOrder(t *testing.T) {
	data := map[string]any{"role": "x", "session_policy": nil, "idp_token": nil, "conditions": nil, "max_session_duration": nil}
	for range 50 {
		_, err := roleEntryHookFunc()(reflect.TypeOf(data), roleEntryType, data)
		require.EqualError(t, err, `role setting "conditions" is present but empty`)
	}
}

func TestScalarRolesSplitOnComma(t *testing.T) {
	cfg, err := rsLoad(t, rsMapping(`    roles: "`+rsAudit+`,`+rsApply+`"
`), false)
	require.NoError(t, err)
	for _, role := range []string{rsAudit, rsApply} {
		assert.Contains(t, cfg.Authorize(vIss, "acme/app", role, nil).Roles, role)
	}
}

func TestRoleSetBlockAppliesToEveryMember(t *testing.T) {
	for _, set := range []string{"@pair", "@dup"} {
		doc := `    roles:
      - role: "` + set + `"
        conditions:
          ref: "refs/heads/main"
        max_session_duration: 30m
`
		cfg, err := rsLoad(t, rsMapping(doc), false)
		require.NoError(t, err, set)
		for _, role := range []string{rsPlan, rsApply} {
			t.Run(set+"/"+role, func(t *testing.T) {
				d := cfg.Authorize(vIss, "acme/app", role, map[string]any{"ref": "refs/heads/main"})
				require.True(t, d.Matched)
				assert.Equal(t, 30*time.Minute, d.MaxSessionDuration())
				assert.NotContains(t, cfg.Authorize(vIss, "acme/app", role, map[string]any{"ref": "refs/heads/dev"}).Roles, role)
			})
		}
	}
}

func TestRoleEntryWarnings(t *testing.T) {
	tests := []struct {
		name     string
		entry    string
		wantCode string
		wantRole string
	}{
		{"unconditional beside conditioned", `    roles:
      - "` + rsAudit + `"
      - role: "` + rsApply + `"
        conditions:
          ref: "refs/heads/main"
`, "unconditional_role_beside_conditioned", rsAudit},
		{"unconditional role with other overrides beside conditioned", `    roles:
      - role: "` + rsAudit + `"
        role_session_name: "audit"
      - role: "` + rsApply + `"
        conditions:
          ref: "refs/heads/main"
`, "unconditional_role_beside_conditioned", rsAudit},
		{"entry conditions cover plain role", `    conditions:
      event_name: "push"
    roles:
      - "` + rsAudit + `"
      - role: "` + rsApply + `"
        conditions:
          ref: "refs/heads/main"
`, "", ""},
		{"no role conditions at all", `    roles:
      - "` + rsAudit + `"
      - role: "` + rsApply + `"
        max_session_duration: 30m
`, "", ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			logs := captureWarnings(t, func() {
				v := viper.New()
				v.SetConfigType("yaml")
				require.NoError(t, v.ReadConfig(strings.NewReader(rsHeader+rsMapping(tc.entry))))
				var c Config
				require.NoError(t, v.Unmarshal(&c, decoderOptions(nil)...))
				require.NoError(t, c.Validate())
			})
			const code = "unconditional_role_beside_conditioned"
			assert.Equal(t, code == tc.wantCode, hasWarningCode(t, logs, code))
			if tc.wantCode == "" {
				return
			}
			var found bool
			for _, w := range parseWarnLines(t, logs) {
				if w.Warning == tc.wantCode {
					found = true
					assert.Equal(t, tc.wantRole, w.Role)
				}
			}
			assert.True(t, found)
		})
	}
}

func TestShadowedRoleGrantWarnings(t *testing.T) {
	grant := func(subject, settings string) string {
		if settings == "" {
			return "  - subject: \"" + subject + "\"\n    roles: [\"" + rsAudit + "\"]\n"
		}
		return "  - subject: \"" + subject + "\"\n    roles:\n      - role: \"" + rsAudit + "\"\n        " + settings + "\n"
	}
	const (
		max30  = "max_session_duration: 30m"
		max45  = "max_session_duration: 45m"
		policy = `session_policy: '{"Version":"2012-10-17","Statement":[]}'`
	)
	entry := func(subject string, scoped bool) string {
		out := "  - subject: " + subject + "\n"
		if scoped {
			out += "    " + policy + "\n"
		}
		return out + "    roles: [\"" + rsAudit + "\"]\n"
	}
	pattern := func(subject, settings string) string {
		out := "  - subject: \"" + subject + "\"\n    roles:\n      - role_pattern: 'arn:aws:iam::\\d{12}:role/Aud.+'\n"
		if settings != "" {
			out += "        " + settings + "\n"
		}
		return out
	}
	inAccount := func(subject, account, settings string) string {
		return pattern(subject, "allowed_accounts: [\""+account+"\"]\n        "+settings)
	}
	const shadowed, unscoped = "role_override_shadowed", "unscoped_mapping_outranks_scoped"
	tests := []struct {
		name     string
		mappings string
		want     []string
	}{
		{"exact grant outranks a later pattern's role object", grant("acme/app", "") + grant("acme/.*", max30), []string{shadowed}},
		{"identically scoped overlapping entries", entry(`"acme/.*"`, true) + entry(`"acme/app"`, true), nil},
		{"overlapping subjects of one scoped entry", entry(`["acme/.*", "acme/app"]`, true), nil},
		{"plain grant outranks role object", grant("acme/.*", "") + grant("acme/app", max30), []string{shadowed}},
		{"role object first", grant("acme/app", max30) + grant("acme/.*", ""), nil},
		{"identical role objects", grant("acme/.*", max30) + grant("acme/app", max30), nil},
		{"role object outranks a different role object", grant("acme/.*", max30) + grant("acme/app", max45), []string{shadowed}},
		{"distinct literal subjects", grant("acme/api", "") + grant("acme/app", max30), nil},
		{"plain grant of the name in another account", strings.Replace(grant("acme/.*", ""), "111122223333", "444455556666", 1) + grant("acme/app", max30), nil},
		{"plain grant of the name in another partition", strings.Replace(grant("acme/.*", ""), "arn:aws:", "arn:aws-cn:", 1) + grant("acme/app", max30), nil},
		{"pattern limited to another account", inAccount("acme/.*", "444455556666", "") + grant("acme/app", max30), nil},
		{"pattern in another partition", strings.Replace(pattern("acme/.*", ""), "arn:aws:", "arn:aws-cn:", 1) + grant("acme/app", max30), nil},
		{"overlapping grant behind a disjoint one", grant("acme/api", "") + grant("acme/.*", "") + grant("acme/app", max30), []string{shadowed}},
		{"same-settings literal first hides a broad plain grant's role-object outranker", grant("acme/app", max30) + grant("acme/.*", "") + grant("acme/.*", max30), []string{shadowed}},
		{"unconditional same-subject grant covers a later differing grant", grant("acme/.*", max30) + grant("acme/.*", "") + grant("acme/.*", max30), nil},
		{"unscoped grant outranks scoped", grant("acme/.*", "") + grant("acme/app", policy), []string{shadowed, unscoped}},
		{"unscoped grant outranks scoped on each shared role", "  - subject: \"acme/.*\"\n    roles: [\"" + rsAudit + "\", \"" + rsPlan + "\"]\n" +
			"  - subject: \"acme/app\"\n    " + policy + "\n    roles: [\"" + rsAudit + "\", \"" + rsPlan + "\"]\n", []string{unscoped, unscoped}},
		{"unscoped distinct literal", grant("acme/api", "") + grant("acme/app", policy), nil},
		{"unscoped pattern grant outranks scoped literal", pattern("acme/.*", "") + grant("acme/app", policy), []string{shadowed, unscoped}},
		{"literal grant outranks a later pattern role object", grant("acme/app", "") + pattern("acme/.*", max30), []string{shadowed}},
		{"unscoped literal under another path outranks a scoped pattern", strings.Replace(grant("acme/.*", ""), "role/Audit", "role/ci/Audit", 1) + pattern("acme/app", policy), []string{shadowed, unscoped}},
		{"literal under another path outranks a pattern role object", strings.Replace(grant("acme/app", ""), "role/Audit", "role/ci/Audit", 1) + pattern("acme/.*", max30), []string{shadowed}},
		{"same pattern unscoped first", pattern("acme/.*", "") + pattern("acme/app", policy), []string{shadowed, unscoped}},
		{"same pattern with disjoint allowed_accounts", inAccount("acme/.*", "111111111111", "") + inAccount("acme/.*", "222222222222", policy), nil},
		{"same pattern with the same allowed_accounts", inAccount("acme/.*", "111111111111", "") + inAccount("acme/.*", "111111111111", policy), []string{shadowed, unscoped}},
		{"same pattern with overlapping allowed_accounts", pattern("acme/.*", `allowed_accounts: ["111111111111", "222222222222"]`) + pattern("acme/.*", "allowed_accounts: [\"222222222222\", \"333333333333\"]\n        "+policy), []string{shadowed, unscoped}},
		{"unlisted pattern outranks a same pattern with allowed_accounts", pattern("acme/.*", "") + inAccount("acme/.*", "111111111111", policy), []string{shadowed, unscoped}},
		{"pattern with allowed_accounts outranks a same unlisted pattern", inAccount("acme/.*", "111111111111", "") + pattern("acme/.*", policy), []string{shadowed, unscoped}},
		{"pattern grant on a disjoint subject", pattern("other/.*", "") + grant("acme/app", policy), nil},
		{"literal outside an earlier pattern", grant("other/.*", "") + grant("acme/app", max30), nil},
		{"unconditional matching pattern covers later literal grants", grant("acme/.*", max30) + grant("acme/app", "") + grant("acme/app", max30), nil},
		{"pattern not matching an earlier literal", grant("other/app", "") + grant("acme/.*", max30), nil},
		{"literal behind a non-matching then a matching pattern", grant("other/.*", "") + grant("acme/.*", "") + grant("acme/app", max30), []string{shadowed}},
		{"shadowed scoped grant behind a disjoint scoped one", grant("acme/app", "") + grant("acme/api", policy) + grant("acme/app", policy), []string{shadowed, unscoped}},
		{"unscoped grant behind a narrower scoped one", entry(`"acme/app"`, true) + entry(`"acme/.*"`, false) + entry(`"acme/.*"`, true), []string{unscoped}},
		{"unscoped grant behind a conditioned scoped one", entry("\"acme/.*\"\n    conditions: {ref: \"main\"}", true) + entry(`"acme/.*"`, false) + entry(`"acme/.*"`, true), []string{unscoped}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			logs := captureWarnings(t, func() {
				v := viper.New()
				v.SetConfigType("yaml")
				require.NoError(t, v.ReadConfig(strings.NewReader(rsHeader+"role_mappings:\n"+tc.mappings)))
				var c Config
				require.NoError(t, v.Unmarshal(&c, decoderOptions(nil)...))
				require.NoError(t, c.Validate())
			})
			for _, code := range []string{shadowed, unscoped} {
				want := len(slices.DeleteFunc(slices.Clone(tc.want), func(c string) bool { return c != code }))
				assert.Equal(t, want, countWarningCode(t, logs, code), code)
			}
		})
	}
}

func TestRoleARNAliasWarning(t *testing.T) {
	const issB = "https://iss.example/b"
	header := strings.Replace(rsHeader, "default_issuer:", `  - issuer: "`+issB+`"
    provider: "generic"
    audiences: ["aud"]
    claim_mappings: {subject: "sub"}
default_issuer:`, 1)
	grant := func(subject, role, issuer string) string {
		out := "  - subject: \"" + subject + "\"\n    roles: [\"" + role + "\"]\n"
		if issuer != "" {
			out += "    issuer: \"" + issuer + "\"\n"
		}
		return out
	}
	patternGrant := func(subject, pattern string) string {
		return "  - subject: \"" + subject + "\"\n    roles:\n      - role_pattern: '" + pattern + "'\n"
	}
	tests := []struct {
		name     string
		mappings string
		want     bool
	}{
		{"same spelling twice", grant("acme/a", rsAudit, "") + grant("acme/b", rsAudit, ""), false},
		{"path variant", grant("acme/a", rsAudit, "") + grant("acme/b", "arn:aws:iam::111122223333:role/ci/Audit", ""), true},
		{"case variant", grant("acme/a", rsAudit, "") + grant("acme/b", "arn:aws:iam::111122223333:role/audit", ""), true},
		{"same name in another account", grant("acme/a", rsAudit, "") + grant("acme/b", "arn:aws:iam::444455556666:role/Audit", ""), false},
		{"same name and account in another partition", grant("acme/a", rsAudit, "") + grant("acme/b", "arn:aws-cn:iam::111122223333:role/Audit", ""), false},
		{"pattern covering the name in another partition", grant("acme/a", rsAudit, "") + patternGrant("acme/b", `arn:aws-cn:iam::111122223333:role/ci/Aud.+`), false},
		{"pattern covering the name in another account", grant("acme/a", rsAudit, "") + patternGrant("acme/b", `arn:aws:iam::444455556666:role/ci/Aud.+`), false},
		{"path variant under another issuer", grant("acme/a", rsAudit, "") + grant("acme/b", "arn:aws:iam::111122223333:role/ci/Audit", issB), false},
		{"pattern covering the name under another path", grant("acme/a", rsAudit, "") + patternGrant("acme/b", `arn:aws:iam::111122223333:role/ci/Aud.+`), true},
		{"pattern whose path regex also matches the literal's path", grant("acme/a", "arn:aws:iam::111122223333:role/ci/Audit", "") + patternGrant("acme/b", `arn:aws:iam::111122223333:role/(ci|cd)/Aud.+`), true},
		{"alternation pattern covering the name under another path", grant("acme/a", rsAudit, "") + patternGrant("acme/b", `arn:aws:iam::111122223333:role/ci/(Aud|Rev).+`), true},
		{"pattern matching the literal", grant("acme/a", rsAudit, "") + patternGrant("acme/b", `arn:aws:iam::111122223333:role/Aud.+`), false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			logs := captureWarnings(t, func() {
				v := viper.New()
				v.SetConfigType("yaml")
				require.NoError(t, v.ReadConfig(strings.NewReader(header+"role_mappings:\n"+tc.mappings)))
				var c Config
				require.NoError(t, v.Unmarshal(&c, decoderOptions(nil)...))
				require.NoError(t, c.Validate())
			})
			assert.Equal(t, tc.want, hasWarningCode(t, logs, "role_arn_alias"))
		})
	}
}

func TestUnrequestableRoleWarning(t *testing.T) {
	for _, tc := range []struct {
		role string
		want bool
	}{
		{rsAudit, false},
		{"arn:aws-us-gov:iam::111122223333:role/ci/Audit", false},
		{"arn:aws:iam::11112222333:role/Audit", true},
		{"arn:aws:iam::111122223333:role/" + strings.Repeat("a", 65), true},
		{"arn:aws:iam::111122223333:role/Au dit", true},
		{"arn:aws:iam:us-east-1:111122223333:role/Audit", true},
		{"arn:aws-iso-b:iam::111122223333:role/Audit", false},
		{"arn:aws-iso-z:iam::111122223333:role/Audit", true},
	} {
		t.Run(tc.role, func(t *testing.T) {
			logs := captureWarnings(t, func() {
				_, err := rsLoad(t, rsMapping(`    roles: ["`+tc.role+`"]
`), false)
				require.NoError(t, err)
			})
			assert.Equal(t, tc.want, hasWarningCode(t, logs, "role_unrequestable"))
		})
	}
}

func TestOverrideRoleLoadsBesideSameNameElsewhere(t *testing.T) {
	for _, other := range []string{"arn:aws:iam::444455556666:role/Apply", "arn:aws-cn:iam::111122223333:role/Apply"} {
		t.Run(other, func(t *testing.T) {
			_, err := rsLoad(t, rsMapping(`    roles:
      - "`+other+`"
      - role: "`+rsApply+`"
        max_session_duration: 30m
`), false)
			require.NoError(t, err)
		})
	}
}

func TestMappedRoleNeverTagAuthorized(t *testing.T) {
	cfg, err := rsLoad(t, rsMapping(`    roles: ["`+rsApply+`"]
`), false)
	require.NoError(t, err)
	cfg.TagAuth = &TagAuth{Enabled: true}
	for _, tc := range []struct {
		role string
		want bool
	}{
		{rsApply, false},
		{"arn:aws:iam::111122223333:role/ci/apply", false},
		{"arn:aws-cn:iam::111122223333:role/Apply", false},
		{"arn:aws:iam::444455556666:role/Apply", true},
		{"arn:aws-bogus:iam::444455556666:role/Apply", false},
	} {
		t.Run(tc.role, func(t *testing.T) {
			assert.Equal(t, tc.want, cfg.TagAuthMayGrant(tc.role))
		})
	}
}

func TestSameRoleNameElsewhereKeepsItsOwnScoping(t *testing.T) {
	const (
		cnAudit    = "arn:aws-cn:iam::111122223333:role/Audit"
		otherAudit = "arn:aws:iam::444455556666:role/Audit"
	)
	for _, tc := range []struct {
		name, mappings string
	}{
		{"scoped literal first", `  - subject: "acme/app"
    session_policy: '{"Version":"2012-10-17","Statement":[]}'
    roles: ["` + rsAudit + `"]
  - subject: "acme/.*"
    roles: ["` + cnAudit + `", "` + otherAudit + `"]
`},
		{"plain literals first", `  - subject: "acme/.*"
    roles: ["` + cnAudit + `", "` + otherAudit + `"]
  - subject: "acme/app"
    session_policy: '{"Version":"2012-10-17","Statement":[]}'
    roles: ["` + rsAudit + `"]
`},
		{"plain patterns elsewhere", `  - subject: "acme/app"
    session_policy: '{"Version":"2012-10-17","Statement":[]}'
    roles: ["` + rsAudit + `"]
  - subject: "acme/.*"
    roles:
      - role_pattern: 'arn:aws-cn:iam::111122223333:role/Aud.+'
      - role_pattern: 'arn:aws:iam::\d{12}:role/Aud.+'
        allowed_accounts: ["444455556666"]
`},
		{"plain patterns elsewhere first", `  - subject: "acme/.*"
    roles:
      - role_pattern: 'arn:aws-cn:iam::111122223333:role/Aud.+'
      - role_pattern: 'arn:aws:iam::\d{12}:role/Aud.+'
        allowed_accounts: ["444455556666"]
  - subject: "acme/app"
    session_policy: '{"Version":"2012-10-17","Statement":[]}'
    roles: ["` + rsAudit + `"]
`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v := viper.New()
			v.SetConfigType("yaml")
			require.NoError(t, v.ReadConfig(strings.NewReader(rsHeader+"role_mappings:\n"+tc.mappings)))
			var c Config
			require.NoError(t, v.Unmarshal(&c, decoderOptions(nil)...))
			require.NoError(t, c.Validate())
			for role, scoped := range map[string]bool{rsAudit: true, cnAudit: false, otherAudit: false} {
				d := c.Authorize(vIss, "acme/app", role, nil)
				require.True(t, d.Allows(), role)
				policy, _ := d.SessionPolicy()
				assert.Equal(t, scoped, policy != nil, role)
			}
		})
	}
}

func TestScopedPairDoesNotHideUnscopedOutranker(t *testing.T) {
	const policy = `session_policy: '{"Version":"2012-10-17","Statement":[]}'`
	entry := func(subject string, scoped bool) string {
		out := "  - subject: " + subject + "\n"
		if scoped {
			out += "    " + policy + "\n"
		}
		return out + "    roles: [\"" + rsAudit + "\"]\n"
	}
	logs := captureWarnings(t, func() {
		v := viper.New()
		v.SetConfigType("yaml")
		doc := rsHeader + "role_mappings:\n" + entry("acme/app", true) + entry("acme/app", true) + entry("acme/x", false) + entry("acme/x", true)
		require.NoError(t, v.ReadConfig(strings.NewReader(doc)))
		var c Config
		require.NoError(t, v.Unmarshal(&c, decoderOptions(nil)...))
		require.NoError(t, c.Validate())
	})
	var winners []string
	for _, w := range parseWarnLines(t, logs) {
		if w.Warning == "unscoped_mapping_outranks_scoped" {
			winners = append(winners, w.Winning)
		}
	}
	assert.Equal(t, []string{"acme/x"}, winners)
}

func TestImplicitIssuerCountIsPerSubjectNotPerRoleObject(t *testing.T) {
	doc := `
issuers:
  - issuer: "` + vIss + `"
    provider: "generic"
    audiences: ["aud"]
    claim_mappings: {subject: "sub"}
  - issuer: "https://iss.example/b"
    provider: "generic"
    audiences: ["aud"]
    claim_mappings: {subject: "sub"}
default_issuer: "` + vIss + `"
role_session_name: "test"
role_mappings:
  - subject: ["acme/a", "acme/b"]
    roles:
      - "` + rsAudit + `"
      - {role: "` + rsApply + `", max_session_duration: 30m}
      - {role: "` + rsPlan + `", max_session_duration: 20m}
`
	logs := captureWarnings(t, func() {
		v := viper.New()
		v.SetConfigType("yaml")
		require.NoError(t, v.ReadConfig(strings.NewReader(doc)))
		var c Config
		require.NoError(t, v.Unmarshal(&c, decoderOptions(nil)...))
		require.NoError(t, c.Validate())
	})
	var counts []int
	for _, w := range parseWarnLines(t, logs) {
		if w.Warning == "mappings_bound_to_default_issuer" {
			counts = append(counts, w.Count)
		}
	}
	assert.Equal(t, []int{2}, counts)
}

func TestSameRoleSettingsCoversEveryGroup(t *testing.T) {
	str, yes, d := "x", true, time.Hour
	fixtures := []RoleEntry{
		{SessionPolicy: &str},
		{RoleSessionName: &str},
		{MaxSessionDuration: &d},
		{SessionDuration: &d},
		{IDPToken: &yes},
		{SessionTags: map[string]string{"k": "v"}},
	}
	require.Len(t, fixtures, int(groupCount)-1, "add a fixture for the new override group")
	var base RoleMapping
	for _, e := range fixtures {
		g := e.overrides()
		got := e.overlay(base)
		assert.False(t, sameRoleSettings(&base, &got), "group %v", g)
	}
}

func TestIdPOnlyRejectsExplicitIdPTokenFalse(t *testing.T) {
	const falseRole = `    roles:
      - "` + rsAudit + `"
      - role: "` + rsApply + `"
        idp_token: false
`
	const trueRole = `    roles:
      - role: "` + rsApply + `"
        idp_token: true
`
	const plainRole = `    roles: ["` + rsAudit + `"]
`
	tests := []struct {
		name     string
		entry    string
		only     bool
		disabled bool
		wantErr  string
	}{
		{"idp_token false with only", falseRole, true, false, "idp.only"},
		{"idp_token false without only", falseRole, false, false, ""},
		{"idp_token true with only", trueRole, true, false, ""},
		{"only with idp disabled", plainRole, true, true, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			idp := validIdP()
			idp.Only, idp.Enabled = tc.only, !tc.disabled
			_, err := rsLoadIdP(t, rsMapping(tc.entry), idp)
			if tc.wantErr == "" {
				require.NoError(t, err)
				return
			}
			require.ErrorContains(t, err, tc.wantErr)
		})
	}
}

func TestRoleGroupWarnsOncePerRoleNotPerSubject(t *testing.T) {
	var c *Config
	logs := captureWarnings(t, func() {
		var err error
		c, err = rsLoad(t, `role_groups:
  - subjects: ["repo:o/a:ref:refs/heads/main", "repo:o/b:ref:refs/heads/main", "repo:o/c:ref:refs/heads/main"]
    defaults:
      roles:
        - "`+rsAudit+`"
        - role: "`+rsApply+`"
          conditions:
            ref: "refs/heads/main"
`, false)
		require.NoError(t, err)
	})
	assert.Equal(t, 1, strings.Count(logs, "unconditional_role_beside_conditioned"))
	assert.Len(t, c.effective, 6)
}

func TestInheritedConditionTypoWarnsOncePerSubject(t *testing.T) {
	const ghIss = "https://token.actions.githubusercontent.com"
	for _, tc := range []struct {
		name, claim, roles string
		want               int
	}{
		{"known-claim tags do not split the warning", "evnet_name", `
      - "` + rsAudit + `"
      - role: "` + rsApply + `"
        role_session_name: "apply"
        session_tags: {repo: "repository"}
      - role: "` + rsPlan + `"
        session_tags: {owner: "repository_owner"}
`, 1},
		{"tag naming the claim silences only its own role", "team_slug", `
      - role: "` + rsApply + `"
        session_tags: {team: "team_slug"}
      - role: "` + rsPlan + `"
        role_session_name: "plan"
`, 1},
		{"unknown-claim tags the condition does not name do not split the warning", "evnet_name", `
      - role: "` + rsApply + `"
        session_tags: {one: "custom_one"}
      - role: "` + rsPlan + `"
        session_tags: {two: "custom_two"}
`, 1},
		{"check_run_id is a GitHub claim", "check_run_id", `
      - "` + rsAudit + `"
`, 0},
		{"environment_node_id is a GitHub claim", "environment_node_id", `
      - "` + rsAudit + `"
`, 0},
		{"repo_property_ custom properties are GitHub claims", "repo_property_business_unit", `
      - "` + rsAudit + `"
`, 0},
		{"bare repo_property_ prefix is not a claim", "repo_property_", `
      - "` + rsAudit + `"
`, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc := `
issuers:
  - issuer: "` + ghIss + `"
    provider: "github"
    audiences: ["sts.amazonaws.com"]
default_issuer: "` + ghIss + `"
role_session_name: "test"
role_mappings:
  - subject: "repo:o/r:ref:refs/heads/main"
    conditions:
      claims:
        ` + tc.claim + `: "push"
    roles:` + tc.roles
			logs := captureWarnings(t, func() {
				v := viper.New()
				v.SetConfigType("yaml")
				require.NoError(t, v.ReadConfig(strings.NewReader(doc)))
				var c Config
				require.NoError(t, v.Unmarshal(&c, decoderOptions(nil)...))
				require.NoError(t, c.Validate())
			})
			assert.Equal(t, tc.want, strings.Count(logs, "condition_unknown_claim"))
		})
	}
}

func TestRoleARNAliasMessageNamesTheCause(t *testing.T) {
	const literalAlias = "each spelling is a separate grant"
	const patternAlias = "a matching role_pattern makes the earliest grant decide"
	tests := []struct {
		name     string
		mappings string
		want     string
		notWant  string
	}{
		{"literal spellings only", "role_mappings:\n  - subject: \"acme/a\"\n    roles: [\"" + rsAudit + "\"]\n  - subject: \"acme/b\"\n    roles: [\"arn:aws:iam::111122223333:role/audit\"]\n", literalAlias, patternAlias},
		{"pattern among the spellings", "role_mappings:\n  - subject: \"acme/a\"\n    roles: [\"" + rsAudit + "\"]\n  - subject: \"acme/b\"\n    roles:\n      - role_pattern: 'arn:aws:iam::111122223333:role/ci/Aud.+'\n", patternAlias, literalAlias},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			logs := captureWarnings(t, func() {
				_, err := rsLoad(t, tc.mappings, false)
				require.NoError(t, err)
			})
			assert.Contains(t, logs, tc.want)
			assert.NotContains(t, logs, tc.notWant)
		})
	}
}

func TestMappedUnparseableRoleNeverTagAuthorized(t *testing.T) {
	cfg, err := rsLoad(t, rsMapping(`    roles: ["arn:aws:iam::111122223333:role/my team/app"]
`), false)
	require.NoError(t, err)
	cfg.TagAuth = &TagAuth{Enabled: true}
	assert.False(t, cfg.TagAuthMayGrant("arn:aws:iam::111122223333:role/app"))
	assert.True(t, cfg.TagAuthMayGrant("arn:aws:iam::444455556666:role/app"))
}
