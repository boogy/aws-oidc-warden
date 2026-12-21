package config

import (
	"bytes"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/go-viper/mapstructure/v2"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

const decodeEveryField = `
role_mappings:
  - subject: ["repo:o/a:ref:refs/heads/main", "repo:o/b:.*"]
    issuer: https://token.actions.githubusercontent.com
    session_policy: '{"Version":"2012-10-17"}'
    session_policy_file: policy.json
    roles:
      - arn:aws:iam::111122223333:role/plain
      - role: arn:aws:iam::111122223333:role/obj
        conditions: {ref: refs/heads/main}
        session_policy: p
        session_policy_file: f.json
        role_session_name: n
        allow_session_name: false
        idp_token: true
        max_session_duration: 2h
        session_duration: 30m
        session_tags: {Team: x}
      - role_pattern: "arn:aws:iam::111122223333:role/deploy-.*"
        allowed_accounts: ["111122223333"]
    conditions:
      ref: refs/heads/main
      ref_type: [branch]
      event_name: push
      workflow_ref: o/a/.github/workflows/ci.yml@.*
      actor: octocat
      runner_environment: github-hosted
      environment: prod
      repository_owner: o
      claims: {job_workflow_ref: x, "custom.claim": [a, b]}
      all_of: [{ref: a}]
      any_of: [{actor: b}, {event_name: c}]
      none_of: [{environment: dev}]
    role_session_name: rsn
    allow_session_name: true
    idp_token: true
    max_session_duration: 1h
    session_duration: 15m
    session_tags: {CostCenter: "42", team.name: core}
role_groups:
  - issuer: https://token.actions.githubusercontent.com
    subjects: ["repo:o/c:.*", "repo:o/d:.*"]
    defaults:
      roles: [arn:aws:iam::111122223333:role/g]
      conditions: {ref: refs/heads/main}
      session_policy: p
      session_policy_file: f.json
      role_session_name: g
      allow_session_name: true
      session_tags: {a: b}
      idp_token: true
      max_session_duration: 3h
      session_duration: 10m
`

// slowUnmarshal is the decode every load ran before the fast path.
func slowUnmarshal(v *viper.Viper, out any, md *mapstructure.Metadata) error {
	cfg := &mapstructure.DecoderConfig{WeaklyTypedInput: true, Result: out}
	for _, opt := range decoderOptions(md) {
		opt(cfg)
	}
	dec, err := mapstructure.NewDecoder(cfg)
	if err != nil {
		return err
	}
	return dec.Decode(allSettings(v))
}

func readViper(t testing.TB, doc string) *viper.Viper {
	t.Helper()
	v := viper.New()
	v.SetConfigType("yaml")
	require.NoError(t, v.ReadConfig(bytes.NewReader([]byte(doc))))
	return v
}

// requireDecodeParity asserts unmarshal and slowUnmarshal agree on doc and reports whether the fast path decoded it.
func requireDecodeParity(t testing.TB, v *viper.Viper) bool {
	t.Helper()
	var slow, fast Config
	var smd, fmd mapstructure.Metadata
	serr := slowUnmarshal(v, &slow, &smd)
	ferr := unmarshal(v, &fast, &fast.RoleMappings, &fast.RoleGroups, &fmd)
	require.ElementsMatch(t, strings.Split(fmt.Sprint(serr), "\n"), strings.Split(fmt.Sprint(ferr), "\n"))
	require.ElementsMatch(t, smd.Unused, fmd.Unused)
	if serr == nil {
		require.True(t, reflect.DeepEqual(slow, fast), "fast decode differs:\nslow %#v\nfast %#v", slow, fast)
	}
	_, _, ok := fastRoles(allSettings(v))
	return ok
}

func TestDecodeParity(t *testing.T) {
	for _, tc := range []struct {
		name string
		doc  string
		fast bool
	}{
		{"every field", decodeEveryField, true},
		{"empty lists and maps", "role_mappings:\n  - subject: []\n    roles: []\n    session_tags: {}\n    conditions: {claims: {}}\nrole_groups: []\n", true},
		{"scalar subject", "role_mappings:\n  - subject: repo:o/a:.*\n    roles: [arn:aws:iam::1:role/r]\n", true},
		{"mixed-case keys", "role_mappings:\n  - Subject: repo:o/a:.*\n    Roles: [r]\n    Conditions: {Ref: main, CustomClaim: x}\n", true},
		{"no role keys", "issuers: [{url: https://i.example}]\n", true},
		{"padded literal role", "role_mappings:\n  - subject: s\n    roles: [' arn:aws:iam::1:role/r ', {role: ' arn:aws:iam::1:role/q '}]\n", true},
		{"quoted bool", "role_mappings:\n  - subject: s\n    allow_session_name: \"true\"\n", false},
		{"int bool", "role_mappings:\n  - subject: s\n    idp_token: 1\n", false},
		{"int duration", "role_mappings:\n  - subject: s\n    session_duration: 900\n", false},
		{"bad duration", "role_mappings:\n  - subject: s\n    session_duration: 9 parsecs\n", false},
		{"int pattern", "role_mappings:\n  - subject: 42\n", false},
		{"scalar roles", "role_mappings:\n  - subject: s\n    roles: \"a,b\"\n", false},
		{"scalar subjects", "role_groups:\n  - subjects: \"a,b\"\n", false},
		{"null subject", "role_mappings:\n  - subject:\n", false},
		{"null conditions", "role_mappings:\n  - subject: s\n    conditions:\n", false},
		{"empty entry session_policy", "role_mappings:\n  - subject: s\n    session_policy: \"\"\n", false},
		{"empty defaults session_policy_file", "role_groups:\n  - subjects: [s]\n    defaults: {session_policy_file: \"\"}\n", false},
		{"null role setting", "role_mappings:\n  - subject: s\n    roles: [{role: r, session_policy: }]\n", false},
		{"role object without role", "role_mappings:\n  - subject: s\n    roles: [{session_policy: p}]\n", false},
		{"int tag value", "role_mappings:\n  - subject: s\n    session_tags: {n: 1}\n", false},
		{"unknown mapping key", "role_mappings:\n  - subject: s\n    sujbect: t\n", false},
		{"unknown group key", "role_groups:\n  - subjects: [s]\n    default: {}\n", false},
		{"mapping not a map", "role_mappings: [s]\n", false},
		{"map-form mapping", "role_mappings: {subject: s, roles: [r], conditions: {ref: main}}\n", true},
		{"map-form null condition", "role_mappings: {subject: s, conditions: {ref: }}\n", false},
		{"map-form group", "role_groups: {subjects: [s], defaults: {conditions: {}}}\n", true},
		{"null mappings", "role_mappings:\n", true},
		{"role_pattern", "role_mappings:\n  - subject: s\n    roles: [{role_pattern: \"arn:aws:iam::1:role/x-.*\", allowed_accounts: []}]\n", true},
		{"padded role_pattern", "role_mappings:\n  - subject: s\n    roles: [{role_pattern: \" arn:aws:iam::1:role/x-.* \"}]\n", true},
		{"role and role_pattern", "role_mappings:\n  - subject: s\n    roles: [{role: r, role_pattern: p}]\n", false},
		{"blank role_pattern", "role_mappings:\n  - subject: s\n    roles: [{role_pattern: \" \"}]\n", false},
		{"null role_pattern", "role_mappings:\n  - subject: s\n    roles: [{role_pattern: }]\n", false},
		{"int role_pattern", "role_mappings:\n  - subject: s\n    roles: [{role_pattern: 7}]\n", false},
		{"bare-number account", "role_mappings:\n  - subject: s\n    roles: [{role_pattern: p, allowed_accounts: [111122223333]}]\n", false},
		{"scalar allowed_accounts", "role_mappings:\n  - subject: s\n    roles: [{role_pattern: p, allowed_accounts: \"1,2\"}]\n", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.fast, requireDecodeParity(t, readViper(t, tc.doc)))
		})
	}
}

// TestDecodeEveryFieldIsFast fails when a role field is added without a fast-path case or a row in decodeEveryField.
func TestDecodeEveryFieldIsFast(t *testing.T) {
	var c Config
	require.NoError(t, slowUnmarshal(readViper(t, decodeEveryField), &c, nil))
	m, g := c.RoleMappings[0], c.RoleGroups[0]
	for _, set := range [][]any{{m}, {m.Roles[1], m.Roles[2]}, {*m.Conditions}, {g}, {g.Defaults}} {
		typ := reflect.TypeOf(set[0])
		for i := range typ.NumField() {
			if f := typ.Field(i); !f.IsExported() || f.Tag.Get("mapstructure") == "-" {
				continue
			}
			require.True(t, slices.ContainsFunc(set, func(s any) bool { return !reflect.ValueOf(s).Field(i).IsZero() }),
				"%s.%s is not set by decodeEveryField", typ.Name(), typ.Field(i).Name)
		}
	}
	require.True(t, requireDecodeParity(t, readViper(t, decodeEveryField)))
}

func FuzzDecodeParity(f *testing.F) {
	f.Add(decodeEveryField)
	f.Add("role_mappings:\n  - subject: s\n    roles: [{role_pattern: \"arn:aws:iam::(1|2):role/x\", allowed_accounts: [\"1\", 2]}]\n")
	f.Add("role_mappings:\n  - subject: s\n    roles: [{role: r, idp_token: \"yes\"}]\n")
	f.Add("role_groups:\n  - subjects: [s]\n    defaults: {conditions: {any_of: [{ref: x}]}}\n")
	f.Add("role_mappings: {subject: s, roles: {role: r, conditions: }, conditions: {ref: , all_of: {}}}\n")
	f.Fuzz(func(t *testing.T, doc string) {
		v := viper.New()
		v.SetConfigType("yaml")
		if v.ReadConfig(bytes.NewReader([]byte(doc))) != nil {
			return
		}
		requireDecodeParity(t, v)
	})
}

func BenchmarkDecodeMappings(b *testing.B) {
	for _, n := range []int{1_000, 10_000} {
		v := readViper(b, decodeBenchDoc(n))
		for _, d := range []struct {
			name string
			fn   func(*Config) error
		}{
			{"mapstructure", func(c *Config) error { return slowUnmarshal(v, c, nil) }},
			{"fast", func(c *Config) error { return unmarshal(v, c, &c.RoleMappings, &c.RoleGroups, nil) }},
		} {
			b.Run(fmt.Sprintf("%s/mappings=%d", d.name, n), func(b *testing.B) {
				b.ReportAllocs()
				for b.Loop() {
					var c Config
					require.NoError(b, d.fn(&c))
				}
			})
		}
	}
}

func decodeBenchDoc(n int) string {
	var sb strings.Builder
	sb.WriteString("role_mappings:\n")
	for i := range n {
		fmt.Fprintf(&sb, `  - subject: "acme/repo%d"
    roles: ["arn:aws:iam::123456789012:role/r%d", {role: "arn:aws:iam::123456789012:role/o%d", session_duration: 30m}]
    session_policy: "{}"
    conditions:
      ref: "refs/heads/main"
      event_name: ["push", "workflow_dispatch"]
      any_of: [{actor: "release-bot"}, {repository: "acme/.*"}]
`, i, i, i)
	}
	return sb.String()
}

func TestFastRolesRejectsUnfoldedKey(t *testing.T) {
	_, _, ok := fastRoles(map[string]any{"role_mappings": []any{map[string]any{"subject": "s", "conditions": map[string]any{"Ref": "main"}}}})
	require.False(t, ok)
}

func TestEmptyEntrySessionPolicyFailsLoad(t *testing.T) {
	const mapping = "role_mappings:\n  - subject: acme/app\n    roles: [\"" + rsApply + "\"]\n"
	const group = "role_groups:\n  - subjects: [acme/app]\n    defaults:\n      roles: [\"" + rsApply + "\"]\n"
	type row struct{ name, doc, wantErr, wantFile string }
	rows := []row{
		{"absent key still loads", mapping, "", ""},
		{"mapping empty session_policy", mapping + "    session_policy: \"\"\n", "session_policy must not be empty", ""},
		{"mapping empty session_policy_file", mapping + "    session_policy_file: \"\"\n", "session_policy_file must not be empty", ""},
		{"mapping null session_policy still loads", mapping + "    session_policy:\n", "", ""},
		{"mapping null session_policy_file still loads", mapping + "    session_policy_file:\n", "", ""},
		{"mapping padded session_policy_file loads unchanged", mapping + "    session_policy_file: \" p.json \"\n", "", " p.json "},
		{"mapping padded session_policy loads", mapping + "    session_policy: \" {} \"\n", "", ""},
		{"group defaults absent key still loads", group, "", ""},
		{"group defaults empty session_policy", group + "      session_policy: \"\"\n", "session_policy must not be empty", ""},
		{"group defaults empty session_policy_file", group + "      session_policy_file: \"\"\n", "session_policy_file must not be empty", ""},
		{"group defaults null session_policy still loads", group + "      session_policy:\n", "", ""},
		{"group defaults padded session_policy_file loads unchanged", group + "      session_policy_file: \"\\tp.json\"\n", "", "\tp.json"},
	}
	for _, lvl := range []struct{ name, doc, indent string }{{"mapping", mapping, "    "}, {"group defaults", group, "      "}} {
		for _, key := range []string{"session_policy", "session_policy_file"} {
			for _, ws := range []struct{ name, yaml string }{{"space", `" "`}, {"tab", `"\t"`}, {"newline", `"\n"`}} {
				rows = append(rows, row{lvl.name + " " + ws.name + " " + key, lvl.doc + lvl.indent + key + ": " + ws.yaml + "\n", key + " must not be empty", ""})
			}
		}
	}
	for _, tc := range rows {
		for _, d := range []struct {
			name string
			fn   func(*viper.Viper, *Config) error
		}{
			{"mapstructure", func(v *viper.Viper, c *Config) error { return slowUnmarshal(v, c, nil) }},
			{"fast", func(v *viper.Viper, c *Config) error { return unmarshal(v, c, &c.RoleMappings, &c.RoleGroups, nil) }},
		} {
			t.Run(tc.name+"/"+d.name, func(t *testing.T) {
				var c Config
				err := d.fn(readViper(t, rsHeader+tc.doc), &c)
				if err == nil {
					err = c.Validate()
				}
				if tc.wantErr == "" {
					require.NoError(t, err)
					require.Equal(t, tc.wantFile, c.effective[0].SessionPolicyFile)
					return
				}
				require.ErrorContains(t, err, tc.wantErr)
			})
		}
	}
}
