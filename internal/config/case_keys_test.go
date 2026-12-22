package config

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func TestKeysDifferingOnlyInCaseFailLoad(t *testing.T) {
	const (
		base    = "issuers:\n  - issuer: https://token.actions.githubusercontent.com\n    provider: github\n    audiences: [aud]\n"
		mapping = "role_mappings:\n  - subject: org/repo\n    roles: [\"arn:aws:iam::123456789012:role/R\"]\n"
		entry   = "role_mappings:\n  - subject: org/repo\n    roles:\n      - role: arn:aws:iam::123456789012:role/R\n"
	)
	for name, tc := range map[string]struct{ body, format, at string }{
		"mapping conditions":  {mapping + "    conditions: {ref: refs/heads/main}\n    Conditions: {event_name: push}\n", "yaml", "role_mappings[0].conditions"},
		"role conditions":     {entry + "        conditions: {ref: refs/heads/main}\n        CONDITIONS: {event_name: push}\n", "yaml", "role_mappings[0].roles[0].conditions"},
		"one condition":       {mapping + "    conditions: {ref: refs/heads/main, Ref: refs/heads/dev}\n", "yaml", "role_mappings[0].conditions.ref"},
		"beside a number key": {mapping + "    conditions: {Ref: refs/heads/dev, ref: refs/heads/main, 5: x}\n", "yaml", "role_mappings[0].conditions.ref"},
		"two mixed spellings": {mapping + "    Conditions: {ref: refs/heads/main}\n    CONDITIONS: {event_name: push}\n", "yaml", "role_mappings[0].CONDITIONS"},
		"top level":           {mapping + "Role_Mappings: []\n", "yaml", "role_mappings"},
		"json": {`{"role_mappings":[{"subject":"org/repo","roles":["arn:aws:iam::123456789012:role/R"],"conditions":{"ref":"refs/heads/main"},"Conditions":{"event_name":"push"}}]}`,
			"json", "role_mappings[0].conditions"},
		"toml": {"[[role_mappings]]\nsubject = \"org/repo\"\nroles = [\"arn:aws:iam::123456789012:role/R\"]\nconditions = {ref = \"refs/heads/main\"}\nConditions = {event_name = \"push\"}\n",
			"toml", "role_mappings[0].conditions"},
	} {
		t.Run(name, func(t *testing.T) {
			check := func(err error) {
				t.Helper()
				require.ErrorContains(t, err, "are the same key")
				require.ErrorContains(t, err, `(at "`+tc.at+`")`)
			}
			_, err := parseFragment([]byte(tc.body), tc.format, "f")
			check(err)
			check(baseConfig(t).MergeBytes([]byte(tc.body), tc.format))
			if tc.format == "yaml" {
				t.Cleanup(viper.Reset)
				_, err = loadIdPYAML(t, base+tc.body)
				check(err)
			}
		})
	}
}

func TestRepeatedKeyFailsLoad(t *testing.T) {
	for format, body := range map[string]string{
		"json": `{"role_mappings":[{"subject":"org/repo","roles":["arn:aws:iam::123456789012:role/R"],"conditions":{"ref":"refs/heads/main"},"conditions":{"event_name":"push"}}]}`,
		"yaml": "role_mappings:\n  - subject: org/repo\n    roles: [\"arn:aws:iam::123456789012:role/R\"]\n    conditions: {ref: refs/heads/main}\n    conditions: {event_name: push}\n",
		"toml": "[[role_mappings]]\nsubject = \"org/repo\"\nroles = [\"arn:aws:iam::123456789012:role/R\"]\nconditions = {ref = \"refs/heads/main\"}\nconditions = {event_name = \"push\"}\n",
	} {
		t.Run(format, func(t *testing.T) {
			_, err := parseFragment([]byte(body), format, "f")
			require.ErrorContains(t, err, "conditions")
			require.ErrorContains(t, baseConfig(t).MergeBytes([]byte(body), format), "conditions")
		})
	}
}

func TestSameKeyInDifferentMapsOrOneMixedCaseKeyLoads(t *testing.T) {
	f, err := parseFragment([]byte(`{"Role_Mappings":[
		{"Subject":"org/a","roles":["arn:aws:iam::123456789012:role/R"],"Conditions":{"Ref":"refs/heads/main"}},
		{"subject":"org/b","roles":["arn:aws:iam::123456789012:role/R"],"conditions":{"ref":"refs/heads/dev"}}]}`), "json", "f")
	require.NoError(t, err)
	require.Len(t, f.RoleMappings, 2)
	require.Equal(t, []string{"refs/heads/main"}, []string(f.RoleMappings[0].Conditions.Ref))
}

func FuzzCaseVariantsMatchKeysLostToLowerCasing(f *testing.F) {
	for _, seed := range []string{
		`{"a":1,"A":2}`, `{"x":[{"Ab":{},"aB":{}}]}`, `{"a":{"b":1},"c":{"B":1}}`, `{"K":1,"\u212a":2}`, `{"Conditions":{"ref":"x"}}`,
	} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		var m map[string]any
		if json.Unmarshal(data, &m) != nil {
			return
		}
		_, pair := caseVariants(m)
		if lost := losesKey(m); lost != (pair != nil) {
			t.Fatalf("lower-casing loses a key: %v, reported: %q", lost, pair)
		}
	})
}

func losesKey(node any) bool {
	switch n := node.(type) {
	case []any:
		if slices.ContainsFunc(n, losesKey) {
			return true
		}
	case map[string]any:
		lowered := map[string]bool{}
		for k, v := range n {
			lowered[strings.ToLower(k)] = true
			if losesKey(v) {
				return true
			}
		}
		return len(lowered) != len(n)
	}
	return false
}

func TestDottedAndNestedSettingFailsLoad(t *testing.T) {
	const base = "issuers:\n  - issuer: https://token.actions.githubusercontent.com\n    provider: github\n    audiences: [aud]\n" +
		"role_mappings:\n  - subject: org/repo\n    roles: [\"arn:aws:iam::123456789012:role/R\"]\n"
	for name, tc := range map[string]struct{ body, key string }{
		"nested first":   {"cross_account: {enabled: false}\ncross_account.enabled: true\n", "cross_account.enabled"},
		"dotted first":   {"cross_account.enabled: true\ncross_account: {enabled: false}\n", "cross_account.enabled"},
		"different case": {"tag_auth: {enabled: false}\nTag_Auth.enabled: true\n", "tag_auth.enabled"},
		"empty map":      {"cross_account: {enabled: false}\ncross_account.enabled: {}\n", "cross_account.enabled"},
		"number key":     {"cross_account: {enabled: false, 1: ~}\ncross_account.enabled: true\n", "cross_account.enabled"},
		"scalar parent":  {"cross_account: false\ncross_account.enabled: true\n", "cross_account"},
		"null parent":    {"cross_account: ~\ncross_account.enabled: true\n", "cross_account"},
		"dotted alone":   {"cross_account.enabled: false\n", ""},
		"other setting":  {"tag_auth: {enabled: false}\ntag_auth.tag_prefix: x\n", ""},
		"dotted claim":   {"  - subject: org/b\n    roles: [\"arn:aws:iam::123456789012:role/R\"]\n    conditions: {repo.x: a, repo: b}\n", ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Cleanup(viper.Reset)
			_, loadErr := loadIdPYAML(t, base+tc.body)
			for _, err := range []error{loadErr, baseConfig(t).MergeBytes([]byte(base+tc.body), "yaml")} {
				if tc.key == "" {
					require.NoError(t, err)
				} else {
					require.ErrorContains(t, err, `"`+tc.key+`" is set twice`)
				}
			}
		})
	}
}

func TestDottedKeyBesideMapFormRolesFailsLoad(t *testing.T) {
	const (
		entry = "role_mappings:\n  subject: org/repo\n  roles: [\"arn:aws:iam::123456789012:role/R\"]\n"
		group = "role_groups:\n  subjects: [org/repo]\n  defaults: {roles: [\"arn:aws:iam::123456789012:role/R\"]}\n"
	)
	for body, key := range map[string]string{
		entry + "role_mappings.conditions: {ref: refs/heads/main}\n":        "role_mappings",
		entry + "Role_Mappings.conditions.ref: refs/heads/main\n":           "role_mappings",
		group + "role_groups.defaults.conditions: {ref: refs/heads/main}\n": "role_groups",
		entry + "  conditions: {actor: x, actor.id: y}\n":                   "",
	} {
		_, err := parseFragment([]byte(body), "yaml", "f")
		if key == "" {
			require.NoError(t, err, body)
			continue
		}
		require.ErrorContains(t, err, `"`+key+`" is set twice`, body)
		require.ErrorContains(t, baseConfig(t).MergeBytes([]byte(body), "yaml"), `"`+key+`" is set twice`, body)
	}
}

func TestMapSplitBetweenDottedAndNestedKeysIsNoConflict(t *testing.T) {
	require.Empty(t, dottedAndNested(map[string]any{
		"a.b": map[string]any{"c": 1},
		"a":   map[string]any{"b": map[string]any{"d": 2}},
	}))
}

func FuzzAcceptedKeysKeepTheirValue(f *testing.F) {
	for _, seed := range []string{
		`{"a":{"b":1},"a.b":2}`, `{"a.b":1}`, `{"a":{"b":1},"A.c":2}`, `{"a":{"b.c":1},"a.b":{"c":2}}`, `{"a":[{"b":1,"b.c":2}]}`, `{"a":1,"a.b":2}`, `{"a":null,"a.b":2}`, `{"a":{"b":1},"a.b.c":2}`,
	} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		v := viper.NewWithOptions(rejectCaseVariants)
		v.SetConfigType("json")
		var m map[string]any
		if v.ReadConfig(bytes.NewReader(data)) != nil || json.Unmarshal(data, &m) != nil {
			return
		}
		// viper drops an empty top-level key from the paths below it.
		if _, ok := m[""]; ok {
			return
		}
		loaded := map[string]any{}
		flatten(loaded, v.AllSettings(), "")
		requireLeaves(t, loaded, m, "")
	})
}

func flatten(into, m map[string]any, prefix string) {
	for k, v := range m {
		if sub, ok := v.(map[string]any); ok {
			flatten(into, sub, prefix+k+".")
		} else {
			into[prefix+k] = v
		}
	}
}

func requireLeaves(t *testing.T, loaded, m map[string]any, prefix string) {
	t.Helper()
	for k, want := range m {
		switch want := want.(type) {
		case map[string]any:
			requireLeaves(t, loaded, want, prefix+k+".")
		case string, float64, bool:
			require.Equal(t, want, loaded[strings.ToLower(prefix+k)], prefix+k)
		}
	}
}
