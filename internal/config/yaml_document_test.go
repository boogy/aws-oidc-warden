package config

import (
	"bytes"
	"fmt"
	"testing"
	"unicode/utf8"

	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
	"go.yaml.in/yaml/v3"
)

func TestContentAfterFirstYAMLDocumentFailsLoad(t *testing.T) {
	const doc = "issuers:\n  - issuer: https://token.actions.githubusercontent.com\n    provider: github\n    audiences: [aud]\n" +
		"role_mappings:\n  - subject: org/repo\n    roles: [\"arn:aws:iam::123456789012:role/R\"]\n"
	const restriction = "cross_account: {enabled: false}\n"
	for name, tc := range map[string]struct {
		body string
		ok   bool
	}{
		"second document":         {doc + "---\n" + restriction, false},
		"content on marker line":  {doc + "--- {cross_account: {enabled: false}}\n", false},
		"after end marker":        {doc + "...\n" + restriction, false},
		"third document":          {doc + "---\n---\n" + restriction, false},
		"unparsable":              {doc + "---\n{{{\n", false},
		"after a flow mapping":    {"{log_level: info}\n" + restriction, false},
		"leading marker":          {"---\n" + doc, true},
		"directive":               {"%YAML 1.1\n---\n" + doc, true},
		"trailing marker":         {doc + "---\n", true},
		"trailing end marker":     {doc + "...\n", true},
		"comment after marker":    {doc + "---\n# end\n", true},
		"marker in block literal": {doc + "log_prefix: |\n  ---\n  x\n", true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Cleanup(viper.Reset)
			_, loadErr := loadIdPYAML(t, tc.body)
			for _, err := range []error{loadErr, baseConfig(t).MergeBytes([]byte(tc.body), "yml")} {
				if tc.ok {
					require.NoError(t, err)
				} else {
					require.ErrorContains(t, err, "YAML document")
				}
			}
		})
	}
	_, err := parseFragment([]byte("role_mappings: []\n---\nrole_mappings: []\n"), "yaml", "f")
	require.ErrorContains(t, err, "only one YAML document")
}

func TestEmptyYAMLOverlayLoads(t *testing.T) {
	for _, body := range []string{"", "# nothing\n", "---\n"} {
		require.NoError(t, baseConfig(t).MergeBytes([]byte(body), "yaml"), "%q", body)
	}
}

func TestDottedRoleSetNameFailsLoad(t *testing.T) {
	err := baseConfig(t).MergeBytes([]byte(`{"Role_Sets":{"team.deploy":["arn:aws:iam::123456789012:role/R"]}}`), "json")
	require.ErrorContains(t, err, `role_sets name "team.deploy" must not contain a dot`)
}

func TestEmptyValueInDottedRoleKeyFailsLoad(t *testing.T) {
	const entry = "role_mappings.subject: org/repo\nrole_mappings.roles: [\"arn:aws:iam::123456789012:role/R\"]\n"
	const group = "role_groups.subjects: [org/repo]\nrole_groups.defaults.roles: [\"arn:aws:iam::123456789012:role/R\"]\n"
	for _, body := range []string{
		entry + "role_mappings.conditions: {}\n",
		entry + "role_mappings.conditions: ~\n",
		entry + "Role_Mappings.conditions.ref: ~\n",
		entry + "role_mappings.conditions: {ref: refs/heads/main, actor: ~}\n",
		entry + "role_mappings.conditions: {claims: {1: ~}}\n",
		group + "role_groups.defaults.conditions: {}\n",
	} {
		_, err := parseFragment([]byte(body), "yaml", "f")
		require.ErrorContains(t, err, "holds an empty value", body)
		require.ErrorContains(t, baseConfig(t).MergeBytes([]byte(body), "yaml"), "holds an empty value", body)
	}
	f, err := parseFragment([]byte(entry+"role_mappings.conditions: {ref: refs/heads/main}\n"), "yaml", "f")
	require.NoError(t, err)
	require.Len(t, f.RoleMappings, 1)
	require.Equal(t, Patterns{"refs/heads/main"}, f.RoleMappings[0].Conditions.Ref)
}

func FuzzDecodeOneYAMLReadsTheWholeFile(f *testing.F) {
	for _, seed := range []string{"a: 1\n", "---\na: 1\n...\n", "a: |\n  ---\n  x\n", "{a: 1}", "", "# c", "a: 1\n---\n# c", "a: 'x'"} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		got, want := map[string]any{}, map[string]any{}
		if !utf8.Valid(data) || bytes.HasPrefix(data, []byte("\ufeff")) || decodeOneYAML(data, got) != nil {
			return
		}
		if err := yaml.Unmarshal(data, &want); err != nil || (len(want)+len(got) > 0 && fmt.Sprint(got) != fmt.Sprint(want)) {
			t.Fatalf("decoded %v, viper decodes %v (%v)", got, want, err)
		}
		if len(got) > 0 && decodeOneYAML(append(bytes.Clone(data), "\n---\nzz: 1\n"...), map[string]any{}) == nil {
			t.Fatal("a second document was accepted")
		}
	})
}
