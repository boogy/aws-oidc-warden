package config

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

const nullGroupBase = `audit_required: false
role_session_name: aow
issuers:
  - issuer: https://token.actions.githubusercontent.com
    provider: github
    audiences: [sts.amazonaws.com]
`

func TestValuelessGroupKeyFailsEveryLoadPath(t *testing.T) {
	const role = `"arn:aws:iam::111111111111:role/A"`
	for _, kv := range []string{"all_of: ", "any_of: ", "none_of: ", "claims: "} {
		cond := "{ref: main, " + kv + "}"
		for name, doc := range map[string]string{
			"list":           "role_mappings:\n  - subject: o/a\n    roles: [" + role + "]\n    conditions: " + cond + "\n",
			"map form":       "role_mappings: {subject: o/a, roles: [" + role + "], conditions: " + cond + "}\n",
			"role object":    "role_mappings:\n  - subject: o/a\n    roles: [{role: " + role + ", conditions: " + cond + "}]\n",
			"group defaults": "role_groups:\n  - subjects: [o/a]\n    defaults: {roles: [" + role + "], conditions: " + cond + "}\n",
			"nested":         "role_mappings:\n  - subject: o/a\n    roles: [" + role + "]\n    conditions: {any_of: [" + cond + "]}\n",
			"block style":    "role_mappings:\n  - subject: o/a\n    roles: [" + role + "]\n    conditions:\n      ref: main\n      " + kv + "\n      # - actor: x\n",
		} {
			t.Run(kv+name, func(t *testing.T) {
				want := kv[:len(kv)-2]
				viper.Reset()
				t.Cleanup(viper.Reset)
				f := filepath.Join(t.TempDir(), "c.yaml")
				require.NoError(t, os.WriteFile(f, []byte(nullGroupBase+doc), 0o600))
				t.Setenv("CONFIG_FILE", f)
				err := (&Config{}).LoadConfig()
				require.ErrorContains(t, err, want, "main")

				frag, err := parseFragment([]byte(doc), "yaml", "f")
				if err == nil {
					base := &Config{}
					require.NoError(t, loadNullGroupBase(t, base))
					require.NoError(t, mergeFragment(base, frag, "f", map[string]bool{}))
					err = base.Validate()
				}
				require.ErrorContains(t, err, want, "fragment")

				base := &Config{}
				require.NoError(t, loadNullGroupBase(t, base))
				require.ErrorContains(t, base.MergeBytes([]byte(doc), "yaml"), want, "overlay")
			})
		}
		t.Run(kv+"json", func(t *testing.T) {
			base := &Config{}
			require.NoError(t, loadNullGroupBase(t, base))
			j := `{"role_mappings":[{"subject":"o/a","roles":[` + role + `],"conditions":{"ref":"main","` + kv[:len(kv)-2] + `":null}}]}`
			require.ErrorContains(t, base.MergeBytes([]byte(j), "json"), kv[:len(kv)-2])
		})
	}
}

func loadNullGroupBase(t *testing.T, c *Config) error {
	viper.Reset()
	t.Cleanup(viper.Reset)
	f := filepath.Join(t.TempDir(), "b.yaml")
	require.NoError(t, os.WriteFile(f, []byte(nullGroupBase+"role_mappings:\n  - subject: o/base\n    roles: [\"arn:aws:iam::111111111111:role/B\"]\n"), 0o600))
	t.Setenv("CONFIG_FILE", f)
	return c.LoadConfig()
}
