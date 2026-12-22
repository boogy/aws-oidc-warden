package config

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestUnquotedBoolConditionMatchesClaimText(t *testing.T) {
	const issuer = "https://token.actions.githubusercontent.com"
	mapping := func(cond string) string {
		return `{"role_mappings":[{"subject":"org/repo","roles":["arn:aws:iam::123456789012:role/R"],"conditions":` + cond + `}]}`
	}
	for _, tc := range []struct {
		cond    string
		granted any
		denied  any
	}{
		{`{"none_of":[{"ref_protected":false}]}`, true, false},
		{`{"none_of":[{"ref_protected":[false]}]}`, "true", "false"},
		{`{"none_of":[{"claims":{"ref_protected":["x",true]}}]}`, false, true},
		{`{"ref_protected":true}`, "true", "false"},
		{`{"claims":{"ref_protected":false}}`, false, true},
	} {
		t.Run(tc.cond, func(t *testing.T) {
			cfg := baseConfig(t)
			require.NoError(t, cfg.MergeBytes([]byte(mapping(tc.cond)), "json"))
			for value, want := range map[any]bool{tc.granted: true, tc.denied: false} {
				ok, _ := cfg.AuthorizeRoles(issuer, "org/repo", map[string]any{"ref_protected": value})
				require.Equal(t, want, ok, "ref_protected=%#v", value)
			}
		})
	}
}
