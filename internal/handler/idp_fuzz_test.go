package handler

import (
	"encoding/json"
	"slices"
	"testing"

	"github.com/boogy/aws-oidc-warden/internal/utils"
	"github.com/stretchr/testify/require"
)

func FuzzSourceIdentityClaimRefusesEmpty(f *testing.F) {
	for _, seed := range []string{`""`, `"a"`, `[]`, `[""]`, `[null]`, `["",null,[[""]]]`, `["","a"]`, `{}`, `{"":""}`, `[{}]`, `0`, `false`, `9007199254740993`, `["a b"]`} {
		f.Add(seed)
	}
	tmpl := parseSourceIdentity("{claim:c}", "")
	f.Fuzz(func(t *testing.T, raw string) {
		var cv any
		if json.Unmarshal([]byte(raw), &cv) != nil {
			return
		}
		got, _, err := tmpl.render("req", "https://token.actions.githubusercontent.com", "s", map[string]any{"c": cv})
		if err != nil {
			require.ErrorIs(t, err, ErrIdPSourceIdentityInvalid)
			return
		}
		require.True(t, hasClaimContent(cv), "claim %s carries no content but rendered %q", raw, got)
		require.True(t, utils.ValidSTSName(got), "rendered %q is not a valid SourceIdentity", got)
	})
}

func hasClaimContent(v any) bool {
	switch c := v.(type) {
	case nil:
		return false
	case string:
		return c != ""
	case []any:
		return slices.ContainsFunc(c, hasClaimContent)
	case map[string]any:
		return len(c) > 0
	}
	return true
}
