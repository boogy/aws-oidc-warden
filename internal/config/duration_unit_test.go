package config

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestDurationWithoutUnit(t *testing.T) {
	const idp = `{"idp":{"issuer":"https://idp.example.com","audience":"sts.amazonaws.com","signing_keys":[{"kms_key_id":"arn:aws:kms:us-east-1:123456789012:key/11111111-1111-1111-1111-111111111111","algorithm":"RS256","status":"active"}],"sign_timeout":`
	for _, tc := range []struct{ body, refused, warned string }{
		{`{"max_token_age":3600}`, "max_token_age", ""},
		{`{"max_token_age":3600000}`, "max_token_age", ""},
		{`{"max_token_lifetime":3600}`, "max_token_lifetime", ""},
		{idp + `2}}`, "", "idp.sign_timeout"},
		{`{"jwt_leeway":30}`, "", "jwt_leeway"},
		{`{"jwks_refetch_cooldown":60}`, "", "jwks_refetch_cooldown"},
		{`{"cache":{"ttl":300}}`, "", "cache.ttl"},
		{`{"max_token_age":0,"max_token_lifetime":0,"jwt_leeway":0,"jwks_refetch_cooldown":0,"cache":{"ttl":0}}`, "", ""},
		{`{"max_token_age":"1s","max_token_lifetime":"1s","jwt_leeway":"1ms","jwks_refetch_cooldown":"1ms","cache":{"ttl":"1ms"}}`, "", ""},
		{idp + `"1ms"}}`, "", ""},
	} {
		t.Run(tc.body, func(t *testing.T) {
			cfg := baseConfig(t)
			var err error
			logs := captureWarnings(t, func() { err = cfg.MergeBytes([]byte(tc.body), "json") })
			if tc.refused != "" {
				require.ErrorContains(t, err, tc.refused)
				require.ErrorContains(t, err, "write a unit")
				return
			}
			require.NoError(t, err)
			want := 0
			if tc.warned != "" {
				want = 1
				require.Contains(t, logs, tc.warned)
			}
			require.Equal(t, want, countWarningCode(t, logs, "duration_without_unit"), logs)
		})
	}
}
