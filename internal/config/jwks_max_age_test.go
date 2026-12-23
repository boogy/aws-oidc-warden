package config

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestLongJWKSMaxAgeWarns(t *testing.T) {
	const idp = `{"idp":{"issuer":"https://idp.example.com","audience":"sts.amazonaws.com","signing_keys":[{"kms_key_id":"arn:aws:kms:us-east-1:123456789012:key/11111111-1111-1111-1111-111111111111","algorithm":"RS256","status":"active"}]`
	for _, tc := range []struct {
		body string
		want int
	}{
		{idp + `,"jwks_cache_max_age":"24h1s"}}`, 1},
		{idp + `,"jwks_cache_max_age":"24h"}}`, 0},
		{idp + `}}`, 0},
		{`{}`, 0},
	} {
		t.Run(tc.body, func(t *testing.T) {
			cfg := baseConfig(t)
			var err error
			logs := captureWarnings(t, func() { err = cfg.MergeBytes([]byte(tc.body), "json") })
			require.NoError(t, err)
			require.Equal(t, tc.want, countWarningCode(t, logs, "jwks_cache_max_age_long"), logs)
		})
	}
}
