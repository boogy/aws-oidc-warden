package config

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestEmptyStringRestrictionListWarns(t *testing.T) {
	const idp = "idp:\n  enabled: true\n  issuer: https://idp.example.com\n  audience: a\n" +
		"  signing_keys: [{kms_key_id: \"arn:aws:kms:eu-west-1:111111111111:key/12345678-1234-1234-1234-123456789012\", algorithm: ES384, status: active}]\n"
	issuer := func(claims string) string {
		return "issuers: [{issuer: \"https://token.actions.githubusercontent.com\", provider: github, audiences: [sts.amazonaws.com], required_claims: " + claims + "}]\n"
	}
	for _, tc := range []struct {
		name, overlay string
		want          int
	}{
		{"account lists", `cross_account: {allowed_accounts: "", denied_accounts: ""}`, 2},
		{"account lists as dotted keys", `cross_account.allowed_accounts: ""`, 1},
		{"required claims", issuer(`""`), 1},
		{"KMS regions", idp + `  kms_allowed_regions: ""`, 1},
		{"explicit empty lists", `cross_account: {allowed_accounts: [], denied_accounts: []}`, 0},
		{"null keeps the base", `cross_account: {allowed_accounts: null}`, 0},
		{"values", `cross_account: {allowed_accounts: ["111111111111"]}`, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := baseConfig(t)
			logs := captureWarnings(t, func() { require.NoError(t, cfg.MergeBytes([]byte(tc.overlay), "yaml")) })
			require.Equal(t, tc.want, countWarningCode(t, logs, "restriction_list_empty_string"))
		})
	}

	t.Run("base file", func(t *testing.T) {
		t.Setenv("AOW_REQUIRED_CLAIMS", "not_a_setting")
		logs := captureWarnings(t, func() {
			_, err := loadIdPYAML(t, idpTestIssuerYAML+"    required_claims: \"\"\n")
			require.NoError(t, err)
		})
		require.Equal(t, 1, countWarningCode(t, logs, "restriction_list_empty_string"))
		require.Contains(t, logs, `"issuer":"https://token.actions.githubusercontent.com"`)
	})

	t.Run("set by the environment", func(t *testing.T) {
		t.Setenv("AOW_CROSS_ACCOUNT_ALLOWED_ACCOUNTS", "111111111111")
		cfg := baseConfig(t)
		logs := captureWarnings(t, func() {
			require.NoError(t, cfg.MergeBytes([]byte(`cross_account: {allowed_accounts: ""}`), "yaml"))
		})
		require.Zero(t, countWarningCode(t, logs, "restriction_list_empty_string"))
		require.Equal(t, []string{"111111111111"}, cfg.CrossAccount.AllowedAccounts)
	})
}
