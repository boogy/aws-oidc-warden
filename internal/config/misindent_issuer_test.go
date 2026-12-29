package config

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestRequiredClaimsUnderIssuerSessionTagsIsRejected(t *testing.T) {
	const head = "issuers:\n  - issuer: https://a.example\n    provider: github\n    audiences: [aud]\n    session_tags:\n      repo: repository\n"
	for _, key := range []string{"required_claims", "Required_Claims"} {
		t.Run(key, func(t *testing.T) {
			c := &Config{RoleSessionName: "s1"}
			require.ErrorContains(t, c.MergeBytes([]byte(head+"      "+key+": environment\n"), "yaml"), "is an issuer setting")
		})
	}
	c := &Config{RoleSessionName: "s1"}
	require.NoError(t, c.MergeBytes([]byte(head+"    required_claims: [environment]\n"), "yaml"))
}

func TestRequiredClaimsUnderClaimMappingsIsRejected(t *testing.T) {
	const head = "issuers:\n  - issuer: https://a.example\n    provider: github\n    audiences: [aud]\n    claim_mappings:\n      pipeline: pipeline_id\n"
	for _, key := range []string{"required_claims", "Required_Claims"} {
		t.Run(key, func(t *testing.T) {
			c := &Config{RoleSessionName: "s1"}
			require.ErrorContains(t, c.MergeBytes([]byte(head+"      "+key+": environment\n"), "yaml"), "is an issuer setting")
		})
	}
	c := &Config{RoleSessionName: "s1"}
	require.NoError(t, c.MergeBytes([]byte(head+"    required_claims: [environment]\n"), "yaml"))
}

func TestIssuerSettingUnderSessionTagsWarns(t *testing.T) {
	for _, tc := range []struct {
		line string
		want int
	}{
		{"      tag_prefix: gh/\n", 1},
		{"      Jwks_Uri: https://a.example/keys\n", 1},
		{"    tag_prefix: gh/\n", 0},
	} {
		t.Run(tc.line, func(t *testing.T) {
			c := &Config{RoleSessionName: "s1"}
			body := "issuers:\n  - issuer: https://a.example\n    provider: github\n    audiences: [aud]\n    session_tags:\n      repo: repository\n" + tc.line
			logs := captureWarnings(t, func() { require.NoError(t, c.MergeBytes([]byte(body), "yaml")) })
			require.Equal(t, tc.want, countWarningCode(t, logs, "issuer_setting_in_session_tags"), logs)
		})
	}
}

func TestIssuerSettingUnderClaimMappingsWarns(t *testing.T) {
	for _, tc := range []struct {
		line string
		want int
	}{
		{"      tag_prefix: gh/\n", 1},
		{"      Jwks_Uri: https://a.example/keys\n", 1},
		{"    tag_prefix: gh/\n", 0},
	} {
		t.Run(tc.line, func(t *testing.T) {
			c := &Config{RoleSessionName: "s1"}
			body := "issuers:\n  - issuer: https://a.example\n    provider: github\n    audiences: [aud]\n    claim_mappings:\n      pipeline: pipeline_id\n" + tc.line
			logs := captureWarnings(t, func() { require.NoError(t, c.MergeBytes([]byte(body), "yaml")) })
			require.Equal(t, tc.want, countWarningCode(t, logs, "issuer_setting_in_claim_mappings"), logs)
		})
	}
}
