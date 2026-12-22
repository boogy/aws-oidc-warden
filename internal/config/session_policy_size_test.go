package config

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestOversizedSessionPolicyWarns(t *testing.T) {
	policyOf := func(char string, size int) string {
		const head, tail = `{"Sid":"`, `"}`
		return head + strings.Repeat(char, size-len(head)-len(tail)) + tail
	}
	small, atLimit, over := policyOf("a", 100), policyOf("a", 2048), policyOf("a", 2049)
	const role = "arn:aws:iam::123456789012:role/deploy"
	const other = "arn:aws:iam::123456789012:role/other"
	mapping := func(policy string, roles ...RoleEntry) RoleMapping {
		return RoleMapping{Subject: Patterns{"acme/a", "acme/b"}, Roles: roles, SessionPolicy: policy}
	}

	tests := []struct {
		name     string
		mappings []RoleMapping
		want     int
	}{
		{"at the limit", []RoleMapping{mapping(atLimit, RoleEntry{Role: role})}, 0},
		{"over the limit, once across subjects", []RoleMapping{mapping(over, RoleEntry{Role: role})}, 1},
		{"characters are counted, not bytes", []RoleMapping{mapping(policyOf("é", 2048), RoleEntry{Role: role})}, 0},
		{"set by one role", []RoleMapping{mapping(small, RoleEntry{Role: role, SessionPolicy: &over}, RoleEntry{Role: other})}, 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := &Config{
				RoleSessionName: "aow",
				Issuers:         []IssuerConfig{{Issuer: "https://token.actions.githubusercontent.com", Provider: "github", Audiences: []string{"sts.amazonaws.com"}}},
				RoleMappings:    tt.mappings,
			}
			var err error
			logs := captureWarnings(t, func() { err = cfg.Validate() })
			require.NoError(t, err)
			assert.Equal(t, tt.want, countWarningCode(t, logs, "session_policy_too_long"), logs)
		})
	}
}
