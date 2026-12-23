package config

import (
	"bytes"
	"log/slog"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNonARNRoleSetWarns(t *testing.T) {
	for _, tc := range []struct {
		name    string
		members []string
		warns   bool
	}{
		{"role ARN", []string{"arn:aws:iam::111111111111:role/A"}, false},
		{"empty", nil, false},
		{"indented bool", []string{"1"}, true},
		{"indented account list", []string{"111111111111"}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			prev := slog.Default()
			t.Cleanup(func() { slog.SetDefault(prev) })
			slog.SetDefault(slog.New(slog.NewJSONHandler(&buf, nil)))
			c := &Config{RoleSessionName: "s1"}
			require.NoError(t, c.MergeBytes([]byte("issuers: [{issuer: https://a.example, provider: github, audiences: [aud]}]"), "yaml"))
			c.RoleSets = map[string][]string{"s": tc.members}
			require.NoError(t, c.Validate())
			assert.Equal(t, tc.warns, bytes.Contains(buf.Bytes(), []byte("role_set_not_arn")))
		})
	}
}
