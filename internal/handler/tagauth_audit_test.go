package handler_test

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	ststypes "github.com/aws/aws-sdk-go-v2/service/sts/types"
	"github.com/stretchr/testify/require"

	"github.com/boogy/aws-oidc-warden/internal/config"
	"github.com/boogy/aws-oidc-warden/internal/handler"
	"github.com/boogy/aws-oidc-warden/internal/types"
	"github.com/boogy/aws-oidc-warden/internal/validator"
)

func TestAudit_TagAuthKeysNamedWithoutClaimValues(t *testing.T) {
	const (
		issuer = "https://gitlab.example"
		role   = "arn:aws:iam::111111111111:role/app"
	)
	tierTags := map[string]string{
		"aow/issuer": issuer, "aow/subject": "group/p", "aow/claim.environment_tier": "prod",
		"team": "payments", "other/ref": "main",
	}
	tierKeys := []string{"aow/claim.environment_tier", "aow/issuer", "aow/subject"}

	for _, tc := range []struct {
		name      string
		tier      string
		tags      map[string]string
		logValues bool
		mapped    bool
		decision  string
		want      []string
	}{
		{"allow", "prod", tierTags, true, false, "allow", tierKeys},
		{"deny", "dev", tierTags, true, false, "deny", tierKeys},
		{"deny without claim values", "dev", tierTags, false, false, "deny", tierKeys},
		{"unknown key deny", "prod", map[string]string{"aow/subject": "group/p", "aow/typo": "x"}, true, false, "deny", []string{"aow/subject"}},
		{"untagged role", "prod", map[string]string{"team": "payments"}, true, false, "deny", nil},
		{"explicit mapping", "prod", tierTags, true, true, "allow", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &config.Config{
				Issuers: []config.IssuerConfig{
					{Issuer: issuer, Provider: "generic", Audiences: []string{"a"}, ClaimMappings: map[string]string{"subject": "sub"}},
					{Issuer: "https://other.example", Provider: "generic", Audiences: []string{"a"}, ClaimMappings: map[string]string{"subject": "sub"}, TagPrefix: "other/"},
				},
				RoleSessionName: "test", Cache: &config.Cache{}, LogClaimValues: tc.logValues,
				TagAuth:      &config.TagAuth{Enabled: true, TagPrefix: "aow/"},
				CrossAccount: &config.CrossAccount{Enabled: true},
			}
			if tc.mapped {
				cfg.RoleMappings = []config.RoleMapping{{Issuer: issuer, Subject: config.Patterns{"group/p"}, Roles: []config.RoleEntry{{Role: role}}}}
			}
			require.NoError(t, cfg.Validate())

			exp := time.Now().Add(time.Hour)
			consumer := &fakeConsumer{tags: tc.tags, allowAccount: true, assumeOut: &ststypes.Credentials{
				AccessKeyId: aws.String("AK"), SecretAccessKey: aws.String("SK"), SessionToken: aws.String("ST"), Expiration: &exp,
			}}
			claims := &types.Claims{Issuer: issuer, Subject: "group/p", Sub: "group/p",
				Raw: map[string]any{"sub": "group/p", "environment_tier": tc.tier}}
			sink := &fakeAuditSink{}
			var buf bytes.Buffer
			_, err := handler.NewRequestProcessor(config.NewStaticProvider(cfg), consumer, &tagModeExtractor{claims}, sink, "test").
				ProcessRequest(context.Background(), &handler.RequestData{Token: "t", Role: role},
					validator.ExtractionInput{Token: "t"}, "rid", slog.New(slog.NewJSONHandler(&buf, nil)))
			require.Equal(t, tc.decision == "deny", err != nil)

			raw, err := json.Marshal(sink.last(t))
			require.NoError(t, err)
			lines := [][]byte{raw}
			for line := range bytes.Lines(buf.Bytes()) {
				if bytes.Contains(line, []byte(`"authz.decision"`)) {
					lines = append(lines, line)
				}
			}
			require.Len(t, lines, 2)
			for _, line := range lines {
				var got struct {
					Decision    string            `json:"decision"`
					TagAuthKeys []string          `json:"tagAuthKeys"`
					Claims      map[string]string `json:"claims"`
				}
				require.NoError(t, json.Unmarshal(line, &got))
				require.Equal(t, tc.decision, got.Decision)
				require.Equal(t, tc.want, got.TagAuthKeys)
				require.NotContains(t, got.Claims, "environment_tier")
			}
		})
	}
}
