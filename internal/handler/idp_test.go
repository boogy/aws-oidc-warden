package handler_test

import (
	"bytes"
	"cmp"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	ststypes "github.com/aws/aws-sdk-go-v2/service/sts/types"
	"github.com/aws/smithy-go"
	smithyhttp "github.com/aws/smithy-go/transport/http"
	gtvaws "github.com/boogy/aws-oidc-warden/internal/aws"
	"github.com/boogy/aws-oidc-warden/internal/config"
	"github.com/boogy/aws-oidc-warden/internal/handler"
	"github.com/boogy/aws-oidc-warden/internal/idp"
	"github.com/boogy/aws-oidc-warden/internal/idp/idptest"
	"github.com/boogy/aws-oidc-warden/internal/types"
	"github.com/boogy/aws-oidc-warden/internal/validator"
	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	testRoleARN  = "arn:aws:iam::123456789012:role/MyRole"
	otherRoleARN = "arn:aws:iam::123456789012:role/Other"
	testSecret   = "SECRETEXAMPLEwJalr"
	testSessTok  = "SESSIONTOKENEXAMPLEFwoG"
)

var errBoom = errors.New("boom")

func (f *fakeAuditSink) dump(t *testing.T) string {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	var parts []string
	for _, r := range f.records {
		parts = append(parts, string(r))
	}
	return strings.Join(parts, "\n")
}

func (f *fakeAuditSink) at(t *testing.T, i int) map[string]any {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	require.Greater(t, len(f.records), i)
	var m map[string]any
	require.NoError(t, json.Unmarshal(f.records[i], &m))
	return m
}

func idpConfig(t *testing.T, idpToken bool, policy string, mutate ...func(*config.Config)) *config.Config {
	t.Helper()
	cfg := &config.Config{
		Issuers: []config.IssuerConfig{{
			Issuer:    testIssuer,
			Provider:  "github",
			Audiences: []string{"sts.amazonaws.com"},
		}},
		RoleSessionName: "test",
		Cache:           &config.Cache{TTL: 0},
		RoleMappings: []config.RoleMapping{{
			Subject:       config.Patterns{"org/repo"},
			Roles:         handler.RoleEntries(testRoleARN),
			IDPToken:      idpToken,
			SessionPolicy: policy,
		}},
		IdP: &config.IdPConfig{
			Enabled:     true,
			Issuer:      "https://idp.example.com",
			Audience:    "sts.amazonaws.com",
			SigningKeys: []config.IdPSigningKey{{File: "/unused", Algorithm: "ES256", Status: config.IdPKeyActive}},
		},
	}
	for _, m := range mutate {
		m(cfg)
	}
	require.NoError(t, cfg.Validate())
	return cfg
}

type countingSigner struct {
	idp.Signer
	calls int
	err   error
	last  []byte
}

func (s *countingSigner) Sign(ctx context.Context, in []byte) ([]byte, error) {
	s.calls++
	s.last = append(s.last[:0], in...)
	if s.err != nil {
		return nil, s.err
	}
	return s.Signer.Sign(ctx, in)
}

func (s *countingSigner) lastClaims(t *testing.T) map[string]any {
	t.Helper()
	parts := strings.Split(string(s.last), ".")
	require.Len(t, parts, 2)
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	require.NoError(t, err)
	var m map[string]any
	require.NoError(t, json.Unmarshal(raw, &m))
	return m
}

func idpService(t *testing.T, cfg *config.Config, signer *countingSigner, loadErr error) *idp.Service {
	t.Helper()
	loader := func(context.Context) ([]idp.LoadedKey, error) {
		if loadErr != nil {
			return nil, loadErr
		}
		return []idp.LoadedKey{{Signer: signer, Status: config.IdPKeyActive}}, nil
	}
	return idp.NewService(*cfg.IdP, loader)
}

func idpProcessorFor(t *testing.T, cfg *config.Config, cons gtvaws.AwsConsumerInterface, ext validator.ClaimsExtractorInterface) (*handler.RequestProcessor, *fakeAuditSink, *countingSigner) {
	t.Helper()
	signer := &countingSigner{Signer: idptest.NewSigner(t)}
	sink := &fakeAuditSink{}
	proc := handler.NewRequestProcessor(config.NewStaticProvider(cfg), cons, ext, sink, "apigatewayv2").
		WithIdP(idpService(t, cfg, signer, nil))
	return proc, sink, signer
}

func idpClaims(raw map[string]any) *fixedExtractor {
	c := allowClaims("org/repo")
	if raw != nil {
		c.Raw = raw
	}
	return &fixedExtractor{claims: c}
}

func idpLogger(buf *bytes.Buffer) *slog.Logger {
	return slog.New(slog.NewJSONHandler(buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
}

func mint(t *testing.T, proc *handler.RequestProcessor, rd handler.RequestData, buf *bytes.Buffer) (*handler.IssuedCredentials, error) {
	t.Helper()
	if rd.Role == "" {
		rd.Role = testRoleARN
	}
	return proc.ProcessRequest(context.Background(), &rd, validator.ExtractionInput{Token: "t"}, "req-1", idpLogger(buf))
}

func mockWI(t *testing.T) *fakeConsumer { return mockConsumer(t) }

func TestProcessMint(t *testing.T) {
	tests := []struct {
		name       string
		optedIn    bool
		role       string
		duration   int32
		wantErr    error
		wantMint   bool
		wantAction any
	}{
		{"opted_in_mints", true, testRoleARN, 0, nil, true, "mint_token"},
		{"opted_in_mints_within_1h", true, testRoleARN, 900, nil, true, "mint_token"},
		{"not_opted_in_over_1h", false, testRoleARN, 7200, handler.ErrIdPNotPermitted, false, nil},
		{"role_not_granted", true, otherRoleARN, 0, handler.ErrRoleNotPermitted, false, nil},
		{"role_not_granted_over_1h", true, otherRoleARN, 7200, handler.ErrRoleNotPermitted, false, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := idpConfig(t, tt.optedIn, "")
			cons := mockWI(t)
			proc, sink, _ := idpProcessorFor(t, cfg, cons, idpClaims(nil))
			var buf bytes.Buffer
			res, err := mint(t, proc, handler.RequestData{Role: tt.role, DurationSeconds: tt.duration}, &buf)

			assert.Zero(t, cons.assumeCalls)
			assert.Zero(t, cons.tagCalls)
			rec := sink.last(t)
			assert.Equal(t, tt.wantAction, rec["action"])
			if tt.wantMint {
				require.NoError(t, err)
				assert.Equal(t, "AKIAEXAMPLE", *res.AccessKeyId)
				assert.Equal(t, 1, cons.wiCalls)
				assert.Equal(t, "allow", rec["decision"])
				assert.NotEmpty(t, rec["tokenId"])
			} else {
				require.ErrorIs(t, err, tt.wantErr)
				assert.Nil(t, res)
				assert.Zero(t, cons.wiCalls)
				assert.Equal(t, "deny", rec["decision"])
			}
			assert.NotContains(t, sink.dump(t), testSecret)
			if cons.lastWI.token != "" {
				assert.NotContains(t, sink.dump(t), cons.lastWI.token)
			}
		})
	}
}

func TestProcessMintDuration(t *testing.T) {
	apiErr := &smithy.GenericAPIError{Code: "ValidationError", Message: "DurationSeconds exceeds the MaxSessionDuration"}
	roleMax := fmt.Errorf("%w: %w", gtvaws.ErrWebIdentityDurationExceedsRoleMax, apiErr)
	h := time.Hour
	tests := []struct {
		name      string
		mapCap    time.Duration
		requested int32
		exchErr   error
		want      int32
		wantCap   int
		err       error
		signed    bool
	}{
		{"omitted", 0, 0, nil, 3600, 3600, nil, true},
		{"omitted_30m_cap", 30 * time.Minute, 0, nil, 1800, 1800, nil, true},
		{"7200_4h_cap", 4 * h, 7200, nil, 7200, 14400, nil, true},
		{"over_cap", 4 * h, 18000, nil, 0, 0, handler.ErrDurationExceedsCap, false},
		{"default_ceiling", 0, 7200, nil, 0, 0, handler.ErrDurationExceedsCap, false},
		{"43200_12h_cap", 12 * h, 43200, nil, 43200, 43200, nil, true},
		{"too_short", 12 * h, 600, nil, 0, 0, handler.ErrInvalidDuration, false},
		{"too_long", 12 * h, 43201, nil, 0, 0, handler.ErrInvalidDuration, false},
		{"negative", 12 * h, -1, nil, 0, 0, handler.ErrInvalidDuration, false},
		{"role_max", 0, 3600, roleMax, 0, 0, handler.ErrDurationExceedsRoleMax, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := idpConfig(t, true, "", func(c *config.Config) { c.RoleMappings[0].MaxSessionDuration = tt.mapCap })
			cons := mockWI(t)
			cons.wiErr = tt.exchErr
			proc, sink, signer := idpProcessorFor(t, cfg, cons, idpClaims(nil))
			var buf bytes.Buffer
			res, err := mint(t, proc, handler.RequestData{DurationSeconds: tt.requested}, &buf)

			wantCalls := 0
			if tt.signed {
				wantCalls = 1
			}
			assert.Equal(t, wantCalls, signer.calls)
			rec := sink.last(t)
			if tt.err != nil {
				require.ErrorIs(t, err, tt.err)
				assert.Nil(t, res)
				assert.Equal(t, "deny", rec["decision"])
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.want, cons.lastWI.duration)
			assert.EqualValues(t, tt.want, res.DurationSeconds)
			assert.EqualValues(t, tt.want, rec["durationSeconds"])
			assert.EqualValues(t, tt.requested, orZero(rec["requestedDurationSeconds"]))
			assert.EqualValues(t, tt.wantCap, rec["idpSessionCapSeconds"])
		})
	}
}

func TestAssumeRoleHonoursMappingSessionCap(t *testing.T) {
	tests := []struct {
		name      string
		requested int32
		want      int32
		err       error
	}{
		{"omitted_defaults_to_cap", 0, 900, nil},
		{"at_cap", 900, 900, nil},
		{"over_cap", 3600, 0, handler.ErrDurationExceedsCap},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := idpConfig(t, true, "", func(c *config.Config) {
				c.RoleMappings[0].MaxSessionDuration = 15 * time.Minute
				c.IdP.Enabled = false
			})
			cons := mockWI(t)
			proc, _, signer := idpProcessorFor(t, cfg, cons, idpClaims(nil))
			_, err := mint(t, proc, handler.RequestData{DurationSeconds: tt.requested}, &bytes.Buffer{})

			assert.Zero(t, signer.calls)
			if tt.err != nil {
				require.ErrorIs(t, err, tt.err)
				assert.Zero(t, cons.assumeCalls)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.want, cons.gotDuration)
		})
	}
}

func orZero(v any) any {
	if v == nil {
		return float64(0)
	}
	return v
}

func TestProcessMintSessionName(t *testing.T) {
	tests := []struct {
		name       string
		fixed      string
		allow      bool
		requested  string
		wantName   string
		wantSource string
		err        error
	}{
		{"fixed", "fixed", false, "", "fixed", "mapping", nil},
		{"fixed_overrides_request", "fixed", false, "asked", "fixed", "mapping", nil},
		{"request", "", true, "asked", "asked", "request", nil},
		{"request_ignored_without_opt_in", "", false, "asked", "test", "default", nil},
		{"bad_charset", "", true, "bad name!", "", "", handler.ErrInvalidSessionName},
		{"too_short", "", true, "a", "", "", handler.ErrInvalidSessionName},
		{"bad_request_ignored_for_fixed", "fixed", false, "a", "fixed", "mapping", nil},
		{"ignored_name_is_sanitized_in_audit", "fixed", false, "bad name!", "fixed", "mapping", nil},
		{"global_default", "", true, "", "test", "default", nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := idpConfig(t, true, "", func(c *config.Config) {
				c.RoleMappings[0].RoleSessionName = tt.fixed
				c.RoleMappings[0].AllowSessionName = tt.allow
				c.LogClaimValues = true
			})
			cons := mockWI(t)
			proc, sink, signer := idpProcessorFor(t, cfg, cons, idpClaims(nil))
			var buf bytes.Buffer
			res, err := mint(t, proc, handler.RequestData{SessionName: tt.requested}, &buf)
			if tt.err != nil {
				require.ErrorIs(t, err, tt.err)
				assert.Zero(t, signer.calls)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.wantName, res.SessionName)
			assert.Equal(t, tt.wantName, cons.lastWI.name)
			rec := sink.last(t)
			assert.Equal(t, tt.wantSource, rec["sessionNameSource"])
			if tt.requested == "" {
				assert.NotContains(t, rec, "requestedSessionName")
			} else {
				assert.Equal(t, strings.NewReplacer(" ", "=", "!", "=").Replace(tt.requested), rec["requestedSessionName"])
			}
		})
	}
}

func TestProcessMintSourceIdentity(t *testing.T) {
	inbound := "token.actions.githubusercontent.com"
	tests := []struct {
		name      string
		tmpl      string
		overflow  string
		want      string
		truncated bool
		err       error
	}{
		{"default", "", "", inbound + "=org=repo" + handler.SourceIdentityTail([]string{inbound, "org/repo"}), false, nil},
		{"request_id", "{request_id}", "", "req-1", false, nil},
		{"claim", "{claim:repository}", "", "org=repo" + handler.SourceIdentityTail([]string{"org/repo"}), false, nil},
		{"truncate", strings.Repeat("a", 70), "", strings.Repeat("a", 52) + handler.SourceIdentityTail(nil), true, nil},
		{"reject_overflow", strings.Repeat("a", 70), config.IdPOverflowReject, "", false, handler.ErrIdPSourceIdentityInvalid},
		{"too_short", "a", "", "", false, handler.ErrIdPSourceIdentityInvalid},
		{"missing_claim", "{claim:nope}", "", "", false, handler.ErrIdPSourceIdentityInvalid},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := idpConfig(t, true, "", func(c *config.Config) {
				if tt.tmpl != "" {
					c.IdP.SourceIdentity = tt.tmpl
				}
				if tt.overflow != "" {
					c.IdP.SourceIdentityOverflow = tt.overflow
				}
			})
			cons := mockWI(t)
			proc, sink, signer := idpProcessorFor(t, cfg, cons, idpClaims(nil))
			var buf bytes.Buffer
			res, err := mint(t, proc, handler.RequestData{}, &buf)
			if tt.err != nil {
				require.ErrorIs(t, err, tt.err)
				assert.Zero(t, signer.calls)
				assert.Zero(t, cons.wiCalls)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.want, res.SourceIdentity)
			payload, err := base64.RawURLEncoding.DecodeString(strings.Split(cons.lastWI.token, ".")[1])
			require.NoError(t, err)
			var minted map[string]any
			require.NoError(t, json.Unmarshal(payload, &minted))
			assert.Equal(t, tt.want, minted["https://aws.amazon.com/source_identity"])
			assert.Equal(t, tt.truncated, sink.last(t)["sourceIdentityTruncated"] == true)
		})
	}
}

func TestProcessMintExchangeDenyAuditsSourceIdentity(t *testing.T) {
	for _, logValues := range []bool{true, false} {
		t.Run(fmt.Sprintf("log_claim_values=%t", logValues), func(t *testing.T) {
			cfg := idpConfig(t, true, "", func(c *config.Config) {
				c.LogClaimValues = logValues
				c.IdP.SourceIdentity = strings.Repeat("a", 70)
			})
			cons := mockWI(t)
			cons.wiErr = fmt.Errorf("%w: %w", gtvaws.ErrWebIdentityDenied, &smithy.GenericAPIError{Code: "AccessDenied"})
			proc, sink, _ := idpProcessorFor(t, cfg, cons, idpClaims(nil))
			var buf bytes.Buffer
			_, err := mint(t, proc, handler.RequestData{}, &buf)
			require.ErrorIs(t, err, handler.ErrIdPExchangeDenied)
			rec := sink.last(t)
			assert.Equal(t, "deny", rec["decision"])
			assert.Equal(t, true, rec["sourceIdentityTruncated"])
			if logValues {
				assert.Equal(t, strings.Repeat("a", 52)+handler.SourceIdentityTail(nil), rec["sourceIdentity"])
			} else {
				assert.NotContains(t, rec, "sourceIdentity")
			}
		})
	}
}

func TestProcessMintAuditsSourceIdentityClaims(t *testing.T) {
	const iss = "https://gitlab.example.com"
	long := strings.Repeat("x", 70) + "@example.com"
	exchangeDenied := fmt.Errorf("%w: %w", gtvaws.ErrWebIdentityDenied, &smithy.GenericAPIError{Code: "AccessDenied"})

	for _, tc := range []struct {
		name, claim, value, wantKey, overflow string
		logValues                             bool
		stsErr, wantErr                       error
	}{
		{name: "truncated", claim: "email", value: long, wantKey: "email", logValues: true},
		{name: "sanitized", claim: "email", value: "bob smith/ops@example.com", wantKey: "email", logValues: true},
		{name: "aliased", claim: "repository", value: "org/repo x", wantKey: "repo", logValues: true},
		{name: "exchange denied", claim: "email", value: long, wantKey: "email", logValues: true, stsErr: exchangeDenied, wantErr: handler.ErrIdPExchangeDenied},
		{name: "overflow rejected", claim: "email", value: long, wantKey: "email", overflow: config.IdPOverflowReject, logValues: true, wantErr: handler.ErrIdPSourceIdentityInvalid},
		{name: "claim logging off", claim: "email", value: long},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := idpConfig(t, true, "", func(c *config.Config) {
				c.Issuers = []config.IssuerConfig{{
					Issuer: iss, Provider: "generic", Audiences: []string{"sts.amazonaws.com"},
					ClaimMappings: map[string]string{"subject": "project_path"},
				}}
				c.RoleMappings[0].Issuer = iss
				c.IdP.SourceIdentity = "{issuer}:{claim:" + tc.claim + "}"
				c.IdP.SourceIdentityOverflow = tc.overflow
				c.LogClaimValues = tc.logValues
			})
			cons := mockWI(t)
			cons.wiErr = tc.stsErr
			ext := &fixedExtractor{claims: &types.Claims{
				Issuer: iss, Subject: "org/repo", Sub: "u-1", Audience: jwt.ClaimStrings{"sts.amazonaws.com"},
				Raw: map[string]any{"project_path": "org/repo", tc.claim: tc.value, "secret_note": "unreferenced", "sub": "u-1"},
			}}
			proc, sink, _ := idpProcessorFor(t, cfg, cons, ext)
			var buf bytes.Buffer
			_, err := mint(t, proc, handler.RequestData{}, &buf)
			require.ErrorIs(t, err, tc.wantErr)

			if !tc.logValues {
				require.NotContains(t, sink.at(t, 0), "claims")
				require.NotContains(t, sink.dump(t)+buf.String(), tc.value)
				return
			}
			require.Equal(t, map[string]any{"project_path": "org/repo", tc.wantKey: tc.value}, sink.at(t, 0)["claims"])
		})
	}
}

func TestProcessMintSourceIdentityClaimOff(t *testing.T) {
	tests := []struct {
		name string
		tmpl string
	}{
		{"default_template", ""},
		{"missing_claim_template", "{claim:nope}"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := idpConfig(t, true, "", func(c *config.Config) {
				c.LogClaimValues = true
				off := false
				c.IdP.IncludeSourceIdentity = &off
				if tt.tmpl != "" {
					c.IdP.SourceIdentity = tt.tmpl
				}
			})
			proc, sink, _ := idpProcessorFor(t, cfg, mockWI(t), idpClaims(nil))
			var buf bytes.Buffer
			res, err := mint(t, proc, handler.RequestData{}, &buf)
			require.NoError(t, err)
			assert.Empty(t, res.SourceIdentity)
			assert.NotContains(t, sink.last(t), "sourceIdentity")
		})
	}
}

func TestProcessMintSourceIdentityFrozenAtColdStart(t *testing.T) {
	cfg := idpConfig(t, true, "", func(c *config.Config) {
		c.LogClaimValues = true
		c.IdP.SourceIdentity = "{request_id}"
	})
	signer := &countingSigner{Signer: idptest.NewSigner(t)}
	svc := idpService(t, cfg, signer, nil)
	cfg.IdP.SourceIdentity = "swapped-literal"
	cfg.IdP.SourceIdentityOverflow = config.IdPOverflowReject
	sink := &fakeAuditSink{}
	proc := handler.NewRequestProcessor(config.NewStaticProvider(cfg), mockWI(t), idpClaims(nil), sink, "apigatewayv2").WithIdP(svc)

	var buf bytes.Buffer
	res, err := mint(t, proc, handler.RequestData{}, &buf)
	require.NoError(t, err)
	assert.Equal(t, "req-1", res.SourceIdentity)
	assert.Equal(t, "req-1", sink.last(t)["sourceIdentity"])
}

func TestProcessMintPassesSessionPolicy(t *testing.T) {
	const policy = `{"Version":"2012-10-17","Statement":[]}`
	cfg := idpConfig(t, true, policy)
	cons := mockWI(t)
	proc, sink, _ := idpProcessorFor(t, cfg, cons, idpClaims(nil))
	var buf bytes.Buffer
	_, err := mint(t, proc, handler.RequestData{}, &buf)
	require.NoError(t, err)
	require.NotNil(t, cons.lastWI.policy)
	require.JSONEq(t, policy, *cons.lastWI.policy)
	assert.NotEmpty(t, sink.last(t)["sessionPolicyRef"])
}

func TestProcessMintExchangeErrors(t *testing.T) {
	stsAPIErr := func(code string) error { return &smithy.GenericAPIError{Code: code, Message: "m"} }
	roleMax := fmt.Errorf("%w: %w", gtvaws.ErrWebIdentityDurationExceedsRoleMax, stsAPIErr("ValidationError"))
	sendErr := func(err error) error {
		return &smithy.OperationError{ServiceID: "STS", OperationName: "AssumeRoleWithWebIdentity", Err: &smithyhttp.RequestSendError{
			Err: &url.Error{Op: "Post", URL: "https://sts.amazonaws.com/", Err: err},
		}}
	}
	tests := []struct {
		name  string
		wiErr error
		want  error
		code  string
		kind  string
	}{
		{"denied", fmt.Errorf("%w: %w", gtvaws.ErrWebIdentityDenied, stsAPIErr("AccessDenied")), handler.ErrIdPExchangeDenied, "AccessDenied", ""},
		{"unavailable", fmt.Errorf("%w: %w", gtvaws.ErrWebIdentityUnavailable, stsAPIErr("IDPCommunicationError")), handler.ErrIdPExchangeUnavailable, "IDPCommunicationError", ""},
		{"role_max", roleMax, handler.ErrDurationExceedsRoleMax, "ValidationError", ""},
		{"packed", fmt.Errorf("%w: %w", gtvaws.ErrWebIdentityPackedPolicyTooLarge, stsAPIErr("PackedPolicyTooLarge")), handler.ErrIdPTokenTooLarge, "PackedPolicyTooLarge", ""},
		{"api_code", stsAPIErr("Throttling"), handler.ErrAssumeRoleFailed, "Throttling", ""},
		{"no_api_code", errBoom, handler.ErrAssumeRoleFailed, "", "other"},
		{"timeout", fmt.Errorf("sts: %w", context.DeadlineExceeded), handler.ErrAssumeRoleFailed, "", "timeout"},
		{"canceled", fmt.Errorf("sts: %w", context.Canceled), handler.ErrAssumeRoleFailed, "", "canceled"},
		{"transport_timeout", sendErr(&net.OpError{Op: "dial", Net: "tcp", Err: os.ErrDeadlineExceeded}), handler.ErrAssumeRoleFailed, "", "timeout"},
		{"wrapped_transport_timeout", sendErr(fmt.Errorf("read: %w", &net.OpError{Op: "read", Net: "tcp", Err: os.ErrDeadlineExceeded})), handler.ErrAssumeRoleFailed, "", "timeout"},
		{"wrapped_dns_timeout", sendErr(fmt.Errorf("lookup: %w", &net.DNSError{Err: "i/o timeout", Name: "sts.amazonaws.com", IsTimeout: true})), handler.ErrAssumeRoleFailed, "", "timeout"},
		{"network", sendErr(&net.OpError{Op: "dial", Net: "tcp", Err: &net.DNSError{Err: "no such host", Name: "sts.amazonaws.com"}}), handler.ErrAssumeRoleFailed, "", "network"},
		{"account_not_allowed", fmt.Errorf("%w: %s", gtvaws.ErrAccountNotAllowed, testRoleARN), handler.ErrAccountNotAllowed, "", ""},
		{"incomplete_credentials", gtvaws.ErrWebIdentityIncompleteCredentials, handler.ErrAssumeRoleFailed, "", "incomplete_credentials"},
	}
	for _, tt := range tests {
		for _, lcv := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/lcv=%t", tt.name, lcv), func(t *testing.T) {
				cfg := idpConfig(t, true, "", func(c *config.Config) { c.LogClaimValues = lcv })
				cons := mockWI(t)
				cons.wiErr = tt.wiErr
				proc, sink, _ := idpProcessorFor(t, cfg, cons, idpClaims(nil))
				var buf bytes.Buffer
				res, err := mint(t, proc, handler.RequestData{}, &buf)
				require.ErrorIs(t, err, tt.want)
				assert.Nil(t, res)
				rec := sink.last(t)
				assert.Equal(t, "deny", rec["decision"])
				switch {
				case errors.Is(tt.wiErr, gtvaws.ErrAccountNotAllowed):
					assert.Equal(t, "account_check", rec["stage"])
					assert.Equal(t, "target account not allowed", rec["reason"])
					assert.NotEmpty(t, rec["tokenId"])
				default:
					reason := "sts error: " + tt.code
					if tt.kind != "" {
						reason = "exchange failed: " + tt.kind
					}
					assert.Equal(t, "idp_exchange", rec["stage"])
					assert.Equal(t, reason, rec["reason"])
					assert.ErrorContains(t, err, reason)
					ev := logEvent(t, &buf, "idp.exchange.failure")
					assert.Equal(t, tt.code, ev["stsErrorCode"])
					kind, hasKind := ev["failureKind"]
					assert.Equal(t, tt.kind != "", hasKind)
					if hasKind {
						assert.Equal(t, tt.kind, kind)
					}
				}
			})
		}
	}
}

// logEvent returns the first JSON log line in buf with the given eventType.
func logEvent(t *testing.T, buf *bytes.Buffer, eventType string) map[string]any {
	t.Helper()
	for _, m := range logRecords(t, buf) {
		if m["eventType"] == eventType {
			return m
		}
	}
	t.Fatalf("no %s log event", eventType)
	return nil
}

func TestProcessMintSessionPolicyReadFailureDeniesBeforeMint(t *testing.T) {
	cfg := idpConfig(t, true, "", func(c *config.Config) {
		c.S3SessionPolicyBucket = "policies"
		c.RoleMappings[0].SessionPolicyFile = "scoped.json"
	})
	cons := mockWI(t)
	proc, sink, signer := idpProcessorFor(t, cfg, cons, idpClaims(nil))
	var buf bytes.Buffer
	res, err := mint(t, proc, handler.RequestData{}, &buf)
	require.ErrorIs(t, err, handler.ErrSessionPolicyAccess)
	assert.Nil(t, res)
	assert.Zero(t, signer.calls)
	assert.Zero(t, cons.wiCalls)
	rec := sink.last(t)
	assert.Equal(t, "deny", rec["decision"])
	assert.Equal(t, "session_policy", rec["stage"])
}

func TestProcessMintNamesTheSourceIssuer(t *testing.T) {
	cfg := idpConfig(t, true, "", func(c *config.Config) {
		c.IdP.SubjectTemplate = "{source_issuer}#{source_subject}#{role_arn}"
	})
	proc, _, signer := idpProcessorFor(t, cfg, mockWI(t), idpClaims(nil))
	var buf bytes.Buffer
	_, err := mint(t, proc, handler.RequestData{}, &buf)
	require.NoError(t, err)
	claims := signer.lastClaims(t)
	assert.Equal(t, testIssuer+"#org/repo#"+testRoleARN, claims["sub"])
	assert.Equal(t, testIssuer, claims["src_iss"])
}

func TestProcessMintSignErrors(t *testing.T) {
	bigRaw := map[string]any{"repository": "org/repo"}
	bigSpec := map[string]string{}
	for i := range 50 {
		k := fmt.Sprintf("c%02d", i) + strings.Repeat("k", 120)
		bigRaw[k] = strings.Repeat("v", 256)
		bigSpec[k] = k
	}
	tests := []struct {
		name    string
		signErr error
		loadErr error
		tmpl    string
		subTmpl string
		subject string
		spec    map[string]string
		raw     map[string]any
		want    error
		reason  string
		signed  int
	}{
		{name: "sign_failure", signErr: errBoom, want: handler.ErrIdPUnavailable, reason: "idp token signing failed", signed: 1},
		{name: "too_large", spec: bigSpec, raw: bigRaw, want: handler.ErrIdPTokenTooLarge},
		{name: "loader_error", loadErr: errBoom, want: handler.ErrIdPUnavailable},
		{name: "invalid_subject", subTmpl: "{source_issuer}#{source_subject}#{role_arn}", subject: "org/my repo", want: handler.ErrIdPSubjectInvalid},
		{name: "source_identity", tmpl: "{claim:nope}", want: handler.ErrIdPSourceIdentityInvalid, reason: `source identity could not be derived for this request: claim "nope" is missing`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := idpConfig(t, true, "", func(c *config.Config) {
				if tt.tmpl != "" {
					c.IdP.SourceIdentity = tt.tmpl
				}
				if tt.spec != nil {
					c.Issuers[0].SessionTags = tt.spec
				}
				if tt.subTmpl != "" {
					c.IdP.SubjectTemplate = tt.subTmpl
					c.RoleMappings[0].Subject = config.Patterns{"org/.+"}
				}
			})
			cons := mockWI(t)
			signer := &countingSigner{Signer: idptest.NewSigner(t), err: tt.signErr}
			sink := &fakeAuditSink{}
			ext := idpClaims(tt.raw)
			if tt.subject != "" {
				ext = &fixedExtractor{claims: allowClaims(tt.subject)}
			}
			proc := handler.NewRequestProcessor(config.NewStaticProvider(cfg), cons, ext, sink, "apigatewayv2").
				WithIdP(idpService(t, cfg, signer, tt.loadErr))
			var buf bytes.Buffer
			res, err := mint(t, proc, handler.RequestData{}, &buf)
			require.ErrorIs(t, err, tt.want)
			assert.Nil(t, res)
			assert.Equal(t, tt.signed, signer.calls)
			assert.Zero(t, cons.wiCalls)
			rec := sink.last(t)
			assert.Equal(t, "deny", rec["decision"])
			assert.Equal(t, "idp_mint", rec["stage"])
			assert.Equal(t, cmp.Or(tt.reason, tt.want.Error()), rec["reason"])
		})
	}
}

func TestProcessMintNeverReturnsToken(t *testing.T) {
	cfg := idpConfig(t, true, "")
	cons := mockWI(t)
	proc, _, _ := idpProcessorFor(t, cfg, cons, idpClaims(nil))
	var buf bytes.Buffer
	res, err := mint(t, proc, handler.RequestData{}, &buf)
	require.NoError(t, err)
	b, err := json.Marshal(res)
	require.NoError(t, err)
	assert.NotContains(t, string(b), "eyJ")
	assert.NotContains(t, string(b), `token"`)
	assert.NotContains(t, string(b), cons.lastWI.token)
}

func TestProcessMintNeverLogsCredentials(t *testing.T) {
	cfg := idpConfig(t, true, "", func(c *config.Config) { c.LogClaimValues = true })
	cons := mockWI(t)
	proc, sink, _ := idpProcessorFor(t, cfg, cons, idpClaims(nil))
	var buf bytes.Buffer
	_, err := mint(t, proc, handler.RequestData{}, &buf)
	require.NoError(t, err)
	assert.Equal(t, "AKIAEXAMPLE", sink.last(t)["accessKeyId"])
	for _, sec := range []string{testSecret, testSessTok, cons.lastWI.token} {
		assert.NotContains(t, sink.dump(t), sec)
		assert.NotContains(t, buf.String(), sec)
	}
}

func TestProcessMintNeverLeaksTokenSegments(t *testing.T) {
	tests := []struct {
		name string
		lcv  bool
		echo bool
	}{
		{"success_lcv_off", false, false},
		{"success_lcv_on", true, false},
		{"echo_lcv_off", false, true},
		{"echo_lcv_on", true, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := idpConfig(t, true, "", func(c *config.Config) { c.LogClaimValues = tt.lcv })
			cons := mockWI(t)
			cons.wiErrEchoToken = tt.echo
			proc, sink, _ := idpProcessorFor(t, cfg, cons, idpClaims(nil))
			var buf bytes.Buffer
			_, err := mint(t, proc, handler.RequestData{}, &buf)
			if tt.echo {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
			}
			segs := strings.Split(cons.lastWI.token, ".")
			require.Len(t, segs, 3)
			for i, seg := range segs {
				assert.NotContains(t, sink.dump(t), seg, "audit segment %d", i)
				assert.NotContains(t, buf.String(), seg, "log segment %d", i)
				if err != nil {
					assert.NotContains(t, err.Error(), seg, "error segment %d", i)
				}
			}
		})
	}
}

func TestProcessMintRedactsSourceIdentity(t *testing.T) {
	srcID := "token.actions.githubusercontent.com=org=repo" + handler.SourceIdentityTail([]string{"token.actions.githubusercontent.com", "org/repo"})
	tests := []struct {
		name      string
		lcv       bool
		requested string
		wantName  string
	}{
		{"off_default_name", false, "", "test"},
		{"on_default_name", true, "", "test"},
		{"off_request_name", false, "asked", "asked"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := idpConfig(t, true, "", func(c *config.Config) {
				c.LogClaimValues = tt.lcv
				c.RoleMappings[0].AllowSessionName = true
			})
			proc, sink, _ := idpProcessorFor(t, cfg, mockWI(t), idpClaims(nil))
			var buf bytes.Buffer
			_, err := mint(t, proc, handler.RequestData{SessionName: tt.requested}, &buf)
			require.NoError(t, err)
			audit, logs := sink.dump(t), buf.String()

			assert.Contains(t, audit, `"sessionName":"`+tt.wantName+`"`, "audit sessionName")
			assert.Contains(t, logs, `"sessionName":"`+tt.wantName+`"`, "log sessionName")
			assert.Equal(t, tt.lcv, strings.Contains(audit, srcID), "audit sourceIdentity")
			assert.Equal(t, tt.lcv, strings.Contains(logs, srcID), "log sourceIdentity")
		})
	}
}

func TestProcessRequestRouting(t *testing.T) {
	only := func(c *config.Config) { c.IdP.Only = true }
	tagOnly := func(c *config.Config) {
		c.RoleMappings[0].Roles = handler.RoleEntries("arn:aws:iam::111111111111:role/mapped")
		c.TagAuth = &config.TagAuth{Enabled: true, TagPrefix: "aow/"}
	}
	tests := []struct {
		name      string
		mutate    func(*config.Config)
		optedIn   bool
		duration  int32
		wantErr   error
		wantWI    int
		wantAR    int
		wantDur   int32
		noSvc     bool
		wantStage string
		tagAuth   bool
	}{
		{name: "opted_in_uses_idp", optedIn: true, wantWI: 1},
		{name: "not_opted_in_uses_assume_role", duration: 3600, wantAR: 1},
		{name: "not_opted_in_over_1h", duration: 3601, wantErr: handler.ErrIdPNotPermitted, wantStage: "duration"},
		{name: "kill_switch_within_1h_uses_assume_role", mutate: func(c *config.Config) { c.IdP.Enabled = false }, optedIn: true, wantAR: 1},
		{name: "kill_switch_over_1h", mutate: func(c *config.Config) { c.IdP.Enabled = false }, optedIn: true, duration: 7200, wantErr: handler.ErrIdPUnavailable, wantStage: "idp_unavailable"},
		{name: "ceiling_over_1h_uses_idp_within_1h", mutate: func(c *config.Config) { c.RoleMappings[0].MaxSessionDuration = 4 * time.Hour }, duration: 900, wantWI: 1},
		{name: "ceiling_over_1h_uses_idp_over_1h", mutate: func(c *config.Config) { c.RoleMappings[0].MaxSessionDuration = 4 * time.Hour }, duration: 7200, wantWI: 1},
		{name: "ceiling_1h_uses_assume_role", mutate: func(c *config.Config) { c.RoleMappings[0].MaxSessionDuration = time.Hour }, duration: 3600, wantAR: 1},
		{name: "ceiling_over_1h_kill_switch_over_1h", mutate: func(c *config.Config) {
			c.RoleMappings[0].MaxSessionDuration = 4 * time.Hour
			c.IdP.Enabled = false
		}, duration: 7200, wantErr: handler.ErrIdPUnavailable},
		{name: "over_12h_invalid", optedIn: true, duration: 43201, wantErr: handler.ErrInvalidDuration},

		{name: "only_plain_short_uses_idp", mutate: only, duration: 1800, wantWI: 1, wantDur: 1800},
		{name: "only_plain_omitted_uses_idp", mutate: only, wantWI: 1, wantDur: 3600},
		{name: "only_opted_in_uses_idp", mutate: only, optedIn: true, duration: 900, wantWI: 1, wantDur: 900},
		{name: "only_disabled_short_unavailable", mutate: func(c *config.Config) { only(c); c.IdP.Enabled = false }, duration: 900, wantErr: handler.ErrIdPUnavailable, wantStage: "idp_unavailable"},
		{name: "only_disabled_omitted_unavailable", mutate: func(c *config.Config) { only(c); c.IdP.Enabled = false }, optedIn: true, wantErr: handler.ErrIdPUnavailable, wantStage: "idp_unavailable"},
		{name: "only_no_service_unavailable", mutate: only, duration: 900, wantErr: handler.ErrIdPUnavailable, noSvc: true, wantStage: "idp_unavailable"},
		{name: "only_over_1h_plain_exceeds_cap", mutate: only, duration: 7200, wantErr: handler.ErrDurationExceedsCap, wantStage: "duration"},
		{name: "only_tag_grant_uses_idp", mutate: func(c *config.Config) { only(c); tagOnly(c) }, duration: 900, wantWI: 1, wantDur: 900, tagAuth: true},
		{name: "only_tag_grant_over_1h_exceeds_cap", mutate: func(c *config.Config) { only(c); tagOnly(c) }, duration: 7200, wantErr: handler.ErrDurationExceedsCap, tagAuth: true},
		{name: "only_off_tag_grant_uses_assume_role", mutate: tagOnly, duration: 900, wantAR: 1, wantDur: 900, tagAuth: true},

		{name: "session_duration_omitted_idp", mutate: func(c *config.Config) { c.RoleMappings[0].SessionDuration = 30 * time.Minute }, optedIn: true, wantWI: 1, wantDur: 1800},
		{name: "session_duration_over_1h_omitted_kill_switch_caps_1h", mutate: func(c *config.Config) {
			c.RoleMappings[0].SessionDuration = 6 * time.Hour
			c.RoleMappings[0].MaxSessionDuration = 12 * time.Hour
			c.IdP.Enabled = false
		}, wantAR: 1, wantDur: 3600},
		{name: "session_duration_over_1h_explicit_kill_switch_unavailable", mutate: func(c *config.Config) {
			c.RoleMappings[0].SessionDuration = 6 * time.Hour
			c.RoleMappings[0].MaxSessionDuration = 12 * time.Hour
			c.IdP.Enabled = false
		}, duration: 21600, wantErr: handler.ErrIdPUnavailable, wantDur: 21600},
		{name: "session_duration_over_1h_omitted_no_service_caps_1h", mutate: func(c *config.Config) {
			c.RoleMappings[0].SessionDuration = 6 * time.Hour
			c.RoleMappings[0].MaxSessionDuration = 12 * time.Hour
		}, noSvc: true, wantAR: 1, wantDur: 3600},
		{name: "session_duration_only_sends_exchange_value", mutate: func(c *config.Config) {
			only(c)
			c.RoleMappings[0].SessionDuration = 30 * time.Minute
		}, wantWI: 1, wantDur: 1800},
		{name: "tag_grant_omitted_duration_defaults_1h", mutate: tagOnly, wantAR: 1, wantDur: 3600, tagAuth: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var mutate []func(*config.Config)
			if tt.mutate != nil {
				mutate = append(mutate, tt.mutate)
			}
			cfg := idpConfig(t, tt.optedIn, "", mutate...)
			cons := mockWI(t)
			if tt.tagAuth {
				cons.tags = map[string]string{"aow/subject": "org/repo"}
			}
			proc, sink, signer := idpProcessorFor(t, cfg, cons, idpClaims(nil))
			if tt.noSvc {
				proc = handler.NewRequestProcessor(config.NewStaticProvider(cfg), cons, idpClaims(nil), sink, "apigatewayv2")
			}
			var buf bytes.Buffer
			_, err := mint(t, proc, handler.RequestData{DurationSeconds: tt.duration}, &buf)
			if tt.wantErr != nil {
				require.ErrorIs(t, err, tt.wantErr)
				assert.Zero(t, signer.calls)
				assert.Equal(t, "deny", sink.last(t)["decision"])
				if tt.wantDur != 0 {
					assert.EqualValues(t, tt.wantDur, sink.last(t)["durationSeconds"])
				}
				if tt.wantStage != "" {
					assert.Equal(t, tt.wantStage, sink.last(t)["stage"])
				}
			} else {
				require.NoError(t, err)
			}
			assert.Equal(t, tt.wantWI, cons.wiCalls)
			assert.Equal(t, tt.wantAR, cons.assumeCalls)
			switch {
			case tt.wantDur == 0:
			case tt.wantWI > 0:
				assert.Equal(t, tt.wantDur, cons.lastWI.duration)
			case tt.wantAR > 0:
				assert.Equal(t, tt.wantDur, cons.gotDuration)
			}
			if tt.tagAuth && tt.wantWI > 0 {
				assert.EqualValues(t, 3600, sink.last(t)["idpSessionCapSeconds"])
			}
		})
	}
}

func TestDenyAfterDurationResolutionRecordsDuration(t *testing.T) {
	tests := []struct {
		name     string
		idpToken bool
		max      time.Duration
		badName  bool
		want     int
	}{
		{"assume_role_default_1h", false, 0, false, 3600},
		{"assume_role_capped_by_mapping_max", false, 15 * time.Minute, false, 900},
		{"idp_default_1h", true, 0, false, 3600},
		{"session_name_deny_default_1h", false, 0, true, 3600},
		{"session_name_deny_capped_by_mapping_max", false, 15 * time.Minute, true, 900},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := idpConfig(t, tt.idpToken, "", func(c *config.Config) {
				c.RoleMappings[0].MaxSessionDuration = tt.max
				c.RoleMappings[0].AllowSessionName = tt.badName
			})
			cons := mockWI(t)
			cons.assumeErr, cons.wiErr = errors.New("sts down"), errors.New("sts down")
			proc, sink, _ := idpProcessorFor(t, cfg, cons, idpClaims(nil))
			var buf bytes.Buffer
			req := handler.RequestData{}
			if tt.badName {
				req.SessionName = "bad name!"
			}
			_, err := mint(t, proc, req, &buf)
			require.Error(t, err)
			if tt.badName {
				require.ErrorIs(t, err, handler.ErrInvalidSessionName)
			}
			assert.Equal(t, tt.idpToken, cons.wiCalls == 1)
			rec := sink.last(t)
			assert.Equal(t, "deny", rec["decision"])
			assert.EqualValues(t, tt.want, rec["durationSeconds"])
		})
	}
}

func TestSessionLifetimeOutcomeTable(t *testing.T) {
	type cell struct {
		wantDur int32
		wantErr error
	}
	rows := []struct {
		name         string
		session, max time.Duration
		cells        [3]cell
	}{
		{"nothing set", 0, 0, [3]cell{{3600, nil}, {1800, nil}, {0, handler.ErrIdPNotPermitted}}},
		{"session 30m", 30 * time.Minute, 0, [3]cell{{1800, nil}, {1800, nil}, {0, handler.ErrIdPNotPermitted}}},
		{"max 30m", 0, 30 * time.Minute, [3]cell{{1800, nil}, {1800, nil}, {0, handler.ErrIdPNotPermitted}}},
		{"max 12h", 0, 12 * time.Hour, [3]cell{{3600, nil}, {1800, nil}, {21600, nil}}},
		{"max 12h session 2h", 2 * time.Hour, 12 * time.Hour, [3]cell{{7200, nil}, {1800, nil}, {21600, nil}}},
	}
	requests := [3]int32{0, 1800, 21600}
	for _, row := range rows {
		for i, req := range requests {
			t.Run(fmt.Sprintf("%s/request_%d", row.name, req), func(t *testing.T) {
				cfg := idpConfig(t, false, "", func(c *config.Config) {
					c.RoleMappings[0].SessionDuration = row.session
					c.RoleMappings[0].MaxSessionDuration = row.max
				})
				cons := mockWI(t)
				proc, sink, _ := idpProcessorFor(t, cfg, cons, idpClaims(nil))
				var buf bytes.Buffer
				_, err := mint(t, proc, handler.RequestData{DurationSeconds: req}, &buf)
				if req == 0 {
					assert.NotContains(t, sink.last(t), "requestedDurationSeconds")
				} else {
					assert.EqualValues(t, req, sink.last(t)["requestedDurationSeconds"])
				}
				want := row.cells[i]
				if want.wantErr != nil {
					require.ErrorIs(t, err, want.wantErr)
					assert.Zero(t, cons.wiCalls+cons.assumeCalls)
					return
				}
				require.NoError(t, err)
				got := cons.gotDuration
				if cons.wiCalls > 0 {
					got = cons.lastWI.duration
				}
				assert.Equal(t, want.wantDur, got)
			})
		}
	}
}

func TestIdPOnlyAfterReload(t *testing.T) {
	tests := []struct {
		name      string
		startOnly bool
		live      func(*config.Config)
		wantWI    int
		wantAR    int
	}{
		{"only_turned_off_uses_assume_role", true, func(c *config.Config) { c.IdP.Only = false }, 0, 1},
		{"only_turned_on_uses_idp", false, func(c *config.Config) { c.IdP.Only = true }, 1, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			built := idpConfig(t, false, "", func(c *config.Config) { c.IdP.Only = tt.startOnly })
			live := idpConfig(t, false, "", func(c *config.Config) { c.IdP.Only = tt.startOnly }, tt.live)
			cons := mockWI(t)
			signer := &countingSigner{Signer: idptest.NewSigner(t)}
			proc := handler.NewRequestProcessor(config.NewStaticProvider(live), cons, idpClaims(nil), &fakeAuditSink{}, "test").
				WithIdP(idpService(t, built, signer, nil))
			var buf bytes.Buffer
			_, err := mint(t, proc, handler.RequestData{DurationSeconds: 900}, &buf)
			require.NoError(t, err)
			assert.Equal(t, tt.wantWI, cons.wiCalls)
			assert.Equal(t, tt.wantAR, cons.assumeCalls)
		})
	}
}

func TestProcessRequestOverOneHourWithoutIdP(t *testing.T) {
	cfg := auditTestCfg(t, false, false)
	cons := mockConsumer(t)
	sink := &fakeAuditSink{}
	proc := handler.NewRequestProcessor(config.NewStaticProvider(cfg), cons, idpClaims(nil), sink, "test")
	_, err := proc.ProcessRequest(context.Background(), &handler.RequestData{Role: testRoleARN, DurationSeconds: 7200},
		validator.ExtractionInput{Token: "t"}, "req-1", slog.Default())
	require.ErrorIs(t, err, handler.ErrDurationExceedsCap)
	assert.Zero(t, cons.assumeCalls)
	assert.EqualValues(t, 7200, sink.last(t)["requestedDurationSeconds"])
}

func TestProcessRequestOverOneHourIdPBlockAddedAfterStartup(t *testing.T) {
	tests := []struct {
		name    string
		optedIn bool
		wantErr error
	}{
		{"opted_in_unavailable", true, handler.ErrIdPUnavailable},
		{"not_opted_in_not_permitted", false, handler.ErrIdPNotPermitted},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cons := mockWI(t)
			proc := handler.NewRequestProcessor(config.NewStaticProvider(idpConfig(t, tt.optedIn, "")), cons, idpClaims(nil), &fakeAuditSink{}, "test")
			_, err := proc.ProcessRequest(context.Background(), &handler.RequestData{Role: testRoleARN, DurationSeconds: 7200},
				validator.ExtractionInput{Token: "t"}, "req-1", slog.Default())
			require.ErrorIs(t, err, tt.wantErr)
			assert.Zero(t, cons.wiCalls)
			assert.Zero(t, cons.assumeCalls)
		})
	}
}

func TestProcessRequestOverOneHourAfterIdPBlockRemoved(t *testing.T) {
	built := idpConfig(t, true, "")
	live := idpConfig(t, false, "", func(c *config.Config) { c.IdP = nil })
	cons := mockWI(t)
	signer := &countingSigner{Signer: idptest.NewSigner(t)}
	proc := handler.NewRequestProcessor(config.NewStaticProvider(live), cons, idpClaims(nil), &fakeAuditSink{}, "test").
		WithIdP(idpService(t, built, signer, nil))
	var buf bytes.Buffer
	_, err := mint(t, proc, handler.RequestData{DurationSeconds: 7200}, &buf)
	require.ErrorIs(t, err, handler.ErrDurationExceedsCap)
	assert.Zero(t, signer.calls)
	assert.Zero(t, cons.wiCalls)
	assert.Zero(t, cons.assumeCalls)
}

func TestProcessRequestAuditActionAssumeRole(t *testing.T) {
	cfg := auditTestCfg(t, false, false)
	sink := &fakeAuditSink{}
	proc := handler.NewRequestProcessor(config.NewStaticProvider(cfg), mockConsumer(t), idpClaims(nil), sink, "test")
	_, err := proc.ProcessRequest(context.Background(), &handler.RequestData{Role: testRoleARN},
		validator.ExtractionInput{Token: "t"}, "req-1", slog.Default())
	require.NoError(t, err)
	assert.Equal(t, "assume_role", sink.last(t)["action"])
}

func TestProcessMintAuditFailureWithholdsCredentials(t *testing.T) {
	cfg := idpConfig(t, true, "", func(c *config.Config) {
		c.AuditRequired, c.LogToS3, c.LogBucket = true, true, "b"
	})
	proc, sink, _ := idpProcessorFor(t, cfg, mockWI(t), idpClaims(nil))
	sink.err = errors.New("s3 down")
	var buf bytes.Buffer
	res, err := mint(t, proc, handler.RequestData{}, &buf)
	require.ErrorIs(t, err, handler.ErrAuditWriteFailed)
	assert.Nil(t, res)
}

// stsFake is the STS/IAM layer under a real AwsConsumer; it records what AssumeRole sent.
type stsFake struct {
	lastAssume *sts.AssumeRoleInput
	lastWI     *sts.AssumeRoleWithWebIdentityInput
}

func (f *stsFake) creds() *ststypes.Credentials {
	exp := time.Now().Add(time.Hour)
	return &ststypes.Credentials{
		AccessKeyId: aws.String("AKIAEXAMPLE"), SecretAccessKey: aws.String(testSecret),
		SessionToken: aws.String(testSessTok), Expiration: &exp,
	}
}

func (f *stsFake) GetS3Object(context.Context, string, string, int) (io.ReadCloser, error) {
	return nil, errors.New("unused")
}

func (f *stsFake) GetS3ObjectIfChanged(context.Context, string, string, string, string, int) ([]byte, string, error) {
	return nil, "", errors.New("not implemented")
}
func (f *stsFake) AssumeRole(_ context.Context, in *sts.AssumeRoleInput) (*sts.AssumeRoleOutput, error) {
	f.lastAssume = in
	return &sts.AssumeRoleOutput{Credentials: f.creds()}, nil
}
func (f *stsFake) AssumeRoleWithWebIdentity(_ context.Context, in *sts.AssumeRoleWithWebIdentityInput) (*sts.AssumeRoleWithWebIdentityOutput, error) {
	f.lastWI = in
	return &sts.AssumeRoleWithWebIdentityOutput{Credentials: f.creds()}, nil
}
func (f *stsFake) GetRole(context.Context, *iam.GetRoleInput) (*iam.GetRoleOutput, error) {
	return &iam.GetRoleOutput{}, nil
}
func (f *stsFake) GetRoleAs(context.Context, *iam.GetRoleInput, aws.CredentialsProvider) (*iam.GetRoleOutput, error) {
	return &iam.GetRoleOutput{}, nil
}
func (f *stsFake) GetCallerAccount(context.Context) (string, error)   { return "123456789012", nil }
func (f *stsFake) GetCallerPartition(context.Context) (string, error) { return "aws", nil }
func (f *stsFake) GetCallerIdentityInfo(context.Context) (string, bool, error) {
	return "123456789012", false, nil
}

func captureConsumer(t *testing.T, cfg *config.Config) (*gtvaws.AwsConsumer, *stsFake) {
	t.Helper()
	f := &stsFake{}
	c := gtvaws.NewAwsConsumer(cfg)
	c.AWS = f
	return c, f
}

func TestSessionTagParity(t *testing.T) {
	many := map[string]string{}
	manyRaw := map[string]any{"repository": "org/repo"}
	for i := range 50 {
		k := fmt.Sprintf("t%02d", i)
		many[k] = k
		manyRaw[k] = "v"
	}
	tests := []struct {
		name       string
		issuerSpec map[string]string
		mapSpec    map[string]string
		raw        map[string]any
		transitive bool
		wantTags   int
	}{
		{"mixed_types", map[string]string{"s": "str", "n": "num", "b": "flag"},
			nil, map[string]any{"repository": "org/repo", "str": "v", "num": float64(42), "flag": true}, false, 3},
		{"missing_claim_skipped", map[string]string{"ok": "repository", "gone": "absent"},
			nil, nil, false, 1},
		{"capped_at_50", many, nil, manyRaw, false, 50},
		{"mapping_extras", map[string]string{"repo": "repository"}, map[string]string{"extra": "actor"},
			map[string]any{"repository": "org/repo", "actor": "octocat"}, false, 2},
		{"transitive", map[string]string{"repo": "repository"}, nil, nil, true, 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := idpConfig(t, true, "", func(c *config.Config) {
				c.LogClaimValues = true
				c.SessionTagsTransitive = tt.transitive
				c.Issuers[0].SessionTags = tt.issuerSpec
				c.RoleMappings[0].SessionTags = tt.mapSpec
			})
			cons, fake := captureConsumer(t, cfg)
			signer := &countingSigner{Signer: idptest.NewSigner(t)}
			sink := &fakeAuditSink{}
			classic := handler.NewRequestProcessor(config.NewStaticProvider(cfg), cons, idpClaims(tt.raw), sink, "apigatewayv2")
			proc := handler.NewRequestProcessor(config.NewStaticProvider(cfg), cons, idpClaims(tt.raw), sink, "apigatewayv2").
				WithIdP(idpService(t, cfg, signer, nil))

			_, err := classic.ProcessRequest(context.Background(), &handler.RequestData{Role: testRoleARN},
				validator.ExtractionInput{Token: "t"}, "req-1", slog.Default())
			require.NoError(t, err)
			var buf bytes.Buffer
			_, err = mint(t, proc, handler.RequestData{}, &buf)
			require.NoError(t, err)

			require.Len(t, fake.lastAssume.Tags, tt.wantTags)
			tagClaims, _ := signer.lastClaims(t)["https://aws.amazon.com/tags"].(map[string]any)
			require.NotNil(t, tagClaims)
			principal, _ := tagClaims["principal_tags"].(map[string]any)
			require.Len(t, principal, tt.wantTags)
			for _, tag := range fake.lastAssume.Tags {
				assert.Equal(t, []any{*tag.Value}, principal[*tag.Key], *tag.Key)
			}
			tokenTransitive := asStrings(tagClaims["transitive_tag_keys"])
			assert.ElementsMatch(t, fake.lastAssume.TransitiveTagKeys, tokenTransitive)
			if tt.transitive {
				assert.NotEmpty(t, tokenTransitive)
			}

			a, m := sink.at(t, 0), sink.at(t, 1)
			assert.Equal(t, a["sessionTags"], m["sessionTags"])
			assert.Equal(t, a["sessionTagKeys"], m["sessionTagKeys"])
		})
	}
}

func asStrings(v any) []string {
	var out []string
	items, _ := v.([]any)
	for _, i := range items {
		out = append(out, i.(string))
	}
	return out
}

func TestGitHubBotActorSessionTag(t *testing.T) {
	tests := []struct {
		name     string
		provider string
		wantTag  any
	}{
		{"github_rewrites", "github", "dependabot:bot"},
		{"generic_denies", "generic", nil},
	}
	for _, path := range []string{"assume_role", "mint"} {
		for _, tt := range tests {
			t.Run(path+"/"+tt.name, func(t *testing.T) {
				cfg := idpConfig(t, path == "mint", "", func(c *config.Config) {
					c.LogClaimValues = true
					c.Issuers[0].Provider = tt.provider
					c.Issuers[0].ClaimMappings = map[string]string{"subject": "repository"}
					c.Issuers[0].SessionTags = map[string]string{"actor": "actor"}
				})
				cons := mockWI(t)
				proc, sink, signer := idpProcessorFor(t, cfg, cons, idpClaims(map[string]any{"repository": "org/repo", "actor": "dependabot[bot]"}))
				var buf bytes.Buffer
				res, err := mint(t, proc, handler.RequestData{}, &buf)
				rec := sink.last(t)
				if tt.wantTag == nil {
					require.ErrorIs(t, err, handler.ErrSessionTagInvalid)
					assert.Nil(t, res)
					assert.Zero(t, cons.assumeCalls+cons.wiCalls+signer.calls)
					return
				}
				require.NoError(t, err)
				assert.Equal(t, map[string]any{"actor": tt.wantTag}, rec["sessionTags"])
				if path == "assume_role" {
					assert.Equal(t, map[string]string{"actor": "dependabot:bot"}, cons.gotSessionTags)
				}
			})
		}
	}
}

// formatCounter is a claim value that counts how often it is formatted into a session tag.
type formatCounter struct{ n *atomic.Int32 }

func (c formatCounter) String() string { c.n.Add(1); return "probe" }

func TestSessionTagsBuiltOncePerRequest(t *testing.T) {
	for _, path := range []string{"assume_role", "mint"} {
		t.Run(path, func(t *testing.T) {
			cfg := idpConfig(t, path == "mint", "", func(c *config.Config) {
				c.LogClaimValues = false
				c.Issuers[0].SessionTags = map[string]string{"probe": "probe"}
			})
			var n atomic.Int32
			raw := map[string]any{"repository": "org/repo", "probe": formatCounter{&n}}
			cons := mockWI(t)
			proc, _, _ := idpProcessorFor(t, cfg, cons, idpClaims(raw))
			var buf bytes.Buffer
			_, err := mint(t, proc, handler.RequestData{}, &buf)
			require.NoError(t, err)
			assert.Equal(t, int32(1), n.Load(), "session tags must be built exactly once per request")
		})
	}
}

func TestUnrepresentableSessionTagDenies(t *testing.T) {
	tests := []struct {
		name           string
		ref            any
		wantDeny       bool
		wantTags       map[string]any
		logClaimValues bool
	}{
		{"hash_in_branch", "refs/heads/dev#1", true, nil, false},
		{"hash_in_branch_audited_values", "refs/heads/dev#1", true, nil, true},
		{"over_length", "refs/heads/" + strings.Repeat("a", 250), true, nil, true},
		{"inexact_number", float64(1 << 53), true, nil, true},
		{"absent_claim_skipped", nil, false, map[string]any{"ok": "fine"}, true},
		{"valid", "refs/heads/main", false, map[string]any{"ok": "fine", "ref": "refs/heads/main"}, true},
	}
	for _, path := range []string{"assume_role", "mint"} {
		for _, tt := range tests {
			t.Run(path+"/"+tt.name, func(t *testing.T) {
				cfg := idpConfig(t, path == "mint", "", func(c *config.Config) {
					c.LogClaimValues = tt.logClaimValues
					c.Issuers[0].SessionTags = map[string]string{"ok": "good", "ref": "ref"}
				})
				raw := map[string]any{"repository": "org/repo", "good": "fine"}
				if tt.ref != nil {
					raw["ref"] = tt.ref
				}
				var buf bytes.Buffer
				prev := slog.Default()
				slog.SetDefault(idpLogger(&buf))
				t.Cleanup(func() { slog.SetDefault(prev) })

				cons := mockWI(t)
				proc, sink, signer := idpProcessorFor(t, cfg, cons, idpClaims(raw))
				res, err := mint(t, proc, handler.RequestData{}, &buf)
				rec := sink.last(t)

				if !tt.wantDeny {
					require.NoError(t, err)
					require.NotNil(t, res)
					assert.Equal(t, tt.wantTags, rec["sessionTags"])
					return
				}
				require.ErrorIs(t, err, handler.ErrSessionTagInvalid)
				assert.Nil(t, res)
				assert.Zero(t, cons.assumeCalls, "no credentials may be issued")
				assert.Zero(t, cons.wiCalls)
				assert.Zero(t, signer.calls, "no token may be minted")
				assert.Equal(t, "deny", rec["decision"])
				assert.Equal(t, "session_tags", rec["stage"])
				assert.Contains(t, rec["reason"], `"ref"`)
				assert.Nil(t, rec["sessionTagKeys"])
				assert.Equal(t, 1, strings.Count(buf.String(), `"eventType":"sts.session_tag.rejected"`))
				if s, ok := tt.ref.(string); ok {
					assert.NotContains(t, rec["reason"], s)
					if !tt.logClaimValues {
						assert.NotContains(t, sink.dump(t), s)
						assert.NotContains(t, buf.String(), s)
					}
				}
			})
		}
	}
}
