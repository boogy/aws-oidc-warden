package handler_test

// ProcessRequest end to end short of a frontend: authorization, tag-based
// authorization, the resolved role_session_name, and serving a request across
// a config hot-reload.
import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	iamtypes "github.com/aws/aws-sdk-go-v2/service/iam/types"
	ststypes "github.com/aws/aws-sdk-go-v2/service/sts/types"
	"github.com/aws/smithy-go"
	gtvaws "github.com/boogy/aws-oidc-warden/internal/aws"
	"github.com/boogy/aws-oidc-warden/internal/config"
	"github.com/boogy/aws-oidc-warden/internal/handler"
	"github.com/boogy/aws-oidc-warden/internal/types"
	"github.com/boogy/aws-oidc-warden/internal/validator"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const testIssuer = "https://token.actions.githubusercontent.com"

// fixedExtractor returns a fixed set of claims without touching any token.
type fixedExtractor struct{ claims *types.Claims }

func (f *fixedExtractor) Extract(_ context.Context, _ validator.ExtractionInput) (*types.Claims, error) {
	return f.claims, nil
}

// staticProvider builds a config.Provider that maps "org/repo" → "arn:aws:iam::123456789012:role/MyRole".
func staticProvider(t *testing.T) *config.Provider { return staticProviderMode(t, "") }

// albModeProvider is staticProvider with jwt_validation.mode "alb".
func albModeProvider(t *testing.T) *config.Provider { return staticProviderMode(t, "alb") }

func staticProviderMode(t *testing.T, mode string) *config.Provider {
	t.Helper()
	cfg := &config.Config{
		JWTValidation: config.JWTValidation{Mode: mode},
		Issuers: []config.IssuerConfig{{
			Issuer:    testIssuer,
			Provider:  "github",
			Audiences: []string{"sts.amazonaws.com"},
		}},
		RoleSessionName: "test",
		Cache:           &config.Cache{TTL: 0},
		RoleMappings: []config.RoleMapping{{
			Subject: config.Patterns{"org/repo"},
			Roles:   handler.RoleEntries("arn:aws:iam::123456789012:role/MyRole"),
		}},
	}
	if mode == "alb" {
		cfg.JWTValidation.ALBExpectedSigner = "arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/test/abc"
	}
	require.NoError(t, cfg.Validate())
	return config.NewStaticProvider(cfg)
}

// mockConsumer returns a fakeConsumer that successfully assumes any role.
func mockConsumer(t *testing.T) *fakeConsumer {
	t.Helper()
	exp := time.Now().Add(time.Hour)
	return &fakeConsumer{
		assumeOut: &ststypes.Credentials{
			AccessKeyId:     aws.String("AKID"),
			SecretAccessKey: aws.String("SECRET"),
			SessionToken:    aws.String("TOKEN"),
			Expiration:      &exp,
		},
		allowAccount: true,
	}
}

func TestProcessRequest_DelegatedMode(t *testing.T) {
	// extractor returns fixed claims without touching a token (delegated/apigw mode)
	ex := &fixedExtractor{claims: &types.Claims{
		Issuer: testIssuer, Subject: "org/repo",
		Repository: "org/repo",
		Ref:        "refs/heads/main",
		Actor:      "octocat",
	}}
	proc := handler.NewRequestProcessor(staticProvider(t), mockConsumer(t), ex, nil, "test")
	creds, err := proc.ProcessRequest(
		context.Background(),
		&handler.RequestData{Role: "arn:aws:iam::123456789012:role/MyRole"},
		validator.ExtractionInput{AuthorizerClaims: map[string]string{"repository": "org/repo"}},
		"req-123",
		slog.Default(),
	)
	require.NoError(t, err)
	assert.NotNil(t, creds)
}

// ---------- authorization ----------

// stubExtractor always returns an error to simulate extraction failure.
type stubExtractor struct{ err error }

func (s *stubExtractor) Extract(_ context.Context, _ validator.ExtractionInput) (*types.Claims, error) {
	return nil, s.err
}

func TestProcessRequest_TokenValidationErrorIsSentinel(t *testing.T) {
	cfg := &config.Config{
		Issuers: []config.IssuerConfig{{
			Issuer:    testIssuer,
			Provider:  "github",
			Audiences: []string{"sts.amazonaws.com"},
		}},
		RoleSessionName: "test",
		Cache:           &config.Cache{TTL: 0},
	}
	require.NoError(t, cfg.Validate())

	provider := config.NewStaticProvider(cfg)
	ex := &stubExtractor{err: errors.New("token is expired")}
	proc := handler.NewRequestProcessor(provider, nil, ex, nil, "test")

	_, err := proc.ProcessRequest(
		context.Background(),
		&handler.RequestData{Token: "t", Role: testRoleARN},
		validator.ExtractionInput{Token: "t"},
		"req-id",
		slog.Default(),
	)
	require.Error(t, err)
	assert.True(t, errors.Is(err, handler.ErrTokenValidationFailed),
		"expected ErrTokenValidationFailed in error chain, got: %v", err)
}

// ---------- tag-based authorization ----------

type tagModeExtractor struct{ claims *types.Claims }

func (e *tagModeExtractor) Extract(_ context.Context, _ validator.ExtractionInput) (*types.Claims, error) {
	return e.claims, nil
}

type fakeConsumer struct {
	tags            map[string]string
	tagsErr         error
	assumed         string
	gotSessionTags  map[string]string // session tags passed to AssumeRole (key -> value)
	gotTransitive   bool
	gotSessionName  string // STS session name passed to AssumeRole
	assumeOut       *ststypes.Credentials
	allowAccount    bool
	allowAccountErr error
	assumeErr       error

	assumeCalls int
	tagCalls    int
	wiCalls     int
	gotDuration int32
	lastWI      struct {
		role, name, token string
		policy            *string
		duration          int32
	}
	wiErr          error
	accountCfg     *config.Config
	granted        []string
	wiErrEchoToken bool // AssumeRoleWithWebIdentity fails with an error that quotes the token
}

func (f *fakeConsumer) GetS3Object(context.Context, string, string) (io.ReadCloser, error) {
	return nil, errors.New("not used")
}

func (f *fakeConsumer) GetS3ObjectIfChanged(context.Context, string, string, string, string) ([]byte, string, error) {
	return nil, "", errors.New("not implemented")
}
func (f *fakeConsumer) GetRoleTags(context.Context, string) (map[string]string, error) {
	f.tagCalls++
	return f.tags, f.tagsErr
}
func (f *fakeConsumer) NoteTagAuthGrant(role string) { f.granted = append(f.granted, role) }
func (f *fakeConsumer) IsTargetAccountAllowed(_ context.Context, cfg *config.Config, _ string) (bool, error) {
	f.accountCfg = cfg
	return f.allowAccount, f.allowAccountErr
}
func (f *fakeConsumer) AssumeRoleWithWebIdentity(_ context.Context, role, name, token string, policy *string, duration int32) (*ststypes.Credentials, error) {
	f.wiCalls++
	f.lastWI.role, f.lastWI.name, f.lastWI.token, f.lastWI.policy, f.lastWI.duration = role, name, token, policy, duration
	if f.wiErrEchoToken {
		return nil, fmt.Errorf("InvalidIdentityToken: %s", token)
	}
	if f.wiErr != nil {
		return nil, f.wiErr
	}
	exp := time.Now().Add(time.Hour)
	return &ststypes.Credentials{
		AccessKeyId:     aws.String("AKIAEXAMPLE"),
		SecretAccessKey: aws.String("SECRETEXAMPLEwJalr"),
		SessionToken:    aws.String("SESSIONTOKENEXAMPLEFwoG"),
		Expiration:      &exp,
	}, nil
}

// tagMap flattens STS session tags into key -> value.
func tagMap(tags []ststypes.Tag) map[string]string {
	m := make(map[string]string, len(tags))
	for _, t := range tags {
		m[aws.ToString(t.Key)] = aws.ToString(t.Value)
	}
	return m
}

func (f *fakeConsumer) AssumeRole(_ context.Context, roleARN, sessionName string, _ *string, duration *int32, tags []ststypes.Tag, transitive bool) (*ststypes.Credentials, error) {
	f.assumeCalls++
	f.gotTransitive = transitive
	if duration != nil {
		f.gotDuration = *duration
	}
	f.assumed = roleARN
	f.gotSessionName = sessionName
	f.gotSessionTags = tagMap(tags)
	if f.assumeErr != nil {
		return nil, f.assumeErr
	}
	return f.assumeOut, nil
}

func baseTagCfg(t *testing.T) *config.Config {
	cfg := &config.Config{
		Issuers: []config.IssuerConfig{{
			Issuer:      testIssuer,
			Provider:    "github",
			Audiences:   []string{"sts.amazonaws.com"},
			SessionTags: map[string]string{"repo": "repository"},
		}},
		RoleSessionName: "test",
		Cache:           &config.Cache{TTL: 0},
		TagAuth:         &config.TagAuth{Enabled: true, TagPrefix: "aow/"},
		CrossAccount:    &config.CrossAccount{Enabled: true},
	}
	require.NoError(t, cfg.Validate())
	return cfg
}

func TestProcessRequest_TagAuthAllows(t *testing.T) {
	cfg := baseTagCfg(t)
	claims := &types.Claims{
		Issuer: testIssuer, Subject: "acme/api",
		Repository: "acme/api", RepositoryOwner: "acme", Ref: "refs/heads/main",
		// Raw mirrors what normalizeClaims populates in production (the verified
		// raw claim set); tag-auth/condition matching reads from it, not from the
		// typed struct fields.
		Raw: map[string]any{"repository": "acme/api", "repository_owner": "acme", "ref": "refs/heads/main"},
	}
	exp := time.Now()
	fc := &fakeConsumer{
		tags:         map[string]string{"aow/repo": "acme/api"},
		assumeOut:    &ststypes.Credentials{AccessKeyId: aws.String("AK"), SecretAccessKey: aws.String("SK"), SessionToken: aws.String("ST"), Expiration: &exp},
		allowAccount: true,
	}
	proc := handler.NewRequestProcessor(config.NewStaticProvider(cfg), fc, &tagModeExtractor{claims}, nil, "test")
	creds, err := proc.ProcessRequest(context.Background(),
		&handler.RequestData{Token: "t", Role: "arn:aws:iam::111111111111:role/app"},
		validator.ExtractionInput{Token: "t"},
		"rid", slog.Default())
	require.NoError(t, err)
	assert.Equal(t, "AK", *creds.AccessKeyId)
	assert.Equal(t, "arn:aws:iam::111111111111:role/app", fc.assumed)
	// Session tags (repo/ref/...) must reach AssumeRole for ABAC.
	assert.Equal(t, "acme/api", fc.gotSessionTags["repo"])
	assert.Equal(t, []string{"arn:aws:iam::111111111111:role/app"}, fc.granted)
}

func TestProcessRequest_TransitiveFromPinnedConfig(t *testing.T) {
	for _, transitive := range []bool{false, true} {
		cfg := baseTagCfg(t)
		cfg.SessionTagsTransitive = transitive
		claims := &types.Claims{
			Issuer: testIssuer, Subject: "acme/api",
			Repository: "acme/api", RepositoryOwner: "acme", Ref: "refs/heads/main",
			Raw: map[string]any{"repository": "acme/api", "repository_owner": "acme", "ref": "refs/heads/main"},
		}
		exp := time.Now()
		fc := &fakeConsumer{
			tags:         map[string]string{"aow/repo": "acme/api"},
			assumeOut:    &ststypes.Credentials{AccessKeyId: aws.String("AK"), SecretAccessKey: aws.String("SK"), SessionToken: aws.String("ST"), Expiration: &exp},
			allowAccount: true,
		}
		proc := handler.NewRequestProcessor(config.NewStaticProvider(cfg), fc, &tagModeExtractor{claims}, nil, "test")
		_, err := proc.ProcessRequest(context.Background(),
			&handler.RequestData{Token: "t", Role: "arn:aws:iam::111111111111:role/app"},
			validator.ExtractionInput{Token: "t"},
			"rid", slog.Default())
		require.NoError(t, err)
		assert.Equal(t, transitive, fc.gotTransitive)
	}
}

func TestProcessRequest_TagAuthDenies(t *testing.T) {
	cfg := baseTagCfg(t)
	claims := &types.Claims{
		Issuer: testIssuer, Subject: "acme/api",
		Repository: "acme/api", RepositoryOwner: "acme", Ref: "refs/heads/main",
		Raw: map[string]any{"repository": "acme/api", "repository_owner": "acme", "ref": "refs/heads/main"},
	}
	fc := &fakeConsumer{tags: map[string]string{"aow/repo": "acme/other"}, allowAccount: true}
	proc := handler.NewRequestProcessor(config.NewStaticProvider(cfg), fc, &tagModeExtractor{claims}, nil, "test")
	_, err := proc.ProcessRequest(context.Background(),
		&handler.RequestData{Token: "t", Role: "arn:aws:iam::111111111111:role/app"},
		validator.ExtractionInput{Token: "t"},
		"rid", slog.Default())
	require.Error(t, err)
	assert.True(t, errors.Is(err, handler.ErrRoleNotPermitted))
	assert.Empty(t, fc.granted, "a denied role must not earn its own read budget")
}

func TestProcessRequest_TagAuthNeverGrants(t *testing.T) {
	const app = "arn:aws:iam::111111111111:role/app"
	on := &config.TagAuth{Enabled: true, TagPrefix: "aow/"}
	mapped := func(subject string, cond *config.Condition) []config.RoleMapping {
		return []config.RoleMapping{{Subject: config.Patterns{subject}, Roles: handler.RoleEntries(app), Conditions: cond}}
	}
	tests := []struct {
		name     string
		tagAuth  *config.TagAuth
		mappings []config.RoleMapping
		role     string
		skipped  bool
	}{
		{"tag auth absent", nil, nil, app, false},
		{"tag auth disabled", &config.TagAuth{TagPrefix: "aow/"}, nil, app, false},
		{"mapped role with failed condition", on, mapped("acme/api", &config.Condition{Ref: config.Patterns{"main"}}), app, true},
		{"role mapped to another subject", on, mapped("acme/other", nil), app, true},
		{"mapped role in another case", on, mapped("acme/other", nil), "arn:aws:iam::111111111111:role/APP", true},
		{"mapped role under another path", on, mapped("acme/other", nil), "arn:aws:iam::111111111111:role/x/app", true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &config.Config{
				Issuers: []config.IssuerConfig{{
					Issuer:    testIssuer,
					Provider:  "github",
					Audiences: []string{"sts.amazonaws.com"},
				}},
				RoleSessionName: "test",
				Cache:           &config.Cache{TTL: 0},
				TagAuth:         tc.tagAuth,
				RoleMappings:    tc.mappings,
			}
			require.NoError(t, cfg.Validate())
			claims := &types.Claims{
				Issuer: testIssuer, Subject: "acme/api",
				Repository: "acme/api", RepositoryOwner: "acme", Ref: "refs/heads/feature",
				Raw: map[string]any{"repository": "acme/api", "repository_owner": "acme", "ref": "refs/heads/feature"},
			}
			fc := &fakeConsumer{tags: map[string]string{"aow/repo": "acme/api"}, allowAccount: true}
			sink := &fakeAuditSink{}
			proc := handler.NewRequestProcessor(config.NewStaticProvider(cfg), fc, &tagModeExtractor{claims}, sink, "test")
			_, err := proc.ProcessRequest(context.Background(),
				&handler.RequestData{Token: "t", Role: tc.role},
				validator.ExtractionInput{Token: "t"},
				"rid", slog.Default())
			require.ErrorIs(t, err, handler.ErrRoleNotPermitted)
			assert.Zero(t, fc.tagCalls)
			assert.Empty(t, fc.assumed)
			assert.Equal(t, tc.skipped, strings.Contains(sink.last(t)["reason"].(string), "tag-auth is not consulted"))
		})
	}
}

func TestProcessRequest_TagAuthReadFailureDenies(t *testing.T) {
	tests := []struct {
		name       string
		tagsErr    error
		want       error
		wantReason string
	}{
		{"throttling is 503", &smithy.GenericAPIError{Code: "Throttling"}, handler.ErrRoleTagsUnavailable, "tag-auth role tag lookup failed transiently"},
		{"access denied is 403", &smithy.GenericAPIError{Code: "AccessDenied", Message: "iam:GetRole"}, handler.ErrRoleNotPermitted, "tag-auth role tag lookup failed"},
		{"missing role is 403", &iamtypes.NoSuchEntityException{Message: aws.String("gone")}, handler.ErrRoleNotPermitted, "tag-auth role tag lookup failed"},
		{"account refused is 403", errors.New("refusing to read tags for role arn:aws:iam::1:role/app: target account is not allowed"), handler.ErrRoleNotPermitted, "tag-auth role tag lookup failed"},
		{"validation error naming a connection-reset role is 403", fmt.Errorf("get role arn:aws:iam::1:role/connection reset: %w", &smithy.GenericAPIError{Code: "ValidationError", Message: "connection reset", Fault: smithy.FaultClient}), handler.ErrRoleNotPermitted, "tag-auth role tag lookup failed"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := baseTagCfg(t)
			claims := &types.Claims{
				Issuer: testIssuer, Subject: "acme/api",
				Repository: "acme/api", RepositoryOwner: "acme", Ref: "refs/heads/main",
				Raw: map[string]any{"repository": "acme/api", "repository_owner": "acme", "ref": "refs/heads/main"},
			}
			exp := time.Now()
			fc := &fakeConsumer{
				tags:         map[string]string{"aow/repo": "acme/api"}, // would authorize if it were read
				tagsErr:      tt.tagsErr,
				assumeOut:    &ststypes.Credentials{AccessKeyId: aws.String("AK"), SecretAccessKey: aws.String("SK"), SessionToken: aws.String("ST"), Expiration: &exp},
				allowAccount: true,
			}

			var buf bytes.Buffer
			log := slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))

			sink := &fakeAuditSink{}
			proc := handler.NewRequestProcessor(config.NewStaticProvider(cfg), fc, &tagModeExtractor{claims}, sink, "test")
			_, err := proc.ProcessRequest(context.Background(),
				&handler.RequestData{Token: "t", Role: "arn:aws:iam::111111111111:role/app"},
				validator.ExtractionInput{Token: "t"},
				"rid", log)

			require.ErrorIs(t, err, tt.want)
			assert.Empty(t, fc.assumed, "FAIL-OPEN: credentials minted after the role-tag read failed")
			assert.Contains(t, buf.String(), `"eventType":"authz.tag_auth.lookup_failure"`)
			assert.Contains(t, buf.String(), tt.tagsErr.Error())
			assert.Equal(t, tt.wantReason, sink.last(t)["reason"])
		})
	}
}

func TestProcessRequest_TagAuthUnknownKeyLogsKey(t *testing.T) {
	cfg := baseTagCfg(t)
	claims := &types.Claims{
		Issuer: testIssuer, Subject: "acme/api",
		Repository: "acme/api", RepositoryOwner: "acme", Ref: "refs/heads/main",
		Raw: map[string]any{"repository": "acme/api", "repository_owner": "acme", "ref": "refs/heads/main"},
	}
	fc := &fakeConsumer{tags: map[string]string{"aow/repo": "acme/api", "aow/Branch": "main", "aow/zz": "x"}, allowAccount: true}
	var buf bytes.Buffer
	log := slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	sink := &fakeAuditSink{}
	proc := handler.NewRequestProcessor(config.NewStaticProvider(cfg), fc, &tagModeExtractor{claims}, sink, "test")
	_, err := proc.ProcessRequest(context.Background(),
		&handler.RequestData{Token: "t", Role: "arn:aws:iam::111111111111:role/app"},
		validator.ExtractionInput{Token: "t"},
		"rid", log)

	require.ErrorIs(t, err, handler.ErrRoleNotPermitted)
	assert.Empty(t, fc.assumed)
	assert.Contains(t, buf.String(), `"eventType":"authz.tag_auth.unknown_key"`)
	assert.Contains(t, buf.String(), `"tagKey":"aow/Branch"`)
	assert.Equal(t, "tag-auth role carries a tag key that names no dimension", sink.last(t)["reason"])
}

func TestProcessRequest_TagAuthAuditRecordsMatchedVia(t *testing.T) {
	const role = "arn:aws:iam::111111111111:role/app"
	for _, tt := range []struct {
		name         string
		assumeErr    error
		wantDecision string
		wantGranted  any
	}{
		{"allow", nil, "allow", role},
		{"denied after authorization", errors.New("sts refused"), "deny", nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cfg := baseTagCfg(t)
			claims := &types.Claims{
				Issuer: testIssuer, Subject: "acme/api",
				Repository: "acme/api", RepositoryOwner: "acme", Ref: "refs/heads/main",
				Raw: map[string]any{"repository": "acme/api", "repository_owner": "acme", "ref": "refs/heads/main"},
			}
			exp := time.Now()
			fc := &fakeConsumer{
				tags:         map[string]string{"aow/repo": "acme/api"},
				assumeOut:    &ststypes.Credentials{AccessKeyId: aws.String("AK"), SecretAccessKey: aws.String("SK"), SessionToken: aws.String("ST"), Expiration: &exp},
				assumeErr:    tt.assumeErr,
				allowAccount: true,
			}
			sink := &fakeAuditSink{}

			var buf bytes.Buffer
			log := slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))

			proc := handler.NewRequestProcessor(config.NewStaticProvider(cfg), fc, &tagModeExtractor{claims}, sink, "test")
			_, err := proc.ProcessRequest(context.Background(),
				&handler.RequestData{Token: "t", Role: role},
				validator.ExtractionInput{Token: "t"},
				"rid-tagauth", log)
			require.Equal(t, tt.assumeErr != nil, err != nil, "err = %v", err)

			rec := sink.last(t)
			assert.Equal(t, tt.wantDecision, rec["decision"])
			assert.Equal(t, "tag-auth", rec["matchedVia"])
			assert.Equal(t, "rid-tagauth", rec["requestId"])
			assert.Equal(t, tt.wantGranted, rec["grantedRole"])
			assert.Contains(t, buf.String(), `"eventType":"authz.tag_auth.success"`)
		})
	}
}

func TestProcessRequest_AccountNotAllowed(t *testing.T) {
	cfg := baseTagCfg(t)
	claims := &types.Claims{
		Issuer: testIssuer, Subject: "acme/api",
		Repository: "acme/api", RepositoryOwner: "acme", Ref: "refs/heads/main",
	}
	// allowAccount defaults to false → target account is denied.
	fc := &fakeConsumer{tags: map[string]string{"aow/repo": "acme/api"}}
	proc := handler.NewRequestProcessor(config.NewStaticProvider(cfg), fc, &tagModeExtractor{claims}, nil, "test")
	_, err := proc.ProcessRequest(context.Background(),
		&handler.RequestData{Token: "t", Role: "arn:aws:iam::999999999999:role/app"},
		validator.ExtractionInput{Token: "t"},
		"rid", slog.Default())
	require.Error(t, err)
	assert.True(t, errors.Is(err, handler.ErrAccountNotAllowed))
}

func TestProcessRequest_AccountCheckUsesRequestConfig(t *testing.T) {
	cfg := baseTagCfg(t)
	claims := &types.Claims{
		Issuer: testIssuer, Subject: "acme/api",
		Repository: "acme/api", RepositoryOwner: "acme", Ref: "refs/heads/main",
	}
	fc := &fakeConsumer{tags: map[string]string{"aow/repo": "acme/api"}}
	proc := handler.NewRequestProcessor(config.NewStaticProvider(cfg), fc, &tagModeExtractor{claims}, nil, "test")
	_, _ = proc.ProcessRequest(context.Background(),
		&handler.RequestData{Token: "t", Role: "arn:aws:iam::999999999999:role/app"},
		validator.ExtractionInput{Token: "t"},
		"rid", slog.Default())
	assert.Same(t, cfg, fc.accountCfg)
}

func TestProcessRequest_AccountCheckError(t *testing.T) {
	cfg := baseTagCfg(t)
	claims := &types.Claims{
		Issuer: testIssuer, Subject: "acme/api",
		Repository: "acme/api", RepositoryOwner: "acme", Ref: "refs/heads/main",
	}
	// Infra error must take precedence over the allow/deny bool and map to a 5xx
	// (ErrAssumeRoleFailed), never a 403 (ErrAccountNotAllowed).
	fc := &fakeConsumer{tags: map[string]string{"aow/repo": "acme/api"}, allowAccount: true, allowAccountErr: errors.New("infra fail")}
	proc := handler.NewRequestProcessor(config.NewStaticProvider(cfg), fc, &tagModeExtractor{claims}, nil, "test")
	_, err := proc.ProcessRequest(context.Background(),
		&handler.RequestData{Token: "t", Role: "arn:aws:iam::999999999999:role/app"},
		validator.ExtractionInput{Token: "t"},
		"rid", slog.Default())
	require.Error(t, err)
	assert.True(t, errors.Is(err, handler.ErrAssumeRoleFailed))
	assert.False(t, errors.Is(err, handler.ErrAccountNotAllowed))
}

// TestProcessRequest_AccountNotAllowed_CrossAccountNil locks in that the account
// guardrail runs even when cross-account transport is not configured at all:
// IsTargetAccountAllowed itself encodes disabled-means-hub-only, so a false
// result must still deny before role tags are read or AssumeRole is attempted.
func TestProcessRequest_AccountNotAllowed_CrossAccountNil(t *testing.T) {
	cfg := &config.Config{
		Issuers: []config.IssuerConfig{{
			Issuer:    testIssuer,
			Provider:  "github",
			Audiences: []string{"sts.amazonaws.com"},
		}},
		RoleSessionName: "test",
		Cache:           &config.Cache{TTL: 0},
		TagAuth:         &config.TagAuth{Enabled: true, TagPrefix: "aow/"},
		// CrossAccount intentionally left nil.
	}
	require.NoError(t, cfg.Validate())
	claims := &types.Claims{
		Issuer: testIssuer, Subject: "acme/api",
		Repository: "acme/api", RepositoryOwner: "acme", Ref: "refs/heads/main",
	}
	// allowAccount defaults to false → target account is denied even though tags would match.
	fc := &fakeConsumer{tags: map[string]string{"aow/repo": "acme/api"}}
	proc := handler.NewRequestProcessor(config.NewStaticProvider(cfg), fc, &tagModeExtractor{claims}, nil, "test")
	_, err := proc.ProcessRequest(context.Background(),
		&handler.RequestData{Token: "t", Role: "arn:aws:iam::999999999999:role/app"},
		validator.ExtractionInput{Token: "t"},
		"rid", slog.Default())
	require.Error(t, err)
	assert.True(t, errors.Is(err, handler.ErrAccountNotAllowed))
	assert.Empty(t, fc.assumed, "AssumeRole must not be called when the account guard denies")
}

// TestProcessRequest_AccountCheckError_CrossAccountNil mirrors
// TestProcessRequest_AccountCheckError but with cross-account unconfigured,
// confirming the infra-error mapping to ErrAssumeRoleFailed also applies
// unconditionally.
func TestProcessRequest_AccountCheckError_CrossAccountNil(t *testing.T) {
	cfg := &config.Config{
		Issuers: []config.IssuerConfig{{
			Issuer:    testIssuer,
			Provider:  "github",
			Audiences: []string{"sts.amazonaws.com"},
		}},
		RoleSessionName: "test",
		Cache:           &config.Cache{TTL: 0},
		TagAuth:         &config.TagAuth{Enabled: true, TagPrefix: "aow/"},
	}
	require.NoError(t, cfg.Validate())
	claims := &types.Claims{
		Issuer: testIssuer, Subject: "acme/api",
		Repository: "acme/api", RepositoryOwner: "acme", Ref: "refs/heads/main",
	}
	fc := &fakeConsumer{tags: map[string]string{"aow/repo": "acme/api"}, allowAccountErr: errors.New("infra fail")}
	proc := handler.NewRequestProcessor(config.NewStaticProvider(cfg), fc, &tagModeExtractor{claims}, nil, "test")
	_, err := proc.ProcessRequest(context.Background(),
		&handler.RequestData{Token: "t", Role: "arn:aws:iam::999999999999:role/app"},
		validator.ExtractionInput{Token: "t"},
		"rid", slog.Default())
	require.Error(t, err)
	assert.True(t, errors.Is(err, handler.ErrAssumeRoleFailed))
	assert.False(t, errors.Is(err, handler.ErrAccountNotAllowed))
	assert.Empty(t, fc.assumed)
}

// ---------- role_session_name ----------

// sessionNameCfg builds a config whose two mappings differ only in their
// role_session_name override, so a test can prove the name follows the mapping
// that authorized the role rather than the first one that matched the subject.
func sessionNameCfg(t *testing.T, override string) *config.Config {
	t.Helper()
	cfg := &config.Config{
		Issuers: []config.IssuerConfig{{
			Issuer:    testIssuer,
			Provider:  "github",
			Audiences: []string{"sts.amazonaws.com"},
		}},
		RoleSessionName: "global-default",
		Cache:           &config.Cache{TTL: 0},
		RoleMappings: []config.RoleMapping{{
			Subject:         config.Patterns{"org/repo"},
			Roles:           handler.RoleEntries("arn:aws:iam::123456789012:role/MyRole"),
			RoleSessionName: override,
		}},
	}
	require.NoError(t, cfg.Validate())
	return cfg
}

func assumeWith(t *testing.T, cfg *config.Config, subject, role string) *fakeConsumer {
	t.Helper()
	consumer := mockConsumer(t)
	proc := handler.NewRequestProcessor(config.NewStaticProvider(cfg), consumer,
		&fixedExtractor{claims: allowClaims(subject)}, nil, "test")

	_, err := proc.ProcessRequest(context.Background(),
		&handler.RequestData{Role: role},
		validator.ExtractionInput{Token: "t"}, "req-session-name", slog.Default())
	require.NoError(t, err)
	return consumer
}

// TestAssumeRole_UsesPerMappingSessionName proves the per-mapping
// role_session_name reaches STS.
//
// Every handler-level mock bound AssumeRole's sessionName argument to `_`, so
// nothing in this package could tell the override apart from the global
// default — the whole point of the feature is CloudTrail attribution, and a
// wiring regression between FindRoleSessionName and the AssumeRole call would
// have been invisible.
func TestAssumeRole_UsesPerMappingSessionName(t *testing.T) {
	consumer := assumeWith(t, sessionNameCfg(t, "gha-org-repo"), "org/repo",
		"arn:aws:iam::123456789012:role/MyRole")

	assert.Equal(t, "gha-org-repo", consumer.gotSessionName,
		"the per-mapping role_session_name never reached AssumeRole")
}

// With no override the global role_session_name is used — the fallback must
// not regress into an empty session name, which STS rejects.
func TestAssumeRole_FallsBackToGlobalSessionName(t *testing.T) {
	consumer := assumeWith(t, sessionNameCfg(t, ""), "org/repo",
		"arn:aws:iam::123456789012:role/MyRole")

	assert.Equal(t, "global-default", consumer.gotSessionName)
}

// The name must come from the mapping that authorized THIS role, not from an
// earlier mapping that merely matched the subject. Same resolution rule as the
// session policy, and the same failure if it regresses: CloudTrail attributes
// a privileged assumption to the wrong session name.
func TestAssumeRole_SessionNameComesFromAuthorizingMapping(t *testing.T) {
	cfg := &config.Config{
		Issuers: []config.IssuerConfig{{
			Issuer:    testIssuer,
			Provider:  "github",
			Audiences: []string{"sts.amazonaws.com"},
		}},
		RoleSessionName: "global-default",
		Cache:           &config.Cache{TTL: 0},
		RoleMappings: []config.RoleMapping{
			{
				// Declared first and matches the subject, but does not grant
				// the requested role.
				Subject:         config.Patterns{"org/repo"},
				Roles:           handler.RoleEntries("arn:aws:iam::123456789012:role/OtherRole"),
				RoleSessionName: "wrong-name",
			},
			{
				Subject:         config.Patterns{"org/repo"},
				Roles:           handler.RoleEntries("arn:aws:iam::123456789012:role/MyRole"),
				RoleSessionName: "right-name",
			},
		},
	}
	require.NoError(t, cfg.Validate())

	consumer := assumeWith(t, cfg, "org/repo", "arn:aws:iam::123456789012:role/MyRole")
	assert.Equal(t, "right-name", consumer.gotSessionName,
		"session name came from a mapping that did not authorize the requested role")
}

// The audit record must report the name actually used, or CloudTrail and the
// audit trail disagree about who assumed the role.
func TestAuditRecord_ReportsSessionNameUsed(t *testing.T) {
	cfg := sessionNameCfg(t, "gha-org-repo")
	sink := &fakeAuditSink{}
	proc := handler.NewRequestProcessor(config.NewStaticProvider(cfg), mockConsumer(t),
		&fixedExtractor{claims: allowClaims("org/repo")}, sink, "test")

	_, err := proc.ProcessRequest(context.Background(),
		&handler.RequestData{Role: "arn:aws:iam::123456789012:role/MyRole"},
		validator.ExtractionInput{Token: "t"}, "req-session-name-audit", slog.Default())
	require.NoError(t, err)

	assert.Equal(t, "gha-org-repo", sink.last(t)["sessionName"])
}

// ---------- hot reload ----------

const (
	hotReloadRoleA = "arn:aws:iam::123456789012:role/RoleA"
	hotReloadRoleB = "arn:aws:iam::123456789012:role/RoleB"
)

// TestHotReload_AuthorizationDecisionFollowsRemoteConfig proves the operator
// promise that role_mappings can be changed by rewriting the remote (S3)
// config object alone — no Lambda redeploy, no cold start — and that both
// directions take effect: a newly granted role becomes assumable and a
// withdrawn role stops being assumable on the very next request.
//
// The pipeline seam under test is ProcessRequest's leading
// provider.MaybeRefresh(ctx) + single-snapshot Get(): config-level reload is
// covered by config.TestProvider_RemovedKeyDisappearsOnReload, but nothing
// asserted that a reload actually changes the authorization OUTCOME through
// the handler. Without the MaybeRefresh call site, a running Lambda would
// serve the cold-start config forever while the operator believes a
// revocation has landed.
func TestHotReload_AuthorizationDecisionFollowsRemoteConfig(t *testing.T) {
	mappings := func(role string) string {
		return fmt.Sprintf(
			`{"role_mappings":[{"subject":"org/repo","issuer":%q,"roles":[%q]}]}`,
			testIssuer, role)
	}

	// payload stands in for the S3 config object's bytes; rewriting it models an
	// operator uploading a new object version.
	var payload atomic.Pointer[string]
	v1 := mappings(hotReloadRoleA)
	payload.Store(&v1)

	base := auditTestCfg(t, false, false)
	// A 1ns interval makes every request due for a refresh, so the test does not
	// depend on wall-clock timing to observe the reload.
	provider := config.NewProvider(base, time.Nanosecond, "json", func(context.Context) ([]byte, error) {
		return []byte(*payload.Load()), nil
	})
	require.NoError(t, provider.Refresh(context.Background()))

	proc := handler.NewRequestProcessor(provider, mockConsumer(t),
		&fixedExtractor{claims: allowClaims("org/repo")}, &fakeAuditSink{}, "test")

	assume := func(role string) error {
		_, err := proc.ProcessRequest(context.Background(),
			&handler.RequestData{Role: role},
			validator.ExtractionInput{Token: "t"}, "req-hot-reload", slog.Default())
		return err
	}

	// v1: RoleA granted, RoleB unknown.
	require.NoError(t, assume(hotReloadRoleA), "RoleA is granted by the initially fetched config")
	require.Error(t, assume(hotReloadRoleB), "RoleB is not granted by the initially fetched config")

	// Operator rewrites the object: RoleA withdrawn, RoleB granted.
	v2 := mappings(hotReloadRoleB)
	payload.Store(&v2)

	err := assume(hotReloadRoleA)
	require.Error(t, err, "withdrawing RoleA in the remote config must revoke it without a redeploy")
	assert.True(t, errors.Is(err, handler.ErrRoleNotPermitted), "want ErrRoleNotPermitted, got %v", err)
	assert.NoError(t, assume(hotReloadRoleB), "granting RoleB in the remote config must take effect without a redeploy")

	// A broken object must not open anything up or take the service down: the
	// last-good config keeps being served (reload fails safe).
	broken := `{"role_mappings":[{"subject":".*","issuer":"` + testIssuer + `","roles":["` + hotReloadRoleA + `"]}]}`
	payload.Store(&broken) // bare-wildcard subject: rejected by Validate()

	assert.Error(t, assume(hotReloadRoleA),
		"a config Validate() rejects must not be applied, so RoleA stays withdrawn")
	assert.NoError(t, assume(hotReloadRoleB),
		"the last-good config keeps being served after a rejected reload")
}

// TestProcessRequest_AssumeRoleDenied locks in that an STS authorization
// refusal is reported as its own sentinel (403) rather than folded into the
// generic 5xx, so a caller can tell "the trust policy said no" from "the
// broker is broken".
func TestProcessRequest_AssumeRoleDenied(t *testing.T) {
	fc, proc := assumeFailingProc(t, fmt.Errorf("unable to perform sts.AssumeRole: %w", gtvaws.ErrAssumeRoleDenied))
	_, err := proc.ProcessRequest(context.Background(),
		&handler.RequestData{Token: "t", Role: "arn:aws:iam::111111111111:role/app"},
		validator.ExtractionInput{Token: "t"},
		"rid", slog.Default())
	require.Error(t, err)
	assert.True(t, errors.Is(err, handler.ErrAssumeRoleDenied))
	assert.False(t, errors.Is(err, handler.ErrAssumeRoleFailed))
	assert.Equal(t, "arn:aws:iam::111111111111:role/app", fc.assumed)
}

func TestProcessRequest_AssumeRoleAccountNotAllowed(t *testing.T) {
	tests := []struct {
		name       string
		err        error
		wantReason string
	}{
		{"account", fmt.Errorf("%w: arn:aws:iam::111111111111:role/app", gtvaws.ErrAccountNotAllowed), "target account not allowed"},
		{"other partition", fmt.Errorf("%w: %w: in partition aws-us-gov", gtvaws.ErrAccountNotAllowed, gtvaws.ErrOtherPartition), "role is in another partition; enable the IdP for this role"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) { assumeRoleAccountNotAllowed(t, tt.err, tt.wantReason) })
	}
}

func assumeRoleAccountNotAllowed(t *testing.T, assumeErr error, wantReason string) {
	fc, _ := assumeFailingProc(t, assumeErr)
	sink := &fakeAuditSink{}
	proc := handler.NewRequestProcessor(config.NewStaticProvider(baseTagCfg(t)), fc, &tagModeExtractor{&types.Claims{
		Issuer: testIssuer, Subject: "acme/api",
		Repository: "acme/api", RepositoryOwner: "acme", Ref: "refs/heads/main",
		Raw: map[string]any{"repository": "acme/api", "repository_owner": "acme", "ref": "refs/heads/main"},
	}}, sink, "test")
	_, err := proc.ProcessRequest(context.Background(),
		&handler.RequestData{Token: "t", Role: "arn:aws:iam::111111111111:role/app"},
		validator.ExtractionInput{Token: "t"},
		"rid", slog.Default())
	require.ErrorIs(t, err, handler.ErrAccountNotAllowed)
	assert.False(t, errors.Is(err, handler.ErrAssumeRoleFailed))
	rec := sink.last(t)
	assert.Equal(t, "account_check", rec["stage"])
	assert.Equal(t, wantReason, rec["reason"])
}

func TestProcessRequest_AssumeRoleInfraFailure(t *testing.T) {
	_, proc := assumeFailingProc(t, errors.New("ThrottlingException: rate exceeded"))
	_, err := proc.ProcessRequest(context.Background(),
		&handler.RequestData{Token: "t", Role: "arn:aws:iam::111111111111:role/app"},
		validator.ExtractionInput{Token: "t"},
		"rid", slog.Default())
	require.Error(t, err)
	assert.True(t, errors.Is(err, handler.ErrAssumeRoleFailed))
	assert.False(t, errors.Is(err, handler.ErrAssumeRoleDenied))
}

// assumeFailingProc builds a processor that reaches AssumeRole and fails there.
func assumeFailingProc(t *testing.T, assumeErr error) (*fakeConsumer, *handler.RequestProcessor) {
	t.Helper()
	cfg := baseTagCfg(t)
	claims := &types.Claims{
		Issuer: testIssuer, Subject: "acme/api",
		Repository: "acme/api", RepositoryOwner: "acme", Ref: "refs/heads/main",
		Raw: map[string]any{"repository": "acme/api", "repository_owner": "acme", "ref": "refs/heads/main"},
	}
	fc := &fakeConsumer{
		tags:         map[string]string{"aow/repo": "acme/api"},
		allowAccount: true,
		assumeErr:    assumeErr,
	}
	return fc, handler.NewRequestProcessor(config.NewStaticProvider(cfg), fc, &tagModeExtractor{claims}, nil, "test")
}

func TestProcessRequest_MappingSessionTagsReachAssumeRole(t *testing.T) {
	cfg := &config.Config{
		Issuers: []config.IssuerConfig{{
			Issuer:      testIssuer,
			Provider:    "github",
			Audiences:   []string{"sts.amazonaws.com"},
			SessionTags: map[string]string{"repo": "repository"},
		}},
		RoleSessionName: "test",
		Cache:           &config.Cache{TTL: 0},
		RoleMappings: []config.RoleMapping{{
			Subject:     config.Patterns{"acme/api"},
			Roles:       handler.RoleEntries("arn:aws:iam::111111111111:role/app"),
			SessionTags: map[string]string{"tier": "environment"},
		}, {
			Subject: config.Patterns{"acme/web"},
			Roles:   handler.RoleEntries("arn:aws:iam::111111111111:role/web"),
		}},
		LogClaimValues: true,
	}
	require.NoError(t, cfg.Validate())

	exp := time.Now()
	for _, tc := range []struct {
		subject, role string
		wantTags      map[string]string
	}{
		{"acme/api", "arn:aws:iam::111111111111:role/app", map[string]string{"repo": "acme/api", "tier": "prod"}},
		{"acme/web", "arn:aws:iam::111111111111:role/web", map[string]string{"repo": "acme/web"}},
	} {
		t.Run(tc.subject, func(t *testing.T) {
			claims := &types.Claims{
				Issuer: testIssuer, Subject: tc.subject,
				Repository: tc.subject,
				Raw:        map[string]any{"repository": tc.subject, "environment": "prod"},
			}
			fc := &fakeConsumer{
				assumeOut:    &ststypes.Credentials{AccessKeyId: aws.String("AK"), SecretAccessKey: aws.String("SK"), SessionToken: aws.String("ST"), Expiration: &exp},
				allowAccount: true,
			}
			sink := &fakeAuditSink{}
			proc := handler.NewRequestProcessor(config.NewStaticProvider(cfg), fc, &fixedExtractor{claims: claims}, sink, "test")
			_, err := proc.ProcessRequest(context.Background(),
				&handler.RequestData{Token: "t", Role: tc.role},
				validator.ExtractionInput{Token: "t"},
				"rid", slog.Default())
			require.NoError(t, err)
			assert.Equal(t, tc.wantTags, fc.gotSessionTags)

			rec := sink.last(t)
			keys := rec["sessionTagKeys"]
			require.NotNil(t, keys, "audit record carried no sessionTagKeys")
			assert.Len(t, keys, len(tc.wantTags))
			assert.Equal(t, len(tc.wantTags), len(rec["sessionTags"].(map[string]any)))
		})
	}
}

func TestProcessRequest_RolePattern(t *testing.T) {
	tests := []struct {
		name         string
		role         string
		allowAccount bool
		tagRepo      string
		wantErr      error
	}{
		{"pattern grant", "arn:aws:iam::111111111111:role/deploy-web", true, "", nil},
		{"name mismatch", "arn:aws:iam::111111111111:role/admin", true, "", handler.ErrRoleNotPermitted},
		{"account outside allowed_accounts", "arn:aws:iam::333333333333:role/deploy-web", true, "", handler.ErrRoleNotPermitted},
		{"unlisted account falls to tag-auth", "arn:aws:iam::333333333333:role/deploy-web", true, "acme/api", nil},
		{"covered name under a path is never tag-authorized", "arn:aws:iam::111111111111:role/x/deploy-web", true, "acme/api", handler.ErrRoleNotPermitted},
		{"global account guard first", "arn:aws:iam::111111111111:role/deploy-web", false, "", handler.ErrAccountNotAllowed},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &config.Config{
				Issuers:         []config.IssuerConfig{{Issuer: testIssuer, Provider: "github", Audiences: []string{"sts.amazonaws.com"}}},
				RoleSessionName: "test",
				Cache:           &config.Cache{TTL: 0},
				TagAuth:         &config.TagAuth{Enabled: true, TagPrefix: "aow/"},
				CrossAccount:    &config.CrossAccount{Enabled: true},
				RoleMappings: []config.RoleMapping{{Subject: config.Patterns{"acme/api"}, Roles: []config.RoleEntry{{
					RolePattern:     `arn:aws:iam::\d{12}:role/deploy-.+`,
					AllowedAccounts: []string{"111111111111", "222222222222"},
				}}}},
			}
			require.NoError(t, cfg.Validate())
			claims := &types.Claims{Issuer: testIssuer, Subject: "acme/api", Raw: map[string]any{"repository": "acme/api"}}
			exp := time.Now()
			fc := &fakeConsumer{
				tags:         map[string]string{"aow/repo": tc.tagRepo},
				assumeOut:    &ststypes.Credentials{AccessKeyId: aws.String("AK"), SecretAccessKey: aws.String("SK"), SessionToken: aws.String("ST"), Expiration: &exp},
				allowAccount: tc.allowAccount,
			}
			proc := handler.NewRequestProcessor(config.NewStaticProvider(cfg), fc, &tagModeExtractor{claims}, nil, "test")
			_, err := proc.ProcessRequest(context.Background(),
				&handler.RequestData{Token: "t", Role: tc.role},
				validator.ExtractionInput{Token: "t"}, "rid", slog.Default())
			if tc.wantErr == nil {
				require.NoError(t, err)
				assert.Equal(t, tc.role, fc.assumed)
				return
			}
			require.ErrorIs(t, err, tc.wantErr)
			assert.Zero(t, fc.assumeCalls)
		})
	}
}

func TestProcessRequest_TagAuthAccountRevokedMidRequestRefusesAtAccountCheck(t *testing.T) {
	cfg := baseTagCfg(t)
	claims := &types.Claims{
		Issuer: testIssuer, Subject: "acme/api",
		Repository: "acme/api", RepositoryOwner: "acme", Ref: "refs/heads/main",
		Raw: map[string]any{"repository": "acme/api", "repository_owner": "acme", "ref": "refs/heads/main"},
	}
	fc := &fakeConsumer{
		tagsErr:      fmt.Errorf("refusing to read tags for role r: %w", gtvaws.ErrAccountNotAllowed),
		allowAccount: true,
	}
	var buf bytes.Buffer
	log := slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	sink := &fakeAuditSink{}
	proc := handler.NewRequestProcessor(config.NewStaticProvider(cfg), fc, &tagModeExtractor{claims}, sink, "test")
	_, err := proc.ProcessRequest(context.Background(),
		&handler.RequestData{Token: "t", Role: "arn:aws:iam::222222222222:role/app"},
		validator.ExtractionInput{Token: "t"}, "rid", log)

	require.ErrorIs(t, err, handler.ErrAccountNotAllowed)
	assert.Empty(t, fc.assumed)
	assert.NotContains(t, buf.String(), `"eventType":"authz.tag_auth.lookup_failure"`)
	assert.Equal(t, "account_check", sink.last(t)["stage"])
}

func TestProcessRequest_TagAuthUnreachableRoleDeniesWithoutLookupWarning(t *testing.T) {
	cfg := baseTagCfg(t)
	claims := &types.Claims{
		Issuer: testIssuer, Subject: "acme/api",
		Repository: "acme/api", RepositoryOwner: "acme", Ref: "refs/heads/main",
		Raw: map[string]any{"repository": "acme/api", "repository_owner": "acme", "ref": "refs/heads/main"},
	}
	fc := &fakeConsumer{
		tags:         map[string]string{"aow/repo": "acme/api"},
		tagsErr:      fmt.Errorf("%w: %w: hub credentials cannot reach partition aws-us-gov from aws", gtvaws.ErrAccountNotAllowed, gtvaws.ErrOtherPartition),
		allowAccount: true,
	}
	var buf bytes.Buffer
	log := slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	sink := &fakeAuditSink{}
	proc := handler.NewRequestProcessor(config.NewStaticProvider(cfg), fc, &tagModeExtractor{claims}, sink, "test")
	_, err := proc.ProcessRequest(context.Background(),
		&handler.RequestData{Token: "t", Role: "arn:aws-us-gov:iam::111111111111:role/app"},
		validator.ExtractionInput{Token: "t"}, "rid", log)

	require.ErrorIs(t, err, handler.ErrRoleNotPermitted)
	assert.Empty(t, fc.assumed)
	assert.NotContains(t, buf.String(), `"eventType":"authz.tag_auth.lookup_failure"`)
	assert.Contains(t, sink.last(t)["reason"], "in another partition")
}
