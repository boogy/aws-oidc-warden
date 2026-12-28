package handler

// NewBootstrap wiring: the claim extractor it selects, config_fragments, and
// the JWKS warm-up.
import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/boogy/aws-oidc-warden/internal/aws"
	"github.com/boogy/aws-oidc-warden/internal/config"
	"github.com/boogy/aws-oidc-warden/internal/idp"
	"github.com/boogy/aws-oidc-warden/internal/logevent"
	s3logger "github.com/boogy/aws-oidc-warden/internal/s3logger"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNewClaimsExtractor_APIGWAllowsMultipleIssuers(t *testing.T) {
	cfg := &config.Config{
		RoleSessionName: "test",
		JWTValidation:   config.JWTValidation{Mode: "apigw"},
		Issuers: []config.IssuerConfig{
			{Issuer: "https://token.actions.githubusercontent.com", Provider: "github", Audiences: []string{"sts.amazonaws.com"}},
			{Issuer: "https://gitlab.com", Provider: "generic", Audiences: []string{"aws-oidc-warden"}, ClaimMappings: map[string]string{"subject": "project_path"}},
		},
	}
	ex, err := newClaimsExtractor("apigw", config.NewStaticProvider(cfg), nil)
	require.NoError(t, err)
	assert.NotNil(t, ex)
}

// ---------- config fragments ----------

// fragmentTestBaseConfig returns a minimal valid config with one issuer and
// one base role mapping, listing fragmentPath under config_fragments.
func fragmentTestBaseConfig(t *testing.T, fragmentPath string) *config.Config {
	t.Helper()
	cfg := &config.Config{
		Issuers: []config.IssuerConfig{{
			Issuer:    "https://token.actions.githubusercontent.com",
			Provider:  "github",
			Audiences: []string{"sts.amazonaws.com"},
		}},
		RoleSessionName: "test-session",
		RoleMappings: []config.RoleMapping{{
			Subject: config.Patterns{"org/base-repo"},
			Roles:   roleEntries("arn:aws:iam::123456789012:role/BaseRole"),
		}},
	}
	if fragmentPath != "" {
		cfg.ConfigFragments = []string{fragmentPath}
	}
	require.NoError(t, cfg.Validate())
	return cfg
}

func TestBuildConfigProvider_LocalFragmentsWithoutS3Source(t *testing.T) {
	fragPath := filepath.Join(t.TempDir(), "team-fragment.yaml")
	require.NoError(t, os.WriteFile(fragPath, []byte(`
role_mappings:
  - subject: org/frag-repo
    roles:
      - arn:aws:iam::123456789012:role/FragmentRole
`), 0o600))

	cfg := fragmentTestBaseConfig(t, fragPath)
	require.Empty(t, cfg.S3ConfigBucket, "test premise: no S3 config source")

	provider, err := BuildConfigProvider(cfg, nil)
	require.NoError(t, err)

	served := provider.Get()

	matched, roles := served.AuthorizeRoles(
		"https://token.actions.githubusercontent.com", "org/frag-repo", nil)
	assert.True(t, matched, "fragment role_mapping must be merged and authorizable")
	assert.Contains(t, roles, "arn:aws:iam::123456789012:role/FragmentRole")

	matched, roles = served.AuthorizeRoles(
		"https://token.actions.githubusercontent.com", "org/base-repo", nil)
	assert.True(t, matched, "base role_mapping must survive the fragment merge")
	assert.Contains(t, roles, "arn:aws:iam::123456789012:role/BaseRole")
}

// TestBuildConfigProvider_NoFragmentsNoS3IsStatic pins the fast path: with
// neither an S3 source nor fragments, the provider serves the base config
// as-is.
func TestBuildConfigProvider_NoFragmentsNoS3IsStatic(t *testing.T) {
	cfg := fragmentTestBaseConfig(t, "")

	provider, err := BuildConfigProvider(cfg, nil)
	require.NoError(t, err)
	assert.Same(t, cfg, provider.Get(), "no-fragment path must serve the base config unchanged")
}

// TestBuildConfigProvider_InvalidFragmentFailsFast: a broken fragment must
// fail bootstrap (fail closed), not silently serve the base config.
func TestBuildConfigProvider_InvalidFragmentFailsFast(t *testing.T) {
	fragPath := filepath.Join(t.TempDir(), "bad-fragment.yaml")
	require.NoError(t, os.WriteFile(fragPath, []byte(`
tag_auth:
  enabled: true
`), 0o600))

	cfg := fragmentTestBaseConfig(t, fragPath)
	_, err := BuildConfigProvider(cfg, nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "not allowed in a config fragment")
}

// ---------- JWKS warm-up ----------

// fakeWarmer records WarmPrefetch calls and the deadline it was handed.
type fakeWarmer struct {
	calls       int
	hadDeadline bool
	deadline    time.Time
	block       time.Duration // if set, simulate a slow/hung issuer
	ctxErr      error         // context error observed when blocking ended
}

func (f *fakeWarmer) WarmPrefetch(ctx context.Context) {
	f.calls++
	f.deadline, f.hadDeadline = ctx.Deadline()
	if f.block > 0 {
		select {
		case <-ctx.Done():
			f.ctxErr = ctx.Err()
		case <-time.After(f.block):
		}
	}
}

// TestWarmJWKSCache_SelfModePrefetches is the regression test for WarmPrefetch
// being dead code: in self mode, bootstrap must actually invoke it so the first
// request doesn't pay a cold JWKS fetch.
func TestWarmJWKSCache_SelfModePrefetches(t *testing.T) {
	w := &fakeWarmer{}

	attempted := warmJWKSCache("self", w)

	assert.True(t, attempted, "self mode must attempt a warm prefetch")
	assert.Equal(t, 1, w.calls, "WarmPrefetch must be called exactly once")
}

// TestWarmJWKSCache_DelegatedModesSkip guards the gating: apigw/alb verify
// upstream and never consult JWKS, so prefetching there is wasted INIT latency.
func TestWarmJWKSCache_DelegatedModesSkip(t *testing.T) {
	for _, mode := range []string{"apigw", "alb"} {
		t.Run(mode, func(t *testing.T) {
			w := &fakeWarmer{}

			attempted := warmJWKSCache(mode, w)

			assert.False(t, attempted, "delegated mode must not prefetch")
			assert.Zero(t, w.calls, "WarmPrefetch must not be called in %s mode", mode)
		})
	}
}

// TestWarmJWKSCache_PassesBoundedContext proves the prefetch is given a
// deadline, so a slow issuer cannot consume the whole Lambda INIT budget.
func TestWarmJWKSCache_PassesBoundedContext(t *testing.T) {
	w := &fakeWarmer{}

	require.True(t, warmJWKSCache("self", w))

	require.True(t, w.hadDeadline, "prefetch context must carry a deadline")
	assert.WithinDuration(t, time.Now().Add(jwksWarmPrefetchTimeout), w.deadline, time.Second)
}

func TestWarmJWKSCache_HungIssuerDoesNotStallInit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w := &fakeWarmer{block: time.Minute}

		start := time.Now()
		warmJWKSCache("self", w)

		assert.Equal(t, jwksWarmPrefetchTimeout, time.Since(start))
		assert.ErrorIs(t, w.ctxErr, context.DeadlineExceeded)
	})
}

// TestWarmJWKSCache_NilValidatorIsSafe ensures the helper cannot panic during
// bootstrap if no validator was constructed.
func TestWarmJWKSCache_NilValidatorIsSafe(t *testing.T) {
	assert.NotPanics(t, func() {
		assert.False(t, warmJWKSCache("self", nil))
	})
}

type countingS3 struct {
	puts   atomic.Int32
	bucket string
}

func (c *countingS3) PutObject(_ context.Context, in *s3.PutObjectInput, _ ...func(*s3.Options)) (*s3.PutObjectOutput, error) {
	c.puts.Add(1)
	c.bucket = *in.Bucket
	return &s3.PutObjectOutput{}, nil
}

func TestCleanup_FlushesBufferedAuditRecords(t *testing.T) {
	l := s3logger.NewS3Logger(&config.Config{LogToS3: true, LogBucket: "audit-bucket"})
	spy := &countingS3{}
	l.SetS3Client(spy)
	require.NoError(t, l.BufferRecord([]byte(`{"decision":"allow"}`)))
	require.Zero(t, spy.puts.Load(), "record must still be buffered before Cleanup")

	b := &Bootstrap{S3Logger: l, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
	b.Cleanup()

	assert.Equal(t, int32(1), spy.puts.Load())
}

const bootstrapKMSARN = "arn:aws:kms:eu-west-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab"

func bootstrapIdPConfig(issuer string, enabled bool) *config.IdPConfig {
	return &config.IdPConfig{
		Enabled:  enabled,
		Issuer:   issuer,
		Audience: "sts.amazonaws.com",
		SigningKeys: []config.IdPSigningKey{
			{KMSKeyID: bootstrapKMSARN, Algorithm: "RS256", Status: config.IdPKeyActive},
		},
	}
}

func bootstrapBaseConfig(t *testing.T, idpCfg *config.IdPConfig) *config.Config {
	t.Helper()
	cfg := fragmentTestBaseConfig(t, "")
	cfg.IdP = idpCfg
	require.NoError(t, cfg.Validate())
	return cfg
}

func TestBootstrapIdPAbsent(t *testing.T) {
	provider := config.NewStaticProvider(bootstrapBaseConfig(t, nil))
	svc := NewIdPService(provider, func(time.Duration) idp.KMSAPI { t.Fatal("kms must not be used"); return nil }, nil)
	require.Nil(t, svc)
}

func TestBootstrapIdPDisabledNoKeyLoad(t *testing.T) {
	provider := config.NewStaticProvider(bootstrapBaseConfig(t, bootstrapIdPConfig("https://idp.example.com", false)))
	calls := 0
	svc := NewIdPService(provider, func(time.Duration) idp.KMSAPI { calls++; return nil }, nil)
	require.NotNil(t, svc)
	require.Equal(t, 0, calls)
}

type overlayConsumer struct {
	aws.AwsConsumerInterface
	overlay   []byte
	warmCalls int
	warmErr   error
	source    func() *config.Config
}

func (c *overlayConsumer) IsTargetAccountAllowed(context.Context, *config.Config, string) (bool, error) {
	c.warmCalls++
	return false, c.warmErr
}

func (c *overlayConsumer) SetConfigSource(fn func() *config.Config) { c.source = fn }

func (c *overlayConsumer) GetS3Object(context.Context, string, string) (io.ReadCloser, error) {
	return io.NopCloser(bytes.NewReader(c.overlay)), nil
}

func (c *overlayConsumer) GetS3ObjectIfChanged(context.Context, string, string, string, string) ([]byte, string, error) {
	return nil, "", errors.New("not implemented")
}

func TestBootstrapIdPUsesOverlay(t *testing.T) {
	base := bootstrapBaseConfig(t, bootstrapIdPConfig("https://a.example.com", false))
	base.JWTValidation.Mode = "apigw"
	base.Cache = &config.Cache{Type: "memory", TTL: time.Hour}
	base.S3ConfigBucket, base.S3ConfigPath = "bucket", "config.yaml"
	consumer := &overlayConsumer{overlay: []byte("idp:\n  issuer: https://b.example.com\n")}

	var buf bytes.Buffer
	logger := slog.New(logevent.NewHandler(slog.NewJSONHandler(&buf, nil)))
	b, err := newBootstrap("test", logger, base, consumer, func(time.Duration) idp.KMSAPI { return nil }, true)
	require.NoError(t, err)
	require.NotNil(t, b.IdP)
	require.Equal(t, "https://b.example.com", b.IdP.Config().Issuer)
	require.Equal(t, "https://b.example.com/.well-known/jwks.json", b.IdP.Config().JWKSURI)

	prev := slog.Default()
	slog.SetDefault(logger)
	defer slog.SetDefault(prev)
	reloads := strings.Count(buf.String(), "config.reload.success")
	require.NoError(t, b.Provider.Refresh(context.Background()))
	require.Equal(t, reloads+1, strings.Count(buf.String(), "config.reload.success"), "FreezeIdP forces a rebuild")
	require.Equal(t, 0, strings.Count(buf.String(), "config.idp.reload_ignored"))
	require.Equal(t, 1, consumer.warmCalls, "STS caller identity is warmed once at cold start")
	require.NotNil(t, consumer.source, "the consumer follows hot reloads")
	require.Same(t, b.Provider.Get(), consumer.source())
}

func TestBootstrapCapsUnpinnedConfigOverlay(t *testing.T) {
	base := bootstrapBaseConfig(t, bootstrapIdPConfig("https://a.example.com", false))
	base.JWTValidation.Mode = "apigw"
	base.Cache = &config.Cache{Type: "memory", TTL: time.Hour}
	base.S3ConfigBucket, base.S3ConfigPath = "bucket", "config.yaml"
	base.MaxConfigBytes = 32
	consumer := &overlayConsumer{overlay: []byte("idp:\n  issuer: https://b.example.com\n")}

	logger := slog.New(logevent.NewHandler(slog.NewJSONHandler(io.Discard, nil)))
	_, err := newBootstrap("test", logger, base, consumer, func(time.Duration) idp.KMSAPI { return nil }, false)
	require.ErrorContains(t, err, "s3://bucket/config.yaml")
}

func TestBootstrapFreezesJWTMode(t *testing.T) {
	base := bootstrapBaseConfig(t, bootstrapIdPConfig("https://a.example.com", false))
	base.JWTValidation.Mode = "apigw"
	base.Cache = &config.Cache{Type: "memory", TTL: time.Hour}
	base.S3ConfigBucket, base.S3ConfigPath = "bucket", "config.yaml"
	consumer := &overlayConsumer{overlay: []byte("{}")}

	logger := slog.New(logevent.NewHandler(slog.NewJSONHandler(io.Discard, nil)))
	b, err := newBootstrap("test", logger, base, consumer, func(time.Duration) idp.KMSAPI { return nil }, true)
	require.NoError(t, err)

	consumer.overlay = []byte("jwt_validation:\n  mode: self\n")
	require.NoError(t, b.Provider.Refresh(context.Background()))
	require.Equal(t, "apigw", b.Provider.Get().JWTValidation.Mode)
}

func TestBootstrapRejectsReplayProtectionWithoutColdStartDynamoDB(t *testing.T) {
	const dynamo = "cache:\n  type: dynamodb\n  dynamodb_table: jwks\n  ttl: 1h\n"
	tests := []struct {
		name    string
		overlay string
		wantErr bool
	}{
		{name: "overlay enables replay on dynamodb over memory base", overlay: dynamo + "jti_replay_protection: true\n", wantErr: true},
		{name: "overlay switches cache without replay", overlay: dynamo},
		{name: "replay off", overlay: "{}"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			base := bootstrapBaseConfig(t, nil)
			base.JWTValidation.Mode = "apigw"
			base.Cache = &config.Cache{Type: "memory", TTL: time.Hour}
			base.S3ConfigBucket, base.S3ConfigPath = "bucket", "config.yaml"
			consumer := &overlayConsumer{overlay: []byte(tt.overlay)}

			logger := slog.New(logevent.NewHandler(slog.NewJSONHandler(io.Discard, nil)))
			b, err := newBootstrap("test", logger, base, consumer, func(time.Duration) idp.KMSAPI { return nil }, false)
			if tt.wantErr {
				require.ErrorContains(t, err, "jti_replay_protection")
				return
			}
			require.NoError(t, err)
			require.Nil(t, b.Replay)
		})
	}
}

func TestReloadRejectsReplayProtectionWithoutReplayStore(t *testing.T) {
	base := bootstrapBaseConfig(t, nil)
	base.JWTValidation.Mode = "apigw"
	base.Cache = &config.Cache{Type: "memory", TTL: time.Hour}
	base.S3ConfigBucket, base.S3ConfigPath = "bucket", "config.yaml"
	consumer := &overlayConsumer{overlay: []byte("{}")}

	logger := slog.New(logevent.NewHandler(slog.NewJSONHandler(io.Discard, nil)))
	b, err := newBootstrap("test", logger, base, consumer, func(time.Duration) idp.KMSAPI { return nil }, false)
	require.NoError(t, err)

	consumer.overlay = []byte("cache:\n  type: dynamodb\n  dynamodb_table: jwks\n  ttl: 1h\njti_replay_protection: true\n")
	require.ErrorContains(t, b.Provider.Refresh(context.Background()), "jti_replay_protection")
	require.False(t, b.Provider.Get().JTIReplayProtection)
}

func TestReloadMovesAuditRecordsToTheNewLogBucket(t *testing.T) {
	base := bootstrapBaseConfig(t, nil)
	base.JWTValidation.Mode = "apigw"
	base.Cache = &config.Cache{Type: "memory", TTL: time.Hour}
	base.S3ConfigBucket, base.S3ConfigPath = "bucket", "config.yaml"
	consumer := &overlayConsumer{overlay: []byte("{}")}

	logger := slog.New(logevent.NewHandler(slog.NewJSONHandler(io.Discard, nil)))
	b, err := newBootstrap("test", logger, base, consumer, nil, false)
	require.NoError(t, err)
	spy := &countingS3{}
	b.S3Logger.SetS3Client(spy)

	for _, bucket := range []string{"audit-one", "audit-two"} {
		consumer.overlay = []byte("log_to_s3: true\nlog_bucket: " + bucket + "\n")
		require.NoError(t, b.Provider.Refresh(context.Background()))
		require.NoError(t, b.S3Logger.WriteRecord(context.Background(), []byte(`{"decision":"allow"}`)))
		require.Equal(t, bucket, spy.bucket)
	}
}

func TestBootstrapWarmCallerIdentityNeverFailsBootstrap(t *testing.T) {
	tests := []struct {
		name     string
		warmErr  error
		wantWarn int
	}{
		{"warm succeeds", nil, 0},
		{"warm fails", errors.New("sts unreachable"), 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			base := bootstrapBaseConfig(t, bootstrapIdPConfig("https://a.example.com", false))
			base.JWTValidation.Mode = "apigw"
			base.Cache = &config.Cache{Type: "memory", TTL: time.Hour}
			base.S3ConfigBucket, base.S3ConfigPath = "bucket", "config.yaml"
			consumer := &overlayConsumer{overlay: []byte("{}"), warmErr: tt.warmErr}

			var buf bytes.Buffer
			logger := slog.New(logevent.NewHandler(slog.NewJSONHandler(&buf, nil)))
			b, err := newBootstrap("test", logger, base, consumer, func(time.Duration) idp.KMSAPI { return nil }, true)
			require.NoError(t, err)
			require.NotNil(t, b)
			assert.Equal(t, 1, consumer.warmCalls)
			assert.Equal(t, tt.wantWarn, strings.Count(buf.String(), `"eventType":"app.warm.failure"`))
		})
	}
}

type stalledConsumer struct{ overlayConsumer }

func (c *stalledConsumer) IsTargetAccountAllowed(ctx context.Context, _ *config.Config, _ string) (bool, error) {
	<-ctx.Done()
	return false, ctx.Err()
}

type stalledKMS struct{}

func (stalledKMS) Sign(ctx context.Context, _ *kms.SignInput, _ ...func(*kms.Options)) (*kms.SignOutput, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

func (stalledKMS) GetPublicKey(ctx context.Context, _ *kms.GetPublicKeyInput, _ ...func(*kms.Options)) (*kms.GetPublicKeyOutput, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

func (stalledKMS) DescribeKey(ctx context.Context, _ *kms.DescribeKeyInput, _ ...func(*kms.Options)) (*kms.DescribeKeyOutput, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

func TestBootstrapWarmUpsRunConcurrently(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		base := bootstrapBaseConfig(t, bootstrapIdPConfig("https://a.example.com", true))
		base.JWTValidation.Mode = "apigw"
		base.Cache = &config.Cache{Type: "memory", TTL: time.Hour}
		base.S3ConfigBucket, base.S3ConfigPath = "bucket", "config.yaml"
		consumer := &stalledConsumer{overlayConsumer{overlay: []byte("{}")}}
		logger := slog.New(logevent.NewHandler(slog.NewJSONHandler(io.Discard, nil)))

		orig := warmJWKS
		t.Cleanup(func() { warmJWKS = orig })
		warmJWKS = func(string, jwksWarmer) bool { return warmJWKSCache("self", &fakeWarmer{block: time.Minute}) }

		start := time.Now()
		b, err := newBootstrap("test", logger, base, consumer, func(time.Duration) idp.KMSAPI { return stalledKMS{} }, true)
		require.NoError(t, err)
		require.NotNil(t, b.IdP)
		assert.LessOrEqual(t, time.Since(start), max(callerWarmTimeout, jwksWarmPrefetchTimeout))
	})
}

func TestBootstrapAdaptersAttachIdPAndAuditSink(t *testing.T) {
	svc := idp.NewService(*bootstrapIdPConfig("https://idp.example.com", false), nil)
	tests := []struct {
		name  string
		mode  string
		build func(*Bootstrap) *RequestProcessor
	}{
		{"apigateway", "self", func(b *Bootstrap) *RequestProcessor { return NewAwsApiGatewayFromBootstrap(b).processor }},
		{"lambdaurl", "self", func(b *Bootstrap) *RequestProcessor { return NewAwsLambdaUrlFromBootstrap(b).processor }},
		{"alb", "self", func(b *Bootstrap) *RequestProcessor { return NewAwsApplicationLoadBalancerFromBootstrap(b).processor }},
		{"apigatewayv2", "apigw", func(b *Bootstrap) *RequestProcessor { return NewAwsApiGatewayV2FromBootstrap(b).processor }},
	}
	for _, tt := range tests {
		for _, withIdP := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s/idp=%t", tt.name, withIdP), func(t *testing.T) {
				cfg := &config.Config{JWTValidation: config.JWTValidation{Mode: tt.mode}}
				b := &Bootstrap{Provider: config.NewStaticProvider(cfg), Adapter: tt.name, S3Logger: s3logger.NewS3Logger(cfg)}
				if withIdP {
					b.IdP = svc
				}
				proc := tt.build(b)
				require.Same(t, b.S3Logger, proc.audit)
				got := proc.idp
				if withIdP {
					require.Same(t, svc, got)
				} else {
					require.Nil(t, got)
				}
			})
		}
	}
}

type etagOverlayConsumer struct {
	aws.AwsConsumerInterface
	prevETags []string
}

func (c *etagOverlayConsumer) GetS3ObjectIfChanged(_ context.Context, _, _, prevETag, _ string) ([]byte, string, error) {
	c.prevETags = append(c.prevETags, prevETag)
	if prevETag == `"e1"` {
		return nil, prevETag, nil
	}
	return []byte("log_claim_values: true\n"), `"e1"`, nil
}

func TestOverlayFetchUsesConditionalGet(t *testing.T) {
	base := bootstrapBaseConfig(t, nil)
	base.S3ConfigBucket, base.S3ConfigPath, base.S3ConfigBucketOwner = "bucket", "config.yaml", "123456789012"
	consumer := &etagOverlayConsumer{}

	p, err := BuildConfigProvider(base, consumer)
	require.NoError(t, err)
	require.NoError(t, p.Refresh(context.Background()))

	assert.Equal(t, []string{"", `"e1"`}, consumer.prevETags)
	assert.True(t, p.Get().LogClaimValues, "an unchanged overlay must still be applied")
}

type bodyOverlayConsumer struct {
	aws.AwsConsumerInterface
	body string
}

func (c bodyOverlayConsumer) GetS3ObjectIfChanged(context.Context, string, string, string, string) ([]byte, string, error) {
	return []byte(c.body), `"e1"`, nil
}

func TestBuildConfigProviderWarnsWhenAuditBucketMissing(t *testing.T) {
	tests := []struct {
		name          string
		auditRequired bool
		logToS3       bool
		bucket        string
		overlay       string
		want          int
	}{
		{name: "no bucket", logToS3: true, want: 1},
		{name: "bucket set", logToS3: true, bucket: "audit"},
		{name: "s3 audit off"},
		{name: "overlay supplies the bucket", logToS3: true, overlay: "log_bucket: audit\n"},
		{name: "overlay supplies something else", logToS3: true, overlay: "log_level: info\n", want: 1},
		{name: "audit_required already warns on load", auditRequired: true, logToS3: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := bootstrapBaseConfig(t, nil)
			cfg.AuditRequired, cfg.LogToS3, cfg.LogBucket = tt.auditRequired, tt.logToS3, tt.bucket
			if tt.overlay != "" {
				cfg.S3ConfigBucket, cfg.S3ConfigPath, cfg.S3ConfigBucketOwner = "bucket", "config.yaml", "123456789012"
			}
			buf := captureLogs(t)
			_, err := BuildConfigProvider(cfg, bodyOverlayConsumer{body: tt.overlay})
			require.NoError(t, err)
			assert.Equal(t, tt.want, strings.Count(buf.String(), `"warning":"audit_trail_inactive"`))
		})
	}
}

func TestBuildConfigProviderWarnsWhenLogBucketHasSpaces(t *testing.T) {
	tests := []struct {
		name    string
		logToS3 bool
		bucket  string
		overlay string
		want    int
	}{
		{name: "blank", logToS3: true, bucket: " ", want: 1},
		{name: "padded", logToS3: true, bucket: "audit ", want: 1},
		{name: "clean", logToS3: true, bucket: "audit"},
		{name: "s3 audit off", bucket: "audit "},
		{name: "overlay replaces it", logToS3: true, bucket: " ", overlay: "log_bucket: audit\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := bootstrapBaseConfig(t, nil)
			cfg.AuditRequired, cfg.LogToS3, cfg.LogBucket = true, tt.logToS3, tt.bucket
			if tt.overlay != "" {
				cfg.S3ConfigBucket, cfg.S3ConfigPath, cfg.S3ConfigBucketOwner = "bucket", "config.yaml", "123456789012"
			}
			buf := captureLogs(t)
			_, err := BuildConfigProvider(cfg, bodyOverlayConsumer{body: tt.overlay})
			require.NoError(t, err)
			assert.Equal(t, tt.want, strings.Count(buf.String(), `"warning":"log_bucket_whitespace"`))
		})
	}
}

func TestNewIdPServiceWithoutIdPWarnsWhenReloadAddsBlock(t *testing.T) {
	buf := captureLogs(t)
	overlay := []byte("log_level: info\n")
	p := config.NewProvider(bootstrapBaseConfig(t, nil), time.Minute, "yaml", func(context.Context) ([]byte, error) { return overlay, nil })
	require.NoError(t, p.Refresh(context.Background()))
	require.Nil(t, NewIdPService(p, func(time.Duration) idp.KMSAPI { return nil }, slog.Default()))

	overlay = fmt.Appendf(nil, "idp:\n  issuer: https://b.example.com\n  audience: sts.amazonaws.com\n  signing_keys:\n    - kms_key_id: %q\n      algorithm: RS256\n      status: active\n", bootstrapKMSARN)
	require.NoError(t, p.Refresh(context.Background()))
	assert.Equal(t, 1, strings.Count(buf.String(), `"eventType":"config.idp.reload_ignored"`))
}

func TestValidateAdapterModePanicsOnMismatch(t *testing.T) {
	tests := []struct {
		name      string
		live      string
		wantPanic bool
	}{
		{"apigw on self binary", "apigw", true},
		{"self on self binary", "self", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			b := &Bootstrap{
				Provider: config.NewStaticProvider(&config.Config{JWTValidation: config.JWTValidation{Mode: tt.live}}),
				Adapter:  "lambdaurl",
			}
			check := func() { validateAdapterMode(b, "self") }
			if tt.wantPanic {
				require.Panics(t, check)
			} else {
				require.NotPanics(t, check)
			}
		})
	}
}

type slowOverlayConsumer struct {
	overlayConsumer
	delay time.Duration
}

func (c *slowOverlayConsumer) GetS3Object(ctx context.Context, bucket, key string) (io.ReadCloser, error) {
	<-time.After(c.delay)
	return c.overlayConsumer.GetS3Object(ctx, bucket, key)
}

func TestBuildConfigProviderReportsASlowConfigSource(t *testing.T) {
	for _, tt := range []struct {
		name  string
		delay time.Duration
		want  int
	}{
		{"slow source is reported once, before it answers", configLoadNotice + 20*time.Second, 1},
		{"fast source is not reported", configLoadNotice - time.Second, 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var buf bytes.Buffer
				prev := slog.Default()
				slog.SetDefault(slog.New(slog.NewJSONHandler(&buf, nil)))
				defer slog.SetDefault(prev)

				base := bootstrapBaseConfig(t, nil)
				base.S3ConfigBucket, base.S3ConfigPath = "bucket", "config.yaml"
				consumer := &slowOverlayConsumer{overlayConsumer{overlay: []byte("{}")}, tt.delay}

				_, err := BuildConfigProvider(base, consumer)
				require.NoError(t, err)
				<-time.After(time.Minute)
				synctest.Wait()

				assert.Equal(t, tt.want, strings.Count(buf.String(), logevent.ConfigLoadWaiting.String()))
			})
		})
	}
}
