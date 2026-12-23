package handler_test

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/boogy/aws-oidc-warden/internal/config"
	"github.com/boogy/aws-oidc-warden/internal/handler"
	"github.com/boogy/aws-oidc-warden/internal/idp/idptest"
	"github.com/boogy/aws-oidc-warden/internal/types"
	"github.com/boogy/aws-oidc-warden/internal/validator"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const staleMappingsBody = "role_mappings:\n  - subject: org/repo\n    idp_token: true\n    roles: [\"" + testRoleARN + "\"]\n"

type countingExtractor struct {
	inner validator.ClaimsExtractorInterface
	calls atomic.Int32
}

func (c *countingExtractor) Extract(ctx context.Context, in validator.ExtractionInput) (*types.Claims, error) {
	c.calls.Add(1)
	return c.inner.Extract(ctx, in)
}

type fakeClock struct{ off atomic.Int64 }

func (c *fakeClock) now() time.Time          { return time.Now().Add(time.Duration(c.off.Load())) }
func (c *fakeClock) advance(d time.Duration) { c.off.Add(int64(d)) }

// staleProvider returns a provider whose mappings came from a fetcher that can be switched to failing.
func staleProvider(t *testing.T, maxStale *time.Duration) (*config.Provider, *atomic.Bool, *fakeClock) {
	t.Helper()
	cfg := idpConfig(t, true, "", func(c *config.Config) {
		c.RoleMappings = nil
		c.MappingsFile = "s3://b/m.yaml"
		c.S3ConfigBucketOwner = "123456789012"
		c.ConfigReloadInterval = time.Second // Validate rejects anything shorter
		c.MappingsMaxStale = maxStale
	})
	var fail atomic.Bool
	fn := func(context.Context, string, string, string) ([]byte, string, error) {
		if fail.Load() {
			return nil, "", errors.New("s3 unavailable")
		}
		return []byte(staleMappingsBody), "sha256:fixed", nil
	}
	clock := &fakeClock{}
	p := config.NewProvider(cfg, cfg.ConfigReloadInterval, "", nil, config.WithFragmentFetcher(fn), config.WithClock(clock.now))
	require.NoError(t, p.Refresh(context.Background()))
	return p, &fail, clock
}

func staleProcessor(t *testing.T, p *config.Provider, cons *fakeConsumer, ext *countingExtractor) (*handler.RequestProcessor, *fakeAuditSink) {
	t.Helper()
	sink := &fakeAuditSink{}
	signer := &countingSigner{Signer: idptest.NewSigner(t)}
	proc := handler.NewRequestProcessor(p, cons, ext, sink, "apigatewayv2").
		WithIdP(idpService(t, p.Get(), signer, nil))
	return proc, sink
}

func TestConfigStaleDeniesRequest(t *testing.T) {
	t.Parallel()
	p, fail, clock := staleProvider(t, new(2*time.Second))
	cons := mockConsumer(t)
	ext := &countingExtractor{inner: idpClaims(nil)}
	proc, sink := staleProcessor(t, p, cons, ext)

	fail.Store(true)
	clock.advance(2100 * time.Millisecond)

	_, err := proc.ProcessRequest(context.Background(), &handler.RequestData{Token: "t", Role: testRoleARN},
		validator.ExtractionInput{Token: "t"}, "req-1", idpLogger(&bytes.Buffer{}))

	require.ErrorIs(t, err, handler.ErrConfigStale)
	assert.Equal(t, int32(1), ext.calls.Load())
	assert.Zero(t, cons.assumeCalls)
	rec := sink.last(t)
	assert.Equal(t, "deny", rec["decision"])
	assert.Equal(t, "config", rec["stage"])
	assert.Equal(t, testIssuer, rec["issuer"])
	assert.Equal(t, "github", rec["provider"])
}

func TestConfigStaleDeniesMint(t *testing.T) {
	t.Parallel()
	p, fail, clock := staleProvider(t, new(2*time.Second))
	cons := mockConsumer(t)
	ext := &countingExtractor{inner: idpClaims(nil)}
	proc, sink := staleProcessor(t, p, cons, ext)

	fail.Store(true)
	clock.advance(2100 * time.Millisecond)

	_, err := mint(t, proc, handler.RequestData{}, &bytes.Buffer{})

	require.ErrorIs(t, err, handler.ErrConfigStale)
	assert.Equal(t, int32(1), ext.calls.Load())
	assert.Zero(t, cons.wiCalls)
	rec := sink.last(t)
	assert.Equal(t, "deny", rec["decision"])
	assert.Equal(t, "config", rec["stage"])
	assert.Equal(t, testIssuer, rec["issuer"])
	assert.Equal(t, "github", rec["provider"])
}

func TestConfigStaleRemoteSourcesDefaultBound(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(c *config.Config)
	}{
		{"s3 overlay", func(c *config.Config) { c.S3ConfigBucket, c.S3ConfigPath = "b", "k.yaml" }},
		{"s3 fragment", func(c *config.Config) {
			c.RoleMappings = nil
			c.ConfigFragments = []string{"s3://b/f.yaml"}
			c.S3ConfigBucketOwner = "123456789012"
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			cfg := idpConfig(t, true, "", func(c *config.Config) {
				c.ConfigReloadInterval = time.Second
				tt.mutate(c)
			})
			var fail atomic.Bool
			var fetch config.FetchFunc
			if cfg.HasS3Overlay() {
				fetch = func(context.Context) ([]byte, error) {
					if fail.Load() {
						return nil, errors.New("s3 unavailable")
					}
					return []byte("role_session_name: test\n"), nil
				}
			}
			frag := func(context.Context, string, string, string) ([]byte, string, error) {
				if fail.Load() {
					return nil, "", errors.New("s3 unavailable")
				}
				return []byte(staleMappingsBody), "sha256:fixed", nil
			}
			clock := &fakeClock{}
			p := config.NewProvider(cfg, cfg.ConfigReloadInterval, "yaml", fetch, config.WithFragmentFetcher(frag), config.WithClock(clock.now))
			require.NoError(t, p.Refresh(context.Background()))
			cons := mockConsumer(t)
			proc, _ := staleProcessor(t, p, cons, &countingExtractor{inner: idpClaims(nil)})

			fail.Store(true)
			clock.advance(3100 * time.Millisecond)

			_, err := proc.ProcessRequest(context.Background(), &handler.RequestData{Token: "t", Role: testRoleARN},
				validator.ExtractionInput{Token: "t"}, "req-1", idpLogger(&bytes.Buffer{}))
			require.ErrorIs(t, err, handler.ErrConfigStale)
			assert.Zero(t, cons.assumeCalls)
		})
	}
}

type rejectingExtractor struct{}

func (rejectingExtractor) Extract(context.Context, validator.ExtractionInput) (*types.Claims, error) {
	return nil, errors.New("bad token")
}

func TestConfigStaleNotRevealedToUnauthenticatedCaller(t *testing.T) {
	t.Parallel()
	p, fail, clock := staleProvider(t, new(2*time.Second))
	cons := mockConsumer(t)
	ext := &countingExtractor{inner: rejectingExtractor{}}
	proc, sink := staleProcessor(t, p, cons, ext)

	fail.Store(true)
	clock.advance(2100 * time.Millisecond)

	_, err := proc.ProcessRequest(context.Background(), &handler.RequestData{Token: "t", Role: testRoleARN},
		validator.ExtractionInput{Token: "t"}, "req-1", idpLogger(&bytes.Buffer{}))

	require.ErrorIs(t, err, handler.ErrTokenValidationFailed)
	assert.NotErrorIs(t, err, handler.ErrConfigStale)
	assert.Equal(t, "extract", sink.last(t)["stage"])
}

func TestConfigStaleNotAppliedToFreshOrDisabled(t *testing.T) {
	tests := []struct {
		name     string
		maxStale time.Duration
		failed   bool
	}{
		{"fresh", time.Hour, false},
		{"max_stale_disabled", 0, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p, fail, _ := staleProvider(t, &tt.maxStale)
			cons := mockConsumer(t)
			ext := &countingExtractor{inner: idpClaims(nil)}
			proc, _ := staleProcessor(t, p, cons, ext)

			fail.Store(tt.failed)

			_, err := proc.ProcessRequest(context.Background(), &handler.RequestData{Token: "t", Role: testRoleARN},
				validator.ExtractionInput{Token: "t"}, "req-1", idpLogger(&bytes.Buffer{}))

			assert.NotErrorIs(t, err, handler.ErrConfigStale)
			assert.Equal(t, int32(1), ext.calls.Load())
		})
	}
}

type failSecondExtractor struct{ countingExtractor }

func (f *failSecondExtractor) Extract(ctx context.Context, in validator.ExtractionInput) (*types.Claims, error) {
	if f.calls.Add(1) > 1 {
		return nil, errors.New("issuer removed by refresh")
	}
	return f.inner.Extract(ctx, in)
}

func TestConfigStaleUnchangedRefreshSkipsReExtract(t *testing.T) {
	t.Parallel()
	cfg := idpConfig(t, true, "", func(c *config.Config) {
		c.RoleMappings = nil
		c.MappingsFile = "s3://b/m.yaml"
		c.S3ConfigBucketOwner = "123456789012"
		c.ConfigReloadInterval = time.Second
		c.MappingsMaxStale = new(2 * time.Second)
	})
	var gate atomic.Pointer[chan struct{}]
	entered := make(chan struct{}, 1)
	fn := func(context.Context, string, string, string) ([]byte, string, error) {
		if g := gate.Load(); g != nil {
			entered <- struct{}{}
			<-*g
		}
		return []byte(staleMappingsBody), "sha256:fixed", nil
	}
	clock := &fakeClock{}
	p := config.NewProvider(cfg, cfg.ConfigReloadInterval, "", nil, config.WithFragmentFetcher(fn), config.WithClock(clock.now))
	require.NoError(t, p.Refresh(context.Background()))

	ext := &failSecondExtractor{countingExtractor{inner: idpClaims(nil)}}
	proc := handler.NewRequestProcessor(p, mockConsumer(t), ext, &fakeAuditSink{}, "apigatewayv2").
		WithIdP(idpService(t, p.Get(), &countingSigner{Signer: idptest.NewSigner(t)}, nil))

	clock.advance(2100 * time.Millisecond)
	release := make(chan struct{})
	gate.Store(&release)
	go p.MaybeRefresh(context.Background())
	<-entered
	time.AfterFunc(200*time.Millisecond, func() { close(release) })

	_, err := proc.ProcessRequest(context.Background(), &handler.RequestData{Token: "t", Role: testRoleARN},
		validator.ExtractionInput{Token: "t"}, "req-1", idpLogger(&bytes.Buffer{}))

	require.NoError(t, err)
	assert.Equal(t, int32(1), ext.calls.Load())
}

func TestConfigStaleReExtractDenyIsPostAuth(t *testing.T) {
	t.Parallel()
	cfg := idpConfig(t, true, "", func(c *config.Config) {
		c.RoleMappings = nil
		c.MappingsFile = "s3://b/m.yaml"
		c.S3ConfigBucketOwner = "123456789012"
		c.ConfigReloadInterval = time.Second
		c.MappingsMaxStale = new(2 * time.Second)
		c.AuditRequired, c.LogToS3, c.LogBucket = true, true, "audit"
	})
	var gate atomic.Pointer[chan struct{}]
	entered := make(chan struct{}, 1)
	fn := func(context.Context, string, string, string) ([]byte, string, error) {
		if g := gate.Load(); g != nil {
			entered <- struct{}{}
			<-*g
			return []byte(staleMappingsBody), "sha256:changed", nil
		}
		return []byte(staleMappingsBody), "sha256:fixed", nil
	}
	clock := &fakeClock{}
	p := config.NewProvider(cfg, cfg.ConfigReloadInterval, "", nil, config.WithFragmentFetcher(fn), config.WithClock(clock.now))
	require.NoError(t, p.Refresh(context.Background()))

	cons := mockConsumer(t)
	ext := &failSecondExtractor{countingExtractor{inner: idpClaims(nil)}}
	sink := &fakeAuditSink{}
	proc := handler.NewRequestProcessor(p, cons, ext, sink, "apigatewayv2").
		WithIdP(idpService(t, p.Get(), &countingSigner{Signer: idptest.NewSigner(t)}, nil))

	clock.advance(2100 * time.Millisecond)
	release := make(chan struct{})
	gate.Store(&release)
	go p.MaybeRefresh(context.Background())
	<-entered
	time.AfterFunc(200*time.Millisecond, func() { close(release) })

	_, err := proc.ProcessRequest(context.Background(), &handler.RequestData{Token: "t", Role: testRoleARN},
		validator.ExtractionInput{Token: "t"}, "req-1", idpLogger(&bytes.Buffer{}))

	require.ErrorIs(t, err, handler.ErrTokenValidationFailed)
	require.Equal(t, int32(2), ext.calls.Load())
	assert.Equal(t, 1, sink.writes, "an authenticated caller's deny is written synchronously")
	assert.Zero(t, sink.buffers)
	rec := sink.last(t)
	assert.Equal(t, "extract", rec["stage"])
	assert.Equal(t, testIssuer, rec["issuer"])
}

func TestInvalidRoleDeniedBeforeRefreshOrExtract(t *testing.T) {
	t.Parallel()
	cfg := idpConfig(t, true, "", func(c *config.Config) {
		c.RoleMappings = nil
		c.MappingsFile = "s3://b/m.yaml"
		c.S3ConfigBucketOwner = "123456789012"
		c.ConfigReloadInterval = time.Second
	})
	var fetches atomic.Int32
	fn := func(context.Context, string, string, string) ([]byte, string, error) {
		fetches.Add(1)
		return []byte(staleMappingsBody), "sha256:fixed", nil
	}
	clock := &fakeClock{}
	p := config.NewProvider(cfg, cfg.ConfigReloadInterval, "", nil, config.WithFragmentFetcher(fn), config.WithClock(clock.now))
	require.NoError(t, p.Refresh(context.Background()))
	cons := mockConsumer(t)
	ext := &countingExtractor{inner: idpClaims(nil)}
	proc, sink := staleProcessor(t, p, cons, ext)

	clock.advance(5 * time.Second)
	before := fetches.Load()
	_, err := proc.ProcessRequest(context.Background(), &handler.RequestData{Token: "t", Role: "arn:aws:iam::12345678901:role/x"},
		validator.ExtractionInput{Token: "t"}, "req-1", idpLogger(&bytes.Buffer{}))

	require.ErrorIs(t, err, handler.ErrInvalidRoleFormat)
	assert.Zero(t, ext.calls.Load())
	assert.Equal(t, before, fetches.Load())
	assert.Zero(t, cons.assumeCalls)
	assert.Equal(t, "request", sink.last(t)["stage"])
}

// duringExtract runs hook once, while the first request's claims are being extracted.
type duringExtract struct {
	validator.ClaimsExtractorInterface
	hook func()
	seen []*config.Config
}

func (d *duringExtract) Extract(ctx context.Context, in validator.ExtractionInput) (*types.Claims, error) {
	if hook := d.hook; hook != nil {
		d.hook = nil
		hook()
	}
	d.seen = append(d.seen, in.Config)
	return d.ClaimsExtractorInterface.Extract(ctx, in)
}

func TestConfigReplacedDuringExtractIsNotUsed(t *testing.T) {
	cfg := idpConfig(t, true, "", func(c *config.Config) {
		c.RoleMappings = nil
		c.MappingsFile = "s3://b/m.yaml"
		c.S3ConfigBucketOwner = "123456789012"
		c.ConfigReloadInterval = time.Second
		c.MappingsMaxStale = new(2 * time.Second)
	})
	var revoked atomic.Bool
	fetch := func(context.Context, string, string, string) ([]byte, string, error) {
		if !revoked.Load() {
			return []byte(staleMappingsBody), "sha256:v1", nil
		}
		return []byte(strings.Replace(staleMappingsBody, testRoleARN, "arn:aws:iam::123456789012:role/other", 1)), "sha256:v2", nil
	}
	clock := &fakeClock{}
	p := config.NewProvider(cfg, cfg.ConfigReloadInterval, "", nil, config.WithFragmentFetcher(fetch), config.WithClock(clock.now))
	require.NoError(t, p.Refresh(t.Context()))
	ext := &duringExtract{ClaimsExtractorInterface: idpClaims(nil)}
	cons := mockConsumer(t)
	proc, sink := staleProcessor(t, p, cons, &countingExtractor{inner: ext})

	ext.hook = func() {
		revoked.Store(true)
		clock.advance(time.Hour)
		p.MaybeRefresh(t.Context())
	}

	_, err := mint(t, proc, handler.RequestData{}, &bytes.Buffer{})
	require.ErrorIs(t, err, handler.ErrRoleNotPermitted)
	assert.Zero(t, cons.wiCalls)
	assert.Equal(t, "deny", sink.last(t)["decision"])
	assert.Same(t, p.Get(), ext.seen[len(ext.seen)-1], "claims are re-extracted under the current config")
}

func TestConfigTurningStaleDuringExtractDenies(t *testing.T) {
	p, fail, clock := staleProvider(t, new(2*time.Second))
	ext := &duringExtract{ClaimsExtractorInterface: idpClaims(nil)}
	cons := mockConsumer(t)
	proc, sink := staleProcessor(t, p, cons, &countingExtractor{inner: ext})
	fail.Store(true)
	ext.hook = func() { clock.advance(time.Hour) }

	_, err := mint(t, proc, handler.RequestData{}, &bytes.Buffer{})
	require.ErrorIs(t, err, handler.ErrConfigStale)
	assert.Zero(t, cons.wiCalls)
	assert.Equal(t, "deny", sink.last(t)["decision"])
}
