package validator_test

// JWKS fetching and caching: the conditional re-fetch and its ETag pinning,
// and key rotation with the audience checks that must survive it.
import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/boogy/aws-oidc-warden/internal/cache"
	"github.com/boogy/aws-oidc-warden/internal/config"
	"github.com/boogy/aws-oidc-warden/internal/types"
	"github.com/boogy/aws-oidc-warden/internal/validator"
	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// clockedValidator builds a TokenValidator whose refetch-limiter cooldown
// windows advance with the returned setter rather than with wall time.
func clockedValidator(cfg *config.Config, c cache.Cache) (*validator.TokenValidator, func(time.Duration)) {
	now := time.Now()
	v := validator.NewTokenValidator(
		config.NewStaticProvider(cfg), c,
		validator.WithTimeNow(func() time.Time { return now }),
	)
	return v, func(d time.Duration) { now = now.Add(d) }
}

// TestRefetch_LimiterFloodCannotPinStaleKeySetAfterRotation is the primary
// pinning test. An attacker floods one issuer with distinct bogus kids to
// exhaust the per-issuer refetch backstop, and only THEN does a legitimate
// token signed with the rotated-in key arrive. If the limiter could pin a
// stale key set, that legitimate token would be rejected.
func TestRefetch_LimiterFloodCannotPinStaleKeySetAfterRotation(t *testing.T) {
	oldKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	newKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	served := &types.JWKS{Keys: []types.JSONWebKey{jwkFromKey("k-old", &oldKey.PublicKey)}}
	srv := oidcServer(t, func() *types.JWKS { return served })

	cfg := githubIssuer(srv.URL, "aud")
	require.NoError(t, cfg.Validate())
	v, _ := clockedValidator(cfg, cache.NewMemoryCache())

	// Warm the cache with the pre-rotation key set.
	_, err = v.Validate(context.Background(), signToken(t, oldKey, "k-old", srv.URL, "aud"))
	require.NoError(t, err, "pre-rotation token must validate")

	// Real key rotation: the old key is REVOKED, only the new one is served.
	served = &types.JWKS{Keys: []types.JSONWebKey{jwkFromKey("k-new", &newKey.PublicKey)}}

	// Attacker exhausts the limiter with distinct never-before-seen kids.
	for i := range 50 {
		_, aerr := v.Validate(context.Background(), signToken(t, oldKey, fmt.Sprintf("bogus-%d", i), srv.URL, "aud"))
		require.Error(t, aerr, "bogus kid %d must never validate", i)
	}

	// The legitimate rotated token now arrives.
	claims, err := v.Validate(context.Background(), signToken(t, newKey, "k-new", srv.URL, "aud"))
	require.NoError(t, err,
		"FINDING: attacker flood pinned a stale key set - legitimate post-rotation token rejected")
	assert.Equal(t, "owner/repo", claims.Subject)
}

// TestRefetch_LimiterDenialAfterRotationIsTransientNotPinned covers the
// worst-case ordering the previous test cannot reach: the attacker consumes
// the per-issuer refetch slot while upstream is STILL serving the old key set,
// and rotation lands immediately afterwards. The first legitimate token is
// genuinely denied (the slot is spent and the cache is stale) -- this test
// pins that denial as TRANSIENT, clearing on its own once the 2s per-issuer
// backstop elapses, rather than as a durable pin.
func TestRefetch_LimiterDenialAfterRotationIsTransientNotPinned(t *testing.T) {
	oldKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	newKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	served := &types.JWKS{Keys: []types.JSONWebKey{jwkFromKey("k-old", &oldKey.PublicKey)}}
	srv := oidcServer(t, func() *types.JWKS { return served })

	cfg := githubIssuer(srv.URL, "aud")
	require.NoError(t, cfg.Validate())
	v, advance := clockedValidator(cfg, cache.NewMemoryCache())

	_, err = v.Validate(context.Background(), signToken(t, oldKey, "k-old", srv.URL, "aud"))
	require.NoError(t, err)

	// Attacker burns the per-issuer slot BEFORE rotation, so the refetch it
	// triggers re-caches the still-old key set.
	_, err = v.Validate(context.Background(), signToken(t, oldKey, "bogus-preroll", srv.URL, "aud"))
	require.Error(t, err)

	// Rotation lands now, with the slot already spent and the cache stale.
	served = &types.JWKS{Keys: []types.JSONWebKey{jwkFromKey("k-new", &newKey.PublicKey)}}

	rotated := signToken(t, newKey, "k-new", srv.URL, "aud")

	// Within the 2s backstop the refetch is denied, so this fails closed.
	_, err = v.Validate(context.Background(), rotated)
	require.Error(t, err, "expected the spent per-issuer slot to deny this refetch")

	// Once the backstop elapses the very same token validates: the denial was
	// a bounded window, not a pin.
	advance(3 * time.Second)
	claims, err := v.Validate(context.Background(), signToken(t, newKey, "k-new", srv.URL, "aud"))
	require.NoError(t, err,
		"FINDING: denial persisted past the per-issuer backstop - stale key set is pinned")
	assert.Equal(t, "owner/repo", claims.Subject)
}

func TestRefetch_SuppressedFetchDoesNotSpendKidSlot(t *testing.T) {
	oldKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	newKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	var mu sync.Mutex
	served := &types.JWKS{Keys: []types.JSONWebKey{jwkFromKey("k-old", &oldKey.PublicKey)}}
	srv := oidcServer(t, func() *types.JWKS { mu.Lock(); defer mu.Unlock(); return served })
	serve := func(j *types.JWKS) { mu.Lock(); defer mu.Unlock(); served = j }

	cfg := githubIssuer(srv.URL, "aud")
	require.NoError(t, cfg.Validate())
	v, advance := clockedValidator(cfg, cache.NewMemoryCache())

	_, err = v.Validate(context.Background(), signToken(t, oldKey, "k-old", srv.URL, "aud"))
	require.NoError(t, err)

	serve(nil)
	_, err = v.Validate(context.Background(), signToken(t, newKey, "k-a", srv.URL, "aud"))
	require.Error(t, err, "the forced refetch fails during the outage")

	advance(3 * time.Second)
	serve(&types.JWKS{Keys: []types.JSONWebKey{jwkFromKey("k-new", &newKey.PublicKey)}})
	rotated := signToken(t, newKey, "k-new", srv.URL, "aud")
	_, err = v.Validate(context.Background(), rotated)
	require.ErrorContains(t, err, "skipped after recent failure")

	advance(3 * time.Second)
	claims, err := v.Validate(context.Background(), rotated)
	require.NoError(t, err, "a fetch suppressed by the failure memo must not spend the kid's refetch slot")
	assert.Equal(t, "owner/repo", claims.Subject)
}

func TestRefetch_FailedFetchReleasesKidSlot(t *testing.T) {
	oldKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	newKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	var mu sync.Mutex
	served := &types.JWKS{Keys: []types.JSONWebKey{jwkFromKey("k-old", &oldKey.PublicKey)}}
	srv := oidcServer(t, func() *types.JWKS { mu.Lock(); defer mu.Unlock(); return served })
	serve := func(j *types.JWKS) { mu.Lock(); defer mu.Unlock(); served = j }

	cfg := githubIssuer(srv.URL, "aud")
	require.NoError(t, cfg.Validate())
	v, advance := clockedValidator(cfg, cache.NewMemoryCache())

	_, err = v.Validate(context.Background(), signToken(t, oldKey, "k-old", srv.URL, "aud"))
	require.NoError(t, err)

	serve(nil)
	rotated := signToken(t, newKey, "k-new", srv.URL, "aud")
	_, err = v.Validate(context.Background(), rotated)
	require.Error(t, err, "the forced refetch fails during the outage")

	serve(&types.JWKS{Keys: []types.JSONWebKey{jwkFromKey("k-new", &newKey.PublicKey)}})
	advance(6 * time.Second)
	claims, err := v.Validate(context.Background(), rotated)
	require.NoError(t, err, "the same kid must recover once the failure memo expires")
	assert.Equal(t, "owner/repo", claims.Subject)
}

func TestRefetch_ConcurrentRequestsShareOneForcedFetch(t *testing.T) {
	oldKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	newKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	oldSet := &types.JWKS{Keys: []types.JSONWebKey{jwkFromKey("k-old", &oldKey.PublicKey)}}
	newBody, err := json.Marshal(&types.JWKS{Keys: []types.JSONWebKey{jwkFromKey("k-new", &newKey.PublicKey)}})
	require.NoError(t, err)

	tests := []struct {
		name    string
		kid     string
		key     *rsa.PrivateKey
		body    []byte
		wantErr error
	}{
		{"same rotated kid", "k-new", newKey, newBody, nil},
		{"unknown kid", "k-bogus", newKey, newBody, validator.ErrKeyNotFound},
		{"known kid, wrong key", "k-new", oldKey, newBody, jwt.ErrTokenSignatureInvalid},
		{"failed fetch", "k-new", newKey, []byte("not json"), nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				const issuer = "http://127.0.0.1"
				rt := &gatedJWKSTransport{gate: make(chan struct{}), jwks: tt.body}
				cfg := githubIssuer(issuer, "aud")
				require.NoError(t, cfg.Validate())
				c := cache.NewMemoryCache()
				c.Set(context.Background(), issuer, oldSet, time.Hour)
				v := validator.NewTokenValidator(config.NewStaticProvider(cfg), c,
					validator.WithHTTPClient(&http.Client{Transport: rt}))

				var wg sync.WaitGroup
				var firstErr error
				first := signToken(t, newKey, "k-new", issuer, "aud")
				wg.Go(func() { _, firstErr = v.Validate(context.Background(), first) })
				synctest.Wait()

				errs := make([]error, 5)
				token := signToken(t, tt.key, tt.kid, issuer, "aud")
				for i := range errs {
					wg.Go(func() { _, errs[i] = v.Validate(context.Background(), token) })
				}
				synctest.Wait()
				close(rt.gate)
				wg.Wait()

				for _, err := range errs {
					switch {
					case tt.wantErr != nil:
						require.ErrorIs(t, err, tt.wantErr)
					case firstErr != nil:
						require.EqualError(t, err, firstErr.Error())
					default:
						require.NoError(t, err)
					}
				}
				assert.Equal(t, tt.name == "failed fetch", firstErr != nil)
				assert.Equal(t, int32(1), rt.hits.Load(), "a rate-limited request must never start a fetch")
			})
		})
	}
}

func rotationFixture(t *testing.T) (*rsa.PrivateKey, *types.JWKS, []byte) {
	t.Helper()
	oldKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	newKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	newBody, err := json.Marshal(&types.JWKS{Keys: []types.JSONWebKey{jwkFromKey("k-new", &newKey.PublicKey)}})
	require.NoError(t, err)
	return newKey, &types.JWKS{Keys: []types.JSONWebKey{jwkFromKey("k-old", &oldKey.PublicKey)}}, newBody
}

type pauseOnMessage struct {
	slog.Handler
	msg     string
	reached chan struct{}
	resume  chan struct{}
	once    sync.Once
}

func (h *pauseOnMessage) Enabled(context.Context, slog.Level) bool { return true }

func (h *pauseOnMessage) Handle(_ context.Context, r slog.Record) error {
	if r.Message == h.msg {
		h.once.Do(func() { close(h.reached); <-h.resume })
	}
	return nil
}

func TestRefetch_DeniedBeforeWinnerFetchesJoinsIt(t *testing.T) {
	newKey, oldSet, newBody := rotationFixture(t)
	synctest.Test(t, func(t *testing.T) {
		const issuer = "http://127.0.0.1"
		rt := &gatedJWKSTransport{gate: make(chan struct{}), jwks: newBody}
		close(rt.gate)
		cfg := githubIssuer(issuer, "aud")
		require.NoError(t, cfg.Validate())
		c := cache.NewMemoryCache()
		c.Set(context.Background(), issuer, oldSet, time.Hour)
		v := validator.NewTokenValidator(config.NewStaticProvider(cfg), c, validator.WithHTTPClient(&http.Client{Transport: rt}))

		h := &pauseOnMessage{msg: "signing key not found in cached JWKS; refetching", reached: make(chan struct{}), resume: make(chan struct{})}
		prev := slog.Default()
		slog.SetDefault(slog.New(h))
		t.Cleanup(func() { slog.SetDefault(prev) })

		token := signToken(t, newKey, "k-new", issuer, "aud")
		var wg sync.WaitGroup
		var winnerErr, loserErr error
		wg.Go(func() { _, winnerErr = v.Validate(context.Background(), token) })
		<-h.reached
		wg.Go(func() { _, loserErr = v.Validate(context.Background(), token) })
		synctest.Wait()
		close(h.resume)
		wg.Wait()

		require.NoError(t, winnerErr)
		require.NoError(t, loserErr)
		assert.Equal(t, int32(1), rt.hits.Load())
	})
}

func TestRefetch_WaitersOfAnUnstartedFetchGetARetryableError(t *testing.T) {
	newKey, oldSet, newBody := rotationFixture(t)
	for _, tc := range []struct {
		name string
		end  func(ctx context.Context, cancel context.CancelFunc)
		want error
	}{
		{"canceled", func(_ context.Context, cancel context.CancelFunc) { cancel() }, context.Canceled},
		{"expired", func(ctx context.Context, _ context.CancelFunc) { <-ctx.Done() }, context.DeadlineExceeded},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				const issuer = "http://127.0.0.1"
				rt := &gatedJWKSTransport{gate: make(chan struct{}), jwks: newBody}
				close(rt.gate)
				cfg := githubIssuer(issuer, "aud")
				require.NoError(t, cfg.Validate())
				c := cache.NewMemoryCache()
				c.Set(context.Background(), issuer, oldSet, time.Hour)
				v := validator.NewTokenValidator(config.NewStaticProvider(cfg), c, validator.WithHTTPClient(&http.Client{Transport: rt}))

				h := &pauseOnMessage{msg: "signing key not found in cached JWKS; refetching", reached: make(chan struct{}), resume: make(chan struct{})}
				prev := slog.Default()
				slog.SetDefault(slog.New(h))
				t.Cleanup(func() { slog.SetDefault(prev) })

				token := signToken(t, newKey, "k-new", issuer, "aud")
				ctx, cancel := context.WithTimeout(context.Background(), time.Second)
				defer cancel()
				var wg sync.WaitGroup
				var winnerErr, waiterErr error
				wg.Go(func() { _, winnerErr = v.Validate(ctx, token) })
				<-h.reached
				wg.Go(func() { _, waiterErr = v.Validate(context.Background(), token) })
				synctest.Wait()
				tc.end(ctx, cancel)
				close(h.resume)
				wg.Wait()

				require.ErrorIs(t, winnerErr, tc.want)
				require.ErrorIs(t, waiterErr, validator.ErrJWKSUnavailable)
				assert.NotErrorIs(t, waiterErr, context.Canceled)
				assert.Zero(t, rt.hits.Load())
			})
		})
	}
}

type holdFirstGet struct {
	cache.Cache
	calls   atomic.Int32
	read    chan struct{}
	release chan struct{}
}

func (h *holdFirstGet) Get(ctx context.Context, key string) (*types.JWKS, bool) {
	v, ok := h.Cache.Get(ctx, key)
	if h.calls.Add(1) == 1 {
		close(h.read)
		<-h.release
	}
	return v, ok
}

func TestRefetch_DeniedAfterWinnerFinishedRereadsCache(t *testing.T) {
	newKey, oldSet, newBody := rotationFixture(t)
	synctest.Test(t, func(t *testing.T) {
		const issuer = "http://127.0.0.1"
		rt := &gatedJWKSTransport{gate: make(chan struct{}), jwks: newBody}
		close(rt.gate)
		cfg := githubIssuer(issuer, "aud")
		require.NoError(t, cfg.Validate())
		m := cache.NewMemoryCache()
		m.Set(context.Background(), issuer, oldSet, time.Hour)
		c := &holdFirstGet{Cache: m, read: make(chan struct{}), release: make(chan struct{})}
		v := validator.NewTokenValidator(config.NewStaticProvider(cfg), c, validator.WithHTTPClient(&http.Client{Transport: rt}))

		token := signToken(t, newKey, "k-new", issuer, "aud")
		var wg sync.WaitGroup
		var loserErr error
		wg.Go(func() { _, loserErr = v.Validate(context.Background(), token) })
		<-c.read
		_, winnerErr := v.Validate(context.Background(), token)
		close(c.release)
		wg.Wait()

		require.NoError(t, winnerErr)
		require.NoError(t, loserErr)
		assert.Equal(t, int32(1), rt.hits.Load(), "a rate-limited request must never start a fetch")
	})
}

func TestRefetch_KidPublishedDuringOlderFetchIsRefetched(t *testing.T) {
	keys := make([]*rsa.PrivateKey, 3)
	for i := range keys {
		var err error
		keys[i], err = rsa.GenerateKey(rand.Reader, 2048)
		require.NoError(t, err)
	}
	oldKey, aKey, bKey := keys[0], keys[1], keys[2]
	before, err := json.Marshal(&types.JWKS{Keys: []types.JSONWebKey{jwkFromKey("k-a", &aKey.PublicKey)}})
	require.NoError(t, err)
	after, err := json.Marshal(&types.JWKS{Keys: []types.JSONWebKey{jwkFromKey("k-a", &aKey.PublicKey), jwkFromKey("k-b", &bKey.PublicKey)}})
	require.NoError(t, err)

	for _, tt := range []struct {
		name, kid string
		key       *rsa.PrivateKey
		wantErr   error
		wantHits  int32
	}{
		{"kid missing from the joined fetch is fetched once more", "k-b", bKey, nil, 2},
		{"unknown kid costs one extra fetch only", "k-bogus", bKey, validator.ErrKeyNotFound, 2},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				const issuer = "http://127.0.0.1"
				rt := &rotatingJWKSTransport{gate: make(chan struct{}), before: before, after: after}
				cfg := githubIssuer(issuer, "aud")
				require.NoError(t, cfg.Validate())
				c := cache.NewMemoryCache()
				c.Set(context.Background(), issuer, &types.JWKS{Keys: []types.JSONWebKey{jwkFromKey("k-old", &oldKey.PublicKey)}}, time.Hour)
				v := validator.NewTokenValidator(config.NewStaticProvider(cfg), c, validator.WithHTTPClient(&http.Client{Transport: rt}))

				aToken := signToken(t, aKey, "k-a", issuer, "aud")
				bToken := signToken(t, tt.key, tt.kid, issuer, "aud")
				var wg sync.WaitGroup
				var aErr, bErr error
				wg.Go(func() { _, aErr = v.Validate(context.Background(), aToken) })
				synctest.Wait()
				time.Sleep(3 * time.Second)
				wg.Go(func() { _, bErr = v.Validate(context.Background(), bToken) })
				synctest.Wait()
				close(rt.gate)
				wg.Wait()

				require.NoError(t, aErr)
				require.ErrorIs(t, bErr, tt.wantErr)
				assert.Equal(t, tt.wantHits, rt.hits.Load())
			})
		})
	}
}

func TestRefetch_FailedFollowUpKeepsTheJoinedKeysForWaiters(t *testing.T) {
	aKey, oldSet, body := rotationFixture(t)
	bKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	synctest.Test(t, func(t *testing.T) {
		const issuer = "http://127.0.0.1"
		rt := &rotatingJWKSTransport{gate: make(chan struct{}), before: body}
		cfg := githubIssuer(issuer, "aud")
		require.NoError(t, cfg.Validate())
		c := cache.NewMemoryCache()
		c.Set(context.Background(), issuer, oldSet, time.Hour)
		v := validator.NewTokenValidator(config.NewStaticProvider(cfg), c, validator.WithHTTPClient(&http.Client{Transport: rt}))

		known := signToken(t, aKey, "k-new", issuer, "aud")
		missing := signToken(t, bKey, "k-b", issuer, "aud")
		forged := signToken(t, bKey, "k-new", issuer, "aud")
		errs := make([]error, 5)
		var wg sync.WaitGroup
		for i, token := range []string{known, missing, known, missing, forged} {
			wg.Go(func() { _, errs[i] = v.Validate(context.Background(), token) })
			synctest.Wait()
			if i == 0 {
				time.Sleep(3 * time.Second)
			}
		}
		close(rt.gate)
		wg.Wait()

		require.NoError(t, errs[0])
		require.ErrorIs(t, errs[1], validator.ErrJWKSUnavailable, "owner")
		require.NoError(t, errs[2], "waiter whose key was fetched")
		require.ErrorIs(t, errs[3], validator.ErrJWKSUnavailable, "waiter whose key is unknown")
		require.ErrorIs(t, errs[4], jwt.ErrTokenSignatureInvalid, "waiter with a forged signature")
		assert.Equal(t, int32(2), rt.hits.Load())
	})
}

func TestRefetch_KidCooldownFollowsConfig(t *testing.T) {
	oldKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	newKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	var mu sync.Mutex
	served := &types.JWKS{Keys: []types.JSONWebKey{jwkFromKey("k-old", &oldKey.PublicKey)}}
	srv := oidcServer(t, func() *types.JWKS { mu.Lock(); defer mu.Unlock(); return served })

	cfg := githubIssuer(srv.URL, "aud")
	cfg.JWKSRefetchCooldown = 10 * time.Second
	require.NoError(t, cfg.Validate())
	v, advance := clockedValidator(cfg, cache.NewMemoryCache())

	rotated := signToken(t, newKey, "k-new", srv.URL, "aud")
	_, err = v.Validate(context.Background(), rotated)
	require.Error(t, err, "k-new is not served yet; its refetch slot is spent")

	mu.Lock()
	served = &types.JWKS{Keys: []types.JSONWebKey{jwkFromKey("k-new", &newKey.PublicKey)}}
	mu.Unlock()

	advance(15 * time.Second)
	claims, err := v.Validate(context.Background(), rotated)
	require.NoError(t, err, "the kid cooldown must come from the config, not the 60s default")
	assert.Equal(t, "owner/repo", claims.Subject)
}

func TestRefetch_OversizedKidNeverRefetches(t *testing.T) {
	tests := []struct {
		name    string
		kidLen  int
		wantErr bool
	}{
		{"kid at the bound refetches", 256, false},
		{"kid over the bound is denied without refetch", 257, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			oldKey, err := rsa.GenerateKey(rand.Reader, 2048)
			require.NoError(t, err)
			newKey, err := rsa.GenerateKey(rand.Reader, 2048)
			require.NoError(t, err)
			kid := string(bytes.Repeat([]byte("k"), tt.kidLen))

			var mu sync.Mutex
			served := &types.JWKS{Keys: []types.JSONWebKey{jwkFromKey("k-old", &oldKey.PublicKey)}}
			srv := oidcServer(t, func() *types.JWKS { mu.Lock(); defer mu.Unlock(); return served })

			cfg := githubIssuer(srv.URL, "aud")
			require.NoError(t, cfg.Validate())
			v, _ := clockedValidator(cfg, cache.NewMemoryCache())
			_, err = v.Validate(context.Background(), signToken(t, oldKey, "k-old", srv.URL, "aud"))
			require.NoError(t, err)

			mu.Lock()
			served = &types.JWKS{Keys: []types.JSONWebKey{jwkFromKey(kid, &newKey.PublicKey)}}
			mu.Unlock()

			_, err = v.Validate(context.Background(), signToken(t, newKey, kid, srv.URL, "aud"))
			if tt.wantErr {
				require.ErrorIs(t, err, validator.ErrKeyNotFound)
			} else {
				require.NoError(t, err)
			}
		})
	}
}

// TestRefetch_DeniedRefetchNeverAcceptsAgainstStaleKeySet pins the fail-closed
// direction explicitly: when the limiter denies a refetch, the token must be
// REJECTED, never accepted against the stale cached key set. A revoked key
// must not verify anything once it is gone from the served JWKS and the cache
// has caught up.
func TestRefetch_DeniedRefetchNeverAcceptsAgainstStaleKeySet(t *testing.T) {
	oldKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	newKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	served := &types.JWKS{Keys: []types.JSONWebKey{jwkFromKey("k-old", &oldKey.PublicKey)}}
	srv := oidcServer(t, func() *types.JWKS { return served })

	cfg := githubIssuer(srv.URL, "aud")
	require.NoError(t, cfg.Validate())
	v, advance := clockedValidator(cfg, cache.NewMemoryCache())

	_, err = v.Validate(context.Background(), signToken(t, oldKey, "k-old", srv.URL, "aud"))
	require.NoError(t, err)

	// Revoke the old key upstream and force the cache to catch up via a
	// legitimate new-kid refetch.
	served = &types.JWKS{Keys: []types.JSONWebKey{jwkFromKey("k-new", &newKey.PublicKey)}}
	advance(3 * time.Second)
	_, err = v.Validate(context.Background(), signToken(t, newKey, "k-new", srv.URL, "aud"))
	require.NoError(t, err)

	// A token signed by the REVOKED key must now fail, and must keep failing
	// however many times it is retried (no limiter state can resurrect it).
	revoked := signToken(t, oldKey, "k-old", srv.URL, "aud")
	for i := range 5 {
		advance(90 * time.Second) // clear both cooldown windows each round
		_, rerr := v.Validate(context.Background(), revoked)
		require.Error(t, rerr, "revoked key must never validate (attempt %d)", i)
	}
}

// ---------- rotation ----------

// jwkFromKey builds a JWKS JSON web key for an RSA public key.
func jwkFromKey(kid string, pub *rsa.PublicKey) types.JSONWebKey {
	return types.JSONWebKey{
		KeyID:     kid,
		KeyType:   "RSA",
		Algorithm: "RS256",
		Use:       "sig",
		N:         base64.RawURLEncoding.EncodeToString(pub.N.Bytes()),
		E:         base64.RawURLEncoding.EncodeToString(big.NewInt(int64(pub.E)).Bytes()),
	}
}

// signToken signs a minimal valid GitHub claims set with the given key/kid.
func signToken(t *testing.T, key *rsa.PrivateKey, kid, issuer, audience string) string {
	t.Helper()
	claims := &types.Claims{
		Issuer:    issuer,
		Subject:   "owner/repo",
		Audience:  jwt.ClaimStrings{audience},
		ExpiresAt: jwt.NewNumericDate(time.Now().Add(10 * time.Minute)),
		IssuedAt:  jwt.NewNumericDate(time.Now()),
		// Sub (depth-0) is what actually marshals to the "sub" JWT claim --
		// it shadows RegisteredClaims.Subject for JSON purposes (see
		// types.Claims doc comment). Set both so intent is clear even though
		// only Sub round-trips.
		Sub:        "owner/repo",
		Repository: "owner/repo",
		Ref:        "refs/heads/main",
	}
	token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	token.Header["kid"] = kid
	signed, err := token.SignedString(key)
	require.NoError(t, err)
	return signed
}

// oidcServer starts a mock OIDC server whose JWKS is supplied by getJWKS on
// each request (so the served keys can change between calls).
func oidcServer(t *testing.T, getJWKS func() *types.JWKS) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(struct {
				Issuer  string `json:"issuer"`
				JwksURI string `json:"jwks_uri"`
			}{Issuer: "http://" + r.Host, JwksURI: fmt.Sprintf("http://%s/jwks", r.Host)})
		case "/jwks":
			_ = json.NewEncoder(w).Encode(getJWKS())
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

// githubIssuer builds a single-issuer config trusting issuer for the given
// audiences with provider "github" and the "repository" claim required.
// AllowInsecureIssuers is set so the loopback httptest servers used
// throughout this package's tests aren't rejected by the HTTPS-only default.
func githubIssuer(issuer string, audiences ...string) *config.Config {
	return &config.Config{
		Issuers: []config.IssuerConfig{
			{Issuer: issuer, Provider: "github", Audiences: audiences, RequiredClaims: []string{"repository"}},
		},
		RoleSessionName:      "aws-oidc-warden",
		Cache:                &config.Cache{TTL: 10 * time.Minute},
		AllowInsecureIssuers: true,
	}
}

// TestValidate_NonFirstAudience verifies multi-audience support: a token whose
// audience matches a configured audience other than the first must validate.
// (Regression for the WithAudience-pins-first-audience bug.)
func TestValidate_NonFirstAudience(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	jwks := &types.JWKS{Keys: []types.JSONWebKey{jwkFromKey("k1", &key.PublicKey)}}
	srv := oidcServer(t, func() *types.JWKS { return jwks })

	cfg := githubIssuer(srv.URL, "first-aud", "second-aud", "third-aud")
	require.NoError(t, cfg.Validate())

	v := staticValidator(cfg, cache.NewMemoryCache())

	// Token carries only the THIRD configured audience.
	token := signToken(t, key, "k1", srv.URL, "third-aud")
	claims, err := v.Validate(context.Background(), token)
	require.NoError(t, err)
	assert.Equal(t, "owner/repo", claims.Repository)
}

func TestValidate_IssuerWithTrailingSlashDiscovers(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	jwks := &types.JWKS{Keys: []types.JSONWebKey{jwkFromKey("k1", &key.PublicKey)}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]string{"issuer": "http://" + r.Host + "/", "jwks_uri": "http://" + r.Host + "/jwks"})
		case "/jwks":
			_ = json.NewEncoder(w).Encode(jwks)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)

	issuer := srv.URL + "/"
	cfg := githubIssuer(issuer, "aud")
	require.NoError(t, cfg.Validate())
	v := staticValidator(cfg, cache.NewMemoryCache())
	_, err = v.Validate(context.Background(), signToken(t, key, "k1", issuer, "aud"))
	require.NoError(t, err)
}

// TestValidate_WrongAudienceRejected ensures an audience not in the configured
// list is still rejected after removing the parser-level audience pin.
func TestValidate_WrongAudienceRejected(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	jwks := &types.JWKS{Keys: []types.JSONWebKey{jwkFromKey("k1", &key.PublicKey)}}
	srv := oidcServer(t, func() *types.JWKS { return jwks })

	cfg := githubIssuer(srv.URL, "expected-aud")
	require.NoError(t, cfg.Validate())

	v := staticValidator(cfg, cache.NewMemoryCache())

	token := signToken(t, key, "k1", srv.URL, "attacker-aud")
	_, err = v.Validate(context.Background(), token)
	assert.Error(t, err)
	assert.True(t, errors.Is(err, validator.ErrInvalidAudience))
}

// TestValidate_KeyRotationRefetch verifies that a token signed with a freshly
// rotated key (kid absent from the cached JWKS) succeeds via a cache-bypassing
// refetch instead of failing for the duration of the cache TTL.
func TestValidate_KeyRotationRefetch(t *testing.T) {
	oldKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	newKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	var mu sync.Mutex
	served := &types.JWKS{Keys: []types.JSONWebKey{jwkFromKey("old-kid", &oldKey.PublicKey)}}
	srv := oidcServer(t, func() *types.JWKS {
		mu.Lock()
		defer mu.Unlock()
		return served
	})

	cfg := githubIssuer(srv.URL, "aud")
	cfg.Cache = &config.Cache{TTL: time.Hour} // long TTL: stale cache must not block rotation
	require.NoError(t, cfg.Validate())

	v := staticValidator(cfg, cache.NewMemoryCache())

	// Prime the cache with the old JWKS.
	_, err = v.Validate(context.Background(), signToken(t, oldKey, "old-kid", srv.URL, "aud"))
	require.NoError(t, err)

	// Rotate: server now serves only the new key.
	mu.Lock()
	served = &types.JWKS{Keys: []types.JSONWebKey{jwkFromKey("new-kid", &newKey.PublicKey)}}
	mu.Unlock()

	// A token signed with the new key has a kid absent from the cached JWKS;
	// it must still validate after a forced refetch.
	claims, err := v.Validate(context.Background(), signToken(t, newKey, "new-kid", srv.URL, "aud"))
	require.NoError(t, err)
	assert.Equal(t, "owner/repo", claims.Repository)
}

// TestFetchJWKS_RejectsInsecureIssuer ensures a non-HTTPS, non-loopback issuer
// is rejected.
func TestFetchJWKS_RejectsInsecureIssuer(t *testing.T) {
	cfg := githubIssuer("http://token.example.com", "aud")
	cfg.Cache = &config.Cache{TTL: time.Minute}
	require.NoError(t, cfg.Validate())

	v := staticValidator(cfg, cache.NewMemoryCache())

	_, err := v.FetchJWKS(context.Background(), "http://token.example.com")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "issuer")
}

// ecJwkFromKey builds a JWKS JSON web key for an ECDSA public key (P-256).
// Uses ECDH() to extract X/Y coordinates without the deprecated big.Int fields.
func ecJwkFromKey(kid string, pub *ecdsa.PublicKey) types.JSONWebKey {
	ecdhKey, err := pub.ECDH()
	if err != nil {
		panic(fmt.Sprintf("ecJwkFromKey: %v", err))
	}
	// Uncompressed form: 0x04 || X || Y, each coordinate coordLen bytes.
	raw := ecdhKey.Bytes()
	coordLen := (len(raw) - 1) / 2
	return types.JSONWebKey{
		KeyID:     kid,
		KeyType:   "EC",
		Algorithm: "ES256",
		Use:       "sig",
		Crv:       "P-256",
		X:         base64.RawURLEncoding.EncodeToString(raw[1 : 1+coordLen]),
		Y:         base64.RawURLEncoding.EncodeToString(raw[1+coordLen:]),
	}
}

// signTokenEC signs a minimal valid GitHub claims set with the given EC key.
func signTokenEC(t *testing.T, key *ecdsa.PrivateKey, kid, issuer, audience string) string {
	t.Helper()
	claims := &types.Claims{
		Issuer:    issuer,
		Subject:   "owner/repo",
		Audience:  jwt.ClaimStrings{audience},
		ExpiresAt: jwt.NewNumericDate(time.Now().Add(10 * time.Minute)),
		IssuedAt:  jwt.NewNumericDate(time.Now()),
		// Sub (depth-0) is what actually marshals to "sub" -- see signToken.
		Sub:        "owner/repo",
		Repository: "owner/repo",
		Ref:        "refs/heads/main",
	}
	token := jwt.NewWithClaims(jwt.SigningMethodES256, claims)
	token.Header["kid"] = kid
	signed, err := token.SignedString(key)
	require.NoError(t, err)
	return signed
}

// TestValidate_ECKey_ES256 verifies that ES256-signed tokens are accepted.
func TestValidate_ECKey_ES256(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	jwks := &types.JWKS{Keys: []types.JSONWebKey{ecJwkFromKey("ec-k1", &key.PublicKey)}}
	srv := oidcServer(t, func() *types.JWKS { return jwks })

	cfg := githubIssuer(srv.URL, "aud")
	require.NoError(t, cfg.Validate())

	v := staticValidator(cfg, cache.NewMemoryCache())
	token := signTokenEC(t, key, "ec-k1", srv.URL, "aud")
	claims, err := v.Validate(context.Background(), token)
	require.NoError(t, err)
	assert.Equal(t, "owner/repo", claims.Repository)
}

// TestGenKeyFunc_UnknownKtyReturnsError ensures an unknown or empty kty returns
// an error (not ErrKeyNotFound) so no spurious JWKS refetch is triggered.
func TestGenKeyFunc_UnknownKtyReturnsError(t *testing.T) {
	v := staticValidator(&config.Config{}, nil)

	for _, kty := range []string{"", "OKP", "oct"} {
		jwks := &types.JWKS{Keys: []types.JSONWebKey{{KeyID: "k1", KeyType: kty}}}
		keyFunc := v.GenKeyFunc(jwks)
		token := &jwt.Token{Header: map[string]any{"kid": "k1"}}
		_, err := keyFunc(token)
		require.Error(t, err, "kty=%q", kty)
		assert.False(t, errors.Is(err, validator.ErrKeyNotFound), "kty=%q should not trigger refetch", kty)
	}
}

// TestValidate_ConcurrentHotSwap_Race runs many goroutines calling Validate
// while a config hot-reload swaps the issuer's audience out from under them.
// Run with -race: the atomic snapshot swap in TokenValidator must never race,
// and once the swap has completed every subsequent Validate call must observe
// the new configuration (no stale reads).
func TestValidate_ConcurrentHotSwap_Race(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	jwks := &types.JWKS{Keys: []types.JSONWebKey{jwkFromKey("k1", &key.PublicKey)}}
	srv := oidcServer(t, func() *types.JWKS { return jwks })

	cfgV1 := githubIssuer(srv.URL, "aud-v1")
	require.NoError(t, cfgV1.Validate())

	// fetch supplies the v2 configuration bytes; MergeBytes overlays them onto
	// a clone of base (cfgV1) and re-validates, matching how a real remote
	// config reload behaves.
	v2JSON := fmt.Sprintf(`{"issuers":[{"issuer":%q,"provider":"github","audiences":["aud-v2"],"required_claims":["repository"]}]}`, srv.URL)
	provider := config.NewProvider(cfgV1, 0, "json", func(context.Context) ([]byte, error) {
		return []byte(v2JSON), nil
	})
	v := validator.NewTokenValidator(provider, cache.NewMemoryCache())

	tokenV1 := signToken(t, key, "k1", srv.URL, "aud-v1")
	tokenV2 := signToken(t, key, "k1", srv.URL, "aud-v2")

	const workers = 16
	var wg sync.WaitGroup
	wg.Add(workers)
	for range workers {
		go func() {
			defer wg.Done()
			for range 50 {
				// Results are intentionally not asserted per-iteration: which
				// config a given call observes is a race by construction.
				// -race is what proves the swap itself is safe.
				_, _ = v.Validate(context.Background(), tokenV1)
				_, _ = v.Validate(context.Background(), tokenV2)
			}
		}()
	}

	// Swap the config while the workers are mid-flight.
	require.NoError(t, provider.Refresh(context.Background()))

	wg.Wait()

	// No-stale-read check: once Refresh has returned, every subsequent call
	// must observe the new configuration deterministically.
	_, err = v.Validate(context.Background(), tokenV1)
	assert.Error(t, err, "aud-v1 must be rejected after hot-reload removed it")
	assert.True(t, errors.Is(err, validator.ErrInvalidAudience))

	claims, err := v.Validate(context.Background(), tokenV2)
	require.NoError(t, err, "aud-v2 must be accepted after hot-reload")
	assert.Equal(t, "owner/repo", claims.Repository)
}

// TestGenKeyFunc_ECKey_MissingCoords ensures an EC key without x/y/crv returns
// an error rather than constructing a key with zero coordinates.
func TestGenKeyFunc_ECKey_MissingCoords(t *testing.T) {
	v := staticValidator(&config.Config{}, nil)

	jwks := &types.JWKS{Keys: []types.JSONWebKey{{
		KeyID:   "ec-kid",
		KeyType: "EC",
		Crv:     "P-256",
		// X and Y intentionally absent
	}}}

	keyFunc := v.GenKeyFunc(jwks)
	token := &jwt.Token{Header: map[string]any{"kid": "ec-kid"}}

	_, err := keyFunc(token)
	require.Error(t, err)
	assert.False(t, errors.Is(err, validator.ErrKeyNotFound))
}

// gatedJWKSTransport serves discovery at once and blocks the JWKS fetch until gate closes or the request is cancelled.
type gatedJWKSTransport struct {
	hits atomic.Int32
	gate chan struct{}
	jwks []byte
}

func (g *gatedJWKSTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	var body []byte
	switch req.URL.Path {
	case "/.well-known/openid-configuration":
		body = fmt.Appendf(nil, `{"issuer":"http://%s","jwks_uri":"http://%s/jwks"}`, req.URL.Host, req.URL.Host)
	case "/jwks":
		g.hits.Add(1)
		select {
		case <-g.gate:
		case <-req.Context().Done():
			return nil, req.Context().Err()
		}
		body = g.jwks
	default:
		return &http.Response{StatusCode: http.StatusNotFound, Body: http.NoBody, Header: http.Header{}}, nil
	}
	return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(bytes.NewReader(body)), Header: http.Header{}}, nil
}

// rotatingJWKSTransport answers the first JWKS fetch with before once gate closes, and later ones with after, or a 503 if after is nil.
type rotatingJWKSTransport struct {
	hits          atomic.Int32
	gate          chan struct{}
	before, after []byte
}

func (r *rotatingJWKSTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	body := r.after
	if req.URL.Path != "/jwks" {
		body = fmt.Appendf(nil, `{"issuer":"http://%s","jwks_uri":"http://%s/jwks"}`, req.URL.Host, req.URL.Host)
	} else if r.hits.Add(1) == 1 {
		<-r.gate
		body = r.before
	} else if r.after == nil {
		return &http.Response{StatusCode: http.StatusServiceUnavailable, Body: http.NoBody, Header: http.Header{}}, nil
	}
	return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(bytes.NewReader(body)), Header: http.Header{}}, nil
}

func TestFetchJWKS_InitiatorCancellationDoesNotAbortSharedFetch(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	body, err := json.Marshal(&types.JWKS{Keys: []types.JSONWebKey{jwkFromKey("k1", &key.PublicKey)}})
	require.NoError(t, err)

	synctest.Test(t, func(t *testing.T) {
		const issuer = "http://127.0.0.1"
		rt := &gatedJWKSTransport{gate: make(chan struct{}), jwks: body}
		cfg := githubIssuer(issuer, "aud")
		require.NoError(t, cfg.Validate())
		v := validator.NewTokenValidator(config.NewStaticProvider(cfg), cache.NewMemoryCache(),
			validator.WithHTTPClient(&http.Client{Transport: rt}))

		initCtx, initCancel := context.WithCancel(context.Background())
		var wg sync.WaitGroup
		wg.Go(func() { _, _ = v.FetchJWKS(initCtx, issuer) })
		synctest.Wait()
		initCancel()
		synctest.Wait()

		const n = 5
		jwks := make([]*types.JWKS, n)
		errs := make([]error, n)
		for i := range n {
			wg.Go(func() { jwks[i], errs[i] = v.FetchJWKS(context.Background(), issuer) })
		}
		synctest.Wait()
		close(rt.gate)
		wg.Wait()

		for i := range n {
			require.NoError(t, errs[i], "a waiter with a live ctx must not see the initiator's cancellation")
			require.NotNil(t, jwks[i])
			assert.Len(t, jwks[i].Keys, 1)
		}
		assert.Equal(t, int32(1), rt.hits.Load(), "N+1 concurrent callers must share one upstream JWKS fetch")
	})
}

// hangingServer accepts requests and never answers until the test ends.
func hangingServer(t *testing.T) *httptest.Server {
	t.Helper()
	done := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		<-done
	}))
	t.Cleanup(func() {
		close(done)
		srv.Close()
	})
	return srv
}

func TestWarmPrefetch_HungIssuersReturnNearContextDeadline(t *testing.T) {
	const deadline = 300 * time.Millisecond
	tests := []struct {
		name    string
		issuers int
	}{
		{"one hung issuer", 1},
		{"three hung issuers fetched concurrently", 3},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := githubIssuer(hangingServer(t).URL, "aud")
			for i := 1; i < tt.issuers; i++ {
				cfg.Issuers = append(cfg.Issuers, githubIssuer(hangingServer(t).URL, "aud").Issuers[0])
			}
			require.NoError(t, cfg.Validate())
			v := staticValidator(cfg, cache.NewMemoryCache())

			ctx, cancel := context.WithTimeout(context.Background(), deadline)
			defer cancel()
			start := time.Now()
			v.WarmPrefetch(ctx)
			assert.Less(t, time.Since(start), deadline+time.Second, "WarmPrefetch must honor ctx, not the 5s client timeout")
		})
	}
}

func TestValidate_HungJWKSHonorsCallerContext(t *testing.T) {
	srv := hangingServer(t)
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	cfg := githubIssuer(srv.URL, "aud")
	require.NoError(t, cfg.Validate())
	v := staticValidator(cfg, cache.NewMemoryCache())

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err = v.Validate(ctx, signToken(t, key, "k1", srv.URL, "aud"))
	require.ErrorIs(t, err, context.DeadlineExceeded)
	require.ErrorIs(t, err, validator.ErrJWKSUnavailable)
	assert.Less(t, time.Since(start), time.Second)
}

func TestFetchJWKS_AlreadyCancelledContextStartsNoFetch(t *testing.T) {
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	t.Cleanup(srv.Close)
	cfg := githubIssuer(srv.URL, "aud")
	require.NoError(t, cfg.Validate())
	v := staticValidator(cfg, cache.NewMemoryCache())

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := v.FetchJWKS(ctx, srv.URL)
	require.ErrorIs(t, err, context.Canceled)
	require.NotErrorIs(t, err, validator.ErrJWKSUnavailable)
	assert.Zero(t, hits.Load())
}

func TestValidate_FailedJWKSFetchIsNotRetriedWithinWindow(t *testing.T) {
	var jwksHits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]string{"issuer": "http://" + r.Host, "jwks_uri": "http://" + r.Host + "/jwks"})
		case "/jwks":
			jwksHits.Add(1)
			w.WriteHeader(http.StatusInternalServerError)
		}
	}))
	t.Cleanup(srv.Close)

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	cfg := githubIssuer(srv.URL, "aud")
	require.NoError(t, cfg.Validate())
	v, advance := clockedValidator(cfg, cache.NewMemoryCache())
	token := signToken(t, key, "k1", srv.URL, "aud")

	for range 2 {
		_, err = v.Validate(context.Background(), token)
		require.Error(t, err)
	}
	assert.EqualValues(t, 1, jwksHits.Load())

	advance(6 * time.Second)
	_, err = v.Validate(context.Background(), token)
	require.Error(t, err)
	assert.EqualValues(t, 2, jwksHits.Load(), "retries after the 5s window")
}

func TestWarmPrefetch_FailureDoesNotSuppressTheFirstRequestsFetch(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	keySet, err := json.Marshal(types.JWKS{Keys: []types.JSONWebKey{jwkFromKey("k1", &key.PublicKey)}})
	require.NoError(t, err)
	var healthy atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case !healthy.Load():
			w.WriteHeader(http.StatusServiceUnavailable)
		case r.URL.Path == "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]string{"issuer": "http://" + r.Host, "jwks_uri": "http://" + r.Host + "/jwks"})
		default:
			_, _ = w.Write(keySet)
		}
	}))
	t.Cleanup(srv.Close)

	cfg := githubIssuer(srv.URL, "aud")
	require.NoError(t, cfg.Validate())
	v, _ := clockedValidator(cfg, cache.NewMemoryCache())

	v.WarmPrefetch(context.Background())
	healthy.Store(true)
	_, err = v.Validate(context.Background(), signToken(t, key, "k1", srv.URL, "aud"))
	require.NoError(t, err)
}

func TestRefetch_ExpiredRequestDoesNotSpendTheSlot(t *testing.T) {
	newKey, oldSet, newBody := rotationFixture(t)
	const issuer = "http://127.0.0.1"
	rt := &gatedJWKSTransport{gate: make(chan struct{}), jwks: newBody}
	close(rt.gate)
	cfg := githubIssuer(issuer, "aud")
	require.NoError(t, cfg.Validate())
	c := cache.NewMemoryCache()
	c.Set(context.Background(), issuer, oldSet, time.Hour)
	v := validator.NewTokenValidator(config.NewStaticProvider(cfg), c, validator.WithHTTPClient(&http.Client{Transport: rt}))
	token := signToken(t, newKey, "k-new", issuer, "aud")

	expired, cancel := context.WithDeadline(context.Background(), time.Unix(1, 0))
	defer cancel()
	_, err := v.Validate(expired, token)
	require.ErrorIs(t, err, validator.ErrJWKSUnavailable)

	_, err = v.Validate(context.Background(), token)
	require.NoError(t, err)
}
