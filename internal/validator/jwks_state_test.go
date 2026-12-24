package validator

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/iotest"
	"time"

	"github.com/boogy/aws-oidc-warden/internal/cache"
	"github.com/boogy/aws-oidc-warden/internal/config"
	"github.com/boogy/aws-oidc-warden/internal/types"
	"github.com/boogy/aws-oidc-warden/internal/utils/clocktest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const stateTestTTL = time.Minute

// countingCache counts Set calls on top of a real in-memory cache.
type countingCache struct {
	cache.Cache
	sets atomic.Int64
}

func (c *countingCache) Set(ctx context.Context, key string, v *types.JWKS, ttl time.Duration) {
	c.sets.Add(1)
	c.Cache.Set(ctx, key, v, ttl)
}

// jwksTestServer serves discovery and a JWKS whose body and status the test
// controls, counting hits to each endpoint.
type jwksTestServer struct {
	*httptest.Server
	discoveryHits, jwksHits atomic.Int64
	mu                      sync.Mutex
	status                  int
	kid                     string
}

func (s *jwksTestServer) set(status int, kid string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.status, s.kid = status, kid
}

func newJWKSTestServer(t *testing.T) *jwksTestServer {
	t.Helper()
	s := &jwksTestServer{status: http.StatusOK, kid: "k1"}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			s.discoveryHits.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]string{"issuer": s.URL, "jwks_uri": s.URL + "/jwks"})
		case "/jwks":
			s.jwksHits.Add(1)
			s.mu.Lock()
			status, kid := s.status, s.kid
			s.mu.Unlock()
			if status != http.StatusOK {
				w.WriteHeader(status)
				return
			}
			_, _ = fmt.Fprintf(w, `{"keys":[{"kid":%q,"kty":"RSA","n":"AQAB","e":"AQAB"}]}`, kid)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(s.Close)
	return s
}

// clockValidator builds a validator whose clock is the returned *time.Time.
func clockValidator(c cache.Cache) (*TokenValidator, *time.Time) {
	now := time.Now()
	cfg := &config.Config{Cache: &config.Cache{TTL: stateTestTTL}, AllowInsecureIssuers: true}
	return NewTokenValidator(config.NewStaticProvider(cfg), c, WithTimeNow(func() time.Time { return now })), &now
}

func TestJWKSCacheKey(t *testing.T) {
	const iss = "https://issuer.example.com"
	plain := newIssuerSpec(&config.IssuerConfig{Issuer: iss})
	a := newIssuerSpec(&config.IssuerConfig{Issuer: iss, JWKSURI: "https://staging.example.com/jwks"})
	b := newIssuerSpec(&config.IssuerConfig{Issuer: iss, JWKSURI: "https://prod.example.com/jwks"})
	a2 := newIssuerSpec(&config.IssuerConfig{Issuer: iss, JWKSURI: "https://staging.example.com/jwks"})

	assert.Equal(t, iss, jwksCacheKey(plain), "no override keeps the plain issuer key")
	assert.Equal(t, iss, jwksCacheKey(&issuerSpec{Issuer: iss}))
	assert.NotEqual(t, jwksCacheKey(a), jwksCacheKey(b), "specs differing only by override must not share a key")
	assert.NotEqual(t, iss, jwksCacheKey(a))
	assert.Equal(t, jwksCacheKey(a), jwksCacheKey(a2))
	assert.Equal(t, jwksCacheKey(a), jwksCacheKey(&issuerSpec{Issuer: iss, JWKSURI: a.JWKSURI}), "hand-built spec derives the same key")

	key := jwksCacheKey(a)
	require.True(t, strings.HasPrefix(key, iss+"|jwks_uri="))
	assert.Len(t, strings.TrimPrefix(key, iss+"|jwks_uri="), 16)
}

func TestFetchJWKS_OverrideChangeDoesNotReadOtherOverridesCache(t *testing.T) {
	srvA, srvB := newJWKSTestServer(t), newJWKSTestServer(t)
	srvB.set(http.StatusOK, "from-b")
	shared := cache.NewMemoryCache()
	v, _ := clockValidator(shared)
	const iss = "https://issuer.example.com"

	specA := newIssuerSpec(&config.IssuerConfig{Issuer: iss, JWKSURI: srvA.URL + "/jwks"})
	specB := newIssuerSpec(&config.IssuerConfig{Issuer: iss, JWKSURI: srvB.URL + "/jwks"})
	got, err := v.fetchJWKS(context.Background(), specA, false)
	require.NoError(t, err)
	assert.Equal(t, "k1", got.Keys[0].KeyID)
	_, planted := shared.Get(context.Background(), iss)
	assert.False(t, planted, "an override-sourced set must not land under the plain issuer key")

	got, err = v.fetchJWKS(context.Background(), specB, false)
	require.NoError(t, err)
	assert.Equal(t, "from-b", got.Keys[0].KeyID, "a changed override must fetch, not serve the old override's cache")
	assert.EqualValues(t, 1, srvB.jwksHits.Load())
}

func TestFetchJWKS_FailureMemo(t *testing.T) {
	for _, force := range []bool{false, true} {
		t.Run(fmt.Sprintf("force=%v", force), func(t *testing.T) {
			srv := newJWKSTestServer(t)
			srv.set(http.StatusInternalServerError, "")
			v, now := clockValidator(cache.NewMemoryCache())
			spec := newIssuerSpec(&config.IssuerConfig{Issuer: srv.URL})
			ctx := context.Background()

			_, err := v.fetchJWKS(ctx, spec, force)
			require.Error(t, err)
			require.EqualValues(t, 1, srv.jwksHits.Load())

			*now = now.Add(jwksFailureMemoTTL - time.Second)
			_, err2 := v.fetchJWKS(ctx, spec, force)
			require.Error(t, err2)
			assert.ErrorContains(t, err2, "skipped after recent failure")
			assert.ErrorContains(t, err2, "500", "wrapped error keeps the original cause")
			assert.EqualValues(t, 1, srv.jwksHits.Load(), "a fetch within the window must not reach the server")

			*now = now.Add(2 * time.Second)
			srv.set(http.StatusOK, "k1")
			_, err = v.fetchJWKS(ctx, spec, force)
			require.NoError(t, err)
			assert.EqualValues(t, 2, srv.jwksHits.Load(), "the fetch retries once the window passes")

			// Success clears the memo.
			srv.set(http.StatusInternalServerError, "")
			_, err = v.fetchJWKS(ctx, spec, true)
			require.Error(t, err)
			srv.set(http.StatusOK, "k1")
			*now = now.Add(jwksFailureMemoTTL)
			_, err = v.fetchJWKS(ctx, spec, true)
			require.NoError(t, err)
			_, err = v.fetchJWKS(ctx, spec, true)
			require.NoError(t, err, "a success leaves no failure behind")
		})
	}
}

func TestFetchJWKS_FailureMemoLeavesCachedKeysUnaffected(t *testing.T) {
	srv := newJWKSTestServer(t)
	c := cache.NewMemoryCache()
	v, _ := clockValidator(c)
	spec := newIssuerSpec(&config.IssuerConfig{Issuer: srv.URL})
	ctx := context.Background()

	_, err := v.fetchJWKS(ctx, spec, false)
	require.NoError(t, err)
	srv.set(http.StatusInternalServerError, "")
	_, err = v.fetchJWKS(ctx, spec, true)
	require.Error(t, err)

	got, err := v.fetchJWKS(ctx, spec, false)
	require.NoError(t, err, "a cache hit is served even during the failure window")
	assert.Equal(t, "k1", got.Keys[0].KeyID)
}

func TestFetchJWKS_FailureMemoIsPerCacheKey(t *testing.T) {
	srv := newJWKSTestServer(t)
	srv.set(http.StatusInternalServerError, "")
	other := newJWKSTestServer(t)
	v, _ := clockValidator(cache.NewMemoryCache())
	ctx := context.Background()

	_, err := v.fetchJWKS(ctx, newIssuerSpec(&config.IssuerConfig{Issuer: srv.URL}), false)
	require.Error(t, err)
	_, err = v.fetchJWKS(ctx, newIssuerSpec(&config.IssuerConfig{Issuer: other.URL}), false)
	require.NoError(t, err)
}

func TestFetchJWKS_DiscoveredURIMemoExpiresAfterCacheTTL(t *testing.T) {
	srv := newJWKSTestServer(t)
	v, now := clockValidator(cache.NewMemoryCache())
	spec := newIssuerSpec(&config.IssuerConfig{Issuer: srv.URL})
	ctx := context.Background()

	for range 3 {
		_, err := v.fetchJWKS(ctx, spec, true)
		require.NoError(t, err)
	}
	assert.EqualValues(t, 1, srv.discoveryHits.Load(), "forced refetches reuse the memoized jwks_uri")

	*now = now.Add(stateTestTTL - time.Second)
	_, err := v.fetchJWKS(ctx, spec, true)
	require.NoError(t, err)
	assert.EqualValues(t, 1, srv.discoveryHits.Load())

	*now = now.Add(2 * time.Second)
	_, err = v.fetchJWKS(ctx, spec, true)
	require.NoError(t, err)
	assert.EqualValues(t, 2, srv.discoveryHits.Load(), "discovery re-runs once the memo is older than the cache TTL")
	assert.EqualValues(t, 5, srv.jwksHits.Load())
}

func TestFetchJWKS_ForcedRefetchSkipsUnchangedWrite(t *testing.T) {
	srv := newJWKSTestServer(t)
	cc := &countingCache{Cache: cache.NewMemoryCache()}
	v, now := clockValidator(cc)
	spec := newIssuerSpec(&config.IssuerConfig{Issuer: srv.URL})
	ctx := context.Background()
	fetch := func(force bool) {
		t.Helper()
		_, err := v.fetchJWKS(ctx, spec, force)
		require.NoError(t, err)
	}

	fetch(false)
	require.EqualValues(t, 1, cc.sets.Load(), "a cold fetch always writes")

	fetch(true)
	fetch(true)
	assert.EqualValues(t, 1, cc.sets.Load(), "forced refetches of an unchanged key set skip the write")

	srv.set(http.StatusOK, "k2")
	fetch(true)
	assert.EqualValues(t, 2, cc.sets.Load(), "a changed key set is written")
	got, ok := cc.Get(ctx, srv.URL)
	require.True(t, ok)
	assert.Equal(t, "k2", got.Keys[0].KeyID)

	fetch(true)
	assert.EqualValues(t, 2, cc.sets.Load())

	*now = now.Add(stateTestTTL/2 + time.Second)
	fetch(true)
	assert.EqualValues(t, 3, cc.sets.Load(), "past half the TTL an unchanged set is rewritten to extend its expiry")
	fetch(true)
	assert.EqualValues(t, 3, cc.sets.Load())
}

func TestFetchJWKS_ForcedRefetchRewritesWhenCacheHoldsADifferentSet(t *testing.T) {
	srv := newJWKSTestServer(t)
	cc := &countingCache{Cache: cache.NewMemoryCache()}
	v, _ := clockValidator(cc)
	spec := newIssuerSpec(&config.IssuerConfig{Issuer: srv.URL})
	ctx := context.Background()

	_, err := v.fetchJWKS(ctx, spec, false)
	require.NoError(t, err)
	fresh, ok := cc.Get(ctx, srv.URL)
	require.True(t, ok)
	stale := &types.JWKS{Keys: append([]types.JSONWebKey(nil), fresh.Keys...)}
	stale.Keys[0].KeyID = "stale"
	cc.Cache.Set(ctx, srv.URL, stale, stateTestTTL)

	_, err = v.fetchJWKS(ctx, spec, true)
	require.NoError(t, err)
	assert.EqualValues(t, 2, cc.sets.Load(), "a forced refetch overwrites a cached set that differs from the fetched one")
	got, ok := cc.Get(ctx, srv.URL)
	require.True(t, ok)
	assert.Equal(t, fresh.Keys[0].KeyID, got.Keys[0].KeyID)
}

func TestFetchJWKS_UnchangedWriteStillRepopulatesAnEvictedCache(t *testing.T) {
	srv := newJWKSTestServer(t)
	mem := cache.NewMemoryCache(cache.WithMemoryMaxSize(1))
	cc := &countingCache{Cache: mem}
	v, _ := clockValidator(cc)
	spec := newIssuerSpec(&config.IssuerConfig{Issuer: srv.URL})
	ctx := context.Background()

	_, err := v.fetchJWKS(ctx, spec, false)
	require.NoError(t, err)
	mem.Set(ctx, "evictor", &types.JWKS{Keys: []types.JSONWebKey{{KeyID: "x"}}}, time.Minute) // evicts the entry (size 1)
	before := cc.sets.Load()

	_, err = v.fetchJWKS(ctx, spec, true)
	require.NoError(t, err)
	assert.Equal(t, before+1, cc.sets.Load(), "an entry no longer cached is written even if the hash matches")
}

func TestFetchJWKS_UnchangedWriteReplacesANilCacheHit(t *testing.T) {
	srv := newJWKSTestServer(t)
	mem := cache.NewMemoryCache()
	cc := &countingCache{Cache: mem}
	v, _ := clockValidator(cc)
	spec := newIssuerSpec(&config.IssuerConfig{Issuer: srv.URL})
	ctx := context.Background()

	_, err := v.fetchJWKS(ctx, spec, false)
	require.NoError(t, err)
	mem.Set(ctx, srv.URL, nil, time.Hour)
	before := cc.sets.Load()

	_, err = v.fetchJWKS(ctx, spec, true)
	require.NoError(t, err)
	assert.Equal(t, before+1, cc.sets.Load(), "a nil hit is not a cached key set")
	got, ok := mem.Get(ctx, srv.URL)
	require.True(t, ok)
	require.NotNil(t, got)
}

func TestFetchJWKS_UpstreamFailureIsJWKSUnavailable(t *testing.T) {
	for _, tc := range []struct {
		status      int
		unavailable bool
	}{
		{http.StatusInternalServerError, true},
		{http.StatusServiceUnavailable, true},
		{http.StatusTooManyRequests, true},
		{http.StatusNotFound, false},
		{http.StatusForbidden, false},
	} {
		t.Run(fmt.Sprint(tc.status), func(t *testing.T) {
			srv := newJWKSTestServer(t)
			srv.set(tc.status, "")
			v, _ := clockValidator(cache.NewMemoryCache())
			spec := newIssuerSpec(&config.IssuerConfig{Issuer: srv.URL})
			for _, label := range []string{"fetch", "memoized"} {
				_, err := v.fetchJWKS(context.Background(), spec, false)
				require.Error(t, err, label)
				assert.Equal(t, tc.unavailable, errors.Is(err, ErrJWKSUnavailable), label)
			}
		})
	}
}

func TestFetchJWKS_RediscoveryOutageAfter404IsJWKSUnavailable(t *testing.T) {
	const issuer = "https://issuer.example"
	for _, tt := range []struct {
		name        string
		rediscovery func() (*http.Response, error)
		unavailable bool
	}{
		{"503", func() (*http.Response, error) {
			return &http.Response{StatusCode: http.StatusServiceUnavailable, Body: http.NoBody}, nil
		}, true},
		{"unreachable", func() (*http.Response, error) { return nil, errors.New("connection refused") }, true},
		{"404", func() (*http.Response, error) {
			return &http.Response{StatusCode: http.StatusNotFound, Body: http.NoBody}, nil
		}, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			discoveries := 0
			client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				if r.URL.Path == "/jwks" {
					return &http.Response{StatusCode: http.StatusNotFound, Body: http.NoBody}, nil
				}
				if discoveries++; discoveries > 1 {
					return tt.rediscovery()
				}
				doc := `{"issuer":"` + issuer + `","jwks_uri":"` + issuer + `/jwks"}`
				return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(doc))}, nil
			})}
			v := NewTokenValidator(config.NewStaticProvider(&config.Config{}), cache.NewMemoryCache(), WithHTTPClient(client))
			_, err := v.fetchJWKS(context.Background(), newIssuerSpec(&config.IssuerConfig{Issuer: issuer}), false)
			require.Error(t, err)
			assert.Equal(t, 2, discoveries)
			assert.Equal(t, tt.unavailable, errors.Is(err, ErrJWKSUnavailable), "err: %v", err)
		})
	}
}

func TestFetchJWKS_MovedJWKSURIIsRediscovered(t *testing.T) {
	const (
		issuer = "https://issuer.example"
		jwks   = `{"keys":[{"kty":"RSA","kid":"k1","n":"AQAB","e":"AQAB"}]}`
	)
	for _, tt := range []struct {
		status        int
		wantDiscovery int
	}{
		{http.StatusNotFound, 2},
		{http.StatusGone, 2},
		{http.StatusForbidden, 2},
		{http.StatusUnauthorized, 1},
		{http.StatusServiceUnavailable, 1},
	} {
		t.Run(strconv.Itoa(tt.status), func(t *testing.T) {
			discoveries := 0
			client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				body := jwks
				switch r.URL.Path {
				case "/old":
					return &http.Response{StatusCode: tt.status, Body: http.NoBody}, nil
				case "/new":
				default:
					path := "/old"
					if discoveries++; discoveries > 1 {
						path = "/new"
					}
					body = `{"issuer":"` + issuer + `","jwks_uri":"` + issuer + path + `"}`
				}
				return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body))}, nil
			})}
			v := NewTokenValidator(config.NewStaticProvider(&config.Config{}), cache.NewMemoryCache(), WithHTTPClient(client))
			_, err := v.fetchJWKS(context.Background(), newIssuerSpec(&config.IssuerConfig{Issuer: issuer}), false)
			assert.Equal(t, tt.wantDiscovery == 2, err == nil, "err: %v", err)
			assert.Equal(t, tt.wantDiscovery, discoveries)
		})
	}
}

func TestFetchJWKS_UnreachableMemoizedURIIsRediscoveredNextFetch(t *testing.T) {
	const issuer = "https://issuer.example"
	host, oldDown := "old.example", false
	now := time.Now()
	client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		body := `{"keys":[{"kty":"RSA","kid":"` + r.URL.Host + `","n":"AQAB","e":"AQAB"}]}`
		switch {
		case r.URL.Host == "issuer.example":
			body = `{"issuer":"` + issuer + `","jwks_uri":"https://` + host + `/jwks"}`
		case r.URL.Host == "old.example" && oldDown:
			return nil, errors.New("connection refused")
		}
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body))}, nil
	})}
	v := NewTokenValidator(config.NewStaticProvider(&config.Config{}), cache.NewMemoryCache(), WithHTTPClient(client), WithTimeNow(func() time.Time { return now }))
	spec := newIssuerSpec(&config.IssuerConfig{Issuer: issuer})
	_, err := v.fetchJWKS(context.Background(), spec, true)
	require.NoError(t, err)

	host, oldDown = "new.example", true
	_, err = v.fetchJWKS(context.Background(), spec, true)
	require.ErrorIs(t, err, ErrJWKSUnavailable)

	now = now.Add(time.Minute)
	jwks, err := v.fetchJWKS(context.Background(), spec, true)
	require.NoError(t, err)
	assert.True(t, hasKid(jwks, "new.example"))
}

func TestFetchJWKS_UnusableMemoizedURIIsRediscoveredNextFetch(t *testing.T) {
	const issuer = "https://issuer.example"
	for name, oldBody := range map[string]string{
		"html":          "<html>moved</html>",
		"empty key set": `{"keys":[]}`,
	} {
		t.Run(name, func(t *testing.T) {
			host, moved := "old.example", false
			now := time.Now()
			client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				body := `{"keys":[{"kty":"RSA","kid":"` + r.URL.Host + `","n":"AQAB","e":"AQAB"}]}`
				switch {
				case r.URL.Host == "issuer.example":
					body = `{"issuer":"` + issuer + `","jwks_uri":"https://` + host + `/jwks"}`
				case r.URL.Host == "old.example" && moved:
					body = oldBody
				}
				return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body))}, nil
			})}
			v := NewTokenValidator(config.NewStaticProvider(&config.Config{}), cache.NewMemoryCache(), WithHTTPClient(client), WithTimeNow(func() time.Time { return now }))
			spec := newIssuerSpec(&config.IssuerConfig{Issuer: issuer})
			_, err := v.fetchJWKS(context.Background(), spec, true)
			require.NoError(t, err)

			host, moved = "new.example", true
			_, err = v.fetchJWKS(context.Background(), spec, true)
			require.Error(t, err)

			now = now.Add(time.Minute)
			jwks, err := v.fetchJWKS(context.Background(), spec, true)
			require.NoError(t, err)
			assert.True(t, hasKid(jwks, "new.example"))
		})
	}
}

func TestFetchJWKS_UnreachableIssuerIsJWKSUnavailable(t *testing.T) {
	srv := newJWKSTestServer(t)
	srv.Close()
	v, _ := clockValidator(cache.NewMemoryCache())
	_, err := v.fetchJWKS(context.Background(), newIssuerSpec(&config.IssuerConfig{Issuer: srv.URL}), false)
	require.ErrorIs(t, err, ErrJWKSUnavailable)
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestKeyFetch_InterruptedBodyIsJWKSUnavailable(t *testing.T) {
	const (
		issuer    = "https://issuer.example"
		discovery = `{"issuer":"` + issuer + `","jwks_uri":"` + issuer + `/jwks"}`
		jwks      = `{"keys":[{"kty":"RSA","kid":"k1","n":"AQAB","e":"AQAB"}]}`
	)
	_, pemKey := newTestKeyPEM(t)
	reset := errors.New("connection reset by peer")

	sites := []struct{ name, path, good string }{
		{"discovery", "/.well-known/openid-configuration", discovery},
		{"jwks", "/jwks", jwks},
		{"alb", "/alb/kid", string(pemKey)},
	}
	for _, site := range sites {
		half := site.good[:len(site.good)/2]
		for _, tt := range []struct {
			name        string
			body        io.Reader
			unavailable bool
		}{
			{"reset", io.MultiReader(strings.NewReader(half), iotest.ErrReader(reset)), true},
			{"timeout", io.MultiReader(strings.NewReader(half), iotest.ErrReader(context.DeadlineExceeded)), true},
			{"short of content-length", io.MultiReader(strings.NewReader(half), iotest.ErrReader(io.ErrUnexpectedEOF)), true},
			{"cleanly ended but incomplete", strings.NewReader(half), false},
			{"malformed", strings.NewReader("<html>"), false},
			{"oversized", io.MultiReader(strings.NewReader(`{"pad":"`), strings.NewReader(strings.Repeat("a", 2<<20))), false},
		} {
			t.Run(site.name+"/"+tt.name, func(t *testing.T) {
				hits := 0
				client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
					var body io.Reader = strings.NewReader(discovery)
					if r.URL.Path == site.path {
						hits++
						body = tt.body
					}
					return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(body), Header: http.Header{}}, nil
				})}
				fetch := func() error {
					_, err := NewTokenValidator(config.NewStaticProvider(&config.Config{}), cache.NewMemoryCache(), WithHTTPClient(client)).
						fetchJWKS(context.Background(), newIssuerSpec(&config.IssuerConfig{Issuer: issuer}), false)
					return err
				}
				if site.name == "alb" {
					fetch = func() error {
						_, err := NewALBExtractor(config.NewStaticProvider(&config.Config{}), WithALBKeyEndpoint(issuer+"/alb/%s"), WithALBHTTPClient(client)).
							fetchPublicKey(context.Background(), "us-east-1", "kid")
						return err
					}
				}
				err := fetch()
				require.Error(t, err)
				assert.Equal(t, 1, hits)
				assert.Equal(t, tt.unavailable, errors.Is(err, ErrJWKSUnavailable), "err: %v", err)
			})
		}
	}
}

func TestFetchJWKS_CompleteDocumentSurvivesLaterReset(t *testing.T) {
	const issuer = "https://issuer.example"
	client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		doc := `{"issuer":"` + issuer + `","jwks_uri":"` + issuer + `/jwks"}`
		if r.URL.Path == "/jwks" {
			doc = `{"keys":[{"kty":"RSA","kid":"k1","n":"AQAB","e":"AQAB"}]}`
		}
		body := io.MultiReader(strings.NewReader(doc), iotest.ErrReader(errors.New("connection reset by peer")))
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(body), Header: http.Header{}}, nil
	})}
	v := NewTokenValidator(config.NewStaticProvider(&config.Config{}), cache.NewMemoryCache(), WithHTTPClient(client))
	jwks, err := v.fetchJWKS(context.Background(), newIssuerSpec(&config.IssuerConfig{Issuer: issuer}), false)
	require.NoError(t, err)
	assert.Len(t, jwks.Keys, 1)
}

func TestFetchJWKS_DiscoveredURIMemoExpiresByWallClockWhenMonotonicStops(t *testing.T) {
	srv := newJWKSTestServer(t)
	v, now := clockValidator(cache.NewMemoryCache())
	*now = time.Now()
	spec := newIssuerSpec(&config.IssuerConfig{Issuer: srv.URL})

	_, err := v.fetchJWKS(t.Context(), spec, true)
	require.NoError(t, err)
	*now = clocktest.ShiftWall(t, *now, stateTestTTL+time.Second)
	_, err = v.fetchJWKS(t.Context(), spec, true)
	require.NoError(t, err)
	assert.EqualValues(t, 2, srv.discoveryHits.Load())
}
