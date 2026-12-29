package validator

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/boogy/aws-oidc-warden/internal/config"
	"github.com/boogy/aws-oidc-warden/internal/utils/clocktest"
	"github.com/golang-jwt/jwt/v5"
)

func newTestKeyPEM(t *testing.T) (*ecdsa.PrivateKey, []byte) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return priv, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
}

func newGatedALB(body []byte) (*ALBExtractor, *gatedRoundTripper) {
	rt := &gatedRoundTripper{gate: make(chan struct{}), body: body}
	return NewALBExtractor(config.NewStaticProvider(&config.Config{}),
		WithALBKeyEndpoint("http://keys.test/%s"), WithALBHTTPClient(&http.Client{Transport: rt})), rt
}

func TestALBKeyFetchMemoizesFailures(t *testing.T) {
	_, pubPEM := newTestKeyPEM(t)

	var hits atomic.Int32
	var serveKey atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		if !serveKey.Load() {
			http.NotFound(w, nil)
			return
		}
		_, _ = w.Write(pubPEM)
	}))
	defer srv.Close()

	now := time.Unix(1_700_000_000, 0)
	a := NewALBExtractor(config.NewStaticProvider(&config.Config{}),
		WithALBKeyEndpoint(srv.URL+"/%s"), WithALBHTTPClient(srv.Client()))
	a.keyCache.now = func() time.Time { return now }
	ctx := context.Background()

	for range 20 {
		if _, err := a.fetchPublicKey(ctx, "us-east-1", "unknown-kid"); err == nil {
			t.Fatal("fetch of an unknown kid succeeded")
		}
	}
	if got := hits.Load(); got != 1 {
		t.Fatalf("20 lookups of one failing kid made %d fetches, want 1", got)
	}

	serveKey.Store(true)
	now = now.Add(albKeyFailureTTL - time.Millisecond)
	if _, err := a.fetchPublicKey(ctx, "us-east-1", "unknown-kid"); err == nil {
		t.Fatal("memoized failure not returned before its TTL")
	}

	now = now.Add(time.Millisecond)
	if _, err := a.fetchPublicKey(ctx, "us-east-1", "unknown-kid"); err != nil {
		t.Fatalf("fetch after failure TTL: %v", err)
	}
	if got := hits.Load(); got != 2 {
		t.Fatalf("fetches = %d, want 2 (one refetch after the failure TTL)", got)
	}
}

func TestALBKeyFetchOutageIsUnavailable(t *testing.T) {
	cases := []struct {
		name        string
		status      int
		down        bool
		unavailable bool
	}{
		{"5xx", http.StatusServiceUnavailable, false, true},
		{"429", http.StatusTooManyRequests, false, true},
		{"transport error", 0, true, true},
		{"404 is a token failure", http.StatusNotFound, false, false},
		{"403 is a token failure", http.StatusForbidden, false, false},
		{"other 4xx is a token failure", http.StatusBadRequest, false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(tc.status)
			}))
			url := srv.URL
			if tc.down {
				srv.Close()
			} else {
				defer srv.Close()
			}
			a := NewALBExtractor(config.NewStaticProvider(&config.Config{}),
				WithALBKeyEndpoint(url+"/%s"), WithALBHTTPClient(&http.Client{Timeout: time.Second}))
			var logs bytes.Buffer
			prev := slog.Default()
			slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, nil)))
			t.Cleanup(func() { slog.SetDefault(prev) })
			_, err := a.fetchPublicKey(context.Background(), "us-east-1", "kid")
			if err == nil {
				t.Fatal("fetch succeeded")
			}
			if got := strings.Contains(logs.String(), `"eventType":"jwks.alb_key.failure"`); got != tc.unavailable {
				t.Fatalf("jwks.alb_key.failure logged = %v, want %v: %s", got, tc.unavailable, logs.String())
			}
			if got := errors.Is(err, ErrJWKSUnavailable); got != tc.unavailable {
				t.Fatalf("errors.Is(err, ErrJWKSUnavailable) = %v, want %v (err: %v)", got, tc.unavailable, err)
			}
		})
	}
}

func TestALBKeyFailureMemoAtCapKeepsOthersWhenKidRefails(t *testing.T) {
	var c albKeyCache
	now := time.Unix(1_700_000_000, 0)
	c.now = func() time.Time { return now }
	errBad := errors.New("bad kid")
	for i := range maxALBKeyCacheEntries {
		c.fail(fmt.Sprintf("kid-%d", i), errBad)
	}
	c.fail("kid-0", errBad)
	if err := c.failed("kid-1"); err == nil {
		t.Fatal("re-failing a memoized kid at the cap wiped the other memos")
	}
	c.fail("kid-new", errBad)
	if err := c.failed("kid-1"); err != nil {
		t.Fatal("a new kid at the cap did not reset the memo")
	}
}

func TestALBKeyFetchRateLimitedAcrossKids(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		http.NotFound(w, r)
	}))
	defer srv.Close()

	now := time.Unix(1_700_000_000, 0)
	a := NewALBExtractor(config.NewStaticProvider(&config.Config{}),
		WithALBKeyEndpoint(srv.URL+"/%s"), WithALBHTTPClient(srv.Client()))
	a.keyCache.now = func() time.Time { return now }
	ctx := context.Background()

	for i := range albKeyFetchBurst {
		if _, err := a.fetchPublicKey(ctx, "us-east-1", fmt.Sprintf("kid-%d", i)); errors.Is(err, errALBKeyFetchLimited) {
			t.Fatalf("fetch %d within the burst was rate limited", i)
		}
	}
	if _, err := a.fetchPublicKey(ctx, "us-east-1", "kid-over"); !errors.Is(err, errALBKeyFetchLimited) {
		t.Fatalf("fetch past the burst: err = %v, want errALBKeyFetchLimited", err)
	}
	if got := hits.Load(); got != albKeyFetchBurst {
		t.Fatalf("fetches = %d, want %d", got, albKeyFetchBurst)
	}

	now = now.Add(albKeyFetchInterval)
	if _, err := a.fetchPublicKey(ctx, "us-east-1", "kid-over"); errors.Is(err, errALBKeyFetchLimited) {
		t.Fatal("a rate-limited kid was memoized instead of fetched once a token refilled")
	}
	if got := hits.Load(); got != albKeyFetchBurst+1 {
		t.Fatalf("fetches = %d, want %d", got, albKeyFetchBurst+1)
	}
}

func TestALBKeyFetchKnownKidRefreshDespiteDrainedBudget(t *testing.T) {
	tests := []struct {
		name         string
		verified     bool
		advance      time.Duration
		refetchCode  int
		wantDownload bool
		wantErr      error
	}{
		{"verified expired key refetched outside the drained budget", true, albKeyCacheTTL + time.Second, http.StatusOK, true, nil},
		{"verified key idle past the stale window refetched", true, albKeyCacheTTL + albKeyStaleTTL + time.Second, http.StatusOK, true, nil},
		{"verified expired key served on a transient refetch failure", true, albKeyCacheTTL + time.Second, http.StatusServiceUnavailable, true, nil},
		{"verified key the endpoint 404s denied", true, albKeyCacheTTL + time.Second, http.StatusNotFound, true, errALBKeyNotServed},
		{"verified key the endpoint 403s denied", true, albKeyCacheTTL + time.Second, http.StatusForbidden, true, errALBKeyNotServed},
		{"unverified expired key served stale without a download", false, albKeyCacheTTL + time.Second, http.StatusOK, false, nil},
		{"unverified key past the stale window rate-limited", false, albKeyCacheTTL + albKeyStaleTTL + time.Second, http.StatusOK, false, errALBKeyFetchLimited},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, pubPEM := newTestKeyPEM(t)
			var hits atomic.Int32
			var code atomic.Int32
			code.Store(http.StatusOK)
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				hits.Add(1)
				if r.URL.Path != "/real" {
					http.NotFound(w, r)
					return
				}
				if c := int(code.Load()); c != http.StatusOK {
					w.WriteHeader(c)
					return
				}
				_, _ = w.Write(pubPEM)
			}))
			defer srv.Close()

			now := time.Unix(1_700_000_000, 0)
			a := NewALBExtractor(config.NewStaticProvider(&config.Config{}),
				WithALBKeyEndpoint(srv.URL+"/%s"), WithALBHTTPClient(srv.Client()))
			a.keyCache.now = func() time.Time { return now }
			ctx := context.Background()

			want, err := a.fetchPublicKey(ctx, "us-east-1", "real")
			if err != nil {
				t.Fatalf("first fetch of the real kid: %v", err)
			}
			if tt.verified {
				a.keyCache.verify("real", want)
			}
			now = now.Add(tt.advance)
			for i := range albKeyFetchBurst {
				_, _ = a.fetchPublicKey(ctx, "us-east-1", fmt.Sprintf("forged-%d", i))
			}
			code.Store(int32(tt.refetchCode))
			before := hits.Load()

			got, err := a.fetchPublicKey(ctx, "us-east-1", "real")
			if downloaded := hits.Load() != before; downloaded != tt.wantDownload {
				t.Fatalf("downloaded = %v, want %v", downloaded, tt.wantDownload)
			}
			if tt.wantErr != nil {
				if !errors.Is(err, tt.wantErr) {
					t.Fatalf("err = %v, want %v", err, tt.wantErr)
				}
				if _, err := a.fetchPublicKey(ctx, "us-east-1", "real"); !errors.Is(err, tt.wantErr) {
					t.Fatalf("second lookup err = %v, want %v", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("real kid denied while forged kids drained the fetch budget: %v", err)
			}
			if !got.Equal(want) {
				t.Fatal("lookup returned a different key")
			}
			before = hits.Load()
			if _, err := a.fetchPublicKey(ctx, "us-east-1", "real"); err != nil {
				t.Fatalf("second lookup denied: %v", err)
			}
			if hits.Load() != before {
				t.Fatal("second lookup downloaded the key again")
			}
		})
	}
}

func TestALBKeyCacheAtCapPrunesExpiredBeforeClearing(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	errBad := errors.New("bad kid")
	addKey := func(c *albKeyCache, kid string) { c.set(kid, &priv.PublicKey) }
	keyFresh := func(c *albKeyCache, kid string) bool { _, ok := c.get(kid); return ok }
	addFail := func(c *albKeyCache, kid string) { c.fail(kid, errBad) }
	failFresh := func(c *albKeyCache, kid string) bool { return c.failed(kid) != nil }
	tests := []struct {
		name         string
		advance      time.Duration
		add          func(c *albKeyCache, kid string)
		fresh        func(c *albKeyCache, kid string) bool
		wantLiveKept bool
	}{
		{"keys past expiry", albKeyCacheTTL + time.Nanosecond, addKey, keyFresh, true},
		{"keys at expiry instant still served", albKeyCacheTTL, addKey, keyFresh, false},
		{"failures past expiry", albKeyFailureTTL + time.Nanosecond, addFail, failFresh, true},
		{"failures at expiry instant", albKeyFailureTTL, addFail, failFresh, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var c albKeyCache
			now := time.Unix(1_700_000_000, 0)
			c.now = func() time.Time { return now }
			for i := range maxALBKeyCacheEntries - 1 {
				tt.add(&c, fmt.Sprintf("old-%d", i))
			}
			now = now.Add(tt.advance)
			tt.add(&c, "live")
			tt.add(&c, "new")
			if got := tt.fresh(&c, "live"); got != tt.wantLiveKept {
				t.Fatalf("live entry kept = %v, want %v (prune must drop only entries past their fresh TTL)", got, tt.wantLiveKept)
			}
			if !tt.fresh(&c, "new") {
				t.Fatal("the new kid was not stored")
			}
		})
	}
}

type gatedRoundTripper struct {
	hits atomic.Int32
	gate chan struct{}
	body []byte
}

func (g *gatedRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	g.hits.Add(1)
	select {
	case <-g.gate:
	case <-req.Context().Done():
		return nil, req.Context().Err()
	}
	return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(bytes.NewReader(g.body)), Header: http.Header{}}, nil
}

func TestALBKeyFetchConcurrentLookupsShareOneFetch(t *testing.T) {
	priv, body := newTestKeyPEM(t)

	synctest.Test(t, func(t *testing.T) {
		a, rt := newGatedALB(body)

		const n = 8
		var wg sync.WaitGroup
		keys := make([]*ecdsa.PublicKey, n)
		errs := make([]error, n)
		for i := range n {
			wg.Go(func() {
				keys[i], errs[i] = a.fetchPublicKey(context.Background(), "us-east-1", "kid-1")
			})
		}
		synctest.Wait()
		close(rt.gate)
		wg.Wait()
		for i := range n {
			if errs[i] != nil || keys[i] == nil || !keys[i].Equal(&priv.PublicKey) {
				t.Fatalf("caller %d: key %v, err %v", i, keys[i], errs[i])
			}
		}
		if got := rt.hits.Load(); got != 1 {
			t.Fatalf("%d concurrent lookups of one kid made %d fetches, want 1", n, got)
		}
	})
}

func TestALBKeyFetchCallerDeadlineIsUnavailable(t *testing.T) {
	_, body := newTestKeyPEM(t)

	synctest.Test(t, func(t *testing.T) {
		a, rt := newGatedALB(body)
		defer close(rt.gate)
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if _, err := a.fetchPublicKey(ctx, "us-east-1", "kid-1"); !errors.Is(err, ErrJWKSUnavailable) {
			t.Fatalf("err %v, want ErrJWKSUnavailable", err)
		}
	})
}

func TestALBKeyFetchCallerCancelDoesNotFailSharedFetch(t *testing.T) {
	priv, body := newTestKeyPEM(t)

	synctest.Test(t, func(t *testing.T) {
		a, rt := newGatedALB(body)
		release := sync.OnceFunc(func() { close(rt.gate) })
		defer release()

		ctx, cancel := context.WithCancel(context.Background())
		var errA, errB error
		var keyB *ecdsa.PublicKey
		var wg sync.WaitGroup
		wg.Go(func() { _, errA = a.fetchPublicKey(ctx, "us-east-1", "kid-1") })
		synctest.Wait()
		wg.Go(func() { keyB, errB = a.fetchPublicKey(context.Background(), "us-east-1", "kid-1") })
		synctest.Wait()
		cancel()
		synctest.Wait()
		if err := a.keyCache.failed("kid-1"); err != nil {
			t.Fatalf("failure memoized after a caller cancelled: %v", err)
		}
		var keyC *ecdsa.PublicKey
		var errC error
		wg.Go(func() { keyC, errC = a.fetchPublicKey(context.Background(), "us-east-1", "kid-1") })
		synctest.Wait()
		release()
		wg.Wait()

		if !errors.Is(errA, context.Canceled) {
			t.Fatalf("cancelled caller: err %v, want context.Canceled", errA)
		}
		if errB != nil || keyB == nil || !keyB.Equal(&priv.PublicKey) {
			t.Fatalf("sharing caller: key %v, err %v", keyB, errB)
		}
		if errC != nil || keyC == nil || !keyC.Equal(&priv.PublicKey) {
			t.Fatalf("caller joining after the cancel: key %v, err %v", keyC, errC)
		}
		if got := rt.hits.Load(); got != 1 {
			t.Fatalf("fetches = %d, want 1", got)
		}
	})
}

func TestALBExtractMarksKidVerifiedOnlyOnValidSignature(t *testing.T) {
	const signer = "arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/test/abc"
	tests := []struct {
		name         string
		forged       bool
		wantVerified bool
	}{
		{"valid signature marks the kid verified", false, true},
		{"signature from another key leaves the kid unverified", true, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			priv, pubPEM := newTestKeyPEM(t)
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(pubPEM) }))
			defer srv.Close()
			leeway := 30 * time.Second
			cfg := &config.Config{
				Issuers: []config.IssuerConfig{{Issuer: "https://token.actions.githubusercontent.com", Provider: "github",
					Audiences: []string{"sts.amazonaws.com"}, RequiredClaims: []string{"repository"}}},
				RoleSessionName: "test",
				JWTLeeway:       &leeway,
				JWTValidation:   config.JWTValidation{ALBExpectedSigner: signer},
			}
			a := NewALBExtractor(config.NewStaticProvider(cfg), WithALBKeyEndpoint(srv.URL+"/%s"), WithALBHTTPClient(srv.Client()))

			signKey := priv
			if tt.forged {
				signKey, _ = newTestKeyPEM(t)
			}
			tok := jwt.NewWithClaims(jwt.SigningMethodES256, jwt.MapClaims{
				"iss": "https://token.actions.githubusercontent.com", "sub": "repo:org/repo:ref:refs/heads/main",
				"aud": "sts.amazonaws.com", "exp": time.Now().Add(time.Hour).Unix(), "iat": time.Now().Unix(),
				"repository": "org/repo",
			})
			tok.Header["kid"] = "real"
			tok.Header["signer"] = signer
			mc := tok.Claims.(jwt.MapClaims)
			tok.Header["iss"], tok.Header["client"], tok.Header["exp"] = mc["iss"], mc["aud"], mc["exp"]
			signed, err := tok.SignedString(signKey)
			if err != nil {
				t.Fatal(err)
			}
			_, err = a.Extract(context.Background(), ExtractionInput{ALBOIDCData: signed, AWSRegion: "us-east-1"})
			if (err == nil) != tt.wantVerified {
				t.Fatalf("Extract err = %v", err)
			}
			if got := a.keyCache.isVerified("real"); got != tt.wantVerified {
				t.Fatalf("verified = %v, want %v", got, tt.wantVerified)
			}
		})
	}
}

func TestALBKeyCacheVerifiedKidSurvivesCapAndRefresh(t *testing.T) {
	priv, _ := newTestKeyPEM(t)
	other, _ := newTestKeyPEM(t)
	tests := []struct {
		name         string
		advance      time.Duration
		refreshKey   *ecdsa.PublicKey
		wantVerified bool
	}{
		{"verified kid kept when unverified kids fill the cap", 0, nil, true},
		{"expired verified kid kept when unverified kids fill the cap", albKeyCacheTTL + albKeyStaleTTL + time.Second, nil, true},
		{"refresh with the same key keeps verified", 0, &priv.PublicKey, true},
		{"refresh with a different key drops verified", 0, &other.PublicKey, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var c albKeyCache
			now := time.Unix(1_700_000_000, 0)
			c.now = func() time.Time { return now }
			c.set("real", &priv.PublicKey)
			c.verify("real", &priv.PublicKey)
			now = now.Add(tt.advance)
			if tt.refreshKey != nil {
				c.set("real", tt.refreshKey)
			} else {
				for i := range maxALBKeyCacheEntries {
					c.set(fmt.Sprintf("foreign-%d", i), &other.PublicKey)
				}
			}
			if got := c.isVerified("real"); got != tt.wantVerified {
				t.Fatalf("verified = %v, want %v", got, tt.wantVerified)
			}
		})
	}
}

func TestALBKeyURLByRegion(t *testing.T) {
	a := &ALBExtractor{keyEndpointFmt: defaultALBKeyEndpoint}
	tests := []struct {
		region, want string
		wantErr      bool
	}{
		{region: "us-east-1", want: "https://public-keys.auth.elb.us-east-1.amazonaws.com/k1"},
		{region: "us-gov-west-1", want: "https://s3-us-gov-west-1.amazonaws.com/aws-elb-public-keys-prod-us-gov-west-1/k1"},
		{region: "us-gov-east-1", want: "https://s3-us-gov-east-1.amazonaws.com/aws-elb-public-keys-prod-us-gov-east-1/k1"},
		{region: "cn-north-1", want: "https://aws-elb-public-keys-prod-cn-north-1.s3.cn-north-1.amazonaws.com.cn/k1"},
		{region: "eusc-de-east-1", want: "https://aws-elb-public-keys-prod-eusc-de-east-1.s3.eusc-de-east-1.amazonaws.eu/k1"},
		{region: "", wantErr: true},
		{region: "us-gov-north-9", wantErr: true},
		{region: "evil.com/x", wantErr: true},
		{region: "us-east-1.attacker.com#", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.region, func(t *testing.T) {
			got, err := a.keyURL(tt.region, "k1")
			if tt.wantErr {
				if err == nil {
					t.Fatalf("keyURL(%q) = %q, want error", tt.region, got)
				}
				return
			}
			if err != nil || got != tt.want {
				t.Fatalf("keyURL(%q) = %q, %v; want %q", tt.region, got, err, tt.want)
			}
		})
	}
}

func TestALBKeyExpiresByWallClockWhenMonotonicStops(t *testing.T) {
	priv, _ := newTestKeyPEM(t)
	start := time.Now()
	now := start
	c := albKeyCache{now: func() time.Time { return now }}
	c.set("kid", &priv.PublicKey)

	now = clocktest.ShiftWall(t, start, albKeyCacheTTL+time.Second)
	if key, fresh := c.get("kid"); key == nil || fresh {
		t.Fatalf("key past its TTL: cached = %v, fresh = %v; want stale", key != nil, fresh)
	}
	now = clocktest.ShiftWall(t, start, albKeyCacheTTL+albKeyStaleTTL+time.Second)
	if key, _ := c.get("kid"); key != nil {
		t.Fatal("key served past its stale window")
	}
}

func TestKeyFailureMemosEndByWallClockWhenMonotonicStops(t *testing.T) {
	start := time.Now()
	now := start
	alb := albKeyCache{now: func() time.Time { return now }}
	var jwks jwksState
	fetchErr := errors.New("down")
	alb.fail("kid", fetchErr)
	jwks.recordFailure("issuer", start, fetchErr)

	for _, tc := range []struct {
		name  string
		ttl   time.Duration
		check func() error
	}{
		{"alb key", albKeyFailureTTL, func() error { return alb.failed("kid") }},
		{"jwks", jwksFailureMemoTTL, func() error { return jwks.recentFailure("issuer", now) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			now = clocktest.ShiftWall(t, start, tc.ttl-time.Second)
			if tc.check() == nil {
				t.Fatal("failure forgotten inside its cooldown")
			}
			now = clocktest.ShiftWall(t, start, tc.ttl)
			if err := tc.check(); err != nil {
				t.Fatalf("failure held past its cooldown: %v", err)
			}
		})
	}
}
