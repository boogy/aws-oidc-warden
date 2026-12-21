package validator

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/boogy/aws-oidc-warden/internal/cache"
	"github.com/boogy/aws-oidc-warden/internal/logevent"
	"github.com/boogy/aws-oidc-warden/internal/types"
)

// issuerAttrs returns the issuer attr, plus any extras, shared by every JWKS
// fetch/discovery log line.
func issuerAttrs(issuer string, extra ...slog.Attr) []slog.Attr {
	attrs := make([]slog.Attr, 0, len(extra)+1)
	attrs = append(attrs, slog.String("issuer", issuer))
	return append(attrs, extra...)
}

// jwksCacheKey keys the cache, singleflight and bookkeeping by issuer plus any jwks_uri override.
func jwksCacheKey(spec *issuerSpec) string {
	if spec.cacheKey != "" {
		return spec.cacheKey
	}
	if spec.JWKSURI == "" {
		return spec.Issuer
	}
	sum := sha256.Sum256([]byte(spec.JWKSURI))
	return spec.Issuer + "|jwks_uri=" + hex.EncodeToString(sum[:8])
}

// fetchSuppressed returns the memoized error while spec's JWKS fetch is in its failure cooldown, else nil.
func (t *TokenValidator) fetchSuppressed(ctx context.Context, spec *issuerSpec) error {
	prev := t.jwksState.recentFailure(jwksCacheKey(spec), t.timeNow())
	if prev == nil {
		return nil
	}
	logevent.Debug(ctx, nil, logevent.JWKSFetchSuppressed, "JWKS fetch skipped after a recent failure",
		issuerAttrs(spec.Issuer)...)
	return fmt.Errorf("jwks fetch skipped after recent failure: %w", prev)
}

// fetchJWKS returns the JWKS for spec.Issuer from cache or network; force bypasses the cache (key rotation).
func (t *TokenValidator) fetchJWKS(ctx context.Context, spec *issuerSpec, force bool) (*types.JWKS, error) {
	key := jwksCacheKey(spec)
	if !force {
		if cachedJWKS, found := t.cache.Get(ctx, key); found && cachedJWKS != nil && checkJWKSKeyCount(cachedJWKS) == nil {
			return cachedJWKS, nil
		}
	}

	if err := ctx.Err(); err != nil {
		return nil, deadlineUnavailable(err)
	}
	if err := t.fetchSuppressed(ctx, spec); err != nil {
		return nil, err
	}

	// The shared fetch ignores its initiator's cancellation.
	fetchCtx := context.WithoutCancel(ctx)
	ch := t.sfGroup.DoChan(key, func() (any, error) {
		flight := &jwksFlight{done: make(chan struct{})}
		t.flights.Store(key, flight)
		defer func() {
			t.flights.Delete(key)
			close(flight.done)
		}()
		jwks, err := t.fetchAndCacheJWKS(fetchCtx, spec, force)
		flight.jwks, flight.err = jwks, err
		if err != nil {
			t.jwksState.recordFailure(key, t.timeNow(), err)
			return nil, err
		}
		t.jwksState.clearFailure(key)
		return jwks, nil
	})
	select {
	case r := <-ch:
		if r.Err != nil {
			return nil, r.Err
		}
		return r.Val.(*types.JWKS), nil
	case <-ctx.Done():
		return nil, deadlineUnavailable(ctx.Err())
	}
}

// jwksFlight is a running fetch; jwks and err are readable once done closes.
type jwksFlight struct {
	done chan struct{}
	jwks *types.JWKS
	err  error
}

// joinFetch waits for spec's running fetch and never starts one; both results are nil when none runs.
func (t *TokenValidator) joinFetch(ctx context.Context, spec *issuerSpec) (*types.JWKS, error) {
	v, ok := t.flights.Load(jwksCacheKey(spec))
	if !ok {
		return nil, nil
	}
	flight := v.(*jwksFlight)
	select {
	case <-flight.done:
		return flight.jwks, flight.err
	case <-ctx.Done():
		return nil, deadlineUnavailable(ctx.Err())
	}
}

// deadlineUnavailable marks a request deadline spent waiting on an issuer as ErrJWKSUnavailable.
func deadlineUnavailable(err error) error {
	if errors.Is(err, context.DeadlineExceeded) {
		return fmt.Errorf("%w: %w", ErrJWKSUnavailable, err)
	}
	return err
}

// discoveredURI is a memoized discovery-resolved jwks_uri.
type discoveredURI struct {
	uri      string
	storedAt time.Time
}

// storeJWKS caches jwks under key; a forced refetch skips rewriting a set the cache still holds unchanged, written under half a TTL ago.
func (t *TokenValidator) storeJWKS(ctx context.Context, key string, jwks *types.JWKS, force bool) {
	ttl := cache.GetConfiguredTTL(t.currentConfig())
	now := t.timeNow()
	hash, hashed := hashJWKS(jwks)
	if force && hashed && t.jwksState.writtenRecently(key, hash, now, ttl/2) {
		if cached, ok := t.cache.Get(ctx, key); ok && cached != nil {
			if ch, chOK := hashJWKS(cached); chOK && ch == hash {
				return
			}
		}
	}
	t.cache.Set(ctx, key, jwks, ttl)
	if hashed {
		t.jwksState.recordWrite(key, hash, now)
	}
}

// fetchAndCacheJWKS resolves the JWKS URI, fetches and validates the JWKS, and caches it; runs inside the singleflight group.
func (t *TokenValidator) fetchAndCacheJWKS(ctx context.Context, spec *issuerSpec, force bool) (*types.JWKS, error) {
	jwksURI := spec.JWKSURI
	// Only a discovery-resolved URI (no per-issuer override) is eligible for
	// the "re-discover once on 404" recovery below and gets memoized.
	discoveryDriven := jwksURI == ""
	memoized := false
	if discoveryDriven {
		// Trusted for one cache TTL, including on forced refetches.
		if cached, ok := t.jwksURICache.Load(spec.Issuer); ok &&
			t.timeNow().Sub(cached.(discoveredURI).storedAt) < cache.GetConfiguredTTL(t.currentConfig()) {
			jwksURI = cached.(discoveredURI).uri
			memoized = true
		} else {
			var err error
			jwksURI, err = t.discoverJWKSURI(ctx, spec)
			if err != nil {
				return nil, err
			}
		}
	}

	if err := requireSecureURL(jwksURI, t.allowInsecureIssuers); err != nil {
		return nil, fmt.Errorf("invalid jwks_uri: %w", err)
	}

	jwks, status, err := t.getJWKS(ctx, spec.Issuer, jwksURI)
	if discoveryDriven && status == http.StatusNotFound {
		// The memoized/discovered jwks_uri may be stale; re-discover once and
		// retry before giving up.
		t.jwksURICache.Delete(spec.Issuer)
		if newURI, derr := t.discoverJWKSURI(ctx, spec); derr == nil {
			if serr := requireSecureURL(newURI, t.allowInsecureIssuers); serr == nil {
				jwks, _, err = t.getJWKS(ctx, spec.Issuer, newURI)
				jwksURI = newURI
				memoized = false
			}
		}
	}
	if err != nil {
		return nil, err
	}

	// Only a fresh discovery restarts the memo's age.
	if discoveryDriven && !memoized {
		t.jwksURICache.Store(spec.Issuer, discoveredURI{uri: jwksURI, storedAt: t.timeNow()})
	}

	t.storeJWKS(ctx, jwksCacheKey(spec), jwks, force)
	return jwks, nil
}

// discoverJWKSURI returns the jwks_uri of a discovery document whose issuer equals spec.Issuer.
func (t *TokenValidator) discoverJWKSURI(ctx context.Context, spec *issuerSpec) (string, error) {
	if err := requireSecureURL(spec.Issuer, t.allowInsecureIssuers); err != nil {
		return "", fmt.Errorf("invalid issuer URL: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet,
		strings.TrimSuffix(spec.Issuer, "/")+"/.well-known/openid-configuration", nil)
	if err != nil {
		return "", fmt.Errorf("failed to build discovery request: %w", err)
	}

	resp, err := t.httpc.Do(req)
	if err != nil {
		logevent.Error(ctx, nil, logevent.JWKSDiscoveryFailure, "failed to fetch OIDC configuration",
			issuerAttrs(spec.Issuer, slog.String("error", err.Error()))...)
		return "", fmt.Errorf("%w: failed to fetch OIDC configuration: %w", ErrJWKSUnavailable, err)
	}
	defer func() {
		if err := resp.Body.Close(); err != nil {
			logevent.Error(ctx, nil, logevent.JWKSDiscoveryFailure, "failed to close OIDC configuration response body",
				issuerAttrs(spec.Issuer, slog.String("error", err.Error()))...)
		}
	}()

	if resp.StatusCode != http.StatusOK {
		logevent.Error(ctx, nil, logevent.JWKSDiscoveryFailure, "received non-200 status code fetching OIDC configuration",
			issuerAttrs(spec.Issuer, slog.Int("status", resp.StatusCode))...)
		return "", upstreamStatusErr(fmt.Errorf("received non-200 status code when fetching OIDC configuration: %d", resp.StatusCode), resp.StatusCode)
	}

	var discovery struct {
		Issuer  string `json:"issuer"`
		JwksURI string `json:"jwks_uri"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&discovery); err != nil {
		logevent.Error(ctx, nil, logevent.JWKSDiscoveryFailure, "failed to parse OIDC configuration",
			issuerAttrs(spec.Issuer, slog.String("error", err.Error()))...)
		return "", fmt.Errorf("failed to parse OIDC configuration: %w", err)
	}
	if discovery.Issuer != spec.Issuer {
		return "", fmt.Errorf("discovery document issuer %q does not match configured issuer %q", discovery.Issuer, spec.Issuer)
	}
	return discovery.JwksURI, nil
}

// upstreamStatusErr marks err as ErrJWKSUnavailable when status is 429 or 5xx.
func upstreamStatusErr(err error, status int) error {
	if status == http.StatusTooManyRequests || status >= http.StatusInternalServerError {
		return fmt.Errorf("%w: %w", ErrJWKSUnavailable, err)
	}
	return err
}

// getJWKS fetches and decodes the JWKS at jwksURI, returning the HTTP status for 404 re-discovery.
func (t *TokenValidator) getJWKS(ctx context.Context, issuer, jwksURI string) (*types.JWKS, int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, jwksURI, nil)
	if err != nil {
		return nil, 0, fmt.Errorf("failed to build JWKS request: %w", err)
	}

	resp, err := t.httpc.Do(req)
	if err != nil {
		logevent.Error(ctx, nil, logevent.JWKSFetchFailure, "failed to fetch JWKS",
			issuerAttrs(issuer, slog.String("error", err.Error()))...)
		return nil, 0, fmt.Errorf("%w: failed to fetch JWKS: %w", ErrJWKSUnavailable, err)
	}
	defer func() {
		if err := resp.Body.Close(); err != nil {
			logevent.Error(ctx, nil, logevent.JWKSFetchFailure, "failed to close JWKS response body",
				issuerAttrs(issuer, slog.String("error", err.Error()))...)
		}
	}()

	if resp.StatusCode != http.StatusOK {
		logevent.Error(ctx, nil, logevent.JWKSFetchFailure, "received non-200 status code fetching JWKS",
			issuerAttrs(issuer, slog.Int("status", resp.StatusCode))...)
		return nil, resp.StatusCode, upstreamStatusErr(fmt.Errorf("received non-200 status code when fetching JWKS: %d", resp.StatusCode), resp.StatusCode)
	}

	var jwks types.JWKS
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&jwks); err != nil {
		logevent.Error(ctx, nil, logevent.JWKSFetchFailure, "failed to parse JWKS",
			issuerAttrs(issuer, slog.String("error", err.Error()))...)
		return nil, resp.StatusCode, fmt.Errorf("failed to parse JWKS: %w", err)
	}
	if err := checkJWKSKeyCount(&jwks); err != nil {
		return nil, resp.StatusCode, err
	}
	return &jwks, resp.StatusCode, nil
}

const maxJWKSKeys = 20

// checkJWKSKeyCount rejects a JWKS with no keys or more than maxJWKSKeys.
func checkJWKSKeyCount(jwks *types.JWKS) error {
	if len(jwks.Keys) == 0 {
		return errors.New("jwks contains no keys")
	}
	if len(jwks.Keys) > maxJWKSKeys {
		return fmt.Errorf("jwks contains too many keys (%d > %d)", len(jwks.Keys), maxJWKSKeys)
	}
	return nil
}
