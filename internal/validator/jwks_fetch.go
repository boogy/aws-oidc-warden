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
	"slices"
	"strings"
	"time"

	"github.com/boogy/aws-oidc-warden/internal/cache"
	"github.com/boogy/aws-oidc-warden/internal/logevent"
	"github.com/boogy/aws-oidc-warden/internal/types"
	"github.com/boogy/aws-oidc-warden/internal/utils"
	"golang.org/x/sync/singleflight"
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

	ch, _, err := t.startFetch(ctx, spec, force)
	if err != nil {
		return nil, err
	}
	select {
	case r := <-ch:
		return fetchResult(r)
	case <-ctx.Done():
		return nil, deadlineUnavailable(ctx.Err())
	}
}

// startFetch joins or starts spec's shared network fetch, unless ctx is done or fetches are suppressed; started is readable once the channel delivers.
func (t *TokenValidator) startFetch(ctx context.Context, spec *issuerSpec, force bool) (ch <-chan singleflight.Result, started *bool, err error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, deadlineUnavailable(err)
	}
	if err := t.fetchSuppressed(ctx, spec); err != nil {
		return nil, nil, err
	}

	key := jwksCacheKey(spec)
	// The shared fetch ignores its initiator's cancellation.
	fetchCtx := context.WithoutCancel(ctx)
	started = new(bool)
	return t.sfGroup.DoChan(key, func() (any, error) {
		*started = true
		jwks, err := t.fetchAndCacheJWKS(fetchCtx, spec, force)
		if err != nil {
			t.jwksState.recordFailure(key, t.timeNow(), err)
			return nil, err
		}
		t.jwksState.clearFailure(key)
		return jwks, nil
	}), started, nil
}

func fetchResult(r singleflight.Result) (*types.JWKS, error) {
	if r.Err != nil {
		return nil, r.Err
	}
	return r.Val.(*types.JWKS), nil
}

// jwksFlight is a forced refetch; jwks and err are readable once done closes, and both are set when only the follow-up fetch failed.
type jwksFlight struct {
	done chan struct{}
	jwks *types.JWKS
	err  error
}

// wait returns f's result, or ctx's error if ctx ends first.
func (f *jwksFlight) wait(ctx context.Context) (*types.JWKS, error) {
	select {
	case <-f.done:
		return f.jwks, f.err
	case <-ctx.Done():
		return nil, deadlineUnavailable(ctx.Err())
	}
}

// reserveRefetch registers a forced refetch flight for spec if the limiter allows kid; otherwise it returns the running flight, or nil.
func (t *TokenValidator) reserveRefetch(spec *issuerSpec, kid string, cooldown time.Duration) (flight *jwksFlight, won bool) {
	key := jwksCacheKey(spec)
	t.flightMu.Lock()
	defer t.flightMu.Unlock()
	if !t.refetch.allow(spec.Issuer, kid, cooldown) {
		return t.flights[key], false
	}
	flight = &jwksFlight{done: make(chan struct{})}
	t.flights[key] = flight
	return flight, true
}

// endFlight unregisters flight, bumps refetchGen and publishes the result.
func (t *TokenValidator) endFlight(spec *issuerSpec, flight *jwksFlight, jwks *types.JWKS, err error) {
	key := jwksCacheKey(spec)
	t.flightMu.Lock()
	if t.flights[key] == flight {
		delete(t.flights, key)
	}
	t.refetchGen.Add(1)
	t.flightMu.Unlock()
	flight.jwks, flight.err = jwks, err
	close(flight.done)
}

// forceRefetch runs flight's cache-bypassing fetch for kid; flight ends with the shared fetch's result even if ctx ends first.
func (t *TokenValidator) forceRefetch(ctx context.Context, spec *issuerSpec, kid string, flight *jwksFlight) (*types.JWKS, error) {
	ch, started, err := t.startFetch(ctx, spec, true)
	if err != nil {
		waiterErr := err
		if errors.Is(err, context.Canceled) { // the caller's cancellation, not the waiters'
			waiterErr = fmt.Errorf("%w: refetch abandoned by its caller", ErrJWKSUnavailable)
		}
		t.endFlight(spec, flight, nil, waiterErr)
		return nil, err
	}
	go func() {
		jwks, err := fetchResult(<-ch)
		// A joined fetch may predate kid's publication.
		if err == nil && !*started && !hasKid(jwks, kid) {
			if ch, _, err = t.startFetch(context.WithoutCancel(ctx), spec, true); err == nil {
				var next *types.JWKS
				if next, err = fetchResult(<-ch); err == nil {
					jwks = next
				}
			}
		}
		t.endFlight(spec, flight, jwks, err)
	}()
	return flight.wait(ctx)
}

func hasKid(jwks *types.JWKS, kid string) bool {
	return slices.ContainsFunc(jwks.Keys, func(k types.JSONWebKey) bool { return k.KeyID == kid })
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
	// the "re-discover once" recovery below and gets memoized.
	discoveryDriven := jwksURI == ""
	memoized := false
	if discoveryDriven {
		// Trusted for one cache TTL, including on forced refetches.
		if cached, ok := t.jwksURICache.Load(spec.Issuer); ok &&
			!utils.PastDeadline(t.timeNow(), cached.(discoveredURI).storedAt.Add(cache.GetConfiguredTTL(t.currentConfig()))) {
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
	if memoized && err != nil && (status == 0 || status == http.StatusOK) {
		// The next fetch re-discovers; doing it now would double an outage's wait.
		t.jwksURICache.Delete(spec.Issuer)
	}
	if discoveryDriven && jwksURIGone(status) {
		// The memoized/discovered jwks_uri may be stale; re-discover once and
		// retry before giving up.
		t.jwksURICache.Delete(spec.Issuer)
		if newURI, derr := t.discoverJWKSURI(ctx, spec); derr == nil {
			if serr := requireSecureURL(newURI, t.allowInsecureIssuers); serr == nil {
				jwks, _, err = t.getJWKS(ctx, spec.Issuer, newURI)
				jwksURI = newURI
				memoized = false
			}
		} else if errors.Is(derr, ErrJWKSUnavailable) {
			err = derr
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
	if err := json.NewDecoder(io.LimitReader(upstreamBody{resp.Body}, 1<<20)).Decode(&discovery); err != nil {
		logevent.Error(ctx, nil, logevent.JWKSDiscoveryFailure, "failed to parse OIDC configuration",
			issuerAttrs(spec.Issuer, slog.String("error", err.Error()))...)
		return "", fmt.Errorf("failed to parse OIDC configuration: %w", err)
	}
	if discovery.Issuer != spec.Issuer {
		return "", fmt.Errorf("discovery document issuer %q does not match configured issuer %q", discovery.Issuer, spec.Issuer)
	}
	return discovery.JwksURI, nil
}

// upstreamBody marks an interrupted transfer, but not a clean end, as ErrJWKSUnavailable.
type upstreamBody struct{ io.Reader }

func (b upstreamBody) Read(p []byte) (int, error) {
	n, err := b.Reader.Read(p)
	if err != nil && err != io.EOF {
		err = fmt.Errorf("%w: reading response body: %w", ErrJWKSUnavailable, err)
	}
	return n, err
}

// upstreamStatusErr marks err as ErrJWKSUnavailable when status is 429 or 5xx.
func upstreamStatusErr(err error, status int) error {
	if status == http.StatusTooManyRequests || status >= http.StatusInternalServerError {
		return fmt.Errorf("%w: %w", ErrJWKSUnavailable, err)
	}
	return err
}

// jwksURIGone reports whether status means the JWKS is no longer at its URI; S3 answers 403 for a missing object.
func jwksURIGone(status int) bool {
	return status == http.StatusNotFound || status == http.StatusGone || status == http.StatusForbidden
}

// getJWKS fetches and decodes the JWKS at jwksURI, returning the HTTP status for re-discovery.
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
	if err := json.NewDecoder(io.LimitReader(upstreamBody{resp.Body}, 1<<20)).Decode(&jwks); err != nil {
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
