package validator

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/boogy/aws-oidc-warden/internal/config"
	"github.com/boogy/aws-oidc-warden/internal/logevent"
	"github.com/boogy/aws-oidc-warden/internal/types"
	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/sync/singleflight"
)

const defaultALBKeyEndpoint = "https://public-keys.auth.elb.%s.amazonaws.com/%s"

// albRegionRe constrains AWS_REGION before it is interpolated into the key
// endpoint URL. AWS_REGION is operator-set (trusted); this is an explicit,
// testable guard rather than a fix for an exploit.
var albRegionRe = regexp.MustCompile(`^[a-z]{2}-[a-z]+-\d+$`)

// albKeyCache is a short-lived in-memory cache for ALB EC public keys and failed lookups, keyed by kid.
type albKeyCache struct {
	mu       sync.RWMutex
	entries  map[string]albKeyCacheEntry
	failures map[string]albKeyFailure
	fetchTAT time.Time
	now      func() time.Time
}

type albKeyFailure struct {
	err       error
	expiresAt time.Time
}

type albKeyCacheEntry struct {
	key       *ecdsa.PublicKey
	expiresAt time.Time
	verified  bool
}

const albKeyCacheTTL = 5 * time.Minute

// albKeyStaleTTL is how long past expiry a key may still be served when its refetch fails transiently.
const albKeyStaleTTL = albKeyCacheTTL

const albKeyFailureTTL = jwksFailureMemoTTL

// maxALBKeyCacheEntries bounds the key and failure maps; a new kid at the cap drops expired (then unverified) entries, then clears that map if still full.
const maxALBKeyCacheEntries = 128

// albKeyFetchInterval and albKeyFetchBurst bound key downloads across all kids, since the kid is unverified.
const (
	albKeyFetchInterval = 2 * time.Second
	albKeyFetchBurst    = 8
)

var (
	errALBKeyFetchLimited = errors.New("ALB public key fetch rate limited")
	errALBKeyNotServed    = errors.New("ALB key endpoint no longer serves this kid")
)

// allowFetch reports whether a key download may start now (GCRA token bucket).
func (c *albKeyCache) allowFetch() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.clock()
	tat := c.fetchTAT
	if tat.Before(now) {
		tat = now
	}
	if tat.Sub(now) > (albKeyFetchBurst-1)*albKeyFetchInterval {
		return false
	}
	c.fetchTAT = tat.Add(albKeyFetchInterval)
	return true
}

func (c *albKeyCache) clock() time.Time {
	if c.now != nil {
		return c.now()
	}
	return time.Now()
}

// get returns the cached key for kid, if not past albKeyStaleTTL, and whether it is still fresh.
func (c *albKeyCache) get(kid string) (*ecdsa.PublicKey, bool) {
	now := c.clock()
	c.mu.RLock()
	defer c.mu.RUnlock()
	e, ok := c.entries[kid]
	if !ok || now.After(e.expiresAt.Add(albKeyStaleTTL)) {
		return nil, false
	}
	return e.key, !now.After(e.expiresAt)
}

func (c *albKeyCache) set(kid string, key *ecdsa.PublicKey) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.entries == nil {
		c.entries = make(map[string]albKeyCacheEntry)
	}
	now := c.clock()
	prev, exists := c.entries[kid]
	if !exists && len(c.entries) >= maxALBKeyCacheEntries {
		maps.DeleteFunc(c.entries, func(_ string, e albKeyCacheEntry) bool { return !e.verified && now.After(e.expiresAt) })
		if len(c.entries) >= maxALBKeyCacheEntries {
			maps.DeleteFunc(c.entries, func(_ string, e albKeyCacheEntry) bool { return !e.verified })
		}
		if len(c.entries) >= maxALBKeyCacheEntries {
			c.entries = make(map[string]albKeyCacheEntry)
		}
	}
	c.entries[kid] = albKeyCacheEntry{key: key, expiresAt: now.Add(albKeyCacheTTL), verified: exists && prev.verified && prev.key.Equal(key)}
	delete(c.failures, kid)
}

// verify marks kid's cached key as having verified a token, if it is still key.
func (c *albKeyCache) verify(kid string, key *ecdsa.PublicKey) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if e, ok := c.entries[kid]; ok && !e.verified && e.key.Equal(key) {
		e.verified = true
		c.entries[kid] = e
	}
}

// isVerified reports whether kid's cached entry, even past albKeyStaleTTL, has verified a token.
func (c *albKeyCache) isVerified(kid string) bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.entries[kid].verified
}

// failed returns the memoized error for kid while it is fresh.
func (c *albKeyCache) failed(kid string) error {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if f, ok := c.failures[kid]; ok && c.clock().Before(f.expiresAt) {
		return f.err
	}
	return nil
}

func (c *albKeyCache) fail(kid string, err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.failures == nil {
		c.failures = make(map[string]albKeyFailure)
	}
	now := c.clock()
	if _, exists := c.failures[kid]; !exists && len(c.failures) >= maxALBKeyCacheEntries {
		maps.DeleteFunc(c.failures, func(_ string, f albKeyFailure) bool { return !now.Before(f.expiresAt) })
		if len(c.failures) >= maxALBKeyCacheEntries {
			c.failures = make(map[string]albKeyFailure)
		}
	}
	c.failures[kid] = albKeyFailure{err: err, expiresAt: now.Add(albKeyFailureTTL)}
	if errors.Is(err, errALBKeyNotServed) {
		delete(c.entries, kid)
	}
}

// ALBExtractor verifies the ALB-signed x-amzn-oidc-data JWT (ES256) and
// extracts GitHub OIDC claims. The JWT header's "signer" field must equal
// alb_expected_signer exactly (prevents cross-ALB injection).
// Re-validates issuer and every other claim self mode checks through the same
// checkAndNormalizeClaims path Validate() uses — ALB signs the token itself,
// so only signature trust differs from self mode.
type ALBExtractor struct {
	provider       *config.Provider
	keyEndpointFmt string // format string for the public key URL
	testEndpoint   bool   // true when keyEndpointFmt uses a single %s (test override)
	httpClient     *http.Client
	keyCache       albKeyCache
	keyFlight      singleflight.Group
}

// ALBOption configures ALBExtractor (functional option pattern).
type ALBOption func(*ALBExtractor)

// WithALBKeyEndpoint overrides the public key URL format (for testing).
// The format string receives one %s: the kid.
func WithALBKeyEndpoint(fmtURL string) ALBOption {
	return func(a *ALBExtractor) { a.keyEndpointFmt = fmtURL }
}

// WithALBHTTPClient overrides the http.Client used to fetch the ALB public
// key (for testing). Production always gets the SSRF-hardened default, which
// blocks loopback; tests dialing an httptest server on 127.0.0.1 must inject
// a client that allows it (e.g. newSecureHTTPClient(true, ...)).
func WithALBHTTPClient(c *http.Client) ALBOption {
	return func(a *ALBExtractor) { a.httpClient = c }
}

// NewALBExtractor creates an ALBExtractor for the delegated "alb" mode's
// single configured issuer. provider is read on every Extract() call, so a
// hot-reloaded audiences/claim_mappings/required_claims/jwt_leeway/
// alb_expected_signer change takes effect without a restart, matching self mode.
func NewALBExtractor(provider *config.Provider, opts ...ALBOption) *ALBExtractor {
	a := &ALBExtractor{
		provider:       provider,
		keyEndpointFmt: defaultALBKeyEndpoint,
		httpClient:     newSecureHTTPClient(false, 5*time.Second),
	}
	for _, o := range opts {
		o(a)
	}
	a.testEndpoint = strings.Count(a.keyEndpointFmt, "%s") == 1
	return a
}

// isValidALBKid rejects kid values that could manipulate the key endpoint URL.
// Only ASCII alphanumeric, hyphen, and underscore are permitted (max 128 chars).
func isValidALBKid(kid string) bool {
	if len(kid) == 0 || len(kid) > 128 {
		return false
	}
	for _, r := range kid {
		if (r < 'A' || r > 'Z') && (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' && r != '_' {
			return false
		}
	}
	return true
}

// Extract verifies the ALB-signed JWT and returns the embedded OIDC claims.
func (a *ALBExtractor) Extract(ctx context.Context, input ExtractionInput) (*types.Claims, error) {
	if input.ALBOIDCData == "" {
		return nil, fmt.Errorf("x-amzn-oidc-data header is absent: request may have bypassed ALB OIDC")
	}

	unverified, _, err := jwt.NewParser().ParseUnverified(input.ALBOIDCData, jwt.MapClaims{})
	if err != nil {
		return nil, fmt.Errorf("failed to parse ALB OIDC JWT: %w", err)
	}

	kid, _ := unverified.Header["kid"].(string)
	// Validate kid before using it in a URL — prevents SSRF via path
	// traversal or URL injection in the key endpoint format string.
	if !isValidALBKid(kid) {
		return nil, fmt.Errorf("ALB JWT kid contains invalid characters: %q", kid)
	}

	cfg := input.configOr(a.provider)
	spec, bounds, err := resolveDelegatedSpec(cfg)
	if err != nil {
		return nil, err
	}

	expectedSigner := cfg.JWTValidation.ALBExpectedSigner
	if expectedSigner == "" {
		return nil, fmt.Errorf("jwt_validation.alb_expected_signer is not set")
	}
	signer, _ := unverified.Header["signer"].(string)
	if signer != expectedSigner {
		return nil, fmt.Errorf("ALB JWT signer mismatch: got %q, want %q", signer, expectedSigner)
	}

	ecKey, err := a.fetchPublicKey(ctx, input.AWSRegion, kid)
	if err != nil {
		return nil, fmt.Errorf("failed to fetch ALB public key: %w", err)
	}

	token, err := jwt.ParseWithClaims(
		input.ALBOIDCData,
		jwt.MapClaims{},
		func(t *jwt.Token) (any, error) { return ecKey, nil },
		jwt.WithValidMethods([]string{"ES256"}),
		jwt.WithExpirationRequired(),
		jwt.WithIssuedAt(),
		jwt.WithLeeway(bounds.leeway),
	)
	if err != nil {
		return nil, fmt.Errorf("ALB OIDC JWT verification failed: %w", err)
	}
	a.keyCache.verify(kid, ecKey)

	mc, ok := token.Claims.(jwt.MapClaims)
	if !ok {
		return nil, fmt.Errorf("unexpected ALB JWT claims type")
	}

	verifiedIssuer, err := mc.GetIssuer()
	if err != nil || verifiedIssuer != spec.Issuer {
		return nil, fmt.Errorf("iss mismatch: got %q, want %q", verifiedIssuer, spec.Issuer)
	}

	return checkAndNormalizeClaims(mc, spec, bounds, time.Now())
}

func (a *ALBExtractor) fetchPublicKey(ctx context.Context, region, kid string) (*ecdsa.PublicKey, error) {
	if key, ok := a.keyCache.get(kid); ok {
		return key, nil
	}

	if !a.testEndpoint {
		if region == "" {
			return nil, fmt.Errorf("AWSRegion is required for ALB public key lookup; set AWS_REGION env var")
		}
		if !albRegionRe.MatchString(region) {
			return nil, fmt.Errorf("AWSRegion %q is not a valid AWS region", region)
		}
	}

	var keyURL string
	if !a.testEndpoint {
		keyURL = fmt.Sprintf(a.keyEndpointFmt, region, kid)
	} else {
		keyURL = fmt.Sprintf(a.keyEndpointFmt, kid)
	}

	// Detached so one caller's cancellation can't fail, or memoize a failure for, the others sharing the flight.
	flightCtx := context.WithoutCancel(ctx)
	ch := a.keyFlight.DoChan(kid, func() (any, error) {
		stale, fresh := a.keyCache.get(kid)
		if fresh {
			return stale, nil
		}
		if err := a.keyCache.failed(kid); err != nil {
			if stale != nil {
				return stale, nil
			}
			return nil, err
		}
		// Only a kid that verified a token under the expected signer refreshes outside the forged-kid budget.
		if !a.keyCache.isVerified(kid) && !a.keyCache.allowFetch() {
			if stale != nil {
				return stale, nil
			}
			logevent.Warn(flightCtx, nil, logevent.JWKSALBKeyRateLimited, "ALB public key download rate-limited; denying token",
				slog.String("kid", kid), slog.String("region", region))
			return nil, errALBKeyFetchLimited
		}
		key, err := a.downloadPublicKey(flightCtx, keyURL, region, kid)
		if err != nil {
			a.keyCache.fail(kid, err)
			if stale != nil && !errors.Is(err, errALBKeyNotServed) {
				logevent.Warn(flightCtx, nil, logevent.JWKSALBKeyFailure, "ALB public key refetch failed; serving cached key",
					slog.String("kid", kid), slog.String("region", region), slog.String("error", err.Error()))
				return stale, nil
			}
			return nil, err
		}
		a.keyCache.set(kid, key)
		return key, nil
	})
	select {
	case res := <-ch:
		if res.Err != nil {
			return nil, res.Err
		}
		return res.Val.(*ecdsa.PublicKey), nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (a *ALBExtractor) downloadPublicKey(ctx context.Context, keyURL, region, kid string) (*ecdsa.PublicKey, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, keyURL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := a.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() {
		if cerr := resp.Body.Close(); cerr != nil {
			logevent.Error(ctx, nil, logevent.JWKSALBKeyFailure, "failed to close ALB key endpoint response body",
				slog.String("kid", kid), slog.String("region", region), slog.String("error", cerr.Error()))
		}
	}()

	if resp.StatusCode != http.StatusOK {
		if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusForbidden {
			return nil, fmt.Errorf("%w: HTTP %d for kid %q", errALBKeyNotServed, resp.StatusCode, kid)
		}
		return nil, fmt.Errorf("ALB key endpoint returned HTTP %d for kid %q", resp.StatusCode, kid)
	}

	pemBytes, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if err != nil {
		return nil, err
	}

	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return nil, fmt.Errorf("failed to decode PEM block from ALB key endpoint")
	}
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("failed to parse ALB public key: %w", err)
	}
	ecKey, ok := pub.(*ecdsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("ALB public key is not an EC key")
	}
	// ES256 requires P-256; other curves cause unexpected behaviour.
	if ecKey.Curve != elliptic.P256() {
		return nil, fmt.Errorf("ALB public key uses unexpected curve %s, expected P-256", ecKey.Curve.Params().Name)
	}
	return ecKey, nil
}
