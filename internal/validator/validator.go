package validator

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/boogy/aws-oidc-warden/internal/cache"
	"github.com/boogy/aws-oidc-warden/internal/config"
	"github.com/boogy/aws-oidc-warden/internal/logevent"
	"github.com/boogy/aws-oidc-warden/internal/types"
	"github.com/boogy/aws-oidc-warden/internal/utils"
	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/sync/singleflight"
)

// defaultMaxTokenBytes applies only when a TokenValidator is built from a
// config that never went through config.Validate() (internal/config.defaultMaxTokenBytes).
const defaultMaxTokenBytes = 8192

var (
	// ErrKeyNotFound is returned when no JWKS key matches the token's kid.
	ErrKeyNotFound = errors.New("key not found")
	// ErrUnknownIssuer is returned when a token's issuer has no registry
	// entry; no JWKS fetch is attempted for an unknown issuer.
	ErrUnknownIssuer = errors.New("unknown issuer")
	// ErrTokenTooLarge is returned when a token exceeds the configured
	// maximum size, before any parsing is attempted.
	ErrTokenTooLarge = errors.New("token exceeds maximum allowed size")
	// ErrInvalidAudience is returned when none of the token's audiences match
	// any of the issuer's configured audiences.
	ErrInvalidAudience = errors.New("token audience not accepted for this issuer")
	// ErrMissingRequiredClaim is returned when a required claim is absent or
	// empty in the verified token.
	ErrMissingRequiredClaim = errors.New("required claim missing or empty")
	// ErrTokenLifetimeExceeded is returned when exp-iat exceeds MaxTokenLifetime.
	ErrTokenLifetimeExceeded = errors.New("token lifetime exceeds maximum allowed")
	// ErrTokenTooOld is returned when now-iat exceeds MaxTokenAge.
	ErrTokenTooOld = errors.New("token age exceeds maximum allowed")
	// ErrJWKSUnavailable marks an issuer discovery or JWKS endpoint that is unreachable, interrupted mid-response or answering 429/5xx.
	ErrJWKSUnavailable = errors.New("issuer signing keys unavailable")
)

// TokenValidatorInterface validates an OIDC token end to end and normalizes it to a canonical subject + raw claims.
type TokenValidatorInterface interface {
	Validate(ctx context.Context, tokenString string) (*types.Claims, error)
}

// issuerSpec is the immutable, per-issuer view of config.IssuerConfig used on
// the request path. Rebuilt, never mutated, whenever the backing config changes.
type issuerSpec struct {
	Issuer, Provider, JWKSURI string
	Audiences                 []string
	ClaimMappings             map[string]string
	RequiredClaims            []string
	cacheKey                  string // jwksCacheKey, precomputed
}

// snapshot is an immutable view of the current trusted issuers, keyed by
// exact issuer string (matches config.Validate's duplicate-issuer check).
type snapshot struct {
	registry map[string]*issuerSpec

	// builtFrom shares the snapshot so registry and config publish atomically.
	builtFrom *config.Config
}

// buildSnapshot projects cfg.Issuers into an issuer-keyed registry.
func buildSnapshot(cfg *config.Config) *snapshot {
	registry := make(map[string]*issuerSpec, len(cfg.Issuers))
	for i := range cfg.Issuers {
		ic := &cfg.Issuers[i]
		registry[ic.Issuer] = newIssuerSpec(ic)
	}
	return &snapshot{registry: registry, builtFrom: cfg}
}

// newIssuerSpec projects one config.IssuerConfig into the immutable request-path issuerSpec.
func newIssuerSpec(ic *config.IssuerConfig) *issuerSpec {
	spec := &issuerSpec{
		Issuer:         ic.Issuer,
		Provider:       ic.Provider,
		JWKSURI:        ic.JWKSURI,
		Audiences:      ic.Audiences,
		ClaimMappings:  ic.ClaimMappings,
		RequiredClaims: ic.RequiredClaims,
	}
	spec.cacheKey = jwksCacheKey(spec)
	return spec
}

// TokenValidator verifies tokens against an atomically swapped issuer registry; safe for concurrent use.
type TokenValidator struct {
	// snap is the current registry AND the identity of the config it was
	// built from, published as one value so the two can never disagree.
	snap     atomic.Pointer[snapshot]
	cache    cache.Cache
	provider *config.Provider
	httpc    *http.Client // built once at init, SSRF/TLS-hardened (ssrf.go)

	// Fixed at construction; the other limits are read live per Validate().
	allowInsecureIssuers bool

	// timeNow is the clock for lifetime/age checks and the refetch limiter's
	// cooldowns. Defaults to time.Now; overridable via WithTimeNow for tests.
	timeNow func() time.Time

	// refetch limits forced refetches per (issuer, kid); keyMemo caches parsed keys; jwksURICache memoizes
	// discovery per issuer; sfGroup dedups cold fetches; jwksState tracks recent failures and writes.
	refetch      *refetchLimiter
	keyMemo      *keyMemo
	jwksURICache sync.Map // issuer -> discoveredURI
	jwksState    jwksState
	sfGroup      singleflight.Group
	flightMu     sync.Mutex
	flights      map[string]*jwksFlight // jwksCacheKey -> running forced refetch; guarded by flightMu
	refetchGen   atomic.Uint64          // bumped as each forced refetch ends
}

// TokenValidatorOption customizes a TokenValidator at construction time.
type TokenValidatorOption func(*TokenValidator)

// WithTimeNow overrides the clock TokenValidator uses for lifetime/age checks
// and the refetch limiter's cooldowns. For tests only.
func WithTimeNow(now func() time.Time) TokenValidatorOption {
	return func(t *TokenValidator) {
		t.timeNow = now
	}
}

// NewTokenValidator creates a TokenValidator that reads its issuer registry from provider per call.
func NewTokenValidator(provider *config.Provider, jwksCache cache.Cache, opts ...TokenValidatorOption) *TokenValidator {
	cfg := provider.Get()

	t := &TokenValidator{
		cache:                jwksCache,
		provider:             provider,
		allowInsecureIssuers: cfg.AllowInsecureIssuers,
		timeNow:              time.Now,
	}
	t.httpc = newSecureHTTPClient(t.allowInsecureIssuers, 5*time.Second)

	for _, opt := range opts {
		opt(t)
	}

	t.refetch = newRefetchLimiter(t.timeNow)
	t.flights = make(map[string]*jwksFlight)
	t.keyMemo = newKeyMemo()
	t.rebuildSnapshot(cfg)
	return t
}

// currentConfig returns the provider's active configuration.
func (t *TokenValidator) currentConfig() *config.Config {
	return t.provider.Get()
}

// currentSnapshot returns the registry snapshot for the provider's current
// config, rebuilding and publishing it if the config pointer changed.
func (t *TokenValidator) currentSnapshot() *snapshot {
	return t.snapshotFor(t.currentConfig())
}

// snapshotFor returns the registry for cfg, rebuilding it when the config pointer changed.
func (t *TokenValidator) snapshotFor(cfg *config.Config) *snapshot {
	if snap := t.snap.Load(); snap != nil && snap.builtFrom == cfg {
		return snap
	}
	return t.rebuildSnapshot(cfg)
}

// rebuildSnapshot returns the registry it built for cfg, even if a concurrent rebuild wins the store.
func (t *TokenValidator) rebuildSnapshot(cfg *config.Config) *snapshot {
	snap := buildSnapshot(cfg)
	t.snap.Store(snap)
	return snap
}

// WarmPrefetch concurrently fetches and caches every issuer's JWKS at cold start; failures are logged, never fatal.
func (t *TokenValidator) WarmPrefetch(ctx context.Context) {
	var wg sync.WaitGroup
	for _, spec := range t.currentSnapshot().registry {
		wg.Go(func() {
			if _, err := t.fetchJWKS(ctx, spec, false); err != nil {
				t.jwksState.clearFailure(jwksCacheKey(spec))
				logevent.Warn(ctx, nil, logevent.JWKSPrefetchFailure, "JWKS warm-prefetch failed; will fetch on first request",
					issuerAttrs(spec.Issuer, slog.String("error", err.Error()))...)
			}
		})
	}
	wg.Wait()
}

// Validate implements the self-mode verification flow.
func (t *TokenValidator) Validate(ctx context.Context, tokenString string) (*types.Claims, error) {
	return t.validateWith(ctx, t.currentConfig(), tokenString)
}

// validateWith is Validate against the config generation the caller pinned.
func (t *TokenValidator) validateWith(ctx context.Context, cfg *config.Config, tokenString string) (*types.Claims, error) {
	maxTokenBytes := cfg.MaxTokenBytes
	if maxTokenBytes <= 0 {
		maxTokenBytes = defaultMaxTokenBytes
	}

	// Step 0: length guard before any parsing.
	if len(tokenString) > maxTokenBytes {
		return nil, fmt.Errorf("%w: %d bytes (max %d)", ErrTokenTooLarge, len(tokenString), maxTokenBytes)
	}

	// Step 1: unverified iss peek — routing only, never identity/authorization.
	unverifiedIssuer, err := peekIssuer(tokenString)
	if err != nil {
		return nil, err
	}

	// Step 2: registry lookup by exact issuer match; denies before any JWKS fetch.
	spec, ok := t.snapshotFor(cfg).registry[unverifiedIssuer]
	if !ok {
		return nil, fmt.Errorf("%w: %q", ErrUnknownIssuer, utils.TruncateUntrusted(unverifiedIssuer))
	}

	leeway := cfg.LeewayOrDefault()

	// Step 3: per-call parser scoped to this issuer.
	parser := jwt.NewParser(
		jwt.WithIssuer(spec.Issuer),
		jwt.WithValidMethods([]string{
			jwt.SigningMethodRS256.Name,
			jwt.SigningMethodRS384.Name,
			jwt.SigningMethodRS512.Name,
			jwt.SigningMethodES256.Name,
			jwt.SigningMethodES384.Name,
			jwt.SigningMethodES512.Name,
		}),
		jwt.WithExpirationRequired(),
		jwt.WithIssuedAt(),
		jwt.WithLeeway(leeway),
	)

	// Step 4: verify signature against this issuer's cached JWKS.
	gen := t.refetchGen.Load()
	jwks, err := t.fetchJWKS(ctx, spec, false)
	if err != nil {
		return nil, err
	}

	raw := jwt.MapClaims{}
	token, err := parser.ParseWithClaims(tokenString, raw, t.genKeyFuncForIssuer(spec.Issuer, jwks))

	// A kid miss may be a key rotation: one rate-limited cache-bypassing refetch.
	if kid, _ := token.Header["kid"].(string); err != nil && errors.Is(err, ErrKeyNotFound) && len(kid) <= maxRefetchKidLen {
		// Must precede refetch.allow: a suppressed fetch would spend the kid's slot.
		if serr := t.fetchSuppressed(ctx, spec); serr != nil {
			return nil, serr
		}
		// An expired request would take the slot without fetching.
		if cerr := ctx.Err(); cerr != nil {
			return nil, deadlineUnavailable(cerr)
		}
		if flight, won := t.reserveRefetch(spec, kid, cfg.JWKSRefetchCooldown); won {
			logevent.Info(ctx, nil, logevent.JWKSRefetchForced, "signing key not found in cached JWKS; refetching",
				issuerAttrs(spec.Issuer, slog.String("kid", kid))...)
			if jwks, err = t.forceRefetch(ctx, spec, kid, flight); err != nil {
				t.refetch.release(spec.Issuer, kid)
				return nil, err
			}
			raw = jwt.MapClaims{}
			token, err = parser.ParseWithClaims(tokenString, raw, t.genKeyFuncForIssuer(spec.Issuer, jwks))
		} else {
			var joined *types.JWKS
			var jerr error
			if flight != nil {
				if joined, jerr = flight.wait(ctx); jerr != nil && joined == nil {
					return nil, jerr
				}
			} else if t.refetchGen.Load() != gen {
				// A refetch ended since our cache read: re-read once, never fetch.
				if cached, ok := t.cache.Get(ctx, jwksCacheKey(spec)); ok && cached != nil && cached != jwks && checkJWKSKeyCount(cached) == nil {
					joined = cached
				}
			}
			if joined != nil {
				raw = jwt.MapClaims{}
				token, err = parser.ParseWithClaims(tokenString, raw, t.genKeyFuncForIssuer(spec.Issuer, joined))
			}
			if jerr != nil && errors.Is(err, ErrKeyNotFound) {
				return nil, jerr
			}
			if errors.Is(err, ErrKeyNotFound) {
				logevent.Warn(ctx, nil, logevent.JWKSRefetchRateLimited, "forced JWKS refetch rate-limited; denying token",
					issuerAttrs(spec.Issuer, slog.String("kid", kid))...)
			}
		}
	}

	if err != nil {
		return nil, fmt.Errorf("jwt parse error: %w", err)
	}
	if !token.Valid {
		return nil, errors.New("token is invalid")
	}

	// Re-assert the verified issuer in case a hot reload swapped the registry mid-call.
	verifiedIssuer, err := raw.GetIssuer()
	if err != nil || verifiedIssuer != spec.Issuer {
		return nil, fmt.Errorf("%w: verified issuer changed during validation", ErrUnknownIssuer)
	}

	// Shared with the delegated (apigw/alb) extractors so no mode drifts weaker.
	bounds := claimBounds{leeway: leeway, maxLifetime: cfg.MaxTokenLifetime, maxAge: cfg.MaxTokenAge}
	return checkAndNormalizeClaims(raw, spec, bounds, t.timeNow())
}

// peekIssuer returns the token's unverified, exact-key iss for registry routing only.
func peekIssuer(tokenString string) (string, error) {
	_, rest, ok := strings.Cut(tokenString, ".")
	if !ok {
		return "", malformedTokenErr("token contains an invalid number of segments")
	}
	second := strings.IndexByte(rest, '.')
	if second < 0 || strings.IndexByte(rest[second+1:], '.') >= 0 {
		return "", malformedTokenErr("token contains an invalid number of segments")
	}

	payload, err := base64.RawURLEncoding.DecodeString(rest[:second])
	if err != nil {
		return "", malformedTokenErr("could not base64 decode claim")
	}
	var claims map[string]json.RawMessage
	if err := json.Unmarshal(payload, &claims); err != nil {
		return "", malformedTokenErr("could not JSON decode claim")
	}
	var iss string
	if raw, ok := claims["iss"]; !ok || json.Unmarshal(raw, &iss) != nil || iss == "" {
		return "", fmt.Errorf("%w: missing or invalid iss claim", ErrUnknownIssuer)
	}
	return iss, nil
}

func malformedTokenErr(reason string) error {
	return fmt.Errorf("failed to parse token: %w: %s", jwt.ErrTokenMalformed, reason)
}

// audienceMatches reports whether any token audience matches any expected one; empty denies.
func audienceMatches(tokenAudiences jwt.ClaimStrings, expected []string) bool {
	if len(tokenAudiences) == 0 || len(expected) == 0 {
		return false
	}
	for _, got := range tokenAudiences {
		if slices.Contains(expected, got) {
			return true
		}
	}
	return false
}

// providerAdapter derives canonical claims from one provider's verified raw claims.
type providerAdapter interface {
	// subject returns the canonical subject for raw, given the issuer's
	// configured claim_mappings (may be nil).
	subject(raw jwt.MapClaims, mappings map[string]string) (string, error)
	// populate must never set claims.Subject; normalizeClaims owns it.
	populate(raw jwt.MapClaims, claims *types.Claims) error
}

// githubAdapter is the GitHub Actions provider; the subject defaults to "repository".
type githubAdapter struct{}

func (githubAdapter) subject(raw jwt.MapClaims, mappings map[string]string) (string, error) {
	if claimName, ok := mappings["subject"]; ok && claimName != "" {
		return stringClaim(raw, claimName)
	}
	return stringClaim(raw, "repository")
}

func (githubAdapter) populate(raw jwt.MapClaims, claims *types.Claims) error {
	for _, f := range githubClaimFields {
		if v, ok := raw[f.name]; ok && v != nil {
			*f.field(claims) = utils.FormatClaimValue(v)
		}
	}
	return nil
}

// githubClaimFields maps GitHub claim names onto the log-only typed fields.
var githubClaimFields = []struct {
	name  string
	field func(*types.Claims) *string
}{
	{"actor", func(c *types.Claims) *string { return &c.Actor }},
	{"actor_id", func(c *types.Claims) *string { return &c.ActorID }},
	{"base_ref", func(c *types.Claims) *string { return &c.BaseRef }},
	{"event_name", func(c *types.Claims) *string { return &c.EventName }},
	{"head_ref", func(c *types.Claims) *string { return &c.HeadRef }},
	{"job_workflow_ref", func(c *types.Claims) *string { return &c.JobWorkflowRef }},
	{"job_workflow_sha", func(c *types.Claims) *string { return &c.JobWorkflowSha }},
	{"ref", func(c *types.Claims) *string { return &c.Ref }},
	{"ref_protected", func(c *types.Claims) *string { return &c.RefProtected }},
	{"ref_type", func(c *types.Claims) *string { return &c.RefType }},
	{"repository", func(c *types.Claims) *string { return &c.Repository }},
	{"repository_id", func(c *types.Claims) *string { return &c.RepositoryID }},
	{"repository_owner", func(c *types.Claims) *string { return &c.RepositoryOwner }},
	{"repository_owner_id", func(c *types.Claims) *string { return &c.RepositoryOwnerID }},
	{"repository_visibility", func(c *types.Claims) *string { return &c.RepositoryVisibility }},
	{"run_attempt", func(c *types.Claims) *string { return &c.RunAttempt }},
	{"run_id", func(c *types.Claims) *string { return &c.RunID }},
	{"run_number", func(c *types.Claims) *string { return &c.RunNumber }},
	{"runner_environment", func(c *types.Claims) *string { return &c.RunnerEnvironment }},
	{"sha", func(c *types.Claims) *string { return &c.Sha }},
	{"workflow", func(c *types.Claims) *string { return &c.Workflow }},
	{"workflow_ref", func(c *types.Claims) *string { return &c.WorkflowRef }},
	{"workflow_sha", func(c *types.Claims) *string { return &c.WorkflowSha }},
}

// genericAdapter is the mapped-only provider; the subject must come from claim_mappings.subject.
type genericAdapter struct{}

func (genericAdapter) subject(raw jwt.MapClaims, mappings map[string]string) (string, error) {
	claimName, ok := mappings["subject"]
	if !ok || claimName == "" {
		return "", errors.New("non-github issuer requires claim_mappings.subject")
	}
	return stringClaim(raw, claimName)
}

func (genericAdapter) populate(jwt.MapClaims, *types.Claims) error { return nil }

// providerAdapters is the open/closed registry of known providers.
var providerAdapters = map[string]providerAdapter{
	"github":  githubAdapter{},
	"generic": genericAdapter{},
}

// stringClaim reads a required non-empty string claim from raw.
func stringClaim(raw jwt.MapClaims, name string) (string, error) {
	v, ok := raw[name]
	if !ok {
		return "", fmt.Errorf("claim %q not present", name)
	}
	s, ok := v.(string)
	if !ok || s == "" {
		return "", fmt.Errorf("claim %q is empty or not a string", name)
	}
	return s, nil
}

// populateRegisteredClaims copies iss, aud, exp, iat, nbf and jti from raw; never sub.
func populateRegisteredClaims(raw jwt.MapClaims, claims *types.Claims) error {
	iss, err := raw.GetIssuer()
	if err != nil {
		return fmt.Errorf("invalid iss claim: %w", err)
	}
	claims.Issuer = iss

	aud, err := raw.GetAudience()
	if err != nil {
		return fmt.Errorf("invalid aud claim: %w", err)
	}
	claims.Audience = aud

	exp, err := raw.GetExpirationTime()
	if err != nil {
		return fmt.Errorf("invalid exp claim: %w", err)
	}
	claims.ExpiresAt = exp

	iat, err := raw.GetIssuedAt()
	if err != nil {
		return fmt.Errorf("invalid iat claim: %w", err)
	}
	claims.IssuedAt = iat

	nbf, err := raw.GetNotBefore()
	if err != nil {
		return fmt.Errorf("invalid nbf claim: %w", err)
	}
	claims.NotBefore = nbf

	if jti, ok := raw["jti"].(string); ok {
		claims.ID = jti
	}
	return nil
}

// normalizeClaims converts verified raw claims to types.Claims, failing closed on missing or mistyped claims.
func normalizeClaims(raw jwt.MapClaims, provider string, mappings map[string]string) (*types.Claims, error) {
	adapter, ok := providerAdapters[provider]
	if !ok {
		return nil, fmt.Errorf("no provider adapter registered for %q", provider)
	}

	claims := &types.Claims{Raw: map[string]any(raw)}

	if err := populateRegisteredClaims(raw, claims); err != nil {
		return nil, err
	}
	if err := adapter.populate(raw, claims); err != nil {
		return nil, err
	}

	// Retains the raw "sub" claim for every provider, so the audit record's
	// pre-canonicalization jwtSub is populated for generic issuers too.
	if sub, ok := raw["sub"].(string); ok {
		claims.Sub = sub
	}

	subject, err := adapter.subject(raw, mappings)
	if err != nil {
		return nil, fmt.Errorf("failed to derive canonical subject: %w", err)
	}
	claims.Subject = subject

	return claims, nil
}

// rejectCrit denies any JWS crit header (RFC 7515 4.1.11); no extensions are understood.
func rejectCrit(header map[string]any) error {
	if _, ok := header["crit"]; ok {
		return malformedTokenErr("unsupported crit header")
	}
	return nil
}

// maxRefetchKidLen bounds the unverified kid that may trigger a refetch or be logged.
const maxRefetchKidLen = 256

// genKeyFuncForIssuer returns a jwt.Keyfunc resolving a token's kid within issuer's JWKS.
// A candidate must also match use, alg and key-type family (blocks alg confusion); every usable candidate is tried.
func (t *TokenValidator) genKeyFuncForIssuer(issuer string, jwks *types.JWKS) jwt.Keyfunc {
	return func(token *jwt.Token) (any, error) {
		if err := rejectCrit(token.Header); err != nil {
			return nil, err
		}
		kid, ok := token.Header["kid"].(string)
		if !ok {
			return nil, errors.New("missing or invalid kid in token header")
		}
		tokenAlg, _ := token.Header["alg"].(string)

		kidPresent := false
		var (
			keys     []jwt.VerificationKey
			firstErr error
		)
		for _, key := range jwks.Keys {
			if key.KeyID != kid {
				continue
			}
			kidPresent = true
			if key.Use != "" && key.Use != "sig" {
				continue
			}
			if key.Algorithm != "" && key.Algorithm != tokenAlg {
				continue
			}
			switch {
			case key.KeyType == "RSA" && strings.HasPrefix(tokenAlg, "RS"):
			case key.KeyType == "EC" && strings.HasPrefix(tokenAlg, "ES") && key.Crv == ecCurveForAlg[tokenAlg]:
			default:
				continue
			}
			k, err := t.resolveKey(issuer, key)
			if err != nil {
				if firstErr == nil {
					firstErr = err
				}
				continue
			}
			keys = append(keys, k)
		}
		switch {
		case len(keys) == 1:
			return keys[0], nil
		case len(keys) > 1:
			return jwt.VerificationKeySet{Keys: keys}, nil
		case firstErr != nil:
			return nil, firstErr
		case kidPresent:
			return nil, fmt.Errorf("kid %q present but no key matches required use/alg/key-type", kid)
		}
		return nil, ErrKeyNotFound
	}
}

// ecCurveForAlg maps an ECDSA JWS alg to the only curve RFC 7518 allows for it.
var ecCurveForAlg = map[string]string{
	"ES256": "P-256",
	"ES384": "P-384",
	"ES512": "P-521",
}

func parseRSAKey(key types.JSONWebKey) (*rsa.PublicKey, error) {
	if key.N == "" || key.E == "" {
		return nil, errors.New("RSA key missing modulus or exponent")
	}
	nBytes, err := base64.RawURLEncoding.DecodeString(key.N)
	if err != nil {
		return nil, fmt.Errorf("failed to decode RSA modulus: %w", err)
	}
	eBytes, err := base64.RawURLEncoding.DecodeString(key.E)
	if err != nil {
		return nil, fmt.Errorf("failed to decode RSA exponent: %w", err)
	}
	// Bound eBytes before converting so an oversized value can't silently
	// truncate/overflow through big.Int.Int64()->int.
	if len(eBytes) > 4 {
		return nil, fmt.Errorf("RSA key public exponent too large: %d bytes", len(eBytes))
	}
	e := int(new(big.Int).SetBytes(eBytes).Int64())
	if e < 3 || e%2 == 0 {
		return nil, fmt.Errorf("RSA key has invalid public exponent: %d", e)
	}
	pub := &rsa.PublicKey{
		N: new(big.Int).SetBytes(nBytes),
		E: e,
	}
	// Reject undersized keys that could enable offline signature forgery.
	if pub.N.BitLen() < 2048 {
		return nil, fmt.Errorf("RSA key too short: %d bits (minimum 2048)", pub.N.BitLen())
	}
	if pub.N.BitLen() > maxRSAKeyBits {
		return nil, fmt.Errorf("RSA key too long: %d bits (maximum %d)", pub.N.BitLen(), maxRSAKeyBits)
	}
	return pub, nil
}

// maxRSAKeyBits bounds verify cost; real RSA keys stop at 8192 bits.
const maxRSAKeyBits = 16384

func parseECKey(key types.JSONWebKey) (*ecdsa.PublicKey, error) {
	if key.X == "" || key.Y == "" || key.Crv == "" {
		return nil, errors.New("EC key missing x, y, or crv field")
	}
	curve, err := ecCurve(key.Crv)
	if err != nil {
		return nil, err
	}
	size := (curve.Params().BitSize + 7) / 8
	xBytes, err := ecCoordinate(key.X, size)
	if err != nil {
		return nil, fmt.Errorf("failed to decode EC x coordinate: %w", err)
	}
	yBytes, err := ecCoordinate(key.Y, size)
	if err != nil {
		return nil, fmt.Errorf("failed to decode EC y coordinate: %w", err)
	}

	point := make([]byte, 0, 1+2*size)
	point = append(point, 4) // SEC 1 uncompressed point marker
	point = append(point, xBytes...)
	point = append(point, yBytes...)

	// Rejects off-curve points and the point at infinity.
	pub, err := ecdsa.ParseUncompressedPublicKey(curve, point)
	if err != nil {
		return nil, fmt.Errorf("EC key point is not valid for curve %s: %w", key.Crv, err)
	}
	return pub, nil
}

// ecCoordinate decodes one base64url JWK coordinate to exactly size bytes.
// Left-pads: RFC 7518 mandates full width, but issuers do strip leading zeros.
func ecCoordinate(encoded string, size int) ([]byte, error) {
	raw, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		return nil, err
	}
	if len(raw) > size {
		return nil, fmt.Errorf("coordinate is %d bytes, want at most %d", len(raw), size)
	}
	out := make([]byte, size)
	copy(out[size-len(raw):], raw)
	return out, nil
}

func ecCurve(crv string) (elliptic.Curve, error) {
	switch crv {
	case "P-256":
		return elliptic.P256(), nil
	case "P-384":
		return elliptic.P384(), nil
	case "P-521":
		return elliptic.P521(), nil
	}
	return nil, fmt.Errorf("unsupported EC curve %q", crv)
}
