package validator

import (
	"fmt"
	"time"

	"github.com/boogy/aws-oidc-warden/internal/config"
	"github.com/boogy/aws-oidc-warden/internal/types"
	"github.com/golang-jwt/jwt/v5"
)

// claimBounds is jwt_leeway, max_token_lifetime and max_token_age, applied identically in every mode.
type claimBounds struct {
	leeway      time.Duration
	maxLifetime time.Duration
	maxAge      time.Duration
	// optionalIAT admits a token without iat; its lifetime is then bounded by exp-now and age is unchecked.
	optionalIAT bool
}

// checkAndNormalizeClaims is the one claim check shared by self, apigw and alb modes, so no mode drifts weaker.
func checkAndNormalizeClaims(raw jwt.MapClaims, spec *issuerSpec, b claimBounds, now time.Time) (*types.Claims, error) {
	sub, err := raw.GetSubject()
	if err != nil || sub == "" {
		return nil, fmt.Errorf("%w: sub", ErrMissingRequiredClaim)
	}

	// WithIssuedAt() alone does not make iat mandatory.
	iat, err := raw.GetIssuedAt()
	if err != nil {
		return nil, fmt.Errorf("%w: iat", ErrMissingRequiredClaim)
	}
	if iat == nil && !b.optionalIAT {
		return nil, fmt.Errorf("%w: iat", ErrMissingRequiredClaim)
	}
	if iat != nil && now.Before(iat.Add(-b.leeway)) {
		return nil, fmt.Errorf("token used before issued: iat=%s now=%s", iat, now)
	}

	exp, err := raw.GetExpirationTime()
	if err != nil || exp == nil {
		return nil, fmt.Errorf("%w: exp", ErrMissingRequiredClaim)
	}
	if !now.Before(exp.Add(b.leeway)) {
		return nil, fmt.Errorf("token has expired: exp=%s now=%s", exp, now)
	}

	// GetNotBefore overflows int64 on a huge value and yields a date in the past.
	if v, ok := raw["nbf"].(float64); ok && !(v < 1<<53) {
		return nil, fmt.Errorf("token is not valid yet: nbf=%g now=%s", v, now)
	}
	nbf, err := raw.GetNotBefore()
	if err != nil {
		return nil, fmt.Errorf("invalid nbf claim: %w", err)
	}
	if nbf != nil && now.Before(nbf.Add(-b.leeway)) {
		return nil, fmt.Errorf("token is not valid yet: nbf=%s now=%s", nbf, now)
	}

	// Lifetime/age caps: both opt-in, zero value disables the check.
	issued := now
	if iat != nil {
		issued = iat.Time
	}
	if b.maxLifetime > 0 && exp.Sub(issued) > b.maxLifetime {
		return nil, fmt.Errorf("%w: %s > %s", ErrTokenLifetimeExceeded, exp.Sub(issued), b.maxLifetime)
	}
	if iat != nil && b.maxAge > 0 && now.Sub(iat.Time) > b.maxAge {
		return nil, fmt.Errorf("%w: %s > %s", ErrTokenTooOld, now.Sub(iat.Time), b.maxAge)
	}

	tokenAudience, err := raw.GetAudience()
	if err != nil {
		return nil, fmt.Errorf("invalid aud claim: %w", err)
	}
	if !audienceMatches(tokenAudience, spec.Audiences) {
		return nil, fmt.Errorf("%w: got %v, want one of %v", ErrInvalidAudience, tokenAudience, spec.Audiences)
	}

	// A JSON null is absent: presence alone must not satisfy a required claim.
	for _, name := range spec.RequiredClaims {
		v, present := raw[name]
		if !present || v == nil {
			return nil, fmt.Errorf("%w: %q", ErrMissingRequiredClaim, name)
		}
		if s, isStr := v.(string); isStr && s == "" {
			return nil, fmt.Errorf("%w: %q", ErrMissingRequiredClaim, name)
		}
	}

	return normalizeClaims(raw, spec.Provider, spec.ClaimMappings)
}

// resolveDelegatedSpec returns alb mode's sole issuer spec and live bounds; any other issuer count fails closed.
func resolveDelegatedSpec(cfg *config.Config) (*issuerSpec, claimBounds, error) {
	if len(cfg.Issuers) != 1 {
		return nil, claimBounds{}, fmt.Errorf("delegated jwt_validation mode requires exactly one configured issuer, got %d", len(cfg.Issuers))
	}
	return newIssuerSpec(&cfg.Issuers[0]), boundsFrom(cfg), nil
}

// resolveIssuerSpec returns the spec for exactly iss and live bounds; an unconfigured iss is ErrUnknownIssuer.
func resolveIssuerSpec(cfg *config.Config, iss string) (*issuerSpec, claimBounds, error) {
	for i := range cfg.Issuers {
		if cfg.Issuers[i].Issuer == iss {
			return newIssuerSpec(&cfg.Issuers[i]), boundsFrom(cfg), nil
		}
	}
	return nil, claimBounds{}, fmt.Errorf("%w: %q", ErrUnknownIssuer, iss)
}

// boundsFrom reads the time-bound knobs from the live config.
func boundsFrom(cfg *config.Config) claimBounds {
	return claimBounds{
		leeway:      cfg.LeewayOrDefault(),
		maxLifetime: cfg.MaxTokenLifetime,
		maxAge:      cfg.MaxTokenAge,
	}
}
