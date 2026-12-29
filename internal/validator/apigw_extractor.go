package validator

import (
	"context"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"

	"github.com/boogy/aws-oidc-warden/internal/config"
	"github.com/boogy/aws-oidc-warden/internal/types"
	"github.com/golang-jwt/jwt/v5"
)

// APIGWExtractor reads claims an API Gateway JWT authorizer verified; empty claims (a direct invoke) are rejected.
type APIGWExtractor struct {
	provider *config.Provider
}

// NewAPIGWExtractor creates an APIGWExtractor over the configured issuers.
func NewAPIGWExtractor(provider *config.Provider) *APIGWExtractor {
	return &APIGWExtractor{provider: provider}
}

// Extract maps the authorizer claims to types.Claims, re-running issuer and self mode's claim checks.
func (a *APIGWExtractor) Extract(_ context.Context, input ExtractionInput) (*types.Claims, error) {
	if len(input.AuthorizerClaims) == 0 {
		return nil, fmt.Errorf("no authorizer claims present: request may have bypassed API Gateway JWT Authorizer")
	}

	raw, err := mapClaimsFromStrings(input.AuthorizerClaims)
	if err != nil {
		return nil, err
	}

	cfg := input.configOr(a.provider)

	// An unconfigured iss denies; it never resolves to another issuer's spec.
	iss, err := raw.GetIssuer()
	if err != nil || iss == "" {
		return nil, fmt.Errorf("%w: missing or invalid iss claim", ErrUnknownIssuer)
	}
	spec, bounds, err := resolveIssuerSpec(cfg, iss)
	if err != nil {
		return nil, err
	}

	claims, err := checkAndNormalizeClaims(raw, spec, bounds, time.Now())
	if err != nil {
		return nil, err
	}
	if err := rejectNilText(claims, spec.RequiredClaims); err != nil {
		return nil, err
	}
	splitAuthorizerAudience(claims)
	return claims, nil
}

// rejectNilText denies a "<nil>" subject or required claim; other claims keep the text, as dropping it would skip a none_of.
func rejectNilText(claims *types.Claims, required []string) error {
	const nilText = "<nil>"
	if claims.Sub == nilText || claims.Subject == nilText {
		return fmt.Errorf("%w: subject", ErrMissingRequiredClaim)
	}
	for _, name := range required {
		if claims.Raw[name] == nilText {
			return fmt.Errorf("%w: %q", ErrMissingRequiredClaim, name)
		}
	}
	return nil
}

// splitAuthorizerAudience stores a matched bracketed aud as its split values, each opaque: the join hides value boundaries.
func splitAuthorizerAudience(claims *types.Claims) {
	cand, ok := claims.Raw["aud"].([]string)
	if !ok {
		return
	}
	split := cand[1:]
	vals := make([]any, len(split))
	for i, v := range split {
		vals[i] = types.OpaqueClaim(v)
	}
	claims.Raw["aud"] = vals
	claims.Audience = jwt.ClaimStrings(split)
}

// numericClaimKeys need float64: MapClaims time getters never parse a string.
var numericClaimKeys = map[string]bool{"exp": true, "iat": true, "nbf": true}

// opaqueExemptClaimKeys are never wrapped in types.OpaqueClaim; iss must stay a string for routing.
var opaqueExemptClaimKeys = map[string]bool{"aud": true, "exp": true, "iat": true, "nbf": true, "iss": true}

// looksStringified reports whether v is Go's %v rendering of an array or object.
func looksStringified(v string) bool {
	if strings.HasPrefix(v, "map[") && strings.HasSuffix(v, "]") {
		return true
	}
	return strings.HasPrefix(v, "[") && strings.HasSuffix(v, "]")
}

// mapClaimsFromStrings wraps array/object values in types.OpaqueClaim so a none_of veto fires instead of failing open.
func mapClaimsFromStrings(raw map[string]string) (jwt.MapClaims, error) {
	mc := make(jwt.MapClaims, len(raw))
	for k, v := range raw {
		if k == "aud" {
			mc[k] = parseAuthorizerAudience(v)
			continue
		}
		if !numericClaimKeys[k] {
			if !opaqueExemptClaimKeys[k] && looksStringified(v) {
				mc[k] = types.OpaqueClaim(v)
				continue
			}
			mc[k] = v
			continue
		}
		if v == "" {
			continue
		}
		f, err := strconv.ParseFloat(v, 64)
		if err != nil {
			return nil, fmt.Errorf("claim %q is not numeric: %w", k, err)
		}
		if math.IsInf(f, 0) || math.IsNaN(f) {
			return nil, fmt.Errorf("claim %q is not finite", k)
		}
		mc[k] = f
	}
	return mc, nil
}

// parseAuthorizerAudience returns a bracketed aud as its verbatim string followed by its single-space-split values.
func parseAuthorizerAudience(v string) any {
	if len(v) < 2 || v[0] != '[' || v[len(v)-1] != ']' {
		return v
	}
	return append([]string{v}, strings.Split(v[1:len(v)-1], " ")...)
}
