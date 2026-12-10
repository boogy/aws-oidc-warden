package validator

import (
	"errors"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func TestCheckClaimsWithoutIAT(t *testing.T) {
	now := time.Now()
	spec := &issuerSpec{Issuer: "https://i", Provider: "github", Audiences: []string{"a"}}
	claims := func(exp time.Duration) jwt.MapClaims {
		return jwt.MapClaims{"sub": "repo:o/r:ref:refs/heads/main", "aud": "a", "exp": float64(now.Add(exp).Unix())}
	}
	capped := claimBounds{maxLifetime: time.Hour, maxAge: time.Hour}
	optional := capped
	optional.optionalIAT = true

	for _, tc := range []struct {
		name    string
		b       claimBounds
		exp     time.Duration
		wantErr error
	}{
		{"required by default", capped, time.Minute, ErrMissingRequiredClaim},
		{"optional within lifetime cap", optional, time.Minute, nil},
		{"optional, exp-now beyond lifetime cap", optional, 2 * time.Hour, ErrTokenLifetimeExceeded},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := checkAndNormalizeClaims(claims(tc.exp), spec, tc.b, now)
			if tc.wantErr == nil {
				if errors.Is(err, ErrMissingRequiredClaim) || errors.Is(err, ErrTokenLifetimeExceeded) {
					t.Fatalf("unexpected bound error: %v", err)
				}
				return
			}
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("err = %v, want %v", err, tc.wantErr)
			}
		})
	}
}
