package validator

import (
	"errors"
	"fmt"
	"math"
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

func TestCheckClaimsTimeBoundsAtLeeway(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	spec := &issuerSpec{Issuer: "https://i", Provider: "github", Audiences: []string{"a"}}
	const leeway = 30 * time.Second
	b := claimBounds{leeway: leeway, maxLifetime: time.Hour, maxAge: time.Hour}
	at := func(d time.Duration) float64 { return float64(now.Add(d).Unix()) }

	for _, tc := range []struct {
		name          string
		iat, exp, nbf time.Duration
		wantErr       bool
	}{
		{"exp exactly leeway ago rejected", -time.Minute, -leeway, 0, true},
		{"exp just inside leeway accepted", -time.Minute, -leeway + time.Second, 0, false},
		{"iat exactly leeway ahead accepted", leeway, 10 * time.Minute, 0, false},
		{"iat past leeway ahead rejected", leeway + time.Second, 10 * time.Minute, 0, true},
		{"nbf exactly leeway ahead accepted", 0, 10 * time.Minute, leeway, false},
		{"nbf past leeway ahead rejected", 0, 10 * time.Minute, leeway + time.Second, true},
		{"nbf far in future rejected", 0, 10 * time.Minute, time.Hour, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := jwt.MapClaims{"sub": "s", "aud": "a", "repository": "o/r", "iat": at(tc.iat), "exp": at(tc.exp)}
			if tc.nbf != 0 {
				raw["nbf"] = at(tc.nbf)
			}
			_, err := checkAndNormalizeClaims(raw, spec, b, now)
			if (err != nil) != tc.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tc.wantErr)
			}
		})
	}
}

func TestCheckClaimsRejectsHugeTimeClaims(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	spec := &issuerSpec{Issuer: "https://i", Provider: "github", Audiences: []string{"a"}}
	b := claimBounds{leeway: 30 * time.Second, maxLifetime: time.Hour, maxAge: time.Hour}
	for _, claim := range []string{"nbf", "exp", "iat"} {
		for _, v := range []float64{1 << 53, 9.223372e18, 1e19, 1e300, math.Inf(1), math.NaN()} {
			t.Run(fmt.Sprintf("%s=%g", claim, v), func(t *testing.T) {
				raw := jwt.MapClaims{"sub": "s", "aud": "a", "repository": "o/r", "iat": float64(now.Unix()), "exp": float64(now.Unix() + 300)}
				raw[claim] = v
				if _, err := checkAndNormalizeClaims(raw, spec, b, now); err == nil {
					t.Fatalf("%s=%g accepted", claim, v)
				}
			})
		}
	}
}

func TestNormalizeClaimsSubjectSource(t *testing.T) {
	for _, tc := range []struct {
		name     string
		provider string
		mappings map[string]string
		raw      jwt.MapClaims
		want     string
	}{
		{"github defaults to repository", "github", nil, jwt.MapClaims{"repository": "o/r", "environment": "prod"}, "o/r"},
		{"github honors subject mapping", "github", map[string]string{"subject": "environment"}, jwt.MapClaims{"repository": "o/r", "environment": "prod"}, "prod"},
		{"github empty repository rejected", "github", nil, jwt.MapClaims{"repository": ""}, ""},
		{"generic empty mapped subject rejected", "generic", map[string]string{"subject": "project_path"}, jwt.MapClaims{"project_path": ""}, ""},
		{"generic non-string mapped subject rejected", "generic", map[string]string{"subject": "project_path"}, jwt.MapClaims{"project_path": float64(7)}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, err := normalizeClaims(tc.raw, tc.provider, tc.mappings)
			if tc.want == "" {
				if err == nil {
					t.Fatalf("subject %q accepted, want error", c.Subject)
				}
				return
			}
			if err != nil || c.Subject != tc.want {
				t.Fatalf("subject = %v, err = %v, want %q", c, err, tc.want)
			}
		})
	}
}
