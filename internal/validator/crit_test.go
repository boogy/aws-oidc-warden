package validator_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"maps"
	"sync/atomic"
	"testing"
	"time"

	"github.com/boogy/aws-oidc-warden/internal/cache"
	"github.com/boogy/aws-oidc-warden/internal/types"
	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/require"
)

func TestValidate_RejectsCritHeader(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	var jwksHits atomic.Int64
	jwks := &types.JWKS{Keys: []types.JSONWebKey{jwkFromKey("k1", &key.PublicKey)}}
	srv := oidcServer(t, func() *types.JWKS { jwksHits.Add(1); return jwks })
	const aud = "aud"
	v := staticValidator(githubIssuer(srv.URL, aud), cache.NewMemoryCache())

	sign := func(kid string, crit any, extra map[string]any) string {
		tok := jwt.NewWithClaims(jwt.SigningMethodRS256, &types.Claims{
			Issuer: srv.URL, Subject: "owner/repo", Audience: jwt.ClaimStrings{aud},
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(10 * time.Minute)), IssuedAt: jwt.NewNumericDate(time.Now()),
			Sub: "owner/repo", Repository: "owner/repo", Ref: "refs/heads/main",
		})
		tok.Header["kid"] = kid
		tok.Header["crit"] = crit
		maps.Copy(tok.Header, extra)
		s, err := tok.SignedString(key)
		require.NoError(t, err)
		return s
	}

	_, err = v.Validate(context.Background(), signToken(t, key, "k1", srv.URL, aud))
	require.NoError(t, err)
	warm := jwksHits.Load()

	for _, tt := range []struct {
		name  string
		crit  any
		extra map[string]any
	}{
		{"unknown extension", []string{"unknown-ext"}, map[string]any{"unknown-ext": 1}},
		{"b64 unencoded payload", []string{"b64"}, map[string]any{"b64": false}},
		{"empty list", []string{}, nil},
		{"string", "x", nil},
	} {
		for _, kid := range []string{"k1", "rotated-unknown"} {
			t.Run(tt.name+"/"+kid, func(t *testing.T) {
				_, err := v.Validate(context.Background(), sign(kid, tt.crit, tt.extra))
				require.ErrorIs(t, err, jwt.ErrTokenMalformed)
				require.Equal(t, warm, jwksHits.Load(), "crit token must not trigger a JWKS fetch")
			})
		}
	}
}
