package validator

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"io"
	"maps"
	"math/big"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/boogy/aws-oidc-warden/internal/cache"
	"github.com/boogy/aws-oidc-warden/internal/config"
	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const selfModeIssuer = "https://issuer.example"

type selfMode struct {
	cfg         *config.Config
	validator   *TokenValidator
	key         crypto.Signer
	method      jwt.SigningMethod
	jwksFetches int
}

func newSelfMode(t *testing.T, method jwt.SigningMethod) *selfMode {
	t.Helper()
	enc := base64.RawURLEncoding.EncodeToString
	s := &selfMode{method: method}
	var jwk map[string]string
	if curve, ok := map[string]elliptic.Curve{"ES256": elliptic.P256(), "ES384": elliptic.P384(), "ES512": elliptic.P521()}[method.Alg()]; ok {
		key, err := ecdsa.GenerateKey(curve, rand.Reader)
		require.NoError(t, err)
		point, err := key.PublicKey.Bytes()
		require.NoError(t, err)
		size := (len(point) - 1) / 2
		jwk = map[string]string{"kty": "EC", "kid": "k1", "crv": curve.Params().Name, "x": enc(point[1 : 1+size]), "y": enc(point[1+size:])}
		s.key = key
	} else {
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		require.NoError(t, err)
		jwk = map[string]string{"kty": "RSA", "kid": "k1", "n": enc(key.N.Bytes()), "e": enc(big.NewInt(int64(key.E)).Bytes())}
		s.key = key
	}
	client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		var doc any = map[string]string{"issuer": selfModeIssuer, "jwks_uri": selfModeIssuer + "/jwks"}
		if r.URL.Path == "/jwks" {
			s.jwksFetches++
			doc = map[string]any{"keys": []any{jwk}}
		}
		body, err := json.Marshal(doc)
		if err != nil {
			return nil, err
		}
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(string(body)))}, nil
	})}
	leeway := 30 * time.Second
	s.cfg = &config.Config{JWTLeeway: &leeway, Issuers: []config.IssuerConfig{{
		Issuer: selfModeIssuer, Provider: "generic", Audiences: []string{"aud"},
		ClaimMappings: map[string]string{"subject": "sub"}, RequiredClaims: []string{"extra"},
	}}}
	s.validator = NewTokenValidator(config.NewStaticProvider(s.cfg), cache.NewMemoryCache(), WithHTTPClient(client))
	return s
}

func (s *selfMode) token(t *testing.T, kid string, overrides jwt.MapClaims) string {
	t.Helper()
	now := time.Now()
	claims := jwt.MapClaims{
		"iss": selfModeIssuer, "aud": "aud", "sub": "subject", "jti": "id-1", "extra": "x",
		"iat": now.Unix(), "exp": now.Add(5 * time.Minute).Unix(),
	}
	maps.Copy(claims, overrides)
	token := jwt.NewWithClaims(s.method, claims)
	token.Header["kid"] = kid
	signed, err := token.SignedString(s.key)
	require.NoError(t, err)
	return signed
}

func TestSelfMode_AcceptsEveryAllowedAlgorithmAndKeepsTheJTI(t *testing.T) {
	for _, method := range []jwt.SigningMethod{
		jwt.SigningMethodRS256, jwt.SigningMethodRS384, jwt.SigningMethodRS512,
		jwt.SigningMethodES256, jwt.SigningMethodES384, jwt.SigningMethodES512,
	} {
		t.Run(method.Alg(), func(t *testing.T) {
			s := newSelfMode(t, method)
			claims, err := s.validator.Validate(context.Background(), s.token(t, "k1", nil))
			require.NoError(t, err)
			assert.Equal(t, "id-1", claims.ID)
		})
	}
}

func TestSelfMode_AppliesJWTLeewayToEveryTimeClaim(t *testing.T) {
	s := newSelfMode(t, jwt.SigningMethodES256)
	now := time.Now()
	in, ago := now.Add(15*time.Second).Unix(), now.Add(-15*time.Second).Unix()
	strict := *s.cfg
	strict.JWTLeeway = new(time.Duration(0))
	for name, claims := range map[string]jwt.MapClaims{
		"iat": {"iat": in},
		"nbf": {"nbf": in},
		"exp": {"iat": now.Add(-time.Minute).Unix(), "exp": ago},
	} {
		t.Run(name, func(t *testing.T) {
			token := s.token(t, "k1", claims)
			_, err := s.validator.Validate(context.Background(), token)
			require.NoError(t, err)
			_, err = s.validator.validateWith(context.Background(), &strict, token)
			require.Error(t, err, "the pinned config's zero leeway must win over the live one")
		})
	}
}

func TestSelfMode_NotBeforeOutsideInt64(t *testing.T) {
	s := newSelfMode(t, jwt.SigningMethodES256)
	for raw, accept := range map[string]bool{"1e300": false, "1e19": false, "9.223372e18": false, "0": true, "-1": true, "0.5": true} {
		t.Run(raw, func(t *testing.T) {
			_, err := s.validator.Validate(context.Background(), s.token(t, "k1", jwt.MapClaims{"nbf": json.RawMessage(raw)}))
			assert.Equal(t, accept, err == nil, "err = %v", err)
		})
	}
}

func TestSelfMode_AppliesMaxTokenBytesOfThePinnedConfig(t *testing.T) {
	s := newSelfMode(t, jwt.SigningMethodES256)
	token := s.token(t, "k1", nil)
	pinned := *s.cfg
	pinned.MaxTokenBytes = len(token) - 1
	_, err := s.validator.validateWith(context.Background(), &pinned, token)
	require.ErrorIs(t, err, ErrTokenTooLarge)
}

func TestSelfMode_RequiredClaimAcceptsNonStringValues(t *testing.T) {
	s := newSelfMode(t, jwt.SigningMethodES256)
	for name, value := range map[string]any{"bool": true, "number": 7, "list": []string{"x"}} {
		t.Run(name, func(t *testing.T) {
			_, err := s.validator.Validate(context.Background(), s.token(t, "k1", jwt.MapClaims{"extra": value}))
			require.NoError(t, err)
		})
	}
}

func TestSelfMode_UnknownKidCostsOneRefetch(t *testing.T) {
	s := newSelfMode(t, jwt.SigningMethodES256)
	_, err := s.validator.Validate(context.Background(), s.token(t, "k1", nil))
	require.NoError(t, err)
	require.Equal(t, 1, s.jwksFetches)
	_, err = s.validator.Validate(context.Background(), s.token(t, "bogus", nil))
	require.ErrorIs(t, err, ErrKeyNotFound)
	assert.Equal(t, 2, s.jwksFetches)
}
