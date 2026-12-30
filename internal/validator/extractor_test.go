package validator_test

// Claim extraction per front-end: the shared interface, the self-validating
// extractor, and the delegated ALB / API Gateway extractors.
import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"maps"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	awsconsumer "github.com/boogy/aws-oidc-warden/internal/aws"
	"github.com/boogy/aws-oidc-warden/internal/config"
	"github.com/boogy/aws-oidc-warden/internal/types"
	"github.com/boogy/aws-oidc-warden/internal/validator"
	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestExtractionInputFields(t *testing.T) {
	input := validator.ExtractionInput{
		Token:            "tok",
		AuthorizerClaims: map[string]string{"repository": "org/repo"},
		ALBOIDCData:      "alb-jwt",
		AWSRegion:        "us-east-1",
	}
	assert.Equal(t, "tok", input.Token)
	assert.Equal(t, "org/repo", input.AuthorizerClaims["repository"])
	assert.Equal(t, "alb-jwt", input.ALBOIDCData)
	assert.Equal(t, "us-east-1", input.AWSRegion)
}

// ---------- self ----------

type mockTokenValidator struct {
	claims *types.Claims
	err    error
}

func (m *mockTokenValidator) Validate(context.Context, string) (*types.Claims, error) {
	return m.claims, m.err
}
func (m *mockTokenValidator) FetchJWKS(context.Context, string) (*types.JWKS, error) { return nil, nil }
func (m *mockTokenValidator) GenKeyFunc(jwks *types.JWKS) jwt.Keyfunc                { return nil }

func TestSelfExtractor_Extract(t *testing.T) {
	want := &types.Claims{Repository: "org/repo"}
	ex := validator.NewSelfExtractor(&mockTokenValidator{claims: want})

	got, err := ex.Extract(context.Background(), validator.ExtractionInput{Token: "tok"})
	require.NoError(t, err)
	assert.Equal(t, want.Repository, got.Repository)
}

func TestSelfExtractor_Extract_ValidationError(t *testing.T) {
	ex := validator.NewSelfExtractor(&mockTokenValidator{err: errors.New("bad sig")})
	_, err := ex.Extract(context.Background(), validator.ExtractionInput{Token: "tok"})
	require.Error(t, err)
}

func TestSelfExtractor_Extract_EmptyToken(t *testing.T) {
	ex := validator.NewSelfExtractor(&mockTokenValidator{})
	_, err := ex.Extract(context.Background(), validator.ExtractionInput{Token: ""})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "token is required")
}

// ---------- ALB ----------

// newTestALBExtractor builds an ALBExtractor backed by a static single-issuer
// config.Provider, mirroring what NewALBExtractor's production caller
// (bootstrap.go) wires from a real config: the extractor now reads
// expectedSigner/iss/leeway/maxLifetime/maxAge live from the provider on
// every Extract() call instead of freezing them at construction.
func newTestALBExtractor(expectedSigner string, iss *config.IssuerConfig, leeway, maxLifetime, maxAge time.Duration, opts ...validator.ALBOption) *validator.ALBExtractor {
	cfg := &config.Config{
		Issuers:          []config.IssuerConfig{*iss},
		RoleSessionName:  "test",
		JWTLeeway:        &leeway,
		MaxTokenLifetime: maxLifetime,
		MaxTokenAge:      maxAge,
		JWTValidation:    config.JWTValidation{ALBExpectedSigner: expectedSigner},
	}
	return validator.NewALBExtractor(config.NewStaticProvider(cfg), opts...)
}

const testALBSigner = "arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/test/abc"

func makeALBJWT(t *testing.T, key *ecdsa.PrivateKey, kid, signer string, claims map[string]any) string {
	t.Helper()
	tok := jwt.NewWithClaims(jwt.SigningMethodES256, jwt.MapClaims(claims))
	tok.Header["kid"] = kid
	tok.Header["signer"] = signer
	setALBHeaderFields(tok.Header, claims)
	signed, err := tok.SignedString(key)
	require.NoError(t, err)
	return signed
}

// setALBHeaderFields mirrors payload iss/aud/exp into the iss/client/exp header fields a real ALB always signs.
func setALBHeaderFields(h map[string]any, claims map[string]any) {
	for from, to := range map[string]string{"iss": "iss", "aud": "client", "exp": "exp"} {
		if v, ok := claims[from]; ok {
			h[to] = v
		}
	}
}

func TestALBExtractor_Extract(t *testing.T) {
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	kid := "test-kid-123"
	alb := "arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/my-alb/abc"

	pubDER, _ := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})

	// Mock key endpoint
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(pubPEM)
	}))
	defer srv.Close()

	token := makeALBJWT(t, priv, kid, alb, map[string]any{
		"iss":        "https://token.actions.githubusercontent.com",
		"sub":        "repo:org/repo:ref:refs/heads/main",
		"aud":        "sts.amazonaws.com",
		"exp":        time.Now().Add(time.Hour).Unix(),
		"iat":        time.Now().Unix(),
		"repository": "org/repo",
		"ref":        "refs/heads/main",
		"ref_type":   "branch",
		"actor":      "octocat",
	})

	ex := newTestALBExtractor(alb, githubIssuerConfig("https://token.actions.githubusercontent.com", "sts.amazonaws.com"), 30*time.Second, 0, 0, validator.WithALBKeyEndpoint(srv.URL+"/%s"), validator.WithALBHTTPClient(&http.Client{Timeout: 5 * time.Second}))
	claims, err := ex.Extract(context.Background(), validator.ExtractionInput{
		ALBOIDCData: token,
		AWSRegion:   "us-east-1",
	})
	require.NoError(t, err)
	assert.Equal(t, "org/repo", claims.Repository)
	assert.Equal(t, "octocat", claims.Actor)
}

func TestALBExtractor_SignedHeaderIsAuthoritativeOverUserinfo(t *testing.T) {
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	pubDER, _ := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(pubPEM) }))
	defer srv.Close()

	const iss = "https://idp.example.com"
	soon := time.Now().Add(2 * time.Minute).Unix()
	past := time.Now().Add(-time.Hour).Unix()
	far := time.Now().Add(48 * time.Hour).Unix()
	userinfo := map[string]any{"sub": "user-1", "email": "a@example.com"}
	header := map[string]any{"client": "client-123", "exp": soon, "iss": iss}
	with := func(base map[string]any, kv ...any) map[string]any {
		m := maps.Clone(base)
		for i := 0; i < len(kv); i += 2 {
			if kv[i+1] == nil {
				delete(m, kv[i].(string))
			} else {
				m[kv[i].(string)] = kv[i+1]
			}
		}
		return m
	}

	tests := []struct {
		name    string
		claims  map[string]any
		header  map[string]any
		wantErr string
	}{
		{"userinfo payload, header client/exp/iss", userinfo, header, ""},
		{"header client not an audience", userinfo, with(header, "client", "other"), "audience"},
		{"header client beats a matching payload aud", with(userinfo, "aud", "client-123"), with(header, "client", "other"), "audience"},
		{"header client beats a wrong payload aud", with(userinfo, "aud", "other"), header, ""},
		{"no header client, payload aud matches", with(userinfo, "aud", "client-123"), with(header, "client", nil), "ALB header client"},
		{"header client not a string", with(userinfo, "aud", "client-123"), with(header, "client", 123), "ALB header client"},
		{"header client empty", with(userinfo, "aud", "client-123"), with(header, "client", ""), "ALB header client"},
		{"header exp past, payload exp future", with(userinfo, "exp", far), with(header, "exp", past), "expired"},
		{"payload exp past, header exp future", with(userinfo, "exp", past), header, "expired"},
		{"no exp anywhere", userinfo, with(header, "exp", nil), "ALB header exp"},
		{"no header exp, payload exp future", with(userinfo, "exp", soon), with(header, "exp", nil), "ALB header exp"},
		{"header exp not a number", with(userinfo, "exp", soon), with(header, "exp", "soon"), "ALB header exp"},
		{"header exp beyond max_token_lifetime without iat", userinfo, with(header, "exp", far), "lifetime"},
		{"payload iss disagrees with header iss", with(userinfo, "iss", "https://other.example.com"), header, "iss mismatch"},
		{"header iss not the configured issuer", with(userinfo, "iss", "https://other.example.com"), with(header, "iss", "https://other.example.com"), "iss mismatch"},
		{"no iss anywhere", userinfo, with(header, "iss", nil), "ALB header iss"},
		{"no header iss, payload iss configured", with(userinfo, "iss", iss), with(header, "iss", nil), "ALB header iss"},
		{"header iss not a string", with(userinfo, "iss", iss), with(header, "iss", 42), "ALB header iss"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tok := jwt.NewWithClaims(jwt.SigningMethodES256, jwt.MapClaims(tt.claims))
			tok.Header["kid"] = "kid-1"
			tok.Header["signer"] = testALBSigner
			maps.Copy(tok.Header, tt.header)
			signed, err := tok.SignedString(priv)
			require.NoError(t, err)

			cfg := &config.Config{
				Issuers: []config.IssuerConfig{{Issuer: iss, Provider: "generic", Audiences: []string{"client-123"},
					ClaimMappings: map[string]string{"subject": "email"}}},
				RoleSessionName: "test",
				JWTValidation:   config.JWTValidation{Mode: "alb", ALBExpectedSigner: testALBSigner},
			}
			require.NoError(t, cfg.Validate())
			ex := validator.NewALBExtractor(config.NewStaticProvider(cfg),
				validator.WithALBKeyEndpoint(srv.URL+"/%s"), validator.WithALBHTTPClient(srv.Client()))
			claims, err := ex.Extract(context.Background(), validator.ExtractionInput{ALBOIDCData: signed, AWSRegion: "us-east-1"})
			if tt.wantErr != "" {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tt.wantErr)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, "a@example.com", claims.Subject)
		})
	}
}

func padSegment(s string) string { return s + strings.Repeat("=", (4-len(s)%4)%4) }

// makePaddedALBJWT signs over the padded header.payload, as the ALB does.
func makePaddedALBJWT(t *testing.T, key *ecdsa.PrivateKey, kid, signer string, claims map[string]any) string {
	t.Helper()
	tok := jwt.NewWithClaims(jwt.SigningMethodES256, jwt.MapClaims(claims))
	tok.Header["kid"] = kid
	tok.Header["signer"] = signer
	setALBHeaderFields(tok.Header, claims)
	h, err := json.Marshal(tok.Header)
	require.NoError(t, err)
	c, err := json.Marshal(claims)
	require.NoError(t, err)
	input := padSegment(base64.RawURLEncoding.EncodeToString(h)) + "." + padSegment(base64.RawURLEncoding.EncodeToString(c))
	sig, err := jwt.SigningMethodES256.Sign(input, key)
	require.NoError(t, err)
	return input + "." + padSegment(base64.RawURLEncoding.EncodeToString(sig))
}

func TestALBExtractor_PaddedBase64URL(t *testing.T) {
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	const kid = "padded-kid"
	pubDER, _ := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(pubPEM) }))
	defer srv.Close()

	claims := func() map[string]any {
		return map[string]any{
			"iss": "https://token.actions.githubusercontent.com", "sub": "repo:org/repo:ref:refs/heads/main",
			"aud": "sts.amazonaws.com", "exp": time.Now().Add(time.Hour).Unix(), "iat": time.Now().Unix(),
			"repository": "org/repo",
		}
	}
	good := makeALBJWT(t, priv, kid, testALBSigner, claims())
	padded := makePaddedALBJWT(t, priv, kid, testALBSigner, claims())
	forged := makePaddedALBJWT(t, other, kid, testALBSigner, claims())
	require.True(t, strings.HasSuffix(padded, "="), "ES256 signature must need padding")

	tests := []struct {
		name    string
		token   string
		wantErr bool
	}{
		{"unpadded token verifies", good, false},
		{"padded token verifies", padded, false},
		{"padded token with foreign signature is rejected", forged, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ex := newTestALBExtractor(testALBSigner, githubIssuerConfig("https://token.actions.githubusercontent.com", "sts.amazonaws.com"), 30*time.Second, 0, 0, validator.WithALBKeyEndpoint(srv.URL+"/%s"), validator.WithALBHTTPClient(srv.Client()))
			got, err := ex.Extract(context.Background(), validator.ExtractionInput{ALBOIDCData: tt.token, AWSRegion: "us-east-1"})
			if tt.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, "org/repo", got.Repository)
		})
	}
}

func TestALBExtractor_MissingHeader(t *testing.T) {
	ex := newTestALBExtractor(testALBSigner, githubIssuerConfig("https://token.actions.githubusercontent.com", "sts.amazonaws.com"), 30*time.Second, 0, 0)
	_, err := ex.Extract(context.Background(), validator.ExtractionInput{ALBOIDCData: ""})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "x-amzn-oidc-data")
}

func TestALBExtractor_WrongSigner(t *testing.T) {
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	kid := "test-kid-456"
	alb := "arn:aws:elasticloadbalancing:us-east-1:999:loadbalancer/app/evil/xyz"

	pubDER, _ := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(pubPEM) }))
	defer srv.Close()

	token := makeALBJWT(t, priv, kid, alb, map[string]any{
		"iss": "https://token.actions.githubusercontent.com", "aud": "sts.amazonaws.com",
		"repository": "org/repo", "exp": time.Now().Add(time.Hour).Unix(),
	})

	expected := "arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/my-alb/abc"
	ex := newTestALBExtractor(expected, githubIssuerConfig("https://token.actions.githubusercontent.com", "sts.amazonaws.com"), 30*time.Second, 0, 0, validator.WithALBKeyEndpoint(srv.URL+"/%s"), validator.WithALBHTTPClient(&http.Client{Timeout: 5 * time.Second}))
	_, err := ex.Extract(context.Background(), validator.ExtractionInput{
		ALBOIDCData: token, AWSRegion: "us-east-1",
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "signer")
}

func TestALBExtractor_RejectsUnsetExpectedSigner(t *testing.T) {
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	pubDER, _ := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(pubPEM) }))
	defer srv.Close()

	for name, tokenSigner := range map[string]string{"token carries a signer": testALBSigner, "token has no signer": ""} {
		t.Run(name, func(t *testing.T) {
			token := makeALBJWT(t, priv, "unset-signer-kid", tokenSigner, map[string]any{
				"iss": "https://token.actions.githubusercontent.com", "aud": "sts.amazonaws.com",
				"sub": "repo:org/repo:ref:refs/heads/main", "repository": "org/repo",
				"exp": time.Now().Add(time.Hour).Unix(), "iat": time.Now().Unix(),
			})
			ex := newTestALBExtractor("", githubIssuerConfig("https://token.actions.githubusercontent.com", "sts.amazonaws.com"), 30*time.Second, 0, 0, validator.WithALBKeyEndpoint(srv.URL+"/%s"), validator.WithALBHTTPClient(&http.Client{Timeout: 5 * time.Second}))
			_, err := ex.Extract(context.Background(), validator.ExtractionInput{ALBOIDCData: token, AWSRegion: "us-east-1"})
			require.Error(t, err)
			assert.Contains(t, err.Error(), "alb_expected_signer")
		})
	}
}

func TestALBExtractor_MaliciousKID(t *testing.T) {
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	for _, badKid := range []string{"../../etc/passwd", "?redirect=http://evil", "http://attacker.com/key", " ", ""} {
		token := makeALBJWT(t, priv, badKid, testALBSigner, map[string]any{
			"repository": "org/repo", "exp": time.Now().Add(time.Hour).Unix(),
		})
		ex := newTestALBExtractor(testALBSigner, githubIssuerConfig("https://token.actions.githubusercontent.com", "sts.amazonaws.com"), 30*time.Second, 0, 0)
		_, err := ex.Extract(context.Background(), validator.ExtractionInput{ALBOIDCData: token, AWSRegion: "us-east-1"})
		require.Errorf(t, err, "expected error for kid=%q", badKid)
		assert.Contains(t, err.Error(), "kid")
	}
}

func TestALBExtractor_IssuerMismatch(t *testing.T) {
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	kid := "test-kid-iss"
	pubDER, _ := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(pubPEM) }))
	defer srv.Close()

	token := makeALBJWT(t, priv, kid, testALBSigner, map[string]any{
		"iss": "https://evil.example.com", "aud": "sts.amazonaws.com",
		"sub": "repo:org/repo:ref:refs/heads/main", "repository": "org/repo", "exp": time.Now().Add(time.Hour).Unix(),
	})
	ex := newTestALBExtractor(testALBSigner, githubIssuerConfig("https://token.actions.githubusercontent.com", "sts.amazonaws.com"), 30*time.Second, 0, 0, validator.WithALBKeyEndpoint(srv.URL+"/%s"), validator.WithALBHTTPClient(&http.Client{Timeout: 5 * time.Second}))
	_, err := ex.Extract(context.Background(), validator.ExtractionInput{ALBOIDCData: token, AWSRegion: "us-east-1"})
	require.Error(t, err)
	assert.Contains(t, err.Error(), `iss mismatch: got "https://evil.example.com"`)
}

func TestALBExtractor_KeyCache(t *testing.T) {
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	kid := "cache-test-kid"
	pubDER, _ := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})

	callCount := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		callCount++
		_, _ = w.Write(pubPEM)
	}))
	defer srv.Close()

	token := makeALBJWT(t, priv, kid, testALBSigner, map[string]any{
		"iss": "https://token.actions.githubusercontent.com", "aud": "sts.amazonaws.com",
		"sub":        "repo:org/repo:ref:refs/heads/main",
		"repository": "org/repo",
		"exp":        time.Now().Add(time.Hour).Unix(),
		"iat":        time.Now().Unix(),
	})

	ex := newTestALBExtractor(testALBSigner, githubIssuerConfig("https://token.actions.githubusercontent.com", "sts.amazonaws.com"), 30*time.Second, 0, 0, validator.WithALBKeyEndpoint(srv.URL+"/%s"), validator.WithALBHTTPClient(&http.Client{Timeout: 5 * time.Second}))
	input := validator.ExtractionInput{ALBOIDCData: token, AWSRegion: "us-east-1"}

	_, err := ex.Extract(context.Background(), input)
	require.NoError(t, err)
	assert.Equal(t, 1, callCount)

	// Second call must use cache, not hit HTTP again.
	_, err = ex.Extract(context.Background(), input)
	require.NoError(t, err)
	assert.Equal(t, 1, callCount, "expected cache hit; key endpoint called again")
}

func TestALBExtractor_ExpiredToken(t *testing.T) {
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	kid := "test-kid-expired"
	pubDER, _ := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(pubPEM) }))
	defer srv.Close()

	token := makeALBJWT(t, priv, kid, testALBSigner, map[string]any{
		"iss": "https://token.actions.githubusercontent.com", "aud": "sts.amazonaws.com",
		"repository": "org/repo",
		"exp":        time.Now().Add(-time.Hour).Unix(),
		"iat":        time.Now().Add(-2 * time.Hour).Unix(),
	})
	ex := newTestALBExtractor(testALBSigner, githubIssuerConfig("https://token.actions.githubusercontent.com", "sts.amazonaws.com"), 30*time.Second, 0, 0, validator.WithALBKeyEndpoint(srv.URL+"/%s"), validator.WithALBHTTPClient(&http.Client{Timeout: 5 * time.Second}))
	_, err := ex.Extract(context.Background(), validator.ExtractionInput{ALBOIDCData: token, AWSRegion: "us-east-1"})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "expired")
}

func TestALBExtractor_MissingExp(t *testing.T) {
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	kid := "test-kid-noexp"
	pubDER, _ := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(pubPEM) }))
	defer srv.Close()

	token := makeALBJWT(t, priv, kid, testALBSigner, map[string]any{
		"iss": "https://token.actions.githubusercontent.com", "aud": "sts.amazonaws.com",
		"sub": "repo:org/repo:ref:refs/heads/main", "repository": "org/repo",
	})
	ex := newTestALBExtractor(testALBSigner, githubIssuerConfig("https://token.actions.githubusercontent.com", "sts.amazonaws.com"), 30*time.Second, 0, 0, validator.WithALBKeyEndpoint(srv.URL+"/%s"), validator.WithALBHTTPClient(&http.Client{Timeout: 5 * time.Second}))
	_, err := ex.Extract(context.Background(), validator.ExtractionInput{ALBOIDCData: token, AWSRegion: "us-east-1"})
	require.ErrorContains(t, err, "ALB header exp is missing or invalid")
}

func TestALBExtractor_FutureIssuedAt(t *testing.T) {
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	kid := "test-kid-futureiat"
	pubDER, _ := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(pubPEM) }))
	defer srv.Close()

	token := makeALBJWT(t, priv, kid, testALBSigner, map[string]any{
		"iss": "https://token.actions.githubusercontent.com", "aud": "sts.amazonaws.com",
		"sub":        "repo:org/repo:ref:refs/heads/main",
		"repository": "org/repo",
		"exp":        time.Now().Add(2 * time.Hour).Unix(),
		"iat":        time.Now().Add(time.Hour).Unix(),
	})
	ex := newTestALBExtractor(testALBSigner, githubIssuerConfig("https://token.actions.githubusercontent.com", "sts.amazonaws.com"), 30*time.Second, 0, 0, validator.WithALBKeyEndpoint(srv.URL+"/%s"), validator.WithALBHTTPClient(&http.Client{Timeout: 5 * time.Second}))
	_, err := ex.Extract(context.Background(), validator.ExtractionInput{ALBOIDCData: token, AWSRegion: "us-east-1"})
	require.ErrorContains(t, err, "token used before issued")
}

func TestALBExtractor_MissingRegion(t *testing.T) {
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	token := makeALBJWT(t, priv, "valid-kid", testALBSigner, map[string]any{
		"iss": "https://token.actions.githubusercontent.com", "aud": "sts.amazonaws.com",
		"repository": "org/repo",
		"exp":        time.Now().Add(time.Hour).Unix(),
	})
	ex := newTestALBExtractor(testALBSigner, githubIssuerConfig("https://token.actions.githubusercontent.com", "sts.amazonaws.com"), 30*time.Second, 0, 0)
	_, err := ex.Extract(context.Background(), validator.ExtractionInput{ALBOIDCData: token, AWSRegion: ""})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "AWSRegion")
}

// ---------- API Gateway ----------

// githubIssuerConfig is the delegated-mode equivalent of the self-mode
// registry entry a real config would produce for a github-provider issuer:
// audiences + required_claims, as config.Validate() would leave them.
func githubIssuerConfig(issuer string, audiences ...string) *config.IssuerConfig {
	return &config.IssuerConfig{
		Issuer:         issuer,
		Provider:       "github",
		Audiences:      audiences,
		RequiredClaims: []string{"repository"},
	}
}

func unixStr(t time.Time) string {
	return strconv.FormatInt(t.Unix(), 10)
}

// newTestAPIGWExtractor builds an APIGWExtractor backed by a static
// single-issuer config.Provider, mirroring what NewAPIGWExtractor's
// production caller (bootstrap.go) wires from a real config: the extractor
// now reads iss/leeway/maxLifetime/maxAge live from the provider on every
// Extract() call instead of freezing them at construction.
func newTestAPIGWExtractor(iss *config.IssuerConfig, leeway, maxLifetime, maxAge time.Duration) *validator.APIGWExtractor {
	cfg := &config.Config{
		Issuers:          []config.IssuerConfig{*iss},
		RoleSessionName:  "test",
		JWTLeeway:        &leeway,
		MaxTokenLifetime: maxLifetime,
		MaxTokenAge:      maxAge,
	}
	return validator.NewAPIGWExtractor(config.NewStaticProvider(cfg))
}

func TestAPIGWExtractor_Extract(t *testing.T) {
	iss := githubIssuerConfig("https://token.actions.githubusercontent.com", "sts.amazonaws.com")
	ex := newTestAPIGWExtractor(iss, 30*time.Second, 0, 0)
	claims, err := ex.Extract(context.Background(), validator.ExtractionInput{
		AuthorizerClaims: map[string]string{
			"iss":        "https://token.actions.githubusercontent.com",
			"sub":        "repo:org/repo:ref:refs/heads/main",
			"aud":        "sts.amazonaws.com",
			"exp":        "9999999999",
			"iat":        "1000000000",
			"repository": "org/repo",
			"ref":        "refs/heads/main",
			"ref_type":   "branch",
			"actor":      "octocat",
			"sha":        "abc123",
		},
	})
	require.NoError(t, err)
	assert.Equal(t, "org/repo", claims.Repository)
	assert.Equal(t, "org/repo", claims.Subject, "canonical subject defaults to the repository claim for provider github")
	assert.Equal(t, "refs/heads/main", claims.Ref)
	assert.Equal(t, "octocat", claims.Actor)
	assert.Equal(t, "branch", claims.RefType)
	assert.Equal(t, "https://token.actions.githubusercontent.com", claims.Issuer)
}

// TestAPIGWExtractor_BracketedMultiValueAudience covers the HTTP API JWT
// Authorizer's stringified form of an array aud claim ("[aud1 aud2]"): the
// extractor must split it back into individual audiences so ANY-match against
// the issuer's configured audiences still works.
func TestAPIGWExtractor_BracketedMultiValueAudience(t *testing.T) {
	iss := githubIssuerConfig("https://token.actions.githubusercontent.com", "sts.amazonaws.com")
	ex := newTestAPIGWExtractor(iss, 30*time.Second, 0, 0)
	claims, err := ex.Extract(context.Background(), validator.ExtractionInput{
		AuthorizerClaims: map[string]string{
			"iss":        "https://token.actions.githubusercontent.com",
			"sub":        "repo:org/repo:ref:refs/heads/main",
			"aud":        "[other.example.com sts.amazonaws.com]",
			"exp":        "9999999999",
			"iat":        "1000000000",
			"repository": "org/repo",
		},
	})
	require.NoError(t, err)
	assert.Equal(t, []string{"other.example.com", "sts.amazonaws.com"}, []string(claims.Audience))
	assert.Equal(t, []any{types.OpaqueClaim("other.example.com"), types.OpaqueClaim("sts.amazonaws.com")}, claims.Raw["aud"])
}

// TestAPIGWExtractor_BracketedLiteralAudience verifies a single-value aud that
// legitimately looks bracketed still matches an identically-configured
// audience: the verbatim string stays a candidate alongside the split values.
func TestAPIGWExtractor_BracketedLiteralAudience(t *testing.T) {
	iss := githubIssuerConfig("https://token.actions.githubusercontent.com", "[internal]")
	ex := newTestAPIGWExtractor(iss, 30*time.Second, 0, 0)
	_, err := ex.Extract(context.Background(), validator.ExtractionInput{
		AuthorizerClaims: map[string]string{
			"iss":        "https://token.actions.githubusercontent.com",
			"sub":        "repo:org/repo:ref:refs/heads/main",
			"aud":        "[internal]",
			"exp":        "9999999999",
			"iat":        "1000000000",
			"repository": "org/repo",
		},
	})
	require.NoError(t, err)
}

func TestAPIGWExtractor_BracketedAudienceNoMatch(t *testing.T) {
	iss := githubIssuerConfig("https://token.actions.githubusercontent.com", "sts.amazonaws.com")
	ex := newTestAPIGWExtractor(iss, 30*time.Second, 0, 0)
	for _, aud := range []string{
		"[other.example.com another.example.com]",
		"[other.example.com\tsts.amazonaws.com]",
		"[other.example.com\nsts.amazonaws.com]",
		"[other.example.com\u00a0sts.amazonaws.com]",
	} {
		t.Run(aud, func(t *testing.T) {
			_, err := ex.Extract(context.Background(), validator.ExtractionInput{
				AuthorizerClaims: map[string]string{
					"iss":        "https://token.actions.githubusercontent.com",
					"sub":        "repo:org/repo:ref:refs/heads/main",
					"aud":        aud,
					"exp":        "9999999999",
					"iat":        "1000000000",
					"repository": "org/repo",
				},
			})
			require.Error(t, err)
			assert.Contains(t, err.Error(), "aud")
		})
	}
}

func TestAPIGWExtractor_MissingClaims(t *testing.T) {
	iss := githubIssuerConfig("https://token.actions.githubusercontent.com", "sts.amazonaws.com")
	ex := newTestAPIGWExtractor(iss, 30*time.Second, 0, 0)
	_, err := ex.Extract(context.Background(), validator.ExtractionInput{
		AuthorizerClaims: nil,
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "no authorizer claims")
}

func TestAPIGWExtractor_MissingRepository(t *testing.T) {
	iss := githubIssuerConfig("https://token.actions.githubusercontent.com", "sts.amazonaws.com")
	ex := newTestAPIGWExtractor(iss, 30*time.Second, 0, 0)
	_, err := ex.Extract(context.Background(), validator.ExtractionInput{
		AuthorizerClaims: map[string]string{
			"iss": "https://token.actions.githubusercontent.com",
			"sub": "repo:org/repo:ref:refs/heads/main",
			"aud": "sts.amazonaws.com",
			"exp": "9999999999",
			"iat": "1000000000",
			// no repository — required_claims must reject it.
		},
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "repository")
}

func TestAPIGWExtractor_MissingSubject(t *testing.T) {
	iss := githubIssuerConfig("https://token.actions.githubusercontent.com", "sts.amazonaws.com")
	ex := newTestAPIGWExtractor(iss, 30*time.Second, 0, 0)
	_, err := ex.Extract(context.Background(), validator.ExtractionInput{
		AuthorizerClaims: map[string]string{
			"iss":        "https://token.actions.githubusercontent.com",
			"aud":        "sts.amazonaws.com",
			"exp":        "9999999999",
			"iat":        "1000000000",
			"repository": "org/repo",
			// no sub — self mode requires it non-empty; delegated must too.
		},
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "sub")
}

func TestAPIGWExtractor_NilTextIdentityIsRejected(t *testing.T) {
	const issuer, aud = "https://token.actions.githubusercontent.com", "sts.amazonaws.com"
	github := githubIssuerConfig(issuer, aud)
	github.RequiredClaims = nil
	mapped := githubIssuerConfig(issuer, aud)
	mapped.Provider = "generic"
	mapped.RequiredClaims = []string{"environment"}
	mapped.ClaimMappings = map[string]string{"subject": "team"}
	for _, tc := range []struct {
		name, claim string
		iss         *config.IssuerConfig
		wantErr     error
	}{
		{"required claim", "environment", mapped, validator.ErrMissingRequiredClaim},
		{"mapped subject", "team", mapped, validator.ErrMissingRequiredClaim},
		{"github subject", "repository", github, validator.ErrMissingRequiredClaim},
		{"sub", "sub", github, validator.ErrMissingRequiredClaim},
		{"aud", "aud", github, validator.ErrInvalidAudience},
		{"iss", "iss", github, validator.ErrUnknownIssuer},
		{"exp", "exp", github, nil},
		{"nbf", "nbf", github, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := map[string]string{
				"iss": issuer, "sub": "s", "aud": aud, "exp": "9999999999", "iat": "1000000000",
				"environment": "prod", "team": "core", "repository": "org/repo",
			}
			ex := newTestAPIGWExtractor(tc.iss, 30*time.Second, 0, 0)
			_, err := ex.Extract(context.Background(), validator.ExtractionInput{AuthorizerClaims: in})
			require.NoError(t, err, "precondition")

			in[tc.claim] = "<nil>"
			_, err = ex.Extract(context.Background(), validator.ExtractionInput{AuthorizerClaims: in})
			require.Error(t, err)
			if tc.wantErr != nil {
				require.ErrorIs(t, err, tc.wantErr)
			}
		})
	}
}

func TestAPIGWExtractor_NilTextCannotSkipDenyOrSessionTag(t *testing.T) {
	const role = "arn:aws:iam::111111111111:role/app"
	iss := githubIssuerConfig("https://token.actions.githubusercontent.com", "sts.amazonaws.com")
	cfg := &config.Config{
		Issuers:         []config.IssuerConfig{*iss},
		RoleSessionName: "test",
		RoleMappings: []config.RoleMapping{{
			Subject: config.Patterns{"org/repo"},
			Roles:   []config.RoleEntry{{Role: role}},
			Conditions: &config.Condition{NoneOf: []*config.Condition{
				{Claims: map[string]config.Patterns{"head_ref": {".{2,}"}}},
			}},
		}},
	}
	require.NoError(t, cfg.Validate())
	ex := validator.NewAPIGWExtractor(config.NewStaticProvider(cfg))
	for headRef, allowed := range map[string]bool{"": true, "feature": false, "<nil>": false} {
		t.Run("head_ref="+headRef, func(t *testing.T) {
			claims, err := ex.Extract(context.Background(), validator.ExtractionInput{AuthorizerClaims: map[string]string{
				"iss": iss.Issuer, "sub": "s", "aud": "sts.amazonaws.com",
				"exp": unixStr(time.Now().Add(5 * time.Minute)), "iat": unixStr(time.Now()),
				"repository": "org/repo", "head_ref": headRef,
			}})
			require.NoError(t, err)
			assert.Equal(t, allowed, cfg.Authorize(iss.Issuer, claims.Subject, role, claims.Raw).Allows())
			if headRef == "<nil>" {
				_, err = awsconsumer.BuildSessionTags(context.Background(), claims.Raw, map[string]string{"branch": "head_ref"}, true)
				require.Error(t, err)
			}
		})
	}
}

func TestAPIGWExtractor_ExpiredToken(t *testing.T) {
	iss := githubIssuerConfig("https://token.actions.githubusercontent.com", "sts.amazonaws.com")
	ex := newTestAPIGWExtractor(iss, 30*time.Second, 0, 0)
	_, err := ex.Extract(context.Background(), validator.ExtractionInput{
		AuthorizerClaims: map[string]string{
			"iss":        "https://token.actions.githubusercontent.com",
			"sub":        "repo:org/repo:ref:refs/heads/main",
			"aud":        "sts.amazonaws.com",
			"repository": "org/repo",
			"iat":        "999999000",
			"exp":        "1000000000", // far in the past
		},
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "expired")
}

func TestAPIGWExtractor_MissingExp(t *testing.T) {
	iss := githubIssuerConfig("https://token.actions.githubusercontent.com", "sts.amazonaws.com")
	ex := newTestAPIGWExtractor(iss, 30*time.Second, 0, 0)
	_, err := ex.Extract(context.Background(), validator.ExtractionInput{
		AuthorizerClaims: map[string]string{
			"iss": "https://token.actions.githubusercontent.com", "aud": "sts.amazonaws.com",
			"sub":        "repo:org/repo:ref:refs/heads/main",
			"iat":        "1000000000",
			"repository": "org/repo",
			// no exp
		},
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "exp")
}

func TestAPIGWExtractor_IssuerMismatch(t *testing.T) {
	iss := githubIssuerConfig("https://token.actions.githubusercontent.com", "sts.amazonaws.com")
	ex := newTestAPIGWExtractor(iss, 30*time.Second, 0, 0)
	_, err := ex.Extract(context.Background(), validator.ExtractionInput{
		AuthorizerClaims: map[string]string{
			"iss": "https://evil.example.com", "aud": "sts.amazonaws.com",
			"repository": "org/repo", "exp": "9999999999",
		},
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "iss")
}

func TestAPIGWExtractor_AudienceMismatch(t *testing.T) {
	iss := githubIssuerConfig("https://token.actions.githubusercontent.com", "sts.amazonaws.com")
	ex := newTestAPIGWExtractor(iss, 30*time.Second, 0, 0)
	_, err := ex.Extract(context.Background(), validator.ExtractionInput{
		AuthorizerClaims: map[string]string{
			"iss": "https://token.actions.githubusercontent.com", "aud": "wrong-audience",
			"sub":        "repo:org/repo:ref:refs/heads/main",
			"iat":        "1000000000",
			"repository": "org/repo", "exp": "9999999999",
		},
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "aud")
}

func TestAPIGWExtractor_MinimalClaims(t *testing.T) {
	iss := githubIssuerConfig("https://token.actions.githubusercontent.com", "sts.amazonaws.com")
	ex := newTestAPIGWExtractor(iss, 30*time.Second, 0, 0)
	claims, err := ex.Extract(context.Background(), validator.ExtractionInput{
		AuthorizerClaims: map[string]string{
			"iss":        "https://token.actions.githubusercontent.com",
			"aud":        "sts.amazonaws.com",
			"sub":        "repo:org/repo:ref:refs/heads/main",
			"iat":        "1000000000",
			"repository": "org/repo",
			"exp":        "9999999999",
			// no actor, ref, ref_type, etc. — optional claims
		},
	})
	require.NoError(t, err)
	assert.Equal(t, "org/repo", claims.Repository)
	assert.Empty(t, claims.Actor, "absent optional claims must produce zero values")
	assert.NotNil(t, claims.ExpiresAt)
}

func TestAPIGWExtractor_FutureIssuedAt(t *testing.T) {
	iss := githubIssuerConfig("https://token.actions.githubusercontent.com", "sts.amazonaws.com")
	ex := newTestAPIGWExtractor(iss, 30*time.Second, 0, 0)
	_, err := ex.Extract(context.Background(), validator.ExtractionInput{
		AuthorizerClaims: map[string]string{
			"iss":        "https://token.actions.githubusercontent.com",
			"aud":        "sts.amazonaws.com",
			"sub":        "repo:org/repo:ref:refs/heads/main",
			"repository": "org/repo",
			"exp":        "9999999999",
			"iat":        unixStr(time.Now().Add(time.Hour)),
		},
	})
	require.Error(t, err)
}

func TestAPIGWExtractor_MaxTokenAgeExceeded(t *testing.T) {
	iss := githubIssuerConfig("https://token.actions.githubusercontent.com", "sts.amazonaws.com")
	ex := newTestAPIGWExtractor(iss, 30*time.Second, 0, time.Minute)
	_, err := ex.Extract(context.Background(), validator.ExtractionInput{
		AuthorizerClaims: map[string]string{
			"iss":        "https://token.actions.githubusercontent.com",
			"aud":        "sts.amazonaws.com",
			"sub":        "repo:org/repo:ref:refs/heads/main",
			"repository": "org/repo",
			"exp":        "9999999999",
			"iat":        unixStr(time.Now().Add(-time.Hour)),
		},
	})
	require.Error(t, err)
	assert.ErrorIs(t, err, validator.ErrTokenTooOld)
}

func TestAPIGWExtractor_MaxTokenLifetimeExceeded(t *testing.T) {
	iss := githubIssuerConfig("https://token.actions.githubusercontent.com", "sts.amazonaws.com")
	ex := newTestAPIGWExtractor(iss, 30*time.Second, time.Minute, 0)
	now := time.Now()
	_, err := ex.Extract(context.Background(), validator.ExtractionInput{
		AuthorizerClaims: map[string]string{
			"iss":        "https://token.actions.githubusercontent.com",
			"aud":        "sts.amazonaws.com",
			"sub":        "repo:org/repo:ref:refs/heads/main",
			"repository": "org/repo",
			"iat":        unixStr(now),
			"exp":        unixStr(now.Add(time.Hour)), // exp-iat=1h > 1m cap
		},
	})
	require.Error(t, err)
	assert.ErrorIs(t, err, validator.ErrTokenLifetimeExceeded)
}

// newTestAPIGWExtractorMulti builds an APIGWExtractor over several configured
// issuers, which is what apigw mode allows once each route carries its own JWT
// authorizer.
func newTestAPIGWExtractorMulti(issuers ...config.IssuerConfig) *validator.APIGWExtractor {
	leeway := 30 * time.Second
	cfg := &config.Config{
		Issuers:         issuers,
		RoleSessionName: "test",
		JWTLeeway:       &leeway,
	}
	return validator.NewAPIGWExtractor(config.NewStaticProvider(cfg))
}

func gitlabIssuerConfig(issuer string, audiences ...string) *config.IssuerConfig {
	return &config.IssuerConfig{
		Issuer:         issuer,
		Provider:       "generic",
		Audiences:      audiences,
		ClaimMappings:  map[string]string{"subject": "project_path"},
		RequiredClaims: []string{"project_path"},
	}
}

// Each token must be validated against its OWN issuer's spec: provider,
// audiences, claim_mappings and required_claims all come from the entry whose
// issuer matches the verified iss.
func TestAPIGWExtractor_MultiIssuer_RoutesToOwnSpec(t *testing.T) {
	gh := githubIssuerConfig("https://token.actions.githubusercontent.com", "sts.amazonaws.com")
	gl := gitlabIssuerConfig("https://gitlab.com", "aws-oidc-warden")
	ex := newTestAPIGWExtractorMulti(*gh, *gl)
	now := time.Now()

	ghClaims, err := ex.Extract(context.Background(), validator.ExtractionInput{
		AuthorizerClaims: map[string]string{
			"iss":        "https://token.actions.githubusercontent.com",
			"sub":        "repo:org/repo:ref:refs/heads/main",
			"aud":        "sts.amazonaws.com",
			"exp":        unixStr(now.Add(time.Hour)),
			"iat":        unixStr(now),
			"repository": "org/repo",
		},
	})
	require.NoError(t, err)
	assert.Equal(t, "org/repo", ghClaims.Subject, "github provider derives the subject from repository")

	glClaims, err := ex.Extract(context.Background(), validator.ExtractionInput{
		AuthorizerClaims: map[string]string{
			"iss":          "https://gitlab.com",
			"sub":          "project_path:group/proj:ref_type:branch:ref:main",
			"aud":          "aws-oidc-warden",
			"exp":          unixStr(now.Add(time.Hour)),
			"iat":          unixStr(now),
			"project_path": "group/proj",
		},
	})
	require.NoError(t, err)
	assert.Equal(t, "group/proj", glClaims.Subject, "generic provider derives the subject from claim_mappings")
}

// A token whose iss has no config entry must be denied, even though some other
// configured issuer would have accepted its audience.
func TestAPIGWExtractor_UnknownIssuerDenied(t *testing.T) {
	gh := githubIssuerConfig("https://token.actions.githubusercontent.com", "sts.amazonaws.com")
	gl := gitlabIssuerConfig("https://gitlab.com", "aws-oidc-warden")
	tests := []struct {
		name    string
		issuers []config.IssuerConfig
	}{
		{"single issuer", []config.IssuerConfig{*gh}},
		{"multiple issuers", []config.IssuerConfig{*gh, *gl}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			now := time.Now()
			_, err := newTestAPIGWExtractorMulti(tt.issuers...).Extract(context.Background(), validator.ExtractionInput{
				AuthorizerClaims: map[string]string{
					"iss":        "https://evil.example.com",
					"sub":        "repo:org/repo",
					"aud":        "sts.amazonaws.com",
					"exp":        unixStr(now.Add(time.Hour)),
					"iat":        unixStr(now),
					"repository": "org/repo",
				},
			})
			require.ErrorIs(t, err, validator.ErrUnknownIssuer)
		})
	}
}

// No cross-issuer audience leakage: issuer A's token carrying issuer B's
// audience must fail A's audience check, not silently pass against the union.
func TestAPIGWExtractor_MultiIssuer_NoCrossIssuerAudience(t *testing.T) {
	gh := githubIssuerConfig("https://token.actions.githubusercontent.com", "sts.amazonaws.com")
	gl := gitlabIssuerConfig("https://gitlab.com", "aws-oidc-warden")
	ex := newTestAPIGWExtractorMulti(*gh, *gl)
	now := time.Now()

	_, err := ex.Extract(context.Background(), validator.ExtractionInput{
		AuthorizerClaims: map[string]string{
			"iss":        "https://token.actions.githubusercontent.com",
			"sub":        "repo:org/repo",
			"aud":        "aws-oidc-warden", // gitlab's audience
			"exp":        unixStr(now.Add(time.Hour)),
			"iat":        unixStr(now),
			"repository": "org/repo",
		},
	})
	require.ErrorIs(t, err, validator.ErrInvalidAudience)
}

// A missing iss claim must deny before any spec is chosen — never default to
// the first configured issuer.
func TestAPIGWExtractor_MultiIssuer_MissingIssuerDenied(t *testing.T) {
	gh := githubIssuerConfig("https://token.actions.githubusercontent.com", "sts.amazonaws.com")
	gl := gitlabIssuerConfig("https://gitlab.com", "aws-oidc-warden")
	ex := newTestAPIGWExtractorMulti(*gh, *gl)
	now := time.Now()

	_, err := ex.Extract(context.Background(), validator.ExtractionInput{
		AuthorizerClaims: map[string]string{
			"sub":        "repo:org/repo",
			"aud":        "sts.amazonaws.com",
			"exp":        unixStr(now.Add(time.Hour)),
			"iat":        unixStr(now),
			"repository": "org/repo",
		},
	})
	require.ErrorIs(t, err, validator.ErrUnknownIssuer)
}

// The parser must apply the configured jwt_leeway, matching self mode.
func TestALBExtractor_HonorsConfiguredLeeway(t *testing.T) {
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	pubDER, _ := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(pubPEM) }))
	defer srv.Close()

	const iss = "https://token.actions.githubusercontent.com"
	tests := []struct {
		name    string
		leeway  time.Duration
		expOff  time.Duration
		iatOff  time.Duration
		wantErr bool
	}{
		{"expired within leeway accepted", 30 * time.Second, -10 * time.Second, -time.Minute, false},
		{"expired beyond leeway rejected", 5 * time.Second, -10 * time.Second, -time.Minute, true},
		{"iat in future within leeway accepted", 30 * time.Second, time.Hour, 10 * time.Second, false},
		{"iat in future beyond leeway rejected", 5 * time.Second, time.Hour, 10 * time.Second, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			now := time.Now()
			token := makeALBJWT(t, priv, "leeway-kid", testALBSigner, map[string]any{
				"iss": iss, "sub": "repo:org/repo", "aud": "sts.amazonaws.com", "repository": "org/repo",
				"exp": now.Add(tt.expOff).Unix(),
				"iat": now.Add(tt.iatOff).Unix(),
			})
			ex := newTestALBExtractor(testALBSigner, githubIssuerConfig(iss, "sts.amazonaws.com"), tt.leeway, 0, 0,
				validator.WithALBKeyEndpoint(srv.URL+"/%s"), validator.WithALBHTTPClient(&http.Client{Timeout: 5 * time.Second}))
			_, err := ex.Extract(context.Background(), validator.ExtractionInput{ALBOIDCData: token, AWSRegion: "us-east-1"})
			if tt.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
		})
	}
}

func TestALBExtractor_KeyResponseReadIsBounded(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	der, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	require.NoError(t, err)
	body := append(bytes.Repeat([]byte("\n"), 4096), pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})...)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(body) }))
	defer srv.Close()

	const iss = "https://idp.example.com"
	token := makeALBJWT(t, priv, "big-kid", testALBSigner, map[string]any{
		"iss": iss, "sub": "repo:org/repo", "aud": "sts.amazonaws.com", "repository": "org/repo",
		"exp": time.Now().Add(time.Minute).Unix(),
	})
	ex := newTestALBExtractor(testALBSigner, githubIssuerConfig(iss, "sts.amazonaws.com"), time.Second, 0, 0,
		validator.WithALBKeyEndpoint(srv.URL+"/%s"), validator.WithALBHTTPClient(srv.Client()))
	_, err = ex.Extract(context.Background(), validator.ExtractionInput{ALBOIDCData: token, AWSRegion: "us-east-1"})
	require.ErrorContains(t, err, "PEM")
}

func TestDelegatedNotBeforeOutsideInt64(t *testing.T) {
	const issuer, aud = "https://token.actions.githubusercontent.com", "sts.amazonaws.com"
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	der, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	require.NoError(t, err)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(keyPEM) }))
	t.Cleanup(srv.Close)

	iss := githubIssuerConfig(issuer, aud)
	apigw := newTestAPIGWExtractor(iss, 30*time.Second, 0, 0)
	alb := newTestALBExtractor(testALBSigner, iss, 30*time.Second, 0, 0,
		validator.WithALBKeyEndpoint(srv.URL+"/%s"), validator.WithALBHTTPClient(srv.Client()))
	now := time.Now()
	exp := now.Add(10 * time.Minute).Unix()

	for nbf, accept := range map[string]bool{"1e300": false, "1e19": false, "9.223372e18": false, "0": true, "-1": true, "0.5": true} {
		t.Run("apigw "+nbf, func(t *testing.T) {
			_, err := apigw.Extract(context.Background(), validator.ExtractionInput{AuthorizerClaims: map[string]string{
				"iss": issuer, "sub": "repo:org/repo:ref:refs/heads/main", "aud": aud, "repository": "org/repo",
				"iat": strconv.FormatInt(now.Unix(), 10), "exp": strconv.FormatInt(exp, 10), "nbf": nbf,
			}})
			assert.Equal(t, accept, err == nil, "err = %v", err)
		})
		t.Run("alb "+nbf, func(t *testing.T) {
			token := makeALBJWT(t, priv, "k1", testALBSigner, map[string]any{
				"iss": issuer, "sub": "repo:org/repo:ref:refs/heads/main", "aud": aud, "repository": "org/repo",
				"iat": now.Unix(), "exp": exp, "nbf": json.RawMessage(nbf),
			})
			_, err := alb.Extract(context.Background(), validator.ExtractionInput{ALBOIDCData: token, AWSRegion: "us-east-1"})
			assert.Equal(t, accept, err == nil, "err = %v", err)
		})
	}
}
