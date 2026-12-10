package validator_test

// Token validation: parse, JWKS signature verification, the re-asserted
// issuer, audience ANY-match across one or many audiences, time bounds, and
// required_claims.
import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/boogy/aws-oidc-warden/internal/cache"
	"github.com/boogy/aws-oidc-warden/internal/config"
	"github.com/boogy/aws-oidc-warden/internal/types"
	"github.com/boogy/aws-oidc-warden/internal/validator"
	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

// MockCache is a mock implementation of the Cache interface
type MockCache struct {
	mock.Mock
}

func (m *MockCache) Get(ctx context.Context, key string) (*types.JWKS, bool) {
	args := m.Called(ctx, key)
	if args.Get(0) == nil {
		return nil, args.Bool(1)
	}
	return args.Get(0).(*types.JWKS), args.Bool(1)
}

func (m *MockCache) Set(ctx context.Context, key string, value *types.JWKS, ttl time.Duration) {
	m.Called(ctx, key, value, ttl)
}

// staticValidator builds a TokenValidator from a config that never hot-reloads,
// mirroring how most tests only care about a single fixed configuration.
func staticValidator(cfg *config.Config, c cache.Cache) *validator.TokenValidator {
	return validator.NewTokenValidator(config.NewStaticProvider(cfg), c)
}

// generateRSAKey creates an RSA key pair for testing
func generateRSAKey() (*rsa.PrivateKey, *rsa.PublicKey, error) {
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, nil, err
	}
	return privateKey, &privateKey.PublicKey, nil
}

// createJWKS generates a test JWKS with a single key
func createJWKS(keyID string, publicKey *rsa.PublicKey) *types.JWKS {
	n := base64.RawURLEncoding.EncodeToString(publicKey.N.Bytes())
	e := base64.RawURLEncoding.EncodeToString(big.NewInt(int64(publicKey.E)).Bytes())

	return &types.JWKS{
		Keys: []types.JSONWebKey{
			{
				KeyID:     keyID,
				KeyType:   "RSA",
				Algorithm: "RS256",
				Use:       "sig",
				N:         n,
				E:         e,
			},
		},
	}
}

// createGithubToken creates a test token signed with the given private key
func createGithubToken(privateKey *rsa.PrivateKey, keyID, issuer, audience, repository string) (string, error) {
	claims := &types.Claims{
		Issuer:    issuer,
		Subject:   repository,
		Audience:  jwt.ClaimStrings{audience},
		ExpiresAt: jwt.NewNumericDate(time.Now().Add(10 * time.Minute)),
		IssuedAt:  jwt.NewNumericDate(time.Now()),
		// Sub (depth-0) is what actually marshals to "sub" -- it shadows
		// RegisteredClaims.Subject above for JSON purposes.
		Sub:                  repository,
		Actor:                "testuser",
		ActorID:              "12345",
		Repository:           repository,
		RepositoryOwner:      "owner",
		RepositoryID:         "67890",
		RepositoryOwnerID:    "54321",
		RepositoryVisibility: "public",
		Workflow:             "Test Workflow",
		Ref:                  "refs/heads/main",
		RefType:              "branch",
		EventName:            "push",
	}

	token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	token.Header["kid"] = keyID

	tokenString, err := token.SignedString(privateKey)
	if err != nil {
		return "", err
	}

	return tokenString, nil
}

// signRawToken signs an arbitrary raw claim set, used to exercise non-github
// (generic) providers whose claims have no dedicated Go struct.
func signRawToken(t *testing.T, key *rsa.PrivateKey, kid string, claims jwt.MapClaims) string {
	t.Helper()
	token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	token.Header["kid"] = kid
	signed, err := token.SignedString(key)
	require.NoError(t, err)
	return signed
}

func TestNewTokenValidator_UnknownIssuerDenied(t *testing.T) {
	// A validator built from a config with no registered issuers must deny
	// every token — fail closed, not fail open.
	cfg := &config.Config{Cache: &config.Cache{TTL: time.Minute}}
	v := staticValidator(cfg, new(MockCache))
	require.NotNil(t, v)

	privateKey, _, err := generateRSAKey()
	require.NoError(t, err)
	token, err := createGithubToken(privateKey, "kid", "https://untrusted.example.com", "aud", "owner/repo")
	require.NoError(t, err)

	_, err = v.Validate(context.Background(), token)
	require.Error(t, err)
	assert.True(t, errors.Is(err, validator.ErrUnknownIssuer))
}

func TestValidate_Success(t *testing.T) {
	keyID := "test-key-id"
	issuer := "https://example.com"
	audience := "test-audience"
	repository := "owner/repo"

	privateKey, publicKey, err := generateRSAKey()
	require.NoError(t, err)

	jwks := createJWKS(keyID, publicKey)

	token, err := createGithubToken(privateKey, keyID, issuer, audience, repository)
	require.NoError(t, err)

	mockCache := new(MockCache)
	mockCache.On("Get", mock.Anything, issuer).Return(jwks, true)

	cfg := &config.Config{
		Issuers: []config.IssuerConfig{
			{Issuer: issuer, Provider: "github", Audiences: []string{audience}, RequiredClaims: []string{"repository"}},
		},
		RoleSessionName: "test",
		Cache:           &config.Cache{TTL: 10 * time.Minute},
	}
	require.NoError(t, cfg.Validate())

	v := staticValidator(cfg, mockCache)

	claims, err := v.Validate(context.Background(), token)
	require.NoError(t, err)
	require.NotNil(t, claims)
	assert.Equal(t, repository, claims.Repository)
	assert.Equal(t, repository, claims.Subject, "canonical subject defaults to the repository claim for provider github")
	assert.Equal(t, issuer, claims.Issuer)
	assert.Equal(t, audience, claims.Audience[0])

	mockCache.AssertExpectations(t)
}

func TestValidate_UnknownIssuer_JWKSNeverFetched(t *testing.T) {
	var fetchCount atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fetchCount.Add(1)
		http.NotFound(w, r)
	}))
	defer srv.Close()

	// The registry trusts a different issuer entirely; srv.URL is never
	// registered, so no discovery/JWKS request should ever reach it.
	cfg := &config.Config{
		Issuers: []config.IssuerConfig{
			{Issuer: "https://trusted.example.com", Provider: "github", Audiences: []string{"aud"}, RequiredClaims: []string{"repository"}},
		},
		RoleSessionName: "test",
		Cache:           &config.Cache{TTL: 10 * time.Minute},
	}
	require.NoError(t, cfg.Validate())
	v := staticValidator(cfg, cache.NewMemoryCache())

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	token := signToken(t, key, "k1", srv.URL, "aud")

	_, err = v.Validate(context.Background(), token)
	require.Error(t, err)
	assert.True(t, errors.Is(err, validator.ErrUnknownIssuer))
	assert.Equal(t, int32(0), fetchCount.Load(), "discovery/JWKS endpoint must never be hit for an unknown issuer")
}

func TestValidate_InvalidAudience(t *testing.T) {
	keyID := "test-key-id"
	issuer := "https://example.com"
	audience := "test-audience"
	wrongAudience := "wrong-audience"
	repository := "owner/repo"

	privateKey, publicKey, err := generateRSAKey()
	require.NoError(t, err)

	jwks := createJWKS(keyID, publicKey)

	token, err := createGithubToken(privateKey, keyID, issuer, wrongAudience, repository)
	require.NoError(t, err)

	mockCache := new(MockCache)
	mockCache.On("Get", mock.Anything, issuer).Return(jwks, true)

	cfg := &config.Config{
		Issuers: []config.IssuerConfig{
			{Issuer: issuer, Provider: "github", Audiences: []string{audience}, RequiredClaims: []string{"repository"}},
		},
		RoleSessionName: "test",
		Cache:           &config.Cache{TTL: 10 * time.Minute},
	}
	require.NoError(t, cfg.Validate())

	v := staticValidator(cfg, mockCache)

	claims, err := v.Validate(context.Background(), token)
	require.Error(t, err)
	assert.Nil(t, claims)
	assert.True(t, errors.Is(err, validator.ErrInvalidAudience))

	mockCache.AssertExpectations(t)
}

func TestValidate_TwoIssuerAudienceIsolation(t *testing.T) {
	keyA, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	jwksA := &types.JWKS{Keys: []types.JSONWebKey{jwkFromKey("ka", &keyA.PublicKey)}}
	srvA := oidcServer(t, func() *types.JWKS { return jwksA })

	keyB, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	jwksB := &types.JWKS{Keys: []types.JSONWebKey{jwkFromKey("kb", &keyB.PublicKey)}}
	srvB := oidcServer(t, func() *types.JWKS { return jwksB })

	cfg := &config.Config{
		Issuers: []config.IssuerConfig{
			{Issuer: srvA.URL, Provider: "github", Audiences: []string{"aud-a"}, RequiredClaims: []string{"repository"}},
			{Issuer: srvB.URL, Provider: "github", Audiences: []string{"aud-b"}, RequiredClaims: []string{"repository"}},
		},
		RoleSessionName:      "test",
		Cache:                &config.Cache{TTL: 10 * time.Minute},
		AllowInsecureIssuers: true,
	}
	require.NoError(t, cfg.Validate())
	v := staticValidator(cfg, cache.NewMemoryCache())

	// Issuer A accepts its own audience.
	tokenAOK := signToken(t, keyA, "ka", srvA.URL, "aud-a")
	claims, err := v.Validate(context.Background(), tokenAOK)
	require.NoError(t, err)
	assert.Equal(t, "owner/repo", claims.Repository)

	// "aud-b" is valid for issuer B, but must NOT leak into issuer A's
	// acceptance just because the string matches — each issuer's audience
	// set is isolated.
	tokenAWrongAud := signToken(t, keyA, "ka", srvA.URL, "aud-b")
	_, err = v.Validate(context.Background(), tokenAWrongAud)
	require.Error(t, err)
	assert.True(t, errors.Is(err, validator.ErrInvalidAudience))

	// Issuer B accepts its own audience via its own JWKS/key.
	tokenBOK := signToken(t, keyB, "kb", srvB.URL, "aud-b")
	claims, err = v.Validate(context.Background(), tokenBOK)
	require.NoError(t, err)
	assert.Equal(t, "owner/repo", claims.Repository)
}

func TestValidate_MissingRequiredClaims(t *testing.T) {
	keyID := "test-key-id"
	issuer := "https://example.com"
	audience := "test-audience"
	emptyRepository := ""

	privateKey, publicKey, err := generateRSAKey()
	require.NoError(t, err)

	jwks := createJWKS(keyID, publicKey)

	token, err := createGithubToken(privateKey, keyID, issuer, audience, emptyRepository)
	require.NoError(t, err)

	mockCache := new(MockCache)
	mockCache.On("Get", mock.Anything, issuer).Return(jwks, true)

	cfg := &config.Config{
		Issuers: []config.IssuerConfig{
			{Issuer: issuer, Provider: "github", Audiences: []string{audience}, RequiredClaims: []string{"repository"}},
		},
		RoleSessionName: "test",
		Cache:           &config.Cache{TTL: 10 * time.Minute},
	}
	require.NoError(t, cfg.Validate())

	v := staticValidator(cfg, mockCache)

	claims, err := v.Validate(context.Background(), token)
	require.Error(t, err)
	assert.Nil(t, claims)
	assert.True(t, errors.Is(err, validator.ErrMissingRequiredClaim))

	mockCache.AssertExpectations(t)
}

func TestValidate_GenericProvider_SubjectMappingIgnoresRogueClaim(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	jwks := &types.JWKS{Keys: []types.JSONWebKey{jwkFromKey("k1", &key.PublicKey)}}
	srv := oidcServer(t, func() *types.JWKS { return jwks })

	cfg := &config.Config{
		Issuers: []config.IssuerConfig{
			{
				Issuer:         srv.URL,
				Provider:       "generic",
				Audiences:      []string{"aud"},
				ClaimMappings:  map[string]string{"subject": "project_path"},
				RequiredClaims: []string{"project_path"},
			},
		},
		RoleSessionName:      "test",
		Cache:                &config.Cache{TTL: 10 * time.Minute},
		AllowInsecureIssuers: true,
	}
	require.NoError(t, cfg.Validate())
	v := staticValidator(cfg, cache.NewMemoryCache())

	token := signRawToken(t, key, "k1", jwt.MapClaims{
		"iss":          srv.URL,
		"sub":          "group/project",
		"aud":          "aud",
		"exp":          time.Now().Add(10 * time.Minute).Unix(),
		"iat":          time.Now().Unix(),
		"project_path": "group/project",
		"repository":   "attacker/repo", // rogue claim; must never become the canonical subject
	})

	claims, err := v.Validate(context.Background(), token)
	require.NoError(t, err)
	assert.Equal(t, "group/project", claims.Subject, "canonical subject must come from claim_mappings.subject, not a same-named GitHub claim")
	assert.Empty(t, claims.Repository, "generic provider must not populate GitHub-specific struct fields")
	assert.Equal(t, "attacker/repo", claims.Raw["repository"], "raw claim is preserved for inspection but never trusted as canonical identity")
}

func TestValidate_TokenTooLarge(t *testing.T) {
	cfg := &config.Config{
		Issuers: []config.IssuerConfig{
			{Issuer: "https://example.com", Provider: "github", Audiences: []string{"aud"}, RequiredClaims: []string{"repository"}},
		},
		RoleSessionName: "test",
		MaxTokenBytes:   10,
		Cache:           &config.Cache{TTL: time.Minute},
	}
	require.NoError(t, cfg.Validate())

	v := staticValidator(cfg, new(MockCache))

	_, err := v.Validate(context.Background(), strings.Repeat("a", 100))
	require.Error(t, err)
	assert.True(t, errors.Is(err, validator.ErrTokenTooLarge))
}

func TestValidate_SignatureInvalid(t *testing.T) {
	keyID := "test-key-id"
	issuer := "https://example.com"
	audience := "test-audience"

	// The JWKS advertises signingKey's public key...
	signingKey, publicKey, err := generateRSAKey()
	require.NoError(t, err)
	jwks := createJWKS(keyID, publicKey)

	// ...but the token is actually signed with a different key under the same
	// kid, so the kid lookup succeeds yet signature verification must fail.
	wrongKey, _, err := generateRSAKey()
	require.NoError(t, err)
	token, err := createGithubToken(wrongKey, keyID, issuer, audience, "owner/repo")
	require.NoError(t, err)
	_ = signingKey

	mockCache := new(MockCache)
	mockCache.On("Get", mock.Anything, issuer).Return(jwks, true)

	cfg := &config.Config{
		Issuers: []config.IssuerConfig{
			{Issuer: issuer, Provider: "github", Audiences: []string{audience}, RequiredClaims: []string{"repository"}},
		},
		RoleSessionName: "test",
		Cache:           &config.Cache{TTL: 10 * time.Minute},
	}
	require.NoError(t, cfg.Validate())

	v := staticValidator(cfg, mockCache)

	claims, err := v.Validate(context.Background(), token)
	require.Error(t, err)
	assert.Nil(t, claims)
	assert.Contains(t, err.Error(), "jwt parse error")

	mockCache.AssertExpectations(t)
}

func TestFetchJWKS_CacheHit(t *testing.T) {
	issuer := "https://example.com"

	_, publicKey, err := generateRSAKey()
	require.NoError(t, err)
	jwks := createJWKS("test-key-id", publicKey)

	mockCache := new(MockCache)
	mockCache.On("Get", mock.Anything, issuer).Return(jwks, true)

	cfg := &config.Config{Cache: &config.Cache{TTL: 10 * time.Minute}}
	v := staticValidator(cfg, mockCache)

	result, err := v.FetchJWKS(context.Background(), issuer)
	require.NoError(t, err)
	assert.Equal(t, jwks, result)

	mockCache.AssertExpectations(t)
}

func TestFetchJWKS_CacheMiss(t *testing.T) {
	_, publicKey, err := generateRSAKey()
	require.NoError(t, err)
	jwks := createJWKS("test-key-id", publicKey)

	var srvURL string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/.well-known/openid-configuration" {
			config := struct {
				Issuer  string `json:"issuer"`
				JwksURI string `json:"jwks_uri"`
			}{
				Issuer:  srvURL,
				JwksURI: fmt.Sprintf("http://%s/jwks", r.Host),
			}
			w.Header().Set("Content-Type", "application/json")
			if err := json.NewEncoder(w).Encode(config); err != nil {
				http.Error(w, fmt.Sprintf("Failed to encode config: %v", err), http.StatusInternalServerError)
				return
			}
			return
		}

		if r.URL.Path == "/jwks" {
			w.Header().Set("Content-Type", "application/json")
			if err := json.NewEncoder(w).Encode(jwks); err != nil {
				http.Error(w, fmt.Sprintf("Failed to encode JWKS: %v", err), http.StatusInternalServerError)
				return
			}
			return
		}

		http.NotFound(w, r)
	}))
	defer server.Close()
	srvURL = server.URL

	mockCache := new(MockCache)
	mockCache.On("Get", mock.Anything, server.URL).Return(nil, false)
	mockCache.On("Set", mock.Anything, server.URL, mock.AnythingOfType("*types.JWKS"), mock.AnythingOfType("time.Duration")).Return()

	cfg := &config.Config{Cache: &config.Cache{TTL: 10 * time.Minute}, AllowInsecureIssuers: true}
	v := staticValidator(cfg, mockCache)

	result, err := v.FetchJWKS(context.Background(), server.URL)
	require.NoError(t, err)
	require.NotNil(t, result)
	assert.Len(t, result.Keys, 1)

	mockCache.AssertExpectations(t)
}

func TestFetchJWKS_EmptyJWKSRejected(t *testing.T) {
	var srvURL string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/.well-known/openid-configuration" {
			json.NewEncoder(w).Encode(struct { //nolint:errcheck
				Issuer  string `json:"issuer"`
				JwksURI string `json:"jwks_uri"`
			}{Issuer: srvURL, JwksURI: fmt.Sprintf("http://%s/jwks", r.Host)})
			return
		}
		json.NewEncoder(w).Encode(&types.JWKS{Keys: []types.JSONWebKey{}}) //nolint:errcheck
	}))
	defer server.Close()
	srvURL = server.URL

	mockCache := new(MockCache)
	mockCache.On("Get", mock.Anything, server.URL).Return(nil, false)

	cfg := &config.Config{Cache: &config.Cache{TTL: 10 * time.Minute}, AllowInsecureIssuers: true}
	v := staticValidator(cfg, mockCache)

	_, err := v.FetchJWKS(context.Background(), server.URL)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "no keys")

	mockCache.AssertExpectations(t)
}

func TestFetchJWKS_TooManyKeysRejected(t *testing.T) {
	_, publicKey, err := generateRSAKey()
	require.NoError(t, err)
	n := base64.RawURLEncoding.EncodeToString(publicKey.N.Bytes())
	e := base64.RawURLEncoding.EncodeToString(big.NewInt(int64(publicKey.E)).Bytes())

	keys := make([]types.JSONWebKey, 21)
	for i := range keys {
		keys[i] = types.JSONWebKey{KeyID: fmt.Sprintf("key-%d", i), KeyType: "RSA", Algorithm: "RS256", Use: "sig", N: n, E: e}
	}
	oversizedJWKS := &types.JWKS{Keys: keys}

	var srvURL string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/.well-known/openid-configuration" {
			json.NewEncoder(w).Encode(struct { //nolint:errcheck
				Issuer  string `json:"issuer"`
				JwksURI string `json:"jwks_uri"`
			}{Issuer: srvURL, JwksURI: fmt.Sprintf("http://%s/jwks", r.Host)})
			return
		}
		json.NewEncoder(w).Encode(oversizedJWKS) //nolint:errcheck
	}))
	defer server.Close()
	srvURL = server.URL

	mockCache := new(MockCache)
	mockCache.On("Get", mock.Anything, server.URL).Return(nil, false)

	cfg := &config.Config{Cache: &config.Cache{TTL: 10 * time.Minute}, AllowInsecureIssuers: true}
	v := staticValidator(cfg, mockCache)

	_, err = v.FetchJWKS(context.Background(), server.URL)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "too many keys")

	mockCache.AssertExpectations(t)
}

func TestFetchJWKS_LargeOIDCDiscoveryRejected(t *testing.T) {
	// A discovery document larger than 1 MB must be rejected cleanly (not OOM).
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		// Write a syntactically valid JSON object padded well past 1 MB.
		w.Write([]byte(`{"jwks_uri":"` + "https://example.com/jwks" + `","padding":"`)) //nolint:errcheck
		padding := make([]byte, 2<<20)                                                  // 2 MB of zeros
		for i := range padding {
			padding[i] = 'x'
		}
		w.Write(padding)       //nolint:errcheck
		w.Write([]byte(`"}}`)) //nolint:errcheck
	}))
	defer server.Close()

	mockCache := new(MockCache)
	mockCache.On("Get", mock.Anything, server.URL).Return(nil, false)

	cfg := &config.Config{Cache: &config.Cache{TTL: 10 * time.Minute}, AllowInsecureIssuers: true}
	v := staticValidator(cfg, mockCache)

	_, err := v.FetchJWKS(context.Background(), server.URL)
	assert.Error(t, err)
}

func TestFetchJWKS_LargeJWKSRejected(t *testing.T) {
	// A JWKS payload larger than 1 MB must be rejected cleanly.
	var srvURL string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/.well-known/openid-configuration" {
			cfg := struct {
				Issuer  string `json:"issuer"`
				JwksURI string `json:"jwks_uri"`
			}{Issuer: srvURL, JwksURI: fmt.Sprintf("http://%s/jwks", r.Host)}
			json.NewEncoder(w).Encode(cfg) //nolint:errcheck
			return
		}
		// Return a JWKS body padded well past 1 MB.
		w.Write([]byte(`{"keys":[{"kty":"RSA","padding":"`)) //nolint:errcheck
		padding := make([]byte, 2<<20)
		for i := range padding {
			padding[i] = 'x'
		}
		w.Write(padding)        //nolint:errcheck
		w.Write([]byte(`"}]}`)) //nolint:errcheck
	}))
	defer server.Close()
	srvURL = server.URL

	mockCache := new(MockCache)
	mockCache.On("Get", mock.Anything, server.URL).Return(nil, false)

	cfg := &config.Config{Cache: &config.Cache{TTL: 10 * time.Minute}, AllowInsecureIssuers: true}
	v := staticValidator(cfg, mockCache)

	_, err := v.FetchJWKS(context.Background(), server.URL)
	assert.Error(t, err)
}

func TestGenKeyFunc(t *testing.T) {
	privateKey, publicKey, err := generateRSAKey()
	require.NoError(t, err)

	keyID := "test-key-id"
	jwks := createJWKS(keyID, publicKey)

	v := staticValidator(&config.Config{}, nil)

	token := jwt.New(jwt.SigningMethodRS256)
	token.Header["kid"] = keyID

	keyFunc := v.GenKeyFunc(jwks)
	key, err := keyFunc(token)
	require.NoError(t, err)
	assert.NotNil(t, key)

	testToken := jwt.New(jwt.SigningMethodRS256)
	testToken.Header["kid"] = keyID
	claims := jwt.RegisteredClaims{
		Subject: "test",
	}
	testToken = jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	testToken.Header["kid"] = keyID

	signedString, err := testToken.SignedString(privateKey)
	require.NoError(t, err)

	parsedToken, err := jwt.Parse(signedString, func(t *jwt.Token) (any, error) {
		return key, nil
	})

	require.NoError(t, err)
	assert.True(t, parsedToken.Valid)
}

func TestGenKeyFunc_RejectsRSAKeySizeOutOfBounds(t *testing.T) {
	shortKey, err := rsa.GenerateKey(rand.Reader, 1024)
	require.NoError(t, err)
	oversized := &rsa.PublicKey{N: new(big.Int).Lsh(big.NewInt(1), 16384), E: 65537}

	for _, tc := range []struct {
		name string
		pub  *rsa.PublicKey
		want string
	}{
		{"1024 bits", &shortKey.PublicKey, "RSA key too short"},
		{"16385 bits", oversized, "RSA key too long"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			jwks := createJWKS("k", tc.pub)
			v := staticValidator(&config.Config{}, nil)
			token := jwt.New(jwt.SigningMethodRS256)
			token.Header["kid"] = "k"

			_, err := v.GenKeyFunc(jwks)(token)
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.want)
		})
	}
}

func TestGenKeyFunc_MissingKID(t *testing.T) {
	_, publicKey, err := generateRSAKey()
	require.NoError(t, err)
	jwks := createJWKS("test-key-id", publicKey)

	v := staticValidator(&config.Config{}, nil)

	token := jwt.New(jwt.SigningMethodRS256)

	keyFunc := v.GenKeyFunc(jwks)
	key, err := keyFunc(token)
	require.Error(t, err)
	assert.Nil(t, key)
	assert.Contains(t, err.Error(), "missing or invalid kid")
}

func TestGenKeyFunc_KeyNotFound(t *testing.T) {
	_, publicKey, err := generateRSAKey()
	require.NoError(t, err)
	jwks := createJWKS("test-key-id", publicKey)

	v := staticValidator(&config.Config{}, nil)

	token := jwt.New(jwt.SigningMethodRS256)
	token.Header["kid"] = "wrong-key-id"

	keyFunc := v.GenKeyFunc(jwks)
	key, err := keyFunc(token)
	require.Error(t, err)
	assert.Nil(t, key)
	assert.Contains(t, err.Error(), "key not found")
}

// ---------- multiple audiences ----------

// TestValidate_AudienceMatchTableDriven exercises IssuerConfig.Audiences'
// ANY-match semantics across a range of configured audience sets and token
// audiences: any single matching audience must validate, and a token whose
// audience isn't in the configured set must always be rejected.
func TestValidate_AudienceMatchTableDriven(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	jwks := &types.JWKS{Keys: []types.JSONWebKey{jwkFromKey("k1", &key.PublicKey)}}
	srv := oidcServer(t, func() *types.JWKS { return jwks })

	tests := []struct {
		name                string
		configuredAudiences []string
		tokenAudience       string
		wantErr             bool
	}{
		{
			name:                "single configured audience, matching token",
			configuredAudiences: []string{"sts.amazonaws.com"},
			tokenAudience:       "sts.amazonaws.com",
			wantErr:             false,
		},
		{
			name:                "single configured audience, non-matching token",
			configuredAudiences: []string{"sts.amazonaws.com"},
			tokenAudience:       "attacker.example.com",
			wantErr:             true,
		},
		{
			name:                "multiple configured audiences, first matches",
			configuredAudiences: []string{"sts.amazonaws.com", "https://api.company.com", "internal.company.com"},
			tokenAudience:       "sts.amazonaws.com",
			wantErr:             false,
		},
		{
			name:                "multiple configured audiences, middle matches",
			configuredAudiences: []string{"sts.amazonaws.com", "https://api.company.com", "internal.company.com"},
			tokenAudience:       "https://api.company.com",
			wantErr:             false,
		},
		{
			name:                "multiple configured audiences, last matches",
			configuredAudiences: []string{"sts.amazonaws.com", "https://api.company.com", "internal.company.com"},
			tokenAudience:       "internal.company.com",
			wantErr:             false,
		},
		{
			name:                "multiple configured audiences, none match",
			configuredAudiences: []string{"sts.amazonaws.com", "https://api.company.com", "internal.company.com"},
			tokenAudience:       "not-in-the-list.example.com",
			wantErr:             true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := githubIssuer(srv.URL, tt.configuredAudiences...)
			require.NoError(t, cfg.Validate())

			v := validator.NewTokenValidator(config.NewStaticProvider(cfg), cache.NewMemoryCache())

			token := signToken(t, key, "k1", srv.URL, tt.tokenAudience)
			claims, err := v.Validate(context.Background(), token)

			if tt.wantErr {
				assert.Error(t, err)
				assert.Nil(t, claims)
				return
			}
			require.NoError(t, err)
			require.NotNil(t, claims)
			assert.Equal(t, "owner/repo", claims.Repository)
			assert.Contains(t, claims.Audience, tt.tokenAudience)
		})
	}
}

// TestValidate_EmptyAudiencesConfiguredDeniesEverything guards against a
// config-level regression: an issuer with no configured audiences (which
// config.Validate() itself rejects) must not be reachable at runtime even if
// it somehow is — audienceMatches denies on an empty expected set, as
// defense in depth against a mis-cloned config bypassing Validate().
func TestValidate_EmptyAudiencesConfiguredDeniesEverything(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	jwks := &types.JWKS{Keys: []types.JSONWebKey{jwkFromKey("k1", &key.PublicKey)}}
	srv := oidcServer(t, func() *types.JWKS { return jwks })

	// Hand-built, deliberately bypassing config.Validate() (which would
	// reject an issuer with zero audiences) to test the runtime guard itself.
	cfg := &config.Config{
		Issuers: []config.IssuerConfig{
			{Issuer: srv.URL, Provider: "github", RequiredClaims: []string{"repository"}},
		},
		Cache:                &config.Cache{TTL: 10 * time.Minute},
		AllowInsecureIssuers: true,
	}

	v := validator.NewTokenValidator(config.NewStaticProvider(cfg), cache.NewMemoryCache())

	token := signToken(t, key, "k1", srv.URL, "sts.amazonaws.com")
	_, err = v.Validate(context.Background(), token)
	assert.Error(t, err)
}

// encoding/json matches field names case-insensitively, so the routing peek
// sees "ISS"; the verified-claims check must still deny it.
func TestValidate_PeekRoutingNeverLoosensVerification(t *testing.T) {
	const issuer = "https://example.com"
	privateKey, publicKey, err := generateRSAKey()
	require.NoError(t, err)
	jwks := createJWKS("kid", publicKey)

	cfg := &config.Config{
		Issuers: []config.IssuerConfig{
			{Issuer: issuer, Provider: "github", Audiences: []string{"aud"}, RequiredClaims: []string{"repository"}},
		},
		RoleSessionName: "test",
		Cache:           &config.Cache{TTL: 10 * time.Minute},
	}
	require.NoError(t, cfg.Validate())

	now := time.Now()
	base := func() jwt.MapClaims {
		return jwt.MapClaims{
			"aud": "aud", "repository": "o/r",
			"exp": now.Add(5 * time.Minute).Unix(), "iat": now.Unix(), "nbf": now.Unix(),
		}
	}
	tests := []struct {
		name   string
		claims func() jwt.MapClaims
	}{
		{"upper-case ISS key only", func() jwt.MapClaims { c := base(); c["ISS"] = issuer; return c }},
		{"ISS routes but iss names another issuer", func() jwt.MapClaims {
			c := base()
			c["ISS"] = issuer
			c["iss"] = "https://other.example.com"
			return c
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := cache.NewMemoryCache()
			c.Set(context.Background(), issuer, jwks, time.Minute)
			v := staticValidator(cfg, c)
			_, err := v.Validate(context.Background(), signRawToken(t, privateKey, "kid", tt.claims()))
			require.Error(t, err)
		})
	}
}
