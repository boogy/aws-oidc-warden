package handler_test

// A reload rotating aud-v1 -> aud-v2 and retiring the role mapping must not mix generations within one request.

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	ststypes "github.com/aws/aws-sdk-go-v2/service/sts/types"
	"github.com/boogy/aws-oidc-warden/internal/cache"
	"github.com/boogy/aws-oidc-warden/internal/config"
	"github.com/boogy/aws-oidc-warden/internal/handler"
	"github.com/boogy/aws-oidc-warden/internal/types"
	"github.com/boogy/aws-oidc-warden/internal/validator"
	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/require"
)

const driftAllowedRole = "arn:aws:iam::111111111111:role/Allowed"

func driftJWK(kid string, pub *rsa.PublicKey) types.JSONWebKey {
	return types.JSONWebKey{
		KeyID: kid, KeyType: "RSA", Algorithm: "RS256", Use: "sig",
		N: base64.RawURLEncoding.EncodeToString(pub.N.Bytes()),
		E: base64.RawURLEncoding.EncodeToString(big.NewInt(int64(pub.E)).Bytes()),
	}
}

func driftSignToken(t *testing.T, key *rsa.PrivateKey, kid, issuer, audience string) string {
	t.Helper()
	claims := &types.Claims{
		Issuer: issuer, Subject: "owner/repo", Audience: jwt.ClaimStrings{audience},
		ExpiresAt: jwt.NewNumericDate(time.Now().Add(10 * time.Minute)),
		IssuedAt:  jwt.NewNumericDate(time.Now()),
		Sub:       "owner/repo", Repository: "owner/repo", Ref: "refs/heads/main",
	}
	token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	token.Header["kid"] = kid
	signed, err := token.SignedString(key)
	require.NoError(t, err)
	return signed
}

func driftOIDCServer(t *testing.T, jwks *types.JWKS) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(struct {
				Issuer  string `json:"issuer"`
				JwksURI string `json:"jwks_uri"`
			}{Issuer: "http://" + r.Host, JwksURI: fmt.Sprintf("http://%s/jwks", r.Host)})
		case "/jwks":
			_ = json.NewEncoder(w).Encode(jwks)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

type driftCall struct {
	role string
}

type driftConsumer struct {
	mu    sync.Mutex
	calls []driftCall
}

func (c *driftConsumer) GetS3Object(context.Context, string, string) (io.ReadCloser, error) {
	return nil, fmt.Errorf("unused")
}

func (c *driftConsumer) GetS3ObjectIfChanged(context.Context, string, string, string, string) ([]byte, string, error) {
	return nil, "", errors.New("not implemented")
}
func (c *driftConsumer) GetRoleTags(context.Context, string) (map[string]string, error) {
	return nil, nil
}
func (c *driftConsumer) NoteTagAuthGrant(string) {}
func (c *driftConsumer) IsTargetAccountAllowed(context.Context, *config.Config, string) (bool, error) {
	return true, nil
}
func (c *driftConsumer) AssumeRoleWithWebIdentity(context.Context, string, string, string, *string, int32) (*ststypes.Credentials, error) {
	return nil, errors.New("not implemented")
}

func (c *driftConsumer) AssumeRole(_ context.Context, roleARN, _ string, _ *string, _ *int32, _ []ststypes.Tag, _ bool) (*ststypes.Credentials, error) {
	c.mu.Lock()
	c.calls = append(c.calls, driftCall{role: roleARN})
	c.mu.Unlock()
	return &ststypes.Credentials{
		AccessKeyId: awssdk.String("AKIA"), SecretAccessKey: awssdk.String("s"),
		SessionToken: awssdk.String("t"), Expiration: awssdk.Time(time.Now().Add(time.Hour)),
	}, nil
}

// gatedValidator parks Validate (the unpinned path) until the test has hot-reloaded the config.
type gatedValidator struct {
	*validator.TokenValidator
	entered chan struct{}
	proceed chan struct{}
}

func (g *gatedValidator) Validate(ctx context.Context, token string) (*types.Claims, error) {
	g.entered <- struct{}{}
	<-g.proceed
	return g.TokenValidator.Validate(ctx, token)
}

// driftGenA is the pristine base: audience aud-v1, role mapping present.
func driftGenA(issuer string) *config.Config {
	return &config.Config{
		Issuers: []config.IssuerConfig{{
			Issuer: issuer, Provider: "github", Audiences: []string{"aud-v1"},
			RequiredClaims: []string{"repository"},
		}},
		RoleSessionName:      "aws-oidc-warden",
		Cache:                &config.Cache{TTL: 10 * time.Minute},
		AllowInsecureIssuers: true,
		RoleMappings: []config.RoleMapping{{
			Subject: config.Patterns{"owner/repo"},
			Roles:   handler.RoleEntries(driftAllowedRole),
		}},
	}
}

// driftGenBJSON rotates the audience to aud-v2 and retires the role mapping in one push.
func driftGenBJSON(issuer string) []byte {
	return fmt.Appendf(nil, `{
		"issuers": [{"issuer": %q, "provider": "github", "audiences": ["aud-v2"], "required_claims": ["repository"]}],
		"role_mappings": []
	}`, issuer)
}

func driftGenAJSON(issuer string) []byte {
	return fmt.Appendf(nil, `{
		"issuers": [{"issuer": %q, "provider": "github", "audiences": ["aud-v1"], "required_claims": ["repository"]}],
		"role_mappings": [{"subject": "owner/repo", "roles": [%q]}]
	}`, issuer, driftAllowedRole)
}

func TestProcessRequestNeverAuthorizesAcrossGenerations(t *testing.T) {
	silenceDefaultLogger(t)
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	srv := driftOIDCServer(t, &types.JWKS{Keys: []types.JSONWebKey{driftJWK("k1", &key.PublicKey)}})

	base := driftGenA(srv.URL)
	require.NoError(t, base.Validate())

	var overlay atomic.Pointer[[]byte]
	genA := driftGenAJSON(srv.URL)
	overlay.Store(&genA)
	provider := config.NewProvider(base, time.Hour, "json", func(context.Context) ([]byte, error) {
		return *overlay.Load(), nil
	})

	gv := &gatedValidator{
		TokenValidator: validator.NewTokenValidator(provider, cache.NewMemoryCache()),
		entered:        make(chan struct{}),
		proceed:        make(chan struct{}),
	}
	consumer := &driftConsumer{}
	proc := handler.NewRequestProcessor(provider, consumer, validator.NewSelfExtractor(gv), nil, "test")

	token := driftSignToken(t, key, "k1", srv.URL, "aud-v2")
	done := make(chan error, 1)
	go func() {
		_, err := proc.ProcessRequest(context.Background(),
			&handler.RequestData{Token: token, Role: driftAllowedRole},
			validator.ExtractionInput{Token: token}, "req", noopLogger())
		done <- err
	}()

	select {
	case <-gv.entered:
		genB := driftGenBJSON(srv.URL)
		overlay.Store(&genB)
		require.NoError(t, provider.Refresh(context.Background()))
		close(gv.proceed)
		err = <-done
	case err = <-done:
	}

	require.Error(t, err, "aud-v2 token requesting the gen-A-only role must be denied")
	consumer.mu.Lock()
	defer consumer.mu.Unlock()
	require.Empty(t, consumer.calls, "cross-generation drift authorized %q", driftAllowedRole)
}

func noopLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

// silenceDefaultLogger mutes the slog default for the test.
func silenceDefaultLogger(t *testing.T) {
	t.Helper()
	prev := slog.Default()
	slog.SetDefault(noopLogger())
	t.Cleanup(func() { slog.SetDefault(prev) })
}

func TestDriftSanity_HappyPathAllows(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	jwks := &types.JWKS{Keys: []types.JSONWebKey{driftJWK("k1", &key.PublicKey)}}
	srv := driftOIDCServer(t, jwks)

	base := driftGenA(srv.URL)
	require.NoError(t, base.Validate())
	provider := config.NewStaticProvider(base)

	tv := validator.NewTokenValidator(provider, cache.NewMemoryCache())
	extractor := validator.NewSelfExtractor(tv)
	consumer := &driftConsumer{}
	proc := handler.NewRequestProcessor(provider, consumer, extractor, nil, "test")

	token := driftSignToken(t, key, "k1", srv.URL, "aud-v1")
	_, err = proc.ProcessRequest(context.Background(),
		&handler.RequestData{Token: token, Role: driftAllowedRole},
		validator.ExtractionInput{Token: token},
		"req", noopLogger())
	t.Logf("happy-path result: err=%v calls=%+v", err, consumer.calls)
	require.NoError(t, err, "happy path should ALLOW")

	// Now the drift token (aud-v2) against the SAME pure generation A: must deny.
	consumer.calls = nil
	badToken := driftSignToken(t, key, "k1", srv.URL, "aud-v2")
	_, err = proc.ProcessRequest(context.Background(),
		&handler.RequestData{Token: badToken, Role: driftAllowedRole},
		validator.ExtractionInput{Token: badToken},
		"req", noopLogger())
	t.Logf("pure-A with aud-v2 token result: err=%v calls=%+v", err, consumer.calls)
	require.Error(t, err, "pure generation A must reject an aud-v2 token")

	// Pure generation B (aud-v2, no role mappings) with the aud-v2 token: must deny too.
	genB := driftGenA(srv.URL)
	genB.Issuers[0].Audiences = []string{"aud-v2"}
	genB.RoleMappings = nil
	require.NoError(t, genB.Validate())
	providerB := config.NewStaticProvider(genB)
	tvB := validator.NewTokenValidator(providerB, cache.NewMemoryCache())
	extractorB := validator.NewSelfExtractor(tvB)
	consumerB := &driftConsumer{}
	procB := handler.NewRequestProcessor(providerB, consumerB, extractorB, nil, "test")
	_, err = procB.ProcessRequest(context.Background(),
		&handler.RequestData{Token: badToken, Role: driftAllowedRole},
		validator.ExtractionInput{Token: badToken},
		"req", noopLogger())
	t.Logf("pure-B with aud-v2 token result: err=%v calls=%+v", err, consumerB.calls)
	require.Error(t, err, "pure generation B must reject: no role mapping")
}
