package validator

import (
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha512"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/boogy/aws-oidc-warden/internal/config"
	"github.com/golang-jwt/jwt/v5"
)

const gateALBSigner = "arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/test/abc"

func TestCheckClaimsLifetimeCapMeasuredFromIAT(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	spec := &issuerSpec{Issuer: "https://i", Provider: "github", Audiences: []string{"a"}}
	b := claimBounds{maxLifetime: time.Hour}

	for _, tc := range []struct {
		name     string
		iat, exp time.Duration
		wantErr  error
	}{
		{"exp-now under cap but exp-iat over cap", -90 * time.Minute, 10 * time.Minute, ErrTokenLifetimeExceeded},
		{"exp-iat exactly at cap", -50 * time.Minute, 10 * time.Minute, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := jwt.MapClaims{
				"sub": "s", "aud": "a", "repository": "o/r",
				"iat": float64(now.Add(tc.iat).Unix()), "exp": float64(now.Add(tc.exp).Unix()),
			}
			_, err := checkAndNormalizeClaims(raw, spec, b, now)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("err = %v, want %v", err, tc.wantErr)
			}
		})
	}
}

func albGateToken(t *testing.T, method jwt.SigningMethod, key any, kid string) string {
	t.Helper()
	tok := jwt.NewWithClaims(method, jwt.MapClaims{
		"iss": "https://token.actions.githubusercontent.com", "sub": "repo:org/repo:ref:refs/heads/main",
		"aud": "sts.amazonaws.com", "exp": time.Now().Add(time.Hour).Unix(), "iat": time.Now().Unix(),
		"repository": "org/repo",
	})
	if kid != "" {
		tok.Header["kid"] = kid
	}
	tok.Header["signer"] = gateALBSigner
	mc := tok.Claims.(jwt.MapClaims)
	tok.Header["iss"], tok.Header["client"], tok.Header["exp"] = mc["iss"], mc["aud"], mc["exp"]
	signed, err := tok.SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	return signed
}

func albGateExtractor(keyURLFmt string, client *http.Client) *ALBExtractor {
	leeway := 30 * time.Second
	cfg := &config.Config{
		Issuers: []config.IssuerConfig{{Issuer: "https://token.actions.githubusercontent.com", Provider: "github",
			Audiences: []string{"sts.amazonaws.com"}, RequiredClaims: []string{"repository"}}},
		RoleSessionName: "test",
		JWTLeeway:       &leeway,
		JWTValidation:   config.JWTValidation{ALBExpectedSigner: gateALBSigner},
	}
	return NewALBExtractor(config.NewStaticProvider(cfg), WithALBKeyEndpoint(keyURLFmt), WithALBHTTPClient(client))
}

func TestALBExtractRejectsInvalidKidBeforeKeyFetch(t *testing.T) {
	priv, pubPEM := newTestKeyPEM(t)

	for _, tc := range []struct {
		name string
		kid  string
	}{
		{"path traversal", "../../etc/passwd"},
		{"slash", "a/b"},
		{"dot", "a.b"},
		{"query", "k?x=1"},
		{"percent escape", "k%2f"},
		{"space", "a b"},
		{"non-ascii letter", "kéy"},
		{"over 128 chars", strings.Repeat("a", 129)},
		{"absent", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var hits atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				hits.Add(1)
				_, _ = w.Write(pubPEM)
			}))
			defer srv.Close()
			a := albGateExtractor(srv.URL+"/%s", srv.Client())

			_, err := a.Extract(context.Background(), ExtractionInput{
				ALBOIDCData: albGateToken(t, jwt.SigningMethodES256, priv, tc.kid), AWSRegion: "us-east-1",
			})
			if err == nil || !strings.Contains(err.Error(), "invalid characters") {
				t.Fatalf("err = %v, want invalid kid rejection", err)
			}
			if hits.Load() != 0 {
				t.Fatalf("key endpoint hit %d times for rejected kid", hits.Load())
			}
		})
	}
}

func TestALBExtractRejectsCritHeaderBeforeKeyFetch(t *testing.T) {
	priv, pubPEM := newTestKeyPEM(t)
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		_, _ = w.Write(pubPEM)
	}))
	defer srv.Close()
	a := albGateExtractor(srv.URL+"/%s", srv.Client())

	for _, crit := range []any{[]string{"unknown-ext"}, []string{}, "x"} {
		tok := jwt.NewWithClaims(jwt.SigningMethodES256, jwt.MapClaims{"iss": "x", "exp": time.Now().Add(time.Hour).Unix()})
		tok.Header["kid"], tok.Header["signer"], tok.Header["crit"] = "k1", gateALBSigner, crit
		signed, err := tok.SignedString(priv)
		if err != nil {
			t.Fatal(err)
		}
		_, err = a.Extract(context.Background(), ExtractionInput{ALBOIDCData: signed, AWSRegion: "us-east-1"})
		if err == nil || !strings.Contains(err.Error(), "crit") {
			t.Fatalf("crit %v: err = %v, want crit rejection", crit, err)
		}
	}
	if hits.Load() != 0 {
		t.Fatalf("key endpoint hit %d times for crit token", hits.Load())
	}
}

func TestALBExtractAcceptsOnlyES256(t *testing.T) {
	priv, pubPEM := newTestKeyPEM(t)
	rsaPriv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}

	// The library cannot sign ES384 with a P-256 key, so sign SHA-384 by hand.
	es384 := func() string {
		hdr := `{"alg":"ES384","typ":"JWT","kid":"real","signer":"` + gateALBSigner + `"}`
		body := fmt.Sprintf(`{"iss":"https://token.actions.githubusercontent.com","sub":"repo:org/repo:ref:refs/heads/main","aud":"sts.amazonaws.com","exp":%d,"iat":%d,"repository":"org/repo"}`,
			time.Now().Add(time.Hour).Unix(), time.Now().Unix())
		enc := base64.RawURLEncoding
		signing := enc.EncodeToString([]byte(hdr)) + "." + enc.EncodeToString([]byte(body))
		digest := sha512.Sum384([]byte(signing))
		r, s, err := ecdsa.Sign(rand.Reader, priv, digest[:])
		if err != nil {
			t.Fatal(err)
		}
		sig := make([]byte, 96)
		r.FillBytes(sig[:48])
		s.FillBytes(sig[48:])
		return signing + "." + enc.EncodeToString(sig)
	}

	for _, tc := range []struct {
		name    string
		token   string
		wantErr bool
	}{
		{"ES256 accepted", albGateToken(t, jwt.SigningMethodES256, priv, "real"), false},
		{"ES384 rejected", es384(), true},
		{"RS256 rejected", albGateToken(t, jwt.SigningMethodRS256, rsaPriv, "real"), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(pubPEM) }))
			defer srv.Close()
			a := albGateExtractor(srv.URL+"/%s", srv.Client())

			_, err := a.Extract(context.Background(), ExtractionInput{ALBOIDCData: tc.token, AWSRegion: "us-east-1"})
			if (err != nil) != tc.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tc.wantErr)
			}
			if tc.wantErr && !strings.Contains(err.Error(), "verification failed") {
				t.Fatalf("err = %v, want verification failure", err)
			}
		})
	}
}

func writeJSON(w http.ResponseWriter, body string) {
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(body))
}

func TestFetchJWKSRejectsInsecureURLsWhenNotAllowed(t *testing.T) {
	t.Run("discovered jwks_uri over http", func(t *testing.T) {
		var plainHits atomic.Int32
		plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			plainHits.Add(1)
			writeJSON(w, `{"keys":[{"kty":"RSA","kid":"k","n":"AQAB","e":"AQAB"}]}`)
		}))
		defer plain.Close()
		var tlsURL string
		tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			writeJSON(w, fmt.Sprintf(`{"issuer":%q,"jwks_uri":%q}`, tlsURL, plain.URL+"/jwks"))
		}))
		defer tlsSrv.Close()
		tlsURL = tlsSrv.URL

		v := ssrfTestValidator(false)
		v.httpc = tlsSrv.Client()
		_, err := v.fetchJWKS(context.Background(), &issuerSpec{Issuer: tlsURL}, false)
		if err == nil || !strings.Contains(err.Error(), "invalid jwks_uri") {
			t.Fatalf("err = %v, want invalid jwks_uri", err)
		}
		if plainHits.Load() != 0 {
			t.Fatalf("insecure jwks_uri fetched %d times", plainHits.Load())
		}
	})

	t.Run("re-discovered jwks_uri over http", func(t *testing.T) {
		var plainHits atomic.Int32
		plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			plainHits.Add(1)
			writeJSON(w, `{"keys":[{"kty":"RSA","kid":"k","n":"AQAB","e":"AQAB"}]}`)
		}))
		defer plain.Close()
		var tlsURL string
		var discoveries atomic.Int32
		tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/.well-known/openid-configuration":
				uri := tlsURL + "/gone"
				if discoveries.Add(1) > 1 {
					uri = plain.URL + "/jwks"
				}
				writeJSON(w, fmt.Sprintf(`{"issuer":%q,"jwks_uri":%q}`, tlsURL, uri))
			default:
				http.NotFound(w, r)
			}
		}))
		defer tlsSrv.Close()
		tlsURL = tlsSrv.URL

		v := ssrfTestValidator(false)
		v.httpc = tlsSrv.Client()
		_, err := v.fetchJWKS(context.Background(), &issuerSpec{Issuer: tlsURL}, false)
		if err == nil {
			t.Fatal("expected the 404 from the first jwks_uri to surface")
		}
		if discoveries.Load() != 2 {
			t.Fatalf("discoveries = %d, want 2", discoveries.Load())
		}
		if plainHits.Load() != 0 {
			t.Fatalf("insecure re-discovered jwks_uri fetched %d times", plainHits.Load())
		}
	})

	t.Run("http issuer", func(t *testing.T) {
		var hits atomic.Int32
		plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			hits.Add(1)
			http.NotFound(w, nil)
		}))
		defer plain.Close()

		v := ssrfTestValidator(false)
		v.httpc = &http.Client{}
		_, err := v.discoverJWKSURI(context.Background(), &issuerSpec{Issuer: plain.URL})
		if err == nil || !strings.Contains(err.Error(), "invalid issuer URL") {
			t.Fatalf("err = %v, want invalid issuer URL", err)
		}
		if hits.Load() != 0 {
			t.Fatalf("insecure issuer fetched %d times", hits.Load())
		}
	})
}

func TestDiscoveryDocumentReadIsBounded(t *testing.T) {
	for _, tc := range []struct {
		name    string
		padding int
		wantErr bool
	}{
		{"small document", 1 << 10, false},
		{"jwks_uri beyond 1 MiB", 2 << 20, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var srvURL string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				writeJSON(w, fmt.Sprintf(`{"issuer":%q,"pad":%q,"jwks_uri":%q}`,
					srvURL, strings.Repeat("a", tc.padding), srvURL+"/jwks"))
			}))
			defer srv.Close()
			srvURL = srv.URL

			uri, err := ssrfTestValidator(true).discoverJWKSURI(context.Background(), &issuerSpec{Issuer: srvURL})
			if (err != nil) != tc.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tc.wantErr)
			}
			if tc.wantErr && !strings.Contains(err.Error(), "failed to parse OIDC configuration") {
				t.Fatalf("err = %v, want parse failure", err)
			}
			if !tc.wantErr && uri != srvURL+"/jwks" {
				t.Fatalf("uri = %q", uri)
			}
		})
	}
}

func TestECCoordinateWidth(t *testing.T) {
	enc := base64.RawURLEncoding.EncodeToString
	for _, tc := range []struct {
		name    string
		raw     int
		wantErr bool
	}{
		{"short coordinate left-padded", 31, false},
		{"exact width", 32, false},
		{"one byte too wide", 33, true},
		{"far too wide", 4096, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := make([]byte, tc.raw)
			raw[len(raw)-1] = 1
			out, err := ecCoordinate(enc(raw), 32)
			if (err != nil) != tc.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tc.wantErr)
			}
			if !tc.wantErr && len(out) != 32 {
				t.Fatalf("len = %d, want 32", len(out))
			}
		})
	}
}

func TestDelegatedExtractorsAreDecidedByThePinnedConfig(t *testing.T) {
	priv, pubPEM := newTestKeyPEM(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(pubPEM) }))
	defer srv.Close()

	leeway := 30 * time.Second
	cfgFor := func(issuer string) *config.Config {
		return &config.Config{
			Issuers:       []config.IssuerConfig{{Issuer: issuer, Provider: "github", Audiences: []string{"sts.amazonaws.com"}}},
			JWTLeeway:     &leeway,
			JWTValidation: config.JWTValidation{ALBExpectedSigner: gateALBSigner},
		}
	}
	const issuer = "https://token.actions.githubusercontent.com"
	trusted, other := cfgFor(issuer), cfgFor("https://other.example")
	now := time.Now()

	for _, mode := range []struct {
		name  string
		build func(*config.Provider) ClaimsExtractorInterface
		input ExtractionInput
	}{
		{"apigw", func(p *config.Provider) ClaimsExtractorInterface { return NewAPIGWExtractor(p) },
			ExtractionInput{AuthorizerClaims: map[string]string{
				"iss": issuer, "aud": "sts.amazonaws.com", "sub": "s", "repository": "org/repo",
				"iat": fmt.Sprint(now.Unix()), "exp": fmt.Sprint(now.Add(10 * time.Minute).Unix()),
			}}},
		{"alb", func(p *config.Provider) ClaimsExtractorInterface {
			return NewALBExtractor(p, WithALBKeyEndpoint(srv.URL+"/%s"), WithALBHTTPClient(srv.Client()))
		}, ExtractionInput{ALBOIDCData: albGateToken(t, jwt.SigningMethodES256, priv, "kid-1"), AWSRegion: "us-east-1"}},
	} {
		t.Run(mode.name, func(t *testing.T) {
			in := mode.input
			in.Config = trusted
			if _, err := mode.build(config.NewStaticProvider(other)).Extract(context.Background(), in); err != nil {
				t.Errorf("pinned config trusts the issuer, got %v", err)
			}
			in.Config = other
			if _, err := mode.build(config.NewStaticProvider(trusted)).Extract(context.Background(), in); err == nil {
				t.Error("accepted an issuer the pinned config does not trust")
			}
		})
	}
}
