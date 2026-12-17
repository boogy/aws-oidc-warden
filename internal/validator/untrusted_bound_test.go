package validator_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/boogy/aws-oidc-warden/internal/config"
	"github.com/boogy/aws-oidc-warden/internal/validator"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Worst case: a 256-byte value quoted with %q expands at most 4x, plus fixed message text.
const maxUntrustedErrLen = 4*256 + 256

// Unverified iss, kid and signer must not carry a caller-sized payload into errors, logs and audit Reason.
func TestUnverifiedValuesBoundedInErrors(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	rsaKey, _, err := generateRSAKey()
	require.NoError(t, err)

	selfErr := func(iss string) error {
		v := staticValidator(&config.Config{Cache: &config.Cache{TTL: time.Minute}}, new(MockCache))
		token, err := createGithubToken(rsaKey, "kid", iss, "aud", "owner/repo")
		require.NoError(t, err)
		_, err = v.Validate(context.Background(), token)
		return err
	}
	albErr := func(kid, signer string) error {
		token := makeALBJWT(t, priv, kid, signer, map[string]any{"repository": "org/repo", "exp": time.Now().Add(time.Hour).Unix()})
		ex := newTestALBExtractor(testALBSigner, githubIssuerConfig("https://token.actions.githubusercontent.com", "sts.amazonaws.com"), 30*time.Second, 0, 0)
		_, err := ex.Extract(context.Background(), validator.ExtractionInput{ALBOIDCData: token, AWSRegion: "us-east-1"})
		return err
	}

	tests := []struct {
		name     string
		err      func() error
		sentinel error
		wantFull string
	}{
		{name: "oversize iss", err: func() error { return selfErr("https://" + strings.Repeat("a", 5000)) }, sentinel: validator.ErrUnknownIssuer},
		{name: "oversize escaping iss", err: func() error { return selfErr(strings.Repeat("\x01", 800)) }, sentinel: validator.ErrUnknownIssuer},
		{name: "short iss unchanged", err: func() error { return selfErr("https://untrusted.example.com") }, sentinel: validator.ErrUnknownIssuer, wantFull: `"https://untrusted.example.com"`},
		{name: "oversize invalid kid", err: func() error { return albErr(strings.Repeat("\x01", 5000), testALBSigner) }},
		{name: "oversize valid-charset kid", err: func() error { return albErr(strings.Repeat("a", 5000), testALBSigner) }},
		{name: "short invalid kid unchanged", err: func() error { return albErr("../etc/passwd", testALBSigner) }, wantFull: `"../etc/passwd"`},
		{name: "oversize signer", err: func() error { return albErr("good-kid", strings.Repeat("\x01", 5000)) }},
		{name: "short signer unchanged", err: func() error { return albErr("good-kid", "arn:other") }, wantFull: `"arn:other"`},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.err()
			require.Error(t, err)
			if tc.sentinel != nil {
				assert.True(t, errors.Is(err, tc.sentinel), "sentinel lost: %v", err)
			}
			msg := err.Error()
			assert.LessOrEqual(t, len(msg), maxUntrustedErrLen, "error carries %d bytes", len(msg))
			assert.True(t, utf8.ValidString(msg))
			if tc.wantFull != "" {
				assert.Contains(t, msg, tc.wantFull)
			}
		})
	}
}
