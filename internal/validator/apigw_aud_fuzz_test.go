package validator_test

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/boogy/aws-oidc-warden/internal/types"
	"github.com/boogy/aws-oidc-warden/internal/validator"
)

func FuzzAPIGWAudienceIsExactAndOpaque(f *testing.F) {
	for _, s := range [][2]string{
		{"sts.amazonaws.com", "sts.amazonaws.com"},
		{"[other sts.amazonaws.com]", "sts.amazonaws.com"},
		{"[internal]", "[internal]"},
		{"[]", "[]"},
		{"[ ]", "sts"},
		{"[team prod]", "team prod"},
		{"[a\tsts]", "sts"},
		{"[a\nsts]", "sts"},
		{"[a sts]", "sts"},
		{"[a  sts]", "sts"},
	} {
		f.Add(s[0], s[1])
	}
	f.Fuzz(func(t *testing.T, aud, want string) {
		if want == "" || aud == "" {
			t.Skip()
		}
		bracketed := len(aud) >= 2 && aud[0] == '[' && aud[len(aud)-1] == ']'
		var split []string
		if bracketed {
			split = strings.Split(aud[1:len(aud)-1], " ")
		}
		accept := aud == want || slices.Contains(split, want)

		iss := githubIssuerConfig("https://token.actions.githubusercontent.com", want)
		claims, err := newTestAPIGWExtractor(iss, 30*time.Second, 0, 0).Extract(context.Background(), validator.ExtractionInput{
			AuthorizerClaims: map[string]string{
				"iss":        "https://token.actions.githubusercontent.com",
				"sub":        "repo:org/repo:ref:refs/heads/main",
				"aud":        aud,
				"exp":        "9999999999",
				"iat":        "1000000000",
				"repository": "org/repo",
			},
		})
		if (err == nil) != accept {
			t.Fatalf("aud %q, audience %q: err = %v, want accepted = %v", aud, want, err, accept)
		}
		if err != nil {
			return
		}
		if !bracketed {
			if claims.Raw["aud"] != aud {
				t.Fatalf("plain aud %q stored as %#v", aud, claims.Raw["aud"])
			}
			return
		}
		vals, ok := claims.Raw["aud"].([]any)
		if !ok || len(vals) != len(split) {
			t.Fatalf("bracketed aud %q stored as %#v, want %d opaque values", aud, claims.Raw["aud"], len(split))
		}
		for i, v := range vals {
			if v != types.OpaqueClaim(split[i]) {
				t.Fatalf("aud %q value %d = %#v, want OpaqueClaim(%q) so none_of fails closed", aud, i, v, split[i])
			}
		}
		if !slices.Equal([]string(claims.Audience), split) {
			t.Fatalf("aud %q: Audience = %q, want %q", aud, claims.Audience, split)
		}
	})
}
