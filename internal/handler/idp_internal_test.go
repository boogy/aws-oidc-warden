package handler

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/boogy/aws-oidc-warden/internal/aws"
	"github.com/boogy/aws-oidc-warden/internal/config"
	gtypes "github.com/boogy/aws-oidc-warden/internal/types"
	"github.com/boogy/aws-oidc-warden/internal/utils"
	"github.com/stretchr/testify/require"
)

func TestCheckDurationAndCeiling(t *testing.T) {
	tests := []struct {
		name      string
		requested int32
		ceiling   time.Duration
		wantErr   error
	}{
		{"7200 under 4h", 7200, 4 * time.Hour, nil},
		{"over ceiling", 18000, 4 * time.Hour, ErrDurationExceedsCap},
		{"default ceiling blocks 2h", 7200, time.Hour, ErrDurationExceedsCap},
		{"43200 under default", 43200, time.Hour, ErrDurationExceedsCap},
		{"43200 under 12h", 43200, 12 * time.Hour, nil},
		{"too short", 600, 12 * time.Hour, ErrInvalidDuration},
		{"too long", 43201, 12 * time.Hour, ErrInvalidDuration},
		{"negative", -1, 12 * time.Hour, ErrInvalidDuration},
		{"exact min", 900, time.Hour, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := checkDuration(tt.requested)
			if err == nil {
				err = checkCeiling(tt.requested, tt.ceiling)
			}
			if tt.wantErr != nil {
				require.ErrorIs(t, err, tt.wantErr)
				return
			}
			require.NoError(t, err)
		})
	}
}

func TestResolveSessionName(t *testing.T) {
	tests := []struct {
		name       string
		fixed      string
		requested  string
		want       string
		wantSource string
		allow      bool
		wantErr    error
	}{
		{"mapping name", "fixed", "", "fixed", "mapping", true, nil},
		{"mapping overrides request", "fixed", "asked", "fixed", "mapping", true, nil},
		{"invalid request ignored for mapping name", "fixed", "bad name!", "fixed", "mapping", true, nil},
		{"request", "", "asked", "asked", "request", true, nil},
		{"request ignored without opt-in", "", "asked", "fallback", "default", false, nil},
		{"invalid request ignored without opt-in", "", "bad name!", "fallback", "default", false, nil},
		{"invalid chars", "", "no spaces!", "", "", true, ErrInvalidSessionName},
		{"too short", "", "a", "", "", true, ErrInvalidSessionName},
		{"too long", "", strings.Repeat("a", 65), "", "", true, ErrInvalidSessionName},
		{"global default", "", "", "fallback", "default", true, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, source, err := resolveSessionName(tt.fixed, tt.requested, "fallback", tt.allow)
			if tt.wantErr != nil {
				require.ErrorIs(t, err, tt.wantErr)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tt.want, got)
			require.Equal(t, tt.wantSource, source)
		})
	}
}

func TestRenderSourceIdentity(t *testing.T) {
	const gh = "https://token.actions.githubusercontent.com"
	const ghHost = "token.actions.githubusercontent.com"
	long := strings.Repeat("r", 65)
	tail := func(raw ...string) string { return sourceIdentityTail(raw) }
	tests := []struct {
		name      string
		tmpl      string
		overflow  string
		issuer    string
		subject   string
		claims    map[string]any
		want      string
		wantTrunc bool
		wantErr   error
	}{
		{"request id", "{request_id}", "", gh, "s", nil, "req-1", false, nil},
		{"subject altered gets hash", "{subject}", "", gh, "org/repo", nil, "org=repo" + tail("org/repo"), false, nil},
		{"subject unaltered no hash", "{subject}", "", gh, "orgrepo", nil, "orgrepo", false, nil},
		{"claim", "{claim:repository}", "", gh, "s", map[string]any{"repository": "org/repo"}, "org=repo" + tail("org/repo"), false, nil},
		{"issuer host", "{issuer}", "", gh, "s", nil, ghHost, false, nil},
		{"default template shape", "{issuer}:{subject}", "", gh, "org/repo", nil, ghHost + "=org=repo" + tail(ghHost, "org/repo"), false, nil},
		{"default template fits 16-char github subject", "{issuer}:{subject}", config.IdPOverflowReject, gh, "octo-org/api-svc", nil, ghHost + "=octo-org=api-svc" + tail(ghHost, "octo-org/api-svc"), false, nil},
		{"default template truncates long github subject", "{issuer}:{subject}", "", gh, "octo-org/api-service", nil, (ghHost + "=octo-org=api-service")[:52] + tail(ghHost, "octo-org/api-service"), true, nil},
		{"default template rejects long github subject", "{issuer}:{subject}", config.IdPOverflowReject, gh, "octo-org/api-service", nil, "", false, ErrIdPSourceIdentityInvalid},
		{"altered value overflowing only with tail rejects", "{subject}", config.IdPOverflowReject, gh, strings.Repeat("r", 60) + "/x", nil, "", false, ErrIdPSourceIdentityInvalid},
		{"over 64 truncate", "{claim:repository}", config.IdPOverflowTruncate, gh, "s", map[string]any{"repository": long}, strings.Repeat("r", 52) + tail(long), true, nil},
		{"over 64 reject", "{claim:repository}", config.IdPOverflowReject, gh, "s", map[string]any{"repository": long}, "", false, ErrIdPSourceIdentityInvalid},
		{"under 2", "{claim:repository}", "", gh, "s", map[string]any{"repository": "a"}, "", false, ErrIdPSourceIdentityInvalid},
		{"under 2 altered gets hash", "{subject}", "", gh, "/", nil, "=" + tail("/"), false, nil},
		{"missing claim", "{claim:repository}", "", gh, "s", map[string]any{}, "", false, ErrIdPSourceIdentityInvalid},
		{"null claim", "{claim:actor}-gh", "", gh, "s", map[string]any{"actor": nil}, "", false, ErrIdPSourceIdentityInvalid},
		{"empty claim", "{claim:actor}-gh", "", gh, "s", map[string]any{"actor": ""}, "", false, ErrIdPSourceIdentityInvalid},
		{"empty list claim", "{claim:actor}-gh", "", gh, "s", map[string]any{"actor": []any{}}, "", false, ErrIdPSourceIdentityInvalid},
		{"list of empty strings claim", "{claim:actor}-gh", "", gh, "s", map[string]any{"actor": []any{"", ""}}, "", false, ErrIdPSourceIdentityInvalid},
		{"list of empty lists claim", "{claim:actor}-gh", "", gh, "s", map[string]any{"actor": []any{[]any{""}}}, "", false, ErrIdPSourceIdentityInvalid},
		{"list with an empty and a value claim", "{claim:actor}-gh", "", gh, "s", map[string]any{"actor": []any{"", "a"}}, "==a=-gh" + tail("[ a]"), false, nil},
		{"list of nulls claim", "{claim:actor}-gh", "", gh, "s", map[string]any{"actor": []any{nil, nil}}, "", false, ErrIdPSourceIdentityInvalid},
		{"empty object claim", "{claim:actor}-gh", "", gh, "s", map[string]any{"actor": map[string]any{}}, "", false, ErrIdPSourceIdentityInvalid},
		{"list claim", "{claim:actor}-gh", "", gh, "s", map[string]any{"actor": []any{"a", "b"}}, "=a=b=-gh" + tail("[a b]"), false, nil},
		{"object claim", "{claim:actor}-gh", "", gh, "s", map[string]any{"actor": map[string]any{"k": "v"}}, "map=k=v=-gh" + tail("map[k:v]"), false, nil},
		{"apigw opaque empty list claim", "{claim:groups}", "", gh, "s", map[string]any{"groups": gtypes.OpaqueClaim("[ ]")}, "", false, ErrIdPSourceIdentityInvalid},
		{"apigw opaque empty object claim", "{claim:groups}", "", gh, "s", map[string]any{"groups": gtypes.OpaqueClaim("map[]")}, "", false, ErrIdPSourceIdentityInvalid},
		{"apigw opaque nested empty claim", "{claim:groups}", "", gh, "s", map[string]any{"groups": gtypes.OpaqueClaim("[[] <nil> map[] [[]]]")}, "", false, ErrIdPSourceIdentityInvalid},
		{"apigw opaque nested value claim", "{claim:groups}", "", gh, "s", map[string]any{"groups": gtypes.OpaqueClaim("[[] map[:]]")}, "====map====" + tail("[[] map[:]]"), false, nil},
		{"apigw opaque list claim", "{claim:groups}", "", gh, "s", map[string]any{"groups": gtypes.OpaqueClaim("[team-a team-b]")}, "=team-a=team-b=" + tail("[team-a team-b]"), false, nil},
		{"apigw multi-value aud renders as in self mode", "{claim:aud}", "", gh, "s", map[string]any{"aud": []string{"[a b]", "a", "b"}}, "=a=b=" + tail("[a b]"), false, nil},
		{"apigw empty aud list", "{claim:aud}", "", gh, "s", map[string]any{"aud": []string{"[]"}}, "", false, ErrIdPSourceIdentityInvalid},
		{"list with inexact number", "{claim:n}", "", gh, "s", map[string]any{"n": []any{"a", float64(1 << 53)}}, "", false, ErrIdPSourceIdentityInvalid},
		{"object with inexact number", "{claim:n}", "", gh, "s", map[string]any{"n": map[string]any{"k": []any{float64(-(1 << 53))}}}, "", false, ErrIdPSourceIdentityInvalid},
		{"bool claim", "{claim:v}-gh", "", gh, "s", map[string]any{"v": true}, "true-gh", false, nil},
		{"claim of non-string type", "{claim:n}", "", gh, "s", map[string]any{"n": 42}, "42", false, nil},
		{"largest exact numeric claim", "{claim:n}", "", gh, "s", map[string]any{"n": float64(9007199254740991)}, "9007199254740991", false, nil},
		{"inexact numeric claim", "{claim:n}", "", gh, "s", map[string]any{"n": float64(1 << 53)}, "", false, ErrIdPSourceIdentityInvalid},
		{"unparsable issuer", "{issuer}", "", "://bad", "s", nil, "", false, ErrIdPSourceIdentityInvalid},
		{"hostless issuer", "{issuer}:{subject}", "", "a.example.com", "s", nil, "", false, ErrIdPSourceIdentityInvalid},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, truncated, err := parseSourceIdentity(tt.tmpl, tt.overflow).render("req-1", tt.issuer, tt.subject, tt.claims)
			if tt.wantErr != nil {
				require.ErrorIs(t, err, tt.wantErr)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tt.want, got)
			require.Equal(t, tt.wantTrunc, truncated)
			if tt.wantTrunc {
				require.Len(t, got, utils.MaxSTSNameLen)
			}
		})
	}

	render := func(tmpl, issuer, subject string) string {
		got, _, err := parseSourceIdentity(tmpl, "").render("req-1", issuer, subject, nil)
		require.NoError(t, err)
		return got
	}
	t.Run("two issuers same subject differ", func(t *testing.T) {
		require.NotEqual(t,
			render("{issuer}:{subject}", "https://a.example", "org/repo"),
			render("{issuer}:{subject}", "https://b.example", "org/repo"))
	})
	t.Run("same host different path differ", func(t *testing.T) {
		require.NotEqual(t,
			render("{issuer}:{subject}", "https://kc.example.com/realms/a", "x"),
			render("{issuer}:{subject}", "https://kc.example.com/realms/b", "x"))
	})
	t.Run("trailing slash ignored", func(t *testing.T) {
		require.Equal(t, render("{issuer}", "https://a.example/", "x"), render("{issuer}", "https://a.example", "x"))
	})
	claimPair := func(tmpl, a, b string) string {
		got, _, err := parseSourceIdentity(tmpl, "").render("r", gh, "s", map[string]any{"a": a, "b": b})
		require.NoError(t, err)
		return got
	}
	t.Run("separator inside value differs", func(t *testing.T) {
		require.NotEqual(t, claimPair("{claim:a}:{claim:b}", "x=y", "z"), claimPair("{claim:a}:{claim:b}", "x", "y=z"))
	})
	t.Run("adjacent placeholders differ", func(t *testing.T) {
		require.NotEqual(t, claimPair("{claim:a}{claim:b}", "x", "yz"), claimPair("{claim:a}{claim:b}", "xy", "z"))
	})
	t.Run("value without separator byte keeps no hash", func(t *testing.T) {
		require.Equal(t, "xg=yh", claimPair("{claim:a}:{claim:b}", "xg", "yh"))
	})
	t.Run("a/b vs a=b differ", func(t *testing.T) {
		require.NotEqual(t, render("{subject}", gh, "a/b"), render("{subject}", gh, "a=b"))
	})
	t.Run("truncated values sharing a prefix differ", func(t *testing.T) {
		prefix := strings.Repeat("r", 70)
		require.NotEqual(t, render("{subject}", gh, prefix+"a"), render("{subject}", gh, prefix+"b"))
	})
	t.Run("tail separates value boundaries", func(t *testing.T) {
		a, _, err := parseSourceIdentity("{subject}{claim:x}", "").render("r", gh, "a/", map[string]any{"x": "b"})
		require.NoError(t, err)
		b, _, err := parseSourceIdentity("{subject}{claim:x}", "").render("r", gh, "a", map[string]any{"x": "/b"})
		require.NoError(t, err)
		require.NotEqual(t, a, b)
	})
	t.Run("tail is STS-safe", func(t *testing.T) {
		require.Regexp(t, `^\+[\w-]{11}$`, tail("a/b"))
	})
}

func TestExchangeError(t *testing.T) {
	tests := []struct {
		name string
		in   error
		want error
	}{
		{"denied", aws.ErrWebIdentityDenied, ErrIdPExchangeDenied},
		{"unavailable", aws.ErrWebIdentityUnavailable, ErrIdPExchangeUnavailable},
		{"duration exceeds role max", aws.ErrWebIdentityDurationExceedsRoleMax, ErrDurationExceedsRoleMax},
		{"packed policy too large", aws.ErrWebIdentityPackedPolicyTooLarge, ErrIdPTokenTooLarge},
		{"unknown", errors.New("boom"), ErrAssumeRoleFailed},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			in := fmt.Errorf("x: %w", tt.in)
			got := exchangeError(in)
			require.ErrorIs(t, got, tt.want)
			require.NotErrorIs(t, got, tt.in)
		})
	}
}
