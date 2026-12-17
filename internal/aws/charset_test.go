package aws

import (
	"context"
	"errors"
	"regexp"
	"strings"
	"testing"

	"github.com/boogy/aws-oidc-warden/internal/utils"
	"github.com/stretchr/testify/assert"
)

var (
	refTagCharset = regexp.MustCompile(`^[A-Za-z0-9 _.:/=+@-]*$`)
)

// charsetInputs covers every rune through U+024F plus edge strings, invalid UTF-8 and trailing newlines.
func charsetInputs() []string {
	var in []string
	for r := rune(0); r <= 0x24F; r++ {
		in = append(in, string(r), "a"+string(r)+"b")
	}
	in = append(in,
		"", "abc", "owner/repo", "refs/heads/main", "a b", "a\n", "\na", "a\r\n", "é", "世界", "😀",
		"\xff", "ab\xc3", "a\x00b", "ａ", "٣", "_", "-", "+", "=", ",", ".", "@", ":", "/", " ",
		"{}", "a*b", "a#b", "a;b", "a\\b", "a'b", "a\"b", "a<b>", "a?b", "a&b", "a%b", "a|b", "a~b", "a^b", "a`b", "a$b", "a!b", "a(b)", "a[b]",
		strings.Repeat("a", 300),
	)
	return in
}

func TestValidSessionTagString_MatchesRegex(t *testing.T) {
	for _, s := range charsetInputs() {
		assert.Equal(t, refTagCharset.MatchString(s), validSessionTagString(s), "input %q", s)
	}
}

func TestSessionName_MatchesAuditFit(t *testing.T) {
	a := &AwsConsumer{}
	inputs := append(charsetInputs(),
		strings.Repeat("a", 64), strings.Repeat("a", 65), strings.Repeat("é", 33), "ok-name_1.2@x=y,z+w",
		strings.Repeat("a", 63)+"/", strings.Repeat("a", 64)+"/",
	)
	for _, s := range inputs {
		want := s
		if !utils.ValidSTSName(s) {
			want = utils.FitSTSName(s)
		}
		assert.Equal(t, want, a.SessionName(context.Background(), s), "input %q", s)
	}
}

func BenchmarkSessionName(b *testing.B) {
	a := &AwsConsumer{}
	ctx := context.Background()
	b.ReportAllocs()
	for b.Loop() {
		a.SessionName(ctx, "aow-acme-api-1234567890")
	}
}

func BenchmarkBuildSessionTags(b *testing.B) {
	raw := map[string]any{"repository": "acme/api", "actor": "octocat", "ref": "refs/heads/main", "run_id": float64(1234567890), "sha": "0123456789abcdef0123456789abcdef01234567"}
	spec := map[string]string{"repo": "repository", "actor": "actor", "ref": "ref", "run": "run_id", "sha": "sha"}
	ctx := context.Background()
	b.ReportAllocs()
	for b.Loop() {
		_, _ = BuildSessionTags(ctx, raw, spec)
	}
}

// A present, non-empty claim yields its exact value as a valid tag or an error; never a silently missing or altered tag.
func FuzzBuildSessionTags(f *testing.F) {
	for _, s := range []string{"refs/heads/main", "refs/heads/dev#1", "", "a\n", "é", strings.Repeat("a", 257)} {
		f.Add(s, "ref", 0.0, false)
	}
	f.Add("x", "bad key!", 9007199254740992.0, true)
	f.Fuzz(func(t *testing.T, value, key string, num float64, useNum bool) {
		if key == "repo" {
			t.Skip()
		}
		var raw any = value
		if useNum {
			raw = num
		}
		spec := map[string]string{key: "c", "repo": "repository"}
		tags, err := BuildSessionTags(context.Background(), map[string]any{"c": raw, "repository": "org/repo"}, spec)
		if err != nil {
			if !errors.Is(err, ErrSessionTagUnrepresentable) || tags != nil {
				t.Fatalf("error %v must wrap the sentinel with no tags, got %v", err, tags)
			}
			return
		}
		got := map[string]string{}
		for _, tag := range tags {
			got[*tag.Key] = *tag.Value
			if len(*tag.Value) > maxSessionTagValLen || !refTagCharset.MatchString(*tag.Value) {
				t.Fatalf("invalid tag value %q", *tag.Value)
			}
		}
		if want := utils.FormatClaimValue(raw); want != "" {
			if v, ok := got[key]; !ok || v != want {
				t.Fatalf("tag %q = %q, %v; want exact %q", key, v, ok, want)
			}
		} else if _, ok := got[key]; ok {
			t.Fatalf("empty claim produced tag %q", key)
		}
	})
}
