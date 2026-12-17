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
		_, _ = BuildSessionTags(ctx, raw, spec, true)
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
		tags, err := BuildSessionTags(context.Background(), map[string]any{"c": raw, "repository": "org/repo"}, spec, false)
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

var (
	botActorShape = regexp.MustCompile(`^([^\[\]]+)\[([^\[\]]+)\]$`)
	githubActor   = regexp.MustCompile(`^[A-Za-z0-9-]+(\[[A-Za-z0-9-]+\])?$`)
)

// A GitHub actor tag is the exact value, the X[Y] -> X:Y rewrite, or an error; two distinct GitHub-legal actors never share a tag.
func FuzzGitHubActorSessionTag(f *testing.F) {
	f.Add("dependabot[bot]", "dependabot")
	f.Add("github-actions[bot]", "octocat")
	f.Add("a[b]c", "[bot]")
	f.Add("a[[b]]", "a:b")
	f.Fuzz(func(t *testing.T, v1, v2 string) {
		tag := func(v string) (string, bool) {
			tags, err := BuildSessionTags(context.Background(), map[string]any{"actor": v}, map[string]string{"actor": "actor"}, true)
			if err != nil {
				if !errors.Is(err, ErrSessionTagUnrepresentable) || tags != nil {
					t.Fatalf("error %v must wrap the sentinel with no tags, got %v", err, tags)
				}
				return "", false
			}
			if v == "" {
				return "", false
			}
			if len(tags) != 1 {
				t.Fatalf("value %q: want one tag, got %v", v, tags)
			}
			got := *tags[0].Value
			m := botActorShape.FindStringSubmatch(v)
			if got != v && (m == nil || got != m[1]+":"+m[2]) {
				t.Fatalf("value %q tagged %q: neither exact nor the X[Y] rewrite", v, got)
			}
			return got, true
		}
		t1, ok1 := tag(v1)
		t2, ok2 := tag(v2)
		if ok1 && ok2 && v1 != v2 && t1 == t2 && githubActor.MatchString(v1) && githubActor.MatchString(v2) {
			t.Fatalf("GitHub actors %q and %q share tag %q", v1, v2, t1)
		}
	})
}
