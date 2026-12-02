package config

import (
	"fmt"
	"runtime"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

const bIss = "https://token.actions.githubusercontent.com"

// buildCfg builds nLiteral "acme/repoN" and nWild "acme/teamN-.*" mappings under one owner, sharing conditions.
func buildCfg(b *testing.B, nLiteral, nWild int) *Config {
	return buildCfgShape(b, nLiteral, nWild, false)
}

// buildCfgShape is buildCfg with distinct giving each mapping its own ref and actor regexes (literals skip compilation).
func buildCfgShape(b *testing.B, nLiteral, nWild int, distinct bool) *Config {
	cfg := &Config{}
	require.NoError(b, cfg.MergeBytes([]byte(scaleYAML(nLiteral, nWild, distinct)), "yaml"))
	return cfg
}

func scaleYAML(nLiteral, nWild int, distinct bool) string {
	var sb strings.Builder
	sb.WriteString(`
role_session_name: "aow"
issuers:
  - issuer: "` + bIss + `"
    provider: "github"
    audiences: ["sts.amazonaws.com"]
    claim_mappings: {subject: "sub"}
default_issuer: "` + bIss + `"
role_mappings:
`)
	cond := func(i int) string {
		ref, actor := "refs/heads/main", "release-bot"
		if distinct {
			ref, actor = fmt.Sprintf("refs/heads/(main|release-%d/.*)", i), fmt.Sprintf("release-bot-%d-.*", i)
		}
		return `    session_policy: "{}"
    conditions:
      ref: "` + ref + `"
      event_name: ["push", "workflow_dispatch"]
      runner_environment: "github-hosted"
      any_of:
        - actor: "` + actor + `"
        - repository: "acme/.*"
`
	}
	for i := range nLiteral {
		fmt.Fprintf(&sb, "  - subject: \"acme/repo%d\"\n    roles: [\"arn:aws:iam::123456789012:role/r%d\"]\n%s", i, i, cond(i))
	}
	for i := range nWild {
		fmt.Fprintf(&sb, "  - subject: \"acme/team%d-.*\"\n    roles: [\"arn:aws:iam::123456789012:role/w%d\"]\n%s", i, i, cond(nLiteral+i))
	}
	return sb.String()
}

func claimsFor(subject string) map[string]any {
	return map[string]any{
		"sub": subject, "repository": subject,
		"ref": "refs/heads/main", "event_name": "push",
		"runner_environment": "github-hosted", "actor": "someone",
	}
}

// Full per-request decision, exactly what processor.go calls.
func decide(b *testing.B, cfg *Config, subject, role string, claims map[string]any) {
	d := cfg.Authorize(bIss, subject, role, claims)
	if !d.Matched {
		b.Fatal("no match")
	}
	d.SessionPolicy()
	d.RoleSessionName()
}

// All-literal: the dominant real shape. Should be O(1) via the exact bucket.
func BenchmarkDecideLiteral(b *testing.B) {
	for _, n := range []int{100, 1000, 5000, 10000} {
		b.Run(fmt.Sprintf("repos=%d", n), func(b *testing.B) {
			cfg := buildCfg(b, n, 0)
			subject := fmt.Sprintf("acme/repo%d", n/2)
			role := fmt.Sprintf("arn:aws:iam::123456789012:role/r%d", n/2)
			claims := claimsFor(subject)
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				decide(b, cfg, subject, role, claims)
			}
		})
	}
}

// Realistic mix: mostly literal, some wildcard teams, all one owner.
func BenchmarkDecideMixed(b *testing.B) {
	for _, w := range []int{10, 100, 500} {
		b.Run(fmt.Sprintf("literal=2000,wild=%d", w), func(b *testing.B) {
			cfg := buildCfg(b, 2000, w)
			subject := "acme/repo1000"
			role := "arn:aws:iam::123456789012:role/r1000"
			claims := claimsFor(subject)
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				decide(b, cfg, subject, role, claims)
			}
		})
	}
}

// Non-one-pass patterns (regexp.LiteralPrefix() is empty for them) used to land
// in the always-scanned "any" bucket; the parse tree files them by owner.
func BenchmarkDecideNonOnePass(b *testing.B) {
	for _, n := range []int{100, 1000} {
		b.Run(fmt.Sprintf("patterns=%d", n), func(b *testing.B) {
			var sb strings.Builder
			sb.WriteString(`
role_session_name: "aow"
issuers:
  - issuer: "` + bIss + `"
    provider: "github"
    audiences: ["sts.amazonaws.com"]
    claim_mappings: {subject: "sub"}
default_issuer: "` + bIss + `"
role_mappings:
`)
			for i := range n {
				fmt.Fprintf(&sb, "  - subject: \"repo:acme%d/.*-prod\"\n    roles: [\"arn:aws:iam::123456789012:role/r%d\"]\n", i, i)
			}
			cfg := &Config{}
			require.NoError(b, cfg.MergeBytes([]byte(sb.String()), "yaml"))
			subject := fmt.Sprintf("repo:acme%d/web-prod", n/2)
			role := fmt.Sprintf("arn:aws:iam::123456789012:role/r%d", n/2)
			claims := claimsFor(subject)
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				decide(b, cfg, subject, role, claims)
			}
		})
	}
}

// Cold start / remote-refresh cost: parse + Validate a large config.
func BenchmarkValidateLarge(b *testing.B) {
	for _, shape := range []string{"shared", "distinct"} {
		for _, n := range []int{1000, 5000, 10000} {
			b.Run(fmt.Sprintf("%s/repos=%d", shape, n), func(b *testing.B) {
				cfg := buildCfgShape(b, n, 0, shape == "distinct")
				b.ReportAllocs()
				b.ResetTimer()
				for i := 0; i < b.N; i++ {
					if err := cfg.Validate(); err != nil {
						b.Fatal(err)
					}
				}
			})
		}
	}
}

type loadShape struct {
	name string
	yaml func() string
}

var loadShapes = []loadShape{
	{"shared/repos=5000", func() string { return scaleYAML(5000, 0, false) }},
	{"shared/repos=10000", func() string { return scaleYAML(10000, 0, false) }},
	{"distinct/repos=5000", func() string { return scaleYAML(5000, 0, true) }},
	{"distinct/repos=10000", func() string { return scaleYAML(10000, 0, true) }},
	{"role_pattern/roles=10000,patterns=250", func() string { return rpScaleYAML(10000, 250) }},
	{"role_pattern/roles=40000,patterns=1000", func() string { return rpScaleYAML(40000, 1000) }},
	{"role_pattern/roles=100000,patterns=2500", func() string { return rpScaleYAML(100000, 2500) }},
}

// Full load from YAML bytes: parse, decode and Validate, as at cold start.
func BenchmarkLoad(b *testing.B) {
	for _, s := range loadShapes {
		b.Run(s.name, func(b *testing.B) {
			data := []byte(s.yaml())
			b.ReportAllocs()
			for b.Loop() {
				require.NoError(b, (&Config{}).MergeBytes(data, "yaml"))
			}
		})
	}
}

// Resident heap of a loaded, validated config, reported as heap-MiB.
func BenchmarkLoadFootprint(b *testing.B) {
	for _, s := range loadShapes {
		b.Run(s.name, func(b *testing.B) {
			data := []byte(s.yaml())
			var mib float64
			for b.Loop() {
				var before, after runtime.MemStats
				runtime.GC()
				runtime.ReadMemStats(&before)
				cfg := &Config{}
				require.NoError(b, cfg.MergeBytes(data, "yaml"))
				runtime.GC()
				runtime.ReadMemStats(&after)
				runtime.KeepAlive(cfg)
				mib = float64(after.HeapAlloc-before.HeapAlloc) / (1 << 20)
			}
			b.ReportMetric(mib, "heap-MiB")
		})
	}
}

// Parallel decide: many concurrent requests against ONE config snapshot.
// Guards the shared-*regexp.Regexp memo against matcher-pool contention.
func BenchmarkDecideParallel(b *testing.B) {
	cfg := buildCfg(b, 2000, 100)
	subject := "acme/repo1000"
	role := "arn:aws:iam::123456789012:role/r1000"
	claims := claimsFor(subject)
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			d := cfg.Authorize(bIss, subject, role, claims)
			if !d.Matched {
				b.Fatal("no match")
			}
			d.SessionPolicy()
			d.RoleSessionName()
		}
	})
}
