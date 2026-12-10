package config

import (
	"context"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// hotReloadRace hot-reloads a fragment-backed config from two goroutines while
// four readers authorize with claims the fragment's conditions must reject.
//
// A config_fragment's *Condition is reused across snapshots (applyFragments
// keeps the parsed fragment between reloads) and compileConditionAt mutates
// each node in place (cond.compiled = cond.compiled[:0]). Readers take the
// served snapshot through Get() with no lock, so a shared condition can be
// observed transiently blank — and a blank node is TRUE, which passes the gate.
// cloneCondition, which copies into effective-private memory before compiling,
// is what prevents it.
//
// Run under -race: no data race, and no grant of prod under denied claims.
func hotReloadRace(t *testing.T, conditions string, denied []map[string]any, allowed ...map[string]any) {
	t.Helper()

	const iss = "https://token.actions.githubusercontent.com"
	const prod = "arn:aws:iam::111111111111:role/prod"

	fragPath := filepath.Join(t.TempDir(), "frag.yaml")
	if err := os.WriteFile(fragPath, []byte(`
role_mappings:
  - subject: "acme/app"
    roles: ["`+prod+`"]
    conditions:
`+conditions), 0o600); err != nil {
		t.Fatal(err)
	}

	base := &Config{
		Issuers:         []IssuerConfig{{Issuer: iss, Provider: "github", Audiences: []string{"sts.amazonaws.com"}}},
		DefaultIssuer:   iss,
		RoleSessionName: "test",
		ConfigFragments: []string{fragPath},
	}
	if err := base.Validate(); err != nil {
		t.Fatal(err)
	}

	p := NewProvider(base, time.Nanosecond, "", nil) // every MaybeRefresh is "due"
	ctx := context.Background()
	if err := p.Refresh(ctx); err != nil {
		t.Fatal(err)
	}

	var stop atomic.Bool
	var bypasses atomic.Int64
	var wg, reloaders sync.WaitGroup

	for range 2 {
		reloaders.Go(func() {
			for range 500 {
				p.MaybeRefresh(ctx)
			}
		})
	}
	for i := range 4 {
		wg.Go(func() {
			claims := denied[i%len(denied)]
			for !stop.Load() {
				ok, roles := p.Get().AuthorizeRoles(iss, "acme/app", claims)
				if !ok {
					continue
				}
				for _, r := range roles {
					if r == prod {
						bypasses.Add(1)
					}
				}
			}
		})
	}

	reloaders.Wait()
	stop.Store(true)
	wg.Wait()

	if n := bypasses.Load(); n > 0 {
		t.Fatalf("%d authorization bypasses: prod granted under claims its conditions reject, "+
			"while a condition was transiently blank during reload", n)
	}

	// Sanity: all the reloading did not break the grants that should hold.
	for _, claims := range allowed {
		if ok, _ := p.Get().AuthorizeRoles(iss, "acme/app", claims); !ok {
			t.Fatalf("prod should still be authorized for %v", claims)
		}
	}
}

func TestHotReloadConditionRace(t *testing.T) {
	hotReloadRace(t,
		`      ref: "refs/heads/main"`+"\n",
		[]map[string]any{{"ref": "refs/heads/attacker"}},
		map[string]any{"ref": "refs/heads/main"},
	)
}

// TestHotReloadNestedConditionRace is what pins the recursion in
// cloneCondition. A SHALLOW clone leaves the nested nodes shared and still
// passes the flat test above, because that condition has no children.
func TestHotReloadNestedConditionRace(t *testing.T) {
	hotReloadRace(t, `      any_of:
        - all_of:
            - event_name: "push"
            - ref: "refs/heads/main"
        - all_of:
            - event_name: "workflow_dispatch"
            - actor: ["release-bot"]
      none_of:
        - runner_environment: "sandbox"
`,
		// One shape no any_of member accepts, and one a member accepts but the
		// none_of vetoes.
		[]map[string]any{
			{"event_name": "push", "ref": "refs/heads/attacker"},
			{"event_name": "push", "ref": "refs/heads/main", "runner_environment": "sandbox"},
		},
		map[string]any{"event_name": "push", "ref": "refs/heads/main"},
		map[string]any{"event_name": "workflow_dispatch", "actor": "release-bot"},
	)
}

func TestCloneConditionDeepCopiesNestedGroups(t *testing.T) {
	leaf := func() *Condition { return &Condition{Ref: Patterns{"refs/heads/main"}} }
	orig := &Condition{AllOf: []*Condition{leaf()}, AnyOf: []*Condition{leaf()}, NoneOf: []*Condition{leaf()}}
	c := cloneCondition(orig)
	for name, pair := range map[string][2][]*Condition{
		"all_of":  {orig.AllOf, c.AllOf},
		"any_of":  {orig.AnyOf, c.AnyOf},
		"none_of": {orig.NoneOf, c.NoneOf},
	} {
		if len(pair[1]) != 1 || pair[0][0] == pair[1][0] {
			t.Errorf("%s: clone shares nested node with original", name)
		}
	}
}
