package cache

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/boogy/aws-oidc-warden/internal/config"
	"github.com/boogy/aws-oidc-warden/internal/types"
	"github.com/boogy/aws-oidc-warden/internal/utils/clocktest"
)

func testJWKS(kid string) *types.JWKS {
	return &types.JWKS{Keys: []types.JSONWebKey{{KeyID: kid, KeyType: "RSA"}}}
}

// paddedJSON closes prefix's open string so the result is valid JSON of exactly size bytes.
func paddedJSON(prefix string, size int) string {
	return prefix + strings.Repeat("x", size-len(prefix)-2) + `"}`
}

func TestMemoryCacheRoundtrip(t *testing.T) {
	c := NewMemoryCache()

	if _, found := c.Get(context.Background(), "missing"); found {
		t.Fatal("expected miss for unknown key")
	}

	want := testJWKS("kid1")
	c.Set(context.Background(), "key1", want, time.Minute)

	got, found := c.Get(context.Background(), "key1")
	if !found {
		t.Fatal("expected hit after Set")
	}
	if got.Keys[0].KeyID != "kid1" {
		t.Fatalf("got kid %q, want kid1", got.Keys[0].KeyID)
	}
}

func TestMemoryCacheTTLExpiry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := NewMemoryCache().(*memoryCache)

		c.Set(context.Background(), "key1", testJWKS("kid1"), time.Second)
		time.Sleep(2 * time.Second)

		if _, found := c.Get(context.Background(), "key1"); found {
			t.Fatal("expected miss for expired entry")
		}

		c.local.mu.Lock()
		_, stillThere := c.local.entries["key1"]
		c.local.mu.Unlock()
		if stillThere {
			t.Fatal("expired entry should be removed on Get")
		}
	})
}

func TestMemoryCacheDefaultTTL(t *testing.T) {
	c := NewMemoryCache(WithMemoryDefaultTTL(time.Hour)).(*memoryCache)

	c.Set(context.Background(), "key1", testJWKS("kid1"), 0) // no TTL -> default

	c.local.mu.Lock()
	item := c.local.entries["key1"]
	c.local.mu.Unlock()

	if until := time.Until(item.expiration); until < 59*time.Minute {
		t.Fatalf("expected ~1h TTL from default, got %v", until)
	}
}

func TestMemoryCacheOptionsHonored(t *testing.T) {
	c := NewMemoryCache(WithMemoryMaxSize(1)).(*memoryCache)
	if c.local.maxSize != 1 {
		t.Fatalf("maxSize = %d, want 1", c.local.maxSize)
	}

	// Non-positive values fall back to defaults
	d := NewMemoryCache(WithMemoryMaxSize(0), WithMemoryDefaultTTL(0)).(*memoryCache)
	if d.local.maxSize != Defaults.MaxLocalSize || d.local.defaultTTL != Defaults.TTL {
		t.Fatalf("zero options should keep defaults, got maxSize=%d ttl=%v", d.local.maxSize, d.local.defaultTTL)
	}
}

func TestMemoryCacheLRUEviction(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := NewMemoryCache(WithMemoryMaxSize(2))

		c.Set(context.Background(), "a", testJWKS("a"), time.Minute)
		time.Sleep(time.Millisecond)
		c.Set(context.Background(), "b", testJWKS("b"), time.Minute)
		time.Sleep(time.Millisecond)

		// Touch "a" so "b" becomes least recently used
		if _, found := c.Get(context.Background(), "a"); !found {
			t.Fatal("expected hit for a")
		}
		time.Sleep(time.Millisecond)

		c.Set(context.Background(), "c", testJWKS("c"), time.Minute)

		if _, found := c.Get(context.Background(), "b"); found {
			t.Fatal("expected b to be evicted as LRU")
		}
		if _, found := c.Get(context.Background(), "a"); !found {
			t.Fatal("a should survive eviction")
		}
		if _, found := c.Get(context.Background(), "c"); !found {
			t.Fatal("c should be present")
		}
	})
}

func TestMemoryCacheNoEvictionOnOverwrite(t *testing.T) {
	c := NewMemoryCache(WithMemoryMaxSize(2))

	c.Set(context.Background(), "a", testJWKS("a1"), time.Minute)
	c.Set(context.Background(), "b", testJWKS("b"), time.Minute)

	c.Set(context.Background(), "a", testJWKS("a2"), time.Minute)

	if _, found := c.Get(context.Background(), "b"); !found {
		t.Fatal("b should not be evicted by overwrite of a")
	}
	got, found := c.Get(context.Background(), "a")
	if !found || got.Keys[0].KeyID != "a2" {
		t.Fatal("a should hold the overwritten value")
	}
}

func TestMemoryCacheConcurrentAccess(t *testing.T) {
	c := NewMemoryCache(WithMemoryMaxSize(8))

	var wg sync.WaitGroup
	for i := range 8 {
		wg.Add(2)
		key := fmt.Sprintf("key%d", i%4)
		go func() {
			defer wg.Done()
			for range 100 {
				c.Set(context.Background(), key, testJWKS(key), time.Millisecond)
			}
		}()
		go func() {
			defer wg.Done()
			for range 100 {
				c.Get(context.Background(), key)
			}
		}()
	}
	wg.Wait()
}

func BenchmarkMemoryCacheGet_Hit(b *testing.B) {
	c := NewMemoryCache()
	ctx := context.Background()
	c.Set(ctx, "issuer", &types.JWKS{Keys: []types.JSONWebKey{{KeyID: "k"}}}, time.Hour)

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, ok := c.Get(ctx, "issuer"); !ok {
			b.Fatal("miss")
		}
	}
}

func TestMemoryCacheDebugEventsOnlyWhenDebugEnabled(t *testing.T) {
	prev := slog.Default()
	t.Cleanup(func() { slog.SetDefault(prev) })

	tests := []struct {
		name  string
		level slog.Level
		want  bool
	}{
		{"debug enabled", slog.LevelDebug, true},
		{"debug disabled", slog.LevelInfo, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var buf bytes.Buffer
			slog.SetDefault(slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: tt.level})))

			c := NewMemoryCache()
			ctx := context.Background()
			c.Get(ctx, "k")
			c.Set(ctx, "k", testJWKS("kid"), time.Minute)
			if _, ok := c.Get(ctx, "k"); !ok {
				t.Fatal("expected hit")
			}

			out := buf.String()
			for _, ev := range []string{"cache.miss", "cache.set", "cache.hit"} {
				if got := strings.Contains(out, ev); got != tt.want {
					t.Errorf("event %s logged=%v, want %v\n%s", ev, got, tt.want, out)
				}
			}
		})
	}
}

func TestLocalTierHonorsLiveTTL(t *testing.T) {
	tests := []struct {
		name    string
		liveTTL time.Duration
		want    bool
	}{
		{"no live source keeps write-time expiry", 0, true},
		{"live ttl raised", 20 * time.Minute, true},
		{"live ttl lowered", time.Minute, false},
	}
	backends := map[string]func() Cache{
		"memory":   func() Cache { return NewMemoryCache() },
		"dynamodb": func() Cache { return newTestDynamoDBCache(&mockDynamoDB{}) },
	}
	for backend, newCache := range backends {
		for _, tt := range tests {
			t.Run(backend+"/"+tt.name, func(t *testing.T) {
				c := newCache()
				c.Set(context.Background(), "key1", testJWKS("kid1"), 10*time.Minute)
				if tt.liveTTL > 0 {
					live := &config.Config{Cache: &config.Cache{TTL: tt.liveTTL}}
					FollowConfig(c, func() *config.Config { return live })
				}
				if _, found := c.Get(context.Background(), "key1"); found != tt.want {
					t.Fatalf("found = %v, want %v", found, tt.want)
				}
			})
		}
	}
}

func TestFollowConfigSizesLocalTierFromMergedConfig(t *testing.T) {
	base := &config.Config{Cache: &config.Cache{MaxLocalSize: 1}}
	c, err := NewCache(base)
	if err != nil {
		t.Fatal(err)
	}
	merged := &config.Config{Cache: base.Cache, Issuers: make([]config.IssuerConfig, 3)}
	FollowConfig(c, func() *config.Config { return merged })
	for i := range merged.Issuers {
		c.Set(context.Background(), fmt.Sprint(i), testJWKS("kid"), time.Minute)
	}
	for i := range merged.Issuers {
		if _, found := c.Get(context.Background(), fmt.Sprint(i)); !found {
			t.Errorf("keys of issuer %d were evicted", i)
		}
	}
}

func TestLocalTierGrowsWithIssuersAddedByReload(t *testing.T) {
	live := &config.Config{Cache: &config.Cache{MaxLocalSize: 1}, Issuers: make([]config.IssuerConfig, 1)}
	c := NewMemoryCache()
	FollowConfig(c, func() *config.Config { return live })
	live = &config.Config{Cache: live.Cache, Issuers: make([]config.IssuerConfig, 3)}
	for i := range live.Issuers {
		c.Set(t.Context(), fmt.Sprint(i), testJWKS("kid"), time.Minute)
	}
	for i := range live.Issuers {
		if _, found := c.Get(t.Context(), fmt.Sprint(i)); !found {
			t.Errorf("keys of issuer %d were evicted", i)
		}
	}
}

func TestLocalEntryExpiresByWallClockWhenMonotonicStops(t *testing.T) {
	c := NewMemoryCache().(*memoryCache)
	c.Set(t.Context(), "iss", testJWKS("withdrawn"), time.Hour)
	e := c.local.entries["iss"]
	e.expiration = clocktest.ShiftWall(t, e.expiration, -2*time.Hour)
	if _, ok := c.Get(t.Context(), "iss"); ok {
		t.Fatal("key set served past its wall-clock expiry")
	}
}
