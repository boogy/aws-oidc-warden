package cache

// Covers the Cache interface, NewCache backend selection, and the
// cross-issuer isolation property every backend must hold.
import (
	"bytes"
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/dynamodb"

	"github.com/aws/aws-sdk-go-v2/service/s3"

	"github.com/boogy/aws-oidc-warden/internal/config"
	"github.com/boogy/aws-oidc-warden/internal/logevent"
	"github.com/spf13/viper"
)

func TestNewCacheBackendSelection(t *testing.T) {
	tests := []struct {
		name    string
		cfg     *config.Config
		wantErr bool
	}{
		{"nil config defaults to memory", nil, false},
		{"nil cache config defaults to memory", &config.Config{}, false},
		{"empty type defaults to memory", &config.Config{Cache: &config.Cache{}}, false},
		{"memory", &config.Config{Cache: &config.Cache{Type: "memory"}}, false},
		{"dynamodb without table", &config.Config{Cache: &config.Cache{Type: "dynamodb"}}, true},
		{"s3 without bucket", &config.Config{Cache: &config.Cache{Type: "s3"}}, true},
		{"s3 without prefix", &config.Config{Cache: &config.Cache{Type: "s3", S3Bucket: "b"}}, true},
		{"unsupported type", &config.Config{Cache: &config.Cache{Type: "redis"}}, true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c, err := NewCache(tt.cfg)
			if tt.wantErr {
				if err == nil {
					t.Fatal("expected error")
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if _, ok := c.(*memoryCache); !ok {
				t.Fatalf("expected *memoryCache, got %T", c)
			}
		})
	}
}

func TestNewCacheMemoryHonorsConfig(t *testing.T) {
	cfg := &config.Config{Cache: &config.Cache{
		Type:         "memory",
		TTL:          2 * time.Hour,
		MaxLocalSize: 7,
	}}

	c, err := NewCache(cfg)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	mc := c.(*memoryCache)
	if mc.local.maxSize != 7 {
		t.Fatalf("maxSize = %d, want 7 from config", mc.local.maxSize)
	}
	if mc.local.defaultTTL != 2*time.Hour {
		t.Fatalf("defaultTTL = %v, want 2h from config", mc.local.defaultTTL)
	}
}

func TestGetConfiguredMaxLocalSizeFitsEveryIssuer(t *testing.T) {
	issuers := func(n int) []config.IssuerConfig { return make([]config.IssuerConfig, n) }
	cases := []struct {
		name    string
		size    int
		issuers int
		want    int
	}{
		{"configured size above issuer count", 10, 3, 10},
		{"issuer count above configured size", 2, 11, 11},
		{"issuer count equal to configured size", 4, 4, 4},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &config.Config{Cache: &config.Cache{Type: "memory", MaxLocalSize: tc.size}, Issuers: issuers(tc.issuers)}
			if got := GetConfiguredMaxLocalSize(cfg); got != tc.want {
				t.Fatalf("GetConfiguredMaxLocalSize = %d, want %d", got, tc.want)
			}
			c, err := NewCache(cfg)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got := c.(*memoryCache).local.maxSize; got != tc.want {
				t.Fatalf("memory local maxSize = %d, want %d", got, tc.want)
			}
		})
	}
}

// Run with -race: proves the shared map is correctly mutex-guarded.
func TestMemoryCacheConcurrentAccessRace(t *testing.T) {
	c := NewMemoryCache(WithMemoryMaxSize(5), WithMemoryDefaultTTL(50*time.Millisecond))

	var wg sync.WaitGroup
	for i := range 50 {
		wg.Add(2)
		go func(i int) {
			defer wg.Done()
			key := "issuer-" + string(rune('a'+i%10))
			c.Set(context.Background(), key, testJWKS("kid"), time.Minute)
		}(i)
		go func(i int) {
			defer wg.Done()
			key := "issuer-" + string(rune('a'+i%10))
			c.Get(context.Background(), key)
		}(i)
	}
	wg.Wait()
}

// Run with -race; stresses the shared local tier concurrently.
func TestDynamoDBCacheConcurrentLocalTierRace(t *testing.T) {
	mock := &mockDynamoDB{}
	c := newTestDynamoDBCache(mock)
	c.local.maxSize = 5

	var wg sync.WaitGroup
	for i := range 50 {
		wg.Add(2)
		go func(i int) {
			defer wg.Done()
			key := "issuer-" + string(rune('a'+i%10))
			c.storeInLocalCache(context.Background(), key, testJWKS("kid"), time.Now().Add(time.Minute))
		}(i)
		go func(i int) {
			defer wg.Done()
			key := "issuer-" + string(rune('a'+i%10))
			c.getFromLocalCache(key)
		}(i)
	}
	wg.Wait()
}

// Run with -race.
func TestS3CacheConcurrentLocalTierRace(t *testing.T) {
	mock := &mockS3{}
	c := newTestS3Cache(mock)
	c.local.maxSize = 5

	var wg sync.WaitGroup
	for i := range 50 {
		wg.Add(2)
		go func(i int) {
			defer wg.Done()
			key := "issuer-" + string(rune('a'+i%10))
			c.storeInLocalCache(context.Background(), key, testJWKS("kid"), time.Now().Add(time.Minute))
		}(i)
		go func(i int) {
			defer wg.Done()
			key := "issuer-" + string(rune('a'+i%10))
			c.getFromLocalCache(key)
		}(i)
	}
	wg.Wait()
}

// A failure here means issuer A's cached keys could be looked up under
// issuer B's identity -- a signature-forgery-class bug.
func TestCacheKeyIsolationAcrossIssuers(t *testing.T) {
	backends := map[string]Cache{
		"memory": NewMemoryCache(),
	}
	ddbMock := &mockDynamoDB{}
	backends["dynamodb"] = newTestDynamoDBCache(ddbMock)
	s3Mock := &mockS3{}
	backends["s3"] = newTestS3Cache(s3Mock)

	issuerA := "https://token.actions.githubusercontent.com"
	issuerB := "https://token.actions.githubusercontent.com/" // trailing slash
	issuerC := "https://evil.example.com/token.actions.githubusercontent.com"

	for name, c := range backends {
		t.Run(name, func(t *testing.T) {
			jwksA := testJWKS("kid-A")
			c.Set(context.Background(), issuerA, jwksA, time.Minute)

			if got, found := c.Get(context.Background(), issuerB); found {
				t.Fatalf("issuer with trailing slash resolved to another issuer's cached JWKS: %+v", got)
			}
			if got, found := c.Get(context.Background(), issuerC); found {
				t.Fatalf("unrelated issuer resolved to another issuer's cached JWKS: %+v", got)
			}

			got, found := c.Get(context.Background(), issuerA)
			if !found || got.Keys[0].KeyID != "kid-A" {
				t.Fatalf("expected issuer A to hit its own entry, got found=%v val=%+v", found, got)
			}
		})
	}
}

// S3 keys are opaque strings with no path resolution, so a crafted issuer
// containing ".." can't make formatKey escape the configured prefix.
func TestS3CacheFormatKeyNoTraversalEscape(t *testing.T) {
	c := &s3Cache{prefix: "jwks"}

	got := c.formatKey("../../other-prefix/secret")
	want := "jwks/../../other-prefix/secret"
	if got != want {
		t.Fatalf("formatKey = %q, want %q", got, want)
	}
	// S3 doesn't collapse "..", so IAM policies scoped by ARN prefix
	// (e.g. arn:aws:s3:::bucket/jwks/*) aren't bypassed by this key.
}

func TestNewCacheS3OwnerPin(t *testing.T) {
	tests := []struct {
		name       string
		owner      string
		wantWarned int
	}{
		{"owner set is pinned and quiet", "111122223333", 0},
		{"owner unset warns", "", 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("AWS_REGION", "us-east-1")
			var buf bytes.Buffer
			prev := slog.Default()
			slog.SetDefault(slog.New(logevent.NewHandler(slog.NewJSONHandler(&buf, nil))))
			t.Cleanup(func() { slog.SetDefault(prev) })

			c, err := NewCache(&config.Config{Cache: &config.Cache{
				Type: "s3", S3Bucket: "b", S3Prefix: "jwks", S3BucketOwner: tt.owner,
			}})
			if err != nil {
				t.Fatal(err)
			}
			s3c, ok := c.(*s3Cache)
			if !ok {
				t.Fatalf("expected *s3Cache, got %T", c)
			}
			if s3c.expectedOwner != tt.owner {
				t.Fatalf("expectedOwner = %q, want %q", s3c.expectedOwner, tt.owner)
			}
			if got := strings.Count(buf.String(), `"cache.s3_owner_unpinned"`); got != tt.wantWarned {
				t.Fatalf("cache.s3_owner_unpinned logged %d times, want %d", got, tt.wantWarned)
			}
		})
	}
}

func TestGetConfiguredTTLZeroIsDocumentedDefault(t *testing.T) {
	const issuers = "role_session_name: aow\nissuers:\n  - issuer: \"https://token.actions.githubusercontent.com\"\n    provider: github\n    audiences: [\"sts.amazonaws.com\"]\ncache:\n  type: memory\n"
	tests := []struct{ name, yamlTTL, envTTL string }{
		{"unset", "", ""},
		{"yaml zero", "  ttl: 0s\n", ""},
		{"env zero", "", "0"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "config.yaml"), []byte(issuers+tt.yamlTTL), 0o600); err != nil {
				t.Fatal(err)
			}
			t.Setenv("CONFIG_PATH", dir)
			t.Setenv("CONFIG_NAME", "config")
			if tt.envTTL != "" {
				t.Setenv("AOW_CACHE_TTL", tt.envTTL)
			}
			viper.Reset()
			t.Cleanup(viper.Reset)
			cfg := &config.Config{}
			if err := cfg.LoadConfig(); err != nil {
				t.Fatal(err)
			}
			if got := GetConfiguredTTL(cfg); got != time.Hour {
				t.Fatalf("GetConfiguredTTL = %v, want the documented 1h", got)
			}
		})
	}
}

func TestRemoteReadDoesNotOverwriteNewerLocalEntry(t *testing.T) {
	expiration := time.Now().Add(30 * time.Second)
	backends := map[string]func(read func()) Cache{
		"dynamodb": func(read func()) Cache {
			item := ddbItem(t, testJWKS("old"), expiration.Format(time.RFC3339))
			return newTestDynamoDBCache(&mockDynamoDB{getFn: func(*dynamodb.GetItemInput) (*dynamodb.GetItemOutput, error) {
				read()
				return &dynamodb.GetItemOutput{Item: item}, nil
			}})
		},
		"s3": func(read func()) Cache {
			body := s3ObjectBody(t, testJWKS("old"), expiration)
			return newTestS3Cache(&mockS3{getFn: func(*s3.GetObjectInput) (*s3.GetObjectOutput, error) {
				read()
				return &s3.GetObjectOutput{Body: body}, nil
			}})
		},
	}
	for name, build := range backends {
		t.Run(name, func(t *testing.T) {
			var c Cache
			c = build(func() { c.Set(context.Background(), "key1", testJWKS("new"), time.Minute) })
			first, ok := c.Get(context.Background(), "key1")
			if !ok || first.Keys[0].KeyID != "new" {
				t.Fatalf("the racing Get returned the stale remote value: ok=%v got=%+v", ok, first)
			}
			got, ok := c.Get(context.Background(), "key1")
			if !ok || got.Keys[0].KeyID != "new" {
				t.Fatalf("a slow remote read replaced the newer local key set: ok=%v got=%+v", ok, got)
			}
		})
	}
}
