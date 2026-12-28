package cache

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/boogy/aws-oidc-warden/internal/config"
	"github.com/boogy/aws-oidc-warden/internal/logevent"
	"github.com/boogy/aws-oidc-warden/internal/types"
)

// Cache backend labels for the shared "backend" log attr.
const (
	backendMemory   = "memory"
	backendDynamoDB = "dynamodb"
	backendS3       = "s3"
	backendLocal    = "local"
)

func backendAttr(backend string) slog.Attr {
	return slog.String("backend", backend)
}

// debugEnabled lets hot paths skip building debug attrs when debug is off.
func debugEnabled(ctx context.Context) bool {
	return slog.Default().Enabled(ctx, slog.LevelDebug)
}

// cacheAttrs returns the backend and key attrs every cache log line carries.
func cacheAttrs(backend, key string, extra ...slog.Attr) []slog.Attr {
	attrs := make([]slog.Attr, 0, len(extra)+2)
	attrs = append(attrs, backendAttr(backend), slog.String("key", key))
	return append(attrs, extra...)
}

// CacheDefaults holds all default configuration values for cache implementations
// These constants are centralized here to ensure consistency across different cache types
type CacheDefaults struct {
	// General defaults
	MaxRetries   int
	Timeout      time.Duration
	TTL          time.Duration
	MaxLocalSize int

	// Size limits
	MaxItemSize int64 // Maximum size of a cache item

	// Cache-specific defaults
	DynamoDBMaxItemSize int64
}

// Defaults provides the default configuration values for all cache implementations
var Defaults = CacheDefaults{
	MaxRetries:          3,                      // Default number of retries for cache operations
	Timeout:             2 * time.Second,        // Per remote call; below the request budget so a hung backend falls back to the issuer
	TTL:                 config.DefaultCacheTTL, // Default TTL for cache entries
	MaxLocalSize:        100,                    // Default max local size for in-memory caches
	MaxItemSize:         512 * 1024,             // Maximum size of a cache item (512KB), enforced on both read and write paths
	DynamoDBMaxItemSize: 400 * 1024,             // Maximum item size for DynamoDB writes (DynamoDB hard limit is 400KB)
}

// Cache interface defines the methods that all cache implementations must provide
type Cache interface {
	Get(ctx context.Context, key string) (*types.JWKS, bool)
	Set(ctx context.Context, key string, value *types.JWKS, ttl time.Duration)
}

// FollowConfig sizes c's local tier from src once and makes its TTL checks read cache.ttl from src on every lookup; call before first use.
func FollowConfig(c Cache, src func() *config.Config) {
	if r, ok := c.(localTiered); ok {
		r.localTier().setMaxSize(GetConfiguredMaxLocalSize(src()))
		r.localTier().setTTLSource(func() time.Duration { return GetConfiguredTTL(src()) })
	}
}

type localTiered interface{ localTier() *localCache }

// GetConfiguredTTL returns the TTL from config or the default if not specified
func GetConfiguredTTL(cfg *config.Config) time.Duration {
	if cfg != nil && cfg.Cache != nil && cfg.Cache.TTL > 0 {
		return cfg.Cache.TTL
	}
	return Defaults.TTL
}

// GetConfiguredMaxLocalSize returns the configured (or default) local tier size, raised to fit one entry per issuer.
func GetConfiguredMaxLocalSize(cfg *config.Config) int {
	size := Defaults.MaxLocalSize
	if cfg != nil && cfg.Cache != nil && cfg.Cache.MaxLocalSize > 0 {
		size = cfg.Cache.MaxLocalSize
	}
	if cfg != nil {
		size = max(size, len(cfg.Issuers))
	}
	return size
}

// NewCache creates a new cache implementation based on the configuration
func NewCache(cfg *config.Config) (Cache, error) {
	if cfg == nil || cfg.Cache == nil {
		return NewMemoryCache(), nil
	}

	if err := cfg.Cache.Validate(); err != nil {
		return nil, err
	}
	cacheType := cfg.Cache.Type
	if cacheType == "" {
		cacheType = "memory"
	}

	switch cacheType {
	case "memory":
		return NewMemoryCache(
			WithMemoryDefaultTTL(GetConfiguredTTL(cfg)),
			WithMemoryMaxSize(GetConfiguredMaxLocalSize(cfg)),
		), nil

	case "dynamodb":
		// Configure the DynamoDB cache with TTL and local cache size from config
		return NewDynamoDBCache(
			cfg.Cache.DynamoDBTable,
			WithDynamoDBDefaultTTL(GetConfiguredTTL(cfg)),
			WithDynamoDBMaxLocalSize(GetConfiguredMaxLocalSize(cfg)),
		)

	case "s3":
		if cfg.Cache.S3BucketOwner == "" {
			logevent.Warn(context.Background(), nil, logevent.CacheS3OwnerUnpinned, "s3 jwks cache is not pinned to a bucket owner",
				slog.String("bucket", cfg.Cache.S3Bucket))
		}
		return NewS3Cache(
			cfg.Cache.S3Bucket,
			cfg.Cache.S3Prefix,
			WithDefaultTTL(GetConfiguredTTL(cfg)),
			WithMaxLocalSize(GetConfiguredMaxLocalSize(cfg)),
			WithS3Cleanup(cfg.Cache.S3Cleanup),
			WithS3ExpectedBucketOwner(cfg.Cache.S3BucketOwner),
		)

	default:
		return nil, fmt.Errorf("unsupported cache type: %s", cacheType)
	}
}
