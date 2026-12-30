package cache

import (
	"context"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	gtvaws "github.com/boogy/aws-oidc-warden/internal/aws"
	"github.com/boogy/aws-oidc-warden/internal/logevent"
	"github.com/boogy/aws-oidc-warden/internal/types"
	"github.com/boogy/aws-oidc-warden/internal/utils"
)

// localEntry is one item in a localCache.
type localEntry struct {
	value      *types.JWKS
	expiration time.Time
	lastAccess time.Time
}

// localLookup is the outcome of a localCache.get, distinguishing an absent key
// from one dropped for being past its expiration.
type localLookup int

const (
	localMiss localLookup = iota
	localExpired
	localHit
)

// localCache is the in-process LRU tier in front of every backend; methods take mu themselves.
type localCache struct {
	mu         sync.Mutex
	entries    map[string]*localEntry
	maxSize    int
	defaultTTL time.Duration
	liveTTL    func() time.Duration
	liveSize   func() int
	backend    string
}

// remoteExpirySkew absorbs clock drift between containers sharing a remote tier.
const remoteExpirySkew = time.Minute

// beyondTTL reports whether an item expires later than the current TTL allows.
func (c *localCache) beyondTTL(expiration time.Time) bool {
	ttl := c.defaultTTL
	if c.liveTTL != nil {
		ttl = c.liveTTL()
	}
	return expiration.After(time.Now().Add(ttl + remoteExpirySkew))
}

func (c *localCache) sizeLimit() int {
	if c.liveSize != nil {
		return c.liveSize()
	}
	return c.maxSize
}

func (c *localCache) setSizeSource(src func() int) { c.liveSize = src }

func (c *localCache) setTTLSource(src func() time.Duration) { c.liveTTL = src }

func newLocalCache(maxSize int, defaultTTL time.Duration, backend string) *localCache {
	return &localCache{
		entries:    make(map[string]*localEntry),
		maxSize:    maxSize,
		defaultTTL: defaultTTL,
		backend:    backend,
	}
}

// get returns the live value for key, dropping it first if it has expired or outlives a lowered TTL.
func (c *localCache) get(key string) (*types.JWKS, localLookup) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.getLocked(key)
}

func (c *localCache) getLocked(key string) (*types.JWKS, localLookup) {
	entry, found := c.entries[key]
	if !found {
		return nil, localMiss
	}

	now := time.Now()
	if utils.PastDeadline(now, entry.expiration) || (c.liveTTL != nil && c.beyondTTL(entry.expiration)) {
		delete(c.entries, key)
		return nil, localExpired
	}

	entry.lastAccess = now
	return entry.value, localHit
}

// put stores value under key until expiration, evicting the least recently
// used entry first if a new key would exceed maxSize. A zero expiration means
// defaultTTL from now.
func (c *localCache) put(ctx context.Context, key string, value *types.JWKS, expiration time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.putLocked(ctx, key, value, expiration)
}

// putIfAbsent stores a remote read unless a concurrent write already filled key, and returns the winning value.
func (c *localCache) putIfAbsent(ctx context.Context, key string, value *types.JWKS, expiration time.Time) *types.JWKS {
	c.mu.Lock()
	defer c.mu.Unlock()
	if existing, lookup := c.getLocked(key); lookup == localHit {
		return existing
	}
	c.putLocked(ctx, key, value, expiration)
	return value
}

func (c *localCache) putLocked(ctx context.Context, key string, value *types.JWKS, expiration time.Time) {
	now := time.Now()
	if expiration.IsZero() {
		expiration = now.Add(c.defaultTTL)
	}

	// Evict only when adding a new key at capacity; overwrites don't grow the map
	if _, exists := c.entries[key]; !exists && len(c.entries) >= c.sizeLimit() {
		c.evictLRU(ctx)
	}

	c.entries[key] = &localEntry{
		value:      value,
		expiration: expiration,
		lastAccess: now,
	}
}

// evictLRU removes the least recently used entry. Caller must hold c.mu.
func (c *localCache) evictLRU(ctx context.Context) {
	var oldestKey string
	var oldestTime time.Time

	for k, entry := range c.entries {
		if oldestTime.IsZero() || entry.lastAccess.Before(oldestTime) {
			oldestKey = k
			oldestTime = entry.lastAccess
		}
	}

	if oldestKey != "" {
		if debugEnabled(ctx) {
			logevent.Debug(ctx, nil, logevent.CacheEvict, "evicting LRU cache entry",
				cacheAttrs(c.backend, oldestKey, slog.Time("lastAccess", oldestTime))...)
		}
		delete(c.entries, oldestKey)
	}
}

// loadAWSConfig loads the default AWS config; backend labels errors.
func loadAWSConfig(ctx context.Context, backend string, opts ...func(*config.LoadOptions) error) (aws.Config, error) {
	cfg, err := config.LoadDefaultConfig(ctx, append(opts,
		config.WithRetryMaxAttempts(Defaults.MaxRetries), config.WithLogger(gtvaws.SDKLogger{}))...)
	if err != nil {
		logevent.Error(ctx, nil, logevent.AppInitFailure, "failed to load AWS config",
			slog.String("component", "aws_config"), backendAttr(backend), slog.String("error", err.Error()))
		return aws.Config{}, fmt.Errorf("failed to load AWS config: %w", err)
	}
	return cfg, nil
}
