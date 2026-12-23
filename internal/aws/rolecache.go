package aws

import (
	"fmt"
	"strings"
	"time"

	awsarn "github.com/aws/aws-sdk-go-v2/aws/arn"
	"github.com/boogy/aws-oidc-warden/internal/utils"
)

// roleCacheKey identifies the role IAM GetRole resolves: partition, account and case-insensitive name.
func roleCacheKey(roleARN string) (string, error) {
	account, name, err := utils.ParseRoleARN(roleARN)
	if err != nil {
		return "", err
	}
	a, err := awsarn.Parse(roleARN)
	if err != nil {
		return "", fmt.Errorf("invalid role ARN %q: %w", roleARN, err)
	}
	return a.Partition + "\x00" + account + "\x00" + strings.ToLower(name), nil
}

type ttlEntry[V any] struct {
	val     V
	expires time.Time
}

// ttlCache is a TTL map capped at put time; callers hold the lock. The zero value is ready to use.
type ttlCache[V any] struct {
	m map[string]ttlEntry[V]
}

func (c *ttlCache[V]) get(key string, now time.Time) (V, bool) {
	e, ok := c.m[key]
	if !ok {
		var zero V
		return zero, false
	}
	if utils.PastDeadline(now, e.expires) {
		delete(c.m, key)
		var zero V
		return zero, false
	}
	return e.val, true
}

// put stores val; when maxEntries live entries are held it drops val rather than evict them.
func (c *ttlCache[V]) put(key string, val V, expires, now time.Time, maxEntries int) {
	if c.m == nil {
		c.m = make(map[string]ttlEntry[V])
	}
	if _, ok := c.m[key]; !ok && len(c.m) >= maxEntries {
		for k, e := range c.m {
			if utils.PastDeadline(now, e.expires) {
				delete(c.m, k)
			}
		}
		if len(c.m) >= maxEntries {
			return
		}
	}
	c.m[key] = ttlEntry[V]{val: val, expires: expires}
}

func (c *ttlCache[V]) len() int { return len(c.m) }
