package aws

import (
	"context"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	iamtypes "github.com/aws/aws-sdk-go-v2/service/iam/types"
	"github.com/boogy/aws-oidc-warden/internal/utils/clocktest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

func TestGetRoleTags_PathAndCaseVariantsShareOneLookup(t *testing.T) {
	variants := []string{
		"arn:aws:iam::111111111111:role/deploy",
		"arn:aws:iam::111111111111:role/DEPLOY",
		"arn:aws:iam::111111111111:role/a/deploy",
		"arn:aws:iam::111111111111:role/x/y/Deploy",
	}
	tests := []struct {
		name    string
		out     *iam.GetRoleOutput
		err     error
		wantErr bool
	}{
		{name: "found", out: &iam.GetRoleOutput{Role: &iamtypes.Role{Tags: []iamtypes.Tag{{Key: aws.String("aow/repo"), Value: aws.String("acme/api")}}}}},
		{name: "missing", err: &iamtypes.NoSuchEntityException{Message: aws.String("no")}, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := new(MockAwsServiceWrapper)
			c, _ := newMissConsumer(m)
			m.On("GetRole", mock.Anything, mock.Anything).Return(tt.out, tt.err)
			for _, arn := range variants {
				tags, err := c.GetRoleTags(context.Background(), arn)
				if tt.wantErr {
					require.Error(t, err)
					continue
				}
				require.NoError(t, err)
				assert.Equal(t, "acme/api", tags["aow/repo"])
			}
			m.AssertNumberOfCalls(t, "GetRole", 1)
		})
	}
}

func TestGetRoleTags_PartitionsDoNotShareEntries(t *testing.T) {
	m := new(MockAwsServiceWrapper)
	c, clock := newMissConsumer(m)
	key, err := roleCacheKey("arn:aws:iam::111111111111:role/deploy")
	require.NoError(t, err)
	c.roleTagCache.put(key, map[string]string{"k": "v"}, clock.Add(time.Hour), *clock, maxRoleTags)

	for _, arn := range []string{"arn:aws-cn:iam::111111111111:role/deploy", "arn:aws-us-gov:iam::111111111111:role/deploy"} {
		tags, err := c.GetRoleTags(context.Background(), arn)
		require.ErrorIs(t, err, ErrOtherPartition, arn)
		assert.Nil(t, tags, arn)
	}
	m.AssertNotCalled(t, "GetRole", mock.Anything, mock.Anything)
}

func TestGetRoleTags_ConcurrentLookupsCoalesce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m := new(MockAwsServiceWrapper)
		c, _ := newMissConsumer(m)
		release := make(chan struct{})
		m.On("GetRole", mock.Anything, mock.Anything).
			Run(func(mock.Arguments) { <-release }).
			Return(&iam.GetRoleOutput{Role: &iamtypes.Role{Tags: []iamtypes.Tag{{Key: aws.String("k"), Value: aws.String("v")}}}}, nil)

		var wg sync.WaitGroup
		for _, arn := range []string{
			"arn:aws:iam::111111111111:role/deploy",
			"arn:aws:iam::111111111111:role/Deploy",
			"arn:aws:iam::111111111111:role/p/deploy",
			"arn:aws:iam::111111111111:role/deploy",
		} {
			wg.Go(func() {
				tags, err := c.GetRoleTags(context.Background(), arn)
				assert.NoError(t, err)
				assert.Equal(t, "v", tags["k"])
				tags["k"] = "mutated"
			})
		}
		synctest.Wait()
		close(release)
		wg.Wait()
		m.AssertNumberOfCalls(t, "GetRole", 1)
	})
}

func TestTTLCache_PutWhenFull(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	tests := []struct {
		name     string
		expired  bool
		wantNew  bool
		wantSize int
	}{
		{name: "live entries are kept and the new one dropped", wantNew: false, wantSize: 2},
		{name: "expired entries are pruned to make room", expired: true, wantNew: true, wantSize: 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var c ttlCache[int]
			exp := now.Add(time.Minute)
			if tt.expired {
				exp = now
			}
			c.put("a", 1, exp, now, 2)
			c.put("b", 2, exp, now, 2)
			c.put("c", 3, now.Add(time.Minute), now, 2)
			_, gotNew := c.get("c", now)
			assert.Equal(t, tt.wantNew, gotNew)
			assert.Equal(t, tt.wantSize, c.len())
		})
	}
}

func TestRoleCacheKey(t *testing.T) {
	tests := []struct {
		a, b string
		same bool
	}{
		{"arn:aws:iam::111111111111:role/deploy", "arn:aws:iam::111111111111:role/p/q/DePloY", true},
		{"arn:aws:iam::111111111111:role/deploy", "arn:aws:iam::222222222222:role/deploy", false},
		{"arn:aws:iam::111111111111:role/deploy", "arn:aws-cn:iam::111111111111:role/deploy", false},
		{"arn:aws:iam::111111111111:role/deploy", "arn:aws:iam::111111111111:role/deploy2", false},
	}
	for _, tt := range tests {
		t.Run(tt.b, func(t *testing.T) {
			ka, err := roleCacheKey(tt.a)
			require.NoError(t, err)
			kb, err := roleCacheKey(tt.b)
			require.NoError(t, err)
			assert.Equal(t, tt.same, ka == kb)
		})
	}
}

func TestTTLCacheExpiresByWallClockWhenMonotonicStops(t *testing.T) {
	var c ttlCache[int]
	now := time.Now()
	c.put("role", 1, now.Add(time.Minute), now, 10)
	_, ok := c.get("role", clocktest.ShiftWall(t, now, time.Hour))
	assert.False(t, ok, "role tags served past their wall-clock expiry")
}
