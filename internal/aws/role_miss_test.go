package aws

import (
	"context"
	"errors"
	"fmt"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"testing"
	"time"

	iamtypes "github.com/aws/aws-sdk-go-v2/service/iam/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	gtvcfg "github.com/boogy/aws-oidc-warden/internal/config"
)

const missRole = "arn:aws:iam::111111111111:role/gone"

func newMissConsumer(m *MockAwsServiceWrapper) (*AwsConsumer, *time.Time) {
	m.On("GetCallerAccount", mock.Anything).Return("111111111111", nil)
	c := newTagAuthConsumer(m)
	clock := time.Now()
	c.now = func() time.Time { return clock }
	return c, &clock
}

func TestGetRoleTags_NoSuchEntityIsNegativelyCached(t *testing.T) {
	m := new(MockAwsServiceWrapper)
	c, clock := newMissConsumer(m)
	nse := &iamtypes.NoSuchEntityException{Message: new("no such role")}
	m.On("GetRole", mock.Anything, mock.Anything).Return(nil, nse)

	for range 3 {
		_, err := c.GetRoleTags(context.Background(), missRole)
		var got *iamtypes.NoSuchEntityException
		require.ErrorAs(t, err, &got)
	}
	m.AssertNumberOfCalls(t, "GetRole", 1)

	*clock = clock.Add(roleMissTTL + time.Second)
	_, err := c.GetRoleTags(context.Background(), missRole)
	require.Error(t, err)
	m.AssertNumberOfCalls(t, "GetRole", 2)
}

func TestGetRoleTags_TransientErrorsAreNotCached(t *testing.T) {
	tests := []struct {
		name string
		err  error
	}{
		{"throttling", errors.New("Throttling: rate exceeded")},
		{"network", errors.New("dial tcp: i/o timeout")},
		{"service failure", &iamtypes.ServiceFailureException{Message: new("boom")}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := new(MockAwsServiceWrapper)
			c, _ := newMissConsumer(m)
			m.On("GetRole", mock.Anything, mock.Anything).Return(nil, tt.err)

			for range 2 {
				_, err := c.GetRoleTags(context.Background(), missRole)
				require.Error(t, err)
			}
			m.AssertNumberOfCalls(t, "GetRole", 2)
			assert.Zero(t, c.roleMissCache.len())
		})
	}
}

func TestGetRoleTags_NegativeCacheDoesNotBypassAccountCheck(t *testing.T) {
	m := new(MockAwsServiceWrapper)
	c, clock := newMissConsumer(m)
	c.Config.CrossAccount.AllowedAccounts = []string{"999999999999"}
	const blocked = "arn:aws:iam::222222222222:role/gone"
	key, err := roleCacheKey(blocked)
	require.NoError(t, err)
	c.roleMissCache.put(key, errors.New("cached miss"), clock.Add(time.Minute), *clock, maxRoleMisses)

	_, err = c.GetRoleTags(context.Background(), blocked)
	require.ErrorIs(t, err, ErrAccountNotAllowed)
	m.AssertNotCalled(t, "GetRole", mock.Anything, mock.Anything)
}

func TestGetRoleTags_CrossAccountDisabledMidCallIsAccountRefusal(t *testing.T) {
	for _, tc := range []struct {
		name, arn string
		want      error
	}{
		{"other account", "arn:aws:iam::222222222222:role/deploy", ErrAccountNotAllowed},
		{"hub account in other partition", "arn:aws-cn:iam::111111111111:role/deploy", ErrOtherPartition},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := new(MockAwsServiceWrapper)
			c, _ := newMissConsumer(m)
			enabled, disabled := *c.Config, *c.Config
			disabled.CrossAccount = &gtvcfg.CrossAccount{}
			calls := 0
			c.SetConfigSource(func() *gtvcfg.Config {
				calls++
				if calls == 1 {
					return &enabled
				}
				return &disabled
			})

			_, err := c.GetRoleTags(context.Background(), tc.arn)
			require.ErrorIs(t, err, ErrAccountNotAllowed)
			require.ErrorIs(t, err, tc.want)
			m.AssertNotCalled(t, "GetRole", mock.Anything, mock.Anything)
		})
	}
}

func TestIsTargetAccountAllowed_OtherPartitionReadsOneConfig(t *testing.T) {
	m := new(MockAwsServiceWrapper)
	c, _ := newMissConsumer(m)
	denying, disabled := *c.Config, *c.Config
	denying.CrossAccount = &gtvcfg.CrossAccount{Enabled: true, DeniedAccounts: []string{"222222222222"}}
	disabled.CrossAccount = &gtvcfg.CrossAccount{}
	calls := 0
	c.SetConfigSource(func() *gtvcfg.Config {
		calls++
		if calls == 1 {
			return &denying
		}
		return &disabled
	})

	ok, err := c.IsTargetAccountAllowed(context.Background(), nil, "arn:aws-cn:iam::222222222222:role/x")
	require.NoError(t, err)
	assert.False(t, ok)
}

func TestGetRoleTags_NegativeCacheFullKeepsLiveEntries(t *testing.T) {
	m := new(MockAwsServiceWrapper)
	c, clock := newMissConsumer(m)
	for i := range maxRoleMisses {
		c.roleMissCache.put(fmt.Sprintf("k%d", i), errors.New("x"), clock.Add(time.Hour), *clock, maxRoleMisses)
	}
	m.On("GetRole", mock.Anything, mock.Anything).Return(nil, &iamtypes.NoSuchEntityException{Message: new("no")})

	for range 2 {
		_, err := c.GetRoleTags(context.Background(), missRole)
		require.Error(t, err)
	}
	assert.Equal(t, maxRoleMisses, c.roleMissCache.len())
	_, kept := c.roleMissCache.get("k0", *clock)
	assert.True(t, kept, "a full cache must not evict live entries")
	m.AssertNumberOfCalls(t, "GetRole", 2)
}

func TestGetRoleTags_UncachedReadsAreBudgeted(t *testing.T) {
	m := new(MockAwsServiceWrapper)
	c, clock := newMissConsumer(m)
	m.On("GetRole", mock.Anything, mock.Anything).Return(nil, &iamtypes.NoSuchEntityException{Message: new("no such role")})
	role := func(i int) string { return fmt.Sprintf("arn:aws:iam::111111111111:role/r%d", i) }

	for i := range roleReadBurst {
		_, err := c.GetRoleTags(context.Background(), role(i))
		require.NotErrorIs(t, err, ErrRoleReadLimited, i)
	}
	_, err := c.GetRoleTags(context.Background(), role(roleReadBurst))
	require.ErrorIs(t, err, ErrRoleReadLimited)
	assert.True(t, IsTransient(err))
	m.AssertNumberOfCalls(t, "GetRole", roleReadBurst)

	_, err = c.GetRoleTags(context.Background(), role(0))
	require.NotErrorIs(t, err, ErrRoleReadLimited, "a cached entry is served outside the budget")

	*clock = clock.Add(roleReadInterval)
	_, err = c.GetRoleTags(context.Background(), role(roleReadBurst))
	require.NotErrorIs(t, err, ErrRoleReadLimited)
	m.AssertNumberOfCalls(t, "GetRole", roleReadBurst+1)
}

func TestGetRoleTags_FloodCannotStarveGrantedRole(t *testing.T) {
	const role = "arn:aws:iam::111111111111:role/target"
	for _, tt := range []struct {
		name    string
		granted bool
		wantErr error
	}{
		{"granted role keeps its own budget", true, nil},
		{"role only read as existing shares the flooded budget", false, ErrRoleReadLimited},
	} {
		t.Run(tt.name, func(t *testing.T) {
			m := new(MockAwsServiceWrapper)
			c, clock := newMissConsumer(m)
			m.On("GetRole", mock.Anything, mock.Anything).Return(&iam.GetRoleOutput{Role: &iamtypes.Role{}}, nil)

			_, err := c.GetRoleTags(context.Background(), role)
			require.NoError(t, err)
			if tt.granted {
				c.NoteTagAuthGrant(role)
			}
			*clock = clock.Add(roleTagCacheTTL)
			for i := range roleReadBurst + 5 {
				_, _ = c.GetRoleTags(context.Background(), fmt.Sprintf("arn:aws:iam::111111111111:role/flood%d", i))
			}

			_, err = c.GetRoleTags(context.Background(), role)
			if tt.wantErr == nil {
				require.NoError(t, err)
			} else {
				require.ErrorIs(t, err, tt.wantErr)
			}
		})
	}
}
