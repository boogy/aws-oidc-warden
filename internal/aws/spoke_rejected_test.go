package aws

import (
	"fmt"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	iamtypes "github.com/aws/aws-sdk-go-v2/service/iam/types"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	ststypes "github.com/aws/aws-sdk-go-v2/service/sts/types"
	"github.com/aws/smithy-go"
	"github.com/boogy/aws-oidc-warden/internal/utils/clocktest"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

func TestGetRoleTags_RejectedSpokeCredentialsAreReassumedOncePerMinute(t *testing.T) {
	for code, wantAssumes := range map[string]int{
		"AccessDenied":         5,
		"InvalidClientTokenId": 5,
		"ExpiredToken":         5,
		"Throttling":           1,
		"NoSuchEntity":         1,
	} {
		t.Run(code, func(t *testing.T) {
			m := new(MockAwsServiceWrapper)
			c, clock := newMissConsumer(m)
			m.On("GetCallerPartition", mock.Anything).Return("aws", nil)
			m.On("AssumeRole", mock.Anything, mock.Anything).Return(&sts.AssumeRoleOutput{Credentials: &ststypes.Credentials{
				AccessKeyId: aws.String("a"), SecretAccessKey: aws.String("b"), SessionToken: aws.String("c"),
				Expiration: aws.Time(clock.Add(time.Hour)),
			}}, nil)
			m.On("GetRoleAs", mock.Anything, mock.Anything, mock.Anything).Return(nil, &smithy.GenericAPIError{Code: code})

			for range 5 * 6 {
				_, err := c.GetRoleTags(t.Context(), "arn:aws:iam::222222222222:role/deploy")
				require.Error(t, err)
				*clock = clock.Add(10 * time.Second)
			}
			m.AssertNumberOfCalls(t, "AssumeRole", wantAssumes)
			m.AssertNumberOfCalls(t, "GetRoleAs", 5*6+wantAssumes-1)
		})
	}
}

func TestGetRoleTags_RejectedSpokeReadIsRetriedOnceWithNewCredentials(t *testing.T) {
	for code, wantReads := range map[string]int{
		"AccessDenied":         3,
		"InvalidClientTokenId": 3,
		"ExpiredToken":         3,
		"Throttling":           2,
	} {
		t.Run(code, func(t *testing.T) {
			m := new(MockAwsServiceWrapper)
			c, clock := newMissConsumer(m)
			creds := func(id string) *sts.AssumeRoleOutput {
				return &sts.AssumeRoleOutput{Credentials: &ststypes.Credentials{
					AccessKeyId: aws.String(id), SecretAccessKey: aws.String("b"), SessionToken: aws.String("c"),
					Expiration: aws.Time(clock.Add(time.Hour)),
				}}
			}
			usesRevoked := mock.MatchedBy(func(p aws.CredentialsProvider) bool {
				v, err := p.Retrieve(t.Context())
				return err == nil && v.AccessKeyID == "revoked"
			})
			ok := &iam.GetRoleOutput{Role: &iamtypes.Role{}}
			m.On("GetCallerPartition", mock.Anything).Return("aws", nil)
			m.On("AssumeRole", mock.Anything, mock.Anything).Return(creds("revoked"), nil).Once()
			m.On("AssumeRole", mock.Anything, mock.Anything).Return(creds("fresh"), nil)
			m.On("GetRoleAs", mock.Anything, mock.Anything, usesRevoked).Return(ok, nil).Once()
			m.On("GetRoleAs", mock.Anything, mock.Anything, usesRevoked).Return(nil, &smithy.GenericAPIError{Code: code})
			m.On("GetRoleAs", mock.Anything, mock.Anything, mock.Anything).Return(ok, nil)

			_, err := c.GetRoleTags(t.Context(), "arn:aws:iam::222222222222:role/first")
			require.NoError(t, err)
			*clock = clock.Add(2 * time.Minute)
			_, err = c.GetRoleTags(t.Context(), "arn:aws:iam::222222222222:role/deploy")
			require.Equal(t, wantReads == 3, err == nil, "%v", err)
			m.AssertNumberOfCalls(t, "GetRoleAs", wantReads)
			m.AssertNumberOfCalls(t, "AssumeRole", wantReads-1)
		})
	}
}

func TestRenewRejectedSpoke_KeepsNewerCredentials(t *testing.T) {
	m := new(MockAwsServiceWrapper)
	c, clock := newMissConsumer(m)
	older, newer := &sliceCreds{}, &sliceCreds{parts: []string{"x"}}
	slot := "aws\x00222222222222"
	c.spokeCache[slot] = cachedCreds{provider: newer, assumed: clock.Add(-time.Hour)}

	expired := &smithy.GenericAPIError{Code: "ExpiredToken"}
	c.renewRejectedSpoke("aws", "222222222222", older, expired)
	require.False(t, c.spokeCache[slot].renew)
	c.renewRejectedSpoke("aws", "222222222222", newer, expired)
	require.True(t, c.spokeCache[slot].renew)

	require.False(t, c.keepSpoke(slot, older))
	require.True(t, c.spokeCache[slot].renew)
}

func TestRenewRejectedSpoke_CountsWallTimeWhenMonotonicClockStops(t *testing.T) {
	m := new(MockAwsServiceWrapper)
	c, clock := newMissConsumer(m)
	creds := &sliceCreds{}
	slot := "aws\x00222222222222"
	c.spokeCache[slot] = cachedCreds{provider: creds, assumed: *clock}

	*clock = clocktest.ShiftWall(t, *clock, spokeReassumeAfter)
	c.renewRejectedSpoke("aws", "222222222222", creds, &smithy.GenericAPIError{Code: "AccessDenied"})
	require.True(t, c.spokeCache[slot].renew)
}

func TestGetRoleTags_RejectedSpokeCredentialsStayInUseWhileReassumeFails(t *testing.T) {
	for _, code := range []string{"AccessDenied", "InvalidClientTokenId", "ExpiredToken"} {
		t.Run(code, func(t *testing.T) {
			m := new(MockAwsServiceWrapper)
			c, clock := newMissConsumer(m)
			denied := func(in *iam.GetRoleInput) bool { return aws.ToString(in.RoleName) == "denied" }
			m.On("GetCallerPartition", mock.Anything).Return("aws", nil)
			m.On("AssumeRole", mock.Anything, mock.Anything).Return(&sts.AssumeRoleOutput{Credentials: &ststypes.Credentials{
				AccessKeyId: aws.String("a"), SecretAccessKey: aws.String("b"), SessionToken: aws.String("c"),
				Expiration: aws.Time(clock.Add(time.Hour)),
			}}, nil).Once()
			m.On("AssumeRole", mock.Anything, mock.Anything).Return(nil, &smithy.GenericAPIError{Code: "Throttling"})
			m.On("GetRoleAs", mock.Anything, mock.MatchedBy(denied), mock.Anything).Return(nil, &smithy.GenericAPIError{Code: code})
			m.On("GetRoleAs", mock.Anything, mock.Anything, mock.Anything).Return(&iam.GetRoleOutput{Role: &iamtypes.Role{}}, nil)

			for i := range 5 * 6 {
				_, err := c.GetRoleTags(t.Context(), "arn:aws:iam::222222222222:role/denied")
				require.Error(t, err)
				_, err = c.GetRoleTags(t.Context(), fmt.Sprintf("arn:aws:iam::222222222222:role/covered-%d", i))
				require.NoError(t, err)
				*clock = clock.Add(10 * time.Second)
			}
			m.AssertNumberOfCalls(t, "AssumeRole", 5)
		})
	}
}

func TestGetRoleTags_FailedReassumeNeverFallsBackToStaleSpokeCredentials(t *testing.T) {
	for name, tt := range map[string]struct {
		otherExternalID bool
		expiresIn       time.Duration
		wantErr         bool
	}{
		"current":                  {false, time.Hour, false},
		"other external ID":        {true, time.Hour, true},
		"past the cached lifetime": {false, -time.Second, true},
	} {
		t.Run(name, func(t *testing.T) {
			m := new(MockAwsServiceWrapper)
			c, clock := newMissConsumer(m)
			m.On("GetCallerPartition", mock.Anything).Return("aws", nil)
			m.On("AssumeRole", mock.Anything, mock.Anything).Return(nil, &smithy.GenericAPIError{Code: "Throttling"})
			m.On("GetRoleAs", mock.Anything, mock.Anything, mock.Anything).Return(&iam.GetRoleOutput{Role: &iamtypes.Role{}}, nil)

			cached := *c.Config.CrossAccount
			if tt.otherExternalID {
				cached.ExternalID += "-old"
			}
			c.spokeCache["aws\x00222222222222"] = cachedCreds{
				key: spokeCacheKey("aws", "222222222222", &cached), provider: &sliceCreds{},
				assumed: clock.Add(-time.Hour), expires: clock.Add(tt.expiresIn), renew: true,
			}
			_, err := c.GetRoleTags(t.Context(), "arn:aws:iam::222222222222:role/deploy")
			require.Equal(t, tt.wantErr, err != nil, "%v", err)
			m.AssertNumberOfCalls(t, "AssumeRole", 1)
		})
	}
}
