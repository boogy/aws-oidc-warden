package aws

import (
	"context"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	iamtypes "github.com/aws/aws-sdk-go-v2/service/iam/types"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// slowAWS runs delay before the named operation and answers the others at once.
type slowAWS struct {
	gatedSTS
	op    string
	delay func(context.Context) error
}

func (s *slowAWS) AssumeRole(ctx context.Context, in *sts.AssumeRoleInput) (*sts.AssumeRoleOutput, error) {
	if s.op == "AssumeRole" {
		if err := s.delay(ctx); err != nil {
			return nil, err
		}
	}
	return s.gatedSTS.AssumeRole(ctx, in)
}

func (s *slowAWS) role(ctx context.Context, op string) (*iam.GetRoleOutput, error) {
	if s.op == op {
		if err := s.delay(ctx); err != nil {
			return nil, err
		}
	}
	return &iam.GetRoleOutput{Role: &iamtypes.Role{}}, nil
}

func (s *slowAWS) GetRole(ctx context.Context, _ *iam.GetRoleInput) (*iam.GetRoleOutput, error) {
	return s.role(ctx, "GetRole")
}

func (s *slowAWS) GetRoleAs(ctx context.Context, _ *iam.GetRoleInput, _ aws.CredentialsProvider) (*iam.GetRoleOutput, error) {
	return s.role(ctx, "GetRoleAs")
}

func TestSharedLookupTimeout(t *testing.T) {
	const (
		requestBudget = 10 * time.Second
		hubRole       = "arn:aws:iam::111111111111:role/app"
		memberRole    = "arn:aws:iam::222222222222:role/app"
	)
	hang := func(ctx context.Context) error { <-ctx.Done(); return ctx.Err() }
	slow := func(ctx context.Context) error {
		select {
		case <-time.After(12 * time.Second):
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}

	for _, op := range []string{"GetCallerIdentity", "AssumeRole", "GetRole", "GetRoleAs"} {
		for name, tc := range map[string]struct {
			first     func(context.Context) error
			wantCalls int32
		}{
			"a hung call is replaced":              {hang, 2},
			"a call slower than a request is kept": {slow, 1},
		} {
			t.Run(op+"/"+name, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					var calls atomic.Int32
					delay := func(ctx context.Context) error {
						if calls.Add(1) == 1 {
							return tc.first(ctx)
						}
						return nil
					}

					var lookup func(context.Context) error
					if op == "GetCallerIdentity" {
						w := &AwsServiceWrapper{
							defaultTimeout: 30 * time.Second,
							getCallerIdentityFn: func(ctx context.Context) (*sts.GetCallerIdentityOutput, error) {
								if err := delay(ctx); err != nil {
									return nil, err
								}
								return hubIdentity(ctx)
							},
						}
						lookup = func(ctx context.Context) error { _, err := w.GetCallerAccount(ctx); return err }
					} else {
						s := &slowAWS{MockAwsServiceWrapper: new(MockAwsServiceWrapper), op: op, delay: delay}
						c := newTagAuthConsumer(s.MockAwsServiceWrapper)
						c.AWS, c.now = s, time.Now
						role := memberRole
						if op == "GetRole" {
							role = hubRole
						}
						lookup = func(ctx context.Context) error { _, err := c.GetRoleTags(ctx, role); return err }
					}
					request := func() error {
						ctx, cancel := context.WithTimeout(t.Context(), requestBudget)
						defer cancel()
						return lookup(ctx)
					}

					require.ErrorIs(t, request(), context.DeadlineExceeded)
					time.Sleep(6 * time.Second)
					require.NoError(t, request())
					assert.Equal(t, tc.wantCalls, calls.Load())
				})
			})
		}
	}
}
