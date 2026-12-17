package handler_test

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	ststypes "github.com/aws/aws-sdk-go-v2/service/sts/types"
	"github.com/boogy/aws-oidc-warden/internal/cache"
	"github.com/boogy/aws-oidc-warden/internal/config"
	"github.com/boogy/aws-oidc-warden/internal/handler"
	"github.com/boogy/aws-oidc-warden/internal/types"
	"github.com/boogy/aws-oidc-warden/internal/validator"
	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fakeReplayGuard models DynamoDB's conditional write: the first Consume of a pair wins.
type fakeReplayGuard struct {
	mu      sync.Mutex
	seen    map[[2]string]bool
	calls   int
	lastExp time.Time
	err     error
}

func (g *fakeReplayGuard) Consume(_ context.Context, issuer, jti string, expiresAt time.Time) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.calls++
	g.lastExp = expiresAt
	if g.err != nil {
		return g.err
	}
	if g.seen == nil {
		g.seen = map[[2]string]bool{}
	}
	k := [2]string{issuer, jti}
	if g.seen[k] {
		return cache.ErrTokenReplayed
	}
	g.seen[k] = true
	return nil
}

var replayExp = time.Unix(1_900_000_000, 0)

func replayClaims(jti string) *types.Claims {
	c := allowClaims("org/repo")
	c.ID = jti
	c.ExpiresAt = jwt.NewNumericDate(replayExp)
	return c
}

func replayCfg(t *testing.T, enabled bool, mutate ...func(*config.Config)) *config.Config {
	t.Helper()
	cfg := &config.Config{
		Issuers:             []config.IssuerConfig{{Issuer: testIssuer, Provider: "github", Audiences: []string{"sts.amazonaws.com"}}},
		RoleSessionName:     "test",
		Cache:               &config.Cache{Type: "dynamodb", DynamoDBTable: "jwks"},
		JTIReplayProtection: enabled,
		RoleMappings: []config.RoleMapping{{
			Subject: config.Patterns{"org/repo"},
			Roles:   handler.RoleEntries(testRoleARN),
		}},
	}
	for _, m := range mutate {
		m(cfg)
	}
	require.NoError(t, cfg.Validate())
	return cfg
}

func replayRequest(proc *handler.RequestProcessor, role string) (*handler.IssuedCredentials, error) {
	return proc.ProcessRequest(context.Background(), &handler.RequestData{Role: role}, validator.ExtractionInput{Token: "t"}, "req-1", slog.New(slog.DiscardHandler))
}

// Under jti_replay_protection a jti is spent once, only by an authorized request, and every store doubt denies.
func TestReplayProtectionAssumeRole(t *testing.T) {
	type use struct {
		jti     string
		role    string
		wantErr error
	}
	tests := []struct {
		name       string
		enabled    bool
		guard      *fakeReplayGuard // nil: no store was built
		uses       []use
		wantCalls  int
		wantAssume int
		wantReason string
	}{
		{"disabled makes no store call and allows reuse", false, &fakeReplayGuard{}, []use{{"j1", testRoleARN, nil}, {"j1", testRoleARN, nil}}, 0, 2, ""},
		{"first use passes", true, &fakeReplayGuard{}, []use{{"j1", testRoleARN, nil}}, 1, 1, ""},
		{"second use is denied", true, &fakeReplayGuard{}, []use{{"j1", testRoleARN, nil}, {"j1", testRoleARN, handler.ErrTokenReplayed}}, 2, 1, "token jti already used"},
		{"second use for another role is denied", true, &fakeReplayGuard{}, []use{{"j1", testRoleARN, nil}, {"j1", otherRoleARN, handler.ErrRoleNotPermitted}}, 1, 1, ""},
		{"distinct jtis pass", true, &fakeReplayGuard{}, []use{{"j1", testRoleARN, nil}, {"j2", testRoleARN, nil}}, 2, 2, ""},
		{"missing jti is denied", true, &fakeReplayGuard{}, []use{{"", testRoleARN, handler.ErrTokenValidationFailed}}, 0, 0, "token has no jti"},
		{"store error fails closed", true, &fakeReplayGuard{err: errors.New("throttled")}, []use{{"j1", testRoleARN, handler.ErrReplayCheckUnavailable}}, 1, 0, "jti replay store write failed"},
		{"no store fails closed", true, nil, []use{{"j1", testRoleARN, handler.ErrReplayCheckUnavailable}}, 0, 0, "jti replay store unavailable"},
		{"unauthorized caller cannot spend a jti", true, &fakeReplayGuard{}, []use{{"j1", otherRoleARN, handler.ErrRoleNotPermitted}, {"j1", testRoleARN, nil}}, 1, 1, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cons := mockConsumer(t)
			ext := &fixedExtractor{}
			sink := &fakeAuditSink{}
			proc := handler.NewRequestProcessor(config.NewStaticProvider(replayCfg(t, tt.enabled)), cons, ext, sink, "test")
			if tt.guard != nil {
				proc.WithReplayGuard(tt.guard)
			}
			for i, u := range tt.uses {
				ext.claims = replayClaims(u.jti)
				creds, err := replayRequest(proc, u.role)
				if u.wantErr == nil {
					require.NoError(t, err, "use %d", i)
					require.NotNil(t, creds)
					continue
				}
				require.ErrorIs(t, err, u.wantErr, "use %d", i)
				assert.Nil(t, creds)
			}
			if tt.guard != nil {
				assert.Equal(t, tt.wantCalls, tt.guard.calls, "store calls")
			}
			assert.Equal(t, tt.wantAssume, cons.assumeCalls, "AssumeRole calls")
			if tt.wantReason != "" {
				rec := sink.last(t)
				assert.Equal(t, "replay", rec["stage"])
				assert.Equal(t, tt.wantReason, rec["reason"])
			}
		})
	}
}

// The replay item lives exactly as long as the token can still validate: exp plus jwt_leeway.
func TestReplayProtectionTTLIsExpPlusLeeway(t *testing.T) {
	leeway := 45 * time.Second
	g := &fakeReplayGuard{}
	cfg := replayCfg(t, true, func(c *config.Config) { c.JWTLeeway = &leeway })
	proc := handler.NewRequestProcessor(config.NewStaticProvider(cfg), mockConsumer(t), &fixedExtractor{claims: replayClaims("j1")}, nil, "test").WithReplayGuard(g)
	_, err := replayRequest(proc, testRoleARN)
	require.NoError(t, err)
	assert.Equal(t, replayExp.Add(leeway), g.lastExp)
}

// lockedConsumer serializes the fake so concurrent requests are race-free.
type lockedConsumer struct {
	mu sync.Mutex
	*fakeConsumer
}

func (l *lockedConsumer) AssumeRole(ctx context.Context, role, name string, p *string, d *int32, tags []ststypes.Tag, tr bool) (*ststypes.Credentials, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.fakeConsumer.AssumeRole(ctx, role, name, p, d, tags, tr)
}

func (l *lockedConsumer) IsTargetAccountAllowed(ctx context.Context, cfg *config.Config, role string) (bool, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.fakeConsumer.IsTargetAccountAllowed(ctx, cfg, role)
}

func TestReplayProtectionConcurrentUseHasOneWinner(t *testing.T) {
	g := &fakeReplayGuard{}
	cons := &lockedConsumer{fakeConsumer: mockConsumer(t)}
	proc := handler.NewRequestProcessor(config.NewStaticProvider(replayCfg(t, true)), cons, &fixedExtractor{claims: replayClaims("j1")}, nil, "test").WithReplayGuard(g)
	var wins, replays atomic.Int32
	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			_, err := replayRequest(proc, testRoleARN)
			switch {
			case err == nil:
				wins.Add(1)
			case errors.Is(err, handler.ErrTokenReplayed):
				replays.Add(1)
			}
		})
	}
	wg.Wait()
	assert.EqualValues(t, 1, wins.Load())
	assert.EqualValues(t, 15, replays.Load())
	assert.Equal(t, 1, cons.assumeCalls)
}

// The IdP mint path spends the jti too, before the web identity exchange.
func TestReplayProtectionIdP(t *testing.T) {
	for _, only := range []bool{false, true} {
		t.Run(map[bool]string{false: "idp_token", true: "idp.only"}[only], func(t *testing.T) {
			cfg := idpConfig(t, true, "", func(c *config.Config) {
				c.JTIReplayProtection = true
				c.Cache = &config.Cache{Type: "dynamodb", DynamoDBTable: "jwks"}
				c.IdP.Only = only
			})
			cons := mockWI(t)
			g := &fakeReplayGuard{}
			ext := &fixedExtractor{claims: replayClaims("j1")}
			proc, sink, _ := idpProcessorFor(t, cfg, cons, ext)
			proc.WithReplayGuard(g)
			var buf bytes.Buffer
			_, err := mint(t, proc, handler.RequestData{}, &buf)
			require.NoError(t, err)
			_, err = mint(t, proc, handler.RequestData{}, &buf)
			require.ErrorIs(t, err, handler.ErrTokenReplayed)
			assert.Equal(t, 1, cons.wiCalls)
			assert.Zero(t, cons.assumeCalls)
			assert.Equal(t, 2, g.calls)
			assert.Equal(t, "replay", sink.last(t)["stage"])
		})
	}
}
