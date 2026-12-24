package aws

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	iamtypes "github.com/aws/aws-sdk-go-v2/service/iam/types"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/aws/aws-sdk-go-v2/service/sts/types"
	"github.com/aws/smithy-go"
	gtvcfg "github.com/boogy/aws-oidc-warden/internal/config"
	"github.com/boogy/aws-oidc-warden/internal/logevent"
	"github.com/boogy/aws-oidc-warden/internal/utils"
	"golang.org/x/sync/singleflight"
)

// AwsConsumerInterface encapsulates all actions performs with the AWS services
type AwsConsumerInterface interface {
	AssumeRole(ctx context.Context, roleARN, sessionName string, sessionPolicy *string, duration *int32, tags []types.Tag, transitive bool) (*types.Credentials, error)
	AssumeRoleWithWebIdentity(ctx context.Context, roleARN, sessionName, token string, policy *string, duration int32) (*types.Credentials, error)
	GetS3Object(ctx context.Context, bucket, key string) (io.ReadCloser, error)
	GetS3ObjectIfChanged(ctx context.Context, bucket, key, prevETag, expectedOwner string) (data []byte, etag string, err error)
	GetRoleTags(ctx context.Context, roleARN string) (map[string]string, error)
	NoteTagAuthGrant(roleARN string)
	IsTargetAccountAllowed(ctx context.Context, cfg *gtvcfg.Config, roleArn string) (bool, error)
}

// cachedCreds holds spoke credentials for an account until shortly before expiry.
type cachedCreds struct {
	key      string
	provider aws.CredentialsProvider
	assumed  time.Time
	expires  time.Time
	renew    bool // IAM denied a read: replace once a new AssumeRole succeeds
}

// AwsConsumer is the implementation of AwsConsumerInterface
type AwsConsumer struct {
	AWS    AwsServiceWrapperInterface
	Config *gtvcfg.Config

	configSource   func() *gtvcfg.Config // live-config getter; nil falls back to Config
	now            func() time.Time
	mu             sync.Mutex
	spokeCache     map[string]cachedCreds // keyed by partition and account
	spokeFlight    singleflight.Group     // keyed by spokeCacheKey
	roleFlight     singleflight.Group     // keyed by roleCacheKey
	roleTagCache   ttlCache[map[string]string]
	roleMissCache  ttlCache[error]
	roleGranted    ttlCache[struct{}]
	roleReadTAT    time.Time // GCRA theoretical arrival time for uncached GetRole calls
	grantedReadTAT time.Time // same, for roles tag-auth recently granted
}

// cfg returns the live config if a source is wired, else the construction-time Config.
func (a *AwsConsumer) cfg() *gtvcfg.Config {
	if a.configSource != nil {
		if c := a.configSource(); c != nil {
			return c
		}
	}
	return a.Config
}

// SetConfigSource wires a live-config getter so the consumer enforces the active config after hot-reload.
func (a *AwsConsumer) SetConfigSource(fn func() *gtvcfg.Config) { a.configSource = fn }

// NewAwsConsumer creates a new AwsConsumer
func NewAwsConsumer(cfg *gtvcfg.Config) *AwsConsumer {
	return &AwsConsumer{
		AWS:        NewAwsServiceWrapper(),
		Config:     cfg,
		now:        time.Now,
		spokeCache: make(map[string]cachedCreds),
	}
}

// SessionName fits name to the STS RoleSessionName rules the same way the audit record does (utils.FitSTSName).
func (a *AwsConsumer) SessionName(ctx context.Context, name string) string {
	if utils.ValidSTSName(name) {
		return name
	}
	sanitized := utils.SanitizeSTSName(name)
	if len(sanitized) > utils.MaxSTSNameLen {
		logevent.Warn(ctx, nil, logevent.STSSessionNameTruncated,
			"session name exceeds STS's 64-character limit and was truncated with a hash suffix",
			slog.String("original", name),
			slog.Int("originalLength", len(name)))
	}
	return utils.FitSanitizedSTSName(sanitized)
}

// spokeCredsFor returns cached spoke-role credentials for account in partition; (nil, nil) for the hub or with cross-account off.
func (a *AwsConsumer) spokeCredsFor(ctx context.Context, partition, account string) (aws.CredentialsProvider, error) {
	cfg := a.cfg()
	if cfg == nil || cfg.CrossAccount == nil || !cfg.CrossAccount.Enabled {
		return nil, nil
	}
	hubPartition, hub, err := a.hubIdentity(ctx)
	if err != nil {
		return nil, err
	}
	if partition != hubPartition {
		return nil, fmt.Errorf("%w: %w: hub credentials cannot reach partition %s from %s", ErrAccountNotAllowed, ErrOtherPartition, partition, hubPartition)
	}
	if account == hub {
		return nil, nil
	}
	if !accountAllowed(cfg, account, hub) {
		return nil, fmt.Errorf("%w: %s", ErrAccountNotAllowed, account)
	}

	key := spokeCacheKey(partition, account, cfg.CrossAccount)
	slot := partition + "\x00" + account
	a.mu.Lock()
	c, ok := a.spokeCache[slot]
	a.mu.Unlock()
	if ok && c.key == key && !c.renew && a.now().Before(c.expires) {
		return c.provider, nil
	}

	// Detached so one caller's cancellation can't fail the others sharing the flight.
	flightCtx := context.WithoutCancel(ctx)
	ch := a.spokeFlight.DoChan(key, func() (any, error) {
		a.mu.Lock()
		c, ok := a.spokeCache[slot]
		a.mu.Unlock()
		usable := ok && c.key == key && a.now().Before(c.expires)
		if usable && !c.renew {
			return c.provider, nil
		}
		assumeCtx, cancel := context.WithTimeout(flightCtx, sharedCallTimeout)
		defer cancel()
		provider, err := a.assumeSpoke(assumeCtx, cfg, partition, account, key)
		if err != nil && usable && a.keepSpoke(slot, c.provider) {
			return c.provider, nil
		}
		return provider, err
	})
	select {
	case res := <-ch:
		if res.Err != nil {
			return nil, res.Err
		}
		return res.Val.(aws.CredentialsProvider), nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// spokeCacheKey binds cached spoke credentials to the role and external ID they were assumed with.
func spokeCacheKey(partition, account string, ca *gtvcfg.CrossAccount) string {
	return partition + "\x00" + account + "\x00" + ca.SpokeRoleName + "\x00" + ca.ExternalID
}

// assumeSpoke assumes the convention-named spoke role in account and caches it unless a reload has superseded key.
func (a *AwsConsumer) assumeSpoke(ctx context.Context, cfg *gtvcfg.Config, partition, account, key string) (aws.CredentialsProvider, error) {
	ca := cfg.CrossAccount
	spokeArn := fmt.Sprintf("arn:%s:iam::%s:role/%s", partition, account, ca.SpokeRoleName)
	sessionName := "aow-broker"
	dur := max(int32(ca.SpokeSessionDuration.Seconds()), utils.MinSTSSessionSecs)
	// STS fails rather than clamps a chained session over 1h.
	if dur > utils.RoleChainingMaxSecs {
		logevent.Warn(ctx, nil, logevent.STSDurationClamped, "spoke_session_duration exceeds the 1h role-chaining cap; clamping",
			slog.Int64("requestedSeconds", int64(dur)),
			slog.String("clampReason", "role_chaining_cap"))
		dur = utils.RoleChainingMaxSecs
	}
	input := &sts.AssumeRoleInput{
		RoleArn:         &spokeArn,
		RoleSessionName: &sessionName,
		DurationSeconds: &dur,
	}
	if ca.ExternalID != "" {
		input.ExternalId = &ca.ExternalID
	}
	out, err := a.AWS.AssumeRole(ctx, input)
	if err != nil {
		return nil, fmt.Errorf("assume spoke role %s: %w", spokeArn, err)
	}
	if !credentialsComplete(out.Credentials) {
		return nil, fmt.Errorf("spoke role %s returned incomplete credentials", spokeArn)
	}
	cr := out.Credentials
	static := credentials.NewStaticCredentialsProvider(*cr.AccessKeyId, *cr.SecretAccessKey, *cr.SessionToken)
	provider := &static // pointer identity keys the wrapper's IAM client cache
	expires := a.now().Add(time.Hour)
	if cr.Expiration != nil {
		expires = cr.Expiration.Add(-5 * time.Minute) // refresh margin
	}

	// Identifiers only, never credential material.
	logevent.Info(ctx, nil, logevent.STSSpokeAssumed, "assumed spoke role for cross-account operation",
		slog.String("roleArn", spokeArn),
		slog.String("sessionName", sessionName),
		slog.Time("expires", expires))

	a.mu.Lock()
	if live := a.cfg(); live != nil && live.CrossAccount != nil && spokeCacheKey(partition, account, live.CrossAccount) == key {
		a.spokeCache[partition+"\x00"+account] = cachedCreds{key: key, provider: provider, assumed: a.now(), expires: expires}
	}
	a.mu.Unlock()
	return provider, nil
}

// spokeReassumeAfter limits re-assumes to one per account and interval: a caller can cause AccessDenied at will.
const spokeReassumeAfter = time.Minute

// keepSpoke puts creds back in use for another interval after a failed renewal; false if they were replaced.
func (a *AwsConsumer) keepSpoke(slot string, creds aws.CredentialsProvider) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	c, ok := a.spokeCache[slot]
	if !ok || c.provider != creds {
		return false
	}
	c.assumed, c.renew = a.now(), false
	a.spokeCache[slot] = c
	return true
}

// renewRejectedSpoke marks creds for renewal if err shows IAM rejected them, and reports whether it does.
func (a *AwsConsumer) renewRejectedSpoke(partition, account string, creds aws.CredentialsProvider, err error) bool {
	apiErr, ok := errors.AsType[smithy.APIError](err)
	if !ok {
		return false
	}
	switch apiErr.ErrorCode() {
	case "AccessDenied", "InvalidClientTokenId", "ExpiredToken":
	default:
		return false
	}
	slot := partition + "\x00" + account
	a.mu.Lock()
	defer a.mu.Unlock()
	if c, ok := a.spokeCache[slot]; ok && c.provider == creds && utils.PastDeadline(a.now(), c.assumed.Add(spokeReassumeAfter)) {
		// Kept until replaced: a denial may concern only one role, and the entry carries the re-assume limit.
		c.renew = true
		a.spokeCache[slot] = c
	}
	return true
}

// AssumeRoleWithWebIdentity exchanges an OIDC token for credentials without SigV4 signing.
func (a *AwsConsumer) AssumeRoleWithWebIdentity(ctx context.Context, roleARN, sessionName, token string, policy *string, duration int32) (*types.Credentials, error) {
	if roleARN == "" {
		return nil, errors.New("roleARN cannot be empty")
	}
	if sessionName == "" {
		return nil, errors.New("sessionName cannot be empty")
	}
	if token == "" {
		return nil, errors.New("token cannot be empty")
	}
	// Unsigned call: the warden's IAM permissions don't bound the target account.
	allowed, err := a.IsTargetAccountAllowed(ctx, nil, roleARN)
	if err != nil {
		return nil, err
	}
	if !allowed {
		return nil, fmt.Errorf("%w: %s", ErrAccountNotAllowed, roleARN)
	}

	in := &sts.AssumeRoleWithWebIdentityInput{
		RoleArn:          aws.String(roleARN),
		RoleSessionName:  aws.String(sessionName),
		WebIdentityToken: aws.String(token),
		DurationSeconds:  aws.Int32(duration),
	}
	if policy != nil && *policy != "" {
		in.Policy = policy
	}

	out, err := a.AWS.AssumeRoleWithWebIdentity(ctx, in)
	if err != nil {
		return nil, classifyWebIdentityError(err)
	}
	if !credentialsComplete(out.Credentials) {
		return nil, fmt.Errorf("%w: %s", ErrWebIdentityIncompleteCredentials, roleARN)
	}
	return out.Credentials, nil
}

// credentialsComplete reports whether cr carries an access key, secret key and session token.
func credentialsComplete(cr *types.Credentials) bool {
	return cr != nil && aws.ToString(cr.AccessKeyId) != "" && aws.ToString(cr.SecretAccessKey) != "" && aws.ToString(cr.SessionToken) != ""
}

// AssumeRole assumes roleArn with the caller-built session tags attached as given, transitive if asked.
func (a *AwsConsumer) AssumeRole(ctx context.Context, roleArn, sessionName string, sessionPolicy *string, duration *int32, tags []types.Tag, transitive bool) (*types.Credentials, error) {
	if roleArn == "" {
		return nil, errors.New("roleArn cannot be empty")
	}

	if sessionName == "" {
		return nil, errors.New("sessionName cannot be empty")
	}

	cleanSessionName := a.SessionName(ctx, sessionName)

	var durationSeconds int32 = utils.DefaultSTSSessionSecs
	if duration != nil && *duration > 0 {
		if *duration < utils.MinSTSSessionSecs {
			logevent.Warn(ctx, nil, logevent.STSDurationClamped, "duration is below the STS minimum; using the minimum",
				slog.Int64("requestedSeconds", int64(*duration)),
				slog.String("clampReason", "below_minimum"))
			durationSeconds = utils.MinSTSSessionSecs
		} else if *duration > utils.MaxSTSSessionSecs {
			logevent.Warn(ctx, nil, logevent.STSDurationClamped, "duration exceeds the STS maximum; using the maximum",
				slog.Int64("requestedSeconds", int64(*duration)),
				slog.String("clampReason", "above_maximum"))
			durationSeconds = utils.MaxSTSSessionSecs
		} else {
			durationSeconds = *duration
		}
	}

	var assumeRoleInput sts.AssumeRoleInput
	assumeRoleInput.RoleArn = &roleArn
	assumeRoleInput.RoleSessionName = &cleanSessionName
	assumeRoleInput.DurationSeconds = &durationSeconds

	if sessionPolicy != nil && *sessionPolicy != "" {
		assumeRoleInput.Policy = sessionPolicy
	}

	if len(tags) > 0 {
		assumeRoleInput.Tags = tags
	}

	// Transitive so ABAC survives further role chaining by the target role.
	if transitive {
		if keys := TransitiveKeys(assumeRoleInput.Tags); len(keys) > 0 {
			assumeRoleInput.TransitiveTagKeys = keys
		}
	}

	// Always hub -> target in one hop; the spoke role is only for GetRoleTags.
	account, _, err := utils.ParseRoleARN(roleArn)
	if err != nil {
		return nil, err
	}

	hub, isRoleSession, err := a.AWS.GetCallerIdentityInfo(ctx)
	if err != nil {
		return nil, fmt.Errorf("resolve caller identity: %w", err)
	}
	hubPartition, err := a.AWS.GetCallerPartition(ctx)
	if err != nil {
		return nil, fmt.Errorf("resolve hub partition: %w", err)
	}
	if partition := utils.ARNPartition(roleArn); partition != hubPartition {
		return nil, fmt.Errorf("%w: %w: %s is in partition %s; hub credentials reach only %s, so enable the IdP for this role", ErrAccountNotAllowed, ErrOtherPartition, roleArn, partition, hubPartition)
	}

	if !targetAllowed(a.cfg(), account, hub) {
		return nil, fmt.Errorf("%w: %s", ErrAccountNotAllowed, roleArn)
	}

	// Role chaining caps at 1h even when account == hub; STS fails rather than clamps.
	if isRoleSession && durationSeconds > utils.RoleChainingMaxSecs {
		logevent.Warn(ctx, nil, logevent.STSDurationClamped, "source credentials are a role session; role chaining caps sessions at 1h; clamping duration",
			slog.Int64("requestedSeconds", int64(durationSeconds)),
			slog.String("clampReason", "role_chaining_cap"))
		durationSeconds = utils.RoleChainingMaxSecs
		assumeRoleInput.DurationSeconds = &durationSeconds
	}

	result, err := a.AWS.AssumeRole(ctx, &assumeRoleInput)
	if err != nil {
		return nil, fmt.Errorf("unable to perform sts.AssumeRole: %w", classifyAssumeRoleError(err))
	}

	if !credentialsComplete(result.Credentials) {
		return nil, errors.New("sts.AssumeRole returned incomplete credentials")
	}

	return result.Credentials, nil
}

// TransitiveKeys returns every attached tag key; tag names are operator-configured.
func TransitiveKeys(tags []types.Tag) []string {
	keys := make([]string, 0, len(tags))
	for _, t := range tags {
		if t.Key != nil {
			keys = append(keys, *t.Key)
		}
	}
	return keys
}

// Session-tag limits enforced by AWS STS, plus the shared key/value charset.
const (
	maxSessionTags      = 50
	maxSessionTagKeyLen = 128
	maxSessionTagValLen = 256
)

// validSessionTagString reports whether s is entirely [A-Za-z0-9 _.:/=+@-] (ASCII; any UTF-8 byte is invalid).
func validSessionTagString(s string) bool {
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case 'a' <= c && c <= 'z', 'A' <= c && c <= 'Z', '0' <= c && c <= '9':
		case c == ' ', c == '_', c == '.', c == ':', c == '/', c == '=', c == '+', c == '@', c == '-':
		default:
			return false
		}
	}
	return true
}

// ErrSessionTagUnrepresentable marks a configured session tag whose present claim value STS cannot hold.
var ErrSessionTagUnrepresentable = errors.New("session tag cannot be represented in STS")

// BuildSessionTags maps tagSpec (STS key -> claim name) over rawClaims; an absent or empty claim is skipped, any other entry STS cannot hold is an error.
// Values are never altered, except that githubActors rewrites a GitHub bot actor X[Y] to X:Y.
func BuildSessionTags(ctx context.Context, rawClaims map[string]any, tagSpec map[string]string, githubActors bool) ([]types.Tag, error) {
	if len(rawClaims) == 0 || len(tagSpec) == 0 {
		return nil, nil
	}

	tags := make([]types.Tag, 0, min(len(tagSpec), maxSessionTags))
	for _, tagKey := range utils.SortedKeys(tagSpec) {
		claimName := tagSpec[tagKey]
		raw, ok := rawClaims[claimName]
		if !ok || raw == nil {
			continue
		}
		value := utils.FormatClaimValue(raw)
		if value == "" {
			continue
		}
		if s, isStr := raw.(string); isStr && githubActors && (claimName == "actor" || claimName == "triggering_actor") {
			if bot, ok := githubBotActor(s); ok {
				value = bot
			}
		}

		var reason string
		switch {
		case utils.IsInexactNumber(raw):
			reason = "inexact_number"
		case len(tagKey) > maxSessionTagKeyLen || !validSessionTagString(tagKey):
			reason = "invalid_key"
		case len(value) > maxSessionTagValLen || !validSessionTagString(value):
			reason = "invalid_value"
		case len(tags) >= maxSessionTags:
			reason = "limit_reached"
		}
		if reason != "" {
			logevent.Warn(ctx, nil, logevent.STSSessionTagRejected, "rejecting request: session tag cannot be represented in STS",
				slog.String("tagKey", tagKey), slog.String("claim", claimName),
				slog.String("rejectReason", reason))
			return nil, fmt.Errorf("%w: tag %q from claim %q: %s", ErrSessionTagUnrepresentable, tagKey, claimName, reason)
		}
		tags = append(tags, types.Tag{
			Key:   aws.String(tagKey),
			Value: aws.String(value),
		})
	}

	if len(tags) == 0 {
		return nil, nil
	}
	return tags, nil
}

// githubBotActor rewrites X[Y] (one trailing group, X and Y non-empty and bracket-free) to X:Y; GitHub logins never contain ":".
func githubBotActor(v string) (string, bool) {
	x, rest, ok := strings.Cut(v, "[")
	y, ok2 := strings.CutSuffix(rest, "]")
	if !ok || !ok2 || x == "" || y == "" || strings.ContainsAny(x, "]") || strings.ContainsAny(y, "[]") {
		return "", false
	}
	return x + ":" + y, true
}

// accountAllowed reports whether account is the hub or admitted by accountListed.
func accountAllowed(cfg *gtvcfg.Config, account, hub string) bool {
	if cfg == nil {
		return true
	}
	return account == hub || accountListed(cfg, account)
}

// accountListed reports whether cross_account admits account: not denied, and allow-listed or the allow-list empty.
func accountListed(cfg *gtvcfg.Config, account string) bool {
	ca := cfg.CrossAccount
	if ca == nil {
		return true
	}
	return !slices.Contains(ca.DeniedAccounts, account) && (len(ca.AllowedAccounts) == 0 || slices.Contains(ca.AllowedAccounts, account))
}

// IsTargetAccountAllowed reports whether roleArn's account passes cfg's cross_account rule; nil cfg means the live config.
func (a *AwsConsumer) IsTargetAccountAllowed(ctx context.Context, cfg *gtvcfg.Config, roleArn string) (bool, error) {
	account, _, err := utils.ParseRoleARN(roleArn)
	if err != nil {
		return false, err
	}
	hubPartition, hub, err := a.hubIdentity(ctx)
	if err != nil {
		return false, err
	}
	if cfg == nil {
		cfg = a.cfg()
	}
	if utils.ARNPartition(roleArn) != hubPartition {
		return crossAccountOn(cfg) && accountListed(cfg, account), nil
	}
	return targetAllowed(cfg, account, hub), nil
}

// hubIdentity returns the partition and account of the warden's own credentials.
func (a *AwsConsumer) hubIdentity(ctx context.Context) (partition, account string, err error) {
	if account, err = a.AWS.GetCallerAccount(ctx); err != nil {
		return "", "", fmt.Errorf("resolve hub account: %w", err)
	}
	if partition, err = a.AWS.GetCallerPartition(ctx); err != nil {
		return "", "", fmt.Errorf("resolve hub partition: %w", err)
	}
	return partition, account, nil
}

func crossAccountOn(cfg *gtvcfg.Config) bool {
	return cfg != nil && cfg.CrossAccount != nil && cfg.CrossAccount.Enabled
}

// targetAllowed is the cross_account rule: disabled means hub-only.
func targetAllowed(cfg *gtvcfg.Config, account, hub string) bool {
	if !crossAccountOn(cfg) {
		return account == hub
	}
	return accountAllowed(cfg, account, hub)
}

const (
	// roleTagCacheTTL bounds how long role tags are cached.
	roleTagCacheTTL = 60 * time.Second
	// roleMissTTL bounds how long a definitive NoSuchEntity is remembered.
	roleMissTTL   = 30 * time.Second
	maxRoleTags   = 4096
	maxRoleMisses = 4096
	// roleGrantedTTL bounds how long a role tag-auth granted keeps its own read budget.
	roleGrantedTTL = time.Hour
	// roleReadBurst and roleReadInterval bound uncached IAM GetRole calls per instance.
	roleReadBurst    = 20
	roleReadInterval = 200 * time.Millisecond
)

// sharedCallTimeout bounds one AWS call that several requests wait on; it stays above the
// handler's 10s request budget so a slow but healthy call can still fill the cache.
const sharedCallTimeout = 15 * time.Second

// ErrRoleReadLimited reports that the per-instance budget for uncached role tag reads is spent.
var ErrRoleReadLimited = errors.New("role tag read rate-limited")

// GetRoleTags returns roleARN's IAM tags, read with spoke credentials when cross-account.
func (a *AwsConsumer) GetRoleTags(ctx context.Context, roleARN string) (map[string]string, error) {
	// Checked against the live config before the cache so a revoked account is refused immediately.
	allowed, err := a.IsTargetAccountAllowed(ctx, nil, roleARN)
	if err != nil {
		return nil, err
	}
	if !allowed {
		return nil, fmt.Errorf("refusing to read tags for role %s: %w", roleARN, ErrAccountNotAllowed)
	}

	key, err := roleCacheKey(roleARN)
	if err != nil {
		return nil, err
	}
	if tags, ok, err := a.cachedRoleTags(key); ok {
		return maps.Clone(tags), err
	}

	// Detached so one caller's cancellation can't fail the others sharing the flight.
	flightCtx := context.WithoutCancel(ctx)
	ch := a.roleFlight.DoChan(key, func() (any, error) {
		if tags, ok, err := a.cachedRoleTags(key); ok {
			return tags, err
		}
		if !a.allowRoleRead(key) {
			return nil, ErrRoleReadLimited
		}
		return a.readRoleTags(flightCtx, key, roleARN)
	})
	select {
	case res := <-ch:
		if res.Err != nil {
			return nil, res.Err
		}
		// Clone so a mutating caller cannot poison the cache or a co-waiter.
		return maps.Clone(res.Val.(map[string]string)), nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// cachedRoleTags returns the live cached tags or NoSuchEntity error for key.
func (a *AwsConsumer) cachedRoleTags(key string) (map[string]string, bool, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	now := a.now()
	if tags, ok := a.roleTagCache.get(key, now); ok {
		return tags, true, nil
	}
	if err, ok := a.roleMissCache.get(key, now); ok {
		return nil, true, err
	}
	return nil, false, nil
}

// allowRoleRead reports whether an uncached GetRole for key may start now (GCRA token bucket).
// A role tag-auth recently granted has its own bucket, so a flood of other names cannot starve it.
func (a *AwsConsumer) allowRoleRead(key string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	now := a.now()
	lane := &a.roleReadTAT
	if _, granted := a.roleGranted.get(key, now); granted {
		lane = &a.grantedReadTAT
	}
	tat := *lane
	if tat.Before(now) {
		tat = now
	}
	if tat.Sub(now) > (roleReadBurst-1)*roleReadInterval {
		return false
	}
	*lane = tat.Add(roleReadInterval)
	return true
}

// readRoleTags reads roleARN's tags from IAM and caches the result under key.
func (a *AwsConsumer) readRoleTags(ctx context.Context, key, roleARN string) (map[string]string, error) {
	account, roleName, err := utils.ParseRoleARN(roleARN)
	if err != nil {
		return nil, err
	}
	creds, err := a.spokeCredsFor(ctx, utils.ARNPartition(roleARN), account)
	if err != nil {
		return nil, err
	}
	if creds == nil {
		hubPartition, hub, herr := a.hubIdentity(ctx)
		if herr != nil {
			return nil, herr
		}
		if partition := utils.ARNPartition(roleARN); partition != hubPartition {
			return nil, fmt.Errorf("%w: %w: hub credentials cannot reach partition %s from %s", ErrAccountNotAllowed, ErrOtherPartition, partition, hubPartition)
		}
		if account != hub {
			return nil, fmt.Errorf("%w: cross-account is disabled; refusing to read role tags in account %s (would read a same-named hub role)", ErrAccountNotAllowed, account)
		}
	}

	input := &iam.GetRoleInput{RoleName: aws.String(roleName)}
	ctx, cancel := context.WithTimeout(ctx, sharedCallTimeout)
	defer cancel()
	var out *iam.GetRoleOutput
	if creds == nil {
		out, err = a.AWS.GetRole(ctx, input)
	} else {
		out, err = a.AWS.GetRoleAs(ctx, input, creds)
		if err != nil && a.renewRejectedSpoke(utils.ARNPartition(roleARN), account, creds, err) {
			if fresh, ferr := a.spokeCredsFor(ctx, utils.ARNPartition(roleARN), account); ferr == nil && fresh != nil && fresh != creds {
				out, err = a.AWS.GetRoleAs(ctx, input, fresh)
			}
		}
	}
	if err != nil {
		err = fmt.Errorf("get role %s: %w", roleName, err)
		// Only a definitive NoSuchEntity is cached; throttling, network and AccessDenied are not.
		if _, ok := errors.AsType[*iamtypes.NoSuchEntityException](err); ok {
			a.mu.Lock()
			now := a.now()
			a.roleMissCache.put(key, err, now.Add(roleMissTTL), now, maxRoleMisses)
			a.mu.Unlock()
		}
		return nil, err
	}
	if out.Role == nil {
		return nil, errors.New("role information not available")
	}

	tags := make(map[string]string, len(out.Role.Tags))
	for _, tag := range out.Role.Tags {
		if tag.Key != nil && tag.Value != nil {
			tags[*tag.Key] = *tag.Value
		}
	}

	a.mu.Lock()
	now := a.now()
	a.roleTagCache.put(key, tags, now.Add(roleTagCacheTTL), now, maxRoleTags)
	a.mu.Unlock()
	return tags, nil
}

// NoteTagAuthGrant gives roleARN its own tag read budget after tag-auth granted it.
func (a *AwsConsumer) NoteTagAuthGrant(roleARN string) {
	key, err := roleCacheKey(roleARN)
	if err != nil {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	now := a.now()
	a.roleGranted.put(key, struct{}{}, now.Add(roleGrantedTTL), now, maxRoleTags)
}

// GetS3Object retrieves an object from S3
func (a *AwsConsumer) GetS3Object(ctx context.Context, bucket, key string) (io.ReadCloser, error) {
	if bucket == "" {
		return nil, errors.New("bucket name cannot be empty")
	}

	if key == "" {
		return nil, errors.New("object key cannot be empty")
	}

	return a.AWS.GetS3Object(ctx, bucket, key, a.Config.EffectiveMaxConfigBytes())
}

// GetS3ObjectIfChanged reads a config object pinned to expectedOwner.
func (a *AwsConsumer) GetS3ObjectIfChanged(ctx context.Context, bucket, key, prevETag, expectedOwner string) ([]byte, string, error) {
	if bucket == "" {
		return nil, "", errors.New("bucket name cannot be empty")
	}
	if key == "" {
		return nil, "", errors.New("object key cannot be empty")
	}
	if expectedOwner == "" {
		return nil, "", errors.New("expected bucket owner cannot be empty")
	}
	return a.AWS.GetS3ObjectIfChanged(ctx, bucket, key, prevETag, expectedOwner, a.Config.EffectiveMaxConfigBytes())
}
