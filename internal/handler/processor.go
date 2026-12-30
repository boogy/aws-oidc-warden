package handler

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	ststypes "github.com/aws/aws-sdk-go-v2/service/sts/types"
	"github.com/boogy/aws-oidc-warden/internal/aws"
	"github.com/boogy/aws-oidc-warden/internal/cache"
	"github.com/boogy/aws-oidc-warden/internal/config"
	"github.com/boogy/aws-oidc-warden/internal/idp"
	"github.com/boogy/aws-oidc-warden/internal/logevent"
	gtypes "github.com/boogy/aws-oidc-warden/internal/types"
	"github.com/boogy/aws-oidc-warden/internal/utils"
	"github.com/boogy/aws-oidc-warden/internal/validator"
)

// RequestProcessor contains the core business logic for processing authentication requests
type RequestProcessor struct {
	provider       *config.Provider
	consumer       aws.AwsConsumerInterface
	extractor      validator.ClaimsExtractorInterface
	audit          AuditSink // nil is a no-op
	frontend       string
	idp            *idp.Service
	routes         *idpRoutes
	idpIssuer      string
	sourceIdentity *sourceIdentityTemplate // nil when the source_identity claim is off
	replay         cache.ReplayGuard       // nil unless cache.type was dynamodb at cold start
	denyMu         sync.Mutex
	denyWriteTAT   time.Time // GCRA theoretical arrival time for synchronous deny audit writes
}

// WithReplayGuard sets the store jti_replay_protection consumes jtis in; nil makes enabled protection fail closed.
func (r *RequestProcessor) WithReplayGuard(g cache.ReplayGuard) *RequestProcessor {
	r.replay = g
	return r
}

// WithIdP enables the IdP mint path; a nil service leaves it disabled.
func (r *RequestProcessor) WithIdP(s *idp.Service) *RequestProcessor {
	r.idp, r.routes, r.sourceIdentity = s, nil, nil
	if s != nil {
		frozen := s.Config()
		r.routes, r.idpIssuer = newIdPRoutes(frozen.Paths), frozen.Issuer
		if frozen.IncludeSourceIdentityClaim() {
			r.sourceIdentity = parseSourceIdentity(frozen.SourceIdentity, frozen.SourceIdentityOverflow)
		}
	}
	return r
}

// NewRequestProcessor creates a request processor; a nil audit sink disables the audit trail.
func NewRequestProcessor(provider *config.Provider, consumer aws.AwsConsumerInterface, extractor validator.ClaimsExtractorInterface, audit AuditSink, frontend string) *RequestProcessor {
	return &RequestProcessor{
		provider:  provider,
		consumer:  consumer,
		extractor: extractor,
		audit:     audit,
		frontend:  frontend,
	}
}

const (
	actionAssumeRole = "assume_role"
	actionMintToken  = "mint_token"
)

// authzOutcome carries the state of an authorized (or denied) request between pipeline stages.
type authzOutcome struct {
	cfg       *config.Config
	claims    *gtypes.Claims
	claimsMap map[string]any
	decision  config.Decision
	rec       *auditRecord
	log       *slog.Logger
	elapsed   func() int64
}

const reasonAccountNotAllowed = "target account not allowed"

var errInvalidPolicyJSON = errors.New("session policy is not a JSON object")

// deny finishes a rejected request. o.rec.Stage and o.rec.Reason must already be set.
func (r *RequestProcessor) deny(ctx context.Context, o *authzOutcome, msg string, ret error, attrs ...slog.Attr) error {
	o.rec.ProcessingMS = o.elapsed()
	sattrs := append([]slog.Attr{slog.String("stage", o.rec.Stage)}, attrs...)
	logevent.Debug(ctx, o.log, logevent.AuthzStageDeny, msg, sattrs...)
	return r.finalizeDeny(ctx, o.log, o.cfg, o.rec, ret)
}

// refuse records the deny stage and reason, then denies.
func (r *RequestProcessor) refuse(ctx context.Context, o *authzOutcome, stage, reason, msg string, ret error) error {
	o.rec.Stage, o.rec.Reason = stage, reason
	return r.deny(ctx, o, msg, ret)
}

// authorizeRequest runs role parsing, refresh, extraction, account check and authorization; it records the deny itself on failure.
func (r *RequestProcessor) authorizeRequest(ctx context.Context, requestData *RequestData, input validator.ExtractionInput, requestID string, log *slog.Logger) (*authzOutcome, error) {
	startTime, _ := ctx.Value(StartTimeContextKey).(time.Time)

	jwtMode := inputMode(input)

	rec := &auditRecord{
		RequestID:                requestID,
		Frontend:                 r.frontend,
		JWTMode:                  jwtMode,
		RequestedRole:            requestData.Role,
		RequestedDurationSeconds: int(requestData.DurationSeconds),
	}
	rec.SourceIP, _ = ctx.Value(SourceIPContextKey).(string)
	rec.SourceIPFrom, _ = ctx.Value(SourceIPSourceContextKey).(string)
	rec.FrontendRequestID, _ = ctx.Value(FrontendRequestIDContextKey).(string)
	// time.Since(time.Time{}) would read as ~64000 years.
	elapsed := func() int64 {
		if startTime.IsZero() {
			return 0
		}
		return time.Since(startTime).Milliseconds()
	}

	o := &authzOutcome{cfg: r.provider.Get(), rec: rec, log: log, elapsed: elapsed}

	roleRef, rerr := requestData.roleRef()
	if rerr != nil {
		rec.preAuth = true
		return nil, r.refuse(ctx, o, "request", "requested role is not a valid IAM role ARN", "Invalid role", rerr)
	}

	r.provider.RefreshIfDue(ctx)
	cfg := r.provider.Get()
	// One config generation for both extraction and authorization.
	input.Config, o.cfg = cfg, cfg

	logevent.Debug(ctx, log, logevent.TokenExtract, "extracting claims", slog.String("jwtMode", jwtMode))
	claims, err := r.extractor.Extract(ctx, input)
	if err != nil {
		rec.setErrorReason("extract", err)
		rec.preAuth = true
		return nil, r.deny(ctx, o, "Claims extraction failed", extractFailure(err), rec.reasonAttr(cfg.LogClaimValues))
	}

	// Stale is gated only after authentication so anonymous callers cannot wait on a refresh or trigger the Error log.
	// A refresh that lands during Extract clears Stale but leaves cfg out of date.
	if _, _, stale := r.provider.Stale(); stale || r.provider.Get() != cfg {
		r.provider.MaybeRefresh(ctx)
		if age, limit, stale := r.provider.Stale(); stale {
			rec.setIdentity(cfg, claims)
			o.rec.Stage, o.rec.Reason = "config", "mappings older than mappings_max_stale"
			logevent.Error(ctx, log, logevent.ConfigMappingsStale, "role mappings are stale; refusing request",
				slog.Int64("ageMs", age.Milliseconds()), slog.Int64("maxStaleMs", limit.Milliseconds()))
			return nil, r.deny(ctx, o, "Configuration stale", ErrConfigStale)
		}
		if fresh := r.provider.Get(); fresh != cfg {
			cfg = fresh
			input.Config, o.cfg = cfg, cfg
			authed := claims
			if claims, err = r.extractor.Extract(ctx, input); err != nil {
				rec.setIdentity(cfg, authed)
				rec.setErrorReason("extract", err)
				return nil, r.deny(ctx, o, "Claims extraction failed", extractFailure(err), rec.reasonAttr(cfg.LogClaimValues))
			}
		}
	}
	o.claims = claims

	requestedRole := requestData.Role

	rec.setIdentity(cfg, claims)

	if cfg.LogClaimValues {
		reqAttrs := []any{slog.String("roleArn", requestedRole)}
		for _, a := range identityAttrs(claims) {
			reqAttrs = append(reqAttrs, a)
		}
		o.log = o.log.With(slog.Group("request", reqAttrs...))
	} else {
		o.log = o.log.With(slog.Group("request", slog.String("roleArn", requestedRole)))
	}
	log = o.log

	// IsTargetAccountAllowed encodes disabled-means-hub-only (fail closed).
	ok, aerr := r.consumer.IsTargetAccountAllowed(ctx, cfg, requestedRole)
	if aerr != nil {
		rec.setErrorReason("account_check", aerr)
		return nil, r.deny(ctx, o, "Account allow-list check failed", ErrAssumeRoleFailed, rec.reasonAttr(cfg.LogClaimValues))
	}
	if !ok {
		return nil, r.refuse(ctx, o, "account_check", reasonAccountNotAllowed, "Target account not allowed", ErrAccountNotAllowed)
	}

	// claims.Raw: generic issuers' claims have no typed struct field.
	claimsMap := claims.Raw
	if claimsMap == nil {
		claimsMap = map[string]any{}
	}
	o.claimsMap = claimsMap

	logevent.Debug(ctx, log, logevent.TokenValidated, "token validated",
		slog.Int64("validationMs", elapsed()),
	)
	if cfg.LogClaimValues {
		logevent.Debug(ctx, log, logevent.TokenClaims, "validated claims", slog.Any("claims", claims))
	}

	decision := cfg.AuthorizeRef(claims.Issuer, claims.Subject, roleRef, claimsMap)
	o.decision = decision
	roles := decision.Roles
	explicitlyAllowed := decision.Allows()

	allowed := explicitlyAllowed
	if explicitlyAllowed {
		rec.MatchedVia = "explicit"
	}
	mayTagAuth := !allowed && cfg.TagAuthMayGrantRef(roleRef)
	lookupFailed, lookupTransient, unreachable, unknownKey := false, false, false, false
	if mayTagAuth {
		roleTags, terr := r.consumer.GetRoleTags(ctx, requestedRole)
		rec.TagAuthKeys = cfg.TagAuth.Keys(roleTags, claims.Issuer)
		if errors.Is(terr, aws.ErrOtherPartition) {
			unreachable = true
		} else if errors.Is(terr, aws.ErrAccountNotAllowed) {
			return nil, r.refuse(ctx, o, "account_check", reasonAccountNotAllowed, "Target account not allowed", ErrAccountNotAllowed)
		} else if terr != nil {
			lookupFailed = true
			lookupTransient = aws.IsTransient(terr)
			logevent.Warn(ctx, log, logevent.AuthzTagAuthLookupFailure, "role tag lookup failed",
				slog.String("error", terr.Error()))
		} else if cfg.TagAuth.Authorize(roleTags, claimsMap, claims.Issuer, claims.Subject) {
			allowed = true
			rec.MatchedVia = "tag-auth"
			r.consumer.NoteTagAuthGrant(requestedRole)
			logevent.Info(ctx, log, logevent.AuthzTagAuthSuccess, "authorized via role tags")
		} else if k := cfg.TagAuth.UnknownKey(roleTags, claims.Issuer); k != "" {
			unknownKey = true
			logevent.Warn(ctx, log, logevent.AuthzTagAuthUnknownKey, "role tag names no tag-auth dimension",
				slog.String("tagKey", k))
		}
	}

	if !allowed {
		rec.Stage = "authorize"
		rec.Reason = "role not allowed for this subject or its conditions are not met"
		if cfg.TagAuthOn() && !mayTagAuth {
			rec.Reason = "role is named or covered by a mapping, so tag-auth is not consulted; no mapping allowed it for this subject or its conditions"
		}
		if unreachable {
			rec.Reason = "tag-auth cannot read tags of a role in another partition"
		}
		if unknownKey {
			rec.Reason = "tag-auth role carries a tag key that names no dimension"
		}
		if lookupFailed {
			rec.Reason = "tag-auth role tag lookup failed"
		}
		if lookupTransient {
			rec.Reason = "tag-auth role tag lookup failed transiently"
		}
		denyAttrs := []slog.Attr{slog.Any("allowedRoles", roles)}
		if len(decision.RolePatterns) > 0 {
			denyAttrs = append(denyAttrs, slog.Any("rolePatterns", decision.RolePatterns))
		}
		if cfg.LogClaimValues {
			denyAttrs = append(denyAttrs, identityAttrs(claims)...)
		}
		ret, msg := ErrRoleNotPermitted, "Role not allowed for this subject or its conditions are not met"
		if lookupTransient {
			ret, msg = ErrRoleTagsUnavailable, "Role tags could not be read"
		}
		return nil, r.deny(ctx, o, msg, ret, denyAttrs...)
	}

	return o, nil
}

// ProcessRequest authorizes once, then issues credentials through the IdP (every request under idp.only, else IdP-enabled roles) or AssumeRole.
func (r *RequestProcessor) ProcessRequest(ctx context.Context, requestData *RequestData, input validator.ExtractionInput, requestID string, log *slog.Logger) (*IssuedCredentials, error) {
	o, err := r.authorizeRequest(ctx, requestData, input, requestID, log)
	if err != nil {
		return nil, err
	}
	if err := checkDuration(requestData.DurationSeconds); err != nil {
		return nil, r.refuse(ctx, o, "duration", "invalid or excessive duration", "Duration refused", err)
	}
	requested := cmp.Or(requestData.DurationSeconds, defaultDuration(o.decision))
	if requestData.DurationSeconds == 0 && requested > utils.RoleChainingMaxSecs && o.cfg.IdP != nil && !r.idpEnabled(o.cfg) && !o.cfg.IdP.Only {
		logevent.Warn(ctx, o.log, logevent.IdPDefaultDurationCapped, "default session duration capped while IdP disabled",
			slog.Int("sessionDurationSeconds", int(requested)), slog.Int("durationSeconds", utils.RoleChainingMaxSecs))
		requested = utils.RoleChainingMaxSecs
	}
	o.rec.DurationSeconds = int(requested)
	useIdP, reason, err := r.selectIdP(o.cfg, o.decision, requested)
	if errors.Is(err, ErrIdPUnavailable) {
		return nil, r.refuse(ctx, o, "idp_unavailable", reason, "IdP unavailable", err)
	}
	if err != nil {
		return nil, r.refuse(ctx, o, "duration", reason, "Duration refused", err)
	}
	o.rec.Action = actionAssumeRole
	if useIdP {
		o.rec.Action = actionMintToken
	}
	sessionName, nameSource, err := resolveSessionName(o.decision.RoleSessionName(), requestData.SessionName, o.cfg.RoleSessionName, o.decision.SessionNameAllowed())
	if err != nil {
		return nil, r.refuse(ctx, o, "session_name", "session name refused", "Session name refused", err)
	}
	o.rec.SessionNameSource, o.rec.RequestedSessionName = nameSource, auditSessionName(requestData.SessionName)
	if requestData.SessionName != "" && nameSource != "request" {
		logevent.Warn(ctx, o.log, logevent.AuthzSessionNameIgnored, "requested session name ignored", slog.String("sessionNameSource", nameSource))
	}
	if err := r.requireAuditSink(ctx, o); err != nil {
		return nil, err
	}
	if useIdP {
		return r.issueIdP(ctx, o, requestData.Role, requested, sessionName, requestID)
	}
	return r.issueAssumeRole(ctx, o, requestData.Role, requested, sessionName)
}

// requireAuditSink refuses before anything is minted, spent or assumed when an enforced audit record has nowhere to go.
func (r *RequestProcessor) requireAuditSink(ctx context.Context, o *authzOutcome) error {
	if r.audit != nil || !o.cfg.AuditEnforced() {
		return nil
	}
	return r.refuse(ctx, o, stageAudit, "no audit sink is configured", "Audit sink missing", ErrAuditWriteFailed)
}

// issueAssumeRole assumes the role from the warden's own credentials.
func (r *RequestProcessor) issueAssumeRole(ctx context.Context, o *authzOutcome, requestedRole string, duration int32, sessionName string) (*IssuedCredentials, error) {
	cfg, rec, log := o.cfg, o.rec, o.log

	ceiling := min(time.Duration(utils.RoleChainingMaxSecs)*time.Second, o.decision.MaxSessionDuration())
	if err := checkCeiling(duration, ceiling); err != nil {
		return nil, r.refuse(ctx, o, "duration", "invalid or excessive duration", "Duration refused", err)
	}

	sessionPolicy, policyRef, tags, err := r.grantScope(ctx, o)
	if err != nil {
		return nil, err
	}
	if err := r.consumeJTI(ctx, o); err != nil {
		return nil, err
	}
	credentials, err := r.consumer.AssumeRole(ctx, requestedRole, sessionName, sessionPolicy, &duration, tags, cfg.SessionTagsTransitive)
	if errors.Is(err, aws.ErrAccountNotAllowed) {
		reason := reasonAccountNotAllowed
		if errors.Is(err, aws.ErrOtherPartition) {
			reason = "role is in another partition; enable the IdP for this role"
		}
		return nil, r.refuse(ctx, o, "account_check", reason, "Target account not allowed", ErrAccountNotAllowed)
	}
	if err != nil {
		rec.setErrorReason("assume_role", err)
		// IAM refusal is 403; any other failure is ours (500).
		ret := ErrAssumeRoleFailed
		if errors.Is(err, aws.ErrAssumeRoleDenied) {
			ret = ErrAssumeRoleDenied
		}
		return nil, r.deny(ctx, o, "Failed to assume role", fmt.Errorf("failed to assume role: %w", ret), rec.reasonAttr(cfg.LogClaimValues))
	}

	rec.setGrant(cfg, requestedRole, sessionName, policyRef, tags, credentials.Expiration)
	if credentials.AccessKeyId != nil {
		rec.AccessKeyID = *credentials.AccessKeyId
	}
	rec.ProcessingMS = o.elapsed()

	if err := r.finalizeAllow(ctx, log, cfg, rec); err != nil {
		return nil, err
	}
	return &IssuedCredentials{Credentials: *credentials}, nil
}

// consumeJTI spends the token's jti under jti_replay_protection; it runs after every local check so only an authorized caller can spend one.
func (r *RequestProcessor) consumeJTI(ctx context.Context, o *authzOutcome) error {
	if !o.cfg.JTIReplayProtection {
		return nil
	}
	c := o.claims
	if c.ID == "" || c.ExpiresAt == nil {
		return r.refuse(ctx, o, "replay", "token has no jti", "Token has no jti", fmt.Errorf("%w: token has no jti", ErrTokenValidationFailed))
	}
	if r.replay == nil {
		logevent.Error(ctx, o.log, logevent.TokenReplayCheckFailure, "jti replay store unavailable",
			slog.String("error", "no replay store: cache.type was not dynamodb at cold start"))
		return r.refuse(ctx, o, "replay", "jti replay store unavailable", "Replay check unavailable", ErrReplayCheckUnavailable)
	}
	err := r.replay.Consume(ctx, c.Issuer, c.ID, c.ExpiresAt.Add(o.cfg.LeewayOrDefault()))
	switch {
	case err == nil:
		return nil
	case errors.Is(err, cache.ErrTokenReplayed):
		logevent.Warn(ctx, o.log, logevent.TokenReplayDetected, "token jti already used", slog.String("issuer", c.Issuer))
		return r.refuse(ctx, o, "replay", "token jti already used", "Token replayed", ErrTokenReplayed)
	default:
		logevent.Error(ctx, o.log, logevent.TokenReplayCheckFailure, "jti replay store write failed", slog.String("error", err.Error()))
		return r.refuse(ctx, o, "replay", "jti replay store write failed", "Replay check unavailable", fmt.Errorf("%w: %w", ErrReplayCheckUnavailable, err))
	}
}

// grantScope resolves the session policy and ABAC tags shared by the AssumeRole and IdP grants; on error the deny is already recorded.
func (r *RequestProcessor) grantScope(ctx context.Context, o *authzOutcome) (policy *string, policyRef string, tags []ststypes.Tag, err error) {
	policy, policyRef, err = r.getSessionPolicy(ctx, o.cfg, o.log, o.claims.Subject, o.decision)
	if err != nil {
		o.rec.setErrorReason("session_policy", err)
		return nil, "", nil, r.deny(ctx, o, "Failed to read session policy", err, o.rec.reasonAttr(o.cfg.LogClaimValues))
	}
	tags, err = aws.BuildSessionTags(ctx, o.claims.Raw, o.cfg.EffectiveSessionTags(o.claims.Issuer, o.decision), issuerProvider(o.cfg, o.claims.Issuer) == "github")
	if err != nil {
		// The error names only the configured tag key and claim, never the value.
		return nil, "", nil, r.refuse(ctx, o, "session_tags", err.Error(), "Session tag refused", fmt.Errorf("%w: %w", ErrSessionTagInvalid, err))
	}
	return policy, policyRef, tags, nil
}

// getSessionPolicy returns the session policy and its audit label ("inline", the S3 key, or "").
func (r *RequestProcessor) getSessionPolicy(ctx context.Context, cfg *config.Config, log *slog.Logger, subject string, decision config.Decision) (sessionPolicyString *string, policyRef string, err error) {
	opStart := time.Now()
	durationMs := func() int64 { return time.Since(opStart).Milliseconds() }

	sessionPolicy, sessionPolicyFile := decision.SessionPolicy()

	if sessionPolicyFile != nil {
		policyRef = *sessionPolicyFile

		logPolicyErr := func(msg string, err error) {
			logevent.Error(ctx, log, logevent.PolicySessionLoadFailure, msg,
				slog.String("bucket", cfg.S3SessionPolicyBucket),
				slog.String("key", *sessionPolicyFile),
				slog.String("error", err.Error()))
		}

		policyBytes, failMsg, err := r.readSessionPolicyObject(ctx, log, cfg, *sessionPolicyFile)
		if err != nil {
			logPolicyErr(failMsg, err)
			sentinel := ErrSessionPolicyAccess
			if aws.IsTransient(err) {
				sentinel = ErrSessionPolicyUnavailable
			}
			return nil, "", fmt.Errorf("%s: %w", failMsg, sentinel)
		}

		if !config.IsJSONObject(policyBytes) {
			logPolicyErr("invalid JSON in session policy file", errInvalidPolicyJSON)
			return nil, "", fmt.Errorf("invalid JSON in session policy file: %w", ErrSessionPolicyAccess)
		}

		policy := string(policyBytes)
		sessionPolicyString = &policy

		logevent.Debug(ctx, log, logevent.PolicySessionLoaded, "session policy loaded",
			subjectAttr(cfg, subject),
			slog.String("source", "s3"),
			slog.String("bucket", cfg.S3SessionPolicyBucket),
			slog.String("key", *sessionPolicyFile),
			slog.Int("policySize", len(policy)),
			slog.Int64("durationMs", durationMs()))
	} else if sessionPolicy != nil {
		sessionPolicyString = sessionPolicy
		policyRef = "inline"
		logevent.Debug(ctx, log, logevent.PolicySessionLoaded, "session policy loaded",
			subjectAttr(cfg, subject),
			slog.String("source", "inline"),
			slog.Int("policySize", len(*sessionPolicy)),
			slog.Int64("durationMs", durationMs()))
	}

	return sessionPolicyString, policyRef, nil
}

// identityAttrs builds caller-identity log attributes; callers must gate on cfg.LogClaimValues.
func identityAttrs(claims *gtypes.Claims) []slog.Attr {
	if claims == nil {
		return nil
	}
	attrs := []slog.Attr{slog.String("subject", claims.Subject)}
	if claims.Repository != "" {
		attrs = append(attrs, slog.String("repository", claims.Repository))
	}
	if claims.Ref != "" {
		attrs = append(attrs,
			slog.String("ref", claims.Ref),
			slog.String("branch", utils.ExtractBranchFromRef(claims.Ref)))
	}
	if claims.Actor != "" {
		attrs = append(attrs, slog.String("actor", claims.Actor))
	}
	return attrs
}

// readSessionPolicyObject reads a session policy object, owner-pinned when session_policy_bucket_owner is set.
func (r *RequestProcessor) readSessionPolicyObject(ctx context.Context, log *slog.Logger, cfg *config.Config, key string) (data []byte, failMsg string, err error) {
	if owner := cfg.SessionPolicyBucketOwner; owner != "" {
		data, _, err = r.consumer.GetS3ObjectIfChanged(ctx, cfg.S3SessionPolicyBucket, key, "", owner)
		if err != nil {
			return nil, "failed to read session policy file", err
		}
		return data, "", nil
	}

	body, err := r.consumer.GetS3Object(ctx, cfg.S3SessionPolicyBucket, key)
	if err != nil {
		return nil, "failed to read session policy file", err
	}
	defer func() {
		if cerr := body.Close(); cerr != nil {
			logevent.Warn(ctx, log, logevent.AppResourceCloseFailure, "failed to close resource",
				slog.String("resource", "session_policy_s3_object"), slog.String("error", cerr.Error()))
		}
	}()

	data, err = utils.ReadAllCapped(body, int64(cfg.EffectiveMaxConfigBytes()), "session policy")
	if err != nil {
		return nil, "failed to read session policy data", err
	}
	return data, "", nil
}

// extractFailure wraps an extractor error in the handler sentinel that sets its HTTP status.
func extractFailure(err error) error {
	if errors.Is(err, validator.ErrJWKSUnavailable) {
		return fmt.Errorf("%w: %w", ErrIssuerKeysUnavailable, err)
	}
	return fmt.Errorf("%w: %w", ErrTokenValidationFailed, err)
}
