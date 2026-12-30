package config

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/boogy/aws-oidc-warden/internal/logevent"
	"github.com/boogy/aws-oidc-warden/internal/utils"
	"github.com/go-viper/mapstructure/v2"
	"github.com/spf13/viper"
)

// MaxTokenBytesCeiling is the hard ceiling for max_token_bytes and the handler's token cap.
const MaxTokenBytesCeiling = 16384

// DefaultCacheTTL is the cache.ttl used when it is unset or zero.
const DefaultCacheTTL = time.Hour

var (
	once              sync.Once
	instance          *Config
	errLoad           error
	issuer            = "https://token.actions.githubusercontent.com" // Default issuer for GitHub Actions
	audience          = "sts.amazonaws.com"                           // Default audience for AWS STS
	role_session_name = "aws-oidc-warden"                             // Default role session name
	cacheType         = "memory"                                      // Default cache type
	cacheMaxLocalSize = 10                                            // Default max local size for memory cache
	maxCacheTTL       = 24 * time.Hour                                // Hard ceiling for cache.ttl, the key-revocation window

	defaultJWTLeeway           = 30 * time.Second  // Default clock-skew leeway for exp/iat/nbf checks
	maxJWTLeeway               = 120 * time.Second // Hard ceiling for jwt_leeway
	defaultMaxTokenBytes       = 8192              // Default token length cap (8 KB) before any parsing
	maxConfigBytesCeiling      = 64 << 20          // Hard ceiling for max_config_bytes
	defaultMaxTokenLifetime    = time.Hour         // Default cap on exp-iat when max_token_lifetime is unset
	defaultMaxTokenAge         = time.Hour         // Default cap on now-iat when max_token_age is unset
	defaultJWKSRefetchCooldown = 60 * time.Second  // Default minimum interval between forced JWKS refetches per (issuer,kid)
	defaultLogLevel            = "info"            // Default slog level name
	minTokenLimit              = time.Second       // Smallest accepted max_token_age and max_token_lifetime
	maxQuietJWKSMaxAge         = 24 * time.Hour    // A longer idp.jwks_cache_max_age logs a warning
	minUnitlessWarning         = time.Millisecond  // A smaller non-zero duration is almost surely a number without a unit
	minConfigReloadInterval    = time.Second       // Smallest accepted non-zero config_reload_interval

	validLogLevels = map[string]bool{"debug": true, "info": true, "warn": true, "error": true}

	accountIDPattern     = regexp.MustCompile(`^\d{12}$`) // also the S3 bucket-owner format
	sessionTagKeyPattern = regexp.MustCompile(`^[A-Za-z0-9 _.:/=+@-]{1,128}$`)

	// tagPrefixPattern is the IAM tag-key charset minus the space, bounded so a
	// dimension suffix still fits inside IAM's 128-char key limit.
	tagPrefixPattern = regexp.MustCompile(`^[A-Za-z0-9_.:/=+@-]{1,64}$`)

	externalIDPattern = regexp.MustCompile(`^[\w+=,.@:/-]{2,}$`)

	// nonIdentityClaims may never be claim_mappings.subject targets; "sub" is deliberately absent.
	nonIdentityClaims = map[string]bool{
		"iss": true, "aud": true, "exp": true, "nbf": true, "iat": true,
	}
)

const (
	idpMinSessionCap = utils.MinSTSSessionSecs * time.Second
	idpMaxSessionCap = utils.MaxSTSSessionSecs * time.Second
)

// IsJSONObject reports whether b is valid JSON whose top-level value is an object.
func IsJSONObject(b []byte) bool {
	t := bytes.TrimLeft(b, " \t\r\n")
	return len(t) > 0 && t[0] == '{' && json.Valid(t)
}

// validateIdPSessionCap accepts 0 (unset) or 15m..12h in whole seconds.
func validateIdPSessionCap(field string, d time.Duration) error {
	if d == 0 {
		return nil
	}
	if d < idpMinSessionCap || d > idpMaxSessionCap {
		return fmt.Errorf("%s must be 0 or between %s and %s", field, idpMinSessionCap, idpMaxSessionCap)
	}
	if d%time.Second != 0 {
		return fmt.Errorf("%s must be a whole number of seconds", field)
	}
	return nil
}

// RoleMapping binds a subject (pattern) to a set of assumable roles, scoped
// to a single issuer, optionally gated by conditions on the raw claims.
type RoleMapping struct {
	Subject            Patterns      `mapstructure:"subject"             json:"subject"` // One pattern or an OR'd list
	Issuer             string        `mapstructure:"issuer"              json:"issuer,omitempty"`
	SessionPolicy      string        `mapstructure:"session_policy"      json:"session_policy,omitempty"`
	SessionPolicyFile  string        `mapstructure:"session_policy_file" json:"session_policy_file,omitempty"`
	Roles              []RoleEntry   `mapstructure:"roles"               json:"roles"` // ARNs, "@role_set" aliases, or objects with per-role settings
	Conditions         *Condition    `mapstructure:"conditions"          json:"conditions,omitempty"`
	RoleSessionName    string        `mapstructure:"role_session_name"   json:"role_session_name,omitempty"`
	AllowSessionName   bool          `mapstructure:"allow_session_name"  json:"allow_session_name,omitempty"`
	IDPToken           bool          `mapstructure:"idp_token"           json:"idp_token,omitempty"`
	MaxSessionDuration time.Duration `mapstructure:"max_session_duration" json:"max_session_duration,omitempty"` // 0 = 1h
	SessionDuration    time.Duration `mapstructure:"session_duration"    json:"session_duration,omitempty"`      // 0 = min(1h, ceiling)

	// Additive to the issuer's session_tags; overlapping keys are rejected.
	SessionTags map[string]string `mapstructure:"session_tags" json:"session_tags,omitempty"`

	// Rebuilt by Validate(): one resolvedSubject per effective mapping; order keeps first-match-wins.
	resolvedSubject string         `mapstructure:"-" json:"-"`
	compiledPattern *regexp.Regexp `mapstructure:"-" json:"-"` // nil for a literal subject (subjectExact)
	subjectKey      string         `mapstructure:"-" json:"-"` // exact literal or owner, per subjectClass
	subjectClass    subjectClass   `mapstructure:"-" json:"-"`
	order           int            `mapstructure:"-" json:"-"`

	effectiveTags map[string]string `mapstructure:"-" json:"-"` // issuer spec + SessionTags; read-only, may alias the issuer's map

	grantedRoles   []string `mapstructure:"-" json:"-"` // resolved role ARNs; set on effective mappings only
	roleConditions bool     `mapstructure:"-" json:"-"` // conditions come from a role object, not the entry
	roleLabel      string   `mapstructure:"-" json:"-"` // the role object's role, set only on its override piece

	rolePatterns []*rolePattern      `mapstructure:"-" json:"-"` // compiled role_pattern grants; set on effective mappings only
	grantedKeys  map[string]struct{} `mapstructure:"-" json:"-"` // roleIdentityKey of each granted role
}

// RoleGroupDefaults are the fields a role_group applies uniformly to every
// subject it expands to.
type RoleGroupDefaults struct {
	Roles             []RoleEntry       `mapstructure:"roles"               json:"roles,omitempty"`
	Conditions        *Condition        `mapstructure:"conditions"          json:"conditions,omitempty"`
	SessionPolicy     string            `mapstructure:"session_policy"      json:"session_policy,omitempty"`
	SessionPolicyFile string            `mapstructure:"session_policy_file" json:"session_policy_file,omitempty"`
	RoleSessionName   string            `mapstructure:"role_session_name"   json:"role_session_name,omitempty"`
	AllowSessionName  bool              `mapstructure:"allow_session_name"  json:"allow_session_name,omitempty"`
	SessionTags       map[string]string `mapstructure:"session_tags"  json:"session_tags,omitempty"`

	IDPToken           bool          `mapstructure:"idp_token"                json:"idp_token,omitempty"`
	MaxSessionDuration time.Duration `mapstructure:"max_session_duration" json:"max_session_duration,omitempty"`
	SessionDuration    time.Duration `mapstructure:"session_duration"     json:"session_duration,omitempty"`
}

// RoleGroup is a DRY convenience: it expands to one RoleMapping per Subjects
// entry, all sharing Issuer and Defaults (Validate() does the expansion).
type RoleGroup struct {
	Issuer   string            `mapstructure:"issuer"   json:"issuer,omitempty"`
	Defaults RoleGroupDefaults `mapstructure:"defaults" json:"defaults"`
	Subjects Patterns          `mapstructure:"subjects" json:"subjects"`
}

// IssuerConfig is one trusted OIDC issuer; only `provider: github` gets native claim unmarshal.
type IssuerConfig struct {
	Issuer   string `mapstructure:"issuer"   json:"issuer"`             // Issuer is the exact `iss` claim value trusted for this entry
	Provider string `mapstructure:"provider" json:"provider,omitempty"` // "github" (native unmarshal) or "generic" (mapped-only, default)

	Audiences []string `mapstructure:"audiences" json:"audiences,omitempty"` // Audiences accepted for this issuer (ANY-match)
	JWKSURI   string   `mapstructure:"jwks_uri"  json:"jwks_uri,omitempty"`  // Optional explicit JWKS URI; skips OIDC discovery when set

	// ClaimMappings maps canonical field names to raw verified claim names.
	ClaimMappings map[string]string `mapstructure:"claim_mappings" json:"claim_mappings,omitempty"`

	// RequiredClaims lists raw verified claim names that must be present, not
	// null and not "" for a token from this issuer to be accepted.
	RequiredClaims []string `mapstructure:"required_claims" json:"required_claims,omitempty"`

	// SessionTags maps an STS tag key to the raw claim populating it. Keys
	// must be lower-case: viper case-folds config keys before this decodes.
	SessionTags map[string]string `mapstructure:"session_tags" json:"session_tags,omitempty"`

	// TagPrefix overrides tag_auth.tag_prefix for tokens verified by this
	// issuer. The trailing separator is part of the value ("gh/" -> gh/subject).
	TagPrefix string `mapstructure:"tag_prefix" json:"tag_prefix,omitempty"`
}

// defaultGitHubIssuer returns the zero-config GitHub Actions issuer seeded
// when no configuration source is found at all (see Config.LoadConfig).
func defaultGitHubIssuer() IssuerConfig {
	return IssuerConfig{
		Issuer:         issuer,
		Provider:       "github",
		Audiences:      []string{audience},
		RequiredClaims: []string{"repository"},
		SessionTags: map[string]string{
			"repo":       "repository",
			"repo-owner": "repository_owner",
			"ref":        "ref",
			"ref-type":   "ref_type",
			"actor":      "actor",
			"event-name": "event_name",
		},
	}
}

type Cache struct {
	Type          string        `mapstructure:"type"           json:"type"`                       // Cache type (e.g., "memory", "dynamodb")
	TTL           time.Duration `mapstructure:"ttl"            json:"ttl"`                        // Cache TTL duration (ex: "5m", "1h", "2h30m", "24h"); at most 24h
	MaxLocalSize  int           `mapstructure:"max_local_size" json:"max_local_size,omitempty"`   // Maximum size of local cache (if using memory cache)
	DynamoDBTable string        `mapstructure:"dynamodb_table" json:"dynamodb_table,omitempty"`   // DynamoDB table name (if using DynamoDB cache)
	S3Bucket      string        `mapstructure:"s3_bucket"      json:"s3_bucket,omitempty"`        // S3 bucket name (if using S3 cache)
	S3Prefix      string        `mapstructure:"s3_prefix"      json:"s3_prefix,omitempty"`        // S3 prefix (if using S3 cache)
	S3Cleanup     bool          `mapstructure:"s3_cleanup"     json:"s3_cleanup,omitempty"`       // S3 cleanup flag (if using S3 cache). Deletes expired objects discovered on read (not a bulk sweep).
	S3BucketOwner string        `mapstructure:"s3_bucket_owner" json:"s3_bucket_owner,omitempty"` // Sent as ExpectedBucketOwner on every S3 cache call
}

// TagAuth authorizes a role by its IAM tags without a role_mappings entry.
// Cross-account transport is configured separately in CrossAccount.
type TagAuth struct {
	Enabled    bool   `mapstructure:"enabled"    json:"enabled,omitempty"`
	TagPrefix  string `mapstructure:"tag_prefix" json:"tag_prefix,omitempty"`   // default "aow/"
	DefaultOrg string `mapstructure:"default_org" json:"default_org,omitempty"` // prepended to bare aow/repo tag values: "api" -> "<default_org>/api"

	// multiIssuer is set by Validate() and requires the <prefix>issuer tag in Authorize.
	multiIssuer bool `mapstructure:"-" json:"-"`

	// prefixByIssuer indexes the per-issuer TagPrefix overrides, rebuilt by
	// Config.Validate(). Not serialized; always recomputed.
	prefixByIssuer map[string]string `mapstructure:"-" json:"-"`
}

// CrossAccount gates member-account role assumption; Enabled false/nil fails closed.
type CrossAccount struct {
	Enabled              bool          `mapstructure:"enabled"                json:"enabled,omitempty"`
	SpokeRoleName        string        `mapstructure:"spoke_role_name"        json:"spoke_role_name,omitempty"`        // default "aow-spoke"
	ExternalID           string        `mapstructure:"external_id"            json:"external_id,omitempty"`            // optional hub->spoke external ID
	SpokeSessionDuration time.Duration `mapstructure:"spoke_session_duration" json:"spoke_session_duration,omitempty"` // hub->spoke session length, default 15m, capped at 1h (chained-session limit)

	// AllowedAccounts restricts which member accounts the warden will assume into.
	// Empty/undefined = any account. The hub account is always allowed.
	AllowedAccounts []string `mapstructure:"allowed_accounts" json:"allowed_accounts,omitempty"`
	// DeniedAccounts are never assumed into, even with an empty allow-list; the hub is never denied.
	DeniedAccounts []string `mapstructure:"denied_accounts" json:"denied_accounts,omitempty"`
}

// JWTValidation controls whether the service validates JWT signatures itself
// or trusts pre-validation by an upstream AWS service.
type JWTValidation struct {
	// Mode is "self" (default), "apigw" or "alb"; see docs/CONFIGURATION.md.
	Mode string `mapstructure:"mode" json:"mode,omitempty"`

	// ALBExpectedSigner is the ARN of the ALB allowed to sign OIDC data.
	// Required in "alb" mode to prevent cross-ALB token injection.
	ALBExpectedSigner string `mapstructure:"alb_expected_signer" json:"alb_expected_signer,omitempty"`
}

type Config struct {
	// Issuers is the list of trusted OIDC issuers. At least one is required;
	// there is no single-issuer field anymore (v2.0.0 breaking change).
	Issuers []IssuerConfig `mapstructure:"issuers" json:"issuers"`

	S3ConfigBucket        string `mapstructure:"s3_config_bucket"      json:"s3_config_bucket,omitempty"`      // S3ConfigBucket is the S3 bucket where the configuration file is stored
	S3ConfigPath          string `mapstructure:"s3_config_path"        json:"s3_config_path,omitempty"`        // S3ConfigPath is the path to the configuration file in the S3 bucket
	S3SessionPolicyBucket string `mapstructure:"session_policy_bucket" json:"session_policy_bucket,omitempty"` // S3SessionPolicyBucket is the S3 bucket where the session policy file is stored
	RoleSessionName       string `mapstructure:"role_session_name"     json:"role_session_name"`               // RoleSessionName is the name of the role session

	// DefaultIssuer is inherited by a role_mapping/role_group without its own `issuer`.
	DefaultIssuer string `mapstructure:"default_issuer" json:"default_issuer,omitempty"`

	// RoleSets are named ARN lists referenced from a mapping/group's `roles`
	// as "@name", resolved at Validate() before the requested-role gate.
	RoleSets map[string][]string `mapstructure:"role_sets" json:"role_sets,omitempty"`

	// RoleMappings and RoleGroups are the raw configured grants; Validate() never mutates them (expanded set: `effective`).
	RoleMappings []RoleMapping `mapstructure:"role_mappings" json:"role_mappings,omitempty"`
	RoleGroups   []RoleGroup   `mapstructure:"role_groups"   json:"role_groups,omitempty"`

	// ConfigReloadInterval > 0 refetches the S3 config at most once per interval; 0 disables.
	ConfigReloadInterval time.Duration `mapstructure:"config_reload_interval" json:"config_reload_interval,omitempty"`

	// ConfigFragments lists S3 URIs or local paths merged on top of the base config; base-only.
	ConfigFragments []string `mapstructure:"config_fragments" json:"config_fragments,omitempty"`

	// MappingsFile is a local path or s3:// URI of the role-mappings file (fragment #0).
	MappingsFile string `mapstructure:"mappings_file" json:"mappings_file,omitempty"`

	// MappingsMaxStale refuses requests once mappings are older than this; nil = unset.
	MappingsMaxStale *time.Duration `mapstructure:"mappings_max_stale" json:"mappings_max_stale,omitempty"`

	// S3ConfigBucketOwner is sent as ExpectedBucketOwner on every S3 config read.
	S3ConfigBucketOwner string `mapstructure:"s3_config_bucket_owner" json:"s3_config_bucket_owner,omitempty"`

	// SessionPolicyBucketOwner is sent as ExpectedBucketOwner on session_policy_file reads; base-only.
	SessionPolicyBucketOwner string `mapstructure:"session_policy_bucket_owner" json:"session_policy_bucket_owner,omitempty"`

	// LogBucketOwner is sent as ExpectedBucketOwner on audit writes to log_bucket; base-only.
	LogBucketOwner string `mapstructure:"log_bucket_owner" json:"log_bucket_owner,omitempty"`

	// ConfigFragmentChecksums is a list, not a map: viper splits keys on "." and would corrupt URIs.
	ConfigFragmentChecksums []FragmentChecksum `mapstructure:"config_fragment_checksums" json:"config_fragment_checksums,omitempty"`

	// Logging configuration directly to S3 (duplicates cloudwatch logs)
	LogToS3   bool   `mapstructure:"log_to_s3"  json:"log_to_s3,omitempty"`  // LogToS3 is a flag to enable logging to S3
	LogBucket string `mapstructure:"log_bucket" json:"log_bucket,omitempty"` // LogBucket is the S3 bucket to log to
	LogPrefix string `mapstructure:"log_prefix" json:"log_prefix,omitempty"` // LogKey is the S3 key to log to
	Cache     *Cache `mapstructure:"cache"      json:"cache,omitempty"`      // CacheConfig is the cache configuration

	// LogLevel is the slog level name (debug/info/warn/error); default "info".
	LogLevel string `mapstructure:"log_level" json:"log_level,omitempty"`

	// LogClaimValues (default on) controls whether claim values and session tag values appear in logs and audit records.
	LogClaimValues bool `mapstructure:"log_claim_values" json:"log_claim_values,omitempty"`

	// AuditRequired denies a request whose audit write fails; requires log_to_s3 + log_bucket.
	AuditRequired bool `mapstructure:"audit_required" json:"audit_required,omitempty"`

	// SessionTagsTransitive marks every session tag transitive; transitive tags are immutable downstream.
	SessionTagsTransitive bool `mapstructure:"session_tags_transitive" json:"session_tags_transitive,omitempty"`

	// TagAuth enables tag-based authorization (IAM role tags authorize claims).
	TagAuth *TagAuth `mapstructure:"tag_auth" json:"tag_auth,omitempty"`

	// CrossAccount enables the hub-and-spoke transport for assuming roles in
	// other AWS accounts.
	CrossAccount *CrossAccount `mapstructure:"cross_account" json:"cross_account,omitempty"`

	// Optional token-minting IdP; frozen at cold start except the live fields
	IdP *IdPConfig `mapstructure:"idp" json:"idp,omitempty"`

	// JWTValidation controls whether the service validates JWT signatures itself
	// or trusts pre-validation by an upstream AWS service.
	JWTValidation JWTValidation `mapstructure:"jwt_validation" json:"jwt_validation"`

	// Hardening knobs (top-level, apply across all issuers and modes).
	JWTLeeway            *time.Duration `mapstructure:"jwt_leeway"             json:"jwt_leeway,omitempty"`             // Clock-skew leeway for exp/iat/nbf; nil = unset (defaults to 30s in Validate); hard max 120s
	MaxTokenLifetime     time.Duration  `mapstructure:"max_token_lifetime"     json:"max_token_lifetime,omitempty"`     // Reject if exp-iat exceeds this; 0/unset defaults to 1h in Validate (not "no cap")
	MaxTokenAge          time.Duration  `mapstructure:"max_token_age"          json:"max_token_age,omitempty"`          // Reject if now-iat exceeds this; 0/unset defaults to 1h in Validate (not "no cap")
	MaxTokenBytes        int            `mapstructure:"max_token_bytes"        json:"max_token_bytes,omitempty"`        // Token length cap before any parsing; default 8192 (8 KB)
	MaxConfigBytes       int            `mapstructure:"max_config_bytes"       json:"max_config_bytes,omitempty"`       // Size cap for config objects, fragments and session policies; base-only; default 1 MiB
	JWKSRefetchCooldown  time.Duration  `mapstructure:"jwks_refetch_cooldown"  json:"jwks_refetch_cooldown,omitempty"`  // Minimum interval between forced JWKS refetches per (issuer,kid); default 60s
	AllowInsecureIssuers bool           `mapstructure:"allow_insecure_issuers" json:"allow_insecure_issuers,omitempty"` // Dev-only: permit http:// issuer/jwks_uri
	JTIReplayProtection  bool           `mapstructure:"jti_replay_protection"  json:"jti_replay_protection,omitempty"`  // Deny a second use of one issuer+jti; requires cache.type dynamodb

	// Rebuilt by every Validate() so a hot-reload clone stays idempotent.
	estimatedRolesPerMapping int                        `mapstructure:"-" json:"-"` // Calculated during Validate for efficient memory allocation
	effective                []*RoleMapping             `mapstructure:"-" json:"-"` // fully resolved: issuer bound, role_sets expanded, patterns compiled
	index                    authzIndex                 `mapstructure:"-" json:"-"` // per-issuer owner-bucketed index over effective (see index.go)
	mappedRoles              map[string]struct{}        `mapstructure:"-" json:"-"` // mappedRoleKey of every role a mapping names; tag-auth never grants these
	tagPatterns              *patternIndex              `mapstructure:"-" json:"-"` // every role pattern, for tag-auth exclusion; nil when none
	auditable                map[string]map[string]bool `mapstructure:"-" json:"-"` // per-issuer claim names the config references (see auditable.go)
}

// envKeyReplacer must match the SetEnvKeyReplacer configured in LoadConfig.
var envKeyReplacer = strings.NewReplacer(".", "_", "-", "_")

// envVarName derives the AOW_ environment variable name for a config/viper
// key, matching viper's SetEnvPrefix("aow") + SetEnvKeyReplacer(".","_","-","_").
func envVarName(key string) string {
	return "AOW_" + strings.ToUpper(envKeyReplacer.Replace(key))
}

// setByEnv reports whether an environment variable the config honours sets key.
func setByEnv(key string) bool {
	return os.Getenv(envVarName(key)) != "" && slices.ContainsFunc(envBindings, func(b envBinding) bool { return b.key == key })
}

// envFlag reads a boolean env var for a load-failing check; an unparseable value is an error.
func envFlag(name string) (bool, error) {
	v := os.Getenv(name)
	if v == "" {
		return false, nil
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		return false, fmt.Errorf("%s: %w", name, err)
	}
	return b, nil
}

// envBool parses a boolean AOW_ env value untrimmed, matching boot; a parse error warns and keeps the current value.
func envBool(key, v string, set func(bool)) {
	b, err := strconv.ParseBool(v)
	if err != nil {
		warnInvalidEnv(envVarName(key), v, err)
		return
	}
	set(b)
}

// envDuration parses a duration AOW_ env value. On a parse error it warns and
// leaves the current value untouched.
func envDuration(key, v string, set func(time.Duration)) {
	d, err := time.ParseDuration(v)
	if err != nil {
		warnInvalidEnv(envVarName(key), v, err)
		return
	}
	set(d)
}

// envInt parses an integer AOW_ env value in base 0, matching boot; warn-and-skip like envDuration.
func envInt(key, v string, set func(int)) {
	n, err := strconv.ParseInt(v, 0, strconv.IntSize)
	if err != nil {
		warnInvalidEnv(envVarName(key), v, err)
		return
	}
	set(int(n))
}

// ensureTagAuth returns c.TagAuth, initializing it to a zero-value TagAuth
// first if it is nil.
func ensureTagAuth(c *Config) *TagAuth {
	if c.TagAuth == nil {
		c.TagAuth = &TagAuth{}
	}
	return c.TagAuth
}

// ensureCrossAccount returns c.CrossAccount, initializing it to a zero-value
// CrossAccount first if it is nil.
func ensureCrossAccount(c *Config) *CrossAccount {
	if c.CrossAccount == nil {
		c.CrossAccount = &CrossAccount{}
	}
	return c.CrossAccount
}

// warnFileOnlyEnv warns about each set AOW_ variable that has no effect: one naming a file-only key, or no bound key at all.
func warnFileOnlyEnv(keys []string) {
	seen := map[string]bool{removedTransitiveEnv: true}
	for _, b := range envBindings {
		seen[envVarName(b.key)] = true
	}
	var names []string
	for _, key := range keys {
		// AllKeys lists only leaves, so walk up to the parents too.
		for ; key != ""; key = key[:max(strings.LastIndex(key, "."), 0)] {
			if name := envVarName(key); !seen[name] {
				seen[name] = true
				names = append(names, name)
			}
		}
	}
	slices.Sort(names)
	for _, name := range names {
		if os.Getenv(name) == "" {
			continue
		}
		logevent.Warn(context.Background(), nil, logevent.ConfigWarning, "environment variable is ignored: this setting is read only from the config file",
			slog.String("warning", "file_only_env"),
			slog.String("key", name))
	}
	environ := os.Environ()
	slices.Sort(environ)
	for _, kv := range environ {
		name, value, _ := strings.Cut(kv, "=")
		if value == "" || seen[name] || !strings.HasPrefix(name, "AOW_") {
			continue
		}
		seen[name] = true
		logevent.Warn(context.Background(), nil, logevent.ConfigWarning, "environment variable is ignored: it names no setting that is read from the environment",
			slog.String("warning", "unknown_env"),
			slog.String("key", name))
	}
}

// trimEach trims list entries in place; viper splits env lists on "," without trimming.
func trimEach(list []string) {
	for i, v := range list {
		list[i] = strings.TrimSpace(v)
	}
}

// splitCommaList splits v on "," trimming whitespace and dropping empty
// entries.
func splitCommaList(v string) []string {
	parts := strings.Split(v, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if s := strings.TrimSpace(p); s != "" {
			out = append(out, s)
		}
	}
	return out
}

// splitAccountList is splitCommaList for account lists; a value naming no account stays
// invalid, because an empty list means no restriction.
func splitAccountList(v string) []string {
	if ids := splitCommaList(v); len(ids) > 0 {
		return ids
	}
	return []string{""}
}

// warnInvalidEnv logs the standard "invalid env var, skipping" warning shared
// by every parse-then-assign env knob.
func warnInvalidEnv(key, value string, err error) {
	logevent.Warn(context.Background(), nil, logevent.ConfigEnvInvalid, "invalid env var, skipping",
		slog.String("key", key), slog.String("value", value), slog.String("error", err.Error()))
}

// envBinding is one AOW_ env knob, bound at load and re-applied after a remote-config merge.
type envBinding struct {
	key   string                    // config/viper key, e.g. "tag_auth.enabled"
	apply func(c *Config, v string) // parse v (a non-empty env value) and assign; encodes any parent-struct init
}

// envBindings lists every AOW_ env knob.
var envBindings = []envBinding{
	// Core settings (plain strings).
	{"role_session_name", func(c *Config, v string) { c.RoleSessionName = v }},
	{"s3_config_bucket", func(c *Config, v string) { c.S3ConfigBucket = v }},
	{"s3_config_path", func(c *Config, v string) { c.S3ConfigPath = v }},
	{"session_policy_bucket", func(c *Config, v string) { c.S3SessionPolicyBucket = v }},
	{"log_bucket", func(c *Config, v string) { c.LogBucket = v }},
	{"log_prefix", func(c *Config, v string) { c.LogPrefix = v }},
	{"log_level", func(c *Config, v string) { c.LogLevel = v }},

	// Booleans.
	{"log_to_s3", func(c *Config, v string) { envBool("log_to_s3", v, func(b bool) { c.LogToS3 = b }) }},
	{"log_claim_values", func(c *Config, v string) { envBool("log_claim_values", v, func(b bool) { c.LogClaimValues = b }) }},
	{"audit_required", func(c *Config, v string) { envBool("audit_required", v, func(b bool) { c.AuditRequired = b }) }},
	{"allow_insecure_issuers", func(c *Config, v string) {
		envBool("allow_insecure_issuers", v, func(b bool) { c.AllowInsecureIssuers = b })
	}},
	{"session_tags_transitive", func(c *Config, v string) {
		envBool("session_tags_transitive", v, func(b bool) { c.SessionTagsTransitive = b })
	}},
	{"jti_replay_protection", func(c *Config, v string) {
		envBool("jti_replay_protection", v, func(b bool) { c.JTIReplayProtection = b })
	}},

	// Durations (warn-and-skip on parse error).
	{"config_reload_interval", func(c *Config, v string) {
		envDuration("config_reload_interval", v, func(d time.Duration) { c.ConfigReloadInterval = d })
	}},
	{"max_token_lifetime", func(c *Config, v string) {
		envDuration("max_token_lifetime", v, func(d time.Duration) { c.MaxTokenLifetime = d })
	}},
	{"max_token_age", func(c *Config, v string) {
		envDuration("max_token_age", v, func(d time.Duration) { c.MaxTokenAge = d })
	}},
	{"jwks_refetch_cooldown", func(c *Config, v string) {
		envDuration("jwks_refetch_cooldown", v, func(d time.Duration) { c.JWKSRefetchCooldown = d })
	}},
	{"jwt_leeway", func(c *Config, v string) {
		envDuration("jwt_leeway", v, func(d time.Duration) { c.JWTLeeway = &d })
	}},
	{"mappings_max_stale", func(c *Config, v string) {
		envDuration("mappings_max_stale", v, func(d time.Duration) { c.MappingsMaxStale = &d })
	}},

	// Int (warn-and-skip on parse error).
	{"max_token_bytes", func(c *Config, v string) {
		envInt("max_token_bytes", v, func(n int) { c.MaxTokenBytes = n })
	}},
	{"max_config_bytes", func(c *Config, v string) {
		envInt("max_config_bytes", v, func(n int) { c.MaxConfigBytes = n })
	}},

	// Comma-separated list.
	{"config_fragments", func(c *Config, v string) { c.ConfigFragments = splitCommaList(v) }},
	{"mappings_file", func(c *Config, v string) { c.MappingsFile = v }},
	{"s3_config_bucket_owner", func(c *Config, v string) { c.S3ConfigBucketOwner = v }},
	{"session_policy_bucket_owner", func(c *Config, v string) { c.SessionPolicyBucketOwner = v }},
	{"log_bucket_owner", func(c *Config, v string) { c.LogBucketOwner = v }},

	// Cache knobs (c.Cache is guaranteed non-nil before these run).
	{"cache.type", func(c *Config, v string) { c.Cache.Type = v }},
	{"cache.dynamodb_table", func(c *Config, v string) { c.Cache.DynamoDBTable = v }},
	{"cache.s3_bucket", func(c *Config, v string) { c.Cache.S3Bucket = v }},
	{"cache.s3_prefix", func(c *Config, v string) { c.Cache.S3Prefix = v }},
	{"cache.s3_bucket_owner", func(c *Config, v string) { c.Cache.S3BucketOwner = v }},
	{"cache.ttl", func(c *Config, v string) {
		envDuration("cache.ttl", v, func(d time.Duration) { c.Cache.TTL = d })
	}},
	{"cache.max_local_size", func(c *Config, v string) {
		envInt("cache.max_local_size", v, func(n int) { c.Cache.MaxLocalSize = n })
	}},
	{"cache.s3_cleanup", func(c *Config, v string) {
		envBool("cache.s3_cleanup", v, func(b bool) { c.Cache.S3Cleanup = b })
	}},

	// tag_prefix and default_org apply only if TagAuth already exists; enabled creates it.
	{"tag_auth.enabled", func(c *Config, v string) {
		envBool("tag_auth.enabled", v, func(b bool) { ensureTagAuth(c).Enabled = b })
	}},
	{"tag_auth.tag_prefix", func(c *Config, v string) {
		if c.TagAuth != nil {
			c.TagAuth.TagPrefix = v
		}
	}},
	{"tag_auth.default_org", func(c *Config, v string) {
		if c.TagAuth != nil {
			c.TagAuth.DefaultOrg = v
		}
	}},

	// Cross-account transport knobs.
	{"cross_account.enabled", func(c *Config, v string) {
		envBool("cross_account.enabled", v, func(b bool) { ensureCrossAccount(c).Enabled = b })
	}},
	{"cross_account.spoke_role_name", func(c *Config, v string) { ensureCrossAccount(c).SpokeRoleName = v }},
	{"cross_account.external_id", func(c *Config, v string) { ensureCrossAccount(c).ExternalID = v }},
	{"cross_account.allowed_accounts", func(c *Config, v string) { ensureCrossAccount(c).AllowedAccounts = splitAccountList(v) }},
	{"cross_account.denied_accounts", func(c *Config, v string) { ensureCrossAccount(c).DeniedAccounts = splitAccountList(v) }},
	{"cross_account.spoke_session_duration", func(c *Config, v string) {
		envDuration("cross_account.spoke_session_duration", v, func(d time.Duration) { ensureCrossAccount(c).SpokeSessionDuration = d })
	}},

	// IdP env knobs apply only to an existing idp block.
	{"idp.enabled", func(c *Config, v string) {
		if c.IdP != nil {
			envBool("idp.enabled", v, func(b bool) { c.IdP.Enabled = b })
		}
	}},
	{"idp.only", func(c *Config, v string) {
		if c.IdP != nil {
			// checkIdPOnlyEnv reports an unparseable value.
			if b, err := strconv.ParseBool(v); err == nil {
				c.IdP.Only = b
			}
		}
	}},
	{"idp.issuer", func(c *Config, v string) {
		if c.IdP != nil {
			c.IdP.Issuer = v
		}
	}},
	{"idp.audience", func(c *Config, v string) {
		if c.IdP != nil {
			c.IdP.Audience = v
		}
	}},
	{"idp.token_ttl", func(c *Config, v string) {
		if c.IdP != nil {
			envDuration("idp.token_ttl", v, func(d time.Duration) { c.IdP.TokenTTL = d })
		}
	}},
	{"idp.audience_mode", func(c *Config, v string) {
		if c.IdP != nil {
			c.IdP.AudienceMode = v
		}
	}},
	{"idp.source_identity", func(c *Config, v string) {
		if c.IdP != nil {
			c.IdP.SourceIdentity = v
		}
	}},
	{"idp.source_identity_overflow", func(c *Config, v string) {
		if c.IdP != nil {
			c.IdP.SourceIdentityOverflow = v
		}
	}},
	{"idp.include_source_identity", func(c *Config, v string) {
		if c.IdP != nil {
			envBool("idp.include_source_identity", v, func(b bool) { c.IdP.IncludeSourceIdentity = &b })
		}
	}},
	{"idp.jwks_uri", func(c *Config, v string) {
		if c.IdP != nil {
			c.IdP.JWKSURI = v
		}
	}},
	{"idp.subject_template", func(c *Config, v string) {
		if c.IdP != nil {
			c.IdP.SubjectTemplate = v
		}
	}},
	{"idp.sign_timeout", func(c *Config, v string) {
		if c.IdP != nil {
			envDuration("idp.sign_timeout", v, func(d time.Duration) { c.IdP.SignTimeout = d })
		}
	}},
	{"idp.jwks_cache_max_age", func(c *Config, v string) {
		if c.IdP != nil {
			envDuration("idp.jwks_cache_max_age", v, func(d time.Duration) { c.IdP.JWKSCacheMaxAge = d })
		}
	}},
	{"idp.kms_allowed_regions", func(c *Config, v string) {
		if c.IdP != nil {
			// Keep empty entries so Validate rejects ","; an empty list lifts the restriction.
			c.IdP.KMSAllowedRegions = strings.Split(v, ",")
			trimEach(c.IdP.KMSAllowedRegions)
		}
	}},

	// JWT validation settings (value struct, always present).
	{"jwt_validation.mode", func(c *Config, v string) { c.JWTValidation.Mode = v }},
	{"jwt_validation.alb_expected_signer", func(c *Config, v string) { c.JWTValidation.ALBExpectedSigner = v }},
}

// NewConfig loads the configuration once; every call returns that load's result, and a failed load returns no config.
func NewConfig() (*Config, error) {
	once.Do(func() {
		instance = nil
		c := &Config{}
		if errLoad = c.LoadConfig(); errLoad == nil {
			instance = c
		}
	})
	return instance, errLoad
}

// LoadConfig attempts to load configuration from a file or uses default values if not found.
func (c *Config) LoadConfig() error {
	// Set default config file name and path (yaml, json or toml or ...)
	configName := utils.GetEnv("CONFIG_NAME", "config") // Configuration file name without extension
	configPath := utils.GetEnv("CONFIG_PATH", ".")      // Configuration file path, default to current directory

	viper.SetOptions(rejectCaseVariants)
	// Set environment variable handling first
	viper.SetEnvPrefix("aow") // Set the environment variable prefix ex: "AOW_"
	viper.SetEnvKeyReplacer(strings.NewReplacer(".", "_", "-", "_"))

	if f := os.Getenv("CONFIG_FILE"); f != "" {
		if err := unsupportedExt(f); err != nil {
			return err
		}
		viper.SetConfigFile(f)
	} else {
		dirs := []string{systemConfigDir}
		if configPath != "" {
			dirs = append(dirs, filepath.Clean(expandDir(configPath)))
		}
		f, err := findConfigFile(dirs, configName, warnConfigDirSkipped)
		if err != nil {
			return err
		}
		if f != "" {
			viper.SetConfigFile(f)
		}
	}

	// Set default values
	viper.SetDefault("role_session_name", role_session_name)
	viper.SetDefault("cache.type", cacheType)
	viper.SetDefault("cache.ttl", DefaultCacheTTL)
	viper.SetDefault("cache.max_local_size", cacheMaxLocalSize)
	viper.SetDefault("tag_auth.enabled", false)
	viper.SetDefault("tag_auth.tag_prefix", "aow/")
	viper.SetDefault("cross_account.enabled", true)
	viper.SetDefault("cross_account.spoke_role_name", "aow-spoke")
	viper.SetDefault("cross_account.spoke_session_duration", "15m")
	viper.SetDefault("jwt_validation.mode", "self")
	viper.SetDefault("max_token_bytes", defaultMaxTokenBytes)
	viper.SetDefault("max_config_bytes", utils.DefaultMaxConfigBytes)
	viper.SetDefault("jwks_refetch_cooldown", defaultJWKSRefetchCooldown)
	viper.SetDefault("allow_insecure_issuers", false)
	viper.SetDefault("log_level", defaultLogLevel)
	viper.SetDefault("log_claim_values", true)
	viper.SetDefault("audit_required", true)
	viper.SetDefault("session_tags_transitive", false)
	viper.SetDefault("jti_replay_protection", false)

	// Driven by envBindings so reapplyEnvOverrides cannot drift.
	for _, b := range envBindings {
		if !strings.HasPrefix(b.key, "idp.") {
			_ = viper.BindEnv(b.key)
		}
	}

	configFileFound := true
	if err := viper.ReadInConfig(); err != nil {
		if _, ok := err.(viper.ConfigFileNotFoundError); ok {
			configFileFound = false // No config file; rely on defaults/env
		} else {
			return fmt.Errorf("problem reading config file: %w", err)
		}
	}

	// A bound idp.* key would let env alone create the block.
	if viper.InConfig("idp") || slices.ContainsFunc(viper.AllKeys(), func(k string) bool {
		return strings.HasPrefix(k, "idp.") && viper.InConfig(k)
	}) {
		for _, b := range envBindings {
			if strings.HasPrefix(b.key, "idp.") {
				_ = viper.BindEnv(b.key)
			}
		}
	}

	warnFileOnlyEnv(viper.AllKeys())

	var md mapstructure.Metadata
	if err := unmarshal(viper.GetViper(), c, &c.RoleMappings, &c.RoleGroups, &md); err != nil {
		return fmt.Errorf("failed to unmarshal config: %w", err)
	}
	trimEach(c.ConfigFragments)
	if c.IdP != nil {
		trimEach(c.IdP.KMSAllowedRegions)
	}
	if len(md.Unused) > 0 {
		var f *viper.Viper
		if slices.Contains(md.Unused, removedTransitiveKey) {
			var err error
			if f, err = fileOnly(viper.GetViper()); err != nil {
				return err
			}
		}
		if err := rejectUnusedKeys(f, md.Unused, "config file"); err != nil {
			return err
		}
	}
	if removed, err := envFlag(removedTransitiveEnv); err != nil || removed {
		return errors.Join(err, errors.New(removedTransitiveEnv+" was removed: use AOW_SESSION_TAGS_TRANSITIVE"))
	} else if _, set := os.LookupEnv(removedTransitiveEnv); set {
		logevent.Warn(context.Background(), nil, logevent.ConfigWarning, "removed config key is ignored: use AOW_SESSION_TAGS_TRANSITIVE",
			slog.String("warning", "removed_config_key"),
			slog.String("key", removedTransitiveEnv),
			slog.String("source", "environment"))
	}

	// Seed GitHub only with no config source; a file with no issuers must fail Validate(), never fall back.
	if !configFileFound && len(c.Issuers) == 0 {
		c.Issuers = []IssuerConfig{defaultGitHubIssuer()}
	}

	if err := c.Validate(); err != nil {
		return err
	}
	// An overlay may supply the idp block; mergeOverlay checks after merging.
	if !c.HasS3Overlay() {
		if err := c.checkIdPOnlyEnv(); err != nil {
			return err
		}
	}
	return c.validateMappingsSplit()
}

// HasS3Overlay reports whether an S3 config overlay is configured.
func (c *Config) HasS3Overlay() bool {
	return c.S3ConfigBucket != "" && c.S3ConfigPath != ""
}

// checkIdPOnlyEnv rejects AOW_IDP_ONLY on a fully merged config with no idp block.
func (c *Config) checkIdPOnlyEnv() error {
	only, err := envFlag(envVarName("idp.only"))
	if err != nil {
		return err
	}
	if only && c.IdP == nil {
		return fmt.Errorf("%s is true but the config has no idp block", envVarName("idp.only"))
	}
	return nil
}

// MergeBytes overlays the keys present in data (snake_case config schema, viper format; empty means json) onto c and re-validates.
func (c *Config) MergeBytes(data []byte, format string) error {
	// A failed merge must leave c, and the index serving traffic, untouched.
	next, err := cloneConfig(c)
	if err != nil {
		return fmt.Errorf("failed to copy configuration: %w", err)
	}
	if _, err := mergeOverlay(c, next, data, format, false, ""); err != nil {
		return err
	}
	*c = *next
	return nil
}

// mergeOverlay merges data into next, an unshared copy of the validated c, and validates it; next is garbage on error.
func mergeOverlay(c, next *Config, data []byte, format string, keepBaseOnly bool, frozenMode string) (string, error) {
	if format == "" {
		format = "json"
	}

	v := viper.NewWithOptions(rejectCaseVariants)
	v.SetConfigType(format)
	if err := v.ReadConfig(bytes.NewReader(data)); err != nil {
		return "", fmt.Errorf("failed to parse %s configuration: %w", format, err)
	}

	// AllKeys(), not InConfig: an explicit null must count as declared.
	keys := v.AllKeys()
	for key, zero := range clearOnDeclare {
		if declaresKey(v, keys, key) {
			zero(next, v)
		}
	}

	var md mapstructure.Metadata
	if err := unmarshal(v, next, &next.RoleMappings, &next.RoleGroups, &md); err != nil {
		return "", fmt.Errorf("failed to unmarshal configuration: %w", err)
	}
	if err := rejectUnusedKeys(v, md.Unused, "overlay"); err != nil {
		return "", err
	}

	trimEach(next.ConfigFragments)
	if next.IdP != nil {
		trimEach(next.IdP.KMSAllowedRegions)
	}
	reapplyEnvOverrides(next)
	var ignored []string
	if keepBaseOnly {
		// c is validated, so its 0 is already the default; the overlay's 0 is not.
		if cmp.Or(next.MaxConfigBytes, utils.DefaultMaxConfigBytes) != c.MaxConfigBytes {
			ignored = append(ignored, "max_config_bytes")
		}
		next.MaxConfigBytes = c.MaxConfigBytes
		for _, k := range baseOnlyStrings {
			if *k.field(next) != *k.field(c) {
				ignored = append(ignored, k.key)
			}
			*k.field(next) = *k.field(c)
		}
		ignored = append(ignored, frozenCacheChanges(c.Cache, next.Cache)...)
	}
	reloadedMode := cmp.Or(next.JWTValidation.Mode, "self")
	if frozenMode != "" {
		if err := checkJWTMode(reloadedMode); err != nil {
			return "", err
		}
		next.JWTValidation.Mode = frozenMode
	}

	if err := next.Validate(); err != nil {
		if frozenMode != "" && frozenMode != reloadedMode {
			err = fmt.Errorf("under frozen jwt_validation.mode %q: %w", frozenMode, err)
		}
		return "", err
	}
	if err := next.checkIdPOnlyEnv(); err != nil {
		return "", err
	}

	if len(ignored) > 0 {
		logevent.Warn(context.Background(), nil, logevent.ConfigWarning,
			"overlay sets base-only keys; base values kept",
			slog.String("warning", "overlay_base_only_keys_ignored"),
			slog.Any("keys", ignored))
	}
	if dropped := lostFragmentPins(c, next); len(dropped) > 0 {
		logevent.Warn(context.Background(), nil, logevent.ConfigWarning,
			"overlay replaced config_fragment_checksums and dropped pins; those fragments are no longer integrity-checked",
			slog.String("warning", "fragment_checksums_pins_dropped"),
			slog.Any("fragments", dropped))
	}

	return reloadedMode, nil
}

// declaresKey also catches a list written as a map: AllKeys lists only its children, or nothing for {}.
func declaresKey(v *viper.Viper, keys []string, key string) bool {
	if slices.Contains(keys, key) {
		return true
	}
	return key != "idp.issuer" && (v.InConfig(key) || slices.ContainsFunc(keys, func(k string) bool {
		return strings.HasPrefix(k, key+".")
	}))
}

// baseOnlyStrings locate or owner-pin config and policy reads, so an overlay must not change them.
var baseOnlyStrings = []struct {
	key   string
	field func(*Config) *string
}{
	{"s3_config_bucket", func(c *Config) *string { return &c.S3ConfigBucket }},
	{"s3_config_path", func(c *Config) *string { return &c.S3ConfigPath }},
	{"s3_config_bucket_owner", func(c *Config) *string { return &c.S3ConfigBucketOwner }},
	{"session_policy_bucket_owner", func(c *Config) *string { return &c.SessionPolicyBucketOwner }},
	{"log_bucket_owner", func(c *Config) *string { return &c.LogBucketOwner }},
}

// frozenCacheChanges names the keys that differ between base and next but are fixed when the cache is built at startup.
func frozenCacheChanges(base, next *Cache) []string {
	base, next = cmp.Or(base, &Cache{}), cmp.Or(next, &Cache{})
	var changed []string
	for _, k := range []struct {
		key    string
		differ bool
	}{
		{"cache.type", cmp.Or(next.Type, "memory") != cmp.Or(base.Type, "memory")},
		{"cache.dynamodb_table", next.DynamoDBTable != base.DynamoDBTable},
		{"cache.s3_bucket", next.S3Bucket != base.S3Bucket},
		{"cache.s3_prefix", next.S3Prefix != base.S3Prefix},
		{"cache.s3_cleanup", next.S3Cleanup != base.S3Cleanup},
		{"cache.s3_bucket_owner", next.S3BucketOwner != base.S3BucketOwner},
	} {
		if k.differ {
			changed = append(changed, k.key)
		}
	}
	return changed
}

// clearOnDeclare zeroes a declared slice before decoding; mapstructure would merge element i onto the old struct.
var clearOnDeclare = map[string]func(*Config, *viper.Viper){
	"issuers":                   func(c *Config, _ *viper.Viper) { c.Issuers = nil },
	"role_mappings":             func(c *Config, _ *viper.Viper) { c.RoleMappings = nil },
	"role_groups":               func(c *Config, _ *viper.Viper) { c.RoleGroups = nil },
	"config_fragment_checksums": func(c *Config, _ *viper.Viper) { c.ConfigFragmentChecksums = nil },
	"idp.signing_keys": func(c *Config, _ *viper.Viper) {
		if c.IdP != nil {
			c.IdP.SigningKeys = nil
		}
	},
	// re-derive jwks_uri and paths only when the issuer changes; env outranks the overlay
	"idp.issuer": func(c *Config, v *viper.Viper) {
		if c.IdP != nil && c.IdP.Issuer != cmp.Or(os.Getenv(envVarName("idp.issuer")), v.GetString("idp.issuer"), c.IdP.Issuer) {
			c.IdP.JWKSURI = ""
			c.IdP.Paths = IdPPaths{}
		}
	},
	"idp.paths.jwks": func(c *Config, _ *viper.Viper) {
		if c.IdP != nil && c.IdP.JWKSURI == c.IdP.derivedJWKSURI() {
			c.IdP.JWKSURI = ""
		}
	},
}

// lostFragmentPins returns fragments still listed after a merge whose checksum pin was dropped.
func lostFragmentPins(prev, next *Config) []string {
	var dropped []string
	for _, p := range prev.ConfigFragmentChecksums {
		if _, pinned := next.fragmentChecksum(p.URI); pinned {
			continue
		}
		if slices.ContainsFunc(next.fragmentSources(), func(src string) bool {
			_, pinned := next.fragmentChecksum(src)
			return !pinned && SameSource(src, p.URI)
		}) {
			dropped = append(dropped, p.URI)
		}
	}
	return dropped
}

// reapplyEnvOverrides restores env > S3 > file precedence after a merge; MergeBytes' fresh viper lacks the bindings.
func reapplyEnvOverrides(c *Config) {
	if c.Cache == nil {
		c.Cache = &Cache{}
	}
	for _, b := range envBindings {
		if v := os.Getenv(envVarName(b.key)); v != "" {
			b.apply(c, v)
		}
	}
}

// FormatFromPath returns the viper config type implied by a file path's
// extension, defaulting to "json".
func FormatFromPath(path string) string {
	switch {
	case strings.HasSuffix(path, ".yaml"), strings.HasSuffix(path, ".yml"):
		return "yaml"
	case strings.HasSuffix(path, ".toml"):
		return "toml"
	default:
		return "json"
	}
}

// Validate checks the cache block; cache.NewCache relies on it, so the service and cmd/validate reject the same blocks.
func (k *Cache) Validate() error {
	if k == nil {
		return nil
	}
	if k.S3BucketOwner != "" && !accountIDPattern.MatchString(k.S3BucketOwner) {
		return errors.New("cache.s3_bucket_owner must be exactly 12 digits")
	}
	if k.TTL < 0 {
		return fmt.Errorf("cache.ttl must not be negative (got %s)", k.TTL)
	}
	if k.TTL > maxCacheTTL {
		return fmt.Errorf("cache.ttl must not exceed 24h (got %s)", k.TTL)
	}
	switch k.Type {
	case "", "memory":
	case "dynamodb":
		if k.DynamoDBTable == "" {
			return errors.New("cache.dynamodb_table is required when cache.type is dynamodb")
		}
	case "s3":
		if k.S3Bucket == "" || k.S3Prefix == "" {
			return errors.New("cache.s3_bucket and cache.s3_prefix are required when cache.type is s3")
		}
	default:
		return fmt.Errorf("cache.type %q is not one of memory, dynamodb, s3", k.Type)
	}
	return nil
}

// LeewayOrDefault returns jwt_leeway, or the default when unset.
func (c *Config) LeewayOrDefault() time.Duration {
	if c.JWTLeeway == nil {
		return defaultJWTLeeway
	}
	return *c.JWTLeeway
}

// AuditEnforced reports audit_required with a write destination; gate credentials on this, not AuditRequired.
func (c *Config) AuditEnforced() bool {
	return c.AuditRequired && c.LogToS3 && c.LogBucket != ""
}

// maxSTSPolicyChars is the STS limit on an inline session policy, in characters.
const maxSTSPolicyChars = 2048

// Validate checks if the configuration is valid.
func (c *Config) Validate() error {
	if len(c.Issuers) == 0 {
		return errors.New("at least one issuer is required (issuers)")
	}

	seenIssuers := make(map[string]bool, len(c.Issuers))
	for i := range c.Issuers {
		iss := &c.Issuers[i]

		if iss.Issuer == "" {
			return fmt.Errorf("issuers[%d]: issuer is required", i)
		}
		// Exact-match policy: no trailing-slash or case normalization, so a
		// duplicate check here must mirror what the validator does at runtime.
		if seenIssuers[iss.Issuer] {
			return fmt.Errorf("issuers[%d]: duplicate issuer %q", i, iss.Issuer)
		}
		seenIssuers[iss.Issuer] = true

		if len(iss.Audiences) == 0 {
			return fmt.Errorf("issuers[%d] (%s): at least one audience is required", i, iss.Issuer)
		}
		for j, aud := range iss.Audiences {
			if aud == "" {
				return fmt.Errorf("issuers[%d] (%s): audiences[%d] must not be empty", i, iss.Issuer, j)
			}
		}
		if slices.ContainsFunc(iss.RequiredClaims, func(name string) bool { return strings.TrimSpace(name) == "" }) {
			logevent.Warn(context.Background(), nil, logevent.ConfigWarning,
				"required_claims has an empty name, so every token from this issuer is denied; remove it",
				slog.String("warning", "required_claim_empty"),
				slog.String("issuer", iss.Issuer))
		}

		switch iss.Provider {
		case "":
			iss.Provider = "generic"
		case "github", "generic":
			// ok
		default:
			return fmt.Errorf("issuers[%d] (%s): provider must be 'github' or 'generic', got %q", i, iss.Issuer, iss.Provider)
		}

		// Non-github issuers cannot derive a canonical subject from a native
		// struct, so they must explicitly say which raw claim carries it.
		if iss.Provider != "github" && iss.ClaimMappings["subject"] == "" {
			return fmt.Errorf("issuers[%d] (%s): non-github issuers must define claim_mappings.subject", i, iss.Issuer)
		}

		if _, ok := iss.ClaimMappings["required_claims"]; ok {
			return fmt.Errorf("issuers[%d] (%s): claim_mappings key \"required_claims\" is an issuer setting; move it out of claim_mappings", i, iss.Issuer)
		}
		// Only the subject mapping's value is constrained; other keys add auditable claims.
		if claimName := iss.ClaimMappings["subject"]; nonIdentityClaims[claimName] {
			return fmt.Errorf("issuers[%d] (%s): claim_mappings.subject cannot target claim %q: it is the same for every token this issuer mints (or carries no identity), so every caller would collapse onto one canonical subject", i, iss.Issuer, claimName)
		}

		if err := validateSessionTagKeys(iss.SessionTags); err != nil {
			return fmt.Errorf("issuers[%d] (%s): session_tags: %w", i, iss.Issuer, err)
		}
		if err := checkSessionTagSet(iss.SessionTags); err != nil {
			return fmt.Errorf("issuers[%d] (%s): session_tags: %w", i, iss.Issuer, err)
		}
		if _, ok := iss.SessionTags["required_claims"]; ok {
			return fmt.Errorf("issuers[%d] (%s): session_tags key \"required_claims\" is an issuer setting; move it out of session_tags", i, iss.Issuer)
		}
		for _, key := range []string{"jwks_uri", "tag_prefix"} {
			if _, ok := iss.ClaimMappings[key]; ok {
				logevent.Warn(context.Background(), nil, logevent.ConfigWarning,
					"claim_mappings key has the name of an issuer setting, which is not applied from there; if it is not meant as a mapping, move it out of claim_mappings",
					slog.String("warning", "issuer_setting_in_claim_mappings"),
					slog.String("issuer", iss.Issuer),
					slog.String("key", key))
			}
			if _, ok := iss.SessionTags[key]; ok {
				logevent.Warn(context.Background(), nil, logevent.ConfigWarning,
					"session_tags key has the name of an issuer setting, which is not applied from there; if it is not meant as a tag, move it out of session_tags",
					slog.String("warning", "issuer_setting_in_session_tags"),
					slog.String("issuer", iss.Issuer),
					slog.String("key", key))
			}
		}
		warnEmptySessionTagClaims(iss.SessionTags, fmt.Sprintf("issuers[%d] (%s)", i, iss.Issuer))

		if iss.TagPrefix != "" && !tagPrefixPattern.MatchString(iss.TagPrefix) {
			return fmt.Errorf("issuers[%d] (%s): tag_prefix %q is not a valid IAM tag key prefix (charset [A-Za-z0-9_.:/=+@-], max 64 chars); the trailing separator is part of the value, e.g. \"gh/\"", i, iss.Issuer, iss.TagPrefix)
		}
	}

	if c.RoleSessionName == "" {
		return errors.New("role session name is required")
	}
	// Rejected at boot like per-mapping names, not left to the runtime sanitizer.
	if err := validateRoleSessionName(c.RoleSessionName); err != nil {
		return fmt.Errorf("role_session_name: %w", err)
	}

	for i, uri := range c.ConfigFragments {
		if strings.TrimSpace(uri) == "" {
			return fmt.Errorf("config_fragments[%d]: must not be empty", i)
		}
		if err := validateRemoteScheme(uri); err != nil {
			return fmt.Errorf("config_fragments[%d]: %w", i, err)
		}
		if slices.ContainsFunc(c.ConfigFragments[:i], func(o string) bool { return SameSource(o, uri) }) {
			return fmt.Errorf("config_fragments[%d]: duplicate source %q", i, uri)
		}
	}
	if err := validateRemoteScheme(c.MappingsFile); err != nil {
		return fmt.Errorf("mappings_file: %w", err)
	}

	if d := c.ConfigReloadInterval; d > 0 && d < minConfigReloadInterval {
		return fmt.Errorf("config_reload_interval %s is under %s; a bare number is read as nanoseconds, so write a unit such as 300s or 5m", d, minConfigReloadInterval)
	}
	if err := c.validateMaxStale(); err != nil {
		return err
	}
	if err := c.validateS3ConfigOwner(); err != nil {
		return err
	}
	if c.SessionPolicyBucketOwner != "" && !accountIDPattern.MatchString(c.SessionPolicyBucketOwner) {
		return errors.New("session_policy_bucket_owner must be exactly 12 digits")
	}
	if c.LogBucketOwner != "" && !accountIDPattern.MatchString(c.LogBucketOwner) {
		return errors.New("log_bucket_owner must be exactly 12 digits")
	}

	// Hardening knobs: apply defaults, then enforce bounds.
	if c.JWTLeeway == nil {
		d := defaultJWTLeeway
		c.JWTLeeway = &d
	}
	if *c.JWTLeeway > maxJWTLeeway {
		return fmt.Errorf("jwt_leeway must be <= %s, got %s", maxJWTLeeway, *c.JWTLeeway)
	}
	if *c.JWTLeeway < 0 {
		return fmt.Errorf("jwt_leeway must not be negative, got %s", *c.JWTLeeway)
	}
	if c.MaxTokenBytes == 0 {
		c.MaxTokenBytes = defaultMaxTokenBytes
	}
	if c.MaxTokenBytes < 0 || c.MaxTokenBytes > MaxTokenBytesCeiling {
		return fmt.Errorf("max_token_bytes must be between 1 and %d, got %d", MaxTokenBytesCeiling, c.MaxTokenBytes)
	}
	if c.MaxConfigBytes == 0 {
		c.MaxConfigBytes = utils.DefaultMaxConfigBytes
	}
	if c.MaxConfigBytes < 0 || c.MaxConfigBytes > maxConfigBytesCeiling {
		return fmt.Errorf("max_config_bytes must be between 1 and %d, got %d", maxConfigBytesCeiling, c.MaxConfigBytes)
	}
	if c.JWKSRefetchCooldown == 0 {
		c.JWKSRefetchCooldown = defaultJWKSRefetchCooldown
	}
	if c.JWKSRefetchCooldown < 0 {
		return fmt.Errorf("jwks_refetch_cooldown must not be negative, got %s", c.JWKSRefetchCooldown)
	}
	if c.MaxTokenLifetime < 0 {
		return fmt.Errorf("max_token_lifetime must not be negative, got %s", c.MaxTokenLifetime)
	}
	if c.MaxTokenLifetime == 0 {
		c.MaxTokenLifetime = defaultMaxTokenLifetime
	}
	if c.MaxTokenAge < 0 {
		return fmt.Errorf("max_token_age must not be negative, got %s", c.MaxTokenAge)
	}
	if c.MaxTokenAge == 0 {
		c.MaxTokenAge = defaultMaxTokenAge
	}
	if c.MaxTokenLifetime < minTokenLimit {
		return fmt.Errorf("max_token_lifetime %s is under %s; a bare number is read as nanoseconds, so write a unit such as 1h", c.MaxTokenLifetime, minTokenLimit)
	}
	if c.MaxTokenAge < minTokenLimit {
		return fmt.Errorf("max_token_age %s is under %s; a bare number is read as nanoseconds, so write a unit such as 1h", c.MaxTokenAge, minTokenLimit)
	}
	if c.LogLevel == "" {
		c.LogLevel = defaultLogLevel
	}
	if !validLogLevels[c.LogLevel] {
		return fmt.Errorf("log_level must be one of debug/info/warn/error, got %q", c.LogLevel)
	}
	if c.AuditRequired && (!c.LogToS3 || c.LogBucket == "") {
		// Never write back: a mutation would persist into the pristine base across reloads.
		logevent.Warn(context.Background(), nil, logevent.ConfigWarning,
			"audit_required is set but log_to_s3/log_bucket are not configured; "+
				"the durable audit trail is inactive until both are set (decisions still log to CloudWatch)",
			slog.String("warning", "audit_trail_inactive"))
	}

	if c.IdP != nil {
		c.IdP.applyDefaults()
		if err := c.IdP.validate(c.AllowInsecureIssuers, c.Issuers); err != nil {
			return err
		}
	}

	if c.DefaultIssuer != "" && !seenIssuers[c.DefaultIssuer] {
		return fmt.Errorf("default_issuer %q is not a configured issuer", c.DefaultIssuer)
	}
	soleIssuer := ""
	if len(c.Issuers) == 1 {
		soleIssuer = c.Issuers[0].Issuer
	}
	// entry+subject pairs bound by default_issuer while several issuers exist.
	implicitlyBound := make(map[string]bool)
	policyFileNoBucket := 0
	warnedPolicies := make(map[string]bool)
	resolveIssuer := func(explicit, entry string) (string, error) {
		switch {
		case explicit != "":
			if !seenIssuers[explicit] {
				return "", fmt.Errorf("issuer %q is not a configured issuer", explicit)
			}
			return explicit, nil
		case c.DefaultIssuer != "":
			if len(c.Issuers) > 1 {
				implicitlyBound[entry] = true
			}
			return c.DefaultIssuer, nil
		case soleIssuer != "":
			return soleIssuer, nil
		default:
			return "", errors.New("issuer must be set explicitly (or via default_issuer) when multiple issuers are configured")
		}
	}

	// Rebuilt from scratch so repeated Validate() never re-expands already-expanded role_groups.
	c.effective = nil

	// Claim vocabulary per issuer, for the unknown-claim warning below.
	knownClaims := make(map[string]map[string]bool, len(c.Issuers))
	for i := range c.Issuers {
		if known := knownClaimsFor(&c.Issuers[i]); known != nil {
			knownClaims[c.Issuers[i].Issuer] = known
		}
	}

	patterns := make(regexCache)

	type condWarnKey struct {
		cond  *Condition
		where string
		tags  string
	}
	warnedConds := make(map[condWarnKey]bool)

	// appendOne resolves ONE subject into an effective mapping; m is by value.
	appendOne := func(m RoleMapping, subject, source string, i int) error {
		entry := fmt.Sprintf("%s[%d] (%s)", source, i, subject)
		label := entry
		if m.roleLabel != "" {
			label += " role " + m.roleLabel
		}
		if m.RoleSessionName != "" {
			if err := validateRoleSessionName(m.RoleSessionName); err != nil {
				return fmt.Errorf("%s: role_session_name: %w", label, err)
			}
		}
		if err := validateIdPSessionCap(label+": max_session_duration", m.MaxSessionDuration); err != nil {
			return err
		}
		if err := validateIdPSessionCap(label+": session_duration", m.SessionDuration); err != nil {
			return err
		}
		if limit := cmp.Or(m.MaxSessionDuration, IdPDefaultMaxSessionDuration); m.SessionDuration > limit {
			src := ""
			if m.MaxSessionDuration == 0 {
				src = " (default)"
			}
			return fmt.Errorf("%s: session_duration %s exceeds max_session_duration %s%s", label, m.SessionDuration, limit, src)
		}
		if m.MaxSessionDuration > IdPDefaultMaxSessionDuration && c.IdP == nil {
			return fmt.Errorf("%s: max_session_duration over 1h requires an idp block", label)
		}
		if m.IDPToken && c.IdP == nil {
			return fmt.Errorf("%s: idp_token requires an idp block", label)
		}
		if m.SessionPolicy != "" && m.SessionPolicyFile != "" {
			return fmt.Errorf("%s: set session_policy or session_policy_file, not both", label)
		}
		if m.SessionPolicy != "" && !IsJSONObject([]byte(m.SessionPolicy)) {
			return fmt.Errorf("%s: session_policy is not a valid JSON object", label)
		}
		if n := utf8.RuneCountInString(m.SessionPolicy); n > maxSTSPolicyChars && !warnedPolicies[m.SessionPolicy] {
			warnedPolicies[m.SessionPolicy] = true
			logevent.Warn(context.Background(), nil, logevent.ConfigWarning,
				"session_policy is over the STS size limit; requests through this mapping fail until it is shortened",
				slog.String("warning", "session_policy_too_long"),
				slog.String("mapping", label),
				slog.Int("size", n),
				slog.Int("maxAllowed", maxSTSPolicyChars))
		}
		if m.SessionPolicyFile != "" && c.S3SessionPolicyBucket == "" {
			policyFileNoBucket++
		}
		if m.AllowSessionName && m.RoleSessionName != "" {
			return fmt.Errorf("%s: set allow_session_name or role_session_name, not both", label)
		}
		resolvedIssuer, err := resolveIssuer(m.Issuer, entry)
		if err != nil {
			return fmt.Errorf("%s: %w", label, err)
		}
		m.Issuer = resolvedIssuer

		issuerTags := c.IssuerSessionTags(resolvedIssuer)
		if err := validateSessionTagKeys(m.SessionTags); err != nil {
			return fmt.Errorf("%s: session_tags: %w", label, err)
		}
		for _, key := range mappingSettingKeys {
			if _, ok := m.SessionTags[key]; ok {
				return fmt.Errorf("%s: session_tags key %q is a mapping setting; move it out of session_tags", label, key)
			}
		}
		// Rejected, not ignored: a dropped override reads as applied and feeds ABAC.
		for tagKey := range m.SessionTags {
			if _, dup := issuerTags[tagKey]; dup {
				return fmt.Errorf("%s: session_tags key %q is already defined by issuer %q; a mapping may only add tags, never redefine one", label, tagKey, resolvedIssuer)
			}
		}
		m.effectiveTags, err = mergeSessionTags(issuerTags, m.SessionTags)
		if err != nil {
			return fmt.Errorf("%s: session_tags: %w", label, err)
		}

		m.resolvedSubject = subject
		subjectMatcher, err := compileAnchoredSubject(subject, patterns)
		if err != nil {
			return fmt.Errorf("%s[%d]: invalid subject pattern %q: %w", source, i, subject, err)
		}
		// A literal subject is proven equal by its exact-bucket hit; no regexp.
		if subjectMatcher.re == nil {
			m.subjectKey, m.subjectClass = subjectMatcher.lit, subjectExact
		} else {
			m.subjectKey, m.subjectClass = classifySubject(subject)
			m.compiledPattern = subjectMatcher.re
		}

		// Clone first: compileCondition mutates in place and a *Condition can be shared across snapshots.
		inherited := m.Conditions
		m.Conditions = cloneCondition(m.Conditions)
		if err := compileCondition(m.Conditions, patterns); err != nil {
			return fmt.Errorf("%s: %w", label, err)
		}

		// Advisory only: an unknown claim name never fails authorization.
		where := entry
		if m.roleConditions {
			where = label
		}
		if k := (condWarnKey{inherited, where, unknownTagClaims(knownClaims[m.Issuer], m.SessionTags, m.Conditions)}); !warnedConds[k] {
			warnedConds[k] = true
			warnConditionKeys(m.Conditions, "conditions", where, withSessionTagClaims(knownClaims[m.Issuer], m.SessionTags))
		}

		m.order = len(c.effective)
		c.effective = append(c.effective, &m)
		return nil
	}

	// m.Subject aliases fragment-shared config: never sort or dedup it in place.
	appendEffective := func(m RoleMapping, source string, i int) error {
		if len(m.Subject) == 0 || len(m.Roles) == 0 {
			return fmt.Errorf("%s[%d]: subject and roles are required", source, i)
		}
		for si, subject := range m.Subject {
			// A repeat within one entry gates nothing new; across entries it is legal.
			if slices.Contains(m.Subject[:si], subject) {
				return fmt.Errorf("%s[%d]: duplicate subject %q", source, i, subject)
			}
		}
		pieces, err := c.expandRoles(m, source, i, "roles", patterns)
		if err != nil {
			return err
		}
		warnEmptyPieceTags(pieces, source, i)
		for _, subject := range m.Subject {
			for _, piece := range pieces {
				if err := appendOne(piece, subject, source, i); err != nil {
					return err
				}
			}
		}
		return nil
	}

	for i := range c.RoleMappings {
		if err := appendEffective(c.RoleMappings[i], "role_mappings", i); err != nil {
			return err
		}
	}

	for gi := range c.RoleGroups {
		group := &c.RoleGroups[gi]
		if len(group.Subjects) == 0 {
			return fmt.Errorf("role_groups[%d]: subjects must not be empty", gi)
		}
		if len(group.Defaults.Roles) == 0 {
			return fmt.Errorf("role_groups[%d]: defaults.roles is required", gi)
		}
		pieces, err := c.expandRoles(RoleMapping{
			Issuer:            group.Issuer,
			Roles:             group.Defaults.Roles,
			Conditions:        group.Defaults.Conditions,
			SessionPolicy:     group.Defaults.SessionPolicy,
			SessionPolicyFile: group.Defaults.SessionPolicyFile,
			RoleSessionName:   group.Defaults.RoleSessionName,
			AllowSessionName:  group.Defaults.AllowSessionName,
			SessionTags:       group.Defaults.SessionTags,

			IDPToken:           group.Defaults.IDPToken,
			MaxSessionDuration: group.Defaults.MaxSessionDuration,
			SessionDuration:    group.Defaults.SessionDuration,
		}, "role_groups", gi, "defaults.roles", patterns)
		if err != nil {
			return err
		}
		warnEmptyPieceTags(pieces, "role_groups", gi)
		source := fmt.Sprintf("role_groups[%d].subjects", gi)
		for si, subject := range group.Subjects {
			for _, piece := range pieces {
				if err := appendOne(piece, subject, source, si); err != nil {
					return err
				}
			}
		}
	}

	warnNonARNRoleSets(c.RoleSets)

	if policyFileNoBucket > 0 {
		logevent.Warn(context.Background(), nil, logevent.ConfigWarning,
			"session_policy_file is set but session_policy_bucket is empty; requests through those mappings fail until it is set",
			slog.String("warning", "session_policy_bucket_unset"),
			slog.Int("mappingCount", policyFileNoBucket))
	}

	// mergeFragment guards fragments against re-homing implicit grants; the primary overlay only warns.
	if len(implicitlyBound) > 0 {
		logevent.Warn(context.Background(), nil, logevent.ConfigWarning,
			"mappings are bound to default_issuer while multiple issuers are configured; "+
				"set an explicit issuer on each mapping to pin it",
			slog.String("warning", "mappings_bound_to_default_issuer"),
			slog.Int("mappingCount", len(implicitlyBound)),
			slog.String("defaultIssuer", c.DefaultIssuer),
			slog.Int("issuerCount", len(c.Issuers)))
	}

	if err := c.validateFragmentChecksums(); err != nil {
		return err
	}

	c.index = buildAuthzIndex(c.effective)

	c.auditable = make(map[string]map[string]bool, len(c.Issuers))
	for i := range c.Issuers {
		iss := c.Issuers[i].Issuer
		c.auditable[iss] = auditableClaimsFor(iss, &c.Issuers[i], c.effective)
	}
	covered := patternCoverage(c.effective)
	warnShadowedRoleGrants(c.effective, covered)
	warnRoleARNAliases(c.effective, covered)
	warnUnrequestableRoles(c.effective)
	c.mappedRoles = make(map[string]struct{})
	c.tagPatterns = nil
	seenPatterns := make(map[string]bool)
	totalRoles := 0
	for _, m := range c.effective {
		totalRoles += len(m.grantedRoles)
		m.grantedKeys = make(map[string]struct{}, len(m.grantedRoles))
		for _, role := range m.grantedRoles {
			ref, ok := parseRoleRef(role)
			if !ok {
				c.mappedRoles[mappedRoleKey(role)] = struct{}{}
				continue
			}
			c.mappedRoles[ref.mappedKey()] = struct{}{}
			m.grantedKeys[ref.identityKey()] = struct{}{}
		}
		for _, p := range m.rolePatterns {
			key := p.label + "\x00" + strings.Join(p.accountKeys(), ",")
			if seenPatterns[key] {
				continue
			}
			seenPatterns[key] = true
			if c.tagPatterns == nil {
				c.tagPatterns = &patternIndex{}
			}
			c.tagPatterns.add(p)
		}
	}

	if len(c.effective) > 0 {
		c.estimatedRolesPerMapping = (totalRoles / len(c.effective)) + 1 // Add 1 as safety margin
	} else {
		c.estimatedRolesPerMapping = 4 // Default if no mappings
	}

	// Normalize tag-auth defaults for a Config built without viper defaults.
	if c.TagAuth != nil {
		c.TagAuth.multiIssuer = len(c.Issuers) > 1

		if c.TagAuth.DefaultOrg != "" && strings.ContainsAny(c.TagAuth.DefaultOrg, "/ \t\n\r") {
			return fmt.Errorf("tag_auth.default_org %q must not contain '/' or whitespace", c.TagAuth.DefaultOrg)
		}
		if c.TagAuth.TagPrefix != "" && !tagPrefixPattern.MatchString(c.TagAuth.TagPrefix) {
			return fmt.Errorf("tag_auth.tag_prefix %q is not a valid IAM tag key prefix (charset [A-Za-z0-9_.:/=+@-], max 64 chars); the trailing separator is part of the value, e.g. \"aow/\"", c.TagAuth.TagPrefix)
		}
		if c.TagAuth.Enabled && c.TagAuth.TagPrefix == "" {
			c.TagAuth.TagPrefix = "aow/"
		}
		c.TagAuth.prefixByIssuer = issuerTagPrefixes(c.Issuers)
	}

	if c.CrossAccount != nil && c.CrossAccount.Enabled {
		if c.CrossAccount.SpokeRoleName == "" {
			c.CrossAccount.SpokeRoleName = "aow-spoke"
		}
		if c.CrossAccount.SpokeSessionDuration == 0 {
			c.CrossAccount.SpokeSessionDuration = 15 * time.Minute
		}
		warnSpokeSettings(c.CrossAccount)
		for _, l := range []struct {
			key  string
			list []string
		}{{"allowed_accounts", c.CrossAccount.AllowedAccounts}, {"denied_accounts", c.CrossAccount.DeniedAccounts}} {
			for i, acct := range l.list {
				l.list[i] = strings.TrimSpace(acct)
				if !accountIDPattern.MatchString(l.list[i]) {
					return fmt.Errorf("cross_account.%s entry %q is not a 12-digit AWS account ID", l.key, acct)
				}
			}
		}
		for _, acct := range c.CrossAccount.DeniedAccounts {
			if slices.Contains(c.CrossAccount.AllowedAccounts, acct) {
				return fmt.Errorf("cross_account account %s is in both allowed_accounts and denied_accounts", acct)
			}
		}
	}

	if err := c.Cache.Validate(); err != nil {
		return err
	}
	c.warnTinyDurations()
	c.warnLongJWKSMaxAge()
	c.warnNegativeReloadInterval()

	if c.JWTValidation.Mode == "" {
		c.JWTValidation.Mode = "self"
	}
	if err := checkJWTMode(c.JWTValidation.Mode); err != nil {
		return err
	}
	if c.JWTValidation.Mode == "self" {
		c.warnUnfetchableIssuers()
	}
	// Without alb_expected_signer any ALB can inject a signed header (cross-ALB spoofing).
	if c.JWTValidation.Mode == "alb" && c.JWTValidation.ALBExpectedSigner == "" {
		return fmt.Errorf("jwt_validation.alb_expected_signer is required in alb mode to prevent cross-ALB token injection")
	}
	if c.JWTValidation.Mode == "alb" && len(c.Issuers) != 1 {
		return fmt.Errorf("jwt_validation.mode alb requires exactly one configured issuer, got %d", len(c.Issuers))
	}
	if err := c.validateReplayProtection(); err != nil {
		return err
	}

	return nil
}

// warnTinyDurations warns per setting that looks like a number written without a unit.
func (c *Config) warnTinyDurations() {
	type setting struct {
		key   string
		value time.Duration
	}
	settings := []setting{{"jwt_leeway", *c.JWTLeeway}, {"jwks_refetch_cooldown", c.JWKSRefetchCooldown}}
	if c.Cache != nil {
		settings = append(settings, setting{"cache.ttl", c.Cache.TTL})
	}
	if c.IdP != nil {
		settings = append(settings, setting{"idp.sign_timeout", c.IdP.SignTimeout})
	}
	for _, s := range settings {
		if s.value > 0 && s.value < minUnitlessWarning {
			logevent.Warn(context.Background(), nil, logevent.ConfigWarning,
				"duration is under 1ms; a bare number is read as nanoseconds, so write a unit such as 60s",
				slog.String("warning", "duration_without_unit"),
				slog.String("key", s.key),
				slog.String("value", s.value.String()))
		}
	}
}

// AuditBucketMissing reports S3 auditing without a bucket; with audit_required, Validate warns instead.
func (c *Config) AuditBucketMissing() bool {
	return c.LogToS3 && c.LogBucket == "" && !c.AuditRequired
}

// LogBucketHasSpaces reports an S3 audit bucket name with surrounding whitespace, which S3 refuses.
func (c *Config) LogBucketHasSpaces() bool {
	return c.LogToS3 && strings.TrimSpace(c.LogBucket) != c.LogBucket
}

// warnLongJWKSMaxAge warns when a removed signing key would stay cached for more than a day.
func (c *Config) warnLongJWKSMaxAge() {
	if c.IdP == nil || c.IdP.JWKSCacheMaxAge <= maxQuietJWKSMaxAge {
		return
	}
	logevent.Warn(context.Background(), nil, logevent.ConfigWarning,
		"idp.jwks_cache_max_age is over 24h; caches may keep serving a removed signing key for that long",
		slog.String("warning", "jwks_cache_max_age_long"),
		slog.String("key", "idp.jwks_cache_max_age"),
		slog.String("value", c.IdP.JWKSCacheMaxAge.String()))
}

// warnNegativeReloadInterval warns when config_reload_interval is negative, which is ignored.
func (c *Config) warnNegativeReloadInterval() {
	if c.ConfigReloadInterval >= 0 {
		return
	}
	logevent.Warn(context.Background(), nil, logevent.ConfigWarning,
		"config_reload_interval is negative and is ignored",
		slog.String("warning", "reload_interval_negative"),
		slog.String("key", "config_reload_interval"),
		slog.String("value", c.ConfigReloadInterval.String()))
}

// warnUnfetchableIssuers warns per issuer whose key URL the JWKS fetch will refuse.
func (c *Config) warnUnfetchableIssuers() {
	for i := range c.Issuers {
		field, raw := "issuer", c.Issuers[i].Issuer
		if c.Issuers[i].JWKSURI != "" {
			field, raw = "jwks_uri", c.Issuers[i].JWKSURI
		}
		if fetchableURL(raw, c.AllowInsecureIssuers) {
			continue
		}
		logevent.Warn(context.Background(), nil, logevent.ConfigWarning,
			"issuer key URL is not an absolute https URL; every token from this issuer will be denied",
			slog.String("warning", "issuer_url_insecure"),
			slog.String("issuer", c.Issuers[i].Issuer),
			slog.String("field", field))
	}
}

// fetchableURL must accept every URL the validator's requireSecureURL accepts, host-less ones aside.
func fetchableURL(raw string, allowInsecure bool) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" {
		return false
	}
	if u.Scheme == "https" {
		return true
	}
	return u.Scheme == "http" && allowInsecure && slices.Contains([]string{"127.0.0.1", "::1", "localhost"}, u.Hostname())
}

// validateReplayProtection admits jti_replay_protection only where a jti can be consumed atomically across instances.
func (c *Config) validateReplayProtection() error {
	if !c.JTIReplayProtection {
		return nil
	}
	if c.Cache == nil || c.Cache.Type != "dynamodb" {
		return errors.New("jti_replay_protection requires cache.type dynamodb: the memory and s3 backends cannot consume a jti atomically across instances")
	}
	// The ALB-signed header carries IdP userinfo claims, not the ID token's jti.
	if c.JWTValidation.Mode == "alb" {
		return errors.New("jti_replay_protection is not supported in jwt_validation.mode alb: the ALB-signed header carries IdP userinfo claims, not the ID token's jti")
	}
	return nil
}

// FragmentChecksum pins the expected integrity value of one config_fragments
// entry. URI must match the config_fragments entry it pins, byte for byte.
type FragmentChecksum struct {
	URI      string `mapstructure:"uri"      json:"uri"`
	Checksum string `mapstructure:"checksum" json:"checksum"`
}

// fragmentChecksum returns the pinned integrity value for uri, if configured.
func (c *Config) fragmentChecksum(uri string) (string, bool) {
	for _, p := range c.ConfigFragmentChecksums {
		if p.URI == uri {
			return p.Checksum, true
		}
	}
	return "", false
}

// fragmentSources lists mappings_file (first) and config_fragments in merge order.
func (c *Config) fragmentSources() []string {
	if c.MappingsFile == "" {
		return c.ConfigFragments
	}
	return append([]string{c.MappingsFile}, c.ConfigFragments...)
}

// SameSource reports whether a and b name one file: absolute local paths, or s3 URIs with the same bucket and key.
func SameSource(a, b string) bool { return SourceKey(a) == SourceKey(b) }

// SourceKey normalizes a config source so two spellings of one file compare equal.
func SourceKey(src string) string {
	if !strings.Contains(src, "://") {
		if abs, err := filepath.Abs(src); err == nil {
			return abs
		}
		return filepath.Clean(src)
	}
	u, err := url.Parse(src)
	if err != nil || u.Scheme != "s3" {
		return src
	}
	return "s3://" + u.Host + "/" + strings.TrimPrefix(u.Path, "/")
}

func isS3URI(uri string) bool { return strings.HasPrefix(uri, "s3://") }

// validateRemoteScheme keeps the owner-pin and max-stale checks in step with the case-insensitive fetch path.
func validateRemoteScheme(uri string) error {
	if strings.Contains(uri, "://") && !isS3URI(uri) {
		return fmt.Errorf("remote source %q must use the lowercase s3:// scheme", uri)
	}
	return nil
}

func (c *Config) validateMaxStale() error {
	if c.MappingsMaxStale == nil {
		return nil
	}
	switch d := *c.MappingsMaxStale; {
	case d < 0:
		return errors.New("mappings_max_stale must not be negative")
	case d == 0:
		return nil
	case !c.hasRemoteReloadSource():
		return errors.New("mappings_max_stale requires an S3 config overlay or an s3:// mappings_file or config_fragments entry")
	case c.ConfigReloadInterval <= 0:
		return errors.New("mappings_max_stale requires config_reload_interval > 0")
	case d < 2*c.ConfigReloadInterval:
		return errors.New("mappings_max_stale must be at least twice config_reload_interval")
	}
	return nil
}

// EffectiveMaxConfigBytes is max_config_bytes, or the default when unset or c is nil.
func (c *Config) EffectiveMaxConfigBytes() int {
	if c == nil || c.MaxConfigBytes <= 0 {
		return utils.DefaultMaxConfigBytes
	}
	return c.MaxConfigBytes
}

// hasRemoteReloadSource reports whether any reload source is read from S3.
func (c *Config) hasRemoteReloadSource() bool {
	return c.HasS3Overlay() || slices.ContainsFunc(c.fragmentSources(), isS3URI)
}

// effectiveMappingsMaxStale resolves the unset default: 3x the reload interval when any reload source is remote.
func (c *Config) effectiveMappingsMaxStale() time.Duration {
	if c.MappingsMaxStale != nil {
		return *c.MappingsMaxStale
	}
	if !c.hasRemoteReloadSource() || c.ConfigReloadInterval <= 0 {
		return 0
	}
	return 3 * c.ConfigReloadInterval
}

func (c *Config) validateS3ConfigOwner() error {
	if (c.S3ConfigBucket == "") != (c.S3ConfigPath == "") {
		return errors.New("s3_config_bucket and s3_config_path must be set together")
	}
	needsOwner := isS3URI(c.MappingsFile)
	for _, uri := range c.ConfigFragments {
		if isS3URI(uri) {
			needsOwner = true
		}
	}
	if needsOwner && c.S3ConfigBucketOwner == "" {
		return errors.New("s3_config_bucket_owner is required when mappings_file or config_fragments use s3://")
	}
	if c.S3ConfigBucketOwner != "" && !accountIDPattern.MatchString(c.S3ConfigBucketOwner) {
		return errors.New("s3_config_bucket_owner must be exactly 12 digits")
	}
	return nil
}

// validateMappingsSplit rejects service configs that inline mappings while mappings_file owns them.
func (c *Config) validateMappingsSplit() error {
	if c.MappingsFile == "" {
		return nil
	}
	if c.MappingsFile != strings.TrimSpace(c.MappingsFile) {
		return errors.New("mappings_file must not have leading or trailing whitespace")
	}
	if slices.ContainsFunc(c.ConfigFragments, func(f string) bool { return SameSource(f, c.MappingsFile) }) {
		return errors.New("mappings_file must not also be listed in config_fragments")
	}
	if len(c.RoleMappings) > 0 || len(c.RoleGroups) > 0 || len(c.RoleSets) > 0 {
		return errors.New("mappings_file is set: role_mappings, role_groups and role_sets belong in the mappings file, not the service config")
	}
	return nil
}

// validateFragmentChecksums rejects malformed pins and pins naming a URI no fragment uses (inert).
func (c *Config) validateFragmentChecksums() error {
	seen := make(map[string]bool, len(c.ConfigFragmentChecksums))
	for i, p := range c.ConfigFragmentChecksums {
		switch {
		case p.URI == "":
			return fmt.Errorf("config_fragment_checksums[%d]: uri is required", i)
		case p.Checksum == "":
			return fmt.Errorf("config_fragment_checksums[%d] (%s): checksum is required", i, p.URI)
		case seen[p.URI]:
			return fmt.Errorf("config_fragment_checksums[%d]: duplicate pin for %q", i, p.URI)
		case !slices.Contains(c.fragmentSources(), p.URI):
			return fmt.Errorf("config_fragment_checksums[%d]: %q is not listed in config_fragments or mappings_file, so nothing would ever be checked against it", i, p.URI)
		}
		seen[p.URI] = true
	}
	return nil
}

// resolveRoleSet expands "@name" aliases to c.RoleSets[name] at Validate() time.
func (c *Config) resolveRoleSet(roles []string) ([]string, error) {
	out := make([]string, 0, len(roles))
	for _, r := range roles {
		if !strings.HasPrefix(r, "@") {
			out = append(out, r)
			continue
		}
		name := strings.TrimPrefix(r, "@")
		// Viper lower-cases map keys but not this reference.
		set, ok := c.RoleSets[name]
		if !ok {
			set, ok = c.RoleSets[strings.ToLower(name)]
		}
		if !ok {
			return nil, fmt.Errorf("role_sets: %q is not defined", name)
		}
		if len(set) == 0 {
			return nil, fmt.Errorf("role_sets: %q must not be empty", name)
		}
		out = append(out, set...)
	}
	for _, r := range out {
		switch {
		case strings.TrimSpace(r) == "":
			return nil, errors.New("roles: an entry is empty")
		case strings.HasPrefix(r, "@"):
			return nil, fmt.Errorf("roles: %q is not a role ARN (role_sets cannot reference other sets)", r)
		}
		if _, _, err := utils.ParseRoleARN(r); err != nil {
			return nil, fmt.Errorf("roles: %w", err)
		}
	}
	return out, nil
}

// warnNonARNRoleSets reports set members that are not role ARNs, which catches a setting indented under role_sets.
func warnNonARNRoleSets(sets map[string][]string) {
	for _, name := range utils.SortedKeys(sets) {
		if slices.ContainsFunc(sets[name], func(r string) bool {
			_, _, err := utils.ParseRoleARN(r)
			return err != nil
		}) {
			logevent.Warn(context.Background(), nil, logevent.ConfigWarning,
				"role_sets entry holds a value that is not a role ARN; check for a setting indented under role_sets",
				slog.String("warning", "role_set_not_arn"),
				slog.String("roleSet", name))
		}
	}
}

// compileAnchoredSubject compiles an auto-anchored subject regex, rejecting universal and empty patterns.
func compileAnchoredSubject(pattern string, rc regexCache) (*matcher, error) {
	if pattern == "" {
		return nil, errors.New("subject pattern must not be empty")
	}
	m, err := rc.anchorWarn(pattern)
	if errors.Is(err, errUniversalPattern) {
		return nil, fmt.Errorf("subject pattern %q is too permissive; it matches every subject for this issuer — use a specific pattern", pattern)
	}
	return m, err
}

// mappingSettingKeys are the restrictions a mis-indent turns into session tags.
var mappingSettingKeys = []string{
	"session_policy", "session_policy_file", "session_duration", "max_session_duration",
	"role_session_name", "allow_session_name", "idp_token", "allowed_accounts",
}

// maxSessionTags is the STS limit on session tags per AssumeRole call.
const maxSessionTags = 50

// validateSessionTagKeys rejects keys STS refuses: bad charset/length or the aws: prefix.
func validateSessionTagKeys(tags map[string]string) error {
	for _, key := range utils.SortedKeys(tags) {
		if !sessionTagKeyPattern.MatchString(key) {
			return fmt.Errorf("key %q is not a valid STS tag key (charset [A-Za-z0-9 _.:/=+@-], max 128 chars)", key)
		}
		if len(key) >= 4 && strings.EqualFold(key[:4], "aws:") {
			return fmt.Errorf("key %q uses the aws: prefix, which STS reserves", key)
		}
	}
	return nil
}

// warnEmptySessionTagClaims warns per tag that names no claim and so is never attached.
func warnEmptySessionTagClaims(tags map[string]string, source string) {
	for _, key := range utils.SortedKeys(tags) {
		if tags[key] == "" {
			logevent.Warn(context.Background(), nil, logevent.ConfigWarning,
				"session tag names no claim, so sessions never carry it; set the claim or remove the tag",
				slog.String("warning", "session_tag_without_claim"),
				slog.String("key", "session_tags."+key),
				slog.String("source", source))
		}
	}
}

func warnEmptyPieceTags(pieces []RoleMapping, source string, i int) {
	for _, m := range pieces {
		label := fmt.Sprintf("%s[%d]", source, i)
		if m.roleLabel != "" {
			label += " role " + m.roleLabel
		}
		warnEmptySessionTagClaims(m.SessionTags, label)
	}
}

// checkSessionTagSet rejects case-insensitive key collisions and unions over maxSessionTags.
func checkSessionTagSet(sets ...map[string]string) error {
	seen := make(map[string]string)
	for _, set := range sets {
		for _, key := range utils.SortedKeys(set) {
			folded := strings.ToLower(key)
			if prev, ok := seen[folded]; ok && prev != key {
				return fmt.Errorf("keys %q and %q are the same STS tag key (STS compares keys case-insensitively)", prev, key)
			}
			seen[folded] = key
		}
	}
	if len(seen) > maxSessionTags {
		return fmt.Errorf("%d session tags exceed the STS limit of %d", len(seen), maxSessionTags)
	}
	return nil
}

// mergeSessionTags returns issuerTags plus extra (issuer wins) after checking the union.
func mergeSessionTags(issuerTags, extra map[string]string) (map[string]string, error) {
	if len(extra) == 0 {
		return issuerTags, nil
	}
	if err := checkSessionTagSet(issuerTags, extra); err != nil {
		return nil, err
	}
	// checkSessionTagSet bounded the union, so the constant hint always fits.
	merged := make(map[string]string, maxSessionTags)
	maps.Copy(merged, extra)
	maps.Copy(merged, issuerTags)
	return merged, nil
}

// validateRoleSessionName rejects a session name STS would refuse or the runtime sanitizer would reshape.
func validateRoleSessionName(name string) error {
	if len(name) < 2 || len(name) > utils.MaxSTSNameLen {
		return fmt.Errorf("must be 2-%d characters, got %d", utils.MaxSTSNameLen, len(name))
	}
	if !utils.ValidSTSName(name) {
		return fmt.Errorf("%q contains characters STS does not accept; allowed: letters, digits, and +=,.@-_ (note: \"/\" is not allowed, so a repository name cannot be used verbatim)", name)
	}
	return nil
}

type issuerPattern struct {
	issuer string
	p      *rolePattern
}

// patternCoverage maps each issuer's role patterns to the literal grants whose name they cover.
func patternCoverage(effective []*RoleMapping) map[issuerPattern][]literalGrant {
	if !slices.ContainsFunc(effective, func(m *RoleMapping) bool { return len(m.rolePatterns) > 0 }) {
		return nil
	}
	literals := literalsByIssuer(effective)
	out := make(map[issuerPattern][]literalGrant)
	byLabel := make(map[string][]literalGrant)
	for _, m := range effective {
		for _, p := range m.rolePatterns {
			k := issuerPattern{m.Issuer, p}
			if _, ok := out[k]; ok {
				continue
			}
			lk := m.Issuer + "\x00" + p.label + "\x00" + strings.Join(p.accountKeys(), ",")
			cov, ok := byLabel[lk]
			if !ok {
				cov = p.namesCovered(literals[m.Issuer])
				byLabel[lk] = cov
			}
			out[k] = cov
		}
	}
	return out
}

// warnRoleARNAliases warns when one issuer grants the same IAM role under differently spelled ARNs (path or case).
func warnRoleARNAliases(effective []*RoleMapping, covered map[issuerPattern][]literalGrant) {
	spellings := make(map[string]map[string]struct{})
	patternLabels := make(map[string]bool)
	for _, m := range effective {
		for _, role := range m.grantedRoles {
			key := m.Issuer + "\x00" + roleIdentityKey(role)
			if spellings[key] == nil {
				spellings[key] = make(map[string]struct{})
			}
			spellings[key][role] = struct{}{}
		}
	}
	for k, lits := range covered {
		for _, l := range lits {
			if !k.p.pathFixed || !k.p.path.match(l.ref.path) {
				spellings[k.issuer+"\x00"+roleIdentityKey(l.role)][k.p.label] = struct{}{}
				patternLabels[k.issuer+"\x00"+k.p.label] = true
			}
		}
	}
	for _, key := range utils.SortedKeys(spellings) {
		if len(spellings[key]) < 2 {
			continue
		}
		issuer, _, _ := strings.Cut(key, "\x00")
		msg := "one IAM role is granted under several ARN spellings; each spelling is a separate grant with its own settings"
		if slices.ContainsFunc(utils.SortedKeys(spellings[key]), func(s string) bool { return patternLabels[issuer+"\x00"+s] }) {
			msg = "one IAM role is granted under several ARN spellings; a matching role_pattern makes the earliest grant decide its settings"
		}
		logevent.Warn(context.Background(), nil, logevent.ConfigWarning, msg,
			slog.String("warning", "role_arn_alias"),
			slog.String("issuer", issuer),
			slog.Any("roleArns", utils.SortedKeys(spellings[key])))
	}
}

// warnUnrequestableRoles warns on a literal grant no request can name: the handler refuses its ARN at entry.
func warnUnrequestableRoles(effective []*RoleMapping) {
	seen := make(map[string]bool)
	for _, m := range effective {
		for _, role := range m.grantedRoles {
			if _, ok := parseRoleRef(role); ok || seen[role] {
				continue
			}
			seen[role] = true
			logevent.Warn(context.Background(), nil, logevent.ConfigWarning,
				"role grant is not an ARN IAM can hold; every request for it is refused",
				slog.String("warning", "role_unrequestable"),
				slog.String("roleArn", role))
		}
	}
}

// warnShadowedRoleGrants warns when an earlier grant that can match the same subject hides a later grant's session_policy or per-role settings.
func warnShadowedRoleGrants(effective []*RoleMapping, covered map[issuerPattern][]literalGrant) {
	patternAccounts := make(map[string][]string)
	for _, m := range effective {
		for _, p := range m.rolePatterns {
			key := m.Issuer + "\x00" + p.label
			for _, acct := range p.accountKeys() {
				if !slices.Contains(patternAccounts[key], acct) {
					patternAccounts[key] = append(patternAccounts[key], acct)
				}
			}
		}
	}
	grants := make(map[string][]*RoleMapping)
	for _, m := range effective {
		for _, role := range m.grantedRoles {
			key := m.Issuer + "\x00" + role
			grants[key] = append(grants[key], m)
		}
		if len(m.rolePatterns) == 0 {
			continue
		}
		own := make(map[string]struct{}, len(m.grantedRoles))
		for _, role := range m.grantedRoles {
			own[role] = struct{}{}
		}
		for _, p := range m.rolePatterns {
			base := m.Issuer + "\x00" + p.label
			accts := p.accountKeys()
			if accts == nil {
				accts = append(slices.Clone(patternAccounts[base]), "*")
			}
			for _, acct := range accts {
				key := base + "\x00" + acct
				if !slices.Contains(grants[key], m) {
					grants[key] = append(grants[key], m)
				}
			}
		}
		added := make(map[string]bool)
		for _, p := range m.rolePatterns {
			for _, l := range covered[issuerPattern{m.Issuer, p}] {
				if _, dup := own[l.role]; !dup && !added[l.role] {
					added[l.role] = true
					key := m.Issuer + "\x00" + l.role
					grants[key] = append(grants[key], m)
				}
			}
		}
	}

	type warning struct {
		scoped        bool
		grant         string
		winner, loser *RoleMapping
	}
	warned := make(map[warning]bool)
	for _, key := range utils.SortedKeys(grants) {
		pieces := grants[key]
		if len(pieces) < 2 {
			continue
		}
		issuer, role, _ := strings.Cut(key, "\x00")
		roleAttr := "roleArn"
		if r, _, isPattern := strings.Cut(role, "\x00"); isPattern {
			role, roleAttr = r, "rolePattern"
		}
		idx := newGrantIndex(pieces)
		var shadowed, shadowing, scoped, unscoped *RoleMapping
		for _, m := range pieces {
			if (m.SessionPolicy != "" || m.SessionPolicyFile != "") && scoped == nil {
				if w := idx.outranker(m, func(c *grantClass) *RoleMapping { return c.unscoped }); w != nil {
					scoped, unscoped = m, w
				}
			}
			if m.roleLabel == "" || shadowed != nil {
				continue
			}
			if w := idx.outranker(m, func(c *grantClass) *RoleMapping { return c.differing(m) }); w != nil {
				shadowed, shadowing = m, w
			}
		}
		if w := (warning{false, issuer + "\x00" + role, shadowing, shadowed}); shadowed != nil && !warned[w] {
			warned[w] = true
			logevent.Warn(context.Background(), nil, logevent.ConfigWarning,
				"role is granted by an earlier mapping that outranks a later role object; "+
					"the role object's settings will NOT be applied when both match",
				slog.String("warning", "role_override_shadowed"),
				slog.String("issuer", issuer),
				slog.String(roleAttr, role),
				slog.String("winningSubject", shadowing.resolvedSubject),
				slog.String("ignoredOverrideSubject", shadowed.resolvedSubject))
		}
		if w := (warning{true, issuer + "\x00" + role, unscoped, scoped}); scoped != nil && !warned[w] {
			warned[w] = true
			logevent.Warn(context.Background(), nil, logevent.ConfigWarning,
				"role is granted by an unscoped mapping that outranks a scoped one; "+
					"the session policy will NOT be applied when both match",
				slog.String("warning", "unscoped_mapping_outranks_scoped"),
				slog.String("issuer", issuer),
				slog.String(roleAttr, role),
				slog.String("winningSubject", unscoped.resolvedSubject),
				slog.String("ignoredPolicySubject", scoped.resolvedSubject))
		}
	}
}

// grantClass keeps, of grants added in ascending order, the first, the first with other settings than it, the first unscoped and the first unconditional.
type grantClass struct{ first, firstDiff, unscoped, cover *RoleMapping }

func (c *grantClass) add(p *RoleMapping) {
	switch {
	case c.first == nil:
		c.first = p
	case c.firstDiff == nil && !sameRoleSettings(c.first, p):
		c.firstDiff = p
	}
	if c.unscoped == nil && p.SessionPolicy == "" && p.SessionPolicyFile == "" {
		c.unscoped = p
	}
	if c.cover == nil && p.Conditions == nil {
		c.cover = p
	}
}

// differing returns the class's lowest-order grant whose settings differ from m's, or nil.
func (c *grantClass) differing(m *RoleMapping) *RoleMapping {
	if c.first != nil && !sameRoleSettings(c.first, m) {
		return c.first
	}
	return c.firstDiff
}

// grantIndex answers outranker for the grants of one role; patterns are assumed to overlap, a literal is tested against each.
type grantIndex struct {
	pieces, patterns []*RoleMapping
	same, reach      map[sameSubject]*grantClass
}

// sameSubject is an exact literal, or a pattern's text: grants with equal keys match the same subjects.
type sameSubject struct {
	literal bool
	key     string
}

func sameSubjectOf(p *RoleMapping) sameSubject {
	if p.subjectClass == subjectExact {
		return sameSubject{true, p.subjectKey}
	}
	return sameSubject{false, p.resolvedSubject}
}

// newGrantIndex indexes pieces, which ascend by order.
func newGrantIndex(pieces []*RoleMapping) grantIndex {
	g := grantIndex{pieces: pieces, same: make(map[sameSubject]*grantClass), reach: make(map[sameSubject]*grantClass)}
	for _, p := range pieces {
		if p.subjectClass != subjectExact {
			g.patterns = append(g.patterns, p)
		}
		c := g.same[sameSubjectOf(p)]
		if c == nil {
			c = &grantClass{}
			g.same[sameSubjectOf(p)] = c
		}
		c.add(p)
	}
	return g
}

// outranker returns the lowest-order grant pick selects that can win a subject m matches; nil if none.
func (g grantIndex) outranker(m *RoleMapping, pick func(*grantClass) *RoleMapping) *RoleMapping {
	same := g.same[sameSubjectOf(m)]
	w := pick(g.reachOf(m))
	if m.subjectClass == subjectExact {
		if s := pick(same); w == nil || (s != nil && s.order < w.order) {
			w = s
		}
	}
	// An unconditional grant of m's exact subject, or a matching pattern for a literal m, wins every subject m matches.
	limit := m.order
	if same.cover != nil {
		limit = min(limit, same.cover.order+1)
	}
	if rc := g.reachOf(m).cover; m.subjectClass == subjectExact && rc != nil {
		limit = min(limit, rc.order+1)
	}
	if w != nil && w.order < limit {
		return w
	}
	return nil
}

// reachOf returns the grants that can match a subject m matches, other than m's own literal; built once per subject.
func (g grantIndex) reachOf(m *RoleMapping) *grantClass {
	k := sameSubjectOf(m)
	if c := g.reach[k]; c != nil {
		return c
	}
	c := &grantClass{}
	if m.subjectClass == subjectExact {
		for _, p := range g.patterns {
			if p.compiledPattern.MatchString(m.subjectKey) {
				c.add(p)
			}
		}
	} else {
		for _, p := range g.pieces {
			if p.subjectClass != subjectExact || m.compiledPattern.MatchString(p.subjectKey) {
				c.add(p)
			}
		}
	}
	g.reach[k] = c
	return c
}

// sameRoleSettings reports whether a and b scope an assumed role identically.
func sameRoleSettings(a, b *RoleMapping) bool {
	return a.SessionPolicy == b.SessionPolicy && a.SessionPolicyFile == b.SessionPolicyFile &&
		a.RoleSessionName == b.RoleSessionName && a.AllowSessionName == b.AllowSessionName &&
		a.MaxSessionDuration == b.MaxSessionDuration && a.SessionDuration == b.SessionDuration &&
		a.IDPToken == b.IDPToken && maps.Equal(a.SessionTags, b.SessionTags)
}

// TagAuthOn reports whether tag-based authorization is enabled.
func (c *Config) TagAuthOn() bool {
	return c.TagAuth != nil && c.TagAuth.Enabled
}

// TagAuthMayGrant reports whether tag-auth is on and no mapping names or pattern-covers role; a mapped role is explicit-only.
func (c *Config) TagAuthMayGrant(role string) bool {
	r, _ := ParseRoleARN(role)
	return c.TagAuthMayGrantRef(r)
}

// TagAuthMayGrantRef is TagAuthMayGrant for an already parsed role.
func (c *Config) TagAuthMayGrantRef(role RoleRef) bool {
	if !c.TagAuthOn() || c.mappedRoles == nil {
		return false
	}
	if !role.valid {
		return false
	}
	if _, mapped := c.mappedRoles[role.ref.mappedKey()]; mapped {
		return false
	}
	if c.tagPatterns == nil {
		return true
	}
	return !c.tagPatterns.find(role.ref, func(p *rolePattern) bool { return p.coversName(role.ref) })
}

// mappedRoleKey ignores path and partition: tag lookup reads a role by account and case-insensitive name alone.
func mappedRoleKey(role string) string {
	if ref, ok := parseRoleRef(role); ok {
		return ref.mappedKey()
	}
	account, name, err := utils.ParseRoleARN(role)
	if err != nil {
		return strings.ToLower(role)
	}
	return account + "/" + strings.ToLower(name)
}

// roleIdentityKey names one IAM role however its ARN is spelled: partition, account and case-insensitive name.
func roleIdentityKey(role string) string {
	if ref, ok := parseRoleRef(role); ok {
		return ref.identityKey()
	}
	partition, _, _ := strings.Cut(strings.TrimPrefix(role, "arn:"), ":")
	return partition + ":" + mappedRoleKey(role)
}

// issuerTagPrefixes indexes per-issuer tag_prefix overrides; absent issuers use the global prefix.
func issuerTagPrefixes(issuers []IssuerConfig) map[string]string {
	var m map[string]string
	for i := range issuers {
		if issuers[i].TagPrefix == "" {
			continue
		}
		if m == nil {
			m = make(map[string]string, len(issuers))
		}
		m[issuers[i].Issuer] = issuers[i].TagPrefix
	}
	return m
}

// issuerConfig returns the configured spec for issuer, or nil when the issuer
// is not configured at all (distinct from configured-but-empty).
func (c *Config) issuerConfig(issuer string) *IssuerConfig {
	for i := range c.Issuers {
		if c.Issuers[i].Issuer == issuer {
			return &c.Issuers[i]
		}
	}
	return nil
}

// IssuerSessionTags returns issuer's session_tags spec (STS key -> claim name), or nil.
func (c *Config) IssuerSessionTags(issuer string) map[string]string {
	if iss := c.issuerConfig(issuer); iss != nil {
		return iss.SessionTags
	}
	return nil
}

// EffectiveSessionTags is the issuer's session_tags spec plus the authorizing mapping's additive extras.
// Read-only; tag-auth roles get the issuer spec alone, an unconfigured issuer nothing.
func (c *Config) EffectiveSessionTags(issuer string, d Decision) map[string]string {
	iss := c.issuerConfig(issuer)
	if iss == nil {
		return nil
	}
	if m := d.authorizing; m != nil && m.Issuer == issuer && m.effectiveTags != nil {
		return m.effectiveTags
	}
	return iss.SessionTags
}

// FindSessionPolicy returns the session policy from the mapping that authorized role, or (nil, nil).
func (c *Config) FindSessionPolicy(issuer, subject, role string, claims map[string]any) (*string, *string) {
	return c.Authorize(issuer, subject, role, claims).SessionPolicy()
}

// FindRoleSessionName returns the authorizing mapping's session name override, or "".
func (c *Config) FindRoleSessionName(issuer, subject, role string, claims map[string]any) string {
	return c.Authorize(issuer, subject, role, claims).RoleSessionName()
}

// AuthorizeRoles returns the literal roles of every issuer-bound mapping whose subject and conditions match; false if none does.
func (c *Config) AuthorizeRoles(issuer, subject string, claims map[string]any) (bool, []string) {
	d := c.Authorize(issuer, subject, "", claims)
	return d.Matched, d.Roles
}

// Decision is one authorization pass's result.
type Decision struct {
	Matched      bool     // some mapping matched subject AND its conditions
	Roles        []string // union of literal roles granted by every matched mapping; patterns are in RolePatterns
	RolePatterns []string // union of role_pattern grants of every matched mapping
	// Lowest-order matched mapping granting the requested role; nil when no
	// role was requested or none granted it.
	authorizing *RoleMapping
}

// Allows reports whether a matched mapping granted the requested role.
func (d Decision) Allows() bool {
	return d.authorizing != nil
}

// SessionPolicy returns the (inline, file) session policy from the mapping
// that authorized the role; (nil, nil) when no mapping did.
func (d Decision) SessionPolicy() (*string, *string) {
	if d.authorizing == nil {
		return nil, nil
	}
	if d.authorizing.SessionPolicyFile != "" {
		return nil, &d.authorizing.SessionPolicyFile
	}
	if d.authorizing.SessionPolicy != "" {
		return &d.authorizing.SessionPolicy, nil
	}
	return nil, nil
}

// IDPTokenAllowed reports whether the authorizing mapping sets idp_token or a ceiling over 1h.
func (d Decision) IDPTokenAllowed() bool {
	return d.authorizing != nil && (d.authorizing.IDPToken || d.authorizing.MaxSessionDuration > IdPDefaultMaxSessionDuration)
}

// MaxSessionDuration is the authorizing mapping's session ceiling, 1h when unset or nothing authorized.
func (d Decision) MaxSessionDuration() time.Duration {
	if d.authorizing == nil || d.authorizing.MaxSessionDuration == 0 {
		return IdPDefaultMaxSessionDuration
	}
	return d.authorizing.MaxSessionDuration
}

// SessionDuration is the authorizing mapping's configured default session length; 0 when unset or nothing authorized.
func (d Decision) SessionDuration() time.Duration {
	if d.authorizing == nil {
		return 0
	}
	return d.authorizing.SessionDuration
}

// RoleSessionName returns the authorizing mapping's session-name override, or
// "" to use the global RoleSessionName.
func (d Decision) RoleSessionName() string {
	if d.authorizing == nil {
		return ""
	}
	return d.authorizing.RoleSessionName
}

// SessionNameAllowed reports whether the authorizing mapping lets the caller choose the session name.
func (d Decision) SessionNameAllowed() bool {
	return d.authorizing != nil && d.authorizing.AllowSessionName
}

// Authorize evaluates issuer's mappings against subject and claims; role "" returns only the union.
func (c *Config) Authorize(issuer, subject, role string, claims map[string]any) Decision {
	r := RoleRef{arn: role}
	if c.tagPatterns != nil {
		r, _ = ParseRoleARN(role)
	}
	return c.AuthorizeRef(issuer, subject, r, claims)
}

// AuthorizeRef is Authorize for an already parsed role.
func (c *Config) AuthorizeRef(issuer, subject string, r RoleRef, claims map[string]any) Decision {
	d := Decision{Roles: make([]string, 0, max(c.estimatedRolesPerMapping, 4))}

	idx, ok := c.index[issuer]
	if !ok {
		return d
	}

	role, ref, refOK := r.arn, r.ref, r.valid
	var roleKey string
	if refOK && c.tagPatterns != nil {
		roleKey = ref.identityKey()
	}
	var exact, folded *RoleMapping
	byPattern := false
	res := newClaimResolver(claims)
	var seenPatterns map[string]struct{}
	take := func(mapping *RoleMapping) {
		if !res.satisfies(mapping.Conditions) {
			return
		}
		d.Matched = true
		d.Roles = append(d.Roles, mapping.grantedRoles...)
		for _, p := range mapping.rolePatterns {
			if seenPatterns == nil {
				seenPatterns = make(map[string]struct{})
			}
			l := p.logLabel()
			if _, dup := seenPatterns[l]; !dup {
				seenPatterns[l] = struct{}{}
				d.RolePatterns = append(d.RolePatterns, l)
			}
		}

		if role == "" {
			return
		}
		pat := refOK && anyPatternMatches(mapping.rolePatterns, ref)
		byPattern = byPattern || pat
		if (pat || slices.Contains(mapping.grantedRoles, role)) && (exact == nil || mapping.order < exact.order) {
			exact = mapping
		}
		if _, ok := mapping.grantedKeys[roleKey]; (pat || ok) && (folded == nil || mapping.order < folded.order) {
			folded = mapping
		}
	}

	for _, mapping := range idx.exact[subject] {
		take(mapping)
	}
	for _, mapping := range idx.byOwner[ownerOf(subject)] {
		if mapping.compiledPattern != nil && mapping.compiledPattern.MatchString(subject) {
			take(mapping)
		}
	}
	for _, mapping := range idx.any {
		if mapping.compiledPattern != nil && mapping.compiledPattern.MatchString(subject) {
			take(mapping)
		}
	}

	d.authorizing = exact
	if byPattern && (exact == nil || !slices.Contains(exact.grantedRoles, role)) {
		d.authorizing = folded
	}
	return d
}

func checkJWTMode(mode string) error {
	if !slices.Contains([]string{"self", "apigw", "alb"}, mode) {
		return fmt.Errorf("jwt_validation.mode must be one of 'self', 'apigw', 'alb'; got %q", mode)
	}
	return nil
}

// warnSpokeSettings flags cross_account spoke settings STS would refuse or clamp on every spoke assume.
func warnSpokeSettings(ca *CrossAccount) {
	warn := func(field, msg string) {
		logevent.Warn(context.Background(), nil, logevent.ConfigWarning, msg,
			slog.String("warning", "cross_account_spoke_invalid"), slog.String("field", field))
	}
	if _, ok := parseRoleRef("arn:aws:iam::000000000000:role/" + ca.SpokeRoleName); !ok {
		warn("spoke_role_name", "cross_account.spoke_role_name is not a valid IAM role name; every spoke assume will fail")
	}
	if ca.ExternalID != "" && (len(ca.ExternalID) > 1224 || !externalIDPattern.MatchString(ca.ExternalID)) {
		warn("external_id", "cross_account.external_id is not 2-1224 characters of [\\w+=,.@:/-]; every spoke assume will fail")
	}
	if secs := ca.SpokeSessionDuration.Seconds(); secs < utils.MinSTSSessionSecs || secs > utils.RoleChainingMaxSecs {
		warn("spoke_session_duration", "cross_account.spoke_session_duration is outside 15m-1h and is clamped on every spoke assume")
	}
}
