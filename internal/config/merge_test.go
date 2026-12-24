package config

// MergeBytes: the remote-overlay path. Only keys present in the overlay are
// written, an env var still outranks what S3 says, and a null-valued key
// leaves the base value alone.

import (
	"fmt"
	"os"
	"reflect"
	"sort"
	"sync"
	"testing"
	"time"

	"github.com/spf13/viper"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMergeBytes_EnvVarWinsOverS3Value(t *testing.T) {
	t.Setenv("AOW_ROLE_SESSION_NAME", "env-session")
	t.Setenv("AOW_LOG_BUCKET", "env-log-bucket")

	c := &Config{
		Issuers:         singleIssuer("https://token.actions.githubusercontent.com", "sts.amazonaws.com"),
		RoleSessionName: "base-session",
		Cache:           &Cache{Type: "memory", TTL: 3600000000000},
	}
	require.NoError(t, c.Validate())

	// S3 payload tries to override both fields.
	yaml := []byte(`
role_session_name: s3-session
log_bucket: s3-log-bucket
`)
	require.NoError(t, c.MergeBytes(yaml, "yaml"))

	// Env vars must win over S3 values.
	assert.Equal(t, "env-session", c.RoleSessionName, "AOW_ROLE_SESSION_NAME must take precedence over S3 value")
	assert.Equal(t, "env-log-bucket", c.LogBucket, "AOW_LOG_BUCKET must take precedence over S3 value")
}

func TestMergeBytes_S3ValueAppliedWhenNoEnvOverride(t *testing.T) {
	c := &Config{
		Issuers:         singleIssuer("https://token.actions.githubusercontent.com", "sts.amazonaws.com"),
		RoleSessionName: "base-session",
		Cache:           &Cache{Type: "memory", TTL: 3600000000000},
	}
	require.NoError(t, c.Validate())

	yaml := []byte(`role_session_name: s3-session`)
	require.NoError(t, c.MergeBytes(yaml, "yaml"))

	assert.Equal(t, "s3-session", c.RoleSessionName, "S3 value should apply when no env var is set")
}

func TestMergeBytes_EnvTagAuthDefaultOrgWinsOverS3(t *testing.T) {
	t.Setenv("AOW_TAG_AUTH_DEFAULT_ORG", "env-org")

	c := &Config{
		Issuers:         singleIssuer("https://token.actions.githubusercontent.com", "sts.amazonaws.com"),
		RoleSessionName: "base-session",
		Cache:           &Cache{Type: "memory", TTL: 5 * time.Minute},
		TagAuth:         &TagAuth{Enabled: true, TagPrefix: "aow/", DefaultOrg: "base-org"},
	}
	require.NoError(t, c.Validate())

	// S3 payload tries to override default_org; the env var must win.
	require.NoError(t, c.MergeBytes([]byte("tag_auth:\n  default_org: s3-org\n"), "yaml"))

	assert.Equal(t, "env-org", c.TagAuth.DefaultOrg, "AOW_TAG_AUTH_DEFAULT_ORG must take precedence over S3 value")
}

func TestMergeBytes_EnvCacheTTLWinsOverS3(t *testing.T) {
	t.Setenv("AOW_CACHE_TTL", "10m")

	c := &Config{
		Issuers:         singleIssuer("https://token.actions.githubusercontent.com", "sts.amazonaws.com"),
		RoleSessionName: "base-session",
		Cache:           &Cache{Type: "memory", TTL: 5 * time.Minute},
	}
	require.NoError(t, c.Validate())

	yamlData := []byte("cache:\n  ttl: 5m\n")
	require.NoError(t, c.MergeBytes(yamlData, "yaml"))

	assert.Equal(t, 10*time.Minute, c.Cache.TTL, "AOW_CACHE_TTL must take precedence over S3 value")
}

// baseConfigForEnv returns a minimal validated config with audit_required on,
// matching the 2.4.0 default.
func baseConfigForEnv(t *testing.T) *Config {
	t.Helper()
	c := &Config{
		Issuers:         singleIssuer("https://token.actions.githubusercontent.com", "sts.amazonaws.com"),
		RoleSessionName: "base-session",
		Cache:           &Cache{Type: "memory", TTL: 5 * time.Minute},
		LogToS3:         true,
		LogBucket:       "audit-bucket",
		AuditRequired:   true,
	}
	require.NoError(t, c.Validate())
	return c
}

// TestMergeBytes_BoolEnvAcceptsEveryParseBoolForm pins the fix for the parser
// divergence: boot used viper's cast.ToBool (== strconv.ParseBool) while the
// reload path used a hand-rolled truthy check that recognized only
// "true"/"1"/"True"/"TRUE". AOW_AUDIT_REQUIRED=t was therefore true at boot and
// silently false after the first remote-config refresh, downgrading the
// fail-closed audit contract with nothing in the logs.
func TestMergeBytes_BoolEnvAcceptsEveryParseBoolForm(t *testing.T) {
	for _, v := range []string{"t", "T", "TRUE", "True", "true", "1"} {
		t.Run("true/"+v, func(t *testing.T) {
			t.Setenv("AOW_AUDIT_REQUIRED", v)
			c := baseConfigForEnv(t)

			require.NoError(t, c.MergeBytes([]byte("audit_required: false\n"), "yaml"))

			assert.True(t, c.AuditRequired, "AOW_AUDIT_REQUIRED=%q must stay true across a refresh", v)
			assert.True(t, c.AuditEnforced(), "enforcement must survive the refresh")
		})
	}

	for _, v := range []string{"f", "F", "FALSE", "False", "false", "0"} {
		t.Run("false/"+v, func(t *testing.T) {
			t.Setenv("AOW_AUDIT_REQUIRED", v)
			c := baseConfigForEnv(t)

			require.NoError(t, c.MergeBytes([]byte("audit_required: true\n"), "yaml"))

			assert.False(t, c.AuditRequired, "AOW_AUDIT_REQUIRED=%q must turn enforcement off", v)
		})
	}
}

// TestMergeBytes_UnparseableBoolEnvKeepsCurrentValue: a typo must not quietly
// disable a security control. The old truthy check mapped every unrecognized
// value to false; the shared parser warns and leaves the value alone.
func TestMergeBytes_UnparseableBoolEnvKeepsCurrentValue(t *testing.T) {
	t.Setenv("AOW_AUDIT_REQUIRED", "yes")
	c := baseConfigForEnv(t)

	require.NoError(t, c.MergeBytes([]byte("log_bucket: other-bucket\n"), "yaml"))

	assert.True(t, c.AuditRequired, "an unparseable AOW_AUDIT_REQUIRED must not silently disable audit enforcement")
}

// TestMergeBytes_BoolEnvFormsAppliedToEveryBoolKey covers the remaining boolean
// knobs so the fix cannot regress on one binding while the audit one keeps
// passing.
func TestMergeBytes_BoolEnvFormsAppliedToEveryBoolKey(t *testing.T) {
	t.Setenv("AOW_LOG_CLAIM_VALUES", "f")
	t.Setenv("AOW_ALLOW_INSECURE_ISSUERS", "t")
	t.Setenv("AOW_SESSION_TAGS_TRANSITIVE", "t")
	t.Setenv("AOW_CACHE_S3_CLEANUP", "t")
	t.Setenv("AOW_TAG_AUTH_ENABLED", "t")
	t.Setenv("AOW_CROSS_ACCOUNT_ENABLED", "t")

	c := baseConfigForEnv(t)
	c.LogClaimValues = true
	c.TagAuth = &TagAuth{TagPrefix: "aow/"}

	require.NoError(t, c.MergeBytes([]byte("log_bucket: audit-bucket\n"), "yaml"))

	assert.False(t, c.LogClaimValues, "AOW_LOG_CLAIM_VALUES=f")
	assert.True(t, c.AllowInsecureIssuers, "AOW_ALLOW_INSECURE_ISSUERS=t")
	assert.True(t, c.SessionTagsTransitive, "AOW_SESSION_TAGS_TRANSITIVE=t")
	assert.True(t, c.Cache.S3Cleanup, "AOW_CACHE_S3_CLEANUP=t")
	require.NotNil(t, c.TagAuth)
	assert.True(t, c.TagAuth.Enabled, "AOW_TAG_AUTH_ENABLED=t")
	require.NotNil(t, c.CrossAccount)
	assert.True(t, c.CrossAccount.Enabled, "AOW_CROSS_ACCOUNT_ENABLED=t")
}

// TestMergeBytesNullKeysDoNotClobberBase pins the blast radius of DecodeNil.
//
// decoderOptions sets DecodeNil so the decode hooks see a key written with no
// value — the only way to tell `conditions:` (a gate that gates nothing) from
// an omitted key. The flag is global to the decoder, so what matters as much
// as what it enables is what it must NOT change: a remote overlay (MergeBytes,
// the S3 config path) that writes an unrelated key as null still leaves the
// base value alone. A generator that emits explicit nulls for unset keys would
// otherwise silently disarm audit enforcement on the next reload.
//
// The reason it holds is one level below this package: viper's AllSettings()
// — what Unmarshal decodes — drops a null-valued TOP-LEVEL key entirely
// (AllKeys() still reports it, which is why MergeBytes uses AllKeys for the
// issuers check). Nulls nested inside a non-null value, such as a mapping's
// `conditions:`, are carried through as raw data and do reach the hooks. So
// this is a characterization test: it fails if that boundary moves — e.g. if
// MergeBytes ever decodes the raw parsed map instead of AllSettings — not if
// DecodeNil is toggled.
func TestMergeBytesNullKeysDoNotClobberBase(t *testing.T) {
	base := func(t *testing.T) *Config {
		t.Helper()
		c := &Config{}
		require.NoError(t, c.MergeBytes([]byte(`
role_session_name: "aow"
audit_required: true
log_to_s3: true
log_bucket: "audit-bucket"
cache:
  type: "memory"
  ttl: "1h"
issuers:
  - issuer: "https://token.actions.githubusercontent.com"
    provider: github
    audiences: ["sts.amazonaws.com"]
`), "yaml"))
		return c
	}

	t.Run("null bool keeps the declared audit intent", func(t *testing.T) {
		c := base(t)
		require.NoError(t, c.MergeBytes([]byte("audit_required: null\n"), "yaml"))
		require.True(t, c.AuditRequired)
		require.True(t, c.AuditEnforced())
	})

	t.Run("null string keeps the audit bucket", func(t *testing.T) {
		c := base(t)
		require.NoError(t, c.MergeBytes([]byte("log_bucket: null\n"), "yaml"))
		require.Equal(t, "audit-bucket", c.LogBucket)
		require.True(t, c.AuditEnforced())
	})

	t.Run("null struct pointer keeps the cache config", func(t *testing.T) {
		c := base(t)
		require.NoError(t, c.MergeBytes([]byte("cache: null\n"), "yaml"))
		require.NotNil(t, c.Cache)
		require.Equal(t, "memory", c.Cache.Type)
	})

	t.Run("null duration keeps the leeway default", func(t *testing.T) {
		c := base(t)
		require.NoError(t, c.MergeBytes([]byte("jwt_leeway: null\n"), "yaml"))
		require.Equal(t, defaultJWTLeeway, c.LeewayOrDefault())
	})
}

// TestMergeBytesExplicitNullIssuersRejectsSeed pins the other half of the
// same "issuers declared ⇒ replace the seed" invariant: v.InConfig("issuers")
// returns false for an explicitly null value (viper can't tell "absent" from
// "present but nil" apart), so "issuers: null" used to fall through to the
// additive merge, keep the zero-config GitHub seed, and boot open trusting
// GitHub Actions tokens. It must now be treated as declared, same as any
// other value, and rejected by Validate()'s zero-issuers check.
func TestMergeBytesExplicitNullIssuersRejectsSeed(t *testing.T) {
	viper.Reset()
	once = sync.Once{}

	origName := os.Getenv("CONFIG_NAME")
	defer func() {
		if origName == "" {
			_ = os.Unsetenv("CONFIG_NAME")
		} else {
			_ = os.Setenv("CONFIG_NAME", origName)
		}
	}()
	t.Setenv("CONFIG_NAME", "nonexistent-config-file")

	c := &Config{}
	require.NoError(t, c.LoadConfig())
	require.Len(t, c.Issuers, 1) // the GitHub seed, the trap this test pins.

	err := c.MergeBytes([]byte("issuers: null\n"), "yaml")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "at least one issuer is required")
}

// TestFindRoleSessionName_ComesFromAuthorizingMapping pins that the session
// name travels with the grant, exactly as the session policy does. A broad
// mapping declared first must not shadow the narrow mapping that granted the
// role — that is the bug FindSessionPolicy's doc comment describes.

// An overlay declaring a shorter subject list must replace it outright: an
// index merge would leave the base's extra subjects authorized (the 3.0.2 bug
// class, now reachable per-element rather than per-entry).
func TestMergeBytesSubjectListReplacesRatherThanIndexMerges(t *testing.T) {
	c := &Config{}
	require.NoError(t, c.MergeBytes([]byte(`
role_session_name: "aow"
issuers:
  - issuer: "https://token.actions.githubusercontent.com"
    provider: github
    audiences: ["sts.amazonaws.com"]
role_mappings:
  - subject: ["myorg/a", "myorg/b", "myorg/c"]
    roles: ["arn:aws:iam::111111111111:role/Role"]
`), "yaml"))

	require.NoError(t, c.MergeBytes([]byte(`
role_mappings:
  - subject: ["myorg/a"]
    roles: ["arn:aws:iam::111111111111:role/Role"]
`), "yaml"))

	assert.Equal(t, Patterns{"myorg/a"}, c.RoleMappings[0].Subject)

	const iss = "https://token.actions.githubusercontent.com"
	ok, _ := c.AuthorizeRoles(iss, "myorg/a", nil)
	assert.True(t, ok, "the overlay's subject must still authorize")
	for _, dropped := range []string{"myorg/b", "myorg/c"} {
		ok, _ := c.AuthorizeRoles(iss, dropped, nil)
		assert.False(t, ok, "%s was dropped by the overlay and must not authorize", dropped)
	}
}

func TestMergeBytesDeclaredSlicesReplaceRatherThanIndexMerge(t *testing.T) {
	base := func(t *testing.T) *Config {
		t.Helper()
		c := &Config{}
		require.NoError(t, c.MergeBytes([]byte(`
role_session_name: "aow"
issuers:
  - issuer: "https://token.actions.githubusercontent.com"
    provider: github
    audiences: ["sts.amazonaws.com"]
role_mappings:
  - subject: "myorg/admin-repo"
    roles: ["arn:aws:iam::111111111111:role/AdminRole"]
    conditions:
      ref: "refs/heads/main"
  - subject: "myorg/other-repo"
    roles: ["arn:aws:iam::111111111111:role/OtherRole"]
role_groups:
  - subjects: ["myorg/grouped-repo"]
    defaults:
      roles: ["arn:aws:iam::111111111111:role/GroupRole"]
      conditions:
        ref: "refs/heads/main"
`), "yaml"))
		return c
	}

	const (
		issuer    = "https://token.actions.githubusercontent.com"
		adminRole = "arn:aws:iam::111111111111:role/AdminRole"
		groupRole = "arn:aws:iam::111111111111:role/GroupRole"
	)

	t.Run("a replacement entry inherits neither roles nor conditions from the entry it displaces", func(t *testing.T) {
		c := base(t)
		err := c.MergeBytes([]byte(`{"role_mappings":[{"subject":"myorg/lowpriv-repo","roles":["arn:aws:iam::111111111111:role/LowPrivRole"]}]}`), "json")
		require.NoError(t, err)
		require.Len(t, c.RoleMappings, 1)

		matched, roles := c.AuthorizeRoles(issuer, "myorg/lowpriv-repo", map[string]any{})
		require.True(t, matched)
		assert.NotContains(t, roles, adminRole)
		assert.Equal(t, []string{"arn:aws:iam::111111111111:role/LowPrivRole"}, roles)

		matched, _ = c.AuthorizeRoles(issuer, "myorg/admin-repo", map[string]any{})
		assert.False(t, matched, "the replaced mapping must be gone")
	})

	t.Run("role_mappings entry without conditions inherits none", func(t *testing.T) {
		c := base(t)
		require.NoError(t, c.MergeBytes([]byte(`{"role_mappings":[{"subject":"myorg/admin-repo","roles":["`+adminRole+`"]}]}`), "json"))
		require.Len(t, c.RoleMappings, 1)
		assert.Nil(t, c.RoleMappings[0].Conditions)
	})

	t.Run("role_mappings entry omitting roles is rejected, not inherited", func(t *testing.T) {
		c := base(t)
		err := c.MergeBytes([]byte(`{"role_mappings":[{"subject":"myorg/lowpriv-repo"}]}`), "json")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "subject and roles are required")
	})

	t.Run("role_groups entry omitting roles is rejected, not inherited", func(t *testing.T) {
		c := base(t)
		err := c.MergeBytes([]byte(`{"role_groups":[{"subjects":["myorg/new-repo"]}]}`), "json")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "defaults.roles is required")
	})

	t.Run("role_groups invalid role entry error names defaults.roles", func(t *testing.T) {
		c := base(t)
		err := c.MergeBytes([]byte(`{"role_groups":[{"subjects":["myorg/new-repo"],"defaults":{"roles":["not-an-arn"]}}]}`), "json")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "role_groups[0]: defaults.roles[0]:")
	})

	t.Run("role_groups entry replaces the base group", func(t *testing.T) {
		c := base(t)
		require.NoError(t, c.MergeBytes([]byte(`{"role_groups":[{"subjects":["myorg/new-repo"],"defaults":{"roles":["arn:aws:iam::111111111111:role/NewRole"]}}]}`), "json"))
		require.Len(t, c.RoleGroups, 1)
		assert.Nil(t, c.RoleGroups[0].Defaults.Conditions, "the replacement group must not inherit the base group's conditions")

		matched, roles := c.AuthorizeRoles(issuer, "myorg/new-repo", map[string]any{})
		require.True(t, matched)
		assert.NotContains(t, roles, groupRole)

		matched, _ = c.AuthorizeRoles(issuer, "myorg/grouped-repo", map[string]any{})
		assert.False(t, matched, "the replaced group must be gone")
	})

	t.Run("explicit null role_mappings clears the literal mappings only", func(t *testing.T) {
		c := base(t)
		require.NoError(t, c.MergeBytes([]byte("role_mappings: null\n"), "yaml"))
		assert.Empty(t, c.RoleMappings)

		matched, _ := c.AuthorizeRoles(issuer, "myorg/admin-repo", map[string]any{"ref": "refs/heads/main"})
		assert.False(t, matched)

		matched, roles := c.AuthorizeRoles(issuer, "myorg/grouped-repo", map[string]any{"ref": "refs/heads/main"})
		require.True(t, matched, "role_groups grants survive role_mappings: null; it is not deny-all")
		assert.Equal(t, []string{groupRole}, roles)
	})

	t.Run("explicit null on both mapping keys is deny-all", func(t *testing.T) {
		c := base(t)
		require.NoError(t, c.MergeBytes([]byte("role_mappings: null\nrole_groups: null\n"), "yaml"))

		matched, _ := c.AuthorizeRoles(issuer, "myorg/admin-repo", map[string]any{"ref": "refs/heads/main"})
		assert.False(t, matched)
		matched, _ = c.AuthorizeRoles(issuer, "myorg/grouped-repo", map[string]any{"ref": "refs/heads/main"})
		assert.False(t, matched)
	})

	t.Run("config_fragment_checksums entry omitting checksum is rejected, not inherited", func(t *testing.T) {
		c := &Config{}
		require.NoError(t, c.MergeBytes([]byte(`
role_session_name: "aow"
issuers:
  - issuer: "`+issuer+`"
    provider: github
    audiences: ["sts.amazonaws.com"]
s3_config_bucket_owner: "123456789012"
config_fragments: ["s3://cfg/a.yaml", "s3://cfg/b.yaml"]
config_fragment_checksums:
  - uri: "s3://cfg/a.yaml"
    checksum: "sha256:aaaa"
`), "yaml"))

		err := c.MergeBytes([]byte(`{"config_fragment_checksums":[{"uri":"s3://cfg/b.yaml"}]}`), "json")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "checksum is required")
	})

	t.Run("a struct key still merges field-wise", func(t *testing.T) {
		c := base(t)
		require.NoError(t, c.MergeBytes([]byte(`
cross_account:
  enabled: true
  allowed_accounts: ["111111111111"]
`), "yaml"))
		require.NoError(t, c.MergeBytes([]byte(`{"cross_account":{"spoke_role_name":"aow-spoke"}}`), "json"))
		require.NotNil(t, c.CrossAccount)
		assert.Equal(t, "aow-spoke", c.CrossAccount.SpokeRoleName, "the overlay's field must apply")
		assert.True(t, c.CrossAccount.Enabled)
		assert.Equal(t, []string{"111111111111"}, c.CrossAccount.AllowedAccounts)
	})

	t.Run("an undeclared slice is left alone", func(t *testing.T) {
		c := base(t)
		require.NoError(t, c.MergeBytes([]byte(`{"log_bucket":"other-bucket"}`), "json"))
		require.Len(t, c.RoleMappings, 2)
		matched, roles := c.AuthorizeRoles(issuer, "myorg/admin-repo", map[string]any{"ref": "refs/heads/main"})
		require.True(t, matched)
		assert.Contains(t, roles, adminRole)
	})
}

func TestMergeBytesMapFormListBehavesAsOneElementList(t *testing.T) {
	const base = `
role_session_name: aow
s3_config_bucket_owner: "123456789012"
config_fragments: ["s3://cfg/a.yaml"]
config_fragment_checksums:
  - {uri: "s3://cfg/a.yaml", checksum: "sha256:aaaa"}
issuers:
  - issuer: "https://a.example"
    provider: generic
    jwks_uri: "https://a.example/jwks"
    audiences: [x]
    claim_mappings: {subject: sub}
    required_claims: [jti]
role_mappings:
  - subject: org/a
    roles: ["arn:aws:iam::111111111111:role/Admin"]
    conditions: {ref: refs/heads/main}
role_groups:
  - subjects: [org/g]
    defaults: {roles: ["arn:aws:iam::111111111111:role/Group"]}
idp:
  enabled: true
  issuer: "https://idp.example.com"
  audience: sts.amazonaws.com
  jwks_uri: "https://cdn.example.com/keys.json"
  signing_keys:
    - kms_key_id: "arn:aws:kms:eu-west-1:111111111111:key/00000000-0000-0000-0000-000000000001"
      algorithm: RS256
      status: active
`
	for _, tt := range []struct {
		name, format, mapForm, listForm string
		wantErr                         bool
	}{
		{"issuer without claim_mappings", "yaml", `issuers: {issuer: "https://b.example", audiences: [x]}`, `issuers: [{issuer: "https://b.example", audiences: [x]}]`, true},
		{"complete issuer", "yaml", `issuers: {issuer: "https://b.example", provider: generic, audiences: [x], claim_mappings: {subject: sub}}`, `issuers: [{issuer: "https://b.example", provider: generic, audiences: [x], claim_mappings: {subject: sub}}]`, false},
		{"empty issuers", "yaml", `issuers: {}`, `issuers: []`, true},
		{"mapping without roles", "yaml", `role_mappings: {subject: org/b}`, `role_mappings: [{subject: org/b}]`, true},
		{"mapping without roles, json", "json", `{"role_mappings":{"subject":"org/b"}}`, `{"role_mappings":[{"subject":"org/b"}]}`, true},
		{"mapping without roles, toml", "toml", "[role_mappings]\nsubject = \"org/b\"\n", "[[role_mappings]]\nsubject = \"org/b\"\n", true},
		{"complete mapping", "yaml", `role_mappings: {subject: org/b, roles: ["arn:aws:iam::111111111111:role/B"]}`, `role_mappings: [{subject: org/b, roles: ["arn:aws:iam::111111111111:role/B"]}]`, false},
		{"empty mappings", "yaml", `role_mappings: {}`, `role_mappings: []`, false},
		{"group without roles", "yaml", `role_groups: {subjects: [org/h]}`, `role_groups: [{subjects: [org/h]}]`, true},
		{"empty groups", "yaml", `role_groups: {}`, `role_groups: []`, false},
		{"pin without uri", "yaml", `config_fragment_checksums: {checksum: "sha256:bbbb"}`, `config_fragment_checksums: [{checksum: "sha256:bbbb"}]`, true},
		{"empty pins", "yaml", `config_fragment_checksums: {}`, `config_fragment_checksums: []`, false},
		{"empty signing keys", "yaml", `idp: {signing_keys: {}}`, `idp: {signing_keys: []}`, true},
		{"signing key without algorithm", "yaml", `idp: {signing_keys: {kms_key_id: "arn:aws:kms:eu-west-1:111111111111:key/00000000-0000-0000-0000-000000000002"}}`, `idp: {signing_keys: [{kms_key_id: "arn:aws:kms:eu-west-1:111111111111:key/00000000-0000-0000-0000-000000000002"}]}`, true},
		{"map-form idp.issuer keeps the custom jwks_uri", "yaml", `idp: {issuer: {}}`, `log_level: info`, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			merge := func(overlay string) (*Config, error) {
				c := &Config{}
				require.NoError(t, c.MergeBytes([]byte(base), "yaml"))
				return c, c.MergeBytes([]byte(overlay), tt.format)
			}
			fromMap, mapErr := merge(tt.mapForm)
			fromList, listErr := merge(tt.listForm)
			if tt.wantErr {
				require.Error(t, listErr)
				require.EqualError(t, mapErr, listErr.Error())
				return
			}
			require.NoError(t, listErr)
			require.NoError(t, mapErr)
			assert.ElementsMatch(t, fromList.Issuers, fromMap.Issuers)
			assert.ElementsMatch(t, fromList.RoleMappings, fromMap.RoleMappings)
			assert.ElementsMatch(t, fromList.RoleGroups, fromMap.RoleGroups)
			assert.ElementsMatch(t, fromList.ConfigFragmentChecksums, fromMap.ConfigFragmentChecksums)
			assert.Equal(t, fromList.IdP, fromMap.IdP)
		})
	}
}

func TestMapFormRoleEntryKeepsEmptyConditions(t *testing.T) {
	const base = `
role_session_name: aow
issuers:
  - {issuer: "https://a.example", provider: generic, audiences: [x], claim_mappings: {subject: sub}}
`
	forms := []struct{ name, mapForm, listForm string }{
		{"mapping", `role_mappings: {subject: org/b, roles: ["arn:aws:iam::111111111111:role/B"], %s}`, `role_mappings: [{subject: org/b, roles: ["arn:aws:iam::111111111111:role/B"], %s}]`},
		{"group", `role_groups: {subjects: [org/b], defaults: {roles: ["arn:aws:iam::111111111111:role/B"], %s}}`, `role_groups: [{subjects: [org/b], defaults: {roles: ["arn:aws:iam::111111111111:role/B"], %s}}]`},
		{"role object", `role_mappings: {subject: org/b, roles: {role: "arn:aws:iam::111111111111:role/B", %s}}`, `role_mappings: [{subject: org/b, roles: [{role: "arn:aws:iam::111111111111:role/B", %s}]}]`},
	}
	for _, tt := range []struct {
		setting string
		wantErr bool
	}{
		{"conditions: ", true},
		{"conditions: {}", true},
		{"conditions: {ref: }", true},
		{"conditions: {ref: {}}", true},
		{"conditions: {claims: {x: }}", true},
		{"conditions: {any_of: }", true},
		{"conditions: {any_of: {ref: }}", true},
		{"conditions: {environment: prod, ref: }", true},
		{"conditions: {ref: refs/heads/main, none_of: {actor: }}", true},
		{"session_policy: {}", true},
		{"conditions: {ref: refs/heads/main}", false},
	} {
		for _, f := range forms {
			t.Run(f.name+"/"+tt.setting, func(t *testing.T) {
				load := func(form string) ([]RoleMapping, *FragmentConfig, error, error) {
					doc := []byte(fmt.Sprintf(form, tt.setting))
					c := &Config{}
					require.NoError(t, c.MergeBytes([]byte(base), "yaml"))
					err := c.MergeBytes(doc, "yaml")
					frag, ferr := parseFragment(doc, "yaml", "f")
					return c.RoleMappings, frag, err, ferr
				}
				mapped, mapFrag, mapErr, mapFragErr := load(f.mapForm)
				listed, listFrag, listErr, listFragErr := load(f.listForm)
				assert.Equal(t, listFrag, mapFrag)
				assert.Equal(t, fmt.Sprint(listFragErr), fmt.Sprint(mapFragErr))
				if tt.wantErr {
					require.Error(t, listErr)
					require.EqualError(t, mapErr, listErr.Error())
					return
				}
				require.NoError(t, listErr)
				require.NoError(t, mapErr)
				assert.Equal(t, listed, mapped)
			})
		}
	}
}

func TestClearOnDeclareCoversEverySliceOfStructField(t *testing.T) {
	var want []string
	rt := reflect.TypeFor[Config]()
	for f := range rt.Fields() {
		key := f.Tag.Get("mapstructure")
		if key == "" || key == "-" {
			continue
		}
		ft := f.Type
		if ft.Kind() == reflect.Pointer {
			ft = ft.Elem()
		}
		if ft.Kind() != reflect.Slice {
			continue
		}
		et := ft.Elem()
		if et.Kind() == reflect.Pointer {
			et = et.Elem()
		}
		if et.Kind() == reflect.Struct {
			want = append(want, key)
		}
	}

	// nested under the idp pointer, invisible to the top-level reflection
	want = append(want, "idp.issuer", "idp.paths.jwks", "idp.signing_keys")

	got := make([]string, 0, len(clearOnDeclare))
	for key := range clearOnDeclare {
		got = append(got, key)
	}
	sort.Strings(want)
	sort.Strings(got)

	assert.Equal(t, want, got,
		"every slice-of-struct field must be cleared before decoding, or an overlay entry inherits the displaced entry's fields")
}

func TestMergeBytesLeavesConfigUntouchedWhenValidationFails(t *testing.T) {
	const (
		issuer    = "https://token.actions.githubusercontent.com"
		adminRole = "arn:aws:iam::111111111111:role/AdminRole"
	)
	c := &Config{}
	require.NoError(t, c.MergeBytes([]byte(`
role_session_name: "aow"
issuers:
  - issuer: "`+issuer+`"
    provider: github
    audiences: ["sts.amazonaws.com"]
role_mappings:
  - subject: "myorg/admin-repo"
    roles: ["`+adminRole+`"]
    conditions:
      ref: "refs/heads/main"
`), "yaml"))

	err := c.MergeBytes([]byte(`{"role_mappings":[{"subject":"myorg/attacker-repo"}]}`), "json")
	require.Error(t, err)

	require.Len(t, c.RoleMappings, 1)
	assert.Equal(t, Patterns{"myorg/admin-repo"}, c.RoleMappings[0].Subject, "a rejected overlay must not land in the served config")

	matched, roles := c.AuthorizeRoles(issuer, "myorg/admin-repo", map[string]any{"ref": "refs/heads/main"})
	require.True(t, matched, "the last-known-good grants must keep serving")
	assert.Equal(t, []string{adminRole}, roles)

	matched, _ = c.AuthorizeRoles(issuer, "myorg/attacker-repo", map[string]any{})
	assert.False(t, matched)
}

func TestMergeBytesFragmentChecksumsReplaceWholesale(t *testing.T) {
	const issuer = "https://token.actions.githubusercontent.com"
	c := &Config{}
	require.NoError(t, c.MergeBytes([]byte(`
role_session_name: "aow"
issuers:
  - issuer: "`+issuer+`"
    provider: github
    audiences: ["sts.amazonaws.com"]
s3_config_bucket_owner: "123456789012"
config_fragments: ["s3://cfg/a.yaml", "s3://cfg/b.yaml"]
config_fragment_checksums:
  - uri: "s3://cfg/a.yaml"
    checksum: "sha256:aaaa"
  - uri: "s3://cfg/b.yaml"
    checksum: "sha256:bbbb"
`), "yaml"))

	require.NoError(t, c.MergeBytes([]byte(`{"config_fragment_checksums":[{"uri":"s3://cfg/b.yaml","checksum":"sha256:cccc"}]}`), "json"))

	_, pinned := c.fragmentChecksum("s3://cfg/a.yaml")
	assert.False(t, pinned, "an overlay that restates one pin drops the others; docs must say so")
	sum, pinned := c.fragmentChecksum("s3://cfg/b.yaml")
	require.True(t, pinned)
	assert.Equal(t, "sha256:cccc", sum)
}

func TestLostFragmentPins(t *testing.T) {
	prev := &Config{
		ConfigFragments:         []string{"s3://cfg/a.yaml", "s3://cfg/b.yaml"},
		ConfigFragmentChecksums: []FragmentChecksum{{URI: "s3://cfg/a.yaml", Checksum: "sha256:aaaa"}, {URI: "s3://cfg/b.yaml", Checksum: "sha256:bbbb"}},
	}

	t.Run("a dropped pin on a still-listed fragment", func(t *testing.T) {
		next := &Config{
			ConfigFragments:         prev.ConfigFragments,
			ConfigFragmentChecksums: []FragmentChecksum{{URI: "s3://cfg/b.yaml", Checksum: "sha256:bbbb"}},
		}
		assert.Equal(t, []string{"s3://cfg/a.yaml"}, lostFragmentPins(prev, next))
	})

	t.Run("a dropped pin on a dropped fragment is not a loss", func(t *testing.T) {
		next := &Config{
			ConfigFragments:         []string{"s3://cfg/b.yaml"},
			ConfigFragmentChecksums: []FragmentChecksum{{URI: "s3://cfg/b.yaml", Checksum: "sha256:bbbb"}},
		}
		assert.Empty(t, lostFragmentPins(prev, next))
	})

	t.Run("a rotated pin is not a loss", func(t *testing.T) {
		next := &Config{
			ConfigFragments:         prev.ConfigFragments,
			ConfigFragmentChecksums: []FragmentChecksum{{URI: "s3://cfg/a.yaml", Checksum: "sha256:new"}, {URI: "s3://cfg/b.yaml", Checksum: "sha256:bbbb"}},
		}
		assert.Empty(t, lostFragmentPins(prev, next))
	})

	local := &Config{ConfigFragments: []string{"frag.yaml"}, ConfigFragmentChecksums: []FragmentChecksum{{URI: "frag.yaml", Checksum: "sha256:aaaa"}}}

	t.Run("a dropped pin on a respelled fragment", func(t *testing.T) {
		assert.Equal(t, []string{"frag.yaml"}, lostFragmentPins(local, &Config{ConfigFragments: []string{"./frag.yaml"}}))
	})

	t.Run("a pin respelled with its fragment is not a loss", func(t *testing.T) {
		next := &Config{
			ConfigFragments:         []string{"./frag.yaml"},
			ConfigFragmentChecksums: []FragmentChecksum{{URI: "./frag.yaml", Checksum: "sha256:aaaa"}},
		}
		assert.Empty(t, lostFragmentPins(local, next))
	})
}

func TestMergeBytesRoleSetsMergeByKey(t *testing.T) {
	const issuer = "https://token.actions.githubusercontent.com"
	c := &Config{}
	require.NoError(t, c.MergeBytes([]byte(`
role_session_name: "aow"
issuers:
  - issuer: "`+issuer+`"
    provider: github
    audiences: ["sts.amazonaws.com"]
role_sets:
  admins: ["arn:aws:iam::111111111111:role/AdminRole"]
  dev: ["arn:aws:iam::111111111111:role/DevRole"]
`), "yaml"))

	require.NoError(t, c.MergeBytes([]byte(`{"role_sets":{"admins":["arn:aws:iam::111111111111:role/NarrowRole"]}}`), "json"))
	assert.Equal(t, []string{"arn:aws:iam::111111111111:role/NarrowRole"}, c.RoleSets["admins"])
	assert.Equal(t, []string{"arn:aws:iam::111111111111:role/DevRole"}, c.RoleSets["dev"],
		"role_sets is a map: it merges by key, so an unlisted alias survives and an overlay cannot narrow the set")

	require.NoError(t, c.MergeBytes([]byte("role_sets: null\n"), "yaml"))
	assert.Len(t, c.RoleSets, 2, "role_sets: null does not clear the map either")
}

func TestMergeBytes_InvalidEnvValuesLeaveConfigUntouched(t *testing.T) {
	t.Setenv("AOW_CACHE_TTL", "not-a-duration")
	t.Setenv("AOW_CACHE_MAX_LOCAL_SIZE", "not-an-int")
	t.Setenv("AOW_MAX_TOKEN_AGE", "10 minutes")

	c := &Config{
		Issuers:         singleIssuer("https://token.actions.githubusercontent.com", "sts.amazonaws.com"),
		RoleSessionName: "base-session",
		MaxTokenAge:     7 * time.Minute,
		Cache:           &Cache{Type: "memory", TTL: 5 * time.Minute, MaxLocalSize: 42},
	}
	require.NoError(t, c.Validate())
	require.NoError(t, c.MergeBytes([]byte("cache:\n  ttl: 6m\n"), "yaml"))

	assert.Equal(t, 6*time.Minute, c.Cache.TTL, "invalid env is skipped, so the merged value stands")
	assert.Equal(t, 42, c.Cache.MaxLocalSize)
	assert.Equal(t, 7*time.Minute, c.MaxTokenAge)
}

const idpMergeBase = `
role_session_name: "aow"
issuers:
  - issuer: "https://token.actions.githubusercontent.com"
    provider: github
    audiences: ["sts.amazonaws.com"]
`

func TestMergeBytesIdPSigningKeysReplaced(t *testing.T) {
	t.Setenv("AWS_LAMBDA_FUNCTION_NAME", "")
	c := &Config{}
	require.NoError(t, c.MergeBytes([]byte(idpMergeBase+`
idp:
  enabled: true
  issuer: "https://idp.example.com"
  audience: "sts.amazonaws.com"
  signing_keys:
    - file: /k.pem
      algorithm: RS256
      status: active
    - kms_key_id: "`+kmsARN(2)+`"
      algorithm: RS256
      status: verify_only
`), "yaml"))
	require.Len(t, c.IdP.SigningKeys, 2)

	require.NoError(t, c.MergeBytes([]byte(`{"idp":{"signing_keys":[{"kms_key_id":"`+kmsARN(3)+`","algorithm":"RS256","status":"active"}]}}`), "json"))
	require.Len(t, c.IdP.SigningKeys, 1)
	require.Equal(t, kmsARN(3), c.IdP.SigningKeys[0].KMSKeyID)
}

func TestMergeBytesIdPIssuerRederivesDefaults(t *testing.T) {
	c := &Config{}
	require.NoError(t, c.MergeBytes([]byte(idpMergeBase+`
idp:
  enabled: true
  issuer: "https://a.example.com"
  audience: "sts.amazonaws.com"
  signing_keys:
    - kms_key_id: "`+kmsARN(1)+`"
      algorithm: RS256
      status: active
`), "yaml"))
	require.Equal(t, "https://a.example.com/.well-known/jwks.json", c.IdP.JWKSURI)

	require.NoError(t, c.MergeBytes([]byte("idp:\n  issuer: \"https://b.example.com\"\n"), "yaml"))
	require.Equal(t, "https://b.example.com/.well-known/jwks.json", c.IdP.JWKSURI)
	require.Equal(t, "/.well-known/jwks.json", c.IdP.Paths.JWKS)
}

func TestMergeBytesIdPJWKSURIFollowsEffectiveIssuerAndPath(t *testing.T) {
	const (
		issuerA = "https://a.example.com"
		custom  = "https://cdn.example.com/keys.json"
		defPath = "/.well-known/jwks.json"
	)
	for _, tt := range []struct {
		name, env, baseURI, overlay string
		wantURI, wantPath           string
	}{
		{"env issuer outranks an overlay issuer", issuerA, custom, `{issuer: "https://b.example.com"}`, custom, defPath},
		{"null issuer changes nothing", "", custom, `{issuer: null}`, custom, defPath},
		{"changed issuer re-derives", "", custom, `{issuer: "https://b.example.com"}`, "https://b.example.com" + defPath, defPath},
		{"overlay jwks_uri wins over a changed issuer", "", "", `{issuer: "https://b.example.com", jwks_uri: "` + custom + `"}`, custom, defPath},
		{"derived uri follows a new path", "", "", `{paths: {jwks: /new.json}}`, issuerA + "/new.json", "/new.json"},
		{"derived uri follows a new path under an env issuer", issuerA, "", `{issuer: "https://b.example.com", paths: {jwks: /new.json}}`, issuerA + "/new.json", "/new.json"},
		{"derived uri follows a new issuer and path", "", "", `{issuer: "https://b.example.com", paths: {jwks: /new.json}}`, "https://b.example.com/new.json", "/new.json"},
		{"custom uri survives a new path", "", custom, `{paths: {jwks: /new.json}}`, custom, "/new.json"},
		{"null path changes nothing", "", "", `{paths: {jwks: null}}`, issuerA + defPath, defPath},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("AOW_IDP_ISSUER", tt.env)
			c := &Config{}
			base := idpMergeBase + "idp:\n  enabled: true\n  issuer: " + issuerA + "\n  audience: sts.amazonaws.com\n"
			if tt.baseURI != "" {
				base += "  jwks_uri: " + tt.baseURI + "\n"
			}
			base += "  signing_keys: [{kms_key_id: \"" + kmsARN(1) + "\", algorithm: RS256, status: active}]\n"
			require.NoError(t, c.MergeBytes([]byte(base), "yaml"))
			require.NoError(t, c.MergeBytes([]byte("idp: "+tt.overlay+"\n"), "yaml"))
			assert.Equal(t, tt.wantURI, c.IdP.JWKSURI)
			assert.Equal(t, tt.wantPath, c.IdP.Paths.JWKS)
		})
	}
}

func TestMergeBytesIdPSameIssuerKeepsCustomPaths(t *testing.T) {
	c := &Config{}
	require.NoError(t, c.MergeBytes([]byte(idpMergeBase+`
idp:
  enabled: true
  issuer: "https://a.example.com/prod"
  audience: "sts.amazonaws.com"
  jwks_uri: "https://cdn.example.com/keys.json"
  paths:
    discovery: "/prod/.well-known/openid-configuration"
    jwks: "/prod/keys.json"
  signing_keys:
    - kms_key_id: "`+kmsARN(1)+`"
      algorithm: RS256
      status: active
`), "yaml"))

	require.NoError(t, c.MergeBytes([]byte("idp:\n  issuer: \"https://a.example.com/prod\"\n"), "yaml"))
	require.Equal(t, "https://cdn.example.com/keys.json", c.IdP.JWKSURI)
	require.Equal(t, "/prod/keys.json", c.IdP.Paths.JWKS)
	require.Equal(t, "/prod/.well-known/openid-configuration", c.IdP.Paths.Discovery)
}

func TestMergeBytes_EnvMaxConfigBytesWinsOverS3(t *testing.T) {
	t.Setenv("AOW_MAX_CONFIG_BYTES", "2048")
	c := baseConfigForEnv(t)

	require.NoError(t, c.MergeBytes([]byte("max_config_bytes: 4096\n"), "yaml"))

	assert.Equal(t, 2048, c.MaxConfigBytes)
}
