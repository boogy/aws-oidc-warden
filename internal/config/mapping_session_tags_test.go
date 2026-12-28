package config

import (
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// tagCfg builds a one-issuer config whose issuer declares repo/actor, plus
// whatever mappings the test needs.
func tagCfg(mappings ...RoleMapping) *Config {
	return &Config{
		Issuers: []IssuerConfig{{
			Issuer:      "https://token.actions.githubusercontent.com",
			Provider:    "github",
			Audiences:   []string{"sts.amazonaws.com"},
			SessionTags: map[string]string{"repo": "repository", "actor": "actor"},
		}},
		RoleSessionName: "aow",
		Cache:           &Cache{TTL: 0},
		RoleMappings:    mappings,
	}
}

const tagIssuer = "https://token.actions.githubusercontent.com"

func TestEffectiveSessionTags_MappingExtendsIssuerSpec(t *testing.T) {
	cfg := tagCfg(RoleMapping{
		Subject:     Patterns{"acme/api"},
		Roles:       roleEntries("arn:aws:iam::123456789012:role/app"),
		SessionTags: map[string]string{"tier": "environment"},
	})
	require.NoError(t, cfg.Validate())

	d := cfg.Authorize(tagIssuer, "acme/api", "arn:aws:iam::123456789012:role/app", map[string]any{})
	require.True(t, d.Matched)

	got := cfg.EffectiveSessionTags(tagIssuer, d)
	require.Equal(t, map[string]string{
		"repo":  "repository",
		"actor": "actor",
		"tier":  "environment",
	}, got)
}

// The issuer spec is the contract: a mapping's extras must not be able to
// mutate it for the next request, so the merge cannot write into the live map.
func TestEffectiveSessionTags_DoesNotMutateIssuerSpec(t *testing.T) {
	cfg := tagCfg(RoleMapping{
		Subject:     Patterns{"acme/api"},
		Roles:       roleEntries("arn:aws:iam::123456789012:role/app"),
		SessionTags: map[string]string{"tier": "environment"},
	})
	require.NoError(t, cfg.Validate())

	d := cfg.Authorize(tagIssuer, "acme/api", "arn:aws:iam::123456789012:role/app", map[string]any{})
	cfg.EffectiveSessionTags(tagIssuer, d)

	require.Equal(t, map[string]string{"repo": "repository", "actor": "actor"},
		cfg.IssuerSessionTags(tagIssuer), "issuer spec was mutated by the merge")
}

// A role granted without an authorizing mapping (tag-auth) gets the issuer
// spec and nothing else — there is no mapping layer to apply.
func TestEffectiveSessionTags_NoAuthorizingMappingGetsIssuerSpecOnly(t *testing.T) {
	cfg := tagCfg(RoleMapping{
		Subject:     Patterns{"acme/api"},
		Roles:       roleEntries("arn:aws:iam::123456789012:role/app"),
		SessionTags: map[string]string{"tier": "environment"},
	})
	require.NoError(t, cfg.Validate())

	// Requesting a role this mapping does not grant leaves authorizing nil.
	d := cfg.Authorize(tagIssuer, "acme/api", "arn:aws:iam::123456789012:role/other", map[string]any{})
	require.Equal(t, map[string]string{"repo": "repository", "actor": "actor"},
		cfg.EffectiveSessionTags(tagIssuer, d))
}

// Only the mapping that actually granted the role contributes: a sibling
// mapping's extras must not leak onto another subject's session.
func TestEffectiveSessionTags_ExtrasDoNotLeakAcrossMappings(t *testing.T) {
	cfg := tagCfg(
		RoleMapping{
			Subject:     Patterns{"acme/api"},
			Roles:       roleEntries("arn:aws:iam::123456789012:role/app"),
			SessionTags: map[string]string{"tier": "environment"},
		},
		RoleMapping{
			Subject: Patterns{"acme/web"},
			Roles:   roleEntries("arn:aws:iam::123456789012:role/web"),
		},
	)
	require.NoError(t, cfg.Validate())

	d := cfg.Authorize(tagIssuer, "acme/web", "arn:aws:iam::123456789012:role/web", map[string]any{})
	require.True(t, d.Matched)
	got := cfg.EffectiveSessionTags(tagIssuer, d)
	require.NotContains(t, got, "tier")
	require.Len(t, got, 2)
}

func TestValidate_MappingSessionTagsAreAdditiveOnly(t *testing.T) {
	tests := []struct {
		name    string
		tags    map[string]string
		wantErr string
	}{
		{"adds a new key", map[string]string{"tier": "environment"}, ""},
		{"redefines an issuer key", map[string]string{"repo": "repository_owner"}, "a mapping may only add tags"},
		{"redefines with the same claim", map[string]string{"repo": "repository"}, "a mapping may only add tags"},
		{"invalid STS tag key", map[string]string{"bad*key": "environment"}, "not a valid STS tag key"},
		{"oversized STS tag key", map[string]string{strings.Repeat("k", 129): "environment"}, "not a valid STS tag key"},
		{"reserved aws: prefix", map[string]string{"aws:tier": "environment"}, "STS reserves"},
		{"reserved AWS: prefix, any case", map[string]string{"AwS:tier": "environment"}, "STS reserves"},
		{"case-insensitive clash with issuer key", map[string]string{"Repo": "environment"}, "case-insensitively"},
		{"case-insensitive clash within the mapping", map[string]string{"tier": "a", "Tier": "b"}, "case-insensitively"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := tagCfg(RoleMapping{
				Subject:     Patterns{"acme/api"},
				Roles:       roleEntries("arn:aws:iam::123456789012:role/app"),
				SessionTags: tc.tags,
			})
			err := cfg.Validate()
			if tc.wantErr == "" {
				require.NoError(t, err)
				return
			}
			require.Error(t, err)
			require.Contains(t, err.Error(), tc.wantErr)
		})
	}
}

// A role_group must carry its defaults' session_tags into every expanded
// mapping, or the feature silently does nothing inside a group.
func TestValidate_RoleGroupDefaultsCarrySessionTags(t *testing.T) {
	cfg := tagCfg()
	cfg.RoleGroups = []RoleGroup{{
		Subjects: Patterns{"acme/api", "acme/web"},
		Defaults: RoleGroupDefaults{
			Roles:       roleEntries("arn:aws:iam::123456789012:role/app"),
			SessionTags: map[string]string{"tier": "environment"},
		},
	}}
	require.NoError(t, cfg.Validate())

	for _, subject := range []string{"acme/api", "acme/web"} {
		d := cfg.Authorize(tagIssuer, subject, "arn:aws:iam::123456789012:role/app", map[string]any{})
		require.True(t, d.Matched, subject)
		require.Equal(t, "environment", cfg.EffectiveSessionTags(tagIssuer, d)["tier"], subject)
	}
}

// The additive-only invariant must also hold for keys inherited from a group's
// defaults, not just ones written on a mapping directly.
func TestValidate_RoleGroupDefaultsRejectIssuerKeyCollision(t *testing.T) {
	cfg := tagCfg()
	cfg.RoleGroups = []RoleGroup{{
		Subjects: Patterns{"acme/api"},
		Defaults: RoleGroupDefaults{
			Roles:       roleEntries("arn:aws:iam::123456789012:role/app"),
			SessionTags: map[string]string{"actor": "repository_owner"},
		},
	}}
	err := cfg.Validate()
	require.Error(t, err)
	require.Contains(t, err.Error(), "a mapping may only add tags")
}

// An issuer the config does not know gets nothing, mirroring
// IssuerSessionTags' fail-closed contract.
func TestEffectiveSessionTags_UnknownIssuerGetsNothing(t *testing.T) {
	cfg := tagCfg()
	require.NoError(t, cfg.Validate())

	require.Nil(t, cfg.EffectiveSessionTags("https://evil.example", Decision{}))
}

// An issuer declaring no session_tags of its own still gets the mapping's
// extras — the empty-base regression.
func TestEffectiveSessionTags_IssuerWithoutOwnTags(t *testing.T) {
	cfg := &Config{
		Issuers: []IssuerConfig{{
			Issuer:    tagIssuer,
			Provider:  "github",
			Audiences: []string{"sts.amazonaws.com"},
		}},
		RoleSessionName: "aow",
		Cache:           &Cache{TTL: 0},
		RoleMappings: []RoleMapping{{
			Subject:     Patterns{"acme/api"},
			Roles:       roleEntries("arn:aws:iam::123456789012:role/app"),
			SessionTags: map[string]string{"tier": "environment"},
		}},
	}
	require.NoError(t, cfg.Validate())

	d := cfg.Authorize(tagIssuer, "acme/api", "arn:aws:iam::123456789012:role/app", map[string]any{})
	require.Equal(t, map[string]string{"tier": "environment"},
		cfg.EffectiveSessionTags(tagIssuer, d))
}

// Regression: a claim referenced only by a mapping-level session tag must
// still be auditable, or the record and the STS session disagree about which
// claims the caller asserted.
func TestAuditableClaims_CoversMappingSessionTags(t *testing.T) {
	cfg := tagCfg(RoleMapping{
		Subject:     Patterns{"acme/api"},
		Roles:       roleEntries("arn:aws:iam::123456789012:role/app"),
		SessionTags: map[string]string{"tier": "environment"},
	})
	require.NoError(t, cfg.Validate())

	for _, claim := range []string{"repository", "actor", "environment"} {
		require.True(t, cfg.AuditableClaims(tagIssuer, claim), "claim %q attached as a session tag but not auditable", claim)
	}
}

func TestValidate_SessionTagLimits(t *testing.T) {
	tags := func(n int) map[string]string {
		m := make(map[string]string, n)
		for i := range n {
			m[fmt.Sprintf("k%d", i)] = "environment"
		}
		return m
	}

	tests := []struct {
		name       string
		issuerTags map[string]string
		mapping    map[string]string
		wantErr    string
	}{
		{"issuer at the limit", tags(50), nil, ""},
		{"issuer over the limit", tags(51), nil, "exceed the STS limit"},
		{"union at the limit", tags(30), map[string]string{"x0": "a", "x1": "a", "x2": "a", "x3": "a", "x4": "a", "x5": "a", "x6": "a", "x7": "a", "x8": "a", "x9": "a", "x10": "a", "x11": "a", "x12": "a", "x13": "a", "x14": "a", "x15": "a", "x16": "a", "x17": "a", "x18": "a", "x19": "a"}, ""},
		{"union over the limit", tags(50), map[string]string{"extra": "environment"}, "exceed the STS limit"},
		{"issuer keys differing only by case", map[string]string{"repo": "repository", "Repo": "actor"}, nil, "case-insensitively"},
		{"issuer aws: key", map[string]string{"aws:repo": "repository"}, nil, "STS reserves"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := tagCfg(RoleMapping{
				Subject:     Patterns{"acme/api"},
				Roles:       roleEntries("arn:aws:iam::123456789012:role/app"),
				SessionTags: tc.mapping,
			})
			cfg.Issuers[0].SessionTags = tc.issuerTags
			err := cfg.Validate()
			if tc.wantErr == "" {
				require.NoError(t, err)
				return
			}
			require.Error(t, err)
			require.Contains(t, err.Error(), tc.wantErr)
		})
	}
}

// EffectiveSessionTags is precomputed in Validate and must not allocate per call.
func TestEffectiveSessionTags_ReturnsPrecomputedUnion(t *testing.T) {
	cfg := tagCfg(RoleMapping{
		Subject:     Patterns{"acme/api"},
		Roles:       roleEntries("arn:aws:iam::123456789012:role/app"),
		SessionTags: map[string]string{"tier": "environment"},
	})
	require.NoError(t, cfg.Validate())

	d := cfg.Authorize(tagIssuer, "acme/api", "arn:aws:iam::123456789012:role/app", map[string]any{})
	require.Equal(t, map[string]string{"repo": "repository", "actor": "actor", "tier": "environment"}, cfg.EffectiveSessionTags(tagIssuer, d))
	require.Zero(t, testing.AllocsPerRun(100, func() { cfg.EffectiveSessionTags(tagIssuer, d) }))
}

func TestSessionTagWithoutClaimWarns(t *testing.T) {
	const role = "arn:aws:iam::123456789012:role/app"
	const pattern = `arn:aws:iam::\d{12}:role/ci-.+`
	subjects := Patterns{"acme/api", "acme/web"}
	roleTags := func(tags map[string]string) []RoleEntry {
		return []RoleEntry{{Role: role, SessionTags: tags}}
	}
	empty := map[string]string{"tier": ""}
	tests := []struct {
		name       string
		issuerTags map[string]string
		mapping    RoleMapping
		group      RoleGroupDefaults
		want       int
	}{
		{name: "every tag names a claim", issuerTags: map[string]string{"repo": "repository"}, mapping: RoleMapping{Roles: roleTags(map[string]string{"tier": "environment"})}},
		{name: "issuer", issuerTags: map[string]string{"repo": "repository", "ref": ""}, want: 1},
		{name: "mapping", mapping: RoleMapping{Roles: roleEntries(role), SessionTags: empty}, want: 1},
		{name: "role", mapping: RoleMapping{Roles: roleTags(empty)}, want: 1},
		{name: "group", group: RoleGroupDefaults{Roles: roleEntries(role), SessionTags: empty}, want: 1},
		{name: "second object with the same pattern", mapping: RoleMapping{Roles: []RoleEntry{
			{RolePattern: pattern, AllowedAccounts: []string{"111111111111"}, SessionTags: map[string]string{"tier": "environment"}},
			{RolePattern: pattern, AllowedAccounts: []string{"222222222222"}, SessionTags: empty},
		}}, want: 1},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := tagCfg()
			cfg.Issuers[0].SessionTags = tc.issuerTags
			if tc.mapping.Roles != nil {
				tc.mapping.Subject = subjects
				cfg.RoleMappings = []RoleMapping{tc.mapping}
			}
			if tc.group.Roles != nil {
				cfg.RoleGroups = []RoleGroup{{Subjects: subjects, Defaults: tc.group}}
			}
			logs := captureWarnings(t, func() { require.NoError(t, cfg.Validate()) })
			require.Equal(t, tc.want, countWarningCode(t, logs, "session_tag_without_claim"))
		})
	}
}

func TestEmptyRequiredClaimWarns(t *testing.T) {
	for _, tc := range []struct {
		claims []string
		want   int
	}{{[]string{"repository"}, 0}, {[]string{"repository", ""}, 1}, {[]string{"repository", " "}, 1}} {
		cfg := tagCfg()
		cfg.Issuers[0].RequiredClaims = tc.claims
		logs := captureWarnings(t, func() { require.NoError(t, cfg.Validate()) })
		require.Equal(t, tc.want, countWarningCode(t, logs, "required_claim_empty"))
	}
}

func TestAuditableClaims_IsolatedPerIssuer(t *testing.T) {
	const other = "https://gitlab.example.com"
	cfg := tagCfg(RoleMapping{
		Issuer:      other,
		Subject:     Patterns{"acme/api"},
		Roles:       roleEntries("arn:aws:iam::123456789012:role/app"),
		SessionTags: map[string]string{"owner": "email"},
		Conditions:  &Condition{Claims: map[string]Patterns{"team": {"platform"}}},
	})
	cfg.Issuers = append(cfg.Issuers, IssuerConfig{
		Issuer: other, Provider: "generic", Audiences: []string{"aud"}, ClaimMappings: map[string]string{"subject": "project_path"},
	})
	require.NoError(t, cfg.Validate())
	for _, claim := range []string{"email", "team"} {
		require.True(t, cfg.AuditableClaims(other, claim), claim)
		require.False(t, cfg.AuditableClaims(tagIssuer, claim), claim)
	}
}
