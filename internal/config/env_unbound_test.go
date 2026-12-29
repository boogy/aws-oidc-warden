package config

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/spf13/viper"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const envStructuredConfig = `
default_issuer: https://a.example.com
issuers:
  - issuer: https://a.example.com
    provider: github
    audiences: [aud]
  - issuer: https://b.example.com
    provider: github
    audiences: [aud]
role_sets:
  deploy: ["arn:aws:iam::111111111111:role/deploy"]
role_mappings:
  - subject: acme/app
    roles: ["@deploy"]
`

func TestStructuredKeysIgnoreEnv(t *testing.T) {
	const admin = "arn:aws:iam::111111111111:role/admin"
	for name, value := range map[string]string{
		"AOW_DEFAULT_ISSUER":            "https://b.example.com",
		"AOW_ROLE_SETS_DEPLOY":          admin,
		"AOW_ROLE_SETS":                 admin,
		"AOW_ROLE_MAPPINGS":             admin,
		"AOW_ROLE_GROUPS":               admin,
		"AOW_ISSUERS":                   "https://b.example.com",
		"AOW_CONFIG_FRAGMENT_CHECKSUMS": "x",
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv(name, value)
			cfg, err := loadIdPYAML(t, envStructuredConfig)
			require.NoError(t, err)
			t.Cleanup(viper.Reset)
			assert.Equal(t, "https://a.example.com", cfg.DefaultIssuer)
			ok, roles := cfg.AuthorizeRoles("https://a.example.com", "acme/app", nil)
			assert.True(t, ok)
			assert.Equal(t, []string{"arn:aws:iam::111111111111:role/deploy"}, roles)
		})
	}
}

func TestIdPPathsIgnoreEnv(t *testing.T) {
	t.Setenv("AOW_IDP_PATHS_JWKS", "/env.json")
	t.Setenv("AOW_IDP_PATHS_DISCOVERY", "/env")
	c, err := loadIdPYAML(t, idpTestIssuerYAML+idpTestBlockYAML)
	require.NoError(t, err)
	assert.Equal(t, IdPPaths{Discovery: "/.well-known/openid-configuration", JWKS: "/.well-known/jwks.json"}, c.IdP.Paths)
}

func TestIdPScalarEnvAppliesAtLoadAndAfterOverlay(t *testing.T) {
	overlay := []byte("idp:\n  sign_timeout: 1s\n  jwks_cache_max_age: 1m\n  kms_allowed_regions: [ap-south-1]\n")
	t.Setenv("AOW_IDP_SIGN_TIMEOUT", "3s")
	t.Setenv("AOW_IDP_JWKS_CACHE_MAX_AGE", "7m")
	t.Setenv("AOW_IDP_KMS_ALLOWED_REGIONS", "eu-west-1, us-east-1")

	c, err := loadIdPYAML(t, idpTestIssuerYAML+idpTestBlockYAML)
	require.NoError(t, err)
	check := func() {
		t.Helper()
		assert.Equal(t, 3*time.Second, c.IdP.SignTimeout)
		assert.Equal(t, 7*time.Minute, c.IdP.JWKSCacheMaxAge)
		assert.Equal(t, []string{"eu-west-1", "us-east-1"}, c.IdP.KMSAllowedRegions)
	}
	check()

	require.NoError(t, c.MergeBytes(overlay, "yaml"))
	check()
}

func TestIntegerEnvReadsTheSameAtLoadAndAfterOverlay(t *testing.T) {
	const overlay = "max_token_bytes: 16384\ncache:\n  max_local_size: 7\n"
	for value, want := range map[string]int{"4096": 4096, "0x1000": 4096, "010000": 4096, "4_096": 4096} {
		t.Run(value, func(t *testing.T) {
			t.Setenv("AOW_MAX_TOKEN_BYTES", value)
			t.Setenv("AOW_CACHE_MAX_LOCAL_SIZE", value)
			t.Setenv("AOW_MAX_CONFIG_BYTES", value)
			c, err := loadIdPYAML(t, envStructuredConfig)
			require.NoError(t, err)
			t.Cleanup(viper.Reset)
			assert.Equal(t, []int{want, want, want}, []int{c.MaxTokenBytes, c.MaxConfigBytes, c.Cache.MaxLocalSize})

			require.NoError(t, c.MergeBytes([]byte(overlay), "yaml"))
			assert.Equal(t, []int{want, want, want}, []int{c.MaxTokenBytes, c.MaxConfigBytes, c.Cache.MaxLocalSize})
		})
	}
}

func TestKMSRegionsEnvCannotEmptyAnOverlayRestriction(t *testing.T) {
	overlay := strings.Replace(idpTestBlockYAML, "idp:\n", "idp:\n  kms_allowed_regions: [ap-south-1]\n", 1)
	for _, tc := range []struct{ env, wantErr string }{
		{"", "is not in idp.kms_allowed_regions"},
		{",", "idp.kms_allowed_regions"},
		{" , ", "idp.kms_allowed_regions"},
		{"ap-south-1, us-west-1", "is not in idp.kms_allowed_regions"},
	} {
		t.Run(tc.env, func(t *testing.T) {
			t.Setenv("AOW_IDP_KMS_ALLOWED_REGIONS", tc.env)
			base, err := loadIdPYAML(t, idpTestIssuerYAML)
			require.NoError(t, err)
			p := NewProvider(base, time.Minute, "yaml", func(context.Context) ([]byte, error) { return []byte(overlay), nil })
			require.ErrorContains(t, p.Refresh(t.Context()), tc.wantErr)
		})
	}
}

func TestAccountListEnvCannotEmptyAnOverlayRestriction(t *testing.T) {
	const listed = "111111111111"
	for _, list := range []string{"allowed_accounts", "denied_accounts"} {
		overlay := []byte("cross_account:\n  enabled: true\n  " + list + ": [\"" + listed + "\"]\n")
		for _, tc := range []struct {
			env     string
			refused bool
		}{
			{"", false},
			{listed + ",", false},
			{",", true},
			{" ", true},
			{" , ", true},
		} {
			t.Run(list+"="+tc.env, func(t *testing.T) {
				t.Setenv("AOW_CROSS_ACCOUNT_"+strings.ToUpper(list), tc.env)
				base, err := loadIdPYAML(t, envStructuredConfig+"cross_account:\n  enabled: false\n")
				require.NoError(t, err)
				t.Cleanup(viper.Reset)
				p := NewProvider(base, time.Minute, "yaml", func(context.Context) ([]byte, error) { return overlay, nil })
				err = p.Refresh(t.Context())
				if tc.refused {
					require.ErrorContains(t, err, "cross_account."+list)
					return
				}
				require.NoError(t, err)
				ca := p.Get().CrossAccount
				assert.Equal(t, []string{listed}, append(slices.Clone(ca.AllowedAccounts), ca.DeniedAccounts...))
			})
		}
	}
}

func TestFileOnlyEnvWarns(t *testing.T) {
	const roleARN = "arn:aws:iam::111111111111:role/admin"
	for name, tc := range map[string]struct {
		env, value string
		warn       bool
	}{
		"default issuer":    {"AOW_DEFAULT_ISSUER", "https://b.example.com", true},
		"role set":          {"AOW_ROLE_SETS_DEPLOY", roleARN, true},
		"all role sets":     {"AOW_ROLE_SETS", roleARN, true},
		"mappings":          {"AOW_ROLE_MAPPINGS", roleARN, true},
		"empty value":       {"AOW_DEFAULT_ISSUER", "", false},
		"bound key":         {"AOW_MAX_TOKEN_BYTES", "4096", false},
		"key not in config": {"AOW_ROLE_SETS_OTHER", roleARN, false},
	} {
		t.Run(name, func(t *testing.T) {
			buf := captureUnknownKeyWarnings(t)
			t.Setenv(tc.env, tc.value)
			_, err := loadIdPYAML(t, envStructuredConfig)
			require.NoError(t, err)
			t.Cleanup(viper.Reset)
			want := 0
			if tc.warn {
				want = 1
			}
			assert.Equal(t, want, strings.Count(buf.String(), "file_only_env"), buf.String())
			assert.NotContains(t, buf.String(), roleARN)
		})
	}
}

func TestUnknownEnvWarns(t *testing.T) {
	const value = "do-not-log-me"
	for name, tc := range map[string]struct {
		env, value string
		want       string
	}{
		"typo of a bound key":    {"AOW_MAX_TOKEN_LIFETIM", value, "unknown_env"},
		"file key absent":        {"AOW_ROLE_SETS_OTHER", value, "unknown_env"},
		"file key present":       {"AOW_ISSUERS", value, "file_only_env"},
		"empty value":            {"AOW_MAX_TOKEN_LIFETIM", "", ""},
		"other prefix":           {"AOWX_MAX_TOKEN_LIFETIM", value, ""},
		"removed key set to off": {removedTransitiveEnv, "false", "removed_config_key"},
	} {
		t.Run(name, func(t *testing.T) {
			buf := captureUnknownKeyWarnings(t)
			t.Setenv(tc.env, tc.value)
			_, err := loadIdPYAML(t, envStructuredConfig)
			require.NoError(t, err)
			t.Cleanup(viper.Reset)
			for _, code := range []string{"unknown_env", "file_only_env", "removed_config_key"} {
				want := 0
				if code == tc.want {
					want = 1
				}
				assert.Equal(t, want, strings.Count(buf.String(), code), buf.String())
			}
			if tc.want != "" {
				assert.Contains(t, buf.String(), tc.env)
			}
			assert.NotContains(t, buf.String(), value)
		})
	}
}

func TestUnknownEnvIgnoresEveryBoundVariable(t *testing.T) {
	buf := captureUnknownKeyWarnings(t)
	for _, b := range envBindings {
		t.Setenv(envVarName(b.key), "x")
	}
	warnFileOnlyEnv(nil)
	assert.Empty(t, buf.String())
}

func TestFileOnlyEnvIgnoresBoundVariableNames(t *testing.T) {
	buf := captureUnknownKeyWarnings(t)
	t.Setenv("AOW_CACHE_TYPE", "memory")
	warnFileOnlyEnv([]string{"cache_type", "cache.type"})
	assert.Empty(t, buf.String())
}

func TestConfigFragmentsEnvToleratesSpaces(t *testing.T) {
	dir := t.TempDir()
	a, b := filepath.Join(dir, "a.yaml"), filepath.Join(dir, "b.yaml")
	for _, f := range []string{a, b} {
		require.NoError(t, os.WriteFile(f, []byte("role_mappings: []\n"), 0o600))
	}
	t.Setenv("AOW_CONFIG_FRAGMENTS", a+", "+b)
	c, err := loadIdPYAML(t, envStructuredConfig)
	require.NoError(t, err)
	t.Cleanup(viper.Reset)
	assert.Equal(t, []string{a, b}, c.ConfigFragments)
}
