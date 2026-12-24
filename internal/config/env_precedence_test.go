package config

import (
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

// fieldByKey walks c's mapstructure tags to the field a dotted config key names.
func fieldByKey(t *testing.T, c *Config, key string) reflect.Value {
	t.Helper()
	v := reflect.ValueOf(c).Elem()
	for part := range strings.SplitSeq(key, ".") {
		if v.Kind() == reflect.Pointer {
			v = v.Elem()
		}
		found := false
		for f, fv := range v.Fields() {
			if name, _, _ := strings.Cut(f.Tag.Get("mapstructure"), ","); name == part {
				v, found = fv, true
				break
			}
		}
		require.True(t, found, "no field for %q", key)
	}
	return v
}

func sampleValue(t reflect.Type) string {
	if t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	switch {
	case t == reflect.TypeFor[time.Duration]():
		return "7m"
	case t.Kind() == reflect.Bool:
		return "true"
	case t.Kind() == reflect.Int, t.Kind() == reflect.Int64:
		return "7"
	}
	return "sample"
}

func TestEveryEnvBindingSetsItsOwnField(t *testing.T) {
	newCfg := func() *Config {
		return &Config{Cache: &Cache{}, TagAuth: &TagAuth{}, CrossAccount: &CrossAccount{}, IdP: &IdPConfig{}}
	}
	for _, b := range envBindings {
		t.Run(b.key, func(t *testing.T) {
			fromFile, fromEnv := newCfg(), newCfg()
			sample := sampleValue(fieldByKey(t, fromFile, b.key).Type())
			v := viper.New()
			v.Set(b.key, sample)
			require.NoError(t, v.Unmarshal(fromFile, decoderOptions(nil)...))
			require.False(t, fieldByKey(t, fromFile, b.key).IsZero())

			b.apply(fromEnv, sample)
			require.Equal(t, fromFile, fromEnv)
		})
	}
}

func TestEnvWinsOverOverlayForTokenAndAuditLimits(t *testing.T) {
	cfg := baseConfigForEnv(t)
	t.Setenv("AOW_MAX_TOKEN_AGE", "5m")
	t.Setenv("AOW_MAX_TOKEN_LIFETIME", "6m")
	t.Setenv("AOW_LOG_BUCKET_OWNER", "111111111111")
	require.NoError(t, cfg.MergeBytes([]byte("max_token_age: 24h\nmax_token_lifetime: 24h\nlog_bucket_owner: \"222222222222\"\n"), "yaml"))
	require.Equal(t, 5*time.Minute, cfg.MaxTokenAge)
	require.Equal(t, 6*time.Minute, cfg.MaxTokenLifetime)
	require.Equal(t, "111111111111", cfg.LogBucketOwner)
}

func TestAuditIsEnforcedByDefault(t *testing.T) {
	c, err := loadIdPYAML(t, idpTestIssuerYAML+"log_to_s3: true\nlog_bucket: audit\n")
	require.NoError(t, err)
	require.True(t, c.AuditEnforced())
}

func TestIdPEnvAppliesToDottedKeys(t *testing.T) {
	t.Setenv("AOW_IDP_ENABLED", "false")
	t.Setenv("AOW_IDP_AUDIENCE", "env")
	c, err := loadIdPYAML(t, idpTestIssuerYAML+`
idp.enabled: true
idp.issuer: https://idp.example.com
idp.audience: file
idp.signing_keys: [{kms_key_id: "`+idpKMSARN+`", algorithm: RS256, status: active}]
`)
	require.NoError(t, err)
	require.NotNil(t, c.IdP)
	require.False(t, c.IdP.Enabled)
	require.Equal(t, "env", c.IdP.Audience)
}

func TestIdPEnvIgnoredForNullBlock(t *testing.T) {
	for _, block := range []string{"idp:\n", "idp: null\n", "idp.enabled: null\n"} {
		t.Run(block, func(t *testing.T) {
			t.Setenv("AOW_IDP_ENABLED", "false")
			t.Setenv("AOW_IDP_AUDIENCE", "env")
			c, err := loadIdPYAML(t, idpTestIssuerYAML+block)
			require.NoError(t, err)
			require.Nil(t, c.IdP)
		})
	}
}
