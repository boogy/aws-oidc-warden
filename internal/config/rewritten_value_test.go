package config

import (
	"fmt"
	"strings"
	"testing"

	"github.com/spf13/viper"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const rewrittenValueCode = "pattern_value_rewritten"

func TestRewrittenValuePatternWarns(t *testing.T) {
	const mapping = `max_config_bytes: 1_048_576
role_mappings:
  - subject: acme/app
    roles: ["arn:aws:iam::111111111111:role/app"]
    conditions:
`
	// read is the pattern the number becomes; "" means it is kept as written.
	for written, read := range map[string]string{
		"007123": "3667", "089": "89", "0x1F": "31", "0o17": "15", "0b11": "3", "1_000": "1000", "1e3": "1000", "+42": "42",
		"1.10": "1.1", "3.0": "3", "-0": "0", "True": "true", "TRUE": "true", "False": "false", "FALSE": "false", "123456789012345678901": "123456789012345680000",
		"42": "", "-7": "", "1.5": "", "123456789012": "", "true": "", "false": "", "yes": "", `"True"`: "", `"007123"`: "", "'1.10'": "", "!!str 010": "",
	} {
		for shape, conditions := range map[string]string{
			"raw claim": "      run_id: %s\n",
			"claims":    "      claims: {run_id: %s}\n",
			"none_of":   "      none_of:\n        - run_id: [x, %s]\n",
		} {
			t.Run(shape+" "+written, func(t *testing.T) {
				buf := captureUnknownKeyWarnings(t)
				_, err := loadIdPYAML(t, unknownKeyIssuers+mapping+fmt.Sprintf(conditions, written))
				require.NoError(t, err)
				t.Cleanup(viper.Reset)
				if read == "" {
					assert.NotContains(t, buf.String(), rewrittenValueCode)
					return
				}
				assert.Equal(t, 1, strings.Count(buf.String(), rewrittenValueCode), buf.String())
				assert.Contains(t, buf.String(), "key=run_id")
				assert.Contains(t, buf.String(), "written="+written+" pattern="+read)
			})
		}
	}
}

func TestRewrittenValueWarnsWhereverPatternsAreRead(t *testing.T) {
	const roles = `    roles: ["arn:aws:iam::111111111111:role/app"]
`
	for name, tc := range map[string]struct {
		doc  string
		want int
	}{
		"subject":               {"role_mappings:\n  - subject: 007123\n" + roles, 1},
		"subject list":          {"role_mappings:\n  - Subject: [a/b, 007123]\n" + roles, 1},
		"group subjects":        {"role_groups:\n  - subjects: [007123]\n    defaults:\n  " + roles, 1},
		"role override":         {"role_mappings:\n  - subject: a/b\n    roles:\n      - role: \"arn:aws:iam::111111111111:role/app\"\n        conditions: {run_id: 007123}\n", 1},
		"anchor used twice":     {"role_mappings:\n  - subject: a/b\n    conditions: &c {run_id: 007123}\n" + roles + "  - subject: a/c\n    conditions: *c\n" + roles, 1},
		"merge key":             {"role_mappings:\n  - subject: a/b\n    conditions: &c {run_id: 007123}\n" + roles + "  - subject: a/c\n    conditions: {<<: *c, ref: x}\n" + roles, 1},
		"setting not a pattern": {"role_mappings:\n  - subject: a/b\n    duration: 0x1F\n    allow_session_name: True\n" + roles, 0},
	} {
		t.Run(name, func(t *testing.T) {
			buf := captureUnknownKeyWarnings(t)
			dec, err := caseRegistry{viper.NewCodecRegistry()}.Decoder("yaml")
			require.NoError(t, err)
			require.NoError(t, dec.Decode([]byte(tc.doc), map[string]any{}))
			assert.Equal(t, tc.want, strings.Count(buf.String(), rewrittenValueCode), buf.String())
		})
	}

	t.Run("fragment", func(t *testing.T) {
		buf := captureUnknownKeyWarnings(t)
		_, err := parseFragment([]byte("role_mappings:\n  - subject: 007123\n"+roles), "yaml", "f")
		require.NoError(t, err)
		assert.Equal(t, 1, strings.Count(buf.String(), rewrittenValueCode), buf.String())
	})
	t.Run("overlay", func(t *testing.T) {
		c, err := loadIdPYAML(t, unknownKeyIssuers)
		require.NoError(t, err)
		t.Cleanup(viper.Reset)
		buf := captureUnknownKeyWarnings(t)
		require.NoError(t, c.MergeBytes([]byte("role_mappings:\n  - subject: 007123\n"+roles), "yaml"))
		assert.Equal(t, 1, strings.Count(buf.String(), rewrittenValueCode), buf.String())
	})
}
