package config

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestMappingSettingUnderSessionTagsIsRejected(t *testing.T) {
	const head = "issuers:\n  - issuer: https://a.example\n    provider: github\n    audiences: [aud]\n"
	const role = "arn:aws:iam::111111111111:role/A"
	for name, body := range map[string]string{
		"mapping":     "role_mappings:\n  - subject: org/a\n    roles: [" + role + "]\n    session_tags:\n      KEY: v\n",
		"role object": "role_mappings:\n  - subject: org/a\n    roles:\n      - role: " + role + "\n        session_tags:\n          KEY: v\n",
		"group":       "role_groups:\n  - subjects: [org/a]\n    defaults:\n      roles: [" + role + "]\n      session_tags:\n        KEY: v\n",
	} {
		for _, key := range []string{"session_policy", "Session_Policy_File", "session_duration", "max_session_duration", "role_session_name", "allow_session_name", "idp_token", "allowed_accounts"} {
			t.Run(name+"/"+key, func(t *testing.T) {
				c := &Config{RoleSessionName: "s1"}
				err := c.MergeBytes([]byte(head+strings.Replace(body, "KEY", key, 1)), "yaml")
				if err == nil {
					err = c.Validate()
				}
				require.ErrorContains(t, err, "is a mapping setting")
			})
		}
	}
}
