package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/viper"
)

func TestEmptyStringBooleanRejected(t *testing.T) {
	const base = `issuers: [{issuer: "https://a.example", audiences: [x], provider: github}]
session_policy_bucket: b
`
	const mapping = `role_mappings: [{subject: o/r, roles: ["arn:aws:iam::111111111111:role/a"]}]
`
	for name, doc := range map[string]string{
		"top level":   mapping + `audit_required: ""`,
		"nested":      mapping + `cross_account: {enabled: ""}`,
		"mapping":     `role_mappings: [{subject: o/r, roles: ["arn:aws:iam::111111111111:role/a"], allow_session_name: ""}]`,
		"role object": `role_mappings: [{subject: o/r, roles: [{role: "arn:aws:iam::111111111111:role/a", idp_token: ""}]}]`,
	} {
		t.Run(name, func(t *testing.T) {
			viper.Reset()
			t.Cleanup(viper.Reset)
			t.Setenv("CONFIG_FILE", writeYAML(t, base+doc))
			if err := (&Config{}).LoadConfig(); err == nil || !strings.Contains(err.Error(), "must be true or false") {
				t.Fatalf("LoadConfig: %v", err)
			}
			viper.Reset()
			t.Setenv("CONFIG_FILE", writeYAML(t, base+mapping))
			c := &Config{}
			if err := c.LoadConfig(); err != nil {
				t.Fatal(err)
			}
			if err := c.MergeBytes([]byte(doc), "yaml"); err == nil || !strings.Contains(err.Error(), "must be true or false") {
				t.Fatalf("MergeBytes: %v", err)
			}
		})
	}
}

func writeYAML(t *testing.T, doc string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "c.yaml")
	if err := os.WriteFile(p, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}
