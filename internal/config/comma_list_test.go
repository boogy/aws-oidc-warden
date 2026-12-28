package config

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestCommaStringListsAreTrimmed(t *testing.T) {
	for _, tc := range []struct {
		name, audiences string
		want            []string
	}{
		{"space after comma", "'a, b'", []string{"a", "b"}},
		{"trailing comma and space still load", "'a, '", []string{"a", " "}},
		{"list entries are kept as written", "[a, ' b']", []string{"a", " b"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := &Config{RoleSessionName: "s1"}
			require.NoError(t, c.MergeBytes([]byte("issuers:\n  - issuer: https://a.example\n    provider: github\n    audiences: "+tc.audiences+"\n    required_claims: 'repository, ref'\n"), "yaml"))
			require.Equal(t, tc.want, c.Issuers[0].Audiences)
			require.Equal(t, []string{"repository", "ref"}, c.Issuers[0].RequiredClaims)
		})
	}
}

func TestOverlayListsAreTrimmedLikeTheBaseFile(t *testing.T) {
	const issuer = "issuers: [{issuer: 'https://a.example', provider: github, audiences: [aud]}]\n"
	c := &Config{RoleSessionName: "s1"}
	require.NoError(t, c.MergeBytes([]byte(issuer+"s3_config_bucket_owner: '111111111111'\nconfig_fragments: ['s3://b/a.yaml', ' s3://b/c.yaml']\n"+
		"idp:\n  issuer: https://idp.example.com\n  audience: x\n  signing_keys: [{kms_key_id: '"+idpKMSARN+"', algorithm: ES384, status: active}]\n  kms_allowed_regions: [eu-west-1, ' us-east-1']\n"), "yaml"))
	require.Equal(t, []string{"s3://b/a.yaml", "s3://b/c.yaml"}, c.ConfigFragments)
	require.Equal(t, []string{"eu-west-1", "us-east-1"}, c.IdP.KMSAllowedRegions)
}
