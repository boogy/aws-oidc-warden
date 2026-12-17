package config

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCacheBlockValidation(t *testing.T) {
	tests := []struct {
		name, cache, envTTL, wantErr string
	}{
		{"memory", "type: memory", "", ""},
		{"dynamodb with table", "type: dynamodb\n  dynamodb_table: jwks", "", ""},
		{"s3 with bucket and prefix", "type: s3\n  s3_bucket: b\n  s3_prefix: jwks/", "", ""},
		{"unknown type", "type: redis", "", `cache.type "redis"`},
		{"dynamodb without table", "type: dynamodb", "", "cache.dynamodb_table is required"},
		{"s3 without prefix", "type: s3\n  s3_bucket: b", "", "cache.s3_bucket and cache.s3_prefix are required"},
		{"s3 without bucket", "type: s3\n  s3_prefix: jwks/", "", "cache.s3_bucket and cache.s3_prefix are required"},
		{"s3 with owner", "type: s3\n  s3_bucket: b\n  s3_prefix: jwks/\n  s3_bucket_owner: \"111122223333\"", "", ""},
		{"s3 owner too short", "type: s3\n  s3_bucket: b\n  s3_prefix: jwks/\n  s3_bucket_owner: \"12345\"", "", "cache.s3_bucket_owner must be exactly 12 digits"},
		{"s3 owner too long", "type: s3\n  s3_bucket: b\n  s3_prefix: jwks/\n  s3_bucket_owner: \"1111222233334\"", "", "cache.s3_bucket_owner must be exactly 12 digits"},
		{"s3 owner not digits", "type: s3\n  s3_bucket: b\n  s3_prefix: jwks/\n  s3_bucket_owner: \"11112222333a\"", "", "cache.s3_bucket_owner must be exactly 12 digits"},
		{"ttl at cap", "type: memory\n  ttl: 24h", "", ""},
		{"ttl above cap", "type: memory\n  ttl: 24h0m0.000000001s", "", "cache.ttl must not exceed 24h"},
		{"env ttl at cap", "type: memory", "24h", ""},
		{"env ttl above cap", "type: memory", "24h0m0.000000001s", "cache.ttl must not exceed 24h"},
		{"ttl zero", "type: memory\n  ttl: 0s", "", ""},
		{"ttl negative", "type: memory\n  ttl: -1ns", "", "cache.ttl must not be negative"},
		{"env ttl zero", "type: memory", "0", ""},
		{"env ttl negative", "type: memory", "-1h", "cache.ttl must not be negative"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.envTTL != "" {
				t.Setenv("AOW_CACHE_TTL", tt.envTTL)
			}
			err := loadFile(t, unknownKeyIssuers+"cache:\n  "+tt.cache+"\n")
			if tt.wantErr == "" {
				require.NoError(t, err)
				return
			}
			require.Error(t, err)
			assert.Contains(t, err.Error(), tt.wantErr)
		})
	}
}

// jti_replay_protection loads only where a jti can be consumed atomically and the mode carries one.
func TestJTIReplayProtectionValidation(t *testing.T) {
	const ddb = "cache:\n  type: dynamodb\n  dynamodb_table: jwks\n"
	const alb = "jwt_validation:\n  mode: alb\n  alb_expected_signer: arn:aws:elasticloadbalancing:us-east-1:111122223333:loadbalancer/app/a/b\n"
	tests := []struct {
		name, body, env, wantErr string
	}{
		{"off with memory", "cache:\n  type: memory\n", "", ""},
		{"on with dynamodb", "jti_replay_protection: true\n" + ddb, "", ""},
		{"on with dynamodb in apigw mode", "jti_replay_protection: true\n" + ddb + "jwt_validation:\n  mode: apigw\n", "", ""},
		{"on with memory", "jti_replay_protection: true\ncache:\n  type: memory\n", "", "requires cache.type dynamodb"},
		{"on with default cache", "jti_replay_protection: true\n", "", "requires cache.type dynamodb"},
		{"on with s3", "jti_replay_protection: true\ncache:\n  type: s3\n  s3_bucket: b\n  s3_prefix: jwks/\n", "", "requires cache.type dynamodb"},
		{"on via env with memory", "cache:\n  type: memory\n", "true", "requires cache.type dynamodb"},
		{"on with dynamodb in alb mode", "jti_replay_protection: true\n" + ddb + alb, "", "not supported in jwt_validation.mode alb"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.env != "" {
				t.Setenv("AOW_JTI_REPLAY_PROTECTION", tt.env)
			}
			err := loadFile(t, unknownKeyIssuers+tt.body)
			if tt.wantErr == "" {
				require.NoError(t, err)
				return
			}
			require.Error(t, err)
			assert.Contains(t, err.Error(), tt.wantErr)
		})
	}
}
