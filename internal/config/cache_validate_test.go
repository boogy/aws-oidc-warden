package config

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCacheBlockValidation(t *testing.T) {
	tests := []struct {
		name, cache, wantErr string
	}{
		{"memory", "type: memory", ""},
		{"dynamodb with table", "type: dynamodb\n  dynamodb_table: jwks", ""},
		{"s3 with bucket and prefix", "type: s3\n  s3_bucket: b\n  s3_prefix: jwks/", ""},
		{"unknown type", "type: redis", `cache.type "redis"`},
		{"dynamodb without table", "type: dynamodb", "cache.dynamodb_table is required"},
		{"s3 without prefix", "type: s3\n  s3_bucket: b", "cache.s3_bucket and cache.s3_prefix are required"},
		{"s3 without bucket", "type: s3\n  s3_prefix: jwks/", "cache.s3_bucket and cache.s3_prefix are required"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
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
