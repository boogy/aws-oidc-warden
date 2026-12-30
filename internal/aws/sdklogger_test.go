package aws

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/smithy-go/logging"
	"github.com/boogy/aws-oidc-warden/internal/logevent"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSDKLogger_LevelsAndZeroValue(t *testing.T) {
	for _, tt := range []struct {
		classification logging.Classification
		level          string
	}{
		{logging.Debug, "DEBUG"},
		{logging.Warn, "WARN"},
		{"", "WARN"},
	} {
		t.Run(string(tt.classification), func(t *testing.T) {
			buf := captureDebug(t)
			SDKLogger{}.Logf(tt.classification, "part %d\nof %s", 1, "two")

			var line map[string]any
			require.NoError(t, json.Unmarshal(buf.Bytes(), &line), buf.String())
			assert.Equal(t, tt.level, line["level"])
			assert.Equal(t, "aws.sdk.message", line["eventType"])
			assert.Equal(t, "part 1\nof two", line["reason"])
		})
	}
}

func TestNewAwsServiceWrapper_SDKMessagesAreEvents(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "data") }))
	defer srv.Close()
	client := s3.NewFromConfig(NewAwsServiceWrapper().cfg, func(o *s3.Options) {
		o.Region, o.BaseEndpoint, o.UsePathStyle = "us-east-1", aws.String(srv.URL), true
		o.Credentials = credentials.NewStaticCredentialsProvider("AKIAFAKE", "secret", "")
	})
	buf := captureDebug(t)

	ctx := logevent.WithRequest(t.Context(), logevent.Request{ID: "req-1"})
	out, err := client.GetObject(ctx, &s3.GetObjectInput{Bucket: aws.String("bucket"), Key: aws.String("key")})
	require.NoError(t, err)
	require.NoError(t, out.Body.Close())

	var line map[string]any
	require.NoError(t, json.Unmarshal(buf.Bytes(), &line), buf.String())
	assert.Equal(t, "aws.sdk.message", line["eventType"])
	assert.Equal(t, "req-1", line["requestId"])
	assert.Contains(t, line["reason"], "checksum")
}
