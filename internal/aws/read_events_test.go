package aws

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/boogy/aws-oidc-warden/internal/logevent"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func captureDebug(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(logevent.NewHandler(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))))
	t.Cleanup(func() { slog.SetDefault(prev) })
	return &buf
}

func TestGetS3ObjectLogsItsOutcome(t *testing.T) {
	tests := []struct {
		name    string
		handler http.HandlerFunc
		want    string
		wantErr bool
	}{
		{"read", func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "data") }, "aws.s3.get.success", false},
		{"oversize", func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "more than eight") }, "aws.s3.object.oversize", true},
		{"body cut off", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Length", "8")
			_, _ = io.WriteString(w, "dat")
		}, "aws.s3.get.failure", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := httptest.NewServer(tt.handler)
			defer srv.Close()
			s := &AwsServiceWrapper{defaultTimeout: 5 * time.Second, s3Client: s3.New(s3.Options{
				Region: "us-east-1", BaseEndpoint: aws.String(srv.URL), UsePathStyle: true,
				Credentials: credentials.NewStaticCredentialsProvider("AKIAFAKE", "secret", ""),
			})}
			buf := captureDebug(t)

			_, err := s.GetS3Object(context.Background(), "bucket", "key", 8)

			assert.Equal(t, tt.wantErr, err != nil, "err=%v", err)
			assert.Equal(t, 1, bytes.Count(buf.Bytes(), []byte(`"aws.s3.`)), buf.String())
			assert.Contains(t, buf.String(), tt.want)
		})
	}
}

func TestGetS3ObjectIfChangedLogsItsOutcome(t *testing.T) {
	tests := []struct {
		name    string
		handler http.HandlerFunc
		want    string
		wantErr bool
	}{
		{"read", func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "data") }, "aws.s3.get.success", false},
		{"oversize", func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "more than eight") }, "aws.s3.object.oversize", true},
		{"body cut off", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Length", "8")
			_, _ = io.WriteString(w, "dat")
		}, "aws.s3.get.failure", true},
		{"not modified", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNotModified) }, "", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := httptest.NewServer(tt.handler)
			defer srv.Close()
			s := &AwsServiceWrapper{defaultTimeout: 5 * time.Second, s3Client: s3.New(s3.Options{
				Region: "us-east-1", BaseEndpoint: aws.String(srv.URL), UsePathStyle: true,
				Credentials: credentials.NewStaticCredentialsProvider("AKIAFAKE", "secret", ""),
			})}
			buf := captureDebug(t)

			_, _, err := s.GetS3ObjectIfChanged(context.Background(), "bucket", "key", "etag", "111111111111", 8)

			assert.Equal(t, tt.wantErr, err != nil, "err=%v", err)
			if tt.want == "" {
				assert.NotContains(t, buf.String(), "aws.s3.")
				return
			}
			assert.Equal(t, 1, bytes.Count(buf.Bytes(), []byte(`"aws.s3.`)), buf.String())
			assert.Contains(t, buf.String(), tt.want)
		})
	}
}

func TestGetRoleAsLogsItsOutcome(t *testing.T) {
	const ok = `<GetRoleResponse xmlns="https://iam.amazonaws.com/doc/2010-05-08/"><GetRoleResult><Role><RoleName>deploy</RoleName></Role></GetRoleResult></GetRoleResponse>`
	const denied = `<ErrorResponse><Error><Code>AccessDenied</Code><Message>no</Message></Error></ErrorResponse>`
	tests := []struct {
		name, body, want string
		status           int
	}{
		{"read", ok, "aws.iam.get_role.success", http.StatusOK},
		{"denied", denied, "aws.iam.get_role.failure", http.StatusForbidden},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(tt.status)
				_, _ = io.WriteString(w, tt.body)
			}))
			defer srv.Close()
			s := &AwsServiceWrapper{defaultTimeout: 5 * time.Second, cfg: aws.Config{Region: "us-east-1", BaseEndpoint: aws.String(srv.URL)}}
			buf := captureDebug(t)

			out, err := s.GetRoleAs(context.Background(), &iam.GetRoleInput{RoleName: aws.String("deploy")},
				credentials.NewStaticCredentialsProvider("ASIASPOKE", "spokesecret", "spoketoken"))

			if tt.status == http.StatusOK {
				require.NoError(t, err)
				require.NotNil(t, out.Role)
			} else {
				require.Error(t, err)
				assert.Nil(t, out)
			}
			assert.Contains(t, buf.String(), tt.want)
			assert.NotContains(t, buf.String(), "spokesecret")
			assert.NotContains(t, buf.String(), "spoketoken")
		})
	}
}
