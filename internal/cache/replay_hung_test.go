package cache

import (
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestReplayGuard_RetriesHungWriteThatLanded(t *testing.T) {
	var (
		sends  atomic.Int32
		landed atomic.Value
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/x-amz-json-1.0")
		if sends.Add(1) == 1 {
			var in struct{ Item json.RawMessage }
			_ = json.Unmarshal(body, &in)
			landed.Store(in.Item)
			<-r.Context().Done()
			return
		}
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"__type": "com.amazonaws.dynamodb.v20120810#ConditionalCheckFailedException",
			"Item":   landed.Load(),
		})
	}))
	defer srv.Close()
	t.Setenv("AWS_REGION", "us-east-1")
	t.Setenv("AWS_ACCESS_KEY_ID", "a")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "b")
	t.Setenv("AWS_ENDPOINT_URL_DYNAMODB", srv.URL)

	c, err := NewDynamoDBCache("t")
	require.NoError(t, err)
	guard := NewReplayGuard(c)
	expires := time.Now().Add(time.Minute)

	require.NoError(t, guard.Consume(t.Context(), "https://iss", "jti", expires))
	require.EqualValues(t, 2, sends.Load())
	require.ErrorIs(t, guard.Consume(t.Context(), "https://iss", "jti", expires), ErrTokenReplayed)
}

func TestReplayGuard_TrustsCABundle(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		w.Header().Set("Content-Type", "application/x-amz-json-1.0")
		_, _ = io.WriteString(w, "{}")
	}))
	defer srv.Close()
	bundle := filepath.Join(t.TempDir(), "ca.pem")
	require.NoError(t, os.WriteFile(bundle, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o600))
	t.Setenv("AWS_CA_BUNDLE", bundle)
	t.Setenv("AWS_REGION", "us-east-1")
	t.Setenv("AWS_ACCESS_KEY_ID", "a")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "b")
	t.Setenv("AWS_ENDPOINT_URL_DYNAMODB", srv.URL)

	c, err := NewDynamoDBCache("t")
	require.NoError(t, err)
	err = NewReplayGuard(c).Consume(t.Context(), "https://iss", "jti", time.Now().Add(time.Minute))
	require.NoError(t, err)
	require.EqualValues(t, 1, calls.Load())
}
