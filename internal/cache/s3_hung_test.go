package cache

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestS3Cache_RetriesHungRead(t *testing.T) {
	var sends atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if sends.Add(1) == 1 {
			<-r.Context().Done()
			return
		}
		_, _ = fmt.Fprintf(w, `{"value":{"keys":[{"kid":"k"}]},"expiration":%q}`, time.Now().Add(time.Minute).UTC().Format(time.RFC3339))
	}))
	defer srv.Close()
	t.Setenv("AWS_REGION", "us-east-1")
	t.Setenv("AWS_ACCESS_KEY_ID", "a")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "b")
	t.Setenv("AWS_ENDPOINT_URL_S3", srv.URL)

	c, err := NewS3Cache("bucket", "p/")
	require.NoError(t, err)
	_, found := c.Get(t.Context(), "k")
	require.True(t, found)
	require.EqualValues(t, 2, sends.Load())
}
