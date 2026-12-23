package validator

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
)

func TestSecureHTTPClientDoesNotReuseLongIdleConnections(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client := newSecureHTTPClient(true, 5*time.Second)
		tr := client.Transport.(*http.Transport)
		tr.DialContext = func(context.Context, string, string) (net.Conn, error) {
			c, srv := net.Pipe()
			go func() { // Answers once, then swallows everything.
				if _, err := http.ReadRequest(bufio.NewReader(srv)); err != nil {
					return
				}
				_, _ = io.WriteString(srv, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
				_, _ = io.Copy(io.Discard, srv)
			}()
			return c, nil
		}
		defer tr.CloseIdleConnections()

		for range 2 {
			resp, err := client.Get("http://127.0.0.1/jwks")
			require.NoError(t, err)
			require.NoError(t, resp.Body.Close())
			time.Sleep(time.Hour)
		}
	})
}
