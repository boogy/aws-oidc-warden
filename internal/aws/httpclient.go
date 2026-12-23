package aws

import (
	"net"
	"net/http"
	"time"

	awshttp "github.com/aws/aws-sdk-go-v2/aws/transport/http"
)

const (
	awsConnectTimeout = 3100 * time.Millisecond
	// Leaves room for a retry inside the 10s request deadline.
	awsResponseHeaderTimeout = 4 * time.Second
)

// newHTTPClient returns the SDK HTTP client with bounded connection setup and wait for response headers.
func newHTTPClient() *awshttp.BuildableClient {
	return awshttp.NewBuildableClient().
		WithDialerOptions(func(d *net.Dialer) { d.Timeout = awsConnectTimeout }).
		WithTransportOptions(func(tr *http.Transport) {
			tr.TLSHandshakeTimeout = awsConnectTimeout
			// Not WithReadTimeout: it also counts a pooled connection's idle time and resends healthy requests.
			tr.ResponseHeaderTimeout = awsResponseHeaderTimeout
		})
}
