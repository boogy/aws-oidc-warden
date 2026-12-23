package aws

import (
	"net"
	"net/http"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awshttp "github.com/aws/aws-sdk-go-v2/aws/transport/http"
)

const (
	awsConnectTimeout = 3100 * time.Millisecond
	// Leaves room for a retry inside the 10s request deadline.
	awsResponseHeaderTimeout = 4 * time.Second
)

// NewHTTPClient returns the SDK HTTP client with bounded connection setup and wait for response headers.
func NewHTTPClient() *awshttp.BuildableClient {
	return awshttp.NewBuildableClient().
		WithDialerOptions(func(d *net.Dialer) { d.Timeout = awsConnectTimeout }).
		WithTransportOptions(func(tr *http.Transport) {
			// A timed-out HTTP/2 connection stays pooled, so the retry would reuse the dead one.
			tr.Protocols = new(http.Protocols)
			tr.Protocols.SetHTTP1(true)
			tr.TLSClientConfig.NextProtos = []string{"http/1.1"} // The SDK's transport already offers h2.
			tr.TLSHandshakeTimeout = awsConnectTimeout
			// Not WithReadTimeout: it also counts a pooled connection's idle time and resends healthy requests.
			tr.ResponseHeaderTimeout = awsResponseHeaderTimeout
		})
}

// WithHeaderTimeout returns cfg with its own wait for response headers; cfg must be loaded with NewHTTPClient.
func WithHeaderTimeout(cfg aws.Config, wait time.Duration) aws.Config {
	// Derived, not new: the SDK added the AWS_CA_BUNDLE roots to this client.
	cfg.HTTPClient = cfg.HTTPClient.(*awshttp.BuildableClient).
		WithTransportOptions(func(tr *http.Transport) { tr.ResponseHeaderTimeout = wait })
	return cfg
}
