package aws

import (
	"context"
	"crypto/tls"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	awsv2 "github.com/aws/aws-sdk-go-v2/aws"
	awshttp "github.com/aws/aws-sdk-go-v2/aws/transport/http"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	kmstypes "github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const callerIdentityXML = `<GetCallerIdentityResponse><GetCallerIdentityResult><Account>111122223333</Account></GetCallerIdentityResult></GetCallerIdentityResponse>`

type pipeListener struct {
	conns chan net.Conn
	done  chan struct{}
}

func (l *pipeListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}
func (l *pipeListener) Close() error   { close(l.done); return nil }
func (l *pipeListener) Addr() net.Addr { return &net.UnixAddr{Name: "pipe"} }

func TestHTTPClient_SlowResponses(t *testing.T) {
	for _, tc := range []struct {
		name      string
		delays    []time.Duration // per attempt after the warm-up call
		wantSends int32
	}{
		{"a hung response is retried within the request deadline", []time.Duration{time.Minute, 0}, 2},
		{"a slow healthy response on an idle connection is sent once", []time.Duration{3500 * time.Millisecond}, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var sends atomic.Int32
				ln := &pipeListener{conns: make(chan net.Conn), done: make(chan struct{})}
				srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					_, _ = io.Copy(io.Discard, r.Body)
					if n := int(sends.Add(1)); n > 1 && n-2 < len(tc.delays) {
						select {
						case <-time.After(tc.delays[n-2]):
						case <-r.Context().Done():
							return
						}
					}
					w.Header().Set("Content-Type", "text/xml")
					_, _ = io.WriteString(w, callerIdentityXML)
				})}
				go func() { _ = srv.Serve(ln) }()

				tr := NewHTTPClient().WithTransportOptions(func(t *http.Transport) {
					t.Proxy = nil
					t.DialContext = func(context.Context, string, string) (net.Conn, error) {
						client, server := net.Pipe()
						ln.conns <- server
						return client, nil
					}
				}).GetTransport()
				client := sts.NewFromConfig(awsv2.Config{
					Region: "us-east-1", RetryMaxAttempts: 3, HTTPClient: &http.Client{Transport: tr},
					Credentials: credentials.NewStaticCredentialsProvider("a", "b", ""),
				}, func(o *sts.Options) { o.BaseEndpoint = awsv2.String("http://sts.test") })
				defer func() { tr.CloseIdleConnections(); _ = srv.Close(); synctest.Wait() }()

				call := func() error {
					ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
					defer cancel()
					_, err := client.GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
					return err
				}
				require.NoError(t, call())
				<-time.After(30 * time.Second)
				require.NoError(t, call())
				assert.Equal(t, tc.wantSends, sends.Load()-1)
			})
		})
	}
}

func TestHTTPClient_StaysOnHTTP1(t *testing.T) {
	var proto atomic.Value
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proto.Store(r.Proto)
		w.Header().Set("Content-Type", "text/xml")
		_, _ = io.WriteString(w, callerIdentityXML)
	}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()
	client := sts.NewFromConfig(awsv2.Config{
		Region: "us-east-1", RetryMaxAttempts: 1,
		Credentials: credentials.NewStaticCredentialsProvider("a", "b", ""),
		HTTPClient: NewHTTPClient().WithTransportOptions(func(tr *http.Transport) {
			tr.TLSClientConfig.RootCAs = srv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
		}),
	}, func(o *sts.Options) { o.BaseEndpoint = &srv.URL })
	_, err := client.GetCallerIdentity(t.Context(), &sts.GetCallerIdentityInput{})
	require.NoError(t, err)
	assert.Equal(t, "HTTP/1.1", proto.Load())
}

func TestNewAwsServiceWrapper_BoundsConnections(t *testing.T) {
	t.Setenv("AWS_EC2_METADATA_DISABLED", "true")
	hc, ok := NewAwsServiceWrapper().cfg.HTTPClient.(*awshttp.BuildableClient)
	require.True(t, ok)
	assert.Equal(t, awsConnectTimeout, hc.GetDialer().Timeout)
	assert.Equal(t, awsConnectTimeout, hc.GetTransport().TLSHandshakeTimeout)
	assert.Equal(t, awsResponseHeaderTimeout, hc.GetTransport().ResponseHeaderTimeout)
	assert.GreaterOrEqual(t, hc.GetTransport().TLSClientConfig.MinVersion, uint16(tls.VersionTLS12))
}

func TestKMS_HeaderTimeoutFollowsSignTimeout(t *testing.T) {
	t.Setenv("AWS_EC2_METADATA_DISABLED", "true")
	for _, tc := range []struct{ signTimeout, want time.Duration }{
		{500 * time.Millisecond, time.Second},
		{2 * time.Second, time.Second},
		{5 * time.Second, 2500 * time.Millisecond},
		{time.Minute, awsResponseHeaderTimeout},
	} {
		t.Run(tc.signTimeout.String(), func(t *testing.T) {
			w := NewAwsServiceWrapper()
			hc, ok := w.KMS(tc.signTimeout).Options().HTTPClient.(*awshttp.BuildableClient)
			require.True(t, ok)
			assert.Equal(t, tc.want, hc.GetTransport().ResponseHeaderTimeout)
			assert.Equal(t, awsConnectTimeout, hc.GetDialer().Timeout)
			shared := w.cfg.HTTPClient.(*awshttp.BuildableClient)
			assert.Equal(t, awsResponseHeaderTimeout, shared.GetTransport().ResponseHeaderTimeout)
		})
	}
}

func TestKMS_TrustsCABundle(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		w.Header().Set("Content-Type", "application/x-amz-json-1.1")
		_, _ = io.WriteString(w, "{}")
	}))
	defer srv.Close()
	bundle := filepath.Join(t.TempDir(), "ca.pem")
	require.NoError(t, os.WriteFile(bundle, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o600))
	t.Setenv("AWS_CA_BUNDLE", bundle)
	t.Setenv("AWS_REGION", "us-east-1")
	t.Setenv("AWS_ACCESS_KEY_ID", "a")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "b")
	t.Setenv("AWS_ENDPOINT_URL_KMS", srv.URL)

	cfg, err := config.LoadDefaultConfig(t.Context(), config.WithHTTPClient(NewHTTPClient()))
	require.NoError(t, err)
	_, err = (&AwsServiceWrapper{cfg: cfg}).KMS(2*time.Second).Sign(t.Context(), &kms.SignInput{
		KeyId: awsv2.String("k"), Message: []byte("m"), SigningAlgorithm: kmstypes.SigningAlgorithmSpecEcdsaSha256,
	})
	require.NoError(t, err)
	require.EqualValues(t, 1, calls.Load())
}
