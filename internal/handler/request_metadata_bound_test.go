package handler_test

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"testing"

	"github.com/aws/aws-lambda-go/events"
	"github.com/boogy/aws-oidc-warden/internal/config"
	"github.com/boogy/aws-oidc-warden/internal/handler"
	"github.com/boogy/aws-oidc-warden/internal/idp/idptest"
	"github.com/boogy/aws-oidc-warden/internal/logevent"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Caller-supplied path and user agent are bounded in logs, while routing still sees the full path.
func TestRequestMetadataLogBounded(t *testing.T) {
	long := strings.Repeat("a", 5000)
	type call func(t *testing.T, h handlerSet, path, ua string) int
	frontends := map[string]call{
		"apigateway": func(t *testing.T, h handlerSet, path, ua string) int {
			ev := events.APIGatewayProxyRequest{HTTPMethod: "GET", Path: path}
			ev.RequestContext.Identity.UserAgent = ua
			ev.RequestContext.DomainName = ua
			ev.RequestContext.RequestTime = ua
			r, err := h.apigw.Handler(context.Background(), ev)
			require.NoError(t, err)
			return r.StatusCode
		},
		"apigatewayv2": func(t *testing.T, h handlerSet, path, ua string) int {
			ev := events.APIGatewayV2HTTPRequest{RawPath: path}
			ev.RequestContext.HTTP.Method, ev.RequestContext.HTTP.UserAgent = "GET", ua
			r, err := h.apigwv2.Handler(context.Background(), ev)
			require.NoError(t, err)
			return r.StatusCode
		},
		"alb": func(t *testing.T, h handlerSet, path, ua string) int {
			ev := albEvent(map[string][]string{"user-agent": {ua}}, "")
			ev.HTTPMethod, ev.Path = "GET", path
			r, err := h.alb.Handler(context.Background(), ev)
			require.NoError(t, err)
			return r.StatusCode
		},
		"lambdaurl": func(t *testing.T, h handlerSet, path, ua string) int {
			ev := events.LambdaFunctionURLRequest{RawPath: path}
			ev.RequestContext.HTTP.Method, ev.RequestContext.HTTP.UserAgent = "GET", ua
			ev.RequestContext.DomainName, ev.RequestContext.Time = ua, ua
			r, err := h.lambdaurl.Handler(context.Background(), ev)
			require.NoError(t, err)
			return r.StatusCode
		},
	}
	tests := []struct {
		name, path, ua string
		wantInLog      []string
	}{
		{name: "oversize path and user agent", path: "/" + long + idpJWKSPath, ua: long},
		{name: "short values unchanged", path: "/prod" + idpJWKSPath, ua: "actions/oidc-client",
			wantInLog: []string{`"path":"/prod` + idpJWKSPath + `"`, `"userAgent":"actions/oidc-client"`}},
	}
	for name, fe := range frontends {
		for _, tc := range tests {
			t.Run(name+"/"+tc.name, func(t *testing.T) {
				var buf bytes.Buffer
				prev := slog.Default()
				slog.SetDefault(slog.New(logevent.NewHandler(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))))
				defer slog.SetDefault(prev)

				status := fe(t, newHandlerSet(t), tc.path, tc.ua)
				assert.Equal(t, 404, status, "a stage-prefixed IdP path must route as not found on the full path")
				logs := buf.String()
				require.Equal(t, 1, countEventLines(logs, "idp.path.not_found"))
				assert.False(t, strings.Contains(logs, strings.Repeat("a", 300)), "caller-sized value reached a log line")
				for _, want := range tc.wantInLog {
					assert.Contains(t, logs, want)
				}
			})
		}
	}
}

type handlerSet struct {
	apigw     *handler.AwsApiGateway
	apigwv2   *handler.AwsApiGatewayV2
	alb       *handler.AwsApplicationLoadBalancer
	lambdaurl *handler.AwsLambdaUrl
}

func newHandlerSet(t *testing.T) handlerSet {
	cfg := idpConfig(t, true, "")
	svc := idpService(t, cfg, &countingSigner{Signer: idptest.NewSigner(t)}, nil)
	p := config.NewStaticProvider(cfg)
	hs := handlerSet{
		apigw:     handler.NewAwsApiGateway(p, mockWI(t), idpClaims(nil), nil),
		apigwv2:   handler.NewAwsApiGatewayV2(p, mockWI(t), idpClaims(nil), nil),
		alb:       handler.NewAwsApplicationLoadBalancer(p, mockWI(t), idpClaims(nil), nil),
		lambdaurl: handler.NewAwsLambdaUrl(p, mockWI(t), idpClaims(nil), nil),
	}
	hs.apigw.WithIdP(svc)
	hs.apigwv2.WithIdP(svc)
	hs.alb.WithIdP(svc)
	hs.lambdaurl.WithIdP(svc)
	return hs
}
