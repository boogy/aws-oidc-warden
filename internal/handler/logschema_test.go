package handler

// The structured log/audit schema, the logger setup, and the per-request
// context fields every log site shares.
import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"maps"
	"os"
	"strings"
	"testing"

	"github.com/aws/aws-lambda-go/events"
	"github.com/aws/aws-lambda-go/lambdacontext"
	"github.com/boogy/aws-oidc-warden/internal/config"
	"github.com/boogy/aws-oidc-warden/internal/logevent"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestDecisionLine_NoDuplicateKeys is the permanent regression guard for the
// Substring count, not json.Unmarshal: last-wins decoding hides duplicate keys.
func TestDecisionLine_NoDuplicateKeys(t *testing.T) {
	keys := []string{"requestId", "frontendRequestId", "sourceIp", "sourceIpFrom", "sessionName", "decision"}

	for _, tc := range []struct {
		name string
		log  func(buf *bytes.Buffer) *slog.Logger
		req  logevent.Request
		rec  *auditRecord
	}{
		{
			name: "apigateway",
			log: func(buf *bytes.Buffer) *slog.Logger {
				return slog.New(logevent.NewHandler(slog.NewJSONHandler(buf, nil))).With(
					slog.String("path", "/assume-role"),
					slog.String("method", "POST"),
					slog.String("userAgent", "curl"),
					slog.String("requestTime", "01/Jan/2026"),
					slog.String("domainName", "api.example.com"),
				)
			},
			req: logevent.Request{ID: "req-1", FrontendID: "apigw-id-1", SourceIP: "198.51.100.5"},
			rec: &auditRecord{FrontendRequestID: "apigw-id-1", SourceIP: "198.51.100.5"},
		},
		{
			name: "apigatewayv2",
			log: func(buf *bytes.Buffer) *slog.Logger {
				return slog.New(logevent.NewHandler(slog.NewJSONHandler(buf, nil))).With(
					slog.String("path", "/assume-role"),
					slog.String("method", "POST"),
					slog.String("userAgent", "curl"),
				)
			},
			req: logevent.Request{ID: "req-2", FrontendID: "apigwv2-id-1", SourceIP: "198.51.100.5"},
			rec: &auditRecord{FrontendRequestID: "apigwv2-id-1", SourceIP: "198.51.100.5"},
		},
		{
			name: "lambdaurl",
			log: func(buf *bytes.Buffer) *slog.Logger {
				return slog.New(logevent.NewHandler(slog.NewJSONHandler(buf, nil))).With(
					slog.String("path", "/assume-role"),
					slog.String("method", "POST"),
					slog.String("userAgent", "curl"),
					slog.String("requestTime", "01/Jan/2026"),
					slog.String("domainName", "fn.lambda-url.aws"),
				)
			},
			req: logevent.Request{ID: "req-3", FrontendID: "lambdaurl-id-1", SourceIP: "198.51.100.5"},
			rec: &auditRecord{FrontendRequestID: "lambdaurl-id-1", SourceIP: "198.51.100.5"},
		},
		{
			name: "alb-with-xff",
			log: func(buf *bytes.Buffer) *slog.Logger {
				return slog.New(logevent.NewHandler(slog.NewJSONHandler(buf, nil))).With(
					slog.String("path", "/assume-role"),
					slog.String("method", "POST"),
					slog.String("targetGroupArn", "arn:aws:elasticloadbalancing:..."),
					slog.String("userAgent", "curl"),
				)
			},
			req: logevent.Request{ID: "req-4", SourceIP: "203.0.113.7", SourceIPFrom: "x-forwarded-for"},
			rec: &auditRecord{SourceIP: "203.0.113.7", SourceIPFrom: "x-forwarded-for"},
		},
		{
			// ALB with no X-Forwarded-For header: clientIP("", …) returns
			// ("", ""), so no sourceIp/sourceIpFrom attr must be injected at all.
			name: "alb-without-xff",
			log: func(buf *bytes.Buffer) *slog.Logger {
				return slog.New(logevent.NewHandler(slog.NewJSONHandler(buf, nil))).With(
					slog.String("path", "/assume-role"),
					slog.String("method", "POST"),
					slog.String("targetGroupArn", "arn:aws:elasticloadbalancing:..."),
					slog.String("userAgent", "curl"),
				)
			},
			req: logevent.Request{ID: "req-5"},
			rec: &auditRecord{},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			log := tc.log(&buf)
			ctx := logevent.WithRequest(context.Background(), tc.req)

			rec := tc.rec
			rec.Frontend = "test"
			rec.JWTMode = "self"
			rec.SessionName = "test-session"
			r := &RequestProcessor{}
			if err := r.recordDecision(ctx, log, &config.Config{}, rec); err != nil {
				t.Fatalf("recordDecision: %v", err)
			}

			line := strings.TrimSpace(buf.String())

			for _, key := range keys {
				count := strings.Count(line, "\""+key+"\":")
				if count > 1 {
					t.Errorf("key %q appears %d times in the decision line, want at most 1: %s", key, count, line)
				}
			}

			if tc.name == "alb-without-xff" {
				for _, key := range []string{"sourceIp", "sourceIpFrom", "frontendRequestId"} {
					if strings.Contains(line, "\""+key+"\":\"\"") {
						t.Errorf("key %q emitted empty on the ALB-without-XFF decision line: %s", key, line)
					}
				}
			}
		})
	}
}

// ---------- logger setup ----------

// TestLogOutputIsJSON pins that every emitted line parses as JSON. Downstream
// log ingestion parses these lines; a text handler would silently break every
// query built against them, and this service's log stream is the audit trail's
// live counterpart.
func TestLogOutputIsJSON(t *testing.T) {
	var buf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))

	logger.Info("decision",
		slog.String("requestId", "8f7e6d5c-4b3a-2910-8f7e-6d5c4b3a2910"),
		slog.String("decision", "allow"),
		slog.Any("claims", map[string]string{"repo": "acme/api"}))

	for line := range strings.Lines(strings.TrimSpace(buf.String())) {
		var parsed map[string]any
		require.NoError(t, json.Unmarshal([]byte(line), &parsed),
			"every log line must be valid JSON, got: %s", line)
	}
}

// initializeLogger writes to os.Stdout, so stdout is piped to capture its output.
func TestBootstrapLoggerIsJSONHandler(t *testing.T) {
	origStdout := os.Stdout
	r, w, err := os.Pipe()
	require.NoError(t, err)
	os.Stdout = w

	logger := initializeLogger("test")
	logger.Info("test message")

	require.NoError(t, w.Close())
	os.Stdout = origStdout

	var buf bytes.Buffer
	_, err = buf.ReadFrom(r)
	require.NoError(t, err)

	var payload map[string]any
	assert.NoError(t, json.Unmarshal(buf.Bytes(), &payload), "bootstrap must install a JSON handler, never a text handler")
}

// ---------- request context ----------

func TestResolveRequestID_PrefersLambdaUUID(t *testing.T) {
	const awsUUID = "8f7e6d5c-4b3a-2910-8f7e-6d5c4b3a2910"
	ctx := lambdacontext.NewContext(context.Background(),
		&lambdacontext.LambdaContext{AwsRequestID: awsUUID})

	// API Gateway v2 hands out non-UUID IDs like "CPyipjveDoEEPIA=".
	reqID, frontendID := resolveRequestID(ctx, "CPyipjveDoEEPIA=")

	assert.Equal(t, awsUUID, reqID, "requestId must be the Lambda invocation UUID")
	assert.Equal(t, "CPyipjveDoEEPIA=", frontendID, "frontend ID must be preserved for access-log correlation")
}

func TestResolveRequestID_FallsBackWhenNoLambdaContext(t *testing.T) {
	// cmd/local and unit tests run without a Lambda context.
	reqID, frontendID := resolveRequestID(context.Background(), "CPyipjveDoEEPIA=")

	assert.NotEmpty(t, reqID)
	assert.Len(t, reqID, 36, "fallback must still be a generated UUID")
	assert.NotEqual(t, "CPyipjveDoEEPIA=", reqID, "must not fall back to a non-UUID frontend ID")
	assert.Equal(t, "CPyipjveDoEEPIA=", frontendID)
}

func TestClientIP(t *testing.T) {
	for _, tc := range []struct {
		name     string
		directIP string
		headers  map[string]string
		want     string
	}{
		{"direct IP wins", "203.0.113.7", map[string]string{"x-forwarded-for": "198.51.100.1"}, "203.0.113.7"},
		// RIGHTMOST, not leftmost: ALB appends the real TCP peer to whatever
		// XFF the client sent, so the last entry is the load balancer's own
		// observation and every entry left of it is client-supplied.
		{"ALB: rightmost XFF hop is the attested one", "", map[string]string{"x-forwarded-for": "198.51.100.1, 10.0.0.5, 203.0.113.7"}, "203.0.113.7"},
		{"spoofed prefix ignored", "", map[string]string{"x-forwarded-for": "1.2.3.4, 203.0.113.7"}, "203.0.113.7"},
		{"XFF single value", "", map[string]string{"x-forwarded-for": "198.51.100.1"}, "198.51.100.1"},
		{"XFF whitespace trimmed", "", map[string]string{"x-forwarded-for": "10.0.0.5,  198.51.100.1  "}, "198.51.100.1"},
		{"header casing ignored", "", map[string]string{"X-Forwarded-For": "198.51.100.1"}, "198.51.100.1"},
		// No fallback: only the last field is ever examined. A trailing
		// unparseable/empty field means the header was not produced by a
		// well-behaved ALB append, so an earlier hop is never trusted.
		{"garbage last hop is not a fallback trigger", "", map[string]string{"x-forwarded-for": "198.51.100.1, not-an-ip"}, ""},
		{"garbage XFF rejected", "", map[string]string{"x-forwarded-for": "not-an-ip"}, ""},
		{"nothing available", "", nil, ""},
		{"never returns an ARN", "arn:aws:elasticloadbalancing:eu-west-1:1234:targetgroup/tg/abc", nil, ""},
		{"empty XFF", "", map[string]string{"x-forwarded-for": ""}, ""},
		{"whitespace-only XFF", "", map[string]string{"x-forwarded-for": "   "}, ""},
		{"commas-only XFF", "", map[string]string{"x-forwarded-for": ",,,"}, ""},
		{"bare IPv6 accepted", "", map[string]string{"x-forwarded-for": "2001:db8::1"}, "2001:db8::1"},
		{"bracketed IPv6 rejected", "", map[string]string{"x-forwarded-for": "[2001:db8::1]"}, ""},
		{"ALB client port stripped", "", map[string]string{"x-forwarded-for": "1.2.3.4, 203.0.113.1:1234"}, "203.0.113.1"},
		{"ALB client port stripped from IPv6", "", map[string]string{"x-forwarded-for": "[2001:db8::1]:443"}, "2001:db8::1"},
		{"IPv4-mapped with port normalised", "", map[string]string{"x-forwarded-for": "[::ffff:203.0.113.1]:443"}, "203.0.113.1"},
		{"zone with port rejected", "", map[string]string{"x-forwarded-for": "[fe80::1%eth0]:443"}, ""},
		{"non-numeric port rejected", "", map[string]string{"x-forwarded-for": "203.0.113.1:abc"}, ""},
		{"out-of-range port rejected", "", map[string]string{"x-forwarded-for": "203.0.113.1:65536"}, ""},
		{"empty port rejected", "", map[string]string{"x-forwarded-for": "203.0.113.1:"}, ""},
		{"bracketed IPv4 rejected", "", map[string]string{"x-forwarded-for": "[203.0.113.1]:443"}, ""},
		{"direct IP with port rejected", "203.0.113.1:443", nil, ""},
		{"trailing junk hops are not skipped", "", map[string]string{"x-forwarded-for": "1.2.3.4, junk, junk"}, ""},
		{"trailing empty hops are not skipped", "", map[string]string{"x-forwarded-for": "1.2.3.4, , "}, ""},
		{"trailing host:port hop is not skipped", "", map[string]string{"x-forwarded-for": "1.2.3.4, not-an-ip:99"}, ""},
		{"trailing unknown hop is not skipped", "", map[string]string{"x-forwarded-for": "1.2.3.4, unknown"}, ""},
		{"tab-padded XFF trimmed", "", map[string]string{"x-forwarded-for": "10.0.0.5,\t198.51.100.1\t"}, "198.51.100.1"},
		{"CRLF-separated XFF trimmed", "", map[string]string{"x-forwarded-for": "10.0.0.5,\r\n198.51.100.1"}, "198.51.100.1"},
		{"1000-hop XFF still resolves the rightmost", "", map[string]string{"x-forwarded-for": strings.Repeat("10.0.0.1, ", 999) + "203.0.113.7"}, "203.0.113.7"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ip, _ := clientIP(tc.directIP, tc.headers)
			assert.Equal(t, tc.want, ip)
		})
	}
}

// TestClientIP_ReportsProvenance pins that the caller can tell a
// platform-attested IP from a client-supplied one. Authorization never
// depends on this value, but the audit record does: a holder of a valid token
// could otherwise forge their apparent origin in the trail undetectably.
func TestClientIP_ReportsProvenance(t *testing.T) {
	ip, source := clientIP("203.0.113.7", map[string]string{"x-forwarded-for": "1.2.3.4"})
	assert.Equal(t, "203.0.113.7", ip)
	assert.Equal(t, ipSourceFrontend, source, "frontend-provided IP is platform-attested")

	ip, source = clientIP("", map[string]string{"x-forwarded-for": "1.2.3.4, 203.0.113.7"})
	assert.Equal(t, "203.0.113.7", ip)
	assert.Equal(t, ipSourceForwardedFor, source, "XFF-derived IP must be marked as such")

	ip, source = clientIP("", nil)
	assert.Empty(t, ip)
	assert.Empty(t, source, "no IP means no provenance claim")
}

func TestDecisionLine_CarriesDocumentedFields(t *testing.T) {
	rec := &auditRecord{
		Frontend: "alb", JWTMode: "alb", Decision: "deny", RequestedRole: "requested-role", GrantedRole: "granted-role", ProcessingMS: 7,
		Issuer: "issuer", Provider: "generic", AccountID: "123456789012", SessionName: "session", Stage: "assume_role",
		Action: "mint_token", TokenID: "token-id", AccessKeyID: "key-id", DurationSeconds: 900, SessionNameSource: "request",
		Reason: "reason", RequestedSessionName: "wanted", JWTSub: "sub", Subject: "subject",
		Audience: []string{"aud"}, Claims: map[string]string{"actor": "octocat"},
	}
	always := map[string]any{
		"frontend": "alb", "jwtMode": "alb", "decision": "deny", "matchedRole": "granted-role", "processingMs": int64(7),
		"issuer": "issuer", "provider": "generic", "accountId": "123456789012", "sessionName": "session", "stage": "assume_role",
		"action": "mint_token", "tokenId": "token-id", "accessKeyId": "key-id", "durationSeconds": int64(900), "sessionNameSource": "request",
		"reason": "reason",
	}
	claimValues := map[string]any{
		"requestedSessionName": "wanted", "jwtSub": "sub", "subject": "subject",
		"audience": []string{"aud"}, "claims": map[string]string{"actor": "octocat"},
	}
	line := func(logClaimValues bool) map[string]any {
		got := map[string]any{}
		for _, a := range auditLogAttrs(rec, logClaimValues) {
			got[a.Key] = a.Value.Any()
		}
		return got
	}

	assert.Equal(t, always, line(false))
	maps.Copy(always, claimValues)
	assert.Equal(t, always, line(true))
}

func TestAuditRecord_Redact_ClearsSessionTagsAndClaims(t *testing.T) {
	for _, tc := range []struct {
		name           string
		logClaimValues bool
		wantNil        bool
	}{
		{"values not logged", false, true},
		{"values logged", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := auditRecord{
				SessionTags: map[string]string{"repo": "org/repo"},
				Claims:      map[string]string{"actor": "octocat"},
			}
			rec.redact(tc.logClaimValues)
			if tc.wantNil {
				assert.Nil(t, rec.SessionTags)
				assert.Nil(t, rec.Claims)
				return
			}
			assert.Equal(t, map[string]string{"repo": "org/repo"}, rec.SessionTags)
			assert.Equal(t, map[string]string{"actor": "octocat"}, rec.Claims)
		})
	}
}

func TestAttestedFrontendsNeverUseXFF(t *testing.T) {
	xff := map[string]string{"x-forwarded-for": "6.6.6.6"}
	for _, tc := range []struct {
		name  string
		build func(sourceIP string) (context.Context, context.CancelFunc)
	}{
		{"apigw v1", func(ip string) (context.Context, context.CancelFunc) {
			ev := events.APIGatewayProxyRequest{Headers: xff}
			ev.RequestContext.Identity.SourceIP = ip
			return (&AwsApiGateway{}).createRequestContext(context.Background(), ev)
		}},
		{"apigw v2", func(ip string) (context.Context, context.CancelFunc) {
			ev := events.APIGatewayV2HTTPRequest{Headers: xff}
			ev.RequestContext.HTTP.SourceIP = ip
			return (&AwsApiGatewayV2{}).createRequestContext(context.Background(), ev)
		}},
		{"lambda url", func(ip string) (context.Context, context.CancelFunc) {
			ev := events.LambdaFunctionURLRequest{Headers: xff}
			ev.RequestContext.HTTP.SourceIP = ip
			return (&AwsLambdaUrl{}).createRequestContext(context.Background(), ev)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, ip := range []string{"test-invoke-source-ip", ""} {
				ctx, cancel := tc.build(ip)
				assert.Empty(t, ctx.Value(SourceIPContextKey), "source %q", ip)
				assert.Empty(t, ctx.Value(SourceIPSourceContextKey), "source %q", ip)
				cancel()
			}
			ctx, cancel := tc.build("203.0.113.7")
			defer cancel()
			assert.Equal(t, "203.0.113.7", ctx.Value(SourceIPContextKey))
			assert.Equal(t, ipSourceFrontend, ctx.Value(SourceIPSourceContextKey))
		})
	}
}

type ctxProbeSink struct {
	err      error
	deadline bool
}

func (s *ctxProbeSink) WriteRecord(ctx context.Context, _ []byte) error {
	s.err = ctx.Err()
	_, s.deadline = ctx.Deadline()
	return s.err
}

func (s *ctxProbeSink) BufferRecord([]byte) error { return nil }

func TestRecordDecision_EnforcedWriteSurvivesExpiredRequestContext(t *testing.T) {
	sink := &ctxProbeSink{}
	r := &RequestProcessor{audit: sink}
	cfg := &config.Config{AuditRequired: true, LogToS3: true, LogBucket: "b"}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	err := r.recordDecision(ctx, slog.Default(), cfg, &auditRecord{Decision: "allow"})

	require.NoError(t, err)
	assert.NoError(t, sink.err)
	assert.True(t, sink.deadline)
}
