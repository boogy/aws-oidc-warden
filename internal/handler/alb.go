package handler

import (
	"context"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"os"
	"strings"

	"github.com/aws/aws-lambda-go/events"
	"github.com/boogy/aws-oidc-warden/internal/aws"
	"github.com/boogy/aws-oidc-warden/internal/cache"
	"github.com/boogy/aws-oidc-warden/internal/config"
	"github.com/boogy/aws-oidc-warden/internal/idp"
	"github.com/boogy/aws-oidc-warden/internal/logevent"
	"github.com/boogy/aws-oidc-warden/internal/validator"
)

// frontendALB identifies this adapter in audit records/logs.
const frontendALB = "alb"

// AwsApplicationLoadBalancer handles AWS Application Load Balancer requests
type AwsApplicationLoadBalancer struct {
	processor *RequestProcessor
	region    string
	albMode   bool // jwt_validation.mode is fixed at cold start
}

// NewAwsApplicationLoadBalancer creates a new Application Load Balancer handler. audit may be nil (see AuditSink).
func NewAwsApplicationLoadBalancer(provider *config.Provider, consumer aws.AwsConsumerInterface, extractor validator.ClaimsExtractorInterface, audit AuditSink) *AwsApplicationLoadBalancer {
	return &AwsApplicationLoadBalancer{
		processor: NewRequestProcessor(provider, consumer, extractor, audit, frontendALB),
		region:    os.Getenv("AWS_REGION"),
		albMode:   provider.Get().JWTValidation.Mode == "alb",
	}
}

// Handler is the Lambda function interface for Application Load Balancer
func (h *AwsApplicationLoadBalancer) Handler(ctx context.Context, event events.ALBTargetGroupRequest) (events.ALBTargetGroupResponse, error) {
	headers := albRequestHeaders(event)
	ctx, cancel := h.createRequestContext(ctx, headers)
	defer cancel()
	requestID, _ := ctx.Value(RequestIDContextKey).(string)

	log := requestLogger(
		slog.String("path", event.Path),
		slog.String("method", event.HTTPMethod),
		slog.String("targetGroupArn", event.RequestContext.ELB.TargetGroupArn),
		slog.String("userAgent", headerValue(headers, "user-agent")),
	)

	kind := h.processor.route(ctx, event.HTTPMethod, event.Path)
	if resp, ok := serveIdP(ctx, h.processor, kind, event.HTTPMethod, event.Path, log, h.newResponseWithHeaders); ok {
		return resp, nil
	}

	requestData, input, err := h.parseRequest(event, headers)
	if err != nil {
		logevent.Warn(ctx, log, logevent.RequestRejected, "request rejected", slog.String("reason", err.Error()))
		return h.respondError(ctx, err, http.StatusBadRequest)
	}

	credentials, err := h.processor.ProcessRequest(ctx, requestData, input, requestID, log)
	if err != nil {
		return h.respondError(ctx, err, http.StatusInternalServerError)
	}

	return h.respondJSON(ctx, credentials)
}

// albRequestHeaders folds repeated values with ", " so clientIP's rightmost-hop X-Forwarded-For rule still holds.
func albRequestHeaders(event events.ALBTargetGroupRequest) map[string]string {
	headers := make(map[string]string, len(event.Headers)+len(event.MultiValueHeaders))
	maps.Copy(headers, event.Headers)
	for name, values := range event.MultiValueHeaders {
		if len(values) == 0 {
			continue
		}
		headers[name] = strings.Join(values, ", ")
	}
	return headers
}

func (h *AwsApplicationLoadBalancer) createRequestContext(ctx context.Context, headers map[string]string) (context.Context, context.CancelFunc) {
	// The ALB event has no request ID or source IP field; empty args select the fallbacks.
	return newRequestContext(ctx, "", "", headers)
}

// parseRequest picks the extraction path from the configured mode, never from header presence.
func (h *AwsApplicationLoadBalancer) parseRequest(event events.ALBTargetGroupRequest, headers map[string]string) (*RequestData, validator.ExtractionInput, error) {
	body, err := eventBody(event.Body, event.IsBase64Encoded)
	if err != nil {
		return nil, validator.ExtractionInput{}, err
	}
	if !h.albMode {
		data, err := ParseRequestBody(body)
		if err != nil {
			return nil, validator.ExtractionInput{}, err
		}
		return data, validator.ExtractionInput{Token: data.Token}, nil
	}

	oidcData := headerValue(headers, "x-amzn-oidc-data")
	// Bound before body parsing to reject oversized ALB OIDC headers early.
	if len(oidcData) > MaxTokenLength {
		return nil, validator.ExtractionInput{}, fmt.Errorf("x-amzn-oidc-data header exceeds maximum allowed size: %w", ErrTokenTooLarge)
	}
	data, err := ParseRoleOnlyRequestBody(body)
	if err != nil {
		return nil, validator.ExtractionInput{}, err
	}
	return data, validator.ExtractionInput{ALBOIDCData: oidcData, AWSRegion: h.region}, nil
}

// newResponse builds this frontend's response type from a status and body.
func (h *AwsApplicationLoadBalancer) newResponse(statusCode int, body string) events.ALBTargetGroupResponse {
	return h.newResponseWithHeaders(statusCode, body, nil)
}

// newResponseWithHeaders sets both header maps: ALB reads only MultiValueHeaders when multi-value headers are enabled.
func (h *AwsApplicationLoadBalancer) newResponseWithHeaders(statusCode int, body string, extra map[string]string) events.ALBTargetGroupResponse {
	headers := mergeHeaders(extra)
	multi := make(map[string][]string, len(headers))
	for k, v := range headers {
		multi[k] = []string{v}
	}
	return events.ALBTargetGroupResponse{
		StatusCode:        statusCode,
		Headers:           headers,
		MultiValueHeaders: multi,
		Body:              body,
	}
}

// WithIdP enables the IdP routes and returns the handler.
func (h *AwsApplicationLoadBalancer) WithIdP(s *idp.Service) *AwsApplicationLoadBalancer {
	h.processor.WithIdP(s)
	return h
}

// WithReplayGuard sets the jti replay store and returns the handler.
func (h *AwsApplicationLoadBalancer) WithReplayGuard(g cache.ReplayGuard) *AwsApplicationLoadBalancer {
	h.processor.WithReplayGuard(g)
	return h
}

// respondError formats a response with an error message
func (h *AwsApplicationLoadBalancer) respondError(ctx context.Context, err error, statusCode int) (events.ALBTargetGroupResponse, error) {
	return errorResponse(ctx, err, statusCode, h.newResponse), nil
}

// respondJSON formats a successful response with credentials
func (h *AwsApplicationLoadBalancer) respondJSON(ctx context.Context, credentials *IssuedCredentials) (events.ALBTargetGroupResponse, error) {
	return successResponse(ctx, credentials, h.newResponse), nil
}
