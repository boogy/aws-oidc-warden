package aws

import (
	"context"
	"fmt"
	"log/slog"

	"github.com/aws/smithy-go/logging"
	"github.com/boogy/aws-oidc-warden/internal/logevent"
)

// SDKLogger sends the AWS SDK's own messages through logevent; the zero value is ready to use.
type SDKLogger struct {
	ctx context.Context
}

// WithContext implements logging.ContextLogger.
func (SDKLogger) WithContext(ctx context.Context) logging.Logger {
	return SDKLogger{ctx: ctx}
}

// Logf implements logging.Logger.
func (l SDKLogger) Logf(classification logging.Classification, format string, v ...any) {
	ctx := l.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	emit := logevent.Warn
	if classification == logging.Debug {
		emit = logevent.Debug
	}
	emit(ctx, nil, logevent.AWSSDKMessage, "AWS SDK message", slog.String("reason", fmt.Sprintf(format, v...)))
}
