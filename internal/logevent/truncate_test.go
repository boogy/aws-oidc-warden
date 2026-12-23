package logevent

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"testing"
)

func TestErrorAndReasonAttrsAreBounded(t *testing.T) {
	long := strings.Repeat("a", 1<<20)
	for _, key := range []string{"error", "reason"} {
		t.Run(key, func(t *testing.T) {
			var buf bytes.Buffer
			attrs := []slog.Attr{slog.String(key, long)}
			Error(context.Background(), slog.New(slog.NewJSONHandler(&buf, nil)), JWKSFetchFailure, "failed", attrs...)
			if buf.Len() > 2*maxErrorAttrBytes || !strings.Contains(buf.String(), "...[truncated 1048576 bytes]") {
				t.Fatalf("line is %d bytes", buf.Len())
			}
			if attrs[0].Value.String() != long {
				t.Fatal("caller's attrs were modified")
			}
		})
	}
}
