package handler

import (
	"errors"
	"strings"
	"testing"
)

func TestErrorReasonIsCapped(t *testing.T) {
	for _, tc := range []struct {
		name, msg string
		truncated bool
	}{
		{"short", "jwt parse error: token is expired", false},
		{"at limit", strings.Repeat("a", maxErrorReasonBytes), false},
		{"oversized echo", "jwt parse error: " + strings.Repeat("<", 12000), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := &auditRecord{}
			rec.setErrorReason("extract", errors.New(tc.msg))
			for _, got := range []string{rec.Reason, rec.reasonAttr(true).Value.String()} {
				if !tc.truncated && got != tc.msg {
					t.Fatalf("reason changed: %d bytes", len(got))
				}
				if tc.truncated && (len(got) > maxErrorReasonBytes+40 || !strings.Contains(got, "[truncated ")) {
					t.Fatalf("reason not capped: %d bytes", len(got))
				}
			}
		})
	}
}
