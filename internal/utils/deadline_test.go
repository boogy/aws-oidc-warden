package utils

import (
	"testing"
	"time"

	"github.com/boogy/aws-oidc-warden/internal/utils/clocktest"
)

func TestPastDeadline(t *testing.T) {
	now := time.Now()
	for _, tc := range []struct {
		name     string
		now      time.Time
		deadline time.Time
		want     bool
	}{
		{"before on both clocks", now, now.Add(time.Second), false},
		{"exactly at the deadline", now, now, true},
		{"past on both clocks", now.Add(time.Second), now, true},
		{"monotonic clock stopped", clocktest.ShiftWall(t, now, time.Hour), now.Add(time.Minute), true},
		{"wall clock stepped back", clocktest.ShiftWall(t, now, -time.Hour), now.Add(-time.Minute), true},
		{"wall-only deadline", now, now.Round(0).Add(time.Minute), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := PastDeadline(tc.now, tc.deadline); got != tc.want {
				t.Errorf("PastDeadline = %v, want %v", got, tc.want)
			}
		})
	}
}
