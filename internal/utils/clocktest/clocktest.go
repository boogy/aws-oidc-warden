// Package clocktest builds times whose wall and monotonic readings disagree, for tests only.
package clocktest

import (
	"testing"
	"time"
	"unsafe"
)

// ShiftWall returns base with its wall reading moved by whole seconds of d and its monotonic reading kept.
func ShiftWall(tb testing.TB, base time.Time, d time.Duration) time.Time {
	tb.Helper()
	shifted := base
	// Mirrors time.Time: wall holds the seconds above 30 bits of nanoseconds.
	(*struct {
		wall uint64
		ext  int64
		loc  *time.Location
	})(unsafe.Pointer(&shifted)).wall += uint64(int64(d/time.Second)) << 30 // #nosec G103 -- test helper, layout checked below
	if shifted.Sub(base) != 0 || shifted.Round(0).Sub(base.Round(0)) != d {
		tb.Fatal("clocktest: base has no monotonic reading, or time.Time changed layout")
	}
	return shifted
}
