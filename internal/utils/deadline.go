package utils

import "time"

// PastDeadline reports expiry on either clock: the monotonic one can stop while a host is suspended.
func PastDeadline(now, deadline time.Time) bool {
	return !now.Before(deadline) || !now.Round(0).Before(deadline.Round(0))
}
