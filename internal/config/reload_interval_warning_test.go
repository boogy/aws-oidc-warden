package config

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestNegativeReloadIntervalWarns(t *testing.T) {
	for _, tc := range []struct {
		name     string
		interval time.Duration
		want     int
	}{
		{"negative", -5 * time.Minute, 1},
		{"zero disables on purpose", 0, 0},
		{"positive", 5 * time.Minute, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := wildcardCfg("acme/repo")
			c.ConfigReloadInterval = tc.interval
			logs := captureWarnings(t, func() { require.NoError(t, c.Validate()) })
			require.Equal(t, tc.want, countWarningCode(t, logs, "reload_interval_negative"), logs)
		})
	}
}
