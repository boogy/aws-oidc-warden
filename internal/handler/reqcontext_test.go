package handler

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

func TestRequestContextExpiresAfterDefaultTimeout(t *testing.T) {
	ctx, cancel := newRequestContext(context.Background(), "", "", nil)
	defer cancel()
	deadline, ok := ctx.Deadline()
	assert.True(t, ok)
	assert.WithinDuration(t, time.Now().Add(DefaultTimeout), deadline, time.Second)
}
