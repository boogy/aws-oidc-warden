package s3logger

import (
	"context"
	"testing"

	"github.com/aws/aws-sdk-go-v2/service/s3"
	gtvcfg "github.com/boogy/aws-oidc-warden/internal/config"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestClose_BatchTimerDoesNotRearm(t *testing.T) {
	l := NewS3Logger(&gtvcfg.Config{LogToS3: true, LogBucket: "audit-bucket"})
	l.SetS3Client(&bucketCapturingS3{})
	require.NoError(t, l.Close())

	l.onBatchTimer()
	l.initMu.Lock()
	l.startBatchTimerLocked()
	timer := l.batchTimer
	l.initMu.Unlock()

	assert.Nil(t, timer)
}

type cancelAwareS3 struct{ puts int }

func (c *cancelAwareS3) PutObject(ctx context.Context, _ *s3.PutObjectInput, _ ...func(*s3.Options)) (*s3.PutObjectOutput, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	c.puts++
	return &s3.PutObjectOutput{}, nil
}

func TestClose_UploadsLastBatch(t *testing.T) {
	l := NewS3Logger(&gtvcfg.Config{LogToS3: true, LogBucket: "audit-bucket"})
	f := &cancelAwareS3{}
	l.SetS3Client(f)
	require.NoError(t, l.BufferRecord([]byte("r0\n")))
	require.NoError(t, l.Close())
	require.Equal(t, 1, f.puts)
}
