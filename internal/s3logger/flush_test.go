package s3logger

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/s3"
	gtvcfg "github.com/boogy/aws-oidc-warden/internal/config"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// flakyS3 fails every PutObject while fail is set, and keeps each uploaded body.
type flakyS3 struct {
	mu      sync.Mutex
	fail    bool
	calls   int
	bodies  [][]byte
	block   chan struct{}
	blocked atomic.Bool
}

func (f *flakyS3) PutObject(_ context.Context, in *s3.PutObjectInput, _ ...func(*s3.Options)) (*s3.PutObjectOutput, error) {
	if f.block != nil {
		f.blocked.Store(true)
		<-f.block
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if f.fail {
		return nil, errors.New("s3 down")
	}
	b, _ := io.ReadAll(in.Body)
	f.bodies = append(f.bodies, b)
	return &s3.PutObjectOutput{}, nil
}

func (f *flakyS3) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

func newFlakyLogger(t *testing.T, batchSize int) (*S3Logger, *flakyS3) {
	t.Helper()
	l := NewS3Logger(&gtvcfg.Config{LogToS3: true, LogBucket: "b"})
	f := &flakyS3{}
	l.SetS3Client(f)
	l.SetS3ConfigOption(WithBatchSize(batchSize))
	return l, f
}

func pending(l *S3Logger) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.logBatch)
}

func gunzip(t *testing.T, b []byte) string {
	t.Helper()
	r, err := gzip.NewReader(bytes.NewReader(b))
	require.NoError(t, err)
	out, err := io.ReadAll(r)
	require.NoError(t, err)
	return string(out)
}

func TestFlushFailure_BackoffSkipsPerRequestRetries(t *testing.T) {
	l, f := newFlakyLogger(t, 2)
	l.flushBackoff = time.Hour
	f.fail = true

	require.NoError(t, l.BufferRecord([]byte("r0\n")))
	require.Error(t, l.BufferRecord([]byte("r1\n")), "first threshold flush reports the failure")
	for i := 2; i < 50; i++ {
		require.NoError(t, l.BufferRecord(fmt.Appendf(nil, "r%d\n", i)))
	}

	assert.Equal(t, 1, f.callCount(), "backoff must stop every request retrying the batch")
	assert.Equal(t, 50, pending(l), "failed records stay queued")
}

// slowS3 takes delay to store an object, or fails when ctx ends first.
type slowS3 struct {
	delay  time.Duration
	bodies [][]byte
}

func (s *slowS3) PutObject(ctx context.Context, in *s3.PutObjectInput, _ ...func(*s3.Options)) (*s3.PutObjectOutput, error) {
	select {
	case <-time.After(s.delay):
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	b, err := io.ReadAll(in.Body)
	s.bodies = append(s.bodies, b)
	return &s3.PutObjectOutput{}, err
}

func TestRequestFlushTimesOutBeforeTimerFlush(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := NewS3Logger(&gtvcfg.Config{})
		l.SetConfigSource(func() *gtvcfg.Config { return &gtvcfg.Config{LogToS3: true, LogBucket: "b"} })
		l.SetS3ConfigOption(WithBatchSize(2))
		f := &slowS3{delay: time.Hour}
		l.SetS3Client(f)

		require.NoError(t, l.BufferRecord([]byte("r0\n")))
		start := time.Now()
		require.ErrorIs(t, l.BufferRecord([]byte("r1\n")), context.DeadlineExceeded)
		assert.Equal(t, requestFlushTimeout, time.Since(start), "a hung bucket holds a request only briefly")
		assert.Equal(t, 2, pending(l), "timed-out records stay queued")

		start = time.Now()
		require.ErrorIs(t, l.Flush(), context.DeadlineExceeded)
		assert.Equal(t, DefaultTimeout, time.Since(start), "a flush outside a request keeps the full timeout")

		f.delay = requestFlushTimeout + time.Second
		require.NoError(t, l.Flush())
		require.Len(t, f.bodies, 1)
		assert.Equal(t, "r0\nr1\n", gunzip(t, f.bodies[0]), "a slow bucket still receives every record in order")
		assert.Zero(t, pending(l))
	})
}

func TestFlushFailure_RecoversAfterBackoffAndKeepsOrder(t *testing.T) {
	l, f := newFlakyLogger(t, 2)
	now := time.Unix(0, 0)
	l.timeNow = func() time.Time { return now }
	l.flushBackoff = time.Hour
	f.fail = true

	require.NoError(t, l.BufferRecord([]byte("a\n")))
	require.Error(t, l.BufferRecord([]byte("b\n")))

	f.mu.Lock()
	f.fail = false
	f.mu.Unlock()
	now = now.Add(time.Hour)
	require.NoError(t, l.BufferRecord([]byte("c\n")))

	require.Equal(t, 0, pending(l))
	require.Len(t, f.bodies, 1)
	assert.Equal(t, "a\nb\nc\n", gunzip(t, f.bodies[0]))
}

func TestFlushFailure_PendingIsCapped(t *testing.T) {
	l, f := newFlakyLogger(t, 1)
	l.flushBackoff = time.Hour
	f.fail = true

	total := maxPendingRecords + 100
	for i := range total {
		_ = l.BufferRecord(fmt.Appendf(nil, "r%d\n", i))
	}
	assert.Equal(t, maxPendingRecords, pending(l))

	l.mu.Lock()
	oldest, newest := string(l.logBatch[0]), string(l.logBatch[len(l.logBatch)-1])
	assert.Equal(t, 100, l.dropped)
	l.mu.Unlock()
	assert.Equal(t, "r100\n", oldest, "oldest records are dropped first")
	assert.Equal(t, fmt.Sprintf("r%d\n", total-1), newest)

	f.mu.Lock()
	f.fail = false
	f.mu.Unlock()
	require.NoError(t, l.Close())
	assert.Equal(t, 0, pending(l))
	l.mu.Lock()
	assert.Zero(t, l.dropped, "a successful flush reports and resets the drop count")
	l.mu.Unlock()
}

func TestClose_WaitsForInFlightFlush(t *testing.T) {
	l, f := newFlakyLogger(t, 1)
	f.block = make(chan struct{})

	done := make(chan error, 1)
	go func() { done <- l.BufferRecord([]byte("slow\n")) }()
	require.Eventually(t, f.blocked.Load, time.Second, time.Millisecond)

	closed := make(chan error, 1)
	go func() { closed <- l.Close() }()
	select {
	case err := <-closed:
		t.Fatalf("Close returned (%v) while an upload was still in flight", err)
	case <-time.After(20 * time.Millisecond):
	}

	close(f.block)
	require.NoError(t, <-done)
	require.NoError(t, <-closed)
	assert.Equal(t, 1, f.callCount())
}

func TestBufferRecord_DoesNotBlockWhileUploadInFlight(t *testing.T) {
	l, f := newFlakyLogger(t, 1)
	f.block = make(chan struct{})

	slow := make(chan error, 1)
	go func() { slow <- l.BufferRecord([]byte("slow\n")) }()
	require.Eventually(t, f.blocked.Load, time.Second, time.Millisecond)

	var returned atomic.Bool
	go func() {
		_ = l.BufferRecord([]byte("fast\n"))
		returned.Store(true)
	}()
	require.Eventually(t, returned.Load, time.Second, time.Millisecond, "BufferRecord stalled behind an in-flight upload")
	close(f.block)
	require.NoError(t, <-slow)
	require.NoError(t, l.Close())

	require.Len(t, f.bodies, 2)
	assert.Equal(t, "slow\n", gunzip(t, f.bodies[0]))
	assert.Equal(t, "fast\n", gunzip(t, f.bodies[1]), "a record queued during an upload must be flushed by Close")
}

func TestBufferRecord_CopiesCallerSlice(t *testing.T) {
	l, f := newFlakyLogger(t, 100)
	rec := []byte("original\n")
	require.NoError(t, l.BufferRecord(rec))
	copy(rec, "MUTATED!\n")
	require.NoError(t, l.Flush())

	require.Len(t, f.bodies, 1)
	assert.Equal(t, "original\n", gunzip(t, f.bodies[0]))
}

func TestCompressGzip_PooledWritersRoundTrip(t *testing.T) {
	var wg sync.WaitGroup
	for i := range 16 {
		wg.Go(func() {
			for j := range 50 {
				in := strings.Repeat(fmt.Sprintf("{\"w\":%d,\"j\":%d}\n", i, j), j+1)
				out, err := compressGzip([]byte(in))
				if !assert.NoError(t, err) {
					return
				}
				assert.Equal(t, in, gunzip(t, out))
			}
		})
	}
	wg.Wait()
}

func TestGenerateS3Key_UsesUTC(t *testing.T) {
	for _, tc := range []struct{ prefix, want string }{
		{"logs", "logs/2026/08/20/20260820-233045.json.gz"},
		{"/logs/", "logs/2026/08/20/20260820-233045.json.gz"},
		{"", "2026/08/20/20260820-233045.json.gz"},
		{"/", "2026/08/20/20260820-233045.json.gz"},
	} {
		l := NewS3Logger(&gtvcfg.Config{LogBucket: "b", LogPrefix: tc.prefix})
		l.SetS3ConfigOption(WithIncludeUUID(false))
		l.SetTimeNow(func() time.Time {
			return time.Date(2026, 8, 21, 1, 30, 45, 0, time.FixedZone("CEST", 2*60*60))
		})
		assert.Equal(t, tc.want, l.generateS3Key(), "prefix %q", tc.prefix)
	}
}

func TestBatchTimerFlushesAgedRecords(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := NewS3Logger(&gtvcfg.Config{})
		l.SetConfigSource(func() *gtvcfg.Config { return &gtvcfg.Config{LogToS3: true, LogBucket: "b"} })
		l.SetS3ConfigOption(WithBatchSize(10))
		l.SetS3ConfigOption(WithMaxBatchAge(time.Second))
		f := &slowS3{}
		l.clientFactory = func(context.Context) (s3ClientInterface, error) { return f, nil }

		require.NoError(t, l.BufferRecord([]byte("r0\n")))
		time.Sleep(time.Second)
		synctest.Wait()
		assert.Len(t, f.bodies, 1)

		require.NoError(t, l.BufferRecord([]byte("r1\n")))
		time.Sleep(time.Second)
		synctest.Wait()
		assert.Len(t, f.bodies, 2, "the timer must run again after a flush")
		require.NoError(t, l.Close())
	})
}
