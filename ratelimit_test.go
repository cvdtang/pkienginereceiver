package pkienginereceiver

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Ensures the wait is floored at one second plus jitter when no Retry-After header is present.
func TestRetryWait_FloorsAtOneSecond(t *testing.T) {
	t.Parallel()

	wait := retryWait(http.Header{})
	assert.GreaterOrEqual(t, wait, time.Second)
	assert.LessOrEqual(t, wait, time.Second+rateLimitWaitJitterMax)
}

// Ensures a server-suggested Retry-After duration plus jitter is honored.
func TestRetryWait_HonorsServerSuggestedWait(t *testing.T) {
	t.Parallel()

	header := http.Header{}
	header.Set("Retry-After", "3")

	wait := retryWait(header)
	assert.GreaterOrEqual(t, wait, 3*time.Second)
	assert.LessOrEqual(t, wait, 3*time.Second+rateLimitWaitJitterMax)
}

// Ensures the sleep blocks for the full requested duration when the context stays alive.
func TestSleepCtx_SleepsFullDuration(t *testing.T) {
	t.Parallel()

	start := time.Now()
	require.True(t, sleepCtx(t.Context(), 20*time.Millisecond))
	assert.GreaterOrEqual(t, time.Since(start), 20*time.Millisecond)
}

// Ensures a zero or negative duration returns immediately.
func TestSleepCtx_ZeroDuration(t *testing.T) {
	t.Parallel()

	assert.True(t, sleepCtx(t.Context(), 0))
}

// Ensures the sleep returns false when the context is cancelled before the duration elapses.
func TestSleepCtx_Cancelled(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	assert.False(t, sleepCtx(ctx, time.Minute))
}
