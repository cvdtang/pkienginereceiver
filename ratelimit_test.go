package pkienginereceiver

import (
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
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
