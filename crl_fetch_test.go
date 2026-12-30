package pkienginereceiver

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
)

func newTestCRLFetcher(options crlConfig) *crlFetcher {
	return newCRLFetcher(&config{Crl: options}, zap.NewNop())
}

// Ensures every worker can keep its connection to the same CRL host.
func TestCRLFetcherSizesIdleConnectionPool(t *testing.T) {
	t.Parallel()

	fetcher := newCRLFetcher(&config{ConcurrencyLimit: 32}, zap.NewNop())

	assert.Equal(t, 32, fetcher.client.Transport.(*http.Transport).MaxIdleConnsPerHost)
}

// Ensures a CRL fetch that timed out is retried while the scrape is still running.
func TestCRLFetcherRetriesTimeout(t *testing.T) {
	t.Parallel()

	data := createTestCrlData(t)
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if requests.Add(1) == 1 {
			<-r.Context().Done()

			return
		}
		_, _ = w.Write(data)
	}))
	defer server.Close()

	fetcher := newTestCRLFetcher(crlConfig{
		Timeout:       500 * time.Millisecond,
		Retries:       1,
		RetryInterval: time.Millisecond,
	})
	defer fetcher.client.CloseIdleConnections()

	assert.Equal(t, crlProcessed, fetcher.collect(t.Context(), server.URL, crl{}).status)
	assert.EqualValues(t, 2, requests.Load())
}

// Ensures the end of a scrape ends the wait between two attempts.
func TestCRLFetcherRetryWaitEndsWithScrape(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		time.AfterFunc(100*time.Millisecond, cancel)
	}))
	defer server.Close()

	fetcher := newTestCRLFetcher(crlConfig{
		Timeout:       time.Minute,
		Retries:       1,
		RetryInterval: time.Minute,
	})
	defer fetcher.client.CloseIdleConnections()

	start := time.Now()
	_, err := fetcher.fetch(ctx, zap.NewNop(), server.URL, validators{})
	require.ErrorIs(t, err, context.Canceled)
	assert.Less(t, time.Since(start), 10*time.Second)
}
