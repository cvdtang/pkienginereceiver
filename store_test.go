package pkienginereceiver

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	vaultapi "github.com/hashicorp/vault/api"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
)

func newTestVault(t *testing.T, serverURL string) *vault {
	t.Helper()

	config := vaultapi.DefaultConfig()
	config.Address = serverURL

	client, err := vaultapi.NewClient(config)
	require.NoError(t, err)
	client.SetToken("test-token")
	client.SetMaxRetries(0)
	client.SetCheckRetry(rateLimitCheckRetry)

	return &vault{
		logger:         zap.NewNop(),
		client:         client,
		requestTimeout: 5 * time.Second,
	}
}

// Returns a context carrying a fresh throttled counter,
// mirroring how the scraper attaches the per-scrape counter in scrape().
func ctxWithRateObserver(t *testing.T) (context.Context, *atomic.Int64) {
	t.Helper()

	throttled := new(atomic.Int64)

	return withRateLimitCounter(t.Context(), throttled), throttled
}

func vaultJSONResponse(w http.ResponseWriter, body string) {
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(body))
}

// Ensures listMountPathsTypePki reports an error when the sys/mounts response carries no data.
func TestVaultListMountPathsTypePkiEmptyData(t *testing.T) {
	t.Parallel()

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		vaultJSONResponse(w, `{}`)
	}))
	defer server.Close()

	v := newTestVault(t, server.URL)
	_, err := v.listMountPathsTypePki(t.Context())
	require.Error(t, err)
	require.Contains(t, err.Error(), "data from server response is empty")
}

// Ensures empty bodies and missing list paths yield no data without an error, preserving SDK semantics.
func TestVaultEmptyAndNotFoundResponses(t *testing.T) {
	t.Parallel()

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/pki/cert/empty":
			w.WriteHeader(http.StatusNoContent)
		case "/v1/pki/certs":
			w.WriteHeader(http.StatusNotFound)
			vaultJSONResponse(w, `{"errors":[]}`)
		default:
			w.WriteHeader(http.StatusInternalServerError)
			vaultJSONResponse(w, `{"errors":["boom"]}`)
		}
	}))
	defer server.Close()

	v := newTestVault(t, server.URL)

	cert, err := v.readCertificate(t.Context(), "pki/", "empty")
	require.NoError(t, err)
	assert.Nil(t, cert)

	serials, err := v.listCertificates(t.Context(), "pki/")
	require.NoError(t, err)
	assert.Empty(t, serials)

	_, err = v.readIssuer(t.Context(), "pki/", "fails")
	require.ErrorContains(t, err, "boom")
}

// Ensures a 429 response is retried after the wait floor and counted once by the rate observer.
func TestVaultRetriesRateLimitedRequest(t *testing.T) {
	t.Parallel()

	var calls atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			w.WriteHeader(http.StatusTooManyRequests)
			vaultJSONResponse(w, `{"errors":["rate limit quota exceeded"]}`)

			return
		}

		vaultJSONResponse(w, `{"data":{"path":"http://example.com/v1/pki","aia_path":"http://example.com/v1/pki"}}`)
	}))
	defer server.Close()

	v := newTestVault(t, server.URL)
	ctx, observer := ctxWithRateObserver(t)

	start := time.Now()
	clusterCfg, err := v.readClusterConfiguration(ctx, "pki/")
	require.NoError(t, err)
	require.NotNil(t, clusterCfg)

	// The loop waits the one-second floor plus jitter before retrying.
	assert.GreaterOrEqual(t, time.Since(start), time.Second)
	assert.Less(t, time.Since(start), 3*time.Second)

	assert.Equal(t, int64(1), observer.Load())
}

// Ensures the retry loop stops with DeadlineExceeded when rate limited responses persist past the request timeout.
func TestVaultRateLimitedRequestTimesOut(t *testing.T) {
	t.Parallel()

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", "0")
		w.WriteHeader(http.StatusTooManyRequests)
		vaultJSONResponse(w, `{"errors":["rate limit quota exceeded"]}`)
	}))
	defer server.Close()

	v := newTestVault(t, server.URL)
	v.requestTimeout = 300 * time.Millisecond
	ctx, observer := ctxWithRateObserver(t)

	start := time.Now()
	_, err := v.readClusterConfiguration(ctx, "pki/")
	require.ErrorIs(t, err, context.DeadlineExceeded)
	assert.GreaterOrEqual(t, time.Since(start), 300*time.Millisecond)

	assert.Equal(t, int64(1), observer.Load())
}
