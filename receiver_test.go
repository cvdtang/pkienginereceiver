package pkienginereceiver

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/collector/component/componenttest"
	"go.opentelemetry.io/collector/receiver/receivertest"

	"github.com/cvdtang/pkienginereceiver/internal/metadata"
)

func TestNewVaultConfigSizesIdleConnectionPool(t *testing.T) {
	t.Parallel()

	cfg := createDefaultConfig().(*config)
	cfg.ConcurrencyLimit = 256

	assert.Equal(t, 256, newVaultConfig(*cfg).HttpClient.Transport.(*http.Transport).MaxIdleConnsPerHost)
}

func TestScraperCRLClientSizesIdleConnectionPool(t *testing.T) {
	t.Parallel()

	scraper, _ := createTestScraperWithConfig(t, func(cfg *config) {
		cfg.ConcurrencyLimit = 32
	})

	assert.Equal(t, 32, scraper.crlClient.Transport.(*http.Transport).MaxIdleConnsPerHost)
}

// Ensures shutdown closes the idle connections of the secret store client.
func TestScraperShutdownClosesIdleConnections(t *testing.T) {
	t.Parallel()

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		// Token lookup without TTL, so no renewal is started.
		_, _ = w.Write([]byte(`{"data":{"ttl":0}}`))
	}))
	defer server.Close()

	// Captures the connection of the token lookup.
	var conn net.Conn
	ctx := httptrace.WithClientTrace(t.Context(), &httptrace.ClientTrace{
		GotConn: func(info httptrace.GotConnInfo) { conn = info.Conn },
	})

	cfg := createDefaultConfig().(*config)
	cfg.Address = server.URL
	cfg.Auth.AuthToken.Token = "test-token"
	scraper := newPkiEngineScraper(cfg, receivertest.NewNopSettings(metadata.Type))

	require.NoError(t, scraper.start(ctx, componenttest.NewNopHost()))
	_, err := scraper.ensureSecretStore(ctx)
	require.NoError(t, err)
	require.NotNil(t, conn)

	require.NoError(t, scraper.shutdown(ctx))
	require.ErrorIs(t, conn.SetDeadline(time.Time{}), net.ErrClosed)
}

// Ensures the first login ends with the scrape context.
func TestScrapeLoginEndsWithScrapeContext(t *testing.T) {
	t.Parallel()

	release := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-release:
		}
	}))
	defer server.Close()
	defer close(release)

	cfg := createDefaultConfig().(*config)
	cfg.Address = server.URL
	cfg.Auth.AuthToken.Token = "test-token"
	scraper := newPkiEngineScraper(cfg, receivertest.NewNopSettings(metadata.Type))
	require.NoError(t, scraper.start(t.Context(), componenttest.NewNopHost()))
	defer func() { assert.NoError(t, scraper.shutdown(t.Context())) }()

	ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := scraper.scrape(ctx)
		done <- err
	}()

	select {
	case err := <-done:
		require.ErrorIs(t, err, context.DeadlineExceeded)
	case <-time.After(5 * time.Second):
		t.Fatal("the scrape did not end with its context")
	}
}

// Ensures a client that replaces a discarded one reuses its connection.
func TestScraperReusesConnectionOfDiscardedClient(t *testing.T) {
	t.Parallel()

	// A rejected token, so every login discards its client.
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
	}))
	defer server.Close()

	var conns []httptrace.GotConnInfo
	ctx := httptrace.WithClientTrace(t.Context(), &httptrace.ClientTrace{
		GotConn: func(info httptrace.GotConnInfo) { conns = append(conns, info) },
	})

	cfg := createDefaultConfig().(*config)
	cfg.Address = server.URL
	cfg.Auth.AuthToken.Token = "test-token"
	scraper := newPkiEngineScraper(cfg, receivertest.NewNopSettings(metadata.Type))
	require.NoError(t, scraper.start(t.Context(), componenttest.NewNopHost()))
	defer func() { assert.NoError(t, scraper.shutdown(t.Context())) }()

	for range 2 {
		_, err := scraper.ensureSecretStore(ctx)
		require.Error(t, err)
	}

	require.Len(t, conns, 2)
	assert.True(t, conns[1].Reused, "the second login should reuse the connection of the first")
}
