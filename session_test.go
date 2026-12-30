package pkienginereceiver

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/collector/receiver/receivertest"
	"go.uber.org/zap"

	"github.com/cvdtang/pkienginereceiver/internal/metadata"
)

func TestNewVaultConfigSizesIdleConnectionPool(t *testing.T) {
	t.Parallel()

	cfg := createDefaultConfig().(*config)
	cfg.ConcurrencyLimit = 256

	assert.Equal(t, 256, newVaultConfig(*cfg).HttpClient.Transport.(*http.Transport).MaxIdleConnsPerHost)
}

// Ensures closing the session closes the idle connections of the secret store client.
func TestSessionCloseClosesIdleConnections(t *testing.T) {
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
	cfg.Auth.Token.Token = "test-token"
	session := newSession(cfg, zap.NewNop())

	_, err := session.client(ctx)
	require.NoError(t, err)
	require.NotNil(t, conn)

	session.close()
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
	cfg.Auth.Token.Token = "test-token"
	scraper := newPkiEngineScraper(cfg, receivertest.NewNopSettings(metadata.Type))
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

// Ensures a scrape can outlast its tokens when every other login is rejected.
func TestScrapeOutlastsTokens(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		const tokenTTL = 15 * time.Minute
		var logins atomic.Int64
		// The value of a token is the time it expires.
		store := roundTripperFunc(func(r *http.Request) (*http.Response, error) {
			status, body := http.StatusOK, `{"data":{}}`
			expires, err := time.Parse(time.RFC3339Nano, r.Header.Get("X-Vault-Token"))
			switch {
			case r.URL.Path == "/v1/auth/approle/login" && logins.Add(1)%2 == 0:
				status = http.StatusBadRequest
			case r.URL.Path == "/v1/auth/approle/login":
				body = fmt.Sprintf(`{"auth":{"client_token":%q,"lease_duration":%d}}`,
					time.Now().Add(tokenTTL).Format(time.RFC3339Nano), int(tokenTTL.Seconds()))
			case err != nil || time.Now().After(expires):
				status = http.StatusForbidden
			}

			return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
		})

		cfg := createDefaultConfig().(*config)
		cfg.Auth.Type = authTypeAppRole
		cfg.Auth.AppRole.RoleID = "test-role"
		cfg.Auth.AppRole.SecretID = "test-secret"
		session := newSession(cfg, zap.NewNop())
		session.storeConfig.HttpClient.Transport = store
		defer session.close()

		client, err := session.client(t.Context())
		require.NoError(t, err)

		for start := time.Now(); time.Since(start) < 20*tokenTTL; time.Sleep(10 * time.Second) {
			_, err := client.listMountPathsTypePki(t.Context())
			require.NoError(t, err, "after %s", time.Since(start))
		}
	})
}

type roundTripperFunc func(*http.Request) (*http.Response, error)

func (f roundTripperFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// Ensures a client that replaces a discarded one reuses its connection.
func TestSessionReusesConnectionOfDiscardedClient(t *testing.T) {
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
	cfg.Auth.Token.Token = "test-token"
	session := newSession(cfg, zap.NewNop())
	defer session.close()

	for range 2 {
		_, err := session.client(ctx)
		require.Error(t, err)
	}

	require.Len(t, conns, 2)
	assert.True(t, conns[1].Reused, "the second login should reuse the connection of the first")
}
