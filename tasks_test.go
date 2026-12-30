package pkienginereceiver

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

// Tracks the maximum number of concurrently running calls.
type inFlightTracker struct {
	current atomic.Int64
	max     atomic.Int64
}

func (tr *inFlightTracker) enter() {
	current := tr.current.Add(1)
	for {
		prev := tr.max.Load()
		if current <= prev || tr.max.CompareAndSwap(prev, current) {
			return
		}
	}
}

func (tr *inFlightTracker) leave() {
	tr.current.Add(-1)
}

// Ensures a scrape never exceeds the task limit and cannot deadlock.
func TestScrapeTaskLimit(t *testing.T) {
	t.Parallel()

	crlDER := createTestCrlData(t)
	_, issuerPEM := getTestCertDataWithOU(t, "Issuer", "CA")
	_, leafPEM := getTestCertDataWithOU(t, testLeafCommonName, "App")

	for _, limit := range []int{1, 2, 3} {
		t.Run(fmt.Sprintf("limit=%d", limit), func(t *testing.T) {
			t.Parallel()

			var tracker inFlightTracker
			work := func() {
				tracker.enter()
				defer tracker.leave()
				time.Sleep(200 * time.Microsecond)
			}
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				work()
				_, _ = w.Write(crlDER)
			}))
			defer server.Close()

			const mounts, issuers, leafs = 30, 3, 5
			scraper, mockSecretStore := createTestScraperWithConfig(t, func(cfg *config) {
				cfg.Leaf.Enabled = true
				cfg.ConcurrencyLimit = limit
			})
			mountPaths := make([]string, mounts)
			for i := range mounts {
				mountPaths[i] = fmt.Sprintf("pki%d/", i)
			}
			track := func(mock.Arguments) { work() }
			mockSecretStore.On("listMountPathsTypePki", mock.Anything).Return(mountPaths, nil)
			mockSecretStore.On("readClusterConfiguration", mock.Anything, mock.Anything).Run(track).Return(newTestClusterConfigData(), nil)
			mockSecretStore.On("readURLConfiguration", mock.Anything, mock.Anything).Run(track).Return(&urlConfigData{}, nil)
			mockSecretStore.On("listCertificates", mock.Anything, mock.Anything).Run(track).Return([]string{"01", "02", "03", "04", "05"}, nil)
			mockSecretStore.On("listIssuers", mock.Anything, mock.Anything).Run(track).Return([]issuerRef{{id: "a"}, {id: "b"}, {id: "c"}}, nil)
			mockSecretStore.On("readIssuer", mock.Anything, mock.Anything, mock.Anything).Run(track).Return(
				func(_ context.Context, mount string, id string) *issuerData {
					return &issuerData{
						Certificate: string(issuerPEM),
						KeyID:       json.RawMessage(`"key"`),
						// Shared by all mounts, by the issuers of a mount and per issuer.
						CRLDistributionPoints: []string{server.URL + "/shared", server.URL + "/" + mount, server.URL + "/" + mount + id},
					}
				}, nil)
			mockSecretStore.On("readCertificate", mock.Anything, mock.Anything, mock.Anything).Run(track).
				Return(&certificateData{Certificate: string(leafPEM)}, nil)

			ctx := scrapeTestCtx(t)
			done := make(chan error, 1)
			go func() {
				_, err := scraper.scrape(ctx)
				done <- err
			}()
			select {
			case err := <-done:
				require.NoError(t, err)
			case <-time.After(10 * time.Second):
				t.Fatal("scrape deadlocked")
			}
			require.NoError(t, scraper.shutdown(ctx))

			assert.Equal(t, int64(limit), tracker.max.Load())
			mockSecretStore.AssertNumberOfCalls(t, "readIssuer", mounts*issuers)
			mockSecretStore.AssertNumberOfCalls(t, "readCertificate", mounts*leafs)
		})
	}
}
