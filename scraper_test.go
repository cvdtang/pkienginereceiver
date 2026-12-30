package pkienginereceiver

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/collector/pdata/pmetric"
	"go.opentelemetry.io/collector/receiver/receivertest"
	"go.uber.org/zap"

	"github.com/cvdtang/pkienginereceiver/internal/metadata"
)

const (
	testError                = "error"
	testMountPath            = "pki/"
	testIssuerID             = "1ae8ce9d-2f70-0761-a465-8c9840a247a2"
	testIssuerCommonName     = "example.org CA"
	testCertificateSerialKey = "17:67:16:b0:b9:45:58:c0:3a:29:e3:cb:d6:98:33:7a:a6:3b:66:c1"
	testLeafCommonName       = "leaf.example.org"
)

var errTest = errors.New(testError)

func newTestClusterConfigData(path, aiaPath string) *clusterConfigData {
	return &clusterConfigData{Path: &path, AIAPath: &aiaPath}
}

func createTestScraper(t *testing.T) (*pkiEngineScraper, *mocksecretStore) {
	t.Helper()

	return createTestScraperWithConfig(t, nil)
}

func createTestScraperWithConfig(t *testing.T, configure func(cfg *config)) (*pkiEngineScraper, *mocksecretStore) {
	t.Helper()

	f := NewFactory()
	cfg := f.CreateDefaultConfig().(*config)
	cfg.Auth.AuthToken.Token = "test-token"
	if configure != nil {
		configure(cfg)
	}
	require.NoError(t, cfg.validate())

	scraper := newPkiEngineScraper(cfg, receivertest.NewNopSettings(metadata.Type))
	mockSecretStore := newMocksecretStore(t)
	scraper.secretStore = mockSecretStore

	scraper.logger = zap.NewNop()

	return scraper, mockSecretStore
}

// Returns a context carrying a throttled counter, mirroring the
// per-scrape context that scrape() attaches, so mock expectations match the
// context passed to the secret store methods.
func scrapeTestCtx(t *testing.T) context.Context {
	t.Helper()

	return withRateLimitCounter(t.Context(), new(atomic.Int64))
}

func TestScrapeErrListingMounts(t *testing.T) {
	t.Parallel()
	ctx := scrapeTestCtx(t)

	scraper, mockSecretStore := createTestScraper(t)
	mockSecretStore.On("listMountPathsTypePki", ctx).Return(nil, errTest)

	err := scraper.start(ctx, newMdatagenNopHost())
	require.NoError(t, err)

	metrics, err := scraper.scrape(ctx)

	require.EqualError(t, err, "failed to list pki mounts: "+testError)
	assert.Equal(t, pmetric.NewMetrics(), metrics)
}

func TestScrapeNoMounts(t *testing.T) {
	t.Parallel()
	ctx := scrapeTestCtx(t)

	scraper, mockSecretStore := createTestScraper(t)

	mockSecretStore.On("listMountPathsTypePki", ctx).Return([]string{}, nil)

	err := scraper.start(ctx, newMdatagenNopHost())

	require.NoError(t, err)

	metrics, err := scraper.scrape(ctx)

	require.NoError(t, err)
	assert.Equal(t, 0, metrics.ResourceMetrics().Len(), "Expected empty metrics")
}

func TestNewPkiEngineScraperCacheSelection(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name         string
		configure    func(cfg *config)
		wantCRLCache bool
		wantLeaf     bool
	}{
		{
			name:         "defaults enable both caches",
			wantCRLCache: true,
			wantLeaf:     true,
		},
		{
			name:         "CRL disabled uses noop cache",
			configure:    func(cfg *config) { cfg.Crl.Enabled = false },
			wantCRLCache: false,
			wantLeaf:     true,
		},
		{
			name: "caches disabled",
			configure: func(cfg *config) {
				cfg.Crl.Cache.Enabled = false
				cfg.Leaf.Cache.Enabled = false
			},
			wantCRLCache: false,
			wantLeaf:     false,
		},
		{
			name:         "deprecated cache size zero disables the CRL cache",
			configure:    func(cfg *config) { cfg.Crl.CacheSize = new(0) },
			wantCRLCache: false,
			wantLeaf:     true,
		},
		{
			name:         "deprecated cache size is otherwise ignored",
			configure:    func(cfg *config) { cfg.Crl.CacheSize = new(10) },
			wantCRLCache: true,
			wantLeaf:     true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			scraper, _ := createTestScraperWithConfig(t, tt.configure)
			_, isMapCache := scraper.crlCache.(*mapCRLCache)
			assert.Equal(t, tt.wantCRLCache, isMapCache)
			assert.Equal(t, tt.wantLeaf, scraper.leafCache.enabled)
		})
	}
}

// Verifies cert endpoints are not called when both leaf collection and mount certificate metric are disabled.
func TestScrapeSkipsCertificateListWhenDisabled(t *testing.T) {
	t.Parallel()
	ctx := scrapeTestCtx(t)

	scraper, mockSecretStore := createTestScraperWithConfig(t, func(cfg *config) {
		cfg.Leaf.Enabled = false
		cfg.Metrics.PkiengineMountCertificatesStored.Enabled = false
	})

	mockSecretStore.On("listMountPathsTypePki", ctx).Return([]string{testMountPath}, nil)
	mockSecretStore.On("readClusterConfiguration", ctx, testMountPath).Return(newTestClusterConfigData("", ""), nil)
	mockSecretStore.On("readURLConfiguration", ctx, testMountPath).Return(&urlConfigData{}, nil)
	mockSecretStore.On("listIssuers", ctx, testMountPath).Return([]issuerRef{}, nil)

	err := scraper.start(ctx, newMdatagenNopHost())
	require.NoError(t, err)

	_, err = scraper.scrape(ctx)
	require.NoError(t, err)

	mockSecretStore.AssertNotCalled(t, "listCertificates", ctx, testMountPath)
}
