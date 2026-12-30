package pkienginereceiver

import (
	"context"
	"errors"
	"maps"
	"slices"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/collector/pdata/pmetric"
	"go.opentelemetry.io/collector/receiver/receivertest"
	"go.uber.org/zap"

	"github.com/cvdtang/pkienginereceiver/internal/metadata"
)

const (
	testError            = "error"
	testMountPath        = "pki/"
	testIssuerCommonName = "example.org CA"
	testLeafCommonName   = "leaf.example.org"
)

var errTest = errors.New(testError)

func newTestClusterConfigData() *clusterConfigData {
	return &clusterConfigData{Path: new(""), AIAPath: new("")}
}

func createTestScraper(t *testing.T) (*pkiScraper, *mocksecretStore) {
	t.Helper()

	return createTestScraperWithConfig(t, nil)
}

func createTestScraperWithConfig(t *testing.T, configure func(cfg *config)) (*pkiScraper, *mocksecretStore) {
	t.Helper()

	f := NewFactory()
	cfg := f.CreateDefaultConfig().(*config)
	cfg.Auth.Token.Token = "test-token"
	if configure != nil {
		configure(cfg)
	}
	require.NoError(t, cfg.validate())

	scraper := newPkiScraper(cfg, receivertest.NewNopSettings(metadata.Type))
	mockSecretStore := newMocksecretStore(t)
	scraper.session.store = mockSecretStore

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

	metrics, err := scraper.scrape(ctx)

	require.EqualError(t, err, "failed to list pki mounts: "+testError)
	assert.Equal(t, pmetric.NewMetrics(), metrics)
}

func TestScrapeNoMounts(t *testing.T) {
	t.Parallel()
	ctx := scrapeTestCtx(t)

	scraper, mockSecretStore := createTestScraper(t)

	mockSecretStore.On("listMountPathsTypePki", ctx).Return([]string{}, nil)

	metrics, err := scraper.scrape(ctx)

	require.NoError(t, err)
	assert.Equal(t, 0, metrics.ResourceMetrics().Len(), "Expected empty metrics")
}

// Ensures the deprecated cache size only disables the CRL cache when it is zero.
func TestDeprecatedCRLCacheSize(t *testing.T) {
	t.Parallel()

	for size, want := range map[int]bool{0: false, 10: true} {
		scraper, _ := createTestScraperWithConfig(t, func(cfg *config) { cfg.Crl.CacheSize = &size })
		assert.Equal(t, want, scraper.crlCache.enabled, "cache size %d", size)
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
	mockSecretStore.On("readClusterConfiguration", ctx, testMountPath).Return(newTestClusterConfigData(), nil)
	mockSecretStore.On("readURLConfiguration", ctx, testMountPath).Return(&urlConfigData{}, nil)
	mockSecretStore.On("listIssuers", ctx, testMountPath).Return([]issuerRef{}, nil)

	_, err := scraper.scrape(ctx)
	require.NoError(t, err)

	mockSecretStore.AssertNotCalled(t, "listCertificates", ctx, testMountPath)
}

// Ensures certificates and mounts that are no longer listed are dropped from the cache.
func TestScrapeDropsUnlistedLeafsFromCache(t *testing.T) {
	t.Parallel()
	ctx := scrapeTestCtx(t)

	scraper, mockSecretStore := createTestScraperWithConfig(t, func(cfg *config) {
		cfg.Leaf.Enabled = true
	})
	_, leafCertPEM := getTestCertDataWithOU(t, testLeafCommonName, "App")

	mockSecretStore.On("listMountPathsTypePki", ctx).Return([]string{"a/", "b/"}, nil).Once()
	mockSecretStore.On("listMountPathsTypePki", ctx).Return([]string{"a/"}, nil).Once()
	mockSecretStore.On("readClusterConfiguration", ctx, mock.Anything).Return(newTestClusterConfigData(), nil)
	mockSecretStore.On("readURLConfiguration", ctx, mock.Anything).Return(&urlConfigData{}, nil)
	mockSecretStore.On("listCertificates", ctx, "a/").Return([]string{"01", "02"}, nil).Once()
	mockSecretStore.On("listCertificates", ctx, "a/").Return([]string{"02"}, nil).Once()
	mockSecretStore.On("listCertificates", ctx, "b/").Return([]string{"01"}, nil).Once()
	mockSecretStore.On("listIssuers", ctx, mock.Anything).Return([]issuerRef{}, nil)
	mockSecretStore.On("readCertificate", ctx, mock.Anything, mock.Anything).Return(&certificateData{Certificate: string(leafCertPEM)}, nil)

	cached := func() map[string][]string {
		_, err := scraper.scrape(ctx)
		require.NoError(t, err)
		serials := make(map[string][]string)
		for path, leafs := range scraper.leafs {
			serials[path] = slices.Sorted(maps.Keys(leafs))
		}

		return serials
	}
	assert.Equal(t, map[string][]string{"a/": {"01", "02"}, "b/": {"01"}}, cached())
	assert.Equal(t, map[string][]string{"a/": {"02"}}, cached())
}
