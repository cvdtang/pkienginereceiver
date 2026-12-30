package pkienginereceiver

import (
	"context"
	"time"

	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/pmetric"
	"go.opentelemetry.io/collector/receiver"
	"go.uber.org/zap"

	"github.com/cvdtang/pkienginereceiver/internal/metadata"
)

type pkiEngineScraper struct {
	logger    *zap.Logger
	cfg       config
	settings  receiver.Settings
	startTime pcommon.Timestamp

	session *session

	crlCache crlCacheStore
	fetcher  *crlFetcher

	leafCache *leafCertCache
}

// Cancels background renewal and waits for renewal workers to exit.
func (s *pkiEngineScraper) shutdown(context.Context) error {
	s.session.close()

	return nil
}

func newPkiEngineScraper(cfg *config, settings receiver.Settings) *pkiEngineScraper {
	scraper := &pkiEngineScraper{
		logger: settings.Logger.With(
			zap.String("engine.address", cfg.Address),
			zap.String("engine.namespace", cfg.Namespace),
		),
		cfg:       *cfg,
		settings:  settings,
		startTime: pcommon.NewTimestampFromTime(time.Now()),
		leafCache: newLeafCertCache(cfg.Leaf.Cache.Enabled),
	}
	scraper.session = newSession(&scraper.cfg, scraper.logger)
	scraper.fetcher = newCRLFetcher(&scraper.cfg, scraper.logger)

	if cfg.Crl.CacheSize != nil {
		scraper.logger.Warn("crl.cache_size is deprecated and ignored unless 0, use crl.cache.enabled instead")
		if *cfg.Crl.CacheSize == 0 {
			scraper.cfg.Crl.Cache.Enabled = false
		}
	}

	scraper.crlCache = newNopCrlCache()
	if scraper.cfg.Crl.Enabled && scraper.cfg.Crl.Cache.Enabled {
		scraper.crlCache = newCrlCache()
	}

	return scraper
}

// Executes one scrape cycle across mounts, issuers and CRLs.
func (s *pkiEngineScraper) scrape(ctx context.Context) (pmetric.Metrics, error) {
	start := time.Now()
	defer func() {
		s.logger.Debug("scrape job finished", zap.Duration("duration", time.Since(start)))
	}()

	store, err := s.session.client(ctx)
	if err != nil {
		return pmetric.NewMetrics(), err
	}
	defer s.fetcher.client.CloseIdleConnections()

	run := newScrapeRun(s, store)
	ctx = withRateLimitCounter(ctx, &run.throttled)

	// Exit early when no mounts match current filters.
	filteredMountPaths, err := getFilteredMounts(ctx, s.logger, store, s.cfg)
	if err != nil || len(filteredMountPaths) == 0 {
		return pmetric.NewMetrics(), err
	}

	outputs := run.collect(ctx, filteredMountPaths)
	s.leafCache.retainMounts(filteredMountPaths)
	run.crls.pruneCache()
	run.emit(outputs)

	// Emit global counters after all task-side counters are final.
	run.recordGlobalMetrics(pcommon.NewTimestampFromTime(time.Now()))

	rb := run.mb.NewResourceBuilder()
	rb.SetEngineAddress(s.cfg.Address)
	rb.SetEngineNamespace(s.cfg.Namespace)

	return run.mb.Emit(metadata.WithResource(rb.Emit())), nil
}
