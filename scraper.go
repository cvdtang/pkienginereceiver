package pkienginereceiver

import (
	"context"
	"fmt"
	"slices"
	"sync/atomic"
	"time"

	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/pmetric"
	"go.opentelemetry.io/collector/receiver"
	"go.uber.org/zap"

	"github.com/cvdtang/pkienginereceiver/internal/metadata"
)

type pkiScraper struct {
	cfg      config
	settings receiver.Settings
	logger   *zap.Logger

	session  *session
	fetcher  *crlFetcher
	crlCache *crlCache
	// Leaf certificates by mount path and listed serial.
	leafs map[string]map[string]*certificate
}

func newPkiScraper(cfg *config, settings receiver.Settings) *pkiScraper {
	logger := settings.Logger.With(
		zap.String("engine.address", cfg.Address),
		zap.String("engine.namespace", cfg.Namespace),
	)
	s := &pkiScraper{
		cfg:      *cfg,
		settings: settings,
		logger:   logger,
		session:  newSession(cfg, logger),
		fetcher:  newCRLFetcher(cfg, logger),
		leafs:    make(map[string]map[string]*certificate),
	}
	if cfg.Crl.CacheSize != nil {
		logger.Warn("crl.cache_size is deprecated and ignored unless 0, use crl.cache.enabled instead")
		s.cfg.Crl.Cache.Enabled = s.cfg.Crl.Cache.Enabled && *cfg.Crl.CacheSize != 0
	}
	s.crlCache = newCRLCache(s.cfg.Crl.Cache.Enabled)

	return s
}

func (s *pkiScraper) shutdown(context.Context) error {
	s.session.close()

	return nil
}

// Collects everything with one queue of tasks and records everything at the end.
func (s *pkiScraper) scrape(ctx context.Context) (pmetric.Metrics, error) {
	start := time.Now()
	defer func() {
		s.logger.Debug("scrape job finished", zap.Duration("duration", time.Since(start)))
	}()

	store, err := s.session.client(ctx)
	if err != nil {
		return pmetric.NewMetrics(), err
	}
	defer s.fetcher.client.CloseIdleConnections()

	mb := metadata.NewMetricsBuilder(s.cfg.MetricsBuilderConfig, s.settings)
	var throttled atomic.Int64
	ctx = withRateLimitCounter(ctx, &throttled)

	paths, err := s.listMounts(ctx, store)
	if err != nil || len(paths) == 0 {
		return pmetric.NewMetrics(), err
	}

	run := &scrapeRun{pkiScraper: s, ctx: ctx, store: store, crls: make(map[string]crl), refs: make(crlRefs)}
	run.collect(paths)

	run.record(mb, time.Now(), len(paths), throttled.Load())
	rb := mb.NewResourceBuilder()
	rb.SetEngineAddress(s.cfg.Address)
	rb.SetEngineNamespace(s.cfg.Namespace)

	return mb.Emit(metadata.WithResource(rb.Emit())), nil
}

// Returns the PKI mount paths that match the configured regex.
func (s *pkiScraper) listMounts(ctx context.Context, store secretStore) ([]string, error) {
	paths, err := store.listMountPathsTypePki(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to list pki mounts: %w", err)
	}
	total := len(paths)
	paths = slices.DeleteFunc(paths, func(path string) bool { return !s.cfg.compiledRegex.MatchString(path) })
	if len(paths) == 0 {
		s.logger.Warn("no engine mounts of type pki matched",
			zap.Int("total_pki_mounts", total), zap.String("regex", s.cfg.MatchRegex))
	}

	return paths, nil
}

// Everything collected by one scrape.
type scrapeRun struct {
	*pkiScraper

	ctx   context.Context // Ends with the scrape.
	store secretStore

	mounts []*mount
	refs   crlRefs
	// Zero value until the CRL is fetched.
	crls map[string]crl
}

func (r *scrapeRun) collect(paths []string) {
	// Mounts that fail in this scrape keep their cached certificates.
	leafs := make(map[string]map[string]*certificate, len(paths))
	for _, path := range paths {
		leafs[path] = r.leafs[path]
	}
	r.leafs = leafs

	tasks := make([]task, 0, len(paths))
	// The newest task goes first, so this reads the mounts in order.
	for _, path := range slices.Backward(paths) {
		tasks = append(tasks, r.readMount(path))
	}
	runTasks(r.ctx, r.cfg.workerCount(), tasks)
	r.crlCache.update(r.crls)
}

// Reads a mount, followed by its issuers and then its leafs.
func (r *scrapeRun) readMount(path string) task {
	return func() step {
		m, err := readMount(r.ctx, r.store, path, mountOptions{
			listCertificates: r.cfg.Metrics.PkiengineMountCertificatesStored.Enabled || r.cfg.Leaf.Enabled,
			readURLs:         r.cfg.Crl.Enabled,
		})
		if err != nil {
			r.logger.Warn("failed processing mount", zap.String("engine.mount_path", path), zap.Error(err))

			return nil
		}

		return func() []task {
			r.mounts = append(r.mounts, m)
			tasks := r.readLeafs(m)
			for _, ref := range m.issuerRefs {
				tasks = append(tasks, r.readIssuer(m, ref.id))
			}

			return tasks
		}
	}
}

// Reads an issuer, followed by its CRLs.
func (r *scrapeRun) readIssuer(m *mount, id string) task {
	return func() step {
		logger := r.logger.With(zap.String("engine.mount_path", m.path), zap.String("issuer.id", id))
		iss, err := readIssuer(r.ctx, logger, r.store, m, id)
		if err != nil {
			logger.Warn("failed processing issuer", zap.Error(err))

			return nil
		}

		return func() []task {
			m.issuers = append(m.issuers, iss)
			if iss.keyless {
				return nil
			}
			tasks := r.fetchCRLs(iss.crls, metadata.AttributeCrlRoleSubject)
			if r.cfg.Crl.ScrapeParent {
				tasks = append(tasks, r.fetchCRLs(iss.cert.crls, metadata.AttributeCrlRoleIssuer)...)
			}

			return tasks
		}
	}
}

// Takes the leaf certificates of a mount from the cache and returns the tasks that read the others.
// The certificate behind a serial is immutable, and serials that are no longer listed are dropped.
func (r *scrapeRun) readLeafs(m *mount) []task {
	if !r.cfg.Leaf.Enabled {
		return nil
	}
	cached := r.leafs[m.path]
	serials := m.leafSerials(r.logger)
	m.leafs = make(map[string]*certificate, len(serials))
	if r.cfg.Leaf.Cache.Enabled {
		r.leafs[m.path] = m.leafs
	}

	var crls, tasks []task
	for _, serial := range serials {
		if cert, ok := cached[serial]; ok {
			m.leafs[serial] = cert
			crls = append(crls, r.fetchCRLs(cert.crls, metadata.AttributeCrlRoleSubject)...)
		} else {
			tasks = append(tasks, r.readLeaf(m, serial))
		}
	}

	return append(crls, tasks...)
}

// Reads a leaf certificate, followed by its CRLs.
// Leafs keep the CRL distribution points of their issuance, also those no longer configured.
func (r *scrapeRun) readLeaf(m *mount, serial string) task {
	return func() step {
		logger := r.logger.With(zap.String("engine.mount_path", m.path), zap.String("cert.serial", serial))
		cert, err := readLeaf(r.ctx, logger, r.store, m.path, serial)
		if err != nil {
			logger.Warn("failed processing certificate", zap.Error(err))

			return nil
		}

		return func() []task {
			m.leafs[serial] = &cert

			return r.fetchCRLs(cert.crls, metadata.AttributeCrlRoleSubject)
		}
	}
}

// Adds the CRL series and returns the tasks that fetch the URIs seen for the first time.
func (r *scrapeRun) fetchCRLs(urls crlURLs, role metadata.AttributeCrlRole) []task {
	if !r.cfg.Crl.Enabled {
		return nil
	}
	r.refs.add(urls, role)

	var tasks []task
	for _, uri := range slices.Concat(urls.base, urls.delta) {
		if _, seen := r.crls[uri]; seen {
			continue
		}
		r.crls[uri] = crl{}
		known := r.crlCache.get(uri)
		tasks = append(tasks, func() step {
			c := r.fetcher.collect(r.ctx, uri, known)

			return func() []task {
				r.crls[uri] = c

				return nil
			}
		})
	}

	return tasks
}

func (r *scrapeRun) record(mb *metadata.MetricsBuilder, now time.Time, listed int, throttled int64) {
	ts := pcommon.NewTimestampFromTime(now)

	var issuerErrors, cacheHits, cacheMisses int64
	for _, m := range r.mounts {
		issuerErrors += int64(len(m.issuerRefs) - len(m.issuers))
		// Disabled in the metrics builder when the certificates were not listed.
		mb.RecordPkiengineMountCertificatesStoredDataPoint(ts, int64(len(m.certSerials)), m.path)
		for _, iss := range m.issuers {
			if !iss.keyless {
				iss.cert.record(mb, now, metadata.AttributeCertTypeIssuer, m.path, iss.id)
			}
		}
		for _, cert := range m.leafs {
			cert.record(mb, now, metadata.AttributeCertTypeLeaf, m.path, "")
		}
	}

	for ref := range r.refs {
		c := r.crls[ref.uri]
		c.record(mb, now, ref)
	}
	for uri, c := range r.crls {
		switch c.source {
		case crlFromCache:
			cacheHits++
		case crlFromHost:
			cacheMisses++
		case crlNotRequested:
			r.logger.Debug("CRL was not requested in this scrape", zap.String("crl.uri", uri))
		}
	}

	mb.RecordPkiengineCrlCacheHitsDataPoint(ts, cacheHits)
	mb.RecordPkiengineCrlCacheMissesDataPoint(ts, cacheMisses)
	mb.RecordPkiengineMountErrorsDataPoint(ts, int64(listed-len(r.mounts)))
	mb.RecordPkiengineIssuerErrorsDataPoint(ts, issuerErrors)
	mb.RecordPkiengineRateLimitThrottledDataPoint(ts, throttled)
}
