package pkienginereceiver

import (
	"context"
	"sync"
	"sync/atomic"
	"time"

	"go.uber.org/zap"
	"golang.org/x/sync/semaphore"

	"github.com/cvdtang/pkienginereceiver/internal/metadata"
)

// Per-scrape runtime collecting mounts, issuers, CRLs and leaf certificates.
//
// Work is split into tasks: reading a mount, reading an issuer,
// fetching a CRL or reading a leaf certificate, each including its requests and parsing.
// At most workerCount tasks run concurrently. To stay deadlock-free:
//   - a task goroutine is only started once it holds a task slot,
//   - a task never acquires a task slot or waits for other tasks,
//   - only mount goroutines start tasks and wait for them, without holding a task slot.
type scrapeRun struct {
	scraper     *pkiEngineScraper
	cfg         *config
	secretStore secretStore
	crls        *crlCollector
	mb          *metadata.MetricsBuilder

	errorTotals scrapeErrorTotals
	throttled   atomic.Int64

	tasks  *semaphore.Weighted
	mounts *semaphore.Weighted

	crlWg sync.WaitGroup
}

// Collected values of one mount.
type mountOutput struct {
	mount   mountResult
	issuers []issuerResult
	leafs   []leafCert
}

// Creates one per-scrape runtime.
func newScrapeRun(scraper *pkiEngineScraper, store secretStore) *scrapeRun {
	cfg := &scraper.cfg
	workers := int64(cfg.workerCount())

	return &scrapeRun{
		scraper:     scraper,
		cfg:         cfg,
		secretStore: store,
		crls:        newCRLCollector(scraper.logger, cfg.Crl, scraper.crlCache, &realCrlFetcher{client: scraper.crlClient}),
		mb:          metadata.NewMetricsBuilder(cfg.MetricsBuilderConfig, scraper.settings),
		tasks:       semaphore.NewWeighted(workers),
		mounts:      semaphore.NewWeighted(workers),
	}
}

// Starts fn as a task once a task slot is free.
// Reports false when the context is done before a slot was free.
func (r *scrapeRun) goTask(ctx context.Context, wg *sync.WaitGroup, fn func()) bool {
	if r.tasks.Acquire(ctx, 1) != nil {
		return false
	}
	wg.Go(func() {
		defer r.tasks.Release(1)
		fn()
	})

	return true
}

// Collects all mounts and waits for the scheduled CRL tasks.
func (r *scrapeRun) collect(ctx context.Context, mountPaths []string) []mountOutput {
	outputs := make([]mountOutput, len(mountPaths))
	collected := make([]bool, len(mountPaths))

	var wg sync.WaitGroup
	for i, mountPath := range mountPaths {
		if r.mounts.Acquire(ctx, 1) != nil {
			r.errorTotals.mountErrors.Add(int64(len(mountPaths) - i))

			break
		}
		wg.Go(func() {
			defer r.mounts.Release(1)
			outputs[i], collected[i] = r.collectMountTree(ctx, mountPath)
		})
	}
	wg.Wait()
	r.crlWg.Wait()

	result := outputs[:0]
	for i := range outputs {
		if collected[i] {
			result = append(result, outputs[i])
		}
	}

	return result
}

// Collects a mount, its issuers and its leaf certificates, and schedules the CRL tasks of its issuers and leaf certificates.
func (r *scrapeRun) collectMountTree(ctx context.Context, mountPath string) (mountOutput, bool) {
	logger := r.mountLogger(mountPath)
	opts := mountOptions{
		listCertificates: r.cfg.Metrics.PkiengineMountCertificatesStored.Enabled || r.cfg.Leaf.Enabled,
		readURLs:         r.cfg.Crl.Enabled,
	}

	result, err := withSlot(ctx, r.tasks, func() (mountResult, error) {
		return readMount(ctx, r.secretStore, mountPath, opts)
	})
	if err != nil {
		r.errorTotals.mountErrors.Add(1)
		logger.Warn("failed processing mount", zap.Error(err))

		return mountOutput{}, false
	}

	output := mountOutput{mount: result}
	issuerSerials := make(map[string]struct{})
	parentSerials := make(map[string]struct{})
	scheduledCRLs := make(map[crlTask]struct{})
	for _, serial := range result.issuerSerials {
		if normalized, ok := normalizeCertificateSerial(serial); ok {
			issuerSerials[normalized] = struct{}{}
		}
	}
	for _, issuer := range r.collectIssuers(ctx, result) {
		if issuer.isParent {
			if issuer.certificateSerial != "" {
				parentSerials[issuer.certificateSerial] = struct{}{}
			}

			continue
		}
		issuerSerials[issuer.certificateSerial] = struct{}{}
		output.issuers = append(output.issuers, issuer)
		r.scheduleCRLs(ctx, issuer.logger, issuer.crlTasks, scheduledCRLs)
	}

	if r.cfg.Leaf.Enabled {
		serials := leafCandidates(logger, result.certificateSerials, issuerSerials, parentSerials)
		output.leafs = r.collectLeafs(ctx, mountPath, serials)

		// Leafs keep the CRL distribution points of their issuance, also those no longer configured.
		if r.cfg.Crl.Enabled {
			for i := range output.leafs {
				r.scheduleCRLs(ctx, logger, output.leafs[i].crlTasks(), scheduledCRLs)
			}
		}
	}

	return output, true
}

// Returns the logger for a mount.
func (r *scrapeRun) mountLogger(path string) *zap.Logger {
	return r.scraper.logger.WithLazy(zap.String("engine.mount_path", path))
}

// Collects the issuers of a mount as tasks.
func (r *scrapeRun) collectIssuers(ctx context.Context, mount mountResult) []issuerResult {
	issuers := make([]issuerResult, len(mount.issuerIDs))
	collected := make([]bool, len(mount.issuerIDs))

	var wg sync.WaitGroup
	for i, issuerID := range mount.issuerIDs {
		started := r.goTask(ctx, &wg, func() {
			issuers[i], collected[i] = r.collectIssuer(ctx, mount, issuerID)
		})
		if !started {
			r.errorTotals.issuerErrors.Add(int64(len(mount.issuerIDs) - i))

			break
		}
	}
	wg.Wait()

	output := issuers[:0]
	for i := range issuers {
		if collected[i] {
			output = append(output, issuers[i])
		}
	}

	return output
}

// Reads one issuer and increments scrape-level issuer errors on failure.
func (r *scrapeRun) collectIssuer(ctx context.Context, mount mountResult, issuerID string) (issuerResult, bool) {
	logger := r.mountLogger(mount.path).WithLazy(zap.String("issuer.id", issuerID))

	data, err := r.secretStore.readIssuer(ctx, mount.path, issuerID)
	var result issuerResult
	if err == nil {
		result, err = parseIssuer(logger, data, mount, issuerID, r.cfg.Crl)
	}
	if err != nil {
		r.errorTotals.issuerErrors.Add(1)
		logger.Warn("failed processing issuer", zap.Error(err))

		return issuerResult{}, false
	}

	return result, true
}

// Claims the CRL series of the tasks and starts one CRL task per URI not yet collected in this scrape.
func (r *scrapeRun) scheduleCRLs(ctx context.Context, logger *zap.Logger, tasks []crlTask, scheduled map[crlTask]struct{}) {
	for _, task := range tasks {
		if _, ok := scheduled[task]; ok {
			continue
		}
		scheduled[task] = struct{}{}

		claimed, collect := r.crls.claim(task)
		if !claimed {
			logger.Debug(
				"skipping duplicate crl in scrape",
				zap.String("crl.uri", task.uri),
				zap.String("crl.role", task.role.String()),
				zap.String("crl.kind", task.kind.String()),
			)

			continue
		}
		if !collect {
			continue
		}

		crlLogger := logger.WithLazy(zap.String("crl.uri", task.uri))
		r.goTask(ctx, &r.crlWg, func() {
			if _, err := r.crls.collect(ctx, crlLogger, task.uri); err != nil {
				crlLogger.Warn("failed processing crl", zap.Error(err))
			}
		})
	}
}

// Returns cached leaf certificates and reads the remaining ones as tasks.
func (r *scrapeRun) collectLeafs(ctx context.Context, mountPath string, serials []string) []leafCert {
	logger := r.mountLogger(mountPath)
	leafs, uncached := r.scraper.leafCache.lookup(mountPath, serials)

	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, serial := range uncached {
		started := r.goTask(ctx, &wg, func() {
			crt, err := readStoredCertificate(ctx, r.secretStore, mountPath, serial)
			if err != nil {
				logger.Warn("failed processing certificate", zap.String("cert.serial", serial), zap.Error(err))

				return
			}

			crls, err := certCRLURLs(crt.cert)
			if err != nil {
				logger.Warn("failed parsing delta CRL extension", zap.String("cert.serial", serial), zap.Error(err))
			}

			leaf := newLeafCert(crt, crls)
			r.scraper.leafCache.add(mountPath, serial, leaf)

			mu.Lock()
			leafs = append(leafs, leaf)
			mu.Unlock()
		})
		if !started {
			break
		}
	}
	wg.Wait()

	return leafs
}

// Records all collected values to the metrics builder.
func (r *scrapeRun) emit(outputs []mountOutput) {
	now := time.Now()

	for _, output := range outputs {
		if output.mount.storedCertificates != nil {
			r.mb.RecordPkiengineMountCertificatesStoredDataPoint(
				output.mount.ts,
				*output.mount.storedCertificates,
				output.mount.path,
			)
		}
		for _, issuer := range output.issuers {
			issuer.certificate.emit(r.mb, metadata.AttributeCertTypeIssuer, issuer.mountPath, issuer.id)
		}
		for i := range output.leafs {
			output.leafs[i].emit(r.mb, now, output.mount.path)
		}
	}

	r.crls.emit(r.mb)
}

// Returns the stored certificate serials which are neither issuers nor copied parent issuers of the mount.
func leafCandidates(logger *zap.Logger, certificateSerials []string, issuerSerials, parentSerials map[string]struct{}) []string {
	leafSerials := make([]string, 0, len(certificateSerials))
	for _, serial := range certificateSerials {
		normalizedSerial, ok := normalizeCertificateSerial(serial)
		if !ok {
			logger.Warn("invalid certificate id, skipping certificate", zap.String("cert.id", serial))

			continue
		}
		if _, isParent := parentSerials[normalizedSerial]; isParent {
			continue
		}
		if _, isIssuer := issuerSerials[normalizedSerial]; isIssuer {
			continue
		}

		leafSerials = append(leafSerials, serial)
	}

	return leafSerials
}

// Runs fn while holding one slot of the semaphore.
func withSlot[T any](ctx context.Context, sem *semaphore.Weighted, fn func() (T, error)) (T, error) {
	if err := sem.Acquire(ctx, 1); err != nil {
		var zero T

		return zero, err
	}
	defer sem.Release(1)

	return fn()
}
