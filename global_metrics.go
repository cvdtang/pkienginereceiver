package pkienginereceiver

import (
	"sync/atomic"

	"go.opentelemetry.io/collector/pdata/pcommon"
)

type scrapeErrorTotals struct {
	mountErrors  atomic.Int64
	issuerErrors atomic.Int64
}

// Records the scrape-global counters, which are final once collection finished.
func (r *scrapeRun) recordGlobalMetrics(ts pcommon.Timestamp) {
	hits, misses := r.crls.cacheTotals()
	r.mb.RecordPkiengineCrlCacheHitsDataPoint(ts, hits)
	r.mb.RecordPkiengineCrlCacheMissesDataPoint(ts, misses)

	r.mb.RecordPkiengineMountErrorsDataPoint(ts, r.errorTotals.mountErrors.Load())
	r.mb.RecordPkiengineIssuerErrorsDataPoint(ts, r.errorTotals.issuerErrors.Load())

	r.mb.RecordPkiengineRateLimitThrottledDataPoint(ts, r.throttled.Load())
}
