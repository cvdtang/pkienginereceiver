package pkienginereceiver

import (
	"maps"
	"strings"
	"time"

	"go.opentelemetry.io/collector/pdata/pcommon"

	"github.com/cvdtang/pkienginereceiver/internal/metadata"
)

// Values of pkiengine.crl.processing_status.
type crlStatus int64

const (
	crlFetchFailed crlStatus = iota
	crlParseFailed
	crlProcessed
)

// Where the values of a CRL come from, for the cache metrics.
type crlSource int

const (
	crlNotRequested crlSource = iota
	crlFromHost
	crlFromCache
)

// Last known state of one CRL URI. The zero value is a CRL that was not collected.
type crl struct {
	source     crlSource
	status     crlStatus
	summary    crlSummary
	validators validators
}

// One CRL series. Several can share a URI.
type crlRef struct {
	uri  string
	role metadata.AttributeCrlRole
	kind metadata.AttributeCrlKind
}

type crlRefs map[crlRef]struct{}

func (r crlRefs) add(urls crlURLs, role metadata.AttributeCrlRole) {
	for _, uri := range urls.base {
		r[crlRef{uri, role, metadata.AttributeCrlKindBase}] = struct{}{}
	}
	for _, uri := range urls.delta {
		r[crlRef{uri, role, metadata.AttributeCrlKindDelta}] = struct{}{}
	}
}

// CRL distribution points.
type crlURLs struct {
	base  []string
	delta []string
	// Whether the URLs contain AIA placeholders.
	templating bool
}

// Resolves the AIA placeholders for an issuer.
func (u crlURLs) resolve(issuerID string, cluster clusterConfig) crlURLs {
	if !u.templating {
		return u
	}
	replacer := strings.NewReplacer(
		"{{issuer_id}}", issuerID,
		"{{cluster_path}}", cluster.path,
		"{{cluster_aia_path}}", cluster.aiaPath,
	)
	resolve := func(templates []string) []string {
		uris := make([]string, len(templates))
		for i, template := range templates {
			uris[i] = replacer.Replace(template)
		}

		return uris
	}

	return crlURLs{base: resolve(u.base), delta: resolve(u.delta)}
}

func (c *crl) record(mb *metadata.MetricsBuilder, now time.Time, ref crlRef) {
	ts := pcommon.NewTimestampFromTime(now)
	mb.RecordPkiengineCrlProcessingStatusDataPoint(ts, int64(c.status), ref.role, ref.kind, ref.uri)
	if c.status != crlProcessed {
		return
	}

	s := &c.summary
	mb.RecordPkiengineCrlX509ThisUpdateDataPoint(ts, minutesUntil(now, s.thisUpdate), ref.uri, ref.role, ref.kind, s.issuerCommonName)
	// nextUpdate is optional.
	if !s.nextUpdate.IsZero() {
		mb.RecordPkiengineCrlX509NextUpdateDataPoint(ts, minutesUntil(now, s.nextUpdate), ref.uri, ref.role, ref.kind, s.issuerCommonName)
	}
	mb.RecordPkiengineCrlX509RevokedCertificatesDataPoint(ts, s.revokedCertificates, ref.uri, ref.role, ref.kind, s.issuerCommonName)
	for code, count := range s.revokedCertificatesByReason {
		if count > 0 {
			mb.RecordPkiengineCrlX509RevokedCertificatesReasonDataPoint(ts, count, ref.uri, ref.role, ref.kind, s.issuerCommonName, crlReasons[code])
		}
	}
}

// RFC 5280 Section 5.3.1 reason codes used by name.
const (
	crlReasonUnspecified   = 0
	crlReasonKeyCompromise = 1
	crlReasonSuperseded    = 4
	crlReasonRemoveFromCRL = 8

	crlRevocationReasonSlots = 11
)

// Metric attributes by RFC 5280 Section 5.3.1 reason code. Code 7 is unused.
var crlReasons = [crlRevocationReasonSlots]metadata.AttributeCrlX509RevokedCertificateReason{
	0:  metadata.AttributeCrlX509RevokedCertificateReasonUnspecified,
	1:  metadata.AttributeCrlX509RevokedCertificateReasonKeyCompromise,
	2:  metadata.AttributeCrlX509RevokedCertificateReasonCACompromise,
	3:  metadata.AttributeCrlX509RevokedCertificateReasonAffiliationChanged,
	4:  metadata.AttributeCrlX509RevokedCertificateReasonSuperseded,
	5:  metadata.AttributeCrlX509RevokedCertificateReasonCessationOfOperation,
	6:  metadata.AttributeCrlX509RevokedCertificateReasonCertificateHold,
	8:  metadata.AttributeCrlX509RevokedCertificateReasonRemoveFromCRL,
	9:  metadata.AttributeCrlX509RevokedCertificateReasonPrivilegeWithdrawn,
	10: metadata.AttributeCrlX509RevokedCertificateReasonAACompromise,
}

// Codes without a metric attribute count as unspecified.
func crlReasonSlot(code int) int {
	if code < 0 || code >= len(crlReasons) || crlReasons[code] == 0 {
		return crlReasonUnspecified
	}

	return code
}

// Number of scrapes a CRL is kept after it was last referenced.
// A scrape cut short by errors or a timeout cannot tell an unreferenced CRL from an unreached one,
// and dropping a referenced CRL forces a full download.
const crlCacheRetainScrapes = 3

// Keeps processed CRLs and their validators across scrapes.
type crlCache struct {
	enabled bool
	entries map[string]*crlCacheEntry
	scrape  int
}

type crlCacheEntry struct {
	crl

	// Scrape in which the CRL was last referenced.
	referenced int
}

func newCRLCache(enabled bool) *crlCache {
	return &crlCache{enabled: enabled, entries: make(map[string]*crlCacheEntry)}
}

func (c *crlCache) get(uri string) crl {
	if entry, ok := c.entries[uri]; ok {
		return entry.crl
	}

	return crl{}
}

// Stores the referenced CRLs that were fetched and drops those not referenced recently.
// A failed fetch keeps the cached CRL, so the next scrape can revalidate it.
func (c *crlCache) update(crls map[string]crl) {
	if !c.enabled {
		return
	}
	c.scrape++
	for uri, fetched := range crls {
		if fetched.status != crlFetchFailed {
			c.entries[uri] = &crlCacheEntry{crl: fetched}
		}
		if entry, ok := c.entries[uri]; ok {
			entry.referenced = c.scrape
		}
	}
	maps.DeleteFunc(c.entries, func(_ string, entry *crlCacheEntry) bool {
		return c.scrape-entry.referenced >= crlCacheRetainScrapes
	})
}
