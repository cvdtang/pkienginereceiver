package pkienginereceiver

import (
	"math"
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

func minutesUntil(now, t time.Time) int64 {
	return int64(math.Floor(t.Sub(now).Minutes()))
}
