package pkienginereceiver

import (
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"math/big"
	"slices"
	"strings"
	"time"
	"unique"

	"github.com/hashicorp/vault/sdk/helper/certutil"
	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.uber.org/zap"

	"github.com/cvdtang/pkienginereceiver/internal/metadata"
)

// Values of an issuer or leaf certificate, kept across scrapes for leafs.
type certificate struct {
	serial    string
	issuerCN  string
	subjectCN string

	country            []any
	organization       []any
	organizationalUnit []any
	san                []any

	notBefore int64 // Unix seconds.
	notAfter  int64 // Unix seconds.

	// CRL distribution points and Freshest CRL extensions.
	crls crlURLs
}

// Parses a PEM or DER encoded certificate.
func parseCertificate(logger *zap.Logger, data string) (certificate, error) {
	if data == "" {
		return certificate{}, errors.New("certificate attribute is empty or invalid")
	}
	der := []byte(data)
	if block, _ := pem.Decode(der); block != nil {
		der = block.Bytes
	}
	crt, err := x509.ParseCertificate(der)
	if err != nil {
		return certificate{}, err
	}

	delta, err := certutil.ParseDeltaCRLExtension(crt)
	if err != nil {
		logger.Warn("failed parsing delta CRL extension", zap.Error(err))
	}

	san := slices.Concat(crt.DNSNames, crt.EmailAddresses)
	for _, ip := range crt.IPAddresses {
		san = append(san, ip.String())
	}
	for _, uri := range crt.URIs {
		san = append(san, uri.String())
	}
	slices.Sort(san)

	return certificate{
		serial:             formatSerial(crt.SerialNumber.Bytes()),
		issuerCN:           intern(crt.Issuer.CommonName),
		subjectCN:          crt.Subject.CommonName,
		country:            anySlice(crt.Subject.Country),
		organization:       anySlice(crt.Subject.Organization),
		organizationalUnit: anySlice(crt.Subject.OrganizationalUnit),
		san:                anySlice(san),
		notBefore:          crt.NotBefore.Unix(),
		notAfter:           crt.NotAfter.Unix(),
		crls:               crlURLs{base: internAll(crt.CRLDistributionPoints), delta: internAll(delta)},
	}, nil
}

// issuerID is empty for leafs.
func (c *certificate) record(mb *metadata.MetricsBuilder, now time.Time, certType metadata.AttributeCertType, mount, issuerID string) {
	ts := pcommon.NewTimestampFromTime(now)
	mb.RecordPkiengineCertX509NotAfterDataPoint(ts, minutesUntil(now, time.Unix(c.notAfter, 0)),
		certType, c.issuerCN, c.serial, c.subjectCN, c.country, c.organization, c.organizationalUnit, c.san, mount, issuerID)
	mb.RecordPkiengineCertX509NotBeforeDataPoint(ts, minutesUntil(now, time.Unix(c.notBefore, 0)),
		certType, c.issuerCN, c.serial, c.subjectCN, c.country, c.organization, c.organizationalUnit, c.san, mount, issuerID)
}

// Converts an absolute time to the whole minutes remaining from now.
func minutesUntil(now, t time.Time) int64 {
	d := t.Sub(now)
	minutes := int64(d / time.Minute)
	if d < 0 && d%time.Minute != 0 {
		minutes--
	}

	return minutes
}

// Formats serial bytes as colon-separated lowercase hexadecimal.
func formatSerial(serial []byte) string {
	const digits = "0123456789abcdef"
	if len(serial) == 0 {
		return ""
	}
	b := make([]byte, 0, len(serial)*3)
	for _, v := range serial {
		b = append(b, digits[v>>4], digits[v&0xf], ':')
	}

	return string(b[:len(b)-1])
}

// Converts a hexadecimal serial to the format of formatSerial.
func normalizeSerial(serial string) (string, bool) {
	digits := strings.ReplaceAll(strings.TrimSpace(serial), ":", "")
	if len(digits)%2 == 1 {
		digits = "0" + digits
	}
	raw, err := hex.DecodeString(digits)
	if err != nil || len(raw) == 0 {
		return "", false
	}

	return formatSerial(new(big.Int).SetBytes(raw).Bytes()), true
}

// Shares the memory of values that repeat across leafs.
func intern(value string) string {
	return unique.Make(value).Value()
}

func internAll(values []string) []string {
	for i, value := range values {
		values[i] = intern(value)
	}

	return values
}

func anySlice(values []string) []any {
	converted := make([]any, len(values))
	for i, value := range values {
		converted[i] = value
	}

	return converted
}
