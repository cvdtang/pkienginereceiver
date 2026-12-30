package pkienginereceiver

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/url"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.uber.org/zap"
)

// Creates a test certificate, returns the DER and PEM format.
func getTestCertDataWithOU(t *testing.T, cn, ou string) ([]byte, []byte) {
	t.Helper()

	// Generate a temporary Private Key for signing
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	// Define certificate Template
	serialNumber, _ := big.NewInt(0).SetString("12345", 10)

	template := x509.Certificate{
		SerialNumber: serialNumber,
		Subject: pkix.Name{
			Country:            []string{"US"},
			Organization:       []string{"ACME org"},
			OrganizationalUnit: []string{ou},
			CommonName:         cn,
		},
		NotBefore:             time.Now().Add(-1 * time.Hour),
		NotAfter:              time.Now().Add(1 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		DNSNames:              []string{cn, "alt.example.org"},
		IPAddresses:           []net.IP{net.ParseIP("10.0.0.1")},
		EmailAddresses:        []string{"admin@example.org"},
		URIs:                  []*url.URL{{Scheme: "https", Host: "ca.example.org"}},
	}

	// Create and Sign the certificate (DER format)
	certDER, err := x509.CreateCertificate(
		rand.Reader,
		&template,
		&template,
		&privateKey.PublicKey,
		privateKey,
	)
	require.NoError(t, err)

	// Encode the DER bytes into PEM format
	certPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: certDER,
	})

	return certDER, certPEM
}

func requireAttr(t *testing.T, attrs pcommon.Map, key string) pcommon.Value {
	t.Helper()

	v, ok := attrs.Get(key)
	require.True(t, ok, "missing attribute %s", key)

	return v
}

// Ensures PEM and DER encoded certificates are read the same.
func TestParseCertificateEncodings(t *testing.T) {
	t.Parallel()

	der, pemData := getTestCertDataWithOU(t, testIssuerCommonName, "Security")
	fromDER, err := parseCertificate(zap.NewNop(), string(der))
	require.NoError(t, err)
	fromPEM, err := parseCertificate(zap.NewNop(), string(pemData))
	require.NoError(t, err)

	assert.Equal(t, "30:39", fromDER.serial)
	assert.Equal(t, fromDER, fromPEM)
}

// Ensures serials of different notations are recognized as the same serial.
func TestNormalizeSerial(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		serial string
		want   string
		wantOK bool
	}{
		{
			name:   "mixed case and spaces",
			serial: " 0A:bC:dE ",
			want:   "0a:bc:de",
			wantOK: true,
		},
		{
			name:   "no separators",
			serial: "01FF",
			want:   "01:ff",
			wantOK: true,
		},
		{
			name:   "leading zeros",
			serial: "00:0a:bc",
			want:   "0a:bc",
			wantOK: true,
		},
		{
			name:   "odd number of digits",
			serial: "abc",
			want:   "0a:bc",
			wantOK: true,
		},
		{
			name:   "not hexadecimal",
			serial: "invalid",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got, ok := normalizeSerial(tt.serial)
			assert.Equal(t, tt.wantOK, ok)
			assert.Equal(t, tt.want, got)
		})
	}
}
