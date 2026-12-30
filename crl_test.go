package pkienginereceiver

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var (
	testCrlDataOnce sync.Once
	testCrlDER      []byte
)

// Generates a real, cryptographically valid CRL DER signed by a CA with the given Common Name.
func createTestCrlForIssuer(t *testing.T, cn string) []byte {
	t.Helper()

	caKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	caTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject: pkix.Name{
			CommonName: cn,
		},
		NotBefore:             time.Now(),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}

	caCertDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	require.NoError(t, err)

	caCert, err := x509.ParseCertificate(caCertDER)
	require.NoError(t, err)

	crlTemplate := &x509.RevocationList{
		Number:     big.NewInt(1),
		ThisUpdate: time.Now(),
		NextUpdate: time.Now().Add(3 * 24 * time.Hour),
		RevokedCertificateEntries: []x509.RevocationListEntry{
			{
				SerialNumber:   big.NewInt(2),
				RevocationTime: time.Now(),
			},
		},
	}

	der, err := x509.CreateRevocationList(rand.Reader, crlTemplate, caCert, caKey)
	require.NoError(t, err)

	return der
}

// Returns the DER bytes of a CRL that is generated once.
func createTestCrlData(t *testing.T) []byte {
	t.Helper()

	testCrlDataOnce.Do(func() {
		testCrlDER = createTestCrlForIssuer(t, "Test CA")
	})

	require.NotEmpty(t, testCrlDER)

	return append([]byte(nil), testCrlDER...)
}

// Ensures the cache keeps unreferenced CRLs for crlCacheRetainScrapes scrapes,
// as a scrape cut short cannot tell an unreferenced CRL from an unreached one.
func TestCRLCacheRetention(t *testing.T) {
	t.Parallel()

	cache := newCRLCache(true)
	cache.update(map[string]crl{
		"a": {status: crlProcessed},
		"b": {status: crlProcessed},
	})
	for range crlCacheRetainScrapes - 1 {
		cache.update(map[string]crl{"a": {status: crlFetchFailed}})
	}
	assert.Contains(t, cache.entries, "b")

	cache.update(map[string]crl{"a": {status: crlFetchFailed}})
	assert.NotContains(t, cache.entries, "b")
	assert.Equal(t, crlProcessed, cache.get("a").status, "a failed fetch keeps the CRL")
}
