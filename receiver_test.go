package pkienginereceiver

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestScraperCRLClientSizesIdleConnectionPool(t *testing.T) {
	t.Parallel()

	scraper, _ := createTestScraperWithConfig(t, func(cfg *config) {
		cfg.ConcurrencyLimit = 32
	})

	assert.Equal(t, 32, scraper.crlClient.Transport.(*http.Transport).MaxIdleConnsPerHost)
}
