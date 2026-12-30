package pkienginereceiver

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// Ensures the cache keeps unreferenced CRLs for crlCacheRetainScrapes scrapes,
// as a scrape cut short cannot tell an unreferenced CRL from an unreached one.
func TestCRLCacheRetention(t *testing.T) {
	t.Parallel()

	cache := newCrlCache().(*mapCRLCache)
	cache.Add("a", crl{status: crlProcessed})
	cache.Add("b", crl{status: crlProcessed})
	scrape := func(uris ...string) {
		collector := newCRLCollector(cache, nil)
		for _, uri := range uris {
			collector.claim(crlRef{uri: uri})
		}
		collector.pruneCache()
	}

	scrape("a", "b")
	for range crlCacheRetainScrapes - 1 {
		scrape("a")
	}
	assert.Contains(t, cache.entries, "b")

	scrape("a")
	assert.NotContains(t, cache.entries, "b")
	assert.Contains(t, cache.entries, "a")
}

// Ensures keys referenced without a cache entry, e.g. failed fetches, do not accumulate.
func TestCRLCacheRetainDropsStaleReferences(t *testing.T) {
	t.Parallel()

	cache := newCrlCache().(*mapCRLCache)
	cache.Retain(map[string]struct{}{"failed": {}})
	for range crlCacheRetainScrapes {
		cache.Retain(map[string]struct{}{})
	}

	assert.Empty(t, cache.referenced)
	assert.Empty(t, cache.entries)
}
