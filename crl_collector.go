package pkienginereceiver

import (
	"context"
	"sync"
	"time"

	"github.com/cvdtang/pkienginereceiver/internal/metadata"
)

// Collects each CRL URI at most once per scrape.
type crlCollector struct {
	cache   crlCacheStore
	fetcher *crlFetcher

	mu   sync.Mutex
	refs map[crlRef]struct{}
	crls map[string]crl
}

func newCRLCollector(cache crlCacheStore, fetcher *crlFetcher) *crlCollector {
	return &crlCollector{cache: cache, fetcher: fetcher, refs: make(map[crlRef]struct{}), crls: make(map[string]crl)}
}

// Reports whether the series is new, and whether the caller has to collect its URI.
func (c *crlCollector) claim(ref crlRef) (bool, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if _, ok := c.refs[ref]; ok {
		return false, false
	}
	c.refs[ref] = struct{}{}
	_, referenced := c.crls[ref.uri]
	if !referenced {
		c.crls[ref.uri] = crl{}
	}

	return true, !referenced
}

func (c *crlCollector) collect(ctx context.Context, uri string) {
	if ctx.Err() != nil {
		return
	}
	known, _ := c.cache.Get(uri)
	fetched := c.fetcher.collect(ctx, uri, known)
	if fetched.status != crlFetchFailed {
		c.cache.Add(uri, fetched)
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	c.crls[uri] = fetched
}

func (c *crlCollector) emit(mb *metadata.MetricsBuilder) {
	now := time.Now()
	for ref := range c.refs {
		fetched := c.crls[ref.uri]
		fetched.record(mb, now, ref)
	}
}

// Returns the cache hits and misses of the scrape.
func (c *crlCollector) cacheTotals() (int64, int64) {
	var hits, misses int64
	for _, fetched := range c.crls {
		switch fetched.source {
		case crlFromCache:
			hits++
		case crlFromHost:
			misses++
		case crlNotRequested:
		}
	}

	return hits, misses
}

func (c *crlCollector) pruneCache() {
	referenced := make(map[string]struct{}, len(c.crls))
	for uri := range c.crls {
		referenced[uri] = struct{}{}
	}
	c.cache.Retain(referenced)
}
