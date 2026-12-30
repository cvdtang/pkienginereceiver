package pkienginereceiver

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"

	"github.com/cenkalti/backoff/v7"
	"go.uber.org/zap"
)

const (
	httpScheme  = "http"
	httpsScheme = "https"
	ldapScheme  = "ldap"
	ldapsScheme = "ldaps"

	// Upper bound for preallocating the CRL response buffer from Content-Length.
	crlMaxPreallocBytes = 64 << 20
)

var errUnsupportedScheme = errors.New("unsupported protocol")

// HTTP validators of a downloaded CRL.
type validators struct {
	eTag         string
	lastModified time.Time
}

type crlResponse struct {
	data        []byte
	validators  validators
	notModified bool
}

type crlFetcher struct {
	client        *http.Client
	logger        *zap.Logger
	timeout       time.Duration
	retries       int
	retryInterval time.Duration
}

func newCRLFetcher(cfg *config, logger *zap.Logger) *crlFetcher {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.MaxIdleConnsPerHost = cfg.workerCount()

	return &crlFetcher{
		client:        &http.Client{Transport: transport},
		logger:        logger,
		timeout:       cfg.Crl.Timeout,
		retries:       cfg.Crl.Retries,
		retryInterval: cfg.Crl.RetryInterval,
	}
}

// Fetches and parses a CRL, or revalidates the known one.
func (f *crlFetcher) collect(ctx context.Context, uri string, known crl) crl {
	logger := f.logger.With(zap.String("crl.uri", uri))

	res, err := f.fetch(ctx, logger, uri, known.validators)
	switch {
	case errors.Is(err, errUnsupportedScheme):
		logger.Debug("unimplemented CDP protocol", zap.Error(err))

		return crl{}
	case err != nil:
		logger.Error("crl fetch failed", zap.Error(err))

		return crl{source: crlFromHost}
	case res.notModified:
		known.source = crlFromCache
		known.validators.eTag = cmp.Or(res.validators.eTag, known.validators.eTag)
		if !res.validators.lastModified.IsZero() {
			known.validators.lastModified = res.validators.lastModified
		}

		return known
	}

	c := crl{source: crlFromHost, status: crlProcessed, validators: res.validators}
	if c.summary, err = summarizeCRL(res.data); err != nil {
		logger.Error("crl parsing failed", zap.Error(err))
		c.status = crlParseFailed
	}

	return c
}

// Fetches a CRL, retrying failures that another attempt can solve.
func (f *crlFetcher) fetch(ctx context.Context, logger *zap.Logger, uri string, known validators) (crlResponse, error) {
	u, err := url.Parse(uri)
	if err != nil {
		return crlResponse{}, fmt.Errorf("failed parsing CDP uri: %w", err)
	}

	var attempt func(ctx context.Context) (crlResponse, error)
	switch u.Scheme {
	case httpScheme, httpsScheme:
		attempt = func(ctx context.Context) (crlResponse, error) { return f.fetchHTTP(ctx, uri, known) }
	case ldapScheme, ldapsScheme:
		query, err := parseLDAPURL(u)
		if err != nil {
			return crlResponse{}, fmt.Errorf("failed to parse ldap uri: %w", err)
		}
		attempt = query.fetch
	default:
		return crlResponse{}, fmt.Errorf("%w: %s", errUnsupportedScheme, u.Scheme)
	}

	return backoff.Retry(ctx,
		func() (crlResponse, error) { return f.runAttempt(ctx, attempt) },
		backoff.WithBackOff(backoff.NewConstantBackOff(f.retryInterval)),
		backoff.WithMaxTries(uint(f.retries+1)),
		backoff.WithMaxElapsedTime(0),
		backoff.WithNotify(func(err error, wait time.Duration) {
			logger.Debug("crl fetch retrying", zap.Duration("retry_interval", wait), zap.Error(err))
		}),
	)
}

// Bounds one attempt by the timeout. Only the end of ctx is final, a timed out attempt can be retried.
func (f *crlFetcher) runAttempt(ctx context.Context, attempt func(context.Context) (crlResponse, error)) (crlResponse, error) {
	attemptCtx, cancel := context.WithTimeout(ctx, f.timeout)
	defer cancel()

	res, err := attempt(attemptCtx)
	switch {
	case err == nil:
		return res, nil
	case ctx.Err() != nil:
		return res, backoff.Permanent(ctx.Err())
	case attemptCtx.Err() != nil:
		return res, fmt.Errorf("timed out after %s: %w", f.timeout, err)
	}

	return res, err
}

func (f *crlFetcher) fetchHTTP(ctx context.Context, uri string, known validators) (crlResponse, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, uri, nil)
	if err != nil {
		return crlResponse{}, backoff.Permanent(fmt.Errorf("failed to create http request: %w", err))
	}
	if known.eTag != "" {
		req.Header.Set("If-None-Match", known.eTag)
	}
	if !known.lastModified.IsZero() {
		req.Header.Set("If-Modified-Since", known.lastModified.Format(http.TimeFormat))
	}

	resp, err := f.client.Do(req)
	if err != nil {
		return crlResponse{}, fmt.Errorf("failed to fetch crl: %w", err)
	}
	defer resp.Body.Close() //nolint:errcheck

	res := crlResponse{validators: validators{eTag: resp.Header.Get("ETag"), lastModified: headerTime(resp.Header, "Last-Modified")}}
	switch code := resp.StatusCode; {
	case code == http.StatusNotModified && known != validators{}:
		res.notModified = true

		return res, nil
	case code == http.StatusRequestTimeout, code == http.StatusTooManyRequests, code >= http.StatusInternalServerError:
		return crlResponse{}, fmt.Errorf("unexpected HTTP status: %s", resp.Status)
	case code != http.StatusOK:
		return crlResponse{}, backoff.Permanent(fmt.Errorf("unexpected HTTP status: %s", resp.Status))
	}

	if res.validators.lastModified.IsZero() {
		res.validators.lastModified = headerTime(resp.Header, "Date")
	}
	buf := bytes.NewBuffer(make([]byte, 0, min(max(resp.ContentLength, 0), crlMaxPreallocBytes)+bytes.MinRead))
	if _, err := io.Copy(buf, resp.Body); err != nil {
		return crlResponse{}, fmt.Errorf("failed to read data: %w", err)
	}
	res.data = buf.Bytes()

	return res, nil
}

// Returns the zero time for a missing or malformed header.
func headerTime(header http.Header, name string) time.Time {
	t, _ := http.ParseTime(header.Get(name))

	return t
}
