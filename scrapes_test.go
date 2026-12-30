package pkienginereceiver

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/collector/component/componenttest"
	"go.opentelemetry.io/collector/confmap"
	"go.opentelemetry.io/collector/consumer/consumertest"
	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/pmetric"
	"go.opentelemetry.io/collector/receiver/receivertest"
)

// Ensures the metrics and requests of consecutive scrapes stay the same through faults, cache changes and timeouts.
func TestScrapes(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		scrapes int
		config  map[string]any
	}{
		{
			name:    "default",
			scrapes: 4,
			config: map[string]any{
				"match_regex":       "^.{2}$",
				"crl":               map[string]any{"retries": 1, "retry_interval": "1ms"},
				"leaf_certificates": map[string]any{"enabled": true},
			},
		},
		{
			name:    "crl_disabled",
			scrapes: 1,
			config: map[string]any{
				"match_regex":       "^[ab]/$",
				"concurrency_limit": 0,
				"crl":               map[string]any{"enabled": false},
				"leaf_certificates": map[string]any{"enabled": true},
			},
		},
		{
			name:    "parent_and_leafs_disabled",
			scrapes: 1,
			config: map[string]any{
				"match_regex": "^[ab]/$",
				"crl":         map[string]any{"scrape_parent": false},
			},
		},
		{
			name:    "caches_disabled",
			scrapes: 2,
			config: map[string]any{
				"match_regex": "^(b|slow-b)/$",
				"crl":         map[string]any{"cache": map[string]any{"enabled": false}},
				"leaf_certificates": map[string]any{
					"enabled": true,
					"cache":   map[string]any{"enabled": false},
				},
			},
		},
		{
			// The second scrape hangs on the issuers and the third on a CRL.
			// With one task at a time nothing else is read after that.
			name:    "timeout",
			scrapes: 4,
			config: map[string]any{
				"match_regex":       "^slow",
				"timeout":           "1s",
				"concurrency_limit": 1,
				"leaf_certificates": map[string]any{"enabled": true},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			store := newFakeStore(t, tt.scrapes)
			var out strings.Builder
			var previous pcommon.Timestamp
			for i, metrics := range runScrapes(t, store.url, tt.config, tt.scrapes) {
				lines, latest := dumpMetrics(t, metrics, previous)
				_, _ = fmt.Fprintf(&out, "== scrape %d\n%s", i+1, strings.Join(lines, ""))
				previous = latest
			}
			_, _ = fmt.Fprintf(&out, "== requests\n%s", strings.Join(store.dumpRequests(), ""))
			got := strings.ReplaceAll(out.String(), store.url, "http://store")

			golden := filepath.Join("test", "testdata", "scrapes_"+tt.name+".txt")
			if *update {
				require.NoError(t, os.WriteFile(golden, []byte(got), 0o600))
			}
			want, err := os.ReadFile(golden)
			require.NoError(t, err)
			assert.Empty(t, cmp.Diff(string(want), got))
		})
	}
}

// Runs the receiver and returns the metrics of the first scrapes.
func runScrapes(t *testing.T, address string, options map[string]any, scrapes int) []pmetric.Metrics {
	t.Helper()

	factory := NewFactory()
	cfg := factory.CreateDefaultConfig()
	require.NoError(t, confmap.NewFromStringMap(map[string]any{
		"address":             address,
		"initial_delay":       "0s",
		"collection_interval": "10ms",
		"auth":                map[string]any{"token": map[string]any{"token": "test-token"}},
	}).Unmarshal(cfg))
	require.NoError(t, confmap.NewFromStringMap(options).Unmarshal(cfg))

	sink := new(consumertest.MetricsSink)
	rcvr, err := factory.CreateMetrics(t.Context(), receivertest.NewNopSettings(factory.Type()), cfg, sink)
	require.NoError(t, err)
	require.NoError(t, rcvr.Start(t.Context(), componenttest.NewNopHost()))
	require.Eventually(t, func() bool { return len(sink.AllMetrics()) >= scrapes }, 20*time.Second, 5*time.Millisecond)
	require.NoError(t, rcvr.Shutdown(t.Context()))

	return sink.AllMetrics()[:scrapes]
}

// Returns a sorted line per data point and the timestamp of the latest one.
func dumpMetrics(t *testing.T, metrics pmetric.Metrics, previousScrape pcommon.Timestamp) ([]string, pcommon.Timestamp) {
	t.Helper()

	var latest pcommon.Timestamp
	var lines []string
	for _, resource := range metrics.ResourceMetrics().All() {
		lines = append(lines, fmt.Sprintln("resource", resource.Resource().Attributes().AsRaw()))
		for _, scope := range resource.ScopeMetrics().All() {
			for _, metric := range scope.Metrics().All() {
				var points pmetric.NumberDataPointSlice
				if metric.Type() == pmetric.MetricTypeSum {
					points = metric.Sum().DataPoints()
				} else {
					points = metric.Gauge().DataPoints()
				}
				for _, dp := range points.All() {
					require.Greater(t, dp.StartTimestamp(), previousScrape, "the start time belongs to the scrape")
					require.GreaterOrEqual(t, dp.Timestamp(), dp.StartTimestamp())
					latest = max(latest, dp.Timestamp())

					// Minutes do not change in the first minute of the test.
					lines = append(lines, fmt.Sprintln(metric.Name(), dp.Attributes().AsRaw(), dp.IntValue()))
				}
			}
		}
	}
	slices.Sort(lines)

	return lines, latest
}

// Fake secret store and CRL host, whose answers depend on the scrape.
type fakeStore struct {
	url     string
	scrapes int
	certs   map[string]string
	crls    map[string]fakeCRL
	faults  map[string]fakeFault

	mu       sync.Mutex
	scrape   int
	requests map[string]int
}

type fakeCRL struct {
	body   []byte
	header map[string]string
	// Headers of a 304 response, which is the answer to every conditional request.
	notModified map[string]string
}

type fakeFault struct {
	// Never answers when zero.
	status int
	// All scrapes when empty.
	scrapes []int
	// Number of failing requests, all when zero.
	times int
}

func newFakeStore(t *testing.T, scrapes int) *fakeStore {
	t.Helper()

	server := httptest.NewUnstartedServer(nil)
	url := "http://" + server.Listener.Addr().String()
	createCRL := func(reasons ...int) []byte {
		template := &x509.RevocationList{
			Number:     big.NewInt(1),
			ThisUpdate: time.Now().Add(-4 * time.Hour),
			NextUpdate: time.Now().Add(5 * time.Hour),
		}
		for i, reason := range reasons {
			template.RevokedCertificateEntries = append(template.RevokedCertificateEntries, x509.RevocationListEntry{
				SerialNumber:   big.NewInt(int64(i + 1)),
				RevocationTime: time.Now(),
				ReasonCode:     reason,
			})
		}

		return createTestCrlTemplate(t, template)
	}
	emptyCRL := createCRL()
	// All reasons, with 7 and 42 as undefined ones.
	revokedCRL := createCRL(0, 1, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 42)
	// x509.CreateRevocationList requires a next update.
	var list pkix.CertificateList
	_, err := asn1.Unmarshal(emptyCRL, &list)
	require.NoError(t, err)
	list.TBSCertList.Raw = nil
	list.TBSCertList.NextUpdate = time.Time{}
	withoutNextUpdate, err := asn1.Marshal(list)
	require.NoError(t, err)

	store := &fakeStore{
		url:     url,
		scrapes: scrapes,
		certs: map[string]string{
			"i1":       fakeCertificate(t, "i1", 0x1001, url+"/ext/parent-delta", url+"/ext/parent"),
			"parent":   fakeCertificate(t, "parent", 0x1002, "", url+"/ext/copied-parent"),
			"i5":       fakeCertificate(t, "i5", 0x1005, "", "ftp://x/y"),
			"j1":       fakeCertificate(t, "j1", 0x2001, ""),
			"l1":       fakeCertificate(t, "l1", 0x3001, "", url+"/ext/ok", url+"/ext/leaf-only"),
			"l2":       fakeCertificate(t, "l2", 0x3002, ""),
			"signedca": fakeCertificate(t, "signedca", 0x3004, "", url+"/ext/last-modified"),
			"slow":     fakeCertificate(t, "slow", 0x4001, "", url+"/ext/hang?leaf"),
		},
		crls: map[string]fakeCRL{
			"/ext/ok":             {body: revokedCRL, header: map[string]string{"ETag": `"ok"`}},
			"/ext/junk":           {body: []byte("junk"), header: map[string]string{"ETag": `"junk"`}},
			"/ext/truncated":      {body: []byte("junk"), header: map[string]string{"Content-Length": "5"}},
			"/ext/parent":         {body: emptyCRL},
			"/ext/parent-delta":   {body: emptyCRL},
			"/ext/leaf-only":      {body: emptyCRL},
			"/ext/408":            {body: emptyCRL},
			"/ext/tmpl/j1":        {body: emptyCRL},
			"/ext/hang":           {body: emptyCRL, header: map[string]string{"ETag": `"hang"`}},
			"/ext/no-next-update": {body: withoutNextUpdate},
			"/ext/last-modified": {
				body: emptyCRL,
				header: map[string]string{
					"Last-Modified": "Fri, 01 Jan 2027 00:00:00 GMT",
					"Date":          "Sat, 02 Jan 2027 00:00:00 GMT",
				},
			},
			"/ext/date": {
				body: emptyCRL,
				header: map[string]string{
					"Last-Modified": "invalid",
					"Date":          "Sat, 02 Jan 2027 00:00:00 GMT",
				},
			},
			"/ext/new-validators": {
				body:   emptyCRL,
				header: map[string]string{"ETag": `"v1"`},
				notModified: map[string]string{
					"ETag":          `"v2"`,
					"Last-Modified": "Sun, 03 Jan 2027 00:00:00 GMT",
				},
			},
		},
		faults: map[string]fakeFault{
			"/v1/a/issuer/i1":      {status: http.StatusTooManyRequests, scrapes: []int{1}, times: 2},
			"/v1/a/issuer/i3":      {status: http.StatusForbidden},
			"/v1/a/cert/30:03":     {status: http.StatusForbidden},
			"/v1/c/config/cluster": {status: http.StatusForbidden, scrapes: []int{2, 3}},
			"/v1/e/config/urls":    {status: http.StatusForbidden},
			"/v1/f/issuers":        {status: http.StatusForbidden},
			"/v1/i/certs":          {status: http.StatusForbidden},
			"/v1/slow-a/issuer/s1": {scrapes: []int{2}},
			"/ext/hang":            {scrapes: []int{3}},
			"/ext/ok":              {status: http.StatusInternalServerError, scrapes: []int{3}},
			// Not modified, although the request has no validators.
			"/ext/304": {status: http.StatusNotModified},
			"/ext/408": {status: http.StatusRequestTimeout, times: 1},
			"/ext/500": {status: http.StatusInternalServerError},
			"/ext/429": {status: http.StatusTooManyRequests},
		},
		requests: map[string]int{},
	}
	server.Config.Handler = store
	server.Start()
	t.Cleanup(server.Close)

	return store
}

func fakeCertificate(t *testing.T, name string, serial int64, freshestCRL string, crls ...string) string {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject: pkix.Name{
			CommonName:         name,
			Country:            []string{"NL"},
			Organization:       []string{"Org"},
			OrganizationalUnit: []string{"OU1", "OU2"},
		},
		NotBefore:             time.Now().Add(-2 * time.Hour),
		NotAfter:              time.Now().Add(3 * time.Hour),
		CRLDistributionPoints: crls,
		DNSNames:              []string{"z." + name, "a." + name},
		IPAddresses:           []net.IP{net.IPv4(10, 0, 0, 1)},
		EmailAddresses:        []string{"m@" + name},
		URIs:                  []*url.URL{{Scheme: "https", Host: name}},
	}
	if freshestCRL != "" {
		// Sequence of one distribution point, with a full name of one URI.
		value := []byte(freshestCRL)
		for _, wrap := range []asn1.RawValue{
			{Class: asn1.ClassContextSpecific, Tag: 6},
			{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true},
			{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true},
			{Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true},
			{Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true},
		} {
			wrap.Bytes = value
			value, err = asn1.Marshal(wrap)
			require.NoError(t, err)
		}
		template.ExtraExtensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 46}, Value: value}}
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)

	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func (s *fakeStore) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path
	scrape, seen := s.countRequest(r)

	if fault, ok := s.faults[path]; ok &&
		(len(fault.scrapes) == 0 || slices.Contains(fault.scrapes, scrape)) &&
		(fault.times == 0 || seen <= fault.times) {
		if fault.status == 0 {
			<-r.Context().Done()

			return
		}
		w.Header().Set("Retry-After", "0")
		w.WriteHeader(fault.status)

		return
	}
	if crl, ok := s.crls[path]; ok {
		crl.serve(w, r)

		return
	}
	data := s.data(scrape, path)
	if data == nil {
		w.WriteHeader(http.StatusNotFound)

		return
	}
	if err := json.NewEncoder(w).Encode(map[string]any{"data": data}); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}

func (c fakeCRL) serve(w http.ResponseWriter, r *http.Request) {
	if requestValidators(r) != "" {
		for name, value := range c.notModified {
			w.Header().Set(name, value)
		}
		w.WriteHeader(http.StatusNotModified)

		return
	}
	// Suppresses the default header, which would be used as validator.
	w.Header()["Date"] = nil
	for name, value := range c.header {
		w.Header().Set(name, value)
	}
	_, _ = w.Write(c.body)
}

func requestValidators(r *http.Request) string {
	return strings.TrimSpace(r.Header.Get("If-None-Match") + " " + r.Header.Get("If-Modified-Since"))
}

// Returns the response data of the secret store, nil when the path does not exist.
func (s *fakeStore) data(scrape int, path string) any {
	type object = map[string]any
	keys := func(keys ...string) any { return object{"keys": keys} }
	cert := func(name string) any { return object{"certificate": s.certs[name]} }

	switch path {
	case "/v1/auth/token/lookup-self":
		return object{"ttl": 0, "renewable": false}
	case "/v1/sys/mounts":
		// Matches the regex, so only its type excludes it.
		mounts := object{"k/": object{"type": "kv"}}
		for _, mount := range []string{"a/", "b/", "c/", "d/", "e/", "f/", "g/", "h/", "i/", "skip/", "slow-a/", "slow-b/"} {
			mounts[mount] = object{"type": "pki"}
		}

		return mounts
	case "/v1/c/config/cluster", "/v1/slow-a/config/cluster", "/v1/slow-b/config/cluster":
		return object{"path": "", "aia_path": ""}
	case "/v1/a/config/cluster", "/v1/b/config/cluster", "/v1/d/config/cluster", "/v1/e/config/cluster", "/v1/f/config/cluster", "/v1/i/config/cluster":
		return object{"path": s.url + "/ext", "aia_path": s.url + "/ext/aia"}
	case "/v1/h/config/cluster":
		return object{"path": ""}

	// Issuers with own URLs, a copied parent, an unreadable issuer and an invalid certificate.
	case "/v1/a/certs":
		if scrape >= 4 {
			return keys("10:01", "10:02", "10:03", "30:02", "30:03", "30:04", "30:05", "not-hex")
		}

		return keys("10:01", "10:02", "10:03", "30:01", "30:02", "30:03", "30:04", "30:05", "not-hex")
	case "/v1/a/issuers":
		return object{
			"keys": []string{"i1", "i2", "i3", "i4", "i5"},
			"key_info": object{
				"i1": object{"serial_number": "10:01"},
				"i2": object{"serial_number": "10:02"},
				"i3": object{"serial_number": "10:03"},
				"i4": object{"serial_number": "10:04"},
				"i5": object{"serial_number": "10:05"},
			},
		}
	case "/v1/a/issuer/i1":
		return object{
			"certificate": s.certs["i1"],
			"key_id":      "k",
			"crl_distribution_points": []string{
				s.url + "/ext/ok", s.url + "/ext/junk", s.url + "/ext/404", s.url + "/ext/500",
				s.url + "/ext/429", s.url + "/ext/truncated", "ftp://h/x", "http://[bad", s.url + "/ext/ok",
				s.url + "/ext/304", s.url + "/ext/408",
			},
			"delta_crl_distribution_points": []string{"{{cluster_path}}/parent-delta"},
			"enable_aia_url_templating":     true,
		}
	case "/v1/a/issuer/i2":
		return object{"certificate": s.certs["parent"], "key_id": ""}
	case "/v1/a/issuer/i4":
		return object{"certificate": "junk", "key_id": "k"}
	case "/v1/a/issuer/i5":
		return object{
			"certificate": s.certs["i5"],
			"key_id":      "k",
			"crl_distribution_points": []string{
				s.url + "/ext/last-modified", s.url + "/ext/date", s.url + "/ext/new-validators", s.url + "/ext/no-next-update", "{{cluster_path}}/raw",
			},
		}
	case "/v1/a/cert/30:01":
		return cert("l1")
	case "/v1/a/cert/30:02", "/v1/c/cert/30:02", "/v1/slow-b/cert/30:02":
		return cert("l2")
	case "/v1/a/cert/30:04":
		return cert("signedca")

	// Issuers without own URLs, with only an OCSP or issuing certificate URL, and one that does not exist.
	case "/v1/b/config/urls":
		return object{
			"crl_distribution_points":       []string{"{{cluster_path}}/tmpl/{{issuer_id}}", "{{cluster_aia_path}}/x"},
			"delta_crl_distribution_points": []string{"{{cluster_path}}/ok"},
			"enable_templating":             true,
		}
	case "/v1/b/certs":
		return keys("20:01")
	case "/v1/b/issuers":
		return object{
			"keys": []string{"j1", "j2", "j3", "j4"},
			"key_info": object{
				"j1": object{"serial_number": "20:01"},
				"j2": object{"serial_number": "20:01"},
				"j3": object{"serial_number": "20:01"},
				"j4": object{"serial_number": "20:04"},
			},
		}
	case "/v1/b/issuer/j1":
		return object{"certificate": s.certs["j1"]}
	case "/v1/b/issuer/j2":
		return object{"certificate": s.certs["j1"], "key_id": "k", "ocsp_servers": []string{"http://o"}}
	case "/v1/b/issuer/j3":
		return object{"certificate": s.certs["j1"], "key_id": "k", "issuing_certificates": []string{"http://i"}}

	case "/v1/c/certs", "/v1/slow-b/certs":
		return keys("30:02")

	case "/v1/slow-a/certs":
		return keys("40:01")
	case "/v1/slow-a/issuers":
		if scrape == 2 {
			// Twice, so one of them is not read before the scrape ends.
			return keys("s1", "s1")
		}

		return keys("s1")
	case "/v1/slow-a/issuer/s1":
		return object{
			"certificate":             s.certs["j1"],
			"key_id":                  "k",
			"crl_distribution_points": []string{s.url + "/ext/hang?issuer"},
		}
	case "/v1/slow-a/cert/40:01":
		return cert("slow")
	}

	return nil
}

// Returns the current scrape and how often the path was requested in it.
func (s *fakeStore) countRequest(r *http.Request) (int, int) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if r.URL.Path == "/v1/sys/mounts" {
		s.scrape++
	}
	key := fmt.Sprintf("%d %s [%s]", s.scrape, r.URL.RequestURI(), requestValidators(r))
	s.requests[key]++

	return s.scrape, s.requests[key]
}

// Returns a sorted line per request, with the scrape, the validators and how often it was sent.
func (s *fakeStore) dumpRequests() []string {
	s.mu.Lock()
	defer s.mu.Unlock()

	var lines []string
	for request, count := range s.requests {
		var scrape int
		_, _ = fmt.Sscan(request, &scrape)
		if scrape <= s.scrapes {
			lines = append(lines, fmt.Sprintln(request, count))
		}
	}
	slices.Sort(lines)

	return lines
}
