package pkienginereceiver

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/collector/config/configopaque"
	"go.opentelemetry.io/collector/consumer/consumertest"
	"go.uber.org/zap/zaptest/observer"
)

var approleAuth = authScenario{
	name: "approle",
	configFunc: func(cfg *config, _ *IntegrationSuite, _ tfProjectVars) {
		cfg.Auth.Type = "approle"
		cfg.Auth.AppRole.RoleID = "my-role-id"
		cfg.Auth.AppRole.SecretID = configopaque.String("my-secret-id")
	},
}

var integrationMatrixAuthScenarios = []authScenario{
	tokenAuth,
	approleAuth,
	{
		name: "kubernetes_bound_service_account_token",
		configFunc: func(cfg *config, suite *IntegrationSuite, _ tfProjectVars) {
			cfg.Auth.Type = "kubernetes"
			cfg.Auth.Kubernetes.RoleName = saName
			cfg.Auth.Kubernetes.ServiceAccountTokenPath = suite.boundTokenPath
		},
	},
	{
		name: "kubernetes_long_lived_secret_token",
		configFunc: func(cfg *config, suite *IntegrationSuite, _ tfProjectVars) {
			cfg.Auth.Type = "kubernetes"
			cfg.Auth.Kubernetes.RoleName = saName
			cfg.Auth.Kubernetes.ServiceAccountToken = configopaque.String(suite.longLivedServiceAccountToken)
		},
	},
	{
		name: "jwt",
		configFunc: func(cfg *config, suite *IntegrationSuite, _ tfProjectVars) {
			cfg.Auth.Type = "jwt"
			cfg.Auth.JWT.RoleName = saName
			cfg.Auth.JWT.TokenPath = suite.boundTokenPath
		},
	},
}

// Auth method matrix. Auth only matters at login: a successful handshake
// yields a token with the pkiengine policy and a full scrape of the standalone
// mount, while a failing one emits no metrics at all. Each cell therefore
// asserts a completed, error-free scrape plus token renewal instead of
// re-asserting a golden file (the scrape output is identical for every method).
func (suite *IntegrationSuite) runAuthMatrix(t *testing.T, ctx context.Context, vars tfProjectVars, secretStoreAddr string) {
	t.Helper()

	for _, auth := range integrationMatrixAuthScenarios {
		t.Run(fmt.Sprintf("auth/method=%s", auth.name), func(t *testing.T) {
			tc := integrationTestCase{
				name:          auth.name,
				cfgMatchRegex: "^pki/standalone/$",
				tfVars:        vars,
				auth:          auth,
			}

			sink, observedLogs, shutdown := startScraperReceiver(t, ctx, suite, tc, secretStoreAddr, true)
			defer shutdown()

			assertAuthScrapeSucceeds(t, sink, observedLogs)
		})
	}
}

// Verifies a completed, error-free scrape for the configured auth method and that the resulting token is being renewed.
func assertAuthScrapeSucceeds(t *testing.T, sink *consumertest.MetricsSink, observedLogs *observer.ObservedLogs) {
	t.Helper()

	assert.Eventually(t, func() bool {
		lastMetrics, ok := latestMetricsSnapshot(sink)
		if !ok {
			return false
		}

		return metricValue(lastMetrics, "pkiengine.mount.certificates_stored") == 4 &&
			metricValue(lastMetrics, "pkiengine.issuer.errors") == 0 &&
			metricValue(lastMetrics, "pkiengine.mount.errors") == 0
	}, testScrapeTimeout, testScrapeInterval)

	assert.Eventually(t, func() bool {
		return observedLogs.FilterMessage("token successfully renewed").Len() > 0
	}, testRenewalTimeout, testRenewalInterval)
}

// Ensures an expiring token is replaced without failed scrapes or a login loop,
// even if the first attempts are rejected.
func TestReauthentication(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("skipping integration test in short mode")
	}

	for _, img := range integrationMatrixImages {
		for _, tag := range img.tags {
			t.Run(fmt.Sprintf("image=%s/version=%s", img.subtestImageName, tag), func(t *testing.T) {
				t.Parallel()
				ctx := t.Context()

				container := startSecretStoreContainer(t, ctx, img, tag, nil)
				tf := setupTerraform(t, ctx, t.TempDir(), container)
				address := resolveSecretStoreAddress(t, ctx, container)
				vars := tfProjectVars{
					authTokenTTL:    12,
					authTokenMaxTTL: 20,
					numStandalone:   1,
					numLeaf:         1,
				}
				applyTerraform(t, ctx, tf, vars, address, "")

				// Counts the logins and rejects the first re-logins.
				const rejections = 5
				var logins atomic.Int64
				target, err := url.Parse(address)
				require.NoError(t, err)
				proxy := httputil.NewSingleHostReverseProxy(target)
				server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if r.URL.Path == "/v1/auth/approle/login" {
						if n := logins.Add(1); n > 1 && n <= 1+rejections {
							http.Error(w, "rejected by test", http.StatusBadRequest)

							return
						}
					}
					proxy.ServeHTTP(w, r)
				}))
				defer server.Close()

				tc := integrationTestCase{
					cfgMatchRegex: "^pki/standalone/$",
					tfVars:        vars,
					auth:          approleAuth,
				}
				sink, observedLogs, shutdown := startScraperReceiver(t, ctx, &IntegrationSuite{}, tc, server.URL, true)
				time.Sleep(testReauthDuration)
				shutdown()

				relogins := logins.Load() - 1 - rejections
				assert.GreaterOrEqual(t, relogins, int64(1))
				assert.LessOrEqual(t, relogins, int64(3))
				assert.Empty(t, observedLogs.FilterMessage("Error scraping metrics").All())

				lastMetrics, ok := latestMetricsSnapshot(sink)
				require.True(t, ok)
				assert.Equal(t, int64(2), metricValue(lastMetrics, "pkiengine.mount.certificates_stored"))
				assert.Zero(t, metricValue(lastMetrics, "pkiengine.mount.errors"))
				assert.Zero(t, metricValue(lastMetrics, "pkiengine.issuer.errors"))
			})
		}
	}
}
