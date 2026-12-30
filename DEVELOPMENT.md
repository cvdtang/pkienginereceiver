# Intro
This project aims to fill the blind spots of important PKI metrics which are not exposed by the telemetry endpoint of the secret store ([OpenBao](https://openbao.org/docs/internals/telemetry/) | [Vault](https://developer.hashicorp.com/vault/docs/internals/telemetry)).

# Testing
To run unit tests:
```terminal
just test-short
```

To run unit + integration tests:
```terminal
just test-long
```

The flight recorder integration tests approach with [testcontainers](https://golang.testcontainers.org/) of upstream contrib is used.
After making changes run `just update-golden` to update the recorded files.

The integration tests use containers to run a test matrix for:
- Secret stores and different versions
- Authentication methods and renewal
- Namespaced true/false
- Metric scenarios

A single K3S container is used and shared between the testcases to verify the Kubernetes and JWT auth methods.

## Compatibility
OpenBao aims to be API compatible with Vault.
The Vault Go SDK and Terraform provider are used to interact with OpenBao.

Both Vault and OpenBao officially support only the latest public version. Note that Vault Enterprise offers LTS versions, but these are not available for public testing.

- https://endoflife.date/hashicorp-vault
- https://endoflife.date/openbao

# Concurrency
Processing speed is mainly limited by the speed of network requests.

After the mounts are listed, all other requests of a scrape go through one queue of tasks. A task reads a mount, an issuer or a leaf certificate, or fetches a CRL.

Tasks run in parallel and only make requests and parse the responses. Each task returns a step that handles its result. Steps run one at a time per scrape, so they can change shared state without locks. They only update memory, so this barely affects speed.

A step returns the tasks that follow. A mount leads to its issuers and leaf certificates, and those lead to their CRLs. Tasks never wait for each other, so they cannot deadlock.

The newest task goes first, so started mounts take priority over new ones. A scrape that is cut off by the `timeout` then reports some mounts in full, instead of a part of every mount.

Each CRL URI is fetched at most once per scrape, regardless of how many issuers, roles and kinds reference it, which prevents thundering herds.

Resource attributes are scrape-scoped (`engine.address`, `engine.namespace`) while `engine.mount` is carried as a metric attribute on mount-scoped metrics to support scrape-global error metrics.
The Terraform variables `num_two_tier`, `num_standalone` and `num_leaf` can be adjusted to test different deployment sizes. It's recommended to use a mount per issuer ([reference](https://developer.hashicorp.com/vault/docs/secrets/pki/considerations#one-ca-certificate-one-secrets-engine)), however this is not enforced.

# Rate limiting
Vault and OpenBao can return rate-limit response headers when `enable_rate_limit_response_headers` is enabled (default: `false`) via `/sys/quotas/config`. Quotas can be scoped globally, per namespace, mount, path suffix (glob), or role. When a request exceeds the applicable quota, the store responds with `429` and, when the headers are enabled, a `Retry-After` header giving the seconds remaining before that quota resets. The headers never identify which quota throttled a request, so clients cannot group `429` responses by responsible quota.

The Vault Go SDK cannot handle this on its own. Its retry budget (`MaxRetries`, default 2) is a flat, status-blind attempt counter, so it cannot separate "retry 429 until the quota resets" from "retry 5xx a few times". A count cap is also the wrong bound for rate limiting: a `Retry-After: 0` hot-loop would exhaust the budget right before the reset. This is why the receiver keeps the SDK's internal retries but retries a 429 itself in `vault.rawLogical`.

The approach is a stateless blocking retry. The client never paces requests proactively. Instead, a 429 is retried until it succeeds or the request deadline expires, honoring the server's `Retry-After` and blocking only the throttled request. The request keeps its worker while waiting, so the other workers keep processing other requests and the scraper naturally runs at the rate the store allows.

The logic flow for each request:

1. The SDK first retries up to two times with its default policy (`VAULT_MAX_RETRIES`, default 2); these retries honor `Retry-After` when present.
2. If the request is still rate limited, `vault.rawLogical` re-issues it after waiting `Retry-After`, floored at one second plus up to 500ms of jitter.
3. Re-issue until success or the deadline expires — time-bounded, not attempt-bounded.

Retry timing depends on whether the response headers are enabled:

- Enabled (`enable_rate_limit_response_headers=true`, default `false`): the 429 carries `Retry-After` (seconds until the quota resets); both the SDK's retries and `vault.rawLogical` honor it.
- Disabled: the 429 is returned without `Retry-After`; the SDK waits 1s–1.5s per internal retry (scaled by attempt number), and `vault.rawLogical` falls back to the one-second floor plus jitter.

The whole sequence is bounded by the client's request timeout (default 60s, overridable via `VAULT_CLIENT_TIMEOUT`), which each raw request also applies to the individual call. The SDK's retry count is governed by `VAULT_MAX_RETRIES` and is not overridden by the receiver. Every `429` the scraper receives is counted in the `pkiengine.rate_limit.throttled` metric.

## Issuer/Certificate API/classification flow
The `<mount>/certs` endpoint returns stored certificate serials without a certificate-type flag. The list can include both issuer and leaf certificates, so issuer serials are used for classification when leaf scraping is enabled.

To avoid unnecessary API calls and duplicate metric emission:

1. Call `LIST <mount>/certs` only when needed:
   - `leaf_certificates.enabled=true`, or
   - `pkiengine.mount.certificates_stored` metric is enabled.
2. Call `LIST <mount>/issuers`, which returns the ID and certificate serial of every issuer, including copied parent issuers.
3. For each issuer ID, call `GET <mount>/issuer/<id>`.
   - If `key_id` is empty, treat it as a multi-tier copied parent issuer; do not emit metrics for it.
4. If `leaf_certificates.enabled=true`, go through the stored serials:
   - skip serials that match an issuer serial from step 2, so an issuer that cannot be read is not reported as a leaf,
   - call `GET <mount>/cert/<serial>` for the others, unless the certificate is cached from a previous scrape.

# CRL
## Discovery
Subject-role CRLs belong to the issuers themselves. The CRL distribution points of the issuer (`GET <mount>/issuer/<id>`) are used when the issuer has any AIA URLs of its own (CRL, issuing certificate or OCSP), and otherwise those of the mount (`GET <mount>/config/urls`), as the secret store only writes the mount URLs into certificates of issuers without any.

With leaf collection enabled, the CRL distribution points of the stored leaf certificates are added, as certificates keep the URLs of their issuance.

## Caching
Optionally, an in-memory cache is reused across scrape runs to avoid repeated downloads and parsing of CRLs. It keeps only the processed values and HTTP validators of each CRL, not the CRL itself. Instead of a size limit, CRLs not referenced by any issuer in the last 3 scrapes are dropped, so the cache holds the recently referenced CRLs. A CRL is not dropped right away, as a scrape cut short by errors or a timeout cannot tell an unreferenced CRL from an unreached one, and dropping a still referenced CRL forces a full download. A failed fetch keeps the cached CRL and its validators, so the next scrape revalidates it. Within a single scrape run, each unique CRL URI is checked over the network at most once.

The scrape-global CRL counters only cover the cache across scrapes: `pkiengine.crl.cache.hits` counts the CRLs reused from the cache after the host reported them unchanged and `pkiengine.crl.cache.misses` the CRLs downloaded and processed. Series that reference a URI already collected in the same scrape reuse its result and are not counted.

LDAP CRLs are cached only within the current scrape run.

For HTTP:
1. Within a single scrape, each CRL URI is fetched at most once and then reused from cache.
2. The cache persists across scrape runs.
3. On the next scrape HTTP CRLs are revalidated:
   - Send `If-None-Match` if a cached `ETag` exists.
   - Send `If-Modified-Since` if a cached timestamp exists.
   - If neither exists, do a full `GET`.
4. Response handling:
   - `304 Not Modified`: keep cached CRL data; update cached `ETag` / `Last-Modified` if present.
   - `200 OK`: replace cached data and validators.
5. Timestamp source precedence on `200 OK`: `Last-Modified` first, `Date` as fallback.

## LDAP
LDAP CDP URIs aren't supported by OpenBao.
Vault supports LDAP URIs ([PR](https://github.com/hashicorp/vault/pull/26477)).

Although LDAP is less common for CRLs these days, it's still commonly used in Windows Active Directory Certificate Services and EJBCA deployments.

Due to the lack of maintained LDAP container images that support configurable object classes and anonymous access, LDAP is integration-tested against a self-built OpenLDAP image in `test/ldap/`. The test image runs a real `slapd` with a static `slapd.conf` and anonymous read access. The image is only built from a Dockerfile at test time, not published.

The LDAP package used ([go-ldap/ldap/v3](https://pkg.go.dev/github.com/go-ldap/ldap/v3)), doesn't support propagating Go Context ([#326](https://github.com/go-ldap/ldap/issues/326)/[#551](https://github.com/go-ldap/ldap/issues/551)). The receiver therefore dials the connection itself, so the context ends the dial and the TLS handshake, and closes the connection to end a search. The config value of `crl.timeout` is one deadline for the dial and `ldap.conn.Search`.

# Other notes:
- The `sys/health` endpoint, which provides the cluster name and cluster version, cannot be called from within namespaces.
- OpenBao supports Delta CRLs but is not yet fully configurable (tested with v2.5.0). Vault supports configuring Delta CRLs ([PR](https://github.com/hashicorp/vault/pull/30319)).
- Tracking CRL fetch duration could be interesting but can be misleading with the current caching and retrying logic.
- The `/pki/cert/:serial` endpoint returns the `issuer_id` attribute, however, this is only set when the certificate is revoked.
