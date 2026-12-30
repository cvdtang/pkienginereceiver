package pkienginereceiver

import (
	"context"
	"fmt"
	"net/http"
	"sync"
	"time"

	"github.com/cenkalti/backoff/v7"
	vaultapi "github.com/hashicorp/vault/api"
	"go.uber.org/zap"
)

// Owns the authenticated secret store client and keeps its token alive.
type session struct {
	cfg    *config
	logger *zap.Logger
	// Shared by all clients, so a replacement reuses the connections.
	storeConfig *vaultapi.Config

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

	// Nil until the first login.
	store secretStore
}

func newSession(cfg *config, logger *zap.Logger) *session {
	ctx, cancel := context.WithCancel(context.Background())

	return &session{cfg: cfg, logger: logger, storeConfig: newVaultConfig(*cfg), ctx: ctx, cancel: cancel}
}

// Creates the client configuration from defaults and VAULT_* environment variables.
func newVaultConfig(cfg config) *vaultapi.Config {
	config := vaultapi.DefaultConfig()
	config.Address = cfg.Address
	if transport, ok := config.HttpClient.Transport.(*http.Transport); ok {
		transport.MaxIdleConnsPerHost = max(transport.MaxIdleConnsPerHost, cfg.workerCount())
	}

	return config
}

// Returns the client and logs in on first use.
// ctx only bounds that login.
func (s *session) client(ctx context.Context) (secretStore, error) {
	if s.store != nil {
		return s.store, nil
	}
	v, err := newVault(s.storeConfig, s.cfg, s.logger)
	if err == nil {
		err = v.login(ctx)
	}
	if err != nil {
		return nil, fmt.Errorf("failed to initialize client: %w", err)
	}
	s.store = v
	s.wg.Go(func() { s.keepAlive(v) })

	return v, nil
}

// Renews the token and logs in again at the end of its life.
// The client keeps its token until that succeeds.
func (s *session) keepAlive(v *vault) {
	for v.tokenExpires() {
		v.renewToken(s.ctx)
		wait := backoff.NewExponentialBackOff()
		wait.InitialInterval = time.Second
		wait.MaxInterval = min(wait.MaxInterval, s.cfg.CollectionInterval)
		// Also waits before the first login,
		// as tokens that end early could loop.
		for {
			select {
			case <-s.ctx.Done():
				return
			case <-time.After(wait.NextBackOff()):
			}
			err := v.login(s.ctx)
			if err == nil {
				break
			}
			if s.ctx.Err() == nil {
				s.logger.Error("failed to re-authenticate", zap.Error(err))
			}
		}
	}
}

func (s *session) close() {
	s.cancel()
	s.wg.Wait()
	s.storeConfig.HttpClient.CloseIdleConnections()
}

type vault struct {
	logger *zap.Logger
	auth   *authConfig
	client *vaultapi.Client
	token  *vaultapi.Secret

	// Bounds a request including its rate limit retries.
	requestTimeout time.Duration
}

func newVault(storeConfig *vaultapi.Config, cfg *config, logger *zap.Logger) (*vault, error) {
	client, err := vaultapi.NewClient(storeConfig)
	if err != nil {
		return nil, err
	}
	client.SetCheckRetry(rateLimitCheckRetry)
	// Explicitly clear the token possibly set via VAULT_TOKEN.
	client.SetToken("")
	client.SetNamespace(cfg.Namespace)

	return &vault{logger: logger, auth: &cfg.Auth, client: client, requestTimeout: storeConfig.Timeout}, nil
}

func (v *vault) login(ctx context.Context) error {
	method, err := v.auth.authMethod()
	if err != nil {
		return err
	}
	token, err := method.authenticate(ctx, v.client)
	if err != nil {
		return fmt.Errorf("failed to get auth token from secret store: %w", err)
	}
	v.token = token

	return nil
}

// A zero TTL means the token never expires, e.g. a root token.
func (v *vault) tokenExpires() bool {
	return v.token.Auth.LeaseDuration > 0
}

// Renews the token until that is no longer possible.
func (v *vault) renewToken(ctx context.Context) {
	watcher, err := v.client.NewLifetimeWatcher(&vaultapi.LifetimeWatcherInput{
		Secret:        v.token,
		RenewBehavior: vaultapi.RenewBehaviorIgnoreErrors,
	})
	if err != nil {
		v.logger.Error("failed to watch the token lifetime", zap.Error(err))

		return
	}
	go watcher.Start()
	defer watcher.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case err := <-watcher.DoneCh():
			v.logger.Debug("token renewal ended", zap.Error(err))

			return
		case <-watcher.RenewCh():
			v.logger.Debug("token successfully renewed")
		}
	}
}

// Counts every 429 of a scrape, also those the SDK retries itself.
func rateLimitCheckRetry(ctx context.Context, resp *http.Response, err error) (bool, error) {
	if resp != nil && resp.StatusCode == http.StatusTooManyRequests {
		if counter := rateLimitCounterFromContext(ctx); counter != nil {
			counter.Add(1)
		}
	}

	return vaultapi.DefaultRetryPolicy(ctx, resp, err)
}
