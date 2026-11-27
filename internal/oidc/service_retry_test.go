package oidc

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/babykart/gozone/internal/config"
	"github.com/babykart/gozone/internal/testutil"
)

// The tests in this file pin the provider-discovery retry contract: a provider
// whose IdP is unreachable at startup is not skipped forever — a background
// loop re-attempts discovery until the IdP answers, then publishes the
// provider in configuration order. They drive the loop through the unexported
// seam newServiceWithRetryInterval (NewService itself hardcodes the production
// providerRetryInterval) and observe loop exit through svc.retryWG.

// mustNewServiceWithRetry wires a Service through the retry-interval seam so
// tests drive the provider-retry loop on a millisecond cadence instead of the
// production providerRetryInterval. Close is registered for cleanup, so every
// test also exercises Close idempotency once more after its body.
func mustNewServiceWithRetry(t *testing.T, cfg *config.Config, retryInterval time.Duration) *Service {
	t.Helper()
	svc, err := newServiceWithRetryInterval(context.Background(), cfg, []byte(integrationStateKey), testutil.NewTestDB(t), retryInterval)
	if err != nil {
		t.Fatalf("newServiceWithRetryInterval: %v", err)
	}
	t.Cleanup(svc.Close)
	return svc
}

// providerNames returns the names of the service's providers in their
// published (configuration) order.
func providerNames(svc *Service) []string {
	ps := svc.Providers()
	names := make([]string, len(ps))
	for i, p := range ps {
		names[i] = p.Name
	}
	return names
}

// waitForProvider polls Provider(name) until the retry loop publishes it or
// the deadline passes. Publication is asynchronous (driven by the retry
// ticker), so recovery assertions must poll rather than check once.
func waitForProvider(t *testing.T, svc *Service, name string, d time.Duration) *ProviderInstance {
	t.Helper()
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if inst, ok := svc.Provider(name); ok {
			return inst
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("provider %q not published within %s", name, d)
	return nil
}

// waitRetryLoopExit blocks until the provider-retry goroutine has exited (all
// pending providers recovered, or the loop cancelled), failing the test after
// d. retryWG is the service's own WaitGroup: the loop Adds before spawning and
// Dones on exit.
func waitRetryLoopExit(t *testing.T, svc *Service, d time.Duration) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		svc.retryWG.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(d):
		t.Fatalf("provider retry loop still running after %s", d)
	}
}

// waitForDiscoveryHits polls the counter until it reaches want or the deadline
// passes. Retry ticks are asynchronous, so tick-count assertions poll instead
// of sleeping a fixed span — robust under -race and a loaded CI machine.
func waitForDiscoveryHits(t *testing.T, hits *atomic.Int64, want int64, d time.Duration) {
	t.Helper()
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if hits.Load() >= want {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("discovery attempts = %d, want >= %d within %s", hits.Load(), want, d)
}

// retryTestConfig builds an enabled OIDC config over the given providers with
// the given JWKS cache TTL (minutes).
func retryTestConfig(jwksTTLMinutes int, providers ...config.OIDCProviderConfig) *config.Config {
	return &config.Config{OIDC: config.OIDCConfig{
		Enabled:             true,
		Providers:           providers,
		JWKSCacheTTLMinutes: jwksTTLMinutes,
	}}
}

// TestNewService_RetryRecoversSkippedProvider is the core M9 regression: a
// provider whose IdP is down at startup must be discovered and published by
// the background retry loop once the IdP answers — the pre-fix behaviour
// skipped it until the next server restart.
func TestNewService_RetryRecoversSkippedProvider(t *testing.T) {
	idpA := newFakeIdP(t, "client-a")
	idpA.setDiscoveryDown(true) // IdP A is down at boot.
	idpB := newFakeIdP(t, "client-b")

	cfg := retryTestConfig(0,
		config.OIDCProviderConfig{Name: "alpha", IssuerURL: idpA.issuer, ClientID: idpA.clientID, ClientSecret: "s"},
		config.OIDCProviderConfig{Name: "beta", IssuerURL: idpB.issuer, ClientID: idpB.clientID, ClientSecret: "s"},
	)
	svc := mustNewServiceWithRetry(t, cfg, 20*time.Millisecond)

	// Boot state: beta is live, alpha is pending.
	if !svc.Enabled() {
		t.Fatal("service must be enabled: provider beta discovered at boot")
	}
	if got := providerNames(svc); len(got) != 1 || got[0] != "beta" {
		t.Fatalf("Providers at boot = %v, want [beta]", got)
	}
	if _, ok := svc.Provider("alpha"); ok {
		t.Fatal("alpha must not be registered while its IdP is down")
	}

	// Concurrent readers during the recovery window: publication of the
	// recovered provider must be race-free (verified under -race) and must
	// never expose a torn providers/order state.
	stopReaders := make(chan struct{})
	var readers sync.WaitGroup
	readers.Add(1)
	go func() {
		defer readers.Done()
		for {
			select {
			case <-stopReaders:
				return
			default:
				_ = svc.Enabled()
				_ = svc.Providers()
				_, _ = svc.Provider("alpha")
			}
		}
	}()
	defer func() { close(stopReaders); readers.Wait() }()

	// IdP A comes back: the retry loop must discover and publish it.
	idpA.setDiscoveryDown(false)
	waitForProvider(t, svc, "alpha", 10*time.Second)

	// Configuration order is restored across the recovery gap: alpha was
	// configured before beta, so the order must be [alpha beta] — not the
	// discovery order [beta alpha].
	if got := providerNames(svc); len(got) != 2 || got[0] != "alpha" || got[1] != "beta" {
		t.Fatalf("Providers after alpha recovery = %v, want [alpha beta] (configuration order)", got)
	}

	// The recovered provider is fully wired: authorization URLs work.
	authURL, err := svc.AuthCodeURL("alpha", idpA.issuer+"/auth/oidc/alpha/callback")
	if err != nil {
		t.Fatalf("AuthCodeURL(alpha) after recovery: %v", err)
	}
	if authURL == "" {
		t.Error("AuthCodeURL(alpha) returned an empty URL after recovery")
	}

	// The retry loop exits once nothing is pending.
	waitRetryLoopExit(t, svc, 5*time.Second)
}

// TestNewService_RetryRestoresConfigurationOrderAcrossGaps pins the insertion
// rule for providers recovered at different times: a recovered provider slots
// in by its CONFIGURATION index, not its recovery sequence. With config
// [alpha(0), beta(1), gamma(2)], beta recovering before alpha must yield
// [beta gamma] and then [alpha beta gamma] — an append-only retry would
// produce [gamma beta alpha].
func TestNewService_RetryRestoresConfigurationOrderAcrossGaps(t *testing.T) {
	idpA := newFakeIdP(t, "client-a")
	idpB := newFakeIdP(t, "client-b")
	idpC := newFakeIdP(t, "client-c")
	idpA.setDiscoveryDown(true)
	idpB.setDiscoveryDown(true)

	cfg := retryTestConfig(0,
		config.OIDCProviderConfig{Name: "alpha", IssuerURL: idpA.issuer, ClientID: idpA.clientID, ClientSecret: "s"},
		config.OIDCProviderConfig{Name: "beta", IssuerURL: idpB.issuer, ClientID: idpB.clientID, ClientSecret: "s"},
		config.OIDCProviderConfig{Name: "gamma", IssuerURL: idpC.issuer, ClientID: idpC.clientID, ClientSecret: "s"},
	)
	svc := mustNewServiceWithRetry(t, cfg, 20*time.Millisecond)

	if got := providerNames(svc); len(got) != 1 || got[0] != "gamma" {
		t.Fatalf("Providers at boot = %v, want [gamma]", got)
	}

	// beta (config index 1) recovers first: it must slot in BEFORE gamma
	// (index 2) — the insertion rule keys on the configuration index.
	idpB.setDiscoveryDown(false)
	waitForProvider(t, svc, "beta", 10*time.Second)
	if got := providerNames(svc); len(got) != 2 || got[0] != "beta" || got[1] != "gamma" {
		t.Fatalf("Providers after beta recovery = %v, want [beta gamma]", got)
	}

	// alpha (config index 0) recovers last: it must land at the front.
	idpA.setDiscoveryDown(false)
	waitForProvider(t, svc, "alpha", 10*time.Second)
	if got := providerNames(svc); len(got) != 3 || got[0] != "alpha" || got[1] != "beta" || got[2] != "gamma" {
		t.Fatalf("Providers after alpha recovery = %v, want [alpha beta gamma] (configuration order across recovery gaps)", got)
	}

	waitRetryLoopExit(t, svc, 5*time.Second)
}

// TestNewService_CloseDuringBlockedDiscovery pins the shutdown contract: Close
// must cancel an in-flight discovery attempt and join the loop goroutine
// promptly, not wait out the 15s discoveryTimeout.
func TestNewService_CloseDuringBlockedDiscovery(t *testing.T) {
	idp := newFakeIdP(t, "client-a")
	idp.setDiscoveryDown(true) // boot: discovery fails fast
	svc := mustNewServiceWithRetry(t, retryTestConfig(0,
		config.OIDCProviderConfig{Name: "alpha", IssuerURL: idp.issuer, ClientID: idp.clientID, ClientSecret: "s"},
	), 10*time.Millisecond)

	// Flip the IdP from "failing fast" to "black-holing": the next retry
	// tick enters discovery and blocks inside it.
	block := make(chan struct{})
	entered := make(chan struct{}, 1)
	idp.setDiscoveryBlock(block, entered)
	defer close(block) // release the handler on every exit path

	select {
	case <-entered:
	case <-time.After(10 * time.Second):
		t.Fatal("retry loop never entered the blocked discovery attempt")
	}

	// Close must cancel the in-flight discovery (its context derives from
	// the retry context, not from discoveryTimeout alone) and join the
	// loop goroutine — far below the 15s discoveryTimeout. Close runs in a
	// goroutine so a regression fails the test at the select timeout
	// instead of hanging it; the deferred close(block) then releases the
	// handler so the loop and the httptest server can drain.
	start := time.Now()
	closeDone := make(chan struct{})
	go func() {
		svc.Close()
		close(closeDone)
	}()
	select {
	case <-closeDone:
	case <-time.After(5 * time.Second):
		t.Fatal("Close during a blocked discovery did not return within 5s")
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("Close during a blocked discovery took %s, want < 2s (retryCancel must abort the in-flight attempt)", d)
	}
}

// TestNewService_RetryCreatedKeySetLifecycle pins the JWKS key-set lifecycle
// on the recovery path with a non-zero cache TTL (set locally — the shared
// integration harness forces TTL 0): the retry-created keySet must be
// registered on the service, back a fully functional login flow, and be
// stopped by Close like the startup-created ones.
func TestNewService_RetryCreatedKeySetLifecycle(t *testing.T) {
	idp := newFakeIdP(t, "client-a")
	idp.setDiscoveryDown(true)
	svc := mustNewServiceWithRetry(t, retryTestConfig(1, // TTL > 0: refresh goroutine starts
		config.OIDCProviderConfig{Name: "alpha", IssuerURL: idp.issuer, ClientID: idp.clientID, ClientSecret: "s"},
	), 20*time.Millisecond)

	if n := len(svc.keySets); n != 0 {
		t.Fatalf("keySets at boot = %d, want 0 (no provider discovered yet)", n)
	}

	idp.setDiscoveryDown(false)
	waitForProvider(t, svc, "alpha", 10*time.Second)
	waitRetryLoopExit(t, svc, 5*time.Second)

	// The recovery path registered a keySet for the discovered jwks_uri.
	if n := len(svc.keySets); n != 1 {
		t.Fatalf("keySets after recovery = %d, want 1 (retry-created keySet registered)", n)
	}
	ks := svc.keySets[0]

	// The retry-created provider is fully functional: a complete SSO callback
	// verifies the id_token through the retry-built verifier/keySet.
	callbackURL := idp.issuer + "/auth/oidc/alpha/callback"
	state := extractState(t, mustAuthCodeURL(t, svc, "alpha", callbackURL))
	idp.setNonce(stateNonce(t, state))
	claims, err := svc.HandleCallback(context.Background(), "alpha", "auth-code", state, callbackURL)
	if err != nil {
		t.Fatalf("HandleCallback via the retry-created provider: %v", err)
	}
	if claims.Subject == "" {
		t.Error("expected non-empty subject from the retry-created provider")
	}

	// Close must stop the retry-created keySet: the stop channel is closed
	// (the refresh goroutine selects on it) and the registry is drained.
	svc.Close()
	if svc.keySets != nil {
		t.Errorf("keySets after Close = %v, want nil", svc.keySets)
	}
	select {
	case <-ks.stopCh:
	default:
		t.Error("retry-created keySet was not stopped by Close (stopCh still open)")
	}
}
