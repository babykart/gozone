package oidc

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/babykart/gozone/internal/config"
	"github.com/babykart/gozone/internal/testutil"
)

// integrationStateKey is the AES-256 key used to encrypt/decrypt state tokens
// in the integration tests (kept in sync with the key used by newTestService).
const integrationStateKey = "test-state-key-32-bytes-long-000"

// fakeIdP is a minimal OIDC provider used to exercise NewService discovery and
// the full HandleCallback flow end-to-end without an external identity
// provider. It serves a discovery document, a JWKS endpoint, and a token
// endpoint that mints a signed id_token carrying a configurable nonce. The
// discovery's issuer is the server's base URL, which coreos/go-oidc requires to
// match the configured IssuerURL exactly.
type fakeIdP struct {
	srv      *httptest.Server
	priv     *rsa.PrivateKey
	jwksBody []byte
	kid      string
	issuer   string
	clientID string

	mu             sync.Mutex
	nonce          string   // nonce embedded in the minted id_token
	omitToken      bool     // when true, /token omits the id_token
	tokenFail      bool     // when true, /token returns 500
	advertisedAlgs []string // when non-nil, overrides the discovery signing-alg list
	// emailVerifiedOverride, when non-nil, replaces the id_token's
	// email_verified claim with the given value verbatim — used to emit the
	// non-boolean spellings some real IdPs produce ("true" as a string, 1 as
	// a number).
	emailVerifiedOverride interface{}
	// discoveryDown, when true, makes the discovery endpoint answer 500,
	// simulating an IdP that is down while keeping the httptest server (and
	// its URL) alive — the provider-retry tests flip it back up mid-test.
	discoveryDown bool
	// discoveryBlock, when non-nil, makes the discovery handler wait on the
	// channel (or the request context's cancellation) before answering: a
	// black-holing IdP for the Close-during-blocked-discovery test.
	// discoveryEntered, when non-nil, is signalled (non-blocking send) each
	// time a discovery request enters the blocking handler.
	discoveryBlock   chan struct{}
	discoveryEntered chan struct{}
}

func (idp *fakeIdP) setAdvertisedAlgs(algs []string) {
	idp.mu.Lock()
	idp.advertisedAlgs = algs
	idp.mu.Unlock()
}

// setDiscoveryDown toggles the discovery endpoint between answering the
// document (false) and failing with 500 (true), simulating an IdP going down
// or coming back without re-binding the server's port.
func (idp *fakeIdP) setDiscoveryDown(b bool) {
	idp.mu.Lock()
	idp.discoveryDown = b
	idp.mu.Unlock()
}

// setDiscoveryBlock installs (or clears, with nil) a black-hole mode for the
// discovery endpoint: requests signal entered (non-blocking) and then wait on
// block or on the request context's cancellation.
func (idp *fakeIdP) setDiscoveryBlock(block, entered chan struct{}) {
	idp.mu.Lock()
	idp.discoveryBlock = block
	idp.discoveryEntered = entered
	idp.mu.Unlock()
}

func (idp *fakeIdP) setEmailVerified(v interface{}) {
	idp.mu.Lock()
	idp.emailVerifiedOverride = v
	idp.mu.Unlock()
}

func newFakeIdP(t *testing.T, clientID string) *fakeIdP {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	const kid = "integration-kid"
	privJWK := jose.JSONWebKey{Key: priv, KeyID: kid, Algorithm: "RS256", Use: "sig"}
	pubJWK := privJWK.Public()
	jwksBody, err := json.Marshal(struct {
		Keys []jose.JSONWebKey `json:"keys"`
	}{Keys: []jose.JSONWebKey{pubJWK}})
	if err != nil {
		t.Fatalf("marshal jwks: %v", err)
	}

	idp := &fakeIdP{priv: priv, kid: kid, jwksBody: jwksBody, clientID: clientID}
	idp.srv = httptest.NewServer(idp)
	t.Cleanup(idp.srv.Close)
	// The issuer must equal the server's base URL so oidc.NewProvider's issuer
	// assertion passes.
	idp.issuer = idp.srv.URL
	return idp
}

func (idp *fakeIdP) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/.well-known/openid-configuration":
		idp.handleDiscovery(w, r)
	case "/jwks":
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(idp.jwksBody)
	case "/token":
		idp.handleToken(w)
	default:
		http.NotFound(w, r)
	}
}

func (idp *fakeIdP) handleDiscovery(w http.ResponseWriter, r *http.Request) {
	idp.mu.Lock()
	down := idp.discoveryDown
	block := idp.discoveryBlock
	entered := idp.discoveryEntered
	algs := idp.advertisedAlgs
	idp.mu.Unlock()

	if entered != nil {
		select {
		case entered <- struct{}{}:
		default:
		}
	}
	if block != nil {
		// Black-holing IdP: hang until the test releases the channel or the
		// client (the discovery context) goes away.
		select {
		case <-block:
		case <-r.Context().Done():
			return
		}
	}
	if down {
		http.Error(w, "idp down", http.StatusInternalServerError)
		return
	}
	if algs == nil {
		algs = []string{"RS256"}
	}
	doc := map[string]interface{}{
		"issuer":                                idp.issuer,
		"authorization_endpoint":                idp.issuer + "/auth",
		"token_endpoint":                        idp.issuer + "/token",
		"jwks_uri":                              idp.issuer + "/jwks",
		"end_session_endpoint":                  idp.issuer + "/logout",
		"id_token_signing_alg_values_supported": algs,
		"response_types_supported":              []string{"code"},
		"subject_types_supported":               []string{"public"},
	}
	writeJSON(w, doc)
}

func (idp *fakeIdP) handleToken(w http.ResponseWriter) {
	idp.mu.Lock()
	omit, fail, nonce := idp.omitToken, idp.tokenFail, idp.nonce
	idp.mu.Unlock()

	if fail {
		http.Error(w, "token endpoint broken", http.StatusInternalServerError)
		return
	}
	resp := map[string]interface{}{
		"access_token": "fake-access-token",
		"token_type":   "Bearer",
		"expires_in":   3600,
	}
	if !omit {
		resp["id_token"] = idp.mintIDToken(nonce)
	}
	writeJSON(w, resp)
}

// mintIDToken signs a compact JWS carrying the given nonce and the fake IdP's
// fixed subject/issuer/audience. exp/iat keep it inside the verifier's skew
// window.
func (idp *fakeIdP) mintIDToken(nonce string) string {
	now := time.Now()
	claims := map[string]interface{}{
		"iss":                idp.issuer,
		"sub":                "user-sub-123",
		"aud":                idp.clientID,
		"nonce":              nonce,
		"email":              "alice@example.com",
		"preferred_username": "alice",
		"name":               "Alice Example",
		"exp":                now.Add(time.Hour).Unix(),
		"iat":                now.Unix(),
	}
	idp.mu.Lock()
	if idp.emailVerifiedOverride != nil {
		claims["email_verified"] = idp.emailVerifiedOverride
	} else {
		claims["email_verified"] = true
	}
	idp.mu.Unlock()
	payload, _ := json.Marshal(claims)
	signer, err := jose.NewSigner(
		jose.SigningKey{Algorithm: jose.RS256, Key: idp.priv},
		&jose.SignerOptions{ExtraHeaders: map[jose.HeaderKey]interface{}{"kid": idp.kid}},
	)
	if err != nil {
		panic("oidc test: new signer: " + err.Error())
	}
	obj, err := signer.Sign(payload)
	if err != nil {
		panic("oidc test: sign: " + err.Error())
	}
	compact, err := obj.CompactSerialize()
	if err != nil {
		panic("oidc test: compact serialize: " + err.Error())
	}
	return compact
}

func (idp *fakeIdP) setNonce(n string) {
	idp.mu.Lock()
	idp.nonce = n
	idp.mu.Unlock()
}

func (idp *fakeIdP) setOmitToken(b bool) {
	idp.mu.Lock()
	idp.omitToken = b
	idp.mu.Unlock()
}

func (idp *fakeIdP) setTokenFail(b bool) {
	idp.mu.Lock()
	idp.tokenFail = b
	idp.mu.Unlock()
}

func writeJSON(w http.ResponseWriter, v interface{}) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

// mustNewService wires a Service from NewService with an in-memory test
// database, failing the test on error. NewService requires a DB for enabled
// configs (state consumption is DB-backed); discovery itself is exercised
// against the fake IdP.
func mustNewService(t *testing.T, cfg *config.Config) *Service {
	t.Helper()
	svc, err := NewService(context.Background(), cfg, []byte(integrationStateKey), testutil.NewTestDB(t))
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	t.Cleanup(svc.Close)
	return svc
}

// newIntegrationService wires a Service whose single provider points at the
// fake IdP. JWKS background refresh is disabled (TTL 0) to keep the test
// deterministic and free of background goroutines.
func newIntegrationService(t *testing.T, idp *fakeIdP, name string) *Service {
	t.Helper()
	cfg := &config.Config{
		OIDC: config.OIDCConfig{
			Enabled: true,
			Providers: []config.OIDCProviderConfig{
				{
					Name:         name,
					IssuerURL:    idp.issuer,
					ClientID:     idp.clientID,
					ClientSecret: "test-secret",
				},
			},
			JWKSCacheTTLMinutes: 0,
		},
	}
	return mustNewService(t, cfg)
}

// extractState pulls the encrypted state parameter out of an authorization URL.
func extractState(t *testing.T, authURL string) string {
	t.Helper()
	u, err := url.Parse(authURL)
	if err != nil {
		t.Fatalf("parse auth URL: %v", err)
	}
	return u.Query().Get("state")
}

// mustAuthCodeURL wraps AuthCodeURL for tests that only need the resulting URL.
func mustAuthCodeURL(t *testing.T, svc *Service, provider, callbackURL string) string {
	t.Helper()
	u, err := svc.AuthCodeURL(provider, callbackURL)
	if err != nil {
		t.Fatalf("AuthCodeURL(%q): %v", provider, err)
	}
	return u
}

// stateNonce decrypts an encrypted state token to recover the nonce the IdP must
// echo back in the id_token.
func stateNonce(t *testing.T, state string) string {
	t.Helper()
	payload, err := verifyStateToken([]byte(integrationStateKey), state)
	if err != nil {
		t.Fatalf("verifyStateToken: %v", err)
	}
	return payload.Nonce
}

// TestNewService_DiscoverWiresProvider exercises the discover() path: a
// reachable IdP yields a provider instance carrying the discovery issuer, the
// end_session_endpoint, the generic display-name fallback, and "openid" as the
// first scope.
func TestNewService_DiscoverWiresProvider(t *testing.T) {
	idp := newFakeIdP(t, "gozone-client")
	svc := newIntegrationService(t, idp, "fake")

	if !svc.Enabled() {
		t.Fatal("service must be enabled with a reachable provider")
	}
	inst, ok := svc.Provider("fake")
	if !ok {
		t.Fatal("provider 'fake' must be discovered")
	}
	if inst.Issuer != idp.issuer {
		t.Errorf("Issuer = %q, want %q", inst.Issuer, idp.issuer)
	}
	if inst.EndSessionURL != idp.issuer+"/logout" {
		t.Errorf("EndSessionURL = %q, want %q", inst.EndSessionURL, idp.issuer+"/logout")
	}
	if inst.DisplayName != "fake" {
		t.Errorf("DisplayName = %q, want 'fake' (generic fallback)", inst.DisplayName)
	}
	if inst.Icon != "" {
		t.Errorf("Icon = %q, want empty for a generic provider", inst.Icon)
	}
	if len(inst.Scopes) == 0 || inst.Scopes[0] != ScopeOpenID {
		t.Errorf("Scopes = %v, want 'openid' first", inst.Scopes)
	}
	// The EndSessionURL must also surface via the Service accessor (Logout path).
	if got := svc.EndSessionURL("fake"); got != idp.issuer+"/logout" {
		t.Errorf("Service.EndSessionURL = %q, want logout URL", got)
	}
}

// TestNewService_DisplayNameOverride confirms an explicit DisplayName in config
// wins over the generic/preset fallback.
func TestNewService_DisplayNameOverride(t *testing.T) {
	idp := newFakeIdP(t, "cid")
	cfg := &config.Config{OIDC: config.OIDCConfig{Enabled: true, JWKSCacheTTLMinutes: 0, Providers: []config.OIDCProviderConfig{
		{Name: "fake", DisplayName: "Custom Label", IssuerURL: idp.issuer, ClientID: "cid", ClientSecret: "s"},
	}}}
	svc := mustNewService(t, cfg)

	inst, _ := svc.Provider("fake")
	if inst.DisplayName != "Custom Label" {
		t.Errorf("DisplayName = %q, want override 'Custom Label'", inst.DisplayName)
	}
}

// TestNewService_PresetDefaults confirms a well-known provider name (gitea)
// picks up the preset display name and icon during discovery.
func TestNewService_PresetDefaults(t *testing.T) {
	idp := newFakeIdP(t, "cid")
	svc := newIntegrationService(t, idp, "gitea")

	inst, _ := svc.Provider("gitea")
	if inst.DisplayName != "Gitea" {
		t.Errorf("DisplayName = %q, want preset 'Gitea'", inst.DisplayName)
	}
	if inst.Icon != "gitea" {
		t.Errorf("Icon = %q, want 'gitea'", inst.Icon)
	}
}

// TestNewService_UnreachableProviderSkipped confirms a provider whose discovery
// fails is skipped at boot (logged) rather than aborting construction, and the
// resulting service is disabled because no provider came up. The skip is no
// longer final: the background retry loop must keep re-attempting discovery on
// its interval while the provider stays unregistered, and Close must cancel
// and join that loop cleanly. The service is built through the retry-interval
// seam with a short interval so the ticks happen inside the test.
func TestNewService_UnreachableProviderSkipped(t *testing.T) {
	var hits atomic.Int64
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		http.Error(w, "broken", http.StatusInternalServerError)
	}))
	t.Cleanup(bad.Close)

	cfg := &config.Config{OIDC: config.OIDCConfig{Enabled: true, JWKSCacheTTLMinutes: 0, Providers: []config.OIDCProviderConfig{
		{Name: "dead", IssuerURL: bad.URL, ClientID: "c", ClientSecret: "s"},
	}}}
	svc := mustNewServiceWithRetry(t, cfg, 10*time.Millisecond)

	if svc.Enabled() {
		t.Error("service must be disabled when the only provider is unreachable")
	}
	if _, ok := svc.Provider("dead"); ok {
		t.Error("unreachable provider must not be registered")
	}

	// Cross several retry ticks: discovery must be re-attempted (the hit
	// counter grows past the initial boot attempt) while the provider stays
	// unregistered and the service stays disabled. Poll instead of sleeping a
	// fixed span so the assertion is robust under load.
	waitForDiscoveryHits(t, &hits, 3, 2*time.Second)
	if svc.Enabled() {
		t.Error("service must stay disabled while the IdP keeps failing")
	}
	if _, ok := svc.Provider("dead"); ok {
		t.Error("provider must stay unregistered while the IdP keeps failing")
	}
	// Close (registered by the constructor helper) runs while the retry loop
	// is still ticking — it must cancel and join the goroutine cleanly.
}

// TestHandleCallback_HappyPath is the end-to-end SSO flow against the fake IdP:
// discover → AuthCodeURL → token exchange → id_token verification → claim
// extraction. It is the primary regression guard for the entire callback path.
func TestHandleCallback_HappyPath(t *testing.T) {
	idp := newFakeIdP(t, "gozone-client")
	svc := newIntegrationService(t, idp, "fake")

	callbackURL := idp.issuer + "/auth/oidc/fake/callback"
	authURL, err := svc.AuthCodeURL("fake", callbackURL)
	if err != nil {
		t.Fatalf("AuthCodeURL: %v", err)
	}
	state := extractState(t, authURL)
	// Make the IdP echo the nonce bound into the encrypted state token.
	idp.setNonce(stateNonce(t, state))

	claims, err := svc.HandleCallback(context.Background(), "fake", "auth-code-xyz", state, callbackURL)
	if err != nil {
		t.Fatalf("HandleCallback: %v", err)
	}
	if claims.Subject != "user-sub-123" {
		t.Errorf("Subject = %q, want user-sub-123", claims.Subject)
	}
	if claims.Issuer != idp.issuer {
		t.Errorf("Issuer = %q, want %q", claims.Issuer, idp.issuer)
	}
	if claims.Email != "alice@example.com" || !claims.EmailVerified {
		t.Errorf("email claims = %q/%v, want alice@example.com/true", claims.Email, claims.EmailVerified)
	}
	if claims.PreferredUsername != "alice" || claims.Name != "Alice Example" {
		t.Errorf("profile claims = %q/%q, want alice/Alice Example", claims.PreferredUsername, claims.Name)
	}
	if claims.Raw == nil {
		t.Error("Raw claims must be populated for handler-side role/group mapping")
	}
	// The raw ID token must be retained so the session can forward it as
	// id_token_hint at RP-initiated logout (required by Keycloak-like IdPs).
	if claims.IDToken == "" || strings.Count(claims.IDToken, ".") != 2 {
		t.Errorf("IDToken = %q, want a compact JWS", claims.IDToken)
	}
}

// TestHandleCallback_NonceMismatch verifies the C-1 replay guard: an id_token
// whose nonce does not match the one bound in the encrypted state is rejected.
func TestHandleCallback_NonceMismatch(t *testing.T) {
	idp := newFakeIdP(t, "gozone-client")
	svc := newIntegrationService(t, idp, "fake")
	callbackURL := idp.issuer + "/auth/oidc/fake/callback"
	state := extractState(t, mustAuthCodeURL(t, svc, "fake", callbackURL))

	idp.setNonce("tampered-nonce")

	_, err := svc.HandleCallback(context.Background(), "fake", "code", state, callbackURL)
	if err == nil || !strings.Contains(err.Error(), "nonce mismatch") {
		t.Errorf("expected nonce mismatch error, got %v", err)
	}
}

// TestHandleCallback_NoIDToken verifies the provider that omits the id_token
// from the token response is rejected (GoZone requires an id_token).
func TestHandleCallback_NoIDToken(t *testing.T) {
	idp := newFakeIdP(t, "gozone-client")
	svc := newIntegrationService(t, idp, "fake")
	callbackURL := idp.issuer + "/auth/oidc/fake/callback"
	state := extractState(t, mustAuthCodeURL(t, svc, "fake", callbackURL))
	idp.setNonce(stateNonce(t, state))
	idp.setOmitToken(true)

	_, err := svc.HandleCallback(context.Background(), "fake", "code", state, callbackURL)
	if err == nil || !strings.Contains(err.Error(), "id_token") {
		t.Errorf("expected missing id_token error, got %v", err)
	}
}

// TestHandleCallback_TokenExchangeFailure verifies a failing token endpoint
// surfaces a token-exchange error after the state passes verification.
func TestHandleCallback_TokenExchangeFailure(t *testing.T) {
	idp := newFakeIdP(t, "gozone-client")
	idp.setTokenFail(true)
	svc := newIntegrationService(t, idp, "fake")
	callbackURL := idp.issuer + "/auth/oidc/fake/callback"
	state := extractState(t, mustAuthCodeURL(t, svc, "fake", callbackURL))
	idp.setNonce(stateNonce(t, state))

	_, err := svc.HandleCallback(context.Background(), "fake", "code", state, callbackURL)
	if err == nil || !strings.Contains(err.Error(), "token exchange") {
		t.Errorf("expected token exchange error, got %v", err)
	}
}

// TestNewService_ProvidersConfigurationOrder verifies that Providers() returns
// the providers in configuration order, not map order. Before the fix the
// slice was built by ranging over the providers map, whose iteration order is
// deliberately randomized by the Go runtime — on a multi-IdP deployment the
// login page reordered its "Sign in with …" buttons on every render. The
// configured names are deliberately not in alphabetical order so the test also
// catches an accidental sort by name, and the order is asserted repeatedly
// because a single map iteration can coincidentally match.
func TestNewService_ProvidersConfigurationOrder(t *testing.T) {
	idpZeta := newFakeIdP(t, "client-zeta")
	idpAlpha := newFakeIdP(t, "client-alpha")
	idpMid := newFakeIdP(t, "client-mid")
	cfg := &config.Config{
		OIDC: config.OIDCConfig{
			Enabled: true,
			Providers: []config.OIDCProviderConfig{
				{Name: "zeta", IssuerURL: idpZeta.issuer, ClientID: idpZeta.clientID, ClientSecret: "s"},
				{Name: "alpha", IssuerURL: idpAlpha.issuer, ClientID: idpAlpha.clientID, ClientSecret: "s"},
				{Name: "mid", IssuerURL: idpMid.issuer, ClientID: idpMid.clientID, ClientSecret: "s"},
			},
			JWKSCacheTTLMinutes: 0,
		},
	}
	svc := mustNewService(t, cfg)

	want := []string{"zeta", "alpha", "mid"}
	for attempt := 0; attempt < 20; attempt++ {
		ps := svc.Providers()
		if len(ps) != len(want) {
			t.Fatalf("Providers = %d items, want %d", len(ps), len(want))
		}
		for i, name := range want {
			if ps[i].Name != name {
				t.Fatalf("Providers order on attempt %d = [%s %s %s], want %v",
					attempt, ps[0].Name, ps[1].Name, ps[2].Name, want)
			}
		}
	}

	// A provider whose discovery fails must not leave a gap: the remaining
	// providers keep their relative configuration order. ".invalid" is a
	// reserved TLD (RFC 2606) that can never resolve, so discovery fails
	// without emitting real network traffic.
	cfg2 := &config.Config{
		OIDC: config.OIDCConfig{
			Enabled: true,
			Providers: []config.OIDCProviderConfig{
				{Name: "broken", IssuerURL: "https://unreachable.invalid", ClientID: "c", ClientSecret: "s"},
				{Name: "zeta", IssuerURL: idpZeta.issuer, ClientID: idpZeta.clientID, ClientSecret: "s"},
				{Name: "mid", IssuerURL: idpMid.issuer, ClientID: idpMid.clientID, ClientSecret: "s"},
			},
			JWKSCacheTTLMinutes: 0,
		},
	}
	svc2 := mustNewService(t, cfg2)
	ps2 := svc2.Providers()
	if len(ps2) != 2 || ps2[0].Name != "zeta" || ps2[1].Name != "mid" {
		names := make([]string, len(ps2))
		for i, p := range ps2 {
			names[i] = p.Name
		}
		t.Errorf("Providers after failed discovery = %v, want [zeta mid] in configuration order", names)
	}
}

// TestNewService_UnsafeAdvertisedAlgsKeptOutOfVerifier exercises the verifier
// crypto policy end-to-end through the fake IdP. The discovery document
// advertises a mix of RS256 (what the IdP actually signs with) and unsafe
// algorithms (HS256, none): the verifier must still accept the RS256-signed
// token — the safe advertisement survives the intersection — while the unsafe
// entries never reach SupportedSigningAlgs (locked at the unit level by
// TestVerifierSupportedAlgs).
func TestNewService_UnsafeAdvertisedAlgsKeptOutOfVerifier(t *testing.T) {
	idp := newFakeIdP(t, "gozone-client")
	idp.setAdvertisedAlgs([]string{"RS256", "HS256", "none"})
	svc := newIntegrationService(t, idp, "fake")
	callbackURL := idp.issuer + "/auth/oidc/fake/callback"
	state := extractState(t, mustAuthCodeURL(t, svc, "fake", callbackURL))
	idp.setNonce(stateNonce(t, state))

	claims, err := svc.HandleCallback(context.Background(), "fake", "code", state, callbackURL)
	if err != nil {
		t.Fatalf("RS256 token must still verify when the advertisement mixes safe and unsafe algs: %v", err)
	}
	if claims.Subject == "" {
		t.Error("expected non-empty subject claims")
	}
}

// TestNewService_UnsafeOnlyAdvertisementFallsBackToAcceptedSet exercises the
// fallback: a discovery document that advertises only unsafe algorithms must
// not import them into the verifier's policy. The full accepted set is used
// instead, so the RS256-signed token still verifies — the advertisement can
// only ever narrow the accepted set, never widen it. (Before the
// intersection, the raw ["HS256"] advertisement was copied into
// SupportedSigningAlgs and the correctly RS256-signed token was rejected for
// the wrong reason, breaking login against a misconfigured-but-correctly-
// signing IdP while offering no real protection.)
func TestNewService_UnsafeOnlyAdvertisementFallsBackToAcceptedSet(t *testing.T) {
	idp := newFakeIdP(t, "gozone-client")
	idp.setAdvertisedAlgs([]string{"HS256"})
	svc := newIntegrationService(t, idp, "fake")
	callbackURL := idp.issuer + "/auth/oidc/fake/callback"
	state := extractState(t, mustAuthCodeURL(t, svc, "fake", callbackURL))
	idp.setNonce(stateNonce(t, state))

	claims, err := svc.HandleCallback(context.Background(), "fake", "code", state, callbackURL)
	if err != nil {
		t.Fatalf("RS256 token must verify when the unsafe-only advertisement falls back to the accepted set: %v", err)
	}
	if claims.Subject == "" {
		t.Error("expected non-empty subject claims")
	}
}

// TestHandleCallback_NonBooleanEmailVerified exercises the tolerant
// email_verified decoding end-to-end. Some identity providers emit the claim
// as a string ("true") or a number (1) instead of the spec's JSON boolean;
// a strict decode used to fail the whole claim unmarshal, so the entire SSO
// login broke on those providers with an opaque "decode id token claims"
// error and every profile claim (email, preferred_username, name) was lost.
func TestHandleCallback_NonBooleanEmailVerified(t *testing.T) {
	cases := []struct {
		name         string
		emailValue   interface{}
		wantVerified bool
	}{
		{"string true", "true", true},
		{"string True", "True", true},
		{"number one", 1, true},
		{"string one", "1", true},
		{"string false", "false", false},
		{"unrecognised string", "maybe", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			idp := newFakeIdP(t, "gozone-client")
			idp.setEmailVerified(tc.emailValue)
			svc := newIntegrationService(t, idp, "fake")
			callbackURL := idp.issuer + "/auth/oidc/fake/callback"
			state := extractState(t, mustAuthCodeURL(t, svc, "fake", callbackURL))
			idp.setNonce(stateNonce(t, state))

			claims, err := svc.HandleCallback(context.Background(), "fake", "code", state, callbackURL)
			if err != nil {
				t.Fatalf("login must succeed with email_verified=%v (%T): %v", tc.emailValue, tc.emailValue, err)
			}
			// The other profile claims must survive alongside the tolerant
			// field — they used to be lost wholesale when the strict decode
			// failed.
			if claims.Email != "alice@example.com" {
				t.Errorf("email claim = %q, want alice@example.com", claims.Email)
			}
			if claims.PreferredUsername != "alice" {
				t.Errorf("preferred_username claim = %q, want alice", claims.PreferredUsername)
			}
			if claims.Name != "Alice Example" {
				t.Errorf("name claim = %q, want Alice Example", claims.Name)
			}
			if claims.EmailVerified != tc.wantVerified {
				t.Errorf("email_verified = %v, want %v", claims.EmailVerified, tc.wantVerified)
			}
		})
	}
}

// TestHandleCallback_BooleanEmailVerifiedStillWorks pins the spec-compliant
// spelling: with the default boolean true the flow behaves exactly as before
// the tolerant decoding was introduced.
func TestHandleCallback_BooleanEmailVerifiedStillWorks(t *testing.T) {
	idp := newFakeIdP(t, "gozone-client")
	svc := newIntegrationService(t, idp, "fake")
	callbackURL := idp.issuer + "/auth/oidc/fake/callback"
	state := extractState(t, mustAuthCodeURL(t, svc, "fake", callbackURL))
	idp.setNonce(stateNonce(t, state))

	claims, err := svc.HandleCallback(context.Background(), "fake", "code", state, callbackURL)
	if err != nil {
		t.Fatalf("boolean email_verified must keep working: %v", err)
	}
	if !claims.EmailVerified {
		t.Error("boolean true email_verified must decode as verified")
	}
}
