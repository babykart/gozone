package oidc

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"github.com/babykart/gozone/internal/config"
	"github.com/babykart/gozone/internal/database"
	"github.com/babykart/gozone/internal/logger"
)

// Claims are the normalized user attributes extracted from a verified ID token
// after a successful OIDC callback. Field names follow the OIDC core claim
// names; the handlers map them onto GoZone user attributes.
type Claims struct {
	// Subject is the IdP-stable identifier (the "sub" claim). Combined with
	// the issuer it uniquely identifies an external identity.
	Subject string
	// Issuer is the token issuer URL (the "iss" claim), used as the link key
	// half (issuer, subject) → local user.
	Issuer string
	// Email is the user's email claim, when provided.
	Email string
	// EmailVerified mirrors the "email_verified" claim.
	EmailVerified bool
	// PreferredUsername mirrors "preferred_username", used as the default
	// username for just-in-time provisioning.
	PreferredUsername string
	// Name mirrors "name", split into first/last for the local user record.
	Name string
	// IDToken is the raw ID token JWT received at login. It is retained so the
	// handler can carry it in the session for RP-initiated logout: some IdPs
	// (notably Keycloak) require id_token_hint at their end_session_endpoint to
	// identify the SSO session to end.
	IDToken string
	// Raw is the full decoded ID-token claim set. It lets the handler apply
	// config-driven claim mappings (role/group extraction along arbitrary
	// dotted paths such as "realm_access.roles") without the oidc package
	// having to know every provider's claim shape.
	Raw map[string]json.RawMessage
}

// ProviderInstance is a single configured, discovered identity provider.
type ProviderInstance struct {
	Name        string
	DisplayName string
	Icon        string
	Issuer      string
	Scopes      []string
	// EndSessionURL is the provider's RP-initiated logout endpoint
	// (discovery "end_session_endpoint"), or empty when the provider does
	// not advertise one. Used by the Logout handler to redirect the browser back
	// to the IdP so its SSO cookie is also cleared.
	EndSessionURL string
	// configIndex is the provider's position in the configuration list. The
	// background discovery-retry loop uses it to publish a recovered provider
	// at its configuration position instead of appending it in recovery order.
	configIndex int
	oauth2      *oauth2.Config
	verifier    *oidc.IDTokenVerifier
}

// cloneOAuth2Config returns a copy of the provider's oauth2.Config with
// RedirectURL set to callbackURL. The shared instance is never mutated, so
// concurrent calls to AuthCodeURL / HandleCallback cannot race on RedirectURL.
// The Scopes slice is shared (read-only after discovery), all
// other fields are value types.
func (inst *ProviderInstance) cloneOAuth2Config(callbackURL string) oauth2.Config {
	cfg := *inst.oauth2
	cfg.RedirectURL = callbackURL
	return cfg
}

// Service holds the set of discovered OIDC providers and provides the
// stateless, PKCE-backed authorization flow. The zero value is a disabled
// service (Enabled() == false, every provider lookup misses).
type Service struct {
	// mu guards providers, order and keySets: the background discovery-retry
	// loop publishes recovered providers concurrently with request-time
	// readers (Enabled/Provider/Providers) and with Close.
	mu        sync.Mutex
	providers map[string]*ProviderInstance
	// order preserves the configuration order of the discovered providers;
	// Providers() iterates it so the login page renders the sign-in buttons
	// in a stable, operator-defined sequence. Go map iteration is
	// deliberately randomized, so the map alone cannot honour that contract.
	// Kept in sync with providers by addProvider/insertRecoveredProvider.
	order    []*ProviderInstance
	stateKey []byte
	keySets  []*cachedKeySet // started background refresh goroutines; Close stops them
	// db backs the cluster-wide single-use consumption of OIDC state tokens
	// (oidc_consumed_states). A nil db is only possible on a disabled service
	// or a hand-built test Service; HandleCallback fails closed in that case.
	db *database.DB
	// retryCancel stops the background provider-discovery retry loop (nil
	// when no provider was pending at startup). retryWG tracks the loop
	// goroutine so Close can join it before stopping the key sets.
	retryCancel context.CancelFunc
	retryWG     sync.WaitGroup
}

// ErrDisabled is returned by NewService/Service methods when OIDC is not
// configured, so callers can branch without a nil check.
var ErrDisabled = errors.New("oidc: single sign-on is disabled")

// ErrUnknownProvider is returned when a provider name has no configured
// instance (e.g. a stale login button or a tampered state token).
var ErrUnknownProvider = errors.New("oidc: unknown provider")

// addProvider records a discovered provider in both lookup structures: the
// name-keyed map used by Provider(), and the configuration-order slice iterated
// by Providers(). Callers must never populate svc.providers directly or the two
// structures drift apart. Startup discovery iterates the configuration in
// order, so a plain append here IS the configuration position; the retry loop
// publishes through insertRecoveredProvider instead.
//
// The caller must hold s.mu once the service is shared. Startup construction
// and single-threaded test fixtures run before publication and need no lock.
func (s *Service) addProvider(inst *ProviderInstance) {
	s.providers[inst.Name] = inst
	s.order = append(s.order, inst)
}

// insertRecoveredProvider records a provider the background retry loop
// discovered after startup: the name-keyed map entry plus a position-aware
// insert into the order slice. The position is the count of published
// providers with a LOWER configuration index, so a late-recovered provider
// slots into its configured place rather than appending in recovery order.
// Configuration indexes are unique per provider (one pending entry per
// configuration slot), so the strict comparison is unambiguous. The caller
// must hold s.mu.
func (s *Service) insertRecoveredProvider(inst *ProviderInstance) {
	s.providers[inst.Name] = inst
	pos := 0
	for _, p := range s.order {
		if p.configIndex < inst.configIndex {
			pos++
		}
	}
	s.order = slices.Insert(s.order, pos, inst)
}

// discoveryTimeout bounds each provider's discovery: an IdP that
// black-holes connections must not stall startup — for its own provider or
// for every provider queued after it — past a hard deadline.
const discoveryTimeout = 15 * time.Second

// exchangeTimeout bounds the authorization-code token exchange in
// HandleCallback: an IdP that accepts the redirect but black-holes the token
// endpoint must not leave the callback goroutine hanging until TCP gives up.
// It is a variable so tests can shorten it; production value matches the
// discovery bound.
var exchangeTimeout = 15 * time.Second

// providerRetryInterval is the production cadence of the background
// discovery-retry loop that re-attempts providers skipped at startup. Tests
// inject a shorter interval via newServiceWithRetryInterval.
const providerRetryInterval = time.Minute

// retryableProvider is a value copy of a provider configuration whose startup
// discovery failed, together with its configuration index. The retry loop owns
// its pending slice; copying (with the Scopes slice cloned) isolates the loop
// from later mutations of the caller's configuration.
type retryableProvider struct {
	pc          config.OIDCProviderConfig
	configIndex int
}

// copyProviderConfig returns a value copy of pc with its Scopes slice cloned.
func copyProviderConfig(pc *config.OIDCProviderConfig) config.OIDCProviderConfig {
	cp := *pc
	cp.Scopes = slices.Clone(pc.Scopes)
	return cp
}

// NewService discovers and wires every provider declared in the configuration.
//
// Discovery is best-effort per provider: a provider whose IdP is unreachable
// at startup is skipped (logged at warn level) rather than aborting server
// boot — the remaining providers and local login still work. A skipped
// provider is not skipped forever: a background loop re-attempts its discovery
// on providerRetryInterval until the IdP answers, then publishes it in
// configuration order — no restart needed. Each attempt is bounded by
// discoveryTimeout, and Close cancels the loop and any in-flight attempt.
func NewService(ctx context.Context, cfg *config.Config, stateKey []byte, db *database.DB) (*Service, error) {
	return newServiceWithRetryInterval(ctx, cfg, stateKey, db, providerRetryInterval)
}

// newServiceWithRetryInterval is NewService with an explicit retry cadence, so
// tests can drive the background loop on a millisecond scale.
func newServiceWithRetryInterval(ctx context.Context, cfg *config.Config, stateKey []byte, db *database.DB, retryInterval time.Duration) (*Service, error) {
	svc := &Service{stateKey: stateKey, db: db}
	if cfg == nil || !cfg.OIDC.Enabled || len(cfg.OIDC.Providers) == 0 {
		return svc, nil
	}
	// L-3: single-use state consumption is a fail-closed, DB-backed operation.
	// An enabled service that silently skipped consumption would re-open the
	// replay gap, so refuse to start instead of degrading.
	if db == nil {
		return nil, errors.New("oidc: enabled configuration requires a database for state consumption")
	}
	jwksTTL := time.Duration(cfg.OIDC.JWKSCacheTTLMinutes) * time.Minute
	svc.providers = make(map[string]*ProviderInstance)
	var pending []retryableProvider
	for i := range cfg.OIDC.Providers {
		pc := &cfg.OIDC.Providers[i]
		// Bound every attempt individually: a caller-supplied context (or
		// none) must not let one black-holing IdP stall the whole discovery
		// loop.
		discCtx, cancel := context.WithTimeout(ctx, discoveryTimeout)
		inst, keySet, err := discover(discCtx, pc, cfg.OIDC.Scopes, jwksTTL)
		cancel()
		if err != nil {
			logger.Warn("oidc provider discovery failed at startup; retrying in the background",
				"provider", pc.Name, "issuer", pc.IssuerURL, "error", err)
			pending = append(pending, retryableProvider{pc: copyProviderConfig(pc), configIndex: i})
			continue
		}
		inst.configIndex = i
		svc.addProvider(inst)
		if keySet != nil {
			svc.keySets = append(svc.keySets, keySet)
		}
		logger.Info("oidc provider ready",
			"provider", pc.Name, "issuer", pc.IssuerURL,
			"jwks_ttl_minutes", cfg.OIDC.JWKSCacheTTLMinutes)
	}
	if len(pending) > 0 {
		retryCtx, cancel := context.WithCancel(context.Background())
		svc.retryCancel = cancel
		svc.retryWG.Add(1)
		go svc.retryLoop(retryCtx, pending, retryInterval, jwksTTL, slices.Clone(cfg.OIDC.Scopes))
	}
	return svc, nil
}

// retryLoop re-attempts discovery for every provider skipped at startup, once
// per interval, until each one answers or the retry context is cancelled by
// Close. It owns the pending slice and prunes providers as they are published;
// it exits when nothing is pending or the context is cancelled.
func (s *Service) retryLoop(retryCtx context.Context, pending []retryableProvider, interval, jwksTTL time.Duration, globalScopes []string) {
	defer s.retryWG.Done()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		next := make([]retryableProvider, 0, len(pending))
		for _, p := range pending {
			// The attempt context derives from retryCtx (bounded by
			// discoveryTimeout): Close must be able to abort an in-flight
			// discovery against a black-holing IdP instead of waiting out
			// the full timeout. Discovery NEVER holds mu, so a slow IdP
			// cannot block request-time readers or Close either.
			discCtx, cancel := context.WithTimeout(retryCtx, discoveryTimeout)
			inst, keySet, err := discover(discCtx, &p.pc, globalScopes, jwksTTL)
			cancel()
			if err != nil {
				logger.Warn("oidc provider discovery retry failed",
					"provider", p.pc.Name, "issuer", p.pc.IssuerURL, "error", err)
				next = append(next, p)
				continue
			}
			inst.configIndex = p.configIndex
			s.mu.Lock()
			s.insertRecoveredProvider(inst)
			if keySet != nil {
				s.keySets = append(s.keySets, keySet)
			}
			s.mu.Unlock()
			logger.Info("oidc provider recovered by background discovery retry",
				"provider", p.pc.Name, "issuer", p.pc.IssuerURL)
		}
		pending = next
		if len(pending) == 0 {
			return
		}
		select {
		case <-ticker.C:
		case <-retryCtx.Done():
			return
		}
	}
}

// Close stops the background provider-discovery retry loop (when one is
// running) and every provider's JWKS background refresh goroutine. It is safe
// to call on a disabled/zero service (no-op) and to call multiple times.
func (s *Service) Close() {
	if s == nil {
		return
	}
	// Stop the retry loop first and join it WITHOUT holding mu: a recovery in
	// flight needs mu to publish, and the loop must be gone before the keySet
	// snapshot below so a late-published keySet cannot leak past Close.
	if s.retryCancel != nil {
		s.retryCancel()
	}
	s.retryWG.Wait()
	s.mu.Lock()
	keySets := s.keySets
	s.keySets = nil
	s.mu.Unlock()
	for _, k := range keySets {
		k.Close()
	}
}

// Enabled reports whether at least one provider was successfully discovered.
func (s *Service) Enabled() bool {
	if s == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.providers) > 0
}

// Provider returns the named provider instance.
func (s *Service) Provider(name string) (*ProviderInstance, bool) {
	if s == nil {
		return nil, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.providers[name]
	return p, ok
}

// EndSessionURL returns the RP-initiated logout endpoint for the named provider,
// or "" when the provider is unknown or does not advertise end_session_endpoint.
// The Logout handler uses this to redirect the browser to the IdP so the SSO
// cookie is cleared alongside the local GoZone session.
func (s *Service) EndSessionURL(provider string) string {
	inst, ok := s.Provider(provider)
	if !ok {
		return ""
	}
	return inst.EndSessionURL
}

// Providers returns the configured providers in a stable order (configuration
// order) so the login page can render consistent buttons. The returned slice
// is a copy built under the lock: callers cannot reorder the service's
// internal state.
func (s *Service) Providers() []*ProviderInstance {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.order) == 0 {
		return nil
	}
	out := make([]*ProviderInstance, len(s.order))
	copy(out, s.order)
	return out
}

// verifierSupportedAlgs intersects the IdP-advertised ID-token signing
// algorithms with the set this package accepts, preserving discovery order.
//
// The discovery document is served by an external party and its advertised
// list directly shapes the verifier's crypto policy (go-oidc rejects a token
// whose alg is absent from SupportedSigningAlgs), so the list must never be
// imported wholesale: a compromised or misconfigured IdP could otherwise
// dictate which algorithms GoZone accepts. Advertised-but-unsafe entries
// (symmetric HMAC variants, "none", exotic algs) are dropped.
//
// When nothing advertised is acceptable the full accepted set is returned
// instead of an empty slice: go-oidc silently copies the provider's unfiltered
// discovered algorithms when SupportedSigningAlgs is left empty, so an empty
// result would reintroduce the very list this filter removes. With the full
// set, verification fails closed unless the IdP signs with an accepted
// asymmetric algorithm. A nil input (field absent from discovery) returns nil
// so the caller leaves the library default in place.
func verifierSupportedAlgs(advertised []string) []string {
	if len(advertised) == 0 {
		return nil
	}
	kept := make([]string, 0, len(advertised))
	for _, alg := range advertised {
		if supportedAlg(alg) {
			kept = append(kept, alg)
		}
	}
	if len(kept) == 0 {
		kept = make([]string, 0, len(oidcSigAlgs))
		for _, a := range oidcSigAlgs {
			kept = append(kept, string(a))
		}
	}
	return kept
}

// discover performs OIDC discovery for a single provider config and builds the
// oauth2 client + ID-token verifier. jwksTTL controls the signing-key cache
// TTL (proactive background refresh); 0 disables proactive refresh.
func discover(ctx context.Context, pc *config.OIDCProviderConfig, globalScopes []string, jwksTTL time.Duration) (*ProviderInstance, *cachedKeySet, error) {
	provider, err := oidc.NewProvider(ctx, pc.IssuerURL)
	if err != nil {
		return nil, nil, fmt.Errorf("discover %s: %w", pc.Name, err)
	}
	// The authoritative issuer is the "iss" claim in the discovery document
	// (which the ID-token verifier also enforces); it is the link key half
	// (issuer, subject) → local user, so prefer it over the configured URL.
	// Capture jwks_uri, end_session_endpoint and the advertised signing algs.
	var meta struct {
		Issuer                           string   `json:"issuer"`
		EndSessionURL                    string   `json:"end_session_endpoint"`
		JWKSURL                          string   `json:"jwks_uri"`
		IDTokenSigningAlgValuesSupported []string `json:"id_token_signing_alg_values_supported"`
	}
	_ = provider.Claims(&meta)
	issuer := meta.Issuer
	if issuer == "" {
		issuer = pc.IssuerURL
	}
	scopes := DefaultScopesFor(pc.Name, pc.Scopes, globalScopes)
	preset, _ := LookupPreset(pc.Name)
	displayName := pc.DisplayName
	if displayName == "" {
		displayName = preset.DisplayName
	}
	if displayName == "" {
		displayName = pc.Name
	}

	// Build the verifier. When the discovery document advertises a jwks_uri we
	// use our own TTL-cached key set (proactive rotation); otherwise we fall
	// back to the library's default verifier (reactive, indefinite cache).
	var verifier *oidc.IDTokenVerifier
	var keySet *cachedKeySet
	vcfg := &oidc.Config{ClientID: pc.ClientID}
	if algs := verifierSupportedAlgs(meta.IDTokenSigningAlgValuesSupported); algs != nil {
		vcfg.SupportedSigningAlgs = algs
	}
	if meta.JWKSURL != "" {
		keySet = newCachedKeySet(meta.JWKSURL, jwksTTL)
		verifier = oidc.NewVerifier(issuer, keySet, vcfg)
	} else {
		verifier = provider.Verifier(vcfg)
	}

	inst := &ProviderInstance{
		Name:          pc.Name,
		DisplayName:   displayName,
		Icon:          preset.Icon,
		Issuer:        issuer,
		Scopes:        scopes,
		EndSessionURL: meta.EndSessionURL,
		oauth2: &oauth2.Config{
			ClientID:     pc.ClientID,
			ClientSecret: pc.ClientSecret,
			RedirectURL:  "", // set per-request via cloneOAuth2Config (L-4), never mutated here
			Endpoint:     provider.Endpoint(),
			Scopes:       scopes,
		},
		verifier: verifier,
	}
	return inst, keySet, nil
}

// AuthCodeURL builds the authorization-endpoint redirect URL for the given
// provider, embedding a fresh encrypted state token (carrying the PKCE
// verifier + nonce). The callbackURL is the fully-qualified
// /auth/oidc/{name}/callback URL the IdP must redirect back to.
func (s *Service) AuthCodeURL(provider, callbackURL string) (authURL string, err error) {
	inst, ok := s.Provider(provider)
	if !ok {
		return "", ErrUnknownProvider
	}
	state, _, challenge, nonce, err := newStateToken(s.stateKey, provider)
	if err != nil {
		return "", fmt.Errorf("build state: %w", err)
	}
	// Clone the oauth2.Config per request instead of mutating the shared
	// instance — concurrent AuthCodeURL/Exchange calls would otherwise race on
	// RedirectURL. The callbackURL must be byte-identical
	// between the auth request and the token exchange.
	cfg := inst.cloneOAuth2Config(callbackURL)
	return cfg.AuthCodeURL(state,
		oauth2.SetAuthURLParam("code_challenge", challenge),
		oauth2.SetAuthURLParam("code_challenge_method", "S256"),
		// Send the nonce to the IdP so it echoes it back in the id_token; the
		// callback verifies it against the value embedded in the encrypted
		// state to block token replay.
		oidc.Nonce(nonce),
	), nil
}

// parseEmailVerified decodes the "email_verified" claim tolerantly.
//
// The OIDC core spec defines it as a JSON boolean, but several identity
// providers emit it as a string ("true") or a number (1). Decoding it as part
// of a strict struct would fail the entire unmarshal on those providers —
// not just this field — turning a cosmetic spec deviation into a total login
// outage with an unhelpful "decode id token claims" error. Recognised truthy
// spellings: the boolean true, the strings "true"/"1" (case-insensitive,
// surrounding whitespace tolerated), and the number 1.
//
// Anything else — absent, null, false, "false", "0", or an unrecognisable
// value — decodes as false so the claim fails safe: the email never counts as
// verified for the require_verified_email link gate on a malformed value.
func parseEmailVerified(raw json.RawMessage) bool {
	if len(raw) == 0 {
		return false
	}
	var b bool
	if err := json.Unmarshal(raw, &b); err == nil {
		return b
	}
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		switch strings.ToLower(strings.TrimSpace(s)) {
		case "true", "1":
			return true
		}
		return false
	}
	var n json.Number
	if err := json.Unmarshal(raw, &n); err == nil {
		return n.String() == "1"
	}
	return false
}

// HandleCallback verifies the state token, exchanges the authorization code for
// tokens (PKCE), verifies the ID token signature and claims, and returns the
// normalized user claims. The callbackURL MUST be identical to the one used in
// AuthCodeURL for the token exchange to succeed.
func (s *Service) HandleCallback(ctx context.Context, provider, code, state, callbackURL string) (*Claims, error) {
	inst, ok := s.Provider(provider)
	if !ok {
		return nil, ErrUnknownProvider
	}
	payload, err := verifyStateToken(s.stateKey, state)
	if err != nil {
		return nil, fmt.Errorf("verify state: %w", err)
	}
	if payload.Provider != provider {
		// The state token was minted for a different provider — a mismatched or
		// replayed callback. Reject rather than risk authenticating against the
		// wrong IdP identity.
		return nil, fmt.Errorf("state provider mismatch: got %q want %q", payload.Provider, provider)
	}

	// L-3: enforce single-use semantics cluster-wide. A captured state token
	// would otherwise be replayable within its TTL. Once consumed, any replay
	// is rejected before the token exchange begins. The DB insert is the
	// single source of truth: it is atomic across instances, so a replay
	// hitting any replica is rejected. A store failure fails the callback
	// closed rather than risking a non-enforcing callback.
	fresh, err := s.consumeState(ctx, state)
	if err != nil {
		return nil, fmt.Errorf("state: consumption failed: %w", err)
	}
	if !fresh {
		return nil, fmt.Errorf("state: already consumed (possible replay)")
	}

	// Clone the oauth2.Config per request (see AuthCodeURL for why).
	cfg := inst.cloneOAuth2Config(callbackURL)
	exchangeCtx, cancel := context.WithTimeout(ctx, exchangeTimeout)
	defer cancel()
	token, err := cfg.Exchange(exchangeCtx, code,
		oauth2.SetAuthURLParam("code_verifier", payload.Verifier),
	)
	if err != nil {
		return nil, fmt.Errorf("token exchange: %w", err)
	}

	rawIDToken, _ := token.Extra("id_token").(string)
	if rawIDToken == "" {
		return nil, fmt.Errorf("provider did not return an id_token")
	}
	idToken, err := inst.verifier.Verify(ctx, rawIDToken)
	if err != nil {
		return nil, fmt.Errorf("verify id token: %w", err)
	}
	if idToken.Nonce != payload.Nonce {
		return nil, fmt.Errorf("nonce mismatch: possible replay")
	}

	claims := &Claims{Subject: idToken.Subject, Issuer: idToken.Issuer}
	// Stash the raw claim set first so the handler can run config-driven
	// mappings against arbitrary claim paths (role/group extraction). idToken
	// decodes from its stored payload on every Claims() call, so this extra
	// unmarshal does not disturb the profile-claim extraction below.
	var rawMap map[string]json.RawMessage
	_ = idToken.Claims(&rawMap)
	claims.Raw = rawMap
	// Extract the common profile claims. Unknown/missing claims are left zero —
	// the handler falls back to the subject for the username. email_verified
	// is deliberately NOT part of this struct: several identity providers
	// emit it as a string ("true") or a number (1) instead of the JSON
	// boolean the OIDC spec prescribes, and a type mismatch there would fail
	// the whole unmarshal — losing email, preferred_username and name with it
	// and breaking the entire login. It is decoded separately, tolerantly,
	// from the raw claim set stashed above.
	var raw struct {
		Email             string `json:"email"`
		PreferredUsername string `json:"preferred_username"`
		Name              string `json:"name"`
	}
	if err := idToken.Claims(&raw); err != nil {
		return nil, fmt.Errorf("decode id token claims: %w", err)
	}
	claims.Email = raw.Email
	claims.EmailVerified = parseEmailVerified(rawMap["email_verified"])
	claims.PreferredUsername = raw.PreferredUsername
	claims.Name = raw.Name
	// Retain the verified ID token so the session can pass it as id_token_hint
	// at RP-initiated logout (the verifier above already checked signature and
	// iss/aud/exp/nonce).
	claims.IDToken = rawIDToken
	return claims, nil
}

// hashState returns the hex-encoded SHA-256 digest of the state string. The
// hash avoids storing the raw state token in the database; the payload it
// carries is AES-GCM encrypted, so only the digest is retained.
func hashState(state string) string {
	sum := sha256.Sum256([]byte(state))
	return hex.EncodeToString(sum[:])
}

// consumeState marks the given state token as consumed, cluster-wide, and
// reports whether the consumption was fresh. The first consumer of a state
// gets (true, nil); a duplicate insert is the replay signal and yields
// (false, nil); any other insert error — including a missing table or an
// unreachable database — yields (false, err) so the caller fails closed
// before the IdP token exchange. A nil db (only possible on a hand-built
// Service) fails closed the same way.
//
// After a successful fresh consumption an opportunistic sweep removes expired
// rows; sweep errors are logged and ignored — retention is best-effort and a
// failed sweep must not fail the login.
func (s *Service) consumeState(ctx context.Context, state string) (fresh bool, err error) {
	if s == nil || s.db == nil {
		return false, errors.New("oidc: state consumption requires a database")
	}
	now := time.Now().UTC()
	if _, err := s.db.ExecContext(ctx,
		`INSERT INTO oidc_consumed_states (state_hash, consumed_at, expires_at) VALUES (?, ?, ?)`,
		hashState(state), now, now.Add(stateTTL),
	); err != nil {
		if errors.Is(err, database.ErrUniqueViolation) {
			return false, nil // replay
		}
		return false, fmt.Errorf("insert consumed state: %w", err)
	}
	if _, err := s.db.ExecContext(ctx,
		`DELETE FROM oidc_consumed_states WHERE expires_at < ?`, now,
	); err != nil {
		logger.Warn("oidc consumed-state sweep failed", "error", err)
	}
	return true, nil
}
