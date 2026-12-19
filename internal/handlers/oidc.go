package handlers

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	neturl "net/url"
	"strings"
	"time"

	"github.com/babykart/gozone/internal/constants"
	"github.com/babykart/gozone/internal/logger"
	"github.com/babykart/gozone/internal/middleware"
	"github.com/babykart/gozone/internal/models"
	"github.com/babykart/gozone/internal/oidc"
	"github.com/babykart/gozone/internal/validators"
)

// ssoLoginMaxNameLen is the username length cap (matches validators' 32-char
// ceiling) used when deriving a login name from IdP claims.
const ssoLoginMaxNameLen = 32

// OIDCLogin starts the authorization-code flow for the requested provider,
// redirecting the browser to the IdP authorization endpoint with a signed
// state parameter (CSRF), a PKCE challenge (S256) and a nonce. The provider is
// selected by the {provider} URL parameter.
//
// GET /auth/oidc/{provider}/login
func (h *Handler) OIDCLogin(w http.ResponseWriter, r *http.Request) {
	if h.OIDC == nil || !h.OIDC.Enabled() {
		http.Redirect(w, r, loginErrorRedirect(ssoError), http.StatusSeeOther)
		return
	}
	provider := r.PathValue("provider")
	if provider == "" {
		http.Redirect(w, r, loginErrorRedirect(ssoError), http.StatusSeeOther)
		return
	}
	callbackURL := oidcCallbackURL(h.Cfg.Server.ExternalURL, r, provider)
	authURL, err := h.OIDC.AuthCodeURL(provider, callbackURL)
	if err != nil {
		logger.Warn("oidc login: build auth url", "provider", provider, "error", err)
		http.Redirect(w, r, loginErrorRedirect(ssoError), http.StatusSeeOther)
		return
	}
	// Defense-in-depth against an open redirect: the URL is built by the OAuth2
	// library from server-side discovered IdP config (not user input), but
	// verify it is an absolute http(s) URL before redirecting so a future bug
	// or a misconfigured provider can never bounce the browser to an attacker.
	if !isAbsoluteHTTPURL(authURL) {
		logger.Error("oidc login: auth url is not an absolute http(s) url",
			"provider", provider, "url", authURL)
		http.Redirect(w, r, loginErrorRedirect(ssoError), http.StatusSeeOther)
		return
	}
	// Bind the state to this browser (login-CSRF defence, see
	// setStateBindCookie): the callback refuses any state whose binding
	// cookie does not match, so an attacker cannot log a victim into the
	// attacker's account by injecting the attacker's own callback URL.
	if state := authURLState(authURL); state != "" {
		setStateBindCookie(w, r, state)
	}
	// #nosec G710 -- authURL is built from server-side discovered IdP config
	// and validated as an absolute http(s) URL immediately above.
	http.Redirect(w, r, authURL, http.StatusSeeOther)
}

// oidcStateCookieMaxAge matches the service-side state TTL (10 minutes): the
// browser binding must live exactly as long as the state it guards.
const oidcStateCookieMaxAge = 10 * time.Minute

// stateBindValue is the cookie form of a state token: SHA-256 hex. The hash
// (instead of the state itself) keeps the cookie value useless to anyone who
// observes it, and the comparison stays constant-time.
func stateBindValue(state string) string {
	sum := sha256.Sum256([]byte(state))
	return hex.EncodeToString(sum[:])
}

// authURLState extracts the state parameter from an authorization URL. The
// oauth2 library always places it in the query string; an empty result means
// the URL carries no state, and the caller skips the binding (the callback
// then fails its cookie check and the flow aborts).
func authURLState(authURL string) string {
	u, err := neturl.Parse(authURL)
	if err != nil {
		return ""
	}
	return u.Query().Get("state")
}

// setStateBindCookie writes the browser-binding cookie for an OIDC state
// token. HttpOnly + SameSite=Lax (the IdP redirect back is a cross-site
// top-level GET, which Strict would block), short MaxAge, and a Path scoped
// to the SSO routes so the cookie travels nowhere else.
func setStateBindCookie(w http.ResponseWriter, r *http.Request, state string) {
	// #nosec G124 -- Secure flag set dynamically via middleware.IsHTTPS(r)
	http.SetCookie(w, &http.Cookie{
		Name:     constants.OIDCStateCookieName,
		Value:    stateBindValue(state),
		Path:     "/auth/oidc",
		MaxAge:   int(oidcStateCookieMaxAge.Seconds()),
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   middleware.IsHTTPS(r),
	})
}

// clearStateBindCookie expires the browser-binding cookie (single-use state:
// once the callback consumed it, the binding must not linger).
func clearStateBindCookie(w http.ResponseWriter, r *http.Request) {
	// #nosec G124 -- clearing cookie, Secure set via middleware.IsHTTPS(r)
	http.SetCookie(w, &http.Cookie{
		Name:     constants.OIDCStateCookieName,
		Value:    "",
		Path:     "/auth/oidc",
		MaxAge:   -1,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   middleware.IsHTTPS(r),
	})
}

// OIDCCallback completes the authorization-code flow: it verifies the state
// token, exchanges the code for tokens (PKCE), verifies the ID token signature
// and claims, resolves (or just-in-time provisions) the local user, and
// establishes the same JWT session as local login.
//
// GET /auth/oidc/{provider}/callback
func (h *Handler) OIDCCallback(w http.ResponseWriter, r *http.Request) {
	if h.OIDC == nil || !h.OIDC.Enabled() {
		http.Redirect(w, r, loginErrorRedirect(ssoError), http.StatusSeeOther)
		return
	}
	provider := r.PathValue("provider")
	code := r.URL.Query().Get("code")
	state := r.URL.Query().Get("state")
	if provider == "" || code == "" || state == "" {
		http.Redirect(w, r, loginErrorRedirect(ssoError), http.StatusSeeOther)
		return
	}

	// Login-CSRF check: the state must match the browser-binding cookie set
	// at flow start. The encrypted state on its own only proves that some
	// flow started — the server can decrypt and verify an attacker-minted
	// state perfectly well, since the attacker obtained it from a flow they
	// started themselves. Binding the hash of the state to an HttpOnly
	// cookie ensures only the browser that began the flow can complete it,
	// blocking the "log the victim into the attacker's account" attack.
	// PKCE and the nonce do not help here: the server holds both secrets.
	// Fail closed on a missing cookie or any mismatch.
	bind, bindErr := r.Cookie(constants.OIDCStateCookieName)
	if bindErr != nil || subtle.ConstantTimeCompare([]byte(stateBindValue(state)), []byte(bind.Value)) != 1 {
		logger.Warn("oidc callback: state/cookie mismatch; possible login CSRF",
			"provider", provider)
		clearStateBindCookie(w, r)
		http.Redirect(w, r, loginErrorRedirect(ssoError), http.StatusSeeOther)
		return
	}
	// The state is single-use (server-side consumed below); drop the binding
	// so a replayed callback cannot even reach the state verification.
	clearStateBindCookie(w, r)

	ctx := r.Context()
	callbackURL := oidcCallbackURL(h.Cfg.Server.ExternalURL, r, provider)

	claims, err := h.OIDC.HandleCallback(ctx, provider, code, state, callbackURL)
	if err != nil {
		logger.Warn("oidc callback: exchange/verify", "provider", provider, "error", err)
		http.Redirect(w, r, loginErrorRedirect(ssoError), http.StatusSeeOther)
		return
	}

	user, err := h.resolveSSOUser(ctx, claims)
	if err != nil {
		logger.Warn("oidc callback: resolve user",
			"provider", provider, "subject", claims.Subject, "error", err)
		http.Redirect(w, r, loginErrorRedirect(ssoError), http.StatusSeeOther)
		return
	}
	if !user.Enabled {
		logger.Warn("oidc callback: account disabled",
			"provider", provider, "user_id", user.ID)
		http.Redirect(w, r, loginErrorRedirect(ssoError), http.StatusSeeOther)
		return
	}

	// A manual admin lock is enforced here too, mirroring the local Login
	// path: an account an admin froze must stay frozen, and SSO must not be
	// a one-click bypass — the token minted below would carry an iat newer
	// than tokens_valid_after, so the bulk-session revocation the lock
	// performed would be moot. Fail closed when the lock status cannot be
	// read, like Login.
	if manualLocked, merr := h.DB.IsManualLock(ctx, user.ID); merr != nil {
		logger.Error("oidc callback: failed to check manual lock status; denying (fail-closed)",
			"provider", provider, "user_id", user.ID, "error", merr)
		http.Redirect(w, r, loginErrorRedirect(ssoError), http.StatusSeeOther)
		return
	} else if manualLocked {
		logger.Warn("oidc callback: login attempt on manually locked account",
			"provider", provider, "user_id", user.ID)
		http.Redirect(w, r, loginErrorRedirect(ssoError), http.StatusSeeOther)
		return
	}

	if err := h.issueSSOSession(w, r, user, provider, claims.IDToken); err != nil {
		http.Redirect(w, r, loginErrorRedirect(ssoError), http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/dashboard", http.StatusSeeOther)
}

// ssoEmailAllowed reports whether an IdP e-mail claim may establish a NEW SSO
// association (email link or auto-provisioning) under the configured domain
// filter (oidc.allowed_email_domains). An empty filter accepts everything —
// the default, backward-compatible behaviour. A missing or domainless address
// is refused when a filter is set: there is nothing to match against, and
// with public provider presets (Google, GitHub) accepting it would let any
// IdP account become a user. When a filter is set, auto-provisioning
// additionally requires the IdP to assert email_verified unless
// oidc.require_verified_email is false (enforced in resolveSSOUser).
func (h *Handler) ssoEmailAllowed(email string) bool {
	domains := h.Cfg.OIDC.AllowedEmailDomains
	if len(domains) == 0 {
		return true
	}
	at := strings.LastIndex(email, "@")
	if at < 0 || at == len(email)-1 {
		return false
	}
	domain := strings.ToLower(email[at+1:])
	for _, d := range domains {
		if domain == d {
			return true
		}
	}
	return false
}

// resolveSSOUser maps OIDC claims to a local GoZone user. Resolution order:
//  1. existing external-identity link (issuer, subject) → user. Unaffected by
//     the e-mail domain filter: the link was established deliberately (by an
//     earlier filtered login or an admin), and retroactively breaking its
//     logins would be a footgun;
//  2. an existing local account with a matching email is linked to the identity
//     and used — regardless of auto_provision, since linking an existing account
//     is not provisioning. PRIVILEGED accounts (admin or operator) are never
//     e-mail-linked (the match is skipped and resolution falls through): whoever
//     controls the IdP must not gain control of an account with full DNS
//     administration power — bind the identity manually instead. By
//     default the email must be verified
//     (oidc.require_verified_email, default true); setting that to false links
//     on the email alone for trusted IdPs that do not assert email_verified.
//     When oidc.allowed_email_domains is set, the claim's e-mail domain must
//     be listed — otherwise any ordinary (non-privileged) account at a public
//     IdP preset (Google, GitHub) whose e-mail matches a local account would
//     link to it;
//  3. otherwise, when auto_provision is on AND the e-mail domain is allowed
//     (a set filter also requires a real e-mail claim — the synthesized
//     sso+...@gozone.local address is refused — and, unless
//     oidc.require_verified_email is false, an IdP assertion that the e-mail
//     is verified), a new user is provisioned and linked atomically.
//
// Returns an error (causing an sso_error redirect) when no account can be
// resolved — e.g. no matching account with auto_provision disabled, or a
// unique collision that cannot be resolved deterministically.
func (h *Handler) resolveSSOUser(ctx context.Context, claims *oidc.Claims) (*models.User, error) {
	role := h.desiredRole(claims)
	if user, err := h.DB.FindUserByExternalIdentity(ctx, claims.Issuer, claims.Subject); err != nil {
		return nil, fmt.Errorf("lookup external identity: %w", err)
	} else if user != nil {
		// Existing linked user: sync IdP-authoritative attributes (role when
		// role_claim is set, group memberships when group_claim is set).
		if err := h.syncSSOAttributes(ctx, user, claims); err != nil {
			return nil, err
		}
		return user, nil
	}

	// Email linking: link an EXISTING local account whose email matches the
	// IdP claim. By default the provider must assert the email is verified, to
	// avoid an attacker taking over a victim's account by asserting an
	// unverified email at a compromised IdP. Operators who trust their IdP and
	// whose emails are authoritative but not marked verified (e.g. a Keycloak
	// realm that does not emit email_verified) can set
	// oidc.require_verified_email=false to link on the email alone. This links
	// an existing account and creates nothing, so it runs regardless of
	// auto_provision — the flag below gates only the creation of NEW accounts.
	// The domain filter (oidc.allowed_email_domains) applies here too: without
	// it, any account at a public IdP whose verified email matches a local
	// account would link to it. Privileged accounts (admin/operator) are
	// excluded: an IdP asserting a privileged account's e-mail must not take
	// over that account, so the match is skipped and the normal fall-through
	// handles it.
	allowUnverifiedEmail := !h.Cfg.OIDC.RequireVerifiedEmail
	emailAllowed := h.ssoEmailAllowed(claims.Email)
	if !emailAllowed {
		logger.Warn("oidc: e-mail domain not allowed for linking; skipping e-mail link",
			"issuer", claims.Issuer, "subject", claims.Subject)
	}
	if claims.Email != "" && emailAllowed && (claims.EmailVerified || allowUnverifiedEmail) {
		if existing, err := h.DB.FindUserByEmail(ctx, claims.Email); err != nil {
			return nil, fmt.Errorf("lookup user by email: %w", err)
		} else if existing != nil {
			// An IdP asserting a matching e-mail must never take over a
			// PRIVILEGED account (admin or operator): whoever controls the
			// IdP would control full DNS administration of the GoZone data.
			// Privileged accounts link an external identity manually only —
			// skip the e-mail link and let the normal fall-through handle it
			// (no-linked-account error with auto_provision off, a provisioning
			// e-mail conflict with it on). Already-linked privileged accounts
			// resolved by their (issuer,subject) identity above are
			// unaffected.
			if existing.CanManageDNS() {
				logger.Warn("oidc: refusing to e-mail-link a privileged account (admin/operator); link the identity manually",
					"issuer", claims.Issuer, "subject", claims.Subject, "username", existing.Username)
			} else {
				if err := h.linkIdentity(ctx, existing.ID, claims.Issuer, claims.Subject); err != nil {
					return nil, err
				}
				if err := h.syncSSOAttributes(ctx, existing, claims); err != nil {
					return nil, err
				}
				return existing, nil
			}
		}
	}

	if !h.Cfg.OIDC.AutoProvision {
		return nil, errors.New("no linked local account and auto_provision is disabled")
	}

	// With a domain filter set, provisioning additionally requires a real
	// e-mail claim in an allowed domain (claims.Email == "" fails
	// ssoEmailAllowed, so the synthesized sso+...@gozone.local address can
	// never be created under a filter — there is no verified e-mail anchoring
	// the identity to an operator-sanctioned domain) and, unless the operator
	// disabled verified-e-mail enforcement, an assertion the IdP marked
	// verified: a self-asserted address at a public IdP must not anchor a
	// new account to an operator-sanctioned domain. Without a filter the
	// verification state is not consulted: a trusted IdP provisioning users
	// with empty e-mail claims keeps working.
	if !emailAllowed ||
		(len(h.Cfg.OIDC.AllowedEmailDomains) > 0 &&
			h.Cfg.OIDC.RequireVerifiedEmail && !claims.EmailVerified) {
		logger.Warn("oidc: e-mail policy refused provisioning",
			"issuer", claims.Issuer, "subject", claims.Subject,
			"email_verified", claims.EmailVerified)
		return nil, errors.New("sso e-mail domain not allowed for auto-provisioning")
	}

	first, last := splitName(claims.Name)
	username := deriveSSOUsername(claims.PreferredUsername, claims.Subject)
	email := claims.Email
	if email == "" {
		email = "sso+" + shortHash(claims.Issuer+claims.Subject) + "@gozone.local"
	}
	// The provisioned row must fit the same 255-byte column caps as a
	// locally-created one; an IdP asserting an oversized name/e-mail claim is
	// refused before CreateExternalUser runs its bcrypt work. The refusal is
	// generic (like the domain-filter refusal above): the surfaced error must
	// not leak which claim was too long — the log line carries the detail.
	for _, f := range []struct{ label, value string }{
		{"first name", first},
		{"last name", last},
		{"email", email},
	} {
		if err := validators.ValidateTextFieldLength(f.label, f.value); err != nil {
			logger.Warn("oidc: "+err.Error()+"; refusing to provision",
				"issuer", claims.Issuer, "subject", claims.Subject)
			return nil, errors.New("sso provisioning refused: a claim exceeds the permitted length")
		}
	}
	user, err := h.DB.CreateExternalUser(ctx, username, email, first, last, role, claims.Issuer, claims.Subject, h.Cfg.Auth.BcryptCost)
	if err != nil {
		// A username/email collision with an existing account that was not
		// reachable by the email-link path (e.g. email not verified) surfaces
		// here as a unique violation; refuse rather than silently taking over.
		if h.DB.IsUniqueViolation(err) {
			return nil, errors.New("account provisioning conflict; ask an administrator to link your account")
		}
		return nil, fmt.Errorf("provision user: %w", err)
	}
	// A freshly provisioned user already has the desired role; only group
	// memberships remain to be synced.
	if h.Cfg.OIDC.GroupClaim != "" {
		if err := h.syncGroups(ctx, user.ID, claims); err != nil {
			return nil, err
		}
	}
	return user, nil
}

// desiredRole resolves the GoZone role a user should hold based on the OIDC
// claims and the configured role mapping. When role mapping is disabled
// (RoleClaim empty) it returns DefaultRole (defaulting to "user"). When enabled,
// any overlap between the claim values and AdminRoleValues promotes the user to
// "admin"; then any overlap with OperatorRoleValues promotes to "operator"
// (admin wins on overlap); otherwise DefaultRole applies.
func (h *Handler) desiredRole(claims *oidc.Claims) string {
	role := h.Cfg.OIDC.DefaultRole
	if role == "" {
		role = "user"
	}
	if h.Cfg.OIDC.RoleClaim != "" {
		values := oidc.ClaimStrings(claims.Raw, h.Cfg.OIDC.RoleClaim)
		for _, v := range values {
			for _, admin := range h.Cfg.OIDC.AdminRoleValues {
				if v == admin {
					return "admin"
				}
			}
		}
		for _, v := range values {
			for _, operator := range h.Cfg.OIDC.OperatorRoleValues {
				if v == operator {
					return "operator"
				}
			}
		}
	}
	return role
}

// syncSSOAttributes applies IdP-authoritative attribute mappings to an existing
// user: role (when role_claim is configured) and zone-group memberships (when
// group_claim is configured). Both are best-effort and never block a successful
// SSO login — a failure is returned so the caller surfaces a generic sso_error,
// but transient/attribute errors are logged and skipped inside the helpers.
func (h *Handler) syncSSOAttributes(ctx context.Context, user *models.User, claims *oidc.Claims) error {
	if h.Cfg.OIDC.RoleClaim != "" {
		desired := h.desiredRole(claims)
		if desired != user.Role {
			if err := h.applySSORole(ctx, user, desired); err != nil {
				return err
			}
			user.Role = desired
		}
	}
	if h.Cfg.OIDC.GroupClaim != "" {
		return h.syncGroups(ctx, user.ID, claims)
	}
	return nil
}

// applySSORole updates a user's role to reflect the IdP mapping. A demotion
// from admin→user is refused (and logged) when the user is the last enabled
// admin, mirroring the guard in UpdateUser so SSO role sync can never lock the
// instance out. The change is recorded in activity_logs.
func (h *Handler) applySSORole(ctx context.Context, user *models.User, desired string) error {
	tx, err := h.DB.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin tx: %w", err)
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback()
		}
	}()
	if user.Role == "admin" && desired != "admin" {
		last, err := tx.IsLastEnabledAdmin(ctx, user.ID)
		if err != nil {
			return fmt.Errorf("check last admin: %w", err)
		}
		if last {
			logger.Warn("refused SSO role demotion of the last enabled admin",
				"user_id", user.ID, "username", user.Username)
			// Commit the empty tx and keep the admin role.
			if err := tx.Commit(); err != nil {
				return fmt.Errorf("commit: %w", err)
			}
			committed = true
			return nil
		}
	}
	if err := tx.SetUserRole(ctx, user.ID, desired); err != nil {
		return err
	}
	if err := logActivity(ctx, tx, activityEntry{UserID: user.ID, Action: "sso_role_sync", Details: fmt.Sprintf("SSO role sync set role to %s", desired)}); err != nil {
		return fmt.Errorf("log sso role sync: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit: %w", err)
	}
	committed = true
	return nil
}

// syncGroups adds the user to every GoZone zone_group that the configured
// GroupMapping resolves from the claim values. It is additive only — existing
// memberships are kept, and memberships are never removed automatically (revoke
// manually). Target groups that do not exist are skipped with a warning so the
// operator is nudged to pre-create them. Each newly added membership is
// recorded in activity_logs (action sso_group_sync) inside the same
// transaction, so an audit failure rolls the membership back; logins whose
// memberships are all unchanged add and log nothing.
func (h *Handler) syncGroups(ctx context.Context, userID int64, claims *oidc.Claims) error {
	values := oidc.ClaimStrings(claims.Raw, h.Cfg.OIDC.GroupClaim)
	if len(values) == 0 {
		return nil
	}
	tx, err := h.DB.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin tx: %w", err)
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback()
		}
	}()
	seen := make(map[string]bool, len(values))
	for _, v := range values {
		groupName, ok := h.Cfg.OIDC.GroupMapping[v]
		if !ok || seen[groupName] {
			continue
		}
		seen[groupName] = true
		groupID, err := tx.ZoneGroupIDByNameTx(ctx, groupName)
		if err != nil {
			return fmt.Errorf("lookup group %q: %w", groupName, err)
		}
		if groupID == 0 {
			logger.Warn("oidc group mapping: target group does not exist; skipping",
				"group", groupName, "claim_value", v)
			continue
		}
		// InsertSkipDuplicate, not INSERT IGNORE: the RowsAffected==0
		// "already a member" skip below must only ever mean a duplicate
		// key — under INSERT IGNORE an FK warning would also yield
		// RowsAffected==0 and be misread as "already a member", silently
		// skipping the audit.
		res, err := tx.InsertSkipDuplicate(ctx, "zone_group_members",
			[]string{"group_id", "user_id"},
			[]string{"group_id", "user_id"}, // PK on this table
			groupID, userID)
		if err != nil {
			return err
		}
		added, err := res.RowsAffected()
		if err != nil {
			return fmt.Errorf("check group membership insert: %w", err)
		}
		if added == 0 {
			continue // already a member: re-login adds nothing, logs nothing
		}
		if err := logActivity(ctx, tx, activityEntry{UserID: userID, Action: "sso_group_sync", Details: fmt.Sprintf("SSO group sync added user %d to group %q", userID, groupName)}); err != nil {
			return fmt.Errorf("log sso group sync: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit: %w", err)
	}
	committed = true
	return nil
}

// linkIdentity links an external identity to an existing user in its own
// transaction. A duplicate link (same issuer+subject already tied to this
// user) is tolerated; a tie to a different user is reported as an error.
func (h *Handler) linkIdentity(ctx context.Context, userID int64, issuer, subject string) error {
	tx, err := h.DB.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin tx: %w", err)
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback()
		}
	}()
	if err := tx.LinkExternalIdentity(ctx, userID, issuer, subject); err != nil {
		return err
	}
	if err := logActivity(ctx, tx, activityEntry{UserID: userID, Action: "sso_link", Details: fmt.Sprintf("Linked SSO identity %s", issuer)}); err != nil {
		return fmt.Errorf("log sso link: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit: %w", err)
	}
	committed = true
	return nil
}

// issueSSOSession mints the JWT session cookie used for all authenticated web
// routes and records an activity log entry. It mirrors the tail of the local
// Login handler so SSO and local sessions are indistinguishable to the Auth
// middleware. The provider name is embedded as AuthProvider so the Logout
// handler can perform RP-initiated logout at the IdP end_session_endpoint.
// idTokenHint (the raw IdP ID token) is persisted server-side keyed by the
// session ID so the Logout handler can pass it as id_token_hint, which
// providers like Keycloak require — the token is never embedded in the JWT, so
// an oversized IdP token (many realm roles/groups) cannot push the session
// cookie past the browser's ~4 KiB limit.
func (h *Handler) issueSSOSession(w http.ResponseWriter, r *http.Request, user *models.User, provider, idTokenHint string) error {
	duration := time.Duration(h.Cfg.Auth.SessionDurationHours) * time.Hour
	token, err := middleware.GenerateSessionToken(user, h.Cfg.Server.JWTKey, duration, provider)
	if err != nil {
		return fmt.Errorf("generate token: %w", err)
	}
	// Persist the ID token for RP-initiated logout, keyed by the freshly
	// minted sid (stable across access-token refreshes, so the hint survives
	// the whole logical session). Retention must outlive every token the
	// session may still hold: refresh slides the session up to the absolute
	// cap when configured, so use the larger of the two plus a buffer.
	// Best-effort: a failure degrades RP logout (no id_token_hint) but must
	// not fail the login itself.
	if idTokenHint != "" {
		claims, err := middleware.ParseToken(token, h.Cfg.Server.JWTKey)
		if err != nil {
			return fmt.Errorf("parse minted token: %w", err)
		}
		retention := duration
		if absolute := time.Duration(h.Cfg.Auth.AbsoluteSessionTimeoutHours) * time.Hour; absolute > retention {
			retention = absolute
		}
		retention += 24 * time.Hour
		if err := h.DB.UpsertSSOIDToken(r.Context(), claims.SessionID, idTokenHint, time.Now().UTC().Add(retention)); err != nil {
			logger.Warn("oidc session: failed to store id_token_hint server-side; RP logout may lack id_token_hint",
				"user_id", user.ID, "error", err)
		}
	}
	// The SSO session cookie uses SameSite=Lax, intentionally diverging from
	// the local login's SameSite=Strict (auth.go). The IdP -> /callback hop is
	// a cross-site top-level navigation; the callback then 303-redirects to
	// /dashboard. That first /dashboard request is cross-site-initiated, so a
	// Strict cookie would NOT be carried on it and the Auth middleware would
	// bounce the user back to /login. Lax allows the cookie on the top-level
	// GET landing while still blocking cross-site POST, so state-changing
	// requests remain protected by gorilla/csrf.
	// #nosec G124 -- Secure flag set dynamically via middleware.IsHTTPS(r)
	http.SetCookie(w, &http.Cookie{
		Name:     constants.SessionCookieName,
		Value:    token,
		Path:     "/",
		Expires:  time.Now().Add(duration),
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   middleware.IsHTTPS(r),
	})
	if err := logActivity(r.Context(), h.DB, activityEntry{UserID: user.ID, Action: "sso_login", Details: fmt.Sprintf("User %s logged in via SSO (%s)", user.Username, provider)}); err != nil {
		logger.Error("failed to log sso login activity", "user_id", user.ID, "error", err)
	}
	return nil
}

// isAbsoluteHTTPURL reports whether u is an absolute URL with an http or https
// scheme and a non-empty host. Used to guard OIDC redirects (including the
// RP-initiated logout target).
func isAbsoluteHTTPURL(u string) bool {
	parsed, err := neturl.Parse(u)
	if err != nil {
		return false
	}
	return (parsed.Scheme == "http" || parsed.Scheme == "https") && parsed.Host != ""
}

// oidcCallbackURL builds the fully-qualified callback URL for a provider. The
// value must be byte-identical between the authorization request and the token
// exchange, so both OIDCLogin and OIDCCallback call this helper with the same
// provider name.
//
// When externalURL is non-empty (server.external_url), it is used as the base
// — pinning the canonical origin instead of deriving it from the
// client-controlled Host header (defense-in-depth; the IdP already validates
// redirect_uri against its registered list). When empty, the URL is derived
// per-request from the resolved scheme (trusted-proxy aware) and r.Host.
func oidcCallbackURL(externalURL string, r *http.Request, provider string) string {
	if externalURL != "" {
		return externalURL + "/auth/oidc/" + provider + "/callback"
	}
	scheme := "http"
	if middleware.IsHTTPS(r) {
		scheme = "https"
	}
	return fmt.Sprintf("%s://%s/auth/oidc/%s/callback", scheme, r.Host, provider)
}

// deriveSSOUsername builds a GoZone-valid username from the IdP preferred
// username or, failing that, the subject. The result always satisfies
// validators.ValidateUsername (starts with a letter, 3-32 chars of
// [A-Za-z0-9._-]).
func deriveSSOUsername(preferred, subject string) string {
	base := preferred
	if base == "" {
		base = subject
	}
	cleaned := sanitizeUsername(base)
	if validators.ValidateUsername(cleaned) == nil {
		return cleaned
	}
	// Fall back to a deterministic, always-valid name: "sso-" + 12-char
	// subject hash (16 chars, leading letter 's', all chars in the allowed
	// set). Guarantees uniqueness across distinct subjects.
	return "sso-" + shortHash(subject)
}

// sanitizeUsername lowercases the input and keeps only the characters allowed
// by the username regex, replacing others with '-'. It guarantees a leading
// letter ("u" prefix when the first kept char is not a letter) and a minimum
// length so the result is likely valid.
func sanitizeUsername(in string) string {
	in = strings.ToLower(strings.TrimSpace(in))
	var b strings.Builder
	b.Grow(len(in))
	for _, c := range in {
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '.', c == '_', c == '-':
			b.WriteRune(c)
		case c == ' ' || c == '@':
			b.WriteRune('-')
		}
	}
	out := strings.Trim(b.String(), "._-")
	if out == "" {
		return ""
	}
	// Ensure it starts with a letter (the regex requires it).
	first := out[0]
	if !(first >= 'a' && first <= 'z') {
		out = "u" + out
	}
	if len(out) > ssoLoginMaxNameLen {
		out = out[:ssoLoginMaxNameLen]
	}
	return out
}

// splitName splits a full name into first/last components for the user record.
// A single token becomes the first name; multiple tokens put the last token in
// the last name. Empty input yields two empty strings.
func splitName(name string) (string, string) {
	name = strings.TrimSpace(name)
	if name == "" {
		return "", ""
	}
	parts := strings.Fields(name)
	if len(parts) == 1 {
		return parts[0], ""
	}
	return strings.Join(parts[:len(parts)-1], " "), parts[len(parts)-1]
}

// shortHash returns the first 12 hex characters of the SHA-256 of s, suitable
// for deterministic, collision-resistant suffixes.
func shortHash(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])[:12]
}
