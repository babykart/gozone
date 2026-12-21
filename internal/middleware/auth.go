// Package middleware provides HTTP middleware for authentication, authorization,
// and user context propagation in the GoZone web application.
//
// # Timestamp convention
//
// Every timestamp bound for the database (sessions.first_seen/last_seen/
// expires_at, api_keys.last_used_at, revoked_tokens.expires_at) is produced in
// UTC. SQLite (mattn/go-sqlite3) serializes time.Time with its offset and the
// engine compares those strings lexicographically; mixing offsets across DST
// transitions or multi-TZ deployments would skew the comparisons. Instant-only
// comparisons in memory (time.Time.Before/After/Sub) are unaffected and are not
// annotated.
package middleware

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"

	"github.com/babykart/gozone/internal/constants"
	"github.com/babykart/gozone/internal/database"
	"github.com/babykart/gozone/internal/logger"
	"github.com/babykart/gozone/internal/models"
)

type contextKey string

const (
	// UserContextKey is the context key used to store the authenticated User pointer
	// in the request context. Use GetUser(r) to retrieve the user.
	UserContextKey contextKey = "user"
	// APIKeyScopeContextKey is the context key used to store the scope of the
	// API key that authenticated the request. It is set by APIKeyAuth only;
	// session-cookie requests carry no scope. Use APIKeyScopeFromContext to
	// retrieve it.
	// #nosec G101 -- context-key identifier, not a credential.
	APIKeyScopeContextKey contextKey = "api_key_scope"
)

// tokenIssuer is the JWT issuer claim every gozone issuance path embeds
// (generateSessionToken) and the only issuer ParseToken accepts. Keeping the
// value in one place prevents the signer and the verifier drifting apart.
const tokenIssuer = "gozone"

// Claims represents the JWT claims for a session.
type Claims struct {
	UserID   int64  `json:"user_id"`
	Username string `json:"username"`
	Role     string `json:"role"`
	// AuthProvider records how the session was established: "" or "local" for
	// username/password login, or the OIDC provider name (e.g. "gitea") for
	// single sign-on. Used by the Logout handler to decide whether to perform
	// RP-initiated logout at the IdP end_session_endpoint.
	AuthProvider string `json:"auth_provider,omitempty"`
	// SessionID is a stable identifier for the logical session, preserved
	// across access-token refreshes (the jti rotates on every refresh; the
	// SessionID does not). The SessionTracker keys idle/absolute bookkeeping
	// by SessionID so a refreshed token keeps the same inactivity/age budget,
	// and it is the key under which the SSO ID token (id_token_hint for
	// RP-initiated logout) is stored server-side in the sso_id_tokens table.
	SessionID string `json:"sid,omitempty"`
	// IDTokenHint is a LEGACY, read-only claim: sessions issued while the SSO
	// ID token was carried inside the session JWT (≤ v0.16.7) embed it here,
	// and the Logout handler still reads it as a fast path so those sessions
	// keep working across the upgrade. New sessions never set it — the hint is
	// stored server-side (see SessionID) because large IdP ID tokens (e.g.
	// Keycloak with many realm roles) exceeded the ~4 KiB cookie limit.
	IDTokenHint string `json:"id_token_hint,omitempty"`
	// CredentialVersion is the user's credential_version at issuance. The Auth
	// middleware rejects any token whose value is older than the live row:
	// a password rotation or admin manual lock landing after the token was
	// minted (even in the same second) kills the session on its next request.
	CredentialVersion int64 `json:"cvv,omitempty"`
	jwt.RegisteredClaims
}

// GenerateToken creates a signed JWT token for the given user.
//
// It produces an HMAC-SHA256 token containing the user ID, username, role, and
// a unique JWT ID (jti). The token expires after the given duration from the
// current time. The session is treated as a local login (AuthProvider empty);
// SSO sessions use GenerateSessionToken with the provider name.
//
// Parameters:
//   - user: the authenticated user to encode in the token
//   - secret: the HMAC signing key (must not be empty in production)
//   - duration: the token validity period from now
//
// Returns the encoded JWT string and any signing error.
func GenerateToken(user *models.User, secret []byte, duration time.Duration) (string, error) {
	return GenerateSessionToken(user, secret, duration, "")
}

// GenerateSessionToken creates a signed JWT token, recording the authentication
// provider and minting a fresh SessionID. provider is "" / "local" for password
// login, or the OIDC provider slug for single sign-on. The SessionID is the key
// under which the caller persists the SSO ID token server-side for RP-initiated
// logout (see database.UpsertSSOIDToken) — the token itself is never embedded in
// the JWT, keeping the session cookie small regardless of IdP token size.
func GenerateSessionToken(user *models.User, secret []byte, duration time.Duration, provider string) (string, error) {
	sid, err := uuid.NewRandom()
	if err != nil {
		return "", fmt.Errorf("generate session id: %w", err)
	}
	return generateSessionToken(user, secret, duration, provider, sid.String())
}

// RefreshSessionToken re-issues an access token for an existing session,
// preserving the AuthProvider and SessionID so the refreshed token keeps the
// same SSO logout routing (server-side id_token_hint lookup keyed by sid) and
// the same idle/absolute budget in the tracker. The old jti MUST be revoked by
// the caller (the refresh path does so).
func RefreshSessionToken(user *models.User, secret []byte, duration time.Duration, provider, sessionID string) (string, error) {
	return generateSessionToken(user, secret, duration, provider, sessionID)
}

// generateSessionToken is the single signing primitive: a fresh jti is always
// minted (so each access token is independently revocable), while the provider
// and sessionID are caller-supplied (preserved across refreshes).
func generateSessionToken(user *models.User, secret []byte, duration time.Duration, provider, sessionID string) (string, error) {
	jti, err := uuid.NewRandom()
	if err != nil {
		return "", fmt.Errorf("generate jti: %w", err)
	}

	claims := Claims{
		UserID:            user.ID,
		Username:          user.Username,
		Role:              user.Role,
		AuthProvider:      provider,
		SessionID:         sessionID,
		CredentialVersion: user.CredentialVersion,
		RegisteredClaims: jwt.RegisteredClaims{
			ID:        jti.String(),
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(duration)),
			IssuedAt:  jwt.NewNumericDate(time.Now()),
			Issuer:    tokenIssuer,
		},
	}

	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	return token.SignedString(secret)
}

// ParseToken validates and parses a JWT token string.
//
// It verifies the HMAC signature and extracts the embedded claims.
// Only HS256 is accepted, matching the algorithm used by GenerateToken.
// Other HMAC variants (HS384/HS512) and non-HMAC algorithms are rejected.
//
// Parameters:
//   - tokenString: the raw JWT token to parse
//   - secret: the HMAC key used to verify the signature
//
// Returns the parsed Claims on success, or an error if the token is invalid,
// expired, or uses an unsupported algorithm.
func ParseToken(tokenString string, secret []byte) (*Claims, error) {
	token, err := jwt.ParseWithClaims(tokenString, &Claims{}, func(t *jwt.Token) (interface{}, error) {
		if t.Method != jwt.SigningMethodHS256 {
			return nil, jwt.ErrSignatureInvalid
		}
		return secret, nil
	},
		// A session token without an expiry must never parse: it would be
		// valid until its jti is revoked, i.e. effectively forever.
		jwt.WithExpirationRequired(),
		// Only tokens this gozone instance issued are accepted.
		jwt.WithIssuer(tokenIssuer),
		// Deliberately NO WithIssuedAt: the vendored v5 verifyIssuedAt is
		// optional-presence and enabling it would additionally reject future
		// iat at zero leeway — a clock-skewed replica minting a token one
		// second ahead would lock that user out of every other replica.
		// Presence/non-zero of iat is instead enforced explicitly below.
	)
	if err != nil {
		return nil, err
	}

	claims, ok := token.Claims.(*Claims)
	if !ok || !token.Valid {
		return nil, jwt.ErrSignatureInvalid
	}

	// Every issuance path embeds an iat, and the session-policy/rotation
	// checks below dereference IssuedAt. A token hand-built without one (or
	// with the zero NumericDate, which round-trips to a time where
	// IsZero() is true) must not slip through: reject it outright.
	if claims.IssuedAt == nil || claims.IssuedAt.Time.IsZero() {
		return nil, jwt.ErrTokenRequiredClaimMissing
	}

	return claims, nil
}

// Auth returns a middleware that validates JWT tokens for web UI requests,
// with no session lifetime policy (a token is valid until its exp, unless
// revoked) but with the given password-expiry enforcement
// (password.max_age_days; 0 disables it). It is a thin wrapper around
// AuthWithPolicy with a nil tracker.
// Callers that configure idle/absolute session limits use AuthWithPolicy with a
// SessionTracker.
//
// Authentication reads ONLY the session cookie: the Authorization header is
// never consulted on web routes (it belongs to APIKeyAuth on the API/MCP
// surfaces). A request without a session cookie is redirected to /login.
func Auth(db *database.DB, secret []byte, passwordMaxAgeDays int) func(http.Handler) http.Handler {
	return AuthWithPolicy(db, secret, nil, 0, passwordMaxAgeDays)
}

// AuthWithPolicy is the session-aware Auth middleware. When tracker is nil (or
// the policy is zero), behaviour is identical to Auth. When a policy is
// configured it additionally:
//   - forces re-authentication after auth.idle_timeout_minutes of inactivity;
//   - forces re-authentication once auth.absolute_session_timeout_hours elapse
//     since the session began (the absolute refresh cap);
//   - transparently refreshes (re-issues) the access JWT when it is within the
//     refresh threshold of expiry, sliding the session up to the absolute cap.
//
// accessTTL is the access-token lifetime (auth.session_duration_hours) used to
// compute the refresh threshold; pass 0 to disable refresh.
//
// passwordMaxAgeDays is the password.max_age_days policy (0 disables): a local
// session whose password aged past the limit is flagged must_change_password
// once and forced through /change-password, matching the Login and APIKeyAuth
// enforcement of the same policy.
//
// Authentication reads ONLY the session cookie: the Authorization header is
// never consulted on web routes (it belongs to APIKeyAuth on the API/MCP
// surfaces). A request without a session cookie is redirected to /login.
func AuthWithPolicy(db *database.DB, secret []byte, tracker *SessionTracker, accessTTL time.Duration, passwordMaxAgeDays int) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var tokenString string

			// The session token comes from the cookie only; the
			// Authorization header is never consulted on web routes — it
			// belongs to APIKeyAuth on the API/MCP surfaces.
			cookie, err := r.Cookie(constants.SessionCookieName)
			if err == nil && cookie.Value != "" {
				tokenString = cookie.Value
			}

			if tokenString == "" {
				http.Redirect(w, r, "/login", http.StatusSeeOther)
				return
			}

			claims, err := ParseToken(tokenString, secret)
			if err != nil {
				clearSessionCookie(w, r)
				http.Redirect(w, r, "/login", http.StatusSeeOther)
				return
			}

			if claims.ID == "" {
				clearSessionCookie(w, r)
				http.Redirect(w, r, "/login", http.StatusSeeOther)
				return
			}

			// Reject when either the token's own jti OR its logical session's
			// tombstone ("sid:" + effective SID) has been revoked. Logout
			// tombstones the whole session, so a sibling token minted during
			// the transparent-refresh grace window (whose jti was never
			// individually revoked) is still denied — regardless of whether
			// the SessionTracker cache is warm or re-seeds from a fresh iat.
			// Checked in a single IN query to keep the per-request cost at one
			// revocation round-trip.
			jtis := []string{claims.ID}
			if effectiveSID := EffectiveSessionID(claims); effectiveSID != "" {
				jtis = append(jtis, "sid:"+effectiveSID)
			}
			revoked, err := db.IsTokenRevokedAny(r.Context(), jtis...)
			if err != nil {
				logger.Error("failed to check token revocation", "error", err)
				http.Redirect(w, r, "/login", http.StatusSeeOther)
				return
			}
			if revoked {
				clearSessionCookie(w, r)
				http.Redirect(w, r, "/login", http.StatusSeeOther)
				return
			}

			// Load full user from database. A missing row (ErrNoRows) or a
			// disabled account proves the session's subject is gone: clear
			// the cookie so the stale token is not replayed. Any OTHER error
			// is a transient database failure — the token itself is still
			// valid, so redirect without clearing: the user must survive an
			// outage without losing their session.
			user, err := loadUser(r.Context(), db, claims.UserID)
			if err != nil {
				if errors.Is(err, sql.ErrNoRows) {
					clearSessionCookie(w, r)
				} else {
					logger.Error("failed to load user for session", "user_id", claims.UserID, "error", err)
				}
				http.Redirect(w, r, "/login", http.StatusSeeOther)
				return
			}
			if !user.Enabled {
				clearSessionCookie(w, r)
				http.Redirect(w, r, "/login", http.StatusSeeOther)
				return
			}

			// Credential rotation: any event that bumped the user's
			// credential_version after this token was minted (password
			// change/reset on any path, admin manual lock, account disable)
			// invalidates the session immediately. The monotonic counter has
			// no clock or second-granularity window, unlike the
			// tokens_valid_after/iat check below, so a rotation racing a
			// login already in flight cannot be defeated by issuance order.
			if claims.CredentialVersion < user.CredentialVersion {
				clearSessionCookie(w, r)
				http.Redirect(w, r, "/login", http.StatusSeeOther)
				return
			}

			// Manual admin lock: enforced on every request, not only at
			// login. A token issued earlier in the same second as the lock
			// (or before the credential_version column existed) must not
			// keep the frozen account usable until expiry.
			if time.Now().Before(user.ManualLockUntil) {
				clearSessionCookie(w, r)
				http.Redirect(w, r, "/login", http.StatusSeeOther)
				return
			}

			// Bulk-revoke outstanding sessions when the credential rotated or
			// the account was disabled. Any access token whose iat
			// predates the user's tokens_valid_after cutoff is stale and must
			// re-authenticate — this is what makes a stolen JWT useless once the
			// password changes, without enumerating active jtis. The guard skips
			// tokens without an iat (e.g. none — API keys use a separate path and
			// their own revocation lifecycle). The cutoff is truncated to the
			// second before comparing: JWT iat claims are second-granularity, so
			// a cutoff stored with sub-second precision (e.g. a PostgreSQL
			// CURRENT_TIMESTAMP row from an older version) would reject the
			// very token minted right after the rotation.
			if claims.IssuedAt != nil && !claims.IssuedAt.Time.IsZero() &&
				claims.IssuedAt.Time.Before(user.TokensValidAfter.Truncate(time.Second)) {
				clearSessionCookie(w, r)
				http.Redirect(w, r, "/login", http.StatusSeeOther)
				return
			}

			isSSOSession := claims.AuthProvider != "" && claims.AuthProvider != "local"

			// Password expiry policy: an open LOCAL session must not outlive
			// the password that minted it. Login and the API-key path already
			// enforce password.max_age_days; here the expired password flips
			// the must-change flag once (the loaded flag short-circuits every
			// later request) and the force-change gate below redirects.
			if !isSSOSession && !user.MustChangePassword && passwordMaxAgeDays > 0 &&
				PasswordExpired(passwordMaxAgeDays, user.PasswordChangedAt) {
				user.MustChangePassword = true
				if _, err := db.ExecContext(r.Context(), "UPDATE users SET must_change_password = 1 WHERE id = ?", user.ID); err != nil {
					logger.Error("failed to flag expired password for forced change", "user_id", user.ID, "error", err)
				}
			}

			// Force-change gate: a LOCAL-login user flagged must_change_password
			// (admin reset or password expiry) may only reach the change-password
			// page and logout until they set a new password. The gate is skipped
			// for SSO-established sessions: the user authenticates against the
			// IdP, so the local password (e.g. an admin-set temp password) is
			// irrelevant to that session, and forcing its change would deadlock
			// an SSO user on /change-password — they cannot complete it without
			// the temp password. Local login still enforces the flag via the
			// Login handler.
			if user.MustChangePassword && !isSSOSession && !mustChangeAllowedPath(r.URL.Path) {
				http.Redirect(w, r, "/change-password", http.StatusSeeOther)
				return
			}

			// Session lifetime policy (idle / absolute / transparent refresh).
			// All branches are no-ops when the tracker is nil or the relevant
			// duration is zero, so the default config behaves exactly like Auth.
			// When the policy denies the session (idle/absolute exceeded) it has
			// already written a /login redirect; abort the chain.
			if !applySessionPolicy(w, r, db, secret, tracker, accessTTL, claims, user) {
				return
			}

			ctx := context.WithValue(r.Context(), UserContextKey, user)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

// refreshRevocationGrace defers the revocation of the superseded jti on the
// transparent refresh path: concurrent/in-flight requests still carrying the
// pre-refresh cookie (a parallel tab, an XHR racing the Set-Cookie) must
// survive the refresh instead of being bounced to /login. It bounds a stolen
// old token to +60 s of usability — and even then the token stays
// tracker-gated via the preserved SessionID. Fixed ceiling by convention,
// deliberately not a config knob.
const refreshRevocationGrace = 60 * time.Second

// EffectiveSessionID returns the stable identifier of the logical session:
// Claims.SessionID when present, falling back to the token's jti for legacy
// tokens issued before SessionID existed. Authorization, the revocation
// tombstone, the SessionTracker and Logout must all key on this same value.
func EffectiveSessionID(claims *Claims) string {
	if claims.SessionID != "" {
		return claims.SessionID
	}
	return claims.ID
}

// applySessionPolicy enforces the idle/absolute limits and, when appropriate,
// transparently refreshes the access JWT. It runs after the token is validated
// and the user loaded, so a refreshed cookie lands on the response before the
// handler runs. It returns false (after writing a /login redirect + clearing
// the cookie) when the session is denied for idle/absolute expiry, so the
// caller can abort the chain. Refresh and pass-through return true.
//
// The session is keyed by Claims.SessionID when present (stable across
// refreshes), falling back to the jti for tokens issued before SessionID
// existed.
func applySessionPolicy(w http.ResponseWriter, r *http.Request, db *database.DB, secret []byte, tracker *SessionTracker, accessTTL time.Duration, claims *Claims, user *models.User) bool {
	if tracker == nil {
		return true
	}
	// Fail-closed on a missing/zero iat BEFORE any tracker call (which would
	// otherwise panic on the claims.IssuedAt.Time dereference). Unreachable
	// through ParseToken since the claim-requirement hardening (exp/iss/iat
	// are all required there), but applySessionPolicy is also reachable from
	// tests and any future caller that hands it hand-built claims. The
	// denial mirrors the policy-failure path: revoke the jti so the token
	// cannot be replayed, clear the cookie, redirect to /login.
	if claims.IssuedAt == nil || claims.IssuedAt.Time.IsZero() {
		revokeOnPolicyDenial(r.Context(), db, claims, user)
		clearSessionCookie(w, r)
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return false
	}
	sid := EffectiveSessionID(claims)
	// UTC: now flows into sessions table writes (SessionTouch/SessionInsert)
	// whose expires_at is compared lexicographically by SQLite.
	now := time.Now().UTC()
	ctx := r.Context()

	if !tracker.Touch(ctx, sid, claims.IssuedAt.Time, now) {
		// Idle window exceeded (or a replayed denied session) → force
		// re-authentication. The cookie clear only reaches the honest
		// browser; revoke the JWT too so the same token cannot be replayed.
		revokeOnPolicyDenial(ctx, db, claims, user)
		clearSessionCookie(w, r)
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return false
	}

	if tracker.policy.Absolute <= 0 {
		return true
	}
	firstSeen := tracker.FirstSeen(ctx, sid, claims.IssuedAt.Time, now)
	if now.Sub(firstSeen) >= tracker.policy.Absolute {
		// Absolute cap reached → force re-authentication, revoking the JWT
		// for the same replay reason as the idle denial above.
		revokeOnPolicyDenial(ctx, db, claims, user)
		clearSessionCookie(w, r)
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return false
	}

	// Transparent refresh: when the access token is within the refresh
	// threshold of expiry, re-issue it (new jti, preserved SessionID) and
	// revoke the old jti. The session keeps its absolute budget via the
	// unchanged SessionID.
	if accessTTL <= 0 || claims.ExpiresAt == nil {
		return true
	}
	threshold := tracker.policy.RefreshThreshold()
	if claims.ExpiresAt.Time.Sub(now) >= threshold {
		return true
	}
	newToken, err := RefreshSessionToken(user, secret, accessTTL, claims.AuthProvider, sid)
	if err != nil {
		logger.Error("failed to refresh session token", "user_id", user.ID, "error", err)
		return true
	}
	// Best-effort: revoke the superseded access token so it cannot be replayed
	// past the grace window. A revocation failure does not block the refresh —
	// the old token is near expiry anyway.
	if err := db.RevokeToken(r.Context(), claims.ID, user.ID, claims.ExpiresAt.Time, now.Add(refreshRevocationGrace)); err != nil {
		logger.Error("failed to revoke refreshed token", "user_id", user.ID, "error", err)
	}
	setSessionCookie(w, r, newToken, now.Add(accessTTL))
	tracker.remember(ctx, sid, firstSeen, now)
	return true
}

// revokeOnPolicyDenial best-effort revokes an access token that was just
// denied by the idle/absolute session policy. Clearing the cookie only
// affects the honest browser; the JWT itself stays valid until its exp, and
// replaying it used to resurrect the session (the idle denial deletes the
// sessions row, whose re-seed restarted the idle window and — via the
// refreshed token's iat — the absolute budget). Revoking the jti makes the
// Auth middleware reject any replay outright. A revocation failure is logged
// and does not reopen the session: the tracker's re-seed refusal still denies
// the replayed token.
func revokeOnPolicyDenial(ctx context.Context, db *database.DB, claims *Claims, user *models.User) {
	// Every issuance path embeds an exp, but a JWT without one parses fine —
	// guard the dereference and revoke such a token far into the future so
	// its revocation is never pruned early.
	expiresAt := time.Now().AddDate(100, 0, 0)
	if claims.ExpiresAt != nil {
		expiresAt = claims.ExpiresAt.Time
	}
	if err := db.RevokeToken(ctx, claims.ID, user.ID, expiresAt, time.Now()); err != nil {
		logger.Error("failed to revoke session token on policy denial", "user_id", user.ID, "error", err)
	}
}

// clearSessionCookie invalidates the session cookie in the browser, matching
// the Secure flag the issue site used (trusted-proxy-gated) so a
// TLS-terminating proxy does not leave a non-Secure clearing cookie that the
// browser refuses to drop.
func clearSessionCookie(w http.ResponseWriter, r *http.Request) {
	// #nosec G124 -- clearing cookie, Secure set via IsHTTPS(r).
	http.SetCookie(w, &http.Cookie{
		Name:     constants.SessionCookieName,
		Value:    "",
		Path:     "/",
		Expires:  time.Unix(0, 0),
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		Secure:   IsHTTPS(r),
	})
}

// setSessionCookie writes a session cookie with the same attributes the Login
// handler uses, so a transparently-refreshed token is indistinguishable from a
// freshly-issued one to the browser.
func setSessionCookie(w http.ResponseWriter, r *http.Request, value string, expiresAt time.Time) {
	// #nosec G124 -- Secure flag set dynamically via IsHTTPS(r).
	http.SetCookie(w, &http.Cookie{
		Name:     constants.SessionCookieName,
		Value:    value,
		Path:     "/",
		Expires:  expiresAt,
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		Secure:   IsHTTPS(r),
	})
}

// apiKeyFromRequest extracts the API key credential carried by a request:
// the X-API-Key header first, else an Authorization header using exactly the
// "Bearer <key>" scheme documented in docs/API.md. Any other Authorization
// spelling (bare value, different scheme) yields "" — it is NOT a credential.
//
// Both API-key consumers MUST share this one extraction: authentication and
// the per-key rate limiter have to agree on what counts as a credential, or
// a spelling accepted by one but ignored by the other becomes a bypass (a
// key that authenticates while escaping its rate-limit bucket).
func apiKeyFromRequest(r *http.Request) string {
	if key := r.Header.Get("X-API-Key"); key != "" {
		return key
	}
	const prefix = "Bearer "
	if auth := r.Header.Get("Authorization"); len(auth) > len(prefix) && auth[:len(prefix)] == prefix {
		return auth[len(prefix):]
	}
	return ""
}

// APIKeyAuth returns a middleware that validates API key tokens for the given
// transport surface (models.SurfaceAPI for /api/v1, models.SurfaceMCP for /mcp).
//
// passwordMaxAgeDays is the password.max_age_days policy applied to the key's
// OWNER (0 disables expiry): a long-lived API key must not outlive the
// password credential state that should have revoked it.
//
// The API key can be provided via:
//  1. X-API-Key header
//  2. Authorization header with "Bearer " prefix
//
// The incoming key is SHA-256 hashed before comparison against stored hashes.
// Expired API keys return HTTP 401 with the message "api_key_expired"; keys
// whose owner is under a manual admin lock, or that predate the owner's
// credential rotation (monotonic credential_version recorded at creation, or
// the tokens_valid_after cutoff as the legacy net), return 401 as well
// ("api_key_invalidated" for the latter) — an API key must not outlive the
// credential event that should have revoked it. Two further owner-side
// conditions share the same 401 "api_key_invalidated" envelope: the owner is
// flagged must_change_password (a forced change is pending, e.g. after an
// admin reset or password expiry), or the owner's password aged past
// passwordMaxAgeDays — in both cases the account's password credential is
// stale and every API key is refused until the password is rotated. The age
// check applies only to owners holding a local password: SSO-provisioned
// (passwordless) accounts store a hash of an unpersisted random secret (a
// valid bcrypt hash on new rows, a non-bcrypt placeholder on legacy rows) —
// no known password exists to expire, so their keys are exempt from password
// ageing while every other validity control still applies unchanged. The two
// branches stay distinct internally because they identify different stale
// states (a pending forced change vs. an aged password), but they deliberately
// answer one stable public code so clients do not learn which internal
// condition fired. After those validity controls, the key's stored scope is
// checked: an unreadable scope fails closed with 401, and a key whose scope
// belongs to another surface returns HTTP 403 "API_KEY_SCOPE_MISMATCH" — a
// key only ever works on its own surface, so a REST key cannot drive the MCP
// and vice versa. The authenticated user is stored in the request context via
// UserContextKey, the key's scope via APIKeyScopeContextKey, and the API key's
// last_used_at timestamp is recorded — coarsened to at most one write per key
// per minute (see apiKeyLastUsedTracker), since the column is informational.
func APIKeyAuth(db *database.DB, surface models.APIKeySurface, passwordMaxAgeDays int) func(http.Handler) http.Handler {
	return apiKeyAuth(db, newAPIKeyLastUsedTracker(), surface, passwordMaxAgeDays)
}

// apiKeyAuth is APIKeyAuth with an explicit last_used_at tracker, so tests
// can drive the write-coarsening (age entries past the interval, observe the
// skipped/refreshed writes).
func apiKeyAuth(db *database.DB, tracker *apiKeyLastUsedTracker, surface models.APIKeySurface, passwordMaxAgeDays int) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			authHeader := apiKeyFromRequest(r)

			if authHeader == "" {
				writeAPIErrorEnvelope(w, http.StatusUnauthorized, "UNAUTHORIZED", "unauthorized")
				return
			}

			keyHash := HashAPIKey(authHeader)

			var userID int64
			var scopeStr string
			var createdAt, expiresAt sql.NullTime
			var keyCredentialVersion int64
			err := db.QueryRowContext(r.Context(),
				"SELECT user_id, scope, created_at, expires_at, credential_version FROM api_keys WHERE key_hash = ?",
				keyHash,
			).Scan(&userID, &scopeStr, &createdAt, &expiresAt, &keyCredentialVersion)

			if err != nil {
				writeAPIErrorEnvelope(w, http.StatusUnauthorized, "UNAUTHORIZED", "unauthorized")
				return
			}

			if expiresAt.Valid && expiresAt.Time.Before(time.Now()) {
				writeAPIErrorEnvelope(w, http.StatusUnauthorized, "API_KEY_EXPIRED", "api_key_expired")
				return
			}

			user, err := loadUser(r.Context(), db, userID)
			if err != nil || !user.Enabled {
				writeAPIErrorEnvelope(w, http.StatusUnauthorized, "UNAUTHORIZED", "unauthorized")
				return
			}

			// A manual admin lock freezes the account on every
			// authentication path: like the web Login and the SSO callback,
			// the API key path must not be a bypass. Fail closed when the
			// lock status cannot be read.
			if manualLocked, merr := db.IsManualLock(r.Context(), userID); merr != nil || manualLocked {
				writeAPIErrorEnvelope(w, http.StatusUnauthorized, "UNAUTHORIZED", "unauthorized")
				return
			}

			// Credential-rotation guard, two layers:
			//  - the key records the owner's credential_version at creation;
			//    any rotation (password change/reset, manual lock, disable)
			//    bumps the live value and a stale key is refused. The
			//    monotonic counter has no second-granularity window — a key
			//    minted in the same second as the rotation is revoked too.
			//  - the created_at vs tokens_valid_after cutoff stays as the
			//    defence-in-depth net for rows predating the version column.
			if keyCredentialVersion < user.CredentialVersion {
				writeAPIErrorEnvelope(w, http.StatusUnauthorized, "API_KEY_INVALIDATED", "api_key_invalidated")
				return
			}
			if createdAt.Valid && createdAt.Time.Before(user.TokensValidAfter) {
				writeAPIErrorEnvelope(w, http.StatusUnauthorized, "API_KEY_INVALIDATED", "api_key_invalidated")
				return
			}

			// Owner-side password-policy refusal, two distinct stale-credential
			// states sharing one public code (see the APIKeyAuth doc comment):
			//  - MustChangePassword: a forced change is pending (admin reset or
			//    password expiry flagged the account); the key must not be a
			//    bypass around it. Applies regardless of HasLocalPassword.
			//  - PasswordExpired: the password aged past password.max_age_days.
			//    Only accounts holding a local password (HasLocalPassword) are
			//    subject to password ageing: an SSO-provisioned account's
			//    placeholder hash is not a credential and cannot expire, so its
			//    API keys must not be refused by password.max_age_days. A zero
			//    PasswordChangedAt (never recorded, e.g. a legacy row) is
			//    explicitly NOT expired so old accounts are not locked out
			//    en masse when an expiry policy is introduced.
			// Both answer before the scope parse so an invalidated key never
			// leaks a surface-mismatch answer. Every other validity control
			// above (enabled, manual lock, credential_version,
			// tokens_valid_after) is unchanged and stays fail-closed.
			if user.MustChangePassword || (user.HasLocalPassword && PasswordExpired(passwordMaxAgeDays, user.PasswordChangedAt)) {
				writeAPIErrorEnvelope(w, http.StatusUnauthorized, "API_KEY_INVALIDATED", "api_key_invalidated")
				return
			}

			// Scope control, ordered after every validity control (so an
			// expired key still answers API_KEY_EXPIRED) and before the
			// last_used_at touch (so a refused usage does not count as use).
			// An unreadable scope fails closed: the row was written by
			// something that bypassed the parse allow-list.
			scope, ok := models.ParseAPIKeyScope(scopeStr)
			if !ok {
				writeAPIErrorEnvelope(w, http.StatusUnauthorized, "UNAUTHORIZED", "unauthorized")
				return
			}
			if scope.Surface() != surface {
				writeAPIErrorEnvelope(w, http.StatusForbidden, "API_KEY_SCOPE_MISMATCH", "api_key_wrong_surface")
				return
			}

			// Record last use only once the key has authenticated a valid,
			// enabled user: updating it earlier bumped last_used_at for
			// orphaned keys (user deleted) and disabled-user keys,
			// misrepresenting real usage. The write is coarsened to at most
			// one per key per minute; UTC keeps the column consistent across
			// TZ/DST (SQLite compares the serialized strings).
			tracker.touch(r.Context(), db, keyHash)

			ctx := context.WithValue(r.Context(), UserContextKey, user)
			ctx = context.WithValue(ctx, APIKeyScopeContextKey, scope)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

// RequireWriteScope is a middleware for the /api/v1 mount, placed after
// APIKeyAuth: safe methods (GET/HEAD/OPTIONS) pass for every scope, while any
// other method requires a scope with write permission. All /api/v1 writes are
// POST/PUT/DELETE and all reads are GET, so the method alone reliably selects
// the required level. Scopes only restrict: the role and zone authorization of
// the handlers still apply on top.
func RequireWriteScope(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet, http.MethodHead, http.MethodOptions:
			next.ServeHTTP(w, r)
			return
		}
		scope, ok := APIKeyScopeFromContext(r.Context())
		// Missing scope (session request or wiring error) fails closed too.
		if !ok || !scope.CanWrite() {
			writeAPIErrorEnvelope(w, http.StatusForbidden, "INSUFFICIENT_SCOPE", "insufficient_scope")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// HashAPIKey returns the SHA-256 hex digest of a raw API key. Keys are
// stored and looked up by digest only, so the raw key never touches the
// database; it is also the rate-limit key for API-key-authenticated
// requests. Exported so the handlers package hashes generated keys with the
// exact same function the auth middleware verifies them with.
func HashAPIKey(rawKey string) string {
	h := sha256.Sum256([]byte(rawKey))
	return hex.EncodeToString(h[:])
}

// PasswordExpired reports whether the password is older than the configured
// maximum age. maxAgeDays <= 0 (default) means no expiry. A zero changedAt
// (no recorded change time) is treated as non-expired so legacy rows are not
// forced en masse. It is exported for the API-key middleware, which applies
// the same policy to the key's owner.
func PasswordExpired(maxAgeDays int, changedAt time.Time) bool {
	if maxAgeDays <= 0 || changedAt.IsZero() {
		return false
	}
	return time.Since(changedAt) > time.Duration(maxAgeDays)*24*time.Hour
}

// requireRole is the shared implementation behind the role-gating middlewares:
// it admits the request only when the context user is non-nil and the allowed
// predicate accepts it (the predicate therefore never sees a nil user).
//
// It must be placed after Auth or APIKeyAuth in the middleware chain so that
// a user is available in the request context. Returns HTTP 403 if the user is
// not authenticated or is refused by the predicate.
func requireRole(allowed func(*models.User) bool) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			user := GetUser(r)
			if user == nil || !allowed(user) {
				// The API mount of this middleware must answer with the JSON
				// envelope like every other /api/v1 endpoint, not text/plain.
				if isAPIRequest(r) {
					writeAPIErrorEnvelope(w, http.StatusForbidden, "FORBIDDEN", "forbidden")
				} else {
					http.Error(w, "Forbidden", http.StatusForbidden)
				}
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// RequireAdmin is a middleware that restricts access to users with the admin role.
//
// It must be placed after Auth or APIKeyAuth in the middleware chain so that
// a user is available in the request context. Returns HTTP 403 if the user is
// not authenticated or does not have the "admin" role.
func RequireAdmin(next http.Handler) http.Handler {
	return requireRole((*models.User).IsAdmin)(next)
}

// RequireDNSAdmin restricts access to users who may administer DNS (admins
// and operators). Same chain position and error behavior as RequireAdmin.
func RequireDNSAdmin(next http.Handler) http.Handler {
	return requireRole((*models.User).CanManageDNS)(next)
}

// mustChangeAllowedPath reports the paths a forced-change user may reach
// without having changed their password yet: the change-password form/handler
// and logout. Every other authenticated route redirects to /change-password.
func mustChangeAllowedPath(p string) bool {
	switch p {
	case "/change-password", "/logout":
		return true
	default:
		return false
	}
}

// GetUser retrieves the currently authenticated user from the request context.
//
// Returns nil if no user was stored by Auth or APIKeyAuth middleware.
func GetUser(r *http.Request) *models.User {
	user, ok := r.Context().Value(UserContextKey).(*models.User)
	if !ok {
		return nil
	}
	return user
}

// APIKeyScopeFromContext retrieves the scope of the API key that authenticated
// the request, as stored by APIKeyAuth. The bool is false for session-cookie
// requests and for any request that has not passed APIKeyAuth.
func APIKeyScopeFromContext(ctx context.Context) (models.APIKeyScope, bool) {
	scope, ok := ctx.Value(APIKeyScopeContextKey).(models.APIKeyScope)
	return scope, ok
}

// loadUser fetches the user record needed by request-time middleware
// (Auth / APIKeyAuth). It deliberately does NOT select password_hash: the
// hash is only required at the ChangePassword site, which refetches it inside
// its own transaction. Carrying the hash in the per-request
// *models.User stored in the context exposed it for the whole request
// lifetime on every authenticated call — including API requests that never
// need it — for no benefit (json:"-" already excluded it from responses, but
// defence-in-depth wants the secret out of memory unless it is actively
// used). Login and admin user-management load the hash via their own
// dedicated SELECTs and are unaffected.
func loadUser(ctx context.Context, db *database.DB, userID int64) (*models.User, error) {
	user := &models.User{}
	var enabled int
	var mustChange int
	var hasLocalPassword int
	var manualLockUntil sql.NullTime
	err := db.QueryRowContext(ctx,
		`SELECT id, username, email, first_name, last_name, role, enabled, created_at, updated_at, password_changed_at, must_change_password, has_local_password, tokens_valid_after, credential_version, manual_lock_until
		 FROM users WHERE id = ?`, userID,
	).Scan(
		&user.ID, &user.Username, &user.Email,
		&user.FirstName, &user.LastName, &user.Role, &enabled,
		&user.CreatedAt, &user.UpdatedAt, &user.PasswordChangedAt, &mustChange,
		&hasLocalPassword, &user.TokensValidAfter, &user.CredentialVersion, &manualLockUntil,
	)
	user.Enabled = enabled == 1
	user.MustChangePassword = mustChange == 1
	user.HasLocalPassword = hasLocalPassword == 1
	if manualLockUntil.Valid {
		user.ManualLockUntil = manualLockUntil.Time
	}
	if err != nil {
		return nil, err
	}
	return user, nil
}
