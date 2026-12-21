package handlers

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"html"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	chimw "github.com/go-chi/chi/v5/middleware"
	"golang.org/x/crypto/bcrypt"

	"github.com/babykart/gozone/internal/constants"
	"github.com/babykart/gozone/internal/logger"
	"github.com/babykart/gozone/internal/middleware"
	"github.com/babykart/gozone/internal/models"
)

var (
	dummyHashOnce sync.Once
	dummyHash     []byte
)

// bcryptCompare is the password-compare seam used by the login paths.
// Production value is bcrypt.CompareHashAndPassword; tests substitute a
// counting wrapper to pin how many compares a login attempt performs.
var bcryptCompare = bcrypt.CompareHashAndPassword

// Login error codes returned in the ?error=<code> query string on the login
// page. The user-facing banner always maps the same code to a single generic
// message so an attacker cannot enumerate valid usernames by triggering the
// lockout and observing a different error (the historic "account_locked"
// banner). Future codes (CSRF, expired session, etc.) get their own lookup
// entries in loginErrorMessages.
const (
	// #nosec G101 -- error code identifier, not a credential.
	invalidCredentialsError = "invalid_credentials"
	// csrfInvalidError is set by the CSRF middleware in cmd/server.go
	// when a form submission fails token validation (expired session,
	// missing token, tampered token). It gets its own banner so the user
	// sees an actionable message instead of a blank page.
	csrfInvalidError = "csrf_invalid"
	// ssoError is set by the OIDC handlers when the SSO flow fails (state
	// mismatch, token verification, disabled account, provisioning refused).
	// A single generic message avoids leaking which step failed.
	ssoError = "sso_error"
	// localLoginDisabledError is returned by Login when SSO is live and the
	// operator turned allow_local_login off: password authentication is
	// refused on the endpoint too, not just hidden from the page.
	localLoginDisabledError = "local_login_disabled"
)

// loginErrorMessages maps a query-string error code to the user-facing banner.
// Every authentication failure (unknown user, wrong password, locked account)
// resolves to invalidCredentialsError to block account enumeration. The CSRF
// failure gets its own code so the user understands the form timed out rather
// than seeing a blank page. The map itself is the authoritative lookup; the
// login template MUST NOT echo the raw query parameter.
var loginErrorMessages = map[string]string{
	invalidCredentialsError: "Invalid username or password.",
	csrfInvalidError:        "Session expired or security token invalid. Please try again.",
	ssoError:                "Single sign-on failed. Please try again or contact an administrator.",
	localLoginDisabledError: "Local password login is disabled. Use single sign-on.",
}

// loginErrorRedirect builds the /login?error=<code> redirect target. Used by
// the Login handler so every failure path goes through the same URL builder
// (and any future escaping/changes happen in one place).
func loginErrorRedirect(code string) string {
	return "/login?error=" + url.QueryEscape(code)
}

// loginErrorBanner returns the user-facing message for the given query code,
// or "" when the code is unknown (the template renders nothing in that case).
func loginErrorBanner(code string) string {
	return loginErrorMessages[code]
}

func ensureDummyHash(cost int) {
	dummyHashOnce.Do(func() {
		h, err := bcrypt.GenerateFromPassword([]byte("constant-time-dummy"), cost)
		if err != nil {
			// bcrypt.GenerateFromPassword only fails on an out-of-range cost
			// (the config loader validates cost ∈ [4,31], so this branch is
			// unreachable in practice). Fail the process closed rather than
			// leaving dummyHash nil: a nil hash would make the
			// CompareHashAndPassword calls on the unknown-user and locked-
			// account login paths return immediately, reopening the
			// username-enumeration timing channel the dummy compare exists
			// to close.
			logger.Fatal("failed to generate constant-time dummy bcrypt hash", "cost", cost, "error", err)
		}
		dummyHash = h
	})
}

// localLoginDisabled reports whether local password authentication must be
// refused: SSO is live and the operator kept allow_local_login off. Both the
// LoginPage form-hiding gate and the Login endpoint gate go through this one
// predicate so the UI and the endpoint can never disagree — hiding the form
// alone left POST /login accepting passwords, letting anyone skip the IdP
// (and its MFA) with local credentials. When SSO is not enabled the predicate
// is false regardless of the flag: local login is then the only path and must
// keep working.
func (h *Handler) localLoginDisabled() bool {
	return h.OIDC != nil && h.OIDC.Enabled() && !h.Cfg.OIDC.AllowLocalLogin
}

// LoginPage renders the login form (GET /login).
func (h *Handler) LoginPage(w http.ResponseWriter, r *http.Request) {
	data := map[string]interface{}{
		"Title":   "Login - " + h.Cfg.Server.AppName,
		"Error":   loginErrorBanner(r.URL.Query().Get("error")),
		"AppName": h.Cfg.Server.AppName,
	}
	// Expose SSO providers so the template can render "Sign in with X" buttons.
	// When SSO is enabled and allow_local_login is false, the local form is
	// hidden (and Login refuses POST /login — see localLoginDisabled).
	if h.OIDC != nil && h.OIDC.Enabled() {
		data["OIDCProviders"] = h.OIDC.Providers()
		if h.localLoginDisabled() {
			data["HideLocalLogin"] = true
		}
	}
	h.render(w, r, "login.html", data)
}

// legacyCostPadCap bounds the padding loop when the gap between a stored
// hash's cost and the configured cost is extreme. Cost steps between config
// versions are small in practice; a stored hash far below the configured cost
// leaves the padded total short of the configured band, which the cap
// accepts rather than burning unbounded work per failed attempt.
const legacyCostPadCap = 1<<12 - 1

// sessionTombstoneSkewMargin extends a logout tombstone past the theoretical
// token lifetime bound. Only a request whose revocation check ran before the
// tombstone write can still complete a transparent refresh afterwards, and
// such completions are assumed to land within this margin of the logout; the
// margin likewise absorbs a clock-ahead replica. Because every request
// re-checks the tombstone, the margin bounds only how long pruning must wait,
// not a usable window.
const sessionTombstoneSkewMargin = time.Hour

// legacyCostPads reports how many additional compares of the stored hash are
// needed so a hash minted under an older, lower bcrypt cost lands in the same
// response-time band as the configured cost. The unknown-username path (and
// its dummy compare) always runs at the configured cost, while
// CompareHashAndPassword follows the cost embedded in the stored hash: a
// legacy lower-cost hash would otherwise return measurably faster than an
// unknown username and leak account existence. Each pad costs one stored-cost
// compare, so 2^(configuredCost-storedCost)-1 pads bring the total to
// 2^configuredCost work — the configured band exactly. A stored hash whose
// cost is >= the configured cost, or whose cost cannot be parsed, needs no
// pad.
func legacyCostPads(storedHash []byte, configuredCost int) int {
	cost, err := bcrypt.Cost(storedHash)
	if err != nil || cost >= configuredCost {
		return 0
	}
	shift := configuredCost - cost
	if shift > 12 {
		shift = 12
	}
	return 1<<uint(shift) - 1
}

// Login authenticates a user from a POST form submission (POST /login).
//
// When SSO is enabled and allow_local_login is false, the request is refused
// before any credential work (see localLoginDisabled): the setting must gate
// the endpoint, not just the page, or local passwords would offer a path
// around the IdP's MFA.
//
// On success, it generates a JWT stored in the "gozone_session" cookie and
// redirects to /dashboard. On failure, redirects to /login?error=invalid_credentials
// with an identical message regardless of the underlying cause (unknown user,
// wrong password, locked account). The single response code is what blocks
// account-enumeration via the error banner; the lockout and timing defences
// below cover the response-time channel.
//
// Defences (in addition to the route-level per-IP and per-username rate
// limiters applied in cmd/server.go):
//   - Persistent per-account lockout: failed_login_attempts and locked_until on
//     users. After MaxFailedAttempts consecutive failures the account is locked
//     for LoginLockConfig.LockoutDurationMinutes. The window is fixed: further
//     failures while locked are journaled and counted but cannot push the
//     expiry forward; once the window expires the next failure starts a fresh
//     lock.
//   - Constant-time dummy bcrypt compare on missing users so an attacker cannot
//     enumerate valid usernames via timing.
//   - Every attempt (success or failure, valid or unknown username) is recorded
//     in login_attempts for forensics, and a periodic purge keeps the table
//     bounded.
func (h *Handler) Login(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()

	// Refuse password authentication entirely when SSO is the only sanctioned
	// path: the check happens before any lookup, compare or attempt record so
	// a disabled endpoint neither enumerates users nor consumes lockout
	// budget. See localLoginDisabled.
	if h.localLoginDisabled() {
		http.Redirect(w, r, loginErrorRedirect(localLoginDisabledError), http.StatusSeeOther)
		return
	}

	// Normalise the username the same way the per-username rate limiter does
	// (cmd/server.go loginUsernameKey: trim + lowercase). The DB lookup below
	// uses LOWER(username) = ? so the match is case-insensitive — without this,
	// Postgres (case-sensitive =) resolves "Admin" and "admin" to different
	// rows while the rate limiter treats them as one bucket, and a user who
	// registered as "Admin" could not log in as "admin".
	// Lowercasing the input also keeps login_attempts.username aligned with the
	// rate-limit bucket for forensics.
	username := strings.ToLower(strings.TrimSpace(r.FormValue("username")))
	password := r.FormValue("password")
	clientIP := chimw.GetClientIP(r.Context())
	if clientIP == "" {
		clientIP = r.RemoteAddr
	}

	maxAttempts := h.Cfg.LoginLock.MaxFailedAttempts
	lockoutDuration := time.Duration(h.Cfg.LoginLock.LockoutDurationMinutes) * time.Minute

	var user models.User
	var enabled int
	var mustChange int
	ensureDummyHash(h.Cfg.Auth.BcryptCost)
	err := h.DB.QueryRowContext(ctx,
		`SELECT id, username, email, password_hash, first_name, last_name, role, enabled, created_at, updated_at, password_changed_at, must_change_password, credential_version
		 FROM users WHERE username_lc = ? AND enabled = 1`, username,
	).Scan(
		&user.ID, &user.Username, &user.Email, &user.PasswordHash,
		&user.FirstName, &user.LastName, &user.Role, &enabled,
		&user.CreatedAt, &user.UpdatedAt, &user.PasswordChangedAt, &mustChange,
		&user.CredentialVersion,
	)
	user.Enabled = enabled == 1
	user.MustChangePassword = mustChange == 1

	if errors.Is(err, sql.ErrNoRows) {
		// Constant-time dummy bcrypt compare so missing-vs-wrong-password
		// cannot be distinguished by response time.
		bcrypt.CompareHashAndPassword(dummyHash, []byte(password)) // #nosec G104 — intentional timing side-channel mitigation
		// Sentinel reads mirroring the known-user failure path below: an
		// unknown username must issue the same database reads as a wrong
		// password for a real user, otherwise the number of round trips
		// distinguishes the two and leaks account existence. User ID 0 matches
		// no row, so both calls are behaviorally inert (they return
		// "not locked" for a missing user). Deliberate residual: the
		// failed-login counter transaction below still runs only for a real
		// user — its core (IncrementFailedLoginsInTx) reads the row back and
		// errors on a missing one, so it cannot be mirrored with a sentinel
		// ID; its few indexed statements are negligible next to one bcrypt
		// run.
		_, _ = h.DB.IsManualLock(ctx, 0)
		if maxAttempts > 0 {
			_, _, _ = h.DB.UserLockStatus(ctx, 0)
		}
		h.recordFailedAttempt(ctx, username, 0, clientIP, maxAttempts, lockoutDuration)
		http.Redirect(w, r, loginErrorRedirect(invalidCredentialsError), http.StatusSeeOther)
		return
	}
	if err != nil {
		http.Error(w, "Internal error", http.StatusInternalServerError)
		return
	}

	// Reject locked accounts. The user-facing message is identical to a
	// wrong-password attempt so the lockout state cannot be used to enumerate
	// valid usernames via the error banner. A dummy bcrypt compare is still
	// performed so the response time matches the wrong-password path: without
	// it, a locked account would return in ~0 ms while a wrong password takes
	// ~250 ms (bcrypt), letting an attacker distinguish a locked-but-valid
	// account from an unknown one (timing oracle / account enumeration).
	//
	// A manual admin lock is enforced UNCONDITIONALLY, independent of the
	// brute-force feature flag: an account an admin froze must stay frozen
	// even when max_failed_attempts = 0. The automatic brute-force lockout
	// below still follows the flag: with max_failed_attempts = 0 a stale
	// auto-lock is ignored at login. The two are decoupled by tracking the
	// manual lock in its own column (manual_lock_until), set alongside
	// locked_until by AdminLockUser.
	if manualLocked, merr := h.DB.IsManualLock(ctx, user.ID); merr != nil {
		// Fail-closed: if the manual-lock status cannot be read we
		// cannot confirm the account is not frozen, so deny. A dummy bcrypt
		// compare keeps the response time in the wrong-password band.
		logger.Error("failed to check manual lock status; denying login (fail-closed)", "user_id", user.ID, "error", merr)
		bcrypt.CompareHashAndPassword(dummyHash, []byte(password)) // #nosec G104 — intentional timing side-channel mitigation
		http.Redirect(w, r, loginErrorRedirect(invalidCredentialsError), http.StatusSeeOther)
		return
	} else if manualLocked {
		logger.Warn("login attempt on manually locked account", "username", user.Username)
		bcrypt.CompareHashAndPassword(dummyHash, []byte(password)) // #nosec G104 — intentional timing side-channel mitigation
		http.Redirect(w, r, loginErrorRedirect(invalidCredentialsError), http.StatusSeeOther)
		return
	}

	// Automatic brute-force lockout. This whole block (status check +
	// enforcement) is gated on MaxFailedAttempts >
	// 0 by design: when an operator sets max_failed_attempts =
	// 0 the automatic lockout feature is considered off, so a stale auto-lock
	// (locked while the setting was > 0) is not honoured and the account can
	// log in again without clearing it. Manual admin locks are NOT affected —
	// they are checked above unconditionally. The per-IP and per-username rate
	// limiters still apply, and clearing a specific auto-lock without enabling
	// the feature is available via the admin Unlock action or
	// `gozone user unlock`. See config.LoginLockConfig.MaxFailedAttempts.
	//
	// recordFailedAttempt is still called on already-locked accounts so every
	// failure stays journaled and counted; the lockout itself does not slide:
	// a lock in progress keeps its original expiry, so a failure storm cannot
	// pin the account in a permanent lockout (the last enabled admin remains
	// exempt entirely).
	if maxAttempts > 0 {
		locked, until, lerr := h.DB.UserLockStatus(ctx, user.ID)
		if lerr != nil {
			// Fail-closed: if the lockout status cannot be determined,
			// deny the login rather than falling through to bcrypt. Otherwise a
			// DB error would bypass the lockout for an account that is actually
			// locked. A dummy bcrypt compare keeps the response time in the same
			// band as the wrong-password path. The failed-login counter is NOT
			// incremented: this is a system-side inability to check status, not
			// an authentication failure, and bumping it could unfairly lock
			// users out during transient DB issues.
			logger.Error("failed to check lockout status; denying login (fail-closed)", "user_id", user.ID, "error", lerr)
			bcrypt.CompareHashAndPassword(dummyHash, []byte(password)) // #nosec G104 — intentional timing side-channel mitigation
			http.Redirect(w, r, loginErrorRedirect(invalidCredentialsError), http.StatusSeeOther)
			return
		}
		if locked {
			logger.Warn("login attempt on locked account", "username", user.Username, "locked_until", until)
			bcrypt.CompareHashAndPassword(dummyHash, []byte(password)) // #nosec G104 — intentional timing side-channel mitigation
			h.recordFailedAttempt(ctx, username, user.ID, clientIP, maxAttempts, lockoutDuration)
			http.Redirect(w, r, loginErrorRedirect(invalidCredentialsError), http.StatusSeeOther)
			return
		}
	}

	// Legacy-data timing shim (not a hash-shape policy): rows provisioned
	// before the SSO placeholder became a real bcrypt hash store a 64-hex
	// NON-bcrypt placeholder. A compare against it returns in ~300ns —
	// versus ~200ms for a real wrong password — enumerating the account by
	// response time. Run the parity compare against the dummy hash instead
	// and fail UNCONDITIONALLY, exactly like a wrong password: the dummy
	// hash's plaintext is the literal "constant-time-dummy", so substituting
	// it into the success-capable compare below would let that password
	// authenticate every legacy row.
	if !strings.HasPrefix(user.PasswordHash, "$2") {
		bcryptCompare(dummyHash, []byte(password)) // #nosec G104 — intentional timing side-channel mitigation
		h.recordFailedAttempt(ctx, username, user.ID, clientIP, maxAttempts, lockoutDuration)
		http.Redirect(w, r, loginErrorRedirect(invalidCredentialsError), http.StatusSeeOther)
		return
	}

	if err := bcryptCompare([]byte(user.PasswordHash), []byte(password)); err != nil {
		for i := 0; i < legacyCostPads([]byte(user.PasswordHash), h.Cfg.Auth.BcryptCost); i++ {
			bcryptCompare([]byte(user.PasswordHash), []byte(password)) // #nosec G104 — intentional timing side-channel mitigation
		}
		h.recordFailedAttempt(ctx, username, user.ID, clientIP, maxAttempts, lockoutDuration)
		http.Redirect(w, r, loginErrorRedirect(invalidCredentialsError), http.StatusSeeOther)
		return
	}

	// Re-read the credential version after the (deliberately slow) bcrypt
	// compare: an administrator may have rotated the password or locked the
	// account while it ran. Issuing a token against pre-rotation state would
	// hand out a session for credentials that no longer exist — and even
	// though the middleware's version check would kill that token on its
	// first request, the token must not be minted at all. A stale version is
	// denied with the same generic response as a wrong password.
	var currentVersion int64
	if err := h.DB.QueryRowContext(ctx,
		"SELECT credential_version FROM users WHERE id = ?", user.ID,
	).Scan(&currentVersion); err != nil {
		logger.Error("failed to re-check credential version; denying login (fail-closed)", "user_id", user.ID, "error", err)
		http.Redirect(w, r, loginErrorRedirect(invalidCredentialsError), http.StatusSeeOther)
		return
	}
	if currentVersion != user.CredentialVersion {
		logger.Warn("credentials rotated during login; denying token issuance", "user_id", user.ID)
		http.Redirect(w, r, loginErrorRedirect(invalidCredentialsError), http.StatusSeeOther)
		return
	}

	// Generate JWT token
	duration := time.Duration(h.Cfg.Auth.SessionDurationHours) * time.Hour
	token, err := middleware.GenerateToken(&user, h.Cfg.Server.JWTKey, duration)
	if err != nil {
		http.Error(w, "Internal error", http.StatusInternalServerError)
		return
	}

	// #nosec G124 -- Secure flag set dynamically via middleware.IsHTTPS(r)
	http.SetCookie(w, &http.Cookie{
		Name:     constants.SessionCookieName,
		Value:    token,
		Path:     "/",
		Expires:  time.Now().Add(time.Duration(h.Cfg.Auth.SessionDurationHours) * time.Hour),
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		Secure:   middleware.IsHTTPS(r),
	})

	// Reset the failed-login counter on successful authentication. Best-effort:
	// a transient DB error should not prevent the user from logging in.
	if maxAttempts > 0 {
		if err := h.DB.ResetFailedLogins(ctx, user.ID); err != nil {
			logger.Error("failed to reset failed-login counter", "user_id", user.ID, "error", err)
		}
	}

	if err := logActivity(ctx, h.DB, activityEntry{UserID: user.ID, Action: "login", Details: fmt.Sprintf("User %s logged in", user.Username)}); err != nil {
		logger.Error("failed to log login activity", "user_id", user.ID, "error", err)
	}

	if err := h.DB.RecordLoginAttempt(ctx, username, clientIP, user.ID, true); err != nil {
		logger.Error("failed to record successful login attempt", "username", username, "error", err)
	}

	// Password expiry: when max_age_days is configured and the password is
	// older than the limit, force a change. The flag is persisted so the Auth
	// middleware's force-change gate keeps the session restricted to
	// /change-password until the user rotates the password.
	if !user.MustChangePassword && passwordExpired(h.Cfg.Password.MaxAgeDays, user.PasswordChangedAt) {
		user.MustChangePassword = true
		if _, err := h.DB.ExecContext(ctx,
			"UPDATE users SET must_change_password = 1 WHERE id = ?", user.ID,
		); err != nil {
			logger.Error("failed to set must_change_password on expiry", "user_id", user.ID, "error", err)
		}
	}

	redirectTarget := "/dashboard"
	if user.MustChangePassword {
		redirectTarget = "/change-password"
	}
	http.Redirect(w, r, redirectTarget, http.StatusSeeOther)
}

// recordFailedAttempt logs a failed login to login_attempts and, when
// maxAttempts > 0, increments the per-account counter (possibly triggering a
// lockout). Errors are logged but never abort the login flow.
//
// The increment + conditional lockout reuse the single core implementation
// (Tx.IncrementFailedLoginsInTx); this
// handler only layers the last-admin exemption on top, so there is no longer a
// second parallel lockout code path.
//
// Lock order: IsLastEnabledAdmin is evaluated FIRST — it locks the
// enabled-admin set (via CountEnabledAdmins' FOR UPDATE) before the target
// row — then the increment locks the target row. This matches
// UpdateUser/DeleteUser and avoids the inverted-order deadlock documented on
// Tx.IsLastEnabledAdmin.
//
// Last-admin exemption: when the threshold is reached on the only enabled
// admin, the lockout is refused — the lock this call just applied is undone
// and the counter is reset to maxAttempts-1 so the next failure still counts,
// with a CRITICAL warning logged. This prevents a distributed attacker from
// locking every admin out of the instance by spraying wrong passwords at admin
// accounts. Recovery paths:
//   - another admin (or the same one, when there is one) logs in successfully
//     (the per-IP/per-username rate limiters will throttle the attacker);
//   - the CLI `gozone user unlock <id|username>` command;
//   - the admin Lock/Unlock UI on /users.
func (h *Handler) recordFailedAttempt(ctx context.Context, username string, userID int64, ip string, maxAttempts int, lockout time.Duration) {
	if err := h.DB.RecordLoginAttempt(ctx, username, ip, userID, false); err != nil {
		logger.Error("failed to record failed login attempt", "username", username, "error", err)
	}
	if maxAttempts <= 0 || userID <= 0 {
		return
	}

	tx, err := h.DB.BeginTx(ctx, nil)
	if err != nil {
		logger.Error("failed to begin tx for failed-login counter", "user_id", userID, "error", err)
		return
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback()
		}
	}()

	last, err := tx.IsLastEnabledAdmin(ctx, userID)
	if err != nil {
		logger.Error("failed to check last-admin status", "user_id", userID, "error", err)
		return
	}

	count, locked, err := tx.IncrementFailedLoginsInTx(ctx, userID, maxAttempts, lockout)
	if err != nil {
		logger.Error("failed to increment failed-login counter", "user_id", userID, "error", err)
		return
	}

	if locked && last {
		// Refuse to lock the last enabled admin. Undo the lockout this call
		// just applied (same transaction, so it is never observable committed)
		// and reset the counter to one below the threshold so the next failure
		// still counts (and so concurrent failure storms cannot bypass future
		// locks once the situation changes).
		if _, err := tx.ExecContext(ctx,
			"UPDATE users SET failed_login_attempts = ?, locked_until = NULL WHERE id = ?",
			maxAttempts-1, userID,
		); err != nil {
			logger.Error("failed to reset last-admin counter", "user_id", userID, "error", err)
			return
		}
		logger.Warn("refused to lock the last enabled admin",
			"user_id", userID, "username", username, "count", count, "threshold", maxAttempts)
		if err := tx.Commit(); err != nil {
			logger.Error("failed to commit last-admin reset", "user_id", userID, "error", err)
		} else {
			committed = true
		}
		return
	}

	if locked {
		logger.Warn("account locked after failed attempts", "user_id", userID, "count", count)
	}

	if err := tx.Commit(); err != nil {
		logger.Error("failed to commit failed-login counter", "user_id", userID, "error", err)
		return
	}
	committed = true
}

// Logout clears the session cookie, revokes the current JWT, tombstones the
// whole logical session ("sid:" sentinel in revoked_tokens) and deletes its
// sessions row before redirecting to /login. When the session was established
// via SSO and the provider advertises an end_session_endpoint, the browser is
// redirected there (RP-initiated logout) with a post_logout_redirect_uri back
// to /login so the IdP SSO cookie is cleared too.
func (h *Handler) Logout(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	user := middleware.GetUser(r)

	// Resolve the auth provider + current token claims up front so we can route
	// to RP-initiated logout after local cleanup. The session token comes from
	// the cookie only, matching the auth middleware's cookie-only selection —
	// the Authorization header is never consulted.
	var authProvider, idTokenHint, sessionID string
	tokenString := ""
	if cookie, err := r.Cookie(constants.SessionCookieName); err == nil && cookie.Value != "" {
		tokenString = cookie.Value
	}
	if tokenString != "" {
		if claims, err := middleware.ParseToken(tokenString, h.Cfg.Server.JWTKey); err == nil && claims.ID != "" {
			authProvider = claims.AuthProvider
			sessionID = claims.SessionID
			// Fast path: sessions issued by ≤ v0.16.7 embedded the hint in
			// the JWT itself. Newer sessions store it server-side.
			idTokenHint = claims.IDTokenHint
			if user != nil {
				// The token's own expiry bounds the revocation row: it is
				// pruned once the token could no longer authenticate anyway.
				// Every issuance path currently embeds an exp, but a JWT
				// without one parses fine — guard the dereference and revoke
				// such a token far into the future instead of panicking: it
				// never expires on its own, so its revocation must not be
				// pruned early either.
				expiresAt := time.Now().AddDate(100, 0, 0)
				if claims.ExpiresAt != nil {
					expiresAt = claims.ExpiresAt.Time
				}
				if err := h.DB.RevokeToken(ctx, claims.ID, user.ID, expiresAt, time.Now()); err != nil {
					logger.Error("failed to revoke token on logout", "user_id", user.ID, "error", err)
				}

				// Tombstone the whole logical session, not just this jti:
				// deleting the sessions row alone is insufficient (a warm
				// tracker cache authorizes on, and a cold loadOrSeed re-seeds
				// from a fresh iat), and a sibling access token minted for the
				// same sid during the refresh grace window has an unrevoked
				// jti. Auth checks this "sid:" sentinel on every request.
				// Legacy tokens without a sid fall back to their jti, matching
				// the Auth middleware and SessionTracker.
				effectiveSID := middleware.EffectiveSessionID(claims)
				// Retain the tombstone for max(session_duration_hours,
				// absolute_session_timeout_hours) plus a skew margin.
				// Access tokens are minted with session_duration_hours and
				// transparent refresh slides a session up to
				// absolute_session_timeout_hours (0 disables both cap and
				// refresh). Only a request whose revocation check ran BEFORE
				// the tombstone write can still mint a refresh, and such a
				// completion is assumed to land within the margin below; the
				// margin likewise absorbs replica clock-ahead. Tokens remain
				// unusable while the tombstone lives — every request re-checks
				// it — so the margin bounds only how long pruning must wait.
				// Both durations zero (unvalidated config) falls back to 24h —
				// the default session_duration_hours — so the tombstone never
				// expires immediately.
				sessionTTL := time.Duration(h.Cfg.Auth.SessionDurationHours) * time.Hour
				if absolute := time.Duration(h.Cfg.Auth.AbsoluteSessionTimeoutHours) * time.Hour; absolute > sessionTTL {
					sessionTTL = absolute
				}
				if sessionTTL <= 0 {
					sessionTTL = 24 * time.Hour
				}
				sessionTTL += sessionTombstoneSkewMargin
				if err := h.DB.RevokeSession(ctx, user.ID, effectiveSID, time.Now().UTC().Add(sessionTTL)); err != nil {
					logger.Error("failed to revoke session on logout", "user_id", user.ID, "error", err)
				}
				// Delete the persisted session row as defence in depth (the
				// tombstone, not the row, carries the guarantee). Best-effort:
				// log and continue so a cleanup failure never blocks logout.
				if err := h.DB.SessionDelete(ctx, effectiveSID); err != nil {
					logger.Error("failed to delete session on logout", "user_id", user.ID, "error", err)
				}
			}
		}
	}

	// Revoke the current session token so it cannot be reused after logout.
	if user != nil {
		if err := logActivity(ctx, h.DB, activityEntry{UserID: user.ID, Action: "logout", Details: fmt.Sprintf("User %s logged out", user.Username)}); err != nil {
			logger.Error("failed to log logout activity", "user_id", user.ID, "error", err)
		}
	}

	// #nosec G124 -- Secure flag set dynamically via middleware.IsHTTPS(r)
	http.SetCookie(w, &http.Cookie{
		Name:     constants.SessionCookieName,
		Value:    "",
		Path:     "/",
		Expires:  time.Unix(0, 0),
		HttpOnly: true,
		Secure:   middleware.IsHTTPS(r),
		SameSite: http.SameSiteStrictMode,
	})

	// RP-initiated logout: when the session came from an OIDC provider that
	// advertises an end_session_endpoint, redirect there so the IdP clears its
	// own SSO cookie. post_logout_redirect_uri sends the browser back to /login
	// and id_token_hint lets the IdP identify the session to end (required by
	// some providers, e.g. Keycloak). authProvider "" / "local" means a password
	// login → no IdP round-trip.
	if h.OIDC != nil && authProvider != "" && authProvider != "local" {
		// The hint is embedded in the JWT only for legacy (≤ v0.16.7)
		// sessions; current sessions store it server-side keyed by sid
		// (large IdP ID tokens would overflow the session cookie). Read it
		// BEFORE the row goes away — and read/delete it whatever the
		// provider advertises: the raw IdP token asserts the user's
		// identity and must not be retained once the session it
		// authenticated is over, even without an end_session_endpoint to
		// consume it.
		if idTokenHint == "" && sessionID != "" {
			if stored, err := h.DB.FindSSOIDToken(ctx, sessionID); err != nil {
				logger.Error("oidc logout: failed to load stored id_token_hint",
					"provider", authProvider, "error", err)
			} else {
				idTokenHint = stored
			}
		}
		// The hint is single-purpose: drop it once the session ends.
		if sessionID != "" {
			if err := h.DB.DeleteSSOIDToken(ctx, sessionID); err != nil {
				logger.Error("oidc logout: failed to delete stored id_token_hint",
					"provider", authProvider, "error", err)
			}
		}
		if endSession := h.OIDC.EndSessionURL(authProvider); endSession != "" {
			postLogout := oidcPostLogoutURL(h.Cfg.Server.ExternalURL, r)
			target := appendQuery(endSession, "post_logout_redirect_uri", postLogout)
			if idTokenHint != "" {
				target = appendQuery(target, "id_token_hint", idTokenHint)
			} else {
				// No id_token_hint available: either the session predates hint
				// storage, or the server-side write failed at login (see the
				// "failed to store id_token_hint" warning). Strict providers
				// (Keycloak) reject the logout without it — a re-login mints a
				// session whose hint is stored correctly.
				logger.Warn("oidc logout: SSO session has no id_token_hint; provider may reject the logout",
					"provider", authProvider)
			}
			if isAbsoluteHTTPURL(target) {
				// Chromium applies the CSP form-action directive to the
				// redirects that follow a form POST: a direct 303 to the
				// cross-origin end_session_endpoint was blocked and the IdP
				// session stayed alive. Answer with a minimal interstitial
				// whose meta refresh navigates the browser with a fresh
				// top-level GET instead — form-action does not govern that
				// navigation path, and the strict CSP stays intact for every
				// other page.
				rpLogoutRedirect(w, target)
				return
			}
			logger.Warn("oidc logout: end_session_endpoint is not absolute; skipping RP logout",
				"provider", authProvider, "url", endSession)
		} else {
			// No RP-initiated logout without an end_session_endpoint; the
			// local session (and the stored hint above) still end here.
			logger.Info("oidc logout: provider has no end_session_endpoint; local session ended",
				"provider", authProvider)
		}
	}

	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

// rpLogoutRedirect writes the minimal interstitial that hands the browser to
// the IdP end-session endpoint. Chromium enforces the CSP form-action
// directive on the redirects that follow a form POST, so answering the logout
// POST with a 303 to the cross-origin endpoint silently left the IdP session
// alive. The interstitial's meta refresh performs a fresh top-level GET
// navigation, which form-action does not govern; the plain link is the
// fallback for user agents that ignore meta refresh. No inline style or
// script: the strict CSP (script-src/style-src 'self') applies to this page
// too, and the target is HTML-escaped into both attribute contexts.
func rpLogoutRedirect(w http.ResponseWriter, target string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	escaped := html.EscapeString(target)
	fmt.Fprintf(w, `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Signing out…</title>
<meta http-equiv="refresh" content="0; url=%s">
</head>
<body>
<p>Signing out of your identity provider…</p>
<p><a href="%s">Continue</a></p>
</body>
</html>
`, escaped, escaped) // #nosec G203 -- target is the server-discovered end_session_endpoint, HTML-escaped above and validated as absolute http(s) by the caller
}

// oidcPostLogoutURL builds the fully-qualified /login URL to hand the IdP as
// post_logout_redirect_uri. When externalURL is configured
// (server.external_url) it is used as the base, ignoring the client-controlled
// Host header — the same defense-in-depth as the OIDC callback URL: the IdP
// validates post_logout_redirect_uri against its allow-list, but the app
// should not derive the value from an untrusted header when a canonical base
// is known. Otherwise the URL is derived per-request from the resolved scheme
// (trusted-proxy aware) and r.Host.
func oidcPostLogoutURL(externalURL string, r *http.Request) string {
	if externalURL != "" {
		return externalURL + "/login"
	}
	scheme := "http"
	if middleware.IsHTTPS(r) {
		scheme = "https"
	}
	return fmt.Sprintf("%s://%s/login", scheme, r.Host)
}

// appendQuery adds a query parameter to a URL string, preserving any existing
// query. It does not validate the base URL; the caller is responsible for that.
func appendQuery(baseURL, key, value string) string {
	sep := "?"
	if strings.Contains(baseURL, "?") {
		sep = "&"
	}
	return baseURL + sep + url.QueryEscape(key) + "=" + url.QueryEscape(value)
}

// ProfilePage renders the authenticated user's profile (GET /profile).
func (h *Handler) ProfilePage(w http.ResponseWriter, r *http.Request) {
	user := middleware.GetUser(r)
	data := map[string]interface{}{
		"Title": "Profile - " + h.Cfg.Server.AppName,
		"User":  user,
	}
	h.render(w, r, "profile.html", data)
}
