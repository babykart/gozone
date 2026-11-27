package handlers

import (
	"net/http"
	"strings"
	"time"

	chimw "github.com/go-chi/chi/v5/middleware"
	"golang.org/x/crypto/bcrypt"

	"github.com/babykart/gozone/internal/constants"
	"github.com/babykart/gozone/internal/database"
	"github.com/babykart/gozone/internal/logger"
	"github.com/babykart/gozone/internal/middleware"
	"github.com/babykart/gozone/internal/validators"
)

// sessionTokenString returns the raw session JWT from the request: the
// session cookie when present, otherwise the Authorization: Bearer header —
// the same precedence the auth middleware uses. Empty when neither carries a
// token.
func sessionTokenString(r *http.Request) string {
	if c, err := r.Cookie(constants.SessionCookieName); err == nil && c.Value != "" {
		return c.Value
	}
	if h := r.Header.Get("Authorization"); strings.HasPrefix(h, "Bearer ") {
		return strings.TrimPrefix(h, "Bearer ")
	}
	return ""
}

// ChangePasswordPage renders the self-service password-change form
// (GET /change-password). Reached either voluntarily from the profile area or
// forcibly after a login where must_change_password was set (admin reset or
// password expiry).
func (h *Handler) ChangePasswordPage(w http.ResponseWriter, r *http.Request) {
	user := middleware.GetUser(r)
	data := map[string]interface{}{
		"Title": "Change Password - " + h.Cfg.Server.AppName,
		"User":  user,
		// MustChange is surfaced to the template so the forced-change page can
		// explain why the user is here (admin reset / expiry) vs. a voluntary
		// change.
		"MustChange": user != nil && user.MustChangePassword,
	}
	h.render(w, r, "change_password.html", data)
}

// ChangePassword handles a self-service password change (POST /change-password).
//
// It verifies the current password, validates the new one against the policy
// and history, writes the new hash, and clears must_change_password so the
// force-change gate reopens.
//
// The flow runs in two phases so the expensive bcrypt work never holds a
// database transaction: on SQLite's single-connection pool an open
// transaction serializes every other request behind it for the duration of
// the comparisons. Phase one runs on the plain DB handle — refetch the
// current hash (loadUser no longer selects password_hash, so it is not in
// the request context), verify the current password, refuse a new password
// identical to the current one, run the history reuse check, hash the new
// password. Phase two is a short transaction: a compare-and-swap write
// (SetUserPasswordIfMatch) keyed on the hash verified in phase one — a
// concurrent change matches zero rows and rolls the whole change back —
// plus the history record and the audit entry.
func (h *Handler) ChangePassword(w http.ResponseWriter, r *http.Request) {
	user := middleware.GetUser(r)
	if user == nil {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}

	// Capture the current session's identity before doing any work: the
	// re-issued token must keep it. The auth middleware accepts the session
	// cookie or an Authorization: Bearer token (in that order) — mirror that
	// selection here. ParseToken re-validates exp; a token that expired
	// mid-request falls back to the empty legacy identity rather than
	// failing the password change.
	provider, sessionID := "", ""
	if raw := sessionTokenString(r); raw != "" {
		if claims, err := middleware.ParseToken(raw, h.Cfg.Server.JWTKey); err == nil {
			provider = claims.AuthProvider
			// Legacy pre-sid tokens carry no SessionID; the session tracker
			// keys those by jti (claims.ID), so fall back to it to keep the
			// tracker row (idle/absolute budget) across the re-issue.
			sessionID = claims.SessionID
			if sessionID == "" {
				sessionID = claims.ID
			}
		}
	}

	currentPassword := r.FormValue("current_password")
	// Both fields verbatim (no TrimSpace): leading/trailing spaces can be
	// intentional, and the comparison at login uses the raw input. Trimming
	// would let "  x" and "x  " confirm-match while storing a password
	// different from the one typed.
	newPassword := r.FormValue("new_password")
	confirm := r.FormValue("confirm_password")

	// Validate the form first (cheap, no DB) so an invalid submission does
	// not needlessly open a transaction or run bcrypt.
	if newPassword == "" {
		h.renderError(w, r, "New password must not be empty")
		return
	}
	if newPassword != confirm {
		h.renderError(w, r, "New password and confirmation do not match")
		return
	}
	if err := validators.ValidatePassword(newPassword, h.Cfg.Password.Policy()); err != nil {
		h.renderError(w, r, err.Error())
		return
	}

	ctx := r.Context()

	// Automatic brute-force lockout on the current-password check, mirroring
	// Login: without it a stolen session could brute-force the current
	// password invisibly. Flag-gated on max_failed_attempts > 0 like the
	// login lockout (manual locks are enforced by the auth middleware for
	// web sessions). Every denial renders the SAME generic text as a wrong
	// password — no lock-state oracle on the authenticated page.
	clientIP := chimw.GetClientIP(r.Context())
	if clientIP == "" {
		clientIP = r.RemoteAddr
	}
	maxAttempts := h.Cfg.LoginLock.MaxFailedAttempts
	lockoutDuration := time.Duration(h.Cfg.LoginLock.LockoutDurationMinutes) * time.Minute
	if maxAttempts > 0 {
		locked, until, err := h.DB.UserLockStatus(ctx, user.ID)
		if err != nil {
			// Fail-closed (login parity): when the lockout status cannot be
			// determined, deny the change rather than risk bypassing an
			// active lockout. The attempt is NOT journaled or counted — a
			// system-side inability to check status is not an authentication
			// failure, and counting it could unfairly lock users out during
			// transient DB issues.
			logger.Error("failed to check lockout status; denying password change (fail-closed)", "user_id", user.ID, "error", err)
			h.renderError(w, r, "Current password is incorrect")
			return
		}
		if locked {
			// recordFailedAttempt on an already-locked account journals and
			// counts the failure, but the lockout window itself is fixed:
			// a lock in progress keeps its original expiry (parity with
			// Login — repeated failures cannot extend the lockout).
			logger.Warn("password change attempt on locked account", "user_id", user.ID, "locked_until", until)
			h.recordFailedAttempt(ctx, user.Username, user.ID, clientIP, maxAttempts, lockoutDuration)
			h.renderError(w, r, "Current password is incorrect")
			return
		}
	}

	// Phase one — no transaction held. Refetch the current hash from the
	// plain DB handle: loadUser no longer carries it in the request context,
	// and this read is the value the phase-two compare-and-swap keys on.
	var currentHash string
	if err := h.DB.QueryRowContext(ctx,
		"SELECT password_hash FROM users WHERE id = ?", user.ID,
	).Scan(&currentHash); err != nil {
		h.renderInternalError(w, r, "Failed to verify current password", err)
		return
	}
	// Verify the current password. This is meaningful for both flows: a user
	// whose password an admin reset knows the temp password (enter it as
	// "current"), and an expired-password user knows their old password.
	if err := bcrypt.CompareHashAndPassword([]byte(currentHash), []byte(currentPassword)); err != nil {
		// Journal, count and lock exactly like a failed login: a stolen
		// session must not brute-force the current password invisibly.
		h.recordFailedAttempt(ctx, user.Username, user.ID, clientIP, maxAttempts, lockoutDuration)
		h.renderError(w, r, "Current password is incorrect")
		return
	}

	// A "new" password identical to the current one must be refused
	// unconditionally, independent of password.history_size (which defaults
	// to 0, i.e. no reuse check at all). Otherwise a user whose password an
	// admin reset (must_change_password forced) — or whose password simply
	// expired — can "change" to the very password a third party already
	// knows, clearing the forced-change flag with no real rotation.
	if err := bcrypt.CompareHashAndPassword([]byte(currentHash), []byte(newPassword)); err == nil {
		h.renderError(w, r, "New password must be different from the current password")
		return
	}

	// History reuse check: the current password counts as used via the
	// explicit currentHash comparison inside PasswordMatchesAny. The hashes
	// are loaded and compared before the transaction opens — bcrypt
	// comparisons must never hold SQLite's single-connection pool.
	if h.Cfg.Password.HistorySize > 0 {
		historyHashes, err := h.DB.PasswordHistoryHashes(ctx, user.ID, h.Cfg.Password.HistorySize)
		if err != nil {
			h.renderInternalError(w, r, "Failed to check password history", err)
			return
		}
		if database.PasswordMatchesAny(newPassword, currentHash, historyHashes) {
			h.renderError(w, r, "Password was used recently; choose a different one")
			return
		}
	}

	hash, err := bcrypt.GenerateFromPassword([]byte(newPassword), h.Cfg.Auth.BcryptCost)
	if err != nil {
		h.renderError(w, r, passwordHashErrorMessage(err))
		return
	}

	// Phase two — short compare-and-swap transaction: only the write, the
	// history record and the audit entry run under the transaction.
	tx, err := h.DB.BeginTx(ctx, nil)
	if err != nil {
		h.renderInternalError(w, r, "Failed to begin transaction", err)
		return
	}
	defer tx.Rollback()

	// tokens_valid_after is written from the Go clock (UTC, truncated to
	// the second) instead of the SQL CURRENT_TIMESTAMP: the Auth middleware
	// compares it against the JWT iat claim, which is second-granularity. A
	// SQL-side value can carry sub-second precision (PostgreSQL TIMESTAMP
	// keeps microseconds) or a non-UTC session offset (MySQL/PostgreSQL),
	// either of which cuts off the token re-issued just below.
	tva := time.Now().UTC().Truncate(time.Second)
	swapped, err := tx.SetUserPasswordIfMatch(ctx, user.ID, currentHash, string(hash), 0, tva)
	if err != nil {
		h.renderInternalError(w, r, "Failed to update password", err)
		return
	}
	if !swapped {
		// The stored hash no longer equals the one verified in phase one:
		// another change landed in between. Nothing was written (the
		// deferred rollback releases the transaction); the user retries.
		h.renderError(w, r, "Your password was changed while you were editing this form. Try again.")
		return
	}

	if h.Cfg.Password.HistorySize > 0 {
		if err := tx.RecordPassword(ctx, user.ID, string(hash)); err != nil {
			h.renderInternalError(w, r, "Failed to record password history", err)
			return
		}
		if err := tx.PrunePasswordHistory(ctx, user.ID, h.Cfg.Password.HistorySize); err != nil {
			h.renderInternalError(w, r, "Failed to prune password history", err)
			return
		}
	}

	if err := logActivity(ctx, tx, activityEntry{UserID: user.ID, Action: "change_password", Details: "User changed their own password"}); err != nil {
		h.renderInternalError(w, r, "Failed to log activity", err)
		return
	}

	if err := tx.Commit(); err != nil {
		h.renderInternalError(w, r, "Failed to commit transaction", err)
		return
	}

	// Reset the failed-login counter on a successful change, mirroring the
	// login success path: a correct current password is proof of knowledge,
	// so a stale counter must not stay armed. Run after commit: the reset
	// uses the outer DB handle, so calling it while the write transaction is
	// open can block SQLite's single-connection pool. Best-effort: a reset
	// error must not fail the completed change.
	if maxAttempts > 0 {
		if err := h.DB.ResetFailedLogins(ctx, user.ID); err != nil {
			logger.Error("failed to reset failed-login counter", "user_id", user.ID, "error", err)
		}
	}

	// Re-issue the current session so the user stays logged in:
	// tokens_valid_after and credential_version were just bumped, which
	// invalidates every access token minted before this instant — including
	// the cookie this request arrived with, and any session on another
	// device / a stolen JWT. The re-issue preserves AuthProvider and
	// SessionID, so an SSO session keeps its RP-initiated logout routing
	// (provider slug, plus the server-side id_token lookup keyed by sid) and
	// the SessionTracker keeps the same idle/absolute budget (keyed by sid).
	// The legacy embedded IDTokenHint claim (sessions issued before the hint
	// moved server-side) is not carried over — those sessions degrade to
	// logout without an id_token_hint. The tokens_valid_after cutoff and
	// credential_version bump still invalidate every pre-change token; only
	// this session is re-authorized.
	user.CredentialVersion++
	duration := time.Duration(h.Cfg.Auth.SessionDurationHours) * time.Hour
	newToken, err := middleware.RefreshSessionToken(user, h.Cfg.Server.JWTKey, duration, provider, sessionID)
	if err != nil {
		h.renderInternalError(w, r, "Failed to issue session token", err)
		return
	}
	// #nosec G124 -- Secure flag set dynamically via isSecure(r)
	http.SetCookie(w, &http.Cookie{
		Name:     constants.SessionCookieName,
		Value:    newToken,
		Path:     "/",
		Expires:  time.Now().Add(duration),
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		Secure:   isSecure(r),
	})

	logger.Info("user changed their own password", "user_id", user.ID)
	http.Redirect(w, r, "/dashboard", http.StatusSeeOther)
}
