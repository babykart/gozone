package handlers

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/babykart/gozone/internal/constants"
	"github.com/babykart/gozone/internal/middleware"
	"github.com/babykart/gozone/internal/models"
	"github.com/babykart/gozone/internal/testutil"
)

func TestPasswordExpired(t *testing.T) {
	t.Parallel()
	now := time.Now()
	tests := []struct {
		name      string
		maxAge    int
		changedAt time.Time
		want      bool
	}{
		{"disabled", 0, now.Add(-100 * 24 * time.Hour), false},
		{"zero changedAt", 90, time.Time{}, false},
		{"recent", 90, now.Add(-10 * 24 * time.Hour), false},
		{"just under limit", 90, now.Add(-89 * 24 * time.Hour), false},
		{"just over limit", 90, now.Add(-91 * 24 * time.Hour), true},
		{"way beyond limit", 90, now.Add(-365 * 24 * time.Hour), true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := passwordExpired(tt.maxAge, tt.changedAt); got != tt.want {
				t.Errorf("passwordExpired(%d, %v) = %v, want %v", tt.maxAge, tt.changedAt, got, tt.want)
			}
		})
	}
}

func TestPasswordExpiryWarnDays(t *testing.T) {
	t.Parallel()
	now := time.Now()
	tests := []struct {
		name      string
		maxAge    int
		warn      int
		changedAt time.Time
		want      int
	}{
		{"disabled maxAge", 0, 15, now, 0},
		{"disabled warn", 90, 0, now, 0},
		{"outside window", 90, 15, now.Add(-10 * 24 * time.Hour), 0}, // remaining 80 > 15
		{"inside window", 90, 15, now.Add(-80 * 24 * time.Hour), 10}, // remaining 10
		{"already expired", 90, 15, now.Add(-95 * 24 * time.Hour), 0},
		{"just inside window", 90, 15, now.Add(-75 * 24 * time.Hour), 15},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := passwordExpiryWarnDays(tt.maxAge, tt.warn, tt.changedAt); got != tt.want {
				t.Errorf("passwordExpiryWarnDays(%d,%d,%v) = %d, want %d", tt.maxAge, tt.warn, tt.changedAt, got, tt.want)
			}
		})
	}
}

// TestChangePasswordPage renders the self-service form for a signed-in user,
// with and without the forced-change flag surfaced to the template.
func TestChangePasswordPage(t *testing.T) {
	t.Parallel()
	h := strictPolicyHandler(t)
	_ = seedAdminUser(t, h)
	uid := testutil.SeedTestUser(t, h.DB, "target", "Oldpass1!", "user", true)
	var hash string
	h.DB.QueryRow("SELECT password_hash FROM users WHERE id = ?", uid).Scan(&hash)

	newCtx := func() context.Context {
		return context.WithValue(context.Background(), middleware.UserContextKey,
			&models.User{ID: uid, Username: "target", Role: "user", PasswordHash: hash})
	}

	w := httptest.NewRecorder()
	h.ChangePasswordPage(w, httptest.NewRequest(http.MethodGet, "/change-password", nil).WithContext(newCtx()))
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), "Change Password") {
		t.Errorf("expected the change-password page, got: %s", w.Body.String())
	}

	// Forced-change variant: the flag is set, and the handler tolerates a
	// user without it equally (the page renders in both states).
	h.DB.Exec("UPDATE users SET must_change_password = 1 WHERE id = ?", uid)
	w2 := httptest.NewRecorder()
	user := &models.User{ID: uid, Username: "target", Role: "user", PasswordHash: hash, MustChangePassword: true}
	r2 := httptest.NewRequest(http.MethodGet, "/change-password", nil).WithContext(
		context.WithValue(context.Background(), middleware.UserContextKey, user))
	h.ChangePasswordPage(w2, r2)
	if w2.Code != http.StatusOK {
		t.Fatalf("expected 200 for the forced-change variant, got %d", w2.Code)
	}
}

// TestChangePassword_Success exercises the self-service change flow: a forced
// user (must_change=1) changes their password; the hash rotates, the policy is
// enforced, and must_change_password is cleared.
func TestChangePassword_Success(t *testing.T) {
	t.Parallel()
	h := strictPolicyHandler(t)
	_ = seedAdminUser(t, h)
	uid := testutil.SeedTestUser(t, h.DB, "target", "Oldpass1!", "user", true)
	h.DB.Exec("UPDATE users SET must_change_password = 1 WHERE id = ?", uid)

	// Seed the failed-login counter just below the lockout threshold —
	// the successful change below must reset it and leave no lockout behind,
	// exactly like a successful login does.
	h.Cfg.LoginLock.MaxFailedAttempts = 3
	if _, err := h.DB.Exec("UPDATE users SET failed_login_attempts = 2 WHERE id = ?", uid); err != nil {
		t.Fatalf("seed failed_login_attempts: %v", err)
	}

	var hash string
	h.DB.QueryRow("SELECT password_hash FROM users WHERE id = ?", uid).Scan(&hash)

	ctx := context.WithValue(context.Background(), middleware.UserContextKey,
		&models.User{ID: uid, Username: "target", Role: "user", PasswordHash: hash, MustChangePassword: true})

	body := "current_password=Oldpass1!&new_password=Newpass2!&confirm_password=Newpass2!"
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/change-password", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r = r.WithContext(ctx)
	h.ChangePassword(w, r)

	if w.Code != http.StatusSeeOther {
		t.Fatalf("expected redirect 303, got %d (body: %s)", w.Code, w.Body.String())
	}

	var newHash string
	var mustChange int
	h.DB.QueryRow("SELECT password_hash, must_change_password FROM users WHERE id = ?", uid).Scan(&newHash, &mustChange)
	if newHash == hash {
		t.Error("expected password hash to change after self-service change")
	}
	if mustChange != 0 {
		t.Errorf("expected must_change_password cleared (0), got %d", mustChange)
	}
	if err := bcrypt.CompareHashAndPassword([]byte(newHash), []byte("Newpass2!")); err != nil {
		t.Errorf("new hash should validate the new password: %v", err)
	}

	// The successful change must reset the seeded failed-login counter
	// and leave no automatic lockout behind (ResetFailedLogins after commit).
	var failedAttempts int
	if err := h.DB.QueryRow("SELECT failed_login_attempts FROM users WHERE id = ?", uid).Scan(&failedAttempts); err != nil {
		t.Fatalf("read failed_login_attempts: %v", err)
	}
	if failedAttempts != 0 {
		t.Errorf("expected failed_login_attempts reset to 0 after a successful change, got %d", failedAttempts)
	}
	locked, until, err := h.DB.UserLockStatus(context.Background(), uid)
	if err != nil {
		t.Fatalf("UserLockStatus: %v", err)
	}
	if locked || !until.IsZero() {
		t.Errorf("expected no lockout after a successful change, got locked=%v until=%v", locked, until)
	}
}

// TestChangePassword_SameAsCurrentRejected is the regression for the
// default-config gap: with password.history_size = 0 (the default, no reuse
// check at all) a "new" password identical to the current one used to be
// accepted. That defeats forced rotation: an admin reset (or an expiry)
// leaves must_change_password=1 with a password a third party already knows,
// and re-submitting it as the "new" password cleared the flag without any
// rotation. The unconditional same-as-current compare must refuse it.
func TestChangePassword_SameAsCurrentRejected(t *testing.T) {
	t.Parallel()
	h := strictPolicyHandler(t)
	_ = seedAdminUser(t, h)
	uid := testutil.SeedTestUser(t, h.DB, "target", "Oldpass1!", "user", true)
	h.DB.Exec("UPDATE users SET must_change_password = 1 WHERE id = ?", uid)

	var hash string
	var credentialVersion int
	h.DB.QueryRow("SELECT password_hash, credential_version FROM users WHERE id = ?", uid).Scan(&hash, &credentialVersion)

	ctx := context.WithValue(context.Background(), middleware.UserContextKey,
		&models.User{ID: uid, Username: "target", Role: "user", PasswordHash: hash, MustChangePassword: true})

	body := "current_password=Oldpass1!&new_password=Oldpass1!&confirm_password=Oldpass1!"
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/change-password", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r = r.WithContext(ctx)
	h.ChangePassword(w, r)

	if w.Code != http.StatusBadRequest {
		t.Errorf("new password identical to the current one must be rejected with 400, got %d (body: %s)", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), "New password must be different from the current password") {
		t.Errorf("expected the same-as-current error message in the body, got: %s", w.Body.String())
	}
	var unchangedHash string
	var mustChange int
	var newCredentialVersion int
	h.DB.QueryRow("SELECT password_hash, must_change_password, credential_version FROM users WHERE id = ?", uid).Scan(&unchangedHash, &mustChange, &newCredentialVersion)
	if unchangedHash != hash {
		t.Error("password hash should be unchanged after rejected same-as-current change")
	}
	if mustChange != 1 {
		t.Errorf("forced-change flag must remain set (must_change_password=1), got %d", mustChange)
	}
	if newCredentialVersion != credentialVersion {
		t.Errorf("credential_version must not be bumped on rejection: before=%d after=%d", credentialVersion, newCredentialVersion)
	}
}

// TestChangePassword_DifferentFromCurrentAcceptedWithHistoryDisabled pins
// that the unconditional same-as-current check does not over-reject when
// password.history_size is 0: a genuinely different, policy-passing password
// still rotates the hash and clears the forced-change flag.
func TestChangePassword_DifferentFromCurrentAcceptedWithHistoryDisabled(t *testing.T) {
	t.Parallel()
	h := strictPolicyHandler(t)
	_ = seedAdminUser(t, h)
	uid := testutil.SeedTestUser(t, h.DB, "target", "Oldpass1!", "user", true)
	h.DB.Exec("UPDATE users SET must_change_password = 1 WHERE id = ?", uid)

	var hash string
	h.DB.QueryRow("SELECT password_hash FROM users WHERE id = ?", uid).Scan(&hash)

	ctx := context.WithValue(context.Background(), middleware.UserContextKey,
		&models.User{ID: uid, Username: "target", Role: "user", PasswordHash: hash, MustChangePassword: true})

	body := "current_password=Oldpass1!&new_password=Newpass2!&confirm_password=Newpass2!"
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/change-password", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r = r.WithContext(ctx)
	h.ChangePassword(w, r)

	if w.Code != http.StatusSeeOther {
		t.Fatalf("expected redirect 303 for a different new password, got %d (body: %s)", w.Code, w.Body.String())
	}
	var newHash string
	var mustChange int
	h.DB.QueryRow("SELECT password_hash, must_change_password FROM users WHERE id = ?", uid).Scan(&newHash, &mustChange)
	if newHash == hash {
		t.Error("expected password hash to change after self-service change")
	}
	if err := bcrypt.CompareHashAndPassword([]byte(newHash), []byte("Newpass2!")); err != nil {
		t.Errorf("new hash should validate the new password: %v", err)
	}
	if mustChange != 0 {
		t.Errorf("expected must_change_password cleared (0), got %d", mustChange)
	}
}

// TestChangePassword_PasswordVerbatim pins that the new password and its
// confirmation are compared and stored verbatim: leading/trailing spaces can
// be intentional, and Login compares the raw input. TrimSpace here would let
// "  x" and "x  " confirm-match while storing a password different from the
// one typed.
func TestChangePassword_PasswordVerbatim(t *testing.T) {
	t.Parallel()
	h := strictPolicyHandler(t)
	_ = seedAdminUser(t, h)
	uid := testutil.SeedTestUser(t, h.DB, "target", "Oldpass1!", "user", true)
	var hash string
	h.DB.QueryRow("SELECT password_hash FROM users WHERE id = ?", uid).Scan(&hash)

	ctx := context.WithValue(context.Background(), middleware.UserContextKey,
		&models.User{ID: uid, Username: "target", Role: "user", PasswordHash: hash})

	// Leading/trailing spaces are URL-encoded so they survive the form
	// parsing verbatim; both fields carry the same spaced value.
	body := "current_password=Oldpass1!&new_password=%20%20Newpass2!%20%20&confirm_password=%20%20Newpass2!%20%20"
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/change-password", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r = r.WithContext(ctx)
	h.ChangePassword(w, r)

	if w.Code != http.StatusSeeOther {
		t.Fatalf("expected redirect 303, got %d (body: %s)", w.Code, w.Body.String())
	}

	var newHash string
	h.DB.QueryRow("SELECT password_hash FROM users WHERE id = ?", uid).Scan(&newHash)
	if err := bcrypt.CompareHashAndPassword([]byte(newHash), []byte("  Newpass2!  ")); err != nil {
		t.Errorf("stored hash must match the password VERBATIM (with spaces): %v", err)
	}
	if err := bcrypt.CompareHashAndPassword([]byte(newHash), []byte("Newpass2!")); err == nil {
		t.Error("the trimmed variant must NOT match the stored hash")
	}
}

// TestChangePassword_WrongCurrentRejected verifies the current-password check.
func TestChangePassword_WrongCurrentRejected(t *testing.T) {
	t.Parallel()
	h := strictPolicyHandler(t)
	_ = seedAdminUser(t, h)
	uid := testutil.SeedTestUser(t, h.DB, "target", "Oldpass1!", "user", true)
	var hash string
	h.DB.QueryRow("SELECT password_hash FROM users WHERE id = ?", uid).Scan(&hash)

	ctx := context.WithValue(context.Background(), middleware.UserContextKey,
		&models.User{ID: uid, Username: "target", Role: "user", PasswordHash: hash})

	body := "current_password=wrong&new_password=Newpass2!&confirm_password=Newpass2!"
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/change-password", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r = r.WithContext(ctx)
	h.ChangePassword(w, r)

	if w.Code == http.StatusSeeOther {
		t.Errorf("wrong current password should not be accepted (got redirect 303)")
	}
	if !strings.Contains(w.Body.String(), "Current password is incorrect") {
		t.Errorf("expected the wrong-current-password error message in the body, got: %s", w.Body.String())
	}
	var unchanged string
	h.DB.QueryRow("SELECT password_hash FROM users WHERE id = ?", uid).Scan(&unchanged)
	if unchanged != hash {
		t.Error("password hash should be unchanged after rejected change")
	}

	// The wrong-current attempt must be journaled in login_attempts
	// (success=false, keyed to this user) exactly like a failed login.
	var attempts int
	if err := h.DB.QueryRow("SELECT COUNT(*) FROM login_attempts WHERE username = ?", "target").Scan(&attempts); err != nil {
		t.Fatalf("count login_attempts: %v", err)
	}
	if attempts != 1 {
		t.Fatalf("expected exactly 1 journaled login_attempts row for the wrong-current attempt, got %d", attempts)
	}
	var gotUserID int64
	var gotSuccess int
	if err := h.DB.QueryRow(
		"SELECT user_id, success FROM login_attempts WHERE username = ?", "target",
	).Scan(&gotUserID, &gotSuccess); err != nil {
		t.Fatalf("read login_attempts row: %v", err)
	}
	if gotUserID != uid {
		t.Errorf("login_attempts.user_id = %d, want %d", gotUserID, uid)
	}
	if gotSuccess != 0 {
		t.Errorf("login_attempts.success = %d, want 0 (failed attempt)", gotSuccess)
	}
}

// TestChangePassword_ReuseRejected pins the history-reuse rejection of the
// self-service flow: with password.history_size > 0, a new password found in
// the user's history is refused with the reuse error and the stored hash is
// left untouched (the old password still verifies). It is a regression guard
// for the bcrypt-out-of-transaction restructure: the reuse
// decision must survive the move of the comparisons ahead of the short
// compare-and-swap write transaction.
func TestChangePassword_ReuseRejected(t *testing.T) {
	t.Parallel()
	h := strictPolicyHandler(t)
	h.Cfg.Password.HistorySize = 3
	_ = seedAdminUser(t, h)
	uid := testutil.SeedTestUser(t, h.DB, "target", "Oldpass1!", "user", true)

	// A previous password sits in the history, exactly as an earlier
	// rotation recorded it.
	prevHash, err := bcrypt.GenerateFromPassword([]byte("Reused1!x"), 4)
	if err != nil {
		t.Fatalf("hash: %v", err)
	}
	if _, err := h.DB.ExecContext(context.Background(),
		`INSERT INTO password_history (user_id, password_hash) VALUES (?, ?)`,
		uid, string(prevHash)); err != nil {
		t.Fatalf("seed password history: %v", err)
	}

	var hash string
	h.DB.QueryRow("SELECT password_hash FROM users WHERE id = ?", uid).Scan(&hash)

	ctx := context.WithValue(context.Background(), middleware.UserContextKey,
		&models.User{ID: uid, Username: "target", Role: "user", PasswordHash: hash})

	// "Reused1!x" passes the strict policy (length + all classes) and is NOT
	// the current password, so only the history check can reject it.
	body := "current_password=Oldpass1!&new_password=Reused1!x&confirm_password=Reused1!x"
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/change-password", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r = r.WithContext(ctx)
	h.ChangePassword(w, r)

	if w.Code != http.StatusBadRequest {
		t.Errorf("a reused password must be rejected with 400, got %d (body: %s)", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), "Password was used recently") {
		t.Errorf("expected the reuse error message in the body, got: %s", w.Body.String())
	}

	var unchanged string
	h.DB.QueryRow("SELECT password_hash FROM users WHERE id = ?", uid).Scan(&unchanged)
	if unchanged != hash {
		t.Error("password hash must be unchanged after a rejected reuse")
	}
	if err := bcrypt.CompareHashAndPassword([]byte(unchanged), []byte("Oldpass1!")); err != nil {
		t.Errorf("the old password must still verify after the rejected change: %v", err)
	}
}

// TestChangePassword_WorksWithoutHashInContext is a regression test:
// loadUser no longer selects password_hash, so the *models.User placed in
// the request context carries an empty PasswordHash. ChangePassword must
// refetch the hash inside its transaction rather than reading the context,
// otherwise every forced-change / self-service change would compare against
// an empty hash and reject every submission. This test seeds the user the
// same way production does (no hash in the context struct) and asserts the
// flow still succeeds.
func TestChangePassword_WorksWithoutHashInContext(t *testing.T) {
	t.Parallel()
	h := strictPolicyHandler(t)
	_ = seedAdminUser(t, h)
	uid := testutil.SeedTestUser(t, h.DB, "target2", "Oldpass1!", "user", true)
	h.DB.Exec("UPDATE users SET must_change_password = 1 WHERE id = ?", uid)

	var hash string
	h.DB.QueryRow("SELECT password_hash FROM users WHERE id = ?", uid).Scan(&hash)

	// Mirror what the Auth middleware now stores: user WITHOUT PasswordHash.
	ctx := context.WithValue(context.Background(), middleware.UserContextKey,
		&models.User{ID: uid, Username: "target2", Role: "user", MustChangePassword: true})

	body := "current_password=Oldpass1!&new_password=Newpass2!&confirm_password=Newpass2!"
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/change-password", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r = r.WithContext(ctx)
	h.ChangePassword(w, r)

	if w.Code != http.StatusSeeOther {
		t.Fatalf("expected redirect 303, got %d (body: %s)", w.Code, w.Body.String())
	}

	var newHash string
	var mustChange int
	h.DB.QueryRow("SELECT password_hash, must_change_password FROM users WHERE id = ?", uid).Scan(&newHash, &mustChange)
	if newHash == hash {
		t.Error("expected password hash to change even when context carried no hash")
	}
	if mustChange != 0 {
		t.Errorf("expected must_change_password cleared (0), got %d", mustChange)
	}
	if err := bcrypt.CompareHashAndPassword([]byte(newHash), []byte("Newpass2!")); err != nil {
		t.Errorf("new hash should validate the new password: %v", err)
	}
}

// TestLogin_MustChangePassword_RedirectsToChangePassword verifies the login
// flow redirects a forced-change user to /change-password instead of /dashboard.
func TestLogin_MustChangePassword_RedirectsToChangePassword(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)
	uid := testutil.SeedTestUser(t, h.DB, "alice", "Alicepass1!", "user", true)
	h.DB.Exec("UPDATE users SET must_change_password = 1 WHERE id = ?", uid)

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader("username=alice&password=Alicepass1!"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	h.Login(w, r)

	if w.Code != http.StatusSeeOther {
		t.Fatalf("expected redirect 303, got %d", w.Code)
	}
	if loc := w.Header().Get("Location"); !strings.HasSuffix(loc, "/change-password") {
		t.Errorf("expected redirect to /change-password, got %q", loc)
	}
}

// TestLogin_ExpiredPasswordForcesChange verifies that an expired password (per
// max_age_days) flips must_change_password on login and redirects to change.
func TestLogin_ExpiredPasswordForcesChange(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)
	h.Cfg.Password.MaxAgeDays = 90
	h.Cfg.Password.ExpiryWarnDays = 0
	uid := testutil.SeedTestUser(t, h.DB, "bob", "Bobpass1!", "user", true)
	// Backdate the password beyond the 90-day limit. The timestamp is
	// computed in Go (UTC, per the project convention) instead of SQLite's
	// datetime('now', …) so the update runs identically on every dialect.
	old := time.Now().Add(-100 * 24 * time.Hour).UTC()
	h.DB.Exec("UPDATE users SET password_changed_at = ?, must_change_password = 0 WHERE id = ?", old, uid)

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader("username=bob&password=Bobpass1!"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	h.Login(w, r)

	if w.Code != http.StatusSeeOther {
		t.Fatalf("expected redirect 303, got %d", w.Code)
	}
	if loc := w.Header().Get("Location"); !strings.HasSuffix(loc, "/change-password") {
		t.Errorf("expired password: expected redirect to /change-password, got %q", loc)
	}
	var mustChange int
	h.DB.QueryRow("SELECT must_change_password FROM users WHERE id = ?", uid).Scan(&mustChange)
	if mustChange != 1 {
		t.Errorf("expired password: expected must_change_password persisted as 1, got %d", mustChange)
	}
}

// TestCreateUser_SetsMustChangePassword verifies that an admin-created user is
// flagged must_change_password when the "force password change" option is on
// (admin-set initial password → rotate on first login).
func TestCreateUser_SetsMustChangePassword(t *testing.T) {
	t.Parallel()
	h := strictPolicyHandler(t)
	admin := seedAdminUser(t, h)
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, admin)

	body := "username=svc&email=svc@example.com&password=Abcdef1!&role=user&force_password_change=1"
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/users/create", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r = r.WithContext(ctx)
	h.CreateUser(w, r)

	if w.Code != http.StatusSeeOther {
		t.Fatalf("expected redirect 303, got %d", w.Code)
	}
	var mustChange int
	h.DB.QueryRow("SELECT must_change_password FROM users WHERE username='svc'").Scan(&mustChange)
	if mustChange != 1 {
		t.Errorf("admin-created user should have must_change_password=1, got %d", mustChange)
	}
}

// TestCreateUser_NoForcePasswordChange verifies that when the admin leaves the
// "force password change on first login" box unchecked, the new account is
// created without the must_change_password flag so it can log straight in.
func TestCreateUser_NoForcePasswordChange(t *testing.T) {
	t.Parallel()
	h := strictPolicyHandler(t)
	admin := seedAdminUser(t, h)
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, admin)

	// force_password_change omitted entirely (unchecked checkbox sends nothing).
	body := "username=svc&email=svc@example.com&password=Abcdef1!&role=user"
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/users/create", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r = r.WithContext(ctx)
	h.CreateUser(w, r)

	if w.Code != http.StatusSeeOther {
		t.Fatalf("expected redirect 303, got %d", w.Code)
	}
	var mustChange int
	h.DB.QueryRow("SELECT must_change_password FROM users WHERE username='svc'").Scan(&mustChange)
	if mustChange != 0 {
		t.Errorf("user created without force flag should have must_change_password=0, got %d", mustChange)
	}
}

// TestUpdateUser_SetsMustChangePassword verifies that an admin password reset
// flags the target user must_change_password.
// TestCreateUser_NormalizesCaseAndRejectsFoldedDuplicates verifies the write
// side of the case-insensitive uniqueness: usernames and emails are stored
// lowercase, and creating a case-variant of an existing account surfaces the
// friendly "already exists" error instead of a raw constraint violation.
func TestCreateUser_NormalizesCaseAndRejectsFoldedDuplicates(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)
	admin := seedAdminUser(t, h)
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, admin)

	create := func(body string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodPost, "/users/create", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		h.CreateUser(w, r.WithContext(ctx))
		return w
	}

	if w := create("username=MixedCase&email=Mixed@Example.com&password=Str0ng!pw&role=user"); w.Code != http.StatusSeeOther {
		t.Fatalf("expected 303 for the first create, got %d (%s)", w.Code, w.Body.String())
	}
	var username, email string
	h.DB.QueryRow("SELECT username, email FROM users WHERE username = 'mixedcase'").Scan(&username, &email)
	if username != "mixedcase" {
		t.Errorf("username stored as %q, want the lowercased form", username)
	}
	if email != "mixed@example.com" {
		t.Errorf("email stored as %q, want the lowercased form", email)
	}

	// A case-variant of either identity is a duplicate under the folded
	// uniqueness and must surface the friendly message.
	w := create("username=MIXEDCASE&email=other@example.com&password=Str0ng!pw&role=user")
	if w.Code == http.StatusSeeOther {
		t.Error("a case-variant username must be rejected as a duplicate")
	}
	if !strings.Contains(w.Body.String(), "already exists") {
		t.Errorf("expected the friendly duplicate message, got %s", w.Body.String())
	}
	w = create("username=newuser&email=Mixed@Example.com&password=Str0ng!pw&role=user")
	if w.Code == http.StatusSeeOther {
		t.Error("a case-variant email must be rejected as a duplicate")
	}
}

func TestUpdateUser_SetsMustChangePassword(t *testing.T) {
	t.Parallel()
	h := strictPolicyHandler(t)
	admin := seedAdminUser(t, h)
	h.DB.Exec(`INSERT INTO users (username, email, password_hash, role) VALUES ('user2', 'u2@e.com', 'oldhash', 'user')`)
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, admin)

	body := "email=u2@e.com&first_name=&last_name=&role=user&password=Str0ng!aa"
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/users/2/update", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetPathValue("user_id", "2")
	r = r.WithContext(ctx)
	h.UpdateUser(w, r)

	if w.Code != http.StatusSeeOther {
		t.Fatalf("expected redirect 303, got %d", w.Code)
	}
	var mustChange int
	h.DB.QueryRow("SELECT must_change_password FROM users WHERE id=2").Scan(&mustChange)
	if mustChange != 1 {
		t.Errorf("admin-reset user should have must_change_password=1, got %d", mustChange)
	}
}

// TestChangePassword_RevokesOtherSessions is the session-revocation regression
// for the self-service flow: changing the password bumps tokens_valid_after (so
// every other session is rejected by the Auth middleware) AND re-issues the
// current session token so the user stays logged in on this device.
func TestChangePassword_RevokesOtherSessions(t *testing.T) {
	t.Parallel()
	h := strictPolicyHandler(t)
	_ = seedAdminUser(t, h)
	uid := testutil.SeedTestUser(t, h.DB, "target3", "Oldpass1!", "user", true)
	h.DB.Exec("UPDATE users SET must_change_password = 1 WHERE id = ?", uid)

	var hash string
	h.DB.QueryRow("SELECT password_hash FROM users WHERE id = ?", uid).Scan(&hash)
	var tvaBefore time.Time
	h.DB.QueryRow("SELECT tokens_valid_after FROM users WHERE id = ?", uid).Scan(&tvaBefore)

	ctx := context.WithValue(context.Background(), middleware.UserContextKey,
		&models.User{ID: uid, Username: "target3", Role: "user", PasswordHash: hash, MustChangePassword: true})

	body := "current_password=Oldpass1!&new_password=Newpass2!&confirm_password=Newpass2!"
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/change-password", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r = r.WithContext(ctx)
	h.ChangePassword(w, r)

	if w.Code != http.StatusSeeOther {
		t.Fatalf("expected redirect 303, got %d (body: %s)", w.Code, w.Body.String())
	}

	// tokens_valid_after must move past the epoch default.
	var tvaAfter time.Time
	h.DB.QueryRow("SELECT tokens_valid_after FROM users WHERE id = ?", uid).Scan(&tvaAfter)
	if !tvaAfter.After(tvaBefore) {
		t.Error("expected tokens_valid_after to be bumped after self-service password change")
	}

	// A fresh session cookie must be issued so the user is not logged out on
	// the device that just changed the password.
	var sessionValue string
	for _, c := range w.Result().Cookies() {
		if c.Name == constants.SessionCookieName {
			sessionValue = c.Value
		}
	}
	if sessionValue == "" {
		t.Error("expected a fresh session cookie after password change; user must stay logged in")
	}
}

// TestChangePassword_ReissuedCookiePassesAuthCutoff guards the cutoff
// round-trip after a self-service password change: the re-issued session
// token must clear the Auth middleware's tokens_valid_after check. The
// cutoff is written from Go (UTC, truncated to the second) because JWT iat
// claims are second-granularity — a SQL-side CURRENT_TIMESTAMP with
// sub-second precision (PostgreSQL TIMESTAMP) or a non-UTC session offset
// (MySQL/PostgreSQL) would log the user out on the very next request.
// Beyond the in-memory SQLite run here, the dbmatrix jobs replay this
// against live MySQL and PostgreSQL servers.
func TestChangePassword_ReissuedCookiePassesAuthCutoff(t *testing.T) {
	t.Parallel()
	h := strictPolicyHandler(t)
	_ = seedAdminUser(t, h)
	uid := testutil.SeedTestUser(t, h.DB, "target4", "Oldpass1!", "user", true)
	h.DB.Exec("UPDATE users SET must_change_password = 1 WHERE id = ?", uid)

	var hash string
	h.DB.QueryRow("SELECT password_hash FROM users WHERE id = ?", uid).Scan(&hash)
	ctx := context.WithValue(context.Background(), middleware.UserContextKey,
		&models.User{ID: uid, Username: "target4", Role: "user", PasswordHash: hash, MustChangePassword: true})

	body := "current_password=Oldpass1!&new_password=Newpass2!&confirm_password=Newpass2!"
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/change-password", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r = r.WithContext(ctx)
	h.ChangePassword(w, r)

	if w.Code != http.StatusSeeOther {
		t.Fatalf("expected redirect 303, got %d (body: %s)", w.Code, w.Body.String())
	}

	var sessionValue string
	for _, c := range w.Result().Cookies() {
		if c.Name == constants.SessionCookieName {
			sessionValue = c.Value
		}
	}
	if sessionValue == "" {
		t.Fatal("expected a fresh session cookie after password change")
	}

	// The stored cutoff must be second-aligned: a JWT iat claim cannot
	// express anything finer, so any sub-second remainder would place the
	// cutoff after the re-issued token's iat and force a re-login.
	var tva time.Time
	if err := h.DB.QueryRow("SELECT tokens_valid_after FROM users WHERE id = ?", uid).Scan(&tva); err != nil {
		t.Fatalf("select tokens_valid_after: %v", err)
	}
	if tva.Nanosecond() != 0 {
		t.Errorf("tokens_valid_after = %v, want second-granularity (no sub-second remainder)", tva)
	}

	// The re-issued cookie must pass the Auth middleware instead of being
	// treated as a pre-rotation token.
	reached := false
	handler := middleware.Auth(h.DB, h.Cfg.Server.JWTKey, 0)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached = true
		w.WriteHeader(http.StatusOK)
	}))
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.AddCookie(&http.Cookie{Name: constants.SessionCookieName, Value: sessionValue})
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !reached {
		t.Fatalf("re-issued session must pass Auth after password change: status=%d reached=%v", rec.Code, reached)
	}
}

// TestUpdateUser_PasswordResetRevokesSessions is the session-revocation
// regression for the admin reset path: setting a new password bumps
// tokens_valid_after so the target must re-authenticate on every device.
func TestUpdateUser_PasswordResetRevokesSessions(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)
	admin := seedAdminUser(t, h)
	h.DB.Exec(`INSERT INTO users (username, email, password_hash, role, enabled) VALUES ('user2', 'u2@e.com', 'oldhash', 'user', 1)`)
	var tvaBefore time.Time
	h.DB.QueryRow("SELECT tokens_valid_after FROM users WHERE id=2").Scan(&tvaBefore)

	ctx := context.WithValue(context.Background(), middleware.UserContextKey, admin)
	body := "email=u2@e.com&first_name=&last_name=&role=user&password=newpass&enabled=1"
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/users/2/update", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetPathValue("user_id", "2")
	r = r.WithContext(ctx)
	h.UpdateUser(w, r)

	if w.Code != http.StatusSeeOther {
		t.Fatalf("expected redirect 303, got %d", w.Code)
	}
	var tvaAfter time.Time
	h.DB.QueryRow("SELECT tokens_valid_after FROM users WHERE id=2").Scan(&tvaAfter)
	if !tvaAfter.After(tvaBefore) {
		t.Error("expected tokens_valid_after to be bumped after admin password reset")
	}
}

// TestUpdateUser_DisableRevokesSessions is the session-revocation regression
// for the account disable path: disabling a user bumps tokens_valid_after so
// active sessions are cut immediately.
func TestUpdateUser_DisableRevokesSessions(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)
	admin := seedAdminUser(t, h)
	h.DB.Exec(`INSERT INTO users (username, email, password_hash, role, enabled) VALUES ('victim', 'victim@example.com', 'hash', 'user', 1)`)
	var tvaBefore time.Time
	h.DB.QueryRow("SELECT tokens_valid_after FROM users WHERE id=2").Scan(&tvaBefore)

	ctx := context.WithValue(context.Background(), middleware.UserContextKey, admin)
	// enabled omitted → requestedEnabled=false → disable transition.
	body := "email=victim@example.com&first_name=&last_name=&role=user"
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/users/2/update", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetPathValue("user_id", "2")
	r = r.WithContext(ctx)
	h.UpdateUser(w, r)

	if w.Code != http.StatusSeeOther {
		t.Fatalf("expected redirect 303, got %d", w.Code)
	}
	var tvaAfter time.Time
	h.DB.QueryRow("SELECT tokens_valid_after FROM users WHERE id=2").Scan(&tvaAfter)
	if !tvaAfter.After(tvaBefore) {
		t.Error("expected tokens_valid_after to be bumped when disabling a user")
	}
}

// TestUpdateUser_ProfileEditDoesNotRevokeSessions guards the inverse: a
// profile-only edit (no password change, account stays enabled) must NOT bump
// tokens_valid_after, so the user's legitimate sessions survive.
func TestUpdateUser_ProfileEditDoesNotRevokeSessions(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)
	admin := seedAdminUser(t, h)
	h.DB.Exec(`INSERT INTO users (username, email, password_hash, role, enabled) VALUES ('victim', 'victim@example.com', 'hash', 'user', 1)`)
	var tvaBefore time.Time
	h.DB.QueryRow("SELECT tokens_valid_after FROM users WHERE id=2").Scan(&tvaBefore)

	ctx := context.WithValue(context.Background(), middleware.UserContextKey, admin)
	body := "email=victim@example.com&first_name=New&last_name=Name&role=user&enabled=1"
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/users/2/update", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetPathValue("user_id", "2")
	r = r.WithContext(ctx)
	h.UpdateUser(w, r)

	if w.Code != http.StatusSeeOther {
		t.Fatalf("expected redirect 303, got %d", w.Code)
	}
	var tvaAfter time.Time
	h.DB.QueryRow("SELECT tokens_valid_after FROM users WHERE id=2").Scan(&tvaAfter)
	if !tvaAfter.Equal(tvaBefore) {
		t.Errorf("tokens_valid_after must not change on a profile-only edit: before=%v after=%v", tvaBefore, tvaAfter)
	}
}

// TestChangePassword_PreservesSessionIdentity is the SSO regression for the
// session re-issue at the end of ChangePassword: the handler must read the
// incoming session credentials BEFORE the transaction and re-issue with
// RefreshSessionToken preserving AuthProvider and SessionID. Re-issuing via
// GenerateToken instead resets the provider to "" and mints a fresh random
// SessionID — silently breaking SSO logout routing (server-side id_token_hint
// is keyed by sid) and the session tracker's idle/absolute budget for any
// session that just rotated its password.
func TestChangePassword_PreservesSessionIdentity(t *testing.T) {
	t.Parallel()
	h := strictPolicyHandler(t)
	h.Cfg.Server.JWTKey = []byte("test-jwt-signing-key-for-change-pw!")
	_ = seedAdminUser(t, h)
	uid := testutil.SeedTestUser(t, h.DB, "target", "Oldpass1!", "user", true)
	h.DB.Exec("UPDATE users SET must_change_password = 1 WHERE id = ?", uid)

	var hash string
	var credentialVersion int64
	h.DB.QueryRow("SELECT password_hash, credential_version FROM users WHERE id = ?", uid).Scan(&hash, &credentialVersion)

	// Incoming SSO session with a KNOWN provider and sid, exactly as the
	// OIDC callback would have issued it.
	incoming, err := middleware.RefreshSessionToken(
		&models.User{ID: uid, Username: "target", Role: "user", CredentialVersion: credentialVersion},
		h.Cfg.Server.JWTKey, time.Hour, "keycloak", "fixed-sid-123")
	if err != nil {
		t.Fatalf("mint incoming token: %v", err)
	}
	incomingClaims, err := middleware.ParseToken(incoming, h.Cfg.Server.JWTKey)
	if err != nil {
		t.Fatalf("parse incoming token: %v", err)
	}

	ctx := context.WithValue(context.Background(), middleware.UserContextKey,
		&models.User{ID: uid, Username: "target", Role: "user", PasswordHash: hash, MustChangePassword: true})

	body := "current_password=Oldpass1!&new_password=Newpass2!&confirm_password=Newpass2!"
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/change-password", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.AddCookie(&http.Cookie{Name: constants.SessionCookieName, Value: incoming})
	r = r.WithContext(ctx)
	h.ChangePassword(w, r)

	if w.Code != http.StatusSeeOther {
		t.Fatalf("expected redirect 303, got %d (body: %s)", w.Code, w.Body.String())
	}
	var newHash string
	var mustChange int
	h.DB.QueryRow("SELECT password_hash, must_change_password FROM users WHERE id = ?", uid).Scan(&newHash, &mustChange)
	if newHash == hash {
		t.Fatal("expected password hash to rotate; identity assertions below must run on the success path")
	}
	if err := bcrypt.CompareHashAndPassword([]byte(newHash), []byte("Newpass2!")); err != nil {
		t.Errorf("new hash should validate the new password: %v", err)
	}
	if mustChange != 0 {
		t.Errorf("expected must_change_password cleared (0), got %d", mustChange)
	}

	var sessionValue string
	for _, c := range w.Result().Cookies() {
		if c.Name == constants.SessionCookieName {
			sessionValue = c.Value
		}
	}
	if sessionValue == "" {
		t.Fatal("expected a fresh session cookie after password change")
	}
	newClaims, err := middleware.ParseToken(sessionValue, h.Cfg.Server.JWTKey)
	if err != nil {
		t.Fatalf("parse re-issued token: %v", err)
	}
	if newClaims.AuthProvider != "keycloak" {
		t.Errorf("re-issued token must preserve AuthProvider %q, got %q", "keycloak", newClaims.AuthProvider)
	}
	if newClaims.SessionID != "fixed-sid-123" {
		t.Errorf("re-issued token must preserve SessionID %q, got %q", "fixed-sid-123", newClaims.SessionID)
	}
	if newClaims.ID == "" || newClaims.ID == incomingClaims.ID {
		t.Errorf("re-issued token must carry a FRESH jti (old=%q, new=%q)", incomingClaims.ID, newClaims.ID)
	}
	if newClaims.CredentialVersion != credentialVersion+1 {
		t.Errorf("re-issued token CredentialVersion = %d, want bumped %d", newClaims.CredentialVersion, credentialVersion+1)
	}
}

// TestChangePassword_LegacyTokenKeepsJtiAsSessionID pins the tracker-continuity
// fallback: tokens minted before SessionID existed carry no sid, and the
// session tracker keys those legacy sessions by the jti. Re-issuing with an
// empty sid would orphan the tracker row, so the handler must fall back to the
// incoming token's jti (claims.ID) as the effective SessionID.
func TestChangePassword_LegacyTokenKeepsJtiAsSessionID(t *testing.T) {
	t.Parallel()
	h := strictPolicyHandler(t)
	h.Cfg.Server.JWTKey = []byte("test-jwt-signing-key-for-change-pw!")
	_ = seedAdminUser(t, h)
	uid := testutil.SeedTestUser(t, h.DB, "target", "Oldpass1!", "user", true)
	h.DB.Exec("UPDATE users SET must_change_password = 1 WHERE id = ?", uid)

	var hash string
	var credentialVersion int64
	h.DB.QueryRow("SELECT password_hash, credential_version FROM users WHERE id = ?", uid).Scan(&hash, &credentialVersion)

	// Legacy pre-sid token: provider "" and sid "".
	incoming, err := middleware.RefreshSessionToken(
		&models.User{ID: uid, Username: "target", Role: "user", CredentialVersion: credentialVersion},
		h.Cfg.Server.JWTKey, time.Hour, "", "")
	if err != nil {
		t.Fatalf("mint incoming token: %v", err)
	}
	incomingClaims, err := middleware.ParseToken(incoming, h.Cfg.Server.JWTKey)
	if err != nil {
		t.Fatalf("parse incoming token: %v", err)
	}
	if incomingClaims.SessionID != "" {
		t.Fatalf("fixture must be a legacy no-sid token, got sid %q", incomingClaims.SessionID)
	}
	if incomingClaims.ID == "" {
		t.Fatal("fixture token must carry a jti")
	}

	ctx := context.WithValue(context.Background(), middleware.UserContextKey,
		&models.User{ID: uid, Username: "target", Role: "user", PasswordHash: hash, MustChangePassword: true})

	body := "current_password=Oldpass1!&new_password=Newpass2!&confirm_password=Newpass2!"
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/change-password", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.AddCookie(&http.Cookie{Name: constants.SessionCookieName, Value: incoming})
	r = r.WithContext(ctx)
	h.ChangePassword(w, r)

	if w.Code != http.StatusSeeOther {
		t.Fatalf("expected redirect 303, got %d (body: %s)", w.Code, w.Body.String())
	}
	var newHash string
	h.DB.QueryRow("SELECT password_hash FROM users WHERE id = ?", uid).Scan(&newHash)
	if newHash == hash {
		t.Fatal("expected password hash to rotate; identity assertions below must run on the success path")
	}

	var sessionValue string
	for _, c := range w.Result().Cookies() {
		if c.Name == constants.SessionCookieName {
			sessionValue = c.Value
		}
	}
	if sessionValue == "" {
		t.Fatal("expected a fresh session cookie after password change")
	}
	newClaims, err := middleware.ParseToken(sessionValue, h.Cfg.Server.JWTKey)
	if err != nil {
		t.Fatalf("parse re-issued token: %v", err)
	}
	if newClaims.SessionID != incomingClaims.ID {
		t.Errorf("legacy token: re-issued SessionID = %q, want the incoming jti %q (tracker continuity fallback)", newClaims.SessionID, incomingClaims.ID)
	}
	if newClaims.AuthProvider != "" {
		t.Errorf("legacy token: re-issued AuthProvider = %q, want empty", newClaims.AuthProvider)
	}
}

// TestChangePassword_CookieTokenPreservesIdentity pins identity preservation
// across the post-change re-issue: the session token travels in the session
// cookie — the only place the auth middleware reads it — and ChangePassword
// must capture AuthProvider/SessionID from it so the re-issued token keeps
// the SSO logout routing and the tracker budget.
func TestChangePassword_CookieTokenPreservesIdentity(t *testing.T) {
	t.Parallel()
	h := strictPolicyHandler(t)
	h.Cfg.Server.JWTKey = []byte("test-jwt-signing-key-for-change-pw!")
	_ = seedAdminUser(t, h)
	uid := testutil.SeedTestUser(t, h.DB, "target", "Oldpass1!", "user", true)
	h.DB.Exec("UPDATE users SET must_change_password = 1 WHERE id = ?", uid)

	var hash string
	var credentialVersion int64
	h.DB.QueryRow("SELECT password_hash, credential_version FROM users WHERE id = ?", uid).Scan(&hash, &credentialVersion)

	incoming, err := middleware.RefreshSessionToken(
		&models.User{ID: uid, Username: "target", Role: "user", CredentialVersion: credentialVersion},
		h.Cfg.Server.JWTKey, time.Hour, "keycloak", "fixed-sid-123")
	if err != nil {
		t.Fatalf("mint incoming token: %v", err)
	}

	ctx := context.WithValue(context.Background(), middleware.UserContextKey,
		&models.User{ID: uid, Username: "target", Role: "user", PasswordHash: hash, MustChangePassword: true})

	body := "current_password=Oldpass1!&new_password=Newpass2!&confirm_password=Newpass2!"
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/change-password", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.AddCookie(&http.Cookie{Name: constants.SessionCookieName, Value: incoming})
	r = r.WithContext(ctx)
	h.ChangePassword(w, r)

	if w.Code != http.StatusSeeOther {
		t.Fatalf("expected redirect 303, got %d (body: %s)", w.Code, w.Body.String())
	}
	var newHash string
	h.DB.QueryRow("SELECT password_hash FROM users WHERE id = ?", uid).Scan(&newHash)
	if newHash == hash {
		t.Fatal("expected password hash to rotate; identity assertions below must run on the success path")
	}

	var sessionValue string
	for _, c := range w.Result().Cookies() {
		if c.Name == constants.SessionCookieName {
			sessionValue = c.Value
		}
	}
	if sessionValue == "" {
		t.Fatal("expected a fresh session cookie after password change")
	}
	newClaims, err := middleware.ParseToken(sessionValue, h.Cfg.Server.JWTKey)
	if err != nil {
		t.Fatalf("parse re-issued token: %v", err)
	}
	if newClaims.AuthProvider != "keycloak" {
		t.Errorf("cookie session: re-issued token must preserve AuthProvider %q, got %q", "keycloak", newClaims.AuthProvider)
	}
	if newClaims.SessionID != "fixed-sid-123" {
		t.Errorf("cookie session: re-issued token must preserve SessionID %q, got %q", "fixed-sid-123", newClaims.SessionID)
	}
}

// TestChangePassword_HeaderOnlyTokenNotConsulted pins the cookie-only
// selection at the handler level: a session JWT sent only in the
// Authorization header (no cookie) is NOT read, so no identity is captured
// and the re-issued token carries the empty legacy identity (provider "",
// sid ""). Behind the auth middleware this request shape never reaches the
// handler — header-only requests are redirected to /login — so the password
// change still succeeds here; only the identity capture is skipped.
func TestChangePassword_HeaderOnlyTokenNotConsulted(t *testing.T) {
	t.Parallel()
	h := strictPolicyHandler(t)
	h.Cfg.Server.JWTKey = []byte("test-jwt-signing-key-for-change-pw!")
	_ = seedAdminUser(t, h)
	uid := testutil.SeedTestUser(t, h.DB, "target", "Oldpass1!", "user", true)
	h.DB.Exec("UPDATE users SET must_change_password = 1 WHERE id = ?", uid)

	var hash string
	var credentialVersion int64
	h.DB.QueryRow("SELECT password_hash, credential_version FROM users WHERE id = ?", uid).Scan(&hash, &credentialVersion)

	incoming, err := middleware.RefreshSessionToken(
		&models.User{ID: uid, Username: "target", Role: "user", CredentialVersion: credentialVersion},
		h.Cfg.Server.JWTKey, time.Hour, "keycloak", "fixed-sid-123")
	if err != nil {
		t.Fatalf("mint incoming token: %v", err)
	}

	ctx := context.WithValue(context.Background(), middleware.UserContextKey,
		&models.User{ID: uid, Username: "target", Role: "user", PasswordHash: hash, MustChangePassword: true})

	body := "current_password=Oldpass1!&new_password=Newpass2!&confirm_password=Newpass2!"
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/change-password", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Authorization", "Bearer "+incoming)
	r = r.WithContext(ctx)
	h.ChangePassword(w, r)

	if w.Code != http.StatusSeeOther {
		t.Fatalf("expected redirect 303, got %d (body: %s)", w.Code, w.Body.String())
	}
	var newHash string
	h.DB.QueryRow("SELECT password_hash FROM users WHERE id = ?", uid).Scan(&newHash)
	if newHash == hash {
		t.Fatal("expected password hash to rotate; identity assertions below must run on the success path")
	}

	var sessionValue string
	for _, c := range w.Result().Cookies() {
		if c.Name == constants.SessionCookieName {
			sessionValue = c.Value
		}
	}
	if sessionValue == "" {
		t.Fatal("expected a fresh session cookie after password change")
	}
	newClaims, err := middleware.ParseToken(sessionValue, h.Cfg.Server.JWTKey)
	if err != nil {
		t.Fatalf("parse re-issued token: %v", err)
	}
	if newClaims.AuthProvider != "" {
		t.Errorf("header-only request: re-issued AuthProvider = %q, want empty (header token must not be consulted)", newClaims.AuthProvider)
	}
	if newClaims.SessionID != "" {
		t.Errorf("header-only request: re-issued SessionID = %q, want empty (header token must not be consulted)", newClaims.SessionID)
	}
}

// submitChangePassword posts the self-service change-password form as the
// given user and returns the recorder. Passwords are URL-encoded so special
// characters survive the form parsing verbatim.
func submitChangePassword(h *Handler, user *models.User, current, newPassword string) *httptest.ResponseRecorder {
	body := "current_password=" + url.QueryEscape(current) +
		"&new_password=" + url.QueryEscape(newPassword) +
		"&confirm_password=" + url.QueryEscape(newPassword)
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/change-password", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r = r.WithContext(context.WithValue(context.Background(), middleware.UserContextKey, user))
	h.ChangePassword(w, r)
	return w
}

// failedLoginAttempts reads the user's automatic-lockout counter.
func failedLoginAttempts(t *testing.T, h *Handler, userID int64) int {
	t.Helper()
	var n int
	if err := h.DB.QueryRow("SELECT failed_login_attempts FROM users WHERE id = ?", userID).Scan(&n); err != nil {
		t.Fatalf("read failed_login_attempts: %v", err)
	}
	return n
}

// countLoginAttempts counts the login_attempts journal rows for a username.
func countLoginAttempts(t *testing.T, h *Handler, username string) int {
	t.Helper()
	var n int
	if err := h.DB.QueryRow("SELECT COUNT(*) FROM login_attempts WHERE username = ?", username).Scan(&n); err != nil {
		t.Fatalf("count login_attempts: %v", err)
	}
	return n
}

// TestChangePassword_FailedAttemptsLockAccount is the lockout flow regression
// for the self-service change form: wrong-current-password submissions feed
// the same automatic lockout as failed logins. After max_failed_attempts
// wrong submissions the account locks; while locked even the CORRECT current
// password is denied with a response byte-identical to an ordinary
// wrong-current response (the pre-check fires before the password is
// verified, so a correct guess must not rotate the hash); a failure on an
// already-locked account leaves the window unchanged (fixed window); once
// the lock expires the correct current password succeeds.
func TestChangePassword_FailedAttemptsLockAccount(t *testing.T) {
	t.Parallel()
	h := strictPolicyHandler(t)
	_ = seedAdminUser(t, h) // the target is NOT the last enabled admin
	uid := testutil.SeedTestUser(t, h.DB, "target", "Oldpass1!", "user", true)
	h.Cfg.LoginLock.MaxFailedAttempts = 3
	h.Cfg.LoginLock.LockoutDurationMinutes = 15

	var hash string
	if err := h.DB.QueryRow("SELECT password_hash FROM users WHERE id = ?", uid).Scan(&hash); err != nil {
		t.Fatalf("read hash: %v", err)
	}
	user := &models.User{ID: uid, Username: "target", Role: "user", PasswordHash: hash}

	// Drive the account to the lockout threshold with wrong current
	// passwords; every response keeps the ordinary wrong-current shape.
	var lastWrong *httptest.ResponseRecorder
	for i := 0; i < 3; i++ {
		lastWrong = submitChangePassword(h, user, "wrong", "Newpass2!")
		if lastWrong.Code != http.StatusBadRequest {
			t.Fatalf("wrong attempt %d: expected 400, got %d (body: %s)", i+1, lastWrong.Code, lastWrong.Body.String())
		}
	}
	wrongBody := lastWrong.Body.String()

	// The threshold failure must have locked the account.
	locked, _, err := h.DB.UserLockStatus(context.Background(), uid)
	if err != nil {
		t.Fatalf("UserLockStatus: %v", err)
	}
	if !locked {
		t.Errorf("expected account locked after 3 failed attempts (failed_login_attempts=%d)", failedLoginAttempts(t, h, uid))
	}

	// While locked, the CORRECT current password must be denied with a
	// response byte-identical to the wrong-current one, and the stored hash
	// must be untouched (the denial happens before the password verify).
	wLocked := submitChangePassword(h, user, "Oldpass1!", "Newpass2!")
	if wLocked.Code != http.StatusBadRequest {
		t.Errorf("correct current password while locked must be denied with 400, got %d (body: %s)", wLocked.Code, wLocked.Body.String())
	}
	if wLocked.Body.String() != wrongBody {
		t.Errorf("locked-denial body must be byte-identical to the wrong-current body:\nlocked: %q\nwrong:  %q", wLocked.Body.String(), wrongBody)
	}
	var unchanged string
	if err := h.DB.QueryRow("SELECT password_hash FROM users WHERE id = ?", uid).Scan(&unchanged); err != nil {
		t.Fatalf("read hash after locked denial: %v", err)
	}
	if unchanged != hash {
		t.Error("password hash must be unchanged when the change is denied by the lockout pre-check")
	}

	// Fixed window: a failure on an already-locked account must leave the
	// window unchanged — locked_until keeps its original expiry instead of
	// being re-armed to the full lockout duration. Seed a short remaining
	// lock so an extension would be observable (dialect-safe at second
	// granularity), then submit one more wrong current password.
	shortUntil := time.Now().UTC().Add(time.Minute)
	if _, err := h.DB.Exec("UPDATE users SET locked_until = ? WHERE id = ?", shortUntil, uid); err != nil {
		t.Fatalf("seed short lock: %v", err)
	}
	submitChangePassword(h, user, "wrong", "Newpass2!")
	_, newUntil, err := h.DB.UserLockStatus(context.Background(), uid)
	if err != nil {
		t.Fatalf("UserLockStatus after locked failure: %v", err)
	}
	if diff := newUntil.Sub(shortUntil); diff < -2*time.Second || diff > 2*time.Second {
		t.Errorf("locked_until moved while a lock was in progress: seeded %v, got %v", shortUntil, newUntil)
	}

	// Once the lock expires, the correct current password succeeds again.
	if _, err := h.DB.Exec("UPDATE users SET locked_until = ? WHERE id = ?", time.Now().UTC().Add(-time.Minute), uid); err != nil {
		t.Fatalf("expire lock: %v", err)
	}
	wOK := submitChangePassword(h, user, "Oldpass1!", "Newpass2!")
	if wOK.Code != http.StatusSeeOther {
		t.Fatalf("expected the correct current password to succeed once the lock expired, got %d (body: %s)", wOK.Code, wOK.Body.String())
	}
	var newHash string
	if err := h.DB.QueryRow("SELECT password_hash FROM users WHERE id = ?", uid).Scan(&newHash); err != nil {
		t.Fatalf("read rotated hash: %v", err)
	}
	if err := bcrypt.CompareHashAndPassword([]byte(newHash), []byte("Newpass2!")); err != nil {
		t.Errorf("new hash should validate the new password after the lock expired: %v", err)
	}
}

// TestChangePassword_LockStatusErrorFailsClosed mirrors the login fail-closed
// contract (TestLogin_LockoutCheckErrorFailsClosed): when the lockout status
// cannot be read from the DB, the change must be DENIED even with the
// correct current password — otherwise a DB error would bypass the lockout
// for an account that is actually locked. The response is byte-identical to
// an ordinary wrong-current response, and the attempt is neither journaled
// nor counted (a system-side inability to check status is not an
// authentication failure).
func TestChangePassword_LockStatusErrorFailsClosed(t *testing.T) {
	t.Parallel()
	h := strictPolicyHandler(t)
	_ = seedAdminUser(t, h)
	uid := testutil.SeedTestUser(t, h.DB, "target", "Oldpass1!", "user", true)
	h.Cfg.LoginLock.MaxFailedAttempts = 3

	var hash string
	if err := h.DB.QueryRow("SELECT password_hash FROM users WHERE id = ?", uid).Scan(&hash); err != nil {
		t.Fatalf("read hash: %v", err)
	}
	user := &models.User{ID: uid, Username: "target", Role: "user", PasswordHash: hash}

	// Reference response: one ordinary wrong-current denial on THIS handler
	// before the column drop — byte-identical stub templates, config
	// defaults and BackURL fallback, and it seeds the journal/counter
	// baseline (1 row, 1 counted failure) the fail-closed assertions build on.
	refW := submitChangePassword(h, user, "wrong", "Newpass2!")
	if refW.Code != http.StatusBadRequest {
		t.Fatalf("reference wrong-current: expected 400, got %d (body: %s)", refW.Code, refW.Body.String())
	}
	if n := countLoginAttempts(t, h, "target"); n != 1 {
		t.Fatalf("baseline journal: expected 1 row after the reference denial, got %d", n)
	}
	if n := failedLoginAttempts(t, h, uid); n != 1 {
		t.Fatalf("baseline counter: expected 1 after the reference denial, got %d", n)
	}

	// Break UserLockStatus (SELECT locked_until ...) while leaving the
	// phase-one password_hash read working, so the handler reaches the
	// lockout pre-check and sees a DB error there.
	if _, err := h.DB.Exec(`ALTER TABLE users DROP COLUMN locked_until`); err != nil {
		t.Fatalf("drop locked_until column: %v (SQLite too old for DROP COLUMN?)", err)
	}

	w := submitChangePassword(h, user, "Oldpass1!", "Newpass2!")
	if w.Code != http.StatusBadRequest {
		t.Errorf("fail-closed: correct current password must be denied with 400 when the lockout status is unreadable, got %d (body: %s)", w.Code, w.Body.String())
	}
	if w.Body.String() != refW.Body.String() {
		t.Errorf("fail-closed body must be byte-identical to the wrong-current body:\nfail-closed: %q\nwrong:       %q", w.Body.String(), refW.Body.String())
	}
	if n := countLoginAttempts(t, h, "target"); n != 1 {
		t.Errorf("fail-closed must NOT journal an attempt row, got %d", n)
	}
	if n := failedLoginAttempts(t, h, uid); n != 1 {
		t.Errorf("fail-closed must NOT increment failed_login_attempts, got %d", n)
	}
}

// TestChangePassword_LastEnabledAdminNeverLocked mirrors
// TestLogin_LastAdmin_NotLocked through the self-service path: failed
// attempts against the SOLE enabled admin must count (up to one below the
// threshold, so the next failure still counts) but must never set
// locked_until — otherwise password spraying at the change form could lock
// every admin out of the instance.
func TestChangePassword_LastEnabledAdminNeverLocked(t *testing.T) {
	t.Parallel()
	h := strictPolicyHandler(t)
	// No seedAdminUser: the target IS the sole enabled admin.
	uid := testutil.SeedTestUser(t, h.DB, "soleadmin", "Oldpass1!", "admin", true)
	h.Cfg.LoginLock.MaxFailedAttempts = 2
	h.Cfg.LoginLock.LockoutDurationMinutes = 15

	var hash string
	if err := h.DB.QueryRow("SELECT password_hash FROM users WHERE id = ?", uid).Scan(&hash); err != nil {
		t.Fatalf("read hash: %v", err)
	}
	user := &models.User{ID: uid, Username: "soleadmin", Role: "admin", PasswordHash: hash}

	// More than the threshold: every wrong submission is still refused with
	// the ordinary wrong-current response.
	for i := 0; i < 3; i++ {
		w := submitChangePassword(h, user, "wrong", "Newpass2!")
		if w.Code != http.StatusBadRequest {
			t.Fatalf("wrong attempt %d: expected 400, got %d (body: %s)", i+1, w.Code, w.Body.String())
		}
	}

	locked, _, err := h.DB.UserLockStatus(context.Background(), uid)
	if err != nil {
		t.Fatalf("UserLockStatus: %v", err)
	}
	if locked {
		t.Error("sole enabled admin must NOT be locked by failed change-password attempts")
	}
	// The exemption path COUNTS without locking: the counter must have moved
	// (the attempts were processed, not ignored) yet stay below the
	// threshold (the lock the threshold triggered was refused).
	if n := failedLoginAttempts(t, h, uid); n <= 0 || n >= h.Cfg.LoginLock.MaxFailedAttempts {
		t.Errorf("expected 0 < failed_login_attempts < %d after the last-admin exemption, got %d", h.Cfg.LoginLock.MaxFailedAttempts, n)
	}
}

// TestChangePassword_LockoutDisabledJournalsOnly pins the flag-off
// behaviour: with login_lock.max_failed_attempts = 0 the automatic lockout
// is off — wrong-current submissions are still journaled in login_attempts
// (forensics), but nothing is counted and no lockout is ever applied.
func TestChangePassword_LockoutDisabledJournalsOnly(t *testing.T) {
	t.Parallel()
	h := strictPolicyHandler(t)
	_ = seedAdminUser(t, h)
	uid := testutil.SeedTestUser(t, h.DB, "target", "Oldpass1!", "user", true)
	h.Cfg.LoginLock.MaxFailedAttempts = 0

	var hash string
	if err := h.DB.QueryRow("SELECT password_hash FROM users WHERE id = ?", uid).Scan(&hash); err != nil {
		t.Fatalf("read hash: %v", err)
	}
	user := &models.User{ID: uid, Username: "target", Role: "user", PasswordHash: hash}

	for i := 0; i < 2; i++ {
		w := submitChangePassword(h, user, "wrong", "Newpass2!")
		if w.Code != http.StatusBadRequest {
			t.Fatalf("wrong attempt %d: expected 400, got %d (body: %s)", i+1, w.Code, w.Body.String())
		}
	}

	if n := countLoginAttempts(t, h, "target"); n != 2 {
		t.Errorf("expected 2 journaled login_attempts rows with the lockout disabled, got %d", n)
	}
	if n := failedLoginAttempts(t, h, uid); n != 0 {
		t.Errorf("failed_login_attempts must stay 0 with the lockout disabled, got %d", n)
	}
	locked, _, err := h.DB.UserLockStatus(context.Background(), uid)
	if err != nil {
		t.Fatalf("UserLockStatus: %v", err)
	}
	if locked {
		t.Error("account must never lock with login_lock.max_failed_attempts = 0")
	}
}
