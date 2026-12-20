package handlers

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/crypto/bcrypt"

	"github.com/babykart/gozone/internal/constants"
	"github.com/babykart/gozone/internal/middleware"
	"github.com/babykart/gozone/internal/models"
	"github.com/babykart/gozone/internal/oidc"
)

func TestLoginPage(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/login", nil)
	h.LoginPage(w, r)

	if w.Code != http.StatusOK {
		t.Errorf("expected 200, got %d", w.Code)
	}
}

func TestLoginPage_WithError(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/login?error=invalid_credentials", nil)
	h.LoginPage(w, r)

	if w.Code != http.StatusOK {
		t.Errorf("expected 200, got %d", w.Code)
	}
}

func TestLogin_Success(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)

	hash, _ := bcrypt.GenerateFromPassword([]byte("testpass"), 4)
	h.DB.Exec(
		`INSERT INTO users (username, email, password_hash, role) VALUES (?, ?, ?, ?)`,
		"testuser", "test@example.com", string(hash), "user",
	)

	body := "username=testuser&password=testpass"
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	h.Login(w, r)

	if w.Code != http.StatusSeeOther {
		t.Errorf("expected redirect 303, got %d", w.Code)
	}

	// Should have a session cookie
	cookies := w.Result().Cookies()
	found := false
	for _, c := range cookies {
		if c.Name == constants.SessionCookieName {
			found = true
			break
		}
	}
	if !found {
		t.Error("expected gozone_session cookie")
	}

	// Activity log should exist
	var count int
	h.DB.QueryRow("SELECT COUNT(*) FROM activity_logs WHERE action='login'").Scan(&count)
	if count != 1 {
		t.Errorf("expected 1 login activity log, got %d", count)
	}
}

// seedLoginUser inserts a user with a known bcrypt password.
func seedLoginUser(t *testing.T, h *Handler, username string) {
	t.Helper()
	hash, err := bcrypt.GenerateFromPassword([]byte("testpass"), 4)
	if err != nil {
		t.Fatalf("bcrypt: %v", err)
	}
	if _, err := h.DB.Exec(
		`INSERT INTO users (username, email, password_hash, role) VALUES (?, ?, ?, ?)`,
		username, username+"@example.com", string(hash), "user",
	); err != nil {
		t.Fatalf("insert user: %v", err)
	}
}

// postLogin drives the Login handler with a form body and returns the recorder.
func postLogin(h *Handler, body string) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	h.Login(w, r)
	return w
}

// hasSessionCookie reports whether the recorder set the gozone_session cookie.
func hasSessionCookie(rec *httptest.ResponseRecorder) bool {
	for _, c := range rec.Result().Cookies() {
		if c.Name == constants.SessionCookieName {
			return true
		}
	}
	return false
}

// TestLogin_LocalLoginDisabledRefused pins that allow_local_login=false gates
// the endpoint, not just the page: with SSO live, POST /login must refuse
// VALID local credentials before any lookup, compare or attempt record —
// otherwise local passwords offer a path around the IdP (and its MFA).
func TestLogin_LocalLoginDisabledRefused(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)
	h.OIDC = &fakeSSOService{providers: []*oidc.ProviderInstance{
		{Name: "gitea", DisplayName: "Gitea", Icon: "gitea"},
	}}
	h.Cfg.OIDC.AllowLocalLogin = false
	seedLoginUser(t, h, "testuser")

	w := postLogin(h, "username=testuser&password=testpass")

	if w.Code != http.StatusSeeOther {
		t.Fatalf("expected 303, got %d", w.Code)
	}
	if loc := w.Header().Get("Location"); loc != "/login?error=local_login_disabled" {
		t.Errorf("expected /login?error=local_login_disabled, got %q", loc)
	}
	if hasSessionCookie(w) {
		t.Error("no session cookie must be issued when local login is disabled")
	}
	var count int
	h.DB.QueryRow("SELECT COUNT(*) FROM activity_logs WHERE action='login'").Scan(&count)
	if count != 0 {
		t.Errorf("refused request must not log a login, got %d", count)
	}
	var attempts int
	h.DB.QueryRow("SELECT COUNT(*) FROM login_attempts").Scan(&attempts)
	if attempts != 0 {
		t.Errorf("refused request must not record a login attempt (no lockout budget consumed), got %d", attempts)
	}
}

// TestLogin_LocalLoginStillWorksWithSSOAllowed: with SSO live and
// allow_local_login=true (default), local credentials keep working.
func TestLogin_LocalLoginStillWorksWithSSOAllowed(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)
	h.OIDC = &fakeSSOService{providers: []*oidc.ProviderInstance{
		{Name: "gitea", DisplayName: "Gitea", Icon: "gitea"},
	}}
	seedLoginUser(t, h, "testuser")

	w := postLogin(h, "username=testuser&password=testpass")

	if w.Code != http.StatusSeeOther {
		t.Fatalf("expected 303, got %d", w.Code)
	}
	if !hasSessionCookie(w) {
		t.Error("expected gozone_session cookie")
	}
}

// TestLogin_AllowLocalLoginFalseWithoutSSO: the flag is inert when SSO is not
// enabled — local login is then the only authentication path and must keep
// working, whatever the YAML says.
func TestLogin_AllowLocalLoginFalseWithoutSSO(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)
	h.OIDC = nil
	h.Cfg.OIDC.AllowLocalLogin = false
	seedLoginUser(t, h, "testuser")

	w := postLogin(h, "username=testuser&password=testpass")

	if w.Code != http.StatusSeeOther {
		t.Fatalf("expected 303, got %d", w.Code)
	}
	if !hasSessionCookie(w) {
		t.Error("expected gozone_session cookie — local login must stay the only path when SSO is off")
	}
}

// TestLogin_CaseInsensitiveAndTrimmedUsername guards the login normalisation:
// the DB lookup must be case-insensitive (username_lc = ?) and the input must
// be trimmed, matching the per-username rate limiter's normalisation
// (cmd/server.go loginUsernameKey). A user who registered as "TestUser" must be
// able to log in as "testuser", "TESTUSER", or " TestUser ". Without the
// case-insensitive lookup, Postgres (case-sensitive =) would resolve these to
// different rows / no row while the rate limiter treats them as one bucket.
func TestLogin_CaseInsensitiveAndTrimmedUsername(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)

	hash, _ := bcrypt.GenerateFromPassword([]byte("testpass"), 4)
	h.DB.Exec(
		`INSERT INTO users (username, email, password_hash, role) VALUES (?, ?, ?, ?)`,
		"TestUser", "test@example.com", string(hash), "user",
	)

	for _, raw := range []string{"testuser", "TESTUSER", " TestUser "} {
		body := url.Values{"username": {raw}, "password": {"testpass"}}.Encode()
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		h.Login(w, r)

		if w.Code != http.StatusSeeOther {
			t.Errorf("username=%q: expected 303 redirect, got %d", raw, w.Code)
		}
		var found bool
		for _, c := range w.Result().Cookies() {
			if c.Name == constants.SessionCookieName {
				found = true
			}
		}
		if !found {
			t.Errorf("username=%q: expected gozone_session cookie", raw)
		}
	}
}

func TestLogin_InvalidCredentials(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader("username=admin&password=wrong"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	h.Login(w, r)

	if w.Code != http.StatusSeeOther {
		t.Errorf("expected redirect 303, got %d", w.Code)
	}
}

func TestLogin_FailedAttemptsRecorded(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)

	hash, _ := bcrypt.GenerateFromPassword([]byte("goodpass"), 4)
	uid := insertReturnID(t, h.DB,
		`INSERT INTO users (username, email, password_hash, role) VALUES (?, ?, ?, ?)`,
		"victim", "victim@example.com", string(hash), "user",
	)

	for i := 0; i < 3; i++ {
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader("username=victim&password=wrong"))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		h.Login(w, r)
	}

	var count int
	if err := h.DB.QueryRow("SELECT COUNT(*) FROM login_attempts WHERE username = ? AND success = 0", "victim").Scan(&count); err != nil {
		t.Fatalf("count: %v", err)
	}
	if count != 3 {
		t.Errorf("expected 3 failed login_attempts, got %d", count)
	}

	var failed int
	if err := h.DB.QueryRow("SELECT failed_login_attempts FROM users WHERE id = ?", uid).Scan(&failed); err != nil {
		t.Fatalf("counter: %v", err)
	}
	if failed != 3 {
		t.Errorf("expected failed_login_attempts=3, got %d", failed)
	}
}

// TestLogin_CredentialRotatedDuringBcryptDenied est la régression de la
// rotation concurrente: une requête lit le hash, un administrateur réinitialise
// le mot de passe (ou verrouille le compte) pendant le bcrypt, la comparaison
// obsolète réussit — sans re-contrôle, un JWT valide serait émis après la
// rotation. Le re-lecture de credential_version après bcrypt doit refuser
// l'émission.
func TestLogin_CredentialRotatedDuringBcryptDenied(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)

	// The compare window is set by the HASH's bcrypt cost (not the config):
	// seed at cost 12 so the rotation below lands while bcrypt runs.
	hash, _ := bcrypt.GenerateFromPassword([]byte("goodpass"), 12)
	uid := insertReturnID(t, h.DB,
		`INSERT INTO users (username, email, password_hash, role) VALUES (?, ?, ?, ?)`,
		"midlogin", "mid@example.com", string(hash), "user",
	)

	// Pre-build the package-level dummy hash (global sync.Once) so its
	// generation cost cannot delay the login goroutine's initial read past
	// the rotation below.
	ensureDummyHash(h.Cfg.Auth.BcryptCost)

	done := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader("username=midlogin&password=goodpass"))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		h.Login(w, r)
		done <- w
	}()

	// The rotation lands while the bcrypt compare is running: the version
	// bump and the iat cutoff move together, exactly as every real rotation
	// path does it. (Cost-12 bcrypt takes a few hundred milliseconds, so a
	// 100 ms sleep is comfortably inside the window.)
	time.Sleep(100 * time.Millisecond)
	if _, err := h.DB.ExecContext(context.Background(),
		"UPDATE users SET credential_version = credential_version + 1, tokens_valid_after = ? WHERE id = ?",
		time.Now().UTC().Add(time.Hour).Truncate(time.Second), uid); err != nil {
		t.Fatalf("rotation: %v", err)
	}

	w := <-done
	if loc := w.Header().Get("Location"); strings.Contains(loc, "/dashboard") {
		t.Errorf("a token must not be issued for credentials rotated during login, redirected to %q", loc)
	}
}

func TestLogin_LocksAccountAfterThreshold(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)

	hash, _ := bcrypt.GenerateFromPassword([]byte("goodpass"), 4)
	uid := insertReturnID(t, h.DB,
		`INSERT INTO users (username, email, password_hash, role) VALUES (?, ?, ?, ?)`,
		"victim", "victim@example.com", string(hash), "user",
	)

	// Default threshold is 10 — push 10 failures, then verify the next attempt
	// (even with the correct password) is rejected with the lockout error.
	for i := 0; i < 10; i++ {
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader("username=victim&password=wrong"))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		h.Login(w, r)
	}

	locked, until, err := h.DB.UserLockStatus(context.Background(), uid)
	if err != nil {
		t.Fatalf("UserLockStatus: %v", err)
	}
	if !locked {
		t.Fatal("expected user to be locked after 10 failed attempts")
	}
	if !until.After(time.Now()) {
		t.Errorf("expected locked_until in the future, got %v", until)
	}

	// Even the correct password must be rejected while locked. The user-facing
	// redirect target must match the wrong-password / unknown-user path
	// (account enumeration defence).
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader("username=victim&password=goodpass"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	h.Login(w, r)

	loc := w.Header().Get("Location")
	if !strings.Contains(loc, invalidCredentialsError) {
		t.Errorf("locked-account redirect must use the generic %q error code, got %q", invalidCredentialsError, loc)
	}
	if strings.Contains(loc, "account_locked") {
		t.Errorf("locked-account response must not leak the lockout state, got %q", loc)
	}
}

func TestLogin_SuccessfulLoginResetsCounter(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)

	hash, _ := bcrypt.GenerateFromPassword([]byte("goodpass"), 4)
	uid := insertReturnID(t, h.DB,
		`INSERT INTO users (username, email, password_hash, role) VALUES (?, ?, ?, ?)`,
		"victim", "victim@example.com", string(hash), "user",
	)

	for i := 0; i < 5; i++ {
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader("username=victim&password=wrong"))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		h.Login(w, r)
	}

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader("username=victim&password=goodpass"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	h.Login(w, r)

	if w.Code != http.StatusSeeOther {
		t.Fatalf("expected redirect 303 after successful login, got %d", w.Code)
	}

	var failed int
	if err := h.DB.QueryRow("SELECT failed_login_attempts FROM users WHERE id = ?", uid).Scan(&failed); err != nil {
		t.Fatalf("counter: %v", err)
	}
	if failed != 0 {
		t.Errorf("expected counter reset to 0, got %d", failed)
	}
}

func TestLogin_UnknownUsername_RecordsAttempt(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)

	for i := 0; i < 3; i++ {
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader("username=ghost&password=anything"))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		h.Login(w, r)
	}

	var count int
	if err := h.DB.QueryRow("SELECT COUNT(*) FROM login_attempts WHERE username = 'ghost'").Scan(&count); err != nil {
		t.Fatalf("count: %v", err)
	}
	if count != 3 {
		t.Errorf("expected 3 login_attempts for unknown username, got %d", count)
	}
}

func TestLogin_DisabledLockoutWhenZeroThreshold(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)
	h.Cfg.LoginLock.MaxFailedAttempts = 0

	hash, _ := bcrypt.GenerateFromPassword([]byte("goodpass"), 4)
	uid := insertReturnID(t, h.DB,
		`INSERT INTO users (username, email, password_hash, role) VALUES (?, ?, ?, ?)`,
		"victim", "victim@example.com", string(hash), "user",
	)

	// 100 failures — with threshold 0 the counter must not move and the
	// account must not lock.
	for i := 0; i < 100; i++ {
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader("username=victim&password=wrong"))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		h.Login(w, r)
	}

	locked, _, err := h.DB.UserLockStatus(context.Background(), uid)
	if err != nil {
		t.Fatalf("UserLockStatus: %v", err)
	}
	if locked {
		t.Error("expected no lockout when max_failed_attempts is 0")
	}

	var failed int
	if err := h.DB.QueryRow("SELECT failed_login_attempts FROM users WHERE id = ?", uid).Scan(&failed); err != nil {
		t.Fatalf("counter: %v", err)
	}
	if failed != 0 {
		t.Errorf("expected counter to stay at 0, got %d", failed)
	}
}

func TestLogout(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)

	hash, _ := bcrypt.GenerateFromPassword([]byte("pass"), 4)
	h.DB.Exec(
		`INSERT INTO users (username, email, password_hash, role) VALUES (?, ?, ?, ?)`,
		"testuser", "test@example.com", string(hash), "user",
	)

	user := &models.User{ID: 1, Username: "testuser", Role: "user"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	token, err := middleware.GenerateToken(user, h.Cfg.Server.JWTKey, time.Hour)
	if err != nil {
		t.Fatalf("generate token: %v", err)
	}

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/logout", nil)
	r = r.WithContext(ctx)
	r.AddCookie(&http.Cookie{Name: constants.SessionCookieName, Value: token})
	h.Logout(w, r)

	if w.Code != http.StatusSeeOther {
		t.Errorf("expected redirect 303, got %d", w.Code)
	}

	// Cookie should be cleared
	cookies := w.Result().Cookies()
	for _, c := range cookies {
		if c.Name == constants.SessionCookieName && c.Value != "" {
			t.Error("expected empty session cookie")
		}
	}

	// Activity log should exist
	var count int
	h.DB.QueryRow("SELECT COUNT(*) FROM activity_logs WHERE action='logout'").Scan(&count)
	if count != 1 {
		t.Errorf("expected 1 logout activity log, got %d", count)
	}

	// Token should be revoked
	claims, err := middleware.ParseToken(token, h.Cfg.Server.JWTKey)
	if err != nil {
		t.Fatalf("parse token: %v", err)
	}
	revoked, err := h.DB.IsTokenRevoked(context.Background(), claims.ID)
	if err != nil {
		t.Fatalf("check revocation: %v", err)
	}
	if !revoked {
		t.Error("expected token to be revoked after logout")
	}
}

// TestLogout_RevokesSessionTombstone extends the logout contract from a
// single-jti revocation to the whole logical session: logging out must delete
// the sessions row AND record a "sid:" tombstone so a second, never-
// individually-revoked token carrying the same SessionID (e.g. minted during
// the transparent-refresh grace window) cannot resurrect the session via a
// cold tracker load, while tokens belonging to other sessions stay valid.
func TestLogout_RevokesSessionTombstone(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)
	ctx := context.Background()

	hash, _ := bcrypt.GenerateFromPassword([]byte("pass"), 4)
	uid := insertReturnID(t, h.DB,
		`INSERT INTO users (username, email, password_hash, role) VALUES (?, ?, ?, ?)`,
		"sessionuser", "session@example.com", string(hash), "user",
	)
	user := &models.User{ID: uid, Username: "sessionuser", Role: "user"}

	const sid = "sid-logout-target"
	const otherSID = "sid-logout-other"
	now := time.Now().UTC()
	if err := h.DB.SessionInsert(ctx, sid, now, now, now.Add(time.Hour)); err != nil {
		t.Fatalf("seed session row: %v", err)
	}

	token, err := middleware.RefreshSessionToken(user, h.Cfg.Server.JWTKey, time.Hour, "", sid)
	if err != nil {
		t.Fatalf("generate token: %v", err)
	}
	otherToken, err := middleware.RefreshSessionToken(user, h.Cfg.Server.JWTKey, time.Hour, "", otherSID)
	if err != nil {
		t.Fatalf("generate other-session token: %v", err)
	}

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/logout", nil)
	r = r.WithContext(context.WithValue(ctx, middleware.UserContextKey, user))
	r.AddCookie(&http.Cookie{Name: constants.SessionCookieName, Value: token})
	h.Logout(w, r)

	if w.Code != http.StatusSeeOther {
		t.Fatalf("expected redirect 303 from logout, got %d", w.Code)
	}

	// (a) The persisted session row is deleted and the session tombstone is set.
	if _, found, err := h.DB.SessionGet(ctx, sid); err != nil || found {
		t.Errorf("sessions row for %q must be deleted on logout (found=%v, err=%v)", sid, found, err)
	}
	sessionRevoked, err := h.DB.IsTokenRevoked(ctx, "sid:"+sid)
	if err != nil {
		t.Fatalf("check session tombstone: %v", err)
	}
	if !sessionRevoked {
		t.Errorf("expected session tombstone %q to be revoked after logout", "sid:"+sid)
	}

	// (a2) The tombstone outlives the longest circulating token by the skew
	// margin: default config is 24h session duration, so the tombstone's
	// expires_at must be strictly beyond now+24h (the +1h margin in action,
	// covering a refresh completing after the logout or a clock-ahead replica).
	var tombstoneExpiry time.Time
	if err := h.DB.QueryRowContext(ctx,
		`SELECT expires_at FROM revoked_tokens WHERE jti = ?`, "sid:"+sid,
	).Scan(&tombstoneExpiry); err != nil {
		t.Fatalf("read tombstone expiry: %v", err)
	}
	if minExpiry := time.Now().UTC().Add(24 * time.Hour); !tombstoneExpiry.After(minExpiry) {
		t.Errorf("tombstone expires_at = %v, want strictly after %v (session bound + skew margin)",
			tombstoneExpiry, minExpiry)
	}

	// (b) A second token minted for the SAME SessionID has a fresh, unrevoked
	// jti. Against a cold SessionTracker (whose loadOrSeed would otherwise
	// re-seed the deleted session from the fresh iat), it must be denied.
	tracker := middleware.NewSessionTracker(h.DB, middleware.SessionPolicy{
		Idle:      time.Hour,
		Absolute:  8 * time.Hour,
		AccessTTL: time.Hour,
	})
	defer tracker.Close()
	authed := middleware.AuthWithPolicy(h.DB, h.Cfg.Server.JWTKey, tracker, time.Hour, 0)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	replayToken, err := middleware.RefreshSessionToken(user, h.Cfg.Server.JWTKey, time.Hour, "", sid)
	if err != nil {
		t.Fatalf("generate replay token: %v", err)
	}
	replayRec := httptest.NewRecorder()
	replayReq := httptest.NewRequest(http.MethodGet, "/dashboard", nil)
	replayReq.AddCookie(&http.Cookie{Name: constants.SessionCookieName, Value: replayToken})
	authed.ServeHTTP(replayRec, replayReq)
	if replayRec.Code != http.StatusSeeOther || replayRec.Header().Get("Location") != "/login" {
		t.Errorf("same-session token replay after logout: got status %d (location %q), want 303 to /login",
			replayRec.Code, replayRec.Header().Get("Location"))
	}

	// (c) A token from a DIFFERENT session of the same user still works.
	otherRec := httptest.NewRecorder()
	otherReq := httptest.NewRequest(http.MethodGet, "/dashboard", nil)
	otherReq.AddCookie(&http.Cookie{Name: constants.SessionCookieName, Value: otherToken})
	authed.ServeHTTP(otherRec, otherReq)
	if otherRec.Code != http.StatusOK {
		t.Errorf("different session must survive logout: got status %d, want 200", otherRec.Code)
	}
}

func TestProfilePage(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)

	user := &models.User{ID: 1, Username: "testuser", Role: "user", Email: "test@example.com"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/profile", nil)
	r = r.WithContext(ctx)
	h.ProfilePage(w, r)

	if w.Code != http.StatusOK {
		t.Errorf("expected 200, got %d", w.Code)
	}
}

// TestLogin_LastAdmin_NotLocked verifies that an attacker that
// fails to log in as the SOLE enabled admin must not be able to lock them
// out. The counter is incremented up to maxAttempts-1 (so the next failure
// still counts) but locked_until stays NULL.
func TestLogin_LastAdmin_NotLocked(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)
	hash, _ := bcrypt.GenerateFromPassword([]byte("goodpass"), 4)
	uid := insertReturnID(t, h.DB,
		`INSERT INTO users (username, email, password_hash, role) VALUES (?, ?, ?, ?)`,
		"soleadmin", "sole@admin.local", string(hash), "admin",
	)

	// Trigger the threshold (10 by default) — each call with a wrong password
	// calls recordFailedAttempt. We do 12 to make sure the counter caps at 9.
	for i := 0; i < 12; i++ {
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader("username=soleadmin&password=wrong"))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		h.Login(w, r)
	}

	locked, _, err := h.DB.UserLockStatus(context.Background(), uid)
	if err != nil {
		t.Fatalf("UserLockStatus: %v", err)
	}
	if locked {
		t.Error("sole admin must NOT be locked by failed-login attempts")
	}

	var count int
	if err := h.DB.QueryRow("SELECT failed_login_attempts FROM users WHERE id = ?", uid).Scan(&count); err != nil {
		t.Fatalf("counter: %v", err)
	}
	if count >= 10 {
		t.Errorf("counter should stay below threshold after last-admin exemption, got %d", count)
	}
}

// TestLogin_NonAdmin_StillLocked verifies the exemption only applies to
// the last enabled admin. A non-last-admin must still get locked normally
// once the threshold is reached.
func TestLogin_NonAdmin_StillLocked(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)
	hash, _ := bcrypt.GenerateFromPassword([]byte("goodpass"), 4)
	// Two admins so neither is "last" + a user to be locked.
	for _, u := range []struct {
		name, role string
	}{
		{"admin1", "admin"},
		{"admin2", "admin"},
		{"victim", "user"},
	} {
		h.DB.Exec(
			`INSERT INTO users (username, email, password_hash, role) VALUES (?, ?, ?, ?)`,
			u.name, u.name+"@test.local", string(hash), u.role,
		)
	}

	// 12 wrong attempts against victim.
	for i := 0; i < 12; i++ {
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader("username=victim&password=wrong"))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		h.Login(w, r)
	}

	var victimID int64
	if err := h.DB.QueryRow("SELECT id FROM users WHERE username = 'victim'").Scan(&victimID); err != nil {
		t.Fatalf("find victim: %v", err)
	}
	locked, _, err := h.DB.UserLockStatus(context.Background(), victimID)
	if err != nil {
		t.Fatalf("UserLockStatus: %v", err)
	}
	if !locked {
		t.Error("non-admin user must be locked after threshold even when admins exist")
	}
}

// TestLogin_TwoAdmins_LastAdminLocked verifies that when two admins exist
// and one of them is targeted, the last-admin exemption does NOT trigger —
// the targeted admin can still be locked because there is another admin
// available.
func TestLogin_TwoAdmins_TargetedAdminLocked(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)
	hash, _ := bcrypt.GenerateFromPassword([]byte("goodpass"), 4)
	for _, name := range []string{"admin1", "admin2"} {
		h.DB.Exec(
			`INSERT INTO users (username, email, password_hash, role) VALUES (?, ?, ?, ?)`,
			name, name+"@admin.local", string(hash), "admin",
		)
	}

	for i := 0; i < 12; i++ {
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader("username=admin1&password=wrong"))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		h.Login(w, r)
	}

	var adminID int64
	if err := h.DB.QueryRow("SELECT id FROM users WHERE username = 'admin1'").Scan(&adminID); err != nil {
		t.Fatalf("find admin1: %v", err)
	}
	locked, _, err := h.DB.UserLockStatus(context.Background(), adminID)
	if err != nil {
		t.Fatalf("UserLockStatus: %v", err)
	}
	if !locked {
		t.Error("admin1 should be locked when admin2 still exists — there is no last-admin exemption for it")
	}
}

// TestLogin_ErrorMessage_NoEnumeration verifies that the
// user-facing redirect target is identical whether the username is
// unknown, the password is wrong, or the account is locked. An attacker
// who triggers a lockout on a guessed username must not be able to
// distinguish the locked-account response from the wrong-password response.
func TestLogin_ErrorMessage_NoEnumeration(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)

	hash, _ := bcrypt.GenerateFromPassword([]byte("goodpass"), 4)
	uid := insertReturnID(t, h.DB,
		`INSERT INTO users (username, email, password_hash, role) VALUES (?, ?, ?, ?)`,
		"victim", "victim@example.com", string(hash), "user",
	)

	// Drive the existing user over the lockout threshold (10 by default).
	for i := 0; i < 11; i++ {
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader("username=victim&password=wrong"))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		h.Login(w, r)
	}

	// Confirm the account is locked before sampling the responses — otherwise
	// the "locked" branch would silently fall back to the wrong-password path.
	locked, _, err := h.DB.UserLockStatus(context.Background(), uid)
	if err != nil {
		t.Fatalf("UserLockStatus: %v", err)
	}
	if !locked {
		t.Fatalf("precondition: account must be locked for this test to be meaningful")
	}

	cases := []struct {
		name     string
		username string
		password string
	}{
		{"unknown_user", "ghost", "anything"},
		{"wrong_password", "victim", "wrong"},
		{"locked_account", "victim", "goodpass"},
	}

	var redirectLocs []string
	for _, tc := range cases {
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader("username="+tc.username+"&password="+tc.password))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		h.Login(w, r)
		redirectLocs = append(redirectLocs, w.Header().Get("Location"))
	}

	for i, tc := range cases {
		if !strings.Contains(redirectLocs[i], "error="+invalidCredentialsError) {
			t.Errorf("%s: redirect must use the generic %q error code, got %q",
				tc.name, invalidCredentialsError, redirectLocs[i])
		}
		if strings.Contains(redirectLocs[i], "account_locked") {
			t.Errorf("%s: response must not leak the lockout state, got %q", tc.name, redirectLocs[i])
		}
	}

	// All three redirect targets must be byte-for-byte identical. This is
	// the strongest guarantee that no enumeration vector remains.
	for i := 1; i < len(redirectLocs); i++ {
		if redirectLocs[i] != redirectLocs[0] {
			t.Errorf("redirect mismatch: %s case=%q vs base %q",
				cases[i].name, redirectLocs[i], redirectLocs[0])
		}
	}

	// The loginErrorBanner lookup is the second half of the defence: even
	// if the query code accidentally regressed, the banner mapping must
	// collapse every authentication failure to the same message.
	banner := loginErrorBanner(invalidCredentialsError)
	if banner == "" {
		t.Fatalf("missing banner for %q", invalidCredentialsError)
	}
}

// TestLogin_LockedAccountPerformsBcrypt guards the M-SEC1 fix: the locked-
// account branch must perform a dummy bcrypt compare so its response time
// matches the wrong-password / unknown-user paths. Before the fix the locked
// branch returned in ~0 ms, creating a timing oracle that let an attacker
// distinguish a locked-but-valid account from an unknown username.
//
// With the default bcrypt cost (12) the dummy compare takes ~250 ms; we assert
// a conservative lower bound well above the sub-millisecond no-bcrypt path.
func TestLogin_LockedAccountPerformsBcrypt(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)

	hash, _ := bcrypt.GenerateFromPassword([]byte("goodpass"), h.Cfg.Auth.BcryptCost)
	uid := insertReturnID(t, h.DB,
		`INSERT INTO users (username, email, password_hash, role) VALUES (?, ?, ?, ?)`,
		"victim", "victim@example.com", string(hash), "user",
	)

	// Lock the account directly instead of grinding 11 failed attempts.
	if _, err := h.DB.Exec(
		`UPDATE users SET locked_until = ? WHERE id = ?`,
		time.Now().Add(15*time.Minute).UTC(), uid,
	); err != nil {
		t.Fatalf("failed to lock account: %v", err)
	}

	locked, _, err := h.DB.UserLockStatus(context.Background(), uid)
	if err != nil {
		t.Fatalf("UserLockStatus: %v", err)
	}
	if !locked {
		t.Fatal("precondition: account must be locked")
	}

	// The locked-account login must take long enough that bcrypt clearly ran.
	// bcrypt cost 12 ≈ 250 ms; a 15 ms floor is safely above the <1 ms no-op
	// redirect and safely below real bcrypt even on a loaded CI runner.
	const minBcryptElapsed = 15 * time.Millisecond
	body := "username=victim&password=whatever"
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	start := time.Now()
	h.Login(w, r)
	elapsed := time.Since(start)

	if !strings.Contains(w.Header().Get("Location"), "error="+invalidCredentialsError) {
		t.Errorf("locked account must redirect to generic error, got %q", w.Header().Get("Location"))
	}
	if elapsed < minBcryptElapsed {
		t.Errorf("locked-account login took %v, expected ≥ %v (bcrypt work missing — timing oracle regression, M-SEC1)",
			elapsed, minBcryptElapsed)
	}
}

// TestLogin_LockedAccountKeepsLockExpiry pins the fixed-window lockout: a
// failure on an already-locked account must NOT push locked_until forward.
// The attempt stays journaled and counted, but the window is fixed —
// permanent-lockout DoS by repeated failures is impossible, and once the
// window expires the next failure starts a fresh lock.
func TestLogin_LockedAccountKeepsLockExpiry(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)

	hash, _ := bcrypt.GenerateFromPassword([]byte("goodpass"), 4)
	uid := insertReturnID(t, h.DB,
		`INSERT INTO users (username, email, password_hash, role) VALUES (?, ?, ?, ?)`,
		"victim", "victim@example.com", string(hash), "user",
	)

	// Lock the account with a SHORT window (1 minute) so an extension would
	// be detectable. failed_login_attempts is already at the threshold.
	shortUntil := time.Now().Add(1 * time.Minute).UTC()
	if _, err := h.DB.Exec(
		`UPDATE users SET locked_until = ?, failed_login_attempts = ? WHERE id = ?`,
		shortUntil, h.Cfg.LoginLock.MaxFailedAttempts, uid,
	); err != nil {
		t.Fatalf("failed to lock account: %v", err)
	}

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader("username=victim&password=wrong"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	h.Login(w, r)

	if !strings.Contains(w.Header().Get("Location"), "error="+invalidCredentialsError) {
		t.Fatalf("locked account must redirect to generic error, got %q", w.Header().Get("Location"))
	}

	// The lockout must NOT have been extended: locked_until stays at the
	// seeded short window (~1 minute out) instead of being re-armed to the
	// full lockout duration. A 2-second tolerance absorbs storage
	// round-tripping at second granularity.
	_, newUntil, err := h.DB.UserLockStatus(context.Background(), uid)
	if err != nil {
		t.Fatalf("UserLockStatus: %v", err)
	}
	if diff := newUntil.Sub(shortUntil); diff < -2*time.Second || diff > 2*time.Second {
		t.Errorf("locked_until moved while a lock was in progress: seeded %v, got %v", shortUntil, newUntil)
	}
}

// TestLogin_LockoutCheckErrorFailsClosed guards the m34 fix: when the lockout
// status cannot be read from the DB, the login must be DENIED (fail-closed)
// even with the correct password — otherwise a DB error would bypass the
// lockout for an account that is actually locked.
func TestLogin_LockoutCheckErrorFailsClosed(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)

	hash, _ := bcrypt.GenerateFromPassword([]byte("goodpass"), 4)
	h.DB.Exec(
		`INSERT INTO users (username, email, password_hash, role) VALUES (?, ?, ?, ?)`,
		"victim", "victim@example.com", string(hash), "user",
	)

	// Break UserLockStatus (SELECT locked_until ...) while leaving the user
	// fetch — which does not reference locked_until — working, so the handler
	// reaches the lockout check and sees a DB error there.
	if _, err := h.DB.Exec(`ALTER TABLE users DROP COLUMN locked_until`); err != nil {
		t.Fatalf("drop locked_until column: %v (SQLite too old for DROP COLUMN?)", err)
	}

	body := "username=victim&password=goodpass"
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	h.Login(w, r)

	loc := w.Header().Get("Location")
	if !strings.Contains(loc, "error="+invalidCredentialsError) {
		t.Fatalf("fail-closed: expected redirect to generic login error even with correct password, got %q", loc)
	}
	for _, c := range w.Result().Cookies() {
		if c.Name == constants.SessionCookieName {
			t.Errorf("fail-closed: login must not issue a session cookie when lockout status is uncheckable, got %s", c.Name)
		}
	}
}

// TestLoginErrorBanner_Mapping guards the message lookup so future login
// error codes cannot accidentally bypass the mapping and echo raw query
// values into the banner.
func TestLoginErrorBanner_Mapping(t *testing.T) {
	t.Parallel()
	if got := loginErrorBanner(invalidCredentialsError); got == "" {
		t.Errorf("missing banner for %q", invalidCredentialsError)
	}
	// CSRF failures must show a banner (m5 — previously empty).
	if got := loginErrorBanner(csrfInvalidError); got == "" {
		t.Errorf("missing banner for %q", csrfInvalidError)
	}
	if got := loginErrorBanner("nonexistent_code"); got != "" {
		t.Errorf("unknown code must map to empty banner, got %q", got)
	}
	if got := loginErrorBanner(""); got != "" {
		t.Errorf("empty code must map to empty banner, got %q", got)
	}
	// Defence against regression: the historical "account_locked" code must
	// no longer map to a distinct banner (otherwise the enumeration vector
	// returns).
	if _, exists := loginErrorMessages["account_locked"]; exists {
		t.Errorf("loginErrorMessages must not contain account_locked (enumeration vector)")
	}
}

func TestDebugLogin(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/login?error=invalid_credentials", nil)
	h.LoginPage(w, r)
	t.Logf("Body length: %d", w.Body.Len())
	t.Logf("Body: %q", w.Body.String())
	t.Logf("Code: %d", w.Code)
	// Try executing directly
	data := map[string]interface{}{
		"Title":   "Login - " + h.Cfg.Server.AppName,
		"Error":   loginErrorBanner(r.URL.Query().Get("error")),
		"AppName": h.Cfg.Server.AppName,
	}
	t.Logf("Data: %+v", data)
	if err := h.Tmpl.ExecuteTemplate(w, "login.html", data); err != nil {
		t.Logf("Template error: %v", err)
		t.Logf("Body after error: %q", w.Body.String())
	}
	t.Logf("Final body: %q", w.Body.String())
}

// TestLogin_ManualLockHonoredWhenAutoLockoutDisabled is the B3 regression: a
// manual admin lock must block login even when max_failed_attempts = 0 disables
// the automatic brute-force lockout. Before the fix, 0 de-enforced manual
// locks too (the whole lockout check was gated on max_failed_attempts > 0).
func TestLogin_ManualLockHonoredWhenAutoLockoutDisabled(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)
	h.Cfg.LoginLock.MaxFailedAttempts = 0 // disable the automatic lockout feature

	hash, _ := bcrypt.GenerateFromPassword([]byte("goodpass"), 4)
	uid := insertReturnID(t, h.DB,
		`INSERT INTO users (username, email, password_hash, role, enabled) VALUES (?, ?, ?, ?, 1)`,
		"victim", "victim@example.com", string(hash), "user",
	)

	// Admin manually locks the account (sets locked_until + manual_lock_until).
	if err := h.DB.AdminLockUser(context.Background(), uid, time.Hour); err != nil {
		t.Fatalf("AdminLockUser: %v", err)
	}

	// Even with the correct password and the auto-lockout feature OFF, the
	// manual lock must block the login.
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader("username=victim&password=goodpass"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	h.Login(w, r)

	loc := w.Header().Get("Location")
	if !strings.Contains(loc, invalidCredentialsError) {
		t.Errorf("manual lock must block login even with auto-lockout disabled; got %q", loc)
	}
	for _, c := range w.Result().Cookies() {
		if c.Name == constants.SessionCookieName {
			t.Error("manual lock must not issue a session cookie")
		}
	}
}

// TestLogin_StaleAutoLockIgnoredWhenAutoLockoutDisabled guards the same
// contract that B3 must NOT regress: with max_failed_attempts = 0, a stale
// automatic lock (locked_until set while the feature was on) is ignored at
// login — the manual-lock enforcement added for B3 must not leak into the
// auto path.
func TestLogin_StaleAutoLockIgnoredWhenAutoLockoutDisabled(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)
	h.Cfg.LoginLock.MaxFailedAttempts = 0

	hash, _ := bcrypt.GenerateFromPassword([]byte("goodpass"), 4)
	uid := insertReturnID(t, h.DB,
		`INSERT INTO users (username, email, password_hash, role, enabled) VALUES (?, ?, ?, ?, 1)`,
		"stale", "stale@example.com", string(hash), "user",
	)

	// Simulate a stale auto-lock: locked_until set, but no manual_lock_until
	// (the account was auto-locked while the feature was on, then the operator
	// set max_failed_attempts = 0).
	if _, err := h.DB.Exec("UPDATE users SET locked_until = ? WHERE id = ?", time.Now().Add(time.Hour), uid); err != nil {
		t.Fatalf("set stale locked_until: %v", err)
	}

	// With the feature off, the stale auto-lock is ignored and login succeeds.
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader("username=stale&password=goodpass"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	h.Login(w, r)

	loc := w.Header().Get("Location")
	if strings.Contains(loc, "error=") {
		t.Errorf("stale auto-lock must be ignored when the feature is disabled; got %q", loc)
	}
	var hasSession bool
	for _, c := range w.Result().Cookies() {
		if c.Name == constants.SessionCookieName {
			hasSession = true
		}
	}
	if !hasSession {
		t.Error("expected a session cookie after successful login past a stale auto-lock")
	}
}

// TestOidcPostLogoutURL mirrors TestOidcCallbackURL: when server.external_url
// is configured, the post_logout_redirect_uri handed to the IdP at RP-initiated
// logout is built from that canonical base — the client-controlled Host header
// must not influence it. When empty, the URL keeps the original per-request
// derivation (resolved scheme + Host).
func TestOidcPostLogoutURL(t *testing.T) {
	t.Parallel()
	r := httptest.NewRequest(http.MethodPost, "/logout", nil)
	r.Host = "spoofed.example.com"

	if got, want := oidcPostLogoutURL("", r), "http://spoofed.example.com/login"; got != want {
		t.Errorf("oidcPostLogoutURL (derived) = %q, want %q", got, want)
	}
	if got, want := oidcPostLogoutURL("https://dns.example.com", r), "https://dns.example.com/login"; got != want {
		t.Errorf("oidcPostLogoutURL (external_url) = %q, want %q", got, want)
	}
}

// TestLogout_TokenWithoutExpiryIsDenied guards the hardened ParseToken
// contract at the logout boundary: every issuance path embeds an exp today,
// but a JWT without one used to parse fine — Logout then dereferenced
// claims.ExpiresAt.Time unconditionally, so a future issuance change would
// have turned the token cookie into a guaranteed panic. ParseToken now
// REQUIRES exp (and iss/iat), so an exp-less token never parses: the logout
// handler must absorb the parse error without panicking, complete the local
// logout (cookie clear, 303) but skip the revocation of a token it could not
// validate.
func TestLogout_TokenWithoutExpiryIsDenied(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)

	hash, _ := bcrypt.GenerateFromPassword([]byte("pass"), 4)
	h.DB.Exec(
		`INSERT INTO users (username, email, password_hash, role) VALUES (?, ?, ?, ?)`,
		"noexp", "noexp@example.com", string(hash), "user",
	)

	user := &models.User{ID: 1, Username: "noexp", Role: "user"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	// Mint a token with NO ExpiresAt claim: post-hardening ParseToken
	// refuses it, so Logout must treat it as unauthenticated.
	noExpToken := jwt.NewWithClaims(jwt.SigningMethodHS256, middleware.Claims{
		UserID:   user.ID,
		Username: user.Username,
		Role:     user.Role,
		RegisteredClaims: jwt.RegisteredClaims{
			ID:       "no-exp-jti",
			IssuedAt: jwt.NewNumericDate(time.Now()),
			Issuer:   "gozone",
		},
	})
	signed, err := noExpToken.SignedString(h.Cfg.Server.JWTKey)
	if err != nil {
		t.Fatalf("sign token: %v", err)
	}

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/logout", nil)
	r = r.WithContext(ctx)
	r.AddCookie(&http.Cookie{Name: constants.SessionCookieName, Value: signed})
	h.Logout(w, r) // must not panic

	if w.Code != http.StatusSeeOther {
		t.Fatalf("expected 303, got %d", w.Code)
	}

	// The exp-less token was denied at the parse layer, so no revocation row
	// may exist for it.
	revoked, err := h.DB.IsTokenRevoked(context.Background(), "no-exp-jti")
	if err != nil {
		t.Fatalf("check revocation: %v", err)
	}
	if revoked {
		t.Error("an exp-less token is denied at parse time; it must not be revocable through logout")
	}
}
