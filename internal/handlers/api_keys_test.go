package handlers

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/babykart/gozone/internal/constants"
	"github.com/babykart/gozone/internal/database"
	"github.com/babykart/gozone/internal/middleware"
	"github.com/babykart/gozone/internal/models"
	"github.com/babykart/gozone/internal/testutil"
)

func TestCreateAPIKey_SetsFlashCookieNotQueryString(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)
	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	body := "description=test-key&scope=api:write"
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/profile/api-keys/create", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r = r.WithContext(ctx)
	h.CreateAPIKey(w, r)

	if w.Code != http.StatusSeeOther {
		t.Fatalf("expected redirect 303, got %d", w.Code)
	}

	location := w.Header().Get("Location")
	if !strings.Contains(location, "flash=created") {
		t.Errorf("expected location to contain flash=created, got %s", location)
	}
	if strings.Contains(location, "new_key=") {
		t.Errorf("location must not contain the raw API key, got %s", location)
	}

	cookies := w.Result().Cookies()
	var found bool
	for _, c := range cookies {
		if c.Name == constants.NewAPIKeyCookieName && c.Value != "" {
			found = true
			if c.Path != "/profile/api-keys" {
				t.Errorf("expected cookie path /profile/api-keys, got %s", c.Path)
			}
			if !c.HttpOnly {
				t.Error("expected flash cookie to be HttpOnly")
			}
		}
	}
	if !found {
		t.Error("expected new_api_key flash cookie to be set")
	}
}

func TestListAPIKeys_ReadsAndClearsFlashCookie(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)
	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/profile/api-keys?flash=created", nil)
	r.AddCookie(&http.Cookie{
		Name:  constants.NewAPIKeyCookieName,
		Value: "gozone_secret_key_123",
		Path:  "/profile/api-keys",
	})
	r = r.WithContext(ctx)
	h.ListAPIKeys(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Code)
	}

	body := w.Body.String()
	if !strings.Contains(body, "NewKey=gozone_secret_key_123") {
		t.Errorf("expected response to contain the new key, got %s", body)
	}

	cookies := w.Result().Cookies()
	var cleared bool
	for _, c := range cookies {
		if c.Name == constants.NewAPIKeyCookieName && c.MaxAge < 0 {
			cleared = true
		}
	}
	if !cleared {
		t.Error("expected new_api_key cookie to be cleared")
	}
}

func TestListAPIKeys_PaginationAndSearch(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)
	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)

	for i, desc := range []string{"alpha-key", "beta-key", "gamma-other"} {
		_, err := h.DB.Exec(
			`INSERT INTO api_keys (user_id, description, key_hash, created_at) VALUES (?, ?, ?, CURRENT_TIMESTAMP)`,
			1, desc, fmt.Sprintf("hash%d", i),
		)
		if err != nil {
			t.Fatalf("seed api key: %v", err)
		}
	}

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/profile/api-keys?search=key&PerPage=1&Page=2", nil)
	r = r.WithContext(ctx)
	h.ListAPIKeys(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Code)
	}

	body := w.Body.String()
	if !strings.Contains(body, "beta-key") {
		t.Errorf("expected page 2 to contain beta-key, body: %s", body)
	}
	if strings.Contains(body, "alpha-key") {
		t.Errorf("did not expect alpha-key on page 2, body: %s", body)
	}
	if strings.Contains(body, "gamma-other") {
		t.Errorf("did not expect gamma-other after filtering by 'key', body: %s", body)
	}
	if !strings.Contains(body, "PageInfo=") || !strings.Contains(body, "Search=key") {
		t.Errorf("expected pagination info in response, body: %s", body)
	}
}

func seedAPIKey(t *testing.T, db *database.DB, userID int64, desc, hash string) int64 {
	t.Helper()
	return insertReturnID(t, db,
		`INSERT INTO api_keys (user_id, description, key_hash, created_at) VALUES (?, ?, ?, CURRENT_TIMESTAMP)`,
		userID, desc, hash,
	)
}

func TestBulkDeleteAPIKeys_Success(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)
	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)

	a := seedAPIKey(t, h.DB, 1, "alpha", "h1")
	b := seedAPIKey(t, h.DB, 1, "beta", "h2")
	c := seedAPIKey(t, h.DB, 1, "gamma", "h3")

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	// Delete a and b; c is sent twice (dedupe) but c itself must survive.
	body := fmt.Sprintf("key_id=%d&key_id=%d&key_id=%d", a, b, b)
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/profile/api-keys/bulk-delete", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r = r.WithContext(ctx)
	h.BulkDeleteAPIKeys(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}
	var resp struct {
		Deleted int      `json:"deleted"`
		Failed  []string `json:"failed"`
	}
	if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if resp.Deleted != 2 || len(resp.Failed) != 0 {
		t.Errorf("expected deleted=2 failed=[], got %+v", resp)
	}

	var remaining int
	h.DB.QueryRow("SELECT COUNT(*) FROM api_keys WHERE user_id=1").Scan(&remaining)
	if remaining != 1 {
		t.Errorf("expected 1 remaining key (gamma), got %d", remaining)
	}
	var gammaCount int
	h.DB.QueryRow("SELECT COUNT(*) FROM api_keys WHERE id=?", c).Scan(&gammaCount)
	if gammaCount != 1 {
		t.Errorf("gamma key should still exist, got count=%d", gammaCount)
	}

	var logCount int
	h.DB.QueryRow("SELECT COUNT(*) FROM activity_logs WHERE action='delete_api_key'").Scan(&logCount)
	if logCount != 2 {
		t.Errorf("expected 2 delete_api_key logs, got %d", logCount)
	}
}

func TestBulkDeleteAPIKeys_RejectsNotOwned(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)
	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)
	// A second user owns a key the admin must not be able to delete.
	testutil.SeedTestUser(t, h.DB, "other", "other", "user", true)
	mine := seedAPIKey(t, h.DB, 1, "mine", "h1")
	theirs := seedAPIKey(t, h.DB, 2, "theirs", "h2")

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	body := fmt.Sprintf("key_id=%d&key_id=%d", mine, theirs)
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/profile/api-keys/bulk-delete", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r = r.WithContext(ctx)
	h.BulkDeleteAPIKeys(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 (best-effort), got %d", w.Code)
	}
	var resp struct {
		Deleted int      `json:"deleted"`
		Failed  []string `json:"failed"`
	}
	if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if resp.Deleted != 1 {
		t.Errorf("expected deleted=1, got %d", resp.Deleted)
	}
	if len(resp.Failed) != 1 || resp.Failed[0] != fmt.Sprintf("%d", theirs) {
		t.Errorf("expected failed=[%d], got %+v", theirs, resp.Failed)
	}

	// The other user's key must still be present.
	var theirCount int
	h.DB.QueryRow("SELECT COUNT(*) FROM api_keys WHERE id=?", theirs).Scan(&theirCount)
	if theirCount != 1 {
		t.Errorf("other user's key must not be deleted, got count=%d", theirCount)
	}
}

func TestBulkDeleteAPIKeys_NoSelection(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)
	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/profile/api-keys/bulk-delete", strings.NewReader(""))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r = r.WithContext(ctx)
	h.BulkDeleteAPIKeys(w, r)

	if w.Code != http.StatusBadRequest {
		t.Errorf("expected 400 for empty selection, got %d", w.Code)
	}
}

func TestDeleteAPIKey_OwnKey(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)
	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)
	id := seedAPIKey(t, h.DB, 1, "mine", "h1")

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	body := fmt.Sprintf("key_id=%d", id)
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/profile/api-keys/delete", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r = r.WithContext(ctx)
	h.DeleteAPIKey(w, r)

	if w.Code != http.StatusSeeOther {
		t.Fatalf("expected 303, got %d", w.Code)
	}
	if loc := w.Header().Get("Location"); !strings.Contains(loc, "flash=deleted") {
		t.Errorf("expected flash=deleted redirect, got %s", loc)
	}

	var remaining int
	h.DB.QueryRow("SELECT COUNT(*) FROM api_keys WHERE id=?", id).Scan(&remaining)
	if remaining != 0 {
		t.Errorf("expected key deleted, remaining=%d", remaining)
	}
	var logCount int
	h.DB.QueryRow("SELECT COUNT(*) FROM activity_logs WHERE action='delete_api_key'").Scan(&logCount)
	if logCount != 1 {
		t.Errorf("expected 1 delete_api_key log, got %d", logCount)
	}
}

// TestDeleteAPIKey_NotFoundAndForbiddenCollapsed guards against an IDOR
// existence oracle: a
// nonexistent key id and a foreign user's key id must yield the identical
// ?error=not_found redirect so the handler is not an IDOR existence oracle
// (the prior ?error=forbidden branch leaked key-id existence regardless of
// ownership). Mirrors the BulkDeleteAPIKeys ownership-scoped DELETE pattern.
func TestDeleteAPIKey_NotFoundAndForbiddenCollapsed(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)
	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)
	testutil.SeedTestUser(t, h.DB, "other", "other", "user", true)
	theirs := seedAPIKey(t, h.DB, 2, "theirs", "h2")

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	cases := []struct {
		name  string
		keyID string
	}{
		{"nonexistent id", "999999"},
		{"foreign-owned id", fmt.Sprintf("%d", theirs)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			body := "key_id=" + tc.keyID
			w := httptest.NewRecorder()
			r := httptest.NewRequest(http.MethodPost, "/profile/api-keys/delete", strings.NewReader(body))
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			r = r.WithContext(ctx)
			h.DeleteAPIKey(w, r)

			if w.Code != http.StatusSeeOther {
				t.Fatalf("expected 303, got %d", w.Code)
			}
			loc := w.Header().Get("Location")
			if !strings.Contains(loc, "error=not_found") {
				t.Errorf("expected error=not_found, got %s", loc)
			}
			if strings.Contains(loc, "error=forbidden") {
				t.Errorf("error=forbidden must not be emitted (existence oracle), got %s", loc)
			}
		})
	}

	// The foreign key must survive both attempts.
	var theirCount int
	h.DB.QueryRow("SELECT COUNT(*) FROM api_keys WHERE id=?", theirs).Scan(&theirCount)
	if theirCount != 1 {
		t.Errorf("foreign key must survive, count=%d", theirCount)
	}
	// No delete_api_key log should have been written for the failed attempts.
	var logCount int
	h.DB.QueryRow("SELECT COUNT(*) FROM activity_logs WHERE action='delete_api_key'").Scan(&logCount)
	if logCount != 0 {
		t.Errorf("expected 0 delete logs for failed attempts, got %d", logCount)
	}
}

// TestListAPIKeys_AllowListsFlashErrorCodes guards query-param injection: the ?flash
// and ?error query params are validated against a server-side allow-list
// (flash=created|deleted, error=not_found) so a crafted link such as
// ?flash=Your+account+compromised cannot inject arbitrary text into the page.
// Valid codes pass through; crafted codes are dropped at the handler trust
// boundary.
func TestListAPIKeys_AllowListsFlashErrorCodes(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)
	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	// Valid codes flow through to the template.
	r := httptest.NewRequest(http.MethodGet, "/profile/api-keys?flash=created&error=not_found", nil)
	r = r.WithContext(ctx)
	w := httptest.NewRecorder()
	h.ListAPIKeys(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Code)
	}
	body := w.Body.String()
	if !strings.Contains(body, "Flash=created") {
		t.Errorf("expected Flash=created in body, got %s", body)
	}
	if !strings.Contains(body, "Error=not_found") {
		t.Errorf("expected Error=not_found in body, got %s", body)
	}

	// Crafted codes are dropped — a phishing link cannot inject arbitrary text.
	r2 := httptest.NewRequest(http.MethodGet, "/profile/api-keys?flash=Your+account+compromised&error=evil_code", nil)
	r2 = r2.WithContext(ctx)
	w2 := httptest.NewRecorder()
	h.ListAPIKeys(w2, r2)
	if w2.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", w2.Code)
	}
	body2 := w2.Body.String()
	for _, needle := range []string{"compromised", "evil_code", "Flash=Your", "Error=evil"} {
		if strings.Contains(body2, needle) {
			t.Errorf("unknown flash/error code leaked into body: %q in %s", needle, body2)
		}
	}
}

// TestCreateAPIKey_ConcurrentCreationsRespectCap is the quota race
// regression: two creations racing under a cap of one must not both succeed
// (COUNT-then-INSERT without a lock let both read "below the cap" on
// MySQL/PostgreSQL). The handler now takes the owner row lock (FOR UPDATE)
// before counting; on SQLite the single-writer pool serializes, so the race
// window is closed on every dialect.
func TestCreateAPIKey_ConcurrentCreationsRespectCap(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)
	h.Cfg.Auth.MaxAPIKeysPerUser = 1
	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	post := func() *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodPost, "/profile/api-keys/create", strings.NewReader("description=race&scope=api:write"))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		h.CreateAPIKey(w, r.WithContext(ctx))
		return w
	}

	var wg sync.WaitGroup
	results := make(chan *httptest.ResponseRecorder, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			results <- post()
		}()
	}
	wg.Wait()
	close(results)

	created, limited := 0, 0
	for w := range results {
		switch {
		case w.Code == http.StatusSeeOther && strings.Contains(w.Header().Get("Location"), "error=limit_reached"):
			limited++
		case w.Code == http.StatusSeeOther:
			created++
		default:
			t.Errorf("unexpected response: %d %s", w.Code, w.Body.String())
		}
	}
	if created != 1 || limited != 1 {
		t.Errorf("expected exactly 1 created + 1 limit_reached, got created=%d limited=%d", created, limited)
	}

	var total int
	h.DB.QueryRow("SELECT COUNT(*) FROM api_keys WHERE user_id = ?", user.ID).Scan(&total)
	if total != 1 {
		t.Errorf("the cap must hold: %d keys exist, want 1", total)
	}
}

// TestCreateAPIKey_MissingExpiryDefaultsToFormDefault verifies the expiry
// handling of a creation request without an expires_in field: the browser
// form's <select> always submits a value, so an absent field only arrives from
// a forged or non-browser request — and such a request must get the form's
// default duration (90 days), not a never-expiring key. The audit entry
// records the defaulted duration rather than "no expiry".
func TestCreateAPIKey_MissingExpiryDefaultsToFormDefault(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)
	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/profile/api-keys/create", strings.NewReader("description=legacy&scope=api:write"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r = r.WithContext(ctx)
	h.CreateAPIKey(w, r)

	if w.Code != http.StatusSeeOther {
		t.Fatalf("expected redirect 303, got %d (body: %s)", w.Code, w.Body.String())
	}
	var expires sql.NullTime
	if err := h.DB.QueryRow("SELECT expires_at FROM api_keys WHERE user_id = ?", user.ID).Scan(&expires); err != nil {
		t.Fatalf("select expires_at: %v", err)
	}
	if !expires.Valid {
		t.Fatal("expected a non-NULL expires_at for a form without expires_in (defaults to the form's 90-day default)")
	}
	want := time.Now().UTC().Add(90 * 24 * time.Hour)
	if d := expires.Time.Sub(want); d < -5*time.Minute || d > 5*time.Minute {
		t.Errorf("expires_at = %v, want ~%v (skew %v)", expires.Time, want, d)
	}

	var details string
	if err := h.DB.QueryRow(
		"SELECT details FROM activity_logs WHERE action = 'create_api_key' AND user_id = ?", user.ID,
	).Scan(&details); err != nil {
		t.Fatalf("select audit entry: %v", err)
	}
	wantDetails := "Created API key: legacy [api:write] (expires in 90 days)"
	if details != wantDetails {
		t.Errorf("audit details = %q, want %q", details, wantDetails)
	}
}

// TestCreateAPIKey_ExplicitNeverExpires pins the explicit "Never" choice:
// expires_in=0 is an allow-listed option the user actually submitted, so the
// key is stored without an expiry (NULL expires_at) and authenticates until
// deleted.
func TestCreateAPIKey_ExplicitNeverExpires(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)
	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/profile/api-keys/create", strings.NewReader("description=never&expires_in=0&scope=api:write"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r = r.WithContext(ctx)
	h.CreateAPIKey(w, r)

	if w.Code != http.StatusSeeOther {
		t.Fatalf("expected redirect 303, got %d (body: %s)", w.Code, w.Body.String())
	}
	var expires sql.NullTime
	if err := h.DB.QueryRow("SELECT expires_at FROM api_keys WHERE user_id = ?", user.ID).Scan(&expires); err != nil {
		t.Fatalf("select expires_at: %v", err)
	}
	if expires.Valid {
		t.Errorf("expected NULL expires_at for expires_in=0 (explicit Never), got %v", expires.Time)
	}
}

// TestCreateAPIKey_WithExpiry verifies the expiry allow-list happy path: a
// 30-day key gets an expires_at ~30 days in the future, stored in UTC per the
// project-wide DB timestamp convention.
func TestCreateAPIKey_WithExpiry(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)
	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/profile/api-keys/create", strings.NewReader("description=shortlived&expires_in=30&scope=api:write"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r = r.WithContext(ctx)
	h.CreateAPIKey(w, r)

	if w.Code != http.StatusSeeOther {
		t.Fatalf("expected redirect 303, got %d (body: %s)", w.Code, w.Body.String())
	}
	var expires sql.NullTime
	if err := h.DB.QueryRow("SELECT expires_at FROM api_keys WHERE user_id = ?", user.ID).Scan(&expires); err != nil {
		t.Fatalf("select expires_at: %v", err)
	}
	if !expires.Valid {
		t.Fatal("expected a non-NULL expires_at for expires_in=30")
	}
	want := time.Now().UTC().Add(30 * 24 * time.Hour)
	if d := expires.Time.Sub(want); d < -5*time.Minute || d > 5*time.Minute {
		t.Errorf("expires_at = %v, want ~%v (skew %v)", expires.Time, want, d)
	}
}

// TestCreateAPIKey_RejectsUnknownExpiry verifies the expiry allow-list is
// closed: a forged duration (not offered by the form's select) is rejected and
// no key row is inserted.
func TestCreateAPIKey_RejectsUnknownExpiry(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)
	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/profile/api-keys/create", strings.NewReader("description=forged&expires_in=3650"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r = r.WithContext(ctx)
	h.CreateAPIKey(w, r)

	if w.Code == http.StatusSeeOther {
		t.Fatalf("expected a non-redirect response for an off-list expiry, got %d -> %s", w.Code, w.Header().Get("Location"))
	}
	var count int
	h.DB.QueryRow("SELECT COUNT(*) FROM api_keys WHERE user_id = ?", user.ID).Scan(&count)
	if count != 0 {
		t.Errorf("expected no API key row for an off-list expiry, got %d", count)
	}
}

// TestCreateAPIKey_EnforcesPerUserCap verifies the per-user key cap: with a
// cap of 2 the third creation is rejected with error=limit_reached (and no row
// inserted), and cap=0 disables the limit entirely.
func TestCreateAPIKey_EnforcesPerUserCap(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)
	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)
	h.Cfg.Auth.MaxAPIKeysPerUser = 2

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	post := func(body string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodPost, "/profile/api-keys/create", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r = r.WithContext(ctx)
		h.CreateAPIKey(w, r)
		return w
	}

	for i := 1; i <= 2; i++ {
		w := post(fmt.Sprintf("description=key-%d&scope=api:write", i))
		if w.Code != http.StatusSeeOther || !strings.Contains(w.Header().Get("Location"), "flash=created") {
			t.Fatalf("creation %d under the cap should succeed, got %d -> %s", i, w.Code, w.Header().Get("Location"))
		}
	}

	w := post("description=key-3&scope=api:write")
	if w.Code != http.StatusSeeOther || !strings.Contains(w.Header().Get("Location"), "error=limit_reached") {
		t.Fatalf("creation above the cap must redirect with error=limit_reached, got %d -> %s", w.Code, w.Header().Get("Location"))
	}
	var count int
	h.DB.QueryRow("SELECT COUNT(*) FROM api_keys WHERE user_id = ?", user.ID).Scan(&count)
	if count != 2 {
		t.Errorf("expected 2 rows after the rejected creation, got %d", count)
	}

	// Deleting a key frees quota for a new one.
	w = httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/profile/api-keys/delete", strings.NewReader("key_id=1"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r = r.WithContext(ctx)
	h.DeleteAPIKey(w, r)
	if w := post("description=key-3&scope=api:read"); w.Code != http.StatusSeeOther || !strings.Contains(w.Header().Get("Location"), "flash=created") {
		t.Fatalf("creation after freeing quota should succeed, got %d -> %s", w.Code, w.Header().Get("Location"))
	}

	// Cap disabled: 0 lets a user accumulate keys without bound.
	h.Cfg.Auth.MaxAPIKeysPerUser = 0
	if w := post("description=key-4&scope=api:read"); w.Code != http.StatusSeeOther || !strings.Contains(w.Header().Get("Location"), "flash=created") {
		t.Fatalf("creation with cap disabled should succeed, got %d -> %s", w.Code, w.Header().Get("Location"))
	}
}

// TestDeleteAPIKey_MalformedIDCollapsed extends the not_found/forbidden
// collapse: a non-numeric key_id cannot designate any row (the column is
// INTEGER and the value used to be bound as a raw string — a 500 on
// PostgreSQL), so it must collapse into the same ?error=not_found rather than
// a distinct error that would turn the parse outcome into an existence
// oracle. No activity log may be written.
func TestDeleteAPIKey_MalformedIDCollapsed(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)
	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	for _, keyID := range []string{"abc", "-5", "0", "1.5"} {
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodPost, "/profile/api-keys/delete", strings.NewReader("key_id="+keyID))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r = r.WithContext(ctx)
		h.DeleteAPIKey(w, r)

		if w.Code != http.StatusSeeOther {
			t.Fatalf("key_id=%q: expected 303, got %d", keyID, w.Code)
		}
		if loc := w.Header().Get("Location"); !strings.Contains(loc, "error=not_found") {
			t.Errorf("key_id=%q: expected error=not_found, got %s", keyID, loc)
		}
	}

	var logCount int
	h.DB.QueryRow("SELECT COUNT(*) FROM activity_logs WHERE action='delete_api_key'").Scan(&logCount)
	if logCount != 0 {
		t.Errorf("expected 0 delete logs for malformed ids, got %d", logCount)
	}
}

// TestBulkDeleteAPIKeys_MalformedIDReportedFailed guards the batch variant: a
// non-numeric selection value cannot match any row and must be reported in
// `failed` (the batch is best-effort) while the valid selection still deletes
// — previously the raw string was bound against the INTEGER column, aborting
// the whole batch with a 500 on PostgreSQL.
func TestBulkDeleteAPIKeys_MalformedIDReportedFailed(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)
	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)
	mine := seedAPIKey(t, h.DB, 1, "mine", "h1")

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	body := fmt.Sprintf("key_id=abc&key_id=%d", mine)
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/profile/api-keys/bulk-delete", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r = r.WithContext(ctx)
	h.BulkDeleteAPIKeys(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d (body: %s)", w.Code, w.Body.String())
	}
	var resp struct {
		Deleted int      `json:"deleted"`
		Failed  []string `json:"failed"`
	}
	if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if resp.Deleted != 1 {
		t.Errorf("expected the valid key to be deleted, got %d", resp.Deleted)
	}
	if len(resp.Failed) != 1 || resp.Failed[0] != "abc" {
		t.Errorf("expected the malformed id in failed, got %v", resp.Failed)
	}

	var count int
	h.DB.QueryRow("SELECT COUNT(*) FROM api_keys WHERE id = ?", mine).Scan(&count)
	if count != 0 {
		t.Error("expected the owned key to be gone")
	}
}

// TestCreateAPIKey_ScopeChoices drives the scope allow-list through the form
// handler: every scope is accepted when MCP is enabled, the stored row carries
// the submitted scope, and mcp:* scopes are refused with ?error=invalid_scope
// (and no row) while the MCP endpoint is disabled.
func TestCreateAPIKey_ScopeChoices(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)
	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)
	h.Cfg.MCP.Enabled = true

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	post := func(body string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodPost, "/profile/api-keys/create", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r = r.WithContext(ctx)
		h.CreateAPIKey(w, r)
		return w
	}

	for _, scope := range []models.APIKeyScope{models.ScopeAPIRead, models.ScopeAPIWrite, models.ScopeMCPRead, models.ScopeMCPWrite} {
		w := post("description=scoped&scope=" + string(scope))
		if w.Code != http.StatusSeeOther || !strings.Contains(w.Header().Get("Location"), "flash=created") {
			t.Fatalf("scope %s should be accepted, got %d -> %s", scope, w.Code, w.Header().Get("Location"))
		}
		var stored string
		if err := h.DB.QueryRow(
			"SELECT scope FROM api_keys WHERE user_id = ? ORDER BY id DESC LIMIT 1", user.ID,
		).Scan(&stored); err != nil {
			t.Fatalf("select scope for %s: %v", scope, err)
		}
		if stored != string(scope) {
			t.Errorf("stored scope = %q, want %q", stored, scope)
		}
	}

	// MCP disabled: mcp:* scopes are refused, no row inserted.
	h.Cfg.MCP.Enabled = false
	countBefore := countAPIKeys(t, h.DB, user.ID)
	w := post("description=scoped&scope=mcp:read")
	if w.Code != http.StatusSeeOther || !strings.Contains(w.Header().Get("Location"), "error=invalid_scope") {
		t.Fatalf("mcp scope with MCP disabled must redirect error=invalid_scope, got %d -> %s", w.Code, w.Header().Get("Location"))
	}
	if got := countAPIKeys(t, h.DB, user.ID); got != countBefore {
		t.Errorf("mcp scope with MCP disabled must not insert a row: before=%d after=%d", countBefore, got)
	}
}

// TestCreateAPIKey_RejectsMissingOrInvalidScope locks the fail-closed form
// validation: a missing scope field or a value outside the allow-list is
// refused with ?error=invalid_scope and inserts nothing. Unlike expires_in
// there is no silent default — the form's <select> always submits a value, so
// an absent field is tampering.
func TestCreateAPIKey_RejectsMissingOrInvalidScope(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)
	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	for _, body := range []string{"description=no-scope", "description=bogus&scope=api:admin", "description=spaces&scope=%20"} {
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodPost, "/profile/api-keys/create", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r = r.WithContext(ctx)
		h.CreateAPIKey(w, r)

		if w.Code != http.StatusSeeOther || !strings.Contains(w.Header().Get("Location"), "error=invalid_scope") {
			t.Errorf("body %q: expected error=invalid_scope redirect, got %d -> %s", body, w.Code, w.Header().Get("Location"))
		}
	}
	if got := countAPIKeys(t, h.DB, user.ID); got != 0 {
		t.Errorf("no scope refusal may insert a row, got %d", got)
	}
}

// TestCreateAPIKey_AuditDetailIncludesScope verifies the create_api_key audit
// entry names the scope, e.g. "Created API key: ci-bot [api:read] (expires in 90 days)".
func TestCreateAPIKey_AuditDetailIncludesScope(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)
	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/profile/api-keys/create", strings.NewReader("description=ci-bot&scope=api:read&expires_in=90"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r = r.WithContext(ctx)
	h.CreateAPIKey(w, r)

	if w.Code != http.StatusSeeOther {
		t.Fatalf("expected redirect 303, got %d", w.Code)
	}
	var details string
	if err := h.DB.QueryRow(
		"SELECT details FROM activity_logs WHERE action = 'create_api_key' AND user_id = ?", user.ID,
	).Scan(&details); err != nil {
		t.Fatalf("select audit entry: %v", err)
	}
	want := "Created API key: ci-bot [api:read] (expires in 90 days)"
	if details != want {
		t.Errorf("audit details = %q, want %q", details, want)
	}
}

// TestListAPIKeys_ShowsScope verifies the list handler reads the scope column
// and hands it to the template (the stub renders "desc [scope]").
func TestListAPIKeys_ShowsScope(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)
	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	seedAPIKey(t, h.DB, user.ID, "read key", middleware.HashAPIKey("k-read"))
	if _, err := h.DB.Exec(
		`INSERT INTO api_keys (user_id, key_hash, description, scope) VALUES (?, ?, 'mcp key', 'mcp:read')`,
		user.ID, middleware.HashAPIKey("k-mcp"),
	); err != nil {
		t.Fatal(err)
	}

	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/profile/api-keys", nil)
	r = r.WithContext(ctx)
	h.ListAPIKeys(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Code)
	}
	body := w.Body.String()
	if !strings.Contains(body, "read key [api:write]") || !strings.Contains(body, "mcp key [mcp:read]") {
		t.Errorf("expected both scopes in the rendered list, got %s", body)
	}
}

// TestCreateAPIKey_CapCountsAllScopeTypes verifies the per-user cap is a total
// across scopes: an existing mcp key consumes quota for an api key creation.
func TestCreateAPIKey_CapCountsAllScopeTypes(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)
	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)
	h.Cfg.Auth.MaxAPIKeysPerUser = 1

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	// Explicit scope, not the DEFAULT: the property under test is that an
	// mcp:* key consumes quota just like an api:* key.
	if _, err := h.DB.Exec(
		`INSERT INTO api_keys (user_id, key_hash, description, scope) VALUES (?, ?, 'existing mcp key', 'mcp:read')`,
		user.ID, middleware.HashAPIKey("k-existing"),
	); err != nil {
		t.Fatal(err)
	}

	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/profile/api-keys/create", strings.NewReader("description=second&scope=api:read"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r = r.WithContext(ctx)
	h.CreateAPIKey(w, r)

	if w.Code != http.StatusSeeOther || !strings.Contains(w.Header().Get("Location"), "error=limit_reached") {
		t.Fatalf("creation above the mixed-scope cap must redirect error=limit_reached, got %d -> %s", w.Code, w.Header().Get("Location"))
	}
}

// countAPIKeys is the row-count helper shared by the scope tests.
func countAPIKeys(t *testing.T, db *database.DB, userID int64) int {
	t.Helper()
	var n int
	if err := db.QueryRow("SELECT COUNT(*) FROM api_keys WHERE user_id = ?", userID).Scan(&n); err != nil {
		t.Fatalf("count api keys: %v", err)
	}
	return n
}

// TestCreateAPIKey_FieldLengthLimit pins the 255-BYTE ceiling on the free-form
// description field: an oversized description is refused through the
// renderError path (HTTP 400) and no key row is inserted, while a description
// at or under the limit is stored verbatim. The limit is BYTE-based (len), so
// 130 × 'é' (260 bytes) is rejected even though it is only 130 runes.
func TestCreateAPIKey_FieldLengthLimit(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name        string
		description string
		wantOK      bool
	}{
		{"description_256_bytes", strings.Repeat("x", 256), false},
		{"description_multibyte_260_bytes", strings.Repeat("é", 130), false},
		{"description_255_bytes_boundary", strings.Repeat("x", 255), true},
		{"description_multibyte_254_bytes", strings.Repeat("é", 127), true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newTestHandler(t)
			testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)

			user := &models.User{ID: 1, Username: "admin", Role: "admin"}
			ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

			form := url.Values{
				"description": {tc.description},
				"expires_in":  {"30"},
				"scope":       {"api:write"},
			}
			w := httptest.NewRecorder()
			r := httptest.NewRequest(http.MethodPost, "/profile/api-keys/create", strings.NewReader(form.Encode()))
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			r = r.WithContext(ctx)
			h.CreateAPIKey(w, r)

			if !tc.wantOK {
				if w.Code != http.StatusBadRequest {
					t.Fatalf("%s: expected 400 (renderError path), got %d (redirect: %s)", tc.name, w.Code, w.Header().Get("Location"))
				}
				if got := countAPIKeys(t, h.DB, user.ID); got != 0 {
					t.Errorf("%s: no api_keys row may be inserted for an oversized description, got %d", tc.name, got)
				}
				return
			}

			if w.Code != http.StatusSeeOther || !strings.Contains(w.Header().Get("Location"), "flash=created") {
				t.Fatalf("%s: expected 303 flash=created for an in-limit description, got %d -> %s", tc.name, w.Code, w.Header().Get("Location"))
			}
			var stored string
			if err := h.DB.QueryRow("SELECT description FROM api_keys WHERE user_id = ?", user.ID).Scan(&stored); err != nil {
				t.Fatalf("select description: %v", err)
			}
			if stored != tc.description {
				t.Errorf("%s: stored description is %d bytes, want the submitted %d bytes verbatim", tc.name, len(stored), len(tc.description))
			}
		})
	}
}

// TestCreateAPIKey_DeniesWhenCredentialVersionRotatedMidFlight is the
// credential-rotation race regression: Auth validates the session's
// credential_version at request entry, then CreateAPIKey re-reads the live
// users.credential_version under LockUserRow. If a password change, admin
// lock or disable lands between those two reads, stamping the new key with
// the post-rotation version would let it survive the rotation it raced.
// Any mismatch between the request's user.CredentialVersion and the locked
// row must abort with a 303 to /login and roll back the transaction so no
// api_keys row, new-key flash cookie or create_api_key audit entry is
// produced. The reverse mismatch (context newer than the DB row) must fail
// closed the same way.
func TestCreateAPIKey_DeniesWhenCredentialVersionRotatedMidFlight(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name           string
		contextVersion int64
		dbVersion      int64
	}{
		{"rotation crossed creation", 1, 2},
		{"reverse mismatch fails closed", 2, 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := newTestHandler(t)
			userID := testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)

			if _, err := h.DB.ExecContext(context.Background(),
				"UPDATE users SET credential_version = ? WHERE id = ?", tc.dbVersion, userID,
			); err != nil {
				t.Fatalf("set credential_version: %v", err)
			}

			user := &models.User{ID: userID, Username: "admin", Role: "admin", CredentialVersion: tc.contextVersion}
			ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

			w := httptest.NewRecorder()
			r := httptest.NewRequest(http.MethodPost, "/profile/api-keys/create", strings.NewReader("description=rotated&scope=api:write"))
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			r = r.WithContext(ctx)
			h.CreateAPIKey(w, r)

			if w.Code != http.StatusSeeOther {
				t.Fatalf("expected redirect 303, got %d (body: %s)", w.Code, w.Body.String())
			}
			if loc := w.Header().Get("Location"); loc != "/login" {
				t.Errorf("expected Location /login, got %q", loc)
			}
			if got := countAPIKeys(t, h.DB, userID); got != 0 {
				t.Errorf("no api_keys row may survive a credential_version mismatch, got %d", got)
			}
			for _, c := range w.Result().Cookies() {
				if c.Name == constants.NewAPIKeyCookieName && c.Value != "" {
					t.Errorf("no non-empty %s cookie may be set on a rejected creation, got %q", constants.NewAPIKeyCookieName, c.Value)
				}
			}
			var logCount int
			if err := h.DB.QueryRowContext(ctx,
				"SELECT COUNT(*) FROM activity_logs WHERE action = 'create_api_key' AND user_id = ?", userID,
			).Scan(&logCount); err != nil {
				t.Fatalf("count create_api_key logs: %v", err)
			}
			if logCount != 0 {
				t.Errorf("no create_api_key activity log may be written on a rejected creation, got %d", logCount)
			}
		})
	}
}

// TestCreateAPIKey_ControlEqualVersionStampsStoredVersion pins the happy path
// when the session's credential_version still matches the locked users row:
// creation succeeds and api_keys.credential_version carries the version read
// under LockUserRow, so the rotation guard must not over-block equal
// versions.
func TestCreateAPIKey_ControlEqualVersionStampsStoredVersion(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)
	userID := testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)

	if _, err := h.DB.ExecContext(context.Background(),
		"UPDATE users SET credential_version = ? WHERE id = ?", 3, userID,
	); err != nil {
		t.Fatalf("set credential_version: %v", err)
	}

	user := &models.User{ID: userID, Username: "admin", Role: "admin", CredentialVersion: 3}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/profile/api-keys/create", strings.NewReader("description=control&scope=api:write"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r = r.WithContext(ctx)
	h.CreateAPIKey(w, r)

	if w.Code != http.StatusSeeOther {
		t.Fatalf("expected redirect 303, got %d (body: %s)", w.Code, w.Body.String())
	}
	if loc := w.Header().Get("Location"); !strings.HasPrefix(loc, "/profile/api-keys") || !strings.Contains(loc, "flash=created") {
		t.Errorf("expected redirect to /profile/api-keys with flash=created, got %q", loc)
	}

	var storedVersion int64
	if err := h.DB.QueryRowContext(ctx,
		"SELECT credential_version FROM api_keys WHERE user_id = ?", userID,
	).Scan(&storedVersion); err != nil {
		t.Fatalf("select api_keys.credential_version: %v", err)
	}
	if storedVersion != 3 {
		t.Errorf("stored credential_version = %d, want 3", storedVersion)
	}
}
