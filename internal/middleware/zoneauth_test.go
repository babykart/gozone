package middleware

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/babykart/gozone/internal/database"
	"github.com/babykart/gozone/internal/models"
)

// seedZoneAccess grants userID access to zoneID by inserting a zone_group
// rooted at (group_id, user_id, zone_id). Used by the CheckZoneAccess tests
// to construct the membership row the middleware probes.
func seedZoneAccess(t *testing.T, db *database.DB, userID int64, zoneID string) {
	t.Helper()
	// ExecReturnID, never a raw LastInsertId: the pgx stdlib driver does not
	// implement it, and these seeds must run on the PostgreSQL dialect matrix.
	groupID, err := db.ExecReturnID(context.Background(), `INSERT INTO zone_groups (name, description) VALUES (?, '')`, "g-"+zoneID)
	if err != nil {
		t.Fatalf("seed zone_group: %v", err)
	}
	if _, err := db.Exec(
		`INSERT INTO zone_group_members (group_id, user_id) VALUES (?, ?)`, groupID, userID,
	); err != nil {
		t.Fatalf("seed zone_group_member: %v", err)
	}
	if _, err := db.Exec(
		`INSERT INTO zone_group_zones (group_id, zone_id) VALUES (?, ?)`, groupID, zoneID,
	); err != nil {
		t.Fatalf("seed zone_group_zone: %v", err)
	}
}

// withTestUser attaches user to r via the middleware's UserContextKey, mirroring
// what the Auth middleware does in production.
func withTestUser(r *http.Request, user *models.User) *http.Request {
	ctx := context.WithValue(r.Context(), UserContextKey, user)
	return r.WithContext(ctx)
}

func TestCheckZoneAccess_NilUser_Unauthorized(t *testing.T) {
	db := newTestAuthDB(t)
	rr := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/zones/example.com.", nil)
	r.SetPathValue("zone_id", "example.com.")

	CheckZoneAccess(db)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("next handler must not be called when user is nil")
	})).ServeHTTP(rr, r)

	if rr.Code != http.StatusUnauthorized {
		t.Errorf("expected 401 for nil user, got %d", rr.Code)
	}
}

func TestCheckZoneAccess_Admin_SkipsProbe(t *testing.T) {
	db := newTestAuthDB(t)
	admin := &models.User{ID: 1, Username: "admin", Role: "admin"}

	rr := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/zones/anything.", nil)
	r.SetPathValue("zone_id", "anything.")
	r = withTestUser(r, admin)

	called := false
	CheckZoneAccess(db)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		w.WriteHeader(http.StatusOK)
	})).ServeHTTP(rr, r)

	if rr.Code != http.StatusOK {
		t.Errorf("expected 200 for admin, got %d", rr.Code)
	}
	if !called {
		t.Error("admin must bypass the zone-access probe and reach the next handler")
	}
}

func TestCheckZoneAccess_NoZoneID_SkipsProbe(t *testing.T) {
	db := newTestAuthDB(t)
	user := &models.User{ID: 2, Username: "regular", Role: "user"}

	// No {zone_id} path value — handler-level filtering applies instead.
	rr := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/zones", nil)
	r = withTestUser(r, user)

	called := false
	CheckZoneAccess(db)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		w.WriteHeader(http.StatusOK)
	})).ServeHTTP(rr, r)

	if rr.Code != http.StatusOK {
		t.Errorf("expected 200 when no zone_id in URL, got %d", rr.Code)
	}
	if !called {
		t.Error("routes without zone_id must reach the next handler (handler-level filtering applies)")
	}
}

func TestCheckZoneAccess_UserWithAccess_Allowed(t *testing.T) {
	db := newTestAuthDB(t)
	userID := seedTestUser(t, db, "member", "user", true)
	seedZoneAccess(t, db, userID, "example.com.")

	user := &models.User{ID: userID, Username: "member", Role: "user"}
	rr := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/zones/example.com.", nil)
	r.SetPathValue("zone_id", "example.com.")
	r = withTestUser(r, user)

	called := false
	CheckZoneAccess(db)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		w.WriteHeader(http.StatusOK)
	})).ServeHTTP(rr, r)

	if rr.Code != http.StatusOK {
		t.Errorf("expected 200 for member with access, got %d (body: %s)", rr.Code, rr.Body.String())
	}
	if !called {
		t.Error("member with access must reach the next handler")
	}
}

// TestCheckZoneAccess_CanonicalizesZoneID is the single-canonicalization
// regression: grants, locks, PowerDNS calls and the audit trail all key on
// the canonical form (lowercase, trailing dot). A user granted
// "example.com." must no longer receive a 403 for "example.com" or
// "Example.COM.", and the downstream handler must observe the canonical
// value (it determines the zone-lock key).
func TestCheckZoneAccess_CanonicalizesZoneID(t *testing.T) {
	db := newTestAuthDB(t)
	userID := seedTestUser(t, db, "member", "user", true)
	seedZoneAccess(t, db, userID, "example.com.")

	user := &models.User{ID: userID, Username: "member", Role: "user"}

	serve := func(raw string) (*httptest.ResponseRecorder, string) {
		rr := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodGet, "/zones/"+raw, nil)
		r.SetPathValue("zone_id", raw)
		r = withTestUser(r, user)
		var seen string
		CheckZoneAccess(db)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			seen = r.PathValue("zone_id")
			w.WriteHeader(http.StatusOK)
		})).ServeHTTP(rr, r)
		return rr, seen
	}

	for _, variant := range []string{"example.com", "Example.COM.", "example.com."} {
		rr, seen := serve(variant)
		if rr.Code != http.StatusOK {
			t.Errorf("variant %q: expected 200 for member granted the canonical zone, got %d", variant, rr.Code)
		}
		if seen != "example.com." {
			t.Errorf("variant %q: downstream handler must observe the canonical zone ID, got %q", variant, seen)
		}
	}
}

func TestCheckZoneAccess_UserWithoutAccess_Forbidden(t *testing.T) {
	db := newTestAuthDB(t)
	// Seed access for user 5, then log in as user 6 — no shared group.
	otherID := seedTestUser(t, db, "other", "user", true)
	seedZoneAccess(t, db, otherID, "secret.example.com.")

	userID := seedTestUser(t, db, "outsider", "user", true)
	user := &models.User{ID: userID, Username: "outsider", Role: "user"}

	rr := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/zones/secret.example.com.", nil)
	r.SetPathValue("zone_id", "secret.example.com.")
	r = withTestUser(r, user)

	called := false
	CheckZoneAccess(db)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		w.WriteHeader(http.StatusOK)
	})).ServeHTTP(rr, r)

	if rr.Code != http.StatusForbidden {
		t.Errorf("expected 403 for outsider, got %d", rr.Code)
	}
	if called {
		t.Error("outsider must NOT reach the next handler")
	}
}

// TestCheckZoneAccess_CancelledContext_Forbidden is the L-8 regression test:
// the probe MUST honour r.Context() so a client disconnect (or any caller that
// cancels the request context) aborts the in-flight QueryRow instead of
// running to completion. Previously the middleware used db.QueryRow(...) with
// no context, so a cancelled request still consumed the single SQLite writer
// connection until the SELECT returned. With QueryRowContext(r.Context(),
// ...) the cancelled Scan surfaces a non-nil error → 403. This test would
// fail (return 200) if the middleware regressed back to the contextless call.
func TestCheckZoneAccess_CancelledContext_Forbidden(t *testing.T) {
	db := newTestAuthDB(t)
	userID := seedTestUser(t, db, "member", "user", true)
	seedZoneAccess(t, db, userID, "example.com.")

	user := &models.User{ID: userID, Username: "member", Role: "user"}

	// Build a request whose context is already cancelled but still carries
	// the user, exactly like the Auth middleware would have populated before
	// the downstream client went away.
	ctx := context.WithValue(context.Background(), UserContextKey, user)
	ctx, cancel := context.WithCancel(ctx)
	cancel()

	rr := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/zones/example.com.", nil)
	r.SetPathValue("zone_id", "example.com.")
	r = r.WithContext(ctx)

	called := false
	CheckZoneAccess(db)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		w.WriteHeader(http.StatusOK)
	})).ServeHTTP(rr, r)

	if rr.Code != http.StatusForbidden {
		t.Errorf("expected 403 when request context is cancelled (probe must abort), got %d", rr.Code)
	}
	if called {
		t.Error("next handler must not run when the access probe is aborted by context cancellation")
	}
}

// TestCheckZoneAccess_DBError_FailsClosed500 is the regression test for the
// swallowed-DB-error flaw: a genuine DB fault (here a closed connection) MUST
// NOT collapse into an indistinguishable 403. It fails closed (the next
// handler never runs) but surfaces as a 500 and is logged, so an operator can
// tell a DB outage from a stream of legitimate denials. ErrNoRows (genuine
// denial) and context cancellation still return 403 (covered by the tests
// above).
func TestCheckZoneAccess_DBError_FailsClosed500(t *testing.T) {
	db := newTestAuthDB(t)
	userID := seedTestUser(t, db, "member", "user", true)
	seedZoneAccess(t, db, userID, "example.com.")

	user := &models.User{ID: userID, Username: "member", Role: "user"}

	// Simulate a DB outage: closing the connection makes the access probe
	// return a non-ErrNoRows, non-context error.
	db.Close()

	rr := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/zones/example.com.", nil)
	r.SetPathValue("zone_id", "example.com.")
	r = withTestUser(r, user)

	called := false
	CheckZoneAccess(db)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		w.WriteHeader(http.StatusOK)
	})).ServeHTTP(rr, r)

	if called {
		t.Error("next handler must not run when the access probe fails (fail-closed)")
	}
	if rr.Code != http.StatusInternalServerError {
		t.Errorf("expected 500 on DB error (not an indistinguishable 403), got %d", rr.Code)
	}
}

// TestCheckZoneAccess_APIRequestsUseJSONEnvelope locks the API variant of the
// zone gate: on /api/v1 routes its rejections must use the standard JSON
// envelope like every other API error. An API client used to receive
// text/plain exclusively from middleware rejections (401 nil user, 403
// denial, 500 lookup failure).
func TestCheckZoneAccess_APIRequestsUseJSONEnvelope(t *testing.T) {
	db := newTestAuthDB(t)
	owner := seedTestUser(t, db, "zoneowner", "user", true)
	seedZoneAccess(t, db, owner, "granted.example.")

	serve := func(r *http.Request) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		CheckZoneAccess(db)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		})).ServeHTTP(w, r)
		return w
	}

	// 401 — nil user on an API path.
	w := serve(httptest.NewRequest(http.MethodGet, "/api/v1/zones/granted.example./records", nil))
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("nil user: expected 401, got %d", w.Code)
	}
	if ct := w.Header().Get("Content-Type"); ct != "application/json" {
		t.Fatalf("nil user: expected application/json, got %q", ct)
	}
	assertAPIErrorEnvelope(t, w, "UNAUTHORIZED")

	// 403 — authenticated non-admin without a grant.
	other := seedTestUser(t, db, "zoneoutsider", "user", true)
	r := httptest.NewRequest(http.MethodGet, "/api/v1/zones/granted.example./records", nil)
	r.SetPathValue("zone_id", "granted.example.")
	r = withTestUser(r, &models.User{ID: other, Username: "zoneoutsider", Role: "user"})
	w = serve(r)
	if w.Code != http.StatusForbidden {
		t.Fatalf("denied user: expected 403, got %d", w.Code)
	}
	assertAPIErrorEnvelope(t, w, "FORBIDDEN")

	// 500 — lookup failure (broken table) fails closed with the envelope.
	broken := newTestAuthDB(t)
	if _, err := broken.Exec("DROP TABLE zone_group_zones"); err != nil {
		t.Fatalf("drop zone_group_zones: %v", err)
	}
	r = httptest.NewRequest(http.MethodGet, "/api/v1/zones/granted.example./records", nil)
	r.SetPathValue("zone_id", "granted.example.")
	r = withTestUser(r, &models.User{ID: owner, Username: "zoneowner", Role: "user"})
	w = httptest.NewRecorder()
	CheckZoneAccess(broken)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})).ServeHTTP(w, r)
	if w.Code != http.StatusInternalServerError {
		t.Fatalf("db error: expected 500, got %d", w.Code)
	}
	assertAPIErrorEnvelope(t, w, "INTERNAL_ERROR")
}

// TestCheckZoneAccess_CanonicalizesZoneIDForAllRoles locks the
// canonicalisation-before-shortcut contract: the {zone_id} path value must be
// rewritten to its canonical form (lowercase, trailing dot) BEFORE the
// CanManageDNS short-circuit, so admins and operators — who skip the grant
// probe entirely — still hand a canonical zone ID to the downstream handler
// (it determines the per-zone lock key, the PowerDNS path and the audit key).
func TestCheckZoneAccess_CanonicalizesZoneIDForAllRoles(t *testing.T) {
	db := newTestAuthDB(t)

	// No grants are seeded on purpose: the pass must come from the role
	// short-circuit alone, exactly like the existing admin/operator tests.
	serve := func(user *models.User) (*httptest.ResponseRecorder, string) {
		rr := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodGet, "/zones/Example.COM", nil)
		r.SetPathValue("zone_id", "Example.COM")
		r = withTestUser(r, user)
		var seen string
		CheckZoneAccess(db)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			seen = r.PathValue("zone_id")
			w.WriteHeader(http.StatusOK)
		})).ServeHTTP(rr, r)
		return rr, seen
	}

	for _, tc := range []struct {
		role string
		user *models.User
	}{
		{"admin", &models.User{ID: 1, Username: "admin", Role: "admin"}},
		{"operator", &models.User{ID: 3, Username: "operator", Role: "operator"}},
	} {
		rr, seen := serve(tc.user)
		if rr.Code != http.StatusOK {
			t.Errorf("%s: expected 200, got %d (body: %s)", tc.role, rr.Code, rr.Body.String())
		}
		if seen != "example.com." {
			t.Errorf("%s: downstream handler must observe the canonical zone ID, got %q", tc.role, seen)
		}
	}
}

// TestCanonicalizeZoneID_CanonicalizesPathValue characterizes the exported
// wrapper mounted on admin-only zone routes (which skip CheckZoneAccess):
// whatever spelling the client used ("Example.COM", "example.com",
// "Example.COM."), the downstream handler must observe the canonical
// {zone_id} (lowercase, trailing dot) — it determines the per-zone lock
// key, the PowerDNS path and the audit key.
func TestCanonicalizeZoneID_CanonicalizesPathValue(t *testing.T) {
	serve := func(raw string) (int, string) {
		rr := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodGet, "/zones/"+raw, nil)
		r.SetPathValue("zone_id", raw)
		var seen string
		CanonicalizeZoneID()(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			seen = r.PathValue("zone_id")
			w.WriteHeader(http.StatusOK)
		})).ServeHTTP(rr, r)
		return rr.Code, seen
	}

	for _, variant := range []string{"Example.COM", "example.com", "Example.COM.", "example.com."} {
		code, seen := serve(variant)
		if code != http.StatusOK {
			t.Errorf("variant %q: expected 200, got %d", variant, code)
		}
		if seen != "example.com." {
			t.Errorf("variant %q: downstream handler must observe the canonical zone ID, got %q", variant, seen)
		}
	}
}

// TestCanonicalizeZoneID_EmptyZoneID locks the no-op contract for routes
// without a {zone_id} parameter: the wrapper must pass the request through
// untouched instead of panicking on the missing path value.
func TestCanonicalizeZoneID_EmptyZoneID(t *testing.T) {
	rr := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/zones", nil)

	called := false
	CanonicalizeZoneID()(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		if got := r.PathValue("zone_id"); got != "" {
			t.Errorf("a route without {zone_id} must keep an empty path value, got %q", got)
		}
		w.WriteHeader(http.StatusOK)
	})).ServeHTTP(rr, r)

	if rr.Code != http.StatusOK {
		t.Errorf("expected 200, got %d", rr.Code)
	}
	if !called {
		t.Error("next handler must be called when the route carries no zone_id")
	}
}

// TestCanonicalizeZoneID_RejectsInvalidZoneID is the defense-in-depth pin:
// a dot-only or empty-label zone id would reach the PowerDNS URL path as a
// traversal-looking dot segment (url.PathEscape passes "." and ".." through
// verbatim), so the middleware must reject it with 400 before any downstream
// consumer sees it. Valid ids must still canonicalize and pass.
func TestCanonicalizeZoneID_RejectsInvalidZoneID(t *testing.T) {
	serve := func(raw string) (int, string) {
		rr := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodGet, "/zones/"+raw, nil)
		r.SetPathValue("zone_id", raw)
		var seen string
		CanonicalizeZoneID()(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			seen = r.PathValue("zone_id")
			w.WriteHeader(http.StatusOK)
		})).ServeHTTP(rr, r)
		return rr.Code, seen
	}

	for _, raw := range []string{"..", ".", "example..com"} {
		code, seen := serve(raw)
		if code != http.StatusBadRequest {
			t.Errorf("zone_id %q: expected 400, got %d (body: %s)", raw, code, seen)
		}
		if seen != "" {
			t.Errorf("zone_id %q: next handler must not run, saw %q", raw, seen)
		}
	}
}

// TestCanonicalizeZoneID_RejectsInvalidZoneID_APIPath pins the API branch of
// the rejection: an API-shaped request gets the JSON envelope with the
// string code, not the plain-text body.
func TestCanonicalizeZoneID_RejectsInvalidZoneID_APIPath(t *testing.T) {
	rr := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/api/v1/zones/..", nil)
	r.Header.Set("Accept", "application/json")
	r.SetPathValue("zone_id", "..")
	CanonicalizeZoneID()(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("next handler must not run for an invalid zone id")
	})).ServeHTTP(rr, r)

	if rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d: %s", rr.Code, rr.Body.String())
	}
	if ct := rr.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Errorf("API rejection must be JSON, got Content-Type %q", ct)
	}
	if !strings.Contains(rr.Body.String(), "VALIDATION_ERROR") {
		t.Errorf("envelope must carry the VALIDATION_ERROR code, got %q", rr.Body.String())
	}
}

// Regression: canonicalization still applies to legitimate ids.
func TestCanonicalizeZoneID_CanonicalizesLegitIDs(t *testing.T) {
	serve := func(raw string) (int, string) {
		rr := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodGet, "/zones/"+raw, nil)
		r.SetPathValue("zone_id", raw)
		var seen string
		CanonicalizeZoneID()(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			seen = r.PathValue("zone_id")
			w.WriteHeader(http.StatusOK)
		})).ServeHTTP(rr, r)
		return rr.Code, seen
	}

	for _, tc := range []struct{ in, want string }{
		{"Example.COM", "example.com."},
		{"example.com.", "example.com."},
	} {
		code, seen := serve(tc.in)
		if code != http.StatusOK {
			t.Errorf("zone_id %q: expected 200, got %d", tc.in, code)
		}
		if seen != tc.want {
			t.Errorf("zone_id %q: downstream handler must observe %q, got %q", tc.in, tc.want, seen)
		}
	}
}

// TestCheckZoneAccess_RejectsInvalidZoneID mirrors the rejection on the
// user-accessible gate: an invalid zone id is refused before the grant probe,
// for every role (admins/operators included — nothing legitimate
// canonicalizes to a dot-only or empty-label id).
func TestCheckZoneAccess_RejectsInvalidZoneID(t *testing.T) {
	db := newTestAuthDB(t)

	serve := func(user *models.User, raw string) (int, string) {
		rr := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodGet, "/zones/"+raw, nil)
		r.SetPathValue("zone_id", raw)
		r = withTestUser(r, user)
		var seen string
		CheckZoneAccess(db)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			seen = r.PathValue("zone_id")
			w.WriteHeader(http.StatusOK)
		})).ServeHTTP(rr, r)
		return rr.Code, seen
	}

	users := map[string]*models.User{
		"admin":    {ID: 1, Username: "admin", Role: "admin"},
		"operator": {ID: 3, Username: "operator", Role: "operator"},
	}
	for role, user := range users {
		for _, raw := range []string{"..", ".", "example..com."} {
			code, seen := serve(user, raw)
			if code != http.StatusBadRequest {
				t.Errorf("%s with zone_id %q: expected 400, got %d", role, raw, code)
			}
			if seen != "" {
				t.Errorf("%s with zone_id %q: next handler must not run, saw %q", role, raw, seen)
			}
		}
	}

	// Regression: a legitimate id still passes and canonicalizes.
	code, seen := serve(users["admin"], "Example.COM")
	if code != http.StatusOK || seen != "example.com." {
		t.Errorf("admin with zone_id %q: expected 200 + canonical id, got %d / %q", "Example.COM", code, seen)
	}
}

// --- M7: RFC 2317 zones (zone id carries a "/") ---------------------------
//
// chi routes on URL.RawPath when it is non-empty (vendor chi/v5 mux.go
// routeHTTP), so a zone id whose "/" travelled percent-encoded (%2F) reaches
// the zone middlewares still encoded. The middleware must percent-decode the
// {zone_id} path value exactly once — gated on RawPath — before
// canonicalisation, so authorization, the per-zone lock, the PowerDNS path
// and the audit trail all key on the real zone id.

const (
	// rfc2317ZoneID is the canonical RFC 2317 reverse-delegation zone id.
	rfc2317ZoneID = "0/25.2.0.192.in-addr.arpa."
	// rfc2317ZoneIDEncoded is rfc2317ZoneID as it must appear in a request
	// target: the "/" has to travel percent-encoded or chi would parse it as
	// a segment separator.
	rfc2317ZoneIDEncoded = "0%2F25.2.0.192.in-addr.arpa."
)

// rfc2317RawPathRequest builds the request chi hands to the zone middlewares
// for a {zone_id} spelled with %2F: net/http decodes %2F into URL.Path but
// keeps the original spelling in URL.RawPath, and chi routes on RawPath when
// it is non-empty, so the {zone_id} path value arrives still percent-encoded
// — exactly what the SetPathValue call reproduces here.
func rfc2317RawPathRequest(t *testing.T, method, target, rawZoneSegment string) *http.Request {
	t.Helper()
	r := httptest.NewRequest(method, target, nil)
	if r.URL.RawPath == "" {
		t.Fatalf("harness: target %q must populate URL.RawPath — chi routes on it when non-empty", target)
	}
	r.SetPathValue("zone_id", rawZoneSegment)
	return r
}

// TestCanonicalizeZoneID_DecodesPercentEncodedZoneID is the M7 regression:
// the %2F-spelled zone id must be percent-decoded (exactly once) before
// canonicalisation, so the downstream handler observes the decoded canonical
// form — the value that keys the per-zone lock, the PowerDNS path and the
// audit trail.
func TestCanonicalizeZoneID_DecodesPercentEncodedZoneID(t *testing.T) {
	rr := httptest.NewRecorder()
	r := rfc2317RawPathRequest(t, http.MethodGet, "/zones/"+rfc2317ZoneIDEncoded, rfc2317ZoneIDEncoded)

	var seen string
	CanonicalizeZoneID()(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = r.PathValue("zone_id")
		w.WriteHeader(http.StatusOK)
	})).ServeHTTP(rr, r)

	if rr.Code != http.StatusOK {
		t.Errorf("expected 200, got %d (body: %s)", rr.Code, rr.Body.String())
	}
	if seen != rfc2317ZoneID {
		t.Errorf("downstream handler must observe the decoded canonical zone ID %q, got %q", rfc2317ZoneID, seen)
	}
}

// TestCheckZoneAccess_DecodesPercentEncodedZoneID mirrors the decode on the
// user-accessible gate: an admin (who skips the grant probe) must still hand
// the DECODED canonical id downstream, and a non-admin whose grant is stored
// canonical must pass the probe for the %2F-spelled URL — an undecoded probe
// keys on the wrong spelling and the grant misses (403).
func TestCheckZoneAccess_DecodesPercentEncodedZoneID(t *testing.T) {
	db := newTestAuthDB(t)

	serve := func(user *models.User) (*httptest.ResponseRecorder, string) {
		rr := httptest.NewRecorder()
		r := rfc2317RawPathRequest(t, http.MethodGet, "/zones/"+rfc2317ZoneIDEncoded, rfc2317ZoneIDEncoded)
		r = withTestUser(r, user)
		var seen string
		CheckZoneAccess(db)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			seen = r.PathValue("zone_id")
			w.WriteHeader(http.StatusOK)
		})).ServeHTTP(rr, r)
		return rr, seen
	}

	t.Run("admin skips probe but hands the decoded id downstream", func(t *testing.T) {
		rr, seen := serve(&models.User{ID: 1, Username: "admin", Role: "admin"})
		if rr.Code != http.StatusOK {
			t.Errorf("expected 200 for admin, got %d (body: %s)", rr.Code, rr.Body.String())
		}
		if seen != rfc2317ZoneID {
			t.Errorf("downstream handler must observe the decoded canonical zone ID %q, got %q", rfc2317ZoneID, seen)
		}
	})

	t.Run("granted non-admin passes for the %2F-spelled URL", func(t *testing.T) {
		userID := seedTestUser(t, db, "rfc2317member", "user", true)
		seedZoneAccess(t, db, userID, rfc2317ZoneID) // grant stored canonical
		rr, seen := serve(&models.User{ID: userID, Username: "rfc2317member", Role: "user"})
		if rr.Code != http.StatusOK {
			t.Errorf("expected 200 for member granted the canonical zone, got %d (body: %s)", rr.Code, rr.Body.String())
		}
		if seen != rfc2317ZoneID {
			t.Errorf("downstream handler must observe the decoded canonical zone ID %q, got %q", rfc2317ZoneID, seen)
		}
	})
}

// TestCanonicalizeZoneID_UnescapeError_BadRequest pins the decode-error
// contract: a {zone_id} segment that is not valid percent-encoding must be
// refused with an unconditional 400 BEFORE any validity or authorization
// logic. The IsValidZoneID re-check must NOT see it ("%zz" passes that
// predicate, so routing the decode error through rejectInvalidZoneID would
// wave it through).
func TestCanonicalizeZoneID_UnescapeError_BadRequest(t *testing.T) {
	rr := httptest.NewRecorder()
	// httptest.NewRequest rejects invalid escapes at parse time, so build the
	// URL fields explicitly — the shape chi's RawPath routing would produce.
	r := httptest.NewRequest(http.MethodGet, "/zones/x", nil)
	r.URL.Path = "/zones/x"
	r.URL.RawPath = "/zones/%zz"
	r.SetPathValue("zone_id", "%zz")

	CanonicalizeZoneID()(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("next handler must not run when the zone id cannot be percent-decoded")
	})).ServeHTTP(rr, r)

	if rr.Code != http.StatusBadRequest {
		t.Errorf("expected 400 for an undecodable zone id, got %d (body: %s)", rr.Code, rr.Body.String())
	}
	if body := rr.Body.String(); body != "invalid zone id\n" {
		t.Errorf("web rejection must keep the plain-text body %q, got %q", "invalid zone id\n", body)
	}
}

// TestCheckZoneAccess_UnescapeError_BadRequest is the same contract on the
// user-accessible gate, exercised with an ADMIN user so the rejection cannot
// be mistaken for an authorization outcome: the decode error maps to 400
// before the CanManageDNS shortcut.
func TestCheckZoneAccess_UnescapeError_BadRequest(t *testing.T) {
	db := newTestAuthDB(t)
	admin := &models.User{ID: 1, Username: "admin", Role: "admin"}

	rr := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/zones/x", nil)
	r.URL.Path = "/zones/x"
	r.URL.RawPath = "/zones/%zz"
	r.SetPathValue("zone_id", "%zz")
	r = withTestUser(r, admin)

	CheckZoneAccess(db)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("next handler must not run when the zone id cannot be percent-decoded")
	})).ServeHTTP(rr, r)

	if rr.Code != http.StatusBadRequest {
		t.Errorf("expected 400 for an undecodable zone id (admin user, so authz cannot be the reason), got %d", rr.Code)
	}
}

// TestCanonicalizeZoneID_UnescapeError_APIEnvelope pins the API branch of the
// decode-error rejection: the standard JSON envelope with the string
// VALIDATION_ERROR code, not a plain-text body.
func TestCanonicalizeZoneID_UnescapeError_APIEnvelope(t *testing.T) {
	rr := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/api/v1/zones/x", nil)
	r.URL.Path = "/api/v1/zones/x"
	r.URL.RawPath = "/api/v1/zones/%zz"
	r.Header.Set("Accept", "application/json")
	r.SetPathValue("zone_id", "%zz")

	CanonicalizeZoneID()(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("next handler must not run when the zone id cannot be percent-decoded")
	})).ServeHTTP(rr, r)

	if rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d: %s", rr.Code, rr.Body.String())
	}
	if ct := rr.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Errorf("API rejection must be JSON, got Content-Type %q", ct)
	}
	assertAPIErrorEnvelope(t, rr, "VALIDATION_ERROR")
}

// TestCanonicalizeZoneID_DoubleEncodedPercent_PassesThrough guards the
// RawPath gate: a zone id whose percent sign was itself encoded
// ("0%252F25..." on the wire) arrives with URL.RawPath EMPTY (net/http only
// keeps RawPath when it differs from the re-encoded Path), so the middleware
// must NOT decode — the literal "%2F" spelling IS the zone id. Decoding here
// would alias a different, literal-percent zone onto the slash zone. (The
// lowercase hex in the expected value is NormalizeZoneName's pre-existing
// lowercasing, not decoding: canonicalisation always lowercases the id.)
func TestCanonicalizeZoneID_DoubleEncodedPercent_PassesThrough(t *testing.T) {
	rr := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/zones/0%252F25.2.0.192.in-addr.arpa.", nil)
	if r.URL.RawPath != "" {
		t.Fatalf("harness: a double-encoded target must leave URL.RawPath empty, got %q", r.URL.RawPath)
	}
	r.SetPathValue("zone_id", "0%2F25.2.0.192.in-addr.arpa.") // chi reads the segment from the decoded Path

	var seen string
	CanonicalizeZoneID()(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = r.PathValue("zone_id")
		w.WriteHeader(http.StatusOK)
	})).ServeHTTP(rr, r)

	if rr.Code != http.StatusOK {
		t.Errorf("expected 200, got %d (body: %s)", rr.Code, rr.Body.String())
	}
	if seen == rfc2317ZoneID {
		t.Errorf("a %%252F-spelled zone id must NOT be decoded onto the slash zone %q", rfc2317ZoneID)
	}
	if seen != "0%2f25.2.0.192.in-addr.arpa." {
		t.Errorf("a zone id with empty RawPath must keep its literal-percent spelling (lowercased by canonicalisation), got %q", seen)
	}
}

// TestCanonicalizeZoneID_LiteralPercent_PassesThrough is the compatibility
// pin for zone ids containing a literal percent sign (spelled %25 on the
// wire): with no RawPath the middleware must not decode and must not reject
// residual percents — such ids are legitimate today and stay untouched.
func TestCanonicalizeZoneID_LiteralPercent_PassesThrough(t *testing.T) {
	rr := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/zones/foo%25bar.example.", nil)
	if r.URL.RawPath != "" {
		t.Fatalf("harness: a %%25-encoded target must leave URL.RawPath empty, got %q", r.URL.RawPath)
	}
	r.SetPathValue("zone_id", "foo%bar.example.")

	var seen string
	CanonicalizeZoneID()(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = r.PathValue("zone_id")
		w.WriteHeader(http.StatusOK)
	})).ServeHTTP(rr, r)

	if rr.Code != http.StatusOK {
		t.Errorf("expected 200, got %d (body: %s)", rr.Code, rr.Body.String())
	}
	if seen != "foo%bar.example." {
		t.Errorf("a literal-percent zone id must pass through unchanged, got %q", seen)
	}
}

// TestCanonicalizeZoneID_EncodedDotOnly_Rejected locks the
// decode-then-validate ORDER: "%2E%2E" decodes to ".." which the existing
// dot-only rejection (rejectInvalidZoneID via IsValidZoneID) must still
// catch — the decode happens BEFORE the validity re-check, never after.
func TestCanonicalizeZoneID_EncodedDotOnly_Rejected(t *testing.T) {
	rr := httptest.NewRecorder()
	r := rfc2317RawPathRequest(t, http.MethodGet, "/zones/%2E%2E", "%2E%2E")

	CanonicalizeZoneID()(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("next handler must not run for an encoded dot-only zone id")
	})).ServeHTTP(rr, r)

	if rr.Code != http.StatusBadRequest {
		t.Errorf("expected 400 for the encoded dot-only id, got %d (body: %s)", rr.Code, rr.Body.String())
	}
}

// TestCheckZoneAccess_OperatorWithoutGrant_Passes is the operator fast-path
// contract: the DNS operator role may manage every zone, so a zone-scoped
// route must pass the operator through WITHOUT a group grant — exactly like
// the admin skip-probe, and unlike a plain user, who still needs the grant
// (covered by TestCheckZoneAccess_UserWithoutAccess_Forbidden).
func TestCheckZoneAccess_OperatorWithoutGrant_Passes(t *testing.T) {
	db := newTestAuthDB(t)
	// Deliberately no seedZoneAccess for this user: the pass must not depend
	// on a zone_group membership row.
	operator := &models.User{ID: 3, Username: "operator", Role: "operator"}

	rr := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/zones/example.com.", nil)
	r.SetPathValue("zone_id", "example.com.")
	r = withTestUser(r, operator)

	called := false
	CheckZoneAccess(db)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		w.WriteHeader(http.StatusOK)
	})).ServeHTTP(rr, r)

	if rr.Code != http.StatusOK {
		t.Errorf("expected 200 for operator on a zone route without a grant, got %d (body: %s)", rr.Code, rr.Body.String())
	}
	if !called {
		t.Error("operator must pass the zone-access gate without a group grant")
	}
}
