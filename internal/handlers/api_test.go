package handlers

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/babykart/gozone/internal/middleware"
	"github.com/babykart/gozone/internal/models"
	"github.com/babykart/gozone/internal/testutil"
)

// apiAuditRow loads the single activity_logs row for an action (user_id,
// details, old_value, new_value), failing when the row count differs.
func apiAuditRow(t *testing.T, h *Handler, action string) (userID sql.NullInt64, details, oldValue, newValue string) {
	t.Helper()
	var count int
	h.DB.QueryRow(`SELECT COUNT(*) FROM activity_logs WHERE action = ?`, action).Scan(&count)
	if count != 1 {
		t.Fatalf("expected exactly 1 %s activity log row, got %d", action, count)
	}
	h.DB.QueryRow(`SELECT user_id, details, old_value, new_value FROM activity_logs WHERE action = ?`, action).
		Scan(&userID, &details, &oldValue, &newValue)
	return userID, details, oldValue, newValue
}

// withTestAdmin returns r with an authenticated DNS-admin user in its
// context, mirroring what middleware.APIKeyAuth injects in production: the
// REST API handlers pass middleware.GetUser(r) straight into the dnsops
// service, which fails closed on a nil user, so tests invoking handlers
// directly (no middleware) must inject the user themselves. An
// already-authenticated request is returned unchanged. The admin is seeded
// once per test database (looked up by name on subsequent calls) so audit
// rows satisfy the activity_logs user_id foreign key and attribute to a real
// user; an admin behaves identically to the pre-fail-closed nil caller on
// every path these tests exercise.
func withTestAdmin(t *testing.T, h *Handler, r *http.Request) *http.Request {
	t.Helper()
	if middleware.GetUser(r) != nil {
		return r
	}
	var id int64
	if err := h.DB.QueryRow(`SELECT id FROM users WHERE username = 'admin'`).Scan(&id); err != nil {
		id = testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)
	}
	ctx := context.WithValue(r.Context(), middleware.UserContextKey,
		&models.User{ID: id, Username: "admin", Role: "admin"})
	return r.WithContext(ctx)
}

// captureRRSets decodes the rrsets PowerDNS receives in a PATCH body.
func captureRRSets(t *testing.T, got *[]models.RRSet) func(http.ResponseWriter, *http.Request) {
	t.Helper()
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPatch {
			var payload struct {
				RRSets []models.RRSet `json:"rrsets"`
			}
			if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
				t.Errorf("decode PATCH body: %v", err)
			}
			*got = payload.RRSets
			w.WriteHeader(http.StatusNoContent)
			return
		}
		// Non-PATCH (e.g. the GET ListRecords that APICreateRecord now issues
		// to merge with the existing RRSet): return an empty rrsets list so the
		// client unmarshals cleanly.
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"rrsets":[]}`)) // #nosec G104 -- test helper
	}
}

func jsonBody(s string) *strings.Reader {
	return strings.NewReader(s)
}

// patchStage404PDNS routes GET (fetch / audit snapshot) to a successful empty
// zone and the PATCH write itself to a PowerDNS 404 — the fixture for the
// PATCH-stage error-code tests below. The service tags the failure
// StageError{StagePatch} wrapping pdns.ErrNotFound; the REST mapping must
// answer 404 RECORD_NOT_FOUND (the fetch-stage 404, tagged StageFetch, is a
// missing ZONE and maps to ZONE_NOT_FOUND — see
// TestAPICreateRecord_MissingZoneIs404).
func patchStage404PDNS(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"rrsets":[]}`)) // #nosec G104 -- test helper
		return
	}
	w.WriteHeader(http.StatusNotFound)
	w.Write([]byte(`{"error":"Not Found"}`)) // #nosec G104 -- test helper
}
