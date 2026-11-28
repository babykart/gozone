package handlers

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/babykart/gozone/internal/middleware"
	"github.com/babykart/gozone/internal/models"
	"github.com/babykart/gozone/internal/testutil"
)

// seedOperatorUser inserts an enabled "operator"-role user and returns the
// in-memory user for the request context. The role string is stored as
// submitted (the users.role column is free-form); the operator semantics are
// owned by the models/handler layer.
func seedOperatorUser(t *testing.T, h *Handler) *models.User {
	t.Helper()
	id := testutil.SeedTestUser(t, h.DB, "operator", "operatorpass", "operator", true)
	return &models.User{ID: id, Username: "operator", Email: "operator@test.local", Role: "operator"}
}

// TestOperator_CanReachCreateZonePage pins the handler-level contract of the
// operator role: the zone creation page must render for an operator. The
// handler itself carries no admin gate (the router owns that decision), so
// this asserts the operator user flows through render() and the template
// without an authorisation stop.
func TestOperator_CanReachCreateZonePage(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)
	operator := seedOperatorUser(t, h)

	ctx := context.WithValue(context.Background(), middleware.UserContextKey, operator)
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/zones/new", nil)
	r = r.WithContext(ctx)
	h.CreateZonePage(w, r)

	if w.Code != http.StatusOK {
		t.Errorf("operator GET /zones/new: expected 200, got %d", w.Code)
	}
}

// TestOperator_CanListTSIGKeys pins that the TSIG keys listing page renders
// for an operator-role user (the mock PDNS answers with an empty key list).
func TestOperator_CanListTSIGKeys(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)
	operator := seedOperatorUser(t, h)

	ctx := context.WithValue(context.Background(), middleware.UserContextKey, operator)
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/tsigkeys", nil)
	r = r.WithContext(ctx)
	h.ListTSIGKeys(w, r)

	if w.Code != http.StatusOK {
		t.Errorf("operator GET /tsigkeys: expected 200, got %d", w.Code)
	}
	if !strings.Contains(w.Body.String(), "TSIG Keys") {
		t.Errorf("expected the TSIG keys page to render, got: %s", w.Body.String())
	}
}

// TestOperator_ActivityPage_OwnAndZoneEntries is the operator-role
// visibility test: an operator (a DNS-management role, not admin) sees the
// global activity log restricted to zone-scoped rows plus their OWN non-zone
// DNS-management writes (TSIG keys, templates — actions that carry no
// zone_id); other users' non-zone rows (accounts, logins) stay hidden.
func TestOperator_ActivityPage_OwnAndZoneEntries(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)
	operator := seedOperatorUser(t, h)
	otherID := testutil.SeedTestUser(t, h.DB, "bob", "bobpass", "user", true)

	seedActivity := func(userID int64, zoneID, action string) {
		t.Helper()
		var zoneArg interface{}
		if zoneID != "" {
			zoneArg = zoneID
		}
		if _, err := h.DB.Exec(
			`INSERT INTO activity_logs (user_id, zone_id, action, details, created_at) VALUES (?, ?, ?, ?, CURRENT_TIMESTAMP)`,
			userID, zoneArg, action, "activity page visibility seed",
		); err != nil {
			t.Fatalf("seed %q: %v", action, err)
		}
	}
	seedActivity(otherID, "example.com.", "zone_op_action")
	seedActivity(operator.ID, "", "operator_own_action")
	seedActivity(otherID, "", "other_user_login")

	ctx := context.WithValue(context.Background(), middleware.UserContextKey, operator)
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/activity", nil)
	r = r.WithContext(ctx)
	h.ActivityPage(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("operator GET /activity: expected 200, got %d", w.Code)
	}
	body := w.Body.String()
	if !strings.Contains(body, "zone_op_action") {
		t.Errorf("operator must see zone-scoped activity entries, body: %s", body)
	}
	if !strings.Contains(body, "operator_own_action") {
		t.Errorf("operator must see their own non-zone activity entries (TSIG-key/template writes carry no zone), body: %s", body)
	}
	if strings.Contains(body, "other_user_login") {
		t.Errorf("operator must not see other users' non-zone activity entries (accounts and logins are outside the role), body: %s", body)
	}
}
