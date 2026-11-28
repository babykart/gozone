package handlers

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/babykart/gozone/internal/models"
	"github.com/babykart/gozone/internal/testutil"
)

func TestAddMemberToGroup(t *testing.T) {
	t.Parallel()
	h, srv := newTestHandlerWithPDNS(t, pdnsEmptyHandler())
	defer srv.Close()

	groupID := seedGroup(t, h, "test-group", "")
	userID := seedUserWithHash(t, h, "memberuser", "pass", "user")

	user := seedAdminUser(t, h)
	w := httptest.NewRecorder()
	body := "user_id=" + strconv.FormatInt(userID, 10)
	r := httptest.NewRequest(http.MethodPost, "/groups/"+strconv.FormatInt(groupID, 10)+"/add-member", strings.NewReader(body))
	r.SetPathValue("group_id", strconv.FormatInt(groupID, 10))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r = withUserContext(r, user)
	h.AddMemberToGroup(w, r)

	if w.Code != http.StatusSeeOther {
		t.Errorf("expected 303 redirect, got %d", w.Code)
	}

	var count int
	h.DB.QueryRow(
		"SELECT COUNT(*) FROM zone_group_members WHERE group_id = ? AND user_id = ?",
		groupID, userID,
	).Scan(&count)
	if count != 1 {
		t.Error("expected member to be added")
	}
}

func TestRemoveMemberFromGroup(t *testing.T) {
	t.Parallel()
	h, srv := newTestHandlerWithPDNS(t, pdnsEmptyHandler())
	defer srv.Close()

	groupID := seedGroup(t, h, "test-group", "")
	userID := seedUserWithHash(t, h, "removemember", "pass", "user")

	h.DB.Exec("INSERT INTO zone_group_members (group_id, user_id) VALUES (?, ?)", groupID, userID)

	user := seedAdminUser(t, h)
	w := httptest.NewRecorder()
	body := "user_id=" + strconv.FormatInt(userID, 10)
	r := httptest.NewRequest(http.MethodPost, "/groups/"+strconv.FormatInt(groupID, 10)+"/remove-member", strings.NewReader(body))
	r.SetPathValue("group_id", strconv.FormatInt(groupID, 10))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r = withUserContext(r, user)
	h.RemoveMemberFromGroup(w, r)

	if w.Code != http.StatusSeeOther {
		t.Errorf("expected 303 redirect, got %d", w.Code)
	}

	var count int
	h.DB.QueryRow(
		"SELECT COUNT(*) FROM zone_group_members WHERE group_id = ? AND user_id = ?",
		groupID, userID,
	).Scan(&count)
	if count != 0 {
		t.Error("expected member to be removed")
	}
}

// TestAddMemberToGroup_InvalidUserID guards the id-validation contract: a non-numeric (or
// non-positive) user_id must yield HTTP 400 instead of leaking a driver-level
// error as 500 on Postgres. No row must be inserted.
func TestAddMemberToGroup_InvalidUserID(t *testing.T) {
	t.Parallel()
	h, srv := newTestHandlerWithPDNS(t, pdnsEmptyHandler())
	defer srv.Close()

	groupID := seedGroup(t, h, "test-group", "")

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}

	for _, bad := range []string{"abc", "", "-3", "0", "1.5"} {
		w := httptest.NewRecorder()
		body := "user_id=" + bad
		r := httptest.NewRequest(http.MethodPost, "/groups/"+strconv.FormatInt(groupID, 10)+"/add-member", strings.NewReader(body))
		r.SetPathValue("group_id", strconv.FormatInt(groupID, 10))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r = withUserContext(r, user)
		h.AddMemberToGroup(w, r)

		if w.Code != http.StatusBadRequest {
			t.Errorf("user_id=%q: expected 400, got %d", bad, w.Code)
		}
	}

	var n int
	h.DB.QueryRow("SELECT COUNT(*) FROM zone_group_members WHERE group_id = ?", groupID).Scan(&n)
	if n != 0 {
		t.Errorf("expected 0 members inserted for invalid user_ids, got %d", n)
	}
}

// TestAddMemberToGroup_NonExistentUser guards the existence check (single-add path):
// a numeric but non-existent user_id must yield a clear 400 and insert nothing,
// rather than being silently dropped by InsertIgnore (FK violation).
func TestAddMemberToGroup_NonExistentUser(t *testing.T) {
	t.Parallel()
	h, srv := newTestHandlerWithPDNS(t, pdnsEmptyHandler())
	defer srv.Close()

	groupID := seedGroup(t, h, "test-group", "")

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	w := httptest.NewRecorder()
	body := "user_id=999999" // numeric, valid format, but does not exist
	r := httptest.NewRequest(http.MethodPost, "/groups/"+strconv.FormatInt(groupID, 10)+"/add-member", strings.NewReader(body))
	r.SetPathValue("group_id", strconv.FormatInt(groupID, 10))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r = withUserContext(r, user)
	h.AddMemberToGroup(w, r)

	if w.Code != http.StatusBadRequest {
		t.Errorf("expected 400 for non-existent user, got %d", w.Code)
	}
	if !strings.Contains(w.Body.String(), "User does not exist") {
		t.Errorf("expected 'User does not exist' message, got %s", w.Body.String())
	}

	var n int
	h.DB.QueryRow("SELECT COUNT(*) FROM zone_group_members WHERE group_id = ?", groupID).Scan(&n)
	if n != 0 {
		t.Errorf("expected 0 members inserted for non-existent user, got %d", n)
	}
}

// TestRemoveMemberFromGroup_InvalidUserID is the remove counterpart: a
// non-numeric user_id must yield 400, not a 500 driver error.
func TestRemoveMemberFromGroup_InvalidUserID(t *testing.T) {
	t.Parallel()
	h, srv := newTestHandlerWithPDNS(t, pdnsEmptyHandler())
	defer srv.Close()

	groupID := seedGroup(t, h, "test-group", "")

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}

	for _, bad := range []string{"abc", "", "-3", "0"} {
		w := httptest.NewRecorder()
		body := "user_id=" + bad
		r := httptest.NewRequest(http.MethodPost, "/groups/"+strconv.FormatInt(groupID, 10)+"/remove-member", strings.NewReader(body))
		r.SetPathValue("group_id", strconv.FormatInt(groupID, 10))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r = withUserContext(r, user)
		h.RemoveMemberFromGroup(w, r)

		if w.Code != http.StatusBadRequest {
			t.Errorf("user_id=%q: expected 400, got %d", bad, w.Code)
		}
	}
}

// TestAddMemberToGroup_MissingGroupRejected pins the missing-GROUP case of the
// add-member contract (the missing-USER case is covered by
// TestAddMemberToGroup_NonExistentUser): a numeric but non-existent group_id
// must yield a clean error page, not a 303 redirect, and must neither insert
// a membership row nor write an add_group_member audit entry. Previously the
// handler never checked the group: InsertIgnore swallowed the FK violation and
// the audit entry was written regardless, so a tampered link looked like a
// successful grant.
func TestAddMemberToGroup_MissingGroupRejected(t *testing.T) {
	t.Parallel()
	h, srv := newTestHandlerWithPDNS(t, pdnsEmptyHandler())
	defer srv.Close()

	userID := seedUserWithHash(t, h, "memberuser", "pass", "user")

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	w := httptest.NewRecorder()
	body := "user_id=" + strconv.FormatInt(userID, 10)
	r := httptest.NewRequest(http.MethodPost, "/groups/999999/add-member", strings.NewReader(body))
	r.SetPathValue("group_id", "999999")
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r = withUserContext(r, user)
	h.AddMemberToGroup(w, r)

	if w.Code == http.StatusSeeOther {
		t.Fatalf("expected an error page for a non-existent group, got a 303 redirect")
	}
	if w.Code != http.StatusBadRequest {
		t.Errorf("expected 400 for non-existent group, got %d", w.Code)
	}

	var n int
	h.DB.QueryRow("SELECT COUNT(*) FROM zone_group_members WHERE user_id = ?", userID).Scan(&n)
	if n != 0 {
		t.Errorf("expected no membership row for a non-existent group, got %d", n)
	}
	if n := countActivity(t, h, "add_group_member"); n != 0 {
		t.Errorf("expected no add_group_member audit row for a non-existent group, got %d", n)
	}
}

// TestAddMemberToGroup_InsertFailureAborts is the true INSERT-failure pin for
// the new early-return branch: the group exists and the user exists, but the
// zone_group_members table is gone, so the membership INSERT itself fails.
// The handler must return 500 and write no add_group_member audit row — the
// mutation and its audit entry must be all-or-nothing. (A missing-group case
// returns before the INSERT, so it cannot exercise this path.)
func TestAddMemberToGroup_InsertFailureAborts(t *testing.T) {
	t.Parallel()
	h, srv := newTestHandlerWithPDNS(t, pdnsEmptyHandler())
	defer srv.Close()

	groupID := seedGroup(t, h, "test-group", "")
	userID := seedUserWithHash(t, h, "memberuser", "pass", "user")

	if _, err := h.DB.Exec("DROP TABLE zone_group_members"); err != nil {
		t.Fatalf("drop zone_group_members: %v", err)
	}

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	w := httptest.NewRecorder()
	body := "user_id=" + strconv.FormatInt(userID, 10)
	r := httptest.NewRequest(http.MethodPost, "/groups/"+strconv.FormatInt(groupID, 10)+"/add-member", strings.NewReader(body))
	r.SetPathValue("group_id", strconv.FormatInt(groupID, 10))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r = withUserContext(r, user)
	h.AddMemberToGroup(w, r)

	if w.Code != http.StatusInternalServerError {
		t.Errorf("expected 500 when the membership insert fails, got %d", w.Code)
	}
	if n := countActivity(t, h, "add_group_member"); n != 0 {
		t.Errorf("expected no add_group_member audit row when the insert fails, got %d", n)
	}
}

// TestAddMemberToGroup_AuditFailureRollsBack guards the atomicity of the
// membership mutation and its audit trail: with activity_logs gone the audit
// INSERT fails, the whole operation must roll back — the handler returns 500
// AND the membership row is absent. Previously the insert committed and only
// the audit error was logged, leaving an unaudited grant.
func TestAddMemberToGroup_AuditFailureRollsBack(t *testing.T) {
	t.Parallel()
	h, srv := newTestHandlerWithPDNS(t, pdnsEmptyHandler())
	defer srv.Close()

	groupID := seedGroup(t, h, "test-group", "")
	userID := seedUserWithHash(t, h, "memberuser", "pass", "user")

	if _, err := h.DB.Exec("DROP TABLE activity_logs"); err != nil {
		t.Fatalf("drop activity_logs: %v", err)
	}

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	w := httptest.NewRecorder()
	body := "user_id=" + strconv.FormatInt(userID, 10)
	r := httptest.NewRequest(http.MethodPost, "/groups/"+strconv.FormatInt(groupID, 10)+"/add-member", strings.NewReader(body))
	r.SetPathValue("group_id", strconv.FormatInt(groupID, 10))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r = withUserContext(r, user)
	h.AddMemberToGroup(w, r)

	if w.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 when the audit write fails, got %d (mutation must not succeed without an audit trail)", w.Code)
	}

	var n int
	h.DB.QueryRow("SELECT COUNT(*) FROM zone_group_members WHERE group_id = ? AND user_id = ?", groupID, userID).Scan(&n)
	if n != 0 {
		t.Errorf("expected the membership insert to be rolled back (no row), got %d", n)
	}
}

// TestExistingUserIDs_LargeSelectionBatched drives the member-existence
// validation with a selection far beyond any engine's per-statement bound
// variable limit (SQLite >= 3.32: 32766, older builds 999). The query used to
// carry one placeholder per submitted id, so a large group-create selection —
// achievable within the request body limit — failed wholesale instead of
// validating; it must now batch and return the correct subset.
func TestExistingUserIDs_LargeSelectionBatched(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)
	adminID := testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)

	// Real id first, then tens of thousands of ids matching no row.
	ids := make([]int64, 1, 40000)
	ids[0] = adminID
	for i := int64(100000); len(ids) < 40000; i++ {
		ids = append(ids, i)
	}

	exists, err := h.existingUserIDs(context.Background(), ids)
	if err != nil {
		t.Fatalf("validation must succeed past the driver's variable limit via batching: %v", err)
	}
	if !exists[adminID] {
		t.Error("the seeded user must be found within the batched selection")
	}
	if len(exists) != 1 {
		t.Errorf("expected exactly one existing id among the selection, got %d", len(exists))
	}
}

// TestExistingUserIDs_BatchBoundary pins the batch edges: a selection of
// exactly the batch size (single full batch) and one past it (full batch +
// remainder of one) both validate correctly.
func TestExistingUserIDs_BatchBoundary(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)
	adminID := testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)

	for _, n := range []int{existingUserIDBatchSize, existingUserIDBatchSize + 1} {
		ids := make([]int64, n)
		for i := range ids {
			ids[i] = adminID
		}
		exists, err := h.existingUserIDs(context.Background(), ids)
		if err != nil {
			t.Fatalf("selection of %d ids: %v", n, err)
		}
		if !exists[adminID] {
			t.Errorf("selection of %d ids must find the seeded user", n)
		}
		if len(exists) != 1 {
			t.Errorf("selection of %d ids: expected 1 distinct existing id, got %d", n, len(exists))
		}
	}
}

// TestGetAllUsers_CappedAndSearched guards the server-side bounding of the
// group-form user dropdown: unbounded, the page rendered one <option> per
// user row. The list must be capped at maxGroupSelectOptions (with the
// truncation flag), and a search must narrow it below the cap.
func TestGetAllUsers_CappedAndSearched(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)
	seedBulkUsers(t, h, "bulk", maxGroupSelectOptions+5)

	users, truncated, err := h.getAllUsers(context.Background(), "")
	if err != nil {
		t.Fatalf("getAllUsers: %v", err)
	}
	if len(users) != maxGroupSelectOptions {
		t.Errorf("unsearched list must be capped at %d, got %d", maxGroupSelectOptions, len(users))
	}
	if !truncated {
		t.Error("truncated must be true when matching rows exist beyond the cap")
	}

	// "bulk-10" matches bulk-100..bulk-104 (bulk-010 does not contain it).
	users, truncated, err = h.getAllUsers(context.Background(), "bulk-10")
	if err != nil {
		t.Fatalf("getAllUsers(bulk-10): %v", err)
	}
	if len(users) != 5 {
		t.Errorf("expected 5 matches for bulk-10, got %d", len(users))
	}
	if truncated {
		t.Error("truncated must be false when all matches fit under the cap")
	}

	// Exactly-cap edge: len == cap but nothing beyond -> truncated stays false.
	users, truncated, err = h.getAllUsers(context.Background(), "bulk-0")
	if err != nil {
		t.Fatalf("getAllUsers(bulk-0): %v", err)
	}
	if len(users) != maxGroupSelectOptions {
		t.Fatalf("bulk-0 should match exactly the cap (bulk-000..bulk-099), got %d", len(users))
	}
	if truncated {
		t.Errorf("a full-but-exact match set must not report truncated (total should equal the cap)")
	}
}
