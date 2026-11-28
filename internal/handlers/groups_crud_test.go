package handlers

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/babykart/gozone/internal/models"
)

func TestListGroups(t *testing.T) {
	t.Parallel()
	h, srv := newTestHandlerWithPDNS(t, pdnsEmptyHandler())
	defer srv.Close()

	seedGroup(t, h, "test-group", "A test group")

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	w := httptest.NewRecorder()
	r := withUserContext(httptest.NewRequest(http.MethodGet, "/groups", nil), user)
	h.ListGroups(w, r)

	if w.Code != http.StatusOK {
		t.Errorf("expected 200, got %d", w.Code)
	}
	if !strings.Contains(w.Body.String(), "test-group") {
		t.Errorf("expected response to contain group name")
	}
}

func TestListGroups_Empty(t *testing.T) {
	t.Parallel()
	h, srv := newTestHandlerWithPDNS(t, pdnsEmptyHandler())
	defer srv.Close()

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	w := httptest.NewRecorder()
	r := withUserContext(httptest.NewRequest(http.MethodGet, "/groups", nil), user)
	h.ListGroups(w, r)

	if w.Code != http.StatusOK {
		t.Errorf("expected 200, got %d", w.Code)
	}
}

func TestListGroups_PaginationAndSearch(t *testing.T) {
	t.Parallel()
	h, srv := newTestHandlerWithPDNS(t, pdnsEmptyHandler())
	defer srv.Close()

	seedGroup(t, h, "alpha-group", "first")
	seedGroup(t, h, "beta-group", "second")
	seedGroup(t, h, "gamma-zone", "third")

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	w := httptest.NewRecorder()
	r := withUserContext(httptest.NewRequest(http.MethodGet, "/groups?search=group&PerPage=1&Page=2", nil), user)
	h.ListGroups(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Code)
	}

	body := w.Body.String()
	if !strings.Contains(body, "beta-group") {
		t.Errorf("expected page 2 to contain beta-group, body: %s", body)
	}
	if strings.Contains(body, "alpha-group") {
		t.Errorf("did not expect alpha-group on page 2, body: %s", body)
	}
	if strings.Contains(body, "gamma-zone") {
		t.Errorf("did not expect gamma-zone after filtering by 'group', body: %s", body)
	}
	if !strings.Contains(body, "PageInfo=") {
		t.Errorf("expected pagination info in response, body: %s", body)
	}
	if !strings.Contains(body, "Search=group") {
		t.Errorf("expected search term in pagination info, body: %s", body)
	}
}

func TestCreateGroupPage(t *testing.T) {
	t.Parallel()
	h, srv := newTestHandlerWithPDNS(t, pdnsEmptyHandler())
	defer srv.Close()

	seedUserWithHash(t, h, "regularuser", "pass", "user")

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	w := httptest.NewRecorder()
	r := withUserContext(httptest.NewRequest(http.MethodGet, "/groups/new", nil), user)
	h.CreateGroupPage(w, r)

	if w.Code != http.StatusOK {
		t.Errorf("expected 200, got %d", w.Code)
	}
	if !strings.Contains(w.Body.String(), "regularuser") {
		t.Errorf("expected response to contain seeded user in AllUsers dropdown, got: %s", w.Body.String())
	}
}

// TestCreateGroupPage_PDNSErrorIsSurfaced pins the failure contract: a
// PowerDNS zone-list failure on the create-group form must surface as a 500
// (renderInternalError, which also logs the cause), not render the form with
// a silently empty zone dropdown.
func TestCreateGroupPage_PDNSErrorIsSurfaced(t *testing.T) {
	t.Parallel()
	// nil mock handler: 500 on every PowerDNS request.
	h, srv := newTestHandlerWithPDNS(t, nil)
	defer srv.Close()

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	w := httptest.NewRecorder()
	r := withUserContext(httptest.NewRequest(http.MethodGet, "/groups/new", nil), user)
	h.CreateGroupPage(w, r)

	if w.Code != http.StatusInternalServerError {
		t.Errorf("expected 500 when the zone list fails, got %d (%s)", w.Code, w.Body.String())
	}
	// The stub group_edit.html form starts with "GroupEdit:" — it must NOT
	// be rendered when the zone list failed.
	if strings.Contains(w.Body.String(), "GroupEdit:") {
		t.Errorf("the create-group form must not be rendered on a zone-list failure, got: %s", w.Body.String())
	}
}

func TestCreateGroup_Success(t *testing.T) {
	t.Parallel()
	h, srv := newTestHandlerWithPDNS(t, pdnsEmptyHandler())
	defer srv.Close()

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	w := httptest.NewRecorder()
	body := "name=test-group&description=my+description"
	r := withUserContext(httptest.NewRequest(http.MethodPost, "/groups/create", strings.NewReader(body)), user)
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	h.CreateGroup(w, r)

	if w.Code != http.StatusSeeOther {
		t.Errorf("expected 303 redirect, got %d", w.Code)
	}

	loc := w.Header().Get("Location")
	if !strings.HasPrefix(loc, "/groups/") || !strings.HasSuffix(loc, "/edit") {
		t.Errorf("expected redirect to /groups/{id}/edit, got %s", loc)
	}
}

func TestCreateGroup_WithMembersAndZones(t *testing.T) {
	t.Parallel()
	h, srv := newTestHandlerWithPDNS(t, pdnsEmptyHandler())
	defer srv.Close()

	uid1 := seedUserWithHash(t, h, "alice", "pass", "user")
	uid2 := seedUserWithHash(t, h, "bob", "pass", "user")

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	w := httptest.NewRecorder()
	body := "name=multi-group&description=with+selections" +
		"&user_ids=" + strconv.FormatInt(uid1, 10) +
		"&user_ids=" + strconv.FormatInt(uid2, 10) +
		"&user_ids=" + strconv.FormatInt(uid1, 10) + // duplicate, must be ignored
		"&user_ids=bogus" + // invalid, must be skipped
		"&zone_ids=zone-a.com." +
		"&zone_ids=zone-b.com." +
		"&zone_ids=zone-a.com." // duplicate, must be ignored
	r := withUserContext(httptest.NewRequest(http.MethodPost, "/groups/create", strings.NewReader(body)), user)
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	h.CreateGroup(w, r)

	if w.Code != http.StatusSeeOther {
		t.Fatalf("expected 303 redirect, got %d: %s", w.Code, w.Body.String())
	}

	loc := w.Header().Get("Location")
	parts := strings.Split(strings.TrimSuffix(loc, "/edit"), "/")
	groupIDStr := parts[len(parts)-1]
	groupID, err := strconv.ParseInt(groupIDStr, 10, 64)
	if err != nil {
		t.Fatalf("parse group id from %q: %v", loc, err)
	}

	var memberCount int
	h.DB.QueryRow("SELECT COUNT(*) FROM zone_group_members WHERE group_id = ?", groupID).Scan(&memberCount)
	if memberCount != 2 {
		t.Errorf("expected 2 members, got %d", memberCount)
	}
	for _, uid := range []int64{uid1, uid2} {
		var n int
		h.DB.QueryRow("SELECT COUNT(*) FROM zone_group_members WHERE group_id = ? AND user_id = ?", groupID, uid).Scan(&n)
		if n != 1 {
			t.Errorf("expected member %d to be attached", uid)
		}
	}

	var zoneCount int
	h.DB.QueryRow("SELECT COUNT(*) FROM zone_group_zones WHERE group_id = ?", groupID).Scan(&zoneCount)
	if zoneCount != 2 {
		t.Errorf("expected 2 zones, got %d", zoneCount)
	}
	for _, zid := range []string{"zone-a.com.", "zone-b.com."} {
		var n int
		h.DB.QueryRow("SELECT COUNT(*) FROM zone_group_zones WHERE group_id = ? AND zone_id = ?", groupID, zid).Scan(&n)
		if n != 1 {
			t.Errorf("expected zone %q to be attached", zid)
		}
	}
}

func TestCreateGroup_NoSelections(t *testing.T) {
	t.Parallel()
	h, srv := newTestHandlerWithPDNS(t, pdnsEmptyHandler())
	defer srv.Close()

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	w := httptest.NewRecorder()
	body := "name=bare-group"
	r := withUserContext(httptest.NewRequest(http.MethodPost, "/groups/create", strings.NewReader(body)), user)
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	h.CreateGroup(w, r)

	if w.Code != http.StatusSeeOther {
		t.Fatalf("expected 303 redirect, got %d: %s", w.Code, w.Body.String())
	}

	loc := w.Header().Get("Location")
	groupID, _ := strconv.ParseInt(strings.TrimSuffix(strings.TrimPrefix(loc, "/groups/"), "/edit"), 10, 64)

	var memberCount, zoneCount int
	h.DB.QueryRow("SELECT COUNT(*) FROM zone_group_members WHERE group_id = ?", groupID).Scan(&memberCount)
	h.DB.QueryRow("SELECT COUNT(*) FROM zone_group_zones WHERE group_id = ?", groupID).Scan(&zoneCount)
	if memberCount != 0 || zoneCount != 0 {
		t.Errorf("expected 0 members and 0 zones, got %d members, %d zones", memberCount, zoneCount)
	}
}

// TestCreateGroup_NonExistentMember guards the member-validation contract: a numeric but
// non-existent user_id must be skipped (not silently inserted/ignored) and the
// redirect must surface a members_skipped warning so the admin is informed.
func TestCreateGroup_NonExistentMember(t *testing.T) {
	t.Parallel()
	h, srv := newTestHandlerWithPDNS(t, pdnsEmptyHandler())
	defer srv.Close()

	uid := seedUserWithHash(t, h, "alice", "pass", "user")

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	w := httptest.NewRecorder()
	body := "name=grp&user_ids=" + strconv.FormatInt(uid, 10) +
		"&user_ids=999999" // numeric but non-existent -> must be skipped
	r := withUserContext(httptest.NewRequest(http.MethodPost, "/groups/create", strings.NewReader(body)), user)
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	h.CreateGroup(w, r)

	if w.Code != http.StatusSeeOther {
		t.Fatalf("expected 303 redirect, got %d: %s", w.Code, w.Body.String())
	}

	loc := w.Header().Get("Location")
	if !strings.Contains(loc, "flash=members_skipped") {
		t.Errorf("expected redirect to carry ?flash=members_skipped, got %s", loc)
	}
	groupID, err := strconv.ParseInt(strings.TrimSuffix(strings.TrimPrefix(loc, "/groups/"), "/edit?flash=members_skipped"), 10, 64)
	if err != nil {
		t.Fatalf("parse group id from %q: %v", loc, err)
	}

	var memberCount, orphanCount int
	h.DB.QueryRow("SELECT COUNT(*) FROM zone_group_members WHERE group_id = ?", groupID).Scan(&memberCount)
	h.DB.QueryRow("SELECT COUNT(*) FROM zone_group_members WHERE group_id = ? AND user_id = 999999", groupID).Scan(&orphanCount)
	if memberCount != 1 {
		t.Errorf("expected only the valid member to be attached, got %d", memberCount)
	}
	if orphanCount != 0 {
		t.Errorf("expected non-existent user_id to be skipped, got %d rows", orphanCount)
	}
}

func TestCreateGroup_EmptyName(t *testing.T) {
	t.Parallel()
	h, srv := newTestHandlerWithPDNS(t, pdnsEmptyHandler())
	defer srv.Close()

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	w := httptest.NewRecorder()
	r := withUserContext(httptest.NewRequest(http.MethodPost, "/groups/create", strings.NewReader("name=")), user)
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	h.CreateGroup(w, r)

	if w.Code != http.StatusBadRequest {
		t.Errorf("expected 400, got %d", w.Code)
	}
	if !strings.Contains(w.Body.String(), "Group name is required") {
		t.Errorf("expected error message, got %s", w.Body.String())
	}
}

func TestCreateGroup_DuplicateName(t *testing.T) {
	t.Parallel()
	h, srv := newTestHandlerWithPDNS(t, pdnsEmptyHandler())
	defer srv.Close()

	seedGroup(t, h, "test-group", "")

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	w := httptest.NewRecorder()
	r := withUserContext(httptest.NewRequest(http.MethodPost, "/groups/create", strings.NewReader("name=test-group")), user)
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	h.CreateGroup(w, r)

	if w.Code != http.StatusBadRequest {
		t.Errorf("expected 400, got %d", w.Code)
	}
	if !strings.Contains(w.Body.String(), "A group with that name already exists") {
		t.Errorf("expected duplicate name error, got %s", w.Body.String())
	}
}

func TestEditGroupPage_Success(t *testing.T) {
	t.Parallel()
	h, srv := newTestHandlerWithPDNS(t, pdnsEmptyHandler())
	defer srv.Close()

	groupID := seedGroup(t, h, "edit-group", "test description")

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/groups/"+strconv.FormatInt(groupID, 10)+"/edit", nil)
	r.SetPathValue("group_id", strconv.FormatInt(groupID, 10))
	r = withUserContext(r, user)
	h.EditGroupPage(w, r)

	if w.Code != http.StatusOK {
		t.Errorf("expected 200, got %d", w.Code)
	}
	if !strings.Contains(w.Body.String(), "edit-group") {
		t.Errorf("expected response to contain group name")
	}
}

func TestEditGroupPage_NotFound(t *testing.T) {
	t.Parallel()
	h, srv := newTestHandlerWithPDNS(t, pdnsEmptyHandler())
	defer srv.Close()

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/groups/99999/edit", nil)
	r.SetPathValue("group_id", "99999")
	r = withUserContext(r, user)
	h.EditGroupPage(w, r)

	if w.Code != http.StatusNotFound {
		t.Errorf("expected 404, got %d", w.Code)
	}
	if !strings.Contains(w.Body.String(), "Group not found") {
		t.Errorf("expected 'Group not found' error, got %s", w.Body.String())
	}
}

func TestEditGroupPage_InvalidID(t *testing.T) {
	t.Parallel()
	h, srv := newTestHandlerWithPDNS(t, pdnsEmptyHandler())
	defer srv.Close()

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/groups/abc/edit", nil)
	r.SetPathValue("group_id", "abc")
	r = withUserContext(r, user)
	h.EditGroupPage(w, r)

	if w.Code != http.StatusBadRequest {
		t.Errorf("expected 400, got %d", w.Code)
	}
	if !strings.Contains(w.Body.String(), "Invalid group ID") {
		t.Errorf("expected 'Invalid group ID' error, got %s", w.Body.String())
	}
}

func TestUpdateGroup_Success(t *testing.T) {
	t.Parallel()
	h, srv := newTestHandlerWithPDNS(t, pdnsEmptyHandler())
	defer srv.Close()

	groupID := seedGroup(t, h, "original-name", "")

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	w := httptest.NewRecorder()
	body := "name=new-name&description=new+description"
	r := httptest.NewRequest(http.MethodPost, "/groups/"+strconv.FormatInt(groupID, 10)+"/update", strings.NewReader(body))
	r.SetPathValue("group_id", strconv.FormatInt(groupID, 10))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r = withUserContext(r, user)
	h.UpdateGroup(w, r)

	if w.Code != http.StatusSeeOther {
		t.Errorf("expected 303 redirect, got %d", w.Code)
	}

	var name string
	h.DB.QueryRow("SELECT name FROM zone_groups WHERE id = ?", groupID).Scan(&name)
	if name != "new-name" {
		t.Errorf("expected name 'new-name', got %q", name)
	}
}

func TestUpdateGroup_EmptyName(t *testing.T) {
	t.Parallel()
	h, srv := newTestHandlerWithPDNS(t, pdnsEmptyHandler())
	defer srv.Close()

	groupID := seedGroup(t, h, "some-group", "")

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/groups/"+strconv.FormatInt(groupID, 10)+"/update", strings.NewReader("name="))
	r.SetPathValue("group_id", strconv.FormatInt(groupID, 10))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r = withUserContext(r, user)
	h.UpdateGroup(w, r)

	if w.Code != http.StatusBadRequest {
		t.Errorf("expected 400, got %d", w.Code)
	}
	if !strings.Contains(w.Body.String(), "Group name is required") {
		t.Errorf("expected error message, got %s", w.Body.String())
	}
}

func TestUpdateGroup_DuplicateName(t *testing.T) {
	t.Parallel()
	h, srv := newTestHandlerWithPDNS(t, pdnsEmptyHandler())
	defer srv.Close()

	seedGroup(t, h, "existing-group", "")
	groupID := seedGroup(t, h, "my-group", "")

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/groups/"+strconv.FormatInt(groupID, 10)+"/update", strings.NewReader("name=existing-group"))
	r.SetPathValue("group_id", strconv.FormatInt(groupID, 10))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r = withUserContext(r, user)
	h.UpdateGroup(w, r)

	if w.Code != http.StatusBadRequest {
		t.Errorf("expected 400, got %d", w.Code)
	}
	if !strings.Contains(w.Body.String(), "already exists") {
		t.Errorf("expected duplicate name error, got %s", w.Body.String())
	}
}

func TestDeleteGroup(t *testing.T) {
	t.Parallel()
	h, srv := newTestHandlerWithPDNS(t, pdnsEmptyHandler())
	defer srv.Close()

	groupID := seedGroup(t, h, "delete-me", "")

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/groups/"+strconv.FormatInt(groupID, 10)+"/delete", nil)
	r.SetPathValue("group_id", strconv.FormatInt(groupID, 10))
	r = withUserContext(r, user)
	h.DeleteGroup(w, r)

	if w.Code != http.StatusSeeOther {
		t.Errorf("expected 303 redirect, got %d", w.Code)
	}

	var count int
	h.DB.QueryRow("SELECT COUNT(*) FROM zone_groups WHERE id = ?", groupID).Scan(&count)
	if count != 0 {
		t.Error("expected group to be deleted")
	}
}

func TestBulkDeleteGroups_Success(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)
	g1 := seedGroup(t, h, "g1", "")
	g2 := seedGroup(t, h, "g2", "")
	g3 := seedGroup(t, h, "g3", "")

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	// Delete g1 and g2; g1 duplicated to exercise dedupe; g3 survives.
	body := "group_id=" + strconv.FormatInt(g1, 10) + "&group_id=" + strconv.FormatInt(g2, 10) + "&group_id=" + strconv.FormatInt(g1, 10)
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/groups/bulk-delete", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r = withUserContext(r, user)
	h.BulkDeleteGroups(w, r)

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
	h.DB.QueryRow("SELECT COUNT(*) FROM zone_groups WHERE id IN (?, ?)", g1, g2).Scan(&remaining)
	if remaining != 0 {
		t.Errorf("expected g1 and g2 gone, got %d remaining", remaining)
	}
	var g3Count int
	h.DB.QueryRow("SELECT COUNT(*) FROM zone_groups WHERE id = ?", g3).Scan(&g3Count)
	if g3Count != 1 {
		t.Errorf("g3 should still exist, got count=%d", g3Count)
	}
}

func TestBulkDeleteGroups_AlreadyGoneReported(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)
	g1 := seedGroup(t, h, "g1", "")

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	// g1 exists; 9999 does not — best-effort reports it as failed.
	body := "group_id=" + strconv.FormatInt(g1, 10) + "&group_id=9999"
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/groups/bulk-delete", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r = withUserContext(r, user)
	h.BulkDeleteGroups(w, r)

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
	if resp.Deleted != 1 || len(resp.Failed) != 1 || resp.Failed[0] != "9999" {
		t.Errorf("expected deleted=1 failed=[9999], got %+v", resp)
	}
}

func TestBulkDeleteGroups_NoSelection(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/groups/bulk-delete", strings.NewReader(""))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r = withUserContext(r, user)
	h.BulkDeleteGroups(w, r)

	if w.Code != http.StatusBadRequest {
		t.Errorf("expected 400 for empty selection, got %d", w.Code)
	}
}

// TestDeleteGroup_InvalidID guards the typed binding of the group id: the
// column is INTEGER, and a non-numeric path value used to be bound as a raw
// string — a guaranteed 500 on PostgreSQL and a confusing partial result
// elsewhere. It must be rejected with a 400 before any statement runs.
func TestDeleteGroup_InvalidID(t *testing.T) {
	t.Parallel()
	h, srv := newTestHandlerWithPDNS(t, pdnsEmptyHandler())
	defer srv.Close()

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/groups/abc/delete", nil)
	r.SetPathValue("group_id", "abc")
	r = withUserContext(r, user)
	h.DeleteGroup(w, r)

	if w.Code != http.StatusBadRequest {
		t.Errorf("expected 400 for a non-numeric group id, got %d (body: %s)", w.Code, w.Body.String())
	}
}

// TestDeleteGroup_NotFound guards RowsAffected: deleting a group that does not
// exist (already deleted, stale link) used to report silent success via the
// plain redirect. It must surface 404 like EditGroupPage.
func TestDeleteGroup_NotFound(t *testing.T) {
	t.Parallel()
	h, srv := newTestHandlerWithPDNS(t, pdnsEmptyHandler())
	defer srv.Close()

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/groups/999999/delete", nil)
	r.SetPathValue("group_id", "999999")
	r = withUserContext(r, user)
	h.DeleteGroup(w, r)

	if w.Code != http.StatusNotFound {
		t.Errorf("expected 404 for a missing group, got %d (body: %s)", w.Code, w.Body.String())
	}
}

// TestCreateGroupPage_TruncationHints: with more users than the render cap,
// the create form must render only the capped slice and expose the
// truncation flag so the template can point operators at the edit page.
func TestCreateGroupPage_TruncationHints(t *testing.T) {
	t.Parallel()
	h, srv := newTestHandlerWithPDNS(t, pdnsEmptyHandler())
	defer srv.Close()

	seedBulkUsers(t, h, "bulk", maxGroupSelectOptions+2)

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	r := withUserContext(httptest.NewRequest(http.MethodGet, "/groups/new", nil), user)
	w := httptest.NewRecorder()
	h.CreateGroupPage(w, r)

	body := w.Body.String()
	if !strings.Contains(body, "UsersTruncated") {
		t.Errorf("expected the users truncation flag to reach the template, got: %s", body)
	}
	if strings.Contains(body, "ZonesTruncated") {
		t.Error("an empty zone list must not report truncation")
	}
}

// TestCreateGroup_FieldLengthLimit pins the 255-BYTE ceiling on the free-form
// name/description fields of the group-create form: an oversized value must
// be refused through the renderError path (HTTP 400) before any zone_groups
// row is written, while values at or under the limit are stored verbatim. The
// limit is BYTE-based (len), so 130 × 'é' (260 bytes) is rejected even though
// it is only 130 runes, and 127 × 'é' (254 bytes) passes.
func TestCreateGroup_FieldLengthLimit(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name        string
		groupName   string
		description string
		wantOK      bool
	}{
		{"create_name_256_bytes", strings.Repeat("x", 256), "my description", false},
		{"create_description_256_bytes", "test-group", strings.Repeat("x", 256), false},
		{"create_name_multibyte_260_bytes", strings.Repeat("é", 130), "my description", false},
		{"create_description_multibyte_260_bytes", "test-group", strings.Repeat("é", 130), false},
		{"create_name_255_bytes_boundary", strings.Repeat("x", 255), "my description", true},
		{"create_description_255_bytes_boundary", "test-group", strings.Repeat("x", 255), true},
		{"create_name_multibyte_254_bytes", strings.Repeat("é", 127), "my description", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h, srv := newTestHandlerWithPDNS(t, pdnsEmptyHandler())
			defer srv.Close()

			user := &models.User{ID: 1, Username: "admin", Role: "admin"}
			form := url.Values{"name": {tc.groupName}, "description": {tc.description}}
			w := httptest.NewRecorder()
			r := withUserContext(httptest.NewRequest(http.MethodPost, "/groups/create", strings.NewReader(form.Encode())), user)
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			h.CreateGroup(w, r)

			if !tc.wantOK {
				if w.Code != http.StatusBadRequest {
					t.Fatalf("%s: expected 400 (renderError path), got %d", tc.name, w.Code)
				}
				var count int
				h.DB.QueryRow("SELECT COUNT(*) FROM zone_groups").Scan(&count)
				if count != 0 {
					t.Errorf("%s: no zone_groups row may be created for an oversized field, got %d", tc.name, count)
				}
				return
			}

			if w.Code != http.StatusSeeOther {
				t.Fatalf("%s: expected 303 for an in-limit value, got %d (body: %s)", tc.name, w.Code, w.Body.String())
			}
			var name, description string
			h.DB.QueryRow("SELECT name, description FROM zone_groups").Scan(&name, &description)
			if name != tc.groupName || description != tc.description {
				t.Errorf("%s: stored group = %q/%q, want the submitted values verbatim", tc.name, name, description)
			}
		})
	}
}

// TestUpdateGroup_FieldLengthLimit is the update twin of the group field
// length limit: an oversized name/description must be refused with the
// renderError 400 page and leave the stored values untouched, while in-limit
// values are stored verbatim.
func TestUpdateGroup_FieldLengthLimit(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name        string
		groupName   string
		description string
		wantOK      bool
	}{
		{"update_name_256_bytes", strings.Repeat("x", 256), "new description", false},
		{"update_description_256_bytes", "new-name", strings.Repeat("x", 256), false},
		{"update_name_multibyte_260_bytes", strings.Repeat("é", 130), "new description", false},
		{"update_description_multibyte_260_bytes", "new-name", strings.Repeat("é", 130), false},
		{"update_name_255_bytes_boundary", strings.Repeat("x", 255), "new description", true},
		{"update_description_255_bytes_boundary", "new-name", strings.Repeat("x", 255), true},
		{"update_name_multibyte_254_bytes", strings.Repeat("é", 127), "new description", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h, srv := newTestHandlerWithPDNS(t, pdnsEmptyHandler())
			defer srv.Close()

			groupID := seedGroup(t, h, "original-name", "orig-description")

			user := &models.User{ID: 1, Username: "admin", Role: "admin"}
			form := url.Values{"name": {tc.groupName}, "description": {tc.description}}
			w := httptest.NewRecorder()
			r := httptest.NewRequest(http.MethodPost, "/groups/"+strconv.FormatInt(groupID, 10)+"/update", strings.NewReader(form.Encode()))
			r.SetPathValue("group_id", strconv.FormatInt(groupID, 10))
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			r = withUserContext(r, user)
			h.UpdateGroup(w, r)

			var name, description string
			h.DB.QueryRow("SELECT name, description FROM zone_groups WHERE id = ?", groupID).Scan(&name, &description)

			if !tc.wantOK {
				if w.Code != http.StatusBadRequest {
					t.Fatalf("%s: expected 400 (renderError path), got %d", tc.name, w.Code)
				}
				if name != "original-name" || description != "orig-description" {
					t.Errorf("%s: stored group must stay unchanged after rejection, got %q/%q", tc.name, name, description)
				}
				return
			}

			if w.Code != http.StatusSeeOther {
				t.Fatalf("%s: expected 303 for an in-limit value, got %d (body: %s)", tc.name, w.Code, w.Body.String())
			}
			if name != tc.groupName || description != tc.description {
				t.Errorf("%s: stored group = %q/%q, want the submitted values verbatim", tc.name, name, description)
			}
		})
	}
}
