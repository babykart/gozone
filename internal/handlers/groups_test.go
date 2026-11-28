package handlers

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/babykart/gozone/internal/middleware"
	"github.com/babykart/gozone/internal/models"
	"github.com/babykart/gozone/internal/testutil"
	"golang.org/x/crypto/bcrypt"
)

func seedGroup(t *testing.T, h *Handler, name, description string) int64 {
	t.Helper()
	return insertReturnID(t, h.DB,
		"INSERT INTO zone_groups (name, description) VALUES (?, ?)",
		name, description,
	)
}

func seedUserWithHash(t *testing.T, h *Handler, username, password, role string) int64 {
	t.Helper()
	hash, err := bcrypt.GenerateFromPassword([]byte(password), 4)
	if err != nil {
		t.Fatal(err)
	}
	return insertReturnID(t, h.DB,
		"INSERT INTO users (username, email, password_hash, role, enabled) VALUES (?, ?, ?, ?, 1)",
		username, username+"@test.local", string(hash), role,
	)
}

func withUserContext(r *http.Request, user *models.User) *http.Request {
	ctx := context.WithValue(r.Context(), middleware.UserContextKey, user)
	return r.WithContext(ctx)
}

func pdnsEmptyHandler() testutil.PDNSHandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`[]`))
	}
}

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

func TestAddZoneToGroup(t *testing.T) {
	t.Parallel()
	h, srv := newTestHandlerWithPDNS(t, pdnsEmptyHandler())
	defer srv.Close()

	groupID := seedGroup(t, h, "test-group", "")

	user := seedAdminUser(t, h)
	w := httptest.NewRecorder()
	body := "zone_id=example.com."
	r := httptest.NewRequest(http.MethodPost, "/groups/"+strconv.FormatInt(groupID, 10)+"/add-zone", strings.NewReader(body))
	r.SetPathValue("group_id", strconv.FormatInt(groupID, 10))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r = withUserContext(r, user)
	h.AddZoneToGroup(w, r)

	if w.Code != http.StatusSeeOther {
		t.Errorf("expected 303 redirect, got %d", w.Code)
	}

	var count int
	h.DB.QueryRow(
		"SELECT COUNT(*) FROM zone_group_zones WHERE group_id = ? AND zone_id = ?",
		groupID, "example.com.",
	).Scan(&count)
	if count != 1 {
		t.Error("expected zone to be added to group")
	}
}

// TestAddZoneToGroup_DuplicateGrantAccepted pins the duplicate-grant
// contract on every dialect: re-adding an already-granted zone goes through
// the skip-duplicate insert (MySQL: ON DUPLICATE KEY UPDATE self-assign,
// PostgreSQL: ON CONFLICT DO NOTHING, SQLite: OR IGNORE), so the handler
// returns 303 without error, leaves exactly one zone_group_zones row, and
// still writes the request-level add_group_zone audit entry.
func TestAddZoneToGroup_DuplicateGrantAccepted(t *testing.T) {
	t.Parallel()
	h, srv := newTestHandlerWithPDNS(t, pdnsEmptyHandler())
	defer srv.Close()

	groupID := seedGroup(t, h, "test-group", "")
	user := seedAdminUser(t, h)

	add := func() *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		body := "zone_id=example.com."
		r := httptest.NewRequest(http.MethodPost, "/groups/"+strconv.FormatInt(groupID, 10)+"/add-zone", strings.NewReader(body))
		r.SetPathValue("group_id", strconv.FormatInt(groupID, 10))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r = withUserContext(r, user)
		h.AddZoneToGroup(w, r)
		return w
	}

	if w := add(); w.Code != http.StatusSeeOther {
		t.Fatalf("first add: expected 303 redirect, got %d", w.Code)
	}
	auditBefore := countActivity(t, h, "add_group_zone")

	if w := add(); w.Code != http.StatusSeeOther {
		t.Fatalf("duplicate add: expected 303 redirect, got %d", w.Code)
	}

	var count int
	h.DB.QueryRow(
		"SELECT COUNT(*) FROM zone_group_zones WHERE group_id = ? AND zone_id = ?",
		groupID, "example.com.",
	).Scan(&count)
	if count != 1 {
		t.Errorf("expected exactly one grant row after duplicate add, got %d", count)
	}
	if n := countActivity(t, h, "add_group_zone"); n != auditBefore+1 {
		t.Errorf("expected one more add_group_zone audit row after duplicate add, got %d (before %d)", n, auditBefore)
	}
}

// TestAddZoneToGroup_CanonicalizesZoneID verifies that the grant is stored
// under the canonical form (lowercase, trailing dot): the access probe
// compares the canonical form of the path value, so a grant stored dotless
// would never match — and two spellings of one zone would fragment rights,
// locks and audit.
func TestAddZoneToGroup_CanonicalizesZoneID(t *testing.T) {
	t.Parallel()
	h, srv := newTestHandlerWithPDNS(t, pdnsEmptyHandler())
	defer srv.Close()

	groupID := seedGroup(t, h, "test-group", "")

	user := seedAdminUser(t, h)
	w := httptest.NewRecorder()
	body := "zone_id=Example.COM"
	r := httptest.NewRequest(http.MethodPost, "/groups/"+strconv.FormatInt(groupID, 10)+"/add-zone", strings.NewReader(body))
	r.SetPathValue("group_id", strconv.FormatInt(groupID, 10))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r = withUserContext(r, user)
	h.AddZoneToGroup(w, r)

	var stored string
	if err := h.DB.QueryRow(
		"SELECT zone_id FROM zone_group_zones WHERE group_id = ?", groupID,
	).Scan(&stored); err != nil {
		t.Fatalf("select grant: %v", err)
	}
	if stored != "example.com." {
		t.Errorf("grant must be stored canonical, got %q", stored)
	}
}

func TestAddZoneToGroup_EmptyZoneID(t *testing.T) {
	t.Parallel()
	h, srv := newTestHandlerWithPDNS(t, pdnsEmptyHandler())
	defer srv.Close()

	groupID := seedGroup(t, h, "test-group", "")

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/groups/"+strconv.FormatInt(groupID, 10)+"/add-zone", strings.NewReader("zone_id="))
	r.SetPathValue("group_id", strconv.FormatInt(groupID, 10))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r = withUserContext(r, user)
	h.AddZoneToGroup(w, r)

	if w.Code != http.StatusSeeOther {
		t.Errorf("expected 303 redirect, got %d", w.Code)
	}

	var count int
	h.DB.QueryRow("SELECT COUNT(*) FROM zone_group_zones WHERE group_id = ?", groupID).Scan(&count)
	if count != 0 {
		t.Error("expected no zones to be added for empty zone_id")
	}
}

func TestRemoveZoneFromGroup(t *testing.T) {
	t.Parallel()
	h, srv := newTestHandlerWithPDNS(t, pdnsEmptyHandler())
	defer srv.Close()

	groupID := seedGroup(t, h, "test-group", "")
	h.DB.Exec("INSERT INTO zone_group_zones (group_id, zone_id) VALUES (?, ?)", groupID, "example.com.")

	user := seedAdminUser(t, h)
	w := httptest.NewRecorder()
	body := "zone_id=example.com."
	r := httptest.NewRequest(http.MethodPost, "/groups/"+strconv.FormatInt(groupID, 10)+"/remove-zone", strings.NewReader(body))
	r.SetPathValue("group_id", strconv.FormatInt(groupID, 10))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r = withUserContext(r, user)
	h.RemoveZoneFromGroup(w, r)

	if w.Code != http.StatusSeeOther {
		t.Errorf("expected 303 redirect, got %d", w.Code)
	}

	var count int
	h.DB.QueryRow(
		"SELECT COUNT(*) FROM zone_group_zones WHERE group_id = ? AND zone_id = ?",
		groupID, "example.com.",
	).Scan(&count)
	if count != 0 {
		t.Error("expected zone to be removed from group")
	}
}

// countActivity returns how many activity_logs rows carry the given action.
func countActivity(t *testing.T, h *Handler, action string) int {
	t.Helper()
	var n int
	if err := h.DB.QueryRow("SELECT COUNT(*) FROM activity_logs WHERE action = ?", action).Scan(&n); err != nil {
		t.Fatalf("count activity %q: %v", action, err)
	}
	return n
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

// TestAddZoneToGroup_MissingGroupRejected is the zone-grant counterpart: a
// non-existent group_id must yield a clean error, no grant row and no
// add_group_zone audit entry, instead of the historical silent no-op +
// success redirect.
func TestAddZoneToGroup_MissingGroupRejected(t *testing.T) {
	t.Parallel()
	h, srv := newTestHandlerWithPDNS(t, pdnsEmptyHandler())
	defer srv.Close()

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/groups/999999/add-zone", strings.NewReader("zone_id=ops.example.com."))
	r.SetPathValue("group_id", "999999")
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r = withUserContext(r, user)
	h.AddZoneToGroup(w, r)

	if w.Code == http.StatusSeeOther {
		t.Fatalf("expected an error page for a non-existent group, got a 303 redirect")
	}
	if w.Code != http.StatusBadRequest {
		t.Errorf("expected 400 for non-existent group, got %d", w.Code)
	}

	var n int
	h.DB.QueryRow("SELECT COUNT(*) FROM zone_group_zones WHERE zone_id = ?", "ops.example.com.").Scan(&n)
	if n != 0 {
		t.Errorf("expected no grant row for a non-existent group, got %d", n)
	}
	if n := countActivity(t, h, "add_group_zone"); n != 0 {
		t.Errorf("expected no add_group_zone audit row for a non-existent group, got %d", n)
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

// TestAddZoneToGroup_InsertFailureAborts is the zone-grant counterpart of the
// INSERT-failure abort: with zone_group_zones missing the grant INSERT fails
// and the handler must 500 without writing an add_group_zone audit row.
func TestAddZoneToGroup_InsertFailureAborts(t *testing.T) {
	t.Parallel()
	h, srv := newTestHandlerWithPDNS(t, pdnsEmptyHandler())
	defer srv.Close()

	groupID := seedGroup(t, h, "test-group", "")

	if _, err := h.DB.Exec("DROP TABLE zone_group_zones"); err != nil {
		t.Fatalf("drop zone_group_zones: %v", err)
	}

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/groups/"+strconv.FormatInt(groupID, 10)+"/add-zone", strings.NewReader("zone_id=ops.example.com."))
	r.SetPathValue("group_id", strconv.FormatInt(groupID, 10))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r = withUserContext(r, user)
	h.AddZoneToGroup(w, r)

	if w.Code != http.StatusInternalServerError {
		t.Errorf("expected 500 when the grant insert fails, got %d", w.Code)
	}
	if n := countActivity(t, h, "add_group_zone"); n != 0 {
		t.Errorf("expected no add_group_zone audit row when the insert fails, got %d", n)
	}
}

// TestGroupRemovals_DBFailureAbort pins the removal contract: when the DELETE
// itself fails, the handler must return 500 — not log-and-redirect 303 with a
// fabricated remove_* audit entry. The association table is dropped after
// seeding, so the DELETE fails inside the transaction; afterwards neither the
// association nor its audit row may exist.
func TestGroupRemovals_DBFailureAbort(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name        string
		dropTable   string
		auditAction string
		setup       func(t *testing.T, h *Handler) (groupID int64, body string)
		call        func(h *Handler, w http.ResponseWriter, r *http.Request)
	}{
		{
			name:        "RemoveMemberFromGroup",
			dropTable:   "zone_group_members",
			auditAction: "remove_group_member",
			setup: func(t *testing.T, h *Handler) (int64, string) {
				groupID := seedGroup(t, h, "test-group", "")
				userID := seedUserWithHash(t, h, "memberuser", "pass", "user")
				attachGroupMember(t, h, groupID, userID)
				return groupID, "user_id=" + strconv.FormatInt(userID, 10)
			},
			call: func(h *Handler, w http.ResponseWriter, r *http.Request) {
				h.RemoveMemberFromGroup(w, r)
			},
		},
		{
			name:        "RemoveZoneFromGroup",
			dropTable:   "zone_group_zones",
			auditAction: "remove_group_zone",
			setup: func(t *testing.T, h *Handler) (int64, string) {
				groupID := seedGroup(t, h, "test-group", "")
				if _, err := h.DB.Exec("INSERT INTO zone_group_zones (group_id, zone_id) VALUES (?, ?)", groupID, "example.com."); err != nil {
					t.Fatalf("attach zone: %v", err)
				}
				return groupID, "zone_id=example.com."
			},
			call: func(h *Handler, w http.ResponseWriter, r *http.Request) {
				h.RemoveZoneFromGroup(w, r)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h, srv := newTestHandlerWithPDNS(t, pdnsEmptyHandler())
			defer srv.Close()

			actor := seedAdminUser(t, h)
			groupID, body := tc.setup(t, h)

			// Dropped association table: the DELETE fails inside the
			// transaction, so the handler must surface 500 and write no
			// audit row.
			if _, err := h.DB.Exec("DROP TABLE " + tc.dropTable); err != nil {
				t.Fatalf("drop %s: %v", tc.dropTable, err)
			}

			w := httptest.NewRecorder()
			r := httptest.NewRequest(http.MethodPost, "/groups/"+strconv.FormatInt(groupID, 10)+"/remove", strings.NewReader(body))
			r.SetPathValue("group_id", strconv.FormatInt(groupID, 10))
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			r = withUserContext(r, actor)
			tc.call(h, w, r)

			if w.Code != http.StatusInternalServerError {
				t.Errorf("expected 500 when the DELETE fails, got %d (must not redirect 303 or audit)", w.Code)
			}
			if n := countActivity(t, h, tc.auditAction); n != 0 {
				t.Errorf("expected no %s audit row when the delete fails, got %d", tc.auditAction, n)
			}
		})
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

func TestFilterZonesForUser_AdminReturnsAll(t *testing.T) {
	t.Parallel()
	h, srv := newTestHandlerWithPDNS(t, pdnsEmptyHandler())
	defer srv.Close()

	zones := []models.Zone{
		{ID: "zone1.com.", Name: "zone1.com."},
		{ID: "zone2.com.", Name: "zone2.com."},
	}

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	r := withUserContext(httptest.NewRequest(http.MethodGet, "/", nil), user)

	result, err := h.filterZonesForUser(r, zones)
	if err != nil {
		t.Fatalf("filterZonesForUser: %v", err)
	}
	if len(result) != 2 {
		t.Errorf("expected 2 zones for admin, got %d", len(result))
	}
}

// TestFilterZonesForUser_NilUserFailsClosed pins the fail-closed fallback: a
// nil user means the Auth middleware never ran (a wiring bug) — returning
// every zone would turn that wiring mistake into full disclosure. The filter
// returns an EMPTY list and logs server-side.
func TestFilterZonesForUser_NilUserFailsClosed(t *testing.T) {
	t.Parallel()
	h, srv := newTestHandlerWithPDNS(t, pdnsEmptyHandler())
	defer srv.Close()

	zones := []models.Zone{
		{ID: "zone1.com.", Name: "zone1.com."},
	}

	r := httptest.NewRequest(http.MethodGet, "/", nil)

	result, err := h.filterZonesForUser(r, zones)
	if err != nil {
		t.Fatalf("filterZonesForUser: %v", err)
	}
	if len(result) != 0 {
		t.Errorf("expected 0 zones for a nil user (fail closed), got %d", len(result))
	}
}

func TestFilterZonesForUser_UserWithNoGroups(t *testing.T) {
	t.Parallel()
	h, srv := newTestHandlerWithPDNS(t, pdnsEmptyHandler())
	defer srv.Close()

	seedUserWithHash(t, h, "regularuser", "pass", "user")

	zones := []models.Zone{
		{ID: "zone1.com.", Name: "zone1.com."},
	}

	user := &models.User{ID: 1, Username: "regularuser", Role: "user"}
	r := withUserContext(httptest.NewRequest(http.MethodGet, "/", nil), user)

	result, err := h.filterZonesForUser(r, zones)
	if err != nil {
		t.Fatalf("filterZonesForUser: %v", err)
	}
	if len(result) != 0 {
		t.Errorf("expected 0 zones for user with no groups, got %d", len(result))
	}
}

func TestFilterZonesForUser_UserWithGroupAccess(t *testing.T) {
	t.Parallel()
	h, srv := newTestHandlerWithPDNS(t, pdnsEmptyHandler())
	defer srv.Close()

	userID := seedUserWithHash(t, h, "zoneuser", "pass", "user")
	groupID := seedGroup(t, h, "zone-group", "")

	h.DB.Exec("INSERT INTO zone_group_members (group_id, user_id) VALUES (?, ?)", groupID, userID)
	h.DB.Exec("INSERT INTO zone_group_zones (group_id, zone_id) VALUES (?, ?)", groupID, "allowed.com.")

	zones := []models.Zone{
		{ID: "allowed.com.", Name: "allowed.com."},
		{ID: "blocked.com.", Name: "blocked.com."},
	}

	user := &models.User{ID: userID, Username: "zoneuser", Role: "user"}
	r := withUserContext(httptest.NewRequest(http.MethodGet, "/", nil), user)

	result, err := h.filterZonesForUser(r, zones)
	if err != nil {
		t.Fatalf("filterZonesForUser: %v", err)
	}
	if len(result) != 1 {
		t.Fatalf("expected 1 zone, got %d", len(result))
	}
	if result[0].ID != "allowed.com." {
		t.Errorf("expected 'allowed.com.', got %s", result[0].ID)
	}
}

func TestFilterZonesWithInfoForUser_AdminReturnsAll(t *testing.T) {
	t.Parallel()
	h, srv := newTestHandlerWithPDNS(t, pdnsEmptyHandler())
	defer srv.Close()

	zones := []models.ZoneWithInfo{
		{Zone: models.Zone{ID: "z1.com.", Name: "z1.com."}},
		{Zone: models.Zone{ID: "z2.com.", Name: "z2.com."}},
	}

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	r := withUserContext(httptest.NewRequest(http.MethodGet, "/", nil), user)

	result, err := h.filterZonesWithInfoForUser(r, zones)
	if err != nil {
		t.Fatalf("filterZonesWithInfoForUser: %v", err)
	}
	if len(result) != 2 {
		t.Errorf("expected 2 zones for admin, got %d", len(result))
	}
}

// TestFilterZonesWithInfoForUser_NilUserFailsClosed: same fail-closed
// contract as filterZonesForUser — a nil user yields an EMPTY list, never
// every zone.
func TestFilterZonesWithInfoForUser_NilUserFailsClosed(t *testing.T) {
	t.Parallel()
	h, srv := newTestHandlerWithPDNS(t, pdnsEmptyHandler())
	defer srv.Close()

	zones := []models.ZoneWithInfo{
		{Zone: models.Zone{ID: "z1.com.", Name: "z1.com."}},
	}

	r := httptest.NewRequest(http.MethodGet, "/", nil)

	result, err := h.filterZonesWithInfoForUser(r, zones)
	if err != nil {
		t.Fatalf("filterZonesWithInfoForUser: %v", err)
	}
	if len(result) != 0 {
		t.Errorf("expected 0 zones for a nil user (fail closed), got %d", len(result))
	}
}

func TestFilterZonesWithInfoForUser_Filtered(t *testing.T) {
	t.Parallel()
	h, srv := newTestHandlerWithPDNS(t, pdnsEmptyHandler())
	defer srv.Close()

	userID := seedUserWithHash(t, h, "infouser", "pass", "user")
	groupID := seedGroup(t, h, "info-group", "")
	h.DB.Exec("INSERT INTO zone_group_members (group_id, user_id) VALUES (?, ?)", groupID, userID)
	h.DB.Exec("INSERT INTO zone_group_zones (group_id, zone_id) VALUES (?, ?)", groupID, "visible.com.")

	zones := []models.ZoneWithInfo{
		{Zone: models.Zone{ID: "visible.com.", Name: "visible.com."}},
		{Zone: models.Zone{ID: "hidden.com.", Name: "hidden.com."}},
	}

	user := &models.User{ID: userID, Username: "infouser", Role: "user"}
	r := withUserContext(httptest.NewRequest(http.MethodGet, "/", nil), user)

	result, err := h.filterZonesWithInfoForUser(r, zones)
	if err != nil {
		t.Fatalf("filterZonesWithInfoForUser: %v", err)
	}
	if len(result) != 1 {
		t.Fatalf("expected 1 zone, got %d", len(result))
	}
	if result[0].Zone.ID != "visible.com." {
		t.Errorf("expected 'visible.com.', got %s", result[0].Zone.ID)
	}
}

func TestGetUserAllowedZoneIDs(t *testing.T) {
	t.Parallel()
	h, srv := newTestHandlerWithPDNS(t, pdnsEmptyHandler())
	defer srv.Close()

	userID := seedUserWithHash(t, h, "alloweduser", "pass", "user")
	groupID := seedGroup(t, h, "access-group", "")
	h.DB.Exec("INSERT INTO zone_group_members (group_id, user_id) VALUES (?, ?)", groupID, userID)
	h.DB.Exec("INSERT INTO zone_group_zones (group_id, zone_id) VALUES (?, ?)", groupID, "zone-a.com.")
	h.DB.Exec("INSERT INTO zone_group_zones (group_id, zone_id) VALUES (?, ?)", groupID, "zone-b.com.")

	zones, err := h.getUserAllowedZoneIDs(context.Background(), userID)
	if err != nil {
		t.Fatalf("getUserAllowedZoneIDs: %v", err)
	}
	if len(zones) != 2 {
		t.Errorf("expected 2 zone IDs, got %d", len(zones))
	}
	if !zones["zone-a.com."] {
		t.Error("expected zone-a.com. to be allowed")
	}
	if !zones["zone-b.com."] {
		t.Error("expected zone-b.com. to be allowed")
	}
	if zones["zone-c.com."] {
		t.Error("expected zone-c.com. to NOT be allowed")
	}
}

func TestGetUserAllowedZoneIDs_NoMemberships(t *testing.T) {
	t.Parallel()
	h, srv := newTestHandlerWithPDNS(t, pdnsEmptyHandler())
	defer srv.Close()

	userID := seedUserWithHash(t, h, "isolateduser", "pass", "user")

	zones, err := h.getUserAllowedZoneIDs(context.Background(), userID)
	if err != nil {
		t.Fatalf("getUserAllowedZoneIDs: %v", err)
	}
	if len(zones) != 0 {
		t.Errorf("expected 0 zone IDs for user with no groups, got %d", len(zones))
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

// seedBulkUsers inserts n users with direct SQL (a fixed dummy hash — the
// group dropdowns never read the hash column), fast enough for the >100-row
// cap tests where per-user bcrypt would dominate the runtime.
func seedBulkUsers(t *testing.T, h *Handler, prefix string, n int) {
	t.Helper()
	for i := 0; i < n; i++ {
		name := fmt.Sprintf("%s-%03d", prefix, i)
		if _, err := h.DB.Exec(
			`INSERT INTO users (username, email, password_hash, role) VALUES (?, ?, 'dummy-hash', 'user')`,
			name, name+"@example.com",
		); err != nil {
			t.Fatalf("seed bulk user %s: %v", name, err)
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

// TestFilterZonesWithInfoForSearch_CappedAndSearched is the zone twin of the
// user cap test: the dropdown renders at most maxGroupSelectOptions zones,
// narrowed by a case-insensitive name substring.
func TestFilterZonesWithInfoForSearch_CappedAndSearched(t *testing.T) {
	t.Parallel()
	zones := make([]models.ZoneWithInfo, 0, maxGroupSelectOptions+3)
	for i := 0; i < maxGroupSelectOptions+3; i++ {
		zones = append(zones, models.ZoneWithInfo{Zone: models.Zone{
			ID: fmt.Sprintf("z%03d.example.", i), Name: fmt.Sprintf("z%03d.example.", i), Kind: "Native",
		}})
	}

	got, truncated := filterZonesWithInfoForSearch(zones, "")
	if len(got) != maxGroupSelectOptions {
		t.Errorf("unsearched list must be capped at %d, got %d", maxGroupSelectOptions, len(got))
	}
	if !truncated {
		t.Error("truncated must be true when matching zones exist beyond the cap")
	}

	// Case-insensitive: "Z10" lowercased matches only z100..z102 ("z010"
	// does not contain "z10" — the z there is followed by a 0).
	got, truncated = filterZonesWithInfoForSearch(zones, "Z10")
	if len(got) != 3 {
		t.Errorf("expected 3 matches for Z10 (z100..z102), got %d", len(got))
	}
	if truncated {
		t.Error("a small match set must not report truncated")
	}
}

// TestEditGroupPage_SearchNarrowsDropdowns drives the server-side search of
// the edit page: ?uq=/?zq= must narrow the add-member/add-zone dropdowns, and
// each search form must preserve the other field's query parameter.
func TestEditGroupPage_SearchNarrowsDropdowns(t *testing.T) {
	t.Parallel()
	h, srv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/zones") {
			json.NewEncoder(w).Encode([]models.Zone{
				{ID: "alpha.example.", Name: "alpha.example.", Kind: "Native"},
				{ID: "beta.example.", Name: "beta.example.", Kind: "Native"},
				{ID: "gamma.example.", Name: "gamma.example.", Kind: "Native"},
			})
			return
		}
		w.Write([]byte(`[]`))
	})
	defer srv.Close()

	testutil.SeedTestUser(t, h.DB, "alice", "pass", "user", true)
	testutil.SeedTestUser(t, h.DB, "bob", "pass", "user", true)
	groupID := seedGroup(t, h, "searched", "")

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	r := httptest.NewRequest(http.MethodGet, "/groups/"+strconv.FormatInt(groupID, 10)+"/edit?uq=alice&zq=beta", nil)
	r.SetPathValue("group_id", strconv.FormatInt(groupID, 10))
	r = withUserContext(r, user)
	w := httptest.NewRecorder()
	h.EditGroupPage(w, r)

	body := w.Body.String()
	if !strings.Contains(body, "AllUsers: alice") {
		t.Errorf("user search must narrow the dropdown to alice, got: %s", body)
	}
	if strings.Contains(body, "bob@example") || strings.Contains(body, "AllUsers: bob") {
		t.Errorf("bob must be filtered out by uq=alice, got: %s", body)
	}
	if !strings.Contains(body, "AllZones: beta.example.") {
		t.Errorf("zone search must narrow the dropdown to beta, got: %s", body)
	}
	if strings.Contains(body, "alpha.example.") || strings.Contains(body, "gamma.example.") {
		t.Errorf("non-matching zones must be filtered out by zq=beta, got: %s", body)
	}
	if !strings.Contains(body, "UserSearch=alice") || !strings.Contains(body, "ZoneSearch=beta") {
		t.Errorf("the searches must round-trip into the page state, got: %s", body)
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

// TestGetUserAllowedZoneIDs_ContextCancellation locks the context
// propagation of the authorization hot path: the zone-permission lookup used
// to run on context.Background(), so a client that gave up mid-request left
// the query running (holding SQLite's single serialised connection). With a
// cancelled context the lookup must abort instead of returning rows.
func TestGetUserAllowedZoneIDs_ContextCancellation(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)
	userID := testutil.SeedTestUser(t, h.DB, "ctxuser", "pass", "user", true)
	gid := seedGroup(t, h, "ctx-group", "")
	if _, err := h.DB.Exec("INSERT INTO zone_group_zones (group_id, zone_id) VALUES (?, ?)", gid, "ctx.example."); err != nil {
		t.Fatalf("seed zone grant: %v", err)
	}
	if _, err := h.DB.Exec("INSERT INTO zone_group_members (group_id, user_id) VALUES (?, ?)", gid, userID); err != nil {
		t.Fatalf("seed member: %v", err)
	}

	allowed, err := h.getUserAllowedZoneIDs(context.Background(), userID)
	if err != nil {
		t.Fatalf("uncancelled lookup: %v", err)
	}
	if !allowed["ctx.example."] {
		t.Fatal("expected the granted zone to be returned")
	}

	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := h.getUserAllowedZoneIDs(cancelled, userID); err == nil {
		t.Error("a cancelled context must abort the lookup instead of returning rows")
	}
}

// TestGroupMutationsLogged pins the access-control audit trail: every group
// mutation (create with initial members/zones, member and zone changes,
// delete) must leave an activity_logs row attributed to the acting admin.
// Access-control changes used to leave no trace at all.
func TestGroupMutationsLogged(t *testing.T) {
	t.Parallel()
	h, srv := newTestHandlerWithPDNS(t, pdnsEmptyHandler())
	defer srv.Close()

	admin := testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)
	member := testutil.SeedTestUser(t, h.DB, "member", "member", "user", true)
	ctx := context.WithValue(context.Background(), middleware.UserContextKey,
		&models.User{ID: admin, Username: "admin", Role: "admin"})

	actions := func() map[string]string {
		rows, err := h.DB.QueryContext(context.Background(), "SELECT action, details FROM activity_logs ORDER BY id")
		if err != nil {
			t.Fatalf("query activity: %v", err)
		}
		defer rows.Close()
		out := map[string]string{}
		for rows.Next() {
			var a, d string
			if err := rows.Scan(&a, &d); err != nil {
				t.Fatalf("scan activity: %v", err)
			}
			out[a] = d
		}
		return out
	}

	// CreateGroup with one member and one zone selected.
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/groups/create",
		strings.NewReader(fmt.Sprintf("name=ops&description=&user_ids=%d&zone_ids=ops.example.com.", member)))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	h.CreateGroup(w, r.WithContext(ctx))
	if w.Code != http.StatusSeeOther {
		t.Fatalf("create group: expected 303, got %d", w.Code)
	}

	var gid int64
	if err := h.DB.QueryRow("SELECT id FROM zone_groups WHERE name = 'ops'").Scan(&gid); err != nil {
		t.Fatalf("lookup group: %v", err)
	}

	// Member add, zone remove, then delete.
	for _, call := range []struct {
		path string
		body string
	}{
		{fmt.Sprintf("/groups/%d/add-member", gid), fmt.Sprintf("user_id=%d", member)},
		{fmt.Sprintf("/groups/%d/remove-zone", gid), "zone_id=ops.example.com."},
	} {
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodPost, call.path, strings.NewReader(call.body))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.SetPathValue("group_id", strconv.FormatInt(gid, 10))
		// add-member and remove-zone are distinct handlers; dispatch by path suffix.
		if strings.HasSuffix(call.path, "/add-member") {
			h.AddMemberToGroup(w, r.WithContext(ctx))
		} else {
			h.RemoveZoneFromGroup(w, r.WithContext(ctx))
		}
	}

	wd := httptest.NewRecorder()
	rd := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/groups/%d/delete", gid), nil)
	rd.SetPathValue("group_id", strconv.FormatInt(gid, 10))
	h.DeleteGroup(wd, rd.WithContext(ctx))

	got := actions()
	for _, action := range []string{"create_group", "add_group_member", "remove_group_zone", "delete_group"} {
		if _, ok := got[action]; !ok {
			t.Errorf("action %q must be logged, got %+v", action, got)
		}
	}
	if d := got["create_group"]; !strings.Contains(d, "1 member(s)") || !strings.Contains(d, "1 zone(s)") {
		t.Errorf("create_group details must carry the attached counts, got %q", d)
	}
	var actor sql.NullInt64
	h.DB.QueryRow("SELECT user_id FROM activity_logs WHERE action = 'delete_group'").Scan(&actor)
	if !actor.Valid || actor.Int64 != admin {
		t.Errorf("delete_group must be attributed to the acting admin (user_id=%d), got %v", admin, actor)
	}
}

// --- Group edit pagination ---------------------------------------------------
//
// The members and zones tables of /groups/{id}/edit paginate independently in
// SQL (memberPage/memberPerPage vs zonePage/zonePerPage), each total coming
// from a COUNT(*) over the group's associations. These tests pin the page
// contents, totals, clamping, per-section independence, and the preservation
// of the dropdown searches (uq/zq) across pagination and add/remove actions.

// attachGroupMember links an existing user to a group.
func attachGroupMember(t *testing.T, h *Handler, groupID, userID int64) {
	t.Helper()
	if _, err := h.DB.Exec("INSERT INTO zone_group_members (group_id, user_id) VALUES (?, ?)", groupID, userID); err != nil {
		t.Fatalf("attach member: %v", err)
	}
}

// seedPaginatedGroupFixture creates a group with n members (named
// prefix-000..) and n zone grants (prefix-00.example...), returning the
// group id. PDNS serves nothing: the edit page is read-only, so the
// grants render as stored.
func seedPaginatedGroupFixture(t *testing.T, h *Handler, prefix string, n int) int64 {
	t.Helper()
	groupID := seedGroup(t, h, prefix+"-group", "")
	for i := 0; i < n; i++ {
		uid := testutil.SeedTestUser(t, h.DB, fmt.Sprintf("%s-%03d", prefix, i), "pass", "user", true)
		attachGroupMember(t, h, groupID, uid)
	}
	for i := 0; i < n; i++ {
		seedGroupZoneGrant(t, h, groupID, fmt.Sprintf("%s-%02d.example.", prefix, i))
	}
	return groupID
}

// getEditPage is a small helper driving EditGroupPage for the given group and
// query string.
func getEditPage(t *testing.T, h *Handler, groupID int64, query string) *httptest.ResponseRecorder {
	t.Helper()
	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	path := "/groups/" + strconv.FormatInt(groupID, 10) + "/edit"
	if query != "" {
		path += "?" + query
	}
	r := httptest.NewRequest(http.MethodGet, path, nil)
	r.SetPathValue("group_id", strconv.FormatInt(groupID, 10))
	r = withUserContext(r, user)
	w := httptest.NewRecorder()
	h.EditGroupPage(w, r)
	return w
}

// membersSection isolates the rendered members table from the rest of the
// stub body: the AllUsers dropdown ALSO lists every user, so assertions like
// "page 1 must not contain member 11" must not see the dropdown.
func membersSection(body string) string {
	start := strings.Index(body, "GroupEdit:")
	end := strings.Index(body, "Zones:")
	if start < 0 || end < 0 || end < start {
		return body
	}
	return body[start:end]
}

// zonesSection isolates the rendered zones table (before the AllZones
// dropdown), same rationale as membersSection.
func zonesSection(body string) string {
	start := strings.Index(body, "Zones:")
	end := strings.Index(body, "AllUsers:")
	if start < 0 || end < 0 || end < start {
		return body
	}
	return body[start:end]
}

func TestEditGroupPage_MemberPagination(t *testing.T) {
	t.Parallel()
	h, srv := newTestHandlerWithPDNS(t, pdnsEmptyHandler())
	defer srv.Close()

	groupID := seedPaginatedGroupFixture(t, h, "pgm", 15)

	w := getEditPage(t, h, groupID, "")
	body := w.Body.String()
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, body)
	}
	if !strings.Contains(body, "MemberPage=1/2/15/10") {
		t.Errorf("default view must be page 1 of 2 (15 members, 10 per page), got: %s", body)
	}
	members := membersSection(body)
	if !strings.Contains(members, "pgm-000") || !strings.Contains(members, "pgm-009") {
		t.Errorf("page 1 must carry the first 10 members, got: %s", members)
	}
	if strings.Contains(members, "pgm-010") {
		t.Errorf("page 1 must not spill into page 2, got: %s", members)
	}

	w = getEditPage(t, h, groupID, "memberPage=2")
	body = w.Body.String()
	if !strings.Contains(body, "MemberPage=2/2/15/10") {
		t.Errorf("memberPage=2 must render page 2 of 2, got: %s", body)
	}
	members = membersSection(body)
	if !strings.Contains(members, "pgm-014") || strings.Contains(members, "pgm-000") {
		t.Errorf("page 2 must carry exactly members 11-15, got: %s", members)
	}
}

func TestEditGroupPage_ZonePagination(t *testing.T) {
	t.Parallel()
	h, srv := newTestHandlerWithPDNS(t, pdnsEmptyHandler())
	defer srv.Close()

	groupID := seedPaginatedGroupFixture(t, h, "pgz", 15)

	w := getEditPage(t, h, groupID, "zonePage=2&zonePerPage=10")
	body := w.Body.String()
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, body)
	}
	if !strings.Contains(body, "ZonePage=2/2/15/10") {
		t.Errorf("zonePage=2 must render page 2 of 2, got: %s", body)
	}
	zones := zonesSection(body)
	if !strings.Contains(zones, "pgz-14.example.") || strings.Contains(zones, "pgz-00.example.") {
		t.Errorf("page 2 must carry exactly zones 11-15, got: %s", zones)
	}
}

func TestEditGroupPage_PerPageAll(t *testing.T) {
	t.Parallel()
	h, srv := newTestHandlerWithPDNS(t, pdnsEmptyHandler())
	defer srv.Close()

	groupID := seedPaginatedGroupFixture(t, h, "pga", 15)

	// memberPerPage=0 / zonePerPage=0 mean "all": one page, no LIMIT.
	w := getEditPage(t, h, groupID, "memberPerPage=0&zonePerPage=0&memberPage=3&zonePage=2")
	body := w.Body.String()
	if !strings.Contains(body, "MemberPage=1/1/15/0") {
		t.Errorf("memberPerPage=0 collapses to a single page (Current always 1), got: %s", body)
	}
	if !strings.Contains(body, "ZonePage=1/1/15/0") {
		t.Errorf("zonePerPage=0 collapses to a single page, got: %s", body)
	}
	if !strings.Contains(body, "pga-014") || !strings.Contains(body, "pga-14.example.") {
		t.Errorf("all members and zones must render on the single page, got: %s", body)
	}
}

func TestEditGroupPage_PaginationBounds(t *testing.T) {
	t.Parallel()
	h, srv := newTestHandlerWithPDNS(t, pdnsEmptyHandler())
	defer srv.Close()

	groupID := seedPaginatedGroupFixture(t, h, "pgb", 15)

	for _, tc := range []struct {
		query string
		want  string
	}{
		{"memberPage=-5", "MemberPage=1/2/15/10"},    // negative -> 1
		{"memberPage=abc", "MemberPage=1/2/15/10"},   // invalid -> 1
		{"memberPage=0", "MemberPage=1/2/15/10"},     // zero -> 1
		{"memberPage=99", "MemberPage=2/2/15/10"},    // beyond last -> clamped
		{"memberPerPage=-1", "MemberPage=1/2/15/10"}, // negative size rejected -> default 10
	} {
		w := getEditPage(t, h, groupID, tc.query)
		if w.Code != http.StatusOK {
			t.Fatalf("%s: expected 200, got %d", tc.query, w.Code)
		}
		if !strings.Contains(w.Body.String(), tc.want) {
			t.Errorf("%s: expected %q, got: %s", tc.query, tc.want, w.Body.String())
		}
	}
}

func TestEditGroupPage_PaginationIndependent(t *testing.T) {
	t.Parallel()
	h, srv := newTestHandlerWithPDNS(t, pdnsEmptyHandler())
	defer srv.Close()

	groupID := seedPaginatedGroupFixture(t, h, "pgi", 15)

	// Page 2 of members, page 1 of zones: each section follows its own params.
	w := getEditPage(t, h, groupID, "memberPage=2&zonePage=1&memberPerPage=10&zonePerPage=10")
	body := w.Body.String()
	if !strings.Contains(body, "MemberPage=2/2/15/10") || !strings.Contains(body, "ZonePage=1/2/15/10") {
		t.Errorf("sections must paginate independently, got: %s", body)
	}
	if !strings.Contains(membersSection(body), "pgi-010") || strings.Contains(membersSection(body), "pgi-009") {
		t.Errorf("members must be on page 2, got: %s", membersSection(body))
	}
	if !strings.Contains(zonesSection(body), "pgi-00.example.") || strings.Contains(zonesSection(body), "pgi-10.example.") {
		t.Errorf("zones must be on page 1, got: %s", zonesSection(body))
	}
}

func TestEditGroupPage_PaginationPreservesSearches(t *testing.T) {
	t.Parallel()
	h, srv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/zones") {
			json.NewEncoder(w).Encode([]models.Zone{
				{ID: "beta.example.", Name: "beta.example.", Kind: "Native"},
			})
			return
		}
		w.Write([]byte(`[]`))
	})
	defer srv.Close()

	groupID := seedPaginatedGroupFixture(t, h, "pgs", 15)

	w := getEditPage(t, h, groupID, "uq=ali&zq=bet&memberPage=2&zonePerPage=10")
	body := w.Body.String()
	if !strings.Contains(body, "UserSearch=ali") || !strings.Contains(body, "ZoneSearch=bet") {
		t.Errorf("the dropdown searches must survive the paginated view, got: %s", body)
	}
	if !strings.Contains(body, "MemberPage=2/2/15/10") {
		t.Errorf("member pagination must still apply alongside the searches, got: %s", body)
	}
}

// TestEditGroupPage_ActionRedirectsPreserveState pins the return query of the
// add/remove actions: the dropdown searches and both paginations ride along in
// the redirect so the operator lands back on the same view.
func TestEditGroupPage_ActionRedirectsPreserveState(t *testing.T) {
	t.Parallel()
	h, srv := newTestHandlerWithPDNS(t, pdnsEmptyHandler())
	defer srv.Close()

	groupID := seedPaginatedGroupFixture(t, h, "pgr", 12)
	userID := testutil.SeedTestUser(t, h.DB, "pgr-new", "pass", "user", true)

	user := seedAdminUser(t, h)

	post := func(path, body string) string {
		t.Helper()
		r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
		r.SetPathValue("group_id", strconv.FormatInt(groupID, 10))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r = withUserContext(r, user)
		w := httptest.NewRecorder()
		switch {
		case strings.HasSuffix(path, "/add-member"):
			h.AddMemberToGroup(w, r)
		case strings.HasSuffix(path, "/remove-member"):
			h.RemoveMemberFromGroup(w, r)
		case strings.HasSuffix(path, "/add-zone"):
			h.AddZoneToGroup(w, r)
		case strings.HasSuffix(path, "/remove-zone"):
			h.RemoveZoneFromGroup(w, r)
		default:
			t.Fatalf("unknown action path %q", path)
		}
		if w.Code != http.StatusSeeOther {
			t.Fatalf("%s: expected 303, got %d: %s", path, w.Code, w.Body.String())
		}
		return w.Header().Get("Location")
	}

	base := "/groups/" + strconv.FormatInt(groupID, 10)

	loc := post(base+"/add-member", "user_id="+strconv.FormatInt(userID, 10)+"&uq=ali&memberPage=2")
	if !strings.Contains(loc, "uq=ali") || !strings.Contains(loc, "memberPage=2") {
		t.Errorf("add-member must carry uq and the member page back, got %s", loc)
	}

	loc = post(base+"/remove-member", "user_id="+strconv.FormatInt(userID, 10)+"&memberPage=2&zonePage=3&zq=bet")
	if !strings.Contains(loc, "memberPage=2") || !strings.Contains(loc, "zonePage=3") || !strings.Contains(loc, "zq=bet") {
		t.Errorf("remove-member must carry both paginations and zq back, got %s", loc)
	}

	loc = post(base+"/add-zone", "zone_id=new.example.&zq=bet&zonePage=3")
	if !strings.Contains(loc, "zq=bet") || !strings.Contains(loc, "zonePage=3") {
		t.Errorf("add-zone must carry zq and the zone page back, got %s", loc)
	}

	loc = post(base+"/remove-zone", "zone_id=pgr-00.example.&uq=ali")
	if !strings.Contains(loc, "uq=ali") {
		t.Errorf("remove-zone must carry uq back, got %s", loc)
	}
}

// TestEditGroupPage_RemoveLastItemOnPageClamps verifies the follow-up render
// after deleting the only element of the last page: the redirect still points
// at the stale page number, and the page clamping brings the view back to the
// last page that actually has rows.
func TestEditGroupPage_RemoveLastItemOnPageClamps(t *testing.T) {
	t.Parallel()
	h, srv := newTestHandlerWithPDNS(t, pdnsEmptyHandler())
	defer srv.Close()

	groupID := seedPaginatedGroupFixture(t, h, "pgc", 11)

	// Page 2 holds exactly one member (pgc-010). Remove it while "on" page 2.
	user := seedAdminUser(t, h)
	var lastUserID int64
	if err := h.DB.QueryRow("SELECT user_id FROM zone_group_members ORDER BY user_id DESC LIMIT 1").Scan(&lastUserID); err != nil {
		t.Fatalf("lookup last member: %v", err)
	}

	r := httptest.NewRequest(http.MethodPost,
		"/groups/"+strconv.FormatInt(groupID, 10)+"/remove-member",
		strings.NewReader("user_id="+strconv.FormatInt(lastUserID, 10)+"&memberPage=2&memberPerPage=10"))
	r.SetPathValue("group_id", strconv.FormatInt(groupID, 10))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r = withUserContext(r, user)
	w := httptest.NewRecorder()
	h.RemoveMemberFromGroup(w, r)
	loc := w.Header().Get("Location")
	if !strings.Contains(loc, "memberPage=2") {
		t.Fatalf("redirect must keep the current page number, got %s", loc)
	}

	// Following the redirect: 10 members remain on one page, so the view must
	// clamp from the stale page 2 to page 1 instead of rendering an empty table.
	query := strings.TrimPrefix(loc, "/groups/"+strconv.FormatInt(groupID, 10)+"/edit?")
	w = getEditPage(t, h, groupID, query)
	body := w.Body.String()
	if !strings.Contains(body, "MemberPage=1/1/10/10") {
		t.Errorf("the stale page must clamp to the last valid page, got: %s", body)
	}
	if strings.Contains(membersSection(body), "pgc-010") {
		t.Errorf("the removed member must not render, got: %s", membersSection(body))
	}
}

// TestEditGroupPage_ZoneTotalReflectsStoredGrants pins the read-only
// contract of the zone table: it reflects the stored grants as-is, so the
// total and the page contents include orphaned grants (zones absent from
// PowerDNS) until the hourly background reconciliation job removes them.
func TestEditGroupPage_ZoneTotalReflectsStoredGrants(t *testing.T) {
	t.Parallel()
	h, srv := newTestHandlerWithPDNS(t, pdnsZonesJSONHandler("kept.example."))
	defer srv.Close()

	groupID := seedGroup(t, h, "rec-group", "")
	seedGroupZoneGrant(t, h, groupID, "kept.example.")
	seedGroupZoneGrant(t, h, groupID, "gone.example.")

	w := getEditPage(t, h, groupID, "")
	body := w.Body.String()
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, body)
	}
	if !strings.Contains(body, "ZonePage=1/1/2/10") {
		t.Errorf("the zone total must reflect the stored grants (2, orphaned included), got: %s", body)
	}
	if !strings.Contains(body, "kept.example.") {
		t.Errorf("the live grant must render, got: %s", body)
	}
	if !strings.Contains(body, "gone.example.") {
		t.Errorf("the page is read-only: the orphaned grant must still render, got: %s", body)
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
