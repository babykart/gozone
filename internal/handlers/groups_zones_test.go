package handlers

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/babykart/gozone/internal/models"
	"github.com/babykart/gozone/internal/testutil"
)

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
