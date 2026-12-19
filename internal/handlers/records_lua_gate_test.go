package handlers

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/babykart/gozone/internal/models"
	"github.com/babykart/gozone/internal/testutil"
)

// The LUA write gate (only DNS admins may write LUA records — the content is
// executable Lua evaluated by the PowerDNS process) is enforced in the
// dnsops service layer for every write transport, and the web bulk flows
// (batch-create, zone import, bulk-delete) additionally keep their
// historical early gate ahead of the service call. These tests pin the gate
// on those web paths: a plain user holding a zone grant (so the service's
// zone authorization passes and the refusal provably comes from the LUA
// gate, not from zone denial) must get HTTP 403 and the record must never
// reach PowerDNS.

// luaGateContent is the canonical PowerDNS LUA record content: a query type
// plus the quoted Lua snippet the server would execute.
const luaGateContent = `A "ifportup(443, {'192.0.2.1'})"`

// seedLuaGateZoneGrant grants userID access to zoneID through a zone group,
// so the dnsops service's authorizeZone passes and a refusal can only come
// from the LUA write gate. zoneID must be the canonical identifier for the
// zone the handler passes to the service: these tests invoke the handler
// without the canonicalizing route middleware, so CanAccessZone canonicalizes
// the raw {zone_id} path value and matches it against canonical stored grants
// (lowercase, trailing dot) — seeds must use the canonical dotted form. IDs
// are retrieved portably (insertReturnID) for the dialect test matrix.
func seedLuaGateZoneGrant(t *testing.T, h *Handler, userID int64, zoneID string) {
	t.Helper()
	groupID := insertReturnID(t, h.DB, "INSERT INTO zone_groups (name) VALUES ('lua-gate')")
	if _, err := h.DB.Exec("INSERT INTO zone_group_members (group_id, user_id) VALUES (?, ?)", groupID, userID); err != nil {
		t.Fatalf("seed zone_group_members: %v", err)
	}
	if _, err := h.DB.Exec("INSERT INTO zone_group_zones (group_id, zone_id) VALUES (?, ?)", groupID, zoneID); err != nil {
		t.Fatalf("seed zone_group_zones: %v", err)
	}
}

// TestBatchCreateRecords_LuaGateDenied: a plain user batch-creating a LUA
// record is refused with 403 and no PATCH is sent to PowerDNS.
func TestBatchCreateRecords_LuaGateDenied(t *testing.T) {
	t.Parallel()
	var sent []models.RRSet
	h, pdnsSrv := newTestHandlerWithPDNS(t, listAndCapturePDNS(t, &sent, nil))
	defer pdnsSrv.Close()

	plainID := testutil.SeedTestUser(t, h.DB, "plainbatch", "pass", "user", true)
	seedLuaGateZoneGrant(t, h, plainID, "example.com.")
	user := &models.User{ID: plainID, Username: "plainbatch", Role: "user"}

	body := "name=www&type=LUA&ttl=3600&content=" + url.QueryEscape(luaGateContent)
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com/records/batch-create", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetPathValue("zone_id", "example.com")
	r = withUserContext(r, user)
	w := httptest.NewRecorder()
	h.BatchCreateRecords(w, r)

	if w.Code != http.StatusForbidden {
		t.Errorf("expected 403 for a plain user writing a LUA record, got %d (%s)", w.Code, w.Body.String())
	}
	if len(sent) != 0 {
		t.Errorf("the gate must fire before any PowerDNS write; PDNS received %+v", sent)
	}
}

// TestImportZone_LuaGateDenied: a plain user importing a BIND zone file that
// contains a LUA record is refused with 403 and no PATCH is sent to
// PowerDNS.
func TestImportZone_LuaGateDenied(t *testing.T) {
	t.Parallel()
	var sent []models.RRSet
	h, pdnsSrv := newTestHandlerWithPDNS(t, listAndCapturePDNS(t, &sent, nil))
	defer pdnsSrv.Close()

	plainID := testutil.SeedTestUser(t, h.DB, "plainimport", "pass", "user", true)
	seedLuaGateZoneGrant(t, h, plainID, "example.com.")
	user := &models.User{ID: plainID, Username: "plainimport", Role: "user"}

	bindContent := "www IN LUA " + luaGateContent + "\n"
	body := importBody("test.zone", "text/plain", bindContent, "")
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com./import", strings.NewReader(body))
	r.SetPathValue("zone_id", "example.com.")
	r.Header.Set("Content-Type", "multipart/form-data; boundary=boundary")
	r = withUserContext(r, user)
	w := httptest.NewRecorder()
	h.ImportZone(w, r)

	if w.Code != http.StatusForbidden {
		t.Errorf("expected 403 for a plain user importing a LUA record, got %d (%s)", w.Code, w.Body.String())
	}
	if len(sent) != 0 {
		t.Errorf("the gate must fire before any PowerDNS write; PDNS received %+v", sent)
	}
}

// TestBulkDeleteRecords_LuaGateDenied: a plain user bulk-deleting a LUA
// record is refused with 403 and no PATCH is sent to PowerDNS. The mock
// serves the LUA RRSet on the read path, so without the gate the delete
// would produce a real PATCH — the empty capture is meaningful.
func TestBulkDeleteRecords_LuaGateDenied(t *testing.T) {
	t.Parallel()
	var sent []models.RRSet
	list := []models.RRSet{
		{Name: "www.example.com.", Type: "LUA", TTL: 3600, Records: []models.RecordInfo{
			{Content: luaGateContent},
		}},
	}
	h, pdnsSrv := newTestHandlerWithPDNS(t, listAndCapturePDNS(t, &sent, list))
	defer pdnsSrv.Close()

	plainID := testutil.SeedTestUser(t, h.DB, "plainbulk", "pass", "user", true)
	seedLuaGateZoneGrant(t, h, plainID, "example.com.")
	user := &models.User{ID: plainID, Username: "plainbulk", Role: "user"}

	body := "name=www&type=LUA&original_content=" + url.QueryEscape(luaGateContent) + "&original_priority=0"
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com/records/bulk-delete", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetPathValue("zone_id", "example.com")
	r = withUserContext(r, user)
	w := httptest.NewRecorder()
	h.BulkDeleteRecords(w, r)

	if w.Code != http.StatusForbidden {
		t.Errorf("expected 403 for a plain user deleting a LUA record, got %d (%s)", w.Code, w.Body.String())
	}
	if len(sent) != 0 {
		t.Errorf("the gate must fire before any PowerDNS write; PDNS received %+v", sent)
	}
}

// TestBatchCreateRecords_LuaGateAllowsTypeA is the control: the gate must
// only block LUA — the same plain user batch-creating an ordinary A record
// succeeds and the RRSet reaches PowerDNS. (303 See Other is this HTML
// endpoint's success response, per TestBatchCreateRecords_Success.)
func TestBatchCreateRecords_LuaGateAllowsTypeA(t *testing.T) {
	t.Parallel()
	var sent []models.RRSet
	h, pdnsSrv := newTestHandlerWithPDNS(t, listAndCapturePDNS(t, &sent, nil))
	defer pdnsSrv.Close()

	plainID := testutil.SeedTestUser(t, h.DB, "plainctrl", "pass", "user", true)
	seedLuaGateZoneGrant(t, h, plainID, "example.com.")
	user := &models.User{ID: plainID, Username: "plainctrl", Role: "user"}

	body := "name=www&type=A&content=192.0.2.1"
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com/records/batch-create", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetPathValue("zone_id", "example.com")
	r = withUserContext(r, user)
	w := httptest.NewRecorder()
	h.BatchCreateRecords(w, r)

	if w.Code != http.StatusSeeOther {
		t.Errorf("control: expected 303 for a plain user creating an A record, got %d (%s)", w.Code, w.Body.String())
	}
	if len(sent) != 1 || sent[0].Type != "A" {
		t.Fatalf("control: expected the A RRSet to reach PowerDNS, got %+v", sent)
	}
	if len(sent[0].Records) != 1 || sent[0].Records[0].Content != "192.0.2.1" {
		t.Errorf("control: expected record content 192.0.2.1, got %+v", sent[0].Records)
	}
}
