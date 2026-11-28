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

// These tests pin the PER-ROW gate ORDER in BulkDeleteRecords: rows are
// processed in submission order, and each row's LUA administrator gate runs
// before any later row is even looked at — a plain user selecting a LUA row
// gets the 403 LUA refusal even when a later row is malformed, never the 400
// that row would produce on its own.

// TestBulkDeleteRecords_LuaGatePrecedesLaterRowValidation: row 1 selects a
// LUA record (forbidden for a plain user), row 2 carries an invalid record
// type (a 400 if it were reached). The LUA gate on row 1 fires first: the
// response is the 403 LUA refusal and PowerDNS is never touched.
func TestBulkDeleteRecords_LuaGatePrecedesLaterRowValidation(t *testing.T) {
	t.Parallel()
	var sent []models.RRSet
	list := []models.RRSet{
		{Name: "www.example.com.", Type: "LUA", TTL: 3600, Records: []models.RecordInfo{
			{Content: luaGateContent},
		}},
	}
	h, pdnsSrv := newTestHandlerWithPDNS(t, listAndCapturePDNS(t, &sent, list))
	defer pdnsSrv.Close()

	plainID := testutil.SeedTestUser(t, h.DB, "plainprecedence", "pass", "user", true)
	user := &models.User{ID: plainID, Username: "plainprecedence", Role: "user"}

	body := "name=www&type=LUA&original_content=" + url.QueryEscape(luaGateContent) + "&original_priority=0" +
		"&name=bad&type=NOPE&original_content=x&original_priority=0"
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com/records/bulk-delete", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetPathValue("zone_id", "example.com")
	r = withUserContext(r, user)
	w := httptest.NewRecorder()
	h.BulkDeleteRecords(w, r)

	if w.Code != http.StatusForbidden {
		t.Errorf("expected 403 (LUA gate on the first row), got %d (%s)", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), "Only DNS administrators can manage LUA records") {
		t.Errorf("expected the LUA gate refusal, got %q", w.Body.String())
	}
	if len(sent) != 0 {
		t.Errorf("the gate must fire before any PowerDNS write; PDNS received %+v", sent)
	}
}

// TestBulkDeleteRecords_LaterMalformedRow400ForDNSAdmin is the control for
// the precedence pin: the same two-row POST submitted by a DNS administrator
// passes the LUA gate on row 1 and then fails row 2's record-type validation
// with 400 — proving the 403 above is row order, not the malformed row being
// silently ignored.
func TestBulkDeleteRecords_LaterMalformedRow400ForDNSAdmin(t *testing.T) {
	t.Parallel()
	var sent []models.RRSet
	h, pdnsSrv := newTestHandlerWithPDNS(t, listAndCapturePDNS(t, &sent, nil))
	defer pdnsSrv.Close()

	adminID := testutil.SeedTestUser(t, h.DB, "adminprecedence", "pass", "admin", true)
	user := &models.User{ID: adminID, Username: "adminprecedence", Role: "admin"}

	body := "name=www&type=LUA&original_content=" + url.QueryEscape(luaGateContent) + "&original_priority=0" +
		"&name=bad&type=NOPE&original_content=x&original_priority=0"
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com/records/bulk-delete", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetPathValue("zone_id", "example.com")
	r = withUserContext(r, user)
	w := httptest.NewRecorder()
	h.BulkDeleteRecords(w, r)

	if w.Code != http.StatusBadRequest {
		t.Errorf("expected 400 (row 2's invalid record type), got %d (%s)", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), "Invalid record type") {
		t.Errorf("expected the record-type validation error, got %q", w.Body.String())
	}
	if len(sent) != 0 {
		t.Errorf("a validation failure must abort before any PowerDNS write; PDNS received %+v", sent)
	}
}
