package handlers

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/babykart/gozone/internal/models"
	"github.com/babykart/gozone/internal/testutil"
)

// These tests pin the handler-level mapping of an authorization DATABASE
// FAULT (distinct from a genuine denial): the batch flows run through the
// dnsops service, so a failing zone-grant lookup surfaces as
// dnsops.StageError(StageZoneAccess) and must land on a generic 500 — never
// a 400, never a PowerDNS-mapped status, and never a message quoting
// internals.

// TestBatchCreateRecords_AuthzFaultIs500: the HTML batch-create flow answers
// a zone-grant lookup fault with the generic 500 error page and never
// reaches PowerDNS.
func TestBatchCreateRecords_AuthzFaultIs500(t *testing.T) {
	t.Parallel()
	var sent []models.RRSet
	h, pdnsSrv := newTestHandlerWithPDNS(t, listAndCapturePDNS(t, &sent, nil))
	defer pdnsSrv.Close()

	plainID := testutil.SeedTestUser(t, h.DB, "plainauthz", "pass", "user", true)
	user := &models.User{ID: plainID, Username: "plainauthz", Role: "user"}

	// Fault injection: the grant lookup inside the service's authorizeZone
	// fails (same dropped-table pattern the dnsops package tests use). A DNS
	// admin would short-circuit the check, so the caller must be a plain user.
	if _, err := h.DB.Exec("DROP TABLE zone_group_zones"); err != nil {
		t.Fatalf("drop table: %v", err)
	}

	body := "name=www&type=A&content=192.0.2.1"
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com/records/batch-create", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetPathValue("zone_id", "example.com")
	r = withUserContext(r, user)
	w := httptest.NewRecorder()
	h.BatchCreateRecords(w, r)

	if w.Code != http.StatusInternalServerError {
		t.Errorf("expected 500 on an authorization lookup fault, got %d (%s)", w.Code, w.Body.String())
	}
	if strings.Contains(w.Body.String(), "zone_group_zones") {
		t.Errorf("the 500 page must not leak internals, got %q", w.Body.String())
	}
	if len(sent) != 0 {
		t.Errorf("an authorization fault must abort before any PowerDNS write; PDNS received %+v", sent)
	}
}

// TestBulkDeleteRecords_AuthzFaultIs500: the JSON bulk-delete flow answers a
// zone-grant lookup fault with a 500 JSON error body ({"error": ...}, the
// shape app.js consumes) and never reaches PowerDNS. The mock serves the
// selected RRSet, so without the fault the delete would produce a real PATCH
// — the empty capture is meaningful.
func TestBulkDeleteRecords_AuthzFaultIs500(t *testing.T) {
	t.Parallel()
	var sent []models.RRSet
	list := []models.RRSet{
		{Name: "www.example.com.", Type: "A", TTL: 3600, Records: []models.RecordInfo{
			{Content: "192.0.2.1"},
		}},
	}
	h, pdnsSrv := newTestHandlerWithPDNS(t, listAndCapturePDNS(t, &sent, list))
	defer pdnsSrv.Close()

	plainID := testutil.SeedTestUser(t, h.DB, "plainauthzjson", "pass", "user", true)
	user := &models.User{ID: plainID, Username: "plainauthzjson", Role: "user"}

	if _, err := h.DB.Exec("DROP TABLE zone_group_zones"); err != nil {
		t.Fatalf("drop table: %v", err)
	}

	body := "name=www&type=A&original_content=192.0.2.1&original_priority=0"
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com/records/bulk-delete", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetPathValue("zone_id", "example.com")
	r = withUserContext(r, user)
	w := httptest.NewRecorder()
	h.BulkDeleteRecords(w, r)

	if w.Code != http.StatusInternalServerError {
		t.Errorf("expected 500 on an authorization lookup fault, got %d (%s)", w.Code, w.Body.String())
	}
	var resp map[string]string
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("the JSON flow must answer a JSON error body, got %q: %v", w.Body.String(), err)
	}
	if resp["error"] == "" {
		t.Errorf("the JSON error body must carry a non-empty \"error\" message, got %q", w.Body.String())
	}
	if strings.Contains(resp["error"], "zone_group_zones") {
		t.Errorf("the error message must not leak internals, got %q", resp["error"])
	}
	if len(sent) != 0 {
		t.Errorf("an authorization fault must abort before any PowerDNS write; PDNS received %+v", sent)
	}
}

// TestBatchRecords_ZoneDeniedIsAccessForbidden pins the handler-level mapping
// of a genuine zone-authorization DENIAL on the batch flows: an authenticated
// user holding no grant on the zone (writing no LUA record, so the early LUA
// gates stay silent) is refused by the service's authorizeZone with
// ErrForbidden, and both batch adapters answer the plain zone-access 403 —
// never the LUA wording, never a 500 — before any PowerDNS traffic.
func TestBatchRecords_ZoneDeniedIsAccessForbidden(t *testing.T) {
	t.Parallel()

	t.Run("batch-create HTML flow", func(t *testing.T) {
		var sent []models.RRSet
		h, pdnsSrv := newTestHandlerWithPDNS(t, listAndCapturePDNS(t, &sent, nil))
		defer pdnsSrv.Close()

		plainID := testutil.SeedTestUser(t, h.DB, "plaindenied", "pass", "user", true)
		user := &models.User{ID: plainID, Username: "plaindenied", Role: "user"}

		body := "name=www&type=A&content=192.0.2.1"
		r := httptest.NewRequest(http.MethodPost, "/zones/example.com/records/batch-create", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.SetPathValue("zone_id", "example.com")
		r = withUserContext(r, user)
		w := httptest.NewRecorder()
		h.BatchCreateRecords(w, r)

		if w.Code != http.StatusForbidden {
			t.Errorf("expected 403 for a user without zone grant, got %d (%s)", w.Code, w.Body.String())
		}
		if !strings.Contains(w.Body.String(), "You do not have access to this zone") {
			t.Errorf("expected the zone-access refusal, got %q", w.Body.String())
		}
		if len(sent) != 0 {
			t.Errorf("a denial must abort before any PowerDNS write; PDNS received %+v", sent)
		}
	})

	t.Run("bulk-delete JSON flow", func(t *testing.T) {
		var sent []models.RRSet
		list := []models.RRSet{
			{Name: "www.example.com.", Type: "A", TTL: 3600, Records: []models.RecordInfo{
				{Content: "192.0.2.1"},
			}},
		}
		h, pdnsSrv := newTestHandlerWithPDNS(t, listAndCapturePDNS(t, &sent, list))
		defer pdnsSrv.Close()

		plainID := testutil.SeedTestUser(t, h.DB, "plaindeniedjson", "pass", "user", true)
		user := &models.User{ID: plainID, Username: "plaindeniedjson", Role: "user"}

		body := "name=www&type=A&original_content=192.0.2.1&original_priority=0"
		r := httptest.NewRequest(http.MethodPost, "/zones/example.com/records/bulk-delete", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.SetPathValue("zone_id", "example.com")
		r = withUserContext(r, user)
		w := httptest.NewRecorder()
		h.BulkDeleteRecords(w, r)

		if w.Code != http.StatusForbidden {
			t.Errorf("expected 403 for a user without zone grant, got %d (%s)", w.Code, w.Body.String())
		}
		var resp map[string]string
		if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
			t.Fatalf("the JSON flow must answer a JSON error body, got %q: %v", w.Body.String(), err)
		}
		if resp["error"] != "You do not have access to this zone" {
			t.Errorf("expected the zone-access refusal, got %q", resp["error"])
		}
		if len(sent) != 0 {
			t.Errorf("a denial must abort before any PowerDNS write; PDNS received %+v", sent)
		}
	})
}
