package handlers

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/babykart/gozone/internal/middleware"
	"github.com/babykart/gozone/internal/models"
	"github.com/babykart/gozone/internal/testutil"
)

func TestAPIListZones(t *testing.T) {
	t.Parallel()
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode([]models.Zone{
			{ID: "example.com", Name: "example.com", Kind: "Native"},
		})
	})
	defer pdnsSrv.Close()

	// In production the Auth middleware always sets the user (admin sees
	// every zone); the handler is called directly here.
	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	r := withUserContext(httptest.NewRequest(http.MethodGet, "/api/v1/zones", nil), user)
	w := httptest.NewRecorder()
	h.APIListZones(w, r)

	if w.Code != http.StatusOK {
		t.Errorf("expected 200, got %d", w.Code)
	}

	var zones []models.Zone
	if err := json.NewDecoder(w.Body).Decode(&zones); err != nil {
		t.Fatal(err)
	}
	if len(zones) != 1 {
		t.Fatalf("expected 1 zone, got %d", len(zones))
	}
	if zones[0].Name != "example.com" {
		t.Errorf("expected example.com, got %s", zones[0].Name)
	}
}

// TestAPIListZones_NilUserFailsClosed pins the fail-closed fallback: a
// request that reaches the handler without an authenticated user (the Auth
// middleware never ran — a wiring bug) must yield an EMPTY list, never every
// zone.
func TestAPIListZones_NilUserFailsClosed(t *testing.T) {
	t.Parallel()
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode([]models.Zone{
			{ID: "example.com", Name: "example.com", Kind: "Native"},
		})
	})
	defer pdnsSrv.Close()

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/api/v1/zones", nil)
	h.APIListZones(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Code)
	}
	var zones []models.Zone
	if err := json.NewDecoder(w.Body).Decode(&zones); err != nil {
		t.Fatal(err)
	}
	if len(zones) != 0 {
		t.Errorf("a nil user must fail closed to an empty list, got %d zones", len(zones))
	}
}

func TestAPIListZones_Empty(t *testing.T) {
	t.Parallel()
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`null`))
	})
	defer pdnsSrv.Close()

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/api/v1/zones", nil)
	h.APIListZones(w, r)

	var zones []models.Zone
	json.NewDecoder(w.Body).Decode(&zones)
	if zones == nil {
		t.Error("expected empty slice, got nil")
	}
}

func TestAPIGetZone(t *testing.T) {
	t.Parallel()
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(models.Zone{
			ID: "example.com", Name: "example.com", Kind: "Native",
		})
	})
	defer pdnsSrv.Close()

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/api/v1/zones/example.com", nil)
	r.SetPathValue("zone_id", "example.com")
	h.APIGetZone(w, withTestAdmin(t, h, r))

	if w.Code != http.StatusOK {
		t.Errorf("expected 200, got %d", w.Code)
	}

	var zone models.Zone
	json.NewDecoder(w.Body).Decode(&zone)
	if zone.Name != "example.com" {
		t.Errorf("expected example.com, got %s", zone.Name)
	}
}

func TestAPICreateZone(t *testing.T) {
	t.Parallel()
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("expected POST, got %s", r.Method)
		}
		var req models.ZoneCreateRequest
		json.NewDecoder(r.Body).Decode(&req)

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		json.NewEncoder(w).Encode(models.Zone{
			ID: req.Name, Name: req.Name, Kind: req.Kind,
		})
	})
	defer pdnsSrv.Close()

	body := `{"name":"newzone.com","kind":"Native"}`
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/api/v1/zones", jsonBody(body))
	r.Header.Set("Content-Type", "application/json")
	h.APICreateZone(w, withTestAdmin(t, h, r))

	if w.Code != http.StatusCreated {
		t.Errorf("expected 201, got %d", w.Code)
	}
}

// TestAPICreateZone_NormalizesNameAndNameservers verifies that the API
// canonicalises the zone name and nameservers to lowercase + trailing dot,
// matching the UI handler's behaviour. Without this, "example.com" (no dot)
// causes a PDNS error.
func TestAPICreateZone_NormalizesNameAndNameservers(t *testing.T) {
	t.Parallel()
	var sent models.ZoneCreateRequest
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		json.NewDecoder(r.Body).Decode(&sent)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		json.NewEncoder(w).Encode(models.Zone{ID: sent.Name, Name: sent.Name, Kind: sent.Kind})
	})
	defer pdnsSrv.Close()

	body := `{"name":"Example.COM","kind":"Native","nameservers":["ns1.example.com","ns2.example.com."]}`
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/api/v1/zones", jsonBody(body))
	r.Header.Set("Content-Type", "application/json")
	h.APICreateZone(w, withTestAdmin(t, h, r))

	if w.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d (%s)", w.Code, w.Body.String())
	}
	if sent.Name != "example.com." {
		t.Errorf("PDNS received name=%q, want %q", sent.Name, "example.com.")
	}
	if len(sent.Nameservers) != 2 {
		t.Fatalf("expected 2 nameservers, got %d", len(sent.Nameservers))
	}
	if sent.Nameservers[0] != "ns1.example.com." {
		t.Errorf("PDNS received ns[0]=%q, want %q", sent.Nameservers[0], "ns1.example.com.")
	}
	if sent.Nameservers[1] != "ns2.example.com." {
		t.Errorf("PDNS received ns[1]=%q, want %q (no double dot)", sent.Nameservers[1], "ns2.example.com.")
	}
}

func TestAPIDeleteZone(t *testing.T) {
	t.Parallel()
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodDelete {
			t.Errorf("expected DELETE, got %s", r.Method)
		}
		w.WriteHeader(http.StatusNoContent)
	})
	defer pdnsSrv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)
	ctx := context.WithValue(context.Background(), middleware.UserContextKey,
		&models.User{ID: 1, Username: "admin", Role: "admin"})

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodDelete, "/api/v1/zones/example.com", nil)
	r.SetPathValue("zone_id", "example.com")
	r = r.WithContext(ctx)
	h.APIDeleteZone(w, withTestAdmin(t, h, r))

	if w.Code != http.StatusOK {
		t.Errorf("expected 200, got %d", w.Code)
	}

	// Regression: an API-driven zone delete must produce a 'delete_zone'
	// activity log entry attributed to the API key owner. The entry is keyed
	// on the canonical zone ID ("example.com.") because the handler delegates
	// to dnsops.Service.DeleteZone, which canonicalises its zoneID argument —
	// this test calls APIDeleteZone directly with a raw path value, bypassing
	// the router's CanonicalizeZoneID middleware.
	var (
		count      int
		userID     sql.NullInt64
		hasViaAPI  bool
		detailsStr string
	)
	h.DB.QueryRow(`SELECT COUNT(*) FROM activity_logs WHERE action='delete_zone' AND zone_id='example.com.'`).Scan(&count)
	if count != 1 {
		t.Fatalf("expected 1 delete_zone activity log, got %d", count)
	}
	h.DB.QueryRow(`SELECT user_id, details FROM activity_logs WHERE action='delete_zone' AND zone_id='example.com.'`).Scan(&userID, &detailsStr)
	if !userID.Valid || userID.Int64 != 1 {
		t.Errorf("expected delete_zone attributed to user_id=1, got %v", userID)
	}
	hasViaAPI = strings.Contains(detailsStr, "via API")
	if !hasViaAPI {
		t.Errorf("expected details to mention 'via API', got %q", detailsStr)
	}
}

// TestAPICreateZone_LogsActivity pins the audit trail for API-driven zone
// creation: an API key holder must not be able to create zones without a
// trace, mirroring the web CreateZone handler.
func TestAPICreateZone_LogsActivity(t *testing.T) {
	t.Parallel()
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		var req models.ZoneCreateRequest
		json.NewDecoder(r.Body).Decode(&req)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		json.NewEncoder(w).Encode(models.Zone{ID: req.Name, Name: req.Name, Kind: req.Kind})
	})
	defer pdnsSrv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)
	ctx := context.WithValue(context.Background(), middleware.UserContextKey,
		&models.User{ID: 1, Username: "admin", Role: "admin"})

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/api/v1/zones", jsonBody(`{"name":"newzone.com","kind":"Native"}`))
	r.Header.Set("Content-Type", "application/json")
	r = r.WithContext(ctx)
	h.APICreateZone(w, withTestAdmin(t, h, r))

	if w.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d (%s)", w.Code, w.Body.String())
	}
	userID, details, _, _ := apiAuditRow(t, h, "create_zone")
	if !userID.Valid || userID.Int64 != 1 {
		t.Errorf("expected create_zone attributed to user_id=1, got %v", userID)
	}
	if !strings.Contains(details, "via API") {
		t.Errorf("expected details to mention 'via API', got %q", details)
	}
}

// TestAPIExportZone covers the REST export endpoint: bind and csv succeed
// with the right content types and an attachment header, an unknown format
// is a 400, and a user without the zone grant is refused before any
// PowerDNS call.
func TestAPIExportZone(t *testing.T) {
	t.Parallel()
	pdnsHandler := func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(struct {
			models.Zone
			RRSets []models.RRSet `json:"rrsets"`
		}{
			Zone:   models.Zone{ID: "example.com.", Name: "example.com.", Kind: "Native"},
			RRSets: []models.RRSet{{Name: "www.example.com.", Type: "A", TTL: 3600, Records: []models.RecordInfo{{Content: "192.0.2.1"}}}},
		})
	}

	t.Run("bind", func(t *testing.T) {
		h, pdnsSrv := newTestHandlerWithPDNS(t, pdnsHandler)
		defer pdnsSrv.Close()
		user := &models.User{ID: 1, Username: "admin", Role: "admin"}
		r := withUserContext(httptest.NewRequest(http.MethodGet, "/api/v1/zones/example.com./export?format=bind", nil), user)
		r.SetPathValue("zone_id", "example.com.")
		w := httptest.NewRecorder()
		h.APIExportZone(w, r)

		if w.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d (%s)", w.Code, w.Body.String())
		}
		if ct := w.Header().Get("Content-Type"); ct != "text/dns" {
			t.Errorf("Content-Type = %q, want text/dns", ct)
		}
		if cd := w.Header().Get("Content-Disposition"); !strings.Contains(cd, `filename="example.com.zone"`) {
			t.Errorf("Content-Disposition = %q, want example.com.zone attachment", cd)
		}
		if !strings.Contains(w.Body.String(), "$ORIGIN example.com.") {
			t.Errorf("body must be a BIND zone file, got %q", w.Body.String())
		}
	})

	t.Run("csv", func(t *testing.T) {
		h, pdnsSrv := newTestHandlerWithPDNS(t, pdnsHandler)
		defer pdnsSrv.Close()
		user := &models.User{ID: 1, Username: "admin", Role: "admin"}
		r := withUserContext(httptest.NewRequest(http.MethodGet, "/api/v1/zones/example.com./export?format=csv", nil), user)
		r.SetPathValue("zone_id", "example.com.")
		w := httptest.NewRecorder()
		h.APIExportZone(w, r)

		if w.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d (%s)", w.Code, w.Body.String())
		}
		if ct := w.Header().Get("Content-Type"); ct != "text/csv" {
			t.Errorf("Content-Type = %q, want text/csv", ct)
		}
		if !strings.Contains(w.Body.String(), "name,type,content,ttl,priority,disabled,comment") {
			t.Errorf("body must be the CSV export, got %q", w.Body.String())
		}
	})

	t.Run("unknown format", func(t *testing.T) {
		h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
			t.Errorf("no PowerDNS call expected for a bad format, got %s %s", r.Method, r.URL.Path)
		})
		defer pdnsSrv.Close()
		user := &models.User{ID: 1, Username: "admin", Role: "admin"}
		r := withUserContext(httptest.NewRequest(http.MethodGet, "/api/v1/zones/example.com./export?format=xml", nil), user)
		r.SetPathValue("zone_id", "example.com.")
		w := httptest.NewRecorder()
		h.APIExportZone(w, r)

		if w.Code != http.StatusBadRequest {
			t.Fatalf("expected 400, got %d (%s)", w.Code, w.Body.String())
		}
	})

	t.Run("ungranted forbidden", func(t *testing.T) {
		h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
			t.Errorf("no PowerDNS call expected for a refused export, got %s %s", r.Method, r.URL.Path)
		})
		defer pdnsSrv.Close()
		user := &models.User{ID: 2, Username: "plain", Role: "user"}
		r := withUserContext(httptest.NewRequest(http.MethodGet, "/api/v1/zones/example.com./export", nil), user)
		r.SetPathValue("zone_id", "example.com.")
		w := httptest.NewRecorder()
		h.APIExportZone(w, r)

		if w.Code != http.StatusForbidden {
			t.Fatalf("expected 403, got %d (%s)", w.Code, w.Body.String())
		}
	})

	t.Run("zone not found", func(t *testing.T) {
		h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusNotFound)
		})
		defer pdnsSrv.Close()
		user := &models.User{ID: 1, Username: "admin", Role: "admin"}
		r := withUserContext(httptest.NewRequest(http.MethodGet, "/api/v1/zones/missing.example./export", nil), user)
		r.SetPathValue("zone_id", "missing.example.")
		w := httptest.NewRecorder()
		h.APIExportZone(w, r)

		if w.Code != http.StatusNotFound {
			t.Fatalf("expected 404, got %d (%s)", w.Code, w.Body.String())
		}
	})
}

func TestAPIStats(t *testing.T) {
	t.Parallel()
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`[]`))
	})
	defer pdnsSrv.Close()

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/api/v1/stats", nil)
	h.APIStats(w, r)

	if w.Code != http.StatusOK {
		t.Errorf("expected 200, got %d", w.Code)
	}

	var result map[string]interface{}
	json.NewDecoder(w.Body).Decode(&result)
	if _, ok := result["statistics"]; !ok {
		t.Error("expected statistics in response")
	}
	if _, ok := result["zone_count"]; !ok {
		t.Error("expected zone_count in response")
	}
}

// TestAPIStats_NonAdminSeesNoRingOrMapItems is the REST-level regression for
// the statistics info leak: PowerDNS ring (RingStatisticItem) and map
// (MapStatisticItem) items carry per-client traffic detail and must be
// stripped from /api/v1/stats responses for users who are not DNS admins.
// Scalar statistics stay visible.
func TestAPIStats_NonAdminSeesNoRingOrMapItems(t *testing.T) {
	t.Parallel()
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if strings.Contains(r.URL.Path, "/statistics") {
			json.NewEncoder(w).Encode([]models.StatisticItem{
				{Name: "uptime", Type: "StatisticItem", Value: "12345"},
				{Name: "queries", Type: "RingStatisticItem", Value: []interface{}{"example.com."}},
				{Name: "remotes", Type: "MapStatisticItem", Value: map[string]interface{}{"192.0.2.1": 42}},
			})
			return
		}
		json.NewEncoder(w).Encode([]models.Zone{})
	})
	defer pdnsSrv.Close()

	userID := seedUserWithHash(t, h, "statsplain", "pass", "user")
	user := &models.User{ID: userID, Username: "statsplain", Role: "user"}
	r := withUserContext(httptest.NewRequest(http.MethodGet, "/api/v1/stats", nil), user)
	w := httptest.NewRecorder()
	h.APIStats(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}
	body := w.Body.String()
	if !strings.Contains(body, "uptime") {
		t.Errorf("scalar statistic \"uptime\" must be visible to a plain user; body: %s", body)
	}
	for _, leak := range []string{"RingStatisticItem", "MapStatisticItem", "queries", "remotes"} {
		if strings.Contains(body, leak) {
			t.Errorf("statistic detail %q leaked to a plain user; body: %s", leak, body)
		}
	}
}
