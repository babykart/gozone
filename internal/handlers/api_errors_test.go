package handlers

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/babykart/gozone/internal/dnsops"
	"github.com/babykart/gozone/internal/models"
	"github.com/babykart/gozone/internal/pdns"
)

func TestAPICreateZone_InvalidJSON(t *testing.T) {
	t.Parallel()
	h, pdnsSrv := newTestHandlerWithPDNS(t, nil)
	defer pdnsSrv.Close()

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/api/v1/zones", jsonBody(`not json`))
	r.Header.Set("Content-Type", "application/json")
	h.APICreateZone(w, withTestAdmin(t, h, r))

	if w.Code != http.StatusBadRequest {
		t.Errorf("expected 400, got %d", w.Code)
	}
}

// TestAPICreateRecord_MissingZoneIs404 pins the missing-zone mapping: a
// record create against a zone PowerDNS does not know must answer 404
// ZONE_NOT_FOUND ("zone not found"), not a blanket 500.
func TestAPICreateRecord_MissingZoneIs404(t *testing.T) {
	t.Parallel()
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		w.Write([]byte(`{"error":"Not Found"}`)) // #nosec G104 -- test helper
	})
	defer pdnsSrv.Close()

	body := `{"name":"www.example.com.","type":"A","ttl":300,"records":[{"content":"1.2.3.4"}]}`
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/api/v1/zones/example.com./records", jsonBody(body))
	r.Header.Set("Content-Type", "application/json")
	r.SetPathValue("zone_id", "example.com.")
	h.APICreateRecord(w, withTestAdmin(t, h, r))

	if w.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for missing zone, got %d", w.Code)
	}
	var resp apiError
	json.NewDecoder(w.Body).Decode(&resp)
	if resp.Code != ErrCodeZoneNotFound {
		t.Errorf("expected code %s, got %s", ErrCodeZoneNotFound, resp.Code)
	}
	if resp.Message != "zone not found" {
		t.Errorf("expected 'zone not found' label, got %q", resp.Message)
	}
}

func TestAPIDeleteRecord_InvalidJSON(t *testing.T) {
	t.Parallel()
	h, pdnsSrv := newTestHandlerWithPDNS(t, nil)
	defer pdnsSrv.Close()

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodDelete, "/api/v1/zones/example.com/records", jsonBody(`bad`))
	r.Header.Set("Content-Type", "application/json")
	r.SetPathValue("zone_id", "example.com")
	h.APIDeleteRecord(w, withTestAdmin(t, h, r))

	if w.Code != http.StatusBadRequest {
		t.Errorf("expected 400, got %d", w.Code)
	}
}

func TestAPIListZones_PDNSError(t *testing.T) {
	t.Parallel()
	h, pdnsSrv := newTestHandlerWithPDNS(t, nil)
	defer pdnsSrv.Close()

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/api/v1/zones", nil)
	h.APIListZones(w, r)

	if w.Code != http.StatusInternalServerError {
		t.Errorf("expected 500, got %d", w.Code)
	}
	var resp apiError
	json.NewDecoder(w.Body).Decode(&resp)
	if resp.Code != ErrCodeInternalError {
		t.Errorf("expected code %s, got %s", ErrCodeInternalError, resp.Code)
	}
}

// TestAPIListZones_UpstreamAuthError verifies a GoZone→PowerDNS 401/403 maps
// to 502 UPSTREAM_AUTH_ERROR on the list endpoint too — the client's key is
// valid; GoZone's own upstream credential is broken.
func TestAPIListZones_UpstreamAuthError(t *testing.T) {
	t.Parallel()
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	})
	defer pdnsSrv.Close()

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/api/v1/zones", nil)
	h.APIListZones(w, r)

	if w.Code != http.StatusBadGateway {
		t.Fatalf("expected 502, got %d", w.Code)
	}
	var resp apiError
	json.NewDecoder(w.Body).Decode(&resp)
	if resp.Code != ErrCodeUpstreamAuthError {
		t.Errorf("expected code %s, got %s", ErrCodeUpstreamAuthError, resp.Code)
	}
}

// TestAPIListZones_FilterErrorFailClosed is a fail-closed regression: when
// filterZonesForUser fails (DB error in the zone-group lookup), the endpoint
// must stay fail-closed — never return the unfiltered zones. It now surfaces
// the outage as HTTP 500 instead of 200-with-empty-list: an empty list would
// present a database fault as "you have no zones", indistinguishable from a
// legitimate empty state.
func TestAPIListZones_FilterErrorFailClosed(t *testing.T) {
	t.Parallel()
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode([]models.Zone{
			{ID: "a.example.", Name: "a.example.", Kind: "Native"},
			{ID: "b.example.", Name: "b.example.", Kind: "Native"},
		})
	})
	defer pdnsSrv.Close()

	userID := seedUserWithHash(t, h, "zoneuser", "pass", "user")

	// Break the zone-group lookup so filterZonesForUser returns an error.
	if _, err := h.DB.Exec("DROP TABLE zone_group_zones"); err != nil {
		t.Fatalf("drop zone_group_zones: %v", err)
	}

	user := &models.User{ID: userID, Username: "zoneuser", Role: "user"}
	r := withUserContext(httptest.NewRequest(http.MethodGet, "/api/v1/zones", nil), user)
	w := httptest.NewRecorder()
	h.APIListZones(w, r)

	if w.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 (fail-closed with a visible error), got %d: %s", w.Code, w.Body.String())
	}
	var resp apiError
	if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
		t.Fatal(err)
	}
	if resp.Code != ErrCodeInternalError {
		t.Errorf("expected code %s, got %s", ErrCodeInternalError, resp.Code)
	}
	// The fail-closed invariant: no zone name may ever appear in the body.
	if body := w.Body.String(); strings.Contains(body, "a.example") || strings.Contains(body, "b.example") {
		t.Errorf("unfiltered zones leaked into the error response: %s", body)
	}
}

func TestAPIGetZone_NotFound(t *testing.T) {
	t.Parallel()
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		w.Write([]byte(`{"error":"Not Found"}`))
	})
	defer pdnsSrv.Close()

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/api/v1/zones/nonexistent", nil)
	r.SetPathValue("zone_id", "nonexistent")
	h.APIGetZone(w, withTestAdmin(t, h, r))

	if w.Code != http.StatusNotFound {
		t.Errorf("expected 404, got %d", w.Code)
	}
	var resp apiError
	json.NewDecoder(w.Body).Decode(&resp)
	if resp.Code != ErrCodeZoneNotFound {
		t.Errorf("expected code %s, got %s", ErrCodeZoneNotFound, resp.Code)
	}
}

// TestPdnsErrorStatus_Mapping pins the full PowerDNS error mapping table,
// including the wrapped-error cases callers actually produce.
func TestPdnsErrorStatus_Mapping(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name         string
		err          error
		notFoundCode string
		wantStatus   int
		wantCode     string
	}{
		{"not found uses the caller's code", fmt.Errorf("get: %w", pdns.ErrNotFound), ErrCodeZoneNotFound, http.StatusNotFound, ErrCodeZoneNotFound},
		{"validation", fmt.Errorf("patch: %w", pdns.ErrValidation), ErrCodeRecordError, http.StatusBadRequest, ErrCodeValidationError},
		{"conflict", fmt.Errorf("patch: %w", pdns.ErrConflict), ErrCodeRecordError, http.StatusConflict, ErrCodeConflict},
		{"upstream auth is 502, never 401", fmt.Errorf("patch: %w", pdns.ErrUnauthorized), ErrCodeRecordError, http.StatusBadGateway, ErrCodeUpstreamAuthError},
		{"lua updates disabled", fmt.Errorf("patch: %w", pdns.ErrLuaUpdatesDisabled), ErrCodeRecordError, http.StatusBadRequest, ErrCodeLuaUpdatesDisabled},
		{"unknown stays internal", errors.New("connection refused"), ErrCodeRecordError, http.StatusInternalServerError, ErrCodeInternalError},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			status, code := pdnsErrorStatus(tc.err, tc.notFoundCode)
			if status != tc.wantStatus || code != tc.wantCode {
				t.Errorf("pdnsErrorStatus(%v) = %d/%s, want %d/%s", tc.err, status, code, tc.wantStatus, tc.wantCode)
			}
		})
	}
}

// TestZoneLockErrorResponse pins the lock-contention mapping of the web
// zone-lock helpers: dnsops.ErrZoneBusy (held directly or wrapped in a
// StageError at StageLock) answers 409 with a retry-later message, while any
// other lock failure keeps the generic 500.
func TestZoneLockErrorResponse(t *testing.T) {
	t.Parallel()
	status, msg := zoneLockErrorResponse(&dnsops.StageError{Stage: dnsops.StageLock, Err: dnsops.ErrZoneBusy})
	if status != http.StatusConflict {
		t.Errorf("zoneLockErrorResponse(ErrZoneBusy) status = %d, want 409", status)
	}
	if msg == "" {
		t.Error("zoneLockErrorResponse(ErrZoneBusy) message must not be empty")
	}

	status, _ = zoneLockErrorResponse(errors.New("connection refused"))
	if status != http.StatusInternalServerError {
		t.Errorf("zoneLockErrorResponse(generic error) status = %d, want 500", status)
	}
}

// TestPDNSErrorStatus_ZoneBusy pins the zone-lock contention mapping: a
// dnsops.ErrZoneBusy — bare or wrapped in a StageError at StageLock — is a
// client-retryable 409 ZONE_BUSY, not a 500 INTERNAL_ERROR. The code string
// is asserted literally because the ErrCodeZoneBusy constant lands in the
// same change as the sentinel.
func TestPDNSErrorStatus_ZoneBusy(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		err  error
	}{
		{"bare sentinel", dnsops.ErrZoneBusy},
		{"stage-lock wrapped", &dnsops.StageError{Stage: dnsops.StageLock, Err: dnsops.ErrZoneBusy}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			status, code := pdnsErrorStatus(tc.err, ErrCodeZoneNotFound)
			if status != http.StatusConflict {
				t.Errorf("pdnsErrorStatus(%v) status = %d, want %d", tc.err, status, http.StatusConflict)
			}
			if code != "ZONE_BUSY" {
				t.Errorf("pdnsErrorStatus(%v) code = %q, want %q", tc.err, code, "ZONE_BUSY")
			}
		})
	}
}

func TestAPIGetZone_PDNSError(t *testing.T) {
	t.Parallel()
	h, pdnsSrv := newTestHandlerWithPDNS(t, nil)
	defer pdnsSrv.Close()

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/api/v1/zones/example.com", nil)
	r.SetPathValue("zone_id", "example.com")
	h.APIGetZone(w, withTestAdmin(t, h, r))

	if w.Code != http.StatusInternalServerError {
		t.Errorf("expected 500, got %d", w.Code)
	}
	var resp apiError
	json.NewDecoder(w.Body).Decode(&resp)
	if resp.Code != ErrCodeInternalError {
		t.Errorf("expected code %s, got %s", ErrCodeInternalError, resp.Code)
	}
}

// TestAPIGetZone_PDNSUnauthorizedIs502 pins the upstream-auth mapping: a 401
// from PowerDNS must NOT surface as this API's own 401 — the client's API key
// was already validated, and a 401 would tell a correctly-authenticated
// caller their key is invalid. It is a gateway failure: 502
// UPSTREAM_AUTH_ERROR.
func TestAPIGetZone_PDNSUnauthorizedIs502(t *testing.T) {
	t.Parallel()
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		w.Write([]byte(`{"error":"unauthorized"}`))
	})
	defer pdnsSrv.Close()

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/api/v1/zones/example.com", nil)
	r.SetPathValue("zone_id", "example.com")
	h.APIGetZone(w, withTestAdmin(t, h, r))

	if w.Code != http.StatusBadGateway {
		t.Errorf("expected 502 for PowerDNS auth failure, got %d", w.Code)
	}
	var resp apiError
	json.NewDecoder(w.Body).Decode(&resp)
	if resp.Code != ErrCodeUpstreamAuthError {
		t.Errorf("expected code %s, got %s", ErrCodeUpstreamAuthError, resp.Code)
	}
}

func TestAPICreateZone_PDNSError(t *testing.T) {
	t.Parallel()
	h, pdnsSrv := newTestHandlerWithPDNS(t, nil)
	defer pdnsSrv.Close()

	body := `{"name":"fail.example.com","kind":"Native"}`
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/api/v1/zones", jsonBody(body))
	r.Header.Set("Content-Type", "application/json")
	h.APICreateZone(w, withTestAdmin(t, h, r))

	if w.Code != http.StatusInternalServerError {
		t.Errorf("expected 500, got %d", w.Code)
	}
}

func TestAPIDeleteZone_PDNSError(t *testing.T) {
	t.Parallel()
	h, pdnsSrv := newTestHandlerWithPDNS(t, nil)
	defer pdnsSrv.Close()

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodDelete, "/api/v1/zones/example.com", nil)
	r.SetPathValue("zone_id", "example.com")
	h.APIDeleteZone(w, withTestAdmin(t, h, r))

	if w.Code != http.StatusInternalServerError {
		t.Errorf("expected 500, got %d", w.Code)
	}
}

// TestAPIZoneEndpoints_InvalidZoneID pins the REST mapping of the service
// layer's ErrInvalidZoneID (returned when a handler is invoked directly
// without the router's CanonicalizeZoneID middleware, or on a future route):
// a client-supplied invalid zone ID is a 400 VALIDATION_ERROR — never a 500
// INTERNAL_ERROR, never attributed to PowerDNS, and never forwarded upstream.
func TestAPIZoneEndpoints_InvalidZoneID(t *testing.T) {
	t.Parallel()
	var pdnsCalls atomic.Int32
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		pdnsCalls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{}`)) // #nosec G104 -- test helper
	})
	defer pdnsSrv.Close()

	endpoints := []struct {
		name   string
		method string
		path   string
		call   func(http.ResponseWriter, *http.Request)
	}{
		{"APIGetZone", http.MethodGet, "/api/v1/zones/evil/../x", h.APIGetZone},
		{"APIDeleteZone", http.MethodDelete, "/api/v1/zones/evil/../x", h.APIDeleteZone},
	}
	for _, ep := range endpoints {
		t.Run(ep.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			r := httptest.NewRequest(ep.method, ep.path, nil)
			r.SetPathValue("zone_id", "evil/../x")
			ep.call(w, withTestAdmin(t, h, r))

			if w.Code != http.StatusBadRequest {
				t.Errorf("expected 400 for invalid zone id, got %d (body: %s)", w.Code, w.Body.String())
			}
			var resp apiError
			if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
				t.Fatalf("decode error envelope: %v", err)
			}
			if resp.Code != ErrCodeValidationError {
				t.Errorf("expected code %s, got %s", ErrCodeValidationError, resp.Code)
			}
		})
	}
	if n := pdnsCalls.Load(); n != 0 {
		t.Errorf("invalid zone id must be rejected before PowerDNS, got %d upstream calls", n)
	}
}

func TestAPIListRecords_PDNSError(t *testing.T) {
	t.Parallel()
	h, pdnsSrv := newTestHandlerWithPDNS(t, nil)
	defer pdnsSrv.Close()

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/api/v1/zones/example.com/records", nil)
	r.SetPathValue("zone_id", "example.com")
	h.APIListRecords(w, withTestAdmin(t, h, r))

	if w.Code != http.StatusInternalServerError {
		t.Errorf("expected 500, got %d", w.Code)
	}
}

func TestAPIListRecords_NotFound(t *testing.T) {
	t.Parallel()
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		w.Write([]byte(`{"error":"Not Found"}`))
	})
	defer pdnsSrv.Close()

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/api/v1/zones/nonexistent/records", nil)
	r.SetPathValue("zone_id", "nonexistent")
	h.APIListRecords(w, withTestAdmin(t, h, r))

	if w.Code != http.StatusNotFound {
		t.Errorf("expected 404, got %d", w.Code)
	}
	var resp apiError
	json.NewDecoder(w.Body).Decode(&resp)
	if resp.Code != ErrCodeRecordNotFound {
		t.Errorf("expected code %s, got %s", ErrCodeRecordNotFound, resp.Code)
	}
}

func TestAPIListRecords_NullResponse(t *testing.T) {
	t.Parallel()
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`null`))
	})
	defer pdnsSrv.Close()

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/api/v1/zones/example.com/records", nil)
	r.SetPathValue("zone_id", "example.com")
	h.APIListRecords(w, withTestAdmin(t, h, r))

	if w.Code != http.StatusOK {
		t.Errorf("expected 200, got %d", w.Code)
	}
	var records []models.RRSet
	json.NewDecoder(w.Body).Decode(&records)
	if records == nil {
		t.Error("expected empty slice, got nil")
	}
}

func TestAPICreateRecord_PDNSError(t *testing.T) {
	t.Parallel()
	h, pdnsSrv := newTestHandlerWithPDNS(t, nil)
	defer pdnsSrv.Close()

	body := `{"name":"www.example.com","type":"A","ttl":300,"records":[{"content":"1.2.3.4"}]}`
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/api/v1/zones/example.com/records", jsonBody(body))
	r.Header.Set("Content-Type", "application/json")
	r.SetPathValue("zone_id", "example.com")
	h.APICreateRecord(w, withTestAdmin(t, h, r))

	if w.Code != http.StatusInternalServerError {
		t.Errorf("expected 500, got %d", w.Code)
	}
}

func TestAPICreateRecord_InvalidJSON(t *testing.T) {
	t.Parallel()
	h, pdnsSrv := newTestHandlerWithPDNS(t, nil)
	defer pdnsSrv.Close()

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/api/v1/zones/example.com/records", jsonBody(`bad`))
	r.Header.Set("Content-Type", "application/json")
	r.SetPathValue("zone_id", "example.com")
	h.APICreateRecord(w, withTestAdmin(t, h, r))

	if w.Code != http.StatusBadRequest {
		t.Errorf("expected 400, got %d", w.Code)
	}
}

func TestAPIUpdateRecord_PDNSError(t *testing.T) {
	t.Parallel()
	h, pdnsSrv := newTestHandlerWithPDNS(t, nil)
	defer pdnsSrv.Close()

	body := `{"name":"www.example.com","type":"A","ttl":600,"records":[{"content":"5.6.7.8"}]}`
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPut, "/api/v1/zones/example.com/records", jsonBody(body))
	r.Header.Set("Content-Type", "application/json")
	r.SetPathValue("zone_id", "example.com")
	h.APIUpdateRecord(w, withTestAdmin(t, h, r))

	if w.Code != http.StatusInternalServerError {
		t.Errorf("expected 500, got %d", w.Code)
	}
}

func TestAPIUpdateRecord_InvalidJSON(t *testing.T) {
	t.Parallel()
	h, pdnsSrv := newTestHandlerWithPDNS(t, nil)
	defer pdnsSrv.Close()

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPut, "/api/v1/zones/example.com/records", jsonBody(`bad`))
	r.Header.Set("Content-Type", "application/json")
	r.SetPathValue("zone_id", "example.com")
	h.APIUpdateRecord(w, withTestAdmin(t, h, r))

	if w.Code != http.StatusBadRequest {
		t.Errorf("expected 400, got %d", w.Code)
	}
}

func TestAPIDeleteRecord_PDNSError(t *testing.T) {
	t.Parallel()
	h, pdnsSrv := newTestHandlerWithPDNS(t, nil)
	defer pdnsSrv.Close()

	body := `{"name":"www.example.com","type":"A"}`
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodDelete, "/api/v1/zones/example.com/records", jsonBody(body))
	r.Header.Set("Content-Type", "application/json")
	r.SetPathValue("zone_id", "example.com")
	h.APIDeleteRecord(w, withTestAdmin(t, h, r))

	if w.Code != http.StatusInternalServerError {
		t.Errorf("expected 500, got %d", w.Code)
	}
}

func TestAPIStats_PDNSError(t *testing.T) {
	t.Parallel()
	h, pdnsSrv := newTestHandlerWithPDNS(t, nil)
	defer pdnsSrv.Close()

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/api/v1/stats", nil)
	h.APIStats(w, r)

	if w.Code != http.StatusInternalServerError {
		t.Errorf("expected 500, got %d", w.Code)
	}
	// When both upstream calls fail, the fatal stage wins: the classification
	// is the zone-list one (the count is unknowable), not the degradable
	// statistics one.
	var resp apiError
	json.NewDecoder(w.Body).Decode(&resp)
	if resp.Code != ErrCodeInternalError {
		t.Errorf("expected code %s for a dual failure, got %s", ErrCodeInternalError, resp.Code)
	}
}

// TestAPIStats_ZoneListErrorSurfaces pins that a failed zone list is an
// error, not a silent zone_count: 0. The statistics call succeeds (the two
// are independent upstream calls) while the zone list 500s — the endpoint
// must answer 500 instead of presenting an empty tenant.
func TestAPIStats_ZoneListErrorSurfaces(t *testing.T) {
	t.Parallel()
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if strings.Contains(r.URL.Path, "/zones") {
			w.WriteHeader(http.StatusInternalServerError)
			w.Write([]byte(`{"error":"boom"}`)) // #nosec G104 -- test helper
			return
		}
		json.NewEncoder(w).Encode([]map[string]interface{}{})
	})
	defer pdnsSrv.Close()

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/api/v1/stats", nil)
	h.APIStats(w, r)

	if w.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 for a failed zone list, got %d: %s", w.Code, w.Body.String())
	}
	var resp apiError
	json.NewDecoder(w.Body).Decode(&resp)
	// A raw upstream 500 is not a typed PowerDNS category: pdnsErrorStatus
	// falls through to INTERNAL_ERROR. The point under test is that the
	// failure SURFACES as an error status instead of zone_count: 0.
	if resp.Code != ErrCodeInternalError {
		t.Errorf("expected code %s, got %s", ErrCodeInternalError, resp.Code)
	}
	if strings.Contains(w.Body.String(), "zone_count") {
		t.Errorf("no stats body may be returned when the zone list failed: %s", w.Body.String())
	}
}

// TestAPIStats_ZoneFilterErrorSurfaces500 is the /api/v1/stats variant: a
// failed zone-access lookup must not answer 200 with zone_count: 0, which a
// caller would read as an empty tenant rather than an outage.
func TestAPIStats_ZoneFilterErrorSurfaces500(t *testing.T) {
	t.Parallel()
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if strings.Contains(r.URL.Path, "/zones") {
			json.NewEncoder(w).Encode([]models.Zone{
				{ID: "a.example.", Name: "a.example.", Kind: "Native"},
			})
			return
		}
		json.NewEncoder(w).Encode([]map[string]interface{}{})
	})
	defer pdnsSrv.Close()

	userID := seedUserWithHash(t, h, "statsuser", "pass", "user")
	if _, err := h.DB.Exec("DROP TABLE zone_group_zones"); err != nil {
		t.Fatalf("drop zone_group_zones: %v", err)
	}

	user := &models.User{ID: userID, Username: "statsuser", Role: "user"}
	r := withUserContext(httptest.NewRequest(http.MethodGet, "/api/v1/stats", nil), user)
	w := httptest.NewRecorder()
	h.APIStats(w, r)

	if w.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 for a failed zone-access lookup, got %d: %s", w.Code, w.Body.String())
	}
	var resp apiError
	if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
		t.Fatal(err)
	}
	if resp.Code != ErrCodeInternalError {
		t.Errorf("expected code %s, got %s", ErrCodeInternalError, resp.Code)
	}
}

// TestAPICreateRecord_PatchStage404IsRecordNotFound pins the create-path
// PATCH-stage mapping: the pre-write RRSet fetch succeeds (the zone exists)
// but the PowerDNS PATCH answers 404, so the client gets 404
// RECORD_NOT_FOUND — not the fetch stage's ZONE_NOT_FOUND and not the
// generic RECORD_ERROR.
func TestAPICreateRecord_PatchStage404IsRecordNotFound(t *testing.T) {
	t.Parallel()
	h, pdnsSrv := newTestHandlerWithPDNS(t, patchStage404PDNS)
	defer pdnsSrv.Close()

	body := `{"name":"www.example.com.","type":"A","ttl":300,"records":[{"content":"1.2.3.4"}]}`
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/api/v1/zones/example.com./records", jsonBody(body))
	r.Header.Set("Content-Type", "application/json")
	r.SetPathValue("zone_id", "example.com.")
	h.APICreateRecord(w, withTestAdmin(t, h, r))

	if w.Code != http.StatusNotFound {
		t.Fatalf("expected 404, got %d (%s)", w.Code, w.Body.String())
	}
	var resp apiError
	if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
		t.Fatalf("decode error body: %v", err)
	}
	if resp.Code != ErrCodeRecordNotFound {
		t.Errorf("PATCH-stage 404 must map to code %s, got %s", ErrCodeRecordNotFound, resp.Code)
	}
}

// TestAPIUpdateRecord_PatchStage404IsRecordNotFound is the REPLACE
// counterpart: the audit before-image fetch succeeds, the PATCH answers 404
// and the client gets 404 RECORD_NOT_FOUND.
func TestAPIUpdateRecord_PatchStage404IsRecordNotFound(t *testing.T) {
	t.Parallel()
	h, pdnsSrv := newTestHandlerWithPDNS(t, patchStage404PDNS)
	defer pdnsSrv.Close()

	body := `{"name":"www.example.com.","type":"A","ttl":600,"records":[{"content":"5.6.7.8"}]}`
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPut, "/api/v1/zones/example.com./records", jsonBody(body))
	r.Header.Set("Content-Type", "application/json")
	r.SetPathValue("zone_id", "example.com.")
	h.APIUpdateRecord(w, withTestAdmin(t, h, r))

	if w.Code != http.StatusNotFound {
		t.Fatalf("expected 404, got %d (%s)", w.Code, w.Body.String())
	}
	var resp apiError
	if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
		t.Fatalf("decode error body: %v", err)
	}
	if resp.Code != ErrCodeRecordNotFound {
		t.Errorf("PATCH-stage 404 must map to code %s, got %s", ErrCodeRecordNotFound, resp.Code)
	}
}

// TestAPIDeleteRecord_PatchStage404IsRecordNotFound closes the triplet: a
// DELETE whose audit snapshot fetch succeeds but whose PowerDNS write answers
// 404 maps to 404 RECORD_NOT_FOUND.
func TestAPIDeleteRecord_PatchStage404IsRecordNotFound(t *testing.T) {
	t.Parallel()
	h, pdnsSrv := newTestHandlerWithPDNS(t, patchStage404PDNS)
	defer pdnsSrv.Close()

	body := `{"name":"www.example.com.","type":"A"}`
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodDelete, "/api/v1/zones/example.com./records", jsonBody(body))
	r.Header.Set("Content-Type", "application/json")
	r.SetPathValue("zone_id", "example.com.")
	h.APIDeleteRecord(w, withTestAdmin(t, h, r))

	if w.Code != http.StatusNotFound {
		t.Fatalf("expected 404, got %d (%s)", w.Code, w.Body.String())
	}
	var resp apiError
	if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
		t.Fatalf("decode error body: %v", err)
	}
	if resp.Code != ErrCodeRecordNotFound {
		t.Errorf("PATCH-stage 404 must map to code %s, got %s", ErrCodeRecordNotFound, resp.Code)
	}
}
