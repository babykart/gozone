package handlers

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/babykart/gozone/internal/middleware"
	"github.com/babykart/gozone/internal/models"
	"github.com/babykart/gozone/internal/testutil"
)

// TestAPICreateRecord_LogsActivity pins the audit trail for API-driven record
// creation: before/after snapshots like the web CreateRecord handler (old is
// empty on a brand-new RRSet, carries the merged-away state on an append).
func TestAPICreateRecord_LogsActivity(t *testing.T) {
	t.Parallel()
	var sent []models.RRSet
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			w.Header().Set("Content-Type", "application/json")
			w.Write([]byte(`{"rrsets":[{"name":"www.example.com.","type":"A","ttl":300,"records":[{"content":"1.2.3.4"}]}]}`)) // #nosec G104 -- test helper
			return
		}
		captureRRSets(t, &sent)(w, r)
	})
	defer pdnsSrv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)
	ctx := context.WithValue(context.Background(), middleware.UserContextKey,
		&models.User{ID: 1, Username: "admin", Role: "admin"})

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/api/v1/zones/example.com./records",
		jsonBody(`{"name":"www.example.com.","type":"A","ttl":300,"records":[{"content":"5.6.7.8"}]}`))
	r.Header.Set("Content-Type", "application/json")
	r.SetPathValue("zone_id", "example.com.")
	r = r.WithContext(ctx)
	h.APICreateRecord(w, withTestAdmin(t, h, r))

	if w.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d (%s)", w.Code, w.Body.String())
	}
	userID, details, oldValue, newValue := apiAuditRow(t, h, "create_record")
	if !userID.Valid || userID.Int64 != 1 {
		t.Errorf("expected create_record attributed to user_id=1, got %v", userID)
	}
	if !strings.Contains(details, "via API") {
		t.Errorf("expected details to mention 'via API', got %q", details)
	}
	if !strings.Contains(oldValue, "1.2.3.4") {
		t.Errorf("old_value must snapshot the pre-existing record, got %q", oldValue)
	}
	if !strings.Contains(newValue, "5.6.7.8") {
		t.Errorf("new_value must snapshot the merged RRSet, got %q", newValue)
	}
}

// TestAPIUpdateRecord_LogsActivity pins the audit trail for the API REPLACE:
// old_value snapshots the replaced RRSet, new_value the submitted one.
func TestAPIUpdateRecord_LogsActivity(t *testing.T) {
	t.Parallel()
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			w.Header().Set("Content-Type", "application/json")
			w.Write([]byte(`{"rrsets":[{"name":"www.example.com.","type":"A","ttl":300,"records":[{"content":"1.2.3.4"}]}]}`)) // #nosec G104 -- test helper
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	defer pdnsSrv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)
	ctx := context.WithValue(context.Background(), middleware.UserContextKey,
		&models.User{ID: 1, Username: "admin", Role: "admin"})

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPut, "/api/v1/zones/example.com./records",
		jsonBody(`{"name":"www.example.com.","type":"A","ttl":600,"records":[{"content":"5.6.7.8"}]}`))
	r.Header.Set("Content-Type", "application/json")
	r.SetPathValue("zone_id", "example.com.")
	r = r.WithContext(ctx)
	h.APIUpdateRecord(w, withTestAdmin(t, h, r))

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d (%s)", w.Code, w.Body.String())
	}
	userID, details, oldValue, newValue := apiAuditRow(t, h, "update_record")
	if !userID.Valid || userID.Int64 != 1 {
		t.Errorf("expected update_record attributed to user_id=1, got %v", userID)
	}
	if !strings.Contains(details, "via API") {
		t.Errorf("expected details to mention 'via API', got %q", details)
	}
	if !strings.Contains(oldValue, "1.2.3.4") {
		t.Errorf("old_value must snapshot the replaced record, got %q", oldValue)
	}
	if !strings.Contains(newValue, "5.6.7.8") {
		t.Errorf("new_value must snapshot the submitted RRSet, got %q", newValue)
	}
}

// TestAPIDeleteRecord_LogsActivity pins the audit trail for API-driven record
// deletion: old_value snapshots the RRSet right before it disappears.
func TestAPIDeleteRecord_LogsActivity(t *testing.T) {
	t.Parallel()
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			w.Header().Set("Content-Type", "application/json")
			w.Write([]byte(`{"rrsets":[{"name":"www.example.com.","type":"A","ttl":300,"records":[{"content":"1.2.3.4"}]}]}`)) // #nosec G104 -- test helper
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	defer pdnsSrv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)
	ctx := context.WithValue(context.Background(), middleware.UserContextKey,
		&models.User{ID: 1, Username: "admin", Role: "admin"})

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodDelete, "/api/v1/zones/example.com./records",
		jsonBody(`{"name":"www.example.com.","type":"A"}`))
	r.Header.Set("Content-Type", "application/json")
	r.SetPathValue("zone_id", "example.com.")
	r = r.WithContext(ctx)
	h.APIDeleteRecord(w, withTestAdmin(t, h, r))

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d (%s)", w.Code, w.Body.String())
	}
	userID, details, oldValue, _ := apiAuditRow(t, h, "delete_record")
	if !userID.Valid || userID.Int64 != 1 {
		t.Errorf("expected delete_record attributed to user_id=1, got %v", userID)
	}
	if !strings.Contains(details, "via API") {
		t.Errorf("expected details to mention 'via API', got %q", details)
	}
	if !strings.Contains(oldValue, "1.2.3.4") {
		t.Errorf("old_value must snapshot the deleted record, got %q", oldValue)
	}
}

func TestAPIListRecords(t *testing.T) {
	t.Parallel()
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(struct {
			RRSets []models.RRSet `json:"rrsets"`
		}{
			RRSets: []models.RRSet{
				{Name: "www.example.com", Type: "A", TTL: 300},
			},
		})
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
	if len(records) != 1 {
		t.Fatalf("expected 1 record, got %d", len(records))
	}
}

func TestAPIListRecords_FilteredByName(t *testing.T) {
	t.Parallel()
	var gotPath string
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.RawQuery
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(struct {
			RRSets []models.RRSet `json:"rrsets"`
		}{
			RRSets: []models.RRSet{
				{Name: "www.example.com", Type: "A", TTL: 300, Records: []models.RecordInfo{{Content: "1.2.3.4"}}},
				{Name: "www.example.com", Type: "AAAA", TTL: 300, Records: []models.RecordInfo{{Content: "::1"}}},
			},
		})
	})
	defer pdnsSrv.Close()

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/api/v1/zones/example.com/records?name=www.example.com", nil)
	r.SetPathValue("zone_id", "example.com")
	h.APIListRecords(w, withTestAdmin(t, h, r))

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Code)
	}

	// Name canonicalisation: the handler must canonicalise the name to a
	// trailing-dot FQDN before forwarding to PowerDNS — "www.example.com"
	// (no dot) would silently match nothing against the real backend.
	if !strings.Contains(gotPath, "rrset_name=www.example.com.") {
		t.Errorf("expected rrset_name to be FQDN-canonical, got %q", gotPath)
	}

	var records []models.RRSet
	json.NewDecoder(w.Body).Decode(&records)
	if len(records) != 2 {
		t.Fatalf("expected 2 rrsets (A + AAAA), got %d", len(records))
	}
}

func TestAPIListRecords_FilteredByNameAndType(t *testing.T) {
	t.Parallel()
	var gotPath string
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.RawQuery
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(struct {
			RRSets []models.RRSet `json:"rrsets"`
		}{
			RRSets: []models.RRSet{
				{Name: "www.example.com", Type: "A", TTL: 300, Records: []models.RecordInfo{{Content: "1.2.3.4"}}},
			},
		})
	})
	defer pdnsSrv.Close()

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/api/v1/zones/example.com/records?name=www.example.com&type=A", nil)
	r.SetPathValue("zone_id", "example.com")
	h.APIListRecords(w, withTestAdmin(t, h, r))

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Code)
	}

	if !strings.Contains(gotPath, "rrset_name=www.example.com.") || !strings.Contains(gotPath, "rrset_type=A") {
		t.Errorf("expected FQDN rrset_name + rrset_type=A, got %q", gotPath)
	}

	var records []models.RRSet
	json.NewDecoder(w.Body).Decode(&records)
	if len(records) != 1 || records[0].Type != "A" {
		t.Fatalf("expected 1 A rrset, got %+v", records)
	}
}

func TestAPIListRecords_TypeWithoutName_Returns400(t *testing.T) {
	t.Parallel()
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("PDNS should not be called when query params are invalid, but got %s", r.Method)
	})
	defer pdnsSrv.Close()

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/api/v1/zones/example.com/records?type=A", nil)
	r.SetPathValue("zone_id", "example.com")
	h.APIListRecords(w, withTestAdmin(t, h, r))

	if w.Code != http.StatusBadRequest {
		t.Errorf("expected 400, got %d", w.Code)
	}
	if !strings.Contains(w.Body.String(), "'type' query parameter requires 'name'") {
		t.Errorf("expected validation error message, got %s", w.Body.String())
	}
}

func TestAPIListRecords_Filtered_EmptyResult(t *testing.T) {
	t.Parallel()
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(struct {
			RRSets []models.RRSet `json:"rrsets"`
		}{
			RRSets: []models.RRSet{},
		})
	})
	defer pdnsSrv.Close()

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/api/v1/zones/example.com/records?name=missing.example.com&type=A", nil)
	r.SetPathValue("zone_id", "example.com")
	h.APIListRecords(w, withTestAdmin(t, h, r))

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Code)
	}

	var records []models.RRSet
	json.NewDecoder(w.Body).Decode(&records)
	if records == nil {
		t.Errorf("expected non-nil empty array, got nil")
	}
	if len(records) != 0 {
		t.Errorf("expected 0 rrsets, got %d", len(records))
	}
}

func TestAPICreateRecord(t *testing.T) {
	t.Parallel()
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		// APICreateRecord now issues a GET (ListRecords) to merge with any
		// existing RRSet before the PATCH.
		if r.Method != http.MethodGet && r.Method != http.MethodPatch {
			t.Errorf("expected GET or PATCH, got %s", r.Method)
		}
		if r.Method == http.MethodGet {
			w.Header().Set("Content-Type", "application/json")
			w.Write([]byte(`{"rrsets":[]}`)) // #nosec G104 -- test helper
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	defer pdnsSrv.Close()

	body := `{"name":"www.example.com","type":"A","ttl":300,"records":[{"content":"1.2.3.4"}]}`
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/api/v1/zones/example.com/records", jsonBody(body))
	r.Header.Set("Content-Type", "application/json")
	r.SetPathValue("zone_id", "example.com")
	h.APICreateRecord(w, withTestAdmin(t, h, r))

	if w.Code != http.StatusCreated {
		t.Errorf("expected 201, got %d", w.Code)
	}
}

// TestAPICreateRecord_EmptyRecordsRejected pins the write-path invariant: an
// RRSet submission with zero records is invalid (removing an RRSet is the
// DELETE method's job) and must be rejected up front, before any PowerDNS
// call.
func TestAPICreateRecord_EmptyRecordsRejected(t *testing.T) {
	t.Parallel()
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("no PowerDNS call expected for an empty-records submission, got %s %s", r.Method, r.URL.Path)
	})
	defer pdnsSrv.Close()

	body := `{"name":"www.example.com.","type":"A","ttl":300,"records":[]}`
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/api/v1/zones/example.com./records", jsonBody(body))
	r.Header.Set("Content-Type", "application/json")
	r.SetPathValue("zone_id", "example.com.")
	h.APICreateRecord(w, withTestAdmin(t, h, r))

	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d (%s)", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), "at least one record") {
		t.Errorf("error must explain the empty-records rejection, got %s", w.Body.String())
	}
}

// TestAPIUpdateRecord_EmptyRecordsRejected is the REPLACE counterpart: PUT
// with zero records used to silently delete the RRSet while logging an
// "update"; it must now be rejected with 400 (DELETE is the explicit path).
func TestAPIUpdateRecord_EmptyRecordsRejected(t *testing.T) {
	t.Parallel()
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("no PowerDNS call expected for an empty-records submission, got %s %s", r.Method, r.URL.Path)
	})
	defer pdnsSrv.Close()

	body := `{"name":"www.example.com.","type":"A","ttl":300,"records":[]}`
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPut, "/api/v1/zones/example.com./records", jsonBody(body))
	r.Header.Set("Content-Type", "application/json")
	r.SetPathValue("zone_id", "example.com.")
	h.APIUpdateRecord(w, withTestAdmin(t, h, r))

	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d (%s)", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), "at least one record") {
		t.Errorf("error must explain the empty-records rejection, got %s", w.Body.String())
	}
}

// TestAPICreateRecord_MergesWithExisting is a merge-semantics regression test:
// POST /records must append to an existing RRSet (preserving sibling records)
// instead of silently replacing it. The mock serves an existing A record on
// GET; the POST of a second A record must result in a PATCH carrying both.
func TestAPICreateRecord_MergesWithExisting(t *testing.T) {
	t.Parallel()
	var sent []models.RRSet
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			// Existing RRSet with one record.
			w.Header().Set("Content-Type", "application/json")
			w.Write([]byte(`{"rrsets":[{"name":"www.example.com.","type":"A","ttl":300,"records":[{"content":"1.2.3.4"}]}]}`)) // #nosec G104 -- test helper
			return
		}
		captureRRSets(t, &sent)(w, r)
	})
	defer pdnsSrv.Close()

	body := `{"name":"www.example.com.","type":"A","ttl":300,"records":[{"content":"5.6.7.8"}]}`
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/api/v1/zones/example.com./records", jsonBody(body))
	r.Header.Set("Content-Type", "application/json")
	r.SetPathValue("zone_id", "example.com.")
	h.APICreateRecord(w, withTestAdmin(t, h, r))

	if w.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d (%s)", w.Code, w.Body.String())
	}
	if len(sent) != 1 || len(sent[0].Records) != 2 {
		t.Fatalf("expected 1 rrset with 2 records (existing + new), got %+v", sent)
	}
	got := map[string]bool{}
	for _, rec := range sent[0].Records {
		got[rec.Content] = true
	}
	if !got["1.2.3.4"] || !got["5.6.7.8"] {
		t.Errorf("PATCH must preserve the existing record and add the new one; got %+v", got)
	}
}

// TestAPICreateRecord_DuplicateContentDeduped pins the API create-path dedup:
// a payload record whose wire content matches an existing sibling must be
// collapsed (batch-path parity) instead of producing a duplicate-record PATCH
// that PowerDNS rejects with an opaque 422.
func TestAPICreateRecord_DuplicateContentDeduped(t *testing.T) {
	t.Parallel()
	var sent []models.RRSet
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			w.Header().Set("Content-Type", "application/json")
			w.Write([]byte(`{"rrsets":[{"name":"www.example.com.","type":"CNAME","ttl":300,"records":[{"content":"target.example.com."}]}]}`)) // #nosec G104 -- test helper
			return
		}
		captureRRSets(t, &sent)(w, r)
	})
	defer pdnsSrv.Close()

	body := `{"name":"www.example.com.","type":"CNAME","ttl":300,"records":[{"content":"target.example.com"}]}`
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/api/v1/zones/example.com./records", jsonBody(body))
	r.Header.Set("Content-Type", "application/json")
	r.SetPathValue("zone_id", "example.com.")
	h.APICreateRecord(w, withTestAdmin(t, h, r))

	if w.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d (%s)", w.Code, w.Body.String())
	}
	if len(sent) != 1 {
		t.Fatalf("expected 1 RRSet in the PATCH, got %d", len(sent))
	}
	if len(sent[0].Records) != 1 {
		t.Fatalf("duplicate wire content must be deduplicated, got %d records: %+v", len(sent[0].Records), sent[0].Records)
	}
	if sent[0].Records[0].Content != "target.example.com." {
		t.Errorf("the normalized existing content must survive, got %q", sent[0].Records[0].Content)
	}
}

// TestAPICreateRecord_LowercaseTypeCanonicalized guards the type
// canonicalisation at the API entry: validation is case-insensitive but the
// RRSet merge is not. A lowercase "a" used to miss the existing A RRSet, so
// the PATCH carried a one-record REPLACE that wiped the sibling record — the
// API counterpart of the form regression.
func TestAPICreateRecord_LowercaseTypeCanonicalized(t *testing.T) {
	t.Parallel()
	var sent []models.RRSet
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			w.Header().Set("Content-Type", "application/json")
			w.Write([]byte(`{"rrsets":[{"name":"www.example.com.","type":"A","ttl":300,"records":[{"content":"1.2.3.4"}]}]}`)) // #nosec G104 -- test helper
			return
		}
		captureRRSets(t, &sent)(w, r)
	})
	defer pdnsSrv.Close()

	body := `{"name":"www.example.com.","type":"a","ttl":300,"records":[{"content":"5.6.7.8"}]}`
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/api/v1/zones/example.com./records", jsonBody(body))
	r.Header.Set("Content-Type", "application/json")
	r.SetPathValue("zone_id", "example.com.")
	h.APICreateRecord(w, withTestAdmin(t, h, r))

	if w.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d (%s)", w.Code, w.Body.String())
	}
	if len(sent) != 1 {
		t.Fatalf("expected 1 RRSet in the PATCH, got %d", len(sent))
	}
	if sent[0].Type != "A" {
		t.Errorf("RRSet type must be canonicalised to %q, got %q", "A", sent[0].Type)
	}
	if len(sent[0].Records) != 2 {
		t.Fatalf("lowercase type must merge into the existing A RRSet and preserve siblings, got %d records", len(sent[0].Records))
	}
}

// TestAPICreateRecord_LowercaseMXAndTXTWireFormat verifies that the
// case-insensitively validated type still gets its type-specific wire
// handling: "mx" embeds the priority into the content, "txt" quotes it.
func TestAPICreateRecord_LowercaseMXAndTXTWireFormat(t *testing.T) {
	t.Parallel()
	var sent []models.RRSet
	h, pdnsSrv := newTestHandlerWithPDNS(t, captureRRSets(t, &sent))
	defer pdnsSrv.Close()

	post := func(body string) {
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodPost, "/api/v1/zones/example.com./records", jsonBody(body))
		r.Header.Set("Content-Type", "application/json")
		r.SetPathValue("zone_id", "example.com.")
		h.APICreateRecord(w, withTestAdmin(t, h, r))
		if w.Code != http.StatusCreated {
			t.Fatalf("expected 201, got %d (%s)", w.Code, w.Body.String())
		}
	}

	post(`{"name":"example.com.","type":"mx","ttl":3600,"records":[{"content":"mail.example.com.","priority":10}]}`)
	if len(sent) != 1 || sent[0].Type != "MX" {
		t.Fatalf("expected 1 canonicalised MX RRSet, got %+v", sent)
	}
	if got := sent[0].Records[0]; got.Content != "10 mail.example.com." || got.Priority != 0 {
		t.Errorf("lowercase mx: PDNS received content=%q priority=%d, want %q and 0", got.Content, got.Priority, "10 mail.example.com.")
	}

	post(`{"name":"_dmarc.example.com.","type":"txt","ttl":3600,"records":[{"content":"v=DMARC1; p=none"}]}`)
	if len(sent) != 1 || sent[0].Type != "TXT" {
		t.Fatalf("expected 1 canonicalised TXT RRSet, got %+v", sent)
	}
	if got := sent[0].Records[0].Content; got != `"v=DMARC1; p=none"` {
		t.Errorf("lowercase txt: PDNS received content=%q, want the quoted form %q", got, `"v=DMARC1; p=none"`)
	}
}

// TestAPICreateRecord_TTLResolution pins the API TTL contract: an absent or
// zero TTL inherits the existing RRSet's TTL on a merge (PowerDNS applies the
// RRSet-level TTL to every record, so submitting 0 silently zeroed the whole
// set) and falls back to the default on a brand-new RRSet; a negative value
// is rejected with a 400 before reaching PowerDNS.
func TestAPICreateRecord_TTLResolution(t *testing.T) {
	t.Parallel()
	post := func(body string) (*httptest.ResponseRecorder, []models.RRSet) {
		var sent []models.RRSet
		h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodGet {
				w.Header().Set("Content-Type", "application/json")
				w.Write([]byte(`{"rrsets":[{"name":"www.example.com.","type":"A","ttl":300,"records":[{"content":"1.2.3.4"}]}]}`)) // #nosec G104 -- test helper
				return
			}
			captureRRSets(t, &sent)(w, r)
		})
		defer pdnsSrv.Close()

		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/api/v1/zones/example.com./records", jsonBody(body))
		req.Header.Set("Content-Type", "application/json")
		req.SetPathValue("zone_id", "example.com.")
		h.APICreateRecord(w, withTestAdmin(t, h, req))
		return w, sent
	}

	// Merge into the existing RRSet (ttl omitted → JSON decodes 0).
	w, sent := post(`{"name":"www.example.com.","type":"A","records":[{"content":"5.6.7.8"}]}`)
	if w.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d (%s)", w.Code, w.Body.String())
	}
	if len(sent) != 1 || sent[0].TTL != 300 {
		t.Errorf("absent ttl must inherit the existing RRSet's 300, got %+v", sent)
	}

	// Explicit zero behaves like absent.
	w, sent = post(`{"name":"www.example.com.","type":"A","ttl":0,"records":[{"content":"5.6.7.8"}]}`)
	if w.Code != http.StatusCreated {
		t.Fatalf("expected 201 for explicit ttl 0, got %d (%s)", w.Code, w.Body.String())
	}
	if len(sent) != 1 || sent[0].TTL != 300 {
		t.Errorf("explicit ttl 0 must inherit the existing RRSet's 300, got %+v", sent)
	}

	// Negative TTL is a validation error.
	w, _ = post(`{"name":"www.example.com.","type":"A","ttl":-1,"records":[{"content":"5.6.7.8"}]}`)
	if w.Code != http.StatusBadRequest {
		t.Errorf("negative ttl must be rejected with 400, got %d (%s)", w.Code, w.Body.String())
	}
}

// TestAPICreateRecord_TTLDefaultsOnNewRRSet verifies the fresh-RRSet branch:
// no existing RRSet to inherit from → the 3600 default applies.
func TestAPICreateRecord_TTLDefaultsOnNewRRSet(t *testing.T) {
	t.Parallel()
	var sent []models.RRSet
	h, pdnsSrv := newTestHandlerWithPDNS(t, captureRRSets(t, &sent))
	defer pdnsSrv.Close()

	body := `{"name":"brand.example.com.","type":"A","records":[{"content":"192.0.2.7"}]}`
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/api/v1/zones/example.com./records", jsonBody(body))
	r.Header.Set("Content-Type", "application/json")
	r.SetPathValue("zone_id", "example.com.")
	h.APICreateRecord(w, withTestAdmin(t, h, r))

	if w.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d (%s)", w.Code, w.Body.String())
	}
	if len(sent) != 1 || sent[0].TTL != defaultRecordTTL {
		t.Errorf("new RRSet without ttl must get the %d default, got %+v", defaultRecordTTL, sent)
	}
}

// TestAPIUpdateRecord_TTLResolution covers the REPLACE path: an absent or
// zero TTL inherits the TTL of the RRSet being replaced instead of zeroing
// the set; a negative value is rejected.
func TestAPIUpdateRecord_TTLResolution(t *testing.T) {
	t.Parallel()
	put := func(body string) (*httptest.ResponseRecorder, []models.RRSet) {
		var sent []models.RRSet
		h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodGet {
				w.Header().Set("Content-Type", "application/json")
				w.Write([]byte(`{"rrsets":[{"name":"www.example.com.","type":"A","ttl":300,"records":[{"content":"1.2.3.4"}]}]}`)) // #nosec G104 -- test helper
				return
			}
			captureRRSets(t, &sent)(w, r)
		})
		defer pdnsSrv.Close()

		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPut, "/api/v1/zones/example.com./records", jsonBody(body))
		req.Header.Set("Content-Type", "application/json")
		req.SetPathValue("zone_id", "example.com.")
		h.APIUpdateRecord(w, withTestAdmin(t, h, req))
		return w, sent
	}

	w, sent := put(`{"name":"www.example.com.","type":"A","records":[{"content":"5.6.7.8"}]}`)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d (%s)", w.Code, w.Body.String())
	}
	if len(sent) != 1 || sent[0].TTL != 300 {
		t.Errorf("absent ttl on REPLACE must inherit the replaced RRSet's 300, got %+v", sent)
	}

	w, _ = put(`{"name":"www.example.com.","type":"A","ttl":-5,"records":[{"content":"5.6.7.8"}]}`)
	if w.Code != http.StatusBadRequest {
		t.Errorf("negative ttl on REPLACE must be rejected with 400, got %d (%s)", w.Code, w.Body.String())
	}
}

// TestAPICreateRecord_QuotedFieldTypes pins the wire formatting of the
// per-field quoted types: a bare CAA value, HINFO cpu/os and URI target must
// reach PowerDNS quoted (it answers 422 to the unquoted form), while an
// already-quoted value — spaces included — passes through unchanged.
func TestAPICreateRecord_QuotedFieldTypes(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name  string
		body  string
		want  string
		wtype string
	}{
		{
			"CAA bare value quoted",
			`{"name":"example.com.","type":"CAA","ttl":3600,"records":[{"content":"0 issue letsencrypt.org"}]}`,
			`0 issue "letsencrypt.org"`, "CAA",
		},
		{
			"CAA quoted value with spaces preserved",
			`{"name":"example.com.","type":"CAA","ttl":3600,"records":[{"content":"0 issue \"ca.example.net; account=123\""}]}`,
			`0 issue "ca.example.net; account=123"`, "CAA",
		},
		{
			"HINFO cpu os quoted",
			`{"name":"host.example.com.","type":"HINFO","ttl":3600,"records":[{"content":"Intel Xeon"}]}`,
			`"Intel" "Xeon"`, "HINFO",
		},
		{
			"URI target quoted",
			`{"name":"_uri.example.com.","type":"URI","ttl":3600,"records":[{"content":"10 1 https://example.com/"}]}`,
			`10 1 "https://example.com/"`, "URI",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var sent []models.RRSet
			h, pdnsSrv := newTestHandlerWithPDNS(t, captureRRSets(t, &sent))
			defer pdnsSrv.Close()

			w := httptest.NewRecorder()
			r := httptest.NewRequest(http.MethodPost, "/api/v1/zones/example.com./records", jsonBody(c.body))
			r.Header.Set("Content-Type", "application/json")
			r.SetPathValue("zone_id", "example.com.")
			h.APICreateRecord(w, withTestAdmin(t, h, r))

			if w.Code != http.StatusCreated {
				t.Fatalf("expected 201, got %d (%s)", w.Code, w.Body.String())
			}
			if len(sent) != 1 || sent[0].Type != c.wtype {
				t.Fatalf("expected 1 %s RRSet, got %+v", c.wtype, sent)
			}
			if got := sent[0].Records[0].Content; got != c.want {
				t.Errorf("PDNS received %q, want %q", got, c.want)
			}
		})
	}
}

func TestAPIUpdateRecord(t *testing.T) {
	t.Parallel()
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			// Audit before-snapshot fetch (empty zone: brand-new RRSet).
			w.Header().Set("Content-Type", "application/json")
			w.Write([]byte(`{"rrsets":[]}`)) // #nosec G104 -- test helper
			return
		}
		if r.Method != http.MethodPatch {
			t.Errorf("expected PATCH, got %s", r.Method)
		}
		w.WriteHeader(http.StatusNoContent)
	})
	defer pdnsSrv.Close()

	body := `{"name":"www.example.com","type":"A","ttl":600,"records":[{"content":"5.6.7.8"}]}`
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPut, "/api/v1/zones/example.com/records", jsonBody(body))
	r.Header.Set("Content-Type", "application/json")
	r.SetPathValue("zone_id", "example.com")
	h.APIUpdateRecord(w, withTestAdmin(t, h, r))

	if w.Code != http.StatusOK {
		t.Errorf("expected 200, got %d", w.Code)
	}
}

func TestAPICreateRecord_MXEmbedsPriority(t *testing.T) {
	t.Parallel()
	var sent []models.RRSet
	h, pdnsSrv := newTestHandlerWithPDNS(t, captureRRSets(t, &sent))
	defer pdnsSrv.Close()

	// Client sends the bare target plus a separate priority field — the same
	// shape APIListRecords returns.
	body := `{"name":"example.com.","type":"MX","ttl":3600,"records":[{"content":"mail.example.com.","priority":10}]}`
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/api/v1/zones/example.com./records", jsonBody(body))
	r.SetPathValue("zone_id", "example.com.")
	h.APICreateRecord(w, withTestAdmin(t, h, r))

	if w.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d (%s)", w.Code, w.Body.String())
	}
	if len(sent) != 1 || len(sent[0].Records) != 1 {
		t.Fatalf("expected 1 rrset with 1 record sent to PDNS, got %+v", sent)
	}
	// Priority must be embedded in the content and the separate element cleared.
	if got := sent[0].Records[0]; got.Content != "10 mail.example.com." || got.Priority != 0 {
		t.Errorf("PDNS received content=%q priority=%d, want %q and 0", got.Content, got.Priority, "10 mail.example.com.")
	}
}

func TestAPICreateRecord_PriorityZero(t *testing.T) {
	t.Parallel()
	var sent []models.RRSet
	h, pdnsSrv := newTestHandlerWithPDNS(t, captureRRSets(t, &sent))
	defer pdnsSrv.Close()

	body := `{"name":"example.com.","type":"MX","ttl":3600,"records":[{"content":"mail.example.com.","priority":0}]}`
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/api/v1/zones/example.com./records", jsonBody(body))
	r.SetPathValue("zone_id", "example.com.")
	h.APICreateRecord(w, withTestAdmin(t, h, r))

	if w.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d (%s)", w.Code, w.Body.String())
	}
	if got := sent[0].Records[0].Content; got != "0 mail.example.com." {
		t.Errorf("PDNS received content=%q, want %q", got, "0 mail.example.com.")
	}
}

// TestAPICreateRecord_PriorityOutOfRange is a priority-range regression: an MX
// priority outside the 16-bit range (0-65535) must be rejected with a 400
// before reaching PowerDNS.
func TestAPICreateRecord_PriorityOutOfRange(t *testing.T) {
	t.Parallel()
	var sent []models.RRSet
	h, pdnsSrv := newTestHandlerWithPDNS(t, captureRRSets(t, &sent))
	defer pdnsSrv.Close()

	body := `{"name":"example.com.","type":"MX","ttl":3600,"records":[{"content":"mail.example.com.","priority":99999}]}`
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/api/v1/zones/example.com./records", jsonBody(body))
	r.SetPathValue("zone_id", "example.com.")
	h.APICreateRecord(w, withTestAdmin(t, h, r))

	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for out-of-range priority, got %d (%s)", w.Code, w.Body.String())
	}
	if len(sent) != 0 {
		t.Errorf("expected no PDNS call for invalid priority, got %d sent rrsets", len(sent))
	}
}

// TestAPICreateRecord_CNAMEEnsuresTrailingDot is the regression test for the
// bug where a CNAME target without a trailing dot (e.g. "target.example.com")
// was forwarded to PowerDNS as-is, causing PDNS to reject the PATCH. The fix
// ensures FQDN-target types (CNAME, NS, PTR, ALIAS) and priority types
// (MX, SRV) get a trailing dot via EnsureTrailingDot in prepareRecordContent.
func TestAPICreateRecord_CNAMEEnsuresTrailingDot(t *testing.T) {
	t.Parallel()
	var sent []models.RRSet
	h, pdnsSrv := newTestHandlerWithPDNS(t, captureRRSets(t, &sent))
	defer pdnsSrv.Close()

	body := `{"name":"www.example.com.","type":"CNAME","ttl":300,"records":[{"content":"target.example.com"}]}`
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/api/v1/zones/example.com./records", jsonBody(body))
	r.SetPathValue("zone_id", "example.com.")
	h.APICreateRecord(w, withTestAdmin(t, h, r))

	if w.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d (%s)", w.Code, w.Body.String())
	}
	if len(sent) != 1 || len(sent[0].Records) != 1 {
		t.Fatalf("expected 1 rrset with 1 record, got %+v", sent)
	}
	if got := sent[0].Records[0].Content; got != "target.example.com." {
		t.Errorf("PDNS received content=%q, want %q (trailing dot must be ensured)", got, "target.example.com.")
	}
}

// TestAPICreateRecord_CNAMEPreservesExistingDot verifies that a CNAME target
// that already ends with a dot is not double-dotted.
func TestAPICreateRecord_CNAMEPreservesExistingDot(t *testing.T) {
	t.Parallel()
	var sent []models.RRSet
	h, pdnsSrv := newTestHandlerWithPDNS(t, captureRRSets(t, &sent))
	defer pdnsSrv.Close()

	body := `{"name":"www.example.com.","type":"CNAME","ttl":300,"records":[{"content":"target.example.com."}]}`
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/api/v1/zones/example.com./records", jsonBody(body))
	r.SetPathValue("zone_id", "example.com.")
	h.APICreateRecord(w, withTestAdmin(t, h, r))

	if w.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d (%s)", w.Code, w.Body.String())
	}
	if got := sent[0].Records[0].Content; got != "target.example.com." {
		t.Errorf("PDNS received content=%q, want %q (no double dot)", got, "target.example.com.")
	}
}

// TestAPICreateRecord_AFSDBEnsuresTrailingDot verifies that AFSDB hostname
// (last field) gets a trailing dot.
func TestAPICreateRecord_AFSDBEnsuresTrailingDot(t *testing.T) {
	t.Parallel()
	var sent []models.RRSet
	h, pdnsSrv := newTestHandlerWithPDNS(t, captureRRSets(t, &sent))
	defer pdnsSrv.Close()

	body := `{"name":"sub.example.com.","type":"AFSDB","ttl":3600,"records":[{"content":"1 afsdb.example.com"}]}`
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/api/v1/zones/example.com./records", jsonBody(body))
	r.SetPathValue("zone_id", "example.com.")
	h.APICreateRecord(w, withTestAdmin(t, h, r))

	if w.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d (%s)", w.Code, w.Body.String())
	}
	if got := sent[0].Records[0].Content; got != "1 afsdb.example.com." {
		t.Errorf("PDNS received content=%q, want %q", got, "1 afsdb.example.com.")
	}
}

// TestAPICreateRecord_NAPTREnsuresTrailingDot verifies that NAPTR replacement
// (last field) gets a trailing dot.
func TestAPICreateRecord_NAPTREnsuresTrailingDot(t *testing.T) {
	t.Parallel()
	var sent []models.RRSet
	h, pdnsSrv := newTestHandlerWithPDNS(t, captureRRSets(t, &sent))
	defer pdnsSrv.Close()

	body := `{"name":"sip.example.com.","type":"NAPTR","ttl":3600,"records":[{"content":"100 10 \"\" \"\" \"\" sip.example.com"}]}`
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/api/v1/zones/example.com./records", jsonBody(body))
	r.SetPathValue("zone_id", "example.com.")
	h.APICreateRecord(w, withTestAdmin(t, h, r))

	if w.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d (%s)", w.Code, w.Body.String())
	}
	if got := sent[0].Records[0].Content; got != "100 10 \"\" \"\" \"\" sip.example.com." {
		t.Errorf("PDNS received content=%q, want trailing dot on replacement", got)
	}
}

// TestAPICreateRecord_DNAMEEnsuresTrailingDot verifies that DNAME target
// gets a trailing dot.
func TestAPICreateRecord_DNAMEEnsuresTrailingDot(t *testing.T) {
	t.Parallel()
	var sent []models.RRSet
	h, pdnsSrv := newTestHandlerWithPDNS(t, captureRRSets(t, &sent))
	defer pdnsSrv.Close()

	body := `{"name":"sub.example.com.","type":"DNAME","ttl":3600,"records":[{"content":"target.example.com"}]}`
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/api/v1/zones/example.com./records", jsonBody(body))
	r.SetPathValue("zone_id", "example.com.")
	h.APICreateRecord(w, withTestAdmin(t, h, r))

	if w.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d (%s)", w.Code, w.Body.String())
	}
	if got := sent[0].Records[0].Content; got != "target.example.com." {
		t.Errorf("PDNS received content=%q, want %q", got, "target.example.com.")
	}
}

// TestAPICreateRecord_SOANormalizesMnameRname verifies that SOA mname and
// rname (fields 0 and 1) each get a trailing dot, while the numeric fields
// are left untouched.
func TestAPICreateRecord_SOANormalizesMnameRname(t *testing.T) {
	t.Parallel()
	var sent []models.RRSet
	h, pdnsSrv := newTestHandlerWithPDNS(t, captureRRSets(t, &sent))
	defer pdnsSrv.Close()

	body := `{"name":"example.com.","type":"SOA","ttl":3600,"records":[{"content":"ns1.example.com hostmaster.example.com 1 10800 3600 604800 3600"}]}`
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/api/v1/zones/example.com./records", jsonBody(body))
	r.SetPathValue("zone_id", "example.com.")
	h.APICreateRecord(w, withTestAdmin(t, h, r))

	if w.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d (%s)", w.Code, w.Body.String())
	}
	want := "ns1.example.com. hostmaster.example.com. 1 10800 3600 604800 3600"
	if got := sent[0].Records[0].Content; got != want {
		t.Errorf("PDNS received content=%q, want %q", got, want)
	}
}

// TestAPICreateRecord_RPNormalizesBothFields verifies that RP mbox and
// txtname (both FQDN fields) each get a trailing dot.
func TestAPICreateRecord_RPNormalizesBothFields(t *testing.T) {
	t.Parallel()
	var sent []models.RRSet
	h, pdnsSrv := newTestHandlerWithPDNS(t, captureRRSets(t, &sent))
	defer pdnsSrv.Close()

	body := `{"name":"example.com.","type":"RP","ttl":3600,"records":[{"content":"admin.example.com txt.example.com"}]}`
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/api/v1/zones/example.com./records", jsonBody(body))
	r.SetPathValue("zone_id", "example.com.")
	h.APICreateRecord(w, withTestAdmin(t, h, r))

	if w.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d (%s)", w.Code, w.Body.String())
	}
	want := "admin.example.com. txt.example.com."
	if got := sent[0].Records[0].Content; got != want {
		t.Errorf("PDNS received content=%q, want %q", got, want)
	}
}

// TestAPICreateRecord_NSECNormalizesNextDomain verifies that NSEC next_domain
// (field 0) gets a trailing dot while type mnemonics are untouched.
func TestAPICreateRecord_NSECNormalizesNextDomain(t *testing.T) {
	t.Parallel()
	var sent []models.RRSet
	h, pdnsSrv := newTestHandlerWithPDNS(t, captureRRSets(t, &sent))
	defer pdnsSrv.Close()

	body := `{"name":"www.example.com.","type":"NSEC","ttl":3600,"records":[{"content":"next.example.com A AAAA NS"}]}`
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/api/v1/zones/example.com./records", jsonBody(body))
	r.SetPathValue("zone_id", "example.com.")
	h.APICreateRecord(w, withTestAdmin(t, h, r))

	if w.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d (%s)", w.Code, w.Body.String())
	}
	want := "next.example.com. A AAAA NS"
	if got := sent[0].Records[0].Content; got != want {
		t.Errorf("PDNS received content=%q, want %q", got, want)
	}
}

// TestAPICreateRecord_MINFONormalizesBothFields verifies that MINFO rmailbx
// and emailbx (both FQDN fields) each get a trailing dot.
func TestAPICreateRecord_MINFONormalizesBothFields(t *testing.T) {
	t.Parallel()
	var sent []models.RRSet
	h, pdnsSrv := newTestHandlerWithPDNS(t, captureRRSets(t, &sent))
	defer pdnsSrv.Close()

	body := `{"name":"example.com.","type":"MINFO","ttl":3600,"records":[{"content":"rmailbx.example.com emailbx.example.com"}]}`
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/api/v1/zones/example.com./records", jsonBody(body))
	r.SetPathValue("zone_id", "example.com.")
	h.APICreateRecord(w, withTestAdmin(t, h, r))

	if w.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d (%s)", w.Code, w.Body.String())
	}
	want := "rmailbx.example.com. emailbx.example.com."
	if got := sent[0].Records[0].Content; got != want {
		t.Errorf("PDNS received content=%q, want %q", got, want)
	}
}

func TestAPICreateRecord_NormalizesName(t *testing.T) {
	t.Parallel()
	var sent []models.RRSet
	h, pdnsSrv := newTestHandlerWithPDNS(t, captureRRSets(t, &sent))
	defer pdnsSrv.Close()

	// Relative name must be canonicalised against the zone with a trailing dot.
	body := `{"name":"www","type":"A","ttl":300,"records":[{"content":"1.2.3.4"}]}`
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/api/v1/zones/example.com./records", jsonBody(body))
	r.SetPathValue("zone_id", "example.com.")
	h.APICreateRecord(w, withTestAdmin(t, h, r))

	if w.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d (%s)", w.Code, w.Body.String())
	}
	if sent[0].Name != "www.example.com." {
		t.Errorf("PDNS received name=%q, want %q", sent[0].Name, "www.example.com.")
	}
}

func TestAPIUpdateRecord_SRVEmbedsPriority(t *testing.T) {
	t.Parallel()
	var sent []models.RRSet
	h, pdnsSrv := newTestHandlerWithPDNS(t, captureRRSets(t, &sent))
	defer pdnsSrv.Close()

	body := `{"name":"_sip._tcp.example.com.","type":"SRV","ttl":3600,"records":[{"content":"5 5060 sip.example.com.","priority":10}]}`
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPut, "/api/v1/zones/example.com./records", jsonBody(body))
	r.SetPathValue("zone_id", "example.com.")
	h.APIUpdateRecord(w, withTestAdmin(t, h, r))

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d (%s)", w.Code, w.Body.String())
	}
	if got := sent[0].Records[0]; got.Content != "10 5 5060 sip.example.com." || got.Priority != 0 {
		t.Errorf("PDNS received content=%q priority=%d, want %q and 0", got.Content, got.Priority, "10 5 5060 sip.example.com.")
	}
}

func TestAPIListRecords_FilteredByName_PreservesFQDN(t *testing.T) {
	t.Parallel()
	// When the client already sends a canonical FQDN (with trailing dot) the
	// handler must pass it through unchanged — no double-dot, no rewrite.
	var gotPath string
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.RawQuery
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"rrsets":[]}`))
	})
	defer pdnsSrv.Close()

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/api/v1/zones/example.com./records?name=www.example.com.&type=A", nil)
	r.SetPathValue("zone_id", "example.com.")
	h.APIListRecords(w, withTestAdmin(t, h, r))

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Code)
	}
	if !strings.Contains(gotPath, "rrset_name=www.example.com.") {
		t.Errorf("expected canonical FQDN to round-trip, got %q", gotPath)
	}
	if strings.Contains(gotPath, "rrset_name=www.example.com..") {
		t.Errorf("normaliser must not add a second trailing dot, got %q", gotPath)
	}
}

func TestAPIListRecords_FilteredByRelativeName(t *testing.T) {
	t.Parallel()
	// "www" must be expanded against the zone into "www.example.com." — the
	// same canonicalisation the write path applies in prepareAPIRecordSet.
	var gotPath string
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.RawQuery
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"rrsets":[]}`))
	})
	defer pdnsSrv.Close()

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/api/v1/zones/example.com./records?name=www&type=A", nil)
	r.SetPathValue("zone_id", "example.com.")
	h.APIListRecords(w, withTestAdmin(t, h, r))

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Code)
	}
	if !strings.Contains(gotPath, "rrset_name=www.example.com.") {
		t.Errorf("relative name must expand to FQDN, got %q", gotPath)
	}
}

func TestAPIListRecords_FilteredByApex(t *testing.T) {
	t.Parallel()
	// "@" is the standard apex shorthand and must resolve to the zone name
	// with trailing dot, matching the write path's behaviour.
	var gotPath string
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.RawQuery
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"rrsets":[]}`))
	})
	defer pdnsSrv.Close()

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/api/v1/zones/example.com./records?name=%40", nil)
	r.SetPathValue("zone_id", "example.com.")
	h.APIListRecords(w, withTestAdmin(t, h, r))

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Code)
	}
	if !strings.Contains(gotPath, "rrset_name=example.com.") {
		t.Errorf("@ must resolve to zone apex, got %q", gotPath)
	}
}

func TestAPIListRecords_FilteredByName_CaseInsensitive(t *testing.T) {
	t.Parallel()
	// PDNS canonical names are lowercase; the handler must lowercase before
	// forwarding so a client asking for "WWW.Example.COM" still matches.
	var gotPath string
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.RawQuery
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"rrsets":[]}`))
	})
	defer pdnsSrv.Close()

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/api/v1/zones/example.com./records?name=WWW.Example.COM", nil)
	r.SetPathValue("zone_id", "example.com.")
	h.APIListRecords(w, withTestAdmin(t, h, r))

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Code)
	}
	if !strings.Contains(gotPath, "rrset_name=www.example.com.") {
		t.Errorf("name must be lowercased before forwarding, got %q", gotPath)
	}
}

func TestAPIListRecords_NoName_NoNormalization(t *testing.T) {
	t.Parallel()
	// Sanity: when no name is given, the handler must call the unfiltered
	// endpoint and never touch the query string.
	var gotPath string
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.RawQuery
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"rrsets":[]}`))
	})
	defer pdnsSrv.Close()

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/api/v1/zones/example.com/records", nil)
	r.SetPathValue("zone_id", "example.com")
	h.APIListRecords(w, withTestAdmin(t, h, r))

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Code)
	}
	if gotPath != "" {
		t.Errorf("expected empty query string, got %q", gotPath)
	}
}

func TestAPIDeleteRecord(t *testing.T) {
	t.Parallel()
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			// Audit before-snapshot fetch (empty zone).
			w.Header().Set("Content-Type", "application/json")
			w.Write([]byte(`{"rrsets":[]}`)) // #nosec G104 -- test helper
			return
		}
		if r.Method != http.MethodPatch {
			t.Errorf("expected PATCH, got %s", r.Method)
		}
		w.WriteHeader(http.StatusNoContent)
	})
	defer pdnsSrv.Close()

	body := `{"name":"www.example.com","type":"A"}`
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodDelete, "/api/v1/zones/example.com/records", jsonBody(body))
	r.Header.Set("Content-Type", "application/json")
	r.SetPathValue("zone_id", "example.com")
	h.APIDeleteRecord(w, withTestAdmin(t, h, r))

	if w.Code != http.StatusOK {
		t.Errorf("expected 200, got %d", w.Code)
	}
}

// TestAPIDeleteRecord_NormalizesName is a name-normalisation regression: a name
// without a trailing dot must be normalized to the FQDN before reaching
// PowerDNS.
func TestAPIDeleteRecord_NormalizesName(t *testing.T) {
	t.Parallel()
	var sent []models.RRSet
	h, pdnsSrv := newTestHandlerWithPDNS(t, captureRRSets(t, &sent))
	defer pdnsSrv.Close()

	body := `{"name":"www.example.com","type":"A"}`
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodDelete, "/api/v1/zones/example.com/records", jsonBody(body))
	r.Header.Set("Content-Type", "application/json")
	r.SetPathValue("zone_id", "example.com")
	h.APIDeleteRecord(w, withTestAdmin(t, h, r))

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}
	if len(sent) != 1 || sent[0].Name != "www.example.com." {
		t.Errorf("expected PDNS to receive name www.example.com., got %+v", sent)
	}
}

// TestAPIDeleteRecord_RejectsEmptyName verifies the name validation: an
// empty name is rejected with 400 before PowerDNS is contacted. This matters
// because normalizeRecordName("") would otherwise resolve to the zone apex and
// could delete apex records (SOA/NS).
func TestAPIDeleteRecord_RejectsEmptyName(t *testing.T) {
	t.Parallel()
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("PDNS should not be called for an empty name")
		w.WriteHeader(http.StatusNoContent)
	})
	defer pdnsSrv.Close()

	body := `{"name":"","type":"A"}`
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodDelete, "/api/v1/zones/example.com/records", jsonBody(body))
	r.Header.Set("Content-Type", "application/json")
	r.SetPathValue("zone_id", "example.com")
	h.APIDeleteRecord(w, withTestAdmin(t, h, r))

	if w.Code != http.StatusBadRequest {
		t.Errorf("expected 400 for empty name, got %d", w.Code)
	}
}

// TestAPIUpdateRecord_CommentsContentRoundTrip pins the REST comment content
// round trip: the REST path does NOT go through buildCommentsPatch, so the
// `comments` array's CONTENT is forwarded to PowerDNS exactly as the client
// sent it (no implicit dedup, no clearing, no padding with existing
// comments). Comment METADATA is server-owned, reconciled by the service
// layer: with no stored comments on the RRSet every item is zeroed
// (account "" / modified_at 0) so PowerDNS stamps modified_at itself. The
// client controls the comment list, not its metadata.
func TestAPIUpdateRecord_CommentsContentRoundTrip(t *testing.T) {
	t.Parallel()
	var sent []models.RRSet
	h, pdnsSrv := newTestHandlerWithPDNS(t, captureRRSets(t, &sent))
	defer pdnsSrv.Close()

	// Client sends the same content twice in the comments array — the API
	// path must NOT silently dedup them; PowerDNS replaces the list and the
	// duplicates end up on the RRSet exactly as transmitted.
	body := `{"name":"www.example.com.","type":"A","ttl":300,"records":[{"content":"1.2.3.4"}],"comments":[{"content":"dup"},{"content":"dup"}]}`
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPut, "/api/v1/zones/example.com./records", jsonBody(body))
	r.Header.Set("Content-Type", "application/json")
	r.SetPathValue("zone_id", "example.com.")
	h.APIUpdateRecord(w, withTestAdmin(t, h, r))

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d (%s)", w.Code, w.Body.String())
	}
	if len(sent) != 1 {
		t.Fatalf("expected 1 rrset sent to PDNS, got %d", len(sent))
	}
	patch := sent[0].Comments
	if patch == nil || patch.Clear {
		t.Fatalf("expected Items patch (no Clear), got %+v", patch)
	}
	if len(patch.Items) != 2 {
		t.Fatalf("API must forward duplicates unchanged, expected 2 comments, got %d (%+v)",
			len(patch.Items), patch.Items)
	}
	if patch.Items[0].Content != "dup" || patch.Items[1].Content != "dup" {
		t.Errorf("expected both comments to be 'dup', got %+v", patch.Items)
	}
	// Server-owned metadata: the RRSet has no stored comments (mock GET
	// returns an empty list), so both items are zeroed for PowerDNS to stamp.
	for i, c := range patch.Items {
		if c.Account != "" || c.ModifiedAt != 0 {
			t.Errorf("comment[%d] metadata = {account:%q modified_at:%d}, want zeroed (server-owned)", i, c.Account, c.ModifiedAt)
		}
	}
}

// TestAPIUpdateRecord_CommentMetadataServerOwned pins the server-ownership
// invariant at the REST wire boundary: comment Account/ModifiedAt are
// server-owned. A submitted item whose Content matches a stored comment of
// the same RRSet keeps the STORED metadata (the client's spoofed values are
// never forwarded to PowerDNS); a submitted item with no stored match is
// zeroed so PowerDNS stamps modified_at itself.
func TestAPIUpdateRecord_CommentMetadataServerOwned(t *testing.T) {
	t.Parallel()
	var sent []models.RRSet
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet {
			// The stored RRSet carries a server-owned comment.
			json.NewEncoder(w).Encode(map[string]any{
				"rrsets": []models.RRSet{
					{
						Name: "www.example.com.", Type: "A", TTL: 300,
						Records: []models.RecordInfo{{Content: "1.2.3.4"}},
						Comments: &models.CommentPatch{Items: []models.Comment{
							{Content: "ops", Account: "alice", ModifiedAt: 100},
						}},
					},
				},
			})
			return
		}
		var payload struct {
			RRSets []models.RRSet `json:"rrsets"`
		}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Errorf("decode PATCH body: %v", err)
		}
		sent = payload.RRSets
		w.WriteHeader(http.StatusNoContent)
	})
	defer pdnsSrv.Close()

	// Client spoofs metadata on an echoing item and on a brand-new item.
	body := `{"name":"www.example.com.","type":"A","ttl":300,"records":[{"content":"1.2.3.4"}],"comments":[{"content":"ops","account":"evil","modified_at":999},{"content":"new","account":"spoof","modified_at":1}]}`
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPut, "/api/v1/zones/example.com./records", jsonBody(body))
	r.Header.Set("Content-Type", "application/json")
	r.SetPathValue("zone_id", "example.com.")
	h.APIUpdateRecord(w, withTestAdmin(t, h, r))

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d (%s)", w.Code, w.Body.String())
	}
	if len(sent) != 1 {
		t.Fatalf("expected 1 rrset sent to PDNS, got %d", len(sent))
	}
	patch := sent[0].Comments
	if patch == nil || patch.Clear {
		t.Fatalf("expected Items patch (no Clear), got %+v", patch)
	}
	want := []models.Comment{
		{Content: "ops", Account: "alice", ModifiedAt: 100},
		{Content: "new", Account: "", ModifiedAt: 0},
	}
	if len(patch.Items) != len(want) {
		t.Fatalf("expected %d comments, got %d (%+v)", len(want), len(patch.Items), patch.Items)
	}
	for i, c := range want {
		got := patch.Items[i]
		if got.Content != c.Content || got.Account != c.Account || got.ModifiedAt != c.ModifiedAt {
			t.Errorf("comment[%d] = {content:%q account:%q modified_at:%d}, want {content:%q account:%q modified_at:%d}",
				i, got.Content, got.Account, got.ModifiedAt, c.Content, c.Account, c.ModifiedAt)
		}
	}
}

// TestAPICreateRecord_CommentMetadataServerOwned pins the same invariant on
// the POST (append) path: a client-supplied comment on content with no
// stored match is forwarded with zeroed metadata — the content is preserved
// verbatim, the spoofed Account is dropped and modified_at is left for
// PowerDNS to stamp.
func TestAPICreateRecord_CommentMetadataServerOwned(t *testing.T) {
	t.Parallel()
	var sent []models.RRSet
	h, pdnsSrv := newTestHandlerWithPDNS(t, captureRRSets(t, &sent))
	defer pdnsSrv.Close()

	body := `{"name":"www.example.com.","type":"A","ttl":300,"records":[{"content":"5.6.7.8"}],"comments":[{"content":"ops","account":"evil","modified_at":999}]}`
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/api/v1/zones/example.com./records", jsonBody(body))
	r.Header.Set("Content-Type", "application/json")
	r.SetPathValue("zone_id", "example.com.")
	h.APICreateRecord(w, withTestAdmin(t, h, r))

	if w.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d (%s)", w.Code, w.Body.String())
	}
	if len(sent) != 1 {
		t.Fatalf("expected 1 rrset sent to PDNS, got %d", len(sent))
	}
	patch := sent[0].Comments
	if patch == nil || patch.Clear {
		t.Fatalf("expected Items patch (no Clear), got %+v", patch)
	}
	if len(patch.Items) != 1 {
		t.Fatalf("expected 1 comment, got %d (%+v)", len(patch.Items), patch.Items)
	}
	got := patch.Items[0]
	if got.Content != "ops" {
		t.Errorf("content must be preserved verbatim, got %q", got.Content)
	}
	if got.Account != "" || got.ModifiedAt != 0 {
		t.Errorf("spoofed metadata must be zeroed, got account=%q modified_at=%d", got.Account, got.ModifiedAt)
	}
}

// TestAPIUpdateRecord_CommentsAbsentInBody verifies that omitting the
// `comments` field entirely leaves the existing list untouched (no implicit
// clearing, no implicit padding). The REST API is a pass-through to PDNS,
// which interprets an absent comments field as "preserve".
func TestAPIUpdateRecord_CommentsAbsentInBody(t *testing.T) {
	t.Parallel()
	var sent []byte
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPatch {
			sent, _ = io.ReadAll(r.Body)
		}
		w.WriteHeader(http.StatusNoContent)
	})
	defer pdnsSrv.Close()

	body := `{"name":"www.example.com.","type":"A","ttl":300,"records":[{"content":"1.2.3.4"}]}`
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPut, "/api/v1/zones/example.com./records", jsonBody(body))
	r.Header.Set("Content-Type", "application/json")
	r.SetPathValue("zone_id", "example.com.")
	h.APIUpdateRecord(w, withTestAdmin(t, h, r))

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d (%s)", w.Code, w.Body.String())
	}
	// PATCH body must omit the comments field so PowerDNS preserves the
	// existing list. The web form path is the one that builds the patch;
	// the API path must never inject one.
	if strings.Contains(string(sent), `"comments"`) {
		t.Errorf("API path must not inject a comments field, got body %s", sent)
	}
}

// TestAPIUpdateRecord_ClearCommentsTrue pins the explicit comment purge:
// a client can set "clear_comments":true on the PUT body to wipe all existing
// comments without resorting to the round-trip-unsafe "comments":[] convention
// (which UnmarshalJSON normalises to "preserve").
//
// The handler-level state (`CommentPatch.Clear`) is observed indirectly via
// the raw PATCH body, which is the form PDNS actually sees: a `Clear=true`
// patch marshals to `"comments":[]`. Re-decoding the body would lose the
// `Clear` flag (UnmarshalJSON never sets it — by design, see CommentPatch
// doc), so we assert against the raw wire form instead.
func TestAPIUpdateRecord_ClearCommentsTrue(t *testing.T) {
	t.Parallel()
	var sent []byte
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPatch {
			sent, _ = io.ReadAll(r.Body)
		}
		w.WriteHeader(http.StatusNoContent)
	})
	defer pdnsSrv.Close()

	body := `{"name":"www.example.com.","type":"A","ttl":300,"records":[{"content":"1.2.3.4"}],"clear_comments":true}`
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPut, "/api/v1/zones/example.com./records", jsonBody(body))
	r.Header.Set("Content-Type", "application/json")
	r.SetPathValue("zone_id", "example.com.")
	h.APIUpdateRecord(w, withTestAdmin(t, h, r))

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d (%s)", w.Code, w.Body.String())
	}
	if !strings.Contains(string(sent), `"comments":[]`) {
		t.Errorf("PDNS body must carry the explicit comments:[] purge, got %s", sent)
	}
	if strings.Contains(string(sent), `"clear_comments"`) {
		t.Errorf("clear_comments sentinel must not leak to PDNS, got %s", sent)
	}
}

// TestAPIUpdateRecord_ClearCommentsTrue_OverridesItems documents the
// exclusivity rule: when both `clear_comments` and a
// non-empty `comments` array are sent, the clear wins and the supplied items
// are discarded. This mirrors the web form's behaviour where the
// `comment_clear` checkbox overrides the textarea. Asserted on the raw PATCH
// body since CommentPatch.UnmarshalJSON normalises `[]` to a nil Items slice
// (Clear is never set on re-decode).
func TestAPIUpdateRecord_ClearCommentsTrue_OverridesItems(t *testing.T) {
	t.Parallel()
	var sent []byte
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPatch {
			sent, _ = io.ReadAll(r.Body)
		}
		w.WriteHeader(http.StatusNoContent)
	})
	defer pdnsSrv.Close()

	body := `{"name":"www.example.com.","type":"A","ttl":300,"records":[{"content":"1.2.3.4"}],"comments":[{"content":"ignored"}],"clear_comments":true}`
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPut, "/api/v1/zones/example.com./records", jsonBody(body))
	r.Header.Set("Content-Type", "application/json")
	r.SetPathValue("zone_id", "example.com.")
	h.APIUpdateRecord(w, withTestAdmin(t, h, r))

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d (%s)", w.Code, w.Body.String())
	}
	if !strings.Contains(string(sent), `"comments":[]`) {
		t.Errorf("clear_comments must win over supplied items, expected comments:[] in body, got %s", sent)
	}
	if strings.Contains(string(sent), `"ignored"`) {
		t.Errorf("supplied comments items must be discarded, got body %s", sent)
	}
}

// TestAPIUpdateRecord_ClearCommentsFalse verifies that an explicit
// `clear_comments:false` is treated identically to an absent field: the
// PATCH body never carries a `comments` field, so PDNS preserves the existing
// list. The explicit-false case is what the `*bool` sentinel exists for — a
// plain `bool` could not tell "absent" from "false" and would lose the
// distinction on every PUT.
func TestAPIUpdateRecord_ClearCommentsFalse(t *testing.T) {
	t.Parallel()
	var sent []byte
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPatch {
			sent, _ = io.ReadAll(r.Body)
		}
		w.WriteHeader(http.StatusNoContent)
	})
	defer pdnsSrv.Close()

	body := `{"name":"www.example.com.","type":"A","ttl":300,"records":[{"content":"1.2.3.4"}],"clear_comments":false}`
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPut, "/api/v1/zones/example.com./records", jsonBody(body))
	r.Header.Set("Content-Type", "application/json")
	r.SetPathValue("zone_id", "example.com.")
	h.APIUpdateRecord(w, withTestAdmin(t, h, r))

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d (%s)", w.Code, w.Body.String())
	}
	if strings.Contains(string(sent), `"comments"`) {
		t.Errorf("clear_comments:false must not inject a comments field, got %s", sent)
	}
}

// TestAPIUpdateRecord_ClearCommentsAbsentRejectsEmptyComments is the
// round-trip-safety regression: without the `clear_comments` sentinel, the
// API path must never emit a PDNS purge. A client that GETs an RRSet (PDNS
// returns `comments":[]` for an empty list) and PUTs it back must observe a
// preserve, not a purge — i.e. the PATCH body carries `"comments":null`,
// not `"comments":[]` and not a clear flag.
func TestAPIUpdateRecord_ClearCommentsAbsentRejectsEmptyComments(t *testing.T) {
	t.Parallel()
	var sent []byte
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPatch {
			sent, _ = io.ReadAll(r.Body)
		}
		w.WriteHeader(http.StatusNoContent)
	})
	defer pdnsSrv.Close()

	body := `{"name":"www.example.com.","type":"A","ttl":300,"records":[{"content":"1.2.3.4"}],"comments":[]}`
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPut, "/api/v1/zones/example.com./records", jsonBody(body))
	r.Header.Set("Content-Type", "application/json")
	r.SetPathValue("zone_id", "example.com.")
	h.APIUpdateRecord(w, withTestAdmin(t, h, r))

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d (%s)", w.Code, w.Body.String())
	}
	bodyStr := string(sent)
	if strings.Contains(bodyStr, `"comments":[]`) {
		t.Errorf("comments:[] without clear_comments sentinel must not leak through as a purge, got body %s", bodyStr)
	}
	if !strings.Contains(bodyStr, `"comments":null`) {
		t.Errorf("expected comments:null (PDNS preserve) in PATCH body, got %s", bodyStr)
	}
	if strings.Contains(bodyStr, `"clear_comments"`) {
		t.Errorf("clear_comments sentinel must not leak to PDNS, got body %s", bodyStr)
	}
}

// TestAPICreateRecord_SRVPriorityConflict pins the REST mapping of a priority
// divergence on POST: wire-shaped SRV content fed back with a priority field
// that disagrees with the embedded value must be rejected with 400
// VALIDATION_ERROR carrying the conflict message (both numbers), and
// PowerDNS must receive no PATCH.
func TestAPICreateRecord_SRVPriorityConflict(t *testing.T) {
	t.Parallel()
	var sent []models.RRSet
	h, pdnsSrv := newTestHandlerWithPDNS(t, captureRRSets(t, &sent))
	defer pdnsSrv.Close()

	body := `{"name":"_sip._tcp.example.com.","type":"SRV","ttl":3600,"records":[{"content":"10 5 5060 sip.example.com.","priority":0}]}`
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/api/v1/zones/example.com./records", jsonBody(body))
	r.Header.Set("Content-Type", "application/json")
	r.SetPathValue("zone_id", "example.com.")
	h.APICreateRecord(w, withTestAdmin(t, h, r))

	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d (%s)", w.Code, w.Body.String())
	}
	var resp apiError
	if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
		t.Fatalf("decode error body: %v", err)
	}
	if resp.Code != ErrCodeValidationError {
		t.Errorf("code = %q, want %q", resp.Code, ErrCodeValidationError)
	}
	for _, needle := range []string{"embeds priority 10", "priority field value 0"} {
		if !strings.Contains(resp.Message, needle) {
			t.Errorf("message %q should contain %q", resp.Message, needle)
		}
	}
	if len(sent) != 0 {
		t.Errorf("no PATCH must reach PowerDNS on a priority conflict, got %d rrsets", len(sent))
	}
}

// TestAPIUpdateRecord_SRVPriorityConflict pins the PUT counterpart: the
// divergence is caught by the pre-flight normalisation, so the response must
// be 400 VALIDATION_ERROR with the conflict message preserved (both numbers)
// and no PowerDNS contact at all.
func TestAPIUpdateRecord_SRVPriorityConflict(t *testing.T) {
	t.Parallel()
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("no PowerDNS call expected for a priority conflict, got %s %s", r.Method, r.URL.Path)
	})
	defer pdnsSrv.Close()

	body := `{"name":"_sip._tcp.example.com.","type":"SRV","ttl":3600,"records":[{"content":"10 5 5060 sip.example.com.","priority":0}]}`
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPut, "/api/v1/zones/example.com./records", jsonBody(body))
	r.Header.Set("Content-Type", "application/json")
	r.SetPathValue("zone_id", "example.com.")
	h.APIUpdateRecord(w, withTestAdmin(t, h, r))

	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d (%s)", w.Code, w.Body.String())
	}
	var resp apiError
	if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
		t.Fatalf("decode error body: %v", err)
	}
	if resp.Code != ErrCodeValidationError {
		t.Errorf("code = %q, want %q", resp.Code, ErrCodeValidationError)
	}
	for _, needle := range []string{"embeds priority 10", "priority field value 0"} {
		if !strings.Contains(resp.Message, needle) {
			t.Errorf("message %q should contain %q", resp.Message, needle)
		}
	}
}

// TestAPICreateRecord_SRVPriorityConsistent is the round-trip positive case:
// wire-shaped SRV content whose embedded priority MATCHES the dedicated
// priority field (wire data fed back in) passes through unchanged — embedded
// once, not twice, not rejected.
func TestAPICreateRecord_SRVPriorityConsistent(t *testing.T) {
	t.Parallel()
	var sent []models.RRSet
	h, pdnsSrv := newTestHandlerWithPDNS(t, captureRRSets(t, &sent))
	defer pdnsSrv.Close()

	body := `{"name":"_sip._tcp.example.com.","type":"SRV","ttl":3600,"records":[{"content":"10 5 5060 sip.example.com.","priority":10}]}`
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/api/v1/zones/example.com./records", jsonBody(body))
	r.Header.Set("Content-Type", "application/json")
	r.SetPathValue("zone_id", "example.com.")
	h.APICreateRecord(w, withTestAdmin(t, h, r))

	if w.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d (%s)", w.Code, w.Body.String())
	}
	if len(sent) != 1 || len(sent[0].Records) != 1 {
		t.Fatalf("expected 1 rrset with 1 record sent to PDNS, got %+v", sent)
	}
	if got := sent[0].Records[0]; got.Content != "10 5 5060 sip.example.com." || got.Priority != 0 {
		t.Errorf("PDNS received content=%q priority=%d, want %q and 0", got.Content, got.Priority, "10 5 5060 sip.example.com.")
	}
}

// TestAPICreateRecord_LUA pins the REST acceptance of a PowerDNS LUA dynamic
// record: the wire form "[scope] <QTYPE> \"<script>\"" is normalised by
// models.NormalizeLUAContent — the query type is uppercased, the quoted
// script passes through untouched — before the RRSet reaches PowerDNS.
func TestAPICreateRecord_LUA(t *testing.T) {
	t.Parallel()
	var sent []models.RRSet
	h, pdnsSrv := newTestHandlerWithPDNS(t, captureRRSets(t, &sent))
	defer pdnsSrv.Close()

	body := `{"name":"www.example.com.","type":"LUA","ttl":3600,"records":[{"content":"a \"pickclosest({'192.0.2.1'})\""}]}`
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/api/v1/zones/example.com./records", jsonBody(body))
	r.SetPathValue("zone_id", "example.com.")
	h.APICreateRecord(w, withTestAdmin(t, h, r))

	if w.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d (%s)", w.Code, w.Body.String())
	}
	if len(sent) != 1 || len(sent[0].Records) != 1 {
		t.Fatalf("expected 1 rrset with 1 record sent to PDNS, got %+v", sent)
	}
	if got := sent[0].Type; got != "LUA" {
		t.Errorf("PDNS received type=%q, want %q", got, "LUA")
	}
	if got := sent[0].Records[0].Content; got != `A "pickclosest({'192.0.2.1'})"` {
		t.Errorf("PDNS received content=%q, want %q (QTYPE uppercased, script preserved)", got, `A "pickclosest({'192.0.2.1'})"`)
	}
}

// TestAPICreateRecord_LUAInvalid pins the LUA grammar rejection on the REST
// path: a script mixing a quoted segment with bare text is ambiguous
// (PowerDNS 5 concatenates adjacent quoted segments without whitespace), so
// the write is refused with 400 VALIDATION_ERROR before anything reaches
// PowerDNS.
func TestAPICreateRecord_LUAInvalid(t *testing.T) {
	t.Parallel()
	var sent []models.RRSet
	h, pdnsSrv := newTestHandlerWithPDNS(t, captureRRSets(t, &sent))
	defer pdnsSrv.Close()

	body := `{"name":"www.example.com.","type":"LUA","ttl":3600,"records":[{"content":"A \"part1\" foo"}]}`
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/api/v1/zones/example.com./records", jsonBody(body))
	r.SetPathValue("zone_id", "example.com.")
	h.APICreateRecord(w, withTestAdmin(t, h, r))

	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for mixed quoted/bare LUA script, got %d (%s)", w.Code, w.Body.String())
	}
	var resp apiError
	if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
		t.Fatalf("decode error body: %v", err)
	}
	if resp.Code != ErrCodeValidationError {
		t.Errorf("expected code %s, got %s", ErrCodeValidationError, resp.Code)
	}
	if len(sent) != 0 {
		t.Errorf("expected no PDNS call for invalid LUA content, got %d sent rrsets", len(sent))
	}
}
