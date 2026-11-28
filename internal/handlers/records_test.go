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

func TestCreateRecordPage(t *testing.T) {
	t.Parallel()
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(models.Zone{
			ID: "example.com", Name: "example.com", Kind: "Native",
		})
	})
	defer pdnsSrv.Close()

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/zones/example.com/records/new", nil)
	r.SetPathValue("zone_id", "example.com")
	r = r.WithContext(ctx)
	h.CreateRecordPage(w, r)

	if w.Code != http.StatusOK {
		t.Errorf("expected 200, got %d", w.Code)
	}
}

func TestCreateRecordPage_ZoneNotFound(t *testing.T) {
	t.Parallel()
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	})
	defer pdnsSrv.Close()

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/zones/nonexistent/records/new", nil)
	r.SetPathValue("zone_id", "nonexistent")
	r = r.WithContext(ctx)
	h.CreateRecordPage(w, r)

	if w.Code != http.StatusNotFound {
		t.Errorf("expected 404, got %d", w.Code)
	}
}

// TestCreateRecordPage_PDNSServerError_Not404 is the status-contract
// regression: a PowerDNS backend failure on the creation page is a 500 with
// the generic message, not a misleading "Zone not found".
func TestCreateRecordPage_PDNSServerError_Not404(t *testing.T) {
	t.Parallel()
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	})
	defer pdnsSrv.Close()

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/zones/example.com./records/new", nil)
	r.SetPathValue("zone_id", "example.com.")
	r = r.WithContext(ctx)
	h.CreateRecordPage(w, r)

	if w.Code != http.StatusInternalServerError {
		t.Errorf("a backend failure must be 500, got %d", w.Code)
	}
	if !strings.Contains(w.Body.String(), "The request failed") {
		t.Errorf("expected the generic error message, got: %s", w.Body.String())
	}
}

func TestCreateRecord_Success(t *testing.T) {
	t.Parallel()
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPatch {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(models.Zone{
			ID: "example.com", Name: "example.com", Kind: "Native",
		})
	})
	defer pdnsSrv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	body := "name=www.example.com&type=A&content=1.2.3.4&ttl=300"
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com/records/create", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetPathValue("zone_id", "example.com")
	r = r.WithContext(ctx)
	h.CreateRecord(w, r)

	if w.Code != http.StatusSeeOther {
		t.Errorf("expected redirect 303, got %d", w.Code)
	}

	var count int
	h.DB.QueryRow("SELECT COUNT(*) FROM activity_logs WHERE action='create_record'").Scan(&count)
	if count != 1 {
		t.Errorf("expected 1 activity log, got %d", count)
	}
}

// TestCreateRecord_RFC2317ZoneRedirectEscaped is the RFC 2317 redirect
// regression on the web create flow: both CreateRecord redirects (success →
// zone view, missing fields → create page) must percent-encode an RFC 2317
// zone id. A raw "/" in the Location would split the zone id into two path
// segments, so the follow-up GET would match {zone_id} with a truncated id
// and 404.
func TestCreateRecord_RFC2317ZoneRedirectEscaped(t *testing.T) {
	t.Parallel()
	const zoneID = "0/25.2.0.192.in-addr.arpa."
	const wantZoneView = "/zones/0%2F25.2.0.192.in-addr.arpa."

	t.Run("success redirect", func(t *testing.T) {
		h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPatch {
				w.WriteHeader(http.StatusNoContent)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(models.Zone{ID: zoneID, Name: zoneID, Kind: "Native"})
		})
		defer pdnsSrv.Close()

		testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)
		user := &models.User{ID: 1, Username: "admin", Role: "admin"}
		ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

		// An absolute name keeps the record-name validator (which rejects "/"
		// labels) out of the way; the assertion targets the redirect only.
		body := "name=www.example.com.&type=A&content=1.2.3.4&ttl=300"
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodPost, "/zones/x/records/create", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.SetPathValue("zone_id", zoneID)
		r = r.WithContext(ctx)
		h.CreateRecord(w, r)

		if w.Code != http.StatusSeeOther {
			t.Fatalf("expected 303, got %d (body: %s)", w.Code, w.Body.String())
		}
		if loc := w.Header().Get("Location"); loc != wantZoneView {
			t.Errorf("Location = %q, want the percent-encoded %q", loc, wantZoneView)
		}
	})

	t.Run("missing fields redirect to records/new", func(t *testing.T) {
		h := newTestHandler(t)
		user := &models.User{ID: 1, Username: "admin", Role: "admin"}
		ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodPost, "/zones/x/records/create", strings.NewReader("name=&type=&content="))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.SetPathValue("zone_id", zoneID)
		r = r.WithContext(ctx)
		h.CreateRecord(w, r)

		if w.Code != http.StatusSeeOther {
			t.Fatalf("expected 303, got %d", w.Code)
		}
		if loc, want := w.Header().Get("Location"), wantZoneView+"/records/new"; loc != want {
			t.Errorf("Location = %q, want the percent-encoded %q", loc, want)
		}
	})
}

// TestCreateRecord_RejectsInvalidTTLOrPriority guards the TTL/priority
// validation contract: a
// non-numeric or non-positive TTL, or a non-numeric/negative priority, must be
// rejected with 400 rather than silently substituted with the defaults (which
// left the audit log showing a TTL/priority the user never typed). Validation
// runs before any PowerDNS contact.
func TestCreateRecord_RejectsInvalidTTLOrPriority(t *testing.T) {
	t.Parallel()
	h, pdnsSrv := newTestHandlerWithPDNS(t, pdnsEmptyHandler())
	defer pdnsSrv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)
	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	cases := []struct {
		name string
		body string
	}{
		{"non-numeric ttl", "name=www.example.com&type=A&content=1.2.3.4&ttl=abc"},
		{"zero ttl", "name=www.example.com&type=A&content=1.2.3.4&ttl=0"},
		{"negative ttl", "name=www.example.com&type=A&content=1.2.3.4&ttl=-5"},
		{"non-numeric priority", "name=www.example.com&type=A&content=1.2.3.4&ttl=300&priority=abc"},
		{"negative priority", "name=www.example.com&type=A&content=1.2.3.4&ttl=300&priority=-1"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			r := httptest.NewRequest(http.MethodPost, "/zones/example.com/records/create", strings.NewReader(tc.body))
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			r.SetPathValue("zone_id", "example.com")
			r = r.WithContext(ctx)
			h.CreateRecord(w, r)
			if w.Code != http.StatusBadRequest {
				t.Errorf("expected 400, got %d", w.Code)
			}
		})
	}

	// No record should have been created (validation fails before PDNS contact).
	var n int
	h.DB.QueryRow("SELECT COUNT(*) FROM activity_logs WHERE action='create_record'").Scan(&n)
	if n != 0 {
		t.Errorf("expected 0 create_record logs for rejected inputs, got %d", n)
	}
}

// TestCreateRecord_RejectsOverBoundTTL pins the RFC 2181 §8 bound at the web
// create handler: an explicit TTL above 2147483647 renders the friendly
// "Invalid TTL" error page (400) and never reaches PowerDNS, while the exact
// maximum is accepted and written through.
func TestCreateRecord_RejectsOverBoundTTL(t *testing.T) {
	t.Parallel()
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("CreateRecord contacted PowerDNS for an over-bound TTL (%s %s)", r.Method, r.URL.Path)
	})
	defer pdnsSrv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)
	user := &models.User{ID: 1, Username: "admin", Role: "admin"}

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com/records/create",
		strings.NewReader("name=www.example.com&type=A&content=1.2.3.4&ttl=2147483648"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetPathValue("zone_id", "example.com")
	h.CreateRecord(w, withUserContext(r, user))

	if w.Code != http.StatusBadRequest {
		t.Errorf("expected 400, got %d", w.Code)
	}
	for _, needle := range []string{"Invalid TTL", "2147483647"} {
		if !strings.Contains(w.Body.String(), needle) {
			t.Errorf("error page should contain %q, got body %q", needle, w.Body.String())
		}
	}
}

// TestCreateRecord_AcceptsMaxTTL is the accept counterpart of the over-bound
// gate: the exact RFC 2181 maximum TTL flows through validation and reaches
// the PowerDNS write path.
func TestCreateRecord_AcceptsMaxTTL(t *testing.T) {
	t.Parallel()
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPatch {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(models.Zone{
			ID: "example.com", Name: "example.com", Kind: "Native",
		})
	})
	defer pdnsSrv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)
	user := &models.User{ID: 1, Username: "admin", Role: "admin"}

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com/records/create",
		strings.NewReader("name=www.example.com&type=A&content=1.2.3.4&ttl=2147483647"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetPathValue("zone_id", "example.com")
	h.CreateRecord(w, withUserContext(r, user))

	if w.Code != http.StatusSeeOther {
		t.Errorf("expected redirect 303, got %d", w.Code)
	}

	var count int
	h.DB.QueryRow("SELECT COUNT(*) FROM activity_logs WHERE action='create_record'").Scan(&count)
	if count != 1 {
		t.Errorf("expected 1 activity log, got %d", count)
	}
}

// TestUpdateRecord_RejectsInvalidTTLOrPriority is the parseRecordForm
// counterpart of the CreateRecord test above (same validation contract).
func TestUpdateRecord_RejectsInvalidTTLOrPriority(t *testing.T) {
	t.Parallel()
	h, pdnsSrv := newTestHandlerWithPDNS(t, pdnsEmptyHandler())
	defer pdnsSrv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)
	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	cases := []struct {
		name string
		body string
	}{
		{"non-numeric ttl", "name=www.example.com&type=A&content=5.6.7.8&ttl=abc&original_content=1.2.3.4&original_priority=0"},
		{"zero ttl", "name=www.example.com&type=A&content=5.6.7.8&ttl=0&original_content=1.2.3.4&original_priority=0"},
		{"non-numeric priority", "name=www.example.com&type=A&content=5.6.7.8&ttl=600&priority=abc&original_content=1.2.3.4&original_priority=0"},
		{"negative priority", "name=www.example.com&type=A&content=5.6.7.8&ttl=600&priority=-1&original_content=1.2.3.4&original_priority=0"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			r := httptest.NewRequest(http.MethodPost, "/zones/example.com/records/update", strings.NewReader(tc.body))
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			r.SetPathValue("zone_id", "example.com")
			r = r.WithContext(ctx)
			h.UpdateRecord(w, r)
			if w.Code != http.StatusBadRequest {
				t.Errorf("expected 400, got %d", w.Code)
			}
		})
	}

	var n int
	h.DB.QueryRow("SELECT COUNT(*) FROM activity_logs WHERE action='update_record'").Scan(&n)
	if n != 0 {
		t.Errorf("expected 0 update_record logs for rejected inputs, got %d", n)
	}
}

func TestCreateRecord_LogsOldNewSnapshot(t *testing.T) {
	t.Parallel()
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(models.Zone{
			ID: "example.com", Name: "example.com", Kind: "Native",
		})
	})
	defer pdnsSrv.Close()

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	// Empty name should redirect back
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com/records/create", strings.NewReader("name=&type=A&content=&ttl="))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetPathValue("zone_id", "example.com")
	r = r.WithContext(ctx)
	h.CreateRecord(w, r)

	if w.Code != http.StatusSeeOther {
		t.Errorf("expected redirect 303, got %d", w.Code)
	}
}

func TestUpdateRecord_Success(t *testing.T) {
	t.Parallel()
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodPatch {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/zones/") {
			json.NewEncoder(w).Encode(struct {
				models.Zone
				RRSets []models.RRSet `json:"rrsets"`
			}{
				Zone:   models.Zone{ID: "example.com", Name: "example.com", Kind: "Native"},
				RRSets: []models.RRSet{{Name: "www.example.com.", Type: "A", TTL: 300, Records: []models.RecordInfo{{Content: "1.2.3.4", Disabled: false}}}},
			})
			return
		}
		json.NewEncoder(w).Encode(models.Zone{ID: "example.com", Name: "example.com", Kind: "Native"})
	})
	defer pdnsSrv.Close()

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	body := "name=www.example.com&type=A&content=5.6.7.8&ttl=600&original_content=1.2.3.4&original_priority=0"
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com/records/update", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetPathValue("zone_id", "example.com")
	r = r.WithContext(ctx)
	h.UpdateRecord(w, r)

	if w.Code != http.StatusSeeOther {
		t.Errorf("expected redirect 303, got %d", w.Code)
	}
}

func TestDeleteRecord_Success(t *testing.T) {
	t.Parallel()
	var sent []models.RRSet
	list := []models.RRSet{
		{Name: "www.example.com.", Type: "A", TTL: 3600, Records: []models.RecordInfo{
			{Content: "1.2.3.4", Disabled: false},
		}},
	}
	h, pdnsSrv := newTestHandlerWithPDNS(t, listAndCapturePDNS(t, &sent, list))
	defer pdnsSrv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	body := "name=www.example.com&type=A&content=1.2.3.4&priority=0"
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com/records/delete", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetPathValue("zone_id", "example.com")
	r = r.WithContext(ctx)
	h.DeleteRecord(w, r)

	if w.Code != http.StatusSeeOther {
		t.Errorf("expected redirect 303, got %d", w.Code)
	}

	var count int
	h.DB.QueryRow("SELECT COUNT(*) FROM activity_logs WHERE action='delete_record'").Scan(&count)
	if count != 1 {
		t.Errorf("expected 1 activity log, got %d", count)
	}
}

// TestDeleteRecord_NormalizesName is a name-normalisation regression: a relative name
// without a trailing dot must be normalized to the FQDN before reaching
// PowerDNS.
func TestDeleteRecord_NormalizesName(t *testing.T) {
	t.Parallel()
	var sent []models.RRSet
	list := []models.RRSet{
		{Name: "www.example.com.", Type: "A", TTL: 3600, Records: []models.RecordInfo{
			{Content: "1.2.3.4", Disabled: false},
		}},
	}
	h, pdnsSrv := newTestHandlerWithPDNS(t, listAndCapturePDNS(t, &sent, list))
	defer pdnsSrv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)
	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	body := "name=www&type=A&content=1.2.3.4&priority=0"
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com/records/delete", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetPathValue("zone_id", "example.com")
	r = r.WithContext(ctx)
	h.DeleteRecord(w, r)

	if w.Code != http.StatusSeeOther {
		t.Fatalf("expected 303, got %d: %s", w.Code, w.Body.String())
	}
	if len(sent) != 1 || sent[0].Name != "www.example.com." {
		t.Errorf("expected PDNS to receive name www.example.com., got %+v", sent)
	}
}

// TestDeleteRecord_PartialRRSet is the core regression guard for the reported
// bug: deleting one record out of an RRSet that holds several must REPLACE the
// RRSet with the remaining records, not DELETE the whole RRSet.
func TestDeleteRecord_PartialRRSet(t *testing.T) {
	t.Parallel()
	var sent []models.RRSet
	list := []models.RRSet{
		{Name: "www.example.com.", Type: "A", TTL: 3600, Records: []models.RecordInfo{
			{Content: "1.2.3.4", Disabled: false},
			{Content: "5.6.7.8", Disabled: true},
		}},
	}
	h, pdnsSrv := newTestHandlerWithPDNS(t, listAndCapturePDNS(t, &sent, list))
	defer pdnsSrv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, &models.User{ID: 1, Username: "admin", Role: "admin"})

	// Delete only the 1.2.3.4 record -> REPLACE with 5.6.7.8 (Disabled preserved).
	body := "name=www.example.com&type=A&content=1.2.3.4&priority=0"
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com/records/delete", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetPathValue("zone_id", "example.com")
	r = r.WithContext(ctx)
	h.DeleteRecord(w, r)

	if w.Code != http.StatusSeeOther {
		t.Fatalf("expected 303, got %d: %s", w.Code, w.Body.String())
	}
	if len(sent) != 1 || sent[0].ChangeType != "REPLACE" {
		t.Fatalf("expected 1 REPLACE RRSet, got %+v", sent)
	}
	if len(sent[0].Records) != 1 {
		t.Fatalf("expected 1 remaining record, got %d", len(sent[0].Records))
	}
	if sent[0].Records[0].Content != "5.6.7.8" {
		t.Errorf("expected remaining 5.6.7.8, got %q", sent[0].Records[0].Content)
	}
	if !sent[0].Records[0].Disabled {
		t.Errorf("expected remaining record to keep Disabled=true")
	}
}

// TestDeleteRecord_SoleRecordDeletesRRSet verifies that removing the last
// remaining record of an RRSet falls back to a whole-RRSet DELETE.
func TestDeleteRecord_SoleRecordDeletesRRSet(t *testing.T) {
	t.Parallel()
	var sent []models.RRSet
	list := []models.RRSet{
		{Name: "www.example.com.", Type: "A", TTL: 3600, Records: []models.RecordInfo{
			{Content: "1.2.3.4", Disabled: false},
		}},
	}
	h, pdnsSrv := newTestHandlerWithPDNS(t, listAndCapturePDNS(t, &sent, list))
	defer pdnsSrv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, &models.User{ID: 1, Username: "admin", Role: "admin"})

	body := "name=www.example.com&type=A&content=1.2.3.4&priority=0"
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com/records/delete", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetPathValue("zone_id", "example.com")
	r = r.WithContext(ctx)
	h.DeleteRecord(w, r)

	if w.Code != http.StatusSeeOther {
		t.Fatalf("expected 303, got %d: %s", w.Code, w.Body.String())
	}
	if len(sent) != 1 || sent[0].ChangeType != "DELETE" {
		t.Fatalf("expected 1 DELETE RRSet, got %+v", sent)
	}
	if sent[0].Name != "www.example.com." || sent[0].Type != "A" {
		t.Errorf("expected www.example.com. A DELETE, got %s %s", sent[0].Name, sent[0].Type)
	}
}

// TestDeleteRecord_MXReEmbedsPriority mirrors the bulk-delete guard: after the
// read path splits MX priority into a dedicated field, the remaining record
// must be re-encoded with the priority embedded in its content for the PATCH
// (PowerDNS rejects a separate priority element).
func TestDeleteRecord_MXReEmbedsPriority(t *testing.T) {
	t.Parallel()
	var sent []models.RRSet
	// Wire form as PDNS stores it: priority leads. ListRecords splits it.
	list := []models.RRSet{
		{Name: "example.com.", Type: "MX", TTL: 3600, Records: []models.RecordInfo{
			{Content: "10 mail1.example.com.", Priority: 0, Disabled: false},
			{Content: "20 mail2.example.com.", Priority: 0, Disabled: false},
		}},
	}
	h, pdnsSrv := newTestHandlerWithPDNS(t, listAndCapturePDNS(t, &sent, list))
	defer pdnsSrv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, &models.User{ID: 1, Username: "admin", Role: "admin"})

	// After read-path split the row carries content "mail2.example.com." /
	// priority 20 — exactly what the form now forwards.
	body := "name=example.com&type=MX&content=mail2.example.com.&priority=20"
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com/records/delete", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetPathValue("zone_id", "example.com")
	r = r.WithContext(ctx)
	h.DeleteRecord(w, r)

	if w.Code != http.StatusSeeOther {
		t.Fatalf("expected 303, got %d: %s", w.Code, w.Body.String())
	}
	if len(sent) != 1 || sent[0].ChangeType != "REPLACE" || len(sent[0].Records) != 1 {
		t.Fatalf("expected 1 REPLACE RRSet with 1 record, got %+v", sent)
	}
	if sent[0].Records[0].Content != "10 mail1.example.com." {
		t.Errorf("expected remaining MX with priority embedded, got %q", sent[0].Records[0].Content)
	}
}

// TestDeleteRecord_NotFound verifies that a content+priority tuple that matches
// no existing record is rejected (400) instead of silently deleting siblings.
func TestDeleteRecord_NotFound(t *testing.T) {
	t.Parallel()
	var sent []models.RRSet
	list := []models.RRSet{
		{Name: "www.example.com.", Type: "A", TTL: 3600, Records: []models.RecordInfo{
			{Content: "1.2.3.4", Disabled: false},
		}},
	}
	h, pdnsSrv := newTestHandlerWithPDNS(t, listAndCapturePDNS(t, &sent, list))
	defer pdnsSrv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, &models.User{ID: 1, Username: "admin", Role: "admin"})

	body := "name=www.example.com&type=A&content=9.9.9.9&priority=0"
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com/records/delete", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetPathValue("zone_id", "example.com")
	r = r.WithContext(ctx)
	h.DeleteRecord(w, r)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for missing record, got %d: %s", w.Code, w.Body.String())
	}
	if len(sent) != 0 {
		t.Errorf("expected no PATCH sent, got %+v", sent)
	}
}

// TestDeleteRecord_RejectsInvalidType verifies the type validation: an
// unsupported record type is rejected with 400 before PowerDNS is contacted.
func TestDeleteRecord_RejectsInvalidType(t *testing.T) {
	t.Parallel()
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("PDNS should not be called for an invalid type")
		w.WriteHeader(http.StatusNoContent)
	})
	defer pdnsSrv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)
	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	body := "name=www&type=NOTATYPE"
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com/records/delete", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetPathValue("zone_id", "example.com")
	r = r.WithContext(ctx)
	h.DeleteRecord(w, r)

	if w.Code != http.StatusBadRequest {
		t.Errorf("expected 400 for invalid type, got %d", w.Code)
	}
}

func TestEditRecordPage_Success(t *testing.T) {
	t.Parallel()
	var callCount int
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		callCount++
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(struct {
			models.Zone
			RRSets []models.RRSet `json:"rrsets"`
		}{
			Zone: models.Zone{ID: "example.com", Name: "example.com", Kind: "Native"},
			RRSets: []models.RRSet{
				{
					Name: "www.example.com",
					Type: "A",
					TTL:  300,
					Records: []models.RecordInfo{
						{Name: "www.example.com", Type: "A", Content: "1.2.3.4", Disabled: false},
					},
				},
			},
		})
	})
	defer pdnsSrv.Close()

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/zones/example.com/records/edit?name=www.example.com&type=A", nil)
	r.SetPathValue("zone_id", "example.com")
	r = r.WithContext(ctx)
	h.EditRecordPage(w, r)

	if w.Code != http.StatusOK {
		t.Errorf("expected 200, got %d: body=%s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), "Edit Record") {
		t.Errorf("expected 'Edit Record' in rendered page, got: %s", w.Body.String())
	}
	if !strings.Contains(w.Body.String(), "Target=1.2.3.4/0") {
		t.Errorf("expected the first record as the default edit target, got: %s", w.Body.String())
	}
}

// TestEditRecordPage_SelectsRecordByContentAndPriority verifies that the
// per-row link on the zone view (name+type+content+priority) reaches the
// right member of a multi-record RRSet — without JavaScript and without
// silently editing the first record of the set.
func TestEditRecordPage_SelectsRecordByContentAndPriority(t *testing.T) {
	t.Parallel()
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(struct {
			models.Zone
			RRSets []models.RRSet `json:"rrsets"`
		}{
			Zone: models.Zone{ID: "example.com", Name: "example.com", Kind: "Native"},
			RRSets: []models.RRSet{
				{
					Name: "www.example.com",
					Type: "A",
					TTL:  300,
					Records: []models.RecordInfo{
						{Content: "1.2.3.4", Disabled: false},
						{Content: "5.6.7.8", Disabled: false},
					},
				},
			},
		})
	})
	defer pdnsSrv.Close()

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/zones/example.com/records/edit?name=www.example.com&type=A&content=5.6.7.8&priority=0", nil)
	r.SetPathValue("zone_id", "example.com")
	r = r.WithContext(ctx)
	h.EditRecordPage(w, r)

	if w.Code != http.StatusOK {
		t.Errorf("expected 200, got %d: body=%s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), "Target=5.6.7.8/0") {
		t.Errorf("expected the record identified by content+priority, got: %s", w.Body.String())
	}
}

// TestEditRecordPage_StaleIdentityNotFound: an identity (content+priority)
// that no longer matches any record — the zone changed since the page was
// rendered — must be refused (404), not edit another member of the set.
func TestEditRecordPage_StaleIdentityNotFound(t *testing.T) {
	t.Parallel()
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(struct {
			models.Zone
			RRSets []models.RRSet `json:"rrsets"`
		}{
			Zone: models.Zone{ID: "example.com", Name: "example.com", Kind: "Native"},
			RRSets: []models.RRSet{
				{
					Name: "www.example.com",
					Type: "A",
					TTL:  300,
					Records: []models.RecordInfo{
						{Content: "1.2.3.4", Disabled: false},
					},
				},
			},
		})
	})
	defer pdnsSrv.Close()

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/zones/example.com/records/edit?name=www.example.com&type=A&content=9.9.9.9&priority=0", nil)
	r.SetPathValue("zone_id", "example.com")
	r = r.WithContext(ctx)
	h.EditRecordPage(w, r)

	if w.Code != http.StatusNotFound {
		t.Errorf("expected 404 for a stale record identity, got %d", w.Code)
	}
}

func TestEditRecordPage_ZoneNotFound(t *testing.T) {
	t.Parallel()
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		w.Write([]byte(`{"error":"Not found"}`))
	})
	defer pdnsSrv.Close()

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/zones/nonexistent/records/edit?name=www&type=A", nil)
	r.SetPathValue("zone_id", "nonexistent")
	r = r.WithContext(ctx)
	h.EditRecordPage(w, r)

	if w.Code != http.StatusNotFound {
		t.Errorf("expected 404, got %d", w.Code)
	}
	if !strings.Contains(w.Body.String(), "Zone not found") {
		t.Error("expected 'Zone not found' error message")
	}
}

func TestEditRecordPage_RecordNotFound(t *testing.T) {
	t.Parallel()
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(struct {
			models.Zone
			RRSets []models.RRSet `json:"rrsets"`
		}{
			Zone:   models.Zone{ID: "example.com", Name: "example.com", Kind: "Native"},
			RRSets: []models.RRSet{},
		})
	})
	defer pdnsSrv.Close()

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/zones/example.com/records/edit?name=www.example.com&type=A", nil)
	r.SetPathValue("zone_id", "example.com")
	r = r.WithContext(ctx)
	h.EditRecordPage(w, r)

	if w.Code != http.StatusNotFound {
		t.Errorf("expected 404, got %d", w.Code)
	}
	if !strings.Contains(w.Body.String(), "Record not found") {
		t.Error("expected 'Record not found' error message")
	}
}

func TestEditRecordPage_RecordRetrievalError(t *testing.T) {
	t.Parallel()
	var callCount int
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		callCount++
		if callCount == 1 {
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(models.Zone{
				ID: "example.com", Name: "example.com", Kind: "Native",
			})
			return
		}
		w.WriteHeader(http.StatusInternalServerError)
	})
	defer pdnsSrv.Close()

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/zones/example.com/records/edit?name=www.example.com&type=A", nil)
	r.SetPathValue("zone_id", "example.com")
	r = r.WithContext(ctx)
	h.EditRecordPage(w, r)

	if w.Code != http.StatusInternalServerError {
		t.Errorf("expected 500, got %d (PowerDNS failure is a server error, not 400)", w.Code)
	}
	// A backend failure renders the generic, category-level message — the
	// raw upstream error (which may quote internals) never reaches the page.
	if !strings.Contains(w.Body.String(), "The request failed") {
		t.Errorf("expected the generic error message, got: %s", w.Body.String())
	}
}

func TestInlineUpdateRecord_Success(t *testing.T) {
	t.Parallel()
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodPatch {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/zones/") {
			json.NewEncoder(w).Encode(struct {
				models.Zone
				RRSets []models.RRSet `json:"rrsets"`
			}{
				Zone:   models.Zone{ID: "example.com", Name: "example.com", Kind: "Native"},
				RRSets: []models.RRSet{{Name: "www.example.com.", Type: "A", TTL: 300, Records: []models.RecordInfo{{Content: "10.0.0.1", Disabled: false}}}},
			})
			return
		}
		w.WriteHeader(http.StatusNotFound)
	})
	defer pdnsSrv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	body := "name=www.example.com&type=A&content=10.0.0.2&ttl=3600&priority=0&disabled=false&original_content=10.0.0.1&original_priority=0"
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com/records/inline-update", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetPathValue("zone_id", "example.com")
	r = r.WithContext(ctx)
	h.InlineUpdateRecord(w, r)

	if w.Code != http.StatusOK {
		t.Errorf("expected 200, got %d", w.Code)
	}

	var resp map[string]interface{}
	json.NewDecoder(w.Body).Decode(&resp)
	if resp["success"] != true {
		t.Errorf("expected success=true, got %v", resp)
	}
}

// TestInlineUpdateRecord_ResponseReturnsNormalizedRecord pins the inline-edit
// resync contract: the JSON response must carry the saved record in the same
// display form the zone view rows use (MX/SRV priority split back out of the
// content, FQDN target dotted), next to the wire-form RRSet that was PATCHed.
// The inline row resyncs data-original-content/priority and its Delete form
// from this value; echoing the typed content instead desynchronised the row —
// the next edit of the same row appended a duplicate record and Delete
// submitted the pre-edit content.
func TestInlineUpdateRecord_ResponseReturnsNormalizedRecord(t *testing.T) {
	t.Parallel()
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodPatch {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/zones/") {
			json.NewEncoder(w).Encode(struct {
				models.Zone
				RRSets []models.RRSet `json:"rrsets"`
			}{
				Zone: models.Zone{ID: "example.com", Name: "example.com", Kind: "Native"},
				// Wire form; the PDNS client read path splits the
				// priority out (content "mail.example.com.", priority 10).
				RRSets: []models.RRSet{{Name: "mx.example.com.", Type: "MX", TTL: 300, Records: []models.RecordInfo{{Content: "10 mail.example.com."}}}},
			})
			return
		}
		w.WriteHeader(http.StatusNotFound)
	})
	defer pdnsSrv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)
	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	body := "name=mx.example.com&type=MX&content=backup.mx.example.com&ttl=3600&priority=20&disabled=false" +
		"&original_content=mail.example.com.&original_priority=10"
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com/records/inline-update", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetPathValue("zone_id", "example.com")
	r = r.WithContext(ctx)
	h.InlineUpdateRecord(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Code)
	}

	var resp struct {
		Success bool              `json:"success"`
		Record  models.RRSet      `json:"record"`
		Updated models.RecordInfo `json:"updated"`
	}
	if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if !resp.Success {
		t.Fatal("expected success=true")
	}
	// record: the RRSet as PATCHed — priority embedded, target dotted.
	if len(resp.Record.Records) != 1 {
		t.Fatalf("expected 1 record in the patched RRSet, got %d", len(resp.Record.Records))
	}
	if got, want := resp.Record.Records[0].Content, "20 backup.mx.example.com."; got != want {
		t.Errorf("patched record content = %q, want %q", got, want)
	}
	if resp.Record.Records[0].Priority != 0 {
		t.Errorf("patched record priority = %d, want 0 (embedded in content)", resp.Record.Records[0].Priority)
	}
	if resp.Record.TTL != 3600 {
		t.Errorf("patched RRSet TTL = %d, want 3600", resp.Record.TTL)
	}
	// updated: the display form the row must adopt — priority split back
	// out, content without the leading "20 ".
	if got, want := resp.Updated.Content, "backup.mx.example.com."; got != want {
		t.Errorf("updated.content = %q, want %q", got, want)
	}
	if resp.Updated.Priority != 20 {
		t.Errorf("updated.priority = %d, want 20", resp.Updated.Priority)
	}
}

// TestInlineUpdateRecord_StaleOriginalContentReturns409 is the concurrent-
// modification regression: when the submitted original_content no longer
// matches any record of a MULTI-record RRSet (the record was edited in
// another tab/session), the merge used to append the edited copy next to the
// unchanged original — a silent duplicate. The handler must refuse with 409
// and send nothing to PowerDNS.
func TestInlineUpdateRecord_StaleOriginalContentReturns409(t *testing.T) {
	t.Parallel()
	var patched []models.RRSet
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/zones/") {
			json.NewEncoder(w).Encode(struct {
				models.Zone
				RRSets []models.RRSet `json:"rrsets"`
			}{
				Zone: models.Zone{ID: "example.com", Name: "example.com", Kind: "Native"},
				RRSets: []models.RRSet{{Name: "www.example.com.", Type: "A", TTL: 300, Records: []models.RecordInfo{
					{Content: "10.0.0.1", Disabled: false},
					{Content: "10.0.0.2", Disabled: false},
				}}},
			})
			return
		}
		if r.Method == http.MethodPatch {
			body, _ := io.ReadAll(r.Body)
			var payload struct {
				RRSets []models.RRSet `json:"rrsets"`
			}
			json.Unmarshal(body, &payload)
			patched = payload.RRSets
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	})
	defer pdnsSrv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)
	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	// original_content 9.9.9.9 matches neither stored record: stale page.
	body := "name=www.example.com&type=A&content=10.0.0.3&ttl=3600&priority=0&disabled=false&original_content=9.9.9.9&original_priority=0"
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com/records/inline-update", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetPathValue("zone_id", "example.com")
	r = r.WithContext(ctx)
	h.InlineUpdateRecord(w, r)

	if w.Code != http.StatusConflict {
		t.Fatalf("expected 409 for a stale original_content on a multi-record RRSet, got %d (%s)", w.Code, w.Body.String())
	}
	// reload=true is what authorizes the inline editor to resync the page:
	// only the stale-before-image conflict carries it (retryable 409s such
	// as zone-busy omit it so the operator keeps their edits).
	var conflictResp map[string]string
	if err := json.NewDecoder(w.Body).Decode(&conflictResp); err != nil {
		t.Fatalf("decode conflict response: %v", err)
	}
	if conflictResp["reload"] != "true" {
		t.Errorf("expected reload=true on the stale-before-image conflict, got %v", conflictResp)
	}
	if len(patched) != 0 {
		t.Errorf("a refused edit must not reach PowerDNS, got PATCH %+v", patched)
	}
}

// TestUpdateRecord_StaleOriginalIdentityTransitions pins the stale-edit
// transitions shared by the HTML and inline update paths: an edit whose
// original identity no longer matches the live singleton RRSet, or whose
// RRSet has been deleted, must be refused without touching PowerDNS. Creating
// a genuinely new RRSet through the update form remains possible when no
// original identity was submitted.
func TestUpdateRecord_StaleOriginalIdentityTransitions(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name       string
		list       []models.RRSet
		body       string
		wantStatus int
		wantSent   int
	}{
		{
			name: "singleton with different live record",
			list: []models.RRSet{{Name: "www.example.com.", Type: "A", TTL: 300, Records: []models.RecordInfo{
				{Content: "10.0.0.2", Disabled: false},
			}}},
			body:       "name=www.example.com&type=A&content=10.0.0.3&ttl=300&priority=0&disabled=false&original_content=10.0.0.1&original_priority=0",
			wantStatus: http.StatusConflict,
			wantSent:   0,
		},
		{
			name:       "deleted RRSet",
			list:       nil,
			body:       "name=www.example.com&type=A&content=10.0.0.3&ttl=300&priority=0&disabled=false&original_content=10.0.0.1&original_priority=0",
			wantStatus: http.StatusConflict,
			wantSent:   0,
		},
		{
			name:       "new RRSet without original identity",
			list:       nil,
			body:       "name=www.example.com&type=A&content=10.0.0.3&ttl=300&priority=0&disabled=false",
			wantStatus: http.StatusSeeOther,
			wantSent:   1,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var sent []models.RRSet
			h, pdnsSrv := newTestHandlerWithPDNS(t, listAndCapturePDNS(t, &sent, tc.list))
			defer pdnsSrv.Close()

			testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)
			ctx := context.WithValue(context.Background(), middleware.UserContextKey, &models.User{ID: 1, Username: "admin", Role: "admin"})

			w := httptest.NewRecorder()
			r := httptest.NewRequest(http.MethodPost, "/zones/example.com/records/update", strings.NewReader(tc.body))
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			r.SetPathValue("zone_id", "example.com")
			r = r.WithContext(ctx)
			h.UpdateRecord(w, r)

			if w.Code != tc.wantStatus {
				t.Fatalf("expected status %d, got %d (%s)", tc.wantStatus, w.Code, w.Body.String())
			}
			if len(sent) != tc.wantSent {
				t.Fatalf("expected %d PATCH RRSet(s), got %d: %+v", tc.wantSent, len(sent), sent)
			}
		})
	}
}

// TestInlineUpdateRecord_StaleOriginalContentSingleRecordReturns409 pins the
// singleton transition: when the stored record no longer matches the submitted
// original identity, replacing it blindly could drop a record changed by
// another writer. The edit must be refused without reaching PowerDNS.
func TestInlineUpdateRecord_StaleOriginalContentSingleRecordReturns409(t *testing.T) {
	t.Parallel()
	var patched []models.RRSet
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/zones/") {
			json.NewEncoder(w).Encode(struct {
				models.Zone
				RRSets []models.RRSet `json:"rrsets"`
			}{
				Zone:   models.Zone{ID: "example.com", Name: "example.com", Kind: "Native"},
				RRSets: []models.RRSet{{Name: "www.example.com.", Type: "A", TTL: 300, Records: []models.RecordInfo{{Content: "10.0.0.1", Disabled: false}}}},
			})
			return
		}
		if r.Method == http.MethodPatch {
			body, _ := io.ReadAll(r.Body)
			var payload struct {
				RRSets []models.RRSet `json:"rrsets"`
			}
			json.Unmarshal(body, &payload)
			patched = payload.RRSets
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	})
	defer pdnsSrv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)
	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	body := "name=www.example.com&type=A&content=10.0.0.9&ttl=3600&priority=0&disabled=false&original_content=9.9.9.9&original_priority=0"
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com/records/inline-update", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetPathValue("zone_id", "example.com")
	r = r.WithContext(ctx)
	h.InlineUpdateRecord(w, r)

	if w.Code != http.StatusConflict {
		t.Fatalf("single-record RRSet with stale original_content must return 409, got %d (%s)", w.Code, w.Body.String())
	}
	if len(patched) != 0 {
		t.Errorf("a refused singleton edit must not reach PowerDNS, got PATCH %+v", patched)
	}
}

// TestInlineUpdateRecord_DeduplicatesSiblingOnEdit pins the merge-to-duplicate
// collapse: editing a record so it becomes identical to a sibling of the same
// RRSet must send a single deduplicated record to PowerDNS — an RRSet carrying
// the same content twice is rejected with an opaque 422.
func TestInlineUpdateRecord_DeduplicatesSiblingOnEdit(t *testing.T) {
	t.Parallel()
	var patched []models.RRSet
	h, pdnsSrv := newTestHandlerWithPDNS(t, listAndCapturePDNS(t, &patched, []models.RRSet{
		{Name: "www.example.com.", Type: "A", TTL: 300, Records: []models.RecordInfo{
			{Content: "10.0.0.1", Disabled: false},
			{Content: "10.0.0.2", Disabled: false},
		}},
	}))
	defer pdnsSrv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)
	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	body := "name=www.example.com&type=A&content=10.0.0.2&ttl=3600&priority=0&disabled=false&original_content=10.0.0.1&original_priority=0"
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com/records/inline-update", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetPathValue("zone_id", "example.com")
	r = r.WithContext(ctx)
	h.InlineUpdateRecord(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d (%s)", w.Code, w.Body.String())
	}
	if len(patched) != 1 {
		t.Fatalf("expected 1 PATCH RRSet, got %d", len(patched))
	}
	if got := patched[0].Records; len(got) != 1 || got[0].Content != "10.0.0.2" {
		t.Errorf("expected a single deduplicated record 10.0.0.2, got %+v", got)
	}

	var resp struct {
		Success bool              `json:"success"`
		Updated models.RecordInfo `json:"updated"`
	}
	if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if !resp.Success {
		t.Fatal("expected success=true")
	}
	if got := resp.Updated.Content; got != "10.0.0.2" {
		t.Errorf("updated.content = %q, want %q", got, "10.0.0.2")
	}
}

// TestInlineUpdateRecord_DedupRePointsUpdatedIndex covers the collapse of the
// LAST record onto the FIRST: dedup keeps the first occurrence, so the saved
// record now sits at an earlier index than the one the edit replaced. The
// echoed "updated" record must be the survivor at its re-pointed index, not
// whatever record (or index-out-of-range panic) the stale position would hit
// on the shrunk slice.
func TestInlineUpdateRecord_DedupRePointsUpdatedIndex(t *testing.T) {
	t.Parallel()
	var patched []models.RRSet
	h, pdnsSrv := newTestHandlerWithPDNS(t, listAndCapturePDNS(t, &patched, []models.RRSet{
		{Name: "www.example.com.", Type: "A", TTL: 300, Records: []models.RecordInfo{
			{Content: "10.0.0.1", Disabled: false},
			{Content: "10.0.0.2", Disabled: false},
			{Content: "10.0.0.3", Disabled: false},
		}},
	}))
	defer pdnsSrv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)
	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	body := "name=www.example.com&type=A&content=10.0.0.1&ttl=3600&priority=0&disabled=false&original_content=10.0.0.3&original_priority=0"
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com/records/inline-update", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetPathValue("zone_id", "example.com")
	r = r.WithContext(ctx)
	h.InlineUpdateRecord(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d (%s)", w.Code, w.Body.String())
	}
	if len(patched) != 1 {
		t.Fatalf("expected 1 PATCH RRSet, got %d", len(patched))
	}
	got := patched[0].Records
	if len(got) != 2 || got[0].Content != "10.0.0.1" || got[1].Content != "10.0.0.2" {
		t.Errorf("expected exactly [10.0.0.1 10.0.0.2] (collapsed copy deduped away), got %+v", got)
	}

	var resp struct {
		Success bool              `json:"success"`
		Updated models.RecordInfo `json:"updated"`
	}
	if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if !resp.Success {
		t.Fatal("expected success=true")
	}
	if got := resp.Updated.Content; got != "10.0.0.1" {
		t.Errorf("updated.content = %q, want %q (re-pointed to the surviving first occurrence)", got, "10.0.0.1")
	}
}

func TestInlineUpdateRecord_PDNSErrorNotBlind500(t *testing.T) {
	t.Parallel()
	// The zone vanishes between page load and save: the PDNS fetch inside
	// The record edit flow fails with ErrNotFound and the inline endpoint
	// must answer 404, not a blanket 500.
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		w.Write([]byte(`{"error":"Not Found"}`)) // #nosec G104 -- test helper
	})
	defer pdnsSrv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)
	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	body := "name=www.example.com&type=A&content=10.0.0.2&ttl=3600&priority=0&disabled=false&original_content=10.0.0.1&original_priority=0"
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com/records/inline-update", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetPathValue("zone_id", "example.com")
	r = r.WithContext(ctx)
	h.InlineUpdateRecord(w, r)

	if w.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for missing zone, got %d", w.Code)
	}
	if !strings.Contains(w.Body.String(), "not found") {
		t.Errorf("expected a not-found message, got: %s", w.Body.String())
	}
}

func TestBulkDeleteRecords_PDNSErrorNotBlind500(t *testing.T) {
	t.Parallel()
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		w.Write([]byte(`{"error":"Not Found"}`)) // #nosec G104 -- test helper
	})
	defer pdnsSrv.Close()

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	body := "name=www.example.com&type=A&original_content=10.0.0.1&original_priority=0"
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com/records/bulk-delete", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetPathValue("zone_id", "example.com")
	r = r.WithContext(ctx)
	h.BulkDeleteRecords(w, r)

	if w.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for missing zone, got %d", w.Code)
	}
}

func TestInlineUpdateRecord_EmptyContent(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	body := "name=www.example.com&type=A&content=&ttl=3600"
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com/records/inline-update", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetPathValue("zone_id", "example.com")
	r = r.WithContext(ctx)
	h.InlineUpdateRecord(w, r)

	if w.Code != http.StatusBadRequest {
		t.Errorf("expected 400, got %d", w.Code)
	}
}

func TestInlineUpdateRecord_InvalidType(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	body := "name=www.example.com&type=INVALID&content=test&ttl=3600"
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com/records/inline-update", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetPathValue("zone_id", "example.com")
	r = r.WithContext(ctx)
	h.InlineUpdateRecord(w, r)

	if w.Code != http.StatusBadRequest {
		t.Errorf("expected 400, got %d", w.Code)
	}
}

// TestInlineUpdateRecord_PDNSUpdateError_Returns500 covers the PDNS error path:
// when PowerDNS rejects the PATCH (UpdateRecord), the AJAX handler must
// respond 500 with a generic message — the underlying error is logged
// server-side, never leaked to the client.
func TestInlineUpdateRecord_PDNSUpdateError_Returns500(t *testing.T) {
	t.Parallel()
	const leakMarker = "PDNS-INTERNAL-LEAK-MARKER"
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/zones/") {
			json.NewEncoder(w).Encode(struct {
				models.Zone
				RRSets []models.RRSet `json:"rrsets"`
			}{
				Zone:   models.Zone{ID: "example.com", Name: "example.com", Kind: "Native"},
				RRSets: []models.RRSet{{Name: "www.example.com.", Type: "A", TTL: 300, Records: []models.RecordInfo{{Content: "10.0.0.1", Disabled: false}}}},
			})
			return
		}
		if r.Method == http.MethodPatch {
			w.WriteHeader(http.StatusInternalServerError)
			// #nosec G104 — test handler writing to httptest.ResponseRecorder
			w.Write([]byte(`{"error":"` + leakMarker + `"}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	})
	defer pdnsSrv.Close()

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	body := "name=www.example.com&type=A&content=10.0.0.2&ttl=3600&priority=0&disabled=false&original_content=10.0.0.1&original_priority=0"
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com/records/inline-update", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetPathValue("zone_id", "example.com")
	r = r.WithContext(ctx)
	h.InlineUpdateRecord(w, r)

	if w.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500, got %d: %s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), "Failed to update record") {
		t.Errorf("expected generic error message in body, got: %s", w.Body.String())
	}
	if strings.Contains(w.Body.String(), leakMarker) {
		t.Errorf("PDNS internal error leaked to client: %s", w.Body.String())
	}
}

// TestInlineUpdateRecord_ListRecordsError_Returns500 covers the other PDNS-listing
// error path: when the record edit flow fails to fetch the zone from PowerDNS
// (ListRecords), the AJAX handler must respond 500 with a generic message and
// log the underlying error server-side.
func TestInlineUpdateRecord_ListRecordsError_Returns500(t *testing.T) {
	t.Parallel()
	const leakMarker = "PDNS-INTERNAL-LEAK-MARKER"
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusInternalServerError)
		// #nosec G104 — test handler writing to httptest.ResponseRecorder
		w.Write([]byte(`{"error":"` + leakMarker + `"}`))
	})
	defer pdnsSrv.Close()

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	body := "name=www.example.com&type=A&content=10.0.0.2&ttl=3600&priority=0&disabled=false&original_content=10.0.0.1&original_priority=0"
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com/records/inline-update", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetPathValue("zone_id", "example.com")
	r = r.WithContext(ctx)
	h.InlineUpdateRecord(w, r)

	if w.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500, got %d: %s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), "Failed to update record") {
		t.Errorf("expected generic error message in body, got: %s", w.Body.String())
	}
	if strings.Contains(w.Body.String(), leakMarker) {
		t.Errorf("PDNS internal error leaked to client: %s", w.Body.String())
	}
}

func TestInlineUpdateRecord_PreservesSiblingRecords(t *testing.T) {
	t.Parallel()
	var patchedRRSet []models.RRSet
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/zones/") {
			json.NewEncoder(w).Encode(struct {
				models.Zone
				RRSets []models.RRSet `json:"rrsets"`
			}{
				Zone: models.Zone{ID: "example.com", Name: "example.com", Kind: "Native"},
				RRSets: []models.RRSet{
					{
						Name: "example.com.",
						Type: "MX",
						TTL:  3600,
						Records: []models.RecordInfo{
							{Content: "10 mail1.example.com.", Priority: 0, Disabled: false},
							{Content: "20 mail2.example.com.", Priority: 0, Disabled: false},
						},
					},
				},
			})
			return
		}
		if r.Method == http.MethodPatch {
			body, _ := io.ReadAll(r.Body)
			var payload struct {
				RRSets []models.RRSet `json:"rrsets"`
			}
			json.Unmarshal(body, &payload)
			patchedRRSet = payload.RRSets
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	})
	defer pdnsSrv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	body := "name=example.com&type=MX&content=mail3.example.com&ttl=3600&priority=30&disabled=false&original_content=mail2.example.com.&original_priority=20"
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com/records/inline-update", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetPathValue("zone_id", "example.com")
	r = r.WithContext(ctx)
	h.InlineUpdateRecord(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	if len(patchedRRSet) != 1 {
		t.Fatalf("expected 1 patched RRSet, got %d", len(patchedRRSet))
	}

	records := patchedRRSet[0].Records
	if len(records) != 2 {
		t.Fatalf("expected 2 records preserved, got %d", len(records))
	}

	found1, found2 := false, false
	for _, rec := range records {
		if strings.Contains(rec.Content, "mail1.example.com") {
			found1 = true
		}
		if strings.Contains(rec.Content, "mail3.example.com") {
			found2 = true
		}
	}
	if !found1 {
		t.Errorf("original record mail1 not preserved in PATCH body")
	}
	if !found2 {
		t.Errorf("updated record mail3 not found in PATCH body")
	}
}

func TestUpdateRecord_PreservesSiblingRecords(t *testing.T) {
	t.Parallel()
	var patchedRRSet []models.RRSet
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/zones/") {
			json.NewEncoder(w).Encode(struct {
				models.Zone
				RRSets []models.RRSet `json:"rrsets"`
			}{
				Zone: models.Zone{ID: "example.com", Name: "example.com", Kind: "Native"},
				RRSets: []models.RRSet{
					{
						Name: "example.com.",
						Type: "MX",
						TTL:  3600,
						Records: []models.RecordInfo{
							{Content: "10 mx1.example.com.", Priority: 0, Disabled: false},
							{Content: "20 mx2.example.com.", Priority: 0, Disabled: false},
						},
					},
				},
			})
			return
		}
		if r.Method == http.MethodPatch {
			body, _ := io.ReadAll(r.Body)
			var payload struct {
				RRSets []models.RRSet `json:"rrsets"`
			}
			json.Unmarshal(body, &payload)
			patchedRRSet = payload.RRSets
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	})
	defer pdnsSrv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	body := "name=example.com&type=MX&content=mx3.example.com&ttl=3600&priority=30&original_content=mx2.example.com.&original_priority=20"
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com/records/update", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetPathValue("zone_id", "example.com")
	r = r.WithContext(ctx)
	h.UpdateRecord(w, r)

	if w.Code != http.StatusSeeOther {
		t.Fatalf("expected redirect 303, got %d: %s", w.Code, w.Body.String())
	}

	if len(patchedRRSet) != 1 {
		t.Fatalf("expected 1 patched RRSet, got %d", len(patchedRRSet))
	}

	records := patchedRRSet[0].Records
	if len(records) != 2 {
		t.Fatalf("expected 2 records preserved, got %d", len(records))
	}

	found1, found2 := false, false
	for _, rec := range records {
		if strings.Contains(rec.Content, "mx1.example.com") {
			found1 = true
		}
		if strings.Contains(rec.Content, "mx3.example.com") {
			found2 = true
		}
	}
	if !found1 {
		t.Errorf("original record mx1 not preserved in PATCH body")
	}
	if !found2 {
		t.Errorf("updated record mx3 not found in PATCH body")
	}
}

// TestInlineUpdateRecord_SingleRecordStaleContent_ReplacesNotAppends
// reproduces the "only one such record allowed" PDNS error: the zone view
// rendered a single-record RRSet (e.g. SOA) with content C1, but by the time
// the user saves, PowerDNS has changed the content (e.g. the SOA serial was
// bumped via SOA-EDIT). The stale original_content (C1) no longer matches the
// live record (C2), so the update must REPLACE the sole record rather than
// append a second one — PowerDNS rejects >1 record for single-record types
// like SOA and CNAME.
func TestInlineUpdateRecord_SingleRecordStaleContent_ReplacesNotAppends(t *testing.T) {
	t.Parallel()
	var patchedRRSet []models.RRSet
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/zones/") {
			json.NewEncoder(w).Encode(struct {
				models.Zone
				RRSets []models.RRSet `json:"rrsets"`
			}{
				Zone: models.Zone{ID: "x.io.", Name: "x.io.", Kind: "Native"},
				RRSets: []models.RRSet{
					{
						Name: "x.io.",
						Type: "SOA",
						TTL:  3600,
						Records: []models.RecordInfo{
							// Live content has serial …02 (bumped since page load).
							{Content: "ns1.x.io. hostmaster.x.io. 2024010102 3600 3600 604800 3600", Priority: 0, Disabled: false},
						},
					},
				},
			})
			return
		}
		if r.Method == http.MethodPatch {
			body, _ := io.ReadAll(r.Body)
			var payload struct {
				RRSets []models.RRSet `json:"rrsets"`
			}
			json.Unmarshal(body, &payload)
			patchedRRSet = payload.RRSets
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	})
	defer pdnsSrv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)
	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	// original_content has serial …01 (stale); live PDNS has …02.
	body := "name=x.io.&type=SOA" +
		"&content=ns1.x.io.+hostmaster.x.io.+2024010103+3600+3600+604800+3600" +
		"&ttl=3600&priority=0&disabled=false" +
		"&original_content=ns1.x.io.+hostmaster.x.io.+2024010101+3600+3600+604800+3600" +
		"&original_priority=0"
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/x.io./records/inline-update", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetPathValue("zone_id", "x.io.")
	r = r.WithContext(ctx)
	h.InlineUpdateRecord(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}
	if len(patchedRRSet) != 1 {
		t.Fatalf("expected 1 patched RRSet, got %d", len(patchedRRSet))
	}
	records := patchedRRSet[0].Records
	if len(records) != 1 {
		t.Fatalf("expected 1 record (replace), got %d (append would cause PDNS 422 'only one such record allowed')", len(records))
	}
	want := "ns1.x.io. hostmaster.x.io. 2024010103 3600 3600 604800 3600"
	if got := records[0].Content; got != want {
		t.Errorf("content = %q, want %q", got, want)
	}
}

// TestUpdateRecord_SingleRecordStaleContent_ReplacesNotAppends is the HTML
// form counterpart of the inline-update test above, exercising the same fix
// through the UpdateRecord handler (POST redirect path).
func TestUpdateRecord_SingleRecordStaleContent_ReplacesNotAppends(t *testing.T) {
	t.Parallel()
	var patchedRRSet []models.RRSet
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/zones/") {
			json.NewEncoder(w).Encode(struct {
				models.Zone
				RRSets []models.RRSet `json:"rrsets"`
			}{
				Zone: models.Zone{ID: "x.io.", Name: "x.io.", Kind: "Native"},
				RRSets: []models.RRSet{
					{
						Name: "x.io.",
						Type: "SOA",
						TTL:  3600,
						Records: []models.RecordInfo{
							{Content: "ns1.x.io. hostmaster.x.io. 2024010102 3600 3600 604800 3600", Priority: 0, Disabled: false},
						},
					},
				},
			})
			return
		}
		if r.Method == http.MethodPatch {
			body, _ := io.ReadAll(r.Body)
			var payload struct {
				RRSets []models.RRSet `json:"rrsets"`
			}
			json.Unmarshal(body, &payload)
			patchedRRSet = payload.RRSets
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	})
	defer pdnsSrv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)
	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	body := "name=x.io.&type=SOA" +
		"&content=ns1.x.io.+hostmaster.x.io.+2024010103+3600+3600+604800+3600" +
		"&ttl=3600&priority=0&disabled=false" +
		"&original_content=ns1.x.io.+hostmaster.x.io.+2024010101+3600+3600+604800+3600" +
		"&original_priority=0"
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/x.io./records/update", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetPathValue("zone_id", "x.io.")
	r = r.WithContext(ctx)
	h.UpdateRecord(w, r)

	if w.Code != http.StatusSeeOther {
		t.Fatalf("expected redirect 303, got %d: %s", w.Code, w.Body.String())
	}
	if len(patchedRRSet) != 1 {
		t.Fatalf("expected 1 patched RRSet, got %d", len(patchedRRSet))
	}
	records := patchedRRSet[0].Records
	if len(records) != 1 {
		t.Fatalf("expected 1 record (replace), got %d", len(records))
	}
	if got, want := records[0].Content, "ns1.x.io. hostmaster.x.io. 2024010103 3600 3600 604800 3600"; got != want {
		t.Errorf("content = %q, want %q", got, want)
	}
}

func TestBatchCreateRecords_Success(t *testing.T) {
	t.Parallel()
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/zones/") {
			json.NewEncoder(w).Encode(struct {
				models.Zone
				RRSets []models.RRSet `json:"rrsets"`
			}{
				Zone:   models.Zone{ID: "example.com", Name: "example.com", Kind: "Native"},
				RRSets: []models.RRSet{},
			})
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	defer pdnsSrv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	body := "name=www&type=A&content=10.0.0.1&name=mail&type=A&content=10.0.0.2"
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com/records/batch-create", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetPathValue("zone_id", "example.com")
	r = r.WithContext(ctx)
	h.BatchCreateRecords(w, r)

	if w.Code != http.StatusSeeOther {
		t.Errorf("expected 303 redirect, got %d", w.Code)
	}

	var count int
	h.DB.QueryRow("SELECT COUNT(*) FROM activity_logs WHERE action='create_record'").Scan(&count)
	if count != 1 {
		t.Errorf("expected a single batch summary activity log, got %d", count)
	}

	var details string
	h.DB.QueryRow("SELECT details FROM activity_logs WHERE action='create_record' LIMIT 1").Scan(&details)
	if !strings.Contains(details, "Created 2 records across 2 record sets (batch of 2 rows)") {
		t.Errorf("expected the summary details to count records, record sets and rows, got %q", details)
	}

	// The summary entry carries the bounded post-merge image in new_value;
	// both submitted RRSets are brand-new, so the before-image is empty.
	var oldValue, newValue string
	h.DB.QueryRow("SELECT old_value, new_value FROM activity_logs WHERE action='create_record' LIMIT 1").Scan(&oldValue, &newValue)
	if oldValue != "" {
		t.Errorf("expected an empty old_value for a batch of brand-new RRSets, got %q", oldValue)
	}
	if !strings.Contains(newValue, "10.0.0.1") || !strings.Contains(newValue, "10.0.0.2") {
		t.Errorf("expected new_value to carry the post-merge image of both submitted RRSets, got %q", newValue)
	}
}

// TestBatchCreateRecords_RejectsInvalidTTLOrPriority pins the batch validation: the
// batch path used to silently substitute an invalid TTL (→3600) or priority
// (→0), contradicting the single-record CreateRecord which rejects them.
// It must now reject with a 400, and no record must reach PowerDNS.
func TestBatchCreateRecords_RejectsInvalidTTLOrPriority(t *testing.T) {
	t.Parallel()
	h, pdnsSrv := newTestHandlerWithPDNS(t, pdnsEmptyHandler())
	defer pdnsSrv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)
	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	cases := []struct {
		name string
		body string
	}{
		{"non-numeric ttl", "name=www&type=A&content=1.2.3.4&ttl=abc"},
		{"zero ttl", "name=www&type=A&content=1.2.3.4&ttl=0"},
		{"negative ttl", "name=www&type=A&content=1.2.3.4&ttl=-5"},
		{"non-numeric priority", "name=www&type=A&content=1.2.3.4&ttl=300&priority=abc"},
		{"negative priority", "name=www&type=A&content=1.2.3.4&ttl=300&priority=-1"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			r := httptest.NewRequest(http.MethodPost, "/zones/example.com/records/batch-create", strings.NewReader(tc.body))
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			r.SetPathValue("zone_id", "example.com")
			r = r.WithContext(ctx)
			h.BatchCreateRecords(w, r)
			if w.Code != http.StatusBadRequest {
				t.Errorf("expected 400, got %d", w.Code)
			}
		})
	}

	var n int
	h.DB.QueryRow("SELECT COUNT(*) FROM activity_logs WHERE action='create_record'").Scan(&n)
	if n != 0 {
		t.Errorf("expected 0 create_record logs for rejected inputs, got %d", n)
	}
}

// TestBatchCreateRecords_AcceptsZeroPriorityMX confirms that priority=0 (a
// valid MX priority) is no longer treated as "not provided" by a > 0 guard —
// the empty-string presence check accepts it.
func TestBatchCreateRecords_AcceptsZeroPriorityMX(t *testing.T) {
	t.Parallel()
	type patchBody struct {
		RRSets []models.RRSet `json:"rrsets"`
	}
	var body patchBody
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/zones/") {
			json.NewEncoder(w).Encode(struct {
				models.Zone
				RRSets []models.RRSet `json:"rrsets"`
			}{Zone: models.Zone{ID: "example.com", Name: "example.com", Kind: "Native"}})
			return
		}
		if r.Method == "PATCH" {
			json.NewDecoder(r.Body).Decode(&body)
		}
		w.WriteHeader(http.StatusNoContent)
	})
	defer pdnsSrv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)
	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	formBody := "name=mail&type=MX&content=mail.example.com.&priority=0&ttl=600"
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com/records/batch-create", strings.NewReader(formBody))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetPathValue("zone_id", "example.com")
	r = r.WithContext(ctx)
	h.BatchCreateRecords(w, r)

	if w.Code != http.StatusSeeOther {
		t.Fatalf("expected 303 for priority=0 MX, got %d: %s", w.Code, w.Body.String())
	}
	if len(body.RRSets) != 1 || len(body.RRSets[0].Records) != 1 {
		t.Fatalf("expected 1 rrset/record, got %+v", body)
	}
	if got := body.RRSets[0].Records[0].Content; got != "0 mail.example.com." {
		t.Errorf("expected content '0 mail.example.com.' (priority 0 embedded), got %q", got)
	}
}

func TestBatchCreateRecords_MX(t *testing.T) {
	t.Parallel()
	type patchBody struct {
		RRSets []models.RRSet `json:"rrsets"`
	}
	var body patchBody

	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/zones/") {
			json.NewEncoder(w).Encode(struct {
				models.Zone
				RRSets []models.RRSet `json:"rrsets"`
			}{
				Zone:   models.Zone{ID: "example.com", Name: "example.com", Kind: "Native"},
				RRSets: []models.RRSet{},
			})
			return
		}
		if r.Method == "PATCH" {
			json.NewDecoder(r.Body).Decode(&body)
		}
		w.WriteHeader(http.StatusNoContent)
	})
	defer pdnsSrv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	formBody := "name=mail&type=MX&content=mail.example.com.&priority=10&ttl=600"
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com/records/batch-create", strings.NewReader(formBody))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetPathValue("zone_id", "example.com")
	r = r.WithContext(ctx)
	h.BatchCreateRecords(w, r)

	if w.Code != http.StatusSeeOther {
		t.Errorf("expected 303 redirect, got %d: %s", w.Code, w.Body.String())
	}

	if len(body.RRSets) != 1 {
		t.Fatalf("expected 1 rrset, got %d", len(body.RRSets))
	}
	rs := body.RRSets[0]
	if rs.Name != "mail.example.com." || rs.Type != "MX" {
		t.Errorf("unexpected rrset: name=%s type=%s", rs.Name, rs.Type)
	}
	if rs.TTL != 600 {
		t.Errorf("expected TTL 600, got %d", rs.TTL)
	}
	if len(rs.Records) != 1 {
		t.Fatalf("expected 1 record, got %d", len(rs.Records))
	}
	if rs.Records[0].Content != "10 mail.example.com." {
		t.Errorf("expected content '10 mail.example.com.', got %q", rs.Records[0].Content)
	}
	if rs.Records[0].Priority != 0 {
		t.Errorf("expected priority 0 (omitted), got %d", rs.Records[0].Priority)
	}
}

func TestBatchCreateRecords_SRV(t *testing.T) {
	t.Parallel()
	type patchBody struct {
		RRSets []models.RRSet `json:"rrsets"`
	}
	var body patchBody

	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/zones/") {
			json.NewEncoder(w).Encode(struct {
				models.Zone
				RRSets []models.RRSet `json:"rrsets"`
			}{
				Zone:   models.Zone{ID: "example.com", Name: "example.com", Kind: "Native"},
				RRSets: []models.RRSet{},
			})
			return
		}
		if r.Method == "PATCH" {
			json.NewDecoder(r.Body).Decode(&body)
		}
		w.WriteHeader(http.StatusNoContent)
	})
	defer pdnsSrv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	formBody := "name=_sip._tcp&type=SRV&content=5 5060 sip.example.com.&priority=10&ttl=3600"
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com/records/batch-create", strings.NewReader(formBody))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetPathValue("zone_id", "example.com")
	r = r.WithContext(ctx)
	h.BatchCreateRecords(w, r)

	if w.Code != http.StatusSeeOther {
		t.Errorf("expected 303 redirect, got %d: %s", w.Code, w.Body.String())
	}

	if len(body.RRSets) != 1 {
		t.Fatalf("expected 1 rrset, got %d (%+v)", len(body.RRSets), body)
	}
	rs := body.RRSets[0]
	if rs.Type != "SRV" {
		t.Errorf("expected SRV, got %s", rs.Type)
	}
	if len(rs.Records) != 1 {
		t.Fatalf("expected 1 record, got %d", len(rs.Records))
	}
	if rs.Records[0].Content != "10 5 5060 sip.example.com." {
		t.Errorf("expected content '10 5 5060 sip.example.com.', got %q", rs.Records[0].Content)
	}
	if rs.Records[0].Priority != 0 {
		t.Errorf("expected priority 0 (omitted), got %d", rs.Records[0].Priority)
	}
}

func TestCreateRecord_MergesWithExistingRRSet(t *testing.T) {
	t.Parallel()
	var patchedRRSet []models.RRSet
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/zones/") {
			json.NewEncoder(w).Encode(struct {
				models.Zone
				RRSets []models.RRSet `json:"rrsets"`
			}{
				Zone: models.Zone{ID: "example.com", Name: "example.com", Kind: "Native"},
				RRSets: []models.RRSet{
					{
						Name: "example.com.",
						Type: "MX",
						TTL:  300,
						Records: []models.RecordInfo{
							{Content: "10 smtp.example.com.", Priority: 0, Disabled: false},
						},
					},
				},
			})
			return
		}
		if r.Method == http.MethodPatch {
			body, _ := io.ReadAll(r.Body)
			var payload struct {
				RRSets []models.RRSet `json:"rrsets"`
			}
			json.Unmarshal(body, &payload)
			patchedRRSet = payload.RRSets
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	})
	defer pdnsSrv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	body := "name=example.com&type=MX&content=smtp.example.com.&ttl=300&priority=50"
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com/records/create", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetPathValue("zone_id", "example.com")
	r = r.WithContext(ctx)
	h.CreateRecord(w, r)

	if w.Code != http.StatusSeeOther {
		t.Fatalf("expected 303, got %d: %s", w.Code, w.Body.String())
	}

	if len(patchedRRSet) != 1 {
		t.Fatalf("expected 1 patched RRSet, got %d", len(patchedRRSet))
	}

	records := patchedRRSet[0].Records
	if len(records) != 2 {
		t.Fatalf("expected 2 records (original + new), got %d", len(records))
	}

	found10, found50 := false, false
	for _, rec := range records {
		if strings.Contains(rec.Content, "10 smtp.example.com") {
			found10 = true
		}
		if strings.Contains(rec.Content, "50 smtp.example.com") {
			found50 = true
		}
	}
	if !found10 {
		t.Error("original MX 10 record not preserved")
	}
	if !found50 {
		t.Error("new MX 50 record not found in PATCH body")
	}
}

// TestCreateRecord_DuplicateContentDeduped pins the create-path dedup: a new
// record whose wire content matches an existing sibling of the RRSet must be
// collapsed (batch-path parity) instead of producing a duplicate-record PATCH
// that PowerDNS rejects with an opaque 422. Both an exact re-add and a
// normalisation collision (trailing dot) are covered.
func TestCreateRecord_DuplicateContentDeduped(t *testing.T) {
	t.Parallel()
	var patched []models.RRSet
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/zones/") {
			json.NewEncoder(w).Encode(struct {
				models.Zone
				RRSets []models.RRSet `json:"rrsets"`
			}{
				Zone: models.Zone{ID: "example.com", Name: "example.com", Kind: "Native"},
				RRSets: []models.RRSet{{
					Name: "www.example.com.", Type: "CNAME", TTL: 300,
					Records: []models.RecordInfo{{Content: "target.example.com."}},
				}},
			})
			return
		}
		if r.Method == http.MethodPatch {
			body, _ := io.ReadAll(r.Body)
			var payload struct {
				RRSets []models.RRSet `json:"rrsets"`
			}
			json.Unmarshal(body, &payload)
			patched = payload.RRSets
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	})
	defer pdnsSrv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)
	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	// Same target, typed WITHOUT the trailing dot: normalisation makes it
	// identical wire content to the existing record.
	body := "name=www&type=CNAME&content=target.example.com&ttl=300&priority=0"
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com/records/create", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetPathValue("zone_id", "example.com")
	r = r.WithContext(ctx)
	h.CreateRecord(w, r)

	if w.Code != http.StatusSeeOther {
		t.Fatalf("expected 303, got %d: %s", w.Code, w.Body.String())
	}
	if len(patched) != 1 {
		t.Fatalf("expected 1 patched RRSet, got %d", len(patched))
	}
	if len(patched[0].Records) != 1 {
		t.Fatalf("duplicate wire content must be deduplicated, got %d records: %+v", len(patched[0].Records), patched[0].Records)
	}
	if patched[0].Records[0].Content != "target.example.com." {
		t.Errorf("the normalized existing content must survive, got %q", patched[0].Records[0].Content)
	}
}

// TestCreateRecord_LowercaseTypeMergesWithExistingRRSet guards the type
// canonicalisation on the form path: validation is case-insensitive but the
// RRSet merge is not, so a lowercase "mx" used to miss the existing MX RRSet
// and the PATCH carried a one-record REPLACE that wiped the sibling record.
func TestCreateRecord_LowercaseTypeMergesWithExistingRRSet(t *testing.T) {
	t.Parallel()
	var patchedRRSet []models.RRSet
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/zones/") {
			json.NewEncoder(w).Encode(struct {
				models.Zone
				RRSets []models.RRSet `json:"rrsets"`
			}{
				Zone: models.Zone{ID: "example.com", Name: "example.com", Kind: "Native"},
				RRSets: []models.RRSet{
					{
						Name: "example.com.",
						Type: "MX",
						TTL:  300,
						Records: []models.RecordInfo{
							{Content: "10 smtp.example.com.", Priority: 0, Disabled: false},
						},
					},
				},
			})
			return
		}
		if r.Method == http.MethodPatch {
			body, _ := io.ReadAll(r.Body)
			var payload struct {
				RRSets []models.RRSet `json:"rrsets"`
			}
			json.Unmarshal(body, &payload)
			patchedRRSet = payload.RRSets
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	})
	defer pdnsSrv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	body := "name=example.com&type=mx&content=smtp.example.com.&ttl=300&priority=50"
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com/records/create", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetPathValue("zone_id", "example.com")
	r = r.WithContext(ctx)
	h.CreateRecord(w, r)

	if w.Code != http.StatusSeeOther {
		t.Fatalf("expected 303, got %d: %s", w.Code, w.Body.String())
	}

	if len(patchedRRSet) != 1 {
		t.Fatalf("expected 1 patched RRSet, got %d", len(patchedRRSet))
	}
	if patchedRRSet[0].Type != "MX" {
		t.Errorf("RRSet type must be canonicalised to %q, got %q", "MX", patchedRRSet[0].Type)
	}
	if len(patchedRRSet[0].Records) != 2 {
		t.Fatalf("lowercase type must merge into the existing MX RRSet and preserve siblings, got %d records", len(patchedRRSet[0].Records))
	}
}

func TestBatchCreateRecords_MergesWithExistingRRSet(t *testing.T) {
	t.Parallel()
	var patchedRRSet []models.RRSet
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/zones/") {
			json.NewEncoder(w).Encode(struct {
				models.Zone
				RRSets []models.RRSet `json:"rrsets"`
			}{
				Zone: models.Zone{ID: "example.com", Name: "example.com", Kind: "Native"},
				RRSets: []models.RRSet{
					{
						Name: "example.com.",
						Type: "MX",
						TTL:  300,
						Records: []models.RecordInfo{
							{Content: "10 smtp.example.com.", Priority: 0, Disabled: false},
						},
					},
				},
			})
			return
		}
		if r.Method == http.MethodPatch {
			body, _ := io.ReadAll(r.Body)
			var payload struct {
				RRSets []models.RRSet `json:"rrsets"`
			}
			json.Unmarshal(body, &payload)
			patchedRRSet = payload.RRSets
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	})
	defer pdnsSrv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	body := "name=example.com&type=MX&content=smtp.example.com.&priority=50&ttl=300"
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com/records/batch-create", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetPathValue("zone_id", "example.com")
	r = r.WithContext(ctx)
	h.BatchCreateRecords(w, r)

	if w.Code != http.StatusSeeOther {
		t.Fatalf("expected 303, got %d: %s", w.Code, w.Body.String())
	}

	if len(patchedRRSet) != 1 {
		t.Fatalf("expected 1 patched RRSet, got %d", len(patchedRRSet))
	}

	records := patchedRRSet[0].Records
	if len(records) != 2 {
		t.Fatalf("expected 2 records (original + new), got %d", len(records))
	}

	found10, found50 := false, false
	for _, rec := range records {
		if strings.Contains(rec.Content, "10 smtp.example.com") {
			found10 = true
		}
		if strings.Contains(rec.Content, "50 smtp.example.com") {
			found50 = true
		}
	}
	if !found10 {
		t.Error("original MX 10 record not preserved")
	}
	if !found50 {
		t.Error("new MX 50 record not found in PATCH body")
	}
}

// TestBatchCreateRecords_AuditSnapshotsBeforeAfter pins the batch audit
// enrichment: the single summary entry carries a bounded before-image of the
// RRSets the batch touches (old_value) and the post-merge image of the
// written RRSets (new_value); an RRSet the batch does not touch must leak
// into neither.
func TestBatchCreateRecords_AuditSnapshotsBeforeAfter(t *testing.T) {
	t.Parallel()
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/zones/") {
			json.NewEncoder(w).Encode(struct {
				models.Zone
				RRSets []models.RRSet `json:"rrsets"`
			}{
				Zone: models.Zone{ID: "example.com", Name: "example.com", Kind: "Native"},
				RRSets: []models.RRSet{
					{
						Name:    "www.example.com.",
						Type:    "A",
						TTL:     300,
						Records: []models.RecordInfo{{Content: "1.2.3.4", Disabled: false}},
					},
					{
						Name:    "untouched.example.com.",
						Type:    "A",
						TTL:     300,
						Records: []models.RecordInfo{{Content: "9.9.9.9", Disabled: false}},
					},
				},
			})
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	defer pdnsSrv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	body := "name=www&type=A&content=5.6.7.8&ttl=300"
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com/records/batch-create", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetPathValue("zone_id", "example.com")
	r = r.WithContext(ctx)
	h.BatchCreateRecords(w, r)

	if w.Code != http.StatusSeeOther {
		t.Fatalf("expected 303, got %d: %s", w.Code, w.Body.String())
	}

	var details, oldValue, newValue string
	h.DB.QueryRow("SELECT details, old_value, new_value FROM activity_logs WHERE action='create_record' LIMIT 1").Scan(&details, &oldValue, &newValue)

	if !strings.Contains(oldValue, "1.2.3.4") {
		t.Errorf("old_value must snapshot the pre-existing www/A record, got %q", oldValue)
	}
	if strings.Contains(oldValue, "9.9.9.9") || strings.Contains(oldValue, "untouched") {
		t.Errorf("old_value must not leak the untouched RRSet, got %q", oldValue)
	}
	if !strings.Contains(newValue, "5.6.7.8") || !strings.Contains(newValue, "1.2.3.4") {
		t.Errorf("new_value must carry the merged www/A image (existing + submitted), got %q", newValue)
	}
	if strings.Contains(newValue, "9.9.9.9") || strings.Contains(newValue, "untouched") {
		t.Errorf("new_value must not leak the untouched RRSet, got %q", newValue)
	}
	if !strings.Contains(details, "Created 2 records across 1 record sets (batch of 1 rows)") {
		t.Errorf("details must keep the batch summary line, got %q", details)
	}
}

// TestBatchCreateRecords_DedupIdenticalRows is a dedup regression test:
// duplicate batch rows (same name/type/content) must collapse to a single
// record in the RRSet sent to PowerDNS, which otherwise rejects duplicates.
func TestBatchCreateRecords_DedupIdenticalRows(t *testing.T) {
	t.Parallel()
	var patchedRRSet []models.RRSet
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/zones/") {
			json.NewEncoder(w).Encode(struct {
				models.Zone
				RRSets []models.RRSet `json:"rrsets"`
			}{
				Zone:   models.Zone{ID: "example.com", Name: "example.com", Kind: "Native"},
				RRSets: []models.RRSet{},
			})
			return
		}
		if r.Method == http.MethodPatch {
			body, _ := io.ReadAll(r.Body)
			var payload struct {
				RRSets []models.RRSet `json:"rrsets"`
			}
			json.Unmarshal(body, &payload)
			patchedRRSet = payload.RRSets
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	})
	defer pdnsSrv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)
	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	// Two identical A rows for www + a distinct A row for mail.
	body := "name=www&type=A&content=192.0.2.1&name=www&type=A&content=192.0.2.1&name=mail&type=A&content=192.0.2.2"
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com/records/batch-create", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetPathValue("zone_id", "example.com")
	r = r.WithContext(ctx)
	h.BatchCreateRecords(w, r)

	if w.Code != http.StatusSeeOther {
		t.Fatalf("expected 303, got %d: %s", w.Code, w.Body.String())
	}
	if len(patchedRRSet) != 2 {
		t.Fatalf("expected 2 patched RRSets (www, mail), got %d: %+v", len(patchedRRSet), patchedRRSet)
	}
	for _, rr := range patchedRRSet {
		if rr.Name == "www.example.com." {
			if len(rr.Records) != 1 {
				t.Errorf("expected www RRSet deduped to 1 record, got %d: %+v", len(rr.Records), rr.Records)
			}
			if len(rr.Records) == 1 && rr.Records[0].Content != "192.0.2.1" {
				t.Errorf("unexpected www content: %s", rr.Records[0].Content)
			}
		}
	}
}

// TestBatchCreateRecords_DedupNormalizesBeforeCompare verifies that dedup runs
// after content normalization: two CNAME rows whose targets differ only by a
// trailing dot collapse to one record.
func TestBatchCreateRecords_DedupNormalizesBeforeCompare(t *testing.T) {
	t.Parallel()
	var patchedRRSet []models.RRSet
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/zones/") {
			json.NewEncoder(w).Encode(struct {
				models.Zone
				RRSets []models.RRSet `json:"rrsets"`
			}{
				Zone:   models.Zone{ID: "example.com", Name: "example.com", Kind: "Native"},
				RRSets: []models.RRSet{},
			})
			return
		}
		if r.Method == http.MethodPatch {
			body, _ := io.ReadAll(r.Body)
			var payload struct {
				RRSets []models.RRSet `json:"rrsets"`
			}
			json.Unmarshal(body, &payload)
			patchedRRSet = payload.RRSets
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	})
	defer pdnsSrv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)
	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	// Same CNAME target, one with and one without a trailing dot — both
	// normalize to "target.example.com." and must collapse.
	body := "name=alias&type=CNAME&content=target.example.com&name=alias&type=CNAME&content=target.example.com."
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com/records/batch-create", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetPathValue("zone_id", "example.com")
	r = r.WithContext(ctx)
	h.BatchCreateRecords(w, r)

	if w.Code != http.StatusSeeOther {
		t.Fatalf("expected 303, got %d: %s", w.Code, w.Body.String())
	}
	if len(patchedRRSet) != 1 {
		t.Fatalf("expected 1 patched RRSet, got %d: %+v", len(patchedRRSet), patchedRRSet)
	}
	rr := patchedRRSet[0]
	if len(rr.Records) != 1 {
		t.Errorf("expected CNAME RRSet deduped to 1 record, got %d: %+v", len(rr.Records), rr.Records)
	}
}

// TestDedupRecordsByContent is a focused unit test for the dedup helper.
func TestDedupRecordsByContent(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		in   []models.RecordInfo
		want int
	}{
		{"empty", nil, 0},
		{"single", []models.RecordInfo{{Content: "a"}}, 1},
		{"two_distinct", []models.RecordInfo{{Content: "a"}, {Content: "b"}}, 2},
		{"two_identical", []models.RecordInfo{{Content: "a"}, {Content: "a"}}, 1},
		{"mixed", []models.RecordInfo{{Content: "a"}, {Content: "b"}, {Content: "a"}, {Content: "c"}, {Content: "b"}}, 3},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := dedupRecordsByContent(tc.in)
			if len(got) != tc.want {
				t.Errorf("got %d records (%+v), want %d", len(got), got, tc.want)
			}
		})
	}
}

func TestBatchCreateRecords_PDNSError_NoLogs(t *testing.T) {
	t.Parallel()
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	})
	defer pdnsSrv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	body := "name=www&type=A&content=10.0.0.1"
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com/records/batch-create", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetPathValue("zone_id", "example.com")
	r = r.WithContext(ctx)
	h.BatchCreateRecords(w, r)

	if w.Code != http.StatusInternalServerError {
		t.Errorf("expected 500, got %d", w.Code)
	}

	var count int
	h.DB.QueryRow("SELECT COUNT(*) FROM activity_logs WHERE action='create_record'").Scan(&count)
	if count != 0 {
		t.Errorf("expected 0 activity logs on PDNS error, got %d", count)
	}
}

func TestBatchCreateRecords_LuaUpdatesDisabled(t *testing.T) {
	t.Parallel()
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/zones/") {
			w.Header().Set("Content-Type", "application/json")
			w.Write([]byte(`{"rrsets":[]}`))
			return
		}
		if r.Method == http.MethodPatch && strings.Contains(r.URL.Path, "/zones/") {
			w.WriteHeader(http.StatusInternalServerError)
			w.Write([]byte(`{"error":"Undefined but needed argument: 'enable-lua-record-updates'"}`))
			return
		}
		w.WriteHeader(http.StatusOK)
	})
	defer pdnsSrv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	body := "name=localhosr&type=A&content=127.0.0.1"
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com/records/batch-create", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetPathValue("zone_id", "example.com")
	r = r.WithContext(ctx)
	h.BatchCreateRecords(w, r)

	if w.Code != http.StatusBadRequest {
		t.Errorf("expected 400 for LUA update disabled, got %d", w.Code)
	}
	if !strings.Contains(w.Body.String(), "enable-lua-record-updates") {
		t.Errorf("expected user-facing message with enable-lua-record-updates, got %s", w.Body.String())
	}
}

func TestBatchCreateRecords_EmptyRecords(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com/records/batch-create", strings.NewReader(""))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetPathValue("zone_id", "example.com")
	r = r.WithContext(ctx)
	h.BatchCreateRecords(w, r)

	if w.Code != http.StatusBadRequest {
		t.Errorf("expected 400, got %d", w.Code)
	}
	if !strings.Contains(w.Body.String(), "At least one record is required") {
		t.Error("expected error message")
	}
}

func TestBatchCreateRecords_MismatchedArrays(t *testing.T) {
	t.Parallel()
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/zones/") {
			json.NewEncoder(w).Encode(struct {
				models.Zone
				RRSets []models.RRSet `json:"rrsets"`
			}{
				Zone:   models.Zone{ID: "example.com", Name: "example.com", Kind: "Native"},
				RRSets: []models.RRSet{},
			})
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	defer pdnsSrv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)
	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	// Two "name" values but a single "type"/"content": the parallel arrays are
	// unbalanced. This used to index types[1]/contents[1] out of range and panic.
	body := "name=www&name=mail&type=A&content=10.0.0.1"
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com/records/batch-create", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetPathValue("zone_id", "example.com")
	r = r.WithContext(ctx)
	h.BatchCreateRecords(w, r)

	if w.Code != http.StatusSeeOther {
		t.Fatalf("expected 303 redirect, got %d (%s)", w.Code, w.Body.String())
	}
	// Only the first index is complete, so exactly one record is created.
	var count int
	h.DB.QueryRow("SELECT COUNT(*) FROM activity_logs WHERE action='create_record'").Scan(&count)
	if count != 1 {
		t.Errorf("expected 1 activity log, got %d", count)
	}
}

func TestPrepareRecordContent(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name          string
		recordType    string
		content       string
		priority      int
		wantContent   string
		wantRecordPri int
	}{
		// MX: priority embedding, no existing prefix (form: 1 token)
		{"MX_new", "MX", "mail.example.com.", 10, "10 mail.example.com.", 0},
		// MX: matching embedded priority re-embedded cleanly (2 tokens)
		{"MX_update", "MX", "10 mail.example.com.", 10, "10 mail.example.com.", 0},
		// MX: priority=0
		{"MX_zero", "MX", "mail.example.com.", 0, "0 mail.example.com.", 0},
		// SRV: new form record (3 tokens: weight port target) — do NOT strip weight
		{"SRV_new", "SRV", "5 5060 sip.example.com.", 10, "10 5 5060 sip.example.com.", 0},
		// SRV: matching embedded priority re-embedded cleanly (4 tokens)
		{"SRV_update", "SRV", "10 5 5060 sip.example.com.", 10, "10 5 5060 sip.example.com.", 0},
		// Non-MX/SRV: pass through unchanged
		{"A", "A", "192.0.2.1", 0, "192.0.2.1", 0},
		{"CNAME", "CNAME", "target.example.com.", 0, "target.example.com.", 0},
		// TXT: already quoted — pass through unchanged
		{"TXT_quoted", "TXT", "\"v=spf1 -all\"", 0, "\"v=spf1 -all\"", 0},
		// TXT: unquoted — add surrounding quotes
		{"TXT_unquoted", "TXT", "v=spf1 -all", 0, "\"v=spf1 -all\"", 0},
		// SPF: unquoted — add surrounding quotes
		{"SPF_unquoted", "SPF", "v=spf1 -all", 0, "\"v=spf1 -all\"", 0},
		// SPF: already quoted — pass through
		{"SPF_quoted", "SPF", "\"v=spf1 -all\"", 0, "\"v=spf1 -all\"", 0},
		// TXT: empty — no quoting
		{"TXT_empty", "TXT", "", 0, "", 0},
		{"NS", "NS", "ns1.example.com.", 0, "ns1.example.com.", 0},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gotContent, gotPrio, _ := prepareRecordContent(tt.recordType, tt.content, tt.priority)
			if gotContent != tt.wantContent {
				t.Errorf("content = %q, want %q", gotContent, tt.wantContent)
			}
			if gotPrio != tt.wantRecordPri {
				t.Errorf("recordInfo priority = %d, want %d", gotPrio, tt.wantRecordPri)
			}
		})
	}
}

func TestNormalizeRecordName(t *testing.T) {
	t.Parallel()
	zone := "example.com."
	tests := []struct {
		name, zoneName, want string
	}{
		{"www", zone, "www.example.com."},
		{"@", zone, "example.com."},
		{"", zone, "example.com."},
		{"example.com.", zone, "example.com."},
		{"example.com", zone, "example.com."},
		{"EXAMPLE.COM.", zone, "example.com."},
		{"www.example.com.", zone, "www.example.com."},
		{"www.example.com", zone, "www.example.com."},
		{"mail.example.com.", zone, "mail.example.com."},
		{"other.com.", zone, "other.com."},
		{"other.com", zone, "other.com.example.com."},
		{"localhost", zone, "localhost.example.com."},
		{"WWW.Example.com", zone, "www.example.com."},
		{"WWW", zone, "www.example.com."},
		{"Example.Com", "EXAMPLE.COM.", "example.com."},
	}

	for _, tc := range tests {
		result := normalizeRecordName(tc.name, tc.zoneName)
		if result != tc.want {
			t.Errorf("normalizeRecordName(%q, %q) = %q, want %q", tc.name, tc.zoneName, result, tc.want)
		}
	}
}

func TestBuildCommentPatch(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name      string
		text      string
		clear     bool
		wantNil   bool
		wantClear bool
		wantCount int
	}{
		{"empty_text_no_clear", "", false, true, false, 0},
		{"whitespace_only_no_clear", "   \n   \n", false, true, false, 0},
		{"single_line_no_clear", "managed by ops", false, false, false, 1},
		{"multi_line_no_clear", "first\nsecond\nthird", false, false, false, 3},
		{"trims_whitespace", "  hello  \n  world  ", false, false, false, 2},
		{"skips_blank_lines", "first\n\n   \nsecond\n", false, false, false, 2},
		{"clear_with_empty_text", "", true, false, true, 0},
		{"clear_with_text", "ignored", true, false, true, 0},
		{"clear_overrides_text", "should be cleared\nbecause explicit", true, false, true, 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := buildCommentPatch(tc.text, tc.clear)
			if tc.wantNil {
				if got != nil {
					t.Fatalf("expected nil patch, got %+v", got)
				}
				return
			}
			if got == nil {
				t.Fatalf("expected non-nil patch, got nil")
			}
			if got.Clear != tc.wantClear {
				t.Errorf("Clear = %v, want %v", got.Clear, tc.wantClear)
			}
			if len(got.Items) != tc.wantCount {
				t.Errorf("len(Items) = %d, want %d (items=%+v)", len(got.Items), tc.wantCount, got.Items)
			}
		})
	}
}

func TestBuildCommentsPatch(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name      string
		existing  []models.Comment
		clear     bool
		newLines  []string
		wantNil   bool
		wantClear bool
		wantCount int
	}{
		{
			name:     "no_existing_no_new_no_clear",
			existing: nil,
			clear:    false,
			newLines: nil,
			wantNil:  true,
		},
		{
			name:      "no_existing_with_new_no_clear",
			existing:  nil,
			clear:     false,
			newLines:  []string{"first"},
			wantCount: 1,
		},
		{
			name:     "existing_preserved_when_no_new",
			existing: []models.Comment{{Content: "old"}},
			clear:    false,
			newLines: nil,
			wantNil:  true,
		},
		{
			name:      "existing_appended_with_new",
			existing:  []models.Comment{{Content: "old"}},
			clear:     false,
			newLines:  []string{"new"},
			wantCount: 2,
		},
		{
			name:      "multiple_new_lines",
			existing:  []models.Comment{{Content: "old"}},
			clear:     false,
			newLines:  []string{"new1", "new2"},
			wantCount: 3,
		},
		{
			name:      "blank_new_lines_skipped",
			existing:  []models.Comment{{Content: "old"}},
			clear:     false,
			newLines:  []string{"", "  ", "new"},
			wantCount: 2,
		},
		{
			name:      "clear_with_existing_purges",
			existing:  []models.Comment{{Content: "old"}, {Content: "older"}},
			clear:     true,
			newLines:  nil,
			wantClear: true,
		},
		{
			name:      "clear_with_new_ignores_them",
			existing:  []models.Comment{{Content: "old"}},
			clear:     true,
			newLines:  []string{"ignored"},
			wantClear: true,
		},
		{
			name:      "dedup_new_line_already_existing",
			existing:  []models.Comment{{Content: "old"}},
			clear:     false,
			newLines:  []string{"old"},
			wantCount: 1,
		},
		{
			name:      "dedup_new_line_repeated_in_batch",
			existing:  nil,
			clear:     false,
			newLines:  []string{"dup", "dup"},
			wantCount: 1,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := buildCommentsPatch(tc.existing, tc.clear, tc.newLines...)
			if tc.wantNil {
				if got != nil {
					t.Fatalf("expected nil patch, got %+v", got)
				}
				return
			}
			if got == nil {
				t.Fatalf("expected non-nil patch, got nil")
			}
			if got.Clear != tc.wantClear {
				t.Errorf("Clear = %v, want %v", got.Clear, tc.wantClear)
			}
			if len(got.Items) != tc.wantCount {
				t.Errorf("len(Items) = %d, want %d (items=%+v)", len(got.Items), tc.wantCount, got.Items)
			}
		})
	}
}

func TestCreateRecord_SendsComment(t *testing.T) {
	t.Parallel()
	var patchedRRSet []models.RRSet
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/zones/") {
			json.NewEncoder(w).Encode(models.Zone{ID: "example.com", Name: "example.com", Kind: "Native"})
			return
		}
		if r.Method == http.MethodPatch {
			body, _ := io.ReadAll(r.Body)
			var payload struct {
				RRSets []models.RRSet `json:"rrsets"`
			}
			json.Unmarshal(body, &payload)
			patchedRRSet = payload.RRSets
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	})
	defer pdnsSrv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)
	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	body := "name=www&type=A&content=1.2.3.4&ttl=300&comment=managed+by+ops"
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com./records/create", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetPathValue("zone_id", "example.com.")
	r = r.WithContext(ctx)
	h.CreateRecord(w, r)

	if w.Code != http.StatusSeeOther {
		t.Fatalf("expected 303, got %d: %s", w.Code, w.Body.String())
	}

	if len(patchedRRSet) != 1 {
		t.Fatalf("expected 1 patched RRSet, got %d", len(patchedRRSet))
	}
	patch := patchedRRSet[0].Comments
	if patch == nil || patch.Clear {
		t.Fatalf("expected Items patch with no Clear, got %+v", patch)
	}
	comments := patch.Items
	if len(comments) != 1 || comments[0].Content != "managed by ops" {
		t.Errorf("expected one comment 'managed by ops', got %+v", comments)
	}
}

func TestCreateRecord_NoComment_OmitsField(t *testing.T) {
	t.Parallel()
	var patchedRRSet []models.RRSet
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/zones/") {
			json.NewEncoder(w).Encode(models.Zone{ID: "example.com", Name: "example.com", Kind: "Native"})
			return
		}
		if r.Method == http.MethodPatch {
			body, _ := io.ReadAll(r.Body)
			var payload map[string]json.RawMessage
			json.Unmarshal(body, &payload)
			json.Unmarshal(payload["rrsets"], &patchedRRSet)
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	})
	defer pdnsSrv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)
	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	body := "name=www&type=A&content=1.2.3.4&ttl=300"
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com./records/create", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetPathValue("zone_id", "example.com.")
	r = r.WithContext(ctx)
	h.CreateRecord(w, r)

	if w.Code != http.StatusSeeOther {
		t.Fatalf("expected 303, got %d", w.Code)
	}

	if len(patchedRRSet) != 1 {
		t.Fatalf("expected 1 patched RRSet, got %d", len(patchedRRSet))
	}
	if patchedRRSet[0].Comments != nil {
		t.Errorf("expected nil Comments patch (field omitted), got %+v", patchedRRSet[0].Comments)
	}
}

func TestInlineUpdateRecord_AppendsComment(t *testing.T) {
	t.Parallel()
	var patchedRRSet []models.RRSet
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/zones/") {
			json.NewEncoder(w).Encode(struct {
				models.Zone
				RRSets []models.RRSet `json:"rrsets"`
			}{
				Zone: models.Zone{ID: "example.com", Name: "example.com", Kind: "Native"},
				RRSets: []models.RRSet{
					{
						Name: "www.example.com.",
						Type: "A",
						TTL:  300,
						Records: []models.RecordInfo{
							{Content: "10.0.0.1", Disabled: false},
						},
						Comments: &models.CommentPatch{Items: []models.Comment{{Content: "existing comment"}}},
					},
				},
			})
			return
		}
		if r.Method == http.MethodPatch {
			body, _ := io.ReadAll(r.Body)
			var payload struct {
				RRSets []models.RRSet `json:"rrsets"`
			}
			json.Unmarshal(body, &payload)
			patchedRRSet = payload.RRSets
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	})
	defer pdnsSrv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)
	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	body := "name=www.example.com.&type=A&content=10.0.0.2&ttl=300&priority=0&disabled=false&original_content=10.0.0.1&original_priority=0&comment=existing+comment%0Anew+comment"
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com./records/inline-update", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetPathValue("zone_id", "example.com.")
	r = r.WithContext(ctx)
	h.InlineUpdateRecord(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	if len(patchedRRSet) != 1 {
		t.Fatalf("expected 1 patched RRSet, got %d", len(patchedRRSet))
	}
	comments := patchedRRSet[0].Comments.Items
	if len(comments) != 2 {
		t.Fatalf("expected 2 comments (existing + new), got %d: %+v", len(comments), comments)
	}
	if comments[0].Content != "existing comment" {
		t.Errorf("first comment = %q, want existing comment", comments[0].Content)
	}
	if comments[1].Content != "new comment" {
		t.Errorf("second comment = %q, want new comment", comments[1].Content)
	}
}

func TestInlineUpdateRecord_NoComment_PreservesExisting(t *testing.T) {
	t.Parallel()
	var patchedRRSet []models.RRSet
	var rawBody []byte
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/zones/") {
			json.NewEncoder(w).Encode(struct {
				models.Zone
				RRSets []models.RRSet `json:"rrsets"`
			}{
				Zone: models.Zone{ID: "example.com", Name: "example.com", Kind: "Native"},
				RRSets: []models.RRSet{
					{
						Name: "www.example.com.",
						Type: "A",
						TTL:  300,
						Records: []models.RecordInfo{
							{Content: "10.0.0.1", Disabled: false},
						},
						Comments: &models.CommentPatch{Items: []models.Comment{{Content: "existing comment"}}},
					},
				},
			})
			return
		}
		if r.Method == http.MethodPatch {
			rawBody, _ = io.ReadAll(r.Body)
			var payload struct {
				RRSets []models.RRSet `json:"rrsets"`
			}
			json.Unmarshal(rawBody, &payload)
			patchedRRSet = payload.RRSets
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	})
	defer pdnsSrv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)
	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	body := "name=www.example.com.&type=A&content=10.0.0.2&ttl=300&priority=0&disabled=false&original_content=10.0.0.1&original_priority=0"
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com./records/inline-update", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetPathValue("zone_id", "example.com.")
	r = r.WithContext(ctx)
	h.InlineUpdateRecord(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	// The PATCH body must NOT contain a `comments` key so that PowerDNS keeps
	// the existing comments untouched.
	if strings.Contains(string(rawBody), `"comments"`) {
		t.Errorf("PATCH body should not contain 'comments' key when no new comment is provided, got: %s", rawBody)
	}
	if len(patchedRRSet) != 1 {
		t.Fatalf("expected 1 patched RRSet, got %d", len(patchedRRSet))
	}
	if patchedRRSet[0].Comments != nil {
		t.Errorf("expected nil Comments patch in unmarshalled RRSet, got %+v", patchedRRSet[0].Comments)
	}
}

// TestInlineUpdateRecord_AddComment_EmitsExplicitEmptyAccount is the
// regression test for the "adding a comment fails with HTTP 500" bug. The
// root cause was that models.Comment used `omitempty` on Account, so a fresh
// comment built by buildCommentPatch sent only `[{"content":"…"}]` to PDNS.
// The PowerDNS authoritative server's gatherComments() reads `account` via
// stringFromJson(), which throws JsonException on a missing key — the JSON
// exception is wrapped into ApiException(HTTP 422), and GoZone mapped every
// PDNS error to HTTP 500 with the opaque "Failed to update record" body.
//
// Fix: drop `omitempty` from models.Comment.Account so GoZone always emits
// `"account":""` explicitly. Empty string is accepted by PowerDNS
// (json11::is_string() returns true for "") and by the gsql backends
// (`account VARCHAR(40) DEFAULT NULL`).
//
// This test pins the wire form: any future regression that re-introduces
// `omitempty` (or strips the account key for another reason) will fail
// because the PATCH body will no longer contain the explicit empty account.
func TestInlineUpdateRecord_AddComment_EmitsExplicitEmptyAccount(t *testing.T) {
	t.Parallel()
	var rawBody []byte
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/zones/") && !strings.Contains(r.URL.Path, "/metadata") {
			json.NewEncoder(w).Encode(struct {
				models.Zone
				RRSets []models.RRSet `json:"rrsets"`
			}{
				Zone: models.Zone{ID: "example.com", Name: "example.com", Kind: "Native"},
				RRSets: []models.RRSet{
					{
						Name:     "www.example.com.",
						Type:     "A",
						TTL:      300,
						Records:  []models.RecordInfo{{Content: "10.0.0.1", Disabled: false}},
						Comments: &models.CommentPatch{Items: nil},
					},
				},
			})
			return
		}
		if r.Method == http.MethodPatch {
			rawBody, _ = io.ReadAll(r.Body)
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	})
	defer pdnsSrv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)
	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	body := "name=www.example.com.&type=A&content=10.0.0.1&ttl=300&priority=0&disabled=false&original_content=10.0.0.1&original_priority=0&comment=managed+by+ops-team"
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com./records/inline-update", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetPathValue("zone_id", "example.com.")
	r = r.WithContext(ctx)
	h.InlineUpdateRecord(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	// The PATCH body must carry `"account":""` explicitly. Anything that
	// re-introduces `omitempty` on Comment.Account will fail this check
	// before the request even reaches PowerDNS.
	bodyStr := string(rawBody)
	if !strings.Contains(bodyStr, `"comments":[{"content":"managed by ops-team","account":""}]`) {
		t.Errorf("PATCH body must carry explicit empty account, got: %s", bodyStr)
	}
	// Belt-and-braces: make sure the broken form is NOT present.
	if strings.Contains(bodyStr, `"content":"managed by ops-team"}]`) &&
		!strings.Contains(bodyStr, `"content":"managed by ops-team","account":""}`) {
		t.Errorf("PATCH body must not send a comments array without the account key, got: %s", bodyStr)
	}
}

func TestBatchCreateRecords_SendsCommentsPerRow(t *testing.T) {
	t.Parallel()
	type patchBody struct {
		RRSets []models.RRSet `json:"rrsets"`
	}
	var body patchBody

	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/zones/") {
			json.NewEncoder(w).Encode(struct {
				models.Zone
				RRSets []models.RRSet `json:"rrsets"`
			}{
				Zone:   models.Zone{ID: "example.com", Name: "example.com", Kind: "Native"},
				RRSets: []models.RRSet{},
			})
			return
		}
		if r.Method == "PATCH" {
			json.NewDecoder(r.Body).Decode(&body)
		}
		w.WriteHeader(http.StatusNoContent)
	})
	defer pdnsSrv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)
	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	formBody := "name=www&type=A&content=10.0.0.1&comment=first+row&name=mail&type=A&content=10.0.0.2&comment=second+row"
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com/records/batch-create", strings.NewReader(formBody))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetPathValue("zone_id", "example.com")
	r = r.WithContext(ctx)
	h.BatchCreateRecords(w, r)

	if w.Code != http.StatusSeeOther {
		t.Fatalf("expected 303, got %d: %s", w.Code, w.Body.String())
	}

	if len(body.RRSets) != 2 {
		t.Fatalf("expected 2 rrsets, got %d", len(body.RRSets))
	}

	gotComments := make(map[string]string)
	for _, rr := range body.RRSets {
		if rr.Comments != nil && !rr.Comments.Clear && len(rr.Comments.Items) == 1 {
			gotComments[rr.Name+" "+rr.Type] = rr.Comments.Items[0].Content
		}
	}
	if gotComments["www.example.com. A"] != "first row" {
		t.Errorf("expected 'first row' comment for www, got %q", gotComments["www.example.com. A"])
	}
	if gotComments["mail.example.com. A"] != "second row" {
		t.Errorf("expected 'second row' comment for mail, got %q", gotComments["mail.example.com. A"])
	}
}

func TestBatchCreateRecords_PreservesExistingComments(t *testing.T) {
	t.Parallel()
	type patchBody struct {
		RRSets []models.RRSet `json:"rrsets"`
	}
	var body patchBody

	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/zones/") {
			json.NewEncoder(w).Encode(struct {
				models.Zone
				RRSets []models.RRSet `json:"rrsets"`
			}{
				Zone: models.Zone{ID: "example.com", Name: "example.com", Kind: "Native"},
				RRSets: []models.RRSet{
					{
						Name: "www.example.com.",
						Type: "A",
						TTL:  300,
						Records: []models.RecordInfo{
							{Content: "10.0.0.1", Disabled: false},
						},
						Comments: &models.CommentPatch{Items: []models.Comment{{Content: "existing"}}},
					},
				},
			})
			return
		}
		if r.Method == "PATCH" {
			json.NewDecoder(r.Body).Decode(&body)
		}
		w.WriteHeader(http.StatusNoContent)
	})
	defer pdnsSrv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)
	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	formBody := "name=www.example.com.&type=A&content=10.0.0.2&ttl=300&comment=new"
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com/records/batch-create", strings.NewReader(formBody))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetPathValue("zone_id", "example.com")
	r = r.WithContext(ctx)
	h.BatchCreateRecords(w, r)

	if w.Code != http.StatusSeeOther {
		t.Fatalf("expected 303, got %d: %s", w.Code, w.Body.String())
	}

	if len(body.RRSets) != 1 {
		t.Fatalf("expected 1 rrset (merged), got %d", len(body.RRSets))
	}
	patch := body.RRSets[0].Comments
	if patch == nil || patch.Clear {
		t.Fatalf("expected Items patch with no Clear, got %+v", patch)
	}
	comments := patch.Items
	if len(comments) != 2 {
		t.Fatalf("expected 2 comments (existing + new), got %d: %+v", len(comments), comments)
	}
	if comments[0].Content != "existing" {
		t.Errorf("first comment = %q, want 'existing'", comments[0].Content)
	}
	if comments[1].Content != "new" {
		t.Errorf("second comment = %q, want 'new'", comments[1].Content)
	}
}

// TestCommentPatch_MarshalJSON verifies the tri-state wire encoding that lets
// GoZone distinguish "field absent" (preserve) from "field present but empty"
// (purge) on PowerDNS PATCH bodies.
func TestCommentPatch_MarshalJSON(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name  string
		patch *models.CommentPatch
		want  string
	}{
		{"nil_pointer_omitted", nil, ""},
		{"nil_items_emit_null", &models.CommentPatch{}, "null"},
		{"clear_emit_empty_array", &models.CommentPatch{Clear: true}, "[]"},
		{"clear_overrides_items", &models.CommentPatch{Clear: true, Items: []models.Comment{{Content: "ignored"}}}, "[]"},
		{"non_empty_items", &models.CommentPatch{Items: []models.Comment{{Content: "x"}}}, `[{"content":"x","account":""}]`},
		{"multiple_items", &models.CommentPatch{Items: []models.Comment{{Content: "x"}, {Content: "y"}}}, `[{"content":"x","account":""},{"content":"y","account":""}]`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rr := models.RRSet{Name: "n", Type: "A", TTL: 1, Records: []models.RecordInfo{{Content: "v"}}, Comments: tc.patch}
			b, err := json.Marshal(rr)
			if err != nil {
				t.Fatalf("marshal: %v", err)
			}
			if tc.want == "" {
				if strings.Contains(string(b), `"comments"`) {
					t.Errorf("expected comments field to be omitted, got %s", b)
				}
				return
			}
			wantSubstr := `"comments":` + tc.want
			if !strings.Contains(string(b), wantSubstr) {
				t.Errorf("expected wire form %s in payload %s", wantSubstr, b)
			}
		})
	}
}

// TestCommentPatch_UnmarshalJSON_RoundTrip verifies that reading an RRSet from
// PowerDNS and writing it back does not unintentionally clear comments. Both
// "null" and "[]" are normalised to a nil Items slice and Clear is never set
// by unmarshalling.
func TestCommentPatch_UnmarshalJSON_RoundTrip(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		body string
	}{
		{"null", `{"name":"n","type":"A","ttl":1,"records":[{"content":"v"}],"comments":null}`},
		{"empty_array", `{"name":"n","type":"A","ttl":1,"records":[{"content":"v"}],"comments":[]}`},
		{"with_items", `{"name":"n","type":"A","ttl":1,"records":[{"content":"v"}],"comments":[{"content":"x"}]}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var rr models.RRSet
			if err := json.Unmarshal([]byte(tc.body), &rr); err != nil {
				t.Fatalf("unmarshal: %v", err)
			}
			if rr.Comments == nil {
				// nil is the safest round-trip state: omit field, preserve.
				if tc.name == "with_items" {
					t.Fatalf("expected non-nil patch for with_items, got nil")
				}
				return
			}
			if rr.Comments.Clear {
				t.Errorf("Clear must never be set by unmarshal (got Clear=true from %s)", tc.body)
			}
			out, err := json.Marshal(rr)
			if err != nil {
				t.Fatalf("marshal: %v", err)
			}
			if tc.name == "with_items" {
				// Input had no `account` key (legacy PDNS payload tolerated
				// on read). On write GoZone emits `"account":""` explicitly
				// to keep PDNS stringFromJson() happy.
				if !strings.Contains(string(out), `"comments":[{"content":"x","account":""}]`) {
					t.Errorf("expected items preserved on round-trip with explicit empty account, got %s", out)
				}
			} else {
				if strings.Contains(string(out), `"comments":[]`) {
					t.Errorf("round-trip must not emit empty array for null/[] inputs, got %s", out)
				}
			}
		})
	}
}

func TestInlineUpdateRecord_ClearsCommentsWithFlag(t *testing.T) {
	t.Parallel()
	var rawBody []byte
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/zones/") {
			json.NewEncoder(w).Encode(struct {
				models.Zone
				RRSets []models.RRSet `json:"rrsets"`
			}{
				Zone: models.Zone{ID: "example.com", Name: "example.com", Kind: "Native"},
				RRSets: []models.RRSet{
					{
						Name: "www.example.com.",
						Type: "A",
						TTL:  300,
						Records: []models.RecordInfo{
							{Content: "10.0.0.1", Disabled: false},
						},
						Comments: &models.CommentPatch{Items: []models.Comment{{Content: "existing comment"}}},
					},
				},
			})
			return
		}
		if r.Method == http.MethodPatch {
			rawBody, _ = io.ReadAll(r.Body)
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	})
	defer pdnsSrv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)
	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	body := "name=www.example.com.&type=A&content=10.0.0.2&ttl=300&priority=0&disabled=false&original_content=10.0.0.1&original_priority=0&comment_clear=1"
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com./records/inline-update", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetPathValue("zone_id", "example.com.")
	r = r.WithContext(ctx)
	h.InlineUpdateRecord(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	// The PATCH body MUST contain `"comments":[]` so PowerDNS purges the list.
	if !strings.Contains(string(rawBody), `"comments":[]`) {
		t.Errorf("PATCH body must emit empty comments array to clear, got %s", rawBody)
	}
}

func TestUpdateRecord_ClearsCommentsWithFlag(t *testing.T) {
	t.Parallel()
	var rawBody []byte
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/zones/") {
			json.NewEncoder(w).Encode(struct {
				models.Zone
				RRSets []models.RRSet `json:"rrsets"`
			}{
				Zone: models.Zone{ID: "example.com", Name: "example.com", Kind: "Native"},
				RRSets: []models.RRSet{
					{
						Name: "www.example.com.",
						Type: "A",
						TTL:  300,
						Records: []models.RecordInfo{
							{Content: "10.0.0.1", Disabled: false},
						},
						Comments: &models.CommentPatch{Items: []models.Comment{{Content: "existing"}}},
					},
				},
			})
			return
		}
		if r.Method == http.MethodPatch {
			rawBody, _ = io.ReadAll(r.Body)
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	})
	defer pdnsSrv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)
	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	body := "name=www.example.com.&type=A&content=10.0.0.2&ttl=300&priority=0&disabled=false&original_content=10.0.0.1&original_priority=0&comment_clear=1"
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com./records/update", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetPathValue("zone_id", "example.com.")
	r = r.WithContext(ctx)
	h.UpdateRecord(w, r)

	if w.Code != http.StatusSeeOther {
		t.Fatalf("expected 303, got %d: %s", w.Code, w.Body.String())
	}

	if !strings.Contains(string(rawBody), `"comments":[]`) {
		t.Errorf("PATCH body must emit empty comments array to clear, got %s", rawBody)
	}
}

func TestBatchCreateRecords_ClearFlagPurgesComments(t *testing.T) {
	t.Parallel()
	var rawBody []byte
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/zones/") {
			json.NewEncoder(w).Encode(struct {
				models.Zone
				RRSets []models.RRSet `json:"rrsets"`
			}{
				Zone: models.Zone{ID: "example.com", Name: "example.com", Kind: "Native"},
				RRSets: []models.RRSet{
					{
						Name: "www.example.com.",
						Type: "A",
						TTL:  300,
						Records: []models.RecordInfo{
							{Content: "10.0.0.1", Disabled: false},
						},
						Comments: &models.CommentPatch{Items: []models.Comment{{Content: "existing"}}},
					},
				},
			})
			return
		}
		if r.Method == "PATCH" {
			rawBody, _ = io.ReadAll(r.Body)
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	})
	defer pdnsSrv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)
	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	// comment_clear=1 with empty comment text → Clear patch on the merged RRSet.
	formBody := "name=www.example.com.&type=A&content=10.0.0.2&ttl=300&comment_clear=1"
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com/records/batch-create", strings.NewReader(formBody))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetPathValue("zone_id", "example.com")
	r = r.WithContext(ctx)
	h.BatchCreateRecords(w, r)

	if w.Code != http.StatusSeeOther {
		t.Fatalf("expected 303, got %d: %s", w.Code, w.Body.String())
	}

	if !strings.Contains(string(rawBody), `"comments":[]`) {
		t.Errorf("PATCH body must emit empty comments array to clear, got %s", rawBody)
	}
}

func TestBatchCreateRecords_DedupRepeatedComments(t *testing.T) {
	t.Parallel()
	var rawBody []byte
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/zones/") {
			json.NewEncoder(w).Encode(struct {
				models.Zone
				RRSets []models.RRSet `json:"rrsets"`
			}{
				Zone: models.Zone{ID: "example.com", Name: "example.com", Kind: "Native"},
				RRSets: []models.RRSet{
					{
						Name: "www.example.com.",
						Type: "A",
						TTL:  300,
						Records: []models.RecordInfo{
							{Content: "10.0.0.1", Disabled: false},
						},
						Comments: &models.CommentPatch{Items: []models.Comment{{Content: "existing"}}},
					},
				},
			})
			return
		}
		if r.Method == "PATCH" {
			rawBody, _ = io.ReadAll(r.Body)
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	})
	defer pdnsSrv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)
	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	// Three rows for the same RRSet with the same comment → merged patch
	// must contain each comment once.
	formBody := "name=www.example.com.&type=A&content=10.0.0.2&ttl=300&comment=existing" +
		"&name=www.example.com.&type=A&content=10.0.0.3&ttl=300&comment=existing" +
		"&name=www.example.com.&type=A&content=10.0.0.4&ttl=300&comment=existing"
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com/records/batch-create", strings.NewReader(formBody))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetPathValue("zone_id", "example.com")
	r = r.WithContext(ctx)
	h.BatchCreateRecords(w, r)

	if w.Code != http.StatusSeeOther {
		t.Fatalf("expected 303, got %d: %s", w.Code, w.Body.String())
	}

	// Decode only the comments field so we don't depend on the (unimportant)
	// order or content of the records array.
	var payload struct {
		RRSets []struct {
			Comments json.RawMessage `json:"comments"`
		} `json:"rrsets"`
	}
	if err := json.Unmarshal(rawBody, &payload); err != nil {
		t.Fatalf("decode PATCH body: %v", err)
	}
	if len(payload.RRSets) != 1 {
		t.Fatalf("expected 1 merged rrset, got %d", len(payload.RRSets))
	}
	var got []models.Comment
	if err := json.Unmarshal(payload.RRSets[0].Comments, &got); err != nil {
		t.Fatalf("decode comments: %v", err)
	}
	if len(got) != 1 {
		t.Errorf("expected single deduped comment, got %+v", got)
	}
	if len(got) > 0 && got[0].Content != "existing" {
		t.Errorf("expected content 'existing', got %q", got[0].Content)
	}
}

// listAndCapturePDNS builds a mock PDNS handler that serves `list` for GET
// (ListRecords) and captures the PATCH body into `got`. It is the shared
// harness for the bulk-delete tests.
func listAndCapturePDNS(t *testing.T, got *[]models.RRSet, list []models.RRSet) func(http.ResponseWriter, *http.Request) {
	t.Helper()
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/zones/") {
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(struct {
				models.Zone
				RRSets []models.RRSet `json:"rrsets"`
			}{
				Zone:   models.Zone{ID: "example.com", Name: "example.com", Kind: "Native"},
				RRSets: list,
			})
			return
		}
		if r.Method == http.MethodPatch {
			body, _ := io.ReadAll(r.Body)
			var payload struct {
				RRSets []models.RRSet `json:"rrsets"`
			}
			if err := json.Unmarshal(body, &payload); err != nil {
				t.Errorf("decode PATCH body: %v", err)
			}
			*got = payload.RRSets
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}
}

func TestBulkDeleteRecords_WholeRRSet(t *testing.T) {
	t.Parallel()
	var sent []models.RRSet
	list := []models.RRSet{
		{Name: "www.example.com.", Type: "A", TTL: 3600, Records: []models.RecordInfo{
			{Content: "1.2.3.4", Disabled: false},
			{Content: "5.6.7.8", Disabled: false},
		}},
		{Name: "api.example.com.", Type: "A", TTL: 3600, Records: []models.RecordInfo{
			{Content: "9.9.9.9", Disabled: false},
		}},
	}
	h, pdnsSrv := newTestHandlerWithPDNS(t, listAndCapturePDNS(t, &sent, list))
	defer pdnsSrv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, &models.User{ID: 1, Username: "admin", Role: "admin"})

	// Select BOTH records of the www A RRSet -> whole-RRSet DELETE.
	body := "name=www&type=A&original_content=1.2.3.4&original_priority=0" +
		"&name=www&type=A&original_content=5.6.7.8&original_priority=0"
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com/records/bulk-delete", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetPathValue("zone_id", "example.com")
	r = r.WithContext(ctx)
	h.BulkDeleteRecords(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}
	if len(sent) != 1 || sent[0].ChangeType != "DELETE" {
		t.Fatalf("expected 1 DELETE RRSet, got %+v", sent)
	}
	if sent[0].Name != "www.example.com." || sent[0].Type != "A" {
		t.Errorf("expected www.example.com. A, got %s %s", sent[0].Name, sent[0].Type)
	}

	var count int
	h.DB.QueryRow("SELECT COUNT(*) FROM activity_logs WHERE action='delete_record'").Scan(&count)
	if count != 1 {
		t.Errorf("expected 1 activity log, got %d", count)
	}
}

func TestBulkDeleteRecords_PartialRRSet(t *testing.T) {
	t.Parallel()
	var sent []models.RRSet
	list := []models.RRSet{
		{Name: "www.example.com.", Type: "A", TTL: 3600, Records: []models.RecordInfo{
			{Content: "1.2.3.4", Disabled: false},
			{Content: "5.6.7.8", Disabled: true},
		}},
	}
	h, pdnsSrv := newTestHandlerWithPDNS(t, listAndCapturePDNS(t, &sent, list))
	defer pdnsSrv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, &models.User{ID: 1, Username: "admin", Role: "admin"})

	// Select only the 1.2.3.4 record -> REPLACE with 5.6.7.8 (Disabled preserved).
	body := "name=www&type=A&original_content=1.2.3.4&original_priority=0"
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com/records/bulk-delete", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetPathValue("zone_id", "example.com")
	r = r.WithContext(ctx)
	h.BulkDeleteRecords(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}
	if len(sent) != 1 || sent[0].ChangeType != "REPLACE" {
		t.Fatalf("expected 1 REPLACE RRSet, got %+v", sent)
	}
	if len(sent[0].Records) != 1 {
		t.Fatalf("expected 1 remaining record, got %d", len(sent[0].Records))
	}
	if sent[0].Records[0].Content != "5.6.7.8" {
		t.Errorf("expected remaining 5.6.7.8, got %q", sent[0].Records[0].Content)
	}
	if !sent[0].Records[0].Disabled {
		t.Errorf("expected remaining record to keep Disabled=true")
	}
}

// TestBulkDeleteRecords_MXReEmbedsPriority is the critical regression guard:
// after SplitPriority on the read path, an MX record's content no longer
// carries its priority. The remaining record must be re-encoded with priority
// embedded in the content (PowerDNS rejects a separate priority element in a
// PATCH).
func TestBulkDeleteRecords_MXReEmbedsPriority(t *testing.T) {
	t.Parallel()
	var sent []models.RRSet
	// Wire content as PDNS stores it: priority leads. ListRecords splits it.
	list := []models.RRSet{
		{Name: "example.com.", Type: "MX", TTL: 3600, Records: []models.RecordInfo{
			{Content: "10 mail1.example.com.", Priority: 0, Disabled: false},
			{Content: "20 mail2.example.com.", Priority: 0, Disabled: false},
		}},
	}
	h, pdnsSrv := newTestHandlerWithPDNS(t, listAndCapturePDNS(t, &sent, list))
	defer pdnsSrv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, &models.User{ID: 1, Username: "admin", Role: "admin"})

	// After read-path split the rows carry content "mail2.example.com." /
	// priority 20 — that is exactly what the AJAX layer forwards.
	body := "name=example.com&type=MX&original_content=mail2.example.com.&original_priority=20"
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com/records/bulk-delete", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetPathValue("zone_id", "example.com")
	r = r.WithContext(ctx)
	h.BulkDeleteRecords(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}
	if len(sent) != 1 || sent[0].ChangeType != "REPLACE" || len(sent[0].Records) != 1 {
		t.Fatalf("expected 1 REPLACE RRSet with 1 record, got %+v", sent)
	}
	if sent[0].Records[0].Content != "10 mail1.example.com." {
		t.Errorf("expected priority re-embedded as '10 mail1.example.com.', got %q", sent[0].Records[0].Content)
	}
}

func TestBulkDeleteRecords_MixedWholeAndPartial(t *testing.T) {
	t.Parallel()
	var sent []models.RRSet
	list := []models.RRSet{
		{Name: "www.example.com.", Type: "A", TTL: 3600, Records: []models.RecordInfo{
			{Content: "1.2.3.4", Disabled: false},
		}},
		{Name: "www.example.com.", Type: "TXT", TTL: 3600, Records: []models.RecordInfo{
			{Content: `"first"`, Disabled: false},
			{Content: `"second"`, Disabled: false},
		}},
	}
	h, pdnsSrv := newTestHandlerWithPDNS(t, listAndCapturePDNS(t, &sent, list))
	defer pdnsSrv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, &models.User{ID: 1, Username: "admin", Role: "admin"})

	// Whole A RRSet (DELETE) + one of two TXT records (REPLACE).
	body := "name=www&type=A&original_content=1.2.3.4&original_priority=0" +
		`&name=www&type=TXT&original_content="first"&original_priority=0`
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com/records/bulk-delete", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetPathValue("zone_id", "example.com")
	r = r.WithContext(ctx)
	h.BulkDeleteRecords(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}
	if len(sent) != 2 {
		t.Fatalf("expected 2 patched RRSets, got %d", len(sent))
	}
	var deleteCount, replaceCount int
	for _, rr := range sent {
		switch rr.ChangeType {
		case "DELETE":
			deleteCount++
		case "REPLACE":
			replaceCount++
			if len(rr.Records) != 1 || rr.Records[0].Content != `"second"` {
				t.Errorf("expected REPLACE to keep \"second\", got %+v", rr.Records)
			}
		}
	}
	if deleteCount != 1 || replaceCount != 1 {
		t.Errorf("expected 1 DELETE + 1 REPLACE, got %d DELETE + %d REPLACE", deleteCount, replaceCount)
	}
}

func TestBulkDeleteRecords_NoSelection(t *testing.T) {
	t.Parallel()
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPatch {
			t.Errorf("PDNS should not be called for an empty selection")
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(models.Zone{ID: "example.com", Name: "example.com", Kind: "Native"})
	})
	defer pdnsSrv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, &models.User{ID: 1, Username: "admin", Role: "admin"})

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com/records/bulk-delete", strings.NewReader(""))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetPathValue("zone_id", "example.com")
	r = r.WithContext(ctx)
	h.BulkDeleteRecords(w, r)

	if w.Code != http.StatusBadRequest {
		t.Errorf("expected 400 for empty selection, got %d", w.Code)
	}
}

// TestBulkDeleteRecords_ActivityLogUsesLogicalFormat is a snapshot-format regression
// test: the activity-log snapshot for bulk-deleted MX records must store the
// priority in a dedicated field (logical form) — not embedded in the content
// string (wire form) — consistent with rrsetSnapshot used by single
// CreateRecord/UpdateRecord/DeleteRecord.
func TestBulkDeleteRecords_ActivityLogUsesLogicalFormat(t *testing.T) {
	t.Parallel()
	var sent []models.RRSet
	list := []models.RRSet{
		{Name: "example.com.", Type: "MX", TTL: 3600, Records: []models.RecordInfo{
			{Content: "10 mail1.example.com.", Priority: 0, Disabled: false},
			{Content: "20 mail2.example.com.", Priority: 0, Disabled: false},
		}},
	}
	h, pdnsSrv := newTestHandlerWithPDNS(t, listAndCapturePDNS(t, &sent, list))
	defer pdnsSrv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, &models.User{ID: 1, Username: "admin", Role: "admin"})

	// Delete the mail2 record (after read-path split: content=mail2.example.com., priority=20).
	body := "name=example.com&type=MX&original_content=mail2.example.com.&original_priority=20"
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com/records/bulk-delete", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetPathValue("zone_id", "example.com")
	r = r.WithContext(ctx)
	h.BulkDeleteRecords(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	var oldValue string
	h.DB.QueryRow(
		"SELECT old_value FROM activity_logs WHERE action='delete_record' ORDER BY id DESC LIMIT 1",
	).Scan(&oldValue)

	if oldValue == "" {
		t.Fatal("expected non-empty old_value in activity log")
	}
	if !strings.Contains(oldValue, `"priority":20`) {
		t.Errorf("expected dedicated priority:20 in snapshot (logical format), got %s", oldValue)
	}
	if !strings.Contains(oldValue, `"content":"mail2.example.com."`) {
		t.Errorf("expected bare content without embedded priority, got %s", oldValue)
	}
	if !strings.Contains(oldValue, `"ttl":3600`) {
		t.Errorf("expected TTL in snapshot (full RRSet format), got %s", oldValue)
	}
}

// TestRRSetSnapshot_NormalizesMXPriority verifies the activity-log snapshot
// renders MX/SRV priority as a dedicated field (API form) instead of the
// PowerDNS wire format (priority embedded in content), and that the input
// RRSet is not mutated — callers reuse it for the PDNS PATCH.
func TestRRSetSnapshot_NormalizesMXPriority(t *testing.T) {
	t.Parallel()
	rrset := &models.RRSet{
		Name: "example.com.",
		Type: "MX",
		TTL:  3600,
		Records: []models.RecordInfo{
			{Content: "10 mail.example.com.", Disabled: false},
		},
	}
	got := rrsetSnapshot(rrset)
	if !strings.Contains(got, `"priority":10`) {
		t.Errorf("expected dedicated priority:10 in snapshot, got %s", got)
	}
	if !strings.Contains(got, `"content":"mail.example.com."`) {
		t.Errorf("expected content without embedded priority, got %s", got)
	}
	if rrset.Records[0].Content != "10 mail.example.com." {
		t.Errorf("rrsetSnapshot mutated the input content: %q", rrset.Records[0].Content)
	}
}

// TestRRSetSnapshot_IdempotentOnSplitInput verifies the read-path (already
// split) snapshot is left untouched, keeping Before and After consistent.
func TestRRSetSnapshot_IdempotentOnSplitInput(t *testing.T) {
	t.Parallel()
	rrset := &models.RRSet{
		Name: "example.com.",
		Type: "MX",
		TTL:  3600,
		Records: []models.RecordInfo{
			{Content: "mail.example.com.", Priority: 20},
		},
	}
	got := rrsetSnapshot(rrset)
	if !strings.Contains(got, `"priority":20`) || !strings.Contains(got, `"content":"mail.example.com."`) {
		t.Errorf("expected unchanged split form, got %s", got)
	}
}

// TestRRSetSnapshot_SRVReadPathPreservesWeight is the SRV regression: the
// read-path form (priority already detached by ListRecords, content "weight
// port target") must survive the snapshot untouched. The leading weight
// used to be re-parsed as the priority, shifting the real priority and
// dropping the weight from the before-image.
func TestRRSetSnapshot_SRVReadPathPreservesWeight(t *testing.T) {
	t.Parallel()
	// Read-path form, as returned by ListRecords for the wire
	// "10 20 5060 sip.example.com.".
	rrset := &models.RRSet{
		Name: "_sip._tcp.example.com.",
		Type: "SRV",
		TTL:  3600,
		Records: []models.RecordInfo{
			{Content: "20 5060 sip.example.com.", Priority: 10, Disabled: false},
		},
	}
	got := rrsetSnapshot(rrset)
	if !strings.Contains(got, `"priority":10`) {
		t.Errorf("expected priority 10 preserved, got %s", got)
	}
	if !strings.Contains(got, `"content":"20 5060 sip.example.com."`) {
		t.Errorf("expected weight+port+target content preserved, got %s", got)
	}

	// Wire form (pre-PATCH in-memory RRSet) still splits: the embedded
	// priority must land in the dedicated field.
	wire := &models.RRSet{
		Name: "_sip._tcp.example.com.",
		Type: "SRV",
		TTL:  3600,
		Records: []models.RecordInfo{
			{Content: "10 20 5060 sip.example.com.", Disabled: false},
		},
	}
	got = rrsetSnapshot(wire)
	if !strings.Contains(got, `"priority":10`) {
		t.Errorf("expected embedded priority split out, got %s", got)
	}
	if !strings.Contains(got, `"content":"20 5060 sip.example.com."`) {
		t.Errorf("expected weight+port+target after split, got %s", got)
	}
}

// TestRRSetSnapshot_NonPriorityUntouched verifies non-priority types pass
// through unchanged.
func TestRRSetSnapshot_NonPriorityUntouched(t *testing.T) {
	t.Parallel()
	rrset := &models.RRSet{
		Name: "www.example.com.",
		Type: "A",
		TTL:  3600,
		Records: []models.RecordInfo{
			{Content: "1.2.3.4"},
		},
	}
	if got := rrsetSnapshot(rrset); !strings.Contains(got, `"content":"1.2.3.4"`) {
		t.Errorf("expected A content unchanged, got %s", got)
	}
}

// TestCreateRecord_EmptyTTLKeepsExistingRRSetTTL guards the TTL semantics of
// the create form: an empty TTL field means "no preference", so adding a
// record to an existing RRSet must keep the RRSet's current TTL. PowerDNS
// applies the RRSet-level TTL to every record in the set, so inheriting a form
// default here would silently rewrite the TTL of the pre-existing siblings.
func TestCreateRecord_EmptyTTLKeepsExistingRRSetTTL(t *testing.T) {
	t.Parallel()
	var sent []models.RRSet
	list := []models.RRSet{
		{Name: "www.example.com.", Type: "A", TTL: 300, Records: []models.RecordInfo{
			{Content: "1.2.3.4", Disabled: false},
		}},
	}
	h, pdnsSrv := newTestHandlerWithPDNS(t, listAndCapturePDNS(t, &sent, list))
	defer pdnsSrv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, &models.User{ID: 1, Username: "admin", Role: "admin"})

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com/records/create", strings.NewReader("name=www&type=A&content=2.2.2.2"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetPathValue("zone_id", "example.com")
	r = r.WithContext(ctx)
	h.CreateRecord(w, r)

	if w.Code != http.StatusSeeOther {
		t.Fatalf("expected 303, got %d: %s", w.Code, w.Body.String())
	}
	if len(sent) != 1 {
		t.Fatalf("expected 1 patched RRSet, got %d", len(sent))
	}
	if sent[0].TTL != 300 {
		t.Errorf("merge without an explicit TTL must keep the existing RRSet TTL 300, got %d", sent[0].TTL)
	}
	if len(sent[0].Records) != 2 {
		t.Errorf("expected 2 records (original + new), got %d", len(sent[0].Records))
	}
}

// TestCreateRecord_ExplicitTTLAppliesOnMerge complements the preservation
// test: a TTL the operator actually typed is applied to the merged RRSet,
// overriding the existing value — the explicit path stays an intentional
// TTL change.
func TestCreateRecord_ExplicitTTLAppliesOnMerge(t *testing.T) {
	t.Parallel()
	var sent []models.RRSet
	list := []models.RRSet{
		{Name: "www.example.com.", Type: "A", TTL: 300, Records: []models.RecordInfo{
			{Content: "1.2.3.4", Disabled: false},
		}},
	}
	h, pdnsSrv := newTestHandlerWithPDNS(t, listAndCapturePDNS(t, &sent, list))
	defer pdnsSrv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, &models.User{ID: 1, Username: "admin", Role: "admin"})

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com/records/create", strings.NewReader("name=www&type=A&content=2.2.2.2&ttl=900"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetPathValue("zone_id", "example.com")
	r = r.WithContext(ctx)
	h.CreateRecord(w, r)

	if w.Code != http.StatusSeeOther {
		t.Fatalf("expected 303, got %d: %s", w.Code, w.Body.String())
	}
	if len(sent) != 1 || sent[0].TTL != 900 {
		t.Fatalf("explicit TTL 900 must apply on merge, got %+v", sent)
	}
}

// TestCreateRecord_EmptyTTLDefaultsOnNewRRSet verifies the other side of the
// empty-TTL resolution: with no existing RRSet to inherit from, the 3600
// default applies (previously hard-coded both in the handler and in the form).
func TestCreateRecord_EmptyTTLDefaultsOnNewRRSet(t *testing.T) {
	t.Parallel()
	var sent []models.RRSet
	h, pdnsSrv := newTestHandlerWithPDNS(t, listAndCapturePDNS(t, &sent, nil))
	defer pdnsSrv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, &models.User{ID: 1, Username: "admin", Role: "admin"})

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com/records/create", strings.NewReader("name=www&type=A&content=2.2.2.2"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetPathValue("zone_id", "example.com")
	r = r.WithContext(ctx)
	h.CreateRecord(w, r)

	if w.Code != http.StatusSeeOther {
		t.Fatalf("expected 303, got %d: %s", w.Code, w.Body.String())
	}
	if len(sent) != 1 || sent[0].TTL != 3600 {
		t.Fatalf("new RRSet without an explicit TTL must get the 3600 default, got %+v", sent)
	}
}

// TestBatchCreateRecords_EmptyTTLPreservesExistingAndDefaultsNew exercises
// both empty-TTL branches of the batch path in a single submission: the row
// merging into an existing RRSet inherits its TTL, the row creating a new
// RRSet gets the 3600 default.
func TestBatchCreateRecords_EmptyTTLPreservesExistingAndDefaultsNew(t *testing.T) {
	t.Parallel()
	var sent []models.RRSet
	list := []models.RRSet{
		{Name: "www.example.com.", Type: "A", TTL: 300, Records: []models.RecordInfo{
			{Content: "1.2.3.4", Disabled: false},
		}},
	}
	h, pdnsSrv := newTestHandlerWithPDNS(t, listAndCapturePDNS(t, &sent, list))
	defer pdnsSrv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, &models.User{ID: 1, Username: "admin", Role: "admin"})

	body := "name=www&type=A&content=2.2.2.2&name=api&type=A&content=9.9.9.9"
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com/records/batch-create", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetPathValue("zone_id", "example.com")
	r = r.WithContext(ctx)
	h.BatchCreateRecords(w, r)

	if w.Code != http.StatusSeeOther {
		t.Fatalf("expected 303, got %d: %s", w.Code, w.Body.String())
	}
	if len(sent) != 2 {
		t.Fatalf("expected 2 patched RRSets, got %d (%+v)", len(sent), sent)
	}
	ttls := map[string]int{}
	for _, rr := range sent {
		ttls[rr.Name] = rr.TTL
	}
	if ttls["www.example.com."] != 300 {
		t.Errorf("merged row without explicit TTL must keep the existing RRSet TTL 300, got %d", ttls["www.example.com."])
	}
	if ttls["api.example.com."] != 3600 {
		t.Errorf("new RRSet without explicit TTL must get the 3600 default, got %d", ttls["api.example.com."])
	}
}

// TestBatchCreateRecords_ExplicitTTLAppliesOnMerge verifies the batch
// counterpart of the explicit-TTL path.
func TestBatchCreateRecords_ExplicitTTLAppliesOnMerge(t *testing.T) {
	t.Parallel()
	var sent []models.RRSet
	list := []models.RRSet{
		{Name: "www.example.com.", Type: "A", TTL: 300, Records: []models.RecordInfo{
			{Content: "1.2.3.4", Disabled: false},
		}},
	}
	h, pdnsSrv := newTestHandlerWithPDNS(t, listAndCapturePDNS(t, &sent, list))
	defer pdnsSrv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, &models.User{ID: 1, Username: "admin", Role: "admin"})

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com/records/batch-create", strings.NewReader("name=www&type=A&content=2.2.2.2&ttl=900"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetPathValue("zone_id", "example.com")
	r = r.WithContext(ctx)
	h.BatchCreateRecords(w, r)

	if w.Code != http.StatusSeeOther {
		t.Fatalf("expected 303, got %d: %s", w.Code, w.Body.String())
	}
	if len(sent) != 1 || sent[0].TTL != 900 {
		t.Fatalf("explicit TTL 900 must apply on merge, got %+v", sent)
	}
}

// TestBatchCreateRecords_ConflictingGroupTTLsRejected pins that rows of the
// same name+type group carrying DIFFERENT explicit TTLs are rejected with an
// actionable error: PowerDNS applies one TTL per RRSet, and the first row's
// value used to silently win.
func TestBatchCreateRecords_ConflictingGroupTTLsRejected(t *testing.T) {
	t.Parallel()
	var sent []models.RRSet
	h, pdnsSrv := newTestHandlerWithPDNS(t, listAndCapturePDNS(t, &sent, nil))
	defer pdnsSrv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, &models.User{ID: 1, Username: "admin", Role: "admin"})

	body := "name=www&type=A&content=1.1.1.1&ttl=300&name=www&type=A&content=2.2.2.2&ttl=3600"
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com/records/batch-create", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetPathValue("zone_id", "example.com")
	r = r.WithContext(ctx)
	h.BatchCreateRecords(w, r)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for conflicting TTLs, got %d: %s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), "conflicting TTLs") {
		t.Errorf("error must name the conflict, got: %s", w.Body.String())
	}
	if len(sent) != 0 {
		t.Errorf("no PATCH may be sent on a rejected batch, got %d", len(sent))
	}
}

// TestBatchCreateRecords_LaterRowExplicitTTLAppliesToGroup pins that a group's
// TTL comes from ANY row with an explicit value, not only the first: a first
// row with an empty TTL no longer locks the group into the default.
func TestBatchCreateRecords_LaterRowExplicitTTLAppliesToGroup(t *testing.T) {
	t.Parallel()
	var sent []models.RRSet
	h, pdnsSrv := newTestHandlerWithPDNS(t, listAndCapturePDNS(t, &sent, nil))
	defer pdnsSrv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, &models.User{ID: 1, Username: "admin", Role: "admin"})

	// First row of the www group has NO ttl; the second carries 300.
	body := "name=www&type=A&content=1.1.1.1&name=www&type=A&content=2.2.2.2&ttl=300"
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com/records/batch-create", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetPathValue("zone_id", "example.com")
	r = r.WithContext(ctx)
	h.BatchCreateRecords(w, r)

	if w.Code != http.StatusSeeOther {
		t.Fatalf("expected 303, got %d: %s", w.Code, w.Body.String())
	}
	if len(sent) != 1 {
		t.Fatalf("expected 1 patched RRSet, got %d", len(sent))
	}
	if sent[0].TTL != 300 {
		t.Errorf("the group TTL must come from the row that carries an explicit value, got %d", sent[0].TTL)
	}
	if len(sent[0].Records) != 2 {
		t.Errorf("both rows must be in the merged RRSet, got %d records", len(sent[0].Records))
	}
}

// TestInlineUpdateRecord_EmptyTTLInheritsExisting pins the edit-path TTL
// resolution: an empty TTL field inherits the existing RRSet's TTL —
// PowerDNS applies the RRSet-level TTL to every record, so the previous
// 3600 default silently rewrote the siblings' deliberately short TTL.
func TestInlineUpdateRecord_EmptyTTLInheritsExisting(t *testing.T) {
	t.Parallel()
	var sent []models.RRSet
	list := []models.RRSet{
		{Name: "www.example.com.", Type: "A", TTL: 300, Records: []models.RecordInfo{
			{Content: "1.2.3.4", Disabled: false},
		}},
	}
	h, pdnsSrv := newTestHandlerWithPDNS(t, listAndCapturePDNS(t, &sent, list))
	defer pdnsSrv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, &models.User{ID: 1, Username: "admin", Role: "admin"})

	// No ttl field at all: "no preference" must keep the 300 TTL.
	body := "name=www.example.com&type=A&content=5.6.7.8&priority=0&disabled=false&original_content=1.2.3.4&original_priority=0"
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com/records/inline-update", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetPathValue("zone_id", "example.com")
	r = r.WithContext(ctx)
	h.InlineUpdateRecord(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}
	if len(sent) != 1 {
		t.Fatalf("expected 1 patched RRSet, got %d", len(sent))
	}
	if sent[0].TTL != 300 {
		t.Errorf("empty TTL must inherit the existing RRSet TTL 300, got %d", sent[0].TTL)
	}
}

// TestCreateRecord_EmptyTTLInheritsExisting is the create-path twin: merging
// a new record into an existing RRSet without a TTL preference must keep the
// RRSet's TTL instead of jumping to the 3600 default.
func TestCreateRecord_EmptyTTLInheritsExisting(t *testing.T) {
	t.Parallel()
	var sent []models.RRSet
	list := []models.RRSet{
		{Name: "www.example.com.", Type: "A", TTL: 300, Records: []models.RecordInfo{
			{Content: "1.2.3.4", Disabled: false},
		}},
	}
	h, pdnsSrv := newTestHandlerWithPDNS(t, listAndCapturePDNS(t, &sent, list))
	defer pdnsSrv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, &models.User{ID: 1, Username: "admin", Role: "admin"})

	body := "name=www&type=A&content=5.6.7.8&priority=0"
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com/records/create", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetPathValue("zone_id", "example.com")
	r = r.WithContext(ctx)
	h.CreateRecord(w, r)

	if w.Code != http.StatusSeeOther {
		t.Fatalf("expected 303, got %d: %s", w.Code, w.Body.String())
	}
	if len(sent) != 1 {
		t.Fatalf("expected 1 patched RRSet, got %d", len(sent))
	}
	if sent[0].TTL != 300 {
		t.Errorf("empty TTL must inherit the existing RRSet TTL 300, got %d", sent[0].TTL)
	}
}

// TestCreateRecord_RejectsIPv4MappedAAAContent guards the validation boundary:
// the IPv4-mapped literal "::ffff:192.0.2.1" has a non-nil To4(), so an A
// record carrying it used to pass validation and only fail later at
// PowerDNS with a generic upstream error. It must be refused here, with the
// precise message, before any PDNS call.
func TestCreateRecord_RejectsIPv4MappedAAAContent(t *testing.T) {
	t.Parallel()
	pdnsCalled := false
	h, srv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		pdnsCalled = true
		w.WriteHeader(http.StatusInternalServerError)
	})
	defer srv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, &models.User{ID: 1, Username: "admin", Role: "admin"})

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com/records/create", strings.NewReader("name=www&type=A&content=::ffff:192.0.2.1"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetPathValue("zone_id", "example.com")
	r = r.WithContext(ctx)
	h.CreateRecord(w, r)

	if w.Code == http.StatusSeeOther {
		t.Fatal("the IPv4-mapped literal must not create a record")
	}
	if pdnsCalled {
		t.Error("PowerDNS must not be contacted when validation rejects the content")
	}
	if body := w.Body.String(); !strings.Contains(body, "not a valid IPv4") {
		t.Errorf("expected the precise validation message, got: %s", body)
	}
}

// TestBatchCreateRecords_ClearFlagAlignedPerRow is the misaligned-clear
// regression: unchecked checkboxes are not submitted, so a checkbox-named
// comment_clear produced a sparse array whose indices drifted against the
// rows — checking the flag on row 2 purged row 1's comments. The flag now
// arrives as one hidden 0/1 value per row, aligned with name/type/content.
func TestBatchCreateRecords_ClearFlagAlignedPerRow(t *testing.T) {
	t.Parallel()
	var rawBody []byte
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/zones/") {
			json.NewEncoder(w).Encode(struct {
				models.Zone
				RRSets []models.RRSet `json:"rrsets"`
			}{
				Zone: models.Zone{ID: "example.com", Name: "example.com", Kind: "Native"},
				RRSets: []models.RRSet{
					{
						Name: "one.example.com.", Type: "A", TTL: 300,
						Records:  []models.RecordInfo{{Content: "10.0.0.1"}},
						Comments: &models.CommentPatch{Items: []models.Comment{{Content: "keep me"}}},
					},
					{
						Name: "two.example.com.", Type: "A", TTL: 300,
						Records:  []models.RecordInfo{{Content: "10.0.1.1"}},
						Comments: &models.CommentPatch{Items: []models.Comment{{Content: "purge me"}}},
					},
				},
			})
			return
		}
		if r.Method == http.MethodPatch {
			rawBody, _ = io.ReadAll(r.Body)
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	})
	defer pdnsSrv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)
	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	// Two rows; only the SECOND carries the clear flag (the hidden-input form
	// submits one 0/1 per row, in row order).
	form := "name=one.example.com.&type=A&content=10.0.0.2&ttl=300&comment_clear=0" +
		"&name=two.example.com.&type=A&content=10.0.1.2&ttl=300&comment_clear=1"
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com/records/batch-create", strings.NewReader(form))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetPathValue("zone_id", "example.com")
	r = r.WithContext(ctx)
	h.BatchCreateRecords(w, r)

	if w.Code != http.StatusSeeOther {
		t.Fatalf("expected 303, got %d: %s", w.Code, w.Body.String())
	}

	body := string(rawBody)
	if !strings.Contains(body, "one.example.com.") || !strings.Contains(body, "two.example.com.") {
		t.Fatalf("both RRSets must be in the PATCH, got %s", body)
	}
	// Row 1: flag 0 → its existing comment survives (no purge).
	oneIdx := strings.Index(body, "one.example.com.")
	twoIdx := strings.Index(body, "two.example.com.")
	var onePart string
	if oneIdx < twoIdx {
		onePart = body[oneIdx:twoIdx]
	} else {
		onePart = body[oneIdx:]
	}
	if strings.Contains(onePart, `"comments":[]`) {
		t.Errorf("row without the clear flag must keep its comments, got %s", onePart)
	}
	// Row 2: flag 1 → purge.
	twoPart := body[twoIdx:]
	if !strings.Contains(twoPart, `"comments":[]`) {
		t.Errorf("row with the clear flag must purge its comments, got %s", twoPart)
	}
}

// TestCreateRecord_SRVPriorityConflict pins the web create-path contract for a
// priority divergence: SRV content that already embeds a leading priority
// which disagrees with the priority field must render the 400 error page with
// the conflict message (both numbers), not a 500, and no PATCH may reach
// PowerDNS.
func TestCreateRecord_SRVPriorityConflict(t *testing.T) {
	t.Parallel()
	patched := false
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPatch {
			patched = true
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"rrsets":[]}`)) // #nosec G104 -- test helper
	})
	defer pdnsSrv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)
	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	body := "name=_sip._tcp.example.com&type=SRV&content=10+5+5060+sip.example.com.&ttl=300&priority=0"
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com/records/create", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetPathValue("zone_id", "example.com")
	r = r.WithContext(ctx)
	h.CreateRecord(w, r)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d: %s", w.Code, w.Body.String())
	}
	for _, needle := range []string{"embeds priority 10", "priority field value 0"} {
		if !strings.Contains(w.Body.String(), needle) {
			t.Errorf("error page should contain %q, got: %s", needle, w.Body.String())
		}
	}
	if patched {
		t.Error("PowerDNS must not receive a PATCH for a divergent record")
	}
}

// TestUpdateRecord_SRVPriorityConflict pins the web update path: a divergence
// discovered while merging the edit into the stored RRSet must take the
// recordValidationError path (400 error page), not the 500 internal-error
// path, and nothing may be sent to PowerDNS.
func TestUpdateRecord_SRVPriorityConflict(t *testing.T) {
	t.Parallel()
	patched := false
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodPatch {
			patched = true
			w.WriteHeader(http.StatusNoContent)
			return
		}
		json.NewEncoder(w).Encode(struct {
			models.Zone
			RRSets []models.RRSet `json:"rrsets"`
		}{
			Zone: models.Zone{ID: "example.com", Name: "example.com", Kind: "Native"},
			// Wire form; the PDNS client read path splits the priority
			// into Priority=10, Content="5 5060 sip.example.com.".
			RRSets: []models.RRSet{{Name: "_sip._tcp.example.com.", Type: "SRV", TTL: 300, Records: []models.RecordInfo{{Content: "10 5 5060 sip.example.com.", Disabled: false}}}},
		})
	})
	defer pdnsSrv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)
	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	// The edit submits wire-shaped content whose embedded priority (20)
	// disagrees with the priority field (10).
	body := "name=_sip._tcp.example.com&type=SRV&content=20+5+5060+sip.example.com.&ttl=300&priority=10&disabled=false" +
		"&original_content=5+5060+sip.example.com.&original_priority=10"
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com/records/update", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetPathValue("zone_id", "example.com")
	r = r.WithContext(ctx)
	h.UpdateRecord(w, r)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d: %s", w.Code, w.Body.String())
	}
	for _, needle := range []string{"embeds priority 20", "priority field value 10"} {
		if !strings.Contains(w.Body.String(), needle) {
			t.Errorf("error page should contain %q, got: %s", needle, w.Body.String())
		}
	}
	if patched {
		t.Error("PowerDNS must not receive a PATCH for a divergent record")
	}
}

// TestInlineUpdateRecord_SRVPriorityConflict is the JSON twin of the web
// update contract: the inline editor must receive a 400 {"error": ...}
// response carrying the conflict message, not a 500.
func TestInlineUpdateRecord_SRVPriorityConflict(t *testing.T) {
	t.Parallel()
	patched := false
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodPatch {
			patched = true
			w.WriteHeader(http.StatusNoContent)
			return
		}
		json.NewEncoder(w).Encode(struct {
			models.Zone
			RRSets []models.RRSet `json:"rrsets"`
		}{
			Zone:   models.Zone{ID: "example.com", Name: "example.com", Kind: "Native"},
			RRSets: []models.RRSet{{Name: "_sip._tcp.example.com.", Type: "SRV", TTL: 300, Records: []models.RecordInfo{{Content: "10 5 5060 sip.example.com.", Disabled: false}}}},
		})
	})
	defer pdnsSrv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)
	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	body := "name=_sip._tcp.example.com&type=SRV&content=20+5+5060+sip.example.com.&ttl=300&priority=10&disabled=false" +
		"&original_content=5+5060+sip.example.com.&original_priority=10"
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com/records/inline-update", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetPathValue("zone_id", "example.com")
	r = r.WithContext(ctx)
	h.InlineUpdateRecord(w, r)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d: %s", w.Code, w.Body.String())
	}
	var resp map[string]string
	if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	for _, needle := range []string{"embeds priority 20", "priority field value 10"} {
		if !strings.Contains(resp["error"], needle) {
			t.Errorf("error response should contain %q, got: %s", needle, resp["error"])
		}
	}
	if patched {
		t.Error("PowerDNS must not receive a PATCH for a divergent record")
	}
}

// TestBatchCreateRecords_SRVPriorityConflictDiscardsPatch pins the batch
// invariant: when any row of a batch submission carries a priority
// divergence, the WHOLE pending patch is discarded with a 400 — a partial
// batch must never reach PowerDNS.
func TestBatchCreateRecords_SRVPriorityConflictDiscardsPatch(t *testing.T) {
	t.Parallel()
	patched := false
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPatch {
			patched = true
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"rrsets":[]}`)) // #nosec G104 -- test helper
	})
	defer pdnsSrv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)
	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	// Row 1 is a perfectly valid A record; row 2 carries the divergence.
	form := "name=www.example.com&type=A&content=192.0.2.1&ttl=300&priority=0" +
		"&name=_sip._tcp.example.com&type=SRV&content=10+5+5060+sip.example.com.&ttl=300&priority=0"
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com/records/batch-create", strings.NewReader(form))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetPathValue("zone_id", "example.com")
	r = r.WithContext(ctx)
	h.BatchCreateRecords(w, r)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d: %s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), "embeds priority 10") || !strings.Contains(w.Body.String(), "priority field value 0") {
		t.Errorf("error page should carry the conflict message, got: %s", w.Body.String())
	}
	if patched {
		t.Error("a divergent batch row must discard the whole pending patch; nothing may reach PowerDNS")
	}
}

// TestUpdateRecord_SRVWireRoundTrip is the false-divergence regression: an
// SRV record read from PowerDNS in wire form ("10 5 5060 sip.example.com."),
// edited through the logical form the edit form shows (content "5 5060
// sip.example.com.", priority 10), must be written back byte-identically —
// the update must not be rejected as a priority conflict.
func TestUpdateRecord_SRVWireRoundTrip(t *testing.T) {
	t.Parallel()
	var sent []models.RRSet
	list := []models.RRSet{
		{Name: "_sip._tcp.example.com.", Type: "SRV", TTL: 300, Records: []models.RecordInfo{
			{Content: "10 5 5060 sip.example.com.", Disabled: false},
		}},
	}
	h, pdnsSrv := newTestHandlerWithPDNS(t, listAndCapturePDNS(t, &sent, list))
	defer pdnsSrv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)
	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	body := "name=_sip._tcp.example.com&type=SRV&content=5+5060+sip.example.com.&ttl=300&priority=10&disabled=false" +
		"&original_content=5+5060+sip.example.com.&original_priority=10"
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com/records/update", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetPathValue("zone_id", "example.com")
	r = r.WithContext(ctx)
	h.UpdateRecord(w, r)

	if w.Code != http.StatusSeeOther {
		t.Fatalf("expected redirect 303, got %d: %s", w.Code, w.Body.String())
	}
	if len(sent) != 1 || len(sent[0].Records) != 1 {
		t.Fatalf("expected 1 rrset with 1 record sent to PDNS, got %+v", sent)
	}
	if got := sent[0].Records[0]; got.Content != "10 5 5060 sip.example.com." || got.Priority != 0 {
		t.Errorf("round-tripped wire content = %q priority=%d, want %q and 0 (wire unchanged)", got.Content, got.Priority, "10 5 5060 sip.example.com.")
	}
}

// TestMergeBatchRRSets_CaseVariantExisting is the case-preserving-backend
// regression guard for the batch path: PowerDNS returns the existing RRSet
// under its original casing while the submitted rows are lowercased by
// normalizeRecordName. The existing-map lookup must fold case — an exact
// key match misses the RRSet, produces a bare REPLACE of the new row and
// silently drops the existing sibling (and its TTL).
func TestMergeBatchRRSets_CaseVariantExisting(t *testing.T) {
	t.Parallel()
	existing := []models.RRSet{
		{
			Name: "Mail.Example.COM.", Type: "MX", TTL: 300,
			Records: []models.RecordInfo{{Content: "mail.example.com.", Priority: 10}},
		},
	}
	newRRSets := []models.RRSet{
		{
			Name: "mail.example.com.", Type: "MX", TTL: 0,
			Records: []models.RecordInfo{{Content: "mail.example.com.", Priority: 20}},
		},
	}

	merged, err := mergeBatchRRSets(newRRSets, existing, false)
	if err != nil {
		t.Fatalf("mergeBatchRRSets: %v", err)
	}
	if len(merged) != 1 {
		t.Fatalf("expected a single merged group, got %d: %+v", len(merged), merged)
	}
	for key, rr := range merged {
		if rr.TTL != 300 {
			t.Errorf("group %q: TTL = %d, want 300 inherited from the existing RRSet", key, rr.TTL)
		}
		if len(rr.Records) != 2 {
			t.Fatalf("group %q: expected both the existing sibling and the new record, got %+v", key, rr.Records)
		}
		priorities := map[int]bool{}
		for _, rec := range rr.Records {
			if rec.Content != "mail.example.com." {
				t.Errorf("group %q: unexpected record content %q", key, rec.Content)
			}
			priorities[rec.Priority] = true
		}
		if !priorities[10] || !priorities[20] {
			t.Errorf("group %q: merged RRSet must carry priorities 10 (existing) and 20 (new), got %+v", key, priorities)
		}
	}
}

// TestCollectBatchRows_RejectsOverBoundTTL pins the RFC 2181 §8 bound at the
// batch row parser: an explicit TTL above 2147483647 must be rejected instead
// of flowing into the merged RRSet. (Message shape is implementation-chosen;
// only error-vs-nil is asserted here — the exact text lives in
// validators.ValidateRecordTTL.)
func TestCollectBatchRows_RejectsOverBoundTTL(t *testing.T) {
	t.Parallel()
	_, _, _, err := collectBatchRows(
		[]string{"www"}, []string{"A"}, []string{"192.0.2.1"},
		[]string{"2147483648"}, nil, nil, nil, "example.com.")
	if err == nil {
		t.Fatal("collectBatchRows accepted TTL 2147483648 (above the RFC 2181 maximum)")
	}

	// The exact maximum is accepted.
	rrsets, _, _, err := collectBatchRows(
		[]string{"www"}, []string{"A"}, []string{"192.0.2.1"},
		[]string{"2147483647"}, nil, nil, nil, "example.com.")
	if err != nil {
		t.Fatalf("collectBatchRows rejected the RFC 2181 maximum TTL 2147483647: %v", err)
	}
	if len(rrsets) != 1 || rrsets[0].TTL != 2147483647 {
		t.Fatalf("expected one RRSet with TTL 2147483647, got %+v", rrsets)
	}
}

// TestParseRecordForm_RejectsOverBoundTTL is the single-record form
// counterpart: the ttl form value is range-checked against the RFC 2181 §8
// maximum, not just "> 0".
func TestParseRecordForm_RejectsOverBoundTTL(t *testing.T) {
	t.Parallel()
	body := "name=www&type=A&content=192.0.2.1&ttl=2147483648"
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com/records/new", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	_, _, _, _, _, _, err := parseRecordForm(r)
	if err == nil {
		t.Fatal("parseRecordForm accepted ttl=2147483648 (above the RFC 2181 maximum)")
	}

	atMax := httptest.NewRequest(http.MethodPost, "/zones/example.com/records/new",
		strings.NewReader("name=www&type=A&content=192.0.2.1&ttl=2147483647"))
	atMax.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	_, _, _, ttl, _, _, err := parseRecordForm(atMax)
	if err != nil {
		t.Fatalf("parseRecordForm rejected the RFC 2181 maximum TTL 2147483647: %v", err)
	}
	if ttl != 2147483647 {
		t.Errorf("ttl = %d, want 2147483647", ttl)
	}
}

// TestInlineUpdateRecord_InvalidOriginalPriority is the T4 regression for the
// silent strconv drop in the record edit form: a non-empty, non-numeric
// original_priority must be a 400 JSON validation error, not silently coerced
// to 0. With the silent 0 the before-image matches no record of the MX RRSet
// and the handler previously answered 409 conflict — an edit that merely
// carried a corrupt form field read as a concurrent modification.
func TestInlineUpdateRecord_InvalidOriginalPriority(t *testing.T) {
	t.Parallel()
	patched := false
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodPatch {
			patched = true
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/zones/") {
			json.NewEncoder(w).Encode(struct {
				models.Zone
				RRSets []models.RRSet `json:"rrsets"`
			}{
				Zone: models.Zone{ID: "example.com", Name: "example.com", Kind: "Native"},
				// Wire form; the PDNS client read path splits
				// priority 10 out of the content.
				RRSets: []models.RRSet{{Name: "mx.example.com.", Type: "MX", TTL: 300, Records: []models.RecordInfo{{Content: "10 mail.example.com.", Disabled: false}}}},
			})
			return
		}
		w.WriteHeader(http.StatusNotFound)
	})
	defer pdnsSrv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)
	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	body := "name=mx.example.com&type=MX&content=mail.example.com.&ttl=300&priority=20&disabled=false" +
		"&original_content=mail.example.com.&original_priority=abc"
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com/records/inline-update", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetPathValue("zone_id", "example.com")
	r = r.WithContext(ctx)
	h.InlineUpdateRecord(w, r)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d: %s", w.Code, w.Body.String())
	}
	var resp map[string]string
	if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if !strings.Contains(resp["error"], "Invalid original priority value") {
		t.Errorf("error should name the invalid original priority, got: %s", resp["error"])
	}
	if patched {
		t.Error("PowerDNS must not receive a PATCH when original_priority is invalid")
	}
}

// TestInlineUpdateRecord_EmptyOriginalPriorityStillMatches pins the empty
// contract of the same fix: an absent original_priority is legal and means 0
// (the identity of non-priority records) — the validation must only reject
// non-empty non-numeric values.
func TestInlineUpdateRecord_EmptyOriginalPriorityStillMatches(t *testing.T) {
	t.Parallel()
	var sent []models.RRSet
	list := []models.RRSet{
		{Name: "www.example.com.", Type: "A", TTL: 300, Records: []models.RecordInfo{
			{Content: "1.2.3.4", Disabled: false},
		}},
	}
	h, pdnsSrv := newTestHandlerWithPDNS(t, listAndCapturePDNS(t, &sent, list))
	defer pdnsSrv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, &models.User{ID: 1, Username: "admin", Role: "admin"})

	// No original_priority field at all: must resolve to 0 and match the A record.
	body := "name=www.example.com&type=A&content=5.6.7.8&ttl=300&original_content=1.2.3.4"
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com/records/inline-update", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetPathValue("zone_id", "example.com")
	r = r.WithContext(ctx)
	h.InlineUpdateRecord(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}
	if len(sent) != 1 {
		t.Fatalf("expected 1 patched RRSet, got %d", len(sent))
	}
}

// TestDeleteRecord_RejectsInvalidPriority is the T4 regression for the
// single-record delete form: a non-empty, non-numeric priority must render the
// 400 error page, not silently become 0. With the silent 0 the delete either
// missed the intended record ("Record not found") or — when a priority-0
// record shared the submitted content — deleted the WRONG record and
// redirected to the zone page as if everything was fine. Here the RRSet holds
// a real priority-0 MX record with the submitted content, so the pre-fix code
// happily deletes it (303) while the operator targeted a corrupt form field.
func TestDeleteRecord_RejectsInvalidPriority(t *testing.T) {
	t.Parallel()
	var sent []models.RRSet
	list := []models.RRSet{
		{Name: "example.com.", Type: "MX", TTL: 3600, Records: []models.RecordInfo{
			{Content: "0 mail0.example.com.", Priority: 0, Disabled: false},
			{Content: "10 mail1.example.com.", Priority: 0, Disabled: false},
		}},
	}
	h, pdnsSrv := newTestHandlerWithPDNS(t, listAndCapturePDNS(t, &sent, list))
	defer pdnsSrv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, &models.User{ID: 1, Username: "admin", Role: "admin"})

	body := "name=example.com&type=MX&content=mail0.example.com.&priority=abc"
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com/records/delete", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetPathValue("zone_id", "example.com")
	r = r.WithContext(ctx)
	h.DeleteRecord(w, r)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d: %s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), "Invalid priority value") {
		t.Errorf("expected 'Invalid priority value' in the error page, got: %s", w.Body.String())
	}
	if len(sent) != 0 {
		t.Errorf("no PATCH may be sent for an invalid priority, got %+v", sent)
	}
}

// TestBulkDeleteRecords_InvalidPriority is the T4 regression for the bulk
// delete endpoint: a non-empty, non-numeric original_priority of any selected
// row must abort the whole deletion with 400 {"error": "Invalid priority for
// row N"} — 1-based row numbering, so the operator can find the offending
// selection entry — instead of silently coercing to 0 and targeting the wrong
// record (the pre-fix code answered 200 with the silent 0).
func TestBulkDeleteRecords_InvalidPriority(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		body string
		want string
	}{
		{
			name: "first row",
			body: "name=www&type=A&original_content=1.2.3.4&original_priority=abc",
			want: "Invalid priority for row 1",
		},
		{
			name: "second row",
			body: "name=www&type=A&original_content=1.2.3.4&original_priority=0" +
				"&name=api&type=A&original_content=9.9.9.9&original_priority=xyz",
			want: "Invalid priority for row 2",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var sent []models.RRSet
			list := []models.RRSet{
				{Name: "www.example.com.", Type: "A", TTL: 3600, Records: []models.RecordInfo{
					{Content: "1.2.3.4", Disabled: false},
				}},
				{Name: "api.example.com.", Type: "A", TTL: 3600, Records: []models.RecordInfo{
					{Content: "9.9.9.9", Disabled: false},
				}},
			}
			h, pdnsSrv := newTestHandlerWithPDNS(t, listAndCapturePDNS(t, &sent, list))
			defer pdnsSrv.Close()

			testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)
			ctx := context.WithValue(context.Background(), middleware.UserContextKey, &models.User{ID: 1, Username: "admin", Role: "admin"})

			w := httptest.NewRecorder()
			r := httptest.NewRequest(http.MethodPost, "/zones/example.com/records/bulk-delete", strings.NewReader(tc.body))
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			r.SetPathValue("zone_id", "example.com")
			r = r.WithContext(ctx)
			h.BulkDeleteRecords(w, r)

			if w.Code != http.StatusBadRequest {
				t.Fatalf("expected 400, got %d: %s", w.Code, w.Body.String())
			}
			var resp map[string]string
			if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
				t.Fatalf("failed to decode response: %v", err)
			}
			if resp["error"] != tc.want {
				t.Errorf("error = %q, want %q", resp["error"], tc.want)
			}
			if len(sent) != 0 {
				t.Errorf("no PATCH may be sent when a row carries an invalid priority, got %+v", sent)
			}
		})
	}
}

// TestWebCreateRecord_DelegatesToService is the T1 convergence contract for
// the web create path: the handler delegates the write to the dnsops service
// (SourceWeb), so the audit row is written by the service and carries the
// transport label (" via Web") — the pre-convergence handler logged without
// any label.
func TestWebCreateRecord_DelegatesToService(t *testing.T) {
	t.Parallel()
	var sent []models.RRSet
	h, pdnsSrv := newTestHandlerWithPDNS(t, listAndCapturePDNS(t, &sent, nil))
	defer pdnsSrv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, &models.User{ID: 1, Username: "admin", Role: "admin"})

	body := "name=www.example.com&type=A&content=1.2.3.4&ttl=300"
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com/records/create", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetPathValue("zone_id", "example.com")
	r = r.WithContext(ctx)
	h.CreateRecord(w, r)

	if w.Code != http.StatusSeeOther {
		t.Fatalf("expected redirect 303, got %d (%s)", w.Code, w.Body.String())
	}
	if len(sent) != 1 || len(sent[0].Records) != 1 || sent[0].Records[0].Content != "1.2.3.4" {
		t.Fatalf("expected one PATCH with the new record, got %+v", sent)
	}

	var details string
	if err := h.DB.QueryRow("SELECT details FROM activity_logs WHERE action='create_record'").Scan(&details); err != nil {
		t.Fatalf("audit row: %v", err)
	}
	if !strings.Contains(details, " via Web") {
		t.Errorf("audit details %q must carry the Web transport label written by the service", details)
	}
}

// TestWebUpdateRecord_DelegatesToService is the T1 convergence contract for
// the web update path: the handler delegates to dnsops.EditRecord (SourceWeb)
// and the service writes the labelled audit row. The edit itself must still
// merge into the existing RRSet (sibling-preserving REPLACE).
func TestWebUpdateRecord_DelegatesToService(t *testing.T) {
	t.Parallel()
	var sent []models.RRSet
	list := []models.RRSet{
		{Name: "www.example.com.", Type: "A", TTL: 300, Records: []models.RecordInfo{
			{Content: "1.2.3.4", Disabled: false},
		}},
	}
	h, pdnsSrv := newTestHandlerWithPDNS(t, listAndCapturePDNS(t, &sent, list))
	defer pdnsSrv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, &models.User{ID: 1, Username: "admin", Role: "admin"})

	body := "name=www.example.com&type=A&content=5.6.7.8&ttl=600&original_content=1.2.3.4&original_priority=0"
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com/records/update", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetPathValue("zone_id", "example.com")
	r = r.WithContext(ctx)
	h.UpdateRecord(w, r)

	if w.Code != http.StatusSeeOther {
		t.Fatalf("expected redirect 303, got %d (%s)", w.Code, w.Body.String())
	}
	if len(sent) != 1 || len(sent[0].Records) != 1 || sent[0].Records[0].Content != "5.6.7.8" {
		t.Fatalf("expected one PATCH replacing the record, got %+v", sent)
	}

	var details string
	if err := h.DB.QueryRow("SELECT details FROM activity_logs WHERE action='update_record'").Scan(&details); err != nil {
		t.Fatalf("audit row: %v", err)
	}
	if !strings.Contains(details, " via Web") {
		t.Errorf("audit details %q must carry the Web transport label written by the service", details)
	}
}
