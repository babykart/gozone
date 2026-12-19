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

		// An out-of-zone absolute name keeps the record-name validator (which
		// accepts "/" owner labels) out of scope; the assertion targets the
		// redirect only.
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

	t.Run("slash owner accepted", func(t *testing.T) {
		cases := []struct {
			name   string
			zoneID string
			form   string
			want   string
		}{
			{
				name:   "absolute slash owner",
				zoneID: zoneID,
				form:   "name=www.0%2F25.2.0.192.in-addr.arpa.&type=A&content=1.2.3.4&ttl=300",
				want:   "www.0/25.2.0.192.in-addr.arpa.",
			},
			{
				name:   "relative owner on escaped zone id",
				zoneID: "0=2F25.2.0.192.in-addr.arpa.",
				form:   "name=www&type=A&content=1.2.3.4&ttl=300",
				want:   "www.0/25.2.0.192.in-addr.arpa.",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				var sent []models.RRSet
				h, pdnsSrv := newTestHandlerWithPDNS(t, captureRRSets(t, &sent))
				defer pdnsSrv.Close()

				testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)
				user := &models.User{ID: 1, Username: "admin", Role: "admin"}
				ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

				w := httptest.NewRecorder()
				r := httptest.NewRequest(http.MethodPost, "/zones/x/records/create", strings.NewReader(tc.form))
				r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				r.SetPathValue("zone_id", tc.zoneID)
				r = r.WithContext(ctx)
				h.CreateRecord(w, r)

				if w.Code != http.StatusSeeOther {
					t.Fatalf("expected 303, got %d (body: %s)", w.Code, w.Body.String())
				}
				if len(sent) != 1 || sent[0].Name != tc.want {
					t.Fatalf("PATCH rrsets = %+v, want a single RRSet named %q", sent, tc.want)
				}
			})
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
