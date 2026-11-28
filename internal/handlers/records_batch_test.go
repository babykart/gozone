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
// string (wire form) — consistent with dnsops.RRSetSnapshot used by single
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

// (TestMergeBatchRRSets_CaseVariantExisting moved with the helper to the
// dnsops package as TestMergeRRSets_CaseVariantExisting — see
// internal/dnsops/batch_helpers_test.go.)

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
