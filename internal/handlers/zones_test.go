package handlers

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/babykart/gozone/internal/middleware"
	"github.com/babykart/gozone/internal/models"
	"github.com/babykart/gozone/internal/pdns"
	"github.com/babykart/gozone/internal/testutil"
)

func TestListZones(t *testing.T) {
	t.Parallel()
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/servers/localhost/zones" {
			w.Write([]byte(`[{"id":"example.com","name":"example.com","kind":"Native"}]`))
		} else {
			w.Write([]byte(`[]`))
		}
	})
	defer pdnsSrv.Close()

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/zones", nil)
	r = r.WithContext(ctx)
	h.ListZones(w, r)

	if w.Code != http.StatusOK {
		t.Errorf("expected 200, got %d", w.Code)
	}
}

func TestListZones_Empty(t *testing.T) {
	t.Parallel()
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`[]`))
	})
	defer pdnsSrv.Close()

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/zones", nil)
	r = r.WithContext(ctx)
	h.ListZones(w, r)

	if w.Code != http.StatusOK {
		t.Errorf("expected 200, got %d", w.Code)
	}
}

func TestCreateZonePage(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/zones/new", nil)
	r = r.WithContext(ctx)
	h.CreateZonePage(w, r)

	if w.Code != http.StatusOK {
		t.Errorf("expected 200, got %d", w.Code)
	}
	for _, kind := range []string{"Native", "Master", "Slave", "Producer", "Consumer"} {
		if !strings.Contains(w.Body.String(), kind) {
			t.Errorf("expected zone kind %q in body, got %q", kind, w.Body.String())
		}
	}
}

func TestCreateZone_Success(t *testing.T) {
	t.Parallel()
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("expected POST, got %s", r.Method)
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		json.NewEncoder(w).Encode(models.Zone{ID: "newzone.com", Name: "newzone.com", Kind: "Native"})
	})
	defer pdnsSrv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	body := "name=newzone.com&kind=Native"
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/create", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r = r.WithContext(ctx)
	h.CreateZone(w, r)

	if w.Code != http.StatusSeeOther {
		t.Errorf("expected redirect 303, got %d", w.Code)
	}

	// Activity log should exist
	var count int
	h.DB.QueryRow("SELECT COUNT(*) FROM activity_logs WHERE action='create_zone'").Scan(&count)
	if count != 1 {
		t.Errorf("expected 1 activity log, got %d", count)
	}
}

// TestCreateZone_NormalizesNameAndNameservers is the regression test for the
// bug where a zone name or nameserver entered without a trailing dot (e.g.
// "example.com") was forwarded to PowerDNS as-is, causing a PDNS error. The
// handler must canonicalise both the zone name and each nameserver to
// lowercase + trailing dot before sending the request.
func TestCreateZone_NormalizesNameAndNameservers(t *testing.T) {
	t.Parallel()
	var sent models.ZoneCreateRequest
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		json.NewDecoder(r.Body).Decode(&sent)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		json.NewEncoder(w).Encode(models.Zone{ID: sent.Name, Name: sent.Name, Kind: sent.Kind})
	})
	defer pdnsSrv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	body := "name=Example.COM&kind=Native&nameservers=ns1.example.com,ns2.example.com"
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/create", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r = r.WithContext(ctx)
	h.CreateZone(w, r)

	if w.Code != http.StatusSeeOther {
		t.Fatalf("expected redirect 303, got %d (%s)", w.Code, w.Body.String())
	}
	if sent.Name != "example.com." {
		t.Errorf("PDNS received name=%q, want %q (lowercase + trailing dot)", sent.Name, "example.com.")
	}
	if len(sent.Nameservers) != 2 {
		t.Fatalf("expected 2 nameservers, got %d", len(sent.Nameservers))
	}
	if sent.Nameservers[0] != "ns1.example.com." {
		t.Errorf("PDNS received ns[0]=%q, want %q", sent.Nameservers[0], "ns1.example.com.")
	}
	if sent.Nameservers[1] != "ns2.example.com." {
		t.Errorf("PDNS received ns[1]=%q, want %q", sent.Nameservers[1], "ns2.example.com.")
	}
}

// TestCreateZone_PurgesStaleGroupGrants pins the recreate contract on the web
// path: a successful create immediately drops any lingering grant rows for the
// canonical zone id, while a failed PowerDNS create leaves existing grants
// untouched.
func TestCreateZone_PurgesStaleGroupGrants(t *testing.T) {
	t.Parallel()

	seedGrant := func(t *testing.T, h *Handler, zone string) {
		t.Helper()
		gid := insertReturnID(t, h.DB, "INSERT INTO zone_groups (name, description) VALUES ('grp-"+zone+"', '')")
		if _, err := h.DB.Exec("INSERT INTO zone_group_zones (group_id, zone_id) VALUES (?, ?)", gid, zone); err != nil {
			t.Fatalf("seed grant for %s: %v", zone, err)
		}
	}
	countGrants := func(t *testing.T, h *Handler, zone string) int {
		t.Helper()
		var n int
		if err := h.DB.QueryRow("SELECT COUNT(*) FROM zone_group_zones WHERE zone_id = ?", zone).Scan(&n); err != nil {
			t.Fatalf("count grants for %s: %v", zone, err)
		}
		return n
	}

	t.Run("purges stale grants on success", func(t *testing.T) {
		h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				t.Errorf("expected POST, got %s", r.Method)
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			json.NewEncoder(w).Encode(models.Zone{ID: "back.example.com.", Name: "back.example.com.", Kind: "Native"})
		})
		defer pdnsSrv.Close()

		testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)
		seedGrant(t, h, "back.example.com.")

		user := &models.User{ID: 1, Username: "admin", Role: "admin"}
		ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

		body := "name=back.example.com&kind=Native"
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodPost, "/zones/create", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		h.CreateZone(w, r.WithContext(ctx))

		if w.Code != http.StatusSeeOther {
			t.Fatalf("expected redirect 303, got %d (%s)", w.Code, w.Body.String())
		}
		if n := countGrants(t, h, "back.example.com."); n != 0 {
			t.Errorf("group grants must be purged at create time, %d rows linger", n)
		}

		var auditCount int
		h.DB.QueryRow("SELECT COUNT(*) FROM activity_logs WHERE action='create_zone' AND zone_id='back.example.com.'").Scan(&auditCount)
		if auditCount != 1 {
			t.Errorf("expected 1 create_zone audit row, got %d", auditCount)
		}
	})

	t.Run("keeps grants when PDNS create fails", func(t *testing.T) {
		h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusInternalServerError)
		})
		defer pdnsSrv.Close()

		testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)
		seedGrant(t, h, "back.example.com.")

		user := &models.User{ID: 1, Username: "admin", Role: "admin"}
		ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

		body := "name=back.example.com&kind=Native"
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodPost, "/zones/create", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		h.CreateZone(w, r.WithContext(ctx))

		if w.Code != http.StatusInternalServerError {
			t.Fatalf("expected 500 on PDNS failure, got %d", w.Code)
		}
		if n := countGrants(t, h, "back.example.com."); n != 1 {
			t.Errorf("failed create must not purge existing grants, got %d rows", n)
		}
	})
}

// TestCreateZone_RejectsInvalidTemplateBeforeCreation pins the template
// validation order: a selected template that is not a valid ID, no longer
// exists, or has no records must fail BEFORE the zone is created — not
// leave a zone without the expected records and redirect to success.
func TestCreateZone_RejectsInvalidTemplateBeforeCreation(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name        string
		templateID  string
		seedRecords bool
		wantMessage string
	}{
		{
			name:        "non-numeric template id",
			templateID:  "abc",
			wantMessage: "Invalid template selection",
		},
		{
			name:        "template deleted between render and submit",
			templateID:  "99999",
			wantMessage: "no longer exists",
		},
		{
			name:        "template without records",
			templateID:  "", // filled with the seeded empty template below
			wantMessage: "has no records",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			created := false
			h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
				created = true
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusCreated)
				json.NewEncoder(w).Encode(models.Zone{ID: "newzone.com.", Name: "newzone.com.", Kind: "Native"})
			})
			defer pdnsSrv.Close()

			testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)

			templateID := tc.templateID
			if tc.name == "template without records" {
				templateID = strconv.FormatInt(seedTemplate(t, h, "empty-tmpl", ""), 10)
			}

			user := &models.User{ID: 1, Username: "admin", Role: "admin"}
			ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

			body := "name=newzone.com&kind=Native&template_id=" + templateID
			w := httptest.NewRecorder()
			r := httptest.NewRequest(http.MethodPost, "/zones/create", strings.NewReader(body))
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			r = r.WithContext(ctx)
			h.CreateZone(w, r)

			if created {
				t.Error("the zone must not be created when the selected template is invalid")
			}
			if !strings.Contains(w.Body.String(), tc.wantMessage) {
				t.Errorf("expected message %q, got: %s", tc.wantMessage, w.Body.String())
			}
			var count int
			h.DB.QueryRow("SELECT COUNT(*) FROM activity_logs WHERE action='create_zone'").Scan(&count)
			if count != 0 {
				t.Errorf("an invalid template selection must not log create_zone, got %d rows", count)
			}
		})
	}
}

// TestCreateZone_WithTemplateAppliesRecords is the positive control: a valid
// template still applies its records after the zone is created. The apply
// goes through dnsops.CreateRecordsBatch, which fetches and merges with the
// zone's records and writes ONE batch audit row — no separate apply_template
// row.
func TestCreateZone_WithTemplateAppliesRecords(t *testing.T) {
	t.Parallel()
	var sent []models.RRSet
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.Method {
		case http.MethodPost:
			w.WriteHeader(http.StatusCreated)
			json.NewEncoder(w).Encode(models.Zone{ID: "newzone.com.", Name: "newzone.com.", Kind: "Native"})
		case http.MethodGet:
			// CreateRecordsBatch fetches the zone's current RRSets before merging.
			json.NewEncoder(w).Encode(map[string]any{"rrsets": []models.RRSet{}})
		case http.MethodPatch:
			var payload struct {
				RRSets []models.RRSet `json:"rrsets"`
			}
			if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
				t.Errorf("decode PATCH body: %v", err)
			}
			sent = payload.RRSets
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusInternalServerError)
		}
	})
	defer pdnsSrv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)

	templateID := seedTemplate(t, h, "apply-on-create", "")
	// Two records on the SAME name/type: grouping collapses them into ONE
	// RRSet with two records, so the audited record count (2) is distinct
	// from the RRSet count (1) — an implementation counting groups instead
	// of records fails this test.
	seedTemplateRecord(t, h, templateID, "@", "A", "192.0.2.1", 3600)
	seedTemplateRecord(t, h, templateID, "@", "A", "192.0.2.2", 3600)

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	body := "name=newzone.com&kind=Native&template_id=" + strconv.FormatInt(templateID, 10)
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/create", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r = r.WithContext(ctx)
	h.CreateZone(w, r)

	if w.Code != http.StatusSeeOther {
		t.Fatalf("expected redirect 303, got %d (%s)", w.Code, w.Body.String())
	}
	if len(sent) != 1 || sent[0].Type != "A" || len(sent[0].Records) != 2 {
		t.Fatalf("expected the template's 2 A records to be applied in one PATCH RRSet, got %+v", sent)
	}

	// Applying a template on zone creation delegates to CreateRecordsBatch,
	// which writes ONE batch audit row carrying the template label and the
	// applied RECORD count (2 — the sum of the records across the merged
	// RRSets, not the RRSet group count), alongside the create_zone row.
	// No separate apply_template row may be written.
	var applyCount, createCount, totalCount int
	var details string
	if err := h.DB.QueryRow("SELECT COUNT(*) FROM activity_logs WHERE action='apply_template' AND zone_id='newzone.com.'").Scan(&applyCount); err != nil {
		t.Fatalf("count apply_template rows: %v", err)
	}
	if applyCount != 0 {
		t.Errorf("expected no separate apply_template audit row on CreateZone, got %d", applyCount)
	}
	if err := h.DB.QueryRow("SELECT COUNT(*) FROM activity_logs WHERE action='create_zone' AND zone_id='newzone.com.'").Scan(&createCount); err != nil {
		t.Fatalf("count create_zone rows: %v", err)
	}
	if createCount != 1 {
		t.Errorf("expected 1 create_zone row, got %d", createCount)
	}
	if err := h.DB.QueryRow("SELECT COUNT(*) FROM activity_logs WHERE zone_id='newzone.com.'").Scan(&totalCount); err != nil {
		t.Fatalf("count zone activity rows: %v", err)
	}
	if totalCount != 2 {
		t.Fatalf("expected 2 activity rows (create_zone + batch journal), got %d", totalCount)
	}
	if err := h.DB.QueryRow("SELECT details FROM activity_logs WHERE zone_id='newzone.com.' AND action <> 'create_zone'").Scan(&details); err != nil {
		t.Fatalf("read batch journal row: %v", err)
	}
	if !strings.Contains(details, "apply-on-create") {
		t.Errorf("batch journal details must contain the template label, got: %s", details)
	}
	if !regexp.MustCompile(`\b2\b`).MatchString(details) {
		t.Errorf("batch journal details must contain the applied record count 2, got: %s", details)
	}
}

// TestCreateZone_TemplateMergePreservesFormRecords pins the CreateZone +
// template merge contract: the form's nameservers (provisioned by PowerDNS at
// zone creation) must survive the template apply, the template's NS records
// are merged alongside them, and the template's SOA is skipped because a newly
// created zone already has its provisioned SOA. No separate apply_template
// audit row is written beyond the CreateRecordsBatch journal.
func TestCreateZone_TemplateMergePreservesFormRecords(t *testing.T) {
	t.Parallel()
	const zoneID = "mergezone.com."

	var (
		mu          sync.Mutex
		createCalls int
		createReq   models.ZoneCreateRequest
		patchCalls  int
	)
	// zoneRRSets simulates the PowerDNS zone's RRSet table: CreateZone
	// provisions the SOA + form NS, and each PATCH REPLACEs the touched RRSets.
	zoneRRSets := map[string]models.RRSet{}

	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/servers/localhost/zones":
			createCalls++
			if err := json.NewDecoder(r.Body).Decode(&createReq); err != nil {
				t.Errorf("decode create request: %v", err)
			}
			soa := models.RRSet{
				Name: zoneID,
				Type: "SOA",
				TTL:  3600,
				Records: []models.RecordInfo{
					{Content: "ns1.form.example. hostmaster.mergezone.com. 1 10800 3600 604800 3600"},
				},
			}
			ns := models.RRSet{
				Name: zoneID,
				Type: "NS",
				TTL:  86400,
				Records: []models.RecordInfo{
					{Content: "ns1.form.example."},
					{Content: "ns2.form.example."},
				},
			}
			zoneRRSets[soa.Name+"|"+soa.Type] = soa
			zoneRRSets[ns.Name+"|"+ns.Type] = ns
			w.WriteHeader(http.StatusCreated)
			json.NewEncoder(w).Encode(models.Zone{ID: zoneID, Name: zoneID, Kind: "Native"})
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/servers/localhost/zones/"+zoneID:
			rrsets := make([]models.RRSet, 0, len(zoneRRSets))
			for _, rr := range zoneRRSets {
				rrsets = append(rrsets, rr)
			}
			json.NewEncoder(w).Encode(map[string]any{"rrsets": rrsets})
		case r.Method == http.MethodPatch && r.URL.Path == "/api/v1/servers/localhost/zones/"+zoneID:
			patchCalls++
			var payload struct {
				RRSets []models.RRSet `json:"rrsets"`
			}
			if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
				t.Errorf("decode PATCH body: %v", err)
			}
			for _, rr := range payload.RRSets {
				zoneRRSets[rr.Name+"|"+rr.Type] = rr
			}
			w.WriteHeader(http.StatusNoContent)
		default:
			t.Errorf("unexpected PDNS call %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusInternalServerError)
		}
	})
	defer pdnsSrv.Close()

	admin := seedAdminUser(t, h)

	templateID := seedTemplate(t, h, "merge-on-create", "")
	seedTemplateRecord(t, h, templateID, "@", "SOA",
		"ns1.template.example. hostmaster.mergezone.com. 9 10800 3600 604800 3600", 3600)
	seedTemplateRecord(t, h, templateID, "@", "NS", "ns1.template.example.", 86400)

	form := url.Values{
		"name":        {"mergezone.com"},
		"kind":        {"Native"},
		"nameservers": {"ns1.form.example.,ns2.form.example."},
		"template_id": {strconv.FormatInt(templateID, 10)},
	}
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/create", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	h.CreateZone(w, withUserContext(r, admin))

	if w.Code != http.StatusSeeOther {
		t.Fatalf("expected 303 redirect, got %d (%s)", w.Code, w.Body.String())
	}

	mu.Lock()
	defer mu.Unlock()
	if createCalls != 1 {
		t.Fatalf("expected 1 zone creation POST, got %d", createCalls)
	}
	if len(createReq.Nameservers) != 2 {
		t.Fatalf("expected the 2 form nameservers in the create request, got %+v", createReq.Nameservers)
	}
	if patchCalls != 1 {
		t.Fatalf("expected 1 template-apply PATCH, got %d", patchCalls)
	}

	nsRR, ok := zoneRRSets[zoneID+"|NS"]
	if !ok {
		t.Fatal("final zone state has no NS RRSet")
	}
	gotNS := map[string]bool{}
	for _, rec := range nsRR.Records {
		gotNS[rec.Content] = true
	}
	for _, want := range []string{"ns1.form.example.", "ns2.form.example.", "ns1.template.example."} {
		if !gotNS[want] {
			t.Errorf("final NS RRSet missing %q: the template apply must merge, not overwrite form NS (got %+v)", want, nsRR.Records)
		}
	}
	if len(nsRR.Records) != 3 {
		t.Errorf("final NS RRSet has %d records, want 3 (2 form + 1 template): %+v", len(nsRR.Records), nsRR.Records)
	}

	soaRR, ok := zoneRRSets[zoneID+"|SOA"]
	if !ok {
		t.Fatal("final zone state has no SOA RRSet")
	}
	if len(soaRR.Records) != 1 {
		t.Fatalf("expected exactly 1 SOA record, got %d: %+v", len(soaRR.Records), soaRR.Records)
	}
	if got := soaRR.Records[0].Content; !strings.HasPrefix(got, "ns1.form.example. ") {
		t.Errorf("template SOA must be skipped when the zone already has an SOA; got %q", got)
	}

	var applyTemplateRows, createZoneRows, totalRows int
	if err := h.DB.QueryRow("SELECT COUNT(*) FROM activity_logs WHERE action='apply_template'").Scan(&applyTemplateRows); err != nil {
		t.Fatalf("count apply_template rows: %v", err)
	}
	if err := h.DB.QueryRow("SELECT COUNT(*) FROM activity_logs WHERE action='create_zone' AND zone_id=?", zoneID).Scan(&createZoneRows); err != nil {
		t.Fatalf("count create_zone rows: %v", err)
	}
	if err := h.DB.QueryRow("SELECT COUNT(*) FROM activity_logs").Scan(&totalRows); err != nil {
		t.Fatalf("count total activity rows: %v", err)
	}
	if applyTemplateRows != 0 {
		t.Errorf("CreateZone must not write a separate apply_template audit row (CreateRecordsBatch journals), got %d", applyTemplateRows)
	}
	if createZoneRows != 1 {
		t.Errorf("expected 1 create_zone audit row, got %d", createZoneRows)
	}
	if totalRows != 2 {
		t.Errorf("expected 2 activity rows (create_zone + the batch record journal), got %d", totalRows)
	}
}

// TestCreateZone_TemplateApplyFailureNoAuditRow pins the partial-failure
// contract: when the zone is created but applying the template fails, the
// response is the 500 partial-failure page, activity_logs holds the
// create_zone row, and NO apply_template row is written for a template that
// never landed.
func TestCreateZone_TemplateApplyFailureNoAuditRow(t *testing.T) {
	t.Parallel()
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.Method {
		case http.MethodPost:
			w.WriteHeader(http.StatusCreated)
			json.NewEncoder(w).Encode(models.Zone{ID: "failzone.com.", Name: "failzone.com.", Kind: "Native"})
		default:
			// PATCH (record creation) fails.
			w.WriteHeader(http.StatusInternalServerError)
		}
	})
	defer pdnsSrv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)

	templateID := seedTemplate(t, h, "failing-template", "")
	seedTemplateRecord(t, h, templateID, "@", "A", "192.0.2.1", 3600)

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	body := "name=failzone.com&kind=Native&template_id=" + strconv.FormatInt(templateID, 10)
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/create", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	h.CreateZone(w, r.WithContext(ctx))

	if w.Code != http.StatusInternalServerError {
		t.Fatalf("expected the 500 partial-failure response, got %d (%s)", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), "applying the template failed") {
		t.Errorf("expected the partial-failure message, got: %s", w.Body.String())
	}

	var createCount, applyCount int
	h.DB.QueryRow("SELECT COUNT(*) FROM activity_logs WHERE action='create_zone' AND zone_id='failzone.com.'").Scan(&createCount)
	h.DB.QueryRow("SELECT COUNT(*) FROM activity_logs WHERE action='apply_template' AND zone_id='failzone.com.'").Scan(&applyCount)
	if createCount != 1 {
		t.Errorf("expected 1 create_zone row, got %d", createCount)
	}
	if applyCount != 0 {
		t.Errorf("a failed template apply must not log apply_template, got %d rows", applyCount)
	}
}

// TestCreateZone_SlaveRequiresMasters pins the Slave contract on the web
// form: a Slave zone submitted without masters must be refused before any
// PowerDNS call, and valid masters must be forwarded in the create request.
func TestCreateZone_SlaveRequiresMasters(t *testing.T) {
	t.Parallel()
	var sent models.ZoneCreateRequest
	var createCalls int
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		createCalls++
		json.NewDecoder(r.Body).Decode(&sent)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		json.NewEncoder(w).Encode(models.Zone{ID: sent.Name, Name: sent.Name, Kind: sent.Kind})
	})
	defer pdnsSrv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)
	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	post := func(body string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodPost, "/zones/create", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		h.CreateZone(w, r.WithContext(ctx))
		return w
	}

	// Slave without masters: refused, no PowerDNS call.
	w := post("name=slave.example.com&kind=Slave")
	if w.Code == http.StatusSeeOther {
		t.Fatal("Slave without masters must not redirect to success")
	}
	if createCalls != 0 {
		t.Fatal("Slave without masters must be refused before any PowerDNS call")
	}
	if !strings.Contains(w.Body.String(), "at least one master") {
		t.Errorf("expected the masters-required message, got: %s", w.Body.String())
	}

	// Slave with masters: created and forwarded.
	w = post("name=slave.example.com&kind=Slave&masters=192.0.2.53,%202001:db8::53")
	if w.Code != http.StatusSeeOther {
		t.Fatalf("expected redirect 303, got %d (%s)", w.Code, w.Body.String())
	}
	if len(sent.Masters) != 2 || sent.Masters[0] != "192.0.2.53" || sent.Masters[1] != "2001:db8::53" {
		t.Errorf("masters not forwarded to PowerDNS: %+v", sent.Masters)
	}

	// A hostname as master is refused.
	w = post("name=slave.example.com&kind=Slave&masters=ns1.example.com.")
	if w.Code == http.StatusSeeOther {
		t.Fatal("a hostname as master must be refused")
	}
}

func TestCreateZone_NonAdmin(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)

	user := &models.User{ID: 1, Username: "user", Role: "user"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/create", strings.NewReader("name=test.com"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r = r.WithContext(ctx)
	middleware.RequireAdmin(http.HandlerFunc(h.CreateZone)).ServeHTTP(w, r)

	if w.Code != http.StatusForbidden {
		t.Errorf("expected 403, got %d", w.Code)
	}
}

func TestCreateZone_EmptyName(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/create", strings.NewReader("name="))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r = r.WithContext(ctx)
	h.CreateZone(w, r)

	if w.Code != http.StatusBadRequest {
		t.Errorf("expected 400, got %d", w.Code)
	}
}

func TestDeleteZone_Success(t *testing.T) {
	t.Parallel()
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodDelete {
			t.Errorf("expected DELETE, got %s", r.Method)
		}
		w.WriteHeader(http.StatusNoContent)
	})
	defer pdnsSrv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/delete", strings.NewReader("zone_id=example.com"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r = r.WithContext(ctx)
	h.DeleteZone(w, r)

	if w.Code != http.StatusSeeOther {
		t.Errorf("expected redirect 303, got %d", w.Code)
	}

	var count int
	h.DB.QueryRow("SELECT COUNT(*) FROM activity_logs WHERE action='delete_zone'").Scan(&count)
	if count != 1 {
		t.Errorf("expected 1 activity log, got %d", count)
	}
}

// TestDeleteZone_PurgesGroupGrants is the stale-grant regression: deleting a
// zone used to leave its zone_group_zones rows until the hourly
// reconciliation, so a zone recreated under the same name within that window
// silently restored the old groups' access to the NEW zone. Every delete
// path (web single, web bulk, REST API) must purge the grants immediately.
func TestDeleteZone_PurgesGroupGrants(t *testing.T) {
	t.Parallel()
	seedGrant := func(t *testing.T, h *Handler, zone string) {
		t.Helper()
		gid := insertReturnID(t, h.DB, "INSERT INTO zone_groups (name, description) VALUES ('grp-"+zone+"', '')")
		h.DB.Exec("INSERT INTO zone_group_zones (group_id, zone_id) VALUES (?, ?)", gid, zone)
		var n int
		h.DB.QueryRow("SELECT COUNT(*) FROM zone_group_zones WHERE zone_id = ?", zone).Scan(&n)
		if n != 1 {
			t.Fatalf("seed grant for %s: got %d rows", zone, n)
		}
	}
	countGrants := func(t *testing.T, h *Handler, zone string) int {
		t.Helper()
		var n int
		h.DB.QueryRow("SELECT COUNT(*) FROM zone_group_zones WHERE zone_id = ?", zone).Scan(&n)
		return n
	}

	pdnsMock := func(t *testing.T) testutil.PDNSHandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodDelete {
				w.WriteHeader(http.StatusNoContent)
				return
			}
			t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}

	t.Run("web single delete", func(t *testing.T) {
		h, srv := newTestHandlerWithPDNS(t, pdnsMock(t))
		defer srv.Close()
		seedGrant(t, h, "gone.example.com.")

		user := &models.User{ID: 1, Username: "admin", Role: "admin"}
		ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodPost, "/zones/delete", strings.NewReader("zone_id=gone.example.com"))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		h.DeleteZone(w, r.WithContext(ctx))

		if w.Code != http.StatusSeeOther {
			t.Fatalf("expected 303, got %d", w.Code)
		}
		if n := countGrants(t, h, "gone.example.com."); n != 0 {
			t.Errorf("group grants must be purged at delete time, %d rows linger", n)
		}
	})

	t.Run("web bulk delete", func(t *testing.T) {
		h, srv := newTestHandlerWithPDNS(t, pdnsMock(t))
		defer srv.Close()
		seedGrant(t, h, "bulk1.example.com.")
		seedGrant(t, h, "bulk2.example.com.")

		user := &models.User{ID: 1, Username: "admin", Role: "admin"}
		ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodPost, "/zones/bulk-delete", strings.NewReader("zone_id=bulk1.example.com&zone_id=bulk2.example.com"))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		h.BulkDeleteZones(w, r.WithContext(ctx))

		if w.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d", w.Code)
		}
		for _, zone := range []string{"bulk1.example.com.", "bulk2.example.com."} {
			if n := countGrants(t, h, zone); n != 0 {
				t.Errorf("group grants for %s must be purged at delete time, %d rows linger", zone, n)
			}
		}
	})

	t.Run("rest api delete", func(t *testing.T) {
		h, srv := newTestHandlerWithPDNS(t, pdnsMock(t))
		defer srv.Close()
		seedGrant(t, h, "api.example.com.")

		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodDelete, "/api/v1/zones/api.example.com", nil)
		r.SetPathValue("zone_id", "api.example.com")
		h.APIDeleteZone(w, withTestAdmin(t, h, r))

		if w.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d", w.Code)
		}
		if n := countGrants(t, h, "api.example.com."); n != 0 {
			t.Errorf("group grants must be purged at delete time, %d rows linger", n)
		}
	})
}

func TestDeleteZone_NonAdmin(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)

	user := &models.User{ID: 1, Username: "user", Role: "user"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/delete", strings.NewReader("zone_id=example.com"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r = r.WithContext(ctx)
	middleware.RequireAdmin(http.HandlerFunc(h.DeleteZone)).ServeHTTP(w, r)

	if w.Code != http.StatusForbidden {
		t.Errorf("expected 403, got %d", w.Code)
	}
}

func TestDeleteZone_EmptyID(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/delete", strings.NewReader("zone_id="))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r = r.WithContext(ctx)
	h.DeleteZone(w, r)

	if w.Code != http.StatusSeeOther {
		t.Errorf("expected redirect 303, got %d", w.Code)
	}
}

// TestDeleteZone_RejectsInvalidZoneID pins the form-path guard: the delete
// form carries zone_id as form data (no {zone_id} route segment), so the
// middleware validation never sees it — a dot-only or empty-label id must be
// rejected before the service builds a PowerDNS path like
// /servers/<id>/zones/... (a reverse proxy may resolve the dot segment). The
// whitespace-padded case pins the order: canonicalization (which trims)
// happens BEFORE the shape check, or " .. " would normalize to ".." and slip
// through.
func TestDeleteZone_RejectsInvalidZoneID(t *testing.T) {
	t.Parallel()
	var pdnsHits int
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		pdnsHits++
		w.WriteHeader(http.StatusNoContent)
	})
	defer pdnsSrv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	for _, zoneID := range []string{"..", ".", "example..com", " .", " .. "} {
		w := httptest.NewRecorder()
		form := url.Values{"zone_id": {zoneID}}.Encode()
		r := httptest.NewRequest(http.MethodPost, "/zones/delete", strings.NewReader(form))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r = r.WithContext(ctx)
		h.DeleteZone(w, r)

		if w.Code == http.StatusSeeOther {
			t.Errorf("zone_id %q must not be accepted (got a success redirect)", zoneID)
		}
	}
	if pdnsHits != 0 {
		t.Errorf("PowerDNS must never see an invalid zone id, got %d calls", pdnsHits)
	}
}

// TestBulkDeleteZones_RejectsInvalidZoneID pins the same guard on the bulk
// JSON path: one invalid checkbox value fails the whole request with a 400
// instead of building a traversal-looking PowerDNS path for it.
func TestBulkDeleteZones_RejectsInvalidZoneID(t *testing.T) {
	t.Parallel()
	var pdnsHits int
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		pdnsHits++
		w.WriteHeader(http.StatusNoContent)
	})
	defer pdnsSrv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/bulk-delete", strings.NewReader("zone_id=example.com&zone_id=.."))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r = r.WithContext(ctx)
	h.BulkDeleteZones(w, r)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d: %s", w.Code, w.Body.String())
	}
	if pdnsHits != 0 {
		t.Errorf("PowerDNS must never see an invalid zone id, got %d calls", pdnsHits)
	}
}

func TestBulkDeleteZones_Success(t *testing.T) {
	t.Parallel()
	var deletedPaths []string
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
			deletedPaths = append(deletedPaths, r.URL.Path)
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	})
	defer pdnsSrv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)
	ctx := context.WithValue(context.Background(), middleware.UserContextKey,
		&models.User{ID: 1, Username: "admin", Role: "admin"})

	// Three selected, one duplicated — dedupe must collapse it to 3 deletes.
	body := "zone_id=a.example.com&zone_id=b.example.com&zone_id=c.example.com&zone_id=a.example.com"
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/bulk-delete", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r = r.WithContext(ctx)
	h.BulkDeleteZones(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}
	var resp struct {
		Deleted int      `json:"deleted"`
		Failed  []string `json:"failed"`
	}
	if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if resp.Deleted != 3 || len(resp.Failed) != 0 {
		t.Errorf("expected deleted=3 failed=[], got %+v", resp)
	}
	if len(deletedPaths) != 3 {
		t.Errorf("expected 3 PDNS DELETE calls, got %d (%v)", len(deletedPaths), deletedPaths)
	}

	var count int
	h.DB.QueryRow("SELECT COUNT(*) FROM activity_logs WHERE action='delete_zone'").Scan(&count)
	if count != 3 {
		t.Errorf("expected 3 delete_zone activity logs, got %d", count)
	}
}

func TestBulkDeleteZones_PartialFailure(t *testing.T) {
	t.Parallel()
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
			if strings.Contains(r.URL.Path, "boom.example.com") {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	})
	defer pdnsSrv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)
	ctx := context.WithValue(context.Background(), middleware.UserContextKey,
		&models.User{ID: 1, Username: "admin", Role: "admin"})

	body := "zone_id=ok.example.com&zone_id=boom.example.com"
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/bulk-delete", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r = r.WithContext(ctx)
	h.BulkDeleteZones(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 (best-effort), got %d", w.Code)
	}
	var resp struct {
		Deleted int      `json:"deleted"`
		Failed  []string `json:"failed"`
	}
	if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if resp.Deleted != 1 || len(resp.Failed) != 1 || resp.Failed[0] != "boom.example.com." {
		t.Errorf("expected deleted=1 failed=[boom.example.com.], got %+v", resp)
	}

	// Only the successful zone is logged.
	var count int
	h.DB.QueryRow("SELECT COUNT(*) FROM activity_logs WHERE action='delete_zone'").Scan(&count)
	if count != 1 {
		t.Errorf("expected 1 delete_zone activity log (success only), got %d", count)
	}
}

// TestBulkDeleteZones_DedupesCanonicalSpellings locks the normalize-before-
// dedupe contract: two spellings of the same zone ("Dup.EXAMPLE.com" and
// "dup.example.com.") must collapse into exactly one PowerDNS DELETE and one
// audit row keyed on the canonical zone ID.
func TestBulkDeleteZones_DedupesCanonicalSpellings(t *testing.T) {
	t.Parallel()
	var deletePaths []string
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
			deletePaths = append(deletePaths, r.URL.Path)
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	})
	defer pdnsSrv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)
	ctx := context.WithValue(context.Background(), middleware.UserContextKey,
		&models.User{ID: 1, Username: "admin", Role: "admin"})

	body := "zone_id=Dup.EXAMPLE.com&zone_id=dup.example.com."
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/bulk-delete", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r = r.WithContext(ctx)
	h.BulkDeleteZones(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}
	var resp struct {
		Deleted int      `json:"deleted"`
		Failed  []string `json:"failed"`
	}
	if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if resp.Deleted != 1 || len(resp.Failed) != 0 {
		t.Errorf("expected deleted=1 failed=[], got %+v", resp)
	}
	if len(deletePaths) != 1 {
		t.Fatalf("expected exactly 1 PDNS DELETE, got %d (%v)", len(deletePaths), deletePaths)
	}
	if !strings.HasSuffix(deletePaths[0], "/zones/dup.example.com.") {
		t.Errorf("PDNS DELETE path = %q, want suffix /zones/dup.example.com.", deletePaths[0])
	}

	var count int
	if err := h.DB.QueryRow(
		"SELECT COUNT(*) FROM activity_logs WHERE action='delete_zone'").Scan(&count); err != nil {
		t.Fatalf("audit count: %v", err)
	}
	if count != 1 {
		t.Errorf("expected exactly 1 audit row, got %d", count)
	}
	// Portable scalar read (no GROUP BY): SQLite, MySQL and PostgreSQL agree.
	var zoneID string
	if err := h.DB.QueryRow(
		"SELECT zone_id FROM activity_logs WHERE action='delete_zone'").Scan(&zoneID); err != nil {
		t.Fatalf("audit zone_id: %v", err)
	}
	if zoneID != "dup.example.com." {
		t.Errorf("audit zone_id = %q, want dup.example.com.", zoneID)
	}
}

func TestBulkDeleteZones_NoSelection(t *testing.T) {
	t.Parallel()
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("PDNS should not be called for an empty selection")
	})
	defer pdnsSrv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)
	ctx := context.WithValue(context.Background(), middleware.UserContextKey,
		&models.User{ID: 1, Username: "admin", Role: "admin"})

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/bulk-delete", strings.NewReader(""))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r = r.WithContext(ctx)
	h.BulkDeleteZones(w, r)

	if w.Code != http.StatusBadRequest {
		t.Errorf("expected 400 for empty selection, got %d", w.Code)
	}
}

// TestDeleteZone_CanonicalizesFormValue is the web single-delete half of the
// single-canonicalization contract: the form value must reach PowerDNS, the
// audit trail and the grant purge as the canonical "example.com." — and the
// audit details must carry the "via Web" source label, because the handler
// delegates to dnsops.Service.DeleteZone.
func TestDeleteZone_CanonicalizesFormValue(t *testing.T) {
	t.Parallel()
	var deletePath string
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
			deletePath = r.URL.Path
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	})
	defer pdnsSrv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/delete", strings.NewReader("zone_id=Example.COM"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r = r.WithContext(ctx)
	h.DeleteZone(w, r)

	if w.Code != http.StatusSeeOther {
		t.Fatalf("expected redirect 303, got %d", w.Code)
	}
	if !strings.HasSuffix(deletePath, "/zones/example.com.") {
		t.Errorf("PDNS DELETE path = %q, want suffix /zones/example.com.", deletePath)
	}

	var zoneID, details string
	if err := h.DB.QueryRow(
		`SELECT zone_id, details FROM activity_logs WHERE action='delete_zone'`).Scan(&zoneID, &details); err != nil {
		t.Fatalf("audit row: %v", err)
	}
	if zoneID != "example.com." {
		t.Errorf("audit zone_id = %q, want example.com.", zoneID)
	}
	if details != "Deleted zone example.com. via Web" {
		t.Errorf("audit details = %q, want %q", details, "Deleted zone example.com. via Web")
	}
}

func TestViewZone(t *testing.T) {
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
	r := httptest.NewRequest(http.MethodGet, "/zones/example.com", nil)
	r.SetPathValue("zone_id", "example.com")
	r = r.WithContext(ctx)
	h.ViewZone(w, r)

	if w.Code != http.StatusOK {
		t.Errorf("expected 200, got %d", w.Code)
	}
}

func TestViewZone_DoesNotFetchServerInfo(t *testing.T) {
	t.Parallel()
	var mu sync.Mutex
	var paths []string

	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		paths = append(paths, r.URL.Path)
		mu.Unlock()

		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasSuffix(r.URL.Path, "/metadata"), strings.HasSuffix(r.URL.Path, "/cryptokeys"):
			w.Write([]byte(`[]`))
		case strings.HasSuffix(r.URL.Path, "/zones/example.com."):
			w.Write([]byte(`{"id":"example.com.","name":"example.com.","kind":"Native","rrsets":[]}`))
		default:
			w.Write([]byte(`{"id":"localhost","type":"Server","version":"4.9.0"}`))
		}
	})
	defer pdnsSrv.Close()

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/zones/example.com.", nil)
	r.SetPathValue("zone_id", "example.com.")
	r = r.WithContext(ctx)
	h.ViewZone(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Code)
	}

	mu.Lock()
	defer mu.Unlock()
	for _, p := range paths {
		// Zone-scoped endpoints live under /servers/<id>/zones/...; the unused
		// server-info endpoint is the bare /servers/<id> path.
		if !strings.Contains(p, "/zones/") {
			t.Errorf("unexpected non-zone PDNS call to %q; ViewZone must not fetch server info", p)
		}
	}
}

// panicMetadata wraps a ZoneService and panics on GetMetadata. Used by
// TestViewZone_GoroutinePanicRecovery to verify the defer/recover guards.
type panicMetadata struct {
	pdns.ZoneService
}

func (p *panicMetadata) GetMetadata(ctx context.Context, zoneID string) ([]models.Metadata, error) {
	panic("simulated PDNS client panic")
}

// TestViewZone_GoroutinePanicRecovery is the M-BIZ3 regression test: a panic
// in any of the PDNS goroutines must be recovered, not crash the process.
// Here GetMetadata panics; ViewZone ignores metadata errors so the page must
// still render successfully. Without the recover in the goroutine this test
// would crash the test runner.
func TestViewZone_GoroutinePanicRecovery(t *testing.T) {
	t.Parallel()
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(models.Zone{
			ID: "example.com", Name: "example.com", Kind: "Native",
		})
	})
	defer pdnsSrv.Close()

	// Wrap the PDNS client so GetMetadata panics. All other methods delegate
	// to the real client.
	h.PDNS = &panicMetadata{ZoneService: h.PDNS}

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/zones/example.com", nil)
	r.SetPathValue("zone_id", "example.com")
	r = r.WithContext(ctx)
	h.ViewZone(w, r)

	// The panic must be recovered — ViewZone should still render the page.
	if w.Code != http.StatusOK {
		t.Errorf("expected 200 (panic recovered), got %d", w.Code)
	}
}

// panicZone wraps a ZoneService and panics on GetZone; panicRecords panics on
// ListRecords. Both feed TestViewZone_GoroutinePanicRecoveryFatal: the fatal
// fetch paths must convert the panic into the internal-error branch (HTTP 500
// via renderInternalError) instead of crashing the process.
type panicZone struct {
	pdns.ZoneService
}

func (p *panicZone) GetZone(ctx context.Context, zoneID string) (*models.Zone, error) {
	panic("simulated PDNS client panic")
}

type panicRecords struct {
	pdns.ZoneService
}

func (p *panicRecords) ListRecords(ctx context.Context, zoneID string) ([]models.RRSet, error) {
	panic("simulated PDNS client panic")
}

// TestViewZone_GoroutinePanicRecoveryFatal pins the fatal half of the M-BIZ3
// contract: a panic in the GetZone or ListRecords goroutines is recovered into
// the fatal error branch — renderInternalError with HTTP 500 — and never
// escapes the handler. Without the recover in the goroutine this test would
// crash the test runner.
func TestViewZone_GoroutinePanicRecoveryFatal(t *testing.T) {
	t.Parallel()
	newRequest := func(ctx context.Context) (*httptest.ResponseRecorder, *http.Request) {
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodGet, "/zones/example.com", nil)
		r.SetPathValue("zone_id", "example.com")
		r = r.WithContext(ctx)
		return w, r
	}

	t.Run("GetZone panic renders internal error", func(t *testing.T) {
		h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(models.Zone{
				ID: "example.com", Name: "example.com", Kind: "Native",
			})
		})
		defer pdnsSrv.Close()

		h.PDNS = &panicZone{ZoneService: h.PDNS}

		user := &models.User{ID: 1, Username: "admin", Role: "admin"}
		ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

		w, r := newRequest(ctx)
		h.ViewZone(w, r)

		if w.Code != http.StatusInternalServerError {
			t.Errorf("expected 500 (panic recovered into fatal branch), got %d", w.Code)
		}
	})

	t.Run("ListRecords panic renders internal error", func(t *testing.T) {
		h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(models.Zone{
				ID: "example.com", Name: "example.com", Kind: "Native",
			})
		})
		defer pdnsSrv.Close()

		h.PDNS = &panicRecords{ZoneService: h.PDNS}

		user := &models.User{ID: 1, Username: "admin", Role: "admin"}
		ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

		w, r := newRequest(ctx)
		h.ViewZone(w, r)

		if w.Code != http.StatusInternalServerError {
			t.Errorf("expected 500 (panic recovered into fatal branch), got %d", w.Code)
		}
	})
}

func TestRectifyZone_Success(t *testing.T) {
	t.Parallel()
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	defer pdnsSrv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com/rectify", nil)
	r.SetPathValue("zone_id", "example.com")
	r = r.WithContext(ctx)
	h.RectifyZone(w, r)

	if w.Code != http.StatusSeeOther {
		t.Errorf("expected 303 redirect, got %d", w.Code)
	}

	var count int
	h.DB.QueryRow("SELECT COUNT(*) FROM activity_logs WHERE action='rectify_zone'").Scan(&count)
	if count != 1 {
		t.Errorf("expected 1 activity log, got %d", count)
	}
}

// TestRectifyZone_RFC2317ZoneRedirectEscaped is the M7 regression on the zone
// tools flow: the rectify success redirect back to the zone view must
// percent-encode an RFC 2317 zone id — a raw "/" in the Location would split
// the zone id into two path segments and 404 the follow-up GET.
func TestRectifyZone_RFC2317ZoneRedirectEscaped(t *testing.T) {
	t.Parallel()
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	defer pdnsSrv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)
	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/x/rectify", nil)
	r.SetPathValue("zone_id", "0/25.2.0.192.in-addr.arpa.")
	r = r.WithContext(ctx)
	h.RectifyZone(w, r)

	if w.Code != http.StatusSeeOther {
		t.Fatalf("expected 303 redirect, got %d", w.Code)
	}
	if loc, want := w.Header().Get("Location"), "/zones/0%2F25.2.0.192.in-addr.arpa."; loc != want {
		t.Errorf("Location = %q, want the percent-encoded %q", loc, want)
	}
}

func TestRectifyZone_NonAdmin(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)

	user := &models.User{ID: 2, Username: "user", Role: "user"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com/rectify", nil)
	r.SetPathValue("zone_id", "example.com")
	r = r.WithContext(ctx)
	middleware.RequireAdmin(http.HandlerFunc(h.RectifyZone)).ServeHTTP(w, r)

	if w.Code != http.StatusForbidden {
		t.Errorf("expected 403, got %d", w.Code)
	}
}

func TestRectifyZone_PDNSError(t *testing.T) {
	t.Parallel()
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	})
	defer pdnsSrv.Close()

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com/rectify", nil)
	r.SetPathValue("zone_id", "example.com")
	r = r.WithContext(ctx)
	h.RectifyZone(w, r)

	if w.Code != http.StatusInternalServerError {
		t.Errorf("expected 500, got %d", w.Code)
	}
	if !strings.Contains(w.Body.String(), "Rectify failed") {
		t.Error("expected 'Rectify failed' in error page")
	}
}

func TestNotifyZone_Success(t *testing.T) {
	t.Parallel()
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	defer pdnsSrv.Close()

	// Seed the admin so the activity_logs FK on user_id holds.
	adminID := testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)

	user := &models.User{ID: adminID, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com/notify", nil)
	r.SetPathValue("zone_id", "example.com")
	r = r.WithContext(ctx)
	h.NotifyZone(w, r)

	if w.Code != http.StatusSeeOther {
		t.Errorf("expected 303 redirect, got %d", w.Code)
	}

	var action, zoneID string
	var userID int64
	var details string
	err := h.DB.QueryRow("SELECT action, zone_id, user_id, details FROM activity_logs WHERE action='notify_zone'").
		Scan(&action, &zoneID, &userID, &details)
	if err != nil {
		t.Fatalf("expected exactly one notify_zone activity log, query error: %v", err)
	}
	if zoneID != "example.com" {
		t.Errorf("expected audit zone_id 'example.com', got %q", zoneID)
	}
	if userID != adminID {
		t.Errorf("expected audit user_id %d, got %d", adminID, userID)
	}
	if !strings.Contains(details, "NOTIFY") {
		t.Errorf("expected audit details to mention NOTIFY, got %q", details)
	}

	var count int
	h.DB.QueryRow("SELECT COUNT(*) FROM activity_logs WHERE action='notify_zone'").Scan(&count)
	if count != 1 {
		t.Errorf("expected exactly 1 notify_zone activity log, got %d", count)
	}
}

func TestNotifyZone_NonAdmin(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)

	user := &models.User{ID: 2, Username: "user", Role: "user"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com/notify", nil)
	r.SetPathValue("zone_id", "example.com")
	r = r.WithContext(ctx)
	middleware.RequireAdmin(http.HandlerFunc(h.NotifyZone)).ServeHTTP(w, r)

	if w.Code != http.StatusForbidden {
		t.Errorf("expected 403, got %d", w.Code)
	}
}

func TestNotifyZone_PDNSError(t *testing.T) {
	t.Parallel()
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	})
	defer pdnsSrv.Close()

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com/notify", nil)
	r.SetPathValue("zone_id", "example.com")
	r = r.WithContext(ctx)
	h.NotifyZone(w, r)

	if w.Code != http.StatusInternalServerError {
		t.Errorf("expected 500, got %d", w.Code)
	}
	if !strings.Contains(w.Body.String(), "Notify failed") {
		t.Error("expected 'Notify failed' in error page")
	}

	var count int
	h.DB.QueryRow("SELECT COUNT(*) FROM activity_logs WHERE action='notify_zone'").Scan(&count)
	if count != 0 {
		t.Errorf("expected no notify_zone activity log on failure, got %d", count)
	}
}

func TestCreateMetadata_Success(t *testing.T) {
	t.Parallel()
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			w.WriteHeader(http.StatusCreated)
		} else {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
		}
	})
	defer pdnsSrv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	body := "kind=ALSO-NOTIFY&values=10.0.0.1"
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com/metadata/create", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetPathValue("zone_id", "example.com")
	r = r.WithContext(ctx)
	h.CreateMetadata(w, r)

	if w.Code != http.StatusSeeOther {
		t.Errorf("expected redirect 303, got %d", w.Code)
	}

	var count int
	h.DB.QueryRow("SELECT COUNT(*) FROM activity_logs WHERE action='create_metadata'").Scan(&count)
	if count != 1 {
		t.Errorf("expected 1 activity log, got %d", count)
	}
}

func TestCreateMetadata_MultiLineValues(t *testing.T) {
	t.Parallel()
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			var req models.Metadata
			json.NewDecoder(r.Body).Decode(&req)
			if len(req.Metadata) != 2 {
				t.Errorf("expected 2 values, got %d", len(req.Metadata))
			}
			w.WriteHeader(http.StatusCreated)
		} else {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
		}
	})
	defer pdnsSrv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	body := "kind=ALLOW-AXFR-FROM&values=192.0.2.0%2F24%0A2001%3Adb8%3A%3A%2F32"
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com/metadata/create", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetPathValue("zone_id", "example.com")
	r = r.WithContext(ctx)
	h.CreateMetadata(w, r)

	if w.Code != http.StatusSeeOther {
		t.Errorf("expected redirect 303, got %d", w.Code)
	}
}

func TestCreateMetadata_EmptyKind(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com/metadata/create", strings.NewReader("kind=&values=test"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetPathValue("zone_id", "example.com")
	r = r.WithContext(ctx)
	h.CreateMetadata(w, r)

	if w.Code != http.StatusBadRequest {
		t.Errorf("expected 400, got %d", w.Code)
	}
	if !strings.Contains(w.Body.String(), "Metadata kind is required") {
		t.Error("expected 'Metadata kind is required' in error page")
	}
}

// TestCreateMetadata_InvalidKind is the m33 regression test: a metadata kind
// not on the PowerDNS whitelist must be rejected before reaching PowerDNS.
func TestCreateMetadata_InvalidKind(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com/metadata/create", strings.NewReader("kind=EVIL-KIND&values=test"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetPathValue("zone_id", "example.com")
	r = r.WithContext(ctx)
	h.CreateMetadata(w, r)

	if w.Code != http.StatusBadRequest {
		t.Errorf("expected 400, got %d", w.Code)
	}
	if !strings.Contains(w.Body.String(), "Invalid metadata kind") {
		t.Error("expected 'Invalid metadata kind' in error page")
	}
}

func TestCreateMetadata_EmptyValues(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com/metadata/create", strings.NewReader("kind=SOA-EDIT&values="))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetPathValue("zone_id", "example.com")
	r = r.WithContext(ctx)
	h.CreateMetadata(w, r)

	if w.Code != http.StatusBadRequest {
		t.Errorf("expected 400, got %d", w.Code)
	}
	if !strings.Contains(w.Body.String(), "At least one value is required") {
		t.Error("expected 'At least one value is required' in error page")
	}
}

func TestCreateMetadata_NonAdmin(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)

	user := &models.User{ID: 2, Username: "user", Role: "user"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com/metadata/create", strings.NewReader("kind=NSEC3PARAM&values=test"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetPathValue("zone_id", "example.com")
	r = r.WithContext(ctx)
	middleware.RequireAdmin(http.HandlerFunc(h.CreateMetadata)).ServeHTTP(w, r)

	if w.Code != http.StatusForbidden {
		t.Errorf("expected 403, got %d", w.Code)
	}
}

func TestDeleteMetadata_Success(t *testing.T) {
	t.Parallel()
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	defer pdnsSrv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com/metadata/delete", strings.NewReader("kind=PRESIGNED"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetPathValue("zone_id", "example.com")
	r = r.WithContext(ctx)
	h.DeleteMetadata(w, r)

	if w.Code != http.StatusSeeOther {
		t.Errorf("expected redirect 303, got %d", w.Code)
	}

	var count int
	h.DB.QueryRow("SELECT COUNT(*) FROM activity_logs WHERE action='delete_metadata'").Scan(&count)
	if count != 1 {
		t.Errorf("expected 1 activity log, got %d", count)
	}
}

func TestDeleteMetadata_EmptyKind(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com/metadata/delete", strings.NewReader("kind="))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetPathValue("zone_id", "example.com")
	r = r.WithContext(ctx)
	h.DeleteMetadata(w, r)

	if w.Code != http.StatusBadRequest {
		t.Errorf("expected 400, got %d", w.Code)
	}
	if !strings.Contains(w.Body.String(), "Metadata kind is required") {
		t.Error("expected 'Metadata kind is required' in error page")
	}
}

// TestDeleteMetadata_InvalidKind pins that the delete path validates the kind
// against the same whitelist as the create path: the kind goes straight into
// the PowerDNS path and a delete must not accept input a create would refuse.
func TestDeleteMetadata_InvalidKind(t *testing.T) {
	t.Parallel()
	var pdnsCalls atomic.Int64
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		pdnsCalls.Add(1)
		w.WriteHeader(http.StatusNoContent)
	})
	defer pdnsSrv.Close()

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com/metadata/delete", strings.NewReader("kind=../zones/other"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetPathValue("zone_id", "example.com")
	r = r.WithContext(ctx)
	h.DeleteMetadata(w, r)

	if w.Code != http.StatusBadRequest {
		t.Errorf("expected 400 for a non-whitelisted kind, got %d", w.Code)
	}
	if !strings.Contains(w.Body.String(), "Invalid metadata kind") {
		t.Errorf("expected 'Invalid metadata kind' in error page, got: %s", w.Body.String())
	}
	if pdnsCalls.Load() != 0 {
		t.Errorf("no PowerDNS call may be made for an invalid kind, got %d", pdnsCalls.Load())
	}
}

func TestDeleteMetadata_NonAdmin(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)

	user := &models.User{ID: 2, Username: "user", Role: "user"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com/metadata/delete", strings.NewReader("kind=PRESIGNED"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetPathValue("zone_id", "example.com")
	r = r.WithContext(ctx)
	middleware.RequireAdmin(http.HandlerFunc(h.DeleteMetadata)).ServeHTTP(w, r)

	if w.Code != http.StatusForbidden {
		t.Errorf("expected 403, got %d", w.Code)
	}
}

func TestCreateMetadata_PDNSError(t *testing.T) {
	t.Parallel()
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	})
	defer pdnsSrv.Close()

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com/metadata/create", strings.NewReader("kind=SOA-EDIT&values=INCREASE"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetPathValue("zone_id", "example.com")
	r = r.WithContext(ctx)
	h.CreateMetadata(w, r)

	if w.Code != http.StatusInternalServerError {
		t.Errorf("expected 500, got %d", w.Code)
	}
	if !strings.Contains(w.Body.String(), "Failed to set metadata") {
		t.Error("expected 'Failed to set metadata' in error page")
	}
}

func TestPaginate(t *testing.T) {
	t.Parallel()
	items := []int{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15}

	// Page 1 of 10
	paged, info := paginate(items, 1, 10)
	if len(paged) != 10 || info.TotalPages != 2 || info.Current != 1 || info.Total != 15 {
		t.Errorf("page 1: len=%d pages=%d current=%d total=%d", len(paged), info.TotalPages, info.Current, info.Total)
	}
	if paged[0] != 1 || paged[9] != 10 {
		t.Errorf("page 1 items: got %v", paged)
	}

	// Page 2 of 10
	paged, info = paginate(items, 2, 10)
	if len(paged) != 5 || info.Current != 2 || info.TotalPages != 2 {
		t.Errorf("page 2: len=%d pages=%d current=%d", len(paged), info.TotalPages, info.Current)
	}
	if paged[0] != 11 || paged[4] != 15 {
		t.Errorf("page 2 items: got %v", paged)
	}

	// Page below 1 → clamped to 1
	paged, info = paginate(items, 0, 10)
	if info.Current != 1 || len(paged) != 10 {
		t.Errorf("page 0 clamps to 1: current=%d len=%d", info.Current, len(paged))
	}

	// Page beyond total → clamped to last
	paged, info = paginate(items, 99, 10)
	if info.Current != 2 || len(paged) != 5 {
		t.Errorf("page 99 clamps to 2: current=%d len=%d", info.Current, len(paged))
	}

	// Empty slice — totalPages clamped to 1 ("page 1 sur 1" not "page 1 sur 0")
	paged, info = paginate([]int{}, 1, 10)
	if len(paged) != 0 || info.TotalPages != 1 || info.Total != 0 {
		t.Errorf("empty: len=%d pages=%d total=%d", len(paged), info.TotalPages, info.Total)
	}

	// Exact multiple
	paged, info = paginate([]int{1, 2, 3, 4, 5, 6, 7, 8, 9, 10}, 1, 5)
	if len(paged) != 5 || info.TotalPages != 2 || info.Current != 1 {
		t.Errorf("exact multiple page 1: len=%d pages=%d", len(paged), info.TotalPages)
	}

	// perPage = 0 → all items
	paged, info = paginate(items, 1, 0)
	if len(paged) != 15 || info.TotalPages != 1 || info.Current != 1 {
		t.Errorf("perPage=0: len=%d pages=%d current=%d", len(paged), info.TotalPages, info.Current)
	}

	// B-7: perPage disabled resets a requested page > 1 to 1 — never "page 2 sur 1".
	paged, info = paginate(items, 2, 0)
	if len(paged) != 15 || info.TotalPages != 1 || info.Current != 1 {
		t.Errorf("perPage=0 page=2: len=%d pages=%d current=%d (B-7 regression)", len(paged), info.TotalPages, info.Current)
	}

	// single item
	paged, info = paginate([]int{42}, 1, 10)
	if len(paged) != 1 || info.TotalPages != 1 || info.Total != 1 {
		t.Errorf("single: len=%d pages=%d total=%d", len(paged), info.TotalPages, info.Total)
	}
}

func TestPageInfoFromTotal(t *testing.T) {
	t.Parallel()
	info := pageInfoFromTotal(15, 1, 10)
	if info.Current != 1 || info.PerPage != 10 || info.TotalPages != 2 || info.Total != 15 {
		t.Errorf("pageInfoFromTotal(15,1,10) = %+v", info)
	}

	info = pageInfoFromTotal(15, 2, 10)
	if info.Current != 2 || info.TotalPages != 2 {
		t.Errorf("pageInfoFromTotal(15,2,10) = %+v", info)
	}

	// Page clamped below / above.
	info = pageInfoFromTotal(5, 0, 2)
	if info.Current != 1 {
		t.Errorf("pageInfoFromTotal clamps below 1: %+v", info)
	}

	info = pageInfoFromTotal(5, 99, 2)
	if info.Current != 3 {
		t.Errorf("pageInfoFromTotal clamps above total: %+v", info)
	}

	// perPage 0 means one page (B-7: a requested page > 1 is reset to 1, never
	// "page 2 sur 1").
	info = pageInfoFromTotal(100, 5, 0)
	if info.PerPage != 0 || info.TotalPages != 1 || info.Current != 1 {
		t.Errorf("pageInfoFromTotal(100,5,0) = %+v", info)
	}

	// Empty set — totalPages clamped to 1.
	info = pageInfoFromTotal(0, 1, 10)
	if info.TotalPages != 1 || info.Current != 1 || info.Total != 0 {
		t.Errorf("pageInfoFromTotal(0,1,10): expected totalPages=1 current=1 total=0, got %+v", info)
	}
}

func TestBuildSearchLikeWhere(t *testing.T) {
	t.Parallel()
	clause, args := buildSearchLikeWhere("  ", "name")
	if clause != "" || len(args) != 0 {
		t.Errorf("empty search should return empty clause, got %q %v", clause, args)
	}

	clause, args = buildSearchLikeWhere("Foo", "name", "description")
	if !strings.Contains(clause, "LOWER(name) LIKE ?") || !strings.Contains(clause, "LOWER(description) LIKE ?") {
		t.Errorf("expected LIKE clauses, got %q", clause)
	}
	if len(args) != 2 || args[0] != "%foo%" || args[1] != "%foo%" {
		t.Errorf("expected two lower-case wildcard args, got %v", args)
	}
}

func TestListZones_Pagination(t *testing.T) {
	t.Parallel()
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/servers/localhost/zones" {
			// Return 15 zones
			zones := make([]models.Zone, 15)
			for i := range zones {
				zones[i] = models.Zone{
					ID:   fmt.Sprintf("zone%d.com", i+1),
					Name: fmt.Sprintf("zone%d.com", i+1),
					Kind: "Native",
				}
			}
			json.NewEncoder(w).Encode(zones)
		} else {
			w.Write([]byte(`[]`))
		}
	})
	defer pdnsSrv.Close()

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	// Page 1
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/zones?Page=1", nil)
	r = r.WithContext(ctx)
	h.ListZones(w, r)
	if w.Code != http.StatusOK {
		t.Errorf("page 1: expected 200, got %d", w.Code)
	}

	// Page 2
	w2 := httptest.NewRecorder()
	r2 := httptest.NewRequest(http.MethodGet, "/zones?Page=2", nil)
	r2 = r2.WithContext(ctx)
	h.ListZones(w2, r2)
	if w2.Code != http.StatusOK {
		t.Errorf("page 2: expected 200, got %d", w2.Code)
	}

	// Default page (no param) should be page 1
	w3 := httptest.NewRecorder()
	r3 := httptest.NewRequest(http.MethodGet, "/zones", nil)
	r3 = r3.WithContext(ctx)
	h.ListZones(w3, r3)
	if w3.Code != http.StatusOK {
		t.Errorf("default page: expected 200, got %d", w3.Code)
	}
}

// TestParsePaginationParams_QueryNames guards the query-parameter names against
// the case-mismatch bug where the template/JS emit "Page"/"PerPage" (and
// "logPage"/"logPerPage") but the parser read lower-case names, so changing the
// per-page selector only refreshed the page with no effect.
func TestParsePaginationParams_QueryNames(t *testing.T) {
	t.Parallel()
	r := httptest.NewRequest(http.MethodGet, "/zones?Page=3&PerPage=25", nil)
	if page, perPage := parsePaginationParams(r, 10); page != 3 || perPage != 25 {
		t.Errorf("records: got page=%d perPage=%d, want 3 and 25", page, perPage)
	}

	// PerPage=0 means "All" and must be honored (not replaced by the default).
	rAll := httptest.NewRequest(http.MethodGet, "/zones?PerPage=0", nil)
	if _, perPage := parsePaginationParams(rAll, 10); perPage != 0 {
		t.Errorf("records PerPage=0: got perPage=%d, want 0", perPage)
	}

	// Missing params fall back to defaults.
	rDefault := httptest.NewRequest(http.MethodGet, "/zones", nil)
	if page, perPage := parsePaginationParams(rDefault, 10); page != 1 || perPage != 10 {
		t.Errorf("records default: got page=%d perPage=%d, want 1 and 10", page, perPage)
	}

	// Activity-log params are independent and use the "log" prefix.
	rLog := httptest.NewRequest(http.MethodGet, "/zones/x?logPage=4&logPerPage=50", nil)
	if page, perPage := parseLogPaginationParams(rLog, 10); page != 4 || perPage != 50 {
		t.Errorf("log: got page=%d perPage=%d, want 4 and 50", page, perPage)
	}
}

func TestListZones_Search(t *testing.T) {
	t.Parallel()
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/servers/localhost/zones" {
			json.NewEncoder(w).Encode([]models.Zone{
				{ID: "test1.com", Name: "test1.com", Kind: "Native"},
				{ID: "example.net", Name: "example.net", Kind: "Native"},
				{ID: "example.org", Name: "example.org", Kind: "Native"},
			})
		} else {
			w.Write([]byte(`[]`))
		}
	})
	defer pdnsSrv.Close()

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/zones?search=example", nil)
	r = r.WithContext(ctx)
	h.ListZones(w, r)

	if w.Code != http.StatusOK {
		t.Errorf("expected 200, got %d", w.Code)
	}
}

func TestListZones_Search_NoResults(t *testing.T) {
	t.Parallel()
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/servers/localhost/zones" {
			json.NewEncoder(w).Encode([]models.Zone{
				{ID: "test1.com", Name: "test1.com", Kind: "Native"},
			})
		} else {
			w.Write([]byte(`[]`))
		}
	})
	defer pdnsSrv.Close()

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/zones?search=nonexistent", nil)
	r = r.WithContext(ctx)
	h.ListZones(w, r)

	if w.Code != http.StatusOK {
		t.Errorf("expected 200, got %d", w.Code)
	}
}

func TestListZones_Search_CaseInsensitive(t *testing.T) {
	t.Parallel()
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/servers/localhost/zones" {
			json.NewEncoder(w).Encode([]models.Zone{
				{ID: "EXAMPLE.com", Name: "EXAMPLE.com", Kind: "Native"},
			})
		} else {
			w.Write([]byte(`[]`))
		}
	})
	defer pdnsSrv.Close()

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	// Search with lowercase should match uppercase zone name
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/zones?search=example", nil)
	r = r.WithContext(ctx)
	h.ListZones(w, r)

	if w.Code != http.StatusOK {
		t.Errorf("expected 200, got %d", w.Code)
	}
}

// TestZonesPage_AllPerPageCapped pins the zones list (GET /zones, ListZones)
// against the same unbounded-"All" problem the zone view's record table had:
// every rendered row carries its own action forms and data-* attributes, so
// PerPage=0 — or a hand-edited oversized PerPage — on a deployment with many
// zones streamed the whole list in one response. The handler now clamps both
// to zoneViewAllCap (1000) rows and reports the capped page state, and the
// per-page selector receives AllCap so it can show "All (max 1000)".
func TestZonesPage_AllPerPageCapped(t *testing.T) {
	t.Parallel()
	// The mock returns zoneViewAllCap+1 zones in a fixed order (ListZones
	// does not sort) so rendered rows are countable and list order is
	// deterministic. Each name carries exactly one ".example.com" suffix,
	// so counting that suffix counts the rendered rows.
	var zonesJSON strings.Builder
	zonesJSON.WriteString("[")
	for i := 1; i <= zoneViewAllCap+1; i++ {
		if i > 1 {
			zonesJSON.WriteString(",")
		}
		fmt.Fprintf(&zonesJSON, `{"id":"zone%d.example.com","name":"zone%d.example.com","kind":"Native"}`, i, i)
	}
	zonesJSON.WriteString("]")

	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		// The client prefixes paths with /api/v1, so match by suffix (the
		// same shape dashboard_test.go uses) — an exact-path check would
		// never match and silently serve an empty list.
		if strings.HasSuffix(r.URL.Path, "/zones") {
			w.Write([]byte(zonesJSON.String()))
		} else {
			w.Write([]byte(`[]`))
		}
	})
	defer pdnsSrv.Close()

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	doRequest := func(t *testing.T, query string) string {
		t.Helper()
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodGet, "/zones"+query, nil)
		r = r.WithContext(ctx)
		h.ListZones(w, r)
		if w.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d", w.Code)
		}
		return w.Body.String()
	}

	renderedRows := func(body string) int {
		return strings.Count(body, ".example.com")
	}

	// PerPage=0 ("All") clamps to the cap: 1000 rows on page 1 of 2.
	body := doRequest(t, "?PerPage=0")
	if n := renderedRows(body); n != zoneViewAllCap {
		t.Errorf("PerPage=0: expected %d capped rows, got %d", zoneViewAllCap, n)
	}
	for _, want := range []string{"PerPage=1000", "Total=1001", "PageInfo=1/2", "AllCap=1000"} {
		if !strings.Contains(body, want) {
			t.Errorf("PerPage=0: output missing %q", want)
		}
	}
	// Order is preserved: the mock's first zone renders first, and its
	// 1001st zone is held back on page 2.
	if !strings.Contains(body, "Zones zone1.example.com") {
		t.Error("PerPage=0: first rendered row is not the mock's first zone")
	}
	if strings.Contains(body, "zone1001.example.com") {
		t.Error("PerPage=0: mock zone 1001 must be absent from the capped page 1")
	}

	// An explicit PerPage above the cap clamps the same way.
	body = doRequest(t, "?PerPage=1000000000")
	if n := renderedRows(body); n != zoneViewAllCap {
		t.Errorf("PerPage=1000000000: expected %d capped rows, got %d", zoneViewAllCap, n)
	}
	for _, want := range []string{"PerPage=1000", "Total=1001", "PageInfo=1/2"} {
		if !strings.Contains(body, want) {
			t.Errorf("PerPage=1000000000: output missing %q", want)
		}
	}

	// Normal page sizes are untouched.
	body = doRequest(t, "?PerPage=50")
	if n := renderedRows(body); n != 50 {
		t.Errorf("PerPage=50: expected 50 rows, got %d", n)
	}
	if !strings.Contains(body, "PerPage=50") {
		t.Error("PerPage=50: output missing PerPage=50")
	}
}

func TestViewZone_ParallelPDNSCalls(t *testing.T) {
	t.Parallel()
	var active atomic.Int32
	var maxConcurrent atomic.Int32

	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		cur := active.Add(1)
		for {
			prev := maxConcurrent.Load()
			if cur <= prev || maxConcurrent.CompareAndSwap(prev, cur) {
				break
			}
		}
		// Hold the request open briefly so concurrent goroutines can overlap.
		time.Sleep(5 * time.Millisecond)
		active.Add(-1)

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(models.Zone{
			ID: "example.com", Name: "example.com", Kind: "Native",
		})
	})
	defer pdnsSrv.Close()

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/zones/example.com", nil)
	r.SetPathValue("zone_id", "example.com")
	r = r.WithContext(ctx)
	h.ViewZone(w, r)

	if w.Code != http.StatusOK {
		t.Errorf("expected 200, got %d", w.Code)
	}
	if got := maxConcurrent.Load(); got < 2 {
		t.Errorf("expected ≥ 2 concurrent PDNS calls, got %d — calls may be sequential", got)
	}
}

func TestGetZoneActivityLogs_UsernamePopulated(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)
	testutil.SeedTestUser(t, h.DB, "alice", "alice@example.com", "alice", false)

	h.DB.Exec(
		"INSERT INTO activity_logs (user_id, zone_id, action, details) VALUES (?, ?, 'create_record', ?)",
		1, "example.com", "Created A record www -> 1.2.3.4",
	)

	logs, total := h.getZoneActivityLogs(context.Background(), "example.com", 1, 10)
	if len(logs) != 1 {
		t.Fatalf("expected 1 log entry, got %d", len(logs))
	}
	if total != 1 {
		t.Errorf("expected total 1, got %d", total)
	}
	if logs[0].Username != "alice" {
		t.Errorf("expected Username 'alice', got %q", logs[0].Username)
	}
}

func TestViewZone_RecordsSearch(t *testing.T) {
	t.Parallel()
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if strings.Contains(r.URL.Path, "/records") {
			// This is a separate zone request, not used
		}
		json.NewEncoder(w).Encode(models.Zone{
			ID: "example.com", Name: "example.com", Kind: "Native",
		})
	})
	defer pdnsSrv.Close()

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/zones/example.com?search=www", nil)
	r.SetPathValue("zone_id", "example.com")
	r = r.WithContext(ctx)
	h.ViewZone(w, r)

	if w.Code != http.StatusOK {
		t.Errorf("expected 200, got %d", w.Code)
	}
}

func TestViewZone_SearchAt(t *testing.T) {
	t.Parallel()
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		path := r.URL.Path
		if strings.HasSuffix(path, "/metadata") {
			w.Write([]byte(`[]`))
			return
		}
		if strings.HasSuffix(path, "/cryptokeys") {
			w.Write([]byte(`[]`))
			return
		}
		if strings.Contains(path, "/servers/localhost") && !strings.Contains(path, "/zones/") {
			w.Write([]byte(`{"id":"localhost","type":"Server","version":"4.9.0"}`))
			return
		}
		w.Write([]byte(`{
			"id":"example.com.","name":"example.com.","kind":"Native","serial":2024010100,
			"rrsets":[
				{"name":"example.com.","type":"SOA","ttl":3600,"records":[{"content":"ns1.example.com. hostmaster.example.com. 1 10800 3600 604800 3600","disabled":false}]},
				{"name":"example.com.","type":"NS","ttl":3600,"records":[{"content":"ns1.example.com.","disabled":false}]},
				{"name":"example.com.","type":"A","ttl":300,"records":[{"content":"192.0.2.1","disabled":false}]},
				{"name":"www.example.com.","type":"A","ttl":300,"records":[{"content":"192.0.2.2","disabled":false}]}
			]
		}`))
	})
	defer pdnsSrv.Close()

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/zones/example.com.?search=@", nil)
	r.SetPathValue("zone_id", "example.com.")
	r = r.WithContext(ctx)
	h.ViewZone(w, r)

	if w.Code != http.StatusOK {
		t.Errorf("expected 200, got %d", w.Code)
	}

	body := w.Body.String()
	if !strings.Contains(body, "192.0.2.1") {
		t.Error("@ search should return apex A record content")
	}
	if strings.Contains(body, "192.0.2.2") {
		t.Error("@ search should not return www subdomain records")
	}
}

func TestViewZone_AllPerPageCapped(t *testing.T) {
	t.Parallel()
	// The zone carries 1005 single-record A RRSets and nothing else: the
	// "All" per-page request must clamp to zoneViewAllCap (1000) rows, so
	// exactly 1000 "192.0.2." rows render on page 1 of 2. (SOA/NS RRSets
	// are omitted because sortZoneRecords always places them in the first
	// two row slots, which would displace A rows from the capped page.)
	var rrsets strings.Builder
	rrsets.WriteString(`"rrsets":[`)
	for i := 1; i <= 1005; i++ {
		if i > 1 {
			rrsets.WriteString(",")
		}
		fmt.Fprintf(&rrsets, `{"name":"host%d.example.com.","type":"A","ttl":300,"records":[{"content":"192.0.2.%d","disabled":false}]}`, i, i)
	}
	rrsets.WriteString("]")

	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		path := r.URL.Path
		if strings.HasSuffix(path, "/metadata") {
			w.Write([]byte(`[]`))
			return
		}
		if strings.HasSuffix(path, "/cryptokeys") {
			w.Write([]byte(`[]`))
			return
		}
		if strings.Contains(path, "/servers/localhost") && !strings.Contains(path, "/zones/") {
			w.Write([]byte(`{"id":"localhost","type":"Server","version":"4.9.0"}`))
			return
		}
		fmt.Fprintf(w, `{"id":"example.com.","name":"example.com.","kind":"Native","serial":2024010100,%s}`, rrsets.String())
	})
	defer pdnsSrv.Close()

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	doRequest := func(t *testing.T, query string) string {
		t.Helper()
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodGet, "/zones/example.com."+query, nil)
		r.SetPathValue("zone_id", "example.com.")
		r = r.WithContext(ctx)
		h.ViewZone(w, r)
		if w.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d", w.Code)
		}
		return w.Body.String()
	}

	// PerPage=0 ("All") clamps to the cap: 1000 rows on page 1 of 2.
	body := doRequest(t, "?PerPage=0")
	if n := strings.Count(body, "192.0.2."); n != 1000 {
		t.Errorf("PerPage=0: expected 1000 capped rows, got %d", n)
	}
	for _, want := range []string{"PerPage=1000", "Total=1005", "PageInfo=1/2"} {
		if !strings.Contains(body, want) {
			t.Errorf("PerPage=0: output missing %q", want)
		}
	}

	// An explicit PerPage above the cap clamps the same way.
	body = doRequest(t, "?PerPage=5000")
	if n := strings.Count(body, "192.0.2."); n != 1000 {
		t.Errorf("PerPage=5000: expected 1000 capped rows, got %d", n)
	}
	for _, want := range []string{"PerPage=1000", "Total=1005", "PageInfo=1/2"} {
		if !strings.Contains(body, want) {
			t.Errorf("PerPage=5000: output missing %q", want)
		}
	}

	// Normal page sizes are untouched.
	body = doRequest(t, "?PerPage=50")
	if n := strings.Count(body, "192.0.2."); n != 50 {
		t.Errorf("PerPage=50: expected 50 rows, got %d", n)
	}
	if !strings.Contains(body, "PerPage=50") {
		t.Error("PerPage=50: output missing PerPage=50")
	}
}

// TestViewZone_LogPerPageClampedToCap pins the zone view's log tab against
// the same bypass the global activity page had: activityLogAllCap used to
// guard only the "All" (logPerPage=0) branch, so an explicit
// ?logPerPage=1000000000 streamed the zone's whole journal — JSON snapshots
// included — in one response. The zone view now clamps any explicit
// logPerPage to activityLogAllCap, the same convention as its own record
// table, keeping the SQL LIMIT, the rendered rows and the log pagination
// partial on the same value.
func TestViewZone_LogPerPageClampedToCap(t *testing.T) {
	t.Parallel()
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		path := r.URL.Path
		if strings.HasSuffix(path, "/metadata") {
			w.Write([]byte(`[]`))
			return
		}
		if strings.HasSuffix(path, "/cryptokeys") {
			w.Write([]byte(`[]`))
			return
		}
		if strings.Contains(path, "/servers/localhost") && !strings.Contains(path, "/zones/") {
			w.Write([]byte(`{"id":"localhost","type":"Server","version":"4.9.0"}`))
			return
		}
		w.Write([]byte(`{"id":"capped.example.com.","name":"capped.example.com.","kind":"Native","serial":2024010100,"rrsets":[]}`))
	})
	defer pdnsSrv.Close()

	admin := seedAdminUser(t, h)

	// One row over the cap, all scoped to the viewed zone. Each details text
	// carries a distinctive marker so the rendered log section is countable.
	n := activityLogAllCap + 1
	for i := 0; i < n; i++ {
		if _, err := h.DB.Exec(
			"INSERT INTO activity_logs (user_id, zone_id, action, details) VALUES (?, 'capped.example.com.', 'zone_log_clamp', ?)",
			admin.ID, fmt.Sprintf("zlogrow %d", i),
		); err != nil {
			t.Fatalf("seed row %d: %v", i, err)
		}
	}

	// The shared zone_view stub renders records only; layer a logs-aware
	// definition over this test's own template set so the log tab is
	// observable (redefining a template replaces the earlier definition).
	tmpl, err := h.Tmpl.Parse(`{{define "zone_view.html"}}View Zone: {{.Zone.Name}} Records: {{range .Records}}{{.Record.Content}} {{end}} Logs: {{range .Logs}}{{.Details}}|{{end}}{{if .LogPageInfo}} LogPageInfo={{.LogPageInfo.Current}}/{{.LogPageInfo.TotalPages}} LogPerPage={{.LogPageInfo.PerPage}} LogTotal={{.LogPageInfo.Total}}{{end}}{{end}}`)
	if err != nil {
		t.Fatalf("redefine zone_view stub: %v", err)
	}
	h.Tmpl = tmpl

	ctx := context.WithValue(context.Background(), middleware.UserContextKey, admin)

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/zones/capped.example.com.?logPerPage=1000000000", nil)
	r.SetPathValue("zone_id", "capped.example.com.")
	r = r.WithContext(ctx)
	h.ViewZone(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Code)
	}
	body := w.Body.String()

	// Restrict the marker count to the activity-log section of the page.
	logSection := body
	if idx := strings.Index(body, " Logs: "); idx >= 0 {
		logSection = body[idx:]
	}
	if got := strings.Count(logSection, "zlogrow"); got != activityLogAllCap {
		t.Errorf("logPerPage=1000000000 must render exactly %d log rows, got %d", activityLogAllCap, got)
	}
	// The log pagination partial sits on the clamped value with the real
	// row count: 1001 rows at 1000 per page is page 1 of 2.
	for _, want := range []string{"LogPageInfo=1/2", "LogPerPage=1000", "LogTotal=1001"} {
		if !strings.Contains(body, want) {
			t.Errorf("log pagination must reflect the clamped PerPage, output missing %q", want)
		}
	}
}

func TestViewZone_SortOrder(t *testing.T) {
	t.Parallel()
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		path := r.URL.Path
		if strings.HasSuffix(path, "/metadata") {
			w.Write([]byte(`[]`))
			return
		}
		if strings.HasSuffix(path, "/cryptokeys") {
			w.Write([]byte(`[]`))
			return
		}
		if strings.Contains(path, "/servers/localhost") && !strings.Contains(path, "/zones/") {
			w.Write([]byte(`{"id":"localhost","type":"Server","version":"4.9.0"}`))
			return
		}
		w.Write([]byte(`{
			"id":"example.com.","name":"example.com.","kind":"Native","serial":2024010100,
			"rrsets":[
				{"name":"www.example.com.","type":"A","ttl":300,"records":[{"content":"192.0.2.2","disabled":false}]},
				{"name":"example.com.","type":"NS","ttl":3600,"records":[{"content":"ns2.example.com.","disabled":false}]},
				{"name":"example.com.","type":"MX","ttl":600,"records":[{"content":"mx.example.com.","priority":10,"disabled":false}]},
				{"name":"example.com.","type":"SOA","ttl":3600,"records":[{"content":"ns1.example.com. hostmaster.example.com. 1 10800 3600 604800 3600","disabled":false}]},
				{"name":"admin.example.com.","type":"A","ttl":300,"records":[{"content":"192.0.2.3","disabled":false}]}
			]
		}`))
	})
	defer pdnsSrv.Close()

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/zones/example.com.", nil)
	r.SetPathValue("zone_id", "example.com.")
	r = r.WithContext(ctx)
	h.ViewZone(w, r)

	if w.Code != http.StatusOK {
		t.Errorf("expected 200, got %d", w.Code)
	}

	body := w.Body.String()

	soaIdx := strings.Index(body, "hostmaster.example.com.")
	nsIdx := strings.Index(body, "ns2.example.com.")
	mxIdx := strings.Index(body, "mx.example.com.")
	wwwIdx := strings.Index(body, "192.0.2.2")
	adminIdx := strings.Index(body, "192.0.2.3")

	if soaIdx < 0 || nsIdx < 0 || mxIdx < 0 || wwwIdx < 0 || adminIdx < 0 {
		t.Fatal("some expected records missing from output")
	}

	if soaIdx > nsIdx {
		t.Error("SOA should appear before NS")
	}
	if mxIdx > adminIdx {
		t.Error("apex MX should appear before admin/www (alpha subdomains)")
	}
}

func TestSortZoneRecords(t *testing.T) {
	t.Parallel()
	zoneName := "example.com."
	records := []models.RRSet{
		{Name: "www.example.com.", Type: "A"},
		{Name: "example.com.", Type: "NS"},
		{Name: "example.com.", Type: "SOA"},
		{Name: "example.com.", Type: "A"},
		{Name: "ns1.example.com.", Type: "NS"},
		{Name: "example.com.", Type: "MX"},
	}

	sortZoneRecords(records, zoneName)

	expected := []struct {
		name string
		typ  string
	}{
		{"example.com.", "SOA"},
		{"example.com.", "NS"},
		{"ns1.example.com.", "NS"},
		{"example.com.", "A"},
		{"example.com.", "MX"},
		{"www.example.com.", "A"},
	}

	if len(records) != len(expected) {
		t.Fatalf("expected %d records, got %d", len(expected), len(records))
	}
	for i, want := range expected {
		if records[i].Name != want.name || records[i].Type != want.typ {
			t.Errorf("record %d: expected %s %s, got %s %s",
				i, want.name, want.typ, records[i].Name, records[i].Type)
		}
	}
}

func TestSortZoneRecords_TwoNS(t *testing.T) {
	t.Parallel()
	// Regression for the strict-weak-ordering bug: comparing two NS records
	// must not return true in both directions.
	zoneName := "example.com."
	records := []models.RRSet{
		{Name: "ns2.example.com.", Type: "NS"},
		{Name: "ns1.example.com.", Type: "NS"},
	}

	sortZoneRecords(records, zoneName)

	if records[0].Name != "ns1.example.com." || records[1].Name != "ns2.example.com." {
		t.Errorf("expected ns1 before ns2, got %v", records)
	}
}

func TestSortZoneRecords_TwoSOA(t *testing.T) {
	t.Parallel()
	zoneName := "example.com."
	records := []models.RRSet{
		{Name: "example.com.", Type: "SOA"},
		{Name: "example.com.", Type: "SOA"},
	}

	// Should not panic from invalid comparator.
	sortZoneRecords(records, zoneName)

	if len(records) != 2 {
		t.Fatalf("expected 2 records, got %d", len(records))
	}
}

// TestFlattenRecords is the regression test for the "10 lines not respected"
// bug: pagination used to count RRSets (one SOA + one NS = 2 items) instead
// of individual record rows (1 SOA + 10 NS = 11 rows), so all 11 rows landed
// on a single page of 10. flattenRecords expands RRSets into rows so that
// paginate counts what the user actually sees.
func TestFlattenRecords(t *testing.T) {
	t.Parallel()
	rrsets := []models.RRSet{
		{
			Name: "example.com.",
			Type: "SOA",
			TTL:  3600,
			Records: []models.RecordInfo{
				{Content: "ns1.example.com. hostmaster 1 10800 3600 604800 3600"},
			},
		},
		{
			Name: "example.com.",
			Type: "NS",
			TTL:  3600,
			Records: []models.RecordInfo{
				{Content: "ns1.example.com."},
				{Content: "ns2.example.com."},
				{Content: "ns3.example.com."},
				{Content: "ns4.example.com."},
				{Content: "ns5.example.com."},
				{Content: "ns6.example.com."},
				{Content: "ns7.example.com."},
				{Content: "ns8.example.com."},
				{Content: "ns9.example.com."},
				{Content: "ns10.example.com."},
			},
		},
	}

	rows := flattenRecords(rrsets)

	if len(rows) != 11 {
		t.Fatalf("expected 11 flattened rows (1 SOA + 10 NS), got %d", len(rows))
	}

	// First row must carry the SOA RRset metadata + the single SOA record.
	if rows[0].Name != "example.com." || rows[0].Type != "SOA" {
		t.Errorf("row 0: expected SOA, got %s %s", rows[0].Name, rows[0].Type)
	}
	if rows[0].Record.Content == "" {
		t.Errorf("row 0: expected non-empty SOA content")
	}

	// Rows 1–10 must carry the NS RRset metadata + individual NS records.
	for i := 1; i <= 10; i++ {
		if rows[i].Type != "NS" {
			t.Errorf("row %d: expected NS, got %s", i, rows[i].Type)
		}
		if rows[i].Record.Content == "" {
			t.Errorf("row %d: expected non-empty NS content", i)
		}
	}

	// With perPage=10, page 1 must contain exactly 10 rows (the SOA +
	// 9 NS records), not the entire zone.
	paged, info := paginate(rows, 1, 10)
	if len(paged) != 10 {
		t.Fatalf("page 1: expected 10 rows, got %d", len(paged))
	}
	if info.Total != 11 || info.TotalPages != 2 {
		t.Errorf("expected total=11 totalPages=2, got total=%d totalPages=%d", info.Total, info.TotalPages)
	}

	// Page 2 must contain the remaining NS record.
	paged2, info2 := paginate(rows, 2, 10)
	if len(paged2) != 1 {
		t.Fatalf("page 2: expected 1 row, got %d", len(paged2))
	}
	if paged2[0].Record.Content != "ns10.example.com." {
		t.Errorf("page 2: expected ns10, got %s", paged2[0].Record.Content)
	}
	_ = info2
}

// TestFlattenRecords_Empty ensures no panic on an empty RRset slice and that
// the result is a non-nil empty slice (so {{if .Records}} works in the
// template).
func TestFlattenRecords_Empty(t *testing.T) {
	t.Parallel()
	rows := flattenRecords(nil)
	if rows == nil {
		t.Fatal("expected non-nil empty slice")
	}
	if len(rows) != 0 {
		t.Fatalf("expected 0 rows, got %d", len(rows))
	}
}

// newBackReq builds a request whose Host is the given same-origin host (so
// backURL can compare it against the Referer) with an optional Referer header.
func newBackReq(t *testing.T, host, referer string) *http.Request {
	t.Helper()
	r := httptest.NewRequest(http.MethodGet, "http://"+host+"/whatever", nil)
	if referer != "" {
		r.Header.Set("Referer", referer)
	}
	return r
}

// TestBackURL locks the same-origin Referer → back-link behaviour of backURL,
// including the open-redirect mitigations: only a same-host Referer's path
// (plus query) is reused, and everything else falls back to /dashboard.
// TestClampPageToTotal pins the log-pagination clamp: oversized pages fall
// back to the last page (never "page 1000 / 3"), and the clamp runs BEFORE
// the SQL offset math so (page-1)*perPage cannot overflow.
func TestClampPageToTotal(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name                 string
		page, perPage, total int
		want                 int
	}{
		{"in range", 2, 10, 35, 2},
		{"beyond last page clamps", 1000, 10, 35, 4},
		{"max int page cannot overflow", math.MaxInt, 10, 35, 4},
		{"below one floors", 0, 10, 35, 1},
		{"negative floors", -5, 10, 35, 1},
		{"disabled pagination is page 1", 7, 0, 35, 1},
		{"empty result is page 1", 9, 10, 0, 1},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := clampPageToTotal(tc.page, tc.perPage, tc.total); got != tc.want {
				t.Errorf("clampPageToTotal(%d, %d, %d) = %d, want %d", tc.page, tc.perPage, tc.total, got, tc.want)
			}
		})
	}
}

// TestGetActivityLogs_PageClampedToLast is the SQL-side regression: a huge
// requested page must fetch the LAST page's rows (same as page=totalPages),
// not an offset past the end computed from an overflowing (page-1)*perPage.
func TestGetActivityLogs_PageClampedToLast(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)
	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	for i := 0; i < 15; i++ {
		h.DB.Exec("INSERT INTO activity_logs (zone_id, action, details) VALUES (?, 'create_zone', ?)", "z.", fmt.Sprintf("row-%02d", i))
	}

	logs, total := h.getActivityLogs(context.Background(), user, "", "", "", "", math.MaxInt, 10)
	if total != 15 {
		t.Fatalf("expected total 15, got %d", total)
	}
	// 15 rows / 10 per page → last page is page 2 with the remaining 5 rows.
	if len(logs) != 5 {
		t.Fatalf("an oversized page must serve the last page (5 rows), got %d", len(logs))
	}
}

// TestGetZoneActivityLogs_PageClampedToLast is the zone-tab twin of the
// global activity-log clamp test.
func TestGetZoneActivityLogs_PageClampedToLast(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)
	for i := 0; i < 12; i++ {
		h.DB.Exec("INSERT INTO activity_logs (zone_id, action, details) VALUES (?, 'update_record', ?)", "z.", fmt.Sprintf("zrow-%02d", i))
	}

	logs, total := h.getZoneActivityLogs(context.Background(), "z.", math.MaxInt, 5)
	if total != 12 {
		t.Fatalf("expected total 12, got %d", total)
	}
	// 12 rows / 5 per page → last page is page 3 with the remaining 2 rows.
	if len(logs) != 2 {
		t.Fatalf("an oversized page must serve the last page (2 rows), got %d", len(logs))
	}
}

func TestBackURL(t *testing.T) {
	t.Parallel()
	const host = "gozone.test"
	tests := []struct {
		name    string
		referer string
		want    string
	}{
		{"no referer", "", "/dashboard"},
		{"same-origin absolute", "http://" + host + "/zones/42", "/zones/42"},
		{"same-origin with query", "http://" + host + "/zones/42?Page=2&PerPage=10", "/zones/42?Page=2&PerPage=10"},
		{"same-origin https", "https://" + host + "/users/1", "/users/1"},
		{"cross-origin host", "https://evil.com/x", "/dashboard"},
		{"cross-origin host+port", "http://" + host + ":8080/x", "/dashboard"},
		{"protocol-relative", "//evil.com/x", "/dashboard"},
		{"same-host protocol-relative path", "http://" + host + "//evil.com/x", "/dashboard"},
		{"same-host backslash path", "http://" + host + `/` + `\` + "evil.com/x", "/dashboard"},
		{"deep path with double slash later", "http://" + host + "/zones//42", "/zones//42"},
		{"invalid escape", "http://" + host + "/%zz", "/dashboard"},
		{"relative path-only", "/users/1", "/users/1"},
		{"relative without slash", "users/1", "/dashboard"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := backURL(newBackReq(t, host, tc.referer)); got != tc.want {
				t.Errorf("backURL() = %q, want %q", got, tc.want)
			}
		})
	}
}

// TestRenderError_BackURLWired confirms the error page renders the resolved
// back URL (the regression: it used to hard-code /dashboard).
func TestRenderError_BackURLWired(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)

	t.Run("uses referer", func(t *testing.T) {
		r := newBackReq(t, "gozone.test", "http://gozone.test/zones/42")
		rr := httptest.NewRecorder()
		h.renderError(rr, r, "boom")

		if rr.Code != http.StatusBadRequest {
			t.Fatalf("status = %d, want 400", rr.Code)
		}
		body := rr.Body.String()
		if !strings.Contains(body, "Error: boom") {
			t.Errorf("body missing message: %q", body)
		}
		if !strings.Contains(body, "Back=/zones/42") {
			t.Errorf("body should reference the referer path, got %q", body)
		}
	})

	t.Run("falls back to dashboard", func(t *testing.T) {
		r := newBackReq(t, "gozone.test", "") // no Referer
		rr := httptest.NewRecorder()
		h.renderError(rr, r, "boom")

		if !strings.Contains(rr.Body.String(), "Back=/dashboard") {
			t.Errorf("body should fall back to /dashboard, got %q", rr.Body.String())
		}
	})
}

// TestListZones_ZoneFilterErrorSurfaces500 guards the web zones list: a
// failed zone-access lookup is a database fault and must render the error
// page (500), not an empty list presented as "no zones" — indistinguishable
// from a legitimate empty state during an outage.
func TestListZones_ZoneFilterErrorSurfaces500(t *testing.T) {
	t.Parallel()
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode([]models.Zone{
			{ID: "a.example.", Name: "a.example.", Kind: "Native"},
		})
	})
	defer pdnsSrv.Close()

	userID := seedUserWithHash(t, h, "listuser", "pass", "user")
	if _, err := h.DB.Exec("DROP TABLE zone_group_zones"); err != nil {
		t.Fatalf("drop zone_group_zones: %v", err)
	}

	user := &models.User{ID: userID, Username: "listuser", Role: "user"}
	r := withUserContext(httptest.NewRequest(http.MethodGet, "/zones", nil), user)
	w := httptest.NewRecorder()
	h.ListZones(w, r)

	if w.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 for a failed zone-access lookup, got %d (body: %s)", w.Code, w.Body.String())
	}
}

// TestBuildSearchLikeWhere_EscapesWildcards pins the literal-match semantics
// of the search helper: a term containing % or _ must be neutralised in the
// bound pattern (and the escape character doubled), with the paired ESCAPE
// clause in the SQL — previously "%foo%" was bound verbatim, so searching for
// "%" returned every row and "_" matched any single character.
func TestBuildSearchLikeWhere_EscapesWildcards(t *testing.T) {
	t.Parallel()
	clause, args := buildSearchLikeWhere("100%_!", "name")
	if !strings.Contains(clause, `LIKE ? ESCAPE '!'`) {
		t.Errorf("clause must pair the LIKE with the ESCAPE character, got %q", clause)
	}
	want := "%100!%!_!!%"
	if len(args) != 1 || args[0] != want {
		t.Errorf("pattern = %v, want [%s]", args, want)
	}

	// Wildcard-free terms are bound unchanged (backwards compatible).
	clause, args = buildSearchLikeWhere("Foo", "name")
	if !strings.Contains(clause, `LIKE ? ESCAPE '!'`) {
		t.Errorf("clause must carry the ESCAPE clause for plain terms too, got %q", clause)
	}
	if len(args) != 1 || args[0] != "%foo%" {
		t.Errorf("plain term pattern = %v, want [%%foo%%]", args)
	}
}

// TestBuildSearchLikeWhere_LiteralMatchAgainstDB executes a generated clause
// against the real schema: rows whose values literally contain % or _ must be
// findable by searching for those characters, while the same search must not
// degenerate into a match-all.
func TestBuildSearchLikeWhere_LiteralMatchAgainstDB(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)
	testutil.SeedTestUser(t, h.DB, "plainuser", "pass", "user", true)
	testutil.SeedTestUser(t, h.DB, "has_underscore", "pass", "user", true)
	testutil.SeedTestUser(t, h.DB, "has%percent", "pass", "user", true)

	count := func(search string) int {
		t.Helper()
		where, args := buildSearchLikeWhere(search, "username")
		var n int
		if err := h.DB.QueryRow("SELECT COUNT(*) FROM users WHERE "+where, args...).Scan(&n); err != nil {
			t.Fatalf("search %q: %v", search, err)
		}
		return n
	}

	if n := count("_"); n != 1 {
		t.Errorf(`searching for "_" must match only the username containing a literal underscore, got %d`, n)
	}
	if n := count("%"); n != 1 {
		t.Errorf(`searching for "%%" must match only the username containing a literal percent, got %d`, n)
	}
	if n := count("has"); n != 2 {
		t.Errorf(`searching for "has" must match both wildcard-named users, got %d`, n)
	}
	if n := count("!"); n != 0 {
		t.Errorf(`the escape character itself must match nothing here (no username contains one), got %d`, n)
	}
}

// TestCreateZone_TemplateRecordsDBError is the T5 regression for the
// zone-create template precheck (zones.go): a database failure while loading
// the selected template's records must abort the creation with a 500 internal
// error — NOT be masked by getTemplateRecords' log-and-return-nil as
// 'Template "x" has no records', which would both refuse the zone creation
// and send the operator to fix a perfectly healthy template.
func TestCreateZone_TemplateRecordsDBError(t *testing.T) {
	t.Parallel()
	created := false
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		created = true
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		json.NewEncoder(w).Encode(models.Zone{ID: "newzone.com.", Name: "newzone.com.", Kind: "Native"})
	})
	defer pdnsSrv.Close()

	templateID := seedTemplate(t, h, "broken-create-tmpl", "")
	seedTemplateRecord(t, h, templateID, "@", "A", "{{IP}}", 3600)

	if _, err := h.DB.Exec("DROP TABLE zone_template_records"); err != nil {
		t.Fatalf("drop zone_template_records: %v", err)
	}

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	body := "name=newzone.com&kind=Native&template_id=" + strconv.FormatInt(templateID, 10)
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/create", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r = r.WithContext(ctx)
	h.CreateZone(w, r)

	if created {
		t.Error("the zone must not be created when the template records cannot be loaded")
	}
	if w.Code != http.StatusInternalServerError {
		t.Errorf("expected 500 when the template-records query fails, got %d (body: %s)", w.Code, w.Body.String())
	}
	if strings.Contains(w.Body.String(), "has no records") {
		t.Errorf("a database failure must not be reported as an empty template: %s", w.Body.String())
	}
}
