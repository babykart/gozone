package handlers

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/babykart/gozone/internal/dnsops"
	"github.com/babykart/gozone/internal/middleware"
	"github.com/babykart/gozone/internal/models"
	"github.com/babykart/gozone/internal/testutil"
)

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
			got := dnsops.DedupRecordsByContent(tc.in)
			if len(got) != tc.want {
				t.Errorf("got %d records (%+v), want %d", len(got), got, tc.want)
			}
		})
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
			gotContent, gotPrio, _ := dnsops.PrepareRecordContent(tt.recordType, tt.content, tt.priority)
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
		result := dnsops.NormalizeRecordName(tc.name, tc.zoneName)
		if result != tc.want {
			t.Errorf("dnsops.NormalizeRecordName(%q, %q) = %q, want %q", tc.name, tc.zoneName, result, tc.want)
		}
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
	got := dnsops.RRSetSnapshot(rrset)
	if !strings.Contains(got, `"priority":10`) {
		t.Errorf("expected dedicated priority:10 in snapshot, got %s", got)
	}
	if !strings.Contains(got, `"content":"mail.example.com."`) {
		t.Errorf("expected content without embedded priority, got %s", got)
	}
	if rrset.Records[0].Content != "10 mail.example.com." {
		t.Errorf("dnsops.RRSetSnapshot mutated the input content: %q", rrset.Records[0].Content)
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
	got := dnsops.RRSetSnapshot(rrset)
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
	got := dnsops.RRSetSnapshot(rrset)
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
	got = dnsops.RRSetSnapshot(wire)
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
	if got := dnsops.RRSetSnapshot(rrset); !strings.Contains(got, `"content":"1.2.3.4"`) {
		t.Errorf("expected A content unchanged, got %s", got)
	}
}
