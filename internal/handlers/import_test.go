package handlers

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/babykart/gozone/internal/dnsops"
	"github.com/babykart/gozone/internal/models"
	"github.com/babykart/gozone/internal/testutil"
)

func importPDNS() testutil.PDNSHandlerFunc {
	// Serves GET /zones/ ListRecords from an empty zone so a merge-aware
	// ImportZone decodes a clean before-image, and ACKs every PATCH with 204.
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")

		if r.Method == http.MethodPatch && strings.Contains(r.URL.Path, "/zones/") {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/zones/") {
			// #nosec G104 -- test helper
			json.NewEncoder(w).Encode(struct {
				RRSets []models.RRSet `json:"rrsets"`
			}{})
			return
		}
		w.Write([]byte(`[]`))
	}
}

func assertImportRedirect(t *testing.T, w *httptest.ResponseRecorder) {
	t.Helper()
	if w.Code != http.StatusSeeOther {
		t.Errorf("expected 303 redirect, got %d body=%s", w.Code, w.Body.String())
	}
}

// findRRSetByName locates an RRSet by exact (folded) name and type.
func findRRSetByName(rrsets []models.RRSet, name, rtype string) *models.RRSet {
	for i := range rrsets {
		if rrsets[i].Name == name && rrsets[i].Type == rtype {
			return &rrsets[i]
		}
	}
	return nil
}

func TestDetectFormat(t *testing.T) {
	t.Parallel()
	if format := detectFormat("zone.csv"); format != "csv" {
		t.Errorf("expected csv, got %s", format)
	}
	if format := detectFormat("zone.zone"); format != "bind" {
		t.Errorf("expected bind, got %s", format)
	}
	if format := detectFormat("zone"); format != "bind" {
		t.Errorf("expected bind for unknown, got %s", format)
	}
}

func TestAppendIfMissing(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		in   []string
		v    string
		want []string
	}{
		{"nil_empty", nil, "", nil},
		{"nil_new", nil, "x", []string{"x"}},
		{"existing", []string{"a", "b"}, "b", []string{"a", "b"}},
		{"missing", []string{"a", "b"}, "c", []string{"a", "b", "c"}},
		{"empty_into_existing", []string{"a"}, "", []string{"a"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := appendIfMissing(tc.in, tc.v)
			if len(got) != len(tc.want) {
				t.Fatalf("len = %d, want %d (%v)", len(got), len(tc.want), got)
			}
			for i := range got {
				if got[i] != tc.want[i] {
					t.Errorf("got[%d] = %q, want %q", i, got[i], tc.want[i])
				}
			}
		})
	}
}

// --- Merge/replace mode tests (web zone import) -----------------------------
//
// ImportZone gains a `mode` form field: `merge` (default) merges imported
// RRSets into the existing zone state under the zone lock, `replace` keeps
// the historical REPLACE semantics. Both modes audit a before-image. The
// mocks below serve the pre-import zone state via GET ListRecords (PowerDNS
// read form) and capture the PATCH body.

// importCaptureMock serves GET ListRecords from existing (read form) and
// captures the PATCH body into patched. Unlike the shared captureRRSets
// helper it lets each test pin the pre-import zone state.
func importCaptureMock(t *testing.T, existing []models.RRSet, patched *[]models.RRSet) testutil.PDNSHandlerFunc {
	t.Helper()
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/zones/") {
			// #nosec G104 -- test helper
			json.NewEncoder(w).Encode(struct {
				RRSets []models.RRSet `json:"rrsets"`
			}{RRSets: existing})
			return
		}
		if r.Method == http.MethodPatch && strings.Contains(r.URL.Path, "/zones/") {
			var payload struct {
				RRSets []models.RRSet `json:"rrsets"`
			}
			if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
				t.Errorf("decode PATCH body: %v", err)
			}
			*patched = payload.RRSets
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.Write([]byte(`[]`)) // #nosec G104 -- test helper
	}
}

// importBody builds the multipart upload body; the mode field is omitted when
// mode is empty so the default-mode path is exercised.
func importBody(filename, contentType, fileContent, mode string) string {
	var b strings.Builder
	b.WriteString("--boundary\r\n")
	fmt.Fprintf(&b, "Content-Disposition: form-data; name=\"zonefile\"; filename=\"%s\"\r\n", filename)
	fmt.Fprintf(&b, "Content-Type: %s\r\n\r\n", contentType)
	b.WriteString(fileContent)
	b.WriteString("\r\n")
	if mode != "" {
		b.WriteString("--boundary\r\n")
		b.WriteString("Content-Disposition: form-data; name=\"mode\"\r\n\r\n")
		b.WriteString(mode)
		b.WriteString("\r\n")
	}
	b.WriteString("--boundary--\r\n")
	return b.String()
}

func postImport(t *testing.T, h *Handler, zoneID, body string) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest(http.MethodPost, "/zones/"+zoneID+"/import", strings.NewReader(body))
	r.SetPathValue("zone_id", zoneID)
	r.Header.Set("Content-Type", "multipart/form-data; boundary=boundary")
	r = withUserContext(r, &models.User{ID: 1, Username: "test", Role: "admin"})
	w := httptest.NewRecorder()
	h.ImportZone(w, r)
	return w
}

// findPatchedRRSet locates a PATCHed RRSet by canonical (case-folded) key —
// the same dnsops.RRSetKey matching the handler must use for the merge.
func findPatchedRRSet(rrsets []models.RRSet, name, rtype string) *models.RRSet {
	for i := range rrsets {
		if dnsops.RRSetKey(rrsets[i].Name, rrsets[i].Type) == dnsops.RRSetKey(name, rtype) {
			return &rrsets[i]
		}
	}
	return nil
}

// assertRecordContents asserts the RRSet carries exactly the wanted wire-form
// record contents (order-insensitive).
func assertRecordContents(t *testing.T, rr *models.RRSet, want []string) {
	t.Helper()
	got := make([]string, 0, len(rr.Records))
	for _, rec := range rr.Records {
		got = append(got, rec.Content)
	}
	if len(got) != len(want) {
		t.Fatalf("%s/%s records = %v, want exactly %v", rr.Name, rr.Type, got, want)
	}
	seen := make(map[string]bool, len(got))
	for _, c := range got {
		seen[c] = true
	}
	for _, w := range want {
		if !seen[w] {
			t.Errorf("%s/%s missing record %q (got %v)", rr.Name, rr.Type, w, got)
		}
	}
}

func rrsetHasComment(rr *models.RRSet, want string) bool {
	if rr.Comments == nil {
		return false
	}
	for _, c := range rr.Comments.Items {
		if c.Content == want {
			return true
		}
	}
	return false
}

// importAuditRow reads the most recent import_zone audit row.
func importAuditRow(t *testing.T, h *Handler) (details, oldValue, newValue string) {
	t.Helper()
	if err := h.DB.QueryRow(`SELECT details, old_value, new_value FROM activity_logs WHERE action = 'import_zone' ORDER BY id DESC LIMIT 1`).Scan(&details, &oldValue, &newValue); err != nil {
		t.Fatalf("read import_zone audit row: %v", err)
	}
	return details, oldValue, newValue
}

// TestParseZone_RejectsDivergentRRSetTTL pins the shared RRSet TTL contract on
// BOTH import paths: the whole RRSet shares one TTL, so a record whose TTL
// differs from an earlier record of the same name/type is REJECTED with a
// line-attributed reason instead of silently winning (BIND last-wins) or
// losing (CSV first-wins). Same-TTL rows still merge into one RRSet, and the
// BIND check is on the EFFECTIVE TTL (explicit or $TTL/default-resolved).
func TestParseZone_RejectsDivergentRRSetTTL(t *testing.T) {
	t.Parallel()

	t.Run("CSV divergent ttl rejected", func(t *testing.T) {
		input := "name,type,content,ttl,priority,disabled\n" +
			"www,A,192.0.2.1,3600,0,false\n" +
			"www,A,192.0.2.2,900,0,false"
		rrsets, skipped, err := parseCSVZone(csv.NewReader(strings.NewReader(input)), "example.com.")
		if err != nil {
			t.Fatalf("parseCSVZone: %v", err)
		}
		if len(rrsets) != 1 {
			t.Fatalf("rrsets = %d, want 1 (skipped: %+v)", len(rrsets), skipped)
		}
		if len(skipped) != 1 {
			t.Fatalf("skipped = %d, want 1: %+v", len(skipped), skipped)
		}
		if !strings.Contains(skipped[0].Reason, "ttl 900 differs from the 3600") {
			t.Errorf("skip reason = %q, want ttl-divergence message", skipped[0].Reason)
		}
		if rrsets[0].TTL != 3600 || len(rrsets[0].Records) != 1 {
			t.Errorf("first-row RRSet must survive untouched: ttl=%d records=%+v", rrsets[0].TTL, rrsets[0].Records)
		}
	})

	t.Run("CSV same ttl merges", func(t *testing.T) {
		input := "name,type,content,ttl,priority,disabled\n" +
			"www,A,192.0.2.1,3600,0,false\n" +
			"www,A,192.0.2.2,3600,0,false"
		rrsets, skipped, err := parseCSVZone(csv.NewReader(strings.NewReader(input)), "example.com.")
		if err != nil {
			t.Fatalf("parseCSVZone: %v", err)
		}
		if len(skipped) != 0 {
			t.Fatalf("no row should be skipped, got %+v", skipped)
		}
		if len(rrsets) != 1 || len(rrsets[0].Records) != 2 {
			t.Fatalf("want 1 RRSet with 2 records, got %+v", rrsets)
		}
	})

	t.Run("BIND divergent ttl rejected", func(t *testing.T) {
		input := strings.Join([]string{
			"www 3600 IN A 192.0.2.1",
			"www 900 IN A 192.0.2.2",
		}, "\n")
		rrsets, skipped, err := parseBindZone([]byte(input), "example.com.")
		if err != nil {
			t.Fatalf("parseBindZone: %v", err)
		}
		if len(rrsets) != 1 {
			t.Fatalf("rrsets = %d, want 1 (skipped: %+v)", len(rrsets), skipped)
		}
		if len(skipped) != 1 {
			t.Fatalf("skipped = %d, want 1: %+v", len(skipped), skipped)
		}
		if !strings.Contains(skipped[0].Reason, "ttl 900 differs from the 3600") {
			t.Errorf("skip reason = %q, want ttl-divergence message", skipped[0].Reason)
		}
		if rrsets[0].TTL != 3600 || len(rrsets[0].Records) != 1 {
			t.Errorf("first-row RRSet must survive untouched: ttl=%d records=%+v", rrsets[0].TTL, rrsets[0].Records)
		}
	})

	t.Run("BIND effective-default divergence rejected", func(t *testing.T) {
		input := strings.Join([]string{
			"www 300 IN A 192.0.2.1",
			"www IN A 192.0.2.2",
		}, "\n")
		rrsets, skipped, err := parseBindZone([]byte(input), "example.com.")
		if err != nil {
			t.Fatalf("parseBindZone: %v", err)
		}
		if len(rrsets) != 1 {
			t.Fatalf("rrsets = %d, want 1 (skipped: %+v)", len(rrsets), skipped)
		}
		if len(skipped) != 1 {
			t.Fatalf("skipped = %d, want 1: %+v", len(skipped), skipped)
		}
		if !strings.Contains(skipped[0].Reason, "ttl 3600 differs from the 300") {
			t.Errorf("skip reason = %q, want ttl-divergence message (default 3600 vs explicit 300)", skipped[0].Reason)
		}
	})

	t.Run("BIND same ttl merges", func(t *testing.T) {
		input := strings.Join([]string{
			"www 3600 IN A 192.0.2.1",
			"www 3600 IN A 192.0.2.2",
		}, "\n")
		rrsets, skipped, err := parseBindZone([]byte(input), "example.com.")
		if err != nil {
			t.Fatalf("parseBindZone: %v", err)
		}
		if len(skipped) != 0 {
			t.Fatalf("no line should be skipped, got %+v", skipped)
		}
		if len(rrsets) != 1 || len(rrsets[0].Records) != 2 {
			t.Fatalf("want 1 RRSet with 2 records, got %+v", rrsets)
		}
	})
}
