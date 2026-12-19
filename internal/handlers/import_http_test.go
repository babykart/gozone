package handlers

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/babykart/gozone/internal/dnsops"
	"github.com/babykart/gozone/internal/middleware"
	"github.com/babykart/gozone/internal/models"
	"github.com/babykart/gozone/internal/testutil"
)

func TestImportZone_BIND(t *testing.T) {
	t.Parallel()
	h, srv := newTestHandlerWithPDNS(t, importPDNS())
	defer srv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)

	bindContent := `$ORIGIN example.com.
$TTL 3600
@ IN SOA ns1.example.com. hostmaster.example.com. 2024010100 3600 900 1209600 3600
@ IN NS ns1.example.com.
www IN A 192.0.2.1
@ IN MX 10 mail.example.com.`

	body := fmt.Sprintf("--boundary\r\nContent-Disposition: form-data; name=\"zonefile\"; filename=\"test.zone\"\r\nContent-Type: text/plain\r\n\r\n%s\r\n--boundary--\r\n", bindContent)
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com./import", strings.NewReader(body))
	r.SetPathValue("zone_id", "example.com.")
	r.Header.Set("Content-Type", "multipart/form-data; boundary=boundary")
	r = withUserContext(r, &models.User{ID: 1, Username: "test", Role: "admin"})

	w := httptest.NewRecorder()
	h.ImportZone(w, r)
	assertImportRedirect(t, w)

	var count int
	h.DB.QueryRow("SELECT COUNT(*) FROM activity_logs WHERE action='import_zone'").Scan(&count)
	if count != 1 {
		t.Errorf("expected a single summary activity log entry, got %d", count)
	}

	var details string
	h.DB.QueryRow("SELECT details FROM activity_logs WHERE action='import_zone' LIMIT 1").Scan(&details)
	if !strings.Contains(details, "Imported 4 RRSets (4 records) from BIND zone file") {
		t.Errorf("expected the summary details to count RRSets and records, got %q", details)
	}
}

// TestImportZone_RFC2317ZoneRedirectEscaped is the RFC 2317 redirect
// regression on the import flow: the success redirect back to the zone view
// must percent-encode an RFC 2317 zone id — a raw "/" in the Location would
// split the zone id into two path segments and 404 the follow-up GET.
//
// The upload is CSV, not BIND: a BIND owner under an RFC 2317 apex carries
// the "/" label, which the record-name validator rejects, while the CSV apex
// shorthand "@" validates in its raw form and resolves in-zone.
func TestImportZone_RFC2317ZoneRedirectEscaped(t *testing.T) {
	t.Parallel()
	h, srv := newTestHandlerWithPDNS(t, importPDNS())
	defer srv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)

	csvContent := "name,type,content,ttl,priority,disabled\n@,NS,ns1.example.com.,3600,0,false"

	body := fmt.Sprintf("--boundary\r\nContent-Disposition: form-data; name=\"zonefile\"; filename=\"test.csv\"\r\nContent-Type: text/csv\r\n\r\n%s\r\n--boundary--\r\n", csvContent)
	r := httptest.NewRequest(http.MethodPost, "/zones/x/import", strings.NewReader(body))
	r.SetPathValue("zone_id", "0/25.2.0.192.in-addr.arpa.")
	r.Header.Set("Content-Type", "multipart/form-data; boundary=boundary")
	r = withUserContext(r, &models.User{ID: 1, Username: "test", Role: "admin"})

	w := httptest.NewRecorder()
	h.ImportZone(w, r)

	if w.Code != http.StatusSeeOther {
		t.Fatalf("expected 303 redirect, got %d body=%s", w.Code, w.Body.String())
	}
	if loc, want := w.Header().Get("Location"), "/zones/0%2F25.2.0.192.in-addr.arpa."; loc != want {
		t.Errorf("Location = %q, want the percent-encoded %q", loc, want)
	}
}

func TestImportZone_CSV(t *testing.T) {
	t.Parallel()
	h, srv := newTestHandlerWithPDNS(t, importPDNS())
	defer srv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)

	csvContent := "name,type,content,ttl,priority,disabled\n@,SOA,\"ns1.example.com. hostmaster.example.com. 2024010100 3600 900 1209600 3600\",3600,0,false\n@,NS,ns1.example.com.,3600,0,false\nwww,A,192.0.2.1,3600,0,false"

	body := fmt.Sprintf("--boundary\r\nContent-Disposition: form-data; name=\"zonefile\"; filename=\"test.csv\"\r\nContent-Type: text/csv\r\n\r\n%s\r\n--boundary--\r\n", csvContent)
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com./import", strings.NewReader(body))
	r.SetPathValue("zone_id", "example.com.")
	r.Header.Set("Content-Type", "multipart/form-data; boundary=boundary")
	r = withUserContext(r, &models.User{ID: 1, Username: "test", Role: "admin"})

	w := httptest.NewRecorder()
	h.ImportZone(w, r)
	assertImportRedirect(t, w)

	var count int
	h.DB.QueryRow("SELECT COUNT(*) FROM activity_logs WHERE action='import_zone'").Scan(&count)
	if count != 1 {
		t.Errorf("expected a single summary activity log entry, got %d", count)
	}
	var details string
	h.DB.QueryRow("SELECT details FROM activity_logs WHERE action='import_zone' LIMIT 1").Scan(&details)
	if !strings.Contains(details, "Imported 3 RRSets (3 records) from CSV zone file") {
		t.Errorf("expected the summary details to count RRSets and records, got %q", details)
	}
}

func TestImportZone_NoFile(t *testing.T) {
	t.Parallel()
	h, srv := newTestHandlerWithPDNS(t, importPDNS())
	defer srv.Close()

	r := httptest.NewRequest(http.MethodPost, "/zones/example.com./import", nil)
	r.SetPathValue("zone_id", "example.com.")
	r.Header.Set("Content-Type", "multipart/form-data; boundary=boundary")
	r = withUserContext(r, &models.User{ID: 1, Username: "test", Role: "admin"})

	w := httptest.NewRecorder()
	h.ImportZone(w, r)
	if w.Code != http.StatusBadRequest {
		t.Errorf("expected 400, got %d", w.Code)
	}
}

func TestImportZone_PDNSError_NoLogs(t *testing.T) {
	t.Parallel()
	h, srv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		// The merge path fetches a before-image first; only the PATCH fails.
		if r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/zones/") {
			w.Header().Set("Content-Type", "application/json")
			w.Write([]byte(`{"rrsets":[]}`)) // #nosec G104 -- test helper
			return
		}
		w.WriteHeader(http.StatusInternalServerError)
	})
	defer srv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)

	csvContent := "name,type,content\nwww,A,192.0.2.1"
	body := fmt.Sprintf("--boundary\r\nContent-Disposition: form-data; name=\"zonefile\"; filename=\"test.csv\"\r\nContent-Type: text/csv\r\n\r\n%s\r\n--boundary--\r\n", csvContent)
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com./import", strings.NewReader(body))
	r.SetPathValue("zone_id", "example.com.")
	r.Header.Set("Content-Type", "multipart/form-data; boundary=boundary")
	r = withUserContext(r, &models.User{ID: 1, Username: "test", Role: "admin"})

	w := httptest.NewRecorder()
	h.ImportZone(w, r)
	if w.Code != http.StatusInternalServerError {
		t.Errorf("expected 500, got %d", w.Code)
	}

	var count int
	h.DB.QueryRow("SELECT COUNT(*) FROM activity_logs WHERE action='import_zone'").Scan(&count)
	if count != 0 {
		t.Errorf("expected 0 activity logs on PDNS error, got %d", count)
	}
}

// TestImportZone_PDNSError_NoRawErrorLeak guards the error-leak contract: when PowerDNS
// returns a backend error whose body carries internal detail (e.g. a SQL
// fragment), that detail must NOT be surfaced to the user. The cause is logged
// server-side; the response body carries only a generic message.
func TestImportZone_PDNSError_NoRawErrorLeak(t *testing.T) {
	t.Parallel()
	leak := "Error while executing query: SELECT password_hash FROM users WHERE id=1"
	h, srv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		// The merge path fetches a before-image first; only the PATCH fails.
		if r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/zones/") {
			w.Header().Set("Content-Type", "application/json")
			w.Write([]byte(`{"rrsets":[]}`)) // #nosec G104 -- test helper
			return
		}
		w.WriteHeader(http.StatusInternalServerError)
		w.Write([]byte(`{"error":"` + leak + `"}`))
	})
	defer srv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)

	csvContent := "name,type,content\nwww,A,192.0.2.1"
	body := fmt.Sprintf("--boundary\r\nContent-Disposition: form-data; name=\"zonefile\"; filename=\"test.csv\"\r\nContent-Type: text/csv\r\n\r\n%s\r\n--boundary--\r\n", csvContent)
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com./import", strings.NewReader(body))
	r.SetPathValue("zone_id", "example.com.")
	r.Header.Set("Content-Type", "multipart/form-data; boundary=boundary")
	r = withUserContext(r, &models.User{ID: 1, Username: "test", Role: "admin"})

	w := httptest.NewRecorder()
	h.ImportZone(w, r)
	if w.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500, got %d", w.Code)
	}

	// The raw upstream detail (SQL fragment, table/column names) must never
	// reach the response body. Only a generic message is rendered.
	respBody := w.Body.String()
	for _, needle := range []string{leak, "SELECT", "password_hash", "unexpected status"} {
		if strings.Contains(respBody, needle) {
			t.Errorf("response body leaks upstream detail %q: %s", needle, respBody)
		}
	}
	if !strings.Contains(respBody, "Failed to create records") {
		t.Errorf("expected generic user-facing message, got: %s", respBody)
	}
}

func TestImportZone_PDNSValidationError(t *testing.T) {
	t.Parallel()
	h, srv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		// The merge path fetches a before-image first; only the PATCH fails.
		if r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/zones/") {
			w.Header().Set("Content-Type", "application/json")
			w.Write([]byte(`{"rrsets":[]}`)) // #nosec G104 -- test helper
			return
		}
		if r.Method == http.MethodPatch && strings.Contains(r.URL.Path, "/zones/") {
			w.WriteHeader(http.StatusUnprocessableEntity)
			w.Write([]byte(`{"error":"unknown record type"}`))
			return
		}
		w.WriteHeader(http.StatusOK)
	})
	defer srv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)

	csvContent := "name,type,content\nwww,A,192.0.2.1"
	body := fmt.Sprintf("--boundary\r\nContent-Disposition: form-data; name=\"zonefile\"; filename=\"test.csv\"\r\nContent-Type: text/csv\r\n\r\n%s\r\n--boundary--\r\n", csvContent)
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com./import", strings.NewReader(body))
	r.SetPathValue("zone_id", "example.com.")
	r.Header.Set("Content-Type", "multipart/form-data; boundary=boundary")
	r = withUserContext(r, &models.User{ID: 1, Username: "test", Role: "admin"})

	w := httptest.NewRecorder()
	h.ImportZone(w, r)
	if w.Code != http.StatusBadRequest {
		t.Errorf("expected 400 for validation error, got %d", w.Code)
	}

	var count int
	h.DB.QueryRow("SELECT COUNT(*) FROM activity_logs WHERE action='import_zone'").Scan(&count)
	if count != 0 {
		t.Errorf("expected 0 activity logs on PDNS validation error, got %d", count)
	}
}

func TestImportZone_PDNSUnauthorizedError(t *testing.T) {
	t.Parallel()
	h, srv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		// The merge path fetches a before-image first; only the PATCH fails.
		if r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/zones/") {
			w.Header().Set("Content-Type", "application/json")
			w.Write([]byte(`{"rrsets":[]}`)) // #nosec G104 -- test helper
			return
		}
		if r.Method == http.MethodPatch && strings.Contains(r.URL.Path, "/zones/") {
			w.WriteHeader(http.StatusUnauthorized)
			w.Write([]byte(`{"error":"unauthorized"}`))
			return
		}
		w.WriteHeader(http.StatusOK)
	})
	defer srv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)

	csvContent := "name,type,content\nwww,A,192.0.2.1"
	body := fmt.Sprintf("--boundary\r\nContent-Disposition: form-data; name=\"zonefile\"; filename=\"test.csv\"\r\nContent-Type: text/csv\r\n\r\n%s\r\n--boundary--\r\n", csvContent)
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com./import", strings.NewReader(body))
	r.SetPathValue("zone_id", "example.com.")
	r.Header.Set("Content-Type", "multipart/form-data; boundary=boundary")
	r = withUserContext(r, &models.User{ID: 1, Username: "test", Role: "admin"})

	w := httptest.NewRecorder()
	h.ImportZone(w, r)
	// Upstream auth failure is a gateway error (502), not a 401: the user's
	// session is valid, GoZone's own PowerDNS credential is broken.
	if w.Code != http.StatusBadGateway {
		t.Errorf("expected 502 for PowerDNS unauthorized error, got %d", w.Code)
	}
}

// TestImportZone_PartialImportsRejected pins the all-or-nothing import
// contract: when any input line or directive cannot be converted into a
// record, the handler must refuse the upload before PowerDNS is called. The
// REPLACE semantics make a partial import destructive for every RRSet the
// file touches.
func TestImportZone_PartialImportsRejected(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name        string
		filename    string
		contentType string
		content     string
	}{
		{
			name:        "BIND invalid line",
			filename:    "test.zone",
			contentType: "text/plain",
			content: `$ORIGIN example.com.
$TTL 3600
www IN A 192.0.2.1
www 300`,
		},
		{
			name:        "BIND include directive",
			filename:    "test.zone",
			contentType: "text/plain",
			content: `$ORIGIN example.com.
$INCLUDE other.zone
www IN A 192.0.2.1`,
		},
		{
			name:        "CSV invalid row",
			filename:    "test.csv",
			contentType: "text/csv",
			content: `name,type,content,ttl,priority,disabled
www,A,192.0.2.1,3600,0,false
www,A,not-an-ip,3600,0,false`,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			patched := false
			h, srv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodPatch {
					patched = true
				}
				importPDNS()(w, r)
			})
			defer srv.Close()

			testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)

			body := fmt.Sprintf("--boundary\r\nContent-Disposition: form-data; name=\"zonefile\"; filename=\"%s\"\r\nContent-Type: %s\r\n\r\n%s\r\n--boundary--\r\n", tc.filename, tc.contentType, tc.content)
			r := httptest.NewRequest(http.MethodPost, "/zones/example.com./import", strings.NewReader(body))
			r.SetPathValue("zone_id", "example.com.")
			r.Header.Set("Content-Type", "multipart/form-data; boundary=boundary")
			r = withUserContext(r, &models.User{ID: 1, Username: "test", Role: "admin"})

			w := httptest.NewRecorder()
			h.ImportZone(w, r)

			if w.Code != http.StatusBadRequest {
				t.Fatalf("expected 400, got %d body=%s", w.Code, w.Body.String())
			}
			if patched {
				t.Fatal("a partial import must not reach PowerDNS")
			}
			if !strings.Contains(w.Body.String(), "no records were imported") {
				t.Errorf("expected the no-mutation message, got: %s", w.Body.String())
			}

			var count int
			h.DB.QueryRow("SELECT COUNT(*) FROM activity_logs WHERE action='import_zone'").Scan(&count)
			if count != 0 {
				t.Errorf("a rejected import must not be audited, got %d activity rows", count)
			}
		})
	}
}

// TestImportZone_RejectionMessageListsReasons pins the user-facing feedback
// contract for a rejected import: the error message carries the total number
// of invalid lines AND the first few as `"<line>" (<reason>)` fragments —
// capped at five with a "(+N more)" marker when truncated — so the operator
// can fix the file without reading the server logs.
func TestImportZone_RejectionMessageListsReasons(t *testing.T) {
	t.Parallel()

	post := func(t *testing.T, content string) (code int, respBody string, patched bool) {
		h, srv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPatch {
				patched = true
			}
			importPDNS()(w, r)
		})
		defer srv.Close()

		testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)

		body := fmt.Sprintf("--boundary\r\nContent-Disposition: form-data; name=\"zonefile\"; filename=\"test.zone\"\r\nContent-Type: text/plain\r\n\r\n%s\r\n--boundary--\r\n", content)
		r := httptest.NewRequest(http.MethodPost, "/zones/example.com./import", strings.NewReader(body))
		r.SetPathValue("zone_id", "example.com.")
		r.Header.Set("Content-Type", "multipart/form-data; boundary=boundary")
		r = withUserContext(r, &models.User{ID: 1, Username: "test", Role: "admin"})

		w := httptest.NewRecorder()
		h.ImportZone(w, r)
		return w.Code, w.Body.String(), patched
	}

	t.Run("six_invalid_lines_truncated_at_five", func(t *testing.T) {
		content := "$ORIGIN example.com.\n$TTL bogus\nbadline1\nbadline2\nbadline3\nbadline4\nbadline5"
		code, respBody, patched := post(t, content)

		if code != http.StatusBadRequest {
			t.Fatalf("expected 400, got %d body=%s", code, respBody)
		}
		if patched {
			t.Error("a rejected import must not reach PowerDNS")
		}
		// The stub error template HTML-escapes the message: the %q quotes
		// around each line text render as &#34; and the "+" of the
		// truncation marker renders as &#43;.
		for _, needle := range []string{
			"Import file contains 6 invalid or unsupported line(s)",
			"&#34;$TTL bogus&#34;", // first fragment: line text
			"invalid $TTL value",   // first fragment: reason
			"&#34;badline4&#34;",   // fifth fragment still shown
			"(&#43;1 more)",        // truncation marker
			"no records were imported",
		} {
			if !strings.Contains(respBody, needle) {
				t.Errorf("response body missing %q: %s", needle, respBody)
			}
		}
		if strings.Contains(respBody, "badline5") {
			t.Errorf("the sixth invalid line must be truncated from the message: %s", respBody)
		}
	})

	t.Run("two_invalid_lines_no_truncation", func(t *testing.T) {
		content := "$ORIGIN example.com.\n$TTL bogus\nbrokenline"
		code, respBody, _ := post(t, content)

		if code != http.StatusBadRequest {
			t.Fatalf("expected 400, got %d body=%s", code, respBody)
		}
		for _, needle := range []string{
			"Import file contains 2 invalid or unsupported line(s)",
			"&#34;$TTL bogus&#34;",
			"&#34;brokenline&#34;",
			"no records were imported",
		} {
			if !strings.Contains(respBody, needle) {
				t.Errorf("response body missing %q: %s", needle, respBody)
			}
		}
		if strings.Contains(respBody, "&#43;") {
			t.Errorf("two fragments need no truncation marker: %s", respBody)
		}
	})

	t.Run("oversized_reason_stays_bounded", func(t *testing.T) {
		// Reasons interpolate upload data verbatim (invalid $TTL values,
		// resolved owner names): the rejection message must stay bounded even
		// when a single invalid value dwarfs the line-text cap.
		huge := strings.Repeat("9", 100000)
		skipped := []skippedLine{
			{Line: "$TTL " + huge, Reason: fmt.Sprintf("invalid $TTL value %q", huge)},
			{Line: "host1 IN A 192.0.2.1", Reason: fmt.Sprintf("owner name %s.example.com. is outside the zone example.com.", huge)},
		}
		msg := importRejectionMessage(skipped)

		const bound = 2000
		if len(msg) > bound {
			t.Errorf("rejection message must stay bounded (≤%d bytes), got %d", bound, len(msg))
		}
		if !strings.Contains(msg, "Import file contains 2 invalid or unsupported line(s)") {
			t.Errorf("bounded message lost the total count: %s", msg)
		}
		if !strings.Contains(msg, "invalid $TTL value \"999") && !strings.Contains(msg, "invalid $TTL value") {
			t.Errorf("bounded message lost the reason prefix: %s", msg)
		}
		if strings.Contains(msg, huge) {
			t.Errorf("the oversized upload data leaked into the message verbatim")
		}
		if !strings.Contains(msg, "...") {
			t.Errorf("truncated fragments must carry the ellipsis marker: %s", msg)
		}
	})
}

// TestImportZone_ConcurrentCreateSerialized est la régression lost-update
// import↔création: un PATCH REPLACE d'import passant entre le fetch et le
// PATCH d'une création concurrente écrasait silencieusement l'enregistrement
// importé (ou le nouveau, selon l'ordre). Le mock PDNS garde un état en
// mémoire et signale l'instant où la création entre dans son fetch, afin de
// placer l'import strictement dans la fenêtre que le verrou ferme.
func TestImportZone_ConcurrentCreateSerialized(t *testing.T) {
	t.Parallel()
	var (
		mu     sync.Mutex
		rrsets = map[string][]models.RecordInfo{}
	)
	getStarted := make(chan struct{})
	var getOnce sync.Once

	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet {
			getOnce.Do(func() { close(getStarted) })
			mu.Lock()
			out := make([]models.RRSet, 0, len(rrsets))
			for key, records := range rrsets {
				parts := strings.SplitN(key, "|", 2)
				out = append(out, models.RRSet{Name: parts[0], Type: parts[1], TTL: 3600, Records: records})
			}
			mu.Unlock()
			json.NewEncoder(w).Encode(struct {
				RRSets []models.RRSet `json:"rrsets"`
			}{RRSets: out}) // #nosec G104 -- test helper
			return
		}
		if r.Method == http.MethodPatch {
			var payload struct {
				RRSets []models.RRSet `json:"rrsets"`
			}
			json.NewDecoder(r.Body).Decode(&payload) // #nosec G104 -- test helper
			mu.Lock()
			for _, rr := range payload.RRSets {
				rrsets[rr.Name+"|"+rr.Type] = rr.Records
			}
			mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	})
	defer pdnsSrv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)
	ctx := context.WithValue(context.Background(), middleware.UserContextKey,
		&models.User{ID: 1, Username: "admin", Role: "admin"})

	// La création démarre et détient le verrou de zone pendant tout son
	// fetch→merge→PATCH.
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		body := "name=www&type=A&content=192.0.2.20&ttl=3600"
		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/zones/example.com./records/create", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.SetPathValue("zone_id", "example.com.")
		h.CreateRecord(w, req.WithContext(ctx))
		if w.Code != http.StatusSeeOther {
			t.Errorf("create: expected 303, got %d (%s)", w.Code, w.Body.String())
		}
	}()

	// N'importer que lorsque la création est à l'intérieur de son fetch: sans
	// le verrou sur l'import, son PATCH REPLACE passerait entre le fetch et le
	// PATCH de la création et serait écrasé.
	<-getStarted

	bindContent := "$ORIGIN example.com.\n$TTL 3600\nwww IN A 192.0.2.10"
	impBody := fmt.Sprintf("--boundary\r\nContent-Disposition: form-data; name=\"zonefile\"; filename=\"test.zone\"\r\nContent-Type: text/plain\r\n\r\n%s\r\n--boundary--\r\n", bindContent)
	impReq := httptest.NewRequest(http.MethodPost, "/zones/example.com./import", strings.NewReader(impBody))
	impReq.SetPathValue("zone_id", "example.com.")
	impReq.Header.Set("Content-Type", "multipart/form-data; boundary=boundary")
	impReq = withUserContext(impReq, &models.User{ID: 1, Username: "admin", Role: "admin"})
	impW := httptest.NewRecorder()
	h.ImportZone(impW, impReq)
	if impW.Code != http.StatusSeeOther {
		t.Fatalf("import: expected 303, got %d (%s)", impW.Code, impW.Body.String())
	}

	wg.Wait()

	mu.Lock()
	got := rrsets["www.example.com.|A"]
	mu.Unlock()
	// Fusion sérialisée: la création détient le verrou pendant son
	// fetch→merge→PATCH, donc le GET before-image de l'import (mode fusion
	// par défaut) observe 192.0.2.20 et y AJOUTE 192.0.2.10 au lieu de
	// l'écraser. Les deux enregistrements doivent survivre.
	contents := map[string]bool{}
	for _, rec := range got {
		contents[rec.Content] = true
	}
	if len(got) != 2 || !contents["192.0.2.20"] || !contents["192.0.2.10"] {
		t.Fatalf("serialized import merge must keep both records, got %+v", got)
	}
}

// TestImportZone_BindRelativeTargetsResolved vérifie de bout en bout que les
// cibles relatives BIND sont résolues contre $ORIGIN avant l'envoi à
// PowerDNS: "mail" devient "mail.example.com.", "target.example" devient
// "target.example.example.com.", les noms absolus passent inchangés.
func TestImportZone_BindRelativeTargetsResolved(t *testing.T) {
	t.Parallel()
	var sent []models.RRSet
	h, srv := newTestHandlerWithPDNS(t, captureRRSets(t, &sent))
	defer srv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)

	bindContent := `$ORIGIN example.com.
$TTL 3600
@ IN MX 10 mail
www IN CNAME target.example
alias IN CNAME target.example.com.`

	body := fmt.Sprintf("--boundary\r\nContent-Disposition: form-data; name=\"zonefile\"; filename=\"test.zone\"\r\nContent-Type: text/plain\r\n\r\n%s\r\n--boundary--\r\n", bindContent)
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com./import", strings.NewReader(body))
	r.SetPathValue("zone_id", "example.com.")
	r.Header.Set("Content-Type", "multipart/form-data; boundary=boundary")
	r = withUserContext(r, &models.User{ID: 1, Username: "test", Role: "admin"})

	w := httptest.NewRecorder()
	h.ImportZone(w, r)
	assertImportRedirect(t, w)

	want := map[string]string{
		"MX":          "10 mail.example.com.",
		"CNAME:www":   "target.example.example.com.",
		"CNAME:alias": "target.example.com.",
	}
	got := map[string]string{}
	for _, rr := range sent {
		key := rr.Type
		if rr.Type == "CNAME" {
			key = "CNAME:" + strings.Split(rr.Name, ".")[0]
		}
		got[key] = rr.Records[0].Content
	}
	for k, w := range want {
		if got[k] != w {
			t.Errorf("%s = %q, want %q (all sent: %+v)", k, got[k], w, sent)
		}
	}
}

// TestImportZone_MergeDefaultKeepsSibling pins the default merge mode: with
// no `mode` field, an imported RRSet is merged into the existing one — the
// pre-existing sibling record AND its comments survive — and the audit row
// carries a before-image plus the mode name.
func TestImportZone_MergeDefaultKeepsSibling(t *testing.T) {
	t.Parallel()
	existing := []models.RRSet{
		{
			Name: "www.example.com.", Type: "A", TTL: 300,
			Records:  []models.RecordInfo{{Content: "1.2.3.4", Disabled: false}},
			Comments: &models.CommentPatch{Items: []models.Comment{{Content: "ops", Account: ""}}},
		},
		{
			Name: "example.com.", Type: "SOA", TTL: 3600,
			Records: []models.RecordInfo{{Content: "ns1.example.com. hostmaster.example.com. 2024010100 3600 900 1209600 3600", Disabled: false}},
		},
	}
	var patched []models.RRSet
	h, srv := newTestHandlerWithPDNS(t, importCaptureMock(t, existing, &patched))
	defer srv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)

	bindContent := `$ORIGIN example.com.
$TTL 3600
@ IN SOA ns1.example.com. hostmaster.example.com. 2024020200 3600 900 1209600 3600
www IN A 5.6.7.8`

	w := postImport(t, h, "example.com.", importBody("test.zone", "text/plain", bindContent, ""))
	assertImportRedirect(t, w)

	www := findPatchedRRSet(patched, "www.example.com.", "A")
	if www == nil {
		t.Fatalf("PATCH carries no www/A RRSet: %+v", patched)
	}
	assertRecordContents(t, www, []string{"1.2.3.4", "5.6.7.8"})
	if !rrsetHasComment(www, "ops") {
		t.Errorf("merged www/A must preserve the existing 'ops' comment, got %+v", www.Comments)
	}

	details, oldValue, newValue := importAuditRow(t, h)
	if oldValue == "" {
		t.Error("import_zone audit row must carry a before-image old_value")
	}
	if !strings.Contains(oldValue, "1.2.3.4") {
		t.Errorf("old_value must snapshot the pre-import www/A record, got %q", oldValue)
	}
	if !strings.Contains(newValue, "1.2.3.4") || !strings.Contains(newValue, "5.6.7.8") {
		t.Errorf("new_value must carry the post-merge www/A image (existing + imported), got %q", newValue)
	}
	if !strings.Contains(details, "merge") {
		t.Errorf("details must name the merge mode, got %q", details)
	}
}

// TestImportZone_ReplaceModeExplicitAndAudited pins the explicit replace
// mode: the imported RRSet fully replaces the existing one (sibling record
// dropped) and the audit row still snapshots the replaced before-image.
func TestImportZone_ReplaceModeExplicitAndAudited(t *testing.T) {
	t.Parallel()
	existing := []models.RRSet{
		{
			Name: "www.example.com.", Type: "A", TTL: 300,
			Records: []models.RecordInfo{{Content: "1.2.3.4", Disabled: false}},
		},
	}
	var patched []models.RRSet
	h, srv := newTestHandlerWithPDNS(t, importCaptureMock(t, existing, &patched))
	defer srv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)

	bindContent := `$ORIGIN example.com.
$TTL 3600
www IN A 5.6.7.8`

	w := postImport(t, h, "example.com.", importBody("test.zone", "text/plain", bindContent, "replace"))
	assertImportRedirect(t, w)

	www := findPatchedRRSet(patched, "www.example.com.", "A")
	if www == nil {
		t.Fatalf("PATCH carries no www/A RRSet: %+v", patched)
	}
	assertRecordContents(t, www, []string{"5.6.7.8"})

	details, oldValue, newValue := importAuditRow(t, h)
	if !strings.Contains(oldValue, "1.2.3.4") {
		t.Errorf("old_value must snapshot the replaced www/A record, got %q", oldValue)
	}
	if !strings.Contains(newValue, "5.6.7.8") || strings.Contains(newValue, "1.2.3.4") {
		t.Errorf("new_value must carry only the imported post-replace image, got %q", newValue)
	}
	if !strings.Contains(details, "replace") {
		t.Errorf("details must name the replace mode, got %q", details)
	}
}

// TestImportZone_ReplaceModeDeduplicatesDuplicateLines pins the replace mode
// dedup contract end-to-end for both upload formats: repeated BIND lines or
// repeated CSV rows within one RRSet collapse to their first occurrence
// instead of sending duplicate records to PowerDNS (which rejects them).
func TestImportZone_ReplaceModeDeduplicatesDuplicateLines(t *testing.T) {
	t.Parallel()
	existing := []models.RRSet{
		{
			Name: "www.example.com.", Type: "A", TTL: 300,
			Records: []models.RecordInfo{{Content: "1.2.3.4", Disabled: false}},
		},
	}

	t.Run("bind", func(t *testing.T) {
		var patched []models.RRSet
		h, srv := newTestHandlerWithPDNS(t, importCaptureMock(t, existing, &patched))
		defer srv.Close()

		testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)

		bindContent := `$ORIGIN example.com.
$TTL 3600
www IN A 5.6.7.8
www IN A 5.6.7.8
www IN A 9.9.9.9`

		w := postImport(t, h, "example.com.", importBody("test.zone", "text/plain", bindContent, "replace"))
		assertImportRedirect(t, w)

		www := findPatchedRRSet(patched, "www.example.com.", "A")
		if www == nil {
			t.Fatalf("PATCH carries no www/A RRSet: %+v", patched)
		}
		assertRecordContents(t, www, []string{"5.6.7.8", "9.9.9.9"})
	})

	t.Run("csv", func(t *testing.T) {
		var patched []models.RRSet
		h, srv := newTestHandlerWithPDNS(t, importCaptureMock(t, existing, &patched))
		defer srv.Close()

		testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)

		csvContent := "name,type,ttl,content\n" +
			"www.example.com.,A,3600,5.6.7.8\n" +
			"www.example.com.,A,3600,5.6.7.8\n" +
			"www.example.com.,A,3600,9.9.9.9"

		w := postImport(t, h, "example.com.", importBody("test.csv", "text/csv", csvContent, "replace"))
		assertImportRedirect(t, w)

		www := findPatchedRRSet(patched, "www.example.com.", "A")
		if www == nil {
			t.Fatalf("PATCH carries no www/A RRSet: %+v", patched)
		}
		assertRecordContents(t, www, []string{"5.6.7.8", "9.9.9.9"})
	})
}

// TestImportZone_SOASingletonMerge pins the SOA overlay contract of merge
// mode: the imported SOA fully replaces the existing SOA RRSet (exactly one
// SOA record survives, with the imported serial and TTL), while a nil
// comments patch on the imported SOA preserves the existing SOA comments;
// NS records merge additively and ordinary RRSets keep their existing
// records.
func TestImportZone_SOASingletonMerge(t *testing.T) {
	t.Parallel()
	existing := []models.RRSet{
		{
			Name: "example.com.", Type: "SOA", TTL: 3000,
			Records:  []models.RecordInfo{{Content: "ns1.example.com. hostmaster.example.com. 2024010100 3600 900 1209600 3600", Disabled: false}},
			Comments: &models.CommentPatch{Items: []models.Comment{{Content: "existing soa comment", Account: ""}}},
		},
		{
			Name: "example.com.", Type: "NS", TTL: 3600,
			Records: []models.RecordInfo{{Content: "ns1.example.com.", Disabled: false}},
		},
		{
			Name: "www.example.com.", Type: "A", TTL: 3600,
			Records: []models.RecordInfo{{Content: "1.2.3.4", Disabled: false}},
		},
	}
	var patched []models.RRSet
	h, srv := newTestHandlerWithPDNS(t, importCaptureMock(t, existing, &patched))
	defer srv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)

	bindContent := `$ORIGIN example.com.
$TTL 3600
@ IN SOA ns1.example.com. hostmaster.example.com. 2024020200 3600 900 1209600 3600
@ IN NS ns2.example.com.
www IN A 5.6.7.8`

	w := postImport(t, h, "example.com.", importBody("test.zone", "text/plain", bindContent, ""))
	assertImportRedirect(t, w)

	soa := findPatchedRRSet(patched, "example.com.", "SOA")
	if soa == nil || len(soa.Records) != 1 {
		t.Fatalf("merge must leave exactly one SOA record, got %+v", soa)
	}
	if !strings.Contains(soa.Records[0].Content, "2024020200") || strings.Contains(soa.Records[0].Content, "2024010100") {
		t.Errorf("imported SOA must fully replace the existing one, got %q", soa.Records[0].Content)
	}
	if soa.TTL != 3600 {
		t.Errorf("imported SOA must set the RRSet TTL, got %d", soa.TTL)
	}
	if !rrsetHasComment(soa, "existing soa comment") {
		t.Errorf("imported SOA with nil comments must preserve the existing SOA comments, got %+v", soa.Comments)
	}

	ns := findPatchedRRSet(patched, "example.com.", "NS")
	if ns == nil {
		t.Fatal("PATCH carries no apex NS RRSet")
	}
	assertRecordContents(t, ns, []string{"ns1.example.com.", "ns2.example.com."})

	www := findPatchedRRSet(patched, "www.example.com.", "A")
	if www == nil {
		t.Fatal("PATCH carries no www/A RRSet")
	}
	assertRecordContents(t, www, []string{"1.2.3.4", "5.6.7.8"})
}

// TestImportZone_SOACommentOverlay pins the non-nil comment case of the SOA
// overlay: an imported SOA carrying comments replaces the whole RRSet
// including its comments — the previous SOA comment must not survive.
func TestImportZone_SOACommentOverlay(t *testing.T) {
	t.Parallel()
	existing := []models.RRSet{
		{
			Name: "example.com.", Type: "SOA", TTL: 3000,
			Records:  []models.RecordInfo{{Content: "ns1.example.com. hostmaster.example.com. 2024010100 3600 900 1209600 3600", Disabled: false}},
			Comments: &models.CommentPatch{Items: []models.Comment{{Content: "existing soa comment", Account: ""}}},
		},
	}
	var patched []models.RRSet
	h, srv := newTestHandlerWithPDNS(t, importCaptureMock(t, existing, &patched))
	defer srv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)

	csvContent := "name,type,content,ttl,priority,disabled,comment\n" +
		`@,SOA,"ns1.example.com. hostmaster.example.com. 2024020200 3600 900 1209600 3600",3600,0,false,soa import comment`

	w := postImport(t, h, "example.com.", importBody("test.csv", "text/csv", csvContent, ""))
	assertImportRedirect(t, w)

	soa := findPatchedRRSet(patched, "example.com.", "SOA")
	if soa == nil || len(soa.Records) != 1 {
		t.Fatalf("merge must leave exactly one SOA record, got %+v", soa)
	}
	if !strings.Contains(soa.Records[0].Content, "2024020200") {
		t.Errorf("imported SOA must replace the existing one, got %q", soa.Records[0].Content)
	}
	if soa.TTL != 3600 {
		t.Errorf("imported SOA must set the RRSet TTL, got %d", soa.TTL)
	}
	if !rrsetHasComment(soa, "soa import comment") || rrsetHasComment(soa, "existing soa comment") {
		t.Errorf("imported SOA comments must replace the existing ones when non-empty, got %+v", soa.Comments)
	}
}

// TestImportZone_MergeMultiRecordAndDuplicates pins the dedup contract of
// merge mode: an imported record whose content exactly matches an existing
// sibling keeps the EXISTING occurrence (first-occurrence wins), so merging
// [5.6.7.8, 9.9.9.9, 1.2.3.4] into an existing [1.2.3.4] yields exactly the
// three distinct records.
func TestImportZone_MergeMultiRecordAndDuplicates(t *testing.T) {
	t.Parallel()
	existing := []models.RRSet{
		{
			Name: "www.example.com.", Type: "A", TTL: 3600,
			Records: []models.RecordInfo{{Content: "1.2.3.4", Disabled: false}},
		},
	}
	var patched []models.RRSet
	h, srv := newTestHandlerWithPDNS(t, importCaptureMock(t, existing, &patched))
	defer srv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)

	bindContent := `$ORIGIN example.com.
$TTL 3600
www IN A 5.6.7.8
www IN A 9.9.9.9
www IN A 1.2.3.4`

	w := postImport(t, h, "example.com.", importBody("test.zone", "text/plain", bindContent, ""))
	assertImportRedirect(t, w)

	www := findPatchedRRSet(patched, "www.example.com.", "A")
	if www == nil {
		t.Fatal("PATCH carries no www/A RRSet")
	}
	assertRecordContents(t, www, []string{"1.2.3.4", "5.6.7.8", "9.9.9.9"})
}

// TestImportZone_BindMXSRVMergeWithSiblings pins priority-type merging: the
// existing zone state arrives in PowerDNS read form (priority separate from
// content); merge mode must re-embed both the existing and the imported
// priorities into the wire content sent to the PATCH.
func TestImportZone_BindMXSRVMergeWithSiblings(t *testing.T) {
	t.Parallel()
	existing := []models.RRSet{
		{
			// PowerDNS wire form, as ListRecords receives it: the priority is
			// embedded in the content and the client detaches it on read.
			Name: "example.com.", Type: "MX", TTL: 3600,
			Records: []models.RecordInfo{{Content: "10 mail1.example.com.", Disabled: false}},
		},
		{
			Name: "_sip._tcp.example.com.", Type: "SRV", TTL: 3600,
			Records: []models.RecordInfo{{Content: "10 5 5060 sip1.example.com.", Disabled: false}},
		},
	}
	var patched []models.RRSet
	h, srv := newTestHandlerWithPDNS(t, importCaptureMock(t, existing, &patched))
	defer srv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)

	bindContent := `$ORIGIN example.com.
$TTL 3600
@ IN MX 20 mail2.example.com.
_sip._tcp IN SRV 10 5 5061 sip2.example.com.`

	w := postImport(t, h, "example.com.", importBody("test.zone", "text/plain", bindContent, ""))
	assertImportRedirect(t, w)

	mx := findPatchedRRSet(patched, "example.com.", "MX")
	if mx == nil {
		t.Fatal("PATCH carries no apex MX RRSet")
	}
	assertRecordContents(t, mx, []string{"10 mail1.example.com.", "20 mail2.example.com."})
	for _, rec := range mx.Records {
		if rec.Priority != 0 {
			t.Errorf("PATCH write form must embed priority in the content, got priority %d on %q", rec.Priority, rec.Content)
		}
	}

	srvRR := findPatchedRRSet(patched, "_sip._tcp.example.com.", "SRV")
	if srvRR == nil {
		t.Fatal("PATCH carries no _sip._tcp SRV RRSet")
	}
	assertRecordContents(t, srvRR, []string{"10 5 5060 sip1.example.com.", "10 5 5061 sip2.example.com."})
}

// TestImportZone_CSVMXPriorityMerge pins CSV priority handling in merge
// mode: the priority column of an MX row merges into an existing MX RRSet
// read from PowerDNS (bare content + separate priority), and the PATCH
// carries both priorities re-embedded in the wire content.
func TestImportZone_CSVMXPriorityMerge(t *testing.T) {
	t.Parallel()
	existing := []models.RRSet{
		{
			// PowerDNS wire form: the priority is embedded in the content.
			Name: "example.com.", Type: "MX", TTL: 3600,
			Records: []models.RecordInfo{{Content: "10 mail1.example.com.", Disabled: false}},
		},
	}
	var patched []models.RRSet
	h, srv := newTestHandlerWithPDNS(t, importCaptureMock(t, existing, &patched))
	defer srv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)

	csvContent := "name,type,content,ttl,priority,disabled\n" +
		"@,MX,mail2.example.com.,300,20,false"

	w := postImport(t, h, "example.com.", importBody("test.csv", "text/csv", csvContent, ""))
	assertImportRedirect(t, w)

	mx := findPatchedRRSet(patched, "example.com.", "MX")
	if mx == nil {
		t.Fatal("PATCH carries no apex MX RRSet")
	}
	assertRecordContents(t, mx, []string{"10 mail1.example.com.", "20 mail2.example.com."})
	for _, rec := range mx.Records {
		if rec.Priority != 0 {
			t.Errorf("PATCH write form must embed priority in the content, got priority %d on %q", rec.Priority, rec.Content)
		}
	}
}

// TestImportZone_CSVCommentOnNewRRSetOnly pins the comment contract of merge
// mode: a brand-new RRSet imported from CSV carries its CSV comment, while an
// existing RRSet keeps ONLY its pre-existing comments — the imported CSV
// comment cell is ignored for RRSets that already exist.
func TestImportZone_CSVCommentOnNewRRSetOnly(t *testing.T) {
	t.Parallel()
	existing := []models.RRSet{
		{
			Name: "www.example.com.", Type: "A", TTL: 300,
			Records:  []models.RecordInfo{{Content: "1.2.3.4", Disabled: false}},
			Comments: &models.CommentPatch{Items: []models.Comment{{Content: "existing", Account: ""}}},
		},
	}
	var patched []models.RRSet
	h, srv := newTestHandlerWithPDNS(t, importCaptureMock(t, existing, &patched))
	defer srv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)

	csvContent := "name,type,content,ttl,priority,disabled,comment\n" +
		"www,A,5.6.7.8,300,0,false,imported comment\n" +
		"brandnew,A,9.9.9.9,300,0,false,new comment"

	w := postImport(t, h, "example.com.", importBody("test.csv", "text/csv", csvContent, ""))
	assertImportRedirect(t, w)

	brandnew := findPatchedRRSet(patched, "brandnew.example.com.", "A")
	if brandnew == nil {
		t.Fatalf("PATCH carries no brandnew/A RRSet: %+v", patched)
	}
	if !rrsetHasComment(brandnew, "new comment") {
		t.Errorf("new RRSet must carry its imported CSV comment, got %+v", brandnew.Comments)
	}

	www := findPatchedRRSet(patched, "www.example.com.", "A")
	if www == nil {
		t.Fatal("PATCH carries no www/A RRSet")
	}
	assertRecordContents(t, www, []string{"1.2.3.4", "5.6.7.8"})
	if www.Comments == nil || len(www.Comments.Items) != 1 || www.Comments.Items[0].Content != "existing" {
		t.Errorf("existing RRSet must keep only its pre-existing comments, got %+v", www.Comments)
	}
}

// TestImportZone_NewDisabledRecordInExistingRRSet pins the disabled-flag
// contract of merge mode: a NEW record imported with disabled=true keeps its
// disabled flag inside an existing RRSet (the existing sibling stays
// enabled), and an exact duplicate with the OPPOSITE disabled flag keeps the
// EXISTING occurrence — dedup first-occurrence wins.
func TestImportZone_NewDisabledRecordInExistingRRSet(t *testing.T) {
	t.Parallel()
	existing := []models.RRSet{
		{
			Name: "www.example.com.", Type: "A", TTL: 300,
			Records: []models.RecordInfo{{Content: "1.2.3.4", Disabled: false}},
		},
	}

	t.Run("new disabled record merges in", func(t *testing.T) {
		var patched []models.RRSet
		h, srv := newTestHandlerWithPDNS(t, importCaptureMock(t, existing, &patched))
		defer srv.Close()

		testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)

		csvContent := "name,type,content,ttl,priority,disabled\n" +
			"www,A,5.6.7.8,300,0,true"

		w := postImport(t, h, "example.com.", importBody("test.csv", "text/csv", csvContent, ""))
		assertImportRedirect(t, w)

		www := findPatchedRRSet(patched, "www.example.com.", "A")
		if www == nil {
			t.Fatal("PATCH carries no www/A RRSet")
		}
		if len(www.Records) != 2 {
			t.Fatalf("www/A must carry both records, got %+v", www.Records)
		}
		byContent := map[string]models.RecordInfo{}
		for _, rec := range www.Records {
			byContent[rec.Content] = rec
		}
		if rec, ok := byContent["5.6.7.8"]; !ok || !rec.Disabled {
			t.Errorf("new imported record must keep its disabled=true flag, got %+v", www.Records)
		}
		if rec, ok := byContent["1.2.3.4"]; !ok || rec.Disabled {
			t.Errorf("existing record must stay enabled, got %+v", www.Records)
		}
	})

	t.Run("duplicate with opposite disabled keeps existing occurrence", func(t *testing.T) {
		var patched []models.RRSet
		h, srv := newTestHandlerWithPDNS(t, importCaptureMock(t, existing, &patched))
		defer srv.Close()

		testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)

		csvContent := "name,type,content,ttl,priority,disabled\n" +
			"www,A,1.2.3.4,300,0,true"

		w := postImport(t, h, "example.com.", importBody("test.csv", "text/csv", csvContent, ""))
		assertImportRedirect(t, w)

		www := findPatchedRRSet(patched, "www.example.com.", "A")
		if www == nil {
			t.Fatal("PATCH carries no www/A RRSet")
		}
		if len(www.Records) != 1 {
			t.Fatalf("exact duplicate must not grow the RRSet, got %+v", www.Records)
		}
		if www.Records[0].Disabled {
			t.Errorf("first-occurrence dedup must keep the existing enabled record, got %+v", www.Records[0])
		}
	})
}

// TestImportZone_GETFailureAbortsImport pins the abort contract: both modes
// fetch the before-image under the zone lock before PATCHing, so a ListRecords
// failure must render an error, send no PATCH and write no audit row.
func TestImportZone_GETFailureAbortsImport(t *testing.T) {
	t.Parallel()
	newMock := func(patched *bool) testutil.PDNSHandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/zones/") {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			if r.Method == http.MethodPatch && strings.Contains(r.URL.Path, "/zones/") {
				*patched = true
				w.WriteHeader(http.StatusNoContent)
				return
			}
			w.Write([]byte(`[]`)) // #nosec G104 -- test helper
		}
	}

	bindContent := `$ORIGIN example.com.
$TTL 3600
www IN A 5.6.7.8`

	run := func(t *testing.T, mode string) {
		patched := false
		h, srv := newTestHandlerWithPDNS(t, newMock(&patched))
		defer srv.Close()

		testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)

		w := postImport(t, h, "example.com.", importBody("test.zone", "text/plain", bindContent, mode))
		if w.Code != http.StatusInternalServerError {
			t.Errorf("a ListRecords failure must abort the import with a 500 render, got %d body=%s", w.Code, w.Body.String())
		}
		if patched {
			t.Error("no PATCH must reach PowerDNS when the before-image fetch fails")
		}

		var count int
		h.DB.QueryRow("SELECT COUNT(*) FROM activity_logs WHERE action='import_zone'").Scan(&count)
		if count != 0 {
			t.Errorf("a failed import must not be audited, got %d activity rows", count)
		}
	}

	t.Run("merge default", func(t *testing.T) { run(t, "") })
	t.Run("replace", func(t *testing.T) { run(t, "replace") })
}

// TestImportZone_ExplicitZeroTTLSurvivesMergeMode pins the authoritative-TTL
// contract of the import merge path: the importers resolve every TTL to an
// effective value (default 3600 when the cell/directive is absent, explicit
// value otherwise — including a deliberate 0), so the merge must treat the
// parsed TTL as authoritative instead of applying the batch-form "0 = unset"
// convention (which silently rewrote a zero-TTL import to the default or the
// existing RRSet's TTL depending on zone state).
func TestImportZone_ExplicitZeroTTLSurvivesMergeMode(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name       string
		existing   []models.RRSet
		mode       string
		csvContent string
	}{
		{
			name:       "merge into a new rrset keeps ttl 0",
			mode:       "merge",
			csvContent: "name,type,content,ttl,priority,disabled\nwww,A,192.0.2.1,0,0,false",
		},
		{
			name: "merge into an existing rrset overrides its ttl with 0",
			existing: []models.RRSet{{
				Name: "www.example.com.", Type: "A", TTL: 300,
				Records: []models.RecordInfo{{Content: "1.2.3.4", Disabled: false}},
			}},
			mode:       "merge",
			csvContent: "name,type,content,ttl,priority,disabled\nwww,A,5.6.7.8,0,0,false",
		},
		{
			name:       "replace mode keeps ttl 0",
			mode:       "replace",
			csvContent: "name,type,content,ttl,priority,disabled\nwww,A,192.0.2.1,0,0,false",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var patched []models.RRSet
			h, srv := newTestHandlerWithPDNS(t, importCaptureMock(t, tc.existing, &patched))
			defer srv.Close()

			testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)

			w := postImport(t, h, "example.com.", importBody("test.csv", "text/csv", tc.csvContent, tc.mode))
			assertImportRedirect(t, w)

			www := findPatchedRRSet(patched, "www.example.com.", "A")
			if www == nil {
				t.Fatalf("PATCH carries no www/A RRSet: %+v", patched)
			}
			if www.TTL != 0 {
				t.Fatalf("explicit ttl 0 must survive the import, got ttl %d", www.TTL)
			}
		})
	}
}

// TestImportZone_ZeroTTLExportRoundTrip pins the lossless round trip: a
// zero-TTL RRSet exported with RenderZoneCSV (ttl cell "0") re-imports in the
// default merge mode with ttl 0 — not the batch-form default 3600.
func TestImportZone_ZeroTTLExportRoundTrip(t *testing.T) {
	t.Parallel()
	exported := dnsops.RenderZoneCSV(&models.Zone{Name: "example.com."}, []models.RRSet{{
		Name: "www.example.com.", Type: "A", TTL: 0,
		Records: []models.RecordInfo{{Content: "192.0.2.1", Disabled: false}},
	}})
	if !strings.Contains(exported, ",0,") {
		t.Fatalf("test setup: export must carry the ttl 0 cell, got %q", exported)
	}

	var patched []models.RRSet
	h, srv := newTestHandlerWithPDNS(t, importCaptureMock(t, nil, &patched))
	defer srv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)

	w := postImport(t, h, "example.com.", importBody("export.csv", "text/csv", exported, ""))
	assertImportRedirect(t, w)

	www := findPatchedRRSet(patched, "www.example.com.", "A")
	if www == nil {
		t.Fatalf("PATCH carries no www/A RRSet: %+v", patched)
	}
	if www.TTL != 0 {
		t.Fatalf("exported ttl 0 must re-import as ttl 0, got ttl %d", www.TTL)
	}
}

// TestImportZone_ZeroTTLBindExportRoundTrip pins the BIND leg of the lossless
// round trip: a zero-TTL RRSet exported with RenderZoneFile (explicit " 0 "
// TTL token) re-imports in replace mode with ttl 0 — not the $TTL default
// 3600.
func TestImportZone_ZeroTTLBindExportRoundTrip(t *testing.T) {
	t.Parallel()
	exported := dnsops.RenderZoneFile(&models.Zone{Name: "example.com."}, []models.RRSet{
		{
			Name: "example.com.", Type: "SOA", TTL: 3600,
			Records: []models.RecordInfo{{Content: "ns1.example.com. hostmaster.example.com. 2024010100 3600 900 1209600 3600", Disabled: false}},
		},
		{
			Name: "www.example.com.", Type: "A", TTL: 0,
			Records: []models.RecordInfo{{Content: "192.0.2.1", Disabled: false}},
		},
	})
	if !strings.Contains(exported, "www 0 IN A 192.0.2.1\n") {
		t.Fatalf("test setup: BIND export must carry the explicit ttl 0 token, got %q", exported)
	}

	var patched []models.RRSet
	h, srv := newTestHandlerWithPDNS(t, importCaptureMock(t, nil, &patched))
	defer srv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)

	w := postImport(t, h, "example.com.", importBody("export.zone", "text/plain", exported, "replace"))
	assertImportRedirect(t, w)

	www := findPatchedRRSet(patched, "www.example.com.", "A")
	if www == nil {
		t.Fatalf("PATCH carries no www/A RRSet: %+v", patched)
	}
	if www.TTL != 0 {
		t.Fatalf("exported BIND ttl 0 must re-import as ttl 0, got ttl %d", www.TTL)
	}
}

// (The audit snapshot helper unit tests moved with the helpers to the dnsops
// package — see internal/dnsops/batch_helpers_test.go. Key-matching coverage
// lives at handler level: mixed-case canonical keys in
// TestImportZone_MixedCaseOwnerMergeAndAudit, unaffected-exclusion in
// TestImportZone_BeforeImageBoundedAndExcludesUnaffected.)

// TestImportZone_MixedCaseOwnerMergeAndAudit pins canonical key matching: the
// pre-import zone state may carry a differently-cased owner name (PowerDNS
// preserves case); the merge must match it against the imported canonical
// name via dnsops.RRSetKey and still capture the before-image for the audit
// row.
func TestImportZone_MixedCaseOwnerMergeAndAudit(t *testing.T) {
	t.Parallel()
	existing := []models.RRSet{
		{
			Name: "WWW.Example.COM.", Type: "A", TTL: 300,
			Records: []models.RecordInfo{{Content: "1.2.3.4", Disabled: false}},
		},
	}
	var patched []models.RRSet
	h, srv := newTestHandlerWithPDNS(t, importCaptureMock(t, existing, &patched))
	defer srv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)

	bindContent := `$ORIGIN example.com.
$TTL 3600
www.example.com. IN A 5.6.7.8`

	w := postImport(t, h, "example.com.", importBody("test.zone", "text/plain", bindContent, ""))
	assertImportRedirect(t, w)

	www := findPatchedRRSet(patched, "www.example.com.", "A")
	if www == nil {
		t.Fatalf("PATCH carries no www/A RRSet under the canonical key: %+v", patched)
	}
	assertRecordContents(t, www, []string{"1.2.3.4", "5.6.7.8"})

	_, oldValue, _ := importAuditRow(t, h)
	if oldValue == "" || !strings.Contains(oldValue, "1.2.3.4") {
		t.Errorf("before-image must be captured through canonical key matching, got %q", oldValue)
	}
}

// TestImportZone_InvalidModeFallsBackToMerge pins the fallback: an unknown
// mode value behaves exactly like the default merge mode (sibling records
// survive).
func TestImportZone_InvalidModeFallsBackToMerge(t *testing.T) {
	t.Parallel()
	existing := []models.RRSet{
		{
			Name: "www.example.com.", Type: "A", TTL: 300,
			Records: []models.RecordInfo{{Content: "1.2.3.4", Disabled: false}},
		},
	}
	var patched []models.RRSet
	h, srv := newTestHandlerWithPDNS(t, importCaptureMock(t, existing, &patched))
	defer srv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)

	bindContent := `$ORIGIN example.com.
$TTL 3600
www IN A 5.6.7.8`

	w := postImport(t, h, "example.com.", importBody("test.zone", "text/plain", bindContent, "bogus"))
	assertImportRedirect(t, w)

	www := findPatchedRRSet(patched, "www.example.com.", "A")
	if www == nil {
		t.Fatal("PATCH carries no www/A RRSet")
	}
	assertRecordContents(t, www, []string{"1.2.3.4", "5.6.7.8"})
}

// TestImportZone_BeforeImageBoundedAndExcludesUnaffected pins the audit
// before-image contract: only RRSets whose key matches an imported key are
// snapshotted (an untouched RRSet must not leak into old_value), the
// snapshot is a single-encoded JSON array capped at 100 entries, and the
// details name the omitted count when the affected set exceeds the cap.
func TestImportZone_BeforeImageBoundedAndExcludesUnaffected(t *testing.T) {
	t.Parallel()
	// 150 affected RRSets: every name is referenced by the import file, so
	// all 150 qualify for the before-image — 50 over the 100-entry cap. The
	// details must report the full affected count, not stop at the cutoff.
	existing := make([]models.RRSet, 0, 151)
	var bindLines []string
	for i := 0; i < 150; i++ {
		name := fmt.Sprintf("r%d.example.com.", i)
		existing = append(existing, models.RRSet{
			Name:    name,
			Type:    "A",
			TTL:     300,
			Records: []models.RecordInfo{{Content: fmt.Sprintf("10.0.0.%d", i), Disabled: false}},
		})
		bindLines = append(bindLines, fmt.Sprintf("%s IN A 10.1.0.%d", name, i))
	}
	existing = append(existing, models.RRSet{
		Name:    "untouched.example.com.",
		Type:    "A",
		TTL:     300,
		Records: []models.RecordInfo{{Content: "192.0.2.99", Disabled: false}},
	})

	var patched []models.RRSet
	h, srv := newTestHandlerWithPDNS(t, importCaptureMock(t, existing, &patched))
	defer srv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)

	bindContent := "$ORIGIN example.com.\n$TTL 3600\n" + strings.Join(bindLines, "\n")

	w := postImport(t, h, "example.com.", importBody("test.zone", "text/plain", bindContent, ""))
	assertImportRedirect(t, w)

	details, oldValue, _ := importAuditRow(t, h)
	if oldValue == "" {
		t.Fatal("import_zone audit row must carry a before-image old_value")
	}

	// Single-encoded JSON array of objects (a double-encoded string fails here).
	var snapshot []map[string]interface{}
	if err := json.Unmarshal([]byte(oldValue), &snapshot); err != nil {
		t.Fatalf("old_value must decode as a JSON array of RRSet snapshots: %v", err)
	}
	if len(snapshot) != 100 {
		t.Errorf("before-image must be capped at 100 RRSets, got %d", len(snapshot))
	}
	if !strings.Contains(oldValue, "10.0.0.0") {
		t.Error("before-image must snapshot affected RRSets")
	}
	if strings.Contains(oldValue, "untouched") || strings.Contains(oldValue, "192.0.2.99") {
		t.Error("unaffected RRSets must not appear in the before-image")
	}
	if !strings.Contains(details, "before-image") || !strings.Contains(details, "of 150") {
		t.Errorf("details must note the omitted 150 affected record sets, got %q", details)
	}
}
