package handlers

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"html/template"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/babykart/gozone/internal/config"
	"github.com/babykart/gozone/internal/database"
	"github.com/babykart/gozone/internal/dnsops"
	"github.com/babykart/gozone/internal/testutil"
)

func newTestDB(t *testing.T) *database.DB {
	t.Helper()
	return testutil.NewTestDB(t)
}

// insertReturnID runs an INSERT and returns the new row's id via
// DB.ExecReturnID, which stays portable across the supported databases
// (the pgx stdlib driver does not implement sql.Result.LastInsertId, so raw
// Exec + LastInsertId would break the dialect test matrix).
func insertReturnID(t *testing.T, db *database.DB, query string, args ...any) int64 {
	t.Helper()
	id, err := db.ExecReturnID(context.Background(), query, args...)
	if err != nil {
		t.Fatalf("insert (%s): %v", query, err)
	}
	return id
}

// testTemplateSet returns a minimal shared template set for unit tests. It
// defines every template used by the handlers so tests don't need to parse the
// real embedded templates.
func testTemplateSet() *template.Template {
	funcMap := template.FuncMap{
		"add":          func(a, b int) int { return a + b },
		"sub":          func(a, b int) int { return a - b },
		"urlquery":     func(s string) string { return s },
		"pathescape":   url.PathEscape,
		"relativeName": func(recordName, zoneName string) string { return recordName },
		"assetVersion": func() string { return "testv" },
		"dict": func(values ...interface{}) (map[string]interface{}, error) {
			if len(values)%2 != 0 {
				return nil, fmt.Errorf("dict expects an even number of arguments")
			}
			dict := make(map[string]interface{}, len(values)/2)
			for i := 0; i < len(values); i += 2 {
				key, ok := values[i].(string)
				if !ok {
					return nil, fmt.Errorf("dict keys must be strings")
				}
				dict[key] = values[i+1]
			}
			return dict, nil
		},
	}
	return template.Must(template.New("test").Funcs(funcMap).Parse(`
		{{define "error.html"}}Error: {{.Message}} Back={{.BackURL}}{{end}}
		{{define "partial_fail.html"}}LEAKED-PREFIX{{template "missing_inner_template"}}{{end}}
		{{define "login.html"}}Login{{end}}
		{{define "dashboard.html"}}Dashboard{{range .Stats}} {{.Label}}={{.Value}}{{end}}{{if .PasswordExpiryWarn}} PASSWORD-EXPIRY-WARN={{.PasswordExpiryWarn}}{{end}}{{end}}
		{{define "zones.html"}}Zones{{range .Zones}} {{.Zone.Name}}{{end}}{{if .PageInfo}} PageInfo={{.PageInfo.Current}}/{{.PageInfo.TotalPages}} PerPage={{.PageInfo.PerPage}} Total={{.PageInfo.Total}}{{end}}{{if .AllCap}} AllCap={{.AllCap}}{{end}}{{end}}
		{{define "zone_create.html"}}Create Zone{{range .DNSTypes}} {{.}}{{end}}{{end}}
		{{define "zone_view.html"}}View Zone: {{.Zone.Name}} Records: {{range .Records}}{{.Record.Content}} {{end}}{{if .RecordPageInfo}} PageInfo={{.RecordPageInfo.Current}}/{{.RecordPageInfo.TotalPages}} PerPage={{.RecordPageInfo.PerPage}} Total={{.RecordPageInfo.Total}}{{end}}{{end}}
		{{define "record_create.html"}}Create Record{{end}}
		{{define "record_edit.html"}}Edit Record{{with .Target}} Target={{.Content}}/{{.Priority}}{{end}}{{end}}
		{{define "users.html"}}Users{{range .Users}} {{.Username}}{{end}}{{if .PageInfo}} PageInfo={{.PageInfo.Current}}/{{.PageInfo.TotalPages}} Search={{.Search}}{{end}}{{end}}
		{{define "user_create.html"}}Create User{{end}}
		{{define "user_edit.html"}}Edit User{{end}}
		{{define "profile.html"}}Profile{{end}}
		{{define "change_password.html"}}Change Password{{end}}
		{{define "api_keys.html"}}API Keys{{range .APIKeys}} {{.Description}} [{{.Scope}}]{{end}}{{if .NewKey}} NewKey={{.NewKey}}{{end}}{{if .PageInfo}} PageInfo={{.PageInfo.Current}}/{{.PageInfo.TotalPages}} Search={{.Search}}{{end}}{{if .Flash}} Flash={{.Flash}}{{end}}{{if .Error}} Error={{.Error}}{{end}}{{end}}
		{{define "groups.html"}}Groups: {{range .Groups}}{{.Name}} {{end}}{{if .PageInfo}} PageInfo={{.PageInfo.Current}}/{{.PageInfo.TotalPages}} Search={{.Search}}{{end}}{{end}}
		{{define "group_edit.html"}}GroupEdit: {{.Group.Name}} {{range .Members}}{{.Username}} {{end}}Zones: {{range .GroupZones}}{{.}} {{end}}AllUsers: {{range .AllUsers}}{{.Username}} {{end}}AllZones: {{range .AllZones}}{{.Zone.Name}} {{end}}{{if .UsersTruncated}}UsersTruncated {{end}}{{if .ZonesTruncated}}ZonesTruncated {{end}}UserSearch={{.UserSearch}} ZoneSearch={{.ZoneSearch}}{{if .MemberPageInfo}} MemberPage={{.MemberPageInfo.Current}}/{{.MemberPageInfo.TotalPages}}/{{.MemberPageInfo.Total}}/{{.MemberPageInfo.PerPage}}{{end}}{{if .ZonePageInfo}} ZonePage={{.ZonePageInfo.Current}}/{{.ZonePageInfo.TotalPages}}/{{.ZonePageInfo.Total}}/{{.ZonePageInfo.PerPage}}{{end}}{{end}}
		{{define "tsigkeys.html"}}TSIG Keys{{range .Keys}} {{.Name}}{{end}}{{if .NewTSIGKey}} NewTSIGKey={{.NewTSIGKey}}{{end}}{{if .PageInfo}} PageInfo={{.PageInfo.Current}}/{{.PageInfo.TotalPages}} Search={{.Search}}{{end}}{{end}}
		{{define "tsigkey_create.html"}}Create TSIG Key{{end}}
		{{define "tsigkey_edit.html"}}Edit TSIG Key Key={{.Key.Key}} Alg={{.Key.Algorithm}}{{end}}
		{{define "templates.html"}}Templates: {{range .Templates}}{{.Name}} {{end}}{{if .PageInfo}} PageInfo={{.PageInfo.Current}}/{{.PageInfo.TotalPages}} Search={{.Search}}{{end}}{{end}}
		{{define "template_edit.html"}}TemplateEdit: {{.Template.Name}}{{end}}
		{{define "dnssec.html"}}DNSSEC: {{.Zone.Name}} Keys: {{range .Keys}}{{.ID}}:{{.Active}}:{{.KeyType}} {{end}}{{end}}
		{{define "activity.html"}}Activity: {{range .Logs}}{{.Action}} {{end}}{{if .PageInfo}} PageInfo={{.PageInfo.Current}}/{{.PageInfo.TotalPages}} PerPage={{.PageInfo.PerPage}} Search={{.Search}}{{end}}{{if .Extra}}<a href="?{{range $k, $v := .Extra}}&{{$k}}={{index $v 0}}{{end}}">extra</a>{{end}}{{if .FilterWarnings}}Warnings: {{range .FilterWarnings}}[{{.}}]{{end}}{{end}}{{if .Truncated}} Truncated{{end}}{{end}}
	`))
}

func newTestHandler(t *testing.T) *Handler {
	t.Helper()
	_, pdnsClient := testutil.NewTestPDNSServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`[]`))
	})
	db := newTestDB(t)

	h := &Handler{
		DB:   db,
		PDNS: pdnsClient,
		Cfg:  config.DefaultConfig(),
		Tmpl: testTemplateSet(),
	}
	// Wire the shared dnsops service (the API handlers are adapters over
	// it) and the per-zone locker the web write paths use.
	ops := dnsops.New(db, pdnsClient)
	h.Ops = ops
	h.zoneLocks = ops.Locks()
	// Handler unit tests exercise handler logic, not the password policy, so
	// relax it (no length/class requirements, no history) to let the existing
	// weak test passwords through. Dedicated policy tests build their own
	// strict handler.
	h.Cfg.Password = config.PasswordConfig{}
	return h
}

func newTestHandlerWithPDNS(t *testing.T, handler testutil.PDNSHandlerFunc) (*Handler, *httptest.Server) {
	t.Helper()
	srv, client := testutil.NewTestPDNSServer(t, handler)
	db := newTestDB(t)

	h := &Handler{
		DB:   db,
		PDNS: client,
		Cfg:  config.DefaultConfig(),
		Tmpl: testTemplateSet(),
	}
	ops := dnsops.New(db, client)
	h.Ops = ops
	h.zoneLocks = ops.Locks()
	h.Cfg.Password = config.PasswordConfig{}
	return h, srv
}

func TestGetRecordTypes(t *testing.T) {
	t.Parallel()
	types := GetRecordTypes()
	if len(types) == 0 {
		t.Fatal("expected non-empty record types")
	}

	expected := []string{"A", "AAAA", "CNAME", "LUA", "MX", "NS", "PTR", "SOA", "SRV", "TXT"}
	for _, want := range expected {
		found := false
		for _, got := range types {
			if got == want {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("expected record type %s not found", want)
		}
	}
}

func TestGetMetadataKinds(t *testing.T) {
	t.Parallel()
	kinds := GetMetadataKinds()

	expected := []string{
		"ALLOW-AXFR-FROM",
		"ALLOW-DNSUPDATE-FROM",
		"ALSO-NOTIFY",
		"AXFR-MASTER-TSIG",
		"AXFR-SOURCE",
		"FORWARD-DNSSEC",
		"GSS-ACCEPTOR-PRINCIPAL",
		"GSS-ALLOW-AXFR-PRINCIPALS",
		"IXFR",
		"LUA-AXFR-SCRIPT",
		"NOTIFY-DNSUPDATE",
		"NSEC3NARROW",
		"NSEC3PARAM",
		"PRESIGNED",
		"PUBLISH-CDNSKEY",
		"PUBLISH-CDS",
		"SOA-EDIT",
		"SOA-EDIT-API",
		"SOA-EDIT-DNSUPDATE",
		"TSIG-ALLOW-AXFR",
		"TSIG-ALLOW-DNSUPDATE",
	}

	if len(kinds) != len(expected) {
		t.Errorf("expected %d metadata kinds, got %d", len(expected), len(kinds))
	}

	index := make(map[string]bool, len(kinds))
	for _, k := range kinds {
		index[k] = true
	}
	for _, want := range expected {
		if !index[want] {
			t.Errorf("expected metadata kind %s not found", want)
		}
	}
}

func TestTSIGAlgorithms(t *testing.T) {
	t.Parallel()
	algs := tsigAlgorithms()
	if len(algs) == 0 {
		t.Fatal("expected non-empty tsig algorithms")
	}

	expected := []string{"hmac-md5", "hmac-sha1", "hmac-sha256", "hmac-sha512"}
	for _, want := range expected {
		found := false
		for _, got := range algs {
			if got == want {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("expected algorithm %s not found", want)
		}
	}
}

func TestWriteJSON(t *testing.T) {
	t.Parallel()
	w := httptest.NewRecorder()
	data := map[string]string{"key": "value"}
	writeJSON(w, http.StatusOK, data)

	if w.Code != http.StatusOK {
		t.Errorf("expected 200, got %d", w.Code)
	}
	if ct := w.Header().Get("Content-Type"); ct != "application/json" {
		t.Errorf("expected application/json, got %s", ct)
	}

	var decoded map[string]string
	if err := json.NewDecoder(w.Body).Decode(&decoded); err != nil {
		t.Fatal(err)
	}
	if decoded["key"] != "value" {
		t.Errorf("expected value, got %s", decoded["key"])
	}
}

func TestWriteJSON_StatusCreated(t *testing.T) {
	t.Parallel()
	w := httptest.NewRecorder()
	writeJSON(w, http.StatusCreated, map[string]string{"message": "created"})

	if w.Code != http.StatusCreated {
		t.Errorf("expected 201, got %d", w.Code)
	}
}

func TestRender(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/", nil)

	h.render(w, r, "login.html", map[string]interface{}{
		"Title": "Test",
	})
	if w.Code != http.StatusOK {
		t.Errorf("expected 200, got %d", w.Code)
	}
}

// TestRender_NoStoreHeader pins that every rendered page is served
// Cache-Control: no-store. Pages are dynamic, user-scoped and some embed
// secrets (the plaintext API key page) — a shared cache or the browser
// back/forward cache must never retain them.
func TestRender_NoStoreHeader(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)

	w := httptest.NewRecorder()
	h.render(w, httptest.NewRequest(http.MethodGet, "/", nil), "login.html", nil)
	if cc := w.Header().Get("Cache-Control"); cc != "no-store" {
		t.Errorf("successful render: Cache-Control = %q, want no-store", cc)
	}

	// The error path must be covered too: a failed render still answers with
	// a page, and it went through the same user context.
	wErr := httptest.NewRecorder()
	h.render(wErr, httptest.NewRequest(http.MethodGet, "/", nil), "nonexistent.html", nil)
	if cc := wErr.Header().Get("Cache-Control"); cc != "no-store" {
		t.Errorf("error render: Cache-Control = %q, want no-store", cc)
	}
}

func TestRender_MissingTemplate(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/", nil)

	h.render(w, r, "nonexistent.html", nil)
	if w.Code != http.StatusInternalServerError {
		t.Errorf("expected 500, got %d", w.Code)
	}
	// Generic message only — no internal detail (template name/type) leaked.
	if body := w.Body.String(); strings.Contains(body, "nonexistent") {
		t.Errorf("render error leaked internal detail to client: %q", body)
	}
}

// TestRender_ErrorNoPartialOutputNoLeak is the render-leak regression: a
// template that writes some bytes then fails mid-render must NOT stream a
// half-rendered page to the client, and the error body must be the generic
// "Internal Server Error" — not the internal template error (paths, type
// names). render() pre-renders into a buffer and discards it on failure.
// committingRecorder mirrors net/http's real ResponseWriter semantics:
// headers are frozen (snapshotted) at the first WriteHeader and later header
// mutations never reach the wire. httptest.ResponseRecorder cannot see this
// (its Header() map keeps mutating after WriteHeader), so cache-header
// assertions on error paths need this writer to reflect what a real client
// would receive.
type committingRecorder struct {
	header      http.Header
	body        bytes.Buffer
	code        int
	committed   bool
	superfluous int
}

func (c *committingRecorder) Header() http.Header {
	if c.committed {
		// Post-commit header writes are discarded, like net/http: the wire
		// already got the snapshot.
		return make(http.Header)
	}
	return c.header
}

func (c *committingRecorder) Write(b []byte) (int, error) {
	if !c.committed {
		c.WriteHeader(http.StatusOK)
	}
	return c.body.Write(b)
}

func (c *committingRecorder) WriteHeader(code int) {
	if c.committed {
		c.superfluous++
		return
	}
	c.committed = true
	c.code = code
	// Snapshot the header map: post-commit mutations are invisible on the
	// wire, exactly like net/http.
	c.header = c.header.Clone()
}

// TestRenderErrorStatus_NoStoreSurvivesCommit is the error-page cacheability
// regression: renderErrorStatus must set Cache-Control: no-store BEFORE the
// status commits, so the header actually reaches the wire on real HTTP.
func TestRenderErrorStatus_NoStoreSurvivesCommit(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)
	cw := &committingRecorder{header: make(http.Header)}
	r := httptest.NewRequest(http.MethodGet, "/", nil)

	h.renderErrorStatus(cw, r, http.StatusBadRequest, "boom")

	if cw.code != http.StatusBadRequest {
		t.Errorf("code = %d, want 400", cw.code)
	}
	if cc := cw.header.Get("Cache-Control"); cc != "no-store" {
		t.Errorf("committed Cache-Control = %q, want no-store", cc)
	}
	if ct := cw.header.Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
		t.Errorf("committed Content-Type = %q, want text/html", ct)
	}
	if cw.superfluous != 0 {
		t.Errorf("superfluous WriteHeader calls = %d, want 0", cw.superfluous)
	}
}

// TestRenderErrorStatus_TemplateFailureClean500 pins the template-failure
// path of renderErrorStatus: when error.html itself fails to execute, the
// response must be a clean 500 (no status committed beforehand, no
// superfluous WriteHeader) and no-store must still be set pre-commit.
func TestRenderErrorStatus_TemplateFailureClean500(t *testing.T) {
	t.Parallel()
	failTmpl := template.Must(template.New("test").Funcs(template.FuncMap{
		"fail": func() (string, error) { return "", fmt.Errorf("template exploded") },
	}).Parse(`{{define "error.html"}}{{fail}}{{end}}`))
	h := &Handler{
		Cfg:  config.DefaultConfig(),
		Tmpl: failTmpl,
	}

	cw := &committingRecorder{header: make(http.Header)}
	r := httptest.NewRequest(http.MethodGet, "/", nil)

	h.renderErrorStatus(cw, r, http.StatusBadRequest, "boom")

	if cw.code != http.StatusInternalServerError {
		t.Errorf("code = %d, want 500", cw.code)
	}
	if body := cw.body.String(); body != "Internal Server Error\n" {
		t.Errorf("body = %q, want generic %q", body, "Internal Server Error\n")
	}
	if cw.superfluous != 0 {
		t.Errorf("superfluous WriteHeader calls = %d, want 0", cw.superfluous)
	}
	if cc := cw.header.Get("Cache-Control"); cc != "no-store" {
		t.Errorf("committed Cache-Control = %q, want no-store", cc)
	}
}

func TestRender_ErrorNoPartialOutputNoLeak(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/", nil)

	h.render(w, r, "partial_fail.html", nil)
	if w.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500, got %d", w.Code)
	}
	body := w.Body.String()
	if strings.Contains(body, "LEAKED-PREFIX") {
		t.Errorf("partial render output leaked to client: %q", body)
	}
	if body != "Internal Server Error\n" {
		t.Errorf("body = %q, want generic %q (no internal detail leaked)", body, "Internal Server Error\n")
	}
}
