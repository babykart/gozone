package cmd

import (
	"html/template"
	"strings"
	"testing"

	"github.com/babykart/gozone/internal/handlers"
	"github.com/babykart/gozone/internal/models"
)

// RFC 2317 / reverse-delegation zones carry a slash in their PowerDNS zone
// ID (e.g. "0/25.2.0.192.in-addr.arpa."). The zone ID is embedded in every
// per-zone URL the UI generates; a raw slash makes the ID span two path
// segments, so the {zone_id} route value truncates to "0" and every link,
// form action and JS fetch 404s (or hits the wrong zone). These tests render
// the REAL embedded templates via parseTemplates() (the same pattern as
// TestPaginationPartial) and pin the contract:
//
//   - URL positions (href/action) escape the zone ID with url.PathEscape:
//     "/zones/0%2F25.2.0.192.in-addr.arpa./records/new" — the %2F stands in
//     for the slash, the suffix separators stay real slashes, and the escape
//     is applied exactly once (no %252F double-escaping).
//   - Non-URL positions (data-zone-id attributes, hidden zone_id inputs,
//     record-name form fields) keep the RAW zone ID: they are form values
//     and dataset reads, not path segments. Each raw position is pinned by
//     exact occurrence count (one raw occurrence must not mask an escaped
//     sibling) and its escaped variant is explicitly rejected.
const (
	rfc2317ZoneID      = "0/25.2.0.192.in-addr.arpa."
	rfc2317ZoneEscaped = "0%2F25.2.0.192.in-addr.arpa."
)

// zoneURLBaseData carries the fields every page needs through the layout
// partials (head/sidebar/topbar): title, app name, section, user, CSRF token
// and the role flags. Per-template fixtures add their own keys on top.
func zoneURLBaseData() map[string]interface{} {
	return map[string]interface{}{
		"Title":        "Test - GoZone",
		"AppName":      "GoZone",
		"Section":      "zones",
		"User":         &models.User{Username: "admin", Role: "admin"},
		"CSRFToken":    "csrf-token",
		"IsAdmin":      true,
		"CanManageDNS": true,
	}
}

func rfc2317TestZone() models.Zone {
	return models.Zone{
		ID:     rfc2317ZoneID,
		Name:   rfc2317ZoneID,
		Kind:   "Native",
		Serial: 2024010101,
		DNSSEC: true,
	}
}

// rfc2317ZoneViewData builds the full zone_view.html fixture: one record row,
// metadata, a cryptokey, a template and DNSSEC algorithms, so every
// zone-URL-bearing branch (records table, metadata, DNSSEC, tools, danger
// zone) renders. Tests override individual keys (e.g. Records = nil for the
// empty-state branch) on the returned map.
func rfc2317ZoneViewData(zone models.Zone) map[string]interface{} {
	data := zoneURLBaseData()
	data["Zone"] = zone
	data["Search"] = ""
	data["Records"] = []handlers.ZoneRecordRow{{
		Name:   "www." + rfc2317ZoneID,
		Type:   "A",
		TTL:    3600,
		Record: models.RecordInfo{Content: "192.0.2.1", TTL: 3600},
	}}
	data["RecordPageInfo"] = handlers.PageInfo{Current: 1, PerPage: 10, TotalPages: 1, Total: 1}
	data["LogPageInfo"] = handlers.PageInfo{Current: 1, PerPage: 10, TotalPages: 0, Total: 0}
	data["RecordAllCap"] = 1000
	data["MetaData"] = []models.Metadata{{Kind: "ALLOW-AXFR-FROM", Metadata: []string{"192.0.2.0/24"}}}
	data["MetaKinds"] = []string{"ALLOW-AXFR-FROM"}
	data["Cryptokeys"] = []models.Cryptokey{{
		ID: 1, KeyType: "ksk", Algorithm: "ECDSAP256SHA256", Bits: 256, Active: true,
		DS: []string{"ABC123"},
	}}
	data["DNSSECAlgos"] = models.DNSSECAlgorithms()
	data["Templates"] = []models.ZoneTemplate{{ID: 1, Name: "Basic", Description: "Basic web records"}}
	data["TemplateVars"] = []string{"ip"}
	data["Logs"] = []models.ActivityLog{}
	return data
}

func renderZoneURLTemplate(t *testing.T, tmpl *template.Template, name string, data map[string]interface{}) string {
	t.Helper()
	var buf strings.Builder
	if err := tmpl.ExecuteTemplate(&buf, name, data); err != nil {
		t.Fatalf("execute %s: %v", name, err)
	}
	return buf.String()
}

// rawPos pins a non-URL position that must keep the RAW zone ID: pattern is
// the exact attribute/input snippet and count its exact occurrence count, so
// a page rendering the position several times (e.g. the zone_view bulk bar
// AND each record row) cannot pass with only one of them unescaped.
type rawPos struct {
	pattern string
	count   int
}

// assertZoneURLEncoded checks the shared invariants on a rendered page:
// every wanted escaped URL is present, every raw position occurs exactly as
// often as the fixture renders it (and never in its escaped form), no
// raw-slash zone URL survives, and the escape was not applied twice.
func assertZoneURLEncoded(t *testing.T, out string, want []string, wantRaw []rawPos) {
	t.Helper()
	for _, w := range want {
		if !strings.Contains(out, w) {
			t.Errorf("rendered page missing escaped zone URL %q", w)
		}
	}
	for _, rp := range wantRaw {
		if n := strings.Count(out, rp.pattern); n != rp.count {
			t.Errorf("raw zone ID position %q: got %d occurrences, want exactly %d (every non-URL position must keep the raw slash)",
				rp.pattern, n, rp.count)
		}
		// The escaped variant of the same position must not exist: path
		// escaping is for URL segments only, never for dataset/form values.
		escaped := strings.ReplaceAll(rp.pattern, rfc2317ZoneID, rfc2317ZoneEscaped)
		if strings.Contains(out, escaped) {
			t.Errorf("non-URL position must keep the RAW zone ID, found escaped variant %q", escaped)
		}
	}
	if strings.Contains(out, "%252F") {
		t.Errorf("zone ID must be escaped exactly once — found double-escaped %%252F")
	}
	if strings.Contains(out, "/zones/0/25") {
		t.Errorf("rendered page still contains a raw-slash zone URL (/zones/0/25...) — the slash must be %%2F-escaped in href/action positions")
	}
}

func TestZoneURLsEscapeRFC2317ZoneID(t *testing.T) {
	tmpl, err := parseTemplates()
	if err != nil {
		t.Fatalf("parseTemplates: %v", err)
	}

	zone := rfc2317TestZone()
	escPrefix := "/zones/" + rfc2317ZoneEscaped

	t.Run("zones.html", func(t *testing.T) {
		data := zoneURLBaseData()
		data["Zones"] = []models.ZoneWithInfo{{Zone: zone}}
		data["PageInfo"] = handlers.PageInfo{Current: 1, PerPage: 10, TotalPages: 1, Total: 1}
		data["Search"] = ""
		out := renderZoneURLTemplate(t, tmpl, "zones.html", data)

		assertZoneURLEncoded(t, out, []string{
			// Zone name link and View button both target the zone page.
			`href="` + escPrefix + `"`,
		}, []rawPos{
			// The bulk-delete row identity and the delete form's zone_id are
			// dataset/form values, not URLs: they keep the raw slash.
			{`data-zone-id="` + rfc2317ZoneID + `"`, 1},
			{`name="zone_id" value="` + rfc2317ZoneID + `"`, 1},
		})
	})

	t.Run("zone_view.html", func(t *testing.T) {
		out := renderZoneURLTemplate(t, tmpl, "zone_view.html", rfc2317ZoneViewData(zone))

		assertZoneURLEncoded(t, out, []string{
			// Header actions.
			`href="` + escPrefix + `/records/new"`,
			`href="` + escPrefix + `/export?format=bind"`,
			`href="` + escPrefix + `/export?format=csv"`,
			// Records table: edit-page link and per-row delete form. Only the
			// zone segment is escaped — the query string and the suffix
			// separators stay as they are.
			`href="` + escPrefix + `/records/edit?`,
			`action="` + escPrefix + `/records/delete"`,
			// Zone metadata forms.
			`action="` + escPrefix + `/metadata/delete"`,
			`action="` + escPrefix + `/metadata/create"`,
			// DNSSEC key forms.
			`action="` + escPrefix + `/cryptokeys/1/toggle"`,
			`action="` + escPrefix + `/cryptokeys/1/delete"`,
			`action="` + escPrefix + `/cryptokeys/create"`,
			// Tools and danger-zone actions.
			`action="` + escPrefix + `/apply-template"`,
			`action="` + escPrefix + `/import"`,
			`action="` + escPrefix + `/cache/clear"`,
			`action="` + escPrefix + `/rectify"`,
			`action="` + escPrefix + `/notify"`,
		}, []rawPos{
			// The bulk bar AND the record row carry the raw ID for JS
			// dataset reads; the delete-zone form posts it as a hidden input.
			{`data-zone-id="` + rfc2317ZoneID + `"`, 2},
			{`name="zone_id" value="` + rfc2317ZoneID + `"`, 1},
		})
	})

	// The empty-records branch renders its own Add Record link (the
	// empty-state call-to-action) in addition to the header one — both must
	// be escaped. The populated fixture above never reaches that branch.
	t.Run("zone_view.html empty records", func(t *testing.T) {
		data := rfc2317ZoneViewData(zone)
		data["Records"] = nil
		out := renderZoneURLTemplate(t, tmpl, "zone_view.html", data)

		if n := strings.Count(out, `href="`+escPrefix+`/records/new"`); n != 2 {
			t.Errorf("empty-records zone view must render exactly 2 escaped Add Record links (header + empty state), got %d", n)
		}
		assertZoneURLEncoded(t, out, nil, []rawPos{
			// No records -> no bulk bar and no record rows, so no
			// data-zone-id at all; the delete-zone form still posts zone_id.
			{`name="zone_id" value="` + rfc2317ZoneID + `"`, 1},
		})
	})

	t.Run("record_create.html", func(t *testing.T) {
		data := zoneURLBaseData()
		data["Zone"] = zone
		data["RecordTypes"] = []string{"A", "AAAA", "CNAME", "MX", "TXT"}
		out := renderZoneURLTemplate(t, tmpl, "record_create.html", data)

		assertZoneURLEncoded(t, out, []string{
			// Breadcrumb and Cancel link back to the zone page.
			`href="` + escPrefix + `"`,
			// Batch-create form action.
			`action="` + escPrefix + `/records/batch-create"`,
		}, nil)
	})

	t.Run("record_edit.html", func(t *testing.T) {
		data := zoneURLBaseData()
		data["Zone"] = zone
		data["Record"] = &models.RRSet{
			Name: "www." + rfc2317ZoneID,
			Type: "A",
			TTL:  3600,
			Records: []models.RecordInfo{
				{Content: "192.0.2.1", TTL: 3600},
			},
		}
		data["Target"] = models.RecordInfo{Content: "192.0.2.1", TTL: 3600}
		data["RecordTypes"] = []string{"A", "AAAA"}
		out := renderZoneURLTemplate(t, tmpl, "record_edit.html", data)

		assertZoneURLEncoded(t, out, []string{
			// Breadcrumb and Cancel link back to the zone page.
			`href="` + escPrefix + `"`,
			// Update form action.
			`action="` + escPrefix + `/records/update"`,
		}, []rawPos{
			// The record name is a hidden form field (a DNS name, not a path
			// segment): it keeps the raw slash.
			{`name="name" value="www.` + rfc2317ZoneID + `"`, 1},
		})
	})
}
