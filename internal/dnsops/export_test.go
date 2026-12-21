package dnsops

import (
	"encoding/csv"
	"strings"
	"testing"

	"github.com/babykart/gozone/internal/models"
)

func TestRelativeBindName(t *testing.T) {
	cases := []struct{ name, origin, expected string }{
		{"www.example.com.", "example.com.", "www"},
		{"example.com.", "example.com.", "@"},
		{"mail.example.com.", "example.com.", "mail"},
		{"www.other.org.", "example.com.", "www.other.org."},
		{"example.com", "example.com.", "@"},
		{"www.example.com", "example.com.", "www"},
		{"sub.www.example.com.", "example.com.", "sub.www"},
	}
	for _, tc := range cases {
		if got := RelativeBindName(tc.name, tc.origin); got != tc.expected {
			t.Errorf("RelativeBindName(%q, %q) = %q, want %q", tc.name, tc.origin, got, tc.expected)
		}
	}
}

func TestFindSOATTL(t *testing.T) {
	if got := FindSOATTL(nil); got != 3600 {
		t.Errorf("no SOA: got %d, want 3600 default", got)
	}
	if got := FindSOATTL([]models.RRSet{{Type: "A", TTL: 60}}); got != 3600 {
		t.Errorf("no SOA record: got %d, want 3600 default", got)
	}
	if got := FindSOATTL([]models.RRSet{{Type: "SOA", TTL: 0}, {Type: "SOA", TTL: 7200}}); got != 0 {
		t.Errorf("first SOA wins (zero TTL included): got %d, want 0", got)
	}
	if got := FindSOATTL([]models.RRSet{{Type: "SOA", TTL: -1}}); got != 3600 {
		t.Errorf("negative SOA TTL: got %d, want 3600 default", got)
	}
}

func TestFormatRecordContent(t *testing.T) {
	cases := []struct {
		rtype, content string
		priority       int
		expected       string
	}{
		{"MX", "mail.example.com", 10, "10 mail.example.com"},
		{"SRV", "10 5 5060 sip.example.com", 0, "0 5 5060 sip.example.com"},
		{"TXT", "hello", 0, `"hello"`},
		{"A", "192.0.2.1", 0, "192.0.2.1"},
	}
	for _, tc := range cases {
		if got := FormatRecordContent(tc.rtype, tc.content, tc.priority); got != tc.expected {
			t.Errorf("FormatRecordContent(%q, %q, %d) = %q, want %q", tc.rtype, tc.content, tc.priority, got, tc.expected)
		}
	}
}

func TestSortRRSets(t *testing.T) {
	records := []models.RRSet{
		{Name: "b.example.com.", Type: "A"},
		{Name: "example.com.", Type: "A"},
		{Name: "example.com.", Type: "NS"},
		{Name: "example.com.", Type: "SOA"},
		{Name: "a.example.com.", Type: "A"},
	}
	SortRRSets(records)
	want := []string{
		"example.com. SOA",
		"example.com. NS",
		"a.example.com. A",
		"b.example.com. A",
		"example.com. A",
	}
	for i, w := range want {
		got := records[i].Name + " " + records[i].Type
		if got != w {
			t.Fatalf("position %d: got %q, want %q (full: %v)", i, got, w, records)
		}
	}
}

func TestRenderZoneFile(t *testing.T) {
	zone := &models.Zone{ID: "example.com.", Name: "example.com.", Kind: "Native"}
	records := []models.RRSet{
		{Name: "www.example.com.", Type: "A", TTL: 3600, Records: []models.RecordInfo{
			{Content: "192.0.2.1"},
			{Content: "192.0.2.2", Disabled: true}, // skipped
		}},
		{Name: "example.com.", Type: "SOA", TTL: 3600, Records: []models.RecordInfo{
			{Content: "ns1.example.com. hostmaster.example.com. 2024010100 3600 900 1209600 3600"},
		}},
		{Name: "example.com.", Type: "MX", TTL: 1800, Records: []models.RecordInfo{
			{Content: "mail.example.com.", Priority: 10},
		}},
		{Name: "txt.example.com.", Type: "TXT", TTL: 3600, Records: []models.RecordInfo{
			{Content: `"v=spf1 -all"`},
		}},
	}

	out := RenderZoneFile(zone, records)

	for want := range map[string]bool{
		"$ORIGIN example.com.\n":            true,
		"$TTL 3600\n":                       true,
		"@ IN SOA ns1":                      true,
		"@ 1800 IN MX 10 mail.example.com.": true,
		"www IN A 192.0.2.1\n":              true,
		"txt IN TXT \"v=spf1 -all\"\n":      true,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("zone file missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "192.0.2.2") {
		t.Errorf("disabled record must be omitted:\n%s", out)
	}
	if !strings.HasPrefix(out, "$ORIGIN example.com.\n$TTL 3600\n\n") {
		t.Errorf("header shape wrong:\n%q", out[:min(40, len(out))])
	}

	// Zone name without the trailing dot is normalised for $ORIGIN.
	out = RenderZoneFile(&models.Zone{Name: "example.com"}, records)
	if !strings.HasPrefix(out, "$ORIGIN example.com.\n") {
		t.Errorf("$ORIGIN must gain the trailing dot:\n%s", out)
	}
}

func TestRenderZoneFile_SkipsRecordsWhenAllDisabled(t *testing.T) {
	zone := &models.Zone{Name: "example.com."}
	records := []models.RRSet{
		{Name: "www.example.com.", Type: "A", TTL: 3600, Records: []models.RecordInfo{{Content: "192.0.2.1", Disabled: true}}},
	}
	out := RenderZoneFile(zone, records)
	if strings.Contains(out, "192.0.2.1") {
		t.Errorf("disabled record must be omitted:\n%s", out)
	}
	if !strings.Contains(out, "$ORIGIN example.com.") {
		t.Errorf("header must still render:\n%s", out)
	}
}

func TestRenderZoneFile_PreservesZeroTTL(t *testing.T) {
	t.Parallel()
	zone := &models.Zone{ID: "example.com.", Name: "example.com.", Kind: "Native"}
	soaContent := "ns1.example.com. hostmaster.example.com. 2024010100 3600 900 1209600 3600"

	t.Run("record_ttl_zero_with_default_soa", func(t *testing.T) {
		records := []models.RRSet{
			{Name: "example.com.", Type: "SOA", TTL: 3600, Records: []models.RecordInfo{{Content: soaContent}}},
			{Name: "www.example.com.", Type: "A", TTL: 0, Records: []models.RecordInfo{{Content: "192.0.2.1"}}},
		}
		out := RenderZoneFile(zone, records)
		for _, want := range []string{"$TTL 3600\n", "www 0 IN A 192.0.2.1\n"} {
			if !strings.Contains(out, want) {
				t.Errorf("zone file missing %q:\n%s", want, out)
			}
		}
	})

	t.Run("soa_ttl_zero_drives_directive", func(t *testing.T) {
		records := []models.RRSet{
			{Name: "example.com.", Type: "SOA", TTL: 0, Records: []models.RecordInfo{{Content: soaContent}}},
			{Name: "www.example.com.", Type: "A", TTL: 3600, Records: []models.RecordInfo{{Content: "192.0.2.1"}}},
		}
		out := RenderZoneFile(zone, records)
		// The SOA's own TTL (0) matches the $TTL default (0), so the omission
		// rule leaves it implicit (@ IN SOA ...); re-importing inherits $TTL 0.
		for _, want := range []string{"$TTL 0\n", "@ IN SOA " + soaContent + "\n", "www 3600 IN A 192.0.2.1\n"} {
			if !strings.Contains(out, want) {
				t.Errorf("zone file missing %q:\n%s", want, out)
			}
		}
	})

	t.Run("ttl_equal_default_omitted", func(t *testing.T) {
		records := []models.RRSet{
			{Name: "example.com.", Type: "SOA", TTL: 3600, Records: []models.RecordInfo{{Content: soaContent}}},
			{Name: "www.example.com.", Type: "A", TTL: 3600, Records: []models.RecordInfo{{Content: "192.0.2.1"}}},
		}
		out := RenderZoneFile(zone, records)
		for _, want := range []string{"$TTL 3600\n", "@ IN SOA " + soaContent + "\n", "www IN A 192.0.2.1\n"} {
			if !strings.Contains(out, want) {
				t.Errorf("zone file missing %q:\n%s", want, out)
			}
		}
	})
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func TestRenderZoneCSV(t *testing.T) {
	zone := &models.Zone{ID: "example.com.", Name: "example.com.", Kind: "Native"}
	records := []models.RRSet{
		{Name: "www.example.com.", Type: "A", TTL: 3600, Records: []models.RecordInfo{
			{Content: "192.0.2.1"},
			{Content: "192.0.2.9", Disabled: true},
		}},
		{Name: "example.com.", Type: "MX", TTL: 3600, Records: []models.RecordInfo{
			{Content: "mail.example.com.", Priority: 10},
		}},
		{Name: "txt.example.com.", Type: "TXT", TTL: 300, Records: []models.RecordInfo{
			{Content: `"v=spf1 -all"`},
		}},
	}

	out := RenderZoneCSV(zone, records)
	lines := strings.Split(strings.TrimSuffix(out, "\n"), "\n")

	if lines[0] != "name,type,content,ttl,priority,disabled,comment" {
		t.Fatalf("header wrong: %q", lines[0])
	}
	wantRows := map[string]bool{
		"www.example.com.,A,192.0.2.1,3600,0,false,":       true,
		"www.example.com.,A,192.0.2.9,3600,0,true,":        true, // disabled flagged, kept in CSV
		"example.com.,MX,mail.example.com.,3600,10,false,": true,
		`txt.example.com.,TXT,v=spf1 -all,300,0,false,`:    true, // single-string TXT unquoted (csv quotes only commas/quotes/newlines)
	}
	seen := 0
	for _, l := range lines[1:] {
		if wantRows[l] {
			seen++
		}
	}
	if seen != len(wantRows) {
		t.Fatalf("missing expected rows (got %d/%d):\n%s", seen, len(wantRows), out)
	}
}

// TestSortRRSets_TwoSOA and TestSortRRSets_TwoNS mirror the zone-view
// regressions: comparing two records of the same priority type must not
// return true in both directions. The SOA branch used to return true
// regardless of the other element, so two SOAs compared inconsistent — an
// ill-defined problem handed to the sort algorithm (pdqsort may panic on
// some inputs). Unreachable in practice (one SOA per zone), but the
// invariant must stay aligned with the zone-view twin.
func TestSortRRSets_TwoSOA(t *testing.T) {
	records := []models.RRSet{
		{Name: "example.com.", Type: "SOA"},
		{Name: "example.com.", Type: "SOA"},
	}

	// Should not panic from an invalid comparator.
	SortRRSets(records)

	if len(records) != 2 {
		t.Fatalf("expected 2 records, got %d", len(records))
	}
}

func TestSortRRSets_TwoNS(t *testing.T) {
	records := []models.RRSet{
		{Name: "ns2.example.com.", Type: "NS"},
		{Name: "ns1.example.com.", Type: "NS"},
	}

	SortRRSets(records)

	if records[0].Name != "ns1.example.com." || records[1].Name != "ns2.example.com." {
		t.Errorf("expected ns1 before ns2, got %v", records)
	}
}

// TestRenderZoneCSV_SanitizesFormulaName pins CSV formula-injection defence on
// the owner-name column: a record name starting with =, +, - or @ must pass
// through SanitizeCSVField on export just like content and comment cells,
// while ordinary names and the other columns keep their current rendering.
func TestRenderZoneCSV_SanitizesFormulaName(t *testing.T) {
	const formulaName = "=cmd('|whoami|')!A0.example."
	zone := &models.Zone{ID: "example.com.", Name: "example.com."}
	records := []models.RRSet{
		{
			Name:    formulaName,
			Type:    "TXT",
			TTL:     300,
			Records: []models.RecordInfo{{Content: `"hello"`}},
		},
		{
			Name:    "www.example.com.",
			Type:    "A",
			TTL:     3600,
			Records: []models.RecordInfo{{Content: "192.0.2.1"}},
		},
	}

	out := RenderZoneCSV(zone, records)
	rows, err := csv.NewReader(strings.NewReader(out)).ReadAll()
	if err != nil {
		t.Fatalf("parse rendered CSV: %v\n%s", err, out)
	}
	if len(rows) != 3 {
		t.Fatalf("expected header + 2 rows, got %d:\n%s", len(rows), out)
	}

	wantName := SanitizeCSVField(formulaName)
	if wantName != "'=cmd('|whoami|')!A0.example." {
		t.Fatalf("SanitizeCSVField(%q) = %q, want %q", formulaName, wantName, "'=cmd('|whoami|')!A0.example.")
	}
	got := rows[1]
	if got[0] != wantName {
		t.Errorf("exported formula name cell = %q, want sanitized %q", got[0], wantName)
	}
	// Other columns keep their current rendering.
	wantRest := []string{"TXT", "hello", "300", "0", "false", ""}
	for i, want := range wantRest {
		if got[i+1] != want {
			t.Errorf("column %d = %q, want %q (row: %+v)", i+1, got[i+1], want, got)
		}
	}
	if rows[2][0] != "www.example.com." {
		t.Errorf("ordinary record name must not be escaped, got %q", rows[2][0])
	}
}
