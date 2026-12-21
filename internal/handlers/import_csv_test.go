package handlers

import (
	"encoding/csv"
	"strings"
	"testing"

	"github.com/babykart/gozone/internal/dnsops"
	"github.com/babykart/gozone/internal/models"
)

func TestParseCSVZone_TXT_Quoting(t *testing.T) {
	t.Parallel()
	input := `name,type,content,ttl,priority,disabled
txt.example.com.,TXT,v=DMARC1; p=quarantine,3600,0,false
spf.example.com.,SPF,v=spf1 -all,3600,0,false
preq.example.com.,TXT,"""already quoted""",3600,0,false
multi.example.com.,TXT,"""part one"" ""part two""",3600,0,false`

	rrsets, skipped, err := parseCSVZone(csv.NewReader(strings.NewReader(input)), "example.com.")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(rrsets) != 4 {
		t.Fatalf("expected 4 rrsets, got %d (skipped: %+v)", len(rrsets), skipped)
	}

	// Unquoted TXT content should be wrapped in quotes for PDNS
	if rrsets[0].Records[0].Content != `"v=DMARC1; p=quarantine"` {
		t.Errorf("TXT content = %q, want %q", rrsets[0].Records[0].Content, `"v=DMARC1; p=quarantine"`)
	}
	// Unquoted SPF content should be wrapped in quotes
	if rrsets[1].Records[0].Content != `"v=spf1 -all"` {
		t.Errorf("SPF content = %q, want %q", rrsets[1].Records[0].Content, `"v=spf1 -all"`)
	}
	// Already-quoted TXT should pass through without double-quoting
	if rrsets[2].Records[0].Content != `"already quoted"` {
		t.Errorf("TXT pre-quoted content = %q, want %q", rrsets[2].Records[0].Content, `"already quoted"`)
	}
	// A balanced multi-string value passes through verbatim.
	if rrsets[3].Records[0].Content != `"part one" "part two"` {
		t.Errorf("TXT multi-string content = %q, want %q", rrsets[3].Records[0].Content, `"part one" "part two"`)
	}
}

func TestParseCSVZone(t *testing.T) {
	t.Parallel()
	input := `name,type,content,ttl,priority,disabled
@,SOA,"ns1.example.com. hostmaster.example.com. 2024010100 3600 900 1209600 3600",3600,0,false
example.com.,NS,ns1.example.com.,3600,0,false
www.example.com.,A,192.0.2.1,3600,0,false`

	rrsets, _, err := parseCSVZone(csv.NewReader(strings.NewReader(input)), "example.com.")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(rrsets) != 3 {
		t.Fatalf("expected 3 rrsets, got %d", len(rrsets))
	}
}

func TestParseCSVZone_NoData(t *testing.T) {
	t.Parallel()
	input := `name,type,content,ttl,priority,disabled`
	rrsets, _, err := parseCSVZone(csv.NewReader(strings.NewReader(input)), "example.com.")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(rrsets) != 0 {
		t.Errorf("expected 0 rrsets, got %d", len(rrsets))
	}
}

// TestParseCSVZone_SkipsInvalidRecords is a stored-input validation regression: invalid record
// types/contents are now validated and skipped (with a reason) instead of being
// forwarded to PowerDNS, which would surface a generic "failed to create
// records". A valid A row alongside is still imported.
func TestParseCSVZone_SkipsInvalidRecords(t *testing.T) {
	t.Parallel()
	input := `name,type,content,ttl,priority,disabled
www.example.com.,A,not-an-ip,3600,0,false
www.example.com.,FOO,whatever,3600,0,false
mail.example.com.,A,192.0.2.5,3600,0,false`
	rrsets, skipped, err := parseCSVZone(csv.NewReader(strings.NewReader(input)), "example.com.")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(rrsets) != 1 {
		t.Fatalf("expected 1 valid rrset, got %d", len(rrsets))
	}
	if len(skipped) != 2 {
		t.Fatalf("expected 2 skipped rows, got %d", len(skipped))
	}
}

// TestParseCSVZone_SRVPriorityConflictSkipped is the CSV counterpart: a row
// whose SRV content already embeds a priority that disagrees with the row's
// priority column must be reported as a skipped row (with both numbers in the
// reason), not silently rewritten — and the remaining rows still import.
func TestParseCSVZone_SRVPriorityConflictSkipped(t *testing.T) {
	t.Parallel()
	input := `name,type,content,ttl,priority,disabled
_sip._tcp.example.com.,SRV,10 5 5060 sip.example.com.,3600,0,false
www.example.com.,A,192.0.2.1,3600,0,false`

	rrsets, skipped, err := parseCSVZone(csv.NewReader(strings.NewReader(input)), "example.com.")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(rrsets) != 1 || rrsets[0].Type != "A" {
		t.Fatalf("expected only the A rrset to import, got %+v", rrsets)
	}
	if len(skipped) != 1 {
		t.Fatalf("expected exactly 1 skipped row (the divergent SRV), got %+v", skipped)
	}
	s := skipped[0]
	if !strings.Contains(s.Line, "SRV") || !strings.Contains(s.Line, "10 5 5060 sip.example.com.") {
		t.Errorf("skipped row must preserve the original row text, got %q", s.Line)
	}
	for _, needle := range []string{"embeds priority 10", "priority field value 0"} {
		if !strings.Contains(s.Reason, needle) {
			t.Errorf("skip reason %q should contain %q", s.Reason, needle)
		}
	}
}

// TestParseCSVZone_SkipsOverBoundTTL is the CSV counterpart: a row with a TTL
// cell above 2147483647 is skipped with a reason naming the maximum; the
// valid row still imports.
func TestParseCSVZone_SkipsOverBoundTTL(t *testing.T) {
	t.Parallel()
	input := `name,type,content,ttl,priority,disabled
www.example.com.,A,192.0.2.1,2147483648,0,false
mail.example.com.,A,192.0.2.5,3600,0,false`

	rrsets, skipped, err := parseCSVZone(csv.NewReader(strings.NewReader(input)), "example.com.")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(rrsets) != 1 || rrsets[0].Type != "A" {
		t.Fatalf("expected only the valid A rrset to import, got %+v", rrsets)
	}
	if len(skipped) != 1 {
		t.Fatalf("expected exactly 1 skipped row (the over-bound TTL), got %+v", skipped)
	}
	if !strings.Contains(skipped[0].Reason, "2147483647") {
		t.Errorf("skip reason should mention the RFC 2181 maximum 2147483647, got %q", skipped[0].Reason)
	}
}

// TestCSVFormulaNeutralizationRoundTrip pins the spreadsheet-formula
// defence across the full export→import cycle: dangerous prefixes in record
// content and comments are escaped by the shared renderer (web, REST and
// MCP) and restored byte-identically by the importer, including multiline
// comment cells and literal leading apostrophes.
func TestCSVFormulaNeutralizationRoundTrip(t *testing.T) {
	t.Parallel()
	zone := &models.Zone{ID: "example.com.", Name: "example.com."}
	records := []models.RRSet{
		{
			Name: "txt.example.com.", Type: "TXT", TTL: 3600,
			Records: []models.RecordInfo{{Content: `"=cmd|'/c calc'!A1"`, Disabled: false}},
			Comments: &models.CommentPatch{Items: []models.Comment{
				{Content: "=2+5"},
				{Content: "second line\n=3+4"},
				{Content: "'literal apostrophe"},
			}},
		},
	}

	csvText := dnsops.RenderZoneCSV(zone, records)
	// The rendered cell must carry the escape prefix.
	if !strings.Contains(csvText, "'=cmd|") {
		t.Fatalf("exported content cell must be neutralized, got:\n%s", csvText)
	}

	rrsets, skipped, err := parseCSVZone(csv.NewReader(strings.NewReader(csvText)), "example.com.")
	if err != nil {
		t.Fatalf("parseCSVZone: %v", err)
	}
	if len(skipped) != 0 {
		t.Fatalf("no row should be skipped, got %+v", skipped)
	}
	if len(rrsets) != 1 {
		t.Fatalf("expected 1 rrset, got %+v", rrsets)
	}
	// Content comes back byte-identical (wire form).
	if got := rrsets[0].Records[0].Content; got != `"=cmd|'/c calc'!A1"` {
		t.Errorf("content round trip: got %q", got)
	}
	// Comments: each line restored, dangerous second line included.
	want := []string{"=2+5", "second line", "=3+4", "'literal apostrophe"}
	if rrsets[0].Comments == nil || len(rrsets[0].Comments.Items) != len(want) {
		t.Fatalf("comments: want %d items, got %+v", len(want), rrsets[0].Comments)
	}
	for i, c := range rrsets[0].Comments.Items {
		if c.Content != want[i] {
			t.Errorf("comment[%d] = %q, want %q", i, c.Content, want[i])
		}
	}
}

func TestGetCSVField(t *testing.T) {
	t.Parallel()
	headers := map[string]int{"name": 0, "type": 1, "content": 2}
	row := []string{"example.com.", "A", "192.0.2.1"}

	if v := getCSVField(row, headers, "name"); v != "example.com." {
		t.Errorf("expected example.com., got %s", v)
	}
	if v := getCSVField(row, headers, "nonexistent"); v != "" {
		t.Errorf("expected empty, got %s", v)
	}
}

func TestParseCSVZone_Comments(t *testing.T) {
	t.Parallel()
	input := `name,type,content,ttl,priority,disabled,comment
www.example.com.,A,192.0.2.1,3600,0,false,managed by ops
www.example.com.,A,198.51.100.1,3600,0,false,managed by ops
mail.example.com.,A,192.0.2.10,3600,0,false,multi
mail.example.com.,A,192.0.2.11,3600,0,false,line
api.example.com.,A,192.0.2.20,3600,0,false,
txt.example.com.,TXT,"v=DMARC1; p=none",3600,0,false,"quoted, comment"`

	rrsets, _, err := parseCSVZone(csv.NewReader(strings.NewReader(input)), "example.com.")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(rrsets) != 4 {
		t.Fatalf("expected 4 rrsets, got %d", len(rrsets))
	}

	// www RRSet: two rows with the same comment cell → dedup → 1 Comment
	for _, rr := range rrsets {
		switch rr.Name {
		case "www.example.com.":
			if rr.Comments == nil || len(rr.Comments.Items) != 1 || rr.Comments.Items[0].Content != "managed by ops" {
				t.Errorf("www: expected single dedup comment 'managed by ops', got %+v", rr.Comments)
			}
		case "mail.example.com.":
			// Two rows with different cells ('multi', 'line') → 2 distinct Comments
			if rr.Comments == nil || len(rr.Comments.Items) != 2 {
				t.Errorf("mail: expected 2 distinct comments, got %+v", rr.Comments)
				continue
			}
			if rr.Comments.Items[0].Content != "multi" || rr.Comments.Items[1].Content != "line" {
				t.Errorf("mail: expected ['multi','line'], got %+v", rr.Comments.Items)
			}
		case "api.example.com.":
			if rr.Comments != nil && len(rr.Comments.Items) != 0 {
				t.Errorf("api: expected no comments (empty cell), got %+v", rr.Comments)
			}
		case "txt.example.com.":
			if rr.Comments == nil || len(rr.Comments.Items) != 1 || rr.Comments.Items[0].Content != "quoted, comment" {
				t.Errorf("txt: expected quoted comma comment, got %+v", rr.Comments)
			}
		}
	}
}

func TestParseCSVZone_MultiLineCommentCell(t *testing.T) {
	t.Parallel()
	// A single cell with embedded newlines (CSV-quoted) should split into
	// multiple Comments — matching the web-UI textarea convention.
	input := "name,type,content,ttl,priority,disabled,comment\n" +
		"www.example.com.,A,192.0.2.1,3600,0,false,\"first line\nsecond line\nthird line\""

	rrsets, _, err := parseCSVZone(csv.NewReader(strings.NewReader(input)), "example.com.")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(rrsets) != 1 {
		t.Fatalf("expected 1 rrset, got %d", len(rrsets))
	}
	if rrsets[0].Comments == nil {
		t.Fatalf("expected non-nil Comments patch, got nil")
	}
	comments := rrsets[0].Comments.Items
	if len(comments) != 3 {
		t.Fatalf("expected 3 comments from multi-line cell, got %d: %+v", len(comments), comments)
	}
	want := []string{"first line", "second line", "third line"}
	for i, c := range comments {
		if c.Content != want[i] {
			t.Errorf("comment[%d] = %q, want %q", i, c.Content, want[i])
		}
	}
}

// TestParseCSVZone_FQDNTargetNormalization is a normalization regression test:
// CSV import must route through prepareRecordContent so FQDN-target types
// (CNAME/NS/PTR) get trailing dots, not just priority/quoted handling.
// TestParseCSVZone_RelativeAndApexNames is the zone-relative name regression:
// "www" used to become the TLD "www." and "@" became "@." (bare trailing-dot
// append), which PowerDNS rejects — failing the whole PATCH. Names must
// resolve against the zone like the BIND path and the web/API write paths.
func TestParseCSVZone_RelativeAndApexNames(t *testing.T) {
	t.Parallel()
	input := `name,type,content,ttl,priority,disabled
@,A,192.0.2.1,3600,0,false
www,A,192.0.2.2,3600,0,false
www.example.com,A,192.0.2.3,3600,0,false
www.example.com.,A,192.0.2.4,3600,0,false
,NS,ns1.example.com.,3600,0,false`

	rrsets, skipped, err := parseCSVZone(csv.NewReader(strings.NewReader(input)), "example.com.")
	if err != nil {
		t.Fatalf("parseCSVZone: %v", err)
	}
	if len(skipped) != 1 {
		t.Fatalf("expected the empty-name NS row to be skipped, got %+v", skipped)
	}

	// All four rows collapse into the same apex/www RRSets under the
	// canonical names; the malformed empty-name NS row is reported as skipped.
	byName := map[string]int{}
	for _, rr := range rrsets {
		byName[rr.Name]++
		if rr.Name != "example.com." && rr.Name != "www.example.com." {
			t.Errorf("record name %q is not canonical for the zone", rr.Name)
		}
	}
	if _, ok := byName["www.example.com."]; !ok {
		t.Error("relative name www must resolve to www.example.com.")
	}
	if _, ok := byName["example.com."]; !ok {
		t.Error("apex shorthand @ must resolve to example.com.")
	}
	for _, rr := range rrsets {
		if rr.Name == "www.example.com." && len(rr.Records) != 3 {
			t.Errorf("www rows (relative, dotless FQDN, absolute FQDN) must merge into one RRSet with 3 records, got %d", len(rr.Records))
		}
	}
}

func TestParseCSVZone_FQDNTargetNormalization(t *testing.T) {
	t.Parallel()
	input := `name,type,content,ttl,priority,disabled
www.example.com.,CNAME,target.example.com,3600,0,false
example.com.,NS,ns1.example.com,3600,0,false
mail.example.com.,MX,mail.example.com,3600,10,false`

	rrsets, _, err := parseCSVZone(csv.NewReader(strings.NewReader(input)), "example.com.")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(rrsets) != 3 {
		t.Fatalf("expected 3 rrsets, got %d", len(rrsets))
	}

	want := []struct {
		rtype   string
		content string
	}{
		{"CNAME", "target.example.com."},
		{"NS", "ns1.example.com."},
		{"MX", "10 mail.example.com."},
	}
	for i, w := range want {
		if rrsets[i].Type != w.rtype {
			t.Errorf("rrset[%d] type = %q, want %q", i, rrsets[i].Type, w.rtype)
		}
		if rrsets[i].Records[0].Content != w.content {
			t.Errorf("rrset[%d] (%s) content = %q, want %q", i, w.rtype, rrsets[i].Records[0].Content, w.content)
		}
	}
}

// TestParseCSVZone_MultiFQDNFieldNormalization verifies SOA gets per-field
// trailing dots on fields 0 and 1 (mname, rname) when imported via CSV.
func TestParseCSVZone_MultiFQDNFieldNormalization(t *testing.T) {
	t.Parallel()
	input := `name,type,content,ttl,priority,disabled
@,SOA,"ns1.example.com hostmaster.example.com 2024010100 3600 900 1209600 3600",3600,0,false`

	rrsets, _, err := parseCSVZone(csv.NewReader(strings.NewReader(input)), "example.com.")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(rrsets) != 1 {
		t.Fatalf("expected 1 rrset, got %d", len(rrsets))
	}
	got := rrsets[0].Records[0].Content
	want := "ns1.example.com. hostmaster.example.com. 2024010100 3600 900 1209600 3600"
	if got != want {
		t.Errorf("SOA content = %q, want %q", got, want)
	}
}

// TestParseCSVZone_RejectsOutOfZoneNames is the CSV counterpart of the BIND
// in-zone contract: an absolute name outside the zone in the name column is
// skipped with an out-of-zone reason (relative names and the apex shorthand
// resolve in-zone and are unaffected).
func TestParseCSVZone_RejectsOutOfZoneNames(t *testing.T) {
	t.Parallel()
	input := `name,type,content,ttl,priority,disabled
other.org.,A,192.0.2.1,3600,0,false
www,A,192.0.2.2,3600,0,false`

	rrsets, skipped, err := parseCSVZone(csv.NewReader(strings.NewReader(input)), "example.com.")
	if err != nil {
		t.Fatalf("parseCSVZone: %v", err)
	}
	if len(rrsets) != 1 || rrsets[0].Name != "www.example.com." {
		t.Fatalf("the in-zone row must still import, got %+v", rrsets)
	}
	if len(skipped) != 1 {
		t.Fatalf("expected 1 skipped row, got %+v", skipped)
	}
	if !strings.Contains(skipped[0].Line, "other.org.") || !strings.Contains(skipped[0].Reason, "outside the zone") {
		t.Errorf("skipped row must carry the row text and an out-of-zone reason, got %+v", skipped[0])
	}
}

// TestParseCSVZone_RejectsInvalidFieldValues pins strict CSV value parsing: a
// PRESENT but unparseable ttl/priority/disabled cell is a data-entry error and
// the row is skipped with a specific reason, exactly like the BIND parser
// rejects its lines. Empty cells keep their defaults (ttl 3600, priority 0,
// disabled false); an explicit ttl 0 stays an explicit zero; TRUE/False
// casing is accepted.
func TestParseCSVZone_RejectsInvalidFieldValues(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name        string
		row         string
		wantRRSets  int
		wantSkipped int
		wantReason  string
		wantTTL     int
		wantPrio    int
		wantDisable bool
	}{
		{
			name:        "invalid ttl is rejected",
			row:         "www,A,192.0.2.1,abc,0,false",
			wantRRSets:  0,
			wantSkipped: 1,
			wantReason:  `invalid ttl value "abc"`,
		},
		{
			name:        "empty ttl keeps default",
			row:         "www,A,192.0.2.1,,0,false",
			wantRRSets:  1,
			wantSkipped: 0,
			wantTTL:     3600,
		},
		{
			name:        "explicit zero ttl honored",
			row:         "www,A,192.0.2.1,0,0,false",
			wantRRSets:  1,
			wantSkipped: 0,
			wantTTL:     0,
		},
		{
			name:        "invalid priority is rejected",
			row:         "mail.example.com.,MX,mail.example.com.,3600,abc,false",
			wantRRSets:  0,
			wantSkipped: 1,
			wantReason:  `invalid priority value "abc"`,
		},
		{
			name:        "empty priority keeps default",
			row:         "mail.example.com.,MX,mail.example.com.,3600,,false",
			wantRRSets:  1,
			wantSkipped: 0,
			wantTTL:     3600,
			wantPrio:    0,
		},
		{
			name:        "invalid disabled is rejected",
			row:         "www,A,192.0.2.1,3600,0,ture",
			wantRRSets:  0,
			wantSkipped: 1,
			wantReason:  `invalid disabled value "ture" (want true or false)`,
		},
		{
			name:        "uppercase TRUE accepted",
			row:         "www,A,192.0.2.1,3600,0,TRUE",
			wantRRSets:  1,
			wantSkipped: 0,
			wantTTL:     3600,
			wantDisable: true,
		},
		{
			name:        "empty disabled keeps default",
			row:         "www,A,192.0.2.1,3600,0,",
			wantRRSets:  1,
			wantSkipped: 0,
			wantTTL:     3600,
			wantDisable: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			input := "name,type,content,ttl,priority,disabled\n" + tc.row
			rrsets, skipped, err := parseCSVZone(csv.NewReader(strings.NewReader(input)), "example.com.")
			if err != nil {
				t.Fatalf("parseCSVZone: %v", err)
			}
			if len(rrsets) != tc.wantRRSets {
				t.Fatalf("rrsets = %d, want %d (skipped: %+v)", len(rrsets), tc.wantRRSets, skipped)
			}
			if len(skipped) != tc.wantSkipped {
				t.Fatalf("skipped = %d, want %d: %+v", len(skipped), tc.wantSkipped, skipped)
			}
			if tc.wantSkipped > 0 && !strings.Contains(skipped[0].Reason, tc.wantReason) {
				t.Errorf("skip reason = %q, want substring %q", skipped[0].Reason, tc.wantReason)
			}
			if tc.wantRRSets > 0 {
				rr := rrsets[0]
				if rr.TTL != tc.wantTTL {
					t.Errorf("rrset TTL = %d, want %d", rr.TTL, tc.wantTTL)
				}
				if len(rr.Records) != 1 {
					t.Fatalf("rrset records = %d, want 1", len(rr.Records))
				}
				if rr.Records[0].Priority != tc.wantPrio {
					t.Errorf("record priority = %d, want %d", rr.Records[0].Priority, tc.wantPrio)
				}
				if rr.Records[0].Disabled != tc.wantDisable {
					t.Errorf("record disabled = %v, want %v", rr.Records[0].Disabled, tc.wantDisable)
				}
			}
		})
	}
}

// TestParseCSVZone_RFC2317EscapedZoneID pins that CSV rows imported into an
// escaped PowerDNS zone ID (0=2F25.2.0.192.in-addr.arpa.) resolve "www" and
// "@" against the unescaped zone name (0/25.2.0.192.in-addr.arpa.) so the
// in-zone check and the emitted owner names use the real DNS apex.
func TestParseCSVZone_RFC2317EscapedZoneID(t *testing.T) {
	t.Parallel()
	input := `name,type,content,ttl,priority,disabled
www,A,192.0.2.1,3600,0,false
@,A,192.0.2.2,3600,0,false`

	rrsets, skipped, err := parseCSVZone(csv.NewReader(strings.NewReader(input)), "0=2F25.2.0.192.in-addr.arpa.")
	if err != nil {
		t.Fatalf("parseCSVZone: %v", err)
	}
	if len(skipped) != 0 {
		t.Fatalf("expected zero skipped rows, got %+v", skipped)
	}
	if len(rrsets) != 2 {
		t.Fatalf("expected 2 rrsets, got %d: %+v", len(rrsets), rrsets)
	}
	if rrsets[0].Name != "www.0/25.2.0.192.in-addr.arpa." || rrsets[0].Type != "A" ||
		len(rrsets[0].Records) != 1 || rrsets[0].Records[0].Content != "192.0.2.1" {
		t.Errorf("relative owner: got %+v, want www.0/25.2.0.192.in-addr.arpa. A 192.0.2.1", rrsets[0])
	}
	if rrsets[1].Name != "0/25.2.0.192.in-addr.arpa." || rrsets[1].Type != "A" ||
		len(rrsets[1].Records) != 1 || rrsets[1].Records[0].Content != "192.0.2.2" {
		t.Errorf("apex owner: got %+v, want 0/25.2.0.192.in-addr.arpa. A 192.0.2.2", rrsets[1])
	}
}

// TestParseCSVZone_RestoresSanitizedName pins the import half of the CSV
// name-column round trip: an exported name cell neutralized by
// dnsops.SanitizeCSVField must be passed through dnsops.RestoreCSVField before
// validation and zone-relative normalization, so the apex shorthand "@" (which
// exports as "'@") imports as the zone apex rather than being rejected as a
// literal apostrophe-prefixed label. An ordinary name is untouched.
func TestParseCSVZone_RestoresSanitizedName(t *testing.T) {
	t.Parallel()
	input := "name,type,content,ttl,priority,disabled,comment\n" +
		"'@,A,192.0.2.1,3600,0,false,\n" +
		"www.example.com.,A,192.0.2.2,3600,0,false,\n"

	rrsets, skipped, err := parseCSVZone(csv.NewReader(strings.NewReader(input)), "example.com.")
	if err != nil {
		t.Fatalf("parseCSVZone: %v", err)
	}
	if len(skipped) != 0 {
		t.Fatalf("restored sanitized name must not be skipped, got %+v", skipped)
	}
	if len(rrsets) != 2 {
		t.Fatalf("expected 2 rrsets, got %+v", rrsets)
	}
	if rrsets[0].Name != "example.com." {
		t.Errorf("restored apex name = %q, want %q", rrsets[0].Name, "example.com.")
	}
	if len(rrsets[0].Records) != 1 || rrsets[0].Records[0].Content != "192.0.2.1" {
		t.Errorf("unexpected apex records: %+v", rrsets[0].Records)
	}
	if rrsets[1].Name != "www.example.com." {
		t.Errorf("ordinary name = %q, want %q", rrsets[1].Name, "www.example.com.")
	}
}
