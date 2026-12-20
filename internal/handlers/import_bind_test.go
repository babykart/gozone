package handlers

import (
	"strings"
	"testing"

	"github.com/babykart/gozone/internal/models"
)

func TestParseBindZone(t *testing.T) {
	t.Parallel()
	data := []byte(`$ORIGIN example.com.
$TTL 3600
@ IN SOA ns1.example.com. hostmaster.example.com. 2024010100 3600 900 1209600 3600
@ IN NS ns1.example.com.
www IN A 192.0.2.1
@ IN MX 10 mail.example.com.`)

	rrsets, _, err := parseBindZone(data, "example.com.")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(rrsets) != 4 {
		t.Fatalf("expected 4 rrsets, got %d", len(rrsets))
	}

	types := map[string]bool{}
	for _, rr := range rrsets {
		types[rr.Type] = true
	}
	if !types["SOA"] || !types["NS"] || !types["A"] || !types["MX"] {
		t.Errorf("missing expected types: %v", types)
	}
}

func TestParseBindZone_Parens(t *testing.T) {
	t.Parallel()
	data := []byte(`$ORIGIN example.com.
@ IN SOA ns1.example.com. hostmaster.example.com. (
    2024010100
    3600
    900
    1209600
    3600 )
@ IN NS ns1.example.com.`)

	rrsets, _, err := parseBindZone(data, "example.com.")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(rrsets) != 2 {
		t.Fatalf("expected 2 rrsets, got %d", len(rrsets))
	}
	if rrsets[0].Type != "SOA" {
		t.Errorf("expected SOA, got %s", rrsets[0].Type)
	}
	if len(rrsets[0].Records) != 1 {
		t.Errorf("expected 1 SOA record, got %d", len(rrsets[0].Records))
	}
}

func TestParseBindZone_IncludeDirective(t *testing.T) {
	t.Parallel()
	data := []byte(`$ORIGIN example.com.
$INCLUDE /etc/bind/zones/other.zone
@ IN NS ns1.example.com.`)

	rrsets, _, err := parseBindZone(data, "example.com.")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(rrsets) != 1 {
		t.Fatalf("expected 1 rrset, got %d", len(rrsets))
	}
}

func TestParseBindZone_OwnerInheritance(t *testing.T) {
	t.Parallel()
	// The two NS lines begin with whitespace and omit the owner: per RFC 1035
	// they inherit the previous owner ("@" -> the zone apex), rather than being
	// parsed as a record named "IN".
	data := []byte(`$ORIGIN example.com.
@ IN SOA ns1.example.com. hostmaster.example.com. 1 10800 3600 604800 3600
  IN NS ns1.example.com.
  IN NS ns2.example.com.
www IN A 192.0.2.1`)

	rrsets, _, err := parseBindZone(data, "example.com.")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	var ns *models.RRSet
	for i := range rrsets {
		// No record may have an empty owner name.
		if rrsets[i].Name == "" {
			t.Errorf("rrset with empty name: %+v", rrsets[i])
		}
		// No record may be named after a class token.
		if rrsets[i].Name == "IN.example.com." || rrsets[i].Type == "" {
			t.Errorf("class token leaked into a record: %+v", rrsets[i])
		}
		if rrsets[i].Type == "NS" {
			ns = &rrsets[i]
		}
	}

	if ns == nil {
		t.Fatal("no NS rrset found")
	}
	if ns.Name != "example.com." {
		t.Errorf("NS owner = %q, want %q", ns.Name, "example.com.")
	}
	if len(ns.Records) != 2 {
		t.Errorf("expected 2 inherited NS records, got %d", len(ns.Records))
	}
}

// TestParseBindZone_InheritedOwnerSurvivesOriginSwitch pins RFC 1035 §5.1
// owner inheritance across a $ORIGIN switch: the inherited owner is the
// previous record's RESOLVED (absolute) owner, not the raw relative token, so
// it must not be re-suffixed against the current origin.
func TestParseBindZone_InheritedOwnerSurvivesOriginSwitch(t *testing.T) {
	t.Parallel()

	// Case 1: single indented line after a $ORIGIN switch — it inherits
	// www.a.example.com., NOT www.b.example.com.
	t.Run("single_indented_line_after_origin_switch", func(t *testing.T) {
		data := []byte("$ORIGIN a.example.com.\nwww 300 IN A 192.0.2.1\n\n$ORIGIN b.example.com.\n    300 IN A 192.0.2.2")

		rrsets, skipped, err := parseBindZone(data, "a.example.com.")
		if err != nil {
			t.Fatalf("parseBindZone: %v", err)
		}
		if len(skipped) != 0 {
			t.Fatalf("no line should be skipped, got %+v", skipped)
		}
		if findRRSetByName(rrsets, "www.b.example.com.", "A") != nil {
			t.Fatalf("inherited line must NOT resolve to www.b.example.com. (re-suffixed against the new origin): %+v", rrsets)
		}
		a := findRRSetByName(rrsets, "www.a.example.com.", "A")
		if a == nil {
			t.Fatalf("expected an RRSet www.a.example.com./A, got %+v", rrsets)
		}
		if a.TTL != 300 {
			t.Errorf("TTL = %d, want 300", a.TTL)
		}
		assertRecordContents(t, a, []string{"192.0.2.1", "192.0.2.2"})
	})

	// Case 2: two indented lines after the switch — both inherit the
	// resolved owner of the record before the switch.
	t.Run("two_indented_lines_after_origin_switch", func(t *testing.T) {
		data := []byte("$ORIGIN a.example.com.\nwww 300 IN A 192.0.2.1\n$ORIGIN b.example.com.\n    300 IN A 192.0.2.2\n    300 IN A 192.0.2.3")

		rrsets, skipped, err := parseBindZone(data, "a.example.com.")
		if err != nil {
			t.Fatalf("parseBindZone: %v", err)
		}
		if len(skipped) != 0 {
			t.Fatalf("no line should be skipped, got %+v", skipped)
		}
		a := findRRSetByName(rrsets, "www.a.example.com.", "A")
		if a == nil {
			t.Fatalf("expected an RRSet www.a.example.com./A, got %+v", rrsets)
		}
		assertRecordContents(t, a, []string{"192.0.2.1", "192.0.2.2", "192.0.2.3"})
		if len(rrsets) != 1 {
			t.Errorf("expected exactly 1 rrset, got %+v", rrsets)
		}
	})

	// Case 3 (regression): inheritance without an origin switch still works —
	// prepending the resolved absolute owner must re-resolve to itself.
	t.Run("inheritance_without_origin_switch", func(t *testing.T) {
		data := []byte("$ORIGIN example.com.\nwww 300 IN A 192.0.2.1\n    300 IN A 192.0.2.2")

		rrsets, skipped, err := parseBindZone(data, "example.com.")
		if err != nil {
			t.Fatalf("parseBindZone: %v", err)
		}
		if len(skipped) != 0 {
			t.Fatalf("no line should be skipped, got %+v", skipped)
		}
		www := findRRSetByName(rrsets, "www.example.com.", "A")
		if www == nil {
			t.Fatalf("expected an RRSet www.example.com./A, got %+v", rrsets)
		}
		assertRecordContents(t, www, []string{"192.0.2.1", "192.0.2.2"})
	})

	// Case 4 (regression): the resolved owner is case-folded, so an uppercase
	// owner followed by an indented line still lands on the folded name.
	t.Run("case_folded_inheritance", func(t *testing.T) {
		data := []byte("$ORIGIN example.com.\nWWW 300 IN A 192.0.2.1\n    300 IN A 192.0.2.2")

		rrsets, skipped, err := parseBindZone(data, "example.com.")
		if err != nil {
			t.Fatalf("parseBindZone: %v", err)
		}
		if len(skipped) != 0 {
			t.Fatalf("no line should be skipped, got %+v", skipped)
		}
		www := findRRSetByName(rrsets, "www.example.com.", "A")
		if www == nil {
			t.Fatalf("expected an RRSet www.example.com./A, got %+v", rrsets)
		}
		assertRecordContents(t, www, []string{"192.0.2.1", "192.0.2.2"})
	})

	// Case 5: an indented FIRST line has no previous owner to inherit from:
	// it must be reported as a skipped line naming the missing owner, not
	// silently dropped.
	t.Run("indented_first_line_skipped", func(t *testing.T) {
		data := []byte("$ORIGIN example.com.\n    300 IN A 192.0.2.1")

		rrsets, skipped, err := parseBindZone(data, "example.com.")
		if err != nil {
			t.Fatalf("parseBindZone: %v", err)
		}
		if len(rrsets) != 0 {
			t.Fatalf("expected no rrsets, got %+v", rrsets)
		}
		if len(skipped) != 1 {
			t.Fatalf("the orphan continuation line must be reported as skipped, got %+v", skipped)
		}
		if !strings.Contains(skipped[0].Reason, "no preceding owner") {
			t.Errorf("skip reason must name the missing owner, got %q", skipped[0].Reason)
		}
	})

	// Case 6 (regression): a $TTL directive between records must not break
	// inheritance — directive lines never touch lastOwner.
	t.Run("ttl_directive_between_records", func(t *testing.T) {
		data := []byte("$ORIGIN example.com.\nwww 300 IN A 192.0.2.1\n$TTL 900\n    300 IN A 192.0.2.2")

		rrsets, skipped, err := parseBindZone(data, "example.com.")
		if err != nil {
			t.Fatalf("parseBindZone: %v", err)
		}
		if len(skipped) != 0 {
			t.Fatalf("no line should be skipped, got %+v", skipped)
		}
		www := findRRSetByName(rrsets, "www.example.com.", "A")
		if www == nil {
			t.Fatalf("expected an RRSet www.example.com./A, got %+v", rrsets)
		}
		assertRecordContents(t, www, []string{"192.0.2.1", "192.0.2.2"})
	})
}

// TestParseBindZone_OrphanContinuationReported pins the no-silent-drop
// contract for RFC 1035 owner inheritance: an indented line with NO preceding
// owner line cannot inherit anything and must be reported as skipped (with a
// reason naming the missing owner), not silently dropped. An indented line
// after a valid owner line keeps inheriting it (regression guard).
func TestParseBindZone_OrphanContinuationReported(t *testing.T) {
	t.Parallel()

	t.Run("orphan_first_line_reported", func(t *testing.T) {
		data := []byte("$ORIGIN example.com.\n\t300 IN A 192.0.2.1")

		rrsets, skipped, err := parseBindZone(data, "example.com.")
		if err != nil {
			t.Fatalf("parseBindZone: %v", err)
		}
		if len(rrsets) != 0 {
			t.Fatalf("expected no rrsets, got %+v", rrsets)
		}
		if len(skipped) != 1 {
			t.Fatalf("the orphan continuation line must be reported, got skipped %+v", skipped)
		}
		if skipped[0].Line == "" || !strings.Contains(skipped[0].Reason, "no preceding owner") {
			t.Errorf("skip must carry the line text and a reason naming the missing owner, got %+v", skipped[0])
		}
	})

	t.Run("indented_line_after_owner_still_inherits", func(t *testing.T) {
		data := []byte("$ORIGIN example.com.\nwww 300 IN A 192.0.2.1\n\t300 IN A 192.0.2.2")

		rrsets, skipped, err := parseBindZone(data, "example.com.")
		if err != nil {
			t.Fatalf("parseBindZone: %v", err)
		}
		if len(skipped) != 0 {
			t.Fatalf("no line should be skipped, got %+v", skipped)
		}
		www := findRRSetByName(rrsets, "www.example.com.", "A")
		if www == nil {
			t.Fatalf("expected an RRSet www.example.com./A, got %+v", rrsets)
		}
		assertRecordContents(t, www, []string{"192.0.2.1", "192.0.2.2"})
	})
}

func TestParseBindZone_ShortLineNoPanic(t *testing.T) {
	t.Parallel()
	// "www 300" is name + TTL with no class/type: idx runs past the token list.
	// The class check used to read tokens[idx] out of bounds (operator
	// precedence bug) and panic. Parsing must now complete without panicking.
	data := []byte(`$ORIGIN example.com.
www 300
@ IN NS ns1.example.com.`)

	rrsets, _, err := parseBindZone(data, "example.com.")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	var hasNS bool
	for _, rr := range rrsets {
		if rr.Type == "NS" {
			hasNS = true
		}
	}
	if !hasNS {
		t.Errorf("expected the valid NS record to be parsed, got %+v", rrsets)
	}
}

// TestParseBindZone_ReportsSkippedLines is a skipped-lines regression: lines that
// cannot be parsed into records are returned as skipped feedback instead of
// being silently dropped.
func TestParseBindZone_ReportsSkippedLines(t *testing.T) {
	t.Parallel()
	data := []byte(`$ORIGIN example.com.
$TTL 3600
@ IN NS ns1.example.com.
www 300
lonelytoken
www IN A 192.0.2.1`)

	rrsets, skipped, err := parseBindZone(data, "example.com.")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(rrsets) != 2 {
		t.Fatalf("expected 2 valid rrsets (NS, A), got %d: %+v", len(rrsets), rrsets)
	}
	if len(skipped) != 2 {
		t.Fatalf("expected 2 skipped lines, got %d: %+v", len(skipped), skipped)
	}
	gotLines := map[string]bool{}
	for _, s := range skipped {
		if s.Line == "" || s.Reason == "" {
			t.Errorf("skipped entry missing text/reason: %+v", s)
		}
		gotLines[s.Line] = true
	}
	if !gotLines["www 300"] {
		t.Errorf("expected 'www 300' (no type) to be reported as skipped, got %+v", skipped)
	}
	if !gotLines["lonelytoken"] {
		t.Errorf("expected 'lonelytoken' (single token) to be reported as skipped, got %+v", skipped)
	}
}

// TestParseBindZone_ReportsUnsupportedInclude pins the skipped-feedback
// contract for directives the importer does not implement: a $INCLUDE must be
// reported explicitly so the caller can reject the upload instead of treating
// the file as complete.
func TestParseBindZone_ReportsUnsupportedInclude(t *testing.T) {
	t.Parallel()
	data := []byte(`$ORIGIN example.com.
$INCLUDE other.zone
www IN A 192.0.2.1`)

	rrsets, skipped, err := parseBindZone(data, "example.com.")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(rrsets) != 1 {
		t.Fatalf("expected the valid A RRSet, got %+v", rrsets)
	}
	if len(skipped) != 1 {
		t.Fatalf("expected one skipped directive, got %+v", skipped)
	}
	if !strings.Contains(skipped[0].Line, "$INCLUDE") || !strings.Contains(skipped[0].Reason, "not supported") {
		t.Errorf("unexpected skipped feedback: %+v", skipped[0])
	}
}

// TestParseBindZone_SkipsInvalidRecords is the BIND counterpart: an invalid A
// content and an unknown type are skipped with a reason rather than sent to
// PowerDNS.
func TestParseBindZone_SkipsInvalidRecords(t *testing.T) {
	t.Parallel()
	input := strings.Join([]string{
		"www.example.com. 300 IN A not-an-ip",
		"www.example.com. 300 IN FOO whatever",
		"mail.example.com. 300 IN A 192.0.2.5",
	}, "\n")
	rrsets, skipped, err := parseBindZone([]byte(input), "example.com.")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(rrsets) != 1 {
		t.Fatalf("expected 1 valid rrset, got %d", len(rrsets))
	}
	if len(skipped) != 2 {
		t.Fatalf("expected 2 skipped lines, got %d", len(skipped))
	}
}

// TestParseBindZone_SRVPriorityConflictSkipped pins the no-silent-token-drop
// contract for BIND SRV lines whose data carries TWO leading priorities
// ("10 20 5 5060 target" — priority 10 then a 4-field remainder embedding
// priority 20): the line must be REJECTED and reported through the
// skipped-lines mechanism with both numbers in the reason, while every other
// line still imports. Silently re-embedding would have dropped the weight
// token "20" from the wire content.
func TestParseBindZone_SRVPriorityConflictSkipped(t *testing.T) {
	t.Parallel()
	input := strings.Join([]string{
		"$ORIGIN example.com.",
		"$TTL 3600",
		"_sip._tcp IN SRV 10 20 5 5060 sip.example.com.",
		"www IN A 192.0.2.1",
	}, "\n")

	rrsets, skipped, err := parseBindZone([]byte(input), "example.com.")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(rrsets) != 1 || rrsets[0].Type != "A" {
		t.Fatalf("expected only the A rrset to import, got %+v", rrsets)
	}
	if len(skipped) != 1 {
		t.Fatalf("expected exactly 1 skipped line (the divergent SRV), got %+v", skipped)
	}
	s := skipped[0]
	if !strings.Contains(s.Line, "SRV") || !strings.Contains(s.Line, "10 20 5 5060") {
		t.Errorf("skipped line must preserve the original line text (no token dropped), got %q", s.Line)
	}
	for _, needle := range []string{"embeds priority 20", "priority field value 10"} {
		if !strings.Contains(s.Reason, needle) {
			t.Errorf("skip reason %q should contain %q", s.Reason, needle)
		}
	}
}

// TestParseBindZone_SkipsOverBoundTTL pins the RFC 2181 §8 bound in the BIND
// importer: a record whose effective TTL exceeds 2147483647 must be reported
// as a skipped line (with the maximum in the reason) while the remaining
// lines still import. The over-bound TTL is carried explicitly on the record
// line: parseBindTTLValue already rejects an over-bound $TTL directive, so
// the record-level gate is exercised via the per-line TTL field.
func TestParseBindZone_SkipsOverBoundTTL(t *testing.T) {
	t.Parallel()
	input := strings.Join([]string{
		"$ORIGIN example.com.",
		"$TTL 3600",
		"www 2147483648 IN A 192.0.2.1",
		"mail IN A 192.0.2.5",
	}, "\n")

	rrsets, skipped, err := parseBindZone([]byte(input), "example.com.")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(rrsets) != 1 || rrsets[0].Type != "A" {
		t.Fatalf("expected only the valid A rrset to import, got %+v", rrsets)
	}
	if len(skipped) != 1 {
		t.Fatalf("expected exactly 1 skipped line (the over-bound TTL), got %+v", skipped)
	}
	if !strings.Contains(skipped[0].Reason, "2147483647") {
		t.Errorf("skip reason should mention the RFC 2181 maximum 2147483647, got %q", skipped[0].Reason)
	}
}

func TestResolveBindName(t *testing.T) {
	t.Parallel()
	origin := "example.com."

	tests := []struct {
		name, expected string
	}{
		{"@", "example.com."},
		{"www.example.com.", "www.example.com."},
		{"www", "www.example.com."},
	}

	for _, tc := range tests {
		result := resolveBindName(tc.name, origin)
		if result != tc.expected {
			t.Errorf("resolveBindName(%q, %q) = %q, want %q", tc.name, origin, result, tc.expected)
		}
	}
}

// TestParseBindZone_FQDNTargetNormalization is a normalization regression test for
// the BIND parser: a CNAME target without a trailing dot must get one, and MX
// priority must be preserved through normalization. Relative targets resolve
// against $ORIGIN per RFC 1035 §5.1: "target.example.com" under
// $ORIGIN example.com. means target.example.com.example.com., a bare
// "mail" means mail.example.com., and absolute names pass through unchanged.
func TestParseBindZone_FQDNTargetNormalization(t *testing.T) {
	t.Parallel()
	data := []byte(`$ORIGIN example.com.
$TTL 3600
@ IN SOA ns1.example.com. hostmaster.example.com. 2024010100 3600 900 1209600 3600
@ IN NS ns1.example.com.
www IN CNAME target.example
alias IN CNAME target.example.com.
@ IN MX 10 mail
@ IN MX 20 mail.example.com.`)

	rrsets, _, err := parseBindZone(data, "example.com.")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	want := map[string]string{
		"CNAME": "target.example.example.com.",
		"NS":    "ns1.example.com.",
		"MX":    "10 mail.example.com.",
	}
	found := make(map[string]string)
	for _, rr := range rrsets {
		if rr.Type == "CNAME" && rr.Name == "alias.example.com." {
			found["CNAME-ABS"] = rr.Records[0].Content
			continue
		}
		if rr.Type == "MX" {
			if rr.Records[0].Content != "10 mail.example.com." {
				t.Errorf("MX content[0] = %q, want %q", rr.Records[0].Content, "10 mail.example.com.")
			}
			found["MX"] = rr.Records[0].Content
			for _, rec := range rr.Records {
				if rec.Content == "20 mail.example.com." {
					found["MX-ABS"] = rec.Content
				}
			}
			continue
		}
		if w, ok := want[rr.Type]; ok {
			if rr.Records[0].Content != w {
				t.Errorf("%s content = %q, want %q", rr.Type, rr.Records[0].Content, w)
			}
			found[rr.Type] = rr.Records[0].Content
		}
	}
	for rtype := range want {
		if _, ok := found[rtype]; !ok {
			t.Errorf("type %s missing from parsed rrsets", rtype)
		}
	}
	if found["CNAME-ABS"] != "target.example.com." {
		t.Errorf("absolute CNAME target must pass through unchanged, got %q", found["CNAME-ABS"])
	}
	if found["MX-ABS"] != "20 mail.example.com." {
		t.Errorf("absolute MX target must pass through unchanged, got %q", found["MX-ABS"])
	}
}

// TestParseBindZone_RDataOriginResolution covers the RFC 1035 §5.1
// resolution for the multi-name and structured RDATA types: SOA mname/rname,
// RP and MINFO mailbox fields resolve against $ORIGIN, SRV and NAPTR resolve
// their trailing target field while keeping priority/weight/port and the
// quoted flags/service/regexp tokens intact.
func TestParseBindZone_RDataOriginResolution(t *testing.T) {
	t.Parallel()
	data := []byte(`$ORIGIN example.com.
$TTL 3600
@ IN SOA ns1 hostmaster 2024010100 3600 900 1209600 3600
@ IN RP hostmaster txtref
@ IN MINFO root hostmaster
_sip._tcp IN SRV 10 20 5060 sip
@ IN NAPTR 100 50 "s" "SIP+D2U" "" sip
@ IN NAPTR 200 60 "" "" "" .`)

	rrsets, skipped, err := parseBindZone(data, "example.com.")
	if err != nil {
		t.Fatalf("parseBindZone: %v", err)
	}
	if len(skipped) != 0 {
		t.Fatalf("no line should be skipped, got %+v", skipped)
	}

	want := map[string]string{
		"SOA":   "ns1.example.com. hostmaster.example.com. 2024010100 3600 900 1209600 3600",
		"RP":    "hostmaster.example.com. txtref.example.com.",
		"MINFO": "root.example.com. hostmaster.example.com.",
		"SRV":   "10 20 5060 sip.example.com.",
		"NAPTR": "100 50 \"s\" \"SIP+D2U\" \"\" sip.example.com.",
	}
	naptrRoot := "200 60 \"\" \"\" \"\" ."
	found := make(map[string]string)
	for _, rr := range rrsets {
		if rr.Type == "NAPTR" && len(rr.Records) == 2 {
			found["NAPTR-ROOT"] = rr.Records[1].Content
		}
		if w, ok := want[rr.Type]; ok {
			found[rr.Type] = rr.Records[0].Content
			if rr.Records[0].Content != w {
				t.Errorf("%s content = %q, want %q", rr.Type, rr.Records[0].Content, w)
			}
		}
	}
	for rtype := range want {
		if _, ok := found[rtype]; !ok {
			t.Errorf("type %s missing from parsed rrsets", rtype)
		}
	}
	if found["NAPTR-ROOT"] != naptrRoot {
		t.Errorf("NAPTR root replacement must stay the root label, got %q", found["NAPTR-ROOT"])
	}
}

// TestParseBindZone_SameLineParentheses is the regression test for a SOA
// written on a single physical line: "( 2024010101 3600 900 1209600 300 )".
// The parser used to flip into paren-continuation mode on '(' and only left
// it when closes > opens, so the balanced pair left it stuck and every
// following line was merged into one giant record that got rejected. The
// depth counter now closes the logical line when the parens balance.
func TestParseBindZone_SameLineParentheses(t *testing.T) {
	t.Parallel()
	data := []byte(`$ORIGIN example.com.
$TTL 3600
@ IN SOA ns1.example.com. hostmaster.example.com. ( 2024010101 3600 900 1209600 300 )
@ IN NS ns1.example.com.
www IN A 192.0.2.1`)

	rrsets, skipped, err := parseBindZone(data, "example.com.")
	if err != nil {
		t.Fatalf("parseBindZone: %v", err)
	}
	if len(skipped) != 0 {
		t.Errorf("no line should be skipped, got %+v", skipped)
	}

	contents := map[string]string{}
	for _, rr := range rrsets {
		contents[rr.Type] = rr.Records[0].Content
	}
	if got := contents["SOA"]; got != "ns1.example.com. hostmaster.example.com. 2024010101 3600 900 1209600 300" {
		t.Errorf("SOA content = %q, want the paren-free single-line form", got)
	}
	if _, ok := contents["NS"]; !ok {
		t.Error("NS record after a same-line paren pair must still parse")
	}
	if _, ok := contents["A"]; !ok {
		t.Error("A record after a same-line paren pair must still parse")
	}
}

// TestParseBindZone_ParensInsideQuotes is the regression test for literal
// parentheses inside a quoted TXT payload: they are data, not continuation
// markers. The parser used to count them, opening a logical line that never
// closed and swallowing the rest of the zone.
func TestParseBindZone_ParensInsideQuotes(t *testing.T) {
	t.Parallel()
	data := []byte(`$ORIGIN example.com.
$TTL 3600
@ IN SOA ns1.example.com. hostmaster.example.com. 2024010101 3600 900 1209600 300
txt1 IN TXT "value (parenthetical) inside"
@ IN NS ns1.example.com.`)

	rrsets, skipped, err := parseBindZone(data, "example.com.")
	if err != nil {
		t.Fatalf("parseBindZone: %v", err)
	}
	if len(skipped) != 0 {
		t.Errorf("no line should be skipped, got %+v", skipped)
	}

	var txtContent string
	sawNS := false
	for _, rr := range rrsets {
		switch {
		case rr.Type == "TXT" && rr.Name == "txt1.example.com.":
			txtContent = rr.Records[0].Content
		case rr.Type == "NS":
			sawNS = true
		}
	}
	if txtContent != `"value (parenthetical) inside"` {
		t.Errorf("TXT content = %q, want the literal parens preserved inside the quotes", txtContent)
	}
	if !sawNS {
		t.Error("records following a TXT with quoted parens must still parse")
	}
}

// TestParseBindZone_TXTEscapedQuotes pins the backslash-escape contract for
// quoted character-strings: a `\"` inside a TXT value keeps both bytes as
// data, does NOT toggle the quote state, and the whole string stays one
// token: `say \"hi\" now` must arrive verbatim (quotes and backslashes) in
// the RRSet record content.
func TestParseBindZone_TXTEscapedQuotes(t *testing.T) {
	t.Parallel()
	data := []byte("$ORIGIN example.com.\n$TTL 3600\ntxt IN TXT \"say \\\"hi\\\" now\"")

	rrsets, skipped, err := parseBindZone(data, "example.com.")
	if err != nil {
		t.Fatalf("parseBindZone: %v", err)
	}
	if len(skipped) != 0 {
		t.Fatalf("no line should be skipped, got %+v", skipped)
	}
	if len(rrsets) != 1 {
		t.Fatalf("expected 1 rrset, got %+v", rrsets)
	}
	rr := rrsets[0]
	if rr.Name != "txt.example.com." || rr.Type != "TXT" {
		t.Fatalf("unexpected rrset name/type: %+v", rr)
	}
	if got := rr.Records[0].Content; got != `"say \"hi\" now"` {
		t.Errorf("TXT content = %q, want %q", got, `"say \"hi\" now"`)
	}
}

// TestParseBindZone_TXTEscapedQuoteBeforeComment pins the escape-aware comment
// scan: the `;` after an escaped quote is INSIDE the character-string and must
// be kept as data, while the real `; comment` after the closing quote is
// still stripped.
func TestParseBindZone_TXTEscapedQuoteBeforeComment(t *testing.T) {
	t.Parallel()
	data := []byte("$ORIGIN example.com.\ntxt IN TXT \"a\\\";b\" ; trailing comment")

	rrsets, skipped, err := parseBindZone(data, "example.com.")
	if err != nil {
		t.Fatalf("parseBindZone: %v", err)
	}
	if len(skipped) != 0 {
		t.Fatalf("no line should be skipped, got %+v", skipped)
	}
	if len(rrsets) != 1 {
		t.Fatalf("expected 1 rrset, got %+v", rrsets)
	}
	if got := rrsets[0].Records[0].Content; got != `"a\";b"` {
		t.Errorf("TXT content = %q, want %q", got, `"a\";b"`)
	}
}

// TestParseBindZone_TXTEscapedQuoteBeforeParen pins the escape-aware
// parenthesis scan: a `(` following an escaped quote is inside the
// character-string and must NOT open a paren continuation — the following
// plain record must still parse as its own RRSet instead of being merged
// into the TXT line.
func TestParseBindZone_TXTEscapedQuoteBeforeParen(t *testing.T) {
	t.Parallel()
	data := []byte("$ORIGIN example.com.\ntxt IN TXT \"a\\\" (paren\"\nwww IN A 1.2.3.4")

	rrsets, skipped, err := parseBindZone(data, "example.com.")
	if err != nil {
		t.Fatalf("parseBindZone: %v", err)
	}
	if len(skipped) != 0 {
		t.Fatalf("no line should be skipped, got %+v", skipped)
	}

	contents := map[string]string{}
	for _, rr := range rrsets {
		contents[rr.Type] = rr.Records[0].Content
	}
	if got := contents["TXT"]; got != `"a\" (paren"` {
		t.Errorf("TXT content = %q, want %q", got, `"a\" (paren"`)
	}
	if got := contents["A"]; got != "1.2.3.4" {
		t.Errorf("A content = %q, want %q (record must not be merged into the TXT line)", got, "1.2.3.4")
	}
}

// TestParseBindZone_TXTEscapedBackslashBeforeQuote pins the escape-consumes-
// next-byte rule: in `a\\` the second backslash is escaped, so the following
// quote really CLOSES the string (the content is the four bytes a + \ + \).
func TestParseBindZone_TXTEscapedBackslashBeforeQuote(t *testing.T) {
	t.Parallel()
	data := []byte("$ORIGIN example.com.\ntxt IN TXT \"a\\\\\"")

	rrsets, skipped, err := parseBindZone(data, "example.com.")
	if err != nil {
		t.Fatalf("parseBindZone: %v", err)
	}
	if len(skipped) != 0 {
		t.Fatalf("no line should be skipped, got %+v", skipped)
	}
	if len(rrsets) != 1 {
		t.Fatalf("expected 1 rrset, got %+v", rrsets)
	}
	if got := rrsets[0].Records[0].Content; got != `"a\\"` {
		t.Errorf("TXT content = %q, want %q", got, `"a\\"`)
	}
}

// TestParseBindZone_TTLTabDirective pins first-token directive recognition: a
// TAB separator (`$TTL\t7200`) must set the default TTL exactly like the
// space form. The value is chosen to differ from the hardcoded 3600 default
// so a silently-unrecognized directive cannot pass.
func TestParseBindZone_TTLTabDirective(t *testing.T) {
	t.Parallel()
	data := []byte("$TTL\t7200\nwww IN A 1.2.3.4")

	rrsets, skipped, err := parseBindZone(data, "example.com.")
	if err != nil {
		t.Fatalf("parseBindZone: %v", err)
	}
	if len(skipped) != 0 {
		t.Fatalf("no line should be skipped, got %+v", skipped)
	}
	if len(rrsets) != 1 {
		t.Fatalf("expected 1 rrset, got %+v", rrsets)
	}
	if got := rrsets[0].TTL; got != 7200 {
		t.Errorf("record TTL = %d, want 7200 (default set by $TTL directive)", got)
	}
}

// TestParseBindZone_OriginTabDirective pins first-token recognition for
// $ORIGIN with a TAB separator: relative names after `$ORIGIN\tsub...` must
// resolve against the new origin.
func TestParseBindZone_OriginTabDirective(t *testing.T) {
	t.Parallel()
	data := []byte("$ORIGIN\tsub.example.com.\nwww A 1.2.3.4")

	rrsets, skipped, err := parseBindZone(data, "example.com.")
	if err != nil {
		t.Fatalf("parseBindZone: %v", err)
	}
	if len(skipped) != 0 {
		t.Fatalf("no line should be skipped, got %+v", skipped)
	}
	if len(rrsets) != 1 {
		t.Fatalf("expected 1 rrset, got %+v", rrsets)
	}
	if got := rrsets[0].Name; got != "www.sub.example.com." {
		t.Errorf("record name = %q, want %q", got, "www.sub.example.com.")
	}
}

// TestParseBindZone_TTLTimeUnits pins the BIND time-unit format for $TTL:
// decimal digits with an optional single case-insensitive unit suffix
// (s/m/h/d/w) converted to seconds. Bare digits keep their meaning.
func TestParseBindZone_TTLTimeUnits(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name      string
		directive string
		wantTTL   int
	}{
		{"bare_seconds", "$TTL 45", 45},
		{"seconds_suffix", "$TTL 30s", 30},
		{"minutes", "$TTL 90m", 5400},
		{"hours", "$TTL 1h", 3600},
		{"hours_distinguishing", "$TTL 2h", 7200},
		{"weeks", "$TTL 1w", 604800},
		{"days_uppercase", "$TTL 2D", 172800},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			data := []byte(tc.directive + "\nwww IN A 1.2.3.4")

			rrsets, skipped, err := parseBindZone(data, "example.com.")
			if err != nil {
				t.Fatalf("parseBindZone: %v", err)
			}
			if len(skipped) != 0 {
				t.Fatalf("no line should be skipped, got %+v", skipped)
			}
			if len(rrsets) != 1 {
				t.Fatalf("expected 1 rrset, got %+v", rrsets)
			}
			if got := rrsets[0].TTL; got != tc.wantTTL {
				t.Errorf("record TTL = %d, want %d (%s)", got, tc.wantTTL, tc.directive)
			}
		})
	}
}

// TestParseBindZone_TTLInvalidValues pins the no-silent-ignore contract for
// $TTL: negative, unparsable and overflowing values are reported as a skipped
// line naming the directive, not dropped. A valid record next to a bad
// directive still imports. (Bare 0 is a valid $TTL since RFC 2181 allows
// TTL 0; it is covered by TestParseBindZone_TTLClassOrderAndZero.)
func TestParseBindZone_TTLInvalidValues(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name      string
		directive string
	}{
		{"negative", "$TTL -5"},
		{"unparsable", "$TTL 1x"},
		{"overflow", "$TTL 99999999999999"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			data := []byte(tc.directive + "\nwww IN A 1.2.3.4")

			rrsets, skipped, err := parseBindZone(data, "example.com.")
			if err != nil {
				t.Fatalf("parseBindZone: %v", err)
			}
			if len(rrsets) != 1 || rrsets[0].Type != "A" {
				t.Fatalf("the valid A record must still import, got %+v", rrsets)
			}
			if len(skipped) != 1 {
				t.Fatalf("expected exactly 1 skipped line for %q, got %+v", tc.directive, skipped)
			}
			if !strings.Contains(skipped[0].Line, "$TTL") {
				t.Errorf("skipped line must carry the directive text, got %q", skipped[0].Line)
			}
			if !strings.Contains(skipped[0].Reason, "$TTL") {
				t.Errorf("skip reason %q should name the $TTL directive", skipped[0].Reason)
			}
		})
	}
}

// TestParseBindZone_DirectiveMissingArg pins the missing-argument contract:
// a bare `$ORIGIN` or `$TTL` directive is reported as a skipped line naming
// the directive (not a panic, not a silent ignore, not a generic parse
// error).
func TestParseBindZone_DirectiveMissingArg(t *testing.T) {
	t.Parallel()
	for _, directive := range []string{"$ORIGIN", "$TTL"} {
		t.Run(strings.TrimPrefix(directive, "$"), func(t *testing.T) {
			data := []byte(directive + "\nwww IN A 1.2.3.4")

			rrsets, skipped, err := parseBindZone(data, "example.com.")
			if err != nil {
				t.Fatalf("parseBindZone: %v", err)
			}
			if len(rrsets) != 1 || rrsets[0].Type != "A" {
				t.Fatalf("the valid A record must still import, got %+v", rrsets)
			}
			if len(skipped) != 1 {
				t.Fatalf("expected exactly 1 skipped line for bare %q, got %+v", directive, skipped)
			}
			if !strings.Contains(skipped[0].Line, directive) {
				t.Errorf("skipped line must carry the directive text, got %q", skipped[0].Line)
			}
			if !strings.Contains(skipped[0].Reason, directive) {
				t.Errorf("skip reason %q should name the %s directive", skipped[0].Reason, directive)
			}
		})
	}
}

// TestParseBindZone_DirectiveSpaceSeparators is the regression pin for the
// historical space-separated directive form (plain `$TTL 7200` and
// `$ORIGIN sub.example.com.` must keep working) and for the skipped-lines
// mechanism staying intact when a file mixes valid records with one bad
// line.
func TestParseBindZone_DirectiveSpaceSeparators(t *testing.T) {
	t.Parallel()
	data := []byte("$ORIGIN sub.example.com.\n$TTL 7200\nwww IN A 1.2.3.4\nbrokenline")

	rrsets, skipped, err := parseBindZone(data, "example.com.")
	if err != nil {
		t.Fatalf("parseBindZone: %v", err)
	}
	if len(rrsets) != 1 {
		t.Fatalf("expected 1 rrset, got %+v", rrsets)
	}
	if rrsets[0].Name != "www.sub.example.com." {
		t.Errorf("record name = %q, want %q", rrsets[0].Name, "www.sub.example.com.")
	}
	if rrsets[0].TTL != 7200 {
		t.Errorf("record TTL = %d, want 7200", rrsets[0].TTL)
	}
	if len(skipped) != 1 || skipped[0].Line != "brokenline" {
		t.Errorf("expected only 'brokenline' to be skipped, got %+v", skipped)
	}
}

// TestParseBindZone_RelativeOriginResolvesAgainstCurrent pins RFC 1035 §5.1
// for $ORIGIN itself: a value without a trailing dot is relative to the
// CURRENT origin (not a new TLD), "@" keeps the current origin, and an
// absolute value passes through unchanged.
func TestParseBindZone_RelativeOriginResolvesAgainstCurrent(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name      string
		data      string
		wantNames []string
	}{
		{
			name:      "single_label",
			data:      "$TTL 3600\n$ORIGIN sub\nwww IN A 192.0.2.1",
			wantNames: []string{"www.sub.example.com."},
		},
		{
			name:      "multi_label",
			data:      "$TTL 3600\n$ORIGIN sub.deep\nwww IN A 192.0.2.1",
			wantNames: []string{"www.sub.deep.example.com."},
		},
		{
			name:      "chained",
			data:      "$TTL 3600\n$ORIGIN a\nwww IN A 192.0.2.1\n$ORIGIN b\nmail IN A 192.0.2.2",
			wantNames: []string{"www.a.example.com.", "mail.b.a.example.com."},
		},
		{
			name:      "absolute_passthrough",
			data:      "$TTL 3600\n$ORIGIN sub.example.com.\nwww IN A 192.0.2.1",
			wantNames: []string{"www.sub.example.com."},
		},
		{
			name:      "at_sign",
			data:      "$TTL 3600\n$ORIGIN @\nwww IN A 192.0.2.1",
			wantNames: []string{"www.example.com."},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rrsets, skipped, err := parseBindZone([]byte(tc.data), "example.com.")
			if err != nil {
				t.Fatalf("parseBindZone: %v", err)
			}
			if len(skipped) != 0 {
				t.Fatalf("no line should be skipped, got %+v", skipped)
			}
			if len(rrsets) != len(tc.wantNames) {
				t.Fatalf("expected %d rrsets, got %+v", len(tc.wantNames), rrsets)
			}
			for i, want := range tc.wantNames {
				if rrsets[i].Name != want {
					t.Errorf("rrset[%d] name = %q, want %q", i, rrsets[i].Name, want)
				}
			}
		})
	}
}

// TestParseBindZone_RejectsOutOfZoneOwners pins the in-zone contract: a
// record whose resolved owner is neither the zone apex nor a subdomain of it
// — via an out-of-zone $ORIGIN or an absolute out-of-zone owner — is reported
// as skipped instead of being sent to PowerDNS. In-zone sub-origins and
// wildcards still import.
func TestParseBindZone_RejectsOutOfZoneOwners(t *testing.T) {
	t.Parallel()

	t.Run("origin_outside_the_zone", func(t *testing.T) {
		data := []byte("$ORIGIN other.org.\nwww IN A 192.0.2.1")

		rrsets, skipped, err := parseBindZone(data, "example.com.")
		if err != nil {
			t.Fatalf("parseBindZone: %v", err)
		}
		if len(rrsets) != 0 {
			t.Fatalf("an out-of-zone $ORIGIN must not import records, got %+v", rrsets)
		}
		if len(skipped) != 1 {
			t.Fatalf("expected 1 skipped line, got %+v", skipped)
		}
		if !strings.Contains(skipped[0].Reason, "outside the zone") {
			t.Errorf("skip reason must name the out-of-zone owner, got %q", skipped[0].Reason)
		}
	})

	t.Run("absolute_out_of_zone_owner", func(t *testing.T) {
		data := []byte("$ORIGIN example.com.\nother.org. IN A 192.0.2.1\nwww IN A 192.0.2.2")

		rrsets, skipped, err := parseBindZone(data, "example.com.")
		if err != nil {
			t.Fatalf("parseBindZone: %v", err)
		}
		if len(rrsets) != 1 || rrsets[0].Name != "www.example.com." {
			t.Fatalf("the in-zone line must still import, got %+v", rrsets)
		}
		if len(skipped) != 1 || !strings.Contains(skipped[0].Reason, "outside the zone") {
			t.Fatalf("the absolute out-of-zone owner must be skipped with an out-of-zone reason, got %+v", skipped)
		}
	})

	t.Run("continuation_after_out_of_zone_owner_also_reported", func(t *testing.T) {
		// The out-of-zone owner becomes the inheritance source: the indented
		// line inherits it and is reported out-of-zone too, rather than being
		// silently re-attributed to the previous in-zone owner.
		data := []byte("$ORIGIN example.com.\nwww IN A 192.0.2.1\n$ORIGIN other.org.\nmail IN A 192.0.2.2\n    IN A 192.0.2.3")

		rrsets, skipped, err := parseBindZone(data, "example.com.")
		if err != nil {
			t.Fatalf("parseBindZone: %v", err)
		}
		if len(rrsets) != 1 || rrsets[0].Name != "www.example.com." {
			t.Fatalf("only the in-zone line may import, got %+v", rrsets)
		}
		if len(skipped) != 2 {
			t.Fatalf("both out-of-zone lines must be reported, got %+v", skipped)
		}
		for _, s := range skipped {
			if !strings.Contains(s.Reason, "outside the zone") {
				t.Errorf("every out-of-zone line must carry the out-of-zone reason, got %+v", s)
			}
		}
	})

	t.Run("in_zone_sub_origin_still_imports", func(t *testing.T) {
		data := []byte("$ORIGIN sub.example.com.\nwww IN A 192.0.2.1")

		rrsets, skipped, err := parseBindZone(data, "example.com.")
		if err != nil {
			t.Fatalf("parseBindZone: %v", err)
		}
		if len(skipped) != 0 {
			t.Fatalf("no line should be skipped, got %+v", skipped)
		}
		if len(rrsets) != 1 || rrsets[0].Name != "www.sub.example.com." {
			t.Fatalf("an in-zone sub-origin must import, got %+v", rrsets)
		}
	})

	t.Run("wildcard_subdomain_still_imports", func(t *testing.T) {
		data := []byte("$ORIGIN example.com.\n*.sub IN A 192.0.2.1")

		rrsets, skipped, err := parseBindZone(data, "example.com.")
		if err != nil {
			t.Fatalf("parseBindZone: %v", err)
		}
		if len(skipped) != 0 {
			t.Fatalf("no line should be skipped, got %+v", skipped)
		}
		if len(rrsets) != 1 || rrsets[0].Name != "*.sub.example.com." {
			t.Fatalf("a wildcard under the zone must import, got %+v", rrsets)
		}
	})
}

// TestParseBindZone_TTLClassOrderAndZero pins the RFC 1035 §5.1 preamble
// grammar: after the owner name, the TTL and class may appear in either order
// ([<TTL>] [<class>] or [<class>] [<TTL>]), each at most once, and an explicit
// TTL of 0 is legal and must beat the $TTL/default fallback. Lines with more
// than one TTL or class token, or composed durations like "1h30m", stay
// rejected so a malformed line is reported instead of silently imported.
func TestParseBindZone_TTLClassOrderAndZero(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name      string
		zone      string
		wantTTL   int
		wantSkip  bool
		wantSkips int
	}{
		{
			name:    "class_then_ttl",
			zone:    "$TTL 3600\nwww IN 300 A 192.0.2.1",
			wantTTL: 300,
		},
		{
			name:    "unit_ttl_then_class",
			zone:    "$TTL 3600\nwww 1h IN A 192.0.2.1",
			wantTTL: 3600,
		},
		{
			name:    "explicit_zero_ttl",
			zone:    "$TTL 3600\nwww 0 IN A 192.0.2.1",
			wantTTL: 0,
		},
		{
			name:    "ttl_then_class_regression",
			zone:    "$TTL 3600\nwww 300 IN A 192.0.2.1",
			wantTTL: 300,
		},
		{
			name:    "no_ttl_inherits_directive",
			zone:    "$TTL 900\nwww IN A 192.0.2.1",
			wantTTL: 900,
		},
		{
			name:    "no_ttl_no_directive_builtin_default",
			zone:    "www IN A 192.0.2.1",
			wantTTL: 3600,
		},
		{
			name:    "zero_directive_inherited",
			zone:    "$TTL 0\nwww A 192.0.2.1",
			wantTTL: 0,
		},
		{
			name:    "lowercase_class_and_type",
			zone:    "$TTL 3600\nwww in 300 a 192.0.2.1",
			wantTTL: 300,
		},
		{
			name:      "two_ttls_rejected",
			zone:      "$TTL 3600\nwww 300 IN 7200 A 192.0.2.1",
			wantSkip:  true,
			wantSkips: 1,
		},
		{
			name:      "composed_duration_rejected",
			zone:      "$TTL 3600\nwww 1h30m IN A 192.0.2.1",
			wantSkip:  true,
			wantSkips: 1,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rrsets, skipped, err := parseBindZone([]byte(tc.zone), "example.com.")
			if err != nil {
				t.Fatalf("parseBindZone: %v", err)
			}
			if tc.wantSkip {
				if len(rrsets) != 0 {
					t.Fatalf("expected no rrsets, got %+v", rrsets)
				}
				if len(skipped) != tc.wantSkips {
					t.Fatalf("expected %d skipped lines, got %+v", tc.wantSkips, skipped)
				}
				return
			}
			if len(skipped) != 0 {
				t.Fatalf("no line should be skipped, got %+v", skipped)
			}
			if len(rrsets) != 1 {
				t.Fatalf("expected 1 rrset, got %+v", rrsets)
			}
			rr := rrsets[0]
			if rr.Name != "www.example.com." {
				t.Errorf("rrset name = %q, want %q", rr.Name, "www.example.com.")
			}
			if rr.Type != "A" {
				t.Errorf("rrset type = %q, want A", rr.Type)
			}
			if rr.TTL != tc.wantTTL {
				t.Errorf("rrset TTL = %d, want %d", rr.TTL, tc.wantTTL)
			}
			if len(rr.Records) != 1 || rr.Records[0].Content != "192.0.2.1" {
				t.Errorf("rrset records = %+v, want one A record 192.0.2.1", rr.Records)
			}
		})
	}
}

// TestParseBindZone_OwnerNamesCaseFolded pins RFC 4343 folding at the BIND
// parse boundary: case-variant owner spellings (`WWW` vs `www`) must collapse
// into ONE RRSet whose emitted owner name is canonical lowercase — as the CSV
// importer already produces via normalizeRecordName. Ungrouped, replace mode
// would PATCH two conflicting REPLACE sections for the same case-insensitive
// RRSet (a 422 or silent last-wins record loss).
func TestParseBindZone_OwnerNamesCaseFolded(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		zone     string
		zoneID   string
		wantName string
		wantType string
		wantData []string
	}{
		{
			name:     "case_variant_relative_owners_merge",
			zone:     "$ORIGIN example.com.\nWWW 300 IN A 192.0.2.1\nwww 300 IN A 192.0.2.2",
			zoneID:   "example.com.",
			wantName: "www.example.com.",
			wantType: "A",
			wantData: []string{"192.0.2.1", "192.0.2.2"},
		},
		{
			name:     "absolute_mixed_case_owner_merges_with_relative",
			zone:     "$ORIGIN example.com.\nWWW 300 IN A 192.0.2.1\nwww 300 IN A 192.0.2.2\nWwW.Example.COM. 300 IN A 192.0.2.3",
			zoneID:   "example.com.",
			wantName: "www.example.com.",
			wantType: "A",
			wantData: []string{"192.0.2.1", "192.0.2.2", "192.0.2.3"},
		},
		{
			name:     "uppercase_origin_directive_folded",
			zone:     "$ORIGIN Sub.Example.COM.\nmail 300 IN A 192.0.2.4",
			zoneID:   "example.com.",
			wantName: "mail.sub.example.com.",
			wantType: "A",
			wantData: []string{"192.0.2.4"},
		},
		{
			name:     "apex_at_regression",
			zone:     "$ORIGIN example.com.\n@ 300 IN TXT \"hello\"",
			zoneID:   "example.com.",
			wantName: "example.com.",
			wantType: "TXT",
			wantData: []string{`"hello"`},
		},
		{
			name:     "lowercase_only_regression",
			zone:     "$ORIGIN example.com.\nwww 300 IN A 192.0.2.1",
			zoneID:   "example.com.",
			wantName: "www.example.com.",
			wantType: "A",
			wantData: []string{"192.0.2.1"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rrsets, skipped, err := parseBindZone([]byte(tc.zone), tc.zoneID)
			if err != nil {
				t.Fatalf("parseBindZone: %v", err)
			}
			if len(skipped) != 0 {
				t.Fatalf("no line should be skipped, got %+v", skipped)
			}
			if len(rrsets) != 1 {
				t.Fatalf("case-variant owners must collapse into exactly one RRSet, got %+v", rrsets)
			}
			rr := rrsets[0]
			if rr.Name != tc.wantName {
				t.Errorf("rrset name = %q, want %q", rr.Name, tc.wantName)
			}
			if rr.Type != tc.wantType {
				t.Errorf("rrset type = %q, want %q", rr.Type, tc.wantType)
			}
			if len(rr.Records) != len(tc.wantData) {
				t.Fatalf("rrset has %d records, want %d: %+v", len(rr.Records), len(tc.wantData), rr.Records)
			}
			for i, want := range tc.wantData {
				if rr.Records[i].Content != want {
					t.Errorf("record %d content = %q, want %q", i, rr.Records[i].Content, want)
				}
			}
		})
	}
}

// TestParseBindZone_RFC2317EscapedZoneID pins that importing into a zone whose
// PowerDNS ID is escaped (0=2F25.2.0.192.in-addr.arpa.) resolves relative and
// apex owners against the REAL zone name (0/25.2.0.192.in-addr.arpa.), never
// the escaped ID, and accepts the "/" owner labels.
func TestParseBindZone_RFC2317EscapedZoneID(t *testing.T) {
	t.Parallel()
	const zoneID = "0=2F25.2.0.192.in-addr.arpa."
	cases := []struct {
		name string
		data string
	}{
		{
			name: "default origin from zone id",
			data: "$TTL 3600\nwww 300 IN A 192.0.2.1\n@ 300 IN A 192.0.2.2",
		},
		{
			name: "explicit unescaped $ORIGIN",
			data: "$ORIGIN 0/25.2.0.192.in-addr.arpa.\n$TTL 3600\nwww 300 IN A 192.0.2.1\n@ 300 IN A 192.0.2.2",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rrsets, skipped, err := parseBindZone([]byte(tc.data), zoneID)
			if err != nil {
				t.Fatalf("parseBindZone: %v", err)
			}
			if len(skipped) != 0 {
				t.Fatalf("expected zero skipped lines, got %+v", skipped)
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
		})
	}
}

// TestParseBindZone_UnsupportedClassSkipped pins the fail-closed handling of
// non-IN BIND record classes (CH, HS): only IN is supported, so a CH or HS
// line must be reported as skipped with an actionable reason naming the
// unsupported class — never silently imported as IN. An IN line in the same
// file still parses.
func TestParseBindZone_UnsupportedClassSkipped(t *testing.T) {
	t.Parallel()
	input := strings.Join([]string{
		"$ORIGIN example.com.",
		"$TTL 3600",
		"@ CH SOA ns1.example.com. hostmaster.example.com. 1 3600 900 1209600 3600",
		"@ HS NS ns1.example.com.",
		"chttl CH 300 A 192.0.2.1",
		"hsttl 300 hs A 192.0.2.2",
		"www IN A 192.0.2.3",
	}, "\n")

	rrsets, skipped, err := parseBindZone([]byte(input), "example.com.")
	if err != nil {
		t.Fatalf("parseBindZone: %v", err)
	}
	if len(rrsets) != 1 || rrsets[0].Name != "www.example.com." || rrsets[0].Type != "A" {
		t.Fatalf("only the IN A record may be imported (CH/HS must not become IN), got %+v", rrsets)
	}
	if len(rrsets[0].Records) != 1 || rrsets[0].Records[0].Content != "192.0.2.3" {
		t.Fatalf("unexpected IN A record content: %+v", rrsets[0])
	}
	if len(skipped) != 4 {
		t.Fatalf("expected 4 skipped CH/HS lines, got %d: %+v", len(skipped), skipped)
	}
	for _, s := range skipped {
		upperReason := strings.ToUpper(s.Reason)
		namesClass := strings.Contains(upperReason, "CH") || strings.Contains(upperReason, "HS")
		if !namesClass || !strings.Contains(strings.ToLower(s.Reason), "class") {
			t.Errorf("skip reason %q for line %q must name the unsupported class (CH or HS)", s.Reason, s.Line)
		}
	}
}
