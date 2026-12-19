package models

import "testing"

func TestTypeHasPriority(t *testing.T) {
	for _, tc := range []struct {
		rtype string
		want  bool
	}{
		{"MX", true},
		{"SRV", true},
		{"A", false},
		{"TXT", false},
		{"", false},
	} {
		if got := TypeHasPriority(tc.rtype); got != tc.want {
			t.Errorf("TypeHasPriority(%q) = %t, want %t", tc.rtype, got, tc.want)
		}
	}
}

func TestTypeIsQuoted(t *testing.T) {
	for _, tc := range []struct {
		rtype string
		want  bool
	}{
		{"TXT", true},
		{"SPF", true},
		{"MX", false},
		{"A", false},
		{"", false},
	} {
		if got := TypeIsQuoted(tc.rtype); got != tc.want {
			t.Errorf("TypeIsQuoted(%q) = %t, want %t", tc.rtype, got, tc.want)
		}
	}
}

func TestSplitPriority(t *testing.T) {
	tests := []struct {
		name     string
		rtype    string
		content  string
		wantPrio int
		wantRest string
		wantOK   bool
	}{
		{"MX with priority", "MX", "10 mail.example.com.", 10, "mail.example.com.", true},
		{"MX with priority zero", "MX", "0 mail.example.com.", 0, "mail.example.com.", true},
		{"MX without priority", "MX", "mail.example.com.", 0, "mail.example.com.", false},
		{"A is not a priority type", "A", "192.0.2.1", 0, "192.0.2.1", false},
		{"SRV with priority", "SRV", "5 5060 srv.example.com.", 5, "5060 srv.example.com.", true},
		{"SRV with priority zero", "SRV", "0 5 5060 srv.example.com.", 0, "5 5060 srv.example.com.", true},
		{"SRV full wire form", "SRV", "10 60 5060 big.example.com.", 10, "60 5060 big.example.com.", true},
		{"empty content", "MX", "", 0, "", false},
		{"non-numeric prefix", "MX", "mail 10", 0, "mail 10", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			prio, rest, ok := SplitPriority(tt.rtype, tt.content)
			if ok != tt.wantOK {
				t.Errorf("ok = %t, want %t", ok, tt.wantOK)
			}
			if prio != tt.wantPrio {
				t.Errorf("priority = %d, want %d", prio, tt.wantPrio)
			}
			if rest != tt.wantRest {
				t.Errorf("rest = %q, want %q", rest, tt.wantRest)
			}
		})
	}
}

func TestJoinPriority(t *testing.T) {
	tests := []struct {
		name    string
		rtype   string
		prio    int
		content string
		want    string
	}{
		{"MX from form content", "MX", 10, "mail.example.com.", "10 mail.example.com."},
		{"MX priority zero", "MX", 0, "mail.example.com.", "0 mail.example.com."},
		{"MX strips embedded priority", "MX", 20, "10 mail.example.com.", "20 mail.example.com."},
		{"MX strips max priority (65535)", "MX", 20, "65535 mail.example.com.", "20 mail.example.com."},
		// A negative or out-of-range leading token is NOT a valid priority
		// and must not be stripped — it is preserved as content.
		{"MX keeps negative prefix", "MX", 20, "-5 mail.example.com.", "20 -5 mail.example.com."},
		{"MX keeps out-of-range prefix", "MX", 20, "99999 mail.example.com.", "20 99999 mail.example.com."},
		{"SRV from form content (3 fields)", "SRV", 10, "5 5060 srv.example.com.", "10 5 5060 srv.example.com."},
		{"SRV strips embedded priority (4 fields)", "SRV", 20, "10 5 5060 srv.example.com.", "20 5 5060 srv.example.com."},
		{"non-priority type unchanged", "A", 0, "192.0.2.1", "192.0.2.1"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := JoinPriority(tt.rtype, tt.prio, tt.content); got != tt.want {
				t.Errorf("JoinPriority(%q, %d, %q) = %q, want %q", tt.rtype, tt.prio, tt.content, got, tt.want)
			}
		})
	}
}

// TestPriorityRoundTrip checks that splitting then re-joining (and vice versa)
// is stable for both priority types, including a zero priority.
func TestPriorityRoundTrip(t *testing.T) {
	for _, wire := range []struct {
		rtype, content string
	}{
		{"MX", "10 mail.example.com."},
		{"MX", "0 mail.example.com."},
		{"SRV", "10 5 5060 srv.example.com."},
		{"SRV", "0 5 5060 srv.example.com."},
	} {
		prio, rest, ok := SplitPriority(wire.rtype, wire.content)
		if !ok {
			t.Fatalf("SplitPriority(%q, %q) reported no priority", wire.rtype, wire.content)
		}
		if got := JoinPriority(wire.rtype, prio, rest); got != wire.content {
			t.Errorf("round trip %q: got %q, want %q", wire.rtype, got, wire.content)
		}
	}
}

func TestQuoteContent(t *testing.T) {
	tests := []struct {
		name           string
		rtype, content string
		want           string
	}{
		{"TXT unquoted", "TXT", "v=spf1 mx ~all", `"v=spf1 mx ~all"`},
		{"TXT already double-quoted", "TXT", `"already"`, `"already"`},
		// A single quote has no DNS wire meaning — content starting with '
		// is treated as literal text and double-quote-wrapped, not passed through.
		{"TXT single-quoted wrapped", "TXT", `'already'`, `"'already'"`},
		{"TXT single-quoted with spaces wrapped", "TXT", `'hello world'`, `"'hello world'"`},
		{"TXT leading single quote only wrapped", "TXT", `'foo`, `"'foo"`},
		{"SPF unquoted", "SPF", "v=spf1 -all", `"v=spf1 -all"`},
		{"TXT empty content", "TXT", "", ""},
		{"non-quoted type unchanged", "A", "192.0.2.1", "192.0.2.1"},
		{"TXT escapes internal quotes", "TXT", `foo"bar`, `"foo\"bar"`},
		{"TXT escapes multiple internal quotes", "TXT", `a"b"c`, `"a\"b\"c"`},
		{"TXT escapes backslash", "TXT", `path\to`, `"path\\to"`},
		{"TXT escapes backslash and quote", "TXT", `a\"b`, `"a\\\"b"`},
		{"TXT escapes multiple backslashes", "TXT", `\\`, `"\\\\"`},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := QuoteContent(tt.rtype, tt.content); got != tt.want {
				t.Errorf("QuoteContent(%q, %q) = %q, want %q", tt.rtype, tt.content, got, tt.want)
			}
		})
	}
}

func TestUnquoteContent(t *testing.T) {
	tests := []struct {
		name           string
		rtype, content string
		want           string
	}{
		{"TXT quoted", "TXT", `"v=spf1 mx ~all"`, "v=spf1 mx ~all"},
		{"TXT unquoted unchanged", "TXT", "bare", "bare"},
		{"SPF quoted", "SPF", `"v=spf1 -all"`, "v=spf1 -all"},
		{"non-quoted type unchanged", "A", `"192.0.2.1"`, `"192.0.2.1"`},
		{"single quote char untouched", "TXT", `"`, `"`},
		{"TXT unescapes internal quotes", "TXT", `"foo\"bar"`, `foo"bar`},
		{"TXT unescapes multiple internal quotes", "TXT", `"a\"b\"c"`, `a"b"c`},
		{"TXT unescapes backslash", "TXT", `"path\\to"`, `path\to`},
		{"TXT unescapes backslash then quote", "TXT", `"a\\\"b"`, `a\"b`},
		{"TXT unescapes multiple backslashes", "TXT", `"\\\\"`, `\\`},
		{"TXT escaped backslash not treated as quote escape", "TXT", `"\\"`, `\`},
		// Multi-string values keep their wire form: the outer quotes are
		// string delimiters, not wrappers.
		{"TXT two strings kept wire", "TXT", `"part1" "part2"`, `"part1" "part2"`},
		{"SPF two strings kept wire", "SPF", `"v=DMARC1;" "p=none"`, `"v=DMARC1;" "p=none"`},
		{"TXT three strings kept wire", "TXT", `"a" "b" "c"`, `"a" "b" "c"`},
		{"TXT string then empty string kept wire", "TXT", `"a" ""`, `"a" ""`},
		{"TXT escaped inner quote is still single", "TXT", `"a\" b"`, `a" b`},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := UnquoteContent(tt.rtype, tt.content); got != tt.want {
				t.Errorf("UnquoteContent(%q, %q) = %q, want %q", tt.rtype, tt.content, got, tt.want)
			}
		})
	}
}

// TestQuoteRoundTrip checks quote then unquote returns the original content.
func TestQuoteRoundTrip(t *testing.T) {
	for _, rtype := range []string{"TXT", "SPF"} {
		for _, original := range []string{
			"v=spf1 include:_spf.example.com ~all",
			`foo"bar`,
			`a"b"c`,
			`"leading`,
			`path\to\file`,
			`backslash\and"quote`,
			`\\double`,
			`trailing\`,
			`'single quoted'`, // single quotes are literal, must round-trip
		} {
			if got := UnquoteContent(rtype, QuoteContent(rtype, original)); got != original {
				t.Errorf("round trip %q %q: got %q, want %q", rtype, original, got, original)
			}
		}
	}
}

// TestUnquoteContent_MultiStringWireRoundTrip pins the export/import contract
// for multi-string TXT/SPF values: the export must emit them in wire form
// (unchanged by UnquoteContent), and QuoteContent must pass a value that
// already starts with a quote through untouched — so the exported CSV cell
// re-imports as the exact same wire content instead of collapsing into one
// escaped string (which silently broke DKIM keys).
func TestUnquoteContent_MultiStringWireRoundTrip(t *testing.T) {
	wire := `"k=rsa; p=MIIBIjANBg" "qwHQaXCLB"`
	if got := UnquoteContent("TXT", wire); got != wire {
		t.Errorf("export of a multi-string TXT must keep the wire form, got %q", got)
	}
	if got := QuoteContent("TXT", wire); got != wire {
		t.Errorf("import of a wire-form TXT must pass through unchanged, got %q", got)
	}
}

func TestTypeIsFQDNTarget(t *testing.T) {
	for _, tc := range []struct {
		rtype string
		want  bool
	}{
		{"CNAME", true},
		{"DNAME", true},
		{"NS", true},
		{"PTR", true},
		{"ALIAS", true},
		{"AFSDB", true},
		{"NAPTR", true},
		{"MX", true},
		{"SRV", true},
		{"A", false},
		{"AAAA", false},
		{"TXT", false},
		{"SOA", false},
		{"RP", false},
		{"NSEC", false},
		{"", false},
	} {
		if got := TypeIsFQDNTarget(tc.rtype); got != tc.want {
			t.Errorf("TypeIsFQDNTarget(%q) = %t, want %t", tc.rtype, got, tc.want)
		}
	}
}

func TestTypeHasFQDNFields(t *testing.T) {
	for _, tc := range []struct {
		rtype string
		want  bool
	}{
		{"SOA", true},
		{"RP", true},
		{"MINFO", true},
		{"NSEC", true},
		{"CNAME", false},
		{"MX", false},
		{"A", false},
		{"TXT", false},
		{"", false},
	} {
		if got := TypeHasFQDNFields(tc.rtype); got != tc.want {
			t.Errorf("TypeHasFQDNFields(%q) = %t, want %t", tc.rtype, got, tc.want)
		}
	}
}

func TestFQDNFieldIndices(t *testing.T) {
	for _, tc := range []struct {
		rtype string
		want  []int
	}{
		{"SOA", []int{0, 1}},
		{"RP", []int{0, 1}},
		{"MINFO", []int{0, 1}},
		{"NSEC", []int{0}},
		{"CNAME", nil},
		{"A", nil},
	} {
		got := FQDNFieldIndices(tc.rtype)
		if len(got) != len(tc.want) {
			t.Errorf("FQDNFieldIndices(%q) = %v, want %v", tc.rtype, got, tc.want)
			continue
		}
		for i := range got {
			if got[i] != tc.want[i] {
				t.Errorf("FQDNFieldIndices(%q)[%d] = %d, want %d", tc.rtype, i, got[i], tc.want[i])
			}
		}
	}
}

func TestEnsureTrailingDot(t *testing.T) {
	for _, tc := range []struct {
		name  string
		input string
		want  string
	}{
		{"no dot", "mail.example.com", "mail.example.com."},
		{"already has dot", "mail.example.com.", "mail.example.com."},
		{"MX content", "10 mail.example.com", "10 mail.example.com."},
		{"MX content with dot", "10 mail.example.com.", "10 mail.example.com."},
		{"SRV content", "10 5 5060 sip.example.com", "10 5 5060 sip.example.com."},
		{"AFSDB content", "1 afsdb.example.com", "1 afsdb.example.com."},
		{"NAPTR content", `100 10 "" "" "" sip.example.com`, `100 10 "" "" "" sip.example.com.`},
		{"empty", "", ""},
	} {
		if got := EnsureTrailingDot(tc.input); got != tc.want {
			t.Errorf("EnsureTrailingDot(%q) = %q, want %q", tc.input, got, tc.want)
		}
	}
}

func TestEnsureTrailingDotFields(t *testing.T) {
	for _, tc := range []struct {
		name    string
		input   string
		indices []int
		want    string
	}{
		{"SOA both fields", "ns1.example.com hostmaster.example.com 1 10800 3600 604800 3600", []int{0, 1}, "ns1.example.com. hostmaster.example.com. 1 10800 3600 604800 3600"},
		{"SOA already dotted", "ns1.example.com. hostmaster.example.com. 1 10800 3600 604800 3600", []int{0, 1}, "ns1.example.com. hostmaster.example.com. 1 10800 3600 604800 3600"},
		{"SOA mixed", "ns1.example.com hostmaster.example.com. 1 10800 3600 604800 3600", []int{0, 1}, "ns1.example.com. hostmaster.example.com. 1 10800 3600 604800 3600"},
		{"RP both fields", "admin.example.com txt.example.com", []int{0, 1}, "admin.example.com. txt.example.com."},
		{"NSEC first only", "next.example.com A AAAA NS", []int{0}, "next.example.com. A AAAA NS"},
		{"MINFO both fields", "rmailbx.example.com emailbx.example.com", []int{0, 1}, "rmailbx.example.com. emailbx.example.com."},
		{"empty indices", "ns1.example.com hostmaster.example.com", []int{}, "ns1.example.com hostmaster.example.com"},
		{"empty content", "", []int{0, 1}, ""},
		{"index out of range", "only.one.field", []int{0, 1}, "only.one.field."},
	} {
		if got := EnsureTrailingDotFields(tc.input, tc.indices); got != tc.want {
			t.Errorf("EnsureTrailingDotFields(%q, %v) = %q, want %q", tc.input, tc.indices, got, tc.want)
		}
	}
}

// TestEmbeddedPriority pins the strip guard shared by JoinPriority and the
// dnsops priority-conflict check: a leading token is an embedded priority only
// when the type carries one (MX/SRV), the content already has the full wire
// field count (MX=2, SRV=4) and the token parses as a 16-bit unsigned int.
// Presence must not be inferred from a non-zero value — 0 is a valid priority.
func TestEmbeddedPriority(t *testing.T) {
	tests := []struct {
		name    string
		rtype   string
		content string
		want    int
		wantOK  bool
	}{
		{"SRV wire priority 10", "SRV", "10 5 5060 sip.example.com.", 10, true},
		{"SRV wire priority zero", "SRV", "0 5 5060 sip.example.com.", 0, true},
		// Form content ("weight port target", 3 fields) must NOT have its
		// numeric weight mistaken for a priority.
		{"SRV form content, numeric weight", "SRV", "5 5060 sip.example.com.", 0, false},
		// Beyond the wire field count the leading numeric token is still an
		// embedded priority: the guard keys on >= wireFields, not on the
		// content being a valid record (validity is the validator's job).
		{"SRV beyond wire field count", "SRV", "10 5 5060 t. extra", 10, true},
		{"SRV max uint16", "SRV", "65535 5 5060 t.", 65535, true},
		{"SRV over uint16", "SRV", "65536 5 5060 t.", 0, false},
		{"SRV negative", "SRV", "-1 5 5060 t.", 0, false},
		{"SRV non-numeric", "SRV", "abc 5 5060 t.", 0, false},
		{"MX wire priority", "MX", "10 mail.example.com.", 10, true},
		{"MX single field", "MX", "mail.example.com.", 0, false},
		{"A is not a priority type", "A", "1.2.3.4", 0, false},
		{"CNAME is not a priority type", "CNAME", "target.example.com.", 0, false},
		{"unknown type", "BOGUS", "10 5 5060 t.", 0, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := EmbeddedPriority(tt.rtype, tt.content)
			if ok != tt.wantOK {
				t.Fatalf("EmbeddedPriority(%q, %q) ok = %t, want %t", tt.rtype, tt.content, ok, tt.wantOK)
			}
			if got != tt.want {
				t.Errorf("EmbeddedPriority(%q, %q) = %d, want %d", tt.rtype, tt.content, got, tt.want)
			}
		})
	}
}

// TestQuoteContentFields pins the per-field wire quoting for CAA (value),
// HINFO (cpu/os), URI (target) and NAPTR (flags/service/regexp): a bare field
// is escaped and wrapped, an already-quoted field — possibly containing
// spaces — passes through untouched, and out-of-range indices are skipped.
func TestQuoteContentFields(t *testing.T) {
	cases := []struct {
		name    string
		content string
		indices []int
		want    string
	}{
		{"CAA bare value", "0 issue letsencrypt.org", []int{2}, `0 issue "letsencrypt.org"`},
		{"CAA quoted value with spaces", `0 issue "ca.example.net; account=123"`, []int{2}, `0 issue "ca.example.net; account=123"`},
		{"HINFO bare cpu os", "Intel Xeon", []int{0, 1}, `"Intel" "Xeon"`},
		{"HINFO already quoted", `"Intel Xeon" "Linux 6.1"`, []int{0, 1}, `"Intel Xeon" "Linux 6.1"`},
		{"URI bare target", "10 1 https://example.com/", []int{2}, `10 1 "https://example.com/"`},
		{"URI quoted target", `10 1 "https://example.com/path with space"`, []int{2}, `10 1 "https://example.com/path with space"`},
		{"NAPTR bare flags service regexp", "100 10 s SIP+D2U /^x$/y/ repl.example.com.", []int{2, 3, 4}, `100 10 "s" "SIP+D2U" "/^x$/y/" repl.example.com.`},
		{"NAPTR quoted regexp with spaces", `100 10 s SIP+D2U "/^x$ y/" repl.example.com.`, []int{2, 3, 4}, `100 10 "s" "SIP+D2U" "/^x$ y/" repl.example.com.`},
		{"NAPTR already quoted with empty regexp", `100 10 "su" "SIP+D2U" "" repl.example.com.`, []int{2, 3, 4}, `100 10 "su" "SIP+D2U" "" repl.example.com.`},
		{"NAPTR bare fields with empty quoted regexp", `100 10 s SIP+D2U "" .`, []int{2, 3, 4}, `100 10 "s" "SIP+D2U" "" .`},
		{"escapes inside bare field", `0 issue val"ue\1`, []int{2}, `0 issue "val\"ue\\1"`},
		{"out-of-range index skipped", "10 1", []int{2}, "10 1"},
		{"no indices", "anything", nil, "anything"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := QuoteContentFields(c.content, c.indices); got != c.want {
				t.Errorf("QuoteContentFields(%q, %v) = %q, want %q", c.content, c.indices, got, c.want)
			}
		})
	}
	if !TypeHasQuotedFields("CAA") || !TypeHasQuotedFields("HINFO") || !TypeHasQuotedFields("URI") || !TypeHasQuotedFields("NAPTR") {
		t.Error("CAA, HINFO, URI and NAPTR must declare quoted fields")
	}
	if got := QuotedFieldIndices("NAPTR"); len(got) != 3 || got[0] != 2 || got[1] != 3 || got[2] != 4 {
		t.Errorf("QuotedFieldIndices(NAPTR) = %v, want [2 3 4]", got)
	}
	if TypeHasQuotedFields("TXT") || TypeHasQuotedFields("A") {
		t.Error("TXT (whole-content quoting) and A must not declare per-field quoting")
	}
}

// TestTypeIsLUA mirrors TestTypeIsQuoted for the LUA codec gate.
func TestTypeIsLUA(t *testing.T) {
	for _, tc := range []struct {
		rtype string
		want  bool
	}{
		{"LUA", true},
		{"TXT", false},
		{"A", false},
		{"", false},
	} {
		if got := TypeIsLUA(tc.rtype); got != tc.want {
			t.Errorf("TypeIsLUA(%q) = %t, want %t", tc.rtype, got, tc.want)
		}
	}
}

// TestNormalizeLUAContent pins the wire canonicalisation of PowerDNS LUA
// records: "[scope] <QTYPE> <script-segment>{1,}". The optional scope keyword
// (ALL, SELF, ONE, POOL:<name>) is matched case-insensitively and canonicalised
// to uppercase, while a pool name after ':' is preserved verbatim. The QTYPE
// is uppercased. A single bare script segment is auto-quoted with the same
// escaping as quoteFieldIfNeeded; already-quoted segments — one or several —
// pass through untouched, because PowerDNS 5 concatenates adjacent quoted
// segments without whitespace and per-word quoting would corrupt the Lua
// source.
func TestNormalizeLUAContent(t *testing.T) {
	cases := []struct {
		name    string
		content string
		want    string
	}{
		{"single quoted segment unchanged", `A "pickclosest({'192.0.2.1','192.0.2.2'})"`, `A "pickclosest({'192.0.2.1','192.0.2.2'})"`},
		{"single bare segment auto-quoted", `A pickclosest({'192.0.2.1'})`, `A "pickclosest({'192.0.2.1'})"`},
		{"bare segment with spaces kept whole", `a ifportup(443, {'192.0.2.1'})`, `A "ifportup(443, {'192.0.2.1'})"`},
		{"scope keyword uppercased", `all a "script"`, `ALL A "script"`},
		{"pool name preserved verbatim", `pool:BluePool a "ret"`, `POOL:BluePool A "ret"`},
		{"multiple quoted segments unchanged", `A "part1" "part2"`, `A "part1" "part2"`},
		{"canonical form idempotent", `SELF TXT ";return qname:toString()"`, `SELF TXT ";return qname:toString()"`},
		{"bare segment after inner type", `TXT script(x)`, `TXT "script(x)"`},
		{"bare remainder escapes quotes", `a return "x"`, `A "return \"x\""`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := NormalizeLUAContent(c.content); got != c.want {
				t.Errorf("NormalizeLUAContent(%q) = %q, want %q", c.content, got, c.want)
			}
		})
	}
}

// TestRecordTypeRules_LUA pins the machine-readable LUA rule surface exposed
// through the MCP gozone://record-types resource: an agent must be able to
// tell from RecordTypeRules that LUA carries custom normalisation beyond the
// plain type flags (the exact scope/qtype/script grammar lives in the
// validators and docs/API.md).
func TestRecordTypeRules_LUA(t *testing.T) {
	rule, ok := RecordTypeRules()["LUA"]
	if !ok {
		t.Fatal(`RecordTypeRules() has no "LUA" entry`)
	}
	if !rule.Lua {
		t.Errorf("RecordTypeRule.Lua = false for LUA, want true (rule: %+v)", rule)
	}
}
