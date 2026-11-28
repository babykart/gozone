package handlers

import (
	"fmt"
	"strings"
	"testing"

	"github.com/babykart/gozone/internal/validators"
)

// FuzzParseBindLine fuzzes the single-line BIND record parser
// (parseBindLine) with a fixed origin ("example.com.") and defaultTTL (3600).
// Multi-line paren continuations are intentionally NOT part of the corpus:
// they are handled upstream by normalizeBindLines, not by this function.
//
// Invariants:
//   - no panic;
//   - on error the returned record is the zero value (every error path in
//     parseBindLine returns bindRecord{});
//   - on success the record name and type are nonempty;
//   - the TTL stays within [0, validators.MaxRecordTTL+1]: parseBindTTLValue
//     clamps to [0, MaxRecordTTL], an all-digits token the unit grammar
//     refuses becomes the over-bound sentinel MaxRecordTTL+1 (so record
//     validation can reject it with the RFC 2181 message), and the default
//     fills an unset TTL.
func FuzzParseBindLine(f *testing.F) {
	seeds := []string{
		"www IN A 192.0.2.1",
		"@ 3600 IN MX 10 mail.example.com.",
		"example.com. IN TXT \"v=spf1 -all\"",
		"txt \"quoted \\\"escaped\\\" string\"",
		"www CNAME target",                          // no class, no TTL
		"empty.example.com. IN TXT",                 // empty RDATA
		strings.Repeat("a", 64) + " IN A 192.0.2.1", // over-long label (accepted at parse level)
		"wïki.example.com. IN A 192.0.2.1",          // unicode
		"www\tIN\tA\t192.0.2.1",                     // tabs
		"www 99999999999999999999 IN A 192.0.2.1",   // over-bound all-digit TTL -> sentinel
		"www 1h30m IN A 192.0.2.1",                  // composed TTL is not a TTL: becomes the type token
		"@ IN SOA ns1 hostmaster 1 2 3 4 5",
		"www",                             // too few fields -> error
		"www IN",                          // missing record type -> error
		"txt \"a (b) c\"",                 // parens are data at this level
		"",                                // empty
		"IN A 192.0.2.1",                  // class token as owner
		"\"quoted owner\" IN A 192.0.2.1", // quoted owner token
	}
	for _, s := range seeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, line string) {
		rec, err := parseBindLine(line, "example.com.", 3600)
		if err != nil {
			if rec != (bindRecord{}) {
				t.Errorf("parseBindLine(%q) returned error %v and non-zero record %+v", line, err, rec)
			}
			return
		}
		if rec.name == "" {
			t.Errorf("parseBindLine(%q) succeeded with an empty record name", line)
		}
		if rec.rtype == "" {
			t.Errorf("parseBindLine(%q) succeeded with an empty record type", line)
		}
		if rec.ttl < 0 || rec.ttl > validators.MaxRecordTTL+1 {
			t.Errorf("parseBindLine(%q) ttl %d outside [0, MaxRecordTTL+1]", line, rec.ttl)
		}
	})
}

// FuzzParseBindTTLValue fuzzes the $TTL value parser (parseBindTTLValue):
// decimal digits with an optional single case-insensitive unit suffix
// (s/m/h/d/w), clamped to validators.MaxRecordTTL.
//
// Invariants:
//   - no panic;
//   - on error the returned TTL is 0 (every error path returns 0, invalid);
//   - on success 0 <= ttl <= validators.MaxRecordTTL.
func FuzzParseBindTTLValue(f *testing.F) {
	seeds := []string{
		"3600",
		"0",                        // bare 0 is a valid TTL (RFC 2181)
		"-1",                       // sign is not a digit -> error
		"999999999999999999999999", // far over int64-free accumulation -> over-bound error
		"1h",                       // unit suffix supported
		"abc",
		"",
		"1h30m",      // composed form out of scope -> error
		"10w",        // weeks
		"2147483647", // exactly MaxRecordTTL
		"2147483648", // MaxRecordTTL+1 -> error
		"5S",         // case-insensitive units
		"3D",
		"2W",
		"1M",
		"h",   // bare unit with no digits -> error
		"007", // leading zeros
		"60s",
	}
	for _, s := range seeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, value string) {
		ttl, err := parseBindTTLValue(value)
		if err != nil {
			if ttl != 0 {
				t.Errorf("parseBindTTLValue(%q) = %d with error %v; want 0 on error", value, ttl, err)
			}
			return
		}
		if ttl < 0 || ttl > validators.MaxRecordTTL {
			t.Errorf("parseBindTTLValue(%q) = %d, outside [0, %d]", value, ttl, validators.MaxRecordTTL)
		}
	})
}

// BenchmarkParseBindZone parses a realistic ~1000-record BIND zone (mixed
// A/MX/TXT/CNAME/SRV, comments, $TTL/$ORIGIN directives, a parenthesized SOA)
// built once outside the b.N loop.
func BenchmarkParseBindZone(b *testing.B) {
	var sb strings.Builder
	sb.WriteString("$ORIGIN example.com.\n")
	sb.WriteString("$TTL 3600\n")
	sb.WriteString("; benchmark zone: apex records\n")
	sb.WriteString("@ IN SOA ns1.example.com. hostmaster.example.com. ( 2024010100 3600 900 1209600 3600 )\n")
	sb.WriteString("@ IN NS ns1.example.com.\n")
	sb.WriteString("@ IN NS ns2.example.com.\n")
	for i := 0; i < 200; i++ {
		fmt.Fprintf(&sb, "host%d 300 IN A 192.0.2.%d\n", i, i%250+1)
		fmt.Fprintf(&sb, "host%d IN MX 10 mail%d.example.com. ; mx for host%d\n", i, i%10, i)
		fmt.Fprintf(&sb, "host%d IN TXT \"v=spf1 include:_spf%d.example.com. -all\"\n", i, i%5)
		fmt.Fprintf(&sb, "alias%d IN CNAME host%d.example.com.\n", i, i)
		fmt.Fprintf(&sb, "svc%d IN SRV 10 60 5060 sip%d.example.com.\n", i, i%8)
	}
	data := []byte(sb.String())
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, _, err := parseBindZone(data, "example.com."); err != nil {
			b.Fatalf("parseBindZone: %v", err)
		}
	}
}
