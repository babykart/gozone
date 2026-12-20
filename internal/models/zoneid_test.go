package models

import (
	"strings"
	"testing"
)

func TestUnescapeZoneID(t *testing.T) {
	tests := []struct {
		name string
		id   string
		want string
	}{
		{"rfc2317 lowercase hex", "0=2f25.2.0.192.in-addr.arpa.", "0/25.2.0.192.in-addr.arpa."},
		{"rfc2317 uppercase hex", "0=2F25.2.0.192.in-addr.arpa.", "0/25.2.0.192.in-addr.arpa."},
		{"underscore zone lowercase hex", "=5fdmarc.x.", "_dmarc.x."},
		{"underscore zone uppercase hex", "=5Fdmarc.x.", "_dmarc.x."},
		{"escaped equals lowercase", "a=3db.", "a=b."},
		{"escaped equals uppercase", "a=3Db.", "a=b."},
		{"bare trailing equals", "=", "="},
		{"incomplete hex in name", "zone=a.", "zone=a."},
		{"non-hex escape", "=zz", "=zz"},
		{"non-hex escape in name", "foo=zz.bar.", "foo=zz.bar."},
		{"partially hex escape", "=2g", "=2g"},
		{"consecutive escapes", "=2f=2f", "//"},
		{"non-recursive decoded equals lowercase", "=3d=32", "=2"},
		{"non-recursive decoded equals uppercase", "=3D=32", "=2"},
		{"root lowercase", "=2e", "."},
		{"root uppercase", "=2E", "."},
		{"root lowercase with dot", "=2e.", "."},
		{"root uppercase with dot", "=2E.", "."},
		{"ordinary zone identity", "example.com.", "example.com."},
		{"ordinary zone without dot identity", "example.com", "example.com"},
		{"empty string", "", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := UnescapeZoneID(tt.id); got != tt.want {
				t.Errorf("UnescapeZoneID(%q) = %q, want %q", tt.id, got, tt.want)
			}
		})
	}
}

func TestPowerDNSZoneID(t *testing.T) {
	tests := []struct {
		name string
		id   string
		want string
	}{
		{"rfc2317 lowercase hex uppercased", "0=2f25.2.0.192.in-addr.arpa.", "0=2F25.2.0.192.in-addr.arpa."},
		{"rfc2317 uppercase hex idempotent", "0=2F25.2.0.192.in-addr.arpa.", "0=2F25.2.0.192.in-addr.arpa."},
		{"underscore zone lowercase hex uppercased", "=5fdmarc.x.", "=5Fdmarc.x."},
		{"underscore zone uppercase hex idempotent", "=5Fdmarc.x.", "=5Fdmarc.x."},
		{"root lowercase", "=2e", "=2E"},
		{"root lowercase with dot", "=2e.", "=2E"},
		{"root uppercase idempotent", "=2E", "=2E"},
		{"root uppercase with dot", "=2E.", "=2E"},
		{"mixed escapes", "0=2f=4a.", "0=2F=4A."},
		{"escaped equals uppercased not decoded", "a=3db.", "a=3Db."},
		{"non-recursive", "=3d=32", "=3D=32"},
		{"incomplete escape untouched", "zone=a.", "zone=a."},
		{"ordinary zone byte-identical", "example.com.", "example.com."},
		{"empty string", "", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := PowerDNSZoneID(tt.id)
			if got != tt.want {
				t.Errorf("PowerDNSZoneID(%q) = %q, want %q", tt.id, got, tt.want)
			}
			if strings.Contains(got, "/") {
				t.Errorf("PowerDNSZoneID(%q) = %q must never introduce a literal slash", tt.id, got)
			}
		})
	}
}

// TestIsValidZoneID pins the canonical home of the zone-ID rejection
// predicate in models (relocated from dnsops so every layer can share it).
// The predicate is deliberately narrow: non-empty and no empty labels after
// trimming a single trailing dot. It is NOT full RFC 1035 validation —
// whitespace and non-hex "=XX" sequences are intentionally accepted here
// (mirroring the historical dnsops.IsValidZoneID accept set), while
// traversal-looking dot segments ("..", "example.com/../evil") are refused.
func TestIsValidZoneID(t *testing.T) {
	cases := []struct {
		name  string
		zone  string
		valid bool
	}{
		{"empty", "", false},
		{"root dot only", ".", false},
		{"dot dot", "..", false},
		{"three dots", "...", false},
		{"empty inner label", "example..com.", false},
		{"empty leading label", ".example.com.", false},
		{"empty inner label no dot", "a..b", false},
		{"double trailing dot", "example.com..", false},
		{"path traversal suffix", "example.com/../evil", false},
		{"path traversal prefix", "../example.com.", false},
		{"empty labels after escape", "=ZZ...", false},
		{"canonical zone", "example.com.", true},
		{"zone without trailing dot", "example.com", true},
		{"mixed case", "Example.COM.", true},
		{"underscore zone", "_dmarc.example.com.", true},
		{"rfc2317 slash zone", "0/25.2.0.192.in-addr.arpa.", true},
		{"rfc2317 escaped slash uppercase hex", "0=2F25.2.0.192.in-addr.arpa.", true},
		{"rfc2317 escaped slash lowercase hex", "0=2f25.2.0.192.in-addr.arpa.", true},
		{"escaped underscore uppercase hex", "=5Fdmarc.example.", true},
		{"escaped underscore lowercase hex", "=5fdmarc.example.", true},
		{"root escaped", "=2E", true},
		{"localhost", "localhost.", true},
		// Deliberately narrow accept set (mirrors dnsops.IsValidZoneID; do not
		// tighten): whitespace is rejected by the MCP validZoneArg gate, not by
		// this label-emptiness predicate, and "=XX" hex syntax is not parsed.
		{"space in label accepted by narrow predicate", "example.com x", true},
		{"non-hex escape accepted by narrow predicate", "=ZZ.example.", true},
		{"literal percent accepted by narrow predicate", "foo%bar.example.", true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := IsValidZoneID(c.zone); got != c.valid {
				t.Errorf("IsValidZoneID(%q) = %v, want %v", c.zone, got, c.valid)
			}
		})
	}
}
