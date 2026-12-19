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
