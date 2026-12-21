package models

import "strings"

// PowerDNS escapes every byte outside [A-Za-z0-9.-] in a zone ID as "=XX"
// with UPPERCASE hexadecimal digits (RFC 2317's "0/25.2.0.192.in-addr.arpa."
// becomes "0=2F25.2.0.192.in-addr.arpa.", "_dmarc.example." becomes
// "=5Fdmarc.example.", and "=" itself is escaped as "=3D"). The root zone
// "." is spelled "=2E" without a trailing dot. GoZone canonicalises zone IDs
// to lowercase for storage and comparison, while the PowerDNS HTTP API only
// accepts the uppercase wire spelling.

// UnescapeZoneID converts a PowerDNS-escaped zone ID back to its real DNS
// zone name (ID → name). Escapes are decoded in a single left-to-right pass:
// "=" followed by two hex digits yields the decoded byte, anything else is
// kept verbatim, and decoded bytes are never re-scanned ("=3d=32" → "=2").
// The root-zone spellings "=2e", "=2E", "=2e." and "=2E." all resolve to ".".
func UnescapeZoneID(id string) string {
	if strings.EqualFold(id, "=2e") || strings.EqualFold(id, "=2e.") {
		return "."
	}
	if !strings.Contains(id, "=") {
		return id
	}
	var b strings.Builder
	b.Grow(len(id))
	for i := 0; i < len(id); i++ {
		if id[i] == '=' && i+2 < len(id) {
			hi, okHi := unhexByte(id[i+1])
			lo, okLo := unhexByte(id[i+2])
			if okHi && okLo {
				b.WriteByte(hi<<4 | lo)
				i += 2
				continue
			}
		}
		b.WriteByte(id[i])
	}
	return b.String()
}

// PowerDNSZoneID converts a canonical (possibly lowercase) zone ID to the
// wire form PowerDNS expects in API paths (canonical → wire): the two hex
// digits of every "=XX" escape are uppercased without decoding them, so no
// literal "/" (or other escaped byte) is ever introduced. The root-zone
// spellings "=2e" and "=2e." become "=2E" (no trailing dot). Ordinary
// unescaped IDs are returned byte-identical, and already-uppercase IDs are
// unchanged.
func PowerDNSZoneID(id string) string {
	if strings.EqualFold(id, "=2e") || strings.EqualFold(id, "=2e.") {
		return "=2E"
	}
	if !strings.Contains(id, "=") {
		return id
	}
	var b strings.Builder
	b.Grow(len(id))
	for i := 0; i < len(id); i++ {
		if id[i] == '=' && i+2 < len(id) {
			if _, okHi := unhexByte(id[i+1]); okHi {
				if _, okLo := unhexByte(id[i+2]); okLo {
					b.WriteByte('=')
					b.WriteByte(upperHex(id[i+1]))
					b.WriteByte(upperHex(id[i+2]))
					i += 2
					continue
				}
			}
		}
		b.WriteByte(id[i])
	}
	return b.String()
}

// IsValidZoneID reports whether zone is a syntactically plausible zone
// identifier: not dot-only, and with no empty labels. url.PathEscape passes
// "." and ".." through verbatim (they are not path separators it escapes), so
// such an id reaches PowerDNS URLs as a traversal-looking dot segment — the
// Go client does not normalize it, but a reverse proxy in front of PowerDNS
// may resolve it to the parent path. The check is deliberately narrow, like
// the MCP-side sanity check: underscore zones (_dmarc.example.com.) and
// RFC 2317 reverse delegations with a slash (0/25.2.0.192.in-addr.arpa.) are
// legitimate PowerDNS zone ids, so this is a rejection predicate, not full
// RFC 1035 validation. It lives in models as transport-agnostic
// defence-in-depth shared by every layer.
func IsValidZoneID(zone string) bool {
	if zone == "" {
		return false
	}
	labels := strings.Split(strings.TrimSuffix(zone, "."), ".")
	for _, label := range labels {
		if label == "" {
			return false
		}
	}
	return true
}

func unhexByte(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	default:
		return 0, false
	}
}

func upperHex(c byte) byte {
	if c >= 'a' && c <= 'f' {
		return c - 'a' + 'A'
	}
	return c
}
