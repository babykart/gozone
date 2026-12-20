package validators

import (
	"strings"
	"testing"
)

func TestValidateDomainName(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		wantErr bool
		errMsg  string
	}{
		{"simple domain", "example.com", false, ""},
		{"subdomain", "www.example.com", false, ""},
		{"deep subdomain", "a.b.c.d.example.com", false, ""},
		{"with trailing dot", "example.com.", false, ""},
		{"single label", "example", false, ""},
		{"label with hyphen", "my-host.example.com", false, ""},
		{"single char label", "a.b.com", false, ""},
		{"63 char label", strings.Repeat("a", 63) + ".com", false, ""},
		{"empty string", "", true, "must not be empty"},
		{"only dot", ".", true, "must not be empty"},
		{"empty label", "example..com", true, "empty label"},
		{"label >63 chars", strings.Repeat("a", 64) + ".com", true, "exceeds 63"},
		{"domain >253 chars", strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." + strings.Repeat("c", 63) + "." + strings.Repeat("d", 63) + ".com", true, "exceeds 253"},
		{"label starts with digit", "123.example.com", false, ""},
		{"reverse dns class C", "192.in-addr.arpa", false, ""},
		{"reverse dns /24", "1.168.192.in-addr.arpa", false, ""},
		{"numeric only label", "1", false, ""},
		{"label starts with hyphen", "-host.example.com", true, "RFC 1035 format"},
		{"label ends with hyphen", "host-.example.com", true, "RFC 1035 format"},
		{"label with underscore", "my_host.example.com", true, "RFC 1035 format"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ValidateDomainName(tt.input)
			if (err != nil) != tt.wantErr {
				t.Fatalf("ValidateDomainName(%q) error = %v, wantErr = %v", tt.input, err, tt.wantErr)
			}
			if tt.wantErr && tt.errMsg != "" {
				if err == nil || !strings.Contains(err.Error(), tt.errMsg) {
					t.Errorf("expected error containing %q, got %q", tt.errMsg, err)
				}
			}
		})
	}
}

func TestValidateRecordType(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		wantErr bool
	}{
		{"A record", "A", false},
		{"AAAA record", "AAAA", false},
		{"CNAME record", "CNAME", false},
		{"DNAME record", "DNAME", false},
		{"MINFO record", "MINFO", false},
		{"MX record", "MX", false},
		{"TXT record", "TXT", false},
		{"SOA record", "SOA", false},
		{"lowercase a", "a", false},
		{"mixed case", "Cname", false},
		{"empty string", "", true},
		{"unsupported type", "FAKE", true},
		{"random string", "XYZ", true},
		{"numeric", "123", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ValidateRecordType(tt.input)
			if (err != nil) != tt.wantErr {
				t.Errorf("ValidateRecordType(%q) error = %v, wantErr = %v", tt.input, err, tt.wantErr)
			}
		})
	}
}

func TestValidateUsername(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		wantErr bool
	}{
		{"valid username", "john_doe", false},
		{"shortest valid", "abc", false},
		{"with hyphen", "john-doe", false},
		{"with underscore", "john_doe", false},
		{"with period", "john.doe", false},
		{"with period hyphen underscore", "john.doe-2_test", false},
		{"with digits", "user123", false},
		{"max length", strings.Repeat("a", 32), false},
		{"start with letter", "a123", false},
		{"empty string", "", true},
		{"too short 2 chars", "ab", true},
		{"too long 33 chars", strings.Repeat("a", 33), true},
		{"starts with digit", "123abc", true},
		{"starts with hyphen", "-john", true},
		{"starts with underscore", "_john", true},
		{"starts with period", ".john", true},
		{"contains space", "john doe", true},
		{"contains special char", "john@doe", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ValidateUsername(tt.input)
			if (err != nil) != tt.wantErr {
				t.Errorf("ValidateUsername(%q) error = %v, wantErr = %v", tt.input, err, tt.wantErr)
			}
		})
	}
}

func TestValidateEmail(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		wantErr bool
	}{
		{"simple email", "user@example.com", false},
		{"with subdomain", "user@mail.example.com", false},
		{"with plus", "user+tag@example.com", false},
		{"with dot", "first.last@example.com", false},
		{"empty string", "", true},
		{"no @", "userexample.com", true},
		{"no domain", "user@", true},
		{"no local part", "@example.com", true},
		{"multiple @", "user@domain@example.com", true},
		{"spaces", "user @example.com", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ValidateEmail(tt.input)
			if (err != nil) != tt.wantErr {
				t.Errorf("ValidateEmail(%q) error = %v, wantErr = %v", tt.input, err, tt.wantErr)
			}
		})
	}
}

func TestValidateIPAddress(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		wantErr bool
	}{
		{"valid IPv4", "192.168.1.1", false},
		{"valid IPv4 loopback", "127.0.0.1", false},
		{"valid IPv6", "2001:db8::1", false},
		{"valid IPv6 full", "2001:0db8:0000:0000:0000:0000:0000:0001", false},
		{"valid IPv6 loopback", "::1", false},
		{"empty string", "", true},
		{"invalid IPv4", "256.256.256.256", true},
		{"garbage", "not-an-ip", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ValidateIPAddress(tt.input)
			if (err != nil) != tt.wantErr {
				t.Errorf("ValidateIPAddress(%q) error = %v, wantErr = %v", tt.input, err, tt.wantErr)
			}
		})
	}
}

func TestValidateIPv4(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		wantErr bool
	}{
		{"valid", "192.168.1.1", false},
		{"loopback", "127.0.0.1", false},
		{"public", "8.8.8.8", false},
		{"empty", "", true},
		{"IPv6 fails", "2001:db8::1", true},
		// IPv4-mapped IPv6: net.ParseIP().To4() is non-nil for this form, so
		// the mapped literal used to pass here and travel all the way to
		// PowerDNS, which rejected the A record with a generic upstream
		// error. It must be refused at the validation boundary.
		{"IPv4-mapped IPv6 fails", "::ffff:192.0.2.1", true},
		{"out of range", "256.0.0.1", true},
		{"garbage", "not-an-ip", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ValidateIPv4(tt.input)
			if (err != nil) != tt.wantErr {
				t.Errorf("ValidateIPv4(%q) error = %v, wantErr = %v", tt.input, err, tt.wantErr)
			}
		})
	}
}

func TestValidateIPv6(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		wantErr bool
	}{
		{"loopback", "::1", false},
		{"short", "2001:db8::1", false},
		{"full", "2001:0db8:0000:0000:0000:0000:0000:0001", false},
		{"empty", "", true},
		{"IPv4 fails", "192.168.1.1", true},
		// The mirrored case: the IPv4-mapped form is also refused for AAAA
		// (To4() != nil) — pinned here so the two validators stay symmetric.
		{"IPv4-mapped IPv6 fails", "::ffff:192.0.2.1", true},
		{"garbage", "not-an-ip", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ValidateIPv6(tt.input)
			if (err != nil) != tt.wantErr {
				t.Errorf("ValidateIPv6(%q) error = %v, wantErr = %v", tt.input, err, tt.wantErr)
			}
		})
	}
}

func TestValidateRecordContent(t *testing.T) {
	tests := []struct {
		name       string
		recordType string
		content    string
		wantErr    bool
	}{
		{"A valid", "A", "192.168.1.1", false},
		{"A invalid", "A", "not-an-ip", true},
		{"A empty", "A", "", true},
		{"AAAA valid", "AAAA", "2001:db8::1", false},
		{"AAAA invalid", "AAAA", "not-an-ip", true},
		{"CNAME valid", "CNAME", "target.example.com", false},
		{"CNAME with dot", "CNAME", "target.example.com.", false},
		{"CNAME invalid", "CNAME", "invalid label with spaces", true},
		{"DNAME valid", "DNAME", "target.example.com", false},
		{"DNAME with dot", "DNAME", "target.example.com.", false},
		{"DNAME invalid", "DNAME", "invalid label with spaces", true},
		{"MINFO valid", "MINFO", "admin.example.com txt.example.com", false},
		{"MINFO too few fields", "MINFO", "admin.example.com", true},
		{"MINFO too many fields", "MINFO", "a.example.com b.example.com extra", true},
		{"ALIAS valid", "ALIAS", "target.example.com", false},
		{"NS valid", "NS", "ns1.example.com", false},
		{"PTR valid", "PTR", "host.example.com", false},
		{"MX valid", "MX", "mail.example.com", false},
		{"MX invalid", "MX", "", true},
		{"SOA valid", "SOA", "ns1.example.com admin.example.com 2024010100 3600 900 604800 86400", false},
		{"SOA invalid missing fields", "SOA", "ns1.example.com admin.example.com", true},
		{"SRV valid", "SRV", "0 5 5060 sip.example.com", false},
		{"SRV invalid missing target", "SRV", "0 5", true},
		{"TXT any content", "TXT", "arbitrary text here", false},
		{"SPF any content", "SPF", "v=spf1 include:_spf.example.com ~all", false},
		{"CAA valid issue", "CAA", "0 issue ca.example.com", false},
		{"CAA valid issuewild", "CAA", "0 issuewild ca.example.com", false},
		{"CAA valid iodef", "CAA", "0 iodef mailto:admin@example.com", false},
		{"CAA valid critical flag", "CAA", "128 issue ca.example.com", false},
		{"CAA valid issuemail tag", "CAA", "0 issuemail ca.example.com", false},
		{"CAA valid issuevmc tag", "CAA", "0 issuevmc ca.example.com", false},
		{"CAA valid quoted value with spaces", "CAA", `0 issue "ca.example.net; account=123"`, false},
		{"CAA invalid too few fields", "CAA", "0 issue", true},
		{"CAA invalid unquoted value with spaces", "CAA", "0 issue ca.example.com extra", true},
		{"CAA invalid incomplete quote", "CAA", `0 issue "ca.example.com`, true},
		{"CAA invalid empty quoted value", "CAA", `0 issue ""`, true},
		{"CAA invalid flag", "CAA", "1 issue ca.example.com", true},
		{"CAA invalid tag", "CAA", "0 invalid ca.example.com", true},
		// T1: the value must be EXACTLY ONE token. A value that merely
		// starts and ends with a quote but contains interior quote
		// boundaries ("a" "b", "a""b") is not a single character-string.
		{"CAA invalid two quoted strings", "CAA", `0 issue "a" "b"`, true},
		{"CAA invalid interior stray quote", "CAA", `0 issue "a""b"`, true},
		{"CAA invalid glued quote suffix", "CAA", `0 issue "ca"x`, true},
		{"CAA invalid bare escaped separator", "CAA", `0 issue ca\ example.net`, true},
		{"empty content", "A", "", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ValidateRecordContent(tt.recordType, tt.content)
			if (err != nil) != tt.wantErr {
				t.Errorf("ValidateRecordContent(%q, %q) error = %v, wantErr = %v",
					tt.recordType, tt.content, err, tt.wantErr)
			}
		})
	}
}

// TestValidateRecordContent_StructuredTypes covers the 17 record types that
// previously fell through to the default-accept case. Each type is
// exercised with at least one valid example and one structurally invalid one.
func TestValidateRecordContent_StructuredTypes(t *testing.T) {
	tests := []struct {
		name       string
		recordType string
		content    string
		wantErr    bool
	}{
		// AFSDB: <subtype> <hostname>
		{"AFSDB valid", "AFSDB", "1 afsdb.example.com.", false},
		{"AFSDB too few fields", "AFSDB", "afsdb.example.com.", true},
		{"AFSDB subtype not numeric", "AFSDB", "abc afsdb.example.com.", true},
		{"AFSDB bad hostname", "AFSDB", "1 invalid host.", true},

		// HINFO: <cpu> <os> — exactly 2 quote-aware tokens. Bare tokens,
		// quoted strings (with \" escapes) and tab separation are all legal;
		// 3+ tokens, 1 token, unterminated quotes, interior stray quotes and
		// empty quoted tokens are not.
		{"HINFO valid", "HINFO", `"x86" "linux"`, false},
		{"HINFO two bare tokens", "HINFO", "pc intel", false},
		{"HINFO two quoted strings", "HINFO", `"Macintosh Plus" "MacOS"`, false},
		{"HINFO tab separated", "HINFO", "pc\tlinux", false},
		{"HINFO unicode quoted", "HINFO", `"Máquina" "Linux"`, false},
		{"HINFO escaped quote in quoted token", "HINFO", `"\"x86\"" "linux"`, false},
		{"HINFO bare escaped separator stays literal", "HINFO", `pc\ intel`, false},
		{"HINFO glue after closing quote", "HINFO", `"cpu"x`, true},
		{"HINFO glue after closing quote two tokens", "HINFO", `"cpu"x "linux"`, true},
		{"HINFO too few fields", "HINFO", "cpu", true},
		{"HINFO three bare tokens", "HINFO", "a b c", true},
		{"HINFO single quoted token", "HINFO", `"only one"`, true},
		{"HINFO unterminated quote", "HINFO", `"unterminated linux`, true},
		{"HINFO quote glued to bare token", "HINFO", `a"b c`, true},
		{"HINFO empty quoted token", "HINFO", `"a" ""`, true},

		// NAPTR: <order> <pref> <flags> <service> <regexp> <replacement>
		{"NAPTR valid", "NAPTR", `100 50 "s" "z3950+tcp" "" _z3950._tcp.example.com.`, false},
		{"NAPTR too few fields", "NAPTR", `100 50 "s"`, true},
		{"NAPTR order not numeric", "NAPTR", `abc 50 "s" "svc" "" target.example.com.`, true},
		{"NAPTR bad replacement", "NAPTR", `100 50 "s" "svc" "" invalid host.`, true},

		// URI: <priority> <weight> <target>
		{"URI valid", "URI", `10 1 "https://example.com"`, false},
		{"URI too few fields", "URI", "10 1", true},
		{"URI priority not numeric", "URI", `xx 1 "https://example.com"`, true},

		// SSHFP: <algorithm> <fptype> <fingerprint(hex)>
		{"SSHFP valid", "SSHFP", "1 1 123456789abcdef0123456789abcdef0", false},
		{"SSHFP too few fields", "SSHFP", "1 1", true},
		{"SSHFP fingerprint not hex", "SSHFP", "1 1 nothex!", true},

		// TLSA: <usage> <selector> <matchingtype> <certificate(hex)>
		{"TLSA valid", "TLSA", "3 1 1 abcd1234ef", false},
		{"TLSA too few fields", "TLSA", "3 1", true},
		{"TLSA certificate not hex", "TLSA", "3 1 1 nothex!", true},

		// DS: <keytag> <algorithm> <digesttype> <digest(hex)>
		{"DS valid", "DS", "12345 8 2 abc123def456", false},
		{"DS too few fields", "DS", "12345 8", true},
		{"DS digest not hex", "DS", "12345 8 2 nothex!", true},
		{"DS algorithm too large", "DS", "12345 300 2 abc123", true},

		// DNSKEY: <flags> <protocol> <algorithm> <publickey(base64)>
		{"DNSKEY valid", "DNSKEY", "257 3 5 AwEAAcd3dummykey", false},
		{"DNSKEY too few fields", "DNSKEY", "257 3 5", true},
		{"DNSKEY publickey not base64", "DNSKEY", "257 3 5 not!base64!!", true},

		// KEY: same structure as DNSKEY
		{"KEY valid", "KEY", "256 3 5 AwEAAkey", false},
		{"KEY too few fields", "KEY", "256 3 5", true},

		// CERT: <type> <keytag> <algorithm> <certificate(base64)>
		{"CERT valid mnemonic", "CERT", "PGP 0 0 dGhpcw==", false},
		{"CERT valid numeric", "CERT", "1 0 0 dGhpcw==", false},
		{"CERT too few fields", "CERT", "PGP 0 0", true},
		{"CERT certificate not base64", "CERT", "PGP 0 0 not!b64!!", true},

		// OPENPGPKEY: single base64 blob
		{"OPENPGPKEY valid", "OPENPGPKEY", "dGhpcyBpcyBhIGtleQ==", false},
		{"OPENPGPKEY not base64", "OPENPGPKEY", "not!a!key!!", true},

		// NSEC: <next> <type> [<type>...]
		{"NSEC valid", "NSEC", "host.example.com. A RRSIG", false},
		{"NSEC too few fields", "NSEC", "host.example.com.", true},
		{"NSEC bad next domain", "NSEC", "bad!label. A", true},

		// NSEC3: <hashalgo> <flags> <iterations> <salt> <hash> [type...]
		{"NSEC3 valid", "NSEC3", "1 0 10 - ABCDEF A RRSIG", false},
		{"NSEC3 too few fields", "NSEC3", "1 0 10 -", true},
		{"NSEC3 salt not hex", "NSEC3", "1 0 10 nothex! ABCDEF A", true},

		// NSEC3PARAM: <hashalgo> <flags> <iterations> <salt>
		{"NSEC3PARAM valid", "NSEC3PARAM", "1 0 10 -", false},
		{"NSEC3PARAM valid hex salt", "NSEC3PARAM", "1 0 10 a1b2c3", false},
		{"NSEC3PARAM too few fields", "NSEC3PARAM", "1 0 10", true},
		{"NSEC3PARAM salt not hex", "NSEC3PARAM", "1 0 10 nothex!", true},

		// RRSIG: 9 fields
		{"RRSIG valid", "RRSIG", "A 8 2 3600 20251231235959 20250101000000 12345 example.com. c2lnbmF0dXJl==", false},
		{"RRSIG too few fields", "RRSIG", "A 8 2 3600", true},
		{"RRSIG bad typecovered", "RRSIG", "NOTATYPE 8 2 3600 20251231235959 20250101000000 12345 example.com. c2ln==", true},
		{"RRSIG bad expiration time", "RRSIG", "A 8 2 3600 badtime12chars 20250101000000 12345 example.com. c2ln==", true},
		{"RRSIG bad signer", "RRSIG", "A 8 2 3600 20251231235959 20250101000000 12345 bad signer. c2ln==", true},

		// LOC: minimal sanity check
		{"LOC valid", "LOC", "37 23 30.900 N 121 59 19.000 W 7m", false},
		{"LOC no digits", "LOC", "north east", true},
		{"LOC no cardinal", "LOC", "42 100", true},

		// RP: <rmailbx> <emailbx>
		{"RP valid", "RP", "admin.example.com txt.example.com", false},
		{"RP too few fields", "RP", "admin.example.com", true},
		{"RP bad mailbox", "RP", "bad mbox. txt.example.com", true},

		// default now rejects unknown types
		{"unknown type rejected", "NOTAREALTYPE", "anything", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ValidateRecordContent(tt.recordType, tt.content)
			if (err != nil) != tt.wantErr {
				t.Errorf("ValidateRecordContent(%q, %q) error = %v, wantErr = %v",
					tt.recordType, tt.content, err, tt.wantErr)
			}
		})
	}
}

// TestValidateRecordContent_SRVNumericFields verifies that SRV weight and port
// are validated as 16-bit unsigned integers (0-65535), and that both the
// 3-field (weight port target) and 4-field (priority weight port target)
// forms are accepted.
func TestValidateRecordContent_SRVNumericFields(t *testing.T) {
	tests := []struct {
		name    string
		content string
		wantErr bool
	}{
		{"valid 3-field", "5 5060 sip.example.com.", false},
		{"valid 4-field with priority", "10 5 5060 sip.example.com.", false},
		{"weight at max", "65535 5060 sip.example.com.", false},
		{"port at max", "5 65535 sip.example.com.", false},
		{"weight too large", "65536 5060 sip.example.com.", true},
		{"port too large", "5 65536 sip.example.com.", true},
		{"weight negative", "-1 5060 sip.example.com.", true},
		{"port not numeric", "5 abc sip.example.com.", true},
		{"weight not numeric", "abc 5060 sip.example.com.", true},
		{"too few fields", "5 5060", true},
		{"too many fields", "1 2 3 4 target.example.com.", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ValidateRecordContent("SRV", tt.content)
			if (err != nil) != tt.wantErr {
				t.Errorf("ValidateRecordContent(SRV, %q) error = %v, wantErr = %v", tt.content, err, tt.wantErr)
			}
		})
	}
}

// TestValidateRecordContent_SRVPriorityField verifies that in the 4-field SRV
// form ("<priority> <weight> <port> <target>") the leading priority is
// validated as a 16-bit unsigned integer (0-65535), while the 3-field form
// ("<weight> <port> <target>", priority carried separately) is unchanged.
func TestValidateRecordContent_SRVPriorityField(t *testing.T) {
	tests := []struct {
		name    string
		content string
		wantErr bool
		errMsg  string
	}{
		{"4-field priority zero", "0 20 5060 sip.example.com.", false, ""},
		{"4-field priority max", "65535 20 5060 sip.example.com.", false, ""},
		{"4-field priority non-numeric", "abc 20 5060 sip.example.com.", true, `SRV priority "abc" is not a valid 16-bit unsigned integer`},
		{"4-field priority negative", "-5 20 5060 sip.example.com.", true, `SRV priority "-5" is not a valid 16-bit unsigned integer`},
		{"4-field priority just over max", "65536 20 5060 sip.example.com.", true, `SRV priority "65536" is not a valid 16-bit unsigned integer`},
		{"4-field priority too large", "70000 20 5060 sip.example.com.", true, `SRV priority "70000" is not a valid 16-bit unsigned integer`},
		{"4-field root target", "10 20 5060 .", false, ""},
		{"3-field form unchanged", "20 5060 sip.example.com.", false, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ValidateRecordContent("SRV", tt.content)
			if (err != nil) != tt.wantErr {
				t.Errorf("ValidateRecordContent(SRV, %q) error = %v, wantErr = %v", tt.content, err, tt.wantErr)
			}
			if tt.errMsg != "" && (err == nil || err.Error() != tt.errMsg) {
				t.Errorf("ValidateRecordContent(SRV, %q) error = %v, want %q", tt.content, err, tt.errMsg)
			}
		})
	}
}

// TestValidateRecordContent_URITarget pins the RFC 7553 grammar
// "<priority> <weight> <target>" as exactly 3 quote-aware tokens: a quoted
// target may contain spaces, while extra unquoted tokens, unclosed quotes and
// empty targets are rejected instead of being re-tokenized by the codec.
func TestValidateRecordContent_URITarget(t *testing.T) {
	tests := []struct {
		name    string
		content string
		wantErr bool
		errMsg  string
	}{
		{"plain target", "10 1 http://a", false, ""},
		{"quoted target with space", `10 1 "http://a b"`, false, ""},
		{"realistic quoted URL with spaces", `0 0 "https://www.example.com/path with spaces"`, false, ""},
		{"extra unquoted target token", "10 1 http://a b", true, "URI content must have exactly 3 fields: priority weight target"},
		{"extra token after quoted target", `10 1 "http://a" b`, true, "URI content must have exactly 3 fields: priority weight target"},
		{"unclosed quote", `10 1 "http://a`, true, "URI content: unterminated quoted string"},
		{"too few tokens", "10 1", true, "URI content must have exactly 3 fields: priority weight target"},
		{"non-numeric priority", "x 1 http://a", true, `URI priority "x" is not a valid 16-bit unsigned integer`},
		{"non-numeric weight", "10 x http://a", true, `URI weight "x" is not a valid 16-bit unsigned integer`},
		{"empty quoted target", `10 1 ""`, true, "URI content: quoted string must not be empty"},
		{"whitespace-only quoted target", `10 1 " "`, true, "URI target must not be empty"},
		{"quoted priority", `"10" 1 http://a`, true, "URI priority must not be quoted"},
		{"quoted weight", `10 "1" http://a`, true, "URI weight must not be quoted"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ValidateRecordContent("URI", tt.content)
			if (err != nil) != tt.wantErr {
				t.Errorf("ValidateRecordContent(URI, %q) error = %v, wantErr = %v", tt.content, err, tt.wantErr)
			}
			if tt.errMsg != "" && (err == nil || err.Error() != tt.errMsg) {
				t.Errorf("ValidateRecordContent(URI, %q) error = %v, want %q", tt.content, err, tt.errMsg)
			}
		})
	}
}

// TestValidateRecordContent_NAPTRQuotedFields pins the RFC 3403 grammar
// "<order> <pref> <flags> <service> <regexp> <replacement>" as exactly 6
// quote-aware tokens. Flags, service and regexp are character-strings: both
// bare and quoted forms (including empty "" strings and quoted regexps with
// spaces) are accepted, while wrong token counts, malformed quoting and
// non-numeric order/preference are rejected.
func TestValidateRecordContent_NAPTRQuotedFields(t *testing.T) {
	tests := []struct {
		name    string
		content string
		wantErr bool
		errMsg  string
	}{
		{"quoted regexp", `100 10 s SIP+D2U "/^x$/y/" repl.example.com.`, false, ""},
		{"quoted regexp containing space", `100 10 s SIP+D2U "/^x$ y/" repl.example.com.`, false, ""},
		{"quoted flags and service with empty regexp", `100 10 "su" "SIP+D2U" "" repl.example.com.`, false, ""},
		{"unquoted flags service regexp", "100 10 s SIP+D2U /^x$/y/ repl.example.com.", false, ""},
		{"root replacement", `100 10 s SIP+D2U "" .`, false, ""},
		{"all character-strings quoted", `100 10 "s" "SIP+D2U" "/^x$/y/" repl.example.com.`, false, ""},
		{"empty flags service and regexp", `200 60 "" "" "" .`, false, ""},
		{"five tokens", "100 10 s SIP+D2U repl.example.com.", true, "NAPTR content must have exactly 6 fields: order preference flags service regexp replacement"},
		{"seven tokens", "100 10 s SIP+D2U /^x$/y/ extra repl.example.com.", true, "NAPTR content must have exactly 6 fields: order preference flags service regexp replacement"},
		{"unquoted regexp with space", "100 10 s SIP+D2U /^x$ y/ repl.example.com.", true, "NAPTR content must have exactly 6 fields: order preference flags service regexp replacement"},
		{"non-numeric order", "abc 10 s SIP+D2U /^x$/y/ repl.example.com.", true, `NAPTR order "abc" is not a valid 16-bit unsigned integer`},
		{"non-numeric preference", "100 abc s SIP+D2U /^x$/y/ repl.example.com.", true, `NAPTR preference "abc" is not a valid 16-bit unsigned integer`},
		{"unclosed regexp quote", `100 10 s SIP+D2U "/^x$/y/ repl.example.com.`, true, "NAPTR content: unterminated quoted string"},
		{"quoted replacement", `100 10 "s" "SIP+D2U" "" "repl.example.com."`, true, "NAPTR replacement must not be quoted"},
		{"quoted order", `"100" 10 s SIP+D2U "" repl.example.com.`, true, "NAPTR order must not be quoted"},
		{"quoted preference", `100 "10" s SIP+D2U "" repl.example.com.`, true, "NAPTR preference must not be quoted"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ValidateRecordContent("NAPTR", tt.content)
			if (err != nil) != tt.wantErr {
				t.Errorf("ValidateRecordContent(NAPTR, %q) error = %v, wantErr = %v", tt.content, err, tt.wantErr)
			}
			if tt.errMsg != "" && (err == nil || err.Error() != tt.errMsg) {
				t.Errorf("ValidateRecordContent(NAPTR, %q) error = %v, want %q", tt.content, err, tt.errMsg)
			}
		})
	}
}

// TestValidateRecordPriority verifies the MX/SRV priority range check.
// Priority lives in RecordInfo.Priority, separate from the content string, so
// it is validated by ValidateRecordPriority rather than ValidateRecordContent.
func TestValidateRecordPriority(t *testing.T) {
	tests := []struct {
		name       string
		recordType string
		priority   int
		wantErr    bool
	}{
		{"MX valid zero", "MX", 0, false},
		{"MX valid", "MX", 10, false},
		{"MX valid max", "MX", 65535, false},
		{"MX too large", "MX", 65536, true},
		{"MX negative", "MX", -1, true},
		{"SRV valid", "SRV", 10, false},
		{"SRV valid max", "SRV", 65535, false},
		{"SRV too large", "SRV", 70000, true},
		{"A ignores priority (non-applicable)", "A", 999, false},
		{"A zero", "A", 0, false},
		{"TXT ignores priority", "TXT", 50, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ValidateRecordPriority(tt.recordType, tt.priority)
			if (err != nil) != tt.wantErr {
				t.Errorf("ValidateRecordPriority(%q, %d) error = %v, wantErr = %v",
					tt.recordType, tt.priority, err, tt.wantErr)
			}
		})
	}
}

func TestValidateRecordType_AllWhitelisted(t *testing.T) {
	for _, rt := range []string{
		"A", "AAAA", "AFSDB", "ALIAS", "CAA", "CERT", "CNAME",
		"DNAME", "DNSKEY", "DS", "HINFO", "KEY", "LOC", "LUA", "MINFO",
		"MX", "NAPTR", "NS", "NSEC", "NSEC3", "NSEC3PARAM",
		"OPENPGPKEY", "PTR", "RP", "RRSIG", "SOA", "SPF", "SRV",
		"SSHFP", "TLSA", "TXT", "URI",
	} {
		t.Run(rt, func(t *testing.T) {
			if err := ValidateRecordType(rt); err != nil {
				t.Errorf("ValidateRecordType(%q) unexpected error: %v", rt, err)
			}
		})
	}
}

func TestValidateDNSName(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		wantErr bool
	}{
		{"simple domain", "example.com", false},
		{"subdomain", "www.example.com", false},
		{"with trailing dot", "example.com.", false},
		{"underscore label", "my_host.example.com", false},
		{"dkim selector", "selector._domainkey.example.com", false},
		{"dnslink", "_dnslink.example.com", false},
		{"wildcard", "*.example.com", false},
		{"single wildcard label", "*", false},
		{"wildcard with trailing dot", "*.example.com.", false},
		{"wildcard not leftmost (double)", "*.*.example.com", true},
		{"wildcard not leftmost (middle)", "foo.*.example.com", true},
		{"wildcard not leftmost (trailing)", "example.com.*", true},
		{"empty string", "", true},
		{"empty label", "example..com", true},
		{"label >63 chars", strings.Repeat("a", 64) + ".com", true},
		{"domain >253 chars", strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." + strings.Repeat("c", 63) + "." + strings.Repeat("d", 63) + ".com", true},
		{"label starts with hyphen", "-host.example.com", true},
		{"label ends with hyphen", "host-.example.com", true},
		{"space in label", "invalid label.example.com", true},
		{"rfc2317 slash label rejected", "0/25.2.0.192.in-addr.arpa.", true},
		{"escaped rfc2317 equals rejected", "0=2F25.2.0.192.in-addr.arpa.", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ValidateDNSName(tt.input)
			if (err != nil) != tt.wantErr {
				t.Errorf("ValidateDNSName(%q) error = %v, wantErr = %v", tt.input, err, tt.wantErr)
			}
		})
	}
}

func TestValidateRecordName(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		wantErr bool
	}{
		{"apex", "@", false},
		{"relative", "www", false},
		{"relative underscore", "selector._domainkey", false},
		{"fqdn", "www.example.com.", false},
		{"wildcard", "*", false},
		{"dkim", "selector._domainkey.example.com", false},
		{"underscore fqdn", "_dmarc.example.com.", false},
		{"rfc2317 zone apex owner", "0/25.2.0.192.in-addr.arpa.", false},
		{"rfc2317 relative owner", "www.0/25.2.0.192.in-addr.arpa.", false},
		{"rfc2317 reverse owner", "1.0/25.2.0.192.in-addr.arpa.", false},
		{"wildcard on rfc2317 zone", "*.0/25.2.0.192.in-addr.arpa.", false},
		{"wildcard not leftmost", "foo.*.example.com.", true},
		{"wildcard embedded in label", "foo*bar.example.com.", true},
		{"slash label exceeds 63 chars", strings.Repeat("a", 62) + "/b.example.com.", true},
		{"empty", "", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ValidateRecordName(tt.input)
			if (err != nil) != tt.wantErr {
				t.Errorf("ValidateRecordName(%q) error = %v, wantErr = %v", tt.input, err, tt.wantErr)
			}
		})
	}
}

func TestValidateZoneKind(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		wantErr bool
	}{
		{"Native", "Native", false},
		{"Master", "Master", false},
		{"Slave", "Slave", false},
		{"Producer", "Producer", false},
		{"Consumer", "Consumer", false},
		{"empty", "", true},
		{"invalid", "Forwarded", true},
		{"lowercase", "native", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ValidateZoneKind(tt.input)
			if (err != nil) != tt.wantErr {
				t.Errorf("ValidateZoneKind(%q) error = %v, wantErr = %v", tt.input, err, tt.wantErr)
			}
		})
	}
}

func TestValidateRole(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		wantErr bool
	}{
		{"admin", "admin", false},
		{"user", "user", false},
		{"operator", "operator", false},
		{"empty", "", true},
		{"invalid", "superadmin", true},
		{"uppercase", "Admin", true},
		{"operator-uppercase", "Operator", true},
		{"whitespace", " user ", true},
		{"sql-ish", "user;--", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ValidateRole(tt.input)
			if (err != nil) != tt.wantErr {
				t.Errorf("ValidateRole(%q) error = %v, wantErr = %v", tt.input, err, tt.wantErr)
			}
		})
	}
}

func TestValidateRecordContent_SOANumericFields(t *testing.T) {
	base := "ns1.example.com admin.example.com"
	tests := []struct {
		name    string
		content string
		wantErr bool
	}{
		{"valid", base + " 2024010100 3600 900 604800 86400", false},
		{"zero serial", base + " 0 3600 900 604800 86400", true},
		{"negative serial", base + " -1 3600 900 604800 86400", true},
		{"non-numeric refresh", base + " 2024010100 abc 900 604800 86400", true},
		{"too large serial", base + " 4294967296 3600 900 604800 86400", true},
		{"max serial", base + " 4294967295 3600 900 604800 86400", false},
		// m50: the >0 check is applied to all timers, not just the serial.
		{"zero refresh", base + " 2024010100 0 900 604800 86400", true},
		{"zero retry", base + " 2024010100 3600 0 604800 86400", true},
		{"zero expire", base + " 2024010100 3600 900 0 86400", true},
		{"zero minimum", base + " 2024010100 3600 900 604800 0", true},
		// B-6: extra trailing fields are rejected locally rather than deferred
		// to a less-readable PowerDNS error.
		{"too many fields", base + " 2024010100 3600 900 604800 86400 extra", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ValidateRecordContent("SOA", tt.content)
			if (err != nil) != tt.wantErr {
				t.Errorf("ValidateRecordContent(SOA, %q) error = %v, wantErr = %v", tt.content, err, tt.wantErr)
			}
		})
	}
}

func TestValidateRecordContent_UnderscoreTargets(t *testing.T) {
	for _, rt := range []string{"CNAME", "ALIAS", "NS", "PTR", "MX", "SRV"} {
		t.Run(rt, func(t *testing.T) {
			var content string
			switch rt {
			case "SRV":
				content = "0 5 5060 _sip._tcp.example.com"
			case "MX":
				content = "_mail.example.com"
			default:
				content = "_dnslink.example.com"
			}
			if err := ValidateRecordContent(rt, content); err != nil {
				t.Errorf("ValidateRecordContent(%q, %q) should allow underscores in target: %v", rt, content, err)
			}
		})
	}
}

func TestValidateMetadataKind(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		wantErr bool
	}{
		{"SOA-EDIT", "SOA-EDIT", false},
		{"ALLOW-AXFR-FROM", "ALLOW-AXFR-FROM", false},
		{"NSEC3PARAM", "NSEC3PARAM", false},
		{"empty", "", true},
		{"lowercase not accepted", "soa-edit", true},
		{"unsupported", "EVIL-KIND", true},
		{"random", "FOO", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ValidateMetadataKind(tt.input)
			if (err != nil) != tt.wantErr {
				t.Errorf("ValidateMetadataKind(%q) error = %v, wantErr = %v", tt.input, err, tt.wantErr)
			}
		})
	}
}

func TestValidateDNSSECAlgorithm(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		wantErr bool
	}{
		{"ecdsa256", "ecdsa256", false},
		{"rsasha512", "rsasha512", false},
		{"ed25519", "ed25519", false},
		{"uppercase accepted", "ECDSA256", false},
		{"empty", "", true},
		{"unsupported", "rsa1024", true},
		{"random", "not-an-algo", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ValidateDNSSECAlgorithm(tt.input)
			if (err != nil) != tt.wantErr {
				t.Errorf("ValidateDNSSECAlgorithm(%q) error = %v, wantErr = %v", tt.input, err, tt.wantErr)
			}
		})
	}
}

func TestValidateTSIGAlgorithm(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		wantErr bool
	}{
		{"hmac-sha256", "hmac-sha256", false},
		{"hmac-md5", "hmac-md5", false},
		{"hmac-sha512", "hmac-sha512", false},
		{"uppercase accepted", "HMAC-SHA512", false},
		{"empty", "", true},
		{"unsupported", "hmac-sha9999", true},
		{"random", "plaintext", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ValidateTSIGAlgorithm(tt.input)
			if (err != nil) != tt.wantErr {
				t.Errorf("ValidateTSIGAlgorithm(%q) error = %v, wantErr = %v", tt.input, err, tt.wantErr)
			}
		})
	}
}

func TestValidatePassword(t *testing.T) {
	strict := PasswordPolicy{
		MinLength:        8,
		RequireUppercase: true,
		RequireLowercase: true,
		RequireDigit:     true,
		RequireSpecial:   true,
	}
	tests := []struct {
		name     string
		password string
		policy   PasswordPolicy
		wantErr  bool
	}{
		// Strict policy (the DefaultConfig values).
		{"strict valid", "Abcdef1!", strict, false},
		{"strict too short", "Ab1!", strict, true},
		{"strict no upper", "abcdef1!", strict, true},
		{"strict no lower", "ABCDEF1!", strict, true},
		{"strict no digit", "Abcdefg!", strict, true},
		{"strict no special", "Abcdefg1", strict, true},
		{"strict empty", "", strict, true},
		{"special can be space", "Abcdef1 ", strict, false},

		// Length is measured in runes (multi-byte safe).
		{"unicode length", "Äbcdef1!", strict, false}, // Ä + 7 = 8 runes

		// A fully zero policy accepts any non-empty password.
		{"zero policy short", "a", PasswordPolicy{}, false},
		{"zero policy empty", "", PasswordPolicy{}, true},

		// Selective policy: only min length.
		{"min length only ok", "abcdefgh", PasswordPolicy{MinLength: 8}, false},
		{"min length only fail", "abc", PasswordPolicy{MinLength: 8}, true},

		// MinLength 0 disables the length check even with class requires on.
		{"no min with classes", "aA1!", PasswordPolicy{RequireUppercase: true, RequireLowercase: true, RequireDigit: true, RequireSpecial: true}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ValidatePassword(tt.password, tt.policy)
			if (err != nil) != tt.wantErr {
				t.Errorf("ValidatePassword(%q) error = %v, wantErr = %v", tt.password, err, tt.wantErr)
			}
		})
	}
}

// TestValidatePassword_MaxLengthBytes covers the byte-based maximum length.
// The unit is bytes, not runes (unlike MinLength), because bcrypt — the
// hashing backend — rejects passwords beyond 72 bytes; a multi-byte
// passphrase can be under the cap in characters while over it in bytes.
func TestValidatePassword_MaxLengthBytes(t *testing.T) {
	p := PasswordPolicy{MaxLength: 72}

	if err := ValidatePassword(strings.Repeat("a", 72), p); err != nil {
		t.Errorf("72 ASCII bytes must pass a MaxLength of 72, got %v", err)
	}
	err := ValidatePassword(strings.Repeat("a", 73), p)
	if err == nil || !strings.Contains(err.Error(), "at most 72 bytes") {
		t.Errorf("73 ASCII bytes must be rejected with a byte-based message, got %v", err)
	}

	// 40 two-byte runes = 80 bytes: under the cap in characters, over it in
	// bytes. The byte count is what bcrypt enforces, so the check must too.
	err = ValidatePassword(strings.Repeat("é", 40), p)
	if err == nil || !strings.Contains(err.Error(), "at most 72 bytes") {
		t.Errorf("40 two-byte runes (80 bytes) must be rejected in bytes, got %v", err)
	}
	// 36 two-byte runes = 72 bytes exactly: passes.
	if err := ValidatePassword(strings.Repeat("é", 36), p); err != nil {
		t.Errorf("36 two-byte runes (72 bytes) must pass, got %v", err)
	}

	// MaxLength = 0 disables the check entirely (relaxed-policy semantics).
	if err := ValidatePassword(strings.Repeat("a", 200), PasswordPolicy{}); err != nil {
		t.Errorf("MaxLength 0 must disable the byte check, got %v", err)
	}
}

// TestValidateRecordContent_TXT validates the TXT/SPF content gate: control
// characters, unbalanced quotes, text outside quoted strings and oversized
// character-strings must be refused with an actionable message instead of
// being sent to PowerDNS as a corrupt quoted string.
func TestValidateRecordContent_TXT(t *testing.T) {
	long := strings.Repeat("a", 256)
	cases := []struct {
		name, rtype, content string
		wantErr              bool
	}{
		{"plain TXT", "TXT", "hello world", false},
		{"DKIM with semicolons", "TXT", "v=DKIM1; k=rsa; p=MIIBIjANBgkq", false},
		{"quoted single string", "TXT", `"already quoted"`, false},
		{"quoted multi-string", "TXT", `"part one" "part two"`, false},
		{"escaped quote inside string", "TXT", `"say \"hi\""`, false},
		{"escaped backslash", "TXT", `"path\\to"`, false},
		{"empty quoted string", "TXT", `""`, false},
		{"SPF", "SPF", "v=spf1 -all", false},
		{"newline", "TXT", "line one\nline two", true},
		{"carriage return", "TXT", "line one\rline two", true},
		{"tab", "TXT", "a\tb", true},
		{"other control byte", "TXT", "a\x00b", true},
		{"unclosed quote", "TXT", `"unclosed`, true},
		{"unbalanced multi-string", "TXT", `"one" "two`, true},
		{"text outside quotes", "TXT", `"quoted" bare`, true},
		{"raw over 255 bytes", "TXT", long, true},
		{"raw at 255 bytes", "TXT", strings.Repeat("a", 255), false},
		{"quoted segment over 255", "TXT", `"` + long + `"`, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateRecordContent(tc.rtype, tc.content)
			if (err != nil) != tc.wantErr {
				t.Fatalf("ValidateRecordContent(%s, %q) error = %v, wantErr %v", tc.rtype, tc.content, err, tc.wantErr)
			}
		})
	}
}

// TestValidateRecordContent_RootDotTargets pins the "root label as target"
// contract: the bare "." is a legal MX target (RFC 7505 null MX — "this
// domain accepts no mail"), SRV target (RFC 2782 — "service decidedly not
// provided") and NAPTR replacement (the ENUM/SIP form when the regexp does
// all the work). A plain DNS-name check rejected it as empty.
func TestValidateRecordContent_RootDotTargets(t *testing.T) {
	cases := []struct {
		name, rtype, content string
		wantErr              bool
	}{
		{"null MX", "MX", ".", false},
		{"regular MX unaffected", "MX", "mail.example.com.", false},
		{"SRV root target", "SRV", "0 0 0 .", false},
		{"SRV regular target unaffected", "SRV", "10 5 5060 sipserver.example.com.", false},
		{"NAPTR root replacement", "NAPTR", `100 10 "s" "SIP+D2U" "" .`, false},
		{"NAPTR regular replacement unaffected", "NAPTR", `100 10 "s" "SIP+D2U" "" sipserver.example.com.`, false},
		{"root dot still rejected for CNAME", "CNAME", ".", true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := ValidateRecordContent(c.rtype, c.content)
			if (err != nil) != c.wantErr {
				t.Errorf("ValidateRecordContent(%s, %q) error = %v, wantErr %v", c.rtype, c.content, err, c.wantErr)
			}
		})
	}
}

// TestValidateRecordTTL pins the RFC 2181 §8 TTL gate: non-negative and at
// most 2147483647. The negative-message text is legacy and must not change;
// the over-bound message names the RFC 2181 maximum.
func TestValidateRecordTTL(t *testing.T) {
	if MaxRecordTTL != 2147483647 {
		t.Fatalf("MaxRecordTTL = %d, want 2147483647 (RFC 2181 §8)", MaxRecordTTL)
	}
	tests := []struct {
		name    string
		ttl     int
		wantErr string // "" means nil
	}{
		{"negative", -1, "ttl must be a non-negative integer"},
		{"zero", 0, ""},
		{"one", 1, ""},
		{"max", 2147483647, ""},
		{"max plus one", 2147483648, "ttl must not exceed 2147483647 (RFC 2181 maximum)"},
		{"uint32 overflow", 4294967296, "ttl must not exceed 2147483647 (RFC 2181 maximum)"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ValidateRecordTTL(tt.ttl)
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("ValidateRecordTTL(%d) = %v, want nil", tt.ttl, err)
				}
				return
			}
			if err == nil {
				t.Fatalf("ValidateRecordTTL(%d) = nil, want error %q", tt.ttl, tt.wantErr)
			}
			if err.Error() != tt.wantErr {
				t.Errorf("ValidateRecordTTL(%d) error = %q, want exact %q", tt.ttl, err.Error(), tt.wantErr)
			}
		})
	}
}

// TestValidateRecordContent_BareSingleLabelTargets pins that a domain-name
// target containing no dot at all is refused with an actionable message: the
// wire normalisation would silently dot "mail" into the top-level domain
// "mail." and break the record. An explicit trailing dot keeps a single label
// a deliberate, fully-qualified choice.
func TestValidateRecordContent_BareSingleLabelTargets(t *testing.T) {
	cases := []struct {
		name, rtype, content string
		wantErr              bool
	}{
		{"bare MX target", "MX", "mail", true},
		{"bare CNAME target", "CNAME", "mail", true},
		{"bare NS target", "NS", "ns1", true},
		{"bare SRV target", "SRV", "10 5 5060 sipserver", true},
		{"bare NAPTR replacement", "NAPTR", `100 10 "s" "SIP+D2U" "" target`, true},
		{"bare AFSDB hostname", "AFSDB", "1 filesystem", true},
		{"bare SOA mname", "SOA", "ns1 hostmaster.example.com. 1 2 3 4 5", true},
		{"explicit single label opts in", "MX", "ni.", false},
		{"explicit single label CNAME opts in", "CNAME", "ni.", false},
		{"regular multi-label unaffected", "CNAME", "target.example.com", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := ValidateRecordContent(c.rtype, c.content)
			if (err != nil) != c.wantErr {
				t.Fatalf("ValidateRecordContent(%s, %q) error = %v, wantErr %v", c.rtype, c.content, err, c.wantErr)
			}
			if c.wantErr && err != nil && !strings.Contains(err.Error(), "single label") {
				t.Errorf("error should name the single-label problem, got: %v", err)
			}
		})
	}
}

// TestValidateRecordContent_LUA validates the PowerDNS LUA record grammar:
// "[scope] <QTYPE> <script-segment>{1,}". The scope is one of ALL, SELF, ONE
// or POOL:<name> (case-insensitive; a POOL name must be non-empty); the QTYPE
// is any whitelisted record type, LUA itself included (config scripts). A
// script remainder with no double quotes at all is ONE bare segment that the
// codec auto-quotes whole; multiple segments are legal only when every one of
// them is quoted — bare text mixed with quoted segments is ambiguous and
// rejected, because PowerDNS 5 concatenates adjacent quoted segments without
// whitespace and per-word quoting would corrupt the Lua source.
func TestValidateRecordContent_LUA(t *testing.T) {
	tests := []struct {
		name        string
		content     string
		wantErr     bool
		errContains string
	}{
		{"quoted script", `A "ifportup(443, {'192.0.2.1'})"`, false, ""},
		{"lowercase scope and qtype, single bare segment", `all a pickclosest({'192.0.2.1'})`, false, ""},
		// A remainder containing NO double quotes is ONE bare segment (the
		// tokenizer cannot split it further): the codec auto-quotes it WHOLE,
		// so the wire form becomes `A "foo bar"` — never per-word quoting,
		// which PowerDNS 5 would concatenate without whitespace, corrupting
		// the Lua source.
		{"bare multi-word script is one segment", `A foo bar`, false, ""},
		{"pool scope", `POOL:eu a "ret"`, false, ""},
		{"inner type LUA for config scripts", `LUA "settings={}"`, false, ""},
		{"multiple quoted segments", `A "part1" "part2"`, false, ""},
		{"SELF scope with TXT qtype", `SELF TXT ";return 'x' .. 'y'"`, false, ""},
		{"mixed quoted and bare segments are ambiguous", `A "part1" foo`, true, "quoted segments"},
		{"scope but no record type", `ALL "x"`, true, ""},
		{"unknown qtype", `BOGUS "x"`, true, ""},
		{"unterminated quote", `A "unclosed`, true, ""},
		{"empty quoted script", `A ""`, true, ""},
		{"empty content", ``, true, "must not be empty"},
		{"POOL scope with empty name", `POOL: a "x"`, true, ""},
		// Whitespace-only content tokenizes to zero tokens: it must be a
		// 400-grade grammar error, not an index panic (regression).
		{"spaces only", `   `, true, "must include a record type"},
		{"tabs only", "\t\t", true, "must include a record type"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ValidateRecordContent("LUA", tt.content)
			if (err != nil) != tt.wantErr {
				t.Fatalf("ValidateRecordContent(LUA, %q) error = %v, wantErr = %v", tt.content, err, tt.wantErr)
			}
			if tt.wantErr {
				// The rejection must come from the LUA grammar, not from the
				// default "not implemented" fallback for unknown types.
				if strings.Contains(err.Error(), "content validation is not implemented") {
					t.Errorf("ValidateRecordContent(LUA, %q): LUA grammar not implemented, got fallback error %q", tt.content, err)
				}
				if tt.errContains != "" && !strings.Contains(err.Error(), tt.errContains) {
					t.Errorf("ValidateRecordContent(LUA, %q) error = %q, want it to contain %q", tt.content, err, tt.errContains)
				}
			}
		})
	}
}

// TestValidateTextFieldLength pins the 255-BYTE ceiling on free-form text
// fields: the limit counts bytes (len), not runes, so a multi-byte value can
// be under the cap in characters while over it in bytes. The error message
// must name the field and state the byte limit.
func TestValidateTextFieldLength(t *testing.T) {
	tests := []struct {
		name    string
		field   string
		value   string
		wantErr bool
	}{
		{"empty value is accepted", "first name", "", false},
		{"255 ASCII bytes accepted", "first name", strings.Repeat("x", 255), false},
		{"256 ASCII bytes rejected", "first name", strings.Repeat("x", 256), true},
		{"127 multi-byte runes (254 bytes) accepted", "description", strings.Repeat("é", 127), false},
		{"128 multi-byte runes (256 bytes) rejected", "description", strings.Repeat("é", 128), true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ValidateTextFieldLength(tt.field, tt.value)
			if (err != nil) != tt.wantErr {
				t.Fatalf("ValidateTextFieldLength(%q, %d bytes) error = %v, wantErr = %v", tt.field, len(tt.value), err, tt.wantErr)
			}
			if tt.wantErr {
				if !strings.Contains(err.Error(), tt.field) {
					t.Errorf("error must name the field %q, got %q", tt.field, err)
				}
				if !strings.Contains(err.Error(), "must not exceed 255 bytes") {
					t.Errorf("error must state the byte limit, got %q", err)
				}
			}
		})
	}
}

// TestValidateRecordContent_MXEmbeddedPriority pins the accepted MX content
// shapes — a bare target ("mail.example.com[.]") and an embedded priority
// ("<0-65535> <target>", including the RFC 7505 null MX "0 .") — and the
// actionable rejections for a non-numeric or out-of-range embedded priority,
// a priority without a target, or extra fields.
func TestValidateRecordContent_MXEmbeddedPriority(t *testing.T) {
	tests := []struct {
		name        string
		content     string
		wantErr     bool
		errContains []string
		errAnyOf    []string
	}{
		{"embedded priority dotted target", "10 mail.example.com.", false, nil, nil},
		{"embedded priority dotless target", "10 mail.example.com", false, nil, nil},
		{"embedded priority max uint16", "65535 mail.example.com.", false, nil, nil},
		{"embedded priority zero", "0 mail.example.com.", false, nil, nil},
		{"bare target unchanged", "mail.example.com.", false, nil, nil},
		{"null MX with embedded zero priority", "0 .", false, nil, nil},
		{"non-numeric embedded priority", "abc mail.example.com.", true, []string{"priority"}, nil},
		{"embedded priority above uint16", "65536 mail.example.com.", true, []string{"priority"}, []string{"65535", "16-bit"}},
		{"priority without target", "10", true, nil, nil},
		{"three fields rejected", "10 mail.example.com. extra", true, nil, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ValidateRecordContent("MX", tt.content)
			if (err != nil) != tt.wantErr {
				t.Fatalf("ValidateRecordContent(MX, %q) error = %v, wantErr = %v", tt.content, err, tt.wantErr)
			}
			for _, needle := range tt.errContains {
				if !strings.Contains(strings.ToLower(err.Error()), needle) {
					t.Errorf("ValidateRecordContent(MX, %q) error = %q, want it to mention %q", tt.content, err, needle)
				}
			}
			if len(tt.errAnyOf) > 0 {
				// The uint16 range may be spelled "0-65535", "0..65535" or
				// "16-bit unsigned integer" — each names the 0..65535 bound.
				found := false
				for _, alt := range tt.errAnyOf {
					if strings.Contains(err.Error(), alt) {
						found = true
						break
					}
				}
				if !found {
					t.Errorf("ValidateRecordContent(MX, %q) error = %q, want it to mention the uint16 range (one of %v)", tt.content, err, tt.errAnyOf)
				}
			}
		})
	}
}
