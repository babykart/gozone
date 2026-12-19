package models

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// recordTypeSpec describes how a DNS record type's human/form content maps to
// and from the PowerDNS wire representation. It is the single source of truth
// for the two type-dependent quirks GoZone has to handle:
//
//   - priority types (MX, SRV) carry a leading numeric priority in their wire
//     content, because PowerDNS rejects a separate "priority" element;
//   - quoted types (TXT, SPF) are stored wrapped in double quotes.
type recordTypeSpec struct {
	hasPriority bool
	quoted      bool
	// fqdnTarget indicates that the record content is (or ends with) a DNS
	// name that PowerDNS requires as a fully-qualified domain name with a
	// trailing dot. For CNAME/NS/PTR/ALIAS/DNAME the entire content is the
	// target. For MX/SRV/AFSDB/NAPTR the target is the last space-separated
	// field (for MX/SRV this is after the priority has been embedded by
	// JoinPriority).
	fqdnTarget bool
	// fqdnFieldIndices lists the zero-based indices of space-separated fields
	// that are DNS names requiring a trailing dot, for multi-field record
	// types where FQDNs are NOT in the last position. Used by SOA (mname,
	// rname = fields 0,1), RP (rmailbx, emailbx = fields 0,1), MINFO (same),
	// and NSEC (next_domain = field 0). When nil, no per-field normalisation
	// is applied.
	fqdnFieldIndices []int
	// wireFields is the number of space-separated fields the content has once
	// the priority is already embedded (PowerDNS read format). It distinguishes
	// form input ("weight port target" → 3 fields for SRV) from wire content
	// ("priority weight port target" → 4 fields) so JoinPriority does not strip
	// a priority that was never there. Zero when hasPriority is false.
	wireFields int
	// quotedFieldIndices lists the zero-based indices of space-separated
	// fields that are character-strings PowerDNS requires wrapped in double
	// quotes in its wire format: the CAA value (field 2, RFC 8659), the
	// HINFO cpu/os (fields 0 and 1, RFC 1035), the URI target (field 2,
	// RFC 7553) and the NAPTR flags/service/regexp (fields 2, 3 and 4,
	// RFC 3403). Quoting is applied via QuoteContentFields, which is
	// quote-aware so a value already quoted — possibly containing spaces —
	// survives untouched.
	quotedFieldIndices []int
	// lua marks the PowerDNS LUA dynamic record type, whose content is
	// "[scope] <QTYPE> <script>" (a query type plus the Lua source that
	// computes the answer). Normalised by NormalizeLUAContent.
	lua bool
}

var recordTypeSpecs = map[string]recordTypeSpec{
	"MX":    {hasPriority: true, fqdnTarget: true, wireFields: 2},
	"SRV":   {hasPriority: true, fqdnTarget: true, wireFields: 4},
	"TXT":   {quoted: true},
	"SPF":   {quoted: true},
	"CNAME": {fqdnTarget: true},
	"DNAME": {fqdnTarget: true},
	"NS":    {fqdnTarget: true},
	"PTR":   {fqdnTarget: true},
	"ALIAS": {fqdnTarget: true},
	"AFSDB": {fqdnTarget: true},
	"NAPTR": {fqdnTarget: true, quotedFieldIndices: []int{2, 3, 4}},
	"SOA":   {fqdnFieldIndices: []int{0, 1}},
	"RP":    {fqdnFieldIndices: []int{0, 1}},
	"LUA":   {lua: true},
	"MINFO": {fqdnFieldIndices: []int{0, 1}},
	"NSEC":  {fqdnFieldIndices: []int{0}},
	"CAA":   {quotedFieldIndices: []int{2}},
	"HINFO": {quotedFieldIndices: []int{0, 1}},
	"URI":   {quotedFieldIndices: []int{2}},
}

// specFor returns the spec for recordType, or the zero value (no priority, not
// quoted) for types with no special wire handling.
func specFor(recordType string) recordTypeSpec {
	return recordTypeSpecs[recordType]
}

// TypeHasPriority reports whether recordType carries a leading numeric priority
// in its PowerDNS wire content (MX, SRV).
func TypeHasPriority(recordType string) bool {
	return specFor(recordType).hasPriority
}

// TypeWireFields returns the number of space-separated fields the content of
// a priority-bearing record type has once the priority is embedded in the
// wire form (MX: 2 = "priority target", SRV: 4 = "priority weight port
// target"). It is one more than the field count of the display/read form,
// where the priority is detached into RecordInfo.Priority (MX: "target",
// SRV: "weight port target"). Returns 0 for types without an embedded
// priority. Callers use it to tell wire content (split it) from already
// split content (leave it alone) before applying SplitPriority.
func TypeWireFields(recordType string) int {
	return specFor(recordType).wireFields
}

// TypeIsQuoted reports whether PowerDNS stores recordType content wrapped in
// double quotes (TXT, SPF).
func TypeIsQuoted(recordType string) bool {
	return specFor(recordType).quoted
}

// TypeIsLUA reports whether recordType is a PowerDNS LUA dynamic record,
// whose content carries a query type and the Lua script that computes the
// answer ("[scope] <QTYPE> <script>"). Normalised by NormalizeLUAContent.
func TypeIsLUA(recordType string) bool {
	return specFor(recordType).lua
}

// luaScopePattern matches the optional LUA record scope: the keyword ALL,
// SELF or ONE, or POOL:<name> with a non-empty name. Matching is
// case-insensitive; the pool name after ':' is preserved verbatim by the
// codec.
var luaScopePattern = regexp.MustCompile(`^(?i:ALL|SELF|ONE|POOL:\S+)$`)

// IsLUAScope reports whether token is a LUA record scope keyword (ALL, SELF,
// ONE or POOL:<name> with a non-empty name), matched case-insensitively.
// Exported so the validators package shares one definition of the wire
// grammar with the codec.
func IsLUAScope(token string) bool {
	return luaScopePattern.MatchString(token)
}

// canonicalLUAScope uppercases the scope keyword — only the part before the
// first ':', so a POOL name keeps its original casing ("pool:BluePool"
// becomes "POOL:BluePool").
func canonicalLUAScope(token string) string {
	if i := strings.IndexByte(token, ':'); i >= 0 {
		return strings.ToUpper(token[:i]) + token[i:]
	}
	return strings.ToUpper(token)
}

// NormalizeLUAContent canonicalises the wire content of a PowerDNS LUA
// record: "[scope] <QTYPE> <script>". The optional scope keyword (ALL, SELF,
// ONE, POOL:<name>) is matched case-insensitively and canonicalised to
// uppercase — a pool name after ':' is preserved verbatim — and the query
// type is uppercased. The script is carried as one or more double-quoted
// character-strings: a remainder without any double quote is a single bare
// script and is quoted whole (with the same escaping as quoteFieldIfNeeded),
// while multiple already-quoted segments pass through untouched. Per-word
// quoting of a bare script would corrupt the Lua source, because PowerDNS 5
// concatenates adjacent quoted segments without whitespace. Validation
// (internal/validators) rejects ambiguous bare/quoted mixtures and malformed
// quoting before the codec runs, and empty content passes through.
func NormalizeLUAContent(content string) string {
	if content == "" {
		return content
	}
	tokens := splitQuotedFields(content)
	if len(tokens) < 2 {
		return content
	}
	idx := 0
	if len(tokens) >= 3 && IsLUAScope(tokens[0]) {
		tokens[0] = canonicalLUAScope(tokens[0])
		idx = 1
	}
	tokens[idx] = strings.ToUpper(tokens[idx])
	rest := tokens[idx+1:]
	allQuoted := true
	for _, tok := range rest {
		if !strings.HasPrefix(tok, `"`) {
			allQuoted = false
			break
		}
	}
	if !allQuoted {
		// A single bare script — quote it whole. A multi-token bare
		// remainder (spaces inside braces or function calls) is still ONE
		// script: rejoin it with single spaces, never quote it per word.
		rest = []string{quoteFieldIfNeeded(strings.Join(rest, " "))}
	}
	out := make([]string, 0, idx+1+len(rest))
	out = append(out, tokens[:idx+1]...)
	out = append(out, rest...)
	return strings.Join(out, " ")
}

// TypeIsFQDNTarget reports whether recordType's content is (or ends with) a
// DNS name that PowerDNS requires as a fully-qualified domain name with a
// trailing dot. This covers CNAME, NS, PTR, ALIAS (the entire content is the
// target) and MX, SRV (the target is the last space-separated field, after
// priority embedding).
func TypeIsFQDNTarget(recordType string) bool {
	return specFor(recordType).fqdnTarget
}

// EnsureTrailingDot appends a "." to content when it does not already end
// with one. PowerDNS rejects CNAME/NS/PTR/MX/SRV targets that lack the
// trailing dot; this normalisation is applied after priority embedding so
// that "10 mail.example.com" becomes "10 mail.example.com.".
func EnsureTrailingDot(content string) string {
	if content == "" || strings.HasSuffix(content, ".") {
		return content
	}
	return content + "."
}

// TypeHasFQDNFields reports whether recordType has specific space-separated
// fields that are DNS names requiring a trailing dot (SOA, RP, MINFO, NSEC).
// These types use per-field normalisation via EnsureTrailingDotFields rather
// than the whole-content EnsureTrailingDot, because their FQDN fields are not
// in the last position.
func TypeHasFQDNFields(recordType string) bool {
	return len(specFor(recordType).fqdnFieldIndices) > 0
}

// FQDNFieldIndices returns the zero-based indices of the space-separated
// fields that are DNS names requiring a trailing dot. Returns nil for types
// without per-field FQDN normalisation.
func FQDNFieldIndices(recordType string) []int {
	return specFor(recordType).fqdnFieldIndices
}

// EnsureTrailingDotFields normalises specific space-separated fields to end
// with a trailing dot. Indices are zero-based. Fields that already end with
// a dot are left unchanged. Fields outside the content range are skipped.
func EnsureTrailingDotFields(content string, indices []int) string {
	if len(indices) == 0 || content == "" {
		return content
	}
	fields := strings.Fields(content)
	for _, idx := range indices {
		if idx >= 0 && idx < len(fields) && !strings.HasSuffix(fields[idx], ".") {
			fields[idx] = fields[idx] + "."
		}
	}
	return strings.Join(fields, " ")
}

// TypeHasQuotedFields reports whether recordType has specific space-separated
// fields that PowerDNS requires as quoted character-strings (CAA value,
// HINFO cpu/os, URI target, NAPTR flags/service/regexp).
func TypeHasQuotedFields(recordType string) bool {
	return len(specFor(recordType).quotedFieldIndices) > 0
}

// QuotedFieldIndices returns the zero-based indices of the space-separated
// fields that are quoted character-strings, or nil for types without any.
func QuotedFieldIndices(recordType string) []int {
	return specFor(recordType).quotedFieldIndices
}

// QuoteContentFields wraps the given space-separated fields of the content in
// double quotes, for types whose PowerDNS wire format carries quoted
// character-strings in specific positions (CAA value, HINFO cpu/os, URI
// target, NAPTR flags/service/regexp). Tokenization is quote-aware: a field
// already opening with a quote
// extends to its closing quote — spaces inside stay in the field, and the
// field is left unchanged — while an unquoted field is escaped and wrapped.
// Fields outside the content range are skipped.
func QuoteContentFields(content string, indices []int) string {
	if len(indices) == 0 || content == "" {
		return content
	}
	tokens := splitQuotedFields(content)
	for _, idx := range indices {
		if idx < 0 || idx >= len(tokens) {
			continue
		}
		tokens[idx] = quoteFieldIfNeeded(tokens[idx])
	}
	return strings.Join(tokens, " ")
}

// splitQuotedFields splits on unquoted whitespace only, so a quoted
// character-string containing spaces stays a single token.
func splitQuotedFields(s string) []string {
	var out []string
	var cur strings.Builder
	inQuote := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '\\' && inQuote && i+1 < len(s):
			cur.WriteByte(c)
			cur.WriteByte(s[i+1])
			i++
		case c == '"':
			inQuote = !inQuote
			cur.WriteByte(c)
		case (c == ' ' || c == '\t') && !inQuote:
			if cur.Len() > 0 {
				out = append(out, cur.String())
				cur.Reset()
			}
		default:
			cur.WriteByte(c)
		}
	}
	if cur.Len() > 0 {
		out = append(out, cur.String())
	}
	return out
}

// quoteFieldIfNeeded escapes and wraps a bare field in double quotes; a field
// already starting with a quote passes through unchanged. Escaping order
// matches QuoteContent: backslashes first, then double quotes.
func quoteFieldIfNeeded(field string) string {
	if strings.HasPrefix(field, `"`) {
		return field
	}
	escaped := strings.ReplaceAll(field, `\`, `\\`)
	escaped = strings.ReplaceAll(escaped, `"`, `\"`)
	return `"` + escaped + `"`
}

// SplitPriority detaches the leading priority from a priority-bearing record's
// PowerDNS wire content (the read direction). ok reports whether a priority was
// parsed; callers must rely on it rather than testing for a non-zero priority,
// since 0 is a valid priority and must still be stripped from the content. For
// non-priority types it returns (0, content, false).
func SplitPriority(recordType, content string) (priority int, rest string, ok bool) {
	if !TypeHasPriority(recordType) {
		return 0, content, false
	}
	parts := strings.SplitN(content, " ", 2)
	if len(parts) != 2 {
		return 0, content, false
	}
	prio, err := strconv.Atoi(parts[0])
	if err != nil {
		return 0, content, false
	}
	return prio, parts[1], true
}

// EmbeddedPriority reports whether content already carries an embedded
// leading priority and, if so, returns its value. The guard is deliberately
// strict: the leading token counts as an embedded priority only when the type
// carries one (MX, SRV), the content has at least the full wire field count
// (so SRV form content "weight port target" is not mistaken for wire content)
// and the token parses as a 16-bit unsigned integer (0-65535) — a negative or
// out-of-range numeric prefix is content, not a priority. Presence must not
// be inferred from a non-zero value: 0 is a valid priority. For any other
// input it returns (0, false).
func EmbeddedPriority(recordType, content string) (priority int, embedded bool) {
	spec := specFor(recordType)
	if !spec.hasPriority {
		return 0, false
	}
	tokens := strings.Fields(content)
	if len(tokens) < spec.wireFields {
		return 0, false
	}
	// strconv.Atoi would also accept negative or out-of-range values like
	// "-5", matching a token that was never a real priority.
	v, err := strconv.ParseUint(tokens[0], 10, 16)
	if err != nil {
		return 0, false
	}
	return int(v), true
}

// JoinPriority embeds priority into a priority-bearing record's content for the
// PowerDNS PATCH wire format (the write direction). If content already carries a
// priority (wire data fed back in) it is stripped first so the value is not
// duplicated. For non-priority types content is returned unchanged.
func JoinPriority(recordType string, priority int, content string) string {
	if !specFor(recordType).hasPriority {
		return content
	}
	if _, embedded := EmbeddedPriority(recordType, content); embedded {
		tokens := strings.Fields(content)
		content = strings.Join(tokens[1:], " ")
	}
	return fmt.Sprintf("%d %s", priority, content)
}

// QuoteContent wraps content in double quotes for quoted types (TXT, SPF) when
// it is not already quoted. Internal backslashes are doubled and double quotes
// are escaped so the resulting string is well-formed for PowerDNS wire format.
// Non-quoted types and empty content pass through. Only a leading double quote
// counts as "already quoted" — a single quote (') has no meaning in DNS wire
// format and is treated as a literal character.
func QuoteContent(recordType, content string) string {
	if !TypeIsQuoted(recordType) || content == "" {
		return content
	}
	if strings.HasPrefix(content, `"`) {
		return content
	}
	// Escape backslashes FIRST, then double quotes — order matters so the
	// backslashes introduced by quote-escaping are not themselves doubled.
	escaped := strings.ReplaceAll(content, `\`, `\\`)
	escaped = strings.ReplaceAll(escaped, `"`, `\"`)
	return `"` + escaped + `"`
}

// UnquoteContent removes the surrounding double quotes from quoted types
// (TXT, SPF) — unescaping the internal escaped quotes and backslashes — only
// when the content is exactly ONE complete quoted string. A multi-string
// value such as "part1" "part2" is returned unchanged: stripping its outer
// characters would corrupt it (the CSV export would emit part1" "part2,
// which re-imports as a single string with literal quote characters,
// silently breaking e.g. DKIM keys). Unquoted content and other types pass
// through untouched.
func UnquoteContent(recordType, content string) string {
	if !TypeIsQuoted(recordType) {
		return content
	}
	if !isSingleQuotedString(content) {
		return content
	}
	return unescapeQuotedContent(content[1 : len(content)-1])
}

// isSingleQuotedString reports whether content is exactly one complete
// character-string: it opens with a quote, carries no unescaped quote, and
// ends with the matching closing quote. Anything else — a multi-string
// sequence ("a" "b"), a stray or unterminated quote — is not a single
// string, and its outer quotes are structural (string delimiters), not
// wrappers to strip.
func isSingleQuotedString(content string) bool {
	if len(content) < 2 || content[0] != '"' || content[len(content)-1] != '"' {
		return false
	}
	for i := 1; i < len(content)-1; i++ {
		switch content[i] {
		case '\\':
			i++ // skip the escaped character
		case '"':
			// An unescaped inner quote: the first string ends here, so the
			// value holds (at least) two strings.
			return false
		}
	}
	return true
}

// unescapeQuotedContent reverses the escaping applied by QuoteContent:
// `\\` → `\` and `\"` → `"`. A single left-to-right scan is required because
// sequential strings.ReplaceAll would create false matches (e.g. `\\"`
// unescapes to `\"`, not `"`).
func unescapeQuotedContent(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) {
			switch s[i+1] {
			case '\\':
				b.WriteByte('\\')
				i++
			case '"':
				b.WriteByte('"')
				i++
			default:
				b.WriteByte(s[i])
			}
		} else {
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

// RecordTypeRule describes the content-normalisation rules of one record
// type, derived from recordTypeSpecs. It is the machine-readable form used
// by the MCP gozone://record-types resource so an agent can learn the exact
// wire rules (priority embedding, quoting, FQDN targets) without reading
// GoZone's source.
type RecordTypeRule struct {
	// Priority is true for types whose content carries a leading priority
	// field on the wire (MX, SRV); submissions take the priority in a
	// separate field and GoZone embeds it.
	Priority bool `json:"priority"`
	// Quoted is true for types whose whole content is a quoted
	// character-string on the wire (TXT, SPF); submissions give the bare
	// text and GoZone adds the quotes.
	Quoted bool `json:"quoted"`
	// FQDNTarget is true when the content is (or ends with) a DNS name that
	// must be fully qualified with a trailing dot.
	FQDNTarget bool `json:"fqdn_target"`
	// FQDNFieldIndices lists the space-separated field positions that are
	// DNS names requiring a trailing dot (e.g. SOA mname/rname = [0,1]).
	FQDNFieldIndices []int `json:"fqdn_field_indices,omitempty"`
	// QuotedFieldIndices lists the field positions that are character-strings
	// the wire format requires quoted (e.g. CAA value = [2]).
	QuotedFieldIndices []int `json:"quoted_field_indices,omitempty"`
	// Lua is true for PowerDNS LUA dynamic records, whose content is
	// "[scope] <QTYPE> <script>" — the query type plus the quoted Lua
	// character-strings evaluated on the DNS path.
	Lua bool `json:"lua,omitempty"`
}

// RecordTypeRules returns the normalisation rules for every known record
// type. The map marshals to a JSON object with sorted keys.
func RecordTypeRules() map[string]RecordTypeRule {
	rules := make(map[string]RecordTypeRule, len(recordTypeSpecs))
	for t, spec := range recordTypeSpecs {
		rules[t] = RecordTypeRule{
			Priority:           spec.hasPriority,
			Quoted:             spec.quoted,
			FQDNTarget:         spec.fqdnTarget,
			FQDNFieldIndices:   spec.fqdnFieldIndices,
			QuotedFieldIndices: spec.quotedFieldIndices,
			Lua:                spec.lua,
		}
	}
	return rules
}
