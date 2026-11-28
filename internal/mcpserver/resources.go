package mcpserver

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"

	"github.com/babykart/gozone/internal/dnsops"
	"github.com/babykart/gozone/internal/logger"
	"github.com/babykart/gozone/internal/models"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// maxResourceBytes caps the body of a resource response (limit output
// sizes — an export of a very large zone must not be streamed
// unbounded into an agent's context). The truncation is explicit: a banner
// at the end names the exact REST endpoint serving the full export.
const maxResourceBytes = 1 << 20 // 1 MiB

// registerResources adds the read-only MCP resources. Resources
// are read-only, so they are registered regardless of mcp.read_only (which
// gates the write TOOLS only).
func registerResources(srv *mcp.Server, ops *dnsops.Service) {
	// gozone://record-types — static: supported types + normalisation rules.
	srv.AddResource(&mcp.Resource{
		URI:         "gozone://record-types",
		Name:        "record-types",
		Title:       "Supported record types and content rules",
		MIMEType:    "application/json",
		Description: "JSON map of every supported record type to its content normalisation rules: whether a separate priority field is embedded into the content (MX/SRV), whether the content is quoted on the wire (TXT/SPF), FQDN target handling and per-field indices. Read this before creating or updating records.",
	}, func(ctx context.Context, req *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) {
		if _, terr := userFromContext(ctx); terr != nil {
			return nil, terr
		}
		b, err := json.MarshalIndent(models.RecordTypeRules(), "", "  ")
		if err != nil {
			return nil, fmt.Errorf("marshal record-type rules: %w", err)
		}
		return &mcp.ReadResourceResult{Contents: []*mcp.ResourceContents{{
			URI:      req.Params.URI,
			MIMEType: "application/json",
			Text:     string(b),
		}}}, nil
	})

	// gozone://zones/{zone} — template: full BIND export of one zone, so a
	// client can attach the whole zone as context.
	srv.AddResourceTemplate(&mcp.ResourceTemplate{
		Name:        "zone-export",
		Title:       "Zone file (BIND export)",
		URITemplate: "gozone://zones/{zone}",
		MIMEType:    "text/dns",
		Description: "The complete zone as an RFC 1035 BIND zone file ($ORIGIN, $TTL, sorted records; disabled records omitted). {zone} is the canonical zone ID from list_zones (e.g. gozone://zones/example.com.). Access requires a group grant on the zone (or an admin key).",
	}, func(ctx context.Context, req *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) {
		user, terr := userFromContext(ctx)
		if terr != nil {
			return nil, terr
		}
		zone, err := zoneFromResourceURI(req.Params.URI)
		if err != nil {
			return nil, err
		}
		// Canonicalise like the zone-addressed tools: authorization and the
		// audit/share keys compare canonical IDs, so "Example.COM" in a URI
		// addresses the same zone as "example.com.".
		zone = dnsops.NormalizeZoneName(zone)

		// The export goes through the service layer, which re-checks the
		// zone grant fail-closed before any PowerDNS fetch and renders the
		// same byte-identical body as the web and REST exports.
		body, _, err := ops.ExportZone(ctx, user, zone, "bind")
		if err != nil {
			return nil, resourceError("read gozone://zones", zone, err)
		}

		// BIND output keeps an in-band truncation banner: zone files have
		// a comment syntax, so the marker names the REST route serving the
		// full export.
		text, _ := truncateResource(body, zone, "bind")
		return &mcp.ReadResourceResult{Contents: []*mcp.ResourceContents{{
			URI:      req.Params.URI,
			MIMEType: "text/dns",
			Text:     text,
		}}}, nil
	})
}

// zoneFromResourceURI extracts the zone ID from a gozone://zones/{zone} URI.
func zoneFromResourceURI(uri string) (string, error) {
	const prefix = "gozone://zones/"
	if !strings.HasPrefix(uri, prefix) {
		return "", toolErrorf("VALIDATION_ERROR", "unexpected resource URI %q: want gozone://zones/{zone}", uri)
	}
	zone, err := url.PathUnescape(strings.TrimPrefix(uri, prefix))
	if err != nil {
		return "", toolErrorf("VALIDATION_ERROR", "invalid zone in resource URI %q", uri)
	}
	if terr := validZoneArg(zone); terr != nil {
		return "", terr
	}
	return zone, nil
}

// exportRestPath is the API-key-authenticated REST route serving the full
// (untruncated) export; the BIND truncation banner and the tool's
// structured output point to it as the fallback.
func exportRestPath(zone, format string) string {
	// url.PathEscape keeps a slash in the zone ID (RFC 2317 reverse zones)
	// inside the single {zone_id} path segment instead of corrupting the
	// route with an extra segment.
	return fmt.Sprintf("/api/v1/zones/%s/export?format=%s", url.PathEscape(zone), format)
}

// truncateResource caps an export body at maxResourceBytes and reports
// whether a cut happened. BIND output gains an explicit comment banner
// naming the REST route serving the full export (zone files have comments);
// CSV output gets no banner — CSV has no comment syntax, so an in-band
// marker would corrupt the file, and callers surface the truncation through
// structured output instead — but the cut is made at a complete record
// boundary, because CSV comment cells can carry embedded newlines inside
// quoted fields and a byte cut at the last newline can land inside a field,
// producing output no CSV parser accepts. Content under the limit is
// returned unchanged.
func truncateResource(text, zone, format string) (string, bool) {
	if len(text) <= maxResourceBytes {
		return text, false
	}
	logger.Warn("mcp export truncated", "zone", zone, "format", format, "limit_bytes", maxResourceBytes)
	if format != "bind" {
		return truncateCSVRecords(text, maxResourceBytes), true
	}
	cut := text[:maxResourceBytes]
	if i := strings.LastIndexByte(cut, '\n'); i > 0 {
		cut = cut[:i+1] // keep the trailing newline: the cut is line-aligned
	}
	return cut + fmt.Sprintf("\n; --- TRUNCATED at %d bytes (limit %d): fetch the full export via GET %s ---\n",
		len(cut), maxResourceBytes, exportRestPath(zone, format)), true
}

// truncateCSVRecords re-encodes a CSV export keeping only the complete
// records that fit within budget bytes. Decoding with encoding/csv makes
// the record boundary quote-aware: a quoted comment cell spanning several
// physical lines is kept or dropped whole. The single writer is flushed per
// row so the builder length before a row is a valid cut marker. A row whose
// addition would cross the budget is dropped along with every row after it,
// so the result is always a strict prefix of well-formed records.
func truncateCSVRecords(text string, budget int) string {
	r := csv.NewReader(strings.NewReader(text))
	var out strings.Builder
	w := csv.NewWriter(&out)
	for {
		rec, err := r.Read()
		if err != nil {
			break // EOF, or an unparseable line: keep what parsed cleanly
		}
		marker := out.Len()
		if werr := w.Write(rec); werr != nil {
			break
		}
		w.Flush()
		if out.Len() > budget {
			return out.String()[:marker]
		}
	}
	return out.String()
}

// resourceError maps a service failure for a resource read. Unlike tool
// calls (isError results), resource-read failures are protocol-level
// errors — the SDK converts the returned error into a JSON-RPC error whose
// message carries the stable code and no internal detail.
func resourceError(what, zone string, err error) error {
	te, cause := mapServiceError(err, codeZoneNotFound)
	if te == nil {
		return err
	}
	if cause == nil {
		cause = te
	}
	logger.Error("mcp resource failed", "what", what, "zone", zone, "code", te.code, "error", cause)
	return te
}
