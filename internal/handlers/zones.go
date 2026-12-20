package handlers

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"

	"github.com/babykart/gozone/internal/dnsops"
	"github.com/babykart/gozone/internal/logger"
	"github.com/babykart/gozone/internal/middleware"
	"github.com/babykart/gozone/internal/models"
	"github.com/babykart/gozone/internal/validators"
)

// normalizeZoneName canonicalises a zone name or nameserver hostname for the
// PowerDNS API: it trims surrounding whitespace, lowercases the value (DNS is
// case-insensitive and PowerDNS stores canonical lowercase), and appends a
// trailing dot when missing. PowerDNS rejects zone names and nameserver
// hostnames that lack the trailing dot, so without this normalisation a user
// entering "example.com" (as the placeholder suggests) gets a PDNS error.
// The implementation lives in the dnsops service layer
// (dnsops.NormalizeZoneName).
func normalizeZoneName(name string) string {
	return dnsops.NormalizeZoneName(name)
}

// zoneRedirect issues the shared 303 See Other redirect back into a zone
// page after a zone-scoped POST. The zone id segment is percent-encoded so an
// RFC 2317 reverse-delegation id (0/25.2.0.192.in-addr.arpa.) keeps its "/"
// inside ONE path segment: a raw slash would split the id across two
// segments, and the follow-up GET would match the {zone_id} route with a
// truncated id and 404 (or reach the wrong zone).
func zoneRedirect(w http.ResponseWriter, r *http.Request, zoneID, suffix string) {
	// #nosec G710 -- fixed same-origin "/zones/" prefix, the zone segment is
	// url.PathEscape'd, and suffixes are static route paths ("" or
	// "/records/new"): no user-controlled host or path reaches the Location.
	http.Redirect(w, r, "/zones/"+url.PathEscape(zoneID)+suffix, http.StatusSeeOther)
}

// PageInfo holds pagination state for template rendering.
type PageInfo struct {
	Current    int
	PerPage    int
	TotalPages int
	Total      int
}

// zoneViewAllCap bounds the "All" (perPage = 0) view of the zone record
// table and of the zones list. Every rendered row carries its own edit form,
// textarea inputs and data-* attributes (records) or action forms (zones),
// so an uncapped "All" on a large zone — or a large zone list — produces
// tens of megabytes of HTML and a heavy CPU/memory cost server-side; any
// user can trigger it with the selector or a hand-edited URL. The cap keeps
// the pages bounded: "All" now means "at most 1000 rows per page", and the
// per-page selector shows "All (max 1000)". It applies to the records
// pagination in ViewZone and the zones list in ListZones; the activity-log
// section caps itself.
const zoneViewAllCap = 1000

// ZoneRecordRow is a single displayable record row in the zone view table.
// It carries the RRset-level metadata (Name, Type, TTL, Comments) alongside
// the individual RecordInfo so that pagination counts rows (individual
// records) rather than RRSets. Without this flattening, a zone with one SOA
// RRset and one NS RRset containing 10 records would count as "2 items"
// and fit on a single page of 10, displaying 11 rows — violating the
// per-page limit the user selected.
type ZoneRecordRow struct {
	Name     string
	Type     string
	TTL      int
	Comments *models.CommentPatch
	Record   models.RecordInfo
}

// flattenRecords expands a sorted slice of RRSets into individual display
// rows, preserving the RRset sort order and the record order within each
// RRset. Each row carries the RRset-level metadata so the template can
// render TTL, comments, and edit/delete actions without a nested loop.
func flattenRecords(rrsets []models.RRSet) []ZoneRecordRow {
	rows := make([]ZoneRecordRow, 0, countRecords(rrsets))
	for _, rrset := range rrsets {
		for _, rec := range rrset.Records {
			rows = append(rows, ZoneRecordRow{
				Name:     rrset.Name,
				Type:     rrset.Type,
				TTL:      rrset.TTL,
				Comments: rrset.Comments,
				Record:   rec,
			})
		}
	}
	return rows
}

// countRecords returns the total number of individual records across all
// RRSets, used to pre-allocate the flattened slice.
func countRecords(rrsets []models.RRSet) int {
	n := 0
	for _, rrset := range rrsets {
		n += len(rrset.Records)
	}
	return n
}

// paginate slices a slice into a page and returns the pagination info.
// When perPage is 0 or negative, all items are returned as a single page.
func paginate[T any](items []T, page, perPage int) ([]T, PageInfo) {
	total := len(items)
	totalPages := 0
	if perPage > 0 {
		totalPages = (total + perPage - 1) / perPage
	} else {
		perPage = 0
		totalPages = 1
	}
	if totalPages < 1 {
		totalPages = 1 // "page 1 sur 1" instead of "page 1 sur 0"
	}
	if page < 1 {
		page = 1
	}
	if page > totalPages && totalPages > 0 {
		page = totalPages
	}
	if perPage <= 0 {
		// pagination disabled -> the full slice is one page, so the
		// returned Current is always 1 (never "page 2 sur 1").
		return items, PageInfo{Current: 1, PerPage: 0, TotalPages: 1, Total: total}
	}
	start := (page - 1) * perPage
	if start >= total {
		return nil, PageInfo{Current: page, PerPage: perPage, TotalPages: totalPages, Total: total}
	}
	end := start + perPage
	if end > total {
		end = total
	}
	return items[start:end], PageInfo{Current: page, PerPage: perPage, TotalPages: totalPages, Total: total}
}

// parsePaginationParams extracts the Page and PerPage query parameters.
// It is the empty-prefix adapter of parsePaginationParamsPrefixed, kept so the
// unprefixed call sites stay untouched.
func parsePaginationParams(r *http.Request, defaultPerPage int) (page, perPage int) {
	return parsePaginationParamsPrefixed(r, "", defaultPerPage)
}

// parsePaginationParamsPrefixed extracts the "<prefix>Page" and
// "<prefix>PerPage" query parameters. Page defaults to 1 if missing or
// invalid; PerPage uses the provided default unless a valid non-negative value
// is supplied. The names match the scheme emitted by pagination.html (with an
// empty prefix here, member/zone on the group edit page,
// logPage/logPerPage for the activity log).
func parsePaginationParamsPrefixed(r *http.Request, prefix string, defaultPerPage int) (page, perPage int) {
	page, _ = strconv.Atoi(r.URL.Query().Get(prefix + "Page"))
	if page < 1 {
		page = 1
	}
	perPage = defaultPerPage
	if pp := r.URL.Query().Get(prefix + "PerPage"); pp != "" {
		if n, err := strconv.Atoi(pp); err == nil && n >= 0 {
			perPage = n
		}
	}
	return page, perPage
}

// parseLogPaginationParams extracts the logPage and logPerPage query parameters
// for activity log pagination, independent of record pagination.
func parseLogPaginationParams(r *http.Request, defaultPerPage int) (page, perPage int) {
	return parsePaginationParamsPrefixed(r, "log", defaultPerPage)
}

// clampPageToTotal bounds page to the page count implied by total and
// perPage: below 1 becomes 1, above the last page becomes the last page, and
// a disabled pagination (perPage <= 0) is always the single page 1. Clamping
// BEFORE the offset math keeps (page-1)*perPage within total — an unclamped
// page from the query string could overflow the multiplication and produce a
// nonsense (possibly negative) SQL OFFSET.
func clampPageToTotal(page, perPage, total int) int {
	if perPage <= 0 {
		return 1
	}
	totalPages := (total + perPage - 1) / perPage
	if totalPages < 1 {
		totalPages = 1
	}
	if page < 1 {
		return 1
	}
	if page > totalPages {
		return totalPages
	}
	return page
}

// pageInfoFromTotal computes the PageInfo for an already-filtered result set of
// the given total size. It mirrors the normalization and page clamping done
// by paginate without holding the full slice in memory.
func pageInfoFromTotal(total, page, perPage int) PageInfo {
	totalPages := 0
	if perPage > 0 {
		totalPages = (total + perPage - 1) / perPage
	} else {
		perPage = 0
		totalPages = 1
	}
	if totalPages < 1 {
		totalPages = 1 // "page 1 sur 1" instead of "page 1 sur 0"
	}
	return PageInfo{
		Current:    clampPageToTotal(page, perPage, total),
		PerPage:    perPage,
		TotalPages: totalPages,
		Total:      total,
	}
}

// likeEscapeChar is the ESCAPE character paired with every LIKE the search
// helpers generate. It is deliberately NOT the traditional backslash: inside
// a SQL string literal a backslash is itself an escape character on MySQL
// (unless NO_BACKSLASH_ESCAPES is set), so ESCAPE '\' does not survive the
// trip — '!' is a valid single-character escape on SQLite, MySQL and
// PostgreSQL alike and is unambiguous in a literal.
const likeEscapeChar = "!"

// escapeLikePattern neutralises the LIKE wildcards (% and _) and the escape
// character itself in a user-supplied search term, so the term matches
// literally instead of acting as a pattern. Without it, searching for "%"
// returned every row and "_" matched any single character. The caller must
// pair the result with LIKE ... ESCAPE '<likeEscapeChar>'.
func escapeLikePattern(s string) string {
	esc := likeEscapeChar
	s = strings.ReplaceAll(s, esc, esc+esc)
	s = strings.ReplaceAll(s, "%", esc+"%")
	s = strings.ReplaceAll(s, "_", esc+"_")
	return s
}

// buildSearchLikeWhere builds a SQL WHERE fragment that matches a search term
// against one or more columns using case-insensitive LIKE. Column names must be
// chosen by the caller and are never derived from user input. The term's LIKE
// wildcards are neutralised (see escapeLikePattern) so "%" or "_" in user
// input match literally. Returns an empty string when search is empty.
func buildSearchLikeWhere(search string, columns ...string) (string, []any) {
	search = strings.TrimSpace(search)
	if search == "" || len(columns) == 0 {
		return "", nil
	}
	pattern := "%" + strings.ToLower(escapeLikePattern(search)) + "%"
	params := make([]any, 0, len(columns))
	var b strings.Builder
	b.WriteString("(")
	for i, col := range columns {
		if i > 0 {
			b.WriteString(" OR ")
		}
		b.WriteString("LOWER(" + col + ") LIKE ? ESCAPE '" + likeEscapeChar + "'")
		params = append(params, pattern)
	}
	b.WriteString(")")
	return b.String(), params
}
func (h *Handler) ListZones(w http.ResponseWriter, r *http.Request) {
	user := middleware.GetUser(r)

	zones, err := h.PDNS.ListZonesWithInfo(r.Context())
	if err != nil {
		h.renderInternalError(w, r, "Failed to fetch zones", err)
		return
	}

	filtered, filterErr := h.filterZonesWithInfoForUser(r, zones)
	if filterErr != nil {
		// A failed zone-access lookup is a database fault, not an empty
		// result: rendering an empty list here would present an outage as
		// "you have no zones". Fail closed WITH a visible error.
		h.renderInternalError(w, r, "Failed to load zone access", filterErr)
		return
	}
	zones = filtered
	if zones == nil {
		zones = []models.ZoneWithInfo{}
	}

	search := strings.TrimSpace(r.URL.Query().Get("search"))
	if search != "" {
		searchLower := strings.ToLower(search)
		var filtered []models.ZoneWithInfo
		for _, z := range zones {
			if strings.Contains(strings.ToLower(z.Zone.Name), searchLower) {
				filtered = append(filtered, z)
			}
		}
		zones = filtered
		if zones == nil {
			zones = []models.ZoneWithInfo{}
		}
	}

	page, perPage := parsePaginationParams(r, 10)
	// Clamp "All" (0) and oversized explicit values to the cap so the
	// per-row action forms of a large zone list cannot be rendered in one
	// request — the same bound as the zone view's record table.
	if perPage == 0 || perPage > zoneViewAllCap {
		perPage = zoneViewAllCap
	}
	paginated, pageInfo := paginate(zones, page, perPage)

	data := map[string]interface{}{
		"Title":    "Zones - " + h.Cfg.Server.AppName,
		"User":     user,
		"Zones":    paginated,
		"PageInfo": pageInfo,
		"AllCap":   zoneViewAllCap,
		"Search":   search,
		"IsAdmin":  user.IsAdmin(),
	}
	h.render(w, r, "zones.html", data)
}

// CreateZonePage renders the zone creation form (GET /zones/new).
func (h *Handler) CreateZonePage(w http.ResponseWriter, r *http.Request) {
	user := middleware.GetUser(r)
	templates, _ := h.getAllTemplates(r.Context())
	data := map[string]interface{}{
		"Title":        "Create Zone - " + h.Cfg.Server.AppName,
		"User":         user,
		"DNSTypes":     []string{"Native", "Master", "Slave", "Producer", "Consumer"},
		"Templates":    templates,
		"TemplateVars": TemplateVariables,
	}
	h.render(w, r, "zone_create.html", data)
}

// CreateZone creates a new PowerDNS zone from form data (POST /zones/create).
//
// Requires admin role. The zone name, kind, and optional comma-separated
// nameservers are submitted via form values.
func (h *Handler) CreateZone(w http.ResponseWriter, r *http.Request) {
	user := middleware.GetUser(r)

	name := strings.TrimSpace(r.FormValue("name"))
	kind := strings.TrimSpace(r.FormValue("kind"))
	nameservers := strings.TrimSpace(r.FormValue("nameservers"))
	masters := strings.TrimSpace(r.FormValue("masters"))

	if name == "" {
		h.renderError(w, r, "Zone name is required")
		return
	}

	if err := validators.ValidateDomainName(name); err != nil {
		h.renderError(w, r, "Invalid zone name: "+err.Error())
		return
	}

	if kind == "" {
		kind = "Native"
	}

	if err := validators.ValidateZoneKind(kind); err != nil {
		h.renderError(w, r, "Invalid zone kind: "+err.Error())
		return
	}

	// Canonicalise the zone name (lowercase + trailing dot) so the user can
	// enter "example.com" without worrying about the trailing dot that
	// PowerDNS requires.
	name = normalizeZoneName(name)

	req := models.ZoneCreateRequest{
		Name: name,
		Kind: kind,
	}

	if nameservers != "" {
		for _, ns := range strings.Split(nameservers, ",") {
			ns = strings.TrimSpace(ns)
			if ns != "" {
				req.Nameservers = append(req.Nameservers, normalizeZoneName(ns))
			}
		}
	}

	if masters != "" {
		for _, m := range strings.Split(masters, ",") {
			m = strings.TrimSpace(m)
			if m != "" {
				req.Masters = append(req.Masters, m)
			}
		}
	}

	// Master addresses and the Slave-needs-masters rule share the service
	// layer's validation with REST and MCP.
	if _, err := dnsops.ValidateZoneCreate(req); err != nil {
		h.renderError(w, r, err.Error())
		return
	}

	// Resolve and validate the template BEFORE creating the zone. A selected
	// template that is not a valid ID, no longer exists, or has no records
	// must fail here — not leave a zone without the records the operator
	// expected and redirect to success.
	var templateRecords []models.ZoneTemplateRecord
	var templateLabel string
	if templateIDStr := strings.TrimSpace(r.FormValue("template_id")); templateIDStr != "" {
		templateID, err := strconv.ParseInt(templateIDStr, 10, 64)
		if err != nil {
			h.renderError(w, r, "Invalid template selection: "+templateIDStr)
			return
		}
		templateLabel = h.getTemplateName(r.Context(), templateID)
		if templateLabel == "" {
			h.renderError(w, r, "Selected template no longer exists. Choose another template and retry.")
			return
		}
		templateRecords, err = h.getTemplateRecords(r.Context(), templateID)
		if err != nil {
			h.renderInternalError(w, r, "Failed to fetch template records", err)
			return
		}
		if len(templateRecords) == 0 {
			h.renderError(w, r, fmt.Sprintf("Template %q has no records. Add records to it or choose another template.", templateLabel))
			return
		}
	}

	zone, err := h.PDNS.CreateZone(r.Context(), req)
	if err != nil {
		h.renderInternalError(w, r, "Failed to create zone", err)
		return
	}

	dnsops.PurgeZoneGroupGrants(r.Context(), h.DB, zone.ID)

	if err := logActivity(r.Context(), h.DB, activityEntry{UserID: user.ID, ZoneID: zone.ID, Action: "create_zone", Details: fmt.Sprintf("Created zone %s (kind: %s)", zone.Name, zone.Kind)}); err != nil {
		logger.Error("failed to log create_zone activity", "zone_id", zone.ID, "error", err)
	}

	// Apply the pre-resolved template records through the dnsops batch write
	// (the same primitives as ApplyTemplateToZone): it owns authorization,
	// the per-zone lock, fetch→merge→dedupe→PATCH and the batch audit row.
	if len(templateRecords) > 0 {
		vars := h.collectTemplateVars(r)
		rrsets, err := h.substituteTemplateRecords(zone.ID, templateLabel, templateRecords, vars)
		if err == nil {
			// SOA-skip policy: the web CreateZone flow always provisions an
			// SOA for the new zone (PowerDNS auto-creates one or the form
			// supplied it), and a zone may hold only one SOA. Drop template
			// SOA RRSets before merging so the provisioned SOA is kept while
			// the template's NS and other records merge alongside the form's
			// records (CreateRecordsBatch appends to existing RRSets).
			filtered := make([]models.RRSet, 0, len(rrsets))
			for _, rr := range rrsets {
				if rr.Type != "SOA" {
					filtered = append(filtered, rr)
				}
			}
			rrsets = filtered
		}
		if err == nil && len(rrsets) > 0 {
			// LUA records carry executable Lua evaluated by PowerDNS: only DNS
			// administrators may write them. Mirror ApplyTemplateToZone's early
			// gate; CreateRecordsBatch repeats it for defence-in-depth.
			for _, rs := range rrsets {
				if luaErr := dnsops.RequireLuaRecordWriter(user, rs.Type); luaErr != nil {
					h.renderErrorStatus(w, r, http.StatusForbidden, "Only DNS administrators can manage LUA records")
					return
				}
			}
			// Template RRSets are in wire form (priority embedded); detach the
			// priority back to read form first, because CreateRecordsBatch's
			// final pass re-embeds it and is not idempotent for MX/SRV.
			templateReadForm := dnsops.SplitEmbeddedPriorities(rrsets)

			// CreateRecordsBatch writes ONE batch journal row carrying the
			// template label and the post-merge record/RRSet counts (with
			// bounded before/after snapshots) — no separate apply_template row.
			// Deliberate scope decision: RRSets whose merged state equals the
			// fetched state are still PATCHed (idempotent REPLACE) and remain
			// in the journal — a full effective-state no-op filter was
			// considered and dropped as disproportionate for this flow.
			audit := dnsops.BatchAudit{
				Action: "create_record",
				Details: func(existing, patch []models.RRSet) string {
					patchRecordCount := 0
					for _, rr := range patch {
						patchRecordCount += len(rr.Records)
					}
					_, oldAffected, oldShown := dnsops.RRSetsBeforeImage(existing, rrsets)
					_, newShown := dnsops.RRSetsAfterImage(patch)
					details := fmt.Sprintf("Applied template %s: %d record(s) across %d record set(s)", templateLabel, patchRecordCount, len(patch))
					if oldShown < oldAffected {
						details += fmt.Sprintf("; before-image limited to first %d of %d affected record set(s)", oldShown, oldAffected)
					}
					if newShown < len(patch) {
						details += fmt.Sprintf("; after-image limited to first %d of %d record set(s)", newShown, len(patch))
					}
					return details
				},
			}
			err = h.Ops.CreateRecordsBatch(r.Context(), user, zone.ID, templateReadForm, nil, audit)
		}
		if err != nil {
			// The zone was created; only the template could not be applied.
			// Map batch service errors the way ApplyTemplateToZone does where
			// they carry a distinct status contract (403 forbidden, 409 lock
			// contention), but keep THIS partial-failure wording for fetch,
			// patch, and merge failures so the operator knows the zone exists.
			if errors.Is(err, dnsops.ErrForbidden) {
				h.renderErrorStatus(w, r, http.StatusForbidden, "You do not have access to this zone")
				return
			}
			var se *dnsops.StageError
			if errors.As(err, &se) && se.Stage == dnsops.StageLock {
				logger.Error("failed to acquire zone lock", "zone_id", zone.ID, "error", err)
				status, msg := zoneLockErrorResponse(err)
				if status == http.StatusConflict {
					http.Error(w, msg, status)
					return
				}
			}
			h.renderInternalError(w, r,
				fmt.Sprintf("Zone %s was created, but applying the template failed. Add records manually.", zone.Name),
				err)
			return
		}
	}

	http.Redirect(w, r, "/zones", http.StatusSeeOther)
}

// DeleteZone deletes a zone by zone_id form value (POST /zones/delete).
//
// Requires admin role.
func (h *Handler) DeleteZone(w http.ResponseWriter, r *http.Request) {
	user := middleware.GetUser(r)

	zoneID := r.FormValue("zone_id")
	if zoneID == "" {
		http.Redirect(w, r, "/zones", http.StatusSeeOther)
		return
	}

	// The form path carries no {zone_id} route segment, so the middleware
	// validation never sees this value. Canonicalize FIRST — NormalizeZoneName
	// trims whitespace and appends the dot, so a whitespace-padded "." would
	// otherwise pass the raw shape check and normalize to the dot-only id
	// down in the service — then reject dot-only / empty-label ids before the
	// PowerDNS URL path is built, where a reverse proxy could resolve the dot
	// segment. The canonical id is also what the service receives, so
	// validation and deletion key on the same spelling.
	zoneID = dnsops.NormalizeZoneName(zoneID)
	if !dnsops.IsValidZoneID(zoneID) {
		h.renderError(w, r, "Invalid zone id")
		return
	}

	if err := h.Ops.DeleteZone(r.Context(), user, zoneID, dnsops.SourceWeb); err != nil {
		h.renderInternalError(w, r, "Failed to delete zone", err)
		return
	}

	http.Redirect(w, r, "/zones", http.StatusSeeOther)
}

// BulkDeleteZones deletes several zones by zone_id (POST /zones/bulk-delete).
//
// Admin-only. The selection arrives as repeated "zone_id" form values (one per
// checked row). PowerDNS exposes no batch delete, so each zone is removed with
// its own DELETE; the operation is best-effort — a failure on one zone does not
// abort the rest, and each successfully removed zone gets its own 'delete_zone'
// activity log entry (keyed by zone_id) so the zone-scoped activity view stays
// correct. Returns JSON {deleted, failed} for the AJAX toolbar.
func (h *Handler) BulkDeleteZones(w http.ResponseWriter, r *http.Request) {
	user := middleware.GetUser(r)

	if err := r.ParseForm(); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Invalid form data"})
		return
	}

	// Dedupe while preserving order so a duplicated checkbox value can't double-
	// delete or double-log.
	seen := make(map[string]struct{})
	var zoneIDs []string
	for _, id := range r.PostForm["zone_id"] {
		// NormalizeZoneName trims whitespace; empty input stays empty.
		id = dnsops.NormalizeZoneName(id)
		if id == "" {
			continue
		}
		// Form-supplied ids skip the {zone_id} middleware validation: reject
		// dot-only / empty-label ids instead of building a traversal-looking
		// PowerDNS path for them. One invalid value fails the whole request —
		// silently skipping it would delete an unintended subset.
		if !dnsops.IsValidZoneID(id) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Invalid zone id"})
			return
		}
		// Canonicalise before the seen-map check so "example.com" and
		// "Example.COM." dedupe to one delete keyed on the canonical ID.
		if _, ok := seen[id]; ok {
			continue
		}
		seen[id] = struct{}{}
		zoneIDs = append(zoneIDs, id)
	}

	if len(zoneIDs) == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "No zones selected"})
		return
	}

	deleted := 0
	var failed []string
	for _, zoneID := range zoneIDs {
		if err := h.Ops.DeleteZone(r.Context(), user, zoneID, dnsops.SourceWeb); err != nil {
			logger.Error("bulk delete zone failed", "zone_id", zoneID, "error", err)
			failed = append(failed, zoneID)
			continue
		}
		deleted++
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"success": true,
		"deleted": deleted,
		"failed":  failed,
	})
}

// fetchResult carries one concurrent fetch's outcome to ViewZone.
type fetchResult[T any] struct {
	value T
	err   error
}

// fetchAsync runs fn in its own goroutine and delivers its result on a
// buffered one-shot channel. The channel has capacity 1 and the goroutine
// sends exactly once and never closes it: the receiver simply reads the
// single value in the order it drains the results, and an early fatal-error
// return leaves the remaining goroutines finishing into their buffered
// channels without blocking.
//
// A panic in fn (nil deref in the PDNS client, JSON decode, …) is recovered,
// logged with the op name and zone ID, and converted into an error carrying
// the zero value — otherwise the receiver would block forever and the panic
// would crash the process (the request-level ErrorHandler middleware does
// not cover spawned goroutines). ViewZone's fatal receivers propagate that
// error to renderInternalError; the degradable receivers read only the value
// (nil on panic), so the section degrades gracefully.
func fetchAsync[T any](op, zoneID string, fn func() (T, error)) <-chan fetchResult[T] {
	ch := make(chan fetchResult[T], 1)
	go func() {
		defer func() {
			if rec := recover(); rec != nil {
				logger.Error("panic in ViewZone goroutine", "op", op, "panic", rec, "zone_id", zoneID)
				var zero T
				ch <- fetchResult[T]{zero, fmt.Errorf("internal error: %v", rec)}
			}
		}()
		v, err := fn()
		ch <- fetchResult[T]{v, err}
	}()
	return ch
}

// ViewZone renders a zone detail page with its records, activity logs, and
// metadata (GET /zones/{zone_id}).
func (h *Handler) ViewZone(w http.ResponseWriter, r *http.Request) {
	user := middleware.GetUser(r)
	zoneID := r.PathValue("zone_id")
	ctx := r.Context()

	// GetZone and ListRecords share the same path dependency (zoneID) but are
	// independent of each other. GetMetadata and ListCryptokeys are also
	// independent. Run all four concurrently to reduce total latency
	// from ~4× RTT to ~1× RTT. GetZone/ListRecords errors are fatal;
	// the degradable fetches swallow fetch errors inside the closure so a
	// failing section never takes the whole page down.
	zoneCh := fetchAsync("GetZone", zoneID, func() (*models.Zone, error) {
		return h.PDNS.GetZone(ctx, zoneID)
	})
	recordsCh := fetchAsync("ListRecords", zoneID, func() ([]models.RRSet, error) {
		return h.PDNS.ListRecords(ctx, zoneID)
	})
	metadataCh := fetchAsync("GetMetadata", zoneID, func() ([]models.Metadata, error) {
		m, _ := h.PDNS.GetMetadata(ctx, zoneID)
		return m, nil
	})
	cryptoCh := fetchAsync("ListCryptokeys", zoneID, func() ([]models.Cryptokey, error) {
		ck, _ := h.PDNS.ListCryptokeys(ctx, zoneID)
		return ck, nil
	})

	zr := <-zoneCh
	if zr.err != nil {
		h.renderInternalError(w, r, "Zone not found", zr.err)
		return
	}
	zone := zr.value

	rr := <-recordsCh
	if rr.err != nil {
		h.renderInternalError(w, r, "Failed to fetch records", rr.err)
		return
	}
	records := rr.value

	metadata := (<-metadataCh).value
	cryptokeys := (<-cryptoCh).value

	search := strings.TrimSpace(r.URL.Query().Get("search"))
	if search != "" {
		searchLower := strings.ToLower(search)
		searchIsAt := search == "@"
		var filtered []models.RRSet
		for _, rrset := range records {
			nameLower := strings.ToLower(rrset.Name)
			if searchIsAt && nameLower == strings.ToLower(zone.Name) {
				filtered = append(filtered, rrset)
				continue
			}
			if !searchIsAt && (strings.Contains(nameLower, searchLower) ||
				strings.Contains(strings.ToLower(rrset.Type), searchLower)) {
				filtered = append(filtered, rrset)
				continue
			}
			if searchIsAt {
				continue
			}
			for _, rec := range rrset.Records {
				if strings.Contains(strings.ToLower(rec.Content), searchLower) {
					filtered = append(filtered, rrset)
					break
				}
			}
		}
		records = filtered
	}

	// Sort records: SOA first, NS second, zone apex next, then alpha by name+type.
	sortZoneRecords(records, zone.Name)

	// Flatten RRSets into individual record rows so that pagination counts
	// rows (what the user actually sees) rather than RRSets. Without this,
	// a zone with 1 SOA + 1 NS RRset (10 records) counts as "2 items" and
	// all 11 rows land on a single page, violating the per-page limit.
	rows := flattenRecords(records)
	recordPage, recordPerPage := parsePaginationParams(r, 10)
	// Clamp "All" (0) and oversized explicit values to the cap so the
	// per-row markup of a large zone cannot be rendered in one request.
	if recordPerPage == 0 || recordPerPage > zoneViewAllCap {
		recordPerPage = zoneViewAllCap
	}
	paginatedRows, recordPageInfo := paginate(rows, recordPage, recordPerPage)

	logPage, logPerPage := parseLogPaginationParams(r, 10)
	// Same clamp as the record table above and the global activity page: an
	// explicit logPerPage over activityLogAllCap must not bypass the cap —
	// only the "All" (logPerPage=0) branch was guarded.
	if logPerPage > activityLogAllCap {
		logPerPage = activityLogAllCap
	}
	logs, logTotal := h.getZoneActivityLogs(r.Context(), zoneID, logPage, logPerPage)
	// Same clamp as getActivityLogs: the zone tab's log pagination shows the
	// page that was fetched, never "page 1000 / 3".
	logPageInfo := pageInfoFromTotal(logTotal, logPage, logPerPage)

	templates, _ := h.getAllTemplates(r.Context())

	data := map[string]interface{}{
		"Title":          zone.Name + " - " + h.Cfg.Server.AppName,
		"User":           user,
		"Zone":           zone,
		"Records":        paginatedRows,
		"RecordPageInfo": recordPageInfo,
		"RecordAllCap":   zoneViewAllCap,
		"Search":         search,
		"MetaData":       metadata,
		"Logs":           logs,
		"LogPageInfo":    logPageInfo,
		"MetaKinds":      GetMetadataKinds(),
		"IsAdmin":        user.IsAdmin(),
		"Templates":      templates,
		"TemplateVars":   TemplateVariables,
		"Cryptokeys":     cryptokeys,
		"DNSSECAlgos":    GetDNSSECAlgorithms(),
	}
	h.render(w, r, "zone_view.html", data)
}

// RectifyZone triggers DNSSEC rectification for a zone (POST /zones/{zone_id}/rectify).
//
// Requires admin role. After rectification, redirects back to the zone view.
func (h *Handler) RectifyZone(w http.ResponseWriter, r *http.Request) {
	user := middleware.GetUser(r)

	zoneID := r.PathValue("zone_id")
	if err := h.PDNS.RectifyZone(r.Context(), zoneID); err != nil {
		h.renderInternalError(w, r, "Rectify failed", err)
		return
	}

	if err := logActivity(r.Context(), h.DB, activityEntry{UserID: user.ID, ZoneID: zoneID, Action: "rectify_zone", Details: fmt.Sprintf("Rectified zone %s", zoneID)}); err != nil {
		logger.Error("failed to log rectify_zone activity", "zone_id", zoneID, "error", err)
	}

	zoneRedirect(w, r, zoneID, "")
}

// NotifyZone sends a NOTIFY message to slave servers for a zone (POST /zones/{zone_id}/notify).
//
// Requires admin role. Redirects back to the zone view after completion.
func (h *Handler) NotifyZone(w http.ResponseWriter, r *http.Request) {
	user := middleware.GetUser(r)

	zoneID := r.PathValue("zone_id")
	if err := h.PDNS.NotifySlaves(r.Context(), zoneID); err != nil {
		h.renderInternalError(w, r, "Notify failed", err)
		return
	}

	if err := logActivity(r.Context(), h.DB, activityEntry{UserID: user.ID, ZoneID: zoneID, Action: "notify_zone", Details: fmt.Sprintf("Sent NOTIFY for zone %s", zoneID)}); err != nil {
		logger.Error("failed to log notify_zone activity", "zone_id", zoneID, "error", err)
	}

	zoneRedirect(w, r, zoneID, "")
}

// CreateMetadata creates a zone metadata entry (POST /zones/{zone_id}/metadata/create).
//
// Requires admin role. The kind and values are submitted via form values.
// Redirects back to the zone view on success.
func (h *Handler) CreateMetadata(w http.ResponseWriter, r *http.Request) {
	zoneID := r.PathValue("zone_id")
	kind := strings.TrimSpace(r.FormValue("kind"))
	valuesRaw := strings.TrimSpace(r.FormValue("values"))

	if kind == "" {
		h.renderError(w, r, "Metadata kind is required")
		return
	}
	if err := validators.ValidateMetadataKind(kind); err != nil {
		h.renderError(w, r, "Invalid metadata kind: "+err.Error())
		return
	}
	if valuesRaw == "" {
		h.renderError(w, r, "At least one value is required")
		return
	}

	var values []string
	for _, v := range strings.Split(valuesRaw, "\n") {
		v = strings.TrimSpace(v)
		if v != "" {
			values = append(values, v)
		}
	}

	if len(values) == 0 {
		h.renderError(w, r, "At least one non-empty value is required")
		return
	}

	meta := models.Metadata{
		Kind:     kind,
		Metadata: values,
	}

	if err := h.PDNS.SetMetadata(r.Context(), zoneID, meta); err != nil {
		h.renderInternalError(w, r, "Failed to set metadata", err)
		return
	}

	user := middleware.GetUser(r)
	if err := logActivity(r.Context(), h.DB, activityEntry{UserID: user.ID, ZoneID: zoneID, Action: "create_metadata", Details: fmt.Sprintf("Set metadata %s on zone %s", kind, zoneID)}); err != nil {
		logger.Error("failed to log create_metadata activity", "zone_id", zoneID, "kind", kind, "error", err)
	}

	zoneRedirect(w, r, zoneID, "")
}

// DeleteMetadata removes a zone metadata entry (POST /zones/{zone_id}/metadata/delete).
//
// Requires admin role. The kind is submitted via form value.
// Redirects back to the zone view on success.
func (h *Handler) DeleteMetadata(w http.ResponseWriter, r *http.Request) {
	zoneID := r.PathValue("zone_id")
	kind := strings.TrimSpace(r.FormValue("kind"))

	if kind == "" {
		h.renderError(w, r, "Metadata kind is required")
		return
	}
	// Same whitelist as CreateMetadata: the kind goes straight into the
	// PowerDNS path, and a delete must not accept input a create would
	// refuse.
	if err := validators.ValidateMetadataKind(kind); err != nil {
		h.renderError(w, r, "Invalid metadata kind: "+err.Error())
		return
	}

	if err := h.PDNS.DeleteMetadata(r.Context(), zoneID, kind); err != nil {
		h.renderInternalError(w, r, "Failed to delete metadata", err)
		return
	}

	user := middleware.GetUser(r)
	if err := logActivity(r.Context(), h.DB, activityEntry{UserID: user.ID, ZoneID: zoneID, Action: "delete_metadata", Details: fmt.Sprintf("Deleted metadata %s from zone %s", kind, zoneID)}); err != nil {
		logger.Error("failed to log delete_metadata activity", "zone_id", zoneID, "kind", kind, "error", err)
	}

	zoneRedirect(w, r, zoneID, "")
}

func (h *Handler) getZoneActivityLogs(ctx context.Context, zoneID string, page, perPage int) ([]models.ActivityLog, int) {
	var total int
	if err := h.DB.QueryRowContext(ctx,
		"SELECT COUNT(*) FROM activity_logs WHERE zone_id = ?", zoneID,
	).Scan(&total); err != nil {
		logger.Error("failed to count zone activity logs", "zone_id", zoneID, "error", err)
		return nil, 0
	}

	offset := 0
	limit := perPage
	if perPage > 0 {
		// Clamp before the offset math — same rationale as getActivityLogs:
		// an unclamped page can overflow (page-1)*perPage and the UI would
		// render "page 1000 / 3".
		page = clampPageToTotal(page, perPage, total)
		offset = (page - 1) * perPage
		limit = perPage
	}

	var query string
	var args []interface{}
	if perPage > 0 {
		query = `SELECT al.id, al.user_id, al.zone_id, al.action, al.details, al.old_value, al.new_value, al.created_at, u.username
		 FROM activity_logs al
		 LEFT JOIN users u ON al.user_id = u.id
		 WHERE al.zone_id = ?
		 ORDER BY al.created_at DESC
		 LIMIT ? OFFSET ?`
		args = append(args, zoneID, limit, offset)
	} else {
		query = `SELECT al.id, al.user_id, al.zone_id, al.action, al.details, al.old_value, al.new_value, al.created_at, u.username
		 FROM activity_logs al
		 LEFT JOIN users u ON al.user_id = u.id
		 WHERE al.zone_id = ?
		 ORDER BY al.created_at DESC
		 LIMIT ?`
		args = append(args, zoneID, activityLogAllCap)
	}

	rows, err := h.DB.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, 0
	}
	defer rows.Close()

	var logs []models.ActivityLog
	for rows.Next() {
		var log models.ActivityLog
		var username sql.NullString
		if err := rows.Scan(&log.ID, &log.UserID, &log.ZoneID, &log.Action, &log.Details, &log.OldValue, &log.NewValue, &log.CreatedAt, &username); err != nil {
			logger.Error("failed to scan activity log row", "zone_id", zoneID, "error", err)
			continue
		}
		log.Username = username.String
		logs = append(logs, log)
	}
	if err := rows.Err(); err != nil {
		logger.Error("rows iteration error for zone activity logs", "zone_id", zoneID, "error", err)
	}
	return logs, total
}

// renderError writes the given message with HTTP 400 (Bad Request), the
// right status for the validation/bad-input cases that make up most callers.
// Use renderErrorStatus for not-found (404) or other statuses.
func (h *Handler) renderError(w http.ResponseWriter, r *http.Request, msg string) {
	h.renderErrorStatus(w, r, http.StatusBadRequest, msg)
}

// renderErrorStatus renders the error page with the given HTTP status.
// Content-Type and Cache-Control: no-store are set BEFORE anything commits,
// so both headers reach the wire (an error page is dynamic and user-scoped
// exactly like a normal page, and must not be cacheable). The template is
// rendered into a buffer first: if it fails, nothing is committed yet, so the
// client gets a clean 500 instead of the intended status with a mismatched
// body.
func (h *Handler) renderErrorStatus(w http.ResponseWriter, r *http.Request, status int, msg string) {
	// Set Content-Type explicitly: once WriteHeader is called the body write
	// no longer triggers content sniffing.
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	data := map[string]interface{}{
		"Title":   "Error - " + h.Cfg.Server.AppName,
		"Message": msg,
		// BackURL sends the user back to where they came from (the form/page
		// that triggered the error) rather than always dumping them on the
		// dashboard.
		"BackURL": backURL(r),
	}
	buf, ok := h.renderData(r, "error.html", data)
	if !ok {
		// Headers are not committed yet, so this is a clean 500 — no
		// superfluous WriteHeader.
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}
	w.WriteHeader(status)
	// #nosec G104 -- writing the fully-rendered error page to the
	// ResponseWriter; an error here only means the client went away
	// mid-transfer.
	_, _ = w.Write(buf)
}

// backURL returns a safe same-origin URL to send the user back to after an
// error: the request Referer when it points at this site, otherwise the
// dashboard. Only the path and query of the Referer are reused, so a crafted
// Referer can never produce an off-site (open-redirect) link. An empty,
// unparsable, cross-host, non-rooted, or protocol-relative Referer path
// (leading "//" — or "/\", which browsers normalize to "//") falls back to
// /dashboard.
func backURL(r *http.Request) string {
	const fallback = "/dashboard"
	ref := r.Referer()
	if ref == "" {
		return fallback
	}
	u, err := url.Parse(ref)
	if err != nil {
		return fallback
	}
	// Reject cross-origin referers to block an open redirect via a forged
	// Referer header. An empty Host covers same-origin relative referers.
	if u.Host != "" && u.Host != r.Host {
		return fallback
	}
	if !strings.HasPrefix(u.Path, "/") {
		return fallback
	}
	// A same-host Referer can still carry a path like "//evil.com/x" or
	// "/\evil.com/x" (browsers normalize "\" to "/"). Reused verbatim in the
	// error page's href it would be a protocol-relative — off-site — link.
	if strings.HasPrefix(u.Path, "//") || strings.HasPrefix(u.Path, `/\`) {
		return fallback
	}
	back := u.Path
	if u.RawQuery != "" {
		back += "?" + u.RawQuery
	}
	return back
}

// sortZoneRecords orders RRSets for display: SOA first, NS second, zone apex
// next, then alphabetically by name and finally by type. The comparator is a
// strict weak ordering: two records of the same priority are resolved by
// name+type, never by returning true in both directions.
func sortZoneRecords(records []models.RRSet, zoneName string) {
	sort.SliceStable(records, func(i, j int) bool {
		a, b := records[i], records[j]

		if a.Type == "SOA" && b.Type != "SOA" {
			return true
		}
		if b.Type == "SOA" && a.Type != "SOA" {
			return false
		}
		if a.Type == "NS" && b.Type != "NS" {
			return true
		}
		if b.Type == "NS" && a.Type != "NS" {
			return false
		}
		aIsApex := a.Name == zoneName
		bIsApex := b.Name == zoneName
		if aIsApex && !bIsApex {
			return true
		}
		if !aIsApex && bIsApex {
			return false
		}
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		return a.Type < b.Type
	})
}

// GetRecordTypes returns the list of record types supported for creation.
// The canonical list lives in the dnsops service layer (dnsops.RecordTypes)
// so the REST API and the MCP tools expose the same surface.
func GetRecordTypes() []string {
	return dnsops.RecordTypes()
}

// GetMetadataKinds returns the list of common PowerDNS zone metadata kinds.
func GetMetadataKinds() []string {
	return []string{
		"ALLOW-AXFR-FROM",
		"ALLOW-DNSUPDATE-FROM",
		"ALSO-NOTIFY",
		"AXFR-MASTER-TSIG",
		"AXFR-SOURCE",
		"FORWARD-DNSSEC",
		"GSS-ACCEPTOR-PRINCIPAL",
		"GSS-ALLOW-AXFR-PRINCIPALS",
		"IXFR",
		"LUA-AXFR-SCRIPT",
		"NOTIFY-DNSUPDATE",
		"NSEC3NARROW",
		"NSEC3PARAM",
		"PRESIGNED",
		"PUBLISH-CDNSKEY",
		"PUBLISH-CDS",
		"SOA-EDIT",
		"SOA-EDIT-API",
		"SOA-EDIT-DNSUPDATE",
		"TSIG-ALLOW-AXFR",
		"TSIG-ALLOW-DNSUPDATE",
	}
}
