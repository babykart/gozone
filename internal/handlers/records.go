package handlers

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/babykart/gozone/internal/dnsops"
	"github.com/babykart/gozone/internal/logger"
	"github.com/babykart/gozone/internal/middleware"
	"github.com/babykart/gozone/internal/models"
	"github.com/babykart/gozone/internal/pdns"
	"github.com/babykart/gozone/internal/validators"
)

// defaultRecordTTL is applied when a record is created without an explicit
// TTL preference (empty form field) and no existing RRSet TTL can be
// inherited.
// defaultRecordTTL mirrors dnsops.DefaultRecordTTL (the service layer owns
// the value; the web write paths resolve TTLs the same way the service
// does).
const defaultRecordTTL = dnsops.DefaultRecordTTL

// CreateRecordPage renders the record creation form for a zone (GET /zones/{zone_id}/records/new).
func (h *Handler) CreateRecordPage(w http.ResponseWriter, r *http.Request) {
	user := middleware.GetUser(r)
	zoneID := r.PathValue("zone_id")

	zone, err := h.PDNS.GetZone(r.Context(), zoneID)
	if err != nil {
		status, msg := pdnsPageStatus(err, "Zone not found")
		h.renderErrorStatus(w, r, status, msg)
		return
	}

	data := map[string]interface{}{
		"Title":       "Add Record - " + zone.Name + " - " + h.Cfg.Server.AppName,
		"User":        user,
		"Zone":        zone,
		"RecordTypes": GetRecordTypes(),
	}
	h.render(w, r, "record_create.html", data)
}

// CreateRecord creates a DNS record in a zone from form data (POST /zones/{zone_id}/records/create).
//
// Accepts name, type, content, ttl, and priority form values. An empty TTL
// means "no preference": when the record merges into an existing RRSet the
// RRSet's current TTL is kept (adding a sibling record must not silently
// rewrite it), and for a brand-new RRSet the 3600 default applies — the
// service resolves the TTL, so a deliberately no-cache (TTL 0) RRSet stays 0
// instead of jumping to the default. An explicit TTL is applied as submitted,
// including on a merge.
//
// The handler only parses and validates the form; the fetch→merge→normalise→
// dedup→PATCH sequence and the audit trail live in the dnsops service so the
// web write converges with the REST/MCP ones (same lock, same wire content,
// same "via Web" audit label).
func (h *Handler) CreateRecord(w http.ResponseWriter, r *http.Request) {
	user := middleware.GetUser(r)
	zoneID := r.PathValue("zone_id")

	name := strings.TrimSpace(r.FormValue("name"))
	recordType := canonicalRecordType(r.FormValue("type"))
	content := strings.TrimSpace(r.FormValue("content"))
	ttlStr := strings.TrimSpace(r.FormValue("ttl"))
	priorityStr := strings.TrimSpace(r.FormValue("priority"))

	// An empty TTL means "no preference" (kept as 0 until the service
	// resolves it); an explicit non-numeric or non-positive value is
	// rejected so the activity log records what the user actually typed,
	// not a silent substitution.
	ttl := 0
	if ttlStr != "" {
		v, err := strconv.Atoi(ttlStr)
		if err != nil || v <= 0 || v > validators.MaxRecordTTL {
			h.renderError(w, r, "Invalid TTL: must be a positive integer not exceeding "+strconv.Itoa(validators.MaxRecordTTL))
			return
		}
		ttl = v
	}

	priority := 0
	if priorityStr != "" {
		v, err := strconv.Atoi(priorityStr)
		if err != nil || v < 0 {
			h.renderError(w, r, "Invalid priority: must be a non-negative integer")
			return
		}
		priority = v
	}

	if name == "" || recordType == "" || content == "" {
		zoneRedirect(w, r, zoneID, "/records/new")
		return
	}

	name = normalizeRecordName(name, zoneID)

	if err := validators.ValidateRecordName(name); err != nil {
		h.renderError(w, r, "Invalid record name: "+err.Error())
		return
	}

	if err := validators.ValidateRecordType(recordType); err != nil {
		h.renderError(w, r, "Invalid record type: "+err.Error())
		return
	}

	if err := validators.ValidateRecordContent(recordType, content); err != nil {
		h.renderError(w, r, "Invalid record content: "+err.Error())
		return
	}

	if err := validators.ValidateRecordPriority(recordType, priority); err != nil {
		h.renderError(w, r, "Invalid priority: "+err.Error())
		return
	}

	rrset := models.RRSet{
		Name:     name,
		Type:     recordType,
		TTL:      ttl,
		Records:  []models.RecordInfo{{Content: content, Priority: priority, Disabled: false}},
		Comments: buildCommentPatch(r.FormValue("comment"), r.FormValue("comment_clear") == "1" || r.FormValue("comment_clear") == "true"),
	}

	if err := h.Ops.CreateRecord(r.Context(), user, zoneID, rrset, dnsops.SourceWeb); err != nil {
		h.renderRecordServiceError(w, r, err, "create")
		return
	}

	zoneRedirect(w, r, zoneID, "")
}

// EditRecordPage renders the record edit form (GET /zones/{zone_id}/records/edit?name=...&type=...&content=...&priority=...).
//
// The RRSet to edit is identified by the "name" and "type" query parameters;
// "content" and "priority" pick the specific record within a multi-record
// RRSet (they are what the per-row "Edit page" link on the zone view carries,
// so the dedicated page works without JavaScript and edits the row the user
// clicked, not the first record of the set). Without "content" the first
// record is edited, matching the historical behaviour.
func (h *Handler) EditRecordPage(w http.ResponseWriter, r *http.Request) {
	user := middleware.GetUser(r)
	zoneID := r.PathValue("zone_id")
	recordQuery := r.URL.Query()

	recordName := recordQuery.Get("name")
	recordType := canonicalRecordType(recordQuery.Get("type"))
	recordContent := recordQuery.Get("content")
	recordPriority, _ := strconv.Atoi(recordQuery.Get("priority"))

	zone, err := h.PDNS.GetZone(r.Context(), zoneID)
	if err != nil {
		status, msg := pdnsPageStatus(err, "Zone not found")
		h.renderErrorStatus(w, r, status, msg)
		return
	}

	records, err := h.PDNS.ListRecords(r.Context(), zoneID)
	if err != nil {
		status, msg := pdnsPageStatus(err, "Record not found")
		h.renderErrorStatus(w, r, status, msg)
		return
	}

	var targetRRSet *models.RRSet
	for _, rr := range records {
		if dnsops.RRSetsMatch(rr.Name, rr.Type, recordName, recordType) {
			targetRRSet = &rr
			break
		}
	}

	if targetRRSet == nil {
		h.renderErrorStatus(w, r, http.StatusNotFound, "Record not found")
		return
	}

	// Pick the record within the RRSet. The identity is the displayed
	// content + priority (what the zone-view row link submits); a content
	// parameter that matches nothing means the link is stale (the record
	// changed since the page was rendered) — refuse rather than silently
	// editing another member of the set.
	targetIdx := 0
	if recordContent != "" {
		targetIdx = -1
		for i, rec := range targetRRSet.Records {
			if rec.Content == recordContent && rec.Priority == recordPriority {
				targetIdx = i
				break
			}
		}
		if targetIdx < 0 {
			h.renderErrorStatus(w, r, http.StatusNotFound, "Record not found")
			return
		}
	}

	data := map[string]interface{}{
		"Title":       "Edit Record - " + zone.Name + " - " + h.Cfg.Server.AppName,
		"User":        user,
		"Zone":        zone,
		"Record":      targetRRSet,
		"Target":      targetRRSet.Records[targetIdx],
		"RecordTypes": GetRecordTypes(),
	}
	h.render(w, r, "record_edit.html", data)
}

// UpdateRecord replaces a DNS record in a zone from form data (POST /zones/{zone_id}/records/update).
//
// The edit is identified by original_content + original_priority (the
// before-image the client rendered); the service merges it into the live
// RRSet, preserving any sibling records, and refuses with a conflict when the
// before-image no longer matches. The handler only parses and validates the
// form — the lock, fetch, merge, PATCH and audit live in the dnsops service.
func (h *Handler) UpdateRecord(w http.ResponseWriter, r *http.Request) {
	user := middleware.GetUser(r)
	zoneID := r.PathValue("zone_id")

	in, verr := buildEditRecordInput(r)
	if verr != nil {
		h.renderError(w, r, verr.Message)
		return
	}

	if _, _, err := h.Ops.EditRecord(r.Context(), user, zoneID, in, dnsops.SourceWeb); err != nil {
		h.renderRecordServiceError(w, r, err, "update")
		return
	}

	zoneRedirect(w, r, zoneID, "")
}

// InlineUpdateRecord updates a record via AJAX and returns JSON (POST /zones/{zone_id}/records/inline-update).
//
// Same delegation contract as UpdateRecord (see there); the JSON response
// echoes the saved record in the display form the zone view rows use
// (SplitPriority applied), not the wire form that was PATCHed — the inline
// editor resyncs data-original-content/priority and its Delete form from this
// value.
func (h *Handler) InlineUpdateRecord(w http.ResponseWriter, r *http.Request) {
	user := middleware.GetUser(r)
	zoneID := r.PathValue("zone_id")

	in, verr := buildEditRecordInput(r)
	if verr != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": verr.Message})
		return
	}

	newRRSet, updated, err := h.Ops.EditRecord(r.Context(), user, zoneID, in, dnsops.SourceWeb)
	if err != nil {
		h.writeRecordServiceErrorJSON(w, r, err)
		return
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"success": true,
		"record":  newRRSet,
		"updated": updated,
	})
}

// recordValidationError marks an input validation failure so callers can
// choose the appropriate response format (HTML page vs JSON).
type recordValidationError struct {
	Message string
}

func (e *recordValidationError) Error() string { return e.Message }

// pdnsPlainStatus maps a PowerDNS failure to a non-500 status and a plain
// user-facing message for the {"error": ...} JSON endpoints (inline edit,
// bulk delete — bodies consumed by app.js, not the REST error envelope). It
// mirrors pdnsErrorStatus but carries a message instead of an error code.
// ok=false means the error is not a recognized PowerDNS category: the caller
// answers its own 500.
func pdnsPlainStatus(err error) (int, string, bool) {
	switch {
	case errors.Is(err, pdns.ErrNotFound):
		return http.StatusNotFound, "Zone or record not found", true
	case errors.Is(err, pdns.ErrValidation):
		return http.StatusBadRequest, "PowerDNS rejected one or more records as invalid.", true
	case errors.Is(err, pdns.ErrConflict):
		return http.StatusConflict, "PowerDNS reported a conflict for the requested change.", true
	case errors.Is(err, pdns.ErrUnauthorized):
		return http.StatusBadGateway, "PowerDNS rejected the operation: its API credentials configured on this server are invalid.", true
	case errors.Is(err, pdns.ErrLuaUpdatesDisabled):
		return http.StatusBadRequest, "LUA record updates are disabled on the PowerDNS server.", true
	default:
		return 0, "", false
	}
}

// buildEditRecordInput parses and validates a record update request into the
// dnsops.EditRecordInput the service applies: the submitted RRSet carries the
// one edited record (content, priority, disabled flag, comments patch) and
// OriginalContent/OriginalPriority identify the record it replaces (empty
// content designates a create-through-edit). All failures are
// *recordValidationError so both callers (HTML page and JSON inline editor)
// can answer 400 without contacting PowerDNS.
func buildEditRecordInput(r *http.Request) (dnsops.EditRecordInput, *recordValidationError) {
	zoneID := r.PathValue("zone_id")

	name, recordType, content, ttl, priority, disabled, err := parseRecordForm(r)
	if err != nil {
		// parseRecordForm returns *recordValidationError for bad TTL/priority;
		// pass it through so the caller renders a 400 rather than wrapping it
		// into a generic error that would render as a 500.
		if ve, ok := err.(*recordValidationError); ok {
			return dnsops.EditRecordInput{}, ve
		}
		return dnsops.EditRecordInput{}, &recordValidationError{Message: err.Error()}
	}
	if name == "" || recordType == "" || content == "" {
		return dnsops.EditRecordInput{}, &recordValidationError{Message: "Name, type, and content are required"}
	}

	originalContent := strings.TrimSpace(r.FormValue("original_content"))
	// An empty original_priority is legal (records without a priority);
	// only a non-empty value that fails to parse is an error.
	originalPriority := 0
	if s := strings.TrimSpace(r.FormValue("original_priority")); s != "" {
		v, err := strconv.Atoi(s)
		if err != nil {
			return dnsops.EditRecordInput{}, &recordValidationError{Message: "Invalid original priority value"}
		}
		originalPriority = v
	}

	name = normalizeRecordName(name, zoneID)

	if err := validators.ValidateRecordName(name); err != nil {
		return dnsops.EditRecordInput{}, &recordValidationError{Message: "Invalid record name: " + err.Error()}
	}

	if err := validators.ValidateRecordType(recordType); err != nil {
		return dnsops.EditRecordInput{}, &recordValidationError{Message: "Invalid record type: " + err.Error()}
	}

	if err := validators.ValidateRecordContent(recordType, content); err != nil {
		return dnsops.EditRecordInput{}, &recordValidationError{Message: "Invalid record content: " + err.Error()}
	}

	if err := validators.ValidateRecordPriority(recordType, priority); err != nil {
		return dnsops.EditRecordInput{}, &recordValidationError{Message: "Invalid priority: " + err.Error()}
	}

	return dnsops.EditRecordInput{
		RRSet: models.RRSet{
			Name:     name,
			Type:     recordType,
			TTL:      ttl,
			Records:  []models.RecordInfo{{Content: content, Priority: priority, Disabled: disabled}},
			Comments: buildCommentPatch(r.FormValue("comment"), r.FormValue("comment_clear") == "1"),
		},
		OriginalContent:  originalContent,
		OriginalPriority: originalPriority,
	}, nil
}

// renderRecordServiceError maps a dnsops service error from the web record
// write paths onto the HTML error responses. action names the operation for
// the fallback 500 message ("create"/"update").
func (h *Handler) renderRecordServiceError(w http.ResponseWriter, r *http.Request, err error, action string) {
	// A stale before-image is the only conflict that reloads the page:
	// retryable 409s (zone busy, PowerDNS conflicts) deliberately omit the
	// flag so the operator keeps their edits on screen.
	var ce *dnsops.RecordConflictError
	if errors.As(err, &ce) {
		h.renderErrorStatus(w, r, http.StatusConflict, ce.Message)
		return
	}
	var pe *dnsops.PriorityConflictError
	if errors.As(err, &pe) {
		h.renderError(w, r, pe.Error())
		return
	}
	switch {
	case errors.Is(err, dnsops.ErrForbidden):
		h.renderErrorStatus(w, r, http.StatusForbidden, "You do not have access to this zone")
	case errors.Is(err, dnsops.ErrZoneBusy):
		h.renderErrorStatus(w, r, http.StatusConflict, "The zone is busy with another operation. Retry in a moment.")
	default:
		var se *dnsops.StageError
		if errors.As(err, &se) && se.Stage == dnsops.StageZoneAccess {
			h.renderInternalError(w, r, "Zone access check failed", err)
			return
		}
		// A PowerDNS category error (e.g. the zone vanished mid-edit)
		// carries its own status instead of a blanket 500.
		if status, msg, ok := pdnsPlainStatus(err); ok {
			h.renderErrorStatus(w, r, status, msg)
			return
		}
		h.renderInternalError(w, r, "Failed to "+action+" record", err)
	}
}

// writeRecordServiceErrorJSON is the JSON twin of renderRecordServiceError
// for the inline editor: a stale before-image answers 409 with reload=true
// (the only 409 that authorizes the client to resync the page); everything
// else follows the same status mapping in {"error": ...} shape.
func (h *Handler) writeRecordServiceErrorJSON(w http.ResponseWriter, r *http.Request, err error) {
	var ce *dnsops.RecordConflictError
	if errors.As(err, &ce) {
		writeJSON(w, http.StatusConflict, map[string]string{"error": ce.Message, "reload": "true"})
		return
	}
	var pe *dnsops.PriorityConflictError
	if errors.As(err, &pe) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": pe.Error()})
		return
	}
	switch {
	case errors.Is(err, dnsops.ErrForbidden):
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "You do not have access to this zone"})
	case errors.Is(err, dnsops.ErrZoneBusy):
		writeJSON(w, http.StatusConflict, map[string]string{"error": "The zone is busy with another operation. Retry in a moment."})
	default:
		var se *dnsops.StageError
		if errors.As(err, &se) && se.Stage == dnsops.StageZoneAccess {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "Zone access check failed"})
			return
		}
		if status, msg, ok := pdnsPlainStatus(err); ok {
			writeJSON(w, status, map[string]string{"error": msg})
			return
		}
		logger.Error("InlineUpdateRecord: service error", "zone_id", r.PathValue("zone_id"), "error", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "Failed to update record"})
	}
}

// BatchCreateRecords creates multiple DNS records in a zone (POST /zones/{zone_id}/records/batch-create).
//
// The flow is split into three focused helpers so the handler stays a short,
// readable outline:
//   - collectBatchRows parses and validates the parallel form arrays;
//   - mergeBatchRRSets merges the new rows into the existing RRSets by name+type;
//   - finalizeBatchRRSets normalises content, deduplicates and assembles comments.
func (h *Handler) BatchCreateRecords(w http.ResponseWriter, r *http.Request) {
	user := middleware.GetUser(r)
	zoneID := r.PathValue("zone_id")

	// Serialize the fetch→merge→PATCH sequence against concurrent writers on
	// the same zone, including writers served by another GoZone instance.
	release, ok := h.lockZone(w, r, zoneID)
	if !ok {
		return
	}
	defer release()

	if err := r.ParseForm(); err != nil {
		zoneRedirect(w, r, zoneID, "/records/new")
		return
	}

	if len(r.PostForm["name"]) == 0 || len(r.PostForm["type"]) == 0 || len(r.PostForm["content"]) == 0 {
		h.renderError(w, r, "At least one record is required")
		return
	}

	rrsets, logEntries, pendingComments, err := collectBatchRows(
		r.PostForm["name"], r.PostForm["type"], r.PostForm["content"],
		r.PostForm["ttl"], r.PostForm["priority"],
		r.PostForm["comment"], r.PostForm["comment_clear"],
		zoneID,
	)
	if err != nil {
		h.renderError(w, r, err.Error())
		return
	}
	if len(rrsets) == 0 {
		h.renderError(w, r, "No valid records to create")
		return
	}

	// LUA records carry executable Lua evaluated by PowerDNS: only DNS
	// administrators may write them. This direct path bypasses the dnsops
	// service, so the gate runs here — before any PowerDNS call — with the
	// same 403 shape renderRecordServiceError produces for ErrForbidden.
	for _, rrset := range rrsets {
		if err := dnsops.RequireLuaRecordWriter(user, rrset.Type); err != nil {
			h.renderErrorStatus(w, r, http.StatusForbidden, "Only DNS administrators can manage LUA records")
			return
		}
	}

	existing, err := h.PDNS.ListRecords(r.Context(), zoneID)
	if err != nil {
		h.renderInternalError(w, r, "Failed to fetch existing records", err)
		return
	}

	mergedMap, err := mergeBatchRRSets(rrsets, existing, false)
	if err != nil {
		h.renderError(w, r, err.Error())
		return
	}
	merged, err := finalizeBatchRRSets(mergedMap, pendingComments, false)
	if err != nil {
		h.renderError(w, r, err.Error())
		return
	}

	if err := h.PDNS.CreateRecords(r.Context(), zoneID, merged); err != nil {
		h.renderInternalError(w, r, "Failed to create records", err)
		return
	}

	// A single summary entry instead of one activity_logs row per form row —
	// the same write-amplification fix as the zone import: each row was its
	// own implicit transaction, and a large batch serialized the whole
	// application behind the loop on SQLite's single connection. The summary
	// counts records after merge/dedup (what PowerDNS actually received)
	// alongside the submitted row count. The before/after images are bounded
	// snapshots of the touched RRSets: the pre-batch zone state for the
	// submitted keys and the post-merge write payload.
	batchRecordCount := 0
	for _, rr := range merged {
		batchRecordCount += len(rr.Records)
	}
	oldValue, oldAffected, oldShown := rrsetsBeforeImage(existing, rrsets)
	newValue, newShown := rrsetsAfterImage(merged)
	details := fmt.Sprintf("Created %d records across %d record sets (batch of %d rows)", batchRecordCount, len(merged), len(logEntries))
	if oldShown < oldAffected {
		details += fmt.Sprintf("; before-image limited to first %d of %d affected record set(s)", oldShown, oldAffected)
	}
	if newShown < len(merged) {
		details += fmt.Sprintf("; after-image limited to first %d of %d record set(s)", newShown, len(merged))
	}
	if err := logActivity(r.Context(), h.DB, activityEntry{
		UserID:   user.ID,
		ZoneID:   zoneID,
		Action:   "create_record",
		Details:  details,
		OldValue: oldValue,
		NewValue: newValue,
	}); err != nil {
		logger.Error("failed to log create_record activity", "zone_id", zoneID, "error", err)
	}

	zoneRedirect(w, r, zoneID, "")
}

// batchLogEntry captures the user-facing details of one submitted record row
// for the activity log, written after the PowerDNS create succeeds.
type batchLogEntry struct {
	recordType string
	name       string
	content    string
}

// batchPendingComment is one row's comment textarea text plus its explicit
// "clear" flag. Rows that merge into the same RRSet contribute their comments
// together, and the per-row clear signal must survive the merge.
type batchPendingComment struct {
	text  string
	clear bool
}

// collectBatchRows parses and validates the parallel name/type/content/...
// form arrays of a batch-create submission. name/type/content are iterated
// only up to the shortest of the three so a mismatched POST cannot index out
// of range. It returns the built one-record RRSets, the activity-log entries
// and the per name+type pending comments. A validation failure yields a
// user-facing error (the caller renders err.Error()).
//
// TTL/priority validation mirrors the single-record CreateRecord path: an
// empty field means "use the default" (3600 / 0), but an explicit non-numeric
// or out-of-range value is rejected rather than silently substituted, so the
// activity log records what the user actually typed. Priority 0 is a valid MX
// value, so the presence check ("0 provided" vs "not provided") is the
// empty-string test, not a > 0 test.
func collectBatchRows(names, types, contents, ttls, priorities, comments, commentClears []string, zoneID string) ([]models.RRSet, []batchLogEntry, map[string][]batchPendingComment, error) {
	count := min(len(names), len(types), len(contents))

	var rrsets []models.RRSet
	var logs []batchLogEntry
	pending := make(map[string][]batchPendingComment)

	for i := 0; i < count; i++ {
		name := strings.TrimSpace(names[i])
		recordType := canonicalRecordType(types[i])
		content := strings.TrimSpace(contents[i])

		if name == "" || recordType == "" || content == "" {
			continue
		}

		name = normalizeRecordName(name, zoneID)

		if err := validators.ValidateRecordName(name); err != nil {
			return nil, nil, nil, fmt.Errorf("invalid record name '%s': %w", name, err)
		}

		// An empty TTL means "no preference" (0 until the merge resolves it:
		// existing RRSet TTL on a merge, defaultRecordTTL otherwise); an
		// explicit non-numeric or non-positive value is rejected rather than
		// silently substituted, so the activity log records what the user
		// actually typed.
		ttl := 0
		if i < len(ttls) {
			if ttlStr := strings.TrimSpace(ttls[i]); ttlStr != "" {
				v, err := strconv.Atoi(ttlStr)
				if err != nil || v <= 0 || v > validators.MaxRecordTTL {
					return nil, nil, nil, fmt.Errorf("invalid TTL: must be a positive integer not exceeding %d", validators.MaxRecordTTL)
				}
				ttl = v
			}
		}
		priority := 0
		if i < len(priorities) {
			if priorityStr := strings.TrimSpace(priorities[i]); priorityStr != "" {
				v, err := strconv.Atoi(priorityStr)
				if err != nil || v < 0 {
					return nil, nil, nil, fmt.Errorf("invalid priority: must be a non-negative integer")
				}
				priority = v
			}
		}

		var rowComment string
		if i < len(comments) {
			rowComment = strings.TrimSpace(comments[i])
		}
		rowCommentClear := false
		if i < len(commentClears) {
			rowCommentClear = commentClears[i] == "1" || commentClears[i] == "true"
		}

		if err := validators.ValidateRecordType(recordType); err != nil {
			return nil, nil, nil, fmt.Errorf("invalid record type '%s': %w", recordType, err)
		}
		if err := validators.ValidateRecordContent(recordType, content); err != nil {
			return nil, nil, nil, fmt.Errorf("invalid record content: %w", err)
		}
		if err := validators.ValidateRecordPriority(recordType, priority); err != nil {
			return nil, nil, nil, fmt.Errorf("invalid priority '%s': %w", recordType, err)
		}

		rrsets = append(rrsets, models.RRSet{
			Name: name,
			Type: recordType,
			TTL:  ttl,
			Records: []models.RecordInfo{
				{Content: content, Priority: priority, Disabled: false},
			},
		})
		logs = append(logs, batchLogEntry{recordType: recordType, name: name, content: content})

		// The pending map lives in the same canonical key space as the
		// merged map (finalizeBatchRRSets looks these up by the merged
		// key), so it must use RRSetKey too — not a raw "name|type".
		key := dnsops.RRSetKey(name, recordType)
		if rowComment != "" || rowCommentClear {
			pending[key] = append(pending[key], batchPendingComment{text: rowComment, clear: rowCommentClear})
		}
	}

	return rrsets, logs, pending, nil
}

// mergeBatchRRSets groups the new one-record RRSets by name+type and merges
// them into the existing RRSets fetched from PowerDNS, so a batch that adds
// several records to the same RRSet (or to an existing one) produces a single
// merged RRSet per name+type.
//
// TTL semantics: PowerDNS applies one TTL per RRSet, so rows of the same
// group that both carry an EXPLICIT TTL must agree — a conflict is returned
// as an error instead of the first row's value silently winning. When any row
// of the group carries an explicit TTL it applies to the merged RRSet; when
// none does, the existing RRSet's TTL is kept — inheriting the submission
// default here would silently rewrite the siblings' TTL. The explicitTTL flag
// marks callers whose rows ALWAYS carry a deliberate, validated TTL (zone
// imports resolve absent TTLs to an effective value upstream): there, a
// parsed 0 is a real no-cache TTL, not the batch-form "unset" sentinel.
// Returns the merged RRSets keyed by "name|type".
func mergeBatchRRSets(newRRSets []models.RRSet, existing []models.RRSet, explicitTTL bool) (map[string]*models.RRSet, error) {
	existingMap := make(map[string]*models.RRSet)
	for i := range existing {
		existingMap[dnsops.RRSetKey(existing[i].Name, existing[i].Type)] = &existing[i]
	}

	merged := make(map[string]*models.RRSet)
	// explicit[key] is the TTL the operator typed on the rows of that group
	// (0 = no explicit TTL yet). It is tracked separately from the RRSet TTL
	// because a merged-in existing RRSet carries its own TTL that the rows
	// never voted on.
	explicit := make(map[string]int)
	for _, newRR := range newRRSets {
		key := dnsops.RRSetKey(newRR.Name, newRR.Type)
		if _, seen := explicit[key]; seen {
			// Subsequent row of an already-started group.
			if explicitTTL || newRR.TTL > 0 {
				if e := explicit[key]; !explicitTTL && e > 0 && newRR.TTL != e {
					return nil, fmt.Errorf("conflicting TTLs (%d and %d) for %s record %s: records in one RRSet share a single TTL — use the same value on every row", e, newRR.TTL, newRR.Type, newRR.Name)
				}
				explicit[key] = newRR.TTL
				if m := merged[key]; m != nil {
					m.TTL = newRR.TTL
				}
			}
			if m := merged[key]; m != nil {
				m.Records = append(m.Records, newRR.Records...)
			}
			continue
		}
		explicit[key] = newRR.TTL
		if ex, ok := existingMap[key]; ok {
			clone := *ex
			// Defensive bulk append: the imported records were validated as
			// non-empty content, so the per-record merge loop could never
			// match a record to replace — it degenerated to an O(k²) copy.
			records := make([]models.RecordInfo, 0, len(clone.Records)+len(newRR.Records))
			records = append(records, clone.Records...)
			records = append(records, newRR.Records...)
			clone.Records = records
			if explicitTTL || newRR.TTL > 0 {
				clone.TTL = newRR.TTL
			}
			merged[key] = &clone
		} else {
			merged[key] = &newRR
		}
	}
	return merged, nil
}

// splitEmbeddedPriorities returns a copy of rrsets with any MX/SRV priority
// embedded in the wire content moved back into the record's Priority field
// (PowerDNS read form). Callers whose RRSets arrive in wire form (zone
// imports, templates) must split before mergeBatchRRSets/finalizeBatchRRSets,
// because the final normalisation pass re-embeds the priority and is not
// idempotent for MX/SRV. The input slices are never mutated.
func splitEmbeddedPriorities(rrsets []models.RRSet) []models.RRSet {
	out := make([]models.RRSet, 0, len(rrsets))
	for _, rr := range rrsets {
		clone := rr
		clone.Records = append([]models.RecordInfo(nil), rr.Records...)
		for i := range clone.Records {
			if p, c, ok := models.SplitPriority(clone.Type, clone.Records[i].Content); ok {
				clone.Records[i].Priority = p
				clone.Records[i].Content = c
			}
		}
		out = append(out, clone)
	}
	return out
}

// finalizeBatchRRSets prepares each merged RRSet for the PowerDNS write:
// normalises record content/priority, drops records that produced identical
// wire content (PowerDNS rejects duplicates — e.g. duplicate batch rows, or a
// new row duplicating an existing record; MX/SRV priority is embedded in the
// content so targets with different priorities are kept), and assembles the
// comment patch from the per-row pending comments merged with any comments
// already on the RRSet (PowerDNS PATCH comments REPLACE the list). It mutates
// the RRSets in merged in place and returns them as a slice; the caller also
// reads merged (by key) for the activity-log snapshot, which therefore
// reflects the finalised, post-normalisation record set. Map iteration order
// is non-deterministic, but each RRSet is sent as an independent PATCH so the
// order does not matter.
func finalizeBatchRRSets(merged map[string]*models.RRSet, pending map[string][]batchPendingComment, explicitTTL bool) ([]models.RRSet, error) {
	var out []models.RRSet
	for key, rr := range merged {
		// Last-resort TTL resolution: a merged RRSet that neither inherited an
		// existing TTL (new RRSet) nor carried an explicit one still needs a
		// positive value for PowerDNS. Callers with explicitTTL rows resolve
		// their TTLs upstream, so a 0 there is deliberate and must be kept.
		if rr.TTL <= 0 && !explicitTTL {
			rr.TTL = defaultRecordTTL
		}
		for i := range rr.Records {
			normalized, prio, err := prepareRecordContent(rr.Type, rr.Records[i].Content, rr.Records[i].Priority)
			if err != nil {
				// A divergent record discards the WHOLE pending patch: a
				// partial batch must never reach PowerDNS.
				return nil, err
			}
			rr.Records[i].Content, rr.Records[i].Priority = normalized, prio
		}
		rr.Records = dedupRecordsByContent(rr.Records)

		var existing []models.Comment
		if rr.Comments != nil {
			existing = rr.Comments.Items
		}
		if userComments := pending[key]; len(userComments) > 0 {
			lines := make([]string, 0, len(userComments))
			clear := false
			for _, uc := range userComments {
				lines = append(lines, uc.text)
				if uc.clear {
					clear = true
				}
			}
			rr.Comments = buildCommentsPatch(existing, clear, lines...)
		}
		out = append(out, *rr)
	}
	return out, nil
}

// rrsetSnapshot serialises an RRSet to JSON for storage in activity_logs,
// rendered in the logical API representation (priority as a dedicated field,
// content without the leading priority prefix) so the activity-log "View
// change" matches the REST API payload and the zone view rather than the
// PowerDNS wire format.
//
// The write-path callers pass an RRSet already processed by
// prepareRecordContent, which embeds MX/SRV priority into the content (PDNS
// rejects a separate priority element in a PATCH); SplitPriority reverses that
// for display. The read-path callers pass an RRSet straight from ListRecords,
// which already splits the priority — SplitPriority is idempotent, so applying
// it uniformly keeps Before and After consistent within a single entry.
//
// It returns an empty string for a nil RRSet (e.g. create on a new RRSet or
// delete when the RRSet could not be fetched).
// rrsetSnapshot renders an RRSet as the JSON audit before/after image; the
// implementation lives in the dnsops service layer (dnsops.RRSetSnapshot) so
// REST, web and MCP audits share one format.
func rrsetSnapshot(rrset *models.RRSet) string {
	return dnsops.RRSetSnapshot(rrset)
}

const (
	// auditSnapshotMaxSets caps how many RRSets one audit before/after image
	// snapshots into an activity_logs value column.
	auditSnapshotMaxSets = 100
	// auditSnapshotMaxBytes caps the serialized size of one audit
	// before/after image so a huge write cannot blow up the activity_logs
	// row.
	auditSnapshotMaxBytes = 48 * 1024
)

// rrsetsBeforeImage builds the bounded audit snapshot of the pre-write zone
// state: the JSON-array serialization (single-encoded) of the existing
// RRSets whose canonical key matches an incoming key. It stops before
// exceeding EITHER auditSnapshotMaxSets entries OR auditSnapshotMaxBytes
// serialized bytes (accounting for the JSON array framing: 2 + sum(len) +
// (n-1)), so the result is always valid JSON. It returns the snapshot (""
// when nothing fits), the number of affected existing RRSets, and how many
// were included.
func rrsetsBeforeImage(existing, incoming []models.RRSet) (oldValue string, affected, shown int) {
	incomingKeys := make(map[string]struct{}, len(incoming))
	for i := range incoming {
		incomingKeys[dnsops.RRSetKey(incoming[i].Name, incoming[i].Type)] = struct{}{}
	}

	var snaps []json.RawMessage
	total := 2 // "[" + "]"
	capped := false
	for i := range existing {
		key := dnsops.RRSetKey(existing[i].Name, existing[i].Type)
		if _, ok := incomingKeys[key]; !ok {
			continue
		}
		affected++
		if capped || len(snaps) >= auditSnapshotMaxSets {
			// A cap is reached: stop including snapshots but keep counting
			// the affected RRSets, so the details can report the real total.
			continue
		}
		snap := rrsetSnapshot(&existing[i])
		if snap == "" {
			continue // defensive: never place an invalid/empty element
		}
		size := len(snap)
		if len(snaps) > 0 {
			size++ // "," separator
		}
		if total+size > auditSnapshotMaxBytes {
			capped = true
			continue
		}
		snaps = append(snaps, json.RawMessage(snap))
		total += size
	}
	if len(snaps) == 0 {
		return "", affected, 0
	}
	data, err := json.Marshal(snaps)
	if err != nil {
		return "", affected, 0
	}
	return string(data), affected, len(snaps)
}

// rrsetsAfterImage builds the bounded audit snapshot of the post-merge write
// payload: the JSON-array serialization of the RRSets sent to PowerDNS,
// under the same entry/byte budget and framing math as the before-image (so
// the result is always valid JSON). It returns the snapshot ("" when nothing
// fits) and how many RRSets were included; the caller compares shown against
// len(rrsets) to note the truncation in the activity details.
func rrsetsAfterImage(rrsets []models.RRSet) (newValue string, shown int) {
	var snaps []json.RawMessage
	total := 2 // "[" + "]"
	for i := range rrsets {
		if len(snaps) >= auditSnapshotMaxSets {
			break
		}
		snap := rrsetSnapshot(&rrsets[i])
		if snap == "" {
			continue // defensive: never place an invalid/empty element
		}
		size := len(snap)
		if len(snaps) > 0 {
			size++ // "," separator
		}
		if total+size > auditSnapshotMaxBytes {
			// Stop at the first overflow: the snapshot stays a prefix of the
			// written RRSets, deterministic like the before-image.
			break
		}
		snaps = append(snaps, json.RawMessage(snap))
		total += size
	}
	if len(snaps) == 0 {
		return "", 0
	}
	data, err := json.Marshal(snaps)
	if err != nil {
		return "", 0
	}
	return string(data), len(snaps)
}

// prepareRecordContent normalises record content for the PDNS PATCH API,
// returning the wire content and the value to store in RecordInfo.Priority.
// MX/SRV priority is embedded in the content (and the separate Priority element
// cleared, since PDNS rejects it); TXT/SPF content is quoted. When MX/SRV
// content already embeds a priority that conflicts with the provided one, it
// returns a *dnsops.PriorityConflictError and zero values. See the codec in
// internal/models for the per-type rules. The implementation lives in the
// dnsops service layer (dnsops.PrepareRecordContent) so REST, web and MCP
// writes produce the same wire content.
func prepareRecordContent(recordType, content string, priority int) (string, int, error) {
	return dnsops.PrepareRecordContent(recordType, content, priority)
}

// dedupRecordsByContent removes records with identical wire content within an
// RRSet. DNS RRs in an RRSet are a set — duplicates are meaningless and
// PowerDNS rejects them. The first occurrence wins (preserving its Disabled
// flag and priority). Call this after prepareRecordContent so that inputs
// canonicalising to the same content (e.g. a CNAME target with and without a
// trailing dot, or duplicate batch rows) collapse correctly; for MX/SRV the
// priority is embedded in the content, so targets with different priorities
// are kept.
// dedupRecordsByContent removes records with identical wire content within
// an RRSet; the implementation lives in the dnsops service layer
// (dnsops.DedupRecordsByContent).
func dedupRecordsByContent(records []models.RecordInfo) []models.RecordInfo {
	return dnsops.DedupRecordsByContent(records)
}

// buildCommentPatch constructs a *CommentPatch from a multi-line textarea value
// and an explicit clear signal.
//
//   - clear=true                                 -> Clear patch (purge)
//   - clear=false and text has at least one line -> Items patch (replace)
//   - clear=false and text is blank              -> nil (preserve; field omitted)
//
// PowerDNS PATCH semantics: omitting "comments" preserves existing comments,
// while a present-but-empty array purges them.
func buildCommentPatch(text string, clear bool) *models.CommentPatch {
	if clear {
		return &models.CommentPatch{Clear: true}
	}
	var items []models.Comment
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		items = append(items, models.Comment{Content: line})
	}
	if len(items) == 0 {
		return nil
	}
	return &models.CommentPatch{Items: items}
}

// buildCommentsPatch constructs the patch for an RRSet that previously held
// `existing` comments and now gains the given user-provided lines. PowerDNS
// REPLACES the entire comment list when the `comments` field is present, so
// existing comments are echoed back (with deduplication against the new lines)
// unless clear=true (which emits an empty array and purges everything).
//
//   - clear=true                                  -> Clear patch (purge)
//   - clear=false and no new lines                -> nil (preserve; field omitted)
//   - clear=false and at least one new line       -> Items patch (replace)
func buildCommentsPatch(existing []models.Comment, clear bool, newLines ...string) *models.CommentPatch {
	if clear {
		return &models.CommentPatch{Clear: true}
	}
	cleaned := make([]string, 0, len(newLines))
	for _, line := range newLines {
		if line = strings.TrimSpace(line); line != "" {
			cleaned = append(cleaned, line)
		}
	}
	if len(cleaned) == 0 {
		return nil
	}
	out := make([]models.Comment, 0, len(existing)+len(cleaned))
	out = append(out, existing...)
	for _, line := range cleaned {
		// Deduplicate against both the preserved existing list and earlier
		// new lines so replaying the same batch never grows the list.
		dup := false
		for _, c := range out {
			if c.Content == line {
				dup = true
				break
			}
		}
		if dup {
			continue
		}
		out = append(out, models.Comment{Content: line})
	}
	return &models.CommentPatch{Items: out}
}

// normalizeRecordName ensures a user-supplied record name is fully qualified
// with trailing dot for the PDNS PATCH API. PDNS requires canonical names
// (e.g., "www.example.com."). Names without trailing dot are treated as
// relative to the zone. "@" is mapped to the zone name.
// normalizeRecordName canonicalises a record name against its zone; the
// implementation lives in the dnsops service layer
// (dnsops.NormalizeRecordName) so REST, web and MCP paths canonicalise
// identically.
func normalizeRecordName(name, zoneName string) string {
	return dnsops.NormalizeRecordName(name, zoneName)
}

// canonicalRecordType normalises a user-submitted record type to the canonical
// uppercase form PowerDNS uses. Validation is deliberately case-insensitive
// ("a" is accepted like "A"), but every downstream comparison — the RRSet merge
// against the existing records, the wire-format spec lookup (priority
// embedding, quoting, trailing dots) and the delete patch keys — is
// case-sensitive; an unnormalised type would miss the existing RRSet and send
// a REPLACE carrying only the new record, wiping the siblings. Applied at
// every entry point: web forms, batch rows, REST API payloads, deletes and the
// template editor.
// canonicalRecordType normalises a user-submitted record type to the
// canonical uppercase form; the implementation lives in the dnsops service
// layer (dnsops.CanonicalRecordType).
func canonicalRecordType(recordType string) string {
	return dnsops.CanonicalRecordType(recordType)
}

func parseRecordForm(r *http.Request) (name, recordType, content string, ttl, priority int, disabled bool, err error) {
	name = strings.TrimSpace(r.FormValue("name"))
	recordType = canonicalRecordType(r.FormValue("type"))
	content = strings.TrimSpace(r.FormValue("content"))
	ttlStr := strings.TrimSpace(r.FormValue("ttl"))
	priorityStr := strings.TrimSpace(r.FormValue("priority"))
	disabled = r.FormValue("disabled") == "on" || r.FormValue("disabled") == "true"

	// An empty TTL field means "no preference" (0 until the caller resolves
	// it: existing RRSet TTL on a merge, the 3600 default otherwise); an
	// explicit non-numeric or non-positive value is rejected so the activity
	// log records what the user actually typed, not a silent substitution.
	ttl = 0
	if ttlStr != "" {
		v, parseErr := strconv.Atoi(ttlStr)
		if parseErr != nil || v <= 0 || v > validators.MaxRecordTTL {
			err = &recordValidationError{Message: "Invalid TTL: must be a positive integer not exceeding " + strconv.Itoa(validators.MaxRecordTTL)}
			return
		}
		ttl = v
	}

	priority = 0
	if priorityStr != "" {
		v, parseErr := strconv.Atoi(priorityStr)
		if parseErr != nil || v < 0 {
			err = &recordValidationError{Message: "Invalid priority: must be a non-negative integer"}
			return
		}
		priority = v
	}
	return
}

// DeleteRecord deletes a single DNS record from a zone (POST /zones/{zone_id}/records/delete).
//
// Identifies the record by "name", "type", "content" and "priority" form
// values. When the RRSet holds several records only the selected one is removed
// (the RRSet is REPLACEd with the remaining records); when it is the sole
// record the whole RRSet is DELETEd. MX/SRV priority is re-embedded into the
// content of the remaining records because PowerDNS rejects a separate priority
// element in a PATCH.
func (h *Handler) DeleteRecord(w http.ResponseWriter, r *http.Request) {
	user := middleware.GetUser(r)
	zoneID := r.PathValue("zone_id")

	// Serialize the fetch→patch sequence against concurrent writers on the
	// same zone, including writers served by another GoZone instance.
	release, ok := h.lockZone(w, r, zoneID)
	if !ok {
		return
	}
	defer release()

	recordName := strings.TrimSpace(r.FormValue("name"))
	recordType := canonicalRecordType(r.FormValue("type"))

	if recordName == "" || recordType == "" {
		h.renderError(w, r, "Record name and type are required")
		return
	}

	recordName = normalizeRecordName(recordName, zoneID)
	if err := validators.ValidateRecordName(recordName); err != nil {
		h.renderError(w, r, "Invalid record name: "+err.Error())
		return
	}
	if err := validators.ValidateRecordType(recordType); err != nil {
		h.renderError(w, r, "Invalid record type: "+err.Error())
		return
	}

	// LUA records carry executable Lua evaluated by PowerDNS: only DNS
	// administrators may delete them. This direct path bypasses the dnsops
	// service, so the gate runs here — before any PowerDNS call.
	if err := dnsops.RequireLuaRecordWriter(user, recordType); err != nil {
		h.renderErrorStatus(w, r, http.StatusForbidden, "Only DNS administrators can manage LUA records")
		return
	}

	content := strings.TrimSpace(r.FormValue("content"))
	// Empty priority means "no priority" (non-MX/SRV records); a non-empty
	// value that fails to parse must not silently fall back to 0 — that would
	// match the wrong record when two share the same content.
	priority := 0
	if s := strings.TrimSpace(r.FormValue("priority")); s != "" {
		v, err := strconv.Atoi(s)
		if err != nil {
			h.renderError(w, r, "Invalid priority value")
			return
		}
		priority = v
	}

	// removal identifies the single record to drop by content+priority, matching
	// the recordIdentity used on the PowerDNS read path (SplitPriority has
	// already detached the priority for MX/SRV).
	removal := map[string]map[recordIdentity]struct{}{
		dnsops.RRSetKey(recordName, recordType): {
			{Content: content, Priority: priority}: {},
		},
	}

	allRecords, err := h.PDNS.ListRecords(r.Context(), zoneID)
	if err != nil {
		h.renderInternalError(w, r, "Failed to fetch records", err)
		return
	}

	// Snapshot the full RRSet before mutation for the activity log.
	var oldRRSet *models.RRSet
	for i := range allRecords {
		if dnsops.RRSetsMatch(allRecords[i].Name, allRecords[i].Type, recordName, recordType) {
			oldRRSet = &allRecords[i]
			break
		}
	}

	patch, _, _, err := buildRemovalPatch(allRecords, removal)
	if err != nil {
		h.renderError(w, r, err.Error())
		return
	}
	if len(patch) == 0 {
		h.renderError(w, r, "Record not found")
		return
	}

	if err := h.PDNS.PatchRecords(r.Context(), zoneID, patch); err != nil {
		h.renderInternalError(w, r, "Failed to delete record", err)
		return
	}

	if err := logActivity(r.Context(), h.DB, activityEntry{UserID: user.ID, ZoneID: zoneID, Action: "delete_record", Details: fmt.Sprintf("Deleted %s record %s", recordType, recordName), OldValue: rrsetSnapshot(oldRRSet)}); err != nil {
		logger.Error("failed to log delete_record activity", "zone_id", zoneID, "error", err)
	}

	zoneRedirect(w, r, zoneID, "")
}

// recordIdentity uniquely identifies a single record within an RRSet on the
// PowerDNS read path: content is the post-SplitPriority value and priority is
// the detached priority (0 for non-priority types). Two MX records pointing at
// the same target differ only by priority, so both fields are required.
type recordIdentity struct {
	Content  string
	Priority int
}

// buildRemovalPatch computes the RRSet PATCH body needed to drop the records
// identified by removal (keyed "name|type" -> set of record identities) from
// allRecords. When every record of an RRSet is selected the whole RRSet is
// removed with changetype DELETE; otherwise the RRSet is REPLACEd with the
// remaining records, re-encoding MX/SRV priority into the content (PowerDNS
// rejects a separate priority element in a PATCH) and re-applying FQDN/quote
// normalisation idempotently.
//
// It also returns a snapshot of the records actually removed (for the activity
// log) and the total count. RRSets referenced by removal whose selected
// records no longer exist (stale rows) are skipped. allRecords is not mutated.
// A priority-embedding conflict on a remaining record surfaces as an error so
// the caller can reject the whole removal instead of PATCHing a corrupt set.
func buildRemovalPatch(allRecords []models.RRSet, removal map[string]map[recordIdentity]struct{}) (patch []models.RRSet, removedSnapshot []models.RRSet, totalRemoved int, err error) {
	for i := range allRecords {
		rr := allRecords[i]
		key := dnsops.RRSetKey(rr.Name, rr.Type)
		drop, ok := removal[key]
		if !ok {
			continue
		}

		var remaining, removed []models.RecordInfo
		for _, rec := range rr.Records {
			if _, hit := drop[recordIdentity{Content: rec.Content, Priority: rec.Priority}]; hit {
				removed = append(removed, rec)
			} else {
				remaining = append(remaining, rec)
			}
		}
		if len(removed) == 0 {
			// Selection referenced nothing that still exists (stale row); skip.
			continue
		}

		if len(remaining) == 0 {
			patch = append(patch, models.RRSet{Name: rr.Name, Type: rr.Type, ChangeType: "DELETE"})
		} else {
			for j := range remaining {
				normalized, prio, perr := prepareRecordContent(rr.Type, remaining[j].Content, remaining[j].Priority)
				if perr != nil {
					return nil, nil, 0, perr
				}
				remaining[j].Content, remaining[j].Priority = normalized, prio
			}
			patch = append(patch, models.RRSet{
				Name:       rr.Name,
				Type:       rr.Type,
				TTL:        rr.TTL,
				ChangeType: "REPLACE",
				Records:    remaining,
			})
		}

		removedSnapshot = append(removedSnapshot, models.RRSet{
			Name:    rr.Name,
			Type:    rr.Type,
			TTL:     rr.TTL,
			Records: removed,
		})
		totalRemoved += len(removed)
	}
	return patch, removedSnapshot, totalRemoved, nil
}

// BulkDeleteRecords deletes several records from a zone in a single PATCH
// (POST /zones/{zone_id}/records/bulk-delete).
//
// The selection is transmitted as parallel form arrays (name, type,
// original_content, original_priority) — one tuple per selected row. Records
// are grouped by name+type. When every record of an RRSet is selected the whole
// RRSet is removed with changetype DELETE; otherwise the RRSet is REPLACEd with
// the remaining records. Because PowerDNS rejects a separate priority element
// in a PATCH, remaining records are re-encoded via prepareRecordContent so
// MX/SRV priority is embedded back into the content. Returns JSON so the
// AJAX caller can refresh the page on success.
func (h *Handler) BulkDeleteRecords(w http.ResponseWriter, r *http.Request) {
	user := middleware.GetUser(r)
	zoneID := r.PathValue("zone_id")

	// Serialize the fetch→patch sequence against concurrent writers on the
	// same zone, including writers served by another GoZone instance.
	release, ok := h.lockZoneAPI(w, r, zoneID)
	if !ok {
		return
	}
	defer release()

	if err := r.ParseForm(); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Invalid form data"})
		return
	}

	names := r.PostForm["name"]
	types := r.PostForm["type"]
	contents := r.PostForm["original_content"]
	priorities := r.PostForm["original_priority"]

	// Parallel arrays; iterate only over indices present in name+type so a
	// mismatched POST cannot index out of range. content/priority are read
	// defensively per index.
	count := len(names)
	if len(types) < count {
		count = len(types)
	}

	// removal[name|type] -> set of record identities to drop.
	removal := make(map[string]map[recordIdentity]struct{})
	processed := 0
	for i := 0; i < count; i++ {
		name := strings.TrimSpace(names[i])
		recordType := canonicalRecordType(types[i])
		if name == "" || recordType == "" {
			continue
		}
		if err := validators.ValidateRecordType(recordType); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Invalid record type: " + err.Error()})
			return
		}
		// LUA records carry executable Lua evaluated by PowerDNS: only DNS
		// administrators may delete them. This direct path bypasses the
		// dnsops service, so the gate runs here — before any PowerDNS call.
		if err := dnsops.RequireLuaRecordWriter(user, recordType); err != nil {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "Only DNS administrators can manage LUA records"})
			return
		}
		name = normalizeRecordName(name, zoneID)
		if err := validators.ValidateRecordName(name); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Invalid record name: " + err.Error()})
			return
		}

		content := ""
		if i < len(contents) {
			content = strings.TrimSpace(contents[i])
		}
		priority := 0
		if i < len(priorities) {
			// Empty priority is legal; a non-empty value that fails to parse
			// aborts the whole bulk op rather than silently deleting with
			// priority 0 (which would match the wrong record).
			if s := strings.TrimSpace(priorities[i]); s != "" {
				v, err := strconv.Atoi(s)
				if err != nil {
					writeJSON(w, http.StatusBadRequest, map[string]string{"error": fmt.Sprintf("Invalid priority for row %d", i+1)})
					return
				}
				priority = v
			}
		}

		key := dnsops.RRSetKey(name, recordType)
		if removal[key] == nil {
			removal[key] = make(map[recordIdentity]struct{})
		}
		removal[key][recordIdentity{Content: content, Priority: priority}] = struct{}{}
		processed++
	}

	if processed == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "No records selected"})
		return
	}

	allRecords, err := h.PDNS.ListRecords(r.Context(), zoneID)
	if err != nil {
		logger.Error("BulkDeleteRecords: failed to list records", "zone_id", zoneID, "error", err)
		if status, msg, ok := pdnsPlainStatus(err); ok {
			writeJSON(w, status, map[string]string{"error": msg})
			return
		}
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "Failed to fetch records"})
		return
	}

	patch, removedSnapshot, totalRemoved, err := buildRemovalPatch(allRecords, removal)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}

	if len(patch) > 0 {
		if err := h.PDNS.PatchRecords(r.Context(), zoneID, patch); err != nil {
			logger.Error("BulkDeleteRecords: PatchRecords failed", "zone_id", zoneID, "error", err)
			if status, msg, ok := pdnsPlainStatus(err); ok {
				writeJSON(w, status, map[string]string{"error": msg})
				return
			}
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "Failed to delete records"})
			return
		}
	}

	snapshotJSON := ""
	if b, err := json.Marshal(removedSnapshot); err == nil {
		snapshotJSON = string(b)
	}
	if err := logActivity(r.Context(), h.DB, activityEntry{UserID: user.ID, ZoneID: zoneID, Action: "delete_record", Details: fmt.Sprintf("Bulk deleted %d record(s) across %d RRSet(s)", totalRemoved, len(removedSnapshot)), OldValue: snapshotJSON}); err != nil {
		logger.Error("failed to log bulk delete_record activity", "zone_id", zoneID, "error", err)
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"success": true,
		"deleted": totalRemoved,
	})
}
