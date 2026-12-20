package handlers

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/babykart/gozone/internal/database"
	"github.com/babykart/gozone/internal/dnsops"
	"github.com/babykart/gozone/internal/logger"
	"github.com/babykart/gozone/internal/middleware"
	"github.com/babykart/gozone/internal/models"
	"github.com/babykart/gozone/internal/validators"
)

// TemplateVariables are the substitution variables available in template records.
var TemplateVariables = []string{"ZONE", "IP", "IP6", "MX_HOST", "TTL", "REFRESH", "RETRY", "EXPIRE", "MINIMUM"}

// templateVarDefaults provides fallback values for SOA timer variables so the
// built-in "standard" template yields a valid SOA even when the operator leaves
// these fields blank. Variables without an entry here stay required and are
// reported by substituteTemplateRecords if left unsubstituted — except ZONE,
// which substituteTemplateRecords derives from the target zone's real (unescaped)
// name when the caller does not supply one; genuinely operator-dependent
// variables such as IP and MX_HOST have no zone-derived fallback and remain
// required.
var templateVarDefaults = map[string]string{
	"REFRESH": "10800",
	"RETRY":   "3600",
	"EXPIRE":  "604800",
	"MINIMUM": "3600",
}

// unsubstitutedVar matches any template placeholder left after substitution
// (variable names are upper-case alphanumeric with underscores, e.g. IP6).
var unsubstitutedVar = regexp.MustCompile(`\{\{[A-Z0-9_]+\}\}`)

// ListTemplates renders the template management page.
func (h *Handler) ListTemplates(w http.ResponseWriter, r *http.Request) {
	user := middleware.GetUser(r)
	search := strings.TrimSpace(r.URL.Query().Get("search"))

	where, args := buildSearchLikeWhere(search, "name", "description")

	countQuery := "SELECT COUNT(*) FROM zone_templates"
	selectQuery := "SELECT id, name, description, is_builtin, created_at, updated_at FROM zone_templates"
	if where != "" {
		countQuery += " WHERE " + where
		selectQuery += " WHERE " + where
	}
	selectQuery += " ORDER BY name"

	var total int
	if err := h.DB.QueryRowContext(r.Context(), countQuery, args...).Scan(&total); err != nil {
		h.renderInternalError(w, r, "Failed to count templates", err)
		return
	}

	page, perPage := parsePaginationParams(r, 10)
	pageInfo := pageInfoFromTotal(total, page, perPage)

	var rows *sql.Rows
	var err error
	if perPage > 0 {
		offset := (pageInfo.Current - 1) * perPage
		selectArgs := append([]any(nil), args...)
		selectArgs = append(selectArgs, perPage, offset)
		rows, err = h.DB.QueryContext(r.Context(), selectQuery+" LIMIT ? OFFSET ?", selectArgs...)
	} else {
		rows, err = h.DB.QueryContext(r.Context(), selectQuery, args...)
	}
	if err != nil {
		h.renderInternalError(w, r, "Failed to fetch templates", err)
		return
	}
	defer rows.Close()

	var templates []models.ZoneTemplate
	for rows.Next() {
		var t models.ZoneTemplate
		if err := rows.Scan(&t.ID, &t.Name, &t.Description, &t.IsBuiltin, &t.CreatedAt, &t.UpdatedAt); err != nil {
			logger.Error("failed to scan template", "error", err)
			continue
		}
		templates = append(templates, t)
	}
	if err := rows.Err(); err != nil {
		logger.Error("rows iteration error for templates list", "error", err)
	}

	if templates == nil {
		templates = []models.ZoneTemplate{}
	}

	data := map[string]interface{}{
		"Title":     "Templates - " + h.Cfg.Server.AppName,
		"User":      user,
		"Templates": templates,
		"PageInfo":  pageInfo,
		"Search":    search,
		"IsAdmin":   user.IsAdmin(),
	}
	h.render(w, r, "templates.html", data)
}

// CreateTemplatePage renders the template creation form.
func (h *Handler) CreateTemplatePage(w http.ResponseWriter, r *http.Request) {
	user := middleware.GetUser(r)
	data := map[string]interface{}{
		"Title":        "Create Template - " + h.Cfg.Server.AppName,
		"User":         user,
		"IsAdmin":      user.IsAdmin(),
		"RecordTypes":  GetRecordTypes(),
		"Template":     models.ZoneTemplate{},
		"Records":      []models.ZoneTemplateRecord{},
		"TemplateVars": TemplateVariables,
	}
	h.render(w, r, "template_edit.html", data)
}

// CreateTemplate inserts a new zone template.
func (h *Handler) CreateTemplate(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimSpace(r.FormValue("name"))
	description := strings.TrimSpace(r.FormValue("description"))

	if name == "" {
		h.renderError(w, r, "Template name is required")
		return
	}
	if err := validators.ValidateTextFieldLength("template name", name); err != nil {
		h.renderError(w, r, err.Error())
		return
	}
	if err := validators.ValidateTextFieldLength("description", description); err != nil {
		h.renderError(w, r, err.Error())
		return
	}

	id, err := h.DB.ExecReturnID(r.Context(),
		"INSERT INTO zone_templates (name, description) VALUES (?, ?)",
		name, description,
	)
	if err != nil {
		if errors.Is(err, database.ErrUniqueViolation) {
			h.renderError(w, r, "A template with that name already exists")
			return
		}
		h.renderInternalError(w, r, "Failed to create template", err)
		return
	}
	if err := logActivity(r.Context(), h.DB, activityEntry{
		UserID:  activityUserIDOf(r),
		Action:  "create_template",
		Details: fmt.Sprintf("Created template %s (id: %d)", name, id),
	}); err != nil {
		logger.Error("failed to log create_template activity", "template_id", id, "error", err)
	}
	http.Redirect(w, r, "/templates/"+strconv.FormatInt(id, 10)+"/edit", http.StatusSeeOther)
}

// EditTemplatePage renders the template edit form with records.
func (h *Handler) EditTemplatePage(w http.ResponseWriter, r *http.Request) {
	user := middleware.GetUser(r)
	templateIDStr := r.PathValue("template_id")
	// Validate as a positive int before binding: the column is typed INTEGER,
	// so an unvalidated string yields a 500 on PostgreSQL — the same class
	// DeleteGroup guards against.
	templateID, err := strconv.ParseInt(templateIDStr, 10, 64)
	if err != nil || templateID <= 0 {
		h.renderError(w, r, "Invalid template ID")
		return
	}

	var t models.ZoneTemplate
	err = h.DB.QueryRowContext(r.Context(),
		"SELECT id, name, description, is_builtin, created_at, updated_at FROM zone_templates WHERE id = ?", templateID,
	).Scan(&t.ID, &t.Name, &t.Description, &t.IsBuiltin, &t.CreatedAt, &t.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		h.renderErrorStatus(w, r, http.StatusNotFound, "Template not found")
		return
	}
	if err != nil {
		h.renderInternalError(w, r, "Failed to fetch template", err)
		return
	}

	records, err := h.getTemplateRecords(r.Context(), templateID)
	if err != nil {
		h.renderInternalError(w, r, "Failed to fetch template records", err)
		return
	}

	data := map[string]interface{}{
		"Title":        t.Name + " - " + h.Cfg.Server.AppName,
		"User":         user,
		"IsAdmin":      user.IsAdmin(),
		"RecordTypes":  GetRecordTypes(),
		"Template":     t,
		"Records":      records,
		"TemplateVars": TemplateVariables,
	}
	h.render(w, r, "template_edit.html", data)
}

// UpdateTemplate updates a template's name and description.
func (h *Handler) UpdateTemplate(w http.ResponseWriter, r *http.Request) {
	templateIDStr := r.PathValue("template_id")
	// Validate as a positive int before binding: the column is typed INTEGER,
	// so an unvalidated string yields a 500 on PostgreSQL and a silent no-op
	// match on SQLite/MySQL — the same class DeleteGroup guards against.
	templateID, err := strconv.ParseInt(templateIDStr, 10, 64)
	if err != nil || templateID <= 0 {
		h.renderError(w, r, "Invalid template ID")
		return
	}
	name := strings.TrimSpace(r.FormValue("name"))
	description := strings.TrimSpace(r.FormValue("description"))

	if name == "" {
		h.renderError(w, r, "Template name is required")
		return
	}
	if err := validators.ValidateTextFieldLength("template name", name); err != nil {
		h.renderError(w, r, err.Error())
		return
	}
	if err := validators.ValidateTextFieldLength("description", description); err != nil {
		h.renderError(w, r, err.Error())
		return
	}

	res, err := h.DB.ExecContext(r.Context(),
		"UPDATE zone_templates SET name = ?, description = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?",
		name, description, templateID,
	)
	if err != nil {
		if errors.Is(err, database.ErrUniqueViolation) {
			h.renderError(w, r, "A template with that name already exists")
			return
		}
		h.renderInternalError(w, r, "Failed to update template", err)
		return
	}
	// A zero RowsAffected means either no row matched the id or a no-op
	// update (MySQL reports 0 changed rows when values are unchanged, and
	// CURRENT_TIMESTAMP can collide within the same second). Only run the
	// existence SELECT on that branch so a missing id is rejected without an
	// audit row while an unchanged existing template still succeeds.
	if n, _ := res.RowsAffected(); n == 0 {
		var count int
		if err := h.DB.QueryRowContext(r.Context(),
			"SELECT COUNT(*) FROM zone_templates WHERE id = ?", templateID,
		).Scan(&count); err != nil {
			h.renderInternalError(w, r, "Failed to check template existence", err)
			return
		}
		if count == 0 {
			h.renderError(w, r, "Template not found")
			return
		}
	}

	if err := logActivity(r.Context(), h.DB, activityEntry{
		UserID:  activityUserIDOf(r),
		Action:  "update_template",
		Details: fmt.Sprintf("Updated template %s (id: %s)", name, templateIDStr),
	}); err != nil {
		logger.Error("failed to log update_template activity", "template_id", templateIDStr, "error", err)
	}

	// #nosec G710 -- templateIDStr from chi r.PathValue, controlled by route pattern
	http.Redirect(w, r, "/templates/"+templateIDStr+"/edit", http.StatusSeeOther)
}

// DeleteTemplate deletes a template. Built-in templates cannot be deleted.
func (h *Handler) DeleteTemplate(w http.ResponseWriter, r *http.Request) {
	templateIDStr := r.PathValue("template_id")
	// Validate as a positive int before binding: the column is typed INTEGER,
	// so an unvalidated string yields a 500 on PostgreSQL — the same class
	// DeleteGroup guards against.
	templateID, err := strconv.ParseInt(templateIDStr, 10, 64)
	if err != nil || templateID <= 0 {
		h.renderError(w, r, "Invalid template ID")
		return
	}

	var isBuiltin bool
	var tplName, tplDescription string
	err = h.DB.QueryRowContext(r.Context(),
		"SELECT is_builtin, name, description FROM zone_templates WHERE id = ?", templateID).
		Scan(&isBuiltin, &tplName, &tplDescription)
	if errors.Is(err, sql.ErrNoRows) {
		// A well-formed id that matches no row is a missing template (already
		// deleted or a stale link): 404, not a 500 — mirroring DeleteGroup.
		h.renderErrorStatus(w, r, http.StatusNotFound, "Template not found")
		return
	}
	if err != nil {
		h.renderInternalError(w, r, "Template not found", err)
		return
	}
	if isBuiltin {
		h.renderError(w, r, "Cannot delete a built-in template")
		return
	}

	if _, err := h.DB.ExecContext(r.Context(), "DELETE FROM zone_templates WHERE id = ?", templateID); err != nil {
		h.renderInternalError(w, r, "Failed to delete template", err)
		return
	}
	label := tplName
	if label == "" {
		label = "#" + templateIDStr
	}
	// Snapshot the deleted row as read before the DELETE: once the row is
	// gone, the audit trail is the only place its name and description survive.
	var oldValue string
	if snapshot, err := json.Marshal(struct {
		Name        string `json:"name"`
		Description string `json:"description"`
	}{Name: tplName, Description: tplDescription}); err == nil {
		oldValue = string(snapshot)
	}
	if err := logActivity(r.Context(), h.DB, activityEntry{
		UserID:   activityUserIDOf(r),
		Action:   "delete_template",
		Details:  fmt.Sprintf("Deleted template %s (id: %s)", label, templateIDStr),
		OldValue: oldValue,
	}); err != nil {
		logger.Error("failed to log delete_template activity", "template_id", templateIDStr, "error", err)
	}
	// #nosec G710 -- templateIDStr from chi r.PathValue, controlled by route pattern
	http.Redirect(w, r, "/templates", http.StatusSeeOther)
}

// BulkDeleteTemplates deletes several zone templates by template_id
// (POST /templates/bulk-delete).
//
// Admin-only. The selection arrives as repeated "template_id" form values.
// Built-in templates are never deletable: the DELETE is scoped with
// "is_builtin = 0" so a built-in id (or one that no longer exists) is reported
// in `failed` via RowsAffected==0 without aborting the rest. Returns JSON
// {deleted, failed} for the AJAX toolbar.
func (h *Handler) BulkDeleteTemplates(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Invalid form data"})
		return
	}

	// Dedupe while preserving order; drop anything that is not a positive int.
	seen := make(map[int64]struct{})
	var templateIDs []int64
	for _, idStr := range r.PostForm["template_id"] {
		id, err := strconv.ParseInt(strings.TrimSpace(idStr), 10, 64)
		if err != nil || id <= 0 {
			continue
		}
		if _, ok := seen[id]; ok {
			continue
		}
		seen[id] = struct{}{}
		templateIDs = append(templateIDs, id)
	}

	if len(templateIDs) == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "No templates selected"})
		return
	}

	deleted := 0
	var failed []string
	for _, tid := range templateIDs {
		// Built-in guard: "is_builtin = 0" refuses built-in templates atomically.
		res, err := h.DB.ExecContext(r.Context(), "DELETE FROM zone_templates WHERE id = ? AND is_builtin = 0", tid)
		if err != nil {
			logger.Error("bulk delete template failed", "template_id", tid, "error", err)
			failed = append(failed, strconv.FormatInt(tid, 10))
			continue
		}
		if n, _ := res.RowsAffected(); n == 0 {
			failed = append(failed, strconv.FormatInt(tid, 10))
			continue
		}
		deleted++
		if err := logActivity(r.Context(), h.DB, activityEntry{
			UserID:  activityUserIDOf(r),
			Action:  "delete_template",
			Details: fmt.Sprintf("Deleted template id %d (bulk)", tid),
		}); err != nil {
			logger.Error("failed to log delete_template activity", "template_id", tid, "error", err)
		}
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"success": true,
		"deleted": deleted,
		"failed":  failed,
	})
}

// AddTemplateRecord adds a record to a template.
func (h *Handler) AddTemplateRecord(w http.ResponseWriter, r *http.Request) {
	templateIDStr := r.PathValue("template_id")
	rec, err := parseTemplateRecordForm(r, templateIDStr)
	if err != nil {
		if errors.Is(err, errInvalidTemplateID) {
			h.renderError(w, r, "Invalid template ID")
		} else {
			h.renderError(w, r, err.Error())
		}
		return
	}

	if _, err := h.DB.ExecContext(r.Context(),
		"INSERT INTO zone_template_records (template_id, name, type, content, ttl, priority, disabled) VALUES (?, ?, ?, ?, ?, ?, ?)",
		rec.TemplateID, rec.Name, rec.Type, rec.Content, rec.TTL, rec.Priority, rec.Disabled,
	); err != nil {
		h.renderInternalError(w, r, "Failed to add record", err)
		return
	}
	if err := logActivity(r.Context(), h.DB, activityEntry{
		UserID:  activityUserIDOf(r),
		Action:  "add_template_record",
		Details: fmt.Sprintf("Added %s record %s to template %s", rec.Type, rec.Name, h.templateLabelFor(r.Context(), rec.TemplateID, templateIDStr)),
	}); err != nil {
		logger.Error("failed to log add_template_record activity", "template_id", templateIDStr, "error", err)
	}
	// #nosec G710 -- templateIDStr from chi r.PathValue, controlled by route pattern
	http.Redirect(w, r, "/templates/"+templateIDStr+"/edit", http.StatusSeeOther)
}

// DeleteTemplateRecord deletes a record from a template.
func (h *Handler) DeleteTemplateRecord(w http.ResponseWriter, r *http.Request) {
	templateIDStr := r.PathValue("template_id")
	recordIDStr := r.PathValue("record_id")

	// Validate both ids as positive ints before binding: the columns are
	// typed INTEGER, so garbage path values fail the DELETE on PostgreSQL
	// with a 500 instead of a clean 400 — the same class DeleteGroup guards
	// against.
	templateID, err := strconv.ParseInt(templateIDStr, 10, 64)
	if err != nil || templateID <= 0 {
		h.renderError(w, r, "Invalid template ID")
		return
	}
	recordID, err := strconv.ParseInt(recordIDStr, 10, 64)
	if err != nil || recordID <= 0 {
		h.renderError(w, r, "Invalid record ID")
		return
	}

	// Read the record and template label before the DELETE so the audit row
	// carries the record's before-image and the template's real name rather
	// than bare ids that cannot be resolved after the row is gone. The DELETE
	// below (and its RowsAffected check) stays the authority on whether a row
	// was actually removed, guarding against a concurrent delete in between.
	var recName, recType, recContent string
	var recTTL, recPriority, recDisabled int
	err = h.DB.QueryRowContext(r.Context(),
		"SELECT name, type, content, ttl, priority, disabled FROM zone_template_records WHERE id = ? AND template_id = ?", recordID, templateID).
		Scan(&recName, &recType, &recContent, &recTTL, &recPriority, &recDisabled)
	if errors.Is(err, sql.ErrNoRows) {
		h.renderErrorStatus(w, r, http.StatusNotFound, "Template record not found")
		return
	}
	if err != nil {
		h.renderInternalError(w, r, "Failed to delete record", err)
		return
	}
	tplLabel := h.getTemplateName(r.Context(), templateID)
	if tplLabel == "" {
		tplLabel = "#" + templateIDStr
	}

	res, err := h.DB.ExecContext(r.Context(), "DELETE FROM zone_template_records WHERE id = ? AND template_id = ?", recordID, templateID)
	if err != nil {
		h.renderInternalError(w, r, "Failed to delete record", err)
		return
	}
	// A delete that matched no row is a missing record (already deleted, a
	// stale link, or a record belonging to another template): surface 404
	// instead of a silent success redirect, mirroring DeleteGroup.
	if n, _ := res.RowsAffected(); n == 0 {
		h.renderErrorStatus(w, r, http.StatusNotFound, "Template record not found")
		return
	}
	var oldValue string
	if snapshot, err := json.Marshal(struct {
		Name     string `json:"name"`
		Type     string `json:"type"`
		Content  string `json:"content"`
		TTL      int    `json:"ttl"`
		Priority int    `json:"priority"`
		Disabled int    `json:"disabled"`
	}{Name: recName, Type: recType, Content: recContent, TTL: recTTL, Priority: recPriority, Disabled: recDisabled}); err == nil {
		oldValue = string(snapshot)
	}
	if err := logActivity(r.Context(), h.DB, activityEntry{
		UserID:   activityUserIDOf(r),
		Action:   "delete_template_record",
		Details:  fmt.Sprintf("Deleted %s record %s from template %s", recType, recName, tplLabel),
		OldValue: oldValue,
	}); err != nil {
		logger.Error("failed to log delete_template_record activity", "template_id", templateIDStr, "error", err)
	}
	// #nosec G710 -- templateIDStr from chi r.PathValue, controlled by route pattern
	http.Redirect(w, r, "/templates/"+templateIDStr+"/edit", http.StatusSeeOther)
}

// getTemplateName returns the template's display name, or "" when it cannot
// be determined (unknown id or query failure). Callers use it to label
// apply-time validation errors so the operator knows which template to fix.
func (h *Handler) getTemplateName(ctx context.Context, templateID int64) string {
	var name string
	if err := h.DB.QueryRowContext(ctx, "SELECT name FROM zone_templates WHERE id = ?", templateID).Scan(&name); err != nil {
		return ""
	}
	return name
}

// templateLabelFor returns a human-readable label for a template id: its
// name, or a "#<id>" fallback when the name is unavailable.
func (h *Handler) templateLabelFor(ctx context.Context, templateID int64, templateIDStr string) string {
	if name := h.getTemplateName(ctx, templateID); name != "" {
		return name
	}
	return "#" + templateIDStr
}

// ApplyTemplateToZone applies template records to an existing zone.
func (h *Handler) ApplyTemplateToZone(w http.ResponseWriter, r *http.Request) {
	zoneID := r.PathValue("zone_id")
	templateIDStr := strings.TrimSpace(r.FormValue("template_id"))

	if templateIDStr == "" {
		h.renderError(w, r, "Template ID is required")
		return
	}

	templateID, err := strconv.ParseInt(templateIDStr, 10, 64)
	if err != nil {
		h.renderError(w, r, "Invalid template ID")
		return
	}

	records, err := h.getTemplateRecords(r.Context(), templateID)
	if err != nil {
		h.renderInternalError(w, r, "Failed to fetch template records", err)
		return
	}
	if len(records) == 0 {
		h.renderError(w, r, "Template has no records")
		return
	}

	vars := h.collectTemplateVars(r)
	templateLabel := h.templateLabelFor(r.Context(), templateID, templateIDStr)
	rrsets, err := h.substituteTemplateRecords(zoneID, templateLabel, records, vars)
	if err != nil {
		h.renderError(w, r, err.Error())
		return
	}

	// LUA records carry executable Lua evaluated by PowerDNS: only DNS
	// administrators may write them. This early gate preserves the
	// flow-specific 403 before any PowerDNS call; the dnsops service
	// repeats the gate for defense-in-depth.
	user := middleware.GetUser(r)
	for _, rs := range rrsets {
		if err := dnsops.RequireLuaRecordWriter(user, rs.Type); err != nil {
			h.renderErrorStatus(w, r, http.StatusForbidden, "Only DNS administrators can manage LUA records")
			return
		}
	}

	// Merge into the zone's existing records instead of REPLACing them: a
	// template applied to a live zone used to silently wipe every record of
	// the RRSets it touches (apex TXT verification records, existing MX
	// targets…). Same flow as BatchCreateRecords — fetch, merge preserving
	// siblings, one final wire-format pass with dedup — so the template
	// only ADDS records that are not already there. The template RRSets are
	// in wire form (priority embedded); detach the priority back to the
	// read-path form first, because the final pass re-embeds it and is not
	// idempotent for MX/SRV. The write itself (authorization, per-zone lock,
	// fetch→merge→PATCH, audit) lives in the dnsops service.
	templateReadForm := dnsops.SplitEmbeddedPriorities(rrsets)

	// The audit row names the template by its label and carries bounded
	// before/after snapshots of the touched RRSets: the pre-apply zone state
	// for the template's keys and the post-merge write payload. The counts
	// describe what PowerDNS actually received (after merge/dedup), matching
	// the batch-create summary convention.
	audit := dnsops.BatchAudit{
		Action: "apply_template",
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
	if err := h.Ops.CreateRecordsBatch(r.Context(), user, zoneID, templateReadForm, nil, audit); err != nil {
		h.renderBatchServiceError(w, r, zoneID, err, "Failed to create records from template")
		return
	}
	zoneRedirect(w, r, zoneID, "")
}

// getTemplateRecords returns all records for a template. ctx propagates
// request cancellation into the query. A database failure is returned to the
// caller: an outage must not be misreported as "template has no records".
func (h *Handler) getTemplateRecords(ctx context.Context, templateID int64) ([]models.ZoneTemplateRecord, error) {
	rows, err := h.DB.QueryContext(ctx,
		"SELECT id, template_id, name, type, content, ttl, priority, disabled FROM zone_template_records WHERE template_id = ? ORDER BY type, name",
		templateID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var records []models.ZoneTemplateRecord
	for rows.Next() {
		var r models.ZoneTemplateRecord
		var disabled int
		if err := rows.Scan(&r.ID, &r.TemplateID, &r.Name, &r.Type, &r.Content, &r.TTL, &r.Priority, &disabled); err != nil {
			return nil, err
		}
		r.Disabled = disabled != 0
		records = append(records, r)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return records, nil
}

// getAllTemplates returns all templates (for dropdown selectors). ctx
// propagates request cancellation into the query.
func (h *Handler) getAllTemplates(ctx context.Context) ([]models.ZoneTemplate, error) {
	rows, err := h.DB.QueryContext(ctx, "SELECT id, name, description, is_builtin, created_at, updated_at FROM zone_templates ORDER BY name")
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var templates []models.ZoneTemplate
	for rows.Next() {
		var t models.ZoneTemplate
		if err := rows.Scan(&t.ID, &t.Name, &t.Description, &t.IsBuiltin, &t.CreatedAt, &t.UpdatedAt); err != nil {
			return nil, err
		}
		templates = append(templates, t)
	}
	return templates, nil
}

// substituteTemplateRecords replaces template variables in record names and
// contents and converts template records to PowerDNS RRSets. Missing SOA timer
// variables fall back to templateVarDefaults. It returns an error if any
// placeholder is left unsubstituted (a required variable was not provided).
//
// Each fully-substituted record is validated (type, name, content, priority)
// exactly like the other write paths — web form, REST API, BIND/CSV import —
// so a stored template with a placeholder that resolves to an invalid value
// fails with a precise message instead of an opaque PowerDNS rejection.
// templateLabel names the template in validation errors so the operator knows
// which definition to fix. Records with unresolved variables skip validation:
// they are already reported by the aggregated missing-variable error, which
// stays the primary diagnosis.
//
// Substitution is a single pass: a strings.Replacer never re-scans replacement
// text, so a variable value that itself contains another variable's
// placeholder (e.g. MX_HOST="{{ZONE}}") is emitted literally and reported as
// unresolved instead of being substituted only when map iteration happened to
// visit the outer variable first — the previous map-range loop made the same
// request succeed or fail at random. The pair order is canonical
// (TemplateVariables order, then any extra keys sorted) so the outcome never
// depends on Go's randomised map iteration; the function still accepts
// variables beyond TemplateVariables.
//
// Rows that resolve to the same name+type are merged into a single RRSet:
// PowerDNS 4.2+ rejects a PATCH body carrying two RRSets with the same name
// and type, and the built-in templates legitimately hold several rows per
// RRSet (two @ NS lines, one per nameserver). See groupTemplateRRSets.
func (h *Handler) substituteTemplateRecords(zoneID, templateLabel string, records []models.ZoneTemplateRecord, vars map[string]string) ([]models.RRSet, error) {
	zoneName := models.UnescapeZoneID(zoneID)

	// Merge defaults under the caller-provided values without mutating vars.
	merged := make(map[string]string, len(vars)+len(templateVarDefaults))
	for k, v := range templateVarDefaults {
		merged[k] = v
	}
	for k, v := range vars {
		if v != "" {
			merged[k] = v
		}
	}
	if _, ok := merged["ZONE"]; !ok {
		merged["ZONE"] = zoneName
	}

	replacer := templateVarReplacer(merged)

	rrsets := make([]models.RRSet, 0, len(records))
	missing := make(map[string]struct{})

	for i, r := range records {
		// Rows may predate the canonical-type entry normalisation, so
		// uppercase here too: the wire-format spec lookup and the grouping
		// key below are case-sensitive.
		rtype := dnsops.CanonicalRecordType(r.Type)
		name := replacer.Replace(r.Name)
		content := replacer.Replace(r.Content)

		incomplete := false
		for _, leftover := range unsubstitutedVar.FindAllString(name+" "+content, -1) {
			missing[strings.Trim(leftover, "{}")] = struct{}{}
			incomplete = true
		}
		priority := 0

		if name == "@" {
			name = zoneName
		} else if !strings.HasSuffix(name, ".") {
			name = name + "." + zoneName
		}

		if !incomplete {
			// Validate the substituted record (final FQDN name, logical
			// content before wire normalisation). The error names the
			// template, the 1-based record index and the template's original
			// (pre-substitution) name so the operator can locate the line to
			// fix in the template editor.
			if err := validateParsedRecord(rtype, name, content, r.Priority, r.TTL); err != nil {
				return nil, fmt.Errorf("template %q, record %d (%s %s): %w", templateLabel, i+1, rtype, r.Name, err)
			}

			// Embed MX/SRV priority into the content; PDNS rejects a separate
			// "priority" element in the PATCH body. Records with unresolved
			// variables skip this pass entirely: normalizing {{VAR}}-laden
			// content would trip a spurious priority conflict, and the
			// aggregated missing-variable error below stays the primary
			// diagnosis.
			var err error
			content, priority, err = dnsops.PrepareRecordContent(rtype, content, r.Priority)
			if err != nil {
				return nil, fmt.Errorf("template %q, record %d (%s %s): %w", templateLabel, i+1, rtype, r.Name, err)
			}
		}
		rrsets = append(rrsets, models.RRSet{
			Name:    name,
			Type:    rtype,
			TTL:     r.TTL,
			Records: []models.RecordInfo{{Content: content, Priority: priority, Disabled: r.Disabled}},
		})
	}

	if len(missing) > 0 {
		names := make([]string, 0, len(missing))
		for v := range missing {
			names = append(names, v)
		}
		sort.Strings(names)
		return nil, fmt.Errorf("missing template variable(s): %s", strings.Join(names, ", "))
	}

	return groupTemplateRRSets(rrsets), nil
}

// groupTemplateRRSets merges the one-record-per-row RRSets produced by
// substitution into one RRSet per name+type. PowerDNS 4.2+ rejects a PATCH
// body that carries two RRSets with the same name and type, and templates
// legitimately hold several rows for one RRSet (the built-in definitions have
// two @ NS lines, one per nameserver) — ungrouped, the whole template was
// rejected with a 422. Mirrors dnsops.MergeRRSets / groupBindRecords. The first
// row's TTL wins (getTemplateRecords returns rows in a deterministic ORDER
// BY), and records that canonicalise to identical wire content are dropped:
// PowerDNS also rejects duplicate records inside an RRSet.
func groupTemplateRRSets(rrsets []models.RRSet) []models.RRSet {
	if len(rrsets) < 2 {
		return rrsets
	}
	out := make([]models.RRSet, 0, len(rrsets))
	index := make(map[string]int, len(rrsets))
	for _, rr := range rrsets {
		key := rr.Name + "|" + rr.Type
		if i, ok := index[key]; ok {
			out[i].Records = append(out[i].Records, rr.Records...)
			continue
		}
		index[key] = len(out)
		out = append(out, rr)
	}
	for i := range out {
		out[i].Records = dnsops.DedupRecordsByContent(out[i].Records)
	}
	return out
}

// templateVarReplacer builds a single-pass replacer for the merged variable
// set. Pair order is canonical — the declared TemplateVariables first, in
// declaration order, then any extra keys sorted alphabetically — so two
// identical calls always produce byte-identical substitutions regardless of
// Go's randomised map iteration. Because strings.Replacer scans the input
// once and never re-scans replacement text, a value containing another
// variable's placeholder is emitted literally rather than substituted
// depending on iteration order.
func templateVarReplacer(merged map[string]string) *strings.Replacer {
	known := make(map[string]struct{}, len(TemplateVariables))
	for _, v := range TemplateVariables {
		known[v] = struct{}{}
	}
	var extras []string
	for k := range merged {
		if _, ok := known[k]; !ok {
			extras = append(extras, k)
		}
	}
	sort.Strings(extras)

	pairs := make([]string, 0, 2*(len(TemplateVariables)+len(extras)))
	for _, v := range TemplateVariables {
		if val, ok := merged[v]; ok {
			pairs = append(pairs, "{{"+v+"}}", val)
		}
	}
	for _, v := range extras {
		pairs = append(pairs, "{{"+v+"}}", merged[v])
	}
	return strings.NewReplacer(pairs...)
}

// collectTemplateVars extracts template variable values from a form.
func (h *Handler) collectTemplateVars(r *http.Request) map[string]string {
	vars := make(map[string]string)
	for _, v := range TemplateVariables {
		if val := strings.TrimSpace(r.FormValue("var_" + v)); val != "" {
			vars[v] = val
		}
	}
	return vars
}

// parseTemplateRecordForm extracts and validates a template record from form
// values. It applies the same validation as the live record paths so an admin
// cannot store a template with an unknown type or a structurally invalid
// content that would only fail at zone-creation time.
//
// Template variables ("{{ZONE}}", "{{IP}}", …) make the literal name/content
// invalid until substitution, so name/content validation is skipped when the
// field contains a "{{" placeholder. Type and TTL/priority are always
// validated (they never carry variables).
// errInvalidTemplateID marks a non-numeric template ID on the template-record
// form path. Go error strings stay lowercase (ST1005); the caller renders the
// capitalized user-facing message, matching the path-value handlers.
var errInvalidTemplateID = errors.New("invalid template ID")

func parseTemplateRecordForm(r *http.Request, templateIDStr string) (models.ZoneTemplateRecord, error) {
	templateID, err := strconv.ParseInt(templateIDStr, 10, 64)
	if err != nil {
		return models.ZoneTemplateRecord{}, errInvalidTemplateID
	}
	name := strings.TrimSpace(r.FormValue("name"))
	rtype := dnsops.CanonicalRecordType(r.FormValue("type"))
	content := strings.TrimSpace(r.FormValue("content"))

	ttlStr := strings.TrimSpace(r.FormValue("ttl"))
	ttl := 3600
	if ttlStr != "" {
		v, err := strconv.Atoi(ttlStr)
		if err != nil || v <= 0 || v > validators.MaxRecordTTL {
			return models.ZoneTemplateRecord{}, fmt.Errorf("invalid TTL: must be a positive integer not exceeding %d", validators.MaxRecordTTL)
		}
		ttl = v
	}
	priorityStr := strings.TrimSpace(r.FormValue("priority"))
	priority := 0
	if priorityStr != "" {
		v, err := strconv.Atoi(priorityStr)
		if err != nil || v < 0 {
			return models.ZoneTemplateRecord{}, fmt.Errorf("invalid priority: must be a non-negative integer")
		}
		priority = v
	}
	disabled := r.FormValue("disabled") == "on"

	if err := validators.ValidateRecordType(rtype); err != nil {
		return models.ZoneTemplateRecord{}, fmt.Errorf("invalid record type '%s': %w", rtype, err)
	}
	if err := validators.ValidateRecordPriority(rtype, priority); err != nil {
		return models.ZoneTemplateRecord{}, err
	}
	// Skip name/content validation when template variables are present — the
	// literal value is invalid until "{{ZONE}}"/"{{IP}}"/… are substituted at
	// zone-creation time.
	if !strings.Contains(name, "{{") {
		if err := validators.ValidateRecordName(name); err != nil {
			return models.ZoneTemplateRecord{}, fmt.Errorf("invalid record name: %w", err)
		}
	}
	if !strings.Contains(content, "{{") {
		if err := validators.ValidateRecordContent(rtype, content); err != nil {
			return models.ZoneTemplateRecord{}, fmt.Errorf("invalid record content: %w", err)
		}
	}

	return models.ZoneTemplateRecord{
		TemplateID: templateID,
		Name:       name,
		Type:       rtype,
		Content:    content,
		TTL:        ttl,
		Priority:   priority,
		Disabled:   disabled,
	}, nil
}

// SeedBuiltinTemplates creates the built-in zone templates if they don't exist.
func (h *Handler) SeedBuiltinTemplates() error {
	builtins := []struct {
		name    string
		desc    string
		records []models.ZoneTemplateRecord
	}{
		{
			name: "standard",
			desc: "SOA + NS records only",
			records: []models.ZoneTemplateRecord{
				{Name: "@", Type: "SOA", Content: "ns1.{{ZONE}} hostmaster.{{ZONE}} 1 {{REFRESH}} {{RETRY}} {{EXPIRE}} {{MINIMUM}}", TTL: 3600},
				{Name: "@", Type: "NS", Content: "ns1.{{ZONE}}", TTL: 86400},
				{Name: "@", Type: "NS", Content: "ns2.{{ZONE}}", TTL: 86400},
			},
		},
		{
			name: "mail",
			desc: "SOA + NS + MX + SPF + DKIM + DMARC",
			records: []models.ZoneTemplateRecord{
				{Name: "@", Type: "SOA", Content: "ns1.{{ZONE}} hostmaster.{{ZONE}} 1 10800 3600 604800 3600", TTL: 3600},
				{Name: "@", Type: "NS", Content: "ns1.{{ZONE}}", TTL: 86400},
				{Name: "@", Type: "NS", Content: "ns2.{{ZONE}}", TTL: 86400},
				{Name: "@", Type: "MX", Content: "{{MX_HOST}}", TTL: 3600, Priority: 10},
				{Name: "@", Type: "TXT", Content: "v=spf1 mx ~all", TTL: 3600},
				{Name: "*._domainkey", Type: "TXT", Content: "v=DKIM1; k=rsa; p=REPLACE_WITH_PUBLIC_KEY", TTL: 3600},
				{Name: "_dmarc", Type: "TXT", Content: "v=DMARC1; p=none; rua=mailto:dmarc@{{ZONE}}", TTL: 3600},
			},
		},
		{
			name: "web",
			desc: "SOA + NS + A/AAAA + CNAME www",
			records: []models.ZoneTemplateRecord{
				{Name: "@", Type: "SOA", Content: "ns1.{{ZONE}} hostmaster.{{ZONE}} 1 10800 3600 604800 3600", TTL: 3600},
				{Name: "@", Type: "NS", Content: "ns1.{{ZONE}}", TTL: 86400},
				{Name: "@", Type: "NS", Content: "ns2.{{ZONE}}", TTL: 86400},
				{Name: "@", Type: "A", Content: "{{IP}}", TTL: 3600},
				{Name: "@", Type: "AAAA", Content: "{{IP6}}", TTL: 3600},
				{Name: "www", Type: "CNAME", Content: "{{ZONE}}", TTL: 3600},
			},
		},
		{
			name: "redirect",
			desc: "SOA + NS + A + URL redirect",
			records: []models.ZoneTemplateRecord{
				{Name: "@", Type: "SOA", Content: "ns1.{{ZONE}} hostmaster.{{ZONE}} 1 10800 3600 604800 3600", TTL: 3600},
				{Name: "@", Type: "NS", Content: "ns1.{{ZONE}}", TTL: 86400},
				{Name: "@", Type: "NS", Content: "ns2.{{ZONE}}", TTL: 86400},
				{Name: "@", Type: "A", Content: "{{IP}}", TTL: 3600},
			},
		},
	}

	for _, b := range builtins {
		var exists int
		if err := h.DB.QueryRow("SELECT COUNT(*) FROM zone_templates WHERE name = ?", b.name).Scan(&exists); err != nil {
			return fmt.Errorf("check builtin template %s: %w", b.name, err)
		}
		if exists > 0 {
			continue
		}

		templateID, err := h.DB.ExecReturnID(context.Background(),
			"INSERT INTO zone_templates (name, description, is_builtin) VALUES (?, ?, 1)",
			b.name, b.desc,
		)
		if err != nil {
			return fmt.Errorf("insert builtin template %s: %w", b.name, err)
		}

		for _, rec := range b.records {
			disabled := 0
			if rec.Disabled {
				disabled = 1
			}
			_, err := h.DB.Exec(
				"INSERT INTO zone_template_records (template_id, name, type, content, ttl, priority, disabled) VALUES (?, ?, ?, ?, ?, ?, ?)",
				templateID, rec.Name, rec.Type, rec.Content, rec.TTL, rec.Priority, disabled,
			)
			if err != nil {
				return fmt.Errorf("insert builtin template record for %s: %w", b.name, err)
			}
		}
		logger.Info("seeded builtin template", "name", b.name)
	}

	return nil
}
