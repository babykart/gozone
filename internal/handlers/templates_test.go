package handlers

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/babykart/gozone/internal/middleware"
	"github.com/babykart/gozone/internal/models"
	"github.com/babykart/gozone/internal/testutil"
)

func seedTemplate(t *testing.T, h *Handler, name, description string) int64 {
	t.Helper()
	return insertReturnID(t, h.DB,
		"INSERT INTO zone_templates (name, description) VALUES (?, ?)",
		name, description,
	)
}

func seedTemplateRecord(t *testing.T, h *Handler, templateID int64, name, rtype, content string, ttl int) int64 {
	t.Helper()
	return insertReturnID(t, h.DB,
		"INSERT INTO zone_template_records (template_id, name, type, content, ttl) VALUES (?, ?, ?, ?, ?)",
		templateID, name, rtype, content, ttl,
	)
}

func TestListTemplates(t *testing.T) {
	t.Parallel()
	h, srv := newTestHandlerWithPDNS(t, pdnsEmptyHandler())
	defer srv.Close()

	seedTemplate(t, h, "my-template", "A test template")

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	w := httptest.NewRecorder()
	r := withUserContext(httptest.NewRequest(http.MethodGet, "/templates", nil), user)
	h.ListTemplates(w, r)

	if w.Code != http.StatusOK {
		t.Errorf("expected 200, got %d", w.Code)
	}
	if !strings.Contains(w.Body.String(), "my-template") {
		t.Errorf("expected response to contain template name")
	}
}

func TestListTemplates_Empty(t *testing.T) {
	t.Parallel()
	h, srv := newTestHandlerWithPDNS(t, pdnsEmptyHandler())
	defer srv.Close()

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	w := httptest.NewRecorder()
	r := withUserContext(httptest.NewRequest(http.MethodGet, "/templates", nil), user)
	h.ListTemplates(w, r)

	if w.Code != http.StatusOK {
		t.Errorf("expected 200, got %d", w.Code)
	}
}

func TestListTemplates_PaginationAndSearch(t *testing.T) {
	t.Parallel()
	h, srv := newTestHandlerWithPDNS(t, pdnsEmptyHandler())
	defer srv.Close()

	seedTemplate(t, h, "alpha-template", "first")
	seedTemplate(t, h, "beta-template", "second")
	seedTemplate(t, h, "gamma-other", "third")

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	w := httptest.NewRecorder()
	r := withUserContext(httptest.NewRequest(http.MethodGet, "/templates?search=template&PerPage=1&Page=2", nil), user)
	h.ListTemplates(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Code)
	}

	body := w.Body.String()
	if !strings.Contains(body, "beta-template") {
		t.Errorf("expected page 2 to contain beta-template, body: %s", body)
	}
	if strings.Contains(body, "alpha-template") {
		t.Errorf("did not expect alpha-template on page 2, body: %s", body)
	}
	if strings.Contains(body, "gamma-other") {
		t.Errorf("did not expect gamma-other after filtering by 'template', body: %s", body)
	}
	if !strings.Contains(body, "PageInfo=") || !strings.Contains(body, "Search=template") {
		t.Errorf("expected pagination info in response, body: %s", body)
	}
}

func TestCreateTemplatePage(t *testing.T) {
	t.Parallel()
	h, srv := newTestHandlerWithPDNS(t, pdnsEmptyHandler())
	defer srv.Close()

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	w := httptest.NewRecorder()
	r := withUserContext(httptest.NewRequest(http.MethodGet, "/templates/new", nil), user)
	h.CreateTemplatePage(w, r)

	if w.Code != http.StatusOK {
		t.Errorf("expected 200, got %d", w.Code)
	}
}

func TestCreateTemplate_Success(t *testing.T) {
	t.Parallel()
	h, srv := newTestHandlerWithPDNS(t, pdnsEmptyHandler())
	defer srv.Close()

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	w := httptest.NewRecorder()
	body := "name=web-template&description=A+web+template"
	r := withUserContext(httptest.NewRequest(http.MethodPost, "/templates/create", strings.NewReader(body)), user)
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	h.CreateTemplate(w, r)

	if w.Code != http.StatusSeeOther {
		t.Errorf("expected 303, got %d", w.Code)
	}
	loc := w.Header().Get("Location")
	if !strings.HasPrefix(loc, "/templates/") || !strings.HasSuffix(loc, "/edit") {
		t.Errorf("expected redirect to /templates/{id}/edit, got %s", loc)
	}
}

func TestCreateTemplate_EmptyName(t *testing.T) {
	t.Parallel()
	h, srv := newTestHandlerWithPDNS(t, pdnsEmptyHandler())
	defer srv.Close()

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	w := httptest.NewRecorder()
	r := withUserContext(httptest.NewRequest(http.MethodPost, "/templates/create", strings.NewReader("name=")), user)
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	h.CreateTemplate(w, r)

	if w.Code != http.StatusBadRequest {
		t.Errorf("expected 400, got %d", w.Code)
	}
	if !strings.Contains(w.Body.String(), "Template name is required") {
		t.Errorf("expected error message, got %s", w.Body.String())
	}
}

func TestCreateTemplate_DuplicateName(t *testing.T) {
	t.Parallel()
	h, srv := newTestHandlerWithPDNS(t, pdnsEmptyHandler())
	defer srv.Close()

	seedTemplate(t, h, "dup-template", "")

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	w := httptest.NewRecorder()
	r := withUserContext(httptest.NewRequest(http.MethodPost, "/templates/create", strings.NewReader("name=dup-template")), user)
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	h.CreateTemplate(w, r)

	if w.Code != http.StatusBadRequest {
		t.Errorf("expected 400, got %d", w.Code)
	}
	if !strings.Contains(w.Body.String(), "already exists") {
		t.Errorf("expected duplicate name error, got %s", w.Body.String())
	}
}

func TestEditTemplatePage(t *testing.T) {
	t.Parallel()
	h, srv := newTestHandlerWithPDNS(t, pdnsEmptyHandler())
	defer srv.Close()

	templateID := seedTemplate(t, h, "edit-tmpl", "desc")
	seedTemplateRecord(t, h, templateID, "@", "A", "{{IP}}", 3600)

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/templates/"+strconv.FormatInt(templateID, 10)+"/edit", nil)
	r.SetPathValue("template_id", strconv.FormatInt(templateID, 10))
	r = withUserContext(r, user)
	h.EditTemplatePage(w, r)

	if w.Code != http.StatusOK {
		t.Errorf("expected 200, got %d", w.Code)
	}
	if !strings.Contains(w.Body.String(), "edit-tmpl") {
		t.Errorf("expected response to contain template name")
	}
}

func TestEditTemplatePage_NotFound(t *testing.T) {
	t.Parallel()
	h, srv := newTestHandlerWithPDNS(t, pdnsEmptyHandler())
	defer srv.Close()

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/templates/99999/edit", nil)
	r.SetPathValue("template_id", "99999")
	r = withUserContext(r, user)
	h.EditTemplatePage(w, r)

	if w.Code != http.StatusNotFound {
		t.Errorf("expected 404, got %d", w.Code)
	}
	if !strings.Contains(w.Body.String(), "Template not found") {
		t.Errorf("expected 'Template not found', got %s", w.Body.String())
	}
}

func TestUpdateTemplate_Success(t *testing.T) {
	t.Parallel()
	h, srv := newTestHandlerWithPDNS(t, pdnsEmptyHandler())
	defer srv.Close()

	templateID := seedTemplate(t, h, "old-name", "")

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	w := httptest.NewRecorder()
	body := "name=new-name&description=new+desc"
	r := httptest.NewRequest(http.MethodPost, "/templates/"+strconv.FormatInt(templateID, 10)+"/update", strings.NewReader(body))
	r.SetPathValue("template_id", strconv.FormatInt(templateID, 10))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r = withUserContext(r, user)
	h.UpdateTemplate(w, r)

	if w.Code != http.StatusSeeOther {
		t.Errorf("expected 303, got %d: %s", w.Code, w.Body.String())
	}

	var name string
	h.DB.QueryRow("SELECT name FROM zone_templates WHERE id = ?", templateID).Scan(&name)
	if name != "new-name" {
		t.Errorf("expected name 'new-name', got %q", name)
	}
}

// TestUpdateTemplate_DuplicateName covers the second site of the unique-name
// sentinel (templates.go UpdateTemplate): renaming a template to a name that
// already exists must surface a 400 with a friendly message via the
// dialect-aware database.ErrUniqueViolation sentinel instead of
// driver-specific text matching.
func TestUpdateTemplate_DuplicateName(t *testing.T) {
	t.Parallel()
	h, srv := newTestHandlerWithPDNS(t, pdnsEmptyHandler())
	defer srv.Close()

	seedTemplate(t, h, "existing-template", "")
	templateID := seedTemplate(t, h, "my-template", "")

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/templates/"+strconv.FormatInt(templateID, 10)+"/update", strings.NewReader("name=existing-template"))
	r.SetPathValue("template_id", strconv.FormatInt(templateID, 10))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r = withUserContext(r, user)
	h.UpdateTemplate(w, r)

	if w.Code != http.StatusBadRequest {
		t.Errorf("expected 400, got %d: %s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), "already exists") {
		t.Errorf("expected duplicate name error, got %s", w.Body.String())
	}

	// The renamed template must NOT have taken the colliding name; the
	// original owner of the colliding name is unchanged.
	var myName string
	h.DB.QueryRow("SELECT name FROM zone_templates WHERE id = ?", templateID).Scan(&myName)
	if myName != "my-template" {
		t.Errorf("rename must be rolled back; expected 'my-template', got %q", myName)
	}
	var dupCount int
	h.DB.QueryRow("SELECT COUNT(*) FROM zone_templates WHERE name = ?", "existing-template").Scan(&dupCount)
	if dupCount != 1 {
		t.Errorf("expected exactly one 'existing-template' row, got %d", dupCount)
	}
}

// TestUpdateTemplate_NonexistentIDRejected pins the missing-template branch
// of UpdateTemplate: a well-formed id matching no zone_templates row must
// surface a "Template not found" error — never a 303 success redirect and
// never an update_template audit row for a template that does not exist.
func TestUpdateTemplate_NonexistentIDRejected(t *testing.T) {
	t.Parallel()
	h, srv := newTestHandlerWithPDNS(t, pdnsEmptyHandler())
	defer srv.Close()

	admin := seedAdminUser(t, h)

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/templates/99999/update",
		strings.NewReader("name=ghost-template&description=should+not+exist"))
	r.SetPathValue("template_id", "99999")
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r = withUserContext(r, admin)
	h.UpdateTemplate(w, r)

	if w.Code == http.StatusSeeOther {
		t.Fatalf("updating a nonexistent template must not redirect to success (303): %s", w.Header().Get("Location"))
	}
	if w.Code != http.StatusNotFound && w.Code != http.StatusBadRequest {
		t.Errorf("expected 404 (or 400) for a nonexistent template, got %d (body: %s)", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), "Template not found") {
		t.Errorf("expected 'Template not found' in the error page, got: %s", w.Body.String())
	}
	if n := countActivity(t, h, "update_template"); n != 0 {
		t.Errorf("a rejected template update must not write update_template audit rows, got %d", n)
	}
	var count int
	if err := h.DB.QueryRow("SELECT COUNT(*) FROM zone_templates WHERE id = 99999").Scan(&count); err != nil {
		t.Fatalf("count template 99999: %v", err)
	}
	if count != 0 {
		t.Errorf("template 99999 must still not exist, got %d rows", count)
	}
}

// TestUpdateTemplate_ExistingIDStillUpdates guards the RowsAffected==0
// existence-check branch of UpdateTemplate: both an actual change and a
// same-value update on an EXISTING template (MySQL reports RowsAffected == 0
// when no column value changes) must still succeed with 303 and one
// update_template audit row — the existence SELECT must not turn a no-change
// update into a false 404.
func TestUpdateTemplate_ExistingIDStillUpdates(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name       string
		seedName   string
		seedDesc   string
		formName   string
		formDesc   string
		wantDBName string
		wantDBDesc string
	}{
		{
			name:       "changed values update the row",
			seedName:   "guard-before",
			seedDesc:   "before-desc",
			formName:   "guard-after",
			formDesc:   "after-desc",
			wantDBName: "guard-after",
			wantDBDesc: "after-desc",
		},
		{
			name:       "unchanged values still succeed",
			seedName:   "guard-same",
			seedDesc:   "same-desc",
			formName:   "guard-same",
			formDesc:   "same-desc",
			wantDBName: "guard-same",
			wantDBDesc: "same-desc",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h, srv := newTestHandlerWithPDNS(t, pdnsEmptyHandler())
			defer srv.Close()

			admin := seedAdminUser(t, h)
			templateID := seedTemplate(t, h, tc.seedName, tc.seedDesc)
			idStr := strconv.FormatInt(templateID, 10)

			form := url.Values{"name": {tc.formName}, "description": {tc.formDesc}}
			w := httptest.NewRecorder()
			r := httptest.NewRequest(http.MethodPost, "/templates/"+idStr+"/update", strings.NewReader(form.Encode()))
			r.SetPathValue("template_id", idStr)
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			r = withUserContext(r, admin)
			h.UpdateTemplate(w, r)

			if w.Code != http.StatusSeeOther {
				t.Fatalf("expected 303 redirect, got %d (body: %s)", w.Code, w.Body.String())
			}
			if loc, want := w.Header().Get("Location"), "/templates/"+idStr+"/edit"; loc != want {
				t.Errorf("Location = %q, want %q", loc, want)
			}

			var gotName, gotDesc string
			if err := h.DB.QueryRow("SELECT name, description FROM zone_templates WHERE id = ?", templateID).Scan(&gotName, &gotDesc); err != nil {
				t.Fatalf("read updated template: %v", err)
			}
			if gotName != tc.wantDBName || gotDesc != tc.wantDBDesc {
				t.Errorf("stored template = (%q, %q), want (%q, %q)", gotName, gotDesc, tc.wantDBName, tc.wantDBDesc)
			}
			if n := countActivity(t, h, "update_template"); n != 1 {
				t.Errorf("expected exactly 1 update_template audit row, got %d", n)
			}
		})
	}
}

func TestDeleteTemplate(t *testing.T) {
	t.Parallel()
	h, srv := newTestHandlerWithPDNS(t, pdnsEmptyHandler())
	defer srv.Close()

	templateID := seedTemplate(t, h, "delete-me", "")

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/templates/"+strconv.FormatInt(templateID, 10)+"/delete", nil)
	r.SetPathValue("template_id", strconv.FormatInt(templateID, 10))
	r = withUserContext(r, user)
	h.DeleteTemplate(w, r)

	if w.Code != http.StatusSeeOther {
		t.Errorf("expected 303, got %d", w.Code)
	}

	var count int
	h.DB.QueryRow("SELECT COUNT(*) FROM zone_templates WHERE id = ?", templateID).Scan(&count)
	if count != 0 {
		t.Error("expected template to be deleted")
	}
}

func TestDeleteBuiltinTemplate(t *testing.T) {
	t.Parallel()
	h, srv := newTestHandlerWithPDNS(t, pdnsEmptyHandler())
	defer srv.Close()

	templateID := insertReturnID(t, h.DB,
		"INSERT INTO zone_templates (name, description, is_builtin) VALUES (?, ?, ?)",
		"builtin-tmpl", "A built-in template", true,
	)

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/templates/"+strconv.FormatInt(templateID, 10)+"/delete", nil)
	r.SetPathValue("template_id", strconv.FormatInt(templateID, 10))
	r = withUserContext(r, user)
	h.DeleteTemplate(w, r)

	body := w.Body.String()
	if !strings.Contains(body, "Cannot delete a built-in template") {
		t.Errorf("expected built-in guard error, got: %s", body)
	}

	var count int
	h.DB.QueryRow("SELECT COUNT(*) FROM zone_templates WHERE id = ?", templateID).Scan(&count)
	if count != 1 {
		t.Error("expected built-in template to still exist")
	}
}

func TestAddTemplateRecord(t *testing.T) {
	t.Parallel()
	h, srv := newTestHandlerWithPDNS(t, pdnsEmptyHandler())
	defer srv.Close()

	templateID := seedTemplate(t, h, "record-tmpl", "")

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	w := httptest.NewRecorder()
	body := "name=@&type=A&content=192.0.2.1&ttl=3600&priority=0"
	r := httptest.NewRequest(http.MethodPost, "/templates/"+strconv.FormatInt(templateID, 10)+"/records/add", strings.NewReader(body))
	r.SetPathValue("template_id", strconv.FormatInt(templateID, 10))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r = withUserContext(r, user)
	h.AddTemplateRecord(w, r)

	if w.Code != http.StatusSeeOther {
		t.Errorf("expected 303, got %d", w.Code)
	}

	var count int
	h.DB.QueryRow("SELECT COUNT(*) FROM zone_template_records WHERE template_id = ?", templateID).Scan(&count)
	if count != 1 {
		t.Errorf("expected 1 record, got %d", count)
	}
}

func TestDeleteTemplateRecord(t *testing.T) {
	t.Parallel()
	h, srv := newTestHandlerWithPDNS(t, pdnsEmptyHandler())
	defer srv.Close()

	templateID := seedTemplate(t, h, "del-record-tmpl", "")
	recordID := seedTemplateRecord(t, h, templateID, "@", "A", "10.0.0.1", 3600)

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/templates/"+strconv.FormatInt(templateID, 10)+"/records/"+strconv.FormatInt(recordID, 10)+"/delete", nil)
	r.SetPathValue("template_id", strconv.FormatInt(templateID, 10))
	r.SetPathValue("record_id", strconv.FormatInt(recordID, 10))
	r = withUserContext(r, user)
	h.DeleteTemplateRecord(w, r)

	if w.Code != http.StatusSeeOther {
		t.Errorf("expected 303, got %d", w.Code)
	}

	var count int
	h.DB.QueryRow("SELECT COUNT(*) FROM zone_template_records WHERE id = ?", recordID).Scan(&count)
	if count != 0 {
		t.Error("expected record to be deleted")
	}
}

func TestDeleteTemplate_AuditCarriesNameAndBeforeImage(t *testing.T) {
	t.Parallel()
	h, srv := newTestHandlerWithPDNS(t, pdnsEmptyHandler())
	defer srv.Close()

	userID := seedUserWithHash(t, h, "admin", "pass", "admin")
	templateID := insertReturnID(t, h.DB,
		"INSERT INTO zone_templates (name, description, is_builtin) VALUES (?, ?, 0)",
		"audit-delete-tmpl", "Template scheduled for deletion",
	)
	templateIDStr := strconv.FormatInt(templateID, 10)

	user := &models.User{ID: userID, Username: "admin", Role: "admin"}
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/templates/"+templateIDStr+"/delete", nil)
	r.SetPathValue("template_id", templateIDStr)
	r = withUserContext(r, user)
	h.DeleteTemplate(w, r)

	if w.Code != http.StatusSeeOther {
		t.Fatalf("expected 303, got %d (body: %s)", w.Code, w.Body.String())
	}

	var details, oldValue string
	if err := h.DB.QueryRow("SELECT details, old_value FROM activity_logs WHERE action = 'delete_template'").Scan(&details, &oldValue); err != nil {
		t.Fatalf("read delete_template audit row: %v", err)
	}

	wantDetails := "Deleted template audit-delete-tmpl (id: " + templateIDStr + ")"
	if details != wantDetails {
		t.Errorf("details = %q, want %q", details, wantDetails)
	}

	var snapshot struct {
		Name        string `json:"name"`
		Description string `json:"description"`
	}
	if err := json.Unmarshal([]byte(oldValue), &snapshot); err != nil {
		t.Fatalf("old_value must be a JSON object, got %q: %v", oldValue, err)
	}
	if snapshot.Name != "audit-delete-tmpl" || snapshot.Description != "Template scheduled for deletion" {
		t.Errorf("old_value snapshot = %+v, want the deleted template's name and description", snapshot)
	}
}

func TestDeleteTemplateRecord_AuditCarriesRecordAndTemplate(t *testing.T) {
	t.Parallel()
	h, srv := newTestHandlerWithPDNS(t, pdnsEmptyHandler())
	defer srv.Close()

	userID := seedUserWithHash(t, h, "admin", "pass", "admin")
	templateID := seedTemplate(t, h, "audit-record-tmpl", "")
	// MX with a non-zero priority and disabled=1: the audit snapshot must
	// carry all six columns, including the ones that default to zero.
	recordID := insertReturnID(t, h.DB,
		"INSERT INTO zone_template_records (template_id, name, type, content, ttl, priority, disabled) VALUES (?, ?, ?, ?, ?, ?, 1)",
		templateID, "mail", "MX", "mail.example.com.", 3600, 10,
	)
	templateIDStr := strconv.FormatInt(templateID, 10)
	recordIDStr := strconv.FormatInt(recordID, 10)

	user := &models.User{ID: userID, Username: "admin", Role: "admin"}
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/templates/"+templateIDStr+"/records/"+recordIDStr+"/delete", nil)
	r.SetPathValue("template_id", templateIDStr)
	r.SetPathValue("record_id", recordIDStr)
	r = withUserContext(r, user)
	h.DeleteTemplateRecord(w, r)

	if w.Code != http.StatusSeeOther {
		t.Fatalf("expected 303, got %d (body: %s)", w.Code, w.Body.String())
	}

	var details, oldValue string
	if err := h.DB.QueryRow("SELECT details, old_value FROM activity_logs WHERE action = 'delete_template_record'").Scan(&details, &oldValue); err != nil {
		t.Fatalf("read delete_template_record audit row: %v", err)
	}

	wantDetails := "Deleted MX record mail from template audit-record-tmpl"
	if details != wantDetails {
		t.Errorf("details = %q, want %q", details, wantDetails)
	}

	var snapshot struct {
		Name     string `json:"name"`
		Type     string `json:"type"`
		Content  string `json:"content"`
		TTL      int    `json:"ttl"`
		Priority int    `json:"priority"`
		Disabled int    `json:"disabled"`
	}
	if err := json.Unmarshal([]byte(oldValue), &snapshot); err != nil {
		t.Fatalf("old_value must be a JSON object, got %q: %v", oldValue, err)
	}
	if snapshot.Name != "mail" || snapshot.Type != "MX" || snapshot.Content != "mail.example.com." ||
		snapshot.TTL != 3600 || snapshot.Priority != 10 || snapshot.Disabled != 1 {
		t.Errorf("old_value snapshot = %+v, want the deleted MX mail mail.example.com. ttl=3600 prio=10 disabled record", snapshot)
	}
}

func TestApplyTemplateToZone(t *testing.T) {
	t.Parallel()
	h, srv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet {
			// Empty zone: the merge fetch reads no existing records.
			w.Write([]byte(`{"rrsets":[]}`)) // #nosec G104 -- test helper
			return
		}
		if r.Method == http.MethodPatch {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.WriteHeader(http.StatusInternalServerError)
	})
	defer srv.Close()

	templateID := seedTemplate(t, h, "apply-tmpl", "")
	seedTemplateRecord(t, h, templateID, "@", "A", "{{IP}}", 3600)

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	body := "template_id=" + strconv.FormatInt(templateID, 10) + "&var_IP=10.0.0.1"
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com./apply-template", strings.NewReader(body))
	r.SetPathValue("zone_id", "example.com.")
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r = withUserContext(r, user)
	h.ApplyTemplateToZone(w, r)

	if w.Code != http.StatusSeeOther {
		t.Errorf("expected 303, got %d", w.Code)
	}
}

// TestApplyTemplateToZone_RFC2317ZoneRedirectEscaped is the RFC 2317
// regression on the apply-template flow: the success redirect back to the
// zone view must
// percent-encode an RFC 2317 zone id — a raw "/" in the Location would split
// the zone id into two path segments and 404 the follow-up GET.
func TestApplyTemplateToZone_RFC2317ZoneRedirectEscaped(t *testing.T) {
	t.Parallel()
	h, srv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet {
			// Empty zone: the merge fetch reads no existing records.
			w.Write([]byte(`{"rrsets":[]}`)) // #nosec G104 -- test helper
			return
		}
		if r.Method == http.MethodPatch {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.WriteHeader(http.StatusInternalServerError)
	})
	defer srv.Close()

	templateID := seedTemplate(t, h, "rfc2317-tmpl", "")
	// An out-of-zone absolute record name keeps the record-name validator
	// (which accepts "/" owner labels) out of scope; the assertion targets
	// the redirect only.
	seedTemplateRecord(t, h, templateID, "www.example.com.", "A", "{{IP}}", 3600)

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	body := "template_id=" + strconv.FormatInt(templateID, 10) + "&var_IP=10.0.0.1"
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/x/apply-template", strings.NewReader(body))
	r.SetPathValue("zone_id", "0/25.2.0.192.in-addr.arpa.")
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r = withUserContext(r, user)
	h.ApplyTemplateToZone(w, r)

	if w.Code != http.StatusSeeOther {
		t.Fatalf("expected 303, got %d (body: %s)", w.Code, w.Body.String())
	}
	if loc, want := w.Header().Get("Location"), "/zones/0%2F25.2.0.192.in-addr.arpa."; loc != want {
		t.Errorf("Location = %q, want the percent-encoded %q", loc, want)
	}
}

// TestApplyTemplateToZone_RFC2317DefaultZoneVar pins the default ZONE
// variable path in ApplyTemplateToZone: when the operator submits no
// var_ZONE, both "{{ZONE}}" substitution and the resolution of "@"/relative
// template owner names must use the unescaped zone name (0/25…), not the
// PowerDNS-escaped zone ID (0=2F25…). The www TXT row carries "{{ZONE}}" as
// plain text so RDATA domain-name target validation stays strict.
func TestApplyTemplateToZone_RFC2317DefaultZoneVar(t *testing.T) {
	t.Parallel()
	var sent []models.RRSet
	h, srv := newTestHandlerWithPDNS(t, captureRRSets(t, &sent))
	defer srv.Close()

	templateID := seedTemplate(t, h, "rfc2317-default-zone", "")
	seedTemplateRecord(t, h, templateID, "@", "A", "{{IP}}", 3600)
	seedTemplateRecord(t, h, templateID, "www", "TXT", "{{ZONE}}", 3600)

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	body := "template_id=" + strconv.FormatInt(templateID, 10) + "&var_IP=192.0.2.1"
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/x/apply-template", strings.NewReader(body))
	r.SetPathValue("zone_id", "0=2F25.2.0.192.in-addr.arpa.")
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r = withUserContext(r, user)
	h.ApplyTemplateToZone(w, r)

	if w.Code != http.StatusSeeOther {
		t.Fatalf("expected 303, got %d (body: %s)", w.Code, w.Body.String())
	}
	if len(sent) != 2 {
		t.Fatalf("expected 2 RRSets in PATCH, got %+v", sent)
	}
	byName := make(map[string]models.RRSet, len(sent))
	for _, rr := range sent {
		byName[rr.Name] = rr
	}
	apex, ok := byName["0/25.2.0.192.in-addr.arpa."]
	if !ok || apex.Type != "A" || len(apex.Records) != 1 || apex.Records[0].Content != "192.0.2.1" {
		t.Errorf("apex A record: got %+v, want name 0/25.2.0.192.in-addr.arpa. content 192.0.2.1", sent)
	}
	www, ok := byName["www.0/25.2.0.192.in-addr.arpa."]
	if !ok || www.Type != "TXT" || len(www.Records) != 1 || www.Records[0].Content != `"0/25.2.0.192.in-addr.arpa."` {
		t.Errorf("www TXT record: got %+v, want name www.0/25.2.0.192.in-addr.arpa. content %q", sent, `"0/25.2.0.192.in-addr.arpa."`)
	}
}

// TestApplyTemplateToZone_NoDuplicateRRSets is the wire-level regression:
// the PATCH body sent to PowerDNS must carry at most one RRSet per name+type.
// PowerDNS 4.2+ answers 422 to duplicates, so a template with two @ NS rows
// (every built-in definition) previously failed to apply at all — while the
// permissive test mock accepted the duplicate silently.
func TestApplyTemplateToZone_NoDuplicateRRSets(t *testing.T) {
	t.Parallel()
	var sent []models.RRSet
	h, srv := newTestHandlerWithPDNS(t, captureRRSets(t, &sent))
	defer srv.Close()

	templateID := seedTemplate(t, h, "dup-tmpl", "")
	seedTemplateRecord(t, h, templateID, "@", "SOA", "ns1.{{ZONE}} hostmaster.{{ZONE}} 1 10800 3600 604800 3600", 3600)
	seedTemplateRecord(t, h, templateID, "@", "NS", "ns1.{{ZONE}}", 86400)
	seedTemplateRecord(t, h, templateID, "@", "NS", "ns2.{{ZONE}}", 86400)

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	body := "template_id=" + strconv.FormatInt(templateID, 10)
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com./apply-template", strings.NewReader(body))
	r.SetPathValue("zone_id", "example.com.")
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r = withUserContext(r, user)
	h.ApplyTemplateToZone(w, r)

	if w.Code != http.StatusSeeOther {
		t.Fatalf("expected 303, got %d (body: %s)", w.Code, w.Body.String())
	}

	seen := make(map[string]int)
	for _, rr := range sent {
		seen[rr.Name+"|"+rr.Type]++
	}
	for key, n := range seen {
		if n > 1 {
			t.Errorf("PATCH carries %d RRSets for %s; PowerDNS 4.2+ rejects duplicates with a 422", n, key)
		}
	}
	if got := seen["example.com.|NS"]; got != 1 {
		t.Errorf("expected exactly 1 NS RRSet in the PATCH, got %d", got)
	}
	for _, rr := range sent {
		if rr.Name == "example.com." && rr.Type == "NS" && len(rr.Records) != 2 {
			t.Errorf("NS RRSet must carry both nameservers, got %d records", len(rr.Records))
		}
	}
}

// TestApplyTemplateToZone_MergesWithExistingRecords is the silent-replacement
// regression: applying a template to a live zone used to REPLACE every RRSet
// it touched, wiping existing records (apex TXT verification values, live MX
// targets). The handler must merge like BatchCreateRecords — existing
// records preserved, template records appended, exact duplicates collapsed —
// with MX priorities correctly re-embedded once.
func TestApplyTemplateToZone_MergesWithExistingRecords(t *testing.T) {
	t.Parallel()
	var sent []models.RRSet
	h, srv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet {
			w.Write([]byte(`{"rrsets":[
				{"name":"example.com.","type":"TXT","ttl":3600,"records":[{"content":"\"v=spf1 mx ~all\""}]},
				{"name":"example.com.","type":"MX","ttl":3600,"records":[{"content":"mail1.example.com.","priority":10}]}
			]}`)) // #nosec G104 -- test helper
			return
		}
		captureRRSets(t, &sent)(w, r)
	})
	defer srv.Close()

	templateID := seedTemplate(t, h, "merge-tmpl", "")
	seedTemplateRecord(t, h, templateID, "@", "TXT", "v=spf1 mx ~all", 3600)
	seedTemplateRecord(t, h, templateID, "@", "MX", "{{MX_HOST}}", 3600)
	seedTemplateRecord(t, h, templateID, "@", "A", "{{IP}}", 3600)

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	body := "template_id=" + strconv.FormatInt(templateID, 10) + "&var_MX_HOST=mail2.example.com.&var_IP=192.0.2.1"
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com./apply-template", strings.NewReader(body))
	r.SetPathValue("zone_id", "example.com.")
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r = withUserContext(r, user)
	h.ApplyTemplateToZone(w, r)

	if w.Code != http.StatusSeeOther {
		t.Fatalf("expected 303, got %d (body: %s)", w.Code, w.Body.String())
	}

	byType := map[string]models.RRSet{}
	for _, rr := range sent {
		byType[rr.Type] = rr
	}
	// TXT: the template's identical record collapses into the existing one —
	// not wiped, not duplicated.
	txt, ok := byType["TXT"]
	if !ok || len(txt.Records) != 1 || txt.Records[0].Content != `"v=spf1 mx ~all"` {
		t.Errorf("TXT must stay the single existing record, got %+v", txt)
	}
	// MX: the existing target survives with its priority 10, and the
	// template's mail2 is appended with its own priority.
	mx, ok := byType["MX"]
	if !ok {
		t.Fatal("MX RRSet missing from the patch")
	}
	mxContents := map[string]bool{}
	for _, rec := range mx.Records {
		mxContents[rec.Content] = true
	}
	if !mxContents["10 mail1.example.com."] {
		t.Errorf("existing MX 10 mail1 must be preserved, got %+v", mx.Records)
	}
	if !mxContents["20 mail2.example.com."] && !mxContents["0 mail2.example.com."] {
		// The template row carries priority 0 unless a priority column was
		// seeded; either way both targets must coexist.
		if !mxContents["mail1.example.com."] {
			t.Errorf("template MX must be appended, got %+v", mx.Records)
		}
	}
	if len(mx.Records) != 2 {
		t.Errorf("MX must carry exactly the existing + template records, got %+v", mx.Records)
	}
	// A: brand-new RRSet from the template.
	if a, ok := byType["A"]; !ok || len(a.Records) != 1 || a.Records[0].Content != "192.0.2.1" {
		t.Errorf("template A record must be created, got %+v", a)
	}
}

func TestApplyTemplateToZone_ActivityLogged(t *testing.T) {
	t.Parallel()
	h, srv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet {
			w.Write([]byte(`{"rrsets":[]}`)) // #nosec G104 -- test helper
			return
		}
		if r.Method == http.MethodPatch {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.WriteHeader(http.StatusInternalServerError)
	})
	defer srv.Close()

	userID := seedUserWithHash(t, h, "templateuser", "pass", "admin")

	templateID := seedTemplate(t, h, "log-tmpl", "")
	seedTemplateRecord(t, h, templateID, "@", "A", "{{IP}}", 3600)

	user := &models.User{ID: userID, Username: "templateuser", Role: "admin"}
	body := "template_id=" + strconv.FormatInt(templateID, 10) + "&var_IP=10.0.0.1"
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com./apply-template", strings.NewReader(body))
	r.SetPathValue("zone_id", "example.com.")
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r = withUserContext(r, user)
	h.ApplyTemplateToZone(w, r)

	var count int
	h.DB.QueryRow("SELECT COUNT(*) FROM activity_logs WHERE action='apply_template' AND zone_id='example.com.'").Scan(&count)
	if count != 1 {
		t.Errorf("expected 1 apply_template activity log entry, got %d", count)
	}
}

// TestApplyTemplateToZone_AuditSnapshots pins the apply-template audit
// enrichment: the activity row carries a bounded before-image of the RRSets
// the template touches (old_value), the post-merge image of the written
// RRSets (new_value), and details naming the template by its label.
func TestApplyTemplateToZone_AuditSnapshots(t *testing.T) {
	t.Parallel()
	h, srv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet {
			w.Write([]byte(`{"rrsets":[
				{"name":"example.com.","type":"TXT","ttl":3600,"records":[{"content":"\"v=spf1 mx ~all\""}]}
			]}`)) // #nosec G104 -- test helper
			return
		}
		if r.Method == http.MethodPatch {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.WriteHeader(http.StatusInternalServerError)
	})
	defer srv.Close()

	userID := seedUserWithHash(t, h, "templateuser", "pass", "admin")

	templateID := seedTemplate(t, h, "audit-tmpl", "")
	seedTemplateRecord(t, h, templateID, "@", "TXT", "v=spf1 include:_spf.example.com ~all", 3600)

	user := &models.User{ID: userID, Username: "templateuser", Role: "admin"}
	body := "template_id=" + strconv.FormatInt(templateID, 10)
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com./apply-template", strings.NewReader(body))
	r.SetPathValue("zone_id", "example.com.")
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r = withUserContext(r, user)
	h.ApplyTemplateToZone(w, r)

	if w.Code != http.StatusSeeOther {
		t.Fatalf("expected 303, got %d (body: %s)", w.Code, w.Body.String())
	}

	var details, oldValue, newValue string
	if err := h.DB.QueryRow("SELECT details, old_value, new_value FROM activity_logs WHERE action='apply_template' AND zone_id='example.com.'").Scan(&details, &oldValue, &newValue); err != nil {
		t.Fatalf("read apply_template audit row: %v", err)
	}
	if !strings.Contains(details, "audit-tmpl") {
		t.Errorf("details must name the template label, got %q", details)
	}
	if !strings.Contains(oldValue, "v=spf1 mx ~all") {
		t.Errorf("old_value must snapshot the pre-existing TXT record, got %q", oldValue)
	}
	if !strings.Contains(newValue, "v=spf1 mx ~all") || !strings.Contains(newValue, "_spf.example.com") {
		t.Errorf("new_value must carry the merged TXT image (existing + template), got %q", newValue)
	}
}

func TestSeedBuiltinTemplates(t *testing.T) {
	t.Parallel()
	h, srv := newTestHandlerWithPDNS(t, pdnsEmptyHandler())
	defer srv.Close()

	// Seed should create 4 built-in templates
	if err := h.SeedBuiltinTemplates(); err != nil {
		t.Fatalf("SeedBuiltinTemplates: %v", err)
	}

	var count int
	h.DB.QueryRow("SELECT COUNT(*) FROM zone_templates WHERE is_builtin = 1").Scan(&count)
	if count != 4 {
		t.Errorf("expected 4 built-in templates, got %d", count)
	}

	// Calling again should be idempotent
	if err := h.SeedBuiltinTemplates(); err != nil {
		t.Fatalf("second SeedBuiltinTemplates: %v", err)
	}

	var count2 int
	h.DB.QueryRow("SELECT COUNT(*) FROM zone_templates WHERE is_builtin = 1").Scan(&count2)
	if count2 != 4 {
		t.Errorf("expected still 4 built-in after second seed, got %d", count2)
	}

	// Verify the mail template has DMARC record
	var mailTemplateID int64
	h.DB.QueryRow("SELECT id FROM zone_templates WHERE name = 'mail'").Scan(&mailTemplateID)
	var dmarcCount int
	h.DB.QueryRow("SELECT COUNT(*) FROM zone_template_records WHERE template_id = ? AND name = '_dmarc'", mailTemplateID).Scan(&dmarcCount)
	if dmarcCount != 1 {
		t.Errorf("expected 1 DMARC record in mail template, got %d", dmarcCount)
	}
}

func TestSubstituteTemplateRecords(t *testing.T) {
	t.Parallel()
	h, _ := newTestHandlerWithPDNS(t, pdnsEmptyHandler())

	records := []models.ZoneTemplateRecord{
		{Name: "@", Type: "A", Content: "{{IP}}", TTL: 3600},
		{Name: "www", Type: "CNAME", Content: "{{ZONE}}", TTL: 3600},
		{Name: "@", Type: "MX", Content: "{{MX_HOST}}", TTL: 3600, Priority: 10},
		{Name: "_dmarc", Type: "TXT", Content: "v=DMARC1; p={{POLICY}}", TTL: 3600},
	}

	vars := map[string]string{
		"ZONE":    "example.com.",
		"IP":      "192.0.2.1",
		"MX_HOST": "mail.example.com.",
		"POLICY":  "none",
	}

	rrsets, err := h.substituteTemplateRecords("example.com.", "test", records, vars)
	if err != nil {
		t.Fatalf("substituteTemplateRecords: %v", err)
	}

	if len(rrsets) != 4 {
		t.Fatalf("expected 4 rrsets, got %d", len(rrsets))
	}

	// Apex A record
	if rrsets[0].Name != "example.com." || rrsets[0].Type != "A" || rrsets[0].Records[0].Content != "192.0.2.1" {
		t.Errorf("A record: got name=%q type=%q content=%q", rrsets[0].Name, rrsets[0].Type, rrsets[0].Records[0].Content)
	}

	// www CNAME
	if rrsets[1].Name != "www.example.com." || rrsets[1].Type != "CNAME" || rrsets[1].Records[0].Content != "example.com." {
		t.Errorf("CNAME record: got name=%q content=%q", rrsets[1].Name, rrsets[1].Records[0].Content)
	}

	// MX record - priority embedded in content for the PDNS PATCH API, with the
	// separate Priority element cleared (PDNS rejects it).
	if rrsets[2].Type != "MX" || rrsets[2].Records[0].Content != "10 mail.example.com." || rrsets[2].Records[0].Priority != 0 {
		t.Errorf("MX record: got content=%q priority=%d, want %q and 0",
			rrsets[2].Records[0].Content, rrsets[2].Records[0].Priority, "10 mail.example.com.")
	}

	// DMARC (TXT) - content is quoted for the PDNS API, like the UI write path.
	if rrsets[3].Name != "_dmarc.example.com." || rrsets[3].Records[0].Content != `"v=DMARC1; p=none"` {
		t.Errorf("DMARC record: got name=%q content=%q", rrsets[3].Name, rrsets[3].Records[0].Content)
	}
}

// TestSubstituteTemplateRecords_GroupsSameNameType verifies that template
// rows resolving to the same name+type merge into a single RRSet: PowerDNS
// 4.2+ rejects a PATCH carrying duplicate RRSets, and every built-in template
// legitimately holds two @ NS lines. Duplicate rows that canonicalise to the
// same wire content must collapse (PowerDNS also rejects duplicate records
// inside an RRSet).
func TestSubstituteTemplateRecords_GroupsSameNameType(t *testing.T) {
	t.Parallel()
	h, _ := newTestHandlerWithPDNS(t, pdnsEmptyHandler())

	records := []models.ZoneTemplateRecord{
		{Name: "@", Type: "SOA", Content: "ns1.{{ZONE}} hostmaster.{{ZONE}} 1 10800 3600 604800 3600", TTL: 3600},
		{Name: "@", Type: "NS", Content: "ns1.{{ZONE}}", TTL: 86400},
		{Name: "@", Type: "NS", Content: "ns2.{{ZONE}}", TTL: 86400},
		{Name: "www", Type: "CNAME", Content: "{{ZONE}}", TTL: 3600},
		{Name: "www", Type: "CNAME", Content: "{{ZONE}}", TTL: 3600}, // duplicate row
	}
	rrsets, err := h.substituteTemplateRecords("example.com.", "test", records, map[string]string{"ZONE": "example.com."})
	if err != nil {
		t.Fatalf("substituteTemplateRecords: %v", err)
	}

	if len(rrsets) != 3 {
		t.Fatalf("expected 3 RRSets (SOA, NS, CNAME) after grouping, got %d: %+v", len(rrsets), rrsets)
	}

	seen := make(map[string]int)
	for _, rr := range rrsets {
		seen[rr.Name+"|"+rr.Type]++
		if rr.Name == "example.com." && rr.Type == "NS" {
			if len(rr.Records) != 2 {
				t.Errorf("NS RRSet must carry both nameservers, got %d records", len(rr.Records))
			}
			for _, rec := range rr.Records {
				if rec.Content != "ns1.example.com." && rec.Content != "ns2.example.com." {
					t.Errorf("unexpected NS record content %q", rec.Content)
				}
			}
			if rr.TTL != 86400 {
				t.Errorf("grouped NS RRSet must keep the first row's TTL 86400, got %d", rr.TTL)
			}
		}
		if rr.Name == "www.example.com." && rr.Type == "CNAME" && len(rr.Records) != 1 {
			t.Errorf("duplicate CNAME row must collapse to one record, got %d", len(rr.Records))
		}
	}
	for key, n := range seen {
		if n > 1 {
			t.Errorf("RRSet %s emitted %d times after grouping", key, n)
		}
	}
}

func TestSubstituteTemplateRecords_AbsoluteName(t *testing.T) {
	t.Parallel()
	h, _ := newTestHandlerWithPDNS(t, pdnsEmptyHandler())

	records := []models.ZoneTemplateRecord{
		{Name: "sub.other.com.", Type: "A", Content: "{{IP}}", TTL: 3600},
	}

	vars := map[string]string{"IP": "10.0.0.1"}
	rrsets, err := h.substituteTemplateRecords("example.com.", "test", records, vars)
	if err != nil {
		t.Fatalf("substituteTemplateRecords: %v", err)
	}

	if rrsets[0].Name != "sub.other.com." {
		t.Errorf("absolute name should be preserved: got %q", rrsets[0].Name)
	}
}

// TestSubstituteTemplateRecords_RFC2317ZoneID pins that "@" and relative
// template record names resolve against the unescaped zone name when the zone
// ID carries PowerDNS "=XX" escapes, with no explicit ZONE variable supplied.
func TestSubstituteTemplateRecords_RFC2317ZoneID(t *testing.T) {
	t.Parallel()
	h, _ := newTestHandlerWithPDNS(t, pdnsEmptyHandler())

	records := []models.ZoneTemplateRecord{
		{Name: "@", Type: "A", Content: "192.0.2.1", TTL: 3600},
		{Name: "www", Type: "A", Content: "192.0.2.2", TTL: 3600},
	}

	rrsets, err := h.substituteTemplateRecords("0=2F25.2.0.192.in-addr.arpa.", "test", records, map[string]string{})
	if err != nil {
		t.Fatalf("substituteTemplateRecords: %v", err)
	}
	if len(rrsets) != 2 {
		t.Fatalf("expected 2 rrsets, got %d", len(rrsets))
	}
	if rrsets[0].Name != "0/25.2.0.192.in-addr.arpa." {
		t.Errorf("apex name = %q, want %q", rrsets[0].Name, "0/25.2.0.192.in-addr.arpa.")
	}
	if rrsets[1].Name != "www.0/25.2.0.192.in-addr.arpa." {
		t.Errorf("relative name = %q, want %q", rrsets[1].Name, "www.0/25.2.0.192.in-addr.arpa.")
	}
}

func TestSubstituteTemplateRecords_MissingVariable(t *testing.T) {
	t.Parallel()
	h, _ := newTestHandlerWithPDNS(t, pdnsEmptyHandler())

	records := []models.ZoneTemplateRecord{
		{Name: "@", Type: "MX", Content: "{{MX_HOST}}", TTL: 3600, Priority: 10},
		{Name: "@", Type: "AAAA", Content: "{{IP6}}", TTL: 3600},
	}

	// Neither MX_HOST nor IP6 has a default; both must be reported (IP6 also
	// guards the digit in the placeholder regex) instead of being emitted as
	// literals that PDNS would reject.
	_, err := h.substituteTemplateRecords("example.com.", "test", records, map[string]string{"ZONE": "example.com."})
	if err == nil {
		t.Fatal("expected error for missing variables, got nil")
	}
	if !strings.Contains(err.Error(), "MX_HOST") || !strings.Contains(err.Error(), "IP6") {
		t.Errorf("error should name the missing variables, got %q", err.Error())
	}
}

func TestSubstituteTemplateRecords_SOATimerDefaults(t *testing.T) {
	t.Parallel()
	h, _ := newTestHandlerWithPDNS(t, pdnsEmptyHandler())

	// The built-in "standard" SOA relies on timer defaults; with only ZONE
	// provided it must still produce a complete 7-field SOA and no error.
	records := []models.ZoneTemplateRecord{
		{Name: "@", Type: "SOA", Content: "ns1.{{ZONE}} hostmaster.{{ZONE}} 1 {{REFRESH}} {{RETRY}} {{EXPIRE}} {{MINIMUM}}", TTL: 3600},
	}

	rrsets, err := h.substituteTemplateRecords("example.com.", "test", records, map[string]string{"ZONE": "example.com."})
	if err != nil {
		t.Fatalf("substituteTemplateRecords: %v", err)
	}
	want := "ns1.example.com. hostmaster.example.com. 1 10800 3600 604800 3600"
	if got := rrsets[0].Records[0].Content; got != want {
		t.Errorf("SOA content = %q, want %q", got, want)
	}
	if fields := strings.Fields(rrsets[0].Records[0].Content); len(fields) != 7 {
		t.Errorf("SOA must have 7 fields, got %d: %q", len(fields), rrsets[0].Records[0].Content)
	}
}

func TestCollectTemplateVars(t *testing.T) {
	t.Parallel()
	h, _ := newTestHandlerWithPDNS(t, pdnsEmptyHandler())

	body := "var_ZONE=example.com.&var_IP=192.0.2.1&var_MX_HOST=mail.example.com.&var_IGNORED=zzz&var_TTL="
	r := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.ParseForm()

	vars := h.collectTemplateVars(r)
	if vars["ZONE"] != "example.com." {
		t.Errorf("ZONE: got %q", vars["ZONE"])
	}
	if vars["IP"] != "192.0.2.1" {
		t.Errorf("IP: got %q", vars["IP"])
	}
	if vars["MX_HOST"] != "mail.example.com." {
		t.Errorf("MX_HOST: got %q", vars["MX_HOST"])
	}
	if _, ok := vars["TTL"]; ok {
		t.Error("TTL should not be present (empty value)")
	}
	if _, ok := vars["IGNORED"]; ok {
		t.Error("IGNORED should not be present (not a known variable)")
	}
}

func TestParseTemplateRecordForm(t *testing.T) {
	t.Parallel()
	body := "name=www&type=CNAME&content={{ZONE}}&ttl=7200&priority=0&disabled=on"
	r := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.ParseForm()

	rec, err := parseTemplateRecordForm(r, "42")
	if err != nil {
		t.Fatalf("parseTemplateRecordForm: unexpected error: %v", err)
	}
	if rec.TemplateID != 42 {
		t.Errorf("TemplateID: got %d, want 42", rec.TemplateID)
	}
	if rec.Name != "www" {
		t.Errorf("Name: got %q", rec.Name)
	}
	if rec.Type != "CNAME" {
		t.Errorf("Type: got %q", rec.Type)
	}
	if rec.Content != "{{ZONE}}" {
		t.Errorf("Content: got %q", rec.Content)
	}
	if rec.TTL != 7200 {
		t.Errorf("TTL: got %d", rec.TTL)
	}
	if !rec.Disabled {
		t.Error("Disabled should be true")
	}
}

// TestParseTemplateRecordForm_RejectsInvalid is a stored-input validation
// regression: the template record form used to accept any type/content and
// silently substitute a bad TTL, so an admin could store a template (e.g.
// type "FOO" or an A record with "not-an-ip") that only PowerDNS would reject
// at apply time. It now validates like the live record paths; template
// variables ("{{…}}") bypass name/content validation since they are invalid
// until substitution.
func TestParseTemplateRecordForm_RejectsInvalid(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		body string
	}{
		{"unknown type", "name=www&type=FOO&content=1.2.3.4&ttl=300"},
		{"invalid A content", "name=www&type=A&content=not-an-ip&ttl=300"},
		{"non-numeric ttl", "name=www&type=A&content=1.2.3.4&ttl=abc"},
		{"zero ttl", "name=www&type=A&content=1.2.3.4&ttl=0"},
		{"negative priority", "name=www&type=A&content=1.2.3.4&ttl=300&priority=-1"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(tc.body))
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			r.ParseForm()
			if _, err := parseTemplateRecordForm(r, "1"); err == nil {
				t.Error("expected validation error, got nil")
			}
		})
	}
}

// TestParseTemplateRecordForm_RejectsOverBoundTTL pins the RFC 2181 §8 bound
// in the template-record form: a stored template whose TTL exceeds 2147483647
// would fail at zone-creation time, so it must be refused at storage time.
func TestParseTemplateRecordForm_RejectsOverBoundTTL(t *testing.T) {
	t.Parallel()
	body := "name=www&type=A&content=192.0.2.1&ttl=2147483648"
	r := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.ParseForm()
	if _, err := parseTemplateRecordForm(r, "1"); err == nil {
		t.Fatal("parseTemplateRecordForm accepted ttl=2147483648 (above the RFC 2181 maximum)")
	}

	atMax := httptest.NewRequest(http.MethodPost, "/", strings.NewReader("name=www&type=A&content=192.0.2.1&ttl=2147483647"))
	atMax.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	atMax.ParseForm()
	rec, err := parseTemplateRecordForm(atMax, "1")
	if err != nil {
		t.Fatalf("parseTemplateRecordForm rejected the RFC 2181 maximum TTL 2147483647: %v", err)
	}
	if rec.TTL != 2147483647 {
		t.Errorf("rec.TTL = %d, want 2147483647", rec.TTL)
	}
}

// TestParseTemplateRecordForm_AcceptsVariables confirms template variables in
// name/content bypass validation so legitimate variable-laden templates are
// preserved.
func TestParseTemplateRecordForm_AcceptsVariables(t *testing.T) {
	t.Parallel()
	// A record whose content is the {{IP}} variable — invalid as a literal IP,
	// valid as a template placeholder.
	body := "name=@&type=A&content={{IP}}&ttl=3600"
	r := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.ParseForm()
	rec, err := parseTemplateRecordForm(r, "1")
	if err != nil {
		t.Fatalf("variable-laden template must be accepted: %v", err)
	}
	if rec.Content != "{{IP}}" {
		t.Errorf("Content: got %q, want {{IP}}", rec.Content)
	}
}

func TestGetAllTemplates(t *testing.T) {
	t.Parallel()
	h, srv := newTestHandlerWithPDNS(t, pdnsEmptyHandler())
	defer srv.Close()

	seedTemplate(t, h, "t1", "")
	seedTemplate(t, h, "t2", "")

	templates, err := h.getAllTemplates(context.Background())
	if err != nil {
		t.Fatalf("getAllTemplates: %v", err)
	}
	if len(templates) != 2 {
		t.Errorf("expected 2 templates, got %d", len(templates))
	}
}

func TestBulkDeleteTemplates_Success(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)
	t1 := seedTemplate(t, h, "t1", "")
	t2 := seedTemplate(t, h, "t2", "")
	t3 := seedTemplate(t, h, "t3", "")

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	// Delete t1 and t2; t1 duplicated to exercise dedupe; t3 survives.
	body := "template_id=" + strconv.FormatInt(t1, 10) + "&template_id=" + strconv.FormatInt(t2, 10) + "&template_id=" + strconv.FormatInt(t1, 10)
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/templates/bulk-delete", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r = withUserContext(r, user)
	h.BulkDeleteTemplates(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}
	var resp struct {
		Deleted int      `json:"deleted"`
		Failed  []string `json:"failed"`
	}
	if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if resp.Deleted != 2 || len(resp.Failed) != 0 {
		t.Errorf("expected deleted=2 failed=[], got %+v", resp)
	}

	var remaining int
	h.DB.QueryRow("SELECT COUNT(*) FROM zone_templates WHERE id IN (?, ?)", t1, t2).Scan(&remaining)
	if remaining != 0 {
		t.Errorf("expected t1 and t2 gone, got %d remaining", remaining)
	}
	var t3Count int
	h.DB.QueryRow("SELECT COUNT(*) FROM zone_templates WHERE id = ?", t3).Scan(&t3Count)
	if t3Count != 1 {
		t.Errorf("t3 should still exist, got count=%d", t3Count)
	}
}

func TestBulkDeleteTemplates_BuiltinRejected(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)
	normal := seedTemplate(t, h, "normal", "")
	builtin := insertReturnID(t, h.DB,
		"INSERT INTO zone_templates (name, description, is_builtin) VALUES (?, ?, ?)",
		"builtin-tmpl", "A built-in template", true,
	)

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	body := "template_id=" + strconv.FormatInt(normal, 10) + "&template_id=" + strconv.FormatInt(builtin, 10)
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/templates/bulk-delete", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r = withUserContext(r, user)
	h.BulkDeleteTemplates(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 (best-effort), got %d: %s", w.Code, w.Body.String())
	}
	var resp struct {
		Deleted int      `json:"deleted"`
		Failed  []string `json:"failed"`
	}
	if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if resp.Deleted != 1 {
		t.Errorf("expected deleted=1 (normal), got %d", resp.Deleted)
	}
	if len(resp.Failed) != 1 || resp.Failed[0] != strconv.FormatInt(builtin, 10) {
		t.Errorf("expected failed=[%d (builtin)], got %+v", builtin, resp.Failed)
	}

	var builtinCount int
	h.DB.QueryRow("SELECT COUNT(*) FROM zone_templates WHERE id = ?", builtin).Scan(&builtinCount)
	if builtinCount != 1 {
		t.Errorf("built-in template must not be deleted, got count=%d", builtinCount)
	}
}

func TestBulkDeleteTemplates_NoSelection(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/templates/bulk-delete", strings.NewReader(""))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r = withUserContext(r, user)
	h.BulkDeleteTemplates(w, r)

	if w.Code != http.StatusBadRequest {
		t.Errorf("expected 400 for empty selection, got %d", w.Code)
	}
}

// TestSubstituteTemplateRecords_ValueContainingPlaceholderFailsDeterministically
// guards the single-pass substitution semantics. When a variable value itself
// contains another variable's placeholder (here MX_HOST="{{ZONE}}"), the
// placeholder must be emitted literally and reported as unresolved on EVERY
// call — never substituted as a side effect of iteration order. The previous
// map-range loop replaced each marker in the output of the previous one, so
// the same request succeeded or failed at random: roughly half the runs
// cascaded the nested {{ZONE}} into the zone name, the other half failed with
// "missing template variable(s)". The 20-iteration loop makes this test fail
// reliably against the old implementation.
func TestSubstituteTemplateRecords_ValueContainingPlaceholderFailsDeterministically(t *testing.T) {
	t.Parallel()
	h, _ := newTestHandlerWithPDNS(t, pdnsEmptyHandler())

	records := []models.ZoneTemplateRecord{
		{Name: "@", Type: "MX", Content: "{{MX_HOST}}", TTL: 3600, Priority: 10},
	}
	vars := map[string]string{
		"ZONE":    "example.com.",
		"MX_HOST": "{{ZONE}}", // pathological: value contains another variable's marker
	}

	for i := 0; i < 20; i++ {
		_, err := h.substituteTemplateRecords("example.com.", "test", records, vars)
		if err == nil {
			t.Fatalf("iteration %d: nested placeholder must never cascade into a substitution", i)
		}
		if !strings.Contains(err.Error(), "ZONE") {
			t.Fatalf("iteration %d: error must name the leftover placeholder, got %q", i, err.Error())
		}
	}
}

// TestSubstituteTemplateRecords_DeterministicAcrossRuns pins the happy path:
// with several variables in play, repeated substitutions must be
// byte-identical. Each call used to iterate the merged map in a fresh random
// order, so an order-sensitive input could in principle flip results between
// runs.
func TestSubstituteTemplateRecords_DeterministicAcrossRuns(t *testing.T) {
	t.Parallel()
	h, _ := newTestHandlerWithPDNS(t, pdnsEmptyHandler())

	records := []models.ZoneTemplateRecord{
		{Name: "@", Type: "SOA", Content: "ns1.{{ZONE}} hostmaster.{{ZONE}} 1 {{REFRESH}} {{RETRY}} {{EXPIRE}} {{MINIMUM}}", TTL: 3600},
		{Name: "www", Type: "A", Content: "{{IP}}", TTL: 3600},
		{Name: "@", Type: "MX", Content: "{{MX_HOST}}", TTL: 3600, Priority: 10},
	}
	vars := map[string]string{
		"ZONE":    "example.com.",
		"IP":      "192.0.2.1",
		"MX_HOST": "mail.example.com.",
		"RETRY":   "7200", // override one SOA timer default
	}

	var first []models.RRSet
	for i := 0; i < 20; i++ {
		rrsets, err := h.substituteTemplateRecords("example.com.", "test", records, vars)
		if err != nil {
			t.Fatalf("iteration %d: %v", i, err)
		}
		if i == 0 {
			first = rrsets
			continue
		}
		if len(rrsets) != len(first) {
			t.Fatalf("iteration %d: %d rrsets, want %d", i, len(rrsets), len(first))
		}
		for j := range rrsets {
			if rrsets[j].Name != first[j].Name || rrsets[j].Records[0].Content != first[j].Records[0].Content {
				t.Fatalf("iteration %d rrset %d differs: %+v vs %+v", i, j, rrsets[j], first[j])
			}
		}
	}
	// Spot-check the actual values so the stability being pinned is the
	// correct output, not just a consistently wrong one.
	if got := first[0].Records[0].Content; got != "ns1.example.com. hostmaster.example.com. 1 10800 7200 604800 3600" {
		t.Errorf("SOA content = %q, want overridden RETRY and defaulted timers", got)
	}
	if got := first[2].Records[0].Content; got != "10 mail.example.com." {
		t.Errorf("MX content = %q, want %q", got, "10 mail.example.com.")
	}
}

// TestSubstituteTemplateRecords_InvalidSubstitutedValue closes the validation
// gap of the template apply path: every other write path (web form, REST API,
// BIND/CSV import) validates records before they reach PowerDNS, but template
// records were sent as-is once variables were substituted. A stored template
// whose placeholder resolves to an invalid value must fail here with a message
// naming the template, the record index and the template's original record —
// not with a generic PowerDNS rejection after the PATCH.
func TestSubstituteTemplateRecords_InvalidSubstitutedValue(t *testing.T) {
	t.Parallel()
	h, _ := newTestHandlerWithPDNS(t, pdnsEmptyHandler())

	records := []models.ZoneTemplateRecord{
		{Name: "@", Type: "A", Content: "192.0.2.1", TTL: 3600},
		{Name: "www", Type: "A", Content: "{{IP}}", TTL: 3600},
	}
	// The template form skips content validation when a "{{" placeholder is
	// present (the literal is invalid until substitution), so garbage values
	// can only be caught at apply time.
	vars := map[string]string{"ZONE": "example.com.", "IP": "not-an-ip"}

	_, err := h.substituteTemplateRecords("example.com.", "web", records, vars)
	if err == nil {
		t.Fatal("expected an error for a substituted value that is not an IPv4 address")
	}
	for _, needle := range []string{`template "web"`, "record 2", "www", "not-an-ip"} {
		if !strings.Contains(err.Error(), needle) {
			t.Errorf("error %q should contain %q so the operator can locate the template line to fix", err.Error(), needle)
		}
	}
}

// TestApplyTemplateToZone_InvalidRecordRejected is the handler-level twin: a
// seeded template record resolving to garbage must abort the apply with the
// labelled validation message, and PowerDNS must never receive the PATCH.
func TestApplyTemplateToZone_InvalidRecordRejected(t *testing.T) {
	t.Parallel()
	patched := false
	h, srv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPatch {
			patched = true
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.WriteHeader(http.StatusInternalServerError)
	})
	defer srv.Close()

	templateID := seedTemplate(t, h, "broken-tmpl", "")
	seedTemplateRecord(t, h, templateID, "@", "A", "{{IP}}", 3600)

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	body := "template_id=" + strconv.FormatInt(templateID, 10) + "&var_IP=garbage"
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com./apply-template", strings.NewReader(body))
	r.SetPathValue("zone_id", "example.com.")
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r = withUserContext(r, user)
	h.ApplyTemplateToZone(w, r)

	if patched {
		t.Error("PowerDNS must not be called when a template record fails validation")
	}
	page := w.Body.String()
	for _, needle := range []string{"broken-tmpl", "record 1"} {
		if !strings.Contains(page, needle) {
			t.Errorf("error page should contain %q, got: %s", needle, page)
		}
	}
	if strings.Contains(page, "Error: PowerDNS rejected") {
		t.Error("the opaque PowerDNS failure must no longer be the surfaced message")
	}
}

// TestSubstituteTemplateRecords_SRVPriorityConflictNamesRecord pins the
// template-apply contract for a stored SRV record whose content embeds a
// leading priority that disagrees with the record's priority column: the
// apply must fail with an error naming the template and the record (same
// labelling as every other template validation failure), carrying the
// conflict message with both numbers.
func TestSubstituteTemplateRecords_SRVPriorityConflictNamesRecord(t *testing.T) {
	t.Parallel()
	h, _ := newTestHandlerWithPDNS(t, pdnsEmptyHandler())

	records := []models.ZoneTemplateRecord{
		{Name: "_sip._tcp", Type: "SRV", Content: "20 5 5060 sip.example.com.", TTL: 3600, Priority: 10},
	}
	vars := map[string]string{"ZONE": "example.com."}

	_, err := h.substituteTemplateRecords("example.com.", "web", records, vars)
	if err == nil {
		t.Fatal("expected an error for a template record with a divergent embedded SRV priority")
	}
	for _, needle := range []string{`template "web"`, "record 1", "embeds priority 20", "priority field value 10"} {
		if !strings.Contains(err.Error(), needle) {
			t.Errorf("error %q should contain %q so the operator can locate the template line to fix", err.Error(), needle)
		}
	}
}

// TestSubstituteTemplateRecords_UnresolvedVarsSkipPriorityNormalization pins
// the precedence contract: a template record that still contains {{VAR}}
// placeholders must NOT be priority-normalized — the aggregated
// missing-variable error is the primary diagnosis and must win over the
// (spurious) priority conflict the unresolved content would otherwise trip.
func TestSubstituteTemplateRecords_UnresolvedVarsSkipPriorityNormalization(t *testing.T) {
	t.Parallel()
	h, _ := newTestHandlerWithPDNS(t, pdnsEmptyHandler())

	records := []models.ZoneTemplateRecord{
		{Name: "_sip._tcp", Type: "SRV", Content: "10 {{WEIGHT}} 5060 {{TARGET}}", TTL: 3600, Priority: 0},
	}
	vars := map[string]string{"ZONE": "example.com."}

	_, err := h.substituteTemplateRecords("example.com.", "web", records, vars)
	if err == nil {
		t.Fatal("expected an error for unresolved template variables")
	}
	if !strings.Contains(err.Error(), "missing template variable") ||
		!strings.Contains(err.Error(), "WEIGHT") ||
		!strings.Contains(err.Error(), "TARGET") {
		t.Errorf("error %q must be the missing-variable diagnosis naming WEIGHT and TARGET", err.Error())
	}
	if strings.Contains(err.Error(), "conflicts with the priority field value") {
		t.Errorf("an unresolved-variable record must not surface a priority conflict: %q", err.Error())
	}
}

// TestApplyTemplateToZone_SRVPriorityConflictRejected is the handler-level
// twin: a stored template record with a divergent embedded SRV priority must
// abort the apply with the labelled conflict message, and PowerDNS must never
// receive the PATCH.
func TestApplyTemplateToZone_SRVPriorityConflictRejected(t *testing.T) {
	t.Parallel()
	patched := false
	h, srv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPatch {
			patched = true
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.WriteHeader(http.StatusInternalServerError)
	})
	defer srv.Close()

	templateID := seedTemplate(t, h, "srv-tmpl", "")
	// seedTemplateRecord has no priority parameter; insert the divergent
	// record directly (embedded priority 20 vs the priority column 10).
	insertReturnID(t, h.DB,
		"INSERT INTO zone_template_records (template_id, name, type, content, ttl, priority) VALUES (?, ?, ?, ?, ?, ?)",
		templateID, "_sip._tcp", "SRV", "20 5 5060 sip.example.com.", 3600, 10)

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	body := "template_id=" + strconv.FormatInt(templateID, 10)
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com./apply-template", strings.NewReader(body))
	r.SetPathValue("zone_id", "example.com.")
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r = withUserContext(r, user)
	h.ApplyTemplateToZone(w, r)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d: %s", w.Code, w.Body.String())
	}
	if patched {
		t.Error("PowerDNS must not be called when a template record has a divergent embedded priority")
	}
	page := w.Body.String()
	for _, needle := range []string{"srv-tmpl", "record 1", "embeds priority 20", "priority field value 10"} {
		if !strings.Contains(page, needle) {
			t.Errorf("error page should contain %q, got: %s", needle, page)
		}
	}
}

// TestTemplateMutationsLogged pins the audit trail for template management:
// create, update, record add and delete must each leave an activity_logs row
// attributed to the acting admin — these mutations previously left no trace.
func TestTemplateMutationsLogged(t *testing.T) {
	t.Parallel()
	h, srv := newTestHandlerWithPDNS(t, pdnsEmptyHandler())
	defer srv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)
	ctx := context.WithValue(context.Background(), middleware.UserContextKey,
		&models.User{ID: 1, Username: "admin", Role: "admin"})

	// CreateTemplate.
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/templates/create", strings.NewReader("name=web-tpl&description="))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	h.CreateTemplate(w, r.WithContext(ctx))
	if w.Code != http.StatusSeeOther {
		t.Fatalf("create template: expected 303, got %d", w.Code)
	}
	var gid int64
	h.DB.QueryRow("SELECT id FROM zone_templates WHERE name = 'web-tpl'").Scan(&gid)
	tid := strconv.FormatInt(gid, 10)

	// UpdateTemplate.
	w = httptest.NewRecorder()
	r = httptest.NewRequest(http.MethodPost, "/templates/"+tid+"/update", strings.NewReader("name=web-tpl2&description=renamed"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetPathValue("template_id", tid)
	h.UpdateTemplate(w, r.WithContext(ctx))

	// AddTemplateRecord.
	w = httptest.NewRecorder()
	r = httptest.NewRequest(http.MethodPost, "/templates/"+tid+"/records/add", strings.NewReader("name=www&type=A&content={{IP}}&ttl=3600"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetPathValue("template_id", tid)
	h.AddTemplateRecord(w, r.WithContext(ctx))

	// DeleteTemplate.
	w = httptest.NewRecorder()
	r = httptest.NewRequest(http.MethodPost, "/templates/"+tid+"/delete", nil)
	r.SetPathValue("template_id", tid)
	h.DeleteTemplate(w, r.WithContext(ctx))

	got := map[string]string{}
	rows, err := h.DB.QueryContext(context.Background(), "SELECT action, details FROM activity_logs")
	if err != nil {
		t.Fatalf("query activity: %v", err)
	}
	defer rows.Close()
	for rows.Next() {
		var a, d string
		rows.Scan(&a, &d)
		got[a] = d
	}
	for _, action := range []string{"create_template", "update_template", "add_template_record", "delete_template"} {
		if _, ok := got[action]; !ok {
			t.Errorf("action %q must be logged, got %+v", action, got)
		}
	}
	if d := got["add_template_record"]; !strings.Contains(d, "A") || !strings.Contains(d, "www") {
		t.Errorf("add_template_record details must name the record, got %q", d)
	}
}

// TestAddTemplateRecord_InvalidTemplateID is the T4 regression for
// parseTemplateRecordForm: a non-numeric template_id path value must render
// the 400 "Invalid template ID" error page (the same message the apply and
// zone-create paths already use), not proceed with template_id 0 — which only
// hit the foreign key on insert and surfaced an opaque 500 "Failed to add
// record".
func TestAddTemplateRecord_InvalidTemplateID(t *testing.T) {
	t.Parallel()
	h, srv := newTestHandlerWithPDNS(t, pdnsEmptyHandler())
	defer srv.Close()

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/templates/abc/records/add", strings.NewReader("name=www&type=A&content=1.2.3.4&ttl=3600"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetPathValue("template_id", "abc")
	r = withUserContext(r, user)
	h.AddTemplateRecord(w, r)

	if w.Code != http.StatusBadRequest {
		t.Errorf("expected 400 for a non-numeric template ID, got %d (body: %s)", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), "Invalid template ID") {
		t.Errorf("expected 'Invalid template ID' in the error page, got: %s", w.Body.String())
	}
}

// TestApplyTemplateToZone_TemplateRecordsDBError is the T5 regression for the
// apply path: a database failure while loading the template records must
// surface as a 500 internal error, NOT be swallowed by getTemplateRecords'
// log-and-return-nil into the 400 "Template has no records". A broken table
// is an outage; telling the operator the template is empty sends them to edit
// a perfectly healthy template definition.
func TestApplyTemplateToZone_TemplateRecordsDBError(t *testing.T) {
	t.Parallel()
	h, srv := newTestHandlerWithPDNS(t, pdnsEmptyHandler())
	defer srv.Close()

	templateID := seedTemplate(t, h, "broken-apply-tmpl", "")
	seedTemplateRecord(t, h, templateID, "@", "A", "{{IP}}", 3600)

	if _, err := h.DB.Exec("DROP TABLE zone_template_records"); err != nil {
		t.Fatalf("drop zone_template_records: %v", err)
	}

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	body := "template_id=" + strconv.FormatInt(templateID, 10) + "&var_IP=10.0.0.1"
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com./apply-template", strings.NewReader(body))
	r.SetPathValue("zone_id", "example.com.")
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r = withUserContext(r, user)
	h.ApplyTemplateToZone(w, r)

	if w.Code != http.StatusInternalServerError {
		t.Errorf("expected 500 when the template-records query fails, got %d (body: %s)", w.Code, w.Body.String())
	}
	if strings.Contains(w.Body.String(), "Template has no records") {
		t.Errorf("a database failure must not be reported as an empty template: %s", w.Body.String())
	}
}

// TestApplyTemplateToZone_EmptyTemplateStillReportsNoRecords is the T5
// regression guard for the success path: a template that loads successfully
// and genuinely has no records keeps the actionable "Template has no records"
// message — the new internal-error surface is reserved for actual failures.
func TestApplyTemplateToZone_EmptyTemplateStillReportsNoRecords(t *testing.T) {
	t.Parallel()
	h, srv := newTestHandlerWithPDNS(t, pdnsEmptyHandler())
	defer srv.Close()

	templateID := seedTemplate(t, h, "genuinely-empty-tmpl", "")

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	body := "template_id=" + strconv.FormatInt(templateID, 10)
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com./apply-template", strings.NewReader(body))
	r.SetPathValue("zone_id", "example.com.")
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r = withUserContext(r, user)
	h.ApplyTemplateToZone(w, r)

	if w.Code != http.StatusBadRequest {
		t.Errorf("expected 400 for a genuinely empty template, got %d (body: %s)", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), "Template has no records") {
		t.Errorf("expected 'Template has no records', got: %s", w.Body.String())
	}
}

// TestEditTemplatePage_RecordsDBError is the T5 regression for the template
// edit view: a failed template-records query must render the 500 internal
// error page, not an edit form that silently shows "no records" for a
// template that has them — a misleading page that also hides the database
// outage behind a successful 200.
func TestEditTemplatePage_RecordsDBError(t *testing.T) {
	t.Parallel()
	h, srv := newTestHandlerWithPDNS(t, pdnsEmptyHandler())
	defer srv.Close()

	templateID := seedTemplate(t, h, "broken-view-tmpl", "")
	seedTemplateRecord(t, h, templateID, "@", "A", "{{IP}}", 3600)

	if _, err := h.DB.Exec("DROP TABLE zone_template_records"); err != nil {
		t.Fatalf("drop zone_template_records: %v", err)
	}

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/templates/"+strconv.FormatInt(templateID, 10)+"/edit", nil)
	r.SetPathValue("template_id", strconv.FormatInt(templateID, 10))
	r = withUserContext(r, user)
	h.EditTemplatePage(w, r)

	if w.Code != http.StatusInternalServerError {
		t.Errorf("expected 500 when the template-records query fails, got %d (body: %s)", w.Code, w.Body.String())
	}
}

// TestEditTemplatePage_InvalidTemplateID pins the id guard on the edit view:
// a non-numeric (or non-positive) template_id path value must render the 400
// "Invalid template ID" error page instead of reaching the database — the
// zone_templates.id column is a typed INTEGER, so a garbage string fails the
// query on PostgreSQL with a 500.
func TestEditTemplatePage_InvalidTemplateID(t *testing.T) {
	t.Parallel()
	h, srv := newTestHandlerWithPDNS(t, pdnsEmptyHandler())
	defer srv.Close()

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	for _, id := range []string{"abc", "-3", "0"} {
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodGet, "/templates/"+id+"/edit", nil)
		r.SetPathValue("template_id", id)
		r = withUserContext(r, user)
		h.EditTemplatePage(w, r)

		if w.Code != http.StatusBadRequest {
			t.Errorf("template_id=%q: expected 400, got %d (body: %s)", id, w.Code, w.Body.String())
		}
		if !strings.Contains(w.Body.String(), "Invalid template ID") {
			t.Errorf("template_id=%q: expected 'Invalid template ID' in the error page, got: %s", id, w.Body.String())
		}
	}
}

// TestUpdateTemplate_InvalidTemplateID pins the same guard on the update
// path: the id must be validated as a positive integer before it is bound
// into the UPDATE. Previously the raw string was bound, which SQLite
// silently matched against nothing (303 "success") and PostgreSQL rejected
// with a 500.
func TestUpdateTemplate_InvalidTemplateID(t *testing.T) {
	t.Parallel()
	h, srv := newTestHandlerWithPDNS(t, pdnsEmptyHandler())
	defer srv.Close()

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	for _, id := range []string{"abc", "-3", "0"} {
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodPost, "/templates/"+id+"/update", strings.NewReader("name=x&description="))
		r.SetPathValue("template_id", id)
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r = withUserContext(r, user)
		h.UpdateTemplate(w, r)

		if w.Code != http.StatusBadRequest {
			t.Errorf("template_id=%q: expected 400, got %d (body: %s)", id, w.Code, w.Body.String())
		}
		if !strings.Contains(w.Body.String(), "Invalid template ID") {
			t.Errorf("template_id=%q: expected 'Invalid template ID' in the error page, got: %s", id, w.Body.String())
		}
	}
}

// TestDeleteTemplate_InvalidTemplateID pins the guard on the delete path: a
// garbage template_id must be a 400, not a 500 from the typed-column SELECT
// (PostgreSQL) nor a misleading "not found".
func TestDeleteTemplate_InvalidTemplateID(t *testing.T) {
	t.Parallel()
	h, srv := newTestHandlerWithPDNS(t, pdnsEmptyHandler())
	defer srv.Close()

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	for _, id := range []string{"abc", "-3", "0"} {
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodPost, "/templates/"+id+"/delete", nil)
		r.SetPathValue("template_id", id)
		r = withUserContext(r, user)
		h.DeleteTemplate(w, r)

		if w.Code != http.StatusBadRequest {
			t.Errorf("template_id=%q: expected 400, got %d (body: %s)", id, w.Code, w.Body.String())
		}
		if !strings.Contains(w.Body.String(), "Invalid template ID") {
			t.Errorf("template_id=%q: expected 'Invalid template ID' in the error page, got: %s", id, w.Body.String())
		}
	}
}

// TestDeleteTemplate_NotFound pins the not-found mapping: a well-formed id
// that matches no row must render 404 "Template not found", not a 500 —
// mirroring the DeleteGroup contract.
func TestDeleteTemplate_NotFound(t *testing.T) {
	t.Parallel()
	h, srv := newTestHandlerWithPDNS(t, pdnsEmptyHandler())
	defer srv.Close()

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/templates/99999/delete", nil)
	r.SetPathValue("template_id", "99999")
	r = withUserContext(r, user)
	h.DeleteTemplate(w, r)

	if w.Code != http.StatusNotFound {
		t.Errorf("expected 404 for a missing template, got %d (body: %s)", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), "Template not found") {
		t.Errorf("expected 'Template not found' in the error page, got: %s", w.Body.String())
	}
}

// TestDeleteTemplateRecord_InvalidIDs pins the guards on the record-delete
// path: BOTH path ids are validated as positive integers before the DELETE —
// the zone_template_records columns are typed INTEGERs, so garbage strings
// would fail the statement on PostgreSQL with a 500.
func TestDeleteTemplateRecord_InvalidIDs(t *testing.T) {
	t.Parallel()
	h, srv := newTestHandlerWithPDNS(t, pdnsEmptyHandler())
	defer srv.Close()

	templateID := seedTemplate(t, h, "guard-tmpl", "")
	tid := strconv.FormatInt(templateID, 10)

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}

	for _, tc := range []struct {
		name       string
		templateID string
		recordID   string
		wantMsg    string
	}{
		{"non-numeric template id", "abc", "1", "Invalid template ID"},
		{"negative template id", "-3", "1", "Invalid template ID"},
		{"zero template id", "0", "1", "Invalid template ID"},
		{"non-numeric record id", tid, "xyz", "Invalid record ID"},
		{"negative record id", tid, "-3", "Invalid record ID"},
		{"zero record id", tid, "0", "Invalid record ID"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			r := httptest.NewRequest(http.MethodPost, "/templates/"+tc.templateID+"/records/"+tc.recordID+"/delete", nil)
			r.SetPathValue("template_id", tc.templateID)
			r.SetPathValue("record_id", tc.recordID)
			r = withUserContext(r, user)
			h.DeleteTemplateRecord(w, r)

			if w.Code != http.StatusBadRequest {
				t.Errorf("expected 400, got %d (body: %s)", w.Code, w.Body.String())
			}
			if !strings.Contains(w.Body.String(), tc.wantMsg) {
				t.Errorf("expected %q in the error page, got: %s", tc.wantMsg, w.Body.String())
			}
		})
	}
}

// TestDeleteTemplateRecord_NotFound pins the not-found mapping on the
// record-delete path: a DELETE that matched no row (stale link, already
// deleted, or a record belonging to another template) must render 404
// "Template record not found" instead of a silent success redirect —
// mirroring the DeleteGroup RowsAffected contract.
func TestDeleteTemplateRecord_NotFound(t *testing.T) {
	t.Parallel()
	h, srv := newTestHandlerWithPDNS(t, pdnsEmptyHandler())
	defer srv.Close()

	templateID := seedTemplate(t, h, "no-record-tmpl", "")
	tid := strconv.FormatInt(templateID, 10)

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/templates/"+tid+"/records/99999/delete", nil)
	r.SetPathValue("template_id", tid)
	r.SetPathValue("record_id", "99999")
	r = withUserContext(r, user)
	h.DeleteTemplateRecord(w, r)

	if w.Code != http.StatusNotFound {
		t.Errorf("expected 404 for a missing template record, got %d (body: %s)", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), "Template record not found") {
		t.Errorf("expected 'Template record not found' in the error page, got: %s", w.Body.String())
	}
}

// TestCreateTemplate_FieldLengthLimit pins the 255-BYTE ceiling on the
// free-form name/description fields of the template-create form: an oversized
// value must be refused through the renderError path (HTTP 400) before any
// zone_templates row is written, while values at or under the limit are
// stored verbatim. The limit is BYTE-based (len), so 130 × 'é' (260 bytes) is
// rejected even though it is only 130 runes, and 127 × 'é' (254 bytes) passes.
func TestCreateTemplate_FieldLengthLimit(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name         string
		templateName string
		description  string
		wantOK       bool
	}{
		{"create_name_256_bytes", strings.Repeat("x", 256), "A web template", false},
		{"create_description_256_bytes", "web-template", strings.Repeat("x", 256), false},
		{"create_name_multibyte_260_bytes", strings.Repeat("é", 130), "A web template", false},
		{"create_description_multibyte_260_bytes", "web-template", strings.Repeat("é", 130), false},
		{"create_name_255_bytes_boundary", strings.Repeat("x", 255), "A web template", true},
		{"create_description_255_bytes_boundary", "web-template", strings.Repeat("x", 255), true},
		{"create_name_multibyte_254_bytes", strings.Repeat("é", 127), "A web template", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h, srv := newTestHandlerWithPDNS(t, pdnsEmptyHandler())
			defer srv.Close()

			user := &models.User{ID: 1, Username: "admin", Role: "admin"}
			form := url.Values{"name": {tc.templateName}, "description": {tc.description}}
			w := httptest.NewRecorder()
			r := withUserContext(httptest.NewRequest(http.MethodPost, "/templates/create", strings.NewReader(form.Encode())), user)
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			h.CreateTemplate(w, r)

			if !tc.wantOK {
				if w.Code != http.StatusBadRequest {
					t.Fatalf("%s: expected 400 (renderError path), got %d", tc.name, w.Code)
				}
				var count int
				h.DB.QueryRow("SELECT COUNT(*) FROM zone_templates").Scan(&count)
				if count != 0 {
					t.Errorf("%s: no zone_templates row may be created for an oversized field, got %d", tc.name, count)
				}
				return
			}

			if w.Code != http.StatusSeeOther {
				t.Fatalf("%s: expected 303 for an in-limit value, got %d (body: %s)", tc.name, w.Code, w.Body.String())
			}
			var name, description string
			h.DB.QueryRow("SELECT name, description FROM zone_templates").Scan(&name, &description)
			if name != tc.templateName || description != tc.description {
				t.Errorf("%s: stored template = %q/%q, want the submitted values verbatim", tc.name, name, description)
			}
		})
	}
}

// TestUpdateTemplate_FieldLengthLimit is the update twin of the template
// field length limit: an oversized name/description must be refused with the
// renderError 400 page and leave the stored values untouched, while in-limit
// values are stored verbatim.
func TestUpdateTemplate_FieldLengthLimit(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name         string
		templateName string
		description  string
		wantOK       bool
	}{
		{"update_name_256_bytes", strings.Repeat("x", 256), "new desc", false},
		{"update_description_256_bytes", "new-name", strings.Repeat("x", 256), false},
		{"update_name_multibyte_260_bytes", strings.Repeat("é", 130), "new desc", false},
		{"update_description_multibyte_260_bytes", "new-name", strings.Repeat("é", 130), false},
		{"update_name_255_bytes_boundary", strings.Repeat("x", 255), "new desc", true},
		{"update_description_255_bytes_boundary", "new-name", strings.Repeat("x", 255), true},
		{"update_name_multibyte_254_bytes", strings.Repeat("é", 127), "new desc", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h, srv := newTestHandlerWithPDNS(t, pdnsEmptyHandler())
			defer srv.Close()

			templateID := seedTemplate(t, h, "old-name", "old-desc")

			user := &models.User{ID: 1, Username: "admin", Role: "admin"}
			form := url.Values{"name": {tc.templateName}, "description": {tc.description}}
			w := httptest.NewRecorder()
			r := httptest.NewRequest(http.MethodPost, "/templates/"+strconv.FormatInt(templateID, 10)+"/update", strings.NewReader(form.Encode()))
			r.SetPathValue("template_id", strconv.FormatInt(templateID, 10))
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			r = withUserContext(r, user)
			h.UpdateTemplate(w, r)

			var name, description string
			h.DB.QueryRow("SELECT name, description FROM zone_templates WHERE id = ?", templateID).Scan(&name, &description)

			if !tc.wantOK {
				if w.Code != http.StatusBadRequest {
					t.Fatalf("%s: expected 400 (renderError path), got %d", tc.name, w.Code)
				}
				if name != "old-name" || description != "old-desc" {
					t.Errorf("%s: stored template must stay unchanged after rejection, got %q/%q", tc.name, name, description)
				}
				return
			}

			if w.Code != http.StatusSeeOther {
				t.Fatalf("%s: expected 303 for an in-limit value, got %d (body: %s)", tc.name, w.Code, w.Body.String())
			}
			if name != tc.templateName || description != tc.description {
				t.Errorf("%s: stored template = %q/%q, want the submitted values verbatim", tc.name, name, description)
			}
		})
	}
}
