package handlers

import (
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/babykart/gozone/internal/constants"
	"github.com/babykart/gozone/internal/logger"
	"github.com/babykart/gozone/internal/middleware"
	"github.com/babykart/gozone/internal/models"
	"github.com/babykart/gozone/internal/validators"
)

func generateAPIKey() (string, string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", "", err
	}
	raw := "gozone_" + base64.URLEncoding.WithPadding(base64.NoPadding).EncodeToString(b)
	return raw, middleware.HashAPIKey(raw), nil
}

// apiKeyValidFlashCodes / apiKeyValidErrorCodes are the allow-lists of ?flash
// and ?error query codes the server actually emits for /profile/api-keys
// (CreateAPIKey -> flash=created, DeleteAPIKey -> flash=deleted /
// error=not_found / error=limit_reached). ListAPIKeys validates the incoming
// query params against these sets so a crafted link such as
// ?flash=Your+account+is+compromised cannot inject arbitrary text into the
// page — the handler is the trust boundary, mirroring loginErrorBanner's
// allow-list approach. The template already gates display on {{if eq .Flash "…"}}
// so this is defence-in-depth against a future template edit that renders the
// value verbatim.
var (
	apiKeyValidFlashCodes = map[string]struct{}{
		"created": {},
		"deleted": {},
	}
	apiKeyValidErrorCodes = map[string]struct{}{
		"not_found":     {},
		"limit_reached": {},
		"invalid_scope": {},
	}
)

// allowListedCode returns code only if it is present in allowed, "" otherwise.
// Used to filter untrusted query-string codes before they reach the template.
func allowListedCode(code string, allowed map[string]struct{}) string {
	if _, ok := allowed[code]; ok {
		return code
	}
	return ""
}

func (h *Handler) ListAPIKeys(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	user := middleware.GetUser(r)
	search := strings.TrimSpace(r.URL.Query().Get("search"))

	where := "user_id = ?"
	args := []any{user.ID}
	if search != "" {
		searchWhere, searchArgs := buildSearchLikeWhere(search, "description")
		where = where + " AND " + searchWhere
		args = append(args, searchArgs...)
	}

	countQuery := "SELECT COUNT(*) FROM api_keys WHERE " + where
	selectQuery := `SELECT id, user_id, description, scope, last_used_at, created_at, expires_at
		FROM api_keys WHERE ` + where + " ORDER BY created_at DESC"

	var total int
	if err := h.DB.QueryRowContext(ctx, countQuery, args...).Scan(&total); err != nil {
		h.renderInternalError(w, r, "Failed to count API keys", err)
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
		rows, err = h.DB.QueryContext(ctx, selectQuery+" LIMIT ? OFFSET ?", selectArgs...)
	} else {
		rows, err = h.DB.QueryContext(ctx, selectQuery, args...)
	}
	if err != nil {
		h.renderInternalError(w, r, "Failed to fetch API keys", err)
		return
	}
	defer rows.Close()

	var keys []models.APIKey
	for rows.Next() {
		var k models.APIKey
		if err := rows.Scan(&k.ID, &k.UserID, &k.Description, &k.Scope, &k.LastUsedAt, &k.CreatedAt, &k.ExpiresAt); err != nil {
			logger.Error("failed to scan API key row", "error", err)
			continue
		}
		keys = append(keys, k)
	}
	if err := rows.Err(); err != nil {
		logger.Error("rows iteration error for API keys", "error", err)
	}

	if keys == nil {
		keys = []models.APIKey{}
	}

	flash := allowListedCode(r.URL.Query().Get("flash"), apiKeyValidFlashCodes)
	newKey := ""
	errorMsg := allowListedCode(r.URL.Query().Get("error"), apiKeyValidErrorCodes)

	if c, err := r.Cookie(constants.NewAPIKeyCookieName); err == nil && c.Value != "" {
		newKey = c.Value
		// Clear the one-time flash cookie immediately after reading it.
		// #nosec G124 -- Secure flag set dynamically via middleware.IsHTTPS(r)
		http.SetCookie(w, &http.Cookie{
			Name:     constants.NewAPIKeyCookieName,
			Value:    "",
			Path:     "/profile/api-keys",
			MaxAge:   -1,
			HttpOnly: true,
			Secure:   middleware.IsHTTPS(r),
			SameSite: http.SameSiteStrictMode,
		})
	}

	data := map[string]interface{}{
		"Title":       "API Keys - " + h.Cfg.Server.AppName,
		"User":        user,
		"APIKeys":     keys,
		"PageInfo":    pageInfo,
		"Search":      search,
		"Flash":       flash,
		"NewKey":      newKey,
		"Error":       errorMsg,
		"MCPEnabled":  h.Cfg.MCP.Enabled,
		"MCPReadOnly": h.Cfg.MCP.ReadOnly,
	}
	h.render(w, r, "api_keys.html", data)
}

// defaultAPIKeyExpiryDays is the lifetime applied when a creation request
// carries no expires_in field at all. The browser form's <select> always
// submits a value — its selected option is 90 — so an absent field only
// arrives from a forged or non-browser request, and such a request must get
// the form's default rather than a never-expiring key.
const defaultAPIKeyExpiryDays = 90

// apiKeyExpiryChoices is the closed set of expiry durations (in days) the
// creation form may request, mirroring the <select> options in api_keys.html.
// A closed allow-list rather than a parsed duration keeps a forged request
// from minting a key with an arbitrary (e.g. multi-decade) lifetime. 0 is the
// explicit "Never" choice — an allow-listed option the user actually
// submitted — and means the key never expires.
var apiKeyExpiryChoices = map[int]struct{}{
	0:   {},
	30:  {},
	90:  {},
	365: {},
}

// parseAPIKeyExpiryDays validates the form's expires_in value: a day count
// from apiKeyExpiryChoices, or "" meaning the field was not submitted (a
// forged or non-browser request, since the form's <select> always submits a
// value). An absent field defaults to defaultAPIKeyExpiryDays — the form's
// selected option — so such a request cannot mint a never-expiring key.
// Returns an error for any other value.
func parseAPIKeyExpiryDays(formValue string) (int, error) {
	if formValue == "" {
		return defaultAPIKeyExpiryDays, nil
	}
	days, err := strconv.Atoi(strings.TrimSpace(formValue))
	if err != nil {
		return 0, fmt.Errorf("invalid expiry %q", formValue)
	}
	if _, ok := apiKeyExpiryChoices[days]; !ok {
		return 0, fmt.Errorf("invalid expiry %q: must be one of the offered durations", formValue)
	}
	return days, nil
}

// parseAPIKeyScopeChoice validates the form's scope value against the
// ParseAPIKeyScope allow-list, and additionally refuses an mcp:* scope while
// the MCP endpoint is disabled (no surface to authorize it on). Unlike
// expires_in there is no silent default: a missing or invalid scope is a
// client-side tampering signal and is refused with ?error=invalid_scope — the
// form's <select> always submits a value.
func parseAPIKeyScopeChoice(formValue string, mcpEnabled bool) (models.APIKeyScope, error) {
	scope, ok := models.ParseAPIKeyScope(strings.TrimSpace(formValue))
	if !ok {
		return "", fmt.Errorf("invalid scope %q", formValue)
	}
	if !mcpEnabled && scope.Surface() == models.SurfaceMCP {
		return "", fmt.Errorf("scope %q unavailable: MCP is disabled", scope)
	}
	return scope, nil
}

func (h *Handler) CreateAPIKey(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	user := middleware.GetUser(r)

	description := strings.TrimSpace(r.FormValue("description"))
	if description == "" {
		description = "API Key"
	}
	if err := validators.ValidateTextFieldLength("description", description); err != nil {
		h.renderError(w, r, err.Error())
		return
	}

	expiryDays, err := parseAPIKeyExpiryDays(r.FormValue("expires_in"))
	if err != nil {
		h.renderError(w, r, err.Error())
		return
	}

	scope, err := parseAPIKeyScopeChoice(r.FormValue("scope"), h.Cfg.MCP.Enabled)
	if err != nil {
		http.Redirect(w, r, "/profile/api-keys?error=invalid_scope", http.StatusSeeOther)
		return
	}

	rawKey, keyHash, err := generateAPIKey()
	if err != nil {
		h.renderError(w, r, "Failed to generate API key")
		return
	}

	tx, err := h.DB.BeginTx(ctx, nil)
	if err != nil {
		h.renderInternalError(w, r, "Failed to begin transaction", err)
		return
	}
	defer tx.Rollback()

	// Lock the owner row for the rest of the transaction and read the
	// credential_version in the same round-trip: on MySQL/PostgreSQL the
	// FOR UPDATE serializes concurrent creations, so the count below cannot
	// interleave with another insert past the cap.
	credentialVersion, err := tx.LockUserRow(ctx, user.ID)
	if err != nil {
		h.renderInternalError(w, r, "Failed to lock the user row", err)
		return
	}

	// The Auth middleware validated this request against the version it
	// read at entry (user.CredentialVersion); the row-lock read above is
	// the authoritative value. A mismatch means a credential-invalidating
	// event (password change, admin lock or disable) landed between the
	// two reads: refuse to mint a key that would survive the rotation and
	// send the stale session back to login. The deferred rollback
	// discards the open transaction, so nothing is persisted.
	if credentialVersion != user.CredentialVersion {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}

	// Cap the number of keys a single user may own. An API key carries its
	// owner's full permissions, so unbounded accumulation defeats expiry
	// hygiene. The count runs inside the creation transaction behind the
	// owner-row lock above, and the limit is only enforced when positive (0
	// disables the cap). Expired keys count toward the cap: deleting them is
	// what frees quota.
	if h.Cfg.Auth.MaxAPIKeysPerUser > 0 {
		var owned int
		if err := tx.QueryRowContext(ctx,
			"SELECT COUNT(*) FROM api_keys WHERE user_id = ?", user.ID,
		).Scan(&owned); err != nil {
			h.renderInternalError(w, r, "Failed to count API keys", err)
			return
		}
		if owned >= h.Cfg.Auth.MaxAPIKeysPerUser {
			http.Redirect(w, r, "/profile/api-keys?error=limit_reached", http.StatusSeeOther)
			return
		}
	}

	// expires_at is NULL for a non-expiring key; otherwise now + the chosen
	// duration, in UTC per the project-wide DB timestamp convention. The
	// key carries the owner's credential_version (read above, under the row
	// lock) so a rotation landing after minting — even in the same second —
	// invalidates it.
	var expiresAt any
	if expiryDays > 0 {
		expiresAt = time.Now().UTC().Add(time.Duration(expiryDays) * 24 * time.Hour)
	}
	_, err = tx.ExecContext(ctx,
		"INSERT INTO api_keys (user_id, key_hash, description, expires_at, scope, credential_version) VALUES (?, ?, ?, ?, ?, ?)",
		user.ID, keyHash, description, expiresAt, scope, credentialVersion,
	)
	if err != nil {
		h.renderInternalError(w, r, "Failed to create API key", err)
		return
	}

	expiryDetail := "no expiry"
	if expiryDays > 0 {
		expiryDetail = fmt.Sprintf("expires in %d days", expiryDays)
	}
	err = logActivity(ctx, tx, activityEntry{UserID: user.ID, Action: "create_api_key", Details: fmt.Sprintf("Created API key: %s [%s] (%s)", description, scope, expiryDetail)})
	if err != nil {
		h.renderInternalError(w, r, "Failed to log activity", err)
		return
	}

	if err := tx.Commit(); err != nil {
		h.renderInternalError(w, r, "Failed to commit transaction", err)
		return
	}

	// #nosec G124 -- Secure flag set dynamically via middleware.IsHTTPS(r)
	http.SetCookie(w, &http.Cookie{
		Name:     constants.NewAPIKeyCookieName,
		Value:    rawKey,
		Path:     "/profile/api-keys",
		MaxAge:   60,
		HttpOnly: true,
		Secure:   middleware.IsHTTPS(r),
		SameSite: http.SameSiteStrictMode,
	})

	http.Redirect(w, r, "/profile/api-keys?flash=created", http.StatusSeeOther)
}

func (h *Handler) DeleteAPIKey(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	user := middleware.GetUser(r)

	keyIDStr := strings.TrimSpace(r.FormValue("key_id"))
	// Validate as a positive int before binding: the column is typed INTEGER,
	// so an unvalidated string yields a 500 on PostgreSQL. A malformed id
	// cannot designate any row, so it collapses into the same ?error=not_found
	// as a missing or foreign key — a distinct error would turn the parse
	// outcome into an existence oracle, exactly what the collapsed branch
	// below exists to prevent.
	keyID, err := strconv.ParseInt(keyIDStr, 10, 64)
	if err != nil || keyID <= 0 {
		http.Redirect(w, r, "/profile/api-keys?error=not_found", http.StatusSeeOther)
		return
	}

	tx, err := h.DB.BeginTx(ctx, nil)
	if err != nil {
		h.renderInternalError(w, r, "Failed to begin transaction", err)
		return
	}
	defer tx.Rollback()

	// Ownership-scoped delete mirrors BulkDeleteAPIKeys (DELETE ... WHERE
	// id = ? AND user_id = ?). RowsAffected==0 means the key does not exist
	// OR belongs to another user; both cases collapse into the same
	// ?error=not_found so a probing user cannot distinguish them (IDOR
	// existence oracle). The prior SELECT + distinct
	// ?error=forbidden branch leaked key-id existence regardless of ownership.
	res, err := tx.ExecContext(ctx, "DELETE FROM api_keys WHERE id = ? AND user_id = ?", keyID, user.ID)
	if err != nil {
		h.renderInternalError(w, r, "Failed to delete API key", err)
		return
	}
	if n, _ := res.RowsAffected(); n == 0 {
		http.Redirect(w, r, "/profile/api-keys?error=not_found", http.StatusSeeOther)
		return
	}

	err = logActivity(ctx, tx, activityEntry{UserID: user.ID, Action: "delete_api_key", Details: fmt.Sprintf("Deleted API key %d", keyID)})
	if err != nil {
		h.renderInternalError(w, r, "Failed to log activity", err)
		return
	}

	if err := tx.Commit(); err != nil {
		h.renderInternalError(w, r, "Failed to commit transaction", err)
		return
	}

	http.Redirect(w, r, "/profile/api-keys?flash=deleted", http.StatusSeeOther)
}

// BulkDeleteAPIKeys deletes several of the current user's own API keys
// (POST /profile/api-keys/bulk-delete).
//
// Not admin-only — every authenticated user manages their own keys. Ownership
// is enforced per key via "DELETE ... WHERE id = ? AND user_id = ?": a key the
// user does not own (or that no longer exists) is reported as failed and
// skipped without aborting the rest. The whole batch runs in one transaction so
// the deletes and their activity-log entries commit atomically. Returns JSON
// {deleted, failed} for the AJAX toolbar.
func (h *Handler) BulkDeleteAPIKeys(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	user := middleware.GetUser(r)

	if err := r.ParseForm(); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Invalid form data"})
		return
	}

	// Dedupe while preserving order so a duplicated checkbox value can't double-
	// delete or double-log.
	seen := make(map[string]struct{})
	var keyIDs []string
	for _, id := range r.PostForm["key_id"] {
		id = strings.TrimSpace(id)
		if id == "" {
			continue
		}
		if _, ok := seen[id]; ok {
			continue
		}
		seen[id] = struct{}{}
		keyIDs = append(keyIDs, id)
	}

	if len(keyIDs) == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "No API keys selected"})
		return
	}

	tx, err := h.DB.BeginTx(ctx, nil)
	if err != nil {
		h.renderInternalError(w, r, "Failed to begin transaction", err)
		return
	}
	defer tx.Rollback()

	deleted := 0
	var failed []string
	for _, keyIDStr := range keyIDs {
		// Validate as a positive int before binding: the column is typed
		// INTEGER, so an unvalidated string aborts the whole batch with a 500
		// on PostgreSQL. A malformed id cannot designate any row: report it
		// as failed and continue, exactly like a not-owned id (the batch is
		// best-effort), without opening a per-id existence oracle.
		keyID, err := strconv.ParseInt(keyIDStr, 10, 64)
		if err != nil || keyID <= 0 {
			failed = append(failed, keyIDStr)
			continue
		}
		// Ownership-scoped delete: RowsAffected==0 means not owned or already
		// gone — report as failed and continue without aborting the batch.
		res, err := tx.ExecContext(ctx, "DELETE FROM api_keys WHERE id = ? AND user_id = ?", keyID, user.ID)
		if err != nil {
			h.renderInternalError(w, r, "Failed to delete API key", err)
			return
		}
		n, _ := res.RowsAffected()
		if n == 0 {
			failed = append(failed, keyIDStr)
			continue
		}
		if err := logActivity(ctx, tx, activityEntry{UserID: user.ID, Action: "delete_api_key", Details: fmt.Sprintf("Deleted API key %d", keyID)}); err != nil {
			h.renderInternalError(w, r, "Failed to log activity", err)
			return
		}
		deleted++
	}

	if err := tx.Commit(); err != nil {
		h.renderInternalError(w, r, "Failed to commit transaction", err)
		return
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"success": true,
		"deleted": deleted,
		"failed":  failed,
	})
}
