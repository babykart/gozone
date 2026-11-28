// Package handlers contains HTTP handler methods for the GoZone web UI
// and REST API. All handler methods are attached to the Handler struct,
// which holds shared dependencies (database, PowerDNS client, config, templates).
package handlers

import (
	"bytes"
	"context"
	"errors"
	"html/template"
	"net/http"
	"strings"

	"github.com/gorilla/csrf"

	"github.com/babykart/gozone/internal/config"
	"github.com/babykart/gozone/internal/database"
	"github.com/babykart/gozone/internal/dnsops"
	"github.com/babykart/gozone/internal/logger"
	"github.com/babykart/gozone/internal/middleware"
	"github.com/babykart/gozone/internal/models"
	"github.com/babykart/gozone/internal/oidc"
	"github.com/babykart/gozone/internal/pdns"
	"github.com/babykart/gozone/internal/version"
)

// Handler holds shared dependencies for all HTTP handlers.
type Handler struct {
	DB      *database.DB
	PDNS    pdns.ZoneService
	Cfg     *config.Config
	Tmpl    *template.Template
	Version version.Info
	// OIDC is the single sign-on service. It is nil/disabled when SSO is not
	// configured; the OIDC handlers no-op (redirect to /login) in that case.
	// Declared as an interface so tests can substitute a fake without spinning
	// up a live identity provider.
	OIDC SSOService
	// Ops is the transport-agnostic DNS service layer (internal/dnsops).
	// The API handlers and the MCP server (internal/mcpserver) are thin
	// adapters over it; both transports call the same methods.
	Ops *dnsops.Service
	// zoneLocks serializes read-modify-write record mutations per zone (see
	// dnsops.ZoneLocks). It is the SAME instance the dnsops service uses, so
	// REST, web and MCP writes on one zone serialize against each other in
	// this process and across database-sharing instances. Every Handler
	// method that fetches a zone's records, merges locally and PATCHes the
	// result back must hold the zone lock across the whole sequence.
	zoneLocks *zoneLocks
}

// SSOService is the subset of the OIDC service used by the handlers. The
// concrete implementation lives in internal/oidc; this interface keeps the
// handler package decoupled and unit-testable without a live IdP.
type SSOService interface {
	// Enabled reports whether at least one provider is configured.
	Enabled() bool
	// Providers returns the configured providers (login-button rendering).
	Providers() []*oidc.ProviderInstance
	// AuthCodeURL builds the IdP authorization-endpoint redirect URL.
	AuthCodeURL(provider, callbackURL string) (string, error)
	// HandleCallback verifies the state, exchanges the code, verifies the ID
	// token and returns the normalized user claims.
	HandleCallback(ctx context.Context, provider, code, state, callbackURL string) (*oidc.Claims, error)
	// EndSessionURL returns the provider's RP-initiated logout endpoint, or ""
	// when the provider is unknown or does not advertise one.
	EndSessionURL(provider string) string
}

// New creates a new Handler with all dependencies.
func New(db *database.DB, pdnsClient pdns.ZoneService, cfg *config.Config, tmpl *template.Template) *Handler {
	ops := dnsops.New(db, pdnsClient)
	return &Handler{
		DB:   db,
		PDNS: pdnsClient,
		Cfg:  cfg,
		Tmpl: tmpl,
		Ops:  ops,
		// The handler and the service share one per-zone locker instance.
		zoneLocks: ops.Locks(),
	}
}

func sectionFromTemplate(name string) string {
	name = strings.TrimSuffix(name, ".html")
	switch {
	case name == "login", name == "error":
		return ""
	case name == "dashboard":
		return "dashboard"
	case name == "activity":
		return "activity"
	case name == "zones", strings.HasPrefix(name, "zone_"), strings.HasPrefix(name, "record_"):
		return "zones"
	case name == "users", strings.HasPrefix(name, "user_"):
		return "users"
	case name == "groups", strings.HasPrefix(name, "group_"):
		return "groups"
	case name == "profile":
		return "profile"
	case name == "api_keys":
		return "apikeys"
	case name == "tsigkeys", strings.HasPrefix(name, "tsigkey_"):
		return "tsigkeys"
	case name == "templates", strings.HasPrefix(name, "template_"):
		return "templates"
	}
	return ""
}

// renderInternalError logs the error server-side and shows a generic message to
// the user with HTTP 500, since these are server-side failures. Known
// non-transient PowerDNS errors are surfaced with their own status and a
// user-friendly message instead (400 validation, 404 missing, 409 conflict,
// 502 upstream authentication failure).
func (h *Handler) renderInternalError(w http.ResponseWriter, r *http.Request, msg string, err error) {
	if status, message := pdnsUserFacingStatus(err); status != 0 {
		logger.Warn(msg, "error", err, "user_message", message)
		h.renderErrorStatus(w, r, status, msg+": "+message)
		return
	}
	logger.Error(msg, "error", err)
	h.renderErrorStatus(w, r, http.StatusInternalServerError, msg)
}

// pdnsFailureKind is the category a PowerDNS failure falls into, as decided
// by the single errors.Is cascade in classifyPDNSError. The four per-surface
// renderers (pdnsErrorStatus for REST codes, pdnsUserFacingStatus for HTML
// error pages, pdnsPageStatus for page-level failures, pdnsPlainStatus for
// the plain JSON endpoints) switch on this kind instead of each re-running
// their own sentinel cascade.
type pdnsFailureKind int

const (
	// pdnsFailNone is the zero value: the error is not a recognized PowerDNS
	// category, and each renderer applies its own fallback (generic 500, or
	// ok=false / (0,"") so the caller answers its own 500).
	pdnsFailNone pdnsFailureKind = iota
	pdnsFailNotFound
	pdnsFailValidation
	pdnsFailConflict
	pdnsFailUpstreamAuth
	pdnsFailLuaDisabled
)

// classifyPDNSError sorts err into a PowerDNS failure category via one
// errors.Is cascade over the pdns sentinels; wrapped sentinels (e.g. inside
// a dnsops.StageError) are seen through automatically. dnsops.ErrZoneBusy is
// deliberately NOT a category here: it is not a PowerDNS error, and only the
// REST renderer (pdnsErrorStatus) maps it — the web renderers keep their
// fall-through behavior for it.
func classifyPDNSError(err error) pdnsFailureKind {
	switch {
	case errors.Is(err, pdns.ErrNotFound):
		return pdnsFailNotFound
	case errors.Is(err, pdns.ErrValidation):
		return pdnsFailValidation
	case errors.Is(err, pdns.ErrConflict):
		return pdnsFailConflict
	case errors.Is(err, pdns.ErrUnauthorized):
		return pdnsFailUpstreamAuth
	case errors.Is(err, pdns.ErrLuaUpdatesDisabled):
		return pdnsFailLuaDisabled
	default:
		return pdnsFailNone
	}
}

// pdnsUserFacingStatus returns the HTTP status and a user-facing message for a
// PowerDNS client error. It never includes the raw upstream error text — only
// category-level, fixed strings — so a backend error surfacing SQL fragments or
// internal paths through PDNS's {"error":...} body cannot reach the user.
// The detailed cause is logged server-side by the caller
// (renderInternalError).
//
// Returns (0, "") for any non-PowerDNS error (e.g. a DB failure), in which case
// the caller falls back to a generic 500.
func pdnsUserFacingStatus(err error) (int, string) {
	switch classifyPDNSError(err) {
	case pdnsFailValidation:
		return http.StatusBadRequest, "PowerDNS rejected one or more records as invalid."
	case pdnsFailConflict:
		return http.StatusConflict, "PowerDNS reported a conflict for the requested change."
	case pdnsFailNotFound:
		return http.StatusNotFound, "PowerDNS could not find the target resource."
	case pdnsFailUpstreamAuth:
		// Not a 401: the browser session is fine, the GoZone→PowerDNS
		// credential is broken. A 401 page would read as "log in again".
		return http.StatusBadGateway, "PowerDNS rejected the operation: its API credentials configured on this server are invalid. Contact the administrator."
	case pdnsFailLuaDisabled:
		return http.StatusBadRequest, "LUA record updates are disabled on the PowerDNS server. Ask the administrator to set enable-lua-record-updates=yes."
	default:
		return 0, ""
	}
}

// render executes a template and automatically injects the CSRF token,
// authenticated user, admin and DNS-management flags, and active section into
// the data map.
//
// Every rendered page is dynamic and user-scoped — several embed secrets or
// security-sensitive state (the plaintext API key on the keys page, CSRF
// tokens, session-derived content). Shared caches and the browser back/forward
// cache must therefore never store them, so Cache-Control: no-store is set
// here, on the single path all HTML responses go through. Static assets are
// served by the file server (cmd/static.go) and keep their cacheability —
// they carry a content-hash version query for cache busting.
//
// render never writes an explicit status: the 200 is implicit, committed by
// the first body Write. Callers that need a non-200 status (the error pages)
// use renderErrorStatus, which sets the no-store header itself before
// committing.
func (h *Handler) render(w http.ResponseWriter, r *http.Request, name string, data map[string]interface{}) {
	w.Header().Set("Cache-Control", "no-store")
	buf, ok := h.renderData(r, name, data)
	if !ok {
		// Nothing is committed yet (renderData rendered into its own
		// buffer), so this 500 is clean.
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}
	// #nosec G104 -- writing the fully-rendered page to the ResponseWriter;
	// an error here only means the client went away mid-transfer.
	_, _ = w.Write(buf)
}

// renderData builds the standard data map (CSRF token, user, admin and
// DNS-management flags, app name, version, active section — the same
// injections render has always done) and executes the template into a
// buffer. Rendering into a buffer first keeps template failures before any
// response commit, so the caller stays free to choose the status code, and a
// mid-template error never streams a half-written page to the client (which
// would also make a subsequent 500 status a no-op, since headers are
// committed on the first Write).
//
// On failure it logs server-side and returns false; the caller owns the error
// response and, since nothing has been committed yet, can still send any
// status. The full error is logged; the client gets a generic message so
// internal details (template paths, field/type names) are not leaked.
func (h *Handler) renderData(r *http.Request, name string, data map[string]interface{}) ([]byte, bool) {
	if data == nil {
		data = make(map[string]interface{})
	}
	data["CSRFToken"] = csrf.Token(r)
	if _, ok := data["User"]; !ok {
		data["User"] = middleware.GetUser(r)
	}
	if _, ok := data["IsAdmin"]; !ok {
		user, _ := data["User"].(*models.User)
		data["IsAdmin"] = user != nil && user.IsAdmin()
	}
	if _, ok := data["CanManageDNS"]; !ok {
		user, _ := data["User"].(*models.User)
		data["CanManageDNS"] = user != nil && user.CanManageDNS()
	}
	if _, ok := data["AppName"]; !ok {
		data["AppName"] = h.Cfg.Server.AppName
	}
	if _, ok := data["Version"]; !ok {
		data["Version"] = h.Version
	}
	if _, ok := data["Section"]; !ok {
		data["Section"] = sectionFromTemplate(name)
	}
	var buf bytes.Buffer
	if err := h.Tmpl.ExecuteTemplate(&buf, name, data); err != nil {
		logger.Error("template render failed", "template", name, "error", err)
		return nil, false
	}
	return buf.Bytes(), true
}
