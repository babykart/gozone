package pdns

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
)

// Sentinel errors returned by the PowerDNS client so callers can distinguish
// not-found, validation/conflict and transient failures without parsing
// error strings.
var (
	// ErrNotFound indicates the requested resource does not exist on the
	// PowerDNS server (HTTP 404).
	ErrNotFound = errors.New("resource not found")

	// ErrValidation indicates the request was rejected by PowerDNS because of
	// invalid data (HTTP 400 or 422).
	ErrValidation = errors.New("validation failed")

	// ErrConflict indicates the request could not be fulfilled because of a
	// conflicting resource, such as a zone that already exists (HTTP 409).
	ErrConflict = errors.New("resource conflict")

	// ErrUnauthorized indicates the request was rejected because of
	// authentication or authorization issues (HTTP 401 or 403).
	ErrUnauthorized = errors.New("unauthorized")

	// ErrLuaUpdatesDisabled indicates that the PowerDNS server refused the
	// operation because LUA record updates are disabled. PowerDNS Auth >= 5.1
	// answers HTTP 422 with "Update of Lua records is not allowed"; older
	// builds answered HTTP 500 quoting the enable-lua-record-updates setting.
	ErrLuaUpdatesDisabled = errors.New("LUA record updates disabled")
)

// httpError builds a typed sentinel error from a non-2xx HTTP status code and
// the response body. The returned error is always non-nil and unwraps to one
// of the sentinel errors above.
//
// The user-facing message is extracted from PowerDNS's JSON error body
// ({"error": "..."}) so callers never paste raw JSON into a response (m46).
// The LUA-write refusal is detected on that extracted message (anchored
// suffix); the raw body is still consulted for the legacy 500 shape quoting
// the enable-lua-record-updates setting.
func httpError(status int, body []byte) error {
	raw := string(body)
	detail := extractErrorMessage(body)
	if detail == "" {
		detail = http.StatusText(status)
	}
	lower := strings.ToLower(raw)

	switch {
	// The LUA-write refusal is detected before the generic status branches so
	// it is not swallowed by the 400/422 validation mapping. PowerDNS Auth
	// >= 5.1 answers 422 with a message ending in "Update of Lua records is
	// not allowed" (optionally prefixed with the offending query type, e.g.
	// "IN LUA: ..."); anchoring on the message suffix avoids false positives
	// where an unrelated validation error merely echoes record content
	// containing the phrase. The legacy 500 shape quoting the
	// enable-lua-record-updates setting keeps its raw-body substring check,
	// gated to 500 so a 422 echoing a record owner named after the setting
	// still classifies as validation.
	case strings.HasSuffix(strings.ToLower(detail), "lua records is not allowed"),
		status == http.StatusInternalServerError && strings.Contains(lower, "enable-lua-record-updates"):
		return fmt.Errorf("%w: status %d: %s", ErrLuaUpdatesDisabled, status, detail)
	case status == http.StatusNotFound:
		return fmt.Errorf("%w: status %d: %s", ErrNotFound, status, detail)
	case status == http.StatusBadRequest || status == http.StatusUnprocessableEntity:
		return fmt.Errorf("%w: status %d: %s", ErrValidation, status, detail)
	case status == http.StatusConflict:
		return fmt.Errorf("%w: status %d: %s", ErrConflict, status, detail)
	case status == http.StatusUnauthorized || status == http.StatusForbidden:
		return fmt.Errorf("%w: status %d: %s", ErrUnauthorized, status, detail)
	default:
		return fmt.Errorf("unexpected status %d: %s", status, detail)
	}
}

// extractErrorMessage parses a PowerDNS error body and returns the
// human-readable message. PowerDNS emits errors as {"error": "..."}; that field
// is returned verbatim (trimmed). If the body is not JSON or has no "error"
// field, the return is empty so the caller falls back to the HTTP status text —
// never the raw body — keeping user-facing error strings clean (m46).
func extractErrorMessage(body []byte) string {
	var v struct {
		Error string `json:"error"`
	}
	if err := json.Unmarshal(body, &v); err != nil {
		return ""
	}
	return strings.TrimSpace(v.Error)
}
