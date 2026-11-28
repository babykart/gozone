package handlers

import (
	"errors"
	"fmt"
	"net/http"
	"testing"

	"github.com/babykart/gozone/internal/dnsops"
	"github.com/babykart/gozone/internal/pdns"
)

// These tests pin the behavior of the three web PowerDNS error classifiers:
// the exact (status, message) outputs of every renderer for every failure
// kind. The negative rows matter as much as the positive ones:
// dnsops.ErrZoneBusy is NOT a PowerDNS error, so the web renderers must keep
// their fall-through behavior for it (no case, generic 500, or not-ok); the
// REST classifier (pdnsErrorStatus) maps it to 409 ZONE_BUSY and is pinned
// with the other REST mappings in api_test.go.

func TestPDNSUserFacingStatus(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name       string
		err        error
		wantStatus int
		wantMsg    string
	}{
		{"validation", pdns.ErrValidation, http.StatusBadRequest, "PowerDNS rejected one or more records as invalid."},
		{"conflict", pdns.ErrConflict, http.StatusConflict, "PowerDNS reported a conflict for the requested change."},
		{"not found", pdns.ErrNotFound, http.StatusNotFound, "PowerDNS could not find the target resource."},
		{"unauthorized is a 502, never a 401", pdns.ErrUnauthorized, http.StatusBadGateway, "PowerDNS rejected the operation: its API credentials configured on this server are invalid. Contact the administrator."},
		{"lua updates disabled", pdns.ErrLuaUpdatesDisabled, http.StatusBadRequest, "LUA record updates are disabled on the PowerDNS server. Ask the administrator to set enable-lua-record-updates=yes."},
		{"wrapped sentinel still classifies", fmt.Errorf("patch zone: %w", pdns.ErrValidation), http.StatusBadRequest, "PowerDNS rejected one or more records as invalid."},
		// Negative pins: not PowerDNS categories → caller falls back to 500.
		{"unknown error", errors.New("db connection refused"), 0, ""},
		{"zone busy is not a pdns error", dnsops.ErrZoneBusy, 0, ""},
		{"stage-wrapped zone busy is not a pdns error", &dnsops.StageError{Stage: dnsops.StageLock, Err: dnsops.ErrZoneBusy}, 0, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			status, msg := pdnsUserFacingStatus(tc.err)
			if status != tc.wantStatus || msg != tc.wantMsg {
				t.Errorf("pdnsUserFacingStatus(%v) = (%d, %q), want (%d, %q)", tc.err, status, msg, tc.wantStatus, tc.wantMsg)
			}
		})
	}
}

func TestPDNSPageStatus(t *testing.T) {
	t.Parallel()
	const generic = "The request failed. See the server logs for details."
	cases := []struct {
		name        string
		err         error
		notFoundMsg string
		wantStatus  int
		wantMsg     string
	}{
		{"not found renders the caller's message", pdns.ErrNotFound, "Zone not found", http.StatusNotFound, "Zone not found"},
		{"not found message is caller-supplied", pdns.ErrNotFound, "Record not found", http.StatusNotFound, "Record not found"},
		{"wrapped not found still uses the caller's message", fmt.Errorf("get zone: %w", pdns.ErrNotFound), "Zone not found", http.StatusNotFound, "Zone not found"},
		{"unauthorized is a 502", pdns.ErrUnauthorized, "Zone not found", http.StatusBadGateway, "PowerDNS rejected the operation: its API credentials configured on this server are invalid."},
		{"validation", pdns.ErrValidation, "Zone not found", http.StatusBadRequest, "PowerDNS rejected the request as invalid."},
		{"conflict", pdns.ErrConflict, "Zone not found", http.StatusConflict, "PowerDNS reported a conflict for the requested change."},
		// Negative pins: anything else is the generic 500, including the
		// sentinels this renderer deliberately does NOT special-case.
		{"unknown error is a generic 500", errors.New("boom"), "Zone not found", http.StatusInternalServerError, generic},
		{"zone busy stays a generic 500", dnsops.ErrZoneBusy, "Zone not found", http.StatusInternalServerError, generic},
		{"stage-wrapped zone busy stays a generic 500", &dnsops.StageError{Stage: dnsops.StageLock, Err: dnsops.ErrZoneBusy}, "Zone not found", http.StatusInternalServerError, generic},
		{"lua updates disabled stays a generic 500", pdns.ErrLuaUpdatesDisabled, "Zone not found", http.StatusInternalServerError, generic},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			status, msg := pdnsPageStatus(tc.err, tc.notFoundMsg)
			if status != tc.wantStatus || msg != tc.wantMsg {
				t.Errorf("pdnsPageStatus(%v, %q) = (%d, %q), want (%d, %q)", tc.err, tc.notFoundMsg, status, msg, tc.wantStatus, tc.wantMsg)
			}
		})
	}
}

func TestPDNSPlainStatus(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name       string
		err        error
		wantStatus int
		wantMsg    string
		wantOK     bool
	}{
		{"not found", pdns.ErrNotFound, http.StatusNotFound, "Zone or record not found", true},
		{"validation", pdns.ErrValidation, http.StatusBadRequest, "PowerDNS rejected one or more records as invalid.", true},
		{"conflict", pdns.ErrConflict, http.StatusConflict, "PowerDNS reported a conflict for the requested change.", true},
		{"unauthorized is a 502", pdns.ErrUnauthorized, http.StatusBadGateway, "PowerDNS rejected the operation: its API credentials configured on this server are invalid.", true},
		{"lua updates disabled", pdns.ErrLuaUpdatesDisabled, http.StatusBadRequest, "LUA record updates are disabled on the PowerDNS server.", true},
		{"wrapped sentinel still classifies", fmt.Errorf("list records: %w", pdns.ErrConflict), http.StatusConflict, "PowerDNS reported a conflict for the requested change.", true},
		// Negative pins: ok=false tells the caller to answer its own 500.
		{"unknown error", errors.New("boom"), 0, "", false},
		{"zone busy is not handled here", dnsops.ErrZoneBusy, 0, "", false},
		{"stage-wrapped zone busy is not handled here", &dnsops.StageError{Stage: dnsops.StageLock, Err: dnsops.ErrZoneBusy}, 0, "", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			status, msg, ok := pdnsPlainStatus(tc.err)
			if status != tc.wantStatus || msg != tc.wantMsg || ok != tc.wantOK {
				t.Errorf("pdnsPlainStatus(%v) = (%d, %q, %v), want (%d, %q, %v)", tc.err, status, msg, ok, tc.wantStatus, tc.wantMsg, tc.wantOK)
			}
		})
	}
}
