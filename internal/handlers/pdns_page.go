package handlers

import (
	"net/http"
)

// pdnsPageStatus maps a PowerDNS failure to an HTTP status and a generic,
// category-level message for an HTML page. The raw upstream error is never
// rendered: it may quote SQL fragments or internal paths on a backend
// failure. notFoundMsg names the 404 case ("Zone not found", "Record not
// found") so a vanished zone does not masquerade as a server fault (500) —
// and a server fault does not masquerade as a missing zone (404).
func pdnsPageStatus(err error, notFoundMsg string) (int, string) {
	switch classifyPDNSError(err) {
	case pdnsFailNotFound:
		return http.StatusNotFound, notFoundMsg
	case pdnsFailUpstreamAuth:
		return http.StatusBadGateway, "PowerDNS rejected the operation: its API credentials configured on this server are invalid."
	case pdnsFailValidation:
		return http.StatusBadRequest, "PowerDNS rejected the request as invalid."
	case pdnsFailConflict:
		return http.StatusConflict, "PowerDNS reported a conflict for the requested change."
	default:
		// pdnsFailLuaDisabled deliberately has no case here: this renderer
		// keeps its historical generic 500 for it.
		return http.StatusInternalServerError, "The request failed. See the server logs for details."
	}
}
