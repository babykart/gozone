package middleware

import (
	"net/http"
	"net/url"

	"github.com/babykart/gozone/internal/database"
	"github.com/babykart/gozone/internal/dnsops"
	"github.com/babykart/gozone/internal/logger"
)

func CheckZoneAccess(db *database.DB) func(next http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			user := GetUser(r)
			if user == nil {
				if isAPIRequest(r) {
					writeAPIErrorEnvelope(w, http.StatusUnauthorized, "UNAUTHORIZED", "unauthorized")
				} else {
					http.Error(w, "Unauthorized", http.StatusUnauthorized)
				}
				return
			}
			zoneID, err := canonicalizeZonePathValue(r)
			if err != nil {
				rejectUndecodableZoneID(w, r)
				return
			}
			// Routes without a {zone_id} parameter (e.g. /zones list, /api/v1/stats)
			// are handled by handler-level filtering (dnsops.FilterZonesForUser).
			// This middleware only guards routes that carry a specific zone in the URL.
			if zoneID == "" {
				next.ServeHTTP(w, r)
				return
			}

			// Defense in depth: a dot-only or empty-label id would reach the
			// PowerDNS URL path as a traversal-looking dot segment. Reject
			// before authorization/lookup — nothing legitimate canonicalizes
			// to such an id.
			if rejectInvalidZoneID(w, r, zoneID) {
				return
			}

			// Admins and operators manage every zone: both skip the
			// per-zone grant probe (see models.User.CanManageDNS).
			// Canonicalization already happened above, so downstream
			// handlers see the canonical {zone_id} for every role.
			if user.CanManageDNS() {
				next.ServeHTTP(w, r)
				return
			}

			// The zone-grant query lives in the dnsops service layer
			// (dnsops.CanAccessZone) so the HTTP middleware and the service
			// methods share one authorization source of truth: a future MCP
			// transport, whose zone arrives as a tool argument instead of a
			// URL path segment, re-checks the exact same function.
			allowed, err := dnsops.CanAccessZone(r.Context(), db, user, zoneID)
			if err != nil {
				// A genuine DB error fails closed but surfaces as a
				// distinguishable 500 and is logged server-side; a missing
				// membership row (ErrNoRows) or a client that gave up
				// (context cancellation) stays a 403 — CanAccessZone folds
				// those into (false, nil).
				logger.Error("zone access check failed; denying fail-closed",
					"user_id", user.ID, "zone_id", zoneID, "error", err)
				if isAPIRequest(r) {
					writeAPIErrorEnvelope(w, http.StatusInternalServerError, "INTERNAL_ERROR", "zone access check failed")
				} else {
					http.Error(w, "zone access check failed", http.StatusInternalServerError)
				}
				return
			}
			if allowed {
				next.ServeHTTP(w, r)
				return
			}
			if isAPIRequest(r) {
				writeAPIErrorEnvelope(w, http.StatusForbidden, "FORBIDDEN", "forbidden")
			} else {
				http.Error(w, "Forbidden", http.StatusForbidden)
			}
		})
	}
}

// CanonicalizeZoneID rewrites the {zone_id} path value to its canonical form
// (lowercase, trailing dot) so every downstream consumer — authorization,
// per-zone write lock, PowerDNS calls, audit trail — keys on the same ID
// whatever spelling the client used ("example.com", "Example.COM.",
// "example.com."), exactly like MCP canonicalises its tool argument at entry.
// Zone-scoped routes that do NOT go through CheckZoneAccess (admin-only
// routes where the access probe is skipped) mount this middleware instead, so
// no path can reach a handler with a non-canonical zone ID. It is a no-op for
// routes without a {zone_id} parameter.
//
// The value is percent-decoded exactly once before canonicalisation (see
// canonicalizeZonePathValue): an RFC 2317 zone id carries a "/" and only
// reaches a {zone_id} route percent-encoded. A value that fails decoding is
// refused with an unconditional 400 (the decode-once contract: chi routes on
// RawPath when non-empty, the path value is already decoded when it is
// empty, and decode errors fail closed with the same envelope as other
// validation rejections).
func CanonicalizeZoneID() func(next http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			zoneID, err := canonicalizeZonePathValue(r)
			if err != nil {
				rejectUndecodableZoneID(w, r)
				return
			}
			if zoneID != "" && rejectInvalidZoneID(w, r, zoneID) {
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// rejectInvalidZoneID writes the shared 400 response for a dot-only or
// empty-label zone id and reports whether it did. Entry-point validation
// against traversal-looking dot segments reaching the PowerDNS URL path; the
// API surface gets the standard JSON envelope, web routes a plain body.
func rejectInvalidZoneID(w http.ResponseWriter, r *http.Request, zoneID string) bool {
	if dnsops.IsValidZoneID(zoneID) {
		return false
	}
	if isAPIRequest(r) {
		writeAPIErrorEnvelope(w, http.StatusBadRequest, "VALIDATION_ERROR", "invalid zone id")
	} else {
		http.Error(w, "invalid zone id", http.StatusBadRequest)
	}
	return true
}

// rejectUndecodableZoneID writes the shared 400 response for a {zone_id}
// path value that is not valid percent-encoding. It is deliberately separate
// from rejectInvalidZoneID: the IsValidZoneID predicate would wave an
// undecodable value like "%zz" through, so a decode error must never be
// routed through that re-check. The API surface gets the standard JSON
// envelope, web routes a plain body.
func rejectUndecodableZoneID(w http.ResponseWriter, r *http.Request) {
	if isAPIRequest(r) {
		writeAPIErrorEnvelope(w, http.StatusBadRequest, "VALIDATION_ERROR", "invalid zone id")
	} else {
		http.Error(w, "invalid zone id", http.StatusBadRequest)
	}
}

// canonicalizeZonePathValue decodes and canonicalises the {zone_id} path
// value in place and returns it ("" when the route carries no zone). Without
// this, two spellings of one zone take different mutexes and different audit
// keys, and an alias write can silently drop a concurrent one.
//
// Decode-once contract: chi routes on URL.RawPath when it is non-empty, so a
// {zone_id} that had to travel percent-encoded (an RFC 2317 zone id carries
// "/", spelled %2F on the wire) arrives here still encoded; when RawPath is
// empty net/http has already decoded the path and the path value must NOT be
// decoded again (a literal-percent id like "foo%bar.example." would not
// survive a second decode). The value is therefore percent-decoded exactly
// once — gated on RawPath — and then canonicalised. A value that fails
// decoding returns an error; both zone middlewares refuse it with an
// unconditional 400 before any validity or authorization logic.
func canonicalizeZonePathValue(r *http.Request) (string, error) {
	raw := r.PathValue("zone_id")
	if raw == "" {
		return "", nil
	}
	zoneID := raw
	if r.URL.RawPath != "" {
		decoded, err := url.PathUnescape(zoneID)
		if err != nil {
			return "", err
		}
		zoneID = decoded
	}
	if canonical := dnsops.NormalizeZoneName(zoneID); canonical != raw {
		r.SetPathValue("zone_id", canonical)
		return canonical, nil
	}
	return zoneID, nil
}
