package handlers

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestZoneRedirect_PercentEncodesZoneID is the M7 unit pin for the single
// redirect funnel: every web handler redirect back into a zone routes
// through zoneRedirect so an RFC 2317 zone id (whose "/" is a path
// separator) is percent-encoded into the Location header. A raw slash would
// split the zone id across two path segments, so the follow-up GET would
// match the {zone_id} route with a truncated id and 404 (or hit the wrong
// zone).
func TestZoneRedirect_PercentEncodesZoneID(t *testing.T) {
	t.Parallel()
	const zoneID = "0/25.2.0.192.in-addr.arpa."
	const escapedSegment = "0%2F25.2.0.192.in-addr.arpa."

	for _, tc := range []struct {
		name   string
		suffix string
		want   string
	}{
		{"zone view", "", "/zones/" + escapedSegment},
		{"record create page", "/records/new", "/zones/" + escapedSegment + "/records/new"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			r := httptest.NewRequest(http.MethodPost, "/zones/x", nil)

			zoneRedirect(w, r, zoneID, tc.suffix)

			if w.Code != http.StatusSeeOther {
				t.Errorf("expected 303, got %d", w.Code)
			}
			loc := w.Header().Get("Location")
			if loc != tc.want {
				t.Errorf("Location = %q, want %q", loc, tc.want)
			}
			if strings.Contains(loc, "%252F") {
				t.Errorf("Location %q double-encodes the zone id (%%252F)", loc)
			}
			// The zone id must occupy exactly ONE path segment: a raw slash
			// would split it in two and break the route match on return.
			segment := strings.TrimPrefix(loc, "/zones/")
			if i := strings.Index(segment, "/"); i >= 0 {
				segment = segment[:i]
			}
			if segment != escapedSegment {
				t.Errorf("zone id segment = %q, want the singly-encoded %q (no raw slash)", segment, escapedSegment)
			}
		})
	}
}
