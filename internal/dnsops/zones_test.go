package dnsops

import (
	"context"
	"errors"
	"net/http"
	"sync/atomic"
	"testing"

	"github.com/babykart/gozone/internal/models"
	"github.com/babykart/gozone/internal/testutil"
)

// TestIsValidZoneID pins the entry-point rejection predicate: dot-only ids
// and ids with empty labels are refused, while legitimate zone ids —
// including underscore zones and RFC 2317 slash delegations — pass.
func TestIsValidZoneID(t *testing.T) {
	cases := []struct {
		name  string
		zone  string
		valid bool
	}{
		{"empty", "", false},
		{"root dot only", ".", false},
		{"dot dot", "..", false},
		{"three dots", "...", false},
		{"empty inner label", "example..com.", false},
		{"empty leading label", ".example.com.", false},
		{"empty inner label no dot", "a..b", false},
		{"path traversal suffix", "example.com/../evil", false},
		{"empty labels after escape", "=ZZ...", false},
		{"canonical zone", "example.com.", true},
		{"zone without trailing dot", "example.com", true},
		{"mixed case", "Example.COM.", true},
		{"underscore zone", "_dmarc.example.com.", true},
		{"rfc2317 slash zone", "0/25.2.0.192.in-addr.arpa.", true},
		{"rfc2317 escaped slash uppercase hex", "0=2F25.2.0.192.in-addr.arpa.", true},
		{"rfc2317 escaped slash lowercase hex", "0=2f25.2.0.192.in-addr.arpa.", true},
		{"escaped underscore uppercase hex", "=5Fdmarc.example.", true},
		{"escaped underscore lowercase hex", "=5fdmarc.example.", true},
		// Narrow accept set mirrored from the original predicate (do not
		// tighten when moving the implementation to models).
		{"space in label accepted by narrow predicate", "example.com x", true},
		{"non-hex escape accepted by narrow predicate", "=ZZ.example.", true},
		{"localhost", "localhost.", true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := IsValidZoneID(c.zone); got != c.valid {
				t.Errorf("IsValidZoneID(%q) = %v, want %v", c.zone, got, c.valid)
			}
		})
	}
}

// TestAuthorizeZone_RejectsInvalidZoneID pins the service-level
// defence-in-depth gate: authorizeZone validates the zone ID BEFORE any
// database lookup or PowerDNS call, so an invalid ID returns the typed
// validation error (ErrInvalidZoneID) even for a non-admin caller — instead
// of ErrForbidden or a StageError(StageZoneAccess) from querying grants.
func TestAuthorizeZone_RejectsInvalidZoneID(t *testing.T) {
	var pdnsCalls atomic.Int32
	_, client := testutil.NewTestPDNSServer(t, func(w http.ResponseWriter, r *http.Request) {
		pdnsCalls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{}`)) // #nosec G104 -- test helper
	})
	db := testutil.NewTestDB(t)
	s := New(db, client)
	ctx := context.Background()

	userID := testutil.SeedTestUser(t, db, "plain", "pass", "user", true)
	user := &models.User{ID: userID, Username: "plain", Role: "user"}

	// Dropping the grants table makes any authorization DB lookup fail loudly:
	// a validation-first gate never touches it for an invalid zone ID.
	if _, err := db.ExecContext(ctx, "DROP TABLE zone_group_zones"); err != nil {
		t.Fatalf("drop table: %v", err)
	}

	methods := []struct {
		name string
		call func(zoneID string) error
	}{
		{"GetZone", func(zoneID string) error {
			_, err := s.GetZone(ctx, user, zoneID)
			return err
		}},
		{"ListRecords", func(zoneID string) error {
			_, err := s.ListRecords(ctx, user, zoneID, "", "")
			return err
		}},
	}
	invalidIDs := []string{"evil/../x", "example.com/../evil", "..", ""}

	for _, m := range methods {
		for _, zoneID := range invalidIDs {
			t.Run(m.name+"/"+zoneID, func(t *testing.T) {
				err := m.call(zoneID)
				if !errors.Is(err, ErrInvalidZoneID) {
					t.Fatalf("%s(%q) error = %v, want ErrInvalidZoneID", m.name, zoneID, err)
				}
				if n := pdnsCalls.Load(); n != 0 {
					t.Fatalf("%s(%q) made %d PowerDNS calls, want 0", m.name, zoneID, n)
				}
			})
		}
	}
}

// TestDeleteZone_RejectsInvalidZoneID pins the explicit validation in
// DeleteZone (which skips authorizeZone because it is admin-only): after
// canonicalisation, an invalid zone ID is refused with ErrInvalidZoneID
// before any PowerDNS DELETE or audit row.
func TestDeleteZone_RejectsInvalidZoneID(t *testing.T) {
	var pdnsCalls atomic.Int32
	_, client := testutil.NewTestPDNSServer(t, func(w http.ResponseWriter, r *http.Request) {
		pdnsCalls.Add(1)
		w.WriteHeader(http.StatusNoContent)
	})
	db := testutil.NewTestDB(t)
	s := New(db, client)
	ctx := context.Background()

	adminID := testutil.SeedTestUser(t, db, "admin", "pass", "admin", true)
	admin := &models.User{ID: adminID, Username: "admin", Role: "admin"}

	for _, zoneID := range []string{"evil/../x", "Evil/../X", "..", ""} {
		t.Run(zoneID, func(t *testing.T) {
			err := s.DeleteZone(ctx, admin, zoneID, SourceAPI)
			if !errors.Is(err, ErrInvalidZoneID) {
				t.Fatalf("DeleteZone(%q) error = %v, want ErrInvalidZoneID", zoneID, err)
			}
			if n := pdnsCalls.Load(); n != 0 {
				t.Fatalf("DeleteZone(%q) made %d PowerDNS calls, want 0", zoneID, n)
			}
		})
	}

	var auditRows int
	if err := db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM activity_logs WHERE action = 'delete_zone'`).Scan(&auditRows); err != nil {
		t.Fatalf("count audit rows: %v", err)
	}
	if auditRows != 0 {
		t.Fatalf("invalid DeleteZone must not write audit rows, got %d", auditRows)
	}
}
