package handlers

import (
	"context"
	"database/sql"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/babykart/gozone/internal/models"
	"github.com/babykart/gozone/internal/pdns"
	"github.com/babykart/gozone/internal/testutil"
)

// pdnsZonesJSONHandler serves a PowerDNS zone list containing exactly the
// given zone IDs.
func pdnsZonesJSONHandler(zoneIDs ...string) testutil.PDNSHandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		body := "["
		for i, id := range zoneIDs {
			if i > 0 {
				body += ","
			}
			body += `{"id":"` + id + `","name":"` + id + `","kind":"Native","url":"/api/v1/servers/localhost/zones/` + url.PathEscape(id) + `"}`
		}
		body += "]"
		w.Write([]byte(body))
	}
}

// seedGroupZoneGrant attaches a zone grant to a group.
func seedGroupZoneGrant(t *testing.T, h *Handler, groupID int64, zoneID string) {
	t.Helper()
	if _, err := h.DB.InsertIgnore(context.Background(), "zone_group_zones",
		[]string{"group_id", "zone_id"},
		[]string{"group_id", "zone_id"},
		groupID, zoneID,
	); err != nil {
		t.Fatalf("seed grant: %v", err)
	}
}

func groupZoneGrantCount(t *testing.T, h *Handler, zoneID string) int {
	t.Helper()
	var n int
	if err := h.DB.QueryRowContext(context.Background(),
		"SELECT COUNT(*) FROM zone_group_zones WHERE zone_id = ?", zoneID,
	).Scan(&n); err != nil {
		t.Fatalf("count grants: %v", err)
	}
	return n
}

// grantRevocationAudit is one activity_logs row written for a revoked
// group-zone grant.
type grantRevocationAudit struct {
	zoneID  string
	details string
	userID  sql.NullInt64
}

// grantRevocationAudits returns every revoke_group_zone_grant activity row,
// oldest first.
func grantRevocationAudits(t *testing.T, h *Handler) []grantRevocationAudit {
	t.Helper()
	rows, err := h.DB.QueryContext(context.Background(),
		"SELECT COALESCE(zone_id, ''), details, user_id FROM activity_logs WHERE action = 'revoke_group_zone_grant' ORDER BY id",
	)
	if err != nil {
		t.Fatalf("query revoke audit rows: %v", err)
	}
	defer rows.Close()
	var out []grantRevocationAudit
	for rows.Next() {
		var a grantRevocationAudit
		if err := rows.Scan(&a.zoneID, &a.details, &a.userID); err != nil {
			t.Fatalf("scan revoke audit row: %v", err)
		}
		out = append(out, a)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate revoke audit rows: %v", err)
	}
	return out
}

func TestReconcileGroupZones_RemovesOrphanedGrants(t *testing.T) {
	t.Parallel()
	h, srv := newTestHandlerWithPDNS(t, pdnsZonesJSONHandler("example.com.", "other.example."))
	defer srv.Close()

	gid := seedGroup(t, h, "ops", "")
	seedGroupZoneGrant(t, h, gid, "example.com.")
	seedGroupZoneGrant(t, h, gid, "other.example.")
	seedGroupZoneGrant(t, h, gid, "deleted.example.") // gone from PowerDNS

	deleted, err := h.ReconcileGroupZones(context.Background())
	if err != nil {
		t.Fatalf("ReconcileGroupZones: %v", err)
	}
	if deleted != 1 {
		t.Fatalf("expected 1 orphaned grant deleted, got %d", deleted)
	}
	if n := groupZoneGrantCount(t, h, "example.com."); n != 1 {
		t.Errorf("grant for an existing zone must survive, got %d rows", n)
	}
	if n := groupZoneGrantCount(t, h, "other.example."); n != 1 {
		t.Errorf("grant for an existing zone must survive, got %d rows", n)
	}
	if n := groupZoneGrantCount(t, h, "deleted.example."); n != 0 {
		t.Errorf("orphaned grant must be deleted, got %d rows", n)
	}

	// A second pass is a no-op.
	if deleted, err := h.ReconcileGroupZones(context.Background()); err != nil || deleted != 0 {
		t.Errorf("second reconciliation: deleted=%d err=%v, want 0/nil", deleted, err)
	}
}

// TestReconcileGroupZones_EscapedZoneGrantSurvives pins that a grant stored
// under the canonical lowercase escaped zone ID (0=2f25…) is matched against
// PowerDNS's raw uppercase-hex zone ID (0=2F25…) instead of being revoked as
// an orphan, while a genuinely deleted zone in the same pass is still revoked.
func TestReconcileGroupZones_EscapedZoneGrantSurvives(t *testing.T) {
	t.Parallel()
	h, srv := newTestHandlerWithPDNS(t, pdnsZonesJSONHandler("0=2F25.2.0.192.in-addr.arpa."))
	defer srv.Close()

	gid := seedGroup(t, h, "ops", "")
	seedGroupZoneGrant(t, h, gid, "0=2f25.2.0.192.in-addr.arpa.")
	seedGroupZoneGrant(t, h, gid, "gone.example.com.")

	deleted, err := h.ReconcileGroupZones(context.Background())
	if err != nil {
		t.Fatalf("ReconcileGroupZones: %v", err)
	}
	if deleted != 1 {
		t.Fatalf("expected 1 orphaned zone reconciled, got %d", deleted)
	}
	if n := groupZoneGrantCount(t, h, "0=2f25.2.0.192.in-addr.arpa."); n != 1 {
		t.Errorf("grant on the existing escaped zone must survive, got %d rows", n)
	}
	if n := groupZoneGrantCount(t, h, "gone.example.com."); n != 0 {
		t.Errorf("orphaned grant must be revoked, got %d rows", n)
	}

	audits := grantRevocationAudits(t, h)
	if len(audits) != 1 || audits[0].zoneID != "gone.example.com." {
		t.Errorf("only the genuine orphan must be audited, got %+v", audits)
	}
}

func TestReconcileGroupZones_PDNSUnreachableKeepsGrants(t *testing.T) {
	t.Parallel()
	// nil handler = 500 on every request: an unreachable PowerDNS must never
	// be interpreted as "all zones gone".
	h, srv := newTestHandlerWithPDNS(t, nil)
	defer srv.Close()

	gid := seedGroup(t, h, "ops", "")
	seedGroupZoneGrant(t, h, gid, "example.com.")

	if _, err := h.ReconcileGroupZones(context.Background()); err == nil {
		t.Fatal("expected an error when the zone list cannot be fetched")
	}
	if n := groupZoneGrantCount(t, h, "example.com."); n != 1 {
		t.Errorf("grants must be untouched when PowerDNS is unreachable, got %d rows", n)
	}
}

// TestReconcileGroupZones_EmptyZoneListKeepsGrants is the broken-backend
// guard: a PowerDNS answering 200 with an empty zone list while grants exist
// used to revoke every grant irreversibly. The pass must be skipped.
func TestReconcileGroupZones_EmptyZoneListKeepsGrants(t *testing.T) {
	t.Parallel()
	h, srv := newTestHandlerWithPDNS(t, pdnsZonesJSONHandler()) // 200 []
	defer srv.Close()

	gid := seedGroup(t, h, "ops", "")
	seedGroupZoneGrant(t, h, gid, "example.com.")
	seedGroupZoneGrant(t, h, gid, "other.example.")

	deleted, err := h.ReconcileGroupZones(context.Background())
	if err != nil {
		t.Fatalf("ReconcileGroupZones: %v", err)
	}
	if deleted != 0 {
		t.Fatalf("an empty zone list must not delete grants, got %d", deleted)
	}
	if n := groupZoneGrantCount(t, h, "example.com."); n != 1 {
		t.Errorf("grants must survive an empty zone list, got %d rows", n)
	}
}

// TestReconcileGroupZones_MassOrphanRatioAborts is the circuit-breaker
// regression: a pass that would drop more than half of a sizeable grant set
// (a truncated zone list behind an outage) is aborted instead of mass-
// revoking. Small sets are always processed.
func TestReconcileGroupZones_MassOrphanRatioAborts(t *testing.T) {
	t.Parallel()
	h, srv := newTestHandlerWithPDNS(t, pdnsZonesJSONHandler("keep.example."))
	defer srv.Close()

	gid := seedGroup(t, h, "ops", "")
	seedGroupZoneGrant(t, h, gid, "keep.example.")
	for i := 0; i < reconcileOrphanSmallSetBound+1; i++ {
		seedGroupZoneGrant(t, h, gid, fmt.Sprintf("gone%d.example.", i))
	}

	deleted, err := h.ReconcileGroupZones(context.Background())
	if err != nil {
		t.Fatalf("ReconcileGroupZones: %v", err)
	}
	if deleted != 0 {
		t.Fatalf("a pass dropping %d of %d grants must be aborted, got %d deletions",
			reconcileOrphanSmallSetBound+1, reconcileOrphanSmallSetBound+2, deleted)
	}
	if n := groupZoneGrantCount(t, h, "gone0.example."); n != 1 {
		t.Errorf("circuit-breaker pass must keep every grant, got %d rows for gone0", n)
	}
	if n := groupZoneGrantCount(t, h, "keep.example."); n != 1 {
		t.Errorf("existing grant must survive, got %d rows", n)
	}
	if n := len(grantRevocationAudits(t, h)); n != 0 {
		t.Errorf("an aborted pass must not journal any revocation, got %d audit rows", n)
	}
}

// TestReconcileGroupZones_RevocationsAudited pins the audit trail for grant
// revocations: every revoked (group, zone) grant must produce exactly one
// revoke_group_zone_grant activity row naming the zone and the group, with a
// NULL user_id (system actor — the reconciliation runs without an
// authenticated user). Grants on zones that still exist must stay unaudited.
// The final summary count is asserted through the returned deleted count
// (the same value the summary log line carries; the test logger has no
// capture hook).
func TestReconcileGroupZones_RevocationsAudited(t *testing.T) {
	t.Parallel()
	h, srv := newTestHandlerWithPDNS(t, pdnsZonesJSONHandler("live.example."))
	defer srv.Close()

	gidOps := seedGroup(t, h, "ops", "")
	gidDev := seedGroup(t, h, "dev", "")
	seedGroupZoneGrant(t, h, gidOps, "live.example.")
	// The same orphaned zone granted to two groups: revocation is per
	// (zone, group) pair, so one audit row per revoked grant is expected,
	// not one per reconciled zone.
	seedGroupZoneGrant(t, h, gidOps, "gone.example.")
	seedGroupZoneGrant(t, h, gidDev, "gone.example.")

	deleted, err := h.ReconcileGroupZones(context.Background())
	if err != nil {
		t.Fatalf("ReconcileGroupZones: %v", err)
	}
	if deleted != 1 {
		t.Fatalf("expected 1 orphaned zone revoked, got %d", deleted)
	}
	if n := groupZoneGrantCount(t, h, "gone.example."); n != 0 {
		t.Errorf("orphaned grants must be deleted, got %d rows", n)
	}
	if n := groupZoneGrantCount(t, h, "live.example."); n != 1 {
		t.Errorf("grant for an existing zone must survive, got %d rows", n)
	}

	audits := grantRevocationAudits(t, h)
	if len(audits) != 2 {
		t.Fatalf("expected 2 revoke_group_zone_grant audit rows, got %d", len(audits))
	}
	wantGroups := map[int64]bool{gidOps: false, gidDev: false}
	for _, a := range audits {
		if a.zoneID != "gone.example." {
			t.Errorf("audit row zone_id = %q, want %q", a.zoneID, "gone.example.")
		}
		if a.userID.Valid {
			t.Errorf("system-actor audit row must have user_id NULL, got %d", a.userID.Int64)
		}
		if !strings.Contains(a.details, "gone.example.") {
			t.Errorf("audit details must name the revoked zone, got %q", a.details)
		}
		matched := false
		for gid := range wantGroups {
			// The trailing " (" avoids matching a group id that is a
			// prefix of another (e.g. "group id 1" inside "group id 12").
			if strings.Contains(a.details, fmt.Sprintf("group id %d (", gid)) {
				matched = true
				wantGroups[gid] = true
			}
		}
		if !matched {
			t.Errorf("audit details must name the revoked group id, got %q", a.details)
		}
	}
	for gid, seen := range wantGroups {
		if !seen {
			t.Errorf("no audit row named group id %d", gid)
		}
	}
}

// TestReconcileGroupZones_SmallSetWarnsAndAudits pins that a pass within the
// small-set bound — always processed by the circuit breaker — still
// journals every revoked grant. The pre-deletion warning is a logger.Warn
// line and the test logger has no capture hook, so only the audit side is
// asserted here.
func TestReconcileGroupZones_SmallSetWarnsAndAudits(t *testing.T) {
	t.Parallel()
	h, srv := newTestHandlerWithPDNS(t, pdnsZonesJSONHandler("live.example."))
	defer srv.Close()

	gid := seedGroup(t, h, "ops", "")
	seedGroupZoneGrant(t, h, gid, "live.example.")
	seedGroupZoneGrant(t, h, gid, "gone-one.example.")
	seedGroupZoneGrant(t, h, gid, "gone-two.example.")

	deleted, err := h.ReconcileGroupZones(context.Background())
	if err != nil {
		t.Fatalf("ReconcileGroupZones: %v", err)
	}
	if deleted != 2 {
		t.Fatalf("expected 2 orphaned zones revoked, got %d", deleted)
	}

	audits := grantRevocationAudits(t, h)
	if len(audits) != 2 {
		t.Fatalf("expected 2 revoke_group_zone_grant audit rows, got %d", len(audits))
	}
	zones := map[string]bool{}
	for _, a := range audits {
		if a.userID.Valid {
			t.Errorf("system-actor audit row must have user_id NULL, got %d", a.userID.Int64)
		}
		zones[a.zoneID] = true
	}
	if !zones["gone-one.example."] || !zones["gone-two.example."] {
		t.Errorf("audit rows must cover both revoked zones, got %v", zones)
	}
	if zones["live.example."] {
		t.Error("the surviving grant must not be audited")
	}
}

func TestReconcileGroupZones_NoGrantsIsNoop(t *testing.T) {
	t.Parallel()
	h, srv := newTestHandlerWithPDNS(t, pdnsZonesJSONHandler("example.com."))
	defer srv.Close()

	deleted, err := h.ReconcileGroupZones(context.Background())
	if err != nil {
		t.Fatalf("ReconcileGroupZones: %v", err)
	}
	if deleted != 0 {
		t.Errorf("expected 0 deletions with no grants, got %d", deleted)
	}
}

// TestEditGroupPage_NoSideEffects pins the read-only contract of the group
// edit page: rendering it must not mutate the grant table — orphaned grants
// are reconciled exclusively by the hourly background job (see the
// startPeriodicJob registration in cmd/server.go), never by a page view. It
// also pins that the page never performs the cache-bypassed zone-list fetch
// the reconciliation needs: that round-trip belongs to the job too.
func TestEditGroupPage_NoSideEffects(t *testing.T) {
	t.Parallel()
	h, srv := newTestHandlerWithPDNS(t, pdnsZonesJSONHandler("example.com."))
	defer srv.Close()

	// Count the authoritative (cache-bypassed) zone-list fetches the page
	// triggers: a read-only page view must make none — that fetch is the
	// reconciliation's cost, and it belongs to the hourly job only.
	fresh := &freshListCounter{ZoneService: h.PDNS}
	h.PDNS = fresh

	gid := seedGroup(t, h, "ops", "")
	seedGroupZoneGrant(t, h, gid, "example.com.")
	seedGroupZoneGrant(t, h, gid, "stale.example.") // orphaned: gone from PowerDNS

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/groups/"+strconv.FormatInt(gid, 10)+"/edit", nil)
	r.SetPathValue("group_id", strconv.FormatInt(gid, 10))
	r = withUserContext(r, user)
	h.EditGroupPage(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Code)
	}
	if n := fresh.calls.Load(); n != 0 {
		t.Errorf("a page view must not trigger the cache-bypassed zone-list fetch (hourly-job cost), got %d calls", n)
	}
	if n := groupZoneGrantCount(t, h, "stale.example."); n != 1 {
		t.Errorf("the edit page is read-only: the orphaned grant must survive untouched, got %d rows", n)
	}
	if n := groupZoneGrantCount(t, h, "example.com."); n != 1 {
		t.Errorf("grant for an existing zone must survive, got %d rows", n)
	}
	if n := len(grantRevocationAudits(t, h)); n != 0 {
		t.Errorf("a page view must not journal any revocation, got %d audit rows", n)
	}
}

// freshListCounter wraps the PDNS zone service to count authoritative
// (cache-bypassed) zone-list fetches, so tests can assert that no HTTP
// request path pays the reconciliation's round-trip cost.
type freshListCounter struct {
	pdns.ZoneService
	calls atomic.Int32
}

func (c *freshListCounter) ListZonesWithInfoFresh(ctx context.Context) ([]models.ZoneWithInfo, error) {
	c.calls.Add(1)
	return c.ZoneService.ListZonesWithInfoFresh(ctx)
}

// TestEditGroupPage_RendersStoredGrants pins that the assigned-zones table
// reflects the stored grants as-is: an orphaned grant (its zone is gone from
// PowerDNS) still renders on the page. The page is read-only — the staleness
// is corrected only by the hourly background reconciliation job, never by
// viewing the page.
func TestEditGroupPage_RendersStoredGrants(t *testing.T) {
	t.Parallel()
	h, srv := newTestHandlerWithPDNS(t, pdnsZonesJSONHandler("example.com."))
	defer srv.Close()

	gid := seedGroup(t, h, "ops", "")
	seedGroupZoneGrant(t, h, gid, "example.com.")
	seedGroupZoneGrant(t, h, gid, "stale.example.") // orphaned: gone from PowerDNS

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/groups/"+strconv.FormatInt(gid, 10)+"/edit", nil)
	r.SetPathValue("group_id", strconv.FormatInt(gid, 10))
	r = withUserContext(r, user)
	h.EditGroupPage(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Code)
	}
	// The stub group_edit.html renders "Zones: {{range .GroupZones}}{{.}} {{end}}",
	// so the stale stored grant must appear verbatim in the body.
	if body := w.Body.String(); !strings.Contains(body, "stale.example.") {
		t.Errorf("assigned-zones table must render the stored (stale) grant as-is, got: %s", body)
	}
}

func TestEditGroupPage_PDNSUnreachableKeepsGrants(t *testing.T) {
	t.Parallel()
	h, srv := newTestHandlerWithPDNS(t, nil) // 500 on every request
	defer srv.Close()

	gid := seedGroup(t, h, "ops", "")
	seedGroupZoneGrant(t, h, gid, "example.com.")

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/groups/"+strconv.FormatInt(gid, 10)+"/edit", nil)
	r.SetPathValue("group_id", strconv.FormatInt(gid, 10))
	r = withUserContext(r, user)
	h.EditGroupPage(w, r)

	// The page must still render (200): an unreachable PowerDNS empties the
	// zone dropdown but never blanks the page.
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 with a degraded (empty) dropdown, got %d", w.Code)
	}
	if n := groupZoneGrantCount(t, h, "example.com."); n != 1 {
		t.Errorf("grants must be untouched when PowerDNS is unreachable, got %d rows", n)
	}
	// Stored grants still render from the database while PowerDNS is down.
	if !strings.Contains(w.Body.String(), "Zones: example.com.") {
		t.Errorf("the stored grant must still render while PowerDNS is down, got: %s", w.Body.String())
	}
	// The dropdown source is unreachable, so the zone picker is empty.
	if strings.Contains(w.Body.String(), "AllZones: example.com.") {
		t.Errorf("the zone dropdown must be empty while PowerDNS is down, got: %s", w.Body.String())
	}
}

// TestReconcileGroupZones_LateGrantRevokedNextPass pins the second
// interleaving the zone-wide DELETE had: a grant inserted after a pass's
// enumeration must NOT be deleted unaudited by that pass — it survives and
// is revoked (with its own audit row) by the next pass. It also pins that no
// pass audits a revocation twice.
func TestReconcileGroupZones_LateGrantRevokedNextPass(t *testing.T) {
	t.Parallel()
	h, srv := newTestHandlerWithPDNS(t, pdnsZonesJSONHandler("other.example."))
	defer srv.Close()

	gid := seedGroup(t, h, "ops", "")
	seedGroupZoneGrant(t, h, gid, "gone.example.")

	// Pass 1 revokes the grant and journals exactly one row.
	deleted, err := h.ReconcileGroupZones(context.Background())
	if err != nil {
		t.Fatalf("reconcile pass 1: %v", err)
	}
	if deleted != 1 {
		t.Fatalf("pass 1: expected 1 orphaned zone reconciled, got %d", deleted)
	}
	if n := len(grantRevocationAudits(t, h)); n != 1 {
		t.Fatalf("pass 1: expected 1 audit row, got %d", n)
	}

	// A grant lands after pass 1's enumeration (an admin re-added it while
	// the zone was already gone upstream). Pass 1 must not have touched it:
	// its zone-wide predecessor would have silently deleted it unaudited.
	seedGroupZoneGrant(t, h, gid, "gone.example.")
	if n := groupZoneGrantCount(t, h, "gone.example."); n != 1 {
		t.Fatalf("late grant must survive the pass that did not enumerate it, got %d rows", n)
	}

	// Pass 2 revokes the late grant with its own audit row — no duplicate
	// audit for the first revocation.
	deleted, err = h.ReconcileGroupZones(context.Background())
	if err != nil {
		t.Fatalf("reconcile pass 2: %v", err)
	}
	if deleted != 1 {
		t.Fatalf("pass 2: expected 1 orphaned zone reconciled, got %d", deleted)
	}
	audits := grantRevocationAudits(t, h)
	if len(audits) != 2 {
		t.Fatalf("expected 2 audit rows total (one per revocation), got %d", len(audits))
	}
	if n := groupZoneGrantCount(t, h, "gone.example."); n != 0 {
		t.Errorf("late grant must be revoked by pass 2, got %d rows", n)
	}
}

// TestRevokeZoneGrant_Idempotent pins the per-grant delete gate: the first
// call removes the row and reports true; a second call on the same pair
// (another pass won the race between enumeration and delete) reports false
// so the caller neither audits twice nor counts the zone as reconciled.
func TestRevokeZoneGrant_Idempotent(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)
	gid := seedGroup(t, h, "ops", "")
	seedGroupZoneGrant(t, h, gid, "gone.example.")

	revoked, err := h.revokeZoneGrant(context.Background(), "gone.example.", gid)
	if err != nil {
		t.Fatalf("first revokeZoneGrant: %v", err)
	}
	if !revoked {
		t.Fatal("first call on an existing grant must report revoked=true")
	}
	if n := groupZoneGrantCount(t, h, "gone.example."); n != 0 {
		t.Fatalf("grant must be deleted after the first call, got %d rows", n)
	}

	revoked, err = h.revokeZoneGrant(context.Background(), "gone.example.", gid)
	if err != nil {
		t.Fatalf("second revokeZoneGrant: %v", err)
	}
	if revoked {
		t.Error("second call on an already-revoked grant must report revoked=false")
	}
}

// TestReconcileGroupZones_OverlappingPassesNoDoubleAudit stages the two
// mid-pass interleavings at the exact race point (between grant enumeration
// and the per-pair revocations) via the reconcileAfterEnumerationHook seam:
//
//  1. Pass A enumerates the orphaned zone's grants, then PAUSES. A second
//     grant (another group) lands mid-pass, and pass B — sharing the same
//     database — runs to completion: B enumerates BOTH grants, revokes and
//     audits each once.
//  2. Pass A resumes: every pair it enumerated is already gone, so its
//     per-pair deletes yield RowsAffected==0, no audit row and a zero zone
//     count — the loser of the race audits nothing.
//
// The zone-wide DELETE this replaced failed both properties: A would have
// re-audited B's revocations, and the mid-pass grant would have been deleted
// without any audit row.
func TestReconcileGroupZones_OverlappingPassesNoDoubleAudit(t *testing.T) {
	// Not t.Parallel: this test swaps the package-level test seam. The seam
	// pointer is atomic, so parallel tests reading nil stay race-free.
	h, srv := newTestHandlerWithPDNS(t, pdnsZonesJSONHandler("other.example."))
	defer srv.Close()

	gidOps := seedGroup(t, h, "ops", "")
	gidDev := seedGroup(t, h, "dev", "")
	seedGroupZoneGrant(t, h, gidOps, "gone.example.")

	var armed atomic.Bool
	armed.Store(true)
	paused := make(chan struct{})
	release := make(chan struct{})
	passADone := make(chan struct{})
	var passBDeleted atomic.Int64
	var passADeleted atomic.Int64

	hook := func(ctx context.Context, zoneID string) {
		// Fire once, for pass A only: pass B (run from inside this hook)
		// must proceed without pausing again.
		if !armed.CompareAndSwap(true, false) {
			return
		}
		close(paused)
		<-release

		// Pass B shares pass A's database and PDNS mock — exactly what two
		// overlapping hourly-job passes on instances sharing one database
		// look like.
		passB := &Handler{DB: h.DB, PDNS: h.PDNS}
		n, err := passB.ReconcileGroupZones(ctx)
		if err != nil {
			t.Errorf("pass B: %v", err)
		}
		passBDeleted.Store(int64(n))
	}
	reconcileAfterEnumerationHook.Store(&hook)
	defer reconcileAfterEnumerationHook.Store(nil)

	go func() {
		n, _ := h.ReconcileGroupZones(context.Background()) // #nosec G104 -- pass A; asserted below
		passADeleted.Store(int64(n))
		close(passADone)
	}()

	// Wait for pass A to reach the seam. No sleeps: the channel fires when
	// pass A has enumerated the grant and is about to revoke it.
	select {
	case <-paused:
	case <-time.After(10 * time.Second):
		t.Fatal("pass A never reached the post-enumeration seam")
	}

	// A grant for a second group lands while pass A is parked at the seam.
	seedGroupZoneGrant(t, h, gidDev, "gone.example.")

	// Release pass A: its hook runs pass B to completion first (B
	// enumerates BOTH grants and revokes each with one audit row), then
	// pass A resumes — every pair it enumerated is already gone.
	close(release)

	waitFor(t, func() bool {
		select {
		case <-passADone:
			return groupZoneGrantCount(t, h, "gone.example.") == 0
		default:
			return false
		}
	}, "both overlapping passes to finish")

	if n := passADeleted.Load(); n != 0 {
		t.Errorf("pass A (race loser) must reconcile zero zones, got %d", n)
	}
	if n := passBDeleted.Load(); n != 1 {
		t.Errorf("pass B (race winner) must count the zone reconciled once, got %d", n)
	}

	audits := grantRevocationAudits(t, h)
	if len(audits) != 2 {
		t.Fatalf("expected exactly 2 audit rows (one per revoked grant, all from pass B), got %d", len(audits))
	}
	for _, gid := range []int64{gidOps, gidDev} {
		if !strings.Contains(audits[0].details, fmt.Sprintf("group id %d", gid)) &&
			!strings.Contains(audits[1].details, fmt.Sprintf("group id %d", gid)) {
			t.Errorf("audit rows must name revoked group id %d, got %+v", gid, audits)
		}
	}
	if n := groupZoneGrantCount(t, h, "gone.example."); n != 0 {
		t.Errorf("both grants must be revoked by pass B, got %d rows", n)
	}
}

// waitFor polls cond until it holds or the deadline passes — a deterministic
// bounded wait for goroutine completion without sleeps.
func waitFor(t *testing.T, cond func() bool, what string) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}
