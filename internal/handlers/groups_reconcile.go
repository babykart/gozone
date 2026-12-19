package handlers

import (
	"context"
	"fmt"
	"sync/atomic"

	"github.com/babykart/gozone/internal/dnsops"
	"github.com/babykart/gozone/internal/logger"
	"github.com/babykart/gozone/internal/models"
)

// reconcileAfterEnumerationHook is a test seam invoked after a pass
// enumerates an orphaned zone's grants and before its first per-pair
// revocation — the exact race point between enumeration and deletion. It
// lets tests stage concurrent interference (an overlapping pass, a mid-pass
// grant insert) deterministically: production leaves it nil and the call is
// a no-op. The atomic pointer keeps nil reads race-free under -race while a
// parallel test swaps the hook in and out.
var reconcileAfterEnumerationHook atomic.Pointer[func(ctx context.Context, zoneID string)]

// ReconcileGroupZones removes zone-group grants whose zone no longer exists
// in PowerDNS, and returns the number of ZONES reconciled — a zone counts
// once when at least one of its grants was actually revoked, regardless of
// how many group grants the revocation removed (each revoked grant gets its
// own audit row).
//
// PowerDNS is the source of truth for zones, but zone_group_zones has no
// foreign-key relationship with it: a zone deleted or renamed directly in
// PowerDNS leaves its grant rows behind forever — they clutter the group edit
// page and inflate getUserAllowedZoneIDs. This reconciliation is the garbage
// collection for those rows. It runs only from the hourly background job
// registered at server bootstrap (see the startPeriodicJob call in
// cmd/server.go); the group edit page is read-only and never triggers it.
//
// Fail-safe by construction: when the zone list cannot be fetched the
// reconciliation is skipped entirely — an unreachable PowerDNS must never be
// interpreted as "all zones gone", which would revoke every grant. The same
// applies to a PowerDNS that answers 200 with an empty list while grants
// exist (a broken backend must not mass-revoke either), and the pass reads
// the zone list cache-bypassed so a stale list on one instance cannot drop
// a grant another instance created seconds ago.
func (h *Handler) ReconcileGroupZones(ctx context.Context) (int, error) {
	zones, err := h.PDNS.ListZonesWithInfoFresh(ctx)
	if err != nil {
		return 0, fmt.Errorf("fetch zone list: %w", err)
	}
	return h.reconcileGroupZones(ctx, zones)
}

// reconcileOrphanSmallSetBound is the small-set exemption of the mass-
// revocation circuit breaker below: passes that would drop at most this many
// grants always run, so legitimate cleanups (a renamed zone, a handful of
// deletions) are never blocked.
const reconcileOrphanSmallSetBound = 10

// reconcileGroupZones is the core of ReconcileGroupZones over an
// already-fetched zone list, so callers that hold one avoid a second
// PowerDNS round-trip. The list must be authoritative (cache-bypassed) —
// see ReconcileGroupZones.
//
// Every revoked grant is journaled to activity_logs (one
// revoke_group_zone_grant row per (group, zone), system actor) after its
// delete lands; the revocation itself is logged at Warn before it starts
// because it is irreversible.
func (h *Handler) reconcileGroupZones(ctx context.Context, zones []models.ZoneWithInfo) (int, error) {
	existing := make(map[string]struct{}, len(zones))
	for _, z := range zones {
		existing[dnsops.NormalizeZoneName(z.Zone.ID)] = struct{}{}
	}

	granted, err := h.distinctGroupZoneIDs(ctx)
	if err != nil {
		return 0, err
	}
	if len(granted) == 0 {
		return 0, nil
	}

	// Empty-list guard: a PowerDNS answering 200 with zero zones while
	// grants exist is far more likely a broken backend than a real mass
	// deletion — and honouring it would irreversibly revoke every grant.
	if len(zones) == 0 {
		logger.Warn("group zone reconciliation skipped: PowerDNS returned no zones while grants exist",
			"grants", len(granted))
		return 0, nil
	}

	var orphans []string
	for _, zoneID := range granted {
		if _, ok := existing[zoneID]; !ok {
			orphans = append(orphans, zoneID)
		}
	}

	// Mass-revocation circuit breaker: a pass that would drop more than
	// half of a sizeable grant set is treated as an upstream anomaly (a
	// truncated zone list behind an outage or a misbehaving proxy) and is
	// aborted for a human to inspect. Small sets are always processed.
	if len(orphans) > reconcileOrphanSmallSetBound && 2*len(orphans) > len(granted) {
		logger.Error("group zone reconciliation aborted: orphaned grants exceed half of the grant set (likely upstream anomaly)",
			"orphans", len(orphans), "grants", len(granted))
		return 0, nil
	}

	if len(orphans) > 0 {
		// The revocation below is irreversible: name exactly what is about
		// to happen before the first row is deleted. The set is bounded by
		// the circuit breaker above (a small set, or less than half of a
		// sizeable grant set).
		logger.Warn("revoking orphaned group-zone grants (irreversible)",
			"count", len(orphans), "grants_total", len(granted), "zone_ids", orphans)
	}

	deleted := 0
	for _, zoneID := range orphans {
		// Orphaned grant: the zone is gone from PowerDNS, so the grant can
		// never authorize anything — remove it for every group. The grant
		// rows are enumerated first and deleted ONE PER (zone, group) pair:
		// a zone-wide DELETE would race a concurrent reconciliation pass
		// (the second pass would re-audit rows the first already revoked)
		// and would silently revoke grants inserted after the enumeration
		// without an audit row. Per-grant deletes keep the audit trail
		// exactly equal to what was actually removed — a grant that lands
		// mid-pass survives and is reconciled on the next pass.
		groupIDs, err := h.groupIDsWithZoneGrant(ctx, zoneID)
		if err != nil {
			// Without the group ids the revocation cannot be audited, so
			// skip it: the grants survive and the next pass retries.
			logger.Error("failed to list group zone grants before revocation",
				"zone_id", zoneID, "error", err)
			continue
		}
		if hook := reconcileAfterEnumerationHook.Load(); hook != nil {
			(*hook)(ctx, zoneID)
		}
		zoneDeleted := false
		for _, gid := range groupIDs {
			revoked, err := h.revokeZoneGrant(ctx, zoneID, gid)
			if err != nil {
				// Best-effort per grant: a failed delete is logged and
				// skipped, the next reconciliation pass retries it.
				logger.Error("failed to delete orphaned group zone grant",
					"zone_id", zoneID, "group_id", gid, "error", err)
				continue
			}
			if !revoked {
				// Another pass (or an admin action) removed this grant
				// between the enumeration and the delete: nothing was
				// revoked, so nothing is audited and the zone does not
				// count as reconciled by this grant.
				continue
			}
			zoneDeleted = true
			// One audit row per revoked grant. The reconciliation has no
			// authenticated user (it runs from the hourly background job
			// registered in cmd/server.go), so the actor is the system:
			// UserID 0 is written as NULL, matching the CLI's operator
			// entries. Audit failures stay best-effort like the delete
			// itself — they must never abort the pass.
			if err := logActivity(ctx, h.DB, activityEntry{
				ZoneID:  zoneID,
				Action:  "revoke_group_zone_grant",
				Details: fmt.Sprintf("Revoked group-zone grant: zone %s removed from group id %d (zone no longer exists in PowerDNS)", zoneID, gid),
			}); err != nil {
				logger.Error("failed to audit group zone grant revocation",
					"zone_id", zoneID, "group_id", gid, "error", err)
			}
		}
		if zoneDeleted {
			deleted++
		}
	}
	if deleted > 0 {
		logger.Info("reconciled group zone grants against PowerDNS", "deleted", deleted)
	}
	return deleted, nil
}

// groupIDsWithZoneGrant returns the ids of every group holding a grant on
// zoneID, so the reconciliation can journal each revoked grant individually.
func (h *Handler) groupIDsWithZoneGrant(ctx context.Context, zoneID string) ([]int64, error) {
	rows, err := h.DB.QueryContext(ctx,
		"SELECT group_id FROM zone_group_zones WHERE zone_id = ?", zoneID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

// revokeZoneGrant deletes one (zone, group) grant pair and reports whether a
// row was actually removed. The scoped DELETE (zone_id AND group_id) keeps
// the revocation and its audit row in a 1:1 relationship: a concurrent pass
// that already removed the pair yields RowsAffected==0 and false, so nothing
// is audited twice — and a grant inserted after the enumeration is not
// touched by this pass at all (it is reconciled on the next pass).
func (h *Handler) revokeZoneGrant(ctx context.Context, zoneID string, groupID int64) (bool, error) {
	res, err := h.DB.ExecContext(ctx,
		"DELETE FROM zone_group_zones WHERE zone_id = ? AND group_id = ?",
		zoneID, groupID,
	)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n == 1, nil
}

// distinctGroupZoneIDs returns every zone_id referenced by any group grant.
// The table only grows through admin actions, so this set is small compared
// to the zone list; diffing in-process keeps the reconciliation portable
// (no giant NOT IN (...) statement) and lets the deletes be bounded and
// logged individually.
func (h *Handler) distinctGroupZoneIDs(ctx context.Context) ([]string, error) {
	rows, err := h.DB.QueryContext(ctx, "SELECT DISTINCT zone_id FROM zone_group_zones")
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}
