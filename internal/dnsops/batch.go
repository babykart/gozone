package dnsops

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/babykart/gozone/internal/logger"
	"github.com/babykart/gozone/internal/models"
)

// This file owns the batch record-write invariants shared by the web bulk
// flows (batch-create, template apply, zone import, bulk delete): the
// merge/finalise/removal helpers the web handlers historically implemented
// locally, and the service methods that wrap them with the same gates every
// other write path holds — zone authorization, the LUA write gate, the
// per-zone lock, stage-tagged PowerDNS errors and the audit trail.

// BatchAudit carries the audit-trail shape of a batch record write. Action is
// the activity_logs action ("create_record", "import_zone", …); Details builds
// the summary line from the pre-write zone state and the patch that was sent
// to PowerDNS (the caller reproduces its transport-specific wording,
// including the before/after-image truncation notes).
type BatchAudit struct {
	Action  string
	Details func(existing, patch []models.RRSet) string
}

// PendingComment is one submitted row's comment textarea text plus its
// explicit "clear" flag. Rows that merge into the same RRSet contribute their
// comments together, and the per-row clear signal must survive the merge.
type PendingComment struct {
	Text  string
	Clear bool
}

// RecordIdentity uniquely identifies a single record within an RRSet on the
// PowerDNS read path: content is the post-SplitPriority value and priority is
// the detached priority (0 for non-priority types). Two MX records pointing at
// the same target differ only by priority, so both fields are required.
type RecordIdentity struct {
	Content  string
	Priority int
}

// RecordSelection identifies one record to remove in a bulk delete: the RRSet
// coordinates plus the record's read-path identity. The caller canonicalises
// Name and Type before submitting (the service keys the removal map with
// RRSetKey, exactly like the web bulk-delete parse loop did).
type RecordSelection struct {
	Name     string
	Type     string
	Content  string
	Priority int
}

// CreateRecordsBatch appends a batch of submitted records to a zone (the web
// batch-create and template-apply write): it merges the new one-record RRSets
// into the existing zone state by name+type (MergeRRSets), runs the single
// final normalise/dedup/comment pass (FinalizeRRSets) and PATCHes the result.
// Merge/finalise failures are returned unwrapped (they are validation errors,
// not PowerDNS stage failures); the PowerDNS legs are tagged StageFetch /
// StagePatch. The audit row (action/details from audit) snapshots the touched
// RRSets before and after the write and is best-effort: a logging failure is
// logged, never returned. The whole fetch→merge→PATCH→audit sequence holds
// the per-zone lock, serializing against concurrent writers through any
// transport.
func (s *Service) CreateRecordsBatch(ctx context.Context, user *models.User, zoneID string, newRRSets []models.RRSet, pending map[string][]PendingComment, audit BatchAudit) error {
	if err := s.authorizeZone(ctx, user, zoneID); err != nil {
		return err
	}
	// LUA records carry executable Lua evaluated by PowerDNS: only DNS
	// administrators may write them. The gate runs before the lock and before
	// any PowerDNS traffic, like on every other write path.
	for _, rrset := range newRRSets {
		if err := RequireLuaRecordWriter(user, rrset.Type); err != nil {
			return err
		}
	}

	// Serialize the fetch→merge→PATCH sequence against concurrent writers on
	// the same zone, including writers served by another GoZone instance.
	release, err := s.locks.Lock(ctx, zoneID)
	if err != nil {
		return &StageError{Stage: StageLock, Err: err}
	}
	defer release()

	existing, err := s.PDNS.ListRecords(ctx, zoneID)
	if err != nil {
		return &StageError{Stage: StageFetch, Err: err}
	}

	mergedMap, err := MergeRRSets(newRRSets, existing, false)
	if err != nil {
		return err
	}
	patch, err := FinalizeRRSets(mergedMap, pending, false)
	if err != nil {
		return err
	}

	if err := s.PDNS.CreateRecords(ctx, zoneID, patch); err != nil {
		return &StageError{Stage: StagePatch, Err: err}
	}

	oldValue, _, _ := RRSetsBeforeImage(existing, newRRSets)
	newValue, _ := RRSetsAfterImage(patch)
	if err := LogActivity(ctx, s.DB, ActivityEntry{
		UserID:   userIDOf(user),
		ZoneID:   zoneID,
		Action:   audit.Action,
		Details:  audit.Details(existing, patch),
		OldValue: oldValue,
		NewValue: newValue,
	}); err != nil {
		logger.Error("failed to log "+audit.Action+" activity", "zone_id", zoneID, "error", err)
	}
	return nil
}

// ImportRecordsBatch writes a parsed zone-file import (the web import write).
// In replace mode the parsed wire-form RRSets are PATCHed after collapsing
// duplicate records within each RRSet (they describe the complete desired
// state of every RRSet they touch); in merge mode they are merged into the
// fetched zone state (ImportMergePatch). The gate/lock/stage/audit shape
// matches CreateRecordsBatch; the before-image keys come from the imported
// RRSets themselves.
func (s *Service) ImportRecordsBatch(ctx context.Context, user *models.User, zoneID string, rrsets []models.RRSet, mode string, audit BatchAudit) error {
	if err := s.authorizeZone(ctx, user, zoneID); err != nil {
		return err
	}
	for _, rs := range rrsets {
		if err := RequireLuaRecordWriter(user, rs.Type); err != nil {
			return err
		}
	}

	// Parsing runs outside the lock (in the caller); the fetch→merge→PATCH
	// sequence itself is serialized against concurrent writers on the same
	// zone (web create/update, batch, REST, MCP, imports on other instances).
	release, err := s.locks.Lock(ctx, zoneID)
	if err != nil {
		return &StageError{Stage: StageLock, Err: err}
	}
	defer release()

	// Both modes need the pre-import zone state: merge mode merges into it,
	// and the audit trail snapshots it. A failure here aborts the import
	// before any PATCH and before any audit row.
	existing, err := s.PDNS.ListRecords(ctx, zoneID)
	if err != nil {
		return &StageError{Stage: StageFetch, Err: err}
	}

	var patch []models.RRSet
	if mode == "replace" {
		// REPLACE semantics: the parsed wire-form RRSets describe the
		// complete desired state of every RRSet they touch. Duplicate
		// records within an RRSet are a parsing artifact (repeated BIND
		// lines, repeated CSV rows) and PowerDNS rejects them, so they
		// collapse exactly like in merge mode — first occurrence wins.
		// The slice is copied so the caller's parsed input is never
		// mutated through the shared backing array.
		patch = make([]models.RRSet, len(rrsets))
		copy(patch, rrsets)
		for i := range patch {
			patch[i].Records = DedupRecordsByContent(patch[i].Records)
		}
	} else {
		patch, err = ImportMergePatch(rrsets, existing)
		if err != nil {
			return err
		}
	}

	if err := s.PDNS.CreateRecords(ctx, zoneID, patch); err != nil {
		return &StageError{Stage: StagePatch, Err: err}
	}

	oldValue, _, _ := RRSetsBeforeImage(existing, rrsets)
	newValue, _ := RRSetsAfterImage(patch)
	if err := LogActivity(ctx, s.DB, ActivityEntry{
		UserID:   userIDOf(user),
		ZoneID:   zoneID,
		Action:   audit.Action,
		Details:  audit.Details(existing, patch),
		OldValue: oldValue,
		NewValue: newValue,
	}); err != nil {
		logger.Error("failed to log "+audit.Action+" activity", "zone_id", zoneID, "error", err)
	}
	return nil
}

// DeleteRecordsBatch removes the selected records from a zone in a single
// PATCH (the web bulk-delete write): the removal map is built from the
// selections (keyed by RRSetKey), the zone state is fetched under the
// per-zone lock, and BuildRemovalPatch computes the DELETE/REPLACE patch.
// When every selected record of an RRSet is gone the whole RRSet is DELETEd;
// otherwise it is REPLACEd with the survivors. An empty patch (a stale
// selection matching nothing) never reaches PowerDNS. The audit row is fixed:
// action "delete_record", the removed-records snapshot as the before-image
// (a nil snapshot marshals to "null", byte-identical to the historical web
// flow) and the bulk-deleted summary line; it is best-effort like the other
// batch writes. It returns the total number of removed records; the
// removed-records snapshot stays internal, feeding only the audit
// before-image.
func (s *Service) DeleteRecordsBatch(ctx context.Context, user *models.User, zoneID string, selections []RecordSelection) (totalRemoved int, err error) {
	if err := s.authorizeZone(ctx, user, zoneID); err != nil {
		return 0, err
	}

	// removal[RRSetKey] -> set of record identities to drop. The LUA gate
	// runs per selected type after authorization and before any PowerDNS
	// traffic, like on every other write path.
	removal := make(map[string]map[RecordIdentity]struct{})
	for _, sel := range selections {
		if err := RequireLuaRecordWriter(user, sel.Type); err != nil {
			return 0, err
		}
		key := RRSetKey(sel.Name, sel.Type)
		if removal[key] == nil {
			removal[key] = make(map[RecordIdentity]struct{})
		}
		removal[key][RecordIdentity{Content: sel.Content, Priority: sel.Priority}] = struct{}{}
	}

	// Serialize the fetch→patch sequence against concurrent writers on the
	// same zone, including writers served by another GoZone instance.
	release, err := s.locks.Lock(ctx, zoneID)
	if err != nil {
		return 0, &StageError{Stage: StageLock, Err: err}
	}
	defer release()

	allRecords, err := s.PDNS.ListRecords(ctx, zoneID)
	if err != nil {
		return 0, &StageError{Stage: StageFetch, Err: err}
	}

	patch, removedSnapshot, totalRemoved, err := BuildRemovalPatch(allRecords, removal)
	if err != nil {
		return 0, err
	}

	if len(patch) > 0 {
		if err := s.PDNS.PatchRecords(ctx, zoneID, patch); err != nil {
			return 0, &StageError{Stage: StagePatch, Err: err}
		}
	}

	snapshotJSON := ""
	if b, err := json.Marshal(removedSnapshot); err == nil {
		snapshotJSON = string(b)
	}
	if err := LogActivity(ctx, s.DB, ActivityEntry{
		UserID:   userIDOf(user),
		ZoneID:   zoneID,
		Action:   "delete_record",
		Details:  fmt.Sprintf("Bulk deleted %d record(s) across %d RRSet(s)", totalRemoved, len(removedSnapshot)),
		OldValue: snapshotJSON,
	}); err != nil {
		logger.Error("failed to log bulk delete_record activity", "zone_id", zoneID, "error", err)
	}
	return totalRemoved, nil
}

// MergeRRSets groups the new one-record RRSets by name+type and merges
// them into the existing RRSets fetched from PowerDNS, so a batch that adds
// several records to the same RRSet (or to an existing one) produces a single
// merged RRSet per name+type.
//
// TTL semantics: PowerDNS applies one TTL per RRSet, so rows of the same
// group that both carry an EXPLICIT TTL must agree — a conflict is returned
// as an error instead of the first row's value silently winning. When any row
// of the group carries an explicit TTL it applies to the merged RRSet; when
// none does, the existing RRSet's TTL is kept — inheriting the submission
// default here would silently rewrite the siblings' TTL. The explicitTTL flag
// marks callers whose rows ALWAYS carry a deliberate, validated TTL (zone
// imports resolve absent TTLs to an effective value upstream): there, a
// parsed 0 is a real no-cache TTL, not the batch-form "unset" sentinel.
// Returns the merged RRSets keyed by "name|type".
func MergeRRSets(newRRSets []models.RRSet, existing []models.RRSet, explicitTTL bool) (map[string]*models.RRSet, error) {
	existingMap := make(map[string]*models.RRSet)
	for i := range existing {
		existingMap[RRSetKey(existing[i].Name, existing[i].Type)] = &existing[i]
	}

	merged := make(map[string]*models.RRSet)
	// explicit[key] is the TTL the operator typed on the rows of that group
	// (0 = no explicit TTL yet). It is tracked separately from the RRSet TTL
	// because a merged-in existing RRSet carries its own TTL that the rows
	// never voted on.
	explicit := make(map[string]int)
	for _, newRR := range newRRSets {
		key := RRSetKey(newRR.Name, newRR.Type)
		if _, seen := explicit[key]; seen {
			// Subsequent row of an already-started group.
			if explicitTTL || newRR.TTL > 0 {
				if e := explicit[key]; !explicitTTL && e > 0 && newRR.TTL != e {
					return nil, fmt.Errorf("conflicting TTLs (%d and %d) for %s record %s: records in one RRSet share a single TTL — use the same value on every row", e, newRR.TTL, newRR.Type, newRR.Name)
				}
				explicit[key] = newRR.TTL
				if m := merged[key]; m != nil {
					m.TTL = newRR.TTL
				}
			}
			if m := merged[key]; m != nil {
				m.Records = append(m.Records, newRR.Records...)
			}
			continue
		}
		explicit[key] = newRR.TTL
		if ex, ok := existingMap[key]; ok {
			clone := *ex
			// Defensive bulk append: the imported records were validated as
			// non-empty content, so the per-record merge loop could never
			// match a record to replace — it degenerated to an O(k²) copy.
			records := make([]models.RecordInfo, 0, len(clone.Records)+len(newRR.Records))
			records = append(records, clone.Records...)
			records = append(records, newRR.Records...)
			clone.Records = records
			if explicitTTL || newRR.TTL > 0 {
				clone.TTL = newRR.TTL
			}
			merged[key] = &clone
		} else {
			merged[key] = &newRR
		}
	}
	return merged, nil
}

// SplitEmbeddedPriorities returns a copy of rrsets with any MX/SRV priority
// embedded in the wire content moved back into the record's Priority field
// (PowerDNS read form). Callers whose RRSets arrive in wire form (zone
// imports, templates) must split before MergeRRSets/FinalizeRRSets,
// because the final normalisation pass re-embeds the priority and is not
// idempotent for MX/SRV. The input slices are never mutated.
func SplitEmbeddedPriorities(rrsets []models.RRSet) []models.RRSet {
	out := make([]models.RRSet, 0, len(rrsets))
	for _, rr := range rrsets {
		clone := rr
		clone.Records = append([]models.RecordInfo(nil), rr.Records...)
		for i := range clone.Records {
			if p, c, ok := models.SplitPriority(clone.Type, clone.Records[i].Content); ok {
				clone.Records[i].Priority = p
				clone.Records[i].Content = c
			}
		}
		out = append(out, clone)
	}
	return out
}

// FinalizeRRSets prepares each merged RRSet for the PowerDNS write:
// normalises record content/priority, drops records that produced identical
// wire content (PowerDNS rejects duplicates — e.g. duplicate batch rows, or a
// new row duplicating an existing record; MX/SRV priority is embedded in the
// content so targets with different priorities are kept), and assembles the
// comment patch from the per-row pending comments merged with any comments
// already on the RRSet (PowerDNS PATCH comments REPLACE the list). It mutates
// the RRSets in merged in place and returns them as a slice; the caller also
// reads merged (by key) for the activity-log snapshot, which therefore
// reflects the finalised, post-normalisation record set. Map iteration order
// is non-deterministic, but each RRSet is sent as an independent PATCH so the
// order does not matter.
func FinalizeRRSets(merged map[string]*models.RRSet, pending map[string][]PendingComment, explicitTTL bool) ([]models.RRSet, error) {
	var out []models.RRSet
	for key, rr := range merged {
		// Last-resort TTL resolution: a merged RRSet that neither inherited an
		// existing TTL (new RRSet) nor carried an explicit one still needs a
		// positive value for PowerDNS. Callers with explicitTTL rows resolve
		// their TTLs upstream, so a 0 there is deliberate and must be kept.
		if rr.TTL <= 0 && !explicitTTL {
			rr.TTL = DefaultRecordTTL
		}
		for i := range rr.Records {
			normalized, prio, err := PrepareRecordContent(rr.Type, rr.Records[i].Content, rr.Records[i].Priority)
			if err != nil {
				// A divergent record discards the WHOLE pending patch: a
				// partial batch must never reach PowerDNS.
				return nil, err
			}
			rr.Records[i].Content, rr.Records[i].Priority = normalized, prio
		}
		rr.Records = DedupRecordsByContent(rr.Records)

		var existing []models.Comment
		if rr.Comments != nil {
			existing = rr.Comments.Items
		}
		if userComments := pending[key]; len(userComments) > 0 {
			lines := make([]string, 0, len(userComments))
			clear := false
			for _, uc := range userComments {
				lines = append(lines, uc.Text)
				if uc.Clear {
					clear = true
				}
			}
			rr.Comments = buildCommentsPatch(existing, clear, lines...)
		}
		out = append(out, *rr)
	}
	return out, nil
}

// buildCommentsPatch constructs the patch for an RRSet that previously held
// `existing` comments and now gains the given user-provided lines. PowerDNS
// REPLACES the entire comment list when the `comments` field is present, so
// existing comments are echoed back (with deduplication against the new lines)
// unless clear=true (which emits an empty array and purges everything).
//
//   - clear=true                                  -> Clear patch (purge)
//   - clear=false and no new lines                -> nil (preserve; field omitted)
//   - clear=false and at least one new line       -> Items patch (replace)
func buildCommentsPatch(existing []models.Comment, clear bool, newLines ...string) *models.CommentPatch {
	if clear {
		return &models.CommentPatch{Clear: true}
	}
	cleaned := make([]string, 0, len(newLines))
	for _, line := range newLines {
		if line = strings.TrimSpace(line); line != "" {
			cleaned = append(cleaned, line)
		}
	}
	if len(cleaned) == 0 {
		return nil
	}
	out := make([]models.Comment, 0, len(existing)+len(cleaned))
	out = append(out, existing...)
	for _, line := range cleaned {
		// Deduplicate against both the preserved existing list and earlier
		// new lines so replaying the same batch never grows the list.
		dup := false
		for _, c := range out {
			if c.Content == line {
				dup = true
				break
			}
		}
		if dup {
			continue
		}
		out = append(out, models.Comment{Content: line})
	}
	return &models.CommentPatch{Items: out}
}

// BuildRemovalPatch computes the RRSet PATCH body needed to drop the records
// identified by removal (keyed "name|type" -> set of record identities) from
// allRecords. When every record of an RRSet is selected the whole RRSet is
// removed with changetype DELETE; otherwise the RRSet is REPLACEd with the
// remaining records, re-encoding MX/SRV priority into the content (PowerDNS
// rejects a separate priority element in a PATCH) and re-applying FQDN/quote
// normalisation idempotently.
//
// It also returns a snapshot of the records actually removed (for the activity
// log) and the total count. RRSets referenced by removal whose selected
// records no longer exist (stale rows) are skipped. allRecords is not mutated.
// A priority-embedding conflict on a remaining record surfaces as an error so
// the caller can reject the whole removal instead of PATCHing a corrupt set.
func BuildRemovalPatch(allRecords []models.RRSet, removal map[string]map[RecordIdentity]struct{}) (patch []models.RRSet, removedSnapshot []models.RRSet, totalRemoved int, err error) {
	for i := range allRecords {
		rr := allRecords[i]
		key := RRSetKey(rr.Name, rr.Type)
		drop, ok := removal[key]
		if !ok {
			continue
		}

		var remaining, removed []models.RecordInfo
		for _, rec := range rr.Records {
			if _, hit := drop[RecordIdentity{Content: rec.Content, Priority: rec.Priority}]; hit {
				removed = append(removed, rec)
			} else {
				remaining = append(remaining, rec)
			}
		}
		if len(removed) == 0 {
			// Selection referenced nothing that still exists (stale row); skip.
			continue
		}

		if len(remaining) == 0 {
			patch = append(patch, models.RRSet{Name: rr.Name, Type: rr.Type, ChangeType: "DELETE"})
		} else {
			for j := range remaining {
				normalized, prio, perr := PrepareRecordContent(rr.Type, remaining[j].Content, remaining[j].Priority)
				if perr != nil {
					return nil, nil, 0, perr
				}
				remaining[j].Content, remaining[j].Priority = normalized, prio
			}
			patch = append(patch, models.RRSet{
				Name:       rr.Name,
				Type:       rr.Type,
				TTL:        rr.TTL,
				ChangeType: "REPLACE",
				Records:    remaining,
			})
		}

		removedSnapshot = append(removedSnapshot, models.RRSet{
			Name:    rr.Name,
			Type:    rr.Type,
			TTL:     rr.TTL,
			Records: removed,
		})
		totalRemoved += len(removed)
	}
	return patch, removedSnapshot, totalRemoved, nil
}

// ImportMergePatch merges the parsed (wire-form) import RRSets into the
// existing zone state, exactly like the batch-create and template-apply
// writes: split embedded MX/SRV priorities back to the read form, merge under
// the canonical RRSetKey, then a single final normalisation/dedup pass. On
// top of the plain merge, an imported SOA whose name+type already exists in
// the zone replaces the existing SOA RRSet — the zone file carries the
// authoritative serial, so the old SOA record must never survive. When the
// imported SOA carries no comments, the existing SOA comments are kept (a nil
// comment patch would be omitted from the PATCH, but carrying them keeps the
// audit and the sent state consistent).
func ImportMergePatch(rrsets, existing []models.RRSet) ([]models.RRSet, error) {
	converted := SplitEmbeddedPriorities(rrsets)
	mergedMap, err := MergeRRSets(converted, existing, true)
	if err != nil {
		return nil, err
	}

	for i := range rrsets {
		if !strings.EqualFold(rrsets[i].Type, "SOA") {
			continue
		}
		key := RRSetKey(rrsets[i].Name, rrsets[i].Type)
		clone := rrsets[i]
		if clone.Comments == nil {
			if prev := mergedMap[key]; prev != nil {
				clone.Comments = prev.Comments
			}
		}
		// Assigning unconditionally also covers a brand-new SOA: the merge
		// already put the imported records at that key.
		mergedMap[key] = &clone
	}

	return FinalizeRRSets(mergedMap, nil, true)
}

const (
	// auditSnapshotMaxSets caps how many RRSets one audit before/after image
	// snapshots into an activity_logs value column.
	auditSnapshotMaxSets = 100
	// auditSnapshotMaxBytes caps the serialized size of one audit
	// before/after image so a huge write cannot blow up the activity_logs
	// row.
	auditSnapshotMaxBytes = 48 * 1024
)

// RRSetsBeforeImage builds the bounded audit snapshot of the pre-write zone
// state: the JSON-array serialization (single-encoded) of the existing
// RRSets whose canonical key matches an incoming key. It stops before
// exceeding EITHER auditSnapshotMaxSets entries OR auditSnapshotMaxBytes
// serialized bytes (accounting for the JSON array framing: 2 + sum(len) +
// (n-1)), so the result is always valid JSON. It returns the snapshot (""
// when nothing fits), the number of affected existing RRSets, and how many
// were included.
func RRSetsBeforeImage(existing, incoming []models.RRSet) (oldValue string, affected, shown int) {
	incomingKeys := make(map[string]struct{}, len(incoming))
	for i := range incoming {
		incomingKeys[RRSetKey(incoming[i].Name, incoming[i].Type)] = struct{}{}
	}

	var snaps []json.RawMessage
	total := 2 // "[" + "]"
	capped := false
	for i := range existing {
		key := RRSetKey(existing[i].Name, existing[i].Type)
		if _, ok := incomingKeys[key]; !ok {
			continue
		}
		affected++
		if capped || len(snaps) >= auditSnapshotMaxSets {
			// A cap is reached: stop including snapshots but keep counting
			// the affected RRSets, so the details can report the real total.
			continue
		}
		snap := RRSetSnapshot(&existing[i])
		if snap == "" {
			continue // defensive: never place an invalid/empty element
		}
		size := len(snap)
		if len(snaps) > 0 {
			size++ // "," separator
		}
		if total+size > auditSnapshotMaxBytes {
			capped = true
			continue
		}
		snaps = append(snaps, json.RawMessage(snap))
		total += size
	}
	if len(snaps) == 0 {
		return "", affected, 0
	}
	data, err := json.Marshal(snaps)
	if err != nil {
		return "", affected, 0
	}
	return string(data), affected, len(snaps)
}

// RRSetsAfterImage builds the bounded audit snapshot of the post-merge write
// payload: the JSON-array serialization of the RRSets sent to PowerDNS,
// under the same entry/byte budget and framing math as the before-image (so
// the result is always valid JSON). It returns the snapshot ("" when nothing
// fits) and how many RRSets were included; the caller compares shown against
// len(rrsets) to note the truncation in the activity details.
func RRSetsAfterImage(rrsets []models.RRSet) (newValue string, shown int) {
	var snaps []json.RawMessage
	total := 2 // "[" + "]"
	for i := range rrsets {
		if len(snaps) >= auditSnapshotMaxSets {
			break
		}
		snap := RRSetSnapshot(&rrsets[i])
		if snap == "" {
			continue // defensive: never place an invalid/empty element
		}
		size := len(snap)
		if len(snaps) > 0 {
			size++ // "," separator
		}
		if total+size > auditSnapshotMaxBytes {
			// Stop at the first overflow: the snapshot stays a prefix of the
			// written RRSets, deterministic like the before-image.
			break
		}
		snaps = append(snaps, json.RawMessage(snap))
		total += size
	}
	if len(snaps) == 0 {
		return "", 0
	}
	data, err := json.Marshal(snaps)
	if err != nil {
		return "", 0
	}
	return string(data), len(snaps)
}
