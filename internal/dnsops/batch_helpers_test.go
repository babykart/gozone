package dnsops

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/babykart/gozone/internal/models"
)

// These tests moved together with the batch helpers from the web handlers
// package (records_test.go / import_test.go), where the helpers used to live
// unexported. The assertions are unchanged; only the calls were renamed to
// the exported service-layer names.

func TestBuildCommentsPatch(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name      string
		existing  []models.Comment
		clear     bool
		newLines  []string
		wantNil   bool
		wantClear bool
		wantCount int
	}{
		{
			name:     "no_existing_no_new_no_clear",
			existing: nil,
			clear:    false,
			newLines: nil,
			wantNil:  true,
		},
		{
			name:      "no_existing_with_new_no_clear",
			existing:  nil,
			clear:     false,
			newLines:  []string{"first"},
			wantCount: 1,
		},
		{
			name:     "existing_preserved_when_no_new",
			existing: []models.Comment{{Content: "old"}},
			clear:    false,
			newLines: nil,
			wantNil:  true,
		},
		{
			name:      "existing_appended_with_new",
			existing:  []models.Comment{{Content: "old"}},
			clear:     false,
			newLines:  []string{"new"},
			wantCount: 2,
		},
		{
			name:      "multiple_new_lines",
			existing:  []models.Comment{{Content: "old"}},
			clear:     false,
			newLines:  []string{"new1", "new2"},
			wantCount: 3,
		},
		{
			name:      "blank_new_lines_skipped",
			existing:  []models.Comment{{Content: "old"}},
			clear:     false,
			newLines:  []string{"", "  ", "new"},
			wantCount: 2,
		},
		{
			name:      "clear_with_existing_purges",
			existing:  []models.Comment{{Content: "old"}, {Content: "older"}},
			clear:     true,
			newLines:  nil,
			wantClear: true,
		},
		{
			name:      "clear_with_new_ignores_them",
			existing:  []models.Comment{{Content: "old"}},
			clear:     true,
			newLines:  []string{"ignored"},
			wantClear: true,
		},
		{
			name:      "dedup_new_line_already_existing",
			existing:  []models.Comment{{Content: "old"}},
			clear:     false,
			newLines:  []string{"old"},
			wantCount: 1,
		},
		{
			name:      "dedup_new_line_repeated_in_batch",
			existing:  nil,
			clear:     false,
			newLines:  []string{"dup", "dup"},
			wantCount: 1,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := buildCommentsPatch(tc.existing, tc.clear, tc.newLines...)
			if tc.wantNil {
				if got != nil {
					t.Fatalf("expected nil patch, got %+v", got)
				}
				return
			}
			if got == nil {
				t.Fatalf("expected non-nil patch, got nil")
			}
			if got.Clear != tc.wantClear {
				t.Errorf("Clear = %v, want %v", got.Clear, tc.wantClear)
			}
			if len(got.Items) != tc.wantCount {
				t.Errorf("len(Items) = %d, want %d (items=%+v)", len(got.Items), tc.wantCount, got.Items)
			}
		})
	}
}

// TestMergeRRSets_CaseVariantExisting is the case-preserving-backend
// regression guard for the batch path: PowerDNS returns the existing RRSet
// under its original casing while the submitted rows are lowercased by
// NormalizeRecordName. The existing-map lookup must fold case — an exact
// key match misses the RRSet, produces a bare REPLACE of the new row and
// silently drops the existing sibling (and its TTL).
func TestMergeRRSets_CaseVariantExisting(t *testing.T) {
	t.Parallel()
	existing := []models.RRSet{
		{
			Name: "Mail.Example.COM.", Type: "MX", TTL: 300,
			Records: []models.RecordInfo{{Content: "mail.example.com.", Priority: 10}},
		},
	}
	newRRSets := []models.RRSet{
		{
			Name: "mail.example.com.", Type: "MX", TTL: 0,
			Records: []models.RecordInfo{{Content: "mail.example.com.", Priority: 20}},
		},
	}

	merged, err := MergeRRSets(newRRSets, existing, false)
	if err != nil {
		t.Fatalf("MergeRRSets: %v", err)
	}
	if len(merged) != 1 {
		t.Fatalf("expected a single merged group, got %d: %+v", len(merged), merged)
	}
	for key, rr := range merged {
		if rr.TTL != 300 {
			t.Errorf("group %q: TTL = %d, want 300 inherited from the existing RRSet", key, rr.TTL)
		}
		if len(rr.Records) != 2 {
			t.Fatalf("group %q: expected both the existing sibling and the new record, got %+v", key, rr.Records)
		}
		priorities := map[int]bool{}
		for _, rec := range rr.Records {
			if rec.Content != "mail.example.com." {
				t.Errorf("group %q: unexpected record content %q", key, rec.Content)
			}
			priorities[rec.Priority] = true
		}
		if !priorities[10] || !priorities[20] {
			t.Errorf("group %q: merged RRSet must carry priorities 10 (existing) and 20 (new), got %+v", key, priorities)
		}
	}
}

// --- audit snapshot helper unit tests ----------------------------------------

// sizedSnapshotRRSet builds an A RRSet whose serialized snapshot has length
// snapLen (achieved by padding the record content; plain 'x' bytes marshal
// verbatim inside the JSON string, so snapshot size grows exactly with pad).
func sizedSnapshotRRSet(name string, snapLen int) models.RRSet {
	rr := models.RRSet{
		Name:    name,
		Type:    "A",
		TTL:     300,
		Records: []models.RecordInfo{{Content: "10.0.0.1", Disabled: false}},
	}
	pad := snapLen - len(RRSetSnapshot(&rr))
	if pad < 0 {
		panic("sizedSnapshotRRSet: base snapshot larger than requested size")
	}
	rr.Records[0].Content += strings.Repeat("x", pad)
	if got := len(RRSetSnapshot(&rr)); got != snapLen {
		panic(fmt.Sprintf("sizedSnapshotRRSet: snapshot len = %d, want %d", got, snapLen))
	}
	return rr
}

func assertAuditSnapshotJSON(t *testing.T, value string, wantLen int) []map[string]interface{} {
	t.Helper()
	var snapshot []map[string]interface{}
	if err := json.Unmarshal([]byte(value), &snapshot); err != nil {
		t.Fatalf("audit snapshot must decode as a JSON array of RRSet snapshots: %v", err)
	}
	if len(snapshot) != wantLen {
		t.Errorf("audit snapshot has %d entries, want %d", len(snapshot), wantLen)
	}
	return snapshot
}

// TestRRsetsBeforeImage_ByteBudgetJustUnder pins the byte budget: a single
// affected RRSet whose snapshot lands ~50 bytes under the budget is fully
// included.
func TestRRsetsBeforeImage_ByteBudgetJustUnder(t *testing.T) {
	t.Parallel()
	existing := []models.RRSet{sizedSnapshotRRSet("a.example.com.", auditSnapshotMaxBytes-50)}
	imported := []models.RRSet{{Name: "a.example.com.", Type: "A"}}

	oldValue, affected, shown := RRSetsBeforeImage(existing, imported)
	if affected != 1 || shown != 1 {
		t.Fatalf("affected/shown = %d/%d, want 1/1", affected, shown)
	}
	assertAuditSnapshotJSON(t, oldValue, 1)
}

// TestRRsetsBeforeImage_ByteBudgetJustOver pins the byte budget stop: a
// single affected RRSet whose snapshot lands ~50 bytes over the budget fits
// nothing — oldValue is "" but affected is still reported.
func TestRRsetsBeforeImage_ByteBudgetJustOver(t *testing.T) {
	t.Parallel()
	existing := []models.RRSet{sizedSnapshotRRSet("a.example.com.", auditSnapshotMaxBytes+50)}
	imported := []models.RRSet{{Name: "a.example.com.", Type: "A"}}

	oldValue, affected, shown := RRSetsBeforeImage(existing, imported)
	if affected != 1 || shown != 0 {
		t.Fatalf("affected/shown = %d/%d, want 1/0", affected, shown)
	}
	if oldValue != "" {
		t.Errorf("nothing fits the budget: oldValue must be empty, got %d bytes", len(oldValue))
	}
}

// TestRRsetsBeforeImage_ByteBudgetPartialInclusion pins the framing math
// (2 + sum(len) + (n-1)): with three equal snapshots sized so two fit exactly
// under the budget but the third would exceed it, the snapshot holds the
// first two and stays valid JSON.
func TestRRsetsBeforeImage_ByteBudgetPartialInclusion(t *testing.T) {
	t.Parallel()
	perSnap := (auditSnapshotMaxBytes - 3) / 2 // two fit: 2 + 2*perSnap + 1 <= budget
	existing := []models.RRSet{
		sizedSnapshotRRSet("r1.example.com.", perSnap),
		sizedSnapshotRRSet("r2.example.com.", perSnap),
		sizedSnapshotRRSet("r3.example.com.", perSnap),
	}
	imported := []models.RRSet{
		{Name: "r1.example.com.", Type: "A"},
		{Name: "r2.example.com.", Type: "A"},
		{Name: "r3.example.com.", Type: "A"},
	}
	if 2+3*perSnap+2 <= auditSnapshotMaxBytes {
		t.Fatalf("test construction: three snapshots of %d bytes would fit, want them to exceed %d", perSnap, auditSnapshotMaxBytes)
	}

	oldValue, affected, shown := RRSetsBeforeImage(existing, imported)
	if affected != 3 || shown != 2 {
		t.Fatalf("affected/shown = %d/%d, want 3/2", affected, shown)
	}
	snapshot := assertAuditSnapshotJSON(t, oldValue, 2)
	if len(snapshot) > 0 && snapshot[0]["name"] != "r1.example.com." {
		t.Errorf("first included snapshot must be the first affected RRSet, got %v", snapshot[0]["name"])
	}
}

// TestRRsetsBeforeImage_CountCap pins the entry cap: 101 tiny affected RRSets
// yield exactly 100 included snapshots and the correct affected/shown counts.
func TestRRsetsBeforeImage_CountCap(t *testing.T) {
	t.Parallel()
	existing := make([]models.RRSet, 0, 101)
	imported := make([]models.RRSet, 0, 101)
	for i := 0; i <= 100; i++ {
		name := fmt.Sprintf("r%03d.example.com.", i)
		existing = append(existing, models.RRSet{
			Name:    name,
			Type:    "A",
			TTL:     300,
			Records: []models.RecordInfo{{Content: fmt.Sprintf("10.0.0.%d", i), Disabled: false}},
		})
		imported = append(imported, models.RRSet{Name: name, Type: "A"})
	}

	oldValue, affected, shown := RRSetsBeforeImage(existing, imported)
	if affected != 101 || shown != 100 {
		t.Fatalf("affected/shown = %d/%d, want 101/100", affected, shown)
	}
	assertAuditSnapshotJSON(t, oldValue, 100)
}

// TestRRsetsAfterImage_CountCap pins the entry cap on the post-merge image:
// 101 written RRSets yield exactly 100 included snapshots.
func TestRRsetsAfterImage_CountCap(t *testing.T) {
	t.Parallel()
	rrsets := make([]models.RRSet, 0, 101)
	for i := 0; i <= 100; i++ {
		rrsets = append(rrsets, models.RRSet{
			Name:    fmt.Sprintf("r%03d.example.com.", i),
			Type:    "A",
			TTL:     300,
			Records: []models.RecordInfo{{Content: fmt.Sprintf("10.0.0.%d", i), Disabled: false}},
		})
	}

	newValue, shown := RRSetsAfterImage(rrsets)
	if shown != 100 {
		t.Fatalf("shown = %d, want 100", shown)
	}
	assertAuditSnapshotJSON(t, newValue, 100)
}

// TestRRsetsAfterImage_ByteBudgetJustOver pins the byte budget on the
// post-merge image: a single RRSet ~50 bytes over the budget fits nothing —
// newValue is "" and shown is 0, so the caller reports the truncation.
func TestRRsetsAfterImage_ByteBudgetJustOver(t *testing.T) {
	t.Parallel()
	rrsets := []models.RRSet{sizedSnapshotRRSet("a.example.com.", auditSnapshotMaxBytes+50)}

	newValue, shown := RRSetsAfterImage(rrsets)
	if shown != 0 {
		t.Fatalf("shown = %d, want 0", shown)
	}
	if newValue != "" {
		t.Errorf("nothing fits the budget: newValue must be empty, got %d bytes", len(newValue))
	}
}

// TestRRsetsAfterImage_PrefixOnByteOverflow pins the stop-at-first-overflow
// semantics: with three equal snapshots sized so two fit exactly under the
// budget, the after-image is the two-entry prefix and stays valid JSON.
func TestRRsetsAfterImage_PrefixOnByteOverflow(t *testing.T) {
	t.Parallel()
	perSnap := (auditSnapshotMaxBytes - 3) / 2 // two fit: 2 + 2*perSnap + 1 <= budget
	rrsets := []models.RRSet{
		sizedSnapshotRRSet("r1.example.com.", perSnap),
		sizedSnapshotRRSet("r2.example.com.", perSnap),
		sizedSnapshotRRSet("r3.example.com.", perSnap),
	}
	if 2+3*perSnap+2 <= auditSnapshotMaxBytes {
		t.Fatalf("test construction: three snapshots of %d bytes would fit, want them to exceed %d", perSnap, auditSnapshotMaxBytes)
	}

	newValue, shown := RRSetsAfterImage(rrsets)
	if shown != 2 {
		t.Fatalf("shown = %d, want 2", shown)
	}
	snapshot := assertAuditSnapshotJSON(t, newValue, 2)
	if len(snapshot) > 0 && snapshot[0]["name"] != "r1.example.com." {
		t.Errorf("first included snapshot must be the first written RRSet, got %v", snapshot[0]["name"])
	}
}
