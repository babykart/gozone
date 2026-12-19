package dnsops

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/babykart/gozone/internal/database"
	"github.com/babykart/gozone/internal/models"
	"github.com/babykart/gozone/internal/pdns"
	"github.com/babykart/gozone/internal/testutil"
)

// These tests pin the WIRING of the batch record-write service methods
// (CreateRecordsBatch / ImportRecordsBatch / DeleteRecordsBatch in
// batch.go): the authorization gates, the per-zone lock, stage-tagged error
// wrapping, PowerDNS call counts and the audit trail. The merge/TTL/content
// semantics of the moved helpers (MergeRRSets, FinalizeRRSets,
// ImportMergePatch, BuildRemovalPatch, …) keep their own suites and are
// deliberately NOT duplicated here.

// batchMockPDNS is the shared PowerDNS double for the batch wiring tests: it
// serves list on GET (the ListRecords envelope), captures PATCH bodies into
// sent, and can fail either leg with fetchStatus/writeStatus. The per-method
// counters let the gate tests prove a refusal happened before any PowerDNS
// traffic.
type batchMockPDNS struct {
	list        []models.RRSet
	fetchStatus int // non-zero: GET answers this status instead of the list
	writeStatus int // non-zero: PATCH answers this status instead of 204

	gets    atomic.Int64
	patches atomic.Int64
	sent    []models.RRSet
}

func (m *batchMockPDNS) handler(t *testing.T) testutil.PDNSHandlerFunc {
	t.Helper()
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.Method {
		case http.MethodGet:
			m.gets.Add(1)
			if m.fetchStatus != 0 {
				w.WriteHeader(m.fetchStatus)
				w.Write([]byte(`{"error":"fetch failed"}`)) // #nosec G104 -- test helper
				return
			}
			// ListRecords decodes the {"rrsets":[…]} envelope.
			json.NewEncoder(w).Encode(struct {
				RRSets []models.RRSet `json:"rrsets"`
			}{RRSets: m.list})
		case http.MethodPatch, http.MethodPut:
			m.patches.Add(1)
			var payload struct {
				RRSets []models.RRSet `json:"rrsets"`
			}
			if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
				t.Errorf("decode PATCH body: %v", err)
			}
			m.sent = append(m.sent, payload.RRSets...)
			if m.writeStatus != 0 {
				w.WriteHeader(m.writeStatus)
				w.Write([]byte(`{"error":"write failed"}`)) // #nosec G104 -- test helper
				return
			}
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusNoContent)
		}
	}
}

// assertNoAuditRows fails the test when any activity_logs row exists: a
// refused or failed batch write must leave no audit trail.
func assertNoAuditRows(t *testing.T, db *database.DB) {
	t.Helper()
	var n int
	if err := db.QueryRowContext(context.Background(), `SELECT COUNT(*) FROM activity_logs`).Scan(&n); err != nil {
		t.Fatalf("count audit rows: %v", err)
	}
	if n != 0 {
		t.Fatalf("refused/failed batch write must not be audited, got %d rows", n)
	}
}

// batchMethodInvoke adapts each of the three batch service methods to a
// uniform (service, ctx, user, zoneID) → error call so the shared gate tests
// run as one table. The payloads mirror the real call sites: batch-create
// rows, an import payload in merge mode, and a bulk-delete selection.
type batchMethodInvoke struct {
	name string
	call func(s *Service, ctx context.Context, user *models.User, zoneID string) error
}

func batchMethodInvokes() []batchMethodInvoke {
	audit := BatchAudit{
		Action:  "create_record",
		Details: func(existing, patch []models.RRSet) string { return "test batch" },
	}
	rrsets := []models.RRSet{{
		Name: "www.example.com.", Type: "A", TTL: 3600,
		Records: []models.RecordInfo{{Content: "192.0.2.1"}},
	}}
	return []batchMethodInvoke{
		{"CreateRecordsBatch", func(s *Service, ctx context.Context, user *models.User, zoneID string) error {
			return s.CreateRecordsBatch(ctx, user, zoneID, rrsets, nil, audit)
		}},
		{"ImportRecordsBatch", func(s *Service, ctx context.Context, user *models.User, zoneID string) error {
			return s.ImportRecordsBatch(ctx, user, zoneID, rrsets, "merge", audit)
		}},
		{"DeleteRecordsBatch", func(s *Service, ctx context.Context, user *models.User, zoneID string) error {
			_, err := s.DeleteRecordsBatch(ctx, user, zoneID, []RecordSelection{
				{Name: "www.example.com.", Type: "A", Content: "192.0.2.1"},
			})
			return err
		}},
	}
}

// TestBatchMethods_NilUserDeniedBeforeSideEffects pins the fail-closed
// contract on the batch write methods: a nil user reaching the service is a
// wiring bug (every transport authenticates first), so authorization refuses
// it with ErrForbidden BEFORE any PowerDNS traffic and BEFORE any audit row —
// the batch twin of TestCreateZone_NilUserDeniedBeforeSideEffects.
func TestBatchMethods_NilUserDeniedBeforeSideEffects(t *testing.T) {
	for _, m := range batchMethodInvokes() {
		t.Run(m.name, func(t *testing.T) {
			mock := &batchMockPDNS{}
			_, client := testutil.NewTestPDNSServer(t, mock.handler(t))
			db := testutil.NewTestDB(t)
			s := New(db, client)

			err := m.call(s, context.Background(), nil, "example.com.")
			if !errors.Is(err, ErrForbidden) {
				t.Fatalf("%s with nil user: got %v, want ErrForbidden", m.name, err)
			}
			if n := mock.gets.Load() + mock.patches.Load(); n != 0 {
				t.Fatalf("%s with nil user made %d PDNS calls, want 0", m.name, n)
			}
			assertNoAuditRows(t, db)
		})
	}
}

// TestBatchMethods_UngrantedUserDeniedBeforeSideEffects: an authenticated
// user holding no grant on the zone is refused with ErrForbidden before any
// PowerDNS traffic and before any audit row (CanAccessZone is fail-closed).
func TestBatchMethods_UngrantedUserDeniedBeforeSideEffects(t *testing.T) {
	for _, m := range batchMethodInvokes() {
		t.Run(m.name, func(t *testing.T) {
			mock := &batchMockPDNS{}
			_, client := testutil.NewTestPDNSServer(t, mock.handler(t))
			db := testutil.NewTestDB(t)
			s := New(db, client)
			userID := testutil.SeedTestUser(t, db, "plain", "pass", "user", true)
			user := &models.User{ID: userID, Username: "plain", Role: "user"}

			err := m.call(s, context.Background(), user, "example.com.")
			if !errors.Is(err, ErrForbidden) {
				t.Fatalf("%s without zone grant: got %v, want ErrForbidden", m.name, err)
			}
			if n := mock.gets.Load() + mock.patches.Load(); n != 0 {
				t.Fatalf("%s without zone grant made %d PDNS calls, want 0", m.name, n)
			}
			assertNoAuditRows(t, db)
		})
	}
}

// TestBatchMethods_ZoneAccessFaultStageZoneAccess: a database fault during
// the zone-grant lookup is fail-closed but distinguishable from a genuine
// denial — authorizeZone tags it StageError(StageZoneAccess) (service.go) so
// transports can answer 500 instead of 403. The fault is injected by
// dropping the grant table, the same pattern TestCanAccessZone and
// TestFilterZonesForUser use in this package. The caller must be a non-admin
// (a DNS admin short-circuits authorizeZone and never runs the query).
func TestBatchMethods_ZoneAccessFaultStageZoneAccess(t *testing.T) {
	for _, m := range batchMethodInvokes() {
		t.Run(m.name, func(t *testing.T) {
			mock := &batchMockPDNS{}
			_, client := testutil.NewTestPDNSServer(t, mock.handler(t))
			db := testutil.NewTestDB(t)
			s := New(db, client)
			userID := testutil.SeedTestUser(t, db, "plain", "pass", "user", true)
			user := &models.User{ID: userID, Username: "plain", Role: "user"}
			ctx := context.Background()

			// Fault injection: the grant lookup itself fails.
			if _, err := db.ExecContext(ctx, "DROP TABLE zone_group_zones"); err != nil {
				t.Fatalf("drop table: %v", err)
			}

			err := m.call(s, ctx, user, "example.com.")
			var se *StageError
			if !errors.As(err, &se) || se.Stage != StageZoneAccess {
				t.Fatalf("%s with failing grant lookup: got %v, want StageError(StageZoneAccess)", m.name, err)
			}
			if errors.Is(err, ErrForbidden) {
				t.Fatalf("%s: a lookup fault must not masquerade as a denial: %v", m.name, err)
			}
			if n := mock.gets.Load() + mock.patches.Load(); n != 0 {
				t.Fatalf("%s with failing grant lookup made %d PDNS calls, want 0", m.name, n)
			}
			assertNoAuditRows(t, db)
		})
	}
}

// TestBatchMethods_LuaDeniedBeforeSideEffects: a plain user WITH a zone grant
// (so authorizeZone passes) still cannot write LUA records — the content is
// executable Lua evaluated by PowerDNS. RequireLuaRecordWriter refuses the
// call before the lock, before any PowerDNS traffic and before any audit row.
func TestBatchMethods_LuaDeniedBeforeSideEffects(t *testing.T) {
	const luaContent = `A "ifportup(443, {'192.0.2.1'})"`
	luaRRSet := models.RRSet{
		Name: "www.example.com.", Type: "LUA", TTL: 3600,
		Records: []models.RecordInfo{{Content: luaContent}},
	}
	audit := BatchAudit{
		Action:  "create_record",
		Details: func(existing, patch []models.RRSet) string { return "lua batch" },
	}
	methods := []batchMethodInvoke{
		{"CreateRecordsBatch", func(s *Service, ctx context.Context, user *models.User, zoneID string) error {
			return s.CreateRecordsBatch(ctx, user, zoneID, []models.RRSet{luaRRSet}, nil, audit)
		}},
		{"ImportRecordsBatch", func(s *Service, ctx context.Context, user *models.User, zoneID string) error {
			return s.ImportRecordsBatch(ctx, user, zoneID, []models.RRSet{luaRRSet}, "merge", audit)
		}},
		{"DeleteRecordsBatch", func(s *Service, ctx context.Context, user *models.User, zoneID string) error {
			_, err := s.DeleteRecordsBatch(ctx, user, zoneID, []RecordSelection{
				{Name: "www.example.com.", Type: "LUA", Content: luaContent},
			})
			return err
		}},
	}
	for _, m := range methods {
		t.Run(m.name, func(t *testing.T) {
			mock := &batchMockPDNS{}
			_, client := testutil.NewTestPDNSServer(t, mock.handler(t))
			db := testutil.NewTestDB(t)
			s := New(db, client)
			userID := testutil.SeedTestUser(t, db, "granted", "pass", "user", true)
			seedGroupGrant(t, db, userID, "example.com.")
			user := &models.User{ID: userID, Username: "granted", Role: "user"}

			err := m.call(s, context.Background(), user, "example.com.")
			if !errors.Is(err, ErrForbidden) {
				t.Fatalf("%s with LUA payload: got %v, want ErrForbidden", m.name, err)
			}
			if n := mock.gets.Load() + mock.patches.Load(); n != 0 {
				t.Fatalf("%s with LUA payload made %d PDNS calls, want 0", m.name, n)
			}
			assertNoAuditRows(t, db)
		})
	}
}

// TestBatchMethods_ZoneLockBusy: when the per-zone lock is already held, each
// batch method fails with ErrZoneBusy (tagged StageLock, matching the
// single-record write paths) before any PowerDNS traffic and before any
// audit row. The lock is pre-acquired through the service's own Locks() —
// the same instance the methods serialize on.
func TestBatchMethods_ZoneLockBusy(t *testing.T) {
	shortenZoneLockWaitBudget(t, 50*time.Millisecond) // never call t.Parallel here
	for _, m := range batchMethodInvokes() {
		t.Run(m.name, func(t *testing.T) {
			mock := &batchMockPDNS{}
			_, client := testutil.NewTestPDNSServer(t, mock.handler(t))
			db := testutil.NewTestDB(t)
			s := New(db, client)
			ctx := context.Background()

			release, err := s.Locks().Lock(ctx, "example.com.")
			if err != nil {
				t.Fatalf("pre-acquire zone lock: %v", err)
			}
			defer release()

			err = m.call(s, ctx, testAdmin(), "example.com.")
			if !errors.Is(err, ErrZoneBusy) {
				t.Fatalf("%s on a held zone lock: got %v, want ErrZoneBusy", m.name, err)
			}
			var se *StageError
			if !errors.As(err, &se) || se.Stage != StageLock {
				t.Fatalf("%s on a held zone lock: got %v, want StageError(StageLock)", m.name, err)
			}
			if n := mock.gets.Load() + mock.patches.Load(); n != 0 {
				t.Fatalf("%s on a held zone lock made %d PDNS calls, want 0", m.name, n)
			}
			assertNoAuditRows(t, db)
		})
	}
}

// TestBatchMethods_FetchFailureStageFetch: a PowerDNS failure on the
// pre-write ListRecords is tagged StageFetch (the write never happened), and
// the tag unwraps to the underlying typed PowerDNS error.
func TestBatchMethods_FetchFailureStageFetch(t *testing.T) {
	for _, m := range batchMethodInvokes() {
		t.Run(m.name, func(t *testing.T) {
			mock := &batchMockPDNS{fetchStatus: http.StatusNotFound}
			_, client := testutil.NewTestPDNSServer(t, mock.handler(t))
			db := testutil.NewTestDB(t)
			s := New(db, client)

			err := m.call(s, context.Background(), testAdmin(), "example.com.")
			var se *StageError
			if !errors.As(err, &se) || se.Stage != StageFetch {
				t.Fatalf("%s with failing ListRecords: got %v, want StageError(StageFetch)", m.name, err)
			}
			if !errors.Is(err, pdns.ErrNotFound) {
				t.Fatalf("%s: stage error must unwrap to pdns.ErrNotFound, got %v", m.name, err)
			}
			if n := mock.patches.Load(); n != 0 {
				t.Fatalf("%s with failing ListRecords sent %d PATCHes, want 0", m.name, n)
			}
			assertNoAuditRows(t, db)
		})
	}
}

// TestBatchMethods_PatchFailureStagePatch: a PowerDNS failure on the write
// itself is tagged StagePatch, and no audit row is written — the audit trail
// only records changes that actually reached PowerDNS.
func TestBatchMethods_PatchFailureStagePatch(t *testing.T) {
	for _, m := range batchMethodInvokes() {
		t.Run(m.name, func(t *testing.T) {
			// The served RRSet matches the delete selection, so the delete
			// builds a non-empty patch and reaches the failing write.
			mock := &batchMockPDNS{
				list: []models.RRSet{{
					Name: "www.example.com.", Type: "A", TTL: 300,
					Records: []models.RecordInfo{{Content: "192.0.2.1"}},
				}},
				writeStatus: http.StatusInternalServerError,
			}
			_, client := testutil.NewTestPDNSServer(t, mock.handler(t))
			db := testutil.NewTestDB(t)
			s := New(db, client)

			err := m.call(s, context.Background(), testAdmin(), "example.com.")
			var se *StageError
			if !errors.As(err, &se) || se.Stage != StagePatch {
				t.Fatalf("%s with failing write: got %v, want StageError(StagePatch)", m.name, err)
			}
			assertNoAuditRows(t, db)
		})
	}
}

// TestCreateRecordsBatch_Success is the compact wiring pin for the batch
// create: the merged patch reaches PowerDNS in exactly one CreateRecords
// call, the audit Details func receives (existing, patch), and the audit row
// carries the BatchAudit-provided action/details, the acting user's id and
// non-empty before/after images. The merge/TTL/comment semantics themselves
// are covered by the helper suites and the handler batch-create flow tests.
func TestCreateRecordsBatch_Success(t *testing.T) {
	existing := []models.RRSet{
		{Name: "www.example.com.", Type: "A", TTL: 7200, Records: []models.RecordInfo{{Content: "192.0.2.10"}}},
		{Name: "api.example.com.", Type: "A", TTL: 300, Records: []models.RecordInfo{{Content: "192.0.2.99"}}},
	}
	mock := &batchMockPDNS{list: existing}
	_, client := testutil.NewTestPDNSServer(t, mock.handler(t))
	db := testutil.NewTestDB(t)
	s := New(db, client)
	ctx := context.Background()

	// A granted plain user (not a DNS admin) exercises the grant path of
	// authorizeZone; the seed satisfies the activity_logs user_id FK.
	userID := testutil.SeedTestUser(t, db, "editor", "pass", "user", true)
	seedGroupGrant(t, db, userID, "example.com.")
	user := &models.User{ID: userID, Username: "editor", Role: "user"}

	newRRSets := []models.RRSet{{
		Name: "www.example.com.", Type: "A", TTL: 0,
		Records: []models.RecordInfo{{Content: "192.0.2.20"}},
	}}
	// The pending map lives in the canonical RRSetKey space, exactly like the
	// batch-create form collector builds it.
	pending := map[string][]PendingComment{
		RRSetKey("www.example.com.", "A"): {{Text: "batch comment"}},
	}
	var detailsExisting, detailsPatch int
	audit := BatchAudit{
		Action: "create_record",
		Details: func(ex, p []models.RRSet) string {
			detailsExisting, detailsPatch = len(ex), len(p)
			return fmt.Sprintf("Created %d record set(s)", len(p))
		},
	}

	if err := s.CreateRecordsBatch(ctx, user, "example.com.", newRRSets, pending, audit); err != nil {
		t.Fatalf("CreateRecordsBatch: %v", err)
	}

	// Exactly one PowerDNS write.
	if n := mock.patches.Load(); n != 1 {
		t.Fatalf("CreateRecordsBatch made %d PATCH calls, want exactly 1", n)
	}

	// The audit Details func received (existing, patch).
	if detailsExisting != 2 || detailsPatch != 1 {
		t.Errorf("Details func saw (existing=%d, patch=%d), want (2, 1)", detailsExisting, detailsPatch)
	}

	// The audit row carries the BatchAudit-provided action and details, the
	// acting user's id, and non-empty before/after images.
	var n int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM activity_logs WHERE zone_id='example.com.'`).Scan(&n); err != nil {
		t.Fatalf("count audit rows: %v", err)
	}
	if n != 1 {
		t.Fatalf("expected exactly 1 audit row, got %d", n)
	}
	var action, details, oldValue, newValue string
	var auditUserID int64
	if err := db.QueryRowContext(ctx,
		`SELECT action, details, old_value, new_value, user_id FROM activity_logs WHERE zone_id='example.com.'`).
		Scan(&action, &details, &oldValue, &newValue, &auditUserID); err != nil {
		t.Fatalf("audit row: %v", err)
	}
	if action != "create_record" {
		t.Errorf("audit action = %q, want %q", action, "create_record")
	}
	if details != "Created 1 record set(s)" {
		t.Errorf("audit details = %q, want the BatchAudit-provided string", details)
	}
	if oldValue == "" || newValue == "" {
		t.Error("audit before/after images must be non-empty on a batch create touching an existing RRSet")
	}
	if auditUserID != userID {
		t.Errorf("audit user_id = %d, want %d", auditUserID, userID)
	}
}

// TestCreateRecordsBatch_AuditFailureBestEffort: the audit INSERT runs after
// a successful write and is best-effort — its failure is logged, not
// returned, so the caller still sees the write as successful.
func TestCreateRecordsBatch_AuditFailureBestEffort(t *testing.T) {
	mock := &batchMockPDNS{}
	_, client := testutil.NewTestPDNSServer(t, mock.handler(t))
	db := testutil.NewTestDB(t)
	s := New(db, client)
	ctx := context.Background()

	// Force the post-write LogActivity to fail.
	if _, err := db.ExecContext(ctx, "DROP TABLE activity_logs"); err != nil {
		t.Fatalf("drop activity_logs: %v", err)
	}

	newRRSets := []models.RRSet{{
		Name: "www.example.com.", Type: "A", TTL: 3600,
		Records: []models.RecordInfo{{Content: "192.0.2.1"}},
	}}
	audit := BatchAudit{Action: "create_record", Details: func(existing, patch []models.RRSet) string { return "x" }}
	err := s.CreateRecordsBatch(ctx, testAdmin(), "example.com.", newRRSets, nil, audit)
	if err != nil {
		t.Fatalf("audit failure must not fail the batch: %v", err)
	}
	if n := mock.patches.Load(); n != 1 {
		t.Fatalf("the write must still reach PowerDNS, got %d PATCH calls", n)
	}
}

// TestImportRecordsBatch_Success is the compact wiring pin for the batch
// import: replace mode PATCHes the parsed RRSets as the desired state,
// after deduplicating records within each RRSet (the existing sibling is
// NOT merged in), merge mode merges them into the fetched zone state, and
// both modes write exactly one PATCH and audit with the
// BatchAudit-provided action/details and non-empty images. The merge/TTL/SOA
// semantics are covered by the helper suites and the handler import flow
// tests.
func TestImportRecordsBatch_Success(t *testing.T) {
	existing := []models.RRSet{
		{Name: "www.example.com.", Type: "A", TTL: 300, Records: []models.RecordInfo{{Content: "192.0.2.1"}}},
	}
	cases := []struct {
		name string
		mode string
		// wantRecords counts the records of the single patched RRSet:
		// deduplicated desired state in replace mode, merged with the
		// existing sibling in merge mode.
		wantRecords int
	}{
		{name: "replace patches deduplicated desired state", mode: "replace", wantRecords: 1},
		{name: "merge merges into existing", mode: "merge", wantRecords: 2},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mock := &batchMockPDNS{list: existing}
			_, client := testutil.NewTestPDNSServer(t, mock.handler(t))
			db := testutil.NewTestDB(t)
			s := New(db, client)
			ctx := context.Background()
			adminID := testutil.SeedTestUser(t, db, "admin", "pass", "admin", true)
			admin := &models.User{ID: adminID, Username: "admin", Role: "admin"}

			rrsets := []models.RRSet{{
				Name: "www.example.com.", Type: "A", TTL: 600,
				Records: []models.RecordInfo{{Content: "192.0.2.9"}},
			}}
			var detailsExisting, detailsPatch int
			audit := BatchAudit{
				Action: "import_zone",
				Details: func(ex, p []models.RRSet) string {
					detailsExisting, detailsPatch = len(ex), len(p)
					return "imported via test"
				},
			}

			if err := s.ImportRecordsBatch(ctx, admin, "example.com.", rrsets, tc.mode, audit); err != nil {
				t.Fatalf("ImportRecordsBatch(%s): %v", tc.mode, err)
			}
			if n := mock.patches.Load(); n != 1 {
				t.Fatalf("ImportRecordsBatch(%s) made %d PATCH calls, want exactly 1", tc.mode, n)
			}
			if len(mock.sent) != 1 {
				t.Fatalf("captured patch = %+v, want a single RRSet", mock.sent)
			}
			if n := len(mock.sent[0].Records); n != tc.wantRecords {
				t.Errorf("patch records = %+v, want %d records", mock.sent[0].Records, tc.wantRecords)
			}
			if detailsExisting != 1 || detailsPatch != 1 {
				t.Errorf("Details func saw (existing=%d, patch=%d), want (1, 1)", detailsExisting, detailsPatch)
			}

			var action, details, oldValue, newValue string
			if err := db.QueryRowContext(ctx,
				`SELECT action, details, old_value, new_value FROM activity_logs WHERE zone_id='example.com.'`).
				Scan(&action, &details, &oldValue, &newValue); err != nil {
				t.Fatalf("audit row: %v", err)
			}
			if action != "import_zone" {
				t.Errorf("audit action = %q, want %q", action, "import_zone")
			}
			if details != "imported via test" {
				t.Errorf("audit details = %q, want the BatchAudit-provided string", details)
			}
			if oldValue == "" || newValue == "" {
				t.Error("audit before/after images must be non-empty when the import touches an existing RRSet")
			}
		})
	}
}

// TestImportRecordsBatch_ReplaceModeDedupsDuplicateRecords pins the replace
// mode dedup contract: duplicate records within an RRSet (repeated BIND
// lines or CSV rows) collapse to their first occurrence before the PATCH
// reaches PowerDNS, and the caller's parsed rrsets slice is not mutated.
func TestImportRecordsBatch_ReplaceModeDedupsDuplicateRecords(t *testing.T) {
	mock := &batchMockPDNS{}
	_, client := testutil.NewTestPDNSServer(t, mock.handler(t))
	db := testutil.NewTestDB(t)
	s := New(db, client)
	ctx := context.Background()
	adminID := testutil.SeedTestUser(t, db, "admin", "pass", "admin", true)
	admin := &models.User{ID: adminID, Username: "admin", Role: "admin"}

	rrsets := []models.RRSet{{
		Name: "www.example.com.", Type: "A", TTL: 3600,
		Records: []models.RecordInfo{
			{Content: "5.6.7.8"},
			{Content: "5.6.7.8"},
			{Content: "9.9.9.9"},
		},
	}}
	audit := BatchAudit{
		Action:  "import_zone",
		Details: func(ex, p []models.RRSet) string { return "imported via test" },
	}

	if err := s.ImportRecordsBatch(ctx, admin, "example.com.", rrsets, "replace", audit); err != nil {
		t.Fatalf("ImportRecordsBatch(replace): %v", err)
	}
	if n := mock.patches.Load(); n != 1 {
		t.Fatalf("ImportRecordsBatch(replace) made %d PATCH calls, want exactly 1", n)
	}
	if len(mock.sent) != 1 {
		t.Fatalf("captured patch = %+v, want a single RRSet", mock.sent)
	}
	got := mock.sent[0].Records
	if len(got) != 2 || got[0].Content != "5.6.7.8" || got[1].Content != "9.9.9.9" {
		t.Errorf("patched records = %+v, want [5.6.7.8 9.9.9.9] in first-occurrence order", got)
	}
	if len(rrsets[0].Records) != 3 {
		t.Errorf("caller's rrsets slice was mutated: len(rrsets[0].Records) = %d, want 3", len(rrsets[0].Records))
	}
}

// TestDeleteRecordsBatch_Success is the compact wiring pin for the bulk
// delete: the removal reaches PowerDNS in exactly one PATCH, the total
// removed count comes back, and the audit row is written under the fixed
// "delete_record" action with the removed-records snapshot as its
// before-image (a stale selection writes the "null" image and never PATCHes).
// The DELETE-vs-REPLACE patch shapes are covered by the handler bulk-delete
// flow tests.
func TestDeleteRecordsBatch_Success(t *testing.T) {
	list := []models.RRSet{
		{Name: "www.example.com.", Type: "A", TTL: 3600, Records: []models.RecordInfo{
			{Content: "192.0.2.1"},
			{Content: "192.0.2.2"},
		}},
		{Name: "api.example.com.", Type: "A", TTL: 3600, Records: []models.RecordInfo{
			{Content: "192.0.2.9"},
		}},
	}

	t.Run("whole and partial removals", func(t *testing.T) {
		mock := &batchMockPDNS{list: list}
		_, client := testutil.NewTestPDNSServer(t, mock.handler(t))
		db := testutil.NewTestDB(t)
		s := New(db, client)
		ctx := context.Background()
		adminID := testutil.SeedTestUser(t, db, "admin", "pass", "admin", true)
		admin := &models.User{ID: adminID, Username: "admin", Role: "admin"}

		total, err := s.DeleteRecordsBatch(ctx, admin, "example.com.", []RecordSelection{
			// Partial: the www A RRSet keeps 192.0.2.2 → REPLACE.
			{Name: "www.example.com.", Type: "A", Content: "192.0.2.1"},
			// Whole: api A has exactly this one record → DELETE.
			{Name: "api.example.com.", Type: "A", Content: "192.0.2.9"},
		})
		if err != nil {
			t.Fatalf("DeleteRecordsBatch: %v", err)
		}
		if total != 2 {
			t.Errorf("totalRemoved = %d, want 2", total)
		}
		if n := mock.patches.Load(); n != 1 {
			t.Fatalf("DeleteRecordsBatch made %d PATCH calls, want exactly 1", n)
		}

		var action, oldValue string
		if err := db.QueryRowContext(ctx,
			`SELECT action, old_value FROM activity_logs WHERE action='delete_record' AND zone_id='example.com.'`).
			Scan(&action, &oldValue); err != nil {
			t.Fatalf("audit row: %v", err)
		}
		if action != "delete_record" {
			t.Errorf("audit action = %q, want %q", action, "delete_record")
		}
		if oldValue == "" {
			t.Error("audit before-image must be non-empty when records were removed")
		}
	})

	t.Run("stale selection removes nothing", func(t *testing.T) {
		mock := &batchMockPDNS{list: list}
		_, client := testutil.NewTestPDNSServer(t, mock.handler(t))
		db := testutil.NewTestDB(t)
		s := New(db, client)
		ctx := context.Background()
		adminID := testutil.SeedTestUser(t, db, "admin", "pass", "admin", true)
		admin := &models.User{ID: adminID, Username: "admin", Role: "admin"}

		total, err := s.DeleteRecordsBatch(ctx, admin, "example.com.", []RecordSelection{
			{Name: "ghost.example.com.", Type: "A", Content: "192.0.2.254"},
		})
		if err != nil {
			t.Fatalf("DeleteRecordsBatch with a stale selection: %v", err)
		}
		if total != 0 {
			t.Errorf("stale selection: got total=%d, want 0", total)
		}
		// An empty patch is never sent (PatchRecords is a no-op for it).
		if n := mock.patches.Load(); n != 0 {
			t.Errorf("stale selection sent %d PATCH calls, want 0", n)
		}
		// The removed snapshot is nil (nothing matched), and the audit row's
		// before-image is the JSON serialization of that nil slice — "null",
		// byte-identical to what BulkDeleteRecords produces today
		// (json.Marshal of a nil slice, records.go).
		var oldValue string
		if err := db.QueryRowContext(ctx,
			`SELECT old_value FROM activity_logs WHERE action='delete_record' AND zone_id='example.com.'`).
			Scan(&oldValue); err != nil {
			t.Fatalf("audit row: %v", err)
		}
		if oldValue != "null" {
			t.Errorf("audit old_value = %q, want %q (JSON of a nil snapshot)", oldValue, "null")
		}
	})
}
