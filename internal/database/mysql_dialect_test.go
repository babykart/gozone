package database

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/go-sql-driver/mysql"

	"github.com/babykart/gozone/internal/config"
)

func TestMySQLDialect_DSN_AppendsParseTime(t *testing.T) {
	d := &mysqlDialect{}
	got := d.DSN("user:pass@tcp(localhost:3306)/gozone")
	if !strings.Contains(got, "parseTime=true") {
		t.Errorf("expected parseTime=true in DSN, got %s", got)
	}
	if strings.Contains(got, "multiStatements") {
		t.Errorf("multiStatements must not be set, got %s", got)
	}
	if strings.Count(got, "?") > 1 {
		t.Errorf("DSN must not contain more than one '?', got %s", got)
	}
}

// TestMySQLDialect_DSN_ForcesUTC verifies the correctness settings of the
// rewritten DSN: the session time_zone is pinned to '+00:00' (so SQL-side
// CURRENT_TIMESTAMP writes UTC wall time into the naive DATETIME columns) and
// the driver location is pinned to UTC (so scanned DATETIME values round-trip
// in the same zone as the Go-side time.Time parameters).
func TestMySQLDialect_DSN_ForcesUTC(t *testing.T) {
	d := &mysqlDialect{}
	got := d.DSN("user:pass@tcp(localhost:3306)/gozone")

	cfg, err := mysql.ParseDSN(got)
	if err != nil {
		t.Fatalf("re-parse rewritten DSN %q: %v", got, err)
	}
	if !cfg.ParseTime {
		t.Error("ParseTime must be true")
	}
	if cfg.Loc != time.UTC {
		t.Errorf("Loc = %v, want UTC", cfg.Loc)
	}
	if tz := cfg.Params["time_zone"]; tz != "'+00:00'" {
		t.Errorf("session time_zone = %q, want '+00:00'", tz)
	}

	// A caller-provided loc is a tuning knob and must be overridden, like
	// the SQLite pragmas.
	got = d.DSN("user:pass@tcp(localhost:3306)/gozone?loc=Local")
	cfg, err = mysql.ParseDSN(got)
	if err != nil {
		t.Fatalf("re-parse overridden DSN %q: %v", got, err)
	}
	if cfg.Loc != time.UTC {
		t.Errorf("Loc = %v after rewrite, want UTC (caller loc must not be honoured)", cfg.Loc)
	}
	if tz := cfg.Params["time_zone"]; tz != "'+00:00'" {
		t.Errorf("session time_zone = %q after rewrite, want '+00:00'", tz)
	}
}

func TestMySQLDialect_DSN_PreservesExistingParams(t *testing.T) {
	d := &mysqlDialect{}
	got := d.DSN("user:pass@tcp(localhost:3306)/gozone?charset=utf8mb4&loc=Local")

	if strings.Count(got, "?") != 1 {
		t.Errorf("DSN must contain exactly one '?', got %s", got)
	}
	if !strings.Contains(got, "parseTime=true") {
		t.Errorf("expected parseTime=true, got %s", got)
	}
	if !strings.Contains(got, "charset=utf8mb4") {
		t.Errorf("existing charset param must be preserved, got %s", got)
	}
	if strings.Contains(got, "loc=Local") {
		t.Errorf("loc=Local must be overridden to UTC (correctness, not tuning), got %s", got)
	}
	if strings.Contains(got, "multiStatements") {
		t.Errorf("multiStatements must not be set, got %s", got)
	}
}

func TestMySQLDialect_DSN_ParseTimeAlreadySet(t *testing.T) {
	d := &mysqlDialect{}
	got := d.DSN("user:pass@tcp(localhost:3306)/gozone?parseTime=false")

	if !strings.Contains(got, "parseTime=true") {
		t.Errorf("expected parseTime=true to override parseTime=false, got %s", got)
	}
	if strings.Contains(got, "parseTime=false") {
		t.Errorf("parseTime=false should have been overridden, got %s", got)
	}
}

// TestMySQLDialect_DSN_ForcesClientFoundRowsFalse verifies that the DSN
// rewrite forces ClientFoundRows off even when the operator's DSN carries
// clientFoundRows=true: with it, MySQL's affected-rows semantics flip
// (ON DUPLICATE KEY UPDATE no-change returns 1 instead of 0), defeating
// the RowsAffected-based duplicate detection used by callers of
// InsertSkipDuplicate. Like parseTime and time_zone, it is a correctness
// setting, not a tuning knob.
func TestMySQLDialect_DSN_ForcesClientFoundRowsFalse(t *testing.T) {
	d := &mysqlDialect{}
	got := d.DSN("user:pass@tcp(localhost:3306)/gozone?clientFoundRows=true")

	if strings.Contains(got, "clientFoundRows=true") {
		t.Errorf("clientFoundRows=true must be overridden to false, got %s", got)
	}
	cfg, err := mysql.ParseDSN(got)
	if err != nil {
		t.Fatalf("re-parse rewritten DSN %q: %v", got, err)
	}
	if cfg.ClientFoundRows {
		t.Error("ClientFoundRows must be false after rewrite")
	}
}

// TestMySQLDialect_DSN_FallbackAppendsClientFoundRowsFalse pins the
// unparseable-DSN fallback: it appends the same correctness pins as the
// parsed path, including clientFoundRows=false.
func TestMySQLDialect_DSN_FallbackAppendsClientFoundRowsFalse(t *testing.T) {
	d := &mysqlDialect{}
	// Missing the slash separating the database name — mysql.ParseDSN
	// rejects it (errInvalidDSNNoSlash), exercising the string-append
	// fallback.
	got := d.DSN("user:pass@tcp(localhost:3306)")

	if !strings.Contains(got, "clientFoundRows=false") {
		t.Errorf("fallback DSN must contain clientFoundRows=false, got %s", got)
	}
	if !strings.Contains(got, "parseTime=true") {
		t.Errorf("fallback DSN must still contain parseTime=true, got %s", got)
	}
	if !strings.Contains(got, "time_zone=%27%2B00%3A00%27") {
		t.Errorf("fallback DSN must still contain the UTC time_zone pin, got %s", got)
	}
}

func TestMySQLDialect_DriverName(t *testing.T) {
	d := &mysqlDialect{}
	if got := d.DriverName(); got != "mysql" {
		t.Errorf("expected driver mysql, got %s", got)
	}
}

func TestMySQLDialect_MaxOpenConns(t *testing.T) {
	d := &mysqlDialect{}
	if got := d.MaxOpenConns(); got != 25 {
		t.Errorf("expected MaxOpenConns 25, got %d", got)
	}
}

// TestMySQLDialect_PoolSettings verifies the MySQL pool is fully tuned
// — a warm idle pool matching the open limit, and a finite
// connection lifetime that recycles connections before wait_timeout / an
// intermediary LB drops them.
func TestMySQLDialect_PoolSettings(t *testing.T) {
	d := &mysqlDialect{}
	if got := d.MaxIdleConns(); got <= 0 || got > d.MaxOpenConns() {
		t.Errorf("MaxIdleConns must be in (0, MaxOpenConns=%d], got %d", d.MaxOpenConns(), got)
	}
	if got := d.ConnMaxLifetime(); got <= 0 {
		t.Errorf("MySQL ConnMaxLifetime must be positive (finite), got %v", got)
	}
}

func TestMySQLDialect_Rebind(t *testing.T) {
	d := &mysqlDialect{}
	q := "SELECT * FROM users WHERE id = ?"
	if got := d.Rebind(q); got != q {
		t.Errorf("expected MySQL rebinding to be a no-op, got %s", got)
	}
}

func TestMySQLDialect_Migrations_NoCreateIndexIfNotExists(t *testing.T) {
	d := &mysqlDialect{}
	for _, m := range d.Migrations() {
		if strings.Contains(strings.ToUpper(m), "CREATE INDEX IF NOT EXISTS") {
			t.Errorf("MySQL migration contains unsupported CREATE INDEX IF NOT EXISTS: %s", m)
		}
	}
}

func TestMySQLDialect_Migrations_ContainInlineIndexes(t *testing.T) {
	d := &mysqlDialect{}
	all := strings.Join(d.Migrations(), "\n")
	for _, name := range []string{
		"idx_activity_logs_user_id",
		"idx_activity_logs_zone_id",
		"idx_activity_logs_zone_created",
		"idx_activity_logs_created_at",
		"idx_api_keys_key_hash",
		"idx_zone_group_members_user",
		"idx_zone_group_zones_group",
		"idx_zone_group_zones_zone",
	} {
		if !strings.Contains(all, name) {
			t.Errorf("expected inline index %s to be present in migrations", name)
		}
	}
}

// TestMySQLDialect_Migrations_ZoneCreatedIndexDesc is the regression test for
// idx_activity_logs_zone_created must be defined with DESC on
// created_at, matching the SQLite and PostgreSQL dialects. MySQL originally
// created it inline as (zone_id, created_at) without DESC; a dedicated ALTER
// migration now rebuilds it with DESC. We assert against the full joined
// migration text rather than the original CREATE TABLE because the fix is
// delivered as a new migration (editing the original would not fix existing
// databases — CREATE TABLE IF NOT EXISTS is a no-op there — and would churn
// the content-hash).
func TestMySQLDialect_Migrations_ZoneCreatedIndexDesc(t *testing.T) {
	d := &mysqlDialect{}
	all := strings.Join(d.Migrations(), "\n")
	needle := "idx_activity_logs_zone_created (zone_id, created_at DESC)"
	if !strings.Contains(all, needle) {
		t.Errorf("MySQL migrations must define idx_activity_logs_zone_created with DESC on created_at; missing %q", needle)
	}
}

// TestMySQLDialect_IsAlreadyExistsError verifies the typed-error matching that
// lets the migration runner tolerate re-running an already-applied migration
// after a content edit.
func TestMySQLDialect_IsAlreadyExistsError(t *testing.T) {
	d := &mysqlDialect{}
	codes := []struct {
		number uint16
		want   bool
	}{
		{1050, true},  // ER_TABLE_EXISTS_ERROR
		{1091, true},  // ER_CANT_DROP_FIELD_OR_KEY (DROP INDEX without IF EXISTS)
		{1060, true},  // ER_DUP_FIELDNAME
		{1061, true},  // ER_DUP_KEYNAME
		{1068, true},  // ER_MULTIPLE_PRI_KEY
		{1826, true},  // ER_DUP_FOREIGN_KEY_NAME (named FK replay)
		{1146, false}, // ER_NO_SUCH_TABLE
		{1064, false}, // ER_PARSE_ERROR
		// ER_DUP_ENTRY on a collation-tightening ALTER is a data collision,
		// never an already-applied DDL object: it must stay fatal so the
		// operator deduplicates manually instead of skipping the migration.
		{1062, false}, // ER_DUP_ENTRY
	}
	for _, c := range codes {
		err := &mysql.MySQLError{Number: c.number}
		if got := d.IsAlreadyExistsError(err); got != c.want {
			t.Errorf("IsAlreadyExistsError(code %d) = %v, want %v", c.number, got, c.want)
		}
	}
	// Wrapped error still matched via errors.As.
	wrapped := fmt.Errorf("apply migration: %w", &mysql.MySQLError{Number: 1060})
	if !d.IsAlreadyExistsError(wrapped) {
		t.Error("IsAlreadyExistsError must detect a wrapped *mysql.MySQLError")
	}
	if d.IsAlreadyExistsError(nil) {
		t.Error("IsAlreadyExistsError(nil) must be false")
	}
	if d.IsAlreadyExistsError(errors.New("connection refused")) {
		t.Error("IsAlreadyExistsError must not match unrelated errors")
	}
}

// TestMySQLDialect_IsUniqueViolation verifies the typed-error matching used
// to classify a UNIQUE-constraint violation. MySQL surfaces
// these as ER_DUP_ENTRY (1062).
func TestMySQLDialect_IsUniqueViolation(t *testing.T) {
	d := &mysqlDialect{}
	codes := []struct {
		number uint16
		want   bool
	}{
		{1062, true},  // ER_DUP_ENTRY — unique violation
		{1050, false}, // ER_TABLE_EXISTS_ERROR — DDL, not DML unique
		{1060, false}, // ER_DUP_FIELDNAME — DDL, not DML unique
		{1061, false}, // ER_DUP_KEYNAME — DDL, not DML unique
		{1146, false}, // ER_NO_SUCH_TABLE
		{1064, false}, // ER_PARSE_ERROR
	}
	for _, c := range codes {
		err := &mysql.MySQLError{Number: c.number}
		if got := d.IsUniqueViolation(err); got != c.want {
			t.Errorf("IsUniqueViolation(code %d) = %v, want %v", c.number, got, c.want)
		}
	}
	// Wrapped error still matched via errors.As.
	wrapped := fmt.Errorf("exec: %w", &mysql.MySQLError{Number: 1062})
	if !d.IsUniqueViolation(wrapped) {
		t.Error("IsUniqueViolation must detect a wrapped *mysql.MySQLError")
	}
	if d.IsUniqueViolation(nil) {
		t.Error("IsUniqueViolation(nil) must be false")
	}
	if d.IsUniqueViolation(errors.New("connection refused")) {
		t.Error("IsUniqueViolation must not match unrelated errors")
	}
}

// TestMySQLDialect_InsertIgnore_IgnoresConflictColumns verifies the contract
// from the Dialect interface: MySQL's INSERT IGNORE catches any unique
// violation, so the conflictColumns parameter is intentionally unused. The
// returned SQL must match the previous shape exactly so callers don't observe
// a behaviour change after the signature update.
func TestMySQLDialect_InsertIgnore_IgnoresConflictColumns(t *testing.T) {
	d := &mysqlDialect{}
	got := d.InsertIgnore(
		"zone_group_members",
		[]string{"group_id", "user_id"},
		// Any value here is intentionally ignored; pass a non-empty value
		// to confirm the signature accepts it without altering output.
		[]string{"group_id", "user_id"},
	)
	want := "INSERT IGNORE INTO zone_group_members (group_id, user_id) VALUES (?, ?)"
	if got != want {
		t.Errorf("got %q\nwant %q", got, want)
	}

	// And with empty conflictColumns — same output, proving the parameter
	// is purely cosmetic for MySQL.
	got = d.InsertIgnore("zone_group_members", []string{"group_id", "user_id"}, nil)
	if got != want {
		t.Errorf("empty conflictColumns must not alter MySQL output\ngot:  %q\nwant: %q", got, want)
	}
}

// TestMySQLDialect_InsertSkipDuplicate pins the FK-fatal duplicate-safe
// form: ON DUPLICATE KEY UPDATE with a self-assignment no-op turns a
// duplicate key into a no-op, but never uses INSERT IGNORE (which would
// downgrade foreign-key violations to warnings and silently accept broken
// association rows).
func TestMySQLDialect_InsertSkipDuplicate(t *testing.T) {
	d := &mysqlDialect{}
	got := d.InsertSkipDuplicate(
		"zone_group_zones",
		[]string{"group_id", "zone_id"},
		// Any value here is intentionally ignored; pass a non-empty value
		// to confirm the signature accepts it without altering output.
		[]string{"group_id", "zone_id"},
	)
	want := "INSERT INTO zone_group_zones (group_id, zone_id) VALUES (?, ?) ON DUPLICATE KEY UPDATE group_id = group_id"
	if got != want {
		t.Errorf("got %q\nwant %q", got, want)
	}
	if strings.Contains(got, "IGNORE") {
		t.Errorf("InsertSkipDuplicate must not use INSERT IGNORE (FK-fatal contract), got %q", got)
	}
}

// TestMySQLLockRetryable pins the retry decision: a timed-out attempt (0) and
// a NULL internal error are retried — the holder may legitimately still be
// migrating — while an acquired lock (1) and unexpected values are not.
func TestMySQLLockRetryable(t *testing.T) {
	tests := []struct {
		name string
		got  sql.NullInt64
		want bool
	}{
		{"acquired", sql.NullInt64{Int64: 1, Valid: true}, false},
		{"timeout_zero", sql.NullInt64{Int64: 0, Valid: true}, true},
		{"null_internal_error", sql.NullInt64{}, true},
		{"unexpected_value", sql.NullInt64{Int64: 2, Valid: true}, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := mysqlLockRetryable(tc.got); got != tc.want {
				t.Errorf("mysqlLockRetryable(%v) = %v, want %v", tc.got, got, tc.want)
			}
		})
	}
}

// TestMySQLGetLockResult covers the GET_LOCK return-value classifier that
// LockMigrations relies on. Previously only ExecContext's error was inspected,
// so a NULL (internal error) or 0 (timeout) result silently let migrations run
// without the lock.

// TestMySQLZoneLockName pins the DB-scoped named-lock derivation:
// deterministic for the same (database, zone), distinct across zones AND
// across databases sharing one MySQL server, and short enough for MySQL's
// 64-character lock-name limit. The DB-scoped name must also differ from the
// legacy unscoped name so rolling upgrades can hold both.
func TestMySQLZoneLockName(t *testing.T) {
	a1 := mysqlZoneLockName("gozone_a", "example.com.")
	a2 := mysqlZoneLockName("gozone_a", "example.com.")
	if a1 != a2 {
		t.Fatalf("zone lock name must be deterministic for the same DB and zone, got %q then %q", a1, a2)
	}
	if a1 == mysqlZoneLockName("gozone_a", "example.org.") {
		t.Fatal("different zones in the same DB must derive different lock names")
	}
	if b1 := mysqlZoneLockName("gozone_b", "example.com."); b1 == a1 {
		t.Fatalf("the same zone in different DBs (gozone_a vs gozone_b) must derive different lock names, both got %q", b1)
	}
	legacy := legacyMySQLZoneLockName("example.com.")
	if a1 == legacy {
		t.Fatalf("DB-scoped lock name must differ from the legacy unscoped name %q", legacy)
	}
	if len(legacy) > 64 {
		t.Fatalf("legacy zone lock name exceeds MySQL's 64-character limit: %d", len(legacy))
	}
	for label, name := range map[string]string{
		"scoped":           a1,
		"other DB":         mysqlZoneLockName("gozone_b", "example.com."),
		"empty DB":         mysqlZoneLockName("", "example.com."),
		"long zone":        mysqlZoneLockName("gozone_a", strings.Repeat("very-long-zone-label.", 20)+"example.com."),
		"long DB and zone": mysqlZoneLockName(strings.Repeat("db-", 40), strings.Repeat("very-long-zone-label.", 20)+"example.com."),
	} {
		if len(name) == 0 || len(name) > 64 {
			t.Errorf("%s: lock name length = %d (%q), want 1..64 chars", label, len(name), name)
		}
	}
}

// TestMySQLZoneLockNamesIncludeLegacyShim pins the rolling-upgrade lock set:
// for one zone, LockZone must acquire BOTH the legacy unscoped lock name
// (first, so old and new binaries keep mutual exclusion during a rolling
// deploy) AND the DB-scoped lock name (second, so two databases on one MySQL
// server no longer block each other once all instances are upgraded).
func TestMySQLZoneLockNamesIncludeLegacyShim(t *testing.T) {
	dialectForDB := func(t *testing.T, dbName string) *mysqlDialect {
		t.Helper()
		d := &mysqlDialect{}
		// DSN parses and stores the target database on the dialect, exactly
		// as newWithOpener configures it before LockZone can run.
		d.DSN("user:pass@tcp(localhost:3306)/" + dbName)
		return d
	}

	const zoneID = "example.com."
	dA := dialectForDB(t, "gozone_a")
	dB := dialectForDB(t, "gozone_b")

	legacy := legacyMySQLZoneLockName(zoneID)
	scopedA := mysqlZoneLockName("gozone_a", zoneID)
	scopedB := mysqlZoneLockName("gozone_b", zoneID)

	namesA := dA.zoneLockNames(zoneID)
	if len(namesA) != 2 {
		t.Fatalf("zoneLockNames must return [legacy, db-scoped], got %d names: %v", len(namesA), namesA)
	}
	if namesA[0] != legacy {
		t.Errorf("first lock name must be the legacy shim %q, got %q", legacy, namesA[0])
	}
	if namesA[1] != scopedA {
		t.Errorf("second lock name must be the DB-scoped name %q, got %q", scopedA, namesA[1])
	}
	if namesA[0] == namesA[1] {
		t.Fatalf("legacy and DB-scoped lock names must differ, both %q", namesA[0])
	}

	namesB := dB.zoneLockNames(zoneID)
	if len(namesB) != 2 {
		t.Fatalf("zoneLockNames(gozone_b) must return 2 names, got %v", namesB)
	}
	if namesB[0] != legacy {
		t.Errorf("legacy lock name must stay DB-independent for rolling-upgrade exclusion, got %q want %q", namesB[0], legacy)
	}
	if namesB[1] != scopedB {
		t.Errorf("second lock name must be the DB-scoped name %q, got %q", scopedB, namesB[1])
	}
	if namesB[1] == namesA[1] {
		t.Errorf("DB-scoped lock name must differ between gozone_a and gozone_b, both %q", namesB[1])
	}

	// A zero-value dialect (no DSN parsed yet) must still produce a valid,
	// bounded two-lock set rather than panicking or returning a >64-char name.
	for _, name := range (&mysqlDialect{}).zoneLockNames(zoneID) {
		if len(name) == 0 || len(name) > 64 {
			t.Errorf("zero-value dialect lock name %q has invalid length %d", name, len(name))
		}
	}
}

// TestMySQLIntegration_ZoneLockAcquiresLegacyAndScoped verifies on a live
// MySQL server that LockZone holds BOTH the legacy unscoped lock and the
// DB-scoped lock on its pinned session, and that release() frees both.
// Runs ONLY with GOZONE_TEST_MYSQL_DSN set (CI dbmatrix job); skips locally.
func TestMySQLIntegration_ZoneLockAcquiresLegacyAndScoped(t *testing.T) {
	dsn := skipIfNoDSN(t, "GOZONE_TEST_MYSQL_DSN")
	db := newIntegrationDB(t, "mysql", dsn)
	ctx := context.Background()

	var dbName sql.NullString
	if err := db.Conn.QueryRowContext(ctx, "SELECT DATABASE()").Scan(&dbName); err != nil {
		t.Fatalf("SELECT DATABASE(): %v", err)
	}
	if !dbName.Valid || dbName.String == "" {
		t.Fatalf("integration DSN must select a database, got %v", dbName)
	}

	const zoneID = "scoped-lock.example.com."
	legacyName := legacyMySQLZoneLockName(zoneID)
	scopedName := mysqlZoneLockName(dbName.String, zoneID)

	release, err := db.LockZone(ctx, zoneID)
	if err != nil {
		t.Fatalf("LockZone: %v", err)
	}

	probe, err := db.Conn.Conn(ctx)
	if err != nil {
		release()
		t.Fatalf("pin probe connection: %v", err)
	}
	defer probe.Close() // #nosec G104 -- best-effort cleanup

	tryProbe := func(name string) int {
		t.Helper()
		var got sql.NullInt64
		if err := probe.QueryRowContext(ctx, "SELECT GET_LOCK(?, 0)", name).Scan(&got); err != nil {
			t.Fatalf("probe GET_LOCK(%s): %v", name, err)
		}
		if !got.Valid {
			t.Fatalf("probe GET_LOCK(%s) returned NULL", name)
		}
		return int(got.Int64)
	}

	if got := tryProbe(legacyName); got != 0 {
		release()
		t.Fatalf("legacy lock %q must be held while LockZone is active, GET_LOCK(0) = %d", legacyName, got)
	}
	if got := tryProbe(scopedName); got != 0 {
		release()
		t.Fatalf("DB-scoped lock %q must be held while LockZone is active, GET_LOCK(0) = %d", scopedName, got)
	}

	release()

	for _, name := range []string{scopedName, legacyName} {
		if got := tryProbe(name); got != 1 {
			t.Fatalf("lock %q must be free after release, GET_LOCK(0) = %d", name, got)
		}
		var released sql.NullInt64
		if err := probe.QueryRowContext(ctx, "SELECT RELEASE_LOCK(?)", name).Scan(&released); err != nil || !released.Valid || released.Int64 != 1 {
			t.Fatalf("probe RELEASE_LOCK(%s) = %v, err=%v", name, released, err)
		}
	}
}

func TestMySQLGetLockResult(t *testing.T) {
	tests := []struct {
		name    string
		got     sql.NullInt64
		wantErr bool
		wantSub string
	}{
		{"acquired", sql.NullInt64{Int64: 1, Valid: true}, false, ""},
		{"timeout_zero", sql.NullInt64{Int64: 0, Valid: true}, true, "timed out"},
		{"null_internal_error", sql.NullInt64{}, true, "NULL"},
		{"unexpected_value", sql.NullInt64{Int64: 2, Valid: true}, true, "unexpected value 2"},
		{"negative_value", sql.NullInt64{Int64: -1, Valid: true}, true, "unexpected value -1"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := mysqlGetLockResult(tc.got)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error, got nil")
				}
				if !strings.Contains(err.Error(), tc.wantSub) {
					t.Errorf("error %q must contain %q", err.Error(), tc.wantSub)
				}
				return
			}
			if err != nil {
				t.Errorf("expected nil error for acquired lock, got: %v", err)
			}
		})
	}
}

// TestMySQLReleaseLockResult covers the RELEASE_LOCK return-value classifier
// that both release closures rely on. RELEASE_LOCK returns 1 only when THIS
// session released the lock; 0 (not held by this session) and NULL (unknown
// lock) are anomalies the caller must treat as an unconfirmed release and
// invalidate the pinned connection. Like mysqlGetLockResult, this is a pure
// function so the classification is unit-testable without a live MySQL.
func TestMySQLReleaseLockResult(t *testing.T) {
	tests := []struct {
		name    string
		got     sql.NullInt64
		wantErr bool
		wantSub string
	}{
		{"released", sql.NullInt64{Int64: 1, Valid: true}, false, ""},
		{"not_held_zero", sql.NullInt64{Int64: 0, Valid: true}, true, "returned 0"},
		{"null_unknown_lock", sql.NullInt64{}, true, "NULL"},
		{"unexpected_value", sql.NullInt64{Int64: 2, Valid: true}, true, "unexpected value 2"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := mysqlReleaseLockResult(tc.got)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error, got nil")
				}
				if !strings.Contains(err.Error(), tc.wantSub) {
					t.Errorf("error %q must contain %q", err.Error(), tc.wantSub)
				}
				return
			}
			if err != nil {
				t.Errorf("expected nil error for confirmed release, got: %v", err)
			}
		})
	}
}

// TestMySQLIntegration_UnconfirmedReleaseInvalidatesConn verifies the
// unconfirmed-release path against a live MySQL: after a second RELEASE_LOCK
// (which this session no longer holds, returning 0), the helper must report an
// error and mark the pinned connection bad; closing it must NOT poison the
// pool — a fresh query still gets a healthy connection. Runs ONLY in the CI
// dbmatrix job (skips locally without GOZONE_TEST_MYSQL_DSN).
func TestMySQLIntegration_UnconfirmedReleaseInvalidatesConn(t *testing.T) {
	dsn := skipIfNoDSN(t, "GOZONE_TEST_MYSQL_DSN")
	db := newIntegrationDB(t, "mysql", dsn)
	ctx := context.Background()

	conn, err := db.Conn.Conn(ctx)
	if err != nil {
		t.Fatalf("pin connection: %v", err)
	}
	const lockName = "gozone_test_unconfirmed"
	var got int
	if err := conn.QueryRowContext(ctx, "SELECT GET_LOCK(?, 1)", lockName).Scan(&got); err != nil {
		t.Fatalf("GET_LOCK: %v", err)
	}
	if got != 1 {
		t.Fatalf("GET_LOCK must return 1, got %d", got)
	}

	if err := releaseMySQLNamedLock(conn, "SELECT RELEASE_LOCK(?)", lockName); err != nil {
		t.Fatalf("first release must be confirmed, got: %v", err)
	}
	if err := releaseMySQLNamedLock(conn, "SELECT RELEASE_LOCK(?)", lockName); err == nil {
		t.Fatal("second release must fail: RELEASE_LOCK returns 0 (lock not held by this session)")
	}
	// The helper must have INVALIDATED the pinned connection, not left it
	// pool-ready: after Raw(ErrBadConn) the *sql.Conn is closed, so any
	// further use reports sql.ErrConnDone. Without this assertion the test
	// would pass even if invalidateMySQLConn were a no-op.
	if err := conn.PingContext(ctx); !errors.Is(err, sql.ErrConnDone) {
		t.Fatalf("invalidated connection must be done, got %v", err)
	}
	conn.Close() // #nosec G104 -- test cleanup; the pool discards the invalidated physical connection

	var one int
	if err := db.Conn.QueryRow("SELECT 1").Scan(&one); err != nil || one != 1 {
		t.Fatalf("pool must still serve healthy connections after invalidated Close, got one=%d err=%v", one, err)
	}
}

// TestMySQLReleaseLockDeadlineBounded verifies on a live server that a
// stalled release round trip is cut off at zoneLockReleaseTimeout (5s)
// rather than waiting out the full statement: releaseMySQLNamedLock wraps
// the deadline error, invalidates the pinned connection, and leaves the pool
// serving healthy connections. Runs in the CI dbmatrix job (skips without
// GOZONE_TEST_MYSQL_DSN); costs ~5s of SLEEP before the deadline fires.
func TestMySQLReleaseLockDeadlineBounded(t *testing.T) {
	dsn := skipIfNoDSN(t, "GOZONE_TEST_MYSQL_DSN")
	db := newIntegrationDB(t, "mysql", dsn)
	ctx := context.Background()

	conn, err := db.Conn.Conn(ctx)
	if err != nil {
		t.Fatalf("pin connection: %v", err)
	}
	const lockName = "gozone_test_release_deadline"
	var got int
	if err := conn.QueryRowContext(ctx, "SELECT GET_LOCK(?, 1)", lockName).Scan(&got); err != nil {
		t.Fatalf("GET_LOCK: %v", err)
	}
	if got != 1 {
		t.Fatalf("GET_LOCK must return 1, got %d", got)
	}

	// SLEEP(10) exceeds zoneLockReleaseTimeout (5s): without a release
	// deadline this blocks for the full 10s and then fails with "returned 0"
	// rather than context.DeadlineExceeded.
	start := time.Now()
	err = releaseMySQLNamedLock(conn, "SELECT SLEEP(10)")
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("releaseMySQLNamedLock with SLEEP(10) must fail at the release deadline")
	}
	if !strings.Contains(err.Error(), "RELEASE_LOCK failed") {
		t.Errorf("error %q must contain %q", err.Error(), "RELEASE_LOCK failed")
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("error %v must wrap context.DeadlineExceeded", err)
	}
	if elapsed < zoneLockReleaseTimeout {
		t.Errorf("release returned after %v, before the %v deadline", elapsed, zoneLockReleaseTimeout)
	}
	if elapsed >= 10*time.Second {
		t.Errorf("release blocked for %v (full SLEEP duration) instead of honoring the %v deadline", elapsed, zoneLockReleaseTimeout)
	}
	if pingErr := conn.PingContext(ctx); !errors.Is(pingErr, sql.ErrConnDone) {
		t.Fatalf("timed-out connection must be invalidated (sql.ErrConnDone), got %v", pingErr)
	}
	conn.Close() // #nosec G104 -- test cleanup; the pool discards the invalidated physical connection

	var one int
	if err := db.Conn.QueryRow("SELECT 1").Scan(&one); err != nil || one != 1 {
		t.Fatalf("pool must still serve healthy connections after deadline invalidation, got one=%d err=%v", one, err)
	}
}

// ---------------------------------------------------------------------------
// Integration tests (require GOZONE_TEST_MYSQL_DSN)
// ---------------------------------------------------------------------------

// TestMySQLIntegration_Migrations verifies that the full migration suite
// runs against a real MySQL instance.
func TestMySQLIntegration_Migrations(t *testing.T) {
	dsn := skipIfNoDSN(t, "GOZONE_TEST_MYSQL_DSN")
	db := newIntegrationDB(t, "mysql", dsn)

	var count int
	if err := db.Conn.QueryRow("SELECT COUNT(*) FROM schema_migrations").Scan(&count); err != nil {
		t.Fatalf("query schema_migrations: %v", err)
	}
	expected := len(db.dialect.Migrations())
	if count != expected {
		t.Errorf("expected %d migrations, got %d", expected, count)
	}
}

// TestMySQLIntegration_RevokeToken is a regression test:
// RevokeToken previously used "ON CONFLICT(jti) DO NOTHING" which MySQL
// rejects. The fix routes through a dialect-native upsert.
func TestMySQLIntegration_RevokeToken(t *testing.T) {
	dsn := skipIfNoDSN(t, "GOZONE_TEST_MYSQL_DSN")
	db := newIntegrationDB(t, "mysql", dsn)
	ctx := context.Background()

	// revoked_tokens.user_id is a FK -> users(id).
	uid := seedIntegrationUser(t, db, "revokemysql")
	jti := "test-jti-mysql"
	expires := time.Now().Add(1 * time.Hour)

	if err := db.RevokeToken(ctx, jti, uid, expires, time.Now()); err != nil {
		t.Fatalf("RevokeToken failed: %v", err)
	}
	revoked, err := db.IsTokenRevoked(ctx, jti)
	if err != nil {
		t.Fatalf("IsTokenRevoked: %v", err)
	}
	if !revoked {
		t.Error("expected token to be revoked")
	}
	if err := db.RevokeToken(ctx, jti, uid, expires, time.Now()); err != nil {
		t.Errorf("duplicate RevokeToken should be a no-op, got: %v", err)
	}
}

// TestMySQLIntegration_LockMigrations is a regression test:
// LockMigrations previously borrowed a different pooled connection for
// RELEASE_LOCK than GET_LOCK, making the release a silent no-op.
func TestMySQLIntegration_LockMigrations(t *testing.T) {
	dsn := skipIfNoDSN(t, "GOZONE_TEST_MYSQL_DSN")
	db := newIntegrationDB(t, "mysql", dsn)

	release1, err := db.dialect.LockMigrations(db.Conn)
	if err != nil {
		t.Fatalf("first LockMigrations: %v", err)
	}
	release1()

	release2, err := db.dialect.LockMigrations(db.Conn)
	if err != nil {
		t.Fatalf("second LockMigrations after release: %v (release was a no-op?)", err)
	}
	release2()
}

// TestMySQLIntegration_ZoneLockExclusion verifies that named zone locks are
// cluster-wide: a second DB handle cannot enter while the first holds one.
func TestMySQLIntegration_ZoneLockExclusion(t *testing.T) {
	dsn := skipIfNoDSN(t, "GOZONE_TEST_MYSQL_DSN")
	assertZoneLockExcludesSecondDB(t, "mysql", dsn)
}

// TestMySQLIntegration_PrunePasswordHistory is a regression test:
// PrunePasswordHistory previously used a bare LIMIT inside the IN-subquery,
// which MySQL rejects twice over — error 1235 ("LIMIT & IN/ALL/ANY/SOME
// subquery") and error 1093 (DELETE whose subquery reads the target table) —
// so every password change failed with a 500 once history_size > 0. The
// derived-table wrapper materializes the keep-set and runs on all dialects.
func TestMySQLIntegration_PrunePasswordHistory(t *testing.T) {
	dsn := skipIfNoDSN(t, "GOZONE_TEST_MYSQL_DSN")
	db := newIntegrationDB(t, "mysql", dsn)
	ctx := context.Background()

	uid := seedIntegrationUser(t, db, "prunemysql")

	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	defer tx.Rollback() // #nosec G104 -- read-only assertions, nothing to commit

	for i := 0; i < 5; i++ {
		if err := tx.RecordPassword(ctx, uid, fmt.Sprintf("hash-%d", i)); err != nil {
			t.Fatalf("record %d: %v", i, err)
		}
	}
	if err := tx.PrunePasswordHistory(ctx, uid, 3); err != nil {
		t.Fatalf("PrunePasswordHistory failed: %v", err)
	}
	if n, err := tx.PasswordHistoryCount(ctx, uid); err != nil || n != 3 {
		t.Errorf("expected 3 rows after prune to 3, got %d err=%v", n, err)
	}
	if err := tx.PrunePasswordHistory(ctx, uid, 10); err != nil {
		t.Fatalf("PrunePasswordHistory with limit above row count: %v", err)
	}
	if n, err := tx.PasswordHistoryCount(ctx, uid); err != nil || n != 3 {
		t.Errorf("prune above the row count must not delete anything, got %d err=%v", n, err)
	}
}

// TestMySQLIntegration_InsertIgnore verifies InsertIgnore silently skips
// a row that violates a real unique index.
func TestMySQLIntegration_InsertIgnore(t *testing.T) {
	dsn := skipIfNoDSN(t, "GOZONE_TEST_MYSQL_DSN")
	db := newIntegrationDB(t, "mysql", dsn)
	ctx := context.Background()

	_, err := db.ExecContext(ctx,
		"INSERT INTO users (username, email, password_hash, first_name, last_name, role, enabled) VALUES (?, ?, ?, '', '', 'user', 1)",
		"testuser", "test@example.com", "hash",
	)
	if err != nil {
		t.Fatalf("insert user: %v", err)
	}
	_, err = db.InsertIgnore(ctx, "users",
		[]string{"username", "email", "password_hash", "first_name", "last_name", "role", "enabled"},
		[]string{"username"},
		"testuser", "other@example.com", "hash", "", "", "user", 1,
	)
	if err != nil {
		t.Fatalf("InsertIgnore on conflict: %v", err)
	}
	var count int
	if err := db.Conn.QueryRow("SELECT COUNT(*) FROM users WHERE username = ?", "testuser").Scan(&count); err != nil {
		t.Fatalf("count: %v", err)
	}
	if count != 1 {
		t.Errorf("expected 1 user after InsertIgnore, got %d", count)
	}
}

// TestMySQLIntegration_InsertSkipDuplicate verifies the live-MySQL contract
// of InsertSkipDuplicate: a fresh insert reports RowsAffected == 1, an
// identical re-insert is a silent no-op (RowsAffected == 0, original row
// intact), and a foreign-key violation stays fatal — INSERT IGNORE would
// have downgraded it to a warning and silently accepted the broken
// association. Skips locally without GOZONE_TEST_MYSQL_DSN; runs in the CI
// dbmatrix job.
func TestMySQLIntegration_InsertSkipDuplicate(t *testing.T) {
	dsn := skipIfNoDSN(t, "GOZONE_TEST_MYSQL_DSN")
	db := newIntegrationDB(t, "mysql", dsn)
	ctx := context.Background()

	_, err := db.ExecContext(ctx,
		"INSERT INTO users (username, email, password_hash, first_name, last_name, role, enabled) VALUES (?, ?, ?, '', '', 'user', 1)",
		"skipdupuser", "skipdup@example.com", "hash",
	)
	if err != nil {
		t.Fatalf("insert user: %v", err)
	}
	var uid int64
	if err := db.Conn.QueryRow("SELECT id FROM users WHERE username = ?", "skipdupuser").Scan(&uid); err != nil {
		t.Fatalf("select user id: %v", err)
	}
	if _, err := db.ExecContext(ctx,
		"INSERT INTO zone_groups (name, description) VALUES (?, '')", "skipdup-group",
	); err != nil {
		t.Fatalf("insert group: %v", err)
	}
	var gid int64
	if err := db.Conn.QueryRow("SELECT id FROM zone_groups WHERE name = ?", "skipdup-group").Scan(&gid); err != nil {
		t.Fatalf("select group id: %v", err)
	}

	columns := []string{"group_id", "user_id"}
	conflict := []string{"group_id", "user_id"}

	// Fresh insert: exactly one row affected.
	res, err := db.InsertSkipDuplicate(ctx, "zone_group_members", columns, conflict, gid, uid)
	if err != nil {
		t.Fatalf("fresh InsertSkipDuplicate: %v", err)
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		t.Errorf("fresh insert RowsAffected = %d err=%v, want 1", n, err)
	}

	// Identical re-insert: the duplicate is a silent no-op.
	res, err = db.InsertSkipDuplicate(ctx, "zone_group_members", columns, conflict, gid, uid)
	if err != nil {
		t.Fatalf("duplicate InsertSkipDuplicate must be a no-op, got: %v", err)
	}
	if n, err := res.RowsAffected(); err != nil || n != 0 {
		t.Errorf("duplicate insert RowsAffected = %d err=%v, want 0", n, err)
	}

	// The original row is unchanged and still unique.
	var count int
	if err := db.Conn.QueryRow(
		"SELECT COUNT(*) FROM zone_group_members WHERE group_id = ? AND user_id = ?", gid, uid,
	).Scan(&count); err != nil {
		t.Fatalf("count: %v", err)
	}
	if count != 1 {
		t.Errorf("expected exactly 1 membership row after duplicate re-insert, got %d", count)
	}

	// A nonexistent parent must stay fatal: ON DUPLICATE KEY UPDATE never
	// downgrades FK violations to warnings (INSERT IGNORE would).
	if _, err := db.InsertSkipDuplicate(ctx, "zone_group_members", columns, conflict, 987654321, uid); err == nil {
		t.Error("InsertSkipDuplicate with a nonexistent group_id must fail (FK violation stays fatal)")
	}
}

// TestMySQLIntegration_MigrateIdempotent verifies that running migrate()
// twice against MySQL does not error.
func TestMySQLIntegration_MigrateIdempotent(t *testing.T) {
	dsn := skipIfNoDSN(t, "GOZONE_TEST_MYSQL_DSN")
	db := newIntegrationDB(t, "mysql", dsn)
	if err := db.migrate(); err != nil {
		t.Fatalf("second migrate: %v", err)
	}
}

// dropAllTablesMySQL removes every user-created table in the current
// database so migrations run from a clean slate.
func dropAllTablesMySQL(t *testing.T, conn *sql.DB) {
	t.Helper()
	rows, err := conn.Query("SELECT table_name FROM information_schema.tables WHERE table_schema = DATABASE()")
	if err != nil {
		t.Fatalf("query tables: %v", err)
	}
	var tables []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			rows.Close()
			t.Fatalf("scan: %v", err)
		}
		tables = append(tables, name)
	}
	rows.Close()
	if len(tables) == 0 {
		return
	}
	if _, err := conn.Exec("SET FOREIGN_KEY_CHECKS = 0"); err != nil {
		t.Fatalf("disable FK: %v", err)
	}
	for _, tbl := range tables {
		if _, err := conn.Exec(fmt.Sprintf("DROP TABLE IF EXISTS `%s`", tbl)); err != nil {
			t.Fatalf("drop table %s: %v", tbl, err)
		}
	}
	if _, err := conn.Exec("SET FOREIGN_KEY_CHECKS = 1"); err != nil {
		t.Fatalf("enable FK: %v", err)
	}
}

// TestMySQLIntegration_HitRateLimit exercises the atomic upsert against a
// real MySQL: the single-statement ON DUPLICATE KEY UPDATE replaces the
// former INSERT IGNORE + UPDATE pair whose interleaved shared/exclusive
// locks could deadlock under load (the limiter then failed open).
func TestMySQLIntegration_HitRateLimit(t *testing.T) {
	dsn := skipIfNoDSN(t, "GOZONE_TEST_MYSQL_DSN")
	db := newIntegrationDB(t, "mysql", dsn)
	ctx := context.Background()

	window := time.Now().UTC().Truncate(time.Minute)
	key := "itest:mysql:hit"
	for i := 1; i <= 3; i++ {
		allowed, err := db.HitRateLimit(ctx, key, window, 3)
		if err != nil {
			t.Fatalf("hit %d: %v", i, err)
		}
		if !allowed {
			t.Fatalf("hit %d must be allowed under limit 3", i)
		}
	}
	if allowed, err := db.HitRateLimit(ctx, key, window, 3); err != nil || allowed {
		t.Errorf("hit 4 must be blocked (err=%v allowed=%v)", err, allowed)
	}
	// A different window resets the budget.
	if allowed, err := db.HitRateLimit(ctx, key, window.Add(time.Minute), 3); err != nil || !allowed {
		t.Errorf("new window must be allowed (err=%v allowed=%v)", err, allowed)
	}
}

// TestMySQLIntegration_APIKeyScopeColumnBackfill verifies the scoped-API-key
// migration on MySQL: the scope column exists and an INSERT that omits it
// reads back the DEFAULT 'api:write' (the pre-migration key backfill).
func TestMySQLIntegration_APIKeyScopeColumnBackfill(t *testing.T) {
	dsn := skipIfNoDSN(t, "GOZONE_TEST_MYSQL_DSN")
	db := newIntegrationDB(t, "mysql", dsn)

	uid := seedIntegrationUser(t, db, "scopemysql")

	if _, err := db.Conn.Exec(
		"INSERT INTO api_keys (user_id, key_hash) VALUES (?, ?)", uid, "hash-no-scope",
	); err != nil {
		t.Fatalf("insert api key without scope: %v", err)
	}

	var scope string
	if err := db.Conn.QueryRow(
		"SELECT scope FROM api_keys WHERE key_hash = 'hash-no-scope'",
	).Scan(&scope); err != nil {
		t.Fatalf("select scope: %v", err)
	}
	if scope != "api:write" {
		t.Errorf("expected scope default 'api:write', got %q", scope)
	}
}

// TestMySQLDialect_RevokeTokenUpsertSQL pins the exact native upsert behind
// RevokeToken: one atomic INSERT ... ON DUPLICATE KEY UPDATE whose LEAST()
// keeps the EARLIEST revoked_at on conflict. A logout or policy denial
// landing inside the refresh grace window pulls revoked_at back to now, and
// a later in-flight refresh re-asserting now+60s must not push it out again.
//
// RED-COMPILE: RevokeTokenUpsert does not exist on the dialect yet.
func TestMySQLDialect_RevokeTokenUpsertSQL(t *testing.T) {
	d := &mysqlDialect{}
	want := "INSERT INTO revoked_tokens (jti, user_id, expires_at, revoked_at) VALUES (?, ?, ?, ?) " +
		"ON DUPLICATE KEY UPDATE revoked_at = LEAST(revoked_tokens.revoked_at, VALUES(revoked_at))"
	if got := d.RevokeTokenUpsert(); got != want {
		t.Errorf("RevokeTokenUpsert =\n%s\nwant:\n%s", got, want)
	}
}

// ---------------------------------------------------------------------------
// Security-identifier collation tests (live MySQL/MariaDB)
// ---------------------------------------------------------------------------

// mysqlPrefixDialect replays only the migrations preceding the final
// security-identifier collation migration, simulating a database last
// migrated by the previous binary.
type mysqlPrefixDialect struct {
	mysqlDialect
	migrations []string
}

func (d *mysqlPrefixDialect) Migrations() []string { return d.migrations }

// mysqlCollationTestTarget resolves the live MySQL/MariaDB server for the
// security-identifier collation tests, mirroring newTestDB's matrix detection
// (GOZONE_TEST_DB_DRIVER/GOZONE_TEST_DB_DSN) and falling back to the legacy
// GOZONE_TEST_MYSQL_DSN integration variable. matrix reports whether the
// target came from the matrix variables (per-test database) or the legacy
// shared integration DSN.
func mysqlCollationTestTarget(t *testing.T) (driver, dsn string, matrix bool) {
	t.Helper()
	driver = os.Getenv("GOZONE_TEST_DB_DRIVER")
	dsn = os.Getenv("GOZONE_TEST_DB_DSN")
	if (driver == "mysql" || driver == "mariadb") && dsn != "" {
		return driver, dsn, true
	}
	return "mysql", skipIfNoDSN(t, "GOZONE_TEST_MYSQL_DSN"), false
}

// newMySQLCollationDB opens a live MySQL/MariaDB database for the collation
// tests, either fully migrated or untouched (runMigrations=false). Matrix
// runs get a uniquely named per-test database dropped on cleanup (like
// newLiveTestDB); legacy GOZONE_TEST_MYSQL_DSN runs reset the shared
// integration database like newIntegrationDB.
func newMySQLCollationDB(t *testing.T, runMigrations bool) *DB {
	t.Helper()
	driver, dsn, matrix := mysqlCollationTestTarget(t)
	open := New
	if !runMigrations {
		open = NewWithoutMigrations
	}

	if matrix {
		// Same provisioning as the dialect matrix (unique database,
		// create/drop cleanup), with the caller's open step (migrated or
		// NewWithoutMigrations).
		return newLiveTestDBOpen(t, driver, dsn, open)
	}

	rawConn, err := sql.Open("mysql", (&mysqlDialect{}).DSN(dsn))
	if err != nil {
		t.Fatalf("open raw mysql: %v", err)
	}
	dropAllTablesMySQL(t, rawConn)
	if err := rawConn.Close(); err != nil {
		t.Fatalf("close raw conn: %v", err)
	}
	db, err := open(&config.DatabaseConfig{Driver: "mysql", DSN: dsn})
	if err != nil {
		t.Fatalf("open mysql integration database: %v", err)
	}
	t.Cleanup(func() { db.Close() }) // #nosec G104
	return db
}

func assertMigrationRowCount(t *testing.T, db *DB, want int) {
	t.Helper()
	var count int
	if err := db.Conn.QueryRow("SELECT COUNT(*) FROM schema_migrations").Scan(&count); err != nil {
		t.Fatalf("count schema_migrations: %v", err)
	}
	if count != want {
		t.Errorf("schema_migrations row count = %d, want %d", count, want)
	}
}

func assertMigrationVersionRecorded(t *testing.T, db *DB, version string, want bool) {
	t.Helper()
	var count int
	if err := db.Conn.QueryRow("SELECT COUNT(*) FROM schema_migrations WHERE version = ?", version).Scan(&count); err != nil {
		t.Fatalf("query schema_migrations for %s: %v", version, err)
	}
	if got := count > 0; got != want {
		t.Errorf("migration %s recorded = %v, want %v", version, got, want)
	}
}

func assertIdentitySubjects(t *testing.T, db *DB, issuer string, want map[string]int) {
	t.Helper()
	for subject, count := range want {
		var got int
		if err := db.Conn.QueryRow(
			"SELECT COUNT(*) FROM external_identities WHERE issuer = ? AND subject = ?", issuer, subject,
		).Scan(&got); err != nil {
			t.Fatalf("count identity (%q, %q): %v", issuer, subject, err)
		}
		if got != count {
			t.Errorf("identity (%q, %q) count = %d, want %d", issuer, subject, got, count)
		}
	}
}

// assertMySQLSecurityCollations verifies through information_schema.COLUMNS
// that every security-identifier column uses utf8mb4_bin and that
// users.email_lc remains a STORED generated column over LOWER(email).
func assertMySQLSecurityCollations(t *testing.T, db *DB) {
	t.Helper()
	rows, err := db.Conn.Query(`
		SELECT TABLE_NAME, COLUMN_NAME, COLLATION_NAME, EXTRA, GENERATION_EXPRESSION
		FROM information_schema.COLUMNS
		WHERE TABLE_SCHEMA = DATABASE()
		  AND ((TABLE_NAME = 'external_identities' AND COLUMN_NAME IN ('issuer', 'subject'))
		    OR (TABLE_NAME = 'zone_groups' AND COLUMN_NAME = 'name')
		    OR (TABLE_NAME = 'users' AND COLUMN_NAME IN ('email', 'email_lc')))`)
	if err != nil {
		t.Fatalf("query information_schema.COLUMNS: %v", err)
	}
	defer rows.Close()

	type columnInfo struct {
		collation  sql.NullString
		extra      string
		generation sql.NullString
	}
	got := map[string]columnInfo{}
	for rows.Next() {
		var table, column string
		var info columnInfo
		if err := rows.Scan(&table, &column, &info.collation, &info.extra, &info.generation); err != nil {
			t.Fatalf("scan column: %v", err)
		}
		got[table+"."+column] = info
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("rows err: %v", err)
	}

	want := []string{
		"external_identities.issuer",
		"external_identities.subject",
		"zone_groups.name",
		"users.email",
		"users.email_lc",
	}
	for _, key := range want {
		info, ok := got[key]
		if !ok {
			t.Errorf("column %s missing from information_schema.COLUMNS", key)
			continue
		}
		if !info.collation.Valid || info.collation.String != "utf8mb4_bin" {
			t.Errorf("%s COLLATION_NAME = %q (valid=%v), want utf8mb4_bin", key, info.collation.String, info.collation.Valid)
		}
	}
	if info, ok := got["users.email_lc"]; ok {
		extra := strings.ToUpper(info.extra)
		if !strings.Contains(extra, "STORED") || !strings.Contains(extra, "GENERATED") {
			t.Errorf("users.email_lc EXTRA = %q, want STORED GENERATED", info.extra)
		}
		// MySQL and MariaDB format GENERATION_EXPRESSION differently
		// (backticks, case, whitespace): normalize before comparing.
		expr := strings.ToLower(info.generation.String)
		expr = strings.ReplaceAll(expr, "`", "")
		expr = strings.Join(strings.Fields(expr), "")
		if expr != "lower(email)" {
			t.Errorf("users.email_lc GENERATION_EXPRESSION = %q (normalized %q), want LOWER(email)", info.generation.String, expr)
		}
	}
}

// TestMySQLIntegration_SecurityIdentifierCollations verifies on a fully
// migrated live server that every security-identifier column uses
// utf8mb4_bin and users.email_lc remains a STORED generated LOWER(email).
func TestMySQLIntegration_SecurityIdentifierCollations(t *testing.T) {
	db := newMySQLCollationDB(t, true)
	assertMySQLSecurityCollations(t, db)
}

// TestMySQLIntegration_SecurityIdentifierCollationUpgrade exercises the
// fail-closed rollout of the trailing security-identifier collation migration
// on a populated pre-migration database:
//   - MySQL 8 (NO PAD utf8mb4_0900_ai_ci): "bob" and "bob " coexist before the
//     migration; applying the new entry fails with ER_DUP_ENTRY (1062), records
//     no version, and leaves both rows intact. After manual dedupe, re-running
//     migrate() applies the entry and a further run is a steady-state no-op.
//   - MySQL 5.7 / MariaDB (PAD SPACE default): the colliding pair already
//     violates the pre-migration UNIQUE key, so that seed is skipped and the
//     remaining upgrade/no-op flow runs on non-colliding rows.
func TestMySQLIntegration_SecurityIdentifierCollationUpgrade(t *testing.T) {
	db := newMySQLCollationDB(t, false)
	ctx := context.Background()

	all := (&mysqlDialect{}).Migrations()
	if len(all) < 2 {
		t.Fatalf("expected non-empty migration history, got %d", len(all))
	}
	prefix := all[:len(all)-1]
	last := all[len(all)-1]

	db.dialect = &mysqlPrefixDialect{migrations: prefix}
	if err := db.migrate(); err != nil {
		t.Fatalf("apply migration prefix: %v", err)
	}
	assertMigrationRowCount(t, db, len(prefix))

	userA := seedIntegrationUser(t, db, "coll_a")
	userB := seedIntegrationUser(t, db, "coll_b")
	const issuer = "https://idp.example"
	if _, err := db.ExecContext(ctx,
		"INSERT INTO external_identities (user_id, issuer, subject) VALUES (?, ?, ?)", userA, issuer, "bob"); err != nil {
		t.Fatalf("seed subject bob: %v", err)
	}

	// Detect NO PAD vs PAD SPACE by attempting the trailing-space seed (the
	// PAD_ATTRIBUTE column of information_schema.COLLATIONS does not exist on
	// MySQL 5.7 / MariaDB).
	_, err := db.ExecContext(ctx,
		"INSERT INTO external_identities (user_id, issuer, subject) VALUES (?, ?, ?)", userB, issuer, "bob ")
	noPadPair := err == nil
	if err != nil {
		var myErr *mysql.MySQLError
		if !errors.As(err, &myErr) || myErr.Number != mysqlUniqueViolationNumber {
			t.Fatalf("seed trailing-space subject: unexpected error %v", err)
		}
		t.Logf("pre-migration collation is PAD SPACE (1062 on trailing-space seed); skipping colliding pair")
		if _, err := db.ExecContext(ctx,
			"INSERT INTO external_identities (user_id, issuer, subject) VALUES (?, ?, ?)", userB, issuer, "alice"); err != nil {
			t.Fatalf("seed non-colliding subject alice: %v", err)
		}
	}

	// Only the new migration entry is still unrecorded, so migrate() runs
	// exactly that entry through the non-atomic apply-then-record path.
	db.dialect = &mysqlDialect{}
	err = db.migrate()
	if !noPadPair {
		if err != nil {
			t.Fatalf("apply collation migration on non-colliding data: %v", err)
		}
	} else {
		var myErr *mysql.MySQLError
		if !errors.As(err, &myErr) || myErr.Number != mysqlUniqueViolationNumber {
			t.Fatalf("expected *mysql.MySQLError 1062 from trailing-space collision, got: %v", err)
		}
		assertMigrationRowCount(t, db, len(prefix))
		assertMigrationVersionRecorded(t, db, migrationVersion(last), false)
		assertIdentitySubjects(t, db, issuer, map[string]int{"bob": 1, "bob ": 1})

		// Runbook remediation: the operator resolves the collision manually
		// (keyed by user_id so the cleanup never depends on pad semantics).
		if _, err := db.ExecContext(ctx,
			"DELETE FROM external_identities WHERE user_id = ?", userB); err != nil {
			t.Fatalf("dedupe trailing-space identity: %v", err)
		}
		if err := db.migrate(); err != nil {
			t.Fatalf("re-run collation migration after dedupe: %v", err)
		}
	}

	assertMigrationRowCount(t, db, len(all))
	assertMigrationVersionRecorded(t, db, migrationVersion(last), true)
	assertMySQLSecurityCollations(t, db)
	if noPadPair {
		assertIdentitySubjects(t, db, issuer, map[string]int{"bob": 1})
	} else {
		assertIdentitySubjects(t, db, issuer, map[string]int{"bob": 1, "alice": 1})
	}

	// Steady-state restart is a no-op.
	if err := db.migrate(); err != nil {
		t.Fatalf("steady-state migrate: %v", err)
	}
	assertMigrationRowCount(t, db, len(all))
}
