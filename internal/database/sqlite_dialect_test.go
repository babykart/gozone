package database

import (
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/babykart/gozone/internal/config"
)

func TestSQLiteDialect_DriverName(t *testing.T) {
	d := &sqliteDialect{}
	if got := d.DriverName(); got != "sqlite3" {
		t.Errorf("expected driver sqlite3, got %s", got)
	}
}

// TestSQLiteDSNDir covers the directory resolution for plain paths and
// "file:" URI DSNs: only the path component may feed filepath.Dir — the
// scheme, query and fragment must not create bogus directory trees.
func TestSQLiteDSNDir(t *testing.T) {
	tests := []struct {
		dsn  string
		want string
	}{
		{"/var/lib/gozone/gozone.db", "/var/lib/gozone"},
		{"data/gozone.db", "data"},
		{"./gozone.db", "."},
		{":memory:", "."},
		{"gozone.db", "."},
		// URI forms: scheme, query and fragment are stripped; only the
		// real target directory remains.
		{"file:/var/lib/gozone/gozone.db", "/var/lib/gozone"},
		{"file:///var/lib/gozone/gozone.db", "/var/lib/gozone"},
		{"file://localhost/var/lib/gozone/gozone.db", "/var/lib/gozone"},
		{"file:data/gozone.db?cache=shared", "data"},
		{"file:/var/lib/gozone/gozone.db?_journal_mode=WAL&_busy_timeout=5000", "/var/lib/gozone"},
		{"file:/var/lib/gozone/go zone.db#fragment", "/var/lib/gozone"},
		// Non-local authority and a bare "file:" name nothing to create.
		{"file://dbserver.example/var/gozone.db", ""},
		{"file:", "."},
	}
	for _, tc := range tests {
		if got := sqliteDSNDir(tc.dsn); got != tc.want {
			t.Errorf("sqliteDSNDir(%q) = %q, want %q", tc.dsn, got, tc.want)
		}
	}
}

// TestNew_SQLiteFileURICreatesTargetDirectory is the URI-directory
// regression: a "file:" URI DSN must have its real target directory created
// (not a bogus "file:..." tree in the working directory), even from a
// non-writable working directory.
func TestNew_SQLiteFileURICreatesTargetDirectory(t *testing.T) {
	target := filepath.Join(t.TempDir(), "nested", "dir", "gozone.db")

	// Non-writable working directory: the old filepath.Dir(DSN) behaviour
	// tried to create the "file:" tree here and failed startup.
	cwd := t.TempDir()
	if err := os.Chmod(cwd, 0o500); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	prev, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	if err := os.Chdir(cwd); err != nil {
		t.Fatalf("chdir: %v", err)
	}
	defer os.Chdir(prev) // #nosec G104 -- test cleanup

	db, err := New(&config.DatabaseConfig{Driver: "sqlite3", DSN: "file:" + target})
	if err != nil {
		t.Fatalf("New with a file: URI DSN from a non-writable cwd: %v", err)
	}
	db.Close()

	if _, err := os.Stat(target); err != nil {
		t.Errorf("database file must exist at the URI target: %v", err)
	}
	// No bogus "file:" tree in the working directory.
	if entries, _ := os.ReadDir(cwd); len(entries) != 0 {
		t.Errorf("working directory must stay empty, got %d entries", len(entries))
	}
}

// TestNew_SQLitePlainPathStillCreatesDirectory is the positive control for
// plain relative paths: the target directory is still created.
func TestNew_SQLitePlainPathStillCreatesDirectory(t *testing.T) {
	base := t.TempDir()
	prev, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	if err := os.Chdir(base); err != nil {
		t.Fatalf("chdir: %v", err)
	}
	defer os.Chdir(prev) // #nosec G104 -- test cleanup

	db, err := New(&config.DatabaseConfig{Driver: "sqlite3", DSN: "data/gozone.db"})
	if err != nil {
		t.Fatalf("New with a plain relative path: %v", err)
	}
	db.Close()
	if _, err := os.Stat(filepath.Join(base, "data", "gozone.db")); err != nil {
		t.Errorf("database file must exist under the created directory: %v", err)
	}
}

// TestSQLiteDialect_DSN_Pragmas verifies the DSN carries the three deployment
// pragmas: WAL (readers never block the writer, also across processes — the
// recovery CLI opens the same file as a running server), foreign-key
// enforcement (parity with MySQL/PostgreSQL defaults) and a busy timeout so
// transient cross-process writer contention waits instead of failing with an
// immediate SQLITE_BUSY.
func TestSQLiteDialect_DSN_Pragmas(t *testing.T) {
	d := &sqliteDialect{}

	mem := d.DSN(":memory:")
	for _, want := range []string{"_journal_mode=WAL", "_foreign_keys=on", "_busy_timeout=5000"} {
		if !strings.Contains(mem, want) {
			t.Errorf(":memory: DSN missing %s: %s", want, mem)
		}
	}

	file := d.DSN("file:/var/lib/gozone/gozone.db")
	for _, want := range []string{"_journal_mode=WAL", "_foreign_keys=on", "_busy_timeout=5000"} {
		if !strings.Contains(file, want) {
			t.Errorf("file DSN missing %s: %s", want, file)
		}
	}
	if !strings.Contains(file, "/var/lib/gozone/gozone.db") {
		t.Errorf("file DSN must preserve the path: %s", file)
	}
}

// TestSQLiteDialect_DSN_OverridesCallerPragmas pins that the correctness
// pragmas are not tuning knobs: a DSN that arrives with different values gets
// them overwritten rather than honoured, whether spelled with the canonical
// key or one of the driver's documented aliases (_journal, _fk, _timeout).
func TestSQLiteDialect_DSN_OverridesCallerPragmas(t *testing.T) {
	d := &sqliteDialect{}
	cases := []struct {
		name    string
		in      string
		want    []string
		notWant []string
	}{
		{
			name:    "canonical keys",
			in:      "file:/tmp/gozone.db?_journal_mode=DELETE&_busy_timeout=0",
			want:    []string{"_journal_mode=WAL", "_busy_timeout=5000"},
			notWant: []string{"DELETE", "_busy_timeout=0"},
		},
		{
			name:    "foreign keys alias",
			in:      "file:/tmp/gozone.db?_fk=0",
			want:    []string{"_foreign_keys=on"},
			notWant: []string{"_fk=0", "_fk="},
		},
		{
			name:    "journal mode alias",
			in:      "file:/tmp/gozone.db?_journal=DELETE",
			want:    []string{"_journal_mode=WAL"},
			notWant: []string{"_journal=DELETE", "DELETE", "_journal="},
		},
		{
			name: "busy timeout alias",
			in:   "file:/tmp/gozone.db?_timeout=1",
			want: []string{"_busy_timeout=5000"},
			// "_timeout=" alone would also match the tail of "_busy_timeout=".
			notWant: []string{"_timeout=1", "?_timeout=", "&_timeout="},
		},
		{
			name:    "all aliases mixed",
			in:      "file:/tmp/gozone.db?_fk=0&_journal=DELETE&_timeout=1",
			want:    []string{"_foreign_keys=on", "_journal_mode=WAL", "_busy_timeout=5000"},
			notWant: []string{"_fk=", "_journal=", "DELETE", "_timeout=1", "?_timeout=", "&_timeout="},
		},
		{
			name:    "other params preserved",
			in:      "file:/tmp/gozone.db?_fk=0&cache=shared",
			want:    []string{"cache=shared", "_foreign_keys=on"},
			notWant: []string{"_fk=0", "_fk="},
		},
		{
			// The driver parses the parameter list with url.ParseQuery, which
			// percent-decodes KEYS: an encoded pragma spelling must hit the
			// drop-list too, or it survives and wins over the appended
			// pragma.
			name:    "encoded fk alias key",
			in:      "file:/tmp/gozone.db?%5Ffk=0",
			want:    []string{"_foreign_keys=on"},
			notWant: []string{"%5Ffk=0"},
		},
		{
			name:    "encoded journal alias key",
			in:      "file:/tmp/gozone.db?%5Fjournal=DELETE",
			want:    []string{"_journal_mode=WAL"},
			notWant: []string{"%5Fjournal=", "DELETE"},
		},
		{
			name:    "encoded canonical key",
			in:      "file:/tmp/gozone.db?%5Fjournal%5Fmode=DELETE",
			want:    []string{"_journal_mode=WAL"},
			notWant: []string{"%5Fjournal", "DELETE"},
		},
		{
			name:    "encoded key with plain alias preserved sibling",
			in:      "file:/tmp/gozone.db?%5Ftimeout=1&cache=shared",
			want:    []string{"cache=shared", "_busy_timeout=5000"},
			notWant: []string{"%5Ftimeout=", "1&cache"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := d.DSN(tc.in)
			if !strings.HasPrefix(got, "file:/tmp/gozone.db?") {
				t.Fatalf("path must be preserved, got %s", got)
			}
			for _, want := range tc.want {
				if !strings.Contains(got, want) {
					t.Errorf("DSN missing %s: %s", want, got)
				}
			}
			for _, notWant := range tc.notWant {
				if strings.Contains(got, notWant) {
					t.Errorf("DSN must not contain %q: %s", notWant, got)
				}
			}
		})
	}
}

// TestSQLiteDialect_DSN_AliasPragmasEnforcedOnOpen opens a real SQLite
// database whose caller DSN carries the driver's alias spellings with
// weakening values, and verifies the live connection still enforces the
// correctness pragmas (foreign_keys on, WAL journal, 5000ms busy timeout).
func TestSQLiteDialect_DSN_AliasPragmasEnforcedOnOpen(t *testing.T) {
	dsn := "file:" + filepath.Join(t.TempDir(), "gozone.db") + "?_fk=0&_journal=DELETE&_timeout=1"
	db, err := New(&config.DatabaseConfig{Driver: "sqlite3", DSN: dsn})
	if err != nil {
		t.Fatalf("New with alias pragma DSN: %v", err)
	}
	defer db.Close()

	var fkEnabled int
	if err := db.Conn.QueryRow("PRAGMA foreign_keys").Scan(&fkEnabled); err != nil {
		t.Fatalf("query foreign_keys: %v", err)
	}
	if fkEnabled != 1 {
		t.Errorf("PRAGMA foreign_keys = %d, want 1 (_fk=0 must be stripped)", fkEnabled)
	}

	var journalMode string
	if err := db.Conn.QueryRow("PRAGMA journal_mode").Scan(&journalMode); err != nil {
		t.Fatalf("query journal_mode: %v", err)
	}
	if !strings.EqualFold(journalMode, "wal") {
		t.Errorf("PRAGMA journal_mode = %q, want wal (_journal=DELETE must be stripped)", journalMode)
	}

	var busyTimeout int
	if err := db.Conn.QueryRow("PRAGMA busy_timeout").Scan(&busyTimeout); err != nil {
		t.Fatalf("query busy_timeout: %v", err)
	}
	if busyTimeout != 5000 {
		t.Errorf("PRAGMA busy_timeout = %d, want 5000 (_timeout=1 must be stripped)", busyTimeout)
	}

	// A child referencing a parent row must be removed when the parent is
	// deleted (ON DELETE CASCADE), and a child without a parent must fail.
	var userID int64
	if err := db.Conn.QueryRow(
		`INSERT INTO users (username, email, password_hash) VALUES ('fkparent', 'fkparent@example.com', 'x') RETURNING id`,
	).Scan(&userID); err != nil {
		t.Fatalf("insert parent user: %v", err)
	}
	if _, err := db.Conn.Exec(
		`INSERT INTO api_keys (user_id, key_hash) VALUES (?, 'fk-child-hash')`, userID,
	); err != nil {
		t.Fatalf("insert child api_key: %v", err)
	}
	if _, err := db.Conn.Exec(`DELETE FROM users WHERE id = ?`, userID); err != nil {
		t.Fatalf("delete parent user: %v", err)
	}
	var childCount int
	if err := db.Conn.QueryRow(
		`SELECT COUNT(*) FROM api_keys WHERE key_hash = 'fk-child-hash'`,
	).Scan(&childCount); err != nil {
		t.Fatalf("count child api_keys: %v", err)
	}
	if childCount != 0 {
		t.Errorf("ON DELETE CASCADE left %d orphan api_keys rows", childCount)
	}

	if _, err := db.Conn.Exec(
		`INSERT INTO api_keys (user_id, key_hash) VALUES (999999, 'fk-orphan-hash')`,
	); err == nil {
		t.Error("inserting an api_key without a parent user must fail with a foreign-key violation")
	} else if !strings.Contains(err.Error(), "FOREIGN KEY constraint failed") {
		t.Errorf("expected FOREIGN KEY constraint failed, got %v", err)
	}
}

// TestSQLiteDialect_DSN_EncodedAliasPragmasEnforcedOnOpen mirrors the alias
// live-open proof with PERCENT-ENCODED pragma keys: the driver decodes keys
// via url.ParseQuery, so an encoded spelling must be stripped too or the
// bypass survives end-to-end.
func TestSQLiteDialect_DSN_EncodedAliasPragmasEnforcedOnOpen(t *testing.T) {
	dsn := "file:" + filepath.Join(t.TempDir(), "gozone.db") + "?%5Ffk=0&%5Fjournal=DELETE&%5Ftimeout=1"
	db, err := New(&config.DatabaseConfig{Driver: "sqlite3", DSN: dsn})
	if err != nil {
		t.Fatalf("New with encoded alias pragma DSN: %v", err)
	}
	defer db.Close()

	var fkEnabled int
	if err := db.Conn.QueryRow("PRAGMA foreign_keys").Scan(&fkEnabled); err != nil {
		t.Fatalf("query foreign_keys: %v", err)
	}
	if fkEnabled != 1 {
		t.Errorf("PRAGMA foreign_keys = %d, want 1 (%%5Ffk=0 must be decoded and stripped)", fkEnabled)
	}

	var journalMode string
	if err := db.Conn.QueryRow("PRAGMA journal_mode").Scan(&journalMode); err != nil {
		t.Fatalf("query journal_mode: %v", err)
	}
	if !strings.EqualFold(journalMode, "wal") {
		t.Errorf("PRAGMA journal_mode = %q, want wal (%%5Fjournal=DELETE must be decoded and stripped)", journalMode)
	}

	var busyTimeout int
	if err := db.Conn.QueryRow("PRAGMA busy_timeout").Scan(&busyTimeout); err != nil {
		t.Fatalf("query busy_timeout: %v", err)
	}
	if busyTimeout != 5000 {
		t.Errorf("PRAGMA busy_timeout = %d, want 5000 (%%5Ftimeout=1 must be decoded and stripped)", busyTimeout)
	}
}

func TestSQLiteDialect_MaxOpenConns(t *testing.T) {
	d := &sqliteDialect{}
	if got := d.MaxOpenConns(); got <= 0 {
		t.Errorf("expected positive MaxOpenConns, got %d", got)
	}
}

// TestSQLiteDialect_PoolSettings verifies the SQLite pool is tuned for its
// single serialized connection: idle matches open (keep the lone conn warm)
// and the connection lifetime is unlimited (no proxy to drop a local file
// connection).
func TestSQLiteDialect_PoolSettings(t *testing.T) {
	d := &sqliteDialect{}
	if got := d.MaxIdleConns(); got != d.MaxOpenConns() {
		t.Errorf("MaxIdleConns %d must match MaxOpenConns %d for SQLite", got, d.MaxOpenConns())
	}
	if got := d.ConnMaxLifetime(); got != 0 {
		t.Errorf("SQLite ConnMaxLifetime must be 0 (unlimited), got %v", got)
	}
}

func TestSQLiteDialect_Rebind(t *testing.T) {
	d := &sqliteDialect{}
	q := "SELECT * FROM users WHERE id = ?"
	if got := d.Rebind(q); got != q {
		t.Errorf("expected SQLite rebinding to be a no-op, got %q", got)
	}
}

// TestSQLiteDialect_InsertIgnore_IgnoresConflictColumns verifies the contract
// from the Dialect interface: SQLite's INSERT OR IGNORE catches any unique
// violation, so the conflictColumns parameter is intentionally unused. The
// returned SQL must match the previous shape exactly so callers don't observe
// a behaviour change after the signature update.
func TestSQLiteDialect_InsertIgnore_IgnoresConflictColumns(t *testing.T) {
	d := &sqliteDialect{}
	got := d.InsertIgnore(
		"zone_group_members",
		[]string{"group_id", "user_id"},
		[]string{"group_id", "user_id"},
	)
	want := "INSERT OR IGNORE INTO zone_group_members (group_id, user_id) VALUES (?, ?)"
	if got != want {
		t.Errorf("got %q\nwant %q", got, want)
	}

	// And with empty conflictColumns — same output, proving the parameter
	// is purely cosmetic for SQLite.
	got = d.InsertIgnore("zone_group_members", []string{"group_id", "user_id"}, nil)
	if got != want {
		t.Errorf("empty conflictColumns must not alter SQLite output\ngot:  %q\nwant: %q", got, want)
	}
}

// TestSQLiteDialect_InsertSkipDuplicate pins the skip-duplicate form: it
// reuses INSERT OR IGNORE, whose conflict resolution only suppresses
// UNIQUE/PRIMARY-KEY violations — foreign-key, CHECK and conversion errors
// still fail the statement.
func TestSQLiteDialect_InsertSkipDuplicate(t *testing.T) {
	d := &sqliteDialect{}
	columns := []string{"group_id", "user_id"}
	got := d.InsertSkipDuplicate("zone_group_members", columns, columns)
	want := "INSERT OR IGNORE INTO zone_group_members (group_id, user_id) VALUES (?, ?)"
	if got != want {
		t.Errorf("got %q\nwant %q", got, want)
	}
	if got != d.InsertIgnore("zone_group_members", columns, columns) {
		t.Error("InsertSkipDuplicate must reuse the InsertIgnore SQL on SQLite")
	}
}

func TestSQLiteDialect_Migrations_NoDoubleOnConflict(t *testing.T) {
	// Defence against a regression on the SQLite side: a future contributor
	// must not "fix" SQLite by adding an ON CONFLICT clause (that's Postgres
	// syntax and would break SQLite). The INSERT OR IGNORE form catches all
	// unique violations without needing an explicit conflict target.
	d := &sqliteDialect{}
	for _, m := range d.Migrations() {
		if strings.Contains(strings.ToUpper(m), "ON CONFLICT") {
			t.Errorf("SQLite migration must not contain ON CONFLICT: %s", m)
		}
	}
}

// TestSQLiteDialect_IsAlreadyExistsError verifies the message-text matching
// that lets the migration runner tolerate re-running an already-applied
// migration after a content edit.
func TestSQLiteDialect_IsAlreadyExistsError(t *testing.T) {
	d := &sqliteDialect{}
	cases := []struct {
		name string
		err  error
		want bool
	}{
		{"nil", nil, false},
		{"duplicate column", errors.New("duplicate column name: old_value"), true},
		{"table already exists", errors.New("table users already exists"), true},
		{"index already exists", errors.New("index idx already exists"), true},
		{"wrapped duplicate", fmt.Errorf("migrate: %w", errors.New("duplicate column name: x")), true},
		{"unrelated", errors.New("no such table: x"), false},
		{"syntax error", errors.New("near \"FOO\": syntax error"), false},
	}
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			if got := d.IsAlreadyExistsError(tt.err); got != tt.want {
				t.Errorf("IsAlreadyExistsError(%v) = %v, want %v", tt.err, got, tt.want)
			}
		})
	}
}

// TestSQLiteDialect_IsUniqueViolation verifies the message-text matching used
// to classify a UNIQUE-constraint violation. The go-sqlite3
// driver exposes no typed error code, so detection relies on the stable
// "UNIQUE constraint failed: ..." prefix that every SQLite version emits.
func TestSQLiteDialect_IsUniqueViolation(t *testing.T) {
	d := &sqliteDialect{}
	cases := []struct {
		name string
		err  error
		want bool
	}{
		{"nil", nil, false},
		{"unique constraint failed", errors.New("UNIQUE constraint failed: zone_groups.name"), true},
		{"wrapped unique", fmt.Errorf("insert: %w", errors.New("UNIQUE constraint failed: users.email")), true},
		{"lowercase unique", errors.New("unique constraint failed: zone_groups.name"), false},
		{"foreign key", errors.New("FOREIGN KEY constraint failed"), false},
		{"not null", errors.New("NOT NULL constraint failed: users.id"), false},
		{"unrelated", errors.New("no such table: x"), false},
		{"empty", errors.New(""), false},
	}
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			if got := d.IsUniqueViolation(tt.err); got != tt.want {
				t.Errorf("IsUniqueViolation(%v) = %v, want %v", tt.err, got, tt.want)
			}
		})
	}
}

// TestMigrate_SQLitePopulatedUsersUpgrade verifies the upgrade path from a
// database created before the password_changed_at column existed. SQLite
// rejects ADD COLUMN with a non-constant default once the table holds rows
// ("Cannot add a column with non-constant default"), and users is never empty
// on an upgraded deployment (the seed admin always exists), so the migration
// must add the column with a constant epoch default and backfill existing rows
// with a follow-up UPDATE. The seeded schema stops right before that
// migration, then migrate() replays the full remaining sequence over the
// populated table.
func TestMigrate_SQLitePopulatedUsersUpgrade(t *testing.T) {
	dialect := &sqliteDialect{}
	dsn := filepath.Join(t.TempDir(), "gozone.db")
	conn, err := sql.Open("sqlite3", dialect.DSN(dsn))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer conn.Close()
	db := &DB{Conn: conn, dialect: dialect}

	// Bootstrap the tracking table, mirroring migrate()'s own first step.
	if _, err := conn.Exec(`CREATE TABLE IF NOT EXISTS schema_migrations (
		version VARCHAR(255) PRIMARY KEY,
		applied_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
	)`); err != nil {
		t.Fatalf("create schema_migrations: %v", err)
	}

	// Recreate a pre-column database: apply every migration that precedes
	// the password_changed_at one (breaking at the target), then populate
	// users the way a real deployment always is.
	applied := 0
	for _, m := range dialect.Migrations() {
		if strings.Contains(m, "ADD COLUMN password_changed_at") {
			break
		}
		if err := db.applyMigration(m, migrationVersion(m)); err != nil {
			t.Fatalf("seed pre-column migration %d: %v", applied, err)
		}
		applied++
	}
	if applied == 0 {
		t.Fatal("test baseline: no migration applied before password_changed_at")
	}
	if _, err := conn.Exec(
		`INSERT INTO users (username, email, password_hash, role, enabled) VALUES ('admin', 'admin@example.com', 'x', 'admin', 1)`,
	); err != nil {
		t.Fatalf("seed user: %v", err)
	}

	// A plain "ADD COLUMN ... DEFAULT CURRENT_TIMESTAMP" fails here with
	// "Cannot add a column with non-constant default"; migrate() must
	// succeed and backfill the column.
	if err := db.migrate(); err != nil {
		t.Fatalf("migrate over populated users table: %v", err)
	}

	var changedAt time.Time
	if err := conn.QueryRow(
		"SELECT password_changed_at FROM users WHERE username = 'admin'",
	).Scan(&changedAt); err != nil {
		t.Fatalf("select password_changed_at: %v", err)
	}
	if changedAt.Before(time.Now().UTC().Add(-time.Minute)) {
		t.Errorf("password_changed_at = %v, want ~now (backfilled by the migration)", changedAt)
	}

	// Rows inserted without the column get the constant epoch filler: this
	// is the schema contract that production INSERTs must set the column
	// explicitly instead of relying on a now() default.
	if _, err := conn.Exec(
		`INSERT INTO users (username, email, password_hash, role, enabled) VALUES ('later', 'later@example.com', 'x', 'user', 1)`,
	); err != nil {
		t.Fatalf("insert without password_changed_at: %v", err)
	}
	var epoch time.Time
	if err := conn.QueryRow(
		"SELECT password_changed_at FROM users WHERE username = 'later'",
	).Scan(&epoch); err != nil {
		t.Fatalf("select filler default: %v", err)
	}
	if epoch.Unix() != 0 {
		t.Errorf("omitted password_changed_at = %v, want the epoch filler default", epoch)
	}

	// Steady state: a second run is a no-op.
	if err := db.migrate(); err != nil {
		t.Fatalf("second migrate should be a no-op: %v", err)
	}
}

// TestMigrate_SQLiteHasLocalPasswordBackfill verifies the upgrade path that
// introduces users.has_local_password: existing rows are backfilled by hash
// shape — a bcrypt hash ("$2" prefix) keeps the DEFAULT 1 (a real local
// password exists), while the non-bcrypt placeholder hash legacy SSO
// provisioning wrote flips to 0. The seeded schema stops right before
// that migration (located by matching the statement text, following the
// populated-users upgrade test above), then migrate() replays the full
// remaining sequence over the populated table.
func TestMigrate_SQLiteHasLocalPasswordBackfill(t *testing.T) {
	dialect := &sqliteDialect{}
	dsn := filepath.Join(t.TempDir(), "gozone.db")
	conn, err := sql.Open("sqlite3", dialect.DSN(dsn))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer conn.Close()
	db := &DB{Conn: conn, dialect: dialect}

	// Bootstrap the tracking table, mirroring migrate()'s own first step.
	if _, err := conn.Exec(`CREATE TABLE IF NOT EXISTS schema_migrations (
		version VARCHAR(255) PRIMARY KEY,
		applied_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
	)`); err != nil {
		t.Fatalf("create schema_migrations: %v", err)
	}

	// Recreate a pre-marker database: apply every migration preceding the
	// has_local_password one. The cutoff must exist — a renamed or dropped
	// migration must fail loudly here, not silently pass on an empty diff.
	applied := 0
	foundCutoff := false
	for _, m := range dialect.Migrations() {
		if strings.Contains(m, "has_local_password") {
			foundCutoff = true
			break
		}
		if err := db.applyMigration(m, migrationVersion(m)); err != nil {
			t.Fatalf("seed pre-marker migration %d: %v", applied, err)
		}
		applied++
	}
	if !foundCutoff {
		t.Fatal("test baseline: no has_local_password migration found in the dialect list")
	}
	if applied == 0 {
		t.Fatal("test baseline: no migration applied before has_local_password")
	}

	// One positive case (bcrypt, the only hash shape the app writes) and one
	// negative case (the 64-hex placeholder legacy SSO provisioning wrote
	// before the placeholder became a real bcrypt hash). The backfill keys on
	// the "$2" prefix only.
	seeds := []struct {
		username string
		hash     string
		want     int
	}{
		{"bcrypta", "$2a$10$" + strings.Repeat("Zz9", 17) + "ab", 1},
		{"ssoplaceholder", strings.Repeat("ab", 32), 0},
	}
	for _, s := range seeds {
		if _, err := conn.Exec(
			`INSERT INTO users (username, email, password_hash, role, enabled) VALUES (?, ?, ?, 'user', 1)`,
			s.username, s.username+"@example.com", s.hash,
		); err != nil {
			t.Fatalf("seed user %s: %v", s.username, err)
		}
	}

	// migrate() must add the column and backfill over the populated table.
	if err := db.migrate(); err != nil {
		t.Fatalf("migrate over populated users table: %v", err)
	}

	for _, s := range seeds {
		var got int
		if err := conn.QueryRow(
			"SELECT has_local_password FROM users WHERE username = ?", s.username,
		).Scan(&got); err != nil {
			t.Fatalf("select marker for %s: %v", s.username, err)
		}
		if got != s.want {
			t.Errorf("%s (hash prefix %.7s): has_local_password = %d, want %d", s.username, s.hash, got, s.want)
		}
	}

	// Rows inserted after the migration default to 1: a fresh local user has a
	// real password unless explicitly provisioned otherwise.
	if _, err := conn.Exec(
		`INSERT INTO users (username, email, password_hash, role, enabled) VALUES ('later', 'later@example.com', 'x', 'user', 1)`,
	); err != nil {
		t.Fatalf("insert after migration: %v", err)
	}
	var dflt int
	if err := conn.QueryRow(
		"SELECT has_local_password FROM users WHERE username = 'later'",
	).Scan(&dflt); err != nil {
		t.Fatalf("select default marker: %v", err)
	}
	if dflt != 1 {
		t.Errorf("omitted has_local_password = %d, want the DEFAULT 1", dflt)
	}

	// Steady state: a second run is a no-op.
	if err := db.migrate(); err != nil {
		t.Fatalf("second migrate should be a no-op: %v", err)
	}
}

// TestMigrate_SQLitePasswordChangedAtBackfillReplaySafe pins the replay
// safety of the password_changed_at backfill. The migration launcher treats
// replays as safe (edited content hash, or a wiped schema_migrations table):
// the runner re-executes every statement, tolerating the ALTER as
// already-existing while the backfill UPDATE runs again. An unconditional
// UPDATE would reset EVERY user's password_changed_at to now — restarting
// every password age and resurrecting expired passwords. The backfill must
// touch only rows still carrying the epoch filler (left by the ALTER or by a
// later INSERT that omitted the explicit timestamp), so a replay leaves real
// timestamps untouched and stamps only filler rows.
func TestMigrate_SQLitePasswordChangedAtBackfillReplaySafe(t *testing.T) {
	dialect := &sqliteDialect{}
	dsn := filepath.Join(t.TempDir(), "gozone.db")
	conn, err := sql.Open("sqlite3", dialect.DSN(dsn))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer conn.Close()
	db := &DB{Conn: conn, dialect: dialect}

	// Fully migrate a fresh database: schema_migrations records every entry.
	if err := db.migrate(); err != nil {
		t.Fatalf("initial migrate: %v", err)
	}

	// One user with a real, backdated password age (a password set in 2020);
	// one user still carrying the epoch filler — the only state the backfill
	// may touch (a no-data marker left by the ALTER's constant default).
	const backdated = "2020-06-15 12:00:00"
	if _, err := conn.Exec(
		`INSERT INTO users (username, email, password_hash, role, enabled, password_changed_at) VALUES ('aged', 'aged@example.com', 'x', 'user', 1, ?)`,
		backdated,
	); err != nil {
		t.Fatalf("seed aged user: %v", err)
	}
	if _, err := conn.Exec(
		`INSERT INTO users (username, email, password_hash, role, enabled) VALUES ('filler', 'filler@example.com', 'x', 'user', 1)`,
	); err != nil {
		t.Fatalf("seed filler user: %v", err)
	}
	var fillerBefore time.Time
	if err := conn.QueryRow(
		"SELECT password_changed_at FROM users WHERE username = 'filler'",
	).Scan(&fillerBefore); err != nil {
		t.Fatalf("select filler before replay: %v", err)
	}
	if fillerBefore.Unix() != 0 {
		t.Fatalf("test baseline: filler row should carry the epoch default, got %v", fillerBefore)
	}

	// Simulate the lost/edited tracking state: the launcher's untracked-
	// replay path re-runs every migration over the populated schema.
	if _, err := conn.Exec("DELETE FROM schema_migrations"); err != nil {
		t.Fatalf("wipe tracking: %v", err)
	}
	if err := db.migrate(); err != nil {
		t.Fatalf("replay migrate over untracked populated database: %v", err)
	}

	// The real timestamp must survive the replay untouched.
	var agedAfter time.Time
	if err := conn.QueryRow(
		"SELECT password_changed_at FROM users WHERE username = 'aged'",
	).Scan(&agedAfter); err != nil {
		t.Fatalf("select aged after replay: %v", err)
	}
	want := time.Date(2020, 6, 15, 12, 0, 0, 0, time.UTC)
	if !agedAfter.Equal(want) {
		t.Errorf("replay reset a real password_changed_at: got %v, want %v (password ages must survive migration replays)", agedAfter, want)
	}

	// The epoch filler is a no-data marker: the replay's backfill must stamp
	// exactly those rows with the current timestamp.
	var fillerAfter time.Time
	if err := conn.QueryRow(
		"SELECT password_changed_at FROM users WHERE username = 'filler'",
	).Scan(&fillerAfter); err != nil {
		t.Fatalf("select filler after replay: %v", err)
	}
	if fillerAfter.Before(time.Now().UTC().Add(-time.Minute)) {
		t.Errorf("replay should stamp the epoch filler row with ~now, got %v", fillerAfter)
	}
}

// TestSQLiteDialect_DSN_PreservesPathVerbatim pins the no-re-encoding
// contract: the file path stays byte-identical to the caller's input. The
// former url.Parse().String() rewrite percent-encoded spaces (and the driver
// does not decode paths), so "./data/my db.db" silently opened the empty
// file "my%20db.db" — and a '#' truncated the path as a URL fragment.
func TestSQLiteDialect_DSN_PreservesPathVerbatim(t *testing.T) {
	d := &sqliteDialect{}
	cases := []struct {
		name string
		in   string
	}{
		{"space in path", "./data/my db.db"},
		{"space in file name", "/var/lib/gozone/my db.db"},
		{"hash in path", "./data/db#1.db"},
		{"unicode", "/tmp/base‑données.sqlite"},
		{"percent already present", "/tmp/100%db.sqlite"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := d.DSN(c.in)
			if !strings.HasPrefix(got, c.in+"?") {
				t.Errorf("DSN must keep the path byte-identical and append the pragmas:\n in: %s\ngot: %s", c.in, got)
			}
			for _, pragma := range []string{"_journal_mode=WAL", "_foreign_keys=on", "_busy_timeout=5000"} {
				if !strings.Contains(got, pragma) {
					t.Errorf("DSN missing %s: %s", pragma, got)
				}
			}
		})
	}
}

// TestSQLiteDialect_DSN_KeepsOtherParamsVerbatim verifies that an existing
// parameter list survives untouched (same order, same encoding) except for
// the pragma keys, which are overridden.
func TestSQLiteDialect_DSN_KeepsOtherParamsVerbatim(t *testing.T) {
	d := &sqliteDialect{}
	got := d.DSN("file:/tmp/gozone.db?_busy_timeout=0&cache=shared&_journal_mode=DELETE")
	if !strings.HasPrefix(got, "file:/tmp/gozone.db?") {
		t.Fatalf("path must be preserved, got %s", got)
	}
	if strings.Count(got, "?") != 1 {
		t.Errorf("exactly one '?' expected, got %s", got)
	}
	if !strings.Contains(got, "cache=shared") {
		t.Errorf("foreign parameter must be kept verbatim, got %s", got)
	}
	if strings.Contains(got, "_busy_timeout=0") || strings.Contains(got, "_journal_mode=DELETE") {
		t.Errorf("pragma overrides must win, got %s", got)
	}
	if strings.Count(got, "_busy_timeout=") != 1 || strings.Count(got, "_journal_mode=") != 1 {
		t.Errorf("each pragma must appear exactly once, got %s", got)
	}
	// Order: kept params first, pragmas appended.
	if !strings.HasPrefix(strings.SplitN(got, "?", 2)[1], "cache=shared&") {
		t.Errorf("kept parameters must stay in place, got %s", got)
	}
}
