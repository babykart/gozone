// Package database manages database connections and schema migrations for
// GoZone. It supports SQLite (default), MySQL/MariaDB, and PostgreSQL through
// a driver abstraction layer that handles dialect-specific SQL generation.
package database

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/babykart/gozone/internal/config"
	"github.com/babykart/gozone/internal/logger"

	_ "github.com/mattn/go-sqlite3"

	_ "github.com/go-sql-driver/mysql"
	_ "github.com/jackc/pgx/v5/stdlib"
)

// DB wraps the sql.DB connection pool with dialect-aware query rebinding.
type DB struct {
	Conn    *sql.DB
	dialect Dialect
	// zoneLockPool is a separate connection pool for per-zone advisory locks.
	// Lock holders can wait on PowerDNS or write audit rows while holding the
	// lock; keeping those waits on their own pool prevents them from consuming
	// every application connection.
	zoneLockPool *sql.DB
}

// ErrUniqueViolation is the sentinel error wrapping any driver-level
// UNIQUE-constraint violation returned by DB.ExecContext / Tx.ExecContext
// (the code paths that run INSERT/UPDATE/DELETE statements where such
// violations arise). Handlers can detect it idiomatically with
// errors.Is(err, database.ErrUniqueViolation) instead of pattern-matching
// driver-specific error text ("UNIQUE constraint failed", "Duplicate entry",
// "duplicate key value violates unique constraint").
//
// The wrapping uses fmt.Errorf("%w: %w", ErrUniqueViolation, err) so that
// errors.As against the underlying typed driver error (e.g. *mysql.MySQLError,
// *pgconn.PgError) still traverses the chain, preserving existing call sites
// that surface the driver error to logs or typed branches.
var ErrUniqueViolation = errors.New("unique constraint violation")

// pingTimeout bounds the startup connectivity check: an unreachable database
// must fail boot within seconds, not hang on the driver's TCP timeout.
const pingTimeout = 10 * time.Second

// wrapUniqueViolation returns an error that wraps both ErrUniqueViolation and
// the original driver error when the active dialect classifies the latter as
// a UNIQUE-constraint violation. Returns nil for a nil err and returns err
// unchanged when the dialect does not match — so non-unique errors
// (constraint-check, deadlock, connection-lost, ...) keep their original
// identity. Used by the DB / Tx ExecContext wrappers.
func wrapUniqueViolation(d Dialect, err error) error {
	if err == nil {
		return nil
	}
	if d.IsUniqueViolation(err) {
		return fmt.Errorf("%w: %w", ErrUniqueViolation, err)
	}
	return err
}

// isNoRows reports whether err is (or wraps) sql.ErrNoRows. Using errors.Is
// instead of a direct == comparison keeps the check correct when a driver or
// an intermediate wrapper layers an error around sql.ErrNoRows.
func isNoRows(err error) bool {
	return errors.Is(err, sql.ErrNoRows)
}

// IsUniqueViolation reports whether err is (or wraps) a driver-level
// UNIQUE-constraint violation according to the active dialect. Convenience
// helper for callers that hold a *DB and prefer a boolean check; equivalent
// to errors.Is(err, database.ErrUniqueViolation) for errors returned by
// DB.Exec / DB.ExecContext / Tx equivalents, but also classifies raw driver
// errors that have not been wrapped (e.g. obtained via *sql.Row.Scan).
func (db *DB) IsUniqueViolation(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, ErrUniqueViolation) {
		return true
	}
	return db.dialect.IsUniqueViolation(err)
}

// openFunc opens a *sql.DB for the given driver name and DSN. It is the
// injection seam that lets tests substitute a counting connector and assert
// that New's failure paths close the pool.
type openFunc func(driverName, dsn string) (*sql.DB, error)

// New opens a database connection and runs the schema migrations.
//
// Supported drivers:
//   - "sqlite3" (default, local file or ":memory:")
//   - "mysql" / "mariadb"
//   - "postgres" / "postgresql"
//
// Parameters:
//   - cfg: database configuration containing driver name and DSN
//
// Returns a ready-to-use DB handle or an error if connection or migration
// fails. On failure the pool is closed: leaking it would keep the SQLite
// sweep goroutines and any pinned migration-lock connection alive for the
// process lifetime, compounding on callers that retry New.
func New(cfg *config.DatabaseConfig) (*DB, error) {
	return newWithOpener(cfg, sql.Open, true)
}

// NewWithoutMigrations opens a database connection WITHOUT running the
// schema migrations. Everything else — dialect selection, DSN rewriting,
// pool tuning, the startup ping and the failure-path cleanup — behaves
// exactly as New. It exists for emergency CLI tools (`gozone user ...`):
// such a binary must not silently apply this binary's migrations to a
// database deployed from a different version, so migrations are opt-in
// there (the --migrate flag) rather than the default.
func NewWithoutMigrations(cfg *config.DatabaseConfig) (*DB, error) {
	return newWithOpener(cfg, sql.Open, false)
}

// NewWithOpener opens a database using the given opener instead of sql.Open.
// Everything else — dialect selection, DSN rewriting, pool tuning, the
// startup ping, migrations and the failure-path cleanup — behaves exactly as
// New. It exists so tests can route the connection through an instrumented
// driver (e.g. a recording driver.Connector); production code uses New.
func NewWithOpener(cfg *config.DatabaseConfig, open func(driverName, dsn string) (*sql.DB, error)) (*DB, error) {
	return newWithOpener(cfg, openFunc(open), true)
}

// NewWithoutMigrationsWithOpener is NewWithoutMigrations with the same
// test-instrumentation seam as NewWithOpener: tests can route the
// connection through an instrumented driver (e.g. a recording
// driver.Connector) and assert that no migration statement is emitted.
func NewWithoutMigrationsWithOpener(cfg *config.DatabaseConfig, open func(driverName, dsn string) (*sql.DB, error)) (*DB, error) {
	return newWithOpener(cfg, openFunc(open), false)
}

func newWithOpener(cfg *config.DatabaseConfig, open openFunc, runMigrations bool) (*DB, error) {
	dialect, err := selectDialect(cfg.Driver)
	if err != nil {
		return nil, err
	}

	if cfg.Driver == "sqlite3" {
		// Create the target directory of the database file. For "file:"
		// URI DSNs the directory is computed from the URI's path component
		// only — the query/fragment stay with the driver, and no bogus
		// "file:..." tree is created in the working directory.
		dir := sqliteDSNDir(cfg.DSN)
		if dir != "" && dir != "." {
			if err := os.MkdirAll(dir, 0750); err != nil {
				return nil, fmt.Errorf("create database directory: %w", err)
			}
		}
	}

	// Resolve the effective pool size once: the config override when set,
	// otherwise the dialect default. SQLite keeps the dialect value (1)
	// regardless of the config — the single-connection pool is a documented
	// correctness design, honoured defensively here even when a config
	// bypasses Load's validation.
	effective := dialect.MaxOpenConns()
	if cfg.MaxOpenConns > 0 && cfg.Driver != "sqlite3" {
		effective = cfg.MaxOpenConns
	}

	dsn := dialect.DSN(cfg.DSN)
	conn, err := open(dialect.DriverName(), dsn)
	if err != nil {
		return nil, fmt.Errorf("open database: %w", err)
	}

	conn.SetMaxOpenConns(effective)
	conn.SetMaxIdleConns(dialect.MaxIdleConns())
	conn.SetConnMaxLifetime(dialect.ConnMaxLifetime())

	// Network databases use a second pool for per-zone advisory locks. The
	// lock can be held across PowerDNS calls, so it must not share the finite
	// application pool and risk starving ordinary queries. Both pools are
	// sized together: a network deployment opens up to 2× the configured
	// max_open_conns (application pool + zone-lock pool).
	var zoneLockPool *sql.DB
	if cfg.Driver != "sqlite3" {
		zoneLockPool, err = open(dialect.DriverName(), dsn)
		if err != nil {
			conn.Close() // #nosec G104 -- best-effort cleanup on error path
			return nil, fmt.Errorf("open zone-lock pool: %w", err)
		}
		zoneLockPool.SetMaxOpenConns(effective)
		zoneLockPool.SetMaxIdleConns(dialect.MaxIdleConns())
		zoneLockPool.SetConnMaxLifetime(dialect.ConnMaxLifetime())
	}

	// From here on conn is open: every failure path must close it, or the
	// pool (and its background machinery — the SQLite sweep goroutines, the
	// pinned migration-lock connection) leaks for the lifetime of the
	// process. Callers retrying New in a loop would compound the leak.
	// The ping is bounded: an unreachable server must fail startup instead
	// of hanging the boot sequence on the driver's TCP timeout.
	pingCtx, pingCancel := context.WithTimeout(context.Background(), pingTimeout)
	defer pingCancel()
	if err := conn.PingContext(pingCtx); err != nil {
		if zoneLockPool != nil {
			zoneLockPool.Close() // #nosec G104 -- best-effort cleanup on error path
		}
		conn.Close() // #nosec G104 -- best-effort cleanup on error path
		return nil, fmt.Errorf("ping database: %w", err)
	}

	db := &DB{Conn: conn, dialect: dialect, zoneLockPool: zoneLockPool}
	if runMigrations {
		if err := db.migrate(); err != nil {
			if zoneLockPool != nil {
				zoneLockPool.Close() // #nosec G104 -- best-effort cleanup on error path
			}
			conn.Close() // #nosec G104 -- best-effort cleanup on error path
			return nil, fmt.Errorf("run migrations: %w", err)
		}
	}

	// The DSN is deliberately not logged: connection strings carry
	// credentials (userinfo passwords, postgres password= values), and no
	// redaction heuristic covers every form every driver accepts (pgx
	// allows whitespace around '=', quoted values, …). Driver name suffices.
	logger.Info("connected to database", "driver", cfg.Driver)
	return db, nil
}

// Exec executes a query with automatic placeholder rebinding.
func (db *DB) Exec(query string, args ...any) (sql.Result, error) {
	return db.ExecContext(context.Background(), query, args...)
}

// ExecContext executes a query with automatic placeholder rebinding and
// supports cancellation through the provided context. A driver-level
// UNIQUE-constraint violation is wrapped so callers can detect it with
// errors.Is(err, database.ErrUniqueViolation).
func (db *DB) ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error) {
	res, err := db.Conn.ExecContext(ctx, db.dialect.Rebind(query), args...)
	return res, wrapUniqueViolation(db.dialect, err)
}

// QueryContext executes a query that returns rows with automatic placeholder
// rebinding and supports cancellation through the provided context.
func (db *DB) QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error) {
	return db.Conn.QueryContext(ctx, db.dialect.Rebind(query), args...)
}

// QueryRow executes a query that returns at most one row with automatic
// placeholder rebinding.
func (db *DB) QueryRow(query string, args ...any) *sql.Row {
	return db.QueryRowContext(context.Background(), query, args...)
}

// QueryRowContext executes a query that returns at most one row with automatic
// placeholder rebinding and supports cancellation through the provided context.
func (db *DB) QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row {
	return db.Conn.QueryRowContext(ctx, db.dialect.Rebind(query), args...)
}

// InsertIgnore inserts a row into table, silently skipping rows that would
// violate a unique constraint. The exact SQL syntax is chosen by the active
// dialect so it works on SQLite, MySQL/MariaDB and PostgreSQL.
//
// columns lists the INSERT column list and the bound parameter order.
// conflictColumns lists the columns that form the conflict target —
// typically the columns covered by a PRIMARY KEY or UNIQUE constraint on
// the table. For PostgreSQL this MUST match an existing unique index; for
// SQLite and MySQL the value is ignored because INSERT OR IGNORE / INSERT
// IGNORE catch any unique violation. Passing the columns and the conflict
// target separately removes the implicit "all columns form the unique
// constraint" assumption that the older signature relied on.
func (db *DB) InsertIgnore(ctx context.Context, table string, columns, conflictColumns []string, values ...any) (sql.Result, error) {
	query := db.dialect.InsertIgnore(table, columns, conflictColumns)
	return db.ExecContext(ctx, query, values...)
}

// InsertSkipDuplicate inserts a row into table, silently skipping a row that
// collides on conflictColumns while letting every other constraint (foreign
// keys, CHECK, data conversion) fail loudly. The per-dialect SQL strategy is
// documented on Dialect.InsertSkipDuplicate. Use it for idempotent
// association inserts inside a transaction: a duplicate is an accepted
// no-op, so later statements in the same transaction are never aborted by a
// handled violation.
func (db *DB) InsertSkipDuplicate(ctx context.Context, table string, columns, conflictColumns []string, values ...any) (sql.Result, error) {
	query := db.dialect.InsertSkipDuplicate(table, columns, conflictColumns)
	return db.ExecContext(ctx, query, values...)
}

// ExecReturnID executes an INSERT statement and returns the auto-generated
// primary key of the inserted row. It abstracts the dialect difference that
// made raw result.LastInsertId() non-portable:
//
//   - On dialects supporting INSERT ... RETURNING (PostgreSQL, SQLite) the
//     clause " RETURNING id" is appended and the id is read back via
//     QueryRowContext. PostgreSQL's pgx stdlib driver does not implement
//     sql.Result.LastInsertId at all, so RETURNING is the only option there;
//     routing SQLite through the same path also exercises it under the
//     in-memory test suite.
//   - On MySQL (Oracle), which has no RETURNING clause, the statement runs via
//     ExecContext and result.LastInsertId() is used (go-sql-driver/mysql
//     supports it).
//
// query must be an INSERT without a trailing semicolon or RETURNING clause;
// every GoZone table uses an integer primary key named "id". A driver-level
// UNIQUE-constraint violation is wrapped in ErrUniqueViolation on both paths
// so callers can keep using errors.Is(err, database.ErrUniqueViolation).
func (db *DB) ExecReturnID(ctx context.Context, query string, args ...any) (int64, error) {
	if db.dialect.SupportsInsertReturning() {
		var id int64
		if err := db.QueryRowContext(ctx, query+" RETURNING id", args...).Scan(&id); err != nil {
			return 0, wrapUniqueViolation(db.dialect, err)
		}
		return id, nil
	}
	res, err := db.ExecContext(ctx, query, args...)
	if err != nil {
		return 0, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return 0, fmt.Errorf("read inserted id: %w", err)
	}
	return id, nil
}

// PingContext verifies a connection to the database, aborting the check when
// the context is done. Callers must pass a bounded context: an unbounded
// Ping against an unreachable server can hang forever and, on the readiness
// path, hold the HTTP handler (and its connection slot) with it.
func (db *DB) PingContext(ctx context.Context) error {
	return db.Conn.PingContext(ctx)
}

// Ping verifies a connection to the database without a context bound. Prefer
// PingContext: startup and readiness both pass an explicit deadline.
func (db *DB) Ping() error {
	return db.PingContext(context.Background())
}

// LockZone acquires the cluster-wide lock guarding a zone's read-modify-write
// operation. The returned release function must be called exactly once when
// the operation finishes.
func (db *DB) LockZone(ctx context.Context, zoneID string) (func(), error) {
	if db == nil || db.Conn == nil || db.dialect == nil {
		return nil, errors.New("zone lock requires an initialized database")
	}
	pool := db.zoneLockPool
	if pool == nil {
		if db.dialect.DriverName() == "sqlite3" {
			pool = db.Conn
		} else {
			return nil, errors.New("zone-lock pool is not initialized")
		}
	}
	return db.dialect.LockZone(ctx, pool, zoneID)
}

// Close closes the database connection pools.
func (db *DB) Close() error {
	var firstErr error
	if db.zoneLockPool != nil {
		firstErr = db.zoneLockPool.Close()
	}
	if err := db.Conn.Close(); firstErr == nil {
		firstErr = err
	}
	return firstErr
}

// RevokeToken records a JWT ID (jti) in the revocation list so that the
// corresponding token can no longer be used once the revocation takes
// effect. effectiveAt is when it starts rejecting: logout and policy
// denials pass now (immediate), the transparent JWT refresh passes now plus
// its grace window so concurrent requests carrying the pre-refresh cookie
// survive. On conflict the EARLIEST effective time wins (dialect upsert),
// so a denial racing an in-flight refresh cannot be pushed back out.
func (db *DB) RevokeToken(ctx context.Context, jti string, userID int64, expiresAt, effectiveAt time.Time) error {
	// Normalize both timestamps to UTC at this choke point: callers routinely
	// pass JWT exp claims built from time.Unix (local zone). A non-UTC wall
	// time stored in a naive DATETIME/TIMESTAMP column shifts the purge
	// cutoff and the effective-time comparison by the zone offset. Binding
	// revoked_at explicitly (instead of relying on the column's
	// CURRENT_TIMESTAMP default) keeps every write on the UTC invariant
	// without depending on dialect defaults. The effective time is truncated
	// to whole seconds: MySQL DATETIME has no fractional precision and rounds
	// a fractional bind (>= 500 ms) UP to the next second, which would make
	// an "immediate" revocation briefly future-dated. Truncating down keeps
	// logout/denial immediacy truthful on every dialect; the refresh grace
	// loses at most one second.
	_, err := db.ExecContext(ctx, db.dialect.RevokeTokenUpsert(),
		jti, userID, expiresAt.UTC(), effectiveAt.UTC().Truncate(time.Second),
	)
	return err
}

// IsTokenRevoked reports whether the given JWT ID has been revoked and the
// revocation has taken effect. A revocation becomes rejecting only at its
// effective time (revoked_at): the transparent JWT refresh defers it by a
// grace window, while logout and policy denials bite immediately.
func (db *DB) IsTokenRevoked(ctx context.Context, jti string) (bool, error) {
	var count int
	err := db.QueryRowContext(ctx,
		"SELECT COUNT(*) FROM revoked_tokens WHERE jti = ? AND revoked_at <= ?",
		jti, time.Now().UTC(),
	).Scan(&count)
	if err != nil {
		return false, err
	}
	return count > 0, nil
}

// IsTokenRevokedAny reports whether ANY of the given JWT IDs (or "sid:"
// session tombstones) has been revoked and the revocation has taken effect.
// Empty identifiers are skipped; when no non-empty identifier remains it
// returns false without querying. All candidates are checked in one portable
// jti IN (?, ...) query so the per-request auth middleware checks the token's
// jti and its session tombstone in a single round-trip.
func (db *DB) IsTokenRevokedAny(ctx context.Context, jtis ...string) (bool, error) {
	nonEmpty := make([]string, 0, len(jtis))
	for _, jti := range jtis {
		if jti != "" {
			nonEmpty = append(nonEmpty, jti)
		}
	}
	if len(nonEmpty) == 0 {
		return false, nil
	}
	args := make([]any, 0, len(nonEmpty)+1)
	for _, jti := range nonEmpty {
		args = append(args, jti)
	}
	args = append(args, time.Now().UTC())
	var count int
	err := db.QueryRowContext(ctx,
		"SELECT COUNT(*) FROM revoked_tokens WHERE jti IN ("+placeholders(len(nonEmpty))+") AND revoked_at <= ?",
		args...,
	).Scan(&count)
	if err != nil {
		return false, err
	}
	return count > 0, nil
}

// CleanupRevokedTokens removes revocation entries that have already expired,
// preventing the table from growing indefinitely. The cutoff uses UTC to match
// how expiries are written (RevokeToken normalizes every expires_at to UTC),
// avoiding a TZ skew that would retain already-expired rows until the local
// clock catches up.
func (db *DB) CleanupRevokedTokens(ctx context.Context) error {
	_, err := db.ExecContext(ctx,
		"DELETE FROM revoked_tokens WHERE expires_at <= ?",
		time.Now().UTC(),
	)
	return err
}

// PurgeActivityLogs deletes activity log entries older than the configured
// retention period. The operation is executed in batches of batchSize rows to
// avoid locking the database on large purges. A retentionDays value of zero
// keeps all logs and returns 0 deleted rows without running any query.
func (db *DB) PurgeActivityLogs(ctx context.Context, retentionDays, batchSize int) (int64, error) {
	if retentionDays <= 0 {
		return 0, nil
	}
	if batchSize <= 0 {
		batchSize = 1000
	}

	cutoff := time.Now().UTC().AddDate(0, 0, -retentionDays)
	const query = `DELETE FROM activity_logs
	WHERE id IN (
		SELECT id FROM (
			SELECT id FROM activity_logs
			WHERE created_at < ?
			ORDER BY id
			LIMIT ?
		) AS _batch
	)`

	var totalDeleted int64
	for {
		res, err := db.ExecContext(ctx, query, cutoff, batchSize)
		if err != nil {
			return totalDeleted, err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return totalDeleted, err
		}
		totalDeleted += n
		if n < int64(batchSize) {
			break
		}
		if err := ctx.Err(); err != nil {
			return totalDeleted, err
		}
	}
	return totalDeleted, nil
}

// maxLoginUsernameLen bounds the username stored in login_attempts. The column
// is indexed and SQLite enforces no VARCHAR limit, so an unbounded value would
// let oversized login attempts inflate the table, the index and the disk.
// 255 matches the VARCHAR(255) of the MySQL and PostgreSQL schemas.
const maxLoginUsernameLen = 255

// truncateUTF8 cuts s to at most max bytes without splitting a UTF-8 rune.
func truncateUTF8(s string, max int) string {
	if len(s) <= max {
		return s
	}
	end := max
	for end > 0 && !utf8.RuneStart(s[end]) {
		end--
	}
	return s[:end]
}

// RecordLoginAttempt stores a login attempt in the login_attempts audit table.
// userID may be 0 when the attempted username does not exist. The success flag
// distinguishes successful from failed attempts for forensics. username is
// truncated to 255 bytes so the audit table cannot be inflated by oversized
// login attempts.
func (db *DB) RecordLoginAttempt(ctx context.Context, username, ipAddress string, userID int64, success bool) error {
	var uid any
	if userID > 0 {
		uid = userID
	}
	successInt := 0
	if success {
		successInt = 1
	}
	_, err := db.ExecContext(ctx,
		"INSERT INTO login_attempts (username, user_id, ip_address, success) VALUES (?, ?, ?, ?)",
		truncateUTF8(username, maxLoginUsernameLen), uid, ipAddress, successInt,
	)
	return err
}

// PurgeLoginAttempts removes login attempt rows older than retentionHours.
// Returns the number of deleted rows.
func (db *DB) PurgeLoginAttempts(ctx context.Context, retentionHours int) (int64, error) {
	if retentionHours <= 0 {
		return 0, nil
	}
	cutoff := time.Now().UTC().Add(-time.Duration(retentionHours) * time.Hour)
	res, err := db.ExecContext(ctx,
		"DELETE FROM login_attempts WHERE attempted_at < ?",
		cutoff,
	)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// IncrementFailedLoginsInTx is the single source of truth for the atomic
// failed-login increment + conditional lockout. It runs inside the caller's
// transaction: the increment and the lockout are applied as a single atomic
// UPDATE, and the SELECT reading the new count back runs in the same
// transaction, under the row lock held by that UPDATE, so it always sees the
// value this call wrote — removing the read-modify-write race where two
// concurrent failures could each observe a stale count and disagree on whether
// the lockout threshold was reached.
//
// The lock is applied only when no lock is currently in progress: a lock
// already in progress (locked_until in the future) keeps its original expiry
// while the counter keeps incrementing. The window is fixed — repeated
// failures cannot pin an account in a permanent lockout, and a locked user
// mistyping their own password does not prolong their own lockout. Once the
// window expires, the next threshold-crossing failure starts a fresh full
// lock; the counter persists across windows, so there is no free guessing
// between them.
//
// Returns the new failed_login_attempts count and whether the account is
// under lockout after this failure (count reached threshold) — the lock may
// have been applied by an earlier call. A caller that needs to override the
// lockout decision (e.g. the last-admin exemption in the login handler) does
// so in the same transaction after this call returns locked=true.
func (tx *Tx) IncrementFailedLoginsInTx(ctx context.Context, userID int64, threshold int, lockFor time.Duration) (count int, locked bool, err error) {
	now := time.Now().UTC()
	lockedUntil := now.Add(lockFor)
	// Atomic increment + conditional lock. locked_until is assigned BEFORE
	// failed_login_attempts so the CASE reads the pre-update counter on every
	// dialect: MySQL evaluates single-table UPDATE assignments left to right
	// (later assignments see values assigned earlier), so with the reverse
	// order the CASE would test the already-incremented count and lock one
	// attempt early. SQLite and PostgreSQL always use pre-update values for
	// every assignment, so this order is a no-op for them.
	// The first CASE branch is the fixed-window guard: a lock already in
	// progress (locked_until in the future) is kept as-is, never re-armed.
	if _, err = tx.ExecContext(ctx, `
		UPDATE users
		SET locked_until = CASE
		        WHEN locked_until IS NOT NULL AND locked_until > ? THEN locked_until
		        WHEN failed_login_attempts + 1 >= ? THEN ?
		        ELSE locked_until
		    END,
		    failed_login_attempts = failed_login_attempts + 1
		WHERE id = ?`,
		now, threshold, lockedUntil, userID,
	); err != nil {
		return 0, false, err
	}
	if err = tx.QueryRowContext(ctx,
		"SELECT failed_login_attempts FROM users WHERE id = ?", userID,
	).Scan(&count); err != nil {
		return 0, false, err
	}
	return count, count >= threshold, nil
}

// ResetFailedLogins clears the failed-login counter and the automatic
// brute-force lockout when the user successfully authenticates. Safe to call
// when no counter is set. It deliberately does NOT clear manual_lock_until:
// a manual admin lock must survive a successful login (the login path denies
// locked accounts before this runs, but a lock landing while a login is
// already in flight must not be erased by that login's counter reset) — only
// AdminUnlockUser / the CLI unlock clear it.
func (db *DB) ResetFailedLogins(ctx context.Context, userID int64) error {
	_, err := db.ExecContext(ctx,
		"UPDATE users SET failed_login_attempts = 0, locked_until = NULL WHERE id = ?",
		userID,
	)
	return err
}

// UserLockStatus reports whether the user is currently locked and, if so,
// the timestamp at which the lockout expires.
func (db *DB) UserLockStatus(ctx context.Context, userID int64) (locked bool, until time.Time, err error) {
	var rawUntil sql.NullTime
	row := db.QueryRowContext(ctx,
		"SELECT locked_until FROM users WHERE id = ?", userID,
	)
	if err := row.Scan(&rawUntil); err != nil {
		if isNoRows(err) {
			return false, time.Time{}, nil
		}
		return false, time.Time{}, err
	}
	if !rawUntil.Valid {
		return false, time.Time{}, nil
	}
	locked = rawUntil.Time.After(time.Now())
	return locked, rawUntil.Time, nil
}

// AdminLockUser locks the user account for the given duration, resetting the
// failed-login counter so the lockout window starts fresh. Used by the admin
// manual-lock UI; the per-account automatic lockout uses the
// transaction-scoped IncrementFailedLoginsInTx core directly.
//
// A manual lock also revokes every active session by bumping
// tokens_valid_after: an admin who locks an account expects it frozen on all
// devices immediately, not just blocked at the next login. The automatic
// brute-force lockout deliberately does NOT do this,
// so an attacker triggering the threshold cannot kick the legitimate user off
// their other sessions (DoS amplification) — only the manual, admin-initiated
// lock cuts sessions. The user recovers by logging in again once the lock
// expires or is cleared.
//
// Both locked_until and manual_lock_until are set to the same expiry: the
// former keeps the existing locked_until-based display and UserLockStatus
// working unchanged, while the latter is the marker the login path checks
// unconditionally so that a manual lock stays enforced even when
// max_failed_attempts = 0 disables the automatic lockout.
func (db *DB) AdminLockUser(ctx context.Context, userID int64, lockFor time.Duration) error {
	if lockFor <= 0 {
		return fmt.Errorf("lockFor must be positive, got %v", lockFor)
	}
	now := time.Now().UTC()
	lockedUntil := now.Add(lockFor)
	// tokens_valid_after is written from the Go clock (UTC, truncated to the
	// second) instead of the SQL CURRENT_TIMESTAMP: the Auth middleware
	// compares it against JWT iat claims, which are second-granularity. A
	// SQL-side value can carry sub-second precision (PostgreSQL TIMESTAMP
	// keeps microseconds) or a non-UTC session offset (MySQL/PostgreSQL),
	// either of which breaks the cutoff comparison.
	_, err := db.ExecContext(ctx,
		"UPDATE users SET locked_until = ?, manual_lock_until = ?, failed_login_attempts = 0, tokens_valid_after = ?, credential_version = credential_version + 1 WHERE id = ?",
		lockedUntil, lockedUntil, now.Truncate(time.Second), userID,
	)
	return err
}

// IsManualLock reports whether the account is currently under an admin-imposed
// manual lock (manual_lock_until in the future). Unlike the automatic
// brute-force lockout, a manual lock is enforced at login regardless of the
// max_failed_attempts setting. Returns false (no error) for a missing user.
func (db *DB) IsManualLock(ctx context.Context, userID int64) (bool, error) {
	var manualUntil sql.NullTime
	if err := db.QueryRowContext(ctx,
		"SELECT manual_lock_until FROM users WHERE id = ?", userID,
	).Scan(&manualUntil); err != nil {
		if isNoRows(err) {
			return false, nil
		}
		return false, err
	}
	return manualUntil.Valid && manualUntil.Time.After(time.Now()), nil
}

// AdminUnlockUser clears the lockout (automatic and manual) and resets the
// failed-login counter. Safe to call when the user is not currently locked.
func (db *DB) AdminUnlockUser(ctx context.Context, userID int64) error {
	_, err := db.ExecContext(ctx,
		"UPDATE users SET failed_login_attempts = 0, locked_until = NULL, manual_lock_until = NULL WHERE id = ?",
		userID,
	)
	return err
}

// SetUserPasswordIfMatch writes a new password hash inside the transaction,
// but only when the stored hash still equals expectedHash — the hash the
// caller verified before doing the expensive bcrypt work outside the
// transaction. This compare-and-swap keeps verify-and-replace atomic without
// holding the transaction (and, on SQLite's single-connection pool, every
// other database client) open across the bcrypt comparisons: a concurrent
// password change makes the WHERE clause match zero rows and the caller
// rolls back instead of overwriting the other change.
//
// The write touches exactly the columns the password-rotation flows set:
// password_hash, password_changed_at (refreshed to CURRENT_TIMESTAMP),
// must_change_password, has_local_password (set to 1 — a real local password
// now exists, so password-age policy applies to the account again),
// tokens_valid_after and credential_version (incremented — every password set
// invalidates outstanding sessions and API keys). tva must already be
// UTC-truncated to the second by the caller: the Auth middleware compares it
// against second-granularity JWT iat claims. History rows remain the caller's
// job via RecordPassword.
//
// A mismatch (including an unknown user id) is NOT an error: it returns
// (false, nil) and the caller treats it as a lost race and rolls back.
func (tx *Tx) SetUserPasswordIfMatch(ctx context.Context, userID int64, expectedHash, newHash string, mustChange int, tva time.Time) (bool, error) {
	res, err := tx.ExecContext(ctx,
		`UPDATE users SET password_hash = ?, password_changed_at = CURRENT_TIMESTAMP, must_change_password = ?, has_local_password = 1, tokens_valid_after = ?, credential_version = credential_version + 1 WHERE id = ? AND password_hash = ?`,
		newHash, mustChange, tva, userID, expectedHash,
	)
	if err != nil {
		return false, fmt.Errorf("compare-and-swap password: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("compare-and-swap password: %w", err)
	}
	return n > 0, nil
}

// Begin starts a transaction with automatic placeholder rebinding.
func (db *DB) Begin() (*Tx, error) {
	return db.BeginTx(context.Background(), nil)
}

// CountEnabledAdmins returns the number of enabled admin users. On MySQL and
// PostgreSQL it appends FOR UPDATE so the count is protected against concurrent
// deletions inside a transaction. SQLite omits the locking clause because its
// single-writer mode (MaxOpenConns=1) already serializes writers.
func (tx *Tx) CountEnabledAdmins(ctx context.Context) (int, error) {
	query := "SELECT id FROM users WHERE role = 'admin' AND enabled = 1"
	if tx.dialect.DriverName() != "sqlite3" {
		query += " FOR UPDATE"
	}
	rows, err := tx.QueryContext(ctx, query)
	if err != nil {
		return 0, err
	}
	defer rows.Close()

	var count int
	for rows.Next() {
		count++
	}
	if err := rows.Err(); err != nil {
		return 0, err
	}
	return count, nil
}

// LockUserRow locks the user's row for the remainder of the transaction
// (FOR UPDATE on MySQL/PostgreSQL; the clause is omitted on SQLite, whose
// single-writer pool already serializes writers) and returns their
// credential_version. Locking the owner row serializes concurrent
// quota-checked inserts against the same user (e.g. CreateAPIKey's
// COUNT(*)+INSERT pair): each transaction takes the row lock before counting,
// so two concurrent creations cannot both read "one below the cap" and
// insert past it. Returns an error for a missing user.
func (tx *Tx) LockUserRow(ctx context.Context, userID int64) (int64, error) {
	query := "SELECT credential_version FROM users WHERE id = ?"
	if tx.dialect.DriverName() != "sqlite3" {
		query += " FOR UPDATE"
	}
	var version int64
	if err := tx.QueryRowContext(ctx, query, userID).Scan(&version); err != nil {
		return 0, fmt.Errorf("lock user row: %w", err)
	}
	return version, nil
}

// IsLastEnabledAdmin reports whether userID is the only enabled admin in the
// database, with the same FOR UPDATE semantics as CountEnabledAdmins so the
// answer is stable for the lifetime of the calling transaction. Returns
// false if the user does not exist, is not an admin, or is not enabled, or
// if there is at least one other enabled admin. Used by the login lockout
// to refuse to lock the last admin out of the instance.
//
// Lock order: the enabled-admin set is acquired FIRST (via CountEnabledAdmins'
// FOR UPDATE) and the target row second. This matches UpdateUser/DeleteUser/
// BulkDeleteUsers, which all call CountEnabledAdmins before touching their
// target row. Acquiring the target row first and the admin set second (the
// previous order) inverted this and could deadlock against a concurrent
// UpdateUser/DeleteUser when each held one lock and waited on the other.
func (tx *Tx) IsLastEnabledAdmin(ctx context.Context, userID int64) (bool, error) {
	count, err := tx.CountEnabledAdmins(ctx)
	if err != nil {
		return false, err
	}
	query := "SELECT role, enabled FROM users WHERE id = ?"
	if tx.dialect.DriverName() != "sqlite3" {
		query += " FOR UPDATE"
	}
	var role string
	var enabled int
	if err := tx.QueryRowContext(ctx, query, userID).Scan(&role, &enabled); err != nil {
		if isNoRows(err) {
			return false, nil
		}
		return false, err
	}
	if role != "admin" || enabled != 1 {
		return false, nil
	}
	return count <= 1, nil
}

// BeginTx starts a transaction with automatic placeholder rebinding and the
// given transaction options. The context is used until the transaction is
// committed or rolled back.
func (db *DB) BeginTx(ctx context.Context, opts *sql.TxOptions) (*Tx, error) {
	tx, err := db.Conn.BeginTx(ctx, opts)
	if err != nil {
		return nil, err
	}
	return &Tx{Tx: tx, dialect: db.dialect}, nil
}

// Tx wraps a database transaction with automatic placeholder rebinding.
type Tx struct {
	*sql.Tx
	dialect Dialect
}

// Exec executes a query within the transaction with automatic placeholder
// rebinding.
func (tx *Tx) Exec(query string, args ...any) (sql.Result, error) {
	return tx.ExecContext(context.Background(), query, args...)
}

// ExecContext executes a query within the transaction with automatic placeholder
// rebinding and supports cancellation through the provided context. A
// driver-level UNIQUE-constraint violation is wrapped so callers can detect it
// with errors.Is(err, database.ErrUniqueViolation).
func (tx *Tx) ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error) {
	res, err := tx.Tx.ExecContext(ctx, tx.dialect.Rebind(query), args...)
	return res, wrapUniqueViolation(tx.dialect, err)
}

// QueryContext executes a query within the transaction that returns rows with
// automatic placeholder rebinding and supports cancellation through the
// provided context.
func (tx *Tx) QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error) {
	return tx.Tx.QueryContext(ctx, tx.dialect.Rebind(query), args...)
}

// QueryRow executes a query within the transaction that returns at most one
// row with automatic placeholder rebinding.
func (tx *Tx) QueryRow(query string, args ...any) *sql.Row {
	return tx.QueryRowContext(context.Background(), query, args...)
}

// QueryRowContext executes a query within the transaction that returns at most
// one row with automatic placeholder rebinding and supports cancellation
// through the provided context.
func (tx *Tx) QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row {
	return tx.Tx.QueryRowContext(ctx, tx.dialect.Rebind(query), args...)
}

// InsertIgnore runs a dialect-portable INSERT that silently skips a row that
// would violate a unique constraint, executed within the transaction. Mirrors
// DB.InsertIgnore for use inside a Tx (e.g. provisioning an SSO user and
// linking its external identity atomically).
func (tx *Tx) InsertIgnore(ctx context.Context, table string, columns, conflictColumns []string, values ...any) (sql.Result, error) {
	query := tx.dialect.InsertIgnore(table, columns, conflictColumns)
	return tx.ExecContext(ctx, query, values...)
}

// InsertSkipDuplicate is the transaction-scoped counterpart of
// DB.InsertSkipDuplicate: a duplicate-key insert is a silent no-op and
// leaves the transaction usable, while foreign-key, CHECK and conversion
// errors still fail (and thereby roll back) the transaction. See
// Dialect.InsertSkipDuplicate for the per-dialect SQL strategy.
func (tx *Tx) InsertSkipDuplicate(ctx context.Context, table string, columns, conflictColumns []string, values ...any) (sql.Result, error) {
	query := tx.dialect.InsertSkipDuplicate(table, columns, conflictColumns)
	return tx.ExecContext(ctx, query, values...)
}

// ExecReturnID runs an INSERT inside the transaction and returns the new row's
// auto-generated "id" primary key. It is the transaction-scoped counterpart of
// DB.ExecReturnID and abstracts the same pgx vs. LastInsertId portability
// issue. See DB.ExecReturnID for the dialect strategy and the
// query contract (INSERT without RETURNING; integer PK named "id").
func (tx *Tx) ExecReturnID(ctx context.Context, query string, args ...any) (int64, error) {
	if tx.dialect.SupportsInsertReturning() {
		var id int64
		if err := tx.QueryRowContext(ctx, query+" RETURNING id", args...).Scan(&id); err != nil {
			return 0, wrapUniqueViolation(tx.dialect, err)
		}
		return id, nil
	}
	res, err := tx.ExecContext(ctx, query, args...)
	if err != nil {
		return 0, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return 0, fmt.Errorf("read inserted id: %w", err)
	}
	return id, nil
}

// migrationVersion returns a stable identifier for a migration based on the
// SHA-256 hash of its SQL content. Using a content hash instead of a slice
// index means reordering or renaming the migrations slice does not corrupt
// the applied-migration tracking table.
func migrationVersion(sql string) string {
	h := sha256.Sum256([]byte(strings.TrimSpace(sql)))
	return "mig_" + hex.EncodeToString(h[:])[:16]
}

var oldVersionRegex = regexp.MustCompile(`^v(\d{3})$`)

// migrate creates the initial schema using dialect-specific SQL.
// It tracks applied migrations in the schema_migrations table to ensure
// idempotent execution across restarts. Migrations are identified by a
// content hash so that reordering the migrations slice does not corrupt
// tracking. A dialect-specific cluster-wide lock prevents multiple instances
// from running migrations concurrently.
func (db *DB) migrate() error {
	release, err := db.dialect.LockMigrations(db.Conn)
	if err != nil {
		// The dialect's LockMigrations already wraps its error with
		// "acquire migration lock:" (and a connection-acquire variant), so
		// propagate it directly — re-wrapping here duplicated the prefix
		// ("acquire migration lock: acquire migration lock: ...").
		return err
	}
	defer release()

	// Create the migration tracking table first (safe across all dialects).
	// PostgreSQL uses TIMESTAMP instead of DATETIME.
	tsType := db.dialect.TimestampType()
	if _, err := db.Conn.Exec(fmt.Sprintf(`CREATE TABLE IF NOT EXISTS schema_migrations (
		version VARCHAR(255) PRIMARY KEY,
		applied_at %s NOT NULL DEFAULT CURRENT_TIMESTAMP
	)`, tsType)); err != nil {
		return fmt.Errorf("create schema_migrations table: %w", err)
	}

	// Migrate any old vNNN version identifiers to content hashes. This only
	// happens once when upgrading from the index-based versioning scheme.
	if err := db.migrateOldVersions(); err != nil {
		return fmt.Errorf("migrate old version identifiers: %w", err)
	}

	// There is deliberately NO "untracked but populated database → mark
	// everything applied" shortcut here: it declared a database whose
	// schema_migrations table was empty (wiped, or a very old upgrade)
	// fully migrated, so every table and column introduced afterwards was
	// silently never created. Instead, every migration simply runs: the
	// CREATE statements are IF NOT EXISTS / InsertIgnore-idempotent, and an
	// ALTER that hits an already-existing object fails with an
	// already-exists error that the loop below records as applied — re-runs
	// are safe and missing objects get created.

	for _, m := range db.dialect.Migrations() {
		version := migrationVersion(m)

		var applied int
		if err := db.Conn.QueryRow(db.dialect.Rebind("SELECT COUNT(*) FROM schema_migrations WHERE version = ?"), version).Scan(&applied); err != nil {
			return fmt.Errorf("check migration %s: %w", version, err)
		}
		if applied > 0 {
			continue
		}

		// Apply the migration and record it. See applyMigration for the two
		// orderings: transactional apply+record on atomic-DDL dialects, and
		// apply-then-record on dialects whose DDL implicitly commits.
		if err := db.applyMigration(m, version); err != nil {
			// Another process (e.g. the server and the CLI starting
			// together) claimed the migration between the outside check and
			// the in-transaction claim: it owns this migration, skip quietly.
			if errors.Is(err, errMigrationAppliedElsewhere) {
				logger.Info("migration applied concurrently by another instance; skipping", "version", version)
				continue
			}
			return err
		}

		logger.Info("applied migration", "version", version)
	}
	logger.Info("migrations completed")
	return nil
}

// errMigrationAppliedElsewhere reports that applyMigration lost the claim on a
// migration version to another process that is applying (or has applied) it.
// The caller skips the migration instead of failing startup.
var errMigrationAppliedElsewhere = errors.New("migration claimed by another instance")

// firstLine returns the first line of a SQL statement, for log brevity.
func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}

// applyMigration runs a single migration's statements and records it in
// schema_migrations. The migration SQL is split into individual statements
// because the MySQL driver runs with MultiStatements disabled for
// defense-in-depth; executing each statement separately also lets every
// dialect apply a multi-step migration uniformly.
//
// On dialects with atomic DDL (SQLite, PostgreSQL — DDLAtomic) the migration
// runs in one transaction: the version row is CLAIMED at the start with a
// dialect-portable insert-ignore, not appended at the end, because the
// outside "already applied" check races against another process (the server
// and the CLI can start together — on SQLite the file lock only serializes
// transactions, not the check-then-insert sequence), and the loser used to
// abort with a primary-key violation on schema_migrations. A zero-rows claim
// means another instance owns the migration: the transaction rolls back and
// errMigrationAppliedElsewhere is returned for the caller to skip.
//
// On dialects whose DDL implicitly commits (MySQL/MariaDB) there is no
// rollback, so the order is reversed: the statements run first, each taking
// effect immediately, and the version row is recorded only after the last
// statement succeeds. Claiming first would persist the version even when a
// later statement fails (DDL commits the claim), and the incomplete
// migration would be skipped on restart. A restart after a midway failure
// re-runs the migration: the statements tolerate objects already created by
// the previous attempt (IF NOT EXISTS / IsAlreadyExistsError skip).
// Concurrency is still excluded on those dialects by the cluster-wide
// migration lock held by the caller.
func (db *DB) applyMigration(sqlText, version string) error {
	if !db.dialect.DDLAtomic() {
		return db.applyMigrationNonAtomic(sqlText, version)
	}
	ctx := context.Background()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin migration %s: %w", version, err)
	}
	defer tx.Rollback() // no-op after Commit

	// Claim the version row inside the transaction (dialect-portable
	// insert-ignore with automatic placeholder rebinding). INSERT IGNORE is
	// kept deliberately: the version is an internally generated fixed-format
	// content hash with no foreign keys, so there is no FK/truncation error
	// to stay fatal, and the form is portable across all three dialects.
	res, err := tx.InsertIgnore(ctx, "schema_migrations", []string{"version"}, []string{"version"}, version)
	if err != nil {
		return fmt.Errorf("claim migration %s: %w", version, err)
	}
	if n, rerr := res.RowsAffected(); rerr == nil && n == 0 {
		// Another instance recorded this version between the outside check
		// and this claim. Its transaction owns the migration; ours must not
		// run the statements a second time.
		return errMigrationAppliedElsewhere
	}

	for _, stmt := range splitStatements(sqlText) {
		// Each statement runs under its own savepoint, so a tolerated error
		// does not poison the transaction: on PostgreSQL a failed statement
		// aborts the whole transaction (every following command fails with
		// 25P02), and without ROLLBACK TO the already-exists skip below would
		// leave the transaction unusable. Recovery is per-statement — a
		// multi-object statement (e.g. ADD COLUMN a, ADD COLUMN b) is
		// skipped wholesale, so a missing later object in a replayed
		// migration stays missing.
		if _, err := tx.ExecContext(ctx, "SAVEPOINT gozone_migration_stmt"); err != nil {
			return fmt.Errorf("migration %s: savepoint: %w", version, err)
		}
		_, err := tx.ExecContext(ctx, stmt)
		if err != nil {
			// An already-existing object is skipped STATEMENT BY STATEMENT:
			// a re-run migration (edited content hash, or a database whose
			// objects predate tracking) used to abort at its first
			// already-exists error and every FOLLOWING statement was silently
			// dropped — on MySQL, where DDL implicitly commits, that left a
			// partially applied migration recorded as fully applied. Skipping
			// just the offending statement lets the remaining ones run.
			if !db.dialect.IsAlreadyExistsError(err) {
				return fmt.Errorf("migration %s failed: %w\nSQL: %s", version, err, stmt)
			}
			if _, rbErr := tx.ExecContext(ctx, "ROLLBACK TO SAVEPOINT gozone_migration_stmt"); rbErr != nil {
				return fmt.Errorf("migration %s: rollback to savepoint: %v (original error: %w)",
					version, rbErr, err)
			}
			logger.Warn("migration statement skipped: object already exists",
				"version", version, "statement", firstLine(stmt), "error", err)
		}
		// Keep the savepoint stack clean: a tolerated error would otherwise
		// leave the savepoint active for the next iteration. Shared by the
		// success and tolerated-error paths.
		if _, err := tx.ExecContext(ctx, "RELEASE SAVEPOINT gozone_migration_stmt"); err != nil {
			return fmt.Errorf("migration %s: release savepoint: %w", version, err)
		}
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit migration %s: %w", version, err)
	}
	return nil
}

// applyMigrationNonAtomic is the applyMigration variant for dialects whose
// DDL implicitly commits (MySQL/MariaDB — see DDLAtomic). The statements run
// outside any transaction, each taking effect immediately, and the version
// row is recorded only after the last statement succeeds; the caller's
// cluster-wide migration lock serializes concurrent instances. An
// already-existing object is skipped statement by statement so a re-run
// after a midway failure can complete.
func (db *DB) applyMigrationNonAtomic(sqlText, version string) error {
	ctx := context.Background()
	for _, stmt := range splitStatements(sqlText) {
		if _, err := db.ExecContext(ctx, stmt); err != nil {
			if db.dialect.IsAlreadyExistsError(err) {
				logger.Warn("migration statement skipped: object already exists",
					"version", version, "statement", firstLine(stmt), "error", err)
				continue
			}
			return fmt.Errorf("migration %s failed: %w\nSQL: %s", version, err, stmt)
		}
	}

	// INSERT IGNORE is kept deliberately (see applyMigration): the version is
	// an internally generated fixed-format content hash with no foreign keys,
	// so there is no FK/truncation error to stay fatal.
	res, err := db.InsertIgnore(ctx, "schema_migrations", []string{"version"}, []string{"version"}, version)
	if err != nil {
		return fmt.Errorf("record migration %s: %w", version, err)
	}
	if n, rerr := res.RowsAffected(); rerr == nil && n == 0 {
		// The version appeared between the caller's outside check and this
		// insert (lock bypassed by a foreign tool). The statements are
		// idempotent by design, so nothing to undo: report and move on.
		logger.Info("migration recorded concurrently by another instance; skipping", "version", version)
	}
	return nil
}

// splitStatements splits a possibly multi-statement SQL string into individual
// statements. It is needed so a migration can carry several statements and
// still be applied uniformly across dialects within one transaction, given the
// MySQL driver has MultiStatements disabled.
//
// The splitter honours single-quoted string literals (with ” escaping) and
// "--" line comments, so a ';' inside a literal or comment does not start a
// new statement. Block comments and dollar-quoted strings are intentionally
// unsupported; GoZone migrations are plain DDL and use neither.
func splitStatements(sql string) []string {
	var (
		out      []string
		sb       strings.Builder
		inString bool
	)
	flush := func() {
		s := strings.TrimSpace(sb.String())
		if s != "" {
			out = append(out, s)
		}
		sb.Reset()
	}
	for i := 0; i < len(sql); i++ {
		c := sql[i]
		// Line comment: copy through to the newline without treating ';' as
		// a separator.
		if !inString && c == '-' && i+1 < len(sql) && sql[i+1] == '-' {
			for i < len(sql) && sql[i] != '\n' {
				sb.WriteByte(sql[i])
				i++
			}
			if i < len(sql) {
				sb.WriteByte(sql[i])
			}
			continue
		}
		if c == '\'' {
			sb.WriteByte(c)
			if inString {
				// Escaped '' keeps the string open; otherwise this closes it.
				if i+1 < len(sql) && sql[i+1] == '\'' {
					sb.WriteByte(sql[i+1])
					i++
				} else {
					inString = false
				}
			} else {
				inString = true
			}
			continue
		}
		if c == ';' && !inString {
			flush()
			continue
		}
		sb.WriteByte(c)
	}
	flush()
	return out
}

// migrateOldVersions converts legacy vNNN version identifiers stored in
// schema_migrations to content-based hashes. This preserves tracking when
// upgrading from the previous index-based scheme. The positional vNNN→hash
// conversion assumes the migrations list is append-only and never reordered;
// reordering would silently mark the wrong migration applied, so out-of-range
// rows (unparseable index, negative, or beyond the list) fail startup instead
// of being skipped. In-range rows convert; hash-versioned rows are untouched.
func (db *DB) migrateOldVersions() error {
	rows, err := db.Conn.Query("SELECT version FROM schema_migrations")
	if err != nil {
		return fmt.Errorf("list existing versions: %w", err)
	}
	defer rows.Close()

	migrations := db.dialect.Migrations()
	var toUpdate []struct{ old, new string }
	for rows.Next() {
		var version string
		if err := rows.Scan(&version); err != nil {
			return fmt.Errorf("scan version: %w", err)
		}
		matches := oldVersionRegex.FindStringSubmatch(version)
		if matches == nil {
			continue
		}
		idx, err := strconv.Atoi(matches[1])
		if err != nil || idx < 0 || idx >= len(migrations) {
			return fmt.Errorf("legacy migration version %s is out of range for this binary's migration list (0..%d): refusing to guess the content-hash mapping", version, len(migrations)-1)
		}
		toUpdate = append(toUpdate, struct{ old, new string }{version, migrationVersion(migrations[idx])})
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("iterate versions: %w", err)
	}

	for _, u := range toUpdate {
		if _, err := db.Conn.Exec(
			db.dialect.Rebind("UPDATE schema_migrations SET version = ? WHERE version = ?"),
			u.new, u.old,
		); err != nil {
			return fmt.Errorf("update version %s -> %s: %w", u.old, u.new, err)
		}
		logger.Info("migrated legacy migration version", "old", u.old, "new", u.new)
	}
	return nil
}
