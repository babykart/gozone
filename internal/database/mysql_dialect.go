package database

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"database/sql/driver"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/babykart/gozone/internal/logger"

	"github.com/go-sql-driver/mysql"
)

type mysqlDialect struct {
	// dbName is the target database parsed from the DSN, used to namespace
	// zone advisory locks so separate databases on one MySQL server do not
	// contend on the same zone lock once all instances are upgraded.
	dbName string
}

func (m *mysqlDialect) DriverName() string { return "mysql" }

func (m *mysqlDialect) TimestampType() string { return "DATETIME" }

func (m *mysqlDialect) DSN(dsn string) string {
	// ParseDSN preserves existing query parameters, avoids the double '?' bug
	// when the DSN already contains options, and lets us set ParseTime cleanly.
	// MultiStatements is intentionally left disabled for defense-in-depth.
	//
	// The session time zone is forced to UTC and Loc pinned to time.UTC: both
	// are correctness settings, not tuning knobs, and override any caller
	// value. Without them, CURRENT_TIMESTAMP / NOW() write the server's local
	// wall time into the naive DATETIME columns while Go reads them back as
	// UTC — every cutoff comparison (tokens_valid_after, expires_at purges)
	// would skew by the zone offset. With them, SQL-side CURRENT_TIMESTAMP
	// writes and Go-side time.Time round-trip identically as UTC.
	//
	// ClientFoundRows is forced off for the same reason: RowsAffected-based
	// duplicate detection (InsertSkipDuplicate callers: seed idempotency,
	// identity-link conflict detection, SSO group-sync audit dedup) depends
	// on the default affected-rows mode — with CLIENT_FOUND_ROWS, an ON
	// DUPLICATE KEY UPDATE no-change returns 1 instead of 0 and duplicates
	// would be misread as inserts.
	if cfg, err := mysql.ParseDSN(dsn); err == nil {
		m.dbName = cfg.DBName
		cfg.ParseTime = true
		cfg.Loc = time.UTC
		cfg.ClientFoundRows = false
		if cfg.Params == nil {
			cfg.Params = make(map[string]string)
		}
		cfg.Params["time_zone"] = "'+00:00'"
		return cfg.FormatDSN()
	}

	// Fallback for unparseable DSNs: append parseTime, the UTC session
	// time zone and clientFoundRows=false without producing '??' (the driver
	// percent-decodes param values, hence the encoded quoting of '+00:00').
	m.dbName = ""
	sep := "?"
	if strings.Contains(dsn, "?") {
		sep = "&"
	}
	return dsn + sep + "parseTime=true&time_zone=%27%2B00%3A00%27&clientFoundRows=false"
}

func (m *mysqlDialect) MaxOpenConns() int { return 25 }

// MaxIdleConns keeps the pool warm at the open limit so bursts don't pay the
// connect/auth cost.
func (m *mysqlDialect) MaxIdleConns() int { return defaultMaxIdleConns }

// ConnMaxLifetime recycles connections before MySQL's wait_timeout or an
// intermediary LB/proxy silently drops them.
func (m *mysqlDialect) ConnMaxLifetime() time.Duration { return defaultConnMaxLifetime }

func (m *mysqlDialect) Rebind(query string) string { return query }

func (m *mysqlDialect) InsertIgnore(table string, columns, _ []string) string {
	return fmt.Sprintf("INSERT IGNORE INTO %s (%s) VALUES (%s)", table, strings.Join(columns, ", "), placeholders(len(columns)))
}

// InsertSkipDuplicate uses ON DUPLICATE KEY UPDATE with a self-assignment
// no-op instead of INSERT IGNORE: a duplicate key updates nothing and
// returns no error, while foreign-key, CHECK and data-conversion errors
// still fail the statement — INSERT IGNORE would silently downgrade those
// to warnings.
func (m *mysqlDialect) InsertSkipDuplicate(table string, columns, _ []string) string {
	cols := strings.Join(columns, ", ")
	return fmt.Sprintf("INSERT INTO %s (%s) VALUES (%s) ON DUPLICATE KEY UPDATE %s = %s",
		table, cols, placeholders(len(columns)), columns[0], columns[0])
}

// SupportsInsertReturning returns false: Oracle MySQL has no RETURNING clause
// (only MariaDB 10.5+ does), so DB/Tx.ExecReturnID falls back to
// sql.Result.LastInsertId, which go-sql-driver/mysql supports.
func (m *mysqlDialect) SupportsInsertReturning() bool { return false }

// RateLimitHitUpsert: ON DUPLICATE KEY UPDATE — a single statement that takes
// the exclusive lock directly. The former INSERT IGNORE (shared lock) +
// UPDATE (exclusive) pair could interleave with a concurrent writer into a
// deadlock on MySQL, and the limiter then failed open. MySQL has no
// RETURNING, so the caller reads the count with a follow-up SELECT in the
// same transaction.
func (m *mysqlDialect) RateLimitHitUpsert() (string, bool) {
	return `INSERT INTO rate_limit_counters (bucket_key, window_start, hits)
		VALUES (?, ?, 1)
		ON DUPLICATE KEY UPDATE hits = hits + 1`, false
}

// SSOIDTokenUpsert: ON DUPLICATE KEY UPDATE — a single statement that takes
// the exclusive row lock directly. The deliberate VALUES() form works on both
// MySQL 8 and MariaDB, which share this dialect struct (the row-alias
// `AS new` syntax is MySQL-8.0.19+ only).
func (m *mysqlDialect) SSOIDTokenUpsert() string {
	return `INSERT INTO sso_id_tokens (session_id, id_token, expires_at) VALUES (?, ?, ?) ON DUPLICATE KEY UPDATE id_token = VALUES(id_token), expires_at = VALUES(expires_at)`
}

// RevokeTokenUpsert: ON DUPLICATE KEY UPDATE with LEAST() keeping the
// EARLIEST revoked_at on conflict — a logout or policy denial landing inside
// the refresh grace window pulls the effective time back, and a later
// in-flight refresh re-asserting its grace deadline must not push it out
// again. The deliberate VALUES() form works on both MySQL 8 and MariaDB,
// which share this dialect struct. revoked_at is bound explicitly so the
// write does not rely on the column's CURRENT_TIMESTAMP default.
func (m *mysqlDialect) RevokeTokenUpsert() string {
	return `INSERT INTO revoked_tokens (jti, user_id, expires_at, revoked_at) VALUES (?, ?, ?, ?) ON DUPLICATE KEY UPDATE revoked_at = LEAST(revoked_tokens.revoked_at, VALUES(revoked_at))`
}

// Bounds for MySQL named-lock acquisition: the per-attempt wait and the total
// number of attempts before giving up. Migration and zone locks share these
// bounds so every cluster-wide lock acquisition stays finite.
const (
	mysqlLockTimeoutSec   = 60
	mysqlLockMaxAttempts  = 5
	mysqlLockRetryBackoff = 5 * time.Second
)

// zoneLockReleaseTimeout bounds the RELEASE_LOCK round trip: during a
// network partition a healthy wait would block on TCP retransmissions for
// many minutes while the caller's local zone semaphore stays held, stalling
// every write for the zone. Past this deadline the connection is
// invalidated (already the behavior for any release error) so the pool
// discards it and MySQL frees the lock when the session dies.
const zoneLockReleaseTimeout = 5 * time.Second

// LockMigrations acquires a named MySQL lock so only one instance runs
// migrations at a time. The lock is released by the returned function.
// Unlike zone locks, 'gozone_migrations' intentionally stays unscoped by
// database: cross-deployment serialization is harmless (a waiter simply
// retries), whereas renaming the lock would break mutual exclusion with
// older binaries during a rolling migration.
//
// GET_LOCK and RELEASE_LOCK are session-scoped: they must execute on the
// same database connection. A single *sql.Conn is pinned from the pool for
// the entire acquire/release lifecycle so the release runs on the same
// session that holds the lock. Without this pinning, *sql.DB.Exec borrows
// a different connection per call and the release is a silent no-op,
// leaking the lock until the original connection is closed by the pool.
func (m *mysqlDialect) LockMigrations(pool *sql.DB) (func(), error) {
	ctx := context.Background()
	conn, err := pool.Conn(ctx)
	if err != nil {
		return nil, fmt.Errorf("acquire connection for migration lock: %w", err)
	}
	// GET_LOCK returns 1 on success, 0 on timeout, or NULL on an internal
	// error (out of memory, thread killed, or the connection/thread limit
	// being reached). Neither 0 nor NULL is a driver error, so the result row
	// must be scanned — ExecContext + error inspection alone would silently
	// proceed without holding the lock.
	//
	// The timeout is finite rather than -1 (infinite). An infinite timeout
	// pins a MySQL thread for as long as the lock is held elsewhere, and under
	// multi-instance startup (or a slow/stuck holder) that exhausts MySQL's
	// connection/thread pool — which then makes GET_LOCK itself return NULL,
	// the exact "thread limit" failure gozone boots into. Migrations finish in
	// seconds, so 60s is a generous per-attempt bound — and a TIMED-OUT
	// attempt is retried (up to ≈ 5 minutes total) so a long migration on the
	// holder no longer aborts a waiting replica's startup. A NULL is retried
	// for the same span because it can also reflect a transient server-side
	// hiccup that clears on its own.
	query := fmt.Sprintf("SELECT GET_LOCK('gozone_migrations', %d)", mysqlLockTimeoutSec)
	var got sql.NullInt64
	for attempt := 1; ; attempt++ {
		got = sql.NullInt64{}
		if err := conn.QueryRowContext(ctx, query).Scan(&got); err != nil {
			conn.Close() // #nosec G104 -- best-effort cleanup on error path
			return nil, fmt.Errorf("acquire migration lock: %w", err)
		}
		// Retry while the lock was not acquired (NULL internal error or a
		// timed-out attempt); a definitive 1 (acquired) breaks immediately,
		// and the final attempt falls through to mysqlGetLockResult.
		if !mysqlLockRetryable(got) || attempt >= mysqlLockMaxAttempts {
			break
		}
		logger.Warn("GET_LOCK not acquired (timed out or NULL); retrying",
			"attempt", attempt, "of", mysqlLockMaxAttempts, "backoff", mysqlLockRetryBackoff.String())
		time.Sleep(mysqlLockRetryBackoff)
	}
	if err := mysqlGetLockResult(got); err != nil {
		conn.Close() // #nosec G104 -- best-effort cleanup on error path
		return nil, fmt.Errorf("acquire migration lock: %w", err)
	}
	released := false
	release := func() {
		if released {
			return
		}
		released = true
		if err := releaseMySQLNamedLock(conn, "SELECT RELEASE_LOCK('gozone_migrations')"); err != nil {
			logger.Error("failed to release mysql migration lock; invalidated the pinned connection so the pool drops it and MySQL frees the lock at session end", "error", err)
		}
		conn.Close() // #nosec G104 -- best-effort cleanup; after invalidation the pool discards the physical connection
	}
	return release, nil
}

// releaseMySQLNamedLock releases a named advisory lock on the pinned session
// under a bounded deadline (zoneLockReleaseTimeout) and invalidates the
// connection when the release is not positively confirmed. RELEASE_LOCK
// returns 1 only when THIS session released the lock; 0 (not held by this
// session) or NULL (unknown lock) means the session may still own it. Closing
// a healthy *sql.Conn merely returns the physical connection to the pool:
// MySQL keeps the session — and the named lock — alive until ConnMaxLifetime,
// blocking every other writer for the zone cluster-wide. Worse, GET_LOCK is
// reentrant per session, so a re-served connection would acquire instantly
// without any real exclusion. Invalidating via Raw(driver.ErrBadConn) makes
// the pool discard the physical connection on Close; MySQL frees the lock
// when the server-side session dies. The deadline bounds a stalled round trip
// during a network partition so the caller's local zone semaphore is not held
// hostage to TCP retransmissions; a deadline error surfaces from
// QueryRowContext and takes the same invalidation path as any other release
// failure.
func releaseMySQLNamedLock(conn *sql.Conn, query string, args ...any) error {
	var got sql.NullInt64
	ctx, cancel := context.WithTimeout(context.Background(), zoneLockReleaseTimeout)
	defer cancel()
	if err := conn.QueryRowContext(ctx, query, args...).Scan(&got); err != nil {
		invalidateMySQLConn(conn)
		return fmt.Errorf("RELEASE_LOCK failed: %w", err)
	}
	if err := mysqlReleaseLockResult(got); err != nil {
		invalidateMySQLConn(conn)
		return err
	}
	return nil
}

// mysqlReleaseLockResult classifies the integer returned by MySQL's
// RELEASE_LOCK: 1 = released by this session, 0 = the lock was not held by
// this session, NULL = the lock never existed (or an internal error). Any
// value other than 1 is an anomaly: the caller must not assume the session
// is lock-free. Extracted as a pure function so the classification is
// unit-testable without a live MySQL, mirroring mysqlGetLockResult.
func mysqlReleaseLockResult(got sql.NullInt64) error {
	switch {
	case !got.Valid:
		return errors.New("RELEASE_LOCK returned NULL (unknown lock or internal error)")
	case got.Int64 == 0:
		return errors.New("RELEASE_LOCK returned 0 (lock not held by this session)")
	case got.Int64 == 1:
		return nil
	default:
		return fmt.Errorf("RELEASE_LOCK returned unexpected value %d", got.Int64)
	}
}

// invalidateMySQLConn marks the pinned connection bad so the pool discards
// the physical connection on Close instead of returning it to service.
func invalidateMySQLConn(conn *sql.Conn) {
	_ = conn.Raw(func(driverConn any) error { return driver.ErrBadConn }) // #nosec G104 -- invalidation is by design an ignored sentinel; the caller logs the real failure
}

// legacyMySQLZoneLockName derives the pre-namespacing zone lock name, which
// hashes only the zone ID. It is kept as a rolling-upgrade compatibility shim
// so old binaries (which take only this lock) and new binaries (which take
// both) keep mutual exclusion while a mixed fleet overlaps. MySQL lock names
// are limited to 64 characters, while DNS names can be longer, so the zone
// identity is hashed and the readable prefix stays short.
func legacyMySQLZoneLockName(zoneID string) string {
	sum := sha256.Sum256([]byte("github.com/babykart/gozone/zone/" + zoneID))
	return "gozone_zone_" + hex.EncodeToString(sum[:16])
}

// mysqlZoneLockName derives a deterministic named lock for a zone scoped to
// the target database, so two databases sharing one MySQL server stop
// serializing writes to the same zone name — full cross-database isolation
// applies once the legacy shim name is removed (the shim deliberately keeps
// same-zone cross-database contention during rolling upgrades). Hashing
// dbName + zoneID keeps the name within MySQL's 64-character limit regardless
// of database or zone length.
func mysqlZoneLockName(dbName, zoneID string) string {
	sum := sha256.Sum256([]byte("github.com/babykart/gozone/zone/" + dbName + "/" + zoneID))
	return "gozone_zone_" + hex.EncodeToString(sum[:16])
}

// zoneLockNames returns the advisory lock names LockZone acquires for zoneID,
// in acquisition order: the legacy unscoped name first, then the DB-scoped
// name. Defensively dedupes if the two derivations ever produced the same
// string (GET_LOCK is reentrant per session, so taking it twice would skew
// release accounting).
func (m *mysqlDialect) zoneLockNames(zoneID string) []string {
	legacy := legacyMySQLZoneLockName(zoneID)
	scoped := mysqlZoneLockName(m.dbName, zoneID)
	if scoped == legacy {
		return []string{legacy}
	}
	return []string{legacy, scoped}
}

// LockZone acquires the MySQL named locks for one zone on a single pinned
// connection (GET_LOCK and RELEASE_LOCK are session-scoped). Acquisition is
// bounded and retried per name so a slow writer on another instance cannot
// pin this process indefinitely.
//
// Rolling-upgrade compatibility shim: the legacy unscoped lock is acquired
// first, then the DB-scoped lock, and release frees them in reverse order.
// Mixed old/new binaries keep mutual exclusion through the shared legacy name
// during an upgrade overlap. Remove the legacy lock once all deployments run
// a version that includes DB-scoped lock names.
func (m *mysqlDialect) LockZone(ctx context.Context, pool *sql.DB, zoneID string) (func(), error) {
	conn, err := pool.Conn(ctx)
	if err != nil {
		return nil, fmt.Errorf("acquire connection for zone lock: %w", err)
	}
	names := m.zoneLockNames(zoneID)
	query := fmt.Sprintf("SELECT GET_LOCK(?, %d)", mysqlLockTimeoutSec)

	// failAcquire cleans up after a failed acquisition. Any names already
	// confirmed held are released best-effort in reverse order, and the
	// pinned connection is invalidated whenever a lock was held (or a GET_LOCK
	// round trip errored with an unknown server-side outcome) so a session
	// that might still own a lock never returns to the pool — GET_LOCK is
	// reentrant per session, and MySQL frees every lock on session death.
	held := make([]string, 0, len(names))
	failAcquire := func(acqErr error, outcomeUnknown bool) (func(), error) {
		for i := len(held) - 1; i >= 0; i-- {
			if err := releaseMySQLNamedLock(conn, "SELECT RELEASE_LOCK(?)", held[i]); err != nil {
				logger.Error("failed to release mysql zone lock during acquisition cleanup", "zone", zoneID, "lock", held[i], "error", err)
			}
		}
		if len(held) > 0 || outcomeUnknown {
			invalidateMySQLConn(conn)
		}
		conn.Close() // #nosec G104 -- best-effort cleanup; after invalidation the pool discards the physical connection
		return nil, acqErr
	}

	for _, name := range names {
		var got sql.NullInt64
		for attempt := 1; ; attempt++ {
			got = sql.NullInt64{}
			if err := conn.QueryRowContext(ctx, query, name).Scan(&got); err != nil {
				return failAcquire(fmt.Errorf("acquire zone lock: %w", err), true)
			}
			if !mysqlLockRetryable(got) || attempt >= mysqlLockMaxAttempts {
				break
			}
			select {
			case <-ctx.Done():
				return failAcquire(ctx.Err(), false)
			case <-time.After(mysqlLockRetryBackoff):
			}
		}
		if err := mysqlGetLockResult(got); err != nil {
			// A definitive 0/NULL means THIS name was not acquired; any
			// earlier names in held are released and the conn invalidated.
			return failAcquire(fmt.Errorf("acquire zone lock: %w", err), false)
		}
		held = append(held, name)
	}

	released := false
	release := func() {
		if released {
			return
		}
		released = true
		// Reverse order: DB-scoped lock first, legacy shim second.
		for i := len(held) - 1; i >= 0; i-- {
			if err := releaseMySQLNamedLock(conn, "SELECT RELEASE_LOCK(?)", held[i]); err != nil {
				logger.Error("failed to release mysql zone lock; invalidated the pinned connection so the pool drops it and MySQL frees the lock at session end", "zone", zoneID, "lock", held[i], "error", err)
			}
		}
		conn.Close() // #nosec G104 -- best-effort cleanup; after invalidation the pool discards the physical connection
	}
	return release, nil
}

// mysqlLockRetryable reports whether a GET_LOCK result warrants another
// attempt: NULL (internal error, often transient) or 0 (timed out — the
// holder may still be running its operation). A definitive 1 (acquired) and
// any other unexpected value are not retryable.
func mysqlLockRetryable(got sql.NullInt64) bool {
	return !got.Valid || got.Int64 == 0
}

// mysqlGetLockResult classifies the integer returned by MySQL's GET_LOCK:
// 1 = lock acquired, 0 = timed out (not the lock owner), NULL = internal
// error (e.g. out of memory or the thread limit was reached). It returns a
// non-nil error for any value other than 1, so no caller proceeds without
// holding the lock. Extracted as a pure function so the classification is
// unit-testable without a live MySQL.
func mysqlGetLockResult(got sql.NullInt64) error {
	switch {
	case !got.Valid:
		return errors.New("GET_LOCK returned NULL (internal MySQL error, e.g. out of memory or thread limit)")
	case got.Int64 == 0:
		return errors.New("GET_LOCK timed out")
	case got.Int64 != 1:
		return fmt.Errorf("GET_LOCK returned unexpected value %d", got.Int64)
	}
	return nil
}

// mysqlAlreadyExistsCodes are MySQL error numbers that indicate a DDL operation
// tried to create an object that is already present. Used by
// IsAlreadyExistsError so the migration runner can tolerate re-running a
// previously-applied migration whose content hash changed.
var mysqlAlreadyExistsCodes = map[uint16]bool{
	1050: true, // ER_TABLE_EXISTS_ERROR  - Table already exists
	1060: true, // ER_DUP_FIELDNAME       - Duplicate column name
	1061: true, // ER_DUP_KEYNAME         - Duplicate key name (index)
	1068: true, // ER_MULTIPLE_PRI_KEY    - Multiple primary key defined
	1091: true, // ER_CANT_DROP_FIELD_OR_KEY - index/column already dropped
	1826: true, // ER_DUP_FOREIGN_KEY_NAME - Duplicate foreign key constraint name
}

// IsAlreadyExistsError reports whether err is a MySQL "object already exists"
// DDL error (duplicate table/column/index/key).
func (m *mysqlDialect) IsAlreadyExistsError(err error) bool {
	var myErr *mysql.MySQLError
	if errors.As(err, &myErr) {
		return mysqlAlreadyExistsCodes[myErr.Number]
	}
	return false
}

// mysqlUniqueViolationNumber is the MySQL error number for a unique-key
// violation: ER_DUP_ENTRY (1062) — "Duplicate entry '...' for key ...".
// Used by IsUniqueViolation.
const mysqlUniqueViolationNumber = 1062

// IsUniqueViolation reports whether err is a MySQL ER_DUP_ENTRY (1062),
// detected via the typed *mysql.MySQLError so the check is independent of
// the driver message wording.
func (m *mysqlDialect) IsUniqueViolation(err error) bool {
	var myErr *mysql.MySQLError
	if errors.As(err, &myErr) {
		return myErr.Number == mysqlUniqueViolationNumber
	}
	return false
}

// DDLAtomic is false for MySQL/MariaDB: most DDL statements implicitly
// commit, so a migration transaction cannot be rolled back. The migration
// runner therefore applies the statements first and records the version only
// after the last one succeeds.
func (m *mysqlDialect) DDLAtomic() bool { return false }

func (m *mysqlDialect) Migrations() []string {
	return []string{
		`CREATE TABLE IF NOT EXISTS users (
			id INT AUTO_INCREMENT PRIMARY KEY,
			username VARCHAR(255) NOT NULL UNIQUE,
			email VARCHAR(255) NOT NULL UNIQUE,
			password_hash TEXT NOT NULL,
			first_name VARCHAR(255) NOT NULL DEFAULT '',
			last_name VARCHAR(255) NOT NULL DEFAULT '',
			role VARCHAR(50) NOT NULL DEFAULT 'user',
			enabled TINYINT NOT NULL DEFAULT 1,
			created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
			updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`,
		`CREATE TABLE IF NOT EXISTS settings (
			id INT AUTO_INCREMENT PRIMARY KEY,
			` + "`key`" + ` VARCHAR(255) NOT NULL UNIQUE,
			value TEXT NOT NULL DEFAULT ''
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`,
		`CREATE TABLE IF NOT EXISTS activity_logs (
			id INT AUTO_INCREMENT PRIMARY KEY,
			user_id INT,
			zone_id VARCHAR(255),
			action VARCHAR(255) NOT NULL,
			details TEXT NOT NULL DEFAULT '',
			created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
			FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL,
			KEY idx_activity_logs_user_id (user_id),
			KEY idx_activity_logs_zone_id (zone_id),
			KEY idx_activity_logs_zone_created (zone_id, created_at),
			KEY idx_activity_logs_created_at (created_at)
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`,
		`CREATE TABLE IF NOT EXISTS api_keys (
			id INT AUTO_INCREMENT PRIMARY KEY,
			user_id INT NOT NULL,
			key_hash VARCHAR(255) NOT NULL UNIQUE,
			description TEXT NOT NULL DEFAULT '',
			last_used_at DATETIME,
			created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
			expires_at DATETIME,
			FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`,
		`CREATE TABLE IF NOT EXISTS zone_groups (
			id INT AUTO_INCREMENT PRIMARY KEY,
			name VARCHAR(255) NOT NULL UNIQUE,
			description TEXT NOT NULL DEFAULT '',
			created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`,
		`CREATE TABLE IF NOT EXISTS zone_group_members (
			group_id INT NOT NULL,
			user_id INT NOT NULL,
			PRIMARY KEY (group_id, user_id),
			FOREIGN KEY (group_id) REFERENCES zone_groups(id) ON DELETE CASCADE,
			FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
			KEY idx_zone_group_members_user (user_id)
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`,
		`CREATE TABLE IF NOT EXISTS zone_group_zones (
			group_id INT NOT NULL,
			zone_id VARCHAR(255) NOT NULL,
			PRIMARY KEY (group_id, zone_id),
			FOREIGN KEY (group_id) REFERENCES zone_groups(id) ON DELETE CASCADE,
			KEY idx_zone_group_zones_group (group_id),
			KEY idx_zone_group_zones_zone (zone_id)
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`,
		`CREATE TABLE IF NOT EXISTS zone_templates (
			id INT AUTO_INCREMENT PRIMARY KEY,
			name VARCHAR(255) NOT NULL UNIQUE,
			description TEXT NOT NULL DEFAULT '',
			is_builtin TINYINT NOT NULL DEFAULT 0,
			created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
			updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`,
		`CREATE TABLE IF NOT EXISTS zone_template_records (
			id INT AUTO_INCREMENT PRIMARY KEY,
			template_id INT NOT NULL,
			name VARCHAR(255) NOT NULL,
			type VARCHAR(16) NOT NULL,
			content TEXT NOT NULL,
			ttl INT NOT NULL DEFAULT 3600,
			priority INT NOT NULL DEFAULT 0,
			disabled TINYINT NOT NULL DEFAULT 0,
			FOREIGN KEY (template_id) REFERENCES zone_templates(id) ON DELETE CASCADE
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`,
		`CREATE TABLE IF NOT EXISTS revoked_tokens (
			jti VARCHAR(255) PRIMARY KEY,
			user_id INT NOT NULL,
			expires_at DATETIME NOT NULL,
			revoked_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
			KEY idx_revoked_tokens_expires_at (expires_at)
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`,
		`ALTER TABLE activity_logs ADD COLUMN old_value TEXT NOT NULL DEFAULT '', ADD COLUMN new_value TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE users ADD COLUMN failed_login_attempts INT NOT NULL DEFAULT 0`,
		`ALTER TABLE users ADD COLUMN locked_until DATETIME NULL`,
		`CREATE TABLE IF NOT EXISTS login_attempts (
			id INT AUTO_INCREMENT PRIMARY KEY,
			username VARCHAR(255) NOT NULL,
			user_id INT,
			ip_address VARCHAR(64) NOT NULL DEFAULT '',
			success TINYINT NOT NULL DEFAULT 0,
			attempted_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
			FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL,
			KEY idx_login_attempts_username (username, attempted_at),
			KEY idx_login_attempts_ip (ip_address, attempted_at),
			KEY idx_login_attempts_user (user_id, attempted_at),
			KEY idx_login_attempts_attempted_at (attempted_at)
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`,
		// Note: idx_activity_logs_zone_created was originally created inline
		// above as (zone_id, created_at) without DESC, unlike the SQLite and
		// PostgreSQL dialects which both order created_at DESC. Rebuild the
		// index with DESC so zone-scoped activity queries (ORDER BY
		// created_at DESC) are served in index order. This is a NEW migration
		// rather than an edit of the original CREATE TABLE: migrations are
		// content-hashed, so editing the original would just
		// re-run a no-op "CREATE TABLE IF NOT EXISTS" on existing databases
		// and leave the index unchanged; a new ALTER migration fixes both
		// fresh and existing databases. (MySQL < 8.0 parses DESC but ignores
		// it; MySQL 8.0+ / modern MariaDB build a real descending index.)
		`ALTER TABLE activity_logs DROP INDEX idx_activity_logs_zone_created, ADD INDEX idx_activity_logs_zone_created (zone_id, created_at DESC)`,
		`CREATE TABLE IF NOT EXISTS password_history (
			id INT AUTO_INCREMENT PRIMARY KEY,
			user_id INT NOT NULL,
			password_hash TEXT NOT NULL,
			created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
			FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
			KEY idx_password_history_user_created (user_id, created_at DESC)
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`,
		`ALTER TABLE users ADD COLUMN password_changed_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP`,
		`ALTER TABLE users ADD COLUMN must_change_password TINYINT NOT NULL DEFAULT 0`,
		// Covering index for ListAPIKeys (WHERE user_id = ?
		// ORDER BY created_at DESC). Without it the only index on api_keys is
		// idx_api_keys_key_hash (auth lookup), so per-user listing degrades to
		// a full table scan as the table grows across all users. MySQL < 8.0
		// parses DESC but ignores it; MySQL 8.0+ / modern MariaDB build a real
		// descending index (see the idx_activity_logs_zone_created note above).
		`CREATE INDEX idx_api_keys_user_created ON api_keys(user_id, created_at DESC)`,
		// revoked_tokens.user_id had no FK, so deleting a user
		// left orphan revocation rows until the expiry cleanup — unlike
		// password_history / api_keys / group_members which all cascade. Add a
		// real FK with ON DELETE CASCADE, matching the other user_id tables.
		// Pre-existing orphans are removed first so the constraint can be
		// added. The constraint is NAMED: an unnamed ADD FOREIGN KEY succeeds
		// again on every replay (MySQL mints a fresh table_ibfk_N each time,
		// silently stacking duplicate constraints), while the named form
		// fails deterministically with ER_DUP_FOREIGN_KEY_NAME (1826) which
		// the migration runner tolerates as already-applied. Databases that
		// ran the original unnamed form keep their auto-named constraint and
		// gain this named twin once — identical semantics, bounded, and
		// fresh databases get only the named one.
		`DELETE FROM revoked_tokens WHERE user_id NOT IN (SELECT id FROM users);
		ALTER TABLE revoked_tokens ADD CONSTRAINT fk_revoked_tokens_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE`,
		// OpenID Connect / OAuth2: see sqlite_dialect.go for the rationale.
		`CREATE TABLE IF NOT EXISTS external_identities (
			id INT AUTO_INCREMENT PRIMARY KEY,
			user_id INT NOT NULL,
			issuer VARCHAR(255) NOT NULL,
			subject VARCHAR(255) NOT NULL,
			created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
			UNIQUE KEY uq_external_identities_issuer_subject (issuer, subject),
			FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
			KEY idx_external_identities_user (user_id)
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`,
		// Session lifetime tracking (idle/absolute enforcement, shared across
		// instances). See sqlite_dialect.go for the rationale.
		`CREATE TABLE IF NOT EXISTS sessions (
			session_id VARCHAR(255) PRIMARY KEY,
			first_seen DATETIME NOT NULL,
			last_seen DATETIME NOT NULL,
			expires_at DATETIME NOT NULL,
			KEY idx_sessions_expires_at (expires_at)
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`,
		// Lowercased email column + index for case-insensitive
		// SSO account-linking lookup (FindUserByEmail). A generated column is
		// used instead of a functional index because the project supports
		// MySQL < 8.0.13 / MariaDB where functional indexes are unavailable
		// (generated columns are supported there; see the
		// idx_activity_logs_zone_created note). Works on MySQL 5.7+ and MariaDB.
		`ALTER TABLE users ADD COLUMN email_lc VARCHAR(255) GENERATED ALWAYS AS (LOWER(email)) STORED, ADD INDEX idx_users_email_lc (email_lc)`,
		// Per-user session-revocation cutoff. See
		// sqlite_dialect.go for the rationale.
		`ALTER TABLE users ADD COLUMN tokens_valid_after DATETIME NOT NULL DEFAULT '1970-01-01 00:00:00'`,
		// Distinct marker for an admin-imposed manual lock. See
		// sqlite_dialect.go for the rationale.
		`ALTER TABLE users ADD COLUMN manual_lock_until DATETIME NULL`,
		// Server-side storage of SSO ID tokens for RP-initiated logout
		// (id_token_hint). See sqlite_dialect.go for the rationale. MEDIUMTEXT
		// because Keycloak tokens carrying many realm roles/groups can exceed
		// the 64 KiB TEXT ceiling.
		`CREATE TABLE IF NOT EXISTS sso_id_tokens (
			session_id VARCHAR(64) PRIMARY KEY,
			id_token MEDIUMTEXT NOT NULL,
			expires_at DATETIME NOT NULL,
			KEY idx_sso_id_tokens_expires_at (expires_at)
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`,
		// Cluster-wide fixed-window rate-limit counters. See
		// sqlite_dialect.go for the rationale. VARCHAR(191) keeps the
		// composite PRIMARY KEY under InnoDB's utf8mb4 index-length limit.
		`CREATE TABLE IF NOT EXISTS rate_limit_counters (
			bucket_key VARCHAR(191) NOT NULL,
			window_start DATETIME NOT NULL,
			hits INT NOT NULL DEFAULT 0,
			PRIMARY KEY (bucket_key, window_start)
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`,
		// Case-insensitive uniqueness for username and email. The plain
		// UNIQUE constraints are collation-dependent (utf8mb4_0900_ai_ci is
		// case-insensitive, but an operator may set a binary collation), and
		// the generated-column + UNIQUE index form keeps parity with the
		// other dialects. Replaces the non-unique email_lc index. On a
		// database with pre-existing case-duplicates this fails loudly at
		// startup; dedupe first (see sqlite_dialect.go).
		`ALTER TABLE users ADD COLUMN username_lc VARCHAR(255) GENERATED ALWAYS AS (LOWER(username)) STORED, ADD UNIQUE INDEX idx_users_username_lc (username_lc)`,
		`ALTER TABLE users DROP INDEX idx_users_email_lc, ADD UNIQUE INDEX idx_users_email_lc (email_lc)`,
		// Drop redundant indexes that duplicate UNIQUE constraints:
		// api_keys.key_hash is UNIQUE and external_identities(issuer, subject)
		// carries a UNIQUE key. Each duplicate index only added write
		// amplification. MySQL has no DROP INDEX IF EXISTS — the runner
		// tolerates ER_CANT_DROP_FIELD_OR_KEY (1091), which is how a missing
		// index surfaces, so both fresh and migrated databases converge.
		`ALTER TABLE api_keys DROP INDEX idx_api_keys_key_hash`,
		`ALTER TABLE external_identities DROP INDEX idx_external_identities_issuer_subject`,
		// PurgeRateLimitCounters deletes by window_start alone; the composite
		// primary key (bucket_key first) cannot serve that seek, so the purge
		// scanned the whole table.
		`CREATE INDEX idx_rate_limit_counters_window_start ON rate_limit_counters(window_start)`,
		// Scoped API keys. The DEFAULT backfills every pre-existing key as
		// api:write, preserving its REST behaviour in one statement; those
		// keys are no longer accepted on the MCP surface. No index: the auth
		// lookup goes through the UNIQUE key_hash, never through scope.
		`ALTER TABLE api_keys ADD COLUMN scope VARCHAR(16) NOT NULL DEFAULT 'api:write'`,
		// Per-key copy of the owner's credential_version at creation: a key
		// minted before a rotation (password change/reset, manual lock,
		// disable) carries a stale value and is refused — the monotonic
		// counter closes the same-second window a created_at comparison
		// cannot (see users.credential_version).
		`ALTER TABLE api_keys ADD COLUMN credential_version INTEGER NOT NULL DEFAULT 0`,
		// Monotonic credential counter: bumped on password rotation (every
		// path), admin manual lock and account disable. Session JWTs record
		// the value at issuance and the Auth middleware rejects stale ones,
		// closing the second-granularity window of the tokens_valid_after/iat
		// comparison (a rotation and a token minted in the same second were
		// previously both accepted, in issuance order).
		`ALTER TABLE users ADD COLUMN credential_version INTEGER NOT NULL DEFAULT 0`,
		// Cluster-wide single-use enforcement for OIDC state tokens (L-3
		// replay defence). See sqlite_dialect.go for the rationale. The
		// expires_at index is an inline KEY because MySQL has no CREATE
		// INDEX IF NOT EXISTS.
		`CREATE TABLE IF NOT EXISTS oidc_consumed_states (
			state_hash VARCHAR(64) PRIMARY KEY,
			consumed_at DATETIME NOT NULL,
			expires_at DATETIME NOT NULL,
			KEY idx_oidc_consumed_states_expires_at (expires_at)
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`,
		// Whether the account holds a real local password: SSO-provisioned
		// accounts store a random non-bcrypt placeholder hash and must be
		// exempt from password ageing (password.max_age_days). DEFAULT 1
		// preserves behaviour for every existing real-password account; the
		// follow-up UPDATE backfills the legacy SSO-provisioned rows to 0
		// (app-set passwords are always bcrypt "$2..."). Separate entries
		// follow the password_changed_at/must_change_password precedent above;
		// see sqlite_dialect.go for the full rationale.
		`ALTER TABLE users ADD COLUMN has_local_password TINYINT NOT NULL DEFAULT 1`,
		`UPDATE users SET has_local_password = 0 WHERE password_hash NOT LIKE '$2%'`,
		// Security-identifier columns must compare exactly on MySQL: the
		// table-default ai_ci collations are case- and accent-insensitive,
		// so "bob" linked the same external identity as "Bob", the SSO
		// group mapping "dns-admins" matched "DNS-Admins", and "jöe@x"
		// resolved to "joe@x". utf8mb4_bin makes the comparisons (and the
		// UNIQUE indexes) exact. Users.username is intentionally unchanged:
		// login lowercases through username_lc and usernames are ASCII.
		//
		// One entry (split on ";" by splitStatements, like the
		// revoked_tokens FK entry) so the whole change carries a single
		// content-hash version, recorded only after the last statement
		// succeeds; the MODIFYs are retry-safe after a manual dedupe.
		//
		// ROLLOUT (fail-closed): a populated MySQL 8 database can hit
		// ER_DUP_ENTRY (1062) — NO PAD "bob"/"bob " pairs collide under
		// PAD SPACE. 1062 is never tolerated: the operator deduplicates
		// manually and re-runs; see docs/ARCHITECTURE.md, "MySQL
		// security-identifier collations". ALGORITHM=COPY rebuilds the
		// STORED email_lc with the new collation and can briefly block
		// writes.
		`ALTER TABLE external_identities MODIFY issuer VARCHAR(255) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL, MODIFY subject VARCHAR(255) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL;
		ALTER TABLE zone_groups MODIFY name VARCHAR(255) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL;
		ALTER TABLE users MODIFY email VARCHAR(255) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL, MODIFY email_lc VARCHAR(255) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin GENERATED ALWAYS AS (LOWER(email)) STORED, ALGORITHM=COPY`,
	}
}
