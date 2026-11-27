package database

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"hash/fnv"
	"net/url"
	"strings"
	"time"

	"github.com/babykart/gozone/internal/logger"

	"github.com/lib/pq"
)

type postgresDialect struct{}

func (p *postgresDialect) DriverName() string { return "postgres" }

func (p *postgresDialect) TimestampType() string { return "TIMESTAMP" }

// DSN forces TimeZone=UTC on the connection string: lib/pq sends
// unrecognized keys to the server as runtime parameters, so the session (and
// therefore CURRENT_TIMESTAMP) runs on UTC, and the driver parses the naive
// `timestamp without time zone` columns in the zone the server reports — UTC
// as well. Like the SQLite pragmas, this is a correctness setting, not a
// tuning knob. URL-form DSNs are parsed and rewritten (q.Set) rather than
// appended to: lib/pq reads URL parameters with q.Get, where the FIRST value
// wins, so appending TimeZone=UTC to a URL that already carries a TimeZone
// would leave the operator's zone (e.g. Europe/Paris) in effect and skew
// every naive-timestamp comparison.
func (p *postgresDialect) DSN(dsn string) string {
	if strings.HasPrefix(dsn, "postgres://") || strings.HasPrefix(dsn, "postgresql://") {
		u, err := url.Parse(dsn)
		if err != nil {
			// Unparseable here means unparseable for the driver too; pass
			// it through untouched so the driver reports the error.
			return dsn
		}
		q := u.Query()
		q.Set("TimeZone", "UTC")
		u.RawQuery = q.Encode()
		return u.String()
	}
	return dsn + " TimeZone=UTC"
}

func (p *postgresDialect) MaxOpenConns() int { return 25 }

// MaxIdleConns keeps the pool warm at the open limit so bursts don't pay the
// connect/auth cost.
func (p *postgresDialect) MaxIdleConns() int { return defaultMaxIdleConns }

// ConnMaxLifetime recycles connections before PgBouncer/cloud proxies or the
// server drop them.
func (p *postgresDialect) ConnMaxLifetime() time.Duration { return defaultConnMaxLifetime }

func (p *postgresDialect) Rebind(query string) string { return rebindDollar(query) }

// SupportsInsertReturning returns true: PostgreSQL supports RETURNING and
// lib/pq does NOT implement sql.Result.LastInsertId, so RETURNING is the only
// portable way to obtain the inserted row's id.
func (p *postgresDialect) SupportsInsertReturning() bool { return true }

// RateLimitHitUpsert: ON CONFLICT ... DO UPDATE ... RETURNING — one
// statement, one exclusive row lock, count returned in the same round-trip.
func (p *postgresDialect) RateLimitHitUpsert() (string, bool) {
	return `INSERT INTO rate_limit_counters (bucket_key, window_start, hits)
		VALUES (?, ?, 1)
		ON CONFLICT (bucket_key, window_start) DO UPDATE SET hits = rate_limit_counters.hits + 1
		RETURNING hits`, true
}

// SSOIDTokenUpsert: ON CONFLICT ... DO UPDATE — one atomic statement;
// concurrent stores for the same session serialize on the row lock.
func (p *postgresDialect) SSOIDTokenUpsert() string {
	return `INSERT INTO sso_id_tokens (session_id, id_token, expires_at) VALUES (?, ?, ?) ON CONFLICT (session_id) DO UPDATE SET id_token = EXCLUDED.id_token, expires_at = EXCLUDED.expires_at`
}

// RevokeTokenUpsert: ON CONFLICT (jti) DO UPDATE with LEAST() keeping the
// EARLIEST revoked_at on conflict — a logout or policy denial landing inside
// the refresh grace window pulls the effective time back, and a later
// in-flight refresh re-asserting its grace deadline must not push it out
// again. revoked_at is bound explicitly so the write does not rely on the
// column's CURRENT_TIMESTAMP default.
func (p *postgresDialect) RevokeTokenUpsert() string {
	return `INSERT INTO revoked_tokens (jti, user_id, expires_at, revoked_at) VALUES (?, ?, ?, ?) ON CONFLICT (jti) DO UPDATE SET revoked_at = LEAST(revoked_tokens.revoked_at, EXCLUDED.revoked_at)`
}

func (p *postgresDialect) InsertIgnore(table string, columns, conflictColumns []string) string {
	// conflictColumns is REQUIRED for PostgreSQL: ON CONFLICT (col1, col2, ...)
	// must match an existing UNIQUE constraint or PRIMARY KEY on the table.
	// Reject the call early so a silent fallback to the wrong index can never
	// happen — the older helper that reused `columns` here masked a real
	// invariant the caller was responsible for maintaining.
	if len(conflictColumns) == 0 {
		return "-- ERROR: postgresDialect.InsertIgnore requires non-empty conflictColumns matching a UNIQUE constraint or PRIMARY KEY"
	}
	cols := strings.Join(columns, ", ")
	target := strings.Join(conflictColumns, ", ")
	return fmt.Sprintf("INSERT INTO %s (%s) VALUES (%s) ON CONFLICT (%s) DO NOTHING",
		table, cols, placeholders(len(columns)), target)
}

// InsertSkipDuplicate reuses the ON CONFLICT form: DO NOTHING only handles
// the named conflict target, so foreign-key, CHECK and conversion errors
// still fail the statement (and thereby the transaction).
func (p *postgresDialect) InsertSkipDuplicate(table string, columns, conflictColumns []string) string {
	return p.InsertIgnore(table, columns, conflictColumns)
}

// postgresAdvisoryLockKey derives the migration advisory-lock key from the
// module path. The previous constant 42 was banal enough that any other
// application sharing the PostgreSQL cluster could take (or hold) it. A
// stable FNV-1a hash of a GoZone-specific string gives a distinctive,
// deterministic key.
func postgresAdvisoryLockKey() int64 {
	h := fnv.New64a()
	// #nosec G104 -- hash.Hash's Write never returns an error.
	h.Write([]byte("github.com/babykart/gozone/schema-migrations"))
	// #nosec G115 -- intentional bit-pattern reinterpretation: PostgreSQL
	// advisory-lock keys are signed int64, and an arbitrary (possibly
	// "negative") key is exactly what we want from a hash.
	return int64(h.Sum64())
}

// Bounds for the PostgreSQL migration-lock acquisition: the per-attempt wait
// (statement_timeout) and the total number of attempts before giving up
// (≈ 5 minutes with the backoff). Migrations finish in seconds; the bound
// exists so a stuck holder cannot pin a replica's startup forever.
const (
	postgresLockTimeoutSecs = 60
	postgresLockMaxAttempts = 5
	postgresLockBackoff     = 5 * time.Second
)

// LockMigrations acquires a PostgreSQL advisory lock so only one instance
// runs migrations at a time. The lock is released by the returned function.
//
// The lock is transaction-scoped (pg_advisory_xact_lock) and held by an open
// transaction on a single pinned *sql.Conn:
//
//   - It auto-releases at COMMIT/ROLLBACK, so the release can never silently
//     miss the session, and it works behind PgBouncer in transaction pooling
//     mode, where a session-level pg_advisory_lock can be taken on one server
//     session and released on another, leaking the lock until that session
//     dies.
//   - The wait is bounded: SET LOCAL statement_timeout caps each attempt
//     (advisory-lock waits honour it) and the acquisition is retried with a
//     backoff. The previous unqualified pg_advisory_lock waited FOREVER,
//     pinning a pooled connection and every replica's startup behind a slow
//     or stuck holder.
//   - The lock-holding transaction is exempted from
//     idle_in_transaction_session_timeout: it is idle by design while the
//     migration statements run on the shared pool, and a server-configured
//     idle timeout would otherwise kill the backend mid-migration and
//     silently drop the advisory lock.
//   - The key is derived from the module path instead of the banal 42.
func (p *postgresDialect) LockMigrations(pool *sql.DB) (func(), error) {
	ctx := context.Background()
	conn, err := pool.Conn(ctx)
	if err != nil {
		return nil, fmt.Errorf("acquire connection for migration lock: %w", err)
	}
	key := postgresAdvisoryLockKey()

	var tx *sql.Tx
	for attempt := 1; ; attempt++ {
		if tx, err = conn.BeginTx(ctx, nil); err != nil {
			conn.Close() // #nosec G104 -- best-effort cleanup on error path
			return nil, fmt.Errorf("acquire migration lock: %w", err)
		}
		if _, err = tx.ExecContext(ctx, fmt.Sprintf("SET LOCAL statement_timeout = '%ds'", postgresLockTimeoutSecs)); err != nil {
			_ = tx.Rollback()
			conn.Close() // #nosec G104 -- best-effort cleanup on error path
			return nil, fmt.Errorf("acquire migration lock (set statement_timeout): %w", err)
		}
		// The lock-holding transaction is idle by design while the migration
		// statements run on the shared pool; a server-configured
		// idle_in_transaction_session_timeout would kill the backend during
		// that idle window and silently release the advisory lock. SET LOCAL
		// is transaction-scoped, so the pooled connection still returns with
		// the session default intact.
		if _, err = tx.ExecContext(ctx, "SET LOCAL idle_in_transaction_session_timeout = 0"); err != nil {
			_ = tx.Rollback()
			conn.Close() // #nosec G104 -- best-effort cleanup on error path
			return nil, fmt.Errorf("acquire migration lock (set idle timeout): %w", err)
		}
		if _, err = tx.ExecContext(ctx, "SELECT pg_advisory_xact_lock($1)", key); err == nil {
			break // lock held by this open transaction
		}
		// The canceled statement aborts the transaction; retry on a fresh one.
		_ = tx.Rollback()
		if isPgQueryCanceled(err) && attempt < postgresLockMaxAttempts {
			logger.Warn("pg_advisory_xact_lock timed out; retrying",
				"attempt", attempt, "of", postgresLockMaxAttempts, "backoff", postgresLockBackoff.String())
			time.Sleep(postgresLockBackoff)
			continue
		}
		conn.Close() // #nosec G104 -- best-effort cleanup on error path
		return nil, fmt.Errorf("acquire migration lock: %w", err)
	}

	released := false
	release := func() {
		if released {
			return
		}
		released = true
		// The transaction did nothing but hold the lock: rolling it back
		// releases the advisory lock deterministically.
		if err := tx.Rollback(); err != nil {
			logger.Error("failed to release postgres migration lock", "error", err)
		}
		conn.Close() // #nosec G104 -- best-effort cleanup; the connection returns to the pool
	}
	return release, nil
}

// postgresZoneLockKey derives a stable, zone-specific advisory-lock key.
func postgresZoneLockKey(zoneID string) int64 {
	h := fnv.New64a()
	// #nosec G104 -- hash.Hash's Write never returns an error.
	h.Write([]byte("github.com/babykart/gozone/zone/" + zoneID))
	// #nosec G115 -- PostgreSQL advisory-lock keys are signed int64 values;
	// reinterpreting the hash preserves the full 64-bit entropy.
	return int64(h.Sum64())
}

// LockZone acquires a transaction-scoped PostgreSQL advisory lock for one
// zone. The open transaction pins one dedicated pool connection for the whole
// read-modify-write operation; rolling it back releases the lock. The wait is
// bounded by statement_timeout and retried, mirroring the migration lock, and
// the lock-holding transaction is exempted from
// idle_in_transaction_session_timeout: it is idle by design while the
// read-modify-write runs on other connections, and a server-configured idle
// timeout would otherwise kill the backend mid-operation and silently drop
// the advisory lock.
func (p *postgresDialect) LockZone(ctx context.Context, pool *sql.DB, zoneID string) (func(), error) {
	conn, err := pool.Conn(ctx)
	if err != nil {
		return nil, fmt.Errorf("acquire connection for zone lock: %w", err)
	}
	key := postgresZoneLockKey(zoneID)

	var tx *sql.Tx
	for attempt := 1; ; attempt++ {
		// The transaction holding the advisory lock must NOT be bound to
		// the acquisition context: database/sql rolls a Tx back when its
		// BeginTx context is canceled, which would silently release the
		// lock while the caller's critical section still runs. The
		// acquisition deadline still bounds the wait because the
		// SET LOCAL / pg_advisory_xact_lock ExecContext calls below run
		// on the passed ctx. (LockMigrations keeps ctx deliberately: its
		// long startup budget is intentional.)
		if tx, err = conn.BeginTx(context.WithoutCancel(ctx), nil); err != nil {
			conn.Close() // #nosec G104 -- best-effort cleanup on error path
			return nil, fmt.Errorf("acquire zone lock: %w", err)
		}
		if _, err = tx.ExecContext(ctx, fmt.Sprintf("SET LOCAL statement_timeout = '%ds'", postgresLockTimeoutSecs)); err != nil {
			_ = tx.Rollback()
			conn.Close() // #nosec G104 -- best-effort cleanup on error path
			return nil, fmt.Errorf("acquire zone lock (set statement_timeout): %w", err)
		}
		// The lock-holding transaction is idle by design while the
		// read-modify-write runs on other connections; a server-configured
		// idle_in_transaction_session_timeout would kill the backend during
		// that idle window and silently release the advisory lock. SET LOCAL
		// is transaction-scoped, so the pooled connection still returns with
		// the session default intact.
		if _, err = tx.ExecContext(ctx, "SET LOCAL idle_in_transaction_session_timeout = 0"); err != nil {
			_ = tx.Rollback()
			conn.Close() // #nosec G104 -- best-effort cleanup on error path
			return nil, fmt.Errorf("acquire zone lock (set idle timeout): %w", err)
		}
		if _, err = tx.ExecContext(ctx, "SELECT pg_advisory_xact_lock($1)", key); err == nil {
			break
		}
		_ = tx.Rollback()
		if isPgQueryCanceled(err) && attempt < postgresLockMaxAttempts {
			logger.Warn("pg_advisory_xact_lock timed out; retrying",
				"attempt", attempt, "of", postgresLockMaxAttempts, "backoff", postgresLockBackoff.String())
			select {
			case <-ctx.Done():
				conn.Close() // #nosec G104 -- best-effort cleanup on error path
				return nil, ctx.Err()
			case <-time.After(postgresLockBackoff):
			}
			continue
		}
		conn.Close() // #nosec G104 -- best-effort cleanup on error path
		return nil, fmt.Errorf("acquire zone lock: %w", err)
	}

	released := false
	release := func() {
		if released {
			return
		}
		released = true
		if err := tx.Rollback(); err != nil {
			logger.Error("failed to release postgres zone lock", "zone", zoneID, "error", err)
		}
		conn.Close() // #nosec G104 -- best-effort cleanup; the connection returns to the pool
	}
	return release, nil
}

// isPgQueryCanceled reports whether err is PostgreSQL's query_canceled
// SQLSTATE (57014) — the error a statement terminated by statement_timeout
// surfaces as, used to distinguish "lock wait timed out, retry" from a real
// failure.
func isPgQueryCanceled(err error) bool {
	var pqErr *pq.Error
	return errors.As(err, &pqErr) && pqErr.Code == "57014"
}

// postgresAlreadyExistsSQLSTATEs are PostgreSQL SQLSTATE codes indicating a
// DDL operation tried to create an object that is already present. Used by
// IsAlreadyExistsError so the migration runner tolerates re-running a
// previously-applied migration whose content hash changed.
var postgresAlreadyExistsSQLSTATEs = map[string]bool{
	"42701": true, // duplicate_column
	"42P07": true, // duplicate_table
	"42710": true, // duplicate_object
	"42723": true, // duplicate_function
}

// IsAlreadyExistsError reports whether err is a PostgreSQL "object already
// exists" DDL error, via its SQLSTATE code.
func (p *postgresDialect) IsAlreadyExistsError(err error) bool {
	var pqErr *pq.Error
	if errors.As(err, &pqErr) {
		return postgresAlreadyExistsSQLSTATEs[string(pqErr.Code)]
	}
	return false
}

// postgresUniqueViolationSQLSTATE is the PostgreSQL SQLSTATE code for a
// unique-constraint violation: unique_violation (23505). Used by
// IsUniqueViolation.
const postgresUniqueViolationSQLSTATE = "23505"

// IsUniqueViolation reports whether err is a PostgreSQL unique_violation
// (SQLSTATE 23505), detected via the typed *pq.Error so the check is
// independent of the driver message wording.
func (p *postgresDialect) IsUniqueViolation(err error) bool {
	var pqErr *pq.Error
	if errors.As(err, &pqErr) {
		return string(pqErr.Code) == postgresUniqueViolationSQLSTATE
	}
	return false
}

// DDLAtomic is true for PostgreSQL: DDL statements participate in the
// surrounding transaction, so a migration applies and records atomically.
func (p *postgresDialect) DDLAtomic() bool { return true }

func (p *postgresDialect) Migrations() []string {
	return []string{
		`CREATE TABLE IF NOT EXISTS users (
			id SERIAL PRIMARY KEY,
			username VARCHAR(255) NOT NULL UNIQUE,
			email VARCHAR(255) NOT NULL UNIQUE,
			password_hash TEXT NOT NULL,
			first_name VARCHAR(255) NOT NULL DEFAULT '',
			last_name VARCHAR(255) NOT NULL DEFAULT '',
			role VARCHAR(50) NOT NULL DEFAULT 'user',
			enabled SMALLINT NOT NULL DEFAULT 1,
			created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
			updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
		)`,
		`CREATE TABLE IF NOT EXISTS settings (
			id SERIAL PRIMARY KEY,
			key VARCHAR(255) NOT NULL UNIQUE,
			value TEXT NOT NULL DEFAULT ''
		)`,
		`CREATE TABLE IF NOT EXISTS activity_logs (
			id SERIAL PRIMARY KEY,
			user_id INT,
			zone_id VARCHAR(255),
			action VARCHAR(255) NOT NULL,
			details TEXT NOT NULL DEFAULT '',
			created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
			FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL
		)`,
		`CREATE TABLE IF NOT EXISTS api_keys (
			id SERIAL PRIMARY KEY,
			user_id INT NOT NULL,
			key_hash VARCHAR(255) NOT NULL UNIQUE,
			description TEXT NOT NULL DEFAULT '',
			last_used_at TIMESTAMP,
			created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
			expires_at TIMESTAMP,
			FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
		)`,
		`CREATE INDEX IF NOT EXISTS idx_activity_logs_user_id ON activity_logs(user_id)`,
		`CREATE INDEX IF NOT EXISTS idx_activity_logs_zone_id ON activity_logs(zone_id)`,
		`CREATE INDEX IF NOT EXISTS idx_activity_logs_zone_created ON activity_logs(zone_id, created_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_activity_logs_created_at ON activity_logs(created_at)`,
		`CREATE TABLE IF NOT EXISTS zone_groups (
			id SERIAL PRIMARY KEY,
			name VARCHAR(255) NOT NULL UNIQUE,
			description TEXT NOT NULL DEFAULT '',
			created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
		)`,
		`CREATE TABLE IF NOT EXISTS zone_group_members (
			group_id INT NOT NULL,
			user_id INT NOT NULL,
			PRIMARY KEY (group_id, user_id),
			FOREIGN KEY (group_id) REFERENCES zone_groups(id) ON DELETE CASCADE,
			FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
		)`,
		`CREATE TABLE IF NOT EXISTS zone_group_zones (
			group_id INT NOT NULL,
			zone_id VARCHAR(255) NOT NULL,
			PRIMARY KEY (group_id, zone_id),
			FOREIGN KEY (group_id) REFERENCES zone_groups(id) ON DELETE CASCADE
		)`,
		`CREATE INDEX IF NOT EXISTS idx_zone_group_members_user ON zone_group_members(user_id)`,
		`CREATE INDEX IF NOT EXISTS idx_zone_group_zones_group ON zone_group_zones(group_id)`,
		`CREATE INDEX IF NOT EXISTS idx_zone_group_zones_zone ON zone_group_zones(zone_id)`,
		`CREATE TABLE IF NOT EXISTS zone_templates (
			id SERIAL PRIMARY KEY,
			name VARCHAR(255) NOT NULL UNIQUE,
			description TEXT NOT NULL DEFAULT '',
			is_builtin SMALLINT NOT NULL DEFAULT 0,
			created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
			updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
		)`,
		`CREATE TABLE IF NOT EXISTS zone_template_records (
			id SERIAL PRIMARY KEY,
			template_id INT NOT NULL,
			name VARCHAR(255) NOT NULL,
			type VARCHAR(16) NOT NULL,
			content TEXT NOT NULL,
			ttl INT NOT NULL DEFAULT 3600,
			priority INT NOT NULL DEFAULT 0,
			disabled SMALLINT NOT NULL DEFAULT 0,
			FOREIGN KEY (template_id) REFERENCES zone_templates(id) ON DELETE CASCADE
		)`,
		`CREATE TABLE IF NOT EXISTS revoked_tokens (
			jti VARCHAR(255) PRIMARY KEY,
			user_id INT NOT NULL,
			expires_at TIMESTAMP NOT NULL,
			revoked_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
		)`,
		`CREATE INDEX IF NOT EXISTS idx_revoked_tokens_expires_at ON revoked_tokens(expires_at)`,
		`ALTER TABLE activity_logs ADD COLUMN old_value TEXT NOT NULL DEFAULT '', ADD COLUMN new_value TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE users ADD COLUMN failed_login_attempts INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE users ADD COLUMN locked_until TIMESTAMP`,
		`CREATE TABLE IF NOT EXISTS login_attempts (
			id SERIAL PRIMARY KEY,
			username VARCHAR(255) NOT NULL,
			user_id INTEGER,
			ip_address VARCHAR(64) NOT NULL DEFAULT '',
			success SMALLINT NOT NULL DEFAULT 0,
			attempted_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
			FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_login_attempts_username ON login_attempts(username, attempted_at)`,
		`CREATE INDEX IF NOT EXISTS idx_login_attempts_ip ON login_attempts(ip_address, attempted_at)`,
		`CREATE INDEX IF NOT EXISTS idx_login_attempts_user ON login_attempts(user_id, attempted_at)`,
		`CREATE INDEX IF NOT EXISTS idx_login_attempts_attempted_at ON login_attempts(attempted_at)`,
		`CREATE TABLE IF NOT EXISTS password_history (
			id SERIAL PRIMARY KEY,
			user_id INTEGER NOT NULL,
			password_hash TEXT NOT NULL,
			created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
			FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
		)`,
		`CREATE INDEX IF NOT EXISTS idx_password_history_user_created ON password_history(user_id, created_at DESC)`,
		`ALTER TABLE users ADD COLUMN password_changed_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP`,
		`ALTER TABLE users ADD COLUMN must_change_password SMALLINT NOT NULL DEFAULT 0`,
		// Covering index for ListAPIKeys (WHERE user_id = ?
		// ORDER BY created_at DESC). Without it the only index on api_keys is
		// idx_api_keys_key_hash (auth lookup), so per-user listing degrades to
		// a full table scan as the table grows across all users.
		`CREATE INDEX IF NOT EXISTS idx_api_keys_user_created ON api_keys(user_id, created_at DESC)`,
		// revoked_tokens.user_id had no FK, so deleting a user
		// left orphan revocation rows until the expiry cleanup — unlike
		// password_history / api_keys / group_members which all cascade. Add a
		// real FK with ON DELETE CASCADE, matching the other user_id tables.
		// Pre-existing orphans are removed first so the constraint can be added.
		`DELETE FROM revoked_tokens WHERE user_id NOT IN (SELECT id FROM users);
		ALTER TABLE revoked_tokens ADD CONSTRAINT fk_revoked_tokens_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE`,
		// OpenID Connect / OAuth2: see sqlite_dialect.go for the rationale.
		`CREATE TABLE IF NOT EXISTS external_identities (
			id SERIAL PRIMARY KEY,
			user_id INTEGER NOT NULL,
			issuer VARCHAR(255) NOT NULL,
			subject VARCHAR(255) NOT NULL,
			created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
			UNIQUE (issuer, subject),
			FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
		)`,
		`CREATE INDEX IF NOT EXISTS idx_external_identities_user ON external_identities(user_id)`,
		// Session lifetime tracking (idle/absolute enforcement, shared across
		// instances). See sqlite_dialect.go for the rationale.
		`CREATE TABLE IF NOT EXISTS sessions (
			session_id VARCHAR(255) PRIMARY KEY,
			first_seen TIMESTAMP NOT NULL,
			last_seen TIMESTAMP NOT NULL,
			expires_at TIMESTAMP NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_sessions_expires_at ON sessions(expires_at)`,
		// Lowercased email column + index for case-insensitive
		// SSO account-linking lookup (FindUserByEmail). PostgreSQL only supports
		// STORED generated columns (since 12); the index turns the lookup into
		// an equality seek instead of wrapping the UNIQUE-indexed column in
		// LOWER(), which forced a full scan.
		`ALTER TABLE users ADD COLUMN email_lc VARCHAR(255) GENERATED ALWAYS AS (LOWER(email)) STORED`,
		`CREATE INDEX IF NOT EXISTS idx_users_email_lc ON users(email_lc)`,
		// Per-user session-revocation cutoff. See
		// sqlite_dialect.go for the rationale.
		`ALTER TABLE users ADD COLUMN tokens_valid_after TIMESTAMP NOT NULL DEFAULT '1970-01-01 00:00:00'`,
		// Distinct marker for an admin-imposed manual lock. See
		// sqlite_dialect.go for the rationale.
		`ALTER TABLE users ADD COLUMN manual_lock_until TIMESTAMP`,
		// Server-side storage of SSO ID tokens for RP-initiated logout
		// (id_token_hint). See sqlite_dialect.go for the rationale.
		`CREATE TABLE IF NOT EXISTS sso_id_tokens (
			session_id VARCHAR(64) PRIMARY KEY,
			id_token TEXT NOT NULL,
			expires_at TIMESTAMP NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_sso_id_tokens_expires_at ON sso_id_tokens(expires_at)`,
		// Cluster-wide fixed-window rate-limit counters. See
		// sqlite_dialect.go for the rationale. TIMESTAMP (not DATETIME) per
		// the schema_migrations regression: PostgreSQL has no DATETIME.
		`CREATE TABLE IF NOT EXISTS rate_limit_counters (
			bucket_key TEXT NOT NULL,
			window_start TIMESTAMP NOT NULL,
			hits INTEGER NOT NULL DEFAULT 0,
			PRIMARY KEY (bucket_key, window_start)
		)`,
		// PurgeRateLimitCounters deletes by window_start alone; the composite
		// primary key (bucket_key first) cannot serve that seek, so the purge
		// scanned the whole table.
		`CREATE INDEX IF NOT EXISTS idx_rate_limit_counters_window_start ON rate_limit_counters(window_start)`,
		// Case-insensitive uniqueness for username and email: PostgreSQL's
		// UNIQUE constraints are binary while the lookups fold the case, so
		// "Alice" and "alice" could coexist. UNIQUE indexes on the generated
		// lowercased columns enforce the folded uniqueness and serve the
		// equality lookups. On a database with pre-existing case-duplicates
		// this fails loudly at startup; dedupe first (see sqlite_dialect.go).
		`ALTER TABLE users ADD COLUMN username_lc VARCHAR(255) GENERATED ALWAYS AS (LOWER(username)) STORED`,
		`DROP INDEX IF EXISTS idx_users_email_lc`,
		`CREATE UNIQUE INDEX IF NOT EXISTS idx_users_username_lc ON users(username_lc)`,
		`CREATE UNIQUE INDEX IF NOT EXISTS idx_users_email_lc ON users(email_lc)`,
		// Drop redundant indexes that duplicate UNIQUE constraints:
		// api_keys.key_hash is UNIQUE and external_identities(issuer, subject)
		// carries a UNIQUE table constraint. Each duplicate index only added
		// write amplification.
		`DROP INDEX IF EXISTS idx_api_keys_key_hash`,
		`DROP INDEX IF EXISTS idx_external_identities_issuer_subject`,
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
		// replay defence). See sqlite_dialect.go for the rationale.
		// TIMESTAMP (not DATETIME) per the schema_migrations regression:
		// PostgreSQL has no DATETIME.
		`CREATE TABLE IF NOT EXISTS oidc_consumed_states (
			state_hash VARCHAR(64) PRIMARY KEY,
			consumed_at TIMESTAMP NOT NULL,
			expires_at TIMESTAMP NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_oidc_consumed_states_expires_at ON oidc_consumed_states(expires_at)`,
		// Whether the account holds a real local password: SSO-provisioned
		// accounts store a random non-bcrypt placeholder hash and must be
		// exempt from password ageing (password.max_age_days). DEFAULT 1
		// preserves behaviour for every existing real-password account; the
		// follow-up UPDATE backfills the legacy SSO-provisioned rows to 0
		// (app-set passwords are always bcrypt "$2..."). Separate entries
		// follow the password_changed_at/must_change_password precedent above;
		// see sqlite_dialect.go for the full rationale.
		`ALTER TABLE users ADD COLUMN has_local_password SMALLINT NOT NULL DEFAULT 1`,
		`UPDATE users SET has_local_password = 0 WHERE password_hash NOT LIKE '$2%'`,
	}
}
