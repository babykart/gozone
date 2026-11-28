package database

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"
)

// Pool-tuning defaults for network databases (MySQL/PostgreSQL). SQLite uses
// its own single-connection values (see sqliteDialect).
const (
	// defaultMaxIdleConns is the idle pool size. It matches MaxOpenConns (25)
	// so the pool stays warm under typical load instead of churning
	// connections open/close on every burst.
	defaultMaxIdleConns = 25
	// defaultConnMaxLifetime caps how long a connection is reused before being
	// recycled. Network databases sit behind TCP, load balancers and proxies
	// (PgBouncer, ProxySQL, cloud RDS proxies) that silently drop idle or
	// long-lived connections; recycling proactively avoids "connection killed"
	// errors mid-request. 30 minutes is well under MySQL's default wait_timeout
	// (8h) and typical LB idle timeouts, while being long enough to amortize
	// the TLS/auth handshake cost.
	defaultConnMaxLifetime = 30 * time.Minute
)

type Dialect interface {
	DriverName() string
	DSN(dsn string) string
	Migrations() []string
	MaxOpenConns() int
	// MaxIdleConns returns the maximum number of idle connections retained in
	// the pool. It must be <= MaxOpenConns for the dialect (database/sql clamps
	// it otherwise).
	MaxIdleConns() int
	// ConnMaxLifetime returns the maximum amount of time a connection may be
	// reused before being closed and replaced. A zero value means connections
	// are reused forever (appropriate for the single local SQLite connection).
	// (See the per-dialect pool settings.)
	ConnMaxLifetime() time.Duration
	Rebind(query string) string
	// TimestampType returns the dialect-specific SQL column type for
	// timestamps. PostgreSQL uses TIMESTAMP (it has no DATETIME type);
	// SQLite and MySQL use DATETIME.
	TimestampType() string
	// InsertIgnore returns an INSERT statement that silently skips rows which
	// would violate a unique constraint, using dialect-specific syntax.
	//
	// columns lists the INSERT column list and the bound parameter order.
	// conflictColumns lists the columns that form the conflict target —
	// typically the columns covered by a PRIMARY KEY or UNIQUE constraint
	// on the target table. PostgreSQL requires this target to match an
	// existing unique index exactly; for SQLite and MySQL the parameter is
	// ignored because INSERT OR IGNORE / INSERT IGNORE catch any unique
	// violation regardless of column. Callers must pass conflictColumns
	// explicitly so the Postgres dialect cannot silently fall back to the
	// wrong index when columns != unique constraint.
	InsertIgnore(table string, columns, conflictColumns []string) string
	// InsertSkipDuplicate returns an INSERT statement that silently skips rows
	// colliding on conflictColumns while letting every other constraint
	// (foreign keys, CHECK, data conversion) fail loudly. Identical to
	// InsertIgnore SQL on SQLite and PostgreSQL (their ignore forms already
	// propagate FK errors); MySQL needs ON DUPLICATE KEY UPDATE, because
	// INSERT IGNORE would also downgrade foreign-key violations to warnings.
	InsertSkipDuplicate(table string, columns, conflictColumns []string) string
	// SupportsInsertReturning reports whether the dialect supports the
	// INSERT ... RETURNING <col> clause. PostgreSQL requires it (the pgx
	// stdlib driver does not implement sql.Result.LastInsertId), SQLite
	// supports it since 3.35, and MySQL (Oracle) has no RETURNING clause so
	// it keeps using LastInsertId. DB/Tx.ExecReturnID use this to pick the
	// portable path.
	SupportsInsertReturning() bool
	// RateLimitHitUpsert returns the atomic upsert for the rate-limit
	// counter: it seeds hits at 1 on insert and increments it on conflict,
	// for the (bucket_key, window_start) primary key. A single statement
	// takes the row's exclusive lock directly — the previous
	// INSERT IGNORE (shared lock) followed by UPDATE (exclusive) could
	// interleave into a deadlock on MySQL under load, and the limiter then
	// failed open. returnsCount reports whether the statement itself returns
	// the resulting hit count (PostgreSQL and SQLite use RETURNING); when
	// false the caller reads it with a follow-up SELECT in the same
	// transaction (MySQL: ON DUPLICATE KEY UPDATE has no RETURNING).
	RateLimitHitUpsert() (query string, returnsCount bool)
	// SSOIDTokenUpsert returns the static SQL for the atomic upsert of one
	// sso_id_tokens row, keyed by its session_id primary key. On conflict the
	// id_token and expires_at are replaced — last writer wins, preserving the
	// semantics of the former DELETE+INSERT. A single statement is atomic, so
	// concurrent stores for the same session serialize on the row lock
	// instead of racing a DELETE+INSERT pair into a unique violation.
	SSOIDTokenUpsert() string
	// RevokeTokenUpsert returns the static SQL for the atomic upsert of one
	// revoked_tokens row, keyed by its jti primary key. On conflict the
	// EARLIEST revoked_at wins: a logout or policy denial landing inside the
	// transparent-refresh grace window pulls the effective time back to now,
	// and a later in-flight refresh re-asserting its grace deadline must not
	// push it out again. expires_at and revoked_at are bound explicitly so
	// the write does not rely on the column's CURRENT_TIMESTAMP default.
	RevokeTokenUpsert() string
	// LockMigrations acquires a cluster-wide lock so that only one instance
	// runs migrations at a time. The returned release function must be called
	// when migrations are finished.
	LockMigrations(conn *sql.DB) (release func(), err error)
	// LockZone acquires a cluster-wide lock scoped to one zone. The returned
	// release function must be called when the read-modify-write operation is
	// finished. SQLite uses the in-process single-connection guarantee and
	// returns a no-op release.
	LockZone(ctx context.Context, pool *sql.DB, zoneID string) (release func(), err error)
	// IsAlreadyExistsError reports whether err indicates a DDL operation tried
	// to create an object (column, table, index, constraint) that already
	// exists. The migration runner uses this to tolerate re-running a
	// previously-applied migration whose content — and therefore content hash —
	// changed (e.g. a typo fix), so a non-idempotent ALTER TABLE ADD COLUMN no
	// longer aborts startup.
	IsAlreadyExistsError(err error) bool
	// DDLAtomic reports whether DDL statements roll back together with the
	// surrounding transaction. SQLite and PostgreSQL provide true transactional
	// DDL; MySQL/MariaDB implicitly commit on most DDL statements, so a
	// migration transaction cannot be rolled back there. The migration runner
	// uses this to order apply-then-record on non-atomic dialects: recording
	// the version first would persist the claim even when a later statement
	// fails, and the incomplete migration would be skipped on restart.
	DDLAtomic() bool
	// IsUniqueViolation reports whether err indicates a DML UNIQUE-constraint
	// violation (an INSERT/UPDATE collided with a unique index or primary
	// key). Detection is dialect-aware: MySQL via *mysql.MySQLError code 1062,
	// PostgreSQL via *pgconn.PgError SQLSTATE 23505, SQLite via the stable
	// "UNIQUE constraint failed: ..." message prefix. Exposed so handlers can
	// map a duplicate-key failure to a user-friendly 400 via
	// errors.Is(err, database.ErrUniqueViolation) instead of pattern-matching
	// driver-specific error strings.
	IsUniqueViolation(err error) bool
}

// placeholders returns a comma-separated list of n question-mark placeholders.
func placeholders(n int) string {
	if n <= 0 {
		return ""
	}
	var b strings.Builder
	for i := 0; i < n; i++ {
		if i > 0 {
			b.WriteString(", ")
		}
		b.WriteString("?")
	}
	return b.String()
}

func selectDialect(driver string) (Dialect, error) {
	switch driver {
	case "sqlite3":
		return &sqliteDialect{}, nil
	case "mysql", "mariadb":
		return &mysqlDialect{}, nil
	case "postgres", "postgresql":
		return &postgresDialect{}, nil
	default:
		return nil, fmt.Errorf("unsupported database driver: %s", driver)
	}
}

// rebindDollar rewrites '?' placeholders to PostgreSQL-style '$N' markers. It
// honours single-quoted string literals (with ” escaping) and "--" line
// comments so a '?' inside a literal or comment is left untouched, mirroring
// the state machine of splitStatements.
func rebindDollar(query string) string {
	var (
		out      strings.Builder
		n        int
		inString bool
	)
	for i := 0; i < len(query); i++ {
		c := query[i]
		if !inString && c == '-' && i+1 < len(query) && query[i+1] == '-' {
			for i < len(query) && query[i] != '\n' {
				out.WriteByte(query[i])
				i++
			}
			if i < len(query) {
				out.WriteByte(query[i])
			}
			continue
		}
		if c == '\'' {
			out.WriteByte(c)
			if inString {
				if i+1 < len(query) && query[i+1] == '\'' {
					out.WriteByte(query[i+1])
					i++
				} else {
					inString = false
				}
			} else {
				inString = true
			}
			continue
		}
		if c == '?' && !inString {
			n++
			out.WriteString(fmt.Sprintf("$%d", n))
			continue
		}
		out.WriteByte(c)
	}
	return out.String()
}
