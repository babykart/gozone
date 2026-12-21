package database

import (
	"context"
	"fmt"
	"time"
)

// SessionLifetime is the per-session bookkeeping persisted for idle/absolute
// enforcement. It is shared across instances via the sessions table.
type SessionLifetime struct {
	FirstSeen time.Time
	LastSeen  time.Time
}

// SessionGet loads the persisted lifetime for a session ID. found is false (with
// a nil error) when no row exists.
func (db *DB) SessionGet(ctx context.Context, sessionID string) (SessionLifetime, bool, error) {
	var sl SessionLifetime
	err := db.QueryRowContext(ctx,
		"SELECT first_seen, last_seen FROM sessions WHERE session_id = ?", sessionID,
	).Scan(&sl.FirstSeen, &sl.LastSeen)
	if isNoRows(err) {
		return SessionLifetime{}, false, nil
	}
	if err != nil {
		return SessionLifetime{}, false, fmt.Errorf("get session: %w", err)
	}
	return sl, true, nil
}

// SessionInsert records a new session's lifetime. It is idempotent on the
// session_id primary key (InsertSkipDuplicate): an existing row is left
// untouched so the earliest first_seen is preserved across instances.
func (db *DB) SessionInsert(ctx context.Context, sessionID string, firstSeen, lastSeen, expiresAt time.Time) error {
	// UTC normalization: callers track session windows on the local clock
	// (time.Now), and the naive timestamp columns must never hold a
	// non-UTC wall time — SQLite compares those strings lexicographically
	// and the purge cutoffs are UTC instants.
	_, err := db.InsertSkipDuplicate(ctx, "sessions",
		[]string{"session_id", "first_seen", "last_seen", "expires_at"},
		[]string{"session_id"},
		sessionID, firstSeen.UTC(), lastSeen.UTC(), expiresAt.UTC(),
	)
	if err != nil {
		return fmt.Errorf("insert session: %w", err)
	}
	return nil
}

// SessionTouch updates a session's last activity and hard expiry. first_seen is
// intentionally not modified (the absolute budget is anchored at first login).
// The returned bool reports whether a row matched: false means the row no
// longer exists (e.g. it was deleted by another instance's idle denial or by
// an explicit logout), so callers must not treat the touch as a resurrection
// signal. Timestamps are normalized to UTC like SessionInsert.
func (db *DB) SessionTouch(ctx context.Context, sessionID string, lastSeen, expiresAt time.Time) (bool, error) {
	res, err := db.ExecContext(ctx,
		"UPDATE sessions SET last_seen = ?, expires_at = ? WHERE session_id = ?",
		lastSeen.UTC(), expiresAt.UTC(), sessionID,
	)
	if err != nil {
		return false, fmt.Errorf("touch session: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("touch session: rows affected: %w", err)
	}
	return n > 0, nil
}

// SessionDelete removes a session row (e.g. after an idle-timeout denial so the
// session is gone cluster-wide).
func (db *DB) SessionDelete(ctx context.Context, sessionID string) error {
	_, err := db.ExecContext(ctx, "DELETE FROM sessions WHERE session_id = ?", sessionID)
	if err != nil {
		return fmt.Errorf("delete session: %w", err)
	}
	return nil
}

// RevokeSession records an immediately-effective session tombstone under the
// sentinel key "sid:" + sessionID in revoked_tokens, bound to userID and
// retained until the caller-supplied hard expiry `until`. Unlike a single-jti
// revocation, it rejects every access token of the logical session — including
// a sibling token whose jti was never individually revoked (e.g. minted during
// the transparent-refresh grace window). An empty sessionID is a no-op. It
// delegates to RevokeToken so every dialect shares the same atomic upsert
// (earliest-effective-wins revoked_at, UTC normalization and whole-second
// revoked_at truncation), and the existing CleanupRevokedTokens job prunes the
// tombstone naturally once `until` has passed.
func (db *DB) RevokeSession(ctx context.Context, userID int64, sessionID string, until time.Time) error {
	if sessionID == "" {
		return nil
	}
	if err := db.RevokeToken(ctx, "sid:"+sessionID, userID, until.UTC(), time.Now().UTC()); err != nil {
		return fmt.Errorf("revoke session: %w", err)
	}
	return nil
}

// SessionPurgeExpired removes session rows whose expires_at has passed, bounding
// the table size. Returns the number of deleted rows. DB-bound timestamps are
// always UTC: callers may pass local-clock values, and SQLite compares the
// serialized strings lexicographically, so the cutoff is normalized to UTC
// before the comparison (same pattern as SessionInsert's write-side
// normalization).
func (db *DB) SessionPurgeExpired(ctx context.Context, now time.Time) (int64, error) {
	now = now.UTC()
	res, err := db.ExecContext(ctx, "DELETE FROM sessions WHERE expires_at <= ?", now)
	if err != nil {
		return 0, fmt.Errorf("purge expired sessions: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("purge expired sessions: rows affected: %w", err)
	}
	return n, nil
}
