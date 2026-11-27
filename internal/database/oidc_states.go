package database

import (
	"context"
	"fmt"
	"time"
)

// PurgeExpiredOIDCConsumedStates removes consumed-state rows whose expires_at
// has passed, bounding the oidc_consumed_states table. Returns the number of
// deleted rows. DB-bound timestamps are always UTC: callers may pass
// local-clock values, and SQLite compares the serialized strings
// lexicographically, so the cutoff is normalized to UTC before the
// comparison.
func (db *DB) PurgeExpiredOIDCConsumedStates(ctx context.Context, now time.Time) (int64, error) {
	now = now.UTC()
	res, err := db.ExecContext(ctx, "DELETE FROM oidc_consumed_states WHERE expires_at <= ?", now)
	if err != nil {
		return 0, fmt.Errorf("purge expired oidc consumed states: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("purge expired oidc consumed states: rows affected: %w", err)
	}
	return n, nil
}
