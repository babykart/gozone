package database

import (
	"context"
	"fmt"

	"golang.org/x/crypto/bcrypt"
)

// PasswordMatchesAny reports whether newPassword matches the user's current
// password hash or any of the supplied history hashes (bcrypt compare). It
// is the pure half of the "password reuse" check: the caller loads the
// current hash and the recent history (PasswordHistoryHashes) BEFORE opening
// its write transaction, so the expensive bcrypt comparisons never hold a
// database connection — on SQLite's single-connection pool an open
// transaction would serialize every other request behind those comparisons.
//
// The current password counts as "used" via the explicit currentHash
// comparison, NOT assumed to be present in password_history: accounts
// created before history was activated carry no record of the password they
// were using at that moment, and without this comparison a user could
// re-submit the current password the first time history applied to them.
//
// Every hash (current + history) is compared — the loop does NOT
// short-circuit on the first match. The number of bcrypt comparisons
// therefore depends only on the number of hashes supplied, never on the
// position of a reuse. Returning at the first match would let an
// authenticated user infer "how recently this password was last used" from
// the response time. The extra cost (comparing the remaining hashes after a
// match) is confined to the rejection path; the happy (no-reuse) path
// already compares every hash. A corrupt hash is non-fatal: it simply never
// matches.
func PasswordMatchesAny(newPassword, currentHash string, historyHashes []string) bool {
	reused := bcrypt.CompareHashAndPassword([]byte(currentHash), []byte(newPassword)) == nil
	for _, hash := range historyHashes {
		// bcrypt.CompareHashAndPassword returns nil on a match. A mismatch
		// (or a corrupt hash) is non-fatal: keep checking the rest.
		if bcrypt.CompareHashAndPassword([]byte(hash), []byte(newPassword)) == nil {
			reused = true
		}
	}
	return reused
}

// PasswordHistoryHashes returns the user's `limit` most recent password
// hashes, newest first. It is the load half of the reuse check
// (PasswordMatchesAny runs the comparisons): the load runs on the plain DB
// handle BEFORE the caller's write transaction opens, so the bcrypt work
// that follows never holds a transaction. limit <= 0 disables the lookup
// (empty result, nil error); a user without history rows — including an
// unknown user id — is an empty result, not an error.
func (db *DB) PasswordHistoryHashes(ctx context.Context, userID int64, limit int) ([]string, error) {
	if limit <= 0 {
		return nil, nil
	}
	rows, err := db.QueryContext(ctx,
		`SELECT password_hash FROM password_history WHERE user_id = ? ORDER BY id DESC LIMIT ?`,
		userID, limit,
	)
	if err != nil {
		return nil, fmt.Errorf("load password history: %w", err)
	}
	defer rows.Close()
	var hashes []string
	for rows.Next() {
		var hash string
		if err := rows.Scan(&hash); err != nil {
			return nil, fmt.Errorf("scan password history: %w", err)
		}
		hashes = append(hashes, hash)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("load password history: %w", err)
	}
	return hashes, nil
}

// RecordPassword stores a password hash in the user's history. Called on every
// password set (user creation, update, CLI reset) so future changes can detect
// reuse via PasswordMatchesAny.
func (tx *Tx) RecordPassword(ctx context.Context, userID int64, passwordHash string) error {
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO password_history (user_id, password_hash) VALUES (?, ?)`,
		userID, passwordHash,
	); err != nil {
		return fmt.Errorf("insert password history: %w", err)
	}
	return nil
}

// PrunePasswordHistory keeps only the `limit` most recent password-history rows
// for the user, deleting older entries. limit <= 0 is a no-op (history retention
// disabled). It uses the auto-increment id as a chronology proxy (older rows
// have smaller ids).
func (tx *Tx) PrunePasswordHistory(ctx context.Context, userID int64, limit int) error {
	if limit <= 0 {
		return nil
	}
	// Delete every row that is NOT among the newest `limit` for this user.
	// The subquery selects the ids to keep; the outer DELETE removes the rest.
	// The keep-set is wrapped in a derived table for MySQL, which rejects a
	// bare LIMIT inside an IN-subquery (error 1235) and a DELETE whose
	// subquery reads the target table directly (error 1093): materializing
	// the derived table satisfies both, and the statement stays valid
	// SQLite/PostgreSQL SQL. No LIMIT on the DELETE itself — PostgreSQL
	// does not support it.
	query := `DELETE FROM password_history WHERE user_id = ? AND id NOT IN (
		SELECT id FROM (
			SELECT id FROM password_history WHERE user_id = ? ORDER BY id DESC LIMIT ?
		) AS _keep
	)`
	if _, err := tx.ExecContext(ctx, query, userID, userID, limit); err != nil {
		return fmt.Errorf("prune password history: %w", err)
	}
	return nil
}

// PasswordHistoryCount returns the number of stored password-history rows for
// the user. Primarily a test helper.
func (tx *Tx) PasswordHistoryCount(ctx context.Context, userID int64) (int, error) {
	var n int
	if err := tx.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM password_history WHERE user_id = ?`, userID,
	).Scan(&n); err != nil {
		if isNoRows(err) {
			return 0, nil
		}
		return 0, fmt.Errorf("count password history: %w", err)
	}
	return n, nil
}
