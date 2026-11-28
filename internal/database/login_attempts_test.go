package database

import (
	"context"
	"database/sql"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"
)

func newLoginAttemptsTestDB(t *testing.T) *DB {
	t.Helper()
	return newTestDB(t)
}

func insertUserForLoginTests(t *testing.T, db *DB, username string) int64 {
	t.Helper()
	// ExecReturnID, never a raw LastInsertId: the pgx stdlib driver does not
	// implement it, and these seeds must run on the PostgreSQL dialect matrix.
	id, err := db.ExecReturnID(context.Background(),
		"INSERT INTO users (username, email, password_hash, role) VALUES (?, ?, 'hash', 'user')",
		username, username+"@example.com",
	)
	if err != nil {
		t.Fatalf("insert user: %v", err)
	}
	return id
}

func TestRecordLoginAttempt(t *testing.T) {
	db := newLoginAttemptsTestDB(t)
	ctx := context.Background()

	if err := db.RecordLoginAttempt(ctx, "alice", "1.2.3.4", 0, false); err != nil {
		t.Fatalf("RecordLoginAttempt: %v", err)
	}
	var count int
	if err := db.QueryRowContext(ctx, "SELECT COUNT(*) FROM login_attempts").Scan(&count); err != nil {
		t.Fatalf("count: %v", err)
	}
	if count != 1 {
		t.Errorf("expected 1 row, got %d", count)
	}
}

func TestRecordLoginAttempt_WithUserID(t *testing.T) {
	db := newLoginAttemptsTestDB(t)
	ctx := context.Background()
	uid := insertUserForLoginTests(t, db, "bob")

	if err := db.RecordLoginAttempt(ctx, "bob", "1.2.3.4", uid, true); err != nil {
		t.Fatalf("RecordLoginAttempt: %v", err)
	}
	var storedUID int64
	var success int
	if err := db.QueryRowContext(ctx, "SELECT user_id, success FROM login_attempts WHERE username = 'bob'").Scan(&storedUID, &success); err != nil {
		t.Fatalf("select: %v", err)
	}
	if storedUID != uid {
		t.Errorf("expected user_id %d, got %d", uid, storedUID)
	}
	if success != 1 {
		t.Errorf("expected success=1, got %d", success)
	}
}

// abbreviate shortens a possibly huge string for failure output so a 1 MiB
// username does not flood the test log.
func abbreviate(s string) string {
	const max = 24
	if len(s) <= max {
		return s
	}
	return s[:max] + "..."
}

// TestRecordLoginAttempt_TruncatesUsername guards the login-attempts audit
// table against the disk-fill vector: an unauthenticated client controls the
// login username, so RecordLoginAttempt must bound it to 255 bytes (rune-safe)
// before INSERT. Inputs within the bound are stored byte-for-byte.
func TestRecordLoginAttempt_TruncatesUsername(t *testing.T) {
	cases := []struct {
		name     string
		username string
		want     string // exact expected stored value
	}{
		{
			name:     "exactly 255 ASCII bytes stored unchanged",
			username: strings.Repeat("a", 255),
			want:     strings.Repeat("a", 255),
		},
		{
			name:     "300 ASCII bytes truncated to 255",
			username: strings.Repeat("a", 300),
			want:     strings.Repeat("a", 255),
		},
		{
			name:     "1 MiB username truncated to 255",
			username: strings.Repeat("a", 1<<20),
			want:     strings.Repeat("a", 255),
		},
		{
			// 253 ASCII bytes + one 3-byte rune = 256 bytes total: the
			// 255-byte cut lands 2 bytes into the rune. A rune-safe
			// truncation must backtrack past the partial rune instead of
			// storing invalid UTF-8. (Pure 3-byte-rune repetition would
			// hide a broken backtrack loop: 255 = 85x3 lands exactly on a
			// rune boundary.)
			name:     "rune straddling the 255-byte cut is dropped whole",
			username: strings.Repeat("a", 253) + "€",
			want:     strings.Repeat("a", 253),
		},
		{
			name:     "short username unchanged",
			username: "alice",
			want:     "alice",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			db := newLoginAttemptsTestDB(t)
			ctx := context.Background()

			if err := db.RecordLoginAttempt(ctx, tc.username, "1.2.3.4", 0, false); err != nil {
				t.Fatalf("RecordLoginAttempt(%d-byte username): %v", len(tc.username), err)
			}

			// Fresh test DB per case, so exactly one row exists.
			var stored string
			if err := db.QueryRowContext(ctx, "SELECT username FROM login_attempts").Scan(&stored); err != nil {
				t.Fatalf("select username: %v", err)
			}
			if !utf8.ValidString(stored) {
				t.Errorf("stored username is not valid UTF-8: %q", abbreviate(stored))
			}
			if len(stored) > 255 {
				t.Errorf("stored username length = %d bytes, want <= 255", len(stored))
			}
			if stored != tc.want {
				t.Errorf("stored username mismatch: got %d bytes (%q), want %d bytes (%q)",
					len(stored), abbreviate(stored), len(tc.want), abbreviate(tc.want))
			}
		})
	}
}

// TestLoginAttemptsSchemaRejectsOversizedUsername pins the defense-in-depth
// schema bound on login_attempts.username: even a writer bypassing
// RecordLoginAttempt must not bloat the table. The SQLite schema enforces it
// with CHECK (length(CAST(username AS BLOB)) <= 255); MySQL (strict SQL mode,
// the server default) and PostgreSQL reject the same insert via the
// VARCHAR(255) column type, so this assertion holds across the dialect matrix.
func TestLoginAttemptsSchemaRejectsOversizedUsername(t *testing.T) {
	db := newLoginAttemptsTestDB(t)
	ctx := context.Background()

	_, err := db.ExecContext(ctx,
		"INSERT INTO login_attempts (username, ip_address) VALUES (?, ?)",
		strings.Repeat("a", 300), "1.2.3.4",
	)
	if err == nil {
		t.Error("expected schema to reject a 300-byte username, got nil error")
	}
}

func TestPurgeLoginAttempts(t *testing.T) {
	db := newLoginAttemptsTestDB(t)
	ctx := context.Background()

	now := time.Now().UTC()
	if _, err := db.ExecContext(ctx,
		"INSERT INTO login_attempts (username, ip_address, attempted_at) VALUES ('alice', '1.1.1.1', ?)",
		now.Add(-48*time.Hour)); err != nil {
		t.Fatalf("insert old: %v", err)
	}
	if _, err := db.ExecContext(ctx,
		"INSERT INTO login_attempts (username, ip_address, attempted_at) VALUES ('alice', '1.1.1.1', ?)",
		now.Add(-1*time.Hour)); err != nil {
		t.Fatalf("insert fresh: %v", err)
	}

	deleted, err := db.PurgeLoginAttempts(ctx, 24)
	if err != nil {
		t.Fatalf("PurgeLoginAttempts: %v", err)
	}
	if deleted != 1 {
		t.Errorf("expected 1 deleted, got %d", deleted)
	}

	var remaining int
	if err := db.QueryRowContext(ctx, "SELECT COUNT(*) FROM login_attempts").Scan(&remaining); err != nil {
		t.Fatalf("count: %v", err)
	}
	if remaining != 1 {
		t.Errorf("expected 1 remaining, got %d", remaining)
	}
}

func TestPurgeLoginAttempts_Disabled(t *testing.T) {
	db := newLoginAttemptsTestDB(t)
	ctx := context.Background()

	if _, err := db.ExecContext(ctx,
		"INSERT INTO login_attempts (username, ip_address) VALUES ('alice', '1.1.1.1')"); err != nil {
		t.Fatalf("insert: %v", err)
	}
	deleted, err := db.PurgeLoginAttempts(ctx, 0)
	if err != nil {
		t.Fatalf("PurgeLoginAttempts: %v", err)
	}
	if deleted != 0 {
		t.Errorf("expected 0 deleted when retention is 0, got %d", deleted)
	}
}

// bumpFailedLogins drives the transaction-scoped increment core the way the
// login handler does: open a transaction, run IncrementFailedLoginsInTx,
// commit. It replaces the former DB-level convenience wrapper that was removed
// as production-dead code (the handler calls the Tx core directly); the
// behavioural coverage of the core lives here, not in a public wrapper kept
// alive only by tests.
func bumpFailedLogins(ctx context.Context, db *DB, userID int64, threshold int, lockFor time.Duration) (int, error) {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback() // no-op after Commit

	count, _, err := tx.IncrementFailedLoginsInTx(ctx, userID, threshold, lockFor)
	if err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return count, nil
}

func TestIncrementFailedLogins_TriggersLockout(t *testing.T) {
	db := newLoginAttemptsTestDB(t)
	ctx := context.Background()
	uid := insertUserForLoginTests(t, db, "alice")

	for i := 1; i <= 3; i++ {
		count, err := bumpFailedLogins(ctx, db, uid, 3, 15*time.Minute)
		if err != nil {
			t.Fatalf("increment #%d: %v", i, err)
		}
		if count != i {
			t.Errorf("after %d increments, expected count %d, got %d", i, i, count)
		}
	}

	locked, until, err := db.UserLockStatus(ctx, uid)
	if err != nil {
		t.Fatalf("UserLockStatus: %v", err)
	}
	if !locked {
		t.Error("expected user to be locked after threshold")
	}
	if !until.After(time.Now()) {
		t.Errorf("expected locked_until in the future, got %v", until)
	}
}

func TestIncrementFailedLogins_DisabledWhenZeroThreshold(t *testing.T) {
	db := newLoginAttemptsTestDB(t)
	ctx := context.Background()
	uid := insertUserForLoginTests(t, db, "alice")

	// The threshold gate lives in the caller (the login handler skips the
	// increment entirely when maxAttempts <= 0); the Tx core itself always
	// increments and locks once the count reaches the threshold. Drive one
	// increment below a threshold of 2: the counter moves but no lock fires.
	count, err := bumpFailedLogins(ctx, db, uid, 2, 15*time.Minute)
	if err != nil {
		t.Fatalf("bumpFailedLogins: %v", err)
	}
	if count != 1 {
		t.Errorf("expected 1 increment, got %d", count)
	}

	locked, _, err := db.UserLockStatus(ctx, uid)
	if err != nil {
		t.Fatalf("UserLockStatus: %v", err)
	}
	if locked {
		t.Error("expected no lockout below the threshold")
	}
}

// TestIncrementFailedLogins_LocksExactlyAtThreshold pins the threshold
// boundary: the lock must fire on the attempt that REACHES the threshold, not
// one attempt earlier. The UPDATE assigns locked_until before incrementing
// failed_login_attempts so the conditional CASE reads the pre-update count on
// every dialect — MySQL
// evaluates single-table UPDATE assignments left to right (later assignments
// see values assigned earlier), and the reverse order would lock one failure
// early there; SQLite and PostgreSQL always use pre-update values either way.
func TestIncrementFailedLogins_LocksExactlyAtThreshold(t *testing.T) {
	db := newLoginAttemptsTestDB(t)
	ctx := context.Background()
	uid := insertUserForLoginTests(t, db, "alice")

	for i := 1; i < 3; i++ {
		if _, err := bumpFailedLogins(ctx, db, uid, 3, 15*time.Minute); err != nil {
			t.Fatalf("increment #%d: %v", i, err)
		}
		locked, _, err := db.UserLockStatus(ctx, uid)
		if err != nil {
			t.Fatalf("UserLockStatus #%d: %v", i, err)
		}
		if locked {
			t.Fatalf("attempt #%d locked the account before the threshold was reached", i)
		}
	}

	if _, err := bumpFailedLogins(ctx, db, uid, 3, 15*time.Minute); err != nil {
		t.Fatalf("increment #3: %v", err)
	}
	locked, until, err := db.UserLockStatus(ctx, uid)
	if err != nil {
		t.Fatalf("UserLockStatus #3: %v", err)
	}
	if !locked {
		t.Fatal("expected the account to lock exactly at the threshold")
	}
	if !until.After(time.Now()) {
		t.Errorf("expected locked_until in the future, got %v", until)
	}
}

// TestIncrementFailedLogins_DoesNotExtendLockInProgress pins the fixed-window
// lockout semantics: once an account is locked, further failures keep
// incrementing the counter but must NOT push locked_until forward. Otherwise
// an attacker holding a valid username could pin the account in a permanent
// lockout with one request per window — and a locked user mistyping their own
// password would prolong their own lockout.
func TestIncrementFailedLogins_DoesNotExtendLockInProgress(t *testing.T) {
	db := newLoginAttemptsTestDB(t)
	ctx := context.Background()
	uid := insertUserForLoginTests(t, db, "alice")

	// Cross the threshold (2) to take the lock.
	for i := 0; i < 2; i++ {
		if _, err := bumpFailedLogins(ctx, db, uid, 2, 15*time.Minute); err != nil {
			t.Fatalf("bumpFailedLogins #%d: %v", i+1, err)
		}
	}
	locked, until, err := db.UserLockStatus(ctx, uid)
	if err != nil {
		t.Fatalf("UserLockStatus: %v", err)
	}
	if !locked {
		t.Fatal("precondition: account must be locked after crossing the threshold")
	}

	// Failures while locked keep incrementing the counter but must leave
	// locked_until exactly where the initial lock put it.
	for i := 0; i < 3; i++ {
		count, err := bumpFailedLogins(ctx, db, uid, 2, 15*time.Minute)
		if err != nil {
			t.Fatalf("bumpFailedLogins while locked #%d: %v", i+1, err)
		}
		if count != 3+i {
			t.Errorf("counter must keep incrementing while locked: got %d, want %d", count, 3+i)
		}
	}

	stillLocked, untilAfter, err := db.UserLockStatus(ctx, uid)
	if err != nil {
		t.Fatalf("UserLockStatus after locked failures: %v", err)
	}
	if !stillLocked {
		t.Error("account must stay locked while locked_until is in the future")
	}
	if !untilAfter.Equal(until) {
		t.Errorf("locked_until must not be extended while a lock is in progress: before=%v after=%v", until, untilAfter)
	}
}

// TestIncrementFailedLogins_RelocksAfterExpiry pins the second half of the
// fixed-window semantics: once the lock has expired, the next failure that
// crosses the threshold applies a fresh full lock. The counter persists
// across the window boundary, so there is no free guessing between windows.
func TestIncrementFailedLogins_RelocksAfterExpiry(t *testing.T) {
	db := newLoginAttemptsTestDB(t)
	ctx := context.Background()
	uid := insertUserForLoginTests(t, db, "alice")

	// Lock the account (threshold 2), then backdate the lock into the past
	// to simulate an expired window.
	for i := 0; i < 2; i++ {
		if _, err := bumpFailedLogins(ctx, db, uid, 2, 15*time.Minute); err != nil {
			t.Fatalf("bumpFailedLogins #%d: %v", i+1, err)
		}
	}
	if _, err := db.ExecContext(ctx,
		"UPDATE users SET locked_until = ? WHERE id = ?",
		time.Now().UTC().Add(-time.Minute), uid); err != nil {
		t.Fatalf("backdate locked_until: %v", err)
	}

	// The next failure crosses the threshold again (the counter persisted)
	// and must apply a fresh full lock.
	if _, err := bumpFailedLogins(ctx, db, uid, 2, 15*time.Minute); err != nil {
		t.Fatalf("bumpFailedLogins after expiry: %v", err)
	}
	locked, until, err := db.UserLockStatus(ctx, uid)
	if err != nil {
		t.Fatalf("UserLockStatus: %v", err)
	}
	if !locked {
		t.Error("expected a fresh lock after the window expired and the threshold was crossed again")
	}
	if min := time.Now().Add(14 * time.Minute); !until.After(min) {
		t.Errorf("expected a fresh full lockout window (locked_until after %v), got %v", min, until)
	}
}

// TestIncrementFailedLogins_ConcurrentNoLostIncrements is the regression test
// for m19: under a concurrent burst of failed logins the counter must never
// lose or duplicate an increment, and the lockout must take effect once the
// threshold is crossed. The previous non-transactional read-modify-write could
// race and observe stale counts. (SQLite serializes writers via MaxOpenConns=1,
// so this mainly guards against deadlocks and confirms the final count is
// exact; the race is most acute on MySQL/PostgreSQL where writers truly
// overlap.)
func TestIncrementFailedLogins_ConcurrentNoLostIncrements(t *testing.T) {
	db := newLoginAttemptsTestDB(t)
	ctx := context.Background()
	uid := insertUserForLoginTests(t, db, "bob")

	const goroutines = 50
	const threshold = 10

	var wg sync.WaitGroup
	var failures atomic.Int64
	for i := 0; i < goroutines; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := bumpFailedLogins(ctx, db, uid, threshold, 15*time.Minute); err != nil {
				failures.Add(1)
			}
		}()
	}
	wg.Wait()

	if n := failures.Load(); n != 0 {
		t.Fatalf("%d concurrent IncrementFailedLogins calls returned an error", n)
	}

	var count int
	if err := db.QueryRowContext(ctx,
		"SELECT failed_login_attempts FROM users WHERE id = ?", uid,
	).Scan(&count); err != nil {
		t.Fatalf("select counter: %v", err)
	}
	if count != goroutines {
		t.Errorf("concurrent increments lost or duplicated: counter = %d, want %d", count, goroutines)
	}

	locked, _, err := db.UserLockStatus(ctx, uid)
	if err != nil {
		t.Fatalf("UserLockStatus: %v", err)
	}
	if !locked {
		t.Error("expected user to be locked after crossing the threshold under concurrency")
	}
}

func TestResetFailedLogins(t *testing.T) {
	db := newLoginAttemptsTestDB(t)
	ctx := context.Background()
	uid := insertUserForLoginTests(t, db, "alice")

	// Push counter up and lock the account.
	if _, err := bumpFailedLogins(ctx, db, uid, 1, time.Hour); err != nil {
		t.Fatalf("IncrementFailedLogins: %v", err)
	}

	if err := db.ResetFailedLogins(ctx, uid); err != nil {
		t.Fatalf("ResetFailedLogins: %v", err)
	}

	locked, _, err := db.UserLockStatus(ctx, uid)
	if err != nil {
		t.Fatalf("UserLockStatus: %v", err)
	}
	if locked {
		t.Error("expected not locked after reset")
	}

	var count int
	if err := db.QueryRowContext(ctx, "SELECT failed_login_attempts FROM users WHERE id = ?", uid).Scan(&count); err != nil {
		t.Fatalf("select: %v", err)
	}
	if count != 0 {
		t.Errorf("expected counter reset to 0, got %d", count)
	}
}

// TestResetFailedLogins_PreservesManualLock est la régression du verrou
// manuel effacé: une simple connexion réussie (qui réinitialise le compteur)
// ne doit jamais lever un verrou manuel posé par un administrateur — même
// (surtout) un verrou posé pendant que le login était déjà en cours. Seul
// AdminUnlockUser lève le verrou manuel.
func TestResetFailedLogins_PreservesManualLock(t *testing.T) {
	db := newLoginAttemptsTestDB(t)
	ctx := context.Background()
	uid := insertUserForLoginTests(t, db, "alice")

	manualUntil := time.Now().Add(time.Hour).UTC()
	if _, err := db.ExecContext(ctx,
		"UPDATE users SET manual_lock_until = ?, failed_login_attempts = 3 WHERE id = ?",
		manualUntil, uid); err != nil {
		t.Fatalf("seed manual lock: %v", err)
	}

	if err := db.ResetFailedLogins(ctx, uid); err != nil {
		t.Fatalf("ResetFailedLogins: %v", err)
	}

	var stored sql.NullTime
	if err := db.QueryRowContext(ctx,
		"SELECT manual_lock_until FROM users WHERE id = ?", uid).Scan(&stored); err != nil {
		t.Fatalf("select manual_lock_until: %v", err)
	}
	if !stored.Valid || !stored.Time.After(time.Now()) {
		t.Errorf("manual lock must survive ResetFailedLogins, got %v", stored)
	}

	// The admin unlock path clears it.
	if err := db.AdminUnlockUser(ctx, uid); err != nil {
		t.Fatalf("AdminUnlockUser: %v", err)
	}
	if err := db.QueryRowContext(ctx,
		"SELECT manual_lock_until FROM users WHERE id = ?", uid).Scan(&stored); err != nil {
		t.Fatalf("select manual_lock_until: %v", err)
	}
	if stored.Valid {
		t.Errorf("AdminUnlockUser must clear the manual lock, got %v", stored)
	}
}

func TestUserLockStatus_ExpiredLock(t *testing.T) {
	db := newLoginAttemptsTestDB(t)
	ctx := context.Background()
	uid := insertUserForLoginTests(t, db, "alice")

	// Set locked_until to a past time directly.
	if _, err := db.ExecContext(ctx,
		"UPDATE users SET locked_until = ? WHERE id = ?",
		time.Now().Add(-1*time.Hour), uid); err != nil {
		t.Fatalf("update: %v", err)
	}

	locked, _, err := db.UserLockStatus(ctx, uid)
	if err != nil {
		t.Fatalf("UserLockStatus: %v", err)
	}
	if locked {
		t.Error("expected unlocked status when locked_until is in the past")
	}
}

func TestUserLockStatus_NotFound(t *testing.T) {
	db := newLoginAttemptsTestDB(t)
	ctx := context.Background()

	locked, _, err := db.UserLockStatus(ctx, 99999)
	if err != nil {
		t.Fatalf("UserLockStatus: %v", err)
	}
	if locked {
		t.Error("expected locked=false for non-existent user")
	}
}

func TestIsLastEnabledAdmin_SoleAdmin(t *testing.T) {
	db := newLoginAttemptsTestDB(t)
	ctx := context.Background()
	uid := insertUserForLoginTests(t, db, "solo")
	if _, err := db.ExecContext(ctx,
		"UPDATE users SET role='admin' WHERE id = ?", uid); err != nil {
		t.Fatalf("set role: %v", err)
	}

	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("BeginTx: %v", err)
	}
	defer tx.Rollback() //nolint:errcheck

	last, err := tx.IsLastEnabledAdmin(ctx, uid)
	if err != nil {
		t.Fatalf("IsLastEnabledAdmin: %v", err)
	}
	if !last {
		t.Error("expected IsLastEnabledAdmin=true for sole admin")
	}
}

func TestIsLastEnabledAdmin_OneOfMany(t *testing.T) {
	db := newLoginAttemptsTestDB(t)
	ctx := context.Background()
	id1 := insertUserForLoginTests(t, db, "admin1")
	id2 := insertUserForLoginTests(t, db, "admin2")
	for _, id := range []int64{id1, id2} {
		if _, err := db.ExecContext(ctx,
			"UPDATE users SET role='admin' WHERE id = ?", id); err != nil {
			t.Fatalf("set role: %v", err)
		}
	}

	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("BeginTx: %v", err)
	}
	defer tx.Rollback() //nolint:errcheck

	for _, id := range []int64{id1, id2} {
		last, err := tx.IsLastEnabledAdmin(ctx, id)
		if err != nil {
			t.Fatalf("IsLastEnabledAdmin(%d): %v", id, err)
		}
		if last {
			t.Errorf("expected IsLastEnabledAdmin=false for id=%d (2 admins exist)", id)
		}
	}
}

func TestIsLastEnabledAdmin_NonAdmin(t *testing.T) {
	db := newLoginAttemptsTestDB(t)
	ctx := context.Background()
	adminID := insertUserForLoginTests(t, db, "admin")
	userID := insertUserForLoginTests(t, db, "alice")
	if _, err := db.ExecContext(ctx,
		"UPDATE users SET role='admin' WHERE id = ?", adminID); err != nil {
		t.Fatalf("set role: %v", err)
	}

	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("BeginTx: %v", err)
	}
	defer tx.Rollback() //nolint:errcheck

	last, err := tx.IsLastEnabledAdmin(ctx, userID)
	if err != nil {
		t.Fatalf("IsLastEnabledAdmin: %v", err)
	}
	if last {
		t.Error("expected IsLastEnabledAdmin=false for non-admin user")
	}
}

func TestIsLastEnabledAdmin_DisabledAdmin(t *testing.T) {
	db := newLoginAttemptsTestDB(t)
	ctx := context.Background()
	id1 := insertUserForLoginTests(t, db, "admin1")
	id2 := insertUserForLoginTests(t, db, "admin2")
	for _, id := range []int64{id1, id2} {
		if _, err := db.ExecContext(ctx,
			"UPDATE users SET role='admin' WHERE id = ?", id); err != nil {
			t.Fatalf("set role: %v", err)
		}
	}
	// Disable id2 — id1 becomes the last enabled admin.
	if _, err := db.ExecContext(ctx,
		"UPDATE users SET enabled = 0 WHERE id = ?", id2); err != nil {
		t.Fatalf("disable: %v", err)
	}

	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("BeginTx: %v", err)
	}
	defer tx.Rollback() //nolint:errcheck

	last, err := tx.IsLastEnabledAdmin(ctx, id1)
	if err != nil {
		t.Fatalf("IsLastEnabledAdmin: %v", err)
	}
	if !last {
		t.Error("expected IsLastEnabledAdmin=true when only one admin is enabled")
	}
}

// TestIsLastEnabledAdmin_ConcurrentLockOrder exercises the lock-ordering
// invariant: IsLastEnabledAdmin must acquire the
// enabled-admin set lock (CountEnabledAdmins' FOR UPDATE) BEFORE the target
// row, matching UpdateUser/DeleteUser. Some goroutines repeatedly call
// IsLastEnabledAdmin while others open a tx, call CountEnabledAdmins (the
// UpdateUser lock pattern) and toggle a target's role — the two lock
// acquisition orders must not deadlock.
//
// SQLite serializes writers via MaxOpenConns=1, so (per the convention in
// TestIncrementFailedLogins_ConcurrentNoLostIncrements) this mainly guards
// against deadlocks and confirms the final state is consistent; the cycle is
// only reachable on MySQL/PostgreSQL where writers truly overlap.
func TestIsLastEnabledAdmin_ConcurrentLockOrder(t *testing.T) {
	db := newLoginAttemptsTestDB(t)
	ctx := context.Background()
	id1 := insertUserForLoginTests(t, db, "admin1")
	id2 := insertUserForLoginTests(t, db, "admin2")
	for _, id := range []int64{id1, id2} {
		if _, err := db.ExecContext(ctx,
			"UPDATE users SET role='admin' WHERE id = ?", id); err != nil {
			t.Fatalf("set role: %v", err)
		}
	}

	const goroutines = 40
	var wg sync.WaitGroup
	var failures atomic.Int64
	for i := 0; i < goroutines; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			target := id1
			if n%2 == 0 {
				target = id2
			}
			if n%3 == 0 {
				// Reader path: IsLastEnabledAdmin (admin-set lock then target).
				tx, err := db.BeginTx(ctx, nil)
				if err != nil {
					failures.Add(1)
					return
				}
				defer tx.Rollback() //nolint:errcheck
				if _, err := tx.IsLastEnabledAdmin(ctx, target); err != nil {
					failures.Add(1)
					return
				}
			} else {
				// Writer path mirroring UpdateUser: CountEnabledAdmins (admin-set
				// lock first) then UPDATE the target row.
				tx, err := db.BeginTx(ctx, nil)
				if err != nil {
					failures.Add(1)
					return
				}
				defer tx.Rollback() //nolint:errcheck
				if _, err := tx.CountEnabledAdmins(ctx); err != nil {
					failures.Add(1)
					return
				}
				if _, err := tx.ExecContext(ctx,
					"UPDATE users SET first_name = ? WHERE id = ?", "x", target); err != nil {
					failures.Add(1)
					return
				}
			}
		}(i)
	}
	wg.Wait()

	if n := failures.Load(); n != 0 {
		t.Fatalf("%d concurrent IsLastEnabledAdmin/CountEnabledAdmins calls returned an error", n)
	}
	// Both admins must still be enabled admins — the writer path only touched
	// first_name, never role/enabled.
	var role string
	var enabled int
	if err := db.QueryRowContext(ctx, "SELECT role, enabled FROM users WHERE id = ?", id1).Scan(&role, &enabled); err != nil {
		t.Fatalf("select admin1: %v", err)
	}
	if role != "admin" || enabled != 1 {
		t.Errorf("admin1 unexpectedly changed: role=%q enabled=%d", role, enabled)
	}
}

// TestAdminLockUser_RevokesSessions verifies that a manual admin lock bumps
// tokens_valid_after so the Auth middleware rejects every outstanding session
// for the locked user, not just future logins.
func TestAdminLockUser_RevokesSessions(t *testing.T) {
	db := newLoginAttemptsTestDB(t)
	ctx := context.Background()
	uid := insertUserForLoginTests(t, db, "carol")

	var tvaBefore time.Time
	if err := db.QueryRowContext(ctx, "SELECT tokens_valid_after FROM users WHERE id = ?", uid).Scan(&tvaBefore); err != nil {
		t.Fatalf("select tokens_valid_after: %v", err)
	}

	if err := db.AdminLockUser(ctx, uid, 15*time.Minute); err != nil {
		t.Fatalf("AdminLockUser: %v", err)
	}

	var tvaAfter time.Time
	if err := db.QueryRowContext(ctx, "SELECT tokens_valid_after FROM users WHERE id = ?", uid).Scan(&tvaAfter); err != nil {
		t.Fatalf("select tokens_valid_after after lock: %v", err)
	}
	if !tvaAfter.After(tvaBefore) {
		t.Error("expected tokens_valid_after to be bumped by a manual admin lock")
	}
}

// TestIncrementFailedLogins_DoesNotRevokeSessions locks in the design decision
// that the automatic brute-force lockout must NOT cut active sessions: an
// attacker who triggers the threshold should not be able to kick the
// legitimate user off their other devices (DoS amplification). Only the
// manual, admin-initiated lock revokes sessions.
func TestIncrementFailedLogins_DoesNotRevokeSessions(t *testing.T) {
	db := newLoginAttemptsTestDB(t)
	ctx := context.Background()
	uid := insertUserForLoginTests(t, db, "dave")

	var tvaBefore time.Time
	if err := db.QueryRowContext(ctx, "SELECT tokens_valid_after FROM users WHERE id = ?", uid).Scan(&tvaBefore); err != nil {
		t.Fatalf("select tokens_valid_after: %v", err)
	}

	// Cross the threshold to trigger the automatic lockout.
	for i := 0; i < 3; i++ {
		if _, err := bumpFailedLogins(ctx, db, uid, 3, 15*time.Minute); err != nil {
			t.Fatalf("IncrementFailedLogins #%d: %v", i+1, err)
		}
	}

	locked, _, err := db.UserLockStatus(ctx, uid)
	if err != nil {
		t.Fatalf("UserLockStatus: %v", err)
	}
	if !locked {
		t.Fatal("expected the account to be locked after crossing the threshold")
	}

	var tvaAfter time.Time
	if err := db.QueryRowContext(ctx, "SELECT tokens_valid_after FROM users WHERE id = ?", uid).Scan(&tvaAfter); err != nil {
		t.Fatalf("select tokens_valid_after after auto-lockout: %v", err)
	}
	if !tvaAfter.Equal(tvaBefore) {
		t.Errorf("automatic lockout must not revoke sessions: tokens_valid_after before=%v after=%v", tvaBefore, tvaAfter)
	}
}

// TestAdminLockUser_SetsManualLockMarker verifies the B3 decoupling: a manual
// admin lock sets the dedicated manual_lock_until marker (in addition to
// locked_until), so the login path can enforce it independently of the
// automatic brute-force feature flag.
func TestAdminLockUser_SetsManualLockMarker(t *testing.T) {
	db := newLoginAttemptsTestDB(t)
	ctx := context.Background()
	uid := insertUserForLoginTests(t, db, "erin")

	if err := db.AdminLockUser(ctx, uid, 15*time.Minute); err != nil {
		t.Fatalf("AdminLockUser: %v", err)
	}
	manual, err := db.IsManualLock(ctx, uid)
	if err != nil {
		t.Fatalf("IsManualLock: %v", err)
	}
	if !manual {
		t.Error("expected AdminLockUser to set the manual-lock marker (manual_lock_until)")
	}

	// AdminUnlockUser must clear it.
	if err := db.AdminUnlockUser(ctx, uid); err != nil {
		t.Fatalf("AdminUnlockUser: %v", err)
	}
	manual, err = db.IsManualLock(ctx, uid)
	if err != nil {
		t.Fatalf("IsManualLock after unlock: %v", err)
	}
	if manual {
		t.Error("expected AdminUnlockUser to clear the manual-lock marker")
	}
}

// TestIncrementFailedLogins_DoesNotSetManualLockMarker is the counterpart: the
// automatic brute-force lockout must only set locked_until, never the manual
// marker — otherwise disabling the auto feature would not decouple from
// manual enforcement.
func TestIncrementFailedLogins_DoesNotSetManualLockMarker(t *testing.T) {
	db := newLoginAttemptsTestDB(t)
	ctx := context.Background()
	uid := insertUserForLoginTests(t, db, "frank")

	for i := 0; i < 3; i++ {
		if _, err := bumpFailedLogins(ctx, db, uid, 3, 15*time.Minute); err != nil {
			t.Fatalf("IncrementFailedLogins #%d: %v", i+1, err)
		}
	}
	manual, err := db.IsManualLock(ctx, uid)
	if err != nil {
		t.Fatalf("IsManualLock: %v", err)
	}
	if manual {
		t.Error("automatic brute-force lockout must not set the manual-lock marker")
	}
}
