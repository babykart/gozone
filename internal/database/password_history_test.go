package database

import (
	"context"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"
)

// newHistoryTestDB returns a test DB (in-memory SQLite, or the dbmatrix
// live server under the CI dialect jobs) with a single seeded user. The
// caller must close the returned DB.
func newHistoryTestDB(t *testing.T) (*DB, int64) {
	t.Helper()
	db := newTestDB(t)
	// ExecReturnID, never a raw LastInsertId: the pgx stdlib driver does not
	// implement it (the portability convention), and this suite runs on the
	// dialect matrix.
	uid, err := db.ExecReturnID(context.Background(),
		`INSERT INTO users (username, email, password_hash, role, enabled) VALUES (?, ?, 'x', 'user', 1)`,
		"histuser", "hist@test.local",
	)
	if err != nil {
		t.Fatalf("seed user: %v", err)
	}
	return db, uid
}

func mustHash(t *testing.T, password string) string {
	t.Helper()
	h, err := bcrypt.GenerateFromPassword([]byte(password), 4)
	if err != nil {
		t.Fatalf("hash: %v", err)
	}
	return string(h)
}

// TestPasswordMatchesAny pins the semantics of the pure reuse predicate that
// replaces the former transactional reuse check: the candidate password is
// compared against the current hash AND every history hash, and reuse is
// reported if any of them matches.
//
// SEMANTIC NOTE (no short-circuit): PasswordMatchesAny must run a bcrypt
// comparison for EVERY supplied hash even after a match is found — the
// number of comparisons may depend only on the number of hashes, never on
// the position of the matching one, otherwise the response time would leak
// "how recently this password was last used". A timing test is explicitly
// out of scope (inherently flaky); the match-at-every-position cases below
// pin the OBSERVABLE half of the contract: a reuse is detected no matter
// where it sits in the slice, including the last-scanned position.
func TestPasswordMatchesAny(t *testing.T) {
	current := mustHash(t, "currentpw")
	// Newest-first order, mirroring what (*DB).PasswordHistoryHashes returns.
	newest := mustHash(t, "p_newest")
	middle := mustHash(t, "p_middle")
	oldest := mustHash(t, "p_oldest")
	history := []string{newest, middle, oldest}

	tests := []struct {
		name        string
		newPassword string
		currentHash string
		history     []string
		want        bool
	}{
		{"match against current", "currentpw", current, nil, true},
		{"match newest history entry (first scanned)", "p_newest", current, history, true},
		{"match middle history entry", "p_middle", current, history, true},
		{"match oldest history entry (last scanned)", "p_oldest", current, history, true},
		{"no match anywhere", "brandnew", current, history, false},
		{"empty history, only current, no match", "brandnew", current, nil, false},
		{"empty everything", "brandnew", "", nil, false},
		{"empty current hash never matches", "currentpw", "", history[:0], false},
		{"corrupt current hash never matches", "currentpw", "not-a-bcrypt-hash", nil, false},
		{"corrupt history hash is non-fatal, later match still found", "p_oldest", current, []string{"not-a-bcrypt-hash", oldest}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := PasswordMatchesAny(tt.newPassword, tt.currentHash, tt.history); got != tt.want {
				t.Errorf("PasswordMatchesAny(%q, currentHash, history[%d]) = %v, want %v",
					tt.newPassword, len(tt.history), got, tt.want)
			}
		})
	}
}

// TestPasswordHistoryHashes pins the loader half of the reuse check: the
// newest `limit` password hashes for a user, newest first. limit <= 0
// disables the lookup (empty slice, nil error) and an unknown user is an
// empty result, not an error.
//
// DEADLOCK NOTE: PasswordHistoryHashes is a plain *DB method. On the
// single-connection SQLite test database, calling it while a transaction
// still holds the connection deadlocks (context.Background carries no
// timeout). Every seeding statement below therefore runs in autocommit via
// db.ExecContext directly — never inside an open transaction.
func TestPasswordHistoryHashes(t *testing.T) {
	db, uid := newHistoryTestDB(t)
	ctx := context.Background()

	// Seeded oldest -> newest; ascending ids are the chronology proxy.
	for _, p := range []string{"p_oldest", "p_middle", "p_newest"} {
		if _, err := db.ExecContext(ctx,
			`INSERT INTO password_history (user_id, password_hash) VALUES (?, ?)`,
			uid, mustHash(t, p),
		); err != nil {
			t.Fatalf("seed history %s: %v", p, err)
		}
	}

	assertOrder := func(t *testing.T, hashes []string, want ...string) {
		t.Helper()
		if len(hashes) != len(want) {
			t.Fatalf("expected %d hashes, got %d", len(want), len(hashes))
		}
		for i, p := range want {
			if err := bcrypt.CompareHashAndPassword([]byte(hashes[i]), []byte(p)); err != nil {
				t.Errorf("position %d: expected the hash of %q: %v", i, p, err)
			}
		}
	}

	t.Run("newest first", func(t *testing.T) {
		hashes, err := db.PasswordHistoryHashes(ctx, uid, 10)
		if err != nil {
			t.Fatalf("PasswordHistoryHashes: %v", err)
		}
		assertOrder(t, hashes, "p_newest", "p_middle", "p_oldest")
	})

	t.Run("limit respected", func(t *testing.T) {
		hashes, err := db.PasswordHistoryHashes(ctx, uid, 2)
		if err != nil {
			t.Fatalf("PasswordHistoryHashes: %v", err)
		}
		assertOrder(t, hashes, "p_newest", "p_middle")
	})

	t.Run("zero limit returns empty without error", func(t *testing.T) {
		hashes, err := db.PasswordHistoryHashes(ctx, uid, 0)
		if err != nil {
			t.Fatalf("limit 0 must not error: %v", err)
		}
		if len(hashes) != 0 {
			t.Errorf("limit 0 must return an empty slice, got %d hashes", len(hashes))
		}
	})

	t.Run("negative limit returns empty without error", func(t *testing.T) {
		hashes, err := db.PasswordHistoryHashes(ctx, uid, -1)
		if err != nil {
			t.Fatalf("negative limit must not error: %v", err)
		}
		if len(hashes) != 0 {
			t.Errorf("negative limit must return an empty slice, got %d hashes", len(hashes))
		}
	})

	t.Run("unknown user returns empty without error", func(t *testing.T) {
		hashes, err := db.PasswordHistoryHashes(ctx, uid+999999, 5)
		if err != nil {
			t.Fatalf("unknown user must not error: %v", err)
		}
		if len(hashes) != 0 {
			t.Errorf("unknown user must return an empty slice, got %d hashes", len(hashes))
		}
	})
}

// TestSetUserPasswordIfMatch pins the compare-and-swap write that replaces
// the unconditional UPDATE inside the password-rotation flows: the new hash
// is written only when the stored hash still equals expectedHash (the hash
// the caller verified before doing the bcrypt work), which keeps
// verify-and-replace atomic without holding a transaction open across the
// expensive comparisons. The helper writes exactly the columns the handlers
// write today — password_hash, password_changed_at, must_change_password,
// has_local_password, tokens_valid_after, credential_version — and nothing
// else (history rows remain the caller's job via RecordPassword).
func TestSetUserPasswordIfMatch(t *testing.T) {
	db := newTestDB(t)
	ctx := context.Background()

	// seedCASUser inserts a user with a real bcrypt hash and returns its id
	// plus that hash. password_changed_at falls back to the constant epoch
	// column default, so a successful swap observably moves it forward.
	seedCASUser := func(t *testing.T, username string) (int64, string) {
		t.Helper()
		hash := mustHash(t, "oldpw-"+username)
		uid, err := db.ExecReturnID(ctx,
			`INSERT INTO users (username, email, password_hash, role, enabled) VALUES (?, ?, ?, 'user', 1)`,
			username, username+"@test.local", hash,
		)
		if err != nil {
			t.Fatalf("seed user: %v", err)
		}
		return uid, hash
	}

	type userRow struct {
		hash       string
		mustChange int
		version    int64
		tva        time.Time
		changedAt  time.Time
	}
	readUser := func(t *testing.T, uid int64) userRow {
		t.Helper()
		var row userRow
		if err := db.QueryRowContext(ctx,
			`SELECT password_hash, must_change_password, credential_version, tokens_valid_after, password_changed_at FROM users WHERE id = ?`, uid,
		).Scan(&row.hash, &row.mustChange, &row.version, &row.tva, &row.changedAt); err != nil {
			t.Fatalf("read user: %v", err)
		}
		return row
	}

	t.Run("matching hash rotates and bumps", func(t *testing.T) {
		uid, oldHash := seedCASUser(t, "cas-match")
		before := readUser(t, uid)

		newHash := mustHash(t, "newpw-match")
		tva := time.Now().UTC().Truncate(time.Second)

		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatalf("begin: %v", err)
		}
		ok, err := tx.SetUserPasswordIfMatch(ctx, uid, oldHash, newHash, 1, tva)
		if err != nil {
			tx.Rollback() // #nosec G104 -- test cleanup on failure path
			t.Fatalf("SetUserPasswordIfMatch: %v", err)
		}
		if !ok {
			tx.Rollback() // #nosec G104 -- test cleanup on failure path
			t.Fatal("expected ok=true when expectedHash matches the stored hash")
		}
		if err := tx.Commit(); err != nil {
			t.Fatalf("commit: %v", err)
		}

		// All verification reads happen AFTER the commit: on the
		// single-connection SQLite test database a db-level read with the tx
		// still open deadlocks.
		after := readUser(t, uid)
		if err := bcrypt.CompareHashAndPassword([]byte(after.hash), []byte("newpw-match")); err != nil {
			t.Errorf("stored hash must validate the new password: %v", err)
		}
		if after.mustChange != 1 {
			t.Errorf("must_change_password = %d, want the passed value 1", after.mustChange)
		}
		if after.version != before.version+1 {
			t.Errorf("credential_version = %d, want %d (incremented by one)", after.version, before.version+1)
		}
		if !after.tva.Truncate(time.Second).Equal(tva) {
			t.Errorf("tokens_valid_after = %v, want %v (whole-second compare)", after.tva, tva)
		}
		if !after.changedAt.After(before.changedAt) {
			t.Errorf("password_changed_at must be refreshed by the swap: before=%v after=%v", before.changedAt, after.changedAt)
		}
	})

	t.Run("mustChange zero is honored", func(t *testing.T) {
		uid, oldHash := seedCASUser(t, "cas-clear")
		if _, err := db.ExecContext(ctx, "UPDATE users SET must_change_password = 1 WHERE id = ?", uid); err != nil {
			t.Fatalf("flag user: %v", err)
		}

		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatalf("begin: %v", err)
		}
		ok, err := tx.SetUserPasswordIfMatch(ctx, uid, oldHash, mustHash(t, "newpw-clear"), 0, time.Now().UTC().Truncate(time.Second))
		if err != nil || !ok {
			tx.Rollback() // #nosec G104 -- test cleanup on failure path
			t.Fatalf("expected ok=true with nil error, got ok=%v err=%v", ok, err)
		}
		if err := tx.Commit(); err != nil {
			t.Fatalf("commit: %v", err)
		}
		if after := readUser(t, uid); after.mustChange != 0 {
			t.Errorf("must_change_password = %d, want the passed value 0", after.mustChange)
		}
	})

	t.Run("stale expected hash changes nothing", func(t *testing.T) {
		uid, _ := seedCASUser(t, "cas-stale")
		before := readUser(t, uid)

		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatalf("begin: %v", err)
		}
		// The expected hash is a plain string compare in the WHERE clause; a
		// value that is not the stored hash (here not even valid bcrypt)
		// simulates the concurrent-rotation race the CAS guards against.
		ok, err := tx.SetUserPasswordIfMatch(ctx, uid, "stale-not-the-stored-hash", mustHash(t, "newpw-stale"), 1, time.Now().UTC().Truncate(time.Second))
		if err != nil {
			tx.Rollback() // #nosec G104 -- test cleanup on failure path
			t.Fatalf("a stale expected hash is not an error, got: %v", err)
		}
		if ok {
			tx.Rollback() // #nosec G104 -- test cleanup on failure path
			t.Fatal("expected ok=false when expectedHash does not match (concurrent change)")
		}
		if err := tx.Commit(); err != nil {
			t.Fatalf("commit: %v", err)
		}

		after := readUser(t, uid)
		if after.hash != before.hash {
			t.Error("password_hash must be unchanged on a stale expected hash")
		}
		if after.version != before.version {
			t.Errorf("credential_version must be unchanged: before=%d after=%d", before.version, after.version)
		}
		if after.mustChange != before.mustChange {
			t.Errorf("must_change_password must be unchanged: before=%d after=%d", before.mustChange, after.mustChange)
		}
		if !after.tva.Equal(before.tva) {
			t.Errorf("tokens_valid_after must be unchanged: before=%v after=%v", before.tva, after.tva)
		}
	})

	t.Run("unknown user returns false without error", func(t *testing.T) {
		// RowsAffected 0 maps to (false, nil): the caller treats it exactly
		// like a lost race and rolls back.
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatalf("begin: %v", err)
		}
		ok, err := tx.SetUserPasswordIfMatch(ctx, 999999999, mustHash(t, "whatever"), mustHash(t, "newpw-ghost"), 1, time.Now().UTC().Truncate(time.Second))
		if err != nil {
			tx.Rollback() // #nosec G104 -- test cleanup on failure path
			t.Fatalf("unknown user must not error, got: %v", err)
		}
		if ok {
			tx.Rollback() // #nosec G104 -- test cleanup on failure path
			t.Fatal("expected ok=false for an unknown user id")
		}
		if err := tx.Commit(); err != nil {
			t.Fatalf("commit: %v", err)
		}
	})

	t.Run("successful swap sets has_local_password", func(t *testing.T) {
		// An SSO-provisioned (passwordless, marker 0) account that sets a real
		// password through the CAS must flip has_local_password to 1: a local
		// credential now exists and becomes subject to password.max_age_days.
		uid, oldHash := seedCASUser(t, "cas-localpw")
		if _, err := db.ExecContext(ctx, "UPDATE users SET has_local_password = 0 WHERE id = ?", uid); err != nil {
			t.Fatalf("clear has_local_password: %v", err)
		}

		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatalf("begin: %v", err)
		}
		ok, err := tx.SetUserPasswordIfMatch(ctx, uid, oldHash, mustHash(t, "newpw-localpw"), 1, time.Now().UTC().Truncate(time.Second))
		if err != nil || !ok {
			tx.Rollback() // #nosec G104 -- test cleanup on failure path
			t.Fatalf("expected ok=true with nil error, got ok=%v err=%v", ok, err)
		}
		if err := tx.Commit(); err != nil {
			t.Fatalf("commit: %v", err)
		}

		var marker int
		if err := db.QueryRowContext(ctx,
			"SELECT has_local_password FROM users WHERE id = ?", uid,
		).Scan(&marker); err != nil {
			t.Fatalf("read has_local_password: %v", err)
		}
		if marker != 1 {
			t.Errorf("has_local_password = %d after a successful password set, want 1 (a real local password now exists)", marker)
		}
	})
}

func TestPasswordHistory_Prune(t *testing.T) {
	db, uid := newHistoryTestDB(t)
	ctx := context.Background()

	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	defer tx.Rollback() // #nosec G104

	for i := 0; i < 5; i++ {
		if err := tx.RecordPassword(ctx, uid, mustHash(t, "p"+string(rune('1'+i)))); err != nil {
			t.Fatalf("record %d: %v", i, err)
		}
	}
	if err := tx.PrunePasswordHistory(ctx, uid, 3); err != nil {
		t.Fatalf("prune: %v", err)
	}
	if n, err := tx.PasswordHistoryCount(ctx, uid); err != nil || n != 3 {
		t.Errorf("after prune to 3: expected count=3, got %d err=%v", n, err)
	}
	// The kept rows must be the 3 newest (largest ids).
	rows, err := tx.QueryContext(ctx,
		`SELECT password_hash FROM password_history WHERE user_id = ? ORDER BY id DESC`, uid)
	if err != nil {
		t.Fatalf("query: %v", err)
	}
	defer rows.Close()
	var got []string
	for rows.Next() {
		var h string
		if err := rows.Scan(&h); err != nil {
			t.Fatalf("scan: %v", err)
		}
		got = append(got, h)
	}
	if len(got) != 3 {
		t.Fatalf("expected 3 rows, got %d", len(got))
	}
	// The newest entry must still validate against "p5" (last recorded).
	if err := bcrypt.CompareHashAndPassword([]byte(got[0]), []byte("p5")); err != nil {
		t.Errorf("newest kept hash should match p5: %v", err)
	}
}
