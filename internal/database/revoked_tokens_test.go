package database

import (
	"context"
	"testing"
	"time"
)

func newRevokedTokensTestDB(t *testing.T) *DB {
	t.Helper()
	return newTestDB(t)
}

// seedUser inserts a user (the FK target for revoked_tokens.user_id) and
// returns its id. revoked_tokens now references users(id) ON DELETE
// CASCADE, so a valid user must exist before a token can be revoked for them.
func seedUser(t *testing.T, db *DB, username string) int64 {
	t.Helper()
	// ExecReturnID, never a raw LastInsertId: the pgx stdlib driver does not
	// implement it, and these seeds must run on the PostgreSQL dialect matrix.
	id, err := db.ExecReturnID(context.Background(),
		`INSERT INTO users (username, email, password_hash, role, enabled) VALUES (?, ?, 'x', 'user', 1)`,
		username, username+"@test.local",
	)
	if err != nil {
		t.Fatalf("seed user %s: %v", username, err)
	}
	return id
}

func TestRevokeTokenRoundTrip(t *testing.T) {
	db := newRevokedTokensTestDB(t)
	ctx := context.Background()
	uid := seedUser(t, db, "roundtrip")

	revoked, err := db.IsTokenRevoked(ctx, "jti-1")
	if err != nil {
		t.Fatalf("IsTokenRevoked: %v", err)
	}
	if revoked {
		t.Fatal("token should not be revoked before RevokeToken")
	}

	if err := db.RevokeToken(ctx, "jti-1", uid, time.Now().UTC().Add(time.Hour), time.Now()); err != nil {
		t.Fatalf("RevokeToken: %v", err)
	}

	// Revoking the same jti twice must be idempotent (earliest-effective-wins upsert).
	if err := db.RevokeToken(ctx, "jti-1", uid, time.Now().UTC().Add(time.Hour), time.Now()); err != nil {
		t.Fatalf("RevokeToken (second call): %v", err)
	}

	revoked, err = db.IsTokenRevoked(ctx, "jti-1")
	if err != nil {
		t.Fatalf("IsTokenRevoked: %v", err)
	}
	if !revoked {
		t.Fatal("token should be revoked after RevokeToken")
	}
}

func TestCleanupRevokedTokens(t *testing.T) {
	db := newRevokedTokensTestDB(t)
	ctx := context.Background()
	uidExpired := seedUser(t, db, "expired-user")
	uidValid := seedUser(t, db, "valid-user")

	// An already-expired revocation and a still-valid one.
	if err := db.RevokeToken(ctx, "expired", uidExpired, time.Now().UTC().Add(-time.Hour), time.Now()); err != nil {
		t.Fatalf("RevokeToken expired: %v", err)
	}
	if err := db.RevokeToken(ctx, "valid", uidValid, time.Now().UTC().Add(time.Hour), time.Now()); err != nil {
		t.Fatalf("RevokeToken valid: %v", err)
	}

	if err := db.CleanupRevokedTokens(ctx); err != nil {
		t.Fatalf("CleanupRevokedTokens: %v", err)
	}

	// The expired entry is purged; the valid one is kept.
	if revoked, _ := db.IsTokenRevoked(ctx, "expired"); revoked {
		t.Error("expired revocation entry should have been purged")
	}
	if revoked, _ := db.IsTokenRevoked(ctx, "valid"); !revoked {
		t.Error("valid revocation entry should be retained")
	}

	// The purge counts removed rows; only the expired one is gone.
	var remaining int
	if err := db.QueryRowContext(ctx, "SELECT COUNT(*) FROM revoked_tokens").Scan(&remaining); err != nil {
		t.Fatalf("count: %v", err)
	}
	if remaining != 1 {
		t.Errorf("expected 1 row remaining, got %d", remaining)
	}
}

// TestRevokedTokens_CascadeOnUserDelete is a regression test:
// revoked_tokens.user_id is now a real FK with ON DELETE CASCADE (matching
// password_history / api_keys / group_members), so deleting a user must remove
// their revocation rows instead of leaving orphans for the expiry cleanup.
func TestRevokedTokens_CascadeOnUserDelete(t *testing.T) {
	db := newRevokedTokensTestDB(t)
	ctx := context.Background()

	// Seed a user (FK target) and revoke a token for them. ExecReturnID,
	// never a raw LastInsertId: the pgx stdlib driver does not implement it.
	uid, err := db.ExecReturnID(ctx,
		`INSERT INTO users (username, email, password_hash, role, enabled) VALUES (?, ?, 'x', 'user', 1)`,
		"tokuser", "tok@test.local",
	)
	if err != nil {
		t.Fatalf("seed user: %v", err)
	}

	if err := db.RevokeToken(ctx, "jti-cascade", uid, time.Now().UTC().Add(time.Hour), time.Now()); err != nil {
		t.Fatalf("RevokeToken: %v", err)
	}
	if revoked, _ := db.IsTokenRevoked(ctx, "jti-cascade"); !revoked {
		t.Fatal("token should be revoked before user delete")
	}

	// Deleting the user must cascade to their revoked tokens.
	if _, err := db.ExecContext(ctx, "DELETE FROM users WHERE id = ?", uid); err != nil {
		t.Fatalf("delete user: %v", err)
	}
	if revoked, _ := db.IsTokenRevoked(ctx, "jti-cascade"); revoked {
		t.Error("revoked_tokens row should have been cascaded on user delete")
	}

	var n int
	if err := db.QueryRowContext(ctx, "SELECT COUNT(*) FROM revoked_tokens").Scan(&n); err != nil {
		t.Fatalf("count: %v", err)
	}
	if n != 0 {
		t.Errorf("expected 0 revoked_tokens rows after cascade, got %d", n)
	}
}

// TestRevokeToken_NormalizesExpiryToUTC pins the UTC normalization inside
// RevokeToken: JWT exp claims are built from time.Unix and carry the host's
// local zone. Storing that wall time in the naive DATETIME column shifts the
// purge cutoff by the zone offset — on a negative offset the revocation row
// is deleted before the token actually expires, resurrecting a logged-out
// JWT.
func TestRevokeToken_NormalizesExpiryToUTC(t *testing.T) {
	db := newRevokedTokensTestDB(t)
	ctx := context.Background()
	uid := seedUser(t, db, "utc")

	zone := time.FixedZone("local-offset", 2*60*60) // UTC+2
	local := time.Date(2026, 10, 3, 12, 0, 0, 0, zone)
	if err := db.RevokeToken(ctx, "jti-utc", uid, local, time.Now()); err != nil {
		t.Fatalf("RevokeToken: %v", err)
	}

	var stored time.Time
	if err := db.QueryRowContext(ctx,
		"SELECT expires_at FROM revoked_tokens WHERE jti = 'jti-utc'",
	).Scan(&stored); err != nil {
		t.Fatalf("select expires_at: %v", err)
	}
	want := time.Date(2026, 10, 3, 10, 0, 0, 0, time.UTC)
	if !stored.Equal(want) {
		t.Errorf("stored expires_at = %v, want the UTC instant %v", stored, want)
	}
	if stored.Location() != time.UTC {
		t.Errorf("stored expires_at location = %v, want UTC (naive columns must hold UTC wall time, not a local offset)", stored.Location())
	}
}

// TestRevokeTokenUpsertSQL pins the exact native upsert statement per
// dialect (mirrors TestSSOIDTokenUpsertSQL): one atomic INSERT ... ON
// CONFLICT / ON DUPLICATE KEY UPDATE whose MIN()/LEAST() keeps the EARLIEST
// revoked_at on conflict, so a logout or policy denial landing inside the
// refresh grace window pulls revoked_at back to now and a later in-flight
// refresh re-asserting now+60s cannot push it out again.
func TestRevokeTokenUpsertSQL(t *testing.T) {
	cases := []struct {
		name  string
		query string
	}{
		{"sqlite",
			"INSERT INTO revoked_tokens (jti, user_id, expires_at, revoked_at) VALUES (?, ?, ?, ?) " +
				"ON CONFLICT(jti) DO UPDATE SET revoked_at = MIN(revoked_tokens.revoked_at, excluded.revoked_at)"},
		{"mysql",
			"INSERT INTO revoked_tokens (jti, user_id, expires_at, revoked_at) VALUES (?, ?, ?, ?) " +
				"ON DUPLICATE KEY UPDATE revoked_at = LEAST(revoked_tokens.revoked_at, VALUES(revoked_at))"},
		{"postgres",
			"INSERT INTO revoked_tokens (jti, user_id, expires_at, revoked_at) VALUES (?, ?, ?, ?) " +
				"ON CONFLICT (jti) DO UPDATE SET revoked_at = LEAST(revoked_tokens.revoked_at, EXCLUDED.revoked_at)"},
	}
	queries := map[string]string{
		"sqlite":   (&sqliteDialect{}).RevokeTokenUpsert(),
		"mysql":    (&mysqlDialect{}).RevokeTokenUpsert(),
		"postgres": (&postgresDialect{}).RevokeTokenUpsert(),
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := queries[c.name]; got != c.query {
				t.Errorf("RevokeTokenUpsert =\n%s\nwant:\n%s", got, c.query)
			}
		})
	}
}

// TestRevokeToken_TruncatesEffectiveTime pins the whole-second truncation of
// the effective time: a fractional "immediate" revocation must not be stored
// rounded UP by a dialect without fractional DATETIME precision (MySQL
// DATETIME rounds >= 500 ms binds to the next second), which would make the
// revocation briefly future-dated.
func TestRevokeToken_TruncatesEffectiveTime(t *testing.T) {
	db := newRevokedTokensTestDB(t)
	ctx := context.Background()
	uid := seedUser(t, db, "trunc")

	effectiveAt := time.Now().UTC().Add(333 * time.Millisecond)
	if err := db.RevokeToken(ctx, "jti-trunc", uid, effectiveAt.Add(time.Hour), effectiveAt); err != nil {
		t.Fatalf("RevokeToken: %v", err)
	}
	var stored time.Time
	if err := db.QueryRowContext(ctx,
		"SELECT revoked_at FROM revoked_tokens WHERE jti = ?", "jti-trunc",
	).Scan(&stored); err != nil {
		t.Fatalf("select revoked_at: %v", err)
	}
	want := effectiveAt.UTC().Truncate(time.Second)
	if stored.Unix() != want.Unix() {
		t.Errorf("persisted revoked_at = %v, want the whole-second truncation %v", stored.UTC(), want)
	}
}

// TestIsTokenRevokedRespectsEffectiveTime pins the M2 grace-window semantics:
// a revocation row only bites once its revoked_at has been reached. The
// transparent JWT refresh writes its revocation with revoked_at = now+60s so
// concurrent requests still carrying the old cookie are not logged out,
// while logout and policy-denial revocations write revoked_at = now and bite
// immediately. Rows are seeded with raw SQL so the read-path cutoff is
// exercised independently of the RevokeToken write path.
func TestIsTokenRevokedRespectsEffectiveTime(t *testing.T) {
	db := newRevokedTokensTestDB(t)
	ctx := context.Background()
	uid := seedUser(t, db, "effective")

	now := time.Now().UTC()
	expiresAt := now.Add(time.Hour)
	cases := []struct {
		name      string
		revokedAt time.Time
		want      bool
	}{
		// Inside the refresh grace window: the row exists but must not bite.
		{"future_revoked_at_not_yet_effective", now.Add(time.Minute), false},
		// revoked_at at now (truncated to whole seconds — MySQL DATETIME has
		// no fractional precision) is already effective.
		{"now_revoked_at_effective", now.Truncate(time.Second), true},
		// A logout/denial-style past revoked_at is effective.
		{"past_revoked_at_effective", now.Add(-time.Minute), true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			jti := "jti-effective-" + tc.name
			if _, err := db.ExecContext(ctx,
				`INSERT INTO revoked_tokens (jti, user_id, expires_at, revoked_at) VALUES (?, ?, ?, ?)`,
				jti, uid, expiresAt, tc.revokedAt,
			); err != nil {
				t.Fatalf("seed revocation row: %v", err)
			}
			revoked, err := db.IsTokenRevoked(ctx, jti)
			if err != nil {
				t.Fatalf("IsTokenRevoked: %v", err)
			}
			if revoked != tc.want {
				t.Errorf("IsTokenRevoked with revoked_at %v = %v, want %v", tc.revokedAt, revoked, tc.want)
			}
		})
	}
}

// TestRevokeTokenEarliestEffectiveWins pins the conflict semantics of the
// revocation upsert: re-revoking an already-revoked jti must keep the
// EARLIEST revoked_at. A logout or policy denial landing inside the refresh
// grace window pulls revoked_at back to now; a later in-flight refresh
// re-asserting now+60s must not push it out again — earliest-effective-wins
// closes that race.
func TestRevokeTokenEarliestEffectiveWins(t *testing.T) {
	db := newRevokedTokensTestDB(t)
	ctx := context.Background()
	uid := seedUser(t, db, "earliest")

	now := time.Now().UTC().Truncate(time.Second)
	future := now.Add(time.Minute)
	earlierFuture := now.Add(30 * time.Second)
	expiresAt := now.Add(time.Hour)

	cases := []struct {
		name            string
		firstEffective  time.Time
		secondEffective time.Time
		want            time.Time
	}{
		// A later denial (now) pulls an earlier grace revocation (future) back.
		{"future_then_now_pulls_back", future, now, now},
		// A later refresh (future) must not push an immediate denial (now) out.
		{"now_then_future_keeps_now", now, future, now},
		// Between two grace values the earlier one wins.
		{"future_then_earlier_future", future, earlierFuture, earlierFuture},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			jti := "jti-earliest-" + tc.name
			if err := db.RevokeToken(ctx, jti, uid, expiresAt, tc.firstEffective); err != nil {
				t.Fatalf("first RevokeToken: %v", err)
			}
			if err := db.RevokeToken(ctx, jti, uid, expiresAt, tc.secondEffective); err != nil {
				t.Fatalf("second RevokeToken: %v", err)
			}
			var stored time.Time
			if err := db.QueryRowContext(ctx,
				"SELECT revoked_at FROM revoked_tokens WHERE jti = ?", jti,
			).Scan(&stored); err != nil {
				t.Fatalf("select revoked_at: %v", err)
			}
			// Compare at whole-second precision: MySQL DATETIME has no
			// fractional seconds.
			if stored.Unix() != tc.want.Unix() {
				t.Errorf("persisted revoked_at = %v, want the earliest of the two (%v)", stored.UTC(), tc.want)
			}
		})
	}
}
