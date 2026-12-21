package database

import (
	"context"
	"testing"
	"time"
)

// TestRevokeSessionTombstone pins the logout session tombstone: RevokeSession
// records an immediately-effective sentinel row ("sid:" + sessionID) in
// revoked_tokens bound to the user, carrying the caller-supplied hard expiry
// so the existing CleanupRevokedTokens job prunes it naturally once no token
// of that session could still authenticate.
func TestRevokeSessionTombstone(t *testing.T) {
	db := newRevokedTokensTestDB(t)
	ctx := context.Background()
	uid := seedUser(t, db, "sessrevoke")

	now := time.Now().UTC()
	until := now.Add(2 * time.Hour)

	if err := db.RevokeSession(ctx, uid, "s1", until); err != nil {
		t.Fatalf("RevokeSession: %v", err)
	}

	revoked, err := db.IsTokenRevoked(ctx, "sid:s1")
	if err != nil {
		t.Fatalf("IsTokenRevoked(sid:s1): %v", err)
	}
	if !revoked {
		t.Error("IsTokenRevoked(\"sid:s1\") = false, want true after RevokeSession")
	}

	other, err := db.IsTokenRevoked(ctx, "sid:s2")
	if err != nil {
		t.Fatalf("IsTokenRevoked(sid:s2): %v", err)
	}
	if other {
		t.Error("IsTokenRevoked(\"sid:s2\") = true, want false for a different session")
	}

	// The "sid:" prefix namespaces session tombstones away from raw token
	// jtis: a bare SID string must not collide with a token jti.
	bare, err := db.IsTokenRevoked(ctx, "s1")
	if err != nil {
		t.Fatalf("IsTokenRevoked(s1): %v", err)
	}
	if bare {
		t.Error("IsTokenRevoked(\"s1\") = true, want false (sentinel must be prefixed with sid:)")
	}

	var (
		rowUID    int64
		expiresAt time.Time
		revokedAt time.Time
	)
	if err := db.QueryRowContext(ctx,
		`SELECT user_id, expires_at, revoked_at FROM revoked_tokens WHERE jti = ?`, "sid:s1",
	).Scan(&rowUID, &expiresAt, &revokedAt); err != nil {
		t.Fatalf("select sentinel row: %v", err)
	}
	if rowUID != uid {
		t.Errorf("sentinel user_id = %d, want %d", rowUID, uid)
	}
	if expiresAt.Before(now) {
		t.Errorf("sentinel expires_at = %v, want >= %v", expiresAt, now)
	}
	if diff := expiresAt.UTC().Sub(until); diff < -time.Second || diff > time.Second {
		t.Errorf("sentinel expires_at = %v, want the caller-supplied until %v", expiresAt.UTC(), until)
	}
	if expiresAt.Location() != time.UTC {
		t.Errorf("stored expires_at location = %v, want UTC", expiresAt.Location())
	}
	if revokedAt.After(time.Now().UTC().Add(time.Second)) {
		t.Errorf("sentinel revoked_at = %v, want immediately effective (<= now)", revokedAt)
	}

	// Re-revoking the same session is idempotent (upsert, no duplicate row).
	if err := db.RevokeSession(ctx, uid, "s1", until); err != nil {
		t.Fatalf("RevokeSession (second call): %v", err)
	}
	var liveRows int
	if err := db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM revoked_tokens WHERE jti = ?`, "sid:s1",
	).Scan(&liveRows); err != nil {
		t.Fatalf("count sentinel rows: %v", err)
	}
	if liveRows != 1 {
		t.Fatalf("expected 1 sentinel row for sid:s1, got %d", liveRows)
	}

	// Cleanup before the sentinel's expiry must retain it.
	if err := db.CleanupRevokedTokens(ctx); err != nil {
		t.Fatalf("CleanupRevokedTokens (before expiry): %v", err)
	}
	if stillRevoked, err := db.IsTokenRevoked(ctx, "sid:s1"); err != nil || !stillRevoked {
		t.Fatalf("live sentinel must survive cleanup before expires_at (revoked=%v, err=%v)", stillRevoked, err)
	}

	// A sentinel whose expiry has passed (i.e. now is past the session's
	// max(session duration, absolute timeout)) is pruned by the existing
	// CleanupRevokedTokens job just like an expired token jti.
	if err := db.RevokeSession(ctx, uid, "s-expired", time.Now().UTC().Add(-time.Hour)); err != nil {
		t.Fatalf("RevokeSession (expired): %v", err)
	}
	var expiredRows int
	if err := db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM revoked_tokens WHERE jti = ?`, "sid:s-expired",
	).Scan(&expiredRows); err != nil {
		t.Fatalf("count expired sentinel before cleanup: %v", err)
	}
	if expiredRows != 1 {
		t.Fatalf("expected 1 expired sentinel row before cleanup, got %d", expiredRows)
	}

	if err := db.CleanupRevokedTokens(ctx); err != nil {
		t.Fatalf("CleanupRevokedTokens (after expiry): %v", err)
	}
	if err := db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM revoked_tokens WHERE jti = ?`, "sid:s-expired",
	).Scan(&expiredRows); err != nil {
		t.Fatalf("count expired sentinel after cleanup: %v", err)
	}
	if expiredRows != 0 {
		t.Errorf("expired sentinel must be pruned by CleanupRevokedTokens, got %d rows", expiredRows)
	}
	if err := db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM revoked_tokens WHERE jti = ?`, "sid:s1",
	).Scan(&liveRows); err != nil {
		t.Fatalf("count live sentinel after cleanup: %v", err)
	}
	if liveRows != 1 {
		t.Errorf("live sentinel must survive cleanup, got %d rows", liveRows)
	}
}
