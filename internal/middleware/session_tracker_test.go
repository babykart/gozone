package middleware

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/babykart/gozone/internal/database"
)

// ---------------------------------------------------------------------------
// F2: per-session gate lock scope
//
// These tests pin the F2 contract: the tracker must not hold one global mutex
// across DB I/O. Each session's Touch/remember/FirstSeen runs under a
// per-session gate, so a slow database for one session never serializes
// unrelated sessions. The seam is the unexported sessionStore field (the five
// *database.DB session methods); tests substitute a fake store that blocks,
// counts or fails individual ops. Seam-dependent tests are compile-RED until
// the field and the gate helpers exist (M7 precedent).
// ---------------------------------------------------------------------------

// fakeSessionStore is a sessionStore test double over a real *database.DB.
// Each op records its invocation and delegates to an optional hook (default:
// the real DB op). Hooks let a test block an op on a channel, inject an
// error, or count calls.
type fakeSessionStore struct {
	real *database.DB

	mu       sync.Mutex
	calls    map[string]int
	getFn    func(ctx context.Context, sid string) (database.SessionLifetime, bool, error)
	insertFn func(ctx context.Context, sid string, first, last, exp time.Time) error
	touchFn  func(ctx context.Context, sid string, last, exp time.Time) (bool, error)
	deleteFn func(ctx context.Context, sid string) error
	purgeFn  func(ctx context.Context, now time.Time) (int64, error)
}

func newFakeSessionStore(db *database.DB) *fakeSessionStore {
	return &fakeSessionStore{real: db, calls: make(map[string]int)}
}

func (f *fakeSessionStore) record(op string) {
	f.mu.Lock()
	f.calls[op]++
	f.mu.Unlock()
}

func (f *fakeSessionStore) callCount(op string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls[op]
}

func (f *fakeSessionStore) SessionGet(ctx context.Context, sid string) (database.SessionLifetime, bool, error) {
	f.record("get")
	if f.getFn != nil {
		return f.getFn(ctx, sid)
	}
	return f.real.SessionGet(ctx, sid)
}

func (f *fakeSessionStore) SessionInsert(ctx context.Context, sid string, first, last, exp time.Time) error {
	f.record("insert")
	if f.insertFn != nil {
		return f.insertFn(ctx, sid, first, last, exp)
	}
	return f.real.SessionInsert(ctx, sid, first, last, exp)
}

func (f *fakeSessionStore) SessionTouch(ctx context.Context, sid string, last, exp time.Time) (bool, error) {
	f.record("touch")
	if f.touchFn != nil {
		return f.touchFn(ctx, sid, last, exp)
	}
	return f.real.SessionTouch(ctx, sid, last, exp)
}

func (f *fakeSessionStore) SessionDelete(ctx context.Context, sid string) error {
	f.record("delete")
	if f.deleteFn != nil {
		return f.deleteFn(ctx, sid)
	}
	return f.real.SessionDelete(ctx, sid)
}

func (f *fakeSessionStore) SessionPurgeExpired(ctx context.Context, now time.Time) (int64, error) {
	f.record("purge")
	if f.purgeFn != nil {
		return f.purgeFn(ctx, now)
	}
	return f.real.SessionPurgeExpired(ctx, now)
}

// signalEntered non-blockingly reports that a hooked op was entered.
func signalEntered(entered chan<- struct{}) {
	select {
	case entered <- struct{}{}:
	default:
	}
}

// holdSessionDB begins a transaction that occupies the test DB's single
// SQLite connection, so every subsequent tracker DB op blocks on the pool
// until the returned release runs. This is the deterministic stand-in for a
// slow database on the behaviour-only tests (no store seam needed).
func holdSessionDB(t *testing.T, db *database.DB) (release func()) {
	t.Helper()
	tx, err := db.BeginTx(context.Background(), nil)
	if err != nil {
		t.Fatalf("begin hold tx: %v", err)
	}
	var once sync.Once
	release = func() { once.Do(func() { _ = tx.Rollback() }) }
	t.Cleanup(release)
	return release
}

// releaseHook returns a once-only close of the release channel and registers
// it with t.Cleanup, so a goroutine blocked on the channel can never leak past
// the test (even when an assertion fails before the explicit release).
func releaseHook(t *testing.T, release chan struct{}) func() {
	t.Helper()
	once := sync.OnceFunc(func() { close(release) })
	t.Cleanup(once)
	return once
}

// waitClosed bounded-waits (~2s) for a signal/close on ch, failing instead of
// blocking forever on an <‑entered or a goroutine join.
func waitClosed(t *testing.T, ch <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for %s", what)
	}
}

// waitBool bounded-waits (~2s) for a Touch result, failing instead of blocking
// forever on a goroutine join.
func waitBool(t *testing.T, ch <-chan bool, what string) bool {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for %s", what)
		return false
	}
}

// waitGateRefs bounded-waits until the session's gate refcount reaches want,
// proving a Touch has arrived at the gate and been counted (a deterministic
// replacement for a scheduling sleep). Seam-dependent (tr.gates).
func waitGateRefs(t *testing.T, tr *SessionTracker, sid string, want int) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		tr.mu.Lock()
		g := tr.gates[sid]
		refs := 0
		if g != nil {
			refs = g.refs
		}
		tr.mu.Unlock()
		if refs == want {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("gate refs for %q did not reach %d within 2s", sid, want)
}

// seedWarmSession pre-warms the "warm" session's cache entry; a later Touch on
// it (write not due) is pure in-memory work.
func seedWarmSession(t *testing.T, tr *SessionTracker, iat, t0 time.Time) {
	t.Helper()
	if !tr.Touch(context.Background(), "warm", iat, t0) {
		t.Fatal("seed warm session: must allow")
	}
}

// warmProbe asserts a Touch on the pre-warmed "warm" session completes within
// ~2s while another session's DB op is blocked. It fails (probe timeout) when
// one global lock is held across DB I/O.
func warmProbe(t *testing.T, tr *SessionTracker, iat, t0 time.Time) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		tr.Touch(context.Background(), "warm", iat, t0.Add(30*time.Second))
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Error("warm session Touch blocked behind another session's blocked DB op (global lock held across DB I/O)")
	}
}

func TestSessionPolicy_RefreshThreshold(t *testing.T) {
	tests := []struct {
		name      string
		accessTTL time.Duration
		want      time.Duration
	}{
		{"zero ttl", 0, 0},
		{"floor 30s for tiny ttl", 1 * time.Minute, 30 * time.Second},
		{"10pct for medium ttl", 10 * time.Minute, 1 * time.Minute},
		{"capped at 5min for large ttl", 2 * time.Hour, 5 * time.Minute},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := SessionPolicy{AccessTTL: tt.accessTTL}
			if got := p.RefreshThreshold(); got != tt.want {
				t.Errorf("RefreshThreshold() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestSessionTracker_TouchSeedsAndAllows(t *testing.T) {
	db := newTestAuthDB(t)
	tr := NewSessionTracker(db, SessionPolicy{Idle: 10 * time.Minute})
	defer tr.Close()

	ctx := context.Background()
	// Anchored near the real clock: the absent-row guard in Touch denies
	// tokens older than the idle window, so synthetic epoch timestamps would
	// trip it on the first sighting.
	iat := time.Now().UTC().Add(-time.Minute)
	t0 := iat.Add(time.Minute)
	if !tr.Touch(ctx, "s1", iat, t0) {
		t.Fatal("first Touch must allow")
	}
	if got := tr.FirstSeen(ctx, "s1", iat, t0); !got.Equal(iat) {
		t.Errorf("FirstSeen = %v, want %v", got, iat)
	}
	t1 := t0.Add(5 * time.Minute)
	if !tr.Touch(ctx, "s1", iat, t1) {
		t.Fatal("Touch within idle must allow")
	}
	// Row persisted (cluster-visible).
	if sl, found, err := db.SessionGet(ctx, "s1"); err != nil || !found {
		t.Errorf("expected persisted session row, got found=%v err=%v", found, err)
	} else if !sl.FirstSeen.Equal(iat) {
		t.Errorf("persisted first_seen = %v, want %v", sl.FirstSeen, iat)
	}
}

func TestSessionTracker_TouchIdleExceededDenies(t *testing.T) {
	db := newTestAuthDB(t)
	tr := NewSessionTracker(db, SessionPolicy{Idle: 10 * time.Minute})
	defer tr.Close()

	ctx := context.Background()
	iat := time.Now().UTC().Add(-time.Minute)
	t0 := iat.Add(time.Minute)
	tr.Touch(ctx, "s1", iat, t0)
	t1 := t0.Add(11 * time.Minute)
	if tr.Touch(ctx, "s1", iat, t1) {
		t.Error("Touch after idle must deny")
	}
	// Denied cluster-wide: the row is deleted.
	if _, found, _ := db.SessionGet(ctx, "s1"); found {
		t.Error("idle-denied session row should be deleted cluster-wide")
	}
}

// TestSessionTracker_TouchIdleReReadHonoursRemoteActivity covers the
// multi-instance cache-hit idle path: a stale local lastSeen only reflects
// THIS instance's traffic, so before denying (and deleting the shared row)
// Touch must re-read the row — another instance's SessionTouch may have kept
// the session alive.
func TestSessionTracker_TouchIdleReReadHonoursRemoteActivity(t *testing.T) {
	const idle = 5 * time.Minute
	ctx := context.Background()

	t.Run("remote_activity_adopted", func(t *testing.T) {
		db := newTestAuthDB(t)
		store := newFakeSessionStore(db)
		tr := NewSessionTracker(db, SessionPolicy{Idle: idle})
		tr.store = store
		defer tr.Close()

		now := time.Now().UTC()
		t0 := now.Add(-2 * idle)
		iat := t0.Add(-time.Minute)
		const sid = "s-remote"
		// Pre-warm the cache with lastSeen/lastWritten 10m ago (idle-exceeded
		// for the 5m window, and past sessionWriteInterval).
		if !tr.Touch(ctx, sid, iat, t0) {
			t.Fatal("seed Touch at t0 must allow")
		}

		// Another instance touches the shared row 1 minute ago: the session is
		// still active cluster-wide even though this instance's cache is stale.
		remoteSeen := now.Add(-time.Minute)
		if updated, err := db.SessionTouch(ctx, sid, remoteSeen, remoteSeen.Add(2*idle)); err != nil || !updated {
			t.Fatalf("remote SessionTouch: updated=%v err=%v", updated, err)
		}

		getsBefore := store.callCount("get")
		deletesBefore := store.callCount("delete")
		touchesBefore := store.callCount("touch")

		if !tr.Touch(ctx, sid, iat, now) {
			t.Fatal("Touch must allow when another instance kept the session active")
		}
		if n := store.callCount("get"); n <= getsBefore {
			t.Errorf("idle re-read must call SessionGet (count = %d, was %d)", n, getsBefore)
		}
		if n := store.callCount("delete"); n != deletesBefore {
			t.Errorf("SessionDelete calls = %d, want %d (live remote session must not be deleted)", n, deletesBefore)
		}
		// Adopting the remote value falls through to the normal touch path:
		// the stale lastWritten triggers an immediate write-back of now.
		if n := store.callCount("touch"); n != touchesBefore+1 {
			t.Errorf("SessionTouch calls = %d, want %d (prompt write-back after adopting remote activity)", n, touchesBefore+1)
		}
		sl, found, err := db.SessionGet(ctx, sid)
		if err != nil || !found {
			t.Fatalf("session row must still exist (found=%v err=%v)", found, err)
		}
		if !sl.LastSeen.Equal(now) {
			t.Errorf("persisted last_seen = %v, want %v", sl.LastSeen, now)
		}
		tr.mu.Lock()
		e := tr.cache[sid]
		var gotLastSeen, gotLastWritten time.Time
		if e != nil {
			gotLastSeen = e.lastSeen
			gotLastWritten = e.lastWritten
		}
		tr.mu.Unlock()
		if e == nil {
			t.Fatal("cache entry must remain after adopting remote activity")
		}
		if !gotLastSeen.Equal(now) || !gotLastWritten.Equal(now) {
			t.Errorf("cache entry = {lastSeen: %v, lastWritten: %v}, want both %v", gotLastSeen, gotLastWritten, now)
		}
		assertGateReleased(t, tr, sid)
	})

	t.Run("both_stale_denies", func(t *testing.T) {
		db := newTestAuthDB(t)
		store := newFakeSessionStore(db)
		tr := NewSessionTracker(db, SessionPolicy{Idle: idle})
		tr.store = store
		defer tr.Close()

		now := time.Now().UTC()
		t0 := now.Add(-2 * idle)
		iat := t0.Add(-time.Minute)
		const sid = "s-stale"
		if !tr.Touch(ctx, sid, iat, t0) {
			t.Fatal("seed Touch at t0 must allow")
		}

		getsBefore := store.callCount("get")
		deletesBefore := store.callCount("delete")

		if tr.Touch(ctx, sid, iat, now) {
			t.Fatal("Touch must deny when both the cache and the shared row are idle")
		}
		if n := store.callCount("get"); n <= getsBefore {
			t.Errorf("idle re-read must call SessionGet (count = %d, was %d)", n, getsBefore)
		}
		if n := store.callCount("delete"); n != deletesBefore+1 {
			t.Errorf("SessionDelete calls = %d, want %d (genuinely idle session must be deleted)", n, deletesBefore+1)
		}
		if _, found, err := db.SessionGet(ctx, sid); err != nil || found {
			t.Errorf("idle-denied row must be deleted (found=%v err=%v)", found, err)
		}
		tr.mu.Lock()
		_, cached := tr.cache[sid]
		tr.mu.Unlock()
		if cached {
			t.Error("cache entry must be dropped on idle denial")
		}
		assertGateReleased(t, tr, sid)
	})

	t.Run("row_gone_denies", func(t *testing.T) {
		db := newTestAuthDB(t)
		store := newFakeSessionStore(db)
		tr := NewSessionTracker(db, SessionPolicy{Idle: idle})
		tr.store = store
		defer tr.Close()

		now := time.Now().UTC()
		t0 := now.Add(-2 * idle)
		iat := t0.Add(-time.Minute)
		const sid = "s-gone"
		if !tr.Touch(ctx, sid, iat, t0) {
			t.Fatal("seed Touch at t0 must allow")
		}

		// Another instance's denial (or a logout) already removed the row.
		if err := db.SessionDelete(ctx, sid); err != nil {
			t.Fatalf("delete row: %v", err)
		}
		insertsBefore := store.callCount("insert")

		if tr.Touch(ctx, sid, iat, now) {
			t.Fatal("Touch must deny when the shared row is gone")
		}
		tr.mu.Lock()
		_, cached := tr.cache[sid]
		tr.mu.Unlock()
		if cached {
			t.Error("cache entry must be dropped when the shared row is gone")
		}
		// Replaying the same old token at the same now must hit the
		// missing-row + stale-iat guard and must NOT resurrect the row.
		if tr.Touch(ctx, sid, iat, now) {
			t.Fatal("repeated Touch on a missing row with a stale iat must deny")
		}
		if n := store.callCount("insert"); n != insertsBefore {
			t.Errorf("SessionInsert calls = %d, want %d (must not resurrect a missing row)", n, insertsBefore)
		}
		if _, found, err := db.SessionGet(ctx, sid); err != nil || found {
			t.Errorf("missing row must stay absent (found=%v err=%v)", found, err)
		}
		assertGateReleased(t, tr, sid)
	})

	t.Run("db_error_fails_open", func(t *testing.T) {
		db := newTestAuthDB(t)
		store := newFakeSessionStore(db)
		tr := NewSessionTracker(db, SessionPolicy{Idle: idle})
		tr.store = store
		defer tr.Close()

		now := time.Now().UTC()
		t0 := now.Add(-2 * idle)
		iat := t0.Add(-time.Minute)
		const sid = "s-dberr"
		if !tr.Touch(ctx, sid, iat, t0) {
			t.Fatal("seed Touch at t0 must allow")
		}

		store.getFn = func(context.Context, string) (database.SessionLifetime, bool, error) {
			return database.SessionLifetime{}, false, errors.New("db down")
		}
		deletesBefore := store.callCount("delete")

		if !tr.Touch(ctx, sid, iat, now) {
			t.Fatal("idle re-read DB error must fail open (allow)")
		}
		if n := store.callCount("delete"); n != deletesBefore {
			t.Errorf("SessionDelete calls = %d, want %d (fail-open must not delete the row)", n, deletesBefore)
		}
		if _, found, err := db.SessionGet(ctx, sid); err != nil || !found {
			t.Errorf("row must survive a fail-open idle re-read (found=%v err=%v)", found, err)
		}
		assertGateReleased(t, tr, sid)
	})

	t.Run("fresh_load_stale_no_second_read", func(t *testing.T) {
		db := newTestAuthDB(t)
		store := newFakeSessionStore(db)
		tr := NewSessionTracker(db, SessionPolicy{Idle: idle})
		tr.store = store
		defer tr.Close()

		now := time.Now().UTC()
		t0 := now.Add(-2 * idle)
		iat := t0.Add(-time.Minute)
		const sid = "s-fresh-stale"

		// No cache entry: the first Touch misses and loads the row fresh.
		// The loaded row is already idle (last_seen 10m ago), so the loaded
		// verdict is authoritative — a second read (which here would fail)
		// must NOT happen and must NOT fail the denial open.
		if err := db.SessionInsert(ctx, sid, t0.Add(-time.Minute), now.Add(-10*time.Minute), now.Add(2*idle)); err != nil {
			t.Fatalf("seed row: %v", err)
		}
		gets := 0
		store.getFn = func(ctx context.Context, sid string) (database.SessionLifetime, bool, error) {
			gets++
			if gets == 1 {
				return db.SessionGet(ctx, sid)
			}
			return database.SessionLifetime{}, false, errors.New("second read must not happen")
		}
		deletesBefore := store.callCount("delete")

		if tr.Touch(ctx, sid, iat, now) {
			t.Fatal("a freshly loaded idle row must be denied without a second read")
		}
		if gets != 1 {
			t.Errorf("SessionGet calls = %d, want exactly 1 (the cache-miss load)", gets)
		}
		if n := store.callCount("delete"); n != deletesBefore+1 {
			t.Errorf("SessionDelete calls = %d, want %d (stale row dropped cluster-wide)", n, deletesBefore+1)
		}
		assertGateReleased(t, tr, sid)
	})
}

// TestSessionTracker_ZeroPolicyWritesNothing pins the maintenance/enforcement
// split: with idle AND absolute disabled, Touch allows without seeding a
// sessions row — a policy-less deployment must not pay per-session insert/
// write traffic — while the background purge keeps maintaining retention.
func TestSessionTracker_ZeroPolicyWritesNothing(t *testing.T) {
	db := newTestAuthDB(t)
	tr := NewSessionTracker(db, SessionPolicy{})
	defer tr.Close()

	if !tr.Touch(context.Background(), "s1", time.Now().UTC(), time.Now().UTC()) {
		t.Fatal("zero policy must allow")
	}
	var n int
	if err := db.QueryRow("SELECT COUNT(*) FROM sessions").Scan(&n); err != nil {
		t.Fatalf("count sessions: %v", err)
	}
	if n != 0 {
		t.Errorf("zero policy must not seed sessions rows, got %d", n)
	}
}

// TestSessionTracker_CloseCancelsMaintenance verifies the purge context is
// cancelled by Close: an in-flight purge aborts instead of making Close (and
// the process drain behind it) wait on a slow database.
func TestSessionTracker_CloseCancelsMaintenance(t *testing.T) {
	db := newTestAuthDB(t)
	tr := NewSessionTracker(db, SessionPolicy{Idle: time.Minute})
	tr.Close()
	if tr.ctx.Err() == nil {
		t.Error("Close must cancel the maintenance context")
	}
	tr.Close() // must stay idempotent
}

func TestSessionTracker_TouchIdleZeroAlwaysAllows(t *testing.T) {
	db := newTestAuthDB(t)
	tr := NewSessionTracker(db, SessionPolicy{Idle: 0})
	defer tr.Close()
	ctx := context.Background()
	iat := time.Unix(1000, 0)
	tr.Touch(ctx, "s1", iat, time.Unix(2000, 0))
	if !tr.Touch(ctx, "s1", iat, time.Unix(2000, 0).Add(72*time.Hour)) {
		t.Error("with Idle=0 Touch must always allow")
	}
}

func TestSessionTracker_FirstSeenSeedsOnMiss(t *testing.T) {
	db := newTestAuthDB(t)
	tr := NewSessionTracker(db, SessionPolicy{Idle: time.Minute, Absolute: time.Hour})
	defer tr.Close()
	ctx := context.Background()
	iat := time.Unix(5000, 0)
	now := time.Unix(6000, 0)
	if got := tr.FirstSeen(ctx, "never", iat, now); !got.Equal(iat) {
		t.Errorf("FirstSeen on miss = %v, want %v", got, iat)
	}
	if got := tr.FirstSeen(ctx, "zero", time.Time{}, now); !got.Equal(now) {
		t.Errorf("FirstSeen with zero iat = %v, want %v", got, now)
	}
}

func TestSessionTracker_RememberPreservesFirstSeen(t *testing.T) {
	db := newTestAuthDB(t)
	tr := NewSessionTracker(db, SessionPolicy{Idle: time.Minute, Absolute: time.Hour})
	defer tr.Close()
	ctx := context.Background()
	first := time.Unix(1000, 0)
	last := time.Unix(2000, 0)
	// Touch seeds the session row — in production remember always runs after a
	// successful Touch (see applySessionPolicy), and remember is UPDATE-only so
	// it no longer creates the row itself.
	if !tr.Touch(ctx, "s1", first, first) {
		t.Fatal("seed Touch must allow")
	}
	tr.remember(ctx, "s1", first, last)
	if got := tr.FirstSeen(ctx, "s1", time.Unix(9999, 0), last); !got.Equal(first) {
		t.Errorf("FirstSeen after remember = %v, want %v", got, first)
	}
	// Persisted so a fresh tracker sharing the DB sees the same firstSeen.
	tr2 := NewSessionTracker(db, SessionPolicy{Idle: time.Minute, Absolute: time.Hour})
	defer tr2.Close()
	if got := tr2.FirstSeen(ctx, "s1", time.Unix(9999, 0), last); !got.Equal(first) {
		t.Errorf("FirstSeen on second tracker = %v, want persisted %v", got, first)
	}
}

func TestSessionTracker_NilDBIsNoOp(t *testing.T) {
	tr := NewSessionTracker(nil, SessionPolicy{Idle: time.Minute})
	ctx := context.Background()
	if !tr.Touch(ctx, "s", time.Now(), time.Now()) {
		t.Error("nil-db tracker Touch must allow")
	}
	tr.FirstSeen(ctx, "s", time.Now(), time.Now()) // must not panic
	tr.remember(ctx, "s", time.Now(), time.Now())  // must not panic
	tr.Close()                                     // must not panic / block
}

func TestSessionTracker_CloseIdempotent(t *testing.T) {
	db := newTestAuthDB(t)
	tr := NewSessionTracker(db, SessionPolicy{Idle: time.Minute})
	tr.Close()
	tr.Close() // must not panic or block
}

func TestSessionTracker_DistinctSessionsIndependent(t *testing.T) {
	db := newTestAuthDB(t)
	tr := NewSessionTracker(db, SessionPolicy{Idle: time.Minute})
	defer tr.Close()
	ctx := context.Background()
	iat := time.Now().UTC().Add(-30 * time.Second)
	now := iat.Add(30 * time.Second)
	tr.Touch(ctx, "a", iat, now)
	if tr.Touch(ctx, "a", iat, now.Add(2*time.Minute)) {
		t.Error("expected idle denial for a")
	}
	if !tr.Touch(ctx, "b", iat, now) {
		t.Error("distinct session b must be allowed")
	}
}

// TestSessionTracker_SharesStateAcrossInstances is the core multi-instance
// guarantee: a fresh tracker (cold cache) reading the shared sessions table
// honours the idle window established by another instance, and a denial on one
// instance is visible to the other.
func TestSessionTracker_SharesStateAcrossInstances(t *testing.T) {
	db := newTestAuthDB(t)
	ctx := context.Background()
	idle := 10 * time.Minute

	// Simulate another instance having recorded activity 15 minutes ago — i.e.
	// already past the idle window. A fresh instance must deny.
	past := time.Now().Add(-15 * time.Minute)
	if err := db.SessionInsert(ctx, "shared", past.Add(-time.Hour), past, past.Add(time.Hour)); err != nil {
		t.Fatalf("seed session: %v", err)
	}

	tr := NewSessionTracker(db, SessionPolicy{Idle: idle})
	defer tr.Close()
	if tr.Touch(ctx, "shared", past, time.Now()) {
		t.Error("fresh instance must deny a session idle on another instance")
	}

	// A fresh, recent row must be allowed.
	fresh := time.Now()
	if err := db.SessionInsert(ctx, "fresh", fresh.Add(-time.Hour), fresh, fresh.Add(time.Hour)); err != nil {
		t.Fatalf("seed fresh session: %v", err)
	}
	if !tr.Touch(ctx, "fresh", fresh.Add(-time.Hour), fresh) {
		t.Error("fresh instance must allow a recently-active session")
	}
}

// TestSessionTracker_TouchDeniesWhenRowDeletedByOtherInstance covers the
// hot-path propagation: when another instance denies a
// session (deleting its row), this instance's periodic write-through must
// observe 0 rows affected and deny, instead of silently keeping the cached
// session alive.
func TestSessionTracker_TouchDeniesWhenRowDeletedByOtherInstance(t *testing.T) {
	db := newTestAuthDB(t)
	tr := NewSessionTracker(db, SessionPolicy{Idle: time.Hour})
	defer tr.Close()
	ctx := context.Background()
	iat := time.Unix(1000, 0)
	t0 := time.Unix(2000, 0)
	if !tr.Touch(ctx, "s1", iat, t0) {
		t.Fatal("first Touch must allow")
	}

	// Simulate another instance's idle denial: the shared row disappears.
	if err := db.SessionDelete(ctx, "s1"); err != nil {
		t.Fatalf("delete row: %v", err)
	}

	// Advance past sessionWriteInterval so the next Touch writes through and
	// observes the deletion (0 rows affected).
	t1 := t0.Add(2 * sessionWriteInterval)
	if tr.Touch(ctx, "s1", iat, t1) {
		t.Error("Touch must deny when the session row was deleted by another instance")
	}
}

// TestSessionTracker_RememberDoesNotResurrectDeletedRow covers the refresh-path
// no-resurrection guarantee: after another instance deletes the
// session row, remember (triggered by a transparent token refresh) must not
// re-create it.
func TestSessionTracker_RememberDoesNotResurrectDeletedRow(t *testing.T) {
	db := newTestAuthDB(t)
	tr := NewSessionTracker(db, SessionPolicy{Idle: time.Minute, Absolute: time.Hour})
	defer tr.Close()
	ctx := context.Background()
	first := time.Unix(1000, 0)
	if !tr.Touch(ctx, "s1", first, first) {
		t.Fatal("seed Touch must allow")
	}

	// Another instance denies the session (deletes the shared row).
	if err := db.SessionDelete(ctx, "s1"); err != nil {
		t.Fatalf("delete row: %v", err)
	}

	// A transparent refresh triggers remember; it must NOT re-create the row.
	tr.remember(ctx, "s1", first, time.Unix(2000, 0))
	if _, found, _ := db.SessionGet(ctx, "s1"); found {
		t.Error("remember must not resurrect a session row deleted by another instance")
	}
}

// TestSessionTracker_FirstSeenSurvivesRestart proves the absolute-cap anchor is
// durable: a new tracker reading the shared DB recovers the original first_seen
// rather than re-seeding it.
func TestSessionTracker_FirstSeenSurvivesRestart(t *testing.T) {
	db := newTestAuthDB(t)
	ctx := context.Background()
	login := time.Unix(100000, 0)

	trA := NewSessionTracker(db, SessionPolicy{Idle: time.Minute, Absolute: time.Hour})
	trA.Touch(ctx, "s", login, login)
	trA.Close()

	trB := NewSessionTracker(db, SessionPolicy{Idle: time.Minute, Absolute: time.Hour})
	defer trB.Close()
	if got := trB.FirstSeen(ctx, "s", time.Unix(999999, 0), time.Now()); !got.Equal(login) {
		t.Errorf("first_seen after restart = %v, want persisted %v", got, login)
	}
}

// TestSessionPurgeExpired verifies the DB purge that bounds the sessions table.
func TestSessionPurgeExpired(t *testing.T) {
	db := newTestAuthDB(t)
	ctx := context.Background()
	// UTC, matching the production callers and the stored (normalized) wall
	// time: a local-zone cutoff compares against UTC walls lexicographically
	// and purges live rows.
	now := time.Now().UTC()
	// One expired row, one live row.
	if err := db.SessionInsert(ctx, "old", now.Add(-2*time.Hour), now.Add(-2*time.Hour), now.Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := db.SessionInsert(ctx, "live", now.Add(-time.Minute), now.Add(-time.Minute), now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	n, err := db.SessionPurgeExpired(ctx, now)
	if err != nil {
		t.Fatalf("purge: %v", err)
	}
	if n != 1 {
		t.Errorf("expected 1 purged row, got %d", n)
	}
	if _, found, _ := db.SessionGet(ctx, "old"); found {
		t.Error("expired row should have been purged")
	}
	if _, found, _ := db.SessionGet(ctx, "live"); !found {
		t.Error("live row should remain")
	}
}

// TestSessionTracker_TouchRefusesReseedBeyondIdle pins the anti-resurrection
// guard: when the sessions row is gone (cluster-wide idle denial, logout or
// purge) and the token predates the idle window, Touch must deny instead of
// re-seeding a fresh row. Re-seeding restarted the idle window — and, because
// the seed anchor falls back to a refreshed token's iat, the absolute budget
// too. This is the in-memory second lock behind the jti revocation done by
// the denial path: it holds even if the revocation write failed.
func TestSessionTracker_TouchRefusesReseedBeyondIdle(t *testing.T) {
	db := newTestAuthDB(t)
	tr := NewSessionTracker(db, SessionPolicy{Idle: time.Minute})
	defer tr.Close()
	ctx := context.Background()

	now := time.Now().UTC()
	iat := now.Add(-10 * time.Minute) // far beyond the 1-minute idle window
	if tr.Touch(ctx, "ghost", iat, now) {
		t.Fatal("Touch must deny when the row is absent and the token predates the idle window")
	}
	// The denied Touch must not re-seed the cluster-wide row.
	if _, found, err := db.SessionGet(ctx, "ghost"); err != nil || found {
		t.Errorf("denied Touch must not re-seed a sessions row (found=%v err=%v)", found, err)
	}
	// Repeated denials stay denied (no cache poisoning either).
	if tr.Touch(ctx, "ghost", iat, now.Add(time.Second)) {
		t.Fatal("second Touch on the absent row must still deny")
	}

	// A genuine first sighting (recent token, no row yet) still seeds and
	// passes — the guard only targets stale tokens.
	if !tr.Touch(ctx, "fresh", now.Add(-time.Second), now) {
		t.Fatal("first sighting with a recent token must be allowed")
	}
	if _, found, _ := db.SessionGet(ctx, "fresh"); !found {
		t.Error("first sighting must seed the sessions row")
	}

	// With the idle check disabled the guard is inert: absent rows always
	// re-seed, preserving the pre-existing behaviour for Idle=0 policies.
	trNoIdle := NewSessionTracker(db, SessionPolicy{})
	defer trNoIdle.Close()
	if !trNoIdle.Touch(ctx, "noidle", iat, now) {
		t.Fatal("Idle=0 policy must keep failing open on an absent row")
	}
}

// TestSessionTracker_LockScope_SlowDBDoesNotSerializeOtherSessions is the
// core F2 regression: while one session's DB op is blocked (a slow database),
// a Touch on a DIFFERENT, cache-warm session (pure in-memory work) must still
// complete. With one global mutex held across the blocked DB op it cannot —
// the probe times out (RED). Each subtest blocks a different DB op via the
// store seam. Compile-RED today (no sessionStore field); behaviour-RED post-fix
// if the global lock is held across I/O.
func TestSessionTracker_LockScope_SlowDBDoesNotSerializeOtherSessions(t *testing.T) {
	iat := time.Now().UTC().Add(-time.Minute)
	t0 := iat.Add(time.Minute)
	policy := SessionPolicy{Idle: 10 * time.Minute}

	t.Run("SessionGet (cold miss)", func(t *testing.T) {
		db := newTestAuthDB(t)
		store := newFakeSessionStore(db)
		tr := NewSessionTracker(db, policy)
		tr.store = store
		defer tr.Close()
		seedWarmSession(t, tr, iat, t0)

		entered := make(chan struct{}, 1)
		release := make(chan struct{})
		releaseOnce := releaseHook(t, release)
		store.getFn = func(ctx context.Context, sid string) (database.SessionLifetime, bool, error) {
			signalEntered(entered)
			<-release
			return store.real.SessionGet(ctx, sid)
		}

		coldDone := make(chan struct{})
		go func() {
			defer close(coldDone)
			tr.Touch(context.Background(), "cold", iat, t0) // cache miss → SessionGet blocks
		}()
		waitClosed(t, entered, "cold SessionGet entry")
		warmProbe(t, tr, iat, t0)
		releaseOnce()
		waitClosed(t, coldDone, "cold Touch completion")
	})

	t.Run("SessionInsert (first sighting)", func(t *testing.T) {
		db := newTestAuthDB(t)
		store := newFakeSessionStore(db)
		tr := NewSessionTracker(db, policy)
		tr.store = store
		defer tr.Close()
		seedWarmSession(t, tr, iat, t0)

		entered := make(chan struct{}, 1)
		release := make(chan struct{})
		releaseOnce := releaseHook(t, release)
		store.insertFn = func(ctx context.Context, sid string, first, last, exp time.Time) error {
			signalEntered(entered)
			<-release
			return store.real.SessionInsert(ctx, sid, first, last, exp)
		}

		coldDone := make(chan struct{})
		go func() {
			defer close(coldDone)
			tr.Touch(context.Background(), "cold", iat, t0) // SessionGet (real, not-found) → SessionInsert blocks
		}()
		waitClosed(t, entered, "cold SessionInsert entry")
		warmProbe(t, tr, iat, t0)
		releaseOnce()
		waitClosed(t, coldDone, "cold Touch completion")
	})

	t.Run("SessionTouch (write-through)", func(t *testing.T) {
		db := newTestAuthDB(t)
		store := newFakeSessionStore(db)
		tr := NewSessionTracker(db, policy)
		tr.store = store
		defer tr.Close()
		seedWarmSession(t, tr, iat, t0)
		// Pre-seed the target so its Touch hits the write-through path.
		if !tr.Touch(context.Background(), "cold", iat, t0) {
			t.Fatal("seed cold session: must allow")
		}

		entered := make(chan struct{}, 1)
		release := make(chan struct{})
		releaseOnce := releaseHook(t, release)
		store.touchFn = func(ctx context.Context, sid string, last, exp time.Time) (bool, error) {
			signalEntered(entered)
			<-release
			return store.real.SessionTouch(ctx, sid, last, exp)
		}

		coldDone := make(chan struct{})
		go func() {
			defer close(coldDone)
			tr.Touch(context.Background(), "cold", iat, t0.Add(2*time.Minute)) // write due → SessionTouch blocks
		}()
		waitClosed(t, entered, "cold SessionTouch entry")
		warmProbe(t, tr, iat, t0)
		releaseOnce()
		waitClosed(t, coldDone, "cold Touch completion")
	})

	t.Run("SessionDelete (idle denial)", func(t *testing.T) {
		db := newTestAuthDB(t)
		store := newFakeSessionStore(db)
		tr := NewSessionTracker(db, policy)
		tr.store = store
		defer tr.Close()
		seedWarmSession(t, tr, iat, t0)
		// Pre-seed the target; the denial Touch finds lastSeen 11min ago.
		if !tr.Touch(context.Background(), "cold", iat, t0) {
			t.Fatal("seed cold session: must allow")
		}

		entered := make(chan struct{}, 1)
		release := make(chan struct{})
		releaseOnce := releaseHook(t, release)
		store.deleteFn = func(ctx context.Context, sid string) error {
			signalEntered(entered)
			<-release
			return store.real.SessionDelete(ctx, sid)
		}

		coldDone := make(chan struct{})
		go func() {
			defer close(coldDone)
			tr.Touch(context.Background(), "cold", iat, t0.Add(11*time.Minute)) // idle denial → SessionDelete blocks
		}()
		waitClosed(t, entered, "cold SessionDelete entry")
		warmProbe(t, tr, iat, t0)
		releaseOnce()
		waitClosed(t, coldDone, "cold Touch completion")
	})
}

// TestSessionTracker_SameSessionSerializesAndCoalesces pins the same-session
// half of the gate contract: a second Touch on the SAME session must wait for
// the first's in-flight DB write (never run concurrent DB work for one
// session), and once the first write lands the second sees the fresh
// lastWritten and coalesces — exactly one SessionTouch, the persisted
// last_seen is the first write's timestamp, and the cache lastSeen advances to
// the second activity. Compile-RED today (no sessionStore field); the
// assertions also hold under the old global lock, so the test's post-fix value
// is per-session gate coverage.
func TestSessionTracker_SameSessionSerializesAndCoalesces(t *testing.T) {
	db := newTestAuthDB(t)
	store := newFakeSessionStore(db)
	tr := NewSessionTracker(db, SessionPolicy{Idle: time.Hour})
	tr.store = store
	defer tr.Close()
	ctx := context.Background()
	iat := time.Now().UTC().Add(-time.Minute)
	t0 := iat.Add(time.Minute)

	// Seed the session (cache + row); the write-through is not yet due.
	if !tr.Touch(ctx, "s", iat, t0) {
		t.Fatal("seed: must allow")
	}

	entered := make(chan struct{}, 1)
	release := make(chan struct{})
	store.touchFn = func(ctx context.Context, sid string, last, exp time.Time) (bool, error) {
		signalEntered(entered)
		<-release
		return store.real.SessionTouch(ctx, sid, last, exp)
	}

	// g1's write-through blocks in SessionTouch.
	g1Done := make(chan struct{})
	go func() {
		defer close(g1Done)
		tr.Touch(ctx, "s", iat, t0.Add(2*time.Minute)) // write due
	}()
	<-entered

	// g2 (same session) starts while g1 is blocked: it must arrive at the
	// gate (refs==2, deterministic) and must not have issued a second write.
	g2Done := make(chan struct{})
	go func() {
		defer close(g2Done)
		tr.Touch(ctx, "s", iat, t0.Add(2*time.Minute+30*time.Second))
	}()
	waitGateRefs(t, tr, "s", 2)
	if n := store.callCount("touch"); n != 1 {
		t.Errorf("SessionTouch calls while g1 blocked = %d, want 1 (g2 must not run concurrent DB work)", n)
	}
	select {
	case <-g2Done:
		t.Error("g2 completed while g1's DB write was still blocked")
	default:
	}

	close(release)
	<-g1Done
	<-g2Done

	// Coalescing: exactly one write total; persisted last_seen is g1's
	// timestamp; the cache lastSeen advanced to g2's activity.
	if n := store.callCount("touch"); n != 1 {
		t.Errorf("total SessionTouch calls = %d, want 1 (g2 coalesces onto g1's fresh lastWritten)", n)
	}
	sl, found, err := db.SessionGet(ctx, "s")
	if err != nil || !found {
		t.Fatalf("persisted row: found=%v err=%v", found, err)
	}
	if want := t0.Add(2 * time.Minute); !sl.LastSeen.Equal(want) {
		t.Errorf("persisted last_seen = %v, want %v (the first write's timestamp)", sl.LastSeen, want)
	}
	tr.mu.Lock()
	e := tr.cache["s"]
	tr.mu.Unlock()
	if e == nil {
		t.Fatal("cache entry missing after coalesced Touch")
	}
	if want := t0.Add(2*time.Minute + 30*time.Second); !e.lastSeen.Equal(want) {
		t.Errorf("cache lastSeen = %v, want %v (the second activity)", e.lastSeen, want)
	}
}

// TestSessionTracker_WriteOrderingNeverPersistsOlderTimestamp pins the
// write-ordering guarantee: two same-session Touches at least
// sessionWriteInterval apart both write (each is genuinely due), serialized so
// the NEWER timestamp is what persists — never the older write finishing last.
// Forward-pin: the old global lock already orders these correctly (green
// today); the gate must preserve it. Behaviour-only (held-tx + real DB).
func TestSessionTracker_WriteOrderingNeverPersistsOlderTimestamp(t *testing.T) {
	db := newTestAuthDB(t)
	tr := NewSessionTracker(db, SessionPolicy{Idle: time.Hour})
	defer tr.Close()
	ctx := context.Background()
	iat := time.Now().UTC().Add(-time.Minute)
	t0 := iat.Add(time.Minute)

	if !tr.Touch(ctx, "s", iat, t0) {
		t.Fatal("seed: must allow")
	}

	release := holdSessionDB(t, db)

	t1 := t0.Add(2 * time.Minute)
	t2 := t1.Add(2 * time.Minute)
	g1Done := make(chan struct{})
	go func() {
		defer close(g1Done)
		tr.Touch(ctx, "s", iat, t1) // write due → SessionTouch blocks on held conn
	}()
	// g2 starts while g1's write is blocked; it must serialize after g1.
	g2Done := make(chan struct{})
	go func() {
		defer close(g2Done)
		tr.Touch(ctx, "s", iat, t2) // also write due once g1 lands
	}()
	waitGateRefs(t, tr, "s", 2) // g2 arrived at the gate (deterministic; not a timing assertion)

	release()
	<-g1Done
	<-g2Done

	sl, found, err := db.SessionGet(ctx, "s")
	if err != nil || !found {
		t.Fatalf("persisted row: found=%v err=%v", found, err)
	}
	if !sl.LastSeen.Equal(t2) {
		t.Errorf("persisted last_seen = %v, want %v (the newer timestamp; the older write must not finish last)", sl.LastSeen, t2)
	}
}

// TestSessionTracker_DenialInterleavings pins the denial-path serialization:
// while one Touch is blocked inside a denial DB op, a second Touch on the same
// session must wait at the gate (no DB work), then observe the post-denial
// state (missing row + stale token) and deny without resurrecting the row.
// Both Touch RESULTS are asserted false: an implementation that returned true
// while leaving the row absent would otherwise pass.
func TestSessionTracker_DenialInterleavings(t *testing.T) {
	// (i) Idle denial blocked in fakeSessionStore.deleteFn (NOT heldSessionDB:
	// a held SQLite transaction would also block an ungated Touch at
	// SessionGet, so "g2 not complete" would not prove gate waiting — the
	// fake's get-count does). Gate-coverage guard: green under the old global
	// lock, kept to pin the gate.
	t.Run("idle denial (SessionDelete) serializes second Touch", func(t *testing.T) {
		db := newTestAuthDB(t)
		store := newFakeSessionStore(db)
		tr := NewSessionTracker(db, SessionPolicy{Idle: 10 * time.Minute})
		tr.store = store
		defer tr.Close()
		ctx := context.Background()
		iat := time.Now().UTC().Add(-time.Minute)
		t0 := iat.Add(time.Minute)
		if !tr.Touch(ctx, "s", iat, t0) {
			t.Fatal("seed: must allow")
		}

		entered := make(chan struct{}, 1)
		release := make(chan struct{})
		releaseOnce := releaseHook(t, release)
		store.deleteFn = func(ctx context.Context, sid string) error {
			signalEntered(entered)
			<-release
			return store.real.SessionDelete(ctx, sid)
		}

		g1Done := make(chan bool)
		go func() {
			g1Done <- tr.Touch(ctx, "s", iat, t0.Add(11*time.Minute)) // idle denial → SessionDelete blocks
		}()
		waitClosed(t, entered, "g1 SessionDelete entry")
		// g1's idle re-read (SessionGet) has already finished once it enters
		// SessionDelete: sample the baseline here so the check below isolates
		// g2's DB work while it waits on the gate.
		seedGets := store.callCount("get")

		// g2 starts while g1 is blocked: it must arrive at the gate (refs==2)
		// and perform NO DB work (SessionGet count unchanged) while waiting.
		g2Done := make(chan bool)
		go func() {
			g2Done <- tr.Touch(ctx, "s", iat, t0.Add(11*time.Minute+time.Second))
		}()
		waitGateRefs(t, tr, "s", 2)
		if n := store.callCount("get"); n != seedGets {
			t.Errorf("SessionGet calls while g1 blocked = %d, want %d (g2 must gate-wait, not hit the DB)", n, seedGets)
		}
		select {
		case <-g2Done:
			t.Error("g2 completed while g1's denial DB op was still blocked")
		default:
		}

		releaseOnce()
		g1 := waitBool(t, g1Done, "g1 denial Touch completion")
		g2 := waitBool(t, g2Done, "g2 post-denial Touch completion")

		// BOTH must deny (missing row + stale token) and must not have
		// resurrected the row.
		if g1 {
			t.Error("g1 idle denial returned true, want false")
		}
		if g2 {
			t.Error("g2 (missing row + stale token) returned true, want false")
		}
		if _, found, _ := db.SessionGet(ctx, "s"); found {
			t.Error("second Touch must not resurrect the denied session row")
		}
		assertGateReleased(t, tr, "s")
	})

	// (ii) Write-through denial (SessionTouch → updated=false) blocked in the
	// store. Compile-RED today (no sessionStore field).
	t.Run("touch denial (updated=false) serializes second Touch", func(t *testing.T) {
		db := newTestAuthDB(t)
		store := newFakeSessionStore(db)
		tr := NewSessionTracker(db, SessionPolicy{Idle: time.Hour})
		tr.store = store
		defer tr.Close()
		ctx := context.Background()
		// Row seeded by another instance: recent last_seen (idle passes), old
		// token iat (re-seed guard trips once the cache entry is dropped).
		iat := time.Now().UTC().Add(-2 * time.Hour)
		t0 := time.Now().UTC().Add(-30 * time.Second)
		if err := db.SessionInsert(ctx, "s", iat, t0, t0.Add(time.Hour)); err != nil {
			t.Fatalf("seed row: %v", err)
		}
		// Cache the row (SessionGet finds it; write not yet due).
		if !tr.Touch(ctx, "s", iat, t0) {
			t.Fatal("cache the row: must allow")
		}
		// Another instance denies the session: the row disappears.
		if err := db.SessionDelete(ctx, "s"); err != nil {
			t.Fatalf("delete row: %v", err)
		}

		entered := make(chan struct{}, 1)
		release := make(chan struct{})
		releaseOnce := releaseHook(t, release)
		store.touchFn = func(ctx context.Context, sid string, last, exp time.Time) (bool, error) {
			signalEntered(entered)
			<-release
			return store.real.SessionTouch(ctx, sid, last, exp) // → updated=false
		}

		g1Done := make(chan bool)
		go func() {
			g1Done <- tr.Touch(ctx, "s", iat, t0.Add(2*time.Minute)) // write due → SessionTouch blocks
		}()
		waitClosed(t, entered, "g1 SessionTouch entry")

		g2Done := make(chan bool)
		go func() {
			g2Done <- tr.Touch(ctx, "s", iat, t0.Add(2*time.Minute+time.Second))
		}()
		waitGateRefs(t, tr, "s", 2)
		if n := store.callCount("touch"); n != 1 {
			t.Errorf("SessionTouch calls while g1 blocked = %d, want 1 (g2 must not run concurrent DB work)", n)
		}
		select {
		case <-g2Done:
			t.Error("g2 completed while g1's denial DB op was still blocked")
		default:
		}

		releaseOnce()
		g1 := waitBool(t, g1Done, "g1 denial Touch completion")
		g2 := waitBool(t, g2Done, "g2 post-denial Touch completion")

		// g1 denied on updated=false; g2 denied on missing row + stale token;
		// neither resurrects the row.
		if g1 {
			t.Error("g1 (updated=false) returned true, want false")
		}
		if g2 {
			t.Error("g2 (missing row + stale token) returned true, want false")
		}
		if _, found, _ := db.SessionGet(ctx, "s"); found {
			t.Error("denied session row must not be resurrected")
		}
		assertGateReleased(t, tr, "s")
	})
}

// TestSessionTracker_GateLifecycle pins the gate eviction rule: a gate held by
// an in-flight operation (refs>0) survives the eviction pass even with no
// cache entry; an unused gate (refs back to 0) with no cache entry is
// collected; a refs==0 gate whose cache entry is still warm is kept.
// Compile-RED today (no gate helpers).
func TestSessionTracker_GateLifecycle(t *testing.T) {
	db := newTestAuthDB(t)
	tr := NewSessionTracker(db, SessionPolicy{Idle: time.Minute})
	defer tr.Close()

	// Held gate (refs>0, models a Touch blocked in a DB op), no cache entry.
	held := tr.gateFor("held")
	held.mu.Lock()

	// Stale gate: acquired and released → refs==0, no cache entry.
	stale := tr.gateFor("stale")
	stale.mu.Lock()
	tr.releaseGate("stale", stale)

	// Warm gate: refs==0 but its cache entry is still present.
	warm := tr.gateFor("warm")
	warm.mu.Lock()
	tr.releaseGate("warm", warm)
	now := time.Now().UTC()
	tr.mu.Lock()
	tr.cache["warm"] = &cacheEntry{firstSeen: now, lastSeen: now, lastWritten: now}
	tr.mu.Unlock()

	tr.evictIdleGates()

	tr.mu.Lock()
	_, heldOK := tr.gates["held"]
	_, staleOK := tr.gates["stale"]
	_, warmOK := tr.gates["warm"]
	tr.mu.Unlock()
	if !heldOK {
		t.Error("held gate (refs>0) must survive eviction")
	}
	if staleOK {
		t.Error("unused cache-less gate (refs==0) must be collected")
	}
	if !warmOK {
		t.Error("refs==0 gate with a warm cache entry must be kept")
	}

	tr.releaseGate("held", held)
}

// TestSessionTracker_ErrorPathsFailOpen pins the per-op fail-open behaviour
// inside the gate: a DB error on SessionGet, SessionInsert or SessionTouch
// allows the request (the JWT expiry and revocation list already bound the
// session), and the gate is released afterwards (refs back to 0, not leaked).
// Compile-RED today (no sessionStore field / gate refs).
func TestSessionTracker_ErrorPathsFailOpen(t *testing.T) {
	iat := time.Now().UTC().Add(-time.Minute)
	t0 := iat.Add(time.Minute)

	t.Run("SessionGet error allows", func(t *testing.T) {
		db := newTestAuthDB(t)
		store := newFakeSessionStore(db)
		tr := NewSessionTracker(db, SessionPolicy{Idle: time.Hour})
		tr.store = store
		defer tr.Close()
		store.getFn = func(ctx context.Context, sid string) (database.SessionLifetime, bool, error) {
			return database.SessionLifetime{}, false, errors.New("db down")
		}
		if !tr.Touch(context.Background(), "s", iat, t0) {
			t.Error("SessionGet error must fail open (allow)")
		}
		assertGateReleased(t, tr, "s")
	})

	t.Run("SessionInsert error allows", func(t *testing.T) {
		db := newTestAuthDB(t)
		store := newFakeSessionStore(db)
		tr := NewSessionTracker(db, SessionPolicy{Idle: time.Hour})
		tr.store = store
		defer tr.Close()
		store.insertFn = func(ctx context.Context, sid string, first, last, exp time.Time) error {
			return errors.New("db down")
		}
		if !tr.Touch(context.Background(), "s", iat, t0) {
			t.Error("SessionInsert error must fail open (allow)")
		}
		assertGateReleased(t, tr, "s")
	})

	t.Run("SessionTouch error allows", func(t *testing.T) {
		db := newTestAuthDB(t)
		store := newFakeSessionStore(db)
		tr := NewSessionTracker(db, SessionPolicy{Idle: time.Hour})
		tr.store = store
		defer tr.Close()
		// Seed the session so the target Touch hits the write-through path.
		if !tr.Touch(context.Background(), "s", iat, t0) {
			t.Fatal("seed: must allow")
		}
		store.touchFn = func(ctx context.Context, sid string, last, exp time.Time) (bool, error) {
			return false, errors.New("db down")
		}
		if !tr.Touch(context.Background(), "s", iat, t0.Add(2*time.Minute)) {
			t.Error("SessionTouch error must fail open (allow)")
		}
		assertGateReleased(t, tr, "s")
	})
}

// assertGateReleased verifies the session's gate is no longer held after a
// Touch returns: refs back to 0 AND gate.mu unlocked (a releaseGate that
// forgets the Unlock must fail). An error path must not leak the gate.
func assertGateReleased(t *testing.T, tr *SessionTracker, sid string) {
	t.Helper()
	tr.mu.Lock()
	g := tr.gates[sid]
	refs := -1
	if g != nil {
		refs = g.refs
	}
	tr.mu.Unlock()
	if refs != 0 {
		t.Errorf("gate for %q refs = %d after Touch, want 0 (released, not leaked)", sid, refs)
	}
	if g != nil {
		if !g.mu.TryLock() {
			t.Errorf("gate for %q still locked after Touch (releaseGate must Unlock gate.mu)", sid)
		} else {
			g.mu.Unlock()
		}
	}
}

// TestSessionTracker_ConcurrentTouchesRaceFree is the -race stress guard:
// many goroutines Touching a mix of shared fresh sessions and an expired
// session must not panic, and the denial outcomes must be consistent (fresh
// always allowed, expired always denied). Behaviour-only (real DB); green
// today under the global lock, kept as the race guard for the gate.
func TestSessionTracker_ConcurrentTouchesRaceFree(t *testing.T) {
	db := newTestAuthDB(t)
	tr := NewSessionTracker(db, SessionPolicy{Idle: time.Hour})
	defer tr.Close()
	ctx := context.Background()
	iat := time.Now().UTC().Add(-time.Minute)
	t0 := iat.Add(time.Minute)

	// One session already past idle: every Touch must deny (first deletes the
	// row, the rest deny on the stale-token guard).
	old := time.Now().UTC().Add(-2 * time.Hour)
	if err := db.SessionInsert(ctx, "expired", old, old, old.Add(time.Hour)); err != nil {
		t.Fatalf("seed expired: %v", err)
	}

	const goroutines = 8
	const touches = 50
	var wg sync.WaitGroup
	errCh := make(chan string, goroutines*touches*2)
	for g := 0; g < goroutines; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < touches; i++ {
				sid := fmt.Sprintf("fresh-%d", (g+i)%4)
				if !tr.Touch(ctx, sid, iat, t0.Add(time.Duration(i)*time.Second)) {
					errCh <- fmt.Sprintf("fresh session %s denied", sid)
				}
				if tr.Touch(ctx, "expired", old, t0) {
					errCh <- "expired session allowed"
				}
			}
		}(g)
	}
	wg.Wait()
	close(errCh)
	for e := range errCh {
		t.Error(e)
	}
}

// TestSessionTracker_TouchDistinctSessionsRaceFree guards the cache map read in
// Touch: t.mu must be held when reading t.cache because the per-session gate
// only serializes requests for the SAME session. When goroutines Touch distinct
// sessions concurrently, one goroutine's cache miss writes t.cache under t.mu
// while another goroutine's cache hit reads t.cache — without t.mu that is a
// data race and can crash the process with "fatal error: concurrent map read
// and map write". Run with -race to verify.
func TestSessionTracker_TouchDistinctSessionsRaceFree(t *testing.T) {
	db := newTestAuthDB(t)
	tr := NewSessionTracker(db, SessionPolicy{Idle: time.Hour})
	// In-memory store hooks keep the loop tight on cache access instead of
	// serializing every goroutine behind SQLite's single connection, so the
	// race detector reliably observes concurrent cross-session map access.
	store := newFakeSessionStore(db)
	store.getFn = func(context.Context, string) (database.SessionLifetime, bool, error) {
		return database.SessionLifetime{}, false, nil
	}
	store.insertFn = func(context.Context, string, time.Time, time.Time, time.Time) error {
		return nil
	}
	tr.store = store
	defer tr.Close()
	ctx := context.Background()
	iat := time.Now().UTC().Add(-time.Minute)
	t0 := iat.Add(time.Minute)

	const goroutines = 8
	const sessionsPerGoroutine = 32
	const touchesPerSession = 3
	var wg sync.WaitGroup
	start := make(chan struct{})
	errCh := make(chan string, goroutines*sessionsPerGoroutine*touchesPerSession)
	for g := 0; g < goroutines; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			<-start
			for i := 0; i < sessionsPerGoroutine; i++ {
				sid := fmt.Sprintf("race-%d-%d", g, i)
				for k := 0; k < touchesPerSession; k++ {
					if !tr.Touch(ctx, sid, iat, t0.Add(time.Duration(k)*time.Second)) {
						errCh <- fmt.Sprintf("fresh session %s denied", sid)
					}
				}
			}
		}(g)
	}
	close(start)
	wg.Wait()
	close(errCh)
	for e := range errCh {
		t.Error(e)
	}
}

// TestSessionTracker_MaintenanceTickDoesNotDeadlock guards the v1.3.0
// regression: the cleanup pass once took t.mu and then called evictIdleGates,
// which locks the same non-reentrant mutex — the tick goroutine stayed blocked
// holding mu, every subsequent Touch/FirstSeen/remember blocked in gateFor,
// and Close() waited on t.done forever. The pass must run to completion while
// mu is free. No defer Close: in the RED state a blocking Close would hang the
// whole test binary until the go test timeout instead of failing fast here.
func TestSessionTracker_MaintenanceTickDoesNotDeadlock(t *testing.T) {
	db := newTestAuthDB(t)
	tr := NewSessionTracker(db, SessionPolicy{Idle: time.Minute})
	now := time.Now().UTC()

	tickDone := make(chan struct{})
	go func() {
		tr.runMaintenance(sessionPurgeTickWindow(tr.policy))
		close(tickDone)
	}()
	select {
	case <-tickDone:
	case <-time.After(5 * time.Second):
		t.Fatal("maintenance tick deadlocked (took t.mu then re-locked it in evictIdleGates)")
	}

	touchDone := make(chan struct{})
	go func() {
		tr.Touch(context.Background(), "sid-post-tick", now, now)
		close(touchDone)
	}()
	select {
	case <-touchDone:
	case <-time.After(5 * time.Second):
		t.Fatal("Touch blocked after a maintenance pass")
	}

	closeDone := make(chan struct{})
	go func() {
		tr.Close()
		close(closeDone)
	}()
	select {
	case <-closeDone:
	case <-time.After(5 * time.Second):
		t.Fatal("Close blocked after a maintenance pass")
	}
}
