package middleware

import (
	"context"
	"sync"
	"time"

	"github.com/babykart/gozone/internal/database"
	"github.com/babykart/gozone/internal/logger"
)

// SessionPolicy describes the lifetime rules a SessionTracker enforces. A zero
// value (both durations 0) disables every check. The policy is fixed for the
// life of a tracker; it is captured by value so callers cannot mutate it after
// construction.
type SessionPolicy struct {
	// Idle bounds inactivity: a session whose last activity is older than Idle
	// is forced to re-authenticate. 0 disables the idle check.
	Idle time.Duration
	// Absolute caps the total lifetime of a session across refreshes. Once
	// exceeded (measured from the session's first sighting) the session is
	// forced to re-authenticate regardless of activity. 0 disables the absolute
	// cap. When > 0 and greater than the access-token TTL, the Auth middleware
	// transparently refreshes the access token near its expiry, effectively
	// sliding the session up to this cap.
	Absolute time.Duration
	// AccessTTL is the access-token lifetime (auth.session_duration_hours). It
	// drives the refresh threshold (a token is refreshed when less than ~10% of
	// AccessTTL remains, capped at 5 minutes).
	AccessTTL time.Duration
}

// RefreshThreshold returns the remaining-lifetime window below which an access
// token is transparently refreshed. It is 10% of the access TTL, capped at 5
// minutes and floored at 30 seconds so very short access TTLs still get a small
// window.
func (p SessionPolicy) RefreshThreshold() time.Duration {
	if p.AccessTTL <= 0 {
		return 0
	}
	th := p.AccessTTL / 10
	if th > 5*time.Minute {
		th = 5 * time.Minute
	}
	if th < 30*time.Second {
		th = 30 * time.Second
	}
	return th
}

// sessionWriteInterval bounds how often a single session's last_seen is written
// to the database, so the per-request hot path does at most one UPDATE per
// session per minute. Cross-instance idle enforcement therefore lags by at most
// this interval (acceptable given idle windows are typically tens of minutes).
const sessionWriteInterval = time.Minute

// cacheEntry is the per-session in-memory cache layered over the sessions table.
// It serves reads from memory (hot path) and coarsens writes so the DB is only
// touched ~once per sessionWriteInterval per active session.
type cacheEntry struct {
	firstSeen   time.Time
	lastSeen    time.Time
	lastWritten time.Time
}

// SessionTracker enforces idle/absolute session lifetime across instances. The
// authoritative state lives in the sessions table (shared by every GoZone
// instance); an in-memory cache serves the hot path and coarsens writes. The
// zero value (nil db) is a usable no-op tracker.
//
// Concurrency: `mu` guards ONLY the cache and gates maps (short critical
// sections); per-session work — including all database I/O — runs inside that
// session's gate (`sessionGate`), so one session's slow DB call never blocks
// another session (and never blocks the instance behind the global mutex).
// Gates are non-reentrant: applySessionPolicy calls Touch, FirstSeen and
// remember sequentially, never nested.
type SessionTracker struct {
	db       *database.DB
	policy   SessionPolicy
	store    sessionStore
	mu       sync.Mutex
	cache    map[string]*cacheEntry
	gates    map[string]*sessionGate
	stopCh   chan struct{}
	done     chan struct{}
	stopOnce sync.Once
	// ctx carries the background maintenance (the periodic purge): Close
	// cancels it so an in-flight purge aborts instead of making Close (and
	// the process drain behind it) wait on a slow database.
	ctx    context.Context
	cancel context.CancelFunc
}

// sessionStore is the database surface the tracker needs. It exists so tests
// can substitute a deterministic store (blocking/failing operations) without
// touching the production database type.
type sessionStore interface {
	SessionGet(ctx context.Context, sessionID string) (database.SessionLifetime, bool, error)
	SessionInsert(ctx context.Context, sessionID string, firstSeen, lastSeen, expiresAt time.Time) error
	SessionTouch(ctx context.Context, sessionID string, lastSeen, expiresAt time.Time) (bool, error)
	SessionDelete(ctx context.Context, sessionID string) error
	SessionPurgeExpired(ctx context.Context, now time.Time) (int64, error)
}

// sessionGate serializes all tracker work for ONE session (cache access and
// database I/O), so a slow write for session A never blocks session B. refs
// counts holders+waiters so the cleanup pass never evicts a gate someone is
// using or waiting on. Lock order: gate.mu may be held while briefly taking
// mu; mu is NEVER held while acquiring gate.mu.
type sessionGate struct {
	mu   sync.Mutex
	refs int
}

// NewSessionTracker returns a tracker enforcing the given policy against db. It
// starts a background goroutine that periodically evicts stale cache entries
// and purges expired session rows; the goroutine is stopped by Close. When db is
// nil the tracker is a no-op (every check passes) — used when idle/absolute are
// disabled. The maintenance runs whatever the policy: even with idle/absolute
// disabled (nothing to enforce, no rows created — see Touch) the purge keeps
// deleting rows left over from a previous configuration.
func NewSessionTracker(db *database.DB, policy SessionPolicy) *SessionTracker {
	ctx, cancel := context.WithCancel(context.Background())
	t := &SessionTracker{
		db:     db,
		policy: policy,
		cache:  make(map[string]*cacheEntry),
		gates:  make(map[string]*sessionGate),
		stopCh: make(chan struct{}),
		done:   make(chan struct{}),
		ctx:    ctx,
		cancel: cancel,
	}
	if db != nil {
		// Only assign when db is non-nil: storing a nil *database.DB in the
		// interface would make `store == nil` false while every call panics.
		t.store = db
		go t.cleanup()
	}
	return t
}

// gateFor returns the session's gate with refs incremented (one critical
// section under mu). The caller locks gate.mu itself and must release via
// releaseGate (which unlocks BEFORE decrementing refs).
func (t *SessionTracker) gateFor(sessionID string) *sessionGate {
	t.mu.Lock()
	defer t.mu.Unlock()
	g := t.gates[sessionID]
	if g == nil {
		g = &sessionGate{}
		t.gates[sessionID] = g
	}
	g.refs++
	return g
}

// releaseGate unlocks the session gate and drops the reference. The Unlock
// must happen before the refs decrement so cleanup never sees a refs==0 gate
// whose mutex is still held.
func (t *SessionTracker) releaseGate(sessionID string, g *sessionGate) {
	g.mu.Unlock()
	t.mu.Lock()
	g.refs--
	t.mu.Unlock()
}

// evictIdleGates collects gates with no holders/waiters (refs==0) whose cache
// entry is gone. Takes mu itself: the caller must NOT hold mu when calling it
// (sync.Mutex is non-reentrant). A live gate (refs>0)
// always survives, and a collected gate is only recreated on demand.
func (t *SessionTracker) evictIdleGates() {
	t.mu.Lock()
	defer t.mu.Unlock()
	for sid, g := range t.gates {
		if g.refs == 0 {
			if _, cached := t.cache[sid]; !cached {
				delete(t.gates, sid)
			}
		}
	}
}

// Touch records activity for sessionID and reports whether the session is still
// within the idle window. On the first sighting it seeds first_seen from iat and
// persists a row; on subsequent sightings it updates the in-memory last_seen and
// writes through to the DB at most once per sessionWriteInterval. Returns false
// when the session has been idle longer than policy.Idle (a forced
// re-authentication) — the row is then deleted cluster-wide — or when the row is
// absent while the token itself predates the idle window (the session was
// already denied somewhere; re-seeding it would resurrect the session). On a
// cache-hit idle timeout the shared row is re-read first so another instance's
// activity is honoured before denying.
//
// On a DB error Touch fails open (allows the request): the JWT's own expiry and
// the revocation list already bound the session, and a transient DB outage must
// not lock every user out. The error is logged.
func (t *SessionTracker) Touch(ctx context.Context, sessionID string, iat, now time.Time) bool {
	if t == nil || t.store == nil || sessionID == "" {
		return true
	}
	// Nothing enforced (idle and absolute both disabled): allow without
	// seeding. The maintenance goroutine still purges rows left over from a
	// previous configuration, but a policy-less deployment must not pay the
	// per-session insert/write traffic of tracking rows it never reads.
	if t.policy.Idle <= 0 && t.policy.Absolute <= 0 {
		return true
	}
	// Serialize this session's whole operation (cache access AND database
	// I/O) behind its gate: same-session requests never interleave, so the
	// denial/coarsening/ordering semantics are identical to the original
	// single-mutex version, while OTHER sessions proceed concurrently.
	gate := t.gateFor(sessionID)
	gate.mu.Lock()
	defer t.releaseGate(sessionID, gate)

	// Read under mu: the gate only serializes one session, while other
	// sessions' goroutines mutate the cache map concurrently.
	t.mu.Lock()
	e, ok := t.cache[sessionID]
	cacheHit := ok
	t.mu.Unlock()
	if !ok {
		allowed := true
		e, allowed = t.loadOrSeed(ctx, sessionID, iat, now)
		if !allowed {
			// The row is gone cluster-wide and the token is older than the
			// idle window: this is a replay of an already-denied session,
			// not a first sighting. Deny instead of resurrecting it.
			return false
		}
		if e == nil {
			// loadOrSeed failed open and seeded a cache entry; allow.
			return true
		}
	}

	if t.policy.Idle > 0 && now.Sub(e.lastSeen) > t.policy.Idle {
		// A freshly loaded row (cache miss) was just read from the shared
		// store: its verdict is authoritative and needs no second read. Only
		// a genuine cache hit re-reads — the local lastSeen is then only as
		// fresh as THIS instance's traffic for the session, so in a
		// multi-instance deployment a user active on another instance can
		// look idle here, and denying would delete a live session
		// cluster-wide. The re-read honours another instance's SessionTouch
		// before refusing.
		if cacheHit {
			sl, found, err := t.store.SessionGet(ctx, sessionID)
			if err != nil {
				// Same convention as loadOrSeed: a transient DB failure must
				// not lock the user out.
				logger.Error("session tracker: idle re-read failed; failing open", "sid", sessionID, "error", err)
				return true
			}
			if found && now.Sub(sl.LastSeen) <= t.policy.Idle {
				// The cluster still considers the session active: adopt the
				// fresh remote value and fall through to the normal touch
				// path, which updates lastSeen and writes back promptly (the
				// stale local lastWritten triggers an immediate SessionTouch).
				t.mu.Lock()
				e.lastSeen = sl.LastSeen
				t.mu.Unlock()
			} else {
				// Genuinely idle (the row is stale here too) or already gone
				// (another instance's denial, a logout): deny and drop
				// cluster-wide. Deleting an already-absent row is a harmless
				// no-op, so one unconditional delete keeps the semantics of
				// the old path.
				// The caller (applySessionPolicy) additionally revokes the
				// denied token's jti, so replaying the same still-unexpired
				// JWT cannot come back here and hit the re-seed path.
				t.mu.Lock()
				delete(t.cache, sessionID)
				t.mu.Unlock()
				if err := t.store.SessionDelete(ctx, sessionID); err != nil {
					logger.Error("session tracker: delete on idle denial failed", "sid", sessionID, "error", err)
				}
				return false
			}
		} else {
			// The row was just read from the shared store and it is idle:
			// deny without a second read. A DB error here already failed
			// open inside loadOrSeed (the entry would be nil above).
			t.mu.Lock()
			delete(t.cache, sessionID)
			t.mu.Unlock()
			if err := t.store.SessionDelete(ctx, sessionID); err != nil {
				logger.Error("session tracker: delete on idle denial failed", "sid", sessionID, "error", err)
			}
			return false
		}
	}

	t.mu.Lock()
	e.lastSeen = now
	t.mu.Unlock()
	if now.Sub(e.lastWritten) >= sessionWriteInterval {
		updated, err := t.store.SessionTouch(ctx, sessionID, now, t.expiresAt(now))
		if err != nil {
			logger.Error("session tracker: touch write failed", "sid", sessionID, "error", err)
		} else if !updated {
			// The row is gone cluster-wide (deleted by another instance's
			// idle denial or an explicit logout). Honour that decision: drop
			// the cache entry and deny so this instance does not keep an
			// idle-expired session alive.
			t.mu.Lock()
			delete(t.cache, sessionID)
			t.mu.Unlock()
			return false
		} else {
			t.mu.Lock()
			e.lastWritten = now
			t.mu.Unlock()
		}
	}
	return true
}

// loadOrSeed handles a cache miss: it loads the row from the DB (so
// another instance's activity is visible) and caches it, or seeds+inserts a new
// row on first sighting. When the row is absent but the token predates the
// idle window, it refuses to re-seed (second entry false): the session was
// already denied cluster-wide — the denial path deletes the row — and
// re-seeding from a refreshed token's iat would restart both the idle window
// and the absolute budget. On DB error it seeds the cache from iat and returns
// a nil entry with allowed=true (signal to the caller to fail open). The
// caller holds the session's gate (NOT mu): database I/O runs outside the
// global mutex, and cache writes take mu briefly.
func (t *SessionTracker) loadOrSeed(ctx context.Context, sessionID string, iat, now time.Time) (e *cacheEntry, allowed bool) {
	sl, found, err := t.store.SessionGet(ctx, sessionID)
	if err != nil {
		logger.Error("session tracker: get failed; failing open", "sid", sessionID, "error", err)
		first := seedTime(iat, now)
		t.mu.Lock()
		t.cache[sessionID] = &cacheEntry{firstSeen: first, lastSeen: now, lastWritten: now}
		t.mu.Unlock()
		return nil, true
	}
	if !found {
		first := seedTime(iat, now)
		if t.policy.Idle > 0 && now.Sub(first) > t.policy.Idle {
			// Missing row + stale token = replay of a denied session (the
			// row is only removed by a denial, a logout — which also revokes
			// the jti — or the purge, whose horizon exceeds the idle
			// window). Deny; do not insert, do not cache.
			return nil, false
		}
		if err := t.store.SessionInsert(ctx, sessionID, first, now, t.expiresAt(now)); err != nil {
			logger.Error("session tracker: insert failed", "sid", sessionID, "error", err)
		}
		e := &cacheEntry{firstSeen: first, lastSeen: now, lastWritten: now}
		t.mu.Lock()
		t.cache[sessionID] = e
		t.mu.Unlock()
		return e, true
	}
	// Existing row (possibly written by another instance). Seed lastWritten
	// from the DB last_seen so a stale remote value triggers a prompt write-back.
	e = &cacheEntry{firstSeen: sl.FirstSeen, lastSeen: sl.LastSeen, lastWritten: sl.LastSeen}
	t.mu.Lock()
	t.cache[sessionID] = e
	t.mu.Unlock()
	return e, true
}

// FirstSeen returns the first-sighting time for sessionID (the anchor of the
// absolute cap), reading the in-memory cache and falling back to the DB, then
// iat. It never returns an error: a DB miss is seeded from iat.
func (t *SessionTracker) FirstSeen(ctx context.Context, sessionID string, iat, now time.Time) time.Time {
	if t == nil || t.store == nil {
		return seedTime(iat, now)
	}
	gate := t.gateFor(sessionID)
	gate.mu.Lock()
	defer t.releaseGate(sessionID, gate)

	t.mu.Lock()
	e, ok := t.cache[sessionID]
	t.mu.Unlock()
	if ok {
		return e.firstSeen
	}

	sl, found, err := t.store.SessionGet(ctx, sessionID)
	if err != nil || !found {
		return seedTime(iat, now)
	}
	return sl.FirstSeen
}

// remember records the firstSeen/lastSeen pair after a transparent token
// refresh (the SessionID is unchanged, so the absolute budget carries over). It
// updates the cache and writes through so the pair is shared across instances.
//
// The session row is seeded by Touch, which always runs before the refresh
// that triggers remember (see applySessionPolicy). remember therefore uses
// UPDATE (SessionTouch) rather than INSERT, so a row deleted by another
// instance's idle denial is not resurrected here.
func (t *SessionTracker) remember(ctx context.Context, sessionID string, firstSeen, lastSeen time.Time) {
	if t == nil || t.store == nil || sessionID == "" {
		return
	}
	gate := t.gateFor(sessionID)
	gate.mu.Lock()
	defer t.releaseGate(sessionID, gate)

	updated, err := t.store.SessionTouch(ctx, sessionID, lastSeen, t.expiresAt(lastSeen))
	if err != nil {
		logger.Error("session tracker: remember touch failed", "sid", sessionID, "error", err)
	}
	t.mu.Lock()
	if updated {
		t.cache[sessionID] = &cacheEntry{firstSeen: firstSeen, lastSeen: lastSeen, lastWritten: lastSeen}
	} else {
		// Row deleted cluster-wide: drop the cache so the next Touch does a
		// fresh SessionGet instead of acting on a stale local entry. Do NOT
		// re-insert — that would resurrect a session denied elsewhere.
		delete(t.cache, sessionID)
	}
	t.mu.Unlock()
}

// Close stops the background cleanup goroutine. Safe to call multiple times and
// on a no-op tracker. The maintenance context is cancelled first so an
// in-flight purge aborts instead of holding the drain.
func (t *SessionTracker) Close() {
	if t == nil || t.db == nil {
		return
	}
	t.stopOnce.Do(func() {
		t.cancel()
		close(t.stopCh)
		<-t.done
	})
}

// expiresAt is the hard expiry stored for purge purposes: the last activity
// plus twice the longest active window, so a row lingers long enough to evaluate
// idle/absolute after a gap but is eventually purged.
func (t *SessionTracker) expiresAt(lastSeen time.Time) time.Time {
	w := t.policy.Idle
	if t.policy.Absolute > w {
		w = t.policy.Absolute
	}
	if t.policy.AccessTTL > w {
		w = t.policy.AccessTTL
	}
	if w <= 0 {
		w = 30 * time.Minute
	}
	return lastSeen.Add(2 * w)
}

// cleanup evicts stale cache entries and purges expired DB rows every minute. It
// exits when Close is called.
func (t *SessionTracker) cleanup() {
	defer close(t.done)
	ttl := sessionPurgeTickWindow(t.policy)
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			t.runMaintenance(ttl)
		case <-t.stopCh:
			return
		}
	}
}

// runMaintenance is one cleanup pass: evict stale cache entries and idle gates,
// then purge expired session rows. It must NEVER be called while holding t.mu:
// evictIdleGates locks the mutex itself and sync.Mutex is non-reentrant — the
// v1.3.0 regression took mu and re-locked it here, deadlocking the tick
// goroutine while holding mu, which hung every authenticated request in
// gateFor and made Close() wait forever.
func (t *SessionTracker) runMaintenance(ttl time.Duration) {
	// UTC: cache lastSeen values originate from UTC writes (Touch),
	// and the purge below is DB-bound.
	cutoff := time.Now().UTC().Add(-ttl)
	t.mu.Lock()
	for sid, e := range t.cache {
		if e.lastSeen.Before(cutoff) {
			delete(t.cache, sid)
		}
	}
	t.mu.Unlock()
	// evictIdleGates takes mu itself; call it only after the unlock above.
	t.evictIdleGates()
	// UTC cutoff feeds DELETE ... WHERE expires_at <= ?, matching how
	// expires_at is written by SessionTouch/SessionInsert. The
	// maintenance context is cancelled by Close, so a purge aborted
	// mid-flight surfaces as an error instead of blocking the drain;
	// the ticker path just logs and retries next tick.
	if n, err := t.store.SessionPurgeExpired(t.ctx, time.Now().UTC()); err != nil {
		logger.Error("session tracker: purge expired failed", "error", err)
	} else if n > 0 {
		logger.Info("session tracker: purged expired sessions", "deleted", n)
	}
}

// sessionPurgeTickWindow is the cache-eviction horizon (twice the longest
// active window), matching expiresAt so cache and DB agree on retention.
func sessionPurgeTickWindow(p SessionPolicy) time.Duration {
	w := p.Idle
	if p.Absolute > w {
		w = p.Absolute
	}
	if p.AccessTTL > w {
		w = p.AccessTTL
	}
	if w <= 0 {
		w = 30 * time.Minute
	}
	return 2 * w
}

// seedTime returns iat when it is a sensible past timestamp, otherwise now.
func seedTime(iat, now time.Time) time.Time {
	if iat.IsZero() || iat.After(now) {
		return now
	}
	return iat
}
