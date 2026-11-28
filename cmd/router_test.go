package cmd

import (
	"context"
	"html"
	"html/template"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/babykart/gozone/internal/config"
	"github.com/babykart/gozone/internal/constants"
	"github.com/babykart/gozone/internal/database"
	"github.com/babykart/gozone/internal/handlers"
	"github.com/babykart/gozone/internal/middleware"
	"github.com/babykart/gozone/internal/models"
	"github.com/babykart/gozone/internal/testutil"
)

// TestRoutePrefixesCoveredByReservedMCPList locks the overlap invariant
// between the MCP endpoint path and the routing table: every first-level
// prefix the production router mounts must appear in
// config.ReservedMCPRoutePrefixes, so validateMCP rejects any mcp.path that
// would shadow a route tree. It walks the router built by buildRouter — the
// exact handler runServer serves — so a route added later without extending
// the reserved list fails here instead of silently depending on mcp.path
// for its reachability.
func TestRoutePrefixesCoveredByReservedMCPList(t *testing.T) {
	cfg := config.DefaultConfig()
	// Load() normally derives these from the secret key; csrf.Protect
	// requires a 32-byte key at construction time.
	cfg.Server.JWTKey = make([]byte, 32)
	cfg.Server.CSRFKey = make([]byte, 32)
	cfg.MCP.Enabled = true

	handler, cleanup := buildRouter(cfg, nil, &handlers.Handler{}, nil)
	defer cleanup()

	mux, ok := handler.(*chi.Mux)
	if !ok {
		t.Fatalf("buildRouter must return a *chi.Mux so tests can walk it, got %T", handler)
	}

	reserved := map[string]bool{}
	for _, p := range config.ReservedMCPRoutePrefixes {
		reserved[p] = true
	}

	// firstLevelPrefix maps a route pattern to its first path segment:
	// "/" for the root, "/api" for "/api/v1/zones", the full pattern for a
	// single-segment route like "/favicon.ico".
	firstLevelPrefix := func(route string) string {
		if route == "/" {
			return "/"
		}
		if i := strings.Index(route[1:], "/"); i >= 0 {
			return route[:i+1]
		}
		return route
	}

	seen := map[string]bool{}
	var prefixes []string
	err := chi.Walk(mux, func(method, route string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
		prefix := firstLevelPrefix(route)
		if !seen[prefix] {
			seen[prefix] = true
			prefixes = append(prefixes, prefix)
		}
		// The configured MCP path is legitimately mounted and cannot overlap
		// itself; everything else must be reserved.
		if prefix != cfg.MCP.Path && !reserved[prefix] {
			t.Errorf("route %s mounts under first-level prefix %s, missing from config.ReservedMCPRoutePrefixes — an mcp.path there would shadow it", route, prefix)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	// Sanity: the walk must find a meaningful set of prefixes, otherwise the
	// lock is vacuous.
	if len(prefixes) < 10 {
		t.Fatalf("walked only %d first-level prefixes (%v) — the invariant lock is vacuous", len(prefixes), prefixes)
	}
	t.Logf("verified %d first-level route prefixes are covered by the reserved list", len(prefixes))
}

// loginChainMiddlewareCount builds the production router with the given
// global per-username ceiling and returns the number of middlewares mounted
// on POST /login (-1 when the route is missing).
func loginChainMiddlewareCount(globalKnob int) int {
	cfg := config.DefaultConfig()
	cfg.Server.JWTKey = make([]byte, 32)
	cfg.Server.CSRFKey = make([]byte, 32)
	cfg.LoginLock.UsernameGlobalRateLimitPerMinute = globalKnob

	handler, cleanup := buildRouter(cfg, nil, &handlers.Handler{}, nil)
	defer cleanup()

	mux, ok := handler.(*chi.Mux)
	if !ok {
		return -1
	}
	n := -1
	_ = chi.Walk(mux, func(method, route string, _ http.Handler, mw ...func(http.Handler) http.Handler) error {
		if method == http.MethodPost && route == "/login" {
			n = len(mw)
		}
		return nil
	})
	return n
}

// TestLoginChainGlobalUserLimitersWiring locks the route-level wiring of the
// new global per-username ceiling: with login_lock.username_global_rate_limit_per_minute
// > 0, BOTH global limiters (in-process + cluster-wide DB counterpart) join
// the POST /login chain; with the knob at 0 both are absent. The pair
// limiters are present in both configurations (their own knob defaults to 5),
// so the observed delta isolates the global pair exactly.
func TestLoginChainGlobalUserLimitersWiring(t *testing.T) {
	off := loginChainMiddlewareCount(0)
	if off < 0 {
		t.Fatal("POST /login route not found in the production router")
	}
	on := loginChainMiddlewareCount(60)
	if on != off+2 {
		t.Errorf("POST /login middleware count with global knob=60 is %d, want %d (knob off) + 2 (in-memory + DB global limiters); knob=0 must remove BOTH global limiters from the chain",
			on, off)
	}
}

// csrfTokenInputRe extracts the gorilla/csrf form token from a rendered page
// (the stub login page below emits exactly this input).
var csrfTokenInputRe = regexp.MustCompile(`name="gorilla\.csrf\.Token" value="([^"]+)"`)

// changePasswordTestTemplates is the minimal stub template set for driving
// GET /login (CSRF-token bootstrap; the stub renders the token input a real
// browser form would carry) and POST /change-password (the 400 error page the
// handler renders for a wrong current password) through the production router.
func changePasswordTestTemplates() *template.Template {
	return template.Must(template.New("test").Parse(`
{{define "login.html"}}<html><body><form method="post" action="/login"><input type="hidden" name="gorilla.csrf.Token" value="{{ .CSRFToken }}"></form></body></html>{{end}}
{{define "error.html"}}ERROR: {{ .Message }}{{end}}
`))
}

// setupChangePasswordRouter builds the production router (buildRouter) over an
// in-memory DB seeded with two users ("alice", "bob") and returns a POST
// helper per user. Each helper carries a real session JWT (minted with the
// cfg key, so the Auth middleware's revocation/credential-version checks run
// for real) plus the CSRF cookie and form token bootstrapped from GET /login,
// exactly like a browser. Submissions use a wrong current password, so the
// handler is reached (400 "Current password is incorrect") without the
// credential_version bump a successful change would trigger — the session
// stays valid across all attempts.
func setupChangePasswordRouter(t *testing.T) map[string]func(remoteAddr string) int {
	t.Helper()

	db := testutil.NewTestDB(t)
	cfg := config.DefaultConfig()
	// csrf.Protect requires a 32-byte key at construction time (Load() would
	// derive these from the secret key).
	cfg.Server.JWTKey = make([]byte, 32)
	cfg.Server.CSRFKey = make([]byte, 32)

	h := &handlers.Handler{
		DB:   db,
		Cfg:  cfg,
		Tmpl: changePasswordTestTemplates(),
	}
	router, cleanup := buildRouter(cfg, db, h, nil)
	t.Cleanup(cleanup)

	// CSRF bootstrap from the public login page (same path a browser takes).
	// The token is not user-bound, so both sessions share the cookie+token.
	w := httptest.NewRecorder()
	router.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/login", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("GET /login: got %d, want 200 (CSRF bootstrap failed)", w.Code)
	}
	var csrfCookie *http.Cookie
	for _, c := range w.Result().Cookies() {
		if c.Name == csrfCookieName {
			csrfCookie = c
		}
	}
	if csrfCookie == nil {
		t.Fatal("GET /login did not set the CSRF cookie (_gorilla_csrf)")
	}
	m := csrfTokenInputRe.FindSubmatch(w.Body.Bytes())
	if m == nil {
		t.Fatal("stub login page did not render the gorilla.csrf.Token input")
	}
	csrfToken := html.UnescapeString(string(m[1]))

	posts := make(map[string]func(remoteAddr string) int)
	for _, username := range []string{"alice", "bob"} {
		id := testutil.SeedTestUser(t, db, username, "CorrectPass1!", "user", true)
		user := &models.User{ID: id, Username: username, Role: "user"}
		jwt, err := middleware.GenerateToken(user, cfg.Server.JWTKey, time.Duration(cfg.Auth.SessionDurationHours)*time.Hour)
		if err != nil {
			t.Fatalf("mint session token for %s: %v", username, err)
		}

		posts[username] = func(remoteAddr string) int {
			form := url.Values{
				"gorilla.csrf.Token": {csrfToken},
				// Wrong current password: the handler answers 400 AFTER the
				// change-password limiters, without
				// bumping credential_version, so the session stays valid.
				"current_password": {"WrongPass1!"},
				// Policy-valid (default policy: 8+ chars, all four classes) so
				// validation passes and the handler reaches the bcrypt compare.
				"new_password":     {"NewPass1!x"},
				"confirm_password": {"NewPass1!x"},
			}
			r := httptest.NewRequest(http.MethodPost, "/change-password", strings.NewReader(form.Encode()))
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			if remoteAddr != "" {
				r.RemoteAddr = remoteAddr
			}
			r.AddCookie(&http.Cookie{Name: constants.SessionCookieName, Value: jwt})
			r.AddCookie(csrfCookie)
			w := httptest.NewRecorder()
			router.ServeHTTP(w, r)
			return w.Code
		}
	}
	return posts
}

// setupSSORateLimitRouter builds the production router (buildRouter) over an
// in-memory DB seeded with one user ("alice") and returns GET
// /auth/oidc/{provider}/login and POST /login helpers. OIDC is unconfigured,
// so the SSO handlers answer their disabled no-op (a 303 redirect to
// /login?error=...) — the invariant under test is the LIMITER (429 vs
// non-429), not the handler's redirect; the limiters run before the handler
// either way. The POST helper carries the CSRF cookie and form token
// bootstrapped from GET /login, exactly like a browser, and submits wrong
// credentials so the handler answer (303) is reached without minting a
// session. remoteAddr on both helpers selects the per-IP bucket.
func setupSSORateLimitRouter(t *testing.T) (oidcGet func(provider, remoteAddr string) int, loginPost func(username, password, remoteAddr string) int) {
	t.Helper()

	db := testutil.NewTestDB(t)
	cfg := config.DefaultConfig()
	// csrf.Protect requires a 32-byte key at construction time (Load() would
	// derive these from the secret key).
	cfg.Server.JWTKey = make([]byte, 32)
	cfg.Server.CSRFKey = make([]byte, 32)

	h := &handlers.Handler{
		DB:   db,
		Cfg:  cfg,
		Tmpl: changePasswordTestTemplates(),
	}
	router, cleanup := buildRouter(cfg, db, h, nil)
	t.Cleanup(cleanup)

	testutil.SeedTestUser(t, db, "alice", "CorrectPass1!", "user", true)

	// CSRF bootstrap from the public login page (same path a browser takes).
	w := httptest.NewRecorder()
	router.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/login", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("GET /login: got %d, want 200 (CSRF bootstrap failed)", w.Code)
	}
	var csrfCookie *http.Cookie
	for _, c := range w.Result().Cookies() {
		if c.Name == csrfCookieName {
			csrfCookie = c
		}
	}
	if csrfCookie == nil {
		t.Fatal("GET /login did not set the CSRF cookie (_gorilla_csrf)")
	}
	m := csrfTokenInputRe.FindSubmatch(w.Body.Bytes())
	if m == nil {
		t.Fatal("stub login page did not render the gorilla.csrf.Token input")
	}
	csrfToken := html.UnescapeString(string(m[1]))

	oidcGet = func(provider, remoteAddr string) int {
		r := httptest.NewRequest(http.MethodGet, "/auth/oidc/"+provider+"/login", nil)
		if remoteAddr != "" {
			r.RemoteAddr = remoteAddr
		}
		w := httptest.NewRecorder()
		router.ServeHTTP(w, r)
		return w.Code
	}
	loginPost = func(username, password, remoteAddr string) int {
		form := url.Values{
			"gorilla.csrf.Token": {csrfToken},
			"username":           {username},
			"password":           {password},
		}
		r := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if remoteAddr != "" {
			r.RemoteAddr = remoteAddr
		}
		r.AddCookie(csrfCookie)
		w := httptest.NewRecorder()
		router.ServeHTTP(w, r)
		return w.Code
	}
	return oidcGet, loginPost
}

// TestSSORoutesDedicatedRateLimit_RouterLevel is the router wiring +
// behaviour test for the dedicated SSO per-IP rate-limit family (30/min,
// in-memory + cluster-wide DB counterpart) on the OIDC routes, exercised via
// the /auth/oidc/{provider}/login route (the callback route carries the same
// two limiters by construction; the exact 30/min ceiling is pinned at the
// limiter layer, where the assertion is deterministic — a router-level
// 30-hit exhaustion loop depends on wall-clock bucket refill and is
// inherently flaky). Before the dedicated family these routes shared
// /login's 5/min per-IP budget: one SSO sign-in costs two route hits
// (redirect + callback), so an organization behind a shared egress address
// got ~2 sign-ins/min, and SSO traffic drained the password-login
// brute-force budget (and was drained by it) in both directions.
func TestSSORoutesDedicatedRateLimit_RouterLevel(t *testing.T) {
	oidcGet, loginPost := setupSSORateLimitRouter(t)

	// Decoupling: seven OIDC hits from one IP stay under the dedicated
	// budget (on the old shared wiring hit 6 returns 429), and a
	// password-login POST from the SAME IP afterwards still reaches the
	// handler (on the old shared wiring the OIDC hits drained the 5/min
	// login budget and the POST was 429-ed).
	t.Run("sso traffic does not consume the login budget", func(t *testing.T) {
		const ip = "198.0.2.1:4444"
		for i := 0; i < 7; i++ {
			if code := oidcGet("test", ip); code == http.StatusTooManyRequests {
				t.Fatalf("OIDC login hit %d from %s: got 429, want non-429 (SSO routes must not draw from the 5/min /login budget)", i+1, ip)
			}
		}
		if code := loginPost("alice", "WrongPass1!", ip); code == http.StatusTooManyRequests {
			t.Fatal("POST /login after the OIDC hits: got 429, want the handler response (SSO traffic must not exhaust the password-login budget)")
		}
	})

	// Per-IP keying: after several hits from one address, a different
	// TEST-NET address still gets through (the bucket key is the IP alone).
	t.Run("per-IP buckets are independent", func(t *testing.T) {
		if code := oidcGet("test", "198.0.2.3:1234"); code == http.StatusTooManyRequests {
			t.Fatal("first OIDC hit from a fresh IP: got 429, want non-429 (per-IP isolation)")
		}
	})
}

// TestChangePasswordPairRateLimit_RouterLevel is the wiring + behaviour test
// for the per-(user, IP) limiter family on POST /change-password
// (5/min, in-memory + cluster-wide DB counterpart): five failed submissions
// from one user+IP must be answered by the handler (400), the sixth must be
// 429, and a SECOND user submitting from the SAME IP must still reach the
// handler (400, not 429) — the pair key isolates their buckets.
func TestChangePasswordPairRateLimit_RouterLevel(t *testing.T) {
	posts := setupChangePasswordRouter(t)
	alice, bob := posts["alice"], posts["bob"]
	const sharedIP = "198.0.2.1:4444"

	// Five failed submissions from (alice, sharedIP): each passes the limiters
	// and reaches the handler, which answers 400 (wrong current password).
	// The first iteration also proves the harness end-to-end: session JWT
	// accepted by Auth, CSRF token accepted, handler reached.
	for i := 0; i < 5; i++ {
		if code := alice(sharedIP); code != http.StatusBadRequest {
			t.Fatalf("alice attempt %d from %s: got %d, want 400 (the handler must be reached before the limit is exhausted; a 303 here means the harness lost auth/CSRF)",
				i+1, sharedIP, code)
		}
	}

	// The sixth submission from the SAME (user, IP) pair must be rejected by
	// the limiter before the handler.
	if code := alice(sharedIP); code != http.StatusTooManyRequests {
		t.Fatalf("alice attempt 6 from %s: got %d, want 429 (per-(user,IP) limiter missing or mis-keyed on POST /change-password)", sharedIP, code)
	}

	// bob from the SAME IP has his own pair bucket: the request must pass the
	// limiter and reach the handler (400), proving the key is per-(user, IP)
	// and not per-IP alone.
	if code := bob(sharedIP); code != http.StatusBadRequest {
		t.Fatalf("bob attempt 1 from the shared IP %s: got %d, want 400 (bob must not inherit alice's exhausted pair bucket)", sharedIP, code)
	}
}

// seedZoneGrant grants userID access to zoneID through a zone group keyed on
// the given (canonical) zone spelling — the membership row CheckZoneAccess
// and dnsops.CanAccessZone probe. ExecReturnID, never a raw LastInsertId:
// the pgx stdlib driver does not implement it, and these seeds must run on
// the PostgreSQL dialect matrix.
func seedZoneGrant(t *testing.T, db *database.DB, userID int64, zoneID string) {
	t.Helper()
	groupID, err := db.ExecReturnID(context.Background(), `INSERT INTO zone_groups (name, description) VALUES (?, '')`, "g-"+zoneID)
	if err != nil {
		t.Fatalf("seed zone_group: %v", err)
	}
	if _, err := db.Exec(
		`INSERT INTO zone_group_members (group_id, user_id) VALUES (?, ?)`, groupID, userID,
	); err != nil {
		t.Fatalf("seed zone_group_member: %v", err)
	}
	if _, err := db.Exec(
		`INSERT INTO zone_group_zones (group_id, zone_id) VALUES (?, ?)`, groupID, zoneID,
	); err != nil {
		t.Fatalf("seed zone_group_zone: %v", err)
	}
}

// TestRFC2317ZoneExport_RouterLevel is the M7 end-to-end regression, driven
// through the REAL production router (buildRouter) with a real session JWT
// and a real API key: an RFC 2317 zone id carries a "/", so its only viable
// URL spelling percent-encodes the slash (%2F), and every layer — chi's
// RawPath routing, the zone middlewares, the handlers and the PowerDNS
// client — must add up to exactly one decode. The mock PowerDNS captures
// every request path as it arrived on the wire: a zone id that reaches the
// pdns client still percent-encoded comes out double-escaped (%252F), and an
// undecoded grant probe misses the canonical grant row (403).
//
// rfc2317ZoneID / rfc2317ZoneEscaped come from zone_url_encoding_test.go
// (same package).
func TestRFC2317ZoneExport_RouterLevel(t *testing.T) {
	db := testutil.NewTestDB(t)
	cfg := config.DefaultConfig()
	// csrf.Protect requires a 32-byte key at construction time (Load() would
	// derive these from the secret key).
	cfg.Server.JWTKey = make([]byte, 32)
	cfg.Server.CSRFKey = make([]byte, 32)

	// Mock PowerDNS: one response serves both GetZone and ListRecords (the
	// export fetches the same zone URL twice); every request path is captured
	// exactly as it arrived (EscapedPath) for the single-escape assertion.
	var mu sync.Mutex
	var pdnsPaths []string
	_, pdnsClient := testutil.NewTestPDNSServer(t, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		pdnsPaths = append(pdnsPaths, r.URL.EscapedPath())
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"id":"` + rfc2317ZoneID + `","name":"` + rfc2317ZoneID + `","kind":"Native","serial":2024010100,` + // #nosec G104 -- test helper
			`"rrsets":[{"name":"` + rfc2317ZoneID + `","type":"SOA","ttl":3600,` +
			`"records":[{"content":"ns1.example.com. hostmaster.example.com. 2024010100 3600 900 1209600 3600","disabled":false}]}]}`))
	})

	h := handlers.New(db, pdnsClient, cfg, changePasswordTestTemplates())
	router, cleanup := buildRouter(cfg, db, h, nil)
	t.Cleanup(cleanup)

	adminID := testutil.SeedTestUser(t, db, "rfc2317admin", "CorrectPass1!", "admin", true)
	memberID := testutil.SeedTestUser(t, db, "rfc2317member", "CorrectPass1!", "user", true)
	outsiderID := testutil.SeedTestUser(t, db, "rfc2317outsider", "CorrectPass1!", "user", true)
	seedZoneGrant(t, db, memberID, rfc2317ZoneID) // grant stored canonical
	testutil.SeedTestAPIKey(t, db, adminID, "rfc2317-api-key", nil)

	sessionCookie := func(userID int64, username, role string) *http.Cookie {
		jwt, err := middleware.GenerateToken(&models.User{ID: userID, Username: username, Role: role},
			cfg.Server.JWTKey, time.Duration(cfg.Auth.SessionDurationHours)*time.Hour)
		if err != nil {
			t.Fatalf("mint session token for %s: %v", username, err)
		}
		return &http.Cookie{Name: constants.SessionCookieName, Value: jwt}
	}

	// do runs one request through the production router and returns the
	// response plus the PowerDNS paths that request triggered.
	do := func(req *http.Request) (*httptest.ResponseRecorder, []string) {
		mu.Lock()
		before := len(pdnsPaths)
		mu.Unlock()
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		mu.Lock()
		seen := append([]string(nil), pdnsPaths[before:]...)
		mu.Unlock()
		return w, seen
	}

	// assertSingleEscaped asserts every captured PowerDNS path carries the
	// zone id with the slash percent-encoded EXACTLY once.
	assertSingleEscaped := func(t *testing.T, paths []string) {
		t.Helper()
		if len(paths) == 0 {
			t.Fatal("expected the export to reach PowerDNS, but no PDNS request was captured")
		}
		for _, p := range paths {
			if strings.Contains(p, "%252F") {
				t.Errorf("PowerDNS path %q double-escapes the zone id (%%252F): the zone id reached the pdns client still percent-encoded", p)
			}
			if !strings.Contains(p, rfc2317ZoneEscaped) {
				t.Errorf("PowerDNS path %q must carry the zone id as %q (exactly one %%2F)", p, rfc2317ZoneEscaped)
			}
		}
	}

	webExport := func(cookie *http.Cookie) *http.Request {
		r := httptest.NewRequest(http.MethodGet, "/zones/"+rfc2317ZoneEscaped+"/export?format=bind", nil)
		if cookie != nil {
			r.AddCookie(cookie)
		}
		return r
	}

	t.Run("admin session exports; PDNS sees the slash encoded exactly once", func(t *testing.T) {
		w, paths := do(webExport(sessionCookie(adminID, "rfc2317admin", "admin")))
		if w.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d (body: %.200s)", w.Code, w.Body.String())
		}
		assertSingleEscaped(t, paths)
	})

	t.Run("granted member exports the slash zone", func(t *testing.T) {
		w, paths := do(webExport(sessionCookie(memberID, "rfc2317member", "user")))
		if w.Code != http.StatusOK {
			t.Fatalf("expected 200 for the granted member, got %d (body: %.200s)", w.Code, w.Body.String())
		}
		assertSingleEscaped(t, paths)
	})

	t.Run("ungranted member is denied before PowerDNS", func(t *testing.T) {
		w, paths := do(webExport(sessionCookie(outsiderID, "rfc2317outsider", "user")))
		if w.Code != http.StatusForbidden {
			t.Fatalf("expected 403 for the ungranted member, got %d", w.Code)
		}
		if len(paths) != 0 {
			t.Errorf("a denied export must not reach PowerDNS, captured %v", paths)
		}
	})

	t.Run("API key export carries the slash encoded exactly once", func(t *testing.T) {
		r := httptest.NewRequest(http.MethodGet, "/api/v1/zones/"+rfc2317ZoneEscaped+"/export", nil)
		r.Header.Set("X-API-Key", "rfc2317-api-key")
		w, paths := do(r)
		if w.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d (body: %.200s)", w.Code, w.Body.String())
		}
		assertSingleEscaped(t, paths)
	})
}

// rateLimitsRig bundles the production router (buildRouter) with the pieces
// the rate_limits wiring tests need: the in-memory DB (user/API-key seeding
// and cluster-wide bucket pre-exhaustion), the bootstrapped CSRF cookie+form
// token, and the mutated config (for minting session JWTs).
type rateLimitsRig struct {
	router     http.Handler
	db         *database.DB
	cfg        *config.Config
	csrfCookie *http.Cookie
	csrfToken  string
}

// setupRateLimitsRig builds the production router over an in-memory DB with
// cfg mutated by mutate (applied on top of DefaultConfig, after the test key
// pair is set) and bootstraps the CSRF cookie+token from GET /login exactly
// like a browser. The mock PowerDNS answers the zone list with [] and every
// other path (the readiness server probe) with a minimal server object, so
// authenticated API calls and /health/ready succeed for real.
func setupRateLimitsRig(t *testing.T, mutate func(cfg *config.Config)) *rateLimitsRig {
	t.Helper()

	db := testutil.NewTestDB(t)
	cfg := config.DefaultConfig()
	// csrf.Protect requires a 32-byte key at construction time (Load() would
	// derive these from the secret key).
	cfg.Server.JWTKey = make([]byte, 32)
	cfg.Server.CSRFKey = make([]byte, 32)
	mutate(cfg)

	_, pdnsClient := testutil.NewTestPDNSServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if strings.HasSuffix(r.URL.Path, "/zones") {
			w.Write([]byte(`[]`)) // #nosec G104 -- test helper
			return
		}
		w.Write([]byte(`{"id":"localhost"}`)) // #nosec G104 -- test helper
	})

	h := handlers.New(db, pdnsClient, cfg, changePasswordTestTemplates())
	router, cleanup := buildRouter(cfg, db, h, nil)
	t.Cleanup(cleanup)

	rig := &rateLimitsRig{router: router, db: db, cfg: cfg}

	// CSRF bootstrap from the public login page (same path a browser takes).
	w := httptest.NewRecorder()
	router.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/login", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("GET /login: got %d, want 200 (CSRF bootstrap failed)", w.Code)
	}
	for _, c := range w.Result().Cookies() {
		if c.Name == csrfCookieName {
			rig.csrfCookie = c
		}
	}
	if rig.csrfCookie == nil {
		t.Fatal("GET /login did not set the CSRF cookie (_gorilla_csrf)")
	}
	m := csrfTokenInputRe.FindSubmatch(w.Body.Bytes())
	if m == nil {
		t.Fatal("stub login page did not render the gorilla.csrf.Token input")
	}
	rig.csrfToken = html.UnescapeString(string(m[1]))
	return rig
}

// sessionCookie mints a real session JWT for the given user (the Auth
// middleware's revocation/credential-version checks run against the DB).
func (rig *rateLimitsRig) sessionCookie(t *testing.T, userID int64, username, role string) *http.Cookie {
	t.Helper()
	jwt, err := middleware.GenerateToken(&models.User{ID: userID, Username: username, Role: role},
		rig.cfg.Server.JWTKey, time.Duration(rig.cfg.Auth.SessionDurationHours)*time.Hour)
	if err != nil {
		t.Fatalf("mint session token for %s: %v", username, err)
	}
	return &http.Cookie{Name: constants.SessionCookieName, Value: jwt}
}

// postChangePassword drives one POST /change-password through the production
// router with the given session and source address. The wrong current
// password makes the handler answer 400 AFTER the limiters without bumping
// credential_version, so the session stays valid.
func (rig *rateLimitsRig) postChangePassword(session *http.Cookie, remoteAddr string) int {
	form := url.Values{
		"gorilla.csrf.Token": {rig.csrfToken},
		"current_password":   {"WrongPass1!"},
		"new_password":       {"NewPass1!x"},
		"confirm_password":   {"NewPass1!x"},
	}
	r := httptest.NewRequest(http.MethodPost, "/change-password", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.RemoteAddr = remoteAddr
	r.AddCookie(session)
	r.AddCookie(rig.csrfCookie)
	w := httptest.NewRecorder()
	rig.router.ServeHTTP(w, r)
	return w.Code
}

// preExhaustDBBucket seeds the cluster-wide rate_limit_counters bucket for
// key up to limit in BOTH the current and the next fixed minute window (the
// DB limiter derives its window from the clock on every request, so seeding
// both keeps the very next hit over the limit no matter where the wall clock
// falls — the same determinism pattern as
// TestLoginPairRateLimit_CrossIPIsolation).
func preExhaustDBBucket(t *testing.T, db *database.DB, key string, limit int) {
	t.Helper()
	window := time.Now().UTC().Truncate(time.Minute)
	for _, start := range []time.Time{window, window.Add(time.Minute)} {
		for i := 0; i < limit; i++ {
			ok, err := db.HitRateLimit(context.Background(), key, start, limit)
			if err != nil {
				t.Fatalf("seeding bucket %q: %v", key, err)
			}
			if !ok {
				t.Fatalf("seeding bucket %q: hit %d rejected within limit %d", key, i+1, limit)
			}
		}
	}
}

// assertBucketSum pins the cluster-wide counter total for one canonical
// bucket key, summed across ALL windows (the DB limiter derives its window
// from the wall clock, so a run straddling a minute boundary splits the hits
// over two rows — the total is what matters). With the in-process limiter
// honouring the configured ceiling, the over-limit request never reaches the
// DB mirror and the sum stays at the number of admitted requests; a
// mirror-only wiring lets that request through to the DB — which increments
// the counter BEFORE rejecting — and the sum comes out one higher. The
// status code alone cannot tell the two apart (both answer 429), so the
// in-process wiring tests assert this sum.
func assertBucketSum(t *testing.T, db *database.DB, key string, want int) {
	t.Helper()
	var sum int
	if err := db.QueryRowContext(context.Background(),
		`SELECT COALESCE(SUM(hits), 0) FROM rate_limit_counters WHERE bucket_key = ?`, key,
	).Scan(&sum); err != nil {
		t.Fatalf("sum rate_limit_counters for %q: %v", key, err)
	}
	if sum != want {
		t.Errorf("rate_limit_counters sum for %q = %d, want exactly %d (the in-process limiter must stop the over-limit request BEFORE the DB mirror increments it)",
			key, sum, want)
	}
}

// TestBuildRouter_RateLimitsCustom locks the wiring of the rate_limits
// config section into the production router: every limiter family must draw
// its ceiling from cfg.RateLimits — the in-process limiters AND their
// cluster-wide DB mirrors — not from the pre-feature hardcoded literals.
// Each subtest lowers ONE field and drives the real router, and each
// mirrored family gets a PAIR of subtests because neither half alone
// isolates both constructors:
//   - the DB-mirror subtest pre-exhausts the canonical rate_limit_counters
//     bucket BEFORE any HTTP request: an in-process limiter with a fresh
//     budget lets that first request through to the mirror, and a mirror
//     still wired to the old default (5/30) lets it through too — only a
//     mirror honouring the configured value answers 429.
//   - the in-process subtest pre-seeds nothing: requests 1-2 reach the
//     handler and request 3 must 429, with the cluster-wide bucket sum
//     pinned at EXACTLY 2 — a mirror-only wiring (in-process left at the
//     old default) also answers 429 on request 3, but only because the
//     request reached the DB mirror and incremented it to 3 first.
//
// Fresh source IPs per subtest keep the buckets independent.
func TestBuildRouter_RateLimitsCustom(t *testing.T) {
	// Per-key API ceiling: the post-auth apiLimiter must honour
	// rate_limits.api_per_key_per_minute. Only the per-key field is lowered,
	// so the per-IP pre-auth gate (default 300) cannot be what trips.
	t.Run("api per-key ceiling", func(t *testing.T) {
		rig := setupRateLimitsRig(t, func(cfg *config.Config) {
			cfg.RateLimits.APIPerKeyPerMinute = 2
		})
		adminID := testutil.SeedTestUser(t, rig.db, "ratelimitadmin", "CorrectPass1!", "admin", true)
		testutil.SeedTestAPIKey(t, rig.db, adminID, "rate-limits-custom-key", nil)

		get := func() int {
			r := httptest.NewRequest(http.MethodGet, "/api/v1/zones", nil)
			r.RemoteAddr = "203.0.113.30:1234"
			r.Header.Set("X-API-Key", "rate-limits-custom-key")
			w := httptest.NewRecorder()
			rig.router.ServeHTTP(w, r)
			return w.Code
		}
		for i := 0; i < 2; i++ {
			if code := get(); code != http.StatusOK {
				t.Fatalf("authenticated request %d: got %d, want 200 (within the configured per-key budget)", i+1, code)
			}
		}
		if code := get(); code != http.StatusTooManyRequests {
			t.Fatalf("request 3 with api_per_key_per_minute=2: got %d, want 429 (apiLimiter not wired to rate_limits.api_per_key_per_minute)", code)
		}
	})

	// Per-IP API ceiling: the pre-auth apiIPLimiter must honour
	// rate_limits.api_per_ip_per_minute and trip BEFORE APIKeyAuth — the
	// third keyless request gets 429, not the 401 an auth-stage refusal
	// produces.
	t.Run("api per-IP pre-auth gate", func(t *testing.T) {
		rig := setupRateLimitsRig(t, func(cfg *config.Config) {
			cfg.RateLimits.APIPerIPPerMinute = 2
		})
		get := func() int {
			r := httptest.NewRequest(http.MethodGet, "/api/v1/zones", nil)
			r.RemoteAddr = "203.0.113.40:1234"
			w := httptest.NewRecorder()
			rig.router.ServeHTTP(w, r)
			return w.Code
		}
		for i := 0; i < 2; i++ {
			if code := get(); code != http.StatusUnauthorized {
				t.Fatalf("keyless request %d: got %d, want 401 (past the IP gate, refused by APIKeyAuth)", i+1, code)
			}
		}
		if code := get(); code != http.StatusTooManyRequests {
			t.Fatalf("keyless request 3 with api_per_ip_per_minute=2: got %d, want 429 (apiIPLimiter not wired to rate_limits.api_per_ip_per_minute, or wired after auth)", code)
		}
	})

	// Readiness ceiling: /health/ready must honour
	// rate_limits.health_ready_per_minute (the removed
	// healthReadyRateLimitPerMinute const's replacement), driven through
	// buildRouter rather than a standalone limiter.
	t.Run("health ready ceiling", func(t *testing.T) {
		rig := setupRateLimitsRig(t, func(cfg *config.Config) {
			cfg.RateLimits.HealthReadyPerMinute = 1
		})
		get := func() int {
			r := httptest.NewRequest(http.MethodGet, "/health/ready", nil)
			r.RemoteAddr = "203.0.113.50:1234"
			w := httptest.NewRecorder()
			rig.router.ServeHTTP(w, r)
			return w.Code
		}
		if code := get(); code != http.StatusOK {
			t.Fatalf("first /health/ready: got %d, want 200 (DB ping + mock PDNS probe are healthy)", code)
		}
		if code := get(); code != http.StatusTooManyRequests {
			t.Fatalf("second /health/ready with health_ready_per_minute=1: got %d, want 429 (healthLimiter not wired to rate_limits.health_ready_per_minute)", code)
		}
	})

	// DB mirror, login per-IP family: canonical bucket "login:ip:<ip>" (see
	// loginIPKey), pre-exhausted at the configured limit of 2.
	t.Run("login per-IP DB mirror", func(t *testing.T) {
		rig := setupRateLimitsRig(t, func(cfg *config.Config) {
			cfg.RateLimits.LoginPerIPPerMinute = 2
		})
		testutil.SeedTestUser(t, rig.db, "alice", "CorrectPass1!", "user", true)
		const ip = "203.0.113.60:4444"
		form := url.Values{
			"gorilla.csrf.Token": {rig.csrfToken},
			"username":           {"alice"},
			"password":           {"WrongPass1!"},
		}
		r := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.RemoteAddr = ip
		r.AddCookie(rig.csrfCookie)
		preExhaustDBBucket(t, rig.db, loginIPKey(r), 2)

		w := httptest.NewRecorder()
		rig.router.ServeHTTP(w, r)
		if w.Code != http.StatusTooManyRequests {
			t.Fatalf("first POST /login with pre-exhausted cluster bucket: got %d, want 429 (dbLoginIPLimiter not wired to rate_limits.login_per_ip_per_minute)", w.Code)
		}
	})

	// In-process, login per-IP family: nothing is pre-seeded, so attempts
	// 1-2 must reach the handler (303 on the failed login) and attempt 3
	// must die at the in-process loginLimiter. The 429 alone cannot prove
	// that — a mirror-only wiring also answers 429 on attempt 3 — so the
	// cluster-wide bucket sum must stay at EXACTLY 2: attempt 3 dying before
	// the DB mirror is the only way the sum does not become 3.
	t.Run("login per-IP in-process", func(t *testing.T) {
		rig := setupRateLimitsRig(t, func(cfg *config.Config) {
			cfg.RateLimits.LoginPerIPPerMinute = 2
		})
		testutil.SeedTestUser(t, rig.db, "alice", "CorrectPass1!", "user", true)
		const ip = "203.0.113.61:4444"
		post := func() int {
			form := url.Values{
				"gorilla.csrf.Token": {rig.csrfToken},
				"username":           {"alice"},
				"password":           {"WrongPass1!"},
			}
			r := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(form.Encode()))
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			r.RemoteAddr = ip
			r.AddCookie(rig.csrfCookie)
			w := httptest.NewRecorder()
			rig.router.ServeHTTP(w, r)
			return w.Code
		}
		for i := 0; i < 2; i++ {
			if code := post(); code != http.StatusSeeOther {
				t.Fatalf("login attempt %d: got %d, want 303 (failed login reaches the handler while the configured budget lasts)", i+1, code)
			}
		}
		if code := post(); code != http.StatusTooManyRequests {
			t.Fatalf("login attempt 3 with login_per_ip_per_minute=2: got %d, want 429 (loginLimiter not wired to rate_limits.login_per_ip_per_minute)", code)
		}
		assertBucketSum(t, rig.db, loginIPKey(newLoginRequest("", ip)), 2)
	})

	// DB mirror, change-password pair family: canonical bucket
	// "chpw:pair:<len>:<user>|<ip>" (see changePasswordUserIPKey; the user
	// half comes from the session context at request time).
	t.Run("change-password pair DB mirror", func(t *testing.T) {
		rig := setupRateLimitsRig(t, func(cfg *config.Config) {
			cfg.RateLimits.ChangePasswordPairPerMinute = 2
		})
		aliceID := testutil.SeedTestUser(t, rig.db, "alice", "CorrectPass1!", "user", true)
		session := rig.sessionCookie(t, aliceID, "alice", "user")
		const ip = "203.0.113.70:4444"
		key := changePasswordUserIPKey(newChangePasswordRequest(&models.User{Username: "alice"}, ip))
		preExhaustDBBucket(t, rig.db, key, 2)

		if code := rig.postChangePassword(session, ip); code != http.StatusTooManyRequests {
			t.Fatalf("first POST /change-password with pre-exhausted pair bucket: got %d, want 429 (dbChpwPairLimiter not wired to rate_limits.change_password_pair_per_minute)", code)
		}
	})

	// In-process, change-password pair family: attempts 1-2 reach the
	// handler (400 on the wrong current password), attempt 3 must die at the
	// in-process chpwPairLimiter — proven by the pair bucket sum staying at
	// EXACTLY 2 (see the login per-IP in-process subtest for the rationale).
	t.Run("change-password pair in-process", func(t *testing.T) {
		rig := setupRateLimitsRig(t, func(cfg *config.Config) {
			cfg.RateLimits.ChangePasswordPairPerMinute = 2
		})
		aliceID := testutil.SeedTestUser(t, rig.db, "alice", "CorrectPass1!", "user", true)
		session := rig.sessionCookie(t, aliceID, "alice", "user")
		const ip = "203.0.113.71:4444"
		for i := 0; i < 2; i++ {
			if code := rig.postChangePassword(session, ip); code != http.StatusBadRequest {
				t.Fatalf("change-password attempt %d: got %d, want 400 (wrong current password reaches the handler while the configured budget lasts)", i+1, code)
			}
		}
		if code := rig.postChangePassword(session, ip); code != http.StatusTooManyRequests {
			t.Fatalf("change-password attempt 3 with change_password_pair_per_minute=2: got %d, want 429 (chpwPairLimiter not wired to rate_limits.change_password_pair_per_minute)", code)
		}
		assertBucketSum(t, rig.db, changePasswordUserIPKey(newChangePasswordRequest(&models.User{Username: "alice"}, ip)), 2)
	})

	// DB mirror, change-password global user family: canonical bucket
	// "chpw:user:<user>" (see changePasswordUserGlobalKey). The pair limiters
	// keep their default (5) here, so the request reaches the user family.
	t.Run("change-password user DB mirror", func(t *testing.T) {
		rig := setupRateLimitsRig(t, func(cfg *config.Config) {
			cfg.RateLimits.ChangePasswordUserPerMinute = 2
		})
		aliceID := testutil.SeedTestUser(t, rig.db, "alice", "CorrectPass1!", "user", true)
		session := rig.sessionCookie(t, aliceID, "alice", "user")
		const ip = "203.0.113.80:4444"
		key := changePasswordUserGlobalKey(newChangePasswordRequest(&models.User{Username: "alice"}, ip))
		preExhaustDBBucket(t, rig.db, key, 2)

		if code := rig.postChangePassword(session, ip); code != http.StatusTooManyRequests {
			t.Fatalf("first POST /change-password with pre-exhausted global user bucket: got %d, want 429 (dbChpwUserLimiter not wired to rate_limits.change_password_user_per_minute)", code)
		}
	})

	// In-process, change-password global user family: attempts 1-2 reach the
	// handler (400), attempt 3 must die at the in-process chpwUserLimiter —
	// proven by the global user bucket sum staying at EXACTLY 2. The pair
	// limiters keep their default (5), so they admit all three attempts and
	// cannot be what trips.
	t.Run("change-password user in-process", func(t *testing.T) {
		rig := setupRateLimitsRig(t, func(cfg *config.Config) {
			cfg.RateLimits.ChangePasswordUserPerMinute = 2
		})
		aliceID := testutil.SeedTestUser(t, rig.db, "alice", "CorrectPass1!", "user", true)
		session := rig.sessionCookie(t, aliceID, "alice", "user")
		const ip = "203.0.113.81:4444"
		for i := 0; i < 2; i++ {
			if code := rig.postChangePassword(session, ip); code != http.StatusBadRequest {
				t.Fatalf("change-password attempt %d: got %d, want 400 (wrong current password reaches the handler while the configured budget lasts)", i+1, code)
			}
		}
		if code := rig.postChangePassword(session, ip); code != http.StatusTooManyRequests {
			t.Fatalf("change-password attempt 3 with change_password_user_per_minute=2: got %d, want 429 (chpwUserLimiter not wired to rate_limits.change_password_user_per_minute)", code)
		}
		assertBucketSum(t, rig.db, changePasswordUserGlobalKey(newChangePasswordRequest(&models.User{Username: "alice"}, ip)), 2)
	})

	// DB mirror, SSO per-IP family: canonical bucket "sso:ip:<ip>" (see
	// ssoIPKey). OIDC is unconfigured, so the handler's disabled no-op (303)
	// is the "mirror let it through" signal; only 429 proves the wiring.
	t.Run("sso per-IP DB mirror", func(t *testing.T) {
		rig := setupRateLimitsRig(t, func(cfg *config.Config) {
			cfg.RateLimits.SSOPerIPPerMinute = 2
		})
		const ip = "203.0.113.90:4444"
		preExhaustDBBucket(t, rig.db, ssoIPKey(newSSORequest(ip)), 2)

		w := httptest.NewRecorder()
		rig.router.ServeHTTP(w, newSSORequest(ip))
		if w.Code != http.StatusTooManyRequests {
			t.Fatalf("first GET /auth/oidc/{provider}/login with pre-exhausted cluster bucket: got %d, want 429 (dbSsoIPLimiter not wired to rate_limits.sso_per_ip_per_minute)", w.Code)
		}
	})

	// In-process, SSO per-IP family: hits 1-2 reach the handler (303, the
	// disabled-OIDC no-op), hit 3 must die at the in-process ssoIPLimiter —
	// proven by the SSO bucket sum staying at EXACTLY 2 (see the login
	// per-IP in-process subtest for the rationale).
	t.Run("sso per-IP in-process", func(t *testing.T) {
		rig := setupRateLimitsRig(t, func(cfg *config.Config) {
			cfg.RateLimits.SSOPerIPPerMinute = 2
		})
		const ip = "203.0.113.91:4444"
		get := func() int {
			w := httptest.NewRecorder()
			rig.router.ServeHTTP(w, newSSORequest(ip))
			return w.Code
		}
		for i := 0; i < 2; i++ {
			if code := get(); code != http.StatusSeeOther {
				t.Fatalf("SSO login hit %d: got %d, want 303 (disabled-OIDC no-op reaches the handler while the configured budget lasts)", i+1, code)
			}
		}
		if code := get(); code != http.StatusTooManyRequests {
			t.Fatalf("SSO login hit 3 with sso_per_ip_per_minute=2: got %d, want 429 (ssoIPLimiter not wired to rate_limits.sso_per_ip_per_minute)", code)
		}
		assertBucketSum(t, rig.db, ssoIPKey(newSSORequest(ip)), 2)
	})
}
