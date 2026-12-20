package cmd

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/babykart/gozone/internal/config"
	versionpkg "github.com/babykart/gozone/internal/version"
)

// executeServer builds a fresh root command and runs `gozone server` with
// the given args, returning the resulting error. Each call gets its own
// command tree so flag state is never shared between tests.
func executeServer(args ...string) error {
	cmd := newRootCmd()
	cmd.SetArgs(append([]string{"server"}, args...))
	return cmd.Execute()
}

func TestRun_InvalidDatabaseDriver(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	cfg := `
database:
  driver: unsupported
  dsn: ""
`
	if err := os.WriteFile(cfgPath, []byte(cfg), 0600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	err := executeServer("--config", cfgPath)
	if err == nil {
		t.Fatal("expected error for unsupported database driver")
	}
	if !strings.Contains(err.Error(), "unsupported database driver") {
		t.Errorf("expected unsupported database driver error, got: %v", err)
	}
}

func TestRun_InvalidYAML(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(cfgPath, []byte("not: [ valid yaml"), 0600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	err := executeServer("--config", cfgPath)
	if err == nil {
		t.Fatal("expected error for invalid YAML")
	}
}

func TestRun_InvalidFlag(t *testing.T) {
	if err := executeServer("--unknown-flag"); err == nil {
		t.Fatal("expected error for invalid flag")
	}
}

// TestRun_InvalidTrustedProxies pins the fail mode for a malformed
// server.trusted_proxies entry (a bare IP without "/"): a clean startup error
// with actionable guidance, not a netip.MustParsePrefix panic. The
// validation runs before the database is opened, so nothing half-starts.
func TestRun_InvalidTrustedProxies(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	cfg := `
server:
  host: 127.0.0.1
  port: 8080
  secret_key: 0123456789abcdef0123456789abcdef
  trusted_proxies:
    - 10.0.0.1
database:
  driver: sqlite3
  dsn: ":memory:"
`
	if err := os.WriteFile(cfgPath, []byte(cfg), 0600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	err := executeServer("--config", cfgPath)
	if err == nil {
		t.Fatal("expected error for bare-IP trusted_proxies entry")
	}
	if !strings.Contains(err.Error(), "trusted_proxies") || !strings.Contains(err.Error(), "10.0.0.1") {
		t.Errorf("error should name the setting and the offending entry, got: %v", err)
	}
	if !strings.Contains(err.Error(), "/32") {
		t.Errorf("error should suggest the /32 form for the operator, got: %v", err)
	}
}

// TestRootVersionUsesResolved pins that the built-in --version flag reports
// the version resolved through internal/version (ldflags, falling back to
// the embedded VCS metadata) — the same value as `gozone version`. It used
// to print the raw ldflags variable, so a `go install` binary (no ldflags)
// answered "dev" while the version subcommand reported a real commit.
func TestRootVersionUsesResolved(t *testing.T) {
	want := versionpkg.Resolve(version, commit, buildDate).Version
	root := newRootCmd()
	if root.Version != want {
		t.Errorf("rootCmd.Version = %q, want the resolved %q", root.Version, want)
	}

	// The --version output must carry the resolved version too.
	var out strings.Builder
	root.SetOut(&out)
	root.SetArgs([]string{"--version"})
	if err := root.Execute(); err != nil {
		t.Fatalf("execute --version: %v", err)
	}
	if !strings.Contains(out.String(), want) {
		t.Errorf("--version output %q must contain the resolved version %q", out.String(), want)
	}
}

func TestStartPeriodicJob(t *testing.T) {
	// Deterministic synchronization instead of fixed sleeps: the old 20/80 ms
	// sleeps raced the 50 ms ticker and flaked under -race. The job signals
	// every run; the test waits for the immediate run and then the first
	// tick, each with a generous timeout that only fires on a real failure.
	ran := make(chan struct{}, 8)
	job := func(ctx context.Context) error {
		ran <- struct{}{}
		return nil
	}

	stop := startPeriodicJob(context.Background(), "test job", 10*time.Millisecond, time.Second, job)
	defer stop()

	waitRuns := func(n int) {
		for i := 0; i < n; i++ {
			select {
			case <-ran:
			case <-time.After(5 * time.Second):
				t.Fatalf("timed out waiting for periodic job run %d of %d", i+1, n)
			}
		}
	}

	waitRuns(1) // the immediate startup run
	waitRuns(1) // the first ticker-driven run
}

// TestStartPeriodicJob_StopWaitsForInFlightRun pins the WaitGroup semantics:
// stop() returns only after an in-flight invocation has finished (its context
// is canceled first, so a context-aware job aborts promptly). Without the
// wait, a deferred db.Close() could race a purge that was still executing.
func TestStartPeriodicJob_StopWaitsForInFlightRun(t *testing.T) {
	started := make(chan struct{})
	var finished atomic.Bool
	job := func(ctx context.Context) error {
		close(started)
		<-ctx.Done() // a context-aware job aborts on stop
		finished.Store(true)
		return nil
	}

	stop := startPeriodicJob(context.Background(), "blocking job", time.Hour, time.Minute, job)
	<-started

	stopped := make(chan struct{})
	go func() {
		stop()
		close(stopped)
	}()
	// Give stop() a moment to misbehave (returning before the job finished).
	time.Sleep(20 * time.Millisecond)
	select {
	case <-stopped:
		if !finished.Load() {
			t.Fatal("stop() returned while the in-flight job was still running")
		}
	default:
	}

	<-stopped
	if !finished.Load() {
		t.Error("stop() must wait for the in-flight job to finish")
	}
}

// TestInFlightGate exercises the admission gate and the bounded drain
// together: while the wrapped handler is blocked, waitDrained times out; once
// the handler returns, its deferred wg.Done() has already run (ServeHTTP has
// returned), so the drain completes. After closeGate, new admissions are
// refused (the inner handler never runs) and the drain stays exact.
func TestInFlightGate(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	served := make(chan struct{})
	var invocations atomic.Int64
	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		invocations.Add(1)
		close(started)
		<-release
		w.WriteHeader(http.StatusNoContent)
	})

	gate := &inFlightGate{}
	h := gate.handler(inner)
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rec := httptest.NewRecorder()

	go func() {
		defer close(served)
		h.ServeHTTP(rec, req)
	}()

	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for wrapped handler to start")
	}

	if gate.waitDrained(50 * time.Millisecond) {
		t.Fatal("waitDrained returned true while the handler was still blocked")
	}
	select {
	case <-served:
		t.Fatal("handler returned before release was closed")
	default:
	}

	close(release)
	select {
	case <-served:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for wrapped handler to return")
	}

	if !gate.waitDrained(time.Second) {
		t.Fatal("waitDrained returned false after the handler completed")
	}
	if rec.Code != http.StatusNoContent {
		t.Errorf("wrapped handler status = %d, want %d", rec.Code, http.StatusNoContent)
	}

	// Admission closes: a request arriving after closeGate must not reach
	// the business handler nor Add to the counter (WaitGroup misuse guard),
	// and the drain stays exact.
	gate.closeGate()
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req)
	if n := invocations.Load(); n != 1 {
		t.Errorf("inner handler invocations = %d, want 1 (a gated-out request must not reach it)", n)
	}
	if !gate.waitDrained(50 * time.Millisecond) {
		t.Fatal("waitDrained must complete immediately after closeGate refused a late request")
	}
}

// TestInFlightGateDrainOutcomes covers the three drain outcomes: an
// already-drained gate returns true immediately, a gate released inside the
// window waits and returns true, and a wedged handler returns false once the
// bound expires.
func TestInFlightGateDrainOutcomes(t *testing.T) {
	t.Run("already drained", func(t *testing.T) {
		gate := &inFlightGate{}
		if !gate.waitDrained(time.Second) {
			t.Fatal("waitDrained on a zero counter must return true")
		}
	})

	t.Run("released within timeout", func(t *testing.T) {
		started := make(chan struct{})
		release := make(chan struct{})
		inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			close(started)
			<-release
		})
		gate := &inFlightGate{}
		h := gate.handler(inner)
		go h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil))
		select {
		case <-started:
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for wrapped handler to start")
		}
		gate.closeGate()

		const delay = 50 * time.Millisecond
		timer := time.AfterFunc(delay, func() { close(release) })
		t.Cleanup(func() { timer.Stop() })

		start := time.Now()
		if !gate.waitDrained(5 * time.Second) {
			t.Fatal("waitDrained returned false before a releasable handler finished")
		}
		if elapsed := time.Since(start); elapsed < delay {
			t.Errorf("waitDrained returned after %v, want at least %v", elapsed, delay)
		}
	})

	t.Run("wedged handler hits timeout", func(t *testing.T) {
		started := make(chan struct{})
		release := make(chan struct{})
		inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			close(started)
			<-release
		})
		gate := &inFlightGate{}
		h := gate.handler(inner)
		go h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil))
		select {
		case <-started:
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for wrapped handler to start")
		}

		const timeout = 100 * time.Millisecond
		start := time.Now()
		if gate.waitDrained(timeout) {
			t.Fatal("waitDrained returned true for a handler that never finished")
		}
		if elapsed := time.Since(start); elapsed < timeout {
			t.Errorf("waitDrained returned after %v, want at least the %v timeout", elapsed, timeout)
		}
		close(release)
	})
}

// freePort reserves an ephemeral TCP port on the loopback interface and
// returns its number. The listener is released before the caller can bind it,
// which is a (small, test-acceptable) TOCTOU race against other processes.
func freePort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve port: %v", err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

// waitForHealthy polls the liveness endpoint until it answers 200 or the
// timeout elapses. runServer binds its listener asynchronously from the test's
// point of view, so the first requests may hit a closed port.
func waitForHealthy(t *testing.T, baseURL string) error {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		resp, err := http.Get(baseURL + "/health/live") // #nosec G107 -- fixed test-local URL
		if err == nil {
			io.Copy(io.Discard, resp.Body) // #nosec G104 -- drain for keep-alive reuse
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return nil
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	return fmt.Errorf("server did not become healthy within the timeout at %s", baseURL)
}

// TestRunServer_BootAndGracefulShutdown is the end-to-end wiring test: it
// boots the real `gozone server` stack (config load → DB migrate+seed →
// template parsing → router with the full middleware chain → HTTP listener),
// exercises one endpoint per routing branch, then delivers SIGTERM and asserts
// runServer drains and returns nil. This is the coverage the per-component
// unit tests cannot give: the middleware ORDER, the route table assembly, the
// limiter construction and the shutdown sequencing are only exercised by the
// composed wiring itself.
func TestRunServer_BootAndGracefulShutdown(t *testing.T) {
	dir := t.TempDir()
	port := freePort(t)
	cfgPath := filepath.Join(dir, "config.yaml")
	cfgYAML := fmt.Sprintf(`
server:
  host: 127.0.0.1
  port: %d
  secret_key: integration-test-secret-key-0123456789ab
database:
  driver: sqlite3
  dsn: %s
powerdns:
  api_url: http://127.0.0.1:1
  api_key: test
logging:
  level: warn
`, port, filepath.ToSlash(filepath.Join(dir, "gozone.db")))
	if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatalf("load config: %v", err)
	}

	// runServer blocks until shutdown completes; run it off-thread and
	// collect its return value.
	type result struct {
		err error
	}
	done := make(chan result, 1)
	go func() {
		done <- result{err: runServer(cfg)}
	}()

	baseURL := fmt.Sprintf("http://127.0.0.1:%d", port)
	if err := waitForHealthy(t, baseURL); err != nil {
		t.Fatal(err)
	}

	client := &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}

	// Full middleware chain reaches the login page and the security headers
	// are applied (clientIP → logger → compress → httpsResolver →
	// SecurityHeaders → CSRF → LoginPage).
	resp, err := client.Get(baseURL + "/login") // #nosec G107 -- fixed test-local URL
	if err != nil {
		t.Fatalf("GET /login: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /login: expected 200, got %d", resp.StatusCode)
	}
	if resp.Header.Get("X-Content-Type-Options") != "nosniff" {
		t.Error("security headers missing from the /login response (middleware chain not applied)")
	}
	if !strings.Contains(string(body), `name="gorilla.csrf.Token"`) {
		t.Error("login page missing the CSRF token input (CSRF middleware not applied)")
	}

	// Unauthenticated web request redirects to /login (auth middleware).
	resp, err = client.Get(baseURL + "/dashboard") // #nosec G107 -- fixed test-local URL
	if err != nil {
		t.Fatalf("GET /dashboard: %v", err)
	}
	io.Copy(io.Discard, resp.Body) // #nosec G104
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/login" {
		t.Errorf("unauthenticated /dashboard: expected 303 to /login, got %d -> %q", resp.StatusCode, resp.Header.Get("Location"))
	}

	// API branch: API-key auth rejects anonymous callers with 401 (the
	// pre-auth IP limiter must not interfere at this volume).
	resp, err = client.Get(baseURL + "/api/v1/zones") // #nosec G107 -- fixed test-local URL
	if err != nil {
		t.Fatalf("GET /api/v1/zones: %v", err)
	}
	io.Copy(io.Discard, resp.Body) // #nosec G104
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("anonymous /api/v1/zones: expected 401, got %d", resp.StatusCode)
	}

	// Static files are served with cache-busting headers.
	resp, err = client.Get(baseURL + "/static/css/style.css") // #nosec G107 -- fixed test-local URL
	if err != nil {
		t.Fatalf("GET /static/css/style.css: %v", err)
	}
	io.Copy(io.Discard, resp.Body) // #nosec G104
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("static asset: expected 200, got %d", resp.StatusCode)
	}
	if cc := resp.Header.Get("Cache-Control"); cc != "public, max-age=86400" {
		t.Errorf("static asset Cache-Control: got %q", cc)
	}

	// Graceful shutdown: deliver SIGTERM to ourselves (runServer's signal
	// watcher catches it, drains the listener, and returns nil).
	if err := syscall.Kill(os.Getpid(), syscall.SIGTERM); err != nil {
		t.Fatalf("send SIGTERM: %v", err)
	}
	select {
	case r := <-done:
		if r.err != nil {
			t.Fatalf("runServer returned error after shutdown: %v", r.err)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("runServer did not return within 20s of SIGTERM (shutdown hang)")
	}
}
