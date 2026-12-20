// Package cmd holds the GoZone command-line tree (Cobra) and the HTTP
// server bootstrap. The server is started by the `gozone server` command;
// runServer loads config, seeds the admin user, wires the handler and
// serves with graceful shutdown. The wiring helpers live in sibling files:
// routes.go (admin route table), router.go (the production routing table
// and its middleware stack, extracted so tests can walk the real router),
// templates.go (embedded template set), csrf.go (CSRF cookie Secure
// rewriting), middleware.go (logging and proxy-gated IP/HTTPS resolvers),
// ratelimit.go (rate-limit keys and ceilings) and static.go (static file
// serving).
package cmd

import (
	"context"
	"fmt"
	"mime"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"sync"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/babykart/gozone/internal/config"
	"github.com/babykart/gozone/internal/database"
	"github.com/babykart/gozone/internal/handlers"
	"github.com/babykart/gozone/internal/logger"
	"github.com/babykart/gozone/internal/oidc"
	"github.com/babykart/gozone/internal/pdns"
	versionpkg "github.com/babykart/gozone/internal/version"
)

// newServerCmd builds the `gozone server` command, which starts the HTTP
// server. It is the primary process run by the container (see Dockerfile
// CMD).
func newServerCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:           "server",
		Short:         "Start the HTTP server",
		Long:          "Starts the GoZone HTTP server (the PowerDNS admin interface). This is the primary process run by the container.",
		SilenceErrors: true,
		SilenceUsage:  true,
		RunE: func(c *cobra.Command, args []string) error {
			cfg, err := loadConfig(c)
			if err != nil {
				return err
			}
			return runServer(cfg)
		},
	}
	return cmd
}

func runServer(cfg *config.Config) error {
	// Initialize structured logging with the configured level before the
	// first log line so startup messages honor it (e.g. suppressed at warn).
	logger.Init(cfg.Logging.Level)

	logger.Info("starting PowerDNS Admin interface")

	// Validate server.trusted_proxies before anything else starts: a
	// malformed entry (a bare IP without "/") previously panicked deep inside
	// netip.MustParsePrefix; a clean, actionable startup error is the right
	// fail mode for an operator typo.
	trustedPrefixes, err := config.ParseTrustedProxies(cfg.Server.TrustedProxies)
	if err != nil {
		return fmt.Errorf("invalid server.trusted_proxies: %w", err)
	}

	// Ensure .ico files are served with the correct MIME type
	if err := mime.AddExtensionType(".ico", "image/x-icon"); err != nil {
		logger.Warn("failed to register favicon MIME type", "error", err)
	}

	// Open database
	db, err := database.New(&cfg.Database)
	if err != nil {
		return fmt.Errorf("open database: %w", err)
	}
	defer db.Close()

	// Create PowerDNS client with read-through cache
	pdnsClient := pdns.NewClient(&cfg.PowerDNS)
	cachedClient := pdns.NewCachedClient(pdnsClient, time.Duration(cfg.PowerDNS.ZoneCacheTTLSeconds)*time.Second)
	defer cachedClient.Close()

	// Periodically purge expired JWT revocation entries so the revoked_tokens
	// table does not grow without bound. Runs once at startup, then hourly until
	// shutdown.
	stopCleanupRevokedTokens := startPeriodicJob(context.Background(), "cleanup revoked tokens", time.Hour, 30*time.Second, func(ctx context.Context) error {
		return db.CleanupRevokedTokens(ctx)
	})
	defer stopCleanupRevokedTokens()

	// Periodically purge stale cluster-wide rate-limit windows (they are one
	// minute wide; anything a few minutes old can never be incremented again)
	// so the rate_limit_counters table does not grow without bound.
	stopPurgeRateLimits := startPeriodicJob(context.Background(), "purge rate limit counters", time.Hour, 30*time.Second, func(ctx context.Context) error {
		_, err := db.PurgeRateLimitCounters(ctx, time.Now().UTC().Add(-15*time.Minute))
		return err
	})
	defer stopPurgeRateLimits()

	// Periodically purge old activity logs based on the configured retention
	// period (default 90 days). Runs once at startup, then daily. A retention
	// period of 0 means "keep forever" and skips the background job entirely.
	// The stop is deferred RIGHT HERE: registering it later (after the admin
	// seed below) meant a seed failure returned without stopping the job,
	// leaving goroutines running against the closing database.
	if cfg.Activity.RetentionDays > 0 {
		stopActivityPurge := startPeriodicJob(context.Background(), "purge activity logs", 24*time.Hour, 5*time.Minute, func(ctx context.Context) error {
			start := time.Now()
			n, err := db.PurgeActivityLogs(ctx, cfg.Activity.RetentionDays, cfg.Activity.BatchSize)
			if err != nil {
				return err
			}
			logger.Info("activity log retention purge completed",
				"deleted", n,
				"duration", time.Since(start).String(),
			)
			return nil
		})
		defer stopActivityPurge()
	}

	// Periodically purge login attempts older than the configured retention
	// window. The retention window must outlast the lockout window so failed
	// attempts remain visible while a user could still be locked out.
	// Stop deferred right here — see the activity-purge note above.
	if cfg.LoginLock.AttemptsRetentionHours > 0 {
		stopLoginAttemptsPurge := startPeriodicJob(context.Background(), "purge login attempts", time.Hour, 30*time.Second, func(ctx context.Context) error {
			start := time.Now()
			n, err := db.PurgeLoginAttempts(ctx, cfg.LoginLock.AttemptsRetentionHours)
			if err != nil {
				return err
			}
			if n > 0 {
				logger.Info("login attempts purge completed",
					"deleted", n,
					"duration", time.Since(start).String(),
				)
			}
			return nil
		})
		defer stopLoginAttemptsPurge()
	}

	// Periodically purge expired SSO ID-token hints (server-side id_token_hint
	// storage for RP-initiated logout) so the sso_id_tokens table does not grow
	// without bound. Runs once at startup, then hourly until shutdown; rows are
	// also deleted at logout. The purge runs whatever `oidc.enabled` says:
	// tokens stored while SSO was active must keep being cleaned after it is
	// disabled, and rows orphaned by a missed logout delete are retention-
	// bounded here either way.
	// Stop deferred right here — see the activity-purge note above.
	stopSSOTokensPurge := startPeriodicJob(context.Background(), "purge expired SSO id tokens", time.Hour, 30*time.Second, func(ctx context.Context) error {
		_, err := db.PurgeExpiredSSOIDTokens(ctx, time.Now().UTC())
		return err
	})
	defer stopSSOTokensPurge()

	// Periodically purge consumed SSO state rows (oidc_consumed_states) so the
	// table does not grow without bound. The opportunistic sweep in the OIDC
	// service only runs after a fresh consumption, so an idle IdP would leave
	// expired rows behind. Runs once at startup, then hourly until shutdown,
	// whatever `oidc.enabled` says: rows stored while SSO was active must keep
	// being cleaned after it is disabled.
	// Stop deferred right here — see the activity-purge note above.
	stopOIDCStatesPurge := startPeriodicJob(context.Background(), "purge expired oidc consumed states", time.Hour, 30*time.Second, func(ctx context.Context) error {
		_, err := db.PurgeExpiredOIDCConsumedStates(ctx, time.Now().UTC())
		return err
	})
	defer stopOIDCStatesPurge()

	// Seed admin user if no users exist
	if err := database.SeedAdminUser(context.Background(), db, cfg); err != nil {
		return fmt.Errorf("seed admin user: %w", err)
	}

	// Parse templates
	tmpl, err := parseTemplates()
	if err != nil {
		return err
	}

	// Create handler
	h := handlers.New(db, cachedClient, cfg, tmpl)
	// Surface the resolved build version in the UI (dashboard). ldflags-injected
	// values win; internal/version falls back to embedded VCS metadata.
	h.Version = versionpkg.Resolve(version, commit, buildDate)

	// Periodically reconcile zone-group grants with the PowerDNS zone list:
	// a zone deleted or renamed directly in PowerDNS leaves its grant rows
	// orphaned otherwise. Skipped when PowerDNS is unreachable (a failed zone
	// list must never look like "all zones gone").
	defer startPeriodicJob(context.Background(), "reconcile group zone grants", time.Hour, time.Minute, func(ctx context.Context) error {
		_, err := h.ReconcileGroupZones(ctx)
		return err
	})()

	// Initialize OpenID Connect / OAuth2 single sign-on. Discovery is best-effort
	// per provider (a temporarily unreachable IdP is skipped, not fatal) and
	// retried in the background until the IdP answers; the returned service is
	// disabled when OIDC is not configured or no provider could be discovered.
	// An enabled configuration is fail-closed: state
	// consumption is DB-backed, so a missing database is a startup error, not a
	// log-and-disable.
	oidcSvc, err := oidc.NewService(context.Background(), cfg, cfg.Server.OIDCStateKey, db)
	if err != nil {
		return fmt.Errorf("initialize oidc: %w", err)
	}
	h.OIDC = oidcSvc
	// Stop the per-provider JWKS background refresh goroutines on shutdown.
	defer oidcSvc.Close()
	if oidcSvc.Enabled() {
		logger.Info("oidc single sign-on enabled")
	}

	// Seed built-in zone templates
	if err := h.SeedBuiltinTemplates(); err != nil {
		return fmt.Errorf("seed builtin templates: %w", err)
	}

	// Assemble the production routing table (see router.go). Extracted from
	// runServer so tests can walk the REAL router and lock routing
	// invariants on it. The returned cleanup stops the limiter and session
	// tracker goroutines; LIFO-wise it runs before db.Close on shutdown.
	router, stopRouter := buildRouter(cfg, db, h, trustedPrefixes)
	defer stopRouter()

	// Start server
	addr := net.JoinHostPort(cfg.Server.Host, strconv.Itoa(cfg.Server.Port))

	// Graceful shutdown
	inFlight := &inFlightGate{}
	handler := inFlight.handler(router)
	srv := &http.Server{
		Addr:    addr,
		Handler: handler,

		ReadTimeout: 15 * time.Second,
		// WriteTimeout bounds response writing, not handler execution: it
		// does not cancel the request context when it expires. 60s covers the
		// normal contended-write budget (10s zone-lock wait + 30s PowerDNS
		// client timeout + 5s detached audit write) where 15s truncated the
		// response while the write was still in flight; multi-call operations
		// (e.g. large imports) can still exceed it. Forced-shutdown drain is
		// unaffected — it is bounded separately by shutdown_timeout_seconds.
		WriteTimeout: 60 * time.Second,
		IdleTimeout:  60 * time.Second,
		// Explicit bound on the request header bytes. Go's
		// default is http.DefaultMaxHeaderBytes (1 MiB), which is correct for
		// this app; setting it explicitly documents the limit rather than
		// relying on an implicit zero → default fallback, and pins it if a
		// future Go release ever changed the default.
		MaxHeaderBytes: http.DefaultMaxHeaderBytes,
	}

	// Bind the listener BEFORE starting the signal-watcher goroutine so a
	// port-in-use error returns cleanly without leaking the goroutine and
	// its signal.Notify registration. ListenAndServe would bind and
	// serve in one blocking call, making the leak unavoidable on bind
	// failure because the goroutine is already running by the time the
	// error surfaces.
	listener, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("server failed: %w", err)
	}

	shutdownDone := make(chan struct{})
	go func() {
		sigCh := make(chan os.Signal, 1)
		signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
		defer signal.Stop(sigCh)
		<-sigCh
		logger.Info("shutting down")
		// A second signal force-exits: an operator pressing Ctrl-C twice
		// wants out NOW, not after a stuck drain or a slow deferred cleanup.
		go func() {
			<-sigCh
			logger.Warn("second shutdown signal received; forcing exit")
			os.Exit(130) // 128 + SIGINT
		}()
		ctx, cancel := context.WithTimeout(context.Background(),
			time.Duration(cfg.Server.ShutdownTimeoutSeconds)*time.Second)
		defer cancel()
		if err := srv.Shutdown(ctx); err != nil {
			// The graceful drain expired. srv.Close() severs the remaining
			// connections, but does NOT wait for their handlers to return:
			// close the admission gate first (no request can enter the
			// tracked region anymore) and wait (bounded) so deferred cleanup
			// does not close the database underneath handlers that are still
			// finishing — a handler whose PowerDNS write already applied
			// must still land its audit row. The healthy path needs no
			// extra wait: Shutdown already waited.
			logger.Error("shutdown timed out; force-closing remaining connections", "error", err)
			if cerr := srv.Close(); cerr != nil {
				logger.Error("force close failed", "error", cerr)
			}
			inFlight.closeGate()
			if !inFlight.waitDrained(time.Duration(cfg.Server.ShutdownTimeoutSeconds) * time.Second) {
				logger.Warn("in-flight handlers still running after the drain window; proceeding with cleanup")
			}
		}
		close(shutdownDone)
	}()

	logger.Info("server starting", "addr", addr)
	if err := srv.Serve(listener); err != nil && err != http.ErrServerClosed {
		return fmt.Errorf("server failed: %w", err)
	}
	// Serve returns ErrServerClosed as soon as Shutdown begins; wait for the
	// drain (including the bounded forced-close in-flight window when the
	// graceful shutdown timed out) before returning so deferred cleanup
	// (db.Close, etc.) runs after requests drained or the drain window
	// expired — never under a handler whose response is still being written.
	<-shutdownDone
	logger.Info("server stopped")
	return nil
}

// inFlightGate admits requests into the tracked region and counts them so a
// forced shutdown can wait (bounded) for severed-connection handlers to
// finish before the deferred database close runs. Admission is synchronized:
// net/http's own shutdown check runs before this tracker, so a request can
// pass that check and then be descheduled before reaching the handler —
// without the gate, that request would run wg.Add after the drain observed
// an empty counter (WaitGroup misuse), and cleanup would miss it. Once
// closeGate has run, admission refuses new requests and no Add can happen,
// so waitDrained is exact.
type inFlightGate struct {
	mu     sync.Mutex
	closed bool
	wg     sync.WaitGroup
}

// handler wraps next with admission tracking. A request refused by a closed
// gate returns an empty response: its connection was severed by srv.Close()
// and is being torn down anyway.
func (g *inFlightGate) handler(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		g.mu.Lock()
		if g.closed {
			g.mu.Unlock()
			return
		}
		g.wg.Add(1)
		g.mu.Unlock()
		defer g.wg.Done()
		next.ServeHTTP(w, r)
	})
}

// closeGate refuses future admissions. It must run before waitDrained so no
// Add can race the Wait.
func (g *inFlightGate) closeGate() {
	g.mu.Lock()
	g.closed = true
	g.mu.Unlock()
}

// waitDrained waits for tracked requests to finish, bounded by timeout. It
// reports whether the drain completed: handlers whose PowerDNS write already
// applied must still land their audit rows, but a wedged handler must not
// stall shutdown forever — a second signal still force-exits immediately.
func (g *inFlightGate) waitDrained(timeout time.Duration) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	done := make(chan struct{})
	go func() {
		g.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
		return true
	case <-time.After(timeout):
		return false
	}
}

// startPeriodicJob starts a goroutine that runs job immediately, then again on
// every tick of interval. Each invocation gets a fresh context with the
// provided timeout and runs in the given parent context. The returned stop
// function cancels the periodic job, WAITS for an in-flight invocation to
// finish (the invocation's context is canceled first, so a context-aware job
// aborts promptly), and stops the goroutine; it is safe to call multiple
// times. Waiting is what keeps shutdown ordered: a deferred db.Close() can
// never race a purge that is still executing.
func startPeriodicJob(ctx context.Context, name string, interval, timeout time.Duration, job func(context.Context) error) func() {
	ctx, stop := context.WithCancel(ctx)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		run := func() {
			c, cancel := context.WithTimeout(ctx, timeout)
			defer cancel()
			if err := job(c); err != nil && ctx.Err() == nil {
				logger.Error(name+" failed", "error", err)
			}
		}
		run()
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				run()
			}
		}
	}()
	return func() {
		stop()
		wg.Wait()
	}
}
