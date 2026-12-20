package cmd

import (
	"io/fs"
	"net/http"
	"net/netip"
	"time"

	"github.com/go-chi/chi/v5"
	chimw "github.com/go-chi/chi/v5/middleware"
	"github.com/gorilla/csrf"

	"github.com/babykart/gozone/internal/config"
	"github.com/babykart/gozone/internal/database"
	"github.com/babykart/gozone/internal/handlers"
	"github.com/babykart/gozone/internal/logger"
	"github.com/babykart/gozone/internal/middleware"
	"github.com/babykart/gozone/internal/models"
	"github.com/babykart/gozone/web"
)

// buildRouter assembles the production HTTP routing table: the global
// middleware stack, the CSRF-protected web UI (public, OIDC and
// authenticated routes), the API-key REST API, health checks, static files
// and the MCP endpoint. Extracted from runServer so tests can walk the
// REAL router and lock routing invariants on it (first-level prefix
// inventory, admin gating, MCP mounting) instead of on a copy that would
// drift.
//
// trustedPrefixes is the parsed server.trusted_proxies CIDR list (validated
// earlier by runServer). The returned cleanup stops the background
// goroutines the rate limiters and session tracker spawn; runServer defers
// it so their lifecycle matches the server's.
func buildRouter(cfg *config.Config, db *database.DB, h *handlers.Handler, trustedPrefixes []netip.Prefix) (http.Handler, func()) {
	r := chi.NewRouter()
	r.Use(chimw.RequestID)
	// Resolve the client IP into the request context without ever mutating
	// r.RemoteAddr. When trusted_proxies is configured the leftmost XFF entry
	// outside the trusted CIDRs wins; otherwise only the TCP source address is
	// honoured and XFF headers are ignored entirely (fail-closed). The
	// previous chimw.RealIP let a direct-access attacker rotate XFF and obtain
	// a fresh rate-limit bucket per request.
	r.Use(clientIPMiddleware(cfg.Server.TrustedProxies, trustedPrefixes))
	r.Use(requestLogger)
	r.Use(chimw.Compress(5))
	// Resolve the effective HTTPS flag (trusted-proxy-gated) BEFORE
	// SecurityHeaders so HSTS and the Secure cookie flag read a trusted value
	// instead of a raw, spoofable X-Forwarded-Proto header (m40/M-SEC4).
	r.Use(httpsResolverMiddleware(trustedPrefixes))
	r.Use(middleware.SecurityHeaders)
	r.Use(middleware.BodyLimit)
	r.Use(middleware.ErrorHandler)

	// CSRF protection for web UI forms.
	//
	// csrf.Secure(false) is intentional: the Secure flag is set per-request by
	// csrfSecureCookieWriter (see below) based on middleware.IsHTTPS(r), so the
	// CSRF and session cookies always agree. The static server.secure_cookies
	// flag is no longer used for CSRF — deriving Secure from the TLS context is
	// strictly more correct.
	csrfMiddleware := csrf.Protect(
		cfg.Server.CSRFKey,
		csrf.Secure(false),
		csrf.Path("/"),
		csrf.ErrorHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			logger.Warn("CSRF validation failed",
				"reason", csrf.FailureReason(r),
				"method", r.Method,
				"path", r.URL.Path,
			)
			http.Redirect(w, r, "/login?error=csrf_invalid", http.StatusSeeOther)
		})),
	)

	// Rate limiters.
	//
	// /login stack (all limiters BEFORE the handler — there is no separate
	// auth step, the handler IS the auth), three families, each AND-compounded
	// and each backed twice (in-process limiter in front, cluster-wide DB
	// counterpart behind):
	//   loginLimiter/dbLoginIPLimiter (per-IP)
	//     → loginUserIPLimiter/dbLoginUserIPLimiter (per username+IP pair)
	//     → loginUserGlobalLimiter/dbLoginUserGlobalLimiter (global per-username
	//       ceiling, only when login_lock.username_global_rate_limit_per_minute > 0)
	//     → Login
	// The per-IP limiter catches floods before the form body is even parsed;
	// the pair limiter stops one attacker IP from 429-ing a targeted account
	// for everyone else; the global ceiling bounds distributed brute-force
	// (many IPs, one target username). The OIDC login/callback routes do NOT
	// share any family with /login anymore: they draw from their own dedicated
	// per-IP family (sso:ip:, default 30/min via rate_limits.sso_per_ip_per_minute
	// — see ssoIPLimiter below). All /login keys
	// are namespaced per family (login:ip: / login:pair: / login:user:, see
	// ratelimit.go).
	//
	// /api stack (IP limiter BEFORE auth, per-key limiter AFTER auth):
	//   apiIPLimiter (per-IP) → APIKeyAuth (DB lookup) → apiLimiter (per-key)
	// The IP limiter is a pre-auth gate so an attacker rotating arbitrary
	// keys cannot flood the DB with SELECT-against-api_keys lookups (M-SEC2).
	// The per-key limiter runs AFTER auth because it needs the authenticated
	// key identity to apply the per-key bucket — it caps authenticated abuse,
	// not DB-flooding. This ordering asymmetry vs /login is intentional:
	// /login has no separate auth middleware, so all limiting is pre-handler;
	// /api splits at the auth boundary.
	loginLimiter := middleware.NewRateLimiter(cfg.RateLimits.LoginPerIPPerMinute) // default 5/min per IP, configurable via rate_limits.login_per_ip_per_minute
	apiLimiter := middleware.NewRateLimiter(cfg.RateLimits.APIPerKeyPerMinute)    // default 100/min per API key (post-auth), configurable via rate_limits.api_per_key_per_minute
	apiIPLimiter := middleware.NewRateLimiter(cfg.RateLimits.APIPerIPPerMinute)   // default 300/min per IP (pre-auth gate), configurable via rate_limits.api_per_ip_per_minute
	// Cluster-wide counterparts of the login limiters, backed by the shared
	// rate_limit_counters table: every replica draws from the same budget, so
	// the login ceiling no longer scales with the instance count. The
	// in-process limiters stay in front as a cheap pre-DB gate — a flood is
	// absorbed there before it reaches the database. The API and health
	// limiters remain per-instance on purpose: they are anti-flood throttles,
	// and the health limiter must never depend on the database it probes.
	dbLoginIPLimiter := middleware.NewDBRateLimiter(db, cfg.RateLimits.LoginPerIPPerMinute)
	var dbLoginUserIPLimiter *middleware.DBRateLimiter
	if cfg.LoginLock.UsernameRateLimitPerMinute > 0 {
		dbLoginUserIPLimiter = middleware.NewDBRateLimiter(db, cfg.LoginLock.UsernameRateLimitPerMinute)
	}
	var dbLoginUserGlobalLimiter *middleware.DBRateLimiter
	if cfg.LoginLock.UsernameGlobalRateLimitPerMinute > 0 {
		dbLoginUserGlobalLimiter = middleware.NewDBRateLimiter(db, cfg.LoginLock.UsernameGlobalRateLimitPerMinute)
	}
	// The readiness endpoint is unauthenticated and does real work per hit:
	// a DB ping plus a PowerDNS HTTP call that deliberately bypasses the
	// cache. Without a bound it is an amplification surface (each cheap
	// request forces outbound work) and leaks dependency status to anonymous
	// callers. The ceiling is generous on purpose: default 120/min (one probe
	// per second sustained, configurable via rate_limits.health_ready_per_minute),
	// which also absorbs several pods' kubelet probes aggregating behind a
	// single node IP — keep it at or above the deployment's probe traffic or
	// healthy pods can be marked unhealthy. Liveness (/health/live) is
	// deliberately NOT limited: it does no work (constant response) and
	// throttling it could get a healthy container killed during a traffic
	// spike.
	healthLimiter := middleware.NewRateLimiter(cfg.RateLimits.HealthReadyPerMinute)
	var loginUserIPLimiter *middleware.RateLimiter
	if cfg.LoginLock.UsernameRateLimitPerMinute > 0 {
		loginUserIPLimiter = middleware.NewRateLimiter(cfg.LoginLock.UsernameRateLimitPerMinute)
	}
	// Global per-username ceiling across ALL source IPs (the distributed
	// brute-force cap). Only mounted when the knob is positive; a 0 leaves
	// the pair and per-IP families as the whole stack.
	var loginUserGlobalLimiter *middleware.RateLimiter
	if cfg.LoginLock.UsernameGlobalRateLimitPerMinute > 0 {
		loginUserGlobalLimiter = middleware.NewRateLimiter(cfg.LoginLock.UsernameGlobalRateLimitPerMinute)
	}

	// POST /change-password stack: two families, each AND-compounded and
	// each backed twice (in-process limiter in front, cluster-wide DB
	// counterpart behind):
	//   chpwPairLimiter/dbChpwPairLimiter (per user+IP pair, default 5/min,
	//     rate_limits.change_password_pair_per_minute)
	//     → chpwUserLimiter/dbChpwUserLimiter (global per-user ceiling,
	//       default 30/min, rate_limits.change_password_user_per_minute,
	//       IP-independent)
	//     → ChangePassword
	// The route sits inside the authenticated group, so the key funcs read
	// the session user from the context (unlike /login, which keys on the
	// submitted form). The pair family isolates retry bursts per (user, IP)
	// so one user behind a shared NAT address cannot 429 another; the
	// global family bounds distributed current-password guessing for one
	// account across rotated source addresses. GET /change-password
	// is deliberately unwired.
	chpwPairLimiter := middleware.NewRateLimiter(cfg.RateLimits.ChangePasswordPairPerMinute)
	chpwUserLimiter := middleware.NewRateLimiter(cfg.RateLimits.ChangePasswordUserPerMinute)
	dbChpwPairLimiter := middleware.NewDBRateLimiter(db, cfg.RateLimits.ChangePasswordPairPerMinute)
	dbChpwUserLimiter := middleware.NewDBRateLimiter(db, cfg.RateLimits.ChangePasswordUserPerMinute)

	// Dedicated per-IP budget for the OIDC login/callback pair: a single SSO
	// sign-in costs two route hits (redirect + callback), so the default
	// 30/min per address (configurable via rate_limits.sso_per_ip_per_minute)
	// ≈ 15 sign-ins/min — values below 2 break the sign-in pair. The state
	// parameter these routes carry is high-entropy AES-GCM ciphertext — this
	// is flood control, not brute-force defence, hence the generous ceiling
	// (the /login budget stays at its strict default 5/min, and the two
	// families no longer drain each other: SSO traffic behind a shared egress
	// address must not exhaust the password-login budget, nor be exhausted by
	// it). Keys live in their own "sso:ip:" family (see ratelimit.go),
	// disjoint from the login families in the shared rate_limit_counters
	// namespace.
	ssoIPLimiter := middleware.NewRateLimiter(cfg.RateLimits.SSOPerIPPerMinute)
	dbSsoIPLimiter := middleware.NewDBRateLimiter(db, cfg.RateLimits.SSOPerIPPerMinute)

	// Session lifetime policy: idle inactivity timeout and/or an absolute
	// refresh cap. Defaults: 30 min idle, 24 h absolute (0 disables either) →
	// AuthWithPolicy adds idle/absolute enforcement and transparent refresh on
	// top of the legacy Auth middleware.
	//
	// Session lifetime tracking: the tracker enforces idle/absolute limits and
	// transparently refreshes the access JWT near expiry (sliding the session
	// up to the absolute cap); the tracker state is persisted in the sessions
	// table so multi-instance deployments share the same idle/absolute window;
	// an in-memory cache coarsens writes to keep the hot path cheap.
	//
	// The tracker is created whatever the policy: with idle/absolute disabled
	// it enforces nothing and writes nothing (Touch short-circuits), but its
	// periodic purge still deletes expired sessions rows left over from a
	// previous configuration — retention maintenance is detached from the
	// lifetime options.
	accessTTL := time.Duration(cfg.Auth.SessionDurationHours) * time.Hour
	sessionPolicy := middleware.SessionPolicy{
		Idle:      time.Duration(cfg.Auth.IdleTimeoutMinutes) * time.Minute,
		Absolute:  time.Duration(cfg.Auth.AbsoluteSessionTimeoutHours) * time.Hour,
		AccessTTL: accessTTL,
	}
	sessionTracker := middleware.NewSessionTracker(db, sessionPolicy)
	authMiddleware := middleware.AuthWithPolicy(db, cfg.Server.JWTKey, sessionTracker, accessTTL, cfg.Password.MaxAgeDays)

	// CSRF-protected web UI routes (login + authenticated)
	r.Group(func(r chi.Router) {
		r.Use(func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				https := middleware.IsHTTPS(r)
				if !https {
					r = csrf.PlaintextHTTPRequest(r)
				}
				// Wrap the ResponseWriter so the CSRF cookie's Secure flag
				// tracks IsHTTPS(r) on every response — mirroring the session
				// cookie's Secure: IsHTTPS(r) behaviour.
				sw := &csrfSecureCookieWriter{ResponseWriter: w, https: https}
				next.ServeHTTP(sw, r)
				// Cover the edge case where the handler returned without
				// calling Write/WriteHeader (e.g. a pure redirect that sets
				// only the Location header). applySecureFlag is idempotent.
				sw.applySecureFlag()
			})
		})
		r.Use(csrfMiddleware)

		// Public routes
		r.Get("/login", h.LoginPage)
		// All limiters run BEFORE the Login handler (no separate auth
		// middleware — see the rate-limiter documentation above for the
		// /login vs /api ordering asymmetry, m7). Each in-process limiter is
		// paired with its cluster-wide DB counterpart: in-memory absorbs
		// floods cheaply, the shared counter caps the real budget across
		// replicas.
		loginChain := []func(http.Handler) http.Handler{
			loginLimiter.Limit(loginIPKey),
			dbLoginIPLimiter.Limit(loginIPKey),
		}
		if loginUserIPLimiter != nil {
			loginChain = append(loginChain, loginUserIPLimiter.Limit(loginUserIPKey))
		}
		if dbLoginUserIPLimiter != nil {
			loginChain = append(loginChain, dbLoginUserIPLimiter.Limit(loginUserIPKey))
		}
		if loginUserGlobalLimiter != nil {
			loginChain = append(loginChain, loginUserGlobalLimiter.Limit(loginUserKey))
		}
		if dbLoginUserGlobalLimiter != nil {
			loginChain = append(loginChain, dbLoginUserGlobalLimiter.Limit(loginUserKey))
		}
		r.With(loginChain...).Post("/login", h.Login)

		// OpenID Connect / OAuth2 SSO endpoints. These are public (the user
		// is not authenticated yet): the login endpoint redirects to the IdP,
		// and the callback completes the flow and establishes a session. They
		// draw from the dedicated SSO per-IP family (ssoIPLimiter/ssoIPKey,
		// default 30/min via rate_limits.sso_per_ip_per_minute — see above),
		// NOT /login's brute-force budget: one
		// sign-in costs two route hits, and the throttled state parameter is
		// high-entropy AES-GCM ciphertext, so this is flood control.
		r.With(ssoIPLimiter.Limit(ssoIPKey),
			dbSsoIPLimiter.Limit(ssoIPKey)).
			Get("/auth/oidc/{provider}/login", h.OIDCLogin)
		r.With(ssoIPLimiter.Limit(ssoIPKey),
			dbSsoIPLimiter.Limit(ssoIPKey)).
			Get("/auth/oidc/{provider}/callback", h.OIDCCallback)

		// Authenticated routes (web UI)
		r.Group(func(r chi.Router) {
			r.Use(authMiddleware)

			r.Get("/", func(w http.ResponseWriter, r *http.Request) {
				http.Redirect(w, r, "/dashboard", http.StatusSeeOther)
			})
			r.Get("/dashboard", h.Dashboard)
			r.Get("/activity", h.ActivityPage)
			r.Post("/logout", h.Logout)
			r.Get("/profile", h.ProfilePage)
			r.Get("/change-password", h.ChangePasswordPage)
			r.With(chpwPairLimiter.Limit(changePasswordUserIPKey),
				dbChpwPairLimiter.Limit(changePasswordUserIPKey),
				chpwUserLimiter.Limit(changePasswordUserGlobalKey),
				dbChpwUserLimiter.Limit(changePasswordUserGlobalKey)).
				Post("/change-password", h.ChangePassword)
			r.Get("/profile/api-keys", h.ListAPIKeys)
			r.Post("/profile/api-keys/create", h.CreateAPIKey)
			r.Post("/profile/api-keys/delete", h.DeleteAPIKey)
			r.Post("/profile/api-keys/bulk-delete", h.BulkDeleteAPIKeys)

			// Zones list (filtered by group membership for non-admin users)
			r.Get("/zones", h.ListZones)

			// Zone-specific routes with group authorization
			r.Group(func(r chi.Router) {
				r.Use(middleware.CheckZoneAccess(db))

				r.Get("/zones/{zone_id}", h.ViewZone)
				r.Get("/zones/{zone_id}/export", h.ExportZone)
				r.Post("/zones/{zone_id}/apply-template", h.ApplyTemplateToZone)

				r.Get("/zones/{zone_id}/records/new", h.CreateRecordPage)
				r.Post("/zones/{zone_id}/records/create", h.CreateRecord)
				r.Post("/zones/{zone_id}/records/batch-create", h.BatchCreateRecords)
				r.Get("/zones/{zone_id}/records/edit", h.EditRecordPage)
				r.Post("/zones/{zone_id}/records/update", h.UpdateRecord)
				r.Post("/zones/{zone_id}/records/inline-update", h.InlineUpdateRecord)
				r.Post("/zones/{zone_id}/records/delete", h.DeleteRecord)
				r.Post("/zones/{zone_id}/records/bulk-delete", h.BulkDeleteRecords)
				r.Post("/zones/{zone_id}/import", h.ImportZone)
			})

			// Privileged routes — mounted via mountAdminRoutes so the admin
			// routing table has a single source of truth that a test can
			// walk and lock (every route stays behind its agreed role guard:
			// RequireDNSAdmin for the DNS plane, RequireAdmin for
			// users/groups).
			mountAdminRoutes(r, h, db)
		})
	})

	// Static files (no CSRF)
	staticFS, err := fs.Sub(web.FS, "static")
	if err != nil {
		// Unreachable in practice: "static" is embedded at build time. The
		// router cannot serve without it, and returning an error would change
		// the signature for a can't-happen — fail loudly instead.
		logger.Fatal("open embedded static files", "error", err)
	}
	fileServer(r, "/static", http.FS(staticFS))

	// Favicon at root — browsers request /favicon.ico, not /static/favicon.ico
	r.Get("/favicon.ico", func(w http.ResponseWriter, r *http.Request) {
		data, err := web.FS.ReadFile("static/favicon.ico")
		if err != nil {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "image/x-icon")
		// Cache aggressively — favicon changes rarely
		w.Header().Set("Cache-Control", "public, max-age=86400")
		w.Write(data) // #nosec G104
	})

	// API routes (API key auth, no CSRF)
	r.Route("/api/v1", func(r chi.Router) {
		// IP-based rate limit BEFORE auth so key-rotation floods hit the limiter
		// before any DB lookup (M-SEC2). The per-key limiter runs after auth.
		r.Use(apiIPLimiter.Limit(middleware.ExtractIP))
		r.Use(middleware.APIKeyAuth(db, models.SurfaceAPI, cfg.Password.MaxAgeDays))
		r.Use(apiLimiter.Limit(middleware.APIKeyRateLimitKey))
		// Read-only scopes stop here: safe methods pass, writes need
		// api:write. Role and zone authorization still apply in the handlers.
		r.Use(middleware.RequireWriteScope)
		// Route undefined HEAD requests to their GET handlers so the
		// documented safe methods (GET/HEAD) behave identically (headers
		// without a body) instead of chi answering a bare 405. Runs after
		// auth and RequireWriteScope (which already treats HEAD as safe),
		// and stays scoped to /api/v1.
		r.Use(chimw.GetHead)

		r.Get("/zones", h.APIListZones)
		r.Get("/stats", h.APIStats)

		r.Group(func(r chi.Router) {
			r.Use(middleware.RequireDNSAdmin)
			// Zone-scoped DNS-admin routes skip CheckZoneAccess, so the
			// canonicalization it normally performs must be mounted
			// explicitly: locks and audit key on the canonical zone ID.
			r.Use(middleware.CanonicalizeZoneID())

			r.Post("/zones", h.APICreateZone)
			r.Delete("/zones/{zone_id}", h.APIDeleteZone)
		})

		r.Group(func(r chi.Router) {
			r.Use(middleware.CheckZoneAccess(db))

			r.Get("/zones/{zone_id}", h.APIGetZone)
			r.Get("/zones/{zone_id}/records", h.APIListRecords)
			r.Get("/zones/{zone_id}/export", h.APIExportZone)
			r.Post("/zones/{zone_id}/records", h.APICreateRecord)
			r.Put("/zones/{zone_id}/records", h.APIUpdateRecord)
			r.Delete("/zones/{zone_id}/records", h.APIDeleteRecord)
		})
	})

	// Health checks. Readiness is rate-limited per IP (see healthLimiter);
	// liveness and the /health alias are unlimited constant responders.
	r.Get("/health", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"status":"ok"}`)) // #nosec G104
	})
	r.With(healthLimiter.Limit(middleware.ExtractIP)).Get("/health/ready", h.HealthReady)
	r.Get("/health/live", h.HealthLive)

	// MCP endpoint (Streamable HTTP), behind the same limiter instances and
	// API-key authentication as /api/v1. Not mounted at all when disabled.
	mountMCPRoute(r, h, db, cfg, apiIPLimiter, apiLimiter)

	// Stop the background cleanup goroutines each limiter (and the session
	// tracker) spawns. In production the process exits shortly after
	// runServer returns and the goroutines die with it, but the explicit
	// cleanup keeps the lifecycle symmetrical with db.Close /
	// cachedClient.Close / stopCleanupRevokedTokens and — crucially — stops
	// the leak in tests that build a router and return without os.Exit.
	// LIFO order, mirroring the defers this extraction replaced: these run
	// BEFORE db.Close on shutdown, which is fine — the limiters hold no DB
	// state.
	cleanup := func() {
		if sessionTracker != nil {
			sessionTracker.Close()
		}
		chpwUserLimiter.Close()
		chpwPairLimiter.Close()
		if loginUserGlobalLimiter != nil {
			loginUserGlobalLimiter.Close()
		}
		if loginUserIPLimiter != nil {
			loginUserIPLimiter.Close()
		}
		healthLimiter.Close()
		apiIPLimiter.Close()
		apiLimiter.Close()
		ssoIPLimiter.Close()
		loginLimiter.Close()
	}
	return r, cleanup
}
