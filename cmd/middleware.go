// cmd-level HTTP middlewares wired by runServer ahead of the shared
// internal/middleware stack: request logging, trusted-proxy-gated client-IP
// resolution (X-Forwarded-For) and the effective-HTTPS resolver that
// SecurityHeaders and the Secure cookie flags read.
package cmd

import (
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	chimw "github.com/go-chi/chi/v5/middleware"

	"github.com/babykart/gozone/internal/logger"
	"github.com/babykart/gozone/internal/middleware"
)

// untrustedProxyWarnMsg is the deployment hint logged once per process when
// forwarded headers arrive while server.trusted_proxies is empty: header
// seen, the empty-list cause, the consequence (all clients share the proxy
// address: per-IP rate limits collapse site-wide, logs and login_attempts
// record one IP) and the complete fix — trusted_proxies AND a proxy that
// sends X-Forwarded-For, because X-Real-Ip alone is never honoured by the
// resolution path.
const untrustedProxyWarnMsg = "forwarded headers (X-Forwarded-For/X-Real-Ip) seen while server.trusted_proxies is empty: all clients share the proxy address, per-IP rate limits and audit logs collapse to one IP; set server.trusted_proxies to the proxy CIDR range(s) and have the proxy send X-Forwarded-For (X-Real-Ip alone is not honoured)"

var (
	// warnUntrustedProxyOnce gates the deployment hint to a single log line
	// per process: the condition (forwarded headers seen while
	// server.trusted_proxies is empty) recurs on every request behind an
	// unconfigured reverse proxy, and one warn is enough to surface it. It is
	// a pointer so tests can swap in a fresh Once without copying the noCopy
	// lock (go vet).
	warnUntrustedProxyOnce = &sync.Once{}
	// warnUntrustedProxy is a variable so tests can intercept the emission
	// and capture the message; the real implementation logs it as-is. The
	// fail-closed IP resolution itself is unchanged — this is a hint, not a
	// behavior change.
	warnUntrustedProxy = func(msg string) {
		logger.Warn(msg)
	}
)

// requestLogger logs each HTTP request. It uses r.URL.Path instead of
// r.RequestURI to avoid leaking query-string secrets (e.g., API keys) into logs.
func requestLogger(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		wr := chimw.NewWrapResponseWriter(w, r.ProtoMajor)
		next.ServeHTTP(wr, r)
		remote := chimw.GetClientIP(r.Context())
		if remote == "" {
			remote = r.RemoteAddr
		}
		logger.Info("request",
			"request_id", chimw.GetReqID(r.Context()),
			"method", r.Method,
			"path", r.URL.Path,
			"status", wr.Status(),
			"duration", time.Since(start).String(),
			"remote", remote,
		)
	})
}

// clientIPMiddleware returns chi middleware that resolves the client IP into
// the request context without mutating r.RemoteAddr. When server.trusted_proxies
// is empty the middleware keys strictly off the TCP source address (fail-closed
// against XFF/Real-IP spoofing); otherwise it walks XFF right-to-left and
// stops at the first entry that does not fall within a trusted CIDR.
//
// M-SEC4: XFF is honoured ONLY when the direct TCP connection (r.RemoteAddr)
// itself arrives from a trusted proxy. Without this check an attacker with
// direct access to the server could inject X-Forwarded-For to rotate
// rate-limit buckets even though trusted_proxies is configured.
//
// trustedProxies carries the raw configured entries (chi's ClientIPFromXFF
// takes strings) and prefixes their parsed form — both come from
// config.ParseTrustedProxies, called once in runServer, so no parsing
// happens here.
//
// When trusted_proxies is empty, a request carrying X-Forwarded-For or
// X-Real-Ip almost certainly means GoZone sits behind an unconfigured
// reverse proxy: the fail-closed resolution then keys every client on the
// proxy's address, collapsing the per-IP login/API rate limits site-wide and
// recording a single IP in logs and login_attempts. That misconfiguration is
// silent, so the middleware fires a one-time-per-process warn
// (warnUntrustedProxyOnce) describing the consequence and the fix. The IP
// resolution itself is unchanged — the forwarded headers are still ignored.
func clientIPMiddleware(trustedProxies []string, prefixes []netip.Prefix) func(http.Handler) http.Handler {
	if len(trustedProxies) == 0 {
		return func(h http.Handler) http.Handler {
			remote := chimw.ClientIPFromRemoteAddr(h)
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("X-Forwarded-For") != "" || r.Header.Get("X-Real-Ip") != "" {
					warnUntrustedProxyOnce.Do(func() { warnUntrustedProxy(untrustedProxyWarnMsg) })
				}
				remote.ServeHTTP(w, r)
			})
		}
	}

	return func(h http.Handler) http.Handler {
		// Pre-wrap with both strategies so we can switch per-request without
		// re-wrapping on every request.
		xff := chimw.ClientIPFromXFF(trustedProxies...)(h)
		remote := chimw.ClientIPFromRemoteAddr(h)

		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			host, _, err := net.SplitHostPort(r.RemoteAddr)
			if err != nil {
				host = r.RemoteAddr // RemoteAddr may be a bare IP (e.g. in tests).
			}
			if ip, err := netip.ParseAddr(host); err == nil && trustedProxy(ip.Unmap(), prefixes) {
				xff.ServeHTTP(w, r)
				return
			}
			// Direct connection is NOT a trusted proxy — ignore XFF entirely.
			remote.ServeHTTP(w, r)
		})
	}
}

// trustedProxy reports whether ip falls within any of the configured trusted
// proxy CIDR prefixes.
func trustedProxy(ip netip.Addr, prefixes []netip.Prefix) bool {
	for _, p := range prefixes {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// httpsResolverMiddleware resolves the effective HTTPS status of each request
// and stashes it in the request context (via middleware.WithHTTPS) so that
// IsHTTPS — used by SecurityHeaders (HSTS), the CSRF plaintext gate and
// isSecure (Secure cookie flag) — reads a trusted value instead of a raw,
// client-supplied header.
//
// m40 / M-SEC4: X-Forwarded-Proto is honoured ONLY when the direct TCP
// connection (r.RemoteAddr) itself arrives from a configured trusted proxy.
// Without this gate a direct-access attacker could inject
// X-Forwarded-Proto: https over plain HTTP to force HSTS and mark the session
// cookie Secure (which a browser would then refuse to send back over the
// attacker's plain-HTTP connection is not the risk — the risk is the server
// believing the session is protected when it is not, plus HSTS pinning). When
// trusted_proxies is empty, X-Forwarded-Proto is ignored entirely and only a
// genuine r.TLS connection counts.
//
// The forwarded value carries last-hop semantics: repeated header lines are
// joined and the rightmost comma-separated value wins, i.e. the protocol the
// nearest trusted proxy saw on its inbound side — see
// middleware.ForwardedProtoIsHTTPS for the full rationale.
//
// prefixes comes from config.ParseTrustedProxies (runServer validates once at
// startup); no parsing happens here.
func httpsResolverMiddleware(prefixes []netip.Prefix) func(http.Handler) http.Handler {
	return func(h http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			https := r.TLS != nil
			if !https && len(prefixes) > 0 {
				host, _, err := net.SplitHostPort(r.RemoteAddr)
				if err != nil {
					host = r.RemoteAddr // RemoteAddr may be a bare IP (e.g. in tests).
				}
				if ip, perr := netip.ParseAddr(host); perr == nil && trustedProxy(ip.Unmap(), prefixes) {
					https = middleware.ForwardedProtoIsHTTPS(strings.Join(r.Header.Values("X-Forwarded-Proto"), ","))
				}
			}
			h.ServeHTTP(w, middleware.WithHTTPS(r, https))
		})
	}
}
