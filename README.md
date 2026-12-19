# GoZone - PowerDNS Admin Interface in Go

[![License](https://img.shields.io/badge/License-MIT-blue)](https://opensource.org/licenses/MIT)

A clean web interface for managing PowerDNS authoritative DNS servers.

## Features

- **Zone Management**: List, create, edit, and delete DNS zones with pagination, search, and per-page controls
- **Record Management**: Full CRUD for all DNS record types (A, AAAA, CNAME, MX, TXT, SOA, etc.) with color-coded type badges and inline editing
- **RRSet Comments**: View, add, and edit PowerDNS comments per RRSet through the web UI, CSV import/export, and REST API
- **Brute-force Protection**: Per-IP, per-(username, IP)-pair and global per-username login rate-limiters (compound AND), persistent per-account lockout after repeated failures, audit trail of every attempt, identical generic error response across unknown user / wrong password / locked account to block account enumeration
- **Single Sign-On (OIDC)**: Delegate login to OpenID Connect providers (Gitea, Google, GitLab, Keycloak, Authentik, Azure AD) with PKCE, JWKS ID-token verification, just-in-time provisioning, role/group mapping from claims, and RP-initiated logout
- **Multi-database Support**: SQLite (default), MySQL, and PostgreSQL are supported. Migrations are versioned by content hash with multi-instance locks.
- **Zone Metadata**: Manage per-zone metadata (ALLOW-AXFR-FROM, ALSO-NOTIFY, SOA-EDIT, NSEC3PARAM, PRESIGNED, etc.)
- **TSIG Keys**: Create, edit, and delete TSIG keys for secured zone transfers and dynamic updates
- **Group-based Authorization**: Assign zones to groups, add users to groups — non-admin users see only their authorized zones
- **User Management**: Admin, operator and user roles with access control — operators manage all DNS (zones, records, DNSSEC, TSIG keys, templates) but not users or groups
- **API Keys**: Generate and manage API keys for REST API access (SHA-256 hashed)
- **Activity Logging**: Track all zone, metadata, TSIG key, and user operations; admins see the full trail, operators only the zone-scoped entries
- **REST API**: JSON API for zone, record, and statistics automation
- **PowerDNS Integration**: Communicates through the PowerDNS REST API
- **DNSSEC Support**: Zone rectification (manual + auto after key ops), slave notification
- **Dark/Light Theme**: Toggle with localStorage persistence
- **Single Binary**: Compiled Go binary with embedded templates and static files. Uses a local SQLite database by default; MySQL and PostgreSQL are also supported via configuration.
- **Docker Support**: Ready-to-use Docker and docker-compose setup

## Quick Start

### Local Development

Dependencies are vendored — no download step required.

```bash
# Build and run
make run    # or: just run
```

Open http://localhost:8080 — default admin credentials: `admin` / `admin`

### Docker

```bash
# Start with docker-compose (includes PowerDNS)
make docker-up   # or: just docker-up

# Or build and run standalone
make docker-build   # or: just docker-build
docker run -d -p 8080:8080 gozone
```

### Kubernetes (Helm)

A Helm chart is available for deploying GoZone on Kubernetes:

```bash
helm repo add babykart https://babykart.github.io/helm-charts
helm install gozone babykart/gozone
```

See the [helm-charts repository](https://github.com/babykart/helm-charts) for configuration options.

## Configuration

Configuration is via `config.yaml` or environment variables:

### Server

| YAML Path | Environment Variable | Default |
|-----------|---------------------|---------|
| `server.host` | `GOZONE_SERVER_HOST` | `0.0.0.0` |
| `server.port` | `GOZONE_SERVER_PORT` | `8080` |
| `server.app_name` | `GOZONE_APP_NAME` | `GoZone` |
| `server.secret_key` | `GOZONE_SECRET_KEY` | *auto-generated* |
| `server.secure_cookies` | `GOZONE_SECURE_COOKIES` | `false` | **No longer read.** The session and CSRF `Secure` flags are derived per request from the effective TLS context. Accepted for backward compatibility and ignored. |
| `server.shutdown_timeout_seconds` | `GOZONE_SHUTDOWN_TIMEOUT` | `30` |
| `server.require_secret_key` | `GOZONE_REQUIRE_SECRET_KEY` | `false` | Refuse to start when no persistent `secret_key` is configured, instead of generating an ephemeral one. Set to `true` when running more than one replica: each instance would otherwise derive a different key and reject the sessions minted by the others. Hardened mode also refuses to seed the built-in default admin password — a unique initial password (`admin.password` / `GOZONE_ADMIN_PASSWORD`) becomes mandatory. |

An explicitly passed `--config` path must exist: a typo fails startup with an actionable error instead of silently booting with all defaults. Omitting the flag keeps the development default (`config.yaml` optional; everything configurable via `GOZONE_*` environment variables).
| `server.trusted_proxies` | `GOZONE_TRUSTED_PROXIES` | *empty* (TCP source IP only) | Comma-separated CIDR ranges whose X-Forwarded-For headers are trusted. Use `/32` for a single IPv4 host, `/128` for IPv6. Plain IPs without a prefix are rejected at startup. |
| `server.external_url` | `GOZONE_EXTERNAL_URL` | *empty* | Canonical base URL GoZone is served at (e.g. `https://dns.example.com`). **Required when `oidc.enabled: true`** — startup fails validation otherwise (existing enabled deployments must set it or `GOZONE_EXTERNAL_URL`). When set, OIDC `redirect_uri` and `post_logout_redirect_uri` values are built from it instead of being derived from the client-controlled `Host` header (defense-in-depth; the IdP already validates both against its registered lists). Must be an absolute `http(s)` URL with a host and no path; validated and normalised to `scheme://host` at startup. When empty (and SSO is disabled), both URLs are derived per-request from the resolved scheme and `Host` header. |

### Database

| YAML Path | Environment Variable | Default |
|-----------|---------------------|---------|
| `database.driver` | `GOZONE_DB_DRIVER` | `sqlite3` |
| `database.dsn` | `GOZONE_DB_DSN` | `./data/gozone.db` |
| `database.max_open_conns` | `GOZONE_DB_MAX_OPEN_CONNS` | `25` (per pool; on network drivers must be `0` or ≥ 2 — `1` is refused at startup) |

Supported drivers: `sqlite3`, `mysql`, `postgres`. Database passwords in DSNs are automatically redacted in logs.

The PostgreSQL driver is `pgx` (jackc/pgx/v5 via its `database/sql` stdlib). Both keyword (`host=… port=… dbname=…`) and URL (`postgres://…`) DSNs are accepted; GoZone normalizes every DSN so the following resolved defaults apply **only when the parameter is absent** — an explicit value in the DSN always wins, with one exception: `timezone=UTC` is **always forced**, any explicit timezone spelling is overridden (naive timestamp columns require a UTC session; see the timezone bullet):

- `sslmode=require` — encrypt without CA verification, matching the historical `lib/pq` default (pgx's own default, `prefer`, would silently fall back to plaintext). Set `sslmode=disable` explicitly for a plaintext connection, e.g. a local container.
- `host=localhost` — an omitted host connects over TCP to localhost, as `lib/pq` did (pgx would otherwise probe unix-socket directories). **Caveat:** if you relied on the `PGHOST` environment variable with a hostless DSN, put the host in the DSN instead — connection-string settings take precedence over the environment.
- `timezone=UTC` — the session always runs on UTC (naive `timestamp` columns are compared against UTC instants); this one is forced, overriding any `TimeZone`/`timezone`/`PGTZ` spelling you set.
- `default_query_exec_mode=exec` — no named server-side prepared statements, keeping GoZone compatible with PgBouncer in transaction pooling mode (pgx's own default, `cache_statement`, is not). Set it explicitly to opt into statement caching.

### PowerDNS

| YAML Path | Environment Variable | Default |
|-----------|---------------------|---------|
| `powerdns.api_url` | `GOZONE_PDNS_API_URL` | `http://localhost:8081` |
| `powerdns.api_key` | `GOZONE_PDNS_API_KEY` | `changeme` |
| `powerdns.server_id` | `GOZONE_PDNS_SERVER_ID` | `localhost` |
| `powerdns.zone_cache_ttl_seconds` | `GOZONE_PDNS_ZONE_CACHE_TTL_SECONDS` | `60` |

`zone_cache_ttl_seconds` bounds how long the zone list and zone info caches keep PowerDNS read results. Cache invalidations are process-local: with several GoZone instances sharing one PowerDNS, a zone created on another instance can remain invisible, and a zone deleted there can remain visible, for up to this TTL on the other instances — lower it (or set `0` to disable retained zone caching) when that staleness window matters. Server info, statistics and TSIG key caches keep their own fixed TTLs.

The PowerDNS client never follows HTTP redirects: the API key travels in the `X-API-Key` header, which `net/http` does not strip on cross-host redirects, so following one could replay the credential to the redirect target (possibly over plaintext). Configure the final `powerdns.api_url` directly — a proxy that answers a 3xx instead of proxying makes the request fail with that status as an API error.

### Authentication

| YAML Path | Environment Variable | Default |
|-----------|---------------------|---------|
| `auth.session_duration_hours` | `GOZONE_SESSION_DURATION` | `24` |
| `auth.bcrypt_cost` | `GOZONE_BCRYPT_COST` | `12` |
| `auth.max_api_keys_per_user` | `GOZONE_MAX_API_KEYS` | `10` |
| `auth.idle_timeout_minutes` | `GOZONE_IDLE_TIMEOUT_MINUTES` | `30` |
| `auth.absolute_session_timeout_hours` | `GOZONE_ABSOLUTE_SESSION_TIMEOUT_HOURS` | `24` |

`idle_timeout_minutes` forces re-authentication after that many minutes of inactivity (even if the JWT has not expired). `absolute_session_timeout_hours` caps the total session lifetime across transparent refreshes: while a session stays active and below the cap, the access JWT is silently refreshed near its expiry (the session "slides" up to the cap). For refresh to trigger it must be greater than or equal to `session_duration_hours`. Both apply to local **and** SSO sessions and are enforced cluster-wide via the `sessions` table (an in-memory cache coarsens writes, so cross-instance idle lags by at most ~1 minute). Set both `0` for the classic behaviour: a session lives exactly `session_duration_hours`.

### Single Sign-On (OpenID Connect / OAuth2)

GoZone can delegate login to one or more external identity providers using
OpenID Connect (OIDC) — Authorization Code flow with PKCE (S256), an
AES-256-GCM **encrypted** `state` parameter (confidentiality + CSRF), a
`nonce`, JWKS ID-token verification, just-in-time user provisioning,
role/group mapping from claims, and RP-initiated logout.
Built-in provider presets: **Gitea**, Google, GitLab, Keycloak, Authentik,
Azure AD (any other name is treated as a generic OIDC provider).

| YAML Path | Environment Variable | Default |
|-----------|---------------------|---------|
| `oidc.enabled` | `GOZONE_OIDC_ENABLED` | `false` |
| `oidc.allow_local_login` | `GOZONE_OIDC_ALLOW_LOCAL_LOGIN` | `true` |
| `oidc.allowed_email_domains` | `GOZONE_OIDC_ALLOWED_EMAIL_DOMAINS` | *(empty)* |
| `oidc.auto_provision` | `GOZONE_OIDC_AUTO_PROVISION` | `false` |
| `oidc.require_verified_email` | `GOZONE_OIDC_REQUIRE_VERIFIED_EMAIL` | `true` |
| `oidc.default_role` | `GOZONE_OIDC_DEFAULT_ROLE` | `user` |
| `oidc.scopes` | `GOZONE_OIDC_SCOPES` | `[openid, profile, email]` |
| `oidc.role_claim` | `GOZONE_OIDC_ROLE_CLAIM` | *(none)* |
| `oidc.admin_role_values` | `GOZONE_OIDC_ADMIN_ROLE_VALUES` | `[]` |
| `oidc.operator_role_values` | `GOZONE_OIDC_OPERATOR_ROLE_VALUES` | `[]` |
| `oidc.group_claim` | `GOZONE_OIDC_GROUP_CLAIM` | *(none)* |
| `oidc.group_mapping` | *(YAML only)* | `{}` |
| `oidc.jwks_cache_ttl_minutes` | `GOZONE_OIDC_JWKS_CACHE_TTL_MINUTES` | `60` |

Each entry in `oidc.providers[]` needs `name`, `issuer_url`, `client_id`, and
`client_secret` (plus optional `display_name` and `scopes`). The redirect URI
to register at the provider is always
`https://<your-gozone-host>/auth/oidc/<name>/callback`.

Minimal example (Gitea):

```yaml
oidc:
  enabled: true
  auto_provision: true
  providers:
    - name: gitea
      issuer_url: "https://gitea.example.com"
      client_id: "gozone"
      client_secret: "<secret>"
```

A single provider can also be declared entirely from environment variables
(`GOZONE_OIDC_PROVIDER_NAME` / `_ISSUER_URL` / `_CLIENT_ID` / `_CLIENT_SECRET`).

> GoZone is an OIDC client and requires an `id_token`. Providers that only do
> OAuth2 without an id_token (e.g. GitHub user OAuth) cannot be used directly —
> front them with an OIDC-capable IdP (Dex/Keycloak/Authentik).

**Full setup instructions and per-provider examples (Gitea, Google, GitLab,
Keycloak, Authentik, Azure AD), role/group mapping, RP-initiated logout, and a
troubleshooting table live in [docs/SSO.md](./docs/SSO.md).**

### Password policy

A password complexity policy is enforced whenever a password is set or changed: user creation, the admin user-edit form, and `gozone user reset-password`. The initial admin seed is exempt (one-time bootstrap). Defaults are secure-by-default; relax them here or via the `GOZONE_PASSWORD_*` env vars.

| YAML Path | Environment Variable | Default | Description |
|-----------|---------------------|---------|-------------|
| `password.min_length` | `GOZONE_PASSWORD_MIN_LENGTH` | `8` | Minimum length in runes. `0` disables the length check. |
| `password.max_length` | `GOZONE_PASSWORD_MAX_LENGTH` | `72` | Maximum length in **bytes** (bcrypt's hard limit). `0` disables the check; values above 72 are rejected at startup. |
| `password.require_uppercase` | `GOZONE_PASSWORD_REQUIRE_UPPERCASE` | `true` | Require at least one uppercase letter. |
| `password.require_lowercase` | `GOZONE_PASSWORD_REQUIRE_LOWERCASE` | `true` | Require at least one lowercase letter. |
| `password.require_digit` | `GOZONE_PASSWORD_REQUIRE_DIGIT` | `true` | Require at least one digit. |
| `password.require_special` | `GOZONE_PASSWORD_REQUIRE_SPECIAL` | `true` | Require at least one non-letter/non-digit character (punctuation, symbol, space). |
| `password.history_size` | `GOZONE_PASSWORD_HISTORY_SIZE` | `0` | Number of previous hashes retained per user to prevent reuse (the current password always counts as used). `0` disables history. |
| `password.max_age_days` | `GOZONE_PASSWORD_MAX_AGE_DAYS` | `0` | Maximum password age in days. `0` (default) means passwords never expire. When a password is older than this, the user is forced to change it on next login, and an already-active local session is redirected on its next request (SSO sessions are exempt). Accounts without a local password (auto-provisioned by SSO) are exempt from password ageing, including API-key age refusal and the dashboard warning; setting a local password re-enables it. |
| `password.expiry_warn_days` | `GOZONE_PASSWORD_EXPIRY_WARN_DAYS` | `0` | Show a dashboard "password expiring soon" warning this many days before expiry. `0` disables the warning. Only meaningful when `max_age_days > 0`. |

An admin/operator password reset (`UpdateUser`, `gozone user reset-password`) flags the account `must_change_password`: on the next login the user is redirected to **Change Password** and the session is restricted to that page (plus `/logout`) until a new password is chosen. Admin user creation flags the account too by default — the "Require password change on first login" checkbox is pre-checked in the creation form, but an admin can uncheck it when the initial password is already strong. The same forced-change flow triggers when a password expires.

### Login Lockout (brute-force protection)

`/login` is always protected by an in-memory per-IP rate limiter (default 5/min, configurable via `rate_limits.login_per_ip_per_minute`). The knobs below add defence-in-depth against credential-stuffing and distributed brute-force:

| YAML Path | Environment Variable | Default | Description |
|-----------|---------------------|---------|-------------|
| `login_lock.max_failed_attempts` | `GOZONE_LOGIN_MAX_FAILED_ATTEMPTS` | `10` | Consecutive failed attempts per account before lock. `0` disables persistent lockout (the IP/username rate limiters still protect the endpoint). Failed attempts are counted across both login and the change-password page: a wrong current password there is journaled in `login_attempts` and counts toward the same lockout (with the same last-enabled-admin exemption), and a successful password change resets the counter. |
| `login_lock.lockout_duration_minutes` | `GOZONE_LOGIN_LOCKOUT_MINUTES` | `15` | How long the account stays locked. The window is fixed: further failures while locked are still journaled and counted, but they do not extend the expiry, so repeated failures cannot keep an account locked indefinitely; once the window expires, the next failed attempt starts a new lock. |
| `login_lock.username_rate_limit_per_minute` | `GOZONE_LOGIN_USERNAME_RATE_PER_MINUTE` | `5` | Per attempted username and source-IP pair limiter, compounded with the per-IP limit at the route level. `0` disables. |
| `login_lock.username_global_rate_limit_per_minute` | `GOZONE_LOGIN_USERNAME_GLOBAL_RATE_PER_MINUTE` | `60` | Cluster-wide ceiling on login attempts per minute per attempted username across **all** source IPs — the distributed-brute-force cap, shared across instances. Complements the per-pair limit; `0` disables. |
| `login_lock.attempts_retention_hours` | `GOZONE_LOGIN_ATTEMPTS_RETENTION_HOURS` | `24` | How long a login attempt is kept in the `login_attempts` audit table before being purged. |

The client IP is resolved through chi's `ClientIPFrom*` middleware: by default `ClientIPFromRemoteAddr` (TCP source only, fail-closed against XFF/Real-IP spoofing). When `server.trusted_proxies` is configured with a list of CIDR ranges, the middleware switches to `ClientIPFromXFF` and walks XFF right-to-left until the first non-trusted hop. Leave `trusted_proxies` empty when GoZone is directly reachable on the public Internet — an attacker in direct access cannot rotate `X-Forwarded-For` to bypass the rate-limit. The `/login` per-IP ceiling is configured under `rate_limits` (see [Rate Limits](#rate-limits)); the username pair and global ceilings retain the `login_lock` keys above.

All three authentication failure paths — unknown username, wrong password, locked account — return the **same** redirect target (`/login?error=invalid_credentials`) and the same generic banner ("Invalid username or password."). The mapping is centralised in `loginErrorMessages` so the raw query code cannot leak into the rendered template, closing the account-enumeration channel that a different error message (e.g. `account_locked`) would otherwise expose. The constant-time dummy bcrypt compare on unknown users covers the timing channel; per-IP, per-pair, per-username and persistent account lockouts cover the rate channel.

A `429 Too Many Requests` from a rate limiter is not a lockout and recovers differently: it recovers on its own as the relevant limiter budget refills — the cluster-wide fixed window rolls over and the in-process token bucket refills continuously — typically within about a minute (the `Retry-After` response header hints at the wait), and it needs no operator action. Changing the source IP only helps the per-IP and per-(username, IP) pair buckets — an exhausted global per-username bucket (`login_lock.username_global_rate_limit_per_minute`) counts attempts from every IP, so switching networks does not restore access to that username until the budget refills. None of the rate-limit families are affected by account unlocks or password resets: unlocking an account (`gozone user unlock` or the admin Unlock action) clears the persistent account lock but leaves the rate-limit counters untouched, and `gozone user reset-password` rotates the credentials without unlocking an account.

#### Recovering a locked admin

When the only admin account is locked (brute-force storm, manual lock, lost credentials, etc.) the Web UI is no longer reachable: the `Unlock` button on `/admin/users` requires another non-locked admin to act. The emergency recovery path is the `gozone user unlock` CLI subcommand, which opens the configured database directly and clears the lockout without going through the HTTP flow. Note this clears the persistent account lock only — rate-limit counters are not reset (see above). `gozone user reset-password` is the complementary operation: it rotates the credentials but does not unlock the account.

Both commands open the database **without running schema migrations**: an emergency binary built from a newer version must not silently migrate the production database. If the schema is older than the binary (e.g. the data directory was restored from a backup), start the server once first — it migrates on boot — or pass `--migrate` to the command. Against an unmigrated older schema the command fails with a missing table/column error.

```bash
# Unlock by username (case-insensitive lookup; default config.yaml).
gozone user unlock admin

# Unlock by numeric user ID — handy when the username is unknown.
gozone user unlock 1

# Custom config path (e.g. when running outside the install directory).
gozone user unlock admin --config /etc/gozone/config.yaml

# Also apply pending schema migrations before the operation.
gozone user unlock admin --migrate
```

In containerised deployments, exec into the running container first:

```bash
# Docker Compose (service name: gozone, see docker-compose.yml).
docker compose exec gozone gozone user unlock admin

# Kubernetes (adjust the deployment name and namespace).
kubectl exec -n gozone deploy/gozone -- gozone user unlock admin
```

The action is **idempotent**: unlocking an already-unlocked user is a no-op on the database side but still writes an `unlock_user_cli` entry in the `activity_logs` table, so the audit trail records the operator's intervention. The audit write is best-effort: a failure logs a warning and leaves the unlock itself untouched. Verify the unlock took effect by inspecting the user row:

```bash
# SQLite (default; adjust the path to match database.path in config.yaml)
sqlite3 /var/lib/gozone/gozone.db \
  "SELECT id, username, role, enabled, failed_login_attempts, locked_until FROM users WHERE id = 1;"

# PostgreSQL
psql -U gozone -d gozone \
  -c "SELECT id, username, role, enabled, failed_login_attempts, locked_until FROM users WHERE id = 1;"

# Recent unlock events from the audit trail
sqlite3 /var/lib/gozone/gozone.db \
  "SELECT id, user_id, action, created_at, substr(details, 1, 60) FROM activity_logs WHERE action LIKE 'unlock_user%' ORDER BY id DESC LIMIT 10;"
```

Common failure modes:

| Error | Cause | Fix |
|-------|-------|-----|
| `accepts 1 arg(s), received 0` | Target user argument omitted | Pass the id or username, e.g. `gozone user unlock admin`. |
| `user "ghost" not found` | Username typo or deleted account | Resolve the ID first with a `SELECT id, username FROM users` query. |
| `open database: ...` | Binary cannot reach the configured DB | Check `--config` points at the right file and the process has read/write access to the data directory. |

#### Resetting a forgotten password

The `gozone user reset-password` CLI subcommand sets a new bcrypt password hash directly in the database, bypassing the HTTP flow. It is the supported counterpart to `gozone user unlock` for the "admin password lost" case.

```bash
# Interactive prompt (no echo, with confirmation) — recommended.
gozone user reset-password admin

# Non-interactive: read the password from stdin (e.g. piped from a secret store).
gozone user reset-password admin < /run/secrets/gozone-admin-password

# Non-interactive flag (convenient but the value is visible in the process
# list and shell history; prefer the prompt or stdin).
gozone user reset-password admin --password 's3cret!'
```

Like `unlock`, the reset attempts a `reset_password_cli` entry in `activity_logs` with `user_id = NULL` (the actor is the shell operator, identified as `user@host`) once the password change has committed, so the audit trail records the intervention. The audit write is best-effort: a failure logs a warning and leaves the reset itself untouched.

### Rate Limits

Per-minute HTTP rate-limit ceilings. Every value must be at least 1 — `0` or a negative value fails startup. The login, change-password and SSO ceilings are enforced twice (an in-process limiter in front, plus a cluster-wide mirror on the shared `rate_limit_counters` table); the API and readiness ceilings are per-instance anti-flood throttles.

| YAML Path | Environment Variable | Default | Description |
|-----------|---------------------|---------|-------------|
| `rate_limits.api_per_key_per_minute` | `GOZONE_RATE_LIMITS_API_PER_KEY_PER_MINUTE` | `100` | Authenticated API requests per API key. REST and MCP share the same limiter instances. |
| `rate_limits.api_per_ip_per_minute` | `GOZONE_RATE_LIMITS_API_PER_IP_PER_MINUTE` | `300` | API requests per source IP, counted before authentication so a key-rotation flood is refused before any API-key database lookup. |
| `rate_limits.login_per_ip_per_minute` | `GOZONE_RATE_LIMITS_LOGIN_PER_IP_PER_MINUTE` | `5` | Login attempts per source IP. |
| `rate_limits.change_password_pair_per_minute` | `GOZONE_RATE_LIMITS_CHANGE_PASSWORD_PAIR_PER_MINUTE` | `5` | Change-password attempts per (user, IP) pair — one user's retry burst cannot 429 another user behind the same NAT address. |
| `rate_limits.change_password_user_per_minute` | `GOZONE_RATE_LIMITS_CHANGE_PASSWORD_USER_PER_MINUTE` | `30` | Change-password attempts per user across all source IPs (the distributed current-password-guessing cap). |
| `rate_limits.sso_per_ip_per_minute` | `GOZONE_RATE_LIMITS_SSO_PER_IP_PER_MINUTE` | `30` | OIDC login/callback hits per source IP. One SSO sign-in costs two route hits (redirect + callback), so a value below 2 breaks the sign-in pair. |
| `rate_limits.health_ready_per_minute` | `GOZONE_RATE_LIMITS_HEALTH_READY_PER_MINUTE` | `120` | Unauthenticated `/health/ready` probes per source IP. Keep at or above the deployment's probe traffic — a lower value (e.g. several pods' kubelet probes aggregating behind one node IP) can mark healthy pods unhealthy. |

Config files are decoded strictly (unknown keys fail startup), so older binaries reject a config carrying this section: remove the `rate_limits` block before downgrading.

### Admin User (initial seed)

| YAML Path | Environment Variable | Default |
|-----------|---------------------|---------|
| `admin.username` | `GOZONE_ADMIN_USERNAME` | `admin` |
| `admin.password` | `GOZONE_ADMIN_PASSWORD` | `admin` |
| `admin.email` | `GOZONE_ADMIN_EMAIL` | `admin@gozone.local` |
| `admin.first_name` | `GOZONE_ADMIN_FIRST_NAME` | `Admin` |
| `admin.last_name` | `GOZONE_ADMIN_LAST_NAME` | `User` |

### Logging

| YAML Path | Environment Variable | Default |
|-----------|---------------------|---------|
| `logging.level` | `GOZONE_LOG_LEVEL` | `info` |

GoZone writes structured (`log/slog`) key-value logs to **stderr** — one line per request plus lifecycle and error events. Valid levels are `debug`, `info`, `warn`, `error`.

**Controlling volume.** Access logs (one `request` line per HTTP request) are emitted at `info`; on a busy deployment that is the dominant volume. Setting `logging.level: warn` silences them while keeping warnings, errors and lifecycle events (`error` keeps errors only). `debug` additionally surfaces the OIDC discovery details.

**Rotation.** GoZone deliberately performs no in-process log rotation: writing to files and rotating them would fight the process supervisor and hide logs from `docker logs` / `kubectl logs`. Size-capping and retention belong to whatever runs the process:

- **Docker**: `--log-opt max-size=10m --log-opt max-file=3` (json-file driver), or the equivalent in the daemon/compose `logging:` block.
- **systemd**: journald owns the stream (`StandardOutput=journal`); cap with `SystemMaxUse=`/`SystemMaxFileSize=` in `journald.conf`.
- **Kubernetes**: the kubelet rotates container logs (`container-log-max-size`, `container-log-max-files`).

Database-side logs are bounded separately: `activity.retention_days` purges the audit trail and `login_lock.attempts_retention_hours` the login-attempt table (see below).

### Activity Log Retention

| YAML Path | Environment Variable | Default |
|-----------|---------------------|---------|
| `activity.retention_days` | `GOZONE_ACTIVITY_RETENTION_DAYS` | `90` |
| `activity.batch_size` | `GOZONE_ACTIVITY_BATCH_SIZE` | `1000` |

Set `activity.retention_days` to `0` to keep activity logs indefinitely.

### Secret Key

**Important**: If no `server.secret_key` is set in the config file or via `GOZONE_SECRET_KEY`, a random 32-byte key is auto-generated at startup. For security the generated key is **not** written to the logs, so it cannot be recovered after startup — the key changes on every restart, invalidating all sessions and CSRF tokens. Always set `GOZONE_SECRET_KEY` or add `server.secret_key` to `config.yaml` for a stable key.

The master secret is split into independent JWT and CSRF sub-keys via HKDF-SHA256, so compromise of one sub-key does not reveal the other.

To generate a persistent key:
```bash
openssl rand -hex 32
```

### HTTPS Configuration

GoZone does not terminate TLS itself: the server serves plain HTTP (there is no built-in `ServeTLS` path, and ports below 1024 are rejected at startup as privileged). Run it behind a TLS-terminating reverse proxy in production.

Session cookies use the `Secure` flag and `SameSite=Strict`. Both the session and the CSRF cookie get `Secure` automatically whenever the request arrives over HTTPS — detected per request from the TLS connection or from `X-Forwarded-Proto: https` when the client is a configured trusted proxy (`server.trusted_proxies`). No setting is required, and plain-HTTP development keeps working.

> `server.secure_cookies` (`GOZONE_SECURE_COOKIES`) is **no longer read**: the per-request TLS detection described above replaced it. The key is still accepted in YAML/env for backward compatibility and is otherwise ignored.

**Reverse proxy (the supported setup)**

Run GoZone behind nginx, Caddy, or Traefik:

```nginx
# nginx example
server {
    listen 443 ssl;
    server_name dns-admin.example.com;

    ssl_certificate     /etc/ssl/certs/example.com.pem;
    ssl_certificate_key /etc/ssl/private/example.com.key;

    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_set_header X-Forwarded-Proto https;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header Host $host;
    }
}
```

### High Availability / Multi-Instance Deployments

GoZone keeps durable auth/security state in the shared database and coordinates multi-instance DNS writes there, so several instances can run behind a load balancer. A few protections remain **per-node** (in-process); this section documents which is which so operators can size their deployment and their expectations.

**Cluster-wide (shared via the database)** — identical on every instance, enforced consistently regardless of which instance handles a request:

- Users, roles, enable/disable and lock state; the persistent brute-force lockout (`locked_until`, `failed_login_attempts`) and manual admin locks (`manual_lock_until`).
- **Login rate limiting** — three limiter families protect `/login`: per-IP (default `5/min`, `rate_limits.login_per_ip_per_minute`), per-(username, IP) pair (`login_lock.username_rate_limit_per_minute`) and the global per-username ceiling across all source IPs (`login_lock.username_global_rate_limit_per_minute`). Every family is enforced twice — an in-process limiter in front as a cheap flood gate, plus a cluster-wide counterpart backed by the shared `rate_limit_counters` table under namespaced bucket keys (`login:ip:` / `login:pair:` / `login:user:`, so a crafted username can never collide with another family's bucket). The OIDC login/callback endpoints draw from their **own** dedicated per-IP budget (`sso:ip:`, default `30/min`, `rate_limits.sso_per_ip_per_minute`, enforced twice like the login families): one SSO sign-in costs two route hits, and SSO traffic behind a shared egress address must not exhaust — nor be exhausted by — the password-login budget. Every replica draws from the same per-minute budget, so the ceiling does not scale with the instance count; the database counter is the authoritative budget. Window boundaries derive from each instance's clock, so small clock skew between replicas can shift a boundary slightly (the budget itself stays shared).
- Password policy, password history and password expiry.
- Session idle/absolute lifetime (the `sessions` table) and JWT revocation (`tokens_valid_after`, plus the per-`jti` `revoked_tokens` table).
- API keys, activity/login-attempt audit, and OIDC account linking (`external_identities`).
- **OIDC `state` single-use consumption** (`oidc_consumed_states` table) — the anti-replay check for the SSO redirect is cluster-wide: each `state` is consumed exactly once in the shared database, so a captured `state` replayed at any instance is rejected, and a database failure fails the callback closed before the IdP token exchange.
- **Record read-modify-write serialization** — create/update/delete/batch/template operations take a per-zone advisory lock in the shared MySQL/PostgreSQL database. Every instance serializes the full fetch→merge→PATCH sequence for a zone, preventing concurrent replicas from silently overwriting each other's records. The advisory locks live on a dedicated second connection pool, so each replica opens up to 2× `database.max_open_conns` connections (application pool + zone-lock pool) — size the setting against the database server's `max_connections` multiplied by the replica count.

**Per-node (in-memory, NOT shared across instances):**

- **Anti-flood throttles** — API per-IP (default `300/min`, `rate_limits.api_per_ip_per_minute`), API per-key (default `100/min`, `rate_limits.api_per_key_per_minute`) and readiness-probe (default `120/min`, `rate_limits.health_ready_per_minute`) rate limiting. The effective ceiling scales with the instance count: with *N* instances a single client can sustain up to roughly *N×* the configured rate (one fresh bucket per instance). These are flood throttles rather than security budgets, and the readiness limiter in particular must not depend on the database it probes; login limiting (above) and account lockout cap the security-relevant traffic regardless of instance count.
- **Session-tracker cache** — an in-memory cache coarsens idle/absolute writes, so cross-instance inactivity detection lags by at most ~1 minute; it always falls back to the shared `sessions` table, so the limit itself is still cluster-wide.

**Mitigations for stricter per-client guarantees:** enable session affinity ("sticky sessions") at the load balancer — hashing on the `gozone_session` cookie routes a given client to one instance, restoring single-node accounting for the per-node anti-flood throttles. This reduces horizontal spreading for that traffic, so weigh it against your load-balancing goals.

**Required for any multi-instance setup:**

- A **shared database** (PostgreSQL or MySQL). A per-node SQLite file is *not* shared and must not be used across instances.
- The **same `server.secret_key` on every instance.** The JWT, CSRF and OIDC keys are HKDF-derived from it; mismatched keys mean a session cookie minted by one instance is rejected by the others (and CSRF/OIDC flows break). See [Secret Key](#secret-key).

## Web UI

### JavaScript Requirements

The interface degrades gracefully without JavaScript: page navigation, all forms, zone/record viewing and the dedicated record creation/edit pages work as plain server-rendered HTML. A `<noscript>` notice on every page names the features that need JavaScript:

- **Bulk selection and bulk delete** — the toolbar buttons are JS-initiated and inert without it; single-row delete buttons still work.
- **Inline record editing** — the per-row Edit/Save buttons need JS; the dedicated record edit page remains fully functional.
- **Deletion confirmation dialogs** — without JS, `data-confirm` forms submit directly, without the confirmation prompt.
- Cosmetic behaviour (theme toggle, sidebar collapse, dropdown filters) is JS-only but harmless to lose.

### Dashboard

Shows PowerDNS server status (connected/unreachable, version, daemon type), zone and user counts, query statistics, and recent activity logs.

### Zone View

Each zone page displays:
- **Records table** with color-coded type badges (A=blue, AAAA=violet, CNAME=orange, MX=pink, NS=cyan, etc.) and pagination by individual record rows (not RRSets), so the per-page limit always matches the number of visible table rows
- **RRSet comments** — view, add, or edit PowerDNS comments per RRSet via the inline editor and dedicated edit page; one comment per line in the textarea
- **DNSSEC management** — view, create, activate/deactivate, and delete DNSSEC keys (KSK/ZSK) with algorithm selection and DS record display
- **Zone metadata** (admin only) — manage ALLOW-AXFR-FROM, ALSO-NOTIFY, SOA-EDIT, NSEC3PARAM, PRESIGNED, and other PowerDNS metadata kinds
- **Activity logs** — history of changes to the zone
- **Export** (BIND zone file or CSV) — download all zone records
- **Import** (BIND or CSV) — upload and batch-create records into an existing zone
- **Danger zone** (admin only) — delete zone, notify, rectify
- **Clear cache** (admin only) — invalidate the local zone list cache for the current zone

### TSIG Keys

Manage TSIG keys for secured DNS operations (zone transfers, dynamic updates). Available to admin users under the TSIG Keys menu. Supports hmac-md5, hmac-sha1, hmac-sha256, and hmac-sha512 algorithms.

### DNSSEC

Admin users can manage DNSSEC for each zone directly from the zone view page. Create KSK (Key Signing Key) and ZSK (Zone Signing Key) pairs with selectable algorithms (RSA/SHA-256, RSA/SHA-512, ECDSA P-256, ECDSA P-384, Ed25519, Ed448). Activate/deactivate keys, view DS records for parent zone configuration, and delete deactivated keys. All operations are logged in the activity feed. Zone rectification is triggered automatically after every key operation (create, toggle, delete) and is also available via the Rectify button (admin-only) in the zone header.

### Export / Import

Export full zone records in RFC 1035 BIND zone file format or CSV with a single click from the zone view page. Import zone data by uploading a `.zone` or `.csv` file — records are parsed and batch-created into the existing zone. Both are restricted to users with group access to the zone.

Import offers two modes (merge is the default):

- **Merge** is record-additive: imported records are added to the existing zone state. Sibling records absent from the file are kept, new records keep their CSV `disabled` flag, exact duplicates keep the existing occurrence (first-occurrence wins), and comments on existing non-SOA record sets are preserved. An imported SOA replaces the existing SOA record set — the zone file carries the authoritative serial; if the imported SOA carries comments they replace the existing SOA comments, otherwise the existing ones are kept.
- **Replace** (opt-in) uses PowerDNS `REPLACE` semantics: for each name+type pair in the file, the existing RRSet is rewritten — sibling records within that name+type are dropped. Records under name+type pairs not referenced in the file are left untouched.

Both modes snapshot the affected pre-import record sets into the import's activity entry (bounded in size; when the snapshot is truncated the activity details note how many record sets were affected versus shown). The snapshot is an audit before-image, not a full recovery mechanism.

BIND names — record owners and RDATA targets alike — are resolved against the current `$ORIGIN` per RFC 1035: under `$ORIGIN example.com.`, `mail` in an MX record imports as `mail.example.com.`, and `target.example` in a CNAME imports as `target.example.example.com.`. Absolute names (trailing dot) are left unchanged. The `$ORIGIN` value itself follows the same rule: a dotless value (`$ORIGIN sub`) resolves against the current origin, an absolute value (`$ORIGIN sub.example.com.`) replaces it. Note the compatibility change: a dotless `$ORIGIN` used to be treated as absolute (`$ORIGIN example.com` meant `example.com.`); it now correctly means `example.com.example.com.` — add the trailing dot to absolute `$ORIGIN` values.

**Disabled records**: BIND export skips records marked `disabled` (the BIND format has no concept of disabled). CSV export keeps them with `disabled=true` so the round-trip is preserved.

**RRSet comments**: CSV export adds a `comment` column at the end of the row. Multiple comments per RRSet are joined with newlines into a single cell (using standard CSV embedded-newline quoting) and the same cell is repeated on every record row of that RRSet. On import, the cell is split on newlines (one `Comment` per line) and deduplicated across rows of the same RRSet. CSV files without the `comment` column still parse unchanged.

### RRSet Comments

GoZone exposes the PowerDNS API `comments` field for every RRSet. Comments are metadata strings attached to a whole RRSet (not to individual records) and are useful for ops notes like "managed by ops-team" or "created during migration XYZ".

- **Web UI**: a multi-line textarea (one comment per line) is available in the Add Records form, the batch create form, the dedicated Edit Record page, and the inline editor on the zone view. Existing comments are shown read-only under each record's content (styled as an italic blockquote).
- **CSV export/import**: round-trips through the optional `comment` column described above.
- **API**: pass a `comments` array in the RRSet payload when creating or updating records (see the API section below).
- **PowerDNS semantics**: the PATCH `comments` field *replaces* the entire comment list for the RRSet. GoZone preserves this behaviour — when you edit a record without touching the comment field, the existing comments are kept (the field is omitted from the PATCH body); when you add or change a comment, existing comments are echoed back and your changes are applied.
- **Clearing all comments**: the Add Records (batch-create) form, the dedicated Edit Record page and the inline editor each expose a comment textarea plus a "Clear all comments" checkbox. When checked, GoZone sends `"comments":[]` to PowerDNS, which deletes every existing comment for that RRSet. In the batch-create form the clear flag only applies when the submitted rows merge into an RRSet that already exists.

### Zone Groups

Admin users can create groups, assign zones to groups, and add users as members. Non-admin users only see zones assigned to groups they belong to. The "Groups" link is visible in the sidebar for admin users.

PowerDNS is the source of truth for the zone list, so a zone deleted or renamed directly in PowerDNS leaves its group assignments orphaned. GoZone garbage-collects those grant rows automatically: hourly in the background. The reconciliation is skipped whenever the PowerDNS zone list cannot be fetched — an unreachable PowerDNS is never interpreted as "all zones gone".

### Zone Templates

Admin users can define reusable DNS record templates that pre-populate records when creating new zones or applying to existing zones. Templates support variable substitution (`IP`, `IP6`, `MX_HOST`, `TTL`, `ZONE`, etc.) and include four built-in templates (standard, mail, web, redirect). Accessible under the Templates menu in the sidebar for admin users.

### User Management

Admin users can create, edit, and delete user accounts from the **Users** menu in the sidebar. The list shows username, email, name, role, status (Active/Disabled/Locked), and per-row actions (Edit, Lock/Unlock, Delete).

- **Self-DOS protection**: an admin cannot lock their own account from the UI; the self-lock attempt is rejected with a 400 error.
- **Account lockout**: the `Lock` button locks the account **until an administrator unlocks it** (Unlock button or `gozone user unlock`) and resets the failed-login counter — a manual lock deliberately does not ride the automatic `login_lock.lockout_duration_minutes` window, which would silently unfreeze a compromised account minutes later. Locked accounts show a yellow badge.
- **Unlock**: the `Unlock` button clears `locked_until` and resets the failed-login counter. The action is idempotent — unlocking a non-locked user still writes an `unlock_user` audit-log entry.
- **Audit trail**: every lock and unlock writes an `activity_logs` entry with the actor's ID and the target's username.
- **Last-admin guard**: the `UpdateUser` and `DeleteUser` handlers refuse to demote, disable, or delete the last enabled admin. The lock UI inherits this guard indirectly via the self-lock check (an admin cannot reach the lock button for the only admin).

### API Keys

Users can generate personal API keys for programmatic access. Keys are SHA-256 hashed before storage — the raw key is shown only once at creation time. Each key carries a scope, fixed at creation: `api:read` (GET/HEAD only on `/api/v1`), `api:write` (reads and writes on `/api/v1`), `mcp:read` or `mcp:write` (the MCP surface, see [MCP.md](./docs/MCP.md)). A key works only on its own surface, and a scope only restricts what the owner may already do. The per-user key cap counts all scopes together.

## API

GoZone exposes a REST API under `/api/v1` for automation (zone and record CRUD, statistics, health). The complete endpoint reference — authentication, rate limiting, error envelope, every zone/record operation with payload schemas and curl examples — lives in [API.md](./docs/API.md).

An **MCP server** (Model Context Protocol, for AI agents such as Claude Code) can expose the same operations over Streamable HTTP at `/mcp`, behind the same API-key authentication and zone authorization — disabled by default, see [MCP.md](./docs/MCP.md).

## Commands

| Make | Just | Description |
|------|------|-------------|
| `make build` | `just build` | Build the binary |
| `make run` | `just run` | Build and run locally |
| `make test` | `just test` | Run tests (bypassing the result cache) |
| `make test-verbose` | `just test-verbose` | Run tests with verbose output |
| `make test-race` | `just test-race` | Run tests with the race detector (same flags as CI) |
| `make clean` | `just clean` | Remove build artifacts and database |
| `make fmt` | `just fmt` | Format all source files |
| `make vet` | `just vet` | Run vet on all packages |
| `make gosec` | `just gosec` | Run security static analysis |
| `make update` | `just update` | Update all dependencies |
| `make docker-build` | `just docker-build` | Build Docker image |
| `make docker-up` | `just docker-up` | Start services with docker-compose |
| `make docker-down` | `just docker-down` | Stop services |

## Building from Source

Requirements: Go 1.27+. A C compiler (gcc/clang) is required only when building with the SQLite CGO driver; MySQL and PostgreSQL builds can use `CGO_ENABLED=0`.

```bash
make build   # or: just build
./bin/gozone server --config config.yaml
```

## License

MIT — see LICENSE file.
