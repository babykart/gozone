# GoZone REST API

All API endpoints are under `/api/v1` and require an API key. Keys are created via the Web UI at `/profile/api-keys` — the raw key is shown only once at creation time. Each key optionally carries an expiry (30 days / 90 days / 1 year / never, chosen at creation); an expired key stops authenticating immediately with HTTP 401 and the `API_KEY_EXPIRED` error code (`error`: `"api_key_expired"`), and the number of keys a user may own is capped by `auth.max_api_keys_per_user` (a total across all scopes).

## Authentication

Pass the API key using one of two headers:

```bash
# Option 1: X-API-Key header (preferred)
X-API-Key: gozone_<base64-encoded-key>

# Option 2: Authorization Bearer header
Authorization: Bearer gozone_<base64-encoded-key>
```

All examples below use the `X-API-Key` header.

### Scopes

Every key carries a scope, fixed at creation:

| Scope | Surface | Rights |
|-------|---------|--------|
| `api:read` | `/api/v1` | safe methods only (GET/HEAD) |
| `api:write` | `/api/v1` | reads and writes, still bounded by the key owner's role and zone grants |
| `mcp:read` | `/mcp` | MCP read-only tools, resources, prompts (see [docs/MCP.md](./MCP.md)) |
| `mcp:write` | `/mcp` | adds the MCP write tools — only effective when `mcp.read_only` is `false` |

Scopes only restrict: they never grant a right the owning user does not
have. A key works only on its own surface — a `mcp:*` key is refused on
`/api/v1` (and vice versa) with HTTP 403 `API_KEY_SCOPE_MISMATCH`. On the
REST surface, a write request (POST/PUT/DELETE) from an `api:read` key is
refused with HTTP 403 `INSUFFICIENT_SCOPE`; GET/HEAD requests are allowed.
The default for keys created before scopes existed is `api:write`.

> **Note:** the REST API authenticates exclusively with API keys. OpenID
> Connect single sign-on is a web-session feature (`/login` and
> `/auth/oidc/*`); it does not apply to `/api/v1`. Programs that need
> headless access should provision an API key for the user via the Web UI
> (or directly in the `api_keys` table). See [docs/SSO.md](./SSO.md) for SSO
> configuration.

## Rate Limiting

API requests are rate-limited to a default of **100 requests per minute per API key** (`rate_limits.api_per_key_per_minute`) and **300 requests per minute per source IP** (`rate_limits.api_per_ip_per_minute`, counted before authentication); REST and MCP share the same limiters. Exceeding the limit returns HTTP 429 with a `Retry-After` header and the standard error envelope (`code: RATE_LIMITED`).

## Zone Identifiers

Zone identifiers in URLs are canonicalised at the API boundary: whatever
spelling the client uses (`example.com`, `Example.COM.`, `example.com.`), the
value is lowercased and given a trailing dot before authorization, the
per-zone write lock, the PowerDNS calls and the audit trail key on it — the
same canonical form the MCP transport uses for its zone arguments, and the
same form group grants are stored under. Both spellings are therefore fully
interchangeable and serialize against each other.

## Error Responses

All errors return a JSON body:

```json
{
  "error": "human-readable label",
  "code": "ERROR_CODE",
  "message": "human-readable label"
}
```

| Error Code | HTTP Status | Meaning |
|------------|-------------|---------|
| `INVALID_JSON` | 400 | Malformed JSON body |
| `VALIDATION_ERROR` | 400 | Invalid input (domain name, record type, etc.) |
| `ZONE_NOT_FOUND` | 404 | Zone does not exist |
| `RECORD_NOT_FOUND` | 404 | Record does not exist |
| `CONFLICT` | 409 | Resource already exists |
| `UNAUTHORIZED` | 401 | Invalid or missing API key, the key's user is disabled, or the key's stored scope is unreadable |
| `API_KEY_EXPIRED` | 401 | The API key passed its expiry date |
| `API_KEY_INVALIDATED` | 401 | The key predates the owner's credential rotation (monotonic `credential_version`, or the legacy `tokens_valid_after` cutoff), the key's owner is flagged `must_change_password` (a forced change is pending), or the owner's password aged past `password.max_age_days` (accounts without a local password — auto-provisioned by SSO — are exempt from the age condition) |
| `FORBIDDEN` | 403 | Authenticated without the required role: user/group management is admin-only; DNS administration (zone create/delete) accepts admins and operators; or no zone-group grants access to the zone |
| `API_KEY_SCOPE_MISMATCH` | 403 | The key's scope belongs to another surface: an `mcp:*` key on `/api/v1`, or an `api:*` key on `/mcp` |
| `INSUFFICIENT_SCOPE` | 403 | An `api:read` key attempted a write method (POST/PUT/DELETE) on `/api/v1` |
| `RATE_LIMITED` | 429 | Per-key or per-IP rate limit exceeded; the response carries `Retry-After` |
| `ZONE_BUSY` | 409 | The zone's write lock was not acquired within the wait budget (another write is in flight); no mutation was applied — retry later |
| `ZONE_CREATE_ERROR` | 500 | PowerDNS rejected the zone creation (generic label; see `message`) |
| `ZONE_DELETE_ERROR` | 500 | PowerDNS rejected the zone deletion (generic label; see `message`) |
| `RECORD_ERROR` | 500 | A record operation failed upstream (generic label; see `message`) |
| `STATS_ERROR` | 500 | The PowerDNS statistics call failed (generic label; see `message`) |
| `LUA_UPDATES_DISABLED` | 400 | LUA record updates are disabled on the PowerDNS server |
| `UPSTREAM_AUTH_ERROR` | 502 | PowerDNS rejected GoZone's own API credentials — a server-side configuration problem; the client's API key is valid |
| `INTERNAL_ERROR` | 500 | Unexpected server error (also used when the zone-access lookup itself fails) |

Middleware-level rejections (authentication, admin gate, zone access) use the
same envelope as handler-level errors, so an API client never receives a
`text/plain` body.

## Zones

> **Zone IDs with slashes (RFC 2317):** reverse delegation zones such as
> `0/25.2.0.192.in-addr.arpa.` contain a `/`. In any `{zone_id}` path segment
> the `/` must be percent-encoded as `%2F`, e.g.
> `GET /api/v1/zones/0%2F25.2.0.192.in-addr.arpa.`; the same encoding applies
> to the web UI links and the MCP zone export fallback URL. The server decodes
> the path value once and keys authorization, locks and the audit trail on the
> canonical (decoded, lowercase, trailing-dot) form.

### List zones

```bash
curl -H "X-API-Key: gozone_yourkey" \
  http://localhost:8080/api/v1/zones
```

Response `200`:

```json
[
  {
    "id": "example.com.",
    "name": "example.com.",
    "kind": "Native",
    "serial": 2026062001,
    "dnssec": false,
    "masters": [],
    "account": "",
    "catalog": ""
  }
]
```

Users without DNS-admin rights (plain `user` role) only see zones assigned to
their groups; admins and operators see every zone.

### Get zone details

```bash
curl -H "X-API-Key: gozone_yourkey" \
  http://localhost:8080/api/v1/zones/example.com
```

Response `200`: single zone object (same format as list items).

### Export zone

```bash
curl -H "X-API-Key: gozone_yourkey" \
  http://localhost:8080/api/v1/zones/example.com/export?format=bind
```

Exports a zone as an RFC 1035 BIND zone file (`format=bind`, the default — `text/dns`, disabled records omitted) or as CSV (`format=csv` — `text/csv`, one row per record, disabled records flagged). The response carries a `Content-Disposition` attachment header (`example.com.zone` / `example.com.csv`) and is **never truncated**: this endpoint is the full-fidelity fallback the MCP `export_zone` tool and `gozone://zones/{zone}` resource point to when they cap their output at 1 MiB. Requires zone access (group grant or admin key); an unknown format answers `400 VALIDATION_ERROR`, a missing zone `404 ZONE_NOT_FOUND`. Output is byte-identical to the web export and the MCP surfaces (all three share the same rendering).

> **CSV formula safety:** record contents and comments are free text, and spreadsheet applications evaluate a cell starting with `=`, `+`, `-` or `@` as a formula even inside CSV quoting. The CSV export (web, REST and MCP share one renderer) therefore prefixes such lines with a single quote; the CSV import strips that prefix back off, so the export→import round trip is lossless. When authoring a CSV by hand for import, a literal leading apostrophe is written doubled (`''`) and a leading apostrophe before `= + - @` is treated as the escape marker.

### Create zone (admins and operators)

```bash
curl -X POST \
  -H "X-API-Key: gozone_yourkey" \
  -H "Content-Type: application/json" \
  -d '{"name":"newzone.com","kind":"Native","nameservers":["ns1.example.com.","ns2.example.com."]}' \
  http://localhost:8080/api/v1/zones
```

| Field | Type | Required | Default | Notes |
|-------|------|----------|---------|-------|
| `name` | string | **yes** | — | Domain name (trailing dot optional — canonicalised to lowercase + trailing dot automatically) |
| `kind` | string | no | `"Native"` | `Native`, `Master`, `Slave`, `Producer`, `Consumer` |
| `nameservers` | string[] | no | — | List of NS hostnames |
| `masters` | string[] | no | — | Required for `Slave`/`Consumer` |
| `catalog` | string | no | — | Catalog zone name |

Response `201`: the created zone object.

### Delete zone (admins and operators)

```bash
curl -X DELETE \
  -H "X-API-Key: gozone_yourkey" \
  http://localhost:8080/api/v1/zones/example.com
```

Response `200`:

```json
{"message": "zone deleted"}
```

## Records

### List records

Without query parameters, returns every RRSet in the zone as a JSON array:

```bash
curl -H "X-API-Key: gozone_yourkey" \
  http://localhost:8080/api/v1/zones/example.com/records
```

Response `200`:

```json
[
  {
    "name": "www.example.com.",
    "type": "A",
    "ttl": 300,
    "records": [
      {
        "name": "www.example.com.",
        "type": "A",
        "content": "1.2.3.4",
        "ttl": 300,
        "priority": 0,
        "disabled": false
      }
    ],
    "comments": []
  }
]
```

Pass the optional `name` and `type` query parameters to fetch a single RRSet (or all RRSets matching a name) without pulling the entire zone. They map to the PowerDNS API `rrset_name` / `rrset_type` query parameters:

```bash
# Every RRSet for a given name (any type)
curl -H "X-API-Key: gozone_yourkey" \
  "http://localhost:8080/api/v1/zones/example.com/records?name=www.example.com."

# One specific RRSet (name + type)
curl -H "X-API-Key: gozone_yourkey" \
  "http://localhost:8080/api/v1/zones/example.com/records?name=www.example.com.&type=A"
```

The `name` value is canonicalised against the zone the same way the write path does — trailing dot is added if missing (`www.example.com` → `www.example.com.`), the `@` shorthand resolves to the apex (`example.com.`), bare labels are expanded against the zone (`www` → `www.example.com.`), and the value is lowercased to match PowerDNS canonical names. Without this normalisation PowerDNS silently returns an empty list for names that are syntactically valid but missing the canonical trailing dot.

The response is always a JSON array (possibly empty when no match). `type` requires `name`; passing `type` alone returns `400 VALIDATION_ERROR`.

### Create record

```bash
# A record
curl -X POST \
  -H "X-API-Key: gozone_yourkey" \
  -H "Content-Type: application/json" \
  -d '{"name":"www.example.com","type":"A","ttl":300,"records":[{"content":"1.2.3.4"}]}' \
  http://localhost:8080/api/v1/zones/example.com/records

# MX record (priority is a separate field)
curl -X POST \
  -H "X-API-Key: gozone_yourkey" \
  -H "Content-Type: application/json" \
  -d '{"name":"example.com.","type":"MX","ttl":3600,"records":[{"content":"mail.example.com.","priority":10}]}' \
  http://localhost:8080/api/v1/zones/example.com/records

# SRV record (priority is a separate field; content is "weight port target")
curl -X POST \
  -H "X-API-Key: gozone_yourkey" \
  -H "Content-Type: application/json" \
  -d '{"name":"_sip._tcp.example.com","type":"SRV","ttl":3600,"records":[{"content":"5 5060 sipserver.example.com.","priority":10}]}' \
  http://localhost:8080/api/v1/zones/example.com/records

# CNAME record
curl -X POST \
  -H "X-API-Key: gozone_yourkey" \
  -H "Content-Type: application/json" \
  -d '{"name":"blog.example.com","type":"CNAME","ttl":300,"records":[{"content":"example.github.io."}]}' \
  http://localhost:8080/api/v1/zones/example.com/records

# TXT record (content is auto-quoted for PowerDNS)
curl -X POST \
  -H "X-API-Key: gozone_yourkey" \
  -H "Content-Type: application/json" \
  -d '{"name":"example.com.","type":"TXT","ttl":3600,"records":[{"content":"v=spf1 include:_spf.google.com ~all"}]}' \
  http://localhost:8080/api/v1/zones/example.com/records

# CAA record (value quoted per RFC 8659 presentation format; GoZone does not modify CAA content)
curl -X POST \
  -H "X-API-Key: gozone_yourkey" \
  -H "Content-Type: application/json" \
  -d '{"name":"example.com.","type":"CAA","ttl":3600,"records":[{"content":"0 issue \"letsencrypt.org\""}]}' \
  http://localhost:8080/api/v1/zones/example.com/records

# NAPTR record (RFC 3403: order pref flags service regexp replacement; last field is dotted)
curl -X POST \
  -H "X-API-Key: gozone_yourkey" \
  -H "Content-Type: application/json" \
  -d '{"name":"example.com.","type":"NAPTR","ttl":3600,"records":[{"content":"100 10 \"s\" \"SIP+D2U\" \"\" sipserver.example.com."}]}' \
  http://localhost:8080/api/v1/zones/example.com/records

# PTR record (IPv4 reverse DNS) — reverse zone, name is the host octet, content is the forward hostname
curl -X POST \
  -H "X-API-Key: gozone_yourkey" \
  -H "Content-Type: application/json" \
  -d '{"name":"42","type":"PTR","ttl":3600,"records":[{"content":"host.example.com."}]}' \
  http://localhost:8080/api/v1/zones/1.168.192.in-addr.arpa/records

# PTR record (IPv6 reverse DNS) — zone covers 2001:db8::/64, name is the host nibbles reversed
curl -X POST \
  -H "X-API-Key: gozone_yourkey" \
  -H "Content-Type: application/json" \
  -d '{"name":"1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0","type":"PTR","ttl":3600,"records":[{"content":"host6.example.com."}]}' \
  http://localhost:8080/api/v1/zones/0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa/records

# LUA record (dynamic answer computed by PowerDNS Lua) — wire form is "[scope] <QTYPE> \"script\"",
# so the script's double quotes are JSON-escaped; a script without quotes is quoted whole by GoZone
curl -X POST \
  -H "X-API-Key: gozone_yourkey" \
  -H "Content-Type: application/json" \
  -d '{"name":"*.8.0.1.example.com.","type":"LUA","ttl":3600,"records":[{"content":"PTR \"createReverse6('%33%.static.example.com.')\""}]}' \
  http://localhost:8080/api/v1/zones/example.com/records
```

> **POST appends, PUT replaces.** `POST /records` **merges** the supplied record(s) into any existing RRSet with the same `name` + `type`: sibling records already present are preserved, and the new ones are appended. This matches the web UI's "Add record" flow and the REST convention `POST = create/append`. To **replace** an entire RRSet (discarding its existing records), use `PUT /records`, which sends a PowerDNS `REPLACE`. Because POST reads the current RRSet before writing, adding a record to a busy RRSet is not atomic against a concurrent writer — for deterministic results use GET → modify → PUT.

| Field | Type | Required | Notes |
|-------|------|----------|-------|
| `name` | string | **yes** | Relative (`www`), absolute (`www.example.com.`), or `@` for apex |
| `type` | string | **yes** | Any valid DNS record type |
| `ttl` | int | no | Time-to-live in seconds. Accepted range `0`..`2147483647` (RFC 2181 maximum); values above the maximum are rejected with a 400. `0` or omitted: POST inherits the TTL of the existing (merged) RRSet — including an explicit `0` (no-cache RRSet stays no-cache) — else the 3600 default; PUT inherits the replaced RRSet's TTL — including an explicit `0` — when a replaced RRSet exists and the pre-read succeeds, else the 3600 default (a failed pre-read sends the submitted TTL as-is). Negative values are rejected with a 400. |
| `records` | array | **yes** | Array of record objects. Must contain at least one record — an empty array is rejected with a 400 (removing an RRSet is `DELETE`'s job, for both POST and PUT) |
| `records[].content` | string | **yes** | Record content. FQDN targets (CNAME, DNAME, NS, PTR, ALIAS, AFSDB, NAPTR, MX, SRV) get a trailing dot appended automatically if missing. For multi-field types where the FQDN is not the last field (SOA mname/rname, RP mbox/txtname, MINFO rmailbx/emailbx, NSEC next_domain), per-field normalisation is applied. TXT/SPF content is auto-quoted. NAPTR flags, service and regexp (fields 3 to 5) are character-strings and are auto-quoted on the wire (a quoted form with spaces is accepted; empty `""` is valid), while the numeric fields and the replacement must stay unquoted — quoting them is rejected with a 400. URI targets may be quoted strings containing spaces; URI priority and weight must stay unquoted. LUA content uses the wire form `[scope] <QTYPE> "<script segments>"`: the optional scope (`ALL`, `SELF`, `ONE`, `POOL:<name>` — accepted case-insensitively) is canonicalised with the keyword uppercased and the pool name preserved, the query type is uppercased, a script with no quotes is quoted whole, multiple quoted segments are preserved as-is, and mixing quoted with bare segments is rejected with a 400. |
| `records[].priority` | int | no | For MX and SRV types |
| `records[].disabled` | bool | no | Default `false` |
| `comments` | array | no | Array of RRSet comments (see below) |
| `comments[].content` | string | **yes** | Comment text |
| `comments[].account` | string | no | **Server-owned.** Accepted for wire compatibility but never stored as sent: a submitted comment whose `content` matches a stored comment inherits the stored `account`; new content gets `""`. **Always emitted, as `""` when unset** — PowerDNS rejects comment items missing the `account` key on PATCH; on read an absent key is accepted and normalised to `""` |
| `comments[].modified_at` | int | no | **Server-owned.** Accepted for wire compatibility but never stored as sent: a matching stored comment keeps its stored timestamp; new content omits the key (zero value) so PowerDNS stamps `modified_at` server-side |

For SRV records the content must be the bare `weight port target` form: if it embeds a leading priority, that value must equal `records[].priority`, otherwise the write is rejected with `400 VALIDATION_ERROR`.

> **LUA records.** A LUA record's content is executable Lua evaluated by the PowerDNS process, so two extra rules apply. PowerDNS must have LUA records enabled — the global `enable-lua-records` setting or the `ENABLE-LUA-RECORDS` zone metadata — otherwise the write fails upstream. On PowerDNS Auth 5.1+ the API additionally refuses LUA writes unless `enable-lua-record-updates=yes` is set in `pdns.conf` (GoZone surfaces that refusal as `400 LUA_UPDATES_DISABLED`). And in GoZone only DNS administrators (admins and operators) may create, edit, delete or import LUA records: a group-granted zone user is refused on every write path — HTTP `403` on the REST API and the web UI, a `FORBIDDEN` MCP error — even for a zone they can otherwise manage.

The `comments` array is omitted from the PATCH payload when left empty or absent, which tells PowerDNS to keep the RRSet's existing comments untouched. When provided, it *replaces* the entire comment list for the RRSet (PowerDNS `comments` semantics), so include every comment you want to keep. Every comment item carries an `account` field — PowerDNS rejects items missing the key on PATCH — emitted as `""` when no account was set; `modified_at` stays optional and PowerDNS fills in the server-side default when omitted.

> The REST API passes comment **content** through untouched: the array is forwarded to PowerDNS with no implicit deduplication, padding, or clearing. Comment **metadata** (`account`, `modified_at`) is server-owned and reconciled by the service layer before the PowerDNS PATCH: a submitted comment whose `content` exactly matches a stored comment of the same RRSet inherits the stored metadata (one-to-one, first match per duplicate), and a comment with new content is forwarded with `account: ""` and no `modified_at` key (the zero value is omitted from the JSON, letting PowerDNS stamp the timestamp server-side). Client-supplied metadata is never stored as sent. If you want to **add** a comment to an existing list, GET the RRSet first (returns the current `comments` with their stored metadata), merge your additions client-side, and PUT the combined list back — echoing the stored comments round-trips them unchanged under this reconciliation. The web UI's textarea + "Clear all comments" checkbox builds the patch for you on the form path; the API path leaves that work to the caller.
>
> **Clearing comments via the API.** The PUT body accepts an additional GoZone-only boolean `clear_comments` (write-only, never returned by GET). Setting `"clear_comments": true` purges every existing comment on the RRSet — it is the API counterpart of the web form's "Clear all comments" checkbox. The sentinel is exclusive: any `comments` array supplied in the same body is discarded. To replace existing comments atomically, GET → modify → PUT without the sentinel. `clear_comments` is consumed by GoZone and never reaches PowerDNS.
>
> **404 on record writes distinguishes two codes — on POST only.** POST first lists the zone's RRSets, then PATCHes PowerDNS: a 404 from the zone-list stage carries `ZONE_NOT_FOUND` (nothing was created, and the caller can act on the zone), while a 404 from the PATCH stage carries `RECORD_NOT_FOUND` (the write raced a concurrent delete). PUT and DELETE read the replaced RRSet best-effort only, so their 404s always carry `RECORD_NOT_FOUND`, whether the zone or the RRSet disappeared. Clients matching on the error code should accept both on a 404.

Response `201`:

```json
{"message": "record created"}
```

### Update record

```bash
# Replace the records for www.example.com.
curl -X PUT \
  -H "X-API-Key: gozone_yourkey" \
  -H "Content-Type: application/json" \
  -d '{"name":"www.example.com","type":"A","ttl":600,"records":[{"content":"5.6.7.8"}]}' \
  http://localhost:8080/api/v1/zones/example.com/records

# Purge every existing comment on the same RRSet (GoZone-only sentinel).
curl -X PUT \
  -H "X-API-Key: gozone_yourkey" \
  -H "Content-Type: application/json" \
  -d '{"name":"www.example.com","type":"A","ttl":600,"records":[{"content":"5.6.7.8"}],"clear_comments":true}' \
  http://localhost:8080/api/v1/zones/example.com/records
```

Response `200`:

```json
{"message": "record updated"}
```

### Delete record

```bash
curl -X DELETE \
  -H "X-API-Key: gozone_yourkey" \
  -H "Content-Type: application/json" \
  -d '{"name":"www.example.com","type":"A"}' \
  http://localhost:8080/api/v1/zones/example.com/records
```

Response `200`:

```json
{"message": "record deleted"}
```

## Statistics

```bash
curl -H "X-API-Key: gozone_yourkey" \
  http://localhost:8080/api/v1/stats
```

Response `200`:

```json
{
  "statistics": [
    {"name": "zone-cache-hits", "type": "Long", "value": 12345},
    {"name": "zone-cache-misses", "type": "Long", "value": 678}
  ],
  "zone_count": 3
}
```

`zone_count` reflects the number of zones visible to the authenticated user.

Ring statistics (`RingStatisticItem` — most-queried names, NXDOMAIN names) are
excluded upstream for every caller (`?includerings=false`), and
`MapStatisticItem` entries (client resolver IPs) are additionally stripped for
users who are not DNS admins (admin/operator). Non-admin responses carry
scalar statistics only.

## Health Endpoints (no auth required)

| Method | Path | Response |
|--------|------|----------|
| `GET` | `/health` | `{"status":"ok"}` |
| `GET` | `/health/ready` | Dependency check (DB ping + uncached PowerDNS call); returns 503 while either dependency is down. Default 120 requests/minute per source IP (`rate_limits.health_ready_per_minute`; 429 with `Retry-After` beyond) — keep probe intervals at or above a few seconds. |
| `GET` | `/health/live` | Liveness probe (constant response, no dependency checks, not rate-limited) |
## MCP (AI agents)

GoZone can also expose its DNS operations to MCP (Model Context Protocol)
clients over Streamable HTTP at `/mcp` — same API-key authentication, zone
authorization, rate limits and audit trail as this REST API. See
[MCP.md](./MCP.md) for activation, the tool list and client configuration.
