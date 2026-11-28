# Contributing to GoZone

Thank you for your interest in contributing to GoZone.

## Table of Contents

- [Code of Conduct](#code-of-conduct)
- [Reporting Bugs](#reporting-bugs)
- [Suggesting Features](#suggesting-features)
- [Development Setup](#development-setup)
- [Code Standards](#code-standards)
- [Project Conventions](#project-conventions)
- [Writing Tests](#writing-tests)
- [Commit Guidelines](#commit-guidelines)
- [Pull Request Process](#pull-request-process)
- [Review Process](#review-process)

## Code of Conduct

Be respectful, constructive, and inclusive. Assume good intent in all interactions.

## Reporting Bugs

Before submitting a bug report:

1. **Search existing issues** to avoid duplicates.
2. **Ensure you are on the latest version** — the bug may already be fixed.

A good bug report includes:

```
**Version**: output of `gozone version` (version, commit, build date, platform)
**Platform**: OS, architecture, Go version
**PowerDNS version**: if the bug relates to zone/record operations
**Steps to reproduce**:
  1. Go to '...'
  2. Click on '...'
  3. See error
**Expected behavior**: what should have happened
**Actual behavior**: what happened instead
**Logs**: relevant server logs (trim secrets)
```

For security vulnerabilities, **do not open a public issue**. Contact the maintainers directly.

## Suggesting Features

1. **Check the roadmap** in [ROADMAP.md](ROADMAP.md) to see if the feature is already planned.
2. **Open an issue** with the `enhancement` label.
3. **Describe the use case** — what problem does this solve?
4. **Propose a design** if you have one — mention affected packages, API changes, and migration considerations.

## Development Setup

**Requirements**:

- Go 1.27+
- C compiler (gcc/clang) — required for the SQLite CGO driver (MySQL/PostgreSQL-only builds can set `CGO_ENABLED=0`)
- Node.js — optional, for the frontend unit tests (`make test-js`)
- PowerDNS Authoritative Server (optional, for integration testing)

```bash
git clone https://github.com/babykart/gozone.git
cd gozone
make run    # or: just run
# Open http://localhost:8080 — admin / admin
```

### Environment

| Variable | Description | Default |
|----------|-------------|---------|
| `CGO_ENABLED` | `1` required for the SQLite driver; MySQL/PostgreSQL builds can use `0` | `1` |
| `GOZONE_ADMIN_PASSWORD` | Initial admin password | `admin` |
| `GOZONE_SECRET_KEY` | Derives the JWT/CSRF/OIDC keys via HKDF; set it for stable sessions across restarts | random, generated per restart if unset |

### Quick Reference

| Make command | Just command | Purpose |
|-------------|--------------|---------|
| `make build` | `just build` | Compile binary to `./bin/gozone` |
| `make run` | `just run` | Build and start server |
| `make test` | `just test` | Run all tests (bypassing the result cache) |
| `make test-verbose` | `just test-verbose` | Run tests with verbose output |
| `make test-race` | `just test-race` | Run tests with the race detector (same flags as CI) |
| `make test-js` | `just test-js` | Run frontend (app.js) unit tests (`node --test web/jstest/`) |
| `make fmt` | `just fmt` | Format all Go source files |
| `make vet` | `just vet` | Run static analysis |
| `make clean` | `just clean` | Remove build artifacts and database |
| `make gosec` | `just gosec` | Run security static analysis |
| `make docker-up` | `just docker-up` | Start services with docker-compose |
| `make update` | `just update` | Update all dependencies |

## Code Standards

### Formatting

All code must pass `go fmt ./...` before submission. The project uses `tab` indentation as per standard Go conventions.

```bash
make fmt   # go fmt ./...
make vet   # go vet ./...
```

### Linting

Run `go vet`, `staticcheck` and `gosec` after every code change. All issues must be resolved before submitting a PR:

```bash
make vet         # or: just vet
make staticcheck # or: just staticcheck
make gosec       # or: just gosec
```

- **`staticcheck` is mandatory** — it fails the build on every finding, in CI and locally (install with `go install honnef.co/go/tools/cmd/staticcheck@latest`).
- **`gosec` is mandatory** — it fails the build on every reported issue (no `-no-fail`), in CI and locally.
- Use `// #nosec Gxxx` annotations only for intentional suppressions (e.g., HTTP response writes, timing side-channel mitigation) and document the reason inline.
- The formatting gate runs `gofmt -l -s`: `make fmt` must leave no file listed.
- Failures from `just test`, `just staticcheck` or `just gosec` block a PR from being merged.

golangci-lint remains optional (it aggregates several linters, including staticcheck):

```bash
go install github.com/golangci/golangci-lint/cmd/golangci-lint@latest
golangci-lint run ./...
```

### Security

- Never log or expose secrets, passwords, or API key hashes — models use `json:"-"` to prevent serialization
- Validate all user input at handler boundaries
- Use parameterized SQL queries exclusively — never string-concatenate query values
- Set `server.secret_key` (or `GOZONE_SECRET_KEY`) explicitly in production: without it a random key is generated per restart, invalidating all sessions and CSRF tokens; the well-known placeholder value is detected and replaced at startup

## Project Conventions

### Architecture

GoZone follows a layered architecture:

```
main.go                   Minimal entry point (calls cmd.Execute())
cmd/                      CLI tree (Cobra): root, server, user (unlock, reset-password), version
cmd/server.go             HTTP server bootstrap, routing, wiring
internal/config/          Configuration (YAML + GOZONE_* env vars)
internal/database/        Multi-dialect SQL layer: SQLite, MySQL, PostgreSQL connections + migrations
internal/dnsops/          Transport-agnostic DNS operations (zones/records/stats): service layer
                          shared by the REST handlers and the MCP server (locks, audit, authorization)
internal/handlers/        HTTP handlers (web UI + REST API): thin adapters over dnsops
internal/mcpserver/       MCP server (Streamable HTTP) whose tools wrap dnsops
internal/middleware/      JWT auth, API key auth, zone authorization, rate limiting
internal/models/          Shared data structures
internal/oidc/            OpenID Connect single sign-on (discovery, PKCE, JWKS)
internal/pdns/            PowerDNS REST API client (ZoneService) with read-through cache
internal/validators/      DNS and input validation helpers
web/templates/            Embedded Go HTML templates
web/static/               Embedded CSS, JavaScript
web/jstest/               Frontend unit tests (not embedded in the binary)
```

### Handler Pattern

All handlers are methods on the `Handler` struct (`internal/handlers/handler.go`) which holds shared dependencies:

```go
type Handler struct {
    DB      *database.DB
    PDNS    pdns.ZoneService   // cached client behind an interface
    Cfg     *config.Config
    Tmpl    *template.Template
    Version version.Info
    OIDC    SSOService         // nil when single sign-on is unconfigured
    Ops     *dnsops.Service    // transport-agnostic DNS service layer
    zoneLocks *dnsops.ZoneLocks // per-zone write lock (same instance as Ops)
}
```

- **Web UI handlers** return rendered HTML via `h.render(w, r, template, data)`
- **API handlers** return JSON via `writeJSON(w, status, data)`
- **Error pages** use `h.renderError(w, r, message)` / `h.renderErrorStatus(w, r, status, message)`

### URL Parameters

Use Go 1.22+ `r.PathValue("name")` to extract URL path parameters — **not** `chi.URLParam`.

### Database

- **Three supported databases**: SQLite (`mattn/go-sqlite3`, requires CGO), MySQL/MariaDB (`go-sql-driver/mysql`) and PostgreSQL (`jackc/pgx/v5`, stdlib database/sql driver) — the `Dialect` interface (`internal/database/dialect.go`) abstracts the SQL differences (placeholder rebinding, upserts, migration locking)
- No ORM — all queries are raw SQL, routed through the `*database.DB` context-aware helpers (`ExecContext`, `QueryContext`, `QueryRowContext`, `BeginTx`)
- SQLite connections use `SetMaxOpenConns(1)` (serialized writes); MySQL/PostgreSQL do not
- Migrations are content-hash versioned with per-dialect advisory locking; the statements live in `internal/database/{sqlite,mysql,postgres}_dialect.go`
- New migrations should use `CREATE TABLE IF NOT EXISTS` and `CREATE INDEX IF NOT EXISTS` (MySQL uses inline index syntax — follow the existing entries in each dialect file)
- **Timestamps bound for the database are always UTC** (`time.Now().UTC()`). SQLite serializes `time.Time` with its offset and compares the resulting strings lexicographically; mixing offsets across DST transitions or multi-TZ deployments skews `WHERE expires_at <= ?`-style comparisons. MySQL/PostgreSQL normalize at the driver level but UTC is used uniformly for consistency. Instant-only comparisons in memory (`Before`/`After`/`Sub`) are timezone-agnostic and need no annotation.

### Auth Patterns

| Layer | Method |
|-------|--------|
| Web UI | JWT token in `gozone_session` cookie (HttpOnly, SameSite=Lax) |
| REST API | `X-API-Key` header or `Authorization: Bearer` |

### Naming

- Exported functions/types must have godoc comments starting with the name
- Unused imports are not allowed (`go vet` enforces this)
- Handler methods use descriptive names: `ListZones`, `CreateZone`, `ViewZone`

## Writing Tests

### Where to Put Tests

Tests are co-located with the source. For a file `foo.go`, create `foo_test.go` in the same package directory.

### Test Infrastructure

The project currently uses:

- **In-memory SQLite** (`testutil.NewTestDB(t)`) for unit and handler tests — under the `dbmatrix` build tag plus `GOZONE_TEST_DB_DRIVER`/`GOZONE_TEST_DB_DSN`, the same helper provisions a per-test database on a live MySQL/PostgreSQL server (CI runs this matrix on `mysql:8` and `postgres:16` service containers)
- **`httptest.NewServer`** to mock the PowerDNS API (`testutil.NewTestPDNSServer`)
- **`node --test web/jstest/`** for the frontend logic in `app.js` (pure Node, no npm dependencies)
- Standard Go `testing` package — no external test framework

When seeding test rows, retrieve ids with `DB.ExecReturnID` (or the `insertReturnID` helper in `internal/handlers/handler_test.go`), never raw `Exec` + `result.LastInsertId()` — the pgx stdlib driver does not implement `LastInsertId` and those seeds would break the dialect matrix.

### Writing a New Test

1. **Model/utility tests** — write standard table-driven tests:

```go
func TestMyFeature(t *testing.T) {
    tests := []struct {
        name    string
        input   string
        want    string
        wantErr bool
    }{
        {"valid input", "example.com", "example.com.", false},
        {"empty input", "", "", true},
    }
    for _, tt := range tests {
        t.Run(tt.name, func(t *testing.T) {
            got, err := MyFunc(tt.input)
            if (err != nil) != tt.wantErr {
                t.Fatalf("unexpected error: %v", err)
            }
            if got != tt.want {
                t.Errorf("got %q, want %q", got, tt.want)
            }
        })
    }
}
```

2. **Handler tests** — use `httptest` to mock the PowerDNS server and test endpoints:

```go
func TestMyHandler(t *testing.T) {
    h, srv := newTestHandlerWithPDNS(t, pdnsHandler)
    defer srv.Close()
    // ... test h.SomeHandler(w, r)
}
```

### Coverage

Run tests with coverage:

```bash
go test -cover ./...
go test -coverprofile=coverage.out ./...
go tool cover -html=coverage.out
```

The project tracks coverage goals by package in [ROADMAP.md](ROADMAP.md).

CI enforces a floor on total statement coverage: the test job fails below **83 %**. The floor is a regression guard, not a target — it was raised to 83 % when the default-suite total stood at 84.2 % after a long test-growth period; raise it as the suite grows. A quick local check before pushing:

```bash
go test -count=1 -coverprofile=coverage.out ./...
go tool cover -func=coverage.out | grep '^total:'
```

## Commit Guidelines

GoZone follows the [Conventional Commits](https://www.conventionalcommits.org/en/v1.0.0/) specification.

```
<type>(<scope>): <description>

[optional body]

[optional footer]
```

**Types**: `feat`, `fix`, `docs`, `style`, `refactor`, `test`, `chore`, `perf`, `ci`

**Examples**:

```
feat(handlers): [gozone] add batch record import endpoint
fix(middleware): [gozone] clear expired tokens from database
docs(readme): [gozone] add API configuration example
test(handlers): [gozone] cover IP validation
chore(deps): [gozone] bump golang-jwt to v5.2.3
refactor(pdns): [gozone] extract zone service interface
```

### Commit Best Practices

- Keep commits focused — one logical change per commit
- Write commit messages in imperative mood ("Add feature" not "Added feature")
- Reference issues in the footer: `Closes #42`

## Pull Request Process

1. **Fork the repository** and create a feature branch from `main`.
2. **Keep changes focused** — large PRs are harder to review; split into smaller ones.
3. **Follow the conventions** described in this document.
4. **Run tests locally** before pushing:

```bash
make fmt
make vet
make test-race   # same flags as CI
make test-js
make gosec
```

5. **Update documentation** if your change affects user-facing behavior:

   - `README.md` for feature additions or configuration changes
   - `ROADMAP.md` if completing a planned task (check the box)
   - `CHANGELOG.md` for user-visible changes (follow existing format)

6. **Submit the PR** with a clear title and description:

```
## Summary
Brief explanation of the change.

## Motivation
Why is this needed? Link related issues.

## Changes
- Bullet list of what changed
- Highlight breaking changes

## Testing
- [ ] Added unit tests for new code
- [ ] All existing tests pass
- [ ] Manually tested with PowerDNS X.Y.Z

## Checklist
- [ ] Code follows project conventions
- [ ] godoc comments added for exported symbols
- [ ] No hardcoded secrets or credentials
- [ ] `go fmt ./... && go vet ./...` passes
- [ ] `go test ./...` passes
- [ ] `gosec ./...` passes with **zero** issues (use `// #nosec Gxxx` only with inline justification)
```

## Review Process

### For Contributors

- Respond to review comments constructively
- Push additional commits to the same branch — avoid force-pushing after review starts
- Request re-review after addressing feedback

### For Reviewers

- Verify code follows conventions (imports, naming, handler pattern)
- Check that new exported symbols have godoc comments
- Ensure new functionality has corresponding tests
- Confirm no secrets, hardcoded credentials, or sensitive data are present
- Validate SQL queries use parameterized placeholders (no string concatenation)
- Approve only when `go fmt`, `go vet`, `go test ./...`, and `gosec ./...` pass with zero issues

### After Merge

- Delete the feature branch
- If the change completes a ROADMAP.md item, check the box in a follow-up PR or let the maintainer handle it
