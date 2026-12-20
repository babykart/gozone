package database

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"hash/fnv"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestPostgresDialect_DriverName(t *testing.T) {
	d := &postgresDialect{}
	if got := d.DriverName(); got != "pgx" {
		t.Errorf("expected driver pgx, got %s", got)
	}
}

// mustParseConnConfig rewrites dsn through the dialect and parses the result
// with pgx — no server needed, pgx.ParseConfig is purely local.
func mustParseConnConfig(t *testing.T, dsn string) *pgx.ConnConfig {
	t.Helper()
	cfg, err := pgx.ParseConfig((&postgresDialect{}).DSN(dsn))
	if err != nil {
		t.Fatalf("pgx.ParseConfig(%q): %v", dsn, err)
	}
	return cfg
}

// timezoneRuntimeParams returns every RuntimeParams value whose key matches
// "timezone" case-insensitively: the rewrite must collapse all case variants
// to exactly one lowercase timezone=UTC entry.
func timezoneRuntimeParams(cfg *pgx.ConnConfig) []string {
	var vals []string
	for k, v := range cfg.Config.RuntimeParams {
		if strings.EqualFold(k, "timezone") {
			vals = append(vals, v)
		}
	}
	return vals
}

// hasPlaintextFallback reports whether any connection fallback disables TLS —
// pgx's sslmode=prefer default produces exactly that shape, so its absence
// discriminates the injected sslmode=require from the pgx default.
func hasPlaintextFallback(cfg *pgx.ConnConfig) bool {
	for _, f := range cfg.Config.Fallbacks {
		if f.TLSConfig == nil {
			return true
		}
	}
	return false
}

// TestPostgresDialect_DSN_SSLMode pins the sslmode resolution on every output
// DSN: require is injected when the operator set nothing (lib/pq's default,
// removing pgx's plaintext-fallback prefer), an explicit value always wins.
func TestPostgresDialect_DSN_SSLMode(t *testing.T) {
	cases := []struct {
		name string
		dsn  string
		// wantTLS asserts the primary config; wantPlaintextFallback asserts
		// a nil-TLSConfig fallback exists (prefer/allow shape).
		wantTLS               bool
		wantPlaintextFallback bool
		wantInsecureSkip      bool
	}{
		{"keyword absent", "host=db.internal user=gozone dbname=gozone", true, false, true},
		{"url absent", "postgres://gozone@db.internal/gozone", true, false, true},
		{"keyword disable", "host=db.internal sslmode=disable", false, false, false},
		{"url disable", "postgres://gozone@db.internal/gozone?sslmode=disable", false, false, false},
		{"keyword prefer", "host=db.internal sslmode=prefer", true, true, true},
		{"url prefer", "postgres://gozone@db.internal/gozone?sslmode=prefer", true, true, true},
		{"keyword verify-full", "host=db.internal sslmode=verify-full", true, false, false},
		{"url verify-full", "postgres://gozone@db.internal/gozone?sslmode=verify-full", true, false, false},
		{"keyword explicit require", "host=db.internal sslmode=require", true, false, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			cfg := mustParseConnConfig(t, c.dsn)
			if got := cfg.Config.TLSConfig != nil; got != c.wantTLS {
				t.Errorf("TLSConfig present = %v, want %v", got, c.wantTLS)
			}
			if got := hasPlaintextFallback(cfg); got != c.wantPlaintextFallback {
				t.Errorf("plaintext fallback present = %v, want %v", got, c.wantPlaintextFallback)
			}
			if c.wantTLS && cfg.Config.TLSConfig.InsecureSkipVerify != c.wantInsecureSkip {
				t.Errorf("InsecureSkipVerify = %v, want %v", cfg.Config.TLSConfig.InsecureSkipVerify, c.wantInsecureSkip)
			}
		})
	}
}

// TestPostgresDialect_DSN_SSLModeIgnoresEnv pins that the injected
// sslmode=require resolves from the DSN alone: a PGSSLMODE in the environment
// must not weaken it (connection-string settings beat env vars in pgx).
func TestPostgresDialect_DSN_SSLModeIgnoresEnv(t *testing.T) {
	t.Setenv("PGSSLMODE", "disable")
	cfg := mustParseConnConfig(t, "host=db.internal user=gozone dbname=gozone")
	if cfg.Config.TLSConfig == nil {
		t.Error("TLSConfig must be set (require) even with PGSSLMODE=disable in the environment")
	}
	if hasPlaintextFallback(cfg) {
		t.Error("no plaintext fallback allowed: the DSN-injected require must win over PGSSLMODE")
	}
}

// TestPostgresDialect_DSN_QueryExecMode pins the default_query_exec_mode
// resolution: exec is injected when absent (pgx's cache_statement default
// creates named prepared statements, incompatible with PgBouncer transaction
// pooling), an explicit operator value always wins.
func TestPostgresDialect_DSN_QueryExecMode(t *testing.T) {
	cases := []struct {
		name string
		dsn  string
		want pgx.QueryExecMode
	}{
		{"keyword absent", "host=db.internal user=gozone dbname=gozone", pgx.QueryExecModeExec},
		{"url absent", "postgres://gozone@db.internal/gozone", pgx.QueryExecModeExec},
		{"keyword explicit cache_statement", "host=db.internal default_query_exec_mode=cache_statement", pgx.QueryExecModeCacheStatement},
		{"url explicit cache_statement", "postgres://gozone@db.internal/gozone?default_query_exec_mode=cache_statement", pgx.QueryExecModeCacheStatement},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			cfg := mustParseConnConfig(t, c.dsn)
			if cfg.DefaultQueryExecMode != c.want {
				t.Errorf("DefaultQueryExecMode = %v, want %v", cfg.DefaultQueryExecMode, c.want)
			}
			// pgx extracts the key from RuntimeParams; it must not leak into
			// the startup packet as a server GUC.
			if _, ok := cfg.Config.RuntimeParams["default_query_exec_mode"]; ok {
				t.Error("default_query_exec_mode must not remain in RuntimeParams")
			}
		})
	}
}

// TestPostgresDialect_DSN_TimezoneUTC pins the timezone resolution: every
// case-variant timezone key collapses to exactly one lowercase timezone=UTC
// runtime parameter (pgx sends RuntimeParams verbatim in the startup packet,
// and a mixed-case TimeZone is a DISTINCT map key from timezone — two
// conflicting GUCs in unspecified order).
func TestPostgresDialect_DSN_TimezoneUTC(t *testing.T) {
	cases := []struct {
		name string
		dsn  string
	}{
		{"keyword mixed-case variants", "host=db.internal TimeZone = 'Europe/Paris' TIMEZONE=UTC dbname=gozone"},
		{"url mixed-case variants", "postgres://gozone@db.internal/gozone?TIMEZONE=Europe%2FParis&TimeZone=foo"},
		{"keyword absent", "host=db.internal user=gozone dbname=gozone"},
		{"url absent", "postgres://gozone@db.internal/gozone"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			cfg := mustParseConnConfig(t, c.dsn)
			vals := timezoneRuntimeParams(cfg)
			if len(vals) != 1 || vals[0] != "UTC" {
				t.Errorf("exactly one timezone runtime param == UTC required, got %v (all params %v)", vals, cfg.Config.RuntimeParams)
			}
		})
	}
}

// TestPostgresDialect_DSN_TimezoneWinsOverPGTZ pins the env interaction: pgx
// imports PGTZ as RuntimeParams["timezone"], so the DSN key must collide with
// (and override, connstring-beats-env) it.
func TestPostgresDialect_DSN_TimezoneWinsOverPGTZ(t *testing.T) {
	t.Setenv("PGTZ", "Europe/Paris")
	cfg := mustParseConnConfig(t, "host=db.internal user=gozone dbname=gozone")
	if got := cfg.Config.RuntimeParams["timezone"]; got != "UTC" {
		t.Errorf("RuntimeParams[timezone] = %q, want UTC (DSN must override PGTZ)", got)
	}
	if vals := timezoneRuntimeParams(cfg); len(vals) != 1 {
		t.Errorf("PGTZ must not leave a second timezone entry, got %v", vals)
	}
}

// TestPostgresDialect_DSN_HostDefault pins the host resolution: lib/pq
// defaulted an omitted host to TCP localhost while pgx probes unix-socket
// directories, so host=localhost is injected when the DSN names none — in
// keyword and URL form, without losing an explicit port, and never overriding
// a host query parameter (libpq URL semantics: the query value wins).
func TestPostgresDialect_DSN_HostDefault(t *testing.T) {
	cases := []struct {
		name     string
		dsn      string
		wantHost string
		wantPort uint16
	}{
		{"keyword hostless", "user=gozone dbname=gozone", "localhost", 5432},
		{"url hostless", "postgres://user@/db", "localhost", 5432},
		{"url hostless with port", "postgres://user@:5433/db", "localhost", 5433},
		{"url query host wins", "postgres://user@/db?host=db.internal", "db.internal", 5432},
		{"keyword explicit host", "host=db.internal user=gozone", "db.internal", 5432},
		{"url explicit host and port", "postgres://user@db.internal:5433/db", "db.internal", 5433},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			cfg := mustParseConnConfig(t, c.dsn)
			if cfg.Host != c.wantHost {
				t.Errorf("Host = %q, want %q", cfg.Host, c.wantHost)
			}
			if cfg.Port != c.wantPort {
				t.Errorf("Port = %d, want %d", cfg.Port, c.wantPort)
			}
		})
	}
}

// TestPostgresDialect_DSN_KeywordLexer pins the keyword-form lexer: whitespace
// around '=', single-quoted values and backslash escapes are understood well
// enough to find pair boundaries, and untouched pairs are re-emitted verbatim.
func TestPostgresDialect_DSN_KeywordLexer(t *testing.T) {
	d := &postgresDialect{}

	t.Run("spaces around equals", func(t *testing.T) {
		got := d.DSN("host=db.internal sslmode = disable")
		if !strings.Contains(got, "sslmode = disable") {
			t.Errorf("pair with spaces around '=' must survive verbatim, got %q", got)
		}
		// sslmode=disable was detected: no require injected, TLS off.
		cfg := mustParseConnConfig(t, "host=db.internal sslmode = disable")
		if cfg.Config.TLSConfig != nil {
			t.Error("sslmode = disable (spaces) must be honoured: TLSConfig must be nil")
		}
	})

	t.Run("timezone text inside quoted value is not a key", func(t *testing.T) {
		in := "host=db.internal password='contains TimeZone=UTC text'"
		got := d.DSN(in)
		if !strings.Contains(got, "password='contains TimeZone=UTC text'") {
			t.Errorf("quoted password pair must survive verbatim, got %q", got)
		}
		cfg := mustParseConnConfig(t, in)
		if cfg.Password != "contains TimeZone=UTC text" {
			t.Errorf("password = %q, want the verbatim quoted value", cfg.Password)
		}
		if vals := timezoneRuntimeParams(cfg); len(vals) != 1 || vals[0] != "UTC" {
			t.Errorf("exactly one timezone entry == UTC required, got %v", vals)
		}
	})

	t.Run("backslash-escaped quote survives verbatim", func(t *testing.T) {
		in := `host=db.internal password='it\'s secret'`
		got := d.DSN(in)
		if !strings.Contains(got, `password='it\'s secret'`) {
			t.Errorf("backslash-escaped pair must survive verbatim, got %q", got)
		}
		cfg := mustParseConnConfig(t, in)
		if cfg.Password != "it's secret" {
			t.Errorf("password = %q, want %q", cfg.Password, "it's secret")
		}
	})

	t.Run("unquoted backslash escape survives verbatim", func(t *testing.T) {
		in := `host=db.internal password=it\'s`
		got := d.DSN(in)
		if !strings.Contains(got, `password=it\'s`) {
			t.Errorf("unquoted escaped pair must survive verbatim, got %q", got)
		}
		cfg := mustParseConnConfig(t, in)
		if cfg.Password != "it's" {
			t.Errorf("password = %q, want %q", cfg.Password, "it's")
		}
	})
}

// TestPostgresDialect_DSN_ExactOutput pins a few exact rewrites on simple
// inputs: managed parameters are appended in a stable order and the query
// part of URL DSNs is re-encoded deterministically.
// TestPostgresDialect_DSN_EdgeCases pins the normalization contract's edge
// cases: an EMPTY managed value counts as absent (lib/pq dropped empty URL
// values, so `sslmode=` must gain require — pgx's own empty-sslmode default
// is prefer with a plaintext fallback); managed keys are canonicalized to
// lowercase (pgx does not fold keyword case, so `SSLMode` would otherwise
// suppress the setting and travel to the server as an unknown runtime
// parameter); repeated URL parameters resolve FIRST-value-wins (lib/pq read
// with q.Get; pgx lets the last value win, which would flip
// sslmode=require&sslmode=disable to plaintext); and the keyword lexer
// accepts \v and \f as pair separators like both drivers do.
func TestPostgresDialect_DSN_EdgeCases(t *testing.T) {
	t.Run("empty sslmode url", func(t *testing.T) {
		cfg := mustParseConnConfig(t, "postgres://gozone@db.internal/gozone?sslmode=")
		if cfg.Config.TLSConfig == nil || hasPlaintextFallback(cfg) {
			t.Errorf("empty url sslmode must resolve to require-grade TLS, got TLSConfig=%v fallback=%v", cfg.Config.TLSConfig != nil, hasPlaintextFallback(cfg))
		}
	})
	t.Run("empty sslmode keyword", func(t *testing.T) {
		cfg := mustParseConnConfig(t, "host=db.internal sslmode=")
		if cfg.Config.TLSConfig == nil || hasPlaintextFallback(cfg) {
			t.Errorf("empty keyword sslmode must resolve to require-grade TLS, got TLSConfig=%v fallback=%v", cfg.Config.TLSConfig != nil, hasPlaintextFallback(cfg))
		}
	})
	t.Run("empty exec keyword", func(t *testing.T) {
		cfg := mustParseConnConfig(t, "host=db.internal default_query_exec_mode=")
		if cfg.DefaultQueryExecMode != pgx.QueryExecModeExec {
			t.Errorf("empty exec must default to exec, got %v", cfg.DefaultQueryExecMode)
		}
	})
	t.Run("empty host keyword", func(t *testing.T) {
		// "host=" at end of string is the empty-value case (after '=', the
		// lexer skips whitespace before reading the value, so
		// `host= sslmode=x` would make "sslmode=x" the VALUE — real libpq
		// grammar). The empty host counts as absent: localhost is injected.
		cfg := mustParseConnConfig(t, "sslmode=disable host=")
		if cfg.Host != "localhost" {
			t.Errorf("empty host must default to localhost, got %q", cfg.Host)
		}
	})
	t.Run("mixed-case keyword sslmode canonicalized", func(t *testing.T) {
		t.Setenv("PGSSLMODE", "disable")
		cfg := mustParseConnConfig(t, "host=db.internal SSLMode = require")
		if cfg.Config.TLSConfig == nil || hasPlaintextFallback(cfg) {
			t.Errorf("mixed-case SSLMode=require must be honored (require-grade TLS), got TLSConfig=%v fallback=%v", cfg.Config.TLSConfig != nil, hasPlaintextFallback(cfg))
		}
	})
	t.Run("mixed-case url sslmode canonicalized", func(t *testing.T) {
		cfg := mustParseConnConfig(t, "postgres://gozone@db.internal/gozone?SSLMode=disable")
		if cfg.Config.TLSConfig != nil {
			t.Error("mixed-case SSLMode=disable must be honored (no TLS)")
		}
	})
	t.Run("mixed-case keyword host canonicalized", func(t *testing.T) {
		cfg := mustParseConnConfig(t, "HOST = db.internal sslmode=disable")
		if cfg.Host != "db.internal" {
			t.Errorf("mixed-case HOST must be honored, got host %q", cfg.Host)
		}
	})
	t.Run("mixed-case keyword exec canonicalized", func(t *testing.T) {
		cfg := mustParseConnConfig(t, "host=db.internal Default_Query_Exec_Mode = cache_statement")
		if cfg.DefaultQueryExecMode != pgx.QueryExecModeCacheStatement {
			t.Errorf("mixed-case exec must be honored, got %v", cfg.DefaultQueryExecMode)
		}
	})
	t.Run("url repeated sslmode first wins require", func(t *testing.T) {
		cfg := mustParseConnConfig(t, "postgres://gozone@db.internal/gozone?sslmode=require&sslmode=disable")
		if cfg.Config.TLSConfig == nil || hasPlaintextFallback(cfg) {
			t.Error("first sslmode (require) must win over the later disable")
		}
	})
	t.Run("url repeated sslmode first wins disable", func(t *testing.T) {
		cfg := mustParseConnConfig(t, "postgres://gozone@db.internal/gozone?sslmode=disable&sslmode=require")
		if cfg.Config.TLSConfig != nil {
			t.Error("first sslmode (disable) must win over the later require")
		}
	})
	t.Run("url repeated host first wins", func(t *testing.T) {
		cfg := mustParseConnConfig(t, "postgres://gozone@:5432/gozone?host=first.internal&host=second.internal&sslmode=disable")
		if cfg.Host != "first.internal" {
			t.Errorf("first host value must win, got %q", cfg.Host)
		}
	})
	t.Run("url repeated exec first wins", func(t *testing.T) {
		cfg := mustParseConnConfig(t, "postgres://gozone@db.internal/gozone?default_query_exec_mode=cache_statement&default_query_exec_mode=exec")
		if cfg.DefaultQueryExecMode != pgx.QueryExecModeCacheStatement {
			t.Errorf("first exec value must win, got %v", cfg.DefaultQueryExecMode)
		}
	})
	t.Run("vertical tab pair separator", func(t *testing.T) {
		cfg := mustParseConnConfig(t, "sslmode=disable\vhost=db.internal")
		if cfg.Host != "db.internal" {
			t.Errorf("\\v-separated host pair must parse, got host %q", cfg.Host)
		}
	})
	t.Run("form feed pair separator", func(t *testing.T) {
		cfg := mustParseConnConfig(t, "sslmode=disable\fhost=db.internal")
		if cfg.Host != "db.internal" {
			t.Errorf("\\f-separated host pair must parse, got host %q", cfg.Host)
		}
	})
	t.Run("quoted empty sslmode keyword counts as absent", func(t *testing.T) {
		cfg := mustParseConnConfig(t, "host=db.internal sslmode=''")
		if cfg.Config.TLSConfig == nil || hasPlaintextFallback(cfg) {
			t.Errorf("quoted empty sslmode must resolve to require-grade TLS, got TLSConfig=%v fallback=%v", cfg.Config.TLSConfig != nil, hasPlaintextFallback(cfg))
		}
	})
	t.Run("quoted empty host keyword counts as absent", func(t *testing.T) {
		cfg := mustParseConnConfig(t, "host='' sslmode=disable")
		if cfg.Host != "localhost" {
			t.Errorf("quoted empty host must default to localhost, got %q", cfg.Host)
		}
	})
	t.Run("quoted empty exec keyword counts as absent", func(t *testing.T) {
		cfg := mustParseConnConfig(t, "host=db.internal default_query_exec_mode=''")
		if cfg.DefaultQueryExecMode != pgx.QueryExecModeExec {
			t.Errorf("quoted empty exec must default to exec, got %v", cfg.DefaultQueryExecMode)
		}
	})
	t.Run("url empty first occurrence suppresses later duplicate", func(t *testing.T) {
		cfg := mustParseConnConfig(t, "postgres://gozone@db.internal/gozone?sslmode=&sslmode=disable")
		if cfg.Config.TLSConfig == nil || hasPlaintextFallback(cfg) {
			t.Error("first empty sslmode wins: later disable must be ignored, require injected")
		}
	})
	t.Run("url non-empty first occurrence keeps value", func(t *testing.T) {
		cfg := mustParseConnConfig(t, "postgres://gozone@db.internal/gozone?sslmode=disable&sslmode=")
		if cfg.Config.TLSConfig != nil {
			t.Error("first disable must be kept; the later empty must not inject require")
		}
	})
	t.Run("url empty first host suppresses later duplicate", func(t *testing.T) {
		cfg := mustParseConnConfig(t, "postgres://gozone@:5432/gozone?host=&host=second.internal&sslmode=disable")
		if cfg.Host != "localhost" || cfg.Port != 5432 {
			t.Errorf("first empty host must win (localhost injected, port kept), got host=%q port=%v", cfg.Host, cfg.Port)
		}
	})
}

func TestPostgresDialect_DSN_ExactOutput(t *testing.T) {
	d := &postgresDialect{}

	kv := "host=localhost port=5432 user=gozone password=secret dbname=gozone"
	wantKV := kv + " sslmode=require default_query_exec_mode=exec timezone=UTC"
	if got := d.DSN(kv); got != wantKV {
		t.Errorf("keyword rewrite\nwant: %s\ngot:  %s", wantKV, got)
	}

	urlDSN := "postgres://gozone:secret@localhost:5432/gozone"
	// The managed parameters are appended in a fixed (non-alphabetical)
	// order; URL parameter order is behaviorally irrelevant — each key is
	// single-valued after first-wins collapse.
	wantURL := "postgres://gozone:secret@localhost:5432/gozone?sslmode=require&default_query_exec_mode=exec&timezone=UTC"
	if got := d.DSN(urlDSN); got != wantURL {
		t.Errorf("URL rewrite\nwant: %s\ngot:  %s", wantURL, got)
	}

	// An explicit sslmode survives and suppresses the require injection.
	kvDisable := "host=localhost dbname=gozone sslmode=disable"
	wantDisable := kvDisable + " default_query_exec_mode=exec timezone=UTC"
	if got := d.DSN(kvDisable); got != wantDisable {
		t.Errorf("keyword rewrite with explicit sslmode\nwant: %s\ngot:  %s", wantDisable, got)
	}
}

// TestPostgresDialect_DSN_URLSpaceEncoding pins the query re-encoding: pgx's
// libpq-exact URL parser does not decode '+' as a space (lib/pq's net/url
// based one did), so the rewrite must emit %20 — a value with a space must
// survive the round-trip byte-identically.
func TestPostgresDialect_DSN_URLSpaceEncoding(t *testing.T) {
	cfg := mustParseConnConfig(t, "postgres://gozone@db.internal/gozone?options=-c%20search_path%3Dmyschema")
	if got := cfg.Config.RuntimeParams["options"]; got != "-c search_path=myschema" {
		t.Errorf("options = %q, want %q (space must not become '+')", got, "-c search_path=myschema")
	}
}

// TestPostgresDialect_DSN_URLFragmentStripped pins the fragment handling: a
// fragment is meaningless in a PostgreSQL URI, and pgx's libpq-exact parser
// has no fragment rule — left in place it would glue onto the last query
// value and corrupt it (lib/pq's net/url-based parser silently dropped it).
func TestPostgresDialect_DSN_URLFragmentStripped(t *testing.T) {
	d := &postgresDialect{}
	got := d.DSN("postgres://gozone@db.internal/gozone?sslmode=disable#frag")
	if strings.Contains(got, "#") || strings.Contains(got, "frag") {
		t.Errorf("fragment must be stripped by the rewrite, got %q", got)
	}
	cfg := mustParseConnConfig(t, "postgres://gozone@db.internal/gozone?sslmode=disable#frag")
	if vals := timezoneRuntimeParams(cfg); len(vals) != 1 || vals[0] != "UTC" {
		t.Errorf("query values must survive the fragment strip, timezone params %v", vals)
	}
	if cfg.Config.TLSConfig != nil {
		t.Error("sslmode=disable must survive the fragment strip (TLSConfig must be nil)")
	}
}

// TestPostgresDialect_DSN_PassthroughOnParseError pins the failure contract:
// a DSN the rewriter cannot parse is returned untouched so the driver reports
// the error (mirroring the pre-pgx behavior for unparseable URL DSNs).
func TestPostgresDialect_DSN_PassthroughOnParseError(t *testing.T) {
	d := &postgresDialect{}
	for _, in := range []string{
		"postgres://%zz",                // invalid URL escape in authority
		"host='unterminated",            // unterminated quoted value
		`host='\`,                       // quoted terminal backslash: pgx reports "unterminated quoted string" there (unquoted drops it)
		`sslmode='\`,                    // same quoted-terminal-backslash mismatch, sslmode flavor
		"host=db.internal garbage",      // key without '='
		"host=db.internal ='novaluekey", // value without key
	} {
		if got := d.DSN(in); got != in {
			t.Errorf("unparseable DSN must pass through untouched\nin:  %q\ngot: %q", in, got)
		}
	}
	// pgx leniency regressions: a TERMINAL backslash is consumed and dropped
	// (both drivers' grammars), so these DSNs are NOT pass-throughs — the
	// defaults must still be injected over the pgx-accepted values.
	lenient := []struct {
		dsn  string
		want string
	}{
		{"host=db.internal sslmode=\\", "host=db.internal sslmode=require default_query_exec_mode=exec timezone=UTC"},
		{"host=db.internal password=secret\\", "host=db.internal password=secret sslmode=require default_query_exec_mode=exec timezone=UTC"},
		{"host=db.internal default_query_exec_mode=\\", "host=db.internal sslmode=require default_query_exec_mode=exec timezone=UTC"},
		{"sslmode=\\", "host=localhost sslmode=require default_query_exec_mode=exec timezone=UTC"},
	}
	for _, c := range lenient {
		if got := d.DSN(c.dsn); got != c.want {
			t.Errorf("terminal-backslash DSN must be lexed (pgx drops it)\ndsn:  %q\nwant: %q\ngot:  %q", c.dsn, c.want, got)
		}
	}
	// pgx consumes the closing quote and starts the next pair directly, so
	// quoted-empty followed by more content is NOT a pass-through either.
	glued := []struct {
		dsn       string
		checkHost string
	}{
		{"sslmode=''host=db.internal", "db.internal"},
		{"host=''sslmode=disable", "localhost"},
	}
	for _, c := range glued {
		cfg, err := pgx.ParseConfig(d.DSN(c.dsn))
		if err != nil {
			t.Errorf("glued quoted-empty DSN %q: parse: %v", c.dsn, err)
			continue
		}
		if cfg.Host != c.checkHost {
			t.Errorf("glued quoted-empty DSN %q: host = %q, want %q", c.dsn, cfg.Host, c.checkHost)
		}
	}
}

// TestPostgresDialect_DSN_DriverRegistered is the wiring smoke test: the pgx
// stdlib driver is registered under the dialect's DriverName and accepts the
// rewritten DSN without a server (no Ping).
func TestPostgresDialect_DSN_DriverRegistered(t *testing.T) {
	d := &postgresDialect{}
	db, err := sql.Open(d.DriverName(), d.DSN("host=db.internal user=gozone dbname=gozone"))
	if err != nil {
		t.Fatalf("sql.Open(%q) with rewritten DSN: %v", d.DriverName(), err)
	}
	defer db.Close() // #nosec G104 -- no connection was ever opened
}

func TestPostgresDialect_MaxOpenConns(t *testing.T) {
	d := &postgresDialect{}
	if got := d.MaxOpenConns(); got != 25 {
		t.Errorf("expected MaxOpenConns 25, got %d", got)
	}
}

// TestPostgresDialect_PoolSettings verifies the PostgreSQL pool is fully tuned
// — a warm idle pool matching the open limit, and a finite
// connection lifetime that recycles connections before PgBouncer / a cloud
// proxy or the server drops them.
func TestPostgresDialect_PoolSettings(t *testing.T) {
	d := &postgresDialect{}
	if got := d.MaxIdleConns(); got <= 0 || got > d.MaxOpenConns() {
		t.Errorf("MaxIdleConns must be in (0, MaxOpenConns=%d], got %d", d.MaxOpenConns(), got)
	}
	if got := d.ConnMaxLifetime(); got <= 0 {
		t.Errorf("Postgres ConnMaxLifetime must be positive (finite), got %v", got)
	}
}

// TestPostgresDialect_IsAlreadyExistsError verifies the SQLSTATE matching that
// lets the migration runner tolerate re-running an already-applied migration
// after a content edit.
func TestPostgresDialect_IsAlreadyExistsError(t *testing.T) {
	d := &postgresDialect{}
	codes := []struct {
		code string
		want bool
	}{
		{"42701", true},  // duplicate_column
		{"42P07", true},  // duplicate_table
		{"42710", true},  // duplicate_object
		{"42P01", false}, // undefined_table
		{"42601", false}, // syntax_error
	}
	for _, c := range codes {
		err := &pgconn.PgError{Code: c.code}
		if got := d.IsAlreadyExistsError(err); got != c.want {
			t.Errorf("IsAlreadyExistsError(SQLSTATE %q) = %v, want %v", c.code, got, c.want)
		}
	}
	// Wrapped error still matched via errors.As.
	wrapped := fmt.Errorf("apply migration: %w", &pgconn.PgError{Code: "42701"})
	if !d.IsAlreadyExistsError(wrapped) {
		t.Error("IsAlreadyExistsError must detect a wrapped *pgconn.PgError")
	}
	if d.IsAlreadyExistsError(nil) {
		t.Error("IsAlreadyExistsError(nil) must be false")
	}
	if d.IsAlreadyExistsError(errors.New("connection refused")) {
		t.Error("IsAlreadyExistsError must not match unrelated errors")
	}
}

// TestPostgresDialect_IsUniqueViolation verifies the SQLSTATE matching used
// to classify a UNIQUE-constraint violation. PostgreSQL
// surfaces these as unique_violation (23505).
func TestPostgresDialect_IsUniqueViolation(t *testing.T) {
	d := &postgresDialect{}
	codes := []struct {
		code string
		want bool
	}{
		{"23505", true},  // unique_violation
		{"42701", false}, // duplicate_column — DDL, not DML unique
		{"42P07", false}, // duplicate_table — DDL
		{"42710", false}, // duplicate_object — DDL
		{"23503", false}, // foreign_key_violation
		{"42P01", false}, // undefined_table
		{"42601", false}, // syntax_error
	}
	for _, c := range codes {
		err := &pgconn.PgError{Code: c.code}
		if got := d.IsUniqueViolation(err); got != c.want {
			t.Errorf("IsUniqueViolation(SQLSTATE %q) = %v, want %v", c.code, got, c.want)
		}
	}
	// Wrapped error still matched via errors.As.
	wrapped := fmt.Errorf("exec: %w", &pgconn.PgError{Code: "23505"})
	if !d.IsUniqueViolation(wrapped) {
		t.Error("IsUniqueViolation must detect a wrapped *pgconn.PgError")
	}
	if d.IsUniqueViolation(nil) {
		t.Error("IsUniqueViolation(nil) must be false")
	}
	if d.IsUniqueViolation(errors.New("connection refused")) {
		t.Error("IsUniqueViolation must not match unrelated errors")
	}
}

func TestPostgresDialect_Rebind(t *testing.T) {
	d := &postgresDialect{}
	q := "SELECT * FROM users WHERE id = ? AND name = ?"
	want := "SELECT * FROM users WHERE id = $1 AND name = $2"
	if got := d.Rebind(q); got != want {
		t.Errorf("expected %q, got %q", want, got)
	}
}

func TestRebindDollar_NoopWhenNoPlaceholders(t *testing.T) {
	q := "SELECT 1"
	if got := rebindDollar(q); got != q {
		t.Errorf("expected no-op for query without placeholders, got %q", got)
	}
}

func TestRebindDollar_NoDoubleCounting(t *testing.T) {
	q := "INSERT INTO t (a, b) VALUES (?, ?)"
	want := "INSERT INTO t (a, b) VALUES ($1, $2)"
	if got := rebindDollar(q); got != want {
		t.Errorf("expected %q, got %q", want, got)
	}
}

func TestRebindDollar_SkipsQuestionMarkInStringLiteral(t *testing.T) {
	q := "SELECT * FROM t WHERE a = ? AND b = 'what? no'"
	want := "SELECT * FROM t WHERE a = $1 AND b = 'what? no'"
	if got := rebindDollar(q); got != want {
		t.Errorf("expected %q, got %q", want, got)
	}
}

func TestRebindDollar_SkipsQuestionMarkInEscapedQuoteLiteral(t *testing.T) {
	q := "SELECT * FROM t WHERE a = ? AND b = 'it''s a ? test' AND c = ?"
	want := "SELECT * FROM t WHERE a = $1 AND b = 'it''s a ? test' AND c = $2"
	if got := rebindDollar(q); got != want {
		t.Errorf("expected %q, got %q", want, got)
	}
}

func TestRebindDollar_SkipsQuestionMarkInLineComment(t *testing.T) {
	q := "SELECT * FROM t -- why?\nWHERE a = ?"
	want := "SELECT * FROM t -- why?\nWHERE a = $1"
	if got := rebindDollar(q); got != want {
		t.Errorf("expected %q, got %q", want, got)
	}
}

func TestRebindDollar_ConsecutivePlaceholdersAfterLiteral(t *testing.T) {
	q := "SELECT 'lit?eral', ?, ?, 'more?'"
	want := "SELECT 'lit?eral', $1, $2, 'more?'"
	if got := rebindDollar(q); got != want {
		t.Errorf("expected %q, got %q", want, got)
	}
}

func TestPostgresDialect_Migrations_RequiredIndexes(t *testing.T) {
	d := &postgresDialect{}
	all := strings.Join(d.Migrations(), "\n")
	for _, name := range []string{
		"idx_activity_logs_user_id",
		"idx_activity_logs_zone_id",
		"idx_activity_logs_zone_created",
		"idx_activity_logs_created_at",
		"idx_api_keys_key_hash",
		"idx_zone_group_members_user",
		"idx_zone_group_zones_group",
		"idx_zone_group_zones_zone",
	} {
		if !strings.Contains(all, name) {
			t.Errorf("expected index %s to be present in migrations", name)
		}
	}
}

func TestPostgresDialect_Migrations_UseIfNotExists(t *testing.T) {
	d := &postgresDialect{}
	for _, m := range d.Migrations() {
		if strings.Contains(strings.ToUpper(m), "CREATE INDEX") &&
			!strings.Contains(strings.ToUpper(m), "IF NOT EXISTS") {
			t.Errorf("postgres index migration must use IF NOT EXISTS: %s", m)
		}
	}
}

func TestPostgresDialect_LockMigrations(t *testing.T) {
	d := &postgresDialect{}
	// The lock is a transaction-scoped PostgreSQL advisory lock. We verify
	// that calling the release function does not panic and logs no errors
	// when given a working stub.
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		t.Fatalf("open stub db: %v", err)
	}
	defer db.Close()

	release, err := d.LockMigrations(db)
	if err == nil {
		// SQLite does not implement the PostgreSQL statements, so acquiring
		// the lock must fail against this stub. If it succeeded
		// unexpectedly, behave normally.
		release()
	}
}

// TestPostgresAdvisoryLockKey pins the advisory-lock key derivation: stable,
// distinctive (not the banal small constants like 42 any other application
// on the cluster could take), and different from another string's hash.
func TestPostgresAdvisoryLockKey(t *testing.T) {
	k1, k2 := postgresAdvisoryLockKey(), postgresAdvisoryLockKey()
	if k1 != k2 {
		t.Fatalf("key must be deterministic, got %d then %d", k1, k2)
	}
	if k1 == 42 {
		t.Fatal("key must not be the banal constant 42")
	}
	h := fnv.New64a()
	h.Write([]byte("some-other-application"))
	if k1 == int64(h.Sum64()) {
		t.Fatal("key must be derived from a GoZone-specific string")
	}
}

// TestPostgresZoneLockKey pins the zone-specific advisory-key derivation.
func TestPostgresZoneLockKey(t *testing.T) {
	a := postgresZoneLockKey("example.com.")
	if a != postgresZoneLockKey("example.com.") {
		t.Fatal("zone lock key must be deterministic")
	}
	if a == postgresZoneLockKey("example.org.") {
		t.Fatal("different zones must derive different advisory keys")
	}
	if a == postgresAdvisoryLockKey() {
		t.Fatal("zone lock keys must be distinct from the migration-lock key")
	}
}

// TestIsPgQueryCanceled pins the retry classification: only SQLSTATE 57014
// (query_canceled — what statement_timeout surfaces as) is a retryable lock
// wait; other driver errors and plain errors are not.
func TestIsPgQueryCanceled(t *testing.T) {
	if !isPgQueryCanceled(&pgconn.PgError{Code: "57014"}) {
		t.Error("57014 (query_canceled) must be retryable")
	}
	if isPgQueryCanceled(&pgconn.PgError{Code: "57000"}) {
		t.Error("57000 must not be classified as a lock-wait timeout")
	}
	if isPgQueryCanceled(errors.New("plain error")) {
		t.Error("a non-driver error must not be classified as a lock-wait timeout")
	}
}

// blockingTxConnector is a minimal database/sql driver whose transactions
// block in Rollback until released, letting tests exercise
// releasePostgresZoneLock's timeout and cancellation behavior without a
// live server.
type blockingTxConnector struct {
	release chan struct{}
	started chan struct{}
	err     error
}

func (c *blockingTxConnector) Connect(context.Context) (driver.Conn, error) {
	return &blockingTxConn{c: c}, nil
}

func (c *blockingTxConnector) Driver() driver.Driver { return c }

func (c *blockingTxConnector) Open(string) (driver.Conn, error) {
	return nil, errors.New("blockingTxConnector: use the connector, not Open")
}

type blockingTxConn struct {
	c *blockingTxConnector
}

func (c *blockingTxConn) Prepare(string) (driver.Stmt, error) {
	return nil, errors.New("blockingTxConn: statements not implemented")
}

func (c *blockingTxConn) Close() error { return nil }

func (c *blockingTxConn) Begin() (driver.Tx, error) {
	return &blockingDriverTx{c: c.c}, nil
}

type blockingDriverTx struct {
	c *blockingTxConnector
}

func (tx *blockingDriverTx) Commit() error { return nil }

func (tx *blockingDriverTx) Rollback() error {
	if tx.c.started != nil {
		select {
		case tx.c.started <- struct{}{}:
		default:
		}
	}
	if tx.c.release != nil {
		<-tx.c.release
	}
	return tx.c.err
}

// TestReleasePostgresZoneLock covers the PostgreSQL bounded zone-lock release
// without a server: a prompt rollback (success or failure) is returned as-is,
// an already-done transaction (sql.ErrTxDone) is treated as released, and a
// rollback that exceeds the deadline returns a timeout error so the caller's
// deferred cancelTx abandons it asynchronously instead of blocking on the
// in-flight driver call.
func TestReleasePostgresZoneLock(t *testing.T) {
	t.Run("immediate_success", func(t *testing.T) {
		db := sql.OpenDB(&blockingTxConnector{})
		defer db.Close() // #nosec G104 -- best-effort cleanup in test

		conn, err := db.Conn(context.Background())
		if err != nil {
			t.Fatalf("Conn: %v", err)
		}
		tx, err := conn.BeginTx(context.Background(), nil)
		if err != nil {
			t.Fatalf("BeginTx: %v", err)
		}
		start := time.Now()
		if err := releasePostgresZoneLock(tx, conn, time.Second); err != nil {
			t.Fatalf("releasePostgresZoneLock = %v, want nil", err)
		}
		if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
			t.Errorf("immediate rollback took %v, want well under the 1s deadline", elapsed)
		}
	})

	t.Run("immediate_error", func(t *testing.T) {
		wantErr := errors.New("rollback failed")
		db := sql.OpenDB(&blockingTxConnector{err: wantErr})
		defer db.Close() // #nosec G104 -- best-effort cleanup in test

		conn, err := db.Conn(context.Background())
		if err != nil {
			t.Fatalf("Conn: %v", err)
		}
		tx, err := conn.BeginTx(context.Background(), nil)
		if err != nil {
			t.Fatalf("BeginTx: %v", err)
		}
		if err := releasePostgresZoneLock(tx, conn, time.Second); !errors.Is(err, wantErr) {
			t.Fatalf("releasePostgresZoneLock = %v, want %v", err, wantErr)
		}
	})

	t.Run("already_rolled_back_is_success", func(t *testing.T) {
		db := sql.OpenDB(&blockingTxConnector{})
		defer db.Close() // #nosec G104 -- best-effort cleanup in test

		conn, err := db.Conn(context.Background())
		if err != nil {
			t.Fatalf("Conn: %v", err)
		}
		tx, err := conn.BeginTx(context.Background(), nil)
		if err != nil {
			t.Fatalf("BeginTx: %v", err)
		}
		if err := tx.Rollback(); err != nil {
			t.Fatalf("initial Rollback: %v", err)
		}
		if err := releasePostgresZoneLock(tx, conn, time.Second); err != nil {
			t.Fatalf("releasePostgresZoneLock on done tx = %v, want nil (ErrTxDone must be swallowed)", err)
		}
	})

	t.Run("timeout_unblocks_caller_and_cancel_abandons_async", func(t *testing.T) {
		connector := &blockingTxConnector{
			release: make(chan struct{}),
			started: make(chan struct{}, 1),
		}
		db := sql.OpenDB(connector)
		defer db.Close() // #nosec G104 -- best-effort cleanup in test

		txCtx, cancelTx := context.WithCancel(context.WithoutCancel(context.Background()))
		conn, err := db.Conn(context.Background())
		if err != nil {
			cancelTx()
			t.Fatalf("Conn: %v", err)
		}
		tx, err := conn.BeginTx(txCtx, nil)
		if err != nil {
			conn.Close() // #nosec G104 -- best-effort cleanup in test
			cancelTx()
			t.Fatalf("BeginTx: %v", err)
		}

		releaseReturned := make(chan error, 1)
		cancelReturned := make(chan struct{})
		go func() {
			defer close(cancelReturned)
			defer cancelTx() // mirrors LockZone's release closure (runs before close)
			releaseReturned <- releasePostgresZoneLock(tx, conn, 30*time.Millisecond)
		}()

		select {
		case <-connector.started:
		case <-time.After(time.Second):
			t.Fatal("driver Rollback did not start")
		}

		var releaseErr error
		select {
		case releaseErr = <-releaseReturned:
		case <-time.After(500 * time.Millisecond):
			t.Fatal("releasePostgresZoneLock blocked past its deadline on the stalled rollback")
		}
		if releaseErr == nil || !strings.Contains(releaseErr.Error(), "timed out") {
			t.Fatalf("releasePostgresZoneLock = %v, want an error containing %q", releaseErr, "timed out")
		}
		select {
		case <-cancelReturned:
		case <-time.After(500 * time.Millisecond):
			t.Fatal("cancelTx blocked on the in-flight rollback")
		}

		// cancelTx has now returned while the driver rollback is still
		// blocked: database/sql's awaitDone observes the in-flight rollback
		// (tx.done is already set) and exits without waiting on the driver
		// mutex. Unblock the driver and confirm the transaction is done.
		close(connector.release)
		if err := tx.Rollback(); !errors.Is(err, sql.ErrTxDone) {
			t.Fatalf("Rollback after abandoned release = %v, want sql.ErrTxDone", err)
		}
	})
}

// TestReleasePostgresZoneLockResult pins the rollback-result classification:
// nil and sql.ErrTxDone (including wrapped) mean the lock is released, while
// any other error is surfaced to the caller for logging.
func TestReleasePostgresZoneLockResult(t *testing.T) {
	if err := releasePostgresZoneLockResult(nil); err != nil {
		t.Errorf("nil = %v, want nil", err)
	}
	if err := releasePostgresZoneLockResult(sql.ErrTxDone); err != nil {
		t.Errorf("sql.ErrTxDone = %v, want nil", err)
	}
	if err := releasePostgresZoneLockResult(fmt.Errorf("wrapped: %w", sql.ErrTxDone)); err != nil {
		t.Errorf("wrapped sql.ErrTxDone = %v, want nil", err)
	}
	wantErr := errors.New("connection reset")
	if err := releasePostgresZoneLockResult(wantErr); !errors.Is(err, wantErr) {
		t.Errorf("other error = %v, want %v", err, wantErr)
	}
}

func TestPostgresDialect_InsertIgnore_UsesConflictColumns(t *testing.T) {
	// The conflict target must come from an explicit
	// conflictColumns argument so the caller can never accidentally target
	// the wrong unique index when columns != constraint.
	d := &postgresDialect{}
	got := d.InsertIgnore(
		"zone_group_members",
		[]string{"group_id", "user_id"},
		[]string{"group_id", "user_id"},
	)
	want := "INSERT INTO zone_group_members (group_id, user_id) VALUES (?, ?) ON CONFLICT (group_id, user_id) DO NOTHING"
	if got != want {
		t.Errorf("got %q\nwant %q", got, want)
	}
}

func TestPostgresDialect_InsertIgnore_SingleColumnConflict(t *testing.T) {
	d := &postgresDialect{}
	got := d.InsertIgnore(
		"api_keys",
		[]string{"key_hash"},
		[]string{"key_hash"},
	)
	want := "INSERT INTO api_keys (key_hash) VALUES (?) ON CONFLICT (key_hash) DO NOTHING"
	if got != want {
		t.Errorf("got %q\nwant %q", got, want)
	}
}

func TestPostgresDialect_InsertIgnore_AllowsConflictSubsetOfColumns(t *testing.T) {
	// The conflict target may be a subset of the INSERT columns when a
	// partial UNIQUE index covers them — the dialect must honour the
	// conflictColumns exactly, not synthesise one from `columns`.
	d := &postgresDialect{}
	got := d.InsertIgnore(
		"audit_log",
		[]string{"user_id", "action", "created_at"},
		[]string{"user_id", "action"},
	)
	want := "INSERT INTO audit_log (user_id, action, created_at) VALUES (?, ?, ?) ON CONFLICT (user_id, action) DO NOTHING"
	if got != want {
		t.Errorf("got %q\nwant %q", got, want)
	}
}

// TestPostgresDialect_InsertSkipDuplicate pins the skip-duplicate form: it
// reuses ON CONFLICT (...) DO NOTHING, which only handles the named conflict
// target — foreign-key, CHECK and conversion errors still fail the
// statement and abort the transaction.
func TestPostgresDialect_InsertSkipDuplicate(t *testing.T) {
	d := &postgresDialect{}
	columns := []string{"group_id", "user_id"}
	got := d.InsertSkipDuplicate("zone_group_members", columns, columns)
	want := "INSERT INTO zone_group_members (group_id, user_id) VALUES (?, ?) ON CONFLICT (group_id, user_id) DO NOTHING"
	if got != want {
		t.Errorf("got %q\nwant %q", got, want)
	}
	if got != d.InsertIgnore("zone_group_members", columns, columns) {
		t.Error("InsertSkipDuplicate must reuse the InsertIgnore SQL on PostgreSQL")
	}

	// The conflictColumns invariant is inherited from InsertIgnore: an
	// empty target must produce the error sentinel, not a fallback.
	if got := d.InsertSkipDuplicate("any_table", []string{"a"}, nil); !strings.Contains(got, "-- ERROR") {
		t.Errorf("empty conflictColumns must produce an error sentinel, got %q", got)
	}
}

func TestPostgresDialect_InsertIgnore_RequiresConflictColumns(t *testing.T) {
	// Defence against the silent-fallback bug the new signature was
	// introduced for: an empty conflictColumns must produce an obviously
	// invalid statement rather than masquerading as a valid INSERT.
	d := &postgresDialect{}
	got := d.InsertIgnore("any_table", []string{"a"}, nil)
	if !strings.Contains(got, "-- ERROR") {
		t.Errorf("empty conflictColumns must produce an error sentinel, got %q", got)
	}
	got = d.InsertIgnore("any_table", []string{"a"}, []string{})
	if !strings.Contains(got, "-- ERROR") {
		t.Errorf("empty conflictColumns slice must produce an error sentinel, got %q", got)
	}
}

// ---------------------------------------------------------------------------
// Integration tests (require GOZONE_TEST_POSTGRES_DSN)
// ---------------------------------------------------------------------------

// TestPostgresIntegration_Migrations is a direct regression test:
// schema_migrations must use TIMESTAMP, not DATETIME, or the CREATE
// TABLE fails before any migration runs.
func TestPostgresIntegration_Migrations(t *testing.T) {
	dsn := skipIfNoDSN(t, "GOZONE_TEST_POSTGRES_DSN")
	db := newIntegrationDB(t, "postgres", dsn)

	var count int
	if err := db.Conn.QueryRow("SELECT COUNT(*) FROM schema_migrations").Scan(&count); err != nil {
		t.Fatalf("query schema_migrations: %v", err)
	}
	expected := len(db.dialect.Migrations())
	if count != expected {
		t.Errorf("expected %d migrations, got %d", expected, count)
	}

	// Verify schema_migrations.applied_at uses TIMESTAMP (regression guard).
	var dataType string
	err := db.Conn.QueryRow(
		"SELECT data_type FROM information_schema.columns WHERE table_name = 'schema_migrations' AND column_name = 'applied_at'",
	).Scan(&dataType)
	if err != nil {
		t.Fatalf("query column type: %v", err)
	}
	if dataType != "timestamp without time zone" && dataType != "timestamp" {
		t.Errorf("expected TIMESTAMP for applied_at, got %s", dataType)
	}
}

// TestPostgresIntegration_TimeZoneForcedUTC verifies on a live server that
// the dialect's DSN rewrite overrides every operator-supplied timezone source:
// a DSN carrying TimeZone=Europe/Paris (URL or keyword form) must still open
// a UTC session, and a PGTZ environment variable must lose to the
// DSN-injected lowercase timezone=UTC (naive timestamps and every
// expires_at-style comparison depend on it).
func TestPostgresIntegration_TimeZoneForcedUTC(t *testing.T) {
	dsn := skipIfNoDSN(t, "GOZONE_TEST_POSTGRES_DSN")
	d := &postgresDialect{}

	assertUTC := func(t *testing.T, rewritten string) {
		t.Helper()
		conn, err := sql.Open(d.DriverName(), rewritten)
		if err != nil {
			t.Fatalf("open: %v", err)
		}
		defer conn.Close() // #nosec G104 -- best-effort cleanup in test
		var tz string
		if err := conn.QueryRow("SHOW TIME ZONE").Scan(&tz); err != nil {
			t.Fatalf("SHOW TIME ZONE: %v", err)
		}
		if tz != "UTC" {
			t.Errorf("session timezone = %q, want UTC (operator timezone must be overridden)", tz)
		}
	}

	t.Run("url form override", func(t *testing.T) {
		if !strings.HasPrefix(dsn, "postgres://") && !strings.HasPrefix(dsn, "postgresql://") {
			t.Skip("test DSN is not URL-form")
		}
		sep := "?"
		if strings.Contains(dsn, "?") {
			sep = "&"
		}
		assertUTC(t, d.DSN(dsn+sep+"TimeZone=Europe%2FParis"))
	})

	t.Run("keyword form override", func(t *testing.T) {
		assertUTC(t, d.DSN(keywordDSNWithTZ(t, dsn)))
	})

	t.Run("PGTZ env overridden", func(t *testing.T) {
		t.Setenv("PGTZ", "Europe/Paris")
		assertUTC(t, d.DSN(dsn))
	})
}

// keywordDSNWithTZ renders the test DSN in keyword form carrying an operator
// timezone the rewrite must override: an existing keyword DSN gets a
// mixed-case, space-padded TimeZone pair appended; a URL DSN is decomposed
// into keyword pairs (values single-quoted so arbitrary passwords survive,
// query parameters carried over so e.g. sslmode=disable keeps working).
func keywordDSNWithTZ(t *testing.T, dsn string) string {
	t.Helper()
	if !strings.HasPrefix(dsn, "postgres://") && !strings.HasPrefix(dsn, "postgresql://") {
		return dsn + " TimeZone = 'Europe/Paris'"
	}
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatalf("parse test DSN: %v", err)
	}
	quote := func(v string) string {
		v = strings.ReplaceAll(v, `\`, `\\`)
		v = strings.ReplaceAll(v, `'`, `\'`)
		return "'" + v + "'"
	}
	var pairs []string
	if h := u.Hostname(); h != "" {
		pairs = append(pairs, "host="+quote(h))
	}
	if p := u.Port(); p != "" {
		pairs = append(pairs, "port="+quote(p))
	}
	if u.User != nil {
		if name := u.User.Username(); name != "" {
			pairs = append(pairs, "user="+quote(name))
		}
		if pw, ok := u.User.Password(); ok {
			pairs = append(pairs, "password="+quote(pw))
		}
	}
	if db := strings.TrimPrefix(u.Path, "/"); db != "" {
		pairs = append(pairs, "dbname="+quote(db))
	}
	for key, vals := range u.Query() {
		if strings.EqualFold(key, "timezone") {
			continue // the appended TimeZone pair covers the override
		}
		for _, v := range vals {
			pairs = append(pairs, key+"="+quote(v))
		}
	}
	pairs = append(pairs, "TimeZone = 'Europe/Paris'")
	return strings.Join(pairs, " ")
}

// TestPostgresIntegration_QueryCanceledClassification proves on a live server
// that a statement_timeout kill (SQLSTATE 57014) propagates through the pgx
// stdlib driver and database/sql in a shape isPgQueryCanceled recognizes —
// the classification the bounded advisory-lock waits rely on to retry a lock
// wait instead of failing.
func TestPostgresIntegration_QueryCanceledClassification(t *testing.T) {
	dsn := skipIfNoDSN(t, "GOZONE_TEST_POSTGRES_DSN")
	db := newIntegrationDB(t, "postgres", dsn)
	ctx := context.Background()

	// Pin one session: SET is session-scoped, and a pooled *sql.DB could run
	// the two statements on different connections.
	conn, err := db.Conn.Conn(ctx)
	if err != nil {
		t.Fatalf("pin connection: %v", err)
	}
	defer conn.Close() // #nosec G104 -- best-effort cleanup in test

	if _, err := conn.ExecContext(ctx, "SET statement_timeout = 200"); err != nil {
		t.Fatalf("set statement_timeout: %v", err)
	}
	_, err = conn.ExecContext(ctx, "SELECT pg_sleep(5)")
	if err == nil {
		t.Fatal("pg_sleep(5) under a 200ms statement_timeout must fail")
	}
	if !isPgQueryCanceled(err) {
		t.Errorf("statement_timeout kill must classify as query_canceled (57014), got: %v", err)
	}
}

// TestPostgresIntegration_RevokeToken verifies RevokeToken works on
// PostgreSQL.
func TestPostgresIntegration_RevokeToken(t *testing.T) {
	dsn := skipIfNoDSN(t, "GOZONE_TEST_POSTGRES_DSN")
	db := newIntegrationDB(t, "postgres", dsn)
	ctx := context.Background()

	// revoked_tokens.user_id is a FK -> users(id).
	uid := seedIntegrationUser(t, db, "revokepg")
	jti := "test-jti-pg"
	expires := time.Now().Add(1 * time.Hour)

	if err := db.RevokeToken(ctx, jti, uid, expires, time.Now()); err != nil {
		t.Fatalf("RevokeToken failed: %v", err)
	}
	revoked, err := db.IsTokenRevoked(ctx, jti)
	if err != nil {
		t.Fatalf("IsTokenRevoked: %v", err)
	}
	if !revoked {
		t.Error("expected token to be revoked")
	}
	if err := db.RevokeToken(ctx, jti, uid, expires, time.Now()); err != nil {
		t.Errorf("duplicate RevokeToken should be a no-op, got: %v", err)
	}
}

// TestPostgresIntegration_PrunePasswordHistory keeps the prune query honest
// on PostgreSQL: the derived-table wrapper added for MySQL must stay valid
// here too (PostgreSQL requires the alias, accepts the inner LIMIT, and has
// no same-table restriction).
func TestPostgresIntegration_PrunePasswordHistory(t *testing.T) {
	dsn := skipIfNoDSN(t, "GOZONE_TEST_POSTGRES_DSN")
	db := newIntegrationDB(t, "postgres", dsn)
	ctx := context.Background()

	uid := seedIntegrationUser(t, db, "prunepg")

	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	defer tx.Rollback() // #nosec G104 -- read-only assertions, nothing to commit

	for i := 0; i < 5; i++ {
		if err := tx.RecordPassword(ctx, uid, fmt.Sprintf("hash-%d", i)); err != nil {
			t.Fatalf("record %d: %v", i, err)
		}
	}
	if err := tx.PrunePasswordHistory(ctx, uid, 3); err != nil {
		t.Fatalf("PrunePasswordHistory failed: %v", err)
	}
	if n, err := tx.PasswordHistoryCount(ctx, uid); err != nil || n != 3 {
		t.Errorf("expected 3 rows after prune to 3, got %d err=%v", n, err)
	}
	if err := tx.PrunePasswordHistory(ctx, uid, 10); err != nil {
		t.Fatalf("PrunePasswordHistory with limit above row count: %v", err)
	}
	if n, err := tx.PasswordHistoryCount(ctx, uid); err != nil || n != 3 {
		t.Errorf("prune above the row count must not delete anything, got %d err=%v", n, err)
	}
}

// TestPostgresIntegration_LockMigrations is a regression test:
// LockMigrations previously borrowed a different pooled connection for
// pg_advisory_unlock than pg_advisory_lock, making the release a no-op.
func TestPostgresIntegration_LockMigrations(t *testing.T) {
	dsn := skipIfNoDSN(t, "GOZONE_TEST_POSTGRES_DSN")
	db := newIntegrationDB(t, "postgres", dsn)

	release1, err := db.dialect.LockMigrations(db.Conn)
	if err != nil {
		t.Fatalf("first LockMigrations: %v", err)
	}
	release1()

	release2, err := db.dialect.LockMigrations(db.Conn)
	if err != nil {
		t.Fatalf("second LockMigrations after release: %v (release was a no-op?)", err)
	}
	release2()
}

// TestPostgresIntegration_ZoneLockExclusion verifies that transaction-scoped
// advisory zone locks are cluster-wide across independent DB handles.
func TestPostgresIntegration_ZoneLockExclusion(t *testing.T) {
	dsn := skipIfNoDSN(t, "GOZONE_TEST_POSTGRES_DSN")
	assertZoneLockExcludesSecondDB(t, "postgres", dsn)
}

// TestPostgresIntegration_ZoneLockReleaseBounded verifies on a live server
// that the bounded release path completes within a short deadline on a
// healthy connection and frees the transaction-scoped advisory lock — both
// when calling releasePostgresZoneLock directly and through LockZone's
// release closure — and that a stalled rollback times out without blocking
// the caller or deadlocking when the transaction context is canceled, with
// the advisory lock released cluster-side once the abandoned rollback
// completes. Skips without GOZONE_TEST_POSTGRES_DSN.
func TestPostgresIntegration_ZoneLockReleaseBounded(t *testing.T) {
	dsn := skipIfNoDSN(t, "GOZONE_TEST_POSTGRES_DSN")
	db := newIntegrationDB(t, "postgres", dsn)
	ctx := context.Background()
	const zoneID = "release-bounded.example.com."
	key := postgresZoneLockKey(zoneID)

	// Direct helper path: hold the advisory lock in an open transaction and
	// roll it back under a short deadline.
	txCtx, cancelTx := context.WithCancel(context.WithoutCancel(ctx))
	lockConn, err := db.Conn.Conn(ctx)
	if err != nil {
		cancelTx()
		t.Fatalf("checkout lock connection: %v", err)
	}
	tx, err := lockConn.BeginTx(txCtx, nil)
	if err != nil {
		lockConn.Close() // #nosec G104 -- best-effort cleanup in test
		cancelTx()
		t.Fatalf("begin lock transaction: %v", err)
	}
	if _, err := tx.ExecContext(ctx, "SET LOCAL statement_timeout = '5s'"); err != nil {
		_ = tx.Rollback()
		lockConn.Close() // #nosec G104 -- best-effort cleanup in test
		cancelTx()
		t.Fatalf("set statement_timeout: %v", err)
	}
	if _, err := tx.ExecContext(ctx, "SELECT pg_advisory_xact_lock($1)", key); err != nil {
		_ = tx.Rollback()
		lockConn.Close() // #nosec G104 -- best-effort cleanup in test
		cancelTx()
		t.Fatalf("pg_advisory_xact_lock: %v", err)
	}
	// The release goroutine owns and closes lockConn from here on.
	releaseErr := releasePostgresZoneLock(tx, lockConn, 50*time.Millisecond)
	cancelTx()
	if releaseErr != nil {
		t.Fatalf("releasePostgresZoneLock on a healthy connection: %v", releaseErr)
	}

	// A non-blocking probe on another session must observe the advisory lock
	// as free immediately after the bounded release.
	probeTx, err := db.Conn.BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("begin probe transaction: %v", err)
	}
	var acquired bool
	probeErr := probeTx.QueryRowContext(ctx, "SELECT pg_try_advisory_xact_lock($1)", key).Scan(&acquired)
	_ = probeTx.Rollback() // releases the probe lock (or cleans up a failed probe)
	if probeErr != nil {
		t.Fatalf("pg_try_advisory_xact_lock after bounded release: %v", probeErr)
	}
	if !acquired {
		t.Fatal("advisory lock still held after releasePostgresZoneLock returned nil")
	}

	// Real LockZone path: the release closure routes through
	// releasePostgresZoneLock with postgresZoneLockReleaseTimeout and must
	// free the lock for an immediate re-acquisition + release on the same DB
	// under a tight deadline (both the dialect entry point and DB.LockZone's
	// dedicated zone-lock pool).
	release, err := db.dialect.LockZone(ctx, db.Conn, zoneID)
	if err != nil {
		t.Fatalf("LockZone: %v", err)
	}
	release()

	reacquireCtx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	releaseAgain, err := db.dialect.LockZone(reacquireCtx, db.Conn, zoneID)
	if err != nil {
		t.Fatalf("LockZone immediately after bounded release: %v", err)
	}
	releaseAgain()

	poolRelease, err := db.LockZone(reacquireCtx, zoneID)
	if err != nil {
		t.Fatalf("DB.LockZone immediately after bounded release: %v", err)
	}
	poolRelease()

	// A second, independent pool on the same database (no migrations) must
	// also acquire immediately, proving the advisory lock is gone cluster-side.
	otherPool, err := sql.Open(db.dialect.DriverName(), (&postgresDialect{}).DSN(dsn))
	if err != nil {
		t.Fatalf("open second pgx pool: %v", err)
	}
	defer otherPool.Close() // #nosec G104 -- best-effort cleanup in test
	otherRelease, err := db.dialect.LockZone(reacquireCtx, otherPool, zoneID)
	if err != nil {
		t.Fatalf("LockZone on second pool after release: %v", err)
	}
	otherRelease()

	// Abandoned-rollback path: keep the lock-holding connection busy with
	// pg_sleep so tx.Rollback blocks past a short deadline. The bounded
	// release must return the timeout error promptly, and canceling the
	// transaction context must not deadlock on the in-flight Rollback.
	// Mirrors production: explicit conn checkout + conn.BeginTx on a
	// detached cancelable context.
	slowTxCtx, cancelSlowTx := context.WithCancel(context.WithoutCancel(ctx))
	slowConn, err := db.Conn.Conn(ctx)
	if err != nil {
		cancelSlowTx()
		t.Fatalf("checkout stalled lock connection: %v", err)
	}
	slowTx, err := slowConn.BeginTx(slowTxCtx, nil)
	if err != nil {
		slowConn.Close() // #nosec G104 -- best-effort cleanup in test
		cancelSlowTx()
		t.Fatalf("begin stalled lock transaction: %v", err)
	}
	if _, err := slowTx.ExecContext(ctx, "SELECT pg_advisory_xact_lock($1)", key); err != nil {
		_ = slowTx.Rollback()
		cancelSlowTx()
		t.Fatalf("pg_advisory_xact_lock (stalled): %v", err)
	}
	slowCtx, cancelSlowQuery := context.WithCancel(ctx)
	defer cancelSlowQuery()
	slowQueryDone := make(chan error, 1)
	go func() {
		_, err := slowTx.ExecContext(slowCtx, "SELECT pg_sleep(10) -- gozone-release-timeout")
		slowQueryDone <- err
	}()

	// Wait until PostgreSQL is actively executing pg_sleep: database/sql now
	// holds the transaction's read lock, so Rollback cannot proceed until the
	// query finishes or is canceled. Exclude the probing backend itself.
	pollCtx, cancelPoll := context.WithTimeout(ctx, 2*time.Second)
	defer cancelPoll()
	for {
		var active int
		err := db.Conn.QueryRowContext(pollCtx,
			"SELECT COUNT(*) FROM pg_stat_activity WHERE pid <> pg_backend_pid() AND query LIKE '%gozone-release-timeout%' AND state = 'active'",
		).Scan(&active)
		if err == nil && active > 0 {
			break
		}
		select {
		case <-pollCtx.Done():
			cancelSlowQuery()
			_ = slowTx.Rollback()
			cancelSlowTx()
			t.Fatalf("pg_sleep did not become active: %v", pollCtx.Err())
		case <-time.After(10 * time.Millisecond):
		}
	}

	stalledReleaseErr := releasePostgresZoneLock(slowTx, slowConn, 50*time.Millisecond)
	cancelSlowTx() // must return immediately despite the in-flight Rollback
	if stalledReleaseErr == nil || !strings.Contains(stalledReleaseErr.Error(), "timed out") {
		cancelSlowQuery()
		_ = slowTx.Rollback()
		t.Fatalf("releasePostgresZoneLock on stalled connection = %v, want timeout", stalledReleaseErr)
	}
	cancelSlowQuery()
	select {
	case <-slowQueryDone:
	case <-time.After(2 * time.Second):
		t.Fatal("canceled pg_sleep did not return")
	}

	// Once the canceled query unwinds, the abandoned background rollback
	// completes and frees the advisory lock for another pool.
	abandonedCtx, cancelAbandoned := context.WithTimeout(ctx, 2*time.Second)
	defer cancelAbandoned()
	abandonedRelease, err := db.dialect.LockZone(abandonedCtx, otherPool, zoneID)
	if err != nil {
		t.Fatalf("LockZone on second pool after abandoned release: %v", err)
	}
	abandonedRelease()
}

// TestPostgresIntegration_ZoneLockCheckoutBounded proves on a live server
// that the connection checkout inside LockZone honors the caller's context:
// with a saturated pool (MaxOpenConns=1, its only connection pinned), a
// LockZone call whose deadline expires fails promptly instead of waiting
// forever on the detached transaction context (txCtx is intentionally
// detached with WithoutCancel, so the checkout itself must run on the
// caller's ctx).
func TestPostgresIntegration_ZoneLockCheckoutBounded(t *testing.T) {
	dsn := skipIfNoDSN(t, "GOZONE_TEST_POSTGRES_DSN")
	db := newIntegrationDB(t, "postgres", dsn)
	p := &postgresDialect{}
	ctx := context.Background()

	release, err := p.LockZone(ctx, db.Conn, "checkout.example.")
	if err != nil {
		t.Fatalf("LockZone: %v", err)
	}
	defer release()

	saturated, err := sql.Open(db.dialect.DriverName(), (&postgresDialect{}).DSN(dsn))
	if err != nil {
		t.Fatalf("open saturated pool: %v", err)
	}
	defer saturated.Close() // #nosec G104 -- best-effort cleanup in test
	saturated.SetMaxOpenConns(1)
	pinned, err := saturated.Conn(ctx)
	if err != nil {
		t.Fatalf("pin the only connection: %v", err)
	}
	t.Cleanup(func() { pinned.Close() }) // #nosec G104 -- best-effort cleanup in test

	start := time.Now()
	boundedCtx, cancel := context.WithTimeout(ctx, 300*time.Millisecond)
	defer cancel()
	if _, err := p.LockZone(boundedCtx, saturated, "checkout.example."); err == nil {
		t.Error("LockZone on a saturated pool must fail once the caller deadline expires, got nil")
	} else if !errors.Is(err, context.DeadlineExceeded) && !strings.Contains(err.Error(), "context deadline exceeded") {
		t.Errorf("LockZone checkout error = %v, want a context deadline error", err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Errorf("LockZone checkout waited %v past the caller deadline", elapsed)
	}
}

// TestPostgresIntegration_InsertIgnore verifies InsertIgnore silently skips
// a row that violates a real unique constraint.
func TestPostgresIntegration_InsertIgnore(t *testing.T) {
	dsn := skipIfNoDSN(t, "GOZONE_TEST_POSTGRES_DSN")
	db := newIntegrationDB(t, "postgres", dsn)
	ctx := context.Background()

	_, err := db.ExecContext(ctx,
		"INSERT INTO users (username, email, password_hash, first_name, last_name, role, enabled) VALUES ($1, $2, $3, '', '', 'user', 1)",
		"testuser", "test@example.com", "hash",
	)
	if err != nil {
		t.Fatalf("insert user: %v", err)
	}
	_, err = db.InsertIgnore(ctx, "users",
		[]string{"username", "email", "password_hash", "first_name", "last_name", "role", "enabled"},
		[]string{"username"},
		"testuser", "other@example.com", "hash", "", "", "user", 1,
	)
	if err != nil {
		t.Fatalf("InsertIgnore on conflict: %v", err)
	}
	var count int
	if err := db.Conn.QueryRow("SELECT COUNT(*) FROM users WHERE username = $1", "testuser").Scan(&count); err != nil {
		t.Fatalf("count: %v", err)
	}
	if count != 1 {
		t.Errorf("expected 1 user after InsertIgnore, got %d", count)
	}
}

// TestPostgresIntegration_MigrateIdempotent verifies that running migrate()
// twice against PostgreSQL does not error.
func TestPostgresIntegration_MigrateIdempotent(t *testing.T) {
	dsn := skipIfNoDSN(t, "GOZONE_TEST_POSTGRES_DSN")
	db := newIntegrationDB(t, "postgres", dsn)
	if err := db.migrate(); err != nil {
		t.Fatalf("second migrate: %v", err)
	}
}

// dropAllTablesPostgres drops and recreates the public schema for a clean
// slate so migrations run from scratch.
func dropAllTablesPostgres(t *testing.T, conn *sql.DB) {
	t.Helper()
	if _, err := conn.Exec("DROP SCHEMA public CASCADE"); err != nil {
		t.Fatalf("drop schema: %v", err)
	}
	if _, err := conn.Exec("CREATE SCHEMA public"); err != nil {
		t.Fatalf("create schema: %v", err)
	}
}

// TestPostgresIntegration_HitRateLimit exercises the RETURNING upsert
// against a real PostgreSQL.
func TestPostgresIntegration_HitRateLimit(t *testing.T) {
	dsn := skipIfNoDSN(t, "GOZONE_TEST_POSTGRES_DSN")
	db := newIntegrationDB(t, "postgres", dsn)
	ctx := context.Background()

	window := time.Now().UTC().Truncate(time.Minute)
	key := "itest:pg:hit"
	for i := 1; i <= 3; i++ {
		allowed, err := db.HitRateLimit(ctx, key, window, 3)
		if err != nil {
			t.Fatalf("hit %d: %v", i, err)
		}
		if !allowed {
			t.Fatalf("hit %d must be allowed under limit 3", i)
		}
	}
	if allowed, err := db.HitRateLimit(ctx, key, window, 3); err != nil || allowed {
		t.Errorf("hit 4 must be blocked (err=%v allowed=%v)", err, allowed)
	}
	if allowed, err := db.HitRateLimit(ctx, key, window.Add(time.Minute), 3); err != nil || !allowed {
		t.Errorf("new window must be allowed (err=%v allowed=%v)", err, allowed)
	}
}

// TestPostgresIntegration_AlreadyExistsToleratedPerStatement is the live
// PostgreSQL regression for the per-statement savepoint recovery: a re-run
// migration whose first statement hits an already-exists error must NOT abort
// the surrounding transaction (25P02: "current transaction is aborted") and
// must still apply the following statements. Without the savepoints the
// tolerated error poisons the transaction and the second ALTER fails, so the
// migration errors out and the new column never appears.
func TestPostgresIntegration_AlreadyExistsToleratedPerStatement(t *testing.T) {
	dsn := skipIfNoDSN(t, "GOZONE_TEST_POSTGRES_DSN")

	// Drive applyMigration directly on a scratch database: newIntegrationDB
	// runs the full migration set, which would fill schema_migrations with
	// versions irrelevant to this test. Instead mirror the SQLite unit-test
	// setup — raw connection, hand-built tracking table, &DB with the
	// postgresDialect.
	dialect := &postgresDialect{}
	conn, err := sql.Open(dialect.DriverName(), dialect.DSN(dsn))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	// Close via t.Cleanup (registered BEFORE the SQL cleanup below) so the
	// connection is still open when the LIFO cleanup callbacks run; a
	// deferred Close would run first and silently no-op the DROP/DELETE.
	t.Cleanup(func() { conn.Close() }) // #nosec G104 -- best-effort close

	if _, err := conn.Exec(`CREATE TABLE IF NOT EXISTS schema_migrations (
		version VARCHAR(255) PRIMARY KEY,
		applied_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
	)`); err != nil {
		t.Fatalf("create schema_migrations: %v", err)
	}
	// Scratch table with one pre-existing column; the migration's first
	// statement re-adds it (tolerated), the second adds a new one.
	const table = "mig_sp_scratch"
	if _, err := conn.Exec("DROP TABLE IF EXISTS " + table); err != nil {
		t.Fatalf("drop scratch table: %v", err)
	}
	t.Cleanup(func() {
		_, _ = conn.Exec("DROP TABLE IF EXISTS " + table)
		_, _ = conn.Exec("DELETE FROM schema_migrations WHERE version = 'mig_test_pg_savepoint'")
	})
	if _, err := conn.Exec("CREATE TABLE " + table + " (id INTEGER PRIMARY KEY, existing_col INTEGER)"); err != nil {
		t.Fatalf("create scratch table: %v", err)
	}

	db := &DB{Conn: conn, dialect: dialect}
	migration := "ALTER TABLE " + table + " ADD COLUMN existing_col INTEGER;\n" +
		"ALTER TABLE " + table + " ADD COLUMN later_col INTEGER"
	const version = "mig_test_pg_savepoint"
	if err := db.applyMigration(migration, version); err != nil {
		t.Fatalf("applyMigration with a tolerated already-exists statement: %v", err)
	}

	// The statement AFTER the tolerated error must have run.
	var laterCol int
	if err := conn.QueryRow(
		"SELECT COUNT(*) FROM information_schema.columns WHERE table_name = $1 AND column_name = 'later_col'",
		table,
	).Scan(&laterCol); err != nil {
		t.Fatalf("query information_schema: %v", err)
	}
	if laterCol != 1 {
		t.Error("later_col must be added by the statement following the tolerated already-exists error")
	}

	var recorded int
	if err := conn.QueryRow(
		"SELECT COUNT(*) FROM schema_migrations WHERE version = $1", version,
	).Scan(&recorded); err != nil {
		t.Fatalf("query schema_migrations: %v", err)
	}
	if recorded != 1 {
		t.Errorf("migration must be recorded exactly once after the tolerated replay, got %d", recorded)
	}
}

// TestPostgresIntegration_APIKeyScopeColumnBackfill verifies the scoped-API-key
// migration on PostgreSQL: the scope column exists and an INSERT that omits it
// reads back the DEFAULT 'api:write' (the pre-migration key backfill).
func TestPostgresIntegration_APIKeyScopeColumnBackfill(t *testing.T) {
	dsn := skipIfNoDSN(t, "GOZONE_TEST_POSTGRES_DSN")
	db := newIntegrationDB(t, "postgres", dsn)

	uid := seedIntegrationUser(t, db, "scopepg")

	if _, err := db.Conn.Exec(
		"INSERT INTO api_keys (user_id, key_hash) VALUES (?, ?)", uid, "hash-no-scope",
	); err != nil {
		t.Fatalf("insert api key without scope: %v", err)
	}

	var scope string
	if err := db.Conn.QueryRow(
		"SELECT scope FROM api_keys WHERE key_hash = 'hash-no-scope'",
	).Scan(&scope); err != nil {
		t.Fatalf("select scope: %v", err)
	}
	if scope != "api:write" {
		t.Errorf("expected scope default 'api:write', got %q", scope)
	}
}

// TestPostgresIntegration_LockZoneSurvivesIdleTxTimeout is a live-server
// regression test for the mutual-exclusion hazard created by an operator-set
// idle_in_transaction_session_timeout: the transaction holding the advisory
// zone lock is IDLE by design while the critical section (the PowerDNS
// read-modify-write) runs on other connections, so a server-configured idle
// timeout kills the lock-holding backend mid-critical-section and silently
// drops the advisory lock.
//
// Behavioral shape of the test: on the fixed code the lock-holding
// transaction survives its idle window (SET LOCAL
// idle_in_transaction_session_timeout = 0) and the second acquisition below
// fails on its bounded context. On the unfixed code the idle timeout kills
// the backend at ~200ms, the advisory lock is silently released, and the
// second acquisition SUCCEEDS — mutual exclusion lost.
func TestPostgresIntegration_LockZoneSurvivesIdleTxTimeout(t *testing.T) {
	dsn := skipIfNoDSN(t, "GOZONE_TEST_POSTGRES_DSN")
	db := newIntegrationDB(t, "postgres", dsn)

	// Reopen a disposable pool whose sessions carry a 200ms
	// idle_in_transaction_session_timeout. pgx forwards unrecognized URL
	// query params to the server as startup runtime parameters
	// (Config.RuntimeParams → startup packet), so a URL-form DSN can set the
	// session GUC without touching the server configuration. The dialect DSN
	// rewrite keeps unknown params (it only pins timezone=UTC and injects
	// the sslmode/exec-mode/host defaults when absent). Only the lock phase
	// runs on this pool, so the aggressive timeout never leaks into other
	// tests.
	if !strings.HasPrefix(dsn, "postgres://") && !strings.HasPrefix(dsn, "postgresql://") {
		t.Skip("test DSN is not URL-form; the idle-timeout GUC cannot be set per-session")
	}
	sep := "?"
	if strings.Contains(dsn, "?") {
		sep = "&"
	}
	dialect := &postgresDialect{}
	testPool, err := sql.Open(dialect.DriverName(), dialect.DSN(dsn+sep+"idle_in_transaction_session_timeout=200"))
	if err != nil {
		t.Fatalf("open disposable pool: %v", err)
	}
	defer testPool.Close() // #nosec G104 -- best-effort cleanup in test
	// Two connections: the holder pins one for the whole critical section;
	// the contender must be able to open its own so it actually reaches
	// pg_advisory_xact_lock (with a 1-connection pool it would block in
	// pool.Conn on its deadline instead, and the assertion below would pass
	// without ever exercising the advisory-lock contention).
	testPool.SetMaxOpenConns(2)

	ctx := context.Background()
	release, err := db.dialect.LockZone(ctx, testPool, "idle-tx-test.example.com.")
	if err != nil {
		t.Fatalf("LockZone: %v", err)
	}

	// Idle well past the 200ms session timeout: the lock-holding transaction
	// does nothing on its pinned connection while the "critical section"
	// (here: this sleep) runs elsewhere. On the unfixed code the idle
	// timeout kills the backend here and silently releases the advisory
	// lock; on the fixed code the SET LOCAL exemption keeps it alive.
	time.Sleep(500 * time.Millisecond)

	// While the holder still idles, a second acquisition of the SAME zone
	// with a bounded context must NOT succeed: mutual exclusion must
	// survive the idle window. On the unfixed code the lock was silently
	// dropped at ~200ms and this acquisition succeeds — the behavioral RED
	// this test pins.
	secondCtx, cancel := context.WithTimeout(ctx, 400*time.Millisecond)
	defer cancel()
	secondRelease, err := db.dialect.LockZone(secondCtx, testPool, "idle-tx-test.example.com.")
	if err == nil {
		secondRelease()
		t.Fatal("second LockZone acquired while the holder idled past idle_in_transaction_session_timeout: mutual exclusion lost")
	}
	// Only the two expected failure shapes prove the lock was still held:
	// the contender's own context deadline, or the statement_timeout /
	// context-cancelation classification the dialect already uses for its
	// bounded waits. Any other error is a test-environment failure, not
	// evidence of mutual exclusion.
	if !errors.Is(err, context.DeadlineExceeded) && !isPgQueryCanceled(err) {
		t.Fatalf("second LockZone failed with an unexpected error (must be a deadline or a canceled wait): %v", err)
	}

	// The rollback must succeed cleanly on a live backend; the lock was
	// genuinely held for the whole idle window if the post-release
	// acquisition below succeeds.
	release()

	reacquireCtx, cancelReacquire := context.WithTimeout(ctx, 5*time.Second)
	defer cancelReacquire()
	reacquireRelease, err := db.dialect.LockZone(reacquireCtx, testPool, "idle-tx-test.example.com.")
	if err != nil {
		t.Fatalf("LockZone after clean release: %v (lock not held through the idle window?)", err)
	}
	reacquireRelease()
}
