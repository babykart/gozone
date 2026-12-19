package config

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
)

func TestDefaultConfig(t *testing.T) {
	cfg := DefaultConfig()
	if cfg.Server.Host != "0.0.0.0" {
		t.Errorf("expected 0.0.0.0, got %s", cfg.Server.Host)
	}
	if cfg.Server.Port != 8080 {
		t.Errorf("expected 8080, got %d", cfg.Server.Port)
	}
	if cfg.Server.AppName != "GoZone" {
		t.Errorf("expected GoZone, got %s", cfg.Server.AppName)
	}
	if cfg.Database.Driver != "sqlite3" {
		t.Errorf("expected sqlite3, got %s", cfg.Database.Driver)
	}
	if cfg.Auth.BcryptCost != 12 {
		t.Errorf("expected 12, got %d", cfg.Auth.BcryptCost)
	}
	if cfg.Logging.Level != "info" {
		t.Errorf("expected info, got %s", cfg.Logging.Level)
	}
	if cfg.Activity.RetentionDays != 90 {
		t.Errorf("expected activity retention days 90, got %d", cfg.Activity.RetentionDays)
	}
	if cfg.Activity.BatchSize != 1000 {
		t.Errorf("expected activity batch size 1000, got %d", cfg.Activity.BatchSize)
	}
	if cfg.Admin.Username != "admin" {
		t.Errorf("expected admin, got %s", cfg.Admin.Username)
	}
	if cfg.Admin.Password != "admin" {
		t.Errorf("expected admin, got %s", cfg.Admin.Password)
	}
	if cfg.Admin.Email != "admin@gozone.local" {
		t.Errorf("expected admin@gozone.local, got %s", cfg.Admin.Email)
	}
	if cfg.Admin.FirstName != "Admin" {
		t.Errorf("expected Admin, got %s", cfg.Admin.FirstName)
	}
	if cfg.Admin.LastName != "User" {
		t.Errorf("expected User, got %s", cfg.Admin.LastName)
	}
	if cfg.Server.ShutdownTimeoutSeconds != 30 {
		t.Errorf("expected shutdown_timeout_seconds 30, got %d", cfg.Server.ShutdownTimeoutSeconds)
	}
	if cfg.PowerDNS.ZoneCacheTTLSeconds != 60 {
		t.Errorf("expected powerdns.zone_cache_ttl_seconds 60, got %d", cfg.PowerDNS.ZoneCacheTTLSeconds)
	}
}

func TestLoadFromFile(t *testing.T) {
	content := `
server:
  host: "127.0.0.1"
  port: 9090
  app_name: "MyDNS"
database:
  dsn: "/tmp/test.db"
auth:
  bcrypt_cost: 10
admin:
  username: "root"
  email: "root@example.com"
  first_name: "Root"
  last_name: "Admin"
activity:
  retention_days: 30
  batch_size: 500
powerdns:
  api_url: "http://pdns:8081"
  api_key: "key"
  server_id: "localhost"
  zone_cache_ttl_seconds: 15
`
	tmpFile, err := os.CreateTemp(t.TempDir(), "config-*.yaml")
	if err != nil {
		t.Fatal(err)
	}
	defer tmpFile.Close()

	if _, err := tmpFile.Write([]byte(content)); err != nil {
		t.Fatal(err)
	}

	cfg, err := Load(tmpFile.Name())
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}

	if cfg.Server.Host != "127.0.0.1" {
		t.Errorf("expected 127.0.0.1, got %s", cfg.Server.Host)
	}
	if cfg.Server.Port != 9090 {
		t.Errorf("expected 9090, got %d", cfg.Server.Port)
	}
	if cfg.Server.AppName != "MyDNS" {
		t.Errorf("expected MyDNS, got %s", cfg.Server.AppName)
	}
	if cfg.Database.DSN != "/tmp/test.db" {
		t.Errorf("expected /tmp/test.db, got %s", cfg.Database.DSN)
	}
	if cfg.Auth.BcryptCost != 10 {
		t.Errorf("expected 10, got %d", cfg.Auth.BcryptCost)
	}
	if cfg.Admin.Username != "root" {
		t.Errorf("expected root, got %s", cfg.Admin.Username)
	}
	if cfg.Admin.Email != "root@example.com" {
		t.Errorf("expected root@example.com, got %s", cfg.Admin.Email)
	}
	if cfg.Admin.FirstName != "Root" {
		t.Errorf("expected Root, got %s", cfg.Admin.FirstName)
	}
	if cfg.Admin.LastName != "Admin" {
		t.Errorf("expected Admin, got %s", cfg.Admin.LastName)
	}
	if cfg.Activity.RetentionDays != 30 {
		t.Errorf("expected activity retention days 30, got %d", cfg.Activity.RetentionDays)
	}
	if cfg.Activity.BatchSize != 500 {
		t.Errorf("expected activity batch size 500, got %d", cfg.Activity.BatchSize)
	}
	if cfg.PowerDNS.ZoneCacheTTLSeconds != 15 {
		t.Errorf("expected powerdns.zone_cache_ttl_seconds 15, got %d", cfg.PowerDNS.ZoneCacheTTLSeconds)
	}
}

// TestLoad_StrictYAMLRejectsUnknownField pins KnownFields decoding: a typo in
// a key name used to be silently ignored (the default in force stayed in
// place), so "por: 9090" booted on port 8080 without a word.
func TestLoad_StrictYAMLRejectsUnknownField(t *testing.T) {
	content := `
server:
  por: 9090
`
	tmpFile, err := os.CreateTemp(t.TempDir(), "config-*.yaml")
	if err != nil {
		t.Fatal(err)
	}
	defer tmpFile.Close()
	if _, err := tmpFile.Write([]byte(content)); err != nil {
		t.Fatal(err)
	}

	_, err = Load(tmpFile.Name())
	if err == nil {
		t.Fatal("an unknown YAML field must fail config load")
	}
	if !strings.Contains(err.Error(), "por") {
		t.Errorf("the error must name the unknown field, got: %v", err)
	}
}

// TestLoad_EmptyOrCommentsOnlyConfig pins that a config file holding no YAML
// document (zero bytes or only comments) is not an error: it carries no
// overrides over the defaults, which is a legitimate way to start from the
// defaults or keep the file as documentation. yaml.v3 reports io.EOF in that
// case, which Load must treat as "nothing to merge", not as a failure.
func TestLoad_EmptyOrCommentsOnlyConfig(t *testing.T) {
	writeConfig := func(t *testing.T, content string) string {
		t.Helper()
		path := filepath.Join(t.TempDir(), "config.yaml")
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}

	t.Run("empty file", func(t *testing.T) {
		cfg, err := Load(writeConfig(t, ""))
		if err != nil {
			t.Fatalf("Load failed on an empty config file: %v", err)
		}
		if cfg == nil {
			t.Fatal("Load returned a nil config")
		}
		if cfg.Server.Port != 8080 {
			t.Errorf("expected default server.port 8080, got %d", cfg.Server.Port)
		}
		if cfg.Logging.Level != "info" {
			t.Errorf("expected default logging.level info, got %s", cfg.Logging.Level)
		}
		if cfg.PowerDNS.APIURL != "http://localhost:8081" {
			t.Errorf("expected default powerdns.api_url http://localhost:8081, got %s", cfg.PowerDNS.APIURL)
		}
	})

	t.Run("comments-only file", func(t *testing.T) {
		cfg, err := Load(writeConfig(t, "# GoZone configuration\n# server:\n#   port: 9999\n"))
		if err != nil {
			t.Fatalf("Load failed on a comments-only config file: %v", err)
		}
		if cfg.Server.Port != 8080 {
			t.Errorf("expected default server.port 8080, got %d", cfg.Server.Port)
		}
		if cfg.PowerDNS.APIURL != "http://localhost:8081" {
			t.Errorf("expected default powerdns.api_url http://localhost:8081, got %s", cfg.PowerDNS.APIURL)
		}
	})

	t.Run("comments-only file still merges env", func(t *testing.T) {
		t.Setenv("GOZONE_SERVER_PORT", "9090")
		cfg, err := Load(writeConfig(t, "# GoZone configuration\n"))
		if err != nil {
			t.Fatalf("Load failed on a comments-only config file: %v", err)
		}
		if cfg.Server.Port != 9090 {
			t.Errorf("expected env override server.port 9090, got %d", cfg.Server.Port)
		}
	})

	t.Run("malformed file still fails", func(t *testing.T) {
		if _, err := Load(writeConfig(t, "server:\n  port: not-a-number\n")); err == nil {
			t.Fatal("a malformed YAML file must still fail config load")
		}
	})
}

// TestValidate_DriverAliases pins that validation accepts every driver the
// dialect selector accepts: "mariadb" and "postgresql" used to pass
// selectDialect but die in validate with a misleading message.
func TestValidate_DriverAliases(t *testing.T) {
	for _, driver := range []string{"sqlite3", "mysql", "mariadb", "postgres", "postgresql"} {
		cfg := DefaultConfig()
		cfg.Server.SecretKey = strings.Repeat("k", 64)
		cfg.Database.Driver = driver
		if err := cfg.validate(); err != nil {
			t.Errorf("validate() must accept driver %q (selectDialect does): %v", driver, err)
		}
	}
}

// TestValidate_LockoutDurationZeroWithAttempts pins the contradictory
// lockout: max_failed_attempts > 0 with lockout_duration_minutes = 0 locks
// accounts with locked_until = now (re-locking forever while never keeping
// anyone out for a window).
func TestValidate_LockoutDurationZeroWithAttempts(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Server.SecretKey = strings.Repeat("k", 64)
	cfg.LoginLock.MaxFailedAttempts = 5
	cfg.LoginLock.LockoutDurationMinutes = 0
	if err := cfg.validate(); err == nil {
		t.Fatal("lockout enabled with a zero duration must be rejected")
	}

	// Both disabled is a valid configuration.
	cfg.LoginLock.MaxFailedAttempts = 0
	if err := cfg.validate(); err != nil {
		t.Fatalf("lockout fully disabled must validate: %v", err)
	}
}

// TestValidate_RetentionCoversLockout pins the retention/lockout coupling:
// the attempts retention window must outlast the lockout window so failed
// attempts remain visible for the whole time a user could still be locked
// out.
func TestValidate_RetentionCoversLockout(t *testing.T) {
	base := func() *Config {
		cfg := DefaultConfig()
		cfg.Server.SecretKey = strings.Repeat("k", 64)
		cfg.LoginLock.MaxFailedAttempts = 5
		cfg.LoginLock.LockoutDurationMinutes = 90
		return cfg
	}
	short := base()
	short.LoginLock.AttemptsRetentionHours = 1 // 60 min < 90 min lockout
	if err := short.validate(); err == nil {
		t.Fatal("a retention window shorter than the lockout window must be rejected")
	}

	equal := base()
	equal.LoginLock.AttemptsRetentionHours = 2 // 120 min >= 90 min
	if err := equal.validate(); err != nil {
		t.Fatalf("a retention window covering the lockout must validate: %v", err)
	}

	forever := base()
	forever.LoginLock.AttemptsRetentionHours = 0 // keep forever
	if err := forever.validate(); err != nil {
		t.Fatalf("retention disabled (keep forever) must validate: %v", err)
	}
}

// TestValidate_PasswordMinLengthExceedsMaxLength pins the min/max cross-check:
// a minimum above the maximum makes every password — including the emergency
// CLI reset — unsatisfiable, so the misconfiguration must fail at startup
// instead of surfacing as unusable password forms. A zero min disables the
// minimum; a zero max disables the explicit maximum, but bcrypt's 72-byte
// hard limit still applies (bcrypt rejects longer input instead of
// truncating it), so a minimum above 72 is rejected even with max disabled.
func TestValidate_PasswordMinLengthExceedsMaxLength(t *testing.T) {
	tests := []struct {
		name    string
		min     int
		max     int
		wantErr bool
	}{
		{"exceeds default max", 80, 72, true},
		{"exceeds explicit max", 50, 40, true},
		{"equal is allowed", 40, 40, false},
		{"min disabled", 0, 40, false},
		{"above bcrypt limit with max disabled", 100, 0, true},
		{"just above bcrypt limit with max disabled", 73, 0, true},
		{"at bcrypt limit with max disabled", 72, 0, false},
		{"defaults", 8, 72, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := DefaultConfig()
			cfg.Server.SecretKey = strings.Repeat("k", 64)
			cfg.Password.MinLength = tt.min
			cfg.Password.MaxLength = tt.max
			err := cfg.validate()
			if tt.wantErr {
				if err == nil {
					t.Fatalf("validate() must reject min_length %d > max_length %d, got nil", tt.min, tt.max)
				}
				if !strings.Contains(err.Error(), "password.min_length") || !strings.Contains(err.Error(), "password.max_length") {
					t.Errorf("error must name both password.min_length and password.max_length, got: %v", err)
				}
				if tt.max == 0 && !strings.Contains(err.Error(), "bcrypt") {
					t.Errorf("disabled-max error must explain bcrypt's limit still applies, got: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("validate() must accept min_length %d with max_length %d: %v", tt.min, tt.max, err)
			}
		})
	}
}

// TestValidate_EmptyAdminPassword pins the bootstrap guard: admin.password
// seeds the first admin's credentials, and bcrypt happily hashes and compares
// the empty string — so an empty value (an explicit YAML
// `admin.password: ""`, or any path leaving it empty) would silently
// bootstrap an admin that authenticates with the empty password. Config
// validation must refuse it.
func TestValidate_EmptyAdminPassword(t *testing.T) {
	t.Run("empty password rejected", func(t *testing.T) {
		cfg := DefaultConfig()
		cfg.Server.SecretKey = strings.Repeat("k", 64)
		cfg.Admin.Password = ""
		err := cfg.validate()
		if err == nil {
			t.Fatal("validate() must reject an empty admin.password, got nil")
		}
		if !strings.Contains(err.Error(), "admin.password must not be empty") {
			t.Errorf("error must name admin.password, got: %v", err)
		}
	})

	t.Run("default password accepted", func(t *testing.T) {
		cfg := DefaultConfig()
		cfg.Server.SecretKey = strings.Repeat("k", 64)
		if err := cfg.validate(); err != nil {
			t.Fatalf("validate() must accept the built-in default admin.password: %v", err)
		}
	})

	t.Run("unique password accepted", func(t *testing.T) {
		cfg := DefaultConfig()
		cfg.Server.SecretKey = strings.Repeat("k", 64)
		cfg.Admin.Password = "unique-initial-password"
		if err := cfg.validate(); err != nil {
			t.Fatalf("validate() must accept a unique admin.password: %v", err)
		}
	})
}

// TestValidate_AdminFieldLengthLimit pins the 255-BYTE ceiling on the
// free-form admin seed fields: admin.first_name, admin.last_name and
// admin.email over 255 bytes fail validation with an error naming the
// offending field, while values of exactly 255 bytes pass. The limit is
// BYTE-based (len), so 130 × 'é' (260 bytes) is rejected even though it is
// only 130 runes, and 127 × 'é' (254 bytes) passes.
func TestValidate_AdminFieldLengthLimit(t *testing.T) {
	base := func() *Config {
		cfg := DefaultConfig()
		cfg.Server.SecretKey = strings.Repeat("k", 64)
		return cfg
	}

	t.Run("oversized values rejected naming the field", func(t *testing.T) {
		cases := []struct {
			name    string
			mutate  func(*Config)
			wantErr string
		}{
			{"admin.first_name 256 bytes", func(c *Config) { c.Admin.FirstName = strings.Repeat("x", 256) }, "admin.first_name"},
			{"admin.last_name 256 bytes", func(c *Config) { c.Admin.LastName = strings.Repeat("x", 256) }, "admin.last_name"},
			{"admin.email 256 bytes", func(c *Config) { c.Admin.Email = strings.Repeat("a", 250) + "@x.com" }, "admin.email"},
			{"admin.first_name multibyte 260 bytes", func(c *Config) { c.Admin.FirstName = strings.Repeat("é", 130) }, "admin.first_name"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				cfg := base()
				tc.mutate(cfg)
				err := cfg.validate()
				if err == nil {
					t.Fatalf("validate() must reject %s, got nil", tc.name)
				}
				if !strings.Contains(err.Error(), tc.wantErr) {
					t.Errorf("error must name %q, got: %v", tc.wantErr, err)
				}
			})
		}
	})

	t.Run("at-or-under-limit values accepted", func(t *testing.T) {
		cases := []struct {
			name   string
			mutate func(*Config)
		}{
			{"admin.first_name 255 bytes", func(c *Config) { c.Admin.FirstName = strings.Repeat("x", 255) }},
			{"admin.last_name 255 bytes", func(c *Config) { c.Admin.LastName = strings.Repeat("x", 255) }},
			{"admin.email 255 bytes", func(c *Config) { c.Admin.Email = strings.Repeat("a", 249) + "@x.com" }},
			{"admin.first_name multibyte 254 bytes", func(c *Config) { c.Admin.FirstName = strings.Repeat("é", 127) }},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				cfg := base()
				tc.mutate(cfg)
				if err := cfg.validate(); err != nil {
					t.Fatalf("validate() must accept %s: %v", tc.name, err)
				}
			})
		}
	})
}

// TestLoad_EmptyAdminPassword drives the same guard end-to-end through Load:
// only the config file can produce an empty admin.password (env overrides skip
// empty values), so the YAML paths are what must surface the error.
func TestLoad_EmptyAdminPassword(t *testing.T) {
	t.Run("explicit empty string rejected", func(t *testing.T) {
		_, err := Load(writeTempConfig(t, "admin:\n  password: \"\"\n"))
		if err == nil {
			t.Fatal("Load must reject an empty admin.password, got nil")
		}
		if !strings.Contains(err.Error(), "admin.password must not be empty") {
			t.Errorf("error must name admin.password, got: %v", err)
		}
	})

	t.Run("key with no value keeps the default", func(t *testing.T) {
		// yaml.v3 treats an explicit null as "no override": the field keeps
		// its pre-decode value, so `password:` with no value is equivalent to
		// omitting the key and the documented default survives.
		cfg, err := Load(writeTempConfig(t, "admin:\n  password:\n"))
		if err != nil {
			t.Fatalf("admin.password with no value must keep the default: %v", err)
		}
		if cfg.Admin.Password != "admin" {
			t.Errorf("expected default admin password preserved, got %q", cfg.Admin.Password)
		}
	})

	t.Run("empty env override does not mask a non-empty file value", func(t *testing.T) {
		// envString skips empty environment values ("unset"), so an empty
		// GOZONE_ADMIN_PASSWORD must leave the file's password in place — the
		// load succeeds and the FILE value is what the admin is seeded with.
		// A file value is needed to distinguish "env skipped" from "env
		// applied as empty" (both would reject an empty file value).
		t.Setenv("GOZONE_ADMIN_PASSWORD", "")
		cfg, err := Load(writeTempConfig(t, "admin:\n  password: \"from-file\"\n"))
		if err != nil {
			t.Fatalf("an empty GOZONE_ADMIN_PASSWORD must not mask the file's admin.password: %v", err)
		}
		if cfg.Admin.Password != "from-file" {
			t.Errorf("expected the file's admin.password to survive an empty env override, got %q", cfg.Admin.Password)
		}
	})

	t.Run("omitted admin section keeps the default", func(t *testing.T) {
		cfg, err := Load(writeTempConfig(t, "server:\n  host: \"127.0.0.1\"\n"))
		if err != nil {
			t.Fatalf("omitting admin.password must keep the documented default: %v", err)
		}
		if cfg.Admin.Password != "admin" {
			t.Errorf("expected default admin password preserved, got %q", cfg.Admin.Password)
		}
	})
}

// TestLoad_RequireSecretKey pins the multi-replica guard: with
// server.require_secret_key set, the missing/placeholder secret is a hard
// error instead of an ephemeral-key warning.
func TestLoad_RequireSecretKey(t *testing.T) {
	t.Run("placeholder secret refused", func(t *testing.T) {
		t.Setenv("GOZONE_REQUIRE_SECRET_KEY", "true")
		_, err := Load("")
		if err == nil {
			t.Fatal("a placeholder secret must fail load when require_secret_key is set")
		}
		if !strings.Contains(err.Error(), "require_secret_key") {
			t.Errorf("the error must name the setting, got: %v", err)
		}
	})

	t.Run("ephemeral fallback without the flag", func(t *testing.T) {
		cfg, err := Load("")
		if err != nil {
			t.Fatalf("default Load generates an ephemeral key: %v", err)
		}
		if len(cfg.Server.SecretKey) < minSecretKeyLength {
			t.Error("an ephemeral key must have been generated")
		}
	})

	t.Run("persistent secret passes the flag", func(t *testing.T) {
		t.Setenv("GOZONE_REQUIRE_SECRET_KEY", "true")
		t.Setenv("GOZONE_SECRET_KEY", strings.Repeat("k", 64))
		if _, err := Load(""); err != nil {
			t.Fatalf("a configured secret must pass: %v", err)
		}
	})
}

func TestLoadEnvOverrides(t *testing.T) {
	const secretKey = "mysecret-mysecret-mysecret-mysecret" // >= minSecretKeyLength
	t.Setenv("GOZONE_SERVER_HOST", "192.168.1.1")
	t.Setenv("GOZONE_SERVER_PORT", "3000")
	t.Setenv("GOZONE_APP_NAME", "CustomApp")
	t.Setenv("GOZONE_SECRET_KEY", secretKey)
	t.Setenv("GOZONE_DB_DSN", "/custom/path.db")
	t.Setenv("GOZONE_PDNS_API_URL", "http://pdns:8081")
	t.Setenv("GOZONE_PDNS_API_KEY", "testkey")
	t.Setenv("GOZONE_PDNS_SERVER_ID", "test-server")
	t.Setenv("GOZONE_SESSION_DURATION", "48")
	t.Setenv("GOZONE_IDLE_TIMEOUT_MINUTES", "45")
	t.Setenv("GOZONE_ABSOLUTE_SESSION_TIMEOUT_HOURS", "72")
	t.Setenv("GOZONE_ADMIN_USERNAME", "root")
	t.Setenv("GOZONE_ADMIN_PASSWORD", "secret")
	t.Setenv("GOZONE_ADMIN_EMAIL", "root@example.com")
	t.Setenv("GOZONE_ADMIN_FIRST_NAME", "Root")
	t.Setenv("GOZONE_ADMIN_LAST_NAME", "Admin")
	t.Setenv("GOZONE_ACTIVITY_RETENTION_DAYS", "60")
	t.Setenv("GOZONE_ACTIVITY_BATCH_SIZE", "2500")
	t.Setenv("GOZONE_PDNS_ZONE_CACHE_TTL_SECONDS", "30")

	cfg, err := Load("")
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}

	if cfg.Server.Host != "192.168.1.1" {
		t.Errorf("expected 192.168.1.1, got %s", cfg.Server.Host)
	}
	if cfg.Server.Port != 3000 {
		t.Errorf("expected 3000, got %d", cfg.Server.Port)
	}
	if cfg.Server.SecretKey != secretKey {
		t.Errorf("expected %s, got %s", secretKey, cfg.Server.SecretKey)
	}
	if cfg.Server.AppName != "CustomApp" {
		t.Errorf("expected CustomApp, got %s", cfg.Server.AppName)
	}
	if cfg.Database.DSN != "/custom/path.db" {
		t.Errorf("expected /custom/path.db, got %s", cfg.Database.DSN)
	}
	if cfg.PowerDNS.APIURL != "http://pdns:8081" {
		t.Errorf("expected http://pdns:8081, got %s", cfg.PowerDNS.APIURL)
	}
	if cfg.PowerDNS.APIKey != "testkey" {
		t.Errorf("expected testkey, got %s", cfg.PowerDNS.APIKey)
	}
	if cfg.PowerDNS.ServerID != "test-server" {
		t.Errorf("expected test-server, got %s", cfg.PowerDNS.ServerID)
	}
	if cfg.Auth.SessionDurationHours != 48 {
		t.Errorf("expected 48, got %d", cfg.Auth.SessionDurationHours)
	}
	if cfg.Auth.IdleTimeoutMinutes != 45 {
		t.Errorf("expected idle timeout 45, got %d", cfg.Auth.IdleTimeoutMinutes)
	}
	if cfg.Auth.AbsoluteSessionTimeoutHours != 72 {
		t.Errorf("expected absolute timeout 72, got %d", cfg.Auth.AbsoluteSessionTimeoutHours)
	}
	if cfg.Admin.Username != "root" {
		t.Errorf("expected root, got %s", cfg.Admin.Username)
	}
	if cfg.Admin.Password != "secret" {
		t.Errorf("expected secret, got %s", cfg.Admin.Password)
	}
	if cfg.Admin.Email != "root@example.com" {
		t.Errorf("expected root@example.com, got %s", cfg.Admin.Email)
	}
	if cfg.Admin.FirstName != "Root" {
		t.Errorf("expected Root, got %s", cfg.Admin.FirstName)
	}
	if cfg.Admin.LastName != "Admin" {
		t.Errorf("expected Admin, got %s", cfg.Admin.LastName)
	}
	if cfg.Activity.RetentionDays != 60 {
		t.Errorf("expected activity retention days 60, got %d", cfg.Activity.RetentionDays)
	}
	if cfg.Activity.BatchSize != 2500 {
		t.Errorf("expected activity batch size 2500, got %d", cfg.Activity.BatchSize)
	}
	if cfg.PowerDNS.ZoneCacheTTLSeconds != 30 {
		t.Errorf("expected powerdns.zone_cache_ttl_seconds 30, got %d", cfg.PowerDNS.ZoneCacheTTLSeconds)
	}
}

// TestPowerDNSZoneCacheTTLRejectsNegative pins the validation guard on the
// configurable zone cache TTL: a negative value is meaningless and must fail
// load with an error naming the key.
func TestPowerDNSZoneCacheTTLRejectsNegative(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	yaml := `
server:
  secret_key: ` + testSecret + `
powerdns:
  api_url: http://localhost:8081
  api_key: changeme
  server_id: localhost
  zone_cache_ttl_seconds: -1
`
	if err := os.WriteFile(path, []byte(yaml), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	_, err := Load(path)
	if err == nil || !strings.Contains(err.Error(), "zone_cache_ttl_seconds") {
		t.Fatalf("expected negative zone_cache_ttl_seconds error, got %v", err)
	}
}

func TestLoad_AutoGenerateSecretKey(t *testing.T) {
	cfg, err := Load("")
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}

	if cfg.Server.SecretKey == defaultSecretKey {
		t.Errorf("secret key should not be the default placeholder %q", defaultSecretKey)
	}
	if len(cfg.Server.SecretKey) != 64 {
		t.Errorf("expected 64-char hex key (32 bytes), got %d chars", len(cfg.Server.SecretKey))
	}

	decoded, err := hex.DecodeString(cfg.Server.SecretKey)
	if err != nil {
		t.Fatalf("generated key is not valid hex: %v", err)
	}
	if len(decoded) != 32 {
		t.Errorf("expected 32-byte key, got %d bytes", len(decoded))
	}
}

func TestLoad_AutoGenerateFromConfigPlaceholder(t *testing.T) {
	// The sample config.yaml ships a placeholder secret key. Loading a config
	// that still carries any well-known placeholder must trigger generation,
	// never run with the publicly known value.
	for _, placeholder := range []string{
		defaultSecretKey,
		"change-me-to-a-random-secret-key",           // value shipped in config.yaml
		"change-me-to-a-random-secret-in-production", // value shipped in docker-compose.yml
		"Change-Me-To-A-Random-Secret",               // mixed case
		"CHANGEME",                                   // uppercase concatenated prefix
	} {
		dir := t.TempDir()
		path := filepath.Join(dir, "config.yaml")
		content := "server:\n  secret_key: \"" + placeholder + "\"\n"
		if err := os.WriteFile(path, []byte(content), 0600); err != nil {
			t.Fatalf("write config: %v", err)
		}

		cfg, err := Load(path)
		if err != nil {
			t.Fatalf("Load failed: %v", err)
		}
		if cfg.Server.SecretKey == placeholder {
			t.Errorf("placeholder %q must be replaced by a generated key", placeholder)
		}
		if len(cfg.Server.SecretKey) != 64 {
			t.Errorf("expected 64-char generated key, got %d chars", len(cfg.Server.SecretKey))
		}
	}
}

func TestLoad_AutoGenerateKeyDeterministic(t *testing.T) {
	cfg1, _ := Load("")
	cfg2, _ := Load("")

	if cfg1.Server.SecretKey == cfg2.Server.SecretKey {
		t.Error("two generated keys should be different (crypto/rand)")
	}
}

// TestIsPlaceholderSecret verifies that placeholder detection is exhaustive
// (prefix-based) and case-insensitive, so that every known/likely weak
// spelling triggers auto-generation — including the value shipped in
// docker-compose.yml which the previous exact-match map missed.
func TestIsPlaceholderSecret(t *testing.T) {
	tests := []struct {
		name string
		key  string
		want bool
	}{
		{"empty", "", true},
		{"default placeholder", defaultSecretKey, true},
		{"config.yaml placeholder", "change-me-to-a-random-secret-key", true},
		{"docker-compose placeholder", "change-me-to-a-random-secret-in-production", true},
		{"changeme concatenated", "changeme", true},
		{"changeme with suffix", "changeme-please", true},
		{"mixed case prefix", "Change-Me-Something", true},
		{"uppercase prefix", "CHANGE-ME-TO-A-RANDOM-SECRET", true},
		{"real 32-char hex key", "0123456789abcdef0123456789abcdef", false},
		{"non-placeholder short", "mysecret", false},
		{"unrelated long value", "a-different-secret-value-of-some-length", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := isPlaceholderSecret(tt.key); got != tt.want {
				t.Errorf("isPlaceholderSecret(%q) = %v, want %v", tt.key, got, tt.want)
			}
		})
	}
}

// TestLoad_RejectsShortSecretKey is the minimum-length guard: a
// non-placeholder secret below minSecretKeyLength must fail config load
// fail-fast rather than being used to derive low-entropy signing keys.
func TestLoad_RejectsShortSecretKey(t *testing.T) {
	t.Setenv("GOZONE_SECRET_KEY", "tooshort")
	_, err := Load("")
	if err == nil {
		t.Fatal("expected error for short secret key, got nil")
	}
	if !strings.Contains(err.Error(), "secret_key") {
		t.Errorf("expected secret_key error, got %v", err)
	}
	if !strings.Contains(err.Error(), "too short") {
		t.Errorf("expected 'too short' in error, got %v", err)
	}
}

// TestLoad_AcceptsMinLengthSecretKey verifies that a secret of exactly
// minSecretKeyLength characters is accepted (boundary check for the guard).
func TestLoad_AcceptsMinLengthSecretKey(t *testing.T) {
	key := strings.Repeat("a", minSecretKeyLength) // exactly 32 chars
	t.Setenv("GOZONE_SECRET_KEY", key)
	cfg, err := Load("")
	if err != nil {
		t.Fatalf("expected valid config for %d-char secret, got error: %v", minSecretKeyLength, err)
	}
	if cfg.Server.SecretKey != key {
		t.Errorf("expected the configured key to be preserved, got %s", cfg.Server.SecretKey)
	}
}

func TestLoad_SecureCookiesDefaultFalse(t *testing.T) {
	cfg := DefaultConfig()
	if cfg.Server.SecureCookies {
		t.Error("secure_cookies should default to false")
	}
}

func TestLoad_SecureCookiesEnvOverride(t *testing.T) {
	valid := []struct {
		env  string
		want bool
	}{
		{"true", true},
		{"TRUE", true}, // case-insensitive
		{"1", true},
		{"on", true},
		{"yes", true},
		{"false", false},
		{"0", false},
		{"off", false},
		{"no", false},
	}
	for _, tt := range valid {
		t.Run("valid/"+tt.env, func(t *testing.T) {
			t.Setenv("GOZONE_SECURE_COOKIES", tt.env)
			cfg, err := Load("")
			if err != nil {
				t.Fatalf("GOZONE_SECURE_COOKIES=%q: Load failed: %v", tt.env, err)
			}
			if cfg.Server.SecureCookies != tt.want {
				t.Errorf("GOZONE_SECURE_COOKIES=%q: got %v, want %v", tt.env, cfg.Server.SecureCookies, tt.want)
			}
		})
	}

	// Unrecognized non-empty boolean spellings must fail config load
	// the override intent is surfaced instead of silently keeping the default.
	for _, bad := range []string{"garbage", "maybe", "2"} {
		t.Run("invalid/"+bad, func(t *testing.T) {
			t.Setenv("GOZONE_SECURE_COOKIES", bad)
			_, err := Load("")
			if err == nil {
				t.Fatalf("GOZONE_SECURE_COOKIES=%q: expected error, got nil", bad)
			}
			if !strings.Contains(err.Error(), "GOZONE_SECURE_COOKIES") {
				t.Errorf("GOZONE_SECURE_COOKIES=%q: expected error to mention the var, got %v", bad, err)
			}
		})
	}
}

func TestLoad_ShutdownTimeoutEnvOverride(t *testing.T) {
	t.Setenv("GOZONE_SHUTDOWN_TIMEOUT", "60")
	cfg, err := Load("")
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	if cfg.Server.ShutdownTimeoutSeconds != 60 {
		t.Errorf("expected 60, got %d", cfg.Server.ShutdownTimeoutSeconds)
	}
}

func TestEnvInt(t *testing.T) {
	tests := []struct {
		name    string
		v       string
		want    int
		wantErr bool
	}{
		{"decimal", "8080", 8080, false},
		{"zero", "0", 0, false},
		{"negative", "-1", -1, false},
		{"non-numeric", "abc", 0, true},
		{"float", "1.5", 0, true},
		{"empty-ish", " ", 0, true},
		{"with-spaces", " 42 ", 0, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := envInt("GOZONE_TEST", tt.v)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("envInt(%q): expected error, got %d", tt.v, got)
				}
				if !strings.Contains(err.Error(), "GOZONE_TEST") {
					t.Errorf("envInt(%q): error should mention the var name, got %v", tt.v, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("envInt(%q): unexpected error: %v", tt.v, err)
			}
			if got != tt.want {
				t.Errorf("envInt(%q) = %d, want %d", tt.v, got, tt.want)
			}
		})
	}
}

func TestEnvBool(t *testing.T) {
	valid := []struct {
		v    string
		want bool
	}{
		{"true", true}, {"TRUE", true}, {"Yes", true}, {"1", true}, {"on", true},
		{"false", false}, {"0", false}, {"OFF", false}, {"no", false},
	}
	for _, tt := range valid {
		t.Run("valid/"+tt.v, func(t *testing.T) {
			got, err := envBool("GOZONE_TEST", tt.v)
			if err != nil {
				t.Fatalf("envBool(%q): unexpected error: %v", tt.v, err)
			}
			if got != tt.want {
				t.Errorf("envBool(%q) = %v, want %v", tt.v, got, tt.want)
			}
		})
	}
	for _, bad := range []string{"garbage", "maybe", "2", " "} {
		t.Run("invalid/"+bad, func(t *testing.T) {
			_, err := envBool("GOZONE_TEST", bad)
			if err == nil {
				t.Fatalf("envBool(%q): expected error, got nil", bad)
			}
			if !strings.Contains(err.Error(), "GOZONE_TEST") {
				t.Errorf("envBool(%q): error should mention the var name, got %v", bad, err)
			}
		})
	}
}

// TestLoad_RejectsInvalidEnvOverride is the regression test for m13: a
// non-integer value on a numeric GOZONE_* override must fail Load (instead of
// the previous behavior of logging a warning and silently keeping the
// default), so the operator's override intent is never lost to a typo.
func TestLoad_RejectsInvalidEnvOverride(t *testing.T) {
	cases := []string{
		"GOZONE_SERVER_PORT",
		"GOZONE_SHUTDOWN_TIMEOUT",
		"GOZONE_SESSION_DURATION",
		"GOZONE_BCRYPT_COST",
		"GOZONE_ACTIVITY_RETENTION_DAYS",
		"GOZONE_ACTIVITY_BATCH_SIZE",
		"GOZONE_LOGIN_MAX_FAILED_ATTEMPTS",
		"GOZONE_LOGIN_LOCKOUT_MINUTES",
		"GOZONE_LOGIN_USERNAME_RATE_PER_MINUTE",
		"GOZONE_LOGIN_USERNAME_GLOBAL_RATE_PER_MINUTE",
		"GOZONE_LOGIN_ATTEMPTS_RETENTION_HOURS",
	}
	for _, env := range cases {
		t.Run(env, func(t *testing.T) {
			t.Setenv(env, "not-a-number")
			_, err := Load("")
			if err == nil {
				t.Fatalf("%s=not-a-number: expected error, got nil", env)
			}
			if !strings.Contains(err.Error(), env) {
				t.Errorf("%s=not-a-number: expected error to mention %q, got %v", env, env, err)
			}
			if !strings.Contains(err.Error(), "expected an integer") {
				t.Errorf("%s=not-a-number: expected 'expected an integer' in error, got %v", env, err)
			}
		})
	}
}

func TestLoadInvalidFile(t *testing.T) {
	_, err := Load("/nonexistent/config.yaml")
	if err != nil {
		t.Fatalf("Load should not return error for nonexistent file: %v", err)
	}
}

// writeTempConfig writes content to a temp config.yaml and returns its path.
func writeTempConfig(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	return path
}

// TestLoad_FieldValidation covers the previously-unvalidated fields flagged in
// m14 (server.host, powerdns.api_url, powerdns.server_id, database.dsn,
// logging.level, admin.username). Each case drives the value through a YAML
// config so empty strings are honored (env overrides skip empty values), then
// asserts that Load rejects it with a message naming the offending field.
func TestLoad_FieldValidation(t *testing.T) {
	cases := []struct {
		name    string
		yaml    string
		wantErr string
	}{
		{"server.host not an IP", "server:\n  host: \"not-an-ip\"\n", "server.host"},
		{"server.host hostname rejected", "server:\n  host: \"localhost\"\n", "server.host"},
		{"powerdns.api_url empty", "powerdns:\n  api_url: \"\"\n", "powerdns.api_url"},
		{"powerdns.api_url missing scheme", "powerdns:\n  api_url: \"localhost:8081\"\n", "powerdns.api_url"},
		{"powerdns.api_url bad scheme", "powerdns:\n  api_url: \"ftp://localhost\"\n", "powerdns.api_url"},
		{"powerdns.server_id empty", "powerdns:\n  server_id: \"\"\n", "powerdns.server_id"},
		{"database.dsn empty", "database:\n  dsn: \"\"\n", "database.dsn"},
		{"logging.level invalid", "logging:\n  level: \"verbose\"\n", "logging.level"},
		{"admin.username too short", "admin:\n  username: \"ab\"\n", "admin.username"},
		{"admin.username bad chars", "admin:\n  username: \"bad user\"\n", "admin.username"},
		{"server.external_url missing scheme", "server:\n  external_url: \"dns.example.com\"\n", "server.external_url"},
		{"server.external_url bad scheme", "server:\n  external_url: \"ftp://dns.example.com\"\n", "server.external_url"},
		{"server.external_url with path", "server:\n  external_url: \"https://dns.example.com/gozone\"\n", "server.external_url"},
	}
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Load(writeTempConfig(t, tt.yaml))
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tt.wantErr)
			}
			if !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("expected error containing %q, got %v", tt.wantErr, err)
			}
		})
	}
}

// TestLoad_ExternalURL covers the server.external_url option: a valid absolute
// URL is accepted and normalised to "scheme://host" (trailing slash stripped),
// empty is allowed (default), and the GOZONE_EXTERNAL_URL env var overrides the
// YAML value with the same normalisation.
func TestLoad_ExternalURL(t *testing.T) {
	t.Run("accepts and normalises trailing slash", func(t *testing.T) {
		cfg, err := Load(writeTempConfig(t, "server:\n  external_url: \"https://dns.example.com/\"\n"))
		if err != nil {
			t.Fatalf("expected valid config, got error: %v", err)
		}
		if got, want := cfg.Server.ExternalURL, "https://dns.example.com"; got != want {
			t.Errorf("expected normalised %q, got %q", want, got)
		}
	})

	t.Run("empty by default", func(t *testing.T) {
		cfg, err := Load(writeTempConfig(t, "server:\n  host: \"127.0.0.1\"\n"))
		if err != nil {
			t.Fatalf("expected valid config, got error: %v", err)
		}
		if cfg.Server.ExternalURL != "" {
			t.Errorf("expected empty external_url by default, got %q", cfg.Server.ExternalURL)
		}
	})

	t.Run("env override normalises", func(t *testing.T) {
		t.Setenv("GOZONE_EXTERNAL_URL", "https://ha.example.com/")
		cfg, err := Load(writeTempConfig(t, "server:\n  host: \"127.0.0.1\"\n"))
		if err != nil {
			t.Fatalf("expected valid config, got error: %v", err)
		}
		if got, want := cfg.Server.ExternalURL, "https://ha.example.com"; got != want {
			t.Errorf("env override: expected normalised %q, got %q", want, got)
		}
	})
}

// TestLoad_FieldValidation_AcceptsValid ensures the new guards do not reject
// legitimate values: empty host (all interfaces), IPv6 bind, https API URL and
// every supported log level.
func TestLoad_FieldValidation_AcceptsValid(t *testing.T) {
	t.Run("empty host", func(t *testing.T) {
		cfg, err := Load(writeTempConfig(t, "server:\n  host: \"\"\n"))
		if err != nil {
			t.Fatalf("expected valid config, got error: %v", err)
		}
		if cfg.Server.Host != "" {
			t.Errorf("expected empty host preserved, got %q", cfg.Server.Host)
		}
	})

	t.Run("ipv6 host", func(t *testing.T) {
		cfg, err := Load(writeTempConfig(t, "server:\n  host: \"::1\"\n"))
		if err != nil {
			t.Fatalf("expected valid config, got error: %v", err)
		}
		if cfg.Server.Host != "::1" {
			t.Errorf("expected ::1, got %q", cfg.Server.Host)
		}
	})

	t.Run("ipv6 host bracketed any normalized", func(t *testing.T) {
		cfg, err := Load(writeTempConfig(t, "server:\n  host: \"[::]\"\n"))
		if err != nil {
			t.Fatalf("expected valid config, got error: %v", err)
		}
		if cfg.Server.Host != "::" {
			t.Errorf("expected bracketed [::] normalized to \"::\", got %q", cfg.Server.Host)
		}
	})

	t.Run("ipv6 host bracketed loopback normalized", func(t *testing.T) {
		cfg, err := Load(writeTempConfig(t, "server:\n  host: \"[::1]\"\n"))
		if err != nil {
			t.Fatalf("expected valid config, got error: %v", err)
		}
		if cfg.Server.Host != "::1" {
			t.Errorf("expected bracketed [::1] normalized to \"::1\", got %q", cfg.Server.Host)
		}
	})

	t.Run("https api_url", func(t *testing.T) {
		cfg, err := Load(writeTempConfig(t, "powerdns:\n  api_url: \"https://pdns.internal:443\"\n"))
		if err != nil {
			t.Fatalf("expected valid config, got error: %v", err)
		}
		if cfg.PowerDNS.APIURL != "https://pdns.internal:443" {
			t.Errorf("unexpected api_url %q", cfg.PowerDNS.APIURL)
		}
	})

	for _, lvl := range []string{"debug", "info", "warn", "error"} {
		t.Run("level/"+lvl, func(t *testing.T) {
			cfg, err := Load(writeTempConfig(t, "logging:\n  level: \""+lvl+"\"\n"))
			if err != nil {
				t.Fatalf("level %q: expected valid config, got error: %v", lvl, err)
			}
			if cfg.Logging.Level != lvl {
				t.Errorf("level %q: got %q", lvl, cfg.Logging.Level)
			}
		})
	}
}

// TestLoad_DoesNotCreateHardcodedDataDir is the regression test for m15: Load
// must not create a hardcoded ./data directory. Directory creation is the
// responsibility of database.New, which derives the directory from the actual
// DSN (so a DSN like /var/lib/gozone/data.db no longer litters ./data in the
// process working directory, and a :memory: DSN touches nothing on disk).
func TestLoad_DoesNotCreateHardcodedDataDir(t *testing.T) {
	// Isolate the CWD so we can deterministically assert on ./data.
	t.Chdir(t.TempDir())

	if _, err := Load(""); err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	if _, err := os.Stat("data"); err == nil {
		t.Error("Load created a spurious ./data directory; directory creation is database.New's job (DSN-derived)")
	} else if !os.IsNotExist(err) {
		t.Fatalf("unexpected Stat error: %v", err)
	}
}

// TestDefaultConfig_DeferKeyDerivation verifies the deferred-derivation contract: DefaultConfig
// returns the master SecretKey but leaves the derived JWTKey/CSRFKey empty —
// derivation is Load()'s job (it has an error return and runs after env
// overrides). See TestLoad_HasDerivedKeys for the derived-keys coverage.
func TestDefaultConfig_DeferKeyDerivation(t *testing.T) {
	cfg := DefaultConfig()
	if cfg.Server.SecretKey == "" {
		t.Error("DefaultConfig must populate the master SecretKey (Load derives from it)")
	}
	if len(cfg.Server.JWTKey) != 0 {
		t.Errorf("DefaultConfig must not derive JWTKey (Load's job), got %d bytes", len(cfg.Server.JWTKey))
	}
	if len(cfg.Server.CSRFKey) != 0 {
		t.Errorf("DefaultConfig must not derive CSRFKey (Load's job), got %d bytes", len(cfg.Server.CSRFKey))
	}
}

func TestLoad_HasDerivedKeys(t *testing.T) {
	cfg, err := Load("")
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	if len(cfg.Server.JWTKey) != 32 {
		t.Errorf("expected 32-byte JWTKey, got %d bytes", len(cfg.Server.JWTKey))
	}
	if len(cfg.Server.CSRFKey) != 32 {
		t.Errorf("expected 32-byte CSRFKey, got %d bytes", len(cfg.Server.CSRFKey))
	}
	if bytes.Equal(cfg.Server.JWTKey, cfg.Server.CSRFKey) {
		t.Error("JWTKey and CSRFKey must be different")
	}
}

func TestDeriveKeys_Deterministic(t *testing.T) {
	master := []byte("test-master-key-for-derivation-test")
	jwt1, csrf1, err := deriveKeys(master)
	if err != nil {
		t.Fatalf("deriveKeys: %v", err)
	}
	jwt2, csrf2, err := deriveKeys(master)
	if err != nil {
		t.Fatalf("deriveKeys: %v", err)
	}

	if !bytes.Equal(jwt1, jwt2) {
		t.Error("JWTKey must be deterministic")
	}
	if !bytes.Equal(csrf1, csrf2) {
		t.Error("CSRFKey must be deterministic")
	}
	if bytes.Equal(jwt1, csrf1) {
		t.Error("JWTKey and CSRFKey must be different")
	}
	if bytes.Equal(jwt1, master) {
		t.Error("derived JWTKey must differ from master secret")
	}
}

func TestDeriveKeys_DifferentMaster(t *testing.T) {
	jwt1, _, err := deriveKeys([]byte("master-one"))
	if err != nil {
		t.Fatalf("deriveKeys: %v", err)
	}
	jwt2, _, err := deriveKeys([]byte("master-two"))
	if err != nil {
		t.Fatalf("deriveKeys: %v", err)
	}

	if bytes.Equal(jwt1, jwt2) {
		t.Error("different master secrets must produce different JWT keys")
	}
}

func TestLoad_ValidatesPort(t *testing.T) {
	tests := []struct {
		name    string
		envName string
		envVal  string
		wantErr string
	}{
		{
			name:    "zero port",
			envName: "GOZONE_SERVER_PORT",
			envVal:  "0",
			wantErr: "must be a positive integer",
		},
		{
			name:    "negative port",
			envName: "GOZONE_SERVER_PORT",
			envVal:  "-1",
			wantErr: "must be a positive integer",
		},
		{
			name:    "privileged port",
			envName: "GOZONE_SERVER_PORT",
			envVal:  "80",
			wantErr: "privileged port",
		},
		{
			name:    "port above range",
			envName: "GOZONE_SERVER_PORT",
			envVal:  "65536",
			wantErr: "out of valid range",
		},
		{
			name:    "bcrypt cost too low",
			envName: "GOZONE_BCRYPT_COST",
			envVal:  "3",
			wantErr: "must be between 4 and 31",
		},
		{
			name:    "bcrypt cost too high",
			envName: "GOZONE_BCRYPT_COST",
			envVal:  "32",
			wantErr: "must be between 4 and 31",
		},
		{
			name:    "session duration zero",
			envName: "GOZONE_SESSION_DURATION",
			envVal:  "0",
			wantErr: "session_duration_hours",
		},
		{
			name:    "session duration negative",
			envName: "GOZONE_SESSION_DURATION",
			envVal:  "-1",
			wantErr: "session_duration_hours",
		},
		{
			name:    "activity retention negative",
			envName: "GOZONE_ACTIVITY_RETENTION_DAYS",
			envVal:  "-1",
			wantErr: "retention_days",
		},
		{
			name:    "activity batch size zero",
			envName: "GOZONE_ACTIVITY_BATCH_SIZE",
			envVal:  "0",
			wantErr: "batch_size",
		},
		{
			name:    "shutdown timeout zero",
			envName: "GOZONE_SHUTDOWN_TIMEOUT",
			envVal:  "0",
			wantErr: "shutdown_timeout_seconds",
		},
		{
			name:    "shutdown timeout negative",
			envName: "GOZONE_SHUTDOWN_TIMEOUT",
			envVal:  "-5",
			wantErr: "shutdown_timeout_seconds",
		},
		{
			name:    "login global username rate limit negative",
			envName: "GOZONE_LOGIN_USERNAME_GLOBAL_RATE_PER_MINUTE",
			envVal:  "-1",
			wantErr: "username_global_rate_limit_per_minute",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv(tt.envName, tt.envVal)
			_, err := Load("")
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tt.wantErr)
			}
			if !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("expected error containing %q, got %v", tt.wantErr, err)
			}
		})
	}
}

func TestLoad_ValidatesDriver(t *testing.T) {
	t.Setenv("GOZONE_DB_DRIVER", "oracle")
	_, err := Load("")
	if err == nil {
		t.Fatal("expected error for unsupported driver, got nil")
	}
	if !strings.Contains(err.Error(), "unsupported database driver") {
		t.Errorf("expected unsupported database driver error, got %v", err)
	}
}

func TestLoad_AcceptsValidBounds(t *testing.T) {
	t.Setenv("GOZONE_SERVER_PORT", "1024")
	t.Setenv("GOZONE_BCRYPT_COST", "4")
	t.Setenv("GOZONE_SESSION_DURATION", "1")

	cfg, err := Load("")
	if err != nil {
		t.Fatalf("expected valid config, got error: %v", err)
	}
	if cfg.Server.Port != 1024 {
		t.Errorf("expected port 1024, got %d", cfg.Server.Port)
	}
	if cfg.Auth.BcryptCost != 4 {
		t.Errorf("expected bcrypt cost 4, got %d", cfg.Auth.BcryptCost)
	}
	if cfg.Auth.SessionDurationHours != 1 {
		t.Errorf("expected session duration 1, got %d", cfg.Auth.SessionDurationHours)
	}
}

func TestLoad_LoginLockEnvOverrides(t *testing.T) {
	t.Setenv("GOZONE_LOGIN_MAX_FAILED_ATTEMPTS", "5")
	t.Setenv("GOZONE_LOGIN_LOCKOUT_MINUTES", "30")
	t.Setenv("GOZONE_LOGIN_USERNAME_RATE_PER_MINUTE", "10")
	t.Setenv("GOZONE_LOGIN_ATTEMPTS_RETENTION_HOURS", "48")
	t.Setenv("GOZONE_LOGIN_USERNAME_GLOBAL_RATE_PER_MINUTE", "30")
	t.Setenv("GOZONE_TRUSTED_PROXIES", "10.0.0.0/8, 192.0.2.1/32, 2001:db8::/32")

	cfg, err := Load("")
	if err != nil {
		t.Fatalf("expected valid config, got error: %v", err)
	}
	if cfg.LoginLock.MaxFailedAttempts != 5 {
		t.Errorf("expected max_failed_attempts 5, got %d", cfg.LoginLock.MaxFailedAttempts)
	}
	if cfg.LoginLock.LockoutDurationMinutes != 30 {
		t.Errorf("expected lockout_duration_minutes 30, got %d", cfg.LoginLock.LockoutDurationMinutes)
	}
	if cfg.LoginLock.UsernameRateLimitPerMinute != 10 {
		t.Errorf("expected username_rate_limit_per_minute 10, got %d", cfg.LoginLock.UsernameRateLimitPerMinute)
	}
	if cfg.LoginLock.AttemptsRetentionHours != 48 {
		t.Errorf("expected attempts_retention_hours 48, got %d", cfg.LoginLock.AttemptsRetentionHours)
	}
	if cfg.LoginLock.UsernameGlobalRateLimitPerMinute != 30 {
		t.Errorf("expected username_global_rate_limit_per_minute 30, got %d", cfg.LoginLock.UsernameGlobalRateLimitPerMinute)
	}
	if len(cfg.Server.TrustedProxies) != 3 {
		t.Fatalf("expected 3 trusted_proxies, got %d (%v)", len(cfg.Server.TrustedProxies), cfg.Server.TrustedProxies)
	}
	wantProxies := []string{"10.0.0.0/8", "192.0.2.1/32", "2001:db8::/32"}
	for i, want := range wantProxies {
		if cfg.Server.TrustedProxies[i] != want {
			t.Errorf("trusted_proxies[%d] = %q, want %q", i, cfg.Server.TrustedProxies[i], want)
		}
	}
}

// TestLoad_LoginLockGlobalRateLimitDefaults pins the out-of-the-box value of
// the new global per-username ceiling: generous (60/min across ALL source
// IPs for one username) so distributed brute-force stays bounded without
// letting a single attacker IP lock a legitimate user out.
func TestLoad_LoginLockGlobalRateLimitDefaults(t *testing.T) {
	if got := DefaultConfig().LoginLock.UsernameGlobalRateLimitPerMinute; got != 60 {
		t.Errorf("DefaultConfig username_global_rate_limit_per_minute = %d, want 60", got)
	}
	cfg, err := Load("")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got := cfg.LoginLock.UsernameGlobalRateLimitPerMinute; got != 60 {
		t.Errorf("Load username_global_rate_limit_per_minute = %d, want 60", got)
	}
}

// TestLoad_LoginLockGlobalRateLimitYAML covers the YAML key
// (login_lock.username_global_rate_limit_per_minute): the sample config and
// operator files must map onto the same field as the env override.
func TestLoad_LoginLockGlobalRateLimitYAML(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	content := "login_lock:\n  username_global_rate_limit_per_minute: 7\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got := cfg.LoginLock.UsernameGlobalRateLimitPerMinute; got != 7 {
		t.Errorf("username_global_rate_limit_per_minute = %d, want 7", got)
	}
}

// TestConfigSampleDocumentsGlobalUsernameRateLimit keeps the shipped
// config.yaml sample honest: the new knob must be documented next to the
// existing per-username pair knob with its default value, so operators can
// discover it. (The doc-comment counterpart for the env var is
// TestLoadDocListsEveryEnvOverride.)
func TestConfigSampleDocumentsGlobalUsernameRateLimit(t *testing.T) {
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot locate config_test.go")
	}
	src, err := os.ReadFile(filepath.Join(filepath.Dir(thisFile), "..", "..", "config.yaml"))
	if err != nil {
		t.Fatalf("read repo config.yaml sample: %v", err)
	}
	if !strings.Contains(string(src), "username_global_rate_limit_per_minute: 60") {
		t.Error("config.yaml sample must document username_global_rate_limit_per_minute: 60 next to username_rate_limit_per_minute")
	}
}

func TestLoad_PasswordDefaults(t *testing.T) {
	cfg, err := Load("")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Password.MinLength != 8 {
		t.Errorf("default min_length = %d, want 8", cfg.Password.MinLength)
	}
	if !cfg.Password.RequireUppercase || !cfg.Password.RequireLowercase || !cfg.Password.RequireDigit || !cfg.Password.RequireSpecial {
		t.Errorf("default class requires should all be true, got %+v", cfg.Password)
	}
	if cfg.Password.HistorySize != 0 {
		t.Errorf("default history_size = %d, want 0 (disabled)", cfg.Password.HistorySize)
	}
}

func TestLoad_PasswordEnvOverrides(t *testing.T) {
	t.Setenv("GOZONE_PASSWORD_MIN_LENGTH", "12")
	t.Setenv("GOZONE_PASSWORD_HISTORY_SIZE", "5")
	t.Setenv("GOZONE_PASSWORD_REQUIRE_UPPERCASE", "false")
	t.Setenv("GOZONE_PASSWORD_REQUIRE_SPECIAL", "0")

	cfg, err := Load("")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Password.MinLength != 12 {
		t.Errorf("min_length = %d, want 12", cfg.Password.MinLength)
	}
	if cfg.Password.HistorySize != 5 {
		t.Errorf("history_size = %d, want 5", cfg.Password.HistorySize)
	}
	if cfg.Password.RequireUppercase {
		t.Errorf("require_uppercase should be false via env")
	}
	if cfg.Password.RequireSpecial {
		t.Errorf("require_special should be false via env")
	}
	// Unset envs keep their defaults.
	if !cfg.Password.RequireLowercase || !cfg.Password.RequireDigit {
		t.Errorf("unset class requires should keep default true, got %+v", cfg.Password)
	}
}

func TestLoad_RejectsBadPasswordBounds(t *testing.T) {
	t.Setenv("GOZONE_PASSWORD_MIN_LENGTH", "-1")
	if _, err := Load(""); err == nil {
		t.Fatal("expected error for negative password.min_length, got nil")
	}
	t.Setenv("GOZONE_PASSWORD_MIN_LENGTH", "1000")
	if _, err := Load(""); err == nil {
		t.Fatal("expected error for password.min_length > 256, got nil")
	}
	t.Setenv("GOZONE_PASSWORD_MIN_LENGTH", "") // clear
	// max_length bounds: negative or above bcrypt's 72-byte hard limit are
	// rejected at load time (bcrypt would fail the hash regardless).
	t.Setenv("GOZONE_PASSWORD_MAX_LENGTH", "-1")
	if _, err := Load(""); err == nil {
		t.Fatal("expected error for negative password.max_length, got nil")
	}
	t.Setenv("GOZONE_PASSWORD_MAX_LENGTH", "128")
	if _, err := Load(""); err == nil {
		t.Fatal("expected error for password.max_length above 72, got nil")
	}
	t.Setenv("GOZONE_PASSWORD_MAX_LENGTH", "0") // explicitly disabled: valid
	if _, err := Load(""); err != nil {
		t.Fatalf("password.max_length 0 (disabled) must be accepted, got %v", err)
	}
	t.Setenv("GOZONE_PASSWORD_MAX_LENGTH", "") // clear
	t.Setenv("GOZONE_PASSWORD_HISTORY_SIZE", "-3")
	if _, err := Load(""); err == nil {
		t.Fatal("expected error for negative password.history_size, got nil")
	}
}

func TestPasswordConfig_Policy(t *testing.T) {
	p := PasswordConfig{MinLength: 10, MaxLength: 64, RequireUppercase: true, RequireDigit: true}.Policy()
	if p.MinLength != 10 || !p.RequireUppercase || !p.RequireDigit {
		t.Errorf("Policy() did not mirror fields: %+v", p)
	}
	if p.MaxLength != 64 {
		t.Errorf("Policy() MaxLength = %d, want 64", p.MaxLength)
	}
	// HistorySize is intentionally not part of the validators policy.
}

func TestLoad_RejectsBadTrustedProxy(t *testing.T) {
	t.Setenv("GOZONE_TRUSTED_PROXIES", "not-an-ip")
	_, err := Load("")
	if err == nil {
		t.Fatal("expected error for malformed trusted_proxies entry, got nil")
	}
	if !strings.Contains(err.Error(), "trusted_proxies") {
		t.Errorf("expected trusted_proxies error, got %v", err)
	}
}

// TestLoad_RejectsPlainIPTrustedProxy is the regression test for the
// startup panic "netip.ParsePrefix(\"172.16.1.27\"): no '/'" that occurred
// when a plain IP (no CIDR prefix) was configured in trusted_proxies. The
// chi middleware calls netip.MustParsePrefix which panics on entries
// without a "/"; config validation now rejects plain IPs with a clear
// error before the middleware is constructed.
func TestLoad_RejectsPlainIPTrustedProxy(t *testing.T) {
	t.Setenv("GOZONE_TRUSTED_PROXIES", "172.16.1.27")
	_, err := Load("")
	if err == nil {
		t.Fatal("expected error for plain-IP trusted_proxies entry, got nil")
	}
	if !strings.Contains(err.Error(), "trusted_proxies") {
		t.Errorf("expected trusted_proxies error, got %v", err)
	}
	if !strings.Contains(err.Error(), "CIDR") {
		t.Errorf("expected error to mention CIDR notation, got %v", err)
	}
}

func TestLoad_RejectsNegativeLoginLockFields(t *testing.T) {
	t.Setenv("GOZONE_LOGIN_MAX_FAILED_ATTEMPTS", "-1")
	_, err := Load("")
	if err == nil {
		t.Fatal("expected error for negative max_failed_attempts, got nil")
	}
	if !strings.Contains(err.Error(), "max_failed_attempts") {
		t.Errorf("expected max_failed_attempts error, got %v", err)
	}
}

func TestLoad_LoginLockDisabledByZero(t *testing.T) {
	t.Setenv("GOZONE_LOGIN_MAX_FAILED_ATTEMPTS", "0")
	t.Setenv("GOZONE_LOGIN_USERNAME_RATE_PER_MINUTE", "0")
	t.Setenv("GOZONE_LOGIN_USERNAME_GLOBAL_RATE_PER_MINUTE", "0")

	cfg, err := Load("")
	if err != nil {
		t.Fatalf("expected valid config with zero-valued lockout settings, got error: %v", err)
	}
	if cfg.LoginLock.MaxFailedAttempts != 0 {
		t.Errorf("expected max_failed_attempts 0, got %d", cfg.LoginLock.MaxFailedAttempts)
	}
	if cfg.LoginLock.UsernameRateLimitPerMinute != 0 {
		t.Errorf("expected username_rate_limit_per_minute 0, got %d", cfg.LoginLock.UsernameRateLimitPerMinute)
	}
	if cfg.LoginLock.UsernameGlobalRateLimitPerMinute != 0 {
		t.Errorf("expected username_global_rate_limit_per_minute 0, got %d", cfg.LoginLock.UsernameGlobalRateLimitPerMinute)
	}
}

func TestSplitNonEmpty(t *testing.T) {
	tests := []struct {
		input string
		want  []string
	}{
		{"a,b,c", []string{"a", "b", "c"}},
		{"a, b ,c", []string{"a", "b", "c"}},
		{"a,,b", []string{"a", "b"}},
		{"", nil},
		{",", nil},
	}
	for _, tc := range tests {
		got := splitNonEmpty(tc.input, ",")
		if len(got) != len(tc.want) {
			t.Errorf("splitNonEmpty(%q) = %v, want %v", tc.input, got, tc.want)
			continue
		}
		for i := range got {
			if got[i] != tc.want[i] {
				t.Errorf("splitNonEmpty(%q)[%d] = %q, want %q", tc.input, i, got[i], tc.want[i])
			}
		}
	}
}

// TestLoad_LogLevelEnvOverride covers the logging.level environment override:
// GOZONE_LOG_LEVEL must set the level (the one setting that previously had no
// env var, forcing containerised deployments to mount a config file just to
// raise the level during an incident), and an invalid value must be rejected
// by the existing validation.
func TestLoad_LogLevelEnvOverride(t *testing.T) {
	t.Setenv("GOZONE_LOG_LEVEL", "debug")
	cfg, err := Load("")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Logging.Level != "debug" {
		t.Errorf("GOZONE_LOG_LEVEL=debug: level = %q", cfg.Logging.Level)
	}

	t.Setenv("GOZONE_LOG_LEVEL", "verbose")
	if _, err := Load(""); err == nil {
		t.Error("an invalid GOZONE_LOG_LEVEL must be rejected")
	}
}

// TestLoadDocListsEveryEnvOverride keeps Load's doc-comment inventory honest.
// The documentation had drifted by over a dozen variables (admin seed, login
// lockout, bcrypt cost, trusted proxies, ...) while the override tables kept
// growing; a hand-maintained list always re-drifts, so this test compares the
// two mechanically: every "GOZONE_..." string literal handled by the code
// must be named in the "Supported environment variables" paragraph, and the
// paragraph must not name anything the code no longer handles.
func TestLoadDocListsEveryEnvOverride(t *testing.T) {
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot locate config.go next to the test")
	}
	src, err := os.ReadFile(filepath.Join(filepath.Dir(thisFile), "config.go"))
	if err != nil {
		t.Fatalf("read config.go source: %v", err)
	}

	// Handled variables: the "GOZONE_..." string literals of the override
	// tables and the single-provider block (quoted form only exists in code —
	// the doc comment names variables without quotes).
	handled := map[string]bool{}
	for _, m := range regexp.MustCompile(`"(GOZONE_[A-Z_0-9]+)"`).FindAllStringSubmatch(string(src), -1) {
		handled[m[1]] = true
	}

	// Documented variables: everything named in the paragraph between the
	// "Supported environment variables" marker and the "Parameters:" marker.
	docRe := regexp.MustCompile(`(?s)Supported environment variables.*?//\s*Parameters:`)
	block := docRe.FindString(string(src))
	if block == "" {
		t.Fatal("could not locate the 'Supported environment variables' paragraph in Load's doc comment")
	}
	documented := map[string]bool{}
	for _, m := range regexp.MustCompile(`GOZONE_[A-Z_0-9]+`).FindAllStringSubmatch(block, -1) {
		documented[m[0]] = true
	}

	for v := range handled {
		if !documented[v] {
			t.Errorf("%s is handled by the override tables but missing from Load's doc comment — add it to the list (and its group)", v)
		}
	}
	for v := range documented {
		if !handled[v] {
			t.Errorf("%s is documented in Load's comment but no code handles it — remove it from the list", v)
		}
	}

	// The rate_limits group is pinned variable-by-variable on top of the
	// mechanical check: those loops only catch drift once an override exists
	// in the table, so the seven GOZONE_RATE_LIMITS_* names are required up
	// front — this block fails until the overrides AND their doc entries land.
	rateLimitsVars := []string{
		"GOZONE_RATE_LIMITS_API_PER_KEY_PER_MINUTE",
		"GOZONE_RATE_LIMITS_API_PER_IP_PER_MINUTE",
		"GOZONE_RATE_LIMITS_LOGIN_PER_IP_PER_MINUTE",
		"GOZONE_RATE_LIMITS_CHANGE_PASSWORD_PAIR_PER_MINUTE",
		"GOZONE_RATE_LIMITS_CHANGE_PASSWORD_USER_PER_MINUTE",
		"GOZONE_RATE_LIMITS_SSO_PER_IP_PER_MINUTE",
		"GOZONE_RATE_LIMITS_HEALTH_READY_PER_MINUTE",
	}
	for _, v := range rateLimitsVars {
		if !handled[v] {
			t.Errorf("%s is not handled by the override tables — the rate_limits section must wire it", v)
		}
		if !documented[v] {
			t.Errorf("%s is missing from Load's doc comment — document it in the rate_limits group", v)
		}
	}
}

// TestRateLimitsDefaults pins the out-of-the-box rate_limits ceilings to the
// exact literals the router hardcoded before the section existed (100
// per-key API, 300 per-IP API, 5 login per-IP, 5 change-password pair, 30
// change-password user, 30 SSO per-IP, 120 health/ready). A drift in any
// default silently re-tunes every deployment that never set the section.
func TestRateLimitsDefaults(t *testing.T) {
	want := RateLimitsConfig{
		APIPerKeyPerMinute:          100,
		APIPerIPPerMinute:           300,
		LoginPerIPPerMinute:         5,
		ChangePasswordPairPerMinute: 5,
		ChangePasswordUserPerMinute: 30,
		SSOPerIPPerMinute:           30,
		HealthReadyPerMinute:        120,
	}
	if got := DefaultConfig().RateLimits; got != want {
		t.Errorf("DefaultConfig().RateLimits = %+v, want %+v", got, want)
	}
	// Load("") starts from DefaultConfig, so the merged result must carry the
	// same ceilings when neither YAML nor env overrides anything.
	cfg, err := Load("")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.RateLimits != want {
		t.Errorf("Load RateLimits = %+v, want %+v", cfg.RateLimits, want)
	}
}

// TestRateLimitsYAMLOverride covers the rate_limits YAML section: all seven
// keys must map onto their RateLimitsConfig fields, and unrelated sections
// must keep their defaults.
func TestRateLimitsYAMLOverride(t *testing.T) {
	content := `
rate_limits:
  api_per_key_per_minute: 11
  api_per_ip_per_minute: 22
  login_per_ip_per_minute: 3
  change_password_pair_per_minute: 4
  change_password_user_per_minute: 6
  sso_per_ip_per_minute: 7
  health_ready_per_minute: 8
`
	cfg, err := Load(writeTempConfig(t, content))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	want := RateLimitsConfig{
		APIPerKeyPerMinute:          11,
		APIPerIPPerMinute:           22,
		LoginPerIPPerMinute:         3,
		ChangePasswordPairPerMinute: 4,
		ChangePasswordUserPerMinute: 6,
		SSOPerIPPerMinute:           7,
		HealthReadyPerMinute:        8,
	}
	if cfg.RateLimits != want {
		t.Errorf("RateLimits = %+v, want %+v", cfg.RateLimits, want)
	}
	// A section the file does not mention is untouched by the new one.
	if cfg.Server.Port != 8080 {
		t.Errorf("server.port must keep its default 8080, got %d", cfg.Server.Port)
	}
}

// TestRateLimitsEnvOverride pins the GOZONE_RATE_LIMITS_* mapping: every one
// of the seven ceilings has an env override, and env beats the YAML value.
func TestRateLimitsEnvOverride(t *testing.T) {
	// The file carries different values so the test proves precedence (env
	// wins over YAML), not just application.
	content := `
rate_limits:
  api_per_key_per_minute: 11
  api_per_ip_per_minute: 22
  login_per_ip_per_minute: 3
  change_password_pair_per_minute: 4
  change_password_user_per_minute: 6
  sso_per_ip_per_minute: 7
  health_ready_per_minute: 8
`
	t.Setenv("GOZONE_RATE_LIMITS_API_PER_KEY_PER_MINUTE", "111")
	t.Setenv("GOZONE_RATE_LIMITS_API_PER_IP_PER_MINUTE", "222")
	t.Setenv("GOZONE_RATE_LIMITS_LOGIN_PER_IP_PER_MINUTE", "13")
	t.Setenv("GOZONE_RATE_LIMITS_CHANGE_PASSWORD_PAIR_PER_MINUTE", "14")
	t.Setenv("GOZONE_RATE_LIMITS_CHANGE_PASSWORD_USER_PER_MINUTE", "16")
	t.Setenv("GOZONE_RATE_LIMITS_SSO_PER_IP_PER_MINUTE", "17")
	t.Setenv("GOZONE_RATE_LIMITS_HEALTH_READY_PER_MINUTE", "18")

	cfg, err := Load(writeTempConfig(t, content))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	want := RateLimitsConfig{
		APIPerKeyPerMinute:          111,
		APIPerIPPerMinute:           222,
		LoginPerIPPerMinute:         13,
		ChangePasswordPairPerMinute: 14,
		ChangePasswordUserPerMinute: 16,
		SSOPerIPPerMinute:           17,
		HealthReadyPerMinute:        18,
	}
	if cfg.RateLimits != want {
		t.Errorf("RateLimits = %+v, want %+v (env must override the YAML values)", cfg.RateLimits, want)
	}
}

// TestRateLimitsValidation pins the floor: every rate_limits field must be
// >= 1. A zero or negative ceiling would silently disable (or invert) the
// limiter it feeds, so a typo must fail startup with an error naming the
// dotted key, exactly like every other validated section.
func TestRateLimitsValidation(t *testing.T) {
	fields := []struct {
		yamlKey string
		set     func(cfg *Config, n int)
	}{
		{"api_per_key_per_minute", func(cfg *Config, n int) { cfg.RateLimits.APIPerKeyPerMinute = n }},
		{"api_per_ip_per_minute", func(cfg *Config, n int) { cfg.RateLimits.APIPerIPPerMinute = n }},
		{"login_per_ip_per_minute", func(cfg *Config, n int) { cfg.RateLimits.LoginPerIPPerMinute = n }},
		{"change_password_pair_per_minute", func(cfg *Config, n int) { cfg.RateLimits.ChangePasswordPairPerMinute = n }},
		{"change_password_user_per_minute", func(cfg *Config, n int) { cfg.RateLimits.ChangePasswordUserPerMinute = n }},
		{"sso_per_ip_per_minute", func(cfg *Config, n int) { cfg.RateLimits.SSOPerIPPerMinute = n }},
		{"health_ready_per_minute", func(cfg *Config, n int) { cfg.RateLimits.HealthReadyPerMinute = n }},
	}
	for _, f := range fields {
		for _, bad := range []int{0, -1} {
			t.Run(fmt.Sprintf("%s=%d", f.yamlKey, bad), func(t *testing.T) {
				cfg := DefaultConfig()
				cfg.Server.SecretKey = strings.Repeat("k", 64)
				f.set(cfg, bad)
				err := cfg.validate()
				if err == nil {
					t.Fatalf("expected error for rate_limits.%s = %d, got nil", f.yamlKey, bad)
				}
				if !strings.Contains(err.Error(), "rate_limits."+f.yamlKey) {
					t.Errorf("error must name rate_limits.%s, got %v", f.yamlKey, err)
				}
				if !strings.Contains(err.Error(), "must be at least 1") {
					t.Errorf("error must contain %q, got %v", "must be at least 1", err)
				}
			})
		}
	}

	t.Run("all fields at 1 validate", func(t *testing.T) {
		cfg := DefaultConfig()
		cfg.Server.SecretKey = strings.Repeat("k", 64)
		cfg.RateLimits = RateLimitsConfig{
			APIPerKeyPerMinute:          1,
			APIPerIPPerMinute:           1,
			LoginPerIPPerMinute:         1,
			ChangePasswordPairPerMinute: 1,
			ChangePasswordUserPerMinute: 1,
			SSOPerIPPerMinute:           1,
			HealthReadyPerMinute:        1,
		}
		if err := cfg.validate(); err != nil {
			t.Errorf("all-1 rate_limits must be accepted, got %v", err)
		}
	})

	// The same floor must hold when the value arrives through a YAML file
	// (the operator path), not only through direct struct mutation.
	t.Run("yaml zero fails Load", func(t *testing.T) {
		_, err := Load(writeTempConfig(t, "rate_limits:\n  health_ready_per_minute: 0\n"))
		if err == nil {
			t.Fatal("expected Load to reject rate_limits.health_ready_per_minute: 0, got nil")
		}
		if !strings.Contains(err.Error(), "rate_limits.health_ready_per_minute") {
			t.Errorf("Load error must name rate_limits.health_ready_per_minute, got %v", err)
		}
	})
}

// TestMCPDefaults pins the out-of-the-box MCP posture: disabled, read-only
// when enabled later, no origins allowed.
func TestMCPDefaults(t *testing.T) {
	cfg := DefaultConfig()
	if cfg.MCP.Enabled {
		t.Error("mcp.enabled must default to false")
	}
	if cfg.MCP.Path != "/mcp" {
		t.Errorf("mcp.path default = %q, want /mcp", cfg.MCP.Path)
	}
	if !cfg.MCP.ReadOnly {
		t.Error("mcp.read_only must default to true")
	}
	if len(cfg.MCP.AllowedOrigins) != 0 {
		t.Errorf("mcp.allowed_origins must default to empty, got %v", cfg.MCP.AllowedOrigins)
	}
}

// TestMCPEnvOverrides pins the GOZONE_MCP_* mapping.
func TestMCPEnvOverrides(t *testing.T) {
	t.Setenv("GOZONE_SECRET_KEY", strings.Repeat("k", 64))
	t.Setenv("GOZONE_MCP_ENABLED", "true")
	t.Setenv("GOZONE_MCP_PATH", "/agent")
	t.Setenv("GOZONE_MCP_READ_ONLY", "false")
	t.Setenv("GOZONE_MCP_ALLOWED_ORIGINS", "https://claude.ai,https://desktop.claude.ai")
	cfg, err := Load("")
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.MCP.Enabled || cfg.MCP.Path != "/agent" || cfg.MCP.ReadOnly {
		t.Fatalf("env overrides not applied: %+v", cfg.MCP)
	}
	if len(cfg.MCP.AllowedOrigins) != 2 || cfg.MCP.AllowedOrigins[0] != "https://claude.ai" {
		t.Fatalf("allowed_origins override not applied: %v", cfg.MCP.AllowedOrigins)
	}
}

// TestValidate_MCPPath pins the reserved-route overlap rules: the endpoint
// must not shadow the existing route trees.
func TestValidate_MCPPath(t *testing.T) {
	valid := []string{"/mcp", "/agent-api", "/tools/mcp"}
	invalid := map[string]string{
		"mcp":              "must start with '/'",
		"/":                "root belongs to the web UI",
		"/api":             "overlaps /api",
		"/api/mcp":         "overlaps /api",
		"/static/x":        "overlaps /static",
		"/health":          "overlaps /health",
		"/zones":           "overlaps /zones",
		"/auth":            "overlaps /auth (OIDC)",
		"/auth/mcp":        "overlaps /auth (OIDC)",
		"/change-password": "overlaps /change-password",
		"/stats":           "overlaps /stats",
		"/mcp/":            "trailing slash",
	}
	for _, p := range valid {
		cfg := DefaultConfig()
		cfg.Server.SecretKey = strings.Repeat("k", 64)
		cfg.MCP.Path = p
		if err := cfg.validate(); err != nil {
			t.Errorf("path %q must validate, got %v", p, err)
		}
	}
	for p, why := range invalid {
		cfg := DefaultConfig()
		cfg.Server.SecretKey = strings.Repeat("k", 64)
		cfg.MCP.Path = p
		if err := cfg.validate(); err == nil {
			t.Errorf("path %q must be rejected (%s)", p, why)
		}
	}
}

// TestValidate_MCPOrigins pins the origin syntax check: scheme://host[:port]
// with no path component.
func TestValidate_MCPOrigins(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Server.SecretKey = strings.Repeat("k", 64)
	cfg.MCP.AllowedOrigins = []string{"https://claude.ai", "http://localhost:8080"}
	if err := cfg.validate(); err != nil {
		t.Fatalf("valid origins rejected: %v", err)
	}
	for _, bad := range []string{"claude.ai", "https://claude.ai/path", "://host", "https://"} {
		cfg := DefaultConfig()
		cfg.Server.SecretKey = strings.Repeat("k", 64)
		cfg.MCP.AllowedOrigins = []string{bad}
		if err := cfg.validate(); err == nil {
			t.Errorf("origin %q must be rejected", bad)
		}
	}
}

// TestLoad_OIDCRequiresExternalURL pins the contract between oidc.enabled and
// server.external_url: the OIDC redirect URI is always
// https://<host>/auth/oidc/<name>/callback, so a server that enables SSO
// without declaring its canonical external URL would hand the IdP an
// unreachable redirect target. The check must be gated explicitly on
// cfg.OIDC.Enabled — a disabled config that merely declares providers (or
// nothing at all) with an empty external_url stays valid.
func TestLoad_OIDCRequiresExternalURL(t *testing.T) {
	oidcOn := `
server:
  secret_key: ` + testSecret + `
  external_url: "%s"
oidc:
  enabled: true
  providers:
    - name: gitea
      issuer_url: "https://gitea.example.com"
      client_id: cid
      client_secret: sec
`
	oidcOffWithProvider := `
server:
  secret_key: ` + testSecret + `
oidc:
  enabled: false
  providers:
    - name: gitea
      issuer_url: "https://gitea.example.com"
      client_id: cid
      client_secret: sec
`

	t.Run("enabled with empty external_url is rejected", func(t *testing.T) {
		_, err := Load(writeTempConfig(t, fmt.Sprintf(oidcOn, "")))
		if err == nil {
			t.Fatal("expected an error when oidc.enabled is true and server.external_url is empty")
		}
		for _, want := range []string{"oidc.enabled", "server.external_url", "GOZONE_EXTERNAL_URL"} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("error must mention %q, got: %v", want, err)
			}
		}
	})

	t.Run("enabled with whitespace-only external_url is rejected", func(t *testing.T) {
		_, err := Load(writeTempConfig(t, fmt.Sprintf(oidcOn, "   ")))
		if err == nil {
			t.Fatal("expected an error when oidc.enabled is true and server.external_url is whitespace-only")
		}
		if !strings.Contains(err.Error(), "server.external_url") {
			t.Errorf("error must mention server.external_url, got: %v", err)
		}
	})

	t.Run("enabled with external_url set is valid", func(t *testing.T) {
		cfg, err := Load(writeTempConfig(t, fmt.Sprintf(oidcOn, "https://dns.example.com")))
		if err != nil {
			t.Fatalf("expected valid config, got error: %v", err)
		}
		if cfg.Server.ExternalURL != "https://dns.example.com" {
			t.Errorf("external_url = %q, want https://dns.example.com", cfg.Server.ExternalURL)
		}
	})

	t.Run("disabled with declared provider and empty external_url stays valid", func(t *testing.T) {
		cfg, err := Load(writeTempConfig(t, oidcOffWithProvider))
		if err != nil {
			t.Fatalf("expected valid config, got error: %v", err)
		}
		if cfg.Server.ExternalURL != "" {
			t.Errorf("external_url must stay empty, got %q", cfg.Server.ExternalURL)
		}
	})

	t.Run("disabled without providers and empty external_url stays valid", func(t *testing.T) {
		if _, err := Load(writeTempConfig(t, "server:\n  secret_key: "+testSecret+"\n")); err != nil {
			t.Fatalf("expected valid config, got error: %v", err)
		}
	})

	t.Run("env override satisfies the requirement", func(t *testing.T) {
		t.Setenv("GOZONE_EXTERNAL_URL", "https://dns.example.com")
		cfg, err := Load(writeTempConfig(t, fmt.Sprintf(oidcOn, "")))
		if err != nil {
			t.Fatalf("GOZONE_EXTERNAL_URL must satisfy the requirement, got error: %v", err)
		}
		if cfg.Server.ExternalURL != "https://dns.example.com" {
			t.Errorf("external_url = %q, want https://dns.example.com", cfg.Server.ExternalURL)
		}
	})
}

// TestValidate_MaxOpenConnsSingleConnectionNetworkDriver pins the startup-
// deadlock guard for network databases: database.max_open_conns=1 leaves only
// one pool connection, which (*DB).migrate() pins for the migration lock while
// its next query waits forever on the same pool. Validation must reject 1 for
// mysql/mariadb/postgres/postgresql with an actionable remedy, while keeping 0
// (dialect default, 25) and >=2 valid.
func TestValidate_MaxOpenConnsSingleConnectionNetworkDriver(t *testing.T) {
	base := func() *Config {
		cfg := DefaultConfig()
		cfg.Server.SecretKey = strings.Repeat("k", 64)
		return cfg
	}

	tests := []struct {
		name         string
		driver       string
		maxOpenConns int
		wantErr      bool
	}{
		{"mysql single connection rejected", "mysql", 1, true},
		{"mariadb single connection rejected", "mariadb", 1, true},
		{"postgres single connection rejected", "postgres", 1, true},
		{"postgresql single connection rejected", "postgresql", 1, true},
		{"sqlite3 single connection accepted", "sqlite3", 1, false},
		{"mysql zero uses dialect default", "mysql", 0, false},
		{"mysql two connections accepted", "mysql", 2, false},
		{"postgres dialect default accepted", "postgres", 25, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := base()
			cfg.Database.Driver = tt.driver
			cfg.Database.MaxOpenConns = tt.maxOpenConns

			err := cfg.validate()
			if !tt.wantErr {
				if err != nil {
					t.Fatalf("validate() must accept driver %q with max_open_conns=%d: %v", tt.driver, tt.maxOpenConns, err)
				}
				return
			}
			if err == nil {
				t.Fatalf("validate() must reject driver %q with max_open_conns=%d: the migration lock pins one pool connection, so the next startup query blocks forever (got nil)", tt.driver, tt.maxOpenConns)
			}
			msg := err.Error()
			if !strings.Contains(msg, "max_open_conns") {
				t.Errorf("error must name max_open_conns, got: %v", err)
			}
			if !strings.Contains(msg, tt.driver) {
				t.Errorf("error must name driver %q, got: %v", tt.driver, err)
			}
			if !strings.Contains(msg, "at least 2") {
				t.Errorf("error must state the remedy (use 0 for the dialect default or at least 2), got: %v", err)
			}
		})
	}
}

// TestLoad_EnvMaxOpenConnsOneRejectedForNetworkDriver drives the same guard
// through the operator-facing environment path: a config file selects mysql
// without a max_open_conns key, and GOZONE_DB_MAX_OPEN_CONNS=1 must fail Load
// instead of booting into the single-connection migration deadlock.
func TestLoad_EnvMaxOpenConnsOneRejectedForNetworkDriver(t *testing.T) {
	content := fmt.Sprintf(`
server:
  secret_key: %q
database:
  driver: mysql
  dsn: "user:pass@tcp(127.0.0.1:3306)/gozone"
`, strings.Repeat("k", 64))
	path := writeTempConfig(t, content)

	t.Setenv("GOZONE_DB_MAX_OPEN_CONNS", "1")
	_, err := Load(path)
	if err == nil {
		t.Fatal("Load must reject GOZONE_DB_MAX_OPEN_CONNS=1 for driver \"mysql\": the migration lock pins one pool connection, so startup would block forever (got nil error)")
	}
	if !strings.Contains(err.Error(), "max_open_conns") {
		t.Errorf("error must name max_open_conns, got: %v", err)
	}
}
