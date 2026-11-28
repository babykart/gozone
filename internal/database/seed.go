package database

import (
	"context"
	"fmt"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/babykart/gozone/internal/config"
	"github.com/babykart/gozone/internal/logger"
)

// SeedAdminUser creates an admin user if no users exist in the database.
//
// The admin credentials are taken from cfg.Admin (username, password, email,
// first_name, last_name). These can be configured via config.yaml or the
// GOZONE_ADMIN_* environment variables.
//
// The bcrypt cost is taken from cfg.Auth.BcryptCost.
//
// The insert is idempotent and race-safe: a COUNT(*) fast-path skips the
// expensive bcrypt hash on an already-populated database, and the actual
// insert uses InsertSkipDuplicate so two instances starting concurrently on
// a fresh database no longer race — the loser's insert becomes a silent
// no-op instead of aborting startup with ErrUniqueViolation.
//
// The seed password hash is recorded in password_history unconditionally
// (not gated on password.history_size): history may be disabled at bootstrap
// and enabled later, and the seed password must be present so reverting to it
// is caught as a reuse at that point. This is the only password-set site that
// records without the HistorySize > 0 gate, justified by the one-time
// bootstrap nature; the row is harmless while history is disabled and is
// pruned to history_size on the next password change once enabled
// separately justified: see the password-history note below).
//
// password_changed_at is set explicitly to the seed time (UTC, per the
// project-wide DB timestamp convention) so the bootstrap password has an age
// anchor and password expiry (password.max_age_days) applies to it from the
// first login — the account most likely to still carry the default password
// must not be the one exempt from ageing. The explicit column also makes the
// guarantee independent of the schema-level DEFAULT that backfills the
// column; must_change_password stays 0: forcing a change on first login is a
// separate, deliberate bootstrap exemption.
//
// Returns an error if the database query or user insertion fails.
func SeedAdminUser(ctx context.Context, db *DB, cfg *config.Config) error {
	// A deployment that declares itself production-grade (require_secret_key)
	// must not bootstrap with the publicly known default password: a typo'd
	// --config or a skipped env var would otherwise expose a 0.0.0.0
	// listener with admin/admin. The development default (flag default,
	// no config file) keeps the documented quickstart behaviour and only
	// gets the loud CHANGE-password warning below.
	if cfg.Server.RequireSecretKey && cfg.Admin.Password == config.DefaultAdminPassword {
		return fmt.Errorf("seed admin: refusing the built-in default admin password while server.require_secret_key is set: choose a unique initial password (admin.password in config.yaml or GOZONE_ADMIN_PASSWORD)")
	}
	// An empty password would hash and compare successfully at login, silently
	// bootstrapping a passwordless admin. config.Load already rejects it; this
	// guard covers the exported API for direct callers that skip validation.
	if cfg.Admin.Password == "" {
		return fmt.Errorf("seed admin: refusing an empty admin password: set admin.password in config.yaml or GOZONE_ADMIN_PASSWORD")
	}
	// Usernames and emails are stored lowercase (the schema's lowercased
	// generated columns carry UNIQUE indexes). Fold the configured bootstrap
	// values the same way so the seed insert and the username lookups below
	// agree regardless of the config's casing.
	adminUsername := strings.ToLower(strings.TrimSpace(cfg.Admin.Username))
	adminEmail := strings.ToLower(strings.TrimSpace(cfg.Admin.Email))

	var count int
	if err := db.QueryRowContext(ctx, "SELECT COUNT(*) FROM users").Scan(&count); err != nil {
		return fmt.Errorf("seed admin: count users: %w", err)
	}
	if count > 0 {
		return nil
	}

	hash, err := bcrypt.GenerateFromPassword([]byte(cfg.Admin.Password), cfg.Auth.BcryptCost)
	if err != nil {
		return fmt.Errorf("seed admin: hash password: %w", err)
	}

	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("seed admin: begin tx: %w", err)
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback()
		}
	}()

	// InsertSkipDuplicate makes the bootstrap idempotent across instances: the
	// advisory migration lock is no longer held here, so two instances could
	// both pass the COUNT==0 fast-path above. A plain INSERT would abort the
	// loser with ErrUniqueViolation; InsertSkipDuplicate turns that into a
	// silent no-op (RowsAffected == 0). The conflict target is the
	// UNIQUE(username) constraint — the race always seeds the same admin.
	// Unlike INSERT IGNORE it keeps foreign-key and truncation errors fatal,
	// so a genuine bootstrap failure is not downgraded to a warning on MySQL.
	res, err := tx.InsertSkipDuplicate(ctx, "users",
		[]string{"username", "email", "password_hash", "first_name", "last_name", "role", "password_changed_at"},
		[]string{"username"},
		adminUsername, adminEmail, string(hash),
		cfg.Admin.FirstName, cfg.Admin.LastName, "admin", time.Now().UTC(),
	)
	if err != nil {
		return fmt.Errorf("seed admin: insert user: %w", err)
	}

	inserted, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("seed admin: rows affected: %w", err)
	}
	if inserted == 0 {
		// Another instance won the bootstrap race; nothing to record.
		if err := tx.Commit(); err != nil {
			return fmt.Errorf("seed admin: commit (no-op): %w", err)
		}
		committed = true
		return nil
	}

	// Look up the new admin id portably: InsertSkipDuplicate cannot return
	// the id on the skip path (and LastInsertId is unsupported by the pgx
	// stdlib driver), so a targeted SELECT by the UNIQUE username is the
	// portable choice on the insert path.
	var adminID int64
	if err := tx.QueryRowContext(ctx,
		"SELECT id FROM users WHERE username = ?", adminUsername,
	).Scan(&adminID); err != nil {
		return fmt.Errorf("seed admin: read new admin id: %w", err)
	}
	if err := tx.RecordPassword(ctx, adminID, string(hash)); err != nil {
		return fmt.Errorf("seed admin: record password history: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("seed admin: commit: %w", err)
	}
	committed = true

	logger.Info("seeded admin user", "username", adminUsername)
	// Only warn when the admin was seeded with the built-in default password;
	// a custom password set via config.yaml or GOZONE_ADMIN_PASSWORD is fine.
	if cfg.Admin.Password == config.DefaultAdminPassword {
		logger.Warn("CHANGE THE DEFAULT ADMIN PASSWORD IMMEDIATELY")
	}
	return nil
}
