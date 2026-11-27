package cmd

import (
	"bufio"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"os"
	"os/user"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"golang.org/x/crypto/bcrypt"
	"golang.org/x/term"

	"github.com/babykart/gozone/internal/config"
	"github.com/babykart/gozone/internal/database"
	"github.com/babykart/gozone/internal/logger"
	"github.com/babykart/gozone/internal/validators"
)

// rowQuerier is the subset of *database.DB / *database.Tx that resolveUser
// needs. Accepting either lets callers resolve a user on a bare DB handle or
// inside a transaction.
type rowQuerier interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// newUserCmd builds the `gozone user` parent command. It is a namespace for
// emergency user-account operations that bypass the HTTP flow and talk
// directly to the configured database (used when the Web UI is unreachable:
// all admins locked, admin password lost, etc.).
func newUserCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:           "user",
		Short:         "User account operations (direct DB access, emergency recovery)",
		Long:          "Emergency user-account operations that bypass the HTTP flow and talk directly to the configured database. Used when the Web UI is unreachable: `gozone user unlock` clears a lockout, `gozone user reset-password` sets a new password.",
		SilenceErrors: true,
		SilenceUsage:  true,
	}
	cmd.AddCommand(newUnlockCmd())
	cmd.AddCommand(newResetPasswordCmd())
	cmd.PersistentFlags().Bool("migrate", false, "run pending schema migrations before the operation (skipped by default: an emergency binary must not silently migrate a database from another version)")
	return cmd
}

// newUnlockCmd builds `gozone user unlock <id|username>`. It resolves the
// target user, clears their lockout and failed-login counter, then exits.
func newUnlockCmd() *cobra.Command {
	return &cobra.Command{
		Use:           "unlock <id|username>",
		Short:         "Clear a user's account lockout (emergency recovery)",
		Long:          "Clears the lockout and failed-login counter of a GoZone user directly in the database, bypassing the HTTP flow. Used when all admin accounts are locked and the Web UI is unreachable.",
		SilenceErrors: true,
		SilenceUsage:  true,
		Args:          cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := loadConfig(cmd)
			if err != nil {
				return err
			}
			migrate, err := cmd.Flags().GetBool("migrate")
			if err != nil {
				return fmt.Errorf("read --migrate flag: %w", err)
			}
			return unlockUser(cfg, args[0], migrate)
		},
	}
}

// newResetPasswordCmd builds `gozone user reset-password <id|username>`. It
// sets a new bcrypt password hash for the target user directly in the
// database. By default the password is read from a no-echo prompt; --password
// or piped stdin cover non-interactive use.
func newResetPasswordCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:           "reset-password <id|username>",
		Short:         "Reset a user's password (emergency recovery)",
		Long:          "Sets a new bcrypt password hash for a GoZone user directly in the database, bypassing the HTTP flow. The password is read from a no-echo prompt by default, or from --password / stdin for non-interactive use. Replaces the hand-rolled `UPDATE users SET password_hash = ...` recovery path documented in the README.",
		SilenceErrors: true,
		SilenceUsage:  true,
		Args:          cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			pwFlag, err := cmd.Flags().GetString("password")
			if err != nil {
				return fmt.Errorf("read --password flag: %w", err)
			}
			cfg, err := loadConfig(cmd)
			if err != nil {
				return err
			}
			password, err := readPassword(pwFlag)
			if err != nil {
				return err
			}
			if password == "" {
				return fmt.Errorf("password must not be empty")
			}
			if err := validators.ValidatePassword(password, cfg.Password.Policy()); err != nil {
				return err
			}
			migrate, err := cmd.Flags().GetBool("migrate")
			if err != nil {
				return fmt.Errorf("read --migrate flag: %w", err)
			}
			return resetUserPassword(cfg, args[0], password, migrate)
		},
	}
	cmd.Flags().String("password", "", "new password (less secure: visible in the process list and shell history; prefer the prompt or stdin)")
	return cmd
}

// resolveUser resolves a user by numeric ID or (case-insensitive) username,
// returning the numeric ID and the canonical username. It is shared by the
// unlock and reset-password subcommands and accepts either a *database.DB or
// a *database.Tx.
func resolveUser(ctx context.Context, q rowQuerier, ident string) (int64, string, error) {
	if id, perr := strconv.ParseInt(ident, 10, 64); perr == nil && id > 0 {
		var username string
		err := q.QueryRowContext(ctx, `SELECT username FROM users WHERE id = ?`, id).Scan(&username)
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return 0, "", fmt.Errorf("user id=%d not found", id)
			}
			return 0, "", fmt.Errorf("lookup user id=%d: %w", id, err)
		}
		return id, username, nil
	}
	// Username lookup — case-insensitive; the Login handler does the same.
	// Seeks the lowercased generated column (UNIQUE-indexed) rather than
	// wrapping the indexed column in LOWER(), which would force a full scan.
	var (
		userID   int64
		username string
	)
	err := q.QueryRowContext(ctx,
		`SELECT id, username FROM users WHERE username_lc = ?`,
		strings.ToLower(strings.TrimSpace(ident)),
	).Scan(&userID, &username)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return 0, "", fmt.Errorf("user %q not found", ident)
		}
		return 0, "", fmt.Errorf("lookup user %q: %w", ident, err)
	}
	return userID, username, nil
}

// unlockUser resolves the target user, clears their lockout, and records an
// audit entry attributing the action to the shell operator (not a GoZone user).
func unlockUser(cfg *config.Config, ident string, migrate bool) error {
	logger.Init(cfg.Logging.Level)

	db, err := openDatabaseFor(&cfg.Database, migrate)
	if err != nil {
		return fmt.Errorf("open database: %w", err)
	}
	defer db.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	userID, username, err := resolveUser(ctx, db, ident)
	if err != nil {
		return err
	}

	logger.Info("unlocking user via CLI", "user_id", userID, "username", username)

	if err := db.AdminUnlockUser(ctx, userID); err != nil {
		return fmt.Errorf("unlock user %d: %w", userID, err)
	}

	// Log with user_id=NULL: the actor is the shell operator, not a GoZone
	// user. Capture the OS identity (username@hostname) for audit (m4).
	if _, err := db.ExecContext(ctx,
		"INSERT INTO activity_logs (user_id, action, details) VALUES (NULL, 'unlock_user_cli', ?)",
		fmt.Sprintf("Unlocked user id=%d username=%q by CLI operator %s", userID, username, operatorIdentity()),
	); err != nil {
		// Best-effort: the unlock itself succeeded, so we don't fail the CLI.
		logger.Warn("failed to log CLI unlock activity", "user_id", userID, "error", err)
	}

	logger.Info("user unlocked", "user_id", userID, "username", username)
	return nil
}

// openDB opens the configured database WITHOUT running the schema
// migrations — the default for the emergency `gozone user` commands: a
// binary built from a newer version must not silently apply its migrations
// to a database deployed from another version. It is a package-level
// variable so tests can route the connection through an instrumented
// driver; production always uses database.NewWithoutMigrations.
var openDB = database.NewWithoutMigrations

// openDBMigrate opens the configured database and runs any pending schema
// migrations; it backs the explicit --migrate flag. Package-level for the
// same test seam as openDB; production always uses database.New.
var openDBMigrate = database.New

// openDatabaseFor selects the opener for a `gozone user` operation:
// openDBMigrate when the operator passed --migrate, openDB (no migrations)
// otherwise.
func openDatabaseFor(cfg *config.DatabaseConfig, migrate bool) (*database.DB, error) {
	if migrate {
		return openDBMigrate(cfg)
	}
	return openDB(cfg)
}

// resetUserPassword resolves the target user, hashes the new password with the
// configured bcrypt cost, writes it (rejecting recent reuse when history is
// enabled), and records an audit entry attributing the action to the shell
// operator. The flow runs in two phases so the expensive bcrypt work never
// holds a transaction (on SQLite's single-connection pool an open transaction
// serializes every other database client behind it): phase one, on the plain
// DB handle, resolves the user, runs the reuse check and hashes the new
// password; phase two is a short transaction holding only a guarded UPDATE
// (compare-and-swap on the hash verified in phase one) and the history
// record. The audit entry is written after the commit, best-effort (see
// below).
func resetUserPassword(cfg *config.Config, ident, password string, migrate bool) error {
	logger.Init(cfg.Logging.Level)

	db, err := openDatabaseFor(&cfg.Database, migrate)
	if err != nil {
		return fmt.Errorf("open database: %w", err)
	}
	defer db.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	userID, username, err := resolveUser(ctx, db, ident)
	if err != nil {
		return err
	}

	// Read the hash the phase-two compare-and-swap keys on, on the plain DB
	// handle: the reuse check compares against it and the guarded UPDATE
	// refuses to overwrite a password that changed since this read.
	var currentHash string
	if err := db.QueryRowContext(ctx,
		`SELECT password_hash FROM users WHERE id = ?`, userID,
	).Scan(&currentHash); err != nil {
		return fmt.Errorf("load current password hash: %w", err)
	}

	// Reject reuse of a recent password (the current one counts as used via
	// the explicit currentHash comparison inside PasswordMatchesAny). Runs
	// before the transaction opens: bcrypt comparisons must not hold the
	// connection.
	if cfg.Password.HistorySize > 0 {
		historyHashes, err := db.PasswordHistoryHashes(ctx, userID, cfg.Password.HistorySize)
		if err != nil {
			return fmt.Errorf("check password history: %w", err)
		}
		if database.PasswordMatchesAny(password, currentHash, historyHashes) {
			return fmt.Errorf("password was used recently; choose a different one")
		}
	}

	hash, err := bcrypt.GenerateFromPassword([]byte(password), cfg.Auth.BcryptCost)
	if err != nil {
		// A dedicated message for over-72-byte passphrases: the policy
		// normally rejects them first (max_length defaults to bcrypt's
		// limit), but a relaxed policy must not turn a predictable input
		// condition into an opaque hashing failure.
		if errors.Is(err, bcrypt.ErrPasswordTooLong) {
			return fmt.Errorf("password is too long: bcrypt accepts at most 72 bytes")
		}
		return fmt.Errorf("hash password: %w", err)
	}

	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin transaction: %w", err)
	}
	defer tx.Rollback() // #nosec G104 -- committed explicitly on success

	// tokens_valid_after is written from the Go clock (UTC, truncated to
	// the second) instead of the SQL CURRENT_TIMESTAMP: the Auth middleware
	// compares it against the JWT iat claim, which is second-granularity,
	// while a SQL-side value can carry sub-second precision (PostgreSQL) or
	// a non-UTC session offset (MySQL/PostgreSQL).
	tva := time.Now().UTC().Truncate(time.Second)
	// The UPDATE stays local rather than going through
	// tx.SetUserPasswordIfMatch because it also bumps updated_at; the
	// AND password_hash clause is the same compare-and-swap guard: a
	// password changed since the phase-one read matches zero rows.
	// has_local_password = 1 records that a real local password now exists
	// (SSO-provisioned accounts start at 0), re-enabling password-age policy.
	res, err := tx.ExecContext(ctx,
		"UPDATE users SET password_hash = ?, updated_at = CURRENT_TIMESTAMP, password_changed_at = CURRENT_TIMESTAMP, must_change_password = 1, has_local_password = 1, tokens_valid_after = ?, credential_version = credential_version + 1 WHERE id = ? AND password_hash = ?",
		string(hash), tva, userID, currentHash,
	)
	if err != nil {
		return fmt.Errorf("update password: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("user's password changed concurrently; retry")
	}

	if cfg.Password.HistorySize > 0 {
		if err := tx.RecordPassword(ctx, userID, string(hash)); err != nil {
			return err
		}
		if err := tx.PrunePasswordHistory(ctx, userID, cfg.Password.HistorySize); err != nil {
			return err
		}
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit transaction: %w", err)
	}

	// The audit entry is written after the reset has committed, deliberately
	// outside the transaction and best-effort: an audit-write failure must
	// never lose an emergency recovery write, and on dialects where a failed
	// statement aborts the surrounding transaction, keeping the INSERT inside
	// would turn any audit failure into a lost reset. user_id is NULL: the
	// actor is the shell operator, not a GoZone user. The OS identity
	// (username@hostname) is captured for traceability.
	if _, err := db.ExecContext(ctx,
		"INSERT INTO activity_logs (user_id, action, details) VALUES (NULL, 'reset_password_cli', ?)",
		fmt.Sprintf("Reset password for user id=%d username=%q by CLI operator %s", userID, username, operatorIdentity()),
	); err != nil {
		logger.Warn("failed to log CLI reset-password activity", "user_id", userID, "error", err)
	}

	logger.Info("password reset via CLI", "user_id", userID, "username", username)
	return nil
}

// readPassword obtains the new password. If passwordFlag is non-empty it is
// used directly; otherwise a no-echo prompt is used on a TTY (with a
// confirmation prompt), and a single line is read from stdin when input is
// piped (non-interactive use).
func readPassword(passwordFlag string) (string, error) {
	if passwordFlag != "" {
		return passwordFlag, nil
	}
	fd := int(os.Stdin.Fd())
	if term.IsTerminal(fd) {
		fmt.Fprint(os.Stderr, "New password: ")
		p1, err := term.ReadPassword(fd)
		fmt.Fprintln(os.Stderr)
		if err != nil {
			return "", fmt.Errorf("read password: %w", err)
		}
		fmt.Fprint(os.Stderr, "Confirm password: ")
		p2, err := term.ReadPassword(fd)
		fmt.Fprintln(os.Stderr)
		if err != nil {
			return "", fmt.Errorf("read password: %w", err)
		}
		if string(p1) != string(p2) {
			return "", fmt.Errorf("passwords do not match")
		}
		return string(p1), nil
	}
	// Non-interactive: read a single line from stdin.
	line, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil && err != io.EOF {
		return "", fmt.Errorf("read password from stdin: %w", err)
	}
	return strings.TrimRight(line, "\r\n"), nil
}

// operatorIdentity returns a string identifying the shell user running the
// CLI, for audit purposes. Best-effort: falls back to "unknown" when the OS
// user or hostname cannot be determined.
func operatorIdentity() string {
	var username, host string
	if u, err := user.Current(); err == nil {
		username = u.Username
	}
	if h, err := os.Hostname(); err == nil {
		host = h
	}
	if username == "" {
		username = "unknown"
	}
	if host == "" {
		host = "unknown"
	}
	return username + "@" + host
}
