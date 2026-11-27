package cmd

import (
	"context"
	"database/sql"
	"os"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/babykart/gozone/internal/database"
)

// executeResetPassword builds a fresh root command and runs
// `gozone user reset-password` with the given args.
func executeResetPassword(args ...string) error {
	cmd := newRootCmd()
	cmd.SetArgs(append([]string{"user", "reset-password"}, args...))
	return cmd.Execute()
}

// withStdin temporarily replaces os.Stdin with a pipe that yields data, for the
// duration of fn. Used to drive the non-interactive (piped) password path
// deterministically, regardless of whether the test process has a real TTY.
func withStdin(t *testing.T, data string, fn func()) {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("pipe: %v", err)
	}
	if _, err := w.WriteString(data); err != nil {
		t.Fatalf("write stdin: %v", err)
	}
	w.Close()
	old := os.Stdin
	os.Stdin = r
	t.Cleanup(func() { os.Stdin = old })
	fn()
}

// storedPasswordHash returns the current password_hash for userID.
func storedPasswordHash(t *testing.T, db *database.DB, userID int64) string {
	t.Helper()
	var hash string
	if err := db.QueryRowContext(context.Background(),
		"SELECT password_hash FROM users WHERE id = ?", userID).Scan(&hash); err != nil {
		t.Fatalf("select password_hash: %v", err)
	}
	return hash
}

func TestResetPassword_RequiresUserArg(t *testing.T) {
	cfgPath, _ := writeUnlockTestConfig(t)
	err := executeResetPassword("--config", cfgPath, "--password", "x")
	if err == nil {
		t.Fatal("expected error for missing user argument")
	}
	if !strings.Contains(err.Error(), "arg") {
		t.Errorf("expected an arg-count error, got: %v", err)
	}
}

func TestResetPassword_NotFound(t *testing.T) {
	cfgPath, _ := writeUnlockTestConfig(t)
	openUnlockTestDB(t, cfgPath) // seed

	err := executeResetPassword("--config", cfgPath, "--password", "x", "ghost")
	if err == nil {
		t.Fatal("expected error for unknown user")
	}
	if !strings.Contains(err.Error(), "not found") {
		t.Errorf("expected not-found error, got: %v", err)
	}
}

func TestResetPassword_WeakPasswordRejected(t *testing.T) {
	cfgPath, _ := writeUnlockTestConfig(t)
	openUnlockTestDB(t, cfgPath)

	// Force the strict production policy via env; it overrides the lenient
	// password: block baked into the test config.
	t.Setenv("GOZONE_PASSWORD_MIN_LENGTH", "8")
	t.Setenv("GOZONE_PASSWORD_REQUIRE_UPPERCASE", "true")
	t.Setenv("GOZONE_PASSWORD_REQUIRE_DIGIT", "true")

	err := executeResetPassword("--config", cfgPath, "--password", "weak", "admin")
	if err == nil {
		t.Fatal("expected weak password to be rejected by the policy")
	}
}

func TestResetPassword_EmptyRejected(t *testing.T) {
	cfgPath, _ := writeUnlockTestConfig(t)
	openUnlockTestDB(t, cfgPath)

	var err error
	withStdin(t, "\n", func() { // empty line → empty password
		err = executeResetPassword("--config", cfgPath, "admin")
	})
	if err == nil {
		t.Fatal("expected error for empty password")
	}
	if !strings.Contains(err.Error(), "password must not be empty") {
		t.Errorf("expected empty-password error, got: %v", err)
	}
}

func TestResetPassword_Flag(t *testing.T) {
	cfgPath, _ := writeUnlockTestConfig(t)
	db := openUnlockTestDB(t, cfgPath)

	var adminID int64
	if err := db.QueryRowContext(context.Background(),
		"SELECT id FROM users WHERE username='admin'").Scan(&adminID); err != nil {
		t.Fatalf("find admin: %v", err)
	}
	oldHash := storedPasswordHash(t, db, adminID)

	if err := executeResetPassword("--config", cfgPath, "--password", "newpass-secret", "admin"); err != nil {
		t.Fatalf("reset-password: %v", err)
	}

	newHash := storedPasswordHash(t, db, adminID)
	if newHash == oldHash {
		t.Error("expected password_hash to change after reset")
	}
	// The new hash must validate against the new password...
	if err := bcrypt.CompareHashAndPassword([]byte(newHash), []byte("newpass-secret")); err != nil {
		t.Errorf("new hash does not match new password: %v", err)
	}
	// ...and reject the old one.
	if err := bcrypt.CompareHashAndPassword([]byte(newHash), []byte("admin")); err == nil {
		t.Error("new hash must not validate the old password")
	}
}

// TestResetPassword_MarksLocalPassword locks the CLI half of the
// has_local_password contract: resetting the password of an SSO-provisioned
// (passwordless, marker 0) account through `gozone user reset-password` must
// flip the marker to 1 — a real bcrypt password now exists, so the account
// becomes subject to password.max_age_days like any local account.
func TestResetPassword_MarksLocalPassword(t *testing.T) {
	cfgPath, _ := writeUnlockTestConfig(t)
	db := openUnlockTestDB(t, cfgPath)

	var adminID int64
	if err := db.QueryRowContext(context.Background(),
		"SELECT id FROM users WHERE username='admin'").Scan(&adminID); err != nil {
		t.Fatalf("find admin: %v", err)
	}

	// Simulate an SSO-provisioned account: no local password (marker 0).
	if _, err := db.ExecContext(context.Background(),
		"UPDATE users SET has_local_password = 0 WHERE id = ?", adminID); err != nil {
		t.Fatalf("clear has_local_password: %v", err)
	}

	if err := executeResetPassword("--config", cfgPath, "--password", "newpass-secret", "admin"); err != nil {
		t.Fatalf("reset-password: %v", err)
	}

	var marker int
	if err := db.QueryRowContext(context.Background(),
		"SELECT has_local_password FROM users WHERE id = ?", adminID).Scan(&marker); err != nil {
		t.Fatalf("read has_local_password: %v", err)
	}
	if marker != 1 {
		t.Errorf("has_local_password = %d after CLI reset-password, want 1 (a real local password now exists)", marker)
	}
}

func TestResetPassword_Stdin(t *testing.T) {
	cfgPath, _ := writeUnlockTestConfig(t)
	db := openUnlockTestDB(t, cfgPath)

	var adminID int64
	if err := db.QueryRowContext(context.Background(),
		"SELECT id FROM users WHERE username='admin'").Scan(&adminID); err != nil {
		t.Fatalf("find admin: %v", err)
	}

	var err error
	withStdin(t, "piped-secret\n", func() {
		err = executeResetPassword("--config", cfgPath, "admin")
	})
	if err != nil {
		t.Fatalf("reset-password via stdin: %v", err)
	}

	hash := storedPasswordHash(t, db, adminID)
	if err := bcrypt.CompareHashAndPassword([]byte(hash), []byte("piped-secret")); err != nil {
		t.Errorf("hash from stdin password does not match: %v", err)
	}
}

func TestResetPassword_AuditLog(t *testing.T) {
	cfgPath, _ := writeUnlockTestConfig(t)
	db := openUnlockTestDB(t, cfgPath)

	var adminID int64
	if err := db.QueryRowContext(context.Background(),
		"SELECT id FROM users WHERE username='admin'").Scan(&adminID); err != nil {
		t.Fatalf("find admin: %v", err)
	}

	if err := executeResetPassword("--config", cfgPath, "--password", "newpass-secret", "admin"); err != nil {
		t.Fatalf("reset-password: %v", err)
	}

	var (
		logUserID sql.NullInt64
		logAction string
		details   string
	)
	if err := db.QueryRowContext(context.Background(),
		"SELECT user_id, action, details FROM activity_logs WHERE action='reset_password_cli'").Scan(
		&logUserID, &logAction, &details); err != nil {
		t.Fatalf("query activity: %v", err)
	}
	// user_id must be NULL — the actor is the shell operator, not a GoZone
	// user (m4, same as `gozone user unlock`).
	if logUserID.Valid {
		t.Errorf("expected user_id NULL (operator is not a GoZone user), got %d", logUserID.Int64)
	}
	if !strings.Contains(details, "operator") {
		t.Errorf("details should mention the operator, got %q", details)
	}
	if !strings.Contains(details, "reset password") && !strings.Contains(details, "Reset password") {
		t.Errorf("details should mention the reset action, got %q", details)
	}
}

// TestResetPassword_RevokesSessions is the M1 regression for the CLI emergency
// reset: setting a new password bumps tokens_valid_after so every active
// session (including a stolen JWT) is rejected by the Auth middleware.
func TestResetPassword_RevokesSessions(t *testing.T) {
	cfgPath, _ := writeUnlockTestConfig(t)
	db := openUnlockTestDB(t, cfgPath)

	var adminID int64
	if err := db.QueryRowContext(context.Background(),
		"SELECT id FROM users WHERE username='admin'").Scan(&adminID); err != nil {
		t.Fatalf("find admin: %v", err)
	}

	var tvaBefore time.Time
	if err := db.QueryRowContext(context.Background(),
		"SELECT tokens_valid_after FROM users WHERE id=?", adminID).Scan(&tvaBefore); err != nil {
		t.Fatalf("select tokens_valid_after: %v", err)
	}

	if err := executeResetPassword("--config", cfgPath, "--password", "newpass-secret", "admin"); err != nil {
		t.Fatalf("reset-password: %v", err)
	}

	var tvaAfter time.Time
	if err := db.QueryRowContext(context.Background(),
		"SELECT tokens_valid_after FROM users WHERE id=?", adminID).Scan(&tvaAfter); err != nil {
		t.Fatalf("select tokens_valid_after after reset: %v", err)
	}
	if !tvaAfter.After(tvaBefore) {
		t.Error("expected tokens_valid_after to be bumped after CLI reset-password (M1)")
	}
}

// TestResetPassword_TooLongGetsByteLimitMessage verifies the CLI counterpart
// of the byte-based cap: a passphrase longer than 72 bytes (the kind a
// password manager generates) is rejected with the actionable limit, not an
// opaque hashing failure.
func TestResetPassword_TooLongGetsByteLimitMessage(t *testing.T) {
	cfgPath, _ := writeUnlockTestConfig(t)
	openUnlockTestDB(t, cfgPath)

	// The test config bakes a lenient password policy; make sure the byte cap
	// applies for this run (it defaults to 72).
	err := executeResetPassword("--config", cfgPath, "--password", strings.Repeat("a", 73), "admin")
	if err == nil {
		t.Fatal("expected 73-byte password to be rejected")
	}
	if !strings.Contains(err.Error(), "at most 72 bytes") {
		t.Errorf("expected the byte-limit message, got: %v", err)
	}
}

// TestOperatorIdentity verifies that operatorIdentity returns a non-empty
// "user@host" string suitable for audit logging (m4).
func TestOperatorIdentity(t *testing.T) {
	got := operatorIdentity()
	if !strings.Contains(got, "@") {
		t.Errorf("operatorIdentity() = %q, expected to contain '@'", got)
	}
	if strings.HasPrefix(got, "@") || strings.HasSuffix(got, "@") {
		t.Errorf("operatorIdentity() = %q, empty user or host", got)
	}
}
