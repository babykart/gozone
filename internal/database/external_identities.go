package database

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/babykart/gozone/internal/models"
)

// FindUserByExternalIdentity loads the local user linked to the given external
// identity (issuer, subject), returning the full user record used to establish
// a session. Returns (nil, nil) when no link exists — the caller decides
// whether to just-in-time provision or refuse the login.
func (db *DB) FindUserByExternalIdentity(ctx context.Context, issuer, subject string) (*models.User, error) {
	row := db.QueryRowContext(ctx,
		`SELECT u.id, u.username, u.email, u.password_hash, u.first_name, u.last_name,
		        u.role, u.enabled, u.created_at, u.updated_at,
		        u.password_changed_at, u.must_change_password, u.credential_version
		 FROM external_identities ei
		 JOIN users u ON u.id = ei.user_id
		 WHERE ei.issuer = ? AND ei.subject = ?`, issuer, subject)
	u, err := scanLinkedUser(row)
	if isNoRows(err) {
		return nil, nil
	}
	return u, err
}

// FindUserByEmail loads an enabled local user by lowercased email, used to link
// an existing local account to an SSO identity on first login (the ROADMAP
// "Existing local user linking by email match" path). Returns (nil, nil) when
// no such user exists.
//
// The lookup uses the generated email_lc column (LOWER(email)) instead of
// wrapping the indexed column in LOWER(), so the UNIQUE-indexed value is
// compared via an equality seek on email_lc = LOWER(?).
func (db *DB) FindUserByEmail(ctx context.Context, email string) (*models.User, error) {
	row := db.QueryRowContext(ctx,
		`SELECT id, username, email, password_hash, first_name, last_name,
		        role, enabled, created_at, updated_at,
		        password_changed_at, must_change_password, credential_version
		 FROM users WHERE email_lc = LOWER(?) AND enabled = 1`, email)
	u, err := scanLinkedUser(row)
	if isNoRows(err) {
		return nil, nil
	}
	return u, err
}

// rowScanner abstracts *sql.Row and *sql.Rows so scanLinkedUser can serve both
// the single-row lookups above and a future iterator.
type rowScanner interface {
	Scan(dest ...any) error
}

func scanLinkedUser(row rowScanner) (*models.User, error) {
	var u models.User
	var enabled, mustChange int
	if err := row.Scan(
		&u.ID, &u.Username, &u.Email, &u.PasswordHash, &u.FirstName, &u.LastName,
		&u.Role, &enabled, &u.CreatedAt, &u.UpdatedAt,
		&u.PasswordChangedAt, &mustChange, &u.CredentialVersion,
	); err != nil {
		return nil, err
	}
	u.Enabled = enabled == 1
	u.MustChangePassword = mustChange == 1
	return &u, nil
}

// ErrIdentityLinkedElsewhere reports that the (issuer, subject) pair is
// already tied to a DIFFERENT local user. The duplicate-skipping insert
// would silently no-op on that conflict; the caller must know the link did
// not happen, otherwise it keeps acting for a user the identity does not
// map to.
var ErrIdentityLinkedElsewhere = errors.New("external identity already linked to another user")

// LinkExternalIdentity links an external identity (issuer, subject) to a local
// user. It is idempotent for an existing (issuer, subject) → user_id mapping.
// When the pair is already tied to a DIFFERENT user the duplicate-skipping
// insert no-ops; the existing owner is then read back and
// ErrIdentityLinkedElsewhere is returned, so a conflicting login cannot be
// silently accepted (and the session issued for a user the identity does not
// map to). Intended to run inside the provisioning transaction.
func (tx *Tx) LinkExternalIdentity(ctx context.Context, userID int64, issuer, subject string) error {
	res, err := tx.InsertSkipDuplicate(ctx, "external_identities",
		[]string{"user_id", "issuer", "subject"},
		[]string{"issuer", "subject"},
		userID, issuer, subject)
	if err != nil {
		return fmt.Errorf("link external identity: %w", err)
	}
	if n, rerr := res.RowsAffected(); rerr == nil && n == 0 {
		var owner int64
		if err := tx.QueryRowContext(ctx,
			"SELECT user_id FROM external_identities WHERE issuer = ? AND subject = ?",
			issuer, subject,
		).Scan(&owner); err != nil {
			return fmt.Errorf("link external identity: read owner after conflict: %w", err)
		}
		if owner != userID {
			return fmt.Errorf("%w (issuer %q, subject %q)", ErrIdentityLinkedElsewhere, issuer, subject)
		}
	}
	return nil
}

// CreateExternalUser provisions a local user from an SSO login and links the
// external identity, in a single transaction. The created user stores a valid
// bcrypt hash (at bcryptCost) of a random secret that is never persisted, so
// local username/password login is impossible for SSO-only accounts — and the
// Login compare pays the same cost as any wrong password, so the account
// cannot be enumerated by compare time. (Rows provisioned before this change
// store a non-bcrypt hex placeholder; the Login handler shims those for
// timing parity — see handlers.Login.) Returns the newly created user.
func (db *DB) CreateExternalUser(ctx context.Context, username, email, firstName, lastName, role, issuer, subject string, bcryptCost int) (*models.User, error) {
	// The placeholder hash is a valid bcrypt hash of a random secret that is
	// never persisted: no submitted password can match it, but the hash
	// parses and costs like a real one. bcrypt runs BEFORE the transaction
	// opens — hashing must never hold SQLite's single-connection pool (house
	// rule; see handlers.CreateUser).
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		return nil, fmt.Errorf("generate placeholder secret: %w", err)
	}
	placeholder, err := bcrypt.GenerateFromPassword(secret, bcryptCost)
	if err != nil {
		return nil, fmt.Errorf("hash placeholder secret: %w", err)
	}

	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("begin tx: %w", err)
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback()
		}
	}()

	// Usernames and emails are stored lowercase (the schema's lowercased
	// generated columns carry UNIQUE indexes; see the migrations). Fold the
	// case here so an IdP asserting "Alice" cannot collide with an existing
	// "alice" account on the folded index.
	username = strings.ToLower(username)
	email = strings.ToLower(email)

	// password_changed_at is set explicitly (UTC, per the project
	// convention): the placeholder hash is not a real password, but the age
	// anchor must still be the provisioning time — and the SQLite schema
	// default is a constant epoch filler, not now. has_local_password is 0:
	// the placeholder is not a local credential, so password-age policies
	// (password.max_age_days) must not apply to this account — see APIKeyAuth.
	now := time.Now().UTC()
	userID, err := tx.ExecReturnID(ctx,
		`INSERT INTO users (username, email, password_hash, first_name, last_name, role, enabled, password_changed_at, has_local_password)
		 VALUES (?, ?, ?, ?, ?, ?, 1, ?, 0)`,
		username, email, string(placeholder), firstName, lastName, role, now,
	)
	if err != nil {
		return nil, err
	}
	if err := tx.LinkExternalIdentity(ctx, userID, issuer, subject); err != nil {
		return nil, err
	}
	if _, err := tx.ExecContext(ctx,
		"INSERT INTO activity_logs (user_id, action, details) VALUES (?, 'sso_provision', ?)",
		userID, fmt.Sprintf("Auto-provisioned user %s via SSO (%s)", username, issuer),
	); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("commit: %w", err)
	}
	committed = true

	return &models.User{
		ID:                userID,
		Username:          username,
		Email:             email,
		FirstName:         firstName,
		LastName:          lastName,
		Role:              role,
		Enabled:           true,
		CreatedAt:         now,
		UpdatedAt:         now,
		PasswordChangedAt: now,
	}, nil
}

// ZoneGroupIDByNameTx looks up a zone_group ID by its (unique) name inside the
// caller's transaction. Returns (0, nil) when no such group exists — callers
// (SSO group mapping) treat a missing target group as "skip" rather than an
// error, so the operator must pre-create the group.
func (tx *Tx) ZoneGroupIDByNameTx(ctx context.Context, name string) (int64, error) {
	var id int64
	err := tx.QueryRowContext(ctx,
		"SELECT id FROM zone_groups WHERE name = ?", name,
	).Scan(&id)
	if isNoRows(err) {
		return 0, nil
	}
	return id, err
}

// SetUserRole updates a user's role. role MUST be validated
// ("admin"/"operator"/"user") by the caller. The last-enabled-admin guard is
// NOT applied here — the caller is
// responsible for refusing a demotion that would leave the instance without an
// enabled admin (see handlers.UpdateUser and the SSO role-sync path).
func (tx *Tx) SetUserRole(ctx context.Context, userID int64, role string) error {
	_, err := tx.ExecContext(ctx,
		"UPDATE users SET role = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?",
		role, userID,
	)
	if err != nil {
		return fmt.Errorf("set user role: %w", err)
	}
	return nil
}
