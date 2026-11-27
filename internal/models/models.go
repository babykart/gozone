// Package models defines the data structures used throughout GoZone,
// including users, API keys, activity logs, zones, and DNS records.
// Models are strictly JSON-serializable for PowerDNS API communication,
// with sensitive fields (passwords, key hashes) excluded from JSON output
// via struct tags.
package models

import "time"

// User represents an application user.
type User struct {
	ID           int64  `json:"id"`
	Username     string `json:"username"`
	Email        string `json:"email"`
	PasswordHash string `json:"-"`
	FirstName    string `json:"first_name"`
	LastName     string `json:"last_name"`
	Role         string `json:"role"`
	Enabled      bool   `json:"enabled"`
	// LockedUntil is the timestamp at which the account stops being locked.
	// A null value (or a value in the past) means the account is not locked.
	// It is populated by the admin lock UI and by the automatic lockout
	// triggered after repeated failed login attempts.
	LockedUntil *time.Time `json:"locked_until,omitempty"`
	CreatedAt   time.Time  `json:"created_at"`
	UpdatedAt   time.Time  `json:"updated_at"`
	// PasswordChangedAt is the timestamp the password was last set. Used to
	// compute password age for expiry (config Password.MaxAgeDays).
	PasswordChangedAt time.Time `json:"-"`
	// MustChangePassword forces a password change on next login. Set when an
	// admin/operator resets a user's password and when a password expires.
	MustChangePassword bool `json:"-"`
	// HasLocalPassword reports whether the account holds a real local
	// password. SSO-provisioned accounts store a valid bcrypt hash of a
	// random secret that is never persisted (legacy rows: a non-bcrypt
	// placeholder), so password-age policies (password.max_age_days) must
	// not apply to them — there is no local credential to expire. True for
	// every locally created account (column DEFAULT 1); cleared only by SSO
	// provisioning, set again by any real password set (self-service, admin,
	// CLI reset).
	HasLocalPassword bool `json:"-"`
	// TokensValidAfter is the cutoff before which every session JWT is
	// considered revoked. The Auth middleware rejects any access
	// token whose iat predates this instant, so rotating the credential
	// (password change/reset) or disabling the account invalidates every
	// outstanding session — including a stolen JWT — without enumerating active
	// jtis. Defaults to the Unix epoch (no revocation) and is bumped to now at
	// every credential-changing event.
	TokensValidAfter time.Time `json:"-"`
	// CredentialVersion is a monotonic counter bumped on every event that
	// invalidates previously issued credentials or sessions: password
	// change/reset (any path), admin manual lock, account disable. Every
	// session JWT records the version at issuance and the Auth middleware
	// rejects any token carrying a stale one. Unlike the
	// tokens_valid_after/iat comparison it is not subject to clock or
	// second-granularity races, so a rotation landing while a login is
	// already in flight cannot be defeated by token issuance order.
	CredentialVersion int64 `json:"-"`
	// ManualLockUntil is the timestamp at which an admin-imposed manual lock
	// expires (zero or past = not manually locked). Loaded per request so the
	// Auth middleware can freeze a manually locked account immediately, even
	// for a token issued earlier in the same second as the lock.
	ManualLockUntil time.Time `json:"-"`
}

// IsAdmin returns true if the user has the admin role.
func (u *User) IsAdmin() bool {
	return u.Role == "admin"
}

// CanManageDNS reports whether the user may perform DNS administration:
// zones, records, DNSSEC, TSIG keys and templates. Admins and operators
// pass; operators deliberately cannot manage users or groups.
func (u *User) CanManageDNS() bool {
	return u.Role == "admin" || u.Role == "operator"
}

// IsLocked reports whether the account is currently locked, either by an
// admin manual lock or by the automatic failed-login threshold. It is used by
// the users list template (web/templates/users.html), so keep it even though
// no Go code calls it.
func (u *User) IsLocked() bool {
	return u.LockedUntil != nil && u.LockedUntil.After(time.Now())
}

// ActivityLog represents an activity log entry.
type ActivityLog struct {
	ID        int64     `json:"id"`
	UserID    *int64    `json:"user_id"`
	ZoneID    *string   `json:"zone_id"`
	Action    string    `json:"action"`
	Details   string    `json:"details"`
	OldValue  string    `json:"old_value"`
	NewValue  string    `json:"new_value"`
	CreatedAt time.Time `json:"created_at"`
	Username  string    `json:"username"`
}

// APIKey represents an API key.
type APIKey struct {
	ID          int64       `json:"id"`
	UserID      int64       `json:"user_id"`
	KeyHash     string      `json:"-"`
	Description string      `json:"description"`
	Scope       APIKeyScope `json:"scope"`
	LastUsedAt  *time.Time  `json:"last_used_at"`
	CreatedAt   time.Time   `json:"created_at"`
	ExpiresAt   *time.Time  `json:"expires_at"`
	// CredentialVersion is the owner's credential_version at key creation.
	// A rotation (password change/reset, manual lock, account disable) bumps
	// the live value; a key carrying a stale one is refused, closing the
	// same-second window a created_at comparison cannot.
	CredentialVersion int64 `json:"-"`
}

// Setting represents a key-value application setting.
type Setting struct {
	ID    int64  `json:"id"`
	Key   string `json:"key"`
	Value string `json:"value"`
}
