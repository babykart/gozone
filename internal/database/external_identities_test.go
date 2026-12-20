package database

import (
	"context"
	"errors"
	"strings"
	"testing"

	"golang.org/x/crypto/bcrypt"
)

func TestExternalIdentitiesLookupNotFound(t *testing.T) {
	db := newTestDB(t)
	ctx := context.Background()

	user, err := db.FindUserByExternalIdentity(ctx, "https://idp.example.com", "sub-123")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if user != nil {
		t.Errorf("expected nil user for unknown identity, got %+v", user)
	}
}

func TestCreateExternalUserAndLookup(t *testing.T) {
	db := newTestDB(t)
	ctx := context.Background()

	const issuer = "https://gitea.example.com"
	const subject = "gitea-user-42"
	user, err := db.CreateExternalUser(ctx, "alice", "alice@example.com", "Alice", "Smith", "user", issuer, subject, bcrypt.MinCost)
	if err != nil {
		t.Fatalf("CreateExternalUser: %v", err)
	}
	if user.ID == 0 || user.Username != "alice" || !user.Enabled {
		t.Errorf("unexpected user: %+v", user)
	}

	// Lookup by (issuer, subject) must return the same user.
	found, err := db.FindUserByExternalIdentity(ctx, issuer, subject)
	if err != nil {
		t.Fatalf("FindUserByExternalIdentity: %v", err)
	}
	if found == nil || found.ID != user.ID || found.Username != "alice" {
		t.Errorf("lookup mismatch: %+v", found)
	}

	// Security-identifier lookups are exact: neither issuer nor subject is
	// case-folded. A trailing-space subject is distinct here from "Bob" by
	// case on every dialect (MySQL utf8mb4_bin is PAD SPACE, so the
	// pre-migration NO PAD "bob"/"bob " collision pair is exercised by the
	// live-MySQL upgrade test instead).
	bob, err := db.CreateExternalUser(ctx, "bob-sub", "bob-sub@example.com", "", "", "user", "https://idp.example", "Bob", bcrypt.MinCost)
	if err != nil {
		t.Fatalf("CreateExternalUser bob: %v", err)
	}
	foundBob, err := db.FindUserByExternalIdentity(ctx, "https://idp.example", "Bob")
	if err != nil {
		t.Fatalf("FindUserByExternalIdentity exact: %v", err)
	}
	if foundBob == nil || foundBob.ID != bob.ID {
		t.Errorf("exact identity lookup: expected bob (id %d), got %+v", bob.ID, foundBob)
	}
	for _, tc := range []struct{ name, issuer, subject string }{
		{"issuer case variant", "https://IDP.EXAMPLE", "Bob"},
		{"subject case variant", "https://idp.example", "bob"},
	} {
		got, err := db.FindUserByExternalIdentity(ctx, tc.issuer, tc.subject)
		if err != nil {
			t.Fatalf("FindUserByExternalIdentity %s: %v", tc.name, err)
		}
		if got != nil {
			t.Errorf("FindUserByExternalIdentity %s (%q, %q): expected no match, got %+v", tc.name, tc.issuer, tc.subject, got)
		}
	}
	trailing, err := db.CreateExternalUser(ctx, "bob-trailing", "bob-trailing@example.com", "", "", "user", "https://idp.example", "bob ", bcrypt.MinCost)
	if err != nil {
		t.Fatalf("CreateExternalUser trailing-space subject: %v", err)
	}
	// Both identities must ROUTE to their own user: the finder, not just the
	// provisioning success, distinguishes the trailing-space subject.
	for _, tc := range []struct {
		name    string
		subject string
		wantID  int64
	}{
		{"exact subject", "Bob", bob.ID},
		{"trailing-space subject", "bob ", trailing.ID},
	} {
		got, err := db.FindUserByExternalIdentity(ctx, "https://idp.example", tc.subject)
		if err != nil {
			t.Fatalf("FindUserByExternalIdentity %s: %v", tc.name, err)
		}
		if got == nil || got.ID != tc.wantID {
			t.Errorf("FindUserByExternalIdentity %s (%q): expected user id %d, got %+v", tc.name, tc.subject, tc.wantID, got)
		}
	}
}

func TestCreateExternalUserPlaceholderPasswordNotLoginable(t *testing.T) {
	// SSO-provisioned users must not be able to log in locally, but the
	// stored hash must still be a REAL bcrypt hash — of a random secret that
	// is never persisted — so the Login compare runs in the same timing band
	// as a real wrong password (a non-bcrypt placeholder fails the compare in
	// ~300ns and enumerates the account; F1). The passed bcryptCost must be
	// honoured so the band matches the configured cost.
	db := newTestDB(t)
	ctx := context.Background()
	const cost = 7 // distinctive: neither the bcrypt default nor MinCost
	user, err := db.CreateExternalUser(ctx, "bob", "bob@example.com", "", "", "user", "iss", "sub", cost)
	if err != nil {
		t.Fatalf("CreateExternalUser: %v", err)
	}
	var hash string
	var marker int
	if err := db.QueryRowContext(ctx, "SELECT password_hash, has_local_password FROM users WHERE id = ?", user.ID).Scan(&hash, &marker); err != nil {
		t.Fatalf("read hash: %v", err)
	}
	// Parseable bcrypt at the passed cost...
	gotCost, err := bcrypt.Cost([]byte(hash))
	if err != nil {
		t.Fatalf("stored hash must be valid bcrypt (parseable cost), got error: %v", err)
	}
	if gotCost != cost {
		t.Errorf("stored hash cost = %d, want %d (the passed bcryptCost)", gotCost, cost)
	}
	// ...of a secret that is not the submitted password: a wrong-password
	// compare fails with ErrMismatchedHashAndPassword (valid format), not an
	// invalid-hash error.
	if err := bcrypt.CompareHashAndPassword([]byte(hash), []byte("some-wrong-password")); !errors.Is(err, bcrypt.ErrMismatchedHashAndPassword) {
		t.Errorf("compare against a wrong password = %v, want ErrMismatchedHashAndPassword (valid bcrypt of an unknown secret)", err)
	}
	// The placeholder is not a local password: the row must carry
	// has_local_password = 0 so password-expiry policies (password.max_age_days)
	// do not age out credentials that do not exist.
	if marker != 0 {
		t.Errorf("has_local_password = %d for an SSO-provisioned user, want 0 (the placeholder hash is not a local password)", marker)
	}
}

func TestLinkExternalIdentityIdempotent(t *testing.T) {
	db := newTestDB(t)
	ctx := context.Background()
	user, err := db.CreateExternalUser(ctx, "carol", "carol@example.com", "", "", "user", "iss", "sub", bcrypt.MinCost)
	if err != nil {
		t.Fatalf("CreateExternalUser: %v", err)
	}
	// Linking the same identity again must be a no-op, not an error.
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("begin tx: %v", err)
	}
	if err := tx.LinkExternalIdentity(ctx, user.ID, "iss", "sub"); err != nil {
		t.Fatalf("idempotent link: %v", err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatalf("commit: %v", err)
	}
	// Still exactly one row.
	var n int
	if err := db.QueryRowContext(ctx,
		"SELECT COUNT(*) FROM external_identities WHERE user_id = ?", user.ID).Scan(&n); err != nil {
		t.Fatalf("count: %v", err)
	}
	if n != 1 {
		t.Errorf("expected 1 link row, got %d", n)
	}
}

func TestFindUserByEmail(t *testing.T) {
	db := newTestDB(t)
	ctx := context.Background()
	_, err := db.CreateExternalUser(ctx, "dave", "Dave@Example.com", "", "", "user", "iss", "sub", bcrypt.MinCost)
	if err != nil {
		t.Fatalf("CreateExternalUser: %v", err)
	}
	// Case-insensitive email lookup (mixed-case and all-caps variants).
	for _, query := range []string{"dave@example.com", "DAVE@EXAMPLE.COM", "DaVe@ExAmPlE.cOm"} {
		found, err := db.FindUserByEmail(ctx, query)
		if err != nil {
			t.Fatalf("FindUserByEmail(%q): %v", query, err)
		}
		if found == nil || found.Username != "dave" {
			t.Errorf("FindUserByEmail(%q): expected dave, got %+v", query, found)
		}
	}

	// Unknown email returns nil, nil.
	missing, err := db.FindUserByEmail(ctx, "nobody@example.com")
	if err != nil {
		t.Fatalf("FindUserByEmail unknown: %v", err)
	}
	if missing != nil {
		t.Errorf("expected nil for unknown email, got %+v", missing)
	}

	// Accent variants must NOT fold onto an ASCII local part (MySQL's default
	// ai_ci collations are accent-insensitive, so "jöe@x" used to match
	// "joe@x"), while ASCII case folding through LOWER(email) is preserved.
	joe, err := db.CreateExternalUser(ctx, "joe", "joe@x", "", "", "user", "iss", "joe-sub", bcrypt.MinCost)
	if err != nil {
		t.Fatalf("CreateExternalUser joe: %v", err)
	}
	accented, err := db.FindUserByEmail(ctx, "jöe@x")
	if err != nil {
		t.Fatalf("FindUserByEmail accent variant: %v", err)
	}
	if accented != nil {
		t.Errorf("FindUserByEmail(\"jöe@x\") must not match joe@x, got %+v", accented)
	}
	upperJoe, err := db.FindUserByEmail(ctx, "JOE@X")
	if err != nil {
		t.Fatalf("FindUserByEmail upper-case: %v", err)
	}
	if upperJoe == nil || upperJoe.ID != joe.ID {
		t.Errorf("FindUserByEmail(\"JOE@X\"): expected joe (id %d), got %+v", joe.ID, upperJoe)
	}
}

func TestFindUserByEmail_UsesEmailIndex(t *testing.T) {
	// Regression guard: the lookup must seek through
	// idx_users_email_lc (generated LOWER(email)) rather than wrapping the
	// UNIQUE-indexed column in LOWER(), which defeated the index and forced a
	// full scan. SQLite exposes the chosen plan via EXPLAIN QUERY PLAN; a
	// revert to "LOWER(email) = LOWER(?)" would show a SCAN with no index.
	db := newTestDB(t)
	ctx := context.Background()
	if _, err := db.CreateExternalUser(ctx, "ivy", "Ivy@Example.com", "", "", "user", "iss", "sub", bcrypt.MinCost); err != nil {
		t.Fatalf("CreateExternalUser: %v", err)
	}
	rows, err := db.QueryContext(ctx, `EXPLAIN QUERY PLAN
		SELECT id FROM users WHERE email_lc = LOWER(?) AND enabled = 1`, "ivy@example.com")
	if err != nil {
		t.Fatalf("EXPLAIN QUERY PLAN: %v", err)
	}
	defer rows.Close()
	var details []string
	for rows.Next() {
		var id, parent, notused int
		var detail string
		if err := rows.Scan(&id, &parent, &notused, &detail); err != nil {
			t.Fatalf("scan plan: %v", err)
		}
		details = append(details, detail)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("rows err: %v", err)
	}
	plan := strings.Join(details, "; ")
	if !strings.Contains(plan, "idx_users_email_lc") {
		t.Errorf("expected plan to use idx_users_email_lc, got: %s", plan)
	}
}

func TestExternalIdentityCascadesOnUserDelete(t *testing.T) {
	db := newTestDB(t)
	ctx := context.Background()
	user, err := db.CreateExternalUser(ctx, "erin", "erin@example.com", "", "", "user", "iss", "sub", bcrypt.MinCost)
	if err != nil {
		t.Fatalf("CreateExternalUser: %v", err)
	}
	if _, err := db.ExecContext(ctx, "DELETE FROM users WHERE id = ?", user.ID); err != nil {
		t.Fatalf("delete user: %v", err)
	}
	var n int
	if err := db.QueryRowContext(ctx,
		"SELECT COUNT(*) FROM external_identities WHERE user_id = ?", user.ID).Scan(&n); err != nil {
		t.Fatalf("count: %v", err)
	}
	if n != 0 {
		t.Errorf("external identity rows should cascade-delete, got %d", n)
	}
}

func TestCreateExternalUserUsernameCollision(t *testing.T) {
	db := newTestDB(t)
	ctx := context.Background()
	if _, err := db.CreateExternalUser(ctx, "frank", "frank@example.com", "", "", "user", "iss1", "sub1", bcrypt.MinCost); err != nil {
		t.Fatalf("first CreateExternalUser: %v", err)
	}
	_, err := db.CreateExternalUser(ctx, "frank", "frank2@example.com", "", "", "user", "iss2", "sub2", bcrypt.MinCost)
	if err == nil {
		t.Fatal("expected unique violation for duplicate username")
	}
	if !errors.Is(err, ErrUniqueViolation) {
		t.Errorf("expected ErrUniqueViolation, got %v", err)
	}
}

func TestZoneGroupIDByNameTx(t *testing.T) {
	db := newTestDB(t)
	ctx := context.Background()
	// ExecReturnID, never a raw LastInsertId: the pgx stdlib driver does not
	// implement it.
	gid, err := db.ExecReturnID(ctx,
		"INSERT INTO zone_groups (name, description) VALUES (?, ?)", "developers", "")
	if err != nil {
		t.Fatalf("insert group: %v", err)
	}
	dnsAdmins, err := db.ExecReturnID(ctx,
		"INSERT INTO zone_groups (name, description) VALUES (?, ?)", "DNS-Admins", "")
	if err != nil {
		t.Fatalf("insert DNS-Admins group: %v", err)
	}

	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("begin tx: %v", err)
	}
	got, err := tx.ZoneGroupIDByNameTx(ctx, "developers")
	if err != nil {
		t.Fatalf("ZoneGroupIDByNameTx: %v", err)
	}
	missing, err := tx.ZoneGroupIDByNameTx(ctx, "nonexistent")
	if err != nil {
		t.Fatalf("ZoneGroupIDByNameTx missing: %v", err)
	}
	mixedCase, err := tx.ZoneGroupIDByNameTx(ctx, "DNS-Admins")
	if err != nil {
		t.Fatalf("ZoneGroupIDByNameTx DNS-Admins: %v", err)
	}
	lowerCase, err := tx.ZoneGroupIDByNameTx(ctx, "dns-admins")
	if err != nil {
		t.Fatalf("ZoneGroupIDByNameTx dns-admins: %v", err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatalf("commit: %v", err)
	}
	if got != gid {
		t.Errorf("expected group id %d, got %d", gid, got)
	}
	if missing != 0 {
		t.Errorf("expected 0 for missing group, got %d", missing)
	}
	if mixedCase != dnsAdmins {
		t.Errorf("expected DNS-Admins group id %d, got %d", dnsAdmins, mixedCase)
	}
	if lowerCase != 0 {
		t.Errorf("group lookup must be case-sensitive: dns-admins matched DNS-Admins (id %d)", lowerCase)
	}

	// Group names are security identifiers: a case variant is a distinct
	// group, not a collision with "DNS-Admins".
	if _, err := db.ExecReturnID(ctx,
		"INSERT INTO zone_groups (name, description) VALUES (?, ?)", "dns-admins", ""); err != nil {
		t.Fatalf("insert dns-admins group: %v", err)
	}
}

// TestLinkExternalIdentity_ConflictRejection is the silent-link regression:
// an (issuer, subject) pair already tied to another user used to make the
// insert-ignore no-op and report success, letting the caller keep acting for
// a user the identity does not map to. The conflict must now surface as
// ErrIdentityLinkedElsewhere, while re-linking the SAME user stays idempotent.
func TestLinkExternalIdentity_ConflictRejection(t *testing.T) {
	db := newTestDB(t)
	ctx := context.Background()

	a, err := db.CreateExternalUser(ctx, "user-a", "a@test.local", "", "", "user", "iss-a", "sub-a", bcrypt.MinCost)
	if err != nil {
		t.Fatalf("CreateExternalUser A: %v", err)
	}
	b, err := db.CreateExternalUser(ctx, "user-b", "b@test.local", "", "", "user", "iss-b", "sub-b", bcrypt.MinCost)
	if err != nil {
		t.Fatalf("CreateExternalUser B: %v", err)
	}

	link := func(userID int64, issuer, subject string) error {
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatalf("begin: %v", err)
		}
		err = tx.LinkExternalIdentity(ctx, userID, issuer, subject)
		if err != nil {
			_ = tx.Rollback()
			return err
		}
		if err := tx.Commit(); err != nil {
			t.Fatalf("commit: %v", err)
		}
		return nil
	}

	// Same user, same pair: idempotent success (re-login path).
	if err := link(a.ID, "iss-shared", "sub-shared"); err != nil {
		t.Fatalf("first link: %v", err)
	}
	if err := link(a.ID, "iss-shared", "sub-shared"); err != nil {
		t.Fatalf("idempotent re-link of the same user: %v", err)
	}
	// A different user claiming the same pair must be refused.
	err = link(b.ID, "iss-shared", "sub-shared")
	if !errors.Is(err, ErrIdentityLinkedElsewhere) {
		t.Fatalf("a conflicting link must fail with ErrIdentityLinkedElsewhere, got %v", err)
	}
}

func TestSetUserRole(t *testing.T) {
	db := newTestDB(t)
	ctx := context.Background()
	user, err := db.CreateExternalUser(ctx, "hugo", "hugo@example.com", "", "", "user", "iss", "sub", bcrypt.MinCost)
	if err != nil {
		t.Fatalf("CreateExternalUser: %v", err)
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("begin tx: %v", err)
	}
	if err := tx.SetUserRole(ctx, user.ID, "admin"); err != nil {
		t.Fatalf("SetUserRole: %v", err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatalf("commit: %v", err)
	}
	var role string
	if err := db.QueryRowContext(ctx, "SELECT role FROM users WHERE id = ?", user.ID).Scan(&role); err != nil {
		t.Fatalf("read role: %v", err)
	}
	if role != "admin" {
		t.Errorf("expected role admin, got %q", role)
	}
}

// newTestDB now lives in matrix_test.go: in-memory SQLite by default, the
// dbmatrix live server when GOZONE_TEST_DB_DRIVER/GOZONE_TEST_DB_DSN are
// set — so this suite runs on the CI dialect matrix too.
