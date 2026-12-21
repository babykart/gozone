package handlers

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/crypto/bcrypt"

	"github.com/babykart/gozone/internal/constants"
	"github.com/babykart/gozone/internal/database"
	"github.com/babykart/gozone/internal/middleware"
	"github.com/babykart/gozone/internal/models"
	"github.com/babykart/gozone/internal/oidc"
	"github.com/babykart/gozone/internal/testutil"
)

func TestOIDCLogin_DisabledRedirectsToLogin(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)
	h.OIDC = nil
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/auth/oidc/gitea/login", nil)
	r.SetPathValue("provider", "gitea")
	h.OIDCLogin(w, r)
	if w.Code != http.StatusSeeOther {
		t.Fatalf("expected 303, got %d", w.Code)
	}
	if loc := w.Header().Get("Location"); loc != "/login?error=sso_error" {
		t.Errorf("expected /login?error=sso_error, got %q", loc)
	}
}

func TestOIDCCallback_DisabledRedirectsToLogin(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)
	h.OIDC = nil
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/auth/oidc/gitea/callback?code=x&state=y", nil)
	r.SetPathValue("provider", "gitea")
	h.OIDCCallback(w, r)
	if w.Code != http.StatusSeeOther {
		t.Fatalf("expected 303, got %d", w.Code)
	}
	if loc := w.Header().Get("Location"); loc != "/login?error=sso_error" {
		t.Errorf("expected /login?error=sso_error, got %q", loc)
	}
}

func TestOIDCCallback_MissingParams(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)
	// A service with a provider is needed for the handler to pass the Enabled()
	// gate; a fake stands in for the real discovered service (no live IdP in
	// unit tests). The handler errors out before reaching HandleCallback.
	h.OIDC = &fakeSSOService{providers: []*oidc.ProviderInstance{
		{Name: "gitea", DisplayName: "Gitea", Icon: "gitea"},
	}}
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/auth/oidc/gitea/callback", nil)
	r.SetPathValue("provider", "gitea")
	h.OIDCCallback(w, r)
	if w.Code != http.StatusSeeOther {
		t.Fatalf("expected 303, got %d", w.Code)
	}
	if loc := w.Header().Get("Location"); loc != "/login?error=sso_error" {
		t.Errorf("missing params should redirect to error, got %q", loc)
	}
}

// TestOIDCLogin_RedirectsToProvider covers the happy path: a configured
// provider yields a 303 to the (validated) authorization URL, and the
// state-binding cookie is set so the callback can enforce the login-CSRF
// check.
func TestOIDCLogin_RedirectsToProvider(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)
	h.OIDC = &fakeSSOService{providers: []*oidc.ProviderInstance{
		{Name: "gitea", DisplayName: "Gitea", Icon: "gitea"},
	}}

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/auth/oidc/gitea/login", nil)
	r.SetPathValue("provider", "gitea")
	h.OIDCLogin(w, r)

	if w.Code != http.StatusSeeOther {
		t.Fatalf("expected 303, got %d", w.Code)
	}
	if loc := w.Header().Get("Location"); loc != "https://idp.example.com/auth?provider=gitea&state=fixed-state" {
		t.Errorf("unexpected redirect target %q", loc)
	}
	found := false
	for _, c := range w.Result().Cookies() {
		if c.Name == constants.OIDCStateCookieName {
			found = true
		}
	}
	if !found {
		t.Error("the state-binding cookie must be set alongside the redirect")
	}
}

// authErrSSO fails to build the authorization URL (e.g. no discovery
// document could be fetched for the provider).
type authErrSSO struct{ fakeSSOService }

func (a *authErrSSO) AuthCodeURL(string, string) (string, error) {
	return "", errors.New("provider discovery failed")
}

func TestOIDCLogin_AuthCodeURLError(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)
	h.OIDC = &authErrSSO{fakeSSOService{providers: []*oidc.ProviderInstance{{Name: "gitea"}}}}

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/auth/oidc/gitea/login", nil)
	r.SetPathValue("provider", "gitea")
	h.OIDCLogin(w, r)

	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/login?error=sso_error" {
		t.Errorf("expected 303 to sso_error, got %d %q", w.Code, w.Header().Get("Location"))
	}
}

// badURLSSO returns a non-absolute authorization URL, exercising the
// open-redirect defense-in-depth gate.
type badURLSSO struct{ fakeSSOService }

func (b *badURLSSO) AuthCodeURL(string, string) (string, error) {
	return "file:///etc/passwd?state=x", nil
}

func TestOIDCLogin_NonAbsoluteAuthURLRefused(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)
	h.OIDC = &badURLSSO{fakeSSOService{providers: []*oidc.ProviderInstance{{Name: "gitea"}}}}

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/auth/oidc/gitea/login", nil)
	r.SetPathValue("provider", "gitea")
	h.OIDCLogin(w, r)

	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/login?error=sso_error" {
		t.Errorf("a non-absolute auth URL must redirect to sso_error, got %d %q", w.Code, w.Header().Get("Location"))
	}
}

// TestApplySSORole_LastAdminDemotionRefused pins the last-admin guard on the
// SSO role-sync path: an IdP claim demoting the ONLY enabled admin keeps the
// admin role instead of locking the instance out.
func TestApplySSORole_LastAdminDemotionRefused(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)
	admin := seedAdminUser(t, h) // the single enabled admin

	if err := h.applySSORole(context.Background(), admin, "user"); err != nil {
		t.Fatalf("applySSORole: %v", err)
	}
	var role string
	h.DB.QueryRow("SELECT role FROM users WHERE id = ?", admin.ID).Scan(&role)
	if role != "admin" {
		t.Errorf("the last enabled admin must keep the admin role, got %q", role)
	}
}

// TestApplySSORole_DemotionAllowedWithSecondAdmin: the guard only protects
// the LAST admin — with another enabled admin present, the IdP's demotion
// applies.
func TestApplySSORole_DemotionAllowedWithSecondAdmin(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)
	admin := seedAdminUser(t, h)
	if _, err := h.DB.Exec(
		`INSERT INTO users (username, email, password_hash, role, enabled) VALUES ('admin2', 'a2@e.com', 'x', 'admin', 1)`); err != nil {
		t.Fatalf("insert second admin: %v", err)
	}

	if err := h.applySSORole(context.Background(), admin, "user"); err != nil {
		t.Fatalf("applySSORole: %v", err)
	}
	var role string
	h.DB.QueryRow("SELECT role FROM users WHERE id = ?", admin.ID).Scan(&role)
	if role != "user" {
		t.Errorf("demotion must apply with a second admin present, got %q", role)
	}
	var count int
	h.DB.QueryRow("SELECT COUNT(*) FROM activity_logs WHERE action='sso_role_sync'").Scan(&count)
	if count != 1 {
		t.Errorf("expected 1 sso_role_sync activity log, got %d", count)
	}
}

// TestApplySSORole_PromotionApplied covers the user→admin direction.
func TestApplySSORole_PromotionApplied(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)
	uid := testutil.SeedTestUser(t, h.DB, "promotee", "p", "user", true)

	user := &models.User{ID: uid, Username: "promotee", Role: "user"}
	if err := h.applySSORole(context.Background(), user, "admin"); err != nil {
		t.Fatalf("applySSORole: %v", err)
	}
	var role string
	h.DB.QueryRow("SELECT role FROM users WHERE id = ?", uid).Scan(&role)
	if role != "admin" {
		t.Errorf("expected promotion to admin, got %q", role)
	}
}

func TestDeriveSSOUsername(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name        string
		preferred   string
		subject     string
		wantPrefix  string
		mustBeValid bool
	}{
		{name: "valid preferred", preferred: "alice", subject: "sub", wantPrefix: "alice"},
		{name: "needs sanitizing", preferred: "Alice.Doe_99", subject: "sub", wantPrefix: "alice.doe_99"},
		{name: "starts with digit gets prefix", preferred: "2fast", subject: "sub", wantPrefix: "u2fast"},
		{name: "empty preferred uses subject hash", preferred: "", subject: "", wantPrefix: "sso-"},
		{name: "invalid chars replaced", preferred: "a@b c", subject: "sub", wantPrefix: "a-b-c"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := deriveSSOUsername(tt.preferred, tt.subject)
			if len(got) < 3 || len(got) > 32 {
				t.Errorf("username %q length %d out of [3,32]", got, len(got))
			}
			if tt.wantPrefix != "" && len(got) < len(tt.wantPrefix) {
				t.Errorf("username %q shorter than prefix %q", got, tt.wantPrefix)
			}
		})
	}
}

func TestSplitName(t *testing.T) {
	t.Parallel()
	tests := []struct {
		in              string
		wantFirst, last string
	}{
		{"", "", ""},
		{"Alice", "Alice", ""},
		{"Alice Smith", "Alice", "Smith"},
		{"Alice Marie Smith", "Alice Marie", "Smith"},
		{"  John   Q   Public  ", "John Q", "Public"},
	}
	for _, tt := range tests {
		first, last := splitName(tt.in)
		if first != tt.wantFirst || last != tt.last {
			t.Errorf("splitName(%q) = (%q,%q), want (%q,%q)", tt.in, first, last, tt.wantFirst, tt.last)
		}
	}
}

func TestOidcCallbackURL(t *testing.T) {
	t.Parallel()
	r := httptest.NewRequest(http.MethodGet, "/auth/oidc/gitea/callback", nil)
	r.Host = "gozone.example.com"
	got := oidcCallbackURL("", r, "gitea")
	want := "http://gozone.example.com/auth/oidc/gitea/callback"
	if got != want {
		t.Errorf("oidcCallbackURL (derived) = %q, want %q", got, want)
	}

	// When external_url is set it is used verbatim as the base, ignoring the
	// client-controlled Host header (defense-in-depth, see server.external_url).
	got = oidcCallbackURL("https://dns.example.com", r, "gitea")
	want = "https://dns.example.com/auth/oidc/gitea/callback"
	if got != want {
		t.Errorf("oidcCallbackURL (external_url) = %q, want %q", got, want)
	}
}

func TestIssueSSOSessionSetsCookieAndLogs(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)
	h.Cfg.Server.JWTKey = []byte("test-jwt-signing-key-for-sso-test!")
	ctx := context.Background()
	user, err := h.DB.CreateExternalUser(ctx, "ssoalice", "ssoalice@example.com", "Alice", "", "user", "iss", "sub", bcrypt.MinCost)
	if err != nil {
		t.Fatalf("CreateExternalUser: %v", err)
	}
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	if err := h.issueSSOSession(w, r, user, "iss", ""); err != nil {
		t.Fatalf("issueSSOSession: %v", err)
	}
	cookieFound := false
	for _, c := range w.Result().Cookies() {
		if c.Name == constants.SessionCookieName {
			cookieFound = true
			if c.Value == "" {
				t.Error("session cookie value is empty")
			}
		}
	}
	if !cookieFound {
		t.Error("expected gozone_session cookie to be set")
	}
	var n int
	if err := h.DB.QueryRow("SELECT COUNT(*) FROM activity_logs WHERE action='sso_login'").Scan(&n); err != nil {
		t.Fatalf("count activity: %v", err)
	}
	if n != 1 {
		t.Errorf("expected 1 sso_login activity log, got %d", n)
	}
}

// TestIssueSSOSession_StoresHintServerSide verifies that an oversized IdP ID
// token (many realm roles/groups — bigger than the ~4 KiB browser cookie limit)
// is stored server-side keyed by the session ID instead of being dropped: the
// session cookie stays small, carries no id_token_hint claim, and the Logout
// handler can still retrieve the hint for RP-initiated logout.
func TestIssueSSOSession_StoresHintServerSide(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)
	h.Cfg.Server.JWTKey = []byte("test-jwt-signing-key-for-hint-store!")
	ctx := context.Background()
	user, err := h.DB.CreateExternalUser(ctx, "bigtoken", "bigtoken@example.com", "", "", "user", "iss", "sub", bcrypt.MinCost)
	if err != nil {
		t.Fatalf("CreateExternalUser: %v", err)
	}
	// A token payload well over the ~4 KiB cookie limit.
	hugeHint := "eyJhbGciOiJSUzI1NiJ9." + strings.Repeat("A", 8192) + ".sig"
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	if err := h.issueSSOSession(w, r, user, "iss", hugeHint); err != nil {
		t.Fatalf("issueSSOSession: %v", err)
	}
	var cookie *http.Cookie
	for _, c := range w.Result().Cookies() {
		if c.Name == constants.SessionCookieName {
			cookie = c
		}
	}
	if cookie == nil {
		t.Fatal("expected a session cookie")
	}
	// The cookie must stay far below the browser limit: the hint is never
	// embedded.
	if len(cookie.Value) >= 4000 {
		t.Errorf("session cookie %d bytes — hint leaked into the JWT", len(cookie.Value))
	}
	claims, err := middleware.ParseToken(cookie.Value, h.Cfg.Server.JWTKey)
	if err != nil {
		t.Fatalf("ParseToken: %v", err)
	}
	if claims.IDTokenHint != "" {
		t.Errorf("IDTokenHint must not be embedded, got %d bytes", len(claims.IDTokenHint))
	}
	if claims.AuthProvider != "iss" {
		t.Errorf("AuthProvider = %q, want iss", claims.AuthProvider)
	}
	// The full hint must be retrievable server-side via the sid.
	stored, err := h.DB.FindSSOIDToken(ctx, claims.SessionID)
	if err != nil {
		t.Fatalf("FindSSOIDToken: %v", err)
	}
	if stored != hugeHint {
		t.Errorf("stored hint = %d bytes, want the full %d-byte ID token", len(stored), len(hugeHint))
	}
}

func TestResolveSSOUser_ExistingLink(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)
	ctx := context.Background()
	user, err := h.DB.CreateExternalUser(ctx, "linked", "linked@example.com", "", "", "user",
		"https://idp.example.com", "sub-1", bcrypt.MinCost)
	if err != nil {
		t.Fatalf("CreateExternalUser: %v", err)
	}
	claims := &oidc.Claims{Issuer: "https://idp.example.com", Subject: "sub-1"}
	got, err := h.resolveSSOUser(ctx, claims)
	if err != nil {
		t.Fatalf("resolveSSOUser: %v", err)
	}
	if got.ID != user.ID {
		t.Errorf("expected existing linked user %d, got %d", user.ID, got.ID)
	}
}

func TestResolveSSOUser_NoProvisioning(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)
	h.Cfg.OIDC.AutoProvision = false
	ctx := context.Background()
	claims := &oidc.Claims{Issuer: "https://idp.example.com", Subject: "unknown"}
	_, err := h.resolveSSOUser(ctx, claims)
	if err == nil {
		t.Error("expected error when auto_provision disabled and no link")
	}
}

func TestResolveSSOUser_EmailLinkWithoutAutoProvision(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)
	h.Cfg.OIDC.AutoProvision = false
	ctx := context.Background()
	// Pre-create a local account whose verified email the IdP will assert.
	_, err := h.DB.ExecContext(ctx,
		`INSERT INTO users (username, email, password_hash, role, enabled) VALUES (?, ?, ?, ?, 1)`,
		"localuser", "local@example.com", "$2a$04$placeholderhashplaceholderhashplaceholderhashplaceholde", "user")
	if err != nil {
		t.Fatalf("insert local user: %v", err)
	}
	claims := &oidc.Claims{
		Issuer: "https://idp.example.com", Subject: "sub-new",
		Email: "local@example.com", EmailVerified: true,
	}
	got, err := h.resolveSSOUser(ctx, claims)
	if err != nil {
		t.Fatalf("resolveSSOUser with auto_provision=false and verified email: %v", err)
	}
	if got.Username != "localuser" || got.Email != "local@example.com" {
		t.Errorf("expected email-linked local account localuser, got %+v", got)
	}
	// The identity must now be linked so a subsequent login resolves by link.
	linked, err := h.DB.FindUserByExternalIdentity(ctx, claims.Issuer, claims.Subject)
	if err != nil {
		t.Fatalf("FindUserByExternalIdentity: %v", err)
	}
	if linked == nil || linked.ID != got.ID {
		t.Errorf("identity not linked to user %d: %+v", got.ID, linked)
	}
}

// TestLinkIdentity_ConflictRefused is the silent-takeover regression at the
// linking primitive: linkIdentity used to treat an insert-ignore no-op as
// success, so a conflicting (issuer, subject) — e.g. two first-logins racing
// to claim the same identity — left the loser acting for a user the identity
// does not map to. The conflict now fails the whole login.
func TestLinkIdentity_ConflictRefused(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)
	ctx := context.Background()

	a, err := h.DB.CreateExternalUser(ctx, "holder", "holder@example.com", "", "", "user", "https://idp.example.com", "sub-conflict", bcrypt.MinCost)
	if err != nil {
		t.Fatalf("CreateExternalUser A: %v", err)
	}
	b, err := h.DB.CreateExternalUser(ctx, "other", "other@example.com", "", "", "user", "https://idp.example.com", "sub-other", bcrypt.MinCost)
	if err != nil {
		t.Fatalf("CreateExternalUser B: %v", err)
	}

	// Re-linking the owner is idempotent (re-login path).
	if err := h.linkIdentity(ctx, a.ID, "https://idp.example.com", "sub-conflict"); err != nil {
		t.Fatalf("idempotent re-link of the owner: %v", err)
	}
	// A different user claiming the pair must fail the login.
	if err := h.linkIdentity(ctx, b.ID, "https://idp.example.com", "sub-conflict"); !errors.Is(err, database.ErrIdentityLinkedElsewhere) {
		t.Fatalf("a conflicting link must fail with ErrIdentityLinkedElsewhere, got %v", err)
	}
	// The identity must still map to A.
	linked, err := h.DB.FindUserByExternalIdentity(ctx, "https://idp.example.com", "sub-conflict")
	if err != nil || linked == nil || linked.ID != a.ID {
		t.Errorf("the identity must stay with its original owner, got %+v (err %v)", linked, err)
	}
}

func TestResolveSSOUser_UnverifiedEmailNoAutoProvision(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)
	h.Cfg.OIDC.AutoProvision = false
	ctx := context.Background()
	_, err := h.DB.ExecContext(ctx,
		`INSERT INTO users (username, email, password_hash, role, enabled) VALUES (?, ?, ?, ?, 1)`,
		"localuser2", "unverified@example.com", "$2a$04$placeholderhashplaceholderhashplaceholderhashplaceholde", "user")
	if err != nil {
		t.Fatalf("insert local user: %v", err)
	}
	// Email matches but the IdP does not assert it is verified: linking must
	// be refused (the email_verified gate is the takeover mitigation).
	claims := &oidc.Claims{
		Issuer: "https://idp.example.com", Subject: "sub-unverified",
		Email: "unverified@example.com", EmailVerified: false,
	}
	if _, err := h.resolveSSOUser(ctx, claims); err == nil {
		t.Error("expected error when email is unverified and auto_provision is disabled")
	}
	linked, err := h.DB.FindUserByExternalIdentity(ctx, claims.Issuer, claims.Subject)
	if err != nil {
		t.Fatalf("FindUserByExternalIdentity: %v", err)
	}
	if linked != nil {
		t.Errorf("unverified email must not create an identity link, got %+v", linked)
	}
}

// The oidc.allowed_email_domains filter gates every path that establishes a
// NEW SSO association: e-mail linking (privileged accounts — admin/operator —
// are never e-mail-linked) and auto-provisioning. Existing (issuer, subject)
// links are deliberately exempt — they were established under an earlier
// policy.
func TestResolveSSOUser_EmailLinkBlockedByDomainFilter(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)
	h.Cfg.OIDC.AutoProvision = false
	h.Cfg.OIDC.AllowedEmailDomains = []string{"corp.example.com"}
	ctx := context.Background()
	// Local admin whose e-mail also exists at a public IdP: the privilege
	// guard already refuses to e-mail-link an admin regardless of the
	// filter; the filter independently blocks the e-mail-link path for
	// non-privileged accounts whose domain is not allowed.
	_, err := h.DB.ExecContext(ctx,
		`INSERT INTO users (username, email, password_hash, role, enabled) VALUES (?, ?, ?, ?, 1)`,
		"adminvictim", "root@gmail.com", "$2a$04$placeholderhashplaceholderhashplaceholderhashplaceholde", "admin")
	if err != nil {
		t.Fatalf("insert local admin: %v", err)
	}
	claims := &oidc.Claims{
		Issuer: "https://idp.example.com", Subject: "sub-attacker",
		Email: "root@gmail.com", EmailVerified: true,
	}
	if _, err := h.resolveSSOUser(ctx, claims); err == nil {
		t.Fatal("expected error: gmail.com is not in allowed_email_domains, the e-mail link must be refused")
	}
	linked, err := h.DB.FindUserByExternalIdentity(ctx, claims.Issuer, claims.Subject)
	if err != nil {
		t.Fatalf("FindUserByExternalIdentity: %v", err)
	}
	if linked != nil {
		t.Errorf("refused domain must not create an identity link, got %+v", linked)
	}
}

func TestResolveSSOUser_EmailLinkAllowedDomain(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)
	h.Cfg.OIDC.AutoProvision = false
	h.Cfg.OIDC.AllowedEmailDomains = []string{"corp.example.com"}
	ctx := context.Background()
	_, err := h.DB.ExecContext(ctx,
		`INSERT INTO users (username, email, password_hash, role, enabled) VALUES (?, ?, ?, ?, 1)`,
		"corpuser", "victim@corp.example.com", "$2a$04$placeholderhashplaceholderhashplaceholderhashplaceholde", "user")
	if err != nil {
		t.Fatalf("insert local user: %v", err)
	}
	claims := &oidc.Claims{
		Issuer: "https://idp.example.com", Subject: "sub-corp",
		Email: "victim@corp.example.com", EmailVerified: true,
	}
	got, err := h.resolveSSOUser(ctx, claims)
	if err != nil {
		t.Fatalf("resolveSSOUser with allowed domain: %v", err)
	}
	if got.Username != "corpuser" {
		t.Errorf("expected the e-mail-linked corpuser, got %+v", got)
	}
}

func TestResolveSSOUser_ProvisionBlockedByDomainFilter(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)
	h.Cfg.OIDC.AutoProvision = true
	h.Cfg.OIDC.AllowedEmailDomains = []string{"corp.example.com"}
	ctx := context.Background()
	claims := &oidc.Claims{
		Issuer: "https://idp.example.com", Subject: "sub-random-gmail",
		Email: "random.person@gmail.com", EmailVerified: true,
	}
	if _, err := h.resolveSSOUser(ctx, claims); err == nil {
		t.Fatal("expected error: provisioning from a non-allowed domain must be refused")
	}
	var count int
	h.DB.QueryRowContext(ctx, "SELECT COUNT(*) FROM users").Scan(&count)
	if count != 0 {
		t.Errorf("no user must be provisioned, found %d", count)
	}
}

func TestResolveSSOUser_ProvisionWithoutEmailBlockedByFilter(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)
	h.Cfg.OIDC.AutoProvision = true
	h.Cfg.OIDC.AllowedEmailDomains = []string{"corp.example.com"}
	ctx := context.Background()
	// No e-mail claim: without the filter a synthesized sso+...@gozone.local
	// account would be created; under a filter there is no domain to match,
	// so provisioning is refused.
	claims := &oidc.Claims{Issuer: "https://idp.example.com", Subject: "sub-noemail"}
	if _, err := h.resolveSSOUser(ctx, claims); err == nil {
		t.Fatal("expected error: provisioning without an e-mail claim must be refused under a domain filter")
	}
	var count int
	h.DB.QueryRowContext(ctx, "SELECT COUNT(*) FROM users").Scan(&count)
	if count != 0 {
		t.Errorf("no user must be provisioned, found %d", count)
	}
}

func TestResolveSSOUser_ExistingLinkUnaffectedByDomainFilter(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)
	// The link predates the filter (or was created by an admin): its e-mail
	// domain is now outside the allowed list, but an (issuer, subject) link
	// is an explicit association and must keep working.
	h.Cfg.OIDC.AllowedEmailDomains = []string{"corp.example.com"}
	ctx := context.Background()
	user, err := h.DB.CreateExternalUser(ctx, "legacy", "legacy@gmail.com", "", "", "user",
		"https://idp.example.com", "sub-legacy", bcrypt.MinCost)
	if err != nil {
		t.Fatalf("CreateExternalUser: %v", err)
	}
	claims := &oidc.Claims{Issuer: "https://idp.example.com", Subject: "sub-legacy"}
	got, err := h.resolveSSOUser(ctx, claims)
	if err != nil {
		t.Fatalf("resolveSSOUser via existing link under a domain filter: %v", err)
	}
	if got.ID != user.ID {
		t.Errorf("expected existing linked user %d, got %d", user.ID, got.ID)
	}
}

// TestResolveSSOUser_ProvisionBlockedByUnverifiedEmailUnderFilter pins the
// e-mail verification gate on auto-provisioning when oidc.allowed_email_domains
// is set: an IdP-asserted address in a sanctioned domain must still carry
// email_verified=true unless the operator explicitly opts out via
// oidc.require_verified_email=false. Without that gate, an IdP account
// asserting an unverified address in the sanctioned domain would be
// auto-provisioned into it.
func TestResolveSSOUser_ProvisionBlockedByUnverifiedEmailUnderFilter(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name                 string
		requireVerifiedEmail bool
		emailVerified        bool
		wantErr              string
		wantProvisioned      bool
	}{
		{
			name:                 "unverified_email_refused_under_filter",
			requireVerifiedEmail: true,
			emailVerified:        false,
			wantErr:              "sso e-mail domain not allowed for auto-provisioning",
			wantProvisioned:      false,
		},
		{
			// Control (already green today): a verified e-mail in the allowed
			// domain provisions normally with the default role and identity link.
			name:                 "verified_email_provisioned_under_filter",
			requireVerifiedEmail: true,
			emailVerified:        true,
			wantProvisioned:      true,
		},
		{
			// Control (already green today): an explicit
			// require_verified_email=false opt-out trusts the IdP's unverified
			// e-mail claim for trusted IdPs that do not emit email_verified.
			name:                 "unverified_email_provisioned_when_require_verified_disabled",
			requireVerifiedEmail: false,
			emailVerified:        false,
			wantProvisioned:      true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newTestHandler(t)
			h.Cfg.OIDC.AutoProvision = true
			h.Cfg.OIDC.RequireVerifiedEmail = tc.requireVerifiedEmail
			h.Cfg.OIDC.AllowedEmailDomains = []string{"corp.example"}
			h.Cfg.OIDC.DefaultRole = "user"
			ctx := context.Background()
			claims := &oidc.Claims{
				Issuer:            "https://idp.example.com",
				Subject:           "sub-corp-provision",
				Email:             "mallory@corp.example",
				EmailVerified:     tc.emailVerified,
				PreferredUsername: "mallory",
				Name:              "Mallory Corp",
			}
			got, err := h.resolveSSOUser(ctx, claims)
			if tc.wantErr != "" {
				if err == nil {
					t.Errorf("expected error %q, got nil (provisioned user %+v)", tc.wantErr, got)
				} else if err.Error() != tc.wantErr {
					t.Errorf("expected error %q, got %q", tc.wantErr, err.Error())
				}
			} else if err != nil {
				t.Fatalf("resolveSSOUser: %v", err)
			}

			var userCount int
			if err := h.DB.QueryRowContext(ctx, "SELECT COUNT(*) FROM users").Scan(&userCount); err != nil {
				t.Fatalf("count users: %v", err)
			}
			var identityCount int
			if err := h.DB.QueryRowContext(ctx, "SELECT COUNT(*) FROM external_identities").Scan(&identityCount); err != nil {
				t.Fatalf("count external_identities: %v", err)
			}

			if !tc.wantProvisioned {
				if userCount != 0 {
					t.Errorf("no user must be provisioned for an unverified e-mail under a domain filter, found %d", userCount)
				}
				if identityCount != 0 {
					t.Errorf("no external identity row may be written when provisioning is refused, found %d", identityCount)
				}
				return
			}

			if got == nil {
				t.Fatal("expected a provisioned user, got nil")
			}
			if userCount != 1 {
				t.Errorf("expected exactly 1 provisioned user, got %d", userCount)
			}
			if got.Email != claims.Email || got.Username != "mallory" {
				t.Errorf("expected provisioned mallory@corp.example (mallory), got %+v", got)
			}
			if got.Role != "user" {
				t.Errorf("expected default role user, got %q", got.Role)
			}
			if identityCount != 1 {
				t.Errorf("expected 1 external identity row for the provisioned user, got %d", identityCount)
			}
			linked, err := h.DB.FindUserByExternalIdentity(ctx, claims.Issuer, claims.Subject)
			if err != nil {
				t.Fatalf("FindUserByExternalIdentity: %v", err)
			}
			if linked == nil || linked.ID != got.ID {
				t.Errorf("provisioned user must be linked to (issuer, subject), got %+v", linked)
			}
		})
	}
}

// TestResolveSSOUser_SynthesizedEmailProvisionWithoutFilter is the
// backward-compatibility control for the provisioning verification gate: with
// NO oidc.allowed_email_domains filter configured, an IdP that emits no e-mail
// claim still auto-provisions a synthesized sso+...@gozone.local account even
// when require_verified_email is true. The verification gate only tightens
// filtered provisioning; unfiltered provisioning stays byte-identical.
func TestResolveSSOUser_SynthesizedEmailProvisionWithoutFilter(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)
	h.Cfg.OIDC.AutoProvision = true
	h.Cfg.OIDC.RequireVerifiedEmail = true
	h.Cfg.OIDC.AllowedEmailDomains = nil
	h.Cfg.OIDC.DefaultRole = "user"
	ctx := context.Background()
	claims := &oidc.Claims{
		Issuer:            "https://idp.example.com",
		Subject:           "sub-no-email-unverified",
		Email:             "",
		EmailVerified:     false,
		PreferredUsername: "noemail",
		Name:              "No Email",
	}
	got, err := h.resolveSSOUser(ctx, claims)
	if err != nil {
		t.Fatalf("resolveSSOUser without filter and without e-mail claim: %v", err)
	}
	if !strings.HasPrefix(got.Email, "sso+") || !strings.HasSuffix(got.Email, "@gozone.local") {
		t.Errorf("expected synthesized sso+...@gozone.local e-mail, got %q", got.Email)
	}
	if got.Role != "user" {
		t.Errorf("expected default role user, got %q", got.Role)
	}
	var storedEmail string
	if err := h.DB.QueryRowContext(ctx, "SELECT email FROM users WHERE id = ?", got.ID).Scan(&storedEmail); err != nil {
		t.Fatalf("read stored e-mail: %v", err)
	}
	if storedEmail != got.Email {
		t.Errorf("persisted e-mail = %q, want %q", storedEmail, got.Email)
	}
	var identityRows int
	if err := h.DB.QueryRowContext(ctx,
		"SELECT COUNT(*) FROM external_identities WHERE user_id = ? AND issuer = ? AND subject = ?",
		got.ID, claims.Issuer, claims.Subject).Scan(&identityRows); err != nil {
		t.Fatalf("count external_identities: %v", err)
	}
	if identityRows != 1 {
		t.Errorf("expected 1 external identity row for the synthesized account, got %d", identityRows)
	}
}

// TestResolveSSOUser_UnverifiedEmailNoLinkUnderFilter pins the e-mail-link
// side of the combined policy (GREEN by design — the link branch already
// enforces both gates): with allowed_email_domains set, require_verified_email
// on (explicit) and auto_provision off, an unverified e-mail claim matching an
// existing ordinary local account in an allowed domain must neither link the
// identity nor create a user.
func TestResolveSSOUser_UnverifiedEmailNoLinkUnderFilter(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)
	h.Cfg.OIDC.AutoProvision = false
	h.Cfg.OIDC.RequireVerifiedEmail = true
	h.Cfg.OIDC.AllowedEmailDomains = []string{"corp.example"}
	ctx := context.Background()
	localID := insertReturnID(t, h.DB,
		`INSERT INTO users (username, email, password_hash, role, enabled) VALUES (?, ?, ?, ?, 1)`,
		"localcorp", "victim@corp.example", "$2a$04$placeholderhashplaceholderhashplaceholderhashplaceholde", "user")

	claims := &oidc.Claims{
		Issuer:            "https://idp.example.com",
		Subject:           "sub-unverified-link",
		Email:             "victim@corp.example",
		EmailVerified:     false,
		PreferredUsername: "attacker",
	}
	_, err := h.resolveSSOUser(ctx, claims)
	if err == nil {
		t.Fatal("expected error: unverified e-mail must not link and auto_provision is disabled")
	}
	if !strings.Contains(err.Error(), "no linked local account and auto_provision is disabled") {
		t.Errorf("expected the no-linked-account error, got %v", err)
	}
	linked, err := h.DB.FindUserByExternalIdentity(ctx, claims.Issuer, claims.Subject)
	if err != nil {
		t.Fatalf("FindUserByExternalIdentity: %v", err)
	}
	if linked != nil {
		t.Errorf("unverified e-mail must not link to the local account, got %+v", linked)
	}
	var identityRows int
	if err := h.DB.QueryRowContext(ctx,
		"SELECT COUNT(*) FROM external_identities WHERE user_id = ?", localID).Scan(&identityRows); err != nil {
		t.Fatalf("count external_identities: %v", err)
	}
	if identityRows != 0 {
		t.Errorf("local account must have no external identity rows, got %d", identityRows)
	}
	var userCount int
	if err := h.DB.QueryRowContext(ctx, "SELECT COUNT(*) FROM users").Scan(&userCount); err != nil {
		t.Fatalf("count users: %v", err)
	}
	if userCount != 1 {
		t.Errorf("no new user may be created (only the seeded local user), got %d users", userCount)
	}
}

// TestResolveSSOUser_UnverifiedEmailLinksWhenRequireVerifiedEmailFalse verifies
// that with oidc.require_verified_email=false, an existing local account is
// linked by email even when the IdP does not assert email_verified — the
// operator-opted-in path for trusted IdPs (e.g. Keycloak realms that do not
// emit email_verified). Also covers the auto_provision=true case where the
// unverified gate would otherwise cause an "account provisioning conflict".
func TestResolveSSOUser_UnverifiedEmailLinksWhenRequireVerifiedEmailFalse(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)
	h.Cfg.OIDC.AutoProvision = true // even with provisioning on, the email match must link, not conflict.
	h.Cfg.OIDC.RequireVerifiedEmail = false
	ctx := context.Background()
	_, err := h.DB.ExecContext(ctx,
		`INSERT INTO users (username, email, password_hash, role, enabled) VALUES (?, ?, ?, ?, 1)`,
		"localuser3", "match@example.com", "$2a$04$placeholderhashplaceholderhashplaceholderhashplaceholde", "user")
	if err != nil {
		t.Fatalf("insert local user: %v", err)
	}
	claims := &oidc.Claims{
		Issuer: "https://idp.example.com", Subject: "sub-unverified-trusted",
		Email: "match@example.com", EmailVerified: false,
	}
	got, err := h.resolveSSOUser(ctx, claims)
	if err != nil {
		t.Fatalf("resolveSSOUser with require_verified_email=false: %v", err)
	}
	if got.Email != "match@example.com" || got.Username != "localuser3" {
		t.Errorf("expected the existing local account, got %+v", got)
	}
	linked, err := h.DB.FindUserByExternalIdentity(ctx, claims.Issuer, claims.Subject)
	if err != nil {
		t.Fatalf("FindUserByExternalIdentity: %v", err)
	}
	if linked == nil || linked.ID != got.ID {
		t.Errorf("identity not linked to user %d: %+v", got.ID, linked)
	}
}

func TestResolveSSOUser_EmailLinkVerified(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)
	h.Cfg.OIDC.AutoProvision = true
	ctx := context.Background()
	// Pre-create a local-style user with a known email. Use a bcrypt hash so
	// it is a normal local account.
	_, err := h.DB.ExecContext(ctx,
		`INSERT INTO users (username, email, password_hash, role, enabled) VALUES (?, ?, ?, ?, 1)`,
		"localuser", "local@example.com", "$2a$04$placeholderhashplaceholderhashplaceholderhashplaceholde", "user")
	if err != nil {
		t.Fatalf("insert local user: %v", err)
	}
	claims := &oidc.Claims{
		Issuer: "https://idp.example.com", Subject: "sub-new",
		Email: "local@example.com", EmailVerified: true,
	}
	got, err := h.resolveSSOUser(ctx, claims)
	if err != nil {
		t.Fatalf("resolveSSOUser: %v", err)
	}
	if got.Email != "local@example.com" {
		t.Errorf("expected email-linked user, got %+v", got)
	}
	// Identity must now be linked.
	linked, err := h.DB.FindUserByExternalIdentity(ctx, claims.Issuer, claims.Subject)
	if err != nil {
		t.Fatalf("FindUserByExternalIdentity: %v", err)
	}
	if linked == nil || linked.ID != got.ID {
		t.Errorf("identity not linked: %+v", linked)
	}
}

// TestResolveSSOUser_AdminEmailNotLinked_AutoProvisionOff is the IdP-admin-
// takeover regression (auto_provision off): an IdP account asserting the
// VERIFIED email of a local ADMIN must never be linked to that admin. Email
// auto-linking must skip admin accounts and fall through to the same
// no-linked-account error as any unmatched identity; no external-identities
// row may be created for the admin.
func TestResolveSSOUser_AdminEmailNotLinked_AutoProvisionOff(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)
	h.Cfg.OIDC.AutoProvision = false
	ctx := context.Background()
	adminID := insertReturnID(t, h.DB,
		`INSERT INTO users (username, email, password_hash, role, enabled) VALUES (?, ?, ?, ?, 1)`,
		"rootadmin", "admin@example.com", "$2a$04$placeholderhashplaceholderhashplaceholderhashplaceholde", "admin")

	claims := &oidc.Claims{
		Issuer: "https://idp.example.com", Subject: "sub-admin-takeover",
		Email: "admin@example.com", EmailVerified: true,
	}
	if _, err := h.resolveSSOUser(ctx, claims); err == nil {
		t.Fatal("expected error: a verified admin email must not be SSO-linked (auto_provision off)")
	}
	linked, err := h.DB.FindUserByExternalIdentity(ctx, claims.Issuer, claims.Subject)
	if err != nil {
		t.Fatalf("FindUserByExternalIdentity: %v", err)
	}
	if linked != nil {
		t.Errorf("admin must not be linked via email auto-link, got %+v", linked)
	}
	var identityRows int
	if err := h.DB.QueryRowContext(ctx,
		"SELECT COUNT(*) FROM external_identities WHERE user_id = ?", adminID).Scan(&identityRows); err != nil {
		t.Fatalf("count external_identities: %v", err)
	}
	if identityRows != 0 {
		t.Errorf("admin account must have no external identity rows, got %d", identityRows)
	}
	// The admin row itself is untouched.
	var role string
	if err := h.DB.QueryRowContext(ctx, "SELECT role FROM users WHERE id = ?", adminID).Scan(&role); err != nil {
		t.Fatalf("read admin role: %v", err)
	}
	if role != "admin" {
		t.Errorf("admin role changed to %q", role)
	}
}

// TestResolveSSOUser_AdminEmailNotLinked_AutoProvisionOn is the same takeover
// regression with auto_provision on: skipping the admin email link falls
// through to CreateExternalUser, which hits the unique-email constraint and
// surfaces the provisioning-conflict error — a single clean failure instead
// of a silent admin takeover. No identity row, no second user.
func TestResolveSSOUser_AdminEmailNotLinked_AutoProvisionOn(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)
	h.Cfg.OIDC.AutoProvision = true
	h.Cfg.OIDC.DefaultRole = "user"
	ctx := context.Background()
	adminID := insertReturnID(t, h.DB,
		`INSERT INTO users (username, email, password_hash, role, enabled) VALUES (?, ?, ?, ?, 1)`,
		"rootadmin", "admin@example.com", "$2a$04$placeholderhashplaceholderhashplaceholderhashplaceholde", "admin")

	claims := &oidc.Claims{
		Issuer: "https://idp.example.com", Subject: "sub-admin-takeover",
		Email: "admin@example.com", EmailVerified: true,
		PreferredUsername: "attacker",
	}
	_, err := h.resolveSSOUser(ctx, claims)
	if err == nil {
		t.Fatal("expected error: a verified admin email must not be SSO-linked (auto_provision on)")
	}
	if !strings.Contains(err.Error(), "account provisioning conflict") {
		t.Errorf("expected the provisioning-conflict error, got %v", err)
	}
	linked, lerr := h.DB.FindUserByExternalIdentity(ctx, claims.Issuer, claims.Subject)
	if lerr != nil {
		t.Fatalf("FindUserByExternalIdentity: %v", lerr)
	}
	if linked != nil {
		t.Errorf("admin must not be linked via email auto-link, got %+v", linked)
	}
	var identityRows int
	if err := h.DB.QueryRowContext(ctx,
		"SELECT COUNT(*) FROM external_identities WHERE user_id = ?", adminID).Scan(&identityRows); err != nil {
		t.Fatalf("count external_identities: %v", err)
	}
	if identityRows != 0 {
		t.Errorf("admin account must have no external identity rows, got %d", identityRows)
	}
	var userCount int
	if err := h.DB.QueryRowContext(ctx,
		"SELECT COUNT(*) FROM users WHERE email = ?", claims.Email).Scan(&userCount); err != nil {
		t.Fatalf("count users by email: %v", err)
	}
	if userCount != 1 {
		t.Errorf("exactly one user with the admin email must exist, got %d", userCount)
	}
}

// TestResolveSSOUser_AlreadyLinkedAdminSucceeds pins the unaffected side of
// the guard: an admin whose (issuer, subject) identity was linked BEFORE (or
// by an operator) must keep resolving by that link — step 1 of resolution is
// not subject to the email-link admin guard.
func TestResolveSSOUser_AlreadyLinkedAdminSucceeds(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)
	h.Cfg.OIDC.AutoProvision = false // link resolution must not depend on provisioning
	ctx := context.Background()
	admin, err := h.DB.CreateExternalUser(ctx, "linkedadmin", "linkedadmin@example.com", "", "", "admin",
		"https://idp.example.com", "sub-linked-admin", bcrypt.MinCost)
	if err != nil {
		t.Fatalf("CreateExternalUser: %v", err)
	}
	claims := &oidc.Claims{Issuer: "https://idp.example.com", Subject: "sub-linked-admin"}
	got, err := h.resolveSSOUser(ctx, claims)
	if err != nil {
		t.Fatalf("resolveSSOUser for an already-linked admin: %v", err)
	}
	if got.ID != admin.ID {
		t.Errorf("expected the pre-linked admin %d, got %d", admin.ID, got.ID)
	}
	if got.Role != "admin" {
		t.Errorf("expected role admin, got %q", got.Role)
	}
}

// TestResolveSSOUser_OperatorEmailNotLinked_AutoProvisionOff extends the
// IdP-admin-takeover regression to OPERATOR accounts (advisory M1): an IdP
// asserting the VERIFIED e-mail of a local operator must never be linked to
// that operator. E-mail auto-linking must skip privileged accounts
// (admin/operator) and fall through to the same no-linked-account error as
// any unmatched identity; no external-identities row may be created for the
// operator.
func TestResolveSSOUser_OperatorEmailNotLinked_AutoProvisionOff(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)
	h.Cfg.OIDC.AutoProvision = false
	ctx := context.Background()
	opID := insertReturnID(t, h.DB,
		`INSERT INTO users (username, email, password_hash, role, enabled) VALUES (?, ?, ?, ?, 1)`,
		"localops", "ops@example.com", "$2a$04$placeholderhashplaceholderhashplaceholderhashplaceholde", "operator")

	claims := &oidc.Claims{
		Issuer: "https://idp.example.com", Subject: "sub-operator-takeover",
		Email: "ops@example.com", EmailVerified: true,
	}
	_, err := h.resolveSSOUser(ctx, claims)
	if err == nil {
		t.Fatal("expected error: a verified operator email must not be SSO-linked (auto_provision off)")
	}
	if !strings.Contains(err.Error(), "no linked local account and auto_provision is disabled") {
		t.Errorf("expected the no-linked-account fall-through error, got %v", err)
	}
	linked, err := h.DB.FindUserByExternalIdentity(ctx, claims.Issuer, claims.Subject)
	if err != nil {
		t.Fatalf("FindUserByExternalIdentity: %v", err)
	}
	if linked != nil {
		t.Errorf("operator must not be linked via email auto-link, got %+v", linked)
	}
	var identityRows int
	if err := h.DB.QueryRowContext(ctx,
		"SELECT COUNT(*) FROM external_identities WHERE user_id = ?", opID).Scan(&identityRows); err != nil {
		t.Fatalf("count external_identities: %v", err)
	}
	if identityRows != 0 {
		t.Errorf("operator account must have no external identity rows, got %d", identityRows)
	}
	// The operator row itself is untouched.
	var role string
	if err := h.DB.QueryRowContext(ctx, "SELECT role FROM users WHERE id = ?", opID).Scan(&role); err != nil {
		t.Fatalf("read operator role: %v", err)
	}
	if role != "operator" {
		t.Errorf("operator role changed to %q", role)
	}
}

// TestResolveSSOUser_OperatorEmailNotLinked_AutoProvisionOn is the same
// operator-takeover regression with auto_provision on: skipping the operator
// e-mail link falls through to CreateExternalUser, which hits the
// unique-email constraint and surfaces the provisioning-conflict error — a
// single clean failure instead of a silent operator takeover. No identity
// row, no second user.
func TestResolveSSOUser_OperatorEmailNotLinked_AutoProvisionOn(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)
	h.Cfg.OIDC.AutoProvision = true
	h.Cfg.OIDC.DefaultRole = "user"
	ctx := context.Background()
	opID := insertReturnID(t, h.DB,
		`INSERT INTO users (username, email, password_hash, role, enabled) VALUES (?, ?, ?, ?, 1)`,
		"localops", "ops@example.com", "$2a$04$placeholderhashplaceholderhashplaceholderhashplaceholde", "operator")

	claims := &oidc.Claims{
		Issuer: "https://idp.example.com", Subject: "sub-operator-takeover",
		Email: "ops@example.com", EmailVerified: true,
		PreferredUsername: "attacker",
	}
	_, err := h.resolveSSOUser(ctx, claims)
	if err == nil {
		t.Fatal("expected error: a verified operator email must not be SSO-linked (auto_provision on)")
	}
	if !strings.Contains(err.Error(), "account provisioning conflict") {
		t.Errorf("expected the provisioning-conflict error, got %v", err)
	}
	linked, lerr := h.DB.FindUserByExternalIdentity(ctx, claims.Issuer, claims.Subject)
	if lerr != nil {
		t.Fatalf("FindUserByExternalIdentity: %v", lerr)
	}
	if linked != nil {
		t.Errorf("operator must not be linked via email auto-link, got %+v", linked)
	}
	var identityRows int
	if err := h.DB.QueryRowContext(ctx,
		"SELECT COUNT(*) FROM external_identities WHERE user_id = ?", opID).Scan(&identityRows); err != nil {
		t.Fatalf("count external_identities: %v", err)
	}
	if identityRows != 0 {
		t.Errorf("operator account must have no external identity rows, got %d", identityRows)
	}
	var userCount int
	if err := h.DB.QueryRowContext(ctx,
		"SELECT COUNT(*) FROM users WHERE email = ?", claims.Email).Scan(&userCount); err != nil {
		t.Fatalf("count users by email: %v", err)
	}
	if userCount != 1 {
		t.Errorf("exactly one user with the operator email must exist, got %d", userCount)
	}
}

// TestResolveSSOUser_AlreadyLinkedOperatorSucceeds pins the unaffected side
// of the guard: an operator whose (issuer, subject) identity was linked
// BEFORE (or by an administrator) must keep resolving by that link — step 1
// of resolution is not subject to the e-mail-link privilege guard.
func TestResolveSSOUser_AlreadyLinkedOperatorSucceeds(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)
	h.Cfg.OIDC.AutoProvision = false // link resolution must not depend on provisioning
	ctx := context.Background()
	op, err := h.DB.CreateExternalUser(ctx, "linkedops", "linkedops@example.com", "", "", "operator",
		"https://idp.example.com", "sub-linked-ops", bcrypt.MinCost)
	if err != nil {
		t.Fatalf("CreateExternalUser: %v", err)
	}
	claims := &oidc.Claims{Issuer: "https://idp.example.com", Subject: "sub-linked-ops"}
	got, err := h.resolveSSOUser(ctx, claims)
	if err != nil {
		t.Fatalf("resolveSSOUser for an already-linked operator: %v", err)
	}
	if got.ID != op.ID {
		t.Errorf("expected the pre-linked operator %d, got %d", op.ID, got.ID)
	}
	if got.Role != "operator" {
		t.Errorf("expected role operator, got %q", got.Role)
	}
}

func TestResolveSSOUser_ProvisionNew(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)
	h.Cfg.OIDC.AutoProvision = true
	h.Cfg.OIDC.DefaultRole = "user"
	ctx := context.Background()
	claims := &oidc.Claims{
		Issuer: "https://idp.example.com", Subject: "sub-prov",
		Email: "new@example.com", EmailVerified: false,
		PreferredUsername: "newbie", Name: "New Bie",
	}
	got, err := h.resolveSSOUser(ctx, claims)
	if err != nil {
		t.Fatalf("resolveSSOUser: %v", err)
	}
	if got.Username != "newbie" {
		t.Errorf("expected username newbie, got %q", got.Username)
	}
	if got.Role != "user" {
		t.Errorf("expected role user, got %q", got.Role)
	}
	if got.FirstName != "New" || got.LastName != "Bie" {
		t.Errorf("expected New/Bie, got %q/%q", got.FirstName, got.LastName)
	}
}

// TestResolveSSOUser_ProvisionedHashUsesConfiguredBcryptCost proves the F1
// plumb-through: the OIDC provisioning path passes h.Cfg.Auth.BcryptCost to
// CreateExternalUser, so the stored placeholder hash is a valid bcrypt hash
// at the configured cost — a login compare against it runs in the same
// timing band as a real local account (no enumeration via compare time).
func TestResolveSSOUser_ProvisionedHashUsesConfiguredBcryptCost(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)
	h.Cfg.OIDC.AutoProvision = true
	h.Cfg.Auth.BcryptCost = 7 // distinctive: neither the bcrypt default nor MinCost
	ctx := context.Background()
	claims := &oidc.Claims{
		Issuer: "https://idp.example.com", Subject: "sub-cost",
		Email: "cost@example.com", EmailVerified: false,
		PreferredUsername: "costuser",
	}
	got, err := h.resolveSSOUser(ctx, claims)
	if err != nil {
		t.Fatalf("resolveSSOUser: %v", err)
	}
	var hash string
	if err := h.DB.QueryRowContext(ctx, "SELECT password_hash FROM users WHERE id = ?", got.ID).Scan(&hash); err != nil {
		t.Fatalf("read stored hash: %v", err)
	}
	cost, err := bcrypt.Cost([]byte(hash))
	if err != nil {
		t.Fatalf("stored hash must be valid bcrypt (parseable cost), got error: %v", err)
	}
	if cost != 7 {
		t.Errorf("stored hash cost = %d, want 7 (h.Cfg.Auth.BcryptCost plumb-through)", cost)
	}
}

func TestOIDCCallback_FullFlowProvisionsAndRedirects(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)
	h.Cfg.Server.JWTKey = []byte("test-jwt-signing-key-for-sso-flow!")
	h.Cfg.OIDC.AutoProvision = true
	h.Cfg.OIDC.DefaultRole = "user"
	h.OIDC = &fakeSSOService{
		providers: []*oidc.ProviderInstance{{Name: "gitea", DisplayName: "Gitea", Icon: "gitea"}},
		claims: &oidc.Claims{
			Issuer: "https://gitea.example.com", Subject: "gitea-sub-1",
			Email: "flow@example.com", EmailVerified: true,
			PreferredUsername: "flowuser", Name: "Flow User",
		},
	}
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet,
		"/auth/oidc/gitea/callback?code=abc&state=xyz", nil)
	r.SetPathValue("provider", "gitea")
	r.Host = "gozone.test"
	r.AddCookie(&http.Cookie{Name: constants.OIDCStateCookieName, Value: stateBindValue("xyz")})
	h.OIDCCallback(w, r)

	if w.Code != http.StatusSeeOther {
		t.Fatalf("expected 303, got %d", w.Code)
	}
	if loc := w.Header().Get("Location"); loc != "/dashboard" {
		t.Errorf("expected redirect to /dashboard, got %q", loc)
	}
	// Session cookie set.
	cookieFound := false
	for _, c := range w.Result().Cookies() {
		if c.Name == constants.SessionCookieName {
			cookieFound = true
		}
	}
	if !cookieFound {
		t.Error("expected gozone_session cookie after SSO callback")
	}
	// User provisioned.
	var n int
	if err := h.DB.QueryRow("SELECT COUNT(*) FROM users WHERE username='flowuser'").Scan(&n); err != nil {
		t.Fatalf("count: %v", err)
	}
	if n != 1 {
		t.Errorf("expected provisioned user flowuser, got count %d", n)
	}
}

// TestOIDCCallback_ProvisionFieldLengthLimit pins the 255-BYTE ceiling on the
// free-form fields the SSO provisioning path copies from IdP claims into the
// users row: first_name/last_name (split out of claims.Name) and email
// (claims.Email). An oversized value must refuse provisioning with the same
// generic sso_error redirect as every other provisioning failure — no users
// row, no external_identities row, and no validation detail in the redirect.
// The limit is BYTE-based (len): a 130-rune name of 'é' is 260 bytes and must
// be refused even though it fits any rune-based 255 limit.
func TestOIDCCallback_ProvisionFieldLengthLimit(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name   string
		claims *oidc.Claims
	}{
		{
			// A single-word name lands entirely in the first-name part
			// (splitName): 260 bytes > 255.
			name: "oversized_first_name_from_claims_name",
			claims: &oidc.Claims{
				Issuer: "https://gitea.example.com", Subject: "gitea-sub-big-first",
				Email: "bigfirst@example.com", EmailVerified: true,
				PreferredUsername: "bigfirst",
				Name:              strings.Repeat("é", 130),
			},
		},
		{
			// "Bob <256 x's>" splits into first "Bob" and a 256-byte last
			// part.
			name: "oversized_last_name_from_claims_name",
			claims: &oidc.Claims{
				Issuer: "https://gitea.example.com", Subject: "gitea-sub-big-last",
				Email: "biglast@example.com", EmailVerified: true,
				PreferredUsername: "biglast",
				Name:              "Bob " + strings.Repeat("x", 256),
			},
		},
		{
			// 250 + len("@x.com") = 256 bytes.
			name: "oversized_email_from_claims",
			claims: &oidc.Claims{
				Issuer: "https://gitea.example.com", Subject: "gitea-sub-big-email",
				Email:             strings.Repeat("a", 250) + "@x.com",
				EmailVerified:     true,
				PreferredUsername: "bigemail",
				Name:              "Big Email",
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newTestHandler(t)
			h.Cfg.Server.JWTKey = []byte("test-jwt-signing-key-for-sso-flow!")
			h.Cfg.OIDC.AutoProvision = true
			h.Cfg.OIDC.DefaultRole = "user"
			h.OIDC = &fakeSSOService{
				providers: []*oidc.ProviderInstance{{Name: "gitea", DisplayName: "Gitea", Icon: "gitea"}},
				claims:    tc.claims,
			}
			w := httptest.NewRecorder()
			r := httptest.NewRequest(http.MethodGet,
				"/auth/oidc/gitea/callback?code=abc&state=xyz", nil)
			r.SetPathValue("provider", "gitea")
			r.Host = "gozone.test"
			r.AddCookie(&http.Cookie{Name: constants.OIDCStateCookieName, Value: stateBindValue("xyz")})
			h.OIDCCallback(w, r)

			if w.Code != http.StatusSeeOther {
				t.Fatalf("%s: expected 303, got %d", tc.name, w.Code)
			}
			if loc := w.Header().Get("Location"); loc != "/login?error=sso_error" {
				t.Errorf("%s: expected the generic SSO error redirect /login?error=sso_error, got %q", tc.name, loc)
			}
			var n int
			if err := h.DB.QueryRow("SELECT COUNT(*) FROM users").Scan(&n); err != nil {
				t.Fatalf("count users: %v", err)
			}
			if n != 0 {
				t.Errorf("%s: no users row may be provisioned from oversized claims, got %d", tc.name, n)
			}
			if err := h.DB.QueryRow("SELECT COUNT(*) FROM external_identities").Scan(&n); err != nil {
				t.Fatalf("count external_identities: %v", err)
			}
			if n != 0 {
				t.Errorf("%s: no external_identities row may be written for oversized claims, got %d", tc.name, n)
			}
		})
	}
}

// TestOIDCCallback_ManuallyLockedAccountDenied is the SSO lock bypass
// regression: an admin-frozen account used to reconnect in one click, because
// the callback only checked `enabled` — and the freshly minted token carried
// an iat newer than tokens_valid_after, so the bulk-session revocation done by
// the lock was moot. The manual lock must now be enforced (fail closed) like
// the local Login path.
func TestOIDCCallback_ManuallyLockedAccountDenied(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)
	h.Cfg.Server.JWTKey = []byte("test-jwt-signing-key-for-sso-flow!")
	h.Cfg.OIDC.AutoProvision = false
	h.OIDC = &fakeSSOService{
		providers: []*oidc.ProviderInstance{{Name: "gitea", DisplayName: "Gitea", Icon: "gitea"}},
		claims: &oidc.Claims{
			Issuer: "https://gitea.example.com", Subject: "gitea-locked-sub",
			// Matches the seeded account's email so resolution links to it
			// (email-link path) rather than provisioning a fresh user.
			Email: "lockeduser@test.local", EmailVerified: true,
			PreferredUsername: "lockeduser",
		},
	}

	// Pre-link a local account that is enabled but manually locked.
	uid := testutil.SeedTestUser(t, h.DB, "lockeduser", "Irrelevant1!", "user", true)
	h.DB.Exec("UPDATE users SET manual_lock_until = ? WHERE id = ?",
		time.Now().Add(time.Hour).UTC(), uid)

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet,
		"/auth/oidc/gitea/callback?code=abc&state=xyz", nil)
	r.SetPathValue("provider", "gitea")
	r.Host = "gozone.test"
	r.AddCookie(&http.Cookie{Name: constants.OIDCStateCookieName, Value: stateBindValue("xyz")})
	h.OIDCCallback(w, r)

	if w.Code != http.StatusSeeOther {
		t.Fatalf("expected 303, got %d", w.Code)
	}
	if loc := w.Header().Get("Location"); loc == "/dashboard" {
		t.Error("a manually locked account must not reach /dashboard via SSO")
	}
	for _, c := range w.Result().Cookies() {
		if c.Name == constants.SessionCookieName && c.Value != "" {
			t.Error("no session cookie must be issued for a manually locked account")
		}
	}

	// Control: once the lock expires, the same flow logs in again.
	h.DB.Exec("UPDATE users SET manual_lock_until = NULL WHERE id = ?", uid)
	w2 := httptest.NewRecorder()
	r2 := httptest.NewRequest(http.MethodGet,
		"/auth/oidc/gitea/callback?code=abc&state=xyz", nil)
	r2.SetPathValue("provider", "gitea")
	r2.Host = "gozone.test"
	r2.AddCookie(&http.Cookie{Name: constants.OIDCStateCookieName, Value: stateBindValue("xyz")})
	h.OIDCCallback(w2, r2)
	if loc := w2.Header().Get("Location"); loc != "/dashboard" {
		t.Errorf("expected redirect to /dashboard once the lock expired, got %q", loc)
	}
}

// TestOIDCLogin_SetsStateBindCookie verifies the browser-binding cookie of
// the login-CSRF defence: starting the flow must set a short-lived HttpOnly
// cookie holding SHA-256(state), scoped to the SSO routes.
func TestOIDCLogin_SetsStateBindCookie(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)
	h.OIDC = &fakeSSOService{
		providers: []*oidc.ProviderInstance{{Name: "gitea", DisplayName: "Gitea", Icon: "gitea"}},
	}

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/auth/oidc/gitea/login", nil)
	r.SetPathValue("provider", "gitea")
	r.Host = "gozone.test"
	h.OIDCLogin(w, r)

	if w.Code != http.StatusSeeOther {
		t.Fatalf("expected 303, got %d", w.Code)
	}
	var bind *http.Cookie
	for _, c := range w.Result().Cookies() {
		if c.Name == constants.OIDCStateCookieName {
			bind = c
		}
	}
	if bind == nil {
		t.Fatal("expected the state-binding cookie to be set at flow start")
	}
	if bind.Value != stateBindValue("fixed-state") {
		t.Errorf("cookie value = %q, want SHA-256(state) = %q", bind.Value, stateBindValue("fixed-state"))
	}
	if !bind.HttpOnly {
		t.Error("state-binding cookie must be HttpOnly")
	}
	if bind.SameSite != http.SameSiteLaxMode {
		t.Errorf("SameSite = %v, want Lax (the IdP redirect back is a cross-site top-level GET)", bind.SameSite)
	}
	if bind.Path != "/auth/oidc" {
		t.Errorf("Path = %q, want it scoped to the SSO routes", bind.Path)
	}
	if bind.MaxAge <= 0 || bind.MaxAge > 600 {
		t.Errorf("MaxAge = %d, want a short-lived value (≤ the 10-minute state TTL)", bind.MaxAge)
	}
}

// TestOIDCCallback_StateCookieMismatchDenied is the login-CSRF regression:
// the encrypted state proves only that SOME flow started — an attacker can
// mint a perfectly valid state and code themselves and hand the victim their
// own callback URL, logging the victim into the attacker's account. The
// browser-binding cookie must fail the injected callback (missing cookie,
// and mismatched state alike).
func TestOIDCCallback_StateCookieMismatchDenied(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)
	h.Cfg.Server.JWTKey = []byte("test-jwt-signing-key-for-sso-flow!")
	h.Cfg.OIDC.AutoProvision = true
	h.OIDC = &fakeSSOService{
		providers: []*oidc.ProviderInstance{{Name: "gitea", DisplayName: "Gitea", Icon: "gitea"}},
		claims: &oidc.Claims{
			Issuer: "https://gitea.example.com", Subject: "attacker-sub",
			Email: "attacker@example.com", EmailVerified: true,
			PreferredUsername: "attacker",
		},
	}

	do := func(cookie *http.Cookie) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodGet,
			"/auth/oidc/gitea/callback?code=attacker-code&state=attacker-state", nil)
		r.SetPathValue("provider", "gitea")
		r.Host = "gozone.test"
		if cookie != nil {
			r.AddCookie(cookie)
		}
		h.OIDCCallback(w, r)
		return w
	}

	// No binding cookie at all (victim never started a flow).
	if w := do(nil); w.Header().Get("Location") == "/dashboard" {
		t.Error("callback without the state-binding cookie must be denied")
	}
	// A binding cookie for a DIFFERENT state (victim started their own flow;
	// the attacker injects theirs).
	victimCookie := &http.Cookie{Name: constants.OIDCStateCookieName, Value: stateBindValue("victim-state")}
	if w := do(victimCookie); w.Header().Get("Location") == "/dashboard" {
		t.Error("callback whose state does not match the binding cookie must be denied")
	}
	// Control: matching cookie completes the flow.
	matchCookie := &http.Cookie{Name: constants.OIDCStateCookieName, Value: stateBindValue("attacker-state")}
	if w := do(matchCookie); w.Header().Get("Location") != "/dashboard" {
		t.Errorf("matching state/binding must complete the flow, got %q", w.Header().Get("Location"))
	}
}

func TestLoginPageRendersSSOProviders(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)
	h.OIDC = &fakeSSOService{providers: []*oidc.ProviderInstance{
		{Name: "gitea", DisplayName: "Gitea", Icon: "gitea"},
	}}
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/login", nil)
	h.LoginPage(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Code)
	}
}

// rawClaim builds a single-key raw claim map for OIDC claims used in tests.
func rawClaim(key string, values ...string) map[string]json.RawMessage {
	arr := make([]string, len(values))
	for i, v := range values {
		arr[i] = "\"" + v + "\""
	}
	body := "[" + strings.Join(arr, ",") + "]"
	return map[string]json.RawMessage{key: json.RawMessage(body)}
}

func TestResolveSSOUser_RoleMappingPromotesToAdmin(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)
	h.Cfg.OIDC.AutoProvision = true
	h.Cfg.OIDC.DefaultRole = "user"
	h.Cfg.OIDC.RoleClaim = "groups"
	h.Cfg.OIDC.AdminRoleValues = []string{"admins", "super-admins"}
	ctx := context.Background()
	claims := &oidc.Claims{
		Issuer: "https://idp.example.com", Subject: "sub-role",
		Email: "role@example.com", EmailVerified: false,
		PreferredUsername: "roleuser",
		Raw:               rawClaim("groups", "devs", "admins"),
	}
	user, err := h.resolveSSOUser(ctx, claims)
	if err != nil {
		t.Fatalf("resolveSSOUser: %v", err)
	}
	if user.Role != "admin" {
		t.Errorf("expected admin role from group mapping, got %q", user.Role)
	}
}

func TestResolveSSOUser_RoleMappingDefaultWhenNoMatch(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)
	h.Cfg.OIDC.AutoProvision = true
	h.Cfg.OIDC.DefaultRole = "user"
	h.Cfg.OIDC.RoleClaim = "groups"
	h.Cfg.OIDC.AdminRoleValues = []string{"admins"}
	ctx := context.Background()
	claims := &oidc.Claims{
		Issuer: "https://idp.example.com", Subject: "sub-role2",
		Email: "role2@example.com", EmailVerified: false,
		PreferredUsername: "roleuser2",
		Raw:               rawClaim("groups", "devs"),
	}
	user, err := h.resolveSSOUser(ctx, claims)
	if err != nil {
		t.Fatalf("resolveSSOUser: %v", err)
	}
	if user.Role != "user" {
		t.Errorf("expected user role, got %q", user.Role)
	}
}

func TestResolveSSOUser_ExistingUserRoleSync(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)
	h.Cfg.OIDC.AutoProvision = true
	h.Cfg.OIDC.RoleClaim = "groups"
	h.Cfg.OIDC.AdminRoleValues = []string{"admins"}
	ctx := context.Background()
	// Provision a user first as a regular user.
	first, err := h.DB.CreateExternalUser(ctx, "syncer", "sync@example.com", "", "", "user",
		"https://idp.example.com", "sub-sync", bcrypt.MinCost)
	if err != nil {
		t.Fatalf("first provision: %v", err)
	}
	if first.Role != "user" {
		t.Fatalf("setup: expected user, got %q", first.Role)
	}
	// Second login with an admin-group claim must promote the existing user.
	claims := &oidc.Claims{
		Issuer: "https://idp.example.com", Subject: "sub-sync",
		Raw: rawClaim("groups", "admins"),
	}
	got, err := h.resolveSSOUser(ctx, claims)
	if err != nil {
		t.Fatalf("resolveSSOUser: %v", err)
	}
	if got.ID != first.ID {
		t.Fatalf("expected same user %d, got %d", first.ID, got.ID)
	}
	if got.Role != "admin" {
		t.Errorf("expected promoted role admin, got %q", got.Role)
	}
	// Persisted in DB too.
	var role string
	if err := h.DB.QueryRow("SELECT role FROM users WHERE id = ?", first.ID).Scan(&role); err != nil {
		t.Fatalf("read role: %v", err)
	}
	if role != "admin" {
		t.Errorf("expected persisted role admin, got %q", role)
	}
}

func TestResolveSSOUser_RoleMappingPromotesToOperator(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)
	h.Cfg.OIDC.AutoProvision = true
	h.Cfg.OIDC.DefaultRole = "user"
	h.Cfg.OIDC.RoleClaim = "groups"
	h.Cfg.OIDC.OperatorRoleValues = []string{"dns-operators"}
	ctx := context.Background()
	claims := &oidc.Claims{
		Issuer: "https://idp.example.com", Subject: "sub-op-role",
		Email: "oprole@example.com", EmailVerified: false,
		PreferredUsername: "oproleuser",
		Raw:               rawClaim("groups", "devs", "dns-operators"),
	}
	user, err := h.resolveSSOUser(ctx, claims)
	if err != nil {
		t.Fatalf("resolveSSOUser: %v", err)
	}
	if user.Role != "operator" {
		t.Errorf("expected operator role from claim mapping, got %q", user.Role)
	}
}

func TestResolveSSOUser_AdminWinsOverOperator(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)
	h.Cfg.OIDC.AutoProvision = true
	h.Cfg.OIDC.DefaultRole = "user"
	h.Cfg.OIDC.RoleClaim = "groups"
	h.Cfg.OIDC.AdminRoleValues = []string{"admins"}
	h.Cfg.OIDC.OperatorRoleValues = []string{"dns-operators"}
	ctx := context.Background()
	claims := &oidc.Claims{
		Issuer: "https://idp.example.com", Subject: "sub-both-roles",
		Email: "both@example.com", EmailVerified: false,
		PreferredUsername: "bothuser",
		Raw:               rawClaim("groups", "dns-operators", "admins"),
	}
	user, err := h.resolveSSOUser(ctx, claims)
	if err != nil {
		t.Fatalf("resolveSSOUser: %v", err)
	}
	if user.Role != "admin" {
		t.Errorf("expected admin to win over operator on overlap, got %q", user.Role)
	}
}

func TestResolveSSOUser_ExistingOperatorNotDemoted(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)
	h.Cfg.OIDC.AutoProvision = true
	h.Cfg.OIDC.DefaultRole = "user"
	h.Cfg.OIDC.RoleClaim = "groups"
	h.Cfg.OIDC.OperatorRoleValues = []string{"dns-operators"}
	ctx := context.Background()
	// Provision a user first with the operator role.
	first, err := h.DB.CreateExternalUser(ctx, "opuser", "op@example.com", "", "", "operator",
		"https://idp.example.com", "sub-op", bcrypt.MinCost)
	if err != nil {
		t.Fatalf("first provision: %v", err)
	}
	if first.Role != "operator" {
		t.Fatalf("setup: expected operator, got %q", first.Role)
	}
	// Second login with an operator-group claim must keep the operator role.
	claims := &oidc.Claims{
		Issuer: "https://idp.example.com", Subject: "sub-op",
		Raw: rawClaim("groups", "dns-operators"),
	}
	got, err := h.resolveSSOUser(ctx, claims)
	if err != nil {
		t.Fatalf("resolveSSOUser: %v", err)
	}
	if got.ID != first.ID {
		t.Fatalf("expected same user %d, got %d", first.ID, got.ID)
	}
	if got.Role != "operator" {
		t.Errorf("expected operator role preserved, got %q", got.Role)
	}
	// Persisted in DB too.
	var role string
	if err := h.DB.QueryRow("SELECT role FROM users WHERE id = ?", first.ID).Scan(&role); err != nil {
		t.Fatalf("read role: %v", err)
	}
	if role != "operator" {
		t.Errorf("expected persisted role operator, got %q", role)
	}
}

func TestResolveSSOUser_GroupMappingAddsMembership(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)
	h.Cfg.OIDC.AutoProvision = true
	h.Cfg.OIDC.GroupClaim = "groups"
	h.Cfg.OIDC.GroupMapping = map[string]string{"dev-team": "developers"}
	ctx := context.Background()
	// Pre-create the target zone group.
	gid := insertReturnID(t, h.DB,
		"INSERT INTO zone_groups (name, description) VALUES (?, ?)", "developers", "")

	claims := &oidc.Claims{
		Issuer: "https://idp.example.com", Subject: "sub-grp",
		Email: "grp@example.com", EmailVerified: false,
		PreferredUsername: "grpuser",
		Raw:               rawClaim("groups", "dev-team", "unmapped"),
	}
	user, err := h.resolveSSOUser(ctx, claims)
	if err != nil {
		t.Fatalf("resolveSSOUser: %v", err)
	}
	var n int
	if err := h.DB.QueryRow(
		"SELECT COUNT(*) FROM zone_group_members WHERE group_id = ? AND user_id = ?",
		gid, user.ID).Scan(&n); err != nil {
		t.Fatalf("count members: %v", err)
	}
	if n != 1 {
		t.Errorf("expected 1 membership, got %d", n)
	}

	// The new membership must be audited: exactly one sso_group_sync row,
	// keyed to the provisioned user, naming the GoZone group.
	var auditN int
	if err := h.DB.QueryRow(
		"SELECT COUNT(*) FROM activity_logs WHERE action = 'sso_group_sync' AND user_id = ?",
		user.ID).Scan(&auditN); err != nil {
		t.Fatalf("count sso_group_sync rows: %v", err)
	}
	if auditN != 1 {
		t.Errorf("expected exactly 1 sso_group_sync audit row, got %d", auditN)
	}
	var details string
	if err := h.DB.QueryRow(
		"SELECT details FROM activity_logs WHERE action = 'sso_group_sync' AND user_id = ?",
		user.ID).Scan(&details); err != nil {
		t.Fatalf("read sso_group_sync details: %v", err)
	}
	if !strings.Contains(details, "developers") {
		t.Errorf("expected audit details to contain group name %q, got %q", "developers", details)
	}

	// Re-login (same issuer/subject → same user): the membership is not new,
	// so no second audit row may appear.
	if _, err := h.resolveSSOUser(ctx, claims); err != nil {
		t.Fatalf("re-login resolveSSOUser: %v", err)
	}
	if err := h.DB.QueryRow(
		"SELECT COUNT(*) FROM zone_group_members WHERE group_id = ? AND user_id = ?",
		gid, user.ID).Scan(&n); err != nil {
		t.Fatalf("count members after re-login: %v", err)
	}
	if n != 1 {
		t.Errorf("expected membership count to stay 1 after re-login, got %d", n)
	}
	if err := h.DB.QueryRow(
		"SELECT COUNT(*) FROM activity_logs WHERE action = 'sso_group_sync' AND user_id = ?",
		user.ID).Scan(&auditN); err != nil {
		t.Fatalf("count sso_group_sync rows after re-login: %v", err)
	}
	if auditN != 1 {
		t.Errorf("expected sso_group_sync audit rows to stay 1 after re-login (no duplicate), got %d", auditN)
	}
}

func TestResolveSSOUser_GroupMappingSkipsMissingGroup(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)
	h.Cfg.OIDC.AutoProvision = true
	h.Cfg.OIDC.GroupClaim = "groups"
	h.Cfg.OIDC.GroupMapping = map[string]string{"dev-team": "does-not-exist"}
	ctx := context.Background()
	claims := &oidc.Claims{
		Issuer: "https://idp.example.com", Subject: "sub-grp2",
		Email: "grp2@example.com", EmailVerified: false,
		PreferredUsername: "grpuser2",
		Raw:               rawClaim("groups", "dev-team"),
	}
	if _, err := h.resolveSSOUser(ctx, claims); err != nil {
		t.Fatalf("resolveSSOUser should not fail when target group missing: %v", err)
	}

	// No membership was created, so no sso_group_sync audit row may exist.
	var auditN int
	if err := h.DB.QueryRow(
		"SELECT COUNT(*) FROM activity_logs WHERE action = 'sso_group_sync'").Scan(&auditN); err != nil {
		t.Fatalf("count sso_group_sync rows: %v", err)
	}
	if auditN != 0 {
		t.Errorf("expected 0 sso_group_sync audit rows when target group missing, got %d", auditN)
	}
}

// TestSyncGroups_AuditFailureRollsBackMembership guards the atomicity of the
// SSO group sync: the membership INSERT and its sso_group_sync audit row run
// in the same transaction, so a failure to write the audit trail must roll
// the membership back — a membership can never commit without an audit entry.
func TestSyncGroups_AuditFailureRollsBackMembership(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)
	h.Cfg.OIDC.AutoProvision = true
	h.Cfg.OIDC.GroupClaim = "groups"
	h.Cfg.OIDC.GroupMapping = map[string]string{"dev-team": "developers"}
	ctx := context.Background()
	gid := insertReturnID(t, h.DB,
		"INSERT INTO zone_groups (name, description) VALUES (?, ?)", "developers", "")

	// Provision the user FIRST (no group claim yet, so no group sync runs and
	// the provisioning audit write succeeds against the intact table).
	provisionClaims := &oidc.Claims{
		Issuer: "https://idp.example.com", Subject: "sub-grp3",
		Email: "grp3@example.com", EmailVerified: false,
		PreferredUsername: "grpuser3",
	}
	if _, err := h.resolveSSOUser(ctx, provisionClaims); err != nil {
		t.Fatalf("provision resolveSSOUser: %v", err)
	}

	// Force every activity_logs INSERT to fail.
	if _, err := h.DB.Exec("DROP TABLE activity_logs"); err != nil {
		t.Fatalf("drop activity_logs: %v", err)
	}

	// Re-login with the group claim: the membership INSERT and its
	// sso_group_sync audit row share one transaction, so the failed audit
	// write must roll the membership back.
	claims := &oidc.Claims{
		Issuer: "https://idp.example.com", Subject: "sub-grp3",
		Email: "grp3@example.com", EmailVerified: false,
		PreferredUsername: "grpuser3",
		Raw:               rawClaim("groups", "dev-team"),
	}
	if _, err := h.resolveSSOUser(ctx, claims); err == nil {
		t.Fatal("expected resolveSSOUser to fail when the audit write fails (membership must not commit without audit)")
	}

	// The membership must have been rolled back together with the failed
	// audit write (activity_logs itself is gone, so assert via
	// zone_group_members only).
	var n int
	if err := h.DB.QueryRow(
		"SELECT COUNT(*) FROM zone_group_members WHERE group_id = ?", gid).Scan(&n); err != nil {
		t.Fatalf("count members: %v", err)
	}
	if n != 0 {
		t.Errorf("expected membership rolled back (0 rows) when audit write fails, got %d", n)
	}
}

func TestLogout_RPInitiatedForSSOSession(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)
	h.Cfg.Server.JWTKey = []byte("test-jwt-signing-key-for-rp-logout!")
	h.OIDC = &fakeSSOService{
		providers:  []*oidc.ProviderInstance{{Name: "gitea", DisplayName: "Gitea", Icon: "gitea"}},
		endSession: "https://idp.example.com/logout",
	}
	ctx := context.Background()
	user, err := h.DB.CreateExternalUser(ctx, "rpuser", "rp@example.com", "", "", "user", "iss", "sub", bcrypt.MinCost)
	if err != nil {
		t.Fatalf("CreateExternalUser: %v", err)
	}
	// Establish an SSO session (sets the cookie + AuthProvider=gitea). The ID
	// token hint is stored server-side keyed by the session's sid so the Logout
	// handler can forward id_token_hint to the IdP.
	const idTokenHint = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJycHVzZXIifQ.fake-signature"
	w0 := httptest.NewRecorder()
	r0 := httptest.NewRequest(http.MethodGet, "/", nil)
	if err := h.issueSSOSession(w0, r0, user, "gitea", idTokenHint); err != nil {
		t.Fatalf("issueSSOSession: %v", err)
	}
	var sessionCookie *http.Cookie
	for _, c := range w0.Result().Cookies() {
		if c.Name == constants.SessionCookieName {
			sessionCookie = c
		}
	}
	if sessionCookie == nil {
		t.Fatal("expected a session cookie")
	}
	sessionClaims, err := middleware.ParseToken(sessionCookie.Value, h.Cfg.Server.JWTKey)
	if err != nil {
		t.Fatalf("ParseToken session: %v", err)
	}
	if stored, err := h.DB.FindSSOIDToken(ctx, sessionClaims.SessionID); err != nil || stored != idTokenHint {
		t.Fatalf("hint must be stored server-side before logout: stored-ok=%v err=%v", stored == idTokenHint, err)
	}

	// POST /logout with that cookie → must redirect to the IdP end_session URL.
	// Inject the user into the context to mirror the Auth middleware (the real
	// Logout route runs behind it).
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/logout", nil)
	r.AddCookie(sessionCookie)
	r.Host = "gozone.test"
	r = r.WithContext(context.WithValue(r.Context(), middleware.UserContextKey, user))
	h.Logout(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 (interstitial), got %d", w.Code)
	}
	body := w.Body.String()
	// The interstitial's meta refresh must carry the full end-session URL:
	// a direct 303 from the logout POST would be blocked by the CSP
	// form-action directive in Chromium.
	if !strings.Contains(body, `http-equiv="refresh" content="0; url=https://idp.example.com/logout`) {
		t.Errorf("expected a meta refresh to the IdP end_session endpoint, got %s", body)
	}
	if !strings.Contains(body, "post_logout_redirect_uri=") {
		t.Errorf("expected post_logout_redirect_uri param, got %s", body)
	}
	// id_token_hint MUST be forwarded so Keycloak-like providers can identify
	// the session to end (the value is URL-escaped by appendQuery; the JWT
	// segments need no further HTML escaping).
	if !strings.Contains(body, "id_token_hint="+url.QueryEscape(idTokenHint)) {
		t.Errorf("expected id_token_hint param, got %s", body)
	}
	// The consumed server-side hint must be deleted.
	if stored, err := h.DB.FindSSOIDToken(ctx, sessionClaims.SessionID); err != nil || stored != "" {
		t.Errorf("hint must be deleted after logout: stored=%d bytes err=%v", len(stored), err)
	}
	// Token revoked: the session JWT's jti plus the session tombstone
	// ("sid:"+effectiveSID) that kills every other token of the session,
	// including refresh-grace replacements.
	var revoked int
	h.DB.QueryRow("SELECT COUNT(*) FROM revoked_tokens").Scan(&revoked)
	if revoked != 2 {
		t.Errorf("expected 2 revoked rows (token jti + session tombstone), got %d", revoked)
	}
	tombstoned, err := h.DB.IsTokenRevoked(ctx, "sid:"+sessionClaims.SessionID)
	if err != nil {
		t.Fatalf("lookup session tombstone: %v", err)
	}
	if !tombstoned {
		t.Error("expected the session tombstone to be revoked after logout")
	}
}

// TestLogout_RPInitiated_LegacyHintInClaim covers sessions minted while the
// ID token was embedded in the session JWT itself (≤ v0.16.7): the Logout
// handler must still forward the claim-carried hint, with no server-side row.
func TestLogout_RPInitiated_LegacyHintInClaim(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)
	h.Cfg.Server.JWTKey = []byte("test-jwt-signing-key-for-legacy-hint!")
	h.OIDC = &fakeSSOService{
		providers:  []*oidc.ProviderInstance{{Name: "gitea", DisplayName: "Gitea", Icon: "gitea"}},
		endSession: "https://idp.example.com/logout",
	}
	const legacyHint = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJsZWdhY3kifQ.legacy-signature"
	// Mint a legacy-shaped token by hand: provider + hint in the claims, no
	// sso_id_tokens row (that storage postdates these sessions).
	legacyToken := jwt.NewWithClaims(jwt.SigningMethodHS256, middleware.Claims{
		UserID:       1,
		Username:     "legacy",
		Role:         "user",
		AuthProvider: "gitea",
		SessionID:    "legacy-sid",
		IDTokenHint:  legacyHint,
		RegisteredClaims: jwt.RegisteredClaims{
			ID:        "legacy-jti",
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Hour)),
			IssuedAt:  jwt.NewNumericDate(time.Now()),
			Issuer:    "gozone",
		},
	})
	signed, err := legacyToken.SignedString(h.Cfg.Server.JWTKey)
	if err != nil {
		t.Fatalf("sign legacy token: %v", err)
	}

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/logout", nil)
	r.AddCookie(&http.Cookie{Name: constants.SessionCookieName, Value: signed})
	r.Host = "gozone.test"
	h.Logout(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 (interstitial), got %d", w.Code)
	}
	if body := w.Body.String(); !strings.Contains(body, "id_token_hint="+url.QueryEscape(legacyHint)) {
		t.Errorf("legacy claim-carried hint must be forwarded, got %s", body)
	}
}

// TestLogout_NoEndSessionEndpoint_StillDeletesHint is the retention
// regression: the server-side id_token_hint is an assertion of the user's
// identity and must be deleted when the session ends, whether or not the
// provider advertises an end_session_endpoint to consume it.
func TestLogout_NoEndSessionEndpoint_StillDeletesHint(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)
	h.Cfg.Server.JWTKey = []byte("test-jwt-signing-key-for-no-endpoint!")
	// Provider WITHOUT an end_session_endpoint.
	h.OIDC = &fakeSSOService{
		providers: []*oidc.ProviderInstance{{Name: "gitea", DisplayName: "Gitea", Icon: "gitea"}},
	}
	ctx := context.Background()
	user, err := h.DB.CreateExternalUser(ctx, "noenduser", "noend@example.com", "", "", "user", "iss", "sub", bcrypt.MinCost)
	if err != nil {
		t.Fatalf("CreateExternalUser: %v", err)
	}

	const idTokenHint = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJub2VuZCJ9.fake"
	w0 := httptest.NewRecorder()
	r0 := httptest.NewRequest(http.MethodGet, "/", nil)
	if err := h.issueSSOSession(w0, r0, user, "gitea", idTokenHint); err != nil {
		t.Fatalf("issueSSOSession: %v", err)
	}
	var sessionCookie *http.Cookie
	for _, c := range w0.Result().Cookies() {
		if c.Name == constants.SessionCookieName {
			sessionCookie = c
		}
	}
	if sessionCookie == nil {
		t.Fatal("expected a session cookie")
	}
	sessionClaims, err := middleware.ParseToken(sessionCookie.Value, h.Cfg.Server.JWTKey)
	if err != nil {
		t.Fatalf("ParseToken session: %v", err)
	}

	// Logout ends the local session only (no IdP round-trip)…
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/logout", nil)
	r.AddCookie(sessionCookie)
	r.Host = "gozone.test"
	r = r.WithContext(context.WithValue(r.Context(), middleware.UserContextKey, user))
	h.Logout(w, r)

	if w.Code != http.StatusSeeOther || !strings.HasSuffix(w.Header().Get("Location"), "/login") {
		t.Fatalf("expected a plain redirect to /login, got %d %q", w.Code, w.Header().Get("Location"))
	}
	// …but the stored hint must not survive the session it authenticated.
	if stored, err := h.DB.FindSSOIDToken(ctx, sessionClaims.SessionID); err == nil && stored != "" {
		t.Errorf("the stored id_token_hint must be deleted at logout even without an end_session_endpoint, got %q", stored)
	}
}

// TestRPLogoutRedirect_EscapesTarget pins the interstitial contract: the
// end-session URL must be HTML-escaped into both attribute contexts, and the
// page carries no inline style or script (the strict CSP applies to it).
func TestRPLogoutRedirect_EscapesTarget(t *testing.T) {
	t.Parallel()
	w := httptest.NewRecorder()
	rpLogoutRedirect(w, `https://idp.example.com/logout?a=1&b=<x>"y"`)

	if ct := w.Header().Get("Content-Type"); !strings.Contains(ct, "text/html") {
		t.Errorf("Content-Type = %q, want text/html", ct)
	}
	body := w.Body.String()
	if !strings.Contains(body, `content="0; url=https://idp.example.com/logout?a=1&amp;b=&lt;x&gt;&#34;y&#34;"`) {
		t.Errorf("meta refresh must carry the HTML-escaped target, got %s", body)
	}
	if strings.Count(body, "https://idp.example.com/logout?a=1&amp;") != 2 {
		t.Errorf("target must appear escaped in both the meta refresh and the link, got %s", body)
	}
	for _, bad := range []string{"<script", "style=", "onclick"} {
		if strings.Contains(body, bad) {
			t.Errorf("interstitial must stay CSP-strict, found %q", bad)
		}
	}
}

func TestLogout_LocalSessionSkipsRPLogout(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)
	h.Cfg.Server.JWTKey = []byte("test-jwt-signing-key-for-local-logout!")
	h.OIDC = &fakeSSOService{
		providers:  []*oidc.ProviderInstance{{Name: "gitea", DisplayName: "Gitea", Icon: "gitea"}},
		endSession: "https://idp.example.com/logout",
	}
	// A local-login session: AuthProvider empty (GenerateToken path).
	user := &models.User{ID: 1, Username: "local", Role: "user"}
	token, err := middleware.GenerateToken(user, h.Cfg.Server.JWTKey, time.Hour)
	if err != nil {
		t.Fatalf("GenerateToken: %v", err)
	}
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/logout", nil)
	r.AddCookie(&http.Cookie{Name: constants.SessionCookieName, Value: token})
	h.Logout(w, r)
	if w.Code != http.StatusSeeOther {
		t.Fatalf("expected 303, got %d", w.Code)
	}
	if loc := w.Header().Get("Location"); loc != "/login" {
		t.Errorf("local logout must redirect to /login, got %q", loc)
	}
}

// fakeSSOService is a test double for SSOService. It implements just enough of
// the contract (Enabled/Providers) to exercise handler branches without a live
// identity provider. AuthCodeURL/HandleCallback are wired for completeness.
type fakeSSOService struct {
	providers  []*oidc.ProviderInstance
	claims     *oidc.Claims
	err        error
	endSession string
}

func (f *fakeSSOService) Enabled() bool                       { return len(f.providers) > 0 }
func (f *fakeSSOService) Providers() []*oidc.ProviderInstance { return f.providers }
func (f *fakeSSOService) AuthCodeURL(provider, _ string) (string, error) {
	// Carries a state parameter so the handler's browser-binding cookie is
	// set, mirroring a real authorization URL.
	return "https://idp.example.com/auth?provider=" + provider + "&state=fixed-state", nil
}
func (f *fakeSSOService) HandleCallback(_ context.Context, _, _, _, _ string) (*oidc.Claims, error) {
	return f.claims, f.err
}
func (f *fakeSSOService) EndSessionURL(provider string) string {
	if f.endSession == "" {
		return ""
	}
	return f.endSession + "?provider=" + provider
}

// Ensure the models import is used by referencing the User type.
var _ = models.User{}
var _ = middleware.IsHTTPS
