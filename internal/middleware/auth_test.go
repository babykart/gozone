package middleware

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	_ "github.com/mattn/go-sqlite3"

	"github.com/golang-jwt/jwt/v5"

	"github.com/babykart/gozone/internal/config"
	"github.com/babykart/gozone/internal/constants"
	"github.com/babykart/gozone/internal/database"
	"github.com/babykart/gozone/internal/models"
)

var testSecret = []byte("test-secret-key-123456")

func TestGenerateAndParseToken(t *testing.T) {
	user := &models.User{
		ID:       1,
		Username: "testuser",
		Role:     "admin",
	}

	token, err := GenerateToken(user, testSecret, time.Hour)
	if err != nil {
		t.Fatalf("GenerateToken failed: %v", err)
	}

	claims, err := ParseToken(token, testSecret)
	if err != nil {
		t.Fatalf("ParseToken failed: %v", err)
	}

	if claims.UserID != 1 {
		t.Errorf("expected UserID 1, got %d", claims.UserID)
	}
	if claims.Username != "testuser" {
		t.Errorf("expected Username testuser, got %s", claims.Username)
	}
	if claims.Role != "admin" {
		t.Errorf("expected Role admin, got %s", claims.Role)
	}
	if claims.ID == "" {
		t.Error("expected non-empty jti claim")
	}
}

// TestGenerateSessionToken_NoIDTokenHintEmbeddedAndRefreshPreservesSession
// verifies that SSO session tokens never embed the ID token (it is stored
// server-side keyed by sid — large IdP tokens would overflow the session
// cookie), and that a transparent refresh preserves the provider and the sid
// that keys the server-side id_token_hint lookup at RP-initiated logout.
func TestGenerateSessionToken_NoIDTokenHintEmbeddedAndRefreshPreservesSession(t *testing.T) {
	user := &models.User{ID: 7, Username: "ssouser", Role: "user"}

	tok, err := GenerateSessionToken(user, testSecret, time.Hour, "keycloak")
	if err != nil {
		t.Fatalf("GenerateSessionToken: %v", err)
	}
	claims, err := ParseToken(tok, testSecret)
	if err != nil {
		t.Fatalf("ParseToken: %v", err)
	}
	if claims.AuthProvider != "keycloak" {
		t.Errorf("AuthProvider = %q, want keycloak", claims.AuthProvider)
	}
	if claims.SessionID == "" {
		t.Error("SessionID must be set — it keys the server-side id_token_hint row")
	}
	if claims.IDTokenHint != "" {
		t.Errorf("IDTokenHint must never be embedded in new tokens, got %d bytes", len(claims.IDTokenHint))
	}

	// Refresh rotates the jti but must preserve provider and sid (the logout
	// hint lookup and the idle/absolute budget key on them).
	refreshed, err := RefreshSessionToken(user, testSecret, time.Hour, claims.AuthProvider, claims.SessionID)
	if err != nil {
		t.Fatalf("RefreshSessionToken: %v", err)
	}
	rcl, err := ParseToken(refreshed, testSecret)
	if err != nil {
		t.Fatalf("ParseToken refreshed: %v", err)
	}
	if rcl.ID == claims.ID {
		t.Error("refresh must mint a new jti")
	}
	if rcl.AuthProvider != "keycloak" || rcl.SessionID != claims.SessionID {
		t.Errorf("refresh lost SSO session claims: provider=%q sid-preserved=%v", rcl.AuthProvider, rcl.SessionID == claims.SessionID)
	}
}

func TestParseToken_Revoked(t *testing.T) {
	db := newTestAuthDB(t)
	// revoked_tokens.user_id is a FK -> users(id), so the user
	// must exist before a token can be revoked for them.
	uid := seedTestUser(t, db, "revoked", "user", true)
	user := &models.User{ID: uid, Username: "revoked", Role: "user"}

	token, err := GenerateToken(user, testSecret, time.Hour)
	if err != nil {
		t.Fatal(err)
	}

	claims, err := ParseToken(token, testSecret)
	if err != nil {
		t.Fatal(err)
	}

	if err := db.RevokeToken(context.Background(), claims.ID, user.ID, claims.ExpiresAt.Time, time.Now()); err != nil {
		t.Fatalf("revoke token: %v", err)
	}

	mw := Auth(db, testSecret, 0)
	handler := mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("handler should not be called for revoked token")
		w.WriteHeader(http.StatusOK)
	}))

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/dashboard", nil)
	r.AddCookie(&http.Cookie{Name: constants.SessionCookieName, Value: token})
	handler.ServeHTTP(w, r)

	if w.Code != http.StatusSeeOther {
		t.Errorf("expected redirect 303 for revoked token, got %d", w.Code)
	}
}

// TestAuth_SessionTombstone pins the Auth middleware's session-wide
// revocation check: in addition to the token's own jti, the middleware must
// reject a token when its effective session ID (claims.SessionID, falling
// back to claims.ID for legacy tokens) carries a "sid:" tombstone in
// revoked_tokens. Rows are seeded with raw SQL so the read-path contract is
// exercised independently of the RevokeSession write path.
func TestAuth_SessionTombstone(t *testing.T) {
	seedSentinel := func(t *testing.T, db *database.DB, userID int64, effectiveSID string) {
		t.Helper()
		now := time.Now().UTC()
		if _, err := db.ExecContext(context.Background(),
			`INSERT INTO revoked_tokens (jti, user_id, expires_at, revoked_at) VALUES (?, ?, ?, ?)`,
			"sid:"+effectiveSID, userID, now.Add(time.Hour), now.Truncate(time.Second),
		); err != nil {
			t.Fatalf("seed session tombstone: %v", err)
		}
	}

	t.Run("sentinel for token sid denies request", func(t *testing.T) {
		db := newTestAuthDB(t)
		uid := seedTestUser(t, db, "sidrevoke", "user", true)
		tok, err := RefreshSessionToken(&models.User{ID: uid, Username: "sidrevoke", Role: "user"}, testSecret, time.Hour, "", "sid-live-1")
		if err != nil {
			t.Fatalf("RefreshSessionToken: %v", err)
		}
		seedSentinel(t, db, uid, "sid-live-1")

		called := false
		handler := Auth(db, testSecret, 0)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			called = true
			w.WriteHeader(http.StatusOK)
		}))
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/dashboard", nil)
		req.AddCookie(&http.Cookie{Name: constants.SessionCookieName, Value: tok})
		handler.ServeHTTP(rec, req)

		if called || rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/login" {
			t.Errorf("tombstoned session must be denied with 303 to /login, got called=%v status=%d location=%q",
				called, rec.Code, rec.Header().Get("Location"))
		}
	})

	t.Run("sentinel for unrelated sid allows request", func(t *testing.T) {
		db := newTestAuthDB(t)
		uid := seedTestUser(t, db, "othersid", "user", true)
		tok, err := RefreshSessionToken(&models.User{ID: uid, Username: "othersid", Role: "user"}, testSecret, time.Hour, "", "sid-live-2")
		if err != nil {
			t.Fatalf("RefreshSessionToken: %v", err)
		}
		seedSentinel(t, db, uid, "sid-unrelated")

		handler := Auth(db, testSecret, 0)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/dashboard", nil)
		req.AddCookie(&http.Cookie{Name: constants.SessionCookieName, Value: tok})
		handler.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Errorf("an unrelated session tombstone must not deny this token: got %d, want 200", rec.Code)
		}
	})

	t.Run("legacy token without sid checks jti sentinel", func(t *testing.T) {
		db := newTestAuthDB(t)
		uid := seedTestUser(t, db, "legacyrevoke", "user", true)
		now := time.Now()
		// Pre-SessionID tokens carry only a jti; their effective SID is the jti.
		legacyTok, err := jwt.NewWithClaims(jwt.SigningMethodHS256, Claims{
			UserID:   uid,
			Username: "legacyrevoke",
			Role:     "user",
			RegisteredClaims: jwt.RegisteredClaims{
				ID:        "legacy-jti-42",
				ExpiresAt: jwt.NewNumericDate(now.Add(time.Hour)),
				IssuedAt:  jwt.NewNumericDate(now),
				Issuer:    tokenIssuer,
			},
		}).SignedString(testSecret)
		if err != nil {
			t.Fatalf("sign legacy token: %v", err)
		}
		seedSentinel(t, db, uid, "legacy-jti-42")

		called := false
		handler := Auth(db, testSecret, 0)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			called = true
			w.WriteHeader(http.StatusOK)
		}))
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/dashboard", nil)
		req.AddCookie(&http.Cookie{Name: constants.SessionCookieName, Value: legacyTok})
		handler.ServeHTTP(rec, req)

		if called || rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/login" {
			t.Errorf("legacy token with sid:<jti> tombstone must be denied with 303 to /login, got called=%v status=%d location=%q",
				called, rec.Code, rec.Header().Get("Location"))
		}
	})

	t.Run("legacy token without sentinel is allowed", func(t *testing.T) {
		db := newTestAuthDB(t)
		uid := seedTestUser(t, db, "legacyok", "user", true)
		now := time.Now()
		legacyTok, err := jwt.NewWithClaims(jwt.SigningMethodHS256, Claims{
			UserID:   uid,
			Username: "legacyok",
			Role:     "user",
			RegisteredClaims: jwt.RegisteredClaims{
				ID:        "legacy-jti-43",
				ExpiresAt: jwt.NewNumericDate(now.Add(time.Hour)),
				IssuedAt:  jwt.NewNumericDate(now),
				Issuer:    tokenIssuer,
			},
		}).SignedString(testSecret)
		if err != nil {
			t.Fatalf("sign legacy token: %v", err)
		}

		handler := Auth(db, testSecret, 0)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/dashboard", nil)
		req.AddCookie(&http.Cookie{Name: constants.SessionCookieName, Value: legacyTok})
		handler.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Errorf("legacy token without a tombstone must be allowed: got %d, want 200", rec.Code)
		}
	})

	t.Run("warm tracker still denies tombstoned session", func(t *testing.T) {
		db := newTestAuthDB(t)
		uid := seedTestUser(t, db, "warmrevoke", "user", true)
		tr := NewSessionTracker(db, SessionPolicy{Idle: time.Hour, Absolute: 8 * time.Hour, AccessTTL: time.Hour})
		defer tr.Close()
		tok, err := RefreshSessionToken(&models.User{ID: uid, Username: "warmrevoke", Role: "user"}, testSecret, time.Hour, "", "sid-warm-1")
		if err != nil {
			t.Fatalf("RefreshSessionToken: %v", err)
		}

		called := 0
		handler := AuthWithPolicy(db, testSecret, tr, time.Hour, 0)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			called++
			w.WriteHeader(http.StatusOK)
		}))

		// First request populates both the sessions row and the tracker's
		// in-memory cache.
		warmRec := httptest.NewRecorder()
		warmReq := httptest.NewRequest(http.MethodGet, "/dashboard", nil)
		warmReq.AddCookie(&http.Cookie{Name: constants.SessionCookieName, Value: tok})
		handler.ServeHTTP(warmRec, warmReq)
		if warmRec.Code != http.StatusOK {
			t.Fatalf("warm-up request: got %d, want 200", warmRec.Code)
		}

		// Logout on another tab/instance writes the tombstone; the warm cache
		// entry must NOT let the next request through.
		seedSentinel(t, db, uid, "sid-warm-1")
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/dashboard", nil)
		req.AddCookie(&http.Cookie{Name: constants.SessionCookieName, Value: tok})
		handler.ServeHTTP(rec, req)

		if called != 1 || rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/login" {
			t.Errorf("warm-cached tombstoned session must be denied with 303 to /login, got called=%d status=%d location=%q",
				called, rec.Code, rec.Header().Get("Location"))
		}
	})
}

func TestParseToken_InvalidSignature(t *testing.T) {
	user := &models.User{ID: 1, Username: "u", Role: "user"}
	token, err := GenerateToken(user, testSecret, time.Hour)
	if err != nil {
		t.Fatal(err)
	}

	_, err = ParseToken(token, []byte("wrong-secret"))
	if err == nil {
		t.Error("expected error for wrong secret")
	}
}

// TestParseToken_RejectsNonHS256Algorithm guards c7: even though HS384/HS512
// are HMAC methods, ParseToken must accept only HS256 (the algorithm
// GenerateToken signs with). A token forged with HS384 using the same secret
// must be rejected.
func TestParseToken_RejectsNonHS256Algorithm(t *testing.T) {
	claims := Claims{
		UserID:   1,
		Username: "u",
		Role:     "user",
		RegisteredClaims: jwt.RegisteredClaims{
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Hour)),
			IssuedAt:  jwt.NewNumericDate(time.Now()),
		},
	}
	token, err := jwt.NewWithClaims(jwt.SigningMethodHS384, claims).SignedString(testSecret)
	if err != nil {
		t.Fatalf("sign HS384 token: %v", err)
	}

	if _, err := ParseToken(token, testSecret); err == nil {
		t.Error("expected error for HS384 token, ParseToken must only accept HS256")
	}
}

func TestParseToken_Expired(t *testing.T) {
	user := &models.User{ID: 1, Username: "u", Role: "user"}
	token, err := GenerateToken(user, testSecret, -time.Hour)
	if err != nil {
		t.Fatal(err)
	}

	_, err = ParseToken(token, testSecret)
	if err == nil {
		t.Error("expected error for expired token")
	}
}

// legacyPreHardeningJWT is a FIXED compact JWT minted in the shape every
// gozone release has produced: HS256 signed with testSecret, iat 1700000000
// (2023-11-14), exp 4102444800 (2100-01-01), iss "gozone",
// jti "legacy-jti-fixture". Hardcoding the serialization (rather than minting
// at test time) pins upgrade compatibility: once ParseToken starts requiring
// exp/iss/iat, tokens issued by older releases must keep parsing.
const legacyPreHardeningJWT = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9." +
	"eyJ1c2VyX2lkIjo0MiwidXNlcm5hbWUiOiJsZWdhY3kiLCJyb2xlIjoidXNlciIsImp0aSI6ImxlZ2FjeS1qdGktZml4dHVyZSIsInNpZCI6ImxlZ2FjeS1zaWQtZml4dHVyZSIsImV4cCI6NDEwMjQ0NDgwMCwiaWF0IjoxNzAwMDAwMDAwLCJpc3MiOiJnb3pvbmUifQ." +
	"mHpqN7Gr-6c4fKtEqGs_B7LCPRnbrWWT_1s5BOuwwLc"

// TestParseToken_LegacyFixedTokenFixture is the valid control for the
// ParseToken hardening: a token with the exact claim shape pre-hardening
// releases issued must still parse, with its registered claims intact.
func TestParseToken_LegacyFixedTokenFixture(t *testing.T) {
	claims, err := ParseToken(legacyPreHardeningJWT, testSecret)
	if err != nil {
		t.Fatalf("pre-hardening token must keep parsing after the claim-requirement hardening: %v", err)
	}
	if claims.UserID != 42 || claims.Username != "legacy" || claims.Role != "user" {
		t.Errorf("identity claims lost: %+v", claims)
	}
	if claims.Issuer != "gozone" {
		t.Errorf("Issuer = %q, want gozone", claims.Issuer)
	}
	if claims.ID != "legacy-jti-fixture" {
		t.Errorf("jti = %q, want legacy-jti-fixture", claims.ID)
	}
	if claims.IssuedAt == nil || claims.IssuedAt.Unix() != 1700000000 {
		t.Errorf("iat = %v, want 1700000000", claims.IssuedAt)
	}
	if claims.ExpiresAt == nil || claims.ExpiresAt.Unix() != 4102444800 {
		t.Errorf("exp = %v, want 4102444800", claims.ExpiresAt)
	}
}

// TestParseToken_ClaimRequirements pins the ParseToken hardening: beyond a
// valid HS256 signature, a session token must carry a non-expired exp, an
// iss of exactly "gozone" and a present, non-zero iat. GenerateSessionToken
// always embeds all three, so each malformed shape is hand-built with
// jwt.NewWithClaims. (A future iat is deliberately NOT tested: the parser
// options intentionally skip WithIssuedAt to avoid zero-leeway
// cross-replica failures.)
func TestParseToken_ClaimRequirements(t *testing.T) {
	now := time.Now()
	future := jwt.NewNumericDate(now.Add(time.Hour))
	past := jwt.NewNumericDate(now.Add(-time.Hour))
	iat := jwt.NewNumericDate(now)

	tests := []struct {
		name   string
		claims Claims
		wantOK bool
	}{
		{
			"valid control accepted",
			Claims{
				UserID: 1, Username: "u", Role: "user",
				RegisteredClaims: jwt.RegisteredClaims{
					ExpiresAt: future, IssuedAt: iat, Issuer: "gozone",
				},
			},
			true,
		},
		{
			"missing exp rejected",
			Claims{
				UserID: 1, Username: "u", Role: "user",
				RegisteredClaims: jwt.RegisteredClaims{
					IssuedAt: iat, Issuer: "gozone",
				},
			},
			false,
		},
		{
			"wrong issuer rejected",
			Claims{
				UserID: 1, Username: "u", Role: "user",
				RegisteredClaims: jwt.RegisteredClaims{
					ExpiresAt: future, IssuedAt: iat, Issuer: "other",
				},
			},
			false,
		},
		{
			"missing issuer rejected",
			Claims{
				UserID: 1, Username: "u", Role: "user",
				RegisteredClaims: jwt.RegisteredClaims{
					ExpiresAt: future, IssuedAt: iat,
				},
			},
			false,
		},
		{
			"missing iat rejected",
			Claims{
				UserID: 1, Username: "u", Role: "user",
				RegisteredClaims: jwt.RegisteredClaims{
					ExpiresAt: future, Issuer: "gozone",
				},
			},
			false,
		},
		{
			"zero iat rejected",
			Claims{
				UserID: 1, Username: "u", Role: "user",
				RegisteredClaims: jwt.RegisteredClaims{
					ExpiresAt: future, IssuedAt: jwt.NewNumericDate(time.Time{}), Issuer: "gozone",
				},
			},
			false,
		},
		{
			"expired token rejected",
			Claims{
				UserID: 1, Username: "u", Role: "user",
				RegisteredClaims: jwt.RegisteredClaims{
					ExpiresAt: past, IssuedAt: iat, Issuer: "gozone",
				},
			},
			false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			token, err := jwt.NewWithClaims(jwt.SigningMethodHS256, tt.claims).SignedString(testSecret)
			if err != nil {
				t.Fatalf("sign fixture token: %v", err)
			}
			claims, err := ParseToken(token, testSecret)
			if tt.wantOK {
				if err != nil {
					t.Fatalf("expected acceptance, got error: %v", err)
				}
				if claims.UserID != 1 {
					t.Errorf("UserID = %d, want 1", claims.UserID)
				}
				return
			}
			if err == nil {
				t.Errorf("expected rejection, token parsed fine: %+v", claims)
			}
		})
	}
}

// TestApplySessionPolicy_NilIssuedAtFailsClosed is the tracker-path guard
// regression: a well-signed token whose Claims carry no iat used to reach
// applySessionPolicy and panic on the claims.IssuedAt.Time dereference at the
// tracker call. The guard must deny the request (the standard /login
// redirect, JWT revoked) before any tracker call, for both a nil and a
// zero-value iat.
func TestApplySessionPolicy_NilIssuedAtFailsClosed(t *testing.T) {
	db := newTestAuthDB(t)
	userID := seedTestUser(t, db, "niliat", "user", true)
	tr := NewSessionTracker(db, SessionPolicy{Idle: time.Minute})
	defer tr.Close()

	now := time.Now().UTC()
	user := &models.User{ID: userID, Username: "niliat", Role: "user"}

	tests := []struct {
		name string
		iat  *jwt.NumericDate
	}{
		{"nil iat", nil},
		{"zero iat", jwt.NewNumericDate(time.Time{})},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			claims := &Claims{
				UserID:   userID,
				Username: "niliat",
				Role:     "user",
				RegisteredClaims: jwt.RegisteredClaims{
					ID:        "jti-niliat-" + tt.name,
					Issuer:    "gozone",
					IssuedAt:  tt.iat,
					ExpiresAt: jwt.NewNumericDate(now.Add(time.Hour)),
				},
			}

			rec := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodGet, "/dashboard", nil)

			// Pre-fix this panics (nil deref). The guard must deny instead.
			if applySessionPolicy(rec, req, db, testSecret, tr, time.Hour, claims, user) {
				t.Error("applySessionPolicy must deny a session with nil/zero iat")
			}
			if rec.Code != http.StatusSeeOther {
				t.Errorf("expected the standard 303 denial, got %d", rec.Code)
			}
			if loc := rec.Header().Get("Location"); !strings.HasSuffix(loc, "/login") {
				t.Errorf("expected redirect to /login, got %q", loc)
			}
		})
	}
}

func TestGenerateToken_Expired(t *testing.T) {
	user := &models.User{ID: 1, Username: "u", Role: "user"}

	// Negative duration means token is already expired
	token, err := GenerateToken(user, testSecret, -time.Hour)
	if err != nil {
		t.Fatal(err)
	}

	_, err = ParseToken(token, testSecret)
	if err == nil {
		t.Error("expected expired token")
	}
}

func TestGenerateToken_ValidDuration(t *testing.T) {
	user := &models.User{ID: 1, Username: "u", Role: "user"}

	token, err := GenerateToken(user, testSecret, time.Hour)
	if err != nil {
		t.Fatal(err)
	}

	_, err = ParseToken(token, testSecret)
	if err != nil {
		t.Errorf("expected valid token: %v", err)
	}
}

func TestGetUser(t *testing.T) {
	user := &models.User{ID: 1, Username: "test", Role: "admin"}

	// With user in context
	ctx := context.WithValue(context.Background(), UserContextKey, user)
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r = r.WithContext(ctx)

	got := GetUser(r)
	if got == nil {
		t.Fatal("expected user, got nil")
	}
	if got.ID != 1 {
		t.Errorf("expected ID 1, got %d", got.ID)
	}

	// Without user in context
	r2 := httptest.NewRequest(http.MethodGet, "/", nil)
	got2 := GetUser(r2)
	if got2 != nil {
		t.Error("expected nil user")
	}
}

func TestRequireAdmin(t *testing.T) {
	admin := &models.User{ID: 1, Username: "admin", Role: "admin"}
	regular := &models.User{ID: 2, Username: "user", Role: "user"}

	tests := []struct {
		name       string
		user       *models.User
		wantStatus int
	}{
		{"admin allowed", admin, http.StatusOK},
		{"operator forbidden", &models.User{ID: 3, Username: "operator", Role: "operator"}, http.StatusForbidden},
		{"user forbidden", regular, http.StatusForbidden},
		{"nil user", nil, http.StatusForbidden},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			r := httptest.NewRequest(http.MethodGet, "/", nil)
			if tt.user != nil {
				ctx := context.WithValue(r.Context(), UserContextKey, tt.user)
				r = r.WithContext(ctx)
			}

			handler := RequireAdmin(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusOK)
			}))
			handler.ServeHTTP(w, r)

			if w.Code != tt.wantStatus {
				t.Errorf("expected status %d, got %d", tt.wantStatus, w.Code)
			}
		})
	}
}

func TestAuthMiddleware_NoToken(t *testing.T) {
	db, err := database.New(&config.DatabaseConfig{
		Driver: "sqlite3",
		DSN:    ":memory:",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/dashboard", nil)

	mw := Auth(db, testSecret, 0)
	handler := mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	handler.ServeHTTP(w, r)

	if w.Code != http.StatusSeeOther {
		t.Errorf("expected redirect 303, got %d", w.Code)
	}
}

func newTestAuthDB(t *testing.T) *database.DB {
	t.Helper()
	db, err := database.New(&config.DatabaseConfig{
		Driver: "sqlite3",
		DSN:    ":memory:",
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

func seedTestUser(t *testing.T, db *database.DB, username, role string, enabled bool) int64 {
	t.Helper()
	enabledVal := 0
	if enabled {
		enabledVal = 1
	}
	// ExecReturnID, never a raw LastInsertId: the pgx stdlib driver does not
	// implement it, and these seeds must run on the PostgreSQL dialect matrix.
	// password_changed_at is set explicitly (UTC, per the project timestamp
	// convention): the SQLite column default is an epoch filler, which would
	// make every seeded password look expired to PasswordExpired.
	id, err := db.ExecReturnID(context.Background(),
		`INSERT INTO users (username, email, password_hash, role, enabled, password_changed_at) VALUES (?, ?, ?, ?, ?, ?)`,
		username, username+"@test.local", "$2a$12$test", role, enabledVal, time.Now().UTC(),
	)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func seedTestAPIKey(t *testing.T, db *database.DB, userID int64, rawKey string, expiresAt *time.Time) {
	seedTestAPIKeyScope(t, db, userID, rawKey, expiresAt, models.ScopeAPIWrite)
}

// seedTestAPIKeyScope seeds an API key with an explicit scope string, so tests
// can exercise surface mismatch and unknown-scope rows (which bypass the parse
// allow-list exactly like a hand-edited row would).
func seedTestAPIKeyScope(t *testing.T, db *database.DB, userID int64, rawKey string, expiresAt *time.Time, scope models.APIKeyScope) {
	t.Helper()
	var expires interface{}
	if expiresAt != nil {
		expires = *expiresAt
	}
	h := sha256.Sum256([]byte(rawKey))
	keyHash := hex.EncodeToString(h[:])
	_, err := db.Exec(
		`INSERT INTO api_keys (user_id, key_hash, description, expires_at, scope) VALUES (?, ?, ?, ?, ?)`,
		userID, keyHash, "test key", expires, scope,
	)
	if err != nil {
		t.Fatal(err)
	}
}

func TestAPIKeyAuth_XAPIKeyHeader(t *testing.T) {
	db := newTestAuthDB(t)
	userID := seedTestUser(t, db, "apiuser", "user", true)
	seedTestAPIKey(t, db, userID, "test-api-key", nil)

	mw := APIKeyAuth(db, models.SurfaceAPI, 0)
	handler := mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user := GetUser(r)
		if user == nil {
			t.Fatal("expected user in context")
		}
		if user.ID != userID {
			t.Errorf("expected user ID %d, got %d", userID, user.ID)
		}
		w.WriteHeader(http.StatusOK)
	}))

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/api/v1/zones", nil)
	r.Header.Set("X-API-Key", "test-api-key")
	handler.ServeHTTP(w, r)

	if w.Code != http.StatusOK {
		t.Errorf("expected 200, got %d: body=%s", w.Code, w.Body.String())
	}
}

func TestAPIKeyAuth_AuthorizationBearer(t *testing.T) {
	db := newTestAuthDB(t)
	userID := seedTestUser(t, db, "beareruser", "user", true)
	seedTestAPIKey(t, db, userID, "bearer-key", nil)

	mw := APIKeyAuth(db, models.SurfaceAPI, 0)
	handler := mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user := GetUser(r)
		if user == nil {
			t.Fatal("expected user in context")
		}
		w.WriteHeader(http.StatusOK)
	}))

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/api/v1/zones", nil)
	r.Header.Set("Authorization", "Bearer bearer-key")
	handler.ServeHTTP(w, r)

	if w.Code != http.StatusOK {
		t.Errorf("expected 200, got %d: body=%s", w.Code, w.Body.String())
	}
}

func TestAPIKeyAuth_XAPIKeyPrecedence(t *testing.T) {
	db := newTestAuthDB(t)
	userID := seedTestUser(t, db, "precedence", "user", true)
	seedTestAPIKey(t, db, userID, "header-key", nil)

	mw := APIKeyAuth(db, models.SurfaceAPI, 0)
	handler := mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/api/v1/zones", nil)
	r.Header.Set("X-API-Key", "header-key")
	r.Header.Set("Authorization", "Bearer bearer-key")
	handler.ServeHTTP(w, r)

	if w.Code != http.StatusOK {
		t.Errorf("expected 200, got %d", w.Code)
	}
}

func TestAPIKeyAuth_MissingKey(t *testing.T) {
	db := newTestAuthDB(t)

	mw := APIKeyAuth(db, models.SurfaceAPI, 0)
	handler := mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/api/v1/zones", nil)
	handler.ServeHTTP(w, r)

	if w.Code != http.StatusUnauthorized {
		t.Errorf("expected 401, got %d", w.Code)
	}
	assertJSONError(t, w, "unauthorized")
}

func TestAPIKeyAuth_UnknownKey(t *testing.T) {
	db := newTestAuthDB(t)

	mw := APIKeyAuth(db, models.SurfaceAPI, 0)
	handler := mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/api/v1/zones", nil)
	r.Header.Set("X-API-Key", "nonexistent-key")
	handler.ServeHTTP(w, r)

	if w.Code != http.StatusUnauthorized {
		t.Errorf("expected 401, got %d", w.Code)
	}
	assertJSONError(t, w, "unauthorized")
}

func TestAPIKeyAuth_ExpiredKey(t *testing.T) {
	db := newTestAuthDB(t)
	userID := seedTestUser(t, db, "expireduser", "user", true)
	past := time.Now().Add(-time.Hour)
	seedTestAPIKey(t, db, userID, "expired-key", &past)

	mw := APIKeyAuth(db, models.SurfaceAPI, 0)
	handler := mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/api/v1/zones", nil)
	r.Header.Set("X-API-Key", "expired-key")
	handler.ServeHTTP(w, r)

	if w.Code != http.StatusUnauthorized {
		t.Errorf("expected 401, got %d", w.Code)
	}
	assertJSONError(t, w, "api_key_expired")
}

func TestAPIKeyAuth_LastUsedAtUpdated(t *testing.T) {
	db := newTestAuthDB(t)
	userID := seedTestUser(t, db, "lastused", "user", true)
	seedTestAPIKey(t, db, userID, "used-key", nil)

	mw := APIKeyAuth(db, models.SurfaceAPI, 0)
	handler := mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/api/v1/zones", nil)
	r.Header.Set("X-API-Key", "used-key")
	handler.ServeHTTP(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Code)
	}

	var lastUsed sql.NullTime
	err := db.QueryRow("SELECT last_used_at FROM api_keys WHERE key_hash = ?", HashAPIKey("used-key")).Scan(&lastUsed)
	if err != nil {
		t.Fatalf("query last_used_at: %v", err)
	}
	if !lastUsed.Valid {
		t.Error("expected last_used_at to be set")
	}
	if time.Since(lastUsed.Time) > 5*time.Second {
		t.Error("last_used_at too far in the past")
	}
}

// TestAPIKeyAuth_DisabledUserDoesNotUpdateLastUsed guards the m36 fix: a key
// whose user is disabled must be rejected (401) WITHOUT bumping last_used_at,
// so the timestamp reflects only successful authentications.
func TestAPIKeyAuth_DisabledUserDoesNotUpdateLastUsed(t *testing.T) {
	db := newTestAuthDB(t)
	userID := seedTestUser(t, db, "disableduser2", "user", false)
	seedTestAPIKey(t, db, userID, "disabled-key2", nil)

	mw := APIKeyAuth(db, models.SurfaceAPI, 0)
	handler := mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/api/v1/zones", nil)
	r.Header.Set("X-API-Key", "disabled-key2")
	handler.ServeHTTP(w, r)

	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", w.Code)
	}

	var lastUsed sql.NullTime
	if err := db.QueryRow("SELECT last_used_at FROM api_keys WHERE key_hash = ?", HashAPIKey("disabled-key2")).Scan(&lastUsed); err != nil {
		t.Fatalf("query last_used_at: %v", err)
	}
	if lastUsed.Valid {
		t.Errorf("last_used_at must stay NULL for a disabled-user key, got %v", lastUsed.Time)
	}
}

// TestAPIKeyAuth_OrphanKeyDoesNotUpdateLastUsed guards the m36 fix for an
// orphaned key (user deleted): it must be rejected without bumping last_used_at.
func TestAPIKeyAuth_OrphanKeyDoesNotUpdateLastUsed(t *testing.T) {
	db := newTestAuthDB(t)

	// Disable FK to insert a key referencing a non-existent user.
	db.Exec("PRAGMA foreign_keys = OFF")
	if _, err := db.Exec(
		`INSERT INTO api_keys (user_id, key_hash, description) VALUES (?, ?, ?)`,
		9999, HashAPIKey("orphan-key2"), "orphan",
	); err != nil {
		t.Fatal(err)
	}
	db.Exec("PRAGMA foreign_keys = ON")

	mw := APIKeyAuth(db, models.SurfaceAPI, 0)
	handler := mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/api/v1/zones", nil)
	r.Header.Set("X-API-Key", "orphan-key2")
	handler.ServeHTTP(w, r)

	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", w.Code)
	}

	var lastUsed sql.NullTime
	if err := db.QueryRow("SELECT last_used_at FROM api_keys WHERE key_hash = ?", HashAPIKey("orphan-key2")).Scan(&lastUsed); err != nil {
		t.Fatalf("query last_used_at: %v", err)
	}
	if lastUsed.Valid {
		t.Errorf("last_used_at must stay NULL for an orphan key, got %v", lastUsed.Time)
	}
}

func TestAPIKeyAuth_DisabledUser(t *testing.T) {
	db := newTestAuthDB(t)
	userID := seedTestUser(t, db, "disableduser", "user", false)
	seedTestAPIKey(t, db, userID, "disabled-key", nil)

	mw := APIKeyAuth(db, models.SurfaceAPI, 0)
	handler := mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/api/v1/zones", nil)
	r.Header.Set("X-API-Key", "disabled-key")
	handler.ServeHTTP(w, r)

	if w.Code != http.StatusUnauthorized {
		t.Errorf("expected 401, got %d", w.Code)
	}
	assertJSONError(t, w, "unauthorized")
}

func TestAPIKeyAuth_NonExistentUser(t *testing.T) {
	db := newTestAuthDB(t)

	// Disable FK to insert an orphan key referencing a non-existent user
	db.Exec("PRAGMA foreign_keys = OFF")
	_, err := db.Exec(
		`INSERT INTO api_keys (user_id, key_hash, description) VALUES (?, ?, ?)`,
		9999, "orphan-key", "orphan",
	)
	if err != nil {
		t.Fatal(err)
	}
	db.Exec("PRAGMA foreign_keys = ON")

	mw := APIKeyAuth(db, models.SurfaceAPI, 0)
	handler := mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/api/v1/zones", nil)
	r.Header.Set("X-API-Key", "orphan-key")
	handler.ServeHTTP(w, r)

	if w.Code != http.StatusUnauthorized {
		t.Errorf("expected 401, got %d", w.Code)
	}
	assertJSONError(t, w, "unauthorized")
}

func assertJSONError(t *testing.T, w *httptest.ResponseRecorder, want string) {
	t.Helper()
	var body map[string]string
	if err := json.NewDecoder(w.Body).Decode(&body); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if body["error"] != want {
		t.Errorf("expected error %q, got %q", want, body["error"])
	}
}

func TestAuth_SuccessViaCookie(t *testing.T) {
	db := newTestAuthDB(t)
	userID := seedTestUser(t, db, "cookieuser", "user", true)

	token, err := GenerateToken(&models.User{ID: userID, Username: "cookieuser", Role: "user"}, testSecret, time.Hour)
	if err != nil {
		t.Fatal(err)
	}

	mw := Auth(db, testSecret, 0)
	handler := mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user := GetUser(r)
		if user == nil {
			t.Fatal("expected user in context")
		}
		if user.Username != "cookieuser" {
			t.Errorf("expected cookieuser, got %s", user.Username)
		}
		w.WriteHeader(http.StatusOK)
	}))

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/dashboard", nil)
	r.AddCookie(&http.Cookie{Name: constants.SessionCookieName, Value: token})
	handler.ServeHTTP(w, r)

	if w.Code != http.StatusOK {
		t.Errorf("expected 200, got %d", w.Code)
	}
}

// TestAuth_BearerSessionTokenRejected pins the cookie-only contract: a VALID
// session JWT presented in the Authorization header (with no session cookie)
// must NOT authenticate. Web session authentication reads only the session
// cookie — the Authorization header belongs to APIKeyAuth on the API/MCP
// surfaces — so the request is redirected to /login and the handler never
// runs.
func TestAuth_BearerSessionTokenRejected(t *testing.T) {
	db := newTestAuthDB(t)
	userID := seedTestUser(t, db, "bearerweb", "user", true)

	token, err := GenerateToken(&models.User{ID: userID, Username: "bearerweb", Role: "user"}, testSecret, time.Hour)
	if err != nil {
		t.Fatal(err)
	}

	mw := Auth(db, testSecret, 0)
	handler := mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("handler should not be called: a Bearer session token is not a web credential")
		w.WriteHeader(http.StatusOK)
	}))

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/dashboard", nil)
	r.Header.Set("Authorization", "Bearer "+token)
	handler.ServeHTTP(w, r)

	if w.Code != http.StatusSeeOther {
		t.Errorf("expected 303 redirect, got %d", w.Code)
	}
	if loc := w.Header().Get("Location"); !strings.HasSuffix(loc, "/login") {
		t.Errorf("expected redirect to /login, got %q", loc)
	}
}

// TestAuth_HeaderIgnoredWhenCookiePresent proves the Authorization header is
// not merely "second choice" but never consulted at all: with a valid session
// cookie present, a header carrying a DIFFERENT user's valid session token
// causes no interference — the cookie user authenticates.
func TestAuth_HeaderIgnoredWhenCookiePresent(t *testing.T) {
	db := newTestAuthDB(t)
	userID := seedTestUser(t, db, "cookie-pref", "user", true)
	otherID := seedTestUser(t, db, "other", "user", true)

	cookieToken, err := GenerateToken(&models.User{ID: userID, Username: "cookie-pref", Role: "user"}, testSecret, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	headerToken, err := GenerateToken(&models.User{ID: otherID, Username: "other", Role: "user"}, testSecret, time.Hour)
	if err != nil {
		t.Fatal(err)
	}

	mw := Auth(db, testSecret, 0)
	handler := mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user := GetUser(r)
		if user == nil {
			t.Fatal("expected user in context")
		}
		if user.Username != "cookie-pref" {
			t.Errorf("expected cookie user 'cookie-pref', got %s", user.Username)
		}
		w.WriteHeader(http.StatusOK)
	}))

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/dashboard", nil)
	r.AddCookie(&http.Cookie{Name: constants.SessionCookieName, Value: cookieToken})
	r.Header.Set("Authorization", "Bearer "+headerToken)
	handler.ServeHTTP(w, r)

	if w.Code != http.StatusOK {
		t.Errorf("expected 200, got %d", w.Code)
	}
}

// TestAuth_CookieStillWorks is the happy-path guard of the cookie-only
// contract: a valid session cookie alone authenticates and lands the user in
// the request context — removing the header fallback must not over-reach.
func TestAuth_CookieStillWorks(t *testing.T) {
	db := newTestAuthDB(t)
	userID := seedTestUser(t, db, "cookieonly", "user", true)

	token, err := GenerateToken(&models.User{ID: userID, Username: "cookieonly", Role: "user"}, testSecret, time.Hour)
	if err != nil {
		t.Fatal(err)
	}

	mw := Auth(db, testSecret, 0)
	handler := mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user := GetUser(r)
		if user == nil {
			t.Fatal("expected user in context")
		}
		if user.Username != "cookieonly" {
			t.Errorf("expected cookieonly, got %s", user.Username)
		}
		w.WriteHeader(http.StatusOK)
	}))

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/dashboard", nil)
	r.AddCookie(&http.Cookie{Name: constants.SessionCookieName, Value: token})
	handler.ServeHTTP(w, r)

	if w.Code != http.StatusOK {
		t.Errorf("expected 200, got %d", w.Code)
	}
}

func TestAuth_InvalidTokenClearsCookie(t *testing.T) {
	db := newTestAuthDB(t)

	mw := Auth(db, testSecret, 0)
	handler := mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("handler should not be called")
		w.WriteHeader(http.StatusOK)
	}))

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/dashboard", nil)
	r.AddCookie(&http.Cookie{Name: constants.SessionCookieName, Value: "invalid-token"})
	handler.ServeHTTP(w, r)

	if w.Code != http.StatusSeeOther {
		t.Errorf("expected 303 redirect, got %d", w.Code)
	}

	setCookie := w.Header().Get("Set-Cookie")
	if setCookie == "" {
		t.Error("expected Set-Cookie header to be present")
	}
	if !strings.Contains(setCookie, "gozone_session=") {
		t.Error("expected Set-Cookie to contain gozone_session")
	}
}

// TestAuth_InvalidTokenClearsCookieSecureBehindTrustedProxy guards the Secure-flag contract:
// the clearing cookie must carry the Secure flag when the request is effectively
// HTTPS via the trusted-proxy-gated resolver (WithHTTPS), even though r.TLS is
// nil behind a TLS-terminating reverse proxy. With the previous r.TLS != nil
// check the clearing cookie was non-Secure and browsers refused to overwrite the
// Secure cookie issued by Login, leaving the revoked session cookie in place.
func TestAuth_InvalidTokenClearsCookieSecureBehindTrustedProxy(t *testing.T) {
	db := newTestAuthDB(t)

	mw := Auth(db, testSecret, 0)
	handler := mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("handler should not be called")
		w.WriteHeader(http.StatusOK)
	}))

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/dashboard", nil)
	r.AddCookie(&http.Cookie{Name: constants.SessionCookieName, Value: "invalid-token"})
	// Simulate a TLS-terminating trusted proxy: transport is plain HTTP (r.TLS
	// == nil) but the resolver stashed an effective-HTTPS decision.
	r = WithHTTPS(r, true)
	handler.ServeHTTP(w, r)

	if w.Code != http.StatusSeeOther {
		t.Errorf("expected 303 redirect, got %d", w.Code)
	}

	cookies := w.Result().Cookies()
	var clearing *http.Cookie
	for _, c := range cookies {
		if c.Name == constants.SessionCookieName {
			clearing = c
		}
	}
	if clearing == nil {
		t.Fatal("expected clearing Set-Cookie for gozone_session")
	}
	if !clearing.Secure {
		t.Errorf("expected clearing cookie Secure=true behind trusted proxy, got Secure=%v", clearing.Secure)
	}
}

// TestAuth_RevokedTokenClearsCookieSecureBehindTrustedProxy is the revoked-token
// counterpart of the invalid-token test above, exercising the second clear-cookie
// site in Auth (the revoked_tokens hit path).
func TestAuth_RevokedTokenClearsCookieSecureBehindTrustedProxy(t *testing.T) {
	db := newTestAuthDB(t)
	seedTestUser(t, db, "revoked-web", "user", true)

	token, err := GenerateToken(&models.User{ID: 1, Username: "revoked-web", Role: "user"}, testSecret, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	claims, err := ParseToken(token, testSecret)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.RevokeToken(context.Background(), claims.ID, claims.UserID, time.Now().Add(time.Hour), time.Now()); err != nil {
		t.Fatal(err)
	}

	mw := Auth(db, testSecret, 0)
	handler := mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("handler should not be called for revoked token")
		w.WriteHeader(http.StatusOK)
	}))

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/dashboard", nil)
	r.AddCookie(&http.Cookie{Name: constants.SessionCookieName, Value: token})
	r = WithHTTPS(r, true)
	handler.ServeHTTP(w, r)

	if w.Code != http.StatusSeeOther {
		t.Errorf("expected 303 redirect, got %d", w.Code)
	}

	cookies := w.Result().Cookies()
	var clearing *http.Cookie
	for _, c := range cookies {
		if c.Name == constants.SessionCookieName {
			clearing = c
		}
	}
	if clearing == nil {
		t.Fatal("expected clearing Set-Cookie for gozone_session")
	}
	if !clearing.Secure {
		t.Errorf("expected clearing cookie Secure=true behind trusted proxy, got Secure=%v", clearing.Secure)
	}
}

func TestAuth_ExpiredTokenClearsCookie(t *testing.T) {
	db := newTestAuthDB(t)
	seedTestUser(t, db, "expired-web", "user", true)

	token, err := GenerateToken(&models.User{ID: 1, Username: "expired-web", Role: "user"}, testSecret, -time.Hour)
	if err != nil {
		t.Fatal(err)
	}

	mw := Auth(db, testSecret, 0)
	handler := mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("handler should not be called for expired token")
		w.WriteHeader(http.StatusOK)
	}))

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/dashboard", nil)
	r.AddCookie(&http.Cookie{Name: constants.SessionCookieName, Value: token})
	handler.ServeHTTP(w, r)

	if w.Code != http.StatusSeeOther {
		t.Errorf("expected 303 redirect, got %d", w.Code)
	}

	setCookie := w.Header().Get("Set-Cookie")
	if setCookie == "" {
		t.Error("expected Set-Cookie header to be present")
	}
	if !strings.Contains(setCookie, "gozone_session=") {
		t.Error("expected Set-Cookie to contain gozone_session")
	}
}

func TestAuth_UserNotFoundAfterValidToken(t *testing.T) {
	db := newTestAuthDB(t)
	// Don't create user — token references non-existent user
	token, err := GenerateToken(&models.User{ID: 99999, Username: "ghost", Role: "user"}, testSecret, time.Hour)
	if err != nil {
		t.Fatal(err)
	}

	mw := Auth(db, testSecret, 0)
	handler := mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("handler should not be called for non-existent user")
		w.WriteHeader(http.StatusOK)
	}))

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/dashboard", nil)
	r.AddCookie(&http.Cookie{Name: constants.SessionCookieName, Value: token})
	handler.ServeHTTP(w, r)

	if w.Code != http.StatusSeeOther {
		t.Errorf("expected 303 redirect, got %d", w.Code)
	}
	if loc := w.Header().Get("Location"); !strings.HasSuffix(loc, "/login") {
		t.Errorf("expected redirect to /login, got %q", loc)
	}
	// The user row is gone (loadUser returns sql.ErrNoRows): the middleware
	// must clear the session cookie so the browser stops resending a token
	// that can never authenticate again.
	setCookie := w.Header().Get("Set-Cookie")
	if setCookie == "" || !strings.Contains(setCookie, constants.SessionCookieName+"=") {
		t.Error("expected clearing Set-Cookie for the session cookie when the user row is gone")
	}
}

func TestAuth_DisabledUserRejected(t *testing.T) {
	db := newTestAuthDB(t)
	userID := seedTestUser(t, db, "disabled-web", "user", false)

	token, err := GenerateToken(&models.User{ID: userID, Username: "disabled-web", Role: "user"}, testSecret, time.Hour)
	if err != nil {
		t.Fatal(err)
	}

	mw := Auth(db, testSecret, 0)
	handler := mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("handler should not be called for disabled user")
		w.WriteHeader(http.StatusOK)
	}))

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/dashboard", nil)
	r.AddCookie(&http.Cookie{Name: constants.SessionCookieName, Value: token})
	handler.ServeHTTP(w, r)

	if w.Code != http.StatusSeeOther {
		t.Errorf("expected 303 redirect, got %d", w.Code)
	}
	if loc := w.Header().Get("Location"); !strings.HasSuffix(loc, "/login") {
		t.Errorf("expected redirect to /login, got %q", loc)
	}
	// A disabled account invalidates the session: the middleware must clear
	// the session cookie, mirroring the credential-rotation and revoked-token
	// branches.
	setCookie := w.Header().Get("Set-Cookie")
	if setCookie == "" || !strings.Contains(setCookie, constants.SessionCookieName+"=") {
		t.Error("expected clearing Set-Cookie for the session cookie when the account is disabled")
	}
}

// TestAuth_EmptyJTIClearsCookie locks the claims.ID == "" branch of Auth: a
// well-signed token without a jti (no issuance path produces one, but a
// hand-minted or regressed signer could) must redirect to /login AND clear
// the session cookie — otherwise the browser keeps resending the dead token
// on every request.
func TestAuth_EmptyJTIClearsCookie(t *testing.T) {
	db := newTestAuthDB(t)
	userID := seedTestUser(t, db, "empty-jti", "user", true)

	claims := Claims{
		UserID:   userID,
		Username: "empty-jti",
		Role:     "user",
		RegisteredClaims: jwt.RegisteredClaims{
			// ID deliberately empty: the Auth branch under test.
			IssuedAt:  jwt.NewNumericDate(time.Now()),
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Hour)),
			Issuer:    tokenIssuer,
		},
	}
	token, err := jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString(testSecret)
	if err != nil {
		t.Fatal(err)
	}

	mw := Auth(db, testSecret, 0)
	handler := mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("handler should not be called for an empty-jti token")
		w.WriteHeader(http.StatusOK)
	}))

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/dashboard", nil)
	r.AddCookie(&http.Cookie{Name: constants.SessionCookieName, Value: token})
	handler.ServeHTTP(w, r)

	if w.Code != http.StatusSeeOther {
		t.Errorf("expected 303 redirect, got %d", w.Code)
	}
	if loc := w.Header().Get("Location"); !strings.HasSuffix(loc, "/login") {
		t.Errorf("expected redirect to /login, got %q", loc)
	}
	setCookie := w.Header().Get("Set-Cookie")
	if setCookie == "" || !strings.Contains(setCookie, constants.SessionCookieName+"=") {
		t.Error("expected clearing Set-Cookie for the session cookie when the jti is empty")
	}
}

// TestAuth_TransientUserLoadErrorKeepsCookie is the keep-green side of the
// loadUser error split (TestAuth_UserNotFoundAfterValidToken covers the
// sql.ErrNoRows side, which must CLEAR the cookie).
//
// SPLIT-DEPENDENT: when loadUser fails with an error other than
// sql.ErrNoRows — a transient DB outage — the middleware must redirect to
// /login WITHOUT clearing the session cookie: the token is still valid, so
// the same session must resume once the outage passes. The fault-injection
// driver (see session_policy_test.go) fails every SELECT touching the users
// table while armed. This test is GREEN before the split and must stay
// GREEN after it — it pins that the split does not regress the transient
// branch into clearing cookies.
func TestAuth_TransientUserLoadErrorKeepsCookie(t *testing.T) {
	db := newFlakyAuthDB(t)
	userID := seedTestUser(t, db, "transient-web", "user", true)

	token, err := GenerateToken(&models.User{ID: userID, Username: "transient-web", Role: "user"}, testSecret, time.Hour)
	if err != nil {
		t.Fatal(err)
	}

	mw := Auth(db, testSecret, 0)
	handler := mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("handler should not be called while the user load fails transiently")
		w.WriteHeader(http.StatusOK)
	}))

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/dashboard", nil)
	r.AddCookie(&http.Cookie{Name: constants.SessionCookieName, Value: token})
	armUsersReadFault()
	handler.ServeHTTP(w, r)
	disarmUsersReadFault()

	if w.Code != http.StatusSeeOther {
		t.Errorf("expected 303 redirect during transient user-load failure, got %d", w.Code)
	}
	if loc := w.Header().Get("Location"); !strings.HasSuffix(loc, "/login") {
		t.Errorf("expected redirect to /login, got %q", loc)
	}
	for _, c := range w.Result().Cookies() {
		if c.Name == constants.SessionCookieName {
			t.Error("transient user-load failure must NOT clear the session cookie")
		}
	}
}

func TestLoadUser_Success(t *testing.T) {
	db := newTestAuthDB(t)
	userID := seedTestUser(t, db, "load-ok", "admin", true)

	user, err := loadUser(context.Background(), db, userID)
	if err != nil {
		t.Fatalf("loadUser failed: %v", err)
	}
	if user.Username != "load-ok" {
		t.Errorf("expected load-ok, got %s", user.Username)
	}
	if user.Role != "admin" {
		t.Errorf("expected admin, got %s", user.Role)
	}
	if !user.Enabled {
		t.Error("expected user to be enabled")
	}
}

func TestLoadUser_NotFound(t *testing.T) {
	db := newTestAuthDB(t)

	_, err := loadUser(context.Background(), db, 99999)
	if err == nil {
		t.Error("expected error for non-existent user")
	}
}

func TestLoadUser_DisabledConversion(t *testing.T) {
	db := newTestAuthDB(t)
	seedTestUser(t, db, "conv-user", "user", false)

	user, err := loadUser(context.Background(), db, 1)
	if err != nil {
		t.Fatalf("loadUser failed: %v", err)
	}
	if user.Enabled {
		t.Error("expected user to be disabled (enabled=0 converted to false)")
	}
}

// TestLoadUser_RespectsContext verifies the m37 fix: loadUser honours the
// passed context, so a pre-cancelled context aborts the query instead of
// running to completion against context.Background() (the old QueryRow path).
func TestLoadUser_RespectsContext(t *testing.T) {
	db := newTestAuthDB(t)
	seedTestUser(t, db, "ctxuser", "user", true)

	ctx, cancel := context.WithCancel(context.Background())
	cancel() // cancel before the call

	if _, err := loadUser(ctx, db, 1); err == nil {
		t.Fatal("expected loadUser to fail with a cancelled context")
	}
}

func TestMustChangeAllowedPath(t *testing.T) {
	cases := map[string]bool{
		"/change-password": true,
		"/logout":          true,
		"/dashboard":       false,
		"/zones":           false,
		"/profile":         false,
		"/api/v1/zones":    false,
		"":                 false,
	}
	for p, want := range cases {
		if got := mustChangeAllowedPath(p); got != want {
			t.Errorf("mustChangeAllowedPath(%q) = %v, want %v", p, got, want)
		}
	}
}

// TestAuth_MustChangePasswordGate verifies the force-change gate: a user
// flagged must_change_password is redirected away from protected pages to
// /change-password, but can still reach /change-password itself.
func TestAuth_MustChangePasswordGate(t *testing.T) {
	db := newTestAuthDB(t)
	userID := seedTestUser(t, db, "mustchange", "user", true)
	if _, err := db.Exec("UPDATE users SET must_change_password = 1 WHERE id = ?", userID); err != nil {
		t.Fatal(err)
	}

	token, err := GenerateToken(&models.User{ID: userID, Username: "mustchange", Role: "user"}, testSecret, time.Hour)
	if err != nil {
		t.Fatal(err)
	}

	reached := false
	mw := Auth(db, testSecret, 0)
	handler := mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached = true
		w.WriteHeader(http.StatusOK)
	}))

	// Protected path: redirected, handler not reached.
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/dashboard", nil)
	r.AddCookie(&http.Cookie{Name: constants.SessionCookieName, Value: token})
	handler.ServeHTTP(w, r)
	if reached {
		t.Error("handler must not be reached for a must-change user on /dashboard")
	}
	if w.Code != http.StatusSeeOther || !strings.HasSuffix(w.Header().Get("Location"), "/change-password") {
		t.Errorf("expected redirect to /change-password, got %d %q", w.Code, w.Header().Get("Location"))
	}

	// /change-password: allowed through.
	reached = false
	w2 := httptest.NewRecorder()
	r2 := httptest.NewRequest(http.MethodGet, "/change-password", nil)
	r2.AddCookie(&http.Cookie{Name: constants.SessionCookieName, Value: token})
	handler.ServeHTTP(w2, r2)
	if !reached {
		t.Error("handler should be reached for a must-change user on /change-password")
	}
}

// TestAuth_MustChangePasswordGate_SSOBypass verifies the force-change gate does
// NOT trap an SSO-established session: an IdP-authenticated user flagged
// must_change_password (e.g. an admin set a local password on the account) can
// still reach protected pages, because the local password is irrelevant to an
// SSO session and forcing its change would deadlock them on /change-password.
func TestAuth_MustChangePasswordGate_SSOBypass(t *testing.T) {
	db := newTestAuthDB(t)
	userID := seedTestUser(t, db, "ssomustchange", "user", true)
	if _, err := db.Exec("UPDATE users SET must_change_password = 1 WHERE id = ?", userID); err != nil {
		t.Fatal(err)
	}

	// SSO session: AuthProvider set to a provider slug (not "" / "local").
	token, err := GenerateSessionToken(&models.User{ID: userID, Username: "ssomustchange", Role: "user"}, testSecret, time.Hour, "keycloak")
	if err != nil {
		t.Fatal(err)
	}

	reached := false
	mw := Auth(db, testSecret, 0)
	handler := mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached = true
		w.WriteHeader(http.StatusOK)
	}))

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/dashboard", nil)
	r.AddCookie(&http.Cookie{Name: constants.SessionCookieName, Value: token})
	handler.ServeHTTP(w, r)

	if !reached {
		t.Error("SSO session must reach the handler despite must_change_password")
	}
	if w.Code != http.StatusOK {
		t.Errorf("expected 200 (gate bypassed for SSO), got %d %q", w.Code, w.Header().Get("Location"))
	}
}

// TestLoadUser_PopulatesMustChangePassword verifies loadUser reads the
// must_change_password column into the user struct.
func TestLoadUser_PopulatesMustChangePassword(t *testing.T) {
	db := newTestAuthDB(t)
	userID := seedTestUser(t, db, "mc", "user", true)
	db.Exec("UPDATE users SET must_change_password = 1 WHERE id = ?", userID)

	user, err := loadUser(context.Background(), db, userID)
	if err != nil {
		t.Fatalf("loadUser: %v", err)
	}
	if !user.MustChangePassword {
		t.Error("expected MustChangePassword=true")
	}
}

// TestLoadUser_DoesNotLoadPasswordHash is the L-9 regression test: the hash
// must NOT be carried in the per-request *models.User stored in the context.
// loadUser feeds Auth/APIKeyAuth which run on every authenticated request,
// and carrying the secret for the whole request lifetime — including API
// requests that never need it — was unnecessary exposure. The hash has to
// stay empty here so any downstream code that mistakenly reads it fails
// loudly instead of silently reading a populated secret. ChangePassword
// refetches the hash inside its own transaction (see change_password.go).
func TestLoadUser_DoesNotLoadPasswordHash(t *testing.T) {
	db := newTestAuthDB(t)
	userID := seedTestUser(t, db, "ph", "user", true)

	// Sanity: the row really has a hash in DB, so an empty struct field below
	// proves loadUser skipped the column rather than the row being empty.
	var dbHash string
	db.QueryRow("SELECT password_hash FROM users WHERE id = ?", userID).Scan(&dbHash)
	if dbHash == "" {
		t.Fatal("seeded user has empty password_hash in DB; test setup is broken")
	}

	user, err := loadUser(context.Background(), db, userID)
	if err != nil {
		t.Fatalf("loadUser: %v", err)
	}
	if user.PasswordHash != "" {
		t.Errorf("loadUser must not populate PasswordHash (L-9); got %q", user.PasswordHash)
	}
}

// TestLoadUser_PopulatesTokensValidAfter verifies loadUser reads the
// tokens_valid_after cutoff into the user struct so the Auth
// middleware can compare the token's iat against it.
func TestLoadUser_PopulatesTokensValidAfter(t *testing.T) {
	db := newTestAuthDB(t)
	userID := seedTestUser(t, db, "tva", "user", true)
	cutoff := time.Now().Add(-30 * time.Minute).UTC()
	if _, err := db.Exec("UPDATE users SET tokens_valid_after = ? WHERE id = ?", cutoff, userID); err != nil {
		t.Fatal(err)
	}

	user, err := loadUser(context.Background(), db, userID)
	if err != nil {
		t.Fatalf("loadUser: %v", err)
	}
	// Compare on the instant; the column stores second precision, so allow a
	// small skew rather than asserting exact equality.
	if user.TokensValidAfter.IsZero() {
		t.Fatal("expected tokens_valid_after to be populated, got zero value")
	}
	if d := user.TokensValidAfter.Sub(cutoff); d > time.Second || d < -time.Second {
		t.Errorf("tokens_valid_after = %v, want ~%v (skew %v)", user.TokensValidAfter, cutoff, d)
	}
}

// TestAuth_TokensValidAfterRevokesStaleToken is the M1 core regression: once
// tokens_valid_after is bumped past the token's iat (password reset / account
// disable), the access token is rejected and the session cookie is cleared,
// even though its signature and exp are still valid.
func TestAuth_TokensValidAfterRevokesStaleToken(t *testing.T) {
	db := newTestAuthDB(t)
	userID := seedTestUser(t, db, "stale", "user", true)
	user := &models.User{ID: userID, Username: "stale", Role: "user"}

	token, err := GenerateToken(user, testSecret, time.Hour)
	if err != nil {
		t.Fatal(err)
	}

	// Bump the cutoff one hour into the future so the token's iat (now) is
	// strictly before it.
	if _, err := db.Exec("UPDATE users SET tokens_valid_after = ? WHERE id = ?",
		time.Now().Add(time.Hour).UTC(), userID); err != nil {
		t.Fatal(err)
	}

	reached := false
	mw := Auth(db, testSecret, 0)
	handler := mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached = true
		w.WriteHeader(http.StatusOK)
	}))

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/dashboard", nil)
	r.AddCookie(&http.Cookie{Name: constants.SessionCookieName, Value: token})
	handler.ServeHTTP(w, r)

	if reached {
		t.Error("handler must not be reached for a token predating tokens_valid_after")
	}
	if w.Code != http.StatusSeeOther {
		t.Errorf("expected 303 redirect, got %d", w.Code)
	}
	if loc := w.Header().Get("Location"); !strings.HasSuffix(loc, "/login") {
		t.Errorf("expected redirect to /login, got %q", loc)
	}
	var cleared bool
	for _, c := range w.Result().Cookies() {
		if c.Name == constants.SessionCookieName && c.Value == "" {
			cleared = true
		}
	}
	if !cleared {
		t.Error("expected the session cookie to be cleared when a stale token is rejected")
	}
}

// TestAuth_CredentialVersionRevokesRotatedToken est la régression de rotation
// concurrente: une rotation de credentials (mot de passe, verrou manuel,
// désactivation) landing dans la même seconde que l'émission du jeton ne peut
// pas être vue par la comparaison iat/tokens_valid_after (granularité
// seconde) ; le compteur monotone credential_version, stocké dans le JWT et
// relu à chaque requête, doit tuer la session.
func TestAuth_CredentialVersionRevokesRotatedToken(t *testing.T) {
	db := newTestAuthDB(t)
	userID := seedTestUser(t, db, "rotcv", "user", true)

	user := &models.User{ID: userID, Username: "rotcv", Role: "user"}
	token, err := GenerateToken(user, testSecret, time.Hour)
	if err != nil {
		t.Fatal(err)
	}

	// Rotation landing immediately after issuance (same second).
	if _, err := db.Exec("UPDATE users SET credential_version = credential_version + 1 WHERE id = ?", userID); err != nil {
		t.Fatal(err)
	}

	reached := false
	mw := Auth(db, testSecret, 0)
	handler := mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached = true
		w.WriteHeader(http.StatusOK)
	}))

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/dashboard", nil)
	r.AddCookie(&http.Cookie{Name: constants.SessionCookieName, Value: token})
	handler.ServeHTTP(w, r)

	if reached {
		t.Error("handler must not be reached for a token carrying a stale credential_version")
	}
	if loc := w.Header().Get("Location"); !strings.HasSuffix(loc, "/login") {
		t.Errorf("expected redirect to /login, got %q", loc)
	}

	// Control: a token minted with the bumped version authenticates.
	freshUser, err := loadUser(context.Background(), db, userID)
	if err != nil {
		t.Fatalf("loadUser: %v", err)
	}
	freshToken, err := GenerateToken(freshUser, testSecret, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	w = httptest.NewRecorder()
	r = httptest.NewRequest(http.MethodGet, "/dashboard", nil)
	r.AddCookie(&http.Cookie{Name: constants.SessionCookieName, Value: freshToken})
	handler.ServeHTTP(w, r)
	if w.Code != http.StatusOK || !reached {
		t.Errorf("token minted with the current version must authenticate: code=%d reached=%v", w.Code, reached)
	}
}

// TestAuth_ManualLockFreezesSession vérifie que le verrou manuel est contrôlé
// à chaque requête, pas seulement au login: un jeton émis avant le verrou (ou
// dans la même seconde) ne doit pas garder le compte gelé utilisable.
func TestAuth_ManualLockFreezesSession(t *testing.T) {
	db := newTestAuthDB(t)
	userID := seedTestUser(t, db, "frozen", "user", true)

	token, err := GenerateToken(&models.User{ID: userID, Username: "frozen", Role: "user"}, testSecret, time.Hour)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := db.Exec("UPDATE users SET manual_lock_until = ? WHERE id = ?",
		time.Now().Add(time.Hour).UTC(), userID); err != nil {
		t.Fatal(err)
	}

	reached := false
	mw := Auth(db, testSecret, 0)
	handler := mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached = true
		w.WriteHeader(http.StatusOK)
	}))

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/dashboard", nil)
	r.AddCookie(&http.Cookie{Name: constants.SessionCookieName, Value: token})
	handler.ServeHTTP(w, r)

	if reached {
		t.Error("handler must not be reached while the account is manually locked")
	}
	if loc := w.Header().Get("Location"); !strings.HasSuffix(loc, "/login") {
		t.Errorf("expected redirect to /login, got %q", loc)
	}
}

// TestLoadUser_PopulatesCredentialState vérifie que loadUser charge la
// version monotone et le verrou manuel, dont dépendent les contrôles du
// middleware Auth à chaque requête.
func TestLoadUser_PopulatesCredentialState(t *testing.T) {
	db := newTestAuthDB(t)
	userID := seedTestUser(t, db, "credstate", "user", true)
	lockUntil := time.Now().Add(time.Hour).UTC()
	if _, err := db.Exec("UPDATE users SET credential_version = 7, manual_lock_until = ? WHERE id = ?", lockUntil, userID); err != nil {
		t.Fatal(err)
	}

	user, err := loadUser(context.Background(), db, userID)
	if err != nil {
		t.Fatalf("loadUser: %v", err)
	}
	if user.CredentialVersion != 7 {
		t.Errorf("CredentialVersion = %d, want 7", user.CredentialVersion)
	}
	if !time.Now().Before(user.ManualLockUntil) {
		t.Errorf("ManualLockUntil %v should be in the future (seeded %v)", user.ManualLockUntil, lockUntil)
	}
}

// TestAuth_TokensValidAfterAllowsFreshToken complements the revocation test:
// when tokens_valid_after lies in the past (the epoch default, or set before
// the token was issued), a valid token still authenticates.
func TestAuth_TokensValidAfterAllowsFreshToken(t *testing.T) {
	db := newTestAuthDB(t)
	userID := seedTestUser(t, db, "fresh", "user", true)

	// Leave the epoch default in place and issue a normal token.
	token, err := GenerateToken(&models.User{ID: userID, Username: "fresh", Role: "user"}, testSecret, time.Hour)
	if err != nil {
		t.Fatal(err)
	}

	reached := false
	mw := Auth(db, testSecret, 0)
	handler := mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached = true
		w.WriteHeader(http.StatusOK)
	}))

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/dashboard", nil)
	r.AddCookie(&http.Cookie{Name: constants.SessionCookieName, Value: token})
	handler.ServeHTTP(w, r)

	if !reached {
		t.Error("handler should be reached for a fresh token with epoch tokens_valid_after")
	}
	if w.Code != http.StatusOK {
		t.Errorf("expected 200, got %d", w.Code)
	}
}

// TestAPIKeyAuth_LastUsedWriteCoarsened guards the write coarsening: two
// authenticated requests within the interval must not rewrite last_used_at
// (the UPDATE used to run on every request — on SQLite's single serialised
// writer it was the dominant cost of API authentication), while a request
// after the interval must refresh it.
func TestAPIKeyAuth_LastUsedWriteCoarsened(t *testing.T) {
	db := newTestAuthDB(t)
	userID := seedTestUser(t, db, "coarsened", "user", true)
	seedTestAPIKey(t, db, userID, "coarse-key", nil)

	tracker := newAPIKeyLastUsedTracker()
	handler := apiKeyAuth(db, tracker, models.SurfaceAPI, 0)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	lastUsed := func() time.Time {
		t.Helper()
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodGet, "/api/v1/zones", nil)
		r.Header.Set("X-API-Key", "coarse-key")
		handler.ServeHTTP(w, r)
		if w.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d", w.Code)
		}
		var last sql.NullTime
		if err := db.QueryRow("SELECT last_used_at FROM api_keys WHERE key_hash = ?", HashAPIKey("coarse-key")).Scan(&last); err != nil {
			t.Fatalf("query last_used_at: %v", err)
		}
		if !last.Valid {
			t.Fatal("last_used_at must be set after a successful authentication")
		}
		return last.Time
	}

	first := lastUsed()
	second := lastUsed()
	if !first.Equal(second) {
		t.Errorf("two requests within the interval must not rewrite last_used_at: %v vs %v", first, second)
	}

	// Age the tracker entry past the interval (simulating a minute of
	// inactivity without sleeping): the next request must write fresh state.
	tracker.mu.Lock()
	tracker.written[HashAPIKey("coarse-key")] = time.Now().UTC().Add(-2 * apiKeyLastUsedWriteInterval)
	tracker.mu.Unlock()
	third := lastUsed()
	if third.Equal(first) {
		t.Error("a request after the interval must refresh last_used_at")
	}
}

// TestAPIKeyLastUsedTracker_CompactsPastMaxEntries pins the memory bound:
// when the map outgrows apiKeyTrackerMaxEntries, stale entries (older than
// the write interval) are dropped and re-seeded by the next use; fresh ones
// survive.
func TestAPIKeyLastUsedTracker_CompactsPastMaxEntries(t *testing.T) {
	tr := newAPIKeyLastUsedTracker()
	now := time.Now().UTC()

	tr.mu.Lock()
	for i := 0; i < apiKeyTrackerMaxEntries+10; i++ {
		tr.written["stale-"+strconv.Itoa(i)] = now.Add(-2 * apiKeyLastUsedWriteInterval)
	}
	tr.written["fresh"] = now
	tr.compactLocked(now)
	kept := len(tr.written)
	tr.mu.Unlock()

	if kept != 1 {
		t.Errorf("compaction must keep only the fresh entry, kept %d", kept)
	}
	tr.mu.Lock()
	_, ok := tr.written["fresh"]
	tr.mu.Unlock()
	if !ok {
		t.Error("the fresh entry must survive compaction")
	}
}

// TestRequireAdmin_APIRequestJSONEnvelope locks the API variant of the admin
// gate: mounted on /api/v1, its 403 must use the standard JSON envelope
// ({"error","code","message"}) like every other API error, not text/plain —
// an API client used to receive plain text exclusively on middleware
// rejections.
func TestRequireAdmin_APIRequestJSONEnvelope(t *testing.T) {
	regular := &models.User{ID: 2, Username: "user", Role: "user"}

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/api/v1/users", nil)
	r = r.WithContext(context.WithValue(r.Context(), UserContextKey, regular))

	RequireAdmin(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("next handler must not be reached")
	})).ServeHTTP(w, r)

	if w.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d", w.Code)
	}
	if ct := w.Header().Get("Content-Type"); ct != "application/json" {
		t.Fatalf("expected application/json, got %q", ct)
	}
	assertAPIErrorEnvelope(t, w, "FORBIDDEN")
}

// TestRequireAdmin_WebRequestStaysPlainText pins the web side of the switch:
// the same rejection on a web route keeps its historical plain-text body.
func TestRequireAdmin_WebRequestStaysPlainText(t *testing.T) {
	regular := &models.User{ID: 2, Username: "user", Role: "user"}

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/admin/users", nil)
	r = r.WithContext(context.WithValue(r.Context(), UserContextKey, regular))

	RequireAdmin(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("next handler must not be reached")
	})).ServeHTTP(w, r)

	if w.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d", w.Code)
	}
	if body := w.Body.String(); body != "Forbidden\n" {
		t.Errorf("web rejection must keep the plain-text body, got %q", body)
	}
}

// assertAPIErrorEnvelope decodes the API error envelope and checks its code.
func assertAPIErrorEnvelope(t *testing.T, w *httptest.ResponseRecorder, wantCode string) {
	t.Helper()
	var body struct {
		Error   string `json:"error"`
		Code    string `json:"code"`
		Message string `json:"message"`
	}
	if err := json.NewDecoder(w.Body).Decode(&body); err != nil {
		t.Fatalf("decode envelope: %v (body: %s)", err, w.Body.String())
	}
	if body.Code != wantCode {
		t.Errorf("envelope code = %q, want %q", body.Code, wantCode)
	}
	if body.Error == "" || body.Message == "" {
		t.Errorf("envelope error/message must be non-empty, got %+v", body)
	}
}

// TestAPIKeyAuth_ManuallyLockedOwnerDenied is the lock-bypass regression: an
// API key of an admin-frozen account used to keep working, because apiKeyAuth
// only checked `enabled` and the key's own expiry. The manual lock must freeze
// the account on every authentication path.
func TestAPIKeyAuth_ManuallyLockedOwnerDenied(t *testing.T) {
	db := newTestAuthDB(t)
	userID := seedTestUser(t, db, "lockedowner", "user", true)
	seedTestAPIKey(t, db, userID, "locked-owner-key", nil)
	if _, err := db.Exec("UPDATE users SET manual_lock_until = ? WHERE id = ?",
		time.Now().Add(time.Hour).UTC(), userID); err != nil {
		t.Fatalf("seed manual lock: %v", err)
	}

	mw := APIKeyAuth(db, models.SurfaceAPI, 0)
	reached := false
	handler := mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached = true
		w.WriteHeader(http.StatusOK)
	}))

	do := func(key string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodGet, "/api/v1/zones", nil)
		r.Header.Set("X-API-Key", key)
		handler.ServeHTTP(w, r)
		return w
	}

	w := do("locked-owner-key")
	if reached || w.Code != http.StatusUnauthorized {
		t.Fatalf("key of a manually locked owner must be refused: code=%d reached=%v", w.Code, reached)
	}

	// Control: once the lock is lifted the same key authenticates again.
	if _, err := db.Exec("UPDATE users SET manual_lock_until = NULL WHERE id = ?", userID); err != nil {
		t.Fatalf("clear manual lock: %v", err)
	}
	if w := do("locked-owner-key"); w.Code != http.StatusOK {
		t.Errorf("expected 200 after the lock was lifted, got %d (%s)", w.Code, w.Body.String())
	}
}

// TestAPIKeyAuth_CredentialVersionRevokesSameSecondKey is the same-second
// regression: the tokens_valid_after cutoff is truncated to the second, so a
// key minted within the same second as a rotation used to survive the
// created_at comparison. The monotonic credential_version recorded at key
// creation now revokes it regardless of the clock.
func TestAPIKeyAuth_CredentialVersionRevokesSameSecondKey(t *testing.T) {
	db := newTestAuthDB(t)
	userID := seedTestUser(t, db, "samesecond", "user", true)
	seedTestAPIKey(t, db, userID, "same-second-key", nil) // credential_version 0

	// Rotation landing in the same second as the key creation: bump the
	// monotonic counter exactly like every rotation path does, with no
	// clock movement — a timestamp comparison cannot observe this.
	if _, err := db.Exec("UPDATE users SET credential_version = credential_version + 1 WHERE id = ?", userID); err != nil {
		t.Fatalf("bump version: %v", err)
	}

	do := func(key string) *httptest.ResponseRecorder {
		mw := APIKeyAuth(db, models.SurfaceAPI, 0)
		reached := false
		handler := mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			reached = true
		}))
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodGet, "/api/v1/zones", nil)
		r.Header.Set("X-API-Key", key)
		handler.ServeHTTP(w, r)
		if reached {
			t.Fatalf("key %q must not reach the handler", key)
		}
		return w
	}

	w := do("same-second-key")
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("a key minted before a same-second rotation must be refused, got %d", w.Code)
	}

	// Control: a key minted after the rotation carries the current version
	// and authenticates.
	seedTestAPIKey(t, db, userID, "fresh-after-rotation", nil)
	if _, err := db.Exec("UPDATE api_keys SET credential_version = 1 WHERE key_hash = ?", HashAPIKey("fresh-after-rotation")); err != nil {
		t.Fatalf("set key version: %v", err)
	}
	mw := APIKeyAuth(db, models.SurfaceAPI, 0)
	reached := false
	handler := mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached = true
	}))
	w = httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/api/v1/zones", nil)
	r.Header.Set("X-API-Key", "fresh-after-rotation")
	handler.ServeHTTP(w, r)
	if w.Code != http.StatusOK || !reached {
		t.Errorf("a key minted after the rotation must authenticate: code=%d reached=%v", w.Code, reached)
	}
}

// TestAPIKeyAuth_CredentialRotationCutoffDenied is the rotation-survival
// regression: tokens_valid_after is bumped on every credential-changing event
// (password change/reset, disable, manual lock) and already kills JWTs minted
// before the cutoff — an API key created before it must not outlive the
// rotation either.
func TestAPIKeyAuth_CredentialRotationCutoffDenied(t *testing.T) {
	db := newTestAuthDB(t)
	userID := seedTestUser(t, db, "rotated", "user", true)
	seedTestAPIKey(t, db, userID, "stale-rotation-key", nil)
	seedTestAPIKey(t, db, userID, "fresh-rotation-key", nil)

	// Backdate the stale key, then bump the cutoff to now (as an admin
	// password reset or lock would).
	staleHash := func() string {
		h := sha256.Sum256([]byte("stale-rotation-key"))
		return hex.EncodeToString(h[:])
	}()
	if _, err := db.Exec("UPDATE api_keys SET created_at = ? WHERE key_hash = ?",
		time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC), staleHash); err != nil {
		t.Fatalf("backdate key: %v", err)
	}
	if _, err := db.Exec("UPDATE users SET tokens_valid_after = ? WHERE id = ?",
		time.Now().UTC().Truncate(time.Second), userID); err != nil {
		t.Fatalf("bump cutoff: %v", err)
	}

	mw := APIKeyAuth(db, models.SurfaceAPI, 0)
	reached := false
	handler := mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached = true
		w.WriteHeader(http.StatusOK)
	}))

	do := func(key string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodGet, "/api/v1/zones", nil)
		r.Header.Set("X-API-Key", key)
		handler.ServeHTTP(w, r)
		return w
	}

	w := do("stale-rotation-key")
	if reached || w.Code != http.StatusUnauthorized {
		t.Fatalf("key predating the cutoff must be refused: code=%d reached=%v", w.Code, reached)
	}
	if !strings.Contains(w.Body.String(), "api_key_invalidated") {
		t.Errorf("expected the api_key_invalidated envelope, got %s", w.Body.String())
	}

	if w := do("fresh-rotation-key"); w.Code != http.StatusOK {
		t.Errorf("key created after the cutoff must stay valid, got %d (%s)", w.Code, w.Body.String())
	}
}

// TestAPIKeyAuth_SurfaceMismatch locks the surface split: an api:* key must be
// refused on the MCP surface and an mcp:* key on the REST surface, both with
// 403 API_KEY_SCOPE_MISMATCH, and a refused usage must not bump last_used_at.
func TestAPIKeyAuth_SurfaceMismatch(t *testing.T) {
	db := newTestAuthDB(t)
	userID := seedTestUser(t, db, "surfaceuser", "user", true)
	seedTestAPIKeyScope(t, db, userID, "api-key", nil, models.ScopeAPIWrite)
	seedTestAPIKeyScope(t, db, userID, "mcp-key", nil, models.ScopeMCPWrite)

	do := func(key string, surface models.APIKeySurface) *httptest.ResponseRecorder {
		mw := APIKeyAuth(db, surface, 0)
		handler := mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			t.Error("handler must not be reached on a surface mismatch")
			w.WriteHeader(http.StatusOK)
		}))
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodGet, "/x", nil)
		r.Header.Set("X-API-Key", key)
		handler.ServeHTTP(w, r)
		return w
	}

	w := do("api-key", models.SurfaceMCP)
	if w.Code != http.StatusForbidden {
		t.Errorf("api key on MCP surface: expected 403, got %d", w.Code)
	}
	assertJSONError(t, w, "api_key_wrong_surface")

	w = do("mcp-key", models.SurfaceAPI)
	if w.Code != http.StatusForbidden {
		t.Errorf("mcp key on API surface: expected 403, got %d", w.Code)
	}
	assertJSONError(t, w, "api_key_wrong_surface")

	for _, key := range []string{"api-key", "mcp-key"} {
		var lastUsed sql.NullTime
		if err := db.QueryRow("SELECT last_used_at FROM api_keys WHERE key_hash = ?", HashAPIKey(key)).Scan(&lastUsed); err != nil {
			t.Fatalf("query last_used_at: %v", err)
		}
		if lastUsed.Valid {
			t.Errorf("last_used_at must stay NULL after a refused usage, key %s", key)
		}
	}
}

// TestAPIKeyAuth_UnknownScopeFailsClosed guards the fail-closed rule: a scope
// value in the database that the parse allow-list rejects (hand-edited row,
// future code) must authenticate as nothing — 401, handler unreached.
func TestAPIKeyAuth_UnknownScopeFailsClosed(t *testing.T) {
	db := newTestAuthDB(t)
	userID := seedTestUser(t, db, "bogusscope", "user", true)
	seedTestAPIKeyScope(t, db, userID, "bogus-key", nil, models.APIKeyScope("api:admin"))

	mw := APIKeyAuth(db, models.SurfaceAPI, 0)
	handler := mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("handler must not be reached for an unreadable scope")
		w.WriteHeader(http.StatusOK)
	}))

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/api/v1/zones", nil)
	r.Header.Set("X-API-Key", "bogus-key")
	handler.ServeHTTP(w, r)

	if w.Code != http.StatusUnauthorized {
		t.Errorf("expected 401 for an unreadable scope, got %d", w.Code)
	}
}

// TestAPIKeyAuth_ScopeInContext verifies the scope is stored in the request
// context after a successful authentication, for both surfaces.
func TestAPIKeyAuth_ScopeInContext(t *testing.T) {
	db := newTestAuthDB(t)
	userID := seedTestUser(t, db, "scopesess", "user", true)
	seedTestAPIKeyScope(t, db, userID, "read-key", nil, models.ScopeAPIRead)
	seedTestAPIKeyScope(t, db, userID, "mcpread-key", nil, models.ScopeMCPRead)

	do := func(key string, surface models.APIKeySurface) (models.APIKeyScope, bool) {
		mw := APIKeyAuth(db, surface, 0)
		var scope models.APIKeyScope
		var ok bool
		handler := mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			scope, ok = APIKeyScopeFromContext(r.Context())
			w.WriteHeader(http.StatusOK)
		}))
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodGet, "/x", nil)
		r.Header.Set("X-API-Key", key)
		handler.ServeHTTP(w, r)
		if w.Code != http.StatusOK {
			t.Fatalf("expected 200 for %s, got %d (%s)", key, w.Code, w.Body.String())
		}
		return scope, ok
	}

	if scope, ok := do("read-key", models.SurfaceAPI); !ok || scope != models.ScopeAPIRead {
		t.Errorf("api:read key: scope in context = %q ok=%v, want api:read true", scope, ok)
	}
	if scope, ok := do("mcpread-key", models.SurfaceMCP); !ok || scope != models.ScopeMCPRead {
		t.Errorf("mcp:read key: scope in context = %q ok=%v, want mcp:read true", scope, ok)
	}
}

// TestAPIKeyAuth_ExpiredBeatsScope verifies the control order: an expired key
// answers API_KEY_EXPIRED even when its scope would mismatch the surface too.
// The owner additionally violates the password policy (forced change pending
// and password aged past max_age_days) so the test also pins the precedence of
// the key-level expiry control over the owner password-policy refusals.
func TestAPIKeyAuth_ExpiredBeatsScope(t *testing.T) {
	db := newTestAuthDB(t)
	userID := seedTestUser(t, db, "expiredscope", "user", true)
	past := time.Now().Add(-time.Hour)
	seedTestAPIKeyScope(t, db, userID, "expired-mcp-key", &past, models.ScopeMCPWrite)

	// Owner-side password-policy violations: a forced change pending and a
	// password older than the 1-day max age. Neither may shadow the key's
	// own API_KEY_EXPIRED answer.
	if _, err := db.Exec("UPDATE users SET must_change_password = 1, password_changed_at = ? WHERE id = ?",
		time.Now().Add(-48*time.Hour).UTC(), userID); err != nil {
		t.Fatalf("make owner violate the password policy: %v", err)
	}

	mw := APIKeyAuth(db, models.SurfaceAPI, 1)
	handler := mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("handler must not be reached for an expired key")
		w.WriteHeader(http.StatusOK)
	}))

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/api/v1/zones", nil)
	r.Header.Set("X-API-Key", "expired-mcp-key")
	handler.ServeHTTP(w, r)

	if w.Code != http.StatusUnauthorized {
		t.Errorf("expected 401, got %d", w.Code)
	}
	assertJSONError(t, w, "api_key_expired")
}

// TestRequireWriteScope walks the method x scope table for the /api/v1 mount:
// safe methods pass for every scope, writes need a write scope, and a missing
// scope in the context (wiring error) fails closed.
func TestRequireWriteScope(t *testing.T) {
	reached := false
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached = true
		w.WriteHeader(http.StatusOK)
	})

	do := func(method string, scope models.APIKeyScope, withScope bool) *httptest.ResponseRecorder {
		reached = false
		handler := RequireWriteScope(next)
		w := httptest.NewRecorder()
		r := httptest.NewRequest(method, "/api/v1/zones", nil)
		if withScope {
			r = r.WithContext(context.WithValue(r.Context(), APIKeyScopeContextKey, scope))
		}
		handler.ServeHTTP(w, r)
		return w
	}

	readScopes := []models.APIKeyScope{models.ScopeAPIRead, models.ScopeMCPRead}
	writeScopes := []models.APIKeyScope{models.ScopeAPIWrite, models.ScopeMCPWrite}
	safe := []string{http.MethodGet, http.MethodHead, http.MethodOptions}
	unsafe := []string{http.MethodPost, http.MethodPut, http.MethodDelete, http.MethodPatch}

	for _, method := range safe {
		for _, scope := range append(append([]models.APIKeyScope{}, readScopes...), writeScopes...) {
			if w := do(method, scope, true); w.Code != http.StatusOK || !reached {
				t.Errorf("%s with %s: expected pass, got %d reached=%v", method, scope, w.Code, reached)
			}
		}
	}

	for _, method := range unsafe {
		for _, scope := range readScopes {
			reached = false
			w := do(method, scope, true)
			if reached || w.Code != http.StatusForbidden {
				t.Errorf("%s with %s: expected 403 no-pass, got %d reached=%v", method, scope, w.Code, reached)
			}
			assertJSONError(t, w, "insufficient_scope")
		}
		for _, scope := range writeScopes {
			if w := do(method, scope, true); w.Code != http.StatusOK || !reached {
				t.Errorf("%s with %s: expected pass, got %d reached=%v", method, scope, w.Code, reached)
			}
		}
		// Absent scope (session request / wiring error) fails closed.
		reached = false
		w := do(method, "", false)
		if reached || w.Code != http.StatusForbidden {
			t.Errorf("%s without scope: expected 403 fail-closed, got %d reached=%v", method, w.Code, reached)
		}
	}
}

// TestRequireDNSAdmin walks the role matrix for the DNS-admin gate: it must
// admit admin AND operator roles (the DNS operator role may manage zones,
// records, templates and TSIG keys) while refusing plain users and
// unauthenticated requests, mirroring RequireAdmin's table.
func TestRequireDNSAdmin(t *testing.T) {
	admin := &models.User{ID: 1, Username: "admin", Role: "admin"}
	operator := &models.User{ID: 3, Username: "operator", Role: "operator"}
	regular := &models.User{ID: 2, Username: "user", Role: "user"}

	tests := []struct {
		name       string
		user       *models.User
		wantStatus int
	}{
		{"admin allowed", admin, http.StatusOK},
		{"operator allowed", operator, http.StatusOK},
		{"user forbidden", regular, http.StatusForbidden},
		{"nil user", nil, http.StatusForbidden},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			r := httptest.NewRequest(http.MethodGet, "/zones", nil)
			if tt.user != nil {
				ctx := context.WithValue(r.Context(), UserContextKey, tt.user)
				r = r.WithContext(ctx)
			}

			reached := false
			handler := RequireDNSAdmin(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				reached = true
				w.WriteHeader(http.StatusOK)
			}))
			handler.ServeHTTP(w, r)

			if w.Code != tt.wantStatus {
				t.Errorf("expected status %d, got %d", tt.wantStatus, w.Code)
			}
			if reached != (tt.wantStatus == http.StatusOK) {
				t.Errorf("reached = %v, want %v for status %d", reached, tt.wantStatus == http.StatusOK, tt.wantStatus)
			}
		})
	}
}

// serveAPIKeyAuth drives one request through the private apiKeyAuth with an
// explicit last-used tracker, returning the recorder and whether the wrapped
// handler ran. The password-policy tests below mirror the tracker-driven
// harness used by the last_used_at tests.
func serveAPIKeyAuth(db *database.DB, surface models.APIKeySurface, maxAgeDays int, key string) (*httptest.ResponseRecorder, bool) {
	tracker := newAPIKeyLastUsedTracker()
	reached := false
	handler := apiKeyAuth(db, tracker, surface, maxAgeDays)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached = true
		w.WriteHeader(http.StatusOK)
	}))
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/api/v1/zones", nil)
	r.Header.Set("X-API-Key", key)
	handler.ServeHTTP(w, r)
	return w, reached
}

// TestAPIKeyAuth_MustChangePasswordRefused locks the new owner-side refusal:
// an owner flagged must_change_password (forced change pending) must have
// every API key refused with 401 API_KEY_INVALIDATED — a long-lived API key
// must not outlive the credential state that should have revoked it. The flag
// is set directly on the users row AFTER key creation so credential_version
// still matches: the refusal under test is the must_change branch, not the
// rotation guard. Exercised through the public APIKeyAuth wrapper.
func TestAPIKeyAuth_MustChangePasswordRefused(t *testing.T) {
	db := newTestAuthDB(t)
	userID := seedTestUser(t, db, "mustchange", "user", true)
	seedTestAPIKey(t, db, userID, "must-change-key", nil)

	if _, err := db.Exec("UPDATE users SET must_change_password = 1 WHERE id = ?", userID); err != nil {
		t.Fatalf("flag must_change_password: %v", err)
	}

	reached := false
	mw := APIKeyAuth(db, models.SurfaceAPI, 0)
	handler := mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached = true
		w.WriteHeader(http.StatusOK)
	}))

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/api/v1/zones", nil)
	r.Header.Set("X-API-Key", "must-change-key")
	handler.ServeHTTP(w, r)

	if reached || w.Code != http.StatusUnauthorized {
		t.Fatalf("key of an owner pending a password change must be refused: code=%d reached=%v", w.Code, reached)
	}
	assertJSONError(t, w, "api_key_invalidated")

	// Control: clearing the flag (self-service change completed) restores
	// authentication without touching credential_version.
	if _, err := db.Exec("UPDATE users SET must_change_password = 0 WHERE id = ?", userID); err != nil {
		t.Fatalf("clear must_change_password: %v", err)
	}
	if w, reached := serveAPIKeyAuth(db, models.SurfaceAPI, 0, "must-change-key"); w.Code != http.StatusOK || !reached {
		t.Errorf("key must authenticate once the forced change is cleared: code=%d reached=%v", w.Code, reached)
	}
}

// TestAPIKeyAuth_PasswordExpiredRefused locks the second owner-side refusal:
// a password aged past password.max_age_days (here maxAgeDays=1 with
// password_changed_at 2 days ago) refuses every API key with 401
// API_KEY_INVALIDATED — the API key must not be a bypass around password
// expiry.
func TestAPIKeyAuth_PasswordExpiredRefused(t *testing.T) {
	db := newTestAuthDB(t)
	userID := seedTestUser(t, db, "agedout", "user", true)
	seedTestAPIKey(t, db, userID, "aged-password-key", nil)

	if _, err := db.Exec("UPDATE users SET password_changed_at = ? WHERE id = ?",
		time.Now().Add(-48*time.Hour).UTC(), userID); err != nil {
		t.Fatalf("backdate password_changed_at: %v", err)
	}

	w, reached := serveAPIKeyAuth(db, models.SurfaceAPI, 1, "aged-password-key")
	if reached || w.Code != http.StatusUnauthorized {
		t.Fatalf("key of an owner with an expired password must be refused: code=%d reached=%v", w.Code, reached)
	}
	assertJSONError(t, w, "api_key_invalidated")
}

// TestAPIKeyAuth_PasswordWithinPolicyPasses is the control for the expiry
// refusal: the same 2-day-old password with a 30-day policy authenticates.
func TestAPIKeyAuth_PasswordWithinPolicyPasses(t *testing.T) {
	db := newTestAuthDB(t)
	userID := seedTestUser(t, db, "withinpolicy", "user", true)
	seedTestAPIKey(t, db, userID, "within-policy-key", nil)

	if _, err := db.Exec("UPDATE users SET password_changed_at = ? WHERE id = ?",
		time.Now().Add(-48*time.Hour).UTC(), userID); err != nil {
		t.Fatalf("set password_changed_at: %v", err)
	}

	if w, reached := serveAPIKeyAuth(db, models.SurfaceAPI, 30, "within-policy-key"); w.Code != http.StatusOK || !reached {
		t.Errorf("key within the password policy must authenticate: code=%d reached=%v (%s)", w.Code, reached, w.Body.String())
	}
}

// TestAPIKeyAuth_PasswordExpiryDisabledPasses pins the disabled-policy
// semantics: maxAgeDays=0 (password.max_age_days default) means passwords
// never expire, even with an ancient password_changed_at.
func TestAPIKeyAuth_PasswordExpiryDisabledPasses(t *testing.T) {
	db := newTestAuthDB(t)
	userID := seedTestUser(t, db, "expirydisabled", "user", true)
	seedTestAPIKey(t, db, userID, "expiry-disabled-key", nil)

	if _, err := db.Exec("UPDATE users SET password_changed_at = ? WHERE id = ?",
		time.Now().Add(-400*24*time.Hour).UTC(), userID); err != nil {
		t.Fatalf("backdate password_changed_at: %v", err)
	}

	if w, reached := serveAPIKeyAuth(db, models.SurfaceAPI, 0, "expiry-disabled-key"); w.Code != http.StatusOK || !reached {
		t.Errorf("maxAgeDays=0 must disable expiry: code=%d reached=%v (%s)", w.Code, reached, w.Body.String())
	}
}

// TestAPIKeyAuth_PasswordlessOwnerSkipsExpiry locks the SSO-provisioned
// account fix: a user with has_local_password = 0 (no local password) must NOT
// have API keys refused by the password.max_age_days expiry check, because
// there is no local password whose age could expire. The marker is what the
// middleware reads; the hash shape is not inspected here (new SSO rows store
// bcrypt, legacy rows hex — both passwordless). The row is shaped exactly like
// an SSO-provisioned one: password_changed_at anchored at provisioning time,
// 400 days ago here, far past the 1-day policy applied below. The marker-1
// counterpart (an aged LOCAL password is refused) stays locked by
// TestAPIKeyAuth_PasswordExpiredRefused via the column DEFAULT 1.
func TestAPIKeyAuth_PasswordlessOwnerSkipsExpiry(t *testing.T) {
	db := newTestAuthDB(t)
	userID := seedTestUser(t, db, "ssopasswordless", "user", true)
	seedTestAPIKey(t, db, userID, "sso-passwordless-key", nil)

	// Simulate an SSO-provisioned account: no local password (marker 0) and
	// an age anchor far past the 1-day policy used below.
	if _, err := db.Exec("UPDATE users SET has_local_password = 0, password_changed_at = ? WHERE id = ?",
		time.Now().Add(-400*24*time.Hour).UTC(), userID); err != nil {
		t.Fatalf("mark user passwordless + backdate password_changed_at: %v", err)
	}

	mw := APIKeyAuth(db, models.SurfaceAPI, 1)
	handler := mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user := GetUser(r)
		if user == nil {
			t.Error("expected user in context for a passwordless owner's key")
		} else if user.ID != userID {
			t.Errorf("expected user ID %d, got %d", userID, user.ID)
		}
		w.WriteHeader(http.StatusOK)
	}))

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/api/v1/zones", nil)
	r.Header.Set("X-API-Key", "sso-passwordless-key")
	handler.ServeHTTP(w, r)

	if w.Code != http.StatusOK {
		t.Errorf("passwordless owner must not be refused by password expiry: code=%d body=%s", w.Code, w.Body.String())
	}
}

// TestAPIKeyAuth_PasswordlessMustChangeStillRefused locks the unchanged half
// of the owner-side refusal: must_change_password applies regardless of the
// has_local_password marker — a forced change (e.g. after an admin reset)
// must still refuse every API key with 401 API_KEY_INVALIDATED, even for an
// account that has no local password. maxAgeDays=0 takes the expiry branch
// out of play, so the refusal under test is the must-change branch alone.
func TestAPIKeyAuth_PasswordlessMustChangeStillRefused(t *testing.T) {
	db := newTestAuthDB(t)
	userID := seedTestUser(t, db, "ssomustchange", "user", true)
	seedTestAPIKey(t, db, userID, "sso-mustchange-key", nil)

	if _, err := db.Exec("UPDATE users SET has_local_password = 0, must_change_password = 1 WHERE id = ?", userID); err != nil {
		t.Fatalf("mark user passwordless + flag must_change_password: %v", err)
	}

	w, reached := serveAPIKeyAuth(db, models.SurfaceAPI, 0, "sso-mustchange-key")
	if reached || w.Code != http.StatusUnauthorized {
		t.Fatalf("passwordless owner pending a forced change must still be refused: code=%d reached=%v", w.Code, reached)
	}
	assertJSONError(t, w, "api_key_invalidated")
}

// TestAPIKeyAuth_MustChangeBeatsScope locks the control order: the owner-side
// must_change_password refusal answers API_KEY_INVALIDATED even when the
// key's scope would also mismatch the surface — the wrong-surface answer
// (403 API_KEY_SCOPE_MISMATCH) must not leak for a key that is already
// invalidated.
func TestAPIKeyAuth_MustChangeBeatsScope(t *testing.T) {
	db := newTestAuthDB(t)
	userID := seedTestUser(t, db, "mustchangescope", "user", true)
	// mcp:* scope presented on the REST surface: both a policy violation and
	// a surface mismatch are in play.
	seedTestAPIKeyScope(t, db, userID, "must-change-mcp-key", nil, models.ScopeMCPWrite)

	if _, err := db.Exec("UPDATE users SET must_change_password = 1 WHERE id = ?", userID); err != nil {
		t.Fatalf("flag must_change_password: %v", err)
	}

	w, reached := serveAPIKeyAuth(db, models.SurfaceAPI, 0, "must-change-mcp-key")
	if reached || w.Code != http.StatusUnauthorized {
		t.Fatalf("owner-side refusal must win over the scope mismatch: code=%d reached=%v", w.Code, reached)
	}
	assertJSONError(t, w, "api_key_invalidated")
}

// TestAPIKeyAuthAndRateLimitKeyAgree pins that the extraction behind apiKeyAuth
// and the one behind APIKeyRateLimitKey reach the same verdict for every
// header spelling: a spelling accepted by authentication but ignored by the
// per-key rate limiter would authenticate while escaping its rate-limit
// bucket — only the per-IP limiter would remain, bypassable by rotating
// source IPs. Documented spellings (X-API-Key, Authorization: Bearer <key>)
// authenticate AND land in the SHA-256 bucket; every other spelling is
// refused with the 401 UNAUTHORIZED envelope and produces no limiter key.
func TestAPIKeyAuthAndRateLimitKeyAgree(t *testing.T) {
	db := newTestAuthDB(t)
	userID := seedTestUser(t, db, "parity", "user", true)
	seedTestAPIKey(t, db, userID, "parity-key", nil)

	cases := []struct {
		name        string
		setHeader   func(*http.Request)
		wantReached bool
		wantLimiter string
	}{
		{
			name:        "X-API-Key authenticates and lands in bucket",
			setHeader:   func(r *http.Request) { r.Header.Set("X-API-Key", "parity-key") },
			wantReached: true,
			wantLimiter: HashAPIKey("parity-key"),
		},
		{
			name:        "Authorization Bearer authenticates and lands in bucket",
			setHeader:   func(r *http.Request) { r.Header.Set("Authorization", "Bearer parity-key") },
			wantReached: true,
			wantLimiter: HashAPIKey("parity-key"),
		},
		{
			name:        "bare Authorization is refused and has no bucket",
			setHeader:   func(r *http.Request) { r.Header.Set("Authorization", "parity-key") },
			wantReached: false,
			wantLimiter: "",
		},
		{
			name:        "Basic scheme is refused and has no bucket",
			setHeader:   func(r *http.Request) { r.Header.Set("Authorization", "Basic dXNlcjpwYXNz") },
			wantReached: false,
			wantLimiter: "",
		},
		{
			name:        "Bearer with empty credential is refused and has no bucket",
			setHeader:   func(r *http.Request) { r.Header.Set("Authorization", "Bearer ") },
			wantReached: false,
			wantLimiter: "",
		},
	}

	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			reached := false
			handler := apiKeyAuth(db, newAPIKeyLastUsedTracker(), models.SurfaceAPI, 0)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				reached = true
				w.WriteHeader(http.StatusOK)
			}))
			w := httptest.NewRecorder()
			r := httptest.NewRequest(http.MethodGet, "/api/v1/zones", nil)
			tt.setHeader(r)
			handler.ServeHTTP(w, r)

			if reached != tt.wantReached {
				t.Errorf("reached = %v, want %v (status %d)", reached, tt.wantReached, w.Code)
			}
			if !tt.wantReached && w.Code != http.StatusUnauthorized {
				t.Errorf("expected 401, got %d", w.Code)
			}
			if !tt.wantReached {
				assertJSONError(t, w, "unauthorized")
			}

			limiter := httptest.NewRequest(http.MethodGet, "/api/v1/zones", nil)
			tt.setHeader(limiter)
			if got := APIKeyRateLimitKey(limiter); got != tt.wantLimiter {
				t.Errorf("APIKeyRateLimitKey = %q, want %q", got, tt.wantLimiter)
			}
		})
	}
}
