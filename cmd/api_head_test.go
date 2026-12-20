package cmd

import (
	"context"
	"encoding/json"
	"html/template"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/babykart/gozone/internal/config"
	"github.com/babykart/gozone/internal/handlers"
	"github.com/babykart/gozone/internal/middleware"
	"github.com/babykart/gozone/internal/models"
	"github.com/babykart/gozone/internal/testutil"
)

// setupAPIHeadRouter builds the production router (buildRouter) over an
// in-memory DB seeded with one admin user and one api:write API key
// ("k-head"), backed by a mock PowerDNS returning a single zone. Requests
// run over real HTTP (httptest.NewServer) so Go's net/http transport applies
// HEAD response semantics (headers kept, body omitted) exactly as in
// production — httptest.ResponseRecorder alone would retain handler writes.
func setupAPIHeadRouter(t *testing.T) *httptest.Server {
	t.Helper()

	db := testutil.NewTestDB(t)
	cfg := config.DefaultConfig()
	// csrf.Protect requires a 32-byte key at construction time (Load() would
	// derive these from the secret key).
	cfg.Server.JWTKey = make([]byte, 32)
	cfg.Server.CSRFKey = make([]byte, 32)

	_, client := testutil.NewTestPDNSServer(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`[{"id":"example.com.","name":"example.com.","kind":"Native"}]`))
	})

	tmpl := template.Must(template.New("test").Parse(`{{define "error.html"}}ERROR: {{ .Message }}{{end}}`))
	// handlers.New wires Ops and the shared per-zone lock exactly as
	// runServer does (zoneLocks is unexported outside internal/handlers).
	h := handlers.New(db, client, cfg, tmpl)
	router, cleanup := buildRouter(cfg, db, h, nil)
	t.Cleanup(cleanup)

	id := testutil.SeedTestUser(t, db, "apihead", "CorrectPass1!", "admin", true)
	if _, err := db.Exec(
		`INSERT INTO api_keys (user_id, key_hash, description, scope) VALUES (?, ?, ?, ?)`,
		id, middleware.HashAPIKey("k-head"), "head test key", models.ScopeAPIWrite,
	); err != nil {
		t.Fatal(err)
	}

	srv := httptest.NewServer(router)
	t.Cleanup(srv.Close)
	return srv
}

func doAPIHeadRequest(t *testing.T, srv *httptest.Server, method, path, apiKey string) (int, http.Header, []byte) {
	t.Helper()
	req, err := http.NewRequestWithContext(context.Background(), method, srv.URL+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	if apiKey != "" {
		req.Header.Set("X-API-Key", apiKey)
	}
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read %s %s body: %v", method, path, err)
	}
	return resp.StatusCode, resp.Header, body
}

// TestAPIHeadRequests_RouterLevel locks the REST API's documented safe-method
// contract: HEAD on an /api/v1 GET route runs the GET handler (status and
// headers without a body), while authentication still applies and unknown
// paths still return 404.
func TestAPIHeadRequests_RouterLevel(t *testing.T) {
	srv := setupAPIHeadRouter(t)

	t.Run("HEAD zones returns GET headers with empty body", func(t *testing.T) {
		status, header, body := doAPIHeadRequest(t, srv, http.MethodHead, "/api/v1/zones", "k-head")
		if status != http.StatusOK {
			t.Fatalf("HEAD /api/v1/zones: got status %d, want 200 (body=%q)", status, body)
		}
		if ct := header.Get("Content-Type"); ct != "application/json" {
			t.Errorf("HEAD /api/v1/zones: Content-Type = %q, want application/json", ct)
		}
		if len(body) != 0 {
			t.Errorf("HEAD /api/v1/zones: body = %q, want empty", body)
		}
	})

	t.Run("GET zones still returns JSON body", func(t *testing.T) {
		status, header, body := doAPIHeadRequest(t, srv, http.MethodGet, "/api/v1/zones", "k-head")
		if status != http.StatusOK {
			t.Fatalf("GET /api/v1/zones: got status %d, want 200 (body=%q)", status, body)
		}
		if ct := header.Get("Content-Type"); ct != "application/json" {
			t.Errorf("GET /api/v1/zones: Content-Type = %q, want application/json", ct)
		}
		var zones []models.Zone
		if err := json.Unmarshal(body, &zones); err != nil {
			t.Fatalf("GET /api/v1/zones: decode body %q: %v", body, err)
		}
		if len(zones) != 1 || zones[0].ID != "example.com." {
			t.Errorf("GET /api/v1/zones: got %+v, want example.com. zone", zones)
		}
	})

	t.Run("HEAD zones without API key is still unauthorized", func(t *testing.T) {
		status, _, _ := doAPIHeadRequest(t, srv, http.MethodHead, "/api/v1/zones", "")
		if status != http.StatusUnauthorized {
			t.Fatalf("HEAD /api/v1/zones without key: got status %d, want 401", status)
		}
	})

	t.Run("HEAD unknown API path returns 404", func(t *testing.T) {
		// chi's GetHead falls back to GET only when no HEAD handler matches;
		// when neither HEAD nor GET exists for the path, the sub-router's
		// NotFound handler answers 404.
		status, _, _ := doAPIHeadRequest(t, srv, http.MethodHead, "/api/v1/does-not-exist", "k-head")
		if status != http.StatusNotFound {
			t.Fatalf("HEAD /api/v1/does-not-exist: got status %d, want 404", status)
		}
	})
}
