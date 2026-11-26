package middleware

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestBodyLimit_AllowsUnderDefault(t *testing.T) {
	handler := BodyLimit(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("unexpected read error: %v", err)
			return
		}
		w.WriteHeader(http.StatusOK)
		w.Write(body)
	}))

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/api/v1/zones", bytes.NewReader(bytes.Repeat([]byte("x"), 1<<20-1)))
	handler.ServeHTTP(w, r)

	if w.Code != http.StatusOK {
		t.Errorf("body under limit: expected 200, got %d", w.Code)
	}
}

func TestBodyLimit_BlocksOverDefault(t *testing.T) {
	var reachedHandler bool
	handler := BodyLimit(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reachedHandler = true
		_, err := io.ReadAll(r.Body)
		if err == nil {
			t.Error("expected read error for oversized body, got nil")
		}
	}))

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/api/v1/zones", bytes.NewReader(bytes.Repeat([]byte("x"), 1<<20+100)))
	handler.ServeHTTP(w, r)

	if !reachedHandler {
		t.Error("handler should be reached; MaxBytesReader defers the error to Read")
	}
}

func TestBodyLimit_ImportGetsLargerLimit(t *testing.T) {
	// 5 MiB — under the 10 MiB import limit but well over the 1 MiB default.
	bodySize := 5 << 20
	handler := BodyLimit(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n, err := io.Copy(io.Discard, r.Body)
		if err != nil {
			t.Errorf("unexpected read error for import-sized body: %v", err)
			return
		}
		if n != int64(bodySize) {
			t.Errorf("read %d bytes, expected %d", n, bodySize)
		}
		w.WriteHeader(http.StatusOK)
	}))

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/1/import", bytes.NewReader(bytes.Repeat([]byte("x"), bodySize)))
	handler.ServeHTTP(w, r)

	if w.Code != http.StatusOK {
		t.Errorf("import-sized body should be allowed on /import, got %d", w.Code)
	}
}

func TestBodyLimit_GetRequestNoBody(t *testing.T) {
	handler := BodyLimit(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/zones", nil)
	handler.ServeHTTP(w, r)

	if w.Code != http.StatusOK {
		t.Errorf("GET with no body: expected 200, got %d", w.Code)
	}
}

// TestBodyLimit_LoginAtLimit pins the lower edge of the tight login cap:
// POST /login gets an 8 KiB limit (a login form is a handful of fields), and
// a body of exactly 8 KiB must still be fully readable.
func TestBodyLimit_LoginAtLimit(t *testing.T) {
	bodySize := 8 << 10
	handler := BodyLimit(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n, err := io.Copy(io.Discard, r.Body)
		if err != nil {
			t.Errorf("unexpected read error at exactly the 8 KiB login limit: %v", err)
			return
		}
		if n != int64(bodySize) {
			t.Errorf("read %d bytes, expected %d", n, bodySize)
		}
		w.WriteHeader(http.StatusOK)
	}))

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/login", bytes.NewReader(bytes.Repeat([]byte("x"), bodySize)))
	handler.ServeHTTP(w, r)

	if w.Code != http.StatusOK {
		t.Errorf("body at the 8 KiB login limit: expected 200, got %d", w.Code)
	}
}

// TestBodyLimit_LoginOverLimit is the regression test for the H1 disk-fill
// vector: POST /login must be capped at 8 KiB, not the 1 MiB default, so
// oversized unauthenticated login bodies are cut off early.
func TestBodyLimit_LoginOverLimit(t *testing.T) {
	var reachedHandler bool
	handler := BodyLimit(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reachedHandler = true
		_, err := io.ReadAll(r.Body)
		if err == nil {
			t.Error("expected read error for body over the 8 KiB login limit, got nil")
		}
	}))

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/login", bytes.NewReader(bytes.Repeat([]byte("x"), (8<<10)+1)))
	handler.ServeHTTP(w, r)

	if !reachedHandler {
		t.Error("handler should be reached; MaxBytesReader defers the error to Read")
	}
}

// TestBodyLimit_LoginTrailingSlashKeepsDefault pins the exact-path-match
// semantics of the login cap: /login/ (trailing slash — not a route GoZone
// serves) keeps the 1 MiB default. 9 KiB is over the login cap but far under
// the default, so it must be fully readable.
func TestBodyLimit_LoginTrailingSlashKeepsDefault(t *testing.T) {
	bodySize := 9 << 10
	handler := BodyLimit(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n, err := io.Copy(io.Discard, r.Body)
		if err != nil {
			t.Errorf("unexpected read error for non-exact /login path: %v", err)
			return
		}
		if n != int64(bodySize) {
			t.Errorf("read %d bytes, expected %d", n, bodySize)
		}
		w.WriteHeader(http.StatusOK)
	}))

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/login/", bytes.NewReader(bytes.Repeat([]byte("x"), bodySize)))
	handler.ServeHTTP(w, r)

	if w.Code != http.StatusOK {
		t.Errorf("9 KiB on /login/ should be allowed under the 1 MiB default, got %d", w.Code)
	}
}
