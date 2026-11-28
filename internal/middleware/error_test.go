package middleware

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestErrorHandler_RecoversFromPanic(t *testing.T) {
	handler := ErrorHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		panic("something went wrong")
	}))

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/dashboard", nil)
	handler.ServeHTTP(w, r)

	if w.Code != http.StatusInternalServerError {
		t.Errorf("expected 500, got %d", w.Code)
	}
}

func TestErrorHandler_APIPanicReturnsJSON(t *testing.T) {
	handler := ErrorHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		panic("api crash")
	}))

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/api/v1/zones", nil)
	handler.ServeHTTP(w, r)

	if w.Code != http.StatusInternalServerError {
		t.Errorf("expected 500, got %d", w.Code)
	}
	if ct := w.Header().Get("Content-Type"); ct != "application/json" {
		t.Errorf("expected application/json, got %s", ct)
	}

	var body map[string]interface{}
	json.NewDecoder(w.Body).Decode(&body)
	if body["error"] != "INTERNAL_ERROR" {
		t.Errorf("expected INTERNAL_ERROR, got %v", body["error"])
	}
}

func TestErrorHandler_NoPanicPassesThrough(t *testing.T) {
	handler := ErrorHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusTeapot)
	}))

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/test", nil)
	handler.ServeHTTP(w, r)

	if w.Code != http.StatusTeapot {
		t.Errorf("expected 418, got %d", w.Code)
	}
}

func TestIsAPIRequest(t *testing.T) {
	tests := []struct {
		name    string
		url     string
		accept  string
		wantAPI bool
	}{
		{"api path", "/api/v1/zones", "", true},
		{"web path with json accept", "/dashboard", "application/json", true},
		{"web path with html accept", "/dashboard", "text/html", false},
		{"web path no accept", "/zones", "", false},
		{"apikey-help not api", "/apikey-help", "", false},
		{"apikeys not api", "/apikeys", "", false},
		{"api-docs not api", "/api-docs", "", false},
		{"bare /api not api", "/api", "", false},
		{"api v1 root is api", "/api/v1", "", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, tt.url, nil)
			if tt.accept != "" {
				r.Header.Set("Accept", tt.accept)
			}
			if got := isAPIRequest(r); got != tt.wantAPI {
				t.Errorf("isAPIRequest(%q) = %v, want %v", tt.url, got, tt.wantAPI)
			}
		})
	}
}
