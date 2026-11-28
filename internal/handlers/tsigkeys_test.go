package handlers

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/babykart/gozone/internal/constants"
	"github.com/babykart/gozone/internal/middleware"
	"github.com/babykart/gozone/internal/models"
	"github.com/babykart/gozone/internal/testutil"
)

func TestListTSIGKeys(t *testing.T) {
	t.Parallel()
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode([]models.TSIGKey{
			{Name: "key1.", ID: "key1.", Algorithm: "hmac-sha256", Type: "TSIGKey"},
		})
	})
	defer pdnsSrv.Close()

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/tsigkeys", nil)
	r = r.WithContext(ctx)
	h.ListTSIGKeys(w, r)

	if w.Code != http.StatusOK {
		t.Errorf("expected 200, got %d", w.Code)
	}
}

func TestListTSIGKeys_Empty(t *testing.T) {
	t.Parallel()
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`[]`))
	})
	defer pdnsSrv.Close()

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/tsigkeys", nil)
	r = r.WithContext(ctx)
	h.ListTSIGKeys(w, r)

	if w.Code != http.StatusOK {
		t.Errorf("expected 200, got %d", w.Code)
	}
}

func TestListTSIGKeys_PaginationAndSearch(t *testing.T) {
	t.Parallel()
	keys := []models.TSIGKey{
		{Name: "alpha-key.", ID: "alpha-key.", Algorithm: "hmac-sha256", Type: "TSIGKey"},
		{Name: "beta-key.", ID: "beta-key.", Algorithm: "hmac-sha256", Type: "TSIGKey"},
		{Name: "gamma-other.", ID: "gamma-other.", Algorithm: "hmac-sha256", Type: "TSIGKey"},
	}
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(keys)
	})
	defer pdnsSrv.Close()

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/tsigkeys?search=key&PerPage=1&Page=2", nil)
	r = r.WithContext(ctx)
	h.ListTSIGKeys(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Code)
	}

	body := w.Body.String()
	if !strings.Contains(body, "beta-key.") {
		t.Errorf("expected page 2 to contain beta-key, body: %s", body)
	}
	if strings.Contains(body, "alpha-key.") {
		t.Errorf("did not expect alpha-key on page 2, body: %s", body)
	}
	if strings.Contains(body, "gamma-other") {
		t.Errorf("did not expect gamma-other after filtering by 'key', body: %s", body)
	}
	if !strings.Contains(body, "PageInfo=") || !strings.Contains(body, "Search=key") {
		t.Errorf("expected pagination info in response, body: %s", body)
	}
}

func TestCreateTSIGKeyPage(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/tsigkeys/new", nil)
	r = r.WithContext(ctx)
	h.CreateTSIGKeyPage(w, r)

	if w.Code != http.StatusOK {
		t.Errorf("expected 200, got %d", w.Code)
	}
}

func TestCreateTSIGKey_Success(t *testing.T) {
	t.Parallel()
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			var req models.TSIGKey
			json.NewDecoder(r.Body).Decode(&req)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			json.NewEncoder(w).Encode(req)
		} else {
			w.Header().Set("Content-Type", "application/json")
		}
	})
	defer pdnsSrv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	body := "name=my-key.&algorithm=hmac-sha256&key=c2VjcmV0"
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/tsigkeys/create", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r = r.WithContext(ctx)
	h.CreateTSIGKey(w, r)

	if w.Code != http.StatusSeeOther {
		t.Errorf("expected 303 redirect, got %d", w.Code)
	}

	var count int
	h.DB.QueryRow("SELECT COUNT(*) FROM activity_logs WHERE action='create_tsigkey'").Scan(&count)
	if count != 1 {
		t.Errorf("expected 1 activity log, got %d", count)
	}
}

func TestCreateTSIGKey_EmptyName(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/tsigkeys/create", strings.NewReader("name=&algorithm=hmac-sha256&key=test"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r = r.WithContext(ctx)
	h.CreateTSIGKey(w, r)

	if w.Code != http.StatusBadRequest {
		t.Errorf("expected 400, got %d", w.Code)
	}
	if !strings.Contains(w.Body.String(), "Key name is required") {
		t.Error("expected 'Key name is required' in error page")
	}
}

func TestCreateTSIGKey_EmptyAlgorithm(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/tsigkeys/create", strings.NewReader("name=test-key.&algorithm=&key=test"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r = r.WithContext(ctx)
	h.CreateTSIGKey(w, r)

	if !strings.Contains(w.Body.String(), "Algorithm is required") {
		t.Error("expected 'Algorithm is required' in error page")
	}
}

// TestCreateTSIGKey_InvalidAlgorithm is the m33 regression test: an
// unsupported TSIG algorithm must be rejected before reaching PowerDNS.
func TestCreateTSIGKey_InvalidAlgorithm(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/tsigkeys/create", strings.NewReader("name=test-key.&algorithm=plaintext&key=test"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r = r.WithContext(ctx)
	h.CreateTSIGKey(w, r)

	if w.Code != http.StatusBadRequest {
		t.Errorf("expected 400, got %d", w.Code)
	}
	if !strings.Contains(w.Body.String(), "Invalid algorithm") {
		t.Error("expected 'Invalid algorithm' in error page")
	}
}

func TestCreateTSIGKey_EmptyKey(t *testing.T) {
	t.Parallel()
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			var req models.TSIGKey
			json.NewDecoder(r.Body).Decode(&req)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			json.NewEncoder(w).Encode(req)
		}
	})
	defer pdnsSrv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/tsigkeys/create", strings.NewReader("name=test-key.&algorithm=hmac-sha256&key="))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r = r.WithContext(ctx)
	h.CreateTSIGKey(w, r)

	if w.Code != http.StatusSeeOther {
		t.Errorf("expected 303 redirect, got %d", w.Code)
	}

	// Verify activity log was created
	var count int
	h.DB.QueryRow("SELECT COUNT(*) FROM activity_logs WHERE action='create_tsigkey'").Scan(&count)
	if count != 1 {
		t.Errorf("expected 1 activity log, got %d", count)
	}
}

func TestCreateTSIGKey_NonAdmin(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)

	user := &models.User{ID: 2, Username: "user", Role: "user"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/tsigkeys/create", strings.NewReader("name=test.&algorithm=hmac-sha256&key=test"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r = r.WithContext(ctx)
	middleware.RequireAdmin(http.HandlerFunc(h.CreateTSIGKey)).ServeHTTP(w, r)

	if w.Code != http.StatusForbidden {
		t.Errorf("expected 403, got %d", w.Code)
	}
}

func TestEditTSIGKeyPage(t *testing.T) {
	t.Parallel()
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(models.TSIGKey{
			Name: "my-key.", ID: "my-key.", Algorithm: "hmac-sha256", Key: "secret", Type: "TSIGKey",
		})
	})
	defer pdnsSrv.Close()

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/tsigkeys/my-key./edit", nil)
	r.SetPathValue("key_id", "my-key.")
	r = r.WithContext(ctx)
	h.EditTSIGKeyPage(w, r)

	if w.Code != http.StatusOK {
		t.Errorf("expected 200, got %d", w.Code)
	}

	// I-1: the key material must never be rendered in the edit form.
	body := w.Body.String()
	if strings.Contains(body, "secret") {
		t.Errorf("TSIG key material leaked into edit page: %s", body)
	}
	if !strings.Contains(body, "Key=") || !strings.Contains(body, "Alg=hmac-sha256") {
		t.Errorf("expected blank key + algorithm in edit page, got: %s", body)
	}
}

func TestUpdateTSIGKey_Success(t *testing.T) {
	t.Parallel()
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPut {
			w.WriteHeader(http.StatusNoContent)
		}
	})
	defer pdnsSrv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	body := "algorithm=hmac-sha256&key=updated-secret"
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/tsigkeys/my-key./update", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetPathValue("key_id", "my-key.")
	r = r.WithContext(ctx)
	h.UpdateTSIGKey(w, r)

	if w.Code != http.StatusSeeOther {
		t.Errorf("expected 303 redirect, got %d", w.Code)
	}

	var count int
	h.DB.QueryRow("SELECT COUNT(*) FROM activity_logs WHERE action='update_tsigkey'").Scan(&count)
	if count != 1 {
		t.Errorf("expected 1 activity log, got %d", count)
	}
}

// TestUpdateTSIGKey_BlankKeyKeepsCurrent is the I-1 regression test: an empty
// key material on submit must keep the current secret. PowerDNS's PUT replaces
// the whole resource, so the handler re-fetches the existing material and
// forwards it back unchanged (no rotation, no exposure).
func TestUpdateTSIGKey_BlankKeyKeepsCurrent(t *testing.T) {
	t.Parallel()
	var putBody string
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(models.TSIGKey{
				Name: "my-key.", ID: "my-key.", Algorithm: "hmac-sha256",
				Key: "preserved-secret", Type: "TSIGKey",
			})
		case http.MethodPut:
			buf := make([]byte, r.ContentLength)
			r.Body.Read(buf)
			putBody = string(buf)
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	})
	defer pdnsSrv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	// Empty key material → keep current.
	body := "algorithm=hmac-sha256&key="
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/tsigkeys/my-key./update", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetPathValue("key_id", "my-key.")
	r = r.WithContext(ctx)
	h.UpdateTSIGKey(w, r)

	if w.Code != http.StatusSeeOther {
		t.Fatalf("expected 303 redirect, got %d: %s", w.Code, w.Body.String())
	}
	if !strings.Contains(putBody, "preserved-secret") {
		t.Errorf("expected PUT to forward existing key material, got body: %s", putBody)
	}

	var count int
	h.DB.QueryRow("SELECT COUNT(*) FROM activity_logs WHERE action='update_tsigkey'").Scan(&count)
	if count != 1 {
		t.Errorf("expected 1 activity log, got %d", count)
	}
}

// TestUpdateTSIGKey_ConcurrentKeepAndRotateSerialized is the lost-rotation
// regression: update A keeps the current secret (blank key, re-read then
// full-resource PUT) while update B rotates it. Without serialization B's
// rotation lands between A's re-read and A's PUT, and A's stale echo
// silently revokes the fresh secret. The mock gates A's re-read so the
// interleave is deterministic: without the lock B's PUT is observed first
// and unblocks A (rotation lost); with the lock B waits on the per-key
// lock, the timeout path unblocks A, and B's rotation lands last.
func TestUpdateTSIGKey_ConcurrentKeepAndRotateSerialized(t *testing.T) {
	t.Parallel()
	var mu sync.Mutex
	stored := models.TSIGKey{
		Name: "my-key.", ID: "my-key.", Algorithm: "hmac-sha256",
		Key: "original-secret", Type: "TSIGKey",
	}
	getStarted := make(chan struct{})
	unblock := make(chan struct{})
	bPut := make(chan struct{})
	var getOnce, putOnce sync.Once

	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			getOnce.Do(func() { close(getStarted) })
			<-unblock
			mu.Lock()
			key := stored
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(key) // #nosec G104 -- test helper
		case http.MethodPut:
			var k models.TSIGKey
			json.NewDecoder(r.Body).Decode(&k) // #nosec G104 -- test helper
			mu.Lock()
			stored = k
			mu.Unlock()
			putOnce.Do(func() { close(bPut) })
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	})
	defer pdnsSrv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)
	ctx := context.WithValue(context.Background(), middleware.UserContextKey,
		&models.User{ID: 1, Username: "admin", Role: "admin"})

	post := func(body string, done chan<- *httptest.ResponseRecorder) {
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodPost, "/tsigkeys/my-key./update", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.SetPathValue("key_id", "my-key.")
		h.UpdateTSIGKey(w, r.WithContext(ctx))
		done <- w
	}

	doneA := make(chan *httptest.ResponseRecorder, 1)
	doneB := make(chan *httptest.ResponseRecorder, 1)
	go post("algorithm=hmac-sha256&key=", doneA)
	<-getStarted
	go post("algorithm=hmac-sha512&key=new-secret", doneB)

	select {
	case <-bPut:
		// B's rotation is already stored: without the per-key lock A's
		// stale echo PUTs last and revokes it (the test fails below).
		close(unblock)
	case <-time.After(300 * time.Millisecond):
		// B is waiting on the per-key lock held by A: let A finish first
		// so B's rotation lands last.
		close(unblock)
	}

	wA, wB := <-doneA, <-doneB
	if wA.Code != http.StatusSeeOther || wB.Code != http.StatusSeeOther {
		t.Fatalf("expected 303 from both updates, got %d and %d", wA.Code, wB.Code)
	}

	mu.Lock()
	final := stored
	mu.Unlock()
	if final.Key != "new-secret" {
		t.Errorf("rotation was lost: final secret %q, want %q", final.Key, "new-secret")
	}
	if final.Algorithm != "hmac-sha512" {
		t.Errorf("final algorithm = %q, want %q (B's update must land last)", final.Algorithm, "hmac-sha512")
	}
}

func TestUpdateTSIGKey_EmptyAlgorithm(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/tsigkeys/my-key./update", strings.NewReader("algorithm=&key=test"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetPathValue("key_id", "my-key.")
	r = r.WithContext(ctx)
	h.UpdateTSIGKey(w, r)

	if !strings.Contains(w.Body.String(), "Algorithm is required") {
		t.Error("expected 'Algorithm is required' in error page")
	}
}

// TestUpdateTSIGKey_InvalidAlgorithm is the m33 regression test for the update
// path: an unsupported TSIG algorithm must be rejected before reaching PowerDNS.
func TestUpdateTSIGKey_InvalidAlgorithm(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/tsigkeys/my-key./update", strings.NewReader("algorithm=plaintext&key=test"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetPathValue("key_id", "my-key.")
	r = r.WithContext(ctx)
	h.UpdateTSIGKey(w, r)

	if w.Code != http.StatusBadRequest {
		t.Errorf("expected 400, got %d", w.Code)
	}
	if !strings.Contains(w.Body.String(), "Invalid algorithm") {
		t.Error("expected 'Invalid algorithm' in error page")
	}
}

func TestDeleteTSIGKey_Success(t *testing.T) {
	t.Parallel()
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	defer pdnsSrv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/tsigkeys/delete", strings.NewReader("key_id=my-key."))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r = r.WithContext(ctx)
	h.DeleteTSIGKey(w, r)

	if w.Code != http.StatusSeeOther {
		t.Errorf("expected 303 redirect, got %d", w.Code)
	}

	var count int
	h.DB.QueryRow("SELECT COUNT(*) FROM activity_logs WHERE action='delete_tsigkey'").Scan(&count)
	if count != 1 {
		t.Errorf("expected 1 activity log, got %d", count)
	}
}

func TestDeleteTSIGKey_EmptyID(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/tsigkeys/delete", strings.NewReader("key_id="))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r = r.WithContext(ctx)
	h.DeleteTSIGKey(w, r)

	if w.Code != http.StatusSeeOther {
		t.Errorf("expected 303 redirect, got %d", w.Code)
	}
}

func TestDeleteTSIGKey_PDNSError(t *testing.T) {
	t.Parallel()
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	})
	defer pdnsSrv.Close()

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/tsigkeys/delete", strings.NewReader("key_id=my-key."))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r = r.WithContext(ctx)
	h.DeleteTSIGKey(w, r)

	if !strings.Contains(w.Body.String(), "Failed to delete TSIG key") {
		t.Error("expected 'Failed to delete TSIG key' in error page")
	}
}

// TestEditTSIGKeyPage_NotFound pins the not-found mapping on the edit view:
// a key id PowerDNS does not know must render 404 "TSIG key not found", not
// a 500 — a stale link is a client-side miss, not a server fault.
func TestEditTSIGKeyPage_NotFound(t *testing.T) {
	t.Parallel()
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusNotFound)
		w.Write([]byte(`{"error":"Not Found"}`)) // #nosec G104 -- test helper
	})
	defer pdnsSrv.Close()

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/tsigkeys/ghost./edit", nil)
	r.SetPathValue("key_id", "ghost.")
	r = r.WithContext(ctx)
	h.EditTSIGKeyPage(w, r)

	if w.Code != http.StatusNotFound {
		t.Errorf("expected 404 for a missing TSIG key, got %d (body: %s)", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), "TSIG key not found") {
		t.Errorf("expected 'TSIG key not found' in the error page, got: %s", w.Body.String())
	}
	if strings.Contains(w.Body.String(), "PowerDNS could not find the target resource") {
		t.Errorf("the 404 must carry the precise message, not the generic upstream category: %s", w.Body.String())
	}
}

// TestUpdateTSIGKey_BlankKeyNotFound pins the not-found mapping on the
// blank-key re-fetch: keeping the current secret requires reading it first,
// and a key that vanished since the form was rendered must surface 404
// "TSIG key not found" — not a 500 — and must never reach the PUT.
func TestUpdateTSIGKey_BlankKeyNotFound(t *testing.T) {
	t.Parallel()
	putCalled := false
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPut {
			putCalled = true
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusNotFound)
		w.Write([]byte(`{"error":"Not Found"}`)) // #nosec G104 -- test helper
	})
	defer pdnsSrv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/tsigkeys/ghost./update", strings.NewReader("algorithm=hmac-sha256&key="))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetPathValue("key_id", "ghost.")
	r = r.WithContext(ctx)
	h.UpdateTSIGKey(w, r)

	if w.Code != http.StatusNotFound {
		t.Errorf("expected 404 for a missing TSIG key, got %d (body: %s)", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), "TSIG key not found") {
		t.Errorf("expected 'TSIG key not found' in the error page, got: %s", w.Body.String())
	}
	if strings.Contains(w.Body.String(), "PowerDNS could not find the target resource") {
		t.Errorf("the 404 must carry the precise message, not the generic upstream category: %s", w.Body.String())
	}
	if putCalled {
		t.Error("PowerDNS PUT must not be called when the key re-fetch misses")
	}
}

// TestUpdateTSIGKey_KeyProvidedNotFound pins the not-found mapping on the PUT
// itself: with key material supplied there is no re-fetch, so a key that
// vanished (or a stale id) surfaces at the update — it must render 404
// "TSIG key not found", not the generic upstream message.
func TestUpdateTSIGKey_KeyProvidedNotFound(t *testing.T) {
	t.Parallel()
	putSeen := false
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPut {
			putSeen = true
			w.WriteHeader(http.StatusNotFound)
			return
		}
		// A GET would only come from a blank-key re-fetch; with the key
		// supplied the handler must go straight to the PUT.
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{"name":"ghost.","algorithm":"hmac-sha256","key":"old"}`)) // #nosec G104 -- test helper
	})
	defer pdnsSrv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/tsigkeys/ghost./update", strings.NewReader("algorithm=hmac-sha256&key=c2VjcmV0"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetPathValue("key_id", "ghost.")
	r = r.WithContext(ctx)
	h.UpdateTSIGKey(w, r)

	if !putSeen {
		t.Fatal("with key material supplied the handler must call the PowerDNS PUT")
	}
	if w.Code != http.StatusNotFound {
		t.Errorf("expected 404 for a missing TSIG key, got %d (body: %s)", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), "TSIG key not found") {
		t.Errorf("expected 'TSIG key not found' in the error page, got: %s", w.Body.String())
	}
	if strings.Contains(w.Body.String(), "PowerDNS could not find the target resource") {
		t.Errorf("the 404 must carry the precise message, not the generic upstream category: %s", w.Body.String())
	}
}

// TestDeleteTSIGKey_NotFound pins the not-found mapping on the delete path:
// deleting a key PowerDNS no longer has must render 404 "TSIG key not
// found", not a 500.
func TestDeleteTSIGKey_NotFound(t *testing.T) {
	t.Parallel()
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusNotFound)
		w.Write([]byte(`{"error":"Not Found"}`)) // #nosec G104 -- test helper
	})
	defer pdnsSrv.Close()

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/tsigkeys/delete", strings.NewReader("key_id=ghost."))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r = r.WithContext(ctx)
	h.DeleteTSIGKey(w, r)

	if w.Code != http.StatusNotFound {
		t.Errorf("expected 404 for a missing TSIG key, got %d (body: %s)", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), "TSIG key not found") {
		t.Errorf("expected 'TSIG key not found' in the error page, got: %s", w.Body.String())
	}
	if strings.Contains(w.Body.String(), "PowerDNS could not find the target resource") {
		t.Errorf("the 404 must carry the precise message, not the generic upstream category: %s", w.Body.String())
	}
}

func TestBulkDeleteTSIGKeys_Success(t *testing.T) {
	t.Parallel()
	var deletedPaths []string
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
			deletedPaths = append(deletedPaths, r.URL.Path)
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	})
	defer pdnsSrv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)
	ctx := context.WithValue(context.Background(), middleware.UserContextKey,
		&models.User{ID: 1, Username: "admin", Role: "admin"})

	// Three selected, one duplicated — dedupe must collapse it to 3 deletes.
	body := "key_id=a-key.&key_id=b-key.&key_id=c-key.&key_id=a-key."
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/tsigkeys/bulk-delete", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r = r.WithContext(ctx)
	h.BulkDeleteTSIGKeys(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}
	var resp struct {
		Deleted int      `json:"deleted"`
		Failed  []string `json:"failed"`
	}
	if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if resp.Deleted != 3 || len(resp.Failed) != 0 {
		t.Errorf("expected deleted=3 failed=[], got %+v", resp)
	}
	if len(deletedPaths) != 3 {
		t.Errorf("expected 3 PDNS DELETE calls, got %d (%v)", len(deletedPaths), deletedPaths)
	}

	var count int
	h.DB.QueryRow("SELECT COUNT(*) FROM activity_logs WHERE action='delete_tsigkey'").Scan(&count)
	if count != 3 {
		t.Errorf("expected 3 delete_tsigkey activity logs, got %d", count)
	}
}

func TestBulkDeleteTSIGKeys_PartialFailure(t *testing.T) {
	t.Parallel()
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
			if strings.Contains(r.URL.Path, "boom-key.") {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	})
	defer pdnsSrv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)
	ctx := context.WithValue(context.Background(), middleware.UserContextKey,
		&models.User{ID: 1, Username: "admin", Role: "admin"})

	body := "key_id=ok-key.&key_id=boom-key."
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/tsigkeys/bulk-delete", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r = r.WithContext(ctx)
	h.BulkDeleteTSIGKeys(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 (best-effort), got %d", w.Code)
	}
	var resp struct {
		Deleted int      `json:"deleted"`
		Failed  []string `json:"failed"`
	}
	if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if resp.Deleted != 1 || len(resp.Failed) != 1 || resp.Failed[0] != "boom-key." {
		t.Errorf("expected deleted=1 failed=[boom-key.], got %+v", resp)
	}

	var count int
	h.DB.QueryRow("SELECT COUNT(*) FROM activity_logs WHERE action='delete_tsigkey'").Scan(&count)
	if count != 1 {
		t.Errorf("expected 1 delete_tsigkey activity log (success only), got %d", count)
	}
}

func TestBulkDeleteTSIGKeys_NoSelection(t *testing.T) {
	t.Parallel()
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("PDNS should not be called for an empty selection")
	})
	defer pdnsSrv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)
	ctx := context.WithValue(context.Background(), middleware.UserContextKey,
		&models.User{ID: 1, Username: "admin", Role: "admin"})

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/tsigkeys/bulk-delete", strings.NewReader(""))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r = r.WithContext(ctx)
	h.BulkDeleteTSIGKeys(w, r)

	if w.Code != http.StatusBadRequest {
		t.Errorf("expected 400 for empty selection, got %d", w.Code)
	}
}

func TestGenerateTSIGSecret(t *testing.T) {
	t.Parallel()
	key1, err := generateTSIGSecret()
	if err != nil {
		t.Fatalf("generateTSIGSecret failed: %v", err)
	}
	if len(key1) == 0 {
		t.Fatal("secret should not be empty")
	}

	// Verify valid base64
	decoded, err := base64.StdEncoding.DecodeString(key1)
	if err != nil {
		t.Fatalf("secret is not valid base64: %v", err)
	}
	if len(decoded) != 64 {
		t.Errorf("expected 64 bytes, got %d", len(decoded))
	}

	// Verify randomness
	key2, err := generateTSIGSecret()
	if err != nil {
		t.Fatalf("generateTSIGSecret failed: %v", err)
	}
	if key1 == key2 {
		t.Error("two generated secrets should be different")
	}
}

func TestGenerateTSIGSecret_DeterministicCheck(t *testing.T) {
	t.Parallel()
	key, err := generateTSIGSecret()
	if err != nil {
		t.Fatalf("generateTSIGSecret failed: %v", err)
	}
	// Verify it has the expected length for base64-encoded 64 bytes
	// 64 bytes → base64 → 88 chars (including padding)
	if len(key) != 88 {
		t.Errorf("expected 88-char base64 key (64 bytes), got %d chars", len(key))
	}
}

// TestCreateTSIGKey_ServerGeneratedSecretRevealedOnce guards the operator
// usability of the auto-generate path: a secret minted server-side (empty key
// field) used to be sent to PowerDNS and never displayed again — impossible
// to configure on the peer, making the whole path useless without the
// client-side Generate button. The secret must now ride a one-time cookie to
// the listing page, which reads and clears it immediately.
func TestCreateTSIGKey_ServerGeneratedSecretRevealedOnce(t *testing.T) {
	t.Parallel()
	var sentToPDNS models.TSIGKey
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			json.NewDecoder(r.Body).Decode(&sentToPDNS)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			json.NewEncoder(w).Encode(sentToPDNS)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode([]models.TSIGKey{})
	})
	defer pdnsSrv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)
	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	// Empty key field -> server-side generation.
	body := "name=my-key.&algorithm=hmac-sha512&key="
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/tsigkeys/create", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r = r.WithContext(ctx)
	h.CreateTSIGKey(w, r)
	if w.Code != http.StatusSeeOther {
		t.Fatalf("expected 303, got %d: %s", w.Code, w.Body.String())
	}
	if sentToPDNS.Key == "" {
		t.Fatal("PowerDNS must have received a generated secret")
	}

	// The one-time cookie must carry exactly the secret sent to PowerDNS.
	var flash *http.Cookie
	for _, c := range w.Result().Cookies() {
		if c.Name == constants.NewTSIGKeyCookieName {
			flash = c
		}
	}
	if flash == nil {
		t.Fatal("expected the one-time reveal cookie to be set for a server-generated secret")
	}
	if flash.Value != sentToPDNS.Key {
		t.Errorf("reveal cookie value != secret sent to PowerDNS: %q vs %q", flash.Value, sentToPDNS.Key)
	}
	if flash.Path != "/tsigkeys" || flash.MaxAge != 60 || !flash.HttpOnly {
		t.Errorf("reveal cookie must be path-scoped, 60s, HttpOnly: %+v", flash)
	}

	// The listing page reads and clears the cookie, revealing the secret once.
	// html/template escapes '+' as &#43; (its text escaper's UTF-7 mitigation),
	// and a random base64 secret contains '+' more often than not — undo that
	// entity before matching so the assertion is deterministic for every
	// generated secret.
	lr := httptest.NewRequest(http.MethodGet, "/tsigkeys", nil)
	lr.AddCookie(&http.Cookie{Name: constants.NewTSIGKeyCookieName, Value: sentToPDNS.Key})
	lr = lr.WithContext(ctx)
	lw := httptest.NewRecorder()
	h.ListTSIGKeys(lw, lr)
	rendered := strings.ReplaceAll(lw.Body.String(), "&#43;", "+")
	if !strings.Contains(rendered, "NewTSIGKey="+sentToPDNS.Key) {
		t.Errorf("listing must reveal the generated secret once, got: %s", lw.Body.String())
	}
	var cleared bool
	for _, c := range lw.Result().Cookies() {
		if c.Name == constants.NewTSIGKeyCookieName && c.MaxAge < 0 {
			cleared = true
		}
	}
	if !cleared {
		t.Error("the reveal cookie must be cleared as soon as the page reads it")
	}

	// A follow-up request without the cookie shows nothing.
	lw2 := httptest.NewRecorder()
	lr2 := httptest.NewRequest(http.MethodGet, "/tsigkeys", nil)
	lr2 = lr2.WithContext(ctx)
	h.ListTSIGKeys(lw2, lr2)
	if strings.Contains(lw2.Body.String(), "NewTSIGKey=") {
		t.Error("the secret must not be revealed without the one-time cookie")
	}
}

// TestCreateTSIGKey_ProvidedSecretSetsNoRevealCookie: an operator-supplied
// secret is already known to them — the reveal channel must stay unused so it
// never re-displays material the user typed.
func TestCreateTSIGKey_ProvidedSecretSetsNoRevealCookie(t *testing.T) {
	t.Parallel()
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			json.NewEncoder(w).Encode(models.TSIGKey{Name: "my-key.", Algorithm: "hmac-sha256", Key: "c2VjcmV0"})
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode([]models.TSIGKey{})
	})
	defer pdnsSrv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)
	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/tsigkeys/create", strings.NewReader("name=my-key.&algorithm=hmac-sha256&key=c2VjcmV0"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r = r.WithContext(ctx)
	h.CreateTSIGKey(w, r)

	for _, c := range w.Result().Cookies() {
		if c.Name == constants.NewTSIGKeyCookieName {
			t.Errorf("no reveal cookie must be set for an operator-supplied secret, got %+v", c)
		}
	}
}

// TestCreateTSIGKey_InvalidNameRejected: the key name follows the DNS-name
// convention (the form hints "must end with a dot"); an invalid name must be
// rejected with a precise message before PowerDNS is contacted.
func TestCreateTSIGKey_InvalidNameRejected(t *testing.T) {
	t.Parallel()
	pdnsCalled := false
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		pdnsCalled = true
		w.WriteHeader(http.StatusInternalServerError)
	})
	defer pdnsSrv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)
	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	for _, name := range []string{"not a name!", "-leadingdash..", strings.Repeat("a", 300) + "."} {
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodPost, "/tsigkeys/create", strings.NewReader("name="+name+"&algorithm=hmac-sha256&key=c2VjcmV0"))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r = r.WithContext(ctx)
		h.CreateTSIGKey(w, r)
		if w.Code == http.StatusSeeOther {
			t.Errorf("name %q must be rejected", name)
		}
		if pdnsCalled {
			t.Fatalf("PowerDNS must not be contacted for an invalid name (%q)", name)
		}
	}
}
