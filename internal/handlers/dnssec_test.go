package handlers

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/babykart/gozone/internal/config"
	"github.com/babykart/gozone/internal/models"
	"github.com/babykart/gozone/internal/pdns"
	"github.com/babykart/gozone/internal/testutil"
)

func dnssecHandler() testutil.PDNSHandlerFunc {
	return dnssecHandlerWithCounter(nil)
}

func dnssecHandlerWithCounter(rectifyCalls *int) testutil.PDNSHandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		path := r.URL.Path
		method := r.Method

		if method == http.MethodPut && strings.Contains(path, "/rectify") {
			if rectifyCalls != nil {
				*rectifyCalls++
			}
			w.WriteHeader(http.StatusOK)
			w.Write([]byte(`{"result":"Rectified"}`))
			return
		}
		if method == http.MethodGet && strings.Contains(path, "cryptokeys") && !strings.Contains(path, "cryptokeys/") {
			w.Write([]byte(`[{"type":"Cryptokey","id":1,"keytype":"ksk","active":true,"published":true,"dnskey":"...","ds":["SHA256 abc"],"algorithm":"ECDSAP256SHA256","bits":256}]`))
			return
		}
		if method == http.MethodPost && strings.Contains(path, "cryptokeys") {
			w.WriteHeader(http.StatusCreated)
			w.Write([]byte(`{"type":"Cryptokey","id":2,"keytype":"ksk","active":true,"published":true,"dnskey":"...","ds":[],"algorithm":"ecdsa256","bits":256}`))
			return
		}
		if method == http.MethodPut && strings.Contains(path, "cryptokeys/") {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if method == http.MethodDelete && strings.Contains(path, "cryptokeys/") {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if method == http.MethodGet && strings.Contains(path, "/zones/") {
			if strings.Contains(r.URL.RawQuery, "rrsets") {
				w.Write([]byte(`[{"id":"ec","name":"example.com.","kind":"Native","serial":2024010100}]`))
			} else {
				w.Write([]byte(`{"id":"example.com.","name":"example.com.","kind":"Native","serial":2024010100,"rrsets":[]}`))
			}
			return
		}
		w.Write([]byte(`[]`))
	}
}

func TestCreateCryptokey(t *testing.T) {
	t.Parallel()
	var rectifyCalls int
	h, srv := newTestHandlerWithPDNS(t, dnssecHandlerWithCounter(&rectifyCalls))
	defer srv.Close()

	userID := seedUserWithHash(t, h, "cryptouser", "pass", "admin")
	user := &models.User{ID: userID, Username: "cryptouser", Role: "admin"}

	body := "keytype=ksk&algorithm=ecdsa256"
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com./cryptokeys/create", strings.NewReader(body))
	r.SetPathValue("zone_id", "example.com.")
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r = withUserContext(r, user)
	h.CreateCryptokey(w, r)

	if w.Code != http.StatusSeeOther {
		t.Errorf("expected 303, got %d", w.Code)
	}

	var count int
	h.DB.QueryRow("SELECT COUNT(*) FROM activity_logs WHERE action='create_cryptokey'").Scan(&count)
	if count != 1 {
		t.Errorf("expected 1 activity log entry, got %d", count)
	}

	if rectifyCalls != 1 {
		t.Errorf("expected 1 rectify call after create, got %d", rectifyCalls)
	}
}

// TestCreateCryptokey_RFC2317ZoneRedirectEscaped is the M7 regression on the
// DNSSEC create flow: the success redirect back to the zone view must
// percent-encode an RFC 2317 zone id — a raw "/" in the Location would split
// the zone id into two path segments and 404 the follow-up GET.
func TestCreateCryptokey_RFC2317ZoneRedirectEscaped(t *testing.T) {
	t.Parallel()
	var rectifyCalls int
	h, srv := newTestHandlerWithPDNS(t, dnssecHandlerWithCounter(&rectifyCalls))
	defer srv.Close()

	userID := seedUserWithHash(t, h, "rfc2317crypto", "pass", "admin")
	user := &models.User{ID: userID, Username: "rfc2317crypto", Role: "admin"}

	body := "keytype=ksk&algorithm=ecdsa256"
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/x/cryptokeys/create", strings.NewReader(body))
	r.SetPathValue("zone_id", "0/25.2.0.192.in-addr.arpa.")
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r = withUserContext(r, user)
	h.CreateCryptokey(w, r)

	if w.Code != http.StatusSeeOther {
		t.Fatalf("expected 303, got %d (body: %s)", w.Code, w.Body.String())
	}
	if loc, want := w.Header().Get("Location"), "/zones/0%2F25.2.0.192.in-addr.arpa."; loc != want {
		t.Errorf("Location = %q, want the percent-encoded %q", loc, want)
	}
}

func TestToggleCryptokey_Activate(t *testing.T) {
	t.Parallel()
	var rectifyCalls int
	h, srv := newTestHandlerWithPDNS(t, dnssecHandlerWithCounter(&rectifyCalls))
	defer srv.Close()

	userID := seedUserWithHash(t, h, "toggleuser", "pass", "admin")
	user := &models.User{ID: userID, Username: "toggleuser", Role: "admin"}

	body := "active=true"
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com./cryptokeys/1/toggle", strings.NewReader(body))
	r.SetPathValue("zone_id", "example.com.")
	r.SetPathValue("key_id", "1")
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r = withUserContext(r, user)
	h.ToggleCryptokey(w, r)

	if w.Code != http.StatusSeeOther {
		t.Errorf("expected 303, got %d", w.Code)
	}

	if rectifyCalls != 1 {
		t.Errorf("expected 1 rectify call after toggle, got %d", rectifyCalls)
	}

	// The activity log must carry the exact action string produced by binding
	// actionName (cryptokey_activate), not a concatenated fragment.
	var action string
	h.DB.QueryRow("SELECT action FROM activity_logs WHERE action='cryptokey_activate' LIMIT 1").Scan(&action)
	if action != "cryptokey_activate" {
		t.Errorf("expected activity_logs.action='cryptokey_activate', got %q", action)
	}
}

func TestToggleCryptokey_Deactivate(t *testing.T) {
	t.Parallel()
	var rectifyCalls int
	h, srv := newTestHandlerWithPDNS(t, dnssecHandlerWithCounter(&rectifyCalls))
	defer srv.Close()

	userID := seedUserWithHash(t, h, "deactuser", "pass", "admin")
	user := &models.User{ID: userID, Username: "deactuser", Role: "admin"}

	body := "active=false"
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com./cryptokeys/1/toggle", strings.NewReader(body))
	r.SetPathValue("zone_id", "example.com.")
	r.SetPathValue("key_id", "1")
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r = withUserContext(r, user)
	h.ToggleCryptokey(w, r)

	if w.Code != http.StatusSeeOther {
		t.Errorf("expected 303, got %d", w.Code)
	}

	if rectifyCalls != 1 {
		t.Errorf("expected 1 rectify call after toggle, got %d", rectifyCalls)
	}

	// The activity log must carry the exact action string produced by binding
	// actionName (cryptokey_deactivate), not a concatenated fragment.
	var action string
	h.DB.QueryRow("SELECT action FROM activity_logs WHERE action='cryptokey_deactivate' LIMIT 1").Scan(&action)
	if action != "cryptokey_deactivate" {
		t.Errorf("expected activity_logs.action='cryptokey_deactivate', got %q", action)
	}
}

func TestDeleteCryptokey(t *testing.T) {
	t.Parallel()
	var rectifyCalls int
	h, srv := newTestHandlerWithPDNS(t, dnssecHandlerWithCounter(&rectifyCalls))
	defer srv.Close()

	userID := seedUserWithHash(t, h, "delcryptouser", "pass", "admin")
	user := &models.User{ID: userID, Username: "delcryptouser", Role: "admin"}

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com./cryptokeys/1/delete", nil)
	r.SetPathValue("zone_id", "example.com.")
	r.SetPathValue("key_id", "1")
	r = withUserContext(r, user)
	h.DeleteCryptokey(w, r)

	if w.Code != http.StatusSeeOther {
		t.Errorf("expected 303, got %d", w.Code)
	}

	var count int
	h.DB.QueryRow("SELECT COUNT(*) FROM activity_logs WHERE action='delete_cryptokey'").Scan(&count)
	if count != 1 {
		t.Errorf("expected 1 activity log entry, got %d", count)
	}

	if rectifyCalls != 1 {
		t.Errorf("expected 1 rectify call after delete, got %d", rectifyCalls)
	}
}

// TestToggleDeleteCryptokey_RejectsNonPositiveKeyID guards key-ID validation:
// cryptokey IDs must be positive integers. A key_id of 0, -1 (which
// strconv.Atoi happily parses), or a non-numeric value must be rejected with
// 400 rather than forwarded to PowerDNS — mirroring the ParseInt → <= 0 → 400
// pattern used for user IDs. Validation runs before any PDNS contact.
func TestToggleDeleteCryptokey_RejectsNonPositiveKeyID(t *testing.T) {
	t.Parallel()
	h, srv := newTestHandlerWithPDNS(t, dnssecHandler())
	defer srv.Close()

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}

	for _, bad := range []string{"0", "-1", "abc"} {
		t.Run("toggle/"+bad, func(t *testing.T) {
			w := httptest.NewRecorder()
			r := httptest.NewRequest(http.MethodPost, "/zones/example.com./cryptokeys/"+bad+"/toggle", strings.NewReader("active=true"))
			r.SetPathValue("zone_id", "example.com.")
			r.SetPathValue("key_id", bad)
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			r = withUserContext(r, user)
			h.ToggleCryptokey(w, r)
			if w.Code != http.StatusBadRequest {
				t.Errorf("key_id=%q: expected 400, got %d", bad, w.Code)
			}
		})
		t.Run("delete/"+bad, func(t *testing.T) {
			w := httptest.NewRecorder()
			r := httptest.NewRequest(http.MethodPost, "/zones/example.com./cryptokeys/"+bad+"/delete", nil)
			r.SetPathValue("zone_id", "example.com.")
			r.SetPathValue("key_id", bad)
			r = withUserContext(r, user)
			h.DeleteCryptokey(w, r)
			if w.Code != http.StatusBadRequest {
				t.Errorf("key_id=%q: expected 400, got %d", bad, w.Code)
			}
		})
	}
}

func TestCreateCryptokey_InvalidType(t *testing.T) {
	t.Parallel()
	h, srv := newTestHandlerWithPDNS(t, dnssecHandler())
	defer srv.Close()

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}

	body := "keytype=invalid&algorithm=ecdsa256"
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com./cryptokeys/create", strings.NewReader(body))
	r.SetPathValue("zone_id", "example.com.")
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r = withUserContext(r, user)
	h.CreateCryptokey(w, r)

	if !strings.Contains(w.Body.String(), "Key type must be ksk or zsk") {
		t.Errorf("expected validation error, got %s", w.Body.String())
	}
}

// TestCreateCryptokey_InvalidAlgorithm is the m33 regression test: an
// unsupported DNSSEC algorithm must be rejected before reaching PowerDNS.
func TestCreateCryptokey_InvalidAlgorithm(t *testing.T) {
	t.Parallel()
	h, srv := newTestHandlerWithPDNS(t, dnssecHandler())
	defer srv.Close()

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}

	body := "keytype=ksk&algorithm=rsa1024"
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com./cryptokeys/create", strings.NewReader(body))
	r.SetPathValue("zone_id", "example.com.")
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r = withUserContext(r, user)
	h.CreateCryptokey(w, r)

	if w.Code != http.StatusBadRequest {
		t.Errorf("expected 400, got %d", w.Code)
	}
	if !strings.Contains(w.Body.String(), "Invalid algorithm") {
		t.Errorf("expected 'Invalid algorithm' in error page, got %s", w.Body.String())
	}
}

func TestViewZone_IncludesCryptokeys(t *testing.T) {
	t.Parallel()
	h, srv := newTestHandlerWithPDNS(t, dnssecHandler())
	defer srv.Close()

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/zones/example.com.", nil)
	r.SetPathValue("zone_id", "example.com.")
	r = withUserContext(r, user)
	h.ViewZone(w, r)

	if w.Code != http.StatusOK {
		t.Errorf("expected 200, got %d", w.Code)
	}
}

func TestDNSSECAlgorithms(t *testing.T) {
	t.Parallel()
	algos := models.DNSSECAlgorithms()
	if len(algos) == 0 {
		t.Fatal("expected non-empty algorithms list")
	}

	names := map[string]bool{}
	for _, a := range algos {
		if names[a.Name] {
			t.Errorf("duplicate algorithm name: %s", a.Name)
		}
		names[a.Name] = true
	}
}

func TestGetDNSSECAlgorithms(t *testing.T) {
	t.Parallel()
	algos := GetDNSSECAlgorithms()
	if len(algos) == 0 {
		t.Fatal("expected non-empty GetDNSSECAlgorithms result")
	}
}

func TestListCryptokeys_Client(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`[{"type":"Cryptokey","id":1,"keytype":"ksk","active":true,"published":true,"dnskey":"...","ds":["SHA256 abc","SHA384 def"],"algorithm":"ECDSAP256SHA256","bits":256}]`))
	}))
	defer srv.Close()

	client := pdns.NewClient(&config.PowerDNSConfig{APIURL: srv.URL, APIKey: "key", ServerID: "localhost"})

	keys, err := client.ListCryptokeys(context.Background(), "example.com.")
	if err != nil {
		t.Fatalf("ListCryptokeys: %v", err)
	}
	if len(keys) != 1 {
		t.Fatalf("expected 1 key, got %d", len(keys))
	}
	if keys[0].ID != 1 || keys[0].KeyType != "ksk" || !keys[0].Active {
		t.Errorf("unexpected key data: %+v", keys[0])
	}
	if len(keys[0].DS) != 2 {
		t.Errorf("expected 2 DS records, got %d", len(keys[0].DS))
	}
}

func TestClearZoneCache(t *testing.T) {
	t.Parallel()
	h, srv := newTestHandlerWithPDNS(t, dnssecHandler())
	defer srv.Close()

	userID := seedUserWithHash(t, h, "clearcache", "pass", "admin")
	user := &models.User{ID: userID, Username: "clearcache", Role: "admin"}

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com./cache/clear", nil)
	r.SetPathValue("zone_id", "example.com.")
	r = withUserContext(r, user)
	h.ClearZoneCache(w, r)

	if w.Code != http.StatusSeeOther {
		t.Errorf("expected 303, got %d", w.Code)
	}

	var count int
	h.DB.QueryRow("SELECT COUNT(*) FROM activity_logs WHERE action='clear_zone_cache'").Scan(&count)
	if count != 1 {
		t.Errorf("expected 1 activity log entry, got %d", count)
	}
}
