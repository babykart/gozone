package oidc

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/babykart/gozone/internal/config"
)

// hangingTokenIdP is a minimal OIDC provider whose token endpoint black-holes:
// discovery answers normally so the Service wires up, but /token accepts the
// exchange request and never responds — an IdP that stalls the
// authorization-code exchange. Only a client-side deadline gets the callback
// out of the hang.
type hangingTokenIdP struct {
	srv *httptest.Server
	// release unblocks the hanging /token handler at test cleanup so
	// httptest.Server.Close does not wait forever on a request whose client
	// never went away (a pre-fix run leaks exactly that request).
	release chan struct{}
}

func newHangingTokenIdP(t *testing.T) *hangingTokenIdP {
	t.Helper()
	idp := &hangingTokenIdP{release: make(chan struct{})}
	idp.srv = httptest.NewServer(http.HandlerFunc(idp.serveHTTP))
	t.Cleanup(idp.srv.Close)
	// Registered after srv.Close so it runs first (cleanups run LIFO): the
	// handler goroutines exit before Close waits on them.
	t.Cleanup(func() { close(idp.release) })
	return idp
}

func (idp *hangingTokenIdP) serveHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/.well-known/openid-configuration":
		writeJSON(w, map[string]interface{}{
			"issuer":                                idp.srv.URL,
			"authorization_endpoint":                idp.srv.URL + "/auth",
			"token_endpoint":                        idp.srv.URL + "/token",
			"jwks_uri":                              idp.srv.URL + "/jwks",
			"id_token_signing_alg_values_supported": []string{"RS256"},
			"response_types_supported":              []string{"code"},
			"subject_types_supported":               []string{"public"},
		})
	case "/jwks":
		// Never reached in this test (the exchange fails before ID-token
		// verification), but discovery requires the URI to be present.
		writeJSON(w, map[string]interface{}{"keys": []interface{}{}})
	case "/token":
		// Black-hole: hang until the client cancels (deadline consulted) or
		// the test releases the channel at cleanup (leak guard).
		select {
		case <-idp.release:
		case <-r.Context().Done():
		}
		w.WriteHeader(http.StatusOK)
	default:
		http.NotFound(w, r)
	}
}

// TestHandleCallback_TokenExchangeDeadline pins the exchange deadline: a
// black-holing IdP token endpoint must not leave the callback goroutine
// hanging until TCP gives up. HandleCallback has to give up at
// exchangeTimeout and surface a "token exchange" error. The package-level
// seam is shortened so the test runs in milliseconds; the generous 5s
// wall-clock cap fails the test when the deadline is not consulted.
func TestHandleCallback_TokenExchangeDeadline(t *testing.T) {
	idp := newHangingTokenIdP(t)

	old := exchangeTimeout
	exchangeTimeout = 150 * time.Millisecond
	t.Cleanup(func() { exchangeTimeout = old })

	cfg := &config.Config{OIDC: config.OIDCConfig{
		Enabled: true,
		Providers: []config.OIDCProviderConfig{
			{Name: "hang", IssuerURL: idp.srv.URL, ClientID: "cid", ClientSecret: "s"},
		},
		JWKSCacheTTLMinutes: 0,
	}}
	svc := mustNewService(t, cfg)
	callbackURL := idp.srv.URL + "/auth/oidc/hang/callback"
	state := extractState(t, mustAuthCodeURL(t, svc, "hang", callbackURL))

	errCh := make(chan error, 1)
	go func() {
		_, err := svc.HandleCallback(context.Background(), "hang", "code", state, callbackURL)
		errCh <- err
	}()

	select {
	case err := <-errCh:
		if err == nil || !strings.Contains(err.Error(), "token exchange") {
			t.Errorf("expected token exchange error, got %v", err)
		}
		if !strings.Contains(err.Error(), "context deadline exceeded") {
			t.Errorf("expected the exchange deadline to abort the exchange, got %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("HandleCallback did not return within 5s: token exchange is not bounded by a deadline")
	}
}
