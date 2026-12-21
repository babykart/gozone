package cmd

import (
	"strings"
	"testing"

	"github.com/babykart/gozone/internal/handlers"
	"github.com/babykart/gozone/internal/models"
)

// zoneViewTestData builds the minimal data map the real zone_view.html
// executes against, with one DNSSEC cryptokey so the DNSSEC card renders its
// key row. canManageDNS mirrors the render() injection: same value as IsAdmin
// for admin/user data, and the distinguishing flag for the operator role
// (CanManageDNS=true, IsAdmin=false).
func zoneViewTestData(isAdmin, canManageDNS bool) map[string]interface{} {
	return map[string]interface{}{
		"Title":     "Zone",
		"User":      &models.User{ID: 1, Username: "viewer", Role: "user"},
		"CSRFToken": "csrf-token",
		"Zone":      models.Zone{ID: "example.com.", Name: "example.com.", Kind: "Native"},
		"Search":    "",
		"Records":   []handlers.ZoneRecordRow{},
		"RecordPageInfo": handlers.PageInfo{
			Current: 1, PerPage: 10, TotalPages: 1, Total: 0,
		},
		"LogPageInfo": handlers.PageInfo{
			Current: 1, PerPage: 10, TotalPages: 1, Total: 0,
		},
		"IsAdmin":      isAdmin,
		"CanManageDNS": canManageDNS,
		"Cryptokeys": []models.Cryptokey{
			{ID: 7, KeyType: "ksk", Algorithm: "ECDSAP256SHA256", Bits: 256, Active: true, DS: []string{"6454 8 2 abcdef"}},
		},
	}
}

// TestZoneView_DNSSECCardAdminGated renders the REAL zone_view.html (the
// handler tests use stub templates) and locks the property that the whole
// DNSSEC card — key IDs, key types, algorithms, DS records and the
// empty-state text — is only rendered for users with DNS-admin rights
// (admins and operators): the cryptokey routes are gated by RequireDNSAdmin,
// and the key material itself is DNS-infrastructure detail a plain zone
// viewer must not see. Tools and Activity must keep rendering for that
// viewer, while the Danger Zone card is DNS-admin-only like DNSSEC.
func TestZoneView_DNSSECCardAdminGated(t *testing.T) {
	tmpl, err := parseTemplates()
	if err != nil {
		t.Fatalf("parseTemplates: %v", err)
	}

	var buf strings.Builder
	if err := tmpl.ExecuteTemplate(&buf, "zone_view.html", zoneViewTestData(false, false)); err != nil {
		t.Fatalf("execute zone_view (non-admin): %v", err)
	}
	out := buf.String()
	// A zone viewer without DNS-admin rights must not see any DNSSEC card
	// content: no heading, no key row, no DS records.
	for _, forbidden := range []string{"<h3>DNSSEC</h3>", ">DNSSEC<", "ECDSAP256SHA256", "6454 8 2 abcdef", "DNSSEC signing keys", "ksk"} {
		if strings.Contains(out, forbidden) {
			t.Errorf("non-admin view must not render DNSSEC card content %q", forbidden)
		}
	}
	// …and none of the per-key action forms.
	for _, forbidden := range []string{"/cryptokeys/7/toggle", "/cryptokeys/7/delete", ">Activate<", ">Deactivate<", ">Delete<"} {
		if strings.Contains(out, forbidden) {
			t.Errorf("non-admin view must not offer DNSSEC action %q", forbidden)
		}
	}
	// The sections around the gated card must keep rendering for the viewer.
	for _, want := range []string{"<h3>Tools</h3>", "<h3>Activity</h3>"} {
		if !strings.Contains(out, want) {
			t.Errorf("non-admin view must still render %q", want)
		}
	}
	// Every Danger Zone operation is RequireDNSAdmin-gated, so the whole card
	// (heading and forms) must stay hidden rather than render empty.
	for _, forbidden := range []string{"<h3>Danger Zone</h3>", "/cache/clear", "/rectify", "/notify", "/zones/delete", ">Delete Zone<"} {
		if strings.Contains(out, forbidden) {
			t.Errorf("non-admin view must not render Danger Zone content %q", forbidden)
		}
	}

	// The empty-state text is gated too: with no keys at all, a viewer still
	// sees no DNSSEC card.
	emptyKeys := zoneViewTestData(false, false)
	emptyKeys["Cryptokeys"] = []models.Cryptokey{}
	buf.Reset()
	if err := tmpl.ExecuteTemplate(&buf, "zone_view.html", emptyKeys); err != nil {
		t.Fatalf("execute zone_view (non-admin, no keys): %v", err)
	}
	out = buf.String()
	for _, forbidden := range []string{"<h3>DNSSEC</h3>", "No DNSSEC keys"} {
		if strings.Contains(out, forbidden) {
			t.Errorf("non-admin view without keys must not render %q", forbidden)
		}
	}

	buf.Reset()
	if err := tmpl.ExecuteTemplate(&buf, "zone_view.html", zoneViewTestData(true, true)); err != nil {
		t.Fatalf("execute zone_view (admin): %v", err)
	}
	out = buf.String()
	// Admins see the full DNSSEC card: heading, key row, DS records…
	for _, want := range []string{"<h3>DNSSEC</h3>", "ECDSAP256SHA256", "6454 8 2 abcdef", "DNSSEC signing keys"} {
		if !strings.Contains(out, want) {
			t.Errorf("admin view must render DNSSEC card content %q", want)
		}
	}
	// …and its management actions.
	for _, want := range []string{"/cryptokeys/7/toggle", "/cryptokeys/7/delete", ">Deactivate<"} {
		if !strings.Contains(out, want) {
			t.Errorf("admin view must offer DNSSEC action %q", want)
		}
	}
}

// TestZoneView_DNSSECCardOperatorCanManage extends the DNSSEC-card gating
// lock to the operator role: an operator (CanManageDNS=true, IsAdmin=false)
// must see the full DNSSEC card — heading, key row, DS records — and its
// per-key Activate/Deactivate and Delete actions, because the underlying
// routes are DNS operations the role manages. The operator has full DNS
// parity in the danger zone too (cache clear, rectify, notify, zone
// deletion): those routes are RequireDNSAdmin-gated server-side, so the
// operator must see their forms. Only the admin-only Users/Groups surfaces
// stay out of reach.
func TestZoneView_DNSSECCardOperatorCanManage(t *testing.T) {
	tmpl, err := parseTemplates()
	if err != nil {
		t.Fatalf("parseTemplates: %v", err)
	}

	var buf strings.Builder
	if err := tmpl.ExecuteTemplate(&buf, "zone_view.html", zoneViewTestData(false, true)); err != nil {
		t.Fatalf("execute zone_view (operator): %v", err)
	}
	out := buf.String()
	// The operator sees the full DNSSEC card content…
	for _, want := range []string{"<h3>DNSSEC</h3>", "ECDSAP256SHA256", "6454 8 2 abcdef", "DNSSEC signing keys"} {
		if !strings.Contains(out, want) {
			t.Errorf("operator view must render DNSSEC card content %q (CanManageDNS=true, IsAdmin=false)", want)
		}
	}
	// …and its management actions.
	for _, want := range []string{"/cryptokeys/7/toggle", "/cryptokeys/7/delete", ">Deactivate<"} {
		if !strings.Contains(out, want) {
			t.Errorf("operator view must offer DNSSEC action %q (CanManageDNS=true, IsAdmin=false)", want)
		}
	}
	// Full DNS parity: the danger-zone operations are DNS operations too and
	// the RequireDNSAdmin routes gate them server-side — the operator must
	// see the delete-zone form, not be shielded from it.
	for _, want := range []string{"/zones/delete", ">Delete Zone<"} {
		if !strings.Contains(out, want) {
			t.Errorf("operator view must offer DNS action %q (CanManageDNS=true, IsAdmin=false)", want)
		}
	}
}
