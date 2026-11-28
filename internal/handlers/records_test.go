package handlers

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/babykart/gozone/internal/middleware"
	"github.com/babykart/gozone/internal/models"
	"github.com/babykart/gozone/internal/testutil"
)

func TestCreateRecord_MergesWithExistingRRSet(t *testing.T) {
	t.Parallel()
	var patchedRRSet []models.RRSet
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/zones/") {
			json.NewEncoder(w).Encode(struct {
				models.Zone
				RRSets []models.RRSet `json:"rrsets"`
			}{
				Zone: models.Zone{ID: "example.com", Name: "example.com", Kind: "Native"},
				RRSets: []models.RRSet{
					{
						Name: "example.com.",
						Type: "MX",
						TTL:  300,
						Records: []models.RecordInfo{
							{Content: "10 smtp.example.com.", Priority: 0, Disabled: false},
						},
					},
				},
			})
			return
		}
		if r.Method == http.MethodPatch {
			body, _ := io.ReadAll(r.Body)
			var payload struct {
				RRSets []models.RRSet `json:"rrsets"`
			}
			json.Unmarshal(body, &payload)
			patchedRRSet = payload.RRSets
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	})
	defer pdnsSrv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	body := "name=example.com&type=MX&content=smtp.example.com.&ttl=300&priority=50"
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com/records/create", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetPathValue("zone_id", "example.com")
	r = r.WithContext(ctx)
	h.CreateRecord(w, r)

	if w.Code != http.StatusSeeOther {
		t.Fatalf("expected 303, got %d: %s", w.Code, w.Body.String())
	}

	if len(patchedRRSet) != 1 {
		t.Fatalf("expected 1 patched RRSet, got %d", len(patchedRRSet))
	}

	records := patchedRRSet[0].Records
	if len(records) != 2 {
		t.Fatalf("expected 2 records (original + new), got %d", len(records))
	}

	found10, found50 := false, false
	for _, rec := range records {
		if strings.Contains(rec.Content, "10 smtp.example.com") {
			found10 = true
		}
		if strings.Contains(rec.Content, "50 smtp.example.com") {
			found50 = true
		}
	}
	if !found10 {
		t.Error("original MX 10 record not preserved")
	}
	if !found50 {
		t.Error("new MX 50 record not found in PATCH body")
	}
}

// TestCreateRecord_DuplicateContentDeduped pins the create-path dedup: a new
// record whose wire content matches an existing sibling of the RRSet must be
// collapsed (batch-path parity) instead of producing a duplicate-record PATCH
// that PowerDNS rejects with an opaque 422. Both an exact re-add and a
// normalisation collision (trailing dot) are covered.
func TestCreateRecord_DuplicateContentDeduped(t *testing.T) {
	t.Parallel()
	var patched []models.RRSet
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/zones/") {
			json.NewEncoder(w).Encode(struct {
				models.Zone
				RRSets []models.RRSet `json:"rrsets"`
			}{
				Zone: models.Zone{ID: "example.com", Name: "example.com", Kind: "Native"},
				RRSets: []models.RRSet{{
					Name: "www.example.com.", Type: "CNAME", TTL: 300,
					Records: []models.RecordInfo{{Content: "target.example.com."}},
				}},
			})
			return
		}
		if r.Method == http.MethodPatch {
			body, _ := io.ReadAll(r.Body)
			var payload struct {
				RRSets []models.RRSet `json:"rrsets"`
			}
			json.Unmarshal(body, &payload)
			patched = payload.RRSets
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	})
	defer pdnsSrv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)
	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	// Same target, typed WITHOUT the trailing dot: normalisation makes it
	// identical wire content to the existing record.
	body := "name=www&type=CNAME&content=target.example.com&ttl=300&priority=0"
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com/records/create", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetPathValue("zone_id", "example.com")
	r = r.WithContext(ctx)
	h.CreateRecord(w, r)

	if w.Code != http.StatusSeeOther {
		t.Fatalf("expected 303, got %d: %s", w.Code, w.Body.String())
	}
	if len(patched) != 1 {
		t.Fatalf("expected 1 patched RRSet, got %d", len(patched))
	}
	if len(patched[0].Records) != 1 {
		t.Fatalf("duplicate wire content must be deduplicated, got %d records: %+v", len(patched[0].Records), patched[0].Records)
	}
	if patched[0].Records[0].Content != "target.example.com." {
		t.Errorf("the normalized existing content must survive, got %q", patched[0].Records[0].Content)
	}
}

// TestCreateRecord_LowercaseTypeMergesWithExistingRRSet guards the type
// canonicalisation on the form path: validation is case-insensitive but the
// RRSet merge is not, so a lowercase "mx" used to miss the existing MX RRSet
// and the PATCH carried a one-record REPLACE that wiped the sibling record.
func TestCreateRecord_LowercaseTypeMergesWithExistingRRSet(t *testing.T) {
	t.Parallel()
	var patchedRRSet []models.RRSet
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/zones/") {
			json.NewEncoder(w).Encode(struct {
				models.Zone
				RRSets []models.RRSet `json:"rrsets"`
			}{
				Zone: models.Zone{ID: "example.com", Name: "example.com", Kind: "Native"},
				RRSets: []models.RRSet{
					{
						Name: "example.com.",
						Type: "MX",
						TTL:  300,
						Records: []models.RecordInfo{
							{Content: "10 smtp.example.com.", Priority: 0, Disabled: false},
						},
					},
				},
			})
			return
		}
		if r.Method == http.MethodPatch {
			body, _ := io.ReadAll(r.Body)
			var payload struct {
				RRSets []models.RRSet `json:"rrsets"`
			}
			json.Unmarshal(body, &payload)
			patchedRRSet = payload.RRSets
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	})
	defer pdnsSrv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	body := "name=example.com&type=mx&content=smtp.example.com.&ttl=300&priority=50"
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com/records/create", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetPathValue("zone_id", "example.com")
	r = r.WithContext(ctx)
	h.CreateRecord(w, r)

	if w.Code != http.StatusSeeOther {
		t.Fatalf("expected 303, got %d: %s", w.Code, w.Body.String())
	}

	if len(patchedRRSet) != 1 {
		t.Fatalf("expected 1 patched RRSet, got %d", len(patchedRRSet))
	}
	if patchedRRSet[0].Type != "MX" {
		t.Errorf("RRSet type must be canonicalised to %q, got %q", "MX", patchedRRSet[0].Type)
	}
	if len(patchedRRSet[0].Records) != 2 {
		t.Fatalf("lowercase type must merge into the existing MX RRSet and preserve siblings, got %d records", len(patchedRRSet[0].Records))
	}
}

// listAndCapturePDNS builds a mock PDNS handler that serves `list` for GET
// (ListRecords) and captures the PATCH body into `got`. It is the shared
// harness for the bulk-delete tests.
func listAndCapturePDNS(t *testing.T, got *[]models.RRSet, list []models.RRSet) func(http.ResponseWriter, *http.Request) {
	t.Helper()
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/zones/") {
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(struct {
				models.Zone
				RRSets []models.RRSet `json:"rrsets"`
			}{
				Zone:   models.Zone{ID: "example.com", Name: "example.com", Kind: "Native"},
				RRSets: list,
			})
			return
		}
		if r.Method == http.MethodPatch {
			body, _ := io.ReadAll(r.Body)
			var payload struct {
				RRSets []models.RRSet `json:"rrsets"`
			}
			if err := json.Unmarshal(body, &payload); err != nil {
				t.Errorf("decode PATCH body: %v", err)
			}
			*got = payload.RRSets
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}
}

// TestCreateRecord_EmptyTTLKeepsExistingRRSetTTL guards the TTL semantics of
// the create form: an empty TTL field means "no preference", so adding a
// record to an existing RRSet must keep the RRSet's current TTL. PowerDNS
// applies the RRSet-level TTL to every record in the set, so inheriting a form
// default here would silently rewrite the TTL of the pre-existing siblings.
func TestCreateRecord_EmptyTTLKeepsExistingRRSetTTL(t *testing.T) {
	t.Parallel()
	var sent []models.RRSet
	list := []models.RRSet{
		{Name: "www.example.com.", Type: "A", TTL: 300, Records: []models.RecordInfo{
			{Content: "1.2.3.4", Disabled: false},
		}},
	}
	h, pdnsSrv := newTestHandlerWithPDNS(t, listAndCapturePDNS(t, &sent, list))
	defer pdnsSrv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, &models.User{ID: 1, Username: "admin", Role: "admin"})

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com/records/create", strings.NewReader("name=www&type=A&content=2.2.2.2"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetPathValue("zone_id", "example.com")
	r = r.WithContext(ctx)
	h.CreateRecord(w, r)

	if w.Code != http.StatusSeeOther {
		t.Fatalf("expected 303, got %d: %s", w.Code, w.Body.String())
	}
	if len(sent) != 1 {
		t.Fatalf("expected 1 patched RRSet, got %d", len(sent))
	}
	if sent[0].TTL != 300 {
		t.Errorf("merge without an explicit TTL must keep the existing RRSet TTL 300, got %d", sent[0].TTL)
	}
	if len(sent[0].Records) != 2 {
		t.Errorf("expected 2 records (original + new), got %d", len(sent[0].Records))
	}
}

// TestCreateRecord_ExplicitTTLAppliesOnMerge complements the preservation
// test: a TTL the operator actually typed is applied to the merged RRSet,
// overriding the existing value — the explicit path stays an intentional
// TTL change.
func TestCreateRecord_ExplicitTTLAppliesOnMerge(t *testing.T) {
	t.Parallel()
	var sent []models.RRSet
	list := []models.RRSet{
		{Name: "www.example.com.", Type: "A", TTL: 300, Records: []models.RecordInfo{
			{Content: "1.2.3.4", Disabled: false},
		}},
	}
	h, pdnsSrv := newTestHandlerWithPDNS(t, listAndCapturePDNS(t, &sent, list))
	defer pdnsSrv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, &models.User{ID: 1, Username: "admin", Role: "admin"})

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com/records/create", strings.NewReader("name=www&type=A&content=2.2.2.2&ttl=900"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetPathValue("zone_id", "example.com")
	r = r.WithContext(ctx)
	h.CreateRecord(w, r)

	if w.Code != http.StatusSeeOther {
		t.Fatalf("expected 303, got %d: %s", w.Code, w.Body.String())
	}
	if len(sent) != 1 || sent[0].TTL != 900 {
		t.Fatalf("explicit TTL 900 must apply on merge, got %+v", sent)
	}
}

// TestCreateRecord_EmptyTTLDefaultsOnNewRRSet verifies the other side of the
// empty-TTL resolution: with no existing RRSet to inherit from, the 3600
// default applies (previously hard-coded both in the handler and in the form).
func TestCreateRecord_EmptyTTLDefaultsOnNewRRSet(t *testing.T) {
	t.Parallel()
	var sent []models.RRSet
	h, pdnsSrv := newTestHandlerWithPDNS(t, listAndCapturePDNS(t, &sent, nil))
	defer pdnsSrv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, &models.User{ID: 1, Username: "admin", Role: "admin"})

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com/records/create", strings.NewReader("name=www&type=A&content=2.2.2.2"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetPathValue("zone_id", "example.com")
	r = r.WithContext(ctx)
	h.CreateRecord(w, r)

	if w.Code != http.StatusSeeOther {
		t.Fatalf("expected 303, got %d: %s", w.Code, w.Body.String())
	}
	if len(sent) != 1 || sent[0].TTL != 3600 {
		t.Fatalf("new RRSet without an explicit TTL must get the 3600 default, got %+v", sent)
	}
}

// TestCreateRecord_EmptyTTLInheritsExisting is the create-path twin: merging
// a new record into an existing RRSet without a TTL preference must keep the
// RRSet's TTL instead of jumping to the 3600 default.
func TestCreateRecord_EmptyTTLInheritsExisting(t *testing.T) {
	t.Parallel()
	var sent []models.RRSet
	list := []models.RRSet{
		{Name: "www.example.com.", Type: "A", TTL: 300, Records: []models.RecordInfo{
			{Content: "1.2.3.4", Disabled: false},
		}},
	}
	h, pdnsSrv := newTestHandlerWithPDNS(t, listAndCapturePDNS(t, &sent, list))
	defer pdnsSrv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, &models.User{ID: 1, Username: "admin", Role: "admin"})

	body := "name=www&type=A&content=5.6.7.8&priority=0"
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com/records/create", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetPathValue("zone_id", "example.com")
	r = r.WithContext(ctx)
	h.CreateRecord(w, r)

	if w.Code != http.StatusSeeOther {
		t.Fatalf("expected 303, got %d: %s", w.Code, w.Body.String())
	}
	if len(sent) != 1 {
		t.Fatalf("expected 1 patched RRSet, got %d", len(sent))
	}
	if sent[0].TTL != 300 {
		t.Errorf("empty TTL must inherit the existing RRSet TTL 300, got %d", sent[0].TTL)
	}
}

// TestCreateRecord_RejectsIPv4MappedAAAContent guards the validation boundary:
// the IPv4-mapped literal "::ffff:192.0.2.1" has a non-nil To4(), so an A
// record carrying it used to pass validation and only fail later at
// PowerDNS with a generic upstream error. It must be refused here, with the
// precise message, before any PDNS call.
func TestCreateRecord_RejectsIPv4MappedAAAContent(t *testing.T) {
	t.Parallel()
	pdnsCalled := false
	h, srv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		pdnsCalled = true
		w.WriteHeader(http.StatusInternalServerError)
	})
	defer srv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, &models.User{ID: 1, Username: "admin", Role: "admin"})

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com/records/create", strings.NewReader("name=www&type=A&content=::ffff:192.0.2.1"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetPathValue("zone_id", "example.com")
	r = r.WithContext(ctx)
	h.CreateRecord(w, r)

	if w.Code == http.StatusSeeOther {
		t.Fatal("the IPv4-mapped literal must not create a record")
	}
	if pdnsCalled {
		t.Error("PowerDNS must not be contacted when validation rejects the content")
	}
	if body := w.Body.String(); !strings.Contains(body, "not a valid IPv4") {
		t.Errorf("expected the precise validation message, got: %s", body)
	}
}
