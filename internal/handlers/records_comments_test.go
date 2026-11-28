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

func TestBuildCommentPatch(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name      string
		text      string
		clear     bool
		wantNil   bool
		wantClear bool
		wantCount int
	}{
		{"empty_text_no_clear", "", false, true, false, 0},
		{"whitespace_only_no_clear", "   \n   \n", false, true, false, 0},
		{"single_line_no_clear", "managed by ops", false, false, false, 1},
		{"multi_line_no_clear", "first\nsecond\nthird", false, false, false, 3},
		{"trims_whitespace", "  hello  \n  world  ", false, false, false, 2},
		{"skips_blank_lines", "first\n\n   \nsecond\n", false, false, false, 2},
		{"clear_with_empty_text", "", true, false, true, 0},
		{"clear_with_text", "ignored", true, false, true, 0},
		{"clear_overrides_text", "should be cleared\nbecause explicit", true, false, true, 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := buildCommentPatch(tc.text, tc.clear)
			if tc.wantNil {
				if got != nil {
					t.Fatalf("expected nil patch, got %+v", got)
				}
				return
			}
			if got == nil {
				t.Fatalf("expected non-nil patch, got nil")
			}
			if got.Clear != tc.wantClear {
				t.Errorf("Clear = %v, want %v", got.Clear, tc.wantClear)
			}
			if len(got.Items) != tc.wantCount {
				t.Errorf("len(Items) = %d, want %d (items=%+v)", len(got.Items), tc.wantCount, got.Items)
			}
		})
	}
}

// (TestBuildCommentsPatch moved with the helper to the dnsops package — see
// internal/dnsops/batch_helpers_test.go.)

func TestCreateRecord_SendsComment(t *testing.T) {
	t.Parallel()
	var patchedRRSet []models.RRSet
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/zones/") {
			json.NewEncoder(w).Encode(models.Zone{ID: "example.com", Name: "example.com", Kind: "Native"})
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

	body := "name=www&type=A&content=1.2.3.4&ttl=300&comment=managed+by+ops"
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com./records/create", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetPathValue("zone_id", "example.com.")
	r = r.WithContext(ctx)
	h.CreateRecord(w, r)

	if w.Code != http.StatusSeeOther {
		t.Fatalf("expected 303, got %d: %s", w.Code, w.Body.String())
	}

	if len(patchedRRSet) != 1 {
		t.Fatalf("expected 1 patched RRSet, got %d", len(patchedRRSet))
	}
	patch := patchedRRSet[0].Comments
	if patch == nil || patch.Clear {
		t.Fatalf("expected Items patch with no Clear, got %+v", patch)
	}
	comments := patch.Items
	if len(comments) != 1 || comments[0].Content != "managed by ops" {
		t.Errorf("expected one comment 'managed by ops', got %+v", comments)
	}
}

func TestCreateRecord_NoComment_OmitsField(t *testing.T) {
	t.Parallel()
	var patchedRRSet []models.RRSet
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/zones/") {
			json.NewEncoder(w).Encode(models.Zone{ID: "example.com", Name: "example.com", Kind: "Native"})
			return
		}
		if r.Method == http.MethodPatch {
			body, _ := io.ReadAll(r.Body)
			var payload map[string]json.RawMessage
			json.Unmarshal(body, &payload)
			json.Unmarshal(payload["rrsets"], &patchedRRSet)
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	})
	defer pdnsSrv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)
	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	body := "name=www&type=A&content=1.2.3.4&ttl=300"
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com./records/create", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetPathValue("zone_id", "example.com.")
	r = r.WithContext(ctx)
	h.CreateRecord(w, r)

	if w.Code != http.StatusSeeOther {
		t.Fatalf("expected 303, got %d", w.Code)
	}

	if len(patchedRRSet) != 1 {
		t.Fatalf("expected 1 patched RRSet, got %d", len(patchedRRSet))
	}
	if patchedRRSet[0].Comments != nil {
		t.Errorf("expected nil Comments patch (field omitted), got %+v", patchedRRSet[0].Comments)
	}
}

func TestInlineUpdateRecord_AppendsComment(t *testing.T) {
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
						Name: "www.example.com.",
						Type: "A",
						TTL:  300,
						Records: []models.RecordInfo{
							{Content: "10.0.0.1", Disabled: false},
						},
						Comments: &models.CommentPatch{Items: []models.Comment{{Content: "existing comment"}}},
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

	body := "name=www.example.com.&type=A&content=10.0.0.2&ttl=300&priority=0&disabled=false&original_content=10.0.0.1&original_priority=0&comment=existing+comment%0Anew+comment"
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com./records/inline-update", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetPathValue("zone_id", "example.com.")
	r = r.WithContext(ctx)
	h.InlineUpdateRecord(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	if len(patchedRRSet) != 1 {
		t.Fatalf("expected 1 patched RRSet, got %d", len(patchedRRSet))
	}
	comments := patchedRRSet[0].Comments.Items
	if len(comments) != 2 {
		t.Fatalf("expected 2 comments (existing + new), got %d: %+v", len(comments), comments)
	}
	if comments[0].Content != "existing comment" {
		t.Errorf("first comment = %q, want existing comment", comments[0].Content)
	}
	if comments[1].Content != "new comment" {
		t.Errorf("second comment = %q, want new comment", comments[1].Content)
	}
}

func TestInlineUpdateRecord_NoComment_PreservesExisting(t *testing.T) {
	t.Parallel()
	var patchedRRSet []models.RRSet
	var rawBody []byte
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
						Name: "www.example.com.",
						Type: "A",
						TTL:  300,
						Records: []models.RecordInfo{
							{Content: "10.0.0.1", Disabled: false},
						},
						Comments: &models.CommentPatch{Items: []models.Comment{{Content: "existing comment"}}},
					},
				},
			})
			return
		}
		if r.Method == http.MethodPatch {
			rawBody, _ = io.ReadAll(r.Body)
			var payload struct {
				RRSets []models.RRSet `json:"rrsets"`
			}
			json.Unmarshal(rawBody, &payload)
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

	body := "name=www.example.com.&type=A&content=10.0.0.2&ttl=300&priority=0&disabled=false&original_content=10.0.0.1&original_priority=0"
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com./records/inline-update", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetPathValue("zone_id", "example.com.")
	r = r.WithContext(ctx)
	h.InlineUpdateRecord(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	// The PATCH body must NOT contain a `comments` key so that PowerDNS keeps
	// the existing comments untouched.
	if strings.Contains(string(rawBody), `"comments"`) {
		t.Errorf("PATCH body should not contain 'comments' key when no new comment is provided, got: %s", rawBody)
	}
	if len(patchedRRSet) != 1 {
		t.Fatalf("expected 1 patched RRSet, got %d", len(patchedRRSet))
	}
	if patchedRRSet[0].Comments != nil {
		t.Errorf("expected nil Comments patch in unmarshalled RRSet, got %+v", patchedRRSet[0].Comments)
	}
}

// TestInlineUpdateRecord_AddComment_EmitsExplicitEmptyAccount is the
// regression test for the "adding a comment fails with HTTP 500" bug. The
// root cause was that models.Comment used `omitempty` on Account, so a fresh
// comment built by buildCommentPatch sent only `[{"content":"…"}]` to PDNS.
// The PowerDNS authoritative server's gatherComments() reads `account` via
// stringFromJson(), which throws JsonException on a missing key — the JSON
// exception is wrapped into ApiException(HTTP 422), and GoZone mapped every
// PDNS error to HTTP 500 with the opaque "Failed to update record" body.
//
// Fix: drop `omitempty` from models.Comment.Account so GoZone always emits
// `"account":""` explicitly. Empty string is accepted by PowerDNS
// (json11::is_string() returns true for "") and by the gsql backends
// (`account VARCHAR(40) DEFAULT NULL`).
//
// This test pins the wire form: any future regression that re-introduces
// `omitempty` (or strips the account key for another reason) will fail
// because the PATCH body will no longer contain the explicit empty account.
func TestInlineUpdateRecord_AddComment_EmitsExplicitEmptyAccount(t *testing.T) {
	t.Parallel()
	var rawBody []byte
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/zones/") && !strings.Contains(r.URL.Path, "/metadata") {
			json.NewEncoder(w).Encode(struct {
				models.Zone
				RRSets []models.RRSet `json:"rrsets"`
			}{
				Zone: models.Zone{ID: "example.com", Name: "example.com", Kind: "Native"},
				RRSets: []models.RRSet{
					{
						Name:     "www.example.com.",
						Type:     "A",
						TTL:      300,
						Records:  []models.RecordInfo{{Content: "10.0.0.1", Disabled: false}},
						Comments: &models.CommentPatch{Items: nil},
					},
				},
			})
			return
		}
		if r.Method == http.MethodPatch {
			rawBody, _ = io.ReadAll(r.Body)
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	})
	defer pdnsSrv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)
	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	body := "name=www.example.com.&type=A&content=10.0.0.1&ttl=300&priority=0&disabled=false&original_content=10.0.0.1&original_priority=0&comment=managed+by+ops-team"
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com./records/inline-update", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetPathValue("zone_id", "example.com.")
	r = r.WithContext(ctx)
	h.InlineUpdateRecord(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	// The PATCH body must carry `"account":""` explicitly. Anything that
	// re-introduces `omitempty` on Comment.Account will fail this check
	// before the request even reaches PowerDNS.
	bodyStr := string(rawBody)
	if !strings.Contains(bodyStr, `"comments":[{"content":"managed by ops-team","account":""}]`) {
		t.Errorf("PATCH body must carry explicit empty account, got: %s", bodyStr)
	}
	// Belt-and-braces: make sure the broken form is NOT present.
	if strings.Contains(bodyStr, `"content":"managed by ops-team"}]`) &&
		!strings.Contains(bodyStr, `"content":"managed by ops-team","account":""}`) {
		t.Errorf("PATCH body must not send a comments array without the account key, got: %s", bodyStr)
	}
}

func TestBatchCreateRecords_SendsCommentsPerRow(t *testing.T) {
	t.Parallel()
	type patchBody struct {
		RRSets []models.RRSet `json:"rrsets"`
	}
	var body patchBody

	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/zones/") {
			json.NewEncoder(w).Encode(struct {
				models.Zone
				RRSets []models.RRSet `json:"rrsets"`
			}{
				Zone:   models.Zone{ID: "example.com", Name: "example.com", Kind: "Native"},
				RRSets: []models.RRSet{},
			})
			return
		}
		if r.Method == "PATCH" {
			json.NewDecoder(r.Body).Decode(&body)
		}
		w.WriteHeader(http.StatusNoContent)
	})
	defer pdnsSrv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)
	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	formBody := "name=www&type=A&content=10.0.0.1&comment=first+row&name=mail&type=A&content=10.0.0.2&comment=second+row"
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com/records/batch-create", strings.NewReader(formBody))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetPathValue("zone_id", "example.com")
	r = r.WithContext(ctx)
	h.BatchCreateRecords(w, r)

	if w.Code != http.StatusSeeOther {
		t.Fatalf("expected 303, got %d: %s", w.Code, w.Body.String())
	}

	if len(body.RRSets) != 2 {
		t.Fatalf("expected 2 rrsets, got %d", len(body.RRSets))
	}

	gotComments := make(map[string]string)
	for _, rr := range body.RRSets {
		if rr.Comments != nil && !rr.Comments.Clear && len(rr.Comments.Items) == 1 {
			gotComments[rr.Name+" "+rr.Type] = rr.Comments.Items[0].Content
		}
	}
	if gotComments["www.example.com. A"] != "first row" {
		t.Errorf("expected 'first row' comment for www, got %q", gotComments["www.example.com. A"])
	}
	if gotComments["mail.example.com. A"] != "second row" {
		t.Errorf("expected 'second row' comment for mail, got %q", gotComments["mail.example.com. A"])
	}
}

func TestBatchCreateRecords_PreservesExistingComments(t *testing.T) {
	t.Parallel()
	type patchBody struct {
		RRSets []models.RRSet `json:"rrsets"`
	}
	var body patchBody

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
						Name: "www.example.com.",
						Type: "A",
						TTL:  300,
						Records: []models.RecordInfo{
							{Content: "10.0.0.1", Disabled: false},
						},
						Comments: &models.CommentPatch{Items: []models.Comment{{Content: "existing"}}},
					},
				},
			})
			return
		}
		if r.Method == "PATCH" {
			json.NewDecoder(r.Body).Decode(&body)
		}
		w.WriteHeader(http.StatusNoContent)
	})
	defer pdnsSrv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)
	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	formBody := "name=www.example.com.&type=A&content=10.0.0.2&ttl=300&comment=new"
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com/records/batch-create", strings.NewReader(formBody))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetPathValue("zone_id", "example.com")
	r = r.WithContext(ctx)
	h.BatchCreateRecords(w, r)

	if w.Code != http.StatusSeeOther {
		t.Fatalf("expected 303, got %d: %s", w.Code, w.Body.String())
	}

	if len(body.RRSets) != 1 {
		t.Fatalf("expected 1 rrset (merged), got %d", len(body.RRSets))
	}
	patch := body.RRSets[0].Comments
	if patch == nil || patch.Clear {
		t.Fatalf("expected Items patch with no Clear, got %+v", patch)
	}
	comments := patch.Items
	if len(comments) != 2 {
		t.Fatalf("expected 2 comments (existing + new), got %d: %+v", len(comments), comments)
	}
	if comments[0].Content != "existing" {
		t.Errorf("first comment = %q, want 'existing'", comments[0].Content)
	}
	if comments[1].Content != "new" {
		t.Errorf("second comment = %q, want 'new'", comments[1].Content)
	}
}

// TestCommentPatch_MarshalJSON verifies the tri-state wire encoding that lets
// GoZone distinguish "field absent" (preserve) from "field present but empty"
// (purge) on PowerDNS PATCH bodies.
func TestCommentPatch_MarshalJSON(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name  string
		patch *models.CommentPatch
		want  string
	}{
		{"nil_pointer_omitted", nil, ""},
		{"nil_items_emit_null", &models.CommentPatch{}, "null"},
		{"clear_emit_empty_array", &models.CommentPatch{Clear: true}, "[]"},
		{"clear_overrides_items", &models.CommentPatch{Clear: true, Items: []models.Comment{{Content: "ignored"}}}, "[]"},
		{"non_empty_items", &models.CommentPatch{Items: []models.Comment{{Content: "x"}}}, `[{"content":"x","account":""}]`},
		{"multiple_items", &models.CommentPatch{Items: []models.Comment{{Content: "x"}, {Content: "y"}}}, `[{"content":"x","account":""},{"content":"y","account":""}]`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rr := models.RRSet{Name: "n", Type: "A", TTL: 1, Records: []models.RecordInfo{{Content: "v"}}, Comments: tc.patch}
			b, err := json.Marshal(rr)
			if err != nil {
				t.Fatalf("marshal: %v", err)
			}
			if tc.want == "" {
				if strings.Contains(string(b), `"comments"`) {
					t.Errorf("expected comments field to be omitted, got %s", b)
				}
				return
			}
			wantSubstr := `"comments":` + tc.want
			if !strings.Contains(string(b), wantSubstr) {
				t.Errorf("expected wire form %s in payload %s", wantSubstr, b)
			}
		})
	}
}

// TestCommentPatch_UnmarshalJSON_RoundTrip verifies that reading an RRSet from
// PowerDNS and writing it back does not unintentionally clear comments. Both
// "null" and "[]" are normalised to a nil Items slice and Clear is never set
// by unmarshalling.
func TestCommentPatch_UnmarshalJSON_RoundTrip(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		body string
	}{
		{"null", `{"name":"n","type":"A","ttl":1,"records":[{"content":"v"}],"comments":null}`},
		{"empty_array", `{"name":"n","type":"A","ttl":1,"records":[{"content":"v"}],"comments":[]}`},
		{"with_items", `{"name":"n","type":"A","ttl":1,"records":[{"content":"v"}],"comments":[{"content":"x"}]}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var rr models.RRSet
			if err := json.Unmarshal([]byte(tc.body), &rr); err != nil {
				t.Fatalf("unmarshal: %v", err)
			}
			if rr.Comments == nil {
				// nil is the safest round-trip state: omit field, preserve.
				if tc.name == "with_items" {
					t.Fatalf("expected non-nil patch for with_items, got nil")
				}
				return
			}
			if rr.Comments.Clear {
				t.Errorf("Clear must never be set by unmarshal (got Clear=true from %s)", tc.body)
			}
			out, err := json.Marshal(rr)
			if err != nil {
				t.Fatalf("marshal: %v", err)
			}
			if tc.name == "with_items" {
				// Input had no `account` key (legacy PDNS payload tolerated
				// on read). On write GoZone emits `"account":""` explicitly
				// to keep PDNS stringFromJson() happy.
				if !strings.Contains(string(out), `"comments":[{"content":"x","account":""}]`) {
					t.Errorf("expected items preserved on round-trip with explicit empty account, got %s", out)
				}
			} else {
				if strings.Contains(string(out), `"comments":[]`) {
					t.Errorf("round-trip must not emit empty array for null/[] inputs, got %s", out)
				}
			}
		})
	}
}

func TestInlineUpdateRecord_ClearsCommentsWithFlag(t *testing.T) {
	t.Parallel()
	var rawBody []byte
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
						Name: "www.example.com.",
						Type: "A",
						TTL:  300,
						Records: []models.RecordInfo{
							{Content: "10.0.0.1", Disabled: false},
						},
						Comments: &models.CommentPatch{Items: []models.Comment{{Content: "existing comment"}}},
					},
				},
			})
			return
		}
		if r.Method == http.MethodPatch {
			rawBody, _ = io.ReadAll(r.Body)
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	})
	defer pdnsSrv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)
	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	body := "name=www.example.com.&type=A&content=10.0.0.2&ttl=300&priority=0&disabled=false&original_content=10.0.0.1&original_priority=0&comment_clear=1"
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com./records/inline-update", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetPathValue("zone_id", "example.com.")
	r = r.WithContext(ctx)
	h.InlineUpdateRecord(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	// The PATCH body MUST contain `"comments":[]` so PowerDNS purges the list.
	if !strings.Contains(string(rawBody), `"comments":[]`) {
		t.Errorf("PATCH body must emit empty comments array to clear, got %s", rawBody)
	}
}

func TestUpdateRecord_ClearsCommentsWithFlag(t *testing.T) {
	t.Parallel()
	var rawBody []byte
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
						Name: "www.example.com.",
						Type: "A",
						TTL:  300,
						Records: []models.RecordInfo{
							{Content: "10.0.0.1", Disabled: false},
						},
						Comments: &models.CommentPatch{Items: []models.Comment{{Content: "existing"}}},
					},
				},
			})
			return
		}
		if r.Method == http.MethodPatch {
			rawBody, _ = io.ReadAll(r.Body)
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	})
	defer pdnsSrv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)
	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	body := "name=www.example.com.&type=A&content=10.0.0.2&ttl=300&priority=0&disabled=false&original_content=10.0.0.1&original_priority=0&comment_clear=1"
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com./records/update", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetPathValue("zone_id", "example.com.")
	r = r.WithContext(ctx)
	h.UpdateRecord(w, r)

	if w.Code != http.StatusSeeOther {
		t.Fatalf("expected 303, got %d: %s", w.Code, w.Body.String())
	}

	if !strings.Contains(string(rawBody), `"comments":[]`) {
		t.Errorf("PATCH body must emit empty comments array to clear, got %s", rawBody)
	}
}

func TestBatchCreateRecords_ClearFlagPurgesComments(t *testing.T) {
	t.Parallel()
	var rawBody []byte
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
						Name: "www.example.com.",
						Type: "A",
						TTL:  300,
						Records: []models.RecordInfo{
							{Content: "10.0.0.1", Disabled: false},
						},
						Comments: &models.CommentPatch{Items: []models.Comment{{Content: "existing"}}},
					},
				},
			})
			return
		}
		if r.Method == "PATCH" {
			rawBody, _ = io.ReadAll(r.Body)
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	})
	defer pdnsSrv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)
	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	// comment_clear=1 with empty comment text → Clear patch on the merged RRSet.
	formBody := "name=www.example.com.&type=A&content=10.0.0.2&ttl=300&comment_clear=1"
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com/records/batch-create", strings.NewReader(formBody))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetPathValue("zone_id", "example.com")
	r = r.WithContext(ctx)
	h.BatchCreateRecords(w, r)

	if w.Code != http.StatusSeeOther {
		t.Fatalf("expected 303, got %d: %s", w.Code, w.Body.String())
	}

	if !strings.Contains(string(rawBody), `"comments":[]`) {
		t.Errorf("PATCH body must emit empty comments array to clear, got %s", rawBody)
	}
}

func TestBatchCreateRecords_DedupRepeatedComments(t *testing.T) {
	t.Parallel()
	var rawBody []byte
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
						Name: "www.example.com.",
						Type: "A",
						TTL:  300,
						Records: []models.RecordInfo{
							{Content: "10.0.0.1", Disabled: false},
						},
						Comments: &models.CommentPatch{Items: []models.Comment{{Content: "existing"}}},
					},
				},
			})
			return
		}
		if r.Method == "PATCH" {
			rawBody, _ = io.ReadAll(r.Body)
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	})
	defer pdnsSrv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)
	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	// Three rows for the same RRSet with the same comment → merged patch
	// must contain each comment once.
	formBody := "name=www.example.com.&type=A&content=10.0.0.2&ttl=300&comment=existing" +
		"&name=www.example.com.&type=A&content=10.0.0.3&ttl=300&comment=existing" +
		"&name=www.example.com.&type=A&content=10.0.0.4&ttl=300&comment=existing"
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com/records/batch-create", strings.NewReader(formBody))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetPathValue("zone_id", "example.com")
	r = r.WithContext(ctx)
	h.BatchCreateRecords(w, r)

	if w.Code != http.StatusSeeOther {
		t.Fatalf("expected 303, got %d: %s", w.Code, w.Body.String())
	}

	// Decode only the comments field so we don't depend on the (unimportant)
	// order or content of the records array.
	var payload struct {
		RRSets []struct {
			Comments json.RawMessage `json:"comments"`
		} `json:"rrsets"`
	}
	if err := json.Unmarshal(rawBody, &payload); err != nil {
		t.Fatalf("decode PATCH body: %v", err)
	}
	if len(payload.RRSets) != 1 {
		t.Fatalf("expected 1 merged rrset, got %d", len(payload.RRSets))
	}
	var got []models.Comment
	if err := json.Unmarshal(payload.RRSets[0].Comments, &got); err != nil {
		t.Fatalf("decode comments: %v", err)
	}
	if len(got) != 1 {
		t.Errorf("expected single deduped comment, got %+v", got)
	}
	if len(got) > 0 && got[0].Content != "existing" {
		t.Errorf("expected content 'existing', got %q", got[0].Content)
	}
}

// TestBatchCreateRecords_ClearFlagAlignedPerRow is the misaligned-clear
// regression: unchecked checkboxes are not submitted, so a checkbox-named
// comment_clear produced a sparse array whose indices drifted against the
// rows — checking the flag on row 2 purged row 1's comments. The flag now
// arrives as one hidden 0/1 value per row, aligned with name/type/content.
func TestBatchCreateRecords_ClearFlagAlignedPerRow(t *testing.T) {
	t.Parallel()
	var rawBody []byte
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
						Name: "one.example.com.", Type: "A", TTL: 300,
						Records:  []models.RecordInfo{{Content: "10.0.0.1"}},
						Comments: &models.CommentPatch{Items: []models.Comment{{Content: "keep me"}}},
					},
					{
						Name: "two.example.com.", Type: "A", TTL: 300,
						Records:  []models.RecordInfo{{Content: "10.0.1.1"}},
						Comments: &models.CommentPatch{Items: []models.Comment{{Content: "purge me"}}},
					},
				},
			})
			return
		}
		if r.Method == http.MethodPatch {
			rawBody, _ = io.ReadAll(r.Body)
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	})
	defer pdnsSrv.Close()

	testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)
	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	// Two rows; only the SECOND carries the clear flag (the hidden-input form
	// submits one 0/1 per row, in row order).
	form := "name=one.example.com.&type=A&content=10.0.0.2&ttl=300&comment_clear=0" +
		"&name=two.example.com.&type=A&content=10.0.1.2&ttl=300&comment_clear=1"
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/zones/example.com/records/batch-create", strings.NewReader(form))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetPathValue("zone_id", "example.com")
	r = r.WithContext(ctx)
	h.BatchCreateRecords(w, r)

	if w.Code != http.StatusSeeOther {
		t.Fatalf("expected 303, got %d: %s", w.Code, w.Body.String())
	}

	body := string(rawBody)
	if !strings.Contains(body, "one.example.com.") || !strings.Contains(body, "two.example.com.") {
		t.Fatalf("both RRSets must be in the PATCH, got %s", body)
	}
	// Row 1: flag 0 → its existing comment survives (no purge).
	oneIdx := strings.Index(body, "one.example.com.")
	twoIdx := strings.Index(body, "two.example.com.")
	var onePart string
	if oneIdx < twoIdx {
		onePart = body[oneIdx:twoIdx]
	} else {
		onePart = body[oneIdx:]
	}
	if strings.Contains(onePart, `"comments":[]`) {
		t.Errorf("row without the clear flag must keep its comments, got %s", onePart)
	}
	// Row 2: flag 1 → purge.
	twoPart := body[twoIdx:]
	if !strings.Contains(twoPart, `"comments":[]`) {
		t.Errorf("row with the clear flag must purge its comments, got %s", twoPart)
	}
}
