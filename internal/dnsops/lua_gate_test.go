package dnsops

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"testing"

	"github.com/babykart/gozone/internal/models"
	"github.com/babykart/gozone/internal/testutil"
)

// PowerDNS LUA records carry executable Lua that the PowerDNS process
// evaluates on the DNS path: writing one is code execution on the DNS
// server, not data entry. Only DNS administrators (admins and operators —
// models.User.CanManageDNS) may write LUA records; plain users with a zone
// grant must be refused. The gate lives in the service layer so every
// transport (REST, web, MCP) enforces the one invariant, with the same
// nil-user semantics as requireAdmin/authorizeZone: a nil caller is refused
// (fail-closed) — every transport authenticates before calling, so a nil
// reaching the service is a wiring bug, not an in-process caller.

func TestRequireLuaRecordWriter(t *testing.T) {
	admin := &models.User{ID: 1, Username: "admin", Role: "admin"}
	op := &models.User{ID: 2, Username: "op", Role: "operator"}
	plain := &models.User{ID: 3, Username: "plain", Role: "user"}
	cases := []struct {
		name      string
		user      *models.User
		rrsetType string
		wantErr   error
	}{
		{"nil caller denied LUA (fail-closed)", nil, "LUA", ErrForbidden},
		{"admin writes LUA", admin, "LUA", nil},
		{"operator writes LUA", op, "LUA", nil},
		{"plain user denied LUA", plain, "LUA", ErrForbidden},
		{"plain user denied lowercase lua", plain, "lua", ErrForbidden},
		{"plain user denied mixed-case Lua", plain, "Lua", ErrForbidden},
		{"plain user writes A (control)", plain, "A", nil},
		// The restriction is LUA-specific: a nil caller writing a non-LUA
		// type passes the LUA gate (the zone-authz gate refuses nil
		// separately, upstream of this helper).
		{"nil user writes A (control)", nil, "A", nil},
	}
	for _, tc := range cases {
		if err := RequireLuaRecordWriter(tc.user, tc.rrsetType); !errors.Is(err, tc.wantErr) {
			t.Errorf("%s: RequireLuaRecordWriter(%+v, %q) = %v, want %v", tc.name, tc.user, tc.rrsetType, err, tc.wantErr)
		}
	}
}

// luaGateTestRRSet returns a LUA RRSet in the shape a validated submission
// carries: the query type plus the quoted Lua snippet as content (the
// canonical PowerDNS LUA record example).
func luaGateTestRRSet() models.RRSet {
	return models.RRSet{
		Name: "www.example.com.",
		Type: "LUA",
		TTL:  3600,
		Records: []models.RecordInfo{
			{Content: `A "ifportup(443, {'192.0.2.1'})"`},
		},
	}
}

// TestLuaGateServiceMethods pins the LUA write gate on every service write
// method: a plain user holding a zone grant (authorizeZone passes) must be
// refused with ErrForbidden before any PowerDNS write, while DNS admins and
// non-LUA writes pass through to PowerDNS. A nil caller is refused like any
// unauthenticated caller (fail-closed).
func TestLuaGateServiceMethods(t *testing.T) {
	patchCalls := 0
	srv, client := testutil.NewTestPDNSServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.Method {
		case http.MethodGet:
			json.NewEncoder(w).Encode(map[string]any{"rrsets": []models.RRSet{}}) // #nosec G104 -- test helper
		case http.MethodPatch:
			patchCalls++
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusNoContent)
		}
	})
	defer srv.Close()
	db := testutil.NewTestDB(t)
	ctx := context.Background()

	plainID := testutil.SeedTestUser(t, db, "luaplain", "pass", "user", true)
	opID := testutil.SeedTestUser(t, db, "luaop", "pass", "operator", true)
	// The plain user holds a grant on the zone, so authorizeZone passes and
	// only the LUA gate can refuse the write.
	seedGroupGrant(t, db, plainID, "example.com.")

	plain := &models.User{ID: plainID, Username: "luaplain", Role: "user"}
	op := &models.User{ID: opID, Username: "luaop", Role: "operator"}
	s := New(db, client)

	t.Run("CreateRecord denies plain user LUA", func(t *testing.T) {
		if err := s.CreateRecord(ctx, plain, "example.com.", luaGateTestRRSet(), SourceAPI); !errors.Is(err, ErrForbidden) {
			t.Errorf("CreateRecord(LUA) = %v, want ErrForbidden", err)
		}
	})

	t.Run("UpdateRecord denies plain user LUA", func(t *testing.T) {
		if err := s.UpdateRecord(ctx, plain, "example.com.", luaGateTestRRSet(), SourceAPI); !errors.Is(err, ErrForbidden) {
			t.Errorf("UpdateRecord(LUA) = %v, want ErrForbidden", err)
		}
	})

	t.Run("EditRecord denies plain user LUA", func(t *testing.T) {
		_, _, err := s.EditRecord(ctx, plain, "example.com.", EditRecordInput{RRSet: luaGateTestRRSet()}, SourceAPI)
		if !errors.Is(err, ErrForbidden) {
			t.Errorf("EditRecord(LUA) = %v, want ErrForbidden", err)
		}
	})

	t.Run("DeleteRecord denies plain user LUA", func(t *testing.T) {
		if err := s.DeleteRecord(ctx, plain, "example.com.", "www.example.com.", "LUA", SourceAPI); !errors.Is(err, ErrForbidden) {
			t.Errorf("DeleteRecord(LUA) = %v, want ErrForbidden", err)
		}
	})

	t.Run("DeleteRecord denies plain user lowercase lua", func(t *testing.T) {
		if err := s.DeleteRecord(ctx, plain, "example.com.", "www.example.com.", "lua", SourceAPI); !errors.Is(err, ErrForbidden) {
			t.Errorf("DeleteRecord(lua) = %v, want ErrForbidden (the gate must fold case)", err)
		}
	})

	if patchCalls != 0 {
		t.Errorf("denied LUA writes must not reach PowerDNS: %d PATCH call(s) recorded", patchCalls)
	}

	t.Run("CreateRecord allows plain user A record", func(t *testing.T) {
		rrset := models.RRSet{
			Name:    "www.example.com.",
			Type:    "A",
			TTL:     3600,
			Records: []models.RecordInfo{{Content: "192.0.2.1"}},
		}
		if err := s.CreateRecord(ctx, plain, "example.com.", rrset, SourceAPI); err != nil {
			t.Errorf("control: CreateRecord(A) = %v, want nil (the gate must only block LUA)", err)
		}
	})

	t.Run("CreateRecord allows operator LUA", func(t *testing.T) {
		if err := s.CreateRecord(ctx, op, "example.com.", luaGateTestRRSet(), SourceAPI); err != nil {
			t.Errorf("operator CreateRecord(LUA) = %v, want nil (DNS admins pass the gate)", err)
		}
	})

	t.Run("CreateRecord denies nil-user LUA", func(t *testing.T) {
		if err := s.CreateRecord(ctx, nil, "example.com.", luaGateTestRRSet(), SourceAPI); !errors.Is(err, ErrForbidden) {
			t.Errorf("nil-user CreateRecord(LUA) = %v, want ErrForbidden (fail-closed: a nil caller is a wiring bug, not an in-process caller)", err)
		}
	})
}
