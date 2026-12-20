package handlers

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/babykart/gozone/internal/middleware"
	"github.com/babykart/gozone/internal/models"
	"github.com/babykart/gozone/internal/testutil"
)

func TestDashboard(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/dashboard", nil)
	r = r.WithContext(ctx)
	h.Dashboard(w, r)

	if w.Code != http.StatusOK {
		t.Errorf("expected 200, got %d", w.Code)
	}
}

// TestDashboard_HidesUserStatFromNonAdmin pins the dashboard's Users stat to
// full admins (IsAdmin): operators (DNS admins) and regular users must not
// see the account-wide user count, while full admins still see the exact
// COUNT(*) from users. The stub dashboard template renders each stat as
// " <Label>=<Value>" (handler_test.go:testTemplateSet).
func TestDashboard_HidesUserStatFromNonAdmin(t *testing.T) {
	t.Parallel()
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasSuffix(r.URL.Path, "/zones"):
			json.NewEncoder(w).Encode([]models.Zone{
				{ID: "a.example.", Name: "a.example.", Kind: "Native"},
				{ID: "b.example.", Name: "b.example.", Kind: "Native"},
			})
		case strings.HasSuffix(r.URL.Path, "/statistics"):
			json.NewEncoder(w).Encode([]models.StatisticItem{
				{Name: "uptime", Type: "StatisticItem", Value: "3600"},
			})
		default:
			json.NewEncoder(w).Encode(models.ServerInfo{
				ID: "localhost", Type: "Server", Daemon: "authoritative", Version: "4.9.0",
			})
		}
	})
	defer pdnsSrv.Close()

	adminID := testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)
	memberID := testutil.SeedTestUser(t, h.DB, "member1", "pass", "user", true)
	operatorID := testutil.SeedTestUser(t, h.DB, "operator1", "pass", "operator", true)
	const totalUsers = 3

	cases := []struct {
		name     string
		userID   int64
		username string
		role     string
		wantStat bool
	}{
		{name: "regular user", userID: memberID, username: "member1", role: "user", wantStat: false},
		{name: "operator is not a user admin", userID: operatorID, username: "operator1", role: "operator", wantStat: false},
		{name: "admin sees user count", userID: adminID, username: "admin", role: "admin", wantStat: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			user := &models.User{ID: tc.userID, Username: tc.username, Role: tc.role}

			w := httptest.NewRecorder()
			r := withUserContext(httptest.NewRequest(http.MethodGet, "/dashboard", nil), user)
			h.Dashboard(w, r)

			if w.Code != http.StatusOK {
				t.Fatalf("expected 200, got %d (body: %s)", w.Code, w.Body.String())
			}
			body := w.Body.String()
			hasUsersStat := strings.Contains(body, "Users=")
			if hasUsersStat != tc.wantStat {
				t.Errorf("Users stat rendered = %v, want %v (role=%s, body: %s)", hasUsersStat, tc.wantStat, tc.role, body)
			}
			if tc.wantStat && !strings.Contains(body, fmt.Sprintf("Users=%d", totalUsers)) {
				t.Errorf("admin dashboard must show Users=%d, got: %s", totalUsers, body)
			}
			if !strings.Contains(body, "Zones=") {
				t.Errorf("zone stat must still render for role=%s, got: %s", tc.role, body)
			}
		})
	}
}

func TestActivityPage(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/activity", nil)
	r = r.WithContext(ctx)
	h.ActivityPage(w, r)

	if w.Code != http.StatusOK {
		t.Errorf("expected 200, got %d", w.Code)
	}
}

func TestActivityPage_DefaultPaginationPerPage10(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)

	for i := 0; i < 12; i++ {
		if _, err := h.DB.Exec("INSERT INTO activity_logs (action, details) VALUES ('test', ?)", fmt.Sprintf("log %d", i)); err != nil {
			t.Fatalf("insert activity log: %v", err)
		}
	}

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/activity", nil)
	r = r.WithContext(ctx)
	h.ActivityPage(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Code)
	}
	body := w.Body.String()
	if !strings.Contains(body, "PerPage=10") {
		t.Errorf("expected default PerPage=10 in pagination links, got: %s", body)
	}
}

func TestActivityPage_EscapesDateParams(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/activity?from=2024-01-01%26action%3Dfake&to=2024-01-02", nil)
	r = r.WithContext(ctx)
	h.ActivityPage(w, r)

	if w.Code != http.StatusOK {
		t.Errorf("expected 200, got %d", w.Code)
	}

	body := w.Body.String()
	if strings.Contains(body, "action=fake") {
		t.Errorf("unescaped action parameter leaked into pagination links: %s", body)
	}
	// html/template percent-escapes with lowercase hex digits.
	if !strings.Contains(body, "from=2024-01-01%26action%3dfake") {
		t.Errorf("from date not properly escaped in pagination links: %s", body)
	}
}

func TestGetActivityLogs_Admin(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	if _, err := h.DB.Exec("INSERT INTO activity_logs (zone_id, action, details) VALUES (?, 'create_zone', 'test')", "example.com."); err != nil {
		t.Fatalf("insert activity log: %v", err)
	}

	logs, total := h.getActivityLogs(context.Background(), user, "", "", "", "", 1, 10)
	if total != 1 {
		t.Errorf("expected total 1, got %d", total)
	}
	if len(logs) != 1 {
		t.Errorf("expected 1 log, got %d", len(logs))
	}
}

func TestGetActivityLogs_Search(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	if _, err := h.DB.Exec("INSERT INTO activity_logs (zone_id, action, details) VALUES (?, 'create_zone', 'test zone')", "example.com."); err != nil {
		t.Fatalf("insert activity log: %v", err)
	}
	if _, err := h.DB.Exec("INSERT INTO activity_logs (action, details) VALUES ('create_user', 'test user')"); err != nil {
		t.Fatalf("insert activity log: %v", err)
	}

	logs, total := h.getActivityLogs(context.Background(), user, "create_zone", "", "", "", 1, 10)
	if total != 1 {
		t.Errorf("expected total 1 for search, got %d", total)
	}
	if len(logs) != 1 {
		t.Errorf("expected 1 log for search, got %d", len(logs))
	}
	if logs[0].Action != "create_zone" {
		t.Errorf("expected create_zone, got %s", logs[0].Action)
	}
}

func TestGetActivityLogs_NonAdminSearchRespectsVisibility(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)

	// Seed two users: an admin and a regular member.
	adminID := testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)
	userID := testutil.SeedTestUser(t, h.DB, "member", "member", "user", true)

	// Create a group and assign the regular user to zone "visible.example.com.".
	groupID := insertReturnID(t, h.DB, "INSERT INTO zone_groups (name) VALUES ('test-group')")
	if _, err := h.DB.Exec("INSERT INTO zone_group_members (group_id, user_id) VALUES (?, ?)", groupID, userID); err != nil {
		t.Fatalf("insert group member: %v", err)
	}
	if _, err := h.DB.Exec("INSERT INTO zone_group_zones (group_id, zone_id) VALUES (?, ?)", groupID, "visible.example.com."); err != nil {
		t.Fatalf("insert group zone: %v", err)
	}

	// Insert two zone logs: one the user can access, one they cannot.
	if _, err := h.DB.Exec("INSERT INTO activity_logs (user_id, zone_id, action, details) VALUES (?, ?, 'create_record', 'visible marker')", adminID, "visible.example.com."); err != nil {
		t.Fatalf("insert visible log: %v", err)
	}
	if _, err := h.DB.Exec("INSERT INTO activity_logs (user_id, zone_id, action, details) VALUES (?, ?, 'create_record', 'hidden marker')", adminID, "hidden.example.com."); err != nil {
		t.Fatalf("insert hidden log: %v", err)
	}

	// The non-admin searches for a term that only appears in the hidden log.
	user := &models.User{ID: userID, Username: "member", Role: "user"}
	logs, total := h.getActivityLogs(context.Background(), user, "hidden", "", "", "", 1, 10)
	if total != 0 {
		t.Errorf("expected total 0, got %d", total)
	}
	if len(logs) != 0 {
		t.Errorf("expected 0 logs for non-admin searching hidden zone, got %d", len(logs))
	}

	// Searching for the visible term returns the allowed log.
	logs, total = h.getActivityLogs(context.Background(), user, "visible", "", "", "", 1, 10)
	if total != 1 {
		t.Errorf("expected total 1 for visible search, got %d", total)
	}
	if len(logs) != 1 {
		t.Errorf("expected 1 log for visible search, got %d", len(logs))
	}
}

func TestGetDistinctActivityActions_RespectsVisibility(t *testing.T) {
	t.Parallel()
	h := newTestHandler(t)

	adminID := testutil.SeedTestUser(t, h.DB, "admin", "admin", "admin", true)
	userID := testutil.SeedTestUser(t, h.DB, "member", "member", "user", true)

	groupID := insertReturnID(t, h.DB, "INSERT INTO zone_groups (name) VALUES ('test-group')")
	if _, err := h.DB.Exec("INSERT INTO zone_group_members (group_id, user_id) VALUES (?, ?)", groupID, userID); err != nil {
		t.Fatalf("insert group member: %v", err)
	}
	if _, err := h.DB.Exec("INSERT INTO zone_group_zones (group_id, zone_id) VALUES (?, ?)", groupID, "visible.example.com."); err != nil {
		t.Fatalf("insert group zone: %v", err)
	}

	if _, err := h.DB.Exec("INSERT INTO activity_logs (user_id, zone_id, action) VALUES (?, ?, 'visible_action')", adminID, "visible.example.com."); err != nil {
		t.Fatalf("insert visible log: %v", err)
	}
	if _, err := h.DB.Exec("INSERT INTO activity_logs (user_id, zone_id, action) VALUES (?, ?, 'hidden_action')", adminID, "hidden.example.com."); err != nil {
		t.Fatalf("insert hidden log: %v", err)
	}

	admin := &models.User{ID: adminID, Username: "admin", Role: "admin"}
	adminActions, err := h.getDistinctActivityActions(context.Background(), admin)
	if err != nil {
		t.Fatalf("fetch admin actions: %v", err)
	}
	if len(adminActions) != 2 {
		t.Errorf("expected admin to see 2 actions, got %d", len(adminActions))
	}

	member := &models.User{ID: userID, Username: "member", Role: "user"}
	memberActions, err := h.getDistinctActivityActions(context.Background(), member)
	if err != nil {
		t.Fatalf("fetch member actions: %v", err)
	}
	if len(memberActions) != 1 || memberActions[0] != "visible_action" {
		t.Errorf("expected member to see only 'visible_action', got %v", memberActions)
	}
}

func TestDashboard_ServerStats(t *testing.T) {
	t.Parallel()
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`[{"name":"uptime","type":"StatisticItem","value":"3600"},{"name":"questions","type":"StatisticItem","value":"12345"},{"name":"packetcache-hit","type":"StatisticItem","value":"5000"},{"name":"packetcache-miss","type":"StatisticItem","value":"100"},{"name":"query-cache-hit","type":"StatisticItem","value":"8000"},{"name":"query-cache-miss","type":"StatisticItem","value":"200"},{"name":"qsize-q","type":"StatisticItem","value":"0"}]`))
	})
	defer pdnsSrv.Close()

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/dashboard", nil)
	r = r.WithContext(ctx)
	h.Dashboard(w, r)

	if w.Code != http.StatusOK {
		t.Errorf("expected 200 with server stats, got %d", w.Code)
	}
}

func TestDashboard_GetStatisticsError(t *testing.T) {
	t.Parallel()
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if strings.HasSuffix(r.URL.Path, "/statistics") {
			w.WriteHeader(http.StatusInternalServerError)
			w.Write([]byte(`{"error":"internal server error"}`))
			return
		}
		if strings.HasSuffix(r.URL.Path, "/zones") {
			json.NewEncoder(w).Encode([]models.Zone{
				{ID: "a.example.", Name: "a.example.", Kind: "Native"},
				{ID: "b.example.", Name: "b.example.", Kind: "Native"},
			})
			return
		}
		w.Write([]byte(`{"id":"localhost","type":"Server","url":"/api/v1/servers/localhost","daemon_type":"authoritative","version":"4.9.0","config_url":"/api/v1/servers/localhost/config","zones_url":"/api/v1/servers/localhost/zones"}`))
	})
	defer pdnsSrv.Close()

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/dashboard", nil)
	r = r.WithContext(ctx)
	h.Dashboard(w, r)

	if w.Code != http.StatusOK {
		t.Errorf("expected 200 even when PDNS statistics fail, got %d", w.Code)
	}
	// A statistics outage must not corrupt the zone count: the zones are
	// healthy and visible, so the degraded page still shows the real number
	// instead of a fabricated 0.
	if !strings.Contains(w.Body.String(), "Zones=2") {
		t.Errorf("expected degraded dashboard to keep the real zone count, got: %s", w.Body.String())
	}
}

// TestDashboard_StatisticsAndZoneListErrorSurfaces500 pins the precedence
// between composite failures: a zone-list outage is fatal even when the
// statistics call also failed. The degradable statistics failure must never
// mask the failure that makes the zone count unknowable.
func TestDashboard_StatisticsAndZoneListErrorSurfaces500(t *testing.T) {
	t.Parallel()
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusInternalServerError)
		w.Write([]byte(`{"error":"internal server error"}`))
	})
	defer pdnsSrv.Close()

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/dashboard", nil)
	r = r.WithContext(ctx)
	h.Dashboard(w, r)

	if w.Code != http.StatusInternalServerError {
		t.Errorf("expected 500 when both statistics and the zone list fail, got %d (body: %s)", w.Code, w.Body.String())
	}
}

func TestValToString(t *testing.T) {
	t.Parallel()
	tests := []struct {
		input interface{}
		want  string
	}{
		{nil, ""},
		{"hello", "hello"},
		{"", ""},
		{float64(3600), "3600"},
		{float64(3.14), "3.14"},
		{float64(0), "0"},
		{true, "true"},
		{false, "false"},
		{[]int{1, 2, 3}, "[1 2 3]"},
	}
	for _, tt := range tests {
		got := valToString(tt.input)
		if got != tt.want {
			t.Errorf("valToString(%v): got %q, want %q", tt.input, got, tt.want)
		}
	}
}

func TestDashboard_NumericStats(t *testing.T) {
	t.Parallel()
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`[{"name":"uptime","type":"StatisticItem","value":3600},{"name":"questions","type":"StatisticItem","value":12345}]`))
	})
	defer pdnsSrv.Close()

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, user)

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/dashboard", nil)
	r = r.WithContext(ctx)
	h.Dashboard(w, r)

	if w.Code != http.StatusOK {
		t.Errorf("expected 200 with numeric stats, got %d", w.Code)
	}
}

// TestDashboard_ZoneListErrorSurfaces500 guards the semantics of a failed
// PowerDNS zone-list call on the dashboard: it is an upstream outage and must
// render the error page (500), not a dashboard showing "0 zones" — which a
// user would read as their zones having vanished. Note the deliberate
// contrast with TestDashboard_GetStatisticsError: PowerDNS statistics
// failures keep the dashboard degraded-but-rendered; an empty-looking tenant
// caused by a failed zone list does not.
func TestDashboard_ZoneListErrorSurfaces500(t *testing.T) {
	t.Parallel()
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if strings.HasSuffix(r.URL.Path, "/zones") {
			w.WriteHeader(http.StatusInternalServerError)
			w.Write([]byte(`{"error":"boom"}`))
			return
		}
		if strings.HasSuffix(r.URL.Path, "/statistics") {
			json.NewEncoder(w).Encode([]map[string]interface{}{})
			return
		}
		w.Write([]byte(`{"id":"localhost","type":"Server","daemon_type":"authoritative","version":"4.9.0"}`))
	})
	defer pdnsSrv.Close()

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	r := withUserContext(httptest.NewRequest(http.MethodGet, "/dashboard", nil), user)
	w := httptest.NewRecorder()
	h.Dashboard(w, r)

	if w.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 for a failed zone list, got %d (body: %s)", w.Code, w.Body.String())
	}
}

// TestDashboard_ZoneCountComesFromService pins the visible zone count to the
// composite service result: two zones upstream must render as Zones=2 in the
// dashboard data, proving the count flows from the shared dnsops.Stats call
// rather than from a separately computed (and separately faultable) path.
func TestDashboard_ZoneCountComesFromService(t *testing.T) {
	t.Parallel()
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if strings.HasSuffix(r.URL.Path, "/zones") {
			json.NewEncoder(w).Encode([]models.Zone{
				{ID: "a.example.", Name: "a.example.", Kind: "Native"},
				{ID: "b.example.", Name: "b.example.", Kind: "Native"},
			})
			return
		}
		if strings.HasSuffix(r.URL.Path, "/statistics") {
			json.NewEncoder(w).Encode([]map[string]interface{}{})
			return
		}
		w.Write([]byte(`{"id":"localhost","type":"Server","daemon_type":"authoritative","version":"4.9.0"}`))
	})
	defer pdnsSrv.Close()

	user := &models.User{ID: 1, Username: "admin", Role: "admin"}
	r := withUserContext(httptest.NewRequest(http.MethodGet, "/dashboard", nil), user)
	w := httptest.NewRecorder()
	h.Dashboard(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Code)
	}
	if !strings.Contains(w.Body.String(), "Zones=2") {
		t.Errorf("expected dashboard to show Zones=2, got: %s", w.Body.String())
	}
}

// TestDashboard_ZoneFilterErrorSurfaces500 guards the semantics of a failed
// zone-access lookup on the dashboard: it is a database fault and must render
// the error page (500), not a dashboard showing "0 zones" — which a user
// would read as their zones having vanished. Note the deliberate contrast
// with TestDashboard_GetStatisticsError: PowerDNS statistics failures keep
// the dashboard degraded-but-rendered; a broken local database does not.
func TestDashboard_ZoneFilterErrorSurfaces500(t *testing.T) {
	t.Parallel()
	h, pdnsSrv := newTestHandlerWithPDNS(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if strings.Contains(r.URL.Path, "/zones") {
			json.NewEncoder(w).Encode([]models.Zone{
				{ID: "a.example.", Name: "a.example.", Kind: "Native"},
			})
			return
		}
		if strings.Contains(r.URL.Path, "/statistics") {
			json.NewEncoder(w).Encode([]map[string]interface{}{})
			return
		}
		w.Write([]byte(`{"id":"localhost"}`))
	})
	defer pdnsSrv.Close()

	userID := seedUserWithHash(t, h, "dashuser", "pass", "user")
	if _, err := h.DB.Exec("DROP TABLE zone_group_zones"); err != nil {
		t.Fatalf("drop zone_group_zones: %v", err)
	}

	user := &models.User{ID: userID, Username: "dashuser", Role: "user"}
	r := withUserContext(httptest.NewRequest(http.MethodGet, "/dashboard", nil), user)
	w := httptest.NewRecorder()
	h.Dashboard(w, r)

	if w.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 for a failed zone-access lookup, got %d (body: %s)", w.Code, w.Body.String())
	}
}

// TestDashboard_PasswordExpiryWarn pins the dashboard's password-expiry
// banner to accounts that actually have a local password. An SSO-provisioned
// account has no password to expire, so even when its (provisioning-time)
// PasswordChangedAt falls inside the configured warn window, no banner may
// render. A user WITH a local password inside the window must still see the
// banner — the gate must not over-suppress.
//
// Both cases place PasswordChangedAt 26 days into a 30-day max age with a
// 7-day warn window (4 days remaining): passwordExpiryWarnDays returns 4 for
// that timestamp, so before the HasLocalPassword gate the passwordless case
// renders the banner and the test fails on the rendered marker. The stub
// dashboard template renders "PASSWORD-EXPIRY-WARN=<n>" exactly when the
// handler passes a non-zero PasswordExpiryWarn (mirroring the real
// web/templates/dashboard.html {{if .PasswordExpiryWarn}} guard).
func TestDashboard_PasswordExpiryWarn(t *testing.T) {
	t.Parallel()

	const (
		maxAgeDays     = 30
		expiryWarnDays = 7
		marker         = "PASSWORD-EXPIRY-WARN"
	)
	// Inside the warn window: age 26d, remaining 4d <= 7d warn window.
	insideWindow := time.Now().Add(-26 * 24 * time.Hour)

	tests := []struct {
		name             string
		hasLocalPassword bool
		wantWarn         bool
	}{
		{
			// The bug: a passwordless SSO account inside the warn window
			// is shown "your password expires soon" for a password it
			// does not have. The banner must be suppressed.
			name:             "passwordless SSO account inside warn window sees no banner",
			hasLocalPassword: false,
			wantWarn:         false,
		},
		{
			// Guard against over-suppression: a local-password user in
			// the same window keeps the banner.
			name:             "local password holder inside warn window sees banner",
			hasLocalPassword: true,
			wantWarn:         true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			h := newTestHandler(t)
			h.Cfg.Password.MaxAgeDays = maxAgeDays
			h.Cfg.Password.ExpiryWarnDays = expiryWarnDays

			user := &models.User{
				ID:                1,
				Username:          "sso-user",
				Role:              "user",
				PasswordChangedAt: insideWindow,
				HasLocalPassword:  tt.hasLocalPassword,
			}

			w := httptest.NewRecorder()
			r := withUserContext(httptest.NewRequest(http.MethodGet, "/dashboard", nil), user)
			h.Dashboard(w, r)

			if w.Code != http.StatusOK {
				t.Fatalf("expected 200, got %d (body: %s)", w.Code, w.Body.String())
			}
			if got := strings.Contains(w.Body.String(), marker); got != tt.wantWarn {
				t.Errorf("password-expiry banner rendered = %v, want %v (body: %s)", got, tt.wantWarn, w.Body.String())
			}
		})
	}
}
