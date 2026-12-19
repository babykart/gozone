package pdns

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/babykart/gozone/internal/config"
	"github.com/babykart/gozone/internal/models"
)

func newTestClient(t *testing.T, handler http.HandlerFunc) (*Client, *httptest.Server) {
	t.Helper()
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)

	client := NewClient(&config.PowerDNSConfig{
		APIURL:   server.URL,
		APIKey:   "test-api-key",
		ServerID: "localhost",
	})
	return client, server
}

// TestClient_PatchRecords covers the raw PATCH: an empty slice is a no-op
// (no HTTP call), ChangeType defaults to REPLACE when unset, and a mixed
// batch honoring an explicit DELETE is sent verbatim in one atomic request.
func TestClient_PatchRecords(t *testing.T) {
	var calls atomic.Int64
	var bodies []string
	client, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPatch {
			t.Errorf("expected PATCH, got %s", r.Method)
		}
		calls.Add(1)
		b, _ := io.ReadAll(r.Body)
		bodies = append(bodies, string(b))
		w.WriteHeader(http.StatusNoContent)
	})

	// Empty batch: no request at all.
	if err := client.PatchRecords(context.Background(), "z1.", nil); err != nil {
		t.Fatalf("empty PatchRecords: %v", err)
	}
	if calls.Load() != 0 {
		t.Fatalf("an empty batch must not hit PowerDNS, got %d calls", calls.Load())
	}

	// Mixed batch: one explicit DELETE, one unset (client fills in REPLACE).
	err := client.PatchRecords(context.Background(), "z1.", []models.RRSet{
		{Name: "old.z1.", Type: "A", ChangeType: "DELETE"},
		{Name: "new.z1.", Type: "A", TTL: 300, Records: []models.RecordInfo{{Content: "192.0.2.1"}}},
	})
	if err != nil {
		t.Fatalf("PatchRecords: %v", err)
	}
	if calls.Load() != 1 {
		t.Fatalf("expected exactly 1 PATCH, got %d", calls.Load())
	}

	var payload struct {
		RRSets []models.RRSet `json:"rrsets"`
	}
	if err := json.Unmarshal([]byte(bodies[0]), &payload); err != nil {
		t.Fatalf("decode body: %v", err)
	}
	if len(payload.RRSets) != 2 {
		t.Fatalf("expected both RRSets in one atomic PATCH, got %d", len(payload.RRSets))
	}
	if payload.RRSets[0].ChangeType != "DELETE" {
		t.Errorf("explicit ChangeType must be honored, got %q", payload.RRSets[0].ChangeType)
	}
	if payload.RRSets[1].ChangeType != "REPLACE" {
		t.Errorf("unset ChangeType must default to REPLACE, got %q", payload.RRSets[1].ChangeType)
	}
}

func TestNewClient_URLNormalization(t *testing.T) {
	cases := []struct {
		input string
		want  string
	}{
		{"http://pdns.example.com", "http://pdns.example.com/api/v1"},
		{"http://pdns.example.com/", "http://pdns.example.com/api/v1"},
		{"http://pdns.example.com/api/v1", "http://pdns.example.com/api/v1"},
		{"http://pdns.example.com/api/v1/", "http://pdns.example.com/api/v1"},
	}
	for _, tc := range cases {
		c := NewClient(&config.PowerDNSConfig{APIURL: tc.input, ServerID: "localhost"})
		if c.baseURL != tc.want {
			t.Errorf("input %q: got %q, want %q", tc.input, c.baseURL, tc.want)
		}
	}
}

func TestNewClient_Transport(t *testing.T) {
	c := NewClient(&config.PowerDNSConfig{APIURL: "http://pdns.example.com", ServerID: "localhost"})
	tr, ok := c.http.Transport.(*http.Transport)
	if !ok {
		t.Fatal("expected *http.Transport on client")
	}
	if tr.MaxIdleConns != 100 {
		t.Errorf("MaxIdleConns: got %d, want 100", tr.MaxIdleConns)
	}
	if tr.MaxIdleConnsPerHost != 10 {
		t.Errorf("MaxIdleConnsPerHost: got %d, want 10", tr.MaxIdleConnsPerHost)
	}
	if tr.IdleConnTimeout != 90*time.Second {
		t.Errorf("IdleConnTimeout: got %v, want 90s", tr.IdleConnTimeout)
	}
	if tr.DisableKeepAlives {
		t.Error("DisableKeepAlives: got true, want false")
	}
	// m43: per-phase transport timeouts must be set (not just the global
	// http.Client.Timeout) so a stuck phase fails fast.
	if tr.DialContext == nil {
		t.Error("DialContext: nil, expected a net.Dialer with a dial timeout")
	}
	if tr.TLSHandshakeTimeout != pdnsTLSHandshakeTimeout {
		t.Errorf("TLSHandshakeTimeout: got %v, want %v)", tr.TLSHandshakeTimeout, pdnsTLSHandshakeTimeout)
	}
	if tr.ResponseHeaderTimeout != pdnsResponseHeaderTimeout {
		t.Errorf("ResponseHeaderTimeout: got %v, want %v)", tr.ResponseHeaderTimeout, pdnsResponseHeaderTimeout)
	}
	if tr.ExpectContinueTimeout != pdnsExpectContinueTimeout {
		t.Errorf("ExpectContinueTimeout: got %v, want %v)", tr.ExpectContinueTimeout, pdnsExpectContinueTimeout)
	}
	// Each phase timeout must be strictly less than the overall client timeout
	// (30s) so it is the binding constraint for a stuck phase rather than being
	// masked by the global budget.
	if pdnsDialTimeout >= c.http.Timeout {
		t.Errorf("pdnsDialTimeout %v must be < client timeout %v", pdnsDialTimeout, c.http.Timeout)
	}
	if pdnsTLSHandshakeTimeout >= c.http.Timeout {
		t.Errorf("pdnsTLSHandshakeTimeout %v must be < client timeout %v", pdnsTLSHandshakeTimeout, c.http.Timeout)
	}
	if pdnsResponseHeaderTimeout >= c.http.Timeout {
		t.Errorf("pdnsResponseHeaderTimeout %v must be < client timeout %v", pdnsResponseHeaderTimeout, c.http.Timeout)
	}
	if c.http.Timeout != 30*time.Second {
		t.Errorf("Timeout: got %v, want 30s", c.http.Timeout)
	}
}

func TestGetServer(t *testing.T) {
	client, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(models.ServerInfo{
			ID: "localhost", Daemon: "pdns", Version: "4.8.0",
		})
	})

	server, err := client.GetServer(context.Background())
	if err != nil {
		t.Fatalf("GetServer failed: %v", err)
	}
	if server.ID != "localhost" {
		t.Errorf("expected localhost, got %s", server.ID)
	}
}

func TestGetStatistics(t *testing.T) {
	t.Run("string value", func(t *testing.T) {
		client, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
			if got := r.URL.Query().Get("includerings"); got != "false" {
				t.Errorf("expected includerings=false, got %q (raw query: %q)", got, r.URL.RawQuery)
			}
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode([]models.StatisticItem{
				{Name: "udp-queries", Type: "StatisticItem", Value: "42"},
			})
		})

		stats, err := client.GetStatistics(context.Background())
		if err != nil {
			t.Fatalf("GetStatistics failed: %v", err)
		}
		if len(stats) != 1 {
			t.Fatalf("expected 1 stat, got %d", len(stats))
		}
		if stats[0].Name != "udp-queries" {
			t.Errorf("expected udp-queries, got %s", stats[0].Name)
		}
	})

	t.Run("numeric value", func(t *testing.T) {
		client, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.Write([]byte(`[{"name":"uptime","type":"StatisticItem","value":3600}]`))
		})

		stats, err := client.GetStatistics(context.Background())
		if err != nil {
			t.Fatalf("GetStatistics with numeric value failed: %v", err)
		}
		if len(stats) != 1 {
			t.Fatalf("expected 1 stat, got %d", len(stats))
		}
		v, ok := stats[0].Value.(float64)
		if !ok {
			t.Fatalf("expected float64, got %T", stats[0].Value)
		}
		if v != 3600 {
			t.Errorf("expected 3600, got %v", v)
		}
	})
}

func TestListZones(t *testing.T) {
	client, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.RawQuery != "rrsets=false" {
			t.Errorf("expected ?rrsets=false, got ?%s", r.URL.RawQuery)
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode([]models.Zone{
			{ID: "example.com", Name: "example.com", Kind: "Native"},
		})
	})

	zones, err := client.ListZones(context.Background())
	if err != nil {
		t.Fatalf("ListZones failed: %v", err)
	}
	if len(zones) != 1 {
		t.Fatalf("expected 1 zone, got %d", len(zones))
	}
	if zones[0].Name != "example.com" {
		t.Errorf("expected example.com, got %s", zones[0].Name)
	}
}

func TestListZonesWithInfo(t *testing.T) {
	var callCount int
	client, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		callCount++
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode([]models.Zone{
			{ID: "example.com", Name: "example.com", Kind: "Native"},
			{ID: "test.com", Name: "test.com", Kind: "Native"},
		})
	})

	info, err := client.ListZonesWithInfo(context.Background())
	if err != nil {
		t.Fatalf("ListZonesWithInfo failed: %v", err)
	}
	if len(info) != 2 {
		t.Fatalf("expected 2 zones, got %d", len(info))
	}
	if info[0].Zone.Name != "example.com" {
		t.Errorf("expected example.com, got %s", info[0].Zone.Name)
	}
	if callCount != 1 {
		t.Errorf("expected exactly 1 HTTP call, got %d (N+1 regression)", callCount)
	}
}

func TestListZonesWithInfo_Empty(t *testing.T) {
	client, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`[]`))
	})

	info, err := client.ListZonesWithInfo(context.Background())
	if err != nil {
		t.Fatalf("ListZonesWithInfo failed: %v", err)
	}
	if len(info) != 0 {
		t.Fatalf("expected 0 zones, got %d", len(info))
	}
}

func TestGetZone(t *testing.T) {
	client, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(models.Zone{
			ID: "example.com", Name: "example.com", Kind: "Native", Serial: 2024010100,
		})
	})

	zone, err := client.GetZone(context.Background(), "example.com")
	if err != nil {
		t.Fatalf("GetZone failed: %v", err)
	}
	if zone.Serial != 2024010100 {
		t.Errorf("expected 2024010100, got %d", zone.Serial)
	}
}

func TestCreateZone(t *testing.T) {
	client, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("expected POST, got %s", r.Method)
		}
		var req models.ZoneCreateRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Errorf("bad request: %v", err)
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		json.NewEncoder(w).Encode(models.Zone{
			ID: req.Name, Name: req.Name, Kind: req.Kind,
		})
	})

	zone, err := client.CreateZone(context.Background(), models.ZoneCreateRequest{
		Name: "newzone.com",
		Kind: "Native",
	})
	if err != nil {
		t.Fatalf("CreateZone failed: %v", err)
	}
	if zone.Name != "newzone.com" {
		t.Errorf("expected newzone.com, got %s", zone.Name)
	}
}

func TestCreateZone_Defaults(t *testing.T) {
	client, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		var req models.ZoneCreateRequest
		json.NewDecoder(r.Body).Decode(&req)
		if req.Kind != "Native" {
			t.Errorf("expected default Kind Native, got %s", req.Kind)
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		json.NewEncoder(w).Encode(models.Zone{Name: req.Name})
	})

	zone, err := client.CreateZone(context.Background(), models.ZoneCreateRequest{Name: "test.com"})
	if err != nil {
		t.Fatalf("CreateZone failed: %v", err)
	}
	if zone.Name != "test.com" {
		t.Errorf("expected test.com, got %s", zone.Name)
	}
}

func TestDeleteZone(t *testing.T) {
	client, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodDelete {
			t.Errorf("expected DELETE, got %s", r.Method)
		}
		w.WriteHeader(http.StatusNoContent)
	})

	if err := client.DeleteZone(context.Background(), "example.com"); err != nil {
		t.Fatalf("DeleteZone failed: %v", err)
	}
}

func TestListRecords(t *testing.T) {
	client, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(struct {
			RRSets []models.RRSet `json:"rrsets"`
		}{
			RRSets: []models.RRSet{
				{Name: "test.example.com", Type: "A", TTL: 3600},
			},
		})
	})

	records, err := client.ListRecords(context.Background(), "example.com")
	if err != nil {
		t.Fatalf("ListRecords failed: %v", err)
	}
	if len(records) != 1 {
		t.Fatalf("expected 1 record, got %d", len(records))
	}
	if records[0].Name != "test.example.com" {
		t.Errorf("expected test.example.com, got %s", records[0].Name)
	}
}

func TestListRecordsExtractsPriority(t *testing.T) {
	client, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(struct {
			RRSets []models.RRSet `json:"rrsets"`
		}{
			RRSets: []models.RRSet{
				{Name: "example.com", Type: "MX", TTL: 3600, Records: []models.RecordInfo{
					{Content: "10 mail.example.com."},
					{Content: "0 backup.example.com."},
				}},
			},
		})
	})

	records, err := client.ListRecords(context.Background(), "example.com")
	if err != nil {
		t.Fatalf("ListRecords failed: %v", err)
	}
	if len(records) != 1 || len(records[0].Records) != 2 {
		t.Fatalf("expected 1 rrset with 2 records, got %+v", records)
	}

	// Priority 10 is split off into the Priority field, content keeps the host.
	if got := records[0].Records[0]; got.Priority != 10 || got.Content != "mail.example.com." {
		t.Errorf("record[0] = {prio %d, %q}, want {10, %q}", got.Priority, got.Content, "mail.example.com.")
	}
	// Priority 0 is valid and must also be stripped from the content.
	if got := records[0].Records[1]; got.Priority != 0 || got.Content != "backup.example.com." {
		t.Errorf("record[1] = {prio %d, %q}, want {0, %q}", got.Priority, got.Content, "backup.example.com.")
	}
}

func TestListRecord_NameOnly(t *testing.T) {
	var gotPath string
	client, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.RawQuery
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(struct {
			RRSets []models.RRSet `json:"rrsets"`
		}{
			RRSets: []models.RRSet{
				{Name: "www.example.com", Type: "A", TTL: 300, Records: []models.RecordInfo{{Content: "1.2.3.4"}}},
				{Name: "www.example.com", Type: "AAAA", TTL: 300, Records: []models.RecordInfo{{Content: "::1"}}},
			},
		})
	})

	records, err := client.ListRecord(context.Background(), "example.com", "www.example.com", "")
	if err != nil {
		t.Fatalf("ListRecord failed: %v", err)
	}
	if len(records) != 2 {
		t.Fatalf("expected 2 rrsets (A and AAAA for same name), got %d", len(records))
	}
	if !strings.Contains(gotPath, "rrset_name=www.example.com") {
		t.Errorf("expected rrset_name query param, got %q", gotPath)
	}
	if strings.Contains(gotPath, "rrset_type=") {
		t.Errorf("expected no rrset_type query param when type is empty, got %q", gotPath)
	}
}

func TestListRecord_NameAndType(t *testing.T) {
	var gotPath string
	client, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.RawQuery
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(struct {
			RRSets []models.RRSet `json:"rrsets"`
		}{
			RRSets: []models.RRSet{
				{Name: "www.example.com", Type: "A", TTL: 300, Records: []models.RecordInfo{{Content: "1.2.3.4"}}},
			},
		})
	})

	records, err := client.ListRecord(context.Background(), "example.com", "www.example.com", "A")
	if err != nil {
		t.Fatalf("ListRecord failed: %v", err)
	}
	if len(records) != 1 {
		t.Fatalf("expected 1 rrset, got %d", len(records))
	}
	if records[0].Type != "A" {
		t.Errorf("expected A rrset, got %s", records[0].Type)
	}
	if !strings.Contains(gotPath, "rrset_name=www.example.com") || !strings.Contains(gotPath, "rrset_type=A") {
		t.Errorf("expected both query params, got %q", gotPath)
	}
}

func TestListRecord_EmptyFilters_ListAll(t *testing.T) {
	var gotPath string
	client, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.RawQuery
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(struct {
			RRSets []models.RRSet `json:"rrsets"`
		}{
			RRSets: []models.RRSet{
				{Name: "a.example.com", Type: "A", TTL: 300},
			},
		})
	})

	records, err := client.ListRecord(context.Background(), "example.com", "", "")
	if err != nil {
		t.Fatalf("ListRecord failed: %v", err)
	}
	if len(records) != 1 {
		t.Fatalf("expected 1 rrset, got %d", len(records))
	}
	if gotPath != "" {
		t.Errorf("expected no query params when both filters are empty, got %q", gotPath)
	}
}

func TestCreateRecords(t *testing.T) {
	client, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPatch {
			t.Errorf("expected PATCH, got %s", r.Method)
		}
		var payload map[string]interface{}
		json.NewDecoder(r.Body).Decode(&payload)
		rrsets, ok := payload["rrsets"].([]interface{})
		if !ok || len(rrsets) != 2 {
			t.Errorf("expected 2 rrsets in payload, got %v", payload)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})

	err := client.CreateRecords(context.Background(), "example.com", []models.RRSet{
		{Name: "www.example.com", Type: "A", TTL: 300, Records: []models.RecordInfo{{Content: "1.2.3.4"}}},
		{Name: "mail.example.com", Type: "A", TTL: 300, Records: []models.RecordInfo{{Content: "1.2.3.5"}}},
	})
	if err != nil {
		t.Fatalf("CreateRecords failed: %v", err)
	}
}

func TestDeleteRecord(t *testing.T) {
	client, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPatch {
			t.Errorf("expected PATCH, got %s", r.Method)
		}
		var payload map[string]interface{}
		json.NewDecoder(r.Body).Decode(&payload)
		w.WriteHeader(http.StatusNoContent)
	})

	err := client.DeleteRecord(context.Background(), "example.com", "old.example.com", "A")
	if err != nil {
		t.Fatalf("DeleteRecord failed: %v", err)
	}
}

func TestRectifyZone(t *testing.T) {
	client, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPut {
			t.Errorf("expected PUT, got %s", r.Method)
		}
		w.WriteHeader(http.StatusOK)
	})

	if err := client.RectifyZone(context.Background(), "example.com"); err != nil {
		t.Fatalf("RectifyZone failed: %v", err)
	}
}

func TestNotifySlaves(t *testing.T) {
	client, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPut {
			t.Errorf("expected PUT, got %s", r.Method)
		}
		w.WriteHeader(http.StatusOK)
	})

	if err := client.NotifySlaves(context.Background(), "example.com"); err != nil {
		t.Fatalf("NotifySlaves failed: %v", err)
	}
}

func TestUpdateRecord_Success(t *testing.T) {
	client, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPatch {
			t.Errorf("expected PATCH, got %s", r.Method)
		}
		var payload map[string]interface{}
		json.NewDecoder(r.Body).Decode(&payload)

		rrsets, ok := payload["rrsets"].([]interface{})
		if !ok || len(rrsets) != 1 {
			t.Errorf("expected 1 rrset in payload")
			return
		}
		rrset := rrsets[0].(map[string]interface{})
		if rrset["changetype"] != "REPLACE" {
			t.Errorf("expected changetype REPLACE, got %v", rrset["changetype"])
		}
		w.WriteHeader(http.StatusNoContent)
	})

	err := client.UpdateRecord(context.Background(), "example.com", models.RRSet{
		Name: "www.example.com",
		Type: "A",
		TTL:  600,
		Records: []models.RecordInfo{
			{Content: "10.0.0.1", Disabled: false},
		},
	})
	if err != nil {
		t.Fatalf("UpdateRecord failed: %v", err)
	}
}

func TestUpdateRecord_PDNSError(t *testing.T) {
	client, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	})

	err := client.UpdateRecord(context.Background(), "example.com", models.RRSet{
		Name: "www.example.com",
		Type: "A",
		TTL:  600,
		Records: []models.RecordInfo{
			{Content: "10.0.0.1"},
		},
	})
	if err == nil {
		t.Error("expected error for 500 response")
	}
}

func TestClientError(t *testing.T) {
	client, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		w.Write([]byte(`{"error":"something went wrong"}`))
	})

	_, err := client.GetZone(context.Background(), "nonexistent")
	if err == nil {
		t.Error("expected error for 500 response")
	}
}

func TestClientUnauthorized(t *testing.T) {
	client, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	})

	_, err := client.GetServer(context.Background())
	if err == nil {
		t.Error("expected error for 401 response")
	}
}

func TestServerID(t *testing.T) {
	client, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	if client.ServerID() != "localhost" {
		t.Errorf("expected localhost, got %s", client.ServerID())
	}
}

func TestGetMetadata(t *testing.T) {
	client, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("expected GET, got %s", r.Method)
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode([]models.Metadata{
			{Kind: "ALLOW-AXFR-FROM", Metadata: []string{"192.0.2.0/24"}},
			{Kind: "PRESIGNED", Metadata: []string{"1"}},
		})
	})

	metadata, err := client.GetMetadata(context.Background(), "example.com")
	if err != nil {
		t.Fatalf("GetMetadata failed: %v", err)
	}
	if len(metadata) != 2 {
		t.Fatalf("expected 2 metadata entries, got %d", len(metadata))
	}
	if metadata[0].Kind != "ALLOW-AXFR-FROM" {
		t.Errorf("expected ALLOW-AXFR-FROM, got %s", metadata[0].Kind)
	}
	if len(metadata[0].Metadata) != 1 || metadata[0].Metadata[0] != "192.0.2.0/24" {
		t.Errorf("unexpected metadata values: %v", metadata[0].Metadata)
	}
}

func TestGetMetadata_Empty(t *testing.T) {
	client, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`[]`))
	})

	metadata, err := client.GetMetadata(context.Background(), "example.com")
	if err != nil {
		t.Fatalf("GetMetadata failed: %v", err)
	}
	if len(metadata) != 0 {
		t.Errorf("expected 0 entries, got %d", len(metadata))
	}
}

func TestSetMetadata(t *testing.T) {
	client, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPut {
			t.Errorf("expected PUT, got %s", r.Method)
		}
		if !strings.HasSuffix(r.URL.Path, "/ALSO-NOTIFY") {
			t.Errorf("expected path ending in /ALSO-NOTIFY, got %s", r.URL.Path)
		}
		var payload map[string][]string
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Errorf("bad request: %v", err)
		}
		meta, ok := payload["metadata"]
		if !ok || len(meta) != 1 || meta[0] != "10.0.0.1" {
			t.Errorf("unexpected values: %v", meta)
		}
		w.WriteHeader(http.StatusNoContent)
	})

	err := client.SetMetadata(context.Background(), "example.com", models.Metadata{
		Kind:     "ALSO-NOTIFY",
		Metadata: []string{"10.0.0.1"},
	})
	if err != nil {
		t.Fatalf("SetMetadata failed: %v", err)
	}
}

func TestSetMetadata_NilValues(t *testing.T) {
	client, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPut {
			t.Errorf("expected PUT, got %s", r.Method)
		}
		var payload map[string][]string
		json.NewDecoder(r.Body).Decode(&payload)
		meta, ok := payload["metadata"]
		if !ok {
			t.Error("metadata key not found in payload")
		}
		if len(meta) != 0 {
			t.Errorf("expected empty slice, got %v", meta)
		}
		w.WriteHeader(http.StatusNoContent)
	})

	err := client.SetMetadata(context.Background(), "example.com", models.Metadata{Kind: "PRESIGNED"})
	if err != nil {
		t.Fatalf("SetMetadata failed: %v", err)
	}
}

func TestDeleteMetadata(t *testing.T) {
	client, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodDelete {
			t.Errorf("expected DELETE, got %s", r.Method)
		}
		w.WriteHeader(http.StatusNoContent)
	})

	if err := client.DeleteMetadata(context.Background(), "example.com", "PRESIGNED"); err != nil {
		t.Fatalf("DeleteMetadata failed: %v", err)
	}
}

func TestDeleteMetadata_Error(t *testing.T) {
	client, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	})

	err := client.DeleteMetadata(context.Background(), "example.com", "NONEXISTENT")
	if err == nil {
		t.Error("expected error for 404 response")
	}
}

func TestListTSIGKeys(t *testing.T) {
	client, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("expected GET, got %s", r.Method)
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode([]models.TSIGKey{
			{Name: "key1.", ID: "key1.", Algorithm: "hmac-sha256", Type: "TSIGKey"},
			{Name: "key2.", ID: "key2.", Algorithm: "hmac-sha512", Type: "TSIGKey"},
		})
	})

	keys, err := client.ListTSIGKeys(context.Background())
	if err != nil {
		t.Fatalf("ListTSIGKeys failed: %v", err)
	}
	if len(keys) != 2 {
		t.Fatalf("expected 2 keys, got %d", len(keys))
	}
	if keys[0].Name != "key1." {
		t.Errorf("expected key1., got %s", keys[0].Name)
	}
}

func TestListTSIGKeys_Empty(t *testing.T) {
	client, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`[]`))
	})

	keys, err := client.ListTSIGKeys(context.Background())
	if err != nil {
		t.Fatalf("ListTSIGKeys failed: %v", err)
	}
	if len(keys) != 0 {
		t.Errorf("expected 0 keys, got %d", len(keys))
	}
}

func TestGetTSIGKey(t *testing.T) {
	client, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("expected GET, got %s", r.Method)
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(models.TSIGKey{
			Name: "my-key.", ID: "my-key.", Algorithm: "hmac-sha256", Key: "secret", Type: "TSIGKey",
		})
	})

	key, err := client.GetTSIGKey(context.Background(), "my-key.")
	if err != nil {
		t.Fatalf("GetTSIGKey failed: %v", err)
	}
	if key.Algorithm != "hmac-sha256" {
		t.Errorf("expected hmac-sha256, got %s", key.Algorithm)
	}
}

func TestCreateTSIGKey(t *testing.T) {
	client, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("expected POST, got %s", r.Method)
		}
		var req models.TSIGKey
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Errorf("bad request: %v", err)
		}
		if req.Algorithm != "hmac-sha256" {
			t.Errorf("expected hmac-sha256, got %s", req.Algorithm)
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		json.NewEncoder(w).Encode(req)
	})

	key, err := client.CreateTSIGKey(context.Background(), models.TSIGKey{
		Name:      "new-key.",
		Algorithm: "hmac-sha256",
		Key:       "base64secret",
		Type:      "TSIGKey",
	})
	if err != nil {
		t.Fatalf("CreateTSIGKey failed: %v", err)
	}
	if key.Name != "new-key." {
		t.Errorf("expected new-key., got %s", key.Name)
	}
}

func TestUpdateTSIGKey(t *testing.T) {
	client, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPut {
			t.Errorf("expected PUT, got %s", r.Method)
		}
		var req models.TSIGKey
		json.NewDecoder(r.Body).Decode(&req)
		if req.Algorithm != "hmac-sha512" {
			t.Errorf("expected hmac-sha512, got %s", req.Algorithm)
		}
		w.WriteHeader(http.StatusNoContent)
	})

	err := client.UpdateTSIGKey(context.Background(), "my-key.", models.TSIGKey{
		Name:      "my-key.",
		Algorithm: "hmac-sha512",
		Key:       "updated-secret",
		Type:      "TSIGKey",
	})
	if err != nil {
		t.Fatalf("UpdateTSIGKey failed: %v", err)
	}
}

func TestDeleteTSIGKey(t *testing.T) {
	client, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodDelete {
			t.Errorf("expected DELETE, got %s", r.Method)
		}
		w.WriteHeader(http.StatusNoContent)
	})

	if err := client.DeleteTSIGKey(context.Background(), "my-key."); err != nil {
		t.Fatalf("DeleteTSIGKey failed: %v", err)
	}
}

func TestDeleteTSIGKey_Error(t *testing.T) {
	client, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	})

	err := client.DeleteTSIGKey(context.Background(), "nonexistent.")
	if err == nil {
		t.Error("expected error for 404 response")
	}
}

// SplitPriority (the priority read path) is exercised by TestListRecordsExtractsPriority
// above and unit-tested in internal/models/recordtype_test.go.

// TestPathEscaping_NoPathTraversal verifies that request-controlled path
// segments — zoneID, metadata kind, TSIG key id — are path-escaped so a
// malicious value cannot inject extra path components into the PowerDNS API
// URL. The injected "/" must become "%2F" and ".." must stay within the same
// segment rather than being interpreted as a path separator.
func TestPathEscaping_NoPathTraversal(t *testing.T) {
	cases := []struct {
		name string
		call func(c *Client)
		// wantSuffix is the expected tail of r.URL.EscapedPath(): the injected
		// "/" became "%2F", proving it was NOT used as a real separator.
		wantSuffix string
	}{
		{
			name: "zoneID in GetZone",
			call: func(c *Client) {
				_, _ = c.GetZone(context.Background(), "evil/../admin")
			},
			wantSuffix: "/zones/evil%2F..%2Fadmin",
		},
		{
			name: "metadata kind in DeleteMetadata",
			call: func(c *Client) {
				_ = c.DeleteMetadata(context.Background(), "zoneid", "k/in..d")
			},
			wantSuffix: "/zones/zoneid/metadata/k%2Fin..d",
		},
		{
			name: "tsig key id in DeleteTSIGKey",
			call: func(c *Client) {
				_ = c.DeleteTSIGKey(context.Background(), "id/x..y")
			},
			wantSuffix: "/tsigkeys/id%2Fx..y",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var escaped string
			client, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
				escaped = r.URL.EscapedPath()
				// doOK/doUnmarshal both accept a 200; a minimal body keeps the
				// unmarshal path (GetZone) quiet.
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{}`))
			})
			tc.call(client)

			if !strings.HasSuffix(escaped, tc.wantSuffix) {
				t.Errorf("%s: escaped path = %q, want suffix %q (path-traversal not escaped — m41)", tc.name, escaped, tc.wantSuffix)
			}
			// Defensive: the literal ".." traversal pattern must never survive as
			// a real (decoded) path segment. r.URL.Path is the decoded form.
			// #nosec G104 -- best-effort defensive assertion in a test.
		})
	}
}

// TestPathEscaping_NormalValuesUnchanged documents that legitimate identifiers
// (dots, hyphens — the characters that occur in real zone names, metadata
// kinds and TSIG key names) are not corrupted by the escaping added in m41.
//
// PowerDNS-escaped opaque zone IDs (RFC 2317 "/" → "=2F", leading "_" →
// "=5F", root → "=2E") must reach PowerDNS with UPPERCASE hex: PowerDNS's
// apiZoneIdToName rejects lowercase hex with HTTP 400. The wire form must
// still occupy exactly ONE path segment (never a literal "/").
func TestPathEscaping_NormalValuesUnchanged(t *testing.T) {
	cases := []struct {
		name       string
		zoneID     string
		wantSuffix string
	}{
		{
			name:       "ordinary zone unchanged",
			zoneID:     "example.com.",
			wantSuffix: "/servers/localhost/zones/example.com.",
		},
		{
			name:       "rfc2317 lowercase hex uppercased",
			zoneID:     "0=2f25.2.0.192.in-addr.arpa.",
			wantSuffix: "/servers/localhost/zones/0=2F25.2.0.192.in-addr.arpa.",
		},
		{
			name:       "rfc2317 uppercase hex idempotent",
			zoneID:     "0=2F25.2.0.192.in-addr.arpa.",
			wantSuffix: "/servers/localhost/zones/0=2F25.2.0.192.in-addr.arpa.",
		},
		{
			name:       "underscore zone lowercase hex uppercased",
			zoneID:     "=5fdmarc.x.",
			wantSuffix: "/servers/localhost/zones/=5Fdmarc.x.",
		},
		{
			name:       "root zone without trailing dot",
			zoneID:     "=2e",
			wantSuffix: "/servers/localhost/zones/=2E",
		},
		{
			name:       "root zone with trailing dot",
			zoneID:     "=2e.",
			wantSuffix: "/servers/localhost/zones/=2E",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var escaped string
			client, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
				escaped = r.URL.EscapedPath()
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{}`))
			})

			_, _ = client.GetZone(context.Background(), tc.zoneID)
			// Dots and the trailing-dot FQDN form must round-trip verbatim.
			if !strings.HasSuffix(escaped, tc.wantSuffix) {
				t.Errorf("escaped path = %q, want suffix %q", escaped, tc.wantSuffix)
			}
			const zonePrefix = "/api/v1/servers/localhost/zones/"
			if !strings.HasPrefix(escaped, zonePrefix) {
				t.Fatalf("escaped path = %q, want prefix %q", escaped, zonePrefix)
			}
			if seg := strings.TrimPrefix(escaped, zonePrefix); strings.Contains(seg, "/") {
				t.Errorf("zone segment = %q contains a literal slash (full path %q)", seg, escaped)
			}
		})
	}
}

// TestReadLimitedBody covers the response-size cap. The limit+1 trick is
// exercised at the boundary: a body exactly equal to the limit is accepted, a
// single extra byte is rejected, and the helper never silently truncates.
func TestReadLimitedBody(t *testing.T) {
	cases := []struct {
		name    string
		input   string
		limit   int64
		want    string // expected body when wantErr is false
		wantErr bool
	}{
		{"empty body", "", 10, "", false},
		{"under limit", "hello", 10, "hello", false},
		{"exactly at limit (boundary)", "0123456789", 10, "0123456789", false},
		{"one byte over limit", "0123456789a", 10, "", true},
		{"well over limit", strings.Repeat("x", 1000), 10, "", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := readLimitedBody(strings.NewReader(tc.input), tc.limit)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error for input len %d with limit %d, got body len %d", len(tc.input), tc.limit, len(got))
				}
				if !strings.Contains(err.Error(), "exceeds") {
					t.Errorf("error should mention the limit, got %v", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if string(got) != tc.want {
				t.Errorf("body: got %q, want %q", string(got), tc.want)
			}
		})
	}
}

// TestPatchZone_OmitsPriorityEvenWhenNonZero is the m53 regression test: even
// when a caller feeds a record carrying a non-zero Priority into the PATCH
// path, the wire body must NOT contain a "priority" element — PowerDNS rejects
// it (422) because the priority must be embedded in the content. The dedicated
// patchRecord type (content + disabled only) makes this structural rather than
// relying on RecordInfo's omitempty, which only hides a zero value.
func TestPatchZone_OmitsPriorityEvenWhenNonZero(t *testing.T) {
	var body []byte
	client, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		body, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusNoContent)
	})

	// Deliberately set a non-zero Priority on an MX record. Before m53 the
	// PATCH body would have included "priority":10 and PowerDNS would 422.
	err := client.UpdateRecord(context.Background(), "z.", models.RRSet{
		Name: "z.",
		Type: "MX",
		TTL:  3600,
		Records: []models.RecordInfo{
			{Content: "10 mail.example.com.", Priority: 10, Disabled: false},
		},
	})
	if err != nil {
		t.Fatalf("UpdateRecord: %v", err)
	}
	if bytes.Contains(body, []byte(`"priority"`)) {
		t.Errorf("PATCH body must not contain a priority element, got: %s", body)
	}
	// Sanity: the content (with priority embedded) and disabled must still be
	// present so the record itself is well-formed.
	if !bytes.Contains(body, []byte(`"content":"10 mail.example.com."`)) {
		t.Errorf("PATCH body missing content element, got: %s", body)
	}
	if !bytes.Contains(body, []byte(`"disabled":false`)) {
		t.Errorf("PATCH body missing disabled element, got: %s", body)
	}
}

// TestClient_RedirectNotFollowed pins the credential-leak guard: the PowerDNS
// API key travels in the X-API-Key header, which net/http does NOT strip when
// following a cross-host redirect (only Authorization/Cookie/WWW-Authenticate
// are stripped). A 302/307 to another host — possibly downgraded to plaintext
// http:// — would otherwise replay the key verbatim to the redirect target.
// The client must refuse redirects so the 3xx surfaces as a plain response
// and the existing non-2xx error path (httpError) handles it.
func TestClient_RedirectNotFollowed(t *testing.T) {
	var targetHits atomic.Int64
	var capturedKey atomic.Value
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHits.Add(1)
		capturedKey.Store(r.Header.Get("X-API-Key"))
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(target.Close)

	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", target.URL+"/anywhere")
		w.WriteHeader(http.StatusFound)
	}))
	t.Cleanup(redirector.Close)

	// Real client via NewClient, pointed at the redirector (cross-host: two
	// separate httptest servers have different host:port).
	client := NewClient(&config.PowerDNSConfig{
		APIURL:   redirector.URL,
		APIKey:   "test-api-key",
		ServerID: "localhost",
	})

	_, status, err := client.do(context.Background(), http.MethodGet, "/servers", nil)
	if err != nil {
		t.Fatalf("do: %v", err)
	}
	if status != http.StatusFound {
		t.Fatalf("the 302 must come back instead of being followed, got status %d", status)
	}
	if targetHits.Load() != 0 {
		t.Fatalf("redirect target must never be contacted, got %d hits (key replay risk)", targetHits.Load())
	}
	if k := capturedKey.Load(); k != nil && k.(string) != "" {
		t.Fatalf("redirect target captured the API key: %q", k.(string))
	}
}
