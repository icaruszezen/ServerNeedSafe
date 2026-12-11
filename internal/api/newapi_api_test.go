package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/icaruszezen/ServerNeedSafe/internal/auth"
	"github.com/icaruszezen/ServerNeedSafe/internal/monitor"
	"github.com/icaruszezen/ServerNeedSafe/internal/newapi"
	"github.com/icaruszezen/ServerNeedSafe/internal/sshmanager"
	"github.com/icaruszezen/ServerNeedSafe/internal/vault"
)

func TestNewAPIMonitorAPI_EndToEnd(t *testing.T) {
	store, err := vault.NewStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	defer store.Close()

	authMgr, err := auth.NewManager(time.Hour, false)
	if err != nil {
		t.Fatalf("auth.NewManager: %v", err)
	}

	mockSite := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/status":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"data":    map[string]any{"version": "v0.7.2", "system_name": "Prod NewAPI"},
			})
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "data": []any{}})
		}
	}))
	defer mockSite.Close()

	sshMgr := sshmanager.NewManager(store)
	monEng := monitor.NewEngine(store, sshMgr)
	newapiSvc := newapi.NewService(newapi.ServiceConfig{
		Store:           store,
		Monitor:         monEng,
		HTTPClient:      mockSite.Client(),
		DisableAutoLoop: true,
		ScriptRunner: func(ctx context.Context, serverID, script string, timeout time.Duration) (string, string, bool, error) {
			if strings.Contains(script, "NEWAPI_DISC_START") {
				return `===NEWAPI_DISC_START===
DOCKER_BIN=1
CTR=deadbeef1234|new-api|calciumion/new-api:latest|running|Up 2 days (healthy)|127.0.0.1:3000->3000/tcp
===NEWAPI_DISC_PORTS===
LISTEN_PORT=3000
LISTEN_PORT=6379
===NEWAPI_DISC_PROXY===
NGINX_SITE=/etc/nginx/conf.d/newapi.conf|ai.demo.local|1|http://127.0.0.1:3000|/var/log/nginx/ai.access.log
===NEWAPI_DISC_END===`, "", true, nil
			}
			// Inspection script with brute-force evidence
			var b strings.Builder
			b.WriteString("NOW_UTC=2026-12-10T09:10:00Z\n")
			b.WriteString("===NA_SEC:CONTAINER===\n")
			b.WriteString("DOCKER_BIN=1\n")
			b.WriteString("CTR_INS=deadbeef1234|/new-api|calciumion/new-api:latest|running|true|false|0|0|2026-12-08T00:00:00Z|healthy\n")
			b.WriteString("===NA_SEC:LOOPBACK===\n")
			b.WriteString("LOOP_META=200|0.011\n")
			b.WriteString("LOOP_BODY={\"success\":true}\n")
			b.WriteString("===NA_SEC:PORTS===\n")
			b.WriteString("LP=tcp|127.0.0.1:3000|users:((\"new-api\",pid=101))\n")
			b.WriteString("===NA_SEC:ACCESS_LOG===\n")
			b.WriteString("LOG_PATH=/var/log/nginx/ai.access.log\n")
			b.WriteString("LOG_STAT=12345|4096\n")
			for i := 0; i < 10; i++ {
				b.WriteString(`ALOG=203.0.113.77 - - [10/Dec/2026:09:09:01 +0000] "POST /api/user/login HTTP/1.1" 401 92 "-" "brute-bot"` + "\n")
			}
			b.WriteString("===SNS_NEWAPI_END===\n")
			return b.String(), "", true, nil
		},
	})

	srv := NewServer(Config{
		Store:                  store,
		SSH:                    sshMgr,
		Monitor:                monEng,
		NewAPI:                 newapiSvc,
		Auth:                   authMgr,
		DisableAutoUpdateCheck: true,
		DisableAutoVulnSync:    true,
		DisableAutoQQBot:       true,
		DisableAutoNewAPI:      true,
	})
	defer srv.Close()

	// Setup vault and login
	if err := store.Setup("StrongPass#2026!", "127.0.0.1"); err != nil {
		t.Fatalf("Setup: %v", err)
	}
	sess, err := authMgr.CreateSession(store.AuthVersion(), "127.0.0.1", "test-ua")
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	pw := "sshpass"
	hostSrv, err := store.CreateServer(vault.ServerMutationInput{
		Name:     "node-hk-01",
		Group:    "核心网关",
		Host:     "10.1.2.3",
		Port:     22,
		Username: "root",
		AuthType: vault.AuthPassword,
		Password: &pw,
	}, "127.0.0.1")
	if err != nil {
		t.Fatalf("CreateServer: %v", err)
	}

	doReq := func(method, path string, body any) *httptest.ResponseRecorder {
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		req := httptest.NewRequest(method, path, &buf)
		req.Header.Set("Authorization", "Bearer "+sess.Token)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		return rec
	}

	// 1. Trigger active discovery
	rec := doReq(http.MethodPost, "/api/newapi/discover", map[string]any{})
	if rec.Code != http.StatusOK {
		t.Fatalf("discover failed: %d %s", rec.Code, rec.Body.String())
	}
	var discResp struct {
		Discoveries []vault.NewAPIDiscoveredCandidate `json:"discoveries"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &discResp)
	if len(discResp.Discoveries) != 1 {
		t.Fatalf("expected 1 discovery, got %d", len(discResp.Discoveries))
	}

	// 2. Add discovered instance with encrypted AdminToken & trigger inspect_now
	secretToken := "super-secret-newapi-root-token"
	rec = doReq(http.MethodPost, "/api/newapi/instances", map[string]any{
		"name":            "香港主站 NewAPI",
		"server_id":       hostSrv.ID,
		"container_name":  "new-api",
		"container_port":  3000,
		"site_url":        mockSite.URL,
		"access_log_path": "/var/log/nginx/ai.access.log",
		"admin_token":     secretToken,
		"admin_user_id":   1,
		"auto_discovered": true,
		"inspect_now":     true,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("upsert instance failed: %d %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), secretToken) {
		t.Fatalf("raw admin_token leaked in HTTP response!")
	}
	var addResp struct {
		Instance vault.NewAPIInstanceView `json:"instance"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &addResp)
	if addResp.Instance.ID == "" || !addResp.Instance.HasAdminToken {
		t.Fatalf("unexpected instance response: %+v", addResp.Instance)
	}

	// 3. Overview should now have 0 discoveries, 1 instance, and login brute-force event
	rec = doReq(http.MethodGet, "/api/newapi/overview", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("overview failed: %d %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), secretToken) {
		t.Fatalf("raw admin_token leaked in overview response!")
	}
	var ov newapi.OverviewResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &ov)
	if len(ov.Discoveries) != 0 {
		t.Fatalf("expected discovery removed once added, got %d", len(ov.Discoveries))
	}
	if len(ov.Instances) != 1 || len(ov.Events) == 0 {
		t.Fatalf("expected 1 instance and >=1 attack event, got inst=%d events=%d", len(ov.Instances), len(ov.Events))
	}

	// 4. Add IP to whitelist + acknowledge event + fetch detail + delete instance
	rec = doReq(http.MethodPost, "/api/newapi/whitelist", map[string]any{
		"ip":          "203.0.113.77",
		"instance_id": addResp.Instance.ID,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("whitelist failed: %d %s", rec.Code, rec.Body.String())
	}

	rec = doReq(http.MethodPost, "/api/newapi/events/status", map[string]any{
		"id":     ov.Events[0].ID,
		"status": "acknowledged",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("event status update failed: %d %s", rec.Code, rec.Body.String())
	}

	rec = doReq(http.MethodGet, "/api/newapi/instances/"+addResp.Instance.ID, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("instance detail failed: %d %s", rec.Code, rec.Body.String())
	}

	rec = doReq(http.MethodDelete, "/api/newapi/instances/"+addResp.Instance.ID, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("delete instance failed: %d %s", rec.Code, rec.Body.String())
	}
}
