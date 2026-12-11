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

	"github.com/icaruszezen/ServerNeedSafe/internal/business"
	"github.com/icaruszezen/ServerNeedSafe/internal/vault"
)

func TestPhase2_BusinessAndVulnAPIEndpoints(t *testing.T) {
	dir := t.TempDir()
	store, err := vault.NewStore(dir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	if err := store.Setup("StrongPass!2026", "127.0.0.1"); err != nil {
		t.Fatalf("Setup: %v", err)
	}
	defer store.Close()

	siteSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer siteSrv.Close()

	bizSvc := business.NewService(business.ServiceConfig{
		Store: store,
		ScriptRunner: func(ctx context.Context, serverID, script string, timeout time.Duration) (string, string, bool, error) {
			if strings.Contains(script, "===BIZ_BACKUP:FILE===") {
				return "===BIZ_BACKUP:FILE===\nBAK_DIR_EXISTS=1\nBAK_LATEST=1799000000|204800|/var/backups/db.sql.gz\nBAK_SHA256=abcdef0123456789\nBAK_INT_OK=1\nBAK_INT_MSG=ok\n===SNS_BIZ_BACKUP_END===\n", "", true, nil
			}
			if strings.Contains(script, "===BIZ_HOST:LISTEN===") {
				return "===BIZ_HOST:LISTEN===\nLP=tcp|0.0.0.0:443|users:((\"nginx\",pid=10,fd=6))\n===BIZ_HOST:SSHD===\nSSHD=passwordauthentication=no\n===BIZ_HOST:EGRESS_IMDS===\nIMDS_V1_CODE=401\n===SNS_BIZ_HOST_END===\n", "", true, nil
			}
			return "===BIZ_SEC:RUNTIME===\n===BIZ_SEC:GATEWAY===\nGW_PROXY=nginx\nGW_PARSED=1\nGW_LINE=server {\nGW_LINE=  listen 443 ssl default_server;\nGW_LINE=  ssl_reject_handshake on;\nGW_LINE=}\nGW_LINE=server {\nGW_LINE=  server_name demo.example.com;\nGW_LINE=  ssl_protocols TLSv1.2 TLSv1.3;\nGW_LINE=  proxy_set_header X-Forwarded-For $remote_addr;\nGW_LINE=  location ~ /\\. { deny all; }\nGW_LINE=}\n===SNS_BIZ_ASSET_END===\n", "", true, nil
		},
		DisableAutoLoop: true,
	})

	srvAPI := NewServer(Config{
		Store:                  store,
		Business:               bizSvc,
		DisableAutoUpdateCheck: true,
		DisableAutoVulnSync:    true,
		DisableAutoQQBot:       true,
		DisableAutoBusiness:    true,
	})
	defer srvAPI.Close()

	// Login to obtain admin session cookie
	loginBody, _ := json.Marshal(map[string]string{"password": "StrongPass!2026"})
	loginReq := httptest.NewRequest(http.MethodPost, "/api/auth/login", bytes.NewReader(loginBody))
	loginRec := httptest.NewRecorder()
	srvAPI.Handler().ServeHTTP(loginRec, loginReq)
	if loginRec.Code != http.StatusOK {
		t.Fatalf("login failed: %d %s", loginRec.Code, loginRec.Body.String())
	}
	cookies := loginRec.Result().Cookies()

	doAuthReq := func(method, path string, payload any) *httptest.ResponseRecorder {
		var body []byte
		if payload != nil {
			body, _ = json.Marshal(payload)
		}
		req := httptest.NewRequest(method, path, bytes.NewReader(body))
		for _, c := range cookies {
			req.AddCookie(c)
		}
		rec := httptest.NewRecorder()
		srvAPI.Handler().ServeHTTP(rec, req)
		return rec
	}

	pw := "secret"
	hostSrv, err := store.CreateServer(vault.ServerMutationInput{
		Name: "prod-1", Host: "127.0.0.1", Port: 22, Username: "root", AuthType: vault.AuthPassword, Password: &pw,
	}, "127.0.0.1")
	if err != nil {
		t.Fatalf("CreateServer: %v", err)
	}
	asset, _, err := store.UpsertBusinessAsset(vault.BusinessAssetMutationInput{
		Name: "Demo API", Kind: vault.BusinessKindWebAPI, ServerID: hostSrv.ID, SiteURL: siteSrv.URL, Domains: []string{"demo.example.com"},
	}, "127.0.0.1")
	if err != nil {
		t.Fatalf("UpsertBusinessAsset: %v", err)
	}

	// 1. Backup target CRUD + Inspect + Restore Drill
	rec := doAuthReq(http.MethodPost, "/api/business/backups", map[string]any{
		"name":                "Daily MySQL",
		"server_id":           hostSrv.ID,
		"asset_id":            asset.ID,
		"backup_dir":          "/var/backups",
		"file_pattern":        "*.sql.gz",
		"max_age_hours":       24,
		"drill_interval_days": 30,
		"inspect_now":         true,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("upsert backup target failed: %d %s", rec.Code, rec.Body.String())
	}
	var bakResp struct {
		Target struct {
			ID string `json:"id"`
		} `json:"target"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &bakResp)
	if bakResp.Target.ID == "" {
		t.Fatalf("expected backup target ID, body=%s", rec.Body.String())
	}

	drillRec := doAuthReq(http.MethodPost, "/api/business/backups/"+bakResp.Target.ID+"/drill", map[string]any{
		"note": "验证沙箱恢复成功",
	})
	if drillRec.Code != http.StatusOK {
		t.Fatalf("backup drill failed: %d %s", drillRec.Code, drillRec.Body.String())
	}

	// 2. Dual Verification & Pre-Flight Security Gate endpoints
	verifyRec := doAuthReq(http.MethodPost, "/api/business/verify", map[string]any{
		"asset_ids":    []string{asset.ID},
		"auto_resolve": true,
	})
	if verifyRec.Code != http.StatusOK || !strings.Contains(verifyRec.Body.String(), `"passed"`) {
		t.Fatalf("dual verify failed: %d %s", verifyRec.Code, verifyRec.Body.String())
	}

	gateRec := doAuthReq(http.MethodPost, "/api/business/preflight-gate", map[string]any{
		"asset_ids": []string{asset.ID},
		"strict":    false,
	})
	if gateRec.Code != http.StatusOK || !strings.Contains(gateRec.Body.String(), `"pass"`) {
		t.Fatalf("preflight gate failed: %d %s", gateRec.Code, gateRec.Body.String())
	}

	// 3. VulnCenter overview filter by exploitability tier
	vulnRec := doAuthReq(http.MethodGet, "/api/vulns/overview?exploitability=exploitable_now", nil)
	if vulnRec.Code != http.StatusOK {
		t.Fatalf("vuln overview failed: %d %s", vulnRec.Code, vulnRec.Body.String())
	}

	// 4. Delete backup target
	delRec := doAuthReq(http.MethodDelete, "/api/business/backups/"+bakResp.Target.ID, nil)
	if delRec.Code != http.StatusOK {
		t.Fatalf("delete backup failed: %d %s", delRec.Code, delRec.Body.String())
	}

	// 5. MCP Phase 2 tools (run_business_dual_verification, run_business_preflight_gate) & Scoped Token Isolation
	otherSrv, err := store.CreateServer(vault.ServerMutationInput{
		Name: "secret-node", Host: "10.9.9.9", Port: 22, Username: "root", AuthType: vault.AuthPassword, Password: &pw,
	}, "127.0.0.1")
	if err != nil {
		t.Fatalf("CreateServer secret: %v", err)
	}
	_, _, _ = store.UpsertBusinessBackupTarget(vault.BusinessBackupTargetMutationInput{
		Name: "SECRET_BACKUP_JOB", ServerID: otherSrv.ID, BackupDir: "/var/secret-backups",
	}, "127.0.0.1")
	_, _, _ = store.RecordBackupTargetSweep(&vault.BackupTargetSnapshot{
		TargetID: "bak-secret", TargetName: "SECRET_BACKUP_JOB", ServerID: otherSrv.ID, Status: "critical",
	}, otherSrv.Host, nil, nil)
	_, _, _ = store.RecordCTDomainScan(&vault.CTDomainSnapshot{
		ApexDomain: "secret-corp.internal", ShadowSubdomains: []string{"vault.secret-corp.internal"},
	}, nil)

	mcpEnabled := true
	if _, err := store.UpdateMCPConfig(vault.MCPConfigMutationInput{Enabled: &mcpEnabled}, "127.0.0.1"); err != nil {
		t.Fatalf("UpdateMCPConfig: %v", err)
	}
	_, rawMCPTok, err := store.CreateMCPToken(vault.CreateMCPTokenInput{
		Name:           "Scoped-Phase2-AI",
		Scope:          vault.MCPScopePatrolReadOnly,
		AllowedServers: []string{hostSrv.ID},
	}, "127.0.0.1")
	if err != nil {
		t.Fatalf("CreateMCPToken: %v", err)
	}
	mcpCall := func(toolName string, args map[string]any) *httptest.ResponseRecorder {
		payload := map[string]any{
			"jsonrpc": "2.0",
			"id":      1,
			"method":  "tools/call",
			"params": map[string]any{
				"name":      toolName,
				"arguments": args,
			},
		}
		var b bytes.Buffer
		_ = json.NewEncoder(&b).Encode(payload)
		req := httptest.NewRequest(http.MethodPost, "/api/mcp", &b)
		req.Header.Set("Authorization", "Bearer "+rawMCPTok)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		srvAPI.Handler().ServeHTTP(rec, req)
		return rec
	}

	// Overview must NOT leak secret backup target or secret CT snapshot
	mcpOv := mcpCall("get_business_overview", map[string]any{})
	if mcpOv.Code != http.StatusOK {
		t.Fatalf("MCP overview failed: %d", mcpOv.Code)
	}
	for _, forbidden := range []string{"SECRET_BACKUP_JOB", "secret-corp.internal", otherSrv.ID} {
		if strings.Contains(mcpOv.Body.String(), forbidden) {
			t.Fatalf("MCP get_business_overview leaked unauthorized Phase 2 field %q: %s", forbidden, mcpOv.Body.String())
		}
	}

	// Pre-Flight Gate via MCP (allowed asset succeeds; unauthorized server denied)
	mcpGate := mcpCall("run_business_preflight_gate", map[string]any{"asset_ids": []string{asset.ID}})
	if mcpGate.Code != http.StatusOK || !strings.Contains(mcpGate.Body.String(), `\"pass\"`) {
		t.Fatalf("MCP preflight gate failed: %d %s", mcpGate.Code, mcpGate.Body.String())
	}
	mcpGateDenied := mcpCall("run_business_preflight_gate", map[string]any{"server_ids": []string{otherSrv.ID}})
	if mcpGateDenied.Code != http.StatusOK || !strings.Contains(mcpGateDenied.Body.String(), "无权检验") {
		t.Fatalf("MCP preflight gate should deny unauthorized server: %s", mcpGateDenied.Body.String())
	}

	// Dual Verification via MCP (allowed asset succeeds)
	mcpDV := mcpCall("run_business_dual_verification", map[string]any{"asset_ids": []string{asset.ID}})
	if mcpDV.Code != http.StatusOK || !strings.Contains(mcpDV.Body.String(), `\"passed\"`) {
		t.Fatalf("MCP dual verify failed: %d %s", mcpDV.Code, mcpDV.Body.String())
	}
}
