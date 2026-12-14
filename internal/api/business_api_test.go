package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/icaruszezen/ServerNeedSafe/internal/auth"
	"github.com/icaruszezen/ServerNeedSafe/internal/business"
	"github.com/icaruszezen/ServerNeedSafe/internal/monitor"
	"github.com/icaruszezen/ServerNeedSafe/internal/sshmanager"
	"github.com/icaruszezen/ServerNeedSafe/internal/vault"
)

func TestBusinessMonitorAPI_AndMCP_EndToEnd(t *testing.T) {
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
				"data":    map[string]any{"version": "v0.8.0", "system_name": "Prod NewAPI"},
			})
		case "/admin":
			w.WriteHeader(http.StatusForbidden)
		case "/ADMIN":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("bypassed admin"))
		default:
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ok"))
		}
	}))
	defer mockSite.Close()

	var sshCalledServers []string
	var sshCalledMu sync.Mutex
	sshMgr := sshmanager.NewManager(store)
	monEng := monitor.NewEngine(store, sshMgr)
	bizSvc := business.NewService(business.ServiceConfig{
		Store:           store,
		Monitor:         monEng,
		HTTPClient:      mockSite.Client(),
		DisableAutoLoop: true,
		ScriptRunner: func(ctx context.Context, serverID, script string, timeout time.Duration) (string, string, bool, error) {
			sshCalledMu.Lock()
			sshCalledServers = append(sshCalledServers, serverID)
			sshCalledMu.Unlock()
			if strings.Contains(script, "BIZ_DISC_START") {
				return `===BIZ_DISC_START===
CTR=aa11bb22|new-api|calciumion/new-api:latest|running|Up 2d|127.0.0.1:3000->3000/tcp
VHOST=/etc/nginx/conf.d/admin.conf|ops.demo.local|1|http://127.0.0.1:8080||/var/log/nginx/ops.log
FRP_SERVER=/etc/frp/frps.toml
===BIZ_DISC_END===`, "", true, nil
			}
			if strings.Contains(script, "BIZ_HOST:LISTEN") {
				return `===BIZ_HOST:LISTEN===
LP=tcp|0.0.0.0:443|users:(("nginx",pid=101,fd=6))
LP=tcp|0.0.0.0:3306|users:(("docker-proxy",pid=202,fd=4))
LP=tcp|127.0.0.1:7500|users:(("frps",pid=303,fd=7))
===BIZ_HOST:FIREWALL===
FW_BACKEND=ufw
FW_RULE=443/tcp ALLOW IN Anywhere
DOCKER_NAT=-A DOCKER ! -i docker0 -p tcp -m tcp --dport 3306 -j DNAT --to-destination 172.17.0.2:3306
===BIZ_HOST:DOCKER===
DOCKER_BIN=1
DPS=abc123456789|mysql-db|mysql:8|0.0.0.0:3306->3306/tcp
DINS=abc123456789|/mysql-db|mysql:8|false|bridge||root|0|0||
===BIZ_HOST:SSHD===
SSHD=passwordauthentication=yes
SSHD=kbdinteractiveauthentication=no
SSHD=permitrootlogin=prohibit-password
SSHD=permitemptypasswords=no
===BIZ_HOST:PRIV_INV===
PI=config|303|frps|/etc/frp/frps.toml|www|www|644
===BIZ_HOST:SYSTEMD_SANDBOX===
===BIZ_HOST:TUNNEL_MESH===
===BIZ_HOST:WEBROOT===
===SNS_BIZ_HOST_END===`, "", true, nil
			}
			return `NOW_UTC=2026-12-11T04:00:00Z
===BIZ_SEC:RUNTIME===
===BIZ_SEC:GATEWAY===
GW_PROXY=nginx
GW_PARSED=1
GW_LINE=proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
===BIZ_SEC:ACCESS_LOG===
===SNS_BIZ_ASSET_END===`, "", true, nil
		},
	})

	srv := NewServer(Config{
		Store:                  store,
		SSH:                    sshMgr,
		Monitor:                monEng,
		Business:               bizSvc,
		Auth:                   authMgr,
		DisableAutoUpdateCheck: true,
		DisableAutoVulnSync:    true,
		DisableAutoQQBot:       true,
		DisableAutoNewAPI:      true,
		DisableAutoBusiness:    true,
	})
	defer srv.Close()

	if err := store.Setup("StrongPass#2026!", "127.0.0.1"); err != nil {
		t.Fatalf("Setup: %v", err)
	}
	sess, err := authMgr.CreateSession(store.AuthVersion(), "127.0.0.1", "test-agent")
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}

	doReq := func(method, path string, body any) *httptest.ResponseRecorder {
		t.Helper()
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

	// 1. Add a server
	pw := "secret"
	createdSrv, err := store.CreateServer(vault.ServerMutationInput{
		Name: "Core-VPS", Host: "127.0.0.1", Port: 22, Username: "root", AuthType: vault.AuthPassword, Password: &pw,
	}, "127.0.0.1")
	if err != nil {
		t.Fatalf("CreateServer: %v", err)
	}

	// 2. Discover full-stack business candidates
	rec := doReq(http.MethodPost, "/api/business/discover", map[string]any{})
	if rec.Code != http.StatusOK {
		t.Fatalf("discover expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var discResp struct {
		OK          bool                                `json:"ok"`
		Discoveries []vault.BusinessDiscoveredCandidate `json:"discoveries"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &discResp); err != nil {
		t.Fatalf("unmarshal discover: %v", err)
	}
	if len(discResp.Discoveries) < 3 {
		t.Fatalf("expected >=3 discovered businesses, got %d", len(discResp.Discoveries))
	}

	// 3. Upsert a Private Admin business asset with active mutation enabled
	rec = doReq(http.MethodPost, "/api/business/assets", map[string]any{
		"name":                  "内部管理台",
		"kind":                  "private_admin",
		"sensitivity_group":     "private_admin",
		"server_id":             createdSrv.ID,
		"site_url":              mockSite.URL,
		"protected_paths":       []string{"/admin"},
		"active_mutation_probe": true,
		"inspect_now":           true,
		"include_host_posture":  true,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("upsert asset expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var upsertResp struct {
		OK    bool                    `json:"ok"`
		Asset vault.BusinessAssetView `json:"asset"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &upsertResp)
	if upsertResp.Asset.ID == "" {
		t.Fatalf("expected saved asset ID")
	}

	// 4. Verify Overview returns KPI, HostSnapshots, AttackChains, and Events synced to AlertCenter
	rec = doReq(http.MethodGet, "/api/business/overview", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("overview expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var ov business.OverviewResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &ov); err != nil {
		t.Fatalf("unmarshal overview: %v", err)
	}
	if len(ov.Assets) != 1 || len(ov.HostSnapshots) != 1 {
		t.Fatalf("expected 1 asset and 1 host snapshot, got assets=%d hosts=%d", len(ov.Assets), len(ov.HostSnapshots))
	}
	if len(ov.AttackChains) < 2 {
		t.Fatalf("expected >=2 synthesized attack chains (priv inversion + docker bypass + gateway admin), got %d: %+v", len(ov.AttackChains), ov.AttackChains)
	}

	// 5. Verify AlertCenter received synced business & attack chain alerts
	rec = doReq(http.MethodGet, "/api/monitor/alerts?status=firing", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("alerts expected 200, got %d", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "biz_attack_chain_detected") || !strings.Contains(rec.Body.String(), "biz_privilege_inversion") {
		t.Fatalf("expected business & attack chain alerts synced to AlertCenter, got: %s", rec.Body.String())
	}

	// 6. Verify MCP read-only business tools work with a scoped token
	mcpEnabled := true
	if _, err := store.UpdateMCPConfig(vault.MCPConfigMutationInput{Enabled: &mcpEnabled}, "127.0.0.1"); err != nil {
		t.Fatalf("UpdateMCPConfig: %v", err)
	}
	_, rawMCPTok, err := store.CreateMCPToken(vault.CreateMCPTokenInput{
		Name:           "Test-AI",
		Scope:          vault.MCPScopePatrolReadOnly,
		AllowedServers: []string{createdSrv.ID},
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
		r := httptest.NewRecorder()
		srv.Handler().ServeHTTP(r, req)
		return r
	}
	mcpRec := mcpCall("list_business_attack_chains", map[string]any{})
	if mcpRec.Code != http.StatusOK || !strings.Contains(mcpRec.Body.String(), "choke_point") {
		t.Fatalf("MCP list_business_attack_chains failed (%d): %s", mcpRec.Code, mcpRec.Body.String())
	}
	mcpDet := mcpCall("get_business_detail", map[string]any{"asset_id": upsertResp.Asset.ID})
	if mcpDet.Code != http.StatusOK || !strings.Contains(mcpDet.Body.String(), "内部管理台") {
		t.Fatalf("MCP get_business_detail failed (%d): %s", mcpDet.Code, mcpDet.Body.String())
	}

	// 7. Verify MCP token isolation does NOT leak unauthorized server's assets via Settings.Assets, KPI, or PeerServerIDs
	otherSrv, err := store.CreateServer(vault.ServerMutationInput{
		Name: "Secret-VPS", Host: "10.9.9.9", Port: 22, Username: "root", AuthType: vault.AuthPassword, Password: &pw,
	}, "127.0.0.1")
	if err != nil {
		t.Fatalf("CreateServer other: %v", err)
	}
	secretAsset, _, err := store.UpsertBusinessAsset(vault.BusinessAssetMutationInput{
		Name:     "机密内部库",
		Kind:     vault.BusinessKindDataInternal,
		ServerID: otherSrv.ID,
		Domains:  []string{"secret-db.internal"},
	}, "127.0.0.1")
	if err != nil {
		t.Fatalf("UpsertBusinessAsset secret: %v", err)
	}
	peerAsset, _, err := store.UpsertBusinessAsset(vault.BusinessAssetMutationInput{
		Name:          "跨端穿透",
		Kind:          vault.BusinessKindTunnelMesh,
		ServerID:      createdSrv.ID,
		PeerServerIDs: []string{otherSrv.ID},
	}, "127.0.0.1")
	if err != nil {
		t.Fatalf("UpsertBusinessAsset peer: %v", err)
	}
	// Inject an event for peerAsset (hosted on createdSrv, but references unauthorized otherSrv via PeerServerIDs)
	// and a cross-server attack chain linking createdSrv + otherSrv + ProbeServerID=otherSrv.
	_, _ = store.UpdateBusinessSettings(vault.BusinessSettingsUpdateInput{ProbeServerID: &otherSrv.ID}, "127.0.0.1")
	_, _, _ = store.RecordBusinessAssetSweep(&vault.BusinessAssetSnapshot{
		AssetID: peerAsset.ID, AssetName: peerAsset.Name, ServerID: createdSrv.ID, CollectedAt: time.Now().UTC(),
	}, nil, vault.NewAPILogCursor{}, []vault.BusinessSecurityEvent{
		{
			DedupKey:  "biz|" + peerAsset.ID + "|biz_tunnel_crypto_missing",
			Scope:     "business",
			AssetID:   peerAsset.ID,
			AssetName: peerAsset.Name,
			ServerID:  createdSrv.ID,
			RuleKind:  "biz_tunnel_crypto_missing",
			Severity:  vault.SeverityCritical,
			Status:    vault.AlertStatusFiring,
			Title:     "SECRET_PEER_TUNNEL_EVENT",
		},
	}, nil)
	_, _, _ = store.RecordAttackChains([]vault.AttackChainFinding{
		{
			ID:          "chain-cross-secret",
			ChainType:   "tunnel_plain_mesh_pivot",
			Title:       "SECRET_CROSS_SERVER_CHAIN",
			Severity:    vault.SeverityCritical,
			ServerIDs:   []string{createdSrv.ID, otherSrv.ID},
			ServerNames: []string{createdSrv.Name, otherSrv.Name},
			AssetIDs:    []string{upsertResp.Asset.ID},
		},
	}, []vault.BusinessSecurityEvent{
		{
			DedupKey: "bizchain|chain-cross-secret",
			Scope:    "attack_chain",
			ServerID: "",
			RuleKind: "biz_attack_chain_detected",
			Severity: vault.SeverityCritical,
			Status:   vault.AlertStatusFiring,
			Title:    "SECRET_CROSS_SERVER_CHAIN_EVENT",
		},
	}, time.Now().UTC())

	mcpOv := mcpCall("get_business_overview", map[string]any{})
	if mcpOv.Code != http.StatusOK {
		t.Fatalf("MCP get_business_overview failed: %d", mcpOv.Code)
	}
	ovBody := mcpOv.Body.String()
	for _, forbidden := range []string{
		"机密内部库", "secret-db.internal", "跨端穿透",
		"SECRET_PEER_TUNNEL_EVENT", "SECRET_CROSS_SERVER_CHAIN", otherSrv.ID,
	} {
		if strings.Contains(ovBody, forbidden) {
			t.Fatalf("MCP get_business_overview leaked unauthorized marker %q: %s", forbidden, ovBody)
		}
	}

	// Allowed asset detail MUST still filter out cross-server attack chains referencing otherSrv!
	mcpAllowedDet := mcpCall("get_business_detail", map[string]any{"asset_id": upsertResp.Asset.ID})
	if mcpAllowedDet.Code != http.StatusOK || strings.Contains(mcpAllowedDet.Body.String(), "SECRET_CROSS_SERVER_CHAIN") {
		t.Fatalf("MCP get_business_detail leaked cross-server chain referencing unauthorized server: %s", mcpAllowedDet.Body.String())
	}

	mcpPeerDet := mcpCall("get_business_detail", map[string]any{"asset_id": peerAsset.ID})
	if !strings.Contains(mcpPeerDet.Body.String(), "无权访问") {
		t.Fatalf("expected MCP get_business_detail to deny asset with unauthorized PeerServerID, got: %s", mcpPeerDet.Body.String())
	}
	mcpSecDet := mcpCall("get_business_detail", map[string]any{"asset_id": secretAsset.ID})
	if !strings.Contains(mcpSecDet.Body.String(), "无权访问") {
		t.Fatalf("expected MCP get_business_detail to deny unauthorized asset, got: %s", mcpSecDet.Body.String())
	}

	// Reset SSH call tracker and verify scoped run_business_inspection NEVER runs SSH on unauthorized otherSrv (even via peerAsset.PeerServerIDs!)
	sshCalledMu.Lock()
	sshCalledServers = nil
	sshCalledMu.Unlock()
	mcpInsp := mcpCall("run_business_inspection", map[string]any{})
	if mcpInsp.Code != http.StatusOK || !strings.Contains(mcpInsp.Body.String(), "audited_assets_count") {
		t.Fatalf("expected scoped MCP run_business_inspection to inspect allowed server assets as well, got: %s", mcpInsp.Body.String())
	}
	sshCalledMu.Lock()
	calledCopy := append([]string(nil), sshCalledServers...)
	sshCalledMu.Unlock()
	for _, sid := range calledCopy {
		if sid == otherSrv.ID {
			t.Fatalf("scoped MCP run_business_inspection executed SSH on unauthorized peer server %s! calls=%v", otherSrv.ID, calledCopy)
		}
	}
}

func TestBusinessMonitorMCP_ProbeServerIsolationAndRedaction(t *testing.T) {
	store, err := vault.NewStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	defer store.Close()

	authMgr, err := auth.NewManager(time.Hour, false)
	if err != nil {
		t.Fatalf("auth.NewManager: %v", err)
	}

	var sshMu sync.Mutex
	var sshCalls []string
	sshMgr := sshmanager.NewManager(store)
	monEng := monitor.NewEngine(store, sshMgr)
	bizSvc := business.NewService(business.ServiceConfig{
		Store:           store,
		Monitor:         monEng,
		DisableAutoLoop: true,
		ScriptRunner: func(ctx context.Context, serverID, script string, timeout time.Duration) (string, string, bool, error) {
			sshMu.Lock()
			sshCalls = append(sshCalls, serverID)
			sshMu.Unlock()
			if strings.Contains(script, "SNS_BH443") {
				return "===SNS_BH443===\nTCP443=1\nNO_SNI_CERT=DNS:leak.demo.local\n===SNS_BH443_END===", "", true, nil
			}
			if strings.Contains(script, "SNS_PORT_PROBE") {
				return "===SNS_PORT_PROBE===\nP=3306|open\n===SNS_PORT_PROBE_END===", "", true, nil
			}
			return `===BIZ_HOST:LISTEN===
LP=tcp|0.0.0.0:443|users:(("nginx",pid=101,fd=6))
LP=tcp|0.0.0.0:3306|users:(("mysqld",pid=202,fd=4))
===BIZ_HOST:FIREWALL===
FW_BACKEND=ufw
FW_RULE=443/tcp ALLOW IN Anywhere
===BIZ_HOST:DOCKER===
DOCKER_BIN=0
===BIZ_HOST:SSHD===
SSHD=passwordauthentication=no
SSHD=kbdinteractiveauthentication=no
SSHD=permitrootlogin=prohibit-password
SSHD=permitemptypasswords=no
===BIZ_HOST:PRIV_INV===
===BIZ_HOST:SYSTEMD_SANDBOX===
===BIZ_HOST:TUNNEL_MESH===
===BIZ_HOST:WEBROOT===
===SNS_BIZ_HOST_END===`, "", true, nil
		},
	})

	srv := NewServer(Config{
		Store:                  store,
		SSH:                    sshMgr,
		Monitor:                monEng,
		Business:               bizSvc,
		Auth:                   authMgr,
		DisableAutoUpdateCheck: true,
		DisableAutoVulnSync:    true,
		DisableAutoQQBot:       true,
		DisableAutoNewAPI:      true,
		DisableAutoBusiness:    true,
	})
	defer srv.Close()

	if err := store.Setup("StrongPass#2026!", "127.0.0.1"); err != nil {
		t.Fatalf("Setup: %v", err)
	}
	pw := "secret"
	allowedSrv, err := store.CreateServer(vault.ServerMutationInput{
		Name: "Allowed-Edge", Host: "allowed-edge.invalid", Port: 22, Username: "root", AuthType: vault.AuthPassword, Password: &pw,
	}, "127.0.0.1")
	if err != nil {
		t.Fatalf("CreateServer allowed: %v", err)
	}
	unauthProbeSrv, err := store.CreateServer(vault.ServerMutationInput{
		Name: "Hidden-Probe (SG)", Host: "hidden-probe.invalid", Port: 22, Username: "root", AuthType: vault.AuthPassword, Password: &pw,
	}, "127.0.0.1")
	if err != nil {
		t.Fatalf("CreateServer probe: %v", err)
	}
	unauthUnbalancedSrv, err := store.CreateServer(vault.ServerMutationInput{
		Name: "Hidden-Unbalanced (JP", Host: "hidden-jp.invalid", Port: 22, Username: "root", AuthType: vault.AuthPassword, Password: &pw,
	}, "127.0.0.1")
	if err != nil {
		t.Fatalf("CreateServer unbalanced probe: %v", err)
	}
	unauthSameNameSrv, err := store.CreateServer(vault.ServerMutationInput{
		Name: "Allowed-Edge", Host: "shadow-edge.invalid", Port: 22, Username: "root", AuthType: vault.AuthPassword, Password: &pw,
	}, "127.0.0.1")
	if err != nil {
		t.Fatalf("CreateServer colliding-name probe: %v", err)
	}
	allowedAsset, _, err := store.UpsertBusinessAsset(vault.BusinessAssetMutationInput{
		Name:     "Edge Web",
		Kind:     vault.BusinessKindWebAPI,
		ServerID: allowedSrv.ID,
	}, "127.0.0.1")
	if err != nil {
		t.Fatalf("UpsertBusinessAsset: %v", err)
	}
	peerDisallowedAsset, _, err := store.UpsertBusinessAsset(vault.BusinessAssetMutationInput{
		Name:          "SECRET_PEER_MESH_ASSET",
		Kind:          vault.BusinessKindTunnelMesh,
		ServerID:      allowedSrv.ID,
		PeerServerIDs: []string{unauthProbeSrv.ID},
	}, "127.0.0.1")
	if err != nil {
		t.Fatalf("UpsertBusinessAsset peer: %v", err)
	}
	if _, err := store.UpdateBusinessSettings(vault.BusinessSettingsUpdateInput{
		ProbeServerID: &unauthProbeSrv.ID,
	}, "127.0.0.1"); err != nil {
		t.Fatalf("UpdateBusinessSettings: %v", err)
	}

	// 1. Simulate a prior unrestricted background sweep recording unauthorized probe vantage in HostSnapshot, Event (including EvidenceSamples), AttackChain, and mirrored AlertCenter alerts.
	now := time.Now().UTC()
	_, _, err = store.RecordHostDefenseSweep(&vault.HostDefenseSnapshot{
		ServerID:    allowedSrv.ID,
		ServerName:  allowedSrv.Name,
		ServerHost:  allowedSrv.Host,
		CollectedAt: now,
		Reachable:   true,
		Blackhole443: vault.HostBlackhole443Result{
			Checked:  true,
			TargetIP: allowedSrv.Host,
			Status:   "leaked",
			Vantage:  "remote:" + unauthProbeSrv.Name,
			Detail:   "外部探测节点 (remote:" + unauthProbeSrv.Name + ") 直连 :443 检出默认证书/跳转泄露；历史节点 (remote:" + unauthUnbalancedSrv.Name + ") 与同名碰撞节点 (remote:" + unauthSameNameSrv.Name + ")",
		},
		NetworkBoundary: []vault.NetworkBoundaryEntry{
			{
				Proto:              "tcp",
				Port:               3306,
				BindAddr:           "0.0.0.0",
				PublicReachable:    "open",
				PublicProbeVantage: "remote:" + unauthProbeSrv.ID,
				RiskLevel:          "critical",
			},
			{
				Proto:              "tcp",
				Port:               6379,
				BindAddr:           "0.0.0.0",
				PublicReachable:    "open",
				PublicProbeVantage: "remote:" + unauthSameNameSrv.Name,
				RiskLevel:          "critical",
			},
		},
	}, []vault.BusinessSecurityEvent{
		{
			DedupKey:        "bizhost|" + allowedSrv.ID + "|biz_443_blackhole_missing",
			Scope:           "host",
			ServerID:        allowedSrv.ID,
			ServerName:      allowedSrv.Name,
			RuleKind:        "biz_443_blackhole_missing",
			RuleName:        "443 Blackhole",
			Severity:        vault.SeverityWarning,
			Status:          vault.AlertStatusFiring,
			Title:           "443 Leaked",
			Summary:         "外部探测节点 (remote:" + unauthProbeSrv.Name + ") 直连 :443 检出默认证书/跳转泄露",
			EvidenceSamples: []string{"raw vantage remote:" + unauthProbeSrv.ID + " detected SAN leak", "fallback (remote:" + unauthUnbalancedSrv.Name + ")"},
		},
	}, nil)
	if err != nil {
		t.Fatalf("RecordHostDefenseSweep: %v", err)
	}
	// Seed a mirrored business alert for the disallowed peer-scoped asset hosted on allowedSrv.
	_, _, _ = store.RecordBusinessAssetSweep(&vault.BusinessAssetSnapshot{
		AssetID: peerDisallowedAsset.ID, AssetName: peerDisallowedAsset.Name, ServerID: allowedSrv.ID, CollectedAt: now,
	}, nil, vault.NewAPILogCursor{}, []vault.BusinessSecurityEvent{
		{
			DedupKey:   "biz|" + peerDisallowedAsset.ID + "|biz_tunnel_crypto_missing",
			Scope:      "business",
			AssetID:    peerDisallowedAsset.ID,
			AssetName:  peerDisallowedAsset.Name,
			ServerID:   allowedSrv.ID,
			ServerName: allowedSrv.Name,
			RuleKind:   "biz_tunnel_crypto_missing",
			RuleName:   "Tunnel Crypto",
			Severity:   vault.SeverityCritical,
			Status:     vault.AlertStatusFiring,
			Title:      "SECRET_PEER_ALERT_TITLE",
			Summary:    "SECRET_PEER_ALERT_SUMMARY",
		},
	}, nil)
	_, _, _ = store.RecordAttackChains([]vault.AttackChainFinding{
		{
			ID:        "chain-bh-allowed",
			ChainType: "osint_ssrf_pivot",
			Title:     "OSINT Chain",
			Severity:  vault.SeverityCritical,
			ServerIDs: []string{allowedSrv.ID},
			AssetIDs:  []string{allowedAsset.ID},
			Steps: []vault.AttackChainStep{
				{
					Stage:    "recon",
					Title:    "443 Leak",
					Evidence: "外部探测节点 (remote:" + unauthProbeSrv.Name + ") 直连 :443 检出默认证书/跳转泄露",
				},
			},
		},
		{
			ID:         "chain-mixed-disallowed-peer",
			ChainType:  "osint_ssrf_intranet",
			Title:      "MIXED_PEER_CHAIN_SHOULD_BE_HIDDEN",
			Severity:   vault.SeverityCritical,
			ServerIDs:  []string{allowedSrv.ID},
			AssetIDs:   []string{allowedAsset.ID, peerDisallowedAsset.ID},
			AssetNames: []string{allowedAsset.Name, peerDisallowedAsset.Name},
			Steps: []vault.AttackChainStep{
				{Stage: "pivot", Title: "Peer Tunnel", Evidence: peerDisallowedAsset.Name},
			},
		},
	}, []vault.BusinessSecurityEvent{
		{
			DedupKey:        "bizchain|chain-bh-allowed",
			Scope:           "attack_chain",
			AssetID:         allowedAsset.ID,
			AssetName:       allowedAsset.Name,
			ServerID:        allowedSrv.ID,
			ServerName:      allowedSrv.Name,
			RuleKind:        "biz_attack_chain_detected",
			RuleName:        "Attack Chain",
			Severity:        vault.SeverityCritical,
			Status:          vault.AlertStatusFiring,
			Title:           "OSINT Chain",
			Summary:         "爆炸半径：内网失陷",
			EvidenceSamples: []string{"1) 443 Leak: 外部探测节点 (remote:" + unauthProbeSrv.Name + ") 直连 :443 检出默认证书/跳转泄露"},
		},
		{
			DedupKey:        "bizchain|chain-mixed-disallowed-peer",
			Scope:           "attack_chain",
			AssetID:         allowedAsset.ID,
			AssetName:       allowedAsset.Name,
			ServerID:        allowedSrv.ID,
			ServerName:      allowedSrv.Name,
			RuleKind:        "biz_attack_chain_detected",
			RuleName:        "Attack Chain",
			Severity:        vault.SeverityCritical,
			Status:          vault.AlertStatusFiring,
			Title:           "MIXED_PEER_CHAIN_SHOULD_BE_HIDDEN",
			Summary:         peerDisallowedAsset.Name,
			EvidenceSamples: []string{peerDisallowedAsset.Name},
		},
	}, now)

	mcpEnabled := true
	if _, err := store.UpdateMCPConfig(vault.MCPConfigMutationInput{Enabled: &mcpEnabled}, "127.0.0.1"); err != nil {
		t.Fatalf("UpdateMCPConfig: %v", err)
	}
	_, rawMCPTok, err := store.CreateMCPToken(vault.CreateMCPTokenInput{
		Name:           "Scoped-Edge-AI",
		Scope:          vault.MCPScopePatrolReadOnly,
		AllowedServers: []string{allowedSrv.ID},
	}, "127.0.0.1")
	if err != nil {
		t.Fatalf("CreateMCPToken: %v", err)
	}

	mcpRPC := func(method string, params map[string]any) *httptest.ResponseRecorder {
		payload := map[string]any{
			"jsonrpc": "2.0",
			"id":      1,
			"method":  method,
			"params":  params,
		}
		var b bytes.Buffer
		_ = json.NewEncoder(&b).Encode(payload)
		req := httptest.NewRequest(http.MethodPost, "/api/mcp", &b)
		req.Header.Set("Authorization", "Bearer "+rawMCPTok)
		req.Header.Set("Content-Type", "application/json")
		r := httptest.NewRecorder()
		srv.Handler().ServeHTTP(r, req)
		return r
	}

	// 2. All business & AlertCenter MCP read paths must redact unauthorized remote probe markers (including
	// EvidenceSamples, MonitorAlert.Detail, unbalanced parens, unparenthesized markers, and colliding names)
	// and hide chains/alerts referencing disallowed peer-scoped assets.
	for _, check := range []struct {
		name   string
		method string
		params map[string]any
	}{
		{"get_business_overview", "tools/call", map[string]any{"name": "get_business_overview", "arguments": map[string]any{}}},
		{"resource_business_overview", "resources/read", map[string]any{"uri": "serverneedsafe://business/overview"}},
		{"get_business_detail", "tools/call", map[string]any{"name": "get_business_detail", "arguments": map[string]any{"asset_id": allowedAsset.ID}}},
		{"list_business_attack_chains", "tools/call", map[string]any{"name": "list_business_attack_chains", "arguments": map[string]any{}}},
		{"list_alerts", "tools/call", map[string]any{"name": "list_alerts", "arguments": map[string]any{"limit": 100}}},
		{"get_monitor_overview", "tools/call", map[string]any{"name": "get_monitor_overview", "arguments": map[string]any{}}},
		{"resource_monitor_overview", "resources/read", map[string]any{"uri": "serverneedsafe://monitor/overview"}},
		{"get_server_detail", "tools/call", map[string]any{"name": "get_server_detail", "arguments": map[string]any{"server_id": allowedSrv.ID}}},
	} {
		rec := mcpRPC(check.method, check.params)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s failed (%d): %s", check.name, rec.Code, rec.Body.String())
		}
		body := rec.Body.String()
		for _, forbidden := range []string{
			unauthProbeSrv.ID,
			unauthProbeSrv.Name,
			"remote:" + unauthProbeSrv.ID,
			"remote:" + unauthProbeSrv.Name,
			unauthUnbalancedSrv.ID,
			unauthUnbalancedSrv.Name,
			"remote:" + unauthUnbalancedSrv.Name,
			"remote:" + unauthSameNameSrv.Name, // colliding display name must fail closed to "remote"
			peerDisallowedAsset.Name,
			"SECRET_PEER_ALERT_TITLE",
			"MIXED_PEER_CHAIN_SHOULD_BE_HIDDEN",
		} {
			if strings.Contains(body, forbidden) {
				t.Fatalf("%s leaked unauthorized marker %q: %s", check.name, forbidden, body)
			}
		}
	}

	// 3. Scoped run_business_inspection must NEVER SSH to unauthorized ProbeServerID.
	sshMu.Lock()
	sshCalls = nil
	sshMu.Unlock()
	inspRec := mcpRPC("tools/call", map[string]any{
		"name":      "run_business_inspection",
		"arguments": map[string]any{"server_id": allowedSrv.ID, "include_host_posture": true},
	})
	if inspRec.Code != http.StatusOK || !strings.Contains(inspRec.Body.String(), "audited_hosts_count") {
		t.Fatalf("scoped run_business_inspection failed (%d): %s", inspRec.Code, inspRec.Body.String())
	}
	sshMu.Lock()
	calls := append([]string(nil), sshCalls...)
	sshMu.Unlock()
	for _, sid := range calls {
		if sid == unauthProbeSrv.ID {
			t.Fatalf("scoped MCP run_business_inspection executed SSH against unauthorized ProbeServerID %s! calls=%v", unauthProbeSrv.ID, calls)
		}
	}
}

func TestBusinessAPI_RedetectAsset_And_HostExpectedPublicPorts(t *testing.T) {
	store, err := vault.NewStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	defer store.Close()

	pw := "secret"
	if err := store.Setup("StrongPass#2026!", "127.0.0.1"); err != nil {
		t.Fatalf("Setup: %v", err)
	}
	createdSrv, err := store.CreateServer(vault.ServerMutationInput{
		Name: "[OVH]1650", Host: "147.135.38.214", Port: 22, Username: "root", AuthType: vault.AuthPassword, Password: &pw,
	}, "127.0.0.1")
	if err != nil {
		t.Fatalf("CreateServer: %v", err)
	}

	authMgr, err := auth.NewManager(time.Hour, false)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	sshMgr := sshmanager.NewManager(store)
	monEng := monitor.NewEngine(store, sshMgr)
	bizSvc := business.NewService(business.ServiceConfig{
		Store:           store,
		Monitor:         monEng,
		DisableAutoLoop: true,
		ScriptRunner: func(ctx context.Context, serverID, script string, timeout time.Duration) (string, string, bool, error) {
			if strings.Contains(script, "===BIZ_DISC_START===") {
				return `===BIZ_DISC_START===
CTR=ddd444|new-api_1650|calciumion/new-api:latest|running|Up 5d|127.0.0.1:3000->3000/tcp
CTR_API=new-api_1650|http://127.0.0.1:3000/api/status|v0.9.5|AIGCPro|https://eo.aigcpro.org
VHOST=/www/server/panel/vhost/nginx/ovh.aigcpro.org.conf|ovh.aigcpro.org|1|http://127.0.0.1:3000||/www/wwwlogs/ovh.aigcpro.org.log
===BIZ_DISC_END===`, "", true, nil
			}
			return "", "", true, nil
		},
	})

	srv := NewServer(Config{
		Store:                  store,
		SSH:                    sshMgr,
		Monitor:                monEng,
		Business:               bizSvc,
		Auth:                   authMgr,
		DisableAutoUpdateCheck: true,
		DisableAutoVulnSync:    true,
		DisableAutoQQBot:       true,
		DisableAutoNewAPI:      true,
		DisableAutoBusiness:    true,
	})
	defer srv.Close()

	sess, err := authMgr.CreateSession(store.AuthVersion(), "127.0.0.1", "test-agent")
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}

	doReq := func(method, path string, body any) *httptest.ResponseRecorder {
		var rdr bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&rdr).Encode(body)
		}
		req := httptest.NewRequest(method, path, &rdr)
		req.Header.Set("Authorization", "Bearer "+sess.Token)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		return rec
	}

	// 1. POST /api/business/assets/redetect returns ranked site candidates with explicit provenance
	redetRec := doReq(http.MethodPost, "/api/business/assets/redetect", map[string]any{
		"server_id":      createdSrv.ID,
		"kind":           "newapi",
		"container_name": "new-api_1650",
	})
	if redetRec.Code != http.StatusOK {
		t.Fatalf("redetect expected 200, got %d: %s", redetRec.Code, redetRec.Body.String())
	}
	var redetResp struct {
		OK     bool                         `json:"ok"`
		Result business.AssetRedetectResult `json:"result"`
	}
	if err := json.Unmarshal(redetRec.Body.Bytes(), &redetResp); err != nil {
		t.Fatalf("unmarshal redetect: %v", err)
	}
	if !redetResp.OK || redetResp.Result.RecommendedSite != "https://ovh.aigcpro.org" || len(redetResp.Result.SiteCandidates) < 2 {
		t.Fatalf("unexpected redetect response: %+v", redetResp)
	}

	// 2. PUT /api/business/hosts/{id}/policy accepts expected_public_ports (custom + dashboard) and rejects hard-redline DB port 3306
	badRec := doReq(http.MethodPut, "/api/business/hosts/"+createdSrv.ID+"/policy", map[string]any{
		"expected_public_ports": []int{3306},
	})
	if badRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 rejecting hard-redline public port 3306, got %d: %s", badRec.Code, badRec.Body.String())
	}

	goodRec := doReq(http.MethodPut, "/api/business/hosts/"+createdSrv.ID+"/policy", map[string]any{
		"expected_public_ports": []int{22359, 39100, 20221, 8888},
	})
	if goodRec.Code != http.StatusOK {
		t.Fatalf("expected 200 saving expected_public_ports, got %d: %s", goodRec.Code, goodRec.Body.String())
	}
	if !strings.Contains(goodRec.Body.String(), `"expected_public_ports":[8888,20221,22359,39100]`) {
		t.Fatalf("expected sorted expected_public_ports in response, got: %s", goodRec.Body.String())
	}
}
