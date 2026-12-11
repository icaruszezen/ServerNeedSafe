package business

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/icaruszezen/ServerNeedSafe/internal/vault"
)

func TestAuditCertSANIsolation(t *testing.T) {
	assets := []vault.BusinessAsset{
		{
			ID:               "biz-core",
			Name:             "核心 API",
			Kind:             vault.BusinessKindWebAPI,
			SensitivityGroup: vault.SensitivityCore,
			Domains:          []string{"api.example.com"},
		},
		{
			ID:               "biz-blog",
			Name:             "边缘博客",
			Kind:             vault.BusinessKindCMSEdge,
			SensitivityGroup: vault.SensitivityEdge,
			Domains:          []string{"blog.example.com"},
		},
		{
			ID:               "biz-admin",
			Name:             "自用后台",
			Kind:             vault.BusinessKindPrivateAdmin,
			SensitivityGroup: vault.SensitivityPrivateAdmin,
			Domains:          []string{"ops.example.com"},
		},
	}

	conflicts := AuditCertSANIsolation(assets[0], []string{"api.example.com", "blog.example.com", "*.example.com"}, assets)
	if len(conflicts) < 2 {
		t.Fatalf("expected cross-group SAN conflicts for edge and private_admin domains, got %v", conflicts)
	}

	clean := AuditCertSANIsolation(assets[0], []string{"api.example.com"}, assets)
	if len(clean) != 0 {
		t.Fatalf("expected zero conflicts for isolated cert, got %v", clean)
	}
}

func TestHostDefenseAuditAndAllFiveAttackChains(t *testing.T) {
	now := time.Now().UTC()
	srv := vault.ServerView{
		ID:             "srv-1",
		Name:           "Edge-VPS",
		Host:           "203.0.113.10",
		Port:           22,
		MonitorEnabled: true,
	}

	rawHostOutput := `===BIZ_HOST:LISTEN===
LP=tcp|0.0.0.0:443|users:(("nginx",pid=101,fd=6))
LP=tcp|0.0.0.0:3306|users:(("docker-proxy",pid=202,fd=4))
LP=tcp|127.0.0.1:7500|users:(("frps",pid=303,fd=7))
LP=tcp|127.0.0.1:6001|users:(("frps",pid=303,fd=8))
===BIZ_HOST:FIREWALL===
FW_BACKEND=ufw
FW_RULE=22/tcp ALLOW IN Anywhere
FW_RULE=443/tcp ALLOW IN Anywhere
DOCKER_NAT=-A DOCKER ! -i docker0 -p tcp -m tcp --dport 3306 -j DNAT --to-destination 172.17.0.2:3306
===BIZ_HOST:DOCKER===
DOCKER_BIN=1
DPS=abc123456789|mysql-prod|mysql:8|0.0.0.0:3306->3306/tcp
DINS=abc123456789|/mysql-prod|mysql:8|true|bridge||root|0|0|/var/run/docker.sock:/var/run/docker.sock;|
===BIZ_HOST:SSHD===
SSHD=passwordauthentication=yes
SSHD=kbdinteractiveauthentication=no
SSHD=permitrootlogin=yes
SSHD=permitemptypasswords=no
===BIZ_HOST:PRIV_INV===
PI=config|303|frps|/www/frp/frps.toml|www|www|644
===BIZ_HOST:SYSTEMD_SANDBOX===
SVC_SB=frps|User=|NoNewPrivileges=no|ProtectSystem=|PrivateTmp=no|ProtectHome=no|
===BIZ_HOST:TUNNEL_MESH===
TPROC=303 root /usr/local/bin/frps -c /www/frp/frps.toml
IP_FORWARD=1
TS_INSTALLED=1
TS_RUNNING=1
TS_JSON="ExitNodeOption": true
===BIZ_HOST:WEBROOT===
WR_BAK=/var/www/blog/backup_2026.sql
===SNS_BIZ_HOST_END===`

	parsed := ParseHostDefenseOutput(rawHostOutput)
	if !parsed.Complete {
		t.Fatalf("expected host output complete")
	}
	if len(parsed.PrivilegeInversions) != 1 || parsed.PrivilegeInversions[0].Severity != "critical" {
		t.Fatalf("expected critical privilege inversion finding, got %+v", parsed.PrivilegeInversions)
	}
	if len(parsed.SSHDPosture.WeakFindings) == 0 {
		t.Fatalf("expected sshd -T weak findings")
	}
	if len(parsed.ContainerRisks) != 1 || !parsed.ContainerRisks[0].Privileged || !parsed.ContainerRisks[0].DockerSockMounted {
		t.Fatalf("expected critical container risks, got %+v", parsed.ContainerRisks)
	}

	assets := []vault.BusinessAsset{
		{
			ID:               "biz-cms",
			Name:             "公司博客",
			Kind:             vault.BusinessKindCMSEdge,
			SensitivityGroup: vault.SensitivityEdge,
			Enabled:          true,
			ServerID:         srv.ID,
			Domains:          []string{"blog.example.com"},
			BehindCDN:        true,
			OriginIP:         srv.Host,
		},
		{
			ID:               "biz-admin",
			Name:             "内部管理台",
			Kind:             vault.BusinessKindPrivateAdmin,
			SensitivityGroup: vault.SensitivityPrivateAdmin,
			Enabled:          true,
			ServerID:         srv.ID,
			Domains:          []string{"ops.example.com"},
			SiteURL:          "https://ops.example.com",
		},
	}

	blackhole := vault.HostBlackhole443Result{
		Checked:         true,
		TargetIP:        srv.Host,
		Port443Open:     true,
		NoSNILeaked:     true,
		RandomSNILeaked: true,
		LeakedSANs:      []string{"blog.example.com", "ops.example.com"},
		Status:          "leaked",
		Detail:          "无 SNI 直连 :443 泄露证书 SAN",
	}

	hsnap, hostEvents := BuildHostDefenseSnapshot(
		srv, parsed, blackhole,
		map[int]string{3306: "open", 443: "open"}, "local",
		assets, 120, now,
	)
	if hsnap.RiskLevel != vault.BusinessThreatCritical {
		t.Fatalf("expected critical host risk, got %s (score=%d)", hsnap.RiskLevel, hsnap.DefenseScore)
	}
	if hsnap.SSRFRisk.RiskLevel != "critical" {
		t.Fatalf("expected critical co-location SSRF matrix, got %+v", hsnap.SSRFRisk)
	}
	if len(hostEvents) < 6 {
		t.Fatalf("expected multiple redline host events, got %d", len(hostEvents))
	}

	assetSnaps := map[string]*vault.BusinessAssetSnapshot{
		"biz-cms": {
			AssetID:          "biz-cms",
			AssetName:        "公司博客",
			Kind:             vault.BusinessKindCMSEdge,
			SensitivityGroup: vault.SensitivityEdge,
			ServerID:         srv.ID,
			ServerName:       srv.Name,
			Site: vault.BusinessSiteProbeStatus{
				Configured: true,
				Reachable:  true,
				OriginDirect: &vault.OriginDirectResult{
					Checked:      true,
					OriginIP:     srv.Host,
					Domain:       "blog.example.com",
					DirectBypass: true,
					StatusCode:   200,
					Detail:       "直连源站返回 HTTP 200",
				},
			},
		},
		"biz-admin": {
			AssetID:          "biz-admin",
			AssetName:        "内部管理台",
			Kind:             vault.BusinessKindPrivateAdmin,
			SensitivityGroup: vault.SensitivityPrivateAdmin,
			ServerID:         srv.ID,
			ServerName:       srv.Name,
			WindowLoginFail:  15,
			WindowAttackHits: 20,
			AdminAudit: &vault.PrivateAdminAuditResult{
				Checked:          true,
				PublicExposed:    true,
				MissingHardening: []string{"未配置前置零信任访问控制"},
				RiskSummary:      "公网裸奔无 MFA/限流",
			},
			GatewayAudit: &vault.GatewayAuditResult{
				Checked:       true,
				XFFAppendRisk: true,
				Summary:       "边缘反代拼接 $proxy_add_x_forwarded_for",
			},
		},
	}

	chains, chainEvents := SynthesizeAttackChains(
		[]vault.ServerView{srv},
		assets,
		map[string]*vault.HostDefenseSnapshot{srv.ID: hsnap},
		assetSnaps,
		now,
	)
	if len(chains) != 5 {
		t.Fatalf("expected all 5 canonical cross-layer attack chains, got %d: %+v", len(chains), chains)
	}
	if len(chainEvents) != 5 {
		t.Fatalf("expected 5 chain security events, got %d", len(chainEvents))
	}
}

func TestActiveMutationProbesAndTunnelCrossNodeAudit(t *testing.T) {
	// Mock site with case-bypass vulnerability + .git/HEAD exposure, while ensuring non-sensitive SPA fallback isn't false-positive
	mockSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/admin":
			w.WriteHeader(http.StatusForbidden)
		case "/ADMIN":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("welcome admin panel"))
		case "/.git/HEAD":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ref: refs/heads/main\n"))
		case "/.env":
			// SPA fallback HTML 200 -> MUST NOT trigger false positive!
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("<html><body>SPA App</body></html>"))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer mockSrv.Close()

	asset := vault.BusinessAsset{
		ID:                  "biz-1",
		Name:                "测试站点",
		Kind:                vault.BusinessKindPrivateAdmin,
		SensitivityGroup:    vault.SensitivityPrivateAdmin,
		SiteURL:             mockSrv.URL,
		ProtectedPaths:      []string{"/admin"},
		ActiveMutationProbe: true,
	}
	asset = vault.NormalizeBusinessAsset(asset)
	cfg := vault.DefaultBusinessSettings()
	allowed := buildAllowedProbeTargetSet(nil, []vault.BusinessAsset{asset})

	muts := RunActiveMutationProbes(context.Background(), mockSrv.Client(), asset, allowed, cfg, newTargetRateLimiter())
	sawCaseBypass := false
	sawGitLeak := false
	for _, m := range muts {
		if m.Kind == "case_bypass" && m.Bypassed {
			sawCaseBypass = true
		}
		if m.Kind == "sensitive_path" && m.Target == "/.git/HEAD" && m.Bypassed {
			sawGitLeak = true
		}
		if m.Target == "/.env" && m.Bypassed {
			t.Fatalf("unexpected false positive on SPA 200 /.env fallback")
		}
	}
	if !sawCaseBypass || !sawGitLeak {
		t.Fatalf("expected case_bypass and .git/HEAD leak, got %+v", muts)
	}

	// Verify unregistered external host is strictly blocked (Self-defense Redline #3)
	if isAllowedProbeHost("evil.external.example", allowed) {
		t.Fatalf("unregistered external host must never be allowed for black-box probing")
	}

	// Test FRP TOML/INI mixed syntax + missing allowPorts + OpenWrt dead zombie target
	tunnelAsset := vault.NormalizeBusinessAsset(vault.BusinessAsset{
		ID:               "biz-frp",
		Name:             "家庭内网穿透",
		Kind:             vault.BusinessKindTunnelMesh,
		SensitivityGroup: vault.SensitivityTunnel,
		TunnelTech:       "frp",
	})
	frpServerStdout := `===BIZ_SEC:TUNNEL===
FRP_CFG_PATH=/etc/frp/frps.toml
FRP_CFG=[common]
FRP_CFG=bindPort = 7000
FRP_CFG=transport.tls.force = false
FRP_CFG=webServer.port = 7500
FRP_CFG=webServer.addr = "0.0.0.0"
FRP_LISTEN=0.0.0.0:7001
FRP_NONTLS_HITS=5
===SNS_BIZ_ASSET_END===`
	peerOutputs := map[string]string{
		"OpenWrt-Home": `===BIZ_PEER_FRP===
PEER_FRP_CFG=/etc/frp/frpc.toml
PEER_LINE=[[proxies]]
PEER_LINE=name = "old-nas"
PEER_LINE=localIP = "127.0.0.1"
PEER_LINE=localPort = 9999
PEER_LP=127.0.0.1:22
===BIZ_PEER_FRP_END===`,
	}
	snap, _, events := EvaluateGenericAsset(
		tunnelAsset, "Jump-VPS", "198.51.100.2", cfg,
		vault.BusinessSiteProbeStatus{}, nil, nil,
		frpServerStdout, peerOutputs, vault.NewAPILogCursor{}, true, 45, time.Now().UTC(),
	)
	if snap.TunnelAudit == nil || !snap.TunnelAudit.MixedSyntaxDetected || !snap.TunnelAudit.ConfigRuntimePortDrift || len(snap.TunnelAudit.DeadTargets) != 1 {
		t.Fatalf("expected mixed syntax + port drift + dead target, got %+v", snap.TunnelAudit)
	}
	if len(events) < 2 {
		t.Fatalf("expected crypto + policy/zombie tunnel events, got %+v", events)
	}
}

func TestFullStackDiscoveryAndLegacyNewAPIMigration(t *testing.T) {
	store, err := vault.NewStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	defer store.Close()
	if err := store.Setup("StrongPass#2026!", "127.0.0.1"); err != nil {
		t.Fatalf("Setup: %v", err)
	}
	pw := "x"
	srv, err := store.CreateServer(vault.ServerMutationInput{
		Name: "Prod-01", Host: "198.51.100.10", Port: 22, Username: "root", AuthType: vault.AuthPassword, Password: &pw,
	}, "127.0.0.1")
	if err != nil {
		t.Fatalf("CreateServer: %v", err)
	}

	// Test Full-Stack Discovery parsing
	discOut := `===BIZ_DISC_START===
CTR=aa11bb22|new-api|calciumion/new-api:latest|running|Up 5d|127.0.0.1:3000->3000/tcp
VHOST=/www/server/panel/vhost/nginx/blog.demo.com.conf|blog.demo.com|1||/www/wwwroot/blog|/www/wwwlogs/blog.log
VHOST=/etc/nginx/conf.d/admin.conf|admin.demo.com|1|http://127.0.0.1:8080||/var/log/nginx/admin.log
WP_ROOT=/www/wwwroot/blog
FRP_SERVER=/etc/frp/frps.toml
TAILSCALE=1
===BIZ_DISC_END===`
	cands := ParseFullStackDiscoveryOutput(*srv, discOut, time.Now().UTC())
	kinds := make(map[vault.BusinessKind]bool)
	for _, c := range cands {
		kinds[c.Kind] = true
	}
	for _, want := range []vault.BusinessKind{
		vault.BusinessKindNewAPI,
		vault.BusinessKindCMSEdge,
		vault.BusinessKindPrivateAdmin,
		vault.BusinessKindTunnelMesh,
	} {
		if !kinds[want] {
			t.Fatalf("expected discovered kind %s in %+v", want, cands)
		}
	}

	// Test Seamless Legacy NewAPI -> Business Migration
	legacy := vault.DefaultNewAPISettings()
	legacy.TrustedIPs = []string{"203.0.113.5"}
	legacy.Instances = []vault.NewAPIInstance{
		{
			ID:            "na-legacy-1",
			Name:          "Legacy NewAPI",
			ServerID:      srv.ID,
			Enabled:       true,
			ContainerName: "new-api",
			ContainerPort: 3000,
			SiteURL:       "https://ai.demo.com",
			AdminToken:    "secret-admin-tok",
		},
	}
	migrated, didMigrate := vault.MigrateNewAPISettingsIntoBusiness(vault.BusinessSettings{}, legacy)
	if !didMigrate || len(migrated.Assets) != 1 {
		t.Fatalf("expected lossless migration of 1 NewAPI instance, didMigrate=%v len=%d", didMigrate, len(migrated.Assets))
	}
	if migrated.Assets[0].Kind != vault.BusinessKindNewAPI || migrated.Assets[0].AdminToken != "secret-admin-tok" || !strings.EqualFold(migrated.Assets[0].Domains[0], "ai.demo.com") {
		t.Fatalf("migrated asset mismatch: %+v", migrated.Assets[0])
	}
}
