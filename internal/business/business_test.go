package business

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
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

func TestRegression_UFWStatus_DockerLoopbackNAT_NFTables_TailscaleSelfOnly(t *testing.T) {
	now := time.Now().UTC()
	srv := vault.ServerView{
		ID:             "srv-fw",
		Name:           "Hardened-Host",
		Host:           "203.0.113.20",
		Port:           22,
		MonitorEnabled: true,
	}

	// Real `ufw status` (no "IN"), loopback-bound Docker NAT (-d 127.0.0.1/32), and Tailscale where ONLY a peer advertises ExitNode.
	rawHost := `===BIZ_HOST:LISTEN===
LP=tcp|0.0.0.0:22|users:(("sshd",pid=10,fd=3))
LP=tcp|0.0.0.0:443|users:(("nginx",pid=20,fd=6))
LP=tcp|127.0.0.1:3306|users:(("docker-proxy",pid=30,fd=4))
LP=tcp|127.0.0.53%lo:53|users:(("systemd-resolve",pid=40,fd=5))
===BIZ_HOST:FIREWALL===
FW_BACKEND=ufw
FW_RULE=22/tcp                     ALLOW       Anywhere
FW_RULE=443/tcp                    ALLOW       Anywhere
FW_RULE=Nginx Full                 ALLOW       Anywhere
DOCKER_NAT=-A DOCKER -d 127.0.0.1/32 ! -i docker0 -p tcp -m tcp --dport 3306 -j DNAT --to-destination 172.17.0.2:3306
===BIZ_HOST:DOCKER===
DOCKER_BIN=1
DPS=abc123456789|mysql-local|mysql:8|127.0.0.1:3306->3306/tcp
===BIZ_HOST:SSHD===
SSHD=passwordauthentication=no
SSHD=kbdinteractiveauthentication=no
SSHD=permitrootlogin=prohibit-password
SSHD=permitemptypasswords=no
===BIZ_HOST:PRIV_INV===
===BIZ_HOST:SYSTEMD_SANDBOX===
===BIZ_HOST:TUNNEL_MESH===
TS_INSTALLED=1
TS_RUNNING=1
TS_SELF_JSON={"BackendState":"Running","Self":{"ExitNodeOption":false,"PrimaryRoutes":null},"Peer":{"node1":{"ExitNodeOption":true,"PrimaryRoutes":["10.0.0.0/24"]}}}
===BIZ_HOST:WEBROOT===
===SNS_BIZ_HOST_END===`

	parsed := ParseHostDefenseOutput(rawHost)
	if !parsed.FirewallAllowsPorts[22] || !parsed.FirewallAllowsPorts[80] || !parsed.FirewallAllowsPorts[443] {
		t.Fatalf("expected standard ufw status ALLOW rules (22/80/443) parsed, got %+v", parsed.FirewallAllowsPorts)
	}
	if _, has3306 := parsed.DockerNATPorts[3306]; has3306 {
		t.Fatalf("loopback-bound Docker NAT (-d 127.0.0.1/32) must NOT be treated as public DockerNATPorts: %+v", parsed.DockerNATPorts)
	}
	if parsed.TunnelMesh.ExitNodeAdvertised || len(parsed.TunnelMesh.AdvertisedSubnets) > 0 {
		t.Fatalf("remote Tailscale Peer ExitNode/Routes must NOT trigger Self route drift: %+v", parsed.TunnelMesh)
	}
	if !isBindPublicExposed("203.0.113.10%eth0") || isBindPublicExposed("127.0.0.53%lo") {
		t.Fatalf("interface-qualified bind addresses not classified accurately")
	}

	blackhole := vault.HostBlackhole443Result{Checked: true, Port443Open: true, Status: "protected"}
	hsnap, hostEvents := BuildHostDefenseSnapshot(srv, parsed, blackhole, map[int]string{443: "open"}, "local", nil, 50, now)
	for _, ev := range hostEvents {
		if ev.RuleKind == "biz_docker_bypass_firewall" || ev.RuleKind == "biz_internal_port_public" || ev.RuleKind == "biz_mesh_route_drift" || ev.RuleKind == "biz_fourway_boundary_drift" {
			t.Fatalf("unexpected false-positive host event on hardened host: %+v", ev)
		}
	}
	if hsnap.CriticalCount != 0 {
		t.Fatalf("expected 0 critical findings on hardened host, got %d (events=%+v)", hsnap.CriticalCount, hostEvents)
	}

	// Verify nftables parsing
	nftRaw := `===BIZ_HOST:LISTEN===
LP=tcp|0.0.0.0:443|123/nginx
LP=tcp|0.0.0.0:3306|456/mysqld
===BIZ_HOST:FIREWALL===
FW_BACKEND=nftables
NFT=type filter hook input priority 0; policy drop;
NFT=tcp dport { 22, 80, 443 } accept
===SNS_BIZ_HOST_END===`
	nftParsed := ParseHostDefenseOutput(nftRaw)
	if !nftParsed.NFTDefaultDrop || !nftParsed.FirewallAllowsPorts[443] || nftParsed.FirewallAllowsPorts[3306] {
		t.Fatalf("expected nftables drop policy + dport set parsing, got drop=%v allows=%+v", nftParsed.NFTDefaultDrop, nftParsed.FirewallAllowsPorts)
	}
	if len(nftParsed.Listening) < 2 || nftParsed.Listening[0].Process != "nginx" || nftParsed.Listening[0].PID != 123 {
		t.Fatalf("expected netstat PID/proc fallback parsing, got %+v", nftParsed.Listening)
	}
}

func TestRegression_AccessLogIdleCursor_CIDRWhitelist_GatewayHardening_SPAGuard(t *testing.T) {
	// 1. Real POSIX shell execution of BuildGenericAssetInspectionScript verifying idle log emits ZERO duplicate lines
	tmpDir := t.TempDir()
	logFile := filepath.Join(tmpDir, "access.log")
	line1 := `198.51.100.77 - - [11/Dec/2026:05:00:00 +0000] "GET /.env HTTP/1.1" 404 12 "-" "curl"` + "\n"
	if err := os.WriteFile(logFile, []byte(line1), 0o600); err != nil {
		t.Fatalf("write temp log: %v", err)
	}
	asset := vault.NormalizeBusinessAsset(vault.BusinessAsset{
		ID:            "biz-log",
		Name:          "Web",
		Kind:          vault.BusinessKindWebAPI,
		AccessLogPath: logFile,
	})
	cfg := vault.DefaultBusinessSettings()
	cfg.TrustedIPs = []string{"198.51.100.0/24"}
	cfg.TrustedCDNCIDRs = []string{"203.0.113.0/24"}

	runSh := func(script string) string {
		t.Helper()
		cmd := exec.Command("sh", "-c", script)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("sh execution failed: %v\n%s", err, string(out))
		}
		return string(out)
	}

	out1 := runSh(BuildGenericAssetInspectionScript(asset, vault.NewAPILogCursor{}, 500, false, false))
	snap1, cur1, _ := EvaluateGenericAsset(asset, "S1", "1.2.3.4", cfg, vault.BusinessSiteProbeStatus{}, nil, nil, out1, nil, vault.NewAPILogCursor{}, false, 10, time.Now().UTC())
	if snap1.LinesScanned != 1 || cur1.AccessLogOffset != int64(len(line1)) {
		t.Fatalf("first sweep expected 1 line & offset %d, got lines=%d cur=%+v", len(line1), snap1.LinesScanned, cur1)
	}
	// CIDR-whitelisted 198.51.100.77 must NOT be counted as attacker!
	if snap1.WindowAttackHits != 0 || len(snap1.TopAttackers) != 0 {
		t.Fatalf("expected CIDR-whitelisted IP to be skipped, got hits=%d attackers=%+v", snap1.WindowAttackHits, snap1.TopAttackers)
	}

	// Second sweep on UNCHANGED file must scan ZERO lines!
	out2 := runSh(BuildGenericAssetInspectionScript(asset, cur1, 500, false, false))
	snap2, cur2, _ := EvaluateGenericAsset(asset, "S1", "1.2.3.4", cfg, vault.BusinessSiteProbeStatus{}, nil, nil, out2, nil, cur1, false, 10, time.Now().UTC())
	if snap2.LinesScanned != 0 {
		t.Fatalf("idle access log sweep must scan 0 lines, got %d (out=%s)", snap2.LinesScanned, out2)
	}

	// Third sweep after appending 1 line from a custom CDN IP and 1 invalid "-" IP must scan ONLY the new lines!
	f, err := os.OpenFile(logFile, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatalf("open append: %v", err)
	}
	_, _ = f.WriteString(`203.0.113.55 - - [11/Dec/2026:05:01:00 +0000] "GET /.git/HEAD HTTP/1.1" 404 12 "-" "curl"` + "\n")
	_, _ = f.WriteString(`- - - [11/Dec/2026:05:01:01 +0000] "GET /.env HTTP/1.1" 400 0 "-" "-"` + "\n")
	_ = f.Close()

	out3 := runSh(BuildGenericAssetInspectionScript(asset, cur2, 500, false, false))
	snap3, _, _ := EvaluateGenericAsset(asset, "S1", "1.2.3.4", cfg, vault.BusinessSiteProbeStatus{}, nil, nil, out3, nil, cur2, false, 10, time.Now().UTC())
	if snap3.LinesScanned != 2 || len(snap3.TopAttackers) != 1 || snap3.TopAttackers[0].IP != "203.0.113.55" || !snap3.TopAttackers[0].IsPrivateOrCDN {
		t.Fatalf("expected 1 valid custom-CDN attacker 203.0.113.55 and '-' ignored, got lines=%d attackers=%+v", snap3.LinesScanned, snap3.TopAttackers)
	}

	// 2. Hardened Nginx config (with set_real_ip_from + location ~ /\.) must NOT trigger false XFF or dotfile risk
	hardenedGWOut := `===BIZ_SEC:RUNTIME===
===BIZ_SEC:GATEWAY===
GW_PROXY=nginx
GW_PARSED=1
GW_LINE=listen 443 ssl default_server;
GW_LINE=ssl_reject_handshake on;
GW_LINE=set_real_ip_from 173.245.48.0/20;
GW_LINE=proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
GW_LINE=location ~ /\. { deny all; }
GW_LINE=limit_req zone=one burst=10;
===SNS_BIZ_ASSET_END===`
	gwSnap, _, gwEvents := EvaluateGenericAsset(asset, "S1", "1.2.3.4", cfg, vault.BusinessSiteProbeStatus{}, nil, nil, hardenedGWOut, nil, vault.NewAPILogCursor{}, true, 10, time.Now().UTC())
	if gwSnap.GatewayAudit == nil || gwSnap.GatewayAudit.XFFAppendRisk || len(gwSnap.GatewayAudit.SensitivePathsUnblocked) > 0 || len(gwEvents) > 0 {
		t.Fatalf("hardened Nginx config should not trigger gateway false positives: audit=%+v events=%+v", gwSnap.GatewayAudit, gwEvents)
	}

	// 3. SPA fallback guard in RunActiveMutationProbes: /api/option returns 401 while /API/OPTION returns SPA index.html 200
	spaSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/option" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"success":false,"message":"unauthorized"}`))
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("<!doctype html><html><body><div id='root'>SPA</div></body></html>"))
	}))
	defer spaSrv.Close()

	spaAsset := vault.NormalizeBusinessAsset(vault.BusinessAsset{
		ID:                  "biz-spa",
		Name:                "NewAPI SPA",
		Kind:                vault.BusinessKindNewAPI,
		SiteURL:             spaSrv.URL,
		ProtectedPaths:      []string{"/api/option"},
		ActiveMutationProbe: true,
	})
	allowed := buildAllowedProbeTargetSet(nil, []vault.BusinessAsset{spaAsset})
	muts := RunActiveMutationProbes(context.Background(), spaSrv.Client(), spaAsset, allowed, cfg, newTargetRateLimiter())
	if hasAnyMutationBypass(muts) {
		t.Fatalf("SPA index.html 200 catch-all must NOT trigger false mutation bypasses: %+v", muts)
	}

	// 4. SSH 443 blackhole probe with TCP443=1 and rejected handshake must report "protected" (NOT "closed")
	bh := ProbeBlackhole443(
		context.Background(), "203.0.113.99", map[string]bool{"203.0.113.99": true},
		vault.BusinessSettings{ProbeServerID: "probe-1", ProbeMaxQPS: 10},
		func(ctx context.Context, serverID, script string, timeout time.Duration) (string, string, bool, error) {
			return "===SNS_BH443===\nTCP443=1\nNO_SNI_CERT=\nRD_SNI_CERT=\n===SNS_BH443_END===\n", "", true, nil
		}, "Vantage-SG", newTargetRateLimiter(), time.Now().UTC(),
	)
	if bh.Status != "protected" || !bh.Port443Open {
		t.Fatalf("expected SSH 443 blackhole with TCP443=1 and rejected TLS to be protected, got %+v", bh)
	}

	// 5. Retired targets dedup when SiteURL and Domains refer to same host
	retAsset := vault.NormalizeBusinessAsset(vault.BusinessAsset{
		ID:      "biz-ret",
		Name:    "Old Site",
		Kind:    vault.BusinessKindRetired,
		SiteURL: "https://old-unused.invalid",
		Domains: []string{"old-unused.invalid"},
	})
	retAllowed := buildAllowedProbeTargetSet(nil, []vault.BusinessAsset{retAsset})
	retRes := ProbeRetiredTargets(context.Background(), spaSrv.Client(), retAsset, nil, retAllowed, cfg, newTargetRateLimiter())
	if len(retRes.Targets) != 1 {
		t.Fatalf("expected deduplicated single retired target, got %d: %+v", len(retRes.Targets), retRes.Targets)
	}
}

func TestRegression_FastTierPreservesPosture_AndAlertCenterDoesNotAutoResolveBizAlerts(t *testing.T) {
	store, err := vault.NewStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	defer store.Close()
	if err := store.Setup("StrongPass#2026!", "127.0.0.1"); err != nil {
		t.Fatalf("Setup: %v", err)
	}
	pw := "pw"
	srv, err := store.CreateServer(vault.ServerMutationInput{
		Name: "App-01", Host: "127.0.0.1", Port: 22, Username: "root", AuthType: vault.AuthPassword, Password: &pw,
	}, "127.0.0.1")
	if err != nil {
		t.Fatalf("CreateServer: %v", err)
	}

	mockSite := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/admin":
			w.WriteHeader(http.StatusForbidden)
		case "/ADMIN":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("secret admin dashboard"))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer mockSite.Close()

	assetView, _, err := store.UpsertBusinessAsset(vault.BusinessAssetMutationInput{
		Name:                "Admin Portal",
		Kind:                vault.BusinessKindPrivateAdmin,
		ServerID:            srv.ID,
		SiteURL:             mockSite.URL,
		ProtectedPaths:      []string{"/admin"},
		ActiveMutationProbe: true,
	}, "127.0.0.1")
	if err != nil {
		t.Fatalf("UpsertBusinessAsset: %v", err)
	}

	svc := NewService(ServiceConfig{
		Store:           store,
		HTTPClient:      mockSite.Client(),
		DisableAutoLoop: true,
		ScriptRunner: func(ctx context.Context, serverID, script string, timeout time.Duration) (string, string, bool, error) {
			if strings.Contains(script, "BIZ_SEC:GATEWAY") {
				return `===BIZ_SEC:RUNTIME===
===BIZ_SEC:GATEWAY===
GW_PROXY=nginx
GW_PARSED=1
GW_LINE=proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
===SNS_BIZ_ASSET_END===`, "", true, nil
			}
			return `===BIZ_SEC:RUNTIME===
===SNS_BIZ_ASSET_END===`, "", true, nil
		},
	})
	defer svc.Close()

	// 1. Slow-tier posture + active mutation sweep
	res1, err := svc.InspectNow(context.Background(), InspectOptions{
		AssetID:               assetView.ID,
		IncludeHostPosture:    true,
		IncludeActiveMutation: true,
	})
	if err != nil || len(res1.AssetSnapshots) != 1 || res1.AssetSnapshots[0].GatewayAudit == nil {
		t.Fatalf("expected posture sweep with GatewayAudit, err=%v res=%+v", err, res1)
	}
	if len(res1.AttackChains) == 0 {
		t.Fatalf("expected gateway_bypass_admin attack chain after posture sweep")
	}

	// 2. Fast-tier sweep (includePosture=false, includeActiveMutation=false) MUST preserve GatewayAudit, events, and attack chains!
	res2, err := svc.InspectNow(context.Background(), InspectOptions{
		AssetID:               assetView.ID,
		IncludeHostPosture:    false,
		IncludeActiveMutation: false,
	})
	if err != nil || len(res2.AssetSnapshots) != 1 {
		t.Fatalf("fast sweep failed: %v", err)
	}
	if res2.AssetSnapshots[0].GatewayAudit == nil || !res2.AssetSnapshots[0].GatewayAudit.XFFAppendRisk || len(res2.AssetSnapshots[0].GatewayAudit.ActiveMutationResults) == 0 {
		t.Fatalf("fast-tier sweep wiped slow-tier GatewayAudit/ActiveMutationResults: %+v", res2.AssetSnapshots[0].GatewayAudit)
	}
	if len(res2.AttackChains) == 0 {
		t.Fatalf("fast-tier sweep broke synthesized attack chains!")
	}
	rtAfterFast := store.GetBusinessRuntimeState()
	firingKinds := map[string]bool{}
	for _, ev := range rtAfterFast.Events {
		if ev.Status == vault.AlertStatusFiring {
			firingKinds[ev.RuleKind] = true
		}
	}
	if !firingKinds["biz_gateway_xff_spoof"] || !firingKinds["biz_gateway_bypass_risk"] || !firingKinds["biz_attack_chain_detected"] {
		t.Fatalf("fast-tier sweep falsely auto-resolved posture/active-mutation events! firing=%+v", firingKinds)
	}

	// 3. Host monitor RecordMonitorSnapshots & UpdateMonitorPolicy MUST NOT auto-resolve biz_* alerts in AlertCenter!
	_, _, _, _ = store.RecordMonitorSnapshots([]*vault.ServerMonitorSnapshot{
		{
			ServerID:    srv.ID,
			ServerName:  srv.Name,
			Host:        srv.Host,
			CollectedAt: time.Now().UTC(),
			Reachable:   true,
			CPUPercent:  15.0,
		},
	})
	monSettings, monRules, _ := store.GetMonitorPolicy()
	if _, _, err := store.UpdateMonitorPolicy(monSettings, monRules, "127.0.0.1"); err != nil {
		t.Fatalf("UpdateMonitorPolicy: %v", err)
	}
	alerts, err := store.ListMonitorAlerts("firing", "", 100)
	if err != nil {
		t.Fatalf("ListMonitorAlerts: %v", err)
	}
	bizAlertFiring := 0
	for _, al := range alerts {
		if strings.HasPrefix(al.RuleKind, "biz_") {
			bizAlertFiring++
		}
	}
	if bizAlertFiring < 2 {
		t.Fatalf("expected biz_* alerts to survive RecordMonitorSnapshots & UpdateMonitorPolicy, got %d firing (all=%+v)", bizAlertFiring, alerts)
	}

	// 4. Verify runtime migration idempotency (deleted asset is NOT resurrected) & DeleteServer cleanup
	legacyRT := vault.DefaultNewAPIRuntimeState()
	legacyRT.Snapshots["na-1"] = &vault.NewAPIInstanceSnapshot{InstanceID: "na-1", InstanceName: "OldNA"}
	dstRT := vault.DefaultBusinessRuntimeState()
	if !vault.MigrateNewAPIRuntimeIntoBusiness(dstRT, legacyRT) || dstRT.AssetSnapshots["na-1"] == nil {
		t.Fatalf("first runtime migration should copy na-1")
	}
	delete(dstRT.AssetSnapshots, "na-1")
	if vault.MigrateNewAPIRuntimeIntoBusiness(dstRT, legacyRT) || dstRT.AssetSnapshots["na-1"] != nil {
		t.Fatalf("deleted migrated asset must NOT be resurrected on second MigrateNewAPIRuntimeIntoBusiness call")
	}

	if err := store.DeleteServer(srv.ID, "127.0.0.1"); err != nil {
		t.Fatalf("DeleteServer: %v", err)
	}
	rtAfterDel := store.GetBusinessRuntimeState()
	if _, exists := rtAfterDel.HostSnapshots[srv.ID]; exists {
		t.Fatalf("DeleteServer did not purge businessRT.HostSnapshots")
	}
	if len(rtAfterDel.AttackChains) != 0 {
		t.Fatalf("DeleteServer did not purge attack chains referencing deleted server: %+v", rtAfterDel.AttackChains)
	}
}
