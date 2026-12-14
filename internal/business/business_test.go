package business

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/icaruszezen/ServerNeedSafe/internal/monitor"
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

func TestRegression_NginxDotfileRegex_CipherNegation_FRPTOMLSubtables(t *testing.T) {
	// 1. Real sh -c execution of the Nginx grep pipeline from BuildGenericAssetInspectionScript
	asset := vault.NormalizeBusinessAsset(vault.BusinessAsset{
		ID:               "biz-gw-hardened",
		Name:             "Hardened Web",
		Kind:             vault.BusinessKindWebAPI,
		SensitivityGroup: vault.SensitivityCore,
		Domains:          []string{"api.example.com"},
	})
	script := BuildGenericAssetInspectionScript(asset, vault.NewAPILogCursor{}, 300, true, false)
	grepIdx := strings.Index(script, "grep -v '^[[:space:]]*#'")
	if grepIdx < 0 {
		t.Fatalf("expected comment-stripping grep pipeline in BuildGenericAssetInspectionScript")
	}
	lineEnd := strings.IndexByte(script[grepIdx:], '\n')
	pipeCmd := script[grepIdx : grepIdx+lineEnd]
	nginxSample := `# configuration file /etc/nginx/sites-enabled/rc4-demo.conf:
# ssl_protocols TLSv1 TLSv1.1;
# ssl_early_data on;
server {
    listen 443 ssl default_server;
    ssl_reject_handshake on;
}
server {
    listen 443 ssl;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_ciphers 'ECDHE-ECDSA-AES128-GCM-SHA256:HIGH:!aNULL:!MD5:!RC4:!3DES';
    set_real_ip_from 173.245.48.0/20;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    limit_req zone=api burst=20;
    location ~ /\. { deny all; }
}
`
	if _, err := exec.LookPath("sh"); err == nil {
		cmd := exec.Command("sh", "-c", pipeCmd)
		cmd.Stdin = strings.NewReader(nginxSample)
		outBytes, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("nginx grep pipeline failed: %v\n%s", err, string(outBytes))
		}
		var gwLines []string
		for _, l := range strings.Split(string(outBytes), "\n") {
			if strings.HasPrefix(l, "GW_LINE=") {
				gwLines = append(gwLines, strings.TrimPrefix(l, "GW_LINE="))
			}
		}
		gw := analyzeGatewayConfig(asset, "nginx", true, gwLines, nil, nil)
		if gw == nil {
			t.Fatalf("expected non-nil GatewayAuditResult")
		}
		if len(gw.WeakTLSConfig) != 0 {
			t.Fatalf("negated !RC4/!3DES and commented TLSv1 must NOT trigger WeakTLSConfig, got %+v (lines=%v)", gw.WeakTLSConfig, gwLines)
		}
		if gw.EarlyDataEnabled {
			t.Fatalf("commented # ssl_early_data on must NOT trigger EarlyDataEnabled")
		}
		if len(gw.SensitivePathsUnblocked) != 0 {
			t.Fatalf("expected `location ~ /\\.` matched by shell grep and accepted as dotfile block, got unblocked=%+v (lines=%v)", gw.SensitivePathsUnblocked, gwLines)
		}
		if gw.Missing443Blackhole || gw.XFFAppendRisk {
			t.Fatalf("unexpected blackhole/XFF false positive on hardened nginx config: %+v", gw)
		}
	}

	// Verify real weak cipher (non-negated RC4) IS detected
	weakGW := analyzeGatewayConfig(asset, "nginx", true, []string{
		"ssl_protocols TLSv1.2;",
		"ssl_ciphers HIGH:RC4-SHA:!aNULL;",
	}, nil, nil)
	if weakGW == nil || len(weakGW.WeakTLSConfig) == 0 {
		t.Fatalf("expected real non-negated RC4-SHA cipher to be flagged in WeakTLSConfig")
	}

	// 2. Official FRP v0.52+ TOML with [transport.tls], [webServer], [[allowPorts]], and [proxies.transport] sub-table
	tunnelAsset := vault.NormalizeBusinessAsset(vault.BusinessAsset{
		ID:               "biz-frp-toml",
		Name:             "FRP v0.52+",
		Kind:             vault.BusinessKindTunnelMesh,
		SensitivityGroup: vault.SensitivityTunnel,
		TunnelTech:       "frp",
	})
	frpStdout := `===BIZ_SEC:TUNNEL===
FRP_CFG_PATH=/etc/frp/frps.toml
FRP_CFG=bindPort = 7000
FRP_CFG=[transport.tls]
FRP_CFG=force  =  true
FRP_CFG=[webServer]
FRP_CFG=addr = "0.0.0.0"
FRP_CFG=port = 7500
FRP_CFG=[[allowPorts]]
FRP_CFG=start = 6000
FRP_CFG=end = 7000
FRP_LISTEN=0.0.0.0:7000
FRP_NONTLS_HITS=0
===SNS_BIZ_ASSET_END===`
	peerOutputs := map[string]string{
		"Edge-OpenWrt": `===BIZ_PEER_FRP===
PEER_FRP_CFG=/etc/frp/frpc.toml
PEER_LINE=[[proxies]]
PEER_LINE=name = "web-ssh"
PEER_LINE=localIP = "127.0.0.1"
PEER_LINE=localPort = 22
PEER_LINE=[proxies.transport]
PEER_LINE=useEncryption = true
PEER_LP=127.0.0.1:22
===BIZ_PEER_FRP_END===`,
	}
	snap, _, events := EvaluateGenericAsset(
		tunnelAsset, "Jump", "198.51.100.2", vault.DefaultBusinessSettings(),
		vault.BusinessSiteProbeStatus{}, nil, nil,
		frpStdout, peerOutputs, vault.NewAPILogCursor{}, true, 20, time.Now().UTC(),
	)
	if snap.TunnelAudit == nil || snap.TunnelAudit.ForceTLS == nil || !*snap.TunnelAudit.ForceTLS {
		t.Fatalf("expected ForceTLS=true from [transport.tls] with spaces, got %+v", snap.TunnelAudit)
	}
	if !snap.TunnelAudit.AllowPortsConfigured || !snap.TunnelAudit.DashboardExposed {
		t.Fatalf("expected [[allowPorts]] and [webServer] exposure detected, got %+v", snap.TunnelAudit)
	}
	if snap.TunnelAudit.PerProxyEncryption == nil || !*snap.TunnelAudit.PerProxyEncryption {
		t.Fatalf("expected [proxies.transport] useEncryption=true to stay in proxy block, got %+v", snap.TunnelAudit)
	}
	for _, ev := range events {
		if ev.RuleKind == "biz_tunnel_crypto_missing" {
			if strings.Contains(ev.Summary, "useEncryption") || strings.Contains(ev.Summary, "force") || strings.Contains(ev.Summary, "TLS") {
				t.Fatalf("unexpected false TLS/useEncryption complaint on encrypted FRP TOML: %+v", ev)
			}
		}
	}
	// Hardened non-default port + loopback webServer must yield ZERO biz_tunnel_crypto_missing events
	frpHardenedStdout := strings.ReplaceAll(strings.ReplaceAll(frpStdout, "7000", "17443"), `addr = "0.0.0.0"`, `addr = "127.0.0.1"`)
	snapHardened, _, eventsHardened := EvaluateGenericAsset(
		tunnelAsset, "Jump", "198.51.100.2", vault.DefaultBusinessSettings(),
		vault.BusinessSiteProbeStatus{}, nil, nil,
		frpHardenedStdout, peerOutputs, vault.NewAPILogCursor{}, true, 20, time.Now().UTC(),
	)
	if snapHardened.TunnelAudit == nil || snapHardened.TunnelAudit.DashboardExposed {
		t.Fatalf("expected 127.0.0.1 [webServer] not exposed, got %+v", snapHardened.TunnelAudit)
	}
	for _, ev := range eventsHardened {
		if ev.RuleKind == "biz_tunnel_crypto_missing" {
			t.Fatalf("expected zero biz_tunnel_crypto_missing on fully hardened FRP TOML, got %+v", ev)
		}
	}
}

func TestRegression_UFWLimit_NFTChainSaddr_ShadowedCritical_DualStackDedup_UserlandProxyFalse(t *testing.T) {
	now := time.Now().UTC()
	srv := vault.ServerView{
		ID:             "srv-edge-fw",
		Name:           "Edge-FW",
		Host:           "203.0.113.30",
		Port:           22,
		MonitorEnabled: true,
	}

	// 1. UFW LIMIT rule + dual-stack 3306 + non-high-risk unexpected port 8080 denied by FW but open + Docker NAT 6379 without ss listener (userland-proxy=false) + expected FRP 7000
	rawHost := `===BIZ_HOST:LISTEN===
LP=tcp|0.0.0.0:22|users:(("sshd",pid=10,fd=3))
LP=tcp|0.0.0.0:3306|users:(("mysqld",pid=20,fd=4))
LP=tcp|[::]:3306|users:(("mysqld",pid=20,fd=5))
LP=tcp|0.0.0.0:8080|users:(("custom-app",pid=30,fd=6))
LP=tcp|0.0.0.0:7000|users:(("docker-proxy",pid=40,fd=7))
===BIZ_HOST:FIREWALL===
FW_BACKEND=ufw
FW_RULE=22/tcp                     LIMIT       Anywhere
FW_RULE=OpenSSH (v6)               LIMIT IN    Anywhere (v6)
DOCKER_NAT=-A DOCKER ! -i docker0 -p tcp -m tcp --dport 6379 -j DNAT --to-destination 172.17.0.3:6379
DOCKER_NAT=-A DOCKER ! -i docker0 -p tcp -m tcp --dport 7000 -j DNAT --to-destination 172.17.0.4:7000
===BIZ_HOST:DOCKER===
DOCKER_BIN=1
DPS=aaa111|redis-nat|redis:7|0.0.0.0:6379->6379/tcp
DPS=bbb222|frps-nat|fatedier/frps|0.0.0.0:7000->7000/tcp
===BIZ_HOST:SSHD===
SSHD=passwordauthentication=no
SSHD=kbdinteractiveauthentication=no
SSHD=permitrootlogin=prohibit-password
SSHD=permitemptypasswords=no
===SNS_BIZ_HOST_END===`
	parsed := ParseHostDefenseOutput(rawHost)
	if !parsed.FirewallAllowsPorts[22] {
		t.Fatalf("expected UFW LIMIT rule to mark port 22 allowed, got %+v", parsed.FirewallAllowsPorts)
	}

	hostedAssets := []vault.BusinessAsset{
		{
			ID:                  "frp-expected",
			Kind:                vault.BusinessKindTunnelMesh,
			ServerID:            srv.ID,
			ExpectedPublicPorts: []int{7000},
		},
	}
	hsnap, hostEvents := BuildHostDefenseSnapshot(
		srv, parsed,
		vault.HostBlackhole443Result{Checked: true, Status: "closed"},
		map[int]string{22: "open", 3306: "open", 6379: "open", 7000: "open", 8080: "open"},
		"local", hostedAssets, 40, now,
	)

	// Dual-stack 3306 must be deduplicated in SSRF LocalHighRiskListeners
	cnt3306SSRF := 0
	for _, li := range hsnap.SSRFRisk.LocalHighRiskListeners {
		if li.Port == 3306 {
			cnt3306SSRF++
		}
	}
	if cnt3306SSRF != 1 {
		t.Fatalf("expected deduplicated 3306 in LocalHighRiskListeners, got %d (%+v)", cnt3306SSRF, hsnap.SSRFRisk.LocalHighRiskListeners)
	}

	// Port 8080 (open + fwAllows=deny + !expAllowed) MUST be critical (not shadowed by !expAllowed warning)
	// Port 6379 (userland-proxy=false Docker NAT absent from ss) MUST be synthesized into NetworkBoundary
	saw8080Crit := false
	saw6379NAT := false
	for _, nb := range hsnap.NetworkBoundary {
		if nb.Port == 8080 && nb.RiskLevel == "critical" {
			saw8080Crit = true
		}
		if nb.Port == 6379 && nb.DockerNATExposed && nb.BypassFirewall && nb.RiskLevel == "critical" {
			saw6379NAT = true
		}
	}
	if !saw8080Crit {
		t.Fatalf("expected port 8080 (open + fwAllows=deny) to be critical, boundary=%+v", hsnap.NetworkBoundary)
	}
	if !saw6379NAT {
		t.Fatalf("expected --userland-proxy=false Docker NAT port 6379 synthesized in NetworkBoundary, boundary=%+v", hsnap.NetworkBoundary)
	}

	// biz_internal_port_public must contain 3306 ONCE and 6379, and must NOT include expected tunnel port 7000
	for _, ev := range hostEvents {
		if ev.RuleKind == "biz_internal_port_public" {
			c3306 := 0
			has6379 := false
			has7000 := false
			for _, p := range ev.TargetPorts {
				if p == 3306 {
					c3306++
				}
				if p == 6379 {
					has6379 = true
				}
				if p == 7000 {
					has7000 = true
				}
			}
			if c3306 != 1 || !has6379 || has7000 {
				t.Fatalf("unexpected biz_internal_port_public ports: %v", ev.TargetPorts)
			}
		}
	}

	// Chain 5 must NOT fire if ONLY expected tunnel port 7000 bypassed FW
	onlyTunnelSnap := &vault.HostDefenseSnapshot{
		ServerID:   srv.ID,
		ServerName: srv.Name,
		Reachable:  true,
		NetworkBoundary: []vault.NetworkBoundaryEntry{
			{Port: 7000, ServiceLabel: "FRP", DockerContainer: "frps", BypassFirewall: true, ExpectedAllowed: true, PublicReachable: "open"},
		},
	}
	chains, _ := SynthesizeAttackChains([]vault.ServerView{srv}, hostedAssets, map[string]*vault.HostDefenseSnapshot{srv.ID: onlyTunnelSnap}, nil, now)
	for _, ch := range chains {
		if ch.ChainType == "docker_bypass_db_exposure" {
			t.Fatalf("expected tunnel port 7000 must NOT trigger docker_bypass_db_exposure chain: %+v", ch)
		}
	}

	// 2. nftables: forward-chain policy drop must NOT set NFTDefaultDrop, and ip saddr 10.0.0.0/8 accept must NOT allow public port 3306
	nftRaw := `===BIZ_HOST:FIREWALL===
FW_BACKEND=nftables
NFT=chain forward {
NFT=  type filter hook forward priority 0; policy drop;
NFT=  tcp dport 9999 accept
NFT=}
NFT=chain input {
NFT=  type filter hook input priority 0; policy accept;
NFT=  ip saddr 10.0.0.0/8 tcp dport 3306 accept
NFT=  iifname "tailscale0" tcp dport 6379 accept
NFT=  tcp dport 8000-8002 accept
NFT=}
===SNS_BIZ_HOST_END===`
	nftParsed := ParseHostDefenseOutput(nftRaw)
	if nftParsed.NFTDefaultDrop {
		t.Fatalf("forward chain policy drop must NOT set NFTDefaultDrop")
	}
	if nftParsed.FirewallAllowsPorts[9999] || nftParsed.FirewallAllowsPorts[3306] || nftParsed.FirewallAllowsPorts[6379] {
		t.Fatalf("forward/saddr/tailscale nft rules must NOT mark ports public-allowed: %+v", nftParsed.FirewallAllowsPorts)
	}
	if !nftParsed.FirewallAllowsPorts[8000] || !nftParsed.FirewallAllowsPorts[8001] || !nftParsed.FirewallAllowsPorts[8002] {
		t.Fatalf("expected nftables dport range 8000-8002 parsed, got %+v", nftParsed.FirewallAllowsPorts)
	}
}

func TestRegression_CarryOverSSHFail_StoreSync_ProbePaths_DiscoveryWildcard(t *testing.T) {
	now := time.Now().UTC()

	// 1. carrySlowTierSnapshot MUST preserve white-box GatewayAudit when includePosture=true && sshFailed=true
	asset := vault.BusinessAsset{ID: "a1", Kind: vault.BusinessKindWebAPI}
	prevSnap := &vault.BusinessAssetSnapshot{
		DefenseScore: 70,
		GatewayAudit: &vault.GatewayAuditResult{
			Checked:       true,
			ConfigParsed:  true,
			XFFAppendRisk: true,
			Issues:        []string{"XFF risk"},
			ActiveMutationResults: []vault.ActiveMutationProbeResult{
				{Kind: "case_bypass", Bypassed: true, Detail: "bypass"},
			},
		},
	}
	curSnap := &vault.BusinessAssetSnapshot{DefenseScore: 100, Site: vault.BusinessSiteProbeStatus{Configured: true, Reachable: false}}
	carrySlowTierSnapshot(curSnap, prevSnap, asset, true, true, true)
	if curSnap.GatewayAudit == nil || !curSnap.GatewayAudit.ConfigParsed || !curSnap.GatewayAudit.XFFAppendRisk {
		t.Fatalf("expected white-box GatewayAudit preserved on includePosture&&sshFailed, got %+v", curSnap.GatewayAudit)
	}
	if len(curSnap.GatewayAudit.ActiveMutationResults) != 1 {
		t.Fatalf("expected ActiveMutationResults preserved when site unreachable, got %+v", curSnap.GatewayAudit.ActiveMutationResults)
	}

	// 2. Store sync: disabling rule resolves events+alerts; DeleteBusinessAsset cleans chains+bizchain alerts;
	// SilenceServerMonitorAlerts exempts biz_*; legacy newapi| <-> biz| event status mirroring; whitespace RetiredTargets rejected; BuildAlertSummary skips empty ServerID.
	store, err := vault.NewStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	defer store.Close()
	if err := store.Setup("StrongPass#2026!", "127.0.0.1"); err != nil {
		t.Fatalf("Setup: %v", err)
	}
	pw := "x"
	monOn := true
	srv, err := store.CreateServer(vault.ServerMutationInput{
		Name: "S1", Host: "198.51.100.5", Port: 22, Username: "root", AuthType: vault.AuthPassword, Password: &pw, MonitorEnabled: &monOn,
	}, "127.0.0.1")
	if err != nil {
		t.Fatalf("CreateServer: %v", err)
	}

	// Whitespace-only RetiredTargets must be rejected
	if _, _, err := store.UpsertBusinessAsset(vault.BusinessAssetMutationInput{
		Name:           "Empty Retired",
		Kind:           vault.BusinessKindRetired,
		RetiredTargets: []string{"   ", "\t"},
	}, "127.0.0.1"); err == nil {
		t.Fatalf("expected whitespace-only RetiredTargets to fail validation")
	}

	av, _, err := store.UpsertBusinessAsset(vault.BusinessAssetMutationInput{
		Name:     "External Biz",
		Kind:     vault.BusinessKindWebAPI,
		ServerID: srv.ID,
		SiteURL:  "https://app.example.com",
	}, "127.0.0.1")
	if err != nil {
		t.Fatalf("UpsertBusinessAsset: %v", err)
	}
	evSnap := &vault.BusinessAssetSnapshot{AssetID: av.ID, AssetName: av.Name, ServerID: srv.ID, ServerName: srv.Name, CollectedAt: now}
	_, _, _ = store.RecordBusinessAssetSweep(evSnap, nil, vault.NewAPILogCursor{}, []vault.BusinessSecurityEvent{
		{
			DedupKey:   "biz|" + av.ID + "|biz_tls_weak_or_0rtt",
			Scope:      "business",
			AssetID:    av.ID,
			AssetName:  av.Name,
			ServerID:   srv.ID,
			ServerName: srv.Name,
			RuleKind:   "biz_tls_weak_or_0rtt",
			RuleName:   "Weak TLS",
			Severity:   vault.SeverityWarning,
			Status:     vault.AlertStatusFiring,
			Title:      "Weak TLS",
		},
		{
			DedupKey:  "biz|" + av.ID + "|biz_site_down",
			Scope:     "business",
			AssetID:   av.ID,
			AssetName: av.Name,
			ServerID:  "", // pure external event to test BuildAlertSummary
			RuleKind:  "biz_site_down",
			RuleName:  "Site Down",
			Severity:  vault.SeverityCritical,
			Status:    vault.AlertStatusFiring,
			Title:     "Site Down",
		},
	}, nil)
	_, _, _ = store.RecordAttackChains([]vault.AttackChainFinding{
		{
			ID:          "chain-test-1",
			ChainType:   "gateway_bypass_admin",
			Title:       "Test Chain",
			Severity:    vault.SeverityCritical,
			ServerIDs:   []string{srv.ID},
			ServerNames: []string{srv.Name},
			AssetIDs:    []string{av.ID},
		},
	}, []vault.BusinessSecurityEvent{
		{
			DedupKey:   "bizchain|chain-test-1",
			Scope:      "attack_chain",
			AssetID:    av.ID,
			ServerID:   srv.ID,
			ServerName: srv.Name,
			RuleKind:   "biz_attack_chain_detected",
			RuleName:   "Attack Chain",
			Severity:   vault.SeverityCritical,
			Status:     vault.AlertStatusFiring,
			Title:      "Test Chain",
		},
	}, now)

	// BuildAlertSummary must not count empty ServerID as an affected server
	allAlerts, _ := store.ListMonitorAlerts("all", "", 100)
	summary := monitor.BuildAlertSummary(allAlerts, "")
	if _, hasEmpty := summary.ActiveByServer[""]; hasEmpty || summary.AffectedServers != 1 {
		t.Fatalf("BuildAlertSummary must skip empty ServerID, got AffectedServers=%d ActiveByServer=%+v", summary.AffectedServers, summary.ActiveByServer)
	}

	// Verify equivalent legacy newapi|<id>|<rule> <-> biz|<id>|<rule> event status mirroring
	_, _, _ = store.RecordNewAPIInspection(
		&vault.NewAPIInstanceSnapshot{InstanceID: av.ID, InstanceName: av.Name, ServerID: srv.ID, CollectedAt: now},
		vault.NewAPISamplePoint{Timestamp: now},
		vault.NewAPILogCursor{},
		[]vault.NewAPISecurityEvent{
			{
				DedupKey:     "newapi|" + av.ID + "|newapi_site_down",
				InstanceID:   av.ID,
				InstanceName: av.Name,
				ServerID:     srv.ID,
				ServerName:   srv.Name,
				RuleKind:     "newapi_site_down",
				RuleName:     "Legacy NewAPI Down",
				Severity:     vault.SeverityCritical,
				Status:       vault.AlertStatusFiring,
				Title:        "Legacy NewAPI Down",
			},
		},
		nil,
	)
	_, _, _ = store.RecordBusinessAssetSweep(evSnap, nil, vault.NewAPILogCursor{}, []vault.BusinessSecurityEvent{
		{
			DedupKey:   "biz|" + av.ID + "|newapi_site_down",
			Scope:      "business",
			AssetID:    av.ID,
			AssetName:  av.Name,
			ServerID:   srv.ID,
			ServerName: srv.Name,
			RuleKind:   "newapi_site_down",
			RuleName:   "Legacy NewAPI Down",
			Severity:   vault.SeverityCritical,
			Status:     vault.AlertStatusFiring,
			Title:      "Legacy NewAPI Down",
		},
	}, nil)
	var bizLegEvID string
	for _, ev := range store.GetBusinessRuntimeState().Events {
		if ev.DedupKey == "biz|"+av.ID+"|newapi_site_down" && ev.Status == vault.AlertStatusFiring {
			bizLegEvID = ev.ID
			break
		}
	}
	if bizLegEvID == "" {
		t.Fatalf("expected firing biz|%s|newapi_site_down event", av.ID)
	}
	if err := store.UpdateBusinessEventStatus(bizLegEvID, vault.AlertStatusResolved, "127.0.0.1"); err != nil {
		t.Fatalf("UpdateBusinessEventStatus legacy mirror: %v", err)
	}
	for _, al := range func() []vault.MonitorAlert { a, _ := store.ListMonitorAlerts("firing", "", 100); return a }() {
		if al.DedupKey == "newapi|"+av.ID+"|newapi_site_down" {
			t.Fatalf("UpdateBusinessEventStatus failed to mirror resolve onto legacy newapi| AlertCenter alert: %+v", al)
		}
	}

	// SilenceServerMonitorAlerts must NOT resolve biz_* alerts
	store.SilenceServerMonitorAlerts(srv.ID)
	firingAfterSilence, _ := store.ListMonitorAlerts("firing", "", 100)
	if len(firingAfterSilence) < 3 {
		t.Fatalf("SilenceServerMonitorAlerts must exempt biz_* alerts, got %d firing", len(firingAfterSilence))
	}

	// Disabling biz_tls_weak_or_0rtt via UpdateBusinessSettings must resolve both business event and AlertCenter alert
	cfgNow, _ := store.GetBusinessSettings()
	for i := range cfgNow.Rules {
		if cfgNow.Rules[i].Kind == "biz_tls_weak_or_0rtt" {
			cfgNow.Rules[i].Enabled = false
		}
	}
	if _, err := store.UpdateBusinessSettings(vault.BusinessSettingsUpdateInput{Rules: &cfgNow.Rules}, "127.0.0.1"); err != nil {
		t.Fatalf("UpdateBusinessSettings: %v", err)
	}
	for _, ev := range store.GetBusinessRuntimeState().Events {
		if ev.RuleKind == "biz_tls_weak_or_0rtt" && ev.Status != vault.AlertStatusResolved {
			t.Fatalf("disabling rule did not resolve business event: %+v", ev)
		}
	}
	for _, al := range func() []vault.MonitorAlert { a, _ := store.ListMonitorAlerts("firing", "", 100); return a }() {
		if al.RuleKind == "biz_tls_weak_or_0rtt" {
			t.Fatalf("disabling rule did not resolve mirrored AlertCenter alert: %+v", al)
		}
	}

	// DeleteBusinessAsset must purge referencing AttackChains AND resolve bizchain| AlertCenter alert
	if _, err := store.DeleteBusinessAsset(av.ID, "127.0.0.1"); err != nil {
		t.Fatalf("DeleteBusinessAsset: %v", err)
	}
	if len(store.GetBusinessRuntimeState().AttackChains) != 0 {
		t.Fatalf("DeleteBusinessAsset left orphan AttackChains: %+v", store.GetBusinessRuntimeState().AttackChains)
	}
	for _, al := range func() []vault.MonitorAlert { a, _ := store.ListMonitorAlerts("firing", "", 100); return a }() {
		if al.DedupKey == "bizchain|chain-test-1" {
			t.Fatalf("DeleteBusinessAsset left firing bizchain AlertCenter alert: %+v", al)
		}
	}

	// 3. ProbeBusinessSite & RunActiveMutationProbes with SiteURL path (/api/status) and private_admin 401 homepage
	var hitPaths []string
	mockSite := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hitPaths = append(hitPaths, r.URL.Path)
		switch r.URL.Path {
		case "/":
			w.WriteHeader(http.StatusUnauthorized) // Zero Trust / Basic Auth challenge
		case "/health":
			w.WriteHeader(http.StatusUnauthorized)
		case "/.git/HEAD":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ref: refs/heads/main\n"))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer mockSite.Close()

	admAsset := vault.NormalizeBusinessAsset(vault.BusinessAsset{
		ID:                  "adm-path",
		Name:                "Admin Path",
		Kind:                vault.BusinessKindPrivateAdmin,
		SiteURL:             mockSite.URL + "/health",
		HealthPath:          "/health",
		CheckHomepage:       true,
		ActiveMutationProbe: true,
	})
	allowed := buildAllowedProbeTargetSet(nil, []vault.BusinessAsset{admAsset})
	siteRes := ProbeBusinessSite(context.Background(), mockSite.Client(), admAsset, "", allowed, vault.DefaultBusinessSettings(), false, newTargetRateLimiter(), now)
	if !siteRes.APIStatusOK || !siteRes.HomepageOK {
		t.Fatalf("expected private_admin 401 on /health and / to be healthy, got %+v (paths=%v)", siteRes, hitPaths)
	}
	mutRes := RunActiveMutationProbes(context.Background(), mockSite.Client(), admAsset, allowed, vault.DefaultBusinessSettings(), newTargetRateLimiter())
	sawRootGit := false
	for _, m := range mutRes {
		if m.Target == "/.git/HEAD" && m.Bypassed {
			sawRootGit = true
		}
	}
	if !sawRootGit {
		t.Fatalf("expected RunActiveMutationProbes to probe /.git/HEAD at origin root (not /health/.git/HEAD), got muts=%+v paths=%v", mutRes, hitPaths)
	}

	// 4. Discovery wildcard server_name rejected & proxy_pass port extracted when path suffix present
	discOut := `===BIZ_DISC_START===
VHOST=/etc/nginx/conf.d/wild.conf|*.example.com api.example.com|1|http://127.0.0.1:3000/api||/var/log/nginx/api.log
CADDY_DOM=*.wildcard.example.com
===BIZ_DISC_END===`
	cands := ParseFullStackDiscoveryOutput(*srv, discOut, now)
	if len(cands) != 1 || cands[0].Name != "api.example.com" || cands[0].DetectedPort != 3000 {
		t.Fatalf("expected wildcard skipped and proxy_pass :3000/api port extracted, got %+v", cands)
	}
}

func TestInspectNow_ScopedProbeServerAndScopeValidation(t *testing.T) {
	store, err := vault.NewStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	defer store.Close()
	if err := store.Setup("StrongPass#2026!", "127.0.0.1"); err != nil {
		t.Fatalf("Setup: %v", err)
	}

	pw := "secret"
	// Use RFC 2606 .invalid hostname so isPublicOrRoutableHost returns true while local fallback fails DNS immediately.
	allowedSrv, err := store.CreateServer(vault.ServerMutationInput{
		Name: "Allowed-Host", Host: "allowed-host.invalid", Port: 22, Username: "root", AuthType: vault.AuthPassword, Password: &pw,
	}, "127.0.0.1")
	if err != nil {
		t.Fatalf("CreateServer allowed: %v", err)
	}
	unauthProbeSrv, err := store.CreateServer(vault.ServerMutationInput{
		Name: "Secret-Probe", Host: "secret-probe.invalid", Port: 22, Username: "root", AuthType: vault.AuthPassword, Password: &pw,
	}, "127.0.0.1")
	if err != nil {
		t.Fatalf("CreateServer probe: %v", err)
	}
	unauthAsset, _, err := store.UpsertBusinessAsset(vault.BusinessAssetMutationInput{
		Name:     "Secret Asset",
		Kind:     vault.BusinessKindWebAPI,
		ServerID: unauthProbeSrv.ID,
	}, "127.0.0.1")
	if err != nil {
		t.Fatalf("UpsertBusinessAsset unauth: %v", err)
	}
	peerAsset, _, err := store.UpsertBusinessAsset(vault.BusinessAssetMutationInput{
		Name:          "Cross-Node Tunnel",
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

	var mu sync.Mutex
	var calledServers []string
	svc := NewService(ServiceConfig{
		Store:           store,
		DisableAutoLoop: true,
		ScriptRunner: func(ctx context.Context, serverID, script string, timeout time.Duration) (string, string, bool, error) {
			mu.Lock()
			calledServers = append(calledServers, serverID)
			mu.Unlock()
			if strings.Contains(script, "SNS_BH443") {
				return "===SNS_BH443===\nTCP443=1\nCURL_RC=35\n===SNS_BH443_END===", "", true, nil
			}
			if strings.Contains(script, "SNS_PORT_PROBE") {
				return "===SNS_PORT_PROBE===\nP=3306|closed\n===SNS_PORT_PROBE_END===", "", true, nil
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

	// 1. Defensive scope checks in InspectNow must reject unauthorized ServerID / AssetID / PeerServerIDs with 0 SSH calls.
	if _, err := svc.InspectNow(context.Background(), InspectOptions{
		ServerID:           unauthProbeSrv.ID,
		IncludeHostPosture: true,
		AllowedServerIDs:   []string{allowedSrv.ID},
	}); err == nil {
		t.Fatalf("expected InspectNow to reject unauthorized ServerID")
	}
	if _, err := svc.InspectNow(context.Background(), InspectOptions{
		AssetID:            unauthAsset.ID,
		IncludeHostPosture: true,
		AllowedServerIDs:   []string{allowedSrv.ID},
	}); err == nil {
		t.Fatalf("expected InspectNow to reject unauthorized AssetID")
	}
	if _, err := svc.InspectNow(context.Background(), InspectOptions{
		AssetID:            peerAsset.ID,
		IncludeHostPosture: true,
		AllowedServerIDs:   []string{allowedSrv.ID},
	}); err == nil {
		t.Fatalf("expected InspectNow to reject AssetID with unauthorized PeerServerID")
	}
	if len(calledServers) != 0 {
		t.Fatalf("expected 0 SSH calls for out-of-scope requests, got %v", calledServers)
	}

	// 2. Scoped host inspection on allowedSrv must NOT SSH into unauthorized ProbeServerID; it must fall back locally.
	res, err := svc.InspectNow(context.Background(), InspectOptions{
		ServerID:           allowedSrv.ID,
		IncludeHostPosture: true,
		AllowedServerIDs:   []string{allowedSrv.ID},
	})
	if err != nil {
		t.Fatalf("InspectNow scoped allowedSrv: %v", err)
	}
	if len(res.HostSnapshots) != 1 {
		t.Fatalf("expected 1 host snapshot, got %d", len(res.HostSnapshots))
	}
	mu.Lock()
	scopedCalls := slices.Clone(calledServers)
	calledServers = nil
	mu.Unlock()
	if slices.Contains(scopedCalls, unauthProbeSrv.ID) {
		t.Fatalf("scoped InspectNow executed SSH on unauthorized ProbeServerID %s! calls=%v", unauthProbeSrv.ID, scopedCalls)
	}
	if !slices.Contains(scopedCalls, allowedSrv.ID) {
		t.Fatalf("expected SSH on allowedSrv %s, calls=%v", allowedSrv.ID, scopedCalls)
	}
	hs := res.HostSnapshots[0]
	if hs.Blackhole443.Vantage != "local" {
		t.Fatalf("expected local fallback vantage for unauthorized probe server, got %q (detail=%q)", hs.Blackhole443.Vantage, hs.Blackhole443.Detail)
	}
	for _, nb := range hs.NetworkBoundary {
		if strings.HasPrefix(nb.PublicProbeVantage, "remote:") {
			t.Fatalf("expected local fallback PublicProbeVantage, got %q", nb.PublicProbeVantage)
		}
	}

	// 3. When ProbeServerID IS within AllowedServerIDs, remote SSH probing still works normally.
	resAuth, err := svc.InspectNow(context.Background(), InspectOptions{
		ServerID:           allowedSrv.ID,
		IncludeHostPosture: true,
		AllowedServerIDs:   []string{allowedSrv.ID, unauthProbeSrv.ID},
	})
	if err != nil {
		t.Fatalf("InspectNow with authorized probe server: %v", err)
	}
	mu.Lock()
	authCalls := slices.Clone(calledServers)
	mu.Unlock()
	if !slices.Contains(authCalls, unauthProbeSrv.ID) {
		t.Fatalf("expected SSH on authorized ProbeServerID %s, calls=%v", unauthProbeSrv.ID, authCalls)
	}
	if resAuth.HostSnapshots[0].Blackhole443.Vantage != "remote:Secret-Probe" {
		t.Fatalf("expected remote:Secret-Probe when probe server is authorized, got %q", resAuth.HostSnapshots[0].Blackhole443.Vantage)
	}
}

type toggleRoundTripper struct {
	reachable atomic.Bool
	base      http.RoundTripper
	mu        sync.Mutex
	paths     []string
}

func (rt *toggleRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	rt.mu.Lock()
	rt.paths = append(rt.paths, req.URL.Path)
	rt.mu.Unlock()
	if !rt.reachable.Load() {
		return nil, errors.New("connection refused (simulated outage)")
	}
	return rt.base.RoundTrip(req)
}

func (rt *toggleRoundTripper) resetPaths() []string {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	out := slices.Clone(rt.paths)
	rt.paths = nil
	return out
}

func TestUnreachableSiteSkipsActiveMutationAndPreservesCarry(t *testing.T) {
	store, err := vault.NewStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	defer store.Close()
	if err := store.Setup("StrongPass#2026!", "127.0.0.1"); err != nil {
		t.Fatalf("Setup: %v", err)
	}

	pw := "secret"
	srv, err := store.CreateServer(vault.ServerMutationInput{
		Name: "App-VPS", Host: "127.0.0.1", Port: 22, Username: "root", AuthType: vault.AuthPassword, Password: &pw,
	}, "127.0.0.1")
	if err != nil {
		t.Fatalf("CreateServer: %v", err)
	}

	mockSite := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/status":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"success":true,"data":{"version":"v0.9.0","system_name":"Demo"}}`))
		case "/admin":
			w.WriteHeader(http.StatusForbidden)
		case "/ADMIN":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("bypassed admin panel"))
		case "/.git/HEAD":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ref: refs/heads/main\n"))
		default:
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ok"))
		}
	}))
	defer mockSite.Close()

	rt := &toggleRoundTripper{base: mockSite.Client().Transport}
	rt.reachable.Store(true)
	httpClient := &http.Client{Transport: rt, Timeout: 5 * time.Second}

	adminAsset, _, err := store.UpsertBusinessAsset(vault.BusinessAssetMutationInput{
		Name:                "Admin Portal",
		Kind:                vault.BusinessKindPrivateAdmin,
		ServerID:            srv.ID,
		SiteURL:             mockSite.URL,
		HealthPath:          "/",
		ProtectedPaths:      []string{"/admin"},
		ActiveMutationProbe: true,
	}, "127.0.0.1")
	if err != nil {
		t.Fatalf("UpsertBusinessAsset admin: %v", err)
	}
	newapiAsset, _, err := store.UpsertBusinessAsset(vault.BusinessAssetMutationInput{
		Name:                "Prod NewAPI",
		Kind:                vault.BusinessKindNewAPI,
		ServerID:            srv.ID,
		ContainerName:       "new-api",
		SiteURL:             mockSite.URL,
		ActiveMutationProbe: true,
	}, "127.0.0.1")
	if err != nil {
		t.Fatalf("UpsertBusinessAsset newapi: %v", err)
	}

	svc := NewService(ServiceConfig{
		Store:           store,
		HTTPClient:      httpClient,
		DisableAutoLoop: true,
		ScriptRunner: func(ctx context.Context, serverID, script string, timeout time.Duration) (string, string, bool, error) {
			if strings.Contains(script, "SNS_NEWAPI_END") {
				return `NOW_UTC=2026-12-11T05:00:00Z
===SEC:DOCKER===
DOCKER_BIN=1
INSPECT=running|0|2026-12-10T00:00:00Z|0|healthy|false|1234|calciumion/new-api:latest|aa11bb22
PORTS=127.0.0.1:3000->3000/tcp
===SEC:LOOPBACK===
LOOP_CODE=200
LOOP_MS=10
LOOP_BODY={"success":true,"data":{"version":"v0.9.0","system_name":"Demo"}}
===SEC:LOGS===
===SEC:PORTS===
===SNS_NEWAPI_END===`, "", true, nil
			}
			return `NOW_UTC=2026-12-11T05:00:00Z
===BIZ_SEC:RUNTIME===
===BIZ_SEC:GATEWAY===
GW_PROXY=nginx
GW_PARSED=1
GW_LINE=proxy_set_header X-Forwarded-For $remote_addr;
===BIZ_SEC:ACCESS_LOG===
===SNS_BIZ_ASSET_END===`, "", true, nil
		},
	})

	for _, tc := range []struct {
		name           string
		assetID        string
		expectedProbe  string
		includePosture bool
	}{
		{"generic_private_admin", adminAsset.ID, "/", true},
		{"newapi_asset", newapiAsset.ID, "/api/status", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// Step 1: Reachable sweep with active mutation produces findings and sets ActiveProbeAt & lastActiveAsset.
			rt.reachable.Store(true)
			rt.resetPaths()
			res1, err := svc.InspectNow(context.Background(), InspectOptions{
				AssetID:               tc.assetID,
				IncludeHostPosture:    tc.includePosture,
				IncludeActiveMutation: true,
			})
			if err != nil || len(res1.AssetSnapshots) != 1 {
				t.Fatalf("reachable InspectNow failed: err=%v snaps=%d", err, len(res1.AssetSnapshots))
			}
			snap1 := res1.AssetSnapshots[0]
			if snap1.GatewayAudit == nil || len(snap1.GatewayAudit.ActiveMutationResults) == 0 {
				t.Fatalf("expected active mutation results on reachable sweep, got %+v", snap1.GatewayAudit)
			}
			if snap1.ActiveProbeAt == nil {
				t.Fatalf("expected ActiveProbeAt to be set on reachable sweep")
			}
			prevProbeAt := *snap1.ActiveProbeAt
			prevMutCount := len(snap1.GatewayAudit.ActiveMutationResults)

			svc.mu.Lock()
			if svc.lastActiveAsset[tc.assetID].IsZero() {
				svc.mu.Unlock()
				t.Fatalf("expected lastActiveAsset to be recorded on reachable sweep")
			}
			// Clear lastActiveAsset to verify unreachable sweep does NOT re-mark it as polled.
			delete(svc.lastActiveAsset, tc.assetID)
			svc.mu.Unlock()

			// Step 2: Site becomes unreachable, sweep runs with IncludeActiveMutation=true.
			time.Sleep(10 * time.Millisecond)
			rt.reachable.Store(false)
			rt.resetPaths()
			res2, err := svc.InspectNow(context.Background(), InspectOptions{
				AssetID:               tc.assetID,
				IncludeHostPosture:    tc.includePosture,
				IncludeActiveMutation: true,
			})
			if err != nil || len(res2.AssetSnapshots) != 1 {
				t.Fatalf("unreachable InspectNow failed: err=%v snaps=%d", err, len(res2.AssetSnapshots))
			}
			paths := rt.resetPaths()
			if len(paths) != 1 {
				t.Fatalf("unreachable sweep must only perform the single site probe and skip RunActiveMutationProbes, got %d requests: %q", len(paths), paths)
			}
			gotPath := paths[0]
			if gotPath == "" {
				gotPath = "/"
			}
			if gotPath != tc.expectedProbe {
				t.Fatalf("unreachable sweep hit unexpected path %q (want %q, all=%q)", gotPath, tc.expectedProbe, paths)
			}
			snap2 := res2.AssetSnapshots[0]
			if snap2.GatewayAudit == nil || len(snap2.GatewayAudit.ActiveMutationResults) != prevMutCount {
				t.Fatalf("expected carried ActiveMutationResults (%d), got %+v", prevMutCount, snap2.GatewayAudit)
			}
			if snap2.ActiveProbeAt == nil || !snap2.ActiveProbeAt.Equal(prevProbeAt) {
				t.Fatalf("expected ActiveProbeAt preserved (%v), got %v", prevProbeAt, snap2.ActiveProbeAt)
			}
			svc.mu.Lock()
			lastAct := svc.lastActiveAsset[tc.assetID]
			svc.mu.Unlock()
			if !lastAct.IsZero() {
				t.Fatalf("expected lastActiveAsset NOT marked polled when site is unreachable, got %v", lastAct)
			}
			// Verify biz_gateway_bypass_risk stayed firing (not falsely auto-resolved).
			foundFiringBypass := false
			foundFiringAdmin := false
			for _, ev := range store.GetBusinessRuntimeState().Events {
				if ev.AssetID == tc.assetID && ev.RuleKind == "biz_gateway_bypass_risk" && ev.Status == vault.AlertStatusFiring {
					foundFiringBypass = true
				}
				if ev.AssetID == tc.assetID && ev.RuleKind == "biz_private_admin_exposed" && ev.Status == vault.AlertStatusFiring {
					foundFiringAdmin = true
				}
			}
			if !foundFiringBypass {
				t.Fatalf("expected biz_gateway_bypass_risk to remain firing while site is unreachable")
			}
			if tc.assetID == adminAsset.ID && !foundFiringAdmin {
				t.Fatalf("expected biz_private_admin_exposed to remain firing during transient site outage (not falsely auto-resolved)")
			}
		})
	}

	// Also verify carrySlowTierSnapshot preserves site-level slow posture (OriginDirect, WeakTLS, HTTP80, 0-RTT)
	// when includePosture=true and the site is temporarily unreachable, so Chain 4 does not flap.
	cdnAsset := vault.BusinessAsset{ID: "biz-cdn", BehindCDN: true, CDNProvider: "cloudflare"}
	prevCDNSnap := &vault.BusinessAssetSnapshot{
		AssetID:      cdnAsset.ID,
		DefenseScore: 40,
		ThreatLevel:  vault.BusinessThreatCritical,
		Site: vault.BusinessSiteProbeStatus{
			Configured:          true,
			Reachable:           true,
			OriginDirect:        &vault.OriginDirectResult{Checked: true, DirectBypass: true, StatusCode: 200, Detail: "direct bypass"},
			WeakTLSDetected:     true,
			WeakTLSDetail:       "TLS 1.0",
			HTTP80CleartextOpen: true,
			EarlyData0RTT:       true,
		},
	}
	curUnreachSnap := &vault.BusinessAssetSnapshot{
		AssetID:      cdnAsset.ID,
		DefenseScore: 80,
		ThreatLevel:  vault.BusinessThreatElevated,
		Site: vault.BusinessSiteProbeStatus{
			Configured: true,
			Reachable:  false,
			Error:      "connection refused",
		},
	}
	carrySlowTierSnapshot(curUnreachSnap, prevCDNSnap, cdnAsset, true, true, false)
	if curUnreachSnap.Site.OriginDirect == nil || !curUnreachSnap.Site.OriginDirect.DirectBypass {
		t.Fatalf("expected OriginDirect bypass carried forward when includePosture=true and site unreachable, got %+v", curUnreachSnap.Site.OriginDirect)
	}
	if !curUnreachSnap.Site.WeakTLSDetected || !curUnreachSnap.Site.HTTP80CleartextOpen || !curUnreachSnap.Site.EarlyData0RTT {
		t.Fatalf("expected site slow-tier posture flags preserved on unreachable posture sweep, got %+v", curUnreachSnap.Site)
	}
}

func TestDisableBusinessAssetResolvesEventsChainsAndAlerts(t *testing.T) {
	store, err := vault.NewStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	defer store.Close()
	if err := store.Setup("StrongPass#2026!", "127.0.0.1"); err != nil {
		t.Fatalf("Setup: %v", err)
	}

	pw := "secret"
	srv, err := store.CreateServer(vault.ServerMutationInput{
		Name: "Biz-VPS", Host: "10.0.0.10", Port: 22, Username: "root", AuthType: vault.AuthPassword, Password: &pw,
	}, "127.0.0.1")
	if err != nil {
		t.Fatalf("CreateServer: %v", err)
	}

	// Verify NormalizeBusinessAsset normalizes ""/"none" -> "cloudflare" when BehindCDN=true,
	// while preserving explicit "auto" ("自动 / 其他") so UI selection round-trips cleanly.
	normCDN := vault.NormalizeBusinessAsset(vault.BusinessAsset{BehindCDN: true, CDNProvider: "none"})
	if normCDN.CDNProvider != "cloudflare" {
		t.Fatalf("expected BehindCDN=true + CDNProvider=none to normalize to cloudflare, got %q", normCDN.CDNProvider)
	}
	normAutoCDN := vault.NormalizeBusinessAsset(vault.BusinessAsset{BehindCDN: true, CDNProvider: "auto"})
	if normAutoCDN.CDNProvider != "auto" {
		t.Fatalf("expected BehindCDN=true + CDNProvider=auto to preserve auto, got %q", normAutoCDN.CDNProvider)
	}

	assetA, _, err := store.UpsertBusinessAsset(vault.BusinessAssetMutationInput{
		Name:     "Asset-A",
		Kind:     vault.BusinessKindWebAPI,
		ServerID: srv.ID,
		SiteURL:  "https://a.example.com",
	}, "127.0.0.1")
	if err != nil {
		t.Fatalf("UpsertBusinessAsset A: %v", err)
	}
	assetB, _, err := store.UpsertBusinessAsset(vault.BusinessAssetMutationInput{
		Name:     "Asset-B",
		Kind:     vault.BusinessKindWebAPI,
		ServerID: srv.ID,
		SiteURL:  "https://b.example.com",
	}, "127.0.0.1")
	if err != nil {
		t.Fatalf("UpsertBusinessAsset B: %v", err)
	}

	now := time.Now().UTC()
	_, _, _ = store.RecordBusinessAssetSweep(
		&vault.BusinessAssetSnapshot{
			AssetID: assetA.ID, AssetName: assetA.Name, ServerID: srv.ID, CollectedAt: now,
			FaultDomain: vault.BusinessFaultProxyOrNetwork, ThreatLevel: vault.BusinessThreatCritical, DefenseScore: 20,
			WindowAttackHits: 99,
			TopAttackers:     []vault.NewAPIAttackerStat{{IP: "198.51.100.99", AttackHits: 99, TotalHits: 99, MaxSeverity: vault.SeverityCritical}},
		},
		nil, vault.NewAPILogCursor{},
		[]vault.BusinessSecurityEvent{
			{
				DedupKey: "biz|" + assetA.ID + "|biz_site_down",
				Scope:    "business", AssetID: assetA.ID, AssetName: assetA.Name, ServerID: srv.ID,
				RuleKind: "biz_site_down", RuleName: "Site Down", Severity: vault.SeverityCritical,
				Status: vault.AlertStatusFiring, Title: "Asset A Down",
			},
		}, nil,
	)
	// Also seed a legacy newapi|<assetA>| alert in AlertCenter to verify it gets resolved too.
	_, _, _ = store.RecordNewAPIInspection(
		&vault.NewAPIInstanceSnapshot{InstanceID: assetA.ID, InstanceName: assetA.Name, ServerID: srv.ID, CollectedAt: now},
		vault.NewAPISamplePoint{Timestamp: now}, vault.NewAPILogCursor{},
		[]vault.NewAPISecurityEvent{
			{
				DedupKey:   "newapi|" + assetA.ID + "|newapi_site_down",
				InstanceID: assetA.ID, InstanceName: assetA.Name, ServerID: srv.ID,
				RuleKind: "newapi_site_down", RuleName: "Legacy Down", Severity: vault.SeverityCritical,
				Status: vault.AlertStatusFiring, Title: "Legacy Asset A Down",
			},
		}, nil,
	)
	_, _, _ = store.RecordBusinessAssetSweep(
		&vault.BusinessAssetSnapshot{
			AssetID: assetB.ID, AssetName: assetB.Name, ServerID: srv.ID, CollectedAt: now,
			FaultDomain: vault.BusinessFaultHealthy, ThreatLevel: vault.BusinessThreatSafe, DefenseScore: 100,
		},
		nil, vault.NewAPILogCursor{},
		[]vault.BusinessSecurityEvent{
			{
				DedupKey: "biz|" + assetB.ID + "|biz_site_down",
				Scope:    "business", AssetID: assetB.ID, AssetName: assetB.Name, ServerID: srv.ID,
				RuleKind: "biz_site_down", RuleName: "Site Down", Severity: vault.SeverityCritical,
				Status: vault.AlertStatusFiring, Title: "Asset B Down",
			},
		}, nil,
	)
	_, _, _ = store.RecordAttackChains([]vault.AttackChainFinding{
		{
			ID: "chain-shared-ab", ChainType: "gateway_bypass_admin", Title: "Shared Chain A+B",
			Severity: vault.SeverityCritical, ServerIDs: []string{srv.ID}, AssetIDs: []string{assetB.ID, assetA.ID},
		},
		{
			ID: "chain-only-b", ChainType: "gateway_bypass_admin", Title: "Only Chain B",
			Severity: vault.SeverityWarning, ServerIDs: []string{srv.ID}, AssetIDs: []string{assetB.ID},
		},
	}, []vault.BusinessSecurityEvent{
		{
			DedupKey: "bizchain|chain-shared-ab", Scope: "attack_chain", AssetID: assetB.ID, ServerID: srv.ID,
			RuleKind: "biz_attack_chain_detected", RuleName: "Attack Chain", Severity: vault.SeverityCritical,
			Status: vault.AlertStatusFiring, Title: "Shared Chain A+B",
		},
		{
			DedupKey: "bizchain|chain-only-b", Scope: "attack_chain", AssetID: assetB.ID, ServerID: srv.ID,
			RuleKind: "biz_attack_chain_detected", RuleName: "Attack Chain", Severity: vault.SeverityWarning,
			Status: vault.AlertStatusFiring, Title: "Only Chain B",
		},
		// Orphaned chain event referencing assetA via AssetID even though AttackChains list doesn't contain it.
		{
			DedupKey: "bizchain|chain-orphan-a", Scope: "attack_chain", AssetID: assetA.ID, ServerID: srv.ID,
			RuleKind: "biz_attack_chain_detected", RuleName: "Attack Chain", Severity: vault.SeverityWarning,
			Status: vault.AlertStatusFiring, Title: "Orphan Chain A",
		},
	}, now)

	// Immediately after RecordAttackChains, assetB.ActiveEventCount must already reflect 3 (biz_site_down + 2 chains).
	if preRT := store.GetBusinessRuntimeState(); preRT.AssetSnapshots[assetB.ID] == nil || preRT.AssetSnapshots[assetB.ID].ActiveEventCount != 3 {
		t.Fatalf("expected assetB ActiveEventCount=3 immediately after RecordAttackChains, got %+v", preRT.AssetSnapshots[assetB.ID])
	}

	// Disable assetA via UpsertBusinessAsset
	disabled := false
	savedA, _, err := store.UpsertBusinessAsset(vault.BusinessAssetMutationInput{
		ID:       assetA.ID,
		Name:     assetA.Name,
		Kind:     assetA.Kind,
		Enabled:  &disabled,
		ServerID: srv.ID,
		SiteURL:  assetA.SiteURL,
	}, "127.0.0.1")
	if err != nil {
		t.Fatalf("UpsertBusinessAsset disable: %v", err)
	}
	if savedA.Enabled {
		t.Fatalf("expected assetA to be disabled")
	}

	rt := store.GetBusinessRuntimeState()
	if rt.AssetSnapshots[assetA.ID] == nil || rt.AssetSnapshots[assetA.ID].ActiveEventCount != 0 {
		t.Fatalf("expected disabled assetA ActiveEventCount=0, got %+v", rt.AssetSnapshots[assetA.ID])
	}
	// AssetB had biz_site_down + chain-only-b remaining (chain-shared-ab resolved) => 2 active events.
	if rt.AssetSnapshots[assetB.ID] == nil || rt.AssetSnapshots[assetB.ID].ActiveEventCount != 2 {
		t.Fatalf("expected assetB ActiveEventCount recomputed to 2, got %+v", rt.AssetSnapshots[assetB.ID])
	}
	if len(rt.AttackChains) != 1 || rt.AttackChains[0].ID != "chain-only-b" {
		t.Fatalf("expected only chain-only-b to remain, got %+v", rt.AttackChains)
	}
	for _, ev := range rt.Events {
		if (ev.AssetID == assetA.ID || ev.DedupKey == "bizchain|chain-shared-ab" || ev.DedupKey == "bizchain|chain-orphan-a") && ev.Status != vault.AlertStatusResolved {
			t.Fatalf("expected disabled asset / pruned chain event resolved, got %+v", ev)
		}
		if (ev.DedupKey == "biz|"+assetB.ID+"|biz_site_down" || ev.DedupKey == "bizchain|chain-only-b") && ev.Status != vault.AlertStatusFiring {
			t.Fatalf("expected unrelated assetB event/chain to remain firing, got %+v", ev)
		}
	}

	firingAlerts, err := store.ListMonitorAlerts("firing", "", 100)
	if err != nil {
		t.Fatalf("ListMonitorAlerts: %v", err)
	}
	for _, al := range firingAlerts {
		if strings.HasPrefix(al.DedupKey, "biz|"+assetA.ID+"|") ||
			strings.HasPrefix(al.DedupKey, "newapi|"+assetA.ID+"|") ||
			al.DedupKey == "bizchain|chain-shared-ab" ||
			al.DedupKey == "bizchain|chain-orphan-a" {
			t.Fatalf("expected AlertCenter alert for disabled asset/chain to be resolved, still firing: %+v", al)
		}
	}
	hasBAlert := false
	for _, al := range firingAlerts {
		if al.DedupKey == "biz|"+assetB.ID+"|biz_site_down" {
			hasBAlert = true
		}
	}
	if !hasBAlert {
		t.Fatalf("expected unrelated assetB AlertCenter alert to remain firing")
	}

	// BuildOverview must exclude disabled assetA's frozen historical snapshot from active KPIs & TopAttackers.
	svc := NewService(ServiceConfig{Store: store, DisableAutoLoop: true})
	ov, err := svc.BuildOverview()
	if err != nil {
		t.Fatalf("BuildOverview: %v", err)
	}
	if ov.KPI.TotalAssets != 2 || ov.KPI.EnabledAssets != 1 || ov.KPI.HealthyAssets != 1 || ov.KPI.AbnormalAssets != 0 {
		t.Fatalf("unexpected overview asset KPIs with disabled abnormal assetA: %+v", ov.KPI)
	}
	if ov.KPI.AvgDefenseScore != 100 || ov.KPI.WindowAttackHits != 0 || len(ov.TopAttackers) != 0 {
		t.Fatalf("expected disabled assetA frozen score/attackers excluded from overview KPI, got score=%d hits=%d attackers=%+v",
			ov.KPI.AvgDefenseScore, ov.KPI.WindowAttackHits, ov.TopAttackers)
	}

	// Clearing remaining attack chains via RecordAttackChains must immediately decrement assetB.ActiveEventCount from 2 -> 1.
	_, _, _ = store.RecordAttackChains(nil, nil, now.Add(time.Second))
	if postRT := store.GetBusinessRuntimeState(); postRT.AssetSnapshots[assetB.ID] == nil || postRT.AssetSnapshots[assetB.ID].ActiveEventCount != 1 {
		t.Fatalf("expected assetB ActiveEventCount=1 after RecordAttackChains resolved chain-only-b, got %+v", postRT.AssetSnapshots[assetB.ID])
	}
}

func TestHostActiveIssueCountRecomputedOnResolve(t *testing.T) {
	store, err := vault.NewStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	defer store.Close()
	if err := store.Setup("StrongPass#2026!", "127.0.0.1"); err != nil {
		t.Fatalf("Setup: %v", err)
	}

	pw := "secret"
	srv, err := store.CreateServer(vault.ServerMutationInput{
		Name: "Host-Redline", Host: "10.0.0.20", Port: 22, Username: "root", AuthType: vault.AuthPassword, Password: &pw,
	}, "127.0.0.1")
	if err != nil {
		t.Fatalf("CreateServer: %v", err)
	}
	svc := NewService(ServiceConfig{Store: store, DisableAutoLoop: true})

	now := time.Now().UTC()
	hostSnap := &vault.HostDefenseSnapshot{
		ServerID:         srv.ID,
		ServerName:       srv.Name,
		ServerHost:       srv.Host,
		CollectedAt:      now,
		Reachable:        true,
		DefenseScore:     40,
		ActiveIssueCount: 99, // intentionally wrong to verify RecordHostDefenseSweep reconciles it to 3
	}
	hostEvents := []vault.BusinessSecurityEvent{
		{
			DedupKey: "bizhost|" + srv.ID + "|biz_sshd_effective_weak",
			Scope:    "host", ServerID: srv.ID, ServerName: srv.Name,
			RuleKind: "biz_sshd_effective_weak", RuleName: "Weak SSHD",
			Severity: vault.SeverityWarning, Status: vault.AlertStatusFiring, Title: "Weak SSHD",
		},
		{
			DedupKey: "bizhost|" + srv.ID + "|biz_privilege_inversion",
			Scope:    "host", ServerID: srv.ID, ServerName: srv.Name,
			RuleKind: "biz_privilege_inversion", RuleName: "Privilege Inversion",
			Severity: vault.SeverityCritical, Status: vault.AlertStatusFiring, Title: "Privilege Inversion",
		},
		{
			DedupKey: "bizhost|" + srv.ID + "|biz_443_blackhole_missing",
			Scope:    "host", ServerID: srv.ID, ServerName: srv.Name,
			RuleKind: "biz_443_blackhole_missing", RuleName: "443 Blackhole",
			Severity: vault.SeverityWarning, Status: vault.AlertStatusFiring, Title: "443 Blackhole",
		},
	}
	if _, _, err := store.RecordHostDefenseSweep(hostSnap, hostEvents, nil); err != nil {
		t.Fatalf("RecordHostDefenseSweep: %v", err)
	}

	assertHostCount := func(want int, step string) {
		t.Helper()
		rt := store.GetBusinessRuntimeState()
		hs := rt.HostSnapshots[srv.ID]
		if hs == nil || hs.ActiveIssueCount != want {
			t.Fatalf("%s: expected HostSnapshots[%s].ActiveIssueCount=%d, got %+v", step, srv.ID, want, hs)
		}
		ov, err := svc.BuildOverview()
		if err != nil {
			t.Fatalf("%s: BuildOverview: %v", step, err)
		}
		if ov.KPI.HostRedlineFindings != want {
			t.Fatalf("%s: expected KPI.HostRedlineFindings=%d, got %d", step, want, ov.KPI.HostRedlineFindings)
		}
	}
	assertHostCount(3, "initial")

	// Path 1: Disabling a host rule via UpdateBusinessSettings
	cfg, _ := store.GetBusinessSettings()
	for i := range cfg.Rules {
		if cfg.Rules[i].Kind == "biz_sshd_effective_weak" {
			cfg.Rules[i].Enabled = false
		}
	}
	if _, err := store.UpdateBusinessSettings(vault.BusinessSettingsUpdateInput{Rules: &cfg.Rules}, "127.0.0.1"); err != nil {
		t.Fatalf("UpdateBusinessSettings: %v", err)
	}
	assertHostCount(2, "after disabling biz_sshd_effective_weak")

	// Path 2: Resolving a host event via UpdateBusinessEventStatus
	var privEvID string
	for _, ev := range store.GetBusinessRuntimeState().Events {
		if ev.RuleKind == "biz_privilege_inversion" && ev.Status == vault.AlertStatusFiring {
			privEvID = ev.ID
			break
		}
	}
	if privEvID == "" {
		t.Fatalf("missing biz_privilege_inversion event")
	}
	if err := store.UpdateBusinessEventStatus(privEvID, vault.AlertStatusResolved, "127.0.0.1"); err != nil {
		t.Fatalf("UpdateBusinessEventStatus: %v", err)
	}
	assertHostCount(1, "after UpdateBusinessEventStatus")

	// Path 3: Resolving the mirrored host alert in AlertCenter (mirrorAlertStatusToBusinessLocked)
	var bhAlertID string
	alerts, _ := store.ListMonitorAlerts("firing", "", 100)
	for _, al := range alerts {
		if al.DedupKey == "bizhost|"+srv.ID+"|biz_443_blackhole_missing" {
			bhAlertID = al.ID
			break
		}
	}
	if bhAlertID == "" {
		t.Fatalf("missing mirrored AlertCenter alert for biz_443_blackhole_missing")
	}
	if _, err := store.ResolveMonitorAlert(bhAlertID, "127.0.0.1"); err != nil {
		t.Fatalf("ResolveMonitorAlert: %v", err)
	}
	assertHostCount(0, "after ResolveMonitorAlert mirror")
}

func TestNewAPI_AutoDiscoveryPrefill_MergeUpgrade_SilentBackfill_And_FPFixes(t *testing.T) {
	store, err := vault.NewStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	defer store.Close()
	if err := store.Setup("StrongPass#2026!", "127.0.0.1"); err != nil {
		t.Fatalf("Setup: %v", err)
	}
	pw := "secret"
	srv, err := store.CreateServer(vault.ServerMutationInput{
		Name: "AI-Node-1", Host: "198.51.100.42", Port: 22, Username: "root", AuthType: vault.AuthPassword, Password: &pw,
	}, "127.0.0.1")
	if err != nil {
		t.Fatalf("CreateServer: %v", err)
	}
	now := time.Now().UTC()

	// 1. ParseFullStackDiscoveryOutput: custom host port (13000->3000) + arbitrary domain (chat.mycorp.example.com) via Nginx upstream & Caddy
	discOut := `===BIZ_DISC_START===
CTR=aa11bb22|new-api-main|calciumion/new-api:latest|running|Up 4d|127.0.0.1:13000->3000/tcp
CTR=cc33dd44|new-api-caddy|calciumion/new-api:latest|running|Up 2d|127.0.0.1:13001->3000/tcp
CTR=ee55ff66|new-api-addr|calciumion/new-api:latest|running|Up 1d|127.0.0.1:13002->3000/tcp
CTR_API=new-api-addr|http://127.0.0.1:13002/api/status|v0.9.5|Relay3|https://relay3.example.com
UPSTREAM=my_newapi_up|127.0.0.1:13000
VHOST=/www/server/panel/vhost/nginx/chat.mycorp.example.com.conf|chat.mycorp.example.com|1|http://my_newapi_up||/www/wwwlogs/chat.mycorp.example.com.log
CADDY_SITE=/etc/caddy/Caddyfile|studio.mycorp.example.com|127.0.0.1:13001
===BIZ_DISC_END===`

	cands := ParseFullStackDiscoveryOutput(*srv, discOut, now)
	if len(cands) != 3 {
		t.Fatalf("expected 3 enriched NewAPI candidates with zero duplicate web_api entries, got %d: %+v", len(cands), cands)
	}
	byCtr := make(map[string]vault.BusinessDiscoveredCandidate, len(cands))
	for _, c := range cands {
		if c.Kind != vault.BusinessKindNewAPI {
			t.Fatalf("unexpected non-newapi duplicate candidate: %+v", c)
		}
		byCtr[c.ContainerName] = c
	}

	cMain := byCtr["new-api-main"]
	if cMain.DetectedPort != 13000 || cMain.InferredLoopbackURL != "http://127.0.0.1:13000/api/status" ||
		cMain.InferredSiteURL != "https://chat.mycorp.example.com" || cMain.InferredProxy != "bt" ||
		cMain.InferredLogPath != "/www/wwwlogs/chat.mycorp.example.com.log" {
		t.Fatalf("unexpected enriched new-api-main candidate: %+v", cMain)
	}
	cCaddy := byCtr["new-api-caddy"]
	if cCaddy.DetectedPort != 13001 || cCaddy.InferredLoopbackURL != "http://127.0.0.1:13001/api/status" ||
		cCaddy.InferredSiteURL != "https://studio.mycorp.example.com" || cCaddy.InferredProxy != "caddy" {
		t.Fatalf("unexpected enriched new-api-caddy candidate: %+v", cCaddy)
	}
	cAddr := byCtr["new-api-addr"]
	if cAddr.DetectedPort != 13002 || cAddr.InferredLoopbackURL != "http://127.0.0.1:13002/api/status" ||
		cAddr.InferredSiteURL != "https://relay3.example.com" {
		t.Fatalf("unexpected server_address fallback candidate: %+v", cAddr)
	}

	// 2. SetBusinessDiscoveries MUST merge richer active candidate into earlier barebones passive candidate (not discard active!)
	barePassive := vault.BusinessDiscoveredCandidate{
		Key:                 vault.BusinessDiscoveryKey(srv.ID, vault.BusinessKindNewAPI, "new-api-main"),
		Kind:                vault.BusinessKindNewAPI,
		SuggestedGroup:      vault.SensitivityCore,
		Name:                "AI-Node-1 · new-api-main",
		ServerID:            srv.ID,
		ServerName:          srv.Name,
		ServerHost:          srv.Host,
		ContainerName:       "new-api-main",
		DetectedPort:        3000,
		InferredLoopbackURL: "http://127.0.0.1:3000/api/status",
		Confidence:          "high",
		DiscoveredAt:        now.Add(-1 * time.Minute),
	}
	store.SetBusinessDiscoveries([]vault.BusinessDiscoveredCandidate{barePassive, cMain}, "")
	storedDisc := store.GetBusinessRuntimeState().Discoveries
	if len(storedDisc) != 1 || storedDisc[0].InferredSiteURL != "https://chat.mycorp.example.com" ||
		storedDisc[0].InferredLoopbackURL != "http://127.0.0.1:13000/api/status" || storedDisc[0].DetectedPort != 13000 {
		t.Fatalf("expected active discovery to upgrade barebones passive candidate, got %+v", storedDisc)
	}

	// 3. Silent automatic backfill: monitored NewAPI with empty SiteURL/LoopbackURL gets backfilled on RunDiscoveryNow,
	//    while manual config on another NewAPI asset is NEVER overwritten!
	emptyAsset, _, err := store.UpsertBusinessAsset(vault.BusinessAssetMutationInput{
		Name:          "Main NewAPI",
		Kind:          vault.BusinessKindNewAPI,
		ServerID:      srv.ID,
		ContainerName: "new-api-main",
	}, "127.0.0.1")
	if err != nil {
		t.Fatalf("UpsertBusinessAsset emptyAsset: %v", err)
	}
	manualAsset, _, err := store.UpsertBusinessAsset(vault.BusinessAssetMutationInput{
		Name:          "Manual Caddy NewAPI",
		Kind:          vault.BusinessKindNewAPI,
		ServerID:      srv.ID,
		ContainerName: "new-api-caddy",
		SiteURL:       "https://custom-manual.example.com",
		LoopbackURL:   "http://127.0.0.1:19999", // bare URL -> must normalize to /api/status and NOT be overwritten!
	}, "127.0.0.1")
	if err != nil {
		t.Fatalf("UpsertBusinessAsset manualAsset: %v", err)
	}
	if manualAsset.LoopbackURL != "http://127.0.0.1:19999/api/status" {
		t.Fatalf("expected bare LoopbackURL normalized to /api/status on save, got %q", manualAsset.LoopbackURL)
	}

	svc := NewService(ServiceConfig{
		Store:           store,
		DisableAutoLoop: true,
		ScriptRunner: func(ctx context.Context, serverID, script string, timeout time.Duration) (string, string, bool, error) {
			return discOut, "", true, nil
		},
	})
	defer svc.Close()

	if _, err := svc.RunDiscoveryNow(context.Background(), []string{srv.ID}); err != nil {
		t.Fatalf("RunDiscoveryNow: %v", err)
	}
	cfgAfter, _ := store.GetBusinessSettings()
	var gotEmpty, gotManual vault.BusinessAsset
	for _, a := range cfgAfter.Assets {
		if a.ID == emptyAsset.ID {
			gotEmpty = a
		} else if a.ID == manualAsset.ID {
			gotManual = a
		}
	}
	if gotEmpty.SiteURL != "https://chat.mycorp.example.com" ||
		gotEmpty.LoopbackURL != "http://127.0.0.1:13000/api/status" ||
		gotEmpty.ContainerPort != 13000 ||
		gotEmpty.ReverseProxyType != "bt" ||
		gotEmpty.AccessLogPath != "/www/wwwlogs/chat.mycorp.example.com.log" {
		t.Fatalf("expected empty NewAPI asset silently backfilled by discovery, got %+v", gotEmpty)
	}
	if gotManual.SiteURL != "https://custom-manual.example.com" ||
		gotManual.LoopbackURL != "http://127.0.0.1:19999/api/status" {
		t.Fatalf("silent backfill must NEVER overwrite manual SiteURL/LoopbackURL, got %+v", gotManual)
	}

	// 4. Pure NewAPI Nginx gateway config without literal .git/.env deny rule must NOT statically flag SensitivePathsUnblocked
	gw, _ := ParseAndEvaluateGatewaySection(gotEmpty, `===BIZ_SEC:GATEWAY===
GW_PROXY=nginx
GW_PARSED=1
GW_LINE=server {
GW_LINE=  listen 443 ssl;
GW_LINE=  server_name chat.mycorp.example.com;
GW_LINE=  proxy_set_header X-Forwarded-For $remote_addr;
GW_LINE=}
`, nil)
	if gw == nil || len(gw.SensitivePathsUnblocked) != 0 {
		t.Fatalf("expected pure reverse-proxied NewAPI container not to statically fail .git/.env check, got %+v", gw)
	}

	// 5. Generic web_api log analysis ignores LLM inference /v1 & /v1beta 429/502 traffic for biz_log_cc_or_5xx
	webAsset := vault.BusinessAsset{
		ID:            "web-llm",
		Name:          "Generic AI Proxy",
		Kind:          vault.BusinessKindWebAPI,
		CCIgnorePaths: []string{"/custom-ai"},
	}
	var llmLogLines []string
	for i := 0; i < 40; i++ {
		llmLogLines = append(llmLogLines,
			`203.0.113.50 - - [14/Dec/2026:10:00:01 +0000] "POST /v1/chat/completions HTTP/1.1" 429 64 "-" "cursor"`,
			`203.0.113.50 - - [14/Dec/2026:10:00:02 +0000] "POST /v1beta/models/gemini:generateContent HTTP/1.1" 502 64 "-" "sdk"`,
			`203.0.113.50 - - [14/Dec/2026:10:00:03 +0000] "POST /custom-ai/chat HTTP/1.1" 429 64 "-" "sdk"`,
		)
	}
	webSnap := &vault.BusinessAssetSnapshot{AssetID: webAsset.ID}
	var firedWebRules []string
	analyzeGenericAccessLogs(webSnap, llmLogLines, map[string]vault.BusinessRule{}, webAsset, vault.DefaultBusinessSettings(),
		func(ruleKind, cat string, sev vault.AlertSeverity, title, summary, metric, thresh, dataSrc, layer, choke, hint string, ips, paths []string, ports []int, samples []string, hits int) {
			firedWebRules = append(firedWebRules, ruleKind)
		}, now)
	if len(firedWebRules) != 0 {
		t.Fatalf("expected ZERO biz_log_cc_or_5xx false positives on web_api LLM paths, got %v", firedWebRules)
	}
}
