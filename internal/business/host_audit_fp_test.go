package business

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/icaruszezen/ServerNeedSafe/internal/vault"
)

func TestHostScripts_POSIXSyntaxAndZshCompat(t *testing.T) {
	scripts := map[string]string{
		"BuildHostDefenseScript(explicit)": BuildHostDefenseScript([]string{"/var/www/app"}, false),
		"BuildHostDefenseScript(auto)":     BuildHostDefenseScript(nil, false),
		"BuildHostDefenseScript(skip)":     BuildHostDefenseScript(nil, true),
		"BuildFullStackDiscoveryScript":    BuildFullStackDiscoveryScript(),
		"BuildGenericAssetInspectionScript": BuildGenericAssetInspectionScript(vault.BusinessAsset{
			ID:        "a1",
			Name:      "web1",
			Kind:      vault.BusinessKindCMSEdge,
			WebRoot:   "/var/www/wp",
			Domains:   []string{"blog.example.com"},
			ServerID:  "srv1",
			Enabled:   true,
		}, vault.NewAPILogCursor{}, 500, true, false),
		"BuildGenericAssetInspectionScript(tunnel)": BuildGenericAssetInspectionScript(vault.BusinessAsset{
			ID:       "a2",
			Name:     "frp1",
			Kind:     vault.BusinessKindTunnelMesh,
			ServerID: "srv1",
			Enabled:  true,
		}, vault.NewAPILogCursor{}, 500, true, false),
		"BuildBackupAuditScript": BuildBackupAuditScript(vault.BusinessBackupTarget{
			ID:          "b1",
			BackupDir:   "/var/backups/db",
			FilePattern: "*.sql.gz",
		}),
		"BuildPeerTunnelClientScript": BuildPeerTunnelClientScript("/etc/frp/frpc.toml"),
	}
	if portProbeScript, ok := buildPublicPortProbeScript("198.51.100.10", []int{888, 20221, 39100}); ok {
		scripts["buildPublicPortProbeScript"] = portProbeScript
	} else {
		t.Fatalf("buildPublicPortProbeScript returned ok=false for valid inputs")
	}

	const zshPrelude = `[ -n "${ZSH_VERSION:-}" ] && emulate -L sh 2>/dev/null || true`
	for name, sc := range scripts {
		if !strings.HasPrefix(sc, zshPrelude) {
			t.Errorf("%s missing zsh emulate -L sh prelude", name)
		}
	}

	if shPath, err := exec.LookPath("sh"); err == nil {
		for name, sc := range scripts {
			cmd := exec.Command(shPath, "-n")
			cmd.Stdin = strings.NewReader(sc)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Errorf("%s failed sh -n syntax check: %v\n%s", name, err, string(out))
			}
		}
	}
	if bashPath, err := exec.LookPath("bash"); err == nil {
		for name, sc := range scripts {
			cmd := exec.Command(bashPath, "-n")
			cmd.Stdin = strings.NewReader(sc)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Errorf("%s failed bash -n syntax check: %v\n%s", name, err, string(out))
			}
		}
	}
}

func TestHostAudit_UFWAndNFTRestrictedRules(t *testing.T) {
	ufwCases := []struct {
		rule      string
		wantPorts []int
		wantScope string
	}{
		{"15432/tcp                  ALLOW       147.135.38.214", []int{15432}, "restricted"},
		{"15432/tcp                  ALLOW IN    100.96.0.0/24              # tailscale db", []int{15432}, "restricted"},
		{"20221/tcp on tailscale0    ALLOW       Anywhere", []int{20221}, "restricted"},
		{"20221/tcp on tailscale0 (v6) ALLOW     Anywhere (v6)", []int{20221}, "restricted"},
		{"22/tcp                     ALLOW       Anywhere", []int{22}, "allow"},
		{"22/tcp (v6)                ALLOW       Anywhere (v6)", []int{22}, "allow"},
		{"22/tcp                     LIMIT       Anywhere", []int{22}, "allow"},
		{"80/tcp                     ALLOW OUT   Anywhere", nil, ""},
		{"3389/tcp                   DENY        Anywhere", nil, ""},
		{"8000:8002/tcp              ALLOW       10.0.0.5", []int{8000, 8001, 8002}, "restricted"},
		{"OpenSSH                    ALLOW       203.0.113.10", []int{22}, "restricted"},
		{"Anywhere on tailscale0     ALLOW       Anywhere", nil, ""},
	}
	for _, tc := range ufwCases {
		gotPorts, gotScope := parseUFWRule(tc.rule)
		if gotScope != tc.wantScope || !slices.Equal(gotPorts, tc.wantPorts) {
			t.Errorf("parseUFWRule(%q) = (%v, %q), want (%v, %q)", tc.rule, gotPorts, gotScope, tc.wantPorts, tc.wantScope)
		}
	}

	// End-to-end UFW restricted vs Docker NAT bypass vs open probe
	stdout := `===BIZ_HOST:LISTEN===
LP=tcp|0.0.0.0:22|users:(("sshd",pid=100,fd=3))
LP=tcp|0.0.0.0:15432|users:(("postgres",pid=200,fd=4))
LP=tcp|0.0.0.0:20221|users:(("panel",pid=201,fd=4))
LP=tcp|0.0.0.0:5432|users:(("postgres",pid=202,fd=4))
LP=tcp|0.0.0.0:6379|users:(("docker-proxy",pid=203,fd=4))
===BIZ_HOST:FIREWALL===
FW_BACKEND=ufw
FW_RULE=22/tcp ALLOW Anywhere
FW_RULE=15432/tcp ALLOW 147.135.38.214
FW_RULE=20221/tcp on tailscale0 ALLOW Anywhere
FW_RULE=5432/tcp ALLOW 147.135.38.214
FW_RULE=6379/tcp ALLOW 10.0.0.5
DOCKER_NAT=-A DOCKER ! -i docker0 -p tcp -m tcp --dport 6379 -j DNAT --to-destination 172.17.0.2:6379
===BIZ_HOST:DOCKER===
DOCKER_BIN=1
DPS=abc123|redis-pub|redis:7|0.0.0.0:6379->6379/tcp
===SNS_BIZ_HOST_END===`

	raw := ParseHostDefenseOutput(stdout)
	if !raw.FirewallAllowsPorts[22] {
		t.Fatalf("expected port 22 in FirewallAllowsPorts")
	}
	for _, p := range []int{15432, 20221, 5432, 6379} {
		if raw.FirewallAllowsPorts[p] {
			t.Errorf("port %d should NOT be in unrestricted FirewallAllowsPorts", p)
		}
		if !raw.FirewallRestrictedPorts[p] {
			t.Errorf("port %d expected in FirewallRestrictedPorts", p)
		}
	}

	srv := vault.ServerView{ID: "srv-pub", Name: "pub-node", Host: "45.151.148.133", Port: 22}
	probe := map[int]string{
		22:    "open",
		15432: "closed",
		20221: "unchecked",
		5432:  "closed",
		6379:  "closed",
	}
	snap, events := BuildHostDefenseSnapshot(srv, raw, vault.HostBlackhole443Result{Status: "unchecked"}, probe, "remote:probe-1", nil, 120, time.Now().UTC())

	byPort := make(map[int]vault.NetworkBoundaryEntry)
	for _, nb := range snap.NetworkBoundary {
		byPort[nb.Port] = nb
	}

	for _, p := range []int{15432, 20221, 5432} {
		nb := byPort[p]
		if nb.FirewallAllows != "restricted" {
			t.Errorf("port %d FirewallAllows = %q, want restricted", p, nb.FirewallAllows)
		}
		if nb.RiskLevel != "safe" {
			t.Errorf("port %d RiskLevel = %q (summary=%q), want safe", p, nb.RiskLevel, nb.Summary)
		}
	}

	// Port 6379 has Docker NAT without DOCKER-USER rules -> MUST STILL be caught as bypass + critical!
	nb6379 := byPort[6379]
	if !nb6379.BypassFirewall || nb6379.RiskLevel != "critical" {
		t.Fatalf("port 6379 Docker NAT over restricted UFW must still alert critical bypass, got %+v", nb6379)
	}

	// Check events: 6379 triggers docker bypass & internal port public; NO fourway drift on 15432/20221/5432!
	for _, ev := range events {
		if ev.RuleKind == "biz_fourway_boundary_drift" {
			t.Errorf("unexpected biz_fourway_boundary_drift event: %+v", ev)
		}
		if ev.RuleKind == "biz_internal_port_public" && slices.Contains(ev.TargetPorts, 5432) {
			t.Errorf("restricted+closed port 5432 should not trigger biz_internal_port_public: %+v", ev)
		}
	}

	// If a restricted non-expected port IS reachable from probe ("open"), warn via fourway drift
	probeOpen := map[int]string{22: "open", 15432: "open", 20221: "closed", 5432: "closed", 6379: "closed"}
	snap2, events2 := BuildHostDefenseSnapshot(srv, raw, vault.HostBlackhole443Result{Status: "unchecked"}, probeOpen, "remote:probe-1", nil, 120, time.Now().UTC())
	for _, nb := range snap2.NetworkBoundary {
		if nb.Port == 15432 && nb.RiskLevel != "warning" {
			t.Errorf("restricted+open port 15432 should be warning, got %q", nb.RiskLevel)
		}
	}
	foundDrift15432 := false
	for _, ev := range events2 {
		if ev.RuleKind == "biz_fourway_boundary_drift" && slices.Contains(ev.TargetPorts, 15432) {
			foundDrift15432 = true
		}
	}
	if !foundDrift15432 {
		t.Errorf("expected biz_fourway_boundary_drift for restricted+open port 15432")
	}

	// Verify nftables source-IP / private-iface restricted rules
	nftOut := `===BIZ_HOST:LISTEN===
LP=tcp|0.0.0.0:5432|users:(("postgres",pid=10,fd=4))
LP=tcp|0.0.0.0:9090|users:(("prometheus",pid=11,fd=4))
===BIZ_HOST:FIREWALL===
FW_BACKEND=nftables
NFT=chain input {
NFT=  type filter hook input priority 0; policy drop;
NFT=  ip saddr 10.0.0.1 tcp dport 5432 accept
NFT=  iifname "tailscale0" tcp dport 9090 accept
NFT=}
===SNS_BIZ_HOST_END===`
	nftRaw := ParseHostDefenseOutput(nftOut)
	if !nftRaw.FirewallRestrictedPorts[5432] || !nftRaw.FirewallRestrictedPorts[9090] {
		t.Fatalf("expected nftables 5432 and 9090 in FirewallRestrictedPorts, got allow=%v restricted=%v", nftRaw.FirewallAllowsPorts, nftRaw.FirewallRestrictedPorts)
	}
	if nftRaw.FirewallAllowsPorts[5432] || nftRaw.FirewallAllowsPorts[9090] {
		t.Fatalf("expected nftables restricted rules not in FirewallAllowsPorts, got %v", nftRaw.FirewallAllowsPorts)
	}
}

func TestProbePublicTCPPortsWithKnownOpen_TransparentProxySentinel(t *testing.T) {
	origDial := tcpProbeDialContext
	t.Cleanup(func() { tcpProbeDialContext = origDial })

	fakeConn := func() net.Conn {
		c1, c2 := net.Pipe()
		_ = c2.Close()
		return c1
	}

	allowed := map[string]bool{"45.151.148.133": true, "127.0.0.1": true}
	cfg := vault.DefaultBusinessSettings()

	// 1. Transparent proxy accepts EVERY TCP connection (including sentinel ports)
	t.Run("transparent_proxy_interference", func(t *testing.T) {
		var dialMu sync.Mutex
		var dialed []string
		tcpProbeDialContext = func(_ context.Context, _ time.Duration, addr string) (net.Conn, error) {
			dialMu.Lock()
			dialed = append(dialed, addr)
			dialMu.Unlock()
			return fakeConn(), nil
		}
		res, vantage := ProbePublicTCPPortsWithKnownOpen(context.Background(), "45.151.148.133", []int{888, 15432, 20221}, nil, allowed, cfg, nil, "", nil)
		if vantage != "local:proxy_interference" {
			t.Fatalf("vantage = %q, want local:proxy_interference (dialed=%v)", vantage, dialed)
		}
		for _, p := range []int{888, 15432, 20221} {
			if res[p] != "unchecked" {
				t.Errorf("port %d = %q, want unchecked under transparent proxy", p, res[p])
			}
		}
	})

	// 2. Clean direct network: only port 888 is open; sentinels fail
	t.Run("clean_direct_network", func(t *testing.T) {
		tcpProbeDialContext = func(_ context.Context, _ time.Duration, addr string) (net.Conn, error) {
			_, portStr, _ := net.SplitHostPort(addr)
			if portStr == "888" {
				return fakeConn(), nil
			}
			return nil, errors.New("connection refused")
		}
		res, vantage := ProbePublicTCPPortsWithKnownOpen(context.Background(), "45.151.148.133", []int{888, 15432}, nil, allowed, cfg, nil, "", nil)
		if vantage != "local" {
			t.Fatalf("vantage = %q, want local", vantage)
		}
		if res[888] != "open" || res[15432] != "closed" {
			t.Fatalf("unexpected probe results: %+v", res)
		}
	})

	// 3. Sentinel port selection avoids knownListeningPorts
	t.Run("sentinel_skips_known_listening", func(t *testing.T) {
		sentinels := pickSentinelPorts([]int{888}, map[int]bool{59997: true}, 2)
		if len(sentinels) != 2 || sentinels[0] != 61997 || sentinels[1] != 62997 {
			t.Fatalf("pickSentinelPorts = %v, want [61997 62997]", sentinels)
		}
	})

	// 4. Only 1 sentinel opens (not both) -> do NOT suppress real open results
	t.Run("single_sentinel_does_not_suppress", func(t *testing.T) {
		tcpProbeDialContext = func(_ context.Context, _ time.Duration, addr string) (net.Conn, error) {
			_, portStr, _ := net.SplitHostPort(addr)
			if portStr == "888" || portStr == "59997" {
				return fakeConn(), nil
			}
			return nil, errors.New("connection refused")
		}
		res, vantage := ProbePublicTCPPortsWithKnownOpen(context.Background(), "45.151.148.133", []int{888}, nil, allowed, cfg, nil, "", nil)
		if vantage != "local" || res[888] != "open" {
			t.Fatalf("expected normal open result when only 1 sentinel responds, got res=%v vantage=%q", res, vantage)
		}
	})

	// 5. Loopback target skips sentinel check
	t.Run("loopback_skips_sentinel", func(t *testing.T) {
		var dialMu sync.Mutex
		var dialedPorts []int
		tcpProbeDialContext = func(_ context.Context, _ time.Duration, addr string) (net.Conn, error) {
			_, portStr, _ := net.SplitHostPort(addr)
			p, _ := strconv.Atoi(portStr)
			dialMu.Lock()
			dialedPorts = append(dialedPorts, p)
			dialMu.Unlock()
			return fakeConn(), nil
		}
		res, vantage := ProbePublicTCPPortsWithKnownOpen(context.Background(), "127.0.0.1", []int{8080}, nil, allowed, cfg, nil, "", nil)
		if vantage != "local" || res[8080] != "open" {
			t.Fatalf("expected loopback probe to stay open, got res=%v vantage=%q", res, vantage)
		}
		if len(dialedPorts) != 1 || dialedPorts[0] != 8080 {
			t.Fatalf("expected no sentinel ports probed on loopback, dialed=%v", dialedPorts)
		}
	})
}

func TestHostAudit_PrivateHostExemption_OpenClash_And_Port9090(t *testing.T) {
	for _, priv := range []string{"192.168.2.1", "10.0.0.5", "172.16.1.2", "100.96.1.10", "127.0.0.1", "::1", "fd00::1", "fe80::1", "macmini.local", "localhost"} {
		if !isPrivateOrLocalHost(priv) {
			t.Errorf("isPrivateOrLocalHost(%q) = false, want true", priv)
		}
	}
	for _, pub := range []string{"45.151.148.133", "1.1.1.1", "example.com", "2606:4700:4700::1111"} {
		if isPrivateOrLocalHost(pub) {
			t.Errorf("isPrivateOrLocalHost(%q) = true, want false", pub)
		}
	}

	routerOut := `===BIZ_HOST:LISTEN===
LP=tcp|0.0.0.0:80|users:(("uhttpd",pid=101,fd=3))
LP=tcp|0.0.0.0:9090|users:(("clash",pid=102,fd=4))
LP=tcp|0.0.0.0:7890|users:(("clash",pid=102,fd=5))
LP=tcp|0.0.0.0:5432|users:(("postgres",pid=103,fd=6))
===BIZ_HOST:FIREWALL===
FW_BACKEND=none
===BIZ_HOST:DOCKER===
DOCKER_BIN=1
DINS=abc123456789|/priv-ctr|alpine:latest|true|bridge||root|0|0|||
===BIZ_HOST:SSHD===
SSHD=passwordauthentication=yes
SSHD=permitrootlogin=yes
===BIZ_HOST:TUNNEL_MESH===
IP_FORWARD=1
IP_RULE=0: from all lookup local
IP_RULE=32765: from all fwmark 0x162 lookup 354
IP_RULE=32766: from all lookup main
IP_RT=local default dev lo table 354 scope host
===BIZ_HOST:EGRESS_IMDS===
EG_CHECKED=1
IMDS_V1_CODE=000
===SNS_BIZ_HOST_END===`

	raw := ParseHostDefenseOutput(routerOut)
	if len(raw.TunnelMesh.PolicyRouteAnomalies) != 0 {
		t.Fatalf("OpenClash fwmark 0x162 lookup 354 should be exempted, got anomalies: %v", raw.TunnelMesh.PolicyRouteAnomalies)
	}

	srv := vault.ServerView{ID: "srv-lan", Name: "软路由", Host: "192.168.2.1", Port: 22}
	snap, events := BuildHostDefenseSnapshot(
		srv,
		raw,
		vault.HostBlackhole443Result{Status: "leaked", Detail: "test"},
		map[int]string{80: "open", 9090: "open", 5432: "open"},
		"local",
		nil,
		80,
		time.Now().UTC(),
	)

	if !snap.IsPrivateHost {
		t.Fatalf("expected snap.IsPrivateHost=true for 192.168.2.1")
	}
	if snap.SSRFRisk.RiskLevel != "safe" || snap.SSRFRisk.HasPublicWebExposure {
		t.Fatalf("expected private host SSRFRisk safe, got %+v", snap.SSRFRisk)
	}
	for _, lr := range snap.SSRFRisk.LocalHighRiskListeners {
		if lr.Port == 9090 {
			t.Errorf("clash on :9090 must NOT be classified as Prometheus high-risk listener: %+v", lr)
		}
	}
	if len(snap.EgressAudit.Issues) != 0 {
		t.Errorf("expected no non-IMDS egress issues on private host, got %v", snap.EgressAudit.Issues)
	}

	fired := make(map[string]bool)
	for _, ev := range events {
		fired[ev.RuleKind] = true
	}
	for _, exempted := range []string{
		"biz_443_blackhole_missing",
		"biz_fourway_boundary_drift",
		"biz_internal_port_public",
		"biz_docker_bypass_firewall",
		"biz_ssrf_colocation_jump",
		"biz_egress_unrestricted",
		"biz_mesh_route_drift",
	} {
		if fired[exempted] {
			t.Errorf("private host must exempt %s, but it fired", exempted)
		}
	}
	for _, kept := range []string{"biz_sshd_effective_weak", "biz_container_security_baseline"} {
		if !fired[kept] {
			t.Errorf("private host must STILL fire internal hygiene check %s", kept)
		}
	}

	// Verify :9090 with prometheus on a PUBLIC host STILL alerts critical, and non-OpenClash ip rule still alerts
	pubOut := `===BIZ_HOST:LISTEN===
LP=tcp|0.0.0.0:9090|users:(("prometheus",pid=301,fd=4))
===BIZ_HOST:FIREWALL===
FW_BACKEND=none
===BIZ_HOST:TUNNEL_MESH===
IP_RULE=32765: from all fwmark 0x999 lookup 400
===SNS_BIZ_HOST_END===`
	pubRaw := ParseHostDefenseOutput(pubOut)
	if len(pubRaw.TunnelMesh.PolicyRouteAnomalies) == 0 {
		t.Fatalf("non-OpenClash custom ip rule must still be flagged")
	}
	pubSrv := vault.ServerView{ID: "srv-pub2", Name: "pub2", Host: "203.0.113.10", Port: 22}
	_, pubEvents := BuildHostDefenseSnapshot(pubSrv, pubRaw, vault.HostBlackhole443Result{Status: "unchecked"}, map[int]string{9090: "open"}, "remote:p1", nil, 50, time.Now().UTC())
	pubFired := make(map[string]bool)
	for _, ev := range pubEvents {
		pubFired[ev.RuleKind] = true
	}
	if !pubFired["biz_internal_port_public"] {
		t.Errorf("expected :9090 prometheus on public host to fire biz_internal_port_public")
	}
	if !pubFired["biz_mesh_route_drift"] {
		t.Errorf("expected custom policy route on public host to fire biz_mesh_route_drift")
	}
}

func TestHostAudit_DarwinLsofParsing(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("sh not available")
	}

	tmp := t.TempDir()
	fakeBin := filepath.Join(tmp, "bin")
	if err := os.MkdirAll(fakeBin, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	fakeLsof := `#!/bin/sh
cat <<'EOF'
COMMAND     PID  USER   FD   TYPE             DEVICE SIZE/OFF NODE NAME
OrbStack   1234 zezen   12u  IPv4 0x1234567890      0t0  TCP *:18899 (LISTEN)
redis-ser   567 zezen    6u  IPv4 0x2234567890      0t0  TCP 127.0.0.1:6379 (LISTEN)
node        890 zezen   20u  IPv6 0x3234567890      0t0  TCP [::1]:3000 (LISTEN)
EOF
`
	if err := os.WriteFile(filepath.Join(fakeBin, "lsof"), []byte(fakeLsof), 0o755); err != nil {
		t.Fatalf("write fake lsof: %v", err)
	}

	full := BuildHostDefenseScript(nil, true)
	sec := extractHostScriptSection(t, full, `echo "===BIZ_HOST:LISTEN==="`, `echo "===BIZ_HOST:FIREWALL==="`)
	wrapper := fmt.Sprintf(`#!/bin/sh
export PATH="%s:$PATH"
SNS_OS=Darwin
sns_low() { shift; "$@"; }
%s
echo "===SNS_BIZ_HOST_END==="
`, fakeBin, sec)

	out, err := exec.Command("sh", "-c", wrapper).CombinedOutput()
	if err != nil {
		t.Fatalf("Darwin LISTEN execution failed: %v\n%s", err, string(out))
	}

	parsed := ParseHostDefenseOutput(string(out))
	if len(parsed.Listening) != 3 {
		t.Fatalf("expected 3 Darwin lsof listeners, got %d: %+v\nraw:\n%s", len(parsed.Listening), parsed.Listening, string(out))
	}
	if parsed.Listening[0].Port != 18899 || parsed.Listening[0].BindAddr != "0.0.0.0" || parsed.Listening[0].Process != "OrbStack" || parsed.Listening[0].PID != 1234 {
		t.Errorf("unexpected listener[0]: %+v", parsed.Listening[0])
	}
	if parsed.Listening[1].Port != 6379 || parsed.Listening[1].BindAddr != "127.0.0.1" || parsed.Listening[1].PublicExposed {
		t.Errorf("unexpected listener[1]: %+v", parsed.Listening[1])
	}
	if parsed.Listening[2].Port != 3000 || parsed.Listening[2].BindAddr != "::1" || parsed.Listening[2].PublicExposed {
		t.Errorf("unexpected listener[2]: %+v", parsed.Listening[2])
	}
}

func TestHostAudit_WebrootShellExecution(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("webroot shell execution test requires Linux")
	}
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("sh not available")
	}

	runWebrootSection := func(t *testing.T, rootDir string, explicitRoots []string) HostAuditRawData {
		t.Helper()
		full := BuildHostDefenseScript(explicitRoots, false)
		sec := extractHostScriptSection(t, full, `echo "===BIZ_HOST:WEBROOT==="`, `echo "===SNS_BIZ_HOST_END==="`)
		// Rewrite absolute system paths in the verbatim WEBROOT section to point into temp rootDir.
		replacements := []string{
			"/etc/nginx/conf.d", filepath.Join(rootDir, "etc/nginx/conf.d"),
			"/etc/nginx/sites-enabled", filepath.Join(rootDir, "etc/nginx/sites-enabled"),
			"/www/server/panel/vhost/nginx", filepath.Join(rootDir, "www/server/panel/vhost/nginx"),
			"/opt/1panel/apps/openresty/openresty/conf/conf.d", filepath.Join(rootDir, "opt/1panel/apps/openresty/openresty/conf/conf.d"),
			"/etc/nginx/nginx.conf", filepath.Join(rootDir, "etc/nginx/nginx.conf"),
			"/www/server/nginx/conf/nginx.conf", filepath.Join(rootDir, "www/server/nginx/conf/nginx.conf"),
			"/etc/caddy/Caddyfile", filepath.Join(rootDir, "etc/caddy/Caddyfile"),
			"/etc/caddy/conf.d", filepath.Join(rootDir, "etc/caddy/conf.d"),
			"/etc/apache2/sites-enabled", filepath.Join(rootDir, "etc/apache2/sites-enabled"),
			"/etc/httpd/conf.d", filepath.Join(rootDir, "etc/httpd/conf.d"),
			"/www/server/panel/vhost/apache", filepath.Join(rootDir, "www/server/panel/vhost/apache"),
			"/var/www/html", filepath.Join(rootDir, "var/www/html"),
			// Also map excluded /www/server/stop prefix check for temp root test
			`"/www/server/stop"`, fmt.Sprintf(`"%s"`, filepath.Join(rootDir, "www/server/stop")),
		}
		secRewritten := sec
		for i := 0; i < len(replacements); i += 2 {
			secRewritten = strings.ReplaceAll(secRewritten, replacements[i], replacements[i+1])
		}
		wrapper := fmt.Sprintf(`#!/bin/sh
sns_low() { shift; "$@"; }
%s
echo "===SNS_BIZ_HOST_END==="
`, secRewritten)
		out, err := exec.Command("sh", "-c", wrapper).CombinedOutput()
		if err != nil {
			t.Fatalf("WEBROOT section execution failed: %v\n%s", err, string(out))
		}
		return ParseHostDefenseOutput(string(out))
	}

	writeFile := func(t *testing.T, p, content string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", p, err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatalf("write %s: %v", p, err)
		}
	}

	t.Run("configured_vhosts_only_never_blind_wwwroot", func(t *testing.T) {
		tmp := t.TempDir()
		siteA := filepath.Join(tmp, "www/wwwroot/site-a")
		siteB := filepath.Join(tmp, "www/wwwroot/site-b")
		caddySite := filepath.Join(tmp, "www/wwwroot/caddy-site")
		apacheSite := filepath.Join(tmp, "www/wwwroot/apache-site")
		unreferenced := filepath.Join(tmp, "www/wwwroot/new-api-4")
		stopDir := filepath.Join(tmp, "www/server/stop")
		disabledSite := filepath.Join(tmp, "www/wwwroot/disabled-site")

		writeFile(t, filepath.Join(siteA, ".env"), "SECRET=1\n")
		writeFile(t, filepath.Join(siteB, "backup.sql"), "SELECT 1;\n")
		writeFile(t, filepath.Join(caddySite, "dump.zip"), "PK\n")
		writeFile(t, filepath.Join(apacheSite, ".env"), "DB=1\n")
		writeFile(t, filepath.Join(unreferenced, ".env"), "DOCKER_ONLY=1\n")
		writeFile(t, filepath.Join(stopDir, ".env"), "STOP=1\n")
		writeFile(t, filepath.Join(disabledSite, ".env"), "OLD=1\n")

		// Baota vhost + default stop vhost + disabled backup file
		writeFile(t, filepath.Join(tmp, "www/server/panel/vhost/nginx/0.default.conf"),
			fmt.Sprintf("server {\n  listen 80;\n  root %s;\n}\n", stopDir))
		writeFile(t, filepath.Join(tmp, "www/server/panel/vhost/nginx/site-a.conf"),
			fmt.Sprintf("server {\n  listen 443 ssl;\n  root %s; # comment\n}\n", siteA))
		writeFile(t, filepath.Join(tmp, "www/server/panel/vhost/nginx/old.conf.bak"),
			fmt.Sprintf("server {\n  root %s;\n}\n", disabledSite))
		// Nginx alias with quotes & trailing slash
		writeFile(t, filepath.Join(tmp, "etc/nginx/conf.d/site-b.conf"),
			fmt.Sprintf("server {\n  location /b {\n    alias \"%s/\";\n  }\n}\n", siteB))
		// Caddyfile with CRLF and comment
		writeFile(t, filepath.Join(tmp, "etc/caddy/Caddyfile"),
			fmt.Sprintf("caddy.example.com {\r\n  root * %s # inline\r\n}\r\n", caddySite))
		// Apache DocumentRoot
		writeFile(t, filepath.Join(tmp, "etc/apache2/sites-enabled/000.conf"),
			fmt.Sprintf("<VirtualHost *:80>\n  DocumentRoot \"%s\"\n</VirtualHost>\n", apacheSite))

		raw := runWebrootSection(t, tmp, nil)
		got := make(map[string]bool)
		for _, wf := range raw.WebrootFindings {
			got[wf.Path] = true
		}

		for _, mustFind := range []string{
			filepath.Join(siteA, ".env"),
			filepath.Join(siteB, "backup.sql"),
			filepath.Join(caddySite, "dump.zip"),
			filepath.Join(apacheSite, ".env"),
		} {
			if !got[mustFind] {
				t.Errorf("expected real vhost finding %s, got=%v", mustFind, got)
			}
		}
		for _, mustSkip := range []string{
			filepath.Join(unreferenced, ".env"),
			filepath.Join(stopDir, ".env"),
			filepath.Join(disabledSite, ".env"),
		} {
			if got[mustSkip] {
				t.Errorf("unreferenced/excluded path %s MUST NOT be reported, got=%v", mustSkip, got)
			}
		}
	})

	t.Run("reverse_proxy_only_vhost_does_not_fallback", func(t *testing.T) {
		tmp := t.TempDir()
		writeFile(t, filepath.Join(tmp, "www/server/panel/vhost/nginx/proxy.conf"),
			"server {\n  listen 443 ssl;\n  location / { proxy_pass http://127.0.0.1:3000; }\n}\n")
		writeFile(t, filepath.Join(tmp, "var/www/html/.env"), "UNUSED=1\n")

		raw := runWebrootSection(t, tmp, nil)
		if len(raw.WebrootFindings) != 0 {
			t.Fatalf("expected 0 findings when web server config exists without root, got %+v", raw.WebrootFindings)
		}
	})

	t.Run("no_webserver_configs_falls_back_to_var_www_html", func(t *testing.T) {
		tmp := t.TempDir()
		writeFile(t, filepath.Join(tmp, "var/www/html/.env"), "EXPOSED=1\n")

		raw := runWebrootSection(t, tmp, nil)
		want := filepath.Join(tmp, "var/www/html/.env")
		if len(raw.WebrootFindings) != 1 || raw.WebrootFindings[0].Path != want {
			t.Fatalf("expected fallback finding %s, got %+v", want, raw.WebrootFindings)
		}
	})
}

func TestHostPrivAudit_RootAncestorSilentExemption(t *testing.T) {
	// 1. Parser defense-in-depth: 8th field "blocked" silently skips finding
	rawOut := `===BIZ_HOST:PRIV_INV===
PI=exe|99|node|/root/.cursor-server/bin/linux-x64/node|zezen|zezen|755|blocked
PI=exe|100|ipfilter|/www/server/monitor/ipfilter|bt-monitor|bt-monitor|755|open
===SNS_BIZ_HOST_END===`
	parsed := ParseHostDefenseOutput(rawOut)
	if len(parsed.PrivilegeInversions) != 1 || parsed.PrivilegeInversions[0].Path != "/www/server/monitor/ipfilter" {
		t.Fatalf("expected only open finding to survive parser, got %+v", parsed.PrivilegeInversions)
	}

	// 2. Real shell execution test of verbatim sns_anc_blocked() with synthetic stat wrapper
	if runtime.GOOS != "linux" {
		t.Skip("shell test requires Linux")
	}
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("sh not available")
	}

	tmp := t.TempDir()
	fakeBin := filepath.Join(tmp, "bin")
	if err := os.MkdirAll(fakeBin, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}

	// Mock stat returning controlled uid|gid|mode for synthetic directory trees:
	//   /fake_root            -> 0|0|700      (root-only sealed -> BLOCKED)
	//   /fake_root_750        -> 0|0|750      (root:root 0750 -> BLOCKED)
	//   /fake_root_grp        -> 0|1000|750   (non-root gid 1000 can traverse -> OPEN)
	//   /fake_home_zezen      -> 1000|1000|700 (non-root owner -> OPEN)
	//   /fake_www/server      -> 0|0|755      (world-traversable -> OPEN)
	fakeStat := `#!/bin/sh
# Intercept stat -L -c '%u|%g|%a' <path>
p=""
for a in "$@"; do p="$a"; done
case "$p" in
  /fake_root) echo "0|0|700" ;;
  /fake_root/*) echo "1000|1000|755" ;;
  /fake_root_750) echo "0|0|750" ;;
  /fake_root_750/*) echo "1000|1000|755" ;;
  /fake_root_grp) echo "0|1000|750" ;;
  /fake_root_grp/*) echo "1000|1000|755" ;;
  /fake_home_zezen) echo "1000|1000|700" ;;
  /fake_home_zezen/*) echo "1000|1000|755" ;;
  /fake_www|/fake_www/server) echo "0|0|755" ;;
  /fake_www/server/*) echo "998|998|755" ;;
  *) echo "0|0|755" ;;
esac
`
	if err := os.WriteFile(filepath.Join(fakeBin, "stat"), []byte(fakeStat), 0o755); err != nil {
		t.Fatalf("write fake stat: %v", err)
	}

	full := BuildHostDefenseScript(nil, true)
	sec := extractHostScriptSection(t, full, `sns_anc_blocked() {`, `sns_low 4 ps`)
	harness := fmt.Sprintf(`#!/bin/sh
export PATH="%s:$PATH"
%s
for p in \
  /fake_root/.cursor-server/bin/linux-x64/node \
  /fake_root/.cursor-server/bin/linux-x64 \
  /fake_root_750/sub/bin \
  /fake_root_grp/sub/bin \
  /fake_home_zezen/app/bin \
  /fake_www/server/monitor/ipfilter
do
  if sns_anc_blocked "$p"; then
    echo "BLOCKED|$p"
  else
    echo "OPEN|$p"
  fi
done
`, fakeBin, sec)

	out, err := exec.Command("sh", "-c", harness).CombinedOutput()
	if err != nil {
		t.Fatalf("sns_anc_blocked execution failed: %v\n%s", err, string(out))
	}

	got := make(map[string]string)
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		parts := strings.SplitN(line, "|", 2)
		if len(parts) == 2 {
			got[parts[1]] = parts[0]
		}
	}

	want := map[string]string{
		"/fake_root/.cursor-server/bin/linux-x64/node": "BLOCKED",
		"/fake_root/.cursor-server/bin/linux-x64":      "BLOCKED",
		"/fake_root_750/sub/bin":                       "BLOCKED",
		"/fake_root_grp/sub/bin":                       "OPEN",
		"/fake_home_zezen/app/bin":                     "OPEN",
		"/fake_www/server/monitor/ipfilter":            "OPEN",
	}
	for p, w := range want {
		if got[p] != w {
			t.Errorf("sns_anc_blocked(%s) = %q, want %q (all=%v)", p, got[p], w, got)
		}
	}

	// 3. When /root 0700 silent exemption yields 0 PrivilegeInversions, SynthesizeAttackChains must NOT emit Chain 4
	srv := vault.ServerView{ID: "srv-1", Name: "us4", Host: "45.151.148.133", Port: 22}
	snap, events := BuildHostDefenseSnapshot(srv, HostAuditRawData{Complete: true}, vault.HostBlackhole443Result{Status: "protected"}, nil, "local", nil, 50, time.Now().UTC())
	for _, ev := range events {
		if ev.RuleKind == "biz_privilege_inversion" {
			t.Fatalf("expected no biz_privilege_inversion when /root 0700 finding was silently exempted")
		}
	}
	chains, _ := SynthesizeAttackChains(
		[]vault.ServerView{srv},
		nil,
		map[string]*vault.HostDefenseSnapshot{srv.ID: snap},
		nil,
		time.Now().UTC(),
	)
	if len(chains) != 0 {
		t.Fatalf("expected 0 attack chains when no privilege inversion survives, got %+v", chains)
	}
}

func TestFullStackDiscovery_ExcludesCompanionDBAndUnrelatedNewAPIBot(t *testing.T) {
	stdout := `===BIZ_DISC===
CTR=aaa111|postgres_newapi_1650|postgres:15-alpine|running|Up 3 days|127.0.0.1:5432->5432/tcp
CTR=bbb222|redis_newapi_cache|redis:7-alpine|running|Up 3 days|127.0.0.1:6379->6379/tcp
CTR=ccc333|newapibot-newapibot|ghcr.io/user/newapibot:latest|running|Up 3 days|
CTR=ddd444|new-api_1650|calciumion/new-api:latest|running|Up 3 days|127.0.0.1:3000->3000/tcp
===BIZ_DISC_END===`

	srv := vault.ServerView{ID: "srv-1", Name: "us4", Host: "45.151.148.133", Port: 22}
	cands := ParseFullStackDiscoveryOutput(srv, stdout, time.Now().UTC())

	var newapiCands []string
	for _, c := range cands {
		if c.Kind == vault.BusinessKindNewAPI {
			newapiCands = append(newapiCands, c.ContainerName)
		}
	}
	if !slices.Equal(newapiCands, []string{"new-api_1650"}) {
		t.Fatalf("expected ONLY new-api_1650 to be discovered as newapi, got %v (all=%+v)", newapiCands, cands)
	}
}
