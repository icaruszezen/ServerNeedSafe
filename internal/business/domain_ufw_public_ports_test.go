package business

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/icaruszezen/ServerNeedSafe/internal/newapi"
	"github.com/icaruszezen/ServerNeedSafe/internal/vault"
)

func TestUFW_CollectionFilter_FirstMatchWins_Ranges_And_IptablesFallback(t *testing.T) {
	// 1. Execute the real POSIX awk filter embedded in BuildHostDefenseScript against a 260+ rule
	//    `ufw status verbose` dump flooded with fail2ban / ufw insert 1 single-IP DENY lines at the top.
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("sh unavailable")
	}

	var ufwDump strings.Builder
	ufwDump.WriteString("Status: active\n")
	ufwDump.WriteString("Logging: on (low)\n")
	ufwDump.WriteString("Default: deny (incoming), allow (outgoing), disabled (routed)\n")
	ufwDump.WriteString("New profiles: skip\n\n")
	ufwDump.WriteString("To                         Action      From\n")
	ufwDump.WriteString("--                         ------      ----\n")
	// 220 single-IP / CIDR blacklist rules inserted at the top (would previously blow past `head -n 80`)
	for i := 1; i <= 200; i++ {
		fmt.Fprintf(&ufwDump, "Anywhere                   DENY IN     198.51.100.%d             # sns-business-block\n", (i%250)+1)
	}
	ufwDump.WriteString("443/tcp                    DENY IN     203.0.113.0/24             # attacker subnet\n")
	ufwDump.WriteString("22/tcp                     DENY IN     192.0.2.55\n")
	ufwDump.WriteString("8443/tcp                   DENY IN     Anywhere                   # explicit global block\n")
	// Real ALLOW / LIMIT rules sitting far below line 80
	ufwDump.WriteString("22/tcp                     LIMIT IN    Anywhere\n")
	ufwDump.WriteString("80,443/tcp                 ALLOW IN    Anywhere\n")
	ufwDump.WriteString("22359/tcp                  ALLOW IN    Anywhere                   # custom baota\n")
	ufwDump.WriteString("39000:40000/tcp            ALLOW IN    Anywhere                   # ftp/tunnel range\n")
	ufwDump.WriteString("20221/tcp on tailscale0    ALLOW IN    100.64.0.0/10\n")
	ufwDump.WriteString("8443/tcp                   ALLOW IN    Anywhere                   # shadowed by global DENY above\n")
	ufwDump.WriteString("3389/tcp                   DENY IN     Anywhere\n")
	ufwDump.WriteString("443/tcp (v6)               DENY IN     Anywhere (v6)\n")
	ufwDump.WriteString("22/tcp (v6)                LIMIT IN    Anywhere (v6)\n")

	// Extract the exact FIREWALL ufw block from BuildHostDefenseScript and feed a mock `ufw` binary on PATH.
	tmpBin := t.TempDir()
	mockUFW := filepath.Join(tmpBin, "ufw")
	dumpPath := filepath.Join(tmpBin, "ufw_dump.txt")
	if err := os.WriteFile(dumpPath, []byte(ufwDump.String()), 0o600); err != nil {
		t.Fatalf("write dump: %v", err)
	}
	mockScript := fmt.Sprintf("#!/bin/sh\ncat '%s'\n", dumpPath)
	if err := os.WriteFile(mockUFW, []byte(mockScript), 0o755); err != nil {
		t.Fatalf("write mock ufw: %v", err)
	}

	fullScript := BuildHostDefenseScript(nil, true)
	startIdx := strings.Index(fullScript, `echo "===BIZ_HOST:FIREWALL==="`)
	endIdx := strings.Index(fullScript, `if [ "$FW_BE" = "none" ] && command -v firewall-cmd`)
	if startIdx < 0 || endIdx <= startIdx {
		t.Fatalf("failed to slice FIREWALL ufw section from BuildHostDefenseScript")
	}
	runner := fmt.Sprintf(
		"PATH='%s':$PATH\nsns_low() { shift; \"$@\" 2>/dev/null; }\n%s\necho \"===SNS_BIZ_HOST_END===\"\n",
		tmpBin, fullScript[startIdx:endIdx],
	)
	outBytes, err := exec.Command("sh", "-c", runner).CombinedOutput()
	if err != nil {
		t.Fatalf("UFW filter snippet failed: %v\n%s", err, string(outBytes))
	}
	outStr := string(outBytes)
	if strings.Contains(outStr, "198.51.100.") || strings.Contains(outStr, "203.0.113.0/24") || strings.Contains(outStr, "192.0.2.55") {
		t.Fatalf("single-IP / CIDR blacklist rules must be filtered out before output, got:\n%s", outStr)
	}

	// Combine with listeners including 39100 (inside 39000:40000/tcp) and 8443 (globally denied above allow)
	combined := `===BIZ_HOST:LISTEN===
LP=tcp|0.0.0.0:22|users:(("sshd",pid=10,fd=3))
LP=tcp|0.0.0.0:80|users:(("nginx",pid=11,fd=3))
LP=tcp|[::]:443|users:(("nginx",pid=11,fd=4))
LP=tcp|0.0.0.0:22359|users:(("bt-panel",pid=12,fd=3))
LP=tcp|0.0.0.0:39100|users:(("frps",pid=13,fd=3))
LP=tcp|0.0.0.0:20221|users:(("tunnel",pid=14,fd=3))
LP=tcp|0.0.0.0:8443|users:(("test-app",pid=15,fd=3))
LP=tcp|0.0.0.0:3389|users:(("xrdp",pid=16,fd=3))
` + outStr

	raw := ParseHostDefenseOutput(combined)
	if raw.FirewallBackend != "ufw" || raw.FirewallDefaultIncoming != "deny" {
		t.Fatalf("expected ufw + deny default, got backend=%q def=%q", raw.FirewallBackend, raw.FirewallDefaultIncoming)
	}

	srv := vault.ServerView{ID: "srv-ufw", Name: "OVH-1650", Host: "147.135.38.214", Port: 22}
	probe := map[int]string{22: "open", 80: "open", 443: "open", 22359: "open", 39100: "open", 20221: "closed", 8443: "closed", 3389: "closed"}
	snap, _ := BuildHostDefenseSnapshotWithPolicy(
		srv, raw, vault.HostBlackhole443Result{Status: "protected"}, probe, "remote:probe",
		nil, vault.HostAuditPolicy{ExpectedPublicPorts: []int{22359, 39100}}, 50, time.Now().UTC(),
	)

	byPort := make(map[int]vault.NetworkBoundaryEntry, len(snap.NetworkBoundary))
	for _, nb := range snap.NetworkBoundary {
		byPort[nb.Port] = nb
	}
	for _, p := range []int{22, 80, 443, 22359, 39100} {
		if byPort[p].FirewallAllows != "allow" {
			t.Errorf("port %d FirewallAllows = %q, want allow (entry=%+v)", p, byPort[p].FirewallAllows, byPort[p])
		}
		if byPort[p].RiskLevel != "safe" {
			t.Errorf("port %d RiskLevel = %q, want safe (summary=%q)", p, byPort[p].RiskLevel, byPort[p].Summary)
		}
	}
	if byPort[20221].FirewallAllows != "restricted" {
		t.Errorf("port 20221 FirewallAllows = %q, want restricted", byPort[20221].FirewallAllows)
	}
	if byPort[8443].FirewallAllows != "deny" {
		t.Errorf("port 8443 shadowed by global DENY Anywhere must evaluate to deny, got %q", byPort[8443].FirewallAllows)
	}
	if byPort[3389].FirewallAllows != "deny" {
		t.Errorf("port 3389 global DENY Anywhere must evaluate to deny, got %q", byPort[3389].FirewallAllows)
	}

	// 2. Direct parser check: single-IP DENY rules passed directly into FW_RULE= must NEVER deny a port!
	directRaw := ParseHostDefenseOutput(`===BIZ_HOST:FIREWALL===
FW_BACKEND=ufw
FW_RULE=Anywhere DENY IN 1.2.3.4
FW_RULE=443/tcp DENY IN 198.51.100.0/24
FW_RULE=147.135.38.214 443/tcp ALLOW IN Anywhere
===SNS_BIZ_HOST_END===`)
	if got := evalUFWPort(directRaw, "tcp", 443, "0.0.0.0"); got != "allow" {
		t.Fatalf("single-IP/CIDR DENY rules must be ignored by parser; got %q for 443", got)
	}

	// 3. Fallback `iptables -S ufw-user-input` parsing (when Python `ufw status` timed out)
	iptRaw := ParseHostDefenseOutput(`===BIZ_HOST:FIREWALL===
FW_BACKEND=ufw
FW_DEFAULT_IN=deny
UFW_IPT=-A ufw-user-input -s 198.51.100.7/32 -j DROP
UFW_IPT=-A ufw-user-input -p tcp -m multiport --dports 80,443 -j ACCEPT
UFW_IPT=-A ufw-user-input -p tcp --dport 22 -j ufw-user-limit
UFW_IPT=-A ufw-user-input -p tcp --dport 39000:40000 -j ACCEPT
UFW_IPT=-A ufw-user-input -s 100.64.0.0/10 -p tcp --dport 20221 -j ACCEPT
UFW_IPT=-A ufw-user-input -p tcp --dport 3389 -j DROP
UFW_IP6T=-A ufw-user-input -p tcp --dport 443 -j ACCEPT
===SNS_BIZ_HOST_END===`)
	for _, tc := range []struct {
		port int
		want string
	}{
		{22, "allow"},
		{80, "allow"},
		{443, "allow"},
		{39100, "allow"},
		{20221, "restricted"},
		{3389, "deny"},
		{9999, "deny"},
	} {
		if got := evalUFWPort(iptRaw, "tcp", tc.port, "0.0.0.0"); got != tc.want {
			t.Errorf("iptables fallback port %d = %q, want %q", tc.port, got, tc.want)
		}
	}
}

func TestHostAuditPolicy_ExpectedPublicPorts_Redlines_And_ZeroSSHReconcile(t *testing.T) {
	// 1. Validation: allow custom/tunnel/dashboard ports; reject hard-redline DB / Docker API / pprof / exporter ports
	okPol, err := vault.ValidateHostAuditPolicyStrict(vault.HostAuditPolicy{
		ExpectedPublicPorts: []int{39100, 22359, 20221, 8888, 9999, 7000, 22359},
	})
	if err != nil {
		t.Fatalf("expected custom + dashboard + tunnel ports accepted, got error: %v", err)
	}
	wantPorts := []int{7000, 8888, 9999, 20221, 22359, 39100}
	if !slices.Equal(okPol.ExpectedPublicPorts, wantPorts) {
		t.Fatalf("normalized ExpectedPublicPorts = %v, want %v", okPol.ExpectedPublicPorts, wantPorts)
	}

	for _, badPort := range []int{0, 65536, 2375, 2376, 3306, 5432, 6379, 27017, 6060, 9100} {
		if _, err := vault.ValidateHostAuditPolicyStrict(vault.HostAuditPolicy{
			ExpectedPublicPorts: []int{badPort},
		}); err == nil {
			t.Errorf("expected ValidateHostAuditPolicyStrict to reject port %d", badPort)
		}
	}

	// 2. End-to-end zero-SSH ReconcileHostPolicy: adding AND removing expected_public_ports idempotently updates
	//    expected_allowed, risk_level, biz_fourway_boundary_drift, biz_internal_port_public, and defense_score.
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
		Name: "OVH-1650", Host: "147.135.38.214", Port: 22, Username: "root", AuthType: vault.AuthPassword, Password: &pw,
	}, "127.0.0.1")
	if err != nil {
		t.Fatalf("CreateServer: %v", err)
	}

	now := time.Now().UTC()
	raw := ParseHostDefenseOutput(`===BIZ_HOST:LISTEN===
LP=tcp|0.0.0.0:22|users:(("sshd",pid=10,fd=3))
LP=tcp|0.0.0.0:22359|users:(("bt-panel",pid=11,fd=3))
LP=tcp|0.0.0.0:39100|users:(("frps",pid=12,fd=3))
LP=tcp|0.0.0.0:20221|users:(("tunnel",pid=13,fd=3))
LP=tcp|0.0.0.0:8888|users:(("BT-Panel",pid=14,fd=3))
LP=tcp|0.0.0.0:3306|users:(("mysqld",pid=15,fd=3))
===BIZ_HOST:FIREWALL===
FW_BACKEND=ufw
FW_RULE=22/tcp ALLOW IN Anywhere
FW_RULE=22359/tcp ALLOW IN Anywhere
FW_RULE=39100/tcp ALLOW IN Anywhere
FW_RULE=20221/tcp ALLOW IN Anywhere
FW_RULE=8888/tcp ALLOW IN Anywhere
FW_RULE=3306/tcp ALLOW IN 100.64.0.1
===SNS_BIZ_HOST_END===`)

	probe := map[int]string{22: "open", 22359: "open", 39100: "open", 20221: "open", 8888: "open", 3306: "closed"}
	baseSnap, baseEvents := BuildHostDefenseSnapshotWithPolicy(
		*srv, raw, vault.HostBlackhole443Result{Checked: true, Status: "protected"}, probe, "remote:probe",
		nil, vault.HostAuditPolicy{}, 45, now,
	)
	hasRule := func(evs []vault.BusinessSecurityEvent, rk string) bool {
		for _, e := range evs {
			if e.RuleKind == rk {
				return true
			}
		}
		return false
	}
	if !hasRule(baseEvents, "biz_fourway_boundary_drift") || !hasRule(baseEvents, "biz_internal_port_public") {
		t.Fatalf("expected both drift (22359/39100/20221) and internal_port_public (8888) before policy, got %+v", baseEvents)
	}
	if _, _, err := store.RecordHostDefenseSweep(baseSnap, baseEvents, map[string]bool{
		"biz_fourway_boundary_drift": true,
		"biz_internal_port_public":   true,
	}); err != nil {
		t.Fatalf("RecordHostDefenseSweep: %v", err)
	}

	svc := NewService(ServiceConfig{Store: store, DisableAutoLoop: true})
	defer svc.Close()

	// Save expected_public_ports and reconcile with ZERO SSH!
	if _, _, err := store.UpdateBusinessHostPolicy(srv.ID, vault.HostAuditPolicy{
		ExpectedPublicPorts: []int{22359, 39100, 20221, 8888},
	}, "127.0.0.1"); err != nil {
		t.Fatalf("UpdateBusinessHostPolicy: %v", err)
	}
	reconciled, _, err := svc.ReconcileHostPolicy(srv.ID)
	if err != nil {
		t.Fatalf("ReconcileHostPolicy: %v", err)
	}
	if reconciled.DefenseScore != 100 || reconciled.ActiveIssueCount != 0 {
		t.Fatalf("expected score=100 & 0 active issues after allowlisting 22359/39100/20221/8888, got score=%d issues=%d boundary=%+v",
			reconciled.DefenseScore, reconciled.ActiveIssueCount, reconciled.NetworkBoundary)
	}
	for _, nb := range reconciled.NetworkBoundary {
		if nb.Port == 22359 || nb.Port == 39100 || nb.Port == 20221 || nb.Port == 8888 {
			if !nb.ExpectedAllowed || nb.ExpectedAllowedSource != "host_policy" || nb.RiskLevel != "safe" {
				t.Errorf("port %d expected host_policy allow + safe, got %+v", nb.Port, nb)
			}
		}
	}

	// Remove 22359 and 8888 -> must immediately revert to warning/critical without SSH!
	if _, _, err := store.UpdateBusinessHostPolicy(srv.ID, vault.HostAuditPolicy{
		ExpectedPublicPorts: []int{39100, 20221},
	}, "127.0.0.1"); err != nil {
		t.Fatalf("UpdateBusinessHostPolicy remove: %v", err)
	}
	reverted, _, err := svc.ReconcileHostPolicy(srv.ID)
	if err != nil {
		t.Fatalf("ReconcileHostPolicy revert: %v", err)
	}
	byPortRev := make(map[int]vault.NetworkBoundaryEntry)
	for _, nb := range reverted.NetworkBoundary {
		byPortRev[nb.Port] = nb
	}
	if byPortRev[22359].ExpectedAllowed || byPortRev[22359].RiskLevel != "warning" {
		t.Fatalf("expected removed port 22359 to revert to ExpectedAllowed=false + warning, got %+v", byPortRev[22359])
	}
	if byPortRev[8888].ExpectedAllowed || byPortRev[8888].RiskLevel != "critical" {
		t.Fatalf("expected removed dashboard port 8888 to revert to critical, got %+v", byPortRev[8888])
	}
	if !byPortRev[39100].ExpectedAllowed || byPortRev[39100].RiskLevel != "safe" {
		t.Fatalf("expected retained port 39100 to stay safe, got %+v", byPortRev[39100])
	}

	// 3. Hard guardrail: Docker NAT firewall bypass on an allowlisted port STILL fires critical!
	rawBypass := ParseHostDefenseOutput(`===BIZ_HOST:LISTEN===
LP=tcp|0.0.0.0:22359|users:(("docker-proxy",pid=99,fd=3))
===BIZ_HOST:FIREWALL===
FW_BACKEND=ufw
DOCKER_NAT=-A DOCKER ! -i docker0 -p tcp -m tcp --dport 22359 -j DNAT --to-destination 172.17.0.5:22359
===BIZ_HOST:DOCKER===
DOCKER_BIN=1
DPS=aaa111|panel-ctr|example/panel:latest|0.0.0.0:22359->22359/tcp
===SNS_BIZ_HOST_END===`)
	_, bypassEvents := BuildHostDefenseSnapshotWithPolicy(
		*srv, rawBypass, vault.HostBlackhole443Result{Status: "protected"}, map[int]string{22359: "open"}, "remote:probe",
		nil, vault.HostAuditPolicy{ExpectedPublicPorts: []int{22359}}, 20, now,
	)
	if !hasRule(bypassEvents, "biz_docker_bypass_firewall") {
		t.Fatalf("expected Docker NAT firewall bypass to remain a non-exemptible hard redline even when port is in expected_public_ports, got %+v", bypassEvents)
	}
}

func TestNewAPIDomainDiscovery_NoCrossVHostLeak_LocalVHostPriority_And_Redetect(t *testing.T) {
	srv := vault.ServerView{ID: "srv-1650", Name: "[OVH]1650", Host: "147.135.38.214", Port: 22}
	now := time.Now().UTC()

	// 1. Multi-server-block Nginx file scan MUST strictly isolate each server{} block (never merge eo.aigcpro.org with ovh.aigcpro.org)
	if _, err := exec.LookPath("sh"); err == nil {
		tmpDir := t.TempDir()
		confDir := filepath.Join(tmpDir, "vhost")
		if err := os.MkdirAll(filepath.Join(confDir, "proxy", "ovh.aigcpro.org"), 0o755); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		multiConf := `
server {
    listen 80;
    listen 443 ssl;
    server_name eo.aigcpro.org;
    location ~* \.(jpg|png){1,2}$ { expires 7d; }
    location / {
        proxy_pass http://127.0.0.1:8080;
    }
}
server {
    listen 80;
    listen 443 ssl;
    server_name ovh.aigcpro.org;
    location / {
        proxy_pass http://127.0.0.1:3000;
    }
}
`
		if err := os.WriteFile(filepath.Join(confDir, "sites.conf"), []byte(multiConf), 0o600); err != nil {
			t.Fatalf("write sites.conf: %v", err)
		}
		// Disabled .bak file with eo.aigcpro.org pointing to :3000 must be skipped!
		if err := os.WriteFile(filepath.Join(confDir, "eo.aigcpro.org.conf.bak"), []byte("server { listen 443 ssl; server_name eo.aigcpro.org; proxy_pass http://127.0.0.1:3000; }\n"), 0o600); err != nil {
			t.Fatalf("write bak: %v", err)
		}

		fullDisc := BuildFullStackDiscoveryScript()
		// Slice the fallback file-based Nginx scan loop and point it at our temp confDir
		startIdx := strings.Index(fullDisc, "# Fallback file-based Nginx / Baota / 1Panel OpenResty scan")
		endIdx := strings.Index(fullDisc, "# Caddyfile domains + reverse_proxy upstreams")
		if startIdx < 0 || endIdx <= startIdx {
			t.Fatalf("failed to slice fallback nginx scan from BuildFullStackDiscoveryScript")
		}
		snippet := strings.Replace(
			fullDisc[startIdx:endIdx],
			"/etc/nginx/conf.d /etc/nginx/sites-enabled /etc/nginx/vhost /www/server/panel/vhost/nginx /www/server/panel/vhost/openresty /opt/1panel/apps/openresty/openresty/conf/conf.d /usr/local/openresty/nginx/conf/vhost /etc/openresty/conf.d",
			confDir,
			1,
		)
		outBytes, err := exec.Command("sh", "-c", snippet).CombinedOutput()
		if err != nil {
			t.Fatalf("fallback nginx file scan failed: %v\n%s", err, string(outBytes))
		}
		discOut := "===BIZ_DISC_START===\n" +
			"CTR=ddd444|new-api_1650|calciumion/new-api:latest|running|Up 5d|127.0.0.1:3000->3000/tcp\n" +
			"CTR_API=new-api_1650|http://127.0.0.1:3000/api/status|v0.9.5|AIGCPro|https://eo.aigcpro.org\n" +
			string(outBytes) +
			"\n===BIZ_DISC_END===\n"

		cands := ParseFullStackDiscoveryOutput(srv, discOut, now)
		var naCand *vault.BusinessDiscoveredCandidate
		for i := range cands {
			if cands[i].Kind == vault.BusinessKindNewAPI && cands[i].ContainerName == "new-api_1650" {
				naCand = &cands[i]
				break
			}
		}
		if naCand == nil {
			t.Fatalf("expected new-api_1650 candidate, got %+v", cands)
		}
		if naCand.InferredSiteURL != "https://ovh.aigcpro.org" {
			t.Fatalf("expected new-api_1650 InferredSiteURL=https://ovh.aigcpro.org (isolated from eo.aigcpro.org :8080 and beating server_address), got %q (reasons=%v)",
				naCand.InferredSiteURL, naCand.MatchReasons)
		}

		// Redetect must recommend ovh.aigcpro.org AND surface both vhost_matched, api_status, and vhost_other cleanly
		redet := BuildAssetRedetectResult(srv, discOut, AssetRedetectRequest{
			ServerID:      srv.ID,
			ContainerName: "new-api_1650",
		}, now)
		if redet.RecommendedSite != "https://ovh.aigcpro.org" || redet.ServerAddress != "https://eo.aigcpro.org" {
			t.Fatalf("unexpected redetect summary: %+v", redet)
		}
		var sawVhostMatched, sawAPIStatus bool
		for _, sc := range redet.SiteCandidates {
			if sc.SiteURL == "https://ovh.aigcpro.org" && sc.Source == "vhost_matched" && sc.Recommended {
				sawVhostMatched = true
			}
			if sc.SiteURL == "https://eo.aigcpro.org" && sc.Source == "api_status" && !sc.Recommended {
				sawAPIStatus = true
			}
		}
		if !sawVhostMatched || !sawAPIStatus {
			t.Fatalf("expected both vhost_matched(ovh) and api_status(eo) in SiteCandidates, got %+v", redet.SiteCandidates)
		}
	}

	// 2. Bridge-only container (no host -p mapping) MUST NOT steal an unrelated 127.0.0.1:3000 vhost (`eo.aigcpro.org`)
	bridgeOut := `===BIZ_DISC_START===
CTR=bbb222|new-api_1650|calciumion/new-api:latest|running|Up 2d|3000/tcp
CTR_IP=new-api_1650|172.18.0.5
CTR_NETMODE=new-api_1650|bridge
CTR_API=new-api_1650|http://172.18.0.5:3000/api/status|v0.9.5|OVH|https://eo.aigcpro.org
VHOST=/etc/nginx/conf.d/eo.aigcpro.org.conf|eo.aigcpro.org|1|http://127.0.0.1:3000||
VHOST=/etc/nginx/conf.d/ovh.aigcpro.org.conf|ovh.aigcpro.org|1|http://new-api_1650:3000||
===BIZ_DISC_END===`
	bridgeCands := ParseFullStackDiscoveryOutput(srv, bridgeOut, now)
	for _, c := range bridgeCands {
		if c.Kind == vault.BusinessKindNewAPI && c.ContainerName == "new-api_1650" {
			if c.InferredSiteURL != "https://ovh.aigcpro.org" {
				t.Fatalf("bridge-only new-api_1650 must match container-name vhost ovh.aigcpro.org, not host 127.0.0.1:3000 eo.aigcpro.org; got %+v", c)
			}
		}
	}

	// 3. When two local vhosts BOTH proxy to the same port, server/container name affinity ranks `ovh.aigcpro.org` above alphabetical `eo.aigcpro.org`
	tieOut := `===BIZ_DISC_START===
CTR=ccc333|new-api_1650|calciumion/new-api:latest|running|Up 2d|127.0.0.1:3000->3000/tcp
VHOST=/www/server/panel/vhost/nginx/eo.aigcpro.org.conf|eo.aigcpro.org|1|http://127.0.0.1:3000||
VHOST=/www/server/panel/vhost/nginx/ovh.aigcpro.org.conf|ovh.aigcpro.org|1|http://127.0.0.1:3000||
===BIZ_DISC_END===`
	tieCands := ParseFullStackDiscoveryOutput(srv, tieOut, now)
	if len(tieCands) != 1 || tieCands[0].InferredSiteURL != "https://ovh.aigcpro.org" {
		t.Fatalf("expected server affinity [OVH]1650 to rank ovh.aigcpro.org first over eo.aigcpro.org, got %+v", tieCands)
	}

	// 4. Inspection silent auto-backfill (service.go) MUST prefer local reverse-proxy vhost over /api/status server_address!
	store, err := vault.NewStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	defer store.Close()
	if err := store.Setup("StrongPass#2026!", "127.0.0.1"); err != nil {
		t.Fatalf("Setup: %v", err)
	}
	pw := "secret"
	createdSrv, err := store.CreateServer(vault.ServerMutationInput{
		Name: "[OVH]1650", Host: "147.135.38.214", Port: 22, Username: "root", AuthType: vault.AuthPassword, Password: &pw,
	}, "127.0.0.1")
	if err != nil {
		t.Fatalf("CreateServer: %v", err)
	}
	asset, _, err := store.UpsertBusinessAsset(vault.BusinessAssetMutationInput{
		Name:          "[OVH]1650 · new-api_1650",
		Kind:          vault.BusinessKindNewAPI,
		ServerID:      createdSrv.ID,
		ContainerName: "new-api_1650",
	}, "127.0.0.1")
	if err != nil {
		t.Fatalf("UpsertBusinessAsset: %v", err)
	}

	svc := NewService(ServiceConfig{
		Store:           store,
		DisableAutoLoop: true,
		ScriptRunner: func(ctx context.Context, serverID, script string, timeout time.Duration) (string, string, bool, error) {
			if strings.Contains(script, "===BIZ_DISC_START===") {
				return `===BIZ_DISC_START===
CTR=ddd444|new-api_1650|calciumion/new-api:latest|running|Up 5d|127.0.0.1:3000->3000/tcp
CTR_API=new-api_1650|http://127.0.0.1:3000/api/status|v0.9.5|AIGCPro|https://eo.aigcpro.org
VHOST=/www/server/panel/vhost/nginx/ovh.aigcpro.org.conf|ovh.aigcpro.org|1|http://127.0.0.1:3000||/www/wwwlogs/ovh.aigcpro.org.log
===BIZ_DISC_END===`, "", true, nil
			}
			// NewAPI inspection script returns server_address=https://eo.aigcpro.org
			return `NOW_UTC=2026-12-14T08:00:00Z
===NA_SEC:CONTAINER===
DOCKER_BIN=1
CTR_INS=ddd444|/new-api_1650|calciumion/new-api:latest|running|true|false|0|0|2026-12-10T00:00:00Z|healthy
CTR_PORTS=3000/tcp -> 127.0.0.1:3000
===NA_SEC:LOOPBACK===
LOOP_HOST_PORT=3000
LOOP_URL_USED=http://127.0.0.1:3000/api/status
LOOP_META=200|0.012
LOOP_OK=1
LOOP_SRV_ADDR=https://eo.aigcpro.org
===NA_SEC:PORTS===
LP=tcp|127.0.0.1:3000|users:(("new-api",pid=100))
===SNS_NEWAPI_END===`, "", true, nil
		},
	})
	defer svc.Close()

	if _, err := svc.InspectNow(context.Background(), InspectOptions{AssetID: asset.ID, IncludeHostPosture: false}); err != nil {
		t.Fatalf("InspectNow: %v", err)
	}
	cfgAfter, _ := store.GetBusinessSettings()
	if len(cfgAfter.Assets) != 1 || cfgAfter.Assets[0].SiteURL != "https://ovh.aigcpro.org" {
		t.Fatalf("expected InspectNow silent backfill to prioritize local vhost https://ovh.aigcpro.org over /api/status server_address eo.aigcpro.org, got %+v", cfgAfter.Assets)
	}

	// 5. newapi.ParseDiscoveryOutput must NOT match port substring :3000 against :30001
	legacyCands := newapi.ParseDiscoveryOutput(vault.ServerConfig{ID: createdSrv.ID, Name: createdSrv.Name, Host: createdSrv.Host}, `===NEWAPI_DISC_START===
DOCKER_BIN=1
CTR=ddd444|new-api_1650|calciumion/new-api:latest|running|Up 5d|127.0.0.1:3000->3000/tcp
===NEWAPI_DISC_PROXY===
NGINX_SITE=/etc/nginx/conf.d/eo.conf|eo.aigcpro.org|1|http://127.0.0.1:30001|
NGINX_SITE=/etc/nginx/conf.d/ovh.conf|ovh.aigcpro.org|1|http://127.0.0.1:3000|
===NEWAPI_DISC_END===`, now)
	if len(legacyCands) != 1 || legacyCands[0].InferredSiteURL != "https://ovh.aigcpro.org" {
		t.Fatalf("expected legacy newapi discovery to match exact :3000 (ovh.aigcpro.org) and ignore :30001 (eo.aigcpro.org), got %+v", legacyCands)
	}
}
