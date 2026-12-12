package business

import (
	"strings"
	"testing"
	"time"

	"github.com/icaruszezen/ServerNeedSafe/internal/vault"
)

func TestHostAuditPolicy_HardRedlinesRejected(t *testing.T) {
	redlines := []string{
		"biz_privilege_inversion",
		"biz_imdsv1_exposed",
		"biz_docker_bypass_firewall",
		"biz_internal_port_public",
		"biz_webroot_ioc_or_backup",
	}
	for _, rk := range redlines {
		if _, err := vault.ValidateHostAuditPolicyStrict(vault.HostAuditPolicy{
			ExemptedRules: []string{rk},
		}); err == nil {
			t.Errorf("expected ValidateHostAuditPolicyStrict to reject hard redline %s", rk)
		}
	}

	// Invalid ports / container checks rejected
	if _, err := vault.ValidateHostAuditPolicyStrict(vault.HostAuditPolicy{
		ExpectedLocalPorts: []int{70000},
	}); err == nil {
		t.Errorf("expected invalid port >65535 to be rejected")
	}
	if _, err := vault.ValidateHostAuditPolicyStrict(vault.HostAuditPolicy{
		ContainerExemptions: []vault.ContainerExemptionRule{{Container: "dockge", AllowedChecks: []string{"bogus_check"}}},
	}); err == nil {
		t.Errorf("expected unknown container check token to be rejected")
	}

	// Defense-in-depth: even if hard redlines are forced into struct directly, EvaluateHostDefenseSnapshot STILL fires them.
	now := time.Now().UTC()
	raw := ParseHostDefenseOutput(`===BIZ_HOST:LISTEN===
LP=tcp|0.0.0.0:443|users:(("nginx",pid=101,fd=6))
LP=tcp|0.0.0.0:3306|users:(("docker-proxy",pid=202,fd=4))
===BIZ_HOST:FIREWALL===
FW_BACKEND=ufw
FW_RULE=443/tcp ALLOW IN Anywhere
DOCKER_NAT=-A DOCKER ! -i docker0 -p tcp -m tcp --dport 3306 -j DNAT --to-destination 172.17.0.2:3306
===BIZ_HOST:DOCKER===
DOCKER_BIN=1
DPS=abc123456789|db|mysql:8|0.0.0.0:3306->3306/tcp
===BIZ_HOST:PRIV_INV===
PI=exe|334205|ipfilter|/www/server/monitor/ipfilter|bt-monitor|bt-monitor|700
===BIZ_HOST:EGRESS_IMDS===
EG_CHECKED=1
IMDS_V1_CODE=200
===BIZ_HOST:WEBROOT===
WR_BAK=/var/www/html/backup.sql
===SNS_BIZ_HOST_END===`)
	srv := vault.ServerView{ID: "srv-hard", Name: "prod-hard", Host: "45.151.148.133", Port: 22}
	maliciousPol := vault.HostAuditPolicy{
		ExemptedRules: redlines,
	}
	_, events := BuildHostDefenseSnapshotWithPolicy(
		srv, raw, vault.HostBlackhole443Result{Checked: true, Status: "protected"},
		map[int]string{443: "open", 3306: "open"}, "remote:p1", nil, maliciousPol, 40, now,
	)
	fired := make(map[string]bool)
	for _, ev := range events {
		fired[ev.RuleKind] = true
	}
	for _, rk := range redlines {
		if !fired[rk] {
			t.Errorf("hard redline %s must STILL fire even if passed in ExemptedRules", rk)
		}
	}
}

func TestHostAuditPolicy_SSHPasswordAllowance_And_EmptyPasswordGuardrail(t *testing.T) {
	now := time.Now().UTC()
	lanSrv := vault.ServerView{ID: "srv-router", Name: "软路由", Host: "192.168.2.1", Port: 22}
	rawPwd := ParseHostDefenseOutput(`===BIZ_HOST:SSHD===
SSHD=passwordauthentication=yes
SSHD=kbdinteractiveauthentication=yes
SSHD=permitrootlogin=yes
SSHD=permitemptypasswords=no
===SNS_BIZ_HOST_END===`)

	// 1. Default strict policy: private host STILL fires critical biz_sshd_effective_weak
	snapDefault, evDefault := BuildHostDefenseSnapshot(lanSrv, rawPwd, vault.HostBlackhole443Result{Status: "unchecked"}, nil, "", nil, 30, now)
	if len(snapDefault.SSHDPosture.WeakFindings) != 3 || len(evDefault) != 1 || evDefault[0].RuleKind != "biz_sshd_effective_weak" {
		t.Fatalf("default strict policy should still alert on LAN ssh password auth, snap=%+v events=%+v", snapDefault.SSHDPosture, evDefault)
	}

	// 2. Opt-in AllowSSHPasswordAuth: resolves alert & score=100 while preserving raw ExemptedFindings for audit transparency
	pol := vault.HostAuditPolicy{AllowSSHPasswordAuth: true}
	snapAllowed, evAllowed := EvaluateHostDefenseSnapshot(snapDefault, lanSrv.Port, pol, now)
	if len(evAllowed) != 0 {
		t.Fatalf("expected 0 events with AllowSSHPasswordAuth=true, got %+v", evAllowed)
	}
	if snapAllowed.DefenseScore != 100 || snapAllowed.RiskLevel != vault.BusinessThreatSafe {
		t.Fatalf("expected score=100 safe, got score=%d risk=%s", snapAllowed.DefenseScore, snapAllowed.RiskLevel)
	}
	if !snapAllowed.SSHDPosture.PolicyExempted || len(snapAllowed.SSHDPosture.ExemptedFindings) != 3 || len(snapAllowed.SSHDPosture.WeakFindings) != 0 {
		t.Fatalf("expected transparent ExemptedFindings(3) and empty WeakFindings, got %+v", snapAllowed.SSHDPosture)
	}

	// 3. Re-evaluating with empty policy immediately restores the alert from cached raw SSHD fields
	snapReverted, evReverted := EvaluateHostDefenseSnapshot(snapAllowed, lanSrv.Port, vault.HostAuditPolicy{}, now)
	if len(evReverted) != 1 || len(snapReverted.SSHDPosture.WeakFindings) != 3 {
		t.Fatalf("expected clearing policy to restore biz_sshd_effective_weak immediately, got %+v", evReverted)
	}

	// 4. Hard guardrail: PermitEmptyPasswords=yes MUST ALWAYS fire Critical even when AllowSSHPasswordAuth=true
	rawEmpty := ParseHostDefenseOutput(`===BIZ_HOST:SSHD===
SSHD=passwordauthentication=yes
SSHD=permitrootlogin=yes
SSHD=permitemptypasswords=yes
===SNS_BIZ_HOST_END===`)
	snapEmpty, evEmpty := BuildHostDefenseSnapshotWithPolicy(lanSrv, rawEmpty, vault.HostBlackhole443Result{Status: "unchecked"}, nil, "", nil, pol, 30, now)
	if len(evEmpty) != 1 || evEmpty[0].RuleKind != "biz_sshd_effective_weak" || evEmpty[0].Severity != vault.SeverityCritical {
		t.Fatalf("PermitEmptyPasswords=yes must ALWAYS fire critical even with AllowSSHPasswordAuth, got %+v", evEmpty)
	}
	if len(snapEmpty.SSHDPosture.WeakFindings) != 1 || !strings.Contains(snapEmpty.SSHDPosture.WeakFindings[0], "PermitEmptyPasswords") {
		t.Fatalf("expected only PermitEmptyPasswords in WeakFindings, got %+v", snapEmpty.SSHDPosture.WeakFindings)
	}
	if len(snapEmpty.SSHDPosture.ExemptedFindings) != 2 {
		t.Fatalf("expected password findings transparently recorded in ExemptedFindings, got %+v", snapEmpty.SSHDPosture.ExemptedFindings)
	}
}

func TestHostAuditPolicy_ContainerGranularExemptions(t *testing.T) {
	now := time.Now().UTC()
	srv := vault.ServerView{ID: "srv-mac", Name: "macmini", Host: "192.168.50.111", Port: 22}
	raw := ParseHostDefenseOutput(`===BIZ_HOST:DOCKER===
DOCKER_BIN=1
DINS=2e3451769f89|/dockge|louislam/dockge:1|false|bridge||root|0|0|/var/run/docker.sock:/var/run/docker.sock;|/var/run/docker.sock;
DINS=7f02b6fb256e|/3xui_node|ghcr.io/mhsanaei/3x-ui:latest|false|host||root|1073741824|512||
===SNS_BIZ_HOST_END===`)

	// Default strict: dockge is critical (docker.sock + no_mem + no_pid), 3xui_node is warning (host_network)
	snap0, ev0 := BuildHostDefenseSnapshot(srv, raw, vault.HostBlackhole443Result{Status: "unchecked"}, nil, "", nil, 40, now)
	if len(ev0) != 1 || ev0[0].Severity != vault.SeverityCritical {
		t.Fatalf("expected critical container baseline alert by default, got %+v", ev0)
	}

	// Exempt ONLY docker_sock on dockge and host_network on 3xui_node:
	// -> 3xui_node becomes fully exempted (transparently preserved)
	// -> dockge drops from critical -> warning (still catches no_mem_limit & no_pid_limit!)
	pol := vault.HostAuditPolicy{
		ContainerExemptions: []vault.ContainerExemptionRule{
			{Container: "dockge", AllowedChecks: []string{"docker_sock"}},
			{Container: "3xui_node", AllowedChecks: []string{"host_network"}},
		},
	}
	snap1, ev1 := EvaluateHostDefenseSnapshot(snap0, 22, pol, now)
	if len(ev1) != 1 || ev1[0].Severity != vault.SeverityWarning || ev1[0].MetricText != "1 个容器" {
		t.Fatalf("expected warning for 1 remaining container (dockge limits), got %+v", ev1)
	}
	byName := map[string]vault.ContainerSecurityFinding{}
	for _, c := range snap1.ContainerRisks {
		byName[c.Name] = c
	}
	if dg := byName["dockge"]; dg.Severity != "warning" || len(dg.Issues) != 2 || len(dg.ExemptedIssues) != 1 || dg.PolicyExempted {
		t.Fatalf("dockge should be warning with 2 remaining limit issues & 1 exempted docker.sock, got %+v", dg)
	}
	if xu := byName["3xui_node"]; !xu.PolicyExempted || xu.Severity != "exempted" || len(xu.Issues) != 0 || len(xu.ExemptedIssues) != 1 {
		t.Fatalf("3xui_node should be fully exempted transparently, got %+v", xu)
	}

	// Exempt limits on dockge as well -> 0 active events, score=100, both containers still visible as exempted
	polFull := vault.HostAuditPolicy{
		ContainerExemptions: []vault.ContainerExemptionRule{
			{Container: "dockge", AllowedChecks: []string{"docker_sock", "no_mem_limit", "no_pid_limit"}},
			{Container: "3xui_node", AllowedChecks: []string{"host_network"}},
		},
	}
	snap2, ev2 := EvaluateHostDefenseSnapshot(snap1, 22, polFull, now)
	if len(ev2) != 0 || snap2.DefenseScore != 100 || len(snap2.ContainerRisks) != 2 {
		t.Fatalf("expected 0 events, score=100, 2 transparent exempted containers, got ev=%+v score=%d ctrs=%+v", ev2, snap2.DefenseScore, snap2.ContainerRisks)
	}
}

func TestHostAuditPolicy_SSRFColocation_EgressLinkage_BareMetal_And_ExpectedPorts(t *testing.T) {
	now := time.Now().UTC()
	srv := vault.ServerView{ID: "srv-fs", Name: "[fiberstate]los9950x", Host: "38.92.27.62", Port: 22}

	// 1. Bare-metal host (IMDS_V1_CODE=000) with :443 nginx + 100.96.0.20:5432 postgres, NO egress rules
	rawBareNoEgress := ParseHostDefenseOutput(`===BIZ_HOST:LISTEN===
LP=tcp|0.0.0.0:443|users:(("nginx",pid=101,fd=6))
LP=tcp|100.96.0.20:5432|users:(("docker-proxy",pid=202,fd=4))
===BIZ_HOST:FIREWALL===
FW_BACKEND=ufw
FW_RULE=443/tcp ALLOW IN Anywhere
===BIZ_HOST:EGRESS_IMDS===
EG_CHECKED=1
IMDS_V1_CODE=000
===SNS_BIZ_HOST_END===`)
	snapNoEg, evNoEg := BuildHostDefenseSnapshot(srv, rawBareNoEgress, vault.HostBlackhole443Result{Checked: true, Status: "protected"}, map[int]string{443: "open"}, "local", nil, 50, now)
	firedNoEg := map[string]vault.BusinessSecurityEvent{}
	for _, ev := range evNoEg {
		firedNoEg[ev.RuleKind] = ev
	}
	if _, ok := firedNoEg["biz_ssrf_colocation_jump"]; !ok {
		t.Fatalf("expected biz_ssrf_colocation_jump without egress or allowlist")
	}
	if egEv, ok := firedNoEg["biz_egress_unrestricted"]; !ok {
		t.Fatalf("expected biz_egress_unrestricted without private-net egress rule")
	} else if strings.Contains(egEv.Summary, "169.254.169.254") {
		t.Errorf("bare-metal host with unreachable IMDS (000) should not nag about 169.254.169.254, got summary=%q", egEv.Summary)
	}

	// 2. Bare-metal host WITH private-net DOCKER-USER drop (no 169.254 rule needed):
	// BOTH biz_egress_unrestricted AND biz_ssrf_colocation_jump auto-resolve!
	rawBareWithEgress := ParseHostDefenseOutput(`===BIZ_HOST:LISTEN===
LP=tcp|0.0.0.0:443|users:(("nginx",pid=101,fd=6))
LP=tcp|100.96.0.20:5432|users:(("docker-proxy",pid=202,fd=4))
===BIZ_HOST:FIREWALL===
FW_BACKEND=ufw
FW_RULE=443/tcp ALLOW IN Anywhere
===BIZ_HOST:EGRESS_IMDS===
EG_CHECKED=1
IMDS_V1_CODE=000
EG_DOCKER=-A DOCKER-USER -s 172.18.0.0/16 -d 10.0.0.0/8 -j DROP
===SNS_BIZ_HOST_END===`)
	snapWithEg, evWithEg := BuildHostDefenseSnapshot(srv, rawBareWithEgress, vault.HostBlackhole443Result{Checked: true, Status: "protected"}, map[int]string{443: "open"}, "local", nil, 50, now)
	if len(evWithEg) != 0 || snapWithEg.SSRFRisk.RiskLevel != "safe" || !snapWithEg.SSRFRisk.PolicyExempted || snapWithEg.DefenseScore != 100 {
		t.Fatalf("bare-metal host with private egress isolation should auto-clear SSRF+Egress alerts, got events=%+v ssrf=%+v score=%d", evWithEg, snapWithEg.SSRFRisk, snapWithEg.DefenseScore)
	}

	// 3. Cloud VM (IMDS_V1_CODE=401): metadata server exists -> private-net drop alone is NOT enough without 169.254 block!
	rawCloud401 := ParseHostDefenseOutput(`===BIZ_HOST:LISTEN===
LP=tcp|0.0.0.0:443|users:(("nginx",pid=101,fd=6))
LP=tcp|127.0.0.1:5432|users:(("postgres",pid=202,fd=4))
===BIZ_HOST:FIREWALL===
FW_BACKEND=ufw
FW_RULE=443/tcp ALLOW IN Anywhere
===BIZ_HOST:EGRESS_IMDS===
EG_CHECKED=1
IMDS_V1_CODE=401
EG_DOCKER=-A DOCKER-USER -d 10.0.0.0/8 -j DROP
===SNS_BIZ_HOST_END===`)
	_, evCloud := BuildHostDefenseSnapshot(srv, rawCloud401, vault.HostBlackhole443Result{Checked: true, Status: "protected"}, map[int]string{443: "open"}, "local", nil, 50, now)
	foundCloudEg := false
	for _, ev := range evCloud {
		if ev.RuleKind == "biz_egress_unrestricted" {
			foundCloudEg = true
		}
	}
	if !foundCloudEg {
		t.Fatalf("cloud VM (IMDS 401) without 169.254 egress block must still fire biz_egress_unrestricted, got %+v", evCloud)
	}

	// 4. ExpectedLocalPorts: [5432] exempts non-public 100.96.0.20:5432 and silences both SSRF + Egress alerts
	snapPortAllow, evPortAllow := EvaluateHostDefenseSnapshot(snapNoEg, 22, vault.HostAuditPolicy{ExpectedLocalPorts: []int{5432}}, now)
	if len(evPortAllow) != 0 || snapPortAllow.SSRFRisk.RiskLevel != "safe" || !snapPortAllow.SSRFRisk.LocalHighRiskListeners[0].Exempted {
		t.Fatalf("expected non-public :5432 allowlist to clear SSRF & Egress alerts, got events=%+v ssrf=%+v", evPortAllow, snapPortAllow.SSRFRisk)
	}

	// 5. GUARDRAIL: if :5432 binds to 0.0.0.0 (PublicExposed=true), ExpectedLocalPorts MUST NOT exempt it!
	rawPublicPG := ParseHostDefenseOutput(`===BIZ_HOST:LISTEN===
LP=tcp|0.0.0.0:443|users:(("nginx",pid=101,fd=6))
LP=tcp|0.0.0.0:5432|users:(("postgres",pid=202,fd=4))
===BIZ_HOST:FIREWALL===
FW_BACKEND=none
===BIZ_HOST:EGRESS_IMDS===
EG_CHECKED=1
IMDS_V1_CODE=000
===SNS_BIZ_HOST_END===`)
	snapPubPG, evPubPG := BuildHostDefenseSnapshotWithPolicy(
		srv, rawPublicPG, vault.HostBlackhole443Result{Checked: true, Status: "protected"},
		map[int]string{443: "open", 5432: "open"}, "local", nil,
		vault.HostAuditPolicy{ExpectedLocalPorts: []int{5432}}, 50, now,
	)
	firedPubPG := map[string]bool{}
	for _, ev := range evPubPG {
		firedPubPG[ev.RuleKind] = true
	}
	if !firedPubPG["biz_internal_port_public"] || !firedPubPG["biz_ssrf_colocation_jump"] {
		t.Fatalf("0.0.0.0:5432 must NEVER be exempted by ExpectedLocalPorts, got events=%+v ssrf=%+v", evPubPG, snapPubPG.SSRFRisk)
	}
}

func TestHostAudit_RemediationHints_ExePlusX_And_Xray443(t *testing.T) {
	now := time.Now().UTC()

	// 1. Privilege inversion on exe (/www/server/monitor/ipfilter) must recommend 0750/0700 (+x), NOT 0600/0640!
	rawPI := ParseHostDefenseOutput(`===BIZ_HOST:LISTEN===
LP=tcp|0.0.0.0:443|users:(("nginx",pid=101,fd=6))
===BIZ_HOST:PRIV_INV===
PI=exe|334205|ipfilter|/www/server/monitor/ipfilter|bt-monitor|bt-monitor|700
PI=parent_dir|334205|ipfilter|/www/server/monitor|bt-monitor|bt-monitor|710
===SNS_BIZ_HOST_END===`)
	srvPI := vault.ServerView{ID: "srv-vps", Name: "[OVH]VPS6c", Host: "15.204.120.61", Port: 22}
	snapPI, evPI := BuildHostDefenseSnapshot(srvPI, rawPI, vault.HostBlackhole443Result{Checked: true, Status: "protected"}, map[int]string{443: "open"}, "local", nil, 30, now)
	var piEvent *vault.BusinessSecurityEvent
	for i := range evPI {
		if evPI[i].RuleKind == "biz_privilege_inversion" {
			piEvent = &evPI[i]
		}
	}
	if piEvent == nil {
		t.Fatalf("expected biz_privilege_inversion event")
	}
	if !strings.Contains(piEvent.ChokePoint, "0750/0700") || !strings.Contains(piEvent.ChokePoint, "+x") {
		t.Errorf("expected exe privilege inversion choke point to preserve +x (0750/0700), got %q", piEvent.ChokePoint)
	}
	chains, _ := SynthesizeAttackChains([]vault.ServerView{srvPI}, nil, map[string]*vault.HostDefenseSnapshot{srvPI.ID: snapPI}, nil, now)
	if len(chains) != 1 || len(chains[0].RemediationSteps) == 0 {
		t.Fatalf("expected 1 web_priv_inversion_root chain, got %+v", chains)
	}
	step0 := chains[0].RemediationSteps[0]
	if !strings.Contains(step0, "0750/0700") || strings.Contains(step0, "0600/0640") {
		t.Errorf("Chain 2 first remediation step for exe must suggest 0750/0700 (+x), never 0600/0640; got %q", step0)
	}

	// 2. :443 listened by xray-linux-amd64 -> guidance must suggest rejectUnknownSni: true, NOT Nginx default_server!
	rawXray := ParseHostDefenseOutput(`===BIZ_HOST:LISTEN===
LP=tcp|0.0.0.0:443|users:(("xray-linux-amd6",pid=40374,fd=8))
LP=tcp|0.0.0.0:80|users:(("nginx",pid=836780,fd=6))
===SNS_BIZ_HOST_END===`)
	srvXray := vault.ServerView{ID: "srv-dmit", Name: "[dmit]AN3Pro", Host: "179.255.122.47", Port: 22}
	bhLeaked := vault.HostBlackhole443Result{
		Checked:     true,
		TargetIP:    srvXray.Host,
		Port443Open: true,
		NoSNILeaked: true,
		LeakedSANs:  []string{"dmit.as3.pro.aigcpro.org"},
		Status:      "leaked",
		Detail:      "泄露证书域名 SAN (dmit.as3.pro.aigcpro.org)",
	}
	snapXray, evXray := BuildHostDefenseSnapshot(srvXray, rawXray, bhLeaked, map[int]string{443: "open"}, "local", nil, 30, now)
	if snapXray.Blackhole443.ListenerProcess != "xray-linux-amd6" {
		t.Fatalf("expected ListenerProcess=xray-linux-amd6, got %q", snapXray.Blackhole443.ListenerProcess)
	}
	var bhEv *vault.BusinessSecurityEvent
	for i := range evXray {
		if evXray[i].RuleKind == "biz_443_blackhole_missing" {
			bhEv = &evXray[i]
		}
	}
	if bhEv == nil {
		t.Fatalf("expected biz_443_blackhole_missing event")
	}
	if !strings.Contains(bhEv.ChokePoint, "rejectUnknownSni") || !strings.Contains(bhEv.RemediationHint, "xray-linux-amd6") {
		t.Errorf("expected Xray-specific rejectUnknownSni guidance, got choke=%q hint=%q", bhEv.ChokePoint, bhEv.RemediationHint)
	}
}
