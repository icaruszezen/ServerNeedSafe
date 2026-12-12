package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/icaruszezen/ServerNeedSafe/internal/auth"
	"github.com/icaruszezen/ServerNeedSafe/internal/business"
	"github.com/icaruszezen/ServerNeedSafe/internal/monitor"
	"github.com/icaruszezen/ServerNeedSafe/internal/sshmanager"
	"github.com/icaruszezen/ServerNeedSafe/internal/vault"
)

func TestBusinessHostPolicyAPI_ImmediateReconcile_And_MonitorLinkage(t *testing.T) {
	store, err := vault.NewStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	defer store.Close()

	authMgr, err := auth.NewManager(time.Hour, false)
	if err != nil {
		t.Fatalf("auth.NewManager: %v", err)
	}
	sshMgr := sshmanager.NewManager(store)
	monEng := monitor.NewEngine(store, sshMgr)
	bizSvc := business.NewService(business.ServiceConfig{
		Store:           store,
		Monitor:         monEng,
		DisableAutoLoop: true,
	})

	srv := NewServer(Config{
		Store:                  store,
		Auth:                   authMgr,
		SSH:                    sshMgr,
		Monitor:                monEng,
		Business:               bizSvc,
		DisableAutoUpdateCheck: true,
		DisableAutoVulnSync:    true,
		DisableAutoQQBot:       true,
		DisableAutoNewAPI:      true,
		DisableAutoBusiness:    true,
	})
	defer srv.Close()

	if err := store.Setup("Admin#StrongPass123", "127.0.0.1"); err != nil {
		t.Fatalf("Setup: %v", err)
	}
	sess, err := authMgr.CreateSession(store.AuthVersion(), "127.0.0.1", "test-agent")
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}

	pw := "secret"
	srvView, err := store.CreateServer(vault.ServerMutationInput{
		Name:     "hybrid-policy-node",
		Host:     "38.92.27.62", // public host so SSRF & Egress also run
		Port:     22,
		Username: "root",
		AuthType: vault.AuthPassword,
		Password: &pw,
	}, "127.0.0.1")
	if err != nil {
		t.Fatalf("CreateServer: %v", err)
	}

	// Enable ssh_new_login_ip and firewall_inactive in monitor rules
	monSettings, monRules, err := store.GetMonitorPolicy()
	if err != nil {
		t.Fatalf("GetMonitorPolicy: %v", err)
	}
	monSettings.CollectSecurity = true
	for i := range monRules {
		if monRules[i].Kind == "ssh_new_login_ip" || monRules[i].Kind == "firewall_inactive" {
			monRules[i].Enabled = true
			monRules[i].ConsecutiveCount = 1
		}
	}
	if _, _, err := store.UpdateMonitorPolicy(monSettings, monRules, "127.0.0.1"); err != nil {
		t.Fatalf("UpdateMonitorPolicy: %v", err)
	}

	// 1. Seed a baseline monitor snapshot with known IP 198.51.100.1, then a second snapshot with:
	//    - FirewallStatus=inactive -> fires firewall_inactive
	//    - New private IP 192.168.50.88 -> fires ssh_new_login_ip (private)
	//    - New public IP 203.0.113.99 -> fires ssh_new_login_ip (public)
	now := time.Now().UTC()
	baseSnap := &vault.ServerMonitorSnapshot{
		ServerID:       srvView.ID,
		Reachable:      true,
		CollectionTier: "full",
		CollectedAt:    now.Add(-2 * time.Minute),
		Security: vault.SecurityPostureStat{
			FirewallStatus: "active",
			RecentSSHLogins: []vault.SSHLoginEvent{
				{User: "root", FromIP: "198.51.100.1", Method: "publickey", Timestamp: "Dec 12 01:00:00"},
			},
		},
	}
	if _, _, _, err := store.RecordMonitorSnapshots([]*vault.ServerMonitorSnapshot{baseSnap}); err != nil {
		t.Fatalf("RecordMonitorSnapshots base: %v", err)
	}
	breachSnap := &vault.ServerMonitorSnapshot{
		ServerID:       srvView.ID,
		Reachable:      true,
		CollectionTier: "full",
		CollectedAt:    now.Add(-1 * time.Minute),
		Security: vault.SecurityPostureStat{
			FirewallStatus: "inactive",
			FirewallDetail: "ufw",
			RecentSSHLogins: []vault.SSHLoginEvent{
				{User: "root", FromIP: "198.51.100.1", Method: "publickey", Timestamp: "Dec 12 01:00:00"},
				{User: "root", FromIP: "192.168.50.88", Method: "publickey", Timestamp: "Dec 12 01:01:00"},
				{User: "root", FromIP: "203.0.113.99", Method: "publickey", Timestamp: "Dec 12 01:02:00"},
			},
		},
	}
	if _, _, _, err := store.RecordMonitorSnapshots([]*vault.ServerMonitorSnapshot{breachSnap}); err != nil {
		t.Fatalf("RecordMonitorSnapshots breach: %v", err)
	}

	// 2. Seed a Business HostDefenseSnapshot with sshd password auth, dockge docker.sock + no_mem_limit, and 100.96.0.20:5432 SSRF
	raw := business.ParseHostDefenseOutput(`===BIZ_HOST:LISTEN===
LP=tcp|0.0.0.0:443|users:(("nginx",pid=101,fd=6))
LP=tcp|100.96.0.20:5432|users:(("docker-proxy",pid=202,fd=4))
===BIZ_HOST:FIREWALL===
FW_BACKEND=ufw
FW_RULE=443/tcp ALLOW IN Anywhere
===BIZ_HOST:DOCKER===
DOCKER_BIN=1
DINS=2e3451769f89|/dockge|louislam/dockge:1|false|bridge||root|0|512|/var/run/docker.sock:/var/run/docker.sock;|/var/run/docker.sock;
===BIZ_HOST:SSHD===
SSHD=passwordauthentication=yes
SSHD=permitrootlogin=yes
SSHD=permitemptypasswords=no
===BIZ_HOST:EGRESS_IMDS===
EG_CHECKED=1
IMDS_V1_CODE=000
===SNS_BIZ_HOST_END===`)
	hsnap, hevs := business.BuildHostDefenseSnapshot(
		*srvView, raw, vault.HostBlackhole443Result{Checked: true, Status: "protected"},
		map[int]string{443: "open"}, "local", nil, 50, now,
	)
	if _, _, err := store.RecordHostDefenseSweep(hsnap, hevs, map[string]bool{
		"biz_sshd_effective_weak":         true,
		"biz_container_security_baseline": true,
		"biz_ssrf_colocation_jump":        true,
		"biz_egress_unrestricted":         true,
	}); err != nil {
		t.Fatalf("RecordHostDefenseSweep: %v", err)
	}

	putPolicy := func(pol vault.HostAuditPolicy) *httptest.ResponseRecorder {
		t.Helper()
		b, _ := json.Marshal(pol)
		req := httptest.NewRequest(http.MethodPut, "/api/business/hosts/"+srvView.ID+"/policy", bytes.NewReader(b))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+sess.Token)
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		return rec
	}

	// 3. Attempting to exempt a hard redline via HTTP API must fail with 400
	recBad := putPolicy(vault.HostAuditPolicy{
		ExemptedRules: []string{"biz_privilege_inversion"},
	})
	if recBad.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for hard-redline exemption, got %d: %s", recBad.Code, recBad.Body.String())
	}

	// 4. Save valid granular host policy:
	//    - AllowSSHPasswordAuth -> resolves biz_sshd_effective_weak immediately
	//    - ExpectedLocalPorts:[5432] -> resolves biz_ssrf_colocation_jump & biz_egress_unrestricted immediately
	//    - ContainerExemptions dockge:[docker_sock] -> downgrades dockge from critical -> warning (still catches no_mem_limit)
	//    - AllowFirewallInactive & IgnorePrivateSSHNewIP -> resolves firewall_inactive & 192.168.50.88, keeps 203.0.113.99 firing!
	recOK := putPolicy(vault.HostAuditPolicy{
		AllowSSHPasswordAuth:  true,
		AllowFirewallInactive: true,
		IgnorePrivateSSHNewIP: true,
		ExpectedLocalPorts:    []int{5432},
		ContainerExemptions: []vault.ContainerExemptionRule{
			{Container: "dockge", AllowedChecks: []string{"docker_sock"}},
		},
		Notes: "allow password auth + expected 5432 + dockge docker.sock",
	})
	if recOK.Code != http.StatusOK {
		t.Fatalf("expected 200 OK saving valid host policy, got %d: %s", recOK.Code, recOK.Body.String())
	}
	var resBody struct {
		OK                    bool                       `json:"ok"`
		HostSnapshot          *vault.HostDefenseSnapshot `json:"host_snapshot"`
		ResolvedMonitorAlerts int                        `json:"resolved_monitor_alerts"`
		BusinessActiveAlerts  int                        `json:"business_active_alerts"`
	}
	if err := json.Unmarshal(recOK.Body.Bytes(), &resBody); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if !resBody.OK || resBody.HostSnapshot == nil {
		t.Fatalf("expected ok + host_snapshot, got %+v", resBody)
	}
	if resBody.ResolvedMonitorAlerts != 2 {
		t.Fatalf("expected 2 resolved monitor alerts (firewall_inactive + private ssh IP), got %d", resBody.ResolvedMonitorAlerts)
	}
	// Only biz_container_security_baseline (warning: dockge missing mem_limit) should remain active!
	if resBody.BusinessActiveAlerts != 1 || resBody.HostSnapshot.CriticalCount != 0 || resBody.HostSnapshot.WarningCount != 1 {
		t.Fatalf("expected 1 warning (dockge mem_limit) and 0 criticals, got active=%d crit=%d warn=%d",
			resBody.BusinessActiveAlerts, resBody.HostSnapshot.CriticalCount, resBody.HostSnapshot.WarningCount)
	}

	// Verify monitor alerts: firewall_inactive & 192.168.50.88 resolved, public 203.0.113.99 STILL firing!
	alerts, err := store.ListMonitorAlerts("all", srvView.ID, 50)
	if err != nil {
		t.Fatalf("ListMonitorAlerts: %v", err)
	}
	pubSSHStillFiring := false
	for _, al := range alerts {
		if al.RuleKind == "firewall_inactive" && al.Status != vault.AlertStatusResolved {
			t.Errorf("firewall_inactive should be resolved, got %s", al.Status)
		}
		if al.RuleKind == "ssh_new_login_ip" && strings.HasSuffix(al.DedupKey, "|192.168.50.88") && al.Status != vault.AlertStatusResolved {
			t.Errorf("private IP ssh_new_login_ip should be resolved, got %s", al.Status)
		}
		if al.RuleKind == "ssh_new_login_ip" && strings.HasSuffix(al.DedupKey, "|203.0.113.99") && al.Status == vault.AlertStatusFiring {
			pubSSHStillFiring = true
		}
	}
	if !pubSSHStillFiring {
		t.Errorf("unknown PUBLIC IP 203.0.113.99 ssh_new_login_ip MUST remain firing, alerts=%+v", alerts)
	}

	// 5. Verify a subsequent monitor snapshot with firewall_inactive + new private IP 10.0.0.9 stays quiet!
	nextSnap := &vault.ServerMonitorSnapshot{
		ServerID:       srvView.ID,
		Reachable:      true,
		CollectionTier: "full",
		CollectedAt:    now.Add(10 * time.Second),
		Security: vault.SecurityPostureStat{
			FirewallStatus: "inactive",
			FirewallDetail: "ufw",
			RecentSSHLogins: []vault.SSHLoginEvent{
				{User: "root", FromIP: "198.51.100.1", Method: "publickey", Timestamp: "Dec 12 01:00:00"},
				{User: "root", FromIP: "10.0.0.9", Method: "publickey", Timestamp: "Dec 12 01:05:00"},
			},
		},
	}
	trigNext, _, _, err := store.RecordMonitorSnapshots([]*vault.ServerMonitorSnapshot{nextSnap})
	if err != nil {
		t.Fatalf("RecordMonitorSnapshots next: %v", err)
	}
	for _, al := range trigNext {
		if al.RuleKind == "firewall_inactive" || (al.RuleKind == "ssh_new_login_ip" && strings.HasSuffix(al.DedupKey, "|10.0.0.9")) {
			t.Errorf("exempted monitor alert should not re-trigger: %+v", al)
		}
	}

	// 6. Clearing host policy immediately restores biz_sshd_effective_weak without SSH!
	recReset := putPolicy(vault.HostAuditPolicy{})
	if recReset.Code != http.StatusOK {
		t.Fatalf("expected 200 clearing host policy, got %d: %s", recReset.Code, recReset.Body.String())
	}
	var resetBody struct {
		HostSnapshot         *vault.HostDefenseSnapshot `json:"host_snapshot"`
		BusinessActiveAlerts int                        `json:"business_active_alerts"`
	}
	if err := json.Unmarshal(recReset.Body.Bytes(), &resetBody); err != nil {
		t.Fatalf("decode reset response: %v", err)
	}
	if resetBody.HostSnapshot == nil || resetBody.HostSnapshot.CriticalCount < 2 || resetBody.BusinessActiveAlerts < 4 {
		t.Fatalf("expected clearing host policy to restore critical alerts from cached snapshot, got %+v", resetBody)
	}
}
