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

func TestPhase2_IMDSv1_Egress_WireGuard_PolicyRouting_Components(t *testing.T) {
	now := time.Now().UTC()
	stdout := `===BIZ_HOST:LISTEN===
LP=tcp|0.0.0.0:443|users:(("nginx",pid=101,fd=6))
LP=tcp|127.0.0.1:6379|users:(("redis-server",pid=202,fd=6))
===BIZ_HOST:FIREWALL===
FW_BACKEND=ufw
FW_RULE=443/tcp ALLOW IN Anywhere
===BIZ_HOST:TUNNEL_MESH===
IP_FORWARD=1
WG_PEER=wg0|AbCd1234|0.0.0.0/0,10.0.0.0/8
IP_RULE=100: from all lookup 99
IP_RT=default via 10.99.0.1 dev wg0 table 99
DOCKER_BR=docker0|172.17.0.1/16
===BIZ_HOST:EGRESS_IMDS===
IMDS_V1_CODE=200
===BIZ_HOST:COMPONENTS===
OS_ID=ubuntu
OS_VERSION_ID=22.04
COMP=linux-kernel|Linux Kernel|6.1.0-21-amd64
COMP=openssh|OpenSSH|OpenSSH_8.9p1 Ubuntu-3ubuntu0.6, OpenSSL 3.0.2
COMP=nginx|Nginx|nginx version: nginx/1.25.3 (Ubuntu)
NGINX_ARGS=configure arguments: --with-http_ssl_module --with-http_v2_module --with-http_v3_module
COMP=frp|FRP|0.60.0
DPKG=openssh-server|1:8.9p1-3ubuntu0.6
===SNS_BIZ_HOST_END===
`
	raw := ParseHostDefenseOutput(stdout)
	if !raw.EgressAudit.IMDSv1Exposed {
		t.Fatalf("expected IMDSv1Exposed=true")
	}
	if len(raw.TunnelMesh.WireGuardBroadPeers) == 0 {
		t.Fatalf("expected broad WireGuard peer detection")
	}
	if len(raw.TunnelMesh.PolicyRouteAnomalies) == 0 {
		t.Fatalf("expected Linux policy route anomaly detection")
	}
	if len(raw.Components) < 4 {
		t.Fatalf("expected collected components, got %+v", raw.Components)
	}
	foundNgxMod := false
	foundSSHDPKG := false
	for _, c := range raw.Components {
		if c.ComponentID == "nginx" && len(c.LoadedModules) >= 3 {
			foundNgxMod = true
		}
		if c.ComponentID == "openssh" && c.DistroPkgVersion == "1:8.9p1-3ubuntu0.6" {
			foundSSHDPKG = true
		}
	}
	if !foundNgxMod || !foundSSHDPKG {
		t.Fatalf("expected nginx modules and openssh dpkg version, components=%+v", raw.Components)
	}

	srv := vault.ServerView{ID: "srv-cloud", Name: "cloud-1", Host: "1.2.3.4", Port: 22}
	snap, events := BuildHostDefenseSnapshot(srv, raw, vault.HostBlackhole443Result{Checked: true, Status: "protected"}, map[int]string{443: "open"}, "local", nil, 50, now)
	if !snap.SSRFRisk.MetadataV1Suspected || snap.SSRFRisk.RiskLevel != "critical" {
		t.Fatalf("expected IMDSv1 to elevate SSRFRisk to critical, got %+v", snap.SSRFRisk)
	}

	seenRules := make(map[string]bool)
	for _, ev := range events {
		seenRules[ev.RuleKind] = true
	}
	for _, want := range []string{"biz_imdsv1_exposed", "biz_egress_unrestricted", "biz_mesh_route_drift"} {
		if !seenRules[want] {
			t.Fatalf("expected host rule %s to fire, got %v", want, seenRules)
		}
	}

	// Verify noise control: isolated host with NO local jump targets & NO IMDSv1 must NOT fire biz_egress_unrestricted
	isolatedRaw := ParseHostDefenseOutput(`===BIZ_HOST:LISTEN===
LP=tcp|0.0.0.0:443|users:(("nginx",pid=101,fd=6))
===BIZ_HOST:EGRESS_IMDS===
IMDS_V1_CODE=401
===SNS_BIZ_HOST_END===`)
	_, isoEvents := BuildHostDefenseSnapshot(srv, isolatedRaw, vault.HostBlackhole443Result{Checked: true, Status: "protected"}, map[int]string{443: "open"}, "local", nil, 20, now)
	for _, ev := range isoEvents {
		if ev.RuleKind == "biz_egress_unrestricted" || ev.RuleKind == "biz_imdsv1_exposed" {
			t.Fatalf("isolated clean host should NOT fire %s", ev.RuleKind)
		}
	}
}

func TestPhase2_NginxDomainSlicing_Traefik_Caddy_TrustedProxies(t *testing.T) {
	// 1. Nginx multi-vhost config: safe.example.com is hardened, legacy.other.com is weak.
	// Slicing must ensure safe.example.com inherits ZERO false alarms from legacy.other.com!
	nginxLines := []string{
		"server {",
		"  listen 443 ssl default_server;",
		"  ssl_reject_handshake on;",
		"}",
		"server {",
		"  listen 443 ssl;",
		"  server_name legacy.other.com;",
		"  ssl_protocols TLSv1 TLSv1.1;",
		"  ssl_early_data on;",
		"  proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;",
		"}",
		"server {",
		"  listen 443 ssl;",
		"  server_name safe.example.com;",
		"  ssl_protocols TLSv1.2 TLSv1.3;",
		"  proxy_set_header X-Forwarded-For $remote_addr;",
		"  limit_req zone=api burst=20;",
		"  location ~ /\\. { deny all; }",
		"}",
	}
	safeAsset := vault.NormalizeBusinessAsset(vault.BusinessAsset{
		ID:      "biz-safe",
		Name:    "Safe API",
		Kind:    vault.BusinessKindWebAPI,
		Domains: []string{"safe.example.com"},
	})
	gw := analyzeGatewayConfig(safeAsset, "nginx", true, nginxLines, nil, nil)
	if gw == nil || !gw.SlicedByDomain {
		t.Fatalf("expected Nginx config to be sliced by server_name, got %+v", gw)
	}
	if gw.Missing443Blackhole || len(gw.WeakTLSConfig) > 0 || gw.EarlyDataEnabled || gw.XFFAppendRisk || len(gw.SensitivePathsUnblocked) > 0 {
		t.Fatalf("safe.example.com should have zero false positives from legacy.other.com, got %+v", gw)
	}

	// 2. Traefik insecure forwardedHeaders & weak TLS
	traefikLines := []string{
		"entryPoints:",
		"  websecure:",
		"    forwardedHeaders:",
		"      insecure: true",
		"tls:",
		"  options:",
		"    default:",
		"      minVersion: VersionTLS10",
	}
	tgw := analyzeGatewayConfig(safeAsset, "traefik", true, traefikLines, nil, nil)
	if tgw == nil || !tgw.XFFAppendRisk || len(tgw.WeakTLSConfig) == 0 {
		t.Fatalf("expected Traefik XFF & weak TLS findings, got %+v", tgw)
	}

	// 3. TRUSTED_PROXIES reconciliation: wildcard -> WildcardRisk; mismatch -> SubnetMismatch; exact match -> clean
	tpWild := analyzeTrustedProxies(vault.BusinessAsset{ContainerName: "api", Kind: vault.BusinessKindWebAPI}, gw, true, []string{"TRUSTED_PROXIES=0.0.0.0/0"}, []string{"172.17.0.0/16"})
	if tpWild == nil || !tpWild.WildcardRisk {
		t.Fatalf("expected wildcard risk for 0.0.0.0/0, got %+v", tpWild)
	}
	tpMismatch := analyzeTrustedProxies(vault.BusinessAsset{ContainerName: "api", Kind: vault.BusinessKindWebAPI}, gw, true, []string{"TRUSTED_PROXIES=10.88.0.0/24"}, []string{"172.17.0.0/16"})
	if tpMismatch == nil || !tpMismatch.SubnetMismatch {
		t.Fatalf("expected subnet mismatch against docker0 172.17.0.0/16, got %+v", tpMismatch)
	}
	tpOK := analyzeTrustedProxies(vault.BusinessAsset{ContainerName: "api", Kind: vault.BusinessKindWebAPI}, gw, true, []string{"TRUSTED_PROXIES=172.17.0.0/16"}, []string{"172.17.0.0/16"})
	if tpOK == nil || len(tpOK.Issues) > 0 {
		t.Fatalf("expected matching Docker bridge CIDR to pass cleanly, got %+v", tpOK)
	}
}

func TestPhase2_BackupResilienceMonitoring(t *testing.T) {
	now := time.Now().UTC()
	cfg := vault.DefaultBusinessSettings()
	srv := vault.ServerView{ID: "srv-bak", Name: "backup-node", Host: "10.0.0.9"}

	// Case 1: Backup inside webroot + size drop >50% + corrupted gzip + overdue drill + DB SUPER privilege
	oldMtime := now.Add(-36 * time.Hour).Unix()
	target := vault.NormalizeBusinessBackupTarget(vault.BusinessBackupTarget{
		ID:                 "bak-1",
		Name:               "Prod DB Backup",
		Enabled:            true,
		ServerID:           srv.ID,
		BackupDir:          "/var/www/html/db-backups",
		FilePattern:        "*.sql.gz",
		MaxAgeHours:        24,
		MaxSizeDropPercent: 50,
		VerifyIntegrity:    true,
		DrillIntervalDays:  30,
		DBEngine:           "mysql",
		DBBackupUser:       "backup_bot",
	})
	prevSnap := &vault.BackupTargetSnapshot{
		TargetID:        target.ID,
		HistoricalSizes: []int64{1000000, 1020000, 980000},
	}
	stdout := "===BIZ_BACKUP:FILE===\n" +
		"BAK_DIR_EXISTS=1\n" +
		"BAK_LATEST=" + strconvInt64(oldMtime) + "|100000|/var/www/html/db-backups/prod.sql.gz\n" +
		"BAK_SHA256=deadbeef1234567890\n" +
		"BAK_INT_OK=0\n" +
		"BAK_INT_MSG=gzip 归档损坏\n" +
		"===BIZ_BACKUP:DB_PRIV===\n" +
		"DB_PRIV_CHECKED=1\n" +
		"DB_PRIV=SELECT\n" +
		"DB_PRIV=SUPER\n" +
		"===SNS_BIZ_BACKUP_END===\n"

	snap, events := EvaluateBackupTarget(target, srv, "Main App", nil, prevSnap, cfg, stdout, nil, 40, now)
	if !snap.InsideWebroot || !snap.DrillOverdue || snap.IntegrityOK || snap.DBReadOnlyOK {
		t.Fatalf("expected all backup risk flags set, got %+v", snap)
	}
	gotRules := make(map[string]bool)
	for _, ev := range events {
		gotRules[ev.RuleKind] = true
	}
	for _, want := range []string{
		"biz_backup_in_webroot",
		"biz_backup_stale_or_missing",
		"biz_backup_size_anomaly",
		"biz_backup_drill_overdue",
		"biz_backup_db_priv_excess",
	} {
		if !gotRules[want] {
			t.Fatalf("expected backup rule %s, got %v", want, gotRules)
		}
	}
}

func TestPhase2_CTLogMonitor_DualVerification_And_PreFlightGate(t *testing.T) {
	dir := t.TempDir()
	store, err := vault.NewStore(dir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	if err := store.Setup("StrongPass!2026", "127.0.0.1"); err != nil {
		t.Fatalf("Setup: %v", err)
	}
	defer store.Close()

	// Mock site HTTP server (healthy 200 OK)
	siteSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer siteSrv.Close()

	// Mock crt.sh CT log API
	recentDate := time.Now().UTC().Add(-24 * time.Hour).Format("2006-01-02T15:04:05")
	futureDate := time.Now().UTC().Add(60 * 24 * time.Hour).Format("2006-01-02T15:04:05")
	ctSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`[
			{"issuer_name":"CN=Let's Encrypt","common_name":"api.example.com","name_value":"api.example.com","not_before":"` + recentDate + `","not_after":"` + futureDate + `"},
			{"issuer_name":"CN=Let's Encrypt","common_name":"allowed.staging.example.com","name_value":"allowed.staging.example.com","not_before":"` + recentDate + `","not_after":"` + futureDate + `"},
			{"issuer_name":"CN=UnknownCA","common_name":"shadow-admin.example.com","name_value":"shadow-admin.example.com","not_before":"` + recentDate + `","not_after":"` + futureDate + `"}
		]`))
	}))
	defer ctSrv.Close()

	pw := "secret"
	srv, err := store.CreateServer(vault.ServerMutationInput{
		Name:     "app-node",
		Host:     "127.0.0.1",
		Port:     22,
		Username: "root",
		AuthType: vault.AuthPassword,
		Password: &pw,
	}, "127.0.0.1")
	if err != nil {
		t.Fatalf("CreateServer: %v", err)
	}

	assetView, _, err := store.UpsertBusinessAsset(vault.BusinessAssetMutationInput{
		Name:     "Main API",
		Kind:     vault.BusinessKindWebAPI,
		ServerID: srv.ID,
		SiteURL:  siteSrv.URL,
		Domains:  []string{"api.example.com"},
	}, "127.0.0.1")
	if err != nil {
		t.Fatalf("UpsertBusinessAsset: %v", err)
	}

	ctAllow := []string{"*.staging.example.com"}
	_, err = store.UpdateBusinessSettings(vault.BusinessSettingsUpdateInput{
		CTAllowedSubdomains: &ctAllow,
	}, "127.0.0.1")
	if err != nil {
		t.Fatalf("UpdateBusinessSettings: %v", err)
	}

	// Simulate before-remediation (privilege inversion present) vs after-remediation (clean!)
	remediated := false
	runner := func(ctx context.Context, serverID, script string, timeout time.Duration) (string, string, bool, error) {
		if strings.Contains(script, "===BIZ_HOST:LISTEN===") {
			if !remediated {
				return `===BIZ_HOST:LISTEN===
LP=tcp|0.0.0.0:443|users:(("nginx",pid=10,fd=6))
===BIZ_HOST:SSHD===
SSHD=passwordauthentication=no
SSHD=permitrootlogin=prohibit-password
===BIZ_HOST:PRIV_INV===
PI=config|99|frps|/opt/frp/frps.toml|www-data|www-data|666
===BIZ_HOST:EGRESS_IMDS===
IMDS_V1_CODE=401
===SNS_BIZ_HOST_END===`, "", true, nil
			}
			return `===BIZ_HOST:LISTEN===
LP=tcp|0.0.0.0:443|users:(("nginx",pid=10,fd=6))
===BIZ_HOST:SSHD===
SSHD=passwordauthentication=no
SSHD=permitrootlogin=prohibit-password
===BIZ_HOST:PRIV_INV===
===BIZ_HOST:EGRESS_IMDS===
IMDS_V1_CODE=401
===SNS_BIZ_HOST_END===`, "", true, nil
		}
		return `===BIZ_SEC:RUNTIME===
===BIZ_SEC:GATEWAY===
GW_PROXY=nginx
GW_PARSED=1
GW_LINE=server {
GW_LINE=  listen 443 ssl default_server;
GW_LINE=  ssl_reject_handshake on;
GW_LINE=}
GW_LINE=server {
GW_LINE=  server_name api.example.com;
GW_LINE=  ssl_protocols TLSv1.2 TLSv1.3;
GW_LINE=  proxy_set_header X-Forwarded-For $remote_addr;
GW_LINE=  location ~ /\. { deny all; }
GW_LINE=}
===SNS_BIZ_ASSET_END===`, "", true, nil
	}

	svc := NewService(ServiceConfig{
		Store:           store,
		ScriptRunner:    runner,
		CTBaseURL:       ctSrv.URL,
		DisableAutoLoop: true,
	})

	// 1. Test CT scan
	ctSnaps, err := svc.RunCTScanNow(context.Background(), nil)
	if err != nil || len(ctSnaps) != 1 {
		t.Fatalf("RunCTScanNow failed: %v, snaps=%+v", err, ctSnaps)
	}
	if len(ctSnaps[0].ShadowSubdomains) != 1 || ctSnaps[0].ShadowSubdomains[0] != "shadow-admin.example.com" {
		t.Fatalf("expected only shadow-admin.example.com after allowlist filter, got %+v", ctSnaps[0].ShadowSubdomains)
	}

	// 2. Test Pre-Flight Gate BEFORE remediation -> must FAIL due to privilege inversion
	gateBefore, err := svc.RunPreFlightGate(context.Background(), PreFlightGateRequest{
		AssetIDs: []string{assetView.ID},
	})
	if err != nil {
		t.Fatalf("RunPreFlightGate before: %v", err)
	}
	if gateBefore.Verdict != "fail" || gateBefore.FailCount == 0 {
		t.Fatalf("expected Pre-Flight Gate FAIL before remediation, got %+v", gateBefore)
	}

	// 3. Remediate & run Positive + Negative Dual Verification with AutoResolve -> PASS!
	remediated = true
	dvRep, err := svc.RunDualVerification(context.Background(), DualVerifyRequest{
		TriggerSource: "manual_business",
		AssetIDs:      []string{assetView.ID},
		AutoResolve:   true,
	})
	if err != nil {
		t.Fatalf("RunDualVerification: %v", err)
	}
	if dvRep.Status != "passed" || !dvRep.PositivePassed || !dvRep.NegativePassed {
		t.Fatalf("expected dual verification passed, got %+v", dvRep)
	}

	// 4. Re-run Pre-Flight Gate AFTER remediation -> PASS!
	gateAfter, err := svc.RunPreFlightGate(context.Background(), PreFlightGateRequest{
		AssetIDs: []string{assetView.ID},
	})
	if err != nil {
		t.Fatalf("RunPreFlightGate after: %v", err)
	}
	if gateAfter.Verdict != "pass" || gateAfter.FailCount != 0 {
		t.Fatalf("expected Pre-Flight Gate PASS after remediation, got %+v", gateAfter)
	}
}

func strconvInt64(v int64) string {
	return time.Unix(v, 0).UTC().Format("1136239445")[:0] + fmtInt64(v)
}

func fmtInt64(v int64) string {
	var buf [32]byte
	i := len(buf)
	neg := v < 0
	if neg {
		v = -v
	}
	if v == 0 {
		return "0"
	}
	for v > 0 {
		i--
		buf[i] = byte('0' + v%10)
		v /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}
