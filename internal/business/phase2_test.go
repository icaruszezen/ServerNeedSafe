package business

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os/exec"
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

func TestPhase2_ReviewRegressions_ScriptsAndParsers(t *testing.T) {
	// 1. Verify scripts NEVER invoke `wg show all dump` (red line: private key exposure) and harden IMDS/Egress/Backup
	hostScript := BuildHostDefenseScript([]string{"/var/www/html"}, false)
	if strings.Contains(hostScript, "wg show all dump") {
		t.Fatalf("BuildHostDefenseScript must NOT invoke `wg show all dump`")
	}
	for _, want := range []string{"wg show all allowed-ips", "--noproxy '*'", "EG_CHECKED=1"} {
		if !strings.Contains(hostScript, want) {
			t.Fatalf("BuildHostDefenseScript missing expected hardening %q", want)
		}
	}
	if strings.Contains(hostScript, `|| echo "000"`) {
		t.Fatalf("BuildHostDefenseScript must not append || echo \"000\" to curl output")
	}

	tunnelScript := BuildGenericAssetInspectionScript(vault.BusinessAsset{
		ID:   "tun-1",
		Kind: vault.BusinessKindTunnelMesh,
	}, vault.NewAPILogCursor{}, 400, true, false)
	if strings.Contains(tunnelScript, "wg show all dump") {
		t.Fatalf("BuildGenericAssetInspectionScript must NOT invoke `wg show all dump`")
	}
	if !strings.Contains(tunnelScript, "wg show all allowed-ips") {
		t.Fatalf("BuildGenericAssetInspectionScript missing `wg show all allowed-ips`")
	}

	mysqlBakScript := BuildBackupAuditScript(vault.BusinessBackupTarget{
		ID:              "bak-mysql",
		BackupDir:       "/var/backups/mysql",
		FilePattern:     "*.sql.gz",
		VerifyIntegrity: true,
		DBEngine:        "mysql",
		DBBackupUser:    "backup_bot",
	})
	if strings.Contains(mysqlBakScript, `'\''backup_bot'\''`) {
		t.Fatalf("BuildBackupAuditScript must not embed invalid escaped quotes inside double-quoted SQL")
	}
	for _, want := range []string{`'''backup_bot'''`, "USER_PRIVILEGES", "SCHEMA_PRIVILEGES", "TABLE_PRIVILEGES", "nice -n 19", "134217728"} {
		if !strings.Contains(mysqlBakScript, want) {
			t.Fatalf("BuildBackupAuditScript missing expected snippet %q", want)
		}
	}

	// 2. Execute the actual remote Nginx grep filter via `sh -c` on a multi-vhost config with nested `if` blocks
	// and inline `# prod` comments on server_name, then feed into analyzeGatewayConfig to ensure zero bleed.
	rawNginxT := `
server {
  listen 443 ssl default_server;
  ssl_reject_handshake on;
}
server {
  listen 443 ssl;
  server_name legacy.other.com; # legacy vhost
  if ($server_port !~ 443) {
    return 301 https://$host$request_uri;
  }
  ssl_protocols TLSv1 TLSv1.1;
  ssl_early_data on;
  proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
}
server {
  listen 443 ssl;
  server_name safe.example.com; # prod
  if ($request_method = OPTIONS) {
    return 204;
  }
  ssl_protocols TLSv1.2 TLSv1.3;
  proxy_set_header X-Forwarded-For $remote_addr;
  limit_req zone=api burst=20;
  location ~ /\. { deny all; }
}
`
	gwSnippet := BuildGatewayAuditSnippet(vault.BusinessAsset{
		ID:      "biz-ngx",
		Kind:    vault.BusinessKindWebAPI,
		Domains: []string{"safe.example.com"},
	})
	var grepLine string
	for _, l := range strings.Split(gwSnippet, "\n") {
		if strings.Contains(l, `printf "%s\n" "$NGT" | grep -v`) {
			grepLine = strings.TrimSpace(l)
			break
		}
	}
	if grepLine == "" {
		t.Fatalf("failed to locate Nginx grep pipeline in BuildGatewayAuditSnippet")
	}
	cmd := exec.Command("sh", "-c", grepLine)
	cmd.Env = append(cmd.Environ(), "NGT="+rawNginxT)
	outBytes, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("Nginx remote grep pipeline failed: %v, out=%s", err, string(outBytes))
	}
	var filteredLines []string
	for _, line := range strings.Split(string(outBytes), "\n") {
		if strings.HasPrefix(line, "GW_LINE=") {
			filteredLines = append(filteredLines, strings.TrimPrefix(line, "GW_LINE="))
		}
	}
	safeAsset := vault.NormalizeBusinessAsset(vault.BusinessAsset{
		ID:      "biz-safe-ngx",
		Name:    "Safe API",
		Kind:    vault.BusinessKindWebAPI,
		Domains: []string{"safe.example.com"},
	})
	ngxGW := analyzeGatewayConfig(safeAsset, "nginx", true, filteredLines, nil, nil)
	if ngxGW == nil || !ngxGW.SlicedByDomain {
		t.Fatalf("expected filtered Nginx config to slice by server_name, got %+v (lines=%v)", ngxGW, filteredLines)
	}
	if ngxGW.Missing443Blackhole || len(ngxGW.WeakTLSConfig) > 0 || ngxGW.EarlyDataEnabled || ngxGW.XFFAppendRisk || len(ngxGW.SensitivePathsUnblocked) > 0 {
		t.Fatalf("nested `if` block or inline comment caused vhost bleed into safe.example.com: %+v", ngxGW)
	}

	// 3. Caddyfile snippet expansion + inline `tls { protocols tls1.0 ... }`
	caddyLines := []string{
		"(security) {",
		"  @blocked path /.git* /.env*",
		"  respond @blocked 403",
		"}",
		"safe.example.com {",
		"  import security",
		"  tls { protocols tls1.0 tls1.2 }",
		"  reverse_proxy 127.0.0.1:8080",
		"}",
	}
	caddyGW := analyzeGatewayConfig(safeAsset, "caddy", true, caddyLines, nil, nil)
	if caddyGW == nil || !caddyGW.SlicedByDomain {
		t.Fatalf("expected Caddyfile slicing, got %+v", caddyGW)
	}
	if len(caddyGW.WeakTLSConfig) == 0 {
		t.Fatalf("expected inline Caddyfile protocols tls1.0 to be flagged, got %+v", caddyGW)
	}
	if len(caddyGW.SensitivePathsUnblocked) > 0 {
		t.Fatalf("expected imported (security) snippet to cover .git/.env, got %+v", caddyGW.SensitivePathsUnblocked)
	}

	// 4. Traefik TOML [entryPoints.web.forwardedHeaders] followed by [api] insecure = true
	// Must NOT false-alarm XFFAppendRisk and MUST detect traefik-api-insecure.
	traefikTOML := []string{
		"[entryPoints.web.forwardedHeaders]",
		`  trustedIPs = ["127.0.0.1/32"]`,
		"[api]",
		"  insecure = true",
	}
	tfGW := analyzeGatewayConfig(safeAsset, "traefik", true, traefikTOML, nil, nil)
	if tfGW == nil {
		t.Fatalf("expected Traefik TOML result")
	}
	if tfGW.XFFAppendRisk {
		t.Fatalf("Traefik [api] insecure=true must NOT trigger XFFAppendRisk after TOML section change")
	}
	foundAPIInsecure := false
	for _, p := range tfGW.SensitivePathsUnblocked {
		if p == "traefik-api-insecure" {
			foundAPIInsecure = true
		}
	}
	if !foundAPIInsecure {
		t.Fatalf("expected traefik-api-insecure in SensitivePathsUnblocked, got %+v", tfGW.SensitivePathsUnblocked)
	}

	// 5. Backup regressions: BAK_INT_SKIP=1 (large archive/timeout) must NOT mark IntegrityOK=false;
	// PG rolbypassrls (flags[3]=t) must trigger biz_backup_db_priv_excess; truncated stdout -> Status="error"
	now := time.Now().UTC()
	cfg := vault.DefaultBusinessSettings()
	srv := vault.ServerView{ID: "srv-bak2", Name: "pg-node", Host: "10.0.0.11"}
	target := vault.NormalizeBusinessBackupTarget(vault.BusinessBackupTarget{
		ID:                "bak-pg",
		Name:              "PG Backup",
		Enabled:           true,
		ServerID:          srv.ID,
		BackupDir:         "/var/backups/pg",
		FilePattern:       "*.dump.gz",
		MaxAgeHours:       24,
		VerifyIntegrity:   true,
		DrillIntervalDays: 30,
		LastDrillAt:       &now,
		DBEngine:          "postgres",
		DBBackupUser:      "pg_bak",
	})
	prevSnap := &vault.BackupTargetSnapshot{
		TargetID:        target.ID,
		HistoricalSizes: []int64{200000000, 201000000},
	}
	skipAndPGStdout := "===BIZ_BACKUP:FILE===\n" +
		"BAK_DIR_EXISTS=1\n" +
		"BAK_LATEST=" + strconvInt64(now.Add(-2*time.Hour).Unix()) + "|202000000|/var/backups/pg/latest.dump.gz\n" +
		"BAK_INT_SKIP=1\n" +
		"BAK_INT_MSG=归档较大仅验证头部\n" +
		"===BIZ_BACKUP:DB_PRIV===\n" +
		"DB_PRIV_CHECKED=1\n" +
		"PG_ROLE=f|f|f|t\n" +
		"===SNS_BIZ_BACKUP_END===\n"
	bakSnap, bakEvents := EvaluateBackupTarget(target, srv, "PG App", nil, prevSnap, cfg, skipAndPGStdout, nil, 50, now)
	if bakSnap.IntegrityChecked {
		t.Fatalf("BAK_INT_SKIP=1 must leave IntegrityChecked=false (not corrupted), got %+v", bakSnap)
	}
	if len(bakSnap.HistoricalSizes) != 3 {
		t.Fatalf("expected HistoricalSizes to append healthy skipped-size sample, got %+v", bakSnap.HistoricalSizes)
	}
	if bakSnap.DBReadOnlyOK {
		t.Fatalf("expected PG rolbypassrls=t to set DBReadOnlyOK=false")
	}
	foundPGPriv := false
	for _, ev := range bakEvents {
		if ev.RuleKind == "biz_backup_db_priv_excess" {
			foundPGPriv = true
		}
		if ev.RuleKind == "biz_backup_corrupted" {
			t.Fatalf("BAK_INT_SKIP=1 must not emit corruption event")
		}
	}
	if !foundPGPriv {
		t.Fatalf("expected biz_backup_db_priv_excess for PG rolbypassrls=t, got %+v", bakEvents)
	}

	truncSnap, _ := EvaluateBackupTarget(target, srv, "PG App", nil, prevSnap, cfg, "===BIZ_BACKUP:FILE===\n", nil, 50, now)
	if truncSnap.Status != "error" || truncSnap.Error == "" {
		t.Fatalf("truncated backup stdout without end marker must return Status=error, got %+v", truncSnap)
	}

	// 6. CT Monitor: do NOT allowlist RetiredTargets or wildcard `*.apex` when only `apex` is registered;
	// reject arbitrary unregistered targetDomains with ErrInvalidInput.
	dir := t.TempDir()
	store, err := vault.NewStore(dir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	if err := store.Setup("StrongPass!2026", "127.0.0.1"); err != nil {
		t.Fatalf("Setup: %v", err)
	}
	defer store.Close()

	_, _, err = store.UpsertBusinessAsset(vault.BusinessAssetMutationInput{
		Name:           "Root Site",
		Kind:           vault.BusinessKindWebAPI,
		Domains:        []string{"example.com"},
		RetiredTargets: []string{"old.example.com"},
	}, "127.0.0.1")
	if err != nil {
		t.Fatalf("UpsertBusinessAsset: %v", err)
	}
	recentDate := now.Add(-12 * time.Hour).Format("2006-01-02T15:04:05")
	futureDate := now.Add(45 * 24 * time.Hour).Format("2006-01-02T15:04:05")
	ctSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.Contains(r.URL.RawQuery, "exclude=expired") {
			t.Errorf("expected exclude=expired in crt.sh query, got %s", r.URL.RawQuery)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`[
			{"issuer_name":"CN=LE","common_name":"example.com","name_value":"example.com","not_before":"` + recentDate + `","not_after":"` + futureDate + `"},
			{"issuer_name":"CN=LE","common_name":"old.example.com","name_value":"old.example.com","not_before":"` + recentDate + `","not_after":"` + futureDate + `"},
			{"issuer_name":"CN=LE","common_name":"shadow.example.com","name_value":"shadow.example.com","not_before":"` + recentDate + `","not_after":"` + futureDate + `"}
		]`))
	}))
	defer ctSrv.Close()

	ctSvc := NewService(ServiceConfig{
		Store:           store,
		CTBaseURL:       ctSrv.URL,
		DisableAutoLoop: true,
	})
	if _, err := ctSvc.RunCTScanNow(context.Background(), []string{"unregistered-victim.org"}); !errors.Is(err, vault.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for unregistered targetDomain, got %v", err)
	}
	snaps, err := ctSvc.RunCTScanNow(context.Background(), nil)
	if err != nil || len(snaps) != 1 {
		t.Fatalf("RunCTScanNow failed: err=%v snaps=%+v", err, snaps)
	}
	shadowSet := make(map[string]bool)
	for _, s := range snaps[0].ShadowSubdomains {
		shadowSet[s] = true
	}
	if !shadowSet["old.example.com"] || !shadowSet["shadow.example.com"] || shadowSet["example.com"] {
		t.Fatalf("expected both RetiredTarget old.example.com and unregistered shadow.example.com flagged as shadow (not apex example.com), got %+v", snaps[0].ShadowSubdomains)
	}
}

func TestPhase2_ReviewRegressions_DualVerifyAndPreFlight(t *testing.T) {
	dir := t.TempDir()
	store, err := vault.NewStore(dir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	if err := store.Setup("StrongPass!2026", "127.0.0.1"); err != nil {
		t.Fatalf("Setup: %v", err)
	}
	defer store.Close()

	siteStatus := http.StatusOK
	siteSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(siteStatus)
		_, _ = w.Write([]byte("ok"))
	}))
	defer siteSrv.Close()

	pw := "secret"
	srv, err := store.CreateServer(vault.ServerMutationInput{
		Name: "app-srv", Host: "127.0.0.1", Port: 22, Username: "root", AuthType: vault.AuthPassword, Password: &pw,
	}, "127.0.0.1")
	if err != nil {
		t.Fatalf("CreateServer: %v", err)
	}
	asset, _, err := store.UpsertBusinessAsset(vault.BusinessAssetMutationInput{
		Name: "Edge API", Kind: vault.BusinessKindWebAPI, ServerID: srv.ID, SiteURL: siteSrv.URL, Domains: []string{"edge.example.com"},
	}, "127.0.0.1")
	if err != nil {
		t.Fatalf("UpsertBusinessAsset: %v", err)
	}

	sshMode := "dirty" // "dirty" | "clean" | "fail"
	runner := func(ctx context.Context, serverID, script string, timeout time.Duration) (string, string, bool, error) {
		if sshMode == "fail" {
			return "", "connection refused", false, errors.New("ssh dial timeout")
		}
		if strings.Contains(script, "===BIZ_HOST:LISTEN===") {
			if sshMode == "dirty" {
				return "===BIZ_HOST:LISTEN===\nLP=tcp|0.0.0.0:443|users:((\"nginx\",pid=10,fd=6))\n===BIZ_HOST:SSHD===\nSSHD=passwordauthentication=no\n===BIZ_HOST:PRIV_INV===\nPI=config|99|frps|/opt/frp/frps.toml|www-data|www-data|666\n===BIZ_HOST:EGRESS_IMDS===\nIMDS_V1_CODE=200\n===SNS_BIZ_HOST_END===\n", "", true, nil
			}
			return "===BIZ_HOST:LISTEN===\nLP=tcp|0.0.0.0:443|users:((\"nginx\",pid=10,fd=6))\n===BIZ_HOST:SSHD===\nSSHD=passwordauthentication=no\n===BIZ_HOST:PRIV_INV===\n===BIZ_HOST:EGRESS_IMDS===\nIMDS_V1_CODE=401\n===SNS_BIZ_HOST_END===\n", "", true, nil
		}
		return "===BIZ_SEC:RUNTIME===\n===BIZ_SEC:GATEWAY===\nGW_PROXY=nginx\nGW_PARSED=1\nGW_LINE=server {\nGW_LINE=  listen 443 ssl default_server;\nGW_LINE=  ssl_reject_handshake on;\nGW_LINE=}\nGW_LINE=server {\nGW_LINE=  server_name edge.example.com;\nGW_LINE=  ssl_protocols TLSv1.2 TLSv1.3;\nGW_LINE=  proxy_set_header X-Forwarded-For $remote_addr;\nGW_LINE=  location ~ /\\. { deny all; }\nGW_LINE=}\n===SNS_BIZ_ASSET_END===\n", "", true, nil
	}

	svc := NewService(ServiceConfig{
		Store:           store,
		ScriptRunner:    runner,
		DisableAutoLoop: true,
	})

	// 1. Pre-Flight Gate with nonexistent asset_id must fail with ErrNotFound
	if _, err := svc.RunPreFlightGate(context.Background(), PreFlightGateRequest{
		AssetIDs: []string{"does-not-exist"},
	}); !errors.Is(err, vault.ErrNotFound) {
		t.Fatalf("expected ErrNotFound for nonexistent asset_id, got %v", err)
	}

	// 2. Pre-Flight Gate with refresh=false before any snapshot exists must fail closed (never rubber-stamp pass)
	noRefresh := false
	gateNoSnap, err := svc.RunPreFlightGate(context.Background(), PreFlightGateRequest{
		AssetIDs: []string{asset.ID},
		Refresh:  &noRefresh,
	})
	if err != nil {
		t.Fatalf("RunPreFlightGate(refresh=false): %v", err)
	}
	if gateNoSnap.Verdict != "fail" || gateNoSnap.FailCount == 0 {
		t.Fatalf("expected Pre-Flight Gate to fail closed when snapshots are missing, got %+v", gateNoSnap)
	}

	// 3. Seed persisted dirty runtime state via a normal sweep, plus an active attack chain
	if _, err := svc.InspectNow(context.Background(), InspectOptions{
		AssetID:            asset.ID,
		IncludeHostPosture: true,
	}); err != nil {
		t.Fatalf("InspectNow dirty: %v", err)
	}
	now := time.Now().UTC()
	_, _, _ = store.RecordAttackChains([]vault.AttackChainFinding{
		{
			ID:         "chain-persist-1",
			ChainType:  "web_priv_inversion_root",
			Title:      "Privilege Escalation Chain",
			Severity:   vault.SeverityCritical,
			ServerIDs:  []string{srv.ID},
			AssetIDs:   []string{asset.ID},
			DetectedAt: now,
		},
	}, nil, now)
	rtBeforeGate := store.GetBusinessRuntimeState()
	activeEventsBefore := 0
	for _, ev := range rtBeforeGate.Events {
		if ev.Status != vault.AlertStatusResolved {
			activeEventsBefore++
		}
	}
	if activeEventsBefore == 0 {
		t.Fatalf("expected dirty sweep to record active host security events")
	}
	hostSnapTimeBefore := rtBeforeGate.HostSnapshots[srv.ID].CollectedAt
	alertsBefore, _ := store.ListMonitorAlerts("firing", "", 50)

	// 4. Switch mock SSH to "clean" and run Pre-Flight Gate with refresh=true:
	// It MUST return verdict="pass" from live in-memory probes while leaving persisted runtime state & AlertCenter UNTOUCHED!
	sshMode = "clean"
	doRefresh := true
	gateReadOnly, err := svc.RunPreFlightGate(context.Background(), PreFlightGateRequest{
		AssetIDs: []string{asset.ID},
		Refresh:  &doRefresh,
	})
	if err != nil {
		t.Fatalf("RunPreFlightGate(refresh=true): %v", err)
	}
	if gateReadOnly.Verdict != "pass" {
		t.Fatalf("expected fresh read-only Pre-Flight Gate to pass on clean mock, got %+v", gateReadOnly)
	}
	rtAfterGate := store.GetBusinessRuntimeState()
	if !rtAfterGate.HostSnapshots[srv.ID].CollectedAt.Equal(hostSnapTimeBefore) {
		t.Fatalf("RunPreFlightGate(refresh=true) mutated persisted HostSnapshots!")
	}
	activeEventsAfterGate := 0
	for _, ev := range rtAfterGate.Events {
		if ev.Status != vault.AlertStatusResolved {
			activeEventsAfterGate++
		}
	}
	if activeEventsAfterGate != activeEventsBefore {
		t.Fatalf("RunPreFlightGate(refresh=true) mutated persisted active events (%d -> %d)", activeEventsBefore, activeEventsAfterGate)
	}
	alertsAfterGate, _ := store.ListMonitorAlerts("firing", "", 50)
	if len(alertsAfterGate) != len(alertsBefore) {
		t.Fatalf("RunPreFlightGate(refresh=true) mutated AlertCenter alerts (%d -> %d)", len(alertsBefore), len(alertsAfterGate))
	}

	// 5. SSH failure during Dual Verification must fail PositivePassed, surface Error, and preserve active attack chains & events!
	sshMode = "fail"
	dvFail, err := svc.RunDualVerification(context.Background(), DualVerifyRequest{
		TriggerSource: "manual_business",
		AssetIDs:      []string{asset.ID},
		AutoResolve:   true,
	})
	if err != nil {
		t.Fatalf("RunDualVerification(ssh fail): %v", err)
	}
	if dvFail.Status == "passed" || dvFail.PositivePassed || dvFail.Error == "" {
		t.Fatalf("expected SSH failure to fail Dual Verification with error, got %+v", dvFail)
	}
	rtAfterSSHFail := store.GetBusinessRuntimeState()
	if len(rtAfterSSHFail.AttackChains) == 0 {
		t.Fatalf("SSH failure during Dual Verification must NOT wipe active AttackChains")
	}

	// 6. AutoResolve=false on clean remediated host: passes WITHOUT prematurely closing active events!
	sshMode = "clean"
	dvNoResolve, err := svc.RunDualVerification(context.Background(), DualVerifyRequest{
		TriggerSource: "manual_business",
		AssetIDs:      []string{asset.ID},
		AutoResolve:   false,
	})
	if err != nil {
		t.Fatalf("RunDualVerification(AutoResolve=false): %v", err)
	}
	if dvNoResolve.Status != "passed" || len(dvNoResolve.AutoResolvedEvents) != 0 {
		t.Fatalf("expected passed with 0 auto-resolved events when AutoResolve=false, got %+v", dvNoResolve)
	}
	rtAfterNoResolve := store.GetBusinessRuntimeState()
	stillActive := 0
	for _, ev := range rtAfterNoResolve.Events {
		if ev.Status != vault.AlertStatusResolved {
			stillActive++
		}
	}
	if stillActive != activeEventsBefore {
		t.Fatalf("AutoResolve=false prematurely closed active events (%d remaining of %d)", stillActive, activeEventsBefore)
	}

	// 7. AutoResolve=true on clean remediated host: passes AND records AutoResolvedEvents accurately!
	dvResolve, err := svc.RunDualVerification(context.Background(), DualVerifyRequest{
		TriggerSource: "manual_business",
		AssetIDs:      []string{asset.ID},
		AutoResolve:   true,
	})
	if err != nil {
		t.Fatalf("RunDualVerification(AutoResolve=true): %v", err)
	}
	if dvResolve.Status != "passed" || len(dvResolve.AutoResolvedEvents) == 0 {
		t.Fatalf("expected passed with non-empty AutoResolvedEvents when AutoResolve=true, got %+v", dvResolve)
	}

	// 8. Pre-Flight Gate must fail when site returns HTTP 500
	siteStatus = http.StatusInternalServerError
	gate500, err := svc.RunPreFlightGate(context.Background(), PreFlightGateRequest{
		AssetIDs: []string{asset.ID},
		Refresh:  &doRefresh,
	})
	if err != nil {
		t.Fatalf("RunPreFlightGate(500): %v", err)
	}
	if gate500.Verdict != "fail" {
		t.Fatalf("expected Pre-Flight Gate to fail on HTTP 500 site, got %+v", gate500)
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
