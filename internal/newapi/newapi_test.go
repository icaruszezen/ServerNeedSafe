package newapi

import (
	"context"
	"encoding/json"
	"fmt"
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

func setupTestStoreWithServer(t *testing.T) (*vault.Store, vault.ServerView) {
	t.Helper()
	dir := t.TempDir()
	st, err := vault.NewStore(dir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	t.Cleanup(func() { st.Close() })
	if err := st.Setup("AdminPass#2026!", "127.0.0.1"); err != nil {
		t.Fatalf("Setup: %v", err)
	}
	pw := "secret"
	srv, err := st.CreateServer(vault.ServerMutationInput{
		Name:     "prod-ai-01",
		Group:    "生产集群",
		Host:     "10.0.0.8",
		Port:     22,
		Username: "root",
		AuthType: vault.AuthPassword,
		Password: &pw,
	}, "127.0.0.1")
	if err != nil {
		t.Fatalf("CreateServer: %v", err)
	}
	return st, *srv
}

func TestDiscovery_RenamedContainerAndNginxInference(t *testing.T) {
	srv := vault.ServerConfig{ID: "srv-1", Name: "prod-ai-01", Host: "10.0.0.8"}
	raw := `===NEWAPI_DISC_START===
DOCKER_BIN=1
CTR=abc123def456|my-llm-gateway|registry.internal/custom-relay:v2|running|Up 5 days (healthy)|0.0.0.0:3000->3000/tcp
CTR=fed987cba654|postgres-db|postgres:16|running|Up 12 days|127.0.0.1:5432->5432/tcp
CTR_ENV=my-llm-gateway|abc123def456|SQL_DSN,SESSION_SECRET,REDIS_CONN_STRING
API_STATUS=my-llm-gateway|3000|{"success":true,"data":{"version":"v0.6.9","system_name":"MyAI Relay","quota_per_unit":500000}}
===NEWAPI_DISC_PORTS===
LISTEN_PORT=3000
LISTEN_PORT=5432
LISTEN_PORT=6379
===NEWAPI_DISC_PROXY===
NGINX_SITE=/etc/nginx/conf.d/ai.conf|api.myrelay.example.com|1|http://127.0.0.1:3000|/var/log/nginx/ai.access.log
===NEWAPI_DISC_END===`

	cands := ParseDiscoveryOutput(srv, raw, time.Now().UTC())
	if len(cands) != 1 {
		t.Fatalf("expected 1 discovered candidate, got %d", len(cands))
	}
	c := cands[0]
	if c.ContainerName != "my-llm-gateway" {
		t.Fatalf("unexpected container name: %s", c.ContainerName)
	}
	if c.Confidence != "high" {
		t.Fatalf("expected high confidence, got %s", c.Confidence)
	}
	if c.InferredSiteURL != "https://api.myrelay.example.com" {
		t.Fatalf("unexpected inferred site URL: %s", c.InferredSiteURL)
	}
	if c.InferredLogPath != "/var/log/nginx/ai.access.log" {
		t.Fatalf("unexpected inferred log path: %s", c.InferredLogPath)
	}
	if c.APIStatusVersion != "v0.6.9" || c.SystemName != "MyAI Relay" {
		t.Fatalf("unexpected API status metadata: ver=%q name=%q", c.APIStatusVersion, c.SystemName)
	}
	if len(c.SensitivePorts) < 3 {
		t.Fatalf("expected companion sensitive ports inferred, got %v", c.SensitivePorts)
	}
}

func TestRedactLogEvidence(t *testing.T) {
	raw := `203.0.113.42 "POST /v1/chat/completions?api_key=sk-1234567890abcdef HTTP/1.1" 401 Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.secret payload password=mySuperPass123`
	clean := RedactLogEvidence(raw)
	for _, secret := range []string{"sk-1234567890abcdef", "eyJhbGciOiJIUzI1NiJ9.secret", "mySuperPass123"} {
		if strings.Contains(clean, secret) {
			t.Fatalf("secret %q leaked into redacted evidence: %s", secret, clean)
		}
	}
	if !strings.Contains(clean, "REDACTED") {
		t.Fatalf("expected REDACTED marker in %s", clean)
	}
}

func TestEvaluateInspection_AllAttackDimensionsAndWhitelist(t *testing.T) {
	now := time.Now().UTC()
	settings := vault.DefaultNewAPISettings()
	settings.TrustedIPs = []string{"198.51.100.10", "10.88.0.0/16"}

	inst := vault.NewAPIInstance{
		ID:               "newapi-1",
		Name:             "生产主站",
		ServerID:         "srv-1",
		Enabled:          true,
		ContainerName:    "new-api",
		ContainerPort:    3000,
		SiteURL:          "https://api.demo.local",
		ReverseProxyType: "nginx",
		SensitivePorts:   []int{3000, 3306, 6379},
		AdminToken:       "root-secret-token",
	}
	srv := vault.ServerConfig{ID: "srv-1", Name: "prod-ai-01", Host: "10.0.0.8"}

	// Construct rich attack logs across all 6 dimensions + whitelisted traffic
	var accessLogs []string
	// 1. Login brute-force from 203.0.113.55 (12 fails)
	for i := 0; i < 12; i++ {
		accessLogs = append(accessLogs, `203.0.113.55 - - [10/Dec/2026:09:00:01 +0000] "POST /api/user/login HTTP/1.1" 401 128 "-" "python-requests/2.31"`)
	}
	// Whitelisted IP making 20 failed logins -> MUST be ignored!
	for i := 0; i < 20; i++ {
		accessLogs = append(accessLogs, `198.51.100.10 - - [10/Dec/2026:09:00:01 +0000] "POST /api/user/login HTTP/1.1" 401 128 "-" "qa-runner"`)
	}
	// 2. API Key brute-force from 203.0.113.66 (20 fails with sk- secret that must be redacted)
	for i := 0; i < 20; i++ {
		accessLogs = append(accessLogs, `203.0.113.66 - - [10/Dec/2026:09:00:02 +0000] "POST /v1/chat/completions?key=sk-leaktest999999 HTTP/1.1" 401 90 "-" "curl/8.0"`)
	}
	// 3. Verification/Register abuse from 203.0.113.77 (14 hits)
	for i := 0; i < 14; i++ {
		accessLogs = append(accessLogs, `203.0.113.77 - - [10/Dec/2026:09:00:03 +0000] "GET /api/verification?email=spam@test.com HTTP/1.1" 200 45 "-" "Mozilla"`)
	}
	// 4. Admin unauthorized probe from 203.0.113.88 (8 hits) + Vuln scanner (12 hits)
	for i := 0; i < 8; i++ {
		accessLogs = append(accessLogs, `203.0.113.88 - - [10/Dec/2026:09:00:04 +0000] "GET /api/option HTTP/1.1" 403 64 "-" "nuclei"`)
	}
	for i := 0; i < 12; i++ {
		accessLogs = append(accessLogs, `203.0.113.88 - - [10/Dec/2026:09:00:05 +0000] "GET /.env HTTP/1.1" 404 150 "-" "nuclei"`)
	}
	// 5. CC spike & 5xx on control-plane paths from 203.0.113.99 (32x 429 + 15x 502)
	for i := 0; i < 32; i++ {
		accessLogs = append(accessLogs, `203.0.113.99 - - [10/Dec/2026:09:00:06 +0000] "GET /api/pricing HTTP/1.1" 429 64 "-" "hey/0.1"`)
	}
	for i := 0; i < 15; i++ {
		accessLogs = append(accessLogs, `203.0.113.99 - - [10/Dec/2026:09:00:07 +0000] "GET /api/user/self HTTP/1.1" 502 120 "-" "hey/0.1"`)
	}

	var fwLogs []string
	for i := 0; i < 8; i++ {
		fwLogs = append(fwLogs, `[UFW BLOCK] IN=eth0 SRC=203.0.113.120 DST=10.0.0.8 PROTO=TCP DPT=6379`)
	}

	hostRes := &HostInspectionResult{
		Complete: true,
		Container: vault.NewAPIContainerStatus{
			Found:         true,
			ContainerName: "new-api",
			State:         "running",
			Running:       true,
			Health:        "healthy",
			StatusText:    "running (healthy)",
		},
		Loopback: vault.NewAPILoopbackStatus{
			Checked:     true,
			Reachable:   true,
			StatusCode:  200,
			LatencyMs:   12,
			APIStatusOK: true,
		},
		SensitivePorts: []vault.NewAPIPortExposure{
			{Port: 3000, ServiceLabel: "NewAPI 业务端口", Listening: true, PublicExposed: false, BindAddr: "127.0.0.1"},
			{Port: 6379, ServiceLabel: "Redis", Listening: true, PublicExposed: true, BindAddr: "0.0.0.0"},
		},
		ResolvedLogPath:  "/var/log/nginx/api.access.log",
		AccessLogLines:   accessLogs,
		FirewallLogLines: fwLogs,
	}

	expSoon := now.Add(2 * 24 * time.Hour)
	siteStatus := vault.NewAPISiteProbeStatus{
		Configured:  true,
		URL:         inst.SiteURL,
		Reachable:   false,
		StatusCode:  502,
		LatencyMs:   850,
		TLSEnabled:  true,
		TLSValid:    true,
		TLSExpiryAt: &expSoon,
		TLSDaysLeft: 2,
		TLSIssuer:   "Let's Encrypt",
		APIStatusOK: false,
		Error:       "外部 /api/status 返回 HTTP 502",
		CheckedAt:   &now,
	}

	polledAt := now
	bizStatus := vault.NewAPIBusinessTelemetry{
		Enabled:              true,
		PolledAt:             &polledAt,
		RecentLogCount:       50,
		RecentErrorLogs:      12,
		WindowQuotaUsed:      900000,
		BaselineQuota:        100000,
		RecentNewUsers:       18,
		TotalChannels:        5,
		AutoDisabledChannels: 2,
	}

	snap, _, events := EvaluateInspection(inst, srv, settings, hostRes, siteStatus, bizStatus, false, "", 42.5, 180, now)

	// Dual-perspective fault domain: loopback OK + external down -> proxy_or_network_error
	if snap.FaultDomain != vault.NewAPIFaultProxyOrNetwork {
		t.Fatalf("expected fault domain proxy_or_network_error, got %s", snap.FaultDomain)
	}
	if snap.ThreatLevel != vault.NewAPIThreatCritical {
		t.Fatalf("expected critical threat level, got %s (score=%d)", snap.ThreatLevel, snap.ThreatScore)
	}

	expectedKinds := []string{
		"newapi_site_down",
		"newapi_tls_expiring",
		"newapi_login_bruteforce",
		"newapi_apikey_bruteforce",
		"newapi_endpoint_abuse",
		"newapi_admin_probe",
		"newapi_vuln_scan",
		"newapi_cc_traffic_spike",
		"newapi_gateway_5xx_spike",
		"newapi_sensitive_port_attempt",
		"newapi_port_public_exposure",
		"newapi_quota_burn_spike",
		"newapi_user_register_surge",
		"newapi_channel_abnormal",
	}
	gotKinds := make(map[string]vault.NewAPISecurityEvent, len(events))
	for _, ev := range events {
		gotKinds[ev.RuleKind] = ev
		for _, sample := range ev.EvidenceSamples {
			if strings.Contains(sample, "sk-leaktest999999") {
				t.Fatalf("unredacted API key found in event %s: %s", ev.RuleKind, sample)
			}
		}
		for _, ip := range ev.SourceIPs {
			if ip == "198.51.100.10" {
				t.Fatalf("whitelisted IP 198.51.100.10 should not appear in attack event %s", ev.RuleKind)
			}
		}
	}
	for _, want := range expectedKinds {
		if _, ok := gotKinds[want]; !ok {
			t.Fatalf("expected rule %q to trigger, got rules: %v", want, gotKinds)
		}
	}
}

func TestService_OverloadLoadSheddingAndBidirectionalAlertSync(t *testing.T) {
	st, srv := setupTestStoreWithServer(t)

	// Mock external NewAPI site + Admin API
	adminPolls := 0
	mockNewAPI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/api/status":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"data":    map[string]any{"version": "v0.7.1", "system_name": "Demo NewAPI"},
			})
		case strings.HasPrefix(r.URL.Path, "/api/log/"):
			adminPolls++
			if r.Header.Get("Authorization") != "Bearer secret-admin-tok" || r.Header.Get("New-Api-User") != "1" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"data": map[string]any{
					"items": []map[string]any{
						{"created_at": time.Now().Unix(), "quota": 600000, "type": 2},
					},
				},
			})
		case strings.HasPrefix(r.URL.Path, "/api/channel/"):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"data":    []map[string]any{{"id": 1, "status": 3}},
			})
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "data": []any{}})
		}
	}))
	defer mockNewAPI.Close()

	tok := "secret-admin-tok"
	instView, _, err := st.UpsertNewAPIInstance(vault.NewAPIInstanceMutationInput{
		Name:          "测试 NewAPI",
		ServerID:      srv.ID,
		ContainerName: "new-api",
		ContainerPort: 3000,
		SiteURL:       mockNewAPI.URL,
		AdminToken:    &tok,
		AdminUserID:   1,
	}, "127.0.0.1")
	if err != nil {
		t.Fatalf("UpsertNewAPIInstance: %v", err)
	}
	if !instView.HasAdminToken {
		t.Fatalf("expected HasAdminToken=true")
	}

	// Simulate high host CPU (92% >= 85% threshold) -> must trigger overload self-protection!
	_, _, _, _ = st.RecordMonitorSnapshots([]*vault.ServerMonitorSnapshot{
		{
			ServerID:    srv.ID,
			ServerName:  srv.Name,
			Host:        srv.Host,
			CollectedAt: time.Now().UTC(),
			Reachable:   true,
			CPUPercent:  92.4,
		},
	})

	capturedScript := ""
	svc := NewService(ServiceConfig{
		Store:           st,
		HTTPClient:      mockNewAPI.Client(),
		DisableAutoLoop: true,
		ScriptRunner: func(ctx context.Context, serverID, script string, timeout time.Duration) (string, string, bool, error) {
			capturedScript = script
			return `NOW_UTC=2026-12-10T09:00:00Z
===NA_SEC:CONTAINER===
DOCKER_BIN=1
CTR_INS=abc123456789|/new-api|calciumion/new-api:latest|running|true|false|0|0|2026-12-09T00:00:00Z|healthy
===NA_SEC:LOOPBACK===
LOOP_META=200|0.015
LOOP_BODY={"success":true}
===NA_SEC:PORTS===
LP=tcp|127.0.0.1:3000|users:(("new-api",pid=100))
===NA_SKIP_HEAVY=1===
===SNS_NEWAPI_END===`, "", true, nil
		},
	})

	snap, err := svc.InspectInstanceNow(context.Background(), instView.ID, true)
	if err != nil {
		t.Fatalf("InspectInstanceNow under overload: %v", err)
	}
	if !snap.LoadSheddingActive {
		t.Fatalf("expected LoadSheddingActive=true when host CPU=92.4%%")
	}
	if strings.Contains(capturedScript, "===NA_SEC:DOCKER_LOGS===") || strings.Contains(capturedScript, "docker stats") {
		t.Fatalf("heavy log scan / docker stats must be skipped when overload load-shedding is active")
	}
	if adminPolls != 0 {
		t.Fatalf("admin API must not be polled during overload protection, got %d polls", adminPolls)
	}

	// Now drop host CPU to 25% -> full inspection + admin API polls run, generating alerts synced to AlertCenter!
	_, _, _, _ = st.RecordMonitorSnapshots([]*vault.ServerMonitorSnapshot{
		{
			ServerID:    srv.ID,
			ServerName:  srv.Name,
			Host:        srv.Host,
			CollectedAt: time.Now().UTC(),
			Reachable:   true,
			CPUPercent:  25.0,
		},
	})

	snap2, err := svc.InspectInstanceNow(context.Background(), instView.ID, true)
	if err != nil {
		t.Fatalf("InspectInstanceNow normal load: %v", err)
	}
	if snap2.LoadSheddingActive {
		t.Fatalf("expected LoadSheddingActive=false when host CPU=25%%")
	}
	if adminPolls == 0 {
		t.Fatalf("expected optional Admin API to be polled under normal load")
	}

	// Verify alerts synced into AlertCenter and survive a host monitor sweep without false resolution
	_, _, _, _ = st.RecordMonitorSnapshots([]*vault.ServerMonitorSnapshot{
		{
			ServerID:    srv.ID,
			ServerName:  srv.Name,
			Host:        srv.Host,
			CollectedAt: time.Now().UTC(),
			Reachable:   true,
			CPUPercent:  22.0,
		},
	})
	alerts, err := st.ListMonitorAlerts("firing", "", 100)
	if err != nil {
		t.Fatalf("ListMonitorAlerts: %v", err)
	}
	var newapiAlertID string
	for _, al := range alerts {
		if strings.HasPrefix(al.RuleKind, "newapi_") {
			newapiAlertID = al.ID
			break
		}
	}
	if newapiAlertID == "" {
		t.Fatalf("expected synced newapi_* firing alert in AlertCenter, got %d alerts", len(alerts))
	}

	// Resolving in AlertCenter must mirror back to NewAPI events
	if _, err := st.ResolveMonitorAlert(newapiAlertID, "127.0.0.1"); err != nil {
		t.Fatalf("ResolveMonitorAlert: %v", err)
	}
	rt := st.GetNewAPIRuntimeState()
	resolvedMirrored := false
	for _, ev := range rt.Events {
		if ev.Status == vault.AlertStatusResolved {
			resolvedMirrored = true
			break
		}
	}
	if !resolvedMirrored {
		t.Fatalf("expected ResolveMonitorAlert to mirror resolved status back into NewAPI events")
	}
}

func TestRegression_NewAPIPrivateBind_SSHUnavailableFault_SingleTopup(t *testing.T) {
	// 1. Private/Docker/Tailscale bind addresses must NOT be classified as public exposure
	for _, priv := range []string{"127.0.0.1", "172.17.0.1", "10.0.0.8", "192.168.1.50", "100.100.5.6", "127.0.0.53%lo"} {
		if isPublicBindAddr(priv) {
			t.Fatalf("expected %s to NOT be classified as public bind addr", priv)
		}
	}
	for _, pub := range []string{"0.0.0.0", "::", "*", "203.0.113.10"} {
		if !isPublicBindAddr(pub) {
			t.Fatalf("expected %s to be classified as public bind addr", pub)
		}
	}

	// 2. SSH failure (hostRes == nil) must NOT classify a healthy external site as container_down
	inst := vault.NewAPIInstance{
		ID:            "na-ssh-err",
		Name:          "NewAPI",
		ServerID:      "srv-1",
		Enabled:       true,
		ContainerName: "new-api",
		ContainerPort: 3000,
		SiteURL:       "https://ai.example.com",
	}
	cfg := vault.DefaultNewAPISettings()
	now := time.Now().UTC()
	siteOK := vault.NewAPISiteProbeStatus{Configured: true, Reachable: true, StatusCode: 200, APIStatusOK: true, HomepageOK: true, LatencyMs: 45}
	snap, pt, _ := EvaluateInspection(inst, vault.ServerConfig{ID: "srv-1", Name: "S1"}, cfg, nil, siteOK, vault.NewAPIBusinessTelemetry{}, false, "", 10, 50, now)
	if snap.FaultDomain == vault.NewAPIFaultContainerDown || !pt.ContainerOK {
		t.Fatalf("SSH failure (hostRes==nil) must not falsely report container_down, got fault=%s ctrOK=%v", snap.FaultDomain, pt.ContainerOK)
	}

	// 3. Single normal HTTP 200 POST /api/user/topup must NOT mark user as attacker or increment WindowAttackHits
	hostRes := &HostInspectionResult{
		Complete: true,
		Container: vault.NewAPIContainerStatus{Found: true, Running: true, State: "running"},
		AccessLogLines: []string{
			`198.51.100.9 - - [11/Dec/2026:05:00:00 +0000] "POST /api/user/topup HTTP/1.1" 200 42 "-" "Mozilla/5.0"`,
		},
	}
	snapTopup, _, _ := EvaluateInspection(inst, vault.ServerConfig{ID: "srv-1", Name: "S1"}, cfg, hostRes, siteOK, vault.NewAPIBusinessTelemetry{}, false, "", 10, 50, now)
	if snapTopup.WindowAttackHits != 0 || len(snapTopup.TopAttackers) != 0 {
		t.Fatalf("single legitimate HTTP 200 topup must not flag attacker, got hits=%d attackers=%+v", snapTopup.WindowAttackHits, snapTopup.TopAttackers)
	}
}

func TestRegression_BaselineQuotaCritical_CachedAdminNoRefire_CaddyXFF_Fail2banWindow_SiteURLPath(t *testing.T) {
	// 1. Baseline quota spike math: 8.5x spike against prior baseline MUST trigger CRITICAL (previously mathematically impossible)
	now := time.Now().UTC()
	var currentQuota int64 = 100000
	var seenPaths []string
	mockSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenPaths = append(seenPaths, r.URL.Path)
		switch {
		case r.URL.Path == "/":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("<html>ok</html>"))
		case r.URL.Path == "/api/status":
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "data": map[string]any{"version": "v0.9.0"}})
		case strings.HasPrefix(r.URL.Path, "/api/log/"):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"data": map[string]any{
					"items": []map[string]any{
						{"created_at": now.Unix(), "quota": currentQuota, "type": 2},
					},
				},
			})
		case strings.HasPrefix(r.URL.Path, "/api/channel/"):
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "data": []map[string]any{{"id": 1, "status": 3}}})
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "data": []any{}})
		}
	}))
	defer mockSrv.Close()

	// Also verify SiteURL containing /api/status does NOT probe /api/status/ or /api/status/api/log/
	inst := vault.NewAPIInstance{
		ID:            "na-quota",
		Name:          "Quota NewAPI",
		ServerID:      "srv-1",
		Enabled:       true,
		ContainerName: "new-api",
		SiteURL:       mockSrv.URL + "/api/status",
		CheckHomepage: true,
		AdminToken:    "tok",
		AdminUserID:   1,
	}
	siteSt := ProbeExternalSite(context.Background(), mockSrv.Client(), inst, now)
	if !siteSt.APIStatusOK || !siteSt.HomepageOK {
		t.Fatalf("expected SiteURL with /api/status to probe /api/status and /, got %+v (paths=%v)", siteSt, seenPaths)
	}
	for _, p := range seenPaths {
		if strings.HasPrefix(p, "/api/status/") {
			t.Fatalf("double-concatenated path probed: %s (all=%v)", p, seenPaths)
		}
	}

	// Sample 1 establishes baseline=100,000 without triggering ratio spike on itself
	tel1, cur1, polled1 := PollBusinessTelemetry(context.Background(), mockSrv.Client(), inst, vault.NewAPILogCursor{}, 180, now, true)
	if !polled1 || tel1.BaselineQuota != 0 || cur1.BaselineQuotaAvg != 100000 {
		t.Fatalf("expected sample 1 to establish baseline 100000 and report prior baseline 0, got tel=%+v cur=%+v", tel1, cur1)
	}
	// Sample 2 spikes to 850,000 (8.5x prior baseline, below absolute 2,000,000 critical threshold)
	currentQuota = 850000
	tel2, cur2, polled2 := PollBusinessTelemetry(context.Background(), mockSrv.Client(), inst, cur1, 180, now.Add(4*time.Minute), false)
	if !polled2 || tel2.BaselineQuota != 100000 || cur2.BaselineQuotaAvg != 120000 {
		t.Fatalf("expected prior baseline 100000 and damped next baseline 120000, got tel=%+v cur=%+v", tel2, cur2)
	}
	cfg := vault.DefaultNewAPISettings()
	// Raise absolute thresholds so only ratio-based detection (>=8x baseline) triggers critical
	for i := range cfg.Rules {
		if cfg.Rules[i].Kind == "newapi_quota_burn_spike" {
			cfg.Rules[i].WarningThreshold = 5000000
			cfg.Rules[i].CriticalThreshold = 10000000
		}
	}
	_, _, evs := EvaluateInspection(inst, vault.ServerConfig{ID: "srv-1", Name: "S1"}, cfg, nil, siteSt, tel2, false, "", 10, 50, now.Add(4*time.Minute))
	foundCritQuota := false
	for _, ev := range evs {
		if ev.RuleKind == "newapi_quota_burn_spike" && ev.Severity == vault.SeverityCritical {
			foundCritQuota = true
		}
	}
	if !foundCritQuota {
		t.Fatalf("expected CRITICAL newapi_quota_burn_spike on 8.5x baseline spike, got events=%+v", evs)
	}

	// 2. Cached !adminPolled sweep MUST NOT re-fire resolved admin API events while preserving display telemetry
	st, srv := setupTestStoreWithServer(t)
	tok := "tok"
	instView, _, err := st.UpsertNewAPIInstance(vault.NewAPIInstanceMutationInput{
		Name:          "Cached Admin Test",
		ServerID:      srv.ID,
		ContainerName: "new-api",
		ContainerPort: 3000,
		SiteURL:       mockSrv.URL,
		AdminToken:    &tok,
		AdminUserID:   1,
	}, "127.0.0.1")
	if err != nil {
		t.Fatalf("UpsertNewAPIInstance: %v", err)
	}
	svc := NewService(ServiceConfig{
		Store:           st,
		HTTPClient:      mockSrv.Client(),
		DisableAutoLoop: true,
		ScriptRunner: func(ctx context.Context, serverID, script string, timeout time.Duration) (string, string, bool, error) {
			return `NOW_UTC=2026-12-11T05:00:00Z
===NA_SEC:CONTAINER===
DOCKER_BIN=1
CTR_INS=abc123456789|/new-api|calciumion/new-api:latest|running|true|false|0|0|2026-12-10T00:00:00Z|healthy
===NA_SEC:LOOPBACK===
LOOP_META=200|0.010
LOOP_BODY={"success":true}
===NA_SEC:PORTS===
LP=tcp|127.0.0.1:3000|users:(("new-api",pid=100))
===SNS_NEWAPI_END===`, "", true, nil
		},
	})
	if _, err := svc.InspectInstanceNow(context.Background(), instView.ID, true); err != nil {
		t.Fatalf("first inspect: %v", err)
	}
	// Resolve all active NewAPI events
	for _, ev := range st.GetNewAPIRuntimeState().Events {
		if ev.Status != vault.AlertStatusResolved {
			if err := st.UpdateNewAPIEventStatus(ev.ID, vault.AlertStatusResolved, "127.0.0.1"); err != nil {
				t.Fatalf("resolve event: %v", err)
			}
		}
	}
	// Immediate fast sweep (forceAdminAPI=false, within 180s interval) must NOT re-fire resolved admin alerts
	snapCached, err := svc.InspectInstanceNow(context.Background(), instView.ID, false)
	if err != nil {
		t.Fatalf("cached inspect: %v", err)
	}
	if snapCached.Business.AutoDisabledChannels != 1 {
		t.Fatalf("expected cached Business display telemetry preserved, got %+v", snapCached.Business)
	}
	for _, ev := range st.GetNewAPIRuntimeState().Events {
		if ev.Status != vault.AlertStatusResolved && (ev.RuleKind == "newapi_quota_burn_spike" || ev.RuleKind == "newapi_channel_abnormal") {
			t.Fatalf("resolved admin API alert %s was re-fired from cached !adminPolled telemetry!", ev.RuleKind)
		}
	}

	// 3. Caddy JSON access log parser must NOT trust spoofed XFF from direct public peers
	directSpoofLine := `{"status":401,"request":{"remote_ip":"203.0.113.77","client_ip":"203.0.113.77","method":"POST","uri":"/api/user/login","headers":{"X-Forwarded-For":["198.51.100.1"],"Cf-Connecting-Ip":["198.51.100.2"]}}}`
	parsedDirect, ok := parseAccessLogLine(directSpoofLine)
	if !ok || parsedDirect.ClientIP != "203.0.113.77" {
		t.Fatalf("expected direct public peer IP 203.0.113.77 (ignoring spoofed XFF), got ok=%v ip=%q", ok, parsedDirect.ClientIP)
	}
	proxyLine := `{"status":401,"request":{"remote_ip":"127.0.0.1","client_ip":"127.0.0.1","method":"POST","uri":"/api/user/login","headers":{"X-Forwarded-For":["198.51.100.55"]}}}`
	parsedProxy, ok := parseAccessLogLine(proxyLine)
	if !ok || parsedProxy.ClientIP != "198.51.100.55" {
		t.Fatalf("expected trusted local proxy XFF 198.51.100.55, got ok=%v ip=%q", ok, parsedProxy.ClientIP)
	}

	// 4. Real sh -c test of fail2ban 5m timestamp & mtime filter
	if _, err := exec.LookPath("sh"); err == nil {
		tmpLog := filepath.Join(t.TempDir(), "fail2ban.log")
		oldTS := time.Now().Add(-2 * time.Hour).Format("2006-01-02 15:04:05")
		newTS := time.Now().Add(-1 * time.Minute).Format("2006-01-02 15:04:05")
		content := fmt.Sprintf("%s,111 fail2ban.actions [1]: NOTICE [sshd] Ban 198.51.100.10\n%s,222 fail2ban.actions [1]: NOTICE [sshd] Ban 198.51.100.20\n", oldTS, newTS)
		if err := os.WriteFile(tmpLog, []byte(content), 0o600); err != nil {
			t.Fatalf("write fail2ban.log: %v", err)
		}
		script := BuildInspectionScript(inst, vault.NewAPILogCursor{}, 200, false)
		// Extract the fail2ban snippet logic and point it to tmpLog
		idxStart := strings.Index(script, "if [ -r /var/log/fail2ban.log ]; then")
		idxEnd := strings.Index(script[idxStart:], "\nif command -v docker")
		if idxStart < 0 || idxEnd < 0 {
			t.Fatalf("failed to locate fail2ban snippet in BuildInspectionScript")
		}
		snippet := "sns_low() { shift; \"$@\" 2>/dev/null; }\n" + strings.ReplaceAll(script[idxStart:idxStart+idxEnd], "/var/log/fail2ban.log", tmpLog)
		outBytes, runErr := exec.Command("sh", "-c", snippet).CombinedOutput()
		if runErr != nil {
			t.Fatalf("fail2ban snippet failed: %v\n%s", runErr, string(outBytes))
		}
		outStr := string(outBytes)
		if strings.Contains(outStr, "198.51.100.10") || !strings.Contains(outStr, "198.51.100.20") {
			t.Fatalf("expected only recent fail2ban line (198.51.100.20), got:\n%s", outStr)
		}
		// Backdate file mtime by 30 minutes -> must emit nothing at all!
		oldTime := time.Now().Add(-30 * time.Minute)
		_ = os.Chtimes(tmpLog, oldTime, oldTime)
		outOld, runErr2 := exec.Command("sh", "-c", snippet).CombinedOutput()
		if runErr2 != nil {
			t.Fatalf("fail2ban stale snippet failed: %v\n%s", runErr2, string(outOld))
		}
		if strings.TrimSpace(string(outOld)) != "" {
			t.Fatalf("expected zero output for stale fail2ban.log (mtime -30m), got:\n%s", string(outOld))
		}
	}
}

func TestEvaluateInspection_LLMInferenceAndConsoleNoFalsePositives(t *testing.T) {
	now := time.Now().UTC()
	settings := vault.DefaultNewAPISettings()
	settings.CCIgnorePaths = []string{"/custom-llm"}
	settings.TrustedCDNCIDRs = []string{"198.51.100.0/24"}

	inst := vault.NewAPIInstance{
		ID:               "newapi-fp",
		Name:             "AI 生产站",
		ServerID:         "srv-1",
		Enabled:          true,
		ContainerName:    "new-api",
		ContainerPort:    3000,
		SiteURL:          "https://llm.demo.local",
		ReverseProxyType: "nginx",
		CCIgnorePaths:    []string{"/deepseek"},
	}
	srv := vault.ServerConfig{ID: "srv-1", Name: "prod-ai-01", Host: "10.0.0.8"}

	var accessLogs []string
	// High-volume legitimate LLM inference traffic across /v1, /v1beta, /pg, /mj, and custom prefixes (200/400/403/404/429/502/503)
	llmPaths := []string{
		"/v1/chat/completions",
		"/v1/responses",
		"/v1/messages",
		"/v1beta/models/gemini-2.5-pro:streamGenerateContent",
		"/v1alpha/models/gemini-exp:generateContent",
		"/pg/chat/completions",
		"/mj/submit/imagine",
		"/suno/submit/music",
		"/custom-llm/chat",
		"/deepseek/chat/completions",
	}
	for i := 0; i < 200; i++ {
		p := llmPaths[i%len(llmPaths)]
		accessLogs = append(accessLogs, fmt.Sprintf(`203.0.113.10 - - [14/Dec/2026:10:00:01 +0000] "POST %s HTTP/1.1" 200 1024 "-" "cursor/1.0"`, p))
	}
	for i := 0; i < 40; i++ {
		p := llmPaths[i%len(llmPaths)]
		accessLogs = append(accessLogs, fmt.Sprintf(`203.0.113.10 - - [14/Dec/2026:10:00:02 +0000] "POST %s HTTP/1.1" 429 64 "-" "claude-code/1.0"`, p))
		accessLogs = append(accessLogs, fmt.Sprintf(`203.0.113.10 - - [14/Dec/2026:10:00:03 +0000] "POST %s HTTP/1.1" 502 64 "-" "claude-code/1.0"`, p))
		accessLogs = append(accessLogs, fmt.Sprintf(`203.0.113.10 - - [14/Dec/2026:10:00:04 +0000] "POST %s HTTP/1.1" 400 64 "-" "openai-py/1.0"`, p))
		accessLogs = append(accessLogs, fmt.Sprintf(`203.0.113.10 - - [14/Dec/2026:10:00:05 +0000] "POST %s HTTP/1.1" 403 64 "-" "openai-py/1.0"`, p))
		accessLogs = append(accessLogs, fmt.Sprintf(`203.0.113.10 - - [14/Dec/2026:10:00:06 +0000] "GET %s HTTP/1.1" 404 64 "-" "openai-py/1.0"`, p))
	}
	// NewAPI's own /console frontend routes + static assets + successful 200 topups + non-LLM HTTP 400
	for i := 0; i < 25; i++ {
		accessLogs = append(accessLogs, `203.0.113.11 - - [14/Dec/2026:10:00:07 +0000] "GET /console/token HTTP/1.1" 200 4096 "-" "Mozilla/5.0"`)
		accessLogs = append(accessLogs, `203.0.113.11 - - [14/Dec/2026:10:00:07 +0000] "GET /assets/index-abc123.js HTTP/1.1" 200 50000 "-" "Mozilla/5.0"`)
		accessLogs = append(accessLogs, `203.0.113.11 - - [14/Dec/2026:10:00:08 +0000] "POST /api/user/topup HTTP/1.1" 200 64 "-" "Mozilla/5.0"`)
		accessLogs = append(accessLogs, `203.0.113.11 - - [14/Dec/2026:10:00:08 +0000] "POST /api/token/ HTTP/1.1" 400 64 "-" "Mozilla/5.0"`)
	}
	// Proxy/Docker/CDN aggregated IP on /api/status must NOT trigger single-IP CC
	for i := 0; i < 200; i++ {
		accessLogs = append(accessLogs, `172.18.0.1 - - [14/Dec/2026:10:00:09 +0000] "GET /api/status HTTP/1.1" 200 2048 "-" "Mozilla/5.0"`)
		accessLogs = append(accessLogs, `198.51.100.25 - - [14/Dec/2026:10:00:09 +0000] "GET /api/status HTTP/1.1" 200 2048 "-" "Mozilla/5.0"`)
	}
	// Docker logs with upstream provider "unauthorized" error must NOT fabricate client API-key brute-force
	var dockerLogs []string
	for i := 0; i < 30; i++ {
		dockerLogs = append(dockerLogs, `[ERR] relay upstream openai channel #3 returned 401 unauthorized from 172.18.0.5`)
	}

	hostRes := &HostInspectionResult{
		Complete:       true,
		Container:      vault.NewAPIContainerStatus{Found: true, Running: true, State: "running", Health: "healthy"},
		Loopback:       vault.NewAPILoopbackStatus{Checked: true, Reachable: true, StatusCode: 200, APIStatusOK: true, LatencyMs: 5},
		AccessLogLines: accessLogs,
		DockerLogLines: dockerLogs,
	}
	siteOK := vault.NewAPISiteProbeStatus{Configured: true, Reachable: true, StatusCode: 200, APIStatusOK: true, HomepageOK: true, LatencyMs: 30}

	snap, _, events := EvaluateInspection(inst, srv, settings, hostRes, siteOK, vault.NewAPIBusinessTelemetry{}, false, "", 15, 50, now)
	if len(events) != 0 {
		t.Fatalf("expected ZERO false-positive events for legitimate LLM/console/proxy traffic, got %d: %+v", len(events), events)
	}
	if snap.Window429 == 0 || snap.Window5xx == 0 || snap.WindowRequests == 0 {
		t.Fatalf("expected observability counters (Requests/429/5xx) to remain populated, got req=%d 429=%d 5xx=%d", snap.WindowRequests, snap.Window429, snap.Window5xx)
	}

	// Verify genuine attacks STILL trigger accurately: /v1beta 401 brute-force + SQLi on /v1 + control-plane CC + failed topup
	var attackLogs []string
	for i := 0; i < 20; i++ {
		attackLogs = append(attackLogs, `203.0.113.77 - - [14/Dec/2026:10:05:01 +0000] "POST /v1beta/models/gemini-2.5-pro:generateContent HTTP/1.1" 401 64 "-" "badbot"`)
	}
	for i := 0; i < 10; i++ {
		attackLogs = append(attackLogs, `203.0.113.78 - - [14/Dec/2026:10:05:02 +0000] "POST /v1/chat/completions?q=union%20select%201 HTTP/1.1" 401 64 "-" "sqlmap"`)
	}
	for i := 0; i < 8; i++ {
		attackLogs = append(attackLogs, `203.0.113.79 - - [14/Dec/2026:10:05:03 +0000] "POST /api/user/topup HTTP/1.1" 400 64 "-" "redeembot"`)
	}
	for i := 0; i < 130; i++ {
		attackLogs = append(attackLogs, `203.0.113.80 - - [14/Dec/2026:10:05:04 +0000] "GET /api/pricing HTTP/1.1" 200 128 "-" "ccbot"`)
	}
	hostRes.AccessLogLines = attackLogs
	hostRes.DockerLogLines = nil
	_, _, atkEvents := EvaluateInspection(inst, srv, settings, hostRes, siteOK, vault.NewAPIBusinessTelemetry{}, false, "", 15, 50, now)
	gotAtk := make(map[string]bool)
	for _, ev := range atkEvents {
		gotAtk[ev.RuleKind] = true
	}
	for _, want := range []string{"newapi_apikey_bruteforce", "newapi_vuln_scan", "newapi_redemption_bruteforce", "newapi_cc_traffic_spike"} {
		if !gotAtk[want] {
			t.Fatalf("expected real attack rule %q to still fire, got %+v", want, gotAtk)
		}
	}
}

func TestLoopbackProbe_LargeStatusJSON_BareURLAutoAppend_And_Diagnostics(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("sh unavailable")
	}
	if _, err := exec.LookPath("curl"); err != nil {
		t.Skip("curl unavailable")
	}

	// Build a realistic >10KB NewAPI /api/status JSON where "data" comes FIRST and "success":true is at the VERY END
	largePadding := strings.Repeat("announcement-entry-for-newapi-dashboard-", 300) // ~12KB
	mockSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/status":
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprintf(w, `{"data":{"announcements":"%s","quota_per_unit":500000,"server_address":"https://ai.mycorp.example.com","system_name":"MyCorp AI","version":"v0.9.5"},"message":"","success":true}`, largePadding)
		case "/":
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte("<!doctype html><html><head><title>NewAPI</title></head><body>SPA</body></html>"))
		case "/html-endpoint":
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte("<!doctype html><html><body>Not JSON</body></html>"))
		case "/redir":
			w.Header().Set("Location", "https://example.com/")
			w.WriteHeader(http.StatusMovedPermanently)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer mockSrv.Close()

	runLoopSnippet := func(inst vault.NewAPIInstance) *HostInspectionResult {
		t.Helper()
		script := BuildInspectionScript(inst, vault.NewAPILogCursor{}, 200, true)
		startIdx := strings.Index(script, `echo "===NA_SEC:LOOPBACK==="`)
		endIdx := strings.Index(script, `echo "===NA_SEC:PORTS==="`)
		if startIdx < 0 || endIdx < 0 {
			t.Fatalf("failed to extract loopback section from BuildInspectionScript")
		}
		snippet := "sns_low() { shift; \"$@\" 2>/dev/null; }\n" + script[startIdx:endIdx] + "\necho \"===SNS_NEWAPI_END===\"\n"
		out, err := exec.Command("sh", "-c", snippet).CombinedOutput()
		if err != nil {
			t.Fatalf("loopback shell snippet failed: %v\n%s", err, string(out))
		}
		res, _ := ParseInspectionOutput(string(out), inst, vault.NewAPILogCursor{}, time.Now().UTC())
		return res
	}

	// 1. Bare host:port LoopbackURL (no /api/status suffix) + >12KB JSON response -> MUST succeed and extract server_address!
	resBare := runLoopSnippet(vault.NewAPIInstance{
		ContainerName: "new-api",
		ContainerPort: 3000,
		LoopbackURL:   mockSrv.URL, // bare http://127.0.0.1:<port> without /api/status!
	})
	if !resBare.Loopback.Reachable || !resBare.Loopback.APIStatusOK || resBare.Loopback.StatusCode != 200 {
		t.Fatalf("expected bare LoopbackURL + >12KB JSON to auto-append /api/status and succeed, got %+v", resBare.Loopback)
	}
	if !strings.HasSuffix(resBare.Loopback.URL, "/api/status") {
		t.Fatalf("expected normalized LoopbackURL ending with /api/status, got %q", resBare.Loopback.URL)
	}
	if resBare.InferredServerAddr != "https://ai.mycorp.example.com" {
		t.Fatalf("expected InferredServerAddr=https://ai.mycorp.example.com, got %q", resBare.InferredServerAddr)
	}

	// 2. Explicit non-JSON HTML endpoint -> clear diagnostic error containing URL, status code, and snippet
	resHTML := runLoopSnippet(vault.NewAPIInstance{
		ContainerName: "new-api",
		ContainerPort: 3000,
		LoopbackURL:   mockSrv.URL + "/html-endpoint",
	})
	if resHTML.Loopback.APIStatusOK || !strings.Contains(resHTML.Loopback.Error, "HTTP 200") || !strings.Contains(resHTML.Loopback.Error, "<!doctype html>") {
		t.Fatalf("expected diagnostic HTML error with snippet, got %+v", resHTML.Loopback)
	}

	// 3. Explicit 301 redirect endpoint -> clear redirect diagnostic error
	resRedir := runLoopSnippet(vault.NewAPIInstance{
		ContainerName: "new-api",
		ContainerPort: 3000,
		LoopbackURL:   mockSrv.URL + "/redir",
	})
	if resRedir.Loopback.APIStatusOK || !strings.Contains(resRedir.Loopback.Error, "HTTP 301") {
		t.Fatalf("expected diagnostic 301 redirect error, got %+v", resRedir.Loopback)
	}

	// 4. External ProbeExternalSite must also handle >12KB /api/status JSON without truncation
	extSt := ProbeExternalSite(context.Background(), mockSrv.Client(), vault.NewAPIInstance{
		SiteURL: mockSrv.URL,
	}, time.Now().UTC())
	if !extSt.APIStatusOK || extSt.APIVersion != "v0.9.5" || extSt.SystemName != "MyCorp AI" {
		t.Fatalf("expected ProbeExternalSite to parse >12KB JSON, got %+v", extSt)
	}
}
