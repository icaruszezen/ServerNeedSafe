package api_test

import (
	"bytes"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/icaruszezen/ServerNeedSafe/internal/api"
	"github.com/icaruszezen/ServerNeedSafe/internal/auth"
	"github.com/icaruszezen/ServerNeedSafe/internal/ipgeo"
	"github.com/icaruszezen/ServerNeedSafe/internal/monitor"
	"github.com/icaruszezen/ServerNeedSafe/internal/vault"
)

func buildAPITestXDBs(t *testing.T) ([]byte, []byte) {
	t.Helper()
	v4, err := ipgeo.BuildSyntheticXDB(ipgeo.XDBStructure30, 4, []ipgeo.XDBEntry{
		{
			Start:  netip.MustParseAddr("1.1.1.0"),
			End:    netip.MustParseAddr("1.1.1.255"),
			Region: "Australia|Queensland|0|Cloudflare|AU",
		},
		{
			Start:  netip.MustParseAddr("198.51.100.0"),
			End:    netip.MustParseAddr("198.51.100.255"),
			Region: "中国|广东省|深圳市|中国电信|CN",
		},
		{
			Start:  netip.MustParseAddr("203.0.113.0"),
			End:    netip.MustParseAddr("203.0.113.255"),
			Region: "United States|California|Los Angeles|Cloudflare|US",
		},
	})
	if err != nil {
		t.Fatalf("build v4 xdb: %v", err)
	}
	v6, err := ipgeo.BuildSyntheticXDB(ipgeo.XDBStructure30, 6, []ipgeo.XDBEntry{
		{
			Start:  netip.MustParseAddr("2001:db8::"),
			End:    netip.MustParseAddr("2001:db8::ffff"),
			Region: "Japan|Tokyo|Tokyo|WIDE Project|JP",
		},
	})
	if err != nil {
		t.Fatalf("build v6 xdb: %v", err)
	}
	return v4, v6
}

func TestIPGeoAPIAndFullAlertEnrichmentFlow(t *testing.T) {
	dir := t.TempDir()
	store, err := vault.NewStore(dir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	defer store.Close()

	authMgr, err := auth.NewManager(time.Hour, false)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	srv := api.NewServer(api.Config{
		DeployMode:             "server",
		Store:                  store,
		Auth:                   authMgr,
		DisableAutoUpdateCheck: true,
		DisableAutoQQBot:       true,
	})
	defer srv.Close()
	handler := srv.Handler()

	// Setup & login
	setupBody, _ := json.Marshal(map[string]string{"password": "StrongPassword123!"})
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/auth/setup", bytes.NewReader(setupBody))
	req.Header.Set("Content-Type", "application/json")
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("setup failed: %d %s", rec.Code, rec.Body.String())
	}
	var setupResp struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &setupResp)
	token := setupResp.Token

	doJSON := func(method, path string, body any) *httptest.ResponseRecorder {
		var rBody *bytes.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			rBody = bytes.NewReader(b)
		} else {
			rBody = bytes.NewReader(nil)
		}
		rr := httptest.NewRecorder()
		rq := httptest.NewRequest(method, path, rBody)
		rq.Header.Set("Authorization", "Bearer "+token)
		if body != nil {
			rq.Header.Set("Content-Type", "application/json")
		}
		handler.ServeHTTP(rr, rq)
		return rr
	}

	// Create server and enable ssh_new_login_ip + suspicious_outbound
	pw := "pw"
	srvView, err := store.CreateServer(vault.ServerMutationInput{
		Name: "edge-cn-01", Host: "10.0.1.5", Port: 22, Username: "root", AuthType: vault.AuthPassword, Password: &pw,
	}, "127.0.0.1")
	if err != nil {
		t.Fatalf("CreateServer: %v", err)
	}
	monSettings, monRules, err := store.GetMonitorPolicy()
	if err != nil {
		t.Fatalf("GetMonitorPolicy: %v", err)
	}
	for i := range monRules {
		if monRules[i].Kind == "ssh_new_login_ip" || monRules[i].Kind == "suspicious_outbound" {
			monRules[i].Enabled = true
		}
	}
	if _, _, err := store.UpdateMonitorPolicy(monSettings, monRules, "127.0.0.1"); err != nil {
		t.Fatalf("UpdateMonitorPolicy: %v", err)
	}

	// 1. Trigger alerts BEFORE uploading XDB (verifies historical dynamic backfill + offline private classification)
	now := time.Now().UTC()
	// Seed initial baseline with one known IP so 203.0.113.88 becomes a new SSH login IP
	_, _, _, _ = store.RecordMonitorSnapshots([]*vault.ServerMonitorSnapshot{
		{
			ServerID:    srvView.ID,
			CollectedAt: now.Add(-2 * time.Minute),
			Reachable:   true,
			Security: vault.SecurityPostureStat{
				RecentSSHLogins: []vault.SSHLoginEvent{{User: "root", FromIP: "10.0.0.1", Method: "publickey"}},
			},
		},
	})

	triggered, _, _, err := store.RecordMonitorSnapshots([]*vault.ServerMonitorSnapshot{
		{
			ServerID:    srvView.ID,
			CollectedAt: now,
			Reachable:   true,
			Security: vault.SecurityPostureStat{
				SSHFailedRecent: 60,
				TopFailedIPs:    []string{"198.51.100.22(40)", "2001:db8::99(20)"},
				RecentSSHLogins: []vault.SSHLoginEvent{
					{User: "root", FromIP: "203.0.113.88", Method: "publickey", Timestamp: "12:00"},
				},
				ActiveUsers: []vault.LoggedInUserStat{
					{User: "ops", TTY: "pts/0", FromIP: "100.64.1.9"},
				},
				SuspiciousOutbound: []vault.OutboundConnStat{
					{RemoteIP: "198.51.100.22", RemotePort: 3333, PID: 1234, Process: "xmrig", Reason: "mining_pool"},
				},
			},
		},
	})
	if err != nil {
		t.Fatalf("RecordMonitorSnapshots: %v", err)
	}
	if len(triggered) < 3 {
		t.Fatalf("expected >=3 IP alerts triggered, got %d", len(triggered))
	}

	// 2. Upload IPv4 and IPv6 XDB files via HTTP multipart API
	v4Bytes, v6Bytes := buildAPITestXDBs(t)
	uploadXDB := func(fileName string, content []byte) *httptest.ResponseRecorder {
		var body bytes.Buffer
		mw := multipart.NewWriter(&body)
		fw, _ := mw.CreateFormFile("file", fileName)
		_, _ = fw.Write(content)
		_ = mw.Close()
		rr := httptest.NewRecorder()
		rq := httptest.NewRequest(http.MethodPost, "/api/system/ipgeo/upload", &body)
		rq.Header.Set("Authorization", "Bearer "+token)
		rq.Header.Set("Content-Type", mw.FormDataContentType())
		handler.ServeHTTP(rr, rq)
		return rr
	}

	if up4 := uploadXDB("ip2region_v4.xdb", v4Bytes); up4.Code != http.StatusOK {
		t.Fatalf("upload v4 failed: %d %s", up4.Code, up4.Body.String())
	}
	if up6 := uploadXDB("ip2region_v6.xdb", v6Bytes); up6.Code != http.StatusOK {
		t.Fatalf("upload v6 failed: %d %s", up6.Code, up6.Body.String())
	}

	// Verify status endpoint shows full dual-stack ready
	stRec := doJSON(http.MethodGet, "/api/system/ipgeo/status", nil)
	if stRec.Code != http.StatusOK {
		t.Fatalf("status failed: %d %s", stRec.Code, stRec.Body.String())
	}
	var stPayload ipgeo.StatusView
	_ = json.Unmarshal(stRec.Body.Bytes(), &stPayload)
	if !stPayload.FullReady || !stPayload.IPv4.Loaded || !stPayload.IPv6.Loaded {
		t.Fatalf("expected full dual-stack ready, got %+v", stPayload)
	}

	// 3. Test interactive lookup endpoint
	lkRec := doJSON(http.MethodPost, "/api/system/ipgeo/lookup", map[string]string{"ip": "2001:db8::99"})
	if lkRec.Code != http.StatusOK {
		t.Fatalf("lookup failed: %d %s", lkRec.Code, lkRec.Body.String())
	}
	var lkResp struct {
		Found bool             `json:"found"`
		Geo   *vault.IPGeoInfo `json:"geo"`
	}
	_ = json.Unmarshal(lkRec.Body.Bytes(), &lkResp)
	if !lkResp.Found || lkResp.Geo == nil || lkResp.Geo.Label != "日本 Tokyo · WIDE Project" {
		t.Fatalf("unexpected lookup response: %+v", lkResp)
	}

	// 4. Verify AlertCenter dynamically backfilled IPGeos on existing alerts AND supports searching by Chinese region/ISP
	searchRec := doJSON(http.MethodGet, "/api/monitor/alerts?status=active&search="+urlQueryEscapeSimple("日本"), nil)
	if searchRec.Code != http.StatusOK {
		t.Fatalf("alert search by geo failed: %d %s", searchRec.Code, searchRec.Body.String())
	}
	var searchPayload struct {
		Alerts []monitor.EnrichedMonitorAlert `json:"alerts"`
	}
	_ = json.Unmarshal(searchRec.Body.Bytes(), &searchPayload)
	if len(searchPayload.Alerts) != 1 || searchPayload.Alerts[0].RuleKind != "ssh_bruteforce" {
		t.Fatalf("expected ssh_bruteforce alert to match search '日本', got %+v", searchPayload.Alerts)
	}
	bfAlert := searchPayload.Alerts[0]
	if bfAlert.IPGeos["198.51.100.22"].Label != "中国 广东省 深圳市 · 中国电信" {
		t.Fatalf("expected v4 geo on ssh_bruteforce, got %+v", bfAlert.IPGeos)
	}
	if bfAlert.IPGeos["2001:db8::99"].Label != "日本 Tokyo · WIDE Project" {
		t.Fatalf("expected v6 geo on ssh_bruteforce, got %+v", bfAlert.IPGeos)
	}
	if bfAlert.Advice == nil || !strings.Contains(bfAlert.Advice.Summary, "中国 广东省 深圳市 · 中国电信") {
		t.Fatalf("expected advice summary to include geo, got %+v", bfAlert.Advice)
	}
	if !strings.Contains(bfAlert.Advice.MCPPrompt, "日本 Tokyo · WIDE Project") {
		t.Fatalf("expected MCP prompt to include geo, got %s", bfAlert.Advice.MCPPrompt)
	}

	// Verify ssh_new_login_ip keeps pure IP on DedupKey & trust_ssh_login_ip quick action while showing geo in IPGeos & Advice
	allRec := doJSON(http.MethodGet, "/api/monitor/alerts?status=active", nil)
	var allPayload struct {
		Alerts []monitor.EnrichedMonitorAlert `json:"alerts"`
	}
	_ = json.Unmarshal(allRec.Body.Bytes(), &allPayload)
	var newIPAlert *monitor.EnrichedMonitorAlert
	for i := range allPayload.Alerts {
		if allPayload.Alerts[i].RuleKind == "ssh_new_login_ip" {
			newIPAlert = &allPayload.Alerts[i]
			break
		}
	}
	if newIPAlert == nil {
		t.Fatalf("ssh_new_login_ip alert not found")
	}
	if newIPAlert.DedupKey != srvView.ID+"|ssh_new_login_ip|203.0.113.88" {
		t.Fatalf("DedupKey must stay pure IP, got %s", newIPAlert.DedupKey)
	}
	if newIPAlert.IPGeos["203.0.113.88"].Label != "美国 California Los Angeles · Cloudflare" {
		t.Fatalf("unexpected ssh_new_login_ip geo: %+v", newIPAlert.IPGeos)
	}
	foundPureTrustTarget := false
	for _, qa := range newIPAlert.Advice.QuickActions {
		if qa.Kind == "trust_ssh_login_ip" && qa.Target == "203.0.113.88" {
			foundPureTrustTarget = true
		}
	}
	if !foundPureTrustTarget {
		t.Fatalf("expected pure IP target in trust_ssh_login_ip quick action, got %+v", newIPAlert.Advice.QuickActions)
	}

	// 5. Verify inline webhook/QQBot detail formatting helper
	formatted := vault.FormatAlertDetailWithIPGeos(bfAlert.Detail, bfAlert.IPGeos)
	if !strings.Contains(formatted, "198.51.100.22(40) [中国 广东省 深圳市 · 中国电信]") ||
		!strings.Contains(formatted, "2001:db8::99(20) [日本 Tokyo · WIDE Project]") {
		t.Fatalf("unexpected inline formatted alert detail: %s", formatted)
	}

	// 6. Verify single-server MonitorDetail returns Security.IPGeos (including CGNAT local classification!)
	detRec := doJSON(http.MethodGet, "/api/monitor/detail?id="+srvView.ID+"&range=1h", nil)
	if detRec.Code != http.StatusOK {
		t.Fatalf("monitor detail failed: %d %s", detRec.Code, detRec.Body.String())
	}
	var detPayload struct {
		Detail vault.ServerMonitorDetail `json:"detail"`
	}
	_ = json.Unmarshal(detRec.Body.Bytes(), &detPayload)
	if detPayload.Detail.Snapshot == nil ||
		detPayload.Detail.Snapshot.Security.IPGeos["100.64.1.9"].Label != "组网 / CGNAT" ||
		detPayload.Detail.Snapshot.Security.IPGeos["203.0.113.88"].Label != "美国 California Los Angeles · Cloudflare" {
		t.Fatalf("expected snapshot Security.IPGeos populated, got %+v", detPayload.Detail.Snapshot)
	}

	// 7. Verify Business Monitor attackers + events + synced AlertCenter alerts carry IPGeos
	enabledTrue := true
	bizAsset, _, err := store.UpsertBusinessAsset(vault.BusinessAssetMutationInput{
		Name:          "Main API",
		Kind:          vault.BusinessKindNewAPI,
		ServerID:      srvView.ID,
		ContainerName: "new-api",
		Enabled:       &enabledTrue,
		SiteURL:       "https://api.example.com",
	}, "127.0.0.1")
	if err != nil {
		t.Fatalf("UpsertBusinessAsset: %v", err)
	}
	bizTrig, _, err := store.RecordBusinessAssetSweep(
		&vault.BusinessAssetSnapshot{
			AssetID:     bizAsset.ID,
			AssetName:   bizAsset.Name,
			Kind:        bizAsset.Kind,
			ServerID:    srvView.ID,
			ServerName:  srvView.Name,
			ServerHost:  srvView.Host,
			CollectedAt: now,
			TopAttackers: []vault.NewAPIAttackerStat{
				{IP: "198.51.100.22", AttackHits: 120, TotalHits: 150, MaxSeverity: vault.SeverityCritical, LastSeenAt: now},
			},
		},
		&vault.BusinessSamplePoint{Timestamp: now, SiteOK: true},
		vault.NewAPILogCursor{},
		[]vault.BusinessSecurityEvent{
			{
				Scope:       "business",
				AssetID:     bizAsset.ID,
				AssetName:   bizAsset.Name,
				AssetKind:   bizAsset.Kind,
				ServerID:    srvView.ID,
				ServerName:  srvView.Name,
				Category:    "credential_bruteforce",
				RuleKind:    "newapi_login_bruteforce",
				RuleName:    "登录爆破",
				Severity:    vault.SeverityCritical,
				Title:       "检测到登录密码高频暴力破解",
				Summary:     "本周期捕获 120 次登录失败",
				SourceIPs:   []string{"198.51.100.22", "2001:db8::99"},
				HitCount:    120,
				FirstSeenAt: now,
				LastSeenAt:  now,
			},
		},
		map[string]bool{},
	)
	if err != nil {
		t.Fatalf("RecordBusinessAssetInspection: %v", err)
	}
	if len(bizTrig) != 1 || bizTrig[0].IPGeos["198.51.100.22"].Label != "中国 广东省 深圳市 · 中国电信" {
		t.Fatalf("expected triggered business alert to carry IPGeos immediately for webhook/QQBot, got %+v", bizTrig)
	}

	bizOvRec := doJSON(http.MethodGet, "/api/business/overview", nil)
	if bizOvRec.Code != http.StatusOK {
		t.Fatalf("business overview failed: %d %s", bizOvRec.Code, bizOvRec.Body.String())
	}
	var bizOv struct {
		TopAttackers []vault.NewAPIAttackerStat    `json:"top_attackers"`
		Events       []vault.BusinessSecurityEvent `json:"events"`
	}
	_ = json.Unmarshal(bizOvRec.Body.Bytes(), &bizOv)
	if len(bizOv.TopAttackers) == 0 || bizOv.TopAttackers[0].Geo == nil || bizOv.TopAttackers[0].Geo.Label != "中国 广东省 深圳市 · 中国电信" {
		t.Fatalf("expected business top_attackers[0].geo populated, got %+v", bizOv.TopAttackers)
	}
	if len(bizOv.Events) == 0 || bizOv.Events[0].IPGeos["2001:db8::99"].Label != "日本 Tokyo · WIDE Project" {
		t.Fatalf("expected business events[0].ip_geos populated, got %+v", bizOv.Events)
	}
}

func urlQueryEscapeSimple(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') {
			b.WriteByte(c)
		} else {
			const hex = "0123456789ABCDEF"
			b.WriteByte('%')
			b.WriteByte(hex[c>>4])
			b.WriteByte(hex[c&15])
		}
	}
	return b.String()
}
