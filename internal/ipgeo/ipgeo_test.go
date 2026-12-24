package ipgeo

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/icaruszezen/ServerNeedSafe/internal/vault"
)

func buildTestV4XDB(t *testing.T, ver uint16, extra ...XDBEntry) []byte {
	t.Helper()
	entries := []XDBEntry{
		{
			Start:  netip.MustParseAddr("1.0.1.0"),
			End:    netip.MustParseAddr("1.0.3.255"),
			Region: "中国|福建省|福州市|中国电信|CN",
		},
		{
			Start:  netip.MustParseAddr("1.1.1.0"),
			End:    netip.MustParseAddr("1.1.1.255"),
			Region: "Australia|Queensland|0|Cloudflare|AU",
		},
		{
			Start:  netip.MustParseAddr("114.114.114.0"),
			End:    netip.MustParseAddr("114.114.114.255"),
			Region: "中国|北京市|北京市|中国联通|CN",
		},
		{
			Start:  netip.MustParseAddr("203.0.113.0"),
			End:    netip.MustParseAddr("203.0.113.255"),
			Region: "United States|California|Los Angeles|Cloudflare|US",
		},
	}
	if ver == XDBStructure20 {
		entries = []XDBEntry{
			{
				Start:  netip.MustParseAddr("1.1.1.0"),
				End:    netip.MustParseAddr("1.1.1.255"),
				Region: "澳大利亚|0|0|0|Cloudflare",
			},
			{
				Start:  netip.MustParseAddr("203.0.113.0"),
				End:    netip.MustParseAddr("203.0.113.255"),
				Region: "中国|0|广东省|深圳市|电信",
			},
		}
	}
	entries = append(entries, extra...)
	raw, err := BuildSyntheticXDB(ver, 4, entries)
	if err != nil {
		t.Fatalf("BuildSyntheticXDB v4: %v", err)
	}
	return raw
}

func buildTestV6XDB(t *testing.T, extra ...XDBEntry) []byte {
	t.Helper()
	entries := []XDBEntry{
		{
			Start:  netip.MustParseAddr("2001:200::"),
			End:    netip.MustParseAddr("2001:200:101:ffff:ffff:ffff:ffff:ffff"),
			Region: "Japan|Tokyo|Tokyo|WIDE Project|JP",
		},
		{
			Start:  netip.MustParseAddr("2001:db8::"),
			End:    netip.MustParseAddr("2001:db8::ffff"),
			Region: "Germany|Hesse|Frankfurt|Hetzner|DE",
		},
		{
			Start:  netip.MustParseAddr("240e:3b7::"),
			End:    netip.MustParseAddr("240e:3b7::ffff"),
			Region: "中国|广东省|深圳市|中国电信|CN",
		},
	}
	entries = append(entries, extra...)
	raw, err := BuildSyntheticXDB(XDBStructure30, 6, entries)
	if err != nil {
		t.Fatalf("BuildSyntheticXDB v6: %v", err)
	}
	return raw
}

func TestXDBReaderDualStackAndConcurrency(t *testing.T) {
	dir := t.TempDir()
	v4Path := filepath.Join(dir, "v4.xdb")
	v6Path := filepath.Join(dir, "v6.xdb")
	v2Path := filepath.Join(dir, "v2.xdb")

	if err := os.WriteFile(v4Path, buildTestV4XDB(t, XDBStructure30), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(v6Path, buildTestV6XDB(t), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(v2Path, buildTestV4XDB(t, XDBStructure20), 0o600); err != nil {
		t.Fatal(err)
	}

	r4, err := OpenXDB(v4Path)
	if err != nil {
		t.Fatalf("OpenXDB v4: %v", err)
	}
	defer func() { _ = r4.Close() }()

	r6, err := OpenXDB(v6Path)
	if err != nil {
		t.Fatalf("OpenXDB v6: %v", err)
	}
	defer func() { _ = r6.Close() }()

	r2, err := OpenXDB(v2Path)
	if err != nil {
		t.Fatalf("OpenXDB v2: %v", err)
	}
	defer func() { _ = r2.Close() }()

	// Verify v2 legacy parsing
	rawV2, err := r2.Search(netip.MustParseAddr("203.0.113.88"))
	if err != nil {
		t.Fatalf("v2 search: %v", err)
	}
	geoV2 := ParseRegionString("203.0.113.88", rawV2, r2.Header().Version, "ip2region_v4")
	if geoV2.Label != "中国 广东省 深圳市 · 电信" {
		t.Fatalf("unexpected v2 parsed label: %+v", geoV2)
	}

	// Verify concurrent reads under -race
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				reg4, err := r4.Search(netip.MustParseAddr("1.0.2.55"))
				if err != nil || reg4 != "中国|福建省|福州市|中国电信|CN" {
					t.Errorf("unexpected v4 lookup: %q err=%v", reg4, err)
					return
				}
				reg6, err := r6.Search(netip.MustParseAddr("2001:200::1234"))
				if err != nil || reg6 != "Japan|Tokyo|Tokyo|WIDE Project|JP" {
					t.Errorf("unexpected v6 lookup: %q err=%v", reg6, err)
					return
				}
			}
		}()
	}
	wg.Wait()
}

func TestParseRegionAndLocalClassification(t *testing.T) {
	cases := []struct {
		name      string
		ip        string
		raw       string
		structVer uint16
		wantLabel string
		wantScope string
	}{
		{
			name:      "china_v3_province_city_isp",
			ip:        "1.0.1.1",
			raw:       "中国|福建省|福州市|中国电信|CN",
			structVer: XDBStructure30,
			wantLabel: "中国 福建省 福州市 · 中国电信",
			wantScope: "public",
		},
		{
			name:      "china_municipality_dedup",
			ip:        "114.114.114.114",
			raw:       "中国|北京市|北京市|中国联通|CN",
			structVer: XDBStructure30,
			wantLabel: "中国 北京市 · 中国联通",
			wantScope: "public",
		},
		{
			name:      "foreign_japan_dedup_iso_zh",
			ip:        "2001:200::1",
			raw:       "Japan|Tokyo|Tokyo|WIDE Project|JP",
			structVer: XDBStructure30,
			wantLabel: "日本 Tokyo · WIDE Project",
			wantScope: "public",
		},
		{
			name:      "foreign_us_cloudflare",
			ip:        "203.0.113.88",
			raw:       "United States|California|Los Angeles|Cloudflare|US",
			structVer: XDBStructure30,
			wantLabel: "美国 California Los Angeles · Cloudflare",
			wantScope: "public",
		},
		{
			name:      "reserved_entry",
			ip:        "0.1.2.3",
			raw:       "Reserved|Reserved|Reserved|0|0",
			structVer: XDBStructure30,
			wantLabel: "保留地址",
			wantScope: "reserved",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := ParseRegionString(tc.ip, tc.raw, tc.structVer, "ip2region_v4")
			if got.Label != tc.wantLabel || got.Scope != tc.wantScope {
				t.Fatalf("got label=%q scope=%q, want label=%q scope=%q (full=%+v)", got.Label, got.Scope, tc.wantLabel, tc.wantScope, got)
			}
		})
	}

	localCases := []struct {
		ip        string
		wantScope string
		wantLabel string
	}{
		{"127.0.0.1", "loopback", "本地回环"},
		{"::1", "loopback", "本地回环"},
		{"192.168.1.20", "private", "内网私有地址"},
		{"10.0.0.5", "private", "内网私有地址"},
		{"100.64.10.2", "cgnat", "组网 / CGNAT"},
		{"fd7a:115c:a1e0::1", "cgnat", "Tailscale 组网"},
		{"169.254.169.254", "link_local", "链路本地地址"},
	}
	for _, tc := range localCases {
		addr, _, ok := NormalizeIP(tc.ip)
		if !ok {
			t.Fatalf("NormalizeIP(%s) failed", tc.ip)
		}
		got, isLocal := ClassifyLocalIP(addr)
		if !isLocal || got.Scope != tc.wantScope || got.Label != tc.wantLabel {
			t.Fatalf("ClassifyLocalIP(%s) = (%+v, %v), want scope=%s label=%s", tc.ip, got, isLocal, tc.wantScope, tc.wantLabel)
		}
	}
}

func TestServiceSyncUploadHotSwapAndDisable(t *testing.T) {
	dir := t.TempDir()
	store, err := vault.NewStore(dir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	defer store.Close()
	if err := store.Setup("StrongPass123!", "127.0.0.1"); err != nil {
		t.Fatalf("Setup: %v", err)
	}

	v4Bytes := buildTestV4XDB(t, XDBStructure30)
	v6Bytes := buildTestV6XDB(t)

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v4.xdb":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(v4Bytes)
		case "/v6.xdb":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(v6Bytes)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer ts.Close()

	_, err = store.UpdateIPGeoSettings(vault.IPGeoSettings{
		Enabled:            true,
		AutoUpdateEnabled:  true,
		UpdateIntervalDays: 7,
		CustomV4URL:        ts.URL + "/v4.xdb",
		CustomV6URL:        ts.URL + "/v6.xdb",
		Initialized:        true,
	}, "127.0.0.1")
	if err != nil {
		t.Fatalf("UpdateIPGeoSettings: %v", err)
	}

	svc := NewService(Config{
		Store:           store,
		HTTPClient:      ts.Client(),
		DisableAutoLoop: true,
	})
	defer svc.Close()

	// Offline before sync: private IP still resolves, public IP gracefully returns false.
	if info, ok := svc.Lookup("10.20.30.40"); !ok || info.Label != "内网私有地址" {
		t.Fatalf("expected offline private IP classification, got %+v ok=%v", info, ok)
	}
	if _, ok := svc.Lookup("203.0.113.88"); ok {
		t.Fatalf("expected public IP lookup before DB download to return false")
	}

	// Sync dual-stack databases from mock HTTP server.
	syncRes, err := svc.SyncNow(context.Background(), "all", "127.0.0.1")
	if err != nil {
		t.Fatalf("SyncNow: %v", err)
	}
	if !syncRes.IPv4Updated || !syncRes.IPv6Updated || !syncRes.Status.FullReady {
		t.Fatalf("expected full dual-stack ready after sync, got %+v", syncRes)
	}

	// Lookup both IPv4 (including count suffix) and IPv6
	geo4, ok := svc.Lookup("203.0.113.88(42)")
	if !ok || geo4.Label != "美国 California Los Angeles · Cloudflare" || geo4.CountryCode != "US" {
		t.Fatalf("unexpected v4 lookup: %+v ok=%v", geo4, ok)
	}
	geo6, ok := svc.Lookup("2001:db8::99")
	if !ok || geo6.Label != "德国 Hesse Frankfurt · Hetzner" || geo6.CountryCode != "DE" {
		t.Fatalf("unexpected v6 lookup: %+v ok=%v", geo6, ok)
	}

	// Manual upload hot-swap with auto-detected IPv4 version + cache invalidation
	updatedV4 := buildTestV4XDB(t, XDBStructure30, XDBEntry{
		Start:  netip.MustParseAddr("198.51.100.0"),
		End:    netip.MustParseAddr("198.51.100.255"),
		Region: "新加坡|0|0|DigitalOcean|SG",
	})
	ver, st, err := svc.ImportUploadedXDB(0, bytes.NewReader(updatedV4), "custom_v4.xdb", "127.0.0.1")
	if err != nil || ver != 4 || st.IPv4.Origin != "manual_upload" {
		t.Fatalf("ImportUploadedXDB failed: ver=%d err=%v status=%+v", ver, err, st)
	}
	geoSG, ok := svc.Lookup("198.51.100.77")
	if !ok || geoSG.Label != "新加坡 · DigitalOcean" {
		t.Fatalf("expected hot-swapped IPv4 lookup to resolve Singapore, got %+v ok=%v", geoSG, ok)
	}

	// Reject corrupted upload while preserving existing loaded database
	if _, _, err := svc.ImportUploadedXDB(0, bytes.NewReader([]byte("not-a-valid-xdb")), "bad.xdb", "127.0.0.1"); err == nil {
		t.Fatalf("expected corrupted XDB upload to be rejected")
	}
	if geoStill, ok := svc.Lookup("198.51.100.77"); !ok || geoStill.Label != "新加坡 · DigitalOcean" {
		t.Fatalf("corrupted upload should not disrupt active DB, got %+v ok=%v", geoStill, ok)
	}

	// Disabling IPGeo stops LookupForVault while LookupForce continues working for interactive test
	_, err = store.UpdateIPGeoSettings(vault.IPGeoSettings{
		Enabled:            false,
		AutoUpdateEnabled:  false,
		UpdateIntervalDays: 7,
		Initialized:        true,
	}, "127.0.0.1")
	if err != nil {
		t.Fatalf("disable ipgeo: %v", err)
	}
	if _, ok := svc.LookupForVault("198.51.100.77"); ok {
		t.Fatalf("expected LookupForVault to return false when disabled")
	}
	if info, ok := svc.LookupForce("198.51.100.77"); !ok || info.Label != "新加坡 · DigitalOcean" {
		t.Fatalf("expected LookupForce to still resolve when disabled, got %+v ok=%v", info, ok)
	}
}

func TestRealXDBFilesIfProvided(t *testing.T) {
	v4Path := os.Getenv("SNS_TEST_REAL_V4_XDB")
	v6Path := os.Getenv("SNS_TEST_REAL_V6_XDB")
	if v4Path == "" && v6Path == "" {
		t.Skip("set SNS_TEST_REAL_V4_XDB / SNS_TEST_REAL_V6_XDB to verify real upstream ip2region xdb files")
	}
	if v4Path != "" {
		hdr, sz, err := VerifyXDBFile(v4Path, 4)
		if err != nil {
			t.Fatalf("VerifyXDBFile v4: %v", err)
		}
		t.Logf("v4 verified: header=%+v size=%d", hdr, sz)
		r, err := OpenXDB(v4Path)
		if err != nil {
			t.Fatalf("OpenXDB v4: %v", err)
		}
		defer func() { _ = r.Close() }()
		for _, ip := range []string{"1.0.1.1", "114.114.114.114", "223.5.5.5", "1.1.1.1", "8.8.8.8"} {
			raw, err := r.Search(netip.MustParseAddr(ip))
			if err != nil || raw == "" {
				t.Fatalf("v4 search %s failed: raw=%q err=%v", ip, raw, err)
			}
			geo := ParseRegionString(ip, raw, hdr.Version, "ip2region_v4")
			t.Logf("  v4 %-16s raw=%q -> label=%q", ip, raw, geo.Label)
			if geo.Label == "" {
				t.Fatalf("empty formatted label for %s (%q)", ip, raw)
			}
		}
	}
	if v6Path != "" {
		hdr, sz, err := VerifyXDBFile(v6Path, 6)
		if err != nil {
			t.Fatalf("VerifyXDBFile v6: %v", err)
		}
		t.Logf("v6 verified: header=%+v size=%d", hdr, sz)
		r, err := OpenXDB(v6Path)
		if err != nil {
			t.Fatalf("OpenXDB v6: %v", err)
		}
		defer func() { _ = r.Close() }()
		for _, ip := range []string{"2001:200::1", "240e:3b7:3272::1", "2001:4860:4860::8888", "2606:4700:4700::1111"} {
			raw, err := r.Search(netip.MustParseAddr(ip))
			if err != nil || raw == "" {
				t.Fatalf("v6 search %s failed: raw=%q err=%v", ip, raw, err)
			}
			geo := ParseRegionString(ip, raw, hdr.Version, "ip2region_v6")
			t.Logf("  v6 %-22s raw=%q -> label=%q", ip, raw, geo.Label)
			if geo.Label == "" {
				t.Fatalf("empty formatted label for %s (%q)", ip, raw)
			}
		}
	}
}
