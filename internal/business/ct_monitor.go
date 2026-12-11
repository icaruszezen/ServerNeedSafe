package business

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/icaruszezen/ServerNeedSafe/internal/vault"
)

const defaultCTBaseURL = "https://crt.sh"

var multiLabelPublicSuffixes = map[string]bool{
	"co.uk": true, "org.uk": true, "ac.uk": true, "gov.uk": true,
	"com.cn": true, "net.cn": true, "org.cn": true, "gov.cn": true, "edu.cn": true,
	"com.hk": true, "com.tw": true, "org.tw": true, "edu.tw": true,
	"co.jp": true, "ne.jp": true, "or.jp": true, "go.jp": true,
	"com.au": true, "net.au": true, "org.au": true,
	"com.sg": true, "com.my": true, "co.kr": true, "com.br": true,
}

// ExtractApexDomain extracts the registrable apex domain from a hostname/URL (ignoring raw IPs/localhost).
func ExtractApexDomain(rawHost string) string {
	h := strings.ToLower(strings.TrimSpace(rawHost))
	if strings.Contains(h, "://") {
		if u, err := url.Parse(h); err == nil && u.Hostname() != "" {
			h = strings.ToLower(u.Hostname())
		}
	} else if idx := strings.IndexByte(h, '/'); idx > 0 {
		h = h[:idx]
	}
	if hostOnly, _, err := net.SplitHostPort(h); err == nil {
		h = hostOnly
	} else if idx := strings.IndexByte(h, ':'); idx > 0 && !strings.Contains(h, "]") {
		h = h[:idx]
	}
	h = strings.TrimPrefix(h, "*.")
	h = strings.Trim(h, ".[]")
	if h == "" || h == "localhost" || net.ParseIP(h) != nil || !strings.Contains(h, ".") {
		return ""
	}
	labels := strings.Split(h, ".")
	if len(labels) < 2 {
		return ""
	}
	if len(labels) >= 3 {
		lastTwo := labels[len(labels)-2] + "." + labels[len(labels)-1]
		if multiLabelPublicSuffixes[lastTwo] {
			return labels[len(labels)-3] + "." + lastTwo
		}
	}
	return labels[len(labels)-2] + "." + labels[len(labels)-1]
}

type crtShEntry struct {
	IssuerName     string `json:"issuer_name"`
	CommonName     string `json:"common_name"`
	NameValue      string `json:"name_value"`
	NotBefore      string `json:"not_before"`
	NotAfter       string `json:"not_after"`
	EntryTimestamp string `json:"entry_timestamp"`
}

func parseCTTimestamp(raw string) time.Time {
	s := strings.TrimSpace(raw)
	if s == "" {
		return time.Time{}
	}
	for _, layout := range []string{
		time.RFC3339,
		"2006-01-02T15:04:05",
		"2006-01-02 15:04:05",
	} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC()
		}
	}
	return time.Time{}
}

func matchesCTAllowlist(domain string, registered map[string]bool, allowPatterns []string) bool {
	d := strings.ToLower(strings.TrimSpace(domain))
	if d == "" {
		return true
	}
	if registered[d] {
		return true
	}
	// Support wildcard entries registered in BusinessAsset.Domains (e.g. "*.example.com" covers "api.example.com"),
	// without automatically allowing an unregistered wildcard cert "*.example.com" just because bare "example.com" is registered.
	for reg := range registered {
		if strings.HasPrefix(reg, "*.") {
			suffix := strings.TrimPrefix(reg, "*")
			if strings.HasSuffix(d, suffix) && len(d) > len(suffix) {
				return true
			}
		}
	}
	for _, rawPat := range allowPatterns {
		pat := strings.ToLower(strings.TrimSpace(rawPat))
		if pat == "" {
			continue
		}
		if pat == d {
			return true
		}
		if strings.HasPrefix(pat, "*.") {
			suffix := strings.TrimPrefix(pat, "*")
			if strings.HasSuffix(d, suffix) && len(d) > len(suffix) {
				return true
			}
		}
	}
	return false
}

// FetchCTDomainSnapshot queries crt.sh JSON logs for one apex domain and extracts shadow subdomains & recent certs.
func FetchCTDomainSnapshot(
	ctx context.Context,
	baseClient *http.Client,
	ctBaseURL string,
	proxyURL string,
	apexDomain string,
	registeredDomains map[string]bool,
	allowPatterns []string,
	now time.Time,
) *vault.CTDomainSnapshot {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	apex := ExtractApexDomain(apexDomain)
	if apex == "" {
		apex = strings.ToLower(strings.TrimSpace(apexDomain))
	}
	snap := &vault.CTDomainSnapshot{
		ApexDomain: apex,
		CheckedAt:  now,
	}
	if apex == "" {
		snap.Error = "无效主域名"
		return snap
	}
	base := strings.TrimRight(strings.TrimSpace(ctBaseURL), "/")
	if base == "" {
		base = defaultCTBaseURL
	}
	endpoint := fmt.Sprintf("%s/?q=%s&output=json&exclude=expired", base, url.QueryEscape("%."+apex))

	client := buildBusinessHTTPClient(baseClient, proxyURL, false, 12*time.Second, false)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		snap.Error = err.Error()
		return snap
	}
	req.Header.Set("User-Agent", defaultBusinessProbeUA)
	req.Header.Set("Accept", "application/json")

	resp, err := client.Do(req)
	if err != nil {
		snap.Error = fmt.Sprintf("CT 日志拉取失败: %v", err)
		return snap
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		snap.Error = fmt.Sprintf("CT 日志接口返回 HTTP %d（可能临时限流，稍后自动重试）", resp.StatusCode)
		return snap
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, 8*1024*1024))
	if err != nil {
		snap.Error = fmt.Sprintf("读取 CT 响应失败: %v", err)
		return snap
	}
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 || trimmed[0] != '[' {
		snap.Error = "CT 日志接口未返回合法 JSON 数组"
		return snap
	}

	var entries []crtShEntry
	if err := json.Unmarshal(trimmed, &entries); err != nil {
		snap.Error = fmt.Sprintf("解析 CT JSON 失败: %v", err)
		return snap
	}

	snap.TotalCertsSeen = len(entries)
	sevenDaysAgo := now.AddDate(0, 0, -7)
	shadowSet := make(map[string]bool)
	seenRecent := make(map[string]bool)

	for _, e := range entries {
		notBefore := parseCTTimestamp(e.NotBefore)
		notAfter := parseCTTimestamp(e.NotAfter)
		// Ignore certs that expired more than 30 days ago to keep signal fresh
		if !notAfter.IsZero() && notAfter.Before(now.AddDate(0, 0, -30)) {
			continue
		}
		isRecent := !notBefore.IsZero() && !notBefore.Before(sevenDaysAgo)

		var names []string
		for _, candidate := range append([]string{e.CommonName}, strings.Split(e.NameValue, "\n")...) {
			c := strings.ToLower(strings.TrimSpace(candidate))
			if c == "" || strings.ContainsAny(c, " /@") {
				continue
			}
			if c != apex && !strings.HasSuffix(c, "."+apex) {
				continue
			}
			if !slices.Contains(names, c) {
				names = append(names, c)
			}
			if !matchesCTAllowlist(c, registeredDomains, allowPatterns) {
				shadowSet[c] = true
			}
		}

		if isRecent && len(names) > 0 {
			hasShadow := false
			for _, n := range names {
				if shadowSet[n] {
					hasShadow = true
					break
				}
			}
			if hasShadow {
				recKey := fmt.Sprintf("%s|%s|%s", e.CommonName, e.IssuerName, notBefore.Format("2006-01-02"))
				if !seenRecent[recKey] && len(snap.RecentCerts) < 20 {
					seenRecent[recKey] = true
					snap.RecentCerts = append(snap.RecentCerts, vault.CTCertRecord{
						CommonName:     strings.TrimSpace(e.CommonName),
						DNSNames:       names[:min(8, len(names))],
						Issuer:         truncateCTIssuer(e.IssuerName),
						NotBefore:      notBefore,
						NotAfter:       notAfter,
						RecentlyIssued: true,
					})
				}
			}
		}
	}

	shadows := make([]string, 0, len(shadowSet))
	for d := range shadowSet {
		shadows = append(shadows, d)
	}
	sort.Strings(shadows)
	if len(shadows) > 50 {
		shadows = shadows[:50]
	}
	snap.ShadowSubdomains = shadows
	return snap
}

func truncateCTIssuer(raw string) string {
	s := strings.TrimSpace(raw)
	if idx := strings.Index(s, "CN="); idx >= 0 {
		rest := s[idx+3:]
		if comma := strings.IndexByte(rest, ','); comma > 0 {
			rest = rest[:comma]
		}
		if strings.TrimSpace(rest) != "" {
			return strings.TrimSpace(rest)
		}
	}
	if len(s) > 80 {
		return s[:80]
	}
	return s
}

// RunCTScanNow scans CT logs for all registered apex domains (or specific requested registered domains).
func (s *Service) RunCTScanNow(ctx context.Context, targetDomains []string) ([]*vault.CTDomainSnapshot, error) {
	if s.store == nil || !s.store.IsReady() {
		return nil, vault.ErrVaultNotInit
	}
	release, ok := s.acquireInFlight("ct:scan")
	if !ok {
		rt := s.store.GetBusinessRuntimeState()
		var cached []*vault.CTDomainSnapshot
		for _, snap := range rt.CTSnapshots {
			if snap != nil {
				cached = append(cached, snap)
			}
		}
		return cached, nil
	}
	defer release()

	cfg, err := s.store.GetBusinessSettings()
	if err != nil {
		return nil, err
	}

	registered := make(map[string]bool)
	apexSet := make(map[string]bool)
	for _, a := range cfg.Assets {
		// Deliberately do NOT allowlist RetiredTargets or retired assets so unexpected cert re-issuance triggers alerts!
		if a.Kind == vault.BusinessKindRetired {
			continue
		}
		for _, d := range a.Domains {
			ld := strings.ToLower(strings.TrimSpace(d))
			if ld != "" {
				registered[ld] = true
				if a.Enabled {
					if apex := ExtractApexDomain(ld); apex != "" {
						apexSet[apex] = true
					}
				}
			}
		}
	}

	var apexes []string
	if len(targetDomains) > 0 {
		for _, raw := range targetDomains {
			apex := ExtractApexDomain(raw)
			if apex == "" {
				continue
			}
			// Only allow scanning registered apex domains to prevent persisting arbitrary unowned domains.
			if !apexSet[apex] {
				return nil, fmt.Errorf("%w: 域名 %s 不在已纳管业务资产主域名列表中", vault.ErrInvalidInput, apex)
			}
			if !slices.Contains(apexes, apex) {
				apexes = append(apexes, apex)
			}
		}
		if len(apexes) == 0 {
			return nil, fmt.Errorf("%w: 未指定有效的已纳管主域名", vault.ErrInvalidInput)
		}
	} else {
		// Order by oldest CheckedAt first so large domain lists rotate fairly instead of starving later alphabetical apexes.
		rt := s.store.GetBusinessRuntimeState()
		for ap := range apexSet {
			apexes = append(apexes, ap)
		}
		sort.Slice(apexes, func(i, j int) bool {
			si := rt.CTSnapshots[apexes[i]]
			sj := rt.CTSnapshots[apexes[j]]
			var ti, tj time.Time
			if si != nil {
				ti = si.CheckedAt
			}
			if sj != nil {
				tj = sj.CheckedAt
			}
			if !ti.Equal(tj) {
				return ti.Before(tj)
			}
			return apexes[i] < apexes[j]
		})
	}
	if len(apexes) > 10 {
		apexes = apexes[:10]
	}

	ctRuleEnabled := true
	for _, r := range cfg.Rules {
		if r.Kind == "biz_ct_shadow_subdomain" {
			ctRuleEnabled = r.Enabled
			break
		}
	}

	now := time.Now().UTC()
	var results []*vault.CTDomainSnapshot
	for idx, apex := range apexes {
		if ctx.Err() != nil {
			return results, ctx.Err()
		}
		if idx > 0 {
			// Gentle spacing to avoid crt.sh rate limits
			t := time.NewTimer(300 * time.Millisecond)
			select {
			case <-ctx.Done():
				t.Stop()
				return results, ctx.Err()
			case <-t.C:
			}
		}
		snap := FetchCTDomainSnapshot(ctx, s.httpClient, s.ctBaseURL, cfg.GlobalHTTPProxyURL, apex, registered, cfg.CTAllowedSubdomains, now)
		if ctx.Err() != nil && snap.Error != "" {
			return results, ctx.Err()
		}
		var events []vault.BusinessSecurityEvent
		if snap.Error == "" && ctRuleEnabled && (len(snap.ShadowSubdomains) > 0 || len(snap.RecentCerts) > 0) {
			var summaryParts []string
			if len(snap.ShadowSubdomains) > 0 {
				limit := min(5, len(snap.ShadowSubdomains))
				summaryParts = append(summaryParts, fmt.Sprintf("发现 %d 个未登记影子子域名：%s", len(snap.ShadowSubdomains), strings.Join(snap.ShadowSubdomains[:limit], ", ")))
			}
			if len(snap.RecentCerts) > 0 {
				summaryParts = append(summaryParts, fmt.Sprintf("近 7 天异常新签发 %d 张证书", len(snap.RecentCerts)))
			}
			sev := vault.SeverityWarning
			if len(snap.RecentCerts) > 0 {
				sev = vault.SeverityCritical
			}
			events = append(events, vault.BusinessSecurityEvent{
				DedupKey:        fmt.Sprintf("bizct|%s|biz_ct_shadow_subdomain", apex),
				Scope:           "ct",
				Layer:           "outside_in",
				AssetName:       apex,
				Category:        "anti_osint",
				RuleKind:        "biz_ct_shadow_subdomain",
				RuleName:        "外部证书透明度（CT）检出影子子域名或异常新签发证书",
				Severity:        sev,
				Status:          vault.AlertStatusFiring,
				Title:           fmt.Sprintf("域名 %s CT 日志发现影子子域名或新签发证书", apex),
				Summary:         strings.Join(summaryParts, "；"),
				MetricText:      fmt.Sprintf("%d 影子域名 / %d 近期新证", len(snap.ShadowSubdomains), len(snap.RecentCerts)),
				ThresholdText:   "全量资产已登记",
				DataSource:      "ct_log_crtsh",
				ChokePoint:      "核实影子子域名归属：合法业务纳管或加入 CT 白名单，未知子域名立即回收 DNS 与证书",
				RemediationHint: "检查 DNS 解析记录与 CA 签发记录（建议配置 CAA 记录限制授权 CA 机构）。",
				HitCount:        max(1, len(snap.ShadowSubdomains)),
				EvidenceSamples: snap.ShadowSubdomains[:min(8, len(snap.ShadowSubdomains))],
				FirstSeenAt:     now,
				LastSeenAt:      now,
			})
		}
		triggered, resolved, _ := s.store.RecordCTDomainScan(snap, events)
		s.dispatchAlerts(cfg, triggered, resolved)
		results = append(results, snap)
	}
	return results, nil
}
