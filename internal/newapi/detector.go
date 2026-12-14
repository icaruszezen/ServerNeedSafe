package newapi

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/icaruszezen/ServerNeedSafe/internal/vault"
)

type parsedHTTPRequest struct {
	ClientIP   string
	Method     string
	Path       string
	StatusCode int
	DataSource string // reverse_proxy_log, docker_logs
	RawLine    string
}

type parsedPortAttempt struct {
	SourceIP   string
	Port       int
	Reason     string
	DataSource string // host_port_fw
	RawLine    string
}

var (
	// Secret redaction patterns — strictly applied before storing any log evidence
	redactSKKeyRe       = regexp.MustCompile(`\bsk-[A-Za-z0-9_-]{6,}\b`)
	redactBearerRe      = regexp.MustCompile(`(?i)(Bearer\s+)[A-Za-z0-9._~+/=-]{8,}`)
	redactKVSecretRe    = regexp.MustCompile(`(?i)\b(token|api_?key|access_?token|password|passwd|pwd|secret|authorization|cookie)\s*([=:])\s*([^\s&;,"']{4,})`)
	nginxCombinedRe     = regexp.MustCompile(`^([0-9a-fA-F:.\-]+)\s+\S+\s+\S+\s+\[[^\]]+\]\s+"([A-Z]+)\s+([^\s"]+)(?:\s+HTTP/[0-9.]+)?"\s+(\d{3})\s+`)
	ginLogRe            = regexp.MustCompile(`\[GIN\][^|]*\|\s*(\d{3})\s*\|\s*[^|]+\|\s*([0-9a-fA-F:.\-]+)\s*\|\s*([A-Z]+)\s+"([^"]+)"`)
	fwSrcRe             = regexp.MustCompile(`\bSRC=([0-9a-fA-F:.]+)\b`)
	fwDptRe             = regexp.MustCompile(`\bDPT=(\d+)\b`)
	ipv4ExtractRe       = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
	vulnScanPathMarkers = []string{
		"/.env", "/.git", "/wp-admin", "/wp-login", "/wp-content", "/xmlrpc.php",
		"/phpmyadmin", "/pma", "/adminer", "/actuator", "/boaform", "/cgi-bin/",
		"/etc/passwd", "../", "%2e%2e", "/.aws/", "/.ssh/", "/shell.php", "/eval-stdin",
		"/vendor/phpunit", "/solr/", "/manager/html", "/debug/pprof",
		"/graphql", "/.ds_store", "/backup.sql", "/config.php", "/info.php",
	}
	defaultLLMInferencePrefixes = []string{
		"/v1", "/v1beta", "/v1alpha", "/v2",
		"/pg",
		"/mj", "/mj-fast", "/mj-turbo", "/mj-relax",
		"/suno", "/kling", "/hf",
		"/openai", "/anthropic", "/gemini", "/claude", "/cohere", "/rerank",
		"/api/v1",
	}
	staticAssetExtensions = []string{
		".js", ".mjs", ".css", ".map",
		".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".webp", ".avif",
		".woff", ".woff2", ".ttf", ".eot", ".otf",
	}
	vulnPayloadMarkers = []string{
		"union select", "union%20select", "or 1=1", "or%201=1", "<script", "%3cscript",
		"jndi:ldap", "jndi:rmi", "sleep(", "benchmark(", "xp_cmdshell", "/bin/sh", "cmd=",
	}
	adminEndpointPrefixes = []string{
		"/api/option", "/api/channel", "/api/user/manage", "/api/user/search",
		"/api/redemption", "/api/setup", "/api/log", "/api/group", "/api/ability",
		"/api/tokens", "/api/migration",
	}
	abuseEndpointPrefixes = []string{
		"/api/verification", "/api/user/register", "/api/reset_password",
		"/api/user/reset", "/api/oauth/email",
	}
	cloudflareCIDRs = parseCIDRList([]string{
		"173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
		"141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20",
		"197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
		"104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
	})
)

// IsLLMInferencePath reports whether cleanPath targets a built-in LLM inference/relay API
// prefix (such as /v1/*, /v1beta/*, /v1alpha/*, /pg/*, /mj/*) or an operator-configured
// CC-ignored API path prefix.
func IsLLMInferencePath(cleanPath string, extraLists ...[]string) bool {
	p := strings.ToLower(strings.TrimSpace(stripQuery(cleanPath)))
	if p == "" {
		return false
	}
	for _, pfx := range defaultLLMInferencePrefixes {
		if matchesPathSegmentPrefix(p, pfx) {
			return true
		}
	}
	for _, list := range extraLists {
		for _, raw := range list {
			pfx := strings.ToLower(strings.TrimRight(strings.TrimSpace(raw), "/"))
			if pfx == "" || pfx == "/" {
				continue
			}
			if !strings.HasPrefix(pfx, "/") {
				pfx = "/" + pfx
			}
			if matchesPathSegmentPrefix(p, pfx) {
				return true
			}
		}
	}
	return false
}

// IsStaticAssetPath reports whether cleanPath points to static frontend bundles, fonts, or images
// that should not inflate single-IP CC counters or 404 vulnerability-scan heuristics.
func IsStaticAssetPath(cleanPath string) bool {
	p := strings.ToLower(strings.TrimSpace(stripQuery(cleanPath)))
	if p == "" {
		return false
	}
	if strings.HasPrefix(p, "/assets/") || strings.HasPrefix(p, "/static/") ||
		strings.HasPrefix(p, "/favicon") || p == "/robots.txt" || p == "/manifest.json" || p == "/sw.js" {
		return true
	}
	for _, ext := range staticAssetExtensions {
		if strings.HasSuffix(p, ext) {
			return true
		}
	}
	return false
}

func matchesPathSegmentPrefix(lowerPath, lowerPrefix string) bool {
	return lowerPath == lowerPrefix || strings.HasPrefix(lowerPath, lowerPrefix+"/")
}

func parseCIDRList(list []string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(list))
	for _, s := range list {
		if p, err := netip.ParsePrefix(s); err == nil {
			out = append(out, p)
		}
	}
	return out
}

// RedactLogEvidence strips API keys, Bearer tokens, cookies, and passwords from log lines before persistence.
func RedactLogEvidence(line string) string {
	s := strings.TrimSpace(line)
	if s == "" {
		return ""
	}
	s = redactSKKeyRe.ReplaceAllString(s, "sk-***REDACTED***")
	s = redactBearerRe.ReplaceAllString(s, "${1}***REDACTED***")
	s = redactKVSecretRe.ReplaceAllString(s, "${1}${2}***REDACTED***")
	if len(s) > 260 {
		s = s[:260] + "..."
	}
	return s
}

type ipWhitelist struct {
	addrs    map[netip.Addr]bool
	prefixes []netip.Prefix
}

func newIPWhitelist(lists ...[]string) *ipWhitelist {
	w := &ipWhitelist{
		addrs: make(map[netip.Addr]bool),
	}
	for _, list := range lists {
		for _, raw := range list {
			t := strings.TrimSpace(raw)
			if t == "" {
				continue
			}
			if pfx, err := netip.ParsePrefix(t); err == nil {
				w.prefixes = append(w.prefixes, pfx)
				continue
			}
			if addr, err := netip.ParseAddr(t); err == nil {
				w.addrs[addr.Unmap()] = true
			}
		}
	}
	return w
}

func (w *ipWhitelist) Contains(ipStr string) bool {
	if w == nil || ipStr == "" {
		return false
	}
	addr, err := netip.ParseAddr(strings.TrimSpace(ipStr))
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	if w.addrs[addr] {
		return true
	}
	for _, pfx := range w.prefixes {
		if pfx.Contains(addr) {
			return true
		}
	}
	return false
}

// IsPrivateOrCDNIP reports whether an IP belongs to loopback, private RFC1918, Docker bridge, or known Cloudflare ranges.
// Used to warn operators against accidentally blocking reverse-proxy or CDN origin IPs.
func IsPrivateOrCDNIP(ipStr string) bool {
	addr, err := netip.ParseAddr(strings.TrimSpace(ipStr))
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	if addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() {
		return true
	}
	for _, pfx := range cloudflareCIDRs {
		if pfx.Contains(addr) {
			return true
		}
	}
	return false
}

func normalizeClientIP(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" || s == "-" {
		return ""
	}
	if comma := strings.IndexByte(s, ','); comma > 0 {
		s = strings.TrimSpace(s[:comma])
	}
	s = strings.Trim(s, `"'[]`)
	if ap, err := netip.ParseAddrPort(s); err == nil {
		return ap.Addr().Unmap().String()
	}
	if addr, err := netip.ParseAddr(s); err == nil {
		return addr.Unmap().String()
	}
	return ""
}

func parseAccessLogLine(line string) (parsedHTTPRequest, bool) {
	trimmed := strings.TrimSpace(line)
	if trimmed == "" {
		return parsedHTTPRequest{}, false
	}
	// 1. Caddy / JSON access log format
	if strings.HasPrefix(trimmed, "{") && strings.Contains(trimmed, `"request"`) {
		var obj struct {
			Status  int `json:"status"`
			Request struct {
				RemoteIP string              `json:"remote_ip"`
				ClientIP string              `json:"client_ip"`
				Method   string              `json:"method"`
				URI      string              `json:"uri"`
				Headers  map[string][]string `json:"headers"`
			} `json:"request"`
		}
		if err := json.Unmarshal([]byte(trimmed), &obj); err == nil && obj.Request.URI != "" {
			remoteIP := normalizeClientIP(obj.Request.RemoteIP)
			clientIP := normalizeClientIP(obj.Request.ClientIP)
			ip := ""
			// Only trust forwarded headers / client_ip when direct peer is a private/local proxy or CDN IP;
			// otherwise direct public attackers could spoof X-Forwarded-For or CF-Connecting-IP.
			if remoteIP == "" || IsPrivateOrCDNIP(remoteIP) {
				for _, hk := range []string{"Cf-Connecting-Ip", "CF-Connecting-IP", "X-Real-Ip", "X-Real-IP", "X-Forwarded-For"} {
					if vals := obj.Request.Headers[hk]; len(vals) > 0 {
						if parsed := normalizeClientIP(vals[0]); parsed != "" {
							ip = parsed
							break
						}
					}
				}
				if ip == "" && clientIP != "" {
					ip = clientIP
				}
			}
			if ip == "" {
				ip = remoteIP
			}
			if ip == "" {
				ip = clientIP
			}
			return parsedHTTPRequest{
				ClientIP:   ip,
				Method:     strings.ToUpper(obj.Request.Method),
				Path:       obj.Request.URI,
				StatusCode: obj.Status,
				DataSource: "reverse_proxy_log",
				RawLine:    trimmed,
			}, true
		}
	}

	// 2. Nginx / OpenResty / BaoTa / 1Panel standard combined log
	if m := nginxCombinedRe.FindStringSubmatch(trimmed); len(m) == 5 {
		code, _ := strconv.Atoi(m[4])
		ip := normalizeClientIP(m[1])
		// If remote_addr is local/private proxy and trailing X-Forwarded-For IP exists at end of line, prefer real client IP
		if IsPrivateOrCDNIP(ip) {
			if lastQuote := strings.LastIndex(trimmed, `"`); lastQuote > 0 {
				if prevQuote := strings.LastIndex(trimmed[:lastQuote], `"`); prevQuote >= 0 {
					cand := strings.TrimSpace(trimmed[prevQuote+1 : lastQuote])
					if xff := normalizeClientIP(cand); xff != "" && !IsPrivateOrCDNIP(xff) {
						ip = xff
					}
				}
			}
		}
		return parsedHTTPRequest{
			ClientIP:   ip,
			Method:     strings.ToUpper(m[2]),
			Path:       m[3],
			StatusCode: code,
			DataSource: "reverse_proxy_log",
			RawLine:    trimmed,
		}, true
	}

	return parsedHTTPRequest{}, false
}

func parseDockerLogLine(line string) (parsedHTTPRequest, bool) {
	trimmed := strings.TrimSpace(line)
	if trimmed == "" {
		return parsedHTTPRequest{}, false
	}
	if m := ginLogRe.FindStringSubmatch(trimmed); len(m) == 5 {
		code, _ := strconv.Atoi(m[1])
		ip := normalizeClientIP(m[2])
		return parsedHTTPRequest{
			ClientIP:   ip,
			Method:     strings.ToUpper(m[3]),
			Path:       m[4],
			StatusCode: code,
			DataSource: "docker_logs",
			RawLine:    trimmed,
		}, true
	}
	// Also capture explicit NewAPI client auth/token error log entries even if Gin access log formatting differs.
	// Skip upstream provider/channel errors (which frequently contain "unauthorized") to avoid fabricating client attacks.
	lower := strings.ToLower(trimmed)
	isUpstreamErr := strings.Contains(lower, "upstream") || strings.Contains(lower, "channel") ||
		strings.Contains(lower, "relay") || strings.Contains(lower, "provider") ||
		strings.Contains(lower, "openai") || strings.Contains(lower, "anthropic") || strings.Contains(lower, "gemini")
	if !isUpstreamErr && (strings.Contains(lower, "invalid token") || strings.Contains(lower, "无效的令牌") || strings.Contains(lower, "invalid api key")) {
		ip := ""
		if m := ipv4ExtractRe.FindString(trimmed); m != "" {
			ip = normalizeClientIP(m)
		}
		return parsedHTTPRequest{
			ClientIP:   ip,
			Method:     "POST",
			Path:       "/v1/chat/completions",
			StatusCode: 401,
			DataSource: "docker_logs",
			RawLine:    trimmed,
		}, true
	}
	if strings.Contains(lower, "用户名或密码错误") || strings.Contains(lower, "invalid username or password") || strings.Contains(lower, "login failed") {
		ip := ""
		if m := ipv4ExtractRe.FindString(trimmed); m != "" {
			ip = normalizeClientIP(m)
		}
		return parsedHTTPRequest{
			ClientIP:   ip,
			Method:     "POST",
			Path:       "/api/user/login",
			StatusCode: 401,
			DataSource: "docker_logs",
			RawLine:    trimmed,
		}, true
	}
	return parsedHTTPRequest{}, false
}

func parseHostPortAttempts(hostRes *HostInspectionResult, watchedPorts []int) []parsedPortAttempt {
	if hostRes == nil {
		return nil
	}
	watchedSet := make(map[int]bool, len(watchedPorts))
	for _, p := range watchedPorts {
		watchedSet[p] = true
	}
	var out []parsedPortAttempt

	for _, line := range hostRes.FirewallLogLines {
		dpt := 0
		if m := fwDptRe.FindStringSubmatch(line); len(m) == 2 {
			dpt, _ = strconv.Atoi(m[1])
		}
		if dpt == 0 || (len(watchedSet) > 0 && !watchedSet[dpt]) {
			continue
		}
		src := ""
		if m := fwSrcRe.FindStringSubmatch(line); len(m) == 2 {
			src = normalizeClientIP(m[1])
		}
		out = append(out, parsedPortAttempt{
			SourceIP:   src,
			Port:       dpt,
			Reason:     "防火墙拦截敏感端口试探",
			DataSource: "host_port_fw",
			RawLine:    line,
		})
	}

	for _, line := range hostRes.Fail2BanLines {
		ip := ""
		if m := ipv4ExtractRe.FindString(line); m != "" {
			ip = normalizeClientIP(m)
		}
		if ip == "" {
			continue
		}
		out = append(out, parsedPortAttempt{
			SourceIP:   ip,
			Port:       0,
			Reason:     "Fail2Ban 拦截高频异常来源",
			DataSource: "host_port_fw",
			RawLine:    line,
		})
	}

	for _, line := range hostRes.CompanionAuthLogs {
		parts := strings.SplitN(line, "|", 2)
		ctrName := ""
		msg := line
		if len(parts) == 2 {
			ctrName = strings.ToLower(parts[0])
			msg = parts[1]
		}
		port := 0
		switch {
		case strings.Contains(ctrName, "mysql") || strings.Contains(ctrName, "mariadb"):
			port = 3306
		case strings.Contains(ctrName, "postgres"):
			port = 5432
		case strings.Contains(ctrName, "redis"):
			port = 6379
		case strings.Contains(ctrName, "mongo"):
			port = 27017
		}
		src := ""
		if m := ipv4ExtractRe.FindString(msg); m != "" {
			src = normalizeClientIP(m)
		}
		out = append(out, parsedPortAttempt{
			SourceIP:   src,
			Port:       port,
			Reason:     fmt.Sprintf("关联容器 %s 认证失败/拒绝连接", ctrName),
			DataSource: "host_port_fw",
			RawLine:    msg,
		})
	}

	return out
}

// StatefulNewAPIRuleKinds returns the rule kinds whose alert state should automatically resolve
// once the underlying health condition recovers (discrete attack bursts stay active until ack/resolve).
func StatefulNewAPIRuleKinds() map[string]bool {
	return map[string]bool{
		"newapi_container_down":        true,
		"newapi_container_restarting":  true,
		"newapi_container_resource":    true,
		"newapi_site_down":             true,
		"newapi_site_slow":             true,
		"newapi_tls_expiring":          true,
		"newapi_port_public_exposure":  true,
		"newapi_channel_abnormal":      true,
	}
}

// EvaluateInspection runs all enabled NewAPI security, availability, container, port, and business
// detection rules against collected host + site + business telemetry, producing a complete snapshot,
// time-series sample point, and structured secret-redacted security events.
func EvaluateInspection(
	inst vault.NewAPIInstance,
	srv vault.ServerConfig,
	settings vault.NewAPISettings,
	hostRes *HostInspectionResult,
	siteStatus vault.NewAPISiteProbeStatus,
	bizStatus vault.NewAPIBusinessTelemetry,
	loadShedding bool,
	loadShedReason string,
	hostCPU float64,
	durationMs int64,
	now time.Time,
) (*vault.NewAPIInstanceSnapshot, vault.NewAPISamplePoint, []vault.NewAPISecurityEvent) {
	if now.IsZero() {
		now = time.Now().UTC()
	}

	ruleByKind := make(map[string]vault.NewAPIRule, len(settings.Rules))
	for _, r := range settings.Rules {
		ruleByKind[r.Kind] = r
	}
	wl := newIPWhitelist(settings.TrustedIPs, inst.TrustedIPs)
	cdnWL := newIPWhitelist(settings.TrustedCDNCIDRs)

	snap := &vault.NewAPIInstanceSnapshot{
		InstanceID:         inst.ID,
		InstanceName:       inst.Name,
		ServerID:           srv.ID,
		ServerName:         srv.Name,
		ServerHost:         srv.Host,
		CollectedAt:        now,
		CollectDurationMs:  durationMs,
		ThreatLevel:        vault.NewAPIThreatSafe,
		ThreatScore:        0,
		FaultDomain:        vault.NewAPIFaultHealthy,
		FaultSummary:       "容器与对外站点运行正常",
		Site:               siteStatus,
		Business:           bizStatus,
		LoadSheddingActive: loadShedding,
		LoadSheddingReason: loadShedReason,
		HostCPUPercent:     hostCPU,
	}

	if hostRes != nil {
		snap.Container = hostRes.Container
		snap.Loopback = hostRes.Loopback
		snap.SensitivePorts = slices.Clone(hostRes.SensitivePorts)
		snap.ResolvedLogPath = hostRes.ResolvedLogPath
	}

	// Determine effective log source (prefer reverse proxy log for real Client IP & 404/403 scanner visibility;
	// supplement or fall back to Docker logs when proxy logs are absent).
	var reqs []parsedHTTPRequest
	if loadShedding {
		snap.LogSourceUsed = "skipped_overload"
	} else if hostRes != nil {
		hasProxy := len(hostRes.AccessLogLines) > 0
		hasDocker := len(hostRes.DockerLogLines) > 0
		switch {
		case hasProxy && hasDocker:
			snap.LogSourceUsed = "dual"
		case hasProxy:
			snap.LogSourceUsed = "reverse_proxy_log"
		case hasDocker:
			snap.LogSourceUsed = "docker_logs"
		default:
			snap.LogSourceUsed = "none"
		}
		snap.LinesScanned = len(hostRes.AccessLogLines) + len(hostRes.DockerLogLines)

		for _, line := range hostRes.AccessLogLines {
			if r, ok := parseAccessLogLine(line); ok {
				reqs = append(reqs, r)
			}
		}
		// If we already parsed reverse-proxy HTTP traffic, only pull container-level auth/login error lines
		// from docker_logs so normal Gin lines are not double-counted.
		if hasProxy {
			for _, line := range hostRes.DockerLogLines {
				if strings.Contains(line, "[GIN]") {
					continue
				}
				if r, ok := parseDockerLogLine(line); ok {
					reqs = append(reqs, r)
				}
			}
		} else {
			for _, line := range hostRes.DockerLogLines {
				if r, ok := parseDockerLogLine(line); ok {
					reqs = append(reqs, r)
				}
			}
		}
	}

	// Classify dual-perspective Fault Domain
	classifyFaultDomain(snap, inst, hostRes != nil)

	var events []vault.NewAPISecurityEvent
	addEvent := func(ev vault.NewAPISecurityEvent) {
		if ev.InstanceID == "" {
			ev.InstanceID = inst.ID
		}
		if ev.InstanceName == "" {
			ev.InstanceName = inst.Name
		}
		if ev.ServerID == "" {
			ev.ServerID = srv.ID
		}
		if ev.ServerName == "" {
			ev.ServerName = srv.Name
		}
		if ev.DedupKey == "" {
			ev.DedupKey = fmt.Sprintf("newapi|%s|%s", inst.ID, ev.RuleKind)
		}
		if ev.FirstSeenAt.IsZero() {
			ev.FirstSeenAt = now
		}
		if ev.LastSeenAt.IsZero() {
			ev.LastSeenAt = now
		}
		ev.Status = vault.AlertStatusFiring
		events = append(events, ev)
	}

	// =========================================================================
	// A. Container Health Rules
	// =========================================================================
	if inst.ContainerName != "" && hostRes != nil {
		if r, ok := ruleByKind["newapi_container_down"]; ok && r.Enabled {
			if !snap.Container.Found || !snap.Container.Running || snap.Container.OOMKilled {
				reason := "容器未处于运行状态"
				if !snap.Container.Found {
					reason = fmt.Sprintf("目标容器 %s 未在主机上发现（可能已被删除或 Docker 服务异常）", inst.ContainerName)
				} else if snap.Container.OOMKilled {
					reason = fmt.Sprintf("容器 %s 发生内核 OOMKilled 击杀（退出码 %d）", snap.Container.ContainerName, snap.Container.ExitCode)
				} else {
					reason = fmt.Sprintf("容器 %s 当前状态为 %s（退出码 %d）", snap.Container.ContainerName, snap.Container.State, snap.Container.ExitCode)
				}
				addEvent(vault.NewAPISecurityEvent{
					Category:      r.Category,
					RuleKind:      r.Kind,
					RuleName:      r.Name,
					Severity:      vault.SeverityCritical,
					Title:         "NewAPI 容器停机或异常退出",
					Summary:       reason,
					MetricText:    snap.Container.StatusText,
					ThresholdText: "需保持 running",
					DataSource:    "container_inspect",
					HitCount:      1,
				})
			}
		}

		if r, ok := ruleByKind["newapi_container_restarting"]; ok && r.Enabled && snap.Container.Found {
			isUnhealthy := snap.Container.Health == "unhealthy"
			isRestarting := snap.Container.State == "restarting" || float64(snap.Container.RestartDelta) >= r.WarningThreshold
			if isUnhealthy || isRestarting {
				sev := vault.SeverityWarning
				if snap.Container.State == "restarting" || float64(snap.Container.RestartDelta) >= r.CriticalThreshold {
					sev = vault.SeverityCritical
				}
				addEvent(vault.NewAPISecurityEvent{
					Category:      r.Category,
					RuleKind:      r.Kind,
					RuleName:      r.Name,
					Severity:      sev,
					Title:         "NewAPI 容器异常重启或健康检查失败",
					Summary:       fmt.Sprintf("容器 %s 健康状态=%s，总重启=%d 次（本周期新增 +%d 次）", snap.Container.ContainerName, snap.Container.Health, snap.Container.RestartCount, snap.Container.RestartDelta),
					MetricText:    fmt.Sprintf("重启 +%d / health=%s", snap.Container.RestartDelta, snap.Container.Health),
					ThresholdText: fmt.Sprintf("预警 ≥%.0f / 严重 ≥%.0f", r.WarningThreshold, r.CriticalThreshold),
					DataSource:    "container_inspect",
					HitCount:      max(1, snap.Container.RestartDelta),
				})
			}
		}

		if r, ok := ruleByKind["newapi_container_resource"]; ok && r.Enabled && snap.Container.Running && !loadShedding {
			peakPct := max(snap.Container.CPUPercent, snap.Container.MemPercent)
			if peakPct >= r.WarningThreshold {
				sev := vault.SeverityWarning
				if peakPct >= r.CriticalThreshold {
					sev = vault.SeverityCritical
				}
				addEvent(vault.NewAPISecurityEvent{
					Category:      r.Category,
					RuleKind:      r.Kind,
					RuleName:      r.Name,
					Severity:      sev,
					Title:         "NewAPI 容器资源占用过高",
					Summary:       fmt.Sprintf("容器 %s CPU=%.1f%%，内存=%.1f%% (%.0fMB / %.0fMB)", snap.Container.ContainerName, snap.Container.CPUPercent, snap.Container.MemPercent, snap.Container.MemUsedMB, snap.Container.MemLimitMB),
					MetricText:    fmt.Sprintf("CPU %.1f%% · MEM %.1f%%", snap.Container.CPUPercent, snap.Container.MemPercent),
					ThresholdText: fmt.Sprintf("预警 ≥%.0f%% / 严重 ≥%.0f%%", r.WarningThreshold, r.CriticalThreshold),
					DataSource:    "container_inspect",
					HitCount:      1,
				})
			}
		}
	}

	// =========================================================================
	// B. External Website & Dual-Perspective Availability Rules
	// =========================================================================
	if siteStatus.Configured {
		if r, ok := ruleByKind["newapi_site_down"]; ok && r.Enabled {
			if !siteStatus.Reachable || !siteStatus.APIStatusOK || (inst.CheckHomepage && !siteStatus.HomepageOK) {
				addEvent(vault.NewAPISecurityEvent{
					Category:      r.Category,
					RuleKind:      r.Kind,
					RuleName:      r.Name,
					Severity:      vault.SeverityCritical,
					Title:         "NewAPI 对外网站运行异常",
					Summary:       fmt.Sprintf("%s；故障域判定：%s", fallbackString(siteStatus.Error, "外部站点不可达或 /api/status 异常"), snap.FaultSummary),
					MetricText:    fmt.Sprintf("HTTP %d · %dms", siteStatus.StatusCode, siteStatus.LatencyMs),
					ThresholdText: "HTTP 2xx 且 /api/status success=true",
					DataSource:    "site_probe",
					TargetPaths:   []string{"/api/status"},
					HitCount:      1,
				})
			}
		}
		if r, ok := ruleByKind["newapi_site_slow"]; ok && r.Enabled && siteStatus.Reachable && float64(siteStatus.LatencyMs) >= r.WarningThreshold {
			sev := vault.SeverityWarning
			if float64(siteStatus.LatencyMs) >= r.CriticalThreshold {
				sev = vault.SeverityCritical
			}
			addEvent(vault.NewAPISecurityEvent{
				Category:      r.Category,
				RuleKind:      r.Kind,
				RuleName:      r.Name,
				Severity:      sev,
				Title:         "NewAPI 对外网站响应缓慢",
				Summary:       fmt.Sprintf("外部拨测 %s 耗时 %dms（同机回环 %dms）", siteStatus.URL, siteStatus.LatencyMs, snap.Loopback.LatencyMs),
				MetricText:    fmt.Sprintf("%d ms", siteStatus.LatencyMs),
				ThresholdText: fmt.Sprintf("预警 ≥%.0fms / 严重 ≥%.0fms", r.WarningThreshold, r.CriticalThreshold),
				DataSource:    "site_probe",
				TargetPaths:   []string{"/api/status"},
				HitCount:      1,
			})
		}
		if r, ok := ruleByKind["newapi_tls_expiring"]; ok && r.Enabled && siteStatus.TLSEnabled && siteStatus.TLSExpiryAt != nil {
			if !siteStatus.TLSValid || float64(siteStatus.TLSDaysLeft) <= r.WarningThreshold {
				sev := vault.SeverityWarning
				if !siteStatus.TLSValid || float64(siteStatus.TLSDaysLeft) <= r.CriticalThreshold {
					sev = vault.SeverityCritical
				}
				addEvent(vault.NewAPISecurityEvent{
					Category:      r.Category,
					RuleKind:      r.Kind,
					RuleName:      r.Name,
					Severity:      sev,
					Title:         "NewAPI 站点 HTTPS 证书即将过期或无效",
					Summary:       fmt.Sprintf("站点 %s 证书剩余 %d 天（颁发机构：%s，到期时间：%s）", siteStatus.URL, siteStatus.TLSDaysLeft, fallbackString(siteStatus.TLSIssuer, "未知"), siteStatus.TLSExpiryAt.Format("2006-01-02")),
					MetricText:    fmt.Sprintf("剩余 %d 天", siteStatus.TLSDaysLeft),
					ThresholdText: fmt.Sprintf("预警 ≤%.0f 天 / 严重 ≤%.0f 天", r.WarningThreshold, r.CriticalThreshold),
					DataSource:    "site_probe",
					HitCount:      1,
				})
			}
		}
	}

	// =========================================================================
	// C. HTTP Attack & Anomaly Analysis (Dimensions 1, 2, 3, 5)
	// =========================================================================
	type ipTracker struct {
		stat      vault.NewAPIAttackerStat
		ruleSet   map[string]bool
		pathSet   map[string]bool
		totalReqs int
	}
	attackers := make(map[string]*ipTracker)
	getTracker := func(ip string) *ipTracker {
		if ip == "" {
			ip = "unknown"
		}
		t, ok := attackers[ip]
		if !ok {
			t = &ipTracker{
				stat: vault.NewAPIAttackerStat{
					IP:             ip,
					MaxSeverity:    vault.SeverityInfo,
					IsPrivateOrCDN: IsPrivateOrCDNIP(ip),
					LastSeenAt:     now,
				},
				ruleSet: make(map[string]bool),
				pathSet: make(map[string]bool),
			}
			attackers[ip] = t
		}
		return t
	}

	type targetTracker struct {
		kind     string
		category string
		hits     int
		ips      map[string]bool
	}
	targetMap := make(map[string]*targetTracker)
	recordTarget := func(target, kind, cat, ip string) {
		tt, ok := targetMap[kind+":"+target]
		if !ok {
			tt = &targetTracker{kind: kind, category: cat, ips: make(map[string]bool)}
			targetMap[kind+":"+target] = tt
		}
		tt.hits++
		if ip != "" {
			tt.ips[ip] = true
		}
	}

	type bucket struct {
		count    int
		ips      map[string]int
		paths    map[string]int
		evidence []string
		src      string
	}
	newBucket := func() *bucket {
		return &bucket{
			ips:   make(map[string]int),
			paths: make(map[string]int),
		}
	}
	recordBucket := func(b *bucket, r parsedHTTPRequest, cleanPath string) {
		b.count++
		if r.ClientIP != "" {
			b.ips[r.ClientIP]++
		}
		if cleanPath != "" {
			b.paths[cleanPath]++
		}
		if b.src == "" {
			b.src = r.DataSource
		}
		if len(b.evidence) < 6 {
			b.evidence = append(b.evidence, RedactLogEvidence(r.RawLine))
		}
	}

	bLogin := newBucket()
	bAPIKey := newBucket()
	bRedeem := newBucket()
	bAbuse := newBucket()
	bAdmin := newBucket()
	bScan := newBucket()
	b429 := newBucket()
	b5xx := newBucket()
	perIPTotal := make(map[string]int)
	perIPSample := make(map[string]string)

	for _, r := range reqs {
		snap.WindowRequests++
		if r.StatusCode >= 400 && r.StatusCode < 500 {
			snap.Window4xx++
		} else if r.StatusCode >= 500 {
			snap.Window5xx++
		}
		if r.StatusCode == 429 {
			snap.Window429++
		}

		// Skip whitelisted trusted IPs from attack triggers (still counted in total traffic above)
		if wl.Contains(r.ClientIP) {
			continue
		}

		cleanPath := stripQuery(r.Path)
		lowerPath := strings.ToLower(cleanPath)
		lowerFull := strings.ToLower(r.Path)
		isLLMPath := IsLLMInferencePath(cleanPath, settings.CCIgnorePaths, inst.CCIgnorePaths)
		isStaticPath := IsStaticAssetPath(cleanPath)
		isVulnSig := containsAny(lowerPath, vulnScanPathMarkers) || containsAny(lowerFull, vulnPayloadMarkers)

		// Exclude LLM inference APIs (/v1/*, /v1beta/*, custom prefixes), static frontend assets,
		// and reverse-proxy/Docker/CDN origin aggregation IPs from single-IP CC spike counting.
		if r.ClientIP != "" && !isLLMPath && !isStaticPath && !IsPrivateOrCDNIP(r.ClientIP) && !cdnWL.Contains(r.ClientIP) {
			perIPTotal[r.ClientIP]++
			if _, exists := perIPSample[r.ClientIP]; !exists {
				perIPSample[r.ClientIP] = RedactLogEvidence(r.RawLine)
			}
		}

		// Routine LLM inference 429 rate-limits and upstream LLM channel 5xx passthrough are NOT CC/DoS attacks;
		// still keep them reflected in snap.Window429 / snap.Window5xx for observability charts.
		if r.StatusCode == 429 && !isLLMPath && !isStaticPath {
			recordBucket(b429, r, cleanPath)
			tr := getTracker(r.ClientIP)
			tr.stat.RateLimited429++
		}
		if r.StatusCode >= 500 && !isLLMPath {
			recordBucket(b5xx, r, cleanPath)
		}

		// 1a. Login Password Brute-force
		if (strings.HasPrefix(lowerPath, "/api/user/login") || strings.HasPrefix(lowerPath, "/api/oauth/")) &&
			(r.StatusCode == 400 || r.StatusCode == 401 || r.StatusCode == 403 || r.StatusCode == 429 ||
				strings.Contains(strings.ToLower(r.RawLine), "login failed") || strings.Contains(strings.ToLower(r.RawLine), "密码错误")) {
			recordBucket(bLogin, r, cleanPath)
			snap.WindowLoginFail++
			snap.WindowAttackHits++
			tr := getTracker(r.ClientIP)
			tr.stat.AttackHits++
			tr.stat.LoginFails++
			tr.ruleSet["登录密码爆破"] = true
			tr.pathSet[cleanPath] = true
			recordTarget(cleanPath, "path", "credential_bruteforce", r.ClientIP)
			continue
		}

		// 1b. API Key / Token Brute-force (401 invalid credentials only across /v1*, /v1beta*, etc.;
		// HTTP 403 on LLM endpoints is often valid-key quota/model-permission/region restriction, not brute-force).
		if isLLMPath && r.StatusCode == 401 && !isVulnSig {
			recordBucket(bAPIKey, r, cleanPath)
			snap.WindowAPIKeyFail++
			snap.WindowAttackHits++
			tr := getTracker(r.ClientIP)
			tr.stat.AttackHits++
			tr.stat.APIKeyFails++
			tr.ruleSet["API Key 枚举"] = true
			tr.pathSet[cleanPath] = true
			recordTarget(cleanPath, "path", "credential_bruteforce", r.ClientIP)
			continue
		}

		// 1c. Redemption Code Brute-force (count ONLY failed attempts >= 400, never legitimate 200 redemptions)
		if strings.HasPrefix(lowerPath, "/api/user/topup") && r.StatusCode >= 400 {
			recordBucket(bRedeem, r, cleanPath)
			snap.WindowAttackHits++
			tr := getTracker(r.ClientIP)
			tr.stat.TotalHits++
			tr.stat.AttackHits++
			tr.ruleSet["兑换码爆破"] = true
			tr.pathSet[cleanPath] = true
			recordTarget(cleanPath, "path", "credential_bruteforce", r.ClientIP)
			continue
		}

		// 2. Endpoint Abuse (verification / registration / password reset)
		if hasAnyPrefix(lowerPath, abuseEndpointPrefixes) {
			recordBucket(bAbuse, r, cleanPath)
			tr := getTracker(r.ClientIP)
			tr.stat.TotalHits++
			tr.pathSet[cleanPath] = true
			recordTarget(cleanPath, "path", "endpoint_abuse", r.ClientIP)
			continue
		}

		// 3a. Sensitive Admin API Unauthorized Probing
		if hasAnyPrefix(lowerPath, adminEndpointPrefixes) && (r.StatusCode == 401 || r.StatusCode == 403) {
			recordBucket(bAdmin, r, cleanPath)
			snap.WindowScanHits++
			snap.WindowAttackHits++
			tr := getTracker(r.ClientIP)
			tr.stat.AttackHits++
			tr.stat.ScanHits++
			tr.ruleSet["敏感后台探测"] = true
			tr.pathSet[cleanPath] = true
			recordTarget(cleanPath, "path", "admin_vuln_scan", r.ClientIP)
			continue
		}

		// 3b. Web Vulnerability Scanning, Path Busting, SQLi / XSS / Traversal
		// Exclude HTTP 400 (malformed app payloads) and LLM inference 404/405 (e.g. unknown model paths),
		// while preserving exploit payload / sensitive-file signature detection on ALL paths.
		is404Scan := (r.StatusCode == 404 || r.StatusCode == 405) && !isStaticPath && !isLLMPath
		if isVulnSig || is404Scan {
			recordBucket(bScan, r, cleanPath)
			if isVulnSig {
				snap.WindowScanHits++
				snap.WindowAttackHits++
				tr := getTracker(r.ClientIP)
				tr.stat.AttackHits++
				tr.stat.ScanHits++
				tr.ruleSet["Web 漏洞扫描"] = true
				tr.pathSet[cleanPath] = true
				recordTarget(cleanPath, "path", "admin_vuln_scan", r.ClientIP)
			}
		}
	}

	// Evaluate HTTP buckets against configured rule thresholds
	evalBucket := func(ruleKind string, b *bucket, title string, summaryFmt string, severityTag string) {
		r, ok := ruleByKind[ruleKind]
		if !ok || !r.Enabled || b.count == 0 {
			return
		}
		if float64(b.count) < r.WarningThreshold {
			return
		}
		sev := vault.SeverityWarning
		if float64(b.count) >= r.CriticalThreshold {
			sev = vault.SeverityCritical
		}
		topIPs := topMapKeys(b.ips, 10)
		topPaths := topMapKeys(b.paths, 8)
		for _, ip := range topIPs {
			tr := getTracker(ip)
			tr.ruleSet[severityTag] = true
			if sevRankLocal(sev) > sevRankLocal(tr.stat.MaxSeverity) {
				tr.stat.MaxSeverity = sev
			}
			if tr.stat.AttackHits == 0 {
				tr.stat.AttackHits += b.ips[ip]
			}
		}
		addEvent(vault.NewAPISecurityEvent{
			Category:        r.Category,
			RuleKind:        r.Kind,
			RuleName:        r.Name,
			Severity:        sev,
			Title:           title,
			Summary:         fmt.Sprintf(summaryFmt, b.count, len(b.ips)),
			MetricText:      fmt.Sprintf("%d %s", b.count, r.Unit),
			ThresholdText:   fmt.Sprintf("预警 ≥%.0f / 严重 ≥%.0f", r.WarningThreshold, r.CriticalThreshold),
			DataSource:      fallbackString(b.src, "reverse_proxy_log"),
			SourceIPs:       topIPs,
			TargetPaths:     topPaths,
			HitCount:        b.count,
			EvidenceSamples: b.evidence,
		})
	}

	evalBucket("newapi_login_bruteforce", bLogin, "检测到登录密码高频暴力破解", "本周期捕获 %d 次登录认证失败（涉及 %d 个来源 IP）", "登录密码爆破")
	evalBucket("newapi_apikey_bruteforce", bAPIKey, "检测到 API Key / Token 高频暴力枚举", "本周期捕获 %d 次大模型推理接口无效密钥 401 请求（涉及 %d 个来源 IP）", "API Key 枚举")
	evalBucket("newapi_redemption_bruteforce", bRedeem, "检测到兑换码接口高频暴力尝试", "本周期捕获 %d 次 /api/user/topup 异常尝试（涉及 %d 个来源 IP）", "兑换码爆破")
	evalBucket("newapi_endpoint_abuse", bAbuse, "检测到验证码 / 注册 / 重置密码接口高频滥用", "本周期捕获 %d 次高频注册/验证码请求（涉及 %d 个来源 IP）", "接口刷量滥用")
	evalBucket("newapi_admin_probe", bAdmin, "检测到敏感管理接口未授权探测", "本周期捕获 %d 次后台敏感路径 401/403 越权探测（涉及 %d 个来源 IP）", "敏感后台探测")
	evalBucket("newapi_vuln_scan", bScan, "检测到 Web 漏洞扫描 / 路径爆破 / 注入试探", "本周期捕获 %d 次敏感文件探测、注入特征或高频 404 路径爆破（涉及 %d 个来源 IP）", "Web 漏洞扫描")

	// 5a. CC Traffic Spike & High 429
	if r, ok := ruleByKind["newapi_cc_traffic_spike"]; ok && r.Enabled {
		maxIP := ""
		maxIPCount := 0
		for ip, cnt := range perIPTotal {
			if cnt > maxIPCount {
				maxIPCount = cnt
				maxIP = ip
			}
		}
		rate429Warn := max(10.0, r.WarningThreshold/4.0)
		rate429Crit := max(30.0, r.CriticalThreshold/3.0)
		hitCC := float64(maxIPCount) >= r.WarningThreshold || float64(b429.count) >= rate429Warn
		if hitCC {
			sev := vault.SeverityWarning
			if float64(maxIPCount) >= r.CriticalThreshold || float64(b429.count) >= rate429Crit {
				sev = vault.SeverityCritical
			}
			ips := topMapKeys(b429.ips, 8)
			if maxIP != "" && !slices.Contains(ips, maxIP) {
				ips = append([]string{maxIP}, ips...)
			}
			evid := slices.Clone(b429.evidence)
			if maxIP != "" && perIPSample[maxIP] != "" && len(evid) < 6 {
				evid = append([]string{perIPSample[maxIP]}, evid...)
			}
			for _, ip := range ips {
				tr := getTracker(ip)
				tr.stat.TotalHits = max(tr.stat.TotalHits, perIPTotal[ip])
				tr.stat.AttackHits = max(tr.stat.AttackHits, perIPTotal[ip])
				tr.ruleSet["CC 请求洪峰"] = true
				if sevRankLocal(sev) > sevRankLocal(tr.stat.MaxSeverity) {
					tr.stat.MaxSeverity = sev
				}
			}
			snap.WindowAttackHits += max(b429.count, maxIPCount/10)
			addEvent(vault.NewAPISecurityEvent{
				Category:        r.Category,
				RuleKind:        r.Kind,
				RuleName:        r.Name,
				Severity:        sev,
				Title:           "检测到 CC 请求洪峰或高频 429 限流",
				Summary:         fmt.Sprintf("单 IP 最高请求 %d 次（%s），窗口内触发 HTTP 429 限流 %d 次", maxIPCount, fallbackString(maxIP, "多源"), b429.count),
				MetricText:      fmt.Sprintf("单IP %d / 429=%d", maxIPCount, b429.count),
				ThresholdText:   fmt.Sprintf("预警 ≥%.0f / 严重 ≥%.0f", r.WarningThreshold, r.CriticalThreshold),
				DataSource:      fallbackString(b429.src, snap.LogSourceUsed),
				SourceIPs:       ips,
				TargetPaths:     topMapKeys(b429.paths, 6),
				HitCount:        max(maxIPCount, b429.count),
				EvidenceSamples: evid,
			})
		}
	}

	// 5b. Gateway 5xx Spike & TCP SYN_RECV / Connection Backlog
	if r, ok := ruleByKind["newapi_gateway_5xx_spike"]; ok && r.Enabled {
		totalSynRecv := 0
		for _, pe := range snap.SensitivePorts {
			totalSynRecv += pe.SynRecvConns
		}
		if float64(b5xx.count) >= r.WarningThreshold || totalSynRecv >= 80 {
			sev := vault.SeverityWarning
			if float64(b5xx.count) >= r.CriticalThreshold || totalSynRecv >= 250 {
				sev = vault.SeverityCritical
			}
			addEvent(vault.NewAPISecurityEvent{
				Category:        r.Category,
				RuleKind:        r.Kind,
				RuleName:        r.Name,
				Severity:        sev,
				Title:           "网关高频 5xx 报错或半连接堆积",
				Summary:         fmt.Sprintf("窗口内出现 %d 次 HTTP 5xx 错误（502/503/504 等），敏感端口 SYN_RECV 半连接数=%d", b5xx.count, totalSynRecv),
				MetricText:      fmt.Sprintf("5xx=%d · SYN_RECV=%d", b5xx.count, totalSynRecv),
				ThresholdText:   fmt.Sprintf("预警 ≥%.0f / 严重 ≥%.0f", r.WarningThreshold, r.CriticalThreshold),
				DataSource:      fallbackString(b5xx.src, "reverse_proxy_log"),
				SourceIPs:       topMapKeys(b5xx.ips, 8),
				TargetPaths:     topMapKeys(b5xx.paths, 6),
				HitCount:        max(b5xx.count, totalSynRecv),
				EvidenceSamples: b5xx.evidence,
			})
		}
	}

	// =========================================================================
	// D. Sensitive Business Port Probing & Public Exposure (Dimension 4)
	// =========================================================================
	portAttempts := parseHostPortAttempts(hostRes, inst.SensitivePorts)
	portAttemptIPs := make(map[string]int)
	portAttemptPorts := make(map[int]int)
	var portEvidences []string
	validPortAttempts := 0
	for _, pa := range portAttempts {
		if wl.Contains(pa.SourceIP) {
			continue
		}
		validPortAttempts++
		snap.WindowPortAttempts++
		snap.WindowAttackHits++
		if pa.SourceIP != "" {
			portAttemptIPs[pa.SourceIP]++
			tr := getTracker(pa.SourceIP)
			tr.stat.AttackHits++
			tr.stat.PortAttempts++
			tr.ruleSet["敏感端口探测"] = true
		}
		if pa.Port > 0 {
			portAttemptPorts[pa.Port]++
			recordTarget(fmt.Sprintf("TCP/%d (%s)", pa.Port, SensitivePortLabel(pa.Port, inst.ContainerPort)), "port", "sensitive_port_probe", pa.SourceIP)
		}
		if len(portEvidences) < 6 {
			portEvidences = append(portEvidences, RedactLogEvidence(pa.RawLine))
		}
	}
	// Attach per-port attempt counts back to SensitivePorts table
	for i := range snap.SensitivePorts {
		snap.SensitivePorts[i].RecentAttempts = portAttemptPorts[snap.SensitivePorts[i].Port]
	}

	if r, ok := ruleByKind["newapi_sensitive_port_attempt"]; ok && r.Enabled && float64(validPortAttempts) >= r.WarningThreshold {
		sev := vault.SeverityWarning
		if float64(validPortAttempts) >= r.CriticalThreshold {
			sev = vault.SeverityCritical
		}
		topIPs := topMapKeys(portAttemptIPs, 10)
		for _, ip := range topIPs {
			tr := getTracker(ip)
			if sevRankLocal(sev) > sevRankLocal(tr.stat.MaxSeverity) {
				tr.stat.MaxSeverity = sev
			}
		}
		tPorts := make([]int, 0, len(portAttemptPorts))
		for p := range portAttemptPorts {
			tPorts = append(tPorts, p)
		}
		slices.Sort(tPorts)
		addEvent(vault.NewAPISecurityEvent{
			Category:        r.Category,
			RuleKind:        r.Kind,
			RuleName:        r.Name,
			Severity:        sev,
			Title:           "检测到敏感业务端口多次异常尝试 / 认证失败",
			Summary:         fmt.Sprintf("捕获 %d 次针对敏感业务端口的防火墙拦截、Fail2Ban 或数据库/缓存认证失败（涉及 %d 个来源 IP）", validPortAttempts, len(portAttemptIPs)),
			MetricText:      fmt.Sprintf("%d 次尝试", validPortAttempts),
			ThresholdText:   fmt.Sprintf("预警 ≥%.0f / 严重 ≥%.0f", r.WarningThreshold, r.CriticalThreshold),
			DataSource:      "host_port_fw",
			SourceIPs:       topIPs,
			TargetPorts:     tPorts,
			HitCount:        validPortAttempts,
			EvidenceSamples: portEvidences,
		})
	}

	if r, ok := ruleByKind["newapi_port_public_exposure"]; ok && r.Enabled {
		var exposedPorts []int
		var exposedDescs []string
		hasReverseProxy := inst.SiteURL != "" && inst.ReverseProxyType != "none"
		for _, pe := range snap.SensitivePorts {
			if !pe.Listening || !pe.PublicExposed {
				continue
			}
			// Always flag DB/Redis/Docker 2375 public exposure; flag NewAPI internal port if reverse proxy is configured
			isHighRiskMiddleware := pe.Port == 3306 || pe.Port == 5432 || pe.Port == 6379 || pe.Port == 27017 || pe.Port == 2375
			isBypassableAppPort := hasReverseProxy && pe.Port == inst.ContainerPort
			if isHighRiskMiddleware || isBypassableAppPort {
				exposedPorts = append(exposedPorts, pe.Port)
				exposedDescs = append(exposedDescs, fmt.Sprintf("%s(:%d 绑定 %s)", pe.ServiceLabel, pe.Port, pe.BindAddr))
			}
		}
		if len(exposedPorts) > 0 {
			sev := vault.SeverityWarning
			if slices.Contains(exposedPorts, 2375) || slices.Contains(exposedPorts, 6379) || slices.Contains(exposedPorts, 3306) || slices.Contains(exposedPorts, 5432) {
				sev = vault.SeverityCritical
			}
			addEvent(vault.NewAPISecurityEvent{
				Category:      r.Category,
				RuleKind:      r.Kind,
				RuleName:      r.Name,
				Severity:      sev,
				Title:         "敏感业务端口直接暴露在公网网卡",
				Summary:       "发现敏感端口监听于 0.0.0.0/::，存在绕过反代直连或数据库被扫描风险：" + strings.Join(exposedDescs, "、"),
				MetricText:    fmt.Sprintf("%d 个高危暴露端口", len(exposedPorts)),
				ThresholdText: "敏感端口应仅绑定 127.0.0.1 或内网",
				DataSource:    "host_port_fw",
				TargetPorts:   exposedPorts,
				HitCount:      len(exposedPorts),
			})
		}
	}

	// =========================================================================
	// E. NewAPI Business Layer Anomaly Rules (Dimension 6 - Optional Admin Token)
	// =========================================================================
	if bizStatus.Enabled && bizStatus.Error == "" && bizStatus.PolledAt != nil {
		if r, ok := ruleByKind["newapi_quota_burn_spike"]; ok && r.Enabled && bizStatus.WindowQuotaUsed > 0 {
			overAbs := float64(bizStatus.WindowQuotaUsed) >= r.WarningThreshold
			overBaseline := bizStatus.BaselineQuota > 10000 && bizStatus.WindowQuotaUsed >= bizStatus.BaselineQuota*4
			if overAbs || overBaseline {
				sev := vault.SeverityWarning
				if float64(bizStatus.WindowQuotaUsed) >= r.CriticalThreshold ||
					(bizStatus.BaselineQuota > 10000 && bizStatus.WindowQuotaUsed >= bizStatus.BaselineQuota*8) {
					sev = vault.SeverityCritical
				}
				addEvent(vault.NewAPISecurityEvent{
					Category:      r.Category,
					RuleKind:      r.Kind,
					RuleName:      r.Name,
					Severity:      sev,
					Title:         "业务层：NewAPI 短时额度消耗异常暴增",
					Summary:       fmt.Sprintf("近 15 分钟消耗额度 %d（历史均值基线 %d，近期日志 %d 条 / 报错 %d 条），请排查是否存在 API Key 泄露盗刷", bizStatus.WindowQuotaUsed, bizStatus.BaselineQuota, bizStatus.RecentLogCount, bizStatus.RecentErrorLogs),
					MetricText:    fmt.Sprintf("%d 额度", bizStatus.WindowQuotaUsed),
					ThresholdText: fmt.Sprintf("预警 ≥%.0f / 严重 ≥%.0f", r.WarningThreshold, r.CriticalThreshold),
					DataSource:    "admin_api",
					TargetPaths:   []string{"/api/log/"},
					HitCount:      max(1, bizStatus.RecentLogCount),
				})
			}
		}

		if r, ok := ruleByKind["newapi_user_register_surge"]; ok && r.Enabled && float64(bizStatus.RecentNewUsers) >= r.WarningThreshold {
			sev := vault.SeverityWarning
			if float64(bizStatus.RecentNewUsers) >= r.CriticalThreshold {
				sev = vault.SeverityCritical
			}
			addEvent(vault.NewAPISecurityEvent{
				Category:      r.Category,
				RuleKind:      r.Kind,
				RuleName:      r.Name,
				Severity:      sev,
				Title:         "业务层：近 1 小时新注册用户短时激增",
				Summary:       fmt.Sprintf("最近 1 小时新增 %d 名注册用户，疑似批量注册脚本或羊毛党攻击", bizStatus.RecentNewUsers),
				MetricText:    fmt.Sprintf("+%d 人/时", bizStatus.RecentNewUsers),
				ThresholdText: fmt.Sprintf("预警 ≥%.0f / 严重 ≥%.0f", r.WarningThreshold, r.CriticalThreshold),
				DataSource:    "admin_api",
				TargetPaths:   []string{"/api/user/"},
				HitCount:      bizStatus.RecentNewUsers,
			})
		}

		if r, ok := ruleByKind["newapi_channel_abnormal"]; ok && r.Enabled && float64(bizStatus.AutoDisabledChannels) >= r.WarningThreshold {
			sev := vault.SeverityWarning
			if float64(bizStatus.AutoDisabledChannels) >= r.CriticalThreshold {
				sev = vault.SeverityCritical
			}
			addEvent(vault.NewAPISecurityEvent{
				Category:      r.Category,
				RuleKind:      r.Kind,
				RuleName:      r.Name,
				Severity:      sev,
				Title:         "业务层：上游渠道被自动禁用",
				Summary:       fmt.Sprintf("共 %d 个上游渠道，其中 %d 个被系统自动禁用（手动禁用 %d 个），请核查密钥额度与风控状态", bizStatus.TotalChannels, bizStatus.AutoDisabledChannels, bizStatus.DisabledChannels),
				MetricText:    fmt.Sprintf("%d 个自动禁用", bizStatus.AutoDisabledChannels),
				ThresholdText: fmt.Sprintf("预警 ≥%.0f / 严重 ≥%.0f", r.WarningThreshold, r.CriticalThreshold),
				DataSource:    "admin_api",
				TargetPaths:   []string{"/api/channel/"},
				HitCount:      bizStatus.AutoDisabledChannels,
			})
		}
	}

	// =========================================================================
	// F. Aggregate Top Attackers, Top Targets, Threat Score & Time-Series Point
	// =========================================================================
	attackerList := make([]vault.NewAPIAttackerStat, 0, len(attackers))
	for ip, tr := range attackers {
		if ip == "unknown" || (tr.stat.AttackHits == 0 && tr.stat.RateLimited429 == 0) {
			continue
		}
		tr.stat.TotalHits = max(tr.stat.TotalHits, perIPTotal[ip])
		if tr.stat.TotalHits < tr.stat.AttackHits {
			tr.stat.TotalHits = tr.stat.AttackHits
		}
		for rk := range tr.ruleSet {
			tr.stat.TopRules = append(tr.stat.TopRules, rk)
		}
		sort.Strings(tr.stat.TopRules)
		for pk := range tr.pathSet {
			if len(tr.stat.SamplePaths) < 5 {
				tr.stat.SamplePaths = append(tr.stat.SamplePaths, pk)
			}
		}
		sort.Strings(tr.stat.SamplePaths)
		attackerList = append(attackerList, tr.stat)
	}
	sort.Slice(attackerList, func(i, j int) bool {
		if sevRankLocal(attackerList[i].MaxSeverity) != sevRankLocal(attackerList[j].MaxSeverity) {
			return sevRankLocal(attackerList[i].MaxSeverity) > sevRankLocal(attackerList[j].MaxSeverity)
		}
		return attackerList[i].AttackHits > attackerList[j].AttackHits
	})
	if len(attackerList) > 15 {
		attackerList = attackerList[:15]
	}
	snap.TopAttackers = attackerList

	targetList := make([]vault.NewAPITargetHit, 0, len(targetMap))
	for k, tt := range targetMap {
		parts := strings.SplitN(k, ":", 2)
		targetList = append(targetList, vault.NewAPITargetHit{
			Target:   parts[1],
			Kind:     tt.kind,
			Category: tt.category,
			Hits:     tt.hits,
			UniqueIP: len(tt.ips),
		})
	}
	sort.Slice(targetList, func(i, j int) bool {
		return targetList[i].Hits > targetList[j].Hits
	})
	if len(targetList) > 12 {
		targetList = targetList[:12]
	}
	snap.TopTargets = targetList

	// Threat Score & Level
	score := 0
	critEvents := 0
	warnEvents := 0
	for _, ev := range events {
		if ev.Severity == vault.SeverityCritical {
			critEvents++
			score += 35
		} else if ev.Severity == vault.SeverityWarning {
			warnEvents++
			score += 18
		} else {
			score += 6
		}
	}
	if snap.WindowAttackHits > 0 {
		score += min(25, snap.WindowAttackHits/2)
	}
	if score > 100 {
		score = 100
	}
	snap.ThreatScore = score
	switch {
	case critEvents > 0 || score >= 70:
		snap.ThreatLevel = vault.NewAPIThreatCritical
	case warnEvents >= 2 || score >= 40:
		snap.ThreatLevel = vault.NewAPIThreatUnderAttack
	case warnEvents == 1 || score >= 15:
		snap.ThreatLevel = vault.NewAPIThreatElevated
	default:
		snap.ThreatLevel = vault.NewAPIThreatSafe
	}

	siteOK := !siteStatus.Configured || (siteStatus.Reachable && siteStatus.APIStatusOK && (!inst.CheckHomepage || siteStatus.HomepageOK))
	ctrOK := inst.ContainerName == "" || hostRes == nil || (snap.Container.Found && snap.Container.Running && !snap.Container.OOMKilled && snap.Container.Health != "unhealthy")

	sample := vault.NewAPISamplePoint{
		Timestamp:     now,
		SiteOK:        siteOK,
		ContainerOK:   ctrOK,
		SiteLatencyMs: siteStatus.LatencyMs,
		LoopLatencyMs: snap.Loopback.LatencyMs,
		Requests:      snap.WindowRequests,
		AttackHits:    snap.WindowAttackHits,
		Status4xx:     snap.Window4xx,
		Status5xx:     snap.Window5xx,
		Status429:     snap.Window429,
		PortAttempts:  snap.WindowPortAttempts,
		ThreatScore:   snap.ThreatScore,
	}

	return snap, sample, events
}

func classifyFaultDomain(snap *vault.NewAPIInstanceSnapshot, inst vault.NewAPIInstance, hasHostTelemetry bool) {
	ctrDown := hasHostTelemetry && inst.ContainerName != "" && (!snap.Container.Found || !snap.Container.Running || snap.Container.OOMKilled)
	extDown := snap.Site.Configured && (!snap.Site.Reachable || !snap.Site.APIStatusOK || (inst.CheckHomepage && !snap.Site.HomepageOK))
	loopOK := snap.Loopback.Checked && snap.Loopback.Reachable && snap.Loopback.APIStatusOK
	loopFail := snap.Loopback.Checked && (!snap.Loopback.Reachable || !snap.Loopback.APIStatusOK)

	switch {
	case ctrDown:
		snap.FaultDomain = vault.NewAPIFaultContainerDown
		snap.FaultSummary = fmt.Sprintf("容器故障：NewAPI 容器当前为 %s，导致服务中断", snap.Container.StatusText)
	case extDown && loopOK:
		snap.FaultDomain = vault.NewAPIFaultProxyOrNetwork
		snap.FaultSummary = "反代/网络故障：同机回环 (/api/status) 响应正常，但外部访问失败，请排查 Nginx/Caddy、CDN、域名或防火墙"
	case extDown && loopFail:
		snap.FaultDomain = vault.NewAPIFaultAppUnresponsive
		snap.FaultSummary = "应用假死/故障：容器仍在运行，但本地回环与外部拨测均异常，请检查 NewAPI 进程或数据库连接"
	case extDown:
		snap.FaultDomain = vault.NewAPIFaultProxyOrNetwork
		snap.FaultSummary = "外部站点异常：" + fallbackString(snap.Site.Error, "外部拨测失败")
	case loopFail:
		snap.FaultDomain = vault.NewAPIFaultAppUnresponsive
		snap.FaultSummary = "同机本地回环异常：" + fallbackString(snap.Loopback.Error, "localhost /api/status 无响应")
	case snap.Site.TLSEnabled && snap.Site.TLSExpiryAt != nil && (!snap.Site.TLSValid || snap.Site.TLSDaysLeft <= 14):
		snap.FaultDomain = vault.NewAPIFaultTLSWarning
		snap.FaultSummary = fmt.Sprintf("HTTPS 证书预警：剩余有效期 %d 天", snap.Site.TLSDaysLeft)
	case snap.Container.Health == "unhealthy" || snap.Container.RestartDelta > 0:
		snap.FaultDomain = vault.NewAPIFaultDegraded
		snap.FaultSummary = "运行降级：NewAPI 容器出现重启或健康检查异常"
	default:
		snap.FaultDomain = vault.NewAPIFaultHealthy
		snap.FaultSummary = "运行正常：容器、本地回环与对外站点状态一致健康"
	}
}

func stripQuery(raw string) string {
	if idx := strings.IndexByte(raw, '?'); idx >= 0 {
		return raw[:idx]
	}
	return raw
}

func hasAnyPrefix(s string, prefixes []string) bool {
	for _, p := range prefixes {
		if strings.HasPrefix(s, p) {
			return true
		}
	}
	return false
}

func containsAny(s string, markers []string) bool {
	for _, m := range markers {
		if strings.Contains(s, m) {
			return true
		}
	}
	return false
}

func topMapKeys(m map[string]int, limit int) []string {
	type kv struct {
		k string
		v int
	}
	arr := make([]kv, 0, len(m))
	for k, v := range m {
		if k != "" {
			arr = append(arr, kv{k: k, v: v})
		}
	}
	sort.Slice(arr, func(i, j int) bool {
		if arr[i].v != arr[j].v {
			return arr[i].v > arr[j].v
		}
		return arr[i].k < arr[j].k
	})
	if limit > 0 && len(arr) > limit {
		arr = arr[:limit]
	}
	out := make([]string, len(arr))
	for i, it := range arr {
		out[i] = it.k
	}
	return out
}

func sevRankLocal(s vault.AlertSeverity) int {
	switch s {
	case vault.SeverityCritical:
		return 3
	case vault.SeverityWarning:
		return 2
	default:
		return 1
	}
}

func fallbackString(val, fb string) string {
	if strings.TrimSpace(val) != "" {
		return strings.TrimSpace(val)
	}
	return fb
}
