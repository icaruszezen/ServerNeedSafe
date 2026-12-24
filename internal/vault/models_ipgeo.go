package vault

import (
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"sort"
	"strings"
)

// IPGeoInfo stores normalized offline geolocation & network attribution for a single IPv4/IPv6 address.
type IPGeoInfo struct {
	IP          string `json:"ip"`
	Scope       string `json:"scope"`                  // public, private, loopback, cgnat, link_local, reserved, unknown
	Country     string `json:"country,omitempty"`      // Localized country/region name (e.g. 中国, 美国, 日本)
	CountryCode string `json:"country_code,omitempty"` // ISO-3166-1 alpha-2 (e.g. CN, US, JP)
	Province    string `json:"province,omitempty"`
	City        string `json:"city,omitempty"`
	ISP         string `json:"isp,omitempty"`
	Label       string `json:"label"`            // Ready-to-display compact label (e.g. 中国 广东省 深圳市 · 中国电信)
	Source      string `json:"source,omitempty"` // ip2region_v4, ip2region_v6, builtin
}

// IPGeoSettings configures the built-in offline ip2region dual-stack (IPv4+IPv6) database engine.
// Stored inside SecretsState so settings survive backups & cross-instance config sync cleanly
// (the large .xdb binary files live under SNS_DATA_DIR/ipdb/ and are excluded from .sns backups).
type IPGeoSettings struct {
	Enabled            bool   `json:"enabled"`
	AutoUpdateEnabled  bool   `json:"auto_update_enabled"`
	UpdateIntervalDays int    `json:"update_interval_days"` // 1..90, default 7
	CustomV4URL        string `json:"custom_v4_url,omitempty"`
	CustomV6URL        string `json:"custom_v6_url,omitempty"`
	Initialized        bool   `json:"initialized,omitempty"`
}

// IPGeoResolver resolves an IPv4/IPv6 address into structured attribution metadata.
type IPGeoResolver func(rawIP string) (IPGeoInfo, bool)

// DefaultIPGeoSettings returns out-of-the-box enabled dual-stack ip2region defaults.
func DefaultIPGeoSettings() IPGeoSettings {
	return IPGeoSettings{
		Enabled:            true,
		AutoUpdateEnabled:  true,
		UpdateIntervalDays: 7,
		Initialized:        true,
	}
}

// NormalizeIPGeoSettings clamps and normalizes IPGeoSettings values.
func NormalizeIPGeoSettings(in IPGeoSettings) IPGeoSettings {
	if !in.Initialized && !in.Enabled && !in.AutoUpdateEnabled && in.UpdateIntervalDays == 0 &&
		strings.TrimSpace(in.CustomV4URL) == "" && strings.TrimSpace(in.CustomV6URL) == "" {
		return DefaultIPGeoSettings()
	}
	out := in
	out.Initialized = true
	if out.UpdateIntervalDays <= 0 {
		out.UpdateIntervalDays = 7
	} else if out.UpdateIntervalDays > 90 {
		out.UpdateIntervalDays = 90
	}
	out.CustomV4URL = strings.TrimSpace(out.CustomV4URL)
	out.CustomV6URL = strings.TrimSpace(out.CustomV6URL)
	return out
}

// ValidateIPGeoSettings validates user-supplied IPGeoSettings before persistence.
func ValidateIPGeoSettings(in IPGeoSettings) (IPGeoSettings, error) {
	out := NormalizeIPGeoSettings(in)
	for _, pair := range []struct {
		name string
		val  string
	}{
		{"IPv4 自定义下载 URL", out.CustomV4URL},
		{"IPv6 自定义下载 URL", out.CustomV6URL},
	} {
		if pair.val == "" {
			continue
		}
		if strings.ContainsAny(pair.val, " \t\r\n") {
			return IPGeoSettings{}, fmt.Errorf("%w: %s不能包含空白字符", ErrInvalidInput, pair.name)
		}
		low := strings.ToLower(pair.val)
		if !strings.HasPrefix(low, "https://") && !strings.HasPrefix(low, "http://") {
			return IPGeoSettings{}, fmt.Errorf("%w: %s必须以 https:// 或 http:// 开头", ErrInvalidInput, pair.name)
		}
	}
	return out, nil
}

// CloneIPGeos returns a shallow copy of an IP->IPGeoInfo map (nil if empty).
func CloneIPGeos(in map[string]IPGeoInfo) map[string]IPGeoInfo {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]IPGeoInfo, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

// NormalizeIPToken strips optional count suffixes like "(48)", brackets, ports, or zone IDs
// and returns the canonical IP string if valid.
func NormalizeIPToken(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if idx := strings.IndexByte(s, '('); idx > 0 {
		s = strings.TrimSpace(s[:idx])
	}
	if idx := strings.IndexAny(s, " \t,;[]"); idx == 0 {
		s = strings.Trim(s, "[]() \t,;")
	} else {
		s = strings.Trim(s, "() \t,;")
	}
	if s == "" {
		return ""
	}
	if ap, err := netip.ParseAddrPort(s); err == nil {
		return ap.Addr().Unmap().String()
	}
	s = strings.Trim(s, "[]")
	if pct := strings.IndexByte(s, '%'); pct > 0 {
		s = s[:pct]
	}
	if addr, err := netip.ParseAddr(s); err == nil {
		return addr.Unmap().String()
	}
	return ""
}

var (
	textIPv4Regex = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
	textIPv6Regex = regexp.MustCompile(`(?:^|[^0-9A-Za-z:])([0-9A-Fa-f]{0,4}:[0-9A-Fa-f:]{2,38})(?:$|[^0-9A-Za-z:])`)
)

// ExtractIPsFromText extracts unique canonical IPv4 and IPv6 addresses found in free text.
func ExtractIPsFromText(text string) []string {
	if strings.TrimSpace(text) == "" {
		return nil
	}
	seen := make(map[string]struct{})
	var out []string
	add := func(cand string) {
		ip := NormalizeIPToken(cand)
		if ip == "" {
			return
		}
		if _, ok := seen[ip]; !ok {
			seen[ip] = struct{}{}
			out = append(out, ip)
		}
	}

	for _, m := range textIPv4Regex.FindAllString(text, -1) {
		add(m)
	}
	for _, sm := range textIPv6Regex.FindAllStringSubmatch(text, -1) {
		if len(sm) >= 2 && strings.Count(sm[1], ":") >= 2 {
			add(sm[1])
		}
	}
	return out
}

// IsIPAlertRuleKind reports whether a monitoring/business/newapi rule kind represents an IP-source or IP-target alert.
func IsIPAlertRuleKind(ruleKind string) bool {
	switch ruleKind {
	case "ssh_bruteforce", "ssh_new_login_ip", "suspicious_outbound",
		"biz_log_bruteforce_or_scan", "biz_log_cc_or_5xx",
		"newapi_login_bruteforce", "newapi_apikey_bruteforce", "newapi_redemption_bruteforce",
		"newapi_endpoint_abuse", "newapi_admin_probe", "newapi_vuln_scan",
		"newapi_cc_traffic_spike", "newapi_gateway_5xx_spike", "newapi_sensitive_port_attempt":
		return true
	default:
		return false
	}
}

// ExtractAlertIPs extracts canonical external/source/target IPs referenced by an IP-related MonitorAlert
// (excluding the monitored server's own host:port address unless explicitly referenced as the alert target).
func ExtractAlertIPs(al MonitorAlert) []string {
	if !IsIPAlertRuleKind(al.RuleKind) {
		return nil
	}
	seen := make(map[string]struct{})
	var out []string
	add := func(raw string) {
		ip := NormalizeIPToken(raw)
		if ip == "" {
			return
		}
		if _, ok := seen[ip]; !ok {
			seen[ip] = struct{}{}
			out = append(out, ip)
		}
	}

	if al.RuleKind == "ssh_new_login_ip" {
		if sub := extractAlertDedupSubKey(al.DedupKey); sub != "" {
			add(sub)
		}
		add(al.MetricText)
	}
	for _, ip := range ExtractIPsFromText(al.Detail) {
		add(ip)
	}
	for _, ip := range ExtractIPsFromText(al.Title) {
		add(ip)
	}
	return out
}

// FormatIPWithGeo formats a raw IP (or IP(count) token) with an inline attribution label when available.
func FormatIPWithGeo(rawToken string, ipGeos map[string]IPGeoInfo) string {
	trimmed := strings.TrimSpace(rawToken)
	if trimmed == "" || len(ipGeos) == 0 {
		return trimmed
	}
	norm := NormalizeIPToken(trimmed)
	if norm == "" {
		return trimmed
	}
	geo, ok := ipGeos[norm]
	if !ok || strings.TrimSpace(geo.Label) == "" {
		return trimmed
	}
	return fmt.Sprintf("%s (%s)", trimmed, geo.Label)
}

// FormatAlertDetailWithIPGeos appends inline IP attribution next to each resolved IP in an alert text
// (for Webhook pushes, QQ Bot messages, and AI/MCP diagnostic prompts) without mutating stored raw text.
func FormatAlertDetailWithIPGeos(detail string, ipGeos map[string]IPGeoInfo) string {
	if strings.TrimSpace(detail) == "" || len(ipGeos) == 0 {
		return detail
	}

	// Sort keys longest-first so e.g. 2001:db8::10 is matched before 2001:db8::1.
	ips := make([]string, 0, len(ipGeos))
	for ip, geo := range ipGeos {
		if ip != "" && strings.TrimSpace(geo.Label) != "" {
			ips = append(ips, ip)
		}
	}
	if len(ips) == 0 {
		return detail
	}
	sort.Slice(ips, func(i, j int) bool {
		if len(ips[i]) != len(ips[j]) {
			return len(ips[i]) > len(ips[j])
		}
		return ips[i] < ips[j]
	})

	result := detail
	for _, ip := range ips {
		label := strings.TrimSpace(ipGeos[ip].Label)
		if label == "" {
			continue
		}
		// Match ip optionally followed by "(count)" (e.g. 203.0.113.77(48)) or ":port" (e.g. 203.0.113.77:3333)
		// without matching inside a larger IP/hex token or double-annotating if already followed by " (<label>)".
		escaped := regexp.QuoteMeta(ip)
		pat := regexp.MustCompile(`(^|[^0-9A-Za-z.:])(` + escaped + `(?:\(\d+\)|:\d{1,5})?)([^0-9A-Za-z.:]|$)`)
		result = pat.ReplaceAllStringFunc(result, func(match string) string {
			sub := pat.FindStringSubmatch(match)
			if len(sub) < 4 {
				return match
			}
			prefix, token, suffix := sub[1], sub[2], sub[3]
			return prefix + token + " [" + label + "]" + suffix
		})
	}
	return result
}

// IPGeoSearchText builds a lowercase searchable text concatenation of all IP attribution metadata on an alert.
func IPGeoSearchText(ipGeos map[string]IPGeoInfo) string {
	if len(ipGeos) == 0 {
		return ""
	}
	keys := make([]string, 0, len(ipGeos))
	for k := range ipGeos {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	var b strings.Builder
	for _, k := range keys {
		g := ipGeos[k]
		b.WriteString(k)
		b.WriteByte(' ')
		b.WriteString(g.Label)
		b.WriteByte(' ')
		b.WriteString(g.Country)
		b.WriteByte(' ')
		b.WriteString(g.CountryCode)
		b.WriteByte(' ')
		b.WriteString(g.Province)
		b.WriteByte(' ')
		b.WriteString(g.City)
		b.WriteByte(' ')
		b.WriteString(g.ISP)
		b.WriteByte(' ')
	}
	return strings.ToLower(b.String())
}
