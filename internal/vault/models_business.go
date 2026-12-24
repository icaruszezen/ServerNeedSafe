package vault

import (
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"sort"
	"strings"
	"time"
)

// BusinessKind classifies the architectural archetype of a monitored business asset.
type BusinessKind string

const (
	BusinessKindNewAPI       BusinessKind = "newapi"
	BusinessKindWebAPI       BusinessKind = "web_api"
	BusinessKindPrivateAdmin BusinessKind = "private_admin"
	BusinessKindCMSEdge      BusinessKind = "cms_edge"
	BusinessKindTunnelMesh   BusinessKind = "tunnel_mesh"
	BusinessKindDataInternal BusinessKind = "data_internal"
	BusinessKindRetired      BusinessKind = "retired"
)

// BusinessSensitivityGroup defines isolation tiers for cross-business SAN certificate auditing
// and same-host co-location SSRF jump-host analysis.
type BusinessSensitivityGroup string

const (
	SensitivityCore         BusinessSensitivityGroup = "core"
	SensitivityPrivateAdmin BusinessSensitivityGroup = "private_admin"
	SensitivityEdge         BusinessSensitivityGroup = "edge"
	SensitivityTunnel       BusinessSensitivityGroup = "tunnel"
	SensitivityInternal     BusinessSensitivityGroup = "internal"
	SensitivityRetired      BusinessSensitivityGroup = "retired"
)

// BusinessThreatLevel classifies the current security risk posture of a business asset or host.
type BusinessThreatLevel string

const (
	BusinessThreatSafe        BusinessThreatLevel = "safe"
	BusinessThreatElevated    BusinessThreatLevel = "elevated"
	BusinessThreatUnderAttack BusinessThreatLevel = "under_attack"
	BusinessThreatCritical    BusinessThreatLevel = "critical"
	BusinessThreatUnknown     BusinessThreatLevel = "unknown"
)

// BusinessFaultDomain identifies where an availability or security failure originates.
type BusinessFaultDomain string

const (
	BusinessFaultHealthy         BusinessFaultDomain = "healthy"
	BusinessFaultContainerDown   BusinessFaultDomain = "container_down"
	BusinessFaultServiceDown     BusinessFaultDomain = "service_down"
	BusinessFaultAppUnresponsive BusinessFaultDomain = "app_unresponsive"
	BusinessFaultProxyOrNetwork  BusinessFaultDomain = "proxy_or_network_error"
	BusinessFaultTLSWarning      BusinessFaultDomain = "tls_warning"
	BusinessFaultDegraded        BusinessFaultDomain = "degraded"
	BusinessFaultResurrected     BusinessFaultDomain = "resurrected"
	BusinessFaultUnknown         BusinessFaultDomain = "unknown"
)

// NormalizeBusinessKind canonicalizes a BusinessKind string onto the 7 supported templates.
func NormalizeBusinessKind(raw string) BusinessKind {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "newapi", "new-api", "new_api":
		return BusinessKindNewAPI
	case "private_admin", "admin", "panel":
		return BusinessKindPrivateAdmin
	case "cms_edge", "cms", "wordpress", "blog", "edge":
		return BusinessKindCMSEdge
	case "tunnel_mesh", "tunnel", "frp", "mesh", "vpn":
		return BusinessKindTunnelMesh
	case "data_internal", "database", "db", "internal":
		return BusinessKindDataInternal
	case "retired", "decommissioned", "archived":
		return BusinessKindRetired
	default:
		return BusinessKindWebAPI
	}
}

// DefaultSensitivityGroupForKind returns the recommended isolation tier for a business archetype.
func DefaultSensitivityGroupForKind(kind BusinessKind) BusinessSensitivityGroup {
	switch kind {
	case BusinessKindNewAPI, BusinessKindWebAPI:
		return SensitivityCore
	case BusinessKindPrivateAdmin:
		return SensitivityPrivateAdmin
	case BusinessKindCMSEdge:
		return SensitivityEdge
	case BusinessKindTunnelMesh:
		return SensitivityTunnel
	case BusinessKindDataInternal:
		return SensitivityInternal
	case BusinessKindRetired:
		return SensitivityRetired
	default:
		return SensitivityCore
	}
}

// NormalizeSensitivityGroup canonicalizes a sensitivity isolation group.
func NormalizeSensitivityGroup(raw string, fallbackKind BusinessKind) BusinessSensitivityGroup {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "core", "prod", "production":
		return SensitivityCore
	case "private_admin", "admin":
		return SensitivityPrivateAdmin
	case "edge", "cms", "public_edge":
		return SensitivityEdge
	case "tunnel", "mesh", "vpn":
		return SensitivityTunnel
	case "internal", "data", "infra":
		return SensitivityInternal
	case "retired":
		return SensitivityRetired
	default:
		return DefaultSensitivityGroupForKind(fallbackKind)
	}
}

// BusinessRule defines a deterministic business or defense-in-depth inspection rule.
type BusinessRule struct {
	Kind              string  `json:"kind"`
	Category          string  `json:"category"` // anti_osint, network_boundary, gateway_tls, app_admin, ssrf_colocation, tunnel_mesh, host_privilege, ioc_attack, availability, newapi_business, attack_chain
	Name              string  `json:"name"`
	Description       string  `json:"description"`
	Unit              string  `json:"unit,omitempty"`
	Enabled           bool    `json:"enabled"`
	StateBased        bool    `json:"state_based,omitempty"`
	LowerIsWorse      bool    `json:"lower_is_worse,omitempty"`
	WarningThreshold  float64 `json:"warning_threshold"`
	CriticalThreshold float64 `json:"critical_threshold"`
	WindowMinutes     int     `json:"window_minutes,omitempty"`
}

// BusinessAsset represents a monitored logical business service, infrastructure entry, tunnel, or retired watchlist item.
// Stored encrypted inside SecretsState.BusinessSettings so tokens, headers, and proxy credentials stay protected at rest.
type BusinessAsset struct {
	ID               string                   `json:"id"`
	Name             string                   `json:"name"`
	Kind             BusinessKind             `json:"kind"`
	SensitivityGroup BusinessSensitivityGroup `json:"sensitivity_group"`
	Enabled          bool                     `json:"enabled"`
	ServerID         string                   `json:"server_id,omitempty"`
	PeerServerIDs    []string                 `json:"peer_server_ids,omitempty"`

	// Web / Endpoint / Outside-In Probing
	Domains             []string          `json:"domains,omitempty"`
	SiteURL             string            `json:"site_url,omitempty"`
	HealthPath          string            `json:"health_path,omitempty"`
	LoopbackURL         string            `json:"loopback_url,omitempty"`
	OriginIP            string            `json:"origin_ip,omitempty"`
	BehindCDN           bool              `json:"behind_cdn,omitempty"`
	CDNProvider         string            `json:"cdn_provider,omitempty"` // cloudflare, aliyun, custom, none
	CheckHomepage       bool              `json:"check_homepage,omitempty"`
	SkipTLSVerify       bool              `json:"skip_tls_verify,omitempty"`
	ActiveMutationProbe bool              `json:"active_mutation_probe,omitempty"`
	ProtectedPaths      []string          `json:"protected_paths,omitempty"`
	CustomUserAgent     string            `json:"custom_user_agent,omitempty"`
	CustomHeaders       map[string]string `json:"custom_headers,omitempty"` // encrypted at rest
	HTTPProxyURL        string            `json:"http_proxy_url,omitempty"` // encrypted at rest

	// Runtime / Reverse Proxy / CMS
	ContainerID      string `json:"container_id,omitempty"`
	ContainerName    string `json:"container_name,omitempty"`
	ContainerImage   string `json:"container_image,omitempty"`
	ContainerPort    int    `json:"container_port,omitempty"`
	ServiceName      string `json:"service_name,omitempty"`
	ReverseProxyType string `json:"reverse_proxy_type,omitempty"` // auto, nginx, caddy, traefik, 1panel, bt, none
	ProxyConfigPath  string `json:"proxy_config_path,omitempty"`
	AccessLogPath    string `json:"access_log_path,omitempty"`
	WebRoot          string `json:"web_root,omitempty"`
	CMSType          string `json:"cms_type,omitempty"` // auto, wordpress, typecho, halo, generic, none

	// Private Admin Hardening Metadata
	AuthHardening []string `json:"auth_hardening,omitempty"` // cloudflare_access, mtls, mfa, ip_whitelist, vpn_only, rate_limit, hidden_entry

	// Tunnel / Mesh Metadata
	TunnelTech             string   `json:"tunnel_tech,omitempty"` // auto, frp, tailscale, wireguard, cloudflared
	TunnelControlPort      int      `json:"tunnel_control_port,omitempty"`
	TunnelConfigPath       string   `json:"tunnel_config_path,omitempty"`
	TunnelClientConfigPath string   `json:"tunnel_client_config_path,omitempty"`
	TunnelDashboardPort    int      `json:"tunnel_dashboard_port,omitempty"`
	TunnelAllowedPorts     []string `json:"tunnel_allowed_ports,omitempty"`
	MeshExpectedSubnets    []string `json:"mesh_expected_subnets,omitempty"`

	// Ports & Access Lists
	ExpectedPublicPorts []int    `json:"expected_public_ports,omitempty"`
	SensitivePorts      []int    `json:"sensitive_ports,omitempty"`
	TrustedIPs          []string `json:"trusted_ips,omitempty"`
	CCIgnorePaths       []string `json:"cc_ignore_paths,omitempty"` // per-asset extra path prefixes ignored by CC detection

	// NewAPI Specialist Fields (preserved 100% for kind == "newapi")
	AdminAPIEndpoint string `json:"admin_api_endpoint,omitempty"`
	AdminToken       string `json:"admin_token,omitempty"` // encrypted at rest
	AdminUserID      int    `json:"admin_user_id,omitempty"`

	// Retired Asset Watchlist ("No-Resurrection")
	RetiredTargets []string `json:"retired_targets,omitempty"`

	AutoDiscovered bool      `json:"auto_discovered,omitempty"`
	LegacyNewAPIID string    `json:"legacy_newapi_id,omitempty"`
	Notes          string    `json:"notes,omitempty"`
	CreatedAt      time.Time `json:"created_at"`
	UpdatedAt      time.Time `json:"updated_at"`
}

// BusinessAssetView is the secret-redacted representation returned to HTTP APIs and MCP tools.
type BusinessAssetView struct {
	ID                     string                   `json:"id"`
	Name                   string                   `json:"name"`
	Kind                   BusinessKind             `json:"kind"`
	SensitivityGroup       BusinessSensitivityGroup `json:"sensitivity_group"`
	Enabled                bool                     `json:"enabled"`
	ServerID               string                   `json:"server_id,omitempty"`
	PeerServerIDs          []string                 `json:"peer_server_ids"`
	Domains                []string                 `json:"domains"`
	SiteURL                string                   `json:"site_url,omitempty"`
	HealthPath             string                   `json:"health_path,omitempty"`
	LoopbackURL            string                   `json:"loopback_url,omitempty"`
	OriginIP               string                   `json:"origin_ip,omitempty"`
	BehindCDN              bool                     `json:"behind_cdn"`
	CDNProvider            string                   `json:"cdn_provider,omitempty"`
	CheckHomepage          bool                     `json:"check_homepage"`
	SkipTLSVerify          bool                     `json:"skip_tls_verify"`
	ActiveMutationProbe    bool                     `json:"active_mutation_probe"`
	ProtectedPaths         []string                 `json:"protected_paths"`
	CustomUserAgent        string                   `json:"custom_user_agent,omitempty"`
	CustomHeaderKeys       []string                 `json:"custom_header_keys"`
	HasHTTPProxy           bool                     `json:"has_http_proxy"`
	HTTPProxyDisplay       string                   `json:"http_proxy_display,omitempty"`
	ContainerID            string                   `json:"container_id,omitempty"`
	ContainerName          string                   `json:"container_name,omitempty"`
	ContainerImage         string                   `json:"container_image,omitempty"`
	ContainerPort          int                      `json:"container_port,omitempty"`
	ServiceName            string                   `json:"service_name,omitempty"`
	ReverseProxyType       string                   `json:"reverse_proxy_type"`
	ProxyConfigPath        string                   `json:"proxy_config_path,omitempty"`
	AccessLogPath          string                   `json:"access_log_path,omitempty"`
	WebRoot                string                   `json:"web_root,omitempty"`
	CMSType                string                   `json:"cms_type,omitempty"`
	AuthHardening          []string                 `json:"auth_hardening"`
	TunnelTech             string                   `json:"tunnel_tech,omitempty"`
	TunnelControlPort      int                      `json:"tunnel_control_port,omitempty"`
	TunnelConfigPath       string                   `json:"tunnel_config_path,omitempty"`
	TunnelClientConfigPath string                   `json:"tunnel_client_config_path,omitempty"`
	TunnelDashboardPort    int                      `json:"tunnel_dashboard_port,omitempty"`
	TunnelAllowedPorts     []string                 `json:"tunnel_allowed_ports"`
	MeshExpectedSubnets    []string                 `json:"mesh_expected_subnets"`
	ExpectedPublicPorts    []int                    `json:"expected_public_ports"`
	SensitivePorts         []int                    `json:"sensitive_ports"`
	TrustedIPs             []string                 `json:"trusted_ips"`
	CCIgnorePaths          []string                 `json:"cc_ignore_paths"`
	AdminAPIEndpoint       string                   `json:"admin_api_endpoint,omitempty"`
	HasAdminToken          bool                     `json:"has_admin_token"`
	AdminUserID            int                      `json:"admin_user_id"`
	RetiredTargets         []string                 `json:"retired_targets"`
	AutoDiscovered         bool                     `json:"auto_discovered"`
	Notes                  string                   `json:"notes,omitempty"`
	CreatedAt              time.Time                `json:"created_at"`
	UpdatedAt              time.Time                `json:"updated_at"`
}

// BusinessSettings configures the unified 7x24 Business & Defense-in-Depth Security Monitor inside secrets.enc.
type BusinessSettings struct {
	Enabled                     bool     `json:"enabled"`
	IntervalSec                 int      `json:"interval_sec"`                    // Fast tier: 20..3600, default 60
	PostureIntervalMin          int      `json:"posture_interval_min"`            // Deep posture & host boundary tier: 5..1440, default 30
	ActiveProbeIntervalMin      int      `json:"active_probe_interval_min"`       // Opt-in active mutation probe tier: 30..10080, default 360
	AdminAPIIntervalSec         int      `json:"admin_api_interval_sec"`          // NewAPI admin telemetry: 60..3600, default 180
	DiscoveryIntervalMin        int      `json:"discovery_interval_min"`          // Full-stack discovery: 5..1440, default 30
	MaxLogLinesPerSweep         int      `json:"max_log_lines_per_sweep"`         // 200..10000, default 2000
	OverloadCPUThreshold        float64  `json:"overload_cpu_threshold"`          // 50..99, default 85
	RetentionPoints             int      `json:"retention_points"`                // 30..2000, default 360
	MaxEvents                   int      `json:"max_events"`                      // 100..5000, default 1500
	ProbeServerID               string   `json:"probe_server_id,omitempty"`       // Optional external SSH vantage node
	GlobalHTTPProxyURL          string   `json:"global_http_proxy_url,omitempty"` // encrypted at rest
	ProbeAllowHeaderName        string   `json:"probe_allow_header_name,omitempty"`
	ProbeAllowHeaderValue       string   `json:"probe_allow_header_value,omitempty"` // encrypted at rest
	ActiveMutationGlobalEnabled bool     `json:"active_mutation_global_enabled"`     // Master toggle for scheduled active mutation probes
	ProbeMaxQPS                 int      `json:"probe_max_qps"`                      // 1..20, default 4
	TrustedIPs                  []string `json:"trusted_ips"`
	TrustedCDNCIDRs             []string `json:"trusted_cdn_cidrs,omitempty"`
	CCIgnorePaths               []string `json:"cc_ignore_paths,omitempty"` // global extra LLM/business API prefixes excluded from CC detection
	// CT Log Monitoring (Optional, disabled by default)
	CTMonitorEnabled    bool     `json:"ct_monitor_enabled,omitempty"`
	CTIntervalHours     int      `json:"ct_interval_hours,omitempty"` // 6..168, default 24
	CTAllowedSubdomains []string `json:"ct_allowed_subdomains,omitempty"`

	// Data Backup Resilience Targets
	BackupTargets []BusinessBackupTarget `json:"backup_targets,omitempty"`

	SyncToAlertCenter    bool                       `json:"sync_to_alert_center"`
	NotifyWebhook        bool                       `json:"notify_webhook"`
	ReuseMonitorWebhook  bool                       `json:"reuse_monitor_webhook"`
	ReuseAIPatrolWebhook bool                       `json:"reuse_ai_patrol_webhook"`
	NotifyQQBot          bool                       `json:"notify_qqbot"`
	CustomWebhookURL     string                     `json:"custom_webhook_url,omitempty"` // encrypted at rest
	Rules                []BusinessRule             `json:"rules"`
	Assets               []BusinessAsset            `json:"assets"`
	HostPolicies         map[string]HostAuditPolicy `json:"host_policies,omitempty"` // keyed by server_id
	IgnoredDiscoveries   []string                   `json:"ignored_discoveries,omitempty"`
	MigratedFromNewAPI   bool                       `json:"migrated_from_newapi,omitempty"`
	Initialized          bool                       `json:"initialized,omitempty"`
}

// ContainerExemptionRule defines granular allowed baseline checks for one container (or "*" wildcard) on a host.
// Valid AllowedChecks: "host_network", "docker_sock", "no_mem_limit", "no_pid_limit", "privileged", "host_pid".
type ContainerExemptionRule struct {
	Container     string   `json:"container"`
	AllowedChecks []string `json:"allowed_checks,omitempty"`
	Note          string   `json:"note,omitempty"`
}

// HostAuditPolicy defines opt-in per-host security audit allowances spanning both Business Defense-in-Depth
// and Infrastructure Monitor. Hard security redlines (PermitEmptyPasswords=yes, biz_privilege_inversion,
// biz_imdsv1_exposed, biz_docker_bypass_firewall, biz_internal_port_public, biz_webroot_ioc_or_backup)
// are NEVER exemptible.
type HostAuditPolicy struct {
	AllowSSHPasswordAuth  bool                     `json:"allow_ssh_password_auth,omitempty"`
	AllowFirewallInactive bool                     `json:"allow_firewall_inactive,omitempty"`
	IgnorePrivateSSHNewIP bool                     `json:"ignore_private_ssh_new_ip,omitempty"`
	ExpectedLocalPorts    []int                    `json:"expected_local_ports,omitempty"`
	ExpectedPublicPorts   []int                    `json:"expected_public_ports,omitempty"`
	ContainerExemptions   []ContainerExemptionRule `json:"container_exemptions,omitempty"`
	ExemptedRules         []string                 `json:"exempted_rules,omitempty"`
	Notes                 string                   `json:"notes,omitempty"`
}

// HardRedlinePublicPorts lists database, Docker API, and internal debug/exporter ports that
// are strictly protected by hard security redlines and may NEVER be allowlisted as expected public ports.
// Custom service ports, tunnel control ports (7000), and explicitly declared admin dashboards (8888/9999/9000/7500)
// remain eligible for per-host expected_public_ports.
var HardRedlinePublicPorts = map[int]string{
	2375:  "Docker API (明文未加密)",
	2376:  "Docker API TLS",
	3306:  "MySQL / MariaDB",
	5432:  "PostgreSQL",
	6379:  "Redis",
	27017: "MongoDB",
	9200:  "Elasticsearch",
	5672:  "RabbitMQ",
	11211: "Memcached",
	6060:  "Go pprof 调试口",
	9100:  "Node Exporter Metrics",
}

// AllowedContainerCheckTokens lists valid container security baseline check keys for per-container exemption.
var AllowedContainerCheckTokens = map[string]bool{
	"host_network": true,
	"docker_sock":  true,
	"no_mem_limit": true,
	"no_pid_limit": true,
	"privileged":   true,
	"host_pid":     true,
}

// ExemptibleHostRuleKinds lists business host-level rules that may be opted out per host.
// Hard security redlines (biz_privilege_inversion, biz_imdsv1_exposed, biz_docker_bypass_firewall,
// biz_internal_port_public, biz_webroot_ioc_or_backup) are intentionally excluded and cannot be exempted.
var ExemptibleHostRuleKinds = map[string]bool{
	"biz_443_blackhole_missing":       true,
	"biz_fourway_boundary_drift":      true,
	"biz_ssrf_colocation_jump":        true,
	"biz_egress_unrestricted":         true,
	"biz_sshd_effective_weak":         true,
	"biz_container_security_baseline": true,
	"biz_systemd_sandbox_missing":     true,
	"biz_mesh_route_drift":            true,
}

// HardRedlineHostRuleKinds explicitly names host rules that are permanently protected by security guardrails.
var HardRedlineHostRuleKinds = map[string]bool{
	"biz_privilege_inversion":    true,
	"biz_imdsv1_exposed":         true,
	"biz_docker_bypass_firewall": true,
	"biz_internal_port_public":   true,
	"biz_webroot_ioc_or_backup":  true,
}

var cgnatPrivatePrefix = netip.MustParsePrefix("100.64.0.0/10")

// IsPrivateOrLocalIP reports whether raw IP is loopback, RFC1918 private, Tailscale/CGNAT (100.64.0.0/10),
// IPv6 ULA (fc00::/7), or link-local. Returns false for public IPs and unparseable strings.
func IsPrivateOrLocalIP(raw string) bool {
	s := strings.Trim(strings.TrimSpace(raw), "[]")
	if idx := strings.IndexByte(s, '%'); idx > 0 {
		s = s[:idx]
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	return addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() ||
		addr.IsUnspecified() || addr.IsPrivate() || cgnatPrivatePrefix.Contains(addr)
}

// IsEmpty reports whether a HostAuditPolicy has no active toggles, exemptions, ports, or notes.
func (p HostAuditPolicy) IsEmpty() bool {
	return !p.AllowSSHPasswordAuth &&
		!p.AllowFirewallInactive &&
		!p.IgnorePrivateSSHNewIP &&
		len(p.ExpectedLocalPorts) == 0 &&
		len(p.ExpectedPublicPorts) == 0 &&
		len(p.ContainerExemptions) == 0 &&
		len(p.ExemptedRules) == 0 &&
		strings.TrimSpace(p.Notes) == ""
}

// ActiveCount returns the number of configured exemption entries/toggles on this host policy.
func (p HostAuditPolicy) ActiveCount() int {
	cnt := 0
	if p.AllowSSHPasswordAuth {
		cnt++
	}
	if p.AllowFirewallInactive {
		cnt++
	}
	if p.IgnorePrivateSSHNewIP {
		cnt++
	}
	cnt += len(p.ExpectedLocalPorts)
	cnt += len(p.ExpectedPublicPorts)
	cnt += len(p.ContainerExemptions)
	cnt += len(p.ExemptedRules)
	return cnt
}

// IsRuleExempted reports whether a given exemptible host rule_kind is opted out on this host.
// Hard security redlines always return false regardless of stored values.
func (p HostAuditPolicy) IsRuleExempted(ruleKind string) bool {
	k := strings.ToLower(strings.TrimSpace(ruleKind))
	if !ExemptibleHostRuleKinds[k] {
		return false
	}
	return slices.Contains(p.ExemptedRules, k)
}

// IsExpectedLocalPort reports whether port is declared as an expected non-public local/private listener.
func (p HostAuditPolicy) IsExpectedLocalPort(port int) bool {
	if port <= 0 || port > 65535 {
		return false
	}
	return slices.Contains(p.ExpectedLocalPorts, port)
}

// IsExpectedPublicPort reports whether port is declared as an expected public port on this host.
// Hard-redline database / Docker API / internal debug ports always return false regardless of stored values.
func (p HostAuditPolicy) IsExpectedPublicPort(port int) bool {
	if port <= 0 || port > 65535 {
		return false
	}
	if _, redline := HardRedlinePublicPorts[port]; redline {
		return false
	}
	return slices.Contains(p.ExpectedPublicPorts, port)
}

// IsContainerCheckExempted reports whether checkToken (e.g. "host_network", "docker_sock", "no_mem_limit")
// is allowed for containerName by either a host-wide rule exemption or a matching ContainerExemptionRule.
func (p HostAuditPolicy) IsContainerCheckExempted(containerName, checkToken string) bool {
	tok := strings.ToLower(strings.TrimSpace(checkToken))
	if !AllowedContainerCheckTokens[tok] {
		return false
	}
	if p.IsRuleExempted("biz_container_security_baseline") {
		return true
	}
	target := strings.TrimPrefix(strings.TrimSpace(containerName), "/")
	for _, ce := range p.ContainerExemptions {
		pat := strings.TrimPrefix(strings.TrimSpace(ce.Container), "/")
		if pat == "" {
			continue
		}
		if pat == "*" || strings.EqualFold(pat, target) {
			if slices.Contains(ce.AllowedChecks, tok) {
				return true
			}
		}
	}
	return false
}

// NormalizeHostAuditPolicy cleans, deduplicates, sorts, and enforces hard-redline guardrails on a HostAuditPolicy.
func NormalizeHostAuditPolicy(in HostAuditPolicy) HostAuditPolicy {
	out := HostAuditPolicy{
		AllowSSHPasswordAuth:  in.AllowSSHPasswordAuth,
		AllowFirewallInactive: in.AllowFirewallInactive,
		IgnorePrivateSSHNewIP: in.IgnorePrivateSSHNewIP,
		Notes:                 strings.TrimSpace(in.Notes),
	}
	if len(out.Notes) > 500 {
		out.Notes = out.Notes[:500]
	}

	if len(in.ExpectedLocalPorts) > 0 {
		seen := make(map[int]bool, len(in.ExpectedLocalPorts))
		ports := make([]int, 0, len(in.ExpectedLocalPorts))
		for _, p := range in.ExpectedLocalPorts {
			if p > 0 && p <= 65535 && !seen[p] {
				seen[p] = true
				ports = append(ports, p)
			}
		}
		sort.Ints(ports)
		if len(ports) > 64 {
			ports = ports[:64]
		}
		out.ExpectedLocalPorts = ports
	}

	if len(in.ExpectedPublicPorts) > 0 {
		seen := make(map[int]bool, len(in.ExpectedPublicPorts))
		ports := make([]int, 0, len(in.ExpectedPublicPorts))
		for _, p := range in.ExpectedPublicPorts {
			if _, redline := HardRedlinePublicPorts[p]; redline {
				continue
			}
			if p > 0 && p <= 65535 && !seen[p] {
				seen[p] = true
				ports = append(ports, p)
			}
		}
		sort.Ints(ports)
		if len(ports) > 64 {
			ports = ports[:64]
		}
		out.ExpectedPublicPorts = ports
	}

	if len(in.ExemptedRules) > 0 {
		seen := make(map[string]bool, len(in.ExemptedRules))
		rules := make([]string, 0, len(in.ExemptedRules))
		for _, raw := range in.ExemptedRules {
			k := strings.ToLower(strings.TrimSpace(raw))
			if ExemptibleHostRuleKinds[k] && !seen[k] {
				seen[k] = true
				rules = append(rules, k)
			}
		}
		sort.Strings(rules)
		out.ExemptedRules = rules
	}

	if len(in.ContainerExemptions) > 0 {
		byKey := make(map[string]ContainerExemptionRule, len(in.ContainerExemptions))
		order := make([]string, 0, len(in.ContainerExemptions))
		for _, raw := range in.ContainerExemptions {
			name := strings.TrimPrefix(strings.TrimSpace(raw.Container), "/")
			if name == "" {
				continue
			}
			if len(name) > 128 {
				name = name[:128]
			}
			key := strings.ToLower(name)
			seenChk := make(map[string]bool, len(raw.AllowedChecks))
			var checks []string
			if prev, exists := byKey[key]; exists {
				for _, c := range prev.AllowedChecks {
					seenChk[c] = true
					checks = append(checks, c)
				}
			}
			for _, rawChk := range raw.AllowedChecks {
				chk := strings.ToLower(strings.TrimSpace(rawChk))
				if AllowedContainerCheckTokens[chk] && !seenChk[chk] {
					seenChk[chk] = true
					checks = append(checks, chk)
				}
			}
			if len(checks) == 0 {
				continue
			}
			sort.Strings(checks)
			note := strings.TrimSpace(raw.Note)
			if len(note) > 200 {
				note = note[:200]
			}
			if _, exists := byKey[key]; !exists {
				order = append(order, key)
			} else if note == "" {
				note = byKey[key].Note
			}
			byKey[key] = ContainerExemptionRule{
				Container:     name,
				AllowedChecks: checks,
				Note:          note,
			}
		}
		sort.Strings(order)
		if len(order) > 64 {
			order = order[:64]
		}
		cleaned := make([]ContainerExemptionRule, 0, len(order))
		for _, k := range order {
			cleaned = append(cleaned, byKey[k])
		}
		out.ContainerExemptions = cleaned
	}

	return out
}

// ValidateHostAuditPolicyStrict rejects attempts to exempt non-exemptible hard redline rules or invalid tokens.
func ValidateHostAuditPolicyStrict(in HostAuditPolicy) (HostAuditPolicy, error) {
	for _, p := range in.ExpectedLocalPorts {
		if p <= 0 || p > 65535 {
			return HostAuditPolicy{}, fmt.Errorf("%w: 无效的预期本地端口 %d（须在 1~65535 之间）", ErrInvalidInput, p)
		}
	}
	for _, p := range in.ExpectedPublicPorts {
		if p <= 0 || p > 65535 {
			return HostAuditPolicy{}, fmt.Errorf("%w: 无效的预期公网端口 %d（须在 1~65535 之间）", ErrInvalidInput, p)
		}
		if label, redline := HardRedlinePublicPorts[p]; redline {
			return HostAuditPolicy{}, fmt.Errorf("%w: 端口 %d（%s）属于强制安全红线，禁止加入主机公网开放白名单", ErrInvalidInput, p, label)
		}
	}
	for _, raw := range in.ExemptedRules {
		k := strings.ToLower(strings.TrimSpace(raw))
		if k == "" {
			continue
		}
		if HardRedlineHostRuleKinds[k] {
			return HostAuditPolicy{}, fmt.Errorf("%w: 规则 %s 属于强制安全红线，禁止通过主机策略豁免", ErrInvalidInput, k)
		}
		if !ExemptibleHostRuleKinds[k] {
			return HostAuditPolicy{}, fmt.Errorf("%w: 不支持按主机豁免的规则标识 %s", ErrInvalidInput, k)
		}
	}
	for _, ce := range in.ContainerExemptions {
		name := strings.TrimPrefix(strings.TrimSpace(ce.Container), "/")
		if name == "" {
			return HostAuditPolicy{}, fmt.Errorf("%w: 容器豁免规则缺少容器名称（可填写精确容器名或 *）", ErrInvalidInput)
		}
		if len(ce.AllowedChecks) == 0 {
			return HostAuditPolicy{}, fmt.Errorf("%w: 容器 %s 至少需勾选 1 项允许豁免的检查项", ErrInvalidInput, name)
		}
		for _, rawChk := range ce.AllowedChecks {
			chk := strings.ToLower(strings.TrimSpace(rawChk))
			if !AllowedContainerCheckTokens[chk] {
				return HostAuditPolicy{}, fmt.Errorf("%w: 容器 %s 包含不支持的检查项 %q", ErrInvalidInput, name, rawChk)
			}
		}
	}
	return NormalizeHostAuditPolicy(in), nil
}

func cloneHostAuditPolicy(in HostAuditPolicy) HostAuditPolicy {
	cp := in
	cp.ExpectedLocalPorts = slices.Clone(in.ExpectedLocalPorts)
	cp.ExpectedPublicPorts = slices.Clone(in.ExpectedPublicPorts)
	cp.ExemptedRules = slices.Clone(in.ExemptedRules)
	if len(in.ContainerExemptions) > 0 {
		cp.ContainerExemptions = make([]ContainerExemptionRule, len(in.ContainerExemptions))
		for i, ce := range in.ContainerExemptions {
			cc := ce
			cc.AllowedChecks = slices.Clone(ce.AllowedChecks)
			cp.ContainerExemptions[i] = cc
		}
	}
	return cp
}

func cloneHostAuditPoliciesMap(in map[string]HostAuditPolicy) map[string]HostAuditPolicy {
	out := make(map[string]HostAuditPolicy, len(in))
	for sid, p := range in {
		cleanID := strings.TrimSpace(sid)
		if cleanID == "" {
			continue
		}
		norm := NormalizeHostAuditPolicy(p)
		if norm.IsEmpty() {
			continue
		}
		out[cleanID] = cloneHostAuditPolicy(norm)
	}
	return out
}

// BusinessSettingsView is the secret-redacted settings representation returned to HTTP APIs.
type BusinessSettingsView struct {
	Enabled                     bool                       `json:"enabled"`
	IntervalSec                 int                        `json:"interval_sec"`
	PostureIntervalMin          int                        `json:"posture_interval_min"`
	ActiveProbeIntervalMin      int                        `json:"active_probe_interval_min"`
	AdminAPIIntervalSec         int                        `json:"admin_api_interval_sec"`
	DiscoveryIntervalMin        int                        `json:"discovery_interval_min"`
	MaxLogLinesPerSweep         int                        `json:"max_log_lines_per_sweep"`
	OverloadCPUThreshold        float64                    `json:"overload_cpu_threshold"`
	RetentionPoints             int                        `json:"retention_points"`
	MaxEvents                   int                        `json:"max_events"`
	ProbeServerID               string                     `json:"probe_server_id,omitempty"`
	HasGlobalHTTPProxy          bool                       `json:"has_global_http_proxy"`
	GlobalHTTPProxyDisplay      string                     `json:"global_http_proxy_display,omitempty"`
	ProbeAllowHeaderName        string                     `json:"probe_allow_header_name,omitempty"`
	HasProbeAllowHeaderValue    bool                       `json:"has_probe_allow_header_value"`
	ActiveMutationGlobalEnabled bool                       `json:"active_mutation_global_enabled"`
	ProbeMaxQPS                 int                        `json:"probe_max_qps"`
	TrustedIPs                  []string                   `json:"trusted_ips"`
	TrustedCDNCIDRs             []string                   `json:"trusted_cdn_cidrs"`
	CCIgnorePaths               []string                   `json:"cc_ignore_paths"`
	CTMonitorEnabled            bool                       `json:"ct_monitor_enabled"`
	CTIntervalHours             int                        `json:"ct_interval_hours"`
	CTAllowedSubdomains         []string                   `json:"ct_allowed_subdomains"`
	BackupTargets               []BusinessBackupTarget     `json:"backup_targets"`
	SyncToAlertCenter           bool                       `json:"sync_to_alert_center"`
	NotifyWebhook               bool                       `json:"notify_webhook"`
	ReuseMonitorWebhook         bool                       `json:"reuse_monitor_webhook"`
	ReuseAIPatrolWebhook        bool                       `json:"reuse_ai_patrol_webhook"`
	NotifyQQBot                 bool                       `json:"notify_qqbot"`
	HasCustomWebhook            bool                       `json:"has_custom_webhook"`
	CustomWebhookDisplay        string                     `json:"custom_webhook_display,omitempty"`
	Rules                       []BusinessRule             `json:"rules"`
	Assets                      []BusinessAssetView        `json:"assets"`
	HostPolicies                map[string]HostAuditPolicy `json:"host_policies"`
	IgnoredDiscoveries          []string                   `json:"ignored_discoveries"`
}

// BusinessDiscoveredCandidate represents an unmonitored business service discovered across managed servers.
type BusinessDiscoveredCandidate struct {
	Key                string                   `json:"key"` // server_id|kind|identifier
	Kind               BusinessKind             `json:"kind"`
	SuggestedGroup     BusinessSensitivityGroup `json:"suggested_group"`
	Name               string                   `json:"name"`
	ServerID           string                   `json:"server_id"`
	ServerName         string                   `json:"server_name"`
	ServerHost         string                   `json:"server_host"`
	ContainerID        string                   `json:"container_id,omitempty"`
	ContainerName      string                   `json:"container_name,omitempty"`
	ContainerImage     string                   `json:"container_image,omitempty"`
	ContainerState     string                   `json:"container_state,omitempty"`
	ContainerStatus    string                   `json:"container_status,omitempty"`
	ServiceName        string                   `json:"service_name,omitempty"`
	DetectedPort        int                      `json:"detected_port,omitempty"`
	Domains             []string                 `json:"domains,omitempty"`
	InferredSiteURL     string                   `json:"inferred_site_url,omitempty"`
	InferredLoopbackURL string                   `json:"inferred_loopback_url,omitempty"`
	InferredProxy       string                   `json:"inferred_proxy,omitempty"`
	InferredLogPath    string                   `json:"inferred_log_path,omitempty"`
	InferredConfigPath string                   `json:"inferred_config_path,omitempty"`
	InferredWebRoot    string                   `json:"inferred_web_root,omitempty"`
	TunnelTech         string                   `json:"tunnel_tech,omitempty"`
	SensitivePorts     []int                    `json:"sensitive_ports,omitempty"`
	Confidence         string                   `json:"confidence"` // high, medium
	MatchReasons       []string                 `json:"match_reasons"`
	APIStatusVersion   string                   `json:"api_status_version,omitempty"`
	SystemName         string                   `json:"system_name,omitempty"`
	DiscoveredAt       time.Time                `json:"discovered_at"`
}

// HostBlackhole443Result records Outside-In no-SNI and random-SNI probes against a host's :443 port.
type HostBlackhole443Result struct {
	Checked            bool       `json:"checked"`
	TargetIP           string     `json:"target_ip,omitempty"`
	Port443Open        bool       `json:"port_443_open"`
	NoSNILeaked        bool       `json:"no_sni_leaked"`
	RandomSNILeaked    bool       `json:"random_sni_leaked"`
	LeakedSANs         []string   `json:"leaked_sans,omitempty"`
	LeakedRedirect     string     `json:"leaked_redirect,omitempty"`
	LeakedServerHeader string     `json:"leaked_server_header,omitempty"`
	Vantage            string     `json:"vantage,omitempty"` // local, proxy, remote:<server_name>
	ListenerProcess    string     `json:"listener_process,omitempty"`
	PolicyExempted     bool       `json:"policy_exempted,omitempty"`
	Status             string     `json:"status"` // protected, leaked, closed, error, unchecked
	Detail             string     `json:"detail,omitempty"`
	CheckedAt          *time.Time `json:"checked_at,omitempty"`
}

// NetworkBoundaryEntry reconciles ss listening × host firewall × Docker NAT × public TCP reachability.
type NetworkBoundaryEntry struct {
	Proto              string `json:"proto"`
	Port               int    `json:"port"`
	BindAddr           string `json:"bind_addr"`
	Process            string `json:"process,omitempty"`
	PID                int    `json:"pid,omitempty"`
	ServiceLabel       string `json:"service_label,omitempty"`
	Listening          bool   `json:"listening"`
	FirewallBackend    string `json:"firewall_backend,omitempty"`
	FirewallAllows     string `json:"firewall_allows"` // allow, restricted, deny, unknown
	DockerNATExposed   bool   `json:"docker_nat_exposed"`
	DockerContainer    string `json:"docker_container,omitempty"`
	PublicReachable    string `json:"public_reachable"` // open, closed, unchecked
	PublicProbeVantage    string `json:"public_probe_vantage,omitempty"`
	ExpectedAllowed       bool   `json:"expected_allowed"`
	ExpectedAllowedSource string `json:"expected_allowed_source,omitempty"` // default, asset, host_policy
	BypassFirewall        bool   `json:"bypass_firewall"`
	ConfigPortMismatch bool   `json:"config_port_mismatch,omitempty"`
	RiskLevel          string `json:"risk_level"` // safe, warning, critical
	Summary            string `json:"summary,omitempty"`
}

// LocalListenerItem describes a localhost/internal high-risk listener relevant to same-host SSRF.
type LocalListenerItem struct {
	Port          int    `json:"port"`
	BindAddr      string `json:"bind_addr"`
	Process       string `json:"process,omitempty"`
	Category      string `json:"category"` // database, tunnel, dashboard, docker_api, internal_admin
	ServiceLabel  string `json:"service_label"`
	PublicExposed bool   `json:"public_exposed"`
	Exempted      bool   `json:"exempted,omitempty"`
	ExemptReason  string `json:"exempt_reason,omitempty"`
}

// HostSSRFRiskMatrix evaluates co-location risk between public Web/CMS/AI entrypoints and local jump targets.
type HostSSRFRiskMatrix struct {
	HasPublicWebExposure   bool                `json:"has_public_web_exposure"`
	PublicWebIndicators    []string            `json:"public_web_indicators,omitempty"`
	LocalHighRiskListeners []LocalListenerItem `json:"local_high_risk_listeners,omitempty"`
	HasTunnelServer        bool                `json:"has_tunnel_server"`
	MetadataV1Suspected    bool                `json:"metadata_v1_suspected,omitempty"`
	RiskLevel              string              `json:"risk_level"` // safe, warning, critical
	PolicyExempted         bool                `json:"policy_exempted,omitempty"`
	ExemptReason           string              `json:"exempt_reason,omitempty"`
	Summary                string              `json:"summary,omitempty"`
}

// PrivilegeInversionFinding flags a UID=0 process whose binary, config file, or parent dir is writable/readable by low-priv users.
type PrivilegeInversionFinding struct {
	PID               int    `json:"pid"`
	Process           string `json:"process"`
	PathKind          string `json:"path_kind"` // exe, config, parent_dir
	Path              string `json:"path"`
	Owner             string `json:"owner"`
	Mode              string `json:"mode"`
	WritableByNonRoot bool   `json:"writable_by_non_root"`
	ReadableByOther   bool   `json:"readable_by_other"`
	Severity          string `json:"severity"` // warning, critical
	Detail            string `json:"detail"`
}

// SSHDEffectivePosture captures runtime-effective sshd -T authentication directives.
type SSHDEffectivePosture struct {
	Checked              bool     `json:"checked"`
	PasswordAuth         string   `json:"password_auth,omitempty"`
	KbdInteractiveAuth   string   `json:"kbd_interactive_auth,omitempty"`
	PermitRootLogin      string   `json:"permit_root_login,omitempty"`
	PermitEmptyPasswords string   `json:"permit_empty_passwords,omitempty"`
	WeakFindings         []string `json:"weak_findings,omitempty"`
	ExemptedFindings     []string `json:"exempted_findings,omitempty"`
	PolicyExempted       bool     `json:"policy_exempted,omitempty"`
}

// ContainerSecurityFinding captures privilege and resource-limit risks of a running container.
type ContainerSecurityFinding struct {
	ContainerID       string   `json:"container_id,omitempty"`
	Name              string   `json:"name"`
	Image             string   `json:"image,omitempty"`
	Privileged        bool     `json:"privileged"`
	DockerSockMounted bool     `json:"docker_sock_mounted"`
	HostNetwork       bool     `json:"host_network"`
	HostPID           bool     `json:"host_pid"`
	RunsAsRoot        bool     `json:"runs_as_root"`
	NoMemLimit        bool     `json:"no_mem_limit"`
	NoPIDLimit        bool     `json:"no_pid_limit"`
	Issues            []string `json:"issues"`
	ExemptedIssues    []string `json:"exempted_issues,omitempty"`
	PolicyExempted    bool     `json:"policy_exempted,omitempty"`
	Severity          string   `json:"severity"` // exempted, warning, critical
}

// SystemdSandboxFinding captures non-privileged daemons running as root or lacking systemd sandboxing.
type SystemdSandboxFinding struct {
	Unit               string   `json:"unit"`
	User               string   `json:"user"`
	Port               int      `json:"port,omitempty"`
	MissingProtections []string `json:"missing_protections"`
	Detail             string   `json:"detail"`
}

// HostComponentFingerprint records an installed software version and active module/feature list collected read-only from a host.
type HostComponentFingerprint struct {
	ComponentID      string   `json:"component_id"` // linux-kernel, openssh, openssl, nginx, caddy, traefik, docker, mysql, postgresql, redis, frp, tailscale, wordpress
	Name             string   `json:"name"`
	UpstreamVersion  string   `json:"upstream_version,omitempty"`
	DistroID         string   `json:"distro_id,omitempty"`      // debian, ubuntu, alpine, rhel, centos, rocky, almalinux
	DistroVersion    string   `json:"distro_version,omitempty"` // 22.04, 12, etc.
	DistroPackage    string   `json:"distro_package,omitempty"` // e.g. openssh-server, nginx, openssl
	DistroPkgVersion string   `json:"distro_pkg_version,omitempty"`
	LoadedModules    []string `json:"loaded_modules,omitempty"`
	Source           string   `json:"source,omitempty"` // binary, dpkg, rpm, container
}

// HostEgressAudit captures Cloud IMDSv1 exposure and outbound egress filtering checks against loopback/RFC1918/metadata IPs.
type HostEgressAudit struct {
	Checked          bool     `json:"checked"`
	IMDSv1Checked    bool     `json:"imds_v1_checked,omitempty"`
	IMDSv1Exposed    bool     `json:"imds_v1_exposed,omitempty"`
	IMDSStatusCode   int      `json:"imds_status_code,omitempty"`
	BlocksLoopback   bool     `json:"blocks_loopback,omitempty"`
	BlocksPrivateNet bool     `json:"blocks_private_net,omitempty"`
	BlocksMetadata   bool     `json:"blocks_metadata,omitempty"`
	EgressRulesFound []string `json:"egress_rules_found,omitempty"`
	Issues           []string `json:"issues,omitempty"`
	PolicyExempted   bool     `json:"policy_exempted,omitempty"`
	ExemptReason     string   `json:"exempt_reason,omitempty"`
}

// HostTunnelMeshSummary summarizes FRP/Tailscale/WireGuard posture and Linux policy routing observed directly on a host.
type HostTunnelMeshSummary struct {
	FRPProcesses         []string `json:"frp_processes,omitempty"`
	FRPIssues            []string `json:"frp_issues,omitempty"`
	TailscaleInstalled   bool     `json:"tailscale_installed,omitempty"`
	TailscaleRunning     bool     `json:"tailscale_running,omitempty"`
	AdvertisedSubnets    []string `json:"advertised_subnets,omitempty"`
	ExitNodeAdvertised   bool     `json:"exit_node_advertised,omitempty"`
	IPForwardEnabled     bool     `json:"ip_forward_enabled,omitempty"`
	WireGuardInterfaces  []string `json:"wireguard_interfaces,omitempty"`
	WireGuardBroadPeers  []string `json:"wireguard_broad_peers,omitempty"`
	PolicyRouteAnomalies []string `json:"policy_route_anomalies,omitempty"`
	DockerBridgeSubnets  []string `json:"docker_bridge_subnets,omitempty"`
	RouteAnomalies       []string `json:"route_anomalies,omitempty"`
}

// WebrootIOCFinding flags residual backups or recently modified executable scripts in a webroot.
type WebrootIOCFinding struct {
	Path     string `json:"path"`
	Kind     string `json:"kind"` // backup_residue, recent_script, upload_exec
	Detail   string `json:"detail"`
	Severity string `json:"severity"` // warning, critical
}

// HostDefenseSnapshot stores the latest host-level defense-in-depth audit for a managed server.
type HostDefenseSnapshot struct {
	ServerID            string                      `json:"server_id"`
	ServerName          string                      `json:"server_name"`
	ServerHost          string                      `json:"server_host"`
	CollectedAt         time.Time                   `json:"collected_at"`
	DurationMs          int64                       `json:"duration_ms"`
	Reachable           bool                        `json:"reachable"`
	IsPrivateHost       bool                        `json:"is_private_host,omitempty"`
	SkippedHeavy        bool                        `json:"skipped_heavy,omitempty"`
	DefenseScore        int                         `json:"defense_score"` // 0..100
	RiskLevel           BusinessThreatLevel         `json:"risk_level"`
	Blackhole443        HostBlackhole443Result      `json:"blackhole_443"`
	NetworkBoundary     []NetworkBoundaryEntry      `json:"network_boundary,omitempty"`
	SSRFRisk            HostSSRFRiskMatrix          `json:"ssrf_risk"`
	PrivilegeInversions []PrivilegeInversionFinding `json:"privilege_inversions,omitempty"`
	SSHDPosture         SSHDEffectivePosture        `json:"sshd_posture"`
	ContainerRisks      []ContainerSecurityFinding  `json:"container_risks,omitempty"`
	SystemdSandboxRisks []SystemdSandboxFinding     `json:"systemd_sandbox_risks,omitempty"`
	TunnelMesh          HostTunnelMeshSummary       `json:"tunnel_mesh"`
	EgressAudit         HostEgressAudit             `json:"egress_audit"`
	OSDistroID          string                      `json:"os_distro_id,omitempty"`
	OSDistroVersion     string                      `json:"os_distro_version,omitempty"`
	Components          []HostComponentFingerprint  `json:"components,omitempty"`
	WebrootFindings     []WebrootIOCFinding         `json:"webroot_findings,omitempty"`
	ExemptedRules       []string                    `json:"exempted_rules,omitempty"`
	ActiveIssueCount    int                         `json:"active_issue_count"`
	CriticalCount       int                         `json:"critical_count"`
	WarningCount        int                         `json:"warning_count"`
	Error               string                      `json:"error,omitempty"`
}

// OriginDirectResult records whether a CDN-fronted domain's origin IP directly serves content via Host header.
type OriginDirectResult struct {
	Checked      bool   `json:"checked"`
	OriginIP     string `json:"origin_ip,omitempty"`
	Domain       string `json:"domain,omitempty"`
	DirectBypass bool   `json:"direct_bypass"`
	StatusCode   int    `json:"status_code,omitempty"`
	Vantage      string `json:"vantage,omitempty"`
	Detail       string `json:"detail,omitempty"`
}

// BusinessSiteProbeStatus extends external HTTP/HTTPS probing with TLS protocol/0-RTT/SAN/CDN/HTTP80 checks.
type BusinessSiteProbeStatus struct {
	Configured          bool                `json:"configured"`
	URL                 string              `json:"url,omitempty"`
	Reachable           bool                `json:"reachable"`
	StatusCode          int                 `json:"status_code"`
	LatencyMs           int64               `json:"latency_ms"`
	TLSEnabled          bool                `json:"tls_enabled"`
	TLSValid            bool                `json:"tls_valid"`
	TLSVersion          string              `json:"tls_version,omitempty"`
	CipherSuite         string              `json:"cipher_suite,omitempty"`
	WeakTLSDetected     bool                `json:"weak_tls_detected,omitempty"`
	WeakTLSDetail       string              `json:"weak_tls_detail,omitempty"`
	EarlyData0RTT       bool                `json:"early_data_0rtt,omitempty"`
	TLSExpiryAt         *time.Time          `json:"tls_expiry_at,omitempty"`
	TLSDaysLeft         int                 `json:"tls_days_left"`
	TLSIssuer           string              `json:"tls_issuer,omitempty"`
	CertSANs            []string            `json:"cert_sans,omitempty"`
	CertSANCrossGroup   []string            `json:"cert_san_cross_group,omitempty"`
	HTTP80CleartextOpen bool                `json:"http_80_cleartext_open,omitempty"`
	APIStatusOK         bool                `json:"api_status_ok"`
	APIVersion          string              `json:"api_version,omitempty"`
	SystemName          string              `json:"system_name,omitempty"`
	HomepageOK          bool                `json:"homepage_ok"`
	StackTraceLeaked    bool                `json:"stack_trace_leaked,omitempty"`
	ServerFingerprint   string              `json:"server_fingerprint,omitempty"`
	OriginDirect        *OriginDirectResult `json:"origin_direct,omitempty"`
	Error               string              `json:"error,omitempty"`
	CheckedAt           *time.Time          `json:"checked_at,omitempty"`
}

// ActiveMutationProbeResult records one harmless black-box mutation or sensitive-path check result.
type ActiveMutationProbeResult struct {
	Kind       string `json:"kind"` // case_bypass, double_slash, dot_segment, url_encoded, xff_spoof, sensitive_path, xmlrpc
	Target     string `json:"target"`
	StatusCode int    `json:"status_code"`
	Bypassed   bool   `json:"bypassed"`
	Detail     string `json:"detail"`
}

// TrustedProxyAudit reconciles app TRUSTED_PROXIES env vars (strictly non-secret CIDR/IP tokens) against reverse proxy / Docker bridge hops.
type TrustedProxyAudit struct {
	Checked             bool     `json:"checked"`
	EnvVarName          string   `json:"env_var_name,omitempty"`
	ConfiguredValues    []string `json:"configured_values,omitempty"`
	DockerBridgeSubnets []string `json:"docker_bridge_subnets,omitempty"`
	WildcardRisk        bool     `json:"wildcard_risk,omitempty"`
	MissingWhenProxied  bool     `json:"missing_when_proxied,omitempty"`
	SubnetMismatch      bool     `json:"subnet_mismatch,omitempty"`
	Issues              []string `json:"issues,omitempty"`
}

// GatewayAuditResult summarizes white-box reverse proxy config analysis and optional black-box mutation tests.
type GatewayAuditResult struct {
	Checked                   bool                        `json:"checked"`
	ProxyType                 string                      `json:"proxy_type,omitempty"`
	ConfigParsed              bool                        `json:"config_parsed"`
	SlicedByDomain            bool                        `json:"sliced_by_domain,omitempty"`
	MatchedServerNames        []string                    `json:"matched_server_names,omitempty"`
	Missing443Blackhole       bool                        `json:"missing_443_blackhole,omitempty"`
	WeakTLSConfig             []string                    `json:"weak_tls_config,omitempty"`
	EarlyDataEnabled          bool                        `json:"early_data_enabled,omitempty"`
	XFFAppendRisk             bool                        `json:"xff_append_risk,omitempty"`
	UploadExecRisk            bool                        `json:"upload_exec_risk,omitempty"`
	SensitivePathsUnblocked   []string                    `json:"sensitive_paths_unblocked,omitempty"`
	CaseInsensitiveBypassRisk []string                    `json:"case_insensitive_bypass_risk,omitempty"`
	BaotaOverwriteRisk        []string                    `json:"baota_overwrite_risk,omitempty"`
	RateLimitDetected         bool                        `json:"rate_limit_detected,omitempty"`
	TrustedProxyAudit         *TrustedProxyAudit          `json:"trusted_proxy_audit,omitempty"`
	ActiveMutationResults     []ActiveMutationProbeResult `json:"active_mutation_results,omitempty"`
	Issues                    []string                    `json:"issues,omitempty"`
	Summary                   string                      `json:"summary,omitempty"`
}

// TunnelAuditResult summarizes cross-node FRP / Tailscale / WireGuard tunnel security posture.
type TunnelAuditResult struct {
	Checked                bool     `json:"checked"`
	Tech                   string   `json:"tech,omitempty"`
	ConfigPath             string   `json:"config_path,omitempty"`
	ConfigFormat           string   `json:"config_format,omitempty"` // toml, ini, mixed
	MixedSyntaxDetected    bool     `json:"mixed_syntax_detected,omitempty"`
	DeclaredControlPort    int      `json:"declared_control_port,omitempty"`
	ActualControlPorts     []int    `json:"actual_control_ports,omitempty"`
	ConfigRuntimePortDrift bool     `json:"config_runtime_port_drift,omitempty"`
	ForceTLS               *bool    `json:"force_tls,omitempty"`
	PerProxyEncryption     *bool    `json:"per_proxy_encryption,omitempty"`
	DefaultControlPort     bool     `json:"default_control_port,omitempty"`
	AllowPortsConfigured   bool     `json:"allow_ports_configured,omitempty"`
	AllowPortsValue        string   `json:"allow_ports_value,omitempty"`
	DashboardExposed       bool     `json:"dashboard_exposed,omitempty"`
	DeadTargets            []string `json:"dead_targets,omitempty"`
	NonTLSProbeHits        int      `json:"non_tls_probe_hits,omitempty"`
	MeshSubnetRoutes       []string `json:"mesh_subnet_routes,omitempty"`
	MeshExitNode           bool     `json:"mesh_exit_node,omitempty"`
	MeshIPForward          bool     `json:"mesh_ip_forward,omitempty"`
	WireGuardInterfaces    []string `json:"wireguard_interfaces,omitempty"`
	WireGuardBroadPeers    []string `json:"wireguard_broad_peers,omitempty"`
	PolicyRouteAnomalies   []string `json:"policy_route_anomalies,omitempty"`
	PeerNodesChecked       []string `json:"peer_nodes_checked,omitempty"`
	Issues                 []string `json:"issues,omitempty"`
}

// CMSPluginInfo records a discovered CMS plugin slug and its extracted version string.
type CMSPluginInfo struct {
	Name    string `json:"name"`
	Version string `json:"version,omitempty"`
}

// CMSAuditResult summarizes CMS/WordPress plugins, versions, xmlrpc, webroot backup residue, and script IOCs.
type CMSAuditResult struct {
	Checked               bool            `json:"checked"`
	CMSType               string          `json:"cms_type,omitempty"`
	CoreVersion           string          `json:"core_version,omitempty"`
	WebRoot               string          `json:"web_root,omitempty"`
	PluginCount           int             `json:"plugin_count"`
	Plugins               []string        `json:"plugins,omitempty"`
	PluginVersions        []CMSPluginInfo `json:"plugin_versions,omitempty"`
	XMLRPCExposed         bool            `json:"xmlrpc_exposed,omitempty"`
	RestUsersExposed      bool            `json:"rest_users_exposed,omitempty"`
	BackupResidues        []string        `json:"backup_residues,omitempty"`
	RecentModifiedScripts []string        `json:"recent_modified_scripts,omitempty"`
	UploadDirExecRisk     bool            `json:"upload_dir_exec_risk,omitempty"`
	Issues                []string        `json:"issues,omitempty"`
}

// PrivateAdminAuditResult evaluates exposure and authentication hardening of a private management plane.
type PrivateAdminAuditResult struct {
	Checked             bool     `json:"checked"`
	PublicExposed       bool     `json:"public_exposed"`
	ControlsDeclared    []string `json:"controls_declared,omitempty"`
	DetectedControls    []string `json:"detected_controls,omitempty"`
	RateLimitConfigured bool     `json:"rate_limit_configured,omitempty"`
	MissingHardening    []string `json:"missing_hardening,omitempty"`
	RiskSummary         string   `json:"risk_summary,omitempty"`
}

// RetiredTargetCheck records the liveness status of a single retired target on the no-resurrection watchlist.
type RetiredTargetCheck struct {
	Target      string `json:"target"`
	DNSAlive    bool   `json:"dns_alive,omitempty"`
	HTTPAlive   bool   `json:"http_alive,omitempty"`
	TCPAlive    bool   `json:"tcp_alive,omitempty"`
	HostListen  bool   `json:"host_listen,omitempty"`
	Resurrected bool   `json:"resurrected"`
	Detail      string `json:"detail,omitempty"`
}

// RetiredAssetAuditResult summarizes the no-resurrection check across all targets of a retired business asset.
type RetiredAssetAuditResult struct {
	Checked          bool                 `json:"checked"`
	ResurrectedCount int                  `json:"resurrected_count"`
	Targets          []RetiredTargetCheck `json:"targets,omitempty"`
}

// BusinessAssetSnapshot holds comprehensive runtime + defense-in-depth telemetry for one business asset.
type BusinessAssetSnapshot struct {
	AssetID            string                   `json:"asset_id"`
	AssetName          string                   `json:"asset_name"`
	Kind               BusinessKind             `json:"kind"`
	SensitivityGroup   BusinessSensitivityGroup `json:"sensitivity_group"`
	ServerID           string                   `json:"server_id,omitempty"`
	ServerName         string                   `json:"server_name,omitempty"`
	ServerHost         string                   `json:"server_host,omitempty"`
	CollectedAt        time.Time                `json:"collected_at"`
	PostureCollectedAt *time.Time               `json:"posture_collected_at,omitempty"`
	ActiveProbeAt      *time.Time               `json:"active_probe_at,omitempty"`
	CollectDurationMs  int64                    `json:"collect_duration_ms"`
	ThreatLevel        BusinessThreatLevel      `json:"threat_level"`
	ThreatScore        int                      `json:"threat_score"`  // 0 (safe) .. 100 (critical)
	DefenseScore       int                      `json:"defense_score"` // 100 (hardened) .. 0 (critical)
	FaultDomain        BusinessFaultDomain      `json:"fault_domain"`
	FaultSummary       string                   `json:"fault_summary"`
	Container          NewAPIContainerStatus    `json:"container"`
	Site               BusinessSiteProbeStatus  `json:"site"`
	Loopback           NewAPILoopbackStatus     `json:"loopback"`
	GatewayAudit       *GatewayAuditResult      `json:"gateway_audit,omitempty"`
	TunnelAudit        *TunnelAuditResult       `json:"tunnel_audit,omitempty"`
	CMSAudit           *CMSAuditResult          `json:"cms_audit,omitempty"`
	AdminAudit         *PrivateAdminAuditResult `json:"admin_audit,omitempty"`
	RetiredAudit       *RetiredAssetAuditResult `json:"retired_audit,omitempty"`
	LogSourceUsed      string                   `json:"log_source_used,omitempty"`
	ResolvedLogPath    string                   `json:"resolved_log_path,omitempty"`
	LinesScanned       int                      `json:"lines_scanned"`
	WindowRequests     int                      `json:"window_requests"`
	Window4xx          int                      `json:"window_4xx"`
	Window5xx          int                      `json:"window_5xx"`
	Window429          int                      `json:"window_429"`
	WindowAttackHits   int                      `json:"window_attack_hits"`
	WindowLoginFail    int                      `json:"window_login_fail"`
	WindowAPIKeyFail   int                      `json:"window_api_key_fail"`
	WindowScanHits     int                      `json:"window_scan_hits"`
	WindowPortAttempts int                      `json:"window_port_attempts"`
	ActiveEventCount   int                      `json:"active_event_count"`
	TopAttackers       []NewAPIAttackerStat     `json:"top_attackers,omitempty"`
	TopTargets         []NewAPITargetHit        `json:"top_targets,omitempty"`
	SensitivePorts     []NewAPIPortExposure     `json:"sensitive_ports,omitempty"`
	NewAPIBusiness     NewAPIBusinessTelemetry  `json:"newapi_business"`
	LoadSheddingActive bool                     `json:"load_shedding_active"`
	LoadSheddingReason string                   `json:"load_shedding_reason,omitempty"`
	HostCPUPercent     float64                  `json:"host_cpu_percent,omitempty"`
	Error              string                   `json:"error,omitempty"`
}

// BusinessSamplePoint is a compact time-series sample for business latency, availability, and attack trend charts.
type BusinessSamplePoint struct {
	Timestamp     time.Time `json:"ts"`
	SiteOK        bool      `json:"site_ok"`
	RuntimeOK     bool      `json:"rt_ok"`
	SiteLatencyMs int64     `json:"site_ms"`
	LoopLatencyMs int64     `json:"loop_ms,omitempty"`
	Requests      int       `json:"req"`
	AttackHits    int       `json:"atk"`
	Status4xx     int       `json:"s4xx,omitempty"`
	Status5xx     int       `json:"s5xx,omitempty"`
	Status429     int       `json:"s429,omitempty"`
	PortAttempts  int       `json:"port_try,omitempty"`
	ThreatScore   int       `json:"threat"`
	DefenseScore  int       `json:"defense"`
}

// AttackChainStep represents one link in a synthesized cross-layer attack chain.
type AttackChainStep struct {
	Stage      string `json:"stage"` // recon, bypass, pivot, privesc, impact
	Layer      string `json:"layer"` // outside_in, gateway, application, host, network
	Title      string `json:"title"`
	Evidence   string `json:"evidence"`
	SourceRule string `json:"source_rule,omitempty"`
}

// AttackChainFinding synthesizes multiple cross-layer weaknesses into an actionable attack path and choke point.
type AttackChainFinding struct {
	ID               string            `json:"id"`
	ChainType        string            `json:"chain_type"` // osint_ssrf_intranet, web_priv_inversion_root, gateway_bypass_admin, origin_leak_waf_bypass, docker_bypass_db_exposure
	Title            string            `json:"title"`
	Severity         AlertSeverity     `json:"severity"`
	Confidence       string            `json:"confidence"` // high, medium
	BlastRadius      string            `json:"blast_radius"`
	ChokePoint       string            `json:"choke_point"`
	RemediationSteps []string          `json:"remediation_steps"`
	ServerIDs        []string          `json:"server_ids,omitempty"`
	ServerNames      []string          `json:"server_names,omitempty"`
	AssetIDs         []string          `json:"asset_ids,omitempty"`
	AssetNames       []string          `json:"asset_names,omitempty"`
	Steps            []AttackChainStep `json:"steps"`
	DetectedAt       time.Time         `json:"detected_at"`
	UpdatedAt        time.Time         `json:"updated_at"`
}

// BusinessSecurityEvent represents a concrete detected security risk, attack, outage, or attack-chain incident.
type BusinessSecurityEvent struct {
	ID               string                   `json:"id"`
	DedupKey         string                   `json:"dedup_key"`
	Scope            string                   `json:"scope"` // business, host, attack_chain
	Layer            string                   `json:"layer"` // outside_in, inside_out, cross_layer
	AssetID          string                   `json:"asset_id,omitempty"`
	AssetName        string                   `json:"asset_name,omitempty"`
	AssetKind        BusinessKind             `json:"asset_kind,omitempty"`
	SensitivityGroup BusinessSensitivityGroup `json:"sensitivity_group,omitempty"`
	ServerID         string                   `json:"server_id,omitempty"`
	ServerName       string                   `json:"server_name,omitempty"`
	Category         string                   `json:"category"`
	RuleKind         string                   `json:"rule_kind"`
	RuleName         string                   `json:"rule_name"`
	Severity         AlertSeverity            `json:"severity"`
	Status           AlertStatus              `json:"status"` // firing, acknowledged, resolved
	Title            string                   `json:"title"`
	Summary          string                   `json:"summary"`
	MetricText       string                   `json:"metric_text,omitempty"`
	ThresholdText    string                   `json:"threshold_text,omitempty"`
	DataSource       string                   `json:"data_source"`
	ChokePoint       string                   `json:"choke_point,omitempty"`
	RemediationHint  string                   `json:"remediation_hint,omitempty"`
	SourceIPs        []string                 `json:"source_ips,omitempty"`
	IPGeos           map[string]IPGeoInfo     `json:"ip_geos,omitempty"`
	TargetPaths      []string                 `json:"target_paths,omitempty"`
	TargetPorts      []int                    `json:"target_ports,omitempty"`
	HitCount         int                      `json:"hit_count"`
	EvidenceSamples  []string                 `json:"evidence_samples,omitempty"` // strictly secret-redacted
	FirstSeenAt      time.Time                `json:"first_seen_at"`
	LastSeenAt       time.Time                `json:"last_seen_at"`
	AcknowledgedAt   *time.Time               `json:"acknowledged_at,omitempty"`
	ResolvedAt       *time.Time               `json:"resolved_at,omitempty"`
}

// BusinessBackupTarget configures a monitored data backup job/directory on a managed server or dedicated backup node.
type BusinessBackupTarget struct {
	ID                 string     `json:"id"`
	Name               string     `json:"name"`
	Enabled            bool       `json:"enabled"`
	ServerID           string     `json:"server_id"`
	AssetID            string     `json:"asset_id,omitempty"` // Optional linkage to a specific BusinessAsset
	BackupDir          string     `json:"backup_dir"`
	FilePattern        string     `json:"file_pattern,omitempty"`          // Glob pattern e.g. *.sql.gz, *.tar.gz (default *)
	MaxAgeHours        int        `json:"max_age_hours,omitempty"`         // Max allowed age in hours (default 24)
	MinSizeBytes       int64      `json:"min_size_bytes,omitempty"`        // Optional minimum expected size
	MaxSizeDropPercent int        `json:"max_size_drop_percent,omitempty"` // Max allowed drop vs historical mean (default 50)
	VerifyIntegrity    bool       `json:"verify_integrity"`                // Run bounded archive readability + sha256 prefix check
	DrillIntervalDays  int        `json:"drill_interval_days,omitempty"`   // Optional restore drill reminder interval (days)
	LastDrillAt        *time.Time `json:"last_drill_at,omitempty"`
	LastDrillNote      string     `json:"last_drill_note,omitempty"`
	DBEngine           string     `json:"db_engine,omitempty"`         // "", "mysql", "postgres"
	DBBackupUser       string     `json:"db_backup_user,omitempty"`    // Optional backup DB account to verify read-only privileges via local socket/peer
	DBContainerName    string     `json:"db_container_name,omitempty"` // Optional container running the DB for read-only grant audit
	Notes              string     `json:"notes,omitempty"`
	CreatedAt          time.Time  `json:"created_at"`
	UpdatedAt          time.Time  `json:"updated_at"`
}

// BackupTargetSnapshot stores the latest read-only backup resilience inspection telemetry for one target.
type BackupTargetSnapshot struct {
	TargetID          string     `json:"target_id"`
	TargetName        string     `json:"target_name"`
	ServerID          string     `json:"server_id"`
	ServerName        string     `json:"server_name,omitempty"`
	AssetID           string     `json:"asset_id,omitempty"`
	AssetName         string     `json:"asset_name,omitempty"`
	CollectedAt       time.Time  `json:"collected_at"`
	DurationMs        int64      `json:"duration_ms"`
	Status            string     `json:"status"` // healthy, warning, critical, error
	LatestFilePath    string     `json:"latest_file_path,omitempty"`
	LatestFileSize    int64      `json:"latest_file_size"`
	LatestFileMtime   *time.Time `json:"latest_file_mtime,omitempty"`
	AgeHours          float64    `json:"age_hours"`
	SHA256Prefix      string     `json:"sha256_prefix,omitempty"`
	IntegrityChecked  bool       `json:"integrity_checked,omitempty"`
	IntegrityOK       bool       `json:"integrity_ok,omitempty"`
	IntegrityDetail   string     `json:"integrity_detail,omitempty"`
	AvgHistoricalSize int64      `json:"avg_historical_size,omitempty"`
	SizeDropPercent   float64    `json:"size_drop_percent,omitempty"`
	HistoricalSizes   []int64    `json:"historical_sizes,omitempty"`
	InsideWebroot     bool       `json:"inside_webroot,omitempty"`
	DrillOverdue      bool       `json:"drill_overdue,omitempty"`
	DaysSinceDrill    int        `json:"days_since_drill,omitempty"`
	DBReadOnlyChecked bool       `json:"db_readonly_checked,omitempty"`
	DBReadOnlyOK      bool       `json:"db_readonly_ok,omitempty"`
	DBPrivilegeIssues []string   `json:"db_privilege_issues,omitempty"`
	Issues            []string   `json:"issues,omitempty"`
	Error             string     `json:"error,omitempty"`
}

// CTCertRecord captures a certificate transparency entry relevant to shadow subdomain or sudden-issuance monitoring.
type CTCertRecord struct {
	CommonName     string    `json:"common_name"`
	DNSNames       []string  `json:"dns_names,omitempty"`
	Issuer         string    `json:"issuer,omitempty"`
	NotBefore      time.Time `json:"not_before"`
	NotAfter       time.Time `json:"not_after"`
	RecentlyIssued bool      `json:"recently_issued,omitempty"`
}

// CTDomainSnapshot stores the latest low-frequency CT log scan for one registered apex domain.
type CTDomainSnapshot struct {
	ApexDomain       string         `json:"apex_domain"`
	CheckedAt        time.Time      `json:"checked_at"`
	TotalCertsSeen   int            `json:"total_certs_seen"`
	ShadowSubdomains []string       `json:"shadow_subdomains,omitempty"`
	RecentCerts      []CTCertRecord `json:"recent_certs,omitempty"`
	Error            string         `json:"error,omitempty"`
}

// DualVerificationCheckItem represents one positive (business liveness) or negative (security fix) assertion.
type DualVerificationCheckItem struct {
	Direction   string `json:"direction"` // "positive" or "negative"
	Kind        string `json:"kind"`
	Target      string `json:"target"`
	Title       string `json:"title"`
	Passed      bool   `json:"passed"`
	Skipped     bool   `json:"skipped,omitempty"`
	BeforeState string `json:"before_state,omitempty"`
	AfterState  string `json:"after_state,omitempty"`
	Detail      string `json:"detail,omitempty"`
	DurationMs  int64  `json:"duration_ms,omitempty"`
}

// DualVerificationReport captures a structured before-vs-after positive & negative verification run.
type DualVerificationReport struct {
	ID                   string                      `json:"id"`
	TriggerSource        string                      `json:"trigger_source"` // manual_business, manual_event, manual_chain, approval_auto, approval_manual, mcp
	ApprovalID           string                      `json:"approval_id,omitempty"`
	AssetIDs             []string                    `json:"asset_ids,omitempty"`
	ServerIDs            []string                    `json:"server_ids,omitempty"`
	EventIDs             []string                    `json:"event_ids,omitempty"`
	ChainIDs             []string                    `json:"chain_ids,omitempty"`
	Status               string                      `json:"status"` // "passed", "failed", "partial"
	PositivePassed       bool                        `json:"positive_passed"`
	NegativePassed       bool                        `json:"negative_passed"`
	PositiveChecks       []DualVerificationCheckItem `json:"positive_checks"`
	NegativeChecks       []DualVerificationCheckItem `json:"negative_checks"`
	BeforeSummary        string                      `json:"before_summary,omitempty"`
	AfterSummary         string                      `json:"after_summary,omitempty"`
	AutoResolveRequested bool                        `json:"auto_resolve_requested,omitempty"`
	AutoResolvedEvents   []string                    `json:"auto_resolved_events,omitempty"`
	StartedAt            time.Time                   `json:"started_at"`
	CompletedAt          time.Time                   `json:"completed_at"`
	DurationMs           int64                       `json:"duration_ms"`
	Error                string                      `json:"error,omitempty"`
}

// PreFlightCheckItem describes one read-only security gate verification assertion before release.
type PreFlightCheckItem struct {
	Category    string `json:"category"`
	RuleKind    string `json:"rule_kind"`
	Target      string `json:"target"`
	Title       string `json:"title"`
	Status      string `json:"status"` // "pass", "warn", "fail"
	Severity    string `json:"severity,omitempty"`
	Detail      string `json:"detail,omitempty"`
	Remediation string `json:"remediation,omitempty"`
}

// PreFlightGateReport summarizes the pre-release read-only security gate verdict.
type PreFlightGateReport struct {
	Verdict         string               `json:"verdict"` // "pass", "warn", "fail"
	Strict          bool                 `json:"strict"`
	Refreshed       bool                 `json:"refreshed"`
	AssetIDs        []string             `json:"asset_ids,omitempty"`
	ServerIDs       []string             `json:"server_ids,omitempty"`
	PassedCount     int                  `json:"passed_count"`
	WarnCount       int                  `json:"warn_count"`
	FailCount       int                  `json:"fail_count"`
	Checks          []PreFlightCheckItem `json:"checks"`
	BlockingReasons []string             `json:"blocking_reasons,omitempty"`
	CheckedAt       time.Time            `json:"checked_at"`
	DurationMs      int64                `json:"duration_ms"`
}

// BusinessRuntimeState is persisted asynchronously to business_runtime.json without re-encrypting secrets.enc.
type BusinessRuntimeState struct {
	Discoveries        []BusinessDiscoveredCandidate     `json:"discoveries"`
	HostSnapshots      map[string]*HostDefenseSnapshot   `json:"host_snapshots"`
	AssetSnapshots     map[string]*BusinessAssetSnapshot `json:"asset_snapshots"`
	BackupSnapshots    map[string]*BackupTargetSnapshot  `json:"backup_snapshots,omitempty"`
	CTSnapshots        map[string]*CTDomainSnapshot      `json:"ct_snapshots,omitempty"`
	DualVerifications  []DualVerificationReport          `json:"dual_verifications,omitempty"`
	HistoryByAsset     map[string][]BusinessSamplePoint  `json:"history_by_asset"`
	Events             []BusinessSecurityEvent           `json:"events"`
	AttackChains       []AttackChainFinding              `json:"attack_chains"`
	LogCursors         map[string]NewAPILogCursor        `json:"log_cursors,omitempty"`
	LastDiscoveryAt    *time.Time                        `json:"last_discovery_at,omitempty"`
	LastDiscoveryError string                            `json:"last_discovery_error,omitempty"`
	LastPostureSweepAt *time.Time                        `json:"last_posture_sweep_at,omitempty"`
	LastCTScanAt       *time.Time                        `json:"last_ct_scan_at,omitempty"`
	MigratedFromNewAPI bool                              `json:"migrated_from_newapi,omitempty"`
}

// DefaultBusinessRules defines the complete unified deterministic rule policy covering
// defense-in-depth Pillars 1-7 & 9, Cross-Layer Attack Chains, and all 19 legacy NewAPI rules.
func DefaultBusinessRules() []BusinessRule {
	rules := []BusinessRule{
		// --- Pillar 1: Anti-OSINT & Asset Isolation ---
		{
			Kind:        "biz_443_blackhole_missing",
			Category:    "anti_osint",
			Name:        "公网 IP :443 缺失默认黑洞（无/随机 SNI 泄露证书或指纹）",
			Description: "直连服务器公网 IP:443 且不带有效 SNI 时返回业务证书 SAN、301 域名跳转或服务指纹，易被 OSINT 串联全名下业务",
			Enabled:     true,
			StateBased:  true,
		},
		{
			Kind:        "biz_cert_san_cross_group",
			Category:    "anti_osint",
			Name:        "TLS 证书 SAN 跨敏感度分组混签",
			Description: "检测到同一张多域名证书混签了不同敏感度分组的域名（例如核心生产、私有管理面与边缘 CMS 混签）",
			Enabled:     true,
			StateBased:  true,
		},
		{
			Kind:        "biz_cdn_origin_bypass",
			Category:    "anti_osint",
			Name:        "CDN/WAF 源站 IP 可携带 Host 头直连绕过",
			Description: "标记为已接入 CDN/WAF 的业务，直接向源站 IP 发送 Host 请求仍吐出正常业务内容，WAF 防护形同虚设",
			Enabled:     true,
			StateBased:  true,
		},
		{
			Kind:        "biz_retired_resurrected",
			Category:    "anti_osint",
			Name:        "退役与测试资产「禁复活清单」异常存活",
			Description: "已登记下线的域名、端口或旧服务重新出现 DNS 解析、HTTP 响应或主机监听",
			Enabled:     true,
			StateBased:  true,
		},
		{
			Kind:        "biz_ct_shadow_subdomain",
			Category:    "anti_osint",
			Name:        "外部证书透明度（CT）检出影子子域名或异常新签发证书",
			Description: "低频 CT 日志检查发现未登记在业务资产与白名单中的影子子域名或近期异常新签发证书",
			Enabled:     true,
			StateBased:  true,
		},

		// --- Pillar 2: Four-Way Network Boundary Reconciliation ---
		{
			Kind:        "biz_docker_bypass_firewall",
			Category:    "network_boundary",
			Name:        "Docker NAT 规则绕过宿主机防火墙直出公网",
			Description: "宿主机启用了 UFW/firewalld，但容器发布 0.0.0.0 端口并通过 iptables DOCKER 链绕过防火墙对外暴露",
			Enabled:     true,
			StateBased:  true,
		},
		{
			Kind:        "biz_internal_port_public",
			Category:    "network_boundary",
			Name:        "数据库 / 内部高敏端口公网直接暴露",
			Description: "MySQL/PostgreSQL/Redis/MongoDB/Docker API/面板等非公开端口绑定 0.0.0.0 且公网可达或未被防火墙拦截",
			Enabled:     true,
			StateBased:  true,
		},
		{
			Kind:        "biz_fourway_boundary_drift",
			Category:    "network_boundary",
			Name:        "四方网络边界对账不一致（监听/防火墙/公网实测偏差）",
			Description: "进程实际监听、宿主机防火墙规则、白名单声明与公网实测连通性之间出现高危口径偏差",
			Enabled:     true,
			StateBased:  true,
		},

		// --- Pillar 3: Web Gateway, TLS & Parsing Consistency ---
		{
			Kind:        "biz_tls_weak_or_0rtt",
			Category:    "gateway_tls",
			Name:        "弱 TLS 协议/套件或关键站点开启 0-RTT 重放风险",
			Description: "检测到支持 TLS 1.0/1.1、弱加密套件或关键鉴权/核心站点启用 ssl_early_data (0-RTT)",
			Enabled:     true,
			StateBased:  true,
		},
		{
			Kind:        "biz_http_cleartext_open",
			Category:    "gateway_tls",
			Name:        "敏感业务明文 HTTP :80 未强制跳转/拒绝",
			Description: "核心业务或私有管理面通过明文 :80 直接返回内容而非跳转 HTTPS 或阻断",
			Enabled:     true,
			StateBased:  true,
		},
		{
			Kind:        "biz_gateway_bypass_risk",
			Category:    "gateway_tls",
			Name:        "Web 网关解析绕过 / 大小写 / 敏感路径 / 上传目录执行风险",
			Description: "反代配置或可选主动变异探测检出大小写/双斜杠/编码绕过、.git/.env 泄露、上传目录未禁脚本执行或宝塔防覆写规范违规",
			Enabled:     true,
			StateBased:  true,
		},
		{
			Kind:        "biz_gateway_xff_spoof",
			Category:    "gateway_tls",
			Name:        "真实 IP 链可伪造（X-Forwarded-For 未覆写风险）",
			Description: "边缘反代使用 $proxy_add_x_forwarded_for 盲目拼接或接受公网伪造 XFF 头，可绕过 IP 限流与日志溯源",
			Enabled:     true,
			StateBased:  true,
		},
		{
			Kind:        "biz_trusted_proxies_mismatch",
			Category:    "gateway_tls",
			Name:        "后端 TRUSTED_PROXIES 与实际反代 / Docker 网桥不对齐",
			Description: "检测到容器或服务环境变量中 TRUSTED_PROXIES 缺失、配置为全放通通配符（0.0.0.0/0 或 *）或与实际 Docker 网桥/回环跳点不匹配",
			Enabled:     true,
			StateBased:  true,
		},

		// --- Pillar 4: Application Layer & Private Admin Plane ---
		{
			Kind:        "biz_private_admin_exposed",
			Category:    "app_admin",
			Name:        "私有管理面公网暴露且缺乏强防护基线",
			Description: "仅自用或内部运维的管理台暴露公网，且未配置 Zero Trust / mTLS / IP 白名单 / MFA / 限流护栏",
			Enabled:     true,
			StateBased:  true,
		},
		{
			Kind:        "biz_cms_hardening_risk",
			Category:    "app_admin",
			Name:        "CMS / 边缘站点高危入口暴露或插件面过大",
			Description: "检测到 WordPress xmlrpc.php 暴露、未鉴权用户枚举接口或高风险插件/主题冗余",
			Enabled:     true,
			StateBased:  true,
		},
		{
			Kind:        "biz_error_stacktrace_leak",
			Category:    "app_admin",
			Name:        "应用响应泄露内部堆栈 / 调试信息 / 路径指纹",
			Description: "外部拨测检测到响应正文或响应头泄露调试堆栈、内部绝对路径或敏感上游指纹",
			Enabled:     true,
			StateBased:  true,
		},

		// --- Pillar 5: Co-location SSRF Jump-Host Matrix ---
		{
			Kind:        "biz_ssrf_colocation_jump",
			Category:    "ssrf_colocation",
			Name:        "同机共驻潜在本地 SSRF 跳板风险",
			Description: "同一宿主机同时运行面向公网的 Web/CMS/AI 业务与本机监听的数据库/穿透口/未鉴权仪表盘，存在借 SSRF 穿透内网风险",
			Enabled:     true,
			StateBased:  true,
		},
		{
			Kind:        "biz_imdsv1_exposed",
			Category:    "ssrf_colocation",
			Name:        "云主机元数据 IMDSv1 未禁用（SSRF 可直窃 IAM 凭据）",
			Description: "无 Token 请求 169.254.169.254/latest/meta-data/ 返回 200，提示未强制切换 IMDSv2",
			Enabled:     true,
			StateBased:  true,
		},
		{
			Kind:        "biz_egress_unrestricted",
			Category:    "ssrf_colocation",
			Name:        "高危公网 Web/CMS 同机跳板缺少应用出网 Egress 隔离",
			Description: "存在公网 Web/CMS 与同机本地高敏/穿透/元数据跳板面，但宿主机/容器出网未封禁回环、RFC1918 或云元数据段",
			Enabled:     true,
			StateBased:  true,
		},

		// --- Pillar 6: Intranet Tunnel & Virtual Mesh Defense ---
		{
			Kind:        "biz_tunnel_crypto_missing",
			Category:    "tunnel_mesh",
			Name:        "内网穿透未强制 TLS 或缺少端到端加密 / 默认端口",
			Description: "FRP 等穿透服务端未开启 transport.tls.force、客户端代理未启用 useEncryption，或暴露默认控制端口/仪表盘",
			Enabled:     true,
			StateBased:  true,
		},
		{
			Kind:        "biz_tunnel_policy_or_zombie",
			Category:    "tunnel_mesh",
			Name:        "内网穿透缺失端口白名单 / 配置漂移 / 僵尸死代理",
			Description: "穿透服务端未限制 allowPorts、TOML/INI 语法混写致实际监听端口漂移，或存在长期挂起但本地目标已停服的僵尸映射",
			Enabled:     true,
			StateBased:  true,
		},
		{
			Kind:        "biz_mesh_route_drift",
			Category:    "tunnel_mesh",
			Name:        "虚拟组网（Tailscale/Mesh）路由 / Exit Node / ip_forward 异常漂移",
			Description: "检测到未授权发布的 Subnet Route、Exit Node 或异常开启的内核路由转发",
			Enabled:     true,
			StateBased:  true,
		},

		// --- Pillar 7: Host Privilege Boundary & Container Sandbox ---
		{
			Kind:        "biz_privilege_inversion",
			Category:    "host_privilege",
			Name:        "高危权限倒挂（root 进程可执行文件/配置/父目录可被低权读写）",
			Description: "检测到 UID=0 进程加载的程序、配置文件或父目录归属低权用户或存在全局可写/凭据可读权限，极易被秒提 root",
			Enabled:     true,
			StateBased:  true,
		},
		{
			Kind:        "biz_sshd_effective_weak",
			Category:    "host_privilege",
			Name:        "SSH 生效配置（sshd -T）仍允许密码或键盘交互认证",
			Description: "通过 sshd -T 核验最终生效配置，发现仍开启 PasswordAuthentication / KbdInteractiveAuthentication 或 PermitEmptyPasswords",
			Enabled:     true,
			StateBased:  true,
		},
		{
			Kind:        "biz_container_security_baseline",
			Category:    "host_privilege",
			Name:        "容器高危权限或缺乏内存/PID 资源隔离上限",
			Description: "检测到容器启用 --privileged、挂载 docker.sock、使用 hostNetwork/hostPID 或未限制内存/PID 上限",
			Enabled:     true,
			StateBased:  true,
		},
		{
			Kind:        "biz_systemd_sandbox_missing",
			Category:    "host_privilege",
			Name:        "非特权端口守护进程仍以 root 运行或缺少 systemd 沙箱约束",
			Description: "监听端口 >1024 的穿透或应用守护服务以 root 运行且未配置 NoNewPrivileges / ProtectSystem 等沙箱隔离",
			Enabled:     true,
			StateBased:  true,
		},

		// --- Pillar 8/9: Webroot Backup Residue, IOC & Generic Dynamic Attack Awareness ---
		{
			Kind:        "biz_webroot_ioc_or_backup",
			Category:    "ioc_attack",
			Name:        "Web 目录残留备份文件（.sql/.tar.gz/.bak）或近期可疑脚本变更",
			Description: "检测到 Web 公开目录存在数据库/归档备份文件或近期新增/篡改的高危动态脚本（疑似 WebShell）",
			Enabled:     true,
			StateBased:  true,
		},
		{
			Kind:        "biz_site_down",
			Category:    "availability",
			Name:        "业务对外端点不可达或健康检查异常",
			Description: "外部拨测失败、HTTP 非预期状态码或业务探活接口不可用，结合同机回环自动判定故障域",
			Enabled:     true,
			StateBased:  true,
		},
		{
			Kind:              "biz_site_slow",
			Category:          "availability",
			Name:              "业务对外响应延迟过高",
			Description:       "对外站点或 API 拨测响应耗时超过阈值，提示链路拥塞或遭遇慢速攻击",
			Unit:              "ms",
			Enabled:           true,
			WarningThreshold:  1500,
			CriticalThreshold: 4000,
		},
		{
			Kind:              "biz_tls_expiring",
			Category:          "availability",
			Name:              "业务 HTTPS TLS 证书即将过期或失效",
			Description:       "对外业务 HTTPS 证书剩余有效天数过短或校验异常",
			Unit:              "天",
			Enabled:           true,
			LowerIsWorse:      true,
			WarningThreshold:  14,
			CriticalThreshold: 3,
		},
		{
			Kind:        "biz_runtime_down",
			Category:    "availability",
			Name:        "业务容器 / Systemd 服务停止或 OOM 崩退",
			Description: "检测到纳管业务关联的 Docker 容器或 systemd 服务异常停止、崩溃重启或 OOMKilled",
			Enabled:     true,
			StateBased:  true,
		},
		{
			Kind:              "biz_log_bruteforce_or_scan",
			Category:          "ioc_attack",
			Name:              "业务反代日志检出高频登录爆破 / 路径变异 / 漏洞扫描",
			Description:       "反代或应用日志窗口期内检测到高频 401/403/404 枚举、路径大小写/编码变异、CMS 扫描或注入探针",
			Unit:              "次",
			Enabled:           true,
			WarningThreshold:  10,
			CriticalThreshold: 30,
			WindowMinutes:     5,
		},
		{
			Kind:              "biz_log_cc_or_5xx",
			Category:          "ioc_attack",
			Name:              "业务流量洪峰 / 高频 429 限流或网关 5xx 激增",
			Description:       "窗口期内单 IP 请求激增、大量触发 429 限流或反代上游频繁返回 500/502/503/504",
			Unit:              "次",
			Enabled:           true,
			WarningThreshold:  20,
			CriticalThreshold: 80,
			WindowMinutes:     5,
		},

		// --- Data Backup Resilience Monitoring (Phase 2) ---
		{
			Kind:        "biz_backup_stale_or_missing",
			Category:    "backup_resilience",
			Name:        "数据备份超期静默失败或目标文件缺失",
			Description: "已纳管的备份目录在最大允许龄期小时内未产生匹配的新备份文件，疑似备份任务静默失败",
			Enabled:     true,
			StateBased:  true,
		},
		{
			Kind:        "biz_backup_size_anomaly",
			Category:    "backup_resilience",
			Name:        "数据备份体积骤降 / 空文件或归档损坏",
			Description: "最新备份文件为 0 字节、低于最小体积阈值、较历史均值骤降超限或压缩归档可读性校验失败",
			Enabled:     true,
			StateBased:  true,
		},
		{
			Kind:        "biz_backup_in_webroot",
			Category:    "backup_resilience",
			Name:        "数据备份目录误落盘在 Web 公开目录内",
			Description: "备份目标目录位于 /var/www、/www/wwwroot 或业务 WebRoot 内，存在被公网直接下载泄露风险",
			Enabled:     true,
			StateBased:  true,
		},
		{
			Kind:        "biz_backup_drill_overdue",
			Category:    "backup_resilience",
			Name:        "数据备份恢复演练周期逾期提醒",
			Description: "已配置恢复演练周期的备份任务超过设定天数尚未登记完成恢复演练",
			Enabled:     true,
			StateBased:  true,
		},
		{
			Kind:        "biz_backup_db_priv_excess",
			Category:    "backup_resilience",
			Name:        "数据库备份账号权限过宽（非严格只读）",
			Description: "备份使用的数据库账号具备 SUPER / ALL PRIVILEGES / INSERT / UPDATE / DELETE / DROP 等写权限，违背最小只读原则",
			Enabled:     true,
			StateBased:  true,
		},

		// --- Cross-Layer Attack Chain Synthesis ---
		{
			Kind:        "biz_attack_chain_detected",
			Category:    "attack_chain",
			Name:        "跨层组合攻击链形成告警（含最优阻断点建议）",
			Description: "多个单点风险串联形成可完整利用的跨层攻击链（如 OSINT→SSRF 穿内网、Web→权限倒挂提权、源站泄露绕过 WAF 等）",
			Enabled:     true,
			StateBased:  true,
		},
	}

	// Append all 19 legacy NewAPI specialist rules so migrated & new NewAPI assets preserve 100% parity
	for _, nr := range DefaultNewAPIRules() {
		cat := "ioc_attack"
		switch nr.Category {
		case "container_health", "site_availability":
			cat = "availability"
		case "sensitive_port_probe":
			cat = "network_boundary"
		case "business_anomaly":
			cat = "newapi_business"
		}
		rules = append(rules, BusinessRule{
			Kind:              nr.Kind,
			Category:          cat,
			Name:              nr.Name,
			Description:       nr.Description,
			Unit:              nr.Unit,
			Enabled:           nr.Enabled,
			StateBased:        nr.StateBased,
			LowerIsWorse:      nr.LowerIsWorse,
			WarningThreshold:  nr.WarningThreshold,
			CriticalThreshold: nr.CriticalThreshold,
			WindowMinutes:     nr.WindowMinutes,
		})
	}
	return rules
}

// DefaultBusinessSettings returns safe, production-ready defaults for the unified Business Security Monitor.
func DefaultBusinessSettings() BusinessSettings {
	return BusinessSettings{
		Enabled:                     true,
		IntervalSec:                 60,
		PostureIntervalMin:          30,
		ActiveProbeIntervalMin:      360,
		AdminAPIIntervalSec:         180,
		DiscoveryIntervalMin:        30,
		MaxLogLinesPerSweep:         2000,
		OverloadCPUThreshold:        85,
		RetentionPoints:             360,
		MaxEvents:                   1500,
		ProbeAllowHeaderName:        "X-SNS-Probe",
		ActiveMutationGlobalEnabled: false, // Tiered safety: opt-in per business / manual by default
		ProbeMaxQPS:                 4,
		TrustedIPs:                  []string{},
		TrustedCDNCIDRs:             []string{},
		CCIgnorePaths:               []string{},
		CTMonitorEnabled:            false,
		CTIntervalHours:             24,
		CTAllowedSubdomains:         []string{},
		BackupTargets:               []BusinessBackupTarget{},
		SyncToAlertCenter:           true,
		NotifyWebhook:               true,
		ReuseMonitorWebhook:         true,
		ReuseAIPatrolWebhook:        false,
		NotifyQQBot:                 true,
		Rules:                       DefaultBusinessRules(),
		Assets:                      []BusinessAsset{},
		HostPolicies:                map[string]HostAuditPolicy{},
		IgnoredDiscoveries:          []string{},
		Initialized:                 true,
	}
}

// DefaultBusinessRuntimeState initializes empty operational storage for business_runtime.json.
func DefaultBusinessRuntimeState() *BusinessRuntimeState {
	return &BusinessRuntimeState{
		Discoveries:       []BusinessDiscoveredCandidate{},
		HostSnapshots:     make(map[string]*HostDefenseSnapshot),
		AssetSnapshots:    make(map[string]*BusinessAssetSnapshot),
		BackupSnapshots:   make(map[string]*BackupTargetSnapshot),
		CTSnapshots:       make(map[string]*CTDomainSnapshot),
		DualVerifications: []DualVerificationReport{},
		HistoryByAsset:    make(map[string][]BusinessSamplePoint),
		Events:            []BusinessSecurityEvent{},
		AttackChains:      []AttackChainFinding{},
		LogCursors:        make(map[string]NewAPILogCursor),
	}
}

// NormalizeBusinessSettings clamps intervals, merges missing default rules, and cleans slices.
func NormalizeBusinessSettings(in BusinessSettings) BusinessSettings {
	if !in.Initialized &&
		!in.Enabled &&
		in.IntervalSec == 0 &&
		len(in.Assets) == 0 &&
		len(in.Rules) == 0 {
		return DefaultBusinessSettings()
	}

	out := in
	if out.IntervalSec <= 0 {
		out.IntervalSec = 60
	} else if out.IntervalSec < 20 {
		out.IntervalSec = 20
	} else if out.IntervalSec > 3600 {
		out.IntervalSec = 3600
	}

	if out.PostureIntervalMin <= 0 {
		out.PostureIntervalMin = 30
	} else if out.PostureIntervalMin < 5 {
		out.PostureIntervalMin = 5
	} else if out.PostureIntervalMin > 1440 {
		out.PostureIntervalMin = 1440
	}

	if out.ActiveProbeIntervalMin <= 0 {
		out.ActiveProbeIntervalMin = 360
	} else if out.ActiveProbeIntervalMin < 30 {
		out.ActiveProbeIntervalMin = 30
	} else if out.ActiveProbeIntervalMin > 10080 {
		out.ActiveProbeIntervalMin = 10080
	}

	if out.AdminAPIIntervalSec <= 0 {
		out.AdminAPIIntervalSec = 180
	} else if out.AdminAPIIntervalSec < 60 {
		out.AdminAPIIntervalSec = 60
	} else if out.AdminAPIIntervalSec > 3600 {
		out.AdminAPIIntervalSec = 3600
	}

	if out.DiscoveryIntervalMin <= 0 {
		out.DiscoveryIntervalMin = 30
	} else if out.DiscoveryIntervalMin < 5 {
		out.DiscoveryIntervalMin = 5
	} else if out.DiscoveryIntervalMin > 1440 {
		out.DiscoveryIntervalMin = 1440
	}

	if out.MaxLogLinesPerSweep <= 0 {
		out.MaxLogLinesPerSweep = 2000
	} else if out.MaxLogLinesPerSweep < 200 {
		out.MaxLogLinesPerSweep = 200
	} else if out.MaxLogLinesPerSweep > 10000 {
		out.MaxLogLinesPerSweep = 10000
	}

	if out.OverloadCPUThreshold <= 0 {
		out.OverloadCPUThreshold = 85
	} else if out.OverloadCPUThreshold < 50 {
		out.OverloadCPUThreshold = 50
	} else if out.OverloadCPUThreshold > 99 {
		out.OverloadCPUThreshold = 99
	}

	if out.RetentionPoints <= 0 {
		out.RetentionPoints = 360
	} else if out.RetentionPoints < 30 {
		out.RetentionPoints = 30
	} else if out.RetentionPoints > 2000 {
		out.RetentionPoints = 2000
	}

	if out.MaxEvents <= 0 {
		out.MaxEvents = 1500
	} else if out.MaxEvents < 100 {
		out.MaxEvents = 100
	} else if out.MaxEvents > 5000 {
		out.MaxEvents = 5000
	}

	if out.ProbeMaxQPS <= 0 {
		out.ProbeMaxQPS = 4
	} else if out.ProbeMaxQPS > 20 {
		out.ProbeMaxQPS = 20
	}

	out.ProbeServerID = strings.TrimSpace(out.ProbeServerID)
	out.GlobalHTTPProxyURL = strings.TrimSpace(out.GlobalHTTPProxyURL)
	out.ProbeAllowHeaderName = strings.TrimSpace(out.ProbeAllowHeaderName)
	if out.ProbeAllowHeaderName == "" {
		out.ProbeAllowHeaderName = "X-SNS-Probe"
	}
	out.ProbeAllowHeaderValue = strings.TrimSpace(out.ProbeAllowHeaderValue)
	out.CustomWebhookURL = strings.TrimSpace(out.CustomWebhookURL)
	out.TrustedIPs = sanitizeTrustedIPList(out.TrustedIPs)
	out.TrustedCDNCIDRs = sanitizeTrustedIPList(out.TrustedCDNCIDRs)
	out.CCIgnorePaths = SanitizeURLPathPrefixList(out.CCIgnorePaths)
	if out.CTIntervalHours <= 0 {
		out.CTIntervalHours = 24
	} else if out.CTIntervalHours < 6 {
		out.CTIntervalHours = 6
	} else if out.CTIntervalHours > 168 {
		out.CTIntervalHours = 168
	}
	out.CTAllowedSubdomains = dedupeCleanLowerStrings(out.CTAllowedSubdomains)
	if out.BackupTargets == nil {
		out.BackupTargets = []BusinessBackupTarget{}
	} else {
		cleanedBT := make([]BusinessBackupTarget, 0, len(out.BackupTargets))
		seenBT := make(map[string]bool, len(out.BackupTargets))
		for _, bt := range out.BackupTargets {
			nb := NormalizeBusinessBackupTarget(bt)
			if nb.ID == "" || seenBT[nb.ID] {
				continue
			}
			seenBT[nb.ID] = true
			cleanedBT = append(cleanedBT, nb)
		}
		out.BackupTargets = cleanedBT
	}
	out.Rules = mergeDefaultBusinessRules(out.Rules)

	if out.Assets == nil {
		out.Assets = []BusinessAsset{}
	} else {
		cleaned := make([]BusinessAsset, 0, len(out.Assets))
		seen := make(map[string]bool, len(out.Assets))
		for _, a := range out.Assets {
			n := NormalizeBusinessAsset(a)
			if n.ID == "" || seen[n.ID] {
				continue
			}
			seen[n.ID] = true
			cleaned = append(cleaned, n)
		}
		out.Assets = cleaned
	}

	out.HostPolicies = cloneHostAuditPoliciesMap(out.HostPolicies)

	if out.IgnoredDiscoveries == nil {
		out.IgnoredDiscoveries = []string{}
	} else {
		seen := make(map[string]bool, len(out.IgnoredDiscoveries))
		cleaned := make([]string, 0, len(out.IgnoredDiscoveries))
		for _, k := range out.IgnoredDiscoveries {
			k = strings.TrimSpace(k)
			if k != "" && !seen[k] {
				seen[k] = true
				cleaned = append(cleaned, k)
			}
		}
		out.IgnoredDiscoveries = cleaned
	}

	out.Initialized = true
	return out
}

func mergeDefaultBusinessRules(existing []BusinessRule) []BusinessRule {
	defaults := DefaultBusinessRules()
	if len(existing) == 0 {
		return defaults
	}
	byKind := make(map[string]BusinessRule, len(existing))
	for _, r := range existing {
		k := strings.TrimSpace(r.Kind)
		if k != "" {
			byKind[k] = r
		}
	}
	out := make([]BusinessRule, 0, len(defaults))
	for _, def := range defaults {
		if ex, ok := byKind[def.Kind]; ok {
			merged := def
			merged.Enabled = ex.Enabled
			if !def.StateBased {
				if ex.WarningThreshold > 0 {
					merged.WarningThreshold = ex.WarningThreshold
				}
				if ex.CriticalThreshold > 0 {
					merged.CriticalThreshold = ex.CriticalThreshold
				}
			}
			if ex.WindowMinutes > 0 {
				merged.WindowMinutes = ex.WindowMinutes
			}
			out = append(out, merged)
		} else {
			out = append(out, def)
		}
	}
	return out
}

// NormalizeBusinessAsset cleans and normalizes a single BusinessAsset struct.
func NormalizeBusinessAsset(in BusinessAsset) BusinessAsset {
	out := in
	out.ID = strings.TrimSpace(out.ID)
	out.Name = strings.TrimSpace(out.Name)
	out.Kind = NormalizeBusinessKind(string(out.Kind))
	out.SensitivityGroup = NormalizeSensitivityGroup(string(out.SensitivityGroup), out.Kind)
	out.ServerID = strings.TrimSpace(out.ServerID)
	out.PeerServerIDs = dedupeCleanStrings(out.PeerServerIDs, out.ServerID)
	out.SiteURL = strings.TrimRight(strings.TrimSpace(out.SiteURL), "/")
	out.HealthPath = strings.TrimSpace(out.HealthPath)
	if out.Kind == BusinessKindNewAPI && out.HealthPath == "" {
		out.HealthPath = "/api/status"
	}
	out.LoopbackURL = strings.TrimSpace(out.LoopbackURL)
	if out.Kind == BusinessKindNewAPI && out.LoopbackURL != "" {
		out.LoopbackURL = NormalizeNewAPILoopbackURL(out.LoopbackURL, out.ContainerPort)
	}
	out.OriginIP = strings.TrimSpace(out.OriginIP)
	out.CDNProvider = strings.ToLower(strings.TrimSpace(out.CDNProvider))
	if (out.CDNProvider == "" || out.CDNProvider == "none") && out.BehindCDN {
		out.CDNProvider = "cloudflare"
	}
	out.ContainerID = strings.TrimSpace(out.ContainerID)
	out.ContainerName = strings.TrimSpace(out.ContainerName)
	out.ContainerImage = strings.TrimSpace(out.ContainerImage)
	if out.Kind == BusinessKindNewAPI && (out.ContainerPort <= 0 || out.ContainerPort > 65535) {
		out.ContainerPort = 3000
	} else if out.ContainerPort < 0 || out.ContainerPort > 65535 {
		out.ContainerPort = 0
	}
	out.ServiceName = strings.TrimSpace(out.ServiceName)
	out.ReverseProxyType = strings.ToLower(strings.TrimSpace(out.ReverseProxyType))
	switch out.ReverseProxyType {
	case "auto", "nginx", "caddy", "traefik", "1panel", "bt", "none":
	default:
		out.ReverseProxyType = "auto"
	}
	out.ProxyConfigPath = strings.TrimSpace(out.ProxyConfigPath)
	out.AccessLogPath = strings.TrimSpace(out.AccessLogPath)
	out.WebRoot = strings.TrimSpace(out.WebRoot)
	out.CMSType = strings.ToLower(strings.TrimSpace(out.CMSType))
	if out.Kind == BusinessKindCMSEdge && out.CMSType == "" {
		out.CMSType = "auto"
	}
	out.TunnelTech = strings.ToLower(strings.TrimSpace(out.TunnelTech))
	if out.Kind == BusinessKindTunnelMesh && out.TunnelTech == "" {
		out.TunnelTech = "auto"
	}
	if out.TunnelControlPort < 0 || out.TunnelControlPort > 65535 {
		out.TunnelControlPort = 0
	}
	if out.TunnelDashboardPort < 0 || out.TunnelDashboardPort > 65535 {
		out.TunnelDashboardPort = 0
	}
	out.TunnelConfigPath = strings.TrimSpace(out.TunnelConfigPath)
	out.TunnelClientConfigPath = strings.TrimSpace(out.TunnelClientConfigPath)
	out.TunnelAllowedPorts = dedupeCleanStrings(out.TunnelAllowedPorts, "")
	out.MeshExpectedSubnets = dedupeCleanStrings(out.MeshExpectedSubnets, "")
	out.AuthHardening = dedupeCleanLowerStrings(out.AuthHardening)
	out.ProtectedPaths = dedupeCleanStrings(out.ProtectedPaths, "")
	out.RetiredTargets = dedupeCleanStrings(out.RetiredTargets, "")
	out.CustomUserAgent = strings.TrimSpace(out.CustomUserAgent)
	out.HTTPProxyURL = strings.TrimSpace(out.HTTPProxyURL)
	out.AdminAPIEndpoint = strings.TrimRight(strings.TrimSpace(out.AdminAPIEndpoint), "/")
	out.AdminToken = strings.TrimSpace(out.AdminToken)
	if out.Kind == BusinessKindNewAPI && out.AdminUserID <= 0 {
		out.AdminUserID = 1
	}
	out.Notes = strings.TrimSpace(out.Notes)

	// Automatically include hostname parsed from SiteURL inside Domains
	domains := make([]string, 0, len(out.Domains)+1)
	if out.SiteURL != "" {
		if u, err := url.Parse(out.SiteURL); err == nil {
			if h := strings.ToLower(strings.TrimSpace(u.Hostname())); h != "" {
				domains = append(domains, h)
			}
		}
	}
	for _, d := range out.Domains {
		clean := strings.ToLower(strings.TrimSpace(d))
		clean = strings.TrimPrefix(clean, "https://")
		clean = strings.TrimPrefix(clean, "http://")
		if idx := strings.IndexByte(clean, '/'); idx >= 0 {
			clean = clean[:idx]
		}
		if host, _, splitErr := net.SplitHostPort(clean); splitErr == nil {
			clean = host
		} else {
			clean = strings.Trim(clean, "[]")
		}
		if clean != "" {
			domains = append(domains, clean)
		}
	}
	out.Domains = dedupeCleanLowerStrings(domains)
	out.ExpectedPublicPorts = cleanPortSlice(out.ExpectedPublicPorts)
	out.SensitivePorts = cleanPortSlice(out.SensitivePorts)
	if out.Kind == BusinessKindNewAPI && len(out.SensitivePorts) == 0 {
		out.SensitivePorts = DefaultNewAPISensitivePorts()
	}
	out.TrustedIPs = sanitizeTrustedIPList(out.TrustedIPs)
	out.CCIgnorePaths = SanitizeURLPathPrefixList(out.CCIgnorePaths)
	if len(out.CustomHeaders) > 0 {
		cleanH := make(map[string]string, len(out.CustomHeaders))
		for k, v := range out.CustomHeaders {
			ck := strings.TrimSpace(k)
			if ck != "" {
				cleanH[ck] = strings.TrimSpace(v)
			}
		}
		out.CustomHeaders = cleanH
	}
	return out
}

func dedupeCleanStrings(in []string, exclude string) []string {
	out := make([]string, 0, len(in))
	seen := make(map[string]bool, len(in))
	for _, raw := range in {
		s := strings.TrimSpace(raw)
		if s == "" || (exclude != "" && s == exclude) || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}

func dedupeCleanLowerStrings(in []string) []string {
	out := make([]string, 0, len(in))
	seen := make(map[string]bool, len(in))
	for _, raw := range in {
		s := strings.ToLower(strings.TrimSpace(raw))
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}

func cleanPortSlice(in []int) []int {
	out := make([]int, 0, len(in))
	seen := make(map[int]bool, len(in))
	for _, p := range in {
		if p >= 1 && p <= 65535 && !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	return out
}

// ToView converts a BusinessAsset into a secret-redacted BusinessAssetView.
func (a BusinessAsset) ToView() BusinessAssetView {
	n := NormalizeBusinessAsset(a)
	hdrKeys := make([]string, 0, len(n.CustomHeaders))
	for k := range n.CustomHeaders {
		hdrKeys = append(hdrKeys, k)
	}
	slices.Sort(hdrKeys)
	return BusinessAssetView{
		ID:                     n.ID,
		Name:                   n.Name,
		Kind:                   n.Kind,
		SensitivityGroup:       n.SensitivityGroup,
		Enabled:                n.Enabled,
		ServerID:               n.ServerID,
		PeerServerIDs:          nonNilStrings(n.PeerServerIDs),
		Domains:                nonNilStrings(n.Domains),
		SiteURL:                n.SiteURL,
		HealthPath:             n.HealthPath,
		LoopbackURL:            n.LoopbackURL,
		OriginIP:               n.OriginIP,
		BehindCDN:              n.BehindCDN,
		CDNProvider:            n.CDNProvider,
		CheckHomepage:          n.CheckHomepage,
		SkipTLSVerify:          n.SkipTLSVerify,
		ActiveMutationProbe:    n.ActiveMutationProbe,
		ProtectedPaths:         nonNilStrings(n.ProtectedPaths),
		CustomUserAgent:        n.CustomUserAgent,
		CustomHeaderKeys:       hdrKeys,
		HasHTTPProxy:           n.HTTPProxyURL != "",
		HTTPProxyDisplay:       redactURLCredentials(n.HTTPProxyURL),
		ContainerID:            n.ContainerID,
		ContainerName:          n.ContainerName,
		ContainerImage:         n.ContainerImage,
		ContainerPort:          n.ContainerPort,
		ServiceName:            n.ServiceName,
		ReverseProxyType:       n.ReverseProxyType,
		ProxyConfigPath:        n.ProxyConfigPath,
		AccessLogPath:          n.AccessLogPath,
		WebRoot:                n.WebRoot,
		CMSType:                n.CMSType,
		AuthHardening:          nonNilStrings(n.AuthHardening),
		TunnelTech:             n.TunnelTech,
		TunnelControlPort:      n.TunnelControlPort,
		TunnelConfigPath:       n.TunnelConfigPath,
		TunnelClientConfigPath: n.TunnelClientConfigPath,
		TunnelDashboardPort:    n.TunnelDashboardPort,
		TunnelAllowedPorts:     nonNilStrings(n.TunnelAllowedPorts),
		MeshExpectedSubnets:    nonNilStrings(n.MeshExpectedSubnets),
		ExpectedPublicPorts:    nonNilInts(n.ExpectedPublicPorts),
		SensitivePorts:         nonNilInts(n.SensitivePorts),
		TrustedIPs:             nonNilStrings(n.TrustedIPs),
		CCIgnorePaths:          nonNilStrings(n.CCIgnorePaths),
		AdminAPIEndpoint:       n.AdminAPIEndpoint,
		HasAdminToken:          n.AdminToken != "",
		AdminUserID:            n.AdminUserID,
		RetiredTargets:         nonNilStrings(n.RetiredTargets),
		AutoDiscovered:         n.AutoDiscovered,
		Notes:                  n.Notes,
		CreatedAt:              n.CreatedAt,
		UpdatedAt:              n.UpdatedAt,
	}
}

// ToView converts BusinessSettings into a secret-redacted BusinessSettingsView.
func (s BusinessSettings) ToView() BusinessSettingsView {
	n := NormalizeBusinessSettings(s)
	assets := make([]BusinessAssetView, 0, len(n.Assets))
	for _, a := range n.Assets {
		assets = append(assets, a.ToView())
	}
	return BusinessSettingsView{
		Enabled:                     n.Enabled,
		IntervalSec:                 n.IntervalSec,
		PostureIntervalMin:          n.PostureIntervalMin,
		ActiveProbeIntervalMin:      n.ActiveProbeIntervalMin,
		AdminAPIIntervalSec:         n.AdminAPIIntervalSec,
		DiscoveryIntervalMin:        n.DiscoveryIntervalMin,
		MaxLogLinesPerSweep:         n.MaxLogLinesPerSweep,
		OverloadCPUThreshold:        n.OverloadCPUThreshold,
		RetentionPoints:             n.RetentionPoints,
		MaxEvents:                   n.MaxEvents,
		ProbeServerID:               n.ProbeServerID,
		HasGlobalHTTPProxy:          n.GlobalHTTPProxyURL != "",
		GlobalHTTPProxyDisplay:      redactURLCredentials(n.GlobalHTTPProxyURL),
		ProbeAllowHeaderName:        n.ProbeAllowHeaderName,
		HasProbeAllowHeaderValue:    n.ProbeAllowHeaderValue != "",
		ActiveMutationGlobalEnabled: n.ActiveMutationGlobalEnabled,
		ProbeMaxQPS:                 n.ProbeMaxQPS,
		TrustedIPs:                  nonNilStrings(n.TrustedIPs),
		TrustedCDNCIDRs:             nonNilStrings(n.TrustedCDNCIDRs),
		CCIgnorePaths:               nonNilStrings(n.CCIgnorePaths),
		CTMonitorEnabled:            n.CTMonitorEnabled,
		CTIntervalHours:             n.CTIntervalHours,
		CTAllowedSubdomains:         nonNilStrings(n.CTAllowedSubdomains),
		BackupTargets:               cloneBusinessBackupTargets(n.BackupTargets),
		SyncToAlertCenter:           n.SyncToAlertCenter,
		NotifyWebhook:               n.NotifyWebhook,
		ReuseMonitorWebhook:         n.ReuseMonitorWebhook,
		ReuseAIPatrolWebhook:        n.ReuseAIPatrolWebhook,
		NotifyQQBot:                 n.NotifyQQBot,
		HasCustomWebhook:            n.CustomWebhookURL != "",
		CustomWebhookDisplay:        redactWebhookDisplay(n.CustomWebhookURL),
		Rules:                       slices.Clone(n.Rules),
		Assets:                      assets,
		HostPolicies:                cloneHostAuditPoliciesMap(n.HostPolicies),
		IgnoredDiscoveries:          nonNilStrings(n.IgnoredDiscoveries),
	}
}

// ToLegacyNewAPIInstance projects a kind=="newapi" BusinessAsset into a NewAPIInstance so the
// unified Business engine can reuse NewAPI's proven collector, probe, and log detector verbatim.
func (a BusinessAsset) ToLegacyNewAPIInstance(globalProxy string) NewAPIInstance {
	proxy := a.HTTPProxyURL
	if proxy == "" {
		proxy = globalProxy
	}
	port := a.ContainerPort
	if port <= 0 {
		port = 3000
	}
	return NewAPIInstance{
		ID:               a.ID,
		Name:             a.Name,
		ServerID:         a.ServerID,
		Enabled:          a.Enabled,
		ContainerID:      a.ContainerID,
		ContainerName:    a.ContainerName,
		ContainerImage:   a.ContainerImage,
		ContainerPort:    port,
		LoopbackURL:      a.LoopbackURL,
		SiteURL:          a.SiteURL,
		CheckHomepage:    a.CheckHomepage,
		SkipTLSVerify:    a.SkipTLSVerify,
		CustomUserAgent:  a.CustomUserAgent,
		CustomHeaders:    cloneStringMap(a.CustomHeaders),
		HTTPProxyURL:     proxy,
		ReverseProxyType: a.ReverseProxyType,
		AccessLogPath:    a.AccessLogPath,
		SensitivePorts:   slices.Clone(a.SensitivePorts),
		TrustedIPs:       slices.Clone(a.TrustedIPs),
		CCIgnorePaths:    slices.Clone(a.CCIgnorePaths),
		AdminAPIEndpoint: a.AdminAPIEndpoint,
		AdminToken:       a.AdminToken,
		AdminUserID:      a.AdminUserID,
		AutoDiscovered:   a.AutoDiscovered,
		Notes:            a.Notes,
		CreatedAt:        a.CreatedAt,
		UpdatedAt:        a.UpdatedAt,
	}
}

// BusinessAssetFromLegacyNewAPI converts a legacy NewAPIInstance into a unified BusinessAsset.
func BusinessAssetFromLegacyNewAPI(inst NewAPIInstance) BusinessAsset {
	return NormalizeBusinessAsset(BusinessAsset{
		ID:               inst.ID,
		Name:             inst.Name,
		Kind:             BusinessKindNewAPI,
		SensitivityGroup: SensitivityCore,
		Enabled:          inst.Enabled,
		ServerID:         inst.ServerID,
		SiteURL:          inst.SiteURL,
		HealthPath:       "/api/status",
		LoopbackURL:      inst.LoopbackURL,
		CheckHomepage:    inst.CheckHomepage,
		SkipTLSVerify:    inst.SkipTLSVerify,
		CustomUserAgent:  inst.CustomUserAgent,
		CustomHeaders:    cloneStringMap(inst.CustomHeaders),
		HTTPProxyURL:     inst.HTTPProxyURL,
		ContainerID:      inst.ContainerID,
		ContainerName:    inst.ContainerName,
		ContainerImage:   inst.ContainerImage,
		ContainerPort:    inst.ContainerPort,
		ReverseProxyType: inst.ReverseProxyType,
		AccessLogPath:    inst.AccessLogPath,
		SensitivePorts:   slices.Clone(inst.SensitivePorts),
		TrustedIPs:       slices.Clone(inst.TrustedIPs),
		CCIgnorePaths:    slices.Clone(inst.CCIgnorePaths),
		AdminAPIEndpoint: inst.AdminAPIEndpoint,
		AdminToken:       inst.AdminToken,
		AdminUserID:      inst.AdminUserID,
		AutoDiscovered:   inst.AutoDiscovered,
		LegacyNewAPIID:   inst.ID,
		Notes:            inst.Notes,
		CreatedAt:        inst.CreatedAt,
		UpdatedAt:        inst.UpdatedAt,
	})
}

// MigrateNewAPISettingsIntoBusiness losslessly migrates legacy NewAPISettings into BusinessSettings once.
func MigrateNewAPISettingsIntoBusiness(cur BusinessSettings, legacy NewAPISettings) (BusinessSettings, bool) {
	if cur.MigratedFromNewAPI {
		return NormalizeBusinessSettings(cur), false
	}
	hasLegacyData := len(legacy.Instances) > 0 ||
		len(legacy.TrustedIPs) > 0 ||
		len(legacy.IgnoredDiscoveries) > 0 ||
		strings.TrimSpace(legacy.CustomWebhookURL) != ""

	out := NormalizeBusinessSettings(cur)
	if !hasLegacyData {
		out.MigratedFromNewAPI = true
		return out, false
	}

	if legacy.IntervalSec >= 20 {
		out.IntervalSec = legacy.IntervalSec
	}
	if legacy.AdminAPIIntervalSec >= 60 {
		out.AdminAPIIntervalSec = legacy.AdminAPIIntervalSec
	}
	if legacy.MaxLogLinesPerSweep >= 200 {
		out.MaxLogLinesPerSweep = legacy.MaxLogLinesPerSweep
	}
	if legacy.OverloadCPUThreshold >= 50 {
		out.OverloadCPUThreshold = legacy.OverloadCPUThreshold
	}
	if legacy.RetentionPoints >= 30 {
		out.RetentionPoints = legacy.RetentionPoints
	}
	if legacy.MaxEvents >= 100 {
		out.MaxEvents = legacy.MaxEvents
	}
	out.SyncToAlertCenter = legacy.SyncToAlertCenter
	out.NotifyWebhook = legacy.NotifyWebhook
	out.ReuseMonitorWebhook = legacy.ReuseMonitorWebhook
	out.ReuseAIPatrolWebhook = legacy.ReuseAIPatrolWebhook
	out.NotifyQQBot = legacy.NotifyQQBot
	if strings.TrimSpace(legacy.CustomWebhookURL) != "" && strings.TrimSpace(out.CustomWebhookURL) == "" {
		out.CustomWebhookURL = strings.TrimSpace(legacy.CustomWebhookURL)
	}
	for _, ip := range legacy.TrustedIPs {
		if !slices.Contains(out.TrustedIPs, ip) {
			out.TrustedIPs = append(out.TrustedIPs, ip)
		}
	}
	for _, k := range legacy.IgnoredDiscoveries {
		if !slices.Contains(out.IgnoredDiscoveries, k) {
			out.IgnoredDiscoveries = append(out.IgnoredDiscoveries, k)
		}
	}

	// Merge rule overrides for legacy NewAPI rules
	legacyByKind := make(map[string]NewAPIRule, len(legacy.Rules))
	for _, r := range legacy.Rules {
		legacyByKind[r.Kind] = r
	}
	for i := range out.Rules {
		if lr, ok := legacyByKind[out.Rules[i].Kind]; ok {
			out.Rules[i].Enabled = lr.Enabled
			if !out.Rules[i].StateBased {
				if lr.WarningThreshold > 0 {
					out.Rules[i].WarningThreshold = lr.WarningThreshold
				}
				if lr.CriticalThreshold > 0 {
					out.Rules[i].CriticalThreshold = lr.CriticalThreshold
				}
			}
			if lr.WindowMinutes > 0 {
				out.Rules[i].WindowMinutes = lr.WindowMinutes
			}
		}
	}

	existingIDs := make(map[string]bool, len(out.Assets))
	for _, a := range out.Assets {
		existingIDs[a.ID] = true
		if a.LegacyNewAPIID != "" {
			existingIDs[a.LegacyNewAPIID] = true
		}
	}
	for _, inst := range legacy.Instances {
		if inst.ID == "" || existingIDs[inst.ID] {
			continue
		}
		out.Assets = append(out.Assets, BusinessAssetFromLegacyNewAPI(inst))
		existingIDs[inst.ID] = true
	}

	out.MigratedFromNewAPI = true
	return NormalizeBusinessSettings(out), true
}

// MigrateNewAPIRuntimeIntoBusiness copies historical snapshots, time-series, events, and cursors
// from legacy newapi_runtime.json into business_runtime.json when business runtime is empty.
func MigrateNewAPIRuntimeIntoBusiness(dst *BusinessRuntimeState, legacy *NewAPIRuntimeState) bool {
	if dst == nil || legacy == nil || dst.MigratedFromNewAPI {
		return false
	}
	ensureBusinessRuntimeDefaults(dst)
	changed := false

	for id, snap := range legacy.Snapshots {
		if snap == nil {
			continue
		}
		if _, exists := dst.AssetSnapshots[id]; exists {
			continue
		}
		dst.AssetSnapshots[id] = &BusinessAssetSnapshot{
			AssetID:           snap.InstanceID,
			AssetName:         snap.InstanceName,
			Kind:              BusinessKindNewAPI,
			SensitivityGroup:  SensitivityCore,
			ServerID:          snap.ServerID,
			ServerName:        snap.ServerName,
			ServerHost:        snap.ServerHost,
			CollectedAt:       snap.CollectedAt,
			CollectDurationMs: snap.CollectDurationMs,
			ThreatLevel:       BusinessThreatLevel(snap.ThreatLevel),
			ThreatScore:       snap.ThreatScore,
			DefenseScore:      max(0, 100-snap.ThreatScore),
			FaultDomain:       BusinessFaultDomain(snap.FaultDomain),
			FaultSummary:      snap.FaultSummary,
			Container:         snap.Container,
			Site: BusinessSiteProbeStatus{
				Configured:  snap.Site.Configured,
				URL:         snap.Site.URL,
				Reachable:   snap.Site.Reachable,
				StatusCode:  snap.Site.StatusCode,
				LatencyMs:   snap.Site.LatencyMs,
				TLSEnabled:  snap.Site.TLSEnabled,
				TLSValid:    snap.Site.TLSValid,
				TLSExpiryAt: snap.Site.TLSExpiryAt,
				TLSDaysLeft: snap.Site.TLSDaysLeft,
				TLSIssuer:   snap.Site.TLSIssuer,
				APIStatusOK: snap.Site.APIStatusOK,
				APIVersion:  snap.Site.APIVersion,
				SystemName:  snap.Site.SystemName,
				HomepageOK:  snap.Site.HomepageOK,
				Error:       snap.Site.Error,
				CheckedAt:   snap.Site.CheckedAt,
			},
			Loopback:           snap.Loopback,
			LogSourceUsed:      snap.LogSourceUsed,
			ResolvedLogPath:    snap.ResolvedLogPath,
			LinesScanned:       snap.LinesScanned,
			WindowRequests:     snap.WindowRequests,
			Window4xx:          snap.Window4xx,
			Window5xx:          snap.Window5xx,
			Window429:          snap.Window429,
			WindowAttackHits:   snap.WindowAttackHits,
			WindowLoginFail:    snap.WindowLoginFail,
			WindowAPIKeyFail:   snap.WindowAPIKeyFail,
			WindowScanHits:     snap.WindowScanHits,
			WindowPortAttempts: snap.WindowPortAttempts,
			ActiveEventCount:   snap.ActiveEventCount,
			TopAttackers:       slices.Clone(snap.TopAttackers),
			TopTargets:         slices.Clone(snap.TopTargets),
			SensitivePorts:     slices.Clone(snap.SensitivePorts),
			NewAPIBusiness:     snap.Business,
			LoadSheddingActive: snap.LoadSheddingActive,
			LoadSheddingReason: snap.LoadSheddingReason,
			HostCPUPercent:     snap.HostCPUPercent,
			Error:              snap.Error,
		}
		changed = true
	}

	for id, pts := range legacy.HistoryByInstance {
		if len(pts) == 0 || len(dst.HistoryByAsset[id]) > 0 {
			continue
		}
		conv := make([]BusinessSamplePoint, 0, len(pts))
		for _, p := range pts {
			conv = append(conv, BusinessSamplePoint{
				Timestamp:     p.Timestamp,
				SiteOK:        p.SiteOK,
				RuntimeOK:     p.ContainerOK,
				SiteLatencyMs: p.SiteLatencyMs,
				LoopLatencyMs: p.LoopLatencyMs,
				Requests:      p.Requests,
				AttackHits:    p.AttackHits,
				Status4xx:     p.Status4xx,
				Status5xx:     p.Status5xx,
				Status429:     p.Status429,
				PortAttempts:  p.PortAttempts,
				ThreatScore:   p.ThreatScore,
				DefenseScore:  max(0, 100-p.ThreatScore),
			})
		}
		dst.HistoryByAsset[id] = conv
		changed = true
	}

	for id, cur := range legacy.LogCursors {
		if _, exists := dst.LogCursors[id]; !exists {
			dst.LogCursors[id] = cur
			changed = true
		}
	}

	if len(dst.Events) == 0 && len(legacy.Events) > 0 {
		for _, ev := range legacy.Events {
			dst.Events = append(dst.Events, BusinessSecurityEvent{
				ID:               ev.ID,
				DedupKey:         ev.DedupKey,
				Scope:            "business",
				Layer:            "cross_layer",
				AssetID:          ev.InstanceID,
				AssetName:        ev.InstanceName,
				AssetKind:        BusinessKindNewAPI,
				SensitivityGroup: SensitivityCore,
				ServerID:         ev.ServerID,
				ServerName:       ev.ServerName,
				Category:         "ioc_attack",
				RuleKind:         ev.RuleKind,
				RuleName:         ev.RuleName,
				Severity:         ev.Severity,
				Status:           ev.Status,
				Title:            ev.Title,
				Summary:          ev.Summary,
				MetricText:       ev.MetricText,
				ThresholdText:    ev.ThresholdText,
				DataSource:       ev.DataSource,
				SourceIPs:        slices.Clone(ev.SourceIPs),
				TargetPaths:      slices.Clone(ev.TargetPaths),
				TargetPorts:      slices.Clone(ev.TargetPorts),
				HitCount:         ev.HitCount,
				EvidenceSamples:  slices.Clone(ev.EvidenceSamples),
				FirstSeenAt:      ev.FirstSeenAt,
				LastSeenAt:       ev.LastSeenAt,
				AcknowledgedAt:   ev.AcknowledgedAt,
				ResolvedAt:       ev.ResolvedAt,
			})
		}
		changed = true
	}

	if changed || len(legacy.Snapshots) > 0 || len(legacy.HistoryByInstance) > 0 || len(legacy.LogCursors) > 0 || len(legacy.Events) > 0 {
		dst.MigratedFromNewAPI = true
		changed = true
	}

	return changed
}

// BusinessDiscoveryKey builds a stable normalized key for a discovered business candidate.
func BusinessDiscoveryKey(serverID string, kind BusinessKind, identifier string) string {
	return fmt.Sprintf("%s|%s|%s",
		strings.TrimSpace(serverID),
		strings.ToLower(strings.TrimSpace(string(kind))),
		strings.ToLower(strings.TrimSpace(identifier)),
	)
}

func nonNilStrings(in []string) []string {
	if in == nil {
		return []string{}
	}
	return slices.Clone(in)
}

func nonNilInts(in []int) []int {
	if in == nil {
		return []int{}
	}
	return slices.Clone(in)
}

func ensureBusinessRuntimeDefaults(rt *BusinessRuntimeState) {
	if rt == nil {
		return
	}
	if rt.Discoveries == nil {
		rt.Discoveries = []BusinessDiscoveredCandidate{}
	}
	if rt.HostSnapshots == nil {
		rt.HostSnapshots = make(map[string]*HostDefenseSnapshot)
	}
	if rt.AssetSnapshots == nil {
		rt.AssetSnapshots = make(map[string]*BusinessAssetSnapshot)
	}
	if rt.BackupSnapshots == nil {
		rt.BackupSnapshots = make(map[string]*BackupTargetSnapshot)
	}
	if rt.CTSnapshots == nil {
		rt.CTSnapshots = make(map[string]*CTDomainSnapshot)
	}
	if rt.DualVerifications == nil {
		rt.DualVerifications = []DualVerificationReport{}
	}
	if rt.HistoryByAsset == nil {
		rt.HistoryByAsset = make(map[string][]BusinessSamplePoint)
	}
	if rt.Events == nil {
		rt.Events = []BusinessSecurityEvent{}
	}
	if rt.AttackChains == nil {
		rt.AttackChains = []AttackChainFinding{}
	}
	if rt.LogCursors == nil {
		rt.LogCursors = make(map[string]NewAPILogCursor)
	}
}

func cloneBusinessAsset(a BusinessAsset) BusinessAsset {
	cp := a
	cp.PeerServerIDs = slices.Clone(a.PeerServerIDs)
	cp.Domains = slices.Clone(a.Domains)
	cp.ProtectedPaths = slices.Clone(a.ProtectedPaths)
	cp.CustomHeaders = cloneStringMap(a.CustomHeaders)
	cp.AuthHardening = slices.Clone(a.AuthHardening)
	cp.TunnelAllowedPorts = slices.Clone(a.TunnelAllowedPorts)
	cp.MeshExpectedSubnets = slices.Clone(a.MeshExpectedSubnets)
	cp.ExpectedPublicPorts = slices.Clone(a.ExpectedPublicPorts)
	cp.SensitivePorts = slices.Clone(a.SensitivePorts)
	cp.TrustedIPs = slices.Clone(a.TrustedIPs)
	cp.CCIgnorePaths = slices.Clone(a.CCIgnorePaths)
	cp.RetiredTargets = slices.Clone(a.RetiredTargets)
	return cp
}

// NormalizeBusinessBackupTarget cleans and clamps fields of a backup monitoring target.
func NormalizeBusinessBackupTarget(in BusinessBackupTarget) BusinessBackupTarget {
	out := in
	out.ID = strings.TrimSpace(out.ID)
	out.Name = strings.TrimSpace(out.Name)
	out.ServerID = strings.TrimSpace(out.ServerID)
	out.AssetID = strings.TrimSpace(out.AssetID)
	out.BackupDir = strings.TrimSpace(out.BackupDir)
	out.FilePattern = strings.TrimSpace(out.FilePattern)
	if out.FilePattern == "" {
		out.FilePattern = "*"
	}
	if out.MaxAgeHours <= 0 {
		out.MaxAgeHours = 24
	} else if out.MaxAgeHours > 8760 {
		out.MaxAgeHours = 8760
	}
	if out.MinSizeBytes < 0 {
		out.MinSizeBytes = 0
	}
	if out.MaxSizeDropPercent <= 0 {
		out.MaxSizeDropPercent = 50
	} else if out.MaxSizeDropPercent > 99 {
		out.MaxSizeDropPercent = 99
	}
	if out.DrillIntervalDays < 0 {
		out.DrillIntervalDays = 0
	} else if out.DrillIntervalDays > 3650 {
		out.DrillIntervalDays = 3650
	}
	out.LastDrillNote = strings.TrimSpace(out.LastDrillNote)
	switch strings.ToLower(strings.TrimSpace(out.DBEngine)) {
	case "mysql", "mariadb":
		out.DBEngine = "mysql"
	case "postgres", "postgresql", "pg":
		out.DBEngine = "postgres"
	default:
		out.DBEngine = ""
	}
	out.DBBackupUser = strings.TrimSpace(out.DBBackupUser)
	out.DBContainerName = strings.TrimSpace(out.DBContainerName)
	out.Notes = strings.TrimSpace(out.Notes)
	return out
}

func cloneBusinessBackupTarget(in BusinessBackupTarget) BusinessBackupTarget {
	cp := in
	if in.LastDrillAt != nil {
		t := *in.LastDrillAt
		cp.LastDrillAt = &t
	}
	return cp
}

func cloneBusinessBackupTargets(in []BusinessBackupTarget) []BusinessBackupTarget {
	if len(in) == 0 {
		return []BusinessBackupTarget{}
	}
	out := make([]BusinessBackupTarget, len(in))
	for i, bt := range in {
		out[i] = cloneBusinessBackupTarget(bt)
	}
	return out
}

func cloneBackupTargetSnapshot(in *BackupTargetSnapshot) *BackupTargetSnapshot {
	if in == nil {
		return nil
	}
	cp := *in
	if in.LatestFileMtime != nil {
		t := *in.LatestFileMtime
		cp.LatestFileMtime = &t
	}
	cp.HistoricalSizes = slices.Clone(in.HistoricalSizes)
	cp.DBPrivilegeIssues = slices.Clone(in.DBPrivilegeIssues)
	cp.Issues = slices.Clone(in.Issues)
	return &cp
}

func cloneCTDomainSnapshot(in *CTDomainSnapshot) *CTDomainSnapshot {
	if in == nil {
		return nil
	}
	cp := *in
	cp.ShadowSubdomains = slices.Clone(in.ShadowSubdomains)
	if len(in.RecentCerts) > 0 {
		cp.RecentCerts = make([]CTCertRecord, len(in.RecentCerts))
		for i, c := range in.RecentCerts {
			cc := c
			cc.DNSNames = slices.Clone(c.DNSNames)
			cp.RecentCerts[i] = cc
		}
	}
	return &cp
}

func cloneDualVerificationReport(in DualVerificationReport) DualVerificationReport {
	cp := in
	cp.AssetIDs = slices.Clone(in.AssetIDs)
	cp.ServerIDs = slices.Clone(in.ServerIDs)
	cp.EventIDs = slices.Clone(in.EventIDs)
	cp.ChainIDs = slices.Clone(in.ChainIDs)
	cp.PositiveChecks = slices.Clone(in.PositiveChecks)
	if cp.PositiveChecks == nil {
		cp.PositiveChecks = []DualVerificationCheckItem{}
	}
	cp.NegativeChecks = slices.Clone(in.NegativeChecks)
	if cp.NegativeChecks == nil {
		cp.NegativeChecks = []DualVerificationCheckItem{}
	}
	cp.AutoResolvedEvents = slices.Clone(in.AutoResolvedEvents)
	return cp
}

func cloneBusinessSettings(in BusinessSettings) BusinessSettings {
	cp := in
	cp.TrustedIPs = slices.Clone(in.TrustedIPs)
	cp.TrustedCDNCIDRs = slices.Clone(in.TrustedCDNCIDRs)
	cp.CCIgnorePaths = slices.Clone(in.CCIgnorePaths)
	cp.CTAllowedSubdomains = slices.Clone(in.CTAllowedSubdomains)
	cp.BackupTargets = cloneBusinessBackupTargets(in.BackupTargets)
	cp.Rules = slices.Clone(in.Rules)
	cp.HostPolicies = cloneHostAuditPoliciesMap(in.HostPolicies)
	cp.IgnoredDiscoveries = slices.Clone(in.IgnoredDiscoveries)
	if in.Assets != nil {
		cp.Assets = make([]BusinessAsset, len(in.Assets))
		for i, a := range in.Assets {
			cp.Assets[i] = cloneBusinessAsset(a)
		}
	} else {
		cp.Assets = []BusinessAsset{}
	}
	return cp
}

func cloneBusinessDiscovery(d BusinessDiscoveredCandidate) BusinessDiscoveredCandidate {
	cp := d
	cp.Domains = slices.Clone(d.Domains)
	cp.SensitivePorts = slices.Clone(d.SensitivePorts)
	cp.MatchReasons = slices.Clone(d.MatchReasons)
	return cp
}

func cloneHostDefenseSnapshot(in *HostDefenseSnapshot) *HostDefenseSnapshot {
	if in == nil {
		return nil
	}
	cp := *in
	if in.Blackhole443.CheckedAt != nil {
		t := *in.Blackhole443.CheckedAt
		cp.Blackhole443.CheckedAt = &t
	}
	cp.Blackhole443.LeakedSANs = slices.Clone(in.Blackhole443.LeakedSANs)
	cp.NetworkBoundary = slices.Clone(in.NetworkBoundary)
	cp.SSRFRisk.PublicWebIndicators = slices.Clone(in.SSRFRisk.PublicWebIndicators)
	cp.SSRFRisk.LocalHighRiskListeners = slices.Clone(in.SSRFRisk.LocalHighRiskListeners)
	cp.PrivilegeInversions = slices.Clone(in.PrivilegeInversions)
	cp.SSHDPosture.WeakFindings = slices.Clone(in.SSHDPosture.WeakFindings)
	cp.SSHDPosture.ExemptedFindings = slices.Clone(in.SSHDPosture.ExemptedFindings)
	if len(in.ContainerRisks) > 0 {
		cp.ContainerRisks = make([]ContainerSecurityFinding, len(in.ContainerRisks))
		for i, c := range in.ContainerRisks {
			cc := c
			cc.Issues = slices.Clone(c.Issues)
			cc.ExemptedIssues = slices.Clone(c.ExemptedIssues)
			cp.ContainerRisks[i] = cc
		}
	}
	if len(in.SystemdSandboxRisks) > 0 {
		cp.SystemdSandboxRisks = make([]SystemdSandboxFinding, len(in.SystemdSandboxRisks))
		for i, s := range in.SystemdSandboxRisks {
			sc := s
			sc.MissingProtections = slices.Clone(s.MissingProtections)
			cp.SystemdSandboxRisks[i] = sc
		}
	}
	cp.TunnelMesh.FRPProcesses = slices.Clone(in.TunnelMesh.FRPProcesses)
	cp.TunnelMesh.FRPIssues = slices.Clone(in.TunnelMesh.FRPIssues)
	cp.TunnelMesh.AdvertisedSubnets = slices.Clone(in.TunnelMesh.AdvertisedSubnets)
	cp.TunnelMesh.WireGuardInterfaces = slices.Clone(in.TunnelMesh.WireGuardInterfaces)
	cp.TunnelMesh.WireGuardBroadPeers = slices.Clone(in.TunnelMesh.WireGuardBroadPeers)
	cp.TunnelMesh.PolicyRouteAnomalies = slices.Clone(in.TunnelMesh.PolicyRouteAnomalies)
	cp.TunnelMesh.DockerBridgeSubnets = slices.Clone(in.TunnelMesh.DockerBridgeSubnets)
	cp.TunnelMesh.RouteAnomalies = slices.Clone(in.TunnelMesh.RouteAnomalies)
	cp.EgressAudit.EgressRulesFound = slices.Clone(in.EgressAudit.EgressRulesFound)
	cp.EgressAudit.Issues = slices.Clone(in.EgressAudit.Issues)
	if len(in.Components) > 0 {
		cp.Components = make([]HostComponentFingerprint, len(in.Components))
		for i, comp := range in.Components {
			cc := comp
			cc.LoadedModules = slices.Clone(comp.LoadedModules)
			cp.Components[i] = cc
		}
	}
	cp.WebrootFindings = slices.Clone(in.WebrootFindings)
	cp.ExemptedRules = slices.Clone(in.ExemptedRules)
	return &cp
}

func cloneBusinessAssetSnapshot(in *BusinessAssetSnapshot) *BusinessAssetSnapshot {
	if in == nil {
		return nil
	}
	cp := *in
	if in.PostureCollectedAt != nil {
		t := *in.PostureCollectedAt
		cp.PostureCollectedAt = &t
	}
	if in.ActiveProbeAt != nil {
		t := *in.ActiveProbeAt
		cp.ActiveProbeAt = &t
	}
	if in.Container.StartedAt != nil {
		t := *in.Container.StartedAt
		cp.Container.StartedAt = &t
	}
	cp.Container.PublicBindings = slices.Clone(in.Container.PublicBindings)
	if in.Site.TLSExpiryAt != nil {
		t := *in.Site.TLSExpiryAt
		cp.Site.TLSExpiryAt = &t
	}
	if in.Site.CheckedAt != nil {
		t := *in.Site.CheckedAt
		cp.Site.CheckedAt = &t
	}
	cp.Site.CertSANs = slices.Clone(in.Site.CertSANs)
	cp.Site.CertSANCrossGroup = slices.Clone(in.Site.CertSANCrossGroup)
	if in.Site.OriginDirect != nil {
		od := *in.Site.OriginDirect
		cp.Site.OriginDirect = &od
	}
	if in.GatewayAudit != nil {
		ga := *in.GatewayAudit
		ga.MatchedServerNames = slices.Clone(in.GatewayAudit.MatchedServerNames)
		ga.WeakTLSConfig = slices.Clone(in.GatewayAudit.WeakTLSConfig)
		ga.SensitivePathsUnblocked = slices.Clone(in.GatewayAudit.SensitivePathsUnblocked)
		ga.CaseInsensitiveBypassRisk = slices.Clone(in.GatewayAudit.CaseInsensitiveBypassRisk)
		ga.BaotaOverwriteRisk = slices.Clone(in.GatewayAudit.BaotaOverwriteRisk)
		if in.GatewayAudit.TrustedProxyAudit != nil {
			tp := *in.GatewayAudit.TrustedProxyAudit
			tp.ConfiguredValues = slices.Clone(in.GatewayAudit.TrustedProxyAudit.ConfiguredValues)
			tp.DockerBridgeSubnets = slices.Clone(in.GatewayAudit.TrustedProxyAudit.DockerBridgeSubnets)
			tp.Issues = slices.Clone(in.GatewayAudit.TrustedProxyAudit.Issues)
			ga.TrustedProxyAudit = &tp
		}
		ga.ActiveMutationResults = slices.Clone(in.GatewayAudit.ActiveMutationResults)
		ga.Issues = slices.Clone(in.GatewayAudit.Issues)
		cp.GatewayAudit = &ga
	}
	if in.TunnelAudit != nil {
		ta := *in.TunnelAudit
		if in.TunnelAudit.ForceTLS != nil {
			b := *in.TunnelAudit.ForceTLS
			ta.ForceTLS = &b
		}
		if in.TunnelAudit.PerProxyEncryption != nil {
			b := *in.TunnelAudit.PerProxyEncryption
			ta.PerProxyEncryption = &b
		}
		ta.ActualControlPorts = slices.Clone(in.TunnelAudit.ActualControlPorts)
		ta.DeadTargets = slices.Clone(in.TunnelAudit.DeadTargets)
		ta.MeshSubnetRoutes = slices.Clone(in.TunnelAudit.MeshSubnetRoutes)
		ta.WireGuardInterfaces = slices.Clone(in.TunnelAudit.WireGuardInterfaces)
		ta.WireGuardBroadPeers = slices.Clone(in.TunnelAudit.WireGuardBroadPeers)
		ta.PolicyRouteAnomalies = slices.Clone(in.TunnelAudit.PolicyRouteAnomalies)
		ta.PeerNodesChecked = slices.Clone(in.TunnelAudit.PeerNodesChecked)
		ta.Issues = slices.Clone(in.TunnelAudit.Issues)
		cp.TunnelAudit = &ta
	}
	if in.CMSAudit != nil {
		ca := *in.CMSAudit
		ca.Plugins = slices.Clone(in.CMSAudit.Plugins)
		ca.PluginVersions = slices.Clone(in.CMSAudit.PluginVersions)
		ca.BackupResidues = slices.Clone(in.CMSAudit.BackupResidues)
		ca.RecentModifiedScripts = slices.Clone(in.CMSAudit.RecentModifiedScripts)
		ca.Issues = slices.Clone(in.CMSAudit.Issues)
		cp.CMSAudit = &ca
	}
	if in.AdminAudit != nil {
		aa := *in.AdminAudit
		aa.ControlsDeclared = slices.Clone(in.AdminAudit.ControlsDeclared)
		aa.DetectedControls = slices.Clone(in.AdminAudit.DetectedControls)
		aa.MissingHardening = slices.Clone(in.AdminAudit.MissingHardening)
		cp.AdminAudit = &aa
	}
	if in.RetiredAudit != nil {
		ra := *in.RetiredAudit
		ra.Targets = slices.Clone(in.RetiredAudit.Targets)
		cp.RetiredAudit = &ra
	}
	if len(in.TopAttackers) > 0 {
		cp.TopAttackers = make([]NewAPIAttackerStat, len(in.TopAttackers))
		for i, a := range in.TopAttackers {
			ac := a
			ac.TopRules = slices.Clone(a.TopRules)
			ac.SamplePaths = slices.Clone(a.SamplePaths)
			if a.Geo != nil {
				g := *a.Geo
				ac.Geo = &g
			}
			cp.TopAttackers[i] = ac
		}
	}
	cp.TopTargets = slices.Clone(in.TopTargets)
	cp.SensitivePorts = slices.Clone(in.SensitivePorts)
	if in.NewAPIBusiness.PolledAt != nil {
		t := *in.NewAPIBusiness.PolledAt
		cp.NewAPIBusiness.PolledAt = &t
	}
	return &cp
}

func cloneBusinessSecurityEvent(ev BusinessSecurityEvent) BusinessSecurityEvent {
	cp := ev
	cp.SourceIPs = slices.Clone(ev.SourceIPs)
	cp.IPGeos = CloneIPGeos(ev.IPGeos)
	cp.TargetPaths = slices.Clone(ev.TargetPaths)
	cp.TargetPorts = slices.Clone(ev.TargetPorts)
	cp.EvidenceSamples = slices.Clone(ev.EvidenceSamples)
	if ev.AcknowledgedAt != nil {
		t := *ev.AcknowledgedAt
		cp.AcknowledgedAt = &t
	}
	if ev.ResolvedAt != nil {
		t := *ev.ResolvedAt
		cp.ResolvedAt = &t
	}
	return cp
}

func cloneAttackChainFinding(c AttackChainFinding) AttackChainFinding {
	cp := c
	cp.RemediationSteps = slices.Clone(c.RemediationSteps)
	cp.ServerIDs = slices.Clone(c.ServerIDs)
	cp.ServerNames = slices.Clone(c.ServerNames)
	cp.AssetIDs = slices.Clone(c.AssetIDs)
	cp.AssetNames = slices.Clone(c.AssetNames)
	cp.Steps = slices.Clone(c.Steps)
	return cp
}

func cloneBusinessRuntimeState(in *BusinessRuntimeState) *BusinessRuntimeState {
	if in == nil {
		return DefaultBusinessRuntimeState()
	}
	cp := &BusinessRuntimeState{
		Discoveries:        make([]BusinessDiscoveredCandidate, len(in.Discoveries)),
		HostSnapshots:      make(map[string]*HostDefenseSnapshot, len(in.HostSnapshots)),
		AssetSnapshots:     make(map[string]*BusinessAssetSnapshot, len(in.AssetSnapshots)),
		BackupSnapshots:    make(map[string]*BackupTargetSnapshot, len(in.BackupSnapshots)),
		CTSnapshots:        make(map[string]*CTDomainSnapshot, len(in.CTSnapshots)),
		DualVerifications:  make([]DualVerificationReport, len(in.DualVerifications)),
		HistoryByAsset:     make(map[string][]BusinessSamplePoint, len(in.HistoryByAsset)),
		Events:             make([]BusinessSecurityEvent, len(in.Events)),
		AttackChains:       make([]AttackChainFinding, len(in.AttackChains)),
		LogCursors:         make(map[string]NewAPILogCursor, len(in.LogCursors)),
		LastDiscoveryError: in.LastDiscoveryError,
		MigratedFromNewAPI: in.MigratedFromNewAPI,
	}
	for i, d := range in.Discoveries {
		cp.Discoveries[i] = cloneBusinessDiscovery(d)
	}
	for k, v := range in.HostSnapshots {
		cp.HostSnapshots[k] = cloneHostDefenseSnapshot(v)
	}
	for k, v := range in.AssetSnapshots {
		cp.AssetSnapshots[k] = cloneBusinessAssetSnapshot(v)
	}
	for k, v := range in.BackupSnapshots {
		cp.BackupSnapshots[k] = cloneBackupTargetSnapshot(v)
	}
	for k, v := range in.CTSnapshots {
		cp.CTSnapshots[k] = cloneCTDomainSnapshot(v)
	}
	for i, v := range in.DualVerifications {
		cp.DualVerifications[i] = cloneDualVerificationReport(v)
	}
	for k, pts := range in.HistoryByAsset {
		cp.HistoryByAsset[k] = slices.Clone(pts)
	}
	for i, ev := range in.Events {
		cp.Events[i] = cloneBusinessSecurityEvent(ev)
	}
	for i, c := range in.AttackChains {
		cp.AttackChains[i] = cloneAttackChainFinding(c)
	}
	for k, cur := range in.LogCursors {
		cc := cur
		if cur.LastAdminPollAt != nil {
			t := *cur.LastAdminPollAt
			cc.LastAdminPollAt = &t
		}
		cp.LogCursors[k] = cc
	}
	if in.LastDiscoveryAt != nil {
		t := *in.LastDiscoveryAt
		cp.LastDiscoveryAt = &t
	}
	if in.LastPostureSweepAt != nil {
		t := *in.LastPostureSweepAt
		cp.LastPostureSweepAt = &t
	}
	if in.LastCTScanAt != nil {
		t := *in.LastCTScanAt
		cp.LastCTScanAt = &t
	}
	return cp
}
