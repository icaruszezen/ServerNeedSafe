package vault

import (
	"fmt"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"time"
)

// NewAPIThreatLevel classifies the current security threat posture of a monitored NewAPI instance.
type NewAPIThreatLevel string

const (
	NewAPIThreatSafe        NewAPIThreatLevel = "safe"
	NewAPIThreatElevated    NewAPIThreatLevel = "elevated"
	NewAPIThreatUnderAttack NewAPIThreatLevel = "under_attack"
	NewAPIThreatCritical    NewAPIThreatLevel = "critical"
	NewAPIThreatUnknown     NewAPIThreatLevel = "unknown"
)

// NewAPIFaultDomain distinguishes where an availability fault originates using dual-perspective probing.
type NewAPIFaultDomain string

const (
	NewAPIFaultHealthy        NewAPIFaultDomain = "healthy"
	NewAPIFaultContainerDown  NewAPIFaultDomain = "container_down"
	NewAPIFaultAppUnresponsive NewAPIFaultDomain = "app_unresponsive"
	NewAPIFaultProxyOrNetwork NewAPIFaultDomain = "proxy_or_network_error"
	NewAPIFaultTLSWarning     NewAPIFaultDomain = "tls_warning"
	NewAPIFaultDegraded       NewAPIFaultDomain = "degraded"
	NewAPIFaultUnknown        NewAPIFaultDomain = "unknown"
)

// NewAPIRule defines an individual deterministic security, container, website, or business detection rule.
type NewAPIRule struct {
	Kind              string  `json:"kind"`
	Category          string  `json:"category"` // credential_bruteforce, endpoint_abuse, admin_vuln_scan, sensitive_port_probe, traffic_dos, business_anomaly, container_health, site_availability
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

// NewAPIInstance defines a monitored NewAPI deployment bound to a managed SSH host.
// Stored encrypted inside SecretsState.NewAPISettings so AdminToken, CustomHeaders, and Proxy URLs stay protected.
type NewAPIInstance struct {
	ID               string            `json:"id"`
	Name             string            `json:"name"`
	ServerID         string            `json:"server_id"`
	Enabled          bool              `json:"enabled"`
	ContainerID      string            `json:"container_id,omitempty"`
	ContainerName    string            `json:"container_name"`
	ContainerImage   string            `json:"container_image,omitempty"`
	ContainerPort    int               `json:"container_port"` // default 3000
	LoopbackURL      string            `json:"loopback_url,omitempty"`
	SiteURL          string            `json:"site_url,omitempty"`
	CheckHomepage    bool              `json:"check_homepage,omitempty"`
	SkipTLSVerify    bool              `json:"skip_tls_verify,omitempty"`
	CustomUserAgent  string            `json:"custom_user_agent,omitempty"`
	CustomHeaders    map[string]string `json:"custom_headers,omitempty"` // encrypted at rest
	HTTPProxyURL     string            `json:"http_proxy_url,omitempty"` // encrypted at rest
	ReverseProxyType string            `json:"reverse_proxy_type,omitempty"` // auto, nginx, caddy, traefik, 1panel, bt, none
	AccessLogPath    string            `json:"access_log_path,omitempty"`
	SensitivePorts   []int             `json:"sensitive_ports,omitempty"` // auto-inferred + custom watched business ports
	TrustedIPs       []string          `json:"trusted_ips,omitempty"`     // per-instance IP/CIDR whitelist
	CCIgnorePaths    []string          `json:"cc_ignore_paths,omitempty"` // per-instance extra path prefixes ignored by CC detection
	AdminAPIEndpoint string            `json:"admin_api_endpoint,omitempty"`
	AdminToken       string            `json:"admin_token,omitempty"`   // encrypted at rest
	AdminUserID      int               `json:"admin_user_id,omitempty"` // New-Api-User header, default 1
	AutoDiscovered   bool              `json:"auto_discovered,omitempty"`
	Notes            string            `json:"notes,omitempty"`
	CreatedAt        time.Time         `json:"created_at"`
	UpdatedAt        time.Time         `json:"updated_at"`
}

// NewAPIInstanceView is the secret-redacted representation returned to HTTP APIs.
type NewAPIInstanceView struct {
	ID               string    `json:"id"`
	Name             string    `json:"name"`
	ServerID         string    `json:"server_id"`
	Enabled          bool      `json:"enabled"`
	ContainerID      string    `json:"container_id,omitempty"`
	ContainerName    string    `json:"container_name"`
	ContainerImage   string    `json:"container_image,omitempty"`
	ContainerPort    int       `json:"container_port"`
	LoopbackURL      string    `json:"loopback_url,omitempty"`
	SiteURL          string    `json:"site_url,omitempty"`
	CheckHomepage    bool      `json:"check_homepage"`
	SkipTLSVerify    bool      `json:"skip_tls_verify"`
	CustomUserAgent  string    `json:"custom_user_agent,omitempty"`
	CustomHeaderKeys []string  `json:"custom_header_keys"`
	HasHTTPProxy     bool      `json:"has_http_proxy"`
	HTTPProxyDisplay string    `json:"http_proxy_display,omitempty"`
	ReverseProxyType string    `json:"reverse_proxy_type"`
	AccessLogPath    string    `json:"access_log_path,omitempty"`
	SensitivePorts   []int     `json:"sensitive_ports"`
	TrustedIPs       []string  `json:"trusted_ips"`
	CCIgnorePaths    []string  `json:"cc_ignore_paths"`
	AdminAPIEndpoint string    `json:"admin_api_endpoint,omitempty"`
	HasAdminToken    bool      `json:"has_admin_token"`
	AdminUserID      int       `json:"admin_user_id"`
	AutoDiscovered   bool      `json:"auto_discovered"`
	Notes            string    `json:"notes,omitempty"`
	CreatedAt        time.Time `json:"created_at"`
	UpdatedAt        time.Time `json:"updated_at"`
}

// NewAPISettings configures the 7x24 NewAPI security monitor inside secrets.enc.
type NewAPISettings struct {
	Enabled              bool             `json:"enabled"`
	IntervalSec          int              `json:"interval_sec"`            // 20..3600, default 60
	AdminAPIIntervalSec  int              `json:"admin_api_interval_sec"`  // 60..3600, default 180
	DiscoveryIntervalMin int              `json:"discovery_interval_min"`  // 5..1440, default 15
	MaxLogLinesPerSweep  int              `json:"max_log_lines_per_sweep"` // 200..10000, default 2000
	OverloadCPUThreshold float64          `json:"overload_cpu_threshold"`  // 50..99, default 85
	RetentionPoints      int              `json:"retention_points"`        // 30..2000, default 360
	MaxEvents            int              `json:"max_events"`              // 100..5000, default 1000
	TrustedIPs           []string         `json:"trusted_ips"`                 // global IP/CIDR whitelist
	TrustedCDNCIDRs      []string         `json:"trusted_cdn_cidrs,omitempty"` // optional extra CDN/proxy CIDRs skipped in single-IP CC aggregation
	CCIgnorePaths        []string         `json:"cc_ignore_paths,omitempty"`   // global extra LLM/business API prefixes excluded from CC detection
	SyncToAlertCenter    bool             `json:"sync_to_alert_center"`      // default true
	NotifyWebhook        bool             `json:"notify_webhook"`          // default true
	ReuseMonitorWebhook  bool             `json:"reuse_monitor_webhook"`   // default true
	ReuseAIPatrolWebhook bool             `json:"reuse_ai_patrol_webhook"` // default false
	NotifyQQBot          bool             `json:"notify_qqbot"`            // default true
	CustomWebhookURL     string           `json:"custom_webhook_url,omitempty"`
	Rules                []NewAPIRule     `json:"rules"`
	Instances            []NewAPIInstance `json:"instances"`
	IgnoredDiscoveries   []string         `json:"ignored_discoveries,omitempty"` // "server_id|container_name"
	Initialized          bool             `json:"initialized,omitempty"`
}

// NewAPISettingsView is the secret-redacted settings payload returned to the Web UI.
type NewAPISettingsView struct {
	Enabled              bool                 `json:"enabled"`
	IntervalSec          int                  `json:"interval_sec"`
	AdminAPIIntervalSec  int                  `json:"admin_api_interval_sec"`
	DiscoveryIntervalMin int                  `json:"discovery_interval_min"`
	MaxLogLinesPerSweep  int                  `json:"max_log_lines_per_sweep"`
	OverloadCPUThreshold float64              `json:"overload_cpu_threshold"`
	RetentionPoints      int                  `json:"retention_points"`
	MaxEvents            int                  `json:"max_events"`
	TrustedIPs           []string             `json:"trusted_ips"`
	CCIgnorePaths        []string             `json:"cc_ignore_paths"`
	SyncToAlertCenter    bool                 `json:"sync_to_alert_center"`
	NotifyWebhook        bool                 `json:"notify_webhook"`
	ReuseMonitorWebhook  bool                 `json:"reuse_monitor_webhook"`
	ReuseAIPatrolWebhook bool                 `json:"reuse_ai_patrol_webhook"`
	NotifyQQBot          bool                 `json:"notify_qqbot"`
	HasCustomWebhook     bool                 `json:"has_custom_webhook"`
	CustomWebhookDisplay string               `json:"custom_webhook_display,omitempty"`
	Rules                []NewAPIRule         `json:"rules"`
	Instances            []NewAPIInstanceView `json:"instances"`
	IgnoredDiscoveries   []string             `json:"ignored_discoveries"`
}

// NewAPIDiscoveredCandidate represents an unmonitored NewAPI deployment found on a server.
type NewAPIDiscoveredCandidate struct {
	Key              string    `json:"key"` // server_id|container_name
	ServerID         string    `json:"server_id"`
	ServerName       string    `json:"server_name"`
	ServerHost       string    `json:"server_host"`
	ContainerID      string    `json:"container_id,omitempty"`
	ContainerName    string    `json:"container_name"`
	ContainerImage   string    `json:"container_image,omitempty"`
	ContainerState   string    `json:"container_state"`
	ContainerStatus  string    `json:"container_status,omitempty"`
	DetectedPort        int       `json:"detected_port"`
	InferredSiteURL     string    `json:"inferred_site_url,omitempty"`
	InferredLoopbackURL string    `json:"inferred_loopback_url,omitempty"`
	InferredProxy       string    `json:"inferred_proxy,omitempty"`
	InferredLogPath  string    `json:"inferred_log_path,omitempty"`
	SensitivePorts   []int     `json:"sensitive_ports,omitempty"`
	Confidence       string    `json:"confidence"` // high, medium
	MatchReasons     []string  `json:"match_reasons"`
	APIStatusVersion string    `json:"api_status_version,omitempty"`
	SystemName       string    `json:"system_name,omitempty"`
	DiscoveredAt     time.Time `json:"discovered_at"`
}

// NewAPIContainerStatus captures container health, crash/OOM state, and lightweight resource metrics.
type NewAPIContainerStatus struct {
	Found           bool       `json:"found"`
	ContainerID     string     `json:"container_id,omitempty"`
	ContainerName   string     `json:"container_name,omitempty"`
	Image           string     `json:"image,omitempty"`
	State           string     `json:"state"` // running, restarting, exited, paused, dead, missing
	StatusText      string     `json:"status_text,omitempty"`
	Health          string     `json:"health,omitempty"` // healthy, unhealthy, starting, none
	Running         bool       `json:"running"`
	OOMKilled       bool       `json:"oom_killed"`
	ExitCode        int        `json:"exit_code"`
	RestartCount    int        `json:"restart_count"`
	RestartDelta    int        `json:"restart_delta"`
	StartedAt       *time.Time `json:"started_at,omitempty"`
	UptimeSec       int64      `json:"uptime_sec,omitempty"`
	CPUPercent      float64    `json:"cpu_percent,omitempty"`
	MemUsedMB       float64    `json:"mem_used_mb,omitempty"`
	MemLimitMB      float64    `json:"mem_limit_mb,omitempty"`
	MemPercent      float64    `json:"mem_percent,omitempty"`
	ExposedPublicly bool       `json:"exposed_publicly"`
	PublicBindings  []string   `json:"public_bindings,omitempty"`
}

// NewAPISiteProbeStatus captures external HTTPS reachability, TLS certificate status, and /api/status validation.
type NewAPISiteProbeStatus struct {
	Configured  bool       `json:"configured"`
	URL         string     `json:"url,omitempty"`
	Reachable   bool       `json:"reachable"`
	StatusCode  int        `json:"status_code"`
	LatencyMs   int64      `json:"latency_ms"`
	TLSEnabled  bool       `json:"tls_enabled"`
	TLSValid    bool       `json:"tls_valid"`
	TLSExpiryAt *time.Time `json:"tls_expiry_at,omitempty"`
	TLSDaysLeft int        `json:"tls_days_left"`
	TLSIssuer   string     `json:"tls_issuer,omitempty"`
	APIStatusOK bool       `json:"api_status_ok"`
	APIVersion  string     `json:"api_version,omitempty"`
	SystemName  string     `json:"system_name,omitempty"`
	HomepageOK  bool       `json:"homepage_ok"`
	Error       string     `json:"error,omitempty"`
	CheckedAt   *time.Time `json:"checked_at,omitempty"`
}

// NewAPILoopbackStatus captures the in-host localhost probe for fault-domain isolation.
type NewAPILoopbackStatus struct {
	Checked     bool   `json:"checked"`
	URL         string `json:"url,omitempty"`
	Reachable   bool   `json:"reachable"`
	StatusCode  int    `json:"status_code"`
	LatencyMs   int64  `json:"latency_ms"`
	APIStatusOK bool   `json:"api_status_ok"`
	Error       string `json:"error,omitempty"`
}

// NewAPIAttackerStat aggregates suspicious request activity by client IP.
type NewAPIAttackerStat struct {
	IP             string        `json:"ip"`
	TotalHits      int           `json:"total_hits"`
	AttackHits     int           `json:"attack_hits"`
	LoginFails     int           `json:"login_fails,omitempty"`
	APIKeyFails    int           `json:"api_key_fails,omitempty"`
	ScanHits       int           `json:"scan_hits,omitempty"`
	PortAttempts   int           `json:"port_attempts,omitempty"`
	RateLimited429 int           `json:"rate_limited_429,omitempty"`
	TopRules       []string      `json:"top_rules,omitempty"`
	SamplePaths    []string      `json:"sample_paths,omitempty"`
	MaxSeverity    AlertSeverity `json:"max_severity"`
	IsPrivateOrCDN bool          `json:"is_private_or_cdn,omitempty"`
	Geo            *IPGeoInfo    `json:"geo,omitempty"`
	LastSeenAt     time.Time     `json:"last_seen_at"`
}

// NewAPITargetHit counts suspicious hits per endpoint path or business port.
type NewAPITargetHit struct {
	Target   string `json:"target"`
	Kind     string `json:"kind"` // path, port
	Category string `json:"category"`
	Hits     int    `json:"hits"`
	UniqueIP int    `json:"unique_ip"`
}

// NewAPIPortExposure describes a watched sensitive business port on the host running NewAPI.
type NewAPIPortExposure struct {
	Port           int    `json:"port"`
	ServiceLabel   string `json:"service_label"`
	Listening      bool   `json:"listening"`
	PublicExposed  bool   `json:"public_exposed"`
	BindAddr       string `json:"bind_addr,omitempty"`
	Process        string `json:"process,omitempty"`
	RecentAttempts int    `json:"recent_attempts"`
	ActiveConns    int    `json:"active_conns"`
	SynRecvConns   int    `json:"syn_recv_conns"`
}

// NewAPIBusinessTelemetry records optional low-frequency read-only NewAPI admin API observations.
type NewAPIBusinessTelemetry struct {
	Enabled              bool       `json:"enabled"`
	PolledAt             *time.Time `json:"polled_at,omitempty"`
	RecentLogCount       int        `json:"recent_log_count"`
	RecentErrorLogs      int        `json:"recent_error_logs"`
	WindowQuotaUsed      int64      `json:"window_quota_used"`
	BaselineQuota        int64      `json:"baseline_quota"`
	RecentNewUsers       int        `json:"recent_new_users"`
	TotalChannels        int        `json:"total_channels"`
	DisabledChannels     int        `json:"disabled_channels"`
	AutoDisabledChannels int        `json:"auto_disabled_channels"`
	Error                string     `json:"error,omitempty"`
}

// NewAPIInstanceSnapshot holds the latest comprehensive security & health telemetry for one NewAPI instance.
type NewAPIInstanceSnapshot struct {
	InstanceID         string                  `json:"instance_id"`
	InstanceName       string                  `json:"instance_name"`
	ServerID           string                  `json:"server_id"`
	ServerName         string                  `json:"server_name"`
	ServerHost         string                  `json:"server_host"`
	CollectedAt        time.Time               `json:"collected_at"`
	CollectDurationMs  int64                   `json:"collect_duration_ms"`
	ThreatLevel        NewAPIThreatLevel       `json:"threat_level"`
	ThreatScore        int                     `json:"threat_score"` // 0 (safe) .. 100 (critical)
	FaultDomain        NewAPIFaultDomain       `json:"fault_domain"`
	FaultSummary       string                  `json:"fault_summary"`
	Container          NewAPIContainerStatus   `json:"container"`
	Site               NewAPISiteProbeStatus   `json:"site"`
	Loopback           NewAPILoopbackStatus    `json:"loopback"`
	LogSourceUsed      string                  `json:"log_source_used,omitempty"` // reverse_proxy_log, docker_logs, dual, skipped_overload, none
	ResolvedLogPath    string                  `json:"resolved_log_path,omitempty"`
	LinesScanned       int                     `json:"lines_scanned"`
	WindowRequests     int                     `json:"window_requests"`
	Window4xx          int                     `json:"window_4xx"`
	Window5xx          int                     `json:"window_5xx"`
	Window429          int                     `json:"window_429"`
	WindowAttackHits   int                     `json:"window_attack_hits"`
	WindowLoginFail    int                     `json:"window_login_fail"`
	WindowAPIKeyFail   int                     `json:"window_api_key_fail"`
	WindowScanHits     int                     `json:"window_scan_hits"`
	WindowPortAttempts int                     `json:"window_port_attempts"`
	ActiveEventCount   int                     `json:"active_event_count"`
	TopAttackers       []NewAPIAttackerStat    `json:"top_attackers,omitempty"`
	TopTargets         []NewAPITargetHit       `json:"top_targets,omitempty"`
	SensitivePorts     []NewAPIPortExposure    `json:"sensitive_ports,omitempty"`
	Business           NewAPIBusinessTelemetry `json:"business"`
	LoadSheddingActive bool                    `json:"load_shedding_active"`
	LoadSheddingReason string                  `json:"load_shedding_reason,omitempty"`
	HostCPUPercent     float64                 `json:"host_cpu_percent,omitempty"`
	Error              string                  `json:"error,omitempty"`
}

// NewAPISamplePoint is a compact time-series sample for instance latency & attack trend charts.
type NewAPISamplePoint struct {
	Timestamp     time.Time `json:"ts"`
	SiteOK        bool      `json:"site_ok"`
	ContainerOK   bool      `json:"ctr_ok"`
	SiteLatencyMs int64     `json:"site_ms"`
	LoopLatencyMs int64     `json:"loop_ms,omitempty"`
	Requests      int       `json:"req"`
	AttackHits    int       `json:"atk"`
	Status4xx     int       `json:"s4xx,omitempty"`
	Status5xx     int       `json:"s5xx,omitempty"`
	Status429     int       `json:"s429,omitempty"`
	PortAttempts  int       `json:"port_try,omitempty"`
	ThreatScore   int       `json:"threat"`
}

// NewAPISecurityEvent represents a concrete detected attack, anomaly, or outage incident.
type NewAPISecurityEvent struct {
	ID              string        `json:"id"`
	DedupKey        string        `json:"dedup_key"`
	InstanceID      string        `json:"instance_id"`
	InstanceName    string        `json:"instance_name"`
	ServerID        string        `json:"server_id"`
	ServerName      string        `json:"server_name"`
	Category        string        `json:"category"`
	RuleKind        string        `json:"rule_kind"`
	RuleName        string        `json:"rule_name"`
	Severity        AlertSeverity `json:"severity"`
	Status          AlertStatus   `json:"status"` // firing, acknowledged, resolved
	Title           string        `json:"title"`
	Summary         string        `json:"summary"`
	MetricText      string        `json:"metric_text,omitempty"`
	ThresholdText   string        `json:"threshold_text,omitempty"`
	DataSource      string        `json:"data_source"` // reverse_proxy_log, docker_logs, host_port_fw, admin_api, container_inspect, site_probe
	SourceIPs       []string             `json:"source_ips,omitempty"`
	IPGeos          map[string]IPGeoInfo `json:"ip_geos,omitempty"`
	TargetPaths     []string             `json:"target_paths,omitempty"`
	TargetPorts     []int         `json:"target_ports,omitempty"`
	HitCount        int           `json:"hit_count"`
	EvidenceSamples []string      `json:"evidence_samples,omitempty"` // strictly secret-redacted
	FirstSeenAt     time.Time     `json:"first_seen_at"`
	LastSeenAt      time.Time     `json:"last_seen_at"`
	AcknowledgedAt  *time.Time    `json:"acknowledged_at,omitempty"`
	ResolvedAt      *time.Time    `json:"resolved_at,omitempty"`
}

// NewAPILogCursor tracks incremental collection state per instance to avoid rescanning old logs.
type NewAPILogCursor struct {
	LastDockerSinceUTC string     `json:"last_docker_since_utc,omitempty"`
	AccessLogPath      string     `json:"access_log_path,omitempty"`
	AccessLogInode     string     `json:"access_log_inode,omitempty"`
	AccessLogOffset    int64      `json:"access_log_offset,omitempty"`
	LastRestartCount   int        `json:"last_restart_count,omitempty"`
	HasRestartBaseline bool       `json:"has_restart_baseline,omitempty"`
	LastAdminPollAt    *time.Time `json:"last_admin_poll_at,omitempty"`
	BaselineQuotaAvg   int64      `json:"baseline_quota_avg,omitempty"`
	QuotaSampleCount   int        `json:"quota_sample_count,omitempty"`
}

// NewAPIRuntimeState is persisted asynchronously to newapi_runtime.json without re-encrypting secrets.enc.
type NewAPIRuntimeState struct {
	Discoveries        []NewAPIDiscoveredCandidate        `json:"discoveries"`
	Snapshots          map[string]*NewAPIInstanceSnapshot `json:"snapshots"`
	HistoryByInstance  map[string][]NewAPISamplePoint     `json:"history_by_instance"`
	Events             []NewAPISecurityEvent              `json:"events"`
	LogCursors         map[string]NewAPILogCursor         `json:"log_cursors,omitempty"`
	LastDiscoveryAt    *time.Time                         `json:"last_discovery_at,omitempty"`
	LastDiscoveryError string                             `json:"last_discovery_error,omitempty"`
}

// DefaultNewAPISensitivePorts returns the baseline high-risk business ports associated with NewAPI deployments.
func DefaultNewAPISensitivePorts() []int {
	return []int{3000, 3306, 5432, 6379, 2375, 8888, 9000}
}

// DefaultNewAPIRules returns the comprehensive 19-rule NewAPI attack, availability, container, and business policy.
func DefaultNewAPIRules() []NewAPIRule {
	return []NewAPIRule{
		// Container Health
		{
			Kind:        "newapi_container_down",
			Category:    "container_health",
			Name:        "NewAPI 容器停止 / 非 0 退出 / OOM 击杀",
			Description: "检测到纳管的 NewAPI 容器未处于 running 状态、发生 OOMKilled 或容器失踪",
			Enabled:     true,
			StateBased:  true,
		},
		{
			Kind:              "newapi_container_restarting",
			Category:          "container_health",
			Name:              "NewAPI 容器频繁重启 / 健康检查异常",
			Description:       "检测到容器健康检查为 unhealthy，或单巡检周期内重启次数新增",
			Unit:              "次",
			Enabled:           true,
			WarningThreshold:  1,
			CriticalThreshold: 3,
			WindowMinutes:     5,
		},
		{
			Kind:              "newapi_container_resource",
			Category:          "container_health",
			Name:              "NewAPI 容器 CPU / 内存占用过高",
			Description:       "NewAPI 容器自身 CPU 或内存占限额比例持续偏高（宿主机高负载自动降级跳过）",
			Unit:              "%",
			Enabled:           true,
			WarningThreshold:  85,
			CriticalThreshold: 95,
		},

		// External Website & Dual-Perspective Probing
		{
			Kind:        "newapi_site_down",
			Category:    "site_availability",
			Name:        "NewAPI 对外网站不可达 / 业务接口异常",
			Description: "外部拨测失败、HTTP 非 2xx/3xx 或 /api/status 返回业务不可用，结合同机回环自动判定故障域",
			Enabled:     true,
			StateBased:  true,
		},
		{
			Kind:              "newapi_site_slow",
			Category:          "site_availability",
			Name:              "NewAPI 对外网站响应延迟过高",
			Description:       "对外站点 /api/status 拨测响应耗时超过阈值，提示链路拥塞或遭遇慢速攻击",
			Unit:              "ms",
			Enabled:           true,
			WarningThreshold:  1500,
			CriticalThreshold: 4000,
		},
		{
			Kind:              "newapi_tls_expiring",
			Category:          "site_availability",
			Name:              "HTTPS TLS 证书即将过期或失效",
			Description:       "对外网站 HTTPS 证书剩余有效天数过短或校验异常",
			Unit:              "天",
			Enabled:           true,
			LowerIsWorse:      true,
			WarningThreshold:  14,
			CriticalThreshold: 3,
		},

		// 1. Credential & Account Brute-Force
		{
			Kind:              "newapi_login_bruteforce",
			Category:          "credential_bruteforce",
			Name:              "登录密码暴力破解 (/api/user/login)",
			Description:       "单来源 IP 或全局在窗口期内出现高频登录认证失败 / 4xx 尝试",
			Unit:              "次",
			Enabled:           true,
			WarningThreshold:  8,
			CriticalThreshold: 25,
			WindowMinutes:     5,
		},
		{
			Kind:              "newapi_apikey_bruteforce",
			Category:          "credential_bruteforce",
			Name:              "API Key / Token 暴力枚举 (/v1*, /v1beta*)",
			Description:       "对 /v1/*、/v1beta/* 等大模型推理接口高频返回 401 无效密钥（不将 403 余额或权限限制计入枚举）",
			Unit:              "次",
			Enabled:           true,
			WarningThreshold:  15,
			CriticalThreshold: 50,
			WindowMinutes:     5,
		},
		{
			Kind:              "newapi_redemption_bruteforce",
			Category:          "credential_bruteforce",
			Name:              "兑换码暴力破解 (/api/user/topup)",
			Description:       "短时间内高频尝试兑换码充值接口且连续失败",
			Unit:              "次",
			Enabled:           true,
			WarningThreshold:  5,
			CriticalThreshold: 15,
			WindowMinutes:     5,
		},

		// 2. Endpoint Abuse & Verification/Registration Spam
		{
			Kind:              "newapi_endpoint_abuse",
			Category:          "endpoint_abuse",
			Name:              "验证码 / 注册 / 密码重置接口滥用",
			Description:       "高频刷 /api/verification、/api/user/register、/api/reset_password，防短信/邮件轰炸与批量薅羊毛",
			Unit:              "次",
			Enabled:           true,
			WarningThreshold:  10,
			CriticalThreshold: 30,
			WindowMinutes:     5,
		},

		// 3. Sensitive Admin Probing & Web Vulnerability Scanning
		{
			Kind:              "newapi_admin_probe",
			Category:          "admin_vuln_scan",
			Name:              "敏感管理接口未授权探测",
			Description:       "非白名单来源高频探测 /api/option、/api/channel、/api/user/manage、/api/redemption、/api/setup 并触发 401/403",
			Unit:              "次",
			Enabled:           true,
			WarningThreshold:  5,
			CriticalThreshold: 15,
			WindowMinutes:     5,
		},
		{
			Kind:              "newapi_vuln_scan",
			Category:          "admin_vuln_scan",
			Name:              "Web 漏洞扫描 / 路径爆破 / 注入探测",
			Description:       "检测到 .env/.git/wp-admin/phpmyadmin/actuator 敏感路径扫描、SQLi/XSS/路径穿越特征或非推理路径高频 404 探测（自动豁免 /console 控制台与大模型 API 正常 400/404）",
			Unit:              "次",
			Enabled:           true,
			WarningThreshold:  8,
			CriticalThreshold: 25,
			WindowMinutes:     5,
		},

		// 4. Sensitive Business Port Probing & Public Exposure
		{
			Kind:              "newapi_sensitive_port_attempt",
			Category:          "sensitive_port_probe",
			Name:              "敏感业务端口多次探测与认证失败",
			Description:       "检测到绕过反代直连 NewAPI 内部端口，或对同机 MySQL/PostgreSQL/Redis/Docker/面板端口的高频连接、防火墙拦截或认证失败",
			Unit:              "次",
			Enabled:           true,
			WarningThreshold:  6,
			CriticalThreshold: 20,
			WindowMinutes:     5,
		},
		{
			Kind:        "newapi_port_public_exposure",
			Category:    "sensitive_port_probe",
			Name:        "敏感业务端口公网直接暴露风险",
			Description: "检测到同机 MySQL/PostgreSQL/Redis/Docker 2375 或已配反代的 NewAPI 内部端口直接绑定 0.0.0.0/:: 对外监听",
			Enabled:     true,
			StateBased:  true,
		},

		// 5. CC/DoS Traffic Spike & Gateway Degradation
		{
			Kind:              "newapi_cc_traffic_spike",
			Category:          "traffic_dos",
			Name:              "CC / DoS 请求洪峰与高频 429 限流",
			Description:       "单公网客户端 IP 对站点控制面（已自动排除 /v1、/v1beta 等大模型推理 API、静态资源及反代/CDN 聚合 IP）请求速率骤升，或控制面触发大量 HTTP 429 限流",
			Unit:              "次",
			Enabled:           true,
			WarningThreshold:  120,
			CriticalThreshold: 300,
			WindowMinutes:     5,
		},
		{
			Kind:              "newapi_gateway_5xx_spike",
			Category:          "traffic_dos",
			Name:              "网关 5xx / 上游超时 / 并发连接堆积",
			Description:       "反代或控制面高频出现 500/502/503/504 错误（已排除大模型推理 API 上游渠道透传 5xx），或服务端口 SYN_RECV / CLOSE_WAIT 异常堆积",
			Unit:              "次",
			Enabled:           true,
			WarningThreshold:  10,
			CriticalThreshold: 35,
			WindowMinutes:     5,
		},

		// 6. NewAPI Business Layer Anomalies (when optional Admin Token is configured)
		{
			Kind:              "newapi_quota_burn_spike",
			Category:          "business_anomaly",
			Name:              "业务层：短时额度暴耗（疑似 Key 泄露盗刷）",
			Description:       "通过可选管理员 Token 低频观测到短周期消耗额度远超历史均值或绝对阈值",
			Unit:              "额度",
			Enabled:           true,
			WarningThreshold:  500000,
			CriticalThreshold: 2000000,
			WindowMinutes:     15,
		},
		{
			Kind:              "newapi_user_register_surge",
			Category:          "business_anomaly",
			Name:              "业务层：新注册用户短时激增",
			Description:       "通过可选管理员 Token 观测到近 1 小时内新增注册用户数异常飙升",
			Unit:              "人",
			Enabled:           true,
			WarningThreshold:  10,
			CriticalThreshold: 30,
			WindowMinutes:     60,
		},
		{
			Kind:              "newapi_channel_abnormal",
			Category:          "business_anomaly",
			Name:              "业务层：上游渠道异常禁用或大面积报错",
			Description:       "通过可选管理员 Token 检测到上游渠道被自动禁用或近期消费错误率激增",
			Unit:              "个",
			Enabled:           true,
			WarningThreshold:  1,
			CriticalThreshold: 3,
			WindowMinutes:     15,
		},
	}
}

// DefaultNewAPISettings returns safe, balanced, zero-impact defaults for NewAPI security monitoring.
func DefaultNewAPISettings() NewAPISettings {
	return NewAPISettings{
		Enabled:              true,
		IntervalSec:          60,
		AdminAPIIntervalSec:  180,
		DiscoveryIntervalMin: 15,
		MaxLogLinesPerSweep:  2000,
		OverloadCPUThreshold: 85,
		RetentionPoints:      360,
		MaxEvents:            1000,
		TrustedIPs:           []string{},
		CCIgnorePaths:        []string{},
		SyncToAlertCenter:    true,
		NotifyWebhook:        true,
		ReuseMonitorWebhook:  true,
		ReuseAIPatrolWebhook: false,
		NotifyQQBot:          true,
		Rules:                DefaultNewAPIRules(),
		Instances:            []NewAPIInstance{},
		IgnoredDiscoveries:   []string{},
		Initialized:          true,
	}
}

// DefaultNewAPIRuntimeState initializes empty operational runtime storage for newapi_runtime.json.
func DefaultNewAPIRuntimeState() *NewAPIRuntimeState {
	return &NewAPIRuntimeState{
		Discoveries:       []NewAPIDiscoveredCandidate{},
		Snapshots:         make(map[string]*NewAPIInstanceSnapshot),
		HistoryByInstance: make(map[string][]NewAPISamplePoint),
		Events:            []NewAPISecurityEvent{},
		LogCursors:        make(map[string]NewAPILogCursor),
	}
}

// NormalizeNewAPISettings clamps intervals, merges missing default rules, and initializes slices.
func NormalizeNewAPISettings(in NewAPISettings) NewAPISettings {
	if !in.Initialized &&
		!in.Enabled &&
		in.IntervalSec == 0 &&
		len(in.Instances) == 0 &&
		len(in.Rules) == 0 {
		return DefaultNewAPISettings()
	}

	out := in
	if out.IntervalSec <= 0 {
		out.IntervalSec = 60
	} else if out.IntervalSec < 20 {
		out.IntervalSec = 20
	} else if out.IntervalSec > 3600 {
		out.IntervalSec = 3600
	}

	if out.AdminAPIIntervalSec <= 0 {
		out.AdminAPIIntervalSec = 180
	} else if out.AdminAPIIntervalSec < 60 {
		out.AdminAPIIntervalSec = 60
	} else if out.AdminAPIIntervalSec > 3600 {
		out.AdminAPIIntervalSec = 3600
	}

	if out.DiscoveryIntervalMin <= 0 {
		out.DiscoveryIntervalMin = 15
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
		out.MaxEvents = 1000
	} else if out.MaxEvents < 100 {
		out.MaxEvents = 100
	} else if out.MaxEvents > 5000 {
		out.MaxEvents = 5000
	}

	out.TrustedIPs = sanitizeTrustedIPList(out.TrustedIPs)
	out.CCIgnorePaths = SanitizeURLPathPrefixList(out.CCIgnorePaths)
	out.CustomWebhookURL = strings.TrimSpace(out.CustomWebhookURL)
	out.Rules = mergeDefaultNewAPIRules(out.Rules)

	if out.Instances == nil {
		out.Instances = []NewAPIInstance{}
	} else {
		cleaned := make([]NewAPIInstance, 0, len(out.Instances))
		seen := make(map[string]bool, len(out.Instances))
		for _, inst := range out.Instances {
			n := normalizeNewAPIInstance(inst)
			if n.ID == "" || seen[n.ID] {
				continue
			}
			seen[n.ID] = true
			cleaned = append(cleaned, n)
		}
		out.Instances = cleaned
	}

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

func mergeDefaultNewAPIRules(existing []NewAPIRule) []NewAPIRule {
	defaults := DefaultNewAPIRules()
	if len(existing) == 0 {
		return defaults
	}
	byKind := make(map[string]NewAPIRule, len(existing))
	for _, r := range existing {
		k := strings.TrimSpace(r.Kind)
		if k != "" {
			byKind[k] = r
		}
	}
	out := make([]NewAPIRule, 0, len(defaults))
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

func normalizeNewAPIInstance(in NewAPIInstance) NewAPIInstance {
	out := in
	out.ID = strings.TrimSpace(out.ID)
	out.Name = strings.TrimSpace(out.Name)
	out.ServerID = strings.TrimSpace(out.ServerID)
	out.ContainerID = strings.TrimSpace(out.ContainerID)
	out.ContainerName = strings.TrimSpace(out.ContainerName)
	out.ContainerImage = strings.TrimSpace(out.ContainerImage)
	if out.ContainerPort <= 0 || out.ContainerPort > 65535 {
		out.ContainerPort = 3000
	}
	out.LoopbackURL = NormalizeNewAPILoopbackURL(out.LoopbackURL, out.ContainerPort)
	out.SiteURL = strings.TrimRight(strings.TrimSpace(out.SiteURL), "/")
	out.CustomUserAgent = strings.TrimSpace(out.CustomUserAgent)
	out.HTTPProxyURL = strings.TrimSpace(out.HTTPProxyURL)
	out.AccessLogPath = strings.TrimSpace(out.AccessLogPath)
	out.AdminAPIEndpoint = strings.TrimRight(strings.TrimSpace(out.AdminAPIEndpoint), "/")
	out.AdminToken = strings.TrimSpace(out.AdminToken)
	if out.AdminUserID <= 0 {
		out.AdminUserID = 1
	}
	out.Notes = strings.TrimSpace(out.Notes)

	switch strings.ToLower(strings.TrimSpace(out.ReverseProxyType)) {
	case "auto", "nginx", "caddy", "traefik", "1panel", "bt", "none":
		out.ReverseProxyType = strings.ToLower(strings.TrimSpace(out.ReverseProxyType))
	default:
		out.ReverseProxyType = "auto"
	}

	if len(out.SensitivePorts) == 0 {
		ports := DefaultNewAPISensitivePorts()
		if !slices.Contains(ports, out.ContainerPort) {
			ports = append([]int{out.ContainerPort}, ports...)
		}
		out.SensitivePorts = ports
	} else {
		out.SensitivePorts = sanitizeNewAPIPortList(out.SensitivePorts)
	}
	out.TrustedIPs = sanitizeTrustedIPList(out.TrustedIPs)
	out.CCIgnorePaths = SanitizeURLPathPrefixList(out.CCIgnorePaths)
	if len(out.CustomHeaders) > 0 {
		hdrs := make(map[string]string, len(out.CustomHeaders))
		for k, v := range out.CustomHeaders {
			ck := strings.TrimSpace(k)
			cv := strings.TrimSpace(v)
			if ck != "" && cv != "" {
				hdrs[ck] = cv
			}
		}
		if len(hdrs) > 0 {
			out.CustomHeaders = hdrs
		} else {
			out.CustomHeaders = nil
		}
	}
	return out
}

func sanitizeNewAPIPortList(ports []int) []int {
	seen := make(map[int]bool, len(ports))
	out := make([]int, 0, len(ports))
	for _, p := range ports {
		if p >= 1 && p <= 65535 && !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	return out
}

func sanitizeTrustedIPList(items []string) []string {
	if len(items) == 0 {
		return []string{}
	}
	seen := make(map[string]bool, len(items))
	out := make([]string, 0, len(items))
	for _, raw := range items {
		t := strings.TrimSpace(raw)
		if t == "" {
			continue
		}
		// Canonicalize valid IP or CIDR; reject garbage silently on normalize
		if pfx, err := netip.ParsePrefix(t); err == nil {
			canon := pfx.Masked().String()
			if !seen[canon] {
				seen[canon] = true
				out = append(out, canon)
			}
			continue
		}
		if addr, err := netip.ParseAddr(t); err == nil {
			canon := addr.Unmap().String()
			if !seen[canon] {
				seen[canon] = true
				out = append(out, canon)
			}
			continue
		}
	}
	return out
}

// ValidateTrustedIPEntry validates a single IP or CIDR whitelist entry.
func ValidateTrustedIPEntry(raw string) (string, error) {
	t := strings.TrimSpace(raw)
	if t == "" {
		return "", fmt.Errorf("%w: IP 或 CIDR 不能为空", ErrInvalidInput)
	}
	if pfx, err := netip.ParsePrefix(t); err == nil {
		return pfx.Masked().String(), nil
	}
	if addr, err := netip.ParseAddr(t); err == nil {
		return addr.Unmap().String(), nil
	}
	return "", fmt.Errorf("%w: 非法 IP 或 CIDR 格式: %s", ErrInvalidInput, t)
}

// ValidateNewAPISiteURL validates an external NewAPI HTTP(S) URL.
func ValidateNewAPISiteURL(raw string) error {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil
	}
	u, err := url.Parse(trimmed)
	if err != nil || u == nil || (u.Scheme != "http" && u.Scheme != "https") || strings.TrimSpace(u.Host) == "" {
		return fmt.Errorf("%w: 站点 URL 必须为合法的 http:// 或 https:// 地址", ErrInvalidInput)
	}
	return nil
}

// NormalizeNewAPILoopbackURL normalizes a configured NewAPI loopback URL so bare host:port
// addresses (e.g. http://127.0.0.1:3000 or http://127.0.0.1:3000/) automatically target /api/status,
// while preserving empty strings (to allow auto-discovery/backfill) and explicit custom paths.
func NormalizeNewAPILoopbackURL(raw string, port int) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	u, err := url.Parse(trimmed)
	if err != nil || u == nil || (u.Scheme != "http" && u.Scheme != "https") || strings.TrimSpace(u.Host) == "" {
		return trimmed
	}
	cleanPath := strings.TrimSpace(u.Path)
	if cleanPath == "" || cleanPath == "/" {
		u.Path = "/api/status"
		return u.String()
	}
	trimmedPath := strings.TrimRight(cleanPath, "/")
	if strings.HasSuffix(strings.ToLower(trimmedPath), "/api/status") {
		u.Path = trimmedPath
		return u.String()
	}
	return trimmed
}

// SanitizeURLPathPrefixList normalizes user-configured HTTP path prefixes (e.g. "/v1", "/openai")
// into clean lowercase leading-slash prefixes without trailing slashes, excluding bare "/".
func SanitizeURLPathPrefixList(items []string) []string {
	if len(items) == 0 {
		return []string{}
	}
	seen := make(map[string]bool, len(items))
	out := make([]string, 0, len(items))
	for _, raw := range items {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		if idx := strings.IndexAny(s, "?#"); idx >= 0 {
			s = strings.TrimSpace(s[:idx])
		}
		if s == "" {
			continue
		}
		if !strings.HasPrefix(s, "/") {
			s = "/" + s
		}
		s = strings.TrimRight(s, "/")
		if s == "" {
			continue // never allow bare "/" to disable CC detection site-wide
		}
		low := strings.ToLower(s)
		if !seen[low] {
			seen[low] = true
			out = append(out, low)
		}
	}
	return out
}

// ToView converts a NewAPIInstance into its secret-redacted API view.
func (inst NewAPIInstance) ToView() NewAPIInstanceView {
	n := normalizeNewAPIInstance(inst)
	hdrKeys := make([]string, 0, len(n.CustomHeaders))
	for k := range n.CustomHeaders {
		hdrKeys = append(hdrKeys, k)
	}
	slices.Sort(hdrKeys)
	return NewAPIInstanceView{
		ID:               n.ID,
		Name:             n.Name,
		ServerID:         n.ServerID,
		Enabled:          n.Enabled,
		ContainerID:      n.ContainerID,
		ContainerName:    n.ContainerName,
		ContainerImage:   n.ContainerImage,
		ContainerPort:    n.ContainerPort,
		LoopbackURL:      n.LoopbackURL,
		SiteURL:          n.SiteURL,
		CheckHomepage:    n.CheckHomepage,
		SkipTLSVerify:    n.SkipTLSVerify,
		CustomUserAgent:  n.CustomUserAgent,
		CustomHeaderKeys: hdrKeys,
		HasHTTPProxy:     n.HTTPProxyURL != "",
		HTTPProxyDisplay: redactURLCredentials(n.HTTPProxyURL),
		ReverseProxyType: n.ReverseProxyType,
		AccessLogPath:    n.AccessLogPath,
		SensitivePorts:   slices.Clone(n.SensitivePorts),
		TrustedIPs:       slices.Clone(n.TrustedIPs),
		CCIgnorePaths:    slices.Clone(n.CCIgnorePaths),
		AdminAPIEndpoint: n.AdminAPIEndpoint,
		HasAdminToken:    n.AdminToken != "",
		AdminUserID:      n.AdminUserID,
		AutoDiscovered:   n.AutoDiscovered,
		Notes:            n.Notes,
		CreatedAt:        n.CreatedAt,
		UpdatedAt:        n.UpdatedAt,
	}
}

// ToView converts NewAPISettings into its secret-redacted API view.
func (s NewAPISettings) ToView() NewAPISettingsView {
	norm := NormalizeNewAPISettings(s)
	views := make([]NewAPIInstanceView, len(norm.Instances))
	for i, inst := range norm.Instances {
		views[i] = inst.ToView()
	}
	return NewAPISettingsView{
		Enabled:              norm.Enabled,
		IntervalSec:          norm.IntervalSec,
		AdminAPIIntervalSec:  norm.AdminAPIIntervalSec,
		DiscoveryIntervalMin: norm.DiscoveryIntervalMin,
		MaxLogLinesPerSweep:  norm.MaxLogLinesPerSweep,
		OverloadCPUThreshold: norm.OverloadCPUThreshold,
		RetentionPoints:      norm.RetentionPoints,
		MaxEvents:            norm.MaxEvents,
		TrustedIPs:           slices.Clone(norm.TrustedIPs),
		CCIgnorePaths:        slices.Clone(norm.CCIgnorePaths),
		SyncToAlertCenter:    norm.SyncToAlertCenter,
		NotifyWebhook:        norm.NotifyWebhook,
		ReuseMonitorWebhook:  norm.ReuseMonitorWebhook,
		ReuseAIPatrolWebhook: norm.ReuseAIPatrolWebhook,
		NotifyQQBot:          norm.NotifyQQBot,
		HasCustomWebhook:     norm.CustomWebhookURL != "",
		CustomWebhookDisplay: redactWebhookDisplay(norm.CustomWebhookURL),
		Rules:                slices.Clone(norm.Rules),
		Instances:            views,
		IgnoredDiscoveries:   slices.Clone(norm.IgnoredDiscoveries),
	}
}

func cloneNewAPIInstance(in NewAPIInstance) NewAPIInstance {
	cp := in
	cp.SensitivePorts = slices.Clone(in.SensitivePorts)
	cp.TrustedIPs = slices.Clone(in.TrustedIPs)
	cp.CCIgnorePaths = slices.Clone(in.CCIgnorePaths)
	if len(in.CustomHeaders) > 0 {
		cp.CustomHeaders = make(map[string]string, len(in.CustomHeaders))
		for k, v := range in.CustomHeaders {
			cp.CustomHeaders[k] = v
		}
	}
	return cp
}

func cloneNewAPISettings(in NewAPISettings) NewAPISettings {
	cp := in
	cp.TrustedIPs = slices.Clone(in.TrustedIPs)
	cp.CCIgnorePaths = slices.Clone(in.CCIgnorePaths)
	cp.Rules = slices.Clone(in.Rules)
	cp.IgnoredDiscoveries = slices.Clone(in.IgnoredDiscoveries)
	if in.Instances != nil {
		cp.Instances = make([]NewAPIInstance, len(in.Instances))
		for i, inst := range in.Instances {
			cp.Instances[i] = cloneNewAPIInstance(inst)
		}
	}
	return cp
}

func cloneNewAPISnapshot(in *NewAPIInstanceSnapshot) *NewAPIInstanceSnapshot {
	if in == nil {
		return nil
	}
	cp := *in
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
	if in.Business.PolledAt != nil {
		t := *in.Business.PolledAt
		cp.Business.PolledAt = &t
	}
	if len(in.TopAttackers) > 0 {
		cp.TopAttackers = make([]NewAPIAttackerStat, len(in.TopAttackers))
		for i, a := range in.TopAttackers {
			a.TopRules = slices.Clone(a.TopRules)
			a.SamplePaths = slices.Clone(a.SamplePaths)
			if a.Geo != nil {
				g := *a.Geo
				a.Geo = &g
			}
			cp.TopAttackers[i] = a
		}
	}
	cp.TopTargets = slices.Clone(in.TopTargets)
	cp.SensitivePorts = slices.Clone(in.SensitivePorts)
	return &cp
}

func cloneNewAPISecurityEvent(in NewAPISecurityEvent) NewAPISecurityEvent {
	cp := in
	cp.SourceIPs = slices.Clone(in.SourceIPs)
	cp.IPGeos = CloneIPGeos(in.IPGeos)
	cp.TargetPaths = slices.Clone(in.TargetPaths)
	cp.TargetPorts = slices.Clone(in.TargetPorts)
	cp.EvidenceSamples = slices.Clone(in.EvidenceSamples)
	if in.AcknowledgedAt != nil {
		t := *in.AcknowledgedAt
		cp.AcknowledgedAt = &t
	}
	if in.ResolvedAt != nil {
		t := *in.ResolvedAt
		cp.ResolvedAt = &t
	}
	return cp
}

func cloneNewAPIDiscovery(in NewAPIDiscoveredCandidate) NewAPIDiscoveredCandidate {
	cp := in
	cp.SensitivePorts = slices.Clone(in.SensitivePorts)
	cp.MatchReasons = slices.Clone(in.MatchReasons)
	return cp
}

func cloneNewAPIRuntimeState(in *NewAPIRuntimeState) *NewAPIRuntimeState {
	if in == nil {
		return DefaultNewAPIRuntimeState()
	}
	cp := DefaultNewAPIRuntimeState()
	if in.LastDiscoveryAt != nil {
		t := *in.LastDiscoveryAt
		cp.LastDiscoveryAt = &t
	}
	cp.LastDiscoveryError = in.LastDiscoveryError
	cp.Discoveries = make([]NewAPIDiscoveredCandidate, len(in.Discoveries))
	for i, d := range in.Discoveries {
		cp.Discoveries[i] = cloneNewAPIDiscovery(d)
	}
	for k, snap := range in.Snapshots {
		cp.Snapshots[k] = cloneNewAPISnapshot(snap)
	}
	for k, hist := range in.HistoryByInstance {
		cp.HistoryByInstance[k] = slices.Clone(hist)
	}
	cp.Events = make([]NewAPISecurityEvent, len(in.Events))
	for i, ev := range in.Events {
		cp.Events[i] = cloneNewAPISecurityEvent(ev)
	}
	for k, cur := range in.LogCursors {
		c := cur
		if cur.LastAdminPollAt != nil {
			t := *cur.LastAdminPollAt
			c.LastAdminPollAt = &t
		}
		cp.LogCursors[k] = c
	}
	return cp
}

func ensureNewAPIRuntimeDefaults(st *NewAPIRuntimeState) {
	if st == nil {
		return
	}
	if st.Discoveries == nil {
		st.Discoveries = []NewAPIDiscoveredCandidate{}
	}
	if st.Snapshots == nil {
		st.Snapshots = make(map[string]*NewAPIInstanceSnapshot)
	}
	if st.HistoryByInstance == nil {
		st.HistoryByInstance = make(map[string][]NewAPISamplePoint)
	}
	if st.Events == nil {
		st.Events = []NewAPISecurityEvent{}
	}
	if st.LogCursors == nil {
		st.LogCursors = make(map[string]NewAPILogCursor)
	}
}
