package vault

import (
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
)

// BusinessSettingsUpdateInput represents a partial or full policy update from the Web UI.
// Secret fields preserve stored values when omitted unless Clear* is explicitly set.
type BusinessSettingsUpdateInput struct {
	Enabled                     *bool                       `json:"enabled,omitempty"`
	IntervalSec                 *int                        `json:"interval_sec,omitempty"`
	PostureIntervalMin          *int                        `json:"posture_interval_min,omitempty"`
	ActiveProbeIntervalMin      *int                        `json:"active_probe_interval_min,omitempty"`
	AdminAPIIntervalSec         *int                        `json:"admin_api_interval_sec,omitempty"`
	DiscoveryIntervalMin        *int                        `json:"discovery_interval_min,omitempty"`
	MaxLogLinesPerSweep         *int                        `json:"max_log_lines_per_sweep,omitempty"`
	OverloadCPUThreshold        *float64                    `json:"overload_cpu_threshold,omitempty"`
	RetentionPoints             *int                        `json:"retention_points,omitempty"`
	MaxEvents                   *int                        `json:"max_events,omitempty"`
	ProbeServerID               *string                     `json:"probe_server_id,omitempty"`
	GlobalHTTPProxyURL          *string                     `json:"global_http_proxy_url,omitempty"`
	ClearGlobalHTTPProxy        bool                        `json:"clear_global_http_proxy,omitempty"`
	ProbeAllowHeaderName        *string                     `json:"probe_allow_header_name,omitempty"`
	ProbeAllowHeaderValue       *string                     `json:"probe_allow_header_value,omitempty"`
	ClearProbeAllowHeaderValue  bool                        `json:"clear_probe_allow_header_value,omitempty"`
	ActiveMutationGlobalEnabled *bool                       `json:"active_mutation_global_enabled,omitempty"`
	ProbeMaxQPS                 *int                        `json:"probe_max_qps,omitempty"`
	TrustedIPs                  *[]string                   `json:"trusted_ips,omitempty"`
	TrustedCDNCIDRs             *[]string                   `json:"trusted_cdn_cidrs,omitempty"`
	CCIgnorePaths               *[]string                   `json:"cc_ignore_paths,omitempty"`
	CTMonitorEnabled            *bool                       `json:"ct_monitor_enabled,omitempty"`
	CTIntervalHours             *int                        `json:"ct_interval_hours,omitempty"`
	CTAllowedSubdomains         *[]string                   `json:"ct_allowed_subdomains,omitempty"`
	SyncToAlertCenter           *bool                       `json:"sync_to_alert_center,omitempty"`
	NotifyWebhook               *bool                       `json:"notify_webhook,omitempty"`
	ReuseMonitorWebhook         *bool                       `json:"reuse_monitor_webhook,omitempty"`
	ReuseAIPatrolWebhook        *bool                       `json:"reuse_ai_patrol_webhook,omitempty"`
	NotifyQQBot                 *bool                       `json:"notify_qqbot,omitempty"`
	CustomWebhookURL            *string                     `json:"custom_webhook_url,omitempty"`
	ClearCustomWebhook          bool                        `json:"clear_custom_webhook,omitempty"`
	Rules                       *[]BusinessRule             `json:"rules,omitempty"`
	HostPolicies                *map[string]HostAuditPolicy `json:"host_policies,omitempty"`
}

// BusinessAssetMutationInput represents a create/update payload for a monitored business asset.
type BusinessAssetMutationInput struct {
	ID                     string                   `json:"id,omitempty"`
	Name                   string                   `json:"name"`
	Kind                   BusinessKind             `json:"kind"`
	SensitivityGroup       BusinessSensitivityGroup `json:"sensitivity_group,omitempty"`
	Enabled                *bool                    `json:"enabled,omitempty"`
	ServerID               string                   `json:"server_id,omitempty"`
	PeerServerIDs          []string                 `json:"peer_server_ids,omitempty"`
	Domains                []string                 `json:"domains,omitempty"`
	SiteURL                string                   `json:"site_url,omitempty"`
	HealthPath             string                   `json:"health_path,omitempty"`
	LoopbackURL            string                   `json:"loopback_url,omitempty"`
	OriginIP               string                   `json:"origin_ip,omitempty"`
	BehindCDN              bool                     `json:"behind_cdn"`
	CDNProvider            string                   `json:"cdn_provider,omitempty"`
	CheckHomepage          bool                     `json:"check_homepage"`
	SkipTLSVerify          bool                     `json:"skip_tls_verify"`
	ActiveMutationProbe    bool                     `json:"active_mutation_probe"`
	ProtectedPaths         []string                 `json:"protected_paths,omitempty"`
	CustomUserAgent        string                   `json:"custom_user_agent,omitempty"`
	CustomHeaders          map[string]string        `json:"custom_headers,omitempty"`
	ClearCustomHeaders     bool                     `json:"clear_custom_headers,omitempty"`
	HTTPProxyURL           *string                  `json:"http_proxy_url,omitempty"`
	ClearHTTPProxy         bool                     `json:"clear_http_proxy,omitempty"`
	ContainerID            string                   `json:"container_id,omitempty"`
	ContainerName          string                   `json:"container_name,omitempty"`
	ContainerImage         string                   `json:"container_image,omitempty"`
	ContainerPort          int                      `json:"container_port,omitempty"`
	ServiceName            string                   `json:"service_name,omitempty"`
	ReverseProxyType       string                   `json:"reverse_proxy_type,omitempty"`
	ProxyConfigPath        string                   `json:"proxy_config_path,omitempty"`
	AccessLogPath          string                   `json:"access_log_path,omitempty"`
	WebRoot                string                   `json:"web_root,omitempty"`
	CMSType                string                   `json:"cms_type,omitempty"`
	AuthHardening          []string                 `json:"auth_hardening,omitempty"`
	TunnelTech             string                   `json:"tunnel_tech,omitempty"`
	TunnelControlPort      int                      `json:"tunnel_control_port,omitempty"`
	TunnelConfigPath       string                   `json:"tunnel_config_path,omitempty"`
	TunnelClientConfigPath string                   `json:"tunnel_client_config_path,omitempty"`
	TunnelDashboardPort    int                      `json:"tunnel_dashboard_port,omitempty"`
	TunnelAllowedPorts     []string                 `json:"tunnel_allowed_ports,omitempty"`
	MeshExpectedSubnets    []string                 `json:"mesh_expected_subnets,omitempty"`
	ExpectedPublicPorts    []int                    `json:"expected_public_ports,omitempty"`
	SensitivePorts         []int                    `json:"sensitive_ports,omitempty"`
	TrustedIPs             []string                 `json:"trusted_ips,omitempty"`
	CCIgnorePaths          []string                 `json:"cc_ignore_paths,omitempty"`
	AdminAPIEndpoint       string                   `json:"admin_api_endpoint,omitempty"`
	AdminToken             *string                  `json:"admin_token,omitempty"`
	ClearAdminToken        bool                     `json:"clear_admin_token,omitempty"`
	AdminUserID            int                      `json:"admin_user_id,omitempty"`
	RetiredTargets         []string                 `json:"retired_targets,omitempty"`
	AutoDiscovered         bool                     `json:"auto_discovered,omitempty"`
	DiscoveryKey           string                   `json:"discovery_key,omitempty"`
	Notes                  string                   `json:"notes,omitempty"`
}

// GetBusinessSettings returns a deep copy of normalized BusinessSettings including secrets (backend use only).
func (s *Store) GetBusinessSettings() (BusinessSettings, error) {
	s.secMu.RLock()
	defer s.secMu.RUnlock()
	if s.secrets == nil {
		return DefaultBusinessSettings(), ErrVaultLocked
	}
	return cloneBusinessSettings(NormalizeBusinessSettings(s.secrets.BusinessSettings)), nil
}

// GetBusinessSettingsView returns the secret-redacted settings payload for HTTP APIs and MCP tools.
func (s *Store) GetBusinessSettingsView() (BusinessSettingsView, error) {
	cfg, err := s.GetBusinessSettings()
	if err != nil {
		return DefaultBusinessSettings().ToView(), err
	}
	return cfg.ToView(), nil
}

// UpdateBusinessSettings validates and saves BusinessSettings inside encrypted secrets.enc.
func (s *Store) UpdateBusinessSettings(in BusinessSettingsUpdateInput, clientIP string) (BusinessSettingsView, error) {
	var out BusinessSettings
	err := s.mutateSecrets(func(sec *SecretsState) error {
		cur := NormalizeBusinessSettings(sec.BusinessSettings)

		if in.Enabled != nil {
			cur.Enabled = *in.Enabled
		}
		if in.IntervalSec != nil {
			cur.IntervalSec = *in.IntervalSec
		}
		if in.PostureIntervalMin != nil {
			cur.PostureIntervalMin = *in.PostureIntervalMin
		}
		if in.ActiveProbeIntervalMin != nil {
			cur.ActiveProbeIntervalMin = *in.ActiveProbeIntervalMin
		}
		if in.AdminAPIIntervalSec != nil {
			cur.AdminAPIIntervalSec = *in.AdminAPIIntervalSec
		}
		if in.DiscoveryIntervalMin != nil {
			cur.DiscoveryIntervalMin = *in.DiscoveryIntervalMin
		}
		if in.MaxLogLinesPerSweep != nil {
			cur.MaxLogLinesPerSweep = *in.MaxLogLinesPerSweep
		}
		if in.OverloadCPUThreshold != nil {
			cur.OverloadCPUThreshold = *in.OverloadCPUThreshold
		}
		if in.RetentionPoints != nil {
			cur.RetentionPoints = *in.RetentionPoints
		}
		if in.MaxEvents != nil {
			cur.MaxEvents = *in.MaxEvents
		}
		if in.ProbeServerID != nil {
			psid := strings.TrimSpace(*in.ProbeServerID)
			if psid != "" {
				found := false
				for _, srv := range sec.Servers {
					if srv.ID == psid {
						found = true
						break
					}
				}
				if !found {
					return fmt.Errorf("%w: 指定的外部探测节点服务器不存在", ErrInvalidInput)
				}
			}
			cur.ProbeServerID = psid
		}
		if in.ClearGlobalHTTPProxy {
			cur.GlobalHTTPProxyURL = ""
		} else if in.GlobalHTTPProxyURL != nil {
			trimmed := strings.TrimSpace(*in.GlobalHTTPProxyURL)
			if trimmed != "" {
				if pErr := validateProxyURL(trimmed); pErr != nil {
					return pErr
				}
				cur.GlobalHTTPProxyURL = trimmed
			}
		}
		if in.ProbeAllowHeaderName != nil {
			cur.ProbeAllowHeaderName = strings.TrimSpace(*in.ProbeAllowHeaderName)
		}
		if in.ClearProbeAllowHeaderValue {
			cur.ProbeAllowHeaderValue = ""
		} else if in.ProbeAllowHeaderValue != nil {
			trimmed := strings.TrimSpace(*in.ProbeAllowHeaderValue)
			if trimmed != "" {
				cur.ProbeAllowHeaderValue = trimmed
			}
		}
		if in.ActiveMutationGlobalEnabled != nil {
			cur.ActiveMutationGlobalEnabled = *in.ActiveMutationGlobalEnabled
		}
		if in.ProbeMaxQPS != nil {
			cur.ProbeMaxQPS = *in.ProbeMaxQPS
		}
		if in.TrustedIPs != nil {
			validated := make([]string, 0, len(*in.TrustedIPs))
			for _, raw := range *in.TrustedIPs {
				if strings.TrimSpace(raw) == "" {
					continue
				}
				canon, vErr := ValidateTrustedIPEntry(raw)
				if vErr != nil {
					return vErr
				}
				validated = append(validated, canon)
			}
			cur.TrustedIPs = validated
		}
		if in.TrustedCDNCIDRs != nil {
			validated := make([]string, 0, len(*in.TrustedCDNCIDRs))
			for _, raw := range *in.TrustedCDNCIDRs {
				if strings.TrimSpace(raw) == "" {
					continue
				}
				canon, vErr := ValidateTrustedIPEntry(raw)
				if vErr != nil {
					return vErr
				}
				validated = append(validated, canon)
			}
			cur.TrustedCDNCIDRs = validated
		}
		if in.CCIgnorePaths != nil {
			cur.CCIgnorePaths = SanitizeURLPathPrefixList(*in.CCIgnorePaths)
		}
		if in.CTMonitorEnabled != nil {
			cur.CTMonitorEnabled = *in.CTMonitorEnabled
		}
		if in.CTIntervalHours != nil {
			cur.CTIntervalHours = *in.CTIntervalHours
		}
		if in.CTAllowedSubdomains != nil {
			cur.CTAllowedSubdomains = dedupeCleanLowerStrings(*in.CTAllowedSubdomains)
		}
		if in.SyncToAlertCenter != nil {
			cur.SyncToAlertCenter = *in.SyncToAlertCenter
		}
		if in.NotifyWebhook != nil {
			cur.NotifyWebhook = *in.NotifyWebhook
		}
		if in.ReuseMonitorWebhook != nil {
			cur.ReuseMonitorWebhook = *in.ReuseMonitorWebhook
		}
		if in.ReuseAIPatrolWebhook != nil {
			cur.ReuseAIPatrolWebhook = *in.ReuseAIPatrolWebhook
		}
		if in.NotifyQQBot != nil {
			cur.NotifyQQBot = *in.NotifyQQBot
		}
		if in.ClearCustomWebhook {
			cur.CustomWebhookURL = ""
		} else if in.CustomWebhookURL != nil {
			trimmed := strings.TrimSpace(*in.CustomWebhookURL)
			if trimmed != "" {
				if wErr := validateWebhookURL(trimmed); wErr != nil {
					return wErr
				}
				cur.CustomWebhookURL = trimmed
			}
		}
		if in.Rules != nil {
			cur.Rules = mergeDefaultBusinessRules(*in.Rules)
		}
		if in.HostPolicies != nil {
			cleaned := make(map[string]HostAuditPolicy, len(*in.HostPolicies))
			for rawSID, rawPol := range *in.HostPolicies {
				sid := strings.TrimSpace(rawSID)
				if sid == "" {
					continue
				}
				validPol, vErr := ValidateHostAuditPolicyStrict(rawPol)
				if vErr != nil {
					return vErr
				}
				if !validPol.IsEmpty() {
					cleaned[sid] = validPol
				}
			}
			cur.HostPolicies = cleaned
		}

		cur.Initialized = true
		norm := NormalizeBusinessSettings(cur)
		sec.BusinessSettings = norm
		out = cloneBusinessSettings(norm)
		return nil
	})
	if err != nil {
		return BusinessSettingsView{}, err
	}
	// Resolve active alerts/events for rules explicitly disabled by the operator, or when CT monitoring is turned off.
	disabledKinds := make(map[string]bool)
	if in.Rules != nil {
		for _, r := range out.Rules {
			if !r.Enabled {
				disabledKinds[r.Kind] = true
			}
		}
	}
	if in.CTMonitorEnabled != nil && !*in.CTMonitorEnabled {
		disabledKinds["biz_ct_shadow_subdomain"] = true
	}
	if len(disabledKinds) > 0 {
		now := time.Now().UTC()
		s.rtMu.Lock()
		if s.businessRT != nil {
			touchedAssets := make(map[string]bool)
			touchedHosts := make(map[string]bool)
			bizChanged := false
			for i := range s.businessRT.Events {
				ev := &s.businessRT.Events[i]
				if disabledKinds[ev.RuleKind] && ev.Status != AlertStatusResolved {
					t := now
					ev.Status = AlertStatusResolved
					ev.ResolvedAt = &t
					if ev.AssetID != "" {
						touchedAssets[ev.AssetID] = true
					}
					if ev.Scope == "host" && ev.ServerID != "" {
						touchedHosts[ev.ServerID] = true
					}
					bizChanged = true
				}
			}
			if bizChanged {
				for aid := range touchedAssets {
					s.recomputeAssetActiveEventCountLocked(aid)
				}
				for sid := range touchedHosts {
					s.recomputeHostActiveIssueCountLocked(sid)
				}
				s.dirtyBusiness = true
			}
		}
		if s.monitorRT != nil {
			monChanged := false
			for i := range s.monitorRT.Alerts {
				al := &s.monitorRT.Alerts[i]
				if disabledKinds[al.RuleKind] && al.Status != AlertStatusResolved {
					t := now
					al.Status = AlertStatusResolved
					al.ResolvedAt = &t
					al.LastSeenAt = now
					monChanged = true
				}
			}
			if monChanged {
				s.dirtyMonitor = true
			}
		}
		s.rtMu.Unlock()
		s.triggerFlush()
	}
	s.RecordAudit("business.policy.update", "business-monitor", "更新业务安全纵深监控策略与规则阈值", clientIP, true)
	return out.ToView(), nil
}

// GetHostAuditPolicy returns the normalized per-host security audit policy for serverID (or empty default if unset).
func (s *Store) GetHostAuditPolicy(serverID string) HostAuditPolicy {
	sid := strings.TrimSpace(serverID)
	if sid == "" {
		return HostAuditPolicy{}
	}
	s.secMu.RLock()
	defer s.secMu.RUnlock()
	if s.secrets == nil {
		return HostAuditPolicy{}
	}
	p, ok := s.secrets.BusinessSettings.HostPolicies[sid]
	if !ok {
		return HostAuditPolicy{}
	}
	return cloneHostAuditPolicy(NormalizeHostAuditPolicy(p))
}

// UpdateBusinessHostPolicy validates and persists opt-in audit exemptions for one managed host inside secrets.enc.
// Hard security redlines are strictly rejected by ValidateHostAuditPolicyStrict.
func (s *Store) UpdateBusinessHostPolicy(serverID string, in HostAuditPolicy, clientIP string) (HostAuditPolicy, BusinessSettingsView, error) {
	sid := strings.TrimSpace(serverID)
	if sid == "" {
		return HostAuditPolicy{}, BusinessSettingsView{}, fmt.Errorf("%w: 缺少目标服务器 ID", ErrInvalidInput)
	}
	validPol, err := ValidateHostAuditPolicyStrict(in)
	if err != nil {
		return HostAuditPolicy{}, BusinessSettingsView{}, err
	}

	var outSettings BusinessSettings
	var targetName string
	err = s.mutateSecrets(func(sec *SecretsState) error {
		found := false
		for _, srv := range sec.Servers {
			if srv.ID == sid {
				found = true
				targetName = srv.Name
				break
			}
		}
		if !found {
			return fmt.Errorf("%w: 目标服务器不存在", ErrNotFound)
		}
		cur := NormalizeBusinessSettings(sec.BusinessSettings)
		if cur.HostPolicies == nil {
			cur.HostPolicies = make(map[string]HostAuditPolicy)
		}
		if validPol.IsEmpty() {
			delete(cur.HostPolicies, sid)
		} else {
			cur.HostPolicies[sid] = cloneHostAuditPolicy(validPol)
		}
		cur.Initialized = true
		norm := NormalizeBusinessSettings(cur)
		sec.BusinessSettings = norm
		outSettings = cloneBusinessSettings(norm)
		return nil
	})
	if err != nil {
		return HostAuditPolicy{}, BusinessSettingsView{}, err
	}

	summary := fmt.Sprintf("更新主机 [%s] 安全审计策略（有效豁免项 %d 个）", targetName, validPol.ActiveCount())
	if validPol.IsEmpty() {
		summary = fmt.Sprintf("清空主机 [%s] 自定义审计豁免，恢复默认严格检测", targetName)
	}
	s.RecordAudit("business.host_policy.update", targetName, summary, clientIP, true)
	return cloneHostAuditPolicy(validPol), outSettings.ToView(), nil
}

// UpsertBusinessAsset creates or updates a monitored business asset inside encrypted secrets.enc.
func (s *Store) UpsertBusinessAsset(in BusinessAssetMutationInput, clientIP string) (BusinessAssetView, BusinessSettingsView, error) {
	now := time.Now().UTC()
	kind := NormalizeBusinessKind(string(in.Kind))
	name := strings.TrimSpace(in.Name)
	serverID := strings.TrimSpace(in.ServerID)
	siteURL := strings.TrimSpace(in.SiteURL)
	if name == "" {
		return BusinessAssetView{}, BusinessSettingsView{}, fmt.Errorf("%w: 请填写业务名称", ErrInvalidInput)
	}
	if kind == BusinessKindNewAPI && serverID == "" {
		return BusinessAssetView{}, BusinessSettingsView{}, fmt.Errorf("%w: NewAPI 业务必须绑定主服务器", ErrInvalidInput)
	}
	if kind == BusinessKindNewAPI && strings.TrimSpace(in.ContainerName) == "" {
		return BusinessAssetView{}, BusinessSettingsView{}, fmt.Errorf("%w: NewAPI 业务请填写容器名称", ErrInvalidInput)
	}
	if kind == BusinessKindRetired && !hasNonEmptyTrimmed(in.RetiredTargets) && !hasNonEmptyTrimmed(in.Domains) && siteURL == "" {
		return BusinessAssetView{}, BusinessSettingsView{}, fmt.Errorf("%w: 退役禁复活清单请至少填写一个旧域名、URL 或 IP:端口", ErrInvalidInput)
	}
	if siteURL != "" {
		if _, err := validateOptionalHTTPBaseURL(siteURL, "对外站点 URL"); err != nil {
			return BusinessAssetView{}, BusinessSettingsView{}, err
		}
	}
	if strings.TrimSpace(in.LoopbackURL) != "" {
		if _, err := validateOptionalHTTPBaseURL(in.LoopbackURL, "本地回环探测 URL"); err != nil {
			return BusinessAssetView{}, BusinessSettingsView{}, err
		}
	}
	if strings.TrimSpace(in.AdminAPIEndpoint) != "" {
		if _, err := validateOptionalHTTPBaseURL(in.AdminAPIEndpoint, "NewAPI 管理 API 地址"); err != nil {
			return BusinessAssetView{}, BusinessSettingsView{}, err
		}
	}
	if in.HTTPProxyURL != nil && strings.TrimSpace(*in.HTTPProxyURL) != "" && !in.ClearHTTPProxy {
		if err := validateProxyURL(*in.HTTPProxyURL); err != nil {
			return BusinessAssetView{}, BusinessSettingsView{}, err
		}
	}
	validatedIPs := make([]string, 0, len(in.TrustedIPs))
	for _, raw := range in.TrustedIPs {
		if strings.TrimSpace(raw) == "" {
			continue
		}
		canon, vErr := ValidateTrustedIPEntry(raw)
		if vErr != nil {
			return BusinessAssetView{}, BusinessSettingsView{}, vErr
		}
		validatedIPs = append(validatedIPs, canon)
	}

	var saved BusinessAsset
	var outView BusinessSettingsView
	isCreate := false

	err := s.mutateSecrets(func(sec *SecretsState) error {
		srvSet := make(map[string]bool, len(sec.Servers))
		for _, srv := range sec.Servers {
			srvSet[srv.ID] = true
		}
		if serverID != "" && !srvSet[serverID] {
			return fmt.Errorf("%w: 绑定的主服务器不存在", ErrInvalidInput)
		}
		validPeers := make([]string, 0, len(in.PeerServerIDs))
		for _, pid := range in.PeerServerIDs {
			pid = strings.TrimSpace(pid)
			if pid == "" || pid == serverID {
				continue
			}
			if !srvSet[pid] {
				return fmt.Errorf("%w: 关联对端服务器不存在 (%s)", ErrInvalidInput, pid)
			}
			if !slices.Contains(validPeers, pid) {
				validPeers = append(validPeers, pid)
			}
		}

		cur := NormalizeBusinessSettings(sec.BusinessSettings)
		idx := -1
		if trimmedID := strings.TrimSpace(in.ID); trimmedID != "" {
			for i := range cur.Assets {
				if cur.Assets[i].ID == trimmedID {
					idx = i
					break
				}
			}
		}

		var item BusinessAsset
		if idx >= 0 {
			item = cloneBusinessAsset(cur.Assets[idx])
		} else {
			isCreate = true
			item = BusinessAsset{
				ID:        "biz-" + uuid.NewString()[:8],
				Enabled:   true,
				CreatedAt: now,
			}
		}

		item.Name = name
		item.Kind = kind
		item.SensitivityGroup = NormalizeSensitivityGroup(string(in.SensitivityGroup), kind)
		if in.Enabled != nil {
			item.Enabled = *in.Enabled
		}
		item.ServerID = serverID
		item.PeerServerIDs = validPeers
		item.Domains = in.Domains
		item.SiteURL = siteURL
		item.HealthPath = in.HealthPath
		item.LoopbackURL = in.LoopbackURL
		item.OriginIP = in.OriginIP
		item.BehindCDN = in.BehindCDN
		item.CDNProvider = in.CDNProvider
		item.CheckHomepage = in.CheckHomepage
		item.SkipTLSVerify = in.SkipTLSVerify
		item.ActiveMutationProbe = in.ActiveMutationProbe
		item.ProtectedPaths = in.ProtectedPaths
		item.CustomUserAgent = in.CustomUserAgent
		if in.ClearCustomHeaders {
			item.CustomHeaders = nil
		} else if in.CustomHeaders != nil {
			item.CustomHeaders = cloneStringMap(in.CustomHeaders)
		}
		if in.ClearHTTPProxy {
			item.HTTPProxyURL = ""
		} else if in.HTTPProxyURL != nil && strings.TrimSpace(*in.HTTPProxyURL) != "" {
			item.HTTPProxyURL = strings.TrimSpace(*in.HTTPProxyURL)
		}
		item.ContainerID = in.ContainerID
		item.ContainerName = in.ContainerName
		item.ContainerImage = in.ContainerImage
		item.ContainerPort = in.ContainerPort
		item.ServiceName = in.ServiceName
		item.ReverseProxyType = in.ReverseProxyType
		item.ProxyConfigPath = in.ProxyConfigPath
		item.AccessLogPath = in.AccessLogPath
		item.WebRoot = in.WebRoot
		item.CMSType = in.CMSType
		item.AuthHardening = in.AuthHardening
		item.TunnelTech = in.TunnelTech
		item.TunnelControlPort = in.TunnelControlPort
		item.TunnelConfigPath = in.TunnelConfigPath
		item.TunnelClientConfigPath = in.TunnelClientConfigPath
		item.TunnelDashboardPort = in.TunnelDashboardPort
		item.TunnelAllowedPorts = in.TunnelAllowedPorts
		item.MeshExpectedSubnets = in.MeshExpectedSubnets
		item.ExpectedPublicPorts = in.ExpectedPublicPorts
		item.SensitivePorts = in.SensitivePorts
		item.TrustedIPs = validatedIPs
		item.CCIgnorePaths = SanitizeURLPathPrefixList(in.CCIgnorePaths)
		item.AdminAPIEndpoint = in.AdminAPIEndpoint
		if in.ClearAdminToken {
			item.AdminToken = ""
		} else if in.AdminToken != nil && strings.TrimSpace(*in.AdminToken) != "" {
			item.AdminToken = strings.TrimSpace(*in.AdminToken)
		}
		if in.AdminUserID > 0 {
			item.AdminUserID = in.AdminUserID
		}
		item.RetiredTargets = in.RetiredTargets
		if isCreate {
			item.AutoDiscovered = in.AutoDiscovered
		}
		item.Notes = in.Notes
		item.UpdatedAt = now
		item = NormalizeBusinessAsset(item)

		if idx >= 0 {
			cur.Assets[idx] = item
		} else {
			cur.Assets = append(cur.Assets, item)
		}

		if dk := strings.TrimSpace(in.DiscoveryKey); dk != "" {
			cur.IgnoredDiscoveries = slices.DeleteFunc(cur.IgnoredDiscoveries, func(k string) bool {
				return strings.EqualFold(k, dk)
			})
		}

		cur.Initialized = true
		norm := NormalizeBusinessSettings(cur)
		sec.BusinessSettings = norm
		saved = item
		outView = norm.ToView()
		return nil
	})
	if err != nil {
		return BusinessAssetView{}, BusinessSettingsView{}, err
	}

	// Remove adopted candidate from runtime discovery list immediately, and when an asset is disabled
	// resolve its active events, referencing attack chains, and mirrored AlertCenter alerts so they do not stay stuck.
	discKey := strings.TrimSpace(in.DiscoveryKey)
	shouldFlush := false
	s.rtMu.Lock()
	if s.businessRT != nil {
		before := len(s.businessRT.Discoveries)
		s.businessRT.Discoveries = slices.DeleteFunc(s.businessRT.Discoveries, func(d BusinessDiscoveredCandidate) bool {
			if discKey != "" && strings.EqualFold(d.Key, discKey) {
				return true
			}
			if saved.ServerID != "" && d.ServerID == saved.ServerID && d.Kind == saved.Kind {
				if saved.ContainerName != "" && strings.EqualFold(d.ContainerName, saved.ContainerName) {
					return true
				}
				if saved.SiteURL != "" && strings.EqualFold(d.InferredSiteURL, saved.SiteURL) {
					return true
				}
			}
			return false
		})
		if len(s.businessRT.Discoveries) != before {
			s.dirtyBusiness = true
			shouldFlush = true
		}
	}
	if !saved.Enabled {
		removedChainKeys := make(map[string]bool)
		resolvedDedupKeys := make(map[string]bool)
		prefixBiz := "biz|" + saved.ID + "|"
		prefixNA := "newapi|" + saved.ID + "|"
		if s.businessRT != nil {
			beforeChains := len(s.businessRT.AttackChains)
			s.businessRT.AttackChains = slices.DeleteFunc(s.businessRT.AttackChains, func(c AttackChainFinding) bool {
				if slices.Contains(c.AssetIDs, saved.ID) {
					removedChainKeys["bizchain|"+c.ID] = true
					return true
				}
				return false
			})
			bizChanged := len(s.businessRT.AttackChains) != beforeChains
			touchedAssets := make(map[string]bool)
			for i := range s.businessRT.Events {
				ev := &s.businessRT.Events[i]
				if (ev.AssetID == saved.ID || strings.HasPrefix(ev.DedupKey, prefixBiz) || strings.HasPrefix(ev.DedupKey, prefixNA) || removedChainKeys[ev.DedupKey]) &&
					ev.Status != AlertStatusResolved {
					t := now
					ev.Status = AlertStatusResolved
					ev.ResolvedAt = &t
					ev.LastSeenAt = now
					if ev.DedupKey != "" {
						resolvedDedupKeys[ev.DedupKey] = true
					}
					if ev.AssetID != "" && ev.AssetID != saved.ID {
						touchedAssets[ev.AssetID] = true
					}
					bizChanged = true
				}
			}
			for aid := range touchedAssets {
				s.recomputeAssetActiveEventCountLocked(aid)
			}
			if snap := s.businessRT.AssetSnapshots[saved.ID]; snap != nil && snap.ActiveEventCount != 0 {
				snap.ActiveEventCount = 0
				bizChanged = true
			}
			if bizChanged {
				s.dirtyBusiness = true
				shouldFlush = true
			}
		}
		if s.monitorRT != nil {
			monChanged := false
			for i := range s.monitorRT.Alerts {
				al := &s.monitorRT.Alerts[i]
				if (strings.HasPrefix(al.DedupKey, prefixBiz) || strings.HasPrefix(al.DedupKey, prefixNA) || removedChainKeys[al.DedupKey] || resolvedDedupKeys[al.DedupKey]) &&
					al.Status != AlertStatusResolved {
					t := now
					al.Status = AlertStatusResolved
					al.ResolvedAt = &t
					al.LastSeenAt = now
					monChanged = true
				}
			}
			if monChanged {
				s.dirtyMonitor = true
				shouldFlush = true
			}
		}
	}
	s.rtMu.Unlock()
	if shouldFlush {
		s.triggerFlush()
	}

	action := "business.asset.update"
	desc := fmt.Sprintf("更新业务资产 %s (%s)", saved.Name, saved.Kind)
	if isCreate {
		action = "business.asset.create"
		desc = fmt.Sprintf("纳管业务资产 %s (%s / %s)", saved.Name, saved.Kind, saved.SensitivityGroup)
	}
	s.RecordAudit(action, saved.Name, desc, clientIP, true)
	return saved.ToView(), outView, nil
}

// DeleteBusinessAsset removes a monitored business asset, its runtime history, and resolves its active alerts.
func (s *Store) DeleteBusinessAsset(id, clientIP string) (BusinessSettingsView, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return BusinessSettingsView{}, ErrInvalidInput
	}
	var deletedName string
	var outView BusinessSettingsView
	err := s.mutateSecrets(func(sec *SecretsState) error {
		cur := NormalizeBusinessSettings(sec.BusinessSettings)
		idx := -1
		for i := range cur.Assets {
			if cur.Assets[i].ID == id {
				idx = i
				deletedName = cur.Assets[i].Name
				break
			}
		}
		if idx < 0 {
			return ErrNotFound
		}
		cur.Assets = append(cur.Assets[:idx], cur.Assets[idx+1:]...)
		// Clear dangling AssetID references on BackupTargets bound to the deleted business asset.
		for j := range cur.BackupTargets {
			if cur.BackupTargets[j].AssetID == id {
				cur.BackupTargets[j].AssetID = ""
			}
		}
		norm := NormalizeBusinessSettings(cur)
		sec.BusinessSettings = norm
		outView = norm.ToView()
		return nil
	})
	if err != nil {
		return BusinessSettingsView{}, err
	}

	now := time.Now().UTC()
	removedChainKeys := make(map[string]bool)
	resolvedDedupKeys := make(map[string]bool)
	prefixBiz := "biz|" + id + "|"
	prefixNA := "newapi|" + id + "|"
	s.rtMu.Lock()
	if s.businessRT != nil {
		delete(s.businessRT.AssetSnapshots, id)
		delete(s.businessRT.HistoryByAsset, id)
		delete(s.businessRT.LogCursors, id)
		for _, bs := range s.businessRT.BackupSnapshots {
			if bs != nil && bs.AssetID == id {
				bs.AssetID = ""
				bs.AssetName = ""
			}
		}
		// Prune orphaned CT snapshots whose apex domain is no longer referenced by any remaining active asset.
		remainingDomains := make(map[string]bool)
		for _, rem := range outView.Assets {
			if rem.Kind == BusinessKindRetired {
				continue
			}
			for _, d := range rem.Domains {
				if ld := strings.ToLower(strings.TrimSpace(d)); ld != "" {
					remainingDomains[ld] = true
				}
			}
		}
		var removedCTPrefixes []string
		for apex := range s.businessRT.CTSnapshots {
			lap := strings.ToLower(strings.TrimSpace(apex))
			stillOwned := false
			for d := range remainingDomains {
				if d == lap || strings.HasSuffix(d, "."+lap) {
					stillOwned = true
					break
				}
			}
			if !stillOwned {
				delete(s.businessRT.CTSnapshots, apex)
				removedCTPrefixes = append(removedCTPrefixes, "bizct|"+lap+"|")
			}
		}
		hasRemovedCTPrefix := func(dk string) bool {
			for _, pfx := range removedCTPrefixes {
				if strings.HasPrefix(dk, pfx) {
					return true
				}
			}
			return false
		}
		s.businessRT.AttackChains = slices.DeleteFunc(s.businessRT.AttackChains, func(c AttackChainFinding) bool {
			if slices.Contains(c.AssetIDs, id) {
				removedChainKeys["bizchain|"+c.ID] = true
				return true
			}
			return false
		})
		touchedAssets := make(map[string]bool)
		for i := range s.businessRT.Events {
			ev := &s.businessRT.Events[i]
			if (ev.AssetID == id || strings.HasPrefix(ev.DedupKey, prefixBiz) || strings.HasPrefix(ev.DedupKey, prefixNA) || removedChainKeys[ev.DedupKey] || hasRemovedCTPrefix(ev.DedupKey)) && ev.Status != AlertStatusResolved {
				t := now
				ev.Status = AlertStatusResolved
				ev.ResolvedAt = &t
				ev.LastSeenAt = now
				if ev.DedupKey != "" {
					resolvedDedupKeys[ev.DedupKey] = true
				}
				if ev.AssetID != "" && ev.AssetID != id {
					touchedAssets[ev.AssetID] = true
				}
			}
		}
		for aid := range touchedAssets {
			s.recomputeAssetActiveEventCountLocked(aid)
		}
		s.dirtyBusiness = true
	}
	if s.monitorRT != nil {
		changed := false
		for i := range s.monitorRT.Alerts {
			al := &s.monitorRT.Alerts[i]
			if (strings.HasPrefix(al.DedupKey, prefixBiz) || strings.HasPrefix(al.DedupKey, prefixNA) || removedChainKeys[al.DedupKey] || resolvedDedupKeys[al.DedupKey]) &&
				al.Status != AlertStatusResolved {
				t := now
				al.Status = AlertStatusResolved
				al.ResolvedAt = &t
				al.LastSeenAt = now
				changed = true
			}
		}
		if changed {
			s.dirtyMonitor = true
		}
	}
	s.rtMu.Unlock()
	s.triggerFlush()

	s.RecordAudit("business.asset.delete", deletedName, fmt.Sprintf("移除业务监控资产 (%s)", id), clientIP, true)
	return outView, nil
}

// IgnoreBusinessDiscovery suppresses a discovered candidate from prompting again.
func (s *Store) IgnoreBusinessDiscovery(key, clientIP string) error {
	key = strings.TrimSpace(key)
	if key == "" {
		return ErrInvalidInput
	}
	err := s.mutateSecrets(func(sec *SecretsState) error {
		cur := NormalizeBusinessSettings(sec.BusinessSettings)
		if !slices.ContainsFunc(cur.IgnoredDiscoveries, func(k string) bool { return strings.EqualFold(k, key) }) {
			cur.IgnoredDiscoveries = append(cur.IgnoredDiscoveries, key)
		}
		sec.BusinessSettings = NormalizeBusinessSettings(cur)
		return nil
	})
	if err != nil {
		return err
	}
	s.rtMu.Lock()
	if s.businessRT != nil {
		before := len(s.businessRT.Discoveries)
		s.businessRT.Discoveries = slices.DeleteFunc(s.businessRT.Discoveries, func(d BusinessDiscoveredCandidate) bool {
			return strings.EqualFold(d.Key, key)
		})
		if len(s.businessRT.Discoveries) != before {
			s.dirtyBusiness = true
		}
	}
	s.rtMu.Unlock()
	s.triggerFlush()
	s.RecordAudit("business.discovery.ignore", key, "忽略自动发现的业务候选资产", clientIP, true)
	return nil
}

// RestoreIgnoredBusinessDiscoveries clears ignored discovery keys so previously ignored candidates reappear.
func (s *Store) RestoreIgnoredBusinessDiscoveries(clientIP string) error {
	err := s.mutateSecrets(func(sec *SecretsState) error {
		cur := NormalizeBusinessSettings(sec.BusinessSettings)
		cur.IgnoredDiscoveries = []string{}
		sec.BusinessSettings = NormalizeBusinessSettings(cur)
		return nil
	})
	if err != nil {
		return err
	}
	s.RecordAudit("business.discovery.restore", "business-monitor", "重置已忽略的业务发现候选列表", clientIP, true)
	return nil
}

// AddBusinessTrustedIP appends a validated IP/CIDR entry to global or per-asset trusted whitelist.
func (s *Store) AddBusinessTrustedIP(rawIP, assetID, clientIP string) (BusinessSettingsView, error) {
	canon, err := ValidateTrustedIPEntry(rawIP)
	if err != nil {
		return BusinessSettingsView{}, err
	}
	assetID = strings.TrimSpace(assetID)
	var outView BusinessSettingsView
	err = s.mutateSecrets(func(sec *SecretsState) error {
		cur := NormalizeBusinessSettings(sec.BusinessSettings)
		if assetID == "" {
			if !slices.Contains(cur.TrustedIPs, canon) {
				cur.TrustedIPs = append(cur.TrustedIPs, canon)
			}
		} else {
			found := false
			for i := range cur.Assets {
				if cur.Assets[i].ID == assetID {
					found = true
					if !slices.Contains(cur.Assets[i].TrustedIPs, canon) {
						cur.Assets[i].TrustedIPs = append(cur.Assets[i].TrustedIPs, canon)
					}
					break
				}
			}
			if !found {
				return ErrNotFound
			}
		}
		sec.BusinessSettings = NormalizeBusinessSettings(cur)
		outView = sec.BusinessSettings.ToView()
		return nil
	})
	if err != nil {
		return BusinessSettingsView{}, err
	}
	scope := "全局"
	if assetID != "" {
		scope = "业务 " + assetID
	}
	s.RecordAudit("business.whitelist.add", canon, fmt.Sprintf("将 %s 加入业务监控可信白名单 (%s)", canon, scope), clientIP, true)
	return outView, nil
}

// GetBusinessRuntimeState returns a deep copy of BusinessRuntimeState.
func (s *Store) GetBusinessRuntimeState() *BusinessRuntimeState {
	s.rtMu.RLock()
	defer s.rtMu.RUnlock()
	if s.businessRT == nil {
		return DefaultBusinessRuntimeState()
	}
	return cloneBusinessRuntimeState(s.businessRT)
}

// GetBusinessLogCursor returns the persisted incremental log cursor for an asset.
func (s *Store) GetBusinessLogCursor(assetID string) NewAPILogCursor {
	s.rtMu.RLock()
	defer s.rtMu.RUnlock()
	if s.businessRT == nil || s.businessRT.LogCursors == nil {
		return NewAPILogCursor{}
	}
	cur := s.businessRT.LogCursors[assetID]
	if cur.LastAdminPollAt != nil {
		t := *cur.LastAdminPollAt
		cur.LastAdminPollAt = &t
	}
	return cur
}

// SetBusinessDiscoveries replaces the current list of unmonitored discovered candidates
// after filtering already-monitored assets and ignored keys.
func (s *Store) SetBusinessDiscoveries(candidates []BusinessDiscoveredCandidate, scanErr string) {
	cfg, _ := s.GetBusinessSettings()
	ignoredKeys := make(map[string]bool, len(cfg.IgnoredDiscoveries))
	for _, k := range cfg.IgnoredDiscoveries {
		ignoredKeys[strings.ToLower(strings.TrimSpace(k))] = true
	}

	isAlreadyMonitored := func(c BusinessDiscoveredCandidate) bool {
		for _, a := range cfg.Assets {
			if a.Kind == c.Kind && a.ServerID == c.ServerID {
				if c.ContainerName != "" && a.ContainerName != "" && strings.EqualFold(a.ContainerName, c.ContainerName) {
					return true
				}
				if c.InferredSiteURL != "" && a.SiteURL != "" && strings.EqualFold(a.SiteURL, c.InferredSiteURL) {
					return true
				}
				for _, d := range c.Domains {
					if slices.ContainsFunc(a.Domains, func(ad string) bool { return strings.EqualFold(ad, d) }) {
						return true
					}
				}
				if c.Kind == BusinessKindDataInternal && c.DetectedPort > 0 && slices.Contains(a.SensitivePorts, c.DetectedPort) {
					return true
				}
				if c.Kind == BusinessKindTunnelMesh && c.TunnelTech != "" && strings.EqualFold(a.TunnelTech, c.TunnelTech) {
					return true
				}
			}
			// Legacy NewAPI key match
			if c.Kind == BusinessKindNewAPI && a.Kind == BusinessKindNewAPI &&
				a.ServerID == c.ServerID && strings.EqualFold(a.ContainerName, c.ContainerName) {
				return true
			}
		}
		return false
	}

	filtered := make([]BusinessDiscoveredCandidate, 0, len(candidates))
	seenIdx := make(map[string]int, len(candidates))
	for _, c := range candidates {
		if c.Key == "" {
			ident := c.ContainerName
			if ident == "" && len(c.Domains) > 0 {
				ident = c.Domains[0]
			}
			if ident == "" && c.DetectedPort > 0 {
				ident = fmt.Sprintf("port-%d", c.DetectedPort)
			}
			if ident == "" {
				ident = c.Name
			}
			c.Key = BusinessDiscoveryKey(c.ServerID, c.Kind, ident)
		}
		lk := strings.ToLower(c.Key)
		legacyKey := ""
		if c.Kind == BusinessKindNewAPI && c.ContainerName != "" {
			legacyKey = strings.ToLower(NewAPIDiscoveryKey(c.ServerID, c.ContainerName))
		}
		if ignoredKeys[lk] || (legacyKey != "" && ignoredKeys[legacyKey]) || isAlreadyMonitored(c) {
			continue
		}
		if existingIdx, exists := seenIdx[lk]; exists {
			mergeBusinessDiscoveryCandidate(&filtered[existingIdx], c)
			continue
		}
		seenIdx[lk] = len(filtered)
		filtered = append(filtered, cloneBusinessDiscovery(c))
	}

	// Suppress duplicate web_api candidates whose domain/site URL is already owned by a discovered same-host NewAPI candidate.
	newapiOwnedHosts := make(map[string]bool)
	for _, c := range filtered {
		if c.Kind != BusinessKindNewAPI {
			continue
		}
		for _, d := range c.Domains {
			if clean := strings.ToLower(strings.TrimSpace(d)); clean != "" {
				newapiOwnedHosts[c.ServerID+"|"+clean] = true
			}
		}
		if c.InferredSiteURL != "" {
			newapiOwnedHosts[c.ServerID+"|url:"+strings.ToLower(strings.TrimRight(strings.TrimSpace(c.InferredSiteURL), "/"))] = true
		}
	}
	if len(newapiOwnedHosts) > 0 {
		filtered = slices.DeleteFunc(filtered, func(c BusinessDiscoveredCandidate) bool {
			if c.Kind != BusinessKindWebAPI {
				return false
			}
			if c.InferredSiteURL != "" && newapiOwnedHosts[c.ServerID+"|url:"+strings.ToLower(strings.TrimRight(strings.TrimSpace(c.InferredSiteURL), "/"))] {
				return true
			}
			if len(c.Domains) > 0 {
				allOwned := true
				for _, d := range c.Domains {
					if !newapiOwnedHosts[c.ServerID+"|"+strings.ToLower(strings.TrimSpace(d))] {
						allOwned = false
						break
					}
				}
				if allOwned {
					return true
				}
			}
			return false
		})
	}

	sort.Slice(filtered, func(i, j int) bool {
		if filtered[i].Kind != filtered[j].Kind {
			return filtered[i].Kind < filtered[j].Kind
		}
		if filtered[i].ServerName != filtered[j].ServerName {
			return filtered[i].ServerName < filtered[j].ServerName
		}
		return filtered[i].Name < filtered[j].Name
	})

	now := time.Now().UTC()
	s.rtMu.Lock()
	if s.businessRT == nil {
		s.businessRT = DefaultBusinessRuntimeState()
	}
	ensureBusinessRuntimeDefaults(s.businessRT)
	s.businessRT.Discoveries = filtered
	s.businessRT.LastDiscoveryAt = &now
	s.businessRT.LastDiscoveryError = strings.TrimSpace(scanErr)
	s.dirtyBusiness = true
	s.rtMu.Unlock()
	s.triggerFlush()
}

// mergeBusinessDiscoveryCandidate merges richer active-discovery metadata into an existing candidate
// (e.g., upgrading a barebones passive monitor snapshot candidate with inferred SiteURL, LoopbackURL,
// mapped host port, reverse-proxy config, and access log path).
func mergeBusinessDiscoveryCandidate(dst *BusinessDiscoveredCandidate, src BusinessDiscoveredCandidate) {
	if dst == nil {
		return
	}
	if dst.ContainerID == "" && src.ContainerID != "" {
		dst.ContainerID = src.ContainerID
	}
	if dst.ContainerImage == "" && src.ContainerImage != "" {
		dst.ContainerImage = src.ContainerImage
	}
	if src.ContainerState != "" {
		dst.ContainerState = src.ContainerState
	}
	if src.ContainerStatus != "" {
		dst.ContainerStatus = src.ContainerStatus
	}
	if dst.ServiceName == "" && src.ServiceName != "" {
		dst.ServiceName = src.ServiceName
	}
	// Prefer a richer/active detected port over passive fallback 3000 (or 0).
	if src.DetectedPort > 0 && (dst.DetectedPort <= 0 || src.InferredLoopbackURL != "" || src.InferredSiteURL != "" || src.DetectedPort != 3000) {
		dst.DetectedPort = src.DetectedPort
	}
	for _, d := range src.Domains {
		clean := strings.ToLower(strings.TrimSpace(d))
		if clean != "" && !slices.ContainsFunc(dst.Domains, func(ex string) bool { return strings.EqualFold(ex, clean) }) {
			dst.Domains = append(dst.Domains, clean)
		}
	}
	if src.InferredSiteURL != "" && (dst.InferredSiteURL == "" || strings.HasPrefix(strings.ToLower(src.InferredSiteURL), "https://")) {
		dst.InferredSiteURL = src.InferredSiteURL
	}
	if src.InferredLoopbackURL != "" {
		// Upgrade bare/default loopback URL with active probed/mapped loopback URL
		if dst.InferredLoopbackURL == "" || src.InferredLoopbackURL != dst.InferredLoopbackURL {
			dst.InferredLoopbackURL = src.InferredLoopbackURL
		}
	}
	if src.InferredProxy != "" && (dst.InferredProxy == "" || dst.InferredProxy == "auto") {
		dst.InferredProxy = src.InferredProxy
	}
	if src.InferredLogPath != "" && dst.InferredLogPath == "" {
		dst.InferredLogPath = src.InferredLogPath
	}
	if src.InferredConfigPath != "" && dst.InferredConfigPath == "" {
		dst.InferredConfigPath = src.InferredConfigPath
	}
	if src.InferredWebRoot != "" && dst.InferredWebRoot == "" {
		dst.InferredWebRoot = src.InferredWebRoot
	}
	if src.TunnelTech != "" && dst.TunnelTech == "" {
		dst.TunnelTech = src.TunnelTech
	}
	for _, p := range src.SensitivePorts {
		if p > 0 && p <= 65535 && !slices.Contains(dst.SensitivePorts, p) {
			dst.SensitivePorts = append(dst.SensitivePorts, p)
		}
	}
	if src.Confidence == "high" {
		dst.Confidence = "high"
	}
	for _, r := range src.MatchReasons {
		r = strings.TrimSpace(r)
		if r != "" && !slices.Contains(dst.MatchReasons, r) {
			dst.MatchReasons = append(dst.MatchReasons, r)
		}
	}
	if src.APIStatusVersion != "" && dst.APIStatusVersion == "" {
		dst.APIStatusVersion = src.APIStatusVersion
	}
	if src.SystemName != "" && dst.SystemName == "" {
		dst.SystemName = src.SystemName
	}
	if src.DiscoveredAt.After(dst.DiscoveredAt) {
		dst.DiscoveredAt = src.DiscoveredAt
	}
}

// NewAPIAssetAutoFillPatch holds auto-discovered network & reverse-proxy fields that can be
// silently backfilled into empty settings fields of an existing NewAPI asset.
type NewAPIAssetAutoFillPatch struct {
	SiteURL          string
	Domains          []string
	LoopbackURL      string
	ContainerPort    int
	ReverseProxyType string
	ProxyConfigPath  string
	AccessLogPath    string
}

// BackfillNewAPIAssetAutoFields silently fills ONLY empty fields of an already-monitored NewAPI asset
// using verified discovery/inspection results, never overwriting operator-configured values.
func (s *Store) BackfillNewAPIAssetAutoFields(assetID string, patch NewAPIAssetAutoFillPatch) (bool, BusinessAsset) {
	assetID = strings.TrimSpace(assetID)
	if assetID == "" || s == nil || !s.IsReady() {
		return false, BusinessAsset{}
	}
	patch.SiteURL = strings.TrimRight(strings.TrimSpace(patch.SiteURL), "/")
	if patch.SiteURL != "" {
		if err := ValidateNewAPISiteURL(patch.SiteURL); err != nil {
			patch.SiteURL = ""
		}
	}
	patch.LoopbackURL = strings.TrimSpace(patch.LoopbackURL)
	if patch.LoopbackURL != "" {
		if err := ValidateNewAPISiteURL(patch.LoopbackURL); err != nil {
			patch.LoopbackURL = ""
		} else {
			patch.LoopbackURL = NormalizeNewAPILoopbackURL(patch.LoopbackURL, patch.ContainerPort)
		}
	}
	patch.ReverseProxyType = strings.ToLower(strings.TrimSpace(patch.ReverseProxyType))
	switch patch.ReverseProxyType {
	case "nginx", "caddy", "traefik", "1panel", "bt":
	default:
		patch.ReverseProxyType = ""
	}
	patch.ProxyConfigPath = strings.TrimSpace(patch.ProxyConfigPath)
	patch.AccessLogPath = strings.TrimSpace(patch.AccessLogPath)

	applyPatch := func(a *BusinessAsset) bool {
		if a == nil || a.Kind != BusinessKindNewAPI {
			return false
		}
		changed := false
		if a.SiteURL == "" && patch.SiteURL != "" {
			a.SiteURL = patch.SiteURL
			changed = true
		}
		if len(a.Domains) == 0 && len(patch.Domains) > 0 {
			a.Domains = dedupeCleanLowerStrings(patch.Domains)
			if len(a.Domains) > 0 {
				changed = true
			}
		}
		if a.LoopbackURL == "" && patch.LoopbackURL != "" {
			a.LoopbackURL = patch.LoopbackURL
			changed = true
			if patch.ContainerPort > 0 && patch.ContainerPort <= 65535 && (a.ContainerPort <= 0 || a.ContainerPort == 3000) && patch.ContainerPort != a.ContainerPort {
				a.ContainerPort = patch.ContainerPort
				if !slices.Contains(a.SensitivePorts, patch.ContainerPort) {
					a.SensitivePorts = append([]int{patch.ContainerPort}, a.SensitivePorts...)
				}
			}
		}
		if (a.ReverseProxyType == "" || a.ReverseProxyType == "auto") && patch.ReverseProxyType != "" {
			a.ReverseProxyType = patch.ReverseProxyType
			changed = true
		}
		if a.ProxyConfigPath == "" && patch.ProxyConfigPath != "" {
			a.ProxyConfigPath = patch.ProxyConfigPath
			changed = true
		}
		if a.AccessLogPath == "" && patch.AccessLogPath != "" {
			a.AccessLogPath = patch.AccessLogPath
			changed = true
		}
		return changed
	}

	// Fast read check to avoid re-encrypting secrets.enc when nothing needs backfilling.
	cfg, err := s.GetBusinessSettings()
	if err != nil {
		return false, BusinessAsset{}
	}
	needsWrite := false
	var current BusinessAsset
	for _, a := range cfg.Assets {
		if a.ID == assetID {
			cp := cloneBusinessAsset(a)
			current = cp
			needsWrite = applyPatch(&cp)
			break
		}
	}
	if !needsWrite {
		return false, current
	}

	var updated BusinessAsset
	wrote := false
	_ = s.mutateSecrets(func(sec *SecretsState) error {
		cur := NormalizeBusinessSettings(sec.BusinessSettings)
		for i := range cur.Assets {
			if cur.Assets[i].ID == assetID {
				cp := cloneBusinessAsset(cur.Assets[i])
				if !applyPatch(&cp) {
					updated = cur.Assets[i]
					return nil
				}
				cp.UpdatedAt = time.Now().UTC()
				cp = NormalizeBusinessAsset(cp)
				cur.Assets[i] = cp
				sec.BusinessSettings = NormalizeBusinessSettings(cur)
				updated = cloneBusinessAsset(cp)
				wrote = true
				return nil
			}
		}
		return nil
	})
	if wrote {
		s.RecordAudit("business.asset.autofill", updated.Name,
			fmt.Sprintf("自动静默回填 NewAPI 资产配置 (%s · 站点=%s · 回环=%s)", updated.ID, updated.SiteURL, updated.LoopbackURL),
			"system", true)
	}
	return wrote, updated
}

// RecordBusinessAssetSweep persists one business asset snapshot, time-series point, log cursor,
// deduplicated events, and syncs ALL active/resolved findings to AlertCenter.
func (s *Store) RecordBusinessAssetSweep(
	snap *BusinessAssetSnapshot,
	point *BusinessSamplePoint,
	cursor NewAPILogCursor,
	incomingEvents []BusinessSecurityEvent,
	statefulResolveKinds map[string]bool,
) (triggered []MonitorAlert, resolved []MonitorAlert, err error) {
	if snap == nil || strings.TrimSpace(snap.AssetID) == "" {
		return nil, nil, ErrInvalidInput
	}
	cfg, cfgErr := s.GetBusinessSettings()
	if cfgErr != nil {
		return nil, nil, cfgErr
	}
	monCfg, _, _ := s.GetMonitorPolicy()
	maxAlerts := max(50, monCfg.MaxAlertRecords)
	now := snap.CollectedAt
	if now.IsZero() {
		now = time.Now().UTC()
		snap.CollectedAt = now
	}

	s.rtMu.Lock()
	if s.businessRT == nil {
		s.businessRT = DefaultBusinessRuntimeState()
	}
	ensureBusinessRuntimeDefaults(s.businessRT)
	if s.monitorRT == nil {
		s.monitorRT = DefaultMonitorRuntimeState()
	}
	ensureMonitorRuntimeDefaults(s.monitorRT)

	// 1. Update cursor & history
	s.businessRT.LogCursors[snap.AssetID] = cursor
	if point != nil {
		hist := append(s.businessRT.HistoryByAsset[snap.AssetID], *point)
		if len(hist) > cfg.RetentionPoints {
			hist = slices.Clone(hist[len(hist)-cfg.RetentionPoints:])
		}
		s.businessRT.HistoryByAsset[snap.AssetID] = hist
	}

	// 2. Reconcile business events & AlertCenter
	scopePrefix := "biz|" + snap.AssetID + "|"
	triggered, resolved = s.reconcileBusinessEventsLocked(
		cfg,
		maxAlerts,
		"business",
		snap.AssetID,
		"",
		snap.ServerHost,
		scopePrefix,
		incomingEvents,
		statefulResolveKinds,
		now,
	)

	// Recompute active event count on asset snapshot
	activeCnt := 0
	for _, ev := range s.businessRT.Events {
		if ev.AssetID == snap.AssetID && ev.Status != AlertStatusResolved {
			activeCnt++
		}
	}
	snap.ActiveEventCount = activeCnt
	if geoFn := s.getIPGeoResolver(); geoFn != nil && len(snap.TopAttackers) > 0 {
		for i := range snap.TopAttackers {
			if info, ok := geoFn(snap.TopAttackers[i].IP); ok {
				cp := info
				snap.TopAttackers[i].Geo = &cp
			}
		}
	}
	s.businessRT.AssetSnapshots[snap.AssetID] = cloneBusinessAssetSnapshot(snap)
	s.dirtyBusiness = true
	s.rtMu.Unlock()
	s.triggerFlush()
	return triggered, resolved, nil
}

// RecordHostDefenseSweep persists one host defense-in-depth snapshot, deduplicated host events,
// and syncs all findings to AlertCenter.
func (s *Store) RecordHostDefenseSweep(
	snap *HostDefenseSnapshot,
	incomingEvents []BusinessSecurityEvent,
	statefulResolveKinds map[string]bool,
) (triggered []MonitorAlert, resolved []MonitorAlert, err error) {
	if snap == nil || strings.TrimSpace(snap.ServerID) == "" {
		return nil, nil, ErrInvalidInput
	}
	cfg, cfgErr := s.GetBusinessSettings()
	if cfgErr != nil {
		return nil, nil, cfgErr
	}
	monCfg, _, _ := s.GetMonitorPolicy()
	maxAlerts := max(50, monCfg.MaxAlertRecords)
	now := snap.CollectedAt
	if now.IsZero() {
		now = time.Now().UTC()
		snap.CollectedAt = now
	}

	s.rtMu.Lock()
	if s.businessRT == nil {
		s.businessRT = DefaultBusinessRuntimeState()
	}
	ensureBusinessRuntimeDefaults(s.businessRT)
	if s.monitorRT == nil {
		s.monitorRT = DefaultMonitorRuntimeState()
	}
	ensureMonitorRuntimeDefaults(s.monitorRT)

	scopePrefix := "bizhost|" + snap.ServerID + "|"
	triggered, resolved = s.reconcileBusinessEventsLocked(
		cfg,
		maxAlerts,
		"host",
		"",
		snap.ServerID,
		snap.ServerHost,
		scopePrefix,
		incomingEvents,
		statefulResolveKinds,
		now,
	)

	if snap.Reachable {
		activeCnt := 0
		for _, ev := range s.businessRT.Events {
			if ev.Scope == "host" && ev.ServerID == snap.ServerID && ev.Status != AlertStatusResolved {
				activeCnt++
			}
		}
		snap.ActiveIssueCount = activeCnt
	}
	s.businessRT.HostSnapshots[snap.ServerID] = cloneHostDefenseSnapshot(snap)
	s.businessRT.LastPostureSweepAt = &now
	s.dirtyBusiness = true
	s.rtMu.Unlock()
	s.triggerFlush()
	return triggered, resolved, nil
}

// RecordAttackChains replaces the active cross-layer attack chain list and synchronizes
// attack chain alerts into BusinessSecurityEvents and AlertCenter.
func (s *Store) RecordAttackChains(
	chains []AttackChainFinding,
	incomingEvents []BusinessSecurityEvent,
	now time.Time,
) (triggered []MonitorAlert, resolved []MonitorAlert, err error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	cfg, cfgErr := s.GetBusinessSettings()
	if cfgErr != nil {
		return nil, nil, cfgErr
	}
	monCfg, _, _ := s.GetMonitorPolicy()
	maxAlerts := max(50, monCfg.MaxAlertRecords)

	s.rtMu.Lock()
	if s.businessRT == nil {
		s.businessRT = DefaultBusinessRuntimeState()
	}
	ensureBusinessRuntimeDefaults(s.businessRT)
	if s.monitorRT == nil {
		s.monitorRT = DefaultMonitorRuntimeState()
	}
	ensureMonitorRuntimeDefaults(s.monitorRT)

	clonedChains := make([]AttackChainFinding, len(chains))
	for i, c := range chains {
		clonedChains[i] = cloneAttackChainFinding(c)
	}
	s.businessRT.AttackChains = clonedChains

	touchedAssets := make(map[string]bool)
	for _, ev := range s.businessRT.Events {
		if ev.Scope == "attack_chain" && ev.AssetID != "" {
			touchedAssets[ev.AssetID] = true
		}
	}
	for _, ev := range incomingEvents {
		if ev.AssetID != "" {
			touchedAssets[ev.AssetID] = true
		}
	}

	stateful := map[string]bool{"biz_attack_chain_detected": true}
	triggered, resolved = s.reconcileBusinessEventsLocked(
		cfg,
		maxAlerts,
		"attack_chain",
		"",
		"",
		"",
		"bizchain|",
		incomingEvents,
		stateful,
		now,
	)
	for aid := range touchedAssets {
		s.recomputeAssetActiveEventCountLocked(aid)
	}

	s.dirtyBusiness = true
	s.rtMu.Unlock()
	s.triggerFlush()
	return triggered, resolved, nil
}

// reconcileBusinessEventsLocked deduplicates incoming events, auto-resolves recovered stateful findings,
// and mirrors everything into monitorRT.Alerts when SyncToAlertCenter is enabled.
// Caller must hold s.rtMu.Lock().
func (s *Store) reconcileBusinessEventsLocked(
	cfg BusinessSettings,
	maxAlerts int,
	scope string,
	assetID string,
	hostServerID string,
	hostAddr string,
	dedupPrefix string,
	incomingEvents []BusinessSecurityEvent,
	statefulResolveKinds map[string]bool,
	now time.Time,
) (triggered []MonitorAlert, resolved []MonitorAlert) {
	dedupedIncoming := make([]BusinessSecurityEvent, 0, len(incomingEvents))
	incomingIdxByDedup := make(map[string]int, len(incomingEvents))
	incomingByDedup := make(map[string]BusinessSecurityEvent, len(incomingEvents))
	incomingRuleKinds := make(map[string]bool, len(incomingEvents))
	geoFn := s.getIPGeoResolver()
	for i := range incomingEvents {
		ev := cloneBusinessSecurityEvent(incomingEvents[i])
		if geoFn != nil && len(ev.SourceIPs) > 0 {
			ev.IPGeos = resolveIPGeoMapWithFn(geoFn, ev.SourceIPs)
		}
		if ev.Scope == "" {
			ev.Scope = scope
		}
		if scope == "business" && ev.AssetID == "" && assetID != "" {
			ev.AssetID = assetID
		}
		if scope == "host" && ev.ServerID == "" && hostServerID != "" {
			ev.ServerID = hostServerID
		}
		if ev.DedupKey == "" {
			ev.DedupKey = dedupPrefix + ev.RuleKind
		}
		if ev.ID == "" {
			ev.ID = "bizev-" + uuid.NewString()[:8]
		}
		if ev.FirstSeenAt.IsZero() {
			ev.FirstSeenAt = now
		}
		if ev.LastSeenAt.IsZero() {
			ev.LastSeenAt = now
		}
		if ev.Status == "" {
			ev.Status = AlertStatusFiring
		}
		if idx, exists := incomingIdxByDedup[ev.DedupKey]; exists {
			cur := &dedupedIncoming[idx]
			cur.HitCount += max(1, ev.HitCount)
			if severityRank(ev.Severity) > severityRank(cur.Severity) {
				cur.Severity = ev.Severity
			}
			if ev.Summary != "" && !strings.Contains(cur.Summary, ev.Summary) {
				if cur.Summary == "" {
					cur.Summary = ev.Summary
				} else {
					cur.Summary = cur.Summary + "；" + ev.Summary
				}
			}
			cur.SourceIPs = mergeUniqueStringsCapped(cur.SourceIPs, ev.SourceIPs, 30)
			if geoFn != nil && len(cur.SourceIPs) > 0 {
				cur.IPGeos = resolveIPGeoMapWithFn(geoFn, cur.SourceIPs)
			}
			cur.TargetPaths = mergeUniqueStringsCapped(cur.TargetPaths, ev.TargetPaths, 20)
			cur.TargetPorts = mergeUniqueInts(cur.TargetPorts, ev.TargetPorts, 20)
			cur.EvidenceSamples = mergeUniqueStringsCapped(cur.EvidenceSamples, ev.EvidenceSamples, 8)
			incomingByDedup[ev.DedupKey] = *cur
			continue
		}
		incomingIdxByDedup[ev.DedupKey] = len(dedupedIncoming)
		dedupedIncoming = append(dedupedIncoming, ev)
		incomingByDedup[ev.DedupKey] = ev
		incomingRuleKinds[ev.RuleKind] = true
	}

	legacyNAPrefix := ""
	if scope == "business" && assetID != "" {
		legacyNAPrefix = "newapi|" + assetID + "|"
	}
	matchesBusinessEventKey := func(existingDedup, incomingDedup, ruleKind string) bool {
		if existingDedup == incomingDedup {
			return true
		}
		if legacyNAPrefix != "" && existingDedup == legacyNAPrefix+ruleKind {
			return true
		}
		return false
	}

	for _, ev := range dedupedIncoming {
		matched := false
		for i := range s.businessRT.Events {
			ex := &s.businessRT.Events[i]
			if matchesBusinessEventKey(ex.DedupKey, ev.DedupKey, ev.RuleKind) && ex.Status != AlertStatusResolved {
				matched = true
				prevSev := ex.Severity
				ex.LastSeenAt = now
				ex.HitCount += max(1, ev.HitCount)
				ex.Title = ev.Title
				ex.Summary = ev.Summary
				ex.MetricText = ev.MetricText
				ex.ThresholdText = ev.ThresholdText
				ex.ChokePoint = ev.ChokePoint
				ex.RemediationHint = ev.RemediationHint
				isStatefulRefresh := statefulResolveKinds[ev.RuleKind] || scope == "host" || scope == "attack_chain" || scope == "backup" || scope == "ct"
				if isStatefulRefresh {
					ex.SourceIPs = slices.Clone(ev.SourceIPs)
					ex.TargetPaths = slices.Clone(ev.TargetPaths)
					ex.TargetPorts = slices.Clone(ev.TargetPorts)
					ex.EvidenceSamples = slices.Clone(ev.EvidenceSamples)
					ex.Severity = ev.Severity
				} else {
					ex.SourceIPs = mergeUniqueStringsCapped(ex.SourceIPs, ev.SourceIPs, 30)
					ex.TargetPaths = mergeUniqueStringsCapped(ex.TargetPaths, ev.TargetPaths, 20)
					ex.TargetPorts = mergeUniqueInts(ex.TargetPorts, ev.TargetPorts, 20)
					ex.EvidenceSamples = mergeUniqueStringsCapped(ex.EvidenceSamples, ev.EvidenceSamples, 8)
					if severityRank(ev.Severity) > severityRank(ex.Severity) {
						ex.Severity = ev.Severity
					}
				}
				if geoFn != nil && len(ex.SourceIPs) > 0 {
					ex.IPGeos = resolveIPGeoMapWithFn(geoFn, ex.SourceIPs)
				}
				if prevSev != SeverityCritical && ex.Severity == SeverityCritical {
					triggered = append(triggered, businessSecurityEventToMonitorAlert(*ex, hostAddr))
				}
				break
			}
		}
		if !matched {
			s.businessRT.Events = append([]BusinessSecurityEvent{cloneBusinessSecurityEvent(ev)}, s.businessRT.Events...)
			triggered = append(triggered, businessSecurityEventToMonitorAlert(ev, hostAddr))
		}
	}

	// Auto-resolve recovered stateful rules within this exact scope
	for i := range s.businessRT.Events {
		ev := &s.businessRT.Events[i]
		if ev.Status == AlertStatusResolved || ev.Scope != scope {
			continue
		}
		if scope == "business" && ev.AssetID != assetID {
			continue
		}
		if scope == "host" && ev.ServerID != hostServerID {
			continue
		}
		if (scope == "backup" || scope == "ct") && !strings.HasPrefix(ev.DedupKey, dedupPrefix) {
			continue
		}
		if !statefulResolveKinds[ev.RuleKind] {
			continue
		}
		_, stillActive := incomingByDedup[ev.DedupKey]
		if !stillActive && legacyNAPrefix != "" && strings.HasPrefix(ev.DedupKey, legacyNAPrefix) && incomingRuleKinds[ev.RuleKind] {
			stillActive = true
		}
		if stillActive {
			continue
		}
		ev.Status = AlertStatusResolved
		t := now
		ev.ResolvedAt = &t
		ev.LastSeenAt = now
		resolved = append(resolved, businessSecurityEventToMonitorAlert(*ev, hostAddr))
	}

	// Trim Events to MaxEvents keeping active events first
	if len(s.businessRT.Events) > cfg.MaxEvents {
		trimmed := make([]BusinessSecurityEvent, 0, cfg.MaxEvents)
		for _, ev := range s.businessRT.Events {
			if ev.Status != AlertStatusResolved && len(trimmed) < cfg.MaxEvents {
				trimmed = append(trimmed, ev)
			}
		}
		for _, ev := range s.businessRT.Events {
			if ev.Status == AlertStatusResolved && len(trimmed) < cfg.MaxEvents {
				trimmed = append(trimmed, ev)
			}
		}
		s.businessRT.Events = trimmed
	}

	// Sync to unified AlertCenter (monitorRT.Alerts)
	if cfg.SyncToAlertCenter {
		monChanged := false
		for _, ev := range dedupedIncoming {
			al := businessSecurityEventToMonitorAlert(ev, hostAddr)
			found := false
			for i := range s.monitorRT.Alerts {
				ex := &s.monitorRT.Alerts[i]
				if matchesBusinessEventKey(ex.DedupKey, al.DedupKey, al.RuleKind) && ex.Status != AlertStatusResolved {
					found = true
					ex.Occurrences++
					ex.LastSeenAt = now
					ex.Title = al.Title
					ex.Detail = al.Detail
					ex.MetricText = al.MetricText
					ex.ThresholdText = al.ThresholdText
					if len(al.IPGeos) > 0 {
						ex.IPGeos = CloneIPGeos(al.IPGeos)
					}
					isStatefulRefresh := statefulResolveKinds[al.RuleKind] || scope == "host" || scope == "attack_chain" || scope == "backup" || scope == "ct"
					if isStatefulRefresh || severityRank(al.Severity) > severityRank(ex.Severity) {
						ex.Severity = al.Severity
					}
					monChanged = true
					break
				}
			}
			if !found {
				s.monitorRT.Alerts = append([]MonitorAlert{al}, s.monitorRT.Alerts...)
				monChanged = true
			}
		}

		for i := range s.monitorRT.Alerts {
			al := &s.monitorRT.Alerts[i]
			matchesScopePrefix := strings.HasPrefix(al.DedupKey, dedupPrefix) ||
				(legacyNAPrefix != "" && strings.HasPrefix(al.DedupKey, legacyNAPrefix))
			if !matchesScopePrefix || al.Status == AlertStatusResolved {
				continue
			}
			if !statefulResolveKinds[al.RuleKind] {
				continue
			}
			_, stillActive := incomingByDedup[al.DedupKey]
			if !stillActive && legacyNAPrefix != "" && strings.HasPrefix(al.DedupKey, legacyNAPrefix) && incomingRuleKinds[al.RuleKind] {
				stillActive = true
			}
			if stillActive {
				continue
			}
			al.Status = AlertStatusResolved
			t := now
			al.ResolvedAt = &t
			al.LastSeenAt = now
			monChanged = true
		}

		if len(s.monitorRT.Alerts) > maxAlerts {
			trimmed := make([]MonitorAlert, 0, maxAlerts)
			for _, a := range s.monitorRT.Alerts {
				if a.Status != AlertStatusResolved && len(trimmed) < maxAlerts {
					trimmed = append(trimmed, a)
				}
			}
			for _, a := range s.monitorRT.Alerts {
				if a.Status == AlertStatusResolved && len(trimmed) < maxAlerts {
					trimmed = append(trimmed, a)
				}
			}
			s.monitorRT.Alerts = trimmed
		}
		if monChanged {
			s.dirtyMonitor = true
		}
	}

	return triggered, resolved
}

// UpdateBusinessEventStatus acknowledges or resolves a business security event and mirrors to AlertCenter.
func (s *Store) UpdateBusinessEventStatus(eventID string, status AlertStatus, clientIP string) error {
	eventID = strings.TrimSpace(eventID)
	if eventID == "" {
		return ErrInvalidInput
	}
	now := time.Now().UTC()
	var dedupKey, assetID, scope, serverID, title string
	found := false

	s.rtMu.Lock()
	if s.businessRT != nil {
		for i := range s.businessRT.Events {
			ev := &s.businessRT.Events[i]
			if ev.ID == eventID {
				found = true
				dedupKey = ev.DedupKey
				assetID = ev.AssetID
				scope = ev.Scope
				serverID = ev.ServerID
				title = ev.Title
				ev.Status = status
				if status == AlertStatusAcknowledged {
					ev.AcknowledgedAt = &now
				} else if status == AlertStatusResolved {
					ev.ResolvedAt = &now
				}
				s.dirtyBusiness = true
				break
			}
		}
		if found && assetID != "" {
			s.recomputeAssetActiveEventCountLocked(assetID)
		}
		if found && scope == "host" && serverID != "" {
			s.recomputeHostActiveIssueCountLocked(serverID)
		}
	}
	if found && dedupKey != "" && s.monitorRT != nil {
		for i := range s.monitorRT.Alerts {
			al := &s.monitorRT.Alerts[i]
			if businessDedupKeysEquivalent(al.DedupKey, dedupKey) && al.Status != AlertStatusResolved {
				al.Status = status
				if status == AlertStatusAcknowledged {
					al.AcknowledgedAt = &now
				} else if status == AlertStatusResolved {
					al.ResolvedAt = &now
				}
				s.dirtyMonitor = true
			}
		}
	}
	s.rtMu.Unlock()

	if !found {
		return ErrNotFound
	}
	s.triggerFlush()
	s.RecordAudit("business.event."+string(status), title, fmt.Sprintf("更新业务安全事件状态为 %s (%s)", status, eventID), clientIP, true)
	return nil
}

// ClearResolvedBusinessEvents removes resolved historical events (all or filtered by assetID).
func (s *Store) ClearResolvedBusinessEvents(assetID, clientIP string) int {
	assetID = strings.TrimSpace(assetID)
	removed := 0
	s.rtMu.Lock()
	if s.businessRT != nil && len(s.businessRT.Events) > 0 {
		kept := make([]BusinessSecurityEvent, 0, len(s.businessRT.Events))
		for _, ev := range s.businessRT.Events {
			if ev.Status == AlertStatusResolved && (assetID == "" || ev.AssetID == assetID) {
				removed++
				continue
			}
			kept = append(kept, ev)
		}
		if removed > 0 {
			s.businessRT.Events = kept
			s.dirtyBusiness = true
		}
	}
	s.rtMu.Unlock()
	if removed > 0 {
		s.triggerFlush()
		s.RecordAudit("business.events.clear_resolved", "business-monitor", fmt.Sprintf("清理 %d 条已解决的业务安全事件", removed), clientIP, true)
	}
	return removed
}

// CountBusinessBadge returns counts of active firing business/host/attack-chain events and undiscovered candidates.
func (s *Store) CountBusinessBadge() (activeAlerts int, undiscovered int, attackChains int) {
	s.rtMu.RLock()
	defer s.rtMu.RUnlock()
	if s.businessRT == nil {
		return 0, 0, 0
	}
	for _, ev := range s.businessRT.Events {
		if ev.Status == AlertStatusFiring {
			activeAlerts++
		}
	}
	undiscovered = len(s.businessRT.Discoveries)
	attackChains = len(s.businessRT.AttackChains)
	return activeAlerts, undiscovered, attackChains
}

// mirrorAlertStatusToBusinessLocked mirrors an AlertCenter ack/resolve action back to BusinessSecurityEvent.
// Caller must hold s.rtMu.Lock().
func (s *Store) mirrorAlertStatusToBusinessLocked(dedupKey string, status AlertStatus, now time.Time) {
	if s.businessRT == nil {
		return
	}
	if !strings.HasPrefix(dedupKey, "biz|") &&
		!strings.HasPrefix(dedupKey, "bizhost|") &&
		!strings.HasPrefix(dedupKey, "bizchain|") &&
		!strings.HasPrefix(dedupKey, "bizbak|") &&
		!strings.HasPrefix(dedupKey, "bizct|") &&
		!strings.HasPrefix(dedupKey, "newapi|") {
		return
	}
	touchedAssets := make(map[string]bool)
	touchedHosts := make(map[string]bool)
	changed := false
	for i := range s.businessRT.Events {
		ev := &s.businessRT.Events[i]
		if businessDedupKeysEquivalent(ev.DedupKey, dedupKey) && ev.Status != AlertStatusResolved {
			ev.Status = status
			if status == AlertStatusAcknowledged {
				t := now
				ev.AcknowledgedAt = &t
			} else if status == AlertStatusResolved {
				t := now
				ev.ResolvedAt = &t
			}
			if ev.AssetID != "" {
				touchedAssets[ev.AssetID] = true
			}
			if ev.Scope == "host" && ev.ServerID != "" {
				touchedHosts[ev.ServerID] = true
			}
			changed = true
		}
	}
	if changed {
		for aid := range touchedAssets {
			s.recomputeAssetActiveEventCountLocked(aid)
		}
		for sid := range touchedHosts {
			s.recomputeHostActiveIssueCountLocked(sid)
		}
		s.dirtyBusiness = true
	}
}

// recomputeAssetActiveEventCountLocked refreshes AssetSnapshots[assetID].ActiveEventCount from unresolved events.
// Caller must hold s.rtMu.Lock().
func (s *Store) recomputeAssetActiveEventCountLocked(assetID string) {
	if s.businessRT == nil || assetID == "" {
		return
	}
	snap := s.businessRT.AssetSnapshots[assetID]
	if snap == nil {
		return
	}
	cnt := 0
	for _, ev := range s.businessRT.Events {
		if ev.AssetID == assetID && ev.Status != AlertStatusResolved {
			cnt++
		}
	}
	snap.ActiveEventCount = cnt
}

// recomputeHostActiveIssueCountLocked refreshes HostSnapshots[serverID].ActiveIssueCount from unresolved host events.
// Caller must hold s.rtMu.Lock().
func (s *Store) recomputeHostActiveIssueCountLocked(serverID string) {
	if s.businessRT == nil || serverID == "" {
		return
	}
	snap := s.businessRT.HostSnapshots[serverID]
	if snap == nil {
		return
	}
	cnt := 0
	for _, ev := range s.businessRT.Events {
		if ev.Scope == "host" && ev.ServerID == serverID && ev.Status != AlertStatusResolved {
			cnt++
		}
	}
	snap.ActiveIssueCount = cnt
}

func businessSecurityEventToMonitorAlert(ev BusinessSecurityEvent, host string) MonitorAlert {
	detailParts := []string{ev.Summary}
	if ev.ChokePoint != "" {
		detailParts = append(detailParts, "最优阻断点: "+ev.ChokePoint)
	}
	if len(ev.SourceIPs) > 0 {
		limit := min(5, len(ev.SourceIPs))
		detailParts = append(detailParts, "来源 IP: "+strings.Join(ev.SourceIPs[:limit], ", "))
	}
	if len(ev.TargetPaths) > 0 {
		limit := min(5, len(ev.TargetPaths))
		detailParts = append(detailParts, "目标路径: "+strings.Join(ev.TargetPaths[:limit], ", "))
	}
	if len(ev.TargetPorts) > 0 {
		pStrs := make([]string, 0, min(5, len(ev.TargetPorts)))
		for _, p := range ev.TargetPorts[:min(5, len(ev.TargetPorts))] {
			pStrs = append(pStrs, fmt.Sprintf("%d", p))
		}
		detailParts = append(detailParts, "目标端口: "+strings.Join(pStrs, ", "))
	}
	if len(ev.EvidenceSamples) > 0 {
		detailParts = append(detailParts, "脱敏证据: "+ev.EvidenceSamples[0])
	}
	now := ev.LastSeenAt
	if now.IsZero() {
		now = time.Now().UTC()
	}
	first := ev.FirstSeenAt
	if first.IsZero() {
		first = now
	}

	prefix := "[业务监控]"
	switch ev.Scope {
	case "attack_chain":
		prefix = "[跨层攻击链]"
	case "backup":
		if ev.AssetName != "" {
			prefix = fmt.Sprintf("[备份韧性·%s]", ev.AssetName)
		} else {
			prefix = "[备份韧性]"
		}
	case "ct":
		prefix = "[CT证书监控]"
	case "host":
		if ev.ServerName != "" {
			prefix = fmt.Sprintf("[纵深边界·%s]", ev.ServerName)
		} else {
			prefix = "[主机纵深]"
		}
	default:
		if ev.AssetName != "" {
			if ev.AssetKind == BusinessKindNewAPI {
				prefix = fmt.Sprintf("[NewAPI·%s]", ev.AssetName)
			} else {
				prefix = fmt.Sprintf("[业务·%s]", ev.AssetName)
			}
		}
	}

	return MonitorAlert{
		ID:             "al-" + uuid.NewString()[:8],
		DedupKey:       ev.DedupKey,
		ServerID:       ev.ServerID,
		ServerName:     ev.ServerName,
		Host:           host,
		RuleKind:       ev.RuleKind,
		RuleName:       ev.RuleName,
		Severity:       ev.Severity,
		Status:         ev.Status,
		Title:          fmt.Sprintf("%s %s", prefix, ev.Title),
		Detail:         strings.Join(detailParts, " | "),
		MetricText:     ev.MetricText,
		ThresholdText:  ev.ThresholdText,
		Occurrences:    max(1, ev.HitCount),
		IPGeos:         CloneIPGeos(ev.IPGeos),
		TriggeredAt:    first,
		LastSeenAt:     now,
		AcknowledgedAt: ev.AcknowledgedAt,
		ResolvedAt:     ev.ResolvedAt,
	}
}

func hasNonEmptyTrimmed(list []string) bool {
	for _, s := range list {
		if strings.TrimSpace(s) != "" {
			return true
		}
	}
	return false
}

// businessDedupKeysEquivalent matches exact keys and equivalent unified/legacy NewAPI keys
// (e.g. "biz|<assetID>|<rule>" <-> "newapi|<assetID>|<rule>") so AlertCenter and Business
// Security Monitor stay in sync across legacy migrations.
func businessDedupKeysEquivalent(a, b string) bool {
	if a == b {
		return true
	}
	if strings.HasPrefix(a, "biz|") && strings.HasPrefix(b, "newapi|") {
		return strings.TrimPrefix(a, "biz|") == strings.TrimPrefix(b, "newapi|")
	}
	if strings.HasPrefix(a, "newapi|") && strings.HasPrefix(b, "biz|") {
		return strings.TrimPrefix(a, "newapi|") == strings.TrimPrefix(b, "biz|")
	}
	return false
}

// ============================================================================
// Phase 2: Backup Targets, CT Scans, and Dual Verification Persistence
// ============================================================================

// BusinessBackupTargetMutationInput represents a create/update payload for a backup resilience monitoring target.
type BusinessBackupTargetMutationInput struct {
	ID                 string `json:"id,omitempty"`
	Name               string `json:"name"`
	Enabled            *bool  `json:"enabled,omitempty"`
	ServerID           string `json:"server_id"`
	AssetID            string `json:"asset_id,omitempty"`
	BackupDir          string `json:"backup_dir"`
	FilePattern        string `json:"file_pattern,omitempty"`
	MaxAgeHours        int    `json:"max_age_hours,omitempty"`
	MinSizeBytes       int64  `json:"min_size_bytes,omitempty"`
	MaxSizeDropPercent int    `json:"max_size_drop_percent,omitempty"`
	VerifyIntegrity    *bool  `json:"verify_integrity,omitempty"`
	DrillIntervalDays  int    `json:"drill_interval_days,omitempty"`
	DBEngine           string `json:"db_engine,omitempty"`
	DBBackupUser       string `json:"db_backup_user,omitempty"`
	DBContainerName    string `json:"db_container_name,omitempty"`
	Notes              string `json:"notes,omitempty"`
}

// UpsertBusinessBackupTarget creates or updates a backup monitoring target inside secrets.enc.
func (s *Store) UpsertBusinessBackupTarget(in BusinessBackupTargetMutationInput, clientIP string) (BusinessBackupTarget, BusinessSettingsView, error) {
	now := time.Now().UTC()
	name := strings.TrimSpace(in.Name)
	serverID := strings.TrimSpace(in.ServerID)
	backupDir := strings.TrimSpace(in.BackupDir)
	if name == "" {
		return BusinessBackupTarget{}, BusinessSettingsView{}, fmt.Errorf("%w: 请填写备份任务名称", ErrInvalidInput)
	}
	if serverID == "" {
		return BusinessBackupTarget{}, BusinessSettingsView{}, fmt.Errorf("%w: 请选择备份所在的受管服务器", ErrInvalidInput)
	}
	if !strings.HasPrefix(backupDir, "/") || strings.Contains(backupDir, "..") {
		return BusinessBackupTarget{}, BusinessSettingsView{}, fmt.Errorf("%w: 备份目录必须是以 / 开头的合法绝对路径且不能包含 ..", ErrInvalidInput)
	}

	var saved BusinessBackupTarget
	var outView BusinessSettingsView
	isCreate := false

	err := s.mutateSecrets(func(sec *SecretsState) error {
		foundSrv := false
		for _, srv := range sec.Servers {
			if srv.ID == serverID {
				foundSrv = true
				break
			}
		}
		if !foundSrv {
			return fmt.Errorf("%w: 指定的备份目标服务器不存在", ErrInvalidInput)
		}
		cur := NormalizeBusinessSettings(sec.BusinessSettings)
		assetID := strings.TrimSpace(in.AssetID)
		if assetID != "" {
			foundAsset := false
			for _, a := range cur.Assets {
				if a.ID == assetID {
					foundAsset = true
					break
				}
			}
			if !foundAsset {
				return fmt.Errorf("%w: 关联的业务资产不存在", ErrInvalidInput)
			}
		}

		idx := -1
		if tid := strings.TrimSpace(in.ID); tid != "" {
			for i := range cur.BackupTargets {
				if cur.BackupTargets[i].ID == tid {
					idx = i
					break
				}
			}
		}

		var item BusinessBackupTarget
		if idx >= 0 {
			item = cloneBusinessBackupTarget(cur.BackupTargets[idx])
		} else {
			isCreate = true
			item = BusinessBackupTarget{
				ID:              "bak-" + uuid.NewString()[:8],
				Enabled:         true,
				VerifyIntegrity: true,
				CreatedAt:       now,
			}
		}
		item.Name = name
		if in.Enabled != nil {
			item.Enabled = *in.Enabled
		}
		item.ServerID = serverID
		item.AssetID = assetID
		item.BackupDir = backupDir
		item.FilePattern = in.FilePattern
		item.MaxAgeHours = in.MaxAgeHours
		item.MinSizeBytes = in.MinSizeBytes
		item.MaxSizeDropPercent = in.MaxSizeDropPercent
		if in.VerifyIntegrity != nil {
			item.VerifyIntegrity = *in.VerifyIntegrity
		}
		item.DrillIntervalDays = in.DrillIntervalDays
		item.DBEngine = in.DBEngine
		item.DBBackupUser = in.DBBackupUser
		item.DBContainerName = in.DBContainerName
		item.Notes = in.Notes
		item.UpdatedAt = now
		item = NormalizeBusinessBackupTarget(item)

		if idx >= 0 {
			cur.BackupTargets[idx] = item
		} else {
			cur.BackupTargets = append(cur.BackupTargets, item)
		}
		cur.Initialized = true
		norm := NormalizeBusinessSettings(cur)
		sec.BusinessSettings = norm
		saved = cloneBusinessBackupTarget(item)
		outView = norm.ToView()
		return nil
	})
	if err != nil {
		return BusinessBackupTarget{}, BusinessSettingsView{}, err
	}

	// If disabled, resolve active backup events/alerts for this target
	if !saved.Enabled {
		s.resolveBackupTargetAlerts(saved.ID, now)
	}

	action := "business.backup.update"
	if isCreate {
		action = "business.backup.create"
	}
	s.RecordAudit(action, saved.Name, fmt.Sprintf("配置数据备份韧性监控任务 %s (%s)", saved.Name, saved.BackupDir), clientIP, true)
	return saved, outView, nil
}

// DeleteBusinessBackupTarget removes a backup target, its runtime snapshot, and resolves active backup alerts.
func (s *Store) DeleteBusinessBackupTarget(id, clientIP string) (BusinessSettingsView, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return BusinessSettingsView{}, ErrInvalidInput
	}
	var deletedName string
	var outView BusinessSettingsView
	err := s.mutateSecrets(func(sec *SecretsState) error {
		cur := NormalizeBusinessSettings(sec.BusinessSettings)
		idx := -1
		for i := range cur.BackupTargets {
			if cur.BackupTargets[i].ID == id {
				idx = i
				deletedName = cur.BackupTargets[i].Name
				break
			}
		}
		if idx < 0 {
			return ErrNotFound
		}
		cur.BackupTargets = append(cur.BackupTargets[:idx], cur.BackupTargets[idx+1:]...)
		norm := NormalizeBusinessSettings(cur)
		sec.BusinessSettings = norm
		outView = norm.ToView()
		return nil
	})
	if err != nil {
		return BusinessSettingsView{}, err
	}

	now := time.Now().UTC()
	s.resolveBackupTargetAlerts(id, now)
	s.rtMu.Lock()
	if s.businessRT != nil && s.businessRT.BackupSnapshots != nil {
		delete(s.businessRT.BackupSnapshots, id)
		s.dirtyBusiness = true
	}
	s.rtMu.Unlock()
	s.triggerFlush()

	s.RecordAudit("business.backup.delete", deletedName, fmt.Sprintf("删除数据备份韧性监控任务 (%s)", id), clientIP, true)
	return outView, nil
}

// RecordBackupRestoreDrill records a completed backup restore drill timestamp and resolves any overdue alert.
func (s *Store) RecordBackupRestoreDrill(id, note, clientIP string) (BusinessBackupTarget, BusinessSettingsView, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return BusinessBackupTarget{}, BusinessSettingsView{}, ErrInvalidInput
	}
	now := time.Now().UTC()
	var saved BusinessBackupTarget
	var outView BusinessSettingsView
	err := s.mutateSecrets(func(sec *SecretsState) error {
		cur := NormalizeBusinessSettings(sec.BusinessSettings)
		idx := -1
		for i := range cur.BackupTargets {
			if cur.BackupTargets[i].ID == id {
				idx = i
				break
			}
		}
		if idx < 0 {
			return ErrNotFound
		}
		t := now
		cur.BackupTargets[idx].LastDrillAt = &t
		cur.BackupTargets[idx].LastDrillNote = strings.TrimSpace(note)
		cur.BackupTargets[idx].UpdatedAt = now
		norm := NormalizeBusinessSettings(cur)
		sec.BusinessSettings = norm
		saved = cloneBusinessBackupTarget(cur.BackupTargets[idx])
		outView = norm.ToView()
		return nil
	})
	if err != nil {
		return BusinessBackupTarget{}, BusinessSettingsView{}, err
	}

	// Resolve drill_overdue event & alert immediately
	dedupKey := "bizbak|" + id + "|biz_backup_drill_overdue"
	s.rtMu.Lock()
	if s.businessRT != nil {
		for i := range s.businessRT.Events {
			ev := &s.businessRT.Events[i]
			if ev.DedupKey == dedupKey && ev.Status != AlertStatusResolved {
				t := now
				ev.Status = AlertStatusResolved
				ev.ResolvedAt = &t
				ev.LastSeenAt = now
				s.dirtyBusiness = true
			}
		}
		if snap := s.businessRT.BackupSnapshots[id]; snap != nil {
			snap.DrillOverdue = false
			snap.DaysSinceDrill = 0
			// Strip drill-overdue issues and recompute snapshot status so BackupUnhealthy KPI updates immediately.
			filteredIssues := make([]string, 0, len(snap.Issues))
			for _, iss := range snap.Issues {
				if strings.Contains(iss, "恢复演练") {
					continue
				}
				filteredIssues = append(filteredIssues, iss)
			}
			snap.Issues = filteredIssues
			if snap.Status != "error" {
				if len(snap.Issues) == 0 {
					snap.Status = "healthy"
				} else {
					prefix := "bizbak|" + id + "|"
					newStatus := "warning"
					for _, ev := range s.businessRT.Events {
						if strings.HasPrefix(ev.DedupKey, prefix) && ev.Status != AlertStatusResolved && ev.Severity == SeverityCritical {
							newStatus = "critical"
							break
						}
					}
					snap.Status = newStatus
				}
			}
			s.dirtyBusiness = true
		}
		if saved.AssetID != "" {
			s.recomputeAssetActiveEventCountLocked(saved.AssetID)
		}
	}
	if s.monitorRT != nil {
		for i := range s.monitorRT.Alerts {
			al := &s.monitorRT.Alerts[i]
			if al.DedupKey == dedupKey && al.Status != AlertStatusResolved {
				t := now
				al.Status = AlertStatusResolved
				al.ResolvedAt = &t
				al.LastSeenAt = now
				s.dirtyMonitor = true
			}
		}
	}
	s.rtMu.Unlock()
	s.triggerFlush()

	s.RecordAudit("business.backup.drill", saved.Name, fmt.Sprintf("登记完成数据备份恢复演练 (%s): %s", saved.Name, saved.LastDrillNote), clientIP, true)
	return saved, outView, nil
}

func (s *Store) resolveBackupTargetAlerts(targetID string, now time.Time) {
	prefix := "bizbak|" + targetID + "|"
	s.rtMu.Lock()
	changed := false
	touchedAssets := make(map[string]bool)
	if s.businessRT != nil {
		for i := range s.businessRT.Events {
			ev := &s.businessRT.Events[i]
			if strings.HasPrefix(ev.DedupKey, prefix) && ev.Status != AlertStatusResolved {
				t := now
				ev.Status = AlertStatusResolved
				ev.ResolvedAt = &t
				ev.LastSeenAt = now
				if ev.AssetID != "" {
					touchedAssets[ev.AssetID] = true
				}
				s.dirtyBusiness = true
				changed = true
			}
		}
		for aid := range touchedAssets {
			s.recomputeAssetActiveEventCountLocked(aid)
		}
	}
	if s.monitorRT != nil {
		for i := range s.monitorRT.Alerts {
			al := &s.monitorRT.Alerts[i]
			if strings.HasPrefix(al.DedupKey, prefix) && al.Status != AlertStatusResolved {
				t := now
				al.Status = AlertStatusResolved
				al.ResolvedAt = &t
				al.LastSeenAt = now
				s.dirtyMonitor = true
				changed = true
			}
		}
	}
	s.rtMu.Unlock()
	if changed {
		s.triggerFlush()
	}
}

// RecordBackupTargetSweep persists a backup resilience snapshot and reconciles backup events into AlertCenter.
func (s *Store) RecordBackupTargetSweep(
	snap *BackupTargetSnapshot,
	hostAddr string,
	incomingEvents []BusinessSecurityEvent,
	statefulResolveKinds map[string]bool,
) (triggered []MonitorAlert, resolved []MonitorAlert, err error) {
	if snap == nil || strings.TrimSpace(snap.TargetID) == "" {
		return nil, nil, ErrInvalidInput
	}
	cfg, cfgErr := s.GetBusinessSettings()
	if cfgErr != nil {
		return nil, nil, cfgErr
	}
	monCfg, _, _ := s.GetMonitorPolicy()
	maxAlerts := max(50, monCfg.MaxAlertRecords)
	now := snap.CollectedAt
	if now.IsZero() {
		now = time.Now().UTC()
		snap.CollectedAt = now
	}

	s.rtMu.Lock()
	if s.businessRT == nil {
		s.businessRT = DefaultBusinessRuntimeState()
	}
	ensureBusinessRuntimeDefaults(s.businessRT)
	if s.monitorRT == nil {
		s.monitorRT = DefaultMonitorRuntimeState()
	}
	ensureMonitorRuntimeDefaults(s.monitorRT)

	scopePrefix := "bizbak|" + snap.TargetID + "|"
	triggered, resolved = s.reconcileBusinessEventsLocked(
		cfg,
		maxAlerts,
		"backup",
		snap.AssetID,
		snap.ServerID,
		hostAddr,
		scopePrefix,
		incomingEvents,
		statefulResolveKinds,
		now,
	)

	s.businessRT.BackupSnapshots[snap.TargetID] = cloneBackupTargetSnapshot(snap)
	if snap.AssetID != "" {
		s.recomputeAssetActiveEventCountLocked(snap.AssetID)
	}
	s.dirtyBusiness = true
	s.rtMu.Unlock()
	s.triggerFlush()
	return triggered, resolved, nil
}

// RecordCTDomainScan persists a CT log snapshot for an apex domain and reconciles shadow-subdomain events.
func (s *Store) RecordCTDomainScan(
	snap *CTDomainSnapshot,
	incomingEvents []BusinessSecurityEvent,
) (triggered []MonitorAlert, resolved []MonitorAlert, err error) {
	if snap == nil || strings.TrimSpace(snap.ApexDomain) == "" {
		return nil, nil, ErrInvalidInput
	}
	cfg, cfgErr := s.GetBusinessSettings()
	if cfgErr != nil {
		return nil, nil, cfgErr
	}
	monCfg, _, _ := s.GetMonitorPolicy()
	maxAlerts := max(50, monCfg.MaxAlertRecords)
	now := snap.CheckedAt
	if now.IsZero() {
		now = time.Now().UTC()
		snap.CheckedAt = now
	}

	s.rtMu.Lock()
	if s.businessRT == nil {
		s.businessRT = DefaultBusinessRuntimeState()
	}
	ensureBusinessRuntimeDefaults(s.businessRT)
	if s.monitorRT == nil {
		s.monitorRT = DefaultMonitorRuntimeState()
	}
	ensureMonitorRuntimeDefaults(s.monitorRT)

	stateful := map[string]bool{}
	if snap.Error == "" {
		stateful["biz_ct_shadow_subdomain"] = true
	}
	scopePrefix := "bizct|" + strings.ToLower(strings.TrimSpace(snap.ApexDomain)) + "|"
	triggered, resolved = s.reconcileBusinessEventsLocked(
		cfg,
		maxAlerts,
		"ct",
		"",
		"",
		snap.ApexDomain,
		scopePrefix,
		incomingEvents,
		stateful,
		now,
	)
	s.businessRT.CTSnapshots[strings.ToLower(strings.TrimSpace(snap.ApexDomain))] = cloneCTDomainSnapshot(snap)
	t := now
	s.businessRT.LastCTScanAt = &t
	s.dirtyBusiness = true
	s.rtMu.Unlock()
	s.triggerFlush()
	return triggered, resolved, nil
}

// RecordDualVerificationReport prepends a DualVerificationReport into business_runtime.json (capped at 100 entries).
func (s *Store) RecordDualVerificationReport(report DualVerificationReport) {
	s.rtMu.Lock()
	if s.businessRT == nil {
		s.businessRT = DefaultBusinessRuntimeState()
	}
	ensureBusinessRuntimeDefaults(s.businessRT)
	cp := cloneDualVerificationReport(report)
	s.businessRT.DualVerifications = append([]DualVerificationReport{cp}, s.businessRT.DualVerifications...)
	if len(s.businessRT.DualVerifications) > 100 {
		s.businessRT.DualVerifications = slices.Clone(s.businessRT.DualVerifications[:100])
	}
	s.dirtyBusiness = true
	s.rtMu.Unlock()
	s.triggerFlush()
}

// ResolveBusinessEventsByIDs resolves the given firing/acknowledged business events and mirrors to AlertCenter.
func (s *Store) ResolveBusinessEventsByIDs(eventIDs []string, clientIP string) []string {
	if len(eventIDs) == 0 {
		return nil
	}
	want := make(map[string]bool, len(eventIDs))
	for _, id := range eventIDs {
		if t := strings.TrimSpace(id); t != "" {
			want[t] = true
		}
	}
	if len(want) == 0 {
		return nil
	}

	now := time.Now().UTC()
	var resolvedIDs []string
	resolvedDedup := make(map[string]bool)
	touchedAssets := make(map[string]bool)
	touchedHosts := make(map[string]bool)

	s.rtMu.Lock()
	if s.businessRT != nil {
		for i := range s.businessRT.Events {
			ev := &s.businessRT.Events[i]
			if want[ev.ID] && ev.Status != AlertStatusResolved {
				t := now
				ev.Status = AlertStatusResolved
				ev.ResolvedAt = &t
				ev.LastSeenAt = now
				resolvedIDs = append(resolvedIDs, ev.ID)
				if ev.DedupKey != "" {
					resolvedDedup[ev.DedupKey] = true
				}
				if ev.AssetID != "" {
					touchedAssets[ev.AssetID] = true
				}
				if ev.Scope == "host" && ev.ServerID != "" {
					touchedHosts[ev.ServerID] = true
				}
				s.dirtyBusiness = true
			}
		}
		for aid := range touchedAssets {
			s.recomputeAssetActiveEventCountLocked(aid)
		}
		for sid := range touchedHosts {
			s.recomputeHostActiveIssueCountLocked(sid)
		}
	}
	if len(resolvedDedup) > 0 && s.monitorRT != nil {
		for i := range s.monitorRT.Alerts {
			al := &s.monitorRT.Alerts[i]
			if al.Status == AlertStatusResolved {
				continue
			}
			for dk := range resolvedDedup {
				if businessDedupKeysEquivalent(al.DedupKey, dk) {
					t := now
					al.Status = AlertStatusResolved
					al.ResolvedAt = &t
					al.LastSeenAt = now
					s.dirtyMonitor = true
					break
				}
			}
		}
	}
	s.rtMu.Unlock()

	if len(resolvedIDs) > 0 {
		s.triggerFlush()
		s.RecordAudit("business.dual_verify.auto_resolve", "business-monitor",
			fmt.Sprintf("修复后双复验通过，自动标记 %d 条业务安全事件为 resolved", len(resolvedIDs)), clientIP, true)
	}
	return resolvedIDs
}
