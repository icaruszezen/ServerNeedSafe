package vault

import (
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
)

// NewAPISettingsUpdateInput represents a partial or full policy update from the Web UI.
// Secret fields preserve stored values when omitted unless Clear* is explicitly set.
type NewAPISettingsUpdateInput struct {
	Enabled              *bool         `json:"enabled,omitempty"`
	IntervalSec          *int          `json:"interval_sec,omitempty"`
	AdminAPIIntervalSec  *int          `json:"admin_api_interval_sec,omitempty"`
	DiscoveryIntervalMin *int          `json:"discovery_interval_min,omitempty"`
	MaxLogLinesPerSweep  *int          `json:"max_log_lines_per_sweep,omitempty"`
	OverloadCPUThreshold *float64      `json:"overload_cpu_threshold,omitempty"`
	RetentionPoints      *int          `json:"retention_points,omitempty"`
	MaxEvents            *int          `json:"max_events,omitempty"`
	TrustedIPs           *[]string     `json:"trusted_ips,omitempty"`
	CCIgnorePaths        *[]string     `json:"cc_ignore_paths,omitempty"`
	SyncToAlertCenter    *bool         `json:"sync_to_alert_center,omitempty"`
	NotifyWebhook        *bool         `json:"notify_webhook,omitempty"`
	ReuseMonitorWebhook  *bool         `json:"reuse_monitor_webhook,omitempty"`
	ReuseAIPatrolWebhook *bool         `json:"reuse_ai_patrol_webhook,omitempty"`
	NotifyQQBot          *bool         `json:"notify_qqbot,omitempty"`
	CustomWebhookURL     *string       `json:"custom_webhook_url,omitempty"`
	ClearCustomWebhook   bool          `json:"clear_custom_webhook,omitempty"`
	Rules                *[]NewAPIRule `json:"rules,omitempty"`
}

// NewAPIInstanceMutationInput represents a create/update payload for a monitored NewAPI instance.
type NewAPIInstanceMutationInput struct {
	ID                 string            `json:"id,omitempty"`
	Name               string            `json:"name"`
	ServerID           string            `json:"server_id"`
	Enabled            *bool             `json:"enabled,omitempty"`
	ContainerID        string            `json:"container_id,omitempty"`
	ContainerName      string            `json:"container_name"`
	ContainerImage     string            `json:"container_image,omitempty"`
	ContainerPort      int               `json:"container_port"`
	LoopbackURL        string            `json:"loopback_url,omitempty"`
	SiteURL            string            `json:"site_url,omitempty"`
	CheckHomepage      bool              `json:"check_homepage"`
	SkipTLSVerify      bool              `json:"skip_tls_verify"`
	CustomUserAgent    string            `json:"custom_user_agent,omitempty"`
	CustomHeaders      map[string]string `json:"custom_headers,omitempty"`
	ClearCustomHeaders bool              `json:"clear_custom_headers,omitempty"`
	HTTPProxyURL       *string           `json:"http_proxy_url,omitempty"`
	ClearHTTPProxy     bool              `json:"clear_http_proxy,omitempty"`
	ReverseProxyType   string            `json:"reverse_proxy_type,omitempty"`
	AccessLogPath      string            `json:"access_log_path,omitempty"`
	SensitivePorts     []int             `json:"sensitive_ports,omitempty"`
	TrustedIPs         []string          `json:"trusted_ips,omitempty"`
	CCIgnorePaths      []string          `json:"cc_ignore_paths,omitempty"`
	AdminAPIEndpoint   string            `json:"admin_api_endpoint,omitempty"`
	AdminToken         *string           `json:"admin_token,omitempty"`
	ClearAdminToken    bool              `json:"clear_admin_token,omitempty"`
	AdminUserID        int               `json:"admin_user_id,omitempty"`
	AutoDiscovered     bool              `json:"auto_discovered,omitempty"`
	Notes              string            `json:"notes,omitempty"`
}

// GetNewAPISettings returns a deep copy of normalized NewAPISettings including secrets (internal backend use).
func (s *Store) GetNewAPISettings() (NewAPISettings, error) {
	s.secMu.RLock()
	defer s.secMu.RUnlock()
	if s.secrets == nil {
		return DefaultNewAPISettings(), ErrVaultLocked
	}
	return cloneNewAPISettings(NormalizeNewAPISettings(s.secrets.NewAPISettings)), nil
}

// GetNewAPISettingsView returns the secret-redacted settings payload for HTTP APIs.
func (s *Store) GetNewAPISettingsView() (NewAPISettingsView, error) {
	cfg, err := s.GetNewAPISettings()
	if err != nil {
		return DefaultNewAPISettings().ToView(), err
	}
	return cfg.ToView(), nil
}

// UpdateNewAPISettings validates and saves NewAPI security monitoring configuration into secrets.enc.
func (s *Store) UpdateNewAPISettings(in NewAPISettingsUpdateInput, clientIP string) (NewAPISettingsView, error) {
	var out NewAPISettings
	err := s.mutateSecrets(func(sec *SecretsState) error {
		cur := NormalizeNewAPISettings(sec.NewAPISettings)

		if in.Enabled != nil {
			cur.Enabled = *in.Enabled
		}
		if in.IntervalSec != nil {
			cur.IntervalSec = *in.IntervalSec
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
		if in.CCIgnorePaths != nil {
			cur.CCIgnorePaths = SanitizeURLPathPrefixList(*in.CCIgnorePaths)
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
			cur.Rules = mergeDefaultNewAPIRules(*in.Rules)
		}

		cur.Initialized = true
		norm := NormalizeNewAPISettings(cur)
		sec.NewAPISettings = norm
		out = cloneNewAPISettings(norm)
		return nil
	})
	if err != nil {
		return NewAPISettingsView{}, err
	}

	// Resolve active events & alerts for disabled rules cleanly.
	enabledKinds := make(map[string]bool, len(out.Rules))
	for _, r := range out.Rules {
		if r.Enabled {
			enabledKinds[r.Kind] = true
		}
	}
	now := time.Now().UTC()
	s.rtMu.Lock()
	if s.newapiRT != nil {
		changed := false
		for i := range s.newapiRT.Events {
			ev := &s.newapiRT.Events[i]
			if ev.Status != AlertStatusResolved && !enabledKinds[ev.RuleKind] {
				ev.Status = AlertStatusResolved
				ev.ResolvedAt = &now
				changed = true
			}
		}
		if changed {
			s.dirtyNewAPI = true
		}
	}
	if s.monitorRT != nil {
		changed := false
		for i := range s.monitorRT.Alerts {
			al := &s.monitorRT.Alerts[i]
			if strings.HasPrefix(al.RuleKind, "newapi_") && al.Status != AlertStatusResolved && !enabledKinds[al.RuleKind] {
				al.Status = AlertStatusResolved
				al.ResolvedAt = &now
				changed = true
			}
		}
		if changed {
			s.dirtyMonitor = true
		}
	}
	s.rtMu.Unlock()
	s.triggerFlush()

	s.RecordAudit("newapi.config", "newapi-monitor",
		fmt.Sprintf("更新 NewAPI 安全监控策略（巡检 %ds / 过载退避 CPU>%.0f%% / 纳管 %d 个实例）",
			out.IntervalSec, out.OverloadCPUThreshold, len(out.Instances)),
		clientIP, true)
	return out.ToView(), nil
}

// UpsertNewAPIInstance creates or updates a monitored NewAPI instance inside encrypted secrets.enc.
func (s *Store) UpsertNewAPIInstance(in NewAPIInstanceMutationInput, clientIP string) (NewAPIInstanceView, NewAPISettingsView, error) {
	in.ID = strings.TrimSpace(in.ID)
	in.Name = strings.TrimSpace(in.Name)
	in.ServerID = strings.TrimSpace(in.ServerID)
	in.ContainerName = strings.TrimSpace(in.ContainerName)
	in.ContainerID = strings.TrimSpace(in.ContainerID)
	in.ContainerImage = strings.TrimSpace(in.ContainerImage)
	in.SiteURL = strings.TrimRight(strings.TrimSpace(in.SiteURL), "/")
	in.LoopbackURL = strings.TrimSpace(in.LoopbackURL)
	in.AdminAPIEndpoint = strings.TrimRight(strings.TrimSpace(in.AdminAPIEndpoint), "/")

	if in.ServerID == "" {
		return NewAPIInstanceView{}, NewAPISettingsView{}, fmt.Errorf("%w: 请选择所属服务器", ErrInvalidInput)
	}
	if in.ContainerName == "" && in.SiteURL == "" {
		return NewAPIInstanceView{}, NewAPISettingsView{}, fmt.Errorf("%w: 容器名称与对外网站 URL 至少填写一项", ErrInvalidInput)
	}
	if in.Name == "" {
		if in.ContainerName != "" {
			in.Name = in.ContainerName
		} else {
			in.Name = in.SiteURL
		}
	}
	if err := ValidateNewAPISiteURL(in.SiteURL); err != nil {
		return NewAPIInstanceView{}, NewAPISettingsView{}, err
	}
	if in.LoopbackURL != "" {
		if err := ValidateNewAPISiteURL(in.LoopbackURL); err != nil {
			return NewAPIInstanceView{}, NewAPISettingsView{}, fmt.Errorf("%w: 回环探测 URL 不合法", ErrInvalidInput)
		}
	}
	if in.AdminAPIEndpoint != "" {
		if err := ValidateNewAPISiteURL(in.AdminAPIEndpoint); err != nil {
			return NewAPIInstanceView{}, NewAPISettingsView{}, fmt.Errorf("%w: 管理员 API 地址不合法", ErrInvalidInput)
		}
	}
	validatedTrusted := make([]string, 0, len(in.TrustedIPs))
	for _, raw := range in.TrustedIPs {
		if strings.TrimSpace(raw) == "" {
			continue
		}
		canon, err := ValidateTrustedIPEntry(raw)
		if err != nil {
			return NewAPIInstanceView{}, NewAPISettingsView{}, err
		}
		validatedTrusted = append(validatedTrusted, canon)
	}

	now := time.Now().UTC()
	var saved NewAPIInstance
	var outView NewAPISettingsView
	var discoveryKey string

	err := s.mutateSecrets(func(sec *SecretsState) error {
		// Verify server exists
		srvExists := false
		for _, srv := range sec.Servers {
			if srv.ID == in.ServerID {
				srvExists = true
				break
			}
		}
		if !srvExists {
			return fmt.Errorf("%w: 所属主机不存在", ErrNotFound)
		}

		cur := NormalizeNewAPISettings(sec.NewAPISettings)
		existingIdx := -1
		for i := range cur.Instances {
			if in.ID != "" && cur.Instances[i].ID == in.ID {
				existingIdx = i
				break
			}
		}

		var target NewAPIInstance
		if existingIdx >= 0 {
			target = cloneNewAPIInstance(cur.Instances[existingIdx])
		} else {
			if len(cur.Instances) >= 100 {
				return fmt.Errorf("%w: 纳管 NewAPI 实例数量已达上限 (100)", ErrInvalidInput)
			}
			target = NewAPIInstance{
				ID:        "newapi-" + uuid.NewString()[:8],
				Enabled:   true,
				CreatedAt: now,
			}
		}

		target.Name = in.Name
		target.ServerID = in.ServerID
		if in.Enabled != nil {
			target.Enabled = *in.Enabled
		}
		target.ContainerID = in.ContainerID
		target.ContainerName = in.ContainerName
		target.ContainerImage = in.ContainerImage
		if in.ContainerPort > 0 && in.ContainerPort <= 65535 {
			target.ContainerPort = in.ContainerPort
		} else if target.ContainerPort <= 0 {
			target.ContainerPort = 3000
		}
		target.LoopbackURL = in.LoopbackURL
		target.SiteURL = in.SiteURL
		target.CheckHomepage = in.CheckHomepage
		target.SkipTLSVerify = in.SkipTLSVerify
		target.CustomUserAgent = strings.TrimSpace(in.CustomUserAgent)
		target.ReverseProxyType = in.ReverseProxyType
		target.AccessLogPath = strings.TrimSpace(in.AccessLogPath)
		if len(in.SensitivePorts) > 0 {
			target.SensitivePorts = sanitizeNewAPIPortList(in.SensitivePorts)
		} else if existingIdx < 0 {
			ports := DefaultNewAPISensitivePorts()
			if !slices.Contains(ports, target.ContainerPort) {
				ports = append([]int{target.ContainerPort}, ports...)
			}
			target.SensitivePorts = ports
		}
		target.TrustedIPs = validatedTrusted
		target.CCIgnorePaths = SanitizeURLPathPrefixList(in.CCIgnorePaths)
		target.AdminAPIEndpoint = in.AdminAPIEndpoint
		if in.AdminUserID > 0 {
			target.AdminUserID = in.AdminUserID
		} else if target.AdminUserID <= 0 {
			target.AdminUserID = 1
		}
		if existingIdx < 0 {
			target.AutoDiscovered = in.AutoDiscovered
		}
		target.Notes = strings.TrimSpace(in.Notes)
		target.UpdatedAt = now

		if in.ClearCustomHeaders {
			target.CustomHeaders = nil
		} else if len(in.CustomHeaders) > 0 {
			target.CustomHeaders = make(map[string]string, len(in.CustomHeaders))
			for k, v := range in.CustomHeaders {
				if strings.TrimSpace(k) != "" && strings.TrimSpace(v) != "" {
					target.CustomHeaders[strings.TrimSpace(k)] = strings.TrimSpace(v)
				}
			}
		}
		if in.ClearHTTPProxy {
			target.HTTPProxyURL = ""
		} else if in.HTTPProxyURL != nil {
			trimmed := strings.TrimSpace(*in.HTTPProxyURL)
			if trimmed != "" {
				if pErr := validateProxyURL(trimmed); pErr != nil {
					return pErr
				}
				target.HTTPProxyURL = trimmed
			}
		}
		if in.ClearAdminToken {
			target.AdminToken = ""
		} else if in.AdminToken != nil {
			trimmed := strings.TrimSpace(*in.AdminToken)
			if trimmed != "" {
				target.AdminToken = trimmed
			}
		}

		target = normalizeNewAPIInstance(target)
		if existingIdx >= 0 {
			cur.Instances[existingIdx] = target
		} else {
			cur.Instances = append(cur.Instances, target)
		}

		if target.ContainerName != "" {
			discoveryKey = NewAPIDiscoveryKey(target.ServerID, target.ContainerName)
			cur.IgnoredDiscoveries = slices.DeleteFunc(cur.IgnoredDiscoveries, func(k string) bool {
				return strings.EqualFold(k, discoveryKey)
			})
		}

		sec.NewAPISettings = NormalizeNewAPISettings(cur)
		saved = cloneNewAPIInstance(target)
		outView = sec.NewAPISettings.ToView()
		return nil
	})
	if err != nil {
		return NewAPIInstanceView{}, NewAPISettingsView{}, err
	}

	// Remove matching pending discovery candidate immediately from runtime state.
	if discoveryKey != "" {
		s.rtMu.Lock()
		if s.newapiRT != nil && len(s.newapiRT.Discoveries) > 0 {
			before := len(s.newapiRT.Discoveries)
			s.newapiRT.Discoveries = slices.DeleteFunc(s.newapiRT.Discoveries, func(d NewAPIDiscoveredCandidate) bool {
				return strings.EqualFold(d.Key, discoveryKey)
			})
			if len(s.newapiRT.Discoveries) != before {
				s.dirtyNewAPI = true
			}
		}
		s.rtMu.Unlock()
		s.triggerFlush()
	}

	s.RecordAudit("newapi.instance.upsert", saved.Name,
		fmt.Sprintf("保存 NewAPI 监控实例 (%s · 容器=%s · 站点=%s)", saved.ID, saved.ContainerName, saved.SiteURL),
		clientIP, true)
	return saved.ToView(), outView, nil
}

// DeleteNewAPIInstance removes a monitored NewAPI instance and cleans up its runtime state and active alerts.
func (s *Store) DeleteNewAPIInstance(id, clientIP string) (NewAPISettingsView, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return NewAPISettingsView{}, ErrInvalidInput
	}
	var deletedName string
	var outView NewAPISettingsView
	err := s.mutateSecrets(func(sec *SecretsState) error {
		cur := NormalizeNewAPISettings(sec.NewAPISettings)
		for i, inst := range cur.Instances {
			if inst.ID == id {
				deletedName = inst.Name
				cur.Instances = slices.Delete(cur.Instances, i, i+1)
				sec.NewAPISettings = NormalizeNewAPISettings(cur)
				outView = sec.NewAPISettings.ToView()
				return nil
			}
		}
		return ErrNotFound
	})
	if err != nil {
		return NewAPISettingsView{}, err
	}

	now := time.Now().UTC()
	alertPrefix := "newapi|" + id + "|"
	s.rtMu.Lock()
	if s.newapiRT != nil {
		delete(s.newapiRT.Snapshots, id)
		delete(s.newapiRT.HistoryByInstance, id)
		delete(s.newapiRT.LogCursors, id)
		s.newapiRT.Events = slices.DeleteFunc(s.newapiRT.Events, func(ev NewAPISecurityEvent) bool {
			return ev.InstanceID == id
		})
		s.dirtyNewAPI = true
	}
	if s.monitorRT != nil {
		changed := false
		for i := range s.monitorRT.Alerts {
			al := &s.monitorRT.Alerts[i]
			if strings.HasPrefix(al.DedupKey, alertPrefix) && al.Status != AlertStatusResolved {
				al.Status = AlertStatusResolved
				al.ResolvedAt = &now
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

	s.RecordAudit("newapi.instance.delete", deletedName, fmt.Sprintf("移除 NewAPI 监控实例 (%s)", id), clientIP, true)
	return outView, nil
}

// NewAPIDiscoveryKey builds a stable normalized key identifying a host+container discovery candidate.
func NewAPIDiscoveryKey(serverID, containerName string) string {
	return strings.TrimSpace(serverID) + "|" + strings.ToLower(strings.TrimSpace(containerName))
}

// IgnoreNewAPIDiscovery suppresses a discovered candidate from prompting again.
func (s *Store) IgnoreNewAPIDiscovery(key, clientIP string) error {
	key = strings.TrimSpace(key)
	if key == "" {
		return ErrInvalidInput
	}
	err := s.mutateSecrets(func(sec *SecretsState) error {
		cur := NormalizeNewAPISettings(sec.NewAPISettings)
		if !slices.ContainsFunc(cur.IgnoredDiscoveries, func(k string) bool { return strings.EqualFold(k, key) }) {
			cur.IgnoredDiscoveries = append(cur.IgnoredDiscoveries, key)
		}
		sec.NewAPISettings = NormalizeNewAPISettings(cur)
		return nil
	})
	if err != nil {
		return err
	}
	s.rtMu.Lock()
	if s.newapiRT != nil {
		before := len(s.newapiRT.Discoveries)
		s.newapiRT.Discoveries = slices.DeleteFunc(s.newapiRT.Discoveries, func(d NewAPIDiscoveredCandidate) bool {
			return strings.EqualFold(d.Key, key)
		})
		if len(s.newapiRT.Discoveries) != before {
			s.dirtyNewAPI = true
		}
	}
	s.rtMu.Unlock()
	s.triggerFlush()
	s.RecordAudit("newapi.discovery.ignore", key, "忽略自动发现的 NewAPI 候选服务", clientIP, true)
	return nil
}

// RestoreIgnoredNewAPIDiscoveries clears ignored discovery keys so previously ignored containers can be detected again.
func (s *Store) RestoreIgnoredNewAPIDiscoveries(clientIP string) error {
	err := s.mutateSecrets(func(sec *SecretsState) error {
		cur := NormalizeNewAPISettings(sec.NewAPISettings)
		cur.IgnoredDiscoveries = []string{}
		sec.NewAPISettings = NormalizeNewAPISettings(cur)
		return nil
	})
	if err != nil {
		return err
	}
	s.RecordAudit("newapi.discovery.restore", "newapi-monitor", "重置已忽略的 NewAPI 发现列表", clientIP, true)
	return nil
}

// AddNewAPITrustedIP appends a validated IP/CIDR entry to global or per-instance trusted whitelist.
func (s *Store) AddNewAPITrustedIP(rawIP, instanceID, clientIP string) (NewAPISettingsView, error) {
	canon, err := ValidateTrustedIPEntry(rawIP)
	if err != nil {
		return NewAPISettingsView{}, err
	}
	instanceID = strings.TrimSpace(instanceID)
	var outView NewAPISettingsView
	err = s.mutateSecrets(func(sec *SecretsState) error {
		cur := NormalizeNewAPISettings(sec.NewAPISettings)
		if instanceID == "" {
			if !slices.Contains(cur.TrustedIPs, canon) {
				cur.TrustedIPs = append(cur.TrustedIPs, canon)
			}
		} else {
			found := false
			for i := range cur.Instances {
				if cur.Instances[i].ID == instanceID {
					found = true
					if !slices.Contains(cur.Instances[i].TrustedIPs, canon) {
						cur.Instances[i].TrustedIPs = append(cur.Instances[i].TrustedIPs, canon)
					}
					break
				}
			}
			if !found {
				return ErrNotFound
			}
		}
		sec.NewAPISettings = NormalizeNewAPISettings(cur)
		outView = sec.NewAPISettings.ToView()
		return nil
	})
	if err != nil {
		return NewAPISettingsView{}, err
	}
	scope := "全局"
	if instanceID != "" {
		scope = "实例 " + instanceID
	}
	s.RecordAudit("newapi.whitelist.add", canon, fmt.Sprintf("将 %s 加入 NewAPI 可信白名单 (%s)", canon, scope), clientIP, true)
	return outView, nil
}

// GetNewAPIRuntimeState returns a deep copy of the NewAPI runtime state.
func (s *Store) GetNewAPIRuntimeState() *NewAPIRuntimeState {
	s.rtMu.RLock()
	defer s.rtMu.RUnlock()
	if s.newapiRT == nil {
		return DefaultNewAPIRuntimeState()
	}
	return cloneNewAPIRuntimeState(s.newapiRT)
}

// GetNewAPILogCursor returns the persisted incremental log cursor for an instance.
func (s *Store) GetNewAPILogCursor(instanceID string) NewAPILogCursor {
	s.rtMu.RLock()
	defer s.rtMu.RUnlock()
	if s.newapiRT == nil || s.newapiRT.LogCursors == nil {
		return NewAPILogCursor{}
	}
	cur := s.newapiRT.LogCursors[instanceID]
	if cur.LastAdminPollAt != nil {
		t := *cur.LastAdminPollAt
		cur.LastAdminPollAt = &t
	}
	return cur
}

// SetNewAPIDiscoveries replaces the current list of unmonitored discovered candidates (filtering out
// already-monitored and explicitly ignored entries).
func (s *Store) SetNewAPIDiscoveries(candidates []NewAPIDiscoveredCandidate, scanErr string) {
	cfg, _ := s.GetNewAPISettings()
	monitoredKeys := make(map[string]bool, len(cfg.Instances))
	for _, inst := range cfg.Instances {
		if inst.ContainerName != "" {
			monitoredKeys[strings.ToLower(NewAPIDiscoveryKey(inst.ServerID, inst.ContainerName))] = true
		}
	}
	ignoredKeys := make(map[string]bool, len(cfg.IgnoredDiscoveries))
	for _, k := range cfg.IgnoredDiscoveries {
		ignoredKeys[strings.ToLower(strings.TrimSpace(k))] = true
	}

	filtered := make([]NewAPIDiscoveredCandidate, 0, len(candidates))
	seen := make(map[string]bool, len(candidates))
	for _, c := range candidates {
		if c.Key == "" {
			c.Key = NewAPIDiscoveryKey(c.ServerID, c.ContainerName)
		}
		lk := strings.ToLower(c.Key)
		if seen[lk] || monitoredKeys[lk] || ignoredKeys[lk] {
			continue
		}
		seen[lk] = true
		filtered = append(filtered, cloneNewAPIDiscovery(c))
	}
	sort.Slice(filtered, func(i, j int) bool {
		if filtered[i].ServerName != filtered[j].ServerName {
			return filtered[i].ServerName < filtered[j].ServerName
		}
		return filtered[i].ContainerName < filtered[j].ContainerName
	})

	now := time.Now().UTC()
	s.rtMu.Lock()
	if s.newapiRT == nil {
		s.newapiRT = DefaultNewAPIRuntimeState()
	}
	ensureNewAPIRuntimeDefaults(s.newapiRT)
	s.newapiRT.Discoveries = filtered
	s.newapiRT.LastDiscoveryAt = &now
	s.newapiRT.LastDiscoveryError = strings.TrimSpace(scanErr)
	s.dirtyNewAPI = true
	s.rtMu.Unlock()
	s.triggerFlush()
}

// RecordNewAPIInspection persists a newly collected instance snapshot, time-series sample, incremental cursor,
// reconciles NewAPI security events, and bi-directionally synchronizes alerts into AlertCenter (MonitorRuntimeState).
func (s *Store) RecordNewAPIInspection(
	snap *NewAPIInstanceSnapshot,
	sample NewAPISamplePoint,
	cursor NewAPILogCursor,
	incomingEvents []NewAPISecurityEvent,
	statefulResolveKinds map[string]bool,
) (triggered []MonitorAlert, resolved []MonitorAlert, err error) {
	if snap == nil || snap.InstanceID == "" {
		return nil, nil, ErrInvalidInput
	}
	cfg, cfgErr := s.GetNewAPISettings()
	if cfgErr != nil {
		return nil, nil, cfgErr
	}
	monSettings, _, _ := s.GetMonitorPolicy()
	maxAlerts := monSettings.MaxAlertRecords
	if maxAlerts < 50 {
		maxAlerts = 500
	}

	now := snap.CollectedAt
	if now.IsZero() {
		now = time.Now().UTC()
	}

	s.rtMu.Lock()
	if s.newapiRT == nil {
		s.newapiRT = DefaultNewAPIRuntimeState()
	}
	ensureNewAPIRuntimeDefaults(s.newapiRT)
	if s.monitorRT == nil {
		s.monitorRT = DefaultMonitorRuntimeState()
	}
	ensureMonitorRuntimeDefaults(s.monitorRT)

	// 1. Update cursor & time-series history
	s.newapiRT.LogCursors[snap.InstanceID] = cursor
	hist := append(s.newapiRT.HistoryByInstance[snap.InstanceID], sample)
	if len(hist) > cfg.RetentionPoints {
		hist = slices.Clone(hist[len(hist)-cfg.RetentionPoints:])
	}
	s.newapiRT.HistoryByInstance[snap.InstanceID] = hist

	// 2. Reconcile security events for this instance
	geoFn := s.getIPGeoResolver()
	if geoFn != nil && len(snap.TopAttackers) > 0 {
		for i := range snap.TopAttackers {
			if info, ok := geoFn(snap.TopAttackers[i].IP); ok {
				cp := info
				snap.TopAttackers[i].Geo = &cp
			}
		}
	}
	incomingByDedup := make(map[string]NewAPISecurityEvent, len(incomingEvents))
	for i := range incomingEvents {
		if incomingEvents[i].DedupKey == "" {
			incomingEvents[i].DedupKey = fmt.Sprintf("newapi|%s|%s", snap.InstanceID, incomingEvents[i].RuleKind)
		}
		if geoFn != nil && len(incomingEvents[i].SourceIPs) > 0 {
			incomingEvents[i].IPGeos = resolveIPGeoMapWithFn(geoFn, incomingEvents[i].SourceIPs)
		}
		incomingByDedup[incomingEvents[i].DedupKey] = incomingEvents[i]
	}

	for _, ev := range incomingEvents {
		if ev.DedupKey == "" {
			ev.DedupKey = fmt.Sprintf("newapi|%s|%s", snap.InstanceID, ev.RuleKind)
		}
		if ev.ID == "" {
			ev.ID = "naev-" + uuid.NewString()[:8]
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

		matched := false
		for i := range s.newapiRT.Events {
			ex := &s.newapiRT.Events[i]
			if ex.DedupKey == ev.DedupKey && ex.Status != AlertStatusResolved {
				matched = true
				prevSev := ex.Severity
				ex.LastSeenAt = now
				ex.HitCount += max(1, ev.HitCount)
				ex.Title = ev.Title
				ex.Summary = ev.Summary
				ex.MetricText = ev.MetricText
				ex.ThresholdText = ev.ThresholdText
				ex.SourceIPs = mergeUniqueStringsCapped(ex.SourceIPs, ev.SourceIPs, 30)
				if geoFn != nil && len(ex.SourceIPs) > 0 {
					ex.IPGeos = resolveIPGeoMapWithFn(geoFn, ex.SourceIPs)
				}
				ex.TargetPaths = mergeUniqueStringsCapped(ex.TargetPaths, ev.TargetPaths, 20)
				ex.TargetPorts = mergeUniqueInts(ex.TargetPorts, ev.TargetPorts, 20)
				ex.EvidenceSamples = mergeUniqueStringsCapped(ex.EvidenceSamples, ev.EvidenceSamples, 8)
				if severityRank(ev.Severity) > severityRank(ex.Severity) {
					ex.Severity = ev.Severity
				}
				if prevSev != SeverityCritical && ex.Severity == SeverityCritical {
					al := newAPISecurityEventToMonitorAlert(*ex, snap.ServerHost)
					triggered = append(triggered, al)
				}
				break
			}
		}
		if !matched {
			s.newapiRT.Events = append([]NewAPISecurityEvent{cloneNewAPISecurityEvent(ev)}, s.newapiRT.Events...)
			al := newAPISecurityEventToMonitorAlert(ev, snap.ServerHost)
			triggered = append(triggered, al)
		}
	}

	// Auto-resolve state-based rules (container health, website availability, TLS, public port exposure) that recovered.
	for i := range s.newapiRT.Events {
		ev := &s.newapiRT.Events[i]
		if ev.InstanceID != snap.InstanceID || ev.Status == AlertStatusResolved {
			continue
		}
		if !statefulResolveKinds[ev.RuleKind] {
			continue
		}
		if _, stillActive := incomingByDedup[ev.DedupKey]; stillActive {
			continue
		}
		ev.Status = AlertStatusResolved
		ev.ResolvedAt = &now
		ev.LastSeenAt = now
		resolved = append(resolved, newAPISecurityEventToMonitorAlert(*ev, snap.ServerHost))
	}

	// Trim events to MaxEvents (keep active events first)
	if len(s.newapiRT.Events) > cfg.MaxEvents {
		trimmed := make([]NewAPISecurityEvent, 0, cfg.MaxEvents)
		for _, ev := range s.newapiRT.Events {
			if ev.Status != AlertStatusResolved && len(trimmed) < cfg.MaxEvents {
				trimmed = append(trimmed, ev)
			}
		}
		for _, ev := range s.newapiRT.Events {
			if ev.Status == AlertStatusResolved && len(trimmed) < cfg.MaxEvents {
				trimmed = append(trimmed, ev)
			}
		}
		s.newapiRT.Events = trimmed
	}

	// Recompute active event count on snapshot
	activeCnt := 0
	for _, ev := range s.newapiRT.Events {
		if ev.InstanceID == snap.InstanceID && ev.Status != AlertStatusResolved {
			activeCnt++
		}
	}
	snap.ActiveEventCount = activeCnt
	s.newapiRT.Snapshots[snap.InstanceID] = cloneNewAPISnapshot(snap)
	s.dirtyNewAPI = true

	// 3. Synchronize with unified AlertCenter (monitorRT.Alerts) if enabled
	if cfg.SyncToAlertCenter {
		monChanged := false
		for _, ev := range incomingEvents {
			if ev.DedupKey == "" {
				ev.DedupKey = fmt.Sprintf("newapi|%s|%s", snap.InstanceID, ev.RuleKind)
			}
			al := newAPISecurityEventToMonitorAlert(ev, snap.ServerHost)
			found := false
			for i := range s.monitorRT.Alerts {
				ex := &s.monitorRT.Alerts[i]
				if ex.DedupKey == al.DedupKey && ex.Status != AlertStatusResolved {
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
					if severityRank(al.Severity) > severityRank(ex.Severity) {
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

		alertPrefix := "newapi|" + snap.InstanceID + "|"
		for i := range s.monitorRT.Alerts {
			al := &s.monitorRT.Alerts[i]
			if !strings.HasPrefix(al.DedupKey, alertPrefix) || al.Status == AlertStatusResolved {
				continue
			}
			if !statefulResolveKinds[al.RuleKind] {
				continue
			}
			if _, stillActive := incomingByDedup[al.DedupKey]; stillActive {
				continue
			}
			al.Status = AlertStatusResolved
			al.ResolvedAt = &now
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

	s.rtMu.Unlock()
	s.triggerFlush()
	return triggered, resolved, nil
}

// UpdateNewAPIEventStatus acknowledges or resolves a NewAPI security event and mirrors status to AlertCenter.
func (s *Store) UpdateNewAPIEventStatus(eventID string, status AlertStatus, clientIP string) error {
	eventID = strings.TrimSpace(eventID)
	if eventID == "" {
		return ErrInvalidInput
	}
	now := time.Now().UTC()
	var dedupKey string
	var instanceID string
	var title string
	found := false

	s.rtMu.Lock()
	if s.newapiRT != nil {
		for i := range s.newapiRT.Events {
			ev := &s.newapiRT.Events[i]
			if ev.ID == eventID {
				found = true
				dedupKey = ev.DedupKey
				instanceID = ev.InstanceID
				title = ev.Title
				ev.Status = status
				if status == AlertStatusAcknowledged {
					ev.AcknowledgedAt = &now
				} else if status == AlertStatusResolved {
					ev.ResolvedAt = &now
				}
				s.dirtyNewAPI = true
				break
			}
		}
		if found && instanceID != "" {
			if snap := s.newapiRT.Snapshots[instanceID]; snap != nil {
				cnt := 0
				for _, ev := range s.newapiRT.Events {
					if ev.InstanceID == instanceID && ev.Status != AlertStatusResolved {
						cnt++
					}
				}
				snap.ActiveEventCount = cnt
			}
		}
	}
	if found && dedupKey != "" && s.monitorRT != nil {
		for i := range s.monitorRT.Alerts {
			al := &s.monitorRT.Alerts[i]
			if al.DedupKey == dedupKey && al.Status != AlertStatusResolved {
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
	s.RecordAudit("newapi.event."+string(status), title, fmt.Sprintf("更新 NewAPI 安全事件状态为 %s (%s)", status, eventID), clientIP, true)
	return nil
}

// ClearResolvedNewAPIEvents removes resolved historical events (all or for one instance).
func (s *Store) ClearResolvedNewAPIEvents(instanceID, clientIP string) int {
	instanceID = strings.TrimSpace(instanceID)
	removed := 0
	s.rtMu.Lock()
	if s.newapiRT != nil && len(s.newapiRT.Events) > 0 {
		kept := make([]NewAPISecurityEvent, 0, len(s.newapiRT.Events))
		for _, ev := range s.newapiRT.Events {
			if ev.Status == AlertStatusResolved && (instanceID == "" || ev.InstanceID == instanceID) {
				removed++
				continue
			}
			kept = append(kept, ev)
		}
		if removed > 0 {
			s.newapiRT.Events = kept
			s.dirtyNewAPI = true
		}
	}
	s.rtMu.Unlock()
	if removed > 0 {
		s.triggerFlush()
		s.RecordAudit("newapi.events.clear_resolved", "newapi-monitor", fmt.Sprintf("清理 %d 条已解决的 NewAPI 安全事件", removed), clientIP, true)
	}
	return removed
}

// CountNewAPIBadge returns counts of active firing NewAPI security events and unmonitored discoveries for UI badges.
func (s *Store) CountNewAPIBadge() (activeAlerts int, undiscovered int) {
	s.rtMu.RLock()
	defer s.rtMu.RUnlock()
	if s.newapiRT == nil {
		return 0, 0
	}
	for _, ev := range s.newapiRT.Events {
		if ev.Status == AlertStatusFiring {
			activeAlerts++
		}
	}
	undiscovered = len(s.newapiRT.Discoveries)
	return activeAlerts, undiscovered
}

// GetLatestHostCPUPercent returns the latest known host CPU usage from monitor_runtime.json without SSH.
func (s *Store) GetLatestHostCPUPercent(serverID string) (float64, bool) {
	s.rtMu.RLock()
	defer s.rtMu.RUnlock()
	if s.monitorRT == nil || s.monitorRT.LatestSnapshots == nil {
		return 0, false
	}
	snap := s.monitorRT.LatestSnapshots[serverID]
	if snap == nil || !snap.Reachable {
		return 0, false
	}
	if time.Since(snap.CollectedAt) > 15*time.Minute {
		return 0, false
	}
	return snap.CPUPercent, true
}

// GetLatestMonitorSnapshots returns cloned snapshots from monitor_runtime.json for zero-overhead passive discovery.
func (s *Store) GetLatestMonitorSnapshots() map[string]*ServerMonitorSnapshot {
	s.rtMu.RLock()
	defer s.rtMu.RUnlock()
	if s.monitorRT == nil || len(s.monitorRT.LatestSnapshots) == 0 {
		return map[string]*ServerMonitorSnapshot{}
	}
	out := make(map[string]*ServerMonitorSnapshot, len(s.monitorRT.LatestSnapshots))
	for k, v := range s.monitorRT.LatestSnapshots {
		out[k] = cloneSnapshot(v)
	}
	return out
}

func newAPISecurityEventToMonitorAlert(ev NewAPISecurityEvent, host string) MonitorAlert {
	detailParts := []string{ev.Summary}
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
	return MonitorAlert{
		ID:            "al-" + uuid.NewString()[:8],
		DedupKey:      ev.DedupKey,
		ServerID:      ev.ServerID,
		ServerName:    ev.ServerName,
		Host:          host,
		RuleKind:      ev.RuleKind,
		RuleName:      ev.RuleName,
		Severity:      ev.Severity,
		Status:        ev.Status,
		Title:         fmt.Sprintf("[NewAPI·%s] %s", ev.InstanceName, ev.Title),
		Detail:        strings.Join(detailParts, " | "),
		MetricText:    ev.MetricText,
		ThresholdText: ev.ThresholdText,
		Occurrences:    max(1, ev.HitCount),
		IPGeos:         CloneIPGeos(ev.IPGeos),
		TriggeredAt:    first,
		LastSeenAt:    now,
		AcknowledgedAt: ev.AcknowledgedAt,
		ResolvedAt:     ev.ResolvedAt,
	}
}

// mirrorAlertStatusToNewAPILocked synchronizes an AlertCenter ack/resolve action back to NewAPI events.
// Caller must hold s.rtMu.Lock().
func (s *Store) mirrorAlertStatusToNewAPILocked(dedupKey string, status AlertStatus, now time.Time) {
	if s.newapiRT == nil || !strings.HasPrefix(dedupKey, "newapi|") {
		return
	}
	touchedInstances := make(map[string]bool)
	changed := false
	for i := range s.newapiRT.Events {
		ev := &s.newapiRT.Events[i]
		if ev.DedupKey == dedupKey && ev.Status != AlertStatusResolved {
			ev.Status = status
			if status == AlertStatusAcknowledged {
				t := now
				ev.AcknowledgedAt = &t
			} else if status == AlertStatusResolved {
				t := now
				ev.ResolvedAt = &t
			}
			touchedInstances[ev.InstanceID] = true
			changed = true
		}
	}
	if changed {
		for instID := range touchedInstances {
			if snap := s.newapiRT.Snapshots[instID]; snap != nil {
				cnt := 0
				for _, ev := range s.newapiRT.Events {
					if ev.InstanceID == instID && ev.Status != AlertStatusResolved {
						cnt++
					}
				}
				snap.ActiveEventCount = cnt
			}
		}
		s.dirtyNewAPI = true
	}
}

func severityRank(s AlertSeverity) int {
	switch s {
	case SeverityCritical:
		return 3
	case SeverityWarning:
		return 2
	default:
		return 1
	}
}

func mergeUniqueStringsCapped(existing, incoming []string, capLimit int) []string {
	seen := make(map[string]bool, len(existing)+len(incoming))
	out := make([]string, 0, len(existing)+len(incoming))
	for _, s := range existing {
		if s = strings.TrimSpace(s); s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	for _, s := range incoming {
		if s = strings.TrimSpace(s); s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	if capLimit > 0 && len(out) > capLimit {
		out = slices.Clone(out[len(out)-capLimit:])
	}
	return out
}

func mergeUniqueInts(existing, incoming []int, capLimit int) []int {
	seen := make(map[int]bool, len(existing)+len(incoming))
	out := make([]int, 0, len(existing)+len(incoming))
	for _, v := range existing {
		if v > 0 && !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	for _, v := range incoming {
		if v > 0 && !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	if capLimit > 0 && len(out) > capLimit {
		out = slices.Clone(out[len(out)-capLimit:])
	}
	return out
}
