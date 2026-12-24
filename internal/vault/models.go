package vault

import (
	"slices"
	"strings"
	"time"
)

// AuthType defines how an SSH server authenticates.
type AuthType string

const (
	AuthPassword   AuthType = "password"
	AuthPrivateKey AuthType = "private_key"
	AuthCredential AuthType = "credential" // References a reusable item in VaultState.Credentials
)

// HostKeyPolicy controls SSH host key verification behavior.
type HostKeyPolicy string

const (
	HostKeyAskNew HostKeyPolicy = "ask_new" // Prompt user on unknown or changed host key (strict interactive)
	HostKeyTOFU   HostKeyPolicy = "tofu"    // Trust On First Use automatically, block if fingerprint changes
)

// VaultStatus represents the lifecycle state of the encrypted vault.
type VaultStatus string

const (
	StatusUninitialized VaultStatus = "uninitialized"
	StatusLocked        VaultStatus = "locked"
	StatusUnlocked      VaultStatus = "unlocked"
)

// ServerConfig stores complete connection and metadata for a managed SSH server.
// Every field resides strictly inside the encrypted VaultState payload.
type ServerConfig struct {
	ID                        string     `json:"id"`
	Name                      string     `json:"name"`
	Group                     string     `json:"group"`
	Tags                      []string   `json:"tags"`
	Host                      string     `json:"host"`
	Port                      int        `json:"port"`
	Username                  string     `json:"username"`
	AuthType                  AuthType   `json:"auth_type"`
	Password                  string     `json:"password,omitempty"`
	PrivateKey                string     `json:"private_key,omitempty"`
	Passphrase                string     `json:"passphrase,omitempty"`
	CredentialID              string     `json:"credential_id,omitempty"`
	JumpServerID              string     `json:"jump_server_id,omitempty"`       // Legacy/primary SSH Bastion / ProxyJump server ID (synced with JumpServerIDs[0])
	JumpServerIDs             []string   `json:"jump_server_ids,omitempty"`      // Ordered candidate SSH jump host IDs for automatic failover
	JumpFallbackDirect        bool       `json:"jump_fallback_direct,omitempty"` // Allow fallback to direct connection when all jump hosts fail
	DefaultPath               string     `json:"default_path,omitempty"`         // Default initial SFTP / shell directory
	Notes                     string     `json:"notes,omitempty"`
	Pinned                    bool       `json:"pinned"`
	KeepAliveSec              int        `json:"keep_alive_sec"`
	MonitorDisabled           bool       `json:"monitor_disabled,omitempty"`
	CustomIntervalSec         int        `json:"custom_interval_sec,omitempty"`
	WatchedServices           []string   `json:"watched_services,omitempty"`
	WatchedPorts              []int      `json:"watched_ports,omitempty"`
	IgnoredPortDriftProcesses []string   `json:"ignored_port_drift_processes,omitempty"`
	IgnoredPortDriftPorts     []string   `json:"ignored_port_drift_ports,omitempty"`
	LastConnectedAt           *time.Time `json:"last_connected_at,omitempty"`
	LastLatencyMs             int64      `json:"last_latency_ms,omitempty"`
	LastOSInfo                string     `json:"last_os_info,omitempty"`
	CreatedAt                 time.Time  `json:"created_at"`
	UpdatedAt                 time.Time  `json:"updated_at"`
}

// ServerView is a redacted representation returned to list views so raw secrets
// are never unnecessarily transmitted over HTTP JSON responses unless explicitly needed internally.
type ServerView struct {
	ID                        string     `json:"id"`
	Name                      string     `json:"name"`
	Group                     string     `json:"group"`
	Tags                      []string   `json:"tags"`
	Host                      string     `json:"host"`
	Port                      int        `json:"port"`
	Username                  string     `json:"username"`
	AuthType                  AuthType   `json:"auth_type"`
	HasPassword               bool       `json:"has_password"`
	HasPrivateKey             bool       `json:"has_private_key"`
	HasPassphrase             bool       `json:"has_passphrase"`
	CredentialID              string     `json:"credential_id,omitempty"`
	JumpServerID              string     `json:"jump_server_id,omitempty"`
	JumpServerIDs             []string   `json:"jump_server_ids"`
	JumpFallbackDirect        bool       `json:"jump_fallback_direct"`
	DefaultPath               string     `json:"default_path,omitempty"`
	Notes                     string     `json:"notes,omitempty"`
	Pinned                    bool       `json:"pinned"`
	KeepAliveSec              int        `json:"keep_alive_sec"`
	MonitorEnabled            bool       `json:"monitor_enabled"`
	CustomIntervalSec         int        `json:"custom_interval_sec,omitempty"`
	WatchedServices           []string   `json:"watched_services"`
	WatchedPorts              []int      `json:"watched_ports"`
	IgnoredPortDriftProcesses []string   `json:"ignored_port_drift_processes"`
	IgnoredPortDriftPorts     []string   `json:"ignored_port_drift_ports"`
	LastConnectedAt           *time.Time `json:"last_connected_at,omitempty"`
	LastLatencyMs             int64      `json:"last_latency_ms,omitempty"`
	LastOSInfo                string     `json:"last_os_info,omitempty"`
	CreatedAt                 time.Time  `json:"created_at"`
	UpdatedAt                 time.Time  `json:"updated_at"`
}

// EffectiveJumpServerIDs returns the deduplicated, ordered list of jump server IDs,
// automatically falling back to the legacy JumpServerID field if JumpServerIDs is empty.
func (s ServerConfig) EffectiveJumpServerIDs() []string {
	raw := s.JumpServerIDs
	if len(raw) == 0 && strings.TrimSpace(s.JumpServerID) != "" {
		raw = []string{s.JumpServerID}
	}
	out := make([]string, 0, len(raw))
	for _, id := range raw {
		trimmed := strings.TrimSpace(id)
		if trimmed != "" && trimmed != s.ID && !slices.Contains(out, trimmed) {
			out = append(out, trimmed)
		}
	}
	return out
}

func (s ServerConfig) ToView() ServerView {
	tags := s.Tags
	if tags == nil {
		tags = []string{}
	}
	watchedSvcs := s.WatchedServices
	if watchedSvcs == nil {
		watchedSvcs = []string{}
	}
	watchedPorts := s.WatchedPorts
	if watchedPorts == nil {
		watchedPorts = []int{}
	}
	ignoredProcs := slices.Clone(s.IgnoredPortDriftProcesses)
	if ignoredProcs == nil {
		ignoredProcs = []string{}
	}
	ignoredPorts := slices.Clone(s.IgnoredPortDriftPorts)
	if ignoredPorts == nil {
		ignoredPorts = []string{}
	}
	jumpIDs := s.EffectiveJumpServerIDs()
	primaryJump := ""
	if len(jumpIDs) > 0 {
		primaryJump = jumpIDs[0]
	}
	return ServerView{
		ID:                        s.ID,
		Name:                      s.Name,
		Group:                     s.Group,
		Tags:                      tags,
		Host:                      s.Host,
		Port:                      s.Port,
		Username:                  s.Username,
		AuthType:                  s.AuthType,
		HasPassword:               s.Password != "",
		HasPrivateKey:             s.PrivateKey != "",
		HasPassphrase:             s.Passphrase != "",
		CredentialID:              s.CredentialID,
		JumpServerID:              primaryJump,
		JumpServerIDs:             jumpIDs,
		JumpFallbackDirect:        s.JumpFallbackDirect && len(jumpIDs) > 0,
		DefaultPath:               s.DefaultPath,
		Notes:                     s.Notes,
		Pinned:                    s.Pinned,
		KeepAliveSec:              s.KeepAliveSec,
		MonitorEnabled:            !s.MonitorDisabled,
		CustomIntervalSec:         s.CustomIntervalSec,
		WatchedServices:           watchedSvcs,
		WatchedPorts:              watchedPorts,
		IgnoredPortDriftProcesses: ignoredProcs,
		IgnoredPortDriftPorts:     ignoredPorts,
		LastConnectedAt:           s.LastConnectedAt,
		LastLatencyMs:             s.LastLatencyMs,
		LastOSInfo:                s.LastOSInfo,
		CreatedAt:                 s.CreatedAt,
		UpdatedAt:                 s.UpdatedAt,
	}
}

// Credential stores a reusable SSH identity (password or SSH key pair) inside the encrypted keychain.
type Credential struct {
	ID           string    `json:"id"`
	Name         string    `json:"name"`
	Kind         AuthType  `json:"kind"` // "password" or "private_key"
	UsernameHint string    `json:"username_hint,omitempty"`
	Password     string    `json:"password,omitempty"`
	PrivateKey   string    `json:"private_key,omitempty"`
	Passphrase   string    `json:"passphrase,omitempty"`
	PublicKey    string    `json:"public_key,omitempty"`
	Fingerprint  string    `json:"fingerprint,omitempty"`
	KeyAlgorithm string    `json:"key_algorithm,omitempty"`
	Notes        string    `json:"notes,omitempty"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
}

// CredentialView omits raw secret material when listing keychain entries.
type CredentialView struct {
	ID            string    `json:"id"`
	Name          string    `json:"name"`
	Kind          AuthType  `json:"kind"`
	UsernameHint  string    `json:"username_hint,omitempty"`
	HasPassword   bool      `json:"has_password"`
	HasPrivateKey bool      `json:"has_private_key"`
	HasPassphrase bool      `json:"has_passphrase"`
	PublicKey     string    `json:"public_key,omitempty"`
	Fingerprint   string    `json:"fingerprint,omitempty"`
	KeyAlgorithm  string    `json:"key_algorithm,omitempty"`
	Notes         string    `json:"notes,omitempty"`
	CreatedAt     time.Time `json:"created_at"`
	UpdatedAt     time.Time `json:"updated_at"`
}

func (c Credential) ToView() CredentialView {
	return CredentialView{
		ID:            c.ID,
		Name:          c.Name,
		Kind:          c.Kind,
		UsernameHint:  c.UsernameHint,
		HasPassword:   c.Password != "",
		HasPrivateKey: c.PrivateKey != "",
		HasPassphrase: c.Passphrase != "",
		PublicKey:     c.PublicKey,
		Fingerprint:   c.Fingerprint,
		KeyAlgorithm:  c.KeyAlgorithm,
		Notes:         c.Notes,
		CreatedAt:     c.CreatedAt,
		UpdatedAt:     c.UpdatedAt,
	}
}

// Snippet represents a reusable operational or security inspection command.
type Snippet struct {
	ID          string    `json:"id"`
	Title       string    `json:"title"`
	Category    string    `json:"category"`
	Command     string    `json:"command"`
	Description string    `json:"description,omitempty"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

// KnownHost records a trusted SSH host public key fingerprint inside the encrypted vault.
type KnownHost struct {
	Address        string    `json:"address"`        // host:port
	ServerName     string    `json:"server_name"`    // friendly hint
	KeyType        string    `json:"key_type"`       // e.g. ssh-ed25519
	Fingerprint    string    `json:"fingerprint"`    // SHA256:...
	PublicKeyB64   string    `json:"public_key_b64"` // wire format base64
	FirstSeenAt    time.Time `json:"first_seen_at"`
	LastVerifiedAt time.Time `json:"last_verified_at"`
}

// AuditEntry logs security-relevant operations inside the encrypted vault.
type AuditEntry struct {
	ID        string    `json:"id"`
	Timestamp time.Time `json:"timestamp"`
	Action    string    `json:"action"` // e.g. vault.unlock, ssh.connect, sftp.upload, key.generate
	Target    string    `json:"target,omitempty"`
	Detail    string    `json:"detail,omitempty"`
	ClientIP  string    `json:"client_ip,omitempty"`
	Success   bool      `json:"success"`
}

// UpdateSettings stores user preferences for GitHub release checking and China-accelerated auto-updating.
type UpdateSettings struct {
	AutoCheckEnabled   *bool  `json:"auto_check_enabled,omitempty"`   // nil defaults to true
	CheckIntervalHours int    `json:"check_interval_hours,omitempty"` // default 6 (1..168)
	MirrorMode         string `json:"mirror_mode,omitempty"`          // "auto" | "direct" | "custom"
	CustomMirrorURL    string `json:"custom_mirror_url,omitempty"`    // optional custom proxy prefix e.g. https://gh-proxy.com/
	IncludePrerelease  bool   `json:"include_prerelease,omitempty"`   // opt-in to GitHub pre-releases
	SkippedVersion     string `json:"skipped_version,omitempty"`      // tag name muted by user
}

// DefaultUpdateSettings returns the recommended defaults for release checking and auto-updating.
func DefaultUpdateSettings() UpdateSettings {
	enabled := true
	return UpdateSettings{
		AutoCheckEnabled:   &enabled,
		CheckIntervalHours: 6,
		MirrorMode:         "auto",
		CustomMirrorURL:    "",
		IncludePrerelease:  false,
		SkippedVersion:     "",
	}
}

// NormalizeUpdateSettings fills defaults and clamps out-of-range values.
func NormalizeUpdateSettings(in UpdateSettings) UpdateSettings {
	out := in
	if out.AutoCheckEnabled == nil {
		enabled := true
		out.AutoCheckEnabled = &enabled
	} else {
		v := *out.AutoCheckEnabled
		out.AutoCheckEnabled = &v
	}
	if out.CheckIntervalHours <= 0 {
		out.CheckIntervalHours = 6
	} else if out.CheckIntervalHours > 168 {
		out.CheckIntervalHours = 168
	}
	switch out.MirrorMode {
	case "auto", "direct", "custom":
	default:
		out.MirrorMode = "auto"
	}
	return out
}

// AppSettings stores all user preferences inside the encrypted vault.
type AppSettings struct {
	AutoLockMinutes    int             `json:"auto_lock_minutes"`         // 0 = disabled, default 30
	HostKeyPolicy      HostKeyPolicy   `json:"host_key_policy"`           // "tofu" or "ask_new"
	TerminalFontSize   int             `json:"terminal_font_size"`        // default 14
	TerminalScrollback int             `json:"terminal_scrollback"`       // default 5000
	ShowHiddenFiles    bool            `json:"show_hidden_files"`         // SFTP hidden files
	RemoteSyncURL      string          `json:"remote_sync_url,omitempty"` // Optional remote zero-knowledge server URL
	Update             *UpdateSettings `json:"update,omitempty"`          // Auto-check & China mirror update preferences
}

// LegacyPasswordVerifier preserves password verification compatibility when an existing
// v2.x vault.sns + .vault.key is auto-migrated unattended on boot before the admin logs in.
// Once the admin logs in once, it is transparently replaced by AdminPasswordHash.
type LegacyPasswordVerifier struct {
	KDFTime       uint32 `json:"kdf_time"`
	KDFMemoryKiB  uint32 `json:"kdf_memory_kib"`
	KDFThreads    uint8  `json:"kdf_threads"`
	KDFSalt       []byte `json:"kdf_salt"`
	AuthPublicKey []byte `json:"auth_public_key"`
}

// SecretsState holds ONLY sensitive configuration and credentials encrypted at rest in secrets.enc.
// High-frequency operational data (monitor snapshots/history/alerts, AI sessions/patrol records,
// audit logs, server latency/online timestamps) lives in separate non-encrypted runtime files so
// 7x24 background jobs never trigger secrets re-encryption or lock contention.
type SecretsState struct {
	SchemaVersion     int                     `json:"schema_version"`
	VaultID           string                  `json:"vault_id"`
	Revision          uint64                  `json:"revision"`
	AuthVersion       uint64                  `json:"auth_version"`
	AdminPasswordHash string                  `json:"admin_password_hash,omitempty"`
	LegacyAuth        *LegacyPasswordVerifier `json:"legacy_auth,omitempty"`
	CreatedAt         time.Time               `json:"created_at"`
	UpdatedAt         time.Time               `json:"updated_at"`
	Groups            []string                `json:"groups"`
	Servers           []ServerConfig          `json:"servers"`
	Credentials       []Credential            `json:"credentials"`
	Snippets          []Snippet               `json:"snippets"`
	KnownHosts        []KnownHost             `json:"known_hosts"`
	Settings          AppSettings             `json:"settings"`
	MonitorSettings   MonitorSettings         `json:"monitor_settings"`
	MonitorRules      []MonitorAlertRule      `json:"monitor_rules"`
	AISettings        AISettings              `json:"ai_settings"`
	VulnSettings      VulnSettings            `json:"vuln_settings"`
	QQBotSettings     QQBotSettings           `json:"qqbot_settings,omitempty"`
	NewAPISettings    NewAPISettings          `json:"newapi_settings,omitempty"`
	BusinessSettings  BusinessSettings        `json:"business_settings,omitempty"`
	IPGeoSettings     IPGeoSettings           `json:"ipgeo_settings,omitempty"`
}

// ServerRuntimeMeta tracks volatile per-server telemetry/connection metadata outside secrets.enc.
type ServerRuntimeMeta struct {
	LastConnectedAt *time.Time `json:"last_connected_at,omitempty"`
	LastLatencyMs   int64      `json:"last_latency_ms,omitempty"`
	LastOSInfo      string     `json:"last_os_info,omitempty"`
}

// MonitorRuntimeState is persisted asynchronously to monitor_runtime.json without encryption overhead.
type MonitorRuntimeState struct {
	LatestSnapshots       map[string]*ServerMonitorSnapshot `json:"latest_snapshots"`
	HistoryByServer       map[string][]MonitorSamplePoint   `json:"history_by_server"`
	Alerts                []MonitorAlert                    `json:"alerts"`
	BreachStreaks         map[string]int                    `json:"breach_streaks"`
	PortBaselines         map[string][]string               `json:"port_baselines"`
	SecurityBaselines     map[string]ServerSecurityBaseline `json:"security_baselines,omitempty"`
	HandledEvents         map[string]map[string]time.Time   `json:"handled_events,omitempty"`
	ServerRuntime         map[string]ServerRuntimeMeta      `json:"server_runtime,omitempty"`
	KnownHostLastVerified map[string]time.Time              `json:"known_host_last_verified,omitempty"`
}

// AIOpsRuntimeState is persisted asynchronously to aiops_runtime.json without encryption overhead.
type AIOpsRuntimeState struct {
	HostMemories      []HostMemory                    `json:"host_memories"`
	AIMemories        []AIMemoryEntry                 `json:"ai_memories"`
	Runbooks          []AIRunbook                     `json:"runbooks"`
	AISessions        []AIChatSession                 `json:"ai_sessions"`
	PatrolBaselines   []ServerBaselineSnapshot        `json:"patrol_baselines"`
	PatrolRecords     []PatrolRecord                  `json:"patrol_records"`
	ExternalApprovals []ExternalApproval              `json:"external_approvals,omitempty"`
	MCPTokenUsage     map[string]MCPTokenRuntimeUsage `json:"mcp_token_usage,omitempty"`
	ModelCatalog      *AIModelCatalogCache            `json:"model_catalog,omitempty"`
	QQBot             *QQBotRuntimeState              `json:"qqbot,omitempty"`
}

// AuditRuntimeState is persisted asynchronously to audit_logs.json without encryption overhead.
type AuditRuntimeState struct {
	AuditLogs []AuditEntry `json:"audit_logs"`
}

// CoreConfigSnapshot represents portable core configuration & encrypted credentials for backup/sync.
type CoreConfigSnapshot struct {
	VaultID         string             `json:"vault_id,omitempty"`
	Revision        uint64             `json:"revision,omitempty"`
	Groups          []string           `json:"groups"`
	Servers         []ServerConfig     `json:"servers"`
	Credentials     []Credential       `json:"credentials"`
	Snippets        []Snippet          `json:"snippets"`
	KnownHosts      []KnownHost        `json:"known_hosts"`
	Settings        AppSettings        `json:"settings"`
	MonitorSettings MonitorSettings    `json:"monitor_settings"`
	MonitorRules    []MonitorAlertRule `json:"monitor_rules"`
	AISettings      AISettings         `json:"ai_settings"`
	VulnSettings    VulnSettings       `json:"vuln_settings,omitempty"`
	QQBotSettings    QQBotSettings      `json:"qqbot_settings,omitempty"`
	NewAPISettings   NewAPISettings     `json:"newapi_settings,omitempty"`
	BusinessSettings BusinessSettings   `json:"business_settings,omitempty"`
	IPGeoSettings    IPGeoSettings      `json:"ipgeo_settings,omitempty"`
}

// AIKnowledgeSnapshot carries reusable SRE knowledge (host profiles, long-term memories, runbooks).
type AIKnowledgeSnapshot struct {
	HostMemories []HostMemory    `json:"host_memories"`
	AIMemories   []AIMemoryEntry `json:"ai_memories"`
	Runbooks     []AIRunbook     `json:"runbooks"`
}

// RuntimeDataSnapshot carries optional operational history (monitoring, AI chats, patrol, audit, vuln, newapi).
type RuntimeDataSnapshot struct {
	Monitor           *MonitorRuntimeState     `json:"monitor,omitempty"`
	AISessions        []AIChatSession          `json:"ai_sessions,omitempty"`
	PatrolBaselines   []ServerBaselineSnapshot `json:"patrol_baselines,omitempty"`
	PatrolRecords     []PatrolRecord           `json:"patrol_records,omitempty"`
	ExternalApprovals []ExternalApproval       `json:"external_approvals,omitempty"`
	AuditLogs         []AuditEntry             `json:"audit_logs,omitempty"`
	Vuln              *VulnRuntimeState        `json:"vuln,omitempty"`
	NewAPI            *NewAPIRuntimeState      `json:"newapi,omitempty"`
	Business          *BusinessRuntimeState    `json:"business,omitempty"`
}

// BackupBundle is the structured payload inside v3 password-encrypted .sns backups and cross-instance sync.
type BackupBundle struct {
	SchemaVersion  int                  `json:"schema_version"`
	IncludeRuntime bool                 `json:"include_runtime"`
	ExportedAt     time.Time            `json:"exported_at"`
	Config         CoreConfigSnapshot   `json:"config"`
	AIKnowledge    AIKnowledgeSnapshot  `json:"ai_knowledge"`
	Runtime        *RuntimeDataSnapshot `json:"runtime,omitempty"`
}

// SyncSnapshot aliases BackupBundle for simplified authenticated cross-instance push/pull sync.
type SyncSnapshot = BackupBundle

// StorageFilesInfo summarizes the split on-disk storage footprint for the Security Center UI.
type StorageFilesInfo struct {
	DataDir           string `json:"data_dir"`
	SecretsPath       string `json:"secrets_path"`
	SecretsSizeBytes  int64  `json:"secrets_size_bytes"`
	MasterKeyMode     string `json:"master_key_mode"` // "file" or "env"
	MasterKeyPath     string `json:"master_key_path,omitempty"`
	MonitorSizeBytes  int64  `json:"monitor_size_bytes"`
	AIOpsSizeBytes    int64  `json:"aiops_size_bytes"`
	AuditSizeBytes    int64  `json:"audit_size_bytes"`
	VulnSizeBytes     int64  `json:"vuln_size_bytes"`
	NewAPISizeBytes   int64  `json:"newapi_size_bytes,omitempty"`
	BusinessSizeBytes int64  `json:"business_size_bytes,omitempty"`
	RuntimeTotalBytes int64  `json:"runtime_total_bytes"`
}

// VaultState is kept for legacy v1/v2 .sns container deserialization and migration compatibility.
type VaultState struct {
	SchemaVersion   int                      `json:"schema_version"`
	VaultID         string                   `json:"vault_id,omitempty"`
	Revision        uint64                   `json:"revision,omitempty"`
	CreatedAt       time.Time                `json:"created_at"`
	UpdatedAt       time.Time                `json:"updated_at"`
	Groups          []string                 `json:"groups"`
	Servers         []ServerConfig           `json:"servers"`
	Credentials     []Credential             `json:"credentials"`
	Snippets        []Snippet                `json:"snippets"`
	KnownHosts      []KnownHost              `json:"known_hosts"`
	AuditLogs       []AuditEntry             `json:"audit_logs"`
	Settings        AppSettings              `json:"settings"`
	Monitor         *MonitorVaultData        `json:"monitor,omitempty"`
	AISettings      AISettings               `json:"ai_settings"`
	HostMemories    []HostMemory             `json:"host_memories"`
	AIMemories      []AIMemoryEntry          `json:"ai_memories"`
	Runbooks        []AIRunbook              `json:"runbooks"`
	AISessions      []AIChatSession          `json:"ai_sessions"`
	PatrolBaselines []ServerBaselineSnapshot `json:"patrol_baselines"`
	PatrolRecords   []PatrolRecord           `json:"patrol_records"`
}

// DefaultVaultState initializes a clean vault with practical default groups, security snippets, monitoring, and starter Runbooks.
func DefaultVaultState() *VaultState {
	now := time.Now().UTC()
	return &VaultState{
		SchemaVersion: 3,
		Revision:      1,
		CreatedAt:     now,
		UpdatedAt:     now,
		Groups: []string{
			"生产环境",
			"核心数据库",
			"测试与预发",
			"边缘与网关",
		},
		Servers:     []ServerConfig{},
		Credentials: []Credential{},
		Snippets: []Snippet{
			{
				ID:          "snip-sec-ports",
				Title:       "监听端口与进程排查",
				Category:    "安全巡检",
				Command:     "ss -tulnp || netstat -tulnp",
				Description: "查看当前服务器所有监听的 TCP/UDP 端口及对应进程",
				CreatedAt:   now,
				UpdatedAt:   now,
			},
			{
				ID:          "snip-sec-ssh-fail",
				Title:       "SSH 登录失败与爆破审计",
				Category:    "安全巡检",
				Command:     "journalctl -u ssh -u sshd --no-pager -n 40 2>/dev/null || tail -n 40 /var/log/auth.log /var/log/secure 2>/dev/null",
				Description: "检查近期 SSH 认证日志中的异常暴力破解记录",
				CreatedAt:   now,
				UpdatedAt:   now,
			},
			{
				ID:          "snip-ops-sysinfo",
				Title:       "系统负载与磁盘概览",
				Category:    "日常运维",
				Command:     "uname -a && uptime && echo '--- MEMORY ---' && free -h && echo '--- DISK ---' && df -hT -x tmpfs -x devtmpfs",
				Description: "快速输出内核版本、运行时间、内存与磁盘容量状态",
				CreatedAt:   now,
				UpdatedAt:   now,
			},
			{
				ID:          "snip-sec-users",
				Title:       "特权账户与当前活跃会话",
				Category:    "安全巡检",
				Command:     "w && echo '--- UID 0 ACCOUNTS ---' && awk -F: '($3 == 0) {print $1}' /etc/passwd && echo '--- LAST LOGINS ---' && last -n 10",
				Description: "检查当前登录终端、UID=0 特权账号及最近登录历史",
				CreatedAt:   now,
				UpdatedAt:   now,
			},
		},
		KnownHosts: []KnownHost{},
		AuditLogs:  []AuditEntry{},
		Settings: AppSettings{
			AutoLockMinutes:    0, // Default disabled for intranet/trusted-host deployment (bounded by 7d session TTL)
			HostKeyPolicy:      HostKeyTOFU,
			TerminalFontSize:   14,
			TerminalScrollback: 5000,
			ShowHiddenFiles:    true,
		},
		Monitor: DefaultMonitorVaultData(),
		AISettings: AISettings{
			DefaultMode:    AIModeStandard,
			Providers:      []AIProviderConfig{},
			AntigravityCLI: DefaultAntigravityCLIConfig(),
			Patrol:         DefaultPatrolConfig(),
			MCP:            DefaultMCPConfig(),
			AgentsMD:       DefaultAgentsMDConfig(now),
			MemoryConfig:   DefaultAIMemoryConfig(),
		},
		HostMemories:    []HostMemory{},
		AIMemories:      []AIMemoryEntry{},
		Runbooks:        DefaultStarterRunbooks(now),
		AISessions:      []AIChatSession{},
		PatrolBaselines: []ServerBaselineSnapshot{},
		PatrolRecords:   []PatrolRecord{},
	}
}

func DefaultMonitorRuntimeState() *MonitorRuntimeState {
	return &MonitorRuntimeState{
		LatestSnapshots:       make(map[string]*ServerMonitorSnapshot),
		HistoryByServer:       make(map[string][]MonitorSamplePoint),
		Alerts:                []MonitorAlert{},
		BreachStreaks:         make(map[string]int),
		PortBaselines:         make(map[string][]string),
		SecurityBaselines:     make(map[string]ServerSecurityBaseline),
		HandledEvents:         make(map[string]map[string]time.Time),
		ServerRuntime:         make(map[string]ServerRuntimeMeta),
		KnownHostLastVerified: make(map[string]time.Time),
	}
}

func DefaultAIOpsRuntimeState(now time.Time) *AIOpsRuntimeState {
	return &AIOpsRuntimeState{
		HostMemories:      []HostMemory{},
		AIMemories:        []AIMemoryEntry{},
		Runbooks:          DefaultStarterRunbooks(now),
		AISessions:        []AIChatSession{},
		PatrolBaselines:   []ServerBaselineSnapshot{},
		PatrolRecords:     []PatrolRecord{},
		ExternalApprovals: []ExternalApproval{},
		MCPTokenUsage:     make(map[string]MCPTokenRuntimeUsage),
	}
}

func DefaultAuditRuntimeState() *AuditRuntimeState {
	return &AuditRuntimeState{
		AuditLogs: []AuditEntry{},
	}
}

func DefaultSecretsState(vaultID string) *SecretsState {
	def := DefaultVaultState()
	return &SecretsState{
		SchemaVersion:   3,
		VaultID:         vaultID,
		Revision:        1,
		AuthVersion:     1,
		CreatedAt:       def.CreatedAt,
		UpdatedAt:       def.UpdatedAt,
		Groups:          def.Groups,
		Servers:         def.Servers,
		Credentials:     def.Credentials,
		Snippets:        def.Snippets,
		KnownHosts:      def.KnownHosts,
		Settings:        def.Settings,
		MonitorSettings: def.Monitor.Settings,
		MonitorRules:    def.Monitor.Rules,
		AISettings:      def.AISettings,
		VulnSettings:    DefaultVulnSettings(),
		QQBotSettings:    DefaultQQBotSettings(),
		NewAPISettings:   DefaultNewAPISettings(),
		BusinessSettings: DefaultBusinessSettings(),
	}
}
