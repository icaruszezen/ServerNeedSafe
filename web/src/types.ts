export type VaultStatus = 'uninitialized' | 'locked' | 'unlocked';
export type AuthType = 'password' | 'private_key' | 'credential';
export type HostKeyPolicy = 'tofu' | 'ask_new';

export interface SyncSummary {
  direction: 'push' | 'pull';
  remote_url: string;
  vault_id: string;
  revision: number;
  bytes: number;
  include_runtime?: boolean;
}

export interface StorageFilesInfo {
  data_dir: string;
  secrets_path: string;
  secrets_size_bytes: number;
  master_key_mode: 'file' | 'env' | string;
  master_key_path?: string;
  monitor_size_bytes: number;
  aiops_size_bytes: number;
  audit_size_bytes: number;
  vuln_size_bytes?: number;
  newapi_size_bytes?: number;
  business_size_bytes?: number;
  runtime_total_bytes: number;
}

export interface EncryptionInfo {
  format_version: number;
  vault_id?: string;
  revision?: number;
  cipher_algo: string;
  password_hash_algo?: string;
  master_key_mode?: string;
  vault_size_bytes: number;
}

export interface VersionInfo {
  version: string;
  commit?: string;
  build_time?: string;
  go_version?: string;
  goos?: string;
  goarch?: string;
  repo?: string;
  is_dev?: boolean;
}

export type UpdateMirrorMode = 'auto' | 'direct' | 'custom';

export interface UpdateSettings {
  auto_check_enabled?: boolean;
  check_interval_hours?: number;
  mirror_mode?: UpdateMirrorMode;
  custom_mirror_url?: string;
  include_prerelease?: boolean;
  skipped_version?: string;
}

export interface AppSettings {
  auto_lock_minutes: number;
  host_key_policy: HostKeyPolicy;
  terminal_font_size: number;
  terminal_scrollback: number;
  show_hidden_files: boolean;
  remote_sync_url?: string;
  update?: UpdateSettings;
}

export interface AuthStatusResponse {
  initialized?: boolean;
  vault_status: VaultStatus;
  authenticated: boolean;
  deploy_mode: 'server' | 'desktop';
  version?: VersionInfo;
  daemon_running?: boolean;
  legacy_migration_pending?: boolean;
  session_ttl_hours?: number;
  encryption: EncryptionInfo;
  storage?: StorageFilesInfo;
  settings?: AppSettings;
  patrol_enabled?: boolean;
  active_sessions?: number;
  active_ssh_tabs?: number;
}

export interface ServerView {
  id: string;
  name: string;
  group: string;
  tags: string[];
  host: string;
  port: number;
  username: string;
  auth_type: AuthType;
  has_password: boolean;
  has_private_key: boolean;
  has_passphrase: boolean;
  credential_id?: string;
  jump_server_id?: string;
  jump_server_ids?: string[];
  jump_fallback_direct?: boolean;
  default_path?: string;
  notes?: string;
  pinned: boolean;
  keep_alive_sec: number;
  last_connected_at?: string;
  last_latency_ms?: number;
  last_os_info?: string;
  monitor_enabled?: boolean;
  custom_interval_sec?: number;
  watched_services?: string[];
  watched_ports?: number[];
  ignored_port_drift_processes?: string[];
  ignored_port_drift_ports?: string[];
  created_at: string;
  updated_at: string;
}

export interface ServerMutationPayload {
  name: string;
  group: string;
  tags: string[];
  host: string;
  port: number;
  username: string;
  auth_type: AuthType;
  password?: string;
  private_key?: string;
  passphrase?: string;
  credential_id: string;
  jump_server_id: string;
  jump_server_ids: string[];
  jump_fallback_direct: boolean;
  default_path: string;
  notes: string;
  pinned: boolean;
  keep_alive_sec: number;
  monitor_enabled?: boolean;
  custom_interval_sec?: number;
  watched_services?: string[];
  watched_ports?: number[];
  ignored_port_drift_processes?: string[];
  ignored_port_drift_ports?: string[];
}

export interface HostKeyUntrustedInfo {
  reason: 'unknown' | 'mismatch';
  address: string;
  server_name: string;
  key_type: string;
  presented_fingerprint: string;
  presented_public_key: string;
  expected_fingerprint?: string;
}

export interface DialRouteInfo {
  direct: boolean;
  jump_server_ids?: string[];
  jump_server_names?: string[];
  fallback_used: boolean;
  skipped_jumps?: string[];
  label: string;
}

export interface ServerProbeResult {
  server_id: string;
  server_name: string;
  reachable: boolean;
  latency_ms: number;
  fingerprint?: string;
  route_label?: string;
  route_fallback?: boolean;
  hostname?: string;
  os?: string;
  kernel?: string;
  arch?: string;
  uptime?: string;
  cpu_cores?: number;
  load_avg?: string;
  mem_used_mb?: number;
  mem_total_mb?: number;
  mem_percent?: number;
  disk_used_gb?: number;
  disk_total_gb?: number;
  disk_percent?: number;
}

export interface CredentialView {
  id: string;
  name: string;
  kind: 'password' | 'private_key';
  username_hint?: string;
  has_password: boolean;
  has_private_key: boolean;
  has_passphrase: boolean;
  public_key?: string;
  fingerprint?: string;
  key_algorithm?: string;
  notes?: string;
  created_at: string;
  updated_at: string;
}

export interface Snippet {
  id: string;
  title: string;
  category: string;
  command: string;
  description?: string;
  created_at?: string;
  updated_at?: string;
}

export interface BatchExecResult {
  server_id: string;
  server_name: string;
  host: string;
  success: boolean;
  exit_code: number;
  stdout: string;
  stderr: string;
  duration_ms: number;
  route_label?: string;
  error?: string;
}

export interface SFTPFileEntry {
  name: string;
  path: string;
  size: number;
  mode: string;
  octal_perm: string;
  mod_time: string;
  is_dir: boolean;
  is_symlink: boolean;
}

export interface SFTPListResponse {
  current_path: string;
  home_path: string;
  entries: SFTPFileEntry[];
}

export interface KnownHost {
  address: string;
  server_name: string;
  key_type: string;
  fingerprint: string;
  public_key_b64: string;
  first_seen_at: string;
  last_verified_at: string;
}

export interface AuditEntry {
  id: string;
  timestamp: string;
  action: string;
  target?: string;
  detail?: string;
  client_ip?: string;
  success: boolean;
}

export interface VaultSecurityOverview {
  deploy_mode: string;
  data_dir: string;
  secrets_path: string;
  daemon_running?: boolean;
  session_ttl_hours?: number;
  encryption: EncryptionInfo;
  storage: StorageFilesInfo;
  settings: AppSettings;
  known_hosts: KnownHost[];
  audit_logs: AuditEntry[];
  active_sessions: number;
  active_ssh_tabs: number;
}

export interface WorkspaceBootstrapResponse {
  servers: ServerView[];
  groups: string[];
  credentials: CredentialView[];
  snippets: Snippet[];
  active_sessions: { id: string; server_id: string; server_name: string; started_at: string }[];
  firing_alerts: number;
  active_alerts_by_server?: Record<string, number>;
  patrol_unread: number;
  pending_external_patrols?: number;
  pending_external_approvals?: number;
  running_external_approvals?: number;
  pending_session_approvals?: number;
  pending_approvals_total?: number;
  vuln_unread_high?: number;
  newapi_active_alerts?: number;
  newapi_undiscovered?: number;
  business_active_alerts?: number;
  business_undiscovered?: number;
  business_attack_chains?: number;
  running_ai_sessions?: number;
}

export interface TerminalReadyInfo {
  session_id: string;
  server_id: string;
  server_name: string;
  fingerprint: string;
  latency_ms: number;
  route?: DialRouteInfo;
}

export interface OpenTerminalTab {
  tabId: string;
  server: ServerView;
  trustFingerprint?: string;
}

// ============================================================================
// Comprehensive Server Status Monitoring & Time-Series Types
// ============================================================================

export type MonitorHealthLevel = 'healthy' | 'warning' | 'critical' | 'offline' | 'unknown';
export type AlertSeverity = 'info' | 'warning' | 'critical';
export type AlertStatus = 'firing' | 'acknowledged' | 'resolved';

export interface MonitorSettings {
  enabled: boolean;
  interval_sec: number;
  slow_interval_sec: number;
  timeout_sec: number;
  concurrency: number;
  retention_points: number;
  max_alert_records: number;
  collect_processes: boolean;
  collect_ports_and_services: boolean;
  collect_security: boolean;
  detect_port_drift: boolean;
  port_drift_ignore_ephemeral_udp: boolean;
  port_drift_ignore_processes?: string[];
  port_drift_ignore_ports?: string[];
  use_ssh_connection_pool: boolean;
  reuse_ai_patrol_webhooks: boolean;
  include_remote_mounts: boolean;
  unattended_while_unlocked: boolean;
  webhook_url?: string;
  policy_version?: number;
}

export interface MonitorAlertRule {
  kind: string;
  category?: string;
  name: string;
  description: string;
  unit?: string;
  enabled: boolean;
  state_based: boolean;
  manual_resolve?: boolean;
  lower_is_worse?: boolean;
  warning_threshold: number;
  critical_threshold: number;
  consecutive_count: number;
}

export interface MonitorRuntimeStatus {
  running: boolean;
  collecting: boolean;
  vault_unlocked: boolean;
  enabled: boolean;
  interval_sec: number;
  slow_interval_sec?: number;
  in_flight_count: number;
  pooled_connections?: number;
  last_sweep_at?: string;
  next_sweep_at?: string;
  last_webhook_at?: string;
  last_webhook_error?: string;
}

export interface DiskPartitionStat {
  mount_point: string;
  device: string;
  fs_type: string;
  total_gb: number;
  used_gb: number;
  avail_gb: number;
  used_percent: number;
  inode_percent: number;
}

export interface NetInterfaceStat {
  name: string;
  ipv4?: string;
  state?: string;
  rx_bytes: number;
  tx_bytes: number;
  rx_bps: number;
  tx_bps: number;
  rx_packets: number;
  tx_packets: number;
  rx_errors: number;
  tx_errors: number;
  rx_drops: number;
  tx_drops: number;
}

export interface ProcessStat {
  pid: number;
  user: string;
  cpu_percent: number;
  mem_percent: number;
  rss_mb: number;
  state: string;
  elapsed?: string;
  command: string;
}

export interface ListeningPortStat {
  proto: string;
  bind_addr: string;
  port: number;
  public_exposed: boolean;
  exposure_scope?: string;
  watched: boolean;
  pid?: number;
  process?: string;
  drift_ignored?: boolean;
  ignore_reason?: string;
}

export interface ServiceStat {
  name: string;
  state: string;
  sub_state?: string;
  watched: boolean;
}

export interface ContainerStat {
  id?: string;
  name: string;
  image: string;
  state: string;
  status: string;
  health?: string;
}

export interface DockerSummary {
  installed: boolean;
  daemon_down?: boolean;
  running: number;
  stopped: number;
  unhealthy: number;
  exited_abnormal?: number;
  truncated?: boolean;
  containers?: ContainerStat[];
}

export interface LoggedInUserStat {
  user: string;
  tty: string;
  from_ip?: string;
  login_time?: string;
}

export interface SuspiciousProcStat {
  pid: number;
  user: string;
  reason: string;
  severity: string;
  command: string;
  exe_path?: string;
}

export interface OutboundConnStat {
  remote_ip: string;
  remote_port: number;
  pid?: number;
  process?: string;
  reason?: string;
}

export interface SSHLoginEvent {
  user: string;
  from_ip: string;
  method?: string;
  timestamp?: string;
  session_id?: string;
}

export interface ServerSecurityBaseline {
  file_hashes?: Record<string, string>;
  persistence_version?: number;
  persistence_hash?: string;
  persistence_items?: Record<string, string>;
  known_ssh_login_ips?: string[];
  updated_at?: string;
}

export interface IPGeoInfo {
  ip: string;
  scope: 'public' | 'private' | 'loopback' | 'cgnat' | 'link_local' | 'reserved' | 'unknown' | string;
  country?: string;
  country_code?: string;
  province?: string;
  city?: string;
  isp?: string;
  label: string;
  source?: string;
}

export interface IPGeoSettings {
  enabled: boolean;
  auto_update_enabled: boolean;
  update_interval_days: number;
  custom_v4_url?: string;
  custom_v6_url?: string;
  initialized?: boolean;
}

export interface IPGeoDBFileStatus {
  ip_version: 4 | 6 | number;
  file_name: string;
  loaded: boolean;
  structure_version?: number;
  file_size_bytes?: number;
  built_at?: string;
  updated_at?: string;
  origin?: string;
  source_detail?: string;
  last_error?: string;
}

export interface IPGeoStatusView {
  settings: IPGeoSettings;
  data_dir: string;
  ready: boolean;
  full_ready: boolean;
  syncing: boolean;
  ipv4: IPGeoDBFileStatus;
  ipv6: IPGeoDBFileStatus;
  last_sync_at?: string;
  last_sync_error?: string;
  next_auto_sync_at?: string;
  mirror_mode: string;
  cache_entries: number;
  default_v4_url: string;
  default_v6_url: string;
}

export interface IPGeoSyncResult {
  ipv4_updated: boolean;
  ipv6_updated: boolean;
  ipv4_error?: string;
  ipv6_error?: string;
  status: IPGeoStatusView;
}

export interface IPGeoLookupResponse {
  ok: boolean;
  ip: string;
  ip_version: number;
  found: boolean;
  enabled: boolean;
  db_loaded: boolean;
  geo?: IPGeoInfo;
}

export interface SecurityPostureStat {
  active_users?: LoggedInUserStat[];
  ssh_failed_recent: number;
  top_failed_ips?: string[];
  firewall_status: string;
  firewall_detail?: string;
  mac_framework?: string;
  uid_zero_users?: string[];
  reboot_required: boolean;
  pending_updates: number;
  file_hashes?: Record<string, string>;
  file_drifts?: string[];
  persistence_version?: number;
  persistence_hash?: string;
  persistence_items?: Record<string, string>;
  persistence_drifts?: string[];
  suspicious_procs?: SuspiciousProcStat[];
  suspicious_outbound?: OutboundConnStat[];
  recent_ssh_logins?: SSHLoginEvent[];
  new_ssh_login_ips?: string[];
  ssh_weak_configs?: string[];
  ip_geos?: Record<string, IPGeoInfo>;
}

export interface MonitorSamplePoint {
  ts: string;
  ok: boolean;
  score: number;
  lat: number;
  cpu: number;
  cpu_u?: number;
  cpu_s?: number;
  cpu_io?: number;
  cpu_st?: number;
  l1?: number;
  l5?: number;
  l15?: number;
  mem?: number;
  mem_u?: number;
  swap?: number;
  disk?: number;
  inode?: number;
  dr_bps?: number;
  dw_bps?: number;
  d_iops?: number;
  rx_bps?: number;
  tx_bps?: number;
  tcp_est?: number;
  tcp_tw?: number;
  tcp_cw?: number;
  tcp_syn?: number;
  p_tot?: number;
  p_run?: number;
  p_zom?: number;
  p_blk?: number;
  fd_pct?: number;
  temp_c?: number;
  ssh_fail?: number;
}

export interface ServerMonitorSnapshot {
  server_id: string;
  server_name: string;
  group: string;
  host: string;
  port: number;
  collected_at: string;
  last_slow_collected_at?: string;
  collection_tier?: string;
  duration_ms: number;
  reachable: boolean;
  health_level: MonitorHealthLevel;
  health_score: number;
  error?: string;
  partial_error?: string;
  host_key_changed?: boolean;
  host_key_mismatch_detail?: string;
  fingerprint?: string;
  route_label?: string;
  route_fallback?: boolean;
  connection_reused?: boolean;

  hostname?: string;
  os?: string;
  kernel?: string;
  arch?: string;
  cpu_model?: string;
  cpu_cores?: number;
  virtualization?: string;
  uptime?: string;
  uptime_sec?: number;
  unexpected_reboot?: boolean;
  boot_time?: string;
  server_time?: string;
  timezone?: string;
  ntp_synced: boolean;
  clock_offset_sec?: number;

  latency_ms: number;
  cpu_percent: number;
  cpu_user_pct: number;
  cpu_system_pct: number;
  cpu_iowait_pct: number;
  cpu_steal_pct: number;
  load_1: number;
  load_5: number;
  load_15: number;
  load_per_core: number;
  context_sw_sec?: number;
  cpu_temp_c?: number;

  mem_total_mb: number;
  mem_used_mb: number;
  mem_available_mb: number;
  mem_cached_mb: number;
  mem_buffers_mb: number;
  mem_percent: number;
  swap_total_mb: number;
  swap_used_mb: number;
  swap_percent: number;
  fd_used: number;
  fd_max: number;
  fd_percent: number;
  oom_kills: number;
  oom_kills_delta?: number;
  kernel_error_count?: number;
  kernel_errors?: string[];

  disk_total_gb: number;
  disk_used_gb: number;
  disk_percent: number;
  max_part_mount?: string;
  max_part_percent: number;
  max_inode_mount?: string;
  max_inode_percent: number;
  disk_full_forecast_hours?: number;
  disk_full_forecast_mount?: string;
  read_only_mounts?: string[];
  remote_mounts?: string[];
  raid_degraded?: string[];
  disk_read_bps: number;
  disk_write_bps: number;
  disk_iops: number;
  disks?: DiskPartitionStat[];

  net_rx_bps: number;
  net_tx_bps: number;
  net_rx_total_bytes: number;
  net_tx_total_bytes: number;
  net_packet_errors: number;
  net_packet_errors_delta?: number;
  tcp_established: number;
  tcp_syn_recv: number;
  tcp_time_wait: number;
  tcp_close_wait: number;
  tcp_listen: number;
  udp_sockets: number;
  interfaces?: NetInterfaceStat[];

  procs_total: number;
  procs_running: number;
  procs_sleeping: number;
  procs_zombie: number;
  procs_blocked: number;
  top_cpu_procs?: ProcessStat[];
  top_mem_procs?: ProcessStat[];
  listening_ports?: ListeningPortStat[];
  ports_truncated?: boolean;
  services?: ServiceStat[];
  systemd_failed_count: number;
  systemd_failed_units?: string[];
  docker: DockerSummary;
  security: SecurityPostureStat;
}

export interface AlertCommandSuggestion {
  label: string;
  description?: string;
  command: string;
  risk: 'readonly' | 'mutating';
}

export interface AlertQuickAction {
  kind:
    | 'accept_port_baseline'
    | 'ignore_port_drift_process'
    | 'ignore_port_drift_port'
    | 'accept_security_baseline'
    | 'trust_ssh_login_ip'
    | 'open_vault_known_hosts'
    | string;
  label: string;
  description?: string;
  target?: string;
  scope?: 'server' | 'global' | string;
}

export interface SSHLoginIPBaselineResult {
  server_id: string;
  action: 'add' | 'remove' | string;
  ip: string;
  resolved_alerts: number;
  security_baseline?: ServerSecurityBaseline;
}

export interface PortDriftIgnoreResult {
  scope: 'server' | 'global' | string;
  action: 'add' | 'remove' | string;
  server_id?: string;
  applied_rule: string;
  rule_type: 'process' | 'port' | string;
  resolved_alerts: number;
  global_ignore_processes: string[];
  global_ignore_ports: string[];
  server_ignore_processes?: string[];
  server_ignore_ports?: string[];
}

export interface AlertRunbookRef {
  id: string;
  title: string;
  category?: string;
  symptom?: string;
}

export interface AlertAdvice {
  summary: string;
  root_cause?: string;
  evidence?: string[];
  steps?: string[];
  commands?: AlertCommandSuggestion[];
  quick_actions?: AlertQuickAction[];
  runbooks?: AlertRunbookRef[];
  ai_prompt?: string;
  mcp_prompt?: string;
  context_aware?: boolean;
}

export interface MonitorAlert {
  id: string;
  dedup_key: string;
  server_id: string;
  server_name: string;
  host: string;
  rule_kind: string;
  rule_name: string;
  category?: string;
  severity: AlertSeverity;
  status: AlertStatus;
  manual_resolve?: boolean;
  title: string;
  detail: string;
  metric_text: string;
  threshold_text?: string;
  occurrences: number;
  ip_geos?: Record<string, IPGeoInfo>;
  triggered_at: string;
  last_seen_at: string;
  acknowledged_at?: string;
  resolved_at?: string;
  advice?: AlertAdvice;
}

export interface AlertSummaryStats {
  total_active: number;
  firing: number;
  acknowledged: number;
  resolved: number;
  critical_active: number;
  warning_active: number;
  affected_servers: number;
  active_by_server: Record<string, number>;
  active_by_category: Record<string, number>;
}

export interface MonitorAlertsListResponse {
  alerts: MonitorAlert[];
  summary?: AlertSummaryStats;
  scoped_summary?: AlertSummaryStats;
}

export interface ServerSLASummary {
  total_samples: number;
  online_samples: number;
  availability_pct: number;
  avg_latency_ms: number;
  max_latency_ms: number;
  avg_cpu_percent: number;
  max_cpu_percent: number;
  avg_mem_percent: number;
  max_mem_percent: number;
  max_disk_percent: number;
}

export interface FleetMonitorKPI {
  total_servers: number;
  monitored_servers: number;
  online_servers: number;
  healthy_servers: number;
  warning_servers: number;
  critical_servers: number;
  offline_servers: number;
  unknown_servers: number;
  avg_health_score: number;
  avg_cpu_percent: number;
  avg_mem_percent: number;
  avg_disk_percent: number;
  avg_latency_ms: number;
  total_net_rx_bps: number;
  total_net_tx_bps: number;
  total_disk_read_bps: number;
  total_disk_write_bps: number;
  firing_alerts: number;
  critical_alerts: number;
  warning_alerts: number;
  total_samples: number;
}

export interface ServerMonitorCardItem {
  server: ServerView;
  snapshot?: ServerMonitorSnapshot;
  sparkline: MonitorSamplePoint[];
  sla: ServerSLASummary;
  active_alerts: number;
}

export interface MonitorOverviewResponse {
  settings: MonitorSettings;
  kpi: FleetMonitorKPI;
  nodes: ServerMonitorCardItem[];
  alerts: MonitorAlert[];
  runtime: MonitorRuntimeStatus;
}

export interface ServerMonitorDetail {
  server: ServerView;
  snapshot?: ServerMonitorSnapshot;
  series: MonitorSamplePoint[];
  sla: ServerSLASummary;
  port_baseline: string[];
  security_baseline?: ServerSecurityBaseline;
  alerts: MonitorAlert[];
}

export interface ServerMonitorDetailResponse {
  detail: ServerMonitorDetail;
  runtime: MonitorRuntimeStatus;
}

export interface MonitorPolicyResponse {
  settings: MonitorSettings;
  rules: MonitorAlertRule[];
  runtime: MonitorRuntimeStatus;
  default_port_drift_ignore_processes?: string[];
}

// ============================================================================
// Client-Side Zero-Knowledge AI Ops, Hybrid Memory, Runbooks & Scheduled Patrol
// ============================================================================

export type AIProtocol = 'openai' | 'openai_responses' | 'anthropic' | 'gemini';
export type AIEndpointMode = 'auto' | 'exact';
export type AIAuthMode = 'auto' | 'bearer' | 'x-api-key' | 'x-goog-api-key' | 'query_key' | 'none';
export type AIReasoningEffort = '' | 'off' | 'low' | 'medium' | 'high' | 'max';
export type AIExecutionMode = 'suggest' | 'standard' | 'autonomous';

export interface AICustomHeader {
  key: string;
  value: string;
}

export interface AICustomHeaderView {
  key: string;
  value_preview: string;
  is_sensitive: boolean;
  has_value: boolean;
}

export interface AITokenUsage {
  input_tokens?: number;
  output_tokens?: number;
  reasoning_tokens?: number;
  cached_input_tokens?: number;
  total_tokens?: number;
}

export interface AIModelCatalogEntry {
  id: string;
  name?: string;
  vendor?: string;
  protocol?: AIProtocol;
  context_window?: number;
  max_input_tokens?: number;
  max_output_tokens?: number;
  supports_reasoning?: boolean;
  supports_temperature?: boolean;
  supports_tools?: boolean;
  interleaved_reasoning_key?: string;
  release_date?: string;
  source?: string;
}

export interface AIModelCatalogOverview {
  source: string;
  synced_at?: string;
  builtin_count: number;
  synced_count: number;
  models: AIModelCatalogEntry[];
}

export interface AIProviderView {
  id: string;
  name: string;
  protocol: AIProtocol;
  base_url: string;
  endpoint_mode?: AIEndpointMode;
  auth_mode?: AIAuthMode;
  has_api_key: boolean;
  api_key_preview?: string;
  model: string;
  max_tokens: number;
  max_output_tokens?: number;
  max_input_tokens?: number;
  context_window?: number;
  temperature?: number | null;
  top_p?: number | null;
  reasoning_effort?: AIReasoningEffort;
  custom_headers?: AICustomHeaderView[];
  extra_body_json?: string;
  created_at: string;
  updated_at: string;
}

export interface ProviderPreset {
  id: string;
  name: string;
  protocol: AIProtocol;
  base_url: string;
  endpoint_mode?: AIEndpointMode;
  auth_mode?: AIAuthMode;
  default_model: string;
  context_window?: number;
  max_input_tokens?: number;
  max_output_tokens?: number;
  description: string;
}

export interface WebhookChannelView {
  id: string;
  name: string;
  kind: 'feishu' | 'dingtalk' | 'wecom' | 'custom';
  url_masked: string;
  has_secret: boolean;
  enabled: boolean;
}

export type PatrolAnalysisMode =
  | 'builtin'
  | 'external'
  | 'external_with_fallback'
  | 'antigravity_cli'
  | 'antigravity_cli_with_fallback';
export type MCPTokenScope = 'patrol_readonly' | 'ops_propose';

export const ACTIVE_PROVIDER_ANTIGRAVITY_CLI = 'antigravity_cli';

export interface AntigravityCLIConfig {
  enabled: boolean;
  binary_path?: string;
  model?: string;
  effort?: AIReasoningEffort;
  timeout_sec: number;
  patrol_timeout_sec: number;
  max_concurrent_runs: number;
  disable_slash_commands: boolean;
  dangerously_skip_permissions?: boolean;
  updated_at?: string;
}

export interface AntigravityModelOption {
  id: string;
  name: string;
}

export interface AntigravityCLIStatus {
  installed: boolean;
  binary_path?: string;
  version?: string;
  in_docker: boolean;
  workspace_root: string;
  settings_path: string;
  settings_exists: boolean;
  mcp_permission_allowed: boolean;
  workspace_trusted: boolean;
  auth_mode_hint: 'native_account' | 'gemini_api_key' | 'gcp_adc' | 'api_key_missing' | string;
  auth_summary: string;
  required_permission_rule: string;
  active_runs: number;
  max_concurrent_runs: number;
  last_circuit_break_at?: string;
  last_circuit_break_reason?: string;
  issues?: string[];
  ready: boolean;
  models?: AntigravityModelOption[];
}

export interface AntigravityCLITestResult {
  ok: boolean;
  latency_ms: number;
  reply: string;
  model?: string;
  version?: string;
  binary_path?: string;
  conversation_id?: string;
  usage?: AITokenUsage;
}

export interface PatrolConfigView {
  enabled: boolean;
  interval_minutes: number;
  server_ids: string[];
  cpu_warn_percent: number;
  mem_warn_percent: number;
  disk_warn_percent: number;
  ssh_fail_warn_count: number;
  check_listening_ports: boolean;
  check_privileged_users: boolean;
  analysis_mode?: PatrolAnalysisMode;
  external_fallback_minutes?: number;
  notify_pending_approvals?: boolean;
  webhooks: WebhookChannelView[];
}

export interface PatrolStatusView {
  running: boolean;
  vault_ready: boolean;
  analysis_mode?: PatrolAnalysisMode;
  last_run_at?: string;
  next_run_at?: string;
  unread_alerts: number;
  pending_external_count?: number;
  pending_approvals_count?: number;
  analyzing_count?: number;
  analyzing_record_ids?: string[];
}

export interface PatrolFinding {
  server_id: string;
  server_name: string;
  host: string;
  reachable: boolean;
  severity?: 'healthy' | 'warning' | 'critical';
  latency_ms?: number;
  cpu_load_percent?: number;
  mem_percent?: number;
  disk_percent?: number;
  ssh_fail_count_1h?: number;
  new_ports?: string[];
  metrics_summary?: string;
  anomalies?: string[];
}

export interface PatrolRecord {
  id: string;
  trigger: 'scheduled' | 'manual' | 'external_mcp';
  started_at: string;
  completed_at: string;
  status: 'healthy' | 'warning' | 'critical';
  total_servers: number;
  healthy_count: number;
  warning_count: number;
  critical_count: number;
  findings: PatrolFinding[];
  analysis_state?:
    | ''
    | 'none'
    | 'pending_external'
    | 'claimed'
    | 'analyzing'
    | 'completed'
    | 'fallback_completed'
    | 'analysis_failed';
  analysis_error?: string;
  ai_source?: 'builtin' | 'external_mcp' | 'antigravity_cli' | string;
  external_client?: string;
  claimed_by?: string;
  claimed_at?: string;
  external_deadline_at?: string;
  ai_analyzed: boolean;
  ai_analyzed_at?: string;
  ai_model?: string;
  ai_summary?: string;
  ai_root_cause?: string;
  ai_recommendations?: string[];
  deep_evidence?: string[];
  webhook_notified: boolean;
  ai_webhook_notified?: boolean;
  unread: boolean;
}

export interface MCPTokenView {
  id: string;
  name: string;
  client_hint?: 'claude_code' | 'codex' | 'antigravity' | 'cursor' | 'custom' | string;
  scope: MCPTokenScope;
  token_prefix: string;
  allowed_servers: string[];
  enabled: boolean;
  created_at: string;
  last_used_at?: string;
  last_client_name?: string;
  last_client_ip?: string;
  call_count: number;
}

export interface MCPConfigView {
  enabled: boolean;
  desktop_loopback_enabled: boolean;
  desktop_loopback_port: number;
  public_endpoint_hint?: string;
  tokens: MCPTokenView[];
}

export interface MCPRuntimeStatus {
  deploy_mode: 'server' | 'desktop' | string;
  server_endpoint_path: string;
  effective_endpoint_url: string;
  desktop_loopback_running: boolean;
  desktop_loopback_addr?: string;
  desktop_loopback_error?: string;
}

export type ExternalApprovalStepStatus =
  | 'pending'
  | 'blocked'
  | 'running'
  | 'succeeded'
  | 'failed'
  | 'skipped'
  | 'cancelled'
  | 'rejected';

export type ExternalApprovalStatus =
  | 'pending'
  | 'running'
  | 'completed'
  | 'partial_failed'
  | 'failed'
  | 'cancelled'
  | 'rejected'
  | 'approved';

export interface ExternalApprovalStep {
  id: string;
  index: number;
  title?: string;
  tool_name: 'exec_ssh_command' | 'sftp_write_file' | string;
  server_ids: string[];
  server_names: string[];
  risk_level: string;
  reason?: string;
  command?: string;
  timeout_sec?: number;
  file_path?: string;
  new_content?: string;
  diff_preview?: string;
  continue_on_error?: boolean;
  blocked?: boolean;
  blocked_reason?: string;
  selected: boolean;
  status: ExternalApprovalStepStatus;
  execution_out?: string;
  execution_error?: string;
  duration_ms?: number;
  started_at?: string;
  completed_at?: string;
}

export interface ExternalApproval {
  id: string;
  title?: string;
  patrol_record_id?: string;
  token_id: string;
  token_name: string;
  client_name: string;
  tool_name?: 'change_plan' | 'exec_ssh_command' | 'sftp_write_file' | string;
  server_ids: string[];
  server_names: string[];
  risk_level: string;
  reason: string;
  command?: string;
  file_path?: string;
  new_content?: string;
  diff_preview?: string;
  steps?: ExternalApprovalStep[];
  total_steps?: number;
  executable_steps?: number;
  blocked_steps?: number;
  completed_steps?: number;
  failed_steps?: number;
  skipped_steps?: number;
  current_step_index?: number;
  status: ExternalApprovalStatus;
  execution_out?: string;
  execution_error?: string;
  duration_ms?: number;
  webhook_notified?: boolean;
  business_asset_ids?: string[];
  business_event_ids?: string[];
  attack_chain_ids?: string[];
  auto_verify_after_exec?: boolean;
  auto_resolve_on_pass?: boolean;
  dual_verification?: DualVerificationReport;
  created_at: string;
  started_at?: string;
  resolved_at?: string;
}

export interface MCPOverviewResponse {
  mcp_config: MCPConfigView;
  mcp_runtime: MCPRuntimeStatus;
  external_approvals: ExternalApproval[];
  pending_approvals_count: number;
  running_approvals_count?: number;
  pending_patrols_count: number;
  skill_markdown: string;
}

export interface SessionApprovalItem extends AIPendingApproval {
  session_title: string;
  session_scope: 'center' | 'terminal' | string;
  session_server_ids?: string[];
}

export interface UnifiedApprovalsResponse {
  external_approvals: ExternalApproval[];
  session_approvals: SessionApprovalItem[];
  pending_external_count: number;
  running_external_count: number;
  pending_session_count: number;
  pending_total: number;
}

export interface ApprovalSummaryResponse {
  pending_external_count: number;
  running_external_count: number;
  pending_session_count: number;
  pending_total: number;
  patrol_unread: number;
  running_ai_sessions?: number;
}

export interface AgentsMDConfig {
  enabled: boolean;
  content: string;
  revision: number;
  updated_at: string;
}

export interface AIMemoryConfig {
  agents_md_max_chars: number;
  memory_prompt_budget_chars: number;
  compaction_trigger_ratio: number;
  compaction_keep_recent: number;
  auto_sync_monitor_to_memory: boolean;
  auto_record_approved_changes: boolean;
}

export interface HostMemory {
  server_id: string;
  server_name: string;
  summary: string;
  os_arch?: string;
  key_services: string[];
  deploy_paths: string[];
  ports_note?: string;
  constraints?: string;
  notes?: string;
  auto_updated_count: number;
  monitor_synced_at?: string;
  updated_at: string;
}

export type AIMemoryCategory = 'preference' | 'topology' | 'incident' | 'change' | 'lesson';

export interface AIMemoryEntry {
  id: string;
  scope: 'global' | 'server';
  server_ids: string[];
  category: AIMemoryCategory;
  title: string;
  content: string;
  tags: string[];
  pinned: boolean;
  importance: number;
  source: 'manual' | 'ai' | 'approval' | string;
  source_session_id?: string;
  use_count: number;
  last_used_at?: string;
  created_at: string;
  updated_at: string;
}

export interface AIAgentsMDProposal {
  id: string;
  session_id: string;
  reason: string;
  summary: string;
  proposed_content: string;
  diff_preview: string;
  status: 'pending' | 'accepted' | 'dismissed';
  created_at: string;
  resolved_at?: string;
}

export interface AIRunbook {
  id: string;
  title: string;
  category: string;
  tags: string[];
  symptom: string;
  root_cause: string;
  diagnostic_steps: string[];
  fix_commands: string[];
  verification?: string;
  linked_snippet_id?: string;
  source_session_id?: string;
  created_at: string;
  updated_at: string;
}

export interface AIToolCallRecord {
  id: string;
  name: string;
  arguments: string;
  summary?: string;
  risk_level: 'readonly' | 'mutating' | 'blocked';
  status:
    | 'running'
    | 'completed'
    | 'pending_approval'
    | 'approved'
    | 'rejected'
    | 'blocked'
    | 'interrupted'
    | 'error';
  output?: string;
  duration_ms?: number;
}

export interface AIPendingApproval {
  id: string;
  session_id: string;
  tool_call_id: string;
  tool_name: string;
  risk_level: string;
  reason: string;
  server_ids: string[];
  server_names: string[];
  command?: string;
  file_path?: string;
  new_content?: string;
  diff_preview?: string;
  status: 'pending' | 'approved' | 'rejected';
  execution_out?: string;
  created_at: string;
  resolved_at?: string;
}

export interface AIRunbookProposal {
  id: string;
  session_id: string;
  title: string;
  category: string;
  symptom: string;
  root_cause: string;
  diagnostic_steps: string[];
  fix_commands: string[];
  verification?: string;
  status: 'pending' | 'accepted' | 'dismissed';
  saved_runbook_id?: string;
  created_at: string;
}

export interface AIChatMessage {
  id: string;
  role: 'user' | 'assistant' | 'tool';
  content: string;
  reasoning_content?: string;
  usage?: AITokenUsage;
  tool_calls?: AIToolCallRecord[];
  tool_call_id?: string;
  tool_name?: string;
  is_error?: boolean;
  timestamp: string;
}

export interface AISessionRunSnapshot {
  run_id: string;
  session_id: string;
  kind: 'chat' | 'approval' | string;
  status: 'running' | 'completed' | 'cancelled' | 'error' | string;
  engine?: string;
  started_at: string;
  updated_at: string;
  finished_at?: string;
  user_message?: string;
  delta?: string;
  reasoning?: string;
  tools?: AIToolCallRecord[];
  error?: string;
  cancelled?: boolean;
}

export interface AIChatSessionSummary {
  id: string;
  title: string;
  scope: 'center' | 'terminal';
  engine?: string;
  server_ids: string[];
  mode: AIExecutionMode;
  message_count: number;
  pending_approval_count: number;
  pending_agents_md_proposal_count?: number;
  compaction_count?: number;
  running?: boolean;
  run_started_at?: string;
  run_kind?: 'chat' | 'approval' | string;
  updated_at: string;
}

export interface AIChatSession {
  id: string;
  title: string;
  scope: 'center' | 'terminal';
  engine?: string;
  antigravity_conversation_id?: string;
  server_ids: string[];
  mode: AIExecutionMode;
  messages: AIChatMessage[];
  pending_approvals: AIPendingApproval[];
  runbook_proposals: AIRunbookProposal[];
  agents_md_proposals?: AIAgentsMDProposal[];
  compacted_summary?: string;
  compacted_until_count?: number;
  compacted_at?: string;
  compaction_count?: number;
  created_at: string;
  updated_at: string;
}

export interface ContextHostItem {
  server_id: string;
  server_name: string;
  has_memory: boolean;
  summary?: string;
  os_arch?: string;
  key_services?: string[];
  has_constraints: boolean;
  constraints?: string;
  ports_note?: string;
  monitor_synced_at?: string;
}

export interface ContextMemoryItem {
  id: string;
  scope: 'global' | 'server' | string;
  category: AIMemoryCategory | string;
  title: string;
  preview: string;
  pinned: boolean;
  importance: number;
  source: string;
  server_ids?: string[];
}

export interface ContextMonitorItem {
  server_id: string;
  server_name: string;
  reachable: boolean;
  health_level: string;
  cpu_percent: number;
  mem_percent: number;
  disk_percent: number;
  latency_ms: number;
  alert_count: number;
  collected_at: string;
}

export interface CompactionInfo {
  triggered: boolean;
  mode: 'llm' | 'fallback' | 'noop' | 'reset';
  compacted_until_count: number;
  total_messages: number;
  compaction_count: number;
  summary_chars: number;
  estimated_tokens_before: number;
  estimated_tokens_after: number;
  compacted_at?: string;
}

export interface SessionContextInspection {
  session_id: string;
  provider_name?: string;
  model?: string;
  agents_md_enabled: boolean;
  agents_md_revision: number;
  agents_md_chars: number;
  agents_md_max_chars: number;
  agents_md_truncated: boolean;
  host_memories: ContextHostItem[];
  injected_memories: ContextMemoryItem[];
  total_memories_count: number;
  memory_budget_chars: number;
  memory_used_chars: number;
  live_monitors: ContextMonitorItem[];
  firing_alerts_count: number;
  runbook_count: number;
  total_messages: number;
  uncompacted_messages: number;
  compacted_until_count: number;
  compaction_count: number;
  compacted_at?: string;
  compacted_summary?: string;
  estimated_system_tokens: number;
  estimated_summary_tokens: number;
  estimated_history_tokens: number;
  estimated_total_tokens: number;
  context_window_tokens: number;
  max_input_tokens?: number;
  max_output_tokens?: number;
  compaction_threshold_tokens: number;
  usage_percent: number;
  needs_compaction: boolean;
  last_usage?: AITokenUsage;
  session_total_usage?: AITokenUsage;
}

export interface AIOverviewResponse {
  active_provider_id: string;
  default_mode: AIExecutionMode;
  providers: AIProviderView[];
  antigravity_cli?: AntigravityCLIConfig;
  antigravity_cli_status?: AntigravityCLIStatus;
  presets: ProviderPreset[];
  model_catalog?: AIModelCatalogOverview;
  agents_md: AgentsMDConfig;
  agents_md_template: string;
  memory_config: AIMemoryConfig;
  patrol_config: PatrolConfigView;
  patrol_status: PatrolStatusView;
  patrol_records: PatrolRecord[];
  mcp_config?: MCPConfigView;
  mcp_runtime?: MCPRuntimeStatus;
  external_approvals?: ExternalApproval[];
  pending_external_approvals?: number;
  skill_markdown?: string;
  host_memories: HostMemory[];
  memories: AIMemoryEntry[];
  runbooks: AIRunbook[];
  sessions: AIChatSessionSummary[];
  active_runs?: AISessionRunSnapshot[];
}

export interface AIStreamEvent {
  type:
    | 'run_snapshot'
    | 'delta'
    | 'reasoning_delta'
    | 'tool_start'
    | 'tool_result'
    | 'approval_required'
    | 'memory_updated'
    | 'memory_saved'
    | 'runbook_proposed'
    | 'agents_md_proposed'
    | 'context_compacted'
    | 'session_sync'
    | 'done'
    | 'error';
  delta?: string;
  reasoning_delta?: string;
  usage?: AITokenUsage;
  tool?: AIToolCallRecord;
  approval?: AIPendingApproval;
  memory?: HostMemory;
  memory_entry?: AIMemoryEntry;
  proposal?: AIRunbookProposal;
  agents_md_proposal?: AIAgentsMDProposal;
  compaction?: CompactionInfo;
  session?: AIChatSession;
  run?: AISessionRunSnapshot;
  cancelled?: boolean;
  error?: string;
}

// ============================================================================
// GitHub Release Auto-Detection, China Acceleration Mirrors & Self-Update Types
// ============================================================================

export interface MirrorNode {
  id: string;
  name: string;
  prefix: string;
  region: 'global' | 'cn' | string;
  supports_api?: boolean;
  is_custom?: boolean;
}

export interface MirrorProbeResult {
  id: string;
  name: string;
  prefix: string;
  region: 'global' | 'cn' | string;
  is_custom?: boolean;
  reachable: boolean;
  latency_ms: number;
  error?: string;
  checked_at?: string;
}

export interface ReleaseAsset {
  name: string;
  size: number;
  download_url: string;
}

export interface ReleaseInfo {
  tag_name: string;
  name: string;
  body: string;
  html_url: string;
  published_at?: string;
  prerelease: boolean;
  assets: ReleaseAsset[];
  source: string;
}

export interface UpdateCapabilities {
  deploy_mode: 'server' | 'desktop' | string;
  in_docker: boolean;
  can_self_update: boolean;
  cannot_update_reason?: string;
  executable_path?: string;
  asset_name?: string;
  goos: string;
  goarch: string;
}

export type UpdateJobStage =
  | 'idle'
  | 'probing'
  | 'downloading'
  | 'verifying'
  | 'self_checking'
  | 'replacing'
  | 'restarting'
  | 'completed'
  | 'failed';

export interface UpdateJobState {
  stage: UpdateJobStage;
  target_version?: string;
  asset_name?: string;
  mirror_id?: string;
  mirror_name?: string;
  downloaded_bytes: number;
  total_bytes: number;
  speed_bps: number;
  progress_percent: number;
  expected_sha256?: string;
  checksum_source?: string;
  message?: string;
  error?: string;
  started_at?: string;
  updated_at?: string;
}

export interface DockerMirrorCommand {
  name: string;
  image: string;
  command: string;
}

export interface DockerUpgradeCommands {
  tag: string;
  official_image: string;
  official_pull: string;
  compose_upgrade: string;
  china_mirrors: DockerMirrorCommand[];
}

export interface UpdateOverviewResponse {
  ok?: boolean;
  error?: string;
  current: VersionInfo;
  capabilities: UpdateCapabilities;
  settings: UpdateSettings;
  latest_release?: ReleaseInfo;
  update_available: boolean;
  skipped: boolean;
  checking: boolean;
  last_checked_at?: string;
  next_check_at?: string;
  last_error?: string;
  active_mirror?: MirrorProbeResult;
  mirrors: MirrorProbeResult[];
  builtin_mirrors: MirrorNode[];
  job: UpdateJobState;
  docker_commands?: DockerUpgradeCommands;
  active_ssh_tabs?: number;
}

// ============================================================================
// 7x24 Vulnerability Monitor (Official Security Advisory Rolling Feed)
// ============================================================================

export type VulnSeverity = 'critical' | 'high' | 'medium' | 'low' | 'unknown';

export interface VulnCustomApp {
  id: string;
  name: string;
  category: string;
  kind: 'github_repo' | 'osv_package';
  repo?: string;
  ecosystem?: string;
  package_name?: string;
  enabled: boolean;
  created_at?: string;
}

export interface VulnSettingsView {
  enabled: boolean;
  sync_interval_minutes: number;
  retention_days: number;
  max_records: number;
  watched_app_ids: string[];
  custom_apps: VulnCustomApp[];
  has_http_proxy: boolean;
  http_proxy_display?: string;
  has_github_token: boolean;
  notify_webhook: boolean;
  notify_min_severity: VulnSeverity;
  notify_kev_only: boolean;
  notify_only_affected?: boolean;
  reuse_ai_patrol_webhook: boolean;
  has_custom_webhook: boolean;
  custom_webhook_display?: string;
}

export interface VulnSettingsUpdatePayload {
  enabled?: boolean;
  sync_interval_minutes?: number;
  retention_days?: number;
  max_records?: number;
  watched_app_ids?: string[];
  custom_apps?: VulnCustomApp[];
  http_proxy_url?: string;
  clear_http_proxy?: boolean;
  github_token?: string;
  clear_github_token?: boolean;
  notify_webhook?: boolean;
  notify_min_severity?: VulnSeverity;
  notify_kev_only?: boolean;
  notify_only_affected?: boolean;
  reuse_ai_patrol_webhook?: boolean;
  custom_webhook_url?: string;
  clear_custom_webhook?: boolean;
}

export interface VulnAffectedRange {
  ecosystem?: string;
  package_name?: string;
  introduced?: string;
  fixed?: string;
  last_affected?: string;
  range_text?: string;
  fixed_versions?: string[];
}

export interface VulnReference {
  type?: string;
  url: string;
  label?: string;
}

export type VulnExploitabilityTier =
  | 'exploitable_now'
  | 'mitigated_internal'
  | 'scheduled_upgrade'
  | 'not_affected'
  | 'unknown';

export interface VulnAffectedTarget {
  server_id: string;
  server_name: string;
  asset_id?: string;
  asset_name?: string;
  component_id: string;
  component_name?: string;
  installed_version: string;
  distro_package?: string;
  fixed_version?: string;
  tier: VulnExploitabilityTier;
  public_exposed: boolean;
  mitigations?: string[];
  reason?: string;
  blast_radius?: string;
}

export interface VulnExploitabilityAssessment {
  tier: VulnExploitabilityTier;
  affected_host_count: number;
  affected_asset_count: number;
  targets?: VulnAffectedTarget[];
  summary?: string;
  blast_radius?: string;
  mitigations?: string[];
  evaluated_at: string;
}

export interface VulnAIAnalysis {
  summary_zh: string;
  impact_zh?: string;
  fix_steps_zh?: string[];
  verification_cmd?: string;
  raw_markdown?: string;
  model?: string;
  generated_at: string;
}

export interface VulnAdvisory {
  id: string;
  cve_id?: string;
  ghsa_id?: string;
  aliases?: string[];
  app_ids: string[];
  app_names: string[];
  categories: string[];
  title: string;
  summary: string;
  details?: string;
  severity: VulnSeverity;
  cvss_score?: number;
  cvss_vector?: string;
  cwe_ids?: string[];
  ecosystem?: string;
  package_name?: string;
  cpe_hints?: string[];
  affected_text?: string;
  fixed_version?: string;
  fixed_versions?: string[];
  has_fix: boolean;
  affected_ranges?: VulnAffectedRange[];
  is_kev: boolean;
  kev_date_added?: string;
  kev_due_date?: string;
  kev_action?: string;
  sources: string[];
  primary_source: string;
  official_url?: string;
  references?: VulnReference[];
  published_at: string;
  modified_at: string;
  first_seen_at: string;
  last_synced_at: string;
  is_read: boolean;
  is_starred: boolean;
  is_ignored: boolean;
  is_new: boolean;
  ai_analysis?: VulnAIAnalysis;
  exploitability?: VulnExploitabilityAssessment;
}

export interface VulnSourceStatus {
  id: string;
  name: string;
  kind: string;
  url?: string;
  ok: boolean;
  item_count: number;
  duration_ms: number;
  last_sync_at?: string;
  last_error?: string;
}

export interface VulnAppCategoryInfo {
  id: string;
  label: string;
  order: number;
}

export interface VulnAppPreset {
  id: string;
  name: string;
  description: string;
  app_ids: string[];
}

export interface VulnAppDefinition {
  id: string;
  name: string;
  category: string;
  category_label: string;
  vendor: string;
  description: string;
  homepage?: string;
  default_watched: boolean;
  is_custom?: boolean;
  watched: boolean;
  osv_packages?: { ecosystem: string; name: string }[];
  github_repos?: string[];
  vendor_feed_id?: string;
}

export interface VulnKPIStats {
  total: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  unknown: number;
  kev: number;
  has_fix: number;
  recent_7d: number;
  unread_total: number;
  unread_critical_high: number;
  starred_total: number;
  sources_ok: number;
  sources_total: number;
  exploitable_now?: number;
  mitigated_internal?: number;
  scheduled_upgrade?: number;
  not_affected?: number;
  scanned_hosts?: number;
}

export interface VulnRuntimeStatus {
  syncing: boolean;
  last_sync_at?: string;
  next_sync_at?: string;
  last_error?: string;
  last_new_count: number;
  source_status: VulnSourceStatus[];
  watched_count: number;
  catalog_total: number;
}

export interface VulnOverviewResponse {
  advisories: VulnAdvisory[];
  total_matched: number;
  has_more: boolean;
  new_since_count: number;
  ticker: VulnAdvisory[];
  kpi: VulnKPIStats;
  settings: VulnSettingsView;
  catalog: VulnAppDefinition[];
  categories: VulnAppCategoryInfo[];
  presets: VulnAppPreset[];
  runtime: VulnRuntimeStatus;
}

export interface VulnSyncResult {
  ok: boolean;
  fetched_count: number;
  new_count: number;
  error?: string;
  runtime: VulnRuntimeStatus;
}

// ============================================================================
// QQ Open Platform API v2 WebSocket Event Notification Types
// ============================================================================

export type QQBotTargetType = 'c2c' | 'group' | 'channel';

export type QQBotGatewayState =
  | 'disabled'
  | 'connecting'
  | 'identifying'
  | 'resuming'
  | 'connected'
  | 'reconnecting'
  | 'error'
  | 'stopped_error';

export interface QQBotTarget {
  id: string;
  name: string;
  target_type: QQBotTargetType;
  target_id: string;
  guild_id?: string;
  enabled: boolean;
  created_at: string;
}

export interface QQBotSettingsView {
  enabled: boolean;
  app_id: string;
  has_app_secret: boolean;
  app_secret_preview?: string;
  sandbox: boolean;
  api_base_url?: string;
  token_base_url?: string;
  effective_api_base_url: string;
  effective_token_base_url: string;
  intents: number;
  shard_id: number;
  shard_count: number;
  message_format: 'text' | 'markdown';
  push_mode: 'proactive' | 'passive_prefer';
  allow_bot_commands: boolean;
  notify_monitor_alerts: boolean;
  notify_ai_patrol: boolean;
  notify_external_approvals: boolean;
  notify_vuln_advisories: boolean;
  targets: QQBotTarget[];
}

export interface QQBotSettingsUpdatePayload {
  enabled?: boolean;
  app_id?: string;
  app_secret?: string;
  clear_app_secret?: boolean;
  sandbox?: boolean;
  api_base_url?: string;
  token_base_url?: string;
  intents?: number;
  shard_id?: number;
  shard_count?: number;
  message_format?: 'text' | 'markdown';
  push_mode?: 'proactive' | 'passive_prefer';
  allow_bot_commands?: boolean;
  notify_monitor_alerts?: boolean;
  notify_ai_patrol?: boolean;
  notify_external_approvals?: boolean;
  notify_vuln_advisories?: boolean;
}

export interface QQBotBindCodeInfo {
  code: string;
  expires_at: string;
}

export interface QQBotRuntimeStatus {
  state: QQBotGatewayState;
  connected: boolean;
  gateway_url?: string;
  bot_user_id?: string;
  bot_username?: string;
  session_id_masked?: string;
  last_seq: number;
  shard: [number, number];
  recommended_shards?: number;
  session_total?: number;
  session_remaining?: number;
  heartbeat_interval_ms?: number;
  heartbeat_latency_ms?: number;
  last_heartbeat_ack_at?: string;
  connected_since?: string;
  reconnect_count: number;
  resume_count: number;
  events_received: number;
  push_success_count: number;
  push_failure_count: number;
  last_push_at?: string;
  last_push_error?: string;
  last_error?: string;
  active_bind_code?: QQBotBindCodeInfo;
}

export interface QQBotDiscoveredTarget {
  target_type: QQBotTargetType;
  target_id: string;
  guild_id?: string;
  label?: string;
  last_event_type?: string;
  last_message_preview?: string;
  proactive_rejected?: boolean;
  last_seen_at: string;
  hit_count: number;
}

export interface QQBotEventRecord {
  id: string;
  seq?: number;
  op: number;
  event_type: string;
  target_type?: QQBotTargetType;
  target_id?: string;
  sender?: string;
  summary?: string;
  received_at: string;
}

export interface QQBotPushRecord {
  id: string;
  category: string;
  title: string;
  target_type: QQBotTargetType;
  target_id: string;
  target_name?: string;
  mode: string;
  success: boolean;
  error?: string;
  sent_at: string;
}

export interface QQBotIntentOption {
  key: string;
  name: string;
  bit: number;
  value: number;
  description: string;
  recommended?: boolean;
  private_only?: boolean;
}

export interface QQBotProbeResult {
  ok: boolean;
  latency_ms: number;
  gateway_url: string;
  recommended_shards?: number;
  session_total?: number;
  session_remaining?: number;
  heartbeat_interval_ms?: number;
}

export interface QQBotTargetDeliveryResult {
  target_id: string;
  target_type: QQBotTargetType;
  target_name: string;
  mode: string;
  success: boolean;
  audit_pending?: boolean;
  fallback_plain?: boolean;
  error?: string;
}

export interface QQBotDispatchSummary {
  total: number;
  sent: number;
  failed: number;
  results: QQBotTargetDeliveryResult[];
}

export interface QQBotOverviewResponse {
  settings: QQBotSettingsView;
  runtime: QQBotRuntimeStatus;
  discovered_targets: QQBotDiscoveredTarget[];
  recent_events: QQBotEventRecord[];
  push_history: QQBotPushRecord[];
  intent_catalog: QQBotIntentOption[];
}

// ============================================================================
// NewAPI Security & Attack Monitor Types
// ============================================================================

export type NewAPIThreatLevel = 'safe' | 'elevated' | 'under_attack' | 'critical' | 'unknown';

export type NewAPIFaultDomain =
  | 'healthy'
  | 'container_down'
  | 'app_unresponsive'
  | 'proxy_or_network_error'
  | 'tls_warning'
  | 'degraded'
  | 'unknown';

export interface NewAPIRule {
  kind: string;
  category: string;
  name: string;
  description: string;
  unit?: string;
  enabled: boolean;
  state_based?: boolean;
  lower_is_worse?: boolean;
  warning_threshold: number;
  critical_threshold: number;
  window_minutes?: number;
}

export interface NewAPIInstanceView {
  id: string;
  name: string;
  server_id: string;
  enabled: boolean;
  container_id?: string;
  container_name: string;
  container_image?: string;
  container_port: number;
  loopback_url?: string;
  site_url?: string;
  check_homepage: boolean;
  skip_tls_verify: boolean;
  custom_user_agent?: string;
  custom_header_keys: string[];
  has_http_proxy: boolean;
  http_proxy_display?: string;
  reverse_proxy_type: string;
  access_log_path?: string;
  sensitive_ports: number[];
  trusted_ips: string[];
  admin_api_endpoint?: string;
  has_admin_token: boolean;
  admin_user_id: number;
  auto_discovered: boolean;
  notes?: string;
  created_at: string;
  updated_at: string;
}

export interface NewAPISettingsView {
  enabled: boolean;
  interval_sec: number;
  admin_api_interval_sec: number;
  discovery_interval_min: number;
  max_log_lines_per_sweep: number;
  overload_cpu_threshold: number;
  retention_points: number;
  max_events: number;
  trusted_ips: string[];
  sync_to_alert_center: boolean;
  notify_webhook: boolean;
  reuse_monitor_webhook: boolean;
  reuse_ai_patrol_webhook: boolean;
  notify_qqbot: boolean;
  has_custom_webhook: boolean;
  custom_webhook_display?: string;
  rules: NewAPIRule[];
  instances: NewAPIInstanceView[];
  ignored_discoveries: string[];
}

export interface NewAPIDiscoveredCandidate {
  key: string;
  server_id: string;
  server_name: string;
  server_host: string;
  container_id?: string;
  container_name: string;
  container_image?: string;
  container_state: string;
  container_status?: string;
  detected_port: number;
  inferred_site_url?: string;
  inferred_loopback_url?: string;
  inferred_proxy?: string;
  inferred_log_path?: string;
  sensitive_ports?: number[];
  confidence: 'high' | 'medium' | string;
  match_reasons: string[];
  api_status_version?: string;
  system_name?: string;
  discovered_at: string;
}

export interface NewAPIContainerStatus {
  found: boolean;
  container_id?: string;
  container_name?: string;
  image?: string;
  state: string;
  status_text?: string;
  health?: string;
  running: boolean;
  oom_killed: boolean;
  exit_code: number;
  restart_count: number;
  restart_delta: number;
  started_at?: string;
  uptime_sec?: number;
  cpu_percent?: number;
  mem_used_mb?: number;
  mem_limit_mb?: number;
  mem_percent?: number;
  exposed_publicly: boolean;
  public_bindings?: string[];
}

export interface NewAPISiteProbeStatus {
  configured: boolean;
  url?: string;
  reachable: boolean;
  status_code: number;
  latency_ms: number;
  tls_enabled: boolean;
  tls_valid: boolean;
  tls_expiry_at?: string;
  tls_days_left: number;
  tls_issuer?: string;
  api_status_ok: boolean;
  api_version?: string;
  system_name?: string;
  homepage_ok: boolean;
  error?: string;
  checked_at?: string;
}

export interface NewAPILoopbackStatus {
  checked: boolean;
  url?: string;
  reachable: boolean;
  status_code: number;
  latency_ms: number;
  api_status_ok: boolean;
  error?: string;
}

export interface NewAPIAttackerStat {
  ip: string;
  total_hits: number;
  attack_hits: number;
  login_fails?: number;
  api_key_fails?: number;
  scan_hits?: number;
  port_attempts?: number;
  rate_limited_429?: number;
  top_rules?: string[];
  sample_paths?: string[];
  max_severity: AlertSeverity;
  is_private_or_cdn?: boolean;
  geo?: IPGeoInfo;
  last_seen_at: string;
}

export interface NewAPITargetHit {
  target: string;
  kind: 'path' | 'port' | string;
  category: string;
  hits: number;
  unique_ip: number;
}

export interface NewAPIPortExposure {
  port: number;
  service_label: string;
  listening: boolean;
  public_exposed: boolean;
  bind_addr?: string;
  process?: string;
  recent_attempts: number;
  active_conns: number;
  syn_recv_conns: number;
}

export interface NewAPIBusinessTelemetry {
  enabled: boolean;
  polled_at?: string;
  recent_log_count: number;
  recent_error_logs: number;
  window_quota_used: number;
  baseline_quota: number;
  recent_new_users: number;
  total_channels: number;
  disabled_channels: number;
  auto_disabled_channels: number;
  error?: string;
}

export interface NewAPIInstanceSnapshot {
  instance_id: string;
  instance_name: string;
  server_id: string;
  server_name: string;
  server_host: string;
  collected_at: string;
  collect_duration_ms: number;
  threat_level: NewAPIThreatLevel;
  threat_score: number;
  fault_domain: NewAPIFaultDomain;
  fault_summary: string;
  container: NewAPIContainerStatus;
  site: NewAPISiteProbeStatus;
  loopback: NewAPILoopbackStatus;
  log_source_used?: string;
  resolved_log_path?: string;
  lines_scanned: number;
  window_requests: number;
  window_4xx: number;
  window_5xx: number;
  window_429: number;
  window_attack_hits: number;
  window_login_fail: number;
  window_api_key_fail: number;
  window_scan_hits: number;
  window_port_attempts: number;
  active_event_count: number;
  top_attackers?: NewAPIAttackerStat[];
  top_targets?: NewAPITargetHit[];
  sensitive_ports?: NewAPIPortExposure[];
  business: NewAPIBusinessTelemetry;
  load_shedding_active: boolean;
  load_shedding_reason?: string;
  host_cpu_percent?: number;
  error?: string;
}

export interface NewAPISamplePoint {
  ts: string;
  site_ok: boolean;
  ctr_ok: boolean;
  site_ms: number;
  loop_ms?: number;
  req: number;
  atk: number;
  s4xx?: number;
  s5xx?: number;
  s429?: number;
  port_try?: number;
  threat: number;
}

export interface NewAPISecurityEvent {
  id: string;
  dedup_key: string;
  instance_id: string;
  instance_name: string;
  server_id: string;
  server_name: string;
  category: string;
  rule_kind: string;
  rule_name: string;
  severity: AlertSeverity;
  status: AlertStatus;
  title: string;
  summary: string;
  metric_text?: string;
  threshold_text?: string;
  data_source: string;
  source_ips?: string[];
  ip_geos?: Record<string, IPGeoInfo>;
  target_paths?: string[];
  target_ports?: number[];
  hit_count: number;
  evidence_samples?: string[];
  first_seen_at: string;
  last_seen_at: string;
  acknowledged_at?: string;
  resolved_at?: string;
}

export interface NewAPIRuntimeStatus {
  running: boolean;
  enabled: boolean;
  discovering: boolean;
  in_flight_count: number;
  interval_sec: number;
  admin_api_interval_sec: number;
  overload_cpu_threshold: number;
  last_sweep_at?: string;
  next_sweep_at?: string;
  last_discovery_at?: string;
  last_discovery_error?: string;
}

export interface NewAPIOverviewKPI {
  total_instances: number;
  enabled_instances: number;
  healthy_containers: number;
  abnormal_containers: number;
  healthy_sites: number;
  abnormal_sites: number;
  expiring_tls_count: number;
  active_events: number;
  critical_events: number;
  undiscovered_count: number;
  unique_attacker_ips: number;
  load_shedding_count: number;
  window_attack_hits: number;
  window_requests: number;
}

export interface NewAPIInstanceCardItem {
  instance: NewAPIInstanceView;
  server_name: string;
  server_host: string;
  snapshot?: NewAPIInstanceSnapshot;
  sparkline: NewAPISamplePoint[];
}

export interface NewAPIOverviewResponse {
  runtime: NewAPIRuntimeStatus;
  settings: NewAPISettingsView;
  kpi: NewAPIOverviewKPI;
  discoveries: NewAPIDiscoveredCandidate[];
  instances: NewAPIInstanceCardItem[];
  events: NewAPISecurityEvent[];
  top_attackers: NewAPIAttackerStat[];
}

export interface NewAPIInstanceDetailResponse {
  instance: NewAPIInstanceView;
  server_name: string;
  server_host: string;
  snapshot?: NewAPIInstanceSnapshot;
  series: NewAPISamplePoint[];
  events: NewAPISecurityEvent[];
}

export interface NewAPIInstanceMutationPayload {
  id?: string;
  name: string;
  server_id: string;
  enabled?: boolean;
  container_id?: string;
  container_name: string;
  container_image?: string;
  container_port: number;
  loopback_url?: string;
  site_url?: string;
  check_homepage?: boolean;
  skip_tls_verify?: boolean;
  custom_user_agent?: string;
  custom_headers?: Record<string, string>;
  clear_custom_headers?: boolean;
  http_proxy_url?: string;
  clear_http_proxy?: boolean;
  reverse_proxy_type?: string;
  access_log_path?: string;
  sensitive_ports?: number[];
  trusted_ips?: string[];
  admin_api_endpoint?: string;
  admin_token?: string;
  clear_admin_token?: boolean;
  admin_user_id?: number;
  auto_discovered?: boolean;
  notes?: string;
  inspect_now?: boolean;
}

export interface NewAPIPolicyUpdatePayload {
  enabled?: boolean;
  interval_sec?: number;
  admin_api_interval_sec?: number;
  discovery_interval_min?: number;
  max_log_lines_per_sweep?: number;
  overload_cpu_threshold?: number;
  retention_points?: number;
  max_events?: number;
  trusted_ips?: string[];
  sync_to_alert_center?: boolean;
  notify_webhook?: boolean;
  reuse_monitor_webhook?: boolean;
  reuse_ai_patrol_webhook?: boolean;
  notify_qqbot?: boolean;
  custom_webhook_url?: string;
  clear_custom_webhook?: boolean;
  rules?: NewAPIRule[];
}

// ============================================================================
// Unified 7x24 Business & Defense-in-Depth Security Monitor Types
// ============================================================================

export type BusinessKind =
  | 'newapi'
  | 'web_api'
  | 'private_admin'
  | 'cms_edge'
  | 'tunnel_mesh'
  | 'data_internal'
  | 'retired';

export type BusinessSensitivityGroup =
  | 'core'
  | 'private_admin'
  | 'edge'
  | 'tunnel'
  | 'internal'
  | 'retired';

export type BusinessThreatLevel = 'safe' | 'elevated' | 'under_attack' | 'critical' | 'unknown';

export type BusinessFaultDomain =
  | 'healthy'
  | 'container_down'
  | 'service_down'
  | 'app_unresponsive'
  | 'proxy_or_network_error'
  | 'tls_warning'
  | 'degraded'
  | 'resurrected'
  | 'unknown';

export interface BusinessRule {
  kind: string;
  category: string;
  name: string;
  description: string;
  unit?: string;
  enabled: boolean;
  state_based?: boolean;
  lower_is_worse?: boolean;
  warning_threshold: number;
  critical_threshold: number;
  window_minutes?: number;
}

export interface BusinessAssetView {
  id: string;
  name: string;
  kind: BusinessKind;
  sensitivity_group: BusinessSensitivityGroup;
  enabled: boolean;
  server_id?: string;
  peer_server_ids: string[];
  domains: string[];
  site_url?: string;
  health_path?: string;
  loopback_url?: string;
  origin_ip?: string;
  behind_cdn: boolean;
  cdn_provider?: string;
  check_homepage: boolean;
  skip_tls_verify: boolean;
  active_mutation_probe: boolean;
  protected_paths: string[];
  custom_user_agent?: string;
  custom_header_keys: string[];
  has_http_proxy: boolean;
  http_proxy_display?: string;
  container_id?: string;
  container_name?: string;
  container_image?: string;
  container_port?: number;
  service_name?: string;
  reverse_proxy_type: string;
  proxy_config_path?: string;
  access_log_path?: string;
  web_root?: string;
  cms_type?: string;
  auth_hardening: string[];
  tunnel_tech?: string;
  tunnel_control_port?: number;
  tunnel_config_path?: string;
  tunnel_client_config_path?: string;
  tunnel_dashboard_port?: number;
  tunnel_allowed_ports: string[];
  mesh_expected_subnets: string[];
  expected_public_ports: number[];
  sensitive_ports: number[];
  trusted_ips: string[];
  cc_ignore_paths?: string[];
  admin_api_endpoint?: string;
  has_admin_token: boolean;
  admin_user_id: number;
  retired_targets: string[];
  auto_discovered: boolean;
  notes?: string;
  created_at: string;
  updated_at: string;
}

export interface ContainerExemptionRule {
  container: string;
  allowed_checks: string[];
  note?: string;
}

export interface HostAuditPolicy {
  allow_ssh_password_auth?: boolean;
  allow_firewall_inactive?: boolean;
  ignore_private_ssh_new_ip?: boolean;
  expected_local_ports?: number[];
  expected_public_ports?: number[];
  container_exemptions?: ContainerExemptionRule[];
  exempted_rules?: string[];
  notes?: string;
}

export interface BusinessAssetRedetectRequest {
  asset_id?: string;
  server_id: string;
  kind?: BusinessKind | string;
  container_name?: string;
  container_port?: number;
  loopback_url?: string;
}

export interface BusinessRedetectSiteCandidate {
  site_url: string;
  domains?: string[];
  source: 'vhost_matched' | 'api_status' | 'vhost_other' | string;
  source_label: string;
  proxy_type?: string;
  config_path?: string;
  access_log_path?: string;
  upstream_targets?: string[];
  recommended?: boolean;
}

export interface BusinessAssetRedetectResult {
  server_id: string;
  server_name: string;
  container_name?: string;
  container_port?: number;
  loopback_url?: string;
  recommended_site_url?: string;
  domains?: string[];
  reverse_proxy_type?: string;
  proxy_config_path?: string;
  access_log_path?: string;
  api_status_version?: string;
  system_name?: string;
  server_address?: string;
  match_reasons?: string[];
  site_candidates: BusinessRedetectSiteCandidate[];
}

export interface BusinessSettingsView {
  enabled: boolean;
  interval_sec: number;
  posture_interval_min: number;
  active_probe_interval_min: number;
  admin_api_interval_sec: number;
  discovery_interval_min: number;
  max_log_lines_per_sweep: number;
  overload_cpu_threshold: number;
  retention_points: number;
  max_events: number;
  probe_server_id?: string;
  has_global_http_proxy: boolean;
  global_http_proxy_display?: string;
  probe_allow_header_name?: string;
  has_probe_allow_header_value: boolean;
  active_mutation_global_enabled: boolean;
  probe_max_qps: number;
  trusted_ips: string[];
  trusted_cdn_cidrs: string[];
  cc_ignore_paths?: string[];
  ct_monitor_enabled?: boolean;
  ct_interval_hours?: number;
  ct_allowed_subdomains?: string[];
  backup_targets?: BusinessBackupTarget[];
  sync_to_alert_center: boolean;
  notify_webhook: boolean;
  reuse_monitor_webhook: boolean;
  reuse_ai_patrol_webhook: boolean;
  notify_qqbot: boolean;
  has_custom_webhook: boolean;
  custom_webhook_display?: string;
  rules: BusinessRule[];
  assets: BusinessAssetView[];
  host_policies?: Record<string, HostAuditPolicy>;
  ignored_discoveries: string[];
}

export interface BusinessDiscoveredCandidate {
  key: string;
  kind: BusinessKind;
  suggested_group: BusinessSensitivityGroup;
  name: string;
  server_id: string;
  server_name: string;
  server_host: string;
  container_id?: string;
  container_name?: string;
  container_image?: string;
  container_state?: string;
  container_status?: string;
  service_name?: string;
  detected_port?: number;
  domains?: string[];
  inferred_site_url?: string;
  inferred_loopback_url?: string;
  inferred_proxy?: string;
  inferred_log_path?: string;
  inferred_config_path?: string;
  inferred_web_root?: string;
  tunnel_tech?: string;
  sensitive_ports?: number[];
  confidence: 'high' | 'medium' | string;
  match_reasons: string[];
  api_status_version?: string;
  system_name?: string;
  discovered_at: string;
}

export interface HostBlackhole443Result {
  checked: boolean;
  target_ip?: string;
  port_443_open: boolean;
  no_sni_leaked: boolean;
  random_sni_leaked: boolean;
  leaked_sans?: string[];
  leaked_redirect?: string;
  leaked_server_header?: string;
  vantage?: string;
  listener_process?: string;
  policy_exempted?: boolean;
  status: 'protected' | 'leaked' | 'closed' | 'error' | 'unchecked' | string;
  detail?: string;
  checked_at?: string;
}

export interface NetworkBoundaryEntry {
  proto: string;
  port: number;
  bind_addr: string;
  process?: string;
  pid?: number;
  service_label?: string;
  listening: boolean;
  firewall_backend?: string;
  firewall_allows: 'allow' | 'restricted' | 'deny' | 'unknown' | string;
  docker_nat_exposed: boolean;
  docker_container?: string;
  public_reachable: 'open' | 'closed' | 'unchecked' | string;
  public_probe_vantage?: string;
  expected_allowed: boolean;
  expected_allowed_source?: 'default' | 'asset' | 'host_policy' | string;
  bypass_firewall: boolean;
  config_port_mismatch?: boolean;
  risk_level: 'safe' | 'warning' | 'critical' | string;
  summary?: string;
}

export interface LocalListenerItem {
  port: number;
  bind_addr: string;
  process?: string;
  category: string;
  service_label: string;
  public_exposed: boolean;
  exempted?: boolean;
  exempt_reason?: string;
}

export interface HostSSRFRiskMatrix {
  has_public_web_exposure: boolean;
  public_web_indicators?: string[];
  local_high_risk_listeners?: LocalListenerItem[];
  has_tunnel_server: boolean;
  metadata_v1_suspected?: boolean;
  risk_level: 'safe' | 'warning' | 'critical' | string;
  policy_exempted?: boolean;
  exempt_reason?: string;
  summary?: string;
}

export interface PrivilegeInversionFinding {
  pid: number;
  process: string;
  path_kind: string;
  path: string;
  owner: string;
  mode: string;
  writable_by_non_root: boolean;
  readable_by_other: boolean;
  severity: 'warning' | 'critical' | string;
  detail: string;
}

export interface SSHDEffectivePosture {
  checked: boolean;
  password_auth?: string;
  kbd_interactive_auth?: string;
  permit_root_login?: string;
  permit_empty_passwords?: string;
  weak_findings?: string[];
  exempted_findings?: string[];
  policy_exempted?: boolean;
}

export interface ContainerSecurityFinding {
  container_id?: string;
  name: string;
  image?: string;
  privileged: boolean;
  docker_sock_mounted: boolean;
  host_network: boolean;
  host_pid: boolean;
  runs_as_root: boolean;
  no_mem_limit: boolean;
  no_pid_limit: boolean;
  issues: string[];
  exempted_issues?: string[];
  policy_exempted?: boolean;
  severity: 'exempted' | 'warning' | 'critical' | string;
}

export interface SystemdSandboxFinding {
  unit: string;
  user: string;
  port?: number;
  missing_protections: string[];
  detail: string;
}

export interface HostComponentFingerprint {
  component_id: string;
  name: string;
  upstream_version?: string;
  distro_id?: string;
  distro_version?: string;
  distro_package?: string;
  distro_pkg_version?: string;
  loaded_modules?: string[];
  source?: string;
}

export interface HostEgressAudit {
  checked: boolean;
  imds_v1_checked?: boolean;
  imds_v1_exposed?: boolean;
  imds_status_code?: number;
  blocks_loopback?: boolean;
  blocks_private_net?: boolean;
  blocks_metadata?: boolean;
  egress_rules_found?: string[];
  issues?: string[];
  policy_exempted?: boolean;
  exempt_reason?: string;
}

export interface HostTunnelMeshSummary {
  frp_processes?: string[];
  frp_issues?: string[];
  tailscale_installed?: boolean;
  tailscale_running?: boolean;
  advertised_subnets?: string[];
  exit_node_advertised?: boolean;
  ip_forward_enabled?: boolean;
  wireguard_interfaces?: string[];
  wireguard_broad_peers?: string[];
  policy_route_anomalies?: string[];
  docker_bridge_subnets?: string[];
  route_anomalies?: string[];
}

export interface WebrootIOCFinding {
  path: string;
  kind: string;
  detail: string;
  severity: 'warning' | 'critical' | string;
}

export interface HostDefenseSnapshot {
  server_id: string;
  server_name: string;
  server_host: string;
  collected_at: string;
  duration_ms: number;
  reachable: boolean;
  is_private_host?: boolean;
  skipped_heavy?: boolean;
  defense_score: number;
  risk_level: BusinessThreatLevel;
  blackhole_443: HostBlackhole443Result;
  network_boundary?: NetworkBoundaryEntry[];
  ssrf_risk: HostSSRFRiskMatrix;
  privilege_inversions?: PrivilegeInversionFinding[];
  sshd_posture: SSHDEffectivePosture;
  container_risks?: ContainerSecurityFinding[];
  systemd_sandbox_risks?: SystemdSandboxFinding[];
  tunnel_mesh: HostTunnelMeshSummary;
  egress_audit?: HostEgressAudit;
  os_distro_id?: string;
  os_distro_version?: string;
  components?: HostComponentFingerprint[];
  webroot_findings?: WebrootIOCFinding[];
  exempted_rules?: string[];
  active_issue_count: number;
  critical_count: number;
  warning_count: number;
  error?: string;
}

export interface OriginDirectResult {
  checked: boolean;
  origin_ip?: string;
  domain?: string;
  direct_bypass: boolean;
  status_code?: number;
  vantage?: string;
  detail?: string;
}

export interface BusinessSiteProbeStatus {
  configured: boolean;
  url?: string;
  reachable: boolean;
  status_code: number;
  latency_ms: number;
  tls_enabled: boolean;
  tls_valid: boolean;
  tls_version?: string;
  cipher_suite?: string;
  weak_tls_detected?: boolean;
  weak_tls_detail?: string;
  early_data_0rtt?: boolean;
  tls_expiry_at?: string;
  tls_days_left: number;
  tls_issuer?: string;
  cert_sans?: string[];
  cert_san_cross_group?: string[];
  http_80_cleartext_open?: boolean;
  api_status_ok: boolean;
  api_version?: string;
  system_name?: string;
  homepage_ok: boolean;
  stack_trace_leaked?: boolean;
  server_fingerprint?: string;
  origin_direct?: OriginDirectResult;
  error?: string;
  checked_at?: string;
}

export interface ActiveMutationProbeResult {
  kind: string;
  target: string;
  status_code: number;
  bypassed: boolean;
  detail: string;
}

export interface TrustedProxyAudit {
  checked: boolean;
  env_var_name?: string;
  configured_values?: string[];
  docker_bridge_subnets?: string[];
  wildcard_risk?: boolean;
  missing_when_proxied?: boolean;
  subnet_mismatch?: boolean;
  issues?: string[];
}

export interface GatewayAuditResult {
  checked: boolean;
  proxy_type?: string;
  config_parsed: boolean;
  sliced_by_domain?: boolean;
  matched_server_names?: string[];
  missing_443_blackhole?: boolean;
  weak_tls_config?: string[];
  early_data_enabled?: boolean;
  xff_append_risk?: boolean;
  upload_exec_risk?: boolean;
  sensitive_paths_unblocked?: string[];
  case_insensitive_bypass_risk?: string[];
  baota_overwrite_risk?: string[];
  rate_limit_detected?: boolean;
  trusted_proxy_audit?: TrustedProxyAudit;
  active_mutation_results?: ActiveMutationProbeResult[];
  issues?: string[];
  summary?: string;
}

export interface TunnelAuditResult {
  checked: boolean;
  tech?: string;
  config_path?: string;
  config_format?: string;
  mixed_syntax_detected?: boolean;
  declared_control_port?: number;
  actual_control_ports?: number[];
  config_runtime_port_drift?: boolean;
  force_tls?: boolean;
  per_proxy_encryption?: boolean;
  default_control_port?: boolean;
  allow_ports_configured?: boolean;
  allow_ports_value?: string;
  dashboard_exposed?: boolean;
  dead_targets?: string[];
  non_tls_probe_hits?: number;
  mesh_subnet_routes?: string[];
  mesh_exit_node?: boolean;
  mesh_ip_forward?: boolean;
  wireguard_interfaces?: string[];
  wireguard_broad_peers?: string[];
  policy_route_anomalies?: string[];
  peer_nodes_checked?: string[];
  issues?: string[];
}

export interface CMSPluginInfo {
  name: string;
  version?: string;
}

export interface CMSAuditResult {
  checked: boolean;
  cms_type?: string;
  core_version?: string;
  web_root?: string;
  plugin_count: number;
  plugins?: string[];
  plugin_versions?: CMSPluginInfo[];
  xmlrpc_exposed?: boolean;
  rest_users_exposed?: boolean;
  backup_residues?: string[];
  recent_modified_scripts?: string[];
  upload_dir_exec_risk?: boolean;
  issues?: string[];
}

export interface PrivateAdminAuditResult {
  checked: boolean;
  public_exposed: boolean;
  controls_declared?: string[];
  detected_controls?: string[];
  rate_limit_configured?: boolean;
  missing_hardening?: string[];
  risk_summary?: string;
}

export interface RetiredTargetCheck {
  target: string;
  dns_alive?: boolean;
  http_alive?: boolean;
  tcp_alive?: boolean;
  host_listen?: boolean;
  resurrected: boolean;
  detail?: string;
}

export interface RetiredAssetAuditResult {
  checked: boolean;
  resurrected_count: number;
  targets?: RetiredTargetCheck[];
}

export interface BusinessAssetSnapshot {
  asset_id: string;
  asset_name: string;
  kind: BusinessKind;
  sensitivity_group: BusinessSensitivityGroup;
  server_id?: string;
  server_name?: string;
  server_host?: string;
  collected_at: string;
  posture_collected_at?: string;
  active_probe_at?: string;
  collect_duration_ms: number;
  threat_level: BusinessThreatLevel;
  threat_score: number;
  defense_score: number;
  fault_domain: BusinessFaultDomain;
  fault_summary: string;
  container: NewAPIContainerStatus;
  site: BusinessSiteProbeStatus;
  loopback: NewAPILoopbackStatus;
  gateway_audit?: GatewayAuditResult;
  tunnel_audit?: TunnelAuditResult;
  cms_audit?: CMSAuditResult;
  admin_audit?: PrivateAdminAuditResult;
  retired_audit?: RetiredAssetAuditResult;
  log_source_used?: string;
  resolved_log_path?: string;
  lines_scanned: number;
  window_requests: number;
  window_4xx: number;
  window_5xx: number;
  window_429: number;
  window_attack_hits: number;
  window_login_fail: number;
  window_api_key_fail: number;
  window_scan_hits: number;
  window_port_attempts: number;
  active_event_count: number;
  top_attackers?: NewAPIAttackerStat[];
  top_targets?: NewAPITargetHit[];
  sensitive_ports?: NewAPIPortExposure[];
  newapi_business: NewAPIBusinessTelemetry;
  load_shedding_active: boolean;
  load_shedding_reason?: string;
  host_cpu_percent?: number;
  error?: string;
}

export interface BusinessSamplePoint {
  ts: string;
  site_ok: boolean;
  rt_ok: boolean;
  site_ms: number;
  loop_ms?: number;
  req: number;
  atk: number;
  s4xx?: number;
  s5xx?: number;
  s429?: number;
  port_try?: number;
  threat: number;
  defense: number;
}

export interface AttackChainStep {
  stage: string;
  layer: string;
  title: string;
  evidence: string;
  source_rule?: string;
}

export interface AttackChainFinding {
  id: string;
  chain_type: string;
  title: string;
  severity: AlertSeverity;
  confidence: string;
  blast_radius: string;
  choke_point: string;
  remediation_steps: string[];
  server_ids?: string[];
  server_names?: string[];
  asset_ids?: string[];
  asset_names?: string[];
  steps: AttackChainStep[];
  detected_at: string;
  updated_at: string;
}

export interface BusinessSecurityEvent {
  id: string;
  dedup_key: string;
  scope: 'business' | 'host' | 'attack_chain' | string;
  layer: 'outside_in' | 'inside_out' | 'cross_layer' | string;
  asset_id?: string;
  asset_name?: string;
  asset_kind?: BusinessKind;
  sensitivity_group?: BusinessSensitivityGroup;
  server_id?: string;
  server_name?: string;
  category: string;
  rule_kind: string;
  rule_name: string;
  severity: AlertSeverity;
  status: AlertStatus;
  title: string;
  summary: string;
  metric_text?: string;
  threshold_text?: string;
  data_source: string;
  choke_point?: string;
  remediation_hint?: string;
  source_ips?: string[];
  ip_geos?: Record<string, IPGeoInfo>;
  target_paths?: string[];
  target_ports?: number[];
  hit_count: number;
  evidence_samples?: string[];
  first_seen_at: string;
  last_seen_at: string;
  acknowledged_at?: string;
  resolved_at?: string;
}

export interface BusinessRuntimeStatus {
  running: boolean;
  enabled: boolean;
  discovering: boolean;
  in_flight_count: number;
  interval_sec: number;
  posture_interval_min: number;
  active_probe_interval_min: number;
  overload_cpu_threshold: number;
  probe_server_id?: string;
  last_sweep_at?: string;
  next_sweep_at?: string;
  last_posture_sweep_at?: string;
  last_discovery_at?: string;
  last_discovery_error?: string;
  last_ct_scan_at?: string;
}

export interface BusinessBackupTarget {
  id: string;
  name: string;
  enabled: boolean;
  server_id: string;
  asset_id?: string;
  backup_dir: string;
  file_pattern?: string;
  max_age_hours?: number;
  min_size_bytes?: number;
  max_size_drop_percent?: number;
  verify_integrity: boolean;
  drill_interval_days?: number;
  last_drill_at?: string;
  last_drill_note?: string;
  db_engine?: '' | 'mysql' | 'postgres' | string;
  db_backup_user?: string;
  db_container_name?: string;
  notes?: string;
  created_at: string;
  updated_at: string;
}

export interface BusinessBackupTargetMutationPayload {
  id?: string;
  name: string;
  enabled?: boolean;
  server_id: string;
  asset_id?: string;
  backup_dir: string;
  file_pattern?: string;
  max_age_hours?: number;
  min_size_bytes?: number;
  max_size_drop_percent?: number;
  verify_integrity?: boolean;
  drill_interval_days?: number;
  db_engine?: string;
  db_backup_user?: string;
  db_container_name?: string;
  notes?: string;
  inspect_now?: boolean;
}

export interface BackupTargetSnapshot {
  target_id: string;
  target_name: string;
  server_id: string;
  server_name?: string;
  asset_id?: string;
  asset_name?: string;
  collected_at: string;
  duration_ms: number;
  status: 'healthy' | 'warning' | 'critical' | 'error' | string;
  latest_file_path?: string;
  latest_file_size: number;
  latest_file_mtime?: string;
  age_hours: number;
  sha256_prefix?: string;
  integrity_checked?: boolean;
  integrity_ok?: boolean;
  integrity_detail?: string;
  avg_historical_size?: number;
  size_drop_percent?: number;
  historical_sizes?: number[];
  inside_webroot?: boolean;
  drill_overdue?: boolean;
  days_since_drill?: number;
  db_readonly_checked?: boolean;
  db_readonly_ok?: boolean;
  db_privilege_issues?: string[];
  issues?: string[];
  error?: string;
}

export interface CTCertRecord {
  common_name: string;
  dns_names?: string[];
  issuer?: string;
  not_before: string;
  not_after: string;
  recently_issued?: boolean;
}

export interface CTDomainSnapshot {
  apex_domain: string;
  checked_at: string;
  total_certs_seen: number;
  shadow_subdomains?: string[];
  recent_certs?: CTCertRecord[];
  error?: string;
}

export interface DualVerificationCheckItem {
  direction: 'positive' | 'negative' | string;
  kind: string;
  target: string;
  title: string;
  passed: boolean;
  skipped?: boolean;
  before_state?: string;
  after_state?: string;
  detail?: string;
  duration_ms?: number;
}

export interface DualVerificationReport {
  id: string;
  trigger_source: string;
  approval_id?: string;
  asset_ids?: string[];
  server_ids?: string[];
  event_ids?: string[];
  chain_ids?: string[];
  status: 'passed' | 'failed' | 'partial' | string;
  positive_passed: boolean;
  negative_passed: boolean;
  positive_checks: DualVerificationCheckItem[];
  negative_checks: DualVerificationCheckItem[];
  before_summary?: string;
  after_summary?: string;
  auto_resolve_requested?: boolean;
  auto_resolved_events?: string[];
  started_at: string;
  completed_at: string;
  duration_ms: number;
  error?: string;
}

export interface PreFlightCheckItem {
  category: string;
  rule_kind: string;
  target: string;
  title: string;
  status: 'pass' | 'warn' | 'fail' | string;
  severity?: string;
  detail?: string;
  remediation?: string;
}

export interface PreFlightGateReport {
  verdict: 'pass' | 'warn' | 'fail' | string;
  strict: boolean;
  refreshed: boolean;
  asset_ids?: string[];
  server_ids?: string[];
  passed_count: number;
  warn_count: number;
  fail_count: number;
  checks: PreFlightCheckItem[];
  blocking_reasons?: string[];
  checked_at: string;
  duration_ms: number;
}

export interface BusinessOverviewKPI {
  total_assets: number;
  enabled_assets: number;
  healthy_assets: number;
  abnormal_assets: number;
  expiring_tls_count: number;
  audited_hosts: number;
  avg_defense_score: number;
  attack_chain_count: number;
  critical_chain_count: number;
  active_events: number;
  firing_events?: number;
  critical_events: number;
  undiscovered_count: number;
  unique_attacker_ips: number;
  window_attack_hits: number;
  window_requests: number;
  host_redline_findings: number;
  backup_targets_total?: number;
  backup_unhealthy?: number;
  ct_shadow_count?: number;
}

export interface BusinessAssetCardItem {
  asset: BusinessAssetView;
  server_name?: string;
  server_host?: string;
  snapshot?: BusinessAssetSnapshot;
  sparkline: BusinessSamplePoint[];
}

export interface BusinessOverviewResponse {
  runtime: BusinessRuntimeStatus;
  settings: BusinessSettingsView;
  kpi: BusinessOverviewKPI;
  discoveries: BusinessDiscoveredCandidate[];
  attack_chains: AttackChainFinding[];
  assets: BusinessAssetCardItem[];
  host_snapshots: HostDefenseSnapshot[];
  backup_snapshots?: BackupTargetSnapshot[];
  ct_snapshots?: CTDomainSnapshot[];
  dual_verifications?: DualVerificationReport[];
  events: BusinessSecurityEvent[];
  top_attackers: NewAPIAttackerStat[];
}

export interface BusinessAssetDetailResponse {
  asset: BusinessAssetView;
  server_name?: string;
  server_host?: string;
  snapshot?: BusinessAssetSnapshot;
  host_snapshot?: HostDefenseSnapshot;
  series: BusinessSamplePoint[];
  events: BusinessSecurityEvent[];
  attack_chains: AttackChainFinding[];
}

export interface BusinessAssetMutationPayload {
  id?: string;
  name: string;
  kind: BusinessKind;
  sensitivity_group?: BusinessSensitivityGroup;
  enabled?: boolean;
  server_id?: string;
  peer_server_ids?: string[];
  domains?: string[];
  site_url?: string;
  health_path?: string;
  loopback_url?: string;
  origin_ip?: string;
  behind_cdn?: boolean;
  cdn_provider?: string;
  check_homepage?: boolean;
  skip_tls_verify?: boolean;
  active_mutation_probe?: boolean;
  protected_paths?: string[];
  custom_user_agent?: string;
  custom_headers?: Record<string, string>;
  clear_custom_headers?: boolean;
  http_proxy_url?: string;
  clear_http_proxy?: boolean;
  container_id?: string;
  container_name?: string;
  container_image?: string;
  container_port?: number;
  service_name?: string;
  reverse_proxy_type?: string;
  proxy_config_path?: string;
  access_log_path?: string;
  web_root?: string;
  cms_type?: string;
  auth_hardening?: string[];
  tunnel_tech?: string;
  tunnel_control_port?: number;
  tunnel_config_path?: string;
  tunnel_client_config_path?: string;
  tunnel_dashboard_port?: number;
  tunnel_allowed_ports?: string[];
  mesh_expected_subnets?: string[];
  expected_public_ports?: number[];
  sensitive_ports?: number[];
  trusted_ips?: string[];
  cc_ignore_paths?: string[];
  admin_api_endpoint?: string;
  admin_token?: string;
  clear_admin_token?: boolean;
  admin_user_id?: number;
  retired_targets?: string[];
  auto_discovered?: boolean;
  discovery_key?: string;
  notes?: string;
  inspect_now?: boolean;
  include_host_posture?: boolean;
}

export interface BusinessPolicyUpdatePayload {
  enabled?: boolean;
  interval_sec?: number;
  posture_interval_min?: number;
  active_probe_interval_min?: number;
  admin_api_interval_sec?: number;
  discovery_interval_min?: number;
  max_log_lines_per_sweep?: number;
  overload_cpu_threshold?: number;
  retention_points?: number;
  max_events?: number;
  probe_server_id?: string;
  global_http_proxy_url?: string;
  clear_global_http_proxy?: boolean;
  probe_allow_header_name?: string;
  probe_allow_header_value?: string;
  clear_probe_allow_header_value?: boolean;
  active_mutation_global_enabled?: boolean;
  probe_max_qps?: number;
  trusted_ips?: string[];
  trusted_cdn_cidrs?: string[];
  cc_ignore_paths?: string[];
  ct_monitor_enabled?: boolean;
  ct_interval_hours?: number;
  ct_allowed_subdomains?: string[];
  sync_to_alert_center?: boolean;
  notify_webhook?: boolean;
  reuse_monitor_webhook?: boolean;
  reuse_ai_patrol_webhook?: boolean;
  notify_qqbot?: boolean;
  custom_webhook_url?: string;
  clear_custom_webhook?: boolean;
  rules?: BusinessRule[];
}





