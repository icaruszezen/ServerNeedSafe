import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  ArrowLeft,
  Bell,
  Bot,
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  ClipboardCheck,
  Clock,
  Copy,
  Cpu,
  Database,
  Edit3,
  ExternalLink,
  EyeOff,
  FileWarning,
  Flame,
  GitBranch,
  Globe,
  HardDrive,
  KeyRound,
  Layers,
  Link2,
  Loader2,
  Lock,
  Network,
  Plus,
  Radar,
  RefreshCw,
  RotateCcw,
  Save,
  Scissors,
  Search,
  Server,
  Settings2,
  Shield,
  ShieldAlert,
  ShieldCheck,
  SlidersHorizontal,
  Sparkles,
  Terminal,
  Trash2,
  X,
  Zap,
} from 'lucide-react';
import { api } from '../api';
import { copyTextToClipboard } from '../utils/clipboard';
import { ipGeoBadgeTone, lookupIPGeo, matchesIPGeoQuery } from '../utils/ipGeo';
import { formatDateTime } from './MonitorCharts';
import type {
  AlertSeverity,
  AttackChainFinding,
  BackupTargetSnapshot,
  BusinessAssetCardItem,
  BusinessAssetDetailResponse,
  BusinessAssetMutationPayload,
  BusinessAssetRedetectResult,
  BusinessAssetView,
  BusinessBackupTarget,
  BusinessBackupTargetMutationPayload,
  BusinessDiscoveredCandidate,
  BusinessFaultDomain,
  BusinessKind,
  BusinessOverviewResponse,
  BusinessRedetectSiteCandidate,
  BusinessRule,
  BusinessSamplePoint,
  BusinessSecurityEvent,
  BusinessSensitivityGroup,
  BusinessSettingsView,
  BusinessThreatLevel,
  CTDomainSnapshot,
  ContainerExemptionRule,
  DualVerificationReport,
  HostAuditPolicy,
  HostDefenseSnapshot,
  PreFlightGateReport,
  ServerView,
} from '../types';

export type BusinessSubTab = 'overview' | 'assets' | 'hosts' | 'backups' | 'events' | 'policy';

const CONTAINER_CHECK_OPTIONS: { token: string; label: string; desc: string }[] = [
  { token: 'host_network', label: 'hostNetwork', desc: '共享宿主机网络（如 3x-ui / RustDesk）' },
  { token: 'docker_sock', label: 'docker.sock', desc: '挂载宿主机 Docker Socket（如 Dockge）' },
  { token: 'no_mem_limit', label: '无内存上限', desc: '未配置 mem_limit' },
  { token: 'no_pid_limit', label: '无 PID 上限', desc: '未配置 pids_limit' },
  { token: 'privileged', label: 'privileged', desc: '特权模式（谨慎）' },
  { token: 'host_pid', label: 'hostPID', desc: '共享宿主机进程空间（谨慎）' },
];

const EXEMPTIBLE_HOST_RULE_OPTIONS: { kind: string; label: string }[] = [
  { kind: 'biz_443_blackhole_missing', label: '公网 IP :443 缺失默认黑洞' },
  { kind: 'biz_fourway_boundary_drift', label: '四方网络边界对账偏差（非绕过/非高敏口）' },
  { kind: 'biz_ssrf_colocation_jump', label: '同机共驻潜在本地 SSRF 跳板风险' },
  { kind: 'biz_egress_unrestricted', label: '同机共驻缺少应用出网 Egress 隔离' },
  { kind: 'biz_sshd_effective_weak', label: 'SSH 生效配置弱认证（仍强制拦截空密码）' },
  { kind: 'biz_container_security_baseline', label: '容器安全基线整机豁免（推荐优先用单容器精确豁免）' },
  { kind: 'biz_systemd_sandbox_missing', label: 'Systemd 守护进程沙箱缺失' },
  { kind: 'biz_mesh_route_drift', label: '虚拟组网 / 策略路由异常漂移' },
];

const HARD_REDLINE_PUBLIC_PORTS = new Set([
  2375, 2376, 3306, 5432, 6379, 27017, 9200, 5672, 11211, 6060, 9100,
]);

function countHostPolicyExemptions(p?: HostAuditPolicy): number {
  if (!p) return 0;
  let cnt = 0;
  if (p.allow_ssh_password_auth) cnt++;
  if (p.allow_firewall_inactive) cnt++;
  if (p.ignore_private_ssh_new_ip) cnt++;
  cnt += p.expected_local_ports?.length || 0;
  cnt += p.expected_public_ports?.length || 0;
  cnt += p.container_exemptions?.length || 0;
  cnt += p.exempted_rules?.length || 0;
  return cnt;
}

export interface BusinessMonitorProps {
  servers: ServerView[];
  onRunTerminalCommand: (server: ServerView, command: string, autoExecute: boolean) => void;
  onDiagnoseWithAI: (serverId: string, prompt: string) => void;
  onOpenServerAlerts: (serverId?: string) => void;
  onOpenQQBotNotifications?: () => void;
  onBadgeChange?: (activeAlerts: number, undiscovered: number, attackChains: number) => void;
  onNotify: (msg: string) => void;
}

const KIND_META: Record<
  BusinessKind,
  { label: string; shortLabel: string; desc: string; defaultGroup: BusinessSensitivityGroup }
> = {
  newapi: {
    label: 'NewAPI / AI 中转站',
    shortLabel: 'NewAPI',
    desc: '容器健康、/api/status 双视角、Key/登录/兑换码爆破与额度/渠道业务监控',
    defaultGroup: 'core',
  },
  web_api: {
    label: '公网 Web / 通用 API',
    shortLabel: 'Web·API',
    desc: '双视角存活、TLS/0-RTT、SAN 隔离、CDN 源站直连、网关绕过与反代攻击日志',
    defaultGroup: 'core',
  },
  private_admin: {
    label: '私有管理面 / 运维面板',
    shortLabel: '私有管理面',
    desc: '强暴露面基线（Zero Trust / mTLS / MFA / 限流）、撞库与路径解析绕过防护',
    defaultGroup: 'private_admin',
  },
  cms_edge: {
    label: 'CMS / 边缘展示站',
    shortLabel: 'CMS·边缘',
    desc: 'WordPress 插件与 xmlrpc 排查、上传禁执行、Web 目录备份残留与近期脚本 IOC',
    defaultGroup: 'edge',
  },
  tunnel_mesh: {
    label: '内网穿透 / 虚拟组网',
    shortLabel: '穿透·组网',
    desc: 'FRP/Tailscale 跨端联查（含 OpenWrt）：强 TLS、加密、allowPorts、死代理与路由漂移',
    defaultGroup: 'tunnel',
  },
  data_internal: {
    label: '数据库 / 内部基础设施',
    shortLabel: '内部·数据库',
    desc: 'MySQL/PG/Redis/MongoDB/Docker API 公网暴露与 Docker 绕过防火墙监控',
    defaultGroup: 'internal',
  },
  retired: {
    label: '退役禁复活清单',
    shortLabel: '退役禁复活',
    desc: '持续巡检已下线域名、旧 URL 与历史端口，一旦复活立即告警',
    defaultGroup: 'retired',
  },
};

const SENSITIVITY_LABELS: Record<BusinessSensitivityGroup, string> = {
  core: '核心生产 (core)',
  private_admin: '私有管理面 (private_admin)',
  edge: '边缘展示 (edge)',
  tunnel: '内网穿透 (tunnel)',
  internal: '内部基础 (internal)',
  retired: '已退役 (retired)',
};

const RULE_CATEGORY_LABELS: Record<string, string> = {
  all: '全部分类',
  attack_chain: '跨层组合攻击链',
  anti_osint: '反 OSINT 与资产隔离',
  network_boundary: '四方网络边界对账',
  gateway_tls: '网关、TLS 与解析一致性',
  app_admin: '应用层与私有管理面',
  ssrf_colocation: 'SSRF 同机跳板矩阵',
  tunnel_mesh: '内网穿透与虚拟组网',
  host_privilege: '主机权限边界与容器沙箱',
  ioc_attack: '动态攻击与 Web IOC',
  availability: '可用性与证书健康',
  backup_resilience: '数据备份韧性',
  newapi_business: 'NewAPI 业务层专项',
};

const AUTH_HARDENING_OPTIONS: { key: string; label: string }[] = [
  { key: 'cloudflare_access', label: 'Cloudflare Access / Zero Trust' },
  { key: 'mtls', label: '客户端双向证书 (mTLS)' },
  { key: 'vpn_only', label: '仅内网 / VPN 可达' },
  { key: 'ip_whitelist', label: '固定运维 IP 白名单' },
  { key: 'mfa', label: 'Passkey / TOTP MFA' },
  { key: 'rate_limit', label: '反代严格限流锁定' },
  { key: 'hidden_entry', label: '隐藏后台路径' },
];

const STAGE_LABELS: Record<string, string> = {
  recon: '侦察暴露',
  bypass: '规则绕过',
  pivot: '横向跳板',
  privesc: '本地提权',
  impact: '爆炸影响',
};

function threatMeta(level?: BusinessThreatLevel): { label: string; tone: string } {
  switch (level) {
    case 'critical':
      return { label: '高危告警', tone: 'danger' };
    case 'under_attack':
      return { label: '受攻中', tone: 'danger' };
    case 'elevated':
      return { label: '存在风险', tone: 'amber' };
    case 'safe':
      return { label: '安全达标', tone: 'green' };
    default:
      return { label: '待巡检', tone: 'muted' };
  }
}

function faultMeta(domain?: BusinessFaultDomain): { label: string; tone: string } {
  switch (domain) {
    case 'healthy':
      return { label: '运行健康', tone: 'green' };
    case 'container_down':
      return { label: '容器异常', tone: 'danger' };
    case 'service_down':
      return { label: '服务停止', tone: 'danger' };
    case 'app_unresponsive':
      return { label: '应用无响应', tone: 'danger' };
    case 'proxy_or_network_error':
      return { label: '反代/网络异常', tone: 'danger' };
    case 'resurrected':
      return { label: '退役资产复活', tone: 'danger' };
    case 'tls_warning':
      return { label: '证书预警', tone: 'amber' };
    case 'degraded':
      return { label: '延迟降级', tone: 'amber' };
    default:
      return { label: '待检测', tone: 'muted' };
  }
}

function scoreTone(score: number): string {
  if (score >= 85) return 'green';
  if (score >= 60) return 'amber';
  return 'danger';
}

function formatShortTime(iso?: string): string {
  if (!iso) return '—';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return '—';
  return d.toLocaleTimeString('zh-CN', { hour12: false, hour: '2-digit', minute: '2-digit', second: '2-digit' });
}

function parseCSVStrings(raw: string): string[] {
  return raw
    .split(/[\n,]+/)
    .map((s) => s.trim())
    .filter(Boolean);
}

function parseCSVPorts(raw: string): number[] {
  const out: number[] = [];
  for (const tok of parseCSVStrings(raw)) {
    const n = Number(tok);
    if (Number.isInteger(n) && n >= 1 && n <= 65535 && !out.includes(n)) {
      out.push(n);
    }
  }
  return out;
}

function formatBytes(bytes?: number): string {
  if (!bytes || bytes <= 0) return '0 B';
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  let v = bytes;
  let u = 0;
  while (v >= 1024 && u < units.length - 1) {
    v /= 1024;
    u++;
  }
  return `${v >= 100 ? v.toFixed(0) : v.toFixed(1)} ${units[u]}`;
}

interface BackupFormState {
  id: string;
  name: string;
  enabled: boolean;
  server_id: string;
  asset_id: string;
  backup_dir: string;
  file_pattern: string;
  max_age_hours: number;
  min_size_mb: string;
  max_size_drop_percent: number;
  verify_integrity: boolean;
  drill_interval_days: number;
  db_engine: string;
  db_backup_user: string;
  db_container_name: string;
  notes: string;
  inspect_now: boolean;
}

function emptyBackupForm(servers: ServerView[]): BackupFormState {
  return {
    id: '',
    name: '',
    enabled: true,
    server_id: servers[0]?.id || '',
    asset_id: '',
    backup_dir: '/var/backups',
    file_pattern: '*.tar.gz',
    max_age_hours: 24,
    min_size_mb: '',
    max_size_drop_percent: 50,
    verify_integrity: true,
    drill_interval_days: 30,
    db_engine: '',
    db_backup_user: '',
    db_container_name: '',
    notes: '',
    inspect_now: true,
  };
}

function backupFormFromTarget(t: BusinessBackupTarget): BackupFormState {
  return {
    id: t.id,
    name: t.name,
    enabled: t.enabled,
    server_id: t.server_id,
    asset_id: t.asset_id || '',
    backup_dir: t.backup_dir,
    file_pattern: t.file_pattern || '*',
    max_age_hours: t.max_age_hours || 24,
    min_size_mb:
      t.min_size_bytes && t.min_size_bytes > 0
        ? String(Number((t.min_size_bytes / (1024 * 1024)).toFixed(2)))
        : '',
    max_size_drop_percent: t.max_size_drop_percent || 50,
    verify_integrity: t.verify_integrity,
    drill_interval_days: t.drill_interval_days || 0,
    db_engine: t.db_engine || '',
    db_backup_user: t.db_backup_user || '',
    db_container_name: t.db_container_name || '',
    notes: t.notes || '',
    inspect_now: false,
  };
}

const CompactSparkline: React.FC<{ points: BusinessSamplePoint[] }> = ({ points }) => {
  if (!points || points.length < 2) {
    return <span className="na-spark-empty">暂无时序</span>;
  }
  const w = 132;
  const h = 28;
  const vals = points.map((p) => Math.max(0, p.site_ms || 0));
  const rawMax = Math.max(...vals);
  const rawMin = Math.min(...vals);
  const maxVal = Math.max(10, rawMax);
  const minVal = rawMax > rawMin ? Math.max(0, rawMin - (rawMax - rawMin) * 0.15) : 0;
  const span = Math.max(1, maxVal - minVal);
  const stepX = w / Math.max(1, points.length - 1);
  const coords = points.map((p, i) => {
    const x = i * stepX;
    const v = Math.max(0, p.site_ms || 0);
    const y = h - 4 - ((v - minVal) / span) * (h - 8);
    return { x, y, atk: p.atk || 0 };
  });
  const latPath = coords
    .map((pt, i) => `${i === 0 ? 'M' : 'L'}${pt.x.toFixed(1)},${pt.y.toFixed(1)}`)
    .join(' ');
  const areaPath = `${latPath} L${w.toFixed(1)},${h} L0,${h} Z`;
  const last = coords[coords.length - 1];
  return (
    <svg viewBox={`0 0 ${w} ${h}`} width={w} height={h} className="na-spark-svg" aria-hidden="true">
      <path d={areaPath} fill="var(--accent-teal-soft)" />
      <path d={latPath} fill="none" stroke="var(--accent-teal)" strokeWidth={1.6} strokeLinecap="round" strokeLinejoin="round" />
      {coords.map(
        (pt, i) =>
          pt.atk > 0 && (
            <circle key={i} cx={pt.x} cy={pt.y} r={2} fill="var(--danger-text)" />
          )
      )}
      <circle cx={last.x} cy={last.y} r={2.2} fill="var(--accent-teal)" />
    </svg>
  );
};

const DualLineChart: React.FC<{
  title: string;
  series: BusinessSamplePoint[];
  lines: { label: string; color: string; accessor: (p: BusinessSamplePoint) => number }[];
  unit?: string;
}> = ({ title, series, lines, unit = '' }) => {
  if (!series || series.length === 0) {
    return (
      <div className="panel na-chart-card">
        <div className="panel-title-sm">{title}</div>
        <div className="empty-inline">暂无历史趋势数据，执行巡检后自动生成</div>
      </div>
    );
  }
  const w = 520;
  const h = 156;
  const padL = 42;
  const padR = 14;
  const padT = 12;
  const padB = 22;
  const innerW = w - padL - padR;
  const innerH = h - padT - padB;
  let maxVal = 1;
  for (const p of series) {
    for (const ln of lines) {
      const v = ln.accessor(p);
      if (v > maxVal) maxVal = v;
    }
  }
  const getCoords = (acc: (p: BusinessSamplePoint) => number) =>
    series.map((p, i) => ({
      x: padL + (series.length === 1 ? innerW / 2 : (i / (series.length - 1)) * innerW),
      y: padT + innerH - (Math.max(0, acc(p)) / maxVal) * innerH,
    }));
  const buildPath = (coords: { x: number; y: number }[]) =>
    coords
      .map((pt, i) => `${i === 0 ? 'M' : 'L'}${pt.x.toFixed(1)},${pt.y.toFixed(1)}`)
      .join(' ');

  return (
    <div className="panel na-chart-card">
      <div className="panel-header-row">
        <span className="panel-title-sm" style={{ marginBottom: 0 }}>{title}</span>
        <div className="na-chart-legend">
          {lines.map((ln) => (
            <span key={ln.label} className="na-legend-item">
              <i className="na-legend-dot" style={{ background: ln.color }} />
              {ln.label}
            </span>
          ))}
        </div>
      </div>
      <svg viewBox={`0 0 ${w} ${h}`} className="na-svg-chart">
        {[0, 0.5, 1].map((r) => {
          const y = padT + innerH * (1 - r);
          const lbl = Math.round(maxVal * r);
          return (
            <g key={r}>
              <line x1={padL} y1={y} x2={w - padR} y2={y} stroke="var(--border-subtle)" strokeDasharray="3 3" />
              <text x={padL - 5} y={y + 3} textAnchor="end" fontSize="9.5" fill="var(--text-muted)">
                {lbl}
                {unit}
              </text>
            </g>
          );
        })}
        {lines.map((ln) => {
          const coords = getCoords(ln.accessor);
          return (
            <g key={ln.label}>
              {coords.length > 1 && (
                <path d={buildPath(coords)} fill="none" stroke={ln.color} strokeWidth={1.8} strokeLinecap="round" strokeLinejoin="round" />
              )}
              {(coords.length === 1 || coords.length <= 20) &&
                coords.map((pt, idx) => (
                  <circle key={idx} cx={pt.x} cy={pt.y} r={coords.length === 1 ? 3.5 : 2} fill={ln.color} />
                ))}
            </g>
          );
        })}
        <text x={padL} y={h - 5} fontSize="9.5" fill="var(--text-muted)">
          {formatShortTime(series[0].ts)}
        </text>
        <text x={w - padR} y={h - 5} textAnchor="end" fontSize="9.5" fill="var(--text-muted)">
          {formatShortTime(series[series.length - 1].ts)}
        </text>
      </svg>
    </div>
  );
};

interface AssetFormState {
  id: string;
  name: string;
  kind: BusinessKind;
  sensitivity_group: BusinessSensitivityGroup;
  enabled: boolean;
  server_id: string;
  peer_server_ids: string[];
  domains_text: string;
  site_url: string;
  health_path: string;
  loopback_url: string;
  origin_ip: string;
  behind_cdn: boolean;
  cdn_provider: string;
  check_homepage: boolean;
  skip_tls_verify: boolean;
  active_mutation_probe: boolean;
  protected_paths_text: string;
  http_proxy_url: string;
  clear_http_proxy: boolean;
  custom_user_agent: string;
  container_id: string;
  container_name: string;
  container_image: string;
  container_port: number;
  service_name: string;
  reverse_proxy_type: string;
  proxy_config_path: string;
  access_log_path: string;
  web_root: string;
  cms_type: string;
  auth_hardening: string[];
  tunnel_tech: string;
  tunnel_control_port: number;
  tunnel_dashboard_port: number;
  tunnel_config_path: string;
  tunnel_client_config_path: string;
  tunnel_allowed_ports_text: string;
  mesh_expected_subnets_text: string;
  expected_public_ports_text: string;
  sensitive_ports_text: string;
  trusted_ips_text: string;
  cc_ignore_paths_text: string;
  admin_api_endpoint: string;
  admin_token: string;
  clear_admin_token: boolean;
  has_admin_token: boolean;
  admin_user_id: number;
  retired_targets_text: string;
  notes: string;
  auto_discovered: boolean;
  discovery_key: string;
  inspect_now: boolean;
}

export function buildDefaultNewAPILoopbackURL(port?: number): string {
  const p = port && port > 0 && port <= 65535 ? port : 3000;
  return `http://127.0.0.1:${p}/api/status`;
}

function emptyAssetForm(servers: ServerView[], kind: BusinessKind = 'web_api'): AssetFormState {
  return {
    id: '',
    name: '',
    kind,
    sensitivity_group: KIND_META[kind].defaultGroup,
    enabled: true,
    server_id: servers[0]?.id || '',
    peer_server_ids: [],
    domains_text: '',
    site_url: '',
    health_path: kind === 'newapi' ? '/api/status' : '/',
    loopback_url: kind === 'newapi' ? buildDefaultNewAPILoopbackURL(3000) : '',
    origin_ip: '',
    behind_cdn: false,
    cdn_provider: 'cloudflare',
    check_homepage: false,
    skip_tls_verify: false,
    active_mutation_probe: false,
    protected_paths_text: kind === 'private_admin' ? '/admin' : '',
    http_proxy_url: '',
    clear_http_proxy: false,
    custom_user_agent: '',
    container_id: '',
    container_name: '',
    container_image: '',
    container_port: kind === 'newapi' ? 3000 : 0,
    service_name: '',
    reverse_proxy_type: 'auto',
    proxy_config_path: '',
    access_log_path: '',
    web_root: '',
    cms_type: kind === 'cms_edge' ? 'auto' : 'none',
    auth_hardening: [],
    tunnel_tech: kind === 'tunnel_mesh' ? 'frp' : '',
    tunnel_control_port: kind === 'tunnel_mesh' ? 7000 : 0,
    tunnel_dashboard_port: 0,
    tunnel_config_path: '',
    tunnel_client_config_path: '',
    tunnel_allowed_ports_text: '',
    mesh_expected_subnets_text: '',
    expected_public_ports_text: '',
    sensitive_ports_text: kind === 'newapi' ? '3000, 3306, 5432, 6379, 2375, 8888, 9000' : '',
    trusted_ips_text: '',
    cc_ignore_paths_text: '',
    admin_api_endpoint: '',
    admin_token: '',
    clear_admin_token: false,
    has_admin_token: false,
    admin_user_id: 1,
    retired_targets_text: '',
    notes: '',
    auto_discovered: false,
    discovery_key: '',
    inspect_now: true,
  };
}

export function formFromCandidate(c: BusinessDiscoveredCandidate, servers: ServerView[]): AssetFormState {
  const f = emptyAssetForm(servers, c.kind);
  const detectedPort = c.detected_port || (c.kind === 'newapi' ? 3000 : 0);
  f.name = c.name || c.domains?.[0] || c.container_name || '新业务资产';
  f.sensitivity_group = c.suggested_group || KIND_META[c.kind].defaultGroup;
  f.server_id = c.server_id;
  f.domains_text = (c.domains || []).join(', ');
  f.site_url = c.inferred_site_url || '';
  f.loopback_url =
    c.inferred_loopback_url || (c.kind === 'newapi' ? buildDefaultNewAPILoopbackURL(detectedPort) : '');
  f.container_id = c.container_id || '';
  f.container_name = c.container_name || '';
  f.container_image = c.container_image || '';
  f.container_port = detectedPort;
  f.service_name = c.service_name || '';
  f.reverse_proxy_type = c.inferred_proxy || 'auto';
  f.proxy_config_path = c.inferred_config_path || '';
  f.access_log_path = c.inferred_log_path || '';
  f.web_root = c.inferred_web_root || '';
  f.tunnel_tech = c.tunnel_tech || (c.kind === 'tunnel_mesh' ? 'frp' : '');
  f.tunnel_config_path = c.kind === 'tunnel_mesh' ? c.inferred_config_path || '' : '';
  f.tunnel_control_port = c.kind === 'tunnel_mesh' ? c.detected_port || 7000 : 0;
  f.sensitive_ports_text = (c.sensitive_ports || []).join(', ');
  f.auto_discovered = true;
  f.discovery_key = c.key;
  return f;
}

export function normalizeCDNProviderForForm(raw?: string): string {
  const val = (raw || '').trim().toLowerCase();
  if (!val || val === 'none') {
    return 'cloudflare';
  }
  return val;
}

export function applyBehindCDNToggle(form: AssetFormState, behindCDN: boolean): AssetFormState {
  return {
    ...form,
    behind_cdn: behindCDN,
    cdn_provider: behindCDN ? normalizeCDNProviderForForm(form.cdn_provider) : form.cdn_provider,
  };
}

export function resolveCDNProviderForPayload(behindCDN: boolean, cdnProvider: string): string {
  return behindCDN ? normalizeCDNProviderForForm(cdnProvider) : 'none';
}

export function formFromAsset(a: BusinessAssetView, servers: ServerView[]): AssetFormState {
  const f = emptyAssetForm(servers, a.kind);
  f.id = a.id;
  f.name = a.name;
  f.sensitivity_group = a.sensitivity_group;
  f.enabled = a.enabled;
  f.server_id = a.server_id || '';
  f.peer_server_ids = [...(a.peer_server_ids || [])];
  f.domains_text = (a.domains || []).join(', ');
  f.site_url = a.site_url || '';
  f.health_path = a.health_path || '';
  f.loopback_url = a.loopback_url || '';
  f.origin_ip = a.origin_ip || '';
  f.behind_cdn = a.behind_cdn;
  f.cdn_provider = normalizeCDNProviderForForm(a.cdn_provider);
  f.check_homepage = a.check_homepage;
  f.skip_tls_verify = a.skip_tls_verify;
  f.active_mutation_probe = a.active_mutation_probe;
  f.protected_paths_text = (a.protected_paths || []).join(', ');
  f.custom_user_agent = a.custom_user_agent || '';
  f.container_id = a.container_id || '';
  f.container_name = a.container_name || '';
  f.container_image = a.container_image || '';
  f.container_port = a.container_port || 0;
  f.service_name = a.service_name || '';
  f.reverse_proxy_type = a.reverse_proxy_type || 'auto';
  f.proxy_config_path = a.proxy_config_path || '';
  f.access_log_path = a.access_log_path || '';
  f.web_root = a.web_root || '';
  f.cms_type = a.cms_type || 'auto';
  f.auth_hardening = [...(a.auth_hardening || [])];
  f.tunnel_tech = a.tunnel_tech || 'frp';
  f.tunnel_control_port = a.tunnel_control_port || 0;
  f.tunnel_dashboard_port = a.tunnel_dashboard_port || 0;
  f.tunnel_config_path = a.tunnel_config_path || '';
  f.tunnel_client_config_path = a.tunnel_client_config_path || '';
  f.tunnel_allowed_ports_text = (a.tunnel_allowed_ports || []).join(', ');
  f.mesh_expected_subnets_text = (a.mesh_expected_subnets || []).join(', ');
  f.expected_public_ports_text = (a.expected_public_ports || []).join(', ');
  f.sensitive_ports_text = (a.sensitive_ports || []).join(', ');
  f.trusted_ips_text = (a.trusted_ips || []).join(', ');
  f.cc_ignore_paths_text = (a.cc_ignore_paths || []).join(', ');
  f.admin_api_endpoint = a.admin_api_endpoint || '';
  f.has_admin_token = a.has_admin_token;
  f.admin_user_id = a.admin_user_id || 1;
  f.retired_targets_text = (a.retired_targets || []).join('\n');
  f.notes = a.notes || '';
  f.auto_discovered = a.auto_discovered;
  f.inspect_now = false;
  return f;
}

export const BusinessMonitor: React.FC<BusinessMonitorProps> = ({
  servers,
  onRunTerminalCommand,
  onDiagnoseWithAI,
  onOpenServerAlerts,
  onOpenQQBotNotifications,
  onBadgeChange,
  onNotify,
}) => {
  const [subTab, setSubTab] = useState<BusinessSubTab>('overview');
  const [overview, setOverview] = useState<BusinessOverviewResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [discovering, setDiscovering] = useState(false);
  const [inspectingKey, setInspectingKey] = useState('');

  // Asset drilldown & filters
  const [selectedAssetId, setSelectedAssetId] = useState('');
  const [assetDetail, setAssetDetail] = useState<BusinessAssetDetailResponse | null>(null);
  const [detailLoading, setDetailLoading] = useState(false);
  const [kindFilter, setKindFilter] = useState<'all' | BusinessKind>('all');
  const [groupFilter, setGroupFilter] = useState<'all' | BusinessSensitivityGroup>('all');
  const [assetSearch, setAssetSearch] = useState('');

  // Host boundary expand state
  const [expandedHosts, setExpandedHosts] = useState<Record<string, boolean>>({});

  // Events filters
  const [eventStatusFilter, setEventStatusFilter] = useState<'all' | 'active' | 'resolved'>('active');
  const [eventScopeFilter, setEventScopeFilter] = useState<
    'all' | 'business' | 'host' | 'attack_chain' | 'backup' | 'ct'
  >('all');
  const [eventCatFilter, setEventCatFilter] = useState('all');
  const [eventSevFilter, setEventSevFilter] = useState<'all' | AlertSeverity>('all');
  const [eventSearch, setEventSearch] = useState('');

  // Policy draft
  const [policyDraft, setPolicyDraft] = useState<BusinessSettingsView | null>(null);
  const [policyTrustedText, setPolicyTrustedText] = useState('');
  const [policyCDNText, setPolicyCDNText] = useState('');
  const [policyCCIgnoreText, setPolicyCCIgnoreText] = useState('');
  const [policyCTAllowedText, setPolicyCTAllowedText] = useState('');
  const [policyWebhookInput, setPolicyWebhookInput] = useState('');
  const [policyClearWebhook, setPolicyClearWebhook] = useState(false);
  const [policyProxyInput, setPolicyProxyInput] = useState('');
  const [policyClearProxy, setPolicyClearProxy] = useState(false);
  const [policyHeaderValInput, setPolicyHeaderValInput] = useState('');
  const [policyClearHeaderVal, setPolicyClearHeaderVal] = useState(false);
  const [policyRuleCat, setPolicyRuleCat] = useState('all');
  const [policyRuleSearch, setPolicyRuleSearch] = useState('');
  const [savingPolicy, setSavingPolicy] = useState(false);
  const [testingWebhook, setTestingWebhook] = useState(false);
  const [scanningCT, setScanningCT] = useState(false);

  // Asset create/edit modal
  const [modalOpen, setModalOpen] = useState(false);
  const [form, setForm] = useState<AssetFormState>(() => emptyAssetForm(servers));
  const [savingAsset, setSavingAsset] = useState(false);

  // Phase 2: Pre-Flight Security Gate modal
  const [gateModalOpen, setGateModalOpen] = useState(false);
  const [gateAssetId, setGateAssetId] = useState('');
  const [gateServerId, setGateServerId] = useState('');
  const [gateStrict, setGateStrict] = useState(false);
  const [gateRefresh, setGateRefresh] = useState(true);
  const [gateIncludeMutation, setGateIncludeMutation] = useState(false);
  const [gateRunning, setGateRunning] = useState(false);
  const [gateReport, setGateReport] = useState<PreFlightGateReport | null>(null);

  // Phase 2: Post-Remediation Dual Verification modal
  const [verifyModal, setVerifyModal] = useState<{
    title: string;
    trigger_source: string;
    asset_ids?: string[];
    server_ids?: string[];
    event_ids?: string[];
    chain_ids?: string[];
  } | null>(null);
  const [verifyAutoResolve, setVerifyAutoResolve] = useState(true);
  const [verifyIncludeMutation, setVerifyIncludeMutation] = useState(true);
  const [verifyRunning, setVerifyRunning] = useState(false);
  const [verifyReport, setVerifyReport] = useState<DualVerificationReport | null>(null);

  // Phase 2: Backup Resilience modals & state
  const [backupModalOpen, setBackupModalOpen] = useState(false);
  const [backupForm, setBackupForm] = useState<BackupFormState>(() => emptyBackupForm(servers));
  const [savingBackup, setSavingBackup] = useState(false);
  const [inspectingBackupKey, setInspectingBackupKey] = useState('');
  const [drillModalTarget, setDrillModalTarget] = useState<BusinessBackupTarget | null>(null);
  const [drillNote, setDrillNote] = useState('');
  const [savingDrill, setSavingDrill] = useState(false);

  // Safe IP block command preview modal
  const [blockModal, setBlockModal] = useState<{ ip: string; serverId?: string } | null>(null);

  // Per-host audit policy / exemption modal
  const [hostPolicyModalHost, setHostPolicyModalHost] = useState<HostDefenseSnapshot | null>(null);
  const [hostPolicyDraft, setHostPolicyDraft] = useState<HostAuditPolicy>({});
  const [hostPolicyPortsText, setHostPolicyPortsText] = useState('');
  const [hostPolicyPublicPortsText, setHostPolicyPublicPortsText] = useState('');
  const [savingHostPolicy, setSavingHostPolicy] = useState(false);

  // Asset edit modal on-demand domain / proxy re-detection
  const [redetectingAsset, setRedetectingAsset] = useState(false);
  const [redetectResult, setRedetectResult] = useState<BusinessAssetRedetectResult | null>(null);
  const [redetectError, setRedetectError] = useState('');

  const serverMap = useMemo(() => {
    const m: Record<string, ServerView> = {};
    for (const s of servers) m[s.id] = s;
    return m;
  }, [servers]);

  const pageBodyRef = useRef<HTMLDivElement | null>(null);
  const policyHydratedRef = useRef(false);
  const verifyReqSeqRef = useRef(0);
  const gateReqSeqRef = useRef(0);
  const onBadgeChangeRef = useRef(onBadgeChange);
  const onNotifyRef = useRef(onNotify);
  onBadgeChangeRef.current = onBadgeChange;
  onNotifyRef.current = onNotify;

  // Scroll the workspace body back to top when switching sub-tabs or asset detail
  useEffect(() => {
    if (pageBodyRef.current) {
      pageBodyRef.current.scrollTop = 0;
    }
  }, [subTab, selectedAssetId]);

  // Allow Escape key to close active modals cleanly
  useEffect(() => {
    const anyModalOpen =
      gateModalOpen || Boolean(verifyModal) || backupModalOpen || Boolean(drillModalTarget) || modalOpen || Boolean(blockModal);
    if (!anyModalOpen) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key !== 'Escape') return;
      if (drillModalTarget) setDrillModalTarget(null);
      else if (backupModalOpen) setBackupModalOpen(false);
      else if (verifyModal) {
        verifyReqSeqRef.current += 1;
        setVerifyRunning(false);
        setVerifyModal(null);
      } else if (gateModalOpen) {
        gateReqSeqRef.current += 1;
        setGateRunning(false);
        setGateModalOpen(false);
      } else if (blockModal) setBlockModal(null);
      else if (modalOpen) setModalOpen(false);
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [gateModalOpen, verifyModal, backupModalOpen, drillModalTarget, modalOpen, blockModal]);

  // Reset stale Pre-Flight Gate target selections if the selected asset/server is deleted
  useEffect(() => {
    if (gateAssetId && overview?.settings?.assets) {
      const exists = overview.settings.assets.some((a) => a.id === gateAssetId && a.enabled && a.kind !== 'retired');
      if (!exists) setGateAssetId('');
    }
    if (gateServerId && !servers.some((s) => s.id === gateServerId)) {
      setGateServerId('');
    }
  }, [gateAssetId, gateServerId, overview?.settings?.assets, servers]);

  const hydratePolicy = useCallback((settings: BusinessSettingsView) => {
    policyHydratedRef.current = true;
    setPolicyDraft(settings);
    setPolicyTrustedText((settings.trusted_ips || []).join('\n'));
    setPolicyCDNText((settings.trusted_cdn_cidrs || []).join('\n'));
    setPolicyCCIgnoreText((settings.cc_ignore_paths || []).join('\n'));
    setPolicyCTAllowedText((settings.ct_allowed_subdomains || []).join('\n'));
    setPolicyWebhookInput('');
    setPolicyClearWebhook(false);
    setPolicyProxyInput('');
    setPolicyClearProxy(false);
    setPolicyHeaderValInput('');
    setPolicyClearHeaderVal(false);
  }, []);

  const loadOverview = useCallback(
    async (silent = false) => {
      if (!silent) setLoading(true);
      try {
        const res = await api.getBusinessOverview();
        setOverview(res);
        if (!policyHydratedRef.current) {
          hydratePolicy(res.settings);
        }
        const firingCount =
          res.kpi.firing_events ??
          (res.events || []).filter((ev) => ev.status === 'firing').length;
        onBadgeChangeRef.current?.(
          firingCount,
          res.kpi.undiscovered_count || 0,
          res.kpi.attack_chain_count || 0
        );
      } catch (err) {
        if (!silent) {
          onNotifyRef.current(err instanceof Error ? err.message : '加载业务监控数据失败');
        }
      } finally {
        if (!silent) setLoading(false);
      }
    },
    [hydratePolicy]
  );

  const loadAssetDetail = useCallback(async (id: string) => {
    if (!id) return;
    setDetailLoading(true);
    try {
      const det = await api.getBusinessAssetDetail(id);
      setAssetDetail(det);
    } catch (err) {
      onNotifyRef.current(err instanceof Error ? err.message : '加载业务详情失败');
      setSelectedAssetId('');
      setAssetDetail(null);
    } finally {
      setDetailLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadOverview(false);
    const timer = window.setInterval(() => {
      void loadOverview(true);
    }, 30000);
    return () => window.clearInterval(timer);
  }, [loadOverview]);

  useEffect(() => {
    if (selectedAssetId) {
      void loadAssetDetail(selectedAssetId);
    } else {
      setAssetDetail(null);
    }
  }, [selectedAssetId, loadAssetDetail]);

  const handleDiscover = async () => {
    setDiscovering(true);
    try {
      const res = await api.discoverBusiness();
      onBadgeChange?.(res.business_active_alerts, res.business_undiscovered, res.business_attack_chains);
      onNotify(
        res.discoveries.length > 0
          ? `全栈发现完成：发现 ${res.discoveries.length} 个未纳管业务候选`
          : '全栈扫描完成：未发现新的未纳管业务'
      );
      await loadOverview(true);
    } catch (err) {
      onNotify(err instanceof Error ? err.message : '全栈业务发现失败');
    } finally {
      setDiscovering(false);
    }
  };

  const handleIgnoreDiscovery = async (key: string) => {
    try {
      const res = await api.ignoreBusinessDiscovery(key);
      onBadgeChange?.(res.business_active_alerts, res.business_undiscovered, res.business_attack_chains);
      await loadOverview(true);
      onNotify('已忽略该发现候选');
    } catch (err) {
      onNotify(err instanceof Error ? err.message : '忽略失败');
    }
  };

  const handleRestoreDiscoveries = async () => {
    try {
      await api.restoreBusinessDiscoveries();
      onNotify('已重置忽略列表，可重新执行全栈发现');
      await loadOverview(true);
    } catch (err) {
      onNotify(err instanceof Error ? err.message : '重置失败');
    }
  };

  const handleInspect = async (opts: {
    key: string;
    asset_id?: string;
    server_id?: string;
    include_host_posture?: boolean;
    include_active_mutation?: boolean;
  }) => {
    setInspectingKey(opts.key);
    try {
      const res = await api.inspectBusiness({
        asset_id: opts.asset_id,
        server_id: opts.server_id,
        include_host_posture: opts.include_host_posture ?? true,
        include_active_mutation: opts.include_active_mutation ?? false,
        force_admin_api: true,
      });
      onBadgeChange?.(res.business_active_alerts, res.business_undiscovered, res.business_attack_chains);
      onNotify(
        `巡检完成：业务 ${res.asset_snapshots?.length || 0} 项 · 主机边界 ${res.host_snapshots?.length || 0} 台 · 攻击链 ${res.attack_chains?.length || 0} 条`
      );
      await loadOverview(true);
      if (selectedAssetId) {
        await loadAssetDetail(selectedAssetId);
      }
    } catch (err) {
      onNotify(err instanceof Error ? err.message : '执行安全巡检失败');
    } finally {
      setInspectingKey('');
    }
  };

  const openCreateModal = (kind: BusinessKind = 'web_api', cand?: BusinessDiscoveredCandidate) => {
    setForm(cand ? formFromCandidate(cand, servers) : emptyAssetForm(servers, kind));
    setRedetectResult(null);
    setRedetectError('');
    setModalOpen(true);
  };

  const openEditModal = (a: BusinessAssetView) => {
    setForm(formFromAsset(a, servers));
    setRedetectResult(null);
    setRedetectError('');
    setModalOpen(true);
  };

  const handleRedetectAsset = async () => {
    if (!form.server_id) {
      onNotify('请先选择主绑定服务器后再执行自动识别');
      return;
    }
    setRedetectingAsset(true);
    setRedetectError('');
    try {
      const res = await api.redetectBusinessAsset({
        asset_id: form.id || undefined,
        server_id: form.server_id,
        kind: form.kind,
        container_name: form.container_name.trim() || undefined,
        container_port: form.container_port > 0 ? form.container_port : undefined,
        loopback_url: form.loopback_url.trim() || undefined,
      });
      setRedetectResult(res.result);
      if (res.result.site_candidates.length === 0) {
        onNotify('已完成本机扫描，但未发现匹配的反代域名或 /api/status server_address');
      } else {
        onNotify(`已从主机实时识别到 ${res.result.site_candidates.length} 个候选站点，可按来源核对后一键填入`);
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : '重新自动识别失败';
      setRedetectError(msg);
      onNotify(msg);
    } finally {
      setRedetectingAsset(false);
    }
  };

  const applyRedetectSiteCandidate = (
    cand: BusinessRedetectSiteCandidate,
    res: BusinessAssetRedetectResult
  ) => {
    setForm((prev) => {
      const mergedDomains: string[] = [];
      const addDom = (d: string) => {
        const clean = d.trim().toLowerCase();
        if (clean && !mergedDomains.includes(clean)) mergedDomains.push(clean);
      };
      try {
        const parsed = new URL(cand.site_url);
        if (parsed.hostname) addDom(parsed.hostname);
      } catch {
        // ignore URL parse error
      }
      for (const d of cand.domains || []) addDom(d);
      const nextPort =
        res.container_port && res.container_port > 0 ? res.container_port : prev.container_port;
      return {
        ...prev,
        site_url: cand.site_url,
        domains_text: mergedDomains.length > 0 ? mergedDomains.join(', ') : prev.domains_text,
        container_port: nextPort,
        loopback_url: res.loopback_url || prev.loopback_url,
        reverse_proxy_type: cand.proxy_type || res.reverse_proxy_type || prev.reverse_proxy_type,
        proxy_config_path: cand.config_path || prev.proxy_config_path,
        access_log_path: cand.access_log_path || prev.access_log_path,
      };
    });
    onNotify(`已填入候选站点 ${cand.site_url}，确认无误后请点击「保存」`);
  };

  const handleSaveAsset = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!form.name.trim()) {
      onNotify('请填写业务名称');
      return;
    }
    if (form.kind === 'newapi' && !form.container_name.trim()) {
      onNotify('请填写 NewAPI 的 Docker 容器名');
      return;
    }
    if (form.kind === 'retired' && parseCSVStrings(form.retired_targets_text).length === 0) {
      onNotify('请至少填写一个已下线域名、URL 或 IP:端口');
      return;
    }
    setSavingAsset(true);
    try {
      const payload: BusinessAssetMutationPayload = {
        id: form.id || undefined,
        name: form.name.trim(),
        kind: form.kind,
        sensitivity_group: form.sensitivity_group,
        enabled: form.enabled,
        server_id: form.server_id || undefined,
        peer_server_ids: form.peer_server_ids,
        domains: parseCSVStrings(form.domains_text),
        site_url: form.site_url.trim() || undefined,
        health_path: form.health_path.trim() || undefined,
        loopback_url: form.loopback_url.trim() || undefined,
        origin_ip: form.origin_ip.trim() || undefined,
        behind_cdn: form.behind_cdn,
        cdn_provider: resolveCDNProviderForPayload(form.behind_cdn, form.cdn_provider),
        check_homepage: form.check_homepage,
        skip_tls_verify: form.skip_tls_verify,
        active_mutation_probe: form.active_mutation_probe,
        protected_paths: parseCSVStrings(form.protected_paths_text),
        http_proxy_url: form.http_proxy_url.trim() || undefined,
        clear_http_proxy: form.clear_http_proxy,
        custom_user_agent: form.custom_user_agent.trim() || undefined,
        container_id: form.container_id.trim() || undefined,
        container_name: form.container_name.trim() || undefined,
        container_image: form.container_image.trim() || undefined,
        container_port: form.container_port || undefined,
        service_name: form.service_name.trim() || undefined,
        reverse_proxy_type: form.reverse_proxy_type,
        proxy_config_path: form.proxy_config_path.trim() || undefined,
        access_log_path: form.access_log_path.trim() || undefined,
        web_root: form.web_root.trim() || undefined,
        cms_type: form.cms_type || undefined,
        auth_hardening: form.auth_hardening,
        tunnel_tech: form.tunnel_tech || undefined,
        tunnel_control_port: form.tunnel_control_port || undefined,
        tunnel_dashboard_port: form.tunnel_dashboard_port || undefined,
        tunnel_config_path: form.tunnel_config_path.trim() || undefined,
        tunnel_client_config_path: form.tunnel_client_config_path.trim() || undefined,
        tunnel_allowed_ports: parseCSVStrings(form.tunnel_allowed_ports_text),
        mesh_expected_subnets: parseCSVStrings(form.mesh_expected_subnets_text),
        expected_public_ports: parseCSVPorts(form.expected_public_ports_text),
        sensitive_ports: parseCSVPorts(form.sensitive_ports_text),
        trusted_ips: parseCSVStrings(form.trusted_ips_text),
        cc_ignore_paths: parseCSVStrings(form.cc_ignore_paths_text),
        admin_api_endpoint: form.admin_api_endpoint.trim() || undefined,
        admin_token: form.admin_token.trim() || undefined,
        clear_admin_token: form.clear_admin_token,
        admin_user_id: form.admin_user_id || 1,
        retired_targets: parseCSVStrings(form.retired_targets_text),
        notes: form.notes.trim() || undefined,
        auto_discovered: form.auto_discovered,
        discovery_key: form.discovery_key || undefined,
        inspect_now: form.inspect_now,
        include_host_posture: form.inspect_now,
      };
      const res = await api.upsertBusinessAsset(payload);
      onBadgeChange?.(res.business_active_alerts, res.business_undiscovered, res.business_attack_chains);
      setModalOpen(false);
      onNotify(form.id ? `已更新业务「${res.asset.name}」` : `已纳管业务「${res.asset.name}」`);
      await loadOverview(true);
      if (selectedAssetId === res.asset.id) {
        await loadAssetDetail(res.asset.id);
      }
    } catch (err) {
      onNotify(err instanceof Error ? err.message : '保存业务资产失败');
    } finally {
      setSavingAsset(false);
    }
  };

  const handleDeleteAsset = async (a: BusinessAssetView) => {
    if (!window.confirm(`确认移除业务监控「${a.name}」？关联历史趋势将被清理，正在触发的告警将自动关闭。`)) {
      return;
    }
    try {
      const res = await api.deleteBusinessAsset(a.id);
      onBadgeChange?.(res.business_active_alerts, res.business_undiscovered, res.business_attack_chains);
      if (selectedAssetId === a.id) {
        setSelectedAssetId('');
      }
      onNotify(`已移除业务「${a.name}」`);
      await loadOverview(true);
    } catch (err) {
      onNotify(err instanceof Error ? err.message : '移除业务失败');
    }
  };

  const handleEventStatus = async (id: string, status: 'acknowledged' | 'resolved') => {
    try {
      const res = await api.updateBusinessEventStatus(id, status);
      onBadgeChange?.(res.business_active_alerts, res.business_undiscovered, res.business_attack_chains);
      await loadOverview(true);
      if (selectedAssetId) await loadAssetDetail(selectedAssetId);
      onNotify(status === 'acknowledged' ? '已确认安全事件' : '已标记安全事件为已解决');
    } catch (err) {
      onNotify(err instanceof Error ? err.message : '更新状态失败');
    }
  };

  const handleClearResolved = async () => {
    try {
      const res = await api.clearResolvedBusinessEvents();
      onNotify(`已清理 ${res.removed} 条已解决历史事件`);
      await loadOverview(true);
    } catch (err) {
      onNotify(err instanceof Error ? err.message : '清理失败');
    }
  };

  const handleAddWhitelist = async (ip: string, assetId = '') => {
    try {
      const res = await api.addBusinessWhitelist(ip, assetId);
      if (!assetId && res?.settings) {
        const nextTrusted = res.settings.trusted_ips || [];
        setPolicyTrustedText(nextTrusted.join('\n'));
        setPolicyDraft((prev) => (prev ? { ...prev, trusted_ips: nextTrusted } : res.settings));
      }
      onNotify(`已将 ${ip} 加入${assetId ? '该业务' : '全局'}可信白名单`);
      await loadOverview(true);
    } catch (err) {
      onNotify(err instanceof Error ? err.message : '加白失败');
    }
  };

  const handleSavePolicy = async () => {
    if (!policyDraft) return;
    setSavingPolicy(true);
    try {
      const res = await api.updateBusinessPolicy({
        enabled: policyDraft.enabled,
        interval_sec: policyDraft.interval_sec,
        posture_interval_min: policyDraft.posture_interval_min,
        active_probe_interval_min: policyDraft.active_probe_interval_min,
        admin_api_interval_sec: policyDraft.admin_api_interval_sec,
        discovery_interval_min: policyDraft.discovery_interval_min,
        max_log_lines_per_sweep: policyDraft.max_log_lines_per_sweep,
        overload_cpu_threshold: policyDraft.overload_cpu_threshold,
        retention_points: policyDraft.retention_points,
        max_events: policyDraft.max_events,
        probe_server_id: policyDraft.probe_server_id || '',
        global_http_proxy_url: policyProxyInput.trim() || undefined,
        clear_global_http_proxy: policyClearProxy,
        probe_allow_header_name: policyDraft.probe_allow_header_name || 'X-SNS-Probe',
        probe_allow_header_value: policyHeaderValInput.trim() || undefined,
        clear_probe_allow_header_value: policyClearHeaderVal,
        active_mutation_global_enabled: policyDraft.active_mutation_global_enabled,
        probe_max_qps: policyDraft.probe_max_qps,
        trusted_ips: parseCSVStrings(policyTrustedText),
        trusted_cdn_cidrs: parseCSVStrings(policyCDNText),
        cc_ignore_paths: parseCSVStrings(policyCCIgnoreText),
        ct_monitor_enabled: Boolean(policyDraft.ct_monitor_enabled),
        ct_interval_hours: policyDraft.ct_interval_hours || 24,
        ct_allowed_subdomains: parseCSVStrings(policyCTAllowedText),
        sync_to_alert_center: policyDraft.sync_to_alert_center,
        notify_webhook: policyDraft.notify_webhook,
        reuse_monitor_webhook: policyDraft.reuse_monitor_webhook,
        reuse_ai_patrol_webhook: policyDraft.reuse_ai_patrol_webhook,
        notify_qqbot: policyDraft.notify_qqbot,
        custom_webhook_url: policyWebhookInput.trim() || undefined,
        clear_custom_webhook: policyClearWebhook,
        rules: policyDraft.rules,
      });
      hydratePolicy(res.settings);
      onNotify('业务纵深监控策略已保存');
      await loadOverview(true);
    } catch (err) {
      onNotify(err instanceof Error ? err.message : '保存策略失败');
    } finally {
      setSavingPolicy(false);
    }
  };

  const handleTestWebhook = async () => {
    if (!policyDraft) return;
    setTestingWebhook(true);
    try {
      const res = await api.testBusinessWebhook({
        custom_webhook_url: policyWebhookInput.trim() || undefined,
        reuse_monitor_webhook: policyDraft.reuse_monitor_webhook,
        reuse_ai_patrol_webhook: policyDraft.reuse_ai_patrol_webhook,
      });
      onNotify(res.message || '测试通知已发送');
    } catch (err) {
      onNotify(err instanceof Error ? err.message : '测试通知失败');
    } finally {
      setTestingWebhook(false);
    }
  };

  // --- Phase 2 Handlers: Dual Verification, Pre-Flight Gate, Backups, CT ---

  const closeVerifyModal = () => {
    verifyReqSeqRef.current += 1;
    setVerifyRunning(false);
    setVerifyModal(null);
  };

  const closeGateModal = () => {
    gateReqSeqRef.current += 1;
    setGateRunning(false);
    setGateModalOpen(false);
  };

  const openDualVerifyModal = (ctx: {
    title: string;
    trigger_source: string;
    asset_ids?: string[];
    server_ids?: string[];
    event_ids?: string[];
    chain_ids?: string[];
  }) => {
    verifyReqSeqRef.current += 1;
    setVerifyRunning(false);
    setVerifyModal(ctx);
    setVerifyReport(null);
    setVerifyAutoResolve(true);
    setVerifyIncludeMutation(true);
  };

  const handleRunDualVerify = async () => {
    if (!verifyModal || verifyRunning) return;
    const reqSeq = ++verifyReqSeqRef.current;
    setVerifyRunning(true);
    try {
      const res = await api.runBusinessDualVerification({
        trigger_source: verifyModal.trigger_source,
        asset_ids: verifyModal.asset_ids,
        server_ids: verifyModal.server_ids,
        event_ids: verifyModal.event_ids,
        chain_ids: verifyModal.chain_ids,
        include_active_mutation: verifyIncludeMutation,
        auto_resolve: verifyAutoResolve,
      });
      if (verifyReqSeqRef.current !== reqSeq) return;
      setVerifyReport(res.report);
      onBadgeChange?.(
        res.business_active_alerts,
        res.business_undiscovered,
        res.business_attack_chains
      );
      if (res.report.status === 'passed') {
        const closed = res.report.auto_resolved_events?.length || 0;
        onNotify(
          closed > 0
            ? `双复验通过！已自动闭环 ${closed} 条关联安全事件与告警`
            : '正负向双复验全部通过：业务零误伤且风险已清除'
        );
      } else if (res.report.error) {
        onNotify(`双复验未完全通过（采集异常）：${res.report.error}`);
      } else {
        onNotify('双复验已完成，部分检查未通过，请查看详细对比');
      }
      await loadOverview(true);
      if (selectedAssetId) await loadAssetDetail(selectedAssetId);
    } catch (err) {
      if (verifyReqSeqRef.current !== reqSeq) return;
      onNotify(err instanceof Error ? err.message : '执行修复后双复验失败');
    } finally {
      if (verifyReqSeqRef.current === reqSeq) {
        setVerifyRunning(false);
      }
    }
  };

  const handleRunPreFlightGate = async () => {
    if (gateRunning) return;
    const reqSeq = ++gateReqSeqRef.current;
    setGateRunning(true);
    try {
      const res = await api.runBusinessPreFlightGate({
        asset_ids: gateAssetId ? [gateAssetId] : undefined,
        server_ids: gateServerId ? [gateServerId] : undefined,
        refresh: gateRefresh,
        strict: gateStrict,
        include_active_mutation: gateIncludeMutation,
      });
      if (gateReqSeqRef.current !== reqSeq) return;
      setGateReport(res.report);
      onNotify(
        res.report.verdict === 'pass'
          ? '上线前安全门禁通过（PASS）'
          : res.report.verdict === 'warn'
          ? `上线前安全门禁预警（WARN · ${res.report.warn_count} 项预警）`
          : `上线前安全门禁拦截（FAIL · ${res.report.fail_count} 项阻断）`
      );
    } catch (err) {
      if (gateReqSeqRef.current !== reqSeq) return;
      onNotify(err instanceof Error ? err.message : '执行上线前安全门禁失败');
    } finally {
      if (gateReqSeqRef.current === reqSeq) {
        setGateRunning(false);
      }
    }
  };

  const openCreateBackupModal = () => {
    setBackupForm(emptyBackupForm(servers));
    setBackupModalOpen(true);
  };

  const openEditBackupModal = (t: BusinessBackupTarget) => {
    setBackupForm(backupFormFromTarget(t));
    setBackupModalOpen(true);
  };

  const handleSaveBackupTarget = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!backupForm.name.trim() || !backupForm.server_id || !backupForm.backup_dir.trim()) {
      onNotify('请填写任务名称、目标主机与备份目录绝对路径');
      return;
    }
    setSavingBackup(true);
    try {
      const minMB = Number(backupForm.min_size_mb);
      const payload: BusinessBackupTargetMutationPayload = {
        id: backupForm.id || undefined,
        name: backupForm.name.trim(),
        enabled: backupForm.enabled,
        server_id: backupForm.server_id,
        asset_id: backupForm.asset_id || undefined,
        backup_dir: backupForm.backup_dir.trim(),
        file_pattern: backupForm.file_pattern.trim() || '*',
        max_age_hours: backupForm.max_age_hours || 24,
        min_size_bytes:
          Number.isFinite(minMB) && minMB > 0 ? Math.round(minMB * 1024 * 1024) : 0,
        max_size_drop_percent: backupForm.max_size_drop_percent || 50,
        verify_integrity: backupForm.verify_integrity,
        drill_interval_days: backupForm.drill_interval_days || 0,
        db_engine: backupForm.db_engine || undefined,
        db_backup_user: backupForm.db_backup_user.trim() || undefined,
        db_container_name: backupForm.db_container_name.trim() || undefined,
        notes: backupForm.notes.trim() || undefined,
        inspect_now: backupForm.inspect_now,
      };
      const res = await api.upsertBusinessBackupTarget(payload);
      setBackupModalOpen(false);
      onNotify(backupForm.id ? `已更新备份任务「${res.target.name}」` : `已新增备份任务「${res.target.name}」`);
      await loadOverview(true);
    } catch (err) {
      onNotify(err instanceof Error ? err.message : '保存备份任务失败');
    } finally {
      setSavingBackup(false);
    }
  };

  const handleDeleteBackupTarget = async (t: BusinessBackupTarget) => {
    if (!window.confirm(`确认删除备份监控任务「${t.name}」？`)) return;
    try {
      await api.deleteBusinessBackupTarget(t.id);
      onNotify(`已删除备份任务「${t.name}」`);
      await loadOverview(true);
    } catch (err) {
      onNotify(err instanceof Error ? err.message : '删除备份任务失败');
    }
  };

  const handleInspectBackups = async (targetId = '') => {
    const key = targetId || '_all';
    setInspectingBackupKey(key);
    try {
      const res = await api.inspectBusinessBackups(targetId);
      onNotify(`备份韧性巡检完成：共核查 ${res.snapshots?.length || 0} 项任务`);
      await loadOverview(true);
    } catch (err) {
      onNotify(err instanceof Error ? err.message : '巡检备份任务失败');
    } finally {
      setInspectingBackupKey('');
    }
  };

  const handleSubmitRestoreDrill = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!drillModalTarget) return;
    setSavingDrill(true);
    try {
      await api.recordBackupRestoreDrill(drillModalTarget.id, drillNote.trim());
      onNotify(`已登记「${drillModalTarget.name}」的恢复演练记录`);
      setDrillModalTarget(null);
      setDrillNote('');
      await loadOverview(true);
    } catch (err) {
      onNotify(err instanceof Error ? err.message : '登记恢复演练失败');
    } finally {
      setSavingDrill(false);
    }
  };

  const handleRunCTScan = async () => {
    if (scanningCT) return;
    setScanningCT(true);
    try {
      const savedAllow = (overview?.settings?.ct_allowed_subdomains || []).join('\n').trim();
      const hasUnsavedAllow = policyCTAllowedText.trim() !== savedAllow;
      const res = await api.runBusinessCTScan();
      const snaps = res.snapshots || [];
      const failedCount = snaps.filter((item) => Boolean(item.error)).length;
      const shadows = snaps.reduce((acc, item) => acc + (item.shadow_subdomains?.length || 0), 0);
      const unsavedHint = hasUnsavedAllow ? '（提示：当前白名单编辑尚未保存，本次按已保存策略执行）' : '';
      if (failedCount > 0) {
        onNotify(
          `CT 日志扫描完成：覆盖 ${snaps.length} 个主域名（${failedCount} 个拉取失败/限流），检出 ${shadows} 个影子子域名${unsavedHint}`
        );
      } else {
        onNotify(
          `CT 日志扫描完成：覆盖 ${snaps.length} 个主域名，发现 ${shadows} 个未登记影子子域名${unsavedHint}`
        );
      }
      await loadOverview(true);
    } catch (err) {
      onNotify(err instanceof Error ? err.message : '执行 CT 日志扫描失败');
    } finally {
      setScanningCT(false);
    }
  };

  const triggerAIDiagnoseChain = (ch: AttackChainFinding) => {
    const sid = ch.server_ids?.[0] || servers[0]?.id || '';
    const stepsText = (ch.steps || [])
      .map((st, idx) => `${idx + 1}. [${STAGE_LABELS[st.stage] || st.stage}] ${st.title}：${st.evidence}`)
      .join('\n');
    const prompt = `请针对业务安全监控自动合成的跨层攻击链进行只读深度取证与安全加固方案设计（所有写操作请通过变更审批计划单交我确认）：
- 攻击链标题：${ch.title}
- 严重度：${ch.severity}（置信度：${ch.confidence}）
- 爆炸半径：${ch.blast_radius}
- 最优阻断点 (Choke Point)：${ch.choke_point}
- 串联路径：
${stepsText}

请先通过只读命令核实现场配置与运行实态，再按「最优阻断点优先、防误伤 CDN/当前运维 IP、预检+优雅重载」原则给出分步加固与正负向双复验方案。`;
    onDiagnoseWithAI(sid, prompt);
  };

  const triggerAIDiagnoseEvent = (ev: BusinessSecurityEvent) => {
    const sid = ev.server_id || servers[0]?.id || '';
    const prompt = `请分析业务监控检出的安全风险并给出最小成本加固建议（任何修改请走变更审批单人工确认）：
- 事件：${ev.title} (${ev.rule_kind})
- 严重度：${ev.severity} | 范围：${ev.scope} | 视角：${ev.layer}
- 摘要：${ev.summary}
${ev.choke_point ? `- 建议阻断点：${ev.choke_point}\n` : ''}${ev.evidence_samples?.length ? `- 脱敏证据：\n${ev.evidence_samples.slice(0, 4).join('\n')}` : ''}`;
    onDiagnoseWithAI(sid, prompt);
  };

  const triggerAIDiagnoseHost = (hs: HostDefenseSnapshot) => {
    const lines: string[] = [];
    if (hs.blackhole_443.status === 'leaked' && !hs.blackhole_443.policy_exempted)
      lines.push(`- 443 黑洞缺失：${hs.blackhole_443.detail}`);
    const bypass = (hs.network_boundary || []).filter((n) => n.bypass_firewall || n.risk_level === 'critical');
    if (bypass.length > 0) lines.push(`- 四方网络边界高危项：${bypass.map((b) => `:${b.port}(${b.summary})`).join('；')}`);
    if (hs.privilege_inversions?.length) lines.push(`- 权限倒挂：${hs.privilege_inversions.map((p) => p.detail).join('；')}`);
    if (hs.sshd_posture.weak_findings?.length) lines.push(`- sshd -T 弱认证：${hs.sshd_posture.weak_findings.join('；')}`);
    if (hs.ssrf_risk.risk_level !== 'safe') lines.push(`- 同机 SSRF 跳板：${hs.ssrf_risk.summary}`);
    const prompt = `请对主机「${hs.server_name} (${hs.server_host})」的主机纵深安全底座（当前得分 ${hs.defense_score}/100）做深度只读核查与加固方案：\n${lines.join('\n') || '请全面核查 443 黑洞、四方边界、权限倒挂与容器基线。'}`;
    onDiagnoseWithAI(hs.server_id, prompt);
  };

  const openHostPolicyModal = (hs: HostDefenseSnapshot, prefillPublicPort?: number) => {
    const existing = overview?.settings?.host_policies?.[hs.server_id];
    const nextPublicPorts = [...(existing?.expected_public_ports || [])];
    if (
      prefillPublicPort &&
      Number.isInteger(prefillPublicPort) &&
      prefillPublicPort > 0 &&
      prefillPublicPort <= 65535 &&
      !HARD_REDLINE_PUBLIC_PORTS.has(prefillPublicPort) &&
      !nextPublicPorts.includes(prefillPublicPort)
    ) {
      nextPublicPorts.push(prefillPublicPort);
      nextPublicPorts.sort((a, b) => a - b);
    }
    const cloned: HostAuditPolicy = {
      allow_ssh_password_auth: Boolean(existing?.allow_ssh_password_auth),
      allow_firewall_inactive: Boolean(existing?.allow_firewall_inactive),
      ignore_private_ssh_new_ip: Boolean(existing?.ignore_private_ssh_new_ip),
      expected_local_ports: [...(existing?.expected_local_ports || [])],
      expected_public_ports: nextPublicPorts,
      container_exemptions: (existing?.container_exemptions || []).map((ce) => ({
        container: ce.container,
        allowed_checks: [...(ce.allowed_checks || [])],
        note: ce.note || '',
      })),
      exempted_rules: [...(existing?.exempted_rules || [])],
      notes: existing?.notes || '',
    };
    setHostPolicyDraft(cloned);
    setHostPolicyPortsText((cloned.expected_local_ports || []).join(', '));
    setHostPolicyPublicPortsText((cloned.expected_public_ports || []).join(', '));
    setHostPolicyModalHost(hs);
  };

  const quickToggleContainerExemption = (containerName: string, token: string) => {
    setHostPolicyDraft((prev) => {
      const list = (prev.container_exemptions || []).map((ce) => ({
        ...ce,
        allowed_checks: [...(ce.allowed_checks || [])],
      }));
      const idx = list.findIndex((ce) => ce.container.toLowerCase() === containerName.toLowerCase());
      if (idx >= 0) {
        const cur = list[idx].allowed_checks;
        if (cur.includes(token)) {
          const nextChecks = cur.filter((c) => c !== token);
          if (nextChecks.length === 0) {
            list.splice(idx, 1);
          } else {
            list[idx].allowed_checks = nextChecks;
          }
        } else {
          list[idx].allowed_checks = [...cur, token];
        }
      } else {
        list.push({ container: containerName, allowed_checks: [token], note: '' });
      }
      return { ...prev, container_exemptions: list };
    });
  };

  const quickAddExpectedLocalPort = (port: number) => {
    const existing = hostPolicyPortsText
      .split(/[\s,，;；]+/)
      .map((s) => Number(s.trim()))
      .filter((n) => Number.isInteger(n) && n > 0 && n <= 65535);
    if (!existing.includes(port)) {
      const next = [...existing, port].sort((a, b) => a - b);
      setHostPolicyPortsText(next.join(', '));
    }
  };

  const quickToggleExpectedPublicPort = (port: number) => {
    if (HARD_REDLINE_PUBLIC_PORTS.has(port)) return;
    const existing = hostPolicyPublicPortsText
      .split(/[\s,，;；]+/)
      .map((s) => Number(s.trim()))
      .filter((n) => Number.isInteger(n) && n > 0 && n <= 65535);
    const next = existing.includes(port)
      ? existing.filter((p) => p !== port)
      : [...existing, port].sort((a, b) => a - b);
    setHostPolicyPublicPortsText(next.join(', '));
  };

  const handleSaveHostPolicy = async (e: React.FormEvent, resetAll = false) => {
    e.preventDefault();
    if (!hostPolicyModalHost || savingHostPolicy) return;
    setSavingHostPolicy(true);
    try {
      let payload: HostAuditPolicy = {};
      if (!resetAll) {
        const parsedPorts: number[] = [];
        for (const rawTok of hostPolicyPortsText.split(/[\s,，;；]+/)) {
          const t = rawTok.trim();
          if (!t) continue;
          const n = Number(t);
          if (!Number.isInteger(n) || n <= 0 || n > 65535) {
            onNotify(`无效的本地端口号：${t}（须为 1~65535 整数）`);
            setSavingHostPolicy(false);
            return;
          }
          if (!parsedPorts.includes(n)) parsedPorts.push(n);
        }
        const parsedPublicPorts: number[] = [];
        for (const rawTok of hostPolicyPublicPortsText.split(/[\s,，;；]+/)) {
          const t = rawTok.trim();
          if (!t) continue;
          const n = Number(t);
          if (!Number.isInteger(n) || n <= 0 || n > 65535) {
            onNotify(`无效的预期公网端口号：${t}（须为 1~65535 整数）`);
            setSavingHostPolicy(false);
            return;
          }
          if (HARD_REDLINE_PUBLIC_PORTS.has(n)) {
            onNotify(`端口 ${n} 属于数据库 / Docker API / 调试红线端口，禁止加入公网开放白名单`);
            setSavingHostPolicy(false);
            return;
          }
          if (!parsedPublicPorts.includes(n)) parsedPublicPorts.push(n);
        }
        const cleanedContainers: ContainerExemptionRule[] = (hostPolicyDraft.container_exemptions || [])
          .map((ce) => ({
            container: ce.container.trim(),
            allowed_checks: (ce.allowed_checks || []).filter(Boolean),
            note: (ce.note || '').trim(),
          }))
          .filter((ce) => ce.container !== '' && ce.allowed_checks.length > 0);
        payload = {
          allow_ssh_password_auth: Boolean(hostPolicyDraft.allow_ssh_password_auth),
          allow_firewall_inactive: Boolean(hostPolicyDraft.allow_firewall_inactive),
          ignore_private_ssh_new_ip: Boolean(hostPolicyDraft.ignore_private_ssh_new_ip),
          expected_local_ports: parsedPorts,
          expected_public_ports: parsedPublicPorts,
          container_exemptions: cleanedContainers,
          exempted_rules: hostPolicyDraft.exempted_rules || [],
          notes: (hostPolicyDraft.notes || '').trim(),
        };
      }
      const res = await api.updateBusinessHostPolicy(hostPolicyModalHost.server_id, payload);
      onBadgeChange?.(
        res.business_active_alerts,
        res.business_undiscovered,
        res.business_attack_chains
      );
      const monNote =
        res.resolved_monitor_alerts && res.resolved_monitor_alerts > 0
          ? `，并同步消除 ${res.resolved_monitor_alerts} 条监控中心告警`
          : '';
      onNotify(
        resetAll
          ? `已清空「${hostPolicyModalHost.server_name}」自定义豁免并重新计算评分`
          : `已保存「${hostPolicyModalHost.server_name}」安全策略并立即重算评分（当前 ${res.host_snapshot?.defense_score ?? '—'}/100）${monNote}`
      );
      setHostPolicyModalHost(null);
      await loadOverview(true);
    } catch (err) {
      onNotify(err instanceof Error ? err.message : '保存主机规则策略失败');
    } finally {
      setSavingHostPolicy(false);
    }
  };

  const filteredAssets = useMemo(() => {
    const list = overview?.assets || [];
    const q = assetSearch.trim().toLowerCase();
    return list.filter((item) => {
      if (kindFilter !== 'all' && item.asset.kind !== kindFilter) return false;
      if (groupFilter !== 'all' && item.asset.sensitivity_group !== groupFilter) return false;
      if (!q) return true;
      return (
        item.asset.name.toLowerCase().includes(q) ||
        (item.asset.site_url || '').toLowerCase().includes(q) ||
        (item.asset.domains || []).some((d) => d.toLowerCase().includes(q)) ||
        (item.server_name || '').toLowerCase().includes(q)
      );
    });
  }, [overview, kindFilter, groupFilter, assetSearch]);

  const filteredEvents = useMemo(() => {
    const list = overview?.events || [];
    const q = eventSearch.trim().toLowerCase();
    return list.filter((ev) => {
      if (eventStatusFilter === 'active' && ev.status === 'resolved') return false;
      if (eventStatusFilter === 'resolved' && ev.status !== 'resolved') return false;
      if (eventScopeFilter !== 'all' && ev.scope !== eventScopeFilter) return false;
      if (eventCatFilter !== 'all' && ev.category !== eventCatFilter) return false;
      if (eventSevFilter !== 'all' && ev.severity !== eventSevFilter) return false;
      if (!q) return true;
      return (
        ev.title.toLowerCase().includes(q) ||
        ev.summary.toLowerCase().includes(q) ||
        (ev.asset_name || '').toLowerCase().includes(q) ||
        (ev.server_name || '').toLowerCase().includes(q) ||
        (ev.source_ips || []).some((ip) => ip.includes(q)) ||
        matchesIPGeoQuery(q, ev.ip_geos)
      );
    });
  }, [overview, eventStatusFilter, eventScopeFilter, eventCatFilter, eventSevFilter, eventSearch]);

  const policyDirty = useMemo(() => {
    if (!policyDraft || !overview?.settings) return false;
    const saved = overview.settings;
    if (policyWebhookInput.trim() || policyClearWebhook || policyProxyInput.trim() || policyClearProxy || policyHeaderValInput.trim() || policyClearHeaderVal) {
      return true;
    }
    if (policyTrustedText !== (saved.trusted_ips || []).join('\n')) return true;
    if (policyCDNText !== (saved.trusted_cdn_cidrs || []).join('\n')) return true;
    if (policyCCIgnoreText !== (saved.cc_ignore_paths || []).join('\n')) return true;
    if (policyCTAllowedText !== (saved.ct_allowed_subdomains || []).join('\n')) return true;
    const scalarKeys: (keyof BusinessSettingsView)[] = [
      'enabled',
      'interval_sec',
      'posture_interval_min',
      'active_probe_interval_min',
      'admin_api_interval_sec',
      'discovery_interval_min',
      'max_log_lines_per_sweep',
      'overload_cpu_threshold',
      'retention_points',
      'max_events',
      'probe_server_id',
      'probe_allow_header_name',
      'active_mutation_global_enabled',
      'probe_max_qps',
      'ct_monitor_enabled',
      'ct_interval_hours',
      'sync_to_alert_center',
      'notify_webhook',
      'reuse_monitor_webhook',
      'reuse_ai_patrol_webhook',
      'notify_qqbot',
    ];
    for (const k of scalarKeys) {
      if ((policyDraft[k] ?? '') !== (saved[k] ?? '')) return true;
    }
    if (policyDraft.rules.length !== saved.rules.length) return true;
    for (let i = 0; i < policyDraft.rules.length; i++) {
      const a = policyDraft.rules[i];
      const b = saved.rules[i];
      if (
        !b ||
        a.kind !== b.kind ||
        a.enabled !== b.enabled ||
        a.warning_threshold !== b.warning_threshold ||
        a.critical_threshold !== b.critical_threshold
      ) {
        return true;
      }
    }
    return false;
  }, [
    policyDraft,
    overview?.settings,
    policyTrustedText,
    policyCDNText,
    policyCCIgnoreText,
    policyCTAllowedText,
    policyWebhookInput,
    policyClearWebhook,
    policyProxyInput,
    policyClearProxy,
    policyHeaderValInput,
    policyClearHeaderVal,
  ]);

  const filteredPolicyRules = useMemo(() => {
    const list = policyDraft?.rules || [];
    const q = policyRuleSearch.trim().toLowerCase();
    return list.filter((r) => {
      if (policyRuleCat !== 'all' && r.category !== policyRuleCat) return false;
      if (!q) return true;
      return (
        r.name.toLowerCase().includes(q) ||
        r.description.toLowerCase().includes(q) ||
        r.kind.toLowerCase().includes(q)
      );
    });
  }, [policyDraft?.rules, policyRuleCat, policyRuleSearch]);

  const enabledRulesCount = useMemo(
    () => (policyDraft?.rules || []).filter((r) => r.enabled).length,
    [policyDraft?.rules]
  );

  const hasActiveEventFilters =
    eventStatusFilter !== 'active' ||
    eventScopeFilter !== 'all' ||
    eventCatFilter !== 'all' ||
    eventSevFilter !== 'all' ||
    eventSearch.trim() !== '';

  const resetEventFilters = () => {
    setEventStatusFilter('active');
    setEventScopeFilter('all');
    setEventCatFilter('all');
    setEventSevFilter('all');
    setEventSearch('');
  };

  const kpi = overview?.kpi;

  return (
    <div className="workspace-surface" id="business-monitor-view">
      {/* Top Hero Header */}
      <header className="page-header">
        <div className="page-header-title">
          <div className="biz-header-title-row">
            <h2>
              <Radar size={18} className="accent-icon" />
              业务安全纵深监控
            </h2>
            {overview?.runtime && (
              <span className={`tag-chip ${overview.runtime.enabled ? 'teal' : 'amber'}`}>
                {overview.runtime.enabled && (
                  <span className="status-dot" style={{ width: 6, height: 6 }} />
                )}
                {overview.runtime.enabled
                  ? `7×24 纵深巡检中 · 快层 ${overview.settings.interval_sec}s / 慢层 ${overview.settings.posture_interval_min}m`
                  : '后台巡检已暂停'}
              </span>
            )}
          </div>
          <p>
            从主机延伸至全业务资产 · Outside-In 黑盒 × Inside-Out 白盒对账 · 跨层攻击链与最优阻断点推荐
            {overview?.runtime?.last_posture_sweep_at && (
              <span className="biz-meta-time">
                {' '}· 最近纵深巡检 {formatDateTime(overview.runtime.last_posture_sweep_at)}
              </span>
            )}
          </p>
        </div>
        <div className="page-header-actions">
          <button
            type="button"
            className="btn btn-sm"
            onClick={() => {
              setGateReport(null);
              setGateModalOpen(true);
            }}
            title="发布或变更前一键只读检验 443 黑洞、四方边界、XFF 与权限倒挂是否达标"
          >
            <ClipboardCheck size={14} /> 上线前安全门禁
          </button>
          <button
            type="button"
            className="btn btn-sm"
            onClick={handleDiscover}
            disabled={discovering}
          >
            <Search size={14} className={discovering ? 'spin' : ''} />
            {discovering ? '全栈扫描中…' : '全栈业务发现'}
          </button>
          <button
            type="button"
            className="btn btn-sm"
            onClick={() => handleInspect({ key: '_all', include_host_posture: true })}
            disabled={inspectingKey !== ''}
          >
            <RefreshCw size={14} className={inspectingKey === '_all' ? 'spin' : ''} />
            {inspectingKey === '_all' ? '纵深巡检中…' : '立即全量巡检'}
          </button>
          <button
            type="button"
            id="biz-add-asset-btn"
            className="btn btn-primary btn-sm"
            onClick={() => openCreateModal('web_api')}
          >
            <Plus size={14} /> 新增业务资产
          </button>
        </div>
      </header>

      {/* Primary Sub-Navigation Bar */}
      <div className="mon-subnav-bar biz-subnav-bar">
        <div className="mon-subnav-tabs" role="tablist" aria-label="业务安全纵深监控导航">
          <button
            type="button"
            id="biz-tab-overview"
            role="tab"
            aria-selected={subTab === 'overview'}
            className={`mon-subtab-btn ${subTab === 'overview' ? 'active' : ''}`}
            onClick={() => setSubTab('overview')}
          >
            <GitBranch size={14} /> 总览与攻击链
            {(kpi?.attack_chain_count || 0) > 0 && (
              <span className="mon-tab-count danger tabular">{kpi?.attack_chain_count}</span>
            )}
          </button>
          <button
            type="button"
            id="biz-tab-assets"
            role="tab"
            aria-selected={subTab === 'assets'}
            className={`mon-subtab-btn ${subTab === 'assets' ? 'active' : ''}`}
            onClick={() => setSubTab('assets')}
          >
            <Layers size={14} /> 业务资产
            <span className="mon-tab-count tabular">{kpi?.total_assets || 0}</span>
          </button>
          <button
            type="button"
            id="biz-tab-hosts"
            role="tab"
            aria-selected={subTab === 'hosts'}
            className={`mon-subtab-btn ${subTab === 'hosts' ? 'active' : ''}`}
            onClick={() => setSubTab('hosts')}
          >
            <Server size={14} /> 主机纵深边界
            <span className="mon-tab-count tabular">{overview?.host_snapshots?.length || 0}</span>
            {(kpi?.host_redline_findings || 0) > 0 && (
              <span className="mon-tab-count amber tabular">{kpi?.host_redline_findings}</span>
            )}
          </button>
          <button
            type="button"
            id="biz-tab-backups"
            role="tab"
            aria-selected={subTab === 'backups'}
            className={`mon-subtab-btn ${subTab === 'backups' ? 'active' : ''}`}
            onClick={() => setSubTab('backups')}
          >
            <HardDrive size={14} /> 备份韧性
            <span className="mon-tab-count tabular">
              {overview?.settings?.backup_targets?.length || 0}
            </span>
            {(kpi?.backup_unhealthy || 0) > 0 && (
              <span className="mon-tab-count danger tabular">{kpi?.backup_unhealthy}</span>
            )}
          </button>
          <button
            type="button"
            id="biz-tab-events"
            role="tab"
            aria-selected={subTab === 'events'}
            className={`mon-subtab-btn ${subTab === 'events' ? 'active' : ''}`}
            onClick={() => setSubTab('events')}
          >
            <ShieldAlert size={14} /> 安全事件
            {(kpi?.active_events || 0) > 0 && (
              <span className="mon-tab-count danger tabular">{kpi?.active_events}</span>
            )}
          </button>
          <button
            type="button"
            id="biz-tab-policy"
            role="tab"
            aria-selected={subTab === 'policy'}
            className={`mon-subtab-btn ${subTab === 'policy' ? 'active' : ''}`}
            onClick={() => {
              if (overview?.settings && !policyDraft) {
                hydratePolicy(overview.settings);
              }
              setSubTab('policy');
            }}
          >
            <Settings2 size={14} /> 策略与规则
            {policyDirty && <span className="mon-tab-count amber">未保存</span>}
          </button>
        </div>
      </div>

      {/* Scrollable Main Workspace Body */}
      <div className="page-body biz-page-body" id="business-monitor-body" ref={pageBodyRef}>
        {loading && !overview ? (
          <div className="empty-state-box">
            <RefreshCw size={22} className="spin" />
            <span>正在加载业务监控与主机纵深态势…</span>
          </div>
        ) : null}

        {/* ================================================================
            TAB 1: OVERVIEW & CROSS-LAYER ATTACK CHAINS
        ================================================================ */}
        {overview && subTab === 'overview' && (
          <div className="biz-section-stack">
            {/* 6-Column KPI Posture Strip */}
            <div className="na-kpi-grid">
              <button
                type="button"
                className="biz-kpi-card clickable"
                onClick={() => setSubTab('hosts')}
              >
                <div className="biz-kpi-top">
                  <span>纵深安全均分</span>
                  <ShieldCheck size={15} className={`text-${scoreTone(kpi?.avg_defense_score ?? 100)}`} />
                </div>
                <div className={`biz-kpi-value tabular text-${scoreTone(kpi?.avg_defense_score ?? 100)}`}>
                  {kpi?.avg_defense_score ?? 100}
                  <span className="biz-kpi-unit">/100</span>
                </div>
                <div className="biz-kpi-sub">已审计主机 {kpi?.audited_hosts || 0} 台</div>
              </button>

              <div className={`biz-kpi-card ${(kpi?.attack_chain_count || 0) > 0 ? 'alerting' : ''}`}>
                <div className="biz-kpi-top">
                  <span>跨层攻击链</span>
                  <GitBranch
                    size={15}
                    className={(kpi?.attack_chain_count || 0) > 0 ? 'text-danger' : 'text-green'}
                  />
                </div>
                <div className={`biz-kpi-value tabular ${(kpi?.attack_chain_count || 0) > 0 ? 'text-danger' : 'text-green'}`}>
                  {kpi?.attack_chain_count || 0}
                </div>
                <div className="biz-kpi-sub">高危链路 {kpi?.critical_chain_count || 0} 条</div>
              </div>

              <button
                type="button"
                className="biz-kpi-card clickable"
                onClick={() => setSubTab('assets')}
              >
                <div className="biz-kpi-top">
                  <span>纳管业务资产</span>
                  <Layers size={15} className="accent-icon" />
                </div>
                <div className="biz-kpi-value tabular">
                  {kpi?.healthy_assets || 0}
                  <span className="biz-kpi-unit">/{kpi?.total_assets || 0} 健康</span>
                </div>
                <div className="biz-kpi-sub">
                  异常 {kpi?.abnormal_assets || 0} · 证书临期 {kpi?.expiring_tls_count || 0}
                </div>
              </button>

              <button
                type="button"
                className={`biz-kpi-card clickable ${(kpi?.host_redline_findings || 0) > 0 ? 'warning' : ''}`}
                onClick={() => setSubTab('hosts')}
              >
                <div className="biz-kpi-top">
                  <span>主机红线风险</span>
                  <Server
                    size={15}
                    className={(kpi?.host_redline_findings || 0) > 0 ? 'text-amber' : 'text-green'}
                  />
                </div>
                <div className={`biz-kpi-value tabular ${(kpi?.host_redline_findings || 0) > 0 ? 'text-amber' : 'text-green'}`}>
                  {kpi?.host_redline_findings || 0}
                </div>
                <div className="biz-kpi-sub">443黑洞 / 四方边界 / 权限倒挂</div>
              </button>

              <button
                type="button"
                className={`biz-kpi-card clickable ${(kpi?.active_events || 0) > 0 ? 'alerting' : ''}`}
                onClick={() => setSubTab('events')}
              >
                <div className="biz-kpi-top">
                  <span>活跃安全事件</span>
                  <ShieldAlert
                    size={15}
                    className={(kpi?.active_events || 0) > 0 ? 'text-danger' : 'text-green'}
                  />
                </div>
                <div className={`biz-kpi-value tabular ${(kpi?.active_events || 0) > 0 ? 'text-danger' : 'text-green'}`}>
                  {kpi?.active_events || 0}
                </div>
                <div className="biz-kpi-sub">严重 {kpi?.critical_events || 0} · 已联动告警中心</div>
              </button>

              <button
                type="button"
                className="biz-kpi-card clickable"
                onClick={() => setSubTab('backups')}
              >
                <div className="biz-kpi-top">
                  <span>待纳管 / 备份 · CT</span>
                  <Sparkles size={15} className="accent-icon" />
                </div>
                <div className="biz-kpi-value tabular">
                  {kpi?.undiscovered_count || 0}
                  <span className="biz-kpi-unit"> / {kpi?.unique_attacker_ips || 0} IP</span>
                </div>
                <div className="biz-kpi-sub">
                  备份异常 {kpi?.backup_unhealthy || 0}/{kpi?.backup_targets_total || 0} · CT 影子 {kpi?.ct_shadow_count || 0}
                </div>
              </button>
            </div>

          {/* Full-Stack Discovery Banner */}
          {overview.discoveries.length > 0 && (
            <div className="panel biz-discovery-panel">
              <div className="panel-header-row">
                <div className="biz-panel-title">
                  <Sparkles size={16} className="accent-icon" />
                  <strong>发现 {overview.discoveries.length} 个未纳管业务候选</strong>
                  <span className="muted-inline">自动识别 NewAPI / Nginx·宝塔·Caddy / CMS / FRP / Tailscale / 数据库</span>
                </div>
                <button type="button" className="btn btn-ghost btn-xs" onClick={handleRestoreDiscoveries}>
                  <RotateCcw size={12} /> 恢复已忽略项
                </button>
              </div>
              <div className="biz-discovery-list">
                {overview.discoveries.map((cand) => (
                  <div key={cand.key} className="biz-discovery-item">
                    <div className="biz-discovery-main">
                      <div className="biz-discovery-head">
                        <span className="pill pill-teal">{KIND_META[cand.kind]?.shortLabel || cand.kind}</span>
                        <span className="pill pill-muted">{SENSITIVITY_LABELS[cand.suggested_group]}</span>
                        <strong>{cand.name}</strong>
                        <span className="mono muted-inline">
                          @{cand.server_name} ({cand.server_host})
                        </span>
                      </div>
                      <div className="biz-discovery-reasons">
                        {(cand.match_reasons || []).join(' · ')}
                        {cand.inferred_site_url && ` · 外部站点 ${cand.inferred_site_url}`}
                        {cand.inferred_loopback_url && ` · 回环 ${cand.inferred_loopback_url}`}
                      </div>
                    </div>
                    <div className="biz-discovery-actions">
                      <button
                        type="button"
                        className="btn btn-primary btn-xs"
                        onClick={() => openCreateModal(cand.kind, cand)}
                      >
                        <Plus size={12} /> 一键纳管
                      </button>
                      <button
                        type="button"
                        className="btn btn-ghost btn-xs"
                        onClick={() => handleIgnoreDiscovery(cand.key)}
                      >
                        <EyeOff size={12} /> 忽略
                      </button>
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* Cross-Layer Attack Chains */}
          <div className="panel">
            <div className="panel-header-row">
              <div className="biz-panel-title">
                <GitBranch size={16} className="text-danger" />
                <strong>跨层攻击链与最优阻断点（Choke Point）</strong>
              </div>
              <button
                type="button"
                className="btn btn-ghost btn-xs"
                onClick={() => onOpenServerAlerts()}
              >
                <Bell size={12} /> 查看告警中心
              </button>
            </div>
            {overview.attack_chains.length === 0 ? (
              <div className="biz-safe-banner">
                <ShieldCheck size={18} />
                <div>
                  <strong>当前未检测到可串联利用的跨层攻击链</strong>
                  <p>
                    OSINT→SSRF、Web→权限倒挂、网关绕过→管理面、源站泄露→绕过WAF、Docker 绕过防火墙五大链路均处于阻断状态。
                  </p>
                </div>
              </div>
            ) : (
              <div className="biz-chain-list">
                {overview.attack_chains.map((ch) => (
                  <div key={ch.id} className={`biz-chain-card sev-${ch.severity}`}>
                    <div className="biz-chain-head">
                      <div className="biz-chain-title-wrap">
                        <span className={`pill ${ch.severity === 'critical' ? 'pill-danger' : 'pill-amber'}`}>
                          {ch.severity === 'critical' ? '高危攻击链' : '中危攻击链'}
                        </span>
                        <span className="pill pill-muted">置信度：{ch.confidence}</span>
                        <strong>{ch.title}</strong>
                      </div>
                      <div className="biz-chain-actions">
                        <button
                          type="button"
                          className="btn btn-secondary btn-xs"
                          onClick={() =>
                            openDualVerifyModal({
                              title: `攻击链修复复验 · ${ch.title}`,
                              trigger_source: 'manual_chain',
                              chain_ids: [ch.id],
                              asset_ids: ch.asset_ids,
                              server_ids: ch.server_ids,
                            })
                          }
                        >
                          <ShieldCheck size={12} /> 修复后双复验
                        </button>
                        <button
                          type="button"
                          className="btn btn-primary btn-xs"
                          onClick={() => triggerAIDiagnoseChain(ch)}
                        >
                          <Bot size={12} /> AI 诊断与加固
                        </button>
                      </div>
                    </div>

                    {/* Visual Step Flow */}
                    <div className="biz-chain-steps">
                      {ch.steps.map((st, idx) => (
                        <React.Fragment key={`${ch.id}-${idx}`}>
                          <div className="biz-chain-step">
                            <div className="biz-chain-step-meta">
                              <span className="biz-step-stage">{STAGE_LABELS[st.stage] || st.stage}</span>
                              <span className="biz-step-layer">{st.layer}</span>
                            </div>
                            <div className="biz-step-title">{st.title}</div>
                            <div className="biz-step-ev">{st.evidence}</div>
                          </div>
                          {idx < ch.steps.length - 1 && <span className="biz-step-arrow">→</span>}
                        </React.Fragment>
                      ))}
                    </div>

                    {/* Blast Radius & Optimal Choke Point */}
                    <div className="biz-choke-bar">
                      <div className="biz-choke-item">
                        <span className="biz-choke-label">
                          <Flame size={13} className="text-danger" /> 爆炸半径：
                        </span>
                        <strong>{ch.blast_radius}</strong>
                      </div>
                      <div className="biz-choke-item">
                        <span className="biz-choke-label">
                          <Scissors size={13} className="accent-icon" /> 最优阻断点：
                        </span>
                        <strong className="text-teal">{ch.choke_point}</strong>
                      </div>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>

          {/* Top Attackers */}
          {overview.top_attackers.length > 0 && (
            <div className="panel">
              <div className="panel-header-row">
                <div className="biz-panel-title">
                  <ShieldAlert size={15} />
                  <strong>活跃攻击源 IP Top 榜</strong>
                </div>
              </div>
              <div className="table-scroll">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>来源 IP</th>
                      <th>攻击命中</th>
                      <th>登录/Key 失败</th>
                      <th>漏洞扫描 / 429</th>
                      <th>示例路径</th>
                      <th>操作</th>
                    </tr>
                  </thead>
                  <tbody>
                    {overview.top_attackers.slice(0, 12).map((atk) => (
                      <tr key={atk.ip}>
                        <td>
                          <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
                            <span className="mono">{atk.ip}</span>
                            {atk.geo?.label && (
                              <span className={`ipgeo-inline-tag tone-${ipGeoBadgeTone(atk.geo.scope)}`}>
                                {atk.geo.label}
                              </span>
                            )}
                            {atk.is_private_or_cdn && (
                              <span className="pill pill-amber">CDN/内网</span>
                            )}
                          </div>
                        </td>
                        <td className="mono text-danger">{atk.attack_hits}</td>
                        <td className="mono">
                          {atk.login_fails || 0} / {atk.api_key_fails || 0}
                        </td>
                        <td className="mono">
                          {atk.scan_hits || 0} / {atk.rate_limited_429 || 0}
                        </td>
                        <td className="mono muted-inline">
                          {(atk.sample_paths || []).slice(0, 2).join(', ') || '—'}
                        </td>
                        <td>
                          <div className="inline-actions">
                            <button
                              type="button"
                              className="btn btn-ghost btn-xs"
                              onClick={() => handleAddWhitelist(atk.ip)}
                            >
                              加白
                            </button>
                            <button
                              type="button"
                              className="btn btn-ghost btn-xs"
                              onClick={() => setBlockModal({ ip: atk.ip, serverId: servers[0]?.id })}
                            >
                              封禁命令
                            </button>
                          </div>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {/* Recent Dual Verifications History */}
          {overview.dual_verifications && overview.dual_verifications.length > 0 && (
            <div className="panel">
              <div className="panel-header-row">
                <div className="biz-panel-title">
                  <ShieldCheck size={15} className="accent-icon" />
                  <strong>最近修复后正负向双复验记录 ({overview.dual_verifications.length})</strong>
                </div>
              </div>
              <div className="table-scroll">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>时间</th>
                      <th>触发来源</th>
                      <th>正向业务</th>
                      <th>负向加固</th>
                      <th>修复前后摘要</th>
                      <th>自动闭环</th>
                    </tr>
                  </thead>
                  <tbody>
                    {overview.dual_verifications.slice(0, 6).map((dv) => (
                      <tr key={dv.id}>
                        <td className="mono">{formatDateTime(dv.completed_at)}</td>
                        <td className="mono">{dv.trigger_source}</td>
                        <td>
                          <span className={`pill ${dv.positive_passed ? 'pill-green' : 'pill-danger'}`}>
                            {dv.positive_passed ? '零误伤' : '异常'}
                          </span>
                        </td>
                        <td>
                          <span className={`pill ${dv.negative_passed ? 'pill-green' : 'pill-danger'}`}>
                            {dv.negative_passed ? '已清除' : '未清除'}
                          </span>
                        </td>
                        <td style={{ fontSize: 12 }}>
                          <div>{dv.after_summary || dv.before_summary || '—'}</div>
                          {dv.error && (
                            <div className="text-danger" style={{ fontSize: 11.5, marginTop: 2 }}>
                              采集异常：{dv.error}
                            </div>
                          )}
                        </td>
                        <td className="mono">
                          {dv.auto_resolved_events?.length
                            ? `${dv.auto_resolved_events.length} 条已关闭`
                            : '—'}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}
        </div>
      )}

      {/* ================================================================
          TAB 2: BUSINESS ASSETS LIST & DEEP DRILLDOWN
      ================================================================ */}
      {overview && subTab === 'assets' && (
        <div className="biz-section-stack">
          {selectedAssetId ? (
            !assetDetail ? (
              <div className="biz-detail-view">
                <div className="panel biz-detail-top">
                  <div className="biz-detail-top-left">
                    <button
                      type="button"
                      className="btn btn-ghost btn-sm"
                      onClick={() => setSelectedAssetId('')}
                    >
                      <ArrowLeft size={14} /> 返回列表
                    </button>
                    <span className="muted-inline">正在加载业务纵深详情…</span>
                  </div>
                </div>
                <div className="empty-state-box">
                  <RefreshCw size={20} className="spin" />
                  <span>正在拉取资产快照与历史趋势…</span>
                </div>
              </div>
            ) : (
            <div className="biz-detail-view">
              <div className="panel biz-detail-top">
                <div className="biz-detail-top-left">
                  <button
                    type="button"
                    className="btn btn-ghost btn-sm"
                    onClick={() => setSelectedAssetId('')}
                  >
                    <ArrowLeft size={14} /> 返回列表
                  </button>
                  <div>
                    <div className="biz-detail-title-row">
                      <span className="pill pill-teal">{KIND_META[assetDetail.asset.kind]?.shortLabel}</span>
                      <span className="pill pill-muted">
                        {SENSITIVITY_LABELS[assetDetail.asset.sensitivity_group]}
                      </span>
                      <h2>{assetDetail.asset.name}</h2>
                    </div>
                    <div className="muted-inline mono">
                      {assetDetail.asset.site_url || assetDetail.asset.domains?.join(', ') || '无对外 URL'}
                      {assetDetail.server_name ? ` · 主机：${assetDetail.server_name} (${assetDetail.server_host})` : ''}
                    </div>
                  </div>
                </div>
                <div className="biz-detail-top-actions">
                  <button
                    type="button"
                    className="btn btn-secondary btn-sm"
                    disabled={inspectingKey !== ''}
                    onClick={() =>
                      handleInspect({
                        key: 'asset:' + assetDetail.asset.id,
                        asset_id: assetDetail.asset.id,
                        include_host_posture: true,
                        include_active_mutation: false,
                      })
                    }
                  >
                    <RefreshCw
                      size={13}
                      className={inspectingKey === 'asset:' + assetDetail.asset.id ? 'spin' : ''}
                    />
                    立即巡检
                  </button>
                  {assetDetail.asset.site_url && assetDetail.asset.kind !== 'retired' && (
                    <button
                      type="button"
                      className="btn btn-secondary btn-sm"
                      disabled={inspectingKey !== ''}
                      onClick={() =>
                        handleInspect({
                          key: 'mut:' + assetDetail.asset.id,
                          asset_id: assetDetail.asset.id,
                          include_host_posture: true,
                          include_active_mutation: true,
                        })
                      }
                      title="发送无害大小写/双斜杠/XFF/敏感路径变异探针（自动携带加白 Header 与 QPS 限速）"
                    >
                      <Zap size={13} /> 主动变异复测
                    </button>
                  )}
                  <button
                    type="button"
                    className="btn btn-secondary btn-sm"
                    onClick={() =>
                      openDualVerifyModal({
                        title: `业务修复双复验 · ${assetDetail.asset.name}`,
                        trigger_source: 'manual_business',
                        asset_ids: [assetDetail.asset.id],
                        server_ids: assetDetail.asset.server_id
                          ? [assetDetail.asset.server_id]
                          : undefined,
                      })
                    }
                    title="执行正向业务存活验证 + 负向原安全告警定向清除验证"
                  >
                    <ShieldCheck size={13} /> 修复后双复验
                  </button>
                  <button
                    type="button"
                    className="btn btn-secondary btn-sm"
                    onClick={() => openEditModal(assetDetail.asset)}
                  >
                    <Edit3 size={13} /> 编辑
                  </button>
                  <button
                    type="button"
                    className="btn btn-ghost btn-sm text-danger"
                    onClick={() => handleDeleteAsset(assetDetail.asset)}
                  >
                    <Trash2 size={13} /> 删除
                  </button>
                </div>
              </div>

              {detailLoading ? (
                <div className="empty-state-box">
                  <RefreshCw size={18} className="spin" /> 正在刷新详情…
                </div>
              ) : (
                <>
                  {/* Dual-Perspective Fault Banner */}
                  {assetDetail.snapshot && (
                    <div className={`panel na-fault-banner tone-${faultMeta(assetDetail.snapshot.fault_domain).tone}`}>
                      <div className="na-fault-banner-left">
                        <span className={`pill pill-${faultMeta(assetDetail.snapshot.fault_domain).tone}`}>
                          {faultMeta(assetDetail.snapshot.fault_domain).label}
                        </span>
                        <strong>{assetDetail.snapshot.fault_summary}</strong>
                      </div>
                      <div className="na-fault-banner-right">
                        <span>纵深得分：{assetDetail.snapshot.defense_score}/100</span>
                        <span>· 威胁指数：{assetDetail.snapshot.threat_score}</span>
                        <span>· 采样：{formatDateTime(assetDetail.snapshot.collected_at)}</span>
                      </div>
                    </div>
                  )}

                  {/* Trend Charts */}
                  <div className="biz-two-col">
                    <DualLineChart
                      title="双视角响应延迟趋势 (ms)"
                      series={assetDetail.series}
                      unit="ms"
                      lines={[
                        { label: '公网拨测', color: '#0ea5a4', accessor: (p) => p.site_ms || 0 },
                        { label: '本机回环', color: '#6366f1', accessor: (p) => p.loop_ms || 0 },
                      ]}
                    />
                    <DualLineChart
                      title="请求量与安全威胁趋势"
                      series={assetDetail.series}
                      lines={[
                        { label: '窗口请求', color: '#3b82f6', accessor: (p) => p.req || 0 },
                        { label: '攻击命中', color: '#ef4444', accessor: (p) => p.atk || 0 },
                        { label: '威胁指数', color: '#f59e0b', accessor: (p) => p.threat || 0 },
                      ]}
                    />
                  </div>

                  {/* Site / TLS / SAN / CDN Origin Panel */}
                  {assetDetail.snapshot?.site?.configured && (
                    <div className="panel">
                      <div className="panel-title-sm">
                        <Globe size={14} /> 对外端点 · TLS / SAN 隔离 · CDN 源站对账
                      </div>
                      <div className="biz-kv-grid">
                        <div>
                          <span className="biz-kv-label">可达与状态码</span>
                          <strong>
                            {assetDetail.snapshot.site.reachable
                              ? `HTTP ${assetDetail.snapshot.site.status_code} (${assetDetail.snapshot.site.latency_ms}ms)`
                              : assetDetail.snapshot.site.error || '不可达'}
                          </strong>
                        </div>
                        <div>
                          <span className="biz-kv-label">TLS 协议与有效期</span>
                          <strong>
                            {assetDetail.snapshot.site.tls_enabled
                              ? assetDetail.snapshot.site.tls_expiry_at
                                ? `${assetDetail.snapshot.site.tls_version || 'HTTPS'} · 剩 ${assetDetail.snapshot.site.tls_days_left} 天`
                                : `${assetDetail.snapshot.site.tls_version || 'HTTPS'} · 证书未获取`
                              : '未启用 HTTPS'}
                            {assetDetail.snapshot.site.weak_tls_detected && (
                              <span className="pill pill-danger" style={{ marginLeft: 6 }}>弱 TLS</span>
                            )}
                            {assetDetail.snapshot.site.early_data_0rtt && (
                              <span className="pill pill-amber" style={{ marginLeft: 6 }}>0-RTT</span>
                            )}
                          </strong>
                        </div>
                        <div>
                          <span className="biz-kv-label">HTTP :80 明文检测</span>
                          <strong>
                            {assetDetail.snapshot.site.http_80_cleartext_open ? (
                              <span className="text-danger">明文 :80 直接吐内容（建议 301/444）</span>
                            ) : (
                              <span className="text-green">已跳转或关闭</span>
                            )}
                          </strong>
                        </div>
                        <div>
                          <span className="biz-kv-label">证书 SAN 跨组隔离</span>
                          <strong>
                            {assetDetail.snapshot.site.cert_san_cross_group?.length ? (
                              <span className="text-danger">
                                混签：{assetDetail.snapshot.site.cert_san_cross_group.join('；')}
                              </span>
                            ) : (
                              <span className="text-green">
                                未发现跨敏感组混签（SAN {assetDetail.snapshot.site.cert_sans?.length || 0} 项）
                              </span>
                            )}
                          </strong>
                        </div>
                        {assetDetail.snapshot.site.origin_direct?.checked && (
                          <div>
                            <span className="biz-kv-label">CDN 源站防直连绕过</span>
                            <strong>
                              {assetDetail.snapshot.site.origin_direct.direct_bypass ? (
                                <span className="text-danger biz-inline-icon-text">
                                  <AlertTriangle size={13} /> {assetDetail.snapshot.site.origin_direct.detail}
                                </span>
                              ) : (
                                <span className="text-green">
                                  {assetDetail.snapshot.site.origin_direct.detail}
                                </span>
                              )}
                            </strong>
                          </div>
                        )}
                      </div>
                    </div>
                  )}

                  {/* Gateway White-box & Active Mutation Panel */}
                  {assetDetail.snapshot?.gateway_audit?.checked && (
                    <div className="panel">
                      <div className="panel-title-sm" style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                        <Shield size={14} /> Web 网关解析一致性审计 ({assetDetail.snapshot.gateway_audit.proxy_type || 'auto'})
                        {assetDetail.snapshot.gateway_audit.sliced_by_domain && (
                          <span className="pill pill-teal" style={{ fontSize: 11 }}>
                            按 server_name 精确切片
                            {assetDetail.snapshot.gateway_audit.matched_server_names?.length
                              ? ` (${assetDetail.snapshot.gateway_audit.matched_server_names.slice(0, 2).join(', ')})`
                              : ''}
                          </span>
                        )}
                      </div>
                      <p className="muted-inline">{assetDetail.snapshot.gateway_audit.summary}</p>
                      <div className="biz-tag-row">
                        <span className={`pill ${assetDetail.snapshot.gateway_audit.xff_append_risk ? 'pill-danger' : 'pill-green'}`}>
                          XFF 链：{assetDetail.snapshot.gateway_audit.xff_append_risk ? '可伪造风险' : '正常'}
                        </span>
                        <span className={`pill ${assetDetail.snapshot.gateway_audit.rate_limit_detected ? 'pill-green' : 'pill-amber'}`}>
                          限流规则：{assetDetail.snapshot.gateway_audit.rate_limit_detected ? '已检出' : '未检出'}
                        </span>
                        <span className={`pill ${assetDetail.snapshot.gateway_audit.upload_exec_risk ? 'pill-danger' : 'pill-green'}`}>
                          上传禁执行：{assetDetail.snapshot.gateway_audit.upload_exec_risk ? '缺失' : '达标'}
                        </span>
                      </div>
                      {assetDetail.snapshot.gateway_audit.trusted_proxy_audit?.checked && (
                        <div className="biz-subblock" style={{ marginTop: 10 }}>
                          <div className="biz-subblock-title">
                            <Network size={13} /> 后端 TRUSTED_PROXIES 跨层对齐
                          </div>
                          <div className="biz-kv-grid">
                            <div>
                              <span className="biz-kv-label">环境变量配置</span>
                              <strong className="mono">
                                {assetDetail.snapshot.gateway_audit.trusted_proxy_audit.configured_values?.length
                                  ? `${assetDetail.snapshot.gateway_audit.trusted_proxy_audit.env_var_name || 'TRUSTED_PROXIES'}=${assetDetail.snapshot.gateway_audit.trusted_proxy_audit.configured_values.join(',')}`
                                  : '未设置'}
                              </strong>
                            </div>
                            <div>
                              <span className="biz-kv-label">宿主机 Docker 网桥</span>
                              <strong className="mono">
                                {assetDetail.snapshot.gateway_audit.trusted_proxy_audit.docker_bridge_subnets?.join(', ') || '—'}
                              </strong>
                            </div>
                            <div>
                              <span className="biz-kv-label">对齐状态</span>
                              <strong
                                className={
                                  assetDetail.snapshot.gateway_audit.trusted_proxy_audit.wildcard_risk ||
                                  assetDetail.snapshot.gateway_audit.trusted_proxy_audit.subnet_mismatch ||
                                  assetDetail.snapshot.gateway_audit.trusted_proxy_audit.missing_when_proxied
                                    ? 'text-danger'
                                    : 'text-green'
                                }
                              >
                                {assetDetail.snapshot.gateway_audit.trusted_proxy_audit.issues?.length
                                  ? assetDetail.snapshot.gateway_audit.trusted_proxy_audit.issues.join('；')
                                  : '与反代/网桥跳点一致'}
                              </strong>
                            </div>
                          </div>
                        </div>
                      )}
                      {assetDetail.snapshot.gateway_audit.active_mutation_results?.length ? (
                        <div className="table-scroll" style={{ marginTop: 10 }}>
                          <table className="data-table">
                            <thead>
                              <tr>
                                <th>主动变异探测项</th>
                                <th>目标路径</th>
                                <th>HTTP 状态</th>
                                <th>结果说明</th>
                              </tr>
                            </thead>
                            <tbody>
                              {assetDetail.snapshot.gateway_audit.active_mutation_results.map((m, idx) => (
                                <tr key={idx}>
                                  <td className="mono">{m.kind}</td>
                                  <td className="mono">{m.target}</td>
                                  <td className="mono">{m.status_code}</td>
                                  <td className={m.bypassed ? 'text-danger' : 'text-green'}>{m.detail}</td>
                                </tr>
                              ))}
                            </tbody>
                          </table>
                        </div>
                      ) : null}
                    </div>
                  )}

                  {/* NewAPI Specialist Telemetry */}
                  {assetDetail.asset.kind === 'newapi' && assetDetail.snapshot && (
                    <div className="panel">
                      <div className="panel-title-sm">
                        <Activity size={14} /> NewAPI 容器与业务层专项观测
                      </div>
                      <div className="biz-kv-grid">
                        <div>
                          <span className="biz-kv-label">容器状态</span>
                          <strong>
                            {assetDetail.snapshot.container.container_name || assetDetail.asset.container_name} ·{' '}
                            {assetDetail.snapshot.container.state || 'unknown'}
                            {assetDetail.snapshot.container.oom_killed ? ' (OOMKilled!)' : ''}
                          </strong>
                        </div>
                        <div>
                          <span className="biz-kv-label">API 版本</span>
                          <strong>
                            {assetDetail.snapshot.site.api_version || '—'} ({assetDetail.snapshot.site.system_name || 'NewAPI'})
                          </strong>
                        </div>
                        <div>
                          <span className="biz-kv-label">窗口额度消耗 / 新注册</span>
                          <strong>
                            {assetDetail.snapshot.newapi_business.enabled
                              ? `${assetDetail.snapshot.newapi_business.window_quota_used} / +${assetDetail.snapshot.newapi_business.recent_new_users} 人`
                              : '未配置可选 Admin Token'}
                          </strong>
                        </div>
                        <div>
                          <span className="biz-kv-label">上游渠道健康</span>
                          <strong>
                            {assetDetail.snapshot.newapi_business.enabled
                              ? `总 ${assetDetail.snapshot.newapi_business.total_channels} · 自动禁用 ${assetDetail.snapshot.newapi_business.auto_disabled_channels}`
                              : '—'}
                          </strong>
                        </div>
                      </div>
                    </div>
                  )}

                  {/* Private Admin Audit */}
                  {assetDetail.snapshot?.admin_audit?.checked && (
                    <div className="panel">
                      <div className="panel-title-sm">
                        <Lock size={14} /> 私有管理面强防护基线
                      </div>
                      <p>{assetDetail.snapshot.admin_audit.risk_summary}</p>
                      <div className="biz-tag-row">
                        {(assetDetail.snapshot.admin_audit.controls_declared || []).map((c) => (
                          <span key={c} className="pill pill-green">已声明：{c}</span>
                        ))}
                        {(assetDetail.snapshot.admin_audit.missing_hardening || []).map((m) => (
                          <span key={m} className="pill pill-danger">缺失：{m}</span>
                        ))}
                      </div>
                    </div>
                  )}

                  {/* Tunnel / Mesh Cross-Node Audit */}
                  {assetDetail.snapshot?.tunnel_audit?.checked && (
                    <div className="panel">
                      <div className="panel-title-sm">
                        <Link2 size={14} /> 内网穿透 / 虚拟组网跨端审计
                      </div>
                      <div className="biz-kv-grid">
                        <div>
                          <span className="biz-kv-label">配置路径与语法</span>
                          <strong className="mono">
                            {assetDetail.snapshot.tunnel_audit.config_path || '未发现配置文件'} (
                            {assetDetail.snapshot.tunnel_audit.config_format || 'unknown'})
                            {assetDetail.snapshot.tunnel_audit.mixed_syntax_detected && (
                              <span className="pill pill-danger" style={{ marginLeft: 6 }}>INI/TOML 混写!</span>
                            )}
                          </strong>
                        </div>
                        <div>
                          <span className="biz-kv-label">强制 TLS / 端口白名单</span>
                          <strong>
                            ForceTLS:{' '}
                            {assetDetail.snapshot.tunnel_audit.force_tls === undefined
                              ? '未检测'
                              : assetDetail.snapshot.tunnel_audit.force_tls
                              ? '已开启'
                              : '未开启'}{' '}
                            · allowPorts:{' '}
                            {assetDetail.snapshot.tunnel_audit.allow_ports_configured
                              ? assetDetail.snapshot.tunnel_audit.allow_ports_value
                              : assetDetail.snapshot.tunnel_audit.config_path
                              ? '未配置!'
                              : '—'}
                          </strong>
                        </div>
                        <div>
                          <span className="biz-kv-label">对端客户端联查</span>
                          <strong>
                            {assetDetail.snapshot.tunnel_audit.peer_nodes_checked?.join(', ') || '未关联对端节点'}
                          </strong>
                        </div>
                        <div>
                          <span className="biz-kv-label">僵尸死代理目标</span>
                          <strong className={assetDetail.snapshot.tunnel_audit.dead_targets?.length ? 'text-danger' : 'text-green'}>
                            {assetDetail.snapshot.tunnel_audit.dead_targets?.join('；') || '无僵尸映射'}
                          </strong>
                        </div>
                        {(assetDetail.snapshot.tunnel_audit.wireguard_interfaces?.length ||
                          assetDetail.snapshot.tunnel_audit.wireguard_broad_peers?.length) ? (
                          <div>
                            <span className="biz-kv-label">WireGuard 接口与宽泛 AllowedIPs</span>
                            <strong
                              className={
                                assetDetail.snapshot.tunnel_audit.wireguard_broad_peers?.length
                                  ? 'text-danger'
                                  : 'text-green'
                              }
                            >
                              {assetDetail.snapshot.tunnel_audit.wireguard_broad_peers?.length
                                ? assetDetail.snapshot.tunnel_audit.wireguard_broad_peers.join('；')
                                : `接口 ${(assetDetail.snapshot.tunnel_audit.wireguard_interfaces || []).join(', ')} 正常`}
                            </strong>
                          </div>
                        ) : null}
                        {assetDetail.snapshot.tunnel_audit.policy_route_anomalies?.length ? (
                          <div>
                            <span className="biz-kv-label">Linux 策略路由异常</span>
                            <strong className="text-danger">
                              {assetDetail.snapshot.tunnel_audit.policy_route_anomalies.join('；')}
                            </strong>
                          </div>
                        ) : null}
                      </div>
                    </div>
                  )}

                  {/* CMS / Edge Audit */}
                  {assetDetail.snapshot?.cms_audit?.checked && (
                    <div className="panel">
                      <div className="panel-title-sm">
                        <FileWarning size={14} /> CMS / 边缘站体检与 Web 目录 IOC
                        {assetDetail.snapshot.cms_audit.core_version && (
                          <span className="pill pill-teal mono" style={{ marginLeft: 8, fontSize: 11 }}>
                            {assetDetail.snapshot.cms_audit.cms_type || 'CMS'} v{assetDetail.snapshot.cms_audit.core_version}
                          </span>
                        )}
                      </div>
                      <div className="biz-kv-grid">
                        <div>
                          <span className="biz-kv-label">插件数量</span>
                          <strong>{assetDetail.snapshot.cms_audit.plugin_count} 个</strong>
                        </div>
                        <div>
                          <span className="biz-kv-label">xmlrpc.php 暴露</span>
                          <strong className={assetDetail.snapshot.cms_audit.xmlrpc_exposed ? 'text-danger' : 'text-green'}>
                            {assetDetail.snapshot.cms_audit.xmlrpc_exposed ? '存在风险' : '已安全隔离'}
                          </strong>
                        </div>
                        <div>
                          <span className="biz-kv-label">备份残留文件</span>
                          <strong className={assetDetail.snapshot.cms_audit.backup_residues?.length ? 'text-danger' : 'text-green'}>
                            {assetDetail.snapshot.cms_audit.backup_residues?.join(', ') || '零残留'}
                          </strong>
                        </div>
                        <div>
                          <span className="biz-kv-label">近 48h 变动脚本</span>
                          <strong>{assetDetail.snapshot.cms_audit.recent_modified_scripts?.join(', ') || '无'}</strong>
                        </div>
                      </div>
                      {assetDetail.snapshot.cms_audit.plugin_versions &&
                        assetDetail.snapshot.cms_audit.plugin_versions.length > 0 && (
                          <div style={{ marginTop: 10 }}>
                            <div className="biz-kv-label" style={{ marginBottom: 4 }}>
                              已采集插件版本（联动漏洞实态匹配）
                            </div>
                            <div className="biz-tag-row">
                              {assetDetail.snapshot.cms_audit.plugin_versions.slice(0, 20).map((pl, pi) => (
                                <span key={pi} className="pill pill-muted mono" style={{ fontSize: 11 }}>
                                  {pl.name}
                                  {pl.version ? ` ${pl.version}` : ''}
                                </span>
                              ))}
                            </div>
                          </div>
                        )}
                    </div>
                  )}

                  {/* Retired No-Resurrection Watchlist */}
                  {assetDetail.snapshot?.retired_audit?.checked && (
                    <div className="panel">
                      <div className="panel-title-sm">
                        <ShieldAlert size={14} /> 退役禁复活清单核查矩阵
                      </div>
                      <div className="table-scroll">
                        <table className="data-table">
                          <thead>
                            <tr>
                              <th>退役目标</th>
                              <th>DNS</th>
                              <th>HTTP</th>
                              <th>TCP</th>
                              <th>主机监听</th>
                              <th>判定</th>
                            </tr>
                          </thead>
                          <tbody>
                            {(assetDetail.snapshot.retired_audit.targets || []).map((rt) => (
                              <tr key={rt.target}>
                                <td className="mono">{rt.target}</td>
                                <td>{rt.dns_alive ? '存活' : '已清除'}</td>
                                <td>{rt.http_alive ? '响应' : '无'}</td>
                                <td>{rt.tcp_alive ? '开放' : '关闭'}</td>
                                <td>{rt.host_listen ? '监听中' : '无'}</td>
                                <td className={rt.resurrected ? 'text-danger' : 'text-green'}>
                                  {rt.resurrected ? `异常复活：${rt.detail}` : '安全下线'}
                                </td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    </div>
                  )}

                  {/* Related Asset Events */}
                  <div className="panel">
                    <div className="panel-title-sm">关联安全事件 ({assetDetail.events.length})</div>
                    {assetDetail.events.length === 0 ? (
                      <div className="empty-inline">该业务暂无安全告警事件</div>
                    ) : (
                      <div className="na-event-list">
                        {assetDetail.events.slice(0, 15).map((ev) => (
                          <div key={ev.id} className={`panel na-event-card sev-${ev.severity}`}>
                            <div className="na-event-card-head">
                              <div className="na-event-meta-row">
                                <span className={`pill pill-${ev.severity === 'critical' ? 'danger' : 'amber'}`}>
                                  {ev.severity.toUpperCase()}
                                </span>
                                <strong>{ev.title}</strong>
                                <span className="pill pill-muted">{ev.status}</span>
                              </div>
                              <span className="muted-inline">{formatDateTime(ev.last_seen_at)}</span>
                            </div>
                            <p className="na-event-summary">{ev.summary}</p>
                            {ev.choke_point && (
                              <div className="biz-inline-choke">
                                <Scissors size={12.5} /> 阻断点：{ev.choke_point}
                              </div>
                            )}
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                </>
              )}
            </div>
            )
          ) : (
            <>
              {/* Asset Filter Bar */}
              <div className="panel biz-filter-bar">
                <div className="group-pills biz-kind-chips">
                  <button
                    type="button"
                    className={`group-pill ${kindFilter === 'all' ? 'active' : ''}`}
                    onClick={() => setKindFilter('all')}
                  >
                    全部 ({overview.assets.length})
                  </button>
                  {(Object.keys(KIND_META) as BusinessKind[]).map((k) => {
                    const cnt = overview.assets.filter((x) => x.asset.kind === k).length;
                    return (
                      <button
                        key={k}
                        type="button"
                        className={`group-pill ${kindFilter === k ? 'active' : ''}`}
                        onClick={() => setKindFilter(k)}
                      >
                        {KIND_META[k].shortLabel} ({cnt})
                      </button>
                    );
                  })}
                </div>
                <div className="biz-filter-right">
                  <select
                    className="select biz-filter-select"
                    value={groupFilter}
                    onChange={(e) => setGroupFilter(e.target.value as 'all' | BusinessSensitivityGroup)}
                  >
                    <option value="all">全部敏感度分组</option>
                    {(Object.keys(SENSITIVITY_LABELS) as BusinessSensitivityGroup[]).map((g) => (
                      <option key={g} value={g}>
                        {SENSITIVITY_LABELS[g]}
                      </option>
                    ))}
                  </select>
                  <div className="na-search-wrap biz-search-wrap">
                    <Search size={14} />
                    <input
                      className="input biz-search-input"
                      placeholder="搜索业务名、域名或服务器…"
                      value={assetSearch}
                      onChange={(e) => setAssetSearch(e.target.value)}
                    />
                  </div>
                </div>
              </div>

              {filteredAssets.length === 0 ? (
                <div className="empty-state-box">
                  <Layers size={28} />
                  <h3>尚未纳管匹配的业务资产</h3>
                  <p>点击上方「全栈业务发现」自动识别服务器上的站点/NewAPI/CMS/FRP/数据库，或手工新增业务资产。</p>
                  <div className="inline-actions">
                    <button type="button" className="btn btn-secondary btn-sm" onClick={handleDiscover}>
                      <Search size={14} /> 立即全栈发现
                    </button>
                    <button type="button" className="btn btn-primary btn-sm" onClick={() => openCreateModal('web_api')}>
                      <Plus size={14} /> 手动新增业务
                    </button>
                  </div>
                </div>
              ) : (
                <div className="biz-card-grid">
                  {filteredAssets.map((item: BusinessAssetCardItem) => {
                    const snap = item.snapshot;
                    const tm = threatMeta(snap?.threat_level);
                    const fm = faultMeta(snap?.fault_domain);
                    const score = snap?.defense_score ?? 100;
                    return (
                      <div key={item.asset.id} className="panel biz-asset-card">
                        <div className="biz-asset-card-head">
                          <div className="biz-asset-title-block">
                            <div className="biz-tag-row">
                              <span className="pill pill-teal">{KIND_META[item.asset.kind]?.shortLabel}</span>
                              <span className="pill pill-muted">{item.asset.sensitivity_group}</span>
                              {item.asset.behind_cdn && <span className="pill pill-muted">CDN</span>}
                              {item.asset.active_mutation_probe && <span className="pill pill-amber">主动变异</span>}
                            </div>
                            <h3 className="biz-asset-name" onClick={() => setSelectedAssetId(item.asset.id)}>
                              {item.asset.name}
                            </h3>
                            <div className="muted-inline mono biz-asset-sub">
                              {item.asset.site_url || item.asset.domains?.join(', ') || item.asset.retired_targets?.[0] || '宿主机内服务'}
                              {item.server_name ? ` · ${item.server_name}` : ''}
                            </div>
                          </div>
                          <div className="biz-score-ring">
                            <span className={`biz-score-num text-${scoreTone(score)}`}>{score}</span>
                            <span className="biz-score-cap">纵深分</span>
                          </div>
                        </div>

                        <div className="biz-asset-metrics">
                          <div className="biz-mini-metric">
                            <span>态势</span>
                            <span className={`pill pill-${tm.tone}`}>{tm.label}</span>
                          </div>
                          <div className="biz-mini-metric">
                            <span>故障域</span>
                            <span className={`pill pill-${fm.tone}`}>{fm.label}</span>
                          </div>
                          <div className="biz-mini-metric">
                            <span>公网延迟</span>
                            <strong className="mono">
                              {snap?.site?.configured ? `${snap.site.latency_ms}ms` : '—'}
                            </strong>
                          </div>
                          <div className="biz-mini-metric">
                            <span>活跃事件</span>
                            <strong className={`mono ${(snap?.active_event_count || 0) > 0 ? 'text-danger' : ''}`}>
                              {snap?.active_event_count || 0}
                            </strong>
                          </div>
                        </div>

                        <div className="biz-card-spark-row">
                          <CompactSparkline points={item.sparkline} />
                          <span className="muted-inline">
                            {snap?.site?.tls_enabled && snap.site.tls_expiry_at
                              ? `TLS 剩 ${snap.site.tls_days_left} 天`
                              : snap?.collected_at
                              ? formatShortTime(snap.collected_at)
                              : '尚未巡检'}
                          </span>
                        </div>

                        <div className="biz-card-footer">
                          <button
                            type="button"
                            className="btn btn-primary btn-xs"
                            onClick={() => setSelectedAssetId(item.asset.id)}
                          >
                            <ExternalLink size={12} /> 深度详情
                          </button>
                          <button
                            type="button"
                            className="btn btn-secondary btn-xs"
                            disabled={inspectingKey !== ''}
                            onClick={() =>
                              handleInspect({
                                key: 'asset:' + item.asset.id,
                                asset_id: item.asset.id,
                                include_host_posture: true,
                              })
                            }
                          >
                            <RefreshCw
                              size={12}
                              className={inspectingKey === 'asset:' + item.asset.id ? 'spin' : ''}
                            />
                            巡检
                          </button>
                          <button
                            type="button"
                            className="btn btn-ghost btn-xs"
                            onClick={() => openEditModal(item.asset)}
                          >
                            <Edit3 size={12} /> 编辑
                          </button>
                          <button
                            type="button"
                            className="btn btn-ghost btn-xs text-danger"
                            onClick={() => handleDeleteAsset(item.asset)}
                          >
                            <Trash2 size={12} />
                          </button>
                        </div>
                      </div>
                    );
                  })}
                </div>
              )}
            </>
          )}
        </div>
      )}

      {/* ================================================================
          TAB 3: HOST DEFENSE-IN-DEPTH BOUNDARY (LAYER A)
      ================================================================ */}
      {overview && subTab === 'hosts' && (
        <div className="biz-section-stack">
          {overview.host_snapshots.length === 0 ? (
            <div className="empty-state-box">
              <Server size={28} />
              <h3>暂无主机纵深边界快照</h3>
              <p>点击「立即全量巡检」，系统将自动对所有已启用监控的服务器执行 443 黑洞、四方网络边界、权限倒挂、sshd -T 与容器基线审计。</p>
              <button
                type="button"
                className="btn btn-primary btn-sm"
                onClick={() => handleInspect({ key: '_all', include_host_posture: true })}
              >
                <RefreshCw size={14} /> 立即执行主机纵深巡检
              </button>
            </div>
          ) : (
            overview.host_snapshots.map((hs) => {
              const isOpen = expandedHosts[hs.server_id] !== false;
              const tm = threatMeta(hs.risk_level);
              const hostPol = overview.settings?.host_policies?.[hs.server_id];
              const hostPolCount = countHostPolicyExemptions(hostPol);
              return (
                <div key={hs.server_id} className="panel biz-host-card">
                  <div
                    className="biz-host-head"
                    onClick={() =>
                      setExpandedHosts((prev) => ({ ...prev, [hs.server_id]: !isOpen }))
                    }
                  >
                    <div className="biz-host-head-left">
                      {isOpen ? <ChevronDown size={16} /> : <ChevronRight size={16} />}
                      <strong>{hs.server_name}</strong>
                      <span className="mono muted-inline">{hs.server_host}</span>
                      {hs.is_private_host && (
                        <span
                          className="pill pill-teal"
                          title="自动识别为私网/局域网节点，已豁免公网暴露与出网隔离类规则，仍保留内部权限/容器/SSHD基线审计（可在「规则豁免」按需放宽）"
                        >
                          私网节点
                        </span>
                      )}
                      {hostPolCount > 0 && (
                        <span
                          className="pill pill-teal"
                          title={`该主机已配置 ${hostPolCount} 项自定义审计豁免（点击右侧「规则豁免」管理）`}
                        >
                          策略豁免 {hostPolCount}
                        </span>
                      )}
                      <span className={`pill pill-${tm.tone}`}>{tm.label}</span>
                      <span className={`pill pill-${scoreTone(hs.defense_score)}`}>
                        纵深分 {hs.defense_score}/100
                      </span>
                      {hs.active_issue_count > 0 && (
                        <span className="pill pill-danger">{hs.active_issue_count} 项红线风险</span>
                      )}
                    </div>
                    <div className="inline-actions" onClick={(e) => e.stopPropagation()}>
                      <button
                        type="button"
                        className="btn btn-secondary btn-xs"
                        onClick={() => openHostPolicyModal(hs)}
                        title="按主机配置允许项（如内网 SSH 密码登录、容器基线精细豁免、预期本地端口白名单）"
                      >
                        <SlidersHorizontal size={12} /> 规则豁免
                      </button>
                      <button
                        type="button"
                        className="btn btn-secondary btn-xs"
                        disabled={inspectingKey !== ''}
                        onClick={() =>
                          handleInspect({
                            key: 'host:' + hs.server_id,
                            server_id: hs.server_id,
                            include_host_posture: true,
                          })
                        }
                      >
                        <RefreshCw size={12} className={inspectingKey === 'host:' + hs.server_id ? 'spin' : ''} />
                        单机复检
                      </button>
                      <button
                        type="button"
                        className="btn btn-primary btn-xs"
                        onClick={() => triggerAIDiagnoseHost(hs)}
                      >
                        <Bot size={12} /> AI 诊断加固
                      </button>
                    </div>
                  </div>

                  {isOpen && (
                    <div className="biz-host-body">
                      {/* Quick Posture Strip */}
                      <div className="biz-host-strip">
                        <div className="biz-strip-cell">
                          <span className="biz-kv-label">
                            公网 IP :443 默认黑洞
                            {hs.blackhole_443.listener_process && (
                              <span className="mono muted-inline" style={{ marginLeft: 6 }}>
                                ({hs.blackhole_443.listener_process})
                              </span>
                            )}
                          </span>
                          <strong
                            className={
                              hs.blackhole_443.policy_exempted
                                ? 'text-teal'
                                : hs.blackhole_443.status === 'leaked'
                                ? 'text-danger'
                                : hs.blackhole_443.status === 'protected'
                                ? 'text-green'
                                : ''
                            }
                            title={hs.blackhole_443.detail || undefined}
                          >
                            {hs.blackhole_443.policy_exempted
                              ? `策略已豁免（原始：${hs.blackhole_443.detail || '泄露'}）`
                              : hs.blackhole_443.status === 'leaked'
                              ? `泄露 (${hs.blackhole_443.detail})`
                              : hs.blackhole_443.status === 'protected'
                              ? '黑洞保护有效'
                              : hs.blackhole_443.detail || '未开放 :443'}
                          </strong>
                        </div>
                        <div className="biz-strip-cell">
                          <span className="biz-kv-label">sshd -T 生效认证</span>
                          <strong
                            className={
                              hs.sshd_posture.weak_findings?.length
                                ? 'text-danger'
                                : hs.sshd_posture.policy_exempted
                                ? 'text-teal'
                                : 'text-green'
                            }
                            title={
                              hs.sshd_posture.exempted_findings?.length
                                ? `已按主机策略豁免：${hs.sshd_posture.exempted_findings.join('；')}`
                                : undefined
                            }
                          >
                            {hs.sshd_posture.weak_findings?.length
                              ? hs.sshd_posture.weak_findings.join('；')
                              : hs.sshd_posture.policy_exempted
                              ? `策略已豁免（允许密码登录，仍禁空密码：${(hs.sshd_posture.exempted_findings || []).join('；')}）`
                              : hs.sshd_posture.checked
                              ? '仅公钥认证达标'
                              : '未检出'}
                          </strong>
                        </div>
                        <div className="biz-strip-cell">
                          <span className="biz-kv-label">同机 SSRF 跳板矩阵</span>
                          <strong
                            className={
                              hs.ssrf_risk.risk_level === 'critical'
                                ? 'text-danger'
                                : hs.ssrf_risk.risk_level === 'warning'
                                ? 'text-amber'
                                : hs.ssrf_risk.policy_exempted
                                ? 'text-teal'
                                : 'text-green'
                            }
                            title={hs.ssrf_risk.exempt_reason || undefined}
                          >
                            {hs.ssrf_risk.summary || '未发现公网 Web 与本地高敏口共驻风险'}
                          </strong>
                        </div>
                        <div className="biz-strip-cell">
                          <span className="biz-kv-label">云元数据 IMDSv1 / 出网 Egress</span>
                          <strong
                            className={
                              hs.egress_audit?.imds_v1_exposed
                                ? 'text-danger'
                                : hs.egress_audit?.policy_exempted
                                ? 'text-teal'
                                : hs.egress_audit?.issues?.length
                                ? 'text-amber'
                                : 'text-green'
                            }
                            title={hs.egress_audit?.exempt_reason || undefined}
                          >
                            {hs.egress_audit?.imds_v1_exposed
                              ? `高危：IMDSv1 可直连 (HTTP ${hs.egress_audit.imds_status_code || 200})！请切 IMDSv2`
                              : hs.is_private_host
                              ? '私网节点（已豁免公网出网隔离规则）'
                              : hs.egress_audit?.policy_exempted
                              ? `策略已豁免（${hs.egress_audit.exempt_reason || '已按主机策略放行'}）`
                              : hs.egress_audit?.checked
                              ? `${
                                  hs.egress_audit.imds_v1_checked && hs.egress_audit.imds_status_code === 0
                                    ? '裸金属/无 IMDS'
                                    : hs.egress_audit.imds_v1_checked
                                    ? 'IMDSv1 已禁用'
                                    : '未检出云元数据'
                                } · ${
                                  hs.egress_audit.blocks_private_net
                                    ? '已配置私网出网封禁'
                                    : '未检出出网私网封禁规则'
                                }`
                              : '待下次纵深巡检'}
                          </strong>
                        </div>
                      </div>

                      {/* WireGuard & Linux Policy Routing Anomalies (if any) */}
                      {((hs.tunnel_mesh?.wireguard_interfaces?.length || 0) > 0 ||
                        (hs.tunnel_mesh?.wireguard_broad_peers?.length || 0) > 0 ||
                        (hs.tunnel_mesh?.policy_route_anomalies?.length || 0) > 0) && (
                        <div className="biz-subblock" style={{ marginTop: 10 }}>
                          <div className="biz-subblock-title">
                            <Link2 size={13} /> 虚拟组网 WireGuard 与 Linux 策略路由深度审计
                          </div>
                          <div className="biz-tag-row">
                            {hs.tunnel_mesh.wireguard_interfaces?.map((iface) => (
                              <span key={iface} className="pill pill-teal mono">
                                WG: {iface}
                              </span>
                            ))}
                            {hs.tunnel_mesh.wireguard_broad_peers?.map((bp, bi) => (
                              <span key={`wbp-${bi}`} className="pill pill-danger">
                                宽泛 AllowedIPs: {bp}
                              </span>
                            ))}
                            {hs.tunnel_mesh.policy_route_anomalies?.map((pa, pi) => (
                              <span key={`pra-${pi}`} className="pill pill-danger">
                                策略路由异常: {pa}
                              </span>
                            ))}
                          </div>
                        </div>
                      )}

                      {/* Collected Component Fingerprints (Feeds VulnCenter Exploitability Engine) */}
                      {hs.components && hs.components.length > 0 && (
                        <div className="biz-subblock" style={{ marginTop: 10 }}>
                          <div className="biz-subblock-title">
                            <Cpu size={13} /> 组件版本指纹（联动漏洞中心实态可利用性去噪）
                            {hs.os_distro_id && (
                              <span className="pill pill-muted mono" style={{ marginLeft: 8, fontSize: 11 }}>
                                OS: {hs.os_distro_id} {hs.os_distro_version || ''}
                              </span>
                            )}
                          </div>
                          <div className="biz-tag-row">
                            {hs.components.map((c, ci) => (
                              <span
                                key={`${c.component_id}-${ci}`}
                                className="pill pill-muted mono"
                                style={{ fontSize: 11 }}
                                title={
                                  c.distro_pkg_version
                                    ? `${c.distro_package || c.component_id} (${c.distro_pkg_version})${
                                        c.loaded_modules?.length
                                          ? ` · 模块 ${c.loaded_modules.length} 个`
                                          : ''
                                      }`
                                    : undefined
                                }
                              >
                                {c.name}: {c.upstream_version || c.distro_pkg_version || 'detected'}
                                {c.distro_pkg_version && c.upstream_version
                                  ? ` [${c.distro_pkg_version}]`
                                  : ''}
                              </span>
                            ))}
                          </div>
                        </div>
                      )}

                      {/* 4-Way Network Boundary Reconciliation Table */}
                      {hs.network_boundary && hs.network_boundary.length > 0 && (
                        <div className="biz-subblock">
                          <div className="biz-subblock-title">
                            <Network size={13} /> 四方网络边界对账（ss 监听 × 宿主机防火墙 × Docker NAT × 公网实测）
                            {hs.network_boundary.some((nb) => nb.public_probe_vantage === 'local:proxy_interference') && (
                              <span
                                className="pill pill-amber"
                                style={{ marginLeft: 8, fontSize: 11 }}
                                title="本地网络存在透明代理（如 OpenClash/TUN）代答 TCP 握手导致假 OPEN，已自动降级为 unchecked 避免误报"
                              >
                                透明代理干扰 · 建议配置外部 ProbeServerID
                              </span>
                            )}
                          </div>
                          <div className="table-scroll">
                            <table className="data-table">
                              <thead>
                                <tr>
                                  <th>端口 / 协议</th>
                                  <th>绑定地址 / 进程</th>
                                  <th>宿主机防火墙</th>
                                  <th>Docker NAT</th>
                                  <th>公网实测</th>
                                  <th>风险判定</th>
                                </tr>
                              </thead>
                              <tbody>
                                {hs.network_boundary.map((nb, i) => (
                                  <tr key={`${nb.proto}-${nb.port}-${i}`}>
                                    <td className="mono">
                                      {nb.port}/{nb.proto}
                                    </td>
                                    <td className="mono">
                                      {nb.bind_addr} · {nb.service_label || nb.process || '—'}
                                    </td>
                                    <td>
                                      {nb.firewall_allows === 'restricted' ? (
                                        <span className="pill pill-teal" title="已按源 IP / 私网接口配置白名单限制">
                                          {nb.firewall_backend || 'fw'} (白名单受限)
                                        </span>
                                      ) : (
                                        <>
                                          {nb.firewall_backend || 'none'} ({nb.firewall_allows})
                                        </>
                                      )}
                                    </td>
                                    <td>
                                      {nb.docker_nat_exposed ? (
                                        <span className={nb.bypass_firewall ? 'pill pill-danger' : 'pill pill-amber'}>
                                          {nb.bypass_firewall ? `绕过防火墙 (${nb.docker_container})` : nb.docker_container}
                                        </span>
                                      ) : (
                                        '—'
                                      )}
                                    </td>
                                    <td>
                                      <span
                                        className={
                                          nb.public_reachable === 'open'
                                            ? nb.expected_allowed
                                              ? 'text-teal'
                                              : 'text-danger'
                                            : 'muted-inline'
                                        }
                                      >
                                        {nb.public_reachable}
                                        {nb.public_probe_vantage === 'local:proxy_interference'
                                          ? ' (透明代理干扰)'
                                          : nb.public_probe_vantage
                                          ? ` (${nb.public_probe_vantage})`
                                          : ''}
                                      </span>
                                    </td>
                                    <td>
                                      {nb.risk_level === 'safe' ? (
                                        <span className="pill pill-green" title={nb.summary || undefined}>
                                          {nb.firewall_allows === 'restricted' && !hs.is_private_host
                                            ? '正常 · 白名单'
                                            : nb.expected_allowed && nb.expected_allowed_source === 'host_policy'
                                            ? '正常 · 主机预期白名单'
                                            : nb.expected_allowed && nb.expected_allowed_source === 'asset'
                                            ? '正常 · 业务预期白名单'
                                            : '正常'}
                                        </span>
                                      ) : (
                                        <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
                                          <span className={`pill pill-${nb.risk_level === 'critical' ? 'danger' : 'amber'}`}>
                                            {nb.summary || nb.risk_level}
                                          </span>
                                          {!nb.bypass_firewall &&
                                            nb.firewall_allows !== 'deny' &&
                                            !HARD_REDLINE_PUBLIC_PORTS.has(nb.port) && (
                                              <button
                                                type="button"
                                                className="pill pill-teal"
                                                style={{ cursor: 'pointer', border: 'none', fontSize: 11 }}
                                                title={`将端口 :${nb.port} 加入「${hs.server_name}」主机预期公网端口白名单`}
                                                onClick={() => openHostPolicyModal(hs, nb.port)}
                                              >
                                                + 预期放行
                                              </button>
                                            )}
                                        </span>
                                      )}
                                    </td>
                                  </tr>
                                ))}
                              </tbody>
                            </table>
                          </div>
                        </div>
                      )}

                      {/* Privilege Inversions & Container / Sandbox / Webroot Findings */}
                      <div className="biz-two-col">
                        <div className="biz-subblock">
                          <div className="biz-subblock-title">
                            <KeyRound size={13} /> 权限倒挂审计 ({hs.privilege_inversions?.length || 0})
                          </div>
                          {hs.privilege_inversions?.length ? (
                            <ul className="biz-finding-list">
                              {hs.privilege_inversions.map((pi, i) => (
                                <li key={i} className={pi.severity === 'critical' ? 'text-danger' : 'text-amber'}>
                                  {pi.detail}
                                </li>
                              ))}
                            </ul>
                          ) : (
                            <div className="muted-inline">未发现 UID=0 进程配置/程序权限倒挂</div>
                          )}
                        </div>
                        <div className="biz-subblock">
                          <div className="biz-subblock-title">
                            <ShieldAlert size={13} /> 容器基线 / Systemd 沙箱 / Web IOC
                          </div>
                          {(hs.container_risks?.length || 0) +
                            (hs.systemd_sandbox_risks?.length || 0) +
                            (hs.webroot_findings?.length || 0) ===
                          0 ? (
                            <div className="muted-inline">容器权限、内存/PID 上限与 Web 目录均未检出异常</div>
                          ) : (
                            <ul className="biz-finding-list">
                              {(hs.container_risks || []).map((c, i) => (
                                <li
                                  key={`c-${i}`}
                                  className={
                                    c.policy_exempted
                                      ? 'muted-inline'
                                      : c.severity === 'critical'
                                      ? 'text-danger'
                                      : 'text-amber'
                                  }
                                >
                                  [容器 {c.name}]{' '}
                                  {c.issues && c.issues.length > 0 ? c.issues.join('；') : ''}
                                  {c.exempted_issues && c.exempted_issues.length > 0 && (
                                    <span
                                      className="pill pill-teal"
                                      style={{ marginLeft: c.issues?.length ? 6 : 0, fontSize: 11 }}
                                      title={`策略已豁免：${c.exempted_issues.join('；')}`}
                                    >
                                      策略已豁免：{c.exempted_issues.join('；')}
                                    </span>
                                  )}
                                </li>
                              ))}
                              {(hs.systemd_sandbox_risks || []).map((s, i) => (
                                <li key={`s-${i}`} className="text-amber">
                                  [沙箱 {s.unit}] {s.missing_protections.join('；')}
                                </li>
                              ))}
                              {(hs.webroot_findings || []).map((w, i) => (
                                <li key={`w-${i}`} className={w.severity === 'critical' ? 'text-danger' : 'text-amber'}>
                                  [Web IOC] {w.path}（{w.detail}）
                                </li>
                              ))}
                            </ul>
                          )}
                        </div>
                      </div>
                    </div>
                  )}
                </div>
              );
            })
          )}
        </div>
      )}

      {/* ================================================================
          TAB 3.5: DATA BACKUP RESILIENCE MONITORING
      ================================================================ */}
      {overview && subTab === 'backups' && (
        <div className="biz-section-stack">
          <div className="panel">
            <div className="panel-header-row">
              <div className="biz-panel-title">
                <HardDrive size={16} className="accent-icon" />
                <strong>数据备份韧性专项监控</strong>
                <span className="muted-inline">
                  定时只读检查最新备份龄期、体积突降、归档完整性、Web 目录误放、恢复演练周期与数据库只读权限
                </span>
              </div>
              <div className="inline-actions">
                <button
                  type="button"
                  className="btn btn-secondary btn-sm"
                  disabled={inspectingBackupKey !== ''}
                  onClick={() => void handleInspectBackups('')}
                >
                  <RefreshCw
                    size={13}
                    className={inspectingBackupKey === '_all' ? 'spin' : ''}
                  />
                  {inspectingBackupKey === '_all' ? '巡检备份中…' : '立即巡检全部备份'}
                </button>
                <button
                  type="button"
                  className="btn btn-primary btn-sm"
                  onClick={openCreateBackupModal}
                >
                  <Plus size={14} /> 新增备份监控任务
                </button>
              </div>
            </div>

            {(!overview.settings.backup_targets ||
              overview.settings.backup_targets.length === 0) ? (
              <div className="empty-state-box" style={{ padding: '28px 16px' }}>
                <Database size={28} />
                <h3>尚未登记数据备份监控任务</h3>
                <p>
                  登记数据库或网站归档的备份目录与命名通配符后，系统将通过只读 SSH 自动防静默失败、检测体积骤降（如空库/截断）、核验归档完整性并按期提醒恢复演练。
                </p>
                <button
                  type="button"
                  className="btn btn-primary btn-sm"
                  onClick={openCreateBackupModal}
                >
                  <Plus size={14} /> 立即登记首个备份任务
                </button>
              </div>
            ) : (
              <div className="biz-card-grid" style={{ marginTop: 12 }}>
                {overview.settings.backup_targets.map((target) => {
                  const snap: BackupTargetSnapshot | undefined = (
                    overview.backup_snapshots || []
                  ).find((s) => s.target_id === target.id);
                  const srvName = serverMap[target.server_id]?.name || snap?.server_name || target.server_id;
                  const linkedAsset = overview.settings.assets.find((a) => a.id === target.asset_id);
                  const statusTone =
                    !target.enabled
                      ? 'muted'
                      : !snap
                      ? 'muted'
                      : snap.status === 'healthy'
                      ? 'green'
                      : snap.status === 'warning'
                      ? 'amber'
                      : 'danger';
                  const statusLabel =
                    !target.enabled
                      ? '已停用'
                      : !snap
                      ? '待首次巡检'
                      : snap.status === 'healthy'
                      ? '备份健康'
                      : snap.status === 'warning'
                      ? '存在预警'
                      : snap.status === 'critical'
                      ? '严重异常'
                      : '采集失败';

                  return (
                    <div key={target.id} className="panel biz-asset-card">
                      <div className="biz-asset-card-head">
                        <div className="biz-asset-title-block">
                          <div className="biz-tag-row">
                            <span className={`pill pill-${statusTone}`}>{statusLabel}</span>
                            <span className="pill pill-muted mono">{srvName}</span>
                            {linkedAsset && (
                              <span className="pill pill-teal">{linkedAsset.name}</span>
                            )}
                            {target.db_engine && (
                              <span className="pill pill-muted mono">
                                DB: {target.db_engine}
                              </span>
                            )}
                          </div>
                          <h3 className="biz-asset-name" style={{ cursor: 'default' }}>
                            {target.name}
                          </h3>
                          <div className="muted-inline mono biz-asset-sub">
                            {target.backup_dir} ({target.file_pattern || '*'})
                          </div>
                        </div>
                      </div>

                      <div className="biz-backup-kv-grid" style={{ marginTop: 6 }}>
                        <div>
                          <span className="biz-kv-label">最新备份龄期</span>
                          <strong
                            className={
                              snap?.error || (snap && snap.age_hours > (target.max_age_hours || 24))
                                ? 'text-danger'
                                : ''
                            }
                          >
                            {snap?.latest_file_mtime
                              ? `${snap.age_hours.toFixed(1)}h (上限 ${target.max_age_hours || 24}h)`
                              : snap?.error
                              ? '采集失败'
                              : snap
                              ? '无匹配文件'
                              : '—'}
                          </strong>
                        </div>
                        <div>
                          <span className="biz-kv-label">最新体积 / 均值对比</span>
                          <strong
                            className={
                              snap &&
                              snap.size_drop_percent &&
                              snap.size_drop_percent >= (target.max_size_drop_percent || 50)
                                ? 'text-danger'
                                : ''
                            }
                          >
                            {snap?.latest_file_path
                              ? `${formatBytes(snap.latest_file_size)}${
                                  snap.avg_historical_size
                                    ? ` (均 ${formatBytes(snap.avg_historical_size)}${
                                        snap.size_drop_percent && snap.size_drop_percent > 0
                                          ? ` · -${snap.size_drop_percent.toFixed(0)}%`
                                          : ''
                                      })`
                                    : ''
                                }`
                              : '—'}
                          </strong>
                        </div>
                        <div>
                          <span className="biz-kv-label">完整性与 Web 目录安全</span>
                          <strong
                            className={
                              snap?.inside_webroot ||
                              (snap?.integrity_checked && !snap.integrity_ok)
                                ? 'text-danger'
                                : 'text-green'
                            }
                          >
                            {snap?.inside_webroot
                              ? '高危：落盘在 Web 目录!'
                              : snap?.integrity_checked
                              ? snap.integrity_ok
                                ? `归档可读${snap.sha256_prefix ? ` · #${snap.sha256_prefix.slice(0, 8)}` : ''}`
                                : `校验失败: ${snap.integrity_detail || '损坏'}`
                              : target.verify_integrity
                              ? '待核验'
                              : '未开启归档校验'}
                          </strong>
                        </div>
                        <div>
                          <span className="biz-kv-label">恢复演练周期</span>
                          <strong className={snap?.drill_overdue ? 'text-amber' : ''}>
                            {target.drill_interval_days
                              ? target.last_drill_at
                                ? `${formatDateTime(target.last_drill_at)} (${
                                    snap?.days_since_drill ?? 0
                                  }/${target.drill_interval_days}天${
                                    snap?.drill_overdue ? ' · 已逾期' : ''
                                  })`
                                : `从未演练 (每 ${target.drill_interval_days} 天)`
                              : '未设定提醒'}
                          </strong>
                          {target.last_drill_note && (
                            <div className="muted-inline" style={{ fontSize: 11, marginTop: 2 }}>
                              演练备注：{target.last_drill_note}
                            </div>
                          )}
                        </div>
                      </div>

                      {snap?.error && (
                        <div className="text-danger" style={{ fontSize: 12, marginTop: 6 }}>
                          远端采集错误：{snap.error}
                        </div>
                      )}

                      {snap?.db_readonly_checked && (
                        <div style={{ fontSize: 12, marginTop: 6 }}>
                          <span className="biz-kv-label">数据库备份账号最小权限：</span>
                          <strong className={snap.db_readonly_ok ? 'text-green' : 'text-danger'}>
                            {snap.db_readonly_ok
                              ? `${target.db_backup_user} 仅含只读权限`
                              : snap.db_privilege_issues?.join('；') || '权限过宽'}
                          </strong>
                        </div>
                      )}

                      {snap?.latest_file_path && (
                        <div
                          className="mono muted-inline"
                          style={{ fontSize: 11, marginTop: 4, wordBreak: 'break-all' }}
                        >
                          最新文件：{snap.latest_file_path}
                        </div>
                      )}

                      {snap?.issues && snap.issues.length > 0 && (
                        <ul className="biz-finding-list" style={{ marginTop: 6 }}>
                          {snap.issues.map((iss, ii) => (
                            <li key={ii} className="text-danger" style={{ fontSize: 12 }}>
                              {iss}
                            </li>
                          ))}
                        </ul>
                      )}

                      <div className="biz-card-footer">
                        <button
                          type="button"
                          className="btn btn-secondary btn-xs"
                          disabled={inspectingBackupKey !== ''}
                          onClick={() => void handleInspectBackups(target.id)}
                        >
                          <RefreshCw
                            size={12}
                            className={inspectingBackupKey === target.id ? 'spin' : ''}
                          />
                          立即巡检
                        </button>
                        <button
                          type="button"
                          className="btn btn-secondary btn-xs"
                          onClick={() => {
                            setDrillModalTarget(target);
                            setDrillNote('');
                          }}
                        >
                          <CheckCircle2 size={12} /> 登记恢复演练
                        </button>
                        <button
                          type="button"
                          className="btn btn-ghost btn-xs"
                          onClick={() => openEditBackupModal(target)}
                        >
                          <Edit3 size={12} /> 编辑
                        </button>
                        <button
                          type="button"
                          className="btn btn-ghost btn-xs text-danger"
                          onClick={() => void handleDeleteBackupTarget(target)}
                        >
                          <Trash2 size={12} />
                        </button>
                      </div>
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        </div>
      )}

      {/* ================================================================
          TAB 4: UNIFIED SECURITY EVENTS STREAM
      ================================================================ */}
      {overview && subTab === 'events' && (
        <div className="biz-section-stack">
          <div className="na-events-filter-bar">
            <div className="na-events-filter-controls">
              <select
                className="select biz-filter-select"
                value={eventStatusFilter}
                onChange={(e) => setEventStatusFilter(e.target.value as 'all' | 'active' | 'resolved')}
              >
                <option value="active">活跃 / 已确认</option>
                <option value="all">全部状态</option>
                <option value="resolved">仅已解决</option>
              </select>
              <select
                className="select biz-filter-select"
                value={eventScopeFilter}
                onChange={(e) =>
                  setEventScopeFilter(
                    e.target.value as 'all' | 'business' | 'host' | 'attack_chain' | 'backup' | 'ct'
                  )
                }
              >
                <option value="all">全部范围</option>
                <option value="attack_chain">跨层攻击链</option>
                <option value="business">业务资产</option>
                <option value="host">主机纵深边界</option>
                <option value="backup">备份韧性</option>
                <option value="ct">外部 CT 日志</option>
              </select>
              <select
                className="select biz-filter-select"
                value={eventCatFilter}
                onChange={(e) => setEventCatFilter(e.target.value)}
              >
                {Object.entries(RULE_CATEGORY_LABELS).map(([k, lbl]) => (
                  <option key={k} value={k}>
                    {lbl}
                  </option>
                ))}
              </select>
              <select
                className="select biz-filter-select"
                value={eventSevFilter}
                onChange={(e) => setEventSevFilter(e.target.value as 'all' | AlertSeverity)}
              >
                <option value="all">全部等级</option>
                <option value="critical">严重 (Critical)</option>
                <option value="warning">预警 (Warning)</option>
                <option value="info">提示 (Info)</option>
              </select>
              <div className="na-search-wrap biz-events-search">
                <Search size={14} />
                <input
                  className="input biz-search-input"
                  placeholder="搜索事件标题、业务、主机或来源 IP…"
                  value={eventSearch}
                  onChange={(e) => setEventSearch(e.target.value)}
                />
              </div>
              {hasActiveEventFilters && (
                <button type="button" className="btn btn-ghost btn-sm" onClick={resetEventFilters}>
                  <RotateCcw size={13} /> 重置筛选
                </button>
              )}
              <button type="button" className="btn btn-ghost btn-sm" onClick={handleClearResolved}>
                <Trash2 size={13} /> 清理已解决
              </button>
            </div>
          </div>

          {filteredEvents.length === 0 ? (
            <div className="empty-state-box">
              <ShieldCheck size={26} className="accent-icon" />
              <h3>当前筛选条件下没有安全事件</h3>
              <p>
                {hasActiveEventFilters
                  ? '可重置筛选条件查看全部历史或不同维度的业务安全事件。'
                  : '业务资产、主机边界、数据备份与外部 CT 日志目前均无未解决异常。'}
              </p>
              {hasActiveEventFilters && (
                <button type="button" className="btn btn-sm" onClick={resetEventFilters}>
                  <RotateCcw size={13} /> 重置筛选条件
                </button>
              )}
            </div>
          ) : (
            <div className="na-event-list">
              {filteredEvents.map((ev) => (
                <div key={ev.id} className={`panel na-event-card sev-${ev.severity}`}>
                  <div className="na-event-card-head">
                    <div className="na-event-meta-row">
                      <span className={`pill pill-${ev.severity === 'critical' ? 'danger' : ev.severity === 'warning' ? 'amber' : 'muted'}`}>
                        {ev.severity.toUpperCase()}
                      </span>
                      <span className="pill pill-teal">
                        {ev.scope === 'attack_chain'
                          ? '跨层攻击链'
                          : ev.scope === 'host'
                          ? '主机边界'
                          : ev.scope === 'backup'
                          ? '备份韧性'
                          : ev.scope === 'ct'
                          ? '外部 CT 日志'
                          : ev.asset_name || '业务'}
                      </span>
                      <span className="pill pill-muted">
                        {RULE_CATEGORY_LABELS[ev.category] || ev.category}
                      </span>
                      <strong>{ev.title}</strong>
                    </div>
                    <div className="muted-inline">
                      <Clock size={12} style={{ verticalAlign: -2 }} /> {formatDateTime(ev.last_seen_at)} · 命中 {ev.hit_count} 次
                    </div>
                  </div>
                  <p className="na-event-summary">{ev.summary}</p>
                  {ev.choke_point && (
                    <div className="biz-inline-choke">
                      <Scissors size={12.5} /> 最优阻断点：{ev.choke_point}
                    </div>
                  )}
                  {ev.source_ips && ev.source_ips.length > 0 && (
                    <div className="na-event-ips">
                      {ev.source_ips.slice(0, 8).map((ip) => {
                        const geo = lookupIPGeo(ip, ev.ip_geos);
                        return (
                          <span key={ip} className="na-ip-chip">
                            <span className="mono">{ip}</span>
                            {geo && (
                              <span className={`ipgeo-inline-tag tone-${ipGeoBadgeTone(geo.scope)}`}>
                                {geo.label}
                              </span>
                            )}
                            <button
                              type="button"
                              className="na-ip-chip-btn"
                              onClick={() => handleAddWhitelist(ip, ev.asset_id || '')}
                            >
                              加白
                            </button>
                            <button
                              type="button"
                              className="na-ip-chip-btn"
                              onClick={() => setBlockModal({ ip, serverId: ev.server_id })}
                            >
                              封禁
                            </button>
                          </span>
                        );
                      })}
                    </div>
                  )}
                  {ev.evidence_samples && ev.evidence_samples.length > 0 && (
                    <div className="na-evidence-box">
                      <span className="na-evidence-title">脱敏取证样本</span>
                      {ev.evidence_samples.slice(0, 4).map((line, i) => (
                        <div key={i} className="na-evidence-line mono">
                          {line}
                        </div>
                      ))}
                    </div>
                  )}
                  <div className="na-event-actions">
                    {ev.status === 'firing' && (
                      <button
                        type="button"
                        className="btn btn-secondary btn-xs"
                        onClick={() => handleEventStatus(ev.id, 'acknowledged')}
                      >
                        <Check size={12} /> 确认知晓
                      </button>
                    )}
                    {ev.status !== 'resolved' && (
                      <button
                        type="button"
                        className="btn btn-secondary btn-xs"
                        onClick={() =>
                          openDualVerifyModal({
                            title: `事件修复双复验 · ${ev.title}`,
                            trigger_source:
                              ev.scope === 'backup'
                                ? 'manual_backup'
                                : ev.scope === 'ct'
                                ? 'manual_ct'
                                : 'manual_event',
                            event_ids: [ev.id],
                            asset_ids:
                              ev.scope !== 'backup' && ev.scope !== 'ct' && ev.asset_id
                                ? [ev.asset_id]
                                : undefined,
                            server_ids:
                              ev.scope !== 'backup' && ev.scope !== 'ct' && ev.server_id
                                ? [ev.server_id]
                                : undefined,
                          })
                        }
                      >
                        <ShieldCheck size={12} />{' '}
                        {ev.scope === 'ct'
                          ? '重扫 CT 核验'
                          : ev.scope === 'backup'
                          ? '复测备份韧性'
                          : '修复后双复验'}
                      </button>
                    )}
                    {ev.status !== 'resolved' && (
                      <button
                        type="button"
                        className="btn btn-secondary btn-xs"
                        onClick={() => handleEventStatus(ev.id, 'resolved')}
                      >
                        <CheckCircle2 size={12} /> 标记已解决
                      </button>
                    )}
                    <button
                      type="button"
                      className="btn btn-primary btn-xs"
                      onClick={() => triggerAIDiagnoseEvent(ev)}
                    >
                      <Bot size={12} /> AI 诊断与加固
                    </button>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {/* ================================================================
          TAB 5: POLICY, PROBING VANTAGE & UNIFIED RULE MATRIX
      ================================================================ */}
      {policyDraft && subTab === 'policy' && (
        <div className="biz-section-stack biz-policy-view" id="business-policy-pane">
          {/* Top Policy Action & Status Banner */}
          <div className="panel biz-policy-banner">
            <div className="biz-policy-banner-left">
              <div className="biz-policy-banner-title">
                <SlidersHorizontal size={16} className="accent-icon" />
                <strong>业务纵深监控策略与规则配置</strong>
                <span className={`pill ${policyDraft.enabled ? 'pill-green' : 'pill-amber'}`}>
                  {policyDraft.enabled ? '7×24 自动巡检已开启' : '自动巡检已暂停'}
                </span>
                <span className="pill pill-muted tabular">
                  已启用 {enabledRulesCount} / {policyDraft.rules.length} 条规则
                </span>
                {policyDirty && <span className="pill pill-amber">有未保存修改</span>}
              </div>
              <p className="muted-inline">
                独立管理快/慢双层采集频率、外部探测参考节点、WAF 防误封加白、告警路由、外部 CT 日志与全量安全规则阈值；敏感代理与密钥均加密落盘。
              </p>
            </div>
            <div className="biz-policy-banner-actions">
              {policyDirty && overview?.settings && (
                <button
                  type="button"
                  className="btn btn-ghost btn-sm"
                  onClick={() => hydratePolicy(overview.settings)}
                  disabled={savingPolicy}
                >
                  <RotateCcw size={13} /> 放弃修改
                </button>
              )}
              <button
                type="button"
                id="biz-save-policy-btn"
                className="btn btn-primary btn-sm"
                onClick={handleSavePolicy}
                disabled={savingPolicy}
              >
                <Save size={14} /> {savingPolicy ? '正在保存…' : '保存全部策略'}
              </button>
            </div>
          </div>

          {/* Row 1: Schedule & Probing Guardrails (2-Column Architectural Cards) */}
          <div className="biz-policy-grid">
            {/* Card 1: Schedule & Performance Guardrails */}
            <div className="panel biz-policy-card">
              <div className="biz-policy-card-head">
                <div className="biz-policy-card-title">
                  <Clock size={15} className="accent-icon" />
                  <div>
                    <h4>调度周期与性能过载护栏</h4>
                    <p>分频采集：快层毫秒级存活与攻击日志，慢层主机边界与白盒深度审计</p>
                  </div>
                </div>
              </div>

              <label className={`biz-switch-card ${policyDraft.enabled ? 'is-on' : ''}`}>
                <div className="biz-switch-copy">
                  <strong>启用 7×24 业务与纵深安全自动巡检</strong>
                  <span>后台守护协程独立持续运行，与浏览器 Web 会话解耦</span>
                </div>
                <span className="biz-toggle">
                  <input
                    type="checkbox"
                    checked={policyDraft.enabled}
                    onChange={(e) => setPolicyDraft({ ...policyDraft, enabled: e.target.checked })}
                  />
                  <span className="biz-toggle-track" aria-hidden="true" />
                </span>
              </label>

              <div className="field-row biz-policy-field-row">
                <div className="field">
                  <label className="field-label">
                    <span>快层存活与日志周期 (秒)</span>
                    <span className="field-hint">20–3600s</span>
                  </label>
                  <input
                    type="number"
                    min={20}
                    max={3600}
                    className="input mono"
                    value={policyDraft.interval_sec}
                    onChange={(e) =>
                      setPolicyDraft({ ...policyDraft, interval_sec: Number(e.target.value) })
                    }
                  />
                  <div className="biz-preset-row">
                    {[30, 60, 120, 300].map((sec) => (
                      <button
                        key={sec}
                        type="button"
                        className={`group-pill biz-preset-pill ${policyDraft.interval_sec === sec ? 'active' : ''}`}
                        onClick={() => setPolicyDraft({ ...policyDraft, interval_sec: sec })}
                      >
                        {sec}s
                      </button>
                    ))}
                  </div>
                </div>

                <div className="field">
                  <label className="field-label">
                    <span>慢层纵深巡检周期 (分钟)</span>
                    <span className="field-hint">5–1440m</span>
                  </label>
                  <input
                    type="number"
                    min={5}
                    max={1440}
                    className="input mono"
                    value={policyDraft.posture_interval_min}
                    onChange={(e) =>
                      setPolicyDraft({
                        ...policyDraft,
                        posture_interval_min: Number(e.target.value),
                      })
                    }
                  />
                  <div className="biz-preset-row">
                    {[15, 30, 60, 180].map((m) => (
                      <button
                        key={m}
                        type="button"
                        className={`group-pill biz-preset-pill ${policyDraft.posture_interval_min === m ? 'active' : ''}`}
                        onClick={() => setPolicyDraft({ ...policyDraft, posture_interval_min: m })}
                      >
                        {m}m
                      </button>
                    ))}
                  </div>
                </div>
              </div>

              <div className="field-row biz-policy-field-row">
                <div className="field">
                  <label className="field-label">
                    <span>主动变异探测间隔 (分钟)</span>
                    <span className="field-hint">30–10080m</span>
                  </label>
                  <input
                    type="number"
                    min={30}
                    max={10080}
                    className="input mono"
                    value={policyDraft.active_probe_interval_min}
                    onChange={(e) =>
                      setPolicyDraft({
                        ...policyDraft,
                        active_probe_interval_min: Number(e.target.value),
                      })
                    }
                  />
                  <div className="biz-preset-row">
                    {[60, 360, 720, 1440].map((m) => (
                      <button
                        key={m}
                        type="button"
                        className={`group-pill biz-preset-pill ${policyDraft.active_probe_interval_min === m ? 'active' : ''}`}
                        onClick={() =>
                          setPolicyDraft({ ...policyDraft, active_probe_interval_min: m })
                        }
                      >
                        {m >= 60 ? `${m / 60}h` : `${m}m`}
                      </button>
                    ))}
                  </div>
                </div>

                <div className="field">
                  <label className="field-label">
                    <span>单目标黑盒探测 QPS 上限</span>
                    <span className="field-hint">1–20 防误封</span>
                  </label>
                  <input
                    type="number"
                    min={1}
                    max={20}
                    className="input mono"
                    value={policyDraft.probe_max_qps}
                    onChange={(e) =>
                      setPolicyDraft({ ...policyDraft, probe_max_qps: Number(e.target.value) })
                    }
                  />
                  <div className="biz-preset-row">
                    {[2, 4, 8, 12].map((qps) => (
                      <button
                        key={qps}
                        type="button"
                        className={`group-pill biz-preset-pill ${policyDraft.probe_max_qps === qps ? 'active' : ''}`}
                        onClick={() => setPolicyDraft({ ...policyDraft, probe_max_qps: qps })}
                      >
                        {qps} QPS
                      </button>
                    ))}
                  </div>
                </div>
              </div>

              <div className="field-row biz-policy-field-row">
                <div className="field">
                  <label className="field-label">
                    <span>宿主机 CPU 过载降级阈值 (%)</span>
                    <span className="field-hint">50–99%</span>
                  </label>
                  <input
                    type="number"
                    min={50}
                    max={99}
                    className="input mono"
                    value={policyDraft.overload_cpu_threshold}
                    onChange={(e) =>
                      setPolicyDraft({
                        ...policyDraft,
                        overload_cpu_threshold: Number(e.target.value),
                      })
                    }
                  />
                  <span className="field-hint">目标主机负载超过该阈值时自动跳过重型日志扫描</span>
                </div>

                <div className="field">
                  <label className="field-label">
                    <span>全栈自动发现间隔 (分钟)</span>
                    <span className="field-hint">5–1440m</span>
                  </label>
                  <input
                    type="number"
                    min={5}
                    max={1440}
                    className="input mono"
                    value={policyDraft.discovery_interval_min}
                    onChange={(e) =>
                      setPolicyDraft({
                        ...policyDraft,
                        discovery_interval_min: Number(e.target.value),
                      })
                    }
                  />
                  <span className="field-hint">自动扫描受管主机新部署的站点、容器与穿透服务</span>
                </div>
              </div>

              <details className="biz-advanced-details">
                <summary>高级采集与存储容量参数</summary>
                <div className="field-row biz-policy-field-row" style={{ marginTop: 10 }}>
                  <div className="field">
                    <label className="field-label">
                      <span>NewAPI 业务接口周期 (秒)</span>
                      <span className="field-hint">60–3600s</span>
                    </label>
                    <input
                      type="number"
                      min={60}
                      max={3600}
                      className="input mono"
                      value={policyDraft.admin_api_interval_sec}
                      onChange={(e) =>
                        setPolicyDraft({
                          ...policyDraft,
                          admin_api_interval_sec: Number(e.target.value),
                        })
                      }
                    />
                  </div>
                  <div className="field">
                    <label className="field-label">
                      <span>单次日志扫描最大行数</span>
                      <span className="field-hint">200–10000</span>
                    </label>
                    <input
                      type="number"
                      min={200}
                      max={10000}
                      className="input mono"
                      value={policyDraft.max_log_lines_per_sweep}
                      onChange={(e) =>
                        setPolicyDraft({
                          ...policyDraft,
                          max_log_lines_per_sweep: Number(e.target.value),
                        })
                      }
                    />
                  </div>
                </div>
                <div className="field-row biz-policy-field-row">
                  <div className="field">
                    <label className="field-label">
                      <span>单业务时序保留点数</span>
                      <span className="field-hint">30–2000</span>
                    </label>
                    <input
                      type="number"
                      min={30}
                      max={2000}
                      className="input mono"
                      value={policyDraft.retention_points}
                      onChange={(e) =>
                        setPolicyDraft({
                          ...policyDraft,
                          retention_points: Number(e.target.value),
                        })
                      }
                    />
                  </div>
                  <div className="field">
                    <label className="field-label">
                      <span>最大保留安全事件条数</span>
                      <span className="field-hint">100–5000</span>
                    </label>
                    <input
                      type="number"
                      min={100}
                      max={5000}
                      className="input mono"
                      value={policyDraft.max_events}
                      onChange={(e) =>
                        setPolicyDraft({
                          ...policyDraft,
                          max_events: Number(e.target.value),
                        })
                      }
                    />
                  </div>
                </div>
              </details>
            </div>

            {/* Card 2: Probing Vantage, Proxy & Anti-False-Ban Guardrails */}
            <div className="panel biz-policy-card">
              <div className="biz-policy-card-head">
                <div className="biz-policy-card-title">
                  <Radar size={15} className="accent-icon" />
                  <div>
                    <h4>外部探测视角、代理与防误封护栏</h4>
                    <p>配置异机公网核验视角、加密代理与自有 WAF / Fail2Ban 加白标识</p>
                  </div>
                </div>
              </div>

              <label
                className={`biz-switch-card ${policyDraft.active_mutation_global_enabled ? 'is-on' : ''}`}
              >
                <div className="biz-switch-copy">
                  <strong>允许按计划自动执行「主动变异探测」</strong>
                  <span>仅对单独开启该开关的业务生效，自动携带加白请求头并严格按 QPS 限速</span>
                </div>
                <span className="biz-toggle">
                  <input
                    type="checkbox"
                    checked={policyDraft.active_mutation_global_enabled}
                    onChange={(e) =>
                      setPolicyDraft({
                        ...policyDraft,
                        active_mutation_global_enabled: e.target.checked,
                      })
                    }
                  />
                  <span className="biz-toggle-track" aria-hidden="true" />
                </span>
              </label>

              <div className="field">
                <label className="field-label">
                  <span>外部探测参考节点</span>
                  <span className="field-hint">可选 · 通过异机 SSH 核验 :443 黑洞与公网端口</span>
                </label>
                <select
                  className="select"
                  value={policyDraft.probe_server_id || ''}
                  onChange={(e) =>
                    setPolicyDraft({ ...policyDraft, probe_server_id: e.target.value })
                  }
                >
                  <option value="">默认：由 ServerNeedSafe 本机直接发起公网探测</option>
                  {servers.map((s) => (
                    <option key={s.id} value={s.id}>
                      {s.name} ({s.host})
                    </option>
                  ))}
                </select>
              </div>

              <div className="field">
                <label className="field-label">
                  <span>全局 HTTP 探测代理（加密存储）</span>
                  {policyDraft.has_global_http_proxy && (
                    <span className="pill pill-teal mono" style={{ fontSize: 10.5 }}>
                      当前：{policyDraft.global_http_proxy_display}
                    </span>
                  )}
                </label>
                <input
                  className="input mono"
                  placeholder={
                    policyDraft.has_global_http_proxy
                      ? '留空保持已保存代理，输入新地址则覆盖'
                      : '例如 http://127.0.0.1:7890 或 socks5://...'
                  }
                  value={policyProxyInput}
                  onChange={(e) => {
                    setPolicyProxyInput(e.target.value);
                    if (e.target.value.trim()) setPolicyClearProxy(false);
                  }}
                />
                {policyDraft.has_global_http_proxy && (
                  <label className="field-check biz-inline-clear-check">
                    <input
                      type="checkbox"
                      checked={policyClearProxy}
                      onChange={(e) => setPolicyClearProxy(e.target.checked)}
                    />
                    <span>保存时清空已配置的全局 HTTP 代理</span>
                  </label>
                )}
              </div>

              <div className="field">
                <label className="field-label">
                  <span>主动探测自定义加白请求头</span>
                  <span className="field-hint">便于自有 WAF / Fail2Ban 识别并放行探针</span>
                </label>
                <div className="field-row">
                  <input
                    className="input mono"
                    placeholder="Header 名 (如 X-SNS-Probe)"
                    value={policyDraft.probe_allow_header_name || ''}
                    onChange={(e) =>
                      setPolicyDraft({ ...policyDraft, probe_allow_header_name: e.target.value })
                    }
                  />
                  <input
                    className="input mono"
                    type="password"
                    placeholder={
                      policyDraft.has_probe_allow_header_value ? '已加密保存，留空保持' : '可选密钥值'
                    }
                    value={policyHeaderValInput}
                    onChange={(e) => {
                      setPolicyHeaderValInput(e.target.value);
                      if (e.target.value.trim()) setPolicyClearHeaderVal(false);
                    }}
                  />
                </div>
                {policyDraft.has_probe_allow_header_value && (
                  <label className="field-check biz-inline-clear-check">
                    <input
                      type="checkbox"
                      checked={policyClearHeaderVal}
                      onChange={(e) => setPolicyClearHeaderVal(e.target.checked)}
                    />
                    <span>保存时清空已加密的加白请求头密钥</span>
                  </label>
                )}
              </div>

              <div className="biz-info-callout">
                <ShieldCheck size={15} className="accent-icon" style={{ flexShrink: 0, marginTop: 2 }} />
                <div>
                  <strong>只读优先与零误封原则</strong>
                  <p>
                    所有常规巡检均以只读方式采集；开启主动变异探测后仍自动受 QPS 限速与自定义 Header 约束，并会在宿主机 CPU 过载时自动降级。
                  </p>
                </div>
              </div>
            </div>
          </div>

          {/* Row 2: Trusted Whitelist & Alert Notification Routing (2-Column Cards) */}
          <div className="biz-policy-grid">
            {/* Card 3: Trusted IP & CDN CIDR Whitelist */}
            <div className="panel biz-policy-card">
              <div className="biz-policy-card-head">
                <div className="biz-policy-card-title">
                  <Shield size={15} className="accent-icon" />
                  <div>
                    <h4>可信 IP 与 CDN 回源白名单</h4>
                    <p>用于跳过自有运维 IP 误报，以及源站直连 / XFF 审计中的回源网段识别</p>
                  </div>
                </div>
              </div>

              <div className="field">
                <label className="field-label">
                  <span>全局可信 IP / CIDR</span>
                  <span className="field-hint">每行或逗号分隔 · 跳过攻击日志误报</span>
                </label>
                <textarea
                  className="textarea mono"
                  rows={4}
                  value={policyTrustedText}
                  onChange={(e) => setPolicyTrustedText(e.target.value)}
                  placeholder={'203.0.113.10\n10.0.0.0/8'}
                />
              </div>

              <div className="field">
                <label className="field-label">
                  <span>自定义额外 CDN 回源网段 CIDR</span>
                  <span className="field-hint">系统内置已含 Cloudflare 回源网段</span>
                </label>
                <textarea
                  className="textarea mono"
                  rows={4}
                  value={policyCDNText}
                  onChange={(e) => setPolicyCDNText(e.target.value)}
                  placeholder={'例如阿里云 ESA / 腾讯云 EdgeOne 回源网段\n173.245.48.0/20'}
                />
              </div>

              <div className="field" style={{ marginBottom: 0 }}>
                <label className="field-label">
                  <span>忽略 CC 检测的大模型推理 API 路径前缀</span>
                  <span className="field-hint">已内置 /v1、/v1beta、/v1alpha、/pg、/mj、/suno、/kling 等；每行或逗号分隔额外前缀</span>
                </label>
                <textarea
                  className="textarea mono"
                  rows={3}
                  value={policyCCIgnoreText}
                  onChange={(e) => setPolicyCCIgnoreText(e.target.value)}
                  placeholder={'/custom-llm\n/deepseek'}
                />
              </div>
            </div>

            {/* Card 4: Alert & Notification Routing */}
            <div className="panel biz-policy-card">
              <div className="biz-policy-card-head">
                <div className="biz-policy-card-title">
                  <Bell size={15} className="accent-icon" />
                  <div>
                    <h4>全量告警联动与通知推送路由</h4>
                    <p>控制业务安全事件、主机边界红线与跨层攻击链的同步和实时推送渠道</p>
                  </div>
                </div>
              </div>

              <div className="biz-toggle-list">
                <label className={`biz-switch-card compact ${policyDraft.sync_to_alert_center ? 'is-on' : ''}`}>
                  <div className="biz-switch-copy">
                    <strong>全量同步至「告警中心」</strong>
                    <span>同步业务异常、主机纵深基线与跨层攻击链，统一归口处置</span>
                  </div>
                  <span className="biz-toggle">
                    <input
                      type="checkbox"
                      checked={policyDraft.sync_to_alert_center}
                      onChange={(e) =>
                        setPolicyDraft({ ...policyDraft, sync_to_alert_center: e.target.checked })
                      }
                    />
                    <span className="biz-toggle-track" aria-hidden="true" />
                  </span>
                </label>

                <label className={`biz-switch-card compact ${policyDraft.notify_webhook ? 'is-on' : ''}`}>
                  <div className="biz-switch-copy">
                    <strong>启用 Webhook 实时推送</strong>
                    <span>新检出高危事件、攻击链或备份异常时即时推送卡片通知</span>
                  </div>
                  <span className="biz-toggle">
                    <input
                      type="checkbox"
                      checked={policyDraft.notify_webhook}
                      onChange={(e) =>
                        setPolicyDraft({ ...policyDraft, notify_webhook: e.target.checked })
                      }
                    />
                    <span className="biz-toggle-track" aria-hidden="true" />
                  </span>
                </label>

                <label className={`biz-switch-card compact ${policyDraft.reuse_monitor_webhook ? 'is-on' : ''}`}>
                  <div className="biz-switch-copy">
                    <strong>复用「状态监控」Webhook 通道</strong>
                    <span>沿用状态监控中心已配置的飞书 / 钉钉 / 企微 Webhook</span>
                  </div>
                  <span className="biz-toggle">
                    <input
                      type="checkbox"
                      checked={policyDraft.reuse_monitor_webhook}
                      onChange={(e) =>
                        setPolicyDraft({ ...policyDraft, reuse_monitor_webhook: e.target.checked })
                      }
                    />
                    <span className="biz-toggle-track" aria-hidden="true" />
                  </span>
                </label>

                <label className={`biz-switch-card compact ${policyDraft.reuse_ai_patrol_webhook ? 'is-on' : ''}`}>
                  <div className="biz-switch-copy">
                    <strong>复用「AI 巡检」加签通知通道</strong>
                    <span>复用 AI 巡检中已启用的多通道加签机器人配置</span>
                  </div>
                  <span className="biz-toggle">
                    <input
                      type="checkbox"
                      checked={policyDraft.reuse_ai_patrol_webhook}
                      onChange={(e) =>
                        setPolicyDraft({ ...policyDraft, reuse_ai_patrol_webhook: e.target.checked })
                      }
                    />
                    <span className="biz-toggle-track" aria-hidden="true" />
                  </span>
                </label>

                <label className={`biz-switch-card compact ${policyDraft.notify_qqbot ? 'is-on' : ''}`}>
                  <div className="biz-switch-copy">
                    <strong>启用 QQ 机器人通知推送</strong>
                    <span>通过 QQ 开放平台 WebSocket 长连接实时接收安全告警（免公网回调）</span>
                  </div>
                  <span className="biz-toggle">
                    <input
                      type="checkbox"
                      checked={policyDraft.notify_qqbot}
                      onChange={(e) =>
                        setPolicyDraft({ ...policyDraft, notify_qqbot: e.target.checked })
                      }
                    />
                    <span className="biz-toggle-track" aria-hidden="true" />
                  </span>
                </label>
              </div>

              {onOpenQQBotNotifications && (
                <div className="qqbot-shortcut-strip">
                  <span>需要绑定或调整 QQ 机器人 AppID / Secret 与接收对象？</span>
                  <button
                    type="button"
                    className="btn btn-xs btn-teal"
                    onClick={onOpenQQBotNotifications}
                  >
                    配置 QQ 机器人通知
                  </button>
                </div>
              )}

              <div className="field" style={{ marginTop: 12, marginBottom: 0 }}>
                <label className="field-label">
                  <span>独立业务告警 Webhook URL（可选，加密存储）</span>
                  {policyDraft.has_custom_webhook && (
                    <span className="pill pill-teal mono" style={{ fontSize: 10.5 }}>
                      已配置：{policyDraft.custom_webhook_display}
                    </span>
                  )}
                </label>
                <div className="biz-webhook-row" style={{ marginTop: 0 }}>
                  <input
                    className="input mono"
                    placeholder={
                      policyDraft.has_custom_webhook
                        ? '留空保持已保存地址，输入新 URL 则覆盖'
                        : 'https://open.feishu.cn/open-apis/bot/v2/hook/...'
                    }
                    value={policyWebhookInput}
                    onChange={(e) => {
                      setPolicyWebhookInput(e.target.value);
                      if (e.target.value.trim()) setPolicyClearWebhook(false);
                    }}
                  />
                  <button
                    type="button"
                    className="btn btn-sm"
                    onClick={handleTestWebhook}
                    disabled={testingWebhook}
                  >
                    <Bell size={13} /> {testingWebhook ? '发送中…' : '测试推送'}
                  </button>
                </div>
                {policyDraft.has_custom_webhook && (
                  <label className="field-check biz-inline-clear-check">
                    <input
                      type="checkbox"
                      checked={policyClearWebhook}
                      onChange={(e) => setPolicyClearWebhook(e.target.checked)}
                    />
                    <span>保存时清空已配置的独立 Webhook URL</span>
                  </label>
                )}
              </div>
            </div>
          </div>

          {/* Row 3: External Certificate Transparency (CT) Log Monitoring */}
          <div className="panel biz-policy-card">
            <div className="biz-policy-card-head">
              <div className="biz-policy-card-title">
                <Globe size={15} className="accent-icon" />
                <div>
                  <div className="biz-tag-row">
                    <h4>外部证书透明度（CT）日志监控（可选低频）</h4>
                    <span
                      className={`pill ${policyDraft.ct_monitor_enabled ? 'pill-green' : 'pill-muted'}`}
                    >
                      {policyDraft.ct_monitor_enabled ? '已开启' : '默认关闭'}
                    </span>
                    {overview?.runtime?.last_ct_scan_at && (
                      <span className="muted-inline mono" style={{ fontSize: 11.5 }}>
                        最近扫描：{formatDateTime(overview.runtime.last_ct_scan_at)}
                      </span>
                    )}
                  </div>
                  <p>
                    开启后将复用全局 HTTP 代理低频查询公开 CT 日志（crt.sh），自动发现已登记主域名下未纳管的影子子域名与近 7 天异常新签发证书
                  </p>
                </div>
              </div>
              <button
                type="button"
                className="btn btn-sm"
                disabled={scanningCT}
                onClick={() => void handleRunCTScan()}
              >
                <RefreshCw size={13} className={scanningCT ? 'spin' : ''} />
                {scanningCT ? '扫描 CT 日志中…' : '立即扫描 CT 日志'}
              </button>
            </div>

            <div className="biz-ct-grid">
              <div className="biz-ct-left">
                <label
                  className={`biz-switch-card ${policyDraft.ct_monitor_enabled ? 'is-on' : ''}`}
                >
                  <div className="biz-switch-copy">
                    <strong>启用外部 CT 日志低频影子子域名巡检</strong>
                    <span>按周期核对公开签发记录，识别未纳管的历史测试站或异常证书</span>
                  </div>
                  <span className="biz-toggle">
                    <input
                      type="checkbox"
                      checked={Boolean(policyDraft.ct_monitor_enabled)}
                      onChange={(e) =>
                        setPolicyDraft({ ...policyDraft, ct_monitor_enabled: e.target.checked })
                      }
                    />
                    <span className="biz-toggle-track" aria-hidden="true" />
                  </span>
                </label>

                <div className="field" style={{ marginBottom: 0 }}>
                  <label className="field-label">
                    <span>CT 扫描周期 (小时)</span>
                    <span className="field-hint">6–168h · 默认 24h</span>
                  </label>
                  <input
                    type="number"
                    className="input mono"
                    min={6}
                    max={168}
                    value={policyDraft.ct_interval_hours ? policyDraft.ct_interval_hours : ''}
                    placeholder="24"
                    onChange={(e) =>
                      setPolicyDraft({
                        ...policyDraft,
                        ct_interval_hours: e.target.value === '' ? 0 : Number(e.target.value),
                      })
                    }
                  />
                  <div className="biz-preset-row">
                    {[6, 12, 24, 72].map((hr) => (
                      <button
                        key={hr}
                        type="button"
                        className={`group-pill biz-preset-pill ${(policyDraft.ct_interval_hours || 24) === hr ? 'active' : ''}`}
                        onClick={() => setPolicyDraft({ ...policyDraft, ct_interval_hours: hr })}
                      >
                        {hr}h
                      </button>
                    ))}
                  </div>
                </div>
              </div>

              <div className="field" style={{ marginBottom: 0 }}>
                <label className="field-label">
                  <span>合法子域名白名单</span>
                  <span className="field-hint">每行或逗号分隔 · 支持 *.cdn.example.com 通配符</span>
                </label>
                <textarea
                  className="textarea mono"
                  rows={5}
                  value={policyCTAllowedText}
                  onChange={(e) => setPolicyCTAllowedText(e.target.value)}
                  placeholder={'mail.example.com\n*.static.example.com'}
                />
              </div>
            </div>

            {overview?.ct_snapshots && overview.ct_snapshots.length > 0 && (
              <div className="table-scroll" style={{ marginTop: 14 }}>
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>主域名 (Apex)</th>
                      <th>扫描时间</th>
                      <th>证书数</th>
                      <th>未登记影子子域名</th>
                      <th>近 7 天新签发</th>
                    </tr>
                  </thead>
                  <tbody>
                    {overview.ct_snapshots.map((ct: CTDomainSnapshot) => (
                      <tr key={ct.apex_domain}>
                        <td className="mono">
                          <strong>{ct.apex_domain}</strong>
                        </td>
                        <td className="mono">{formatDateTime(ct.checked_at)}</td>
                        <td className="mono">{ct.total_certs_seen}</td>
                        <td>
                          {ct.error ? (
                            <span className="text-danger">{ct.error}</span>
                          ) : ct.shadow_subdomains && ct.shadow_subdomains.length > 0 ? (
                            <div className="biz-tag-row">
                              {ct.shadow_subdomains.slice(0, 8).map((sub) => (
                                <span key={sub} className="pill pill-danger mono" style={{ fontSize: 11 }}>
                                  {sub}
                                </span>
                              ))}
                              {ct.shadow_subdomains.length > 8 && (
                                <span className="pill pill-muted">
                                  +{ct.shadow_subdomains.length - 8}
                                </span>
                              )}
                            </div>
                          ) : (
                            <span className="pill pill-green">无影子子域名</span>
                          )}
                        </td>
                        <td className="mono">{ct.recent_certs?.length || 0} 张</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>

          {/* Row 4: Unified Rules Matrix */}
          <div className="panel biz-policy-card">
            <div className="biz-policy-card-head">
              <div className="biz-policy-card-title">
                <ShieldCheck size={15} className="accent-icon" />
                <div>
                  <div className="biz-tag-row">
                    <h4>统一纵深巡检规则矩阵</h4>
                    <span className="pill pill-teal tabular">
                      已启用 {enabledRulesCount} / {policyDraft.rules.length} 项
                    </span>
                  </div>
                  <p>按安全维度按需启停单条规则，并对数值型阈值精细微调预警与严重水位</p>
                </div>
              </div>
              <div className="biz-rule-head-actions">
                <div className="na-search-wrap biz-rule-search">
                  <Search size={14} />
                  <input
                    className="input biz-search-input"
                    placeholder="搜索规则名称或说明…"
                    value={policyRuleSearch}
                    onChange={(e) => setPolicyRuleSearch(e.target.value)}
                  />
                </div>
                <button
                  type="button"
                  className="btn btn-primary btn-sm"
                  onClick={handleSavePolicy}
                  disabled={savingPolicy}
                >
                  <Save size={13.5} /> {savingPolicy ? '保存中…' : '保存全部策略'}
                </button>
              </div>
            </div>

            <div className="group-pills biz-rule-cat-pills">
              {Object.entries(RULE_CATEGORY_LABELS).map(([k, lbl]) => {
                const cnt =
                  k === 'all'
                    ? policyDraft.rules.length
                    : policyDraft.rules.filter((r) => r.category === k).length;
                if (k !== 'all' && cnt === 0) return null;
                return (
                  <button
                    key={k}
                    type="button"
                    className={`group-pill ${policyRuleCat === k ? 'active' : ''}`}
                    onClick={() => setPolicyRuleCat(k)}
                  >
                    {lbl} ({cnt})
                  </button>
                );
              })}
            </div>

            {filteredPolicyRules.length === 0 ? (
              <div className="empty-inline" style={{ marginTop: 10 }}>
                当前分类或关键词下无匹配规则
              </div>
            ) : (
              <div className="table-scroll" style={{ marginTop: 10 }}>
                <table className="data-table biz-policy-table">
                  <thead>
                    <tr>
                      <th style={{ width: 64 }}>启用</th>
                      <th>规则名称与监控说明</th>
                      <th style={{ width: 165 }}>预警阈值 (Warning)</th>
                      <th style={{ width: 165 }}>严重阈值 (Critical)</th>
                    </tr>
                  </thead>
                  <tbody>
                    {filteredPolicyRules.map((rule: BusinessRule) => (
                      <tr key={rule.kind} className={!rule.enabled ? 'biz-rule-disabled' : ''}>
                        <td data-label="启用状态">
                          <label className="biz-toggle small">
                            <input
                              type="checkbox"
                              checked={rule.enabled}
                              aria-label={`启用规则 ${rule.name}`}
                              onChange={(e) => {
                                const nextRules = policyDraft.rules.map((x) =>
                                  x.kind === rule.kind ? { ...x, enabled: e.target.checked } : x
                                );
                                setPolicyDraft({ ...policyDraft, rules: nextRules });
                              }}
                            />
                            <span className="biz-toggle-track" aria-hidden="true" />
                          </label>
                        </td>
                        <td data-label="巡检规则" className="biz-policy-rule-cell">
                          <div className="biz-tag-row">
                            <strong className="biz-rule-name">{rule.name}</strong>
                            <span className="pill pill-muted" style={{ fontSize: 10.5 }}>
                              {RULE_CATEGORY_LABELS[rule.category] || rule.category}
                            </span>
                            {rule.lower_is_worse && (
                              <span className="pill pill-amber" style={{ fontSize: 10.5 }}>
                                低于阈值触发 (≤)
                              </span>
                            )}
                          </div>
                          <div className="muted-inline biz-rule-desc">{rule.description}</div>
                        </td>
                        <td data-label="预警阈值 (Warning)">
                          {rule.state_based ? (
                            <span className="pill pill-muted">状态触发</span>
                          ) : (
                            <div className="biz-threshold-wrap">
                              <span className="biz-threshold-op">
                                {rule.lower_is_worse ? '≤' : '≥'}
                              </span>
                              <input
                                type="number"
                                step="any"
                                min={0}
                                className="input mono biz-rule-input"
                                value={rule.warning_threshold}
                                onChange={(e) => {
                                  const v = Number(e.target.value);
                                  const nextRules = policyDraft.rules.map((x) =>
                                    x.kind === rule.kind ? { ...x, warning_threshold: v } : x
                                  );
                                  setPolicyDraft({ ...policyDraft, rules: nextRules });
                                }}
                              />
                              {rule.unit && <span className="biz-threshold-unit">{rule.unit}</span>}
                            </div>
                          )}
                        </td>
                        <td data-label="严重阈值 (Critical)">
                          {rule.state_based ? (
                            <span className="pill pill-muted">异常即告警</span>
                          ) : (
                            <div className="biz-threshold-wrap">
                              <span className="biz-threshold-op">
                                {rule.lower_is_worse ? '≤' : '≥'}
                              </span>
                              <input
                                type="number"
                                step="any"
                                min={0}
                                className="input mono biz-rule-input"
                                value={rule.critical_threshold}
                                onChange={(e) => {
                                  const v = Number(e.target.value);
                                  const nextRules = policyDraft.rules.map((x) =>
                                    x.kind === rule.kind ? { ...x, critical_threshold: v } : x
                                  );
                                  setPolicyDraft({ ...policyDraft, rules: nextRules });
                                }}
                              />
                              {rule.unit && <span className="biz-threshold-unit">{rule.unit}</span>}
                            </div>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </div>
      )}
      </div>

      {/* ================================================================
          MODAL: CREATE / EDIT BUSINESS ASSET (7-TEMPLATE AWARE)
      ================================================================ */}
      {modalOpen && (
        <div
          className="modal-overlay"
          role="dialog"
          aria-modal="true"
          onClick={() => setModalOpen(false)}
        >
          <div className="na-modal" id="biz-asset-modal" onClick={(e) => e.stopPropagation()}>
            <div className="modal-header">
              <div>
                <h3 className="modal-title">{form.id ? '编辑业务资产' : '纳管新业务资产'}</h3>
                <p className="modal-subtitle">{KIND_META[form.kind]?.desc}</p>
              </div>
              <button
                type="button"
                className="btn btn-ghost btn-sm btn-icon"
                aria-label="关闭弹窗"
                onClick={() => setModalOpen(false)}
              >
                <X size={16} />
              </button>
            </div>
            <form className="biz-modal-form" onSubmit={handleSaveAsset}>
              <div className="na-modal-body">
                {/* 7 Business Template Picker */}
                <div className="biz-template-grid">
                  {(Object.keys(KIND_META) as BusinessKind[]).map((k) => (
                    <button
                      key={k}
                      type="button"
                      className={`biz-template-btn ${form.kind === k ? 'active' : ''}`}
                      onClick={() =>
                        setForm((prev) => {
                          const nextPort = k === 'newapi' ? prev.container_port || 3000 : prev.container_port;
                          const matchedCand =
                            k === 'newapi' && !prev.id
                              ? (overview?.discoveries || []).find(
                                  (d) => d.kind === 'newapi' && d.server_id === prev.server_id
                                )
                              : undefined;
                          const effPort = matchedCand?.detected_port || nextPort;
                          return {
                            ...prev,
                            kind: k,
                            sensitivity_group: KIND_META[k].defaultGroup,
                            health_path: k === 'newapi' ? '/api/status' : prev.health_path || '/',
                            container_port: effPort,
                            container_name: prev.container_name || matchedCand?.container_name || '',
                            site_url: prev.site_url || matchedCand?.inferred_site_url || '',
                            domains_text:
                              prev.domains_text || (matchedCand?.domains || []).join(', '),
                            loopback_url:
                              prev.loopback_url ||
                              matchedCand?.inferred_loopback_url ||
                              (k === 'newapi' ? buildDefaultNewAPILoopbackURL(effPort) : ''),
                            reverse_proxy_type:
                              prev.reverse_proxy_type === 'auto' && matchedCand?.inferred_proxy
                                ? matchedCand.inferred_proxy
                                : prev.reverse_proxy_type,
                            access_log_path: prev.access_log_path || matchedCand?.inferred_log_path || '',
                            proxy_config_path:
                              prev.proxy_config_path || matchedCand?.inferred_config_path || '',
                            tunnel_tech: k === 'tunnel_mesh' ? prev.tunnel_tech || 'frp' : prev.tunnel_tech,
                          };
                        })
                      }
                    >
                      <strong>{KIND_META[k].shortLabel}</strong>
                    </button>
                  ))}
                </div>

                <div className="na-form-grid" style={{ marginTop: 14 }}>
                  <div className="field">
                    <label className="field-label">
                      <span>业务名称 *</span>
                    </label>
                    <input
                      className="input"
                      required
                      value={form.name}
                      onChange={(e) => setForm({ ...form, name: e.target.value })}
                      placeholder="例如：生产 API 网关 / 个人博客 / 家庭 FRP 穿透"
                    />
                  </div>
                  <div className="field">
                    <label className="field-label">
                      <span>敏感度隔离分组</span>
                      <span className="field-hint">用于 SAN 与 SSRF 矩阵</span>
                    </label>
                    <select
                      className="select"
                      value={form.sensitivity_group}
                      onChange={(e) =>
                        setForm({ ...form, sensitivity_group: e.target.value as BusinessSensitivityGroup })
                      }
                    >
                      {(Object.keys(SENSITIVITY_LABELS) as BusinessSensitivityGroup[]).map((g) => (
                        <option key={g} value={g}>
                          {SENSITIVITY_LABELS[g]}
                        </option>
                      ))}
                    </select>
                  </div>
                  <div className="field">
                    <label className="field-label">
                      <span>主绑定服务器 {form.kind === 'newapi' ? '*' : '(可选)'}</span>
                    </label>
                    <select
                      className="select"
                      value={form.server_id}
                      onChange={(e) => {
                        const nextSrvId = e.target.value;
                        setForm((prev) => {
                          const matchedCand =
                            prev.kind === 'newapi' && !prev.id
                              ? (overview?.discoveries || []).find(
                                  (d) => d.kind === 'newapi' && d.server_id === nextSrvId
                                )
                              : undefined;
                          if (!matchedCand) {
                            return { ...prev, server_id: nextSrvId };
                          }
                          const effPort = matchedCand.detected_port || prev.container_port || 3000;
                          const isDefaultLoop =
                            !prev.loopback_url ||
                            /^http:\/\/127\.0\.0\.1:\d+(\/api\/status)?\/?$/i.test(prev.loopback_url.trim());
                          return {
                            ...prev,
                            server_id: nextSrvId,
                            name: prev.name || matchedCand.name || '',
                            container_name: prev.container_name || matchedCand.container_name || '',
                            container_port: effPort,
                            site_url: prev.site_url || matchedCand.inferred_site_url || '',
                            domains_text:
                              prev.domains_text || (matchedCand.domains || []).join(', '),
                            loopback_url:
                              isDefaultLoop && matchedCand.inferred_loopback_url
                                ? matchedCand.inferred_loopback_url
                                : prev.loopback_url || buildDefaultNewAPILoopbackURL(effPort),
                            reverse_proxy_type:
                              prev.reverse_proxy_type === 'auto' && matchedCand.inferred_proxy
                                ? matchedCand.inferred_proxy
                                : prev.reverse_proxy_type,
                            access_log_path: prev.access_log_path || matchedCand.inferred_log_path || '',
                            proxy_config_path:
                              prev.proxy_config_path || matchedCand.inferred_config_path || '',
                          };
                        });
                      }}
                    >
                      <option value="">不绑定特定主机（纯外部/退役资产）</option>
                      {servers.map((s) => (
                        <option key={s.id} value={s.id}>
                          {s.name} ({s.host})
                        </option>
                      ))}
                    </select>
                  </div>
                  <div className="field">
                    <label className="field-label">
                      <span>关联域名</span>
                      <span className="field-hint">逗号分隔 · SAN / 源站对账</span>
                    </label>
                    <input
                      className="input mono"
                      value={form.domains_text}
                      onChange={(e) => setForm({ ...form, domains_text: e.target.value })}
                      placeholder="api.example.com, gateway.example.com"
                    />
                  </div>
                </div>

                {/* Web / NewAPI / Private Admin / CMS fields */}
                {form.kind !== 'tunnel_mesh' && form.kind !== 'data_internal' && form.kind !== 'retired' && (
                  <>
                    <div
                      className="na-form-section-title"
                      style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8 }}
                    >
                      <span>对外站点、CDN 与网关审计配置</span>
                      {form.server_id && (
                        <button
                          type="button"
                          className="btn btn-secondary btn-xs"
                          disabled={redetectingAsset}
                          onClick={() => void handleRedetectAsset()}
                          title="实时只读扫描该主机的反代 vhost 配置与容器 /api/status，按来源展示候选域名供一键核对填入"
                        >
                          {redetectingAsset ? (
                            <Loader2 size={12} className="spin" />
                          ) : (
                            <Sparkles size={12} />
                          )}
                          {redetectingAsset ? '正在识别本机域名…' : '重新自动识别域名'}
                        </button>
                      )}
                    </div>
                    {redetectError && (
                      <div
                        className="panel text-danger"
                        style={{
                          marginBottom: 10,
                          padding: '8px 10px',
                          fontSize: 12,
                          borderColor: 'var(--danger-border)',
                          background: 'var(--danger-soft)',
                        }}
                      >
                        {redetectError}
                      </div>
                    )}
                    {redetectResult && (
                      <div
                        className="panel"
                        style={{
                          marginBottom: 12,
                          padding: '10px 12px',
                          fontSize: 12,
                          borderColor: 'var(--border)',
                        }}
                      >
                        <div
                          style={{
                            display: 'flex',
                            alignItems: 'center',
                            justifyContent: 'space-between',
                            gap: 8,
                            marginBottom: 6,
                          }}
                        >
                          <strong>
                            本机实时识别结果（{redetectResult.server_name}
                            {redetectResult.container_name ? ` · ${redetectResult.container_name}` : ''}）
                          </strong>
                          <button
                            type="button"
                            className="btn btn-ghost btn-xs"
                            onClick={() => setRedetectResult(null)}
                          >
                            收起
                          </button>
                        </div>
                        {redetectResult.loopback_url && (
                          <div className="muted-inline mono" style={{ fontSize: 11.5, marginBottom: 6 }}>
                            回环探活：{redetectResult.loopback_url}
                            {redetectResult.api_status_version ? ` · ${redetectResult.api_status_version}` : ''}
                            {redetectResult.server_address ? ` · server_address=${redetectResult.server_address}` : ''}
                          </div>
                        )}
                        {redetectResult.site_candidates.length === 0 ? (
                          <div className="muted-inline">
                            未扫描到反代 vhost 或公网 server_address，请手动填写对外站点 URL。
                          </div>
                        ) : (
                          <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
                            {redetectResult.site_candidates.map((cand, idx) => (
                              <div
                                key={`${cand.source}-${cand.site_url}-${idx}`}
                                style={{
                                  display: 'flex',
                                  alignItems: 'center',
                                  justifyContent: 'space-between',
                                  gap: 8,
                                  padding: '6px 8px',
                                  borderRadius: 6,
                                  border: '1px solid var(--border)',
                                  background: cand.recommended
                                    ? 'rgba(20, 184, 166, 0.08)'
                                    : 'transparent',
                                }}
                              >
                                <div style={{ minWidth: 0, flex: 1 }}>
                                  <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
                                    <span className="mono" style={{ fontWeight: 600 }}>
                                      {cand.site_url}
                                    </span>
                                    <span
                                      className={`pill ${
                                        cand.recommended
                                          ? 'pill-teal'
                                          : cand.source === 'vhost_matched'
                                          ? 'pill-green'
                                          : cand.source === 'api_status'
                                          ? 'pill-amber'
                                          : 'pill-muted'
                                      }`}
                                      style={{ fontSize: 10.5 }}
                                    >
                                      {cand.recommended
                                        ? cand.source === 'api_status'
                                          ? '推荐 · /api/status'
                                          : '推荐 · 本机反代'
                                        : cand.source === 'vhost_matched'
                                        ? '本机反代'
                                        : cand.source === 'api_status'
                                        ? '/api/status'
                                        : '同机其他反代'}
                                    </span>
                                  </div>
                                  <div className="muted-inline" style={{ fontSize: 11, marginTop: 2 }}>
                                    {cand.source_label}
                                    {cand.upstream_targets?.length
                                      ? ` · upstream: ${cand.upstream_targets.join(', ')}`
                                      : ''}
                                  </div>
                                </div>
                                <button
                                  type="button"
                                  className={`btn btn-xs ${cand.recommended ? 'btn-primary' : 'btn-secondary'}`}
                                  onClick={() => applyRedetectSiteCandidate(cand, redetectResult)}
                                >
                                  选用此域名
                                </button>
                              </div>
                            ))}
                          </div>
                        )}
                      </div>
                    )}
                    <div className="na-form-grid">
                      <div className="field">
                        <label className="field-label">
                          <span>对外站点 URL</span>
                        </label>
                        <input
                          className="input mono"
                          value={form.site_url}
                          onChange={(e) => setForm({ ...form, site_url: e.target.value })}
                          placeholder="https://api.example.com"
                        />
                      </div>
                      <div className="field">
                        <label className="field-label">
                          <span>健康探活路径</span>
                        </label>
                        <input
                          className="input mono"
                          value={form.health_path}
                          onChange={(e) => setForm({ ...form, health_path: e.target.value })}
                          placeholder={form.kind === 'newapi' ? '/api/status' : '/'}
                        />
                      </div>
                      <div className="field">
                        <label className="field-label">
                          <span>同机本地回环 URL</span>
                          <span className="field-hint">
                            {form.kind === 'newapi'
                              ? '自动补齐 /api/status · 留空将自动回填'
                              : '双视角故障域定位'}
                          </span>
                        </label>
                        <input
                          className="input mono"
                          value={form.loopback_url}
                          onChange={(e) => setForm({ ...form, loopback_url: e.target.value })}
                          placeholder="http://127.0.0.1:3000/api/status"
                        />
                      </div>
                      <div className="field">
                        <label className="field-label">
                          <span>反向代理类型</span>
                        </label>
                        <select
                          className="select"
                          value={form.reverse_proxy_type}
                          onChange={(e) => setForm({ ...form, reverse_proxy_type: e.target.value })}
                        >
                          <option value="auto">自动探测</option>
                          <option value="nginx">Nginx</option>
                          <option value="bt">宝塔 Nginx</option>
                          <option value="1panel">1Panel / OpenResty</option>
                          <option value="caddy">Caddy</option>
                          <option value="traefik">Traefik</option>
                          <option value="none">无反代</option>
                        </select>
                      </div>
                      <div className="field">
                        <label className="field-label">
                          <span>反代访问日志路径</span>
                          <span className="field-hint">可选 · 留空自动推断</span>
                        </label>
                        <input
                          className="input mono"
                          value={form.access_log_path}
                          onChange={(e) => setForm({ ...form, access_log_path: e.target.value })}
                          placeholder="/var/log/nginx/access.log"
                        />
                      </div>
                      <div className="field">
                        <label className="field-label">
                          <span>反代配置文件路径</span>
                          <span className="field-hint">留空自动读 nginx -T</span>
                        </label>
                        <input
                          className="input mono"
                          value={form.proxy_config_path}
                          onChange={(e) => setForm({ ...form, proxy_config_path: e.target.value })}
                          placeholder="/etc/nginx/sites-enabled/site.conf"
                        />
                      </div>
                      <div className="field" style={{ gridColumn: '1 / -1' }}>
                        <label className="field-label">
                          <span>受保护敏感路由</span>
                          <span className="field-hint">逗号分隔 · 用于主动变异绕过测试</span>
                        </label>
                        <input
                          className="input mono"
                          value={form.protected_paths_text}
                          onChange={(e) => setForm({ ...form, protected_paths_text: e.target.value })}
                          placeholder="/api/auth/login, /admin"
                        />
                      </div>
                      {form.kind === 'web_api' && (
                        <div className="field" style={{ gridColumn: '1 / -1' }}>
                          <label className="field-label">
                            <span>忽略 CC 的推理 API 路径前缀（可选）</span>
                            <span className="field-hint">
                              逗号分隔 · 已内置 /v1、/v1beta、/v1alpha 等大模型推理路径
                            </span>
                          </label>
                          <input
                            className="input mono"
                            value={form.cc_ignore_paths_text}
                            onChange={(e) => setForm({ ...form, cc_ignore_paths_text: e.target.value })}
                            placeholder="/custom-llm, /deepseek"
                          />
                        </div>
                      )}
                    </div>
                    <div className="na-check-list" style={{ marginTop: 12 }}>
                      <label className="biz-modal-check-row">
                        <input
                          type="checkbox"
                          checked={form.behind_cdn}
                          onChange={(e) => setForm(applyBehindCDNToggle(form, e.target.checked))}
                        />
                        <span>已接入 CDN / WAF（启用源站 IP 携带 Host 头直连绕过检测）</span>
                      </label>
                      <label className="biz-modal-check-row">
                        <input
                          type="checkbox"
                          checked={form.active_mutation_probe}
                          onChange={(e) => setForm({ ...form, active_mutation_probe: e.target.checked })}
                        />
                        <span>允许对该业务执行主动无害变异探测（大小写 / 双斜杠 / 编码 / XFF / .git/.env）</span>
                      </label>
                      <label className="biz-modal-check-row">
                        <input
                          type="checkbox"
                          checked={form.check_homepage}
                          onChange={(e) => setForm({ ...form, check_homepage: e.target.checked })}
                        />
                        <span>同时拨测站点首页根路径（/）可用性</span>
                      </label>
                      <label className="biz-modal-check-row">
                        <input
                          type="checkbox"
                          checked={form.skip_tls_verify}
                          onChange={(e) => setForm({ ...form, skip_tls_verify: e.target.checked })}
                        />
                        <span>跳过自签 TLS 证书链校验（仅内网自签场景勾选）</span>
                      </label>
                    </div>
                    {form.behind_cdn && (
                      <div className="na-form-grid" style={{ marginTop: 12 }}>
                        <div className="field">
                          <label className="field-label">
                            <span>源站真实 IP</span>
                            <span className="field-hint">留空自动使用主绑定服务器 IP</span>
                          </label>
                          <input
                            className="input mono"
                            value={form.origin_ip}
                            onChange={(e) => setForm({ ...form, origin_ip: e.target.value })}
                            placeholder="203.0.113.10"
                          />
                        </div>
                        <div className="field">
                          <label className="field-label">
                            <span>CDN / WAF 提供商</span>
                          </label>
                          <select
                            className="select"
                            value={form.cdn_provider}
                            onChange={(e) => setForm({ ...form, cdn_provider: e.target.value })}
                          >
                            <option value="auto">自动 / 其他</option>
                            <option value="cloudflare">Cloudflare</option>
                            <option value="aliyun">阿里云 CDN / ESA</option>
                            <option value="tencent">腾讯云 EdgeOne / CDN</option>
                            <option value="custom">自定义反代 / WAF</option>
                          </select>
                        </div>
                      </div>
                    )}
                  </>
                )}

                {/* NewAPI Specialist Section */}
                {form.kind === 'newapi' && (
                  <>
                    <div className="na-form-section-title">NewAPI 容器与可选业务层观测</div>
                    <div className="na-form-grid">
                      <div className="field">
                        <label className="field-label">
                          <span>Docker 容器名 *</span>
                        </label>
                        <input
                          className="input mono"
                          required
                          value={form.container_name}
                          onChange={(e) => setForm({ ...form, container_name: e.target.value })}
                          placeholder="new-api"
                        />
                      </div>
                      <div className="field">
                        <label className="field-label">
                          <span>宿主机映射 / 容器端口</span>
                        </label>
                        <input
                          type="number"
                          className="input mono"
                          value={form.container_port}
                          onChange={(e) => {
                            const nextPort = Number(e.target.value);
                            setForm((prev) => {
                              const syncLoop =
                                nextPort > 0 &&
                                nextPort <= 65535 &&
                                (!prev.loopback_url.trim() ||
                                  /^http:\/\/127\.0\.0\.1:\d+(\/api\/status)?\/?$/i.test(
                                    prev.loopback_url.trim()
                                  ));
                              return {
                                ...prev,
                                container_port: nextPort,
                                loopback_url: syncLoop
                                  ? buildDefaultNewAPILoopbackURL(nextPort)
                                  : prev.loopback_url,
                              };
                            });
                          }}
                        />
                      </div>
                      <div className="field">
                        <label className="field-label">
                          <span>可选管理员 Token</span>
                          <span className="field-hint">加密存储 · 额度/渠道观测</span>
                        </label>
                        <input
                          className="input mono"
                          type="password"
                          value={form.admin_token}
                          onChange={(e) =>
                            setForm({
                              ...form,
                              admin_token: e.target.value,
                              clear_admin_token: e.target.value.trim() ? false : form.clear_admin_token,
                            })
                          }
                          placeholder={form.has_admin_token ? '已加密保存，留空保持' : '可选'}
                        />
                        {form.has_admin_token && (
                          <label className="field-check biz-inline-clear-check">
                            <input
                              type="checkbox"
                              checked={form.clear_admin_token}
                              onChange={(e) => setForm({ ...form, clear_admin_token: e.target.checked })}
                            />
                            <span>清空已保存的管理员 Token</span>
                          </label>
                        )}
                      </div>
                      <div className="field">
                        <label className="field-label">
                          <span>New-Api-User ID</span>
                        </label>
                        <input
                          type="number"
                          className="input mono"
                          value={form.admin_user_id}
                          onChange={(e) => setForm({ ...form, admin_user_id: Number(e.target.value) })}
                        />
                      </div>
                      <div className="field" style={{ gridColumn: '1 / -1' }}>
                        <label className="field-label">
                          <span>自定义忽略 CC 的推理 API 路径前缀（可选）</span>
                          <span className="field-hint">
                            逗号分隔 · 已内置 /v1、/v1beta、/v1alpha、/pg、/mj、/suno、/kling 等
                          </span>
                        </label>
                        <input
                          className="input mono"
                          value={form.cc_ignore_paths_text}
                          onChange={(e) => setForm({ ...form, cc_ignore_paths_text: e.target.value })}
                          placeholder="/custom-llm, /deepseek"
                        />
                      </div>
                    </div>
                  </>
                )}

                {/* Private Admin Hardening Controls */}
                {form.kind === 'private_admin' && (
                  <>
                    <div className="na-form-section-title">私有管理面已部署纵深控制声明</div>
                    <div className="biz-check-grid">
                      {AUTH_HARDENING_OPTIONS.map((opt) => (
                        <label key={opt.key} className="biz-modal-check-row">
                          <input
                            type="checkbox"
                            checked={form.auth_hardening.includes(opt.key)}
                            onChange={(e) => {
                              const next = e.target.checked
                                ? [...form.auth_hardening, opt.key]
                                : form.auth_hardening.filter((x) => x !== opt.key);
                              setForm({ ...form, auth_hardening: next });
                            }}
                          />
                          <span>{opt.label}</span>
                        </label>
                      ))}
                    </div>
                  </>
                )}

                {/* CMS Fields */}
                {form.kind === 'cms_edge' && (
                  <>
                    <div className="na-form-section-title">CMS / 边缘站目录配置</div>
                    <div className="na-form-grid">
                      <div className="field">
                        <label className="field-label">
                          <span>Web 根目录</span>
                          <span className="field-hint">插件盘点 / 残留 / 脚本 IOC</span>
                        </label>
                        <input
                          className="input mono"
                          value={form.web_root}
                          onChange={(e) => setForm({ ...form, web_root: e.target.value })}
                          placeholder="/www/wwwroot/blog.example.com"
                        />
                      </div>
                      <div className="field">
                        <label className="field-label">
                          <span>CMS 类型</span>
                        </label>
                        <select
                          className="select"
                          value={form.cms_type}
                          onChange={(e) => setForm({ ...form, cms_type: e.target.value })}
                        >
                          <option value="auto">自动识别</option>
                          <option value="wordpress">WordPress</option>
                          <option value="typecho">Typecho</option>
                          <option value="halo">Halo</option>
                          <option value="generic">通用静态/动态站点</option>
                        </select>
                      </div>
                    </div>
                  </>
                )}

                {/* Tunnel / Mesh Cross-Node Fields */}
                {form.kind === 'tunnel_mesh' && (
                  <>
                    <div className="na-form-section-title">内网穿透 / 虚拟组网跨端联查配置</div>
                    <div className="na-form-grid">
                      <div className="field">
                        <label className="field-label">
                          <span>穿透/组网技术</span>
                        </label>
                        <select
                          className="select"
                          value={form.tunnel_tech}
                          onChange={(e) => setForm({ ...form, tunnel_tech: e.target.value })}
                        >
                          <option value="frp">FRP (frps / frpc)</option>
                          <option value="tailscale">Tailscale</option>
                          <option value="wireguard">WireGuard</option>
                          <option value="cloudflared">Cloudflare Tunnel</option>
                        </select>
                      </div>
                      <div className="field">
                        <label className="field-label">
                          <span>FRP 预期控制端口</span>
                        </label>
                        <input
                          type="number"
                          className="input mono"
                          value={form.tunnel_control_port}
                          onChange={(e) => setForm({ ...form, tunnel_control_port: Number(e.target.value) })}
                        />
                      </div>
                      <div className="field">
                        <label className="field-label">
                          <span>服务端配置文件路径</span>
                          <span className="field-hint">可选 · 留空自动探测</span>
                        </label>
                        <input
                          className="input mono"
                          value={form.tunnel_config_path}
                          onChange={(e) => setForm({ ...form, tunnel_config_path: e.target.value })}
                          placeholder="/etc/frp/frps.toml"
                        />
                      </div>
                      <div className="field">
                        <label className="field-label">
                          <span>对端客户端配置路径</span>
                          <span className="field-hint">兼容 OpenWrt</span>
                        </label>
                        <input
                          className="input mono"
                          value={form.tunnel_client_config_path}
                          onChange={(e) => setForm({ ...form, tunnel_client_config_path: e.target.value })}
                          placeholder="/etc/frp/frpc.toml"
                        />
                      </div>
                    </div>
                    <div className="field" style={{ marginTop: 12, marginBottom: 0 }}>
                      <label className="field-label">
                        <span>关联对端客户端节点</span>
                        <span className="field-hint">跨端核查加密与僵尸死代理</span>
                      </label>
                      {servers.filter((s) => s.id !== form.server_id).length === 0 ? (
                        <div className="empty-inline">暂无其他受管主机可关联为对端节点</div>
                      ) : (
                        <div className="biz-check-grid">
                          {servers
                            .filter((s) => s.id !== form.server_id)
                            .map((s) => (
                              <label key={s.id} className="biz-modal-check-row">
                                <input
                                  type="checkbox"
                                  checked={form.peer_server_ids.includes(s.id)}
                                  onChange={(e) => {
                                    const next = e.target.checked
                                      ? [...form.peer_server_ids, s.id]
                                      : form.peer_server_ids.filter((id) => id !== s.id);
                                    setForm({ ...form, peer_server_ids: next });
                                  }}
                                />
                                <span>
                                  {s.name} ({s.host})
                                </span>
                              </label>
                            ))}
                        </div>
                      )}
                    </div>
                  </>
                )}

                {/* Data / Internal Service Ports */}
                {form.kind === 'data_internal' && (
                  <>
                    <div className="na-form-section-title">内部基础设施端口与容器</div>
                    <div className="na-form-grid">
                      <div className="field">
                        <label className="field-label">
                          <span>重点监控高敏端口</span>
                          <span className="field-hint">逗号分隔</span>
                        </label>
                        <input
                          className="input mono"
                          value={form.sensitive_ports_text}
                          onChange={(e) => setForm({ ...form, sensitive_ports_text: e.target.value })}
                          placeholder="3306, 5432, 6379, 27017, 2375"
                        />
                      </div>
                      <div className="field">
                        <label className="field-label">
                          <span>关联容器名（可选）</span>
                        </label>
                        <input
                          className="input mono"
                          value={form.container_name}
                          onChange={(e) => setForm({ ...form, container_name: e.target.value })}
                          placeholder="mysql-prod"
                        />
                      </div>
                      <div className="field">
                        <label className="field-label">
                          <span>关联 Systemd 服务名（可选）</span>
                        </label>
                        <input
                          className="input mono"
                          value={form.service_name}
                          onChange={(e) => setForm({ ...form, service_name: e.target.value })}
                          placeholder="mysql / redis-server"
                        />
                      </div>
                    </div>
                  </>
                )}

                {/* Retired Watchlist Targets */}
                {form.kind === 'retired' && (
                  <>
                    <div className="na-form-section-title">退役与测试资产「禁复活清单」</div>
                    <div className="field" style={{ marginBottom: 0 }}>
                      <label className="field-label">
                        <span>已下线域名 / URL / IP:端口 *</span>
                        <span className="field-hint">每行或逗号分隔</span>
                      </label>
                      <textarea
                        className="textarea mono"
                        rows={4}
                        value={form.retired_targets_text}
                        onChange={(e) => setForm({ ...form, retired_targets_text: e.target.value })}
                        placeholder={'old-staging.example.com\nhttps://legacy.example.com\n203.0.113.10:8088'}
                      />
                    </div>
                  </>
                )}

                <div className="na-form-section-title">补充信息</div>
                <div className="na-form-grid">
                  <div className="field">
                    <label className="field-label">
                      <span>预期允许公开的端口白名单</span>
                      <span className="field-hint">逗号分隔 · 可选</span>
                    </label>
                    <input
                      className="input mono"
                      value={form.expected_public_ports_text}
                      onChange={(e) => setForm({ ...form, expected_public_ports_text: e.target.value })}
                      placeholder="80, 443"
                    />
                  </div>
                  <div className="field">
                    <label className="field-label">
                      <span>备注</span>
                    </label>
                    <input
                      className="input"
                      value={form.notes}
                      onChange={(e) => setForm({ ...form, notes: e.target.value })}
                      placeholder="业务负责人、隔离要求或变更说明"
                    />
                  </div>
                </div>
                <div className="na-check-list" style={{ marginTop: 12 }}>
                  <label className="biz-modal-check-row">
                    <input
                      type="checkbox"
                      checked={form.enabled}
                      onChange={(e) => setForm({ ...form, enabled: e.target.checked })}
                    />
                    <span>启用该业务的 7×24 自动巡检与告警</span>
                  </label>
                  <label className="biz-modal-check-row">
                    <input
                      type="checkbox"
                      checked={form.inspect_now}
                      onChange={(e) => setForm({ ...form, inspect_now: e.target.checked })}
                    />
                    <span>保存后立即执行一次纵深安全巡检</span>
                  </label>
                </div>
              </div>

              <div className="modal-footer">
                <button type="button" className="btn btn-sm" onClick={() => setModalOpen(false)}>
                  取消
                </button>
                <button type="submit" className="btn btn-primary btn-sm" disabled={savingAsset}>
                  <Save size={14} /> {savingAsset ? '保存中…' : '保存业务资产'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* ================================================================
          MODAL: SAFE IP BLOCK COMMAND PREVIEW (HITL)
      ================================================================ */}
      {blockModal && (
        <div
          className="modal-overlay"
          role="dialog"
          aria-modal="true"
          onClick={() => setBlockModal(null)}
        >
          <div className="na-modal" onClick={(e) => e.stopPropagation()}>
            <div className="modal-header">
              <div>
                <h3 className="modal-title">人工核验阻断命令 · {blockModal.ip}</h3>
                <p className="modal-subtitle">
                  严禁误封 Cloudflare/CDN 回源 IP、内网网关或当前管理员 IP；请核对后在终端执行。
                </p>
              </div>
              <button
                type="button"
                className="btn btn-ghost btn-sm btn-icon"
                aria-label="关闭弹窗"
                onClick={() => setBlockModal(null)}
              >
                <X size={16} />
              </button>
            </div>
            <div className="na-modal-body">
              {servers.length > 0 && (
                <div className="field" style={{ marginBottom: 12 }}>
                  <label className="field-label">
                    <span>目标执行服务器</span>
                    <span className="field-hint">发送至终端时仅预填命令，不自动执行</span>
                  </label>
                  <select
                    className="select"
                    value={blockModal.serverId || ''}
                    onChange={(e) => setBlockModal({ ...blockModal, serverId: e.target.value })}
                  >
                    <option value="">仅复制命令（不指定主机）</option>
                    {servers.map((s) => (
                      <option key={s.id} value={s.id}>
                        {s.name} ({s.host})
                      </option>
                    ))}
                  </select>
                </div>
              )}
              <div className="na-cmd-list">
                {(() => {
                  const safeIP = blockModal.ip.replace(/[^0-9a-fA-F:./]/g, '');
                  const isIPv6 = safeIP.includes(':');
                  const iptBin = isIPv6 ? 'ip6tables' : 'iptables';
                  return [
                    {
                      label: 'UFW 置顶拒绝（推荐）',
                      cmd: `sudo ufw insert 1 deny from ${safeIP} to any comment 'sns-business-block'`,
                    },
                    {
                      label: `${iptBin} / DOCKER-USER 阻断（含容器流量）`,
                      cmd: `sudo ${iptBin} -I INPUT 1 -s ${safeIP} -j DROP && sudo ${iptBin} -I DOCKER-USER 1 -s ${safeIP} -j DROP 2>/dev/null || true`,
                    },
                    {
                      label: '只读核查该 IP 近期反代访问记录',
                      cmd: `grep -F -- '${safeIP}' /var/log/nginx/access.log /www/wwwlogs/*.log 2>/dev/null | tail -n 30`,
                    },
                  ];
                })().map((item) => (
                  <div key={item.label} className="na-cmd-card">
                    <div className="na-cmd-card-head">
                      <strong>{item.label}</strong>
                      <div className="na-cmd-actions">
                        <button
                          type="button"
                          className="btn btn-ghost btn-xs"
                          onClick={async () => {
                            await copyTextToClipboard(item.cmd);
                            onNotify('已复制命令');
                          }}
                        >
                          <Copy size={12} /> 复制
                        </button>
                        {blockModal.serverId && serverMap[blockModal.serverId] && (
                          <button
                            type="button"
                            className="btn btn-secondary btn-xs"
                            onClick={() => {
                              const srv = serverMap[blockModal.serverId!];
                              if (srv) {
                                onRunTerminalCommand(srv, item.cmd, false);
                                setBlockModal(null);
                              }
                            }}
                          >
                            <Terminal size={12} /> 发送至终端
                          </button>
                        )}
                      </div>
                    </div>
                    <pre className="na-cmd-pre">{item.cmd}</pre>
                  </div>
                ))}
              </div>
            </div>
            <div className="modal-footer">
              <button type="button" className="btn btn-sm" onClick={() => setBlockModal(null)}>
                关闭
              </button>
            </div>
          </div>
        </div>
      )}

      {/* ================================================================
          MODAL: PRE-FLIGHT SECURITY GATE (READ-ONLY RELEASE CHECK)
      ================================================================ */}
      {gateModalOpen && (
        <div
          className="modal-overlay"
          role="dialog"
          aria-modal="true"
          onClick={closeGateModal}
        >
          <div className="na-modal wide" id="biz-gate-modal" onClick={(e) => e.stopPropagation()}>
            <div className="modal-header">
              <div>
                <h3 className="modal-title">上线前安全门禁（Pre-Flight Security Gate）</h3>
                <p className="modal-subtitle">
                  严格只读检验公网 :443 黑洞、四方网络边界、敏感路径、XFF/TRUSTED_PROXIES、权限倒挂与 IMDSv1 基线（不修改运行态与告警）
                </p>
              </div>
              <button
                type="button"
                className="btn btn-ghost btn-sm btn-icon"
                aria-label="关闭弹窗"
                onClick={closeGateModal}
              >
                <X size={16} />
              </button>
            </div>
            <div className="na-modal-body">
              <div className="na-form-grid">
                <div className="field">
                  <label className="field-label">
                    <span>范围：指定业务资产</span>
                    <span className="field-hint">默认全部已启用业务</span>
                  </label>
                  <select
                    className="select"
                    value={gateAssetId}
                    onChange={(e) => setGateAssetId(e.target.value)}
                  >
                    <option value="">全部已启用业务资产</option>
                    {(overview?.settings?.assets || [])
                      .filter((a) => a.enabled && a.kind !== 'retired')
                      .map((a) => (
                        <option key={a.id} value={a.id}>
                          {a.name} ({KIND_META[a.kind]?.shortLabel})
                        </option>
                      ))}
                  </select>
                </div>
                <div className="field">
                  <label className="field-label">
                    <span>范围：指定受管主机</span>
                    <span className="field-hint">默认全部受管主机</span>
                  </label>
                  <select
                    className="select"
                    value={gateServerId}
                    onChange={(e) => setGateServerId(e.target.value)}
                  >
                    <option value="">全部关联受管主机</option>
                    {servers.map((s) => (
                      <option key={s.id} value={s.id}>
                        {s.name} ({s.host})
                      </option>
                    ))}
                  </select>
                </div>
              </div>
              <div className="na-check-list" style={{ marginTop: 12 }}>
                <label className="biz-modal-check-row">
                  <input
                    type="checkbox"
                    checked={gateRefresh}
                    onChange={(e) => setGateRefresh(e.target.checked)}
                  />
                  <span>执行实时只读探针刷新（取消勾选则直接评估最近一次缓存快照）</span>
                </label>
                <label className="biz-modal-check-row">
                  <input
                    type="checkbox"
                    checked={gateStrict}
                    onChange={(e) => setGateStrict(e.target.checked)}
                  />
                  <span>严格模式（Strict：任意 Warning 预警项亦判定为 FAIL 拦截）</span>
                </label>
                <label className="biz-modal-check-row">
                  <input
                    type="checkbox"
                    checked={gateIncludeMutation}
                    onChange={(e) => setGateIncludeMutation(e.target.checked)}
                  />
                  <span>同时执行无害主动变异探测（仅对已开启该选项的业务生效）</span>
                </label>
              </div>

              {gateReport && (
                <div style={{ marginTop: 14 }}>
                  <div
                    className={`panel na-fault-banner tone-${
                      gateReport.verdict === 'pass'
                        ? 'green'
                        : gateReport.verdict === 'warn'
                        ? 'amber'
                        : 'danger'
                    }`}
                  >
                    <div className="na-fault-banner-left">
                      <span
                        className={`pill pill-${
                          gateReport.verdict === 'pass'
                            ? 'green'
                            : gateReport.verdict === 'warn'
                            ? 'amber'
                            : 'danger'
                        }`}
                      >
                        {gateReport.verdict.toUpperCase()}
                      </span>
                      <strong>
                        {gateReport.verdict === 'pass'
                          ? '全部安全门禁基线达标，允许发布'
                          : gateReport.verdict === 'warn'
                          ? `存在 ${gateReport.warn_count} 项安全预警，建议确认后再发布`
                          : `命中 ${gateReport.fail_count} 项阻断红线，建议修复后重验`}
                      </strong>
                    </div>
                    <div className="na-fault-banner-right mono">
                      通过 {gateReport.passed_count} · 预警 {gateReport.warn_count} · 阻断{' '}
                      {gateReport.fail_count} · {gateReport.duration_ms}ms
                    </div>
                  </div>

                  {gateReport.blocking_reasons && gateReport.blocking_reasons.length > 0 && (
                    <div className="biz-subblock" style={{ marginTop: 10 }}>
                      <div className="biz-subblock-title text-danger">
                        <AlertTriangle size={13} /> 阻断原因摘要
                      </div>
                      <ul className="biz-finding-list">
                        {gateReport.blocking_reasons.map((r, ri) => (
                          <li key={ri} className="text-danger">
                            {r}
                          </li>
                        ))}
                      </ul>
                    </div>
                  )}

                  <div className="table-scroll" style={{ marginTop: 10, maxHeight: 340 }}>
                    <table className="data-table">
                      <thead>
                        <tr>
                          <th>状态</th>
                          <th>目标</th>
                          <th>检查项</th>
                          <th>详情与加固建议</th>
                        </tr>
                      </thead>
                      <tbody>
                        {(gateReport.checks || []).map((ck, idx) => (
                          <tr key={idx}>
                            <td>
                              <span
                                className={`pill pill-${
                                  ck.status === 'pass'
                                    ? 'green'
                                    : ck.status === 'warn'
                                    ? 'amber'
                                    : 'danger'
                                }`}
                              >
                                {ck.status.toUpperCase()}
                              </span>
                            </td>
                            <td className="mono">{ck.target}</td>
                            <td>
                              <strong>{ck.title}</strong>
                            </td>
                            <td style={{ fontSize: 12 }}>
                              <div>{ck.detail}</div>
                              {ck.remediation && (
                                <div className="muted-inline" style={{ marginTop: 2 }}>
                                  建议：{ck.remediation}
                                </div>
                              )}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
              )}
            </div>
            <div className="modal-footer">
              <button type="button" className="btn btn-sm" onClick={closeGateModal}>
                关闭
              </button>
              <button
                type="button"
                className="btn btn-primary btn-sm"
                disabled={gateRunning}
                onClick={() => void handleRunPreFlightGate()}
              >
                {gateRunning ? (
                  <Loader2 size={14} className="spin" />
                ) : (
                  <ClipboardCheck size={14} />
                )}
                {gateRunning ? '正在执行门禁核验…' : '立即执行上线前门禁'}
              </button>
            </div>
          </div>
        </div>
      )}

      {/* ================================================================
          MODAL: POST-REMEDIATION POSITIVE + NEGATIVE DUAL VERIFICATION
      ================================================================ */}
      {verifyModal && (
        <div
          className="modal-overlay"
          role="dialog"
          aria-modal="true"
          onClick={closeVerifyModal}
        >
          <div className="na-modal wide" onClick={(e) => e.stopPropagation()}>
            <div className="modal-header">
              <div>
                <h3 className="modal-title">{verifyModal.title}</h3>
                <p className="modal-subtitle">
                  正向验证正常业务零误伤 + 负向定向复测原触发风险已清除；双通过后可自动闭环关联告警
                </p>
              </div>
              <button
                type="button"
                className="btn btn-ghost btn-sm btn-icon"
                aria-label="关闭弹窗"
                onClick={closeVerifyModal}
              >
                <X size={16} />
              </button>
            </div>
            <div className="na-modal-body">
              <div className="na-check-list">
                <label className="biz-modal-check-row">
                  <input
                    type="checkbox"
                    checked={verifyAutoResolve}
                    onChange={(e) => setVerifyAutoResolve(e.target.checked)}
                  />
                  <span>正向与负向全部通过且零探针报错时，自动将关联事件与告警中心条目置为已解决</span>
                </label>
                <label className="biz-modal-check-row">
                  <input
                    type="checkbox"
                    checked={verifyIncludeMutation}
                    onChange={(e) => setVerifyIncludeMutation(e.target.checked)}
                  />
                  <span>对涉及网关绕过的业务执行无害定向变异复测（大小写 / 双斜杠 / XFF / 敏感路径）</span>
                </label>
              </div>

              {verifyReport && (
                <div style={{ marginTop: 14 }}>
                  <div
                    className={`panel na-fault-banner tone-${
                      verifyReport.status === 'passed'
                        ? 'green'
                        : verifyReport.status === 'partial'
                        ? 'amber'
                        : 'danger'
                    }`}
                  >
                    <div className="na-fault-banner-left">
                      <span
                        className={`pill pill-${
                          verifyReport.status === 'passed'
                            ? 'green'
                            : verifyReport.status === 'partial'
                            ? 'amber'
                            : 'danger'
                        }`}
                      >
                        {verifyReport.status === 'passed'
                          ? '双复验通过'
                          : verifyReport.status === 'partial'
                          ? '部分通过'
                          : '复验未通过'}
                      </span>
                      <strong>
                        正向业务 {verifyReport.positive_passed ? '✓ 零误伤' : '✗ 异常'} · 负向加固{' '}
                        {verifyReport.negative_passed ? '✓ 已清除' : '✗ 仍存在风险'}
                      </strong>
                    </div>
                    <div className="na-fault-banner-right mono">
                      {verifyReport.duration_ms}ms
                      {verifyReport.auto_resolved_events?.length
                        ? ` · 自动闭环 ${verifyReport.auto_resolved_events.length} 条告警`
                        : ''}
                    </div>
                  </div>

                  {verifyReport.error && (
                    <div
                      className="panel text-danger"
                      style={{
                        marginTop: 10,
                        fontSize: 12,
                        borderColor: 'var(--danger-border)',
                        background: 'var(--danger-soft)',
                      }}
                    >
                      <strong>采集/复验异常：</strong>
                      {verifyReport.error}
                    </div>
                  )}

                  {(verifyReport.before_summary || verifyReport.after_summary) && (
                    <div className="biz-kv-grid" style={{ marginTop: 10 }}>
                      <div>
                        <span className="biz-kv-label">修复前基线</span>
                        <strong>{verifyReport.before_summary || '—'}</strong>
                      </div>
                      <div>
                        <span className="biz-kv-label">修复后实态</span>
                        <strong>{verifyReport.after_summary || '—'}</strong>
                      </div>
                    </div>
                  )}

                  <div className="dual-verify-check-grid" style={{ marginTop: 12 }}>
                    <div>
                      <div className="dual-verify-col-title">
                        正向验证（业务零误伤 · {verifyReport.positive_checks?.length || 0} 项）
                      </div>
                      {(verifyReport.positive_checks || []).map((ck, ci) => (
                        <div key={`mp-${ci}`} className="dual-verify-item">
                          <span className={`pill pill-${ck.passed ? 'green' : 'danger'}`}>
                            {ck.passed ? '通过' : '失败'}
                          </span>
                          <div style={{ minWidth: 0, flex: 1 }}>
                            <div style={{ fontSize: 12.5, fontWeight: 500 }}>
                              {ck.title}{' '}
                              <span className="mono muted-inline">({ck.target})</span>
                            </div>
                            {ck.detail && (
                              <div className="muted-inline" style={{ fontSize: 11.5 }}>
                                {ck.detail}
                              </div>
                            )}
                          </div>
                        </div>
                      ))}
                    </div>
                    <div>
                      <div className="dual-verify-col-title">
                        负向验证（风险定向清除 · {verifyReport.negative_checks?.length || 0} 项）
                      </div>
                      {(verifyReport.negative_checks || []).map((ck, ci) => (
                        <div key={`mn-${ci}`} className="dual-verify-item">
                          <span className={`pill pill-${ck.passed ? 'green' : 'danger'}`}>
                            {ck.passed ? '已清除' : '未清除'}
                          </span>
                          <div style={{ minWidth: 0, flex: 1 }}>
                            <div style={{ fontSize: 12.5, fontWeight: 500 }}>
                              {ck.title}{' '}
                              <span className="mono muted-inline">({ck.target})</span>
                            </div>
                            {(ck.before_state || ck.after_state) && (
                              <div className="mono" style={{ fontSize: 11.5 }}>
                                {ck.before_state || '—'} → {ck.after_state || '—'}
                              </div>
                            )}
                            {ck.detail && (
                              <div className="muted-inline" style={{ fontSize: 11.5 }}>
                                {ck.detail}
                              </div>
                            )}
                          </div>
                        </div>
                      ))}
                    </div>
                  </div>
                </div>
              )}
            </div>
            <div className="modal-footer">
              <button type="button" className="btn btn-sm" onClick={closeVerifyModal}>
                关闭
              </button>
              <button
                type="button"
                className="btn btn-primary btn-sm"
                disabled={verifyRunning}
                onClick={() => void handleRunDualVerify()}
              >
                {verifyRunning ? (
                  <Loader2 size={14} className="spin" />
                ) : (
                  <ShieldCheck size={14} />
                )}
                {verifyRunning ? '正在执行正负向双复验…' : '立即开始双复验'}
              </button>
            </div>
          </div>
        </div>
      )}

      {/* ================================================================
          MODAL: CREATE / EDIT DATA BACKUP RESILIENCE TARGET
      ================================================================ */}
      {backupModalOpen && (
        <div
          className="modal-overlay"
          role="dialog"
          aria-modal="true"
          onClick={() => setBackupModalOpen(false)}
        >
          <div className="na-modal" onClick={(e) => e.stopPropagation()}>
            <div className="modal-header">
              <div>
                <h3 className="modal-title">
                  {backupForm.id ? '编辑数据备份监控任务' : '新增数据备份韧性监控任务'}
                </h3>
                <p className="modal-subtitle">
                  仅执行只读文件元信息、有界归档完整性校验与本机 Socket/Peer 只读账号权限核查，不额外存储数据库密码
                </p>
              </div>
              <button
                type="button"
                className="btn btn-ghost btn-sm btn-icon"
                aria-label="关闭弹窗"
                onClick={() => setBackupModalOpen(false)}
              >
                <X size={16} />
              </button>
            </div>
            <form className="biz-modal-form" onSubmit={(e) => void handleSaveBackupTarget(e)}>
              <div className="na-modal-body">
                <div className="na-form-grid">
                  <div className="field">
                    <label className="field-label">
                      <span>任务名称 *</span>
                    </label>
                    <input
                      className="input"
                      required
                      value={backupForm.name}
                      onChange={(e) => setBackupForm({ ...backupForm, name: e.target.value })}
                      placeholder="例如：核心 MySQL 每日冷备 / WordPress 整站归档"
                    />
                  </div>
                  <div className="field">
                    <label className="field-label">
                      <span>所在受管服务器 *</span>
                    </label>
                    <select
                      className="select"
                      required
                      value={backupForm.server_id}
                      onChange={(e) => setBackupForm({ ...backupForm, server_id: e.target.value })}
                    >
                      <option value="">请选择服务器</option>
                      {servers.map((s) => (
                        <option key={s.id} value={s.id}>
                          {s.name} ({s.host})
                        </option>
                      ))}
                    </select>
                  </div>
                  <div className="field">
                    <label className="field-label">
                      <span>关联业务资产（可选）</span>
                    </label>
                    <select
                      className="select"
                      value={backupForm.asset_id}
                      onChange={(e) => setBackupForm({ ...backupForm, asset_id: e.target.value })}
                    >
                      <option value="">独立备份机 / 不绑定具体业务</option>
                      {(overview?.settings?.assets || []).map((a) => (
                        <option key={a.id} value={a.id}>
                          {a.name}
                        </option>
                      ))}
                    </select>
                  </div>
                  <div className="field">
                    <label className="field-label">
                      <span>备份绝对目录路径 *</span>
                    </label>
                    <input
                      className="input mono"
                      required
                      value={backupForm.backup_dir}
                      onChange={(e) => setBackupForm({ ...backupForm, backup_dir: e.target.value })}
                      placeholder="/var/backups/mysql"
                    />
                  </div>
                  <div className="field">
                    <label className="field-label">
                      <span>文件匹配通配符</span>
                    </label>
                    <input
                      className="input mono"
                      value={backupForm.file_pattern}
                      onChange={(e) => setBackupForm({ ...backupForm, file_pattern: e.target.value })}
                      placeholder="*.sql.gz 或 *.tar.gz"
                    />
                  </div>
                  <div className="field">
                    <label className="field-label">
                      <span>最大允许龄期 (小时)</span>
                      <span className="field-hint">超时触发静默失败告警</span>
                    </label>
                    <input
                      type="number"
                      className="input mono"
                      min={1}
                      max={8760}
                      value={backupForm.max_age_hours}
                      onChange={(e) =>
                        setBackupForm({ ...backupForm, max_age_hours: Number(e.target.value) })
                      }
                    />
                  </div>
                  <div className="field">
                    <label className="field-label">
                      <span>最小正常体积下限 (MB)</span>
                      <span className="field-hint">可选 · 仍检查 0 字节</span>
                    </label>
                    <input
                      type="number"
                      step="0.1"
                      min={0}
                      className="input mono"
                      value={backupForm.min_size_mb}
                      onChange={(e) => setBackupForm({ ...backupForm, min_size_mb: e.target.value })}
                      placeholder="留空不设固定下限"
                    />
                  </div>
                  <div className="field">
                    <label className="field-label">
                      <span>体积突降告警阈值 (%)</span>
                      <span className="field-hint">较历史均值下降 · 默认 50</span>
                    </label>
                    <input
                      type="number"
                      className="input mono"
                      min={10}
                      max={99}
                      value={backupForm.max_size_drop_percent}
                      onChange={(e) =>
                        setBackupForm({
                          ...backupForm,
                          max_size_drop_percent: Number(e.target.value),
                        })
                      }
                    />
                  </div>
                  <div className="field">
                    <label className="field-label">
                      <span>恢复演练提醒周期 (天)</span>
                      <span className="field-hint">0 表示关闭</span>
                    </label>
                    <input
                      type="number"
                      className="input mono"
                      min={0}
                      max={365}
                      value={backupForm.drill_interval_days}
                      onChange={(e) =>
                        setBackupForm({
                          ...backupForm,
                          drill_interval_days: Number(e.target.value),
                        })
                      }
                    />
                  </div>
                  <div className="field">
                    <label className="field-label">
                      <span>数据库备份账号只读审计</span>
                      <span className="field-hint">可选</span>
                    </label>
                    <select
                      className="select"
                      value={backupForm.db_engine}
                      onChange={(e) => setBackupForm({ ...backupForm, db_engine: e.target.value })}
                    >
                      <option value="">不检查数据库账号权限</option>
                      <option value="mysql">MySQL / MariaDB (SHOW GRANTS)</option>
                      <option value="postgres">PostgreSQL (pg_roles)</option>
                    </select>
                  </div>
                  {backupForm.db_engine && (
                    <>
                      <div className="field">
                        <label className="field-label">
                          <span>数据库备份账号名</span>
                          <span className="field-hint">如 backup_ro</span>
                        </label>
                        <input
                          className="input mono"
                          value={backupForm.db_backup_user}
                          onChange={(e) =>
                            setBackupForm({ ...backupForm, db_backup_user: e.target.value })
                          }
                          placeholder="backup_ro"
                        />
                      </div>
                      <div className="field">
                        <label className="field-label">
                          <span>数据库容器名（可选）</span>
                          <span className="field-hint">Docker 部署时填写</span>
                        </label>
                        <input
                          className="input mono"
                          value={backupForm.db_container_name}
                          onChange={(e) =>
                            setBackupForm({ ...backupForm, db_container_name: e.target.value })
                          }
                          placeholder="留空则使用宿主机本机客户端"
                        />
                      </div>
                    </>
                  )}
                </div>

                <div className="na-check-list" style={{ marginTop: 12 }}>
                  <label className="biz-modal-check-row">
                    <input
                      type="checkbox"
                      checked={backupForm.verify_integrity}
                      onChange={(e) =>
                        setBackupForm({ ...backupForm, verify_integrity: e.target.checked })
                      }
                    />
                    <span>执行有界归档完整性测试（gzip/zstd/unzip -t）与前 16MB SHA-256 校验</span>
                  </label>
                  <label className="biz-modal-check-row">
                    <input
                      type="checkbox"
                      checked={backupForm.enabled}
                      onChange={(e) => setBackupForm({ ...backupForm, enabled: e.target.checked })}
                    />
                    <span>启用该备份任务的 7×24 定时巡检</span>
                  </label>
                  <label className="biz-modal-check-row">
                    <input
                      type="checkbox"
                      checked={backupForm.inspect_now}
                      onChange={(e) =>
                        setBackupForm({ ...backupForm, inspect_now: e.target.checked })
                      }
                    />
                    <span>保存后立即执行一次只读备份巡检</span>
                  </label>
                </div>
              </div>

              <div className="modal-footer">
                <button
                  type="button"
                  className="btn btn-sm"
                  onClick={() => setBackupModalOpen(false)}
                >
                  取消
                </button>
                <button type="submit" className="btn btn-primary btn-sm" disabled={savingBackup}>
                  <Save size={14} /> {savingBackup ? '保存中…' : '保存备份任务'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* ================================================================
          MODAL: RECORD BACKUP RESTORE DRILL
      ================================================================ */}
      {drillModalTarget && (
        <div
          className="modal-overlay"
          role="dialog"
          aria-modal="true"
          onClick={() => setDrillModalTarget(null)}
        >
          <div className="na-modal" style={{ maxWidth: 480 }} onClick={(e) => e.stopPropagation()}>
            <div className="modal-header">
              <div>
                <h3 className="modal-title">登记备份恢复演练 · {drillModalTarget.name}</h3>
                <p className="modal-subtitle">
                  记录实际验证备份可恢复的时间与结论，自动重置恢复演练逾期倒计时
                </p>
              </div>
              <button
                type="button"
                className="btn btn-ghost btn-sm btn-icon"
                aria-label="关闭弹窗"
                onClick={() => setDrillModalTarget(null)}
              >
                <X size={16} />
              </button>
            </div>
            <form className="biz-modal-form" onSubmit={(e) => void handleSubmitRestoreDrill(e)}>
              <div className="na-modal-body">
                <div className="field" style={{ marginBottom: 0 }}>
                  <label className="field-label">
                    <span>演练备注</span>
                    <span className="field-hint">可选 · 记录验证环境与耗时</span>
                  </label>
                  <textarea
                    className="textarea"
                    rows={4}
                    value={drillNote}
                    onChange={(e) => setDrillNote(e.target.value)}
                    placeholder="例如：已在测试容器还原验证通过，耗时 2m15s"
                  />
                </div>
              </div>
              <div className="modal-footer">
                <button
                  type="button"
                  className="btn btn-sm"
                  onClick={() => setDrillModalTarget(null)}
                >
                  取消
                </button>
                <button type="submit" className="btn btn-primary btn-sm" disabled={savingDrill}>
                  <CheckCircle2 size={14} /> {savingDrill ? '记录中…' : '确认登记演练'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* ================================================================
          MODAL: PER-HOST AUDIT POLICY & EXEMPTIONS
      ================================================================ */}
      {hostPolicyModalHost && (
        <div
          className="modal-overlay"
          role="dialog"
          aria-modal="true"
          onClick={() => setHostPolicyModalHost(null)}
        >
          <div className="na-modal" style={{ maxWidth: 740 }} onClick={(e) => e.stopPropagation()}>
            <div className="modal-header">
              <div>
                <h3 className="modal-title">
                  单主机安全规则豁免 · {hostPolicyModalHost.server_name}
                </h3>
                <p className="modal-subtitle">
                  <span className="mono">{hostPolicyModalHost.server_host}</span>
                  {hostPolicyModalHost.is_private_host ? ' · 私网/局域网节点' : ' · 公网节点'}
                  {' · '}保存后立即基于当前快照重算评分与告警，原始状态仍保留「策略已豁免」审计标注
                </p>
              </div>
              <button
                type="button"
                className="btn btn-ghost btn-sm btn-icon"
                aria-label="关闭弹窗"
                onClick={() => setHostPolicyModalHost(null)}
              >
                <X size={16} />
              </button>
            </div>
            <form className="biz-modal-form" onSubmit={(e) => void handleSaveHostPolicy(e, false)}>
              <div className="na-modal-body" style={{ maxHeight: '70vh', overflowY: 'auto' }}>
                {/* Section 1: Semantic toggles */}
                <div className="biz-subblock" style={{ marginTop: 0 }}>
                  <div className="biz-subblock-title">
                    <KeyRound size={13} /> 1. 认证与内网主机常用允许项
                  </div>
                  <div className="na-check-list">
                    <label className="biz-modal-check-row">
                      <input
                        type="checkbox"
                        checked={Boolean(hostPolicyDraft.allow_ssh_password_auth)}
                        onChange={(e) =>
                          setHostPolicyDraft({
                            ...hostPolicyDraft,
                            allow_ssh_password_auth: e.target.checked,
                          })
                        }
                      />
                      <span>
                        允许 SSH 密码 / 键盘交互登录（适合内网软路由、局域网宿主机；
                        <strong>仍强制拦截 PermitEmptyPasswords=yes 空密码</strong>）
                      </span>
                    </label>
                    <label className="biz-modal-check-row">
                      <input
                        type="checkbox"
                        checked={Boolean(hostPolicyDraft.allow_firewall_inactive)}
                        onChange={(e) =>
                          setHostPolicyDraft({
                            ...hostPolicyDraft,
                            allow_firewall_inactive: e.target.checked,
                          })
                        }
                      />
                      <span>
                        允许宿主机关闭防火墙（监控中心 <code className="mono">firewall_inactive</code> 不再告警）
                      </span>
                    </label>
                    <label className="biz-modal-check-row">
                      <input
                        type="checkbox"
                        checked={Boolean(hostPolicyDraft.ignore_private_ssh_new_ip)}
                        onChange={(e) =>
                          setHostPolicyDraft({
                            ...hostPolicyDraft,
                            ignore_private_ssh_new_ip: e.target.checked,
                          })
                        }
                      />
                      <span>
                        忽略内网 / Tailscale 动态来源 IP 登录告警（监控中心{' '}
                        <code className="mono">ssh_new_login_ip</code> 放行 RFC1918/100.64/10，未知公网 IP 仍强制告警）
                      </span>
                    </label>
                  </div>
                </div>

                {/* Section 2: Container-level granular exemptions */}
                <div className="biz-subblock" style={{ marginTop: 12 }}>
                  <div className="biz-subblock-title" style={{ justifyContent: 'space-between' }}>
                    <span>
                      <Shield size={13} /> 2. 容器安全基线精确豁免（按容器名单独放行某项检查，其余限制继续生效）
                    </span>
                    <button
                      type="button"
                      className="btn btn-secondary btn-xs"
                      onClick={() =>
                        setHostPolicyDraft((prev) => ({
                          ...prev,
                          container_exemptions: [
                            ...(prev.container_exemptions || []),
                            { container: '', allowed_checks: ['host_network'], note: '' },
                          ],
                        }))
                      }
                    >
                      <Plus size={12} /> 新增容器行
                    </button>
                  </div>

                  {/* Quick-add chips from currently observed containers */}
                  {(hostPolicyModalHost.container_risks || []).length > 0 && (
                    <div className="biz-tag-row" style={{ marginBottom: 8 }}>
                      <span className="muted-inline" style={{ fontSize: 11 }}>
                        快捷勾选当前容器：
                      </span>
                      {(hostPolicyModalHost.container_risks || []).flatMap((c) => {
                        const chips: { key: string; token: string; label: string }[] = [];
                        if (c.docker_sock_mounted)
                          chips.push({ key: `${c.name}:docker_sock`, token: 'docker_sock', label: `${c.name} · docker.sock` });
                        if (c.host_network)
                          chips.push({ key: `${c.name}:host_network`, token: 'host_network', label: `${c.name} · hostNetwork` });
                        if (c.no_mem_limit)
                          chips.push({ key: `${c.name}:no_mem_limit`, token: 'no_mem_limit', label: `${c.name} · 无内存上限` });
                        if (c.no_pid_limit)
                          chips.push({ key: `${c.name}:no_pid_limit`, token: 'no_pid_limit', label: `${c.name} · 无PID上限` });
                        return chips.map((ch) => {
                          const active = (hostPolicyDraft.container_exemptions || []).some(
                            (ce) =>
                              ce.container.toLowerCase() === c.name.toLowerCase() &&
                              ce.allowed_checks.includes(ch.token)
                          );
                          return (
                            <button
                              key={ch.key}
                              type="button"
                              className={`pill ${active ? 'pill-teal' : 'pill-muted'}`}
                              style={{ cursor: 'pointer', border: 'none', fontSize: 11 }}
                              onClick={() => quickToggleContainerExemption(c.name, ch.token)}
                            >
                              {active ? '✓ ' : '+ '}
                              {ch.label}
                            </button>
                          );
                        });
                      })}
                    </div>
                  )}

                  {(hostPolicyDraft.container_exemptions || []).length === 0 ? (
                    <div className="muted-inline" style={{ fontSize: 12 }}>
                      暂未配置单容器豁免规则。可点击上方快捷标签或「新增容器行」精准豁免（例如仅放行 dockge 的 docker.sock 或 3xui_node 的 hostNetwork）。
                    </div>
                  ) : (
                    <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                      {(hostPolicyDraft.container_exemptions || []).map((ce, idx) => (
                        <div
                          key={idx}
                          style={{
                            padding: '8px 10px',
                            borderRadius: 8,
                            border: '1px solid var(--border)',
                            background: 'var(--bg-subtle, rgba(255,255,255,0.02))',
                          }}
                        >
                          <div style={{ display: 'flex', gap: 8, alignItems: 'center', marginBottom: 6 }}>
                            <input
                              className="input mono"
                              style={{ flex: 1 }}
                              placeholder="精确容器名（如 dockge、3xui_node）或 *"
                              value={ce.container}
                              onChange={(e) => {
                                const val = e.target.value;
                                setHostPolicyDraft((prev) => {
                                  const next = [...(prev.container_exemptions || [])];
                                  next[idx] = { ...next[idx], container: val };
                                  return { ...prev, container_exemptions: next };
                                });
                              }}
                            />
                            <button
                              type="button"
                              className="btn btn-ghost btn-xs"
                              title="删除此容器规则"
                              onClick={() =>
                                setHostPolicyDraft((prev) => ({
                                  ...prev,
                                  container_exemptions: (prev.container_exemptions || []).filter(
                                    (_, i) => i !== idx
                                  ),
                                }))
                              }
                            >
                              <Trash2 size={13} />
                            </button>
                          </div>
                          <div style={{ display: 'flex', flexWrap: 'wrap', gap: 10 }}>
                            {CONTAINER_CHECK_OPTIONS.map((opt) => {
                              const checked = (ce.allowed_checks || []).includes(opt.token);
                              return (
                                <label
                                  key={opt.token}
                                  style={{ display: 'inline-flex', alignItems: 'center', gap: 4, fontSize: 12, cursor: 'pointer' }}
                                  title={opt.desc}
                                >
                                  <input
                                    type="checkbox"
                                    checked={checked}
                                    onChange={(e) => {
                                      setHostPolicyDraft((prev) => {
                                        const next = [...(prev.container_exemptions || [])];
                                        const cur = next[idx].allowed_checks || [];
                                        next[idx] = {
                                          ...next[idx],
                                          allowed_checks: e.target.checked
                                            ? [...cur.filter((x) => x !== opt.token), opt.token]
                                            : cur.filter((x) => x !== opt.token),
                                        };
                                        return { ...prev, container_exemptions: next };
                                      });
                                    }}
                                  />
                                  <span>{opt.label}</span>
                                </label>
                              );
                            })}
                          </div>
                        </div>
                      ))}
                    </div>
                  )}
                </div>

                {/* Section 3: Expected public ports allowlist */}
                <div className="biz-subblock" style={{ marginTop: 12 }}>
                  <div className="biz-subblock-title">
                    <Globe size={13} /> 3. 主机预期公网开放端口白名单（四方边界去噪）
                  </div>
                  {(hostPolicyModalHost.network_boundary || []).some(
                    (nb) =>
                      !nb.bypass_firewall &&
                      !HARD_REDLINE_PUBLIC_PORTS.has(nb.port) &&
                      nb.port !== 22 &&
                      nb.port !== 80 &&
                      nb.port !== 443 &&
                      (nb.risk_level !== 'safe' || nb.expected_allowed_source === 'host_policy')
                  ) && (
                    <div className="biz-tag-row" style={{ marginBottom: 8 }}>
                      <span className="muted-inline" style={{ fontSize: 11 }}>
                        快捷勾选当前公网端口：
                      </span>
                      {Array.from(
                        new Map(
                          (hostPolicyModalHost.network_boundary || [])
                            .filter(
                              (nb) =>
                                !nb.bypass_firewall &&
                                !HARD_REDLINE_PUBLIC_PORTS.has(nb.port) &&
                                nb.port !== 22 &&
                                nb.port !== 80 &&
                                nb.port !== 443 &&
                                (nb.risk_level !== 'safe' || nb.expected_allowed_source === 'host_policy')
                            )
                            .map((nb) => [nb.port, nb])
                        ).values()
                      ).map((nb) => {
                        const active = hostPolicyPublicPortsText
                          .split(/[\s,，;；]+/)
                          .map((s) => Number(s.trim()))
                          .includes(nb.port);
                        return (
                          <button
                            key={`pub-${nb.port}`}
                            type="button"
                            className={`pill mono ${active ? 'pill-teal' : 'pill-muted'}`}
                            style={{ cursor: 'pointer', border: 'none', fontSize: 11 }}
                            onClick={() => quickToggleExpectedPublicPort(nb.port)}
                          >
                            {active ? '✓ ' : '+ '}:{nb.port} ({nb.service_label || nb.process || 'service'})
                          </button>
                        );
                      })}
                    </div>
                  )}
                  <div className="field" style={{ marginBottom: 0 }}>
                    <input
                      className="input mono"
                      value={hostPolicyPublicPortsText}
                      onChange={(e) => setHostPolicyPublicPortsText(e.target.value)}
                      placeholder="逗号分隔端口号，例如：22359, 39100, 20221, 8888（自定义服务/反向隧道/显式面板口置为预期放行；DB/Docker API/pprof 仍强制拦截）"
                    />
                  </div>
                </div>

                {/* Section 4: Expected non-public local ports */}
                <div className="biz-subblock" style={{ marginTop: 12 }}>
                  <div className="biz-subblock-title">
                    <Database size={13} /> 4. 同机预期非公网本地端口白名单（SSRF 共驻去噪）
                  </div>
                  {(hostPolicyModalHost.ssrf_risk?.local_high_risk_listeners || []).some(
                    (l) => !l.public_exposed
                  ) && (
                    <div className="biz-tag-row" style={{ marginBottom: 8 }}>
                      <span className="muted-inline" style={{ fontSize: 11 }}>
                        当前本机非公网高敏口：
                      </span>
                      {(hostPolicyModalHost.ssrf_risk?.local_high_risk_listeners || [])
                        .filter((l) => !l.public_exposed)
                        .map((l) => (
                          <button
                            key={`${l.bind_addr}:${l.port}`}
                            type="button"
                            className="pill pill-muted mono"
                            style={{ cursor: 'pointer', border: 'none', fontSize: 11 }}
                            onClick={() => quickAddExpectedLocalPort(l.port)}
                          >
                            + :{l.port} ({l.service_label} @ {l.bind_addr})
                          </button>
                        ))}
                    </div>
                  )}
                  <div className="field" style={{ marginBottom: 0 }}>
                    <input
                      className="input mono"
                      value={hostPolicyPortsText}
                      onChange={(e) => setHostPolicyPortsText(e.target.value)}
                      placeholder="逗号分隔端口号，例如：5432, 6379（仅对 127.0.0.1 / Tailscale 非公网绑定生效；若误绑 0.0.0.0 仍强制高危告警）"
                    />
                  </div>
                </div>

                {/* Section 5: Host-level exemptible rules */}
                <div className="biz-subblock" style={{ marginTop: 12 }}>
                  <div className="biz-subblock-title">
                    <ShieldAlert size={13} /> 5. 按主机豁免业务规则（硬红线受护栏保护，不可豁免）
                  </div>
                  <div
                    style={{
                      display: 'grid',
                      gridTemplateColumns: 'repeat(auto-fit, minmax(260px, 1fr))',
                      gap: '6px 14px',
                    }}
                  >
                    {EXEMPTIBLE_HOST_RULE_OPTIONS.map((opt) => {
                      const checked = (hostPolicyDraft.exempted_rules || []).includes(opt.kind);
                      return (
                        <label key={opt.kind} className="biz-modal-check-row">
                          <input
                            type="checkbox"
                            checked={checked}
                            onChange={(e) => {
                              setHostPolicyDraft((prev) => {
                                const cur = prev.exempted_rules || [];
                                return {
                                  ...prev,
                                  exempted_rules: e.target.checked
                                    ? [...cur.filter((k) => k !== opt.kind), opt.kind]
                                    : cur.filter((k) => k !== opt.kind),
                                };
                              });
                            }}
                          />
                          <span>{opt.label}</span>
                        </label>
                      );
                    })}
                  </div>
                  <div className="muted-inline" style={{ fontSize: 11, marginTop: 8 }}>
                    强制安全护栏（不可豁免）：SSH 空密码（PermitEmptyPasswords=yes）、UID=0 权限倒挂、云元数据 IMDSv1 裸奔、Docker NAT 绕过防火墙、0.0.0.0 高敏口暴露与 Web 目录备份/IOC 残留。
                  </div>
                </div>

                {/* Notes */}
                <div className="field" style={{ marginTop: 12, marginBottom: 0 }}>
                  <label className="field-label">
                    <span>豁免原因备注</span>
                    <span className="field-hint">可选 · 方便后续审计追溯</span>
                  </label>
                  <input
                    className="input"
                    value={hostPolicyDraft.notes || ''}
                    onChange={(e) =>
                      setHostPolicyDraft({ ...hostPolicyDraft, notes: e.target.value })
                    }
                    placeholder="例如：家庭内网软路由允许 LAN 密码登录；主库 5432 仅监听 Tailscale 供备份"
                  />
                </div>
              </div>
              <div className="modal-footer" style={{ justifyContent: 'space-between' }}>
                <button
                  type="button"
                  className="btn btn-sm"
                  disabled={savingHostPolicy}
                  onClick={(e) => void handleSaveHostPolicy(e, true)}
                >
                  <RotateCcw size={13} /> 清空本机豁免
                </button>
                <div className="inline-actions">
                  <button
                    type="button"
                    className="btn btn-sm"
                    onClick={() => setHostPolicyModalHost(null)}
                  >
                    取消
                  </button>
                  <button type="submit" className="btn btn-primary btn-sm" disabled={savingHostPolicy}>
                    <Save size={14} /> {savingHostPolicy ? '保存并重算中…' : '保存并立即重算'}
                  </button>
                </div>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
};
