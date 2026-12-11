import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  Bell,
  Bot,
  Box,
  Check,
  CheckCircle2,
  Clock,
  Copy,
  Edit3,
  Eye,
  Filter,
  Globe,
  KeyRound,
  Lock,
  Network,
  Plus,
  Radar,
  RefreshCw,
  Save,
  Search,
  Server,
  Settings2,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Terminal,
  Trash2,
  X,
} from 'lucide-react';
import { api } from '../api';
import { copyTextToClipboard } from '../utils/clipboard';
import { formatDateTime, formatTimeShort } from './MonitorCharts';
import type {
  AlertSeverity,
  AlertStatus,
  NewAPIAttackerStat,
  NewAPIDiscoveredCandidate,
  NewAPIFaultDomain,
  NewAPIInstanceCardItem,
  NewAPIInstanceDetailResponse,
  NewAPIInstanceMutationPayload,
  NewAPIInstanceView,
  NewAPIOverviewResponse,
  NewAPIRule,
  NewAPISamplePoint,
  NewAPISecurityEvent,
  NewAPISettingsView,
  NewAPIThreatLevel,
  ServerView,
} from '../types';

export type NewAPISubTab = 'overview' | 'detail' | 'events' | 'policy';

export interface NewAPIMonitorProps {
  servers: ServerView[];
  onRunTerminalCommand: (server: ServerView, command: string, autoExecute: boolean) => void;
  onDiagnoseWithAI: (serverId: string, prompt: string) => void;
  onOpenServerAlerts: (serverId?: string) => void;
  onOpenQQBotNotifications?: () => void;
  onBadgeChange?: (activeAlerts: number, undiscovered: number) => void;
  onNotify: (msg: string) => void;
}

const RULE_CATEGORY_LABELS: Record<string, string> = {
  all: '全部分类',
  credential_bruteforce: '凭证与账号爆破',
  endpoint_abuse: '接口滥用与薅羊毛',
  admin_vuln_scan: '敏感后台与漏洞扫描',
  sensitive_port_probe: '敏感业务端口尝试',
  traffic_dos: 'CC/DoS 洪峰与网关',
  business_anomaly: '业务层盗刷与渠道',
  container_health: '容器运行状态',
  site_availability: '对外网站与证书',
};

const DATA_SOURCE_LABELS: Record<string, string> = {
  reverse_proxy_log: '反代访问日志',
  docker_logs: '容器日志',
  dual: '反代+容器双源',
  host_port_fw: '宿主端口/防火墙',
  admin_api: 'NewAPI 管理 API',
  container_inspect: '容器状态检查',
  site_probe: '对外网站拨测',
  skipped_overload: '过载降级跳过日志',
  none: '暂无日志源',
};

function threatMeta(level?: NewAPIThreatLevel): { label: string; tone: string } {
  switch (level) {
    case 'critical':
      return { label: '高危受攻', tone: 'danger' };
    case 'under_attack':
      return { label: '疑似受攻', tone: 'danger' };
    case 'elevated':
      return { label: '存在异常', tone: 'amber' };
    case 'safe':
      return { label: '安全平稳', tone: 'teal' };
    default:
      return { label: '待首次检测', tone: '' };
  }
}

function faultMeta(domain?: NewAPIFaultDomain): { label: string; tone: string } {
  switch (domain) {
    case 'healthy':
      return { label: '双视角健康', tone: 'teal' };
    case 'container_down':
      return { label: '容器停机/崩退', tone: 'danger' };
    case 'app_unresponsive':
      return { label: '应用进程假死', tone: 'danger' };
    case 'proxy_or_network_error':
      return { label: '反代/网络/CDN 故障', tone: 'danger' };
    case 'tls_warning':
      return { label: 'TLS 证书预警', tone: 'amber' };
    case 'degraded':
      return { label: '容器运行降级', tone: 'amber' };
    default:
      return { label: '待检测', tone: '' };
  }
}

function severityMeta(sev: AlertSeverity): { label: string; tone: string } {
  switch (sev) {
    case 'critical':
      return { label: '严重', tone: 'danger' };
    case 'warning':
      return { label: '预警', tone: 'amber' };
    default:
      return { label: '提示', tone: 'teal' };
  }
}

function statusMeta(st: AlertStatus): { label: string; tone: string } {
  switch (st) {
    case 'firing':
      return { label: '活跃中', tone: 'danger' };
    case 'acknowledged':
      return { label: '已知晓', tone: 'amber' };
    default:
      return { label: '已解决', tone: 'teal' };
  }
}

function formatUptimeSec(sec?: number): string {
  if (!sec || sec <= 0) return '—';
  const d = Math.floor(sec / 86400);
  const h = Math.floor((sec % 86400) / 3600);
  const m = Math.floor((sec % 3600) / 60);
  if (d > 0) return `${d}天 ${h}小时`;
  if (h > 0) return `${h}小时 ${m}分`;
  return `${Math.max(1, m)}分钟`;
}

// Compact SVG dual-line trend chart for latency or request/attack activity
const CompactTrendChart: React.FC<{
  title: string;
  subtitle?: string;
  series: NewAPISamplePoint[];
  lines: {
    key: string;
    label: string;
    color: string;
    dashed?: boolean;
    accessor: (p: NewAPISamplePoint) => number;
  }[];
  unit: string;
}> = ({ title, subtitle, series, lines, unit }) => {
  const width = 560;
  const height = 164;
  const padL = 44;
  const padR = 14;
  const padT = 14;
  const padB = 26;
  const plotW = width - padL - padR;
  const plotH = height - padT - padB;

  const maxVal = useMemo(() => {
    let m = 0;
    for (const pt of series) {
      for (const l of lines) {
        const v = l.accessor(pt);
        if (Number.isFinite(v) && v > m) m = v;
      }
    }
    if (m <= 0) return unit === 'ms' ? 100 : 10;
    return Math.ceil(m * 1.18);
  }, [series, lines, unit]);

  const buildPath = (accessor: (p: NewAPISamplePoint) => number) => {
    if (series.length === 0) return '';
    return series
      .map((pt, idx) => {
        const x =
          series.length === 1
            ? padL + plotW / 2
            : padL + (idx / (series.length - 1)) * plotW;
        const val = Math.max(0, accessor(pt));
        const y = padT + plotH - (val / maxVal) * plotH;
        return `${idx === 0 ? 'M' : 'L'}${x.toFixed(1)},${y.toFixed(1)}`;
      })
      .join(' ');
  };

  const latest = series.length > 0 ? series[series.length - 1] : null;
  const firstTs = series.length > 0 ? formatTimeShort(series[0].ts) : '';
  const midTs =
    series.length > 2 ? formatTimeShort(series[Math.floor(series.length / 2)].ts) : '';
  const lastTs = latest ? formatTimeShort(latest.ts) : '';

  return (
    <div className="mon-panel-card na-chart-card">
      <div className="mon-panel-head">
        <div>
          <div className="na-panel-title">{title}</div>
          {subtitle && <div className="na-panel-sub">{subtitle}</div>}
        </div>
        <div className="na-chart-legend">
          {lines.map((l) => (
            <span key={l.key} className="na-legend-item">
              <span
                className="na-legend-dot"
                style={{
                  background: l.color,
                  borderStyle: l.dashed ? 'dashed' : 'solid',
                }}
              />
              <span>{l.label}</span>
              {latest && (
                <strong className="mono tabular" style={{ color: l.color }}>
                  {Math.round(l.accessor(latest))}
                  {unit}
                </strong>
              )}
            </span>
          ))}
        </div>
      </div>

      {series.length === 0 ? (
        <div className="mon-empty-inline">暂无历史趋势数据，执行一次检测后自动绘制</div>
      ) : (
        <svg viewBox={`0 0 ${width} ${height}`} className="na-svg-chart" role="img" aria-label={title}>
          {[0, 0.5, 1].map((frac) => {
            const y = padT + plotH * (1 - frac);
            const labelVal = Math.round(maxVal * frac);
            return (
              <g key={frac}>
                <line
                  x1={padL}
                  y1={y}
                  x2={width - padR}
                  y2={y}
                  stroke="var(--border-subtle)"
                  strokeDasharray="3,3"
                />
                <text
                  x={padL - 6}
                  y={y + 3}
                  textAnchor="end"
                  fontSize="10"
                  fill="var(--text-muted)"
                  className="mono"
                >
                  {labelVal}
                </text>
              </g>
            );
          })}
          {lines.map((l) => {
            const d = buildPath(l.accessor);
            return (
              <path
                key={l.key}
                d={d}
                fill="none"
                stroke={l.color}
                strokeWidth={l.dashed ? 1.75 : 2.1}
                strokeDasharray={l.dashed ? '5,4' : undefined}
                strokeLinecap="round"
                strokeLinejoin="round"
              />
            );
          })}
          {firstTs && (
            <text x={padL} y={height - 6} fontSize="10" fill="var(--text-muted)" className="mono">
              {firstTs}
            </text>
          )}
          {midTs && (
            <text
              x={padL + plotW / 2}
              y={height - 6}
              textAnchor="middle"
              fontSize="10"
              fill="var(--text-muted)"
              className="mono"
            >
              {midTs}
            </text>
          )}
          {lastTs && (
            <text
              x={width - padR}
              y={height - 6}
              textAnchor="end"
              fontSize="10"
              fill="var(--text-muted)"
              className="mono"
            >
              {lastTs}
            </text>
          )}
        </svg>
      )}
    </div>
  );
};

interface MitigationModalTarget {
  ip: string;
  serverId: string;
  serverName: string;
  instanceName: string;
  isPrivateOrCDN: boolean;
  accessLogPath?: string;
  reason?: string;
}

interface InstanceFormState {
  id?: string;
  name: string;
  server_id: string;
  enabled: boolean;
  container_id: string;
  container_name: string;
  container_image: string;
  container_port: number;
  loopback_url: string;
  site_url: string;
  check_homepage: boolean;
  skip_tls_verify: boolean;
  custom_user_agent: string;
  custom_headers_text: string;
  clear_custom_headers: boolean;
  http_proxy_url: string;
  clear_http_proxy: boolean;
  has_http_proxy: boolean;
  reverse_proxy_type: string;
  access_log_path: string;
  sensitive_ports_text: string;
  trusted_ips_text: string;
  admin_api_endpoint: string;
  admin_token: string;
  clear_admin_token: boolean;
  has_admin_token: boolean;
  admin_user_id: number;
  auto_discovered: boolean;
  notes: string;
  inspect_now: boolean;
}

function emptyInstanceForm(defaultServerId = ''): InstanceFormState {
  return {
    name: '',
    server_id: defaultServerId,
    enabled: true,
    container_id: '',
    container_name: 'new-api',
    container_image: '',
    container_port: 3000,
    loopback_url: '',
    site_url: '',
    check_homepage: false,
    skip_tls_verify: false,
    custom_user_agent: '',
    custom_headers_text: '',
    clear_custom_headers: false,
    http_proxy_url: '',
    clear_http_proxy: false,
    has_http_proxy: false,
    reverse_proxy_type: 'auto',
    access_log_path: '',
    sensitive_ports_text: '3000, 3306, 5432, 6379, 2375, 8888, 9000',
    trusted_ips_text: '',
    admin_api_endpoint: '',
    admin_token: '',
    clear_admin_token: false,
    has_admin_token: false,
    admin_user_id: 1,
    auto_discovered: false,
    notes: '',
    inspect_now: true,
  };
}

function formFromCandidate(c: NewAPIDiscoveredCandidate): InstanceFormState {
  const base = emptyInstanceForm(c.server_id);
  const displayName = c.system_name
    ? `${c.system_name} (${c.server_name})`
    : `${c.server_name} · ${c.container_name}`;
  return {
    ...base,
    name: displayName,
    server_id: c.server_id,
    container_id: c.container_id || '',
    container_name: c.container_name,
    container_image: c.container_image || '',
    container_port: c.detected_port || 3000,
    site_url: c.inferred_site_url || '',
    reverse_proxy_type: c.inferred_proxy || 'auto',
    access_log_path: c.inferred_log_path || '',
    sensitive_ports_text: (c.sensitive_ports && c.sensitive_ports.length > 0
      ? c.sensitive_ports
      : [c.detected_port || 3000, 3306, 5432, 6379, 2375, 8888, 9000]
    ).join(', '),
    auto_discovered: true,
    inspect_now: true,
  };
}

function formFromInstance(inst: NewAPIInstanceView): InstanceFormState {
  return {
    id: inst.id,
    name: inst.name,
    server_id: inst.server_id,
    enabled: inst.enabled,
    container_id: inst.container_id || '',
    container_name: inst.container_name,
    container_image: inst.container_image || '',
    container_port: inst.container_port || 3000,
    loopback_url: inst.loopback_url || '',
    site_url: inst.site_url || '',
    check_homepage: inst.check_homepage,
    skip_tls_verify: inst.skip_tls_verify,
    custom_user_agent: inst.custom_user_agent || '',
    custom_headers_text: '',
    clear_custom_headers: false,
    http_proxy_url: '',
    clear_http_proxy: false,
    has_http_proxy: inst.has_http_proxy,
    reverse_proxy_type: inst.reverse_proxy_type || 'auto',
    access_log_path: inst.access_log_path || '',
    sensitive_ports_text: (inst.sensitive_ports || []).join(', '),
    trusted_ips_text: (inst.trusted_ips || []).join('\n'),
    admin_api_endpoint: inst.admin_api_endpoint || '',
    admin_token: '',
    clear_admin_token: false,
    has_admin_token: inst.has_admin_token,
    admin_user_id: inst.admin_user_id || 1,
    auto_discovered: inst.auto_discovered,
    notes: inst.notes || '',
    inspect_now: false,
  };
}

export const NewAPIMonitor: React.FC<NewAPIMonitorProps> = ({
  servers,
  onRunTerminalCommand,
  onDiagnoseWithAI,
  onOpenServerAlerts,
  onOpenQQBotNotifications,
  onBadgeChange,
  onNotify,
}) => {
  const [subTab, setSubTab] = useState<NewAPISubTab>('overview');
  const [overview, setOverview] = useState<NewAPIOverviewResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [discovering, setDiscovering] = useState(false);
  const [inspectingId, setInspectingId] = useState<string>('');
  const [inspectingAll, setInspectingAll] = useState(false);

  // Detail state
  const [selectedInstanceId, setSelectedInstanceId] = useState<string>('');
  const [detail, setDetail] = useState<NewAPIInstanceDetailResponse | null>(null);
  const [detailLoading, setDetailLoading] = useState(false);

  // Events filter state
  const [eventCatFilter, setEventCatFilter] = useState<string>('all');
  const [eventStatusFilter, setEventStatusFilter] = useState<string>('active');
  const [eventSeverityFilter, setEventSeverityFilter] = useState<string>('all');
  const [eventSearch, setEventSearch] = useState<string>('');

  // Modal state: Add/Edit instance
  const [modalOpen, setModalOpen] = useState(false);
  const [form, setForm] = useState<InstanceFormState>(() =>
    emptyInstanceForm(servers[0]?.id || '')
  );
  const [savingForm, setSavingForm] = useState(false);

  // Mitigation modal state
  const [mitigationTarget, setMitigationTarget] = useState<MitigationModalTarget | null>(null);

  // Policy draft state
  const [policyDraft, setPolicyDraft] = useState<NewAPISettingsView | null>(null);
  const [policyTrustedText, setPolicyTrustedText] = useState<string>('');
  const [policyCustomWebhook, setPolicyCustomWebhook] = useState<string>('');
  const [policyClearWebhook, setPolicyClearWebhook] = useState<boolean>(false);
  const [policyRuleCat, setPolicyRuleCat] = useState<string>('all');
  const [savingPolicy, setSavingPolicy] = useState(false);
  const [testingWebhook, setTestingWebhook] = useState(false);
  const bodyRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    bodyRef.current?.scrollTo({ top: 0 });
  }, [subTab]);

  const serverById = useMemo(() => {
    const m: Record<string, ServerView> = {};
    for (const s of servers) m[s.id] = s;
    return m;
  }, [servers]);

  const loadOverview = useCallback(
    async (silent = false) => {
      if (!silent) setLoading(true);
      try {
        const res = await api.getNewAPIOverview();
        setOverview(res);
        if (onBadgeChange) {
          onBadgeChange(res.kpi.active_events, res.kpi.undiscovered_count);
        }
        setPolicyDraft((prev) => {
          if (prev) return prev;
          setPolicyTrustedText((res.settings.trusted_ips || []).join('\n'));
          return res.settings;
        });
        if (!selectedInstanceId && res.instances.length > 0) {
          setSelectedInstanceId(res.instances[0].instance.id);
        }
      } catch (err) {
        if (!silent) {
          onNotify(err instanceof Error ? err.message : '加载 NewAPI 监控数据失败');
        }
      } finally {
        if (!silent) setLoading(false);
      }
    },
    [onBadgeChange, onNotify, selectedInstanceId]
  );

  const loadDetail = useCallback(
    async (instId: string) => {
      if (!instId) {
        setDetail(null);
        return;
      }
      setDetailLoading(true);
      try {
        const res = await api.getNewAPIInstanceDetail(instId);
        setDetail(res);
      } catch (err) {
        onNotify(err instanceof Error ? err.message : '加载实例详情失败');
      } finally {
        setDetailLoading(false);
      }
    },
    [onNotify]
  );

  useEffect(() => {
    void loadOverview(false);
    const timer = window.setInterval(() => {
      void loadOverview(true);
    }, 20000);
    return () => window.clearInterval(timer);
  }, [loadOverview]);

  useEffect(() => {
    if (subTab === 'detail' && selectedInstanceId) {
      void loadDetail(selectedInstanceId);
    }
  }, [subTab, selectedInstanceId, loadDetail]);

  const handleDiscover = async () => {
    setDiscovering(true);
    try {
      const res = await api.discoverNewAPI();
      onNotify(
        res.discoveries.length > 0
          ? `扫描完成：新发现 ${res.discoveries.length} 个未纳管 NewAPI 服务`
          : '全量扫描完成：未发现新的未纳管 NewAPI 实例'
      );
      await loadOverview(true);
    } catch (err) {
      onNotify(err instanceof Error ? err.message : '扫描失败');
    } finally {
      setDiscovering(false);
    }
  };

  const handleIgnoreDiscovery = async (cand: NewAPIDiscoveredCandidate) => {
    try {
      await api.ignoreNewAPIDiscovery(cand.key);
      onNotify(`已忽略 ${cand.server_name} 上的 ${cand.container_name}`);
      await loadOverview(true);
    } catch (err) {
      onNotify(err instanceof Error ? err.message : '忽略失败');
    }
  };

  const handleInspectAll = async () => {
    setInspectingAll(true);
    try {
      const res = await api.inspectNewAPI('', true);
      onNotify(`已完成 ${res.snapshots?.length || 0} 个 NewAPI 实例的安全检测`);
      await loadOverview(true);
      if (subTab === 'detail' && selectedInstanceId) {
        await loadDetail(selectedInstanceId);
      }
    } catch (err) {
      onNotify(err instanceof Error ? err.message : '批量检测失败');
    } finally {
      setInspectingAll(false);
    }
  };

  const handleInspectOne = async (instId: string) => {
    setInspectingId(instId);
    try {
      await api.inspectNewAPI(instId, true);
      onNotify('单实例安全与站点检测已完成');
      await loadOverview(true);
      if (subTab === 'detail' && selectedInstanceId === instId) {
        await loadDetail(instId);
      }
    } catch (err) {
      onNotify(err instanceof Error ? err.message : '检测失败');
    } finally {
      setInspectingId('');
    }
  };

  const openAddModal = (cand?: NewAPIDiscoveredCandidate) => {
    if (cand) {
      setForm(formFromCandidate(cand));
    } else {
      setForm(emptyInstanceForm(servers[0]?.id || ''));
    }
    setModalOpen(true);
  };

  const openEditModal = (inst: NewAPIInstanceView) => {
    setForm(formFromInstance(inst));
    setModalOpen(true);
  };

  const handleSaveInstance = async (e: React.FormEvent) => {
    e.preventDefault();
    setSavingForm(true);
    try {
      const parsedPorts = form.sensitive_ports_text
        .split(/[\s,，;；]+/)
        .map((s) => parseInt(s.trim(), 10))
        .filter((n) => Number.isFinite(n) && n >= 1 && n <= 65535);
      const parsedTrusted = form.trusted_ips_text
        .split(/[\n,，;；]+/)
        .map((s) => s.trim())
        .filter(Boolean);

      const customHeaders: Record<string, string> = {};
      for (const line of form.custom_headers_text.split('\n')) {
        const idx = line.indexOf(':');
        if (idx > 0) {
          const k = line.slice(0, idx).trim();
          const v = line.slice(idx + 1).trim();
          if (k && v) customHeaders[k] = v;
        }
      }

      const payload: NewAPIInstanceMutationPayload = {
        id: form.id,
        name: form.name.trim(),
        server_id: form.server_id,
        enabled: form.enabled,
        container_id: form.container_id.trim(),
        container_name: form.container_name.trim(),
        container_image: form.container_image.trim(),
        container_port: Number(form.container_port) || 3000,
        loopback_url: form.loopback_url.trim(),
        site_url: form.site_url.trim(),
        check_homepage: form.check_homepage,
        skip_tls_verify: form.skip_tls_verify,
        custom_user_agent: form.custom_user_agent.trim(),
        reverse_proxy_type: form.reverse_proxy_type,
        access_log_path: form.access_log_path.trim(),
        sensitive_ports: parsedPorts,
        trusted_ips: parsedTrusted,
        admin_api_endpoint: form.admin_api_endpoint.trim(),
        admin_user_id: Number(form.admin_user_id) || 1,
        auto_discovered: form.auto_discovered,
        notes: form.notes.trim(),
        inspect_now: form.inspect_now,
      };
      if (form.clear_custom_headers) {
        payload.clear_custom_headers = true;
      } else if (Object.keys(customHeaders).length > 0) {
        payload.custom_headers = customHeaders;
      }
      if (form.clear_http_proxy) {
        payload.clear_http_proxy = true;
      } else if (form.http_proxy_url.trim()) {
        payload.http_proxy_url = form.http_proxy_url.trim();
      }
      if (form.clear_admin_token) {
        payload.clear_admin_token = true;
      } else if (form.admin_token.trim()) {
        payload.admin_token = form.admin_token.trim();
      }

      const res = await api.upsertNewAPIInstance(payload);
      setModalOpen(false);
      onNotify(
        form.id
          ? `已更新 NewAPI 实例「${res.instance.name}」`
          : `已将「${res.instance.name}」加入 NewAPI 安全监控`
      );
      setSelectedInstanceId(res.instance.id);
      await loadOverview(true);
      if (subTab === 'detail') {
        await loadDetail(res.instance.id);
      }
    } catch (err) {
      onNotify(err instanceof Error ? err.message : '保存实例失败');
    } finally {
      setSavingForm(false);
    }
  };

  const handleDeleteInstance = async (inst: NewAPIInstanceView) => {
    if (!window.confirm(`确定从 NewAPI 安全监控中移除「${inst.name}」吗？（不会影响远端运行的容器本身）`)) {
      return;
    }
    try {
      await api.deleteNewAPIInstance(inst.id);
      onNotify(`已移除监控实例「${inst.name}」`);
      if (selectedInstanceId === inst.id) {
        setSelectedInstanceId('');
        setDetail(null);
      }
      await loadOverview(true);
    } catch (err) {
      onNotify(err instanceof Error ? err.message : '移除实例失败');
    }
  };

  const handleWhitelistIP = async (ip: string, instanceId = '') => {
    try {
      const res = await api.addNewAPIWhitelist(ip, instanceId);
      setPolicyDraft(res.settings);
      setPolicyTrustedText((res.settings.trusted_ips || []).join('\n'));
      onNotify(`已将 ${ip} 加入${instanceId ? '该实例' : '全局'}可信白名单`);
      await loadOverview(true);
    } catch (err) {
      onNotify(err instanceof Error ? err.message : '加入白名单失败');
    }
  };

  const handleEventStatus = async (ev: NewAPISecurityEvent, status: 'acknowledged' | 'resolved') => {
    try {
      await api.updateNewAPIEventStatus(ev.id, status);
      onNotify(status === 'acknowledged' ? '已确认知晓该安全事件（同步告警中心）' : '已标记解决该安全事件（同步告警中心）');
      await loadOverview(true);
      if (subTab === 'detail' && selectedInstanceId) {
        await loadDetail(selectedInstanceId);
      }
    } catch (err) {
      onNotify(err instanceof Error ? err.message : '状态更新失败');
    }
  };

  const handleClearResolved = async () => {
    try {
      const res = await api.clearResolvedNewAPIEvents();
      onNotify(`已清理 ${res.removed} 条已解决的历史安全事件`);
      await loadOverview(true);
    } catch (err) {
      onNotify(err instanceof Error ? err.message : '清理失败');
    }
  };

  const handleSavePolicy = async () => {
    if (!policyDraft) return;
    setSavingPolicy(true);
    try {
      const trusted = policyTrustedText
        .split(/[\n,，;；]+/)
        .map((s) => s.trim())
        .filter(Boolean);
      const res = await api.updateNewAPIPolicy({
        enabled: policyDraft.enabled,
        interval_sec: policyDraft.interval_sec,
        admin_api_interval_sec: policyDraft.admin_api_interval_sec,
        discovery_interval_min: policyDraft.discovery_interval_min,
        max_log_lines_per_sweep: policyDraft.max_log_lines_per_sweep,
        overload_cpu_threshold: policyDraft.overload_cpu_threshold,
        retention_points: policyDraft.retention_points,
        max_events: policyDraft.max_events,
        trusted_ips: trusted,
        sync_to_alert_center: policyDraft.sync_to_alert_center,
        notify_webhook: policyDraft.notify_webhook,
        reuse_monitor_webhook: policyDraft.reuse_monitor_webhook,
        reuse_ai_patrol_webhook: policyDraft.reuse_ai_patrol_webhook,
        notify_qqbot: policyDraft.notify_qqbot,
        custom_webhook_url: policyCustomWebhook.trim() || undefined,
        clear_custom_webhook: policyClearWebhook,
        rules: policyDraft.rules,
      });
      setPolicyDraft(res.settings);
      setPolicyTrustedText((res.settings.trusted_ips || []).join('\n'));
      setPolicyCustomWebhook('');
      setPolicyClearWebhook(false);
      onNotify('NewAPI 安全监控策略与检测规则已保存');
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
      const res = await api.testNewAPIWebhook({
        custom_webhook_url: policyCustomWebhook.trim(),
        reuse_monitor_webhook: policyDraft.reuse_monitor_webhook,
        reuse_ai_patrol_webhook: policyDraft.reuse_ai_patrol_webhook,
      });
      onNotify(res.message || '测试推送已发送');
    } catch (err) {
      onNotify(err instanceof Error ? err.message : '测试推送失败');
    } finally {
      setTestingWebhook(false);
    }
  };

  const handleDiagnoseEventWithAI = (ev: NewAPISecurityEvent) => {
    const prompt = [
      `请排查 NewAPI 安全监控触发的事件：【${ev.title}】`,
      `- 实例：${ev.instance_name}（主机：${ev.server_name}）`,
      `- 规则：${ev.rule_name}（级别：${ev.severity}，来源：${DATA_SOURCE_LABELS[ev.data_source] || ev.data_source}）`,
      `- 摘要：${ev.summary}`,
      ev.source_ips?.length ? `- 涉及来源 IP：${ev.source_ips.join(', ')}` : '',
      ev.target_paths?.length ? `- 目标路径：${ev.target_paths.join(', ')}` : '',
      ev.target_ports?.length ? `- 目标端口：${ev.target_ports.join(', ')}` : '',
      ev.evidence_samples?.length
        ? `- 脱敏日志证据：\n${ev.evidence_samples.slice(0, 4).map((l) => `  > ${l}`).join('\n')}`
        : '',
      `请以只读排查优先，判断是真实攻击还是误报/CDN回源，并给出不影响 NewAPI 正常业务的防护建议。`,
    ]
      .filter(Boolean)
      .join('\n');
    onDiagnoseWithAI(ev.server_id, prompt);
  };

  const handleDiagnoseAttackerWithAI = (
    attacker: NewAPIAttackerStat,
    serverId: string,
    instanceName: string
  ) => {
    const prompt = [
      `请分析针对 NewAPI 实例「${instanceName}」的高频可疑来源 IP：${attacker.ip}`,
      `- 攻击命中次数：${attacker.attack_hits}（总请求 ${attacker.total_hits}，登录失败 ${attacker.login_fails || 0}，API Key 失败 ${attacker.api_key_fails || 0}，扫描 ${attacker.scan_hits || 0}，敏感端口尝试 ${attacker.port_attempts || 0}，429 限流 ${attacker.rate_limited_429 || 0}）`,
      attacker.top_rules?.length ? `- 命中规则：${attacker.top_rules.join('、')}` : '',
      attacker.sample_paths?.length ? `- 目标路径：${attacker.sample_paths.join(', ')}` : '',
      attacker.is_private_or_cdn
        ? `- 注意：系统识别该 IP 疑似内网/反代/Cloudflare CDN 回源地址，请重点核查 X-Forwarded-For / real_ip 配置，切勿盲目封禁。`
        : '',
      `请只读排查反代日志与容器状态，并给出最安全且不干扰正常业务的限流或拦截方案。`,
    ]
      .filter(Boolean)
      .join('\n');
    onDiagnoseWithAI(serverId, prompt);
  };

  const buildMitigationCommands = (t: MitigationModalTarget) => {
    const ip = t.ip;
    const logPath = t.accessLogPath || '/var/log/nginx/access.log';
    return [
      {
        label: '1. 只读核查该 IP 近期访问日志（推荐先执行）',
        risk: 'readonly' as const,
        desc: '确认是否为真实攻击行为，排除正常业务调用或反代健康检查',
        cmd: `grep -F "${ip}" "${logPath}" 2>/dev/null | tail -n 30`,
      },
      {
        label: '2. 查看该 IP 当前活跃网络连接',
        risk: 'readonly' as const,
        desc: '确认该 IP 是否仍在持续建立并发连接或探测敏感端口',
        cmd: `ss -ntu state established dst "${ip}" 2>/dev/null || ss -ntu | grep -F "${ip}" | head -n 30`,
      },
      {
        label: '3. 通过 UFW 防火墙前置拦截该 IP（人工确认）',
        risk: 'mutating' as const,
        desc: '使用 ufw insert 1 确保优先于已有放行规则生效（仅在确认非 CDN/办公 IP 后执行）',
        cmd: `sudo ufw insert 1 deny from ${ip} to any comment 'NewAPI-Guard-block'`,
      },
      {
        label: '4. 通过 iptables 临时封禁该 IP（人工确认）',
        risk: 'mutating' as const,
        desc: '不依赖 UFW 的通用 Linux 内核防火墙拦截命令',
        cmd: `sudo iptables -I INPUT -s ${ip} -j DROP`,
      },
      {
        label: '5. Nginx 反代限流 / 单 IP 封禁配置片段（复制使用）',
        risk: 'readonly' as const,
        desc: '相比主机级封禁更平滑，可在站点 server {} 内添加后 nginx -t && nginx -s reload',
        cmd: `# 在对应站点 Nginx server {} 或黑名单文件中加入：\ndeny ${ip};`,
      },
    ];
  };

  const filteredEvents = useMemo(() => {
    const all = overview?.events || [];
    const q = eventSearch.trim().toLowerCase();
    return all.filter((ev) => {
      if (eventCatFilter !== 'all' && ev.category !== eventCatFilter) return false;
      if (eventSeverityFilter !== 'all' && ev.severity !== eventSeverityFilter) return false;
      if (eventStatusFilter === 'active' && ev.status === 'resolved') return false;
      if (
        eventStatusFilter !== 'all' &&
        eventStatusFilter !== 'active' &&
        ev.status !== eventStatusFilter
      ) {
        return false;
      }
      if (q) {
        const hay = [
          ev.title,
          ev.summary,
          ev.instance_name,
          ev.server_name,
          ev.rule_name,
          ...(ev.source_ips || []),
          ...(ev.target_paths || []),
        ]
          .join(' ')
          .toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [overview, eventCatFilter, eventSeverityFilter, eventStatusFilter, eventSearch]);

  const kpi = overview?.kpi;
  const runtime = overview?.runtime;
  const discoveries = overview?.discoveries || [];
  const instances = overview?.instances || [];
  const topAttackers = overview?.top_attackers || [];

  const openInstanceDetail = (instId: string) => {
    setSelectedInstanceId(instId);
    setSubTab('detail');
    void loadDetail(instId);
  };

  return (
    <div className="workspace-surface na-page">
      {/* Top Page Header */}
      <header className="page-header">
        <div>
          <div style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
            <h1 className="page-title" style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
              <ShieldAlert size={20} style={{ color: 'var(--accent-teal)' }} />
              NewAPI 安全监控
            </h1>
            {runtime && (
              <span className={`tag-chip ${runtime.enabled ? 'teal' : ''}`}>
                <Activity size={11} />
                {runtime.enabled
                  ? `7×24 零干扰防护 · 每 ${runtime.interval_sec}s`
                  : '后台巡检已暂停'}
              </span>
            )}
            {runtime && (
              <span className="tag-chip" title="当宿主机 CPU 超过阈值或 NewAPI 响应压力过高时，自动跳过重型日志扫描与管理 API 轮询，保证绝不影响正常业务">
                <ShieldCheck size={11} />
                过载自保护 CPU&gt;{runtime.overload_cpu_threshold}%
              </span>
            )}
          </div>
          <p className="page-subtitle">
            自动发现服务器 NewAPI 实例 · 容器运行监测 · 对外网站与本地回环双视角拨测 · 6 大维度异常请求与敏感端口攻击检测
          </p>
        </div>

        <div className="page-header-actions">
          <button
            type="button"
            id="na-discover-btn"
            className="btn btn-sm"
            disabled={discovering}
            onClick={() => void handleDiscover()}
            title="只读扫描全部主机 Docker 容器与 Nginx/Caddy 反代配置，自动发现未纳管的 NewAPI 服务"
          >
            <Radar size={14} className={discovering ? 'spin' : ''} />
            {discovering ? '扫描发现中...' : '扫描发现 NewAPI'}
          </button>
          <button
            type="button"
            id="na-inspect-all-btn"
            className="btn btn-sm"
            disabled={inspectingAll || instances.length === 0}
            onClick={() => void handleInspectAll()}
          >
            <RefreshCw size={14} className={inspectingAll ? 'spin' : ''} />
            {inspectingAll ? '检测中...' : '全部立即检测'}
          </button>
          <button
            type="button"
            id="na-add-instance-btn"
            className="btn btn-sm btn-primary"
            onClick={() => openAddModal()}
          >
            <Plus size={14} /> 添加监控实例
          </button>
        </div>
      </header>

      {/* Sub-navigation Tabs */}
      <div className="na-subtabs-bar">
        <div className="group-pills">
          <button
            type="button"
            id="na-tab-overview"
            className={`group-pill ${subTab === 'overview' ? 'active' : ''}`}
            onClick={() => setSubTab('overview')}
          >
            <Shield size={13} /> 安全态势总览
            {discoveries.length > 0 && (
              <span className="na-pill-count amber">{discoveries.length} 新发现</span>
            )}
          </button>
          <button
            type="button"
            id="na-tab-detail"
            className={`group-pill ${subTab === 'detail' ? 'active' : ''}`}
            onClick={() => {
              setSubTab('detail');
              if (selectedInstanceId) void loadDetail(selectedInstanceId);
            }}
          >
            <Eye size={13} /> 实例深度透视
          </button>
          <button
            type="button"
            id="na-tab-events"
            className={`group-pill ${subTab === 'events' ? 'active' : ''}`}
            onClick={() => setSubTab('events')}
          >
            <AlertTriangle size={13} /> 攻击事件总流
            {(kpi?.active_events || 0) > 0 && (
              <span className="na-pill-count danger">{kpi?.active_events}</span>
            )}
          </button>
          <button
            type="button"
            id="na-tab-policy"
            className={`group-pill ${subTab === 'policy' ? 'active' : ''}`}
            onClick={() => {
              if (overview) {
                setPolicyDraft(overview.settings);
                setPolicyTrustedText((overview.settings.trusted_ips || []).join('\n'));
              }
              setSubTab('policy');
            }}
          >
            <Settings2 size={13} /> 规则与零干扰策略
          </button>
        </div>

        <div className="na-subtabs-right">
          {runtime?.last_sweep_at && (
            <span className="na-meta-muted mono">
              <Clock size={12} /> 最近巡检：{formatDateTime(runtime.last_sweep_at)}
            </span>
          )}
          <button
            type="button"
            className="btn btn-xs btn-ghost"
            onClick={() => onOpenServerAlerts()}
            title="前往统一告警中心查看全部联动告警"
          >
            <Bell size={12} /> 告警中心联动
          </button>
        </div>
      </div>

      {/* Main Content */}
      <div className="page-body na-body" ref={bodyRef}>
        {loading && !overview ? (
          <div className="empty-state">
            <RefreshCw size={24} className="spin" />
            <p>正在加载 NewAPI 安全态势...</p>
          </div>
        ) : (
          <>
            {/* ============================================================= */}
            {/* TAB 1: OVERVIEW                                               */}
            {/* ============================================================= */}
            {subTab === 'overview' && (
              <div className="na-stack">
                {/* Auto-Discovery Prompt Banner (Requirement 1) */}
                {discoveries.length > 0 && (
                  <section className="na-discovery-banner" id="na-discovery-banner">
                    <div className="na-discovery-head">
                      <div className="na-discovery-title">
                        <Radar size={16} style={{ color: 'var(--accent-teal)' }} />
                        <span>
                          自动发现 <strong>{discoveries.length}</strong> 个尚未纳入安全监控的 NewAPI 服务
                        </span>
                        <span className="tag-chip teal">零侵入自动识别</span>
                      </div>
                      <span className="na-panel-sub">
                        已自动推断容器端口、反代域名与访问日志路径，核对后可一键加入 7×24 攻击监控
                      </span>
                    </div>

                    <div className="na-discovery-list">
                      {discoveries.map((cand) => (
                        <div key={cand.key} className="na-discovery-item">
                          <div className="na-discovery-info">
                            <div className="na-discovery-row-top">
                              <span className="tag-chip">
                                <Server size={11} /> {cand.server_name} ({cand.server_host})
                              </span>
                              <strong className="mono">{cand.container_name}</strong>
                              <span className={`tag-chip ${cand.container_state === 'running' ? 'teal' : 'amber'}`}>
                                {cand.container_state}
                              </span>
                              <span className="tag-chip mono">:{cand.detected_port}</span>
                              {cand.api_status_version && (
                                <span className="tag-chip mono">{cand.api_status_version}</span>
                              )}
                              <span className={`tag-chip ${cand.confidence === 'high' ? 'teal' : 'amber'}`}>
                                {cand.confidence === 'high' ? '高置信匹配' : '疑似匹配'}
                              </span>
                            </div>
                            <div className="na-discovery-meta">
                              {cand.container_image && (
                                <span className="mono">镜像: {cand.container_image}</span>
                              )}
                              {cand.inferred_site_url && (
                                <span className="mono" style={{ color: 'var(--accent-teal)' }}>
                                  推断站点: {cand.inferred_site_url}
                                </span>
                              )}
                              {cand.inferred_log_path && (
                                <span className="mono">反代日志: {cand.inferred_log_path}</span>
                              )}
                            </div>
                            <div className="na-discovery-reasons">
                              {cand.match_reasons.map((r, idx) => (
                                <span key={idx} className="na-reason-pill">
                                  ✓ {r}
                                </span>
                              ))}
                            </div>
                          </div>

                          <div className="na-discovery-actions">
                            <button
                              type="button"
                              className="btn btn-sm btn-teal"
                              onClick={() => openAddModal(cand)}
                            >
                              <Plus size={13} /> 一键加入安全监控
                            </button>
                            <button
                              type="button"
                              className="btn btn-sm btn-ghost"
                              onClick={() => void handleIgnoreDiscovery(cand)}
                            >
                              忽略
                            </button>
                          </div>
                        </div>
                      ))}
                    </div>
                  </section>
                )}

                {/* KPI Strip */}
                <section className="mon-kpi-grid na-kpi-grid">
                  <div className="mon-kpi-card">
                    <div className="mon-kpi-top">
                      <span>纳管 NewAPI 实例</span>
                      <Box size={15} style={{ color: 'var(--accent-teal)' }} />
                    </div>
                    <div className="mon-kpi-value tabular">
                      {kpi?.healthy_containers ?? 0}
                      <span className="mon-kpi-denom"> / {kpi?.total_instances ?? 0}</span>
                    </div>
                    <div className="mon-kpi-foot">
                      {(kpi?.abnormal_containers || 0) > 0 ? (
                        <span style={{ color: 'var(--danger-text)' }}>
                          {kpi?.abnormal_containers} 个容器状态异常
                        </span>
                      ) : (
                        <span>全部纳管容器运行健康</span>
                      )}
                    </div>
                  </div>

                  <div className="mon-kpi-card">
                    <div className="mon-kpi-top">
                      <span>对外网站可用性</span>
                      <Globe size={15} style={{ color: 'var(--accent-teal)' }} />
                    </div>
                    <div className="mon-kpi-value tabular">
                      {kpi?.healthy_sites ?? 0}
                      <span className="mon-kpi-denom">
                        {' '}
                        / {(kpi?.healthy_sites ?? 0) + (kpi?.abnormal_sites ?? 0)}
                      </span>
                    </div>
                    <div className="mon-kpi-foot">
                      {(kpi?.abnormal_sites || 0) > 0 ? (
                        <span style={{ color: 'var(--danger-text)' }}>
                          {kpi?.abnormal_sites} 个站点不可达/异常
                        </span>
                      ) : (kpi?.expiring_tls_count || 0) > 0 ? (
                        <span style={{ color: 'var(--amber-text)' }}>
                          {kpi?.expiring_tls_count} 个 TLS 证书临期
                        </span>
                      ) : (
                        <span>对外站点与 TLS 证书正常</span>
                      )}
                    </div>
                  </div>

                  <div className="mon-kpi-card">
                    <div className="mon-kpi-top">
                      <span>活跃攻击 / 异常事件</span>
                      <ShieldAlert
                        size={15}
                        style={{
                          color:
                            (kpi?.active_events || 0) > 0
                              ? 'var(--danger-text)'
                              : 'var(--accent-teal)',
                        }}
                      />
                    </div>
                    <div
                      className="mon-kpi-value tabular"
                      style={{
                        color:
                          (kpi?.active_events || 0) > 0
                            ? 'var(--danger-text)'
                            : 'var(--text-primary)',
                      }}
                    >
                      {kpi?.active_events ?? 0}
                    </div>
                    <div className="mon-kpi-foot">
                      {(kpi?.critical_events || 0) > 0 ? (
                        <span style={{ color: 'var(--danger-text)' }}>
                          含 {kpi?.critical_events} 条严重级告警
                        </span>
                      ) : (
                        <span>无严重攻击告警</span>
                      )}
                    </div>
                  </div>

                  <div className="mon-kpi-card">
                    <div className="mon-kpi-top">
                      <span>窗口异常请求 / 攻击源 IP</span>
                      <Network size={15} style={{ color: 'var(--amber-text)' }} />
                    </div>
                    <div className="mon-kpi-value tabular">
                      {kpi?.window_attack_hits ?? 0}
                      <span className="mon-kpi-denom"> 次</span>
                    </div>
                    <div className="mon-kpi-foot">
                      <span>
                        锁定 {kpi?.unique_attacker_ips ?? 0} 个可疑 IP · 总流量{' '}
                        {kpi?.window_requests ?? 0} req
                      </span>
                    </div>
                  </div>

                  <div className="mon-kpi-card">
                    <div className="mon-kpi-top">
                      <span>零干扰过载自保护</span>
                      <ShieldCheck size={15} style={{ color: 'var(--accent-teal)' }} />
                    </div>
                    <div className="mon-kpi-value tabular">
                      {(kpi?.load_shedding_count || 0) > 0 ? (
                        <span style={{ color: 'var(--amber-text)' }}>
                          {kpi?.load_shedding_count} 降级
                        </span>
                      ) : (
                        <span style={{ color: 'var(--accent-teal)' }}>正常</span>
                      )}
                    </div>
                    <div className="mon-kpi-foot">
                      {(kpi?.load_shedding_count || 0) > 0
                        ? '已自动跳过重型日志扫描保护业务'
                        : '只读增量采集 · 零自动封禁'}
                    </div>
                  </div>
                </section>

                {/* Monitored NewAPI Instances Grid */}
                <section className="mon-panel-card">
                  <div className="mon-panel-head">
                    <div>
                      <div className="na-panel-title">纳管 NewAPI 实例安全态势</div>
                      <div className="na-panel-sub">
                        单卡片同时观测容器健康、外部网站与本地回环故障域、攻击威胁指数与可选业务额度
                      </div>
                    </div>
                    <span className="tag-chip">{instances.length} 个实例</span>
                  </div>

                  {instances.length === 0 ? (
                    <div className="empty-state" style={{ padding: '36px 20px' }}>
                      <Shield size={28} style={{ color: 'var(--text-muted)' }} />
                      <p style={{ margin: '10px 0 4px', fontWeight: 600 }}>
                        尚未添加任何 NewAPI 安全监控实例
                      </p>
                      <p style={{ margin: '0 0 14px', color: 'var(--text-muted)', fontSize: 13 }}>
                        点击上方「扫描发现 NewAPI」自动发现服务器上的容器，或手动添加需要防护的 NewAPI 实例。
                      </p>
                      <div style={{ display: 'flex', gap: 8 }}>
                        <button
                          type="button"
                          className="btn btn-sm btn-teal"
                          onClick={() => void handleDiscover()}
                          disabled={discovering}
                        >
                          <Radar size={14} /> 立即自动扫描
                        </button>
                        <button
                          type="button"
                          className="btn btn-sm btn-primary"
                          onClick={() => openAddModal()}
                        >
                          <Plus size={14} /> 手动添加实例
                        </button>
                      </div>
                    </div>
                  ) : (
                    <div className="na-instance-grid">
                      {instances.map((item: NewAPIInstanceCardItem) => {
                        const { instance, snapshot } = item;
                        const tm = threatMeta(snapshot?.threat_level);
                        const fm = faultMeta(snapshot?.fault_domain);
                        const ctr = snapshot?.container;
                        const site = snapshot?.site;
                        const loop = snapshot?.loopback;

                        return (
                          <article
                            key={instance.id}
                            className={`na-instance-card ${
                              snapshot?.threat_level === 'critical' ||
                              snapshot?.fault_domain === 'container_down' ||
                              snapshot?.fault_domain === 'proxy_or_network_error'
                                ? 'is-critical'
                                : snapshot?.threat_level === 'under_attack' ||
                                    snapshot?.threat_level === 'elevated'
                                  ? 'is-warning'
                                  : ''
                            }`}
                          >
                            <div className="na-inst-card-head">
                              <div className="na-inst-title-wrap">
                                <div className="na-inst-title-row">
                                  <strong className="na-inst-name">{instance.name}</strong>
                                  <span className={`tag-chip ${tm.tone}`}>{tm.label}</span>
                                  <span className={`tag-chip ${fm.tone}`}>{fm.label}</span>
                                  {snapshot?.load_shedding_active && (
                                    <span className="tag-chip amber" title={snapshot.load_shedding_reason}>
                                      过载降级保护中
                                    </span>
                                  )}
                                </div>
                                <div className="na-inst-sub mono">
                                  <span>
                                    {item.server_name || instance.server_id} ({item.server_host})
                                  </span>
                                  <span>·</span>
                                  <span>容器: {instance.container_name || '—'}</span>
                                  <span>:{instance.container_port}</span>
                                  {site?.api_version && (
                                    <>
                                      <span>·</span>
                                      <span>{site.api_version}</span>
                                    </>
                                  )}
                                </div>
                              </div>

                              <div className="na-inst-actions">
                                <button
                                  type="button"
                                  className="btn btn-xs btn-teal"
                                  onClick={() => openInstanceDetail(instance.id)}
                                >
                                  <Eye size={12} /> 透视
                                </button>
                                <button
                                  type="button"
                                  className="btn btn-xs"
                                  disabled={inspectingId === instance.id}
                                  onClick={() => void handleInspectOne(instance.id)}
                                  title="立即执行安全检测"
                                >
                                  <RefreshCw
                                    size={12}
                                    className={inspectingId === instance.id ? 'spin' : ''}
                                  />
                                </button>
                                <button
                                  type="button"
                                  className="btn btn-xs btn-ghost"
                                  onClick={() => openEditModal(instance)}
                                  title="编辑配置"
                                >
                                  <Edit3 size={12} />
                                </button>
                                <button
                                  type="button"
                                  className="btn btn-xs btn-ghost"
                                  onClick={() => void handleDeleteInstance(instance)}
                                  title="移除监控"
                                >
                                  <Trash2 size={12} />
                                </button>
                              </div>
                            </div>

                            {/* 3-Column Health Matrix: Container / External Site / Attack Window */}
                            <div className="na-inst-metrics">
                              {/* Container */}
                              <div className="na-metric-box">
                                <div className="na-metric-box-label">
                                  <Box size={12} /> 容器运行状态
                                </div>
                                {ctr ? (
                                  <>
                                    <div className="na-metric-box-main">
                                      <span
                                        className={`na-dot ${
                                          ctr.running && !ctr.oom_killed && ctr.health !== 'unhealthy'
                                            ? 'ok'
                                            : 'danger'
                                        }`}
                                      />
                                      <strong className="mono">{ctr.status_text || ctr.state}</strong>
                                    </div>
                                    <div className="na-metric-box-sub mono">
                                      重启 {ctr.restart_count}
                                      {ctr.restart_delta > 0 ? ` (+${ctr.restart_delta})` : ''} · CPU{' '}
                                      {(ctr.cpu_percent || 0).toFixed(1)}% · 内存{' '}
                                      {(ctr.mem_used_mb || 0).toFixed(0)}MB
                                    </div>
                                  </>
                                ) : (
                                  <div className="na-metric-box-sub">待首次采集</div>
                                )}
                              </div>

                              {/* Website + Loopback */}
                              <div className="na-metric-box">
                                <div className="na-metric-box-label">
                                  <Globe size={12} /> 对外网站 / 回环对比
                                </div>
                                {site?.configured ? (
                                  <>
                                    <div className="na-metric-box-main">
                                      <span
                                        className={`na-dot ${
                                          site.reachable && site.api_status_ok ? 'ok' : 'danger'
                                        }`}
                                      />
                                      <strong className="mono">
                                        {site.reachable
                                          ? `HTTP ${site.status_code} · ${site.latency_ms}ms`
                                          : '外部不可达'}
                                      </strong>
                                      {site.tls_enabled && site.tls_expiry_at && (
                                        <span
                                          className={`tag-chip ${
                                            !site.tls_valid || site.tls_days_left <= 3
                                              ? 'danger'
                                              : site.tls_days_left <= 14
                                                ? 'amber'
                                                : 'teal'
                                          }`}
                                          style={{ fontSize: 10.5, padding: '1px 6px' }}
                                        >
                                          TLS {site.tls_days_left}天
                                        </span>
                                      )}
                                    </div>
                                    <div className="na-metric-box-sub mono">
                                      回环:{' '}
                                      {loop?.checked
                                        ? loop.reachable && loop.api_status_ok
                                          ? `正常 ${loop.latency_ms}ms`
                                          : `异常(${loop.status_code || loop.error || 'err'})`
                                        : '—'}{' '}
                                      · {site.url}
                                    </div>
                                  </>
                                ) : (
                                  <div className="na-metric-box-sub">
                                    未配置对外 URL（仅容器+回环监控）
                                  </div>
                                )}
                              </div>

                              {/* Attacks & Business */}
                              <div className="na-metric-box">
                                <div className="na-metric-box-label">
                                  <ShieldAlert size={12} /> 异常请求与威胁指数
                                </div>
                                {snapshot ? (
                                  <>
                                    <div className="na-metric-box-main">
                                      <strong
                                        className="mono tabular"
                                        style={{
                                          color:
                                            snapshot.threat_score >= 70
                                              ? 'var(--danger-text)'
                                              : snapshot.threat_score >= 30
                                                ? 'var(--amber-text)'
                                                : 'var(--accent-teal)',
                                        }}
                                      >
                                        威胁分 {snapshot.threat_score}/100
                                      </strong>
                                      {snapshot.active_event_count > 0 && (
                                        <span className="tag-chip danger" style={{ fontSize: 10.5, padding: '1px 6px' }}>
                                          {snapshot.active_event_count} 条活跃事件
                                        </span>
                                      )}
                                    </div>
                                    <div className="na-metric-box-sub mono">
                                      登录失败 {snapshot.window_login_fail} · Key爆破{' '}
                                      {snapshot.window_api_key_fail} · 扫描 {snapshot.window_scan_hits} ·
                                      端口试探 {snapshot.window_port_attempts}
                                    </div>
                                  </>
                                ) : (
                                  <div className="na-metric-box-sub">待首次扫描日志</div>
                                )}
                              </div>
                            </div>

                            {/* Fault Summary & Business Footer */}
                            {snapshot && (
                              <div className="na-inst-foot">
                                <span className="na-inst-fault-text">
                                  {snapshot.fault_summary}
                                </span>
                                <div className="na-inst-foot-tags">
                                  <span className="tag-chip" style={{ fontSize: 10.5 }}>
                                    数据源: {DATA_SOURCE_LABELS[snapshot.log_source_used || 'none'] || snapshot.log_source_used}
                                  </span>
                                  {instance.has_admin_token && snapshot.business.enabled && (
                                    <span className="tag-chip teal" style={{ fontSize: 10.5 }}>
                                      <KeyRound size={10} /> 业务监控: 额度 {snapshot.business.window_quota_used.toLocaleString()} · 渠道 {snapshot.business.total_channels}
                                      {snapshot.business.auto_disabled_channels > 0
                                        ? ` (${snapshot.business.auto_disabled_channels}自动禁用)`
                                        : ''}
                                    </span>
                                  )}
                                  <span className="na-meta-muted mono">
                                    {formatDateTime(snapshot.collected_at)}
                                  </span>
                                </div>
                              </div>
                            )}
                          </article>
                        );
                      })}
                    </div>
                  )}
                </section>

                {/* Bottom Two-Column: Global Top Attackers + Recent Active Events */}
                <div className="mon-two-col">
                  {/* Top Attacker IPs */}
                  <section className="mon-panel-card">
                    <div className="mon-panel-head">
                      <div>
                        <div className="na-panel-title">可疑攻击来源 IP Top 榜</div>
                        <div className="na-panel-sub">
                          绝不后台自动封禁 · 支持白名单、生成命令跳终端人工确认、AI 深度排查
                        </div>
                      </div>
                      <span className="tag-chip">{topAttackers.length} 个 IP</span>
                    </div>

                    {topAttackers.length === 0 ? (
                      <div className="mon-empty-inline">
                        当前窗口未检测到高频攻击源 IP，服务运行安全
                      </div>
                    ) : (
                      <div className="na-table-scroll">
                        <table className="data-table na-compact-table">
                          <thead>
                            <tr>
                              <th>来源 IP</th>
                              <th>命中行为</th>
                              <th>异常次数</th>
                              <th style={{ textAlign: 'right' }}>安全处置</th>
                            </tr>
                          </thead>
                          <tbody>
                            {topAttackers.slice(0, 8).map((att) => {
                              const firstInst = instances[0];
                              const sev = severityMeta(att.max_severity);
                              return (
                                <tr key={att.ip}>
                                  <td>
                                    <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
                                      <span className="mono" style={{ fontWeight: 600 }}>
                                        {att.ip}
                                      </span>
                                      <span className={`tag-chip ${sev.tone}`} style={{ fontSize: 10, padding: '1px 5px' }}>
                                        {sev.label}
                                      </span>
                                      {att.is_private_or_cdn && (
                                        <span
                                          className="tag-chip amber"
                                          style={{ fontSize: 10, padding: '1px 5px' }}
                                          title="该 IP 属于内网或已知 Cloudflare CDN 网段，切勿直接防火墙封禁"
                                        >
                                          疑似内网/CDN
                                        </span>
                                      )}
                                    </div>
                                  </td>
                                  <td>
                                    <div style={{ display: 'flex', gap: 4, flexWrap: 'wrap' }}>
                                      {(att.top_rules || []).slice(0, 3).map((r) => (
                                        <span key={r} className="tag-chip" style={{ fontSize: 10.5, padding: '1px 6px' }}>
                                          {r}
                                        </span>
                                      ))}
                                    </div>
                                  </td>
                                  <td className="mono tabular" style={{ fontWeight: 600 }}>
                                    {att.attack_hits}
                                  </td>
                                  <td style={{ textAlign: 'right', whiteSpace: 'nowrap' }}>
                                    <button
                                      type="button"
                                      className="btn btn-xs btn-ghost"
                                      onClick={() => void handleWhitelistIP(att.ip)}
                                      title="确认是合法 IP，加入全局白名单"
                                    >
                                      白名单
                                    </button>
                                    {firstInst && (
                                      <>
                                        <button
                                          type="button"
                                          className="btn btn-xs"
                                          onClick={() =>
                                            setMitigationTarget({
                                              ip: att.ip,
                                              serverId: firstInst.instance.server_id,
                                              serverName: firstInst.server_name,
                                              instanceName: firstInst.instance.name,
                                              isPrivateOrCDN: !!att.is_private_or_cdn,
                                              accessLogPath:
                                                firstInst.snapshot?.resolved_log_path ||
                                                firstInst.instance.access_log_path,
                                              reason: (att.top_rules || []).join('、'),
                                            })
                                          }
                                        >
                                          <Terminal size={11} /> 处置
                                        </button>
                                        <button
                                          type="button"
                                          className="btn btn-xs btn-ghost"
                                          onClick={() =>
                                            handleDiagnoseAttackerWithAI(
                                              att,
                                              firstInst.instance.server_id,
                                              firstInst.instance.name
                                            )
                                          }
                                          title="带入攻击上下文交给 AI 智能运维排查"
                                        >
                                          <Bot size={11} />
                                        </button>
                                      </>
                                    )}
                                  </td>
                                </tr>
                              );
                            })}
                          </tbody>
                        </table>
                      </div>
                    )}
                  </section>

                  {/* Recent Security Events */}
                  <section className="mon-panel-card">
                    <div className="mon-panel-head">
                      <div>
                        <div className="na-panel-title">最新安全告警与异常事件</div>
                        <div className="na-panel-sub">
                          日志证据已自动脱敏（隐藏 sk- 密钥/Token/密码），双向同步至告警中心
                        </div>
                      </div>
                      <button
                        type="button"
                        className="btn btn-xs btn-ghost"
                        onClick={() => setSubTab('events')}
                      >
                        查看全部 ({overview?.events.length || 0})
                      </button>
                    </div>

                    {(overview?.events || []).length === 0 ? (
                      <div className="mon-empty-inline">
                        暂无异常或攻击告警事件
                      </div>
                    ) : (
                      <div className="na-mini-events">
                        {(overview?.events || []).slice(0, 6).map((ev) => {
                          const sev = severityMeta(ev.severity);
                          const st = statusMeta(ev.status);
                          return (
                            <div key={ev.id} className="na-mini-event-row">
                              <div className="na-mini-event-top">
                                <span className={`tag-chip ${sev.tone}`} style={{ fontSize: 10.5 }}>
                                  {sev.label}
                                </span>
                                <span className={`tag-chip ${st.tone}`} style={{ fontSize: 10.5 }}>
                                  {st.label}
                                </span>
                                <strong className="na-mini-event-title">{ev.title}</strong>
                                <span className="na-meta-muted mono" style={{ marginLeft: 'auto' }}>
                                  {formatTimeShort(ev.last_seen_at)}
                                </span>
                              </div>
                              <div className="na-mini-event-desc">{ev.summary}</div>
                              <div className="na-mini-event-foot">
                                <span className="tag-chip" style={{ fontSize: 10.5 }}>
                                  {ev.instance_name}
                                </span>
                                {ev.metric_text && (
                                  <span className="tag-chip mono" style={{ fontSize: 10.5 }}>
                                    {ev.metric_text}
                                  </span>
                                )}
                                <div style={{ marginLeft: 'auto', display: 'flex', gap: 4 }}>
                                  {ev.status === 'firing' && (
                                    <button
                                      type="button"
                                      className="btn btn-xs btn-ghost"
                                      onClick={() => void handleEventStatus(ev, 'acknowledged')}
                                    >
                                      知晓
                                    </button>
                                  )}
                                  {ev.status !== 'resolved' && (
                                    <button
                                      type="button"
                                      className="btn btn-xs btn-ghost"
                                      onClick={() => void handleEventStatus(ev, 'resolved')}
                                    >
                                      解决
                                    </button>
                                  )}
                                  <button
                                    type="button"
                                    className="btn btn-xs btn-ghost"
                                    onClick={() => handleDiagnoseEventWithAI(ev)}
                                    title="AI 排查"
                                  >
                                    <Bot size={11} /> AI 排查
                                  </button>
                                </div>
                              </div>
                            </div>
                          );
                        })}
                      </div>
                    )}
                  </section>
                </div>
              </div>
            )}

            {/* ============================================================= */}
            {/* TAB 2: INSTANCE DETAIL & THREAT ANALYSIS                      */}
            {/* ============================================================= */}
            {subTab === 'detail' && (
              <div className="na-stack">
                {instances.length === 0 ? (
                  <div className="empty-state">
                    <p>请先添加或从自动发现中纳管至少一个 NewAPI 实例</p>
                  </div>
                ) : (
                  <>
                    {/* Instance Picker Bar */}
                    <div className="na-detail-toolbar">
                      <div style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
                        <span className="field-label" style={{ margin: 0 }}>
                          选择实例：
                        </span>
                        <select
                          className="input"
                          style={{ width: 280 }}
                          value={selectedInstanceId}
                          onChange={(e) => {
                            setSelectedInstanceId(e.target.value);
                            void loadDetail(e.target.value);
                          }}
                        >
                          {instances.map((it) => (
                            <option key={it.instance.id} value={it.instance.id}>
                              {it.instance.name} ({it.server_name} · {it.instance.container_name})
                            </option>
                          ))}
                        </select>
                      </div>
                      {detail && (
                        <div style={{ display: 'flex', gap: 8 }}>
                          <button
                            type="button"
                            className="btn btn-sm"
                            disabled={inspectingId === detail.instance.id}
                            onClick={() => void handleInspectOne(detail.instance.id)}
                          >
                            <RefreshCw
                              size={13}
                              className={inspectingId === detail.instance.id ? 'spin' : ''}
                            />
                            立即深度检测
                          </button>
                          <button
                            type="button"
                            className="btn btn-sm btn-ghost"
                            onClick={() => openEditModal(detail.instance)}
                          >
                            <Edit3 size={13} /> 编辑实例配置
                          </button>
                        </div>
                      )}
                    </div>

                    {detailLoading || !detail ? (
                      <div className="empty-state">
                        <RefreshCw size={22} className="spin" />
                        <p>加载实例安全透视数据...</p>
                      </div>
                    ) : (
                      <>
                        {/* Dual-Perspective Fault Domain Banner */}
                        {detail.snapshot && (
                          <div
                            className={`na-fault-banner tone-${
                              faultMeta(detail.snapshot.fault_domain).tone || 'neutral'
                            }`}
                          >
                            <div className="na-fault-banner-left">
                              <span
                                className={`tag-chip ${faultMeta(detail.snapshot.fault_domain).tone}`}
                              >
                                {faultMeta(detail.snapshot.fault_domain).label}
                              </span>
                              <span
                                className={`tag-chip ${threatMeta(detail.snapshot.threat_level).tone}`}
                              >
                                威胁分 {detail.snapshot.threat_score}/100 ·{' '}
                                {threatMeta(detail.snapshot.threat_level).label}
                              </span>
                              <strong>{detail.snapshot.fault_summary}</strong>
                            </div>
                            <div className="na-fault-banner-right mono">
                              <span>
                                外部:{' '}
                                {detail.snapshot.site.configured
                                  ? detail.snapshot.site.reachable
                                    ? `HTTP ${detail.snapshot.site.status_code} (${detail.snapshot.site.latency_ms}ms)`
                                    : '失败'
                                  : '未配置'}
                              </span>
                              <span>·</span>
                              <span>
                                回环:{' '}
                                {detail.snapshot.loopback.checked
                                  ? detail.snapshot.loopback.reachable &&
                                    detail.snapshot.loopback.api_status_ok
                                    ? `正常 (${detail.snapshot.loopback.latency_ms}ms)`
                                    : '异常'
                                  : '—'}
                              </span>
                              {detail.snapshot.load_shedding_active && (
                                <span className="tag-chip amber">
                                  过载退避: {detail.snapshot.load_shedding_reason}
                                </span>
                              )}
                            </div>
                          </div>
                        )}

                        {/* Trend Charts Row */}
                        <div className="mon-two-col">
                          <CompactTrendChart
                            title="外部网站 vs 本地回环响应延迟"
                            subtitle="通过双视角延迟差快速识别反代/CDN 拥塞或源站压力"
                            series={detail.series}
                            unit="ms"
                            lines={[
                              {
                                key: 'site_ms',
                                label: '对外站点',
                                color: '#0f766e',
                                accessor: (p) => p.site_ms || 0,
                              },
                              {
                                key: 'loop_ms',
                                label: '本地回环',
                                color: '#6366f1',
                                dashed: true,
                                accessor: (p) => p.loop_ms || 0,
                              },
                            ]}
                          />
                          <CompactTrendChart
                            title="异常攻击命中 & 请求流量趋势"
                            subtitle="窗口内捕获的爆破/扫描/限流/敏感端口异常趋势"
                            series={detail.series}
                            unit=""
                            lines={[
                              {
                                key: 'atk',
                                label: '攻击/异常命中',
                                color: '#dc2626',
                                accessor: (p) => p.atk || 0,
                              },
                              {
                                key: 'req',
                                label: '采样请求数',
                                color: '#0284c7',
                                dashed: true,
                                accessor: (p) => p.req || 0,
                              },
                            ]}
                          />
                        </div>

                        {/* 3-Column Health Breakdown: Container + Site/TLS + Business/Log Source */}
                        {detail.snapshot && (
                          <div className="na-three-col">
                            <div className="mon-panel-card">
                              <div className="mon-panel-head">
                                <span className="na-panel-title">
                                  <Box size={14} /> 容器运行监控
                                </span>
                                <span
                                  className={`tag-chip ${
                                    detail.snapshot.container.running &&
                                    !detail.snapshot.container.oom_killed
                                      ? 'teal'
                                      : 'danger'
                                  }`}
                                >
                                  {detail.snapshot.container.status_text ||
                                    detail.snapshot.container.state}
                                </span>
                              </div>
                              <div className="kv-list">
                                <div className="kv-row">
                                  <span className="kv-key">容器名 / 镜像</span>
                                  <span className="kv-val mono">
                                    {detail.snapshot.container.container_name || '—'}
                                  </span>
                                </div>
                                <div className="kv-row">
                                  <span className="kv-key">运行时长</span>
                                  <span className="kv-val mono">
                                    {formatUptimeSec(detail.snapshot.container.uptime_sec)}
                                  </span>
                                </div>
                                <div className="kv-row">
                                  <span className="kv-key">重启次数 / OOM</span>
                                  <span className="kv-val mono">
                                    {detail.snapshot.container.restart_count} 次
                                    {detail.snapshot.container.restart_delta > 0
                                      ? ` (+${detail.snapshot.container.restart_delta})`
                                      : ''}{' '}
                                    · OOM: {detail.snapshot.container.oom_killed ? '是!' : '否'}
                                  </span>
                                </div>
                                <div className="kv-row">
                                  <span className="kv-key">CPU / 内存</span>
                                  <span className="kv-val mono">
                                    {(detail.snapshot.container.cpu_percent || 0).toFixed(1)}% ·{' '}
                                    {(detail.snapshot.container.mem_used_mb || 0).toFixed(0)} /{' '}
                                    {(detail.snapshot.container.mem_limit_mb || 0).toFixed(0)} MB (
                                    {(detail.snapshot.container.mem_percent || 0).toFixed(1)}%)
                                  </span>
                                </div>
                                <div className="kv-row">
                                  <span className="kv-key">公网直绑风险</span>
                                  <span className="kv-val">
                                    {detail.snapshot.container.exposed_publicly ? (
                                      <span className="tag-chip amber">
                                        已绑定 0.0.0.0 ({(detail.snapshot.container.public_bindings || []).join(', ')})
                                      </span>
                                    ) : (
                                      <span className="tag-chip teal">仅本地/内网监听</span>
                                    )}
                                  </span>
                                </div>
                              </div>
                            </div>

                            <div className="mon-panel-card">
                              <div className="mon-panel-head">
                                <span className="na-panel-title">
                                  <Globe size={14} /> 对外网站与 TLS 证书
                                </span>
                                <span
                                  className={`tag-chip ${
                                    detail.snapshot.site.api_status_ok ? 'teal' : 'danger'
                                  }`}
                                >
                                  {detail.snapshot.site.api_status_ok ? '/api/status 正常' : '异常'}
                                </span>
                              </div>
                              <div className="kv-list">
                                <div className="kv-row">
                                  <span className="kv-key">站点地址</span>
                                  <span className="kv-val mono">
                                    {detail.snapshot.site.url || '未配置'}
                                  </span>
                                </div>
                                <div className="kv-row">
                                  <span className="kv-key">外部 HTTP / 耗时</span>
                                  <span className="kv-val mono">
                                    HTTP {detail.snapshot.site.status_code || '—'} ·{' '}
                                    {detail.snapshot.site.latency_ms} ms
                                  </span>
                                </div>
                                <div className="kv-row">
                                  <span className="kv-key">NewAPI 版本 / 系统</span>
                                  <span className="kv-val mono">
                                    {detail.snapshot.site.api_version || '—'}{' '}
                                    {detail.snapshot.site.system_name
                                      ? `(${detail.snapshot.site.system_name})`
                                      : ''}
                                  </span>
                                </div>
                                <div className="kv-row">
                                  <span className="kv-key">TLS 证书剩余</span>
                                  <span className="kv-val mono">
                                    {detail.snapshot.site.tls_enabled &&
                                    detail.snapshot.site.tls_expiry_at
                                      ? `${detail.snapshot.site.tls_days_left} 天 (${detail.snapshot.site.tls_issuer || 'CA'})`
                                      : '未使用 HTTPS'}
                                  </span>
                                </div>
                                <div className="kv-row">
                                  <span className="kv-key">日志采集源</span>
                                  <span className="kv-val mono">
                                    {DATA_SOURCE_LABELS[detail.snapshot.log_source_used || 'none']}{' '}
                                    ({detail.snapshot.lines_scanned} 行)
                                  </span>
                                </div>
                              </div>
                            </div>

                            <div className="mon-panel-card">
                              <div className="mon-panel-head">
                                <span className="na-panel-title">
                                  <KeyRound size={14} /> 业务层异常监控 (可选 Token)
                                </span>
                                <span
                                  className={`tag-chip ${
                                    detail.instance.has_admin_token ? 'teal' : ''
                                  }`}
                                >
                                  {detail.instance.has_admin_token ? '已加密启用' : '未配置'}
                                </span>
                              </div>
                              {!detail.instance.has_admin_token ? (
                                <div className="mon-empty-inline" style={{ padding: '18px 8px' }}>
                                  未配置 NewAPI 管理员 Token。可在「编辑实例配置」中选填（AES 加密存储），开启短时额度暴耗、注册激增与渠道自动禁用监测。
                                </div>
                              ) : (
                                <div className="kv-list">
                                  <div className="kv-row">
                                    <span className="kv-key">窗口消耗额度 / 基线</span>
                                    <span className="kv-val mono">
                                      {detail.snapshot.business.window_quota_used.toLocaleString()}{' '}
                                      / {detail.snapshot.business.baseline_quota.toLocaleString()}
                                    </span>
                                  </div>
                                  <div className="kv-row">
                                    <span className="kv-key">近 15m 日志 / 报错</span>
                                    <span className="kv-val mono">
                                      {detail.snapshot.business.recent_log_count} 条 / 报错{' '}
                                      {detail.snapshot.business.recent_error_logs} 条
                                    </span>
                                  </div>
                                  <div className="kv-row">
                                    <span className="kv-key">近 1h 新注册用户</span>
                                    <span className="kv-val mono">
                                      +{detail.snapshot.business.recent_new_users} 人
                                    </span>
                                  </div>
                                  <div className="kv-row">
                                    <span className="kv-key">上游渠道健康</span>
                                    <span className="kv-val mono">
                                      总计 {detail.snapshot.business.total_channels} · 自动禁用{' '}
                                      <strong
                                        style={{
                                          color:
                                            detail.snapshot.business.auto_disabled_channels > 0
                                              ? 'var(--danger-text)'
                                              : 'inherit',
                                        }}
                                      >
                                        {detail.snapshot.business.auto_disabled_channels}
                                      </strong>
                                    </span>
                                  </div>
                                  {detail.snapshot.business.error && (
                                    <div className="alert alert-error" style={{ marginTop: 6, padding: '6px 8px', fontSize: 12 }}>
                                      {detail.snapshot.business.error}
                                    </div>
                                  )}
                                </div>
                              )}
                            </div>
                          </div>
                        )}

                        {/* Sensitive Ports Exposure + Target Hotspots */}
                        {detail.snapshot && (
                          <div className="mon-two-col">
                            <section className="mon-panel-card">
                              <div className="mon-panel-head">
                                <div>
                                  <div className="na-panel-title">敏感业务端口暴露与试探监控</div>
                                  <div className="na-panel-sub">
                                    监控 NewAPI 内部端口及同机数据库/Redis/Docker/面板端口的暴露面与多次尝试
                                  </div>
                                </div>
                              </div>
                              <div className="na-table-scroll">
                                <table className="data-table na-compact-table">
                                  <thead>
                                    <tr>
                                      <th>端口 / 服务</th>
                                      <th>监听地址</th>
                                      <th>暴露面</th>
                                      <th>活跃/SYN_RECV</th>
                                      <th>近期拦截/失败</th>
                                    </tr>
                                  </thead>
                                  <tbody>
                                    {(detail.snapshot.sensitive_ports || []).map((pe) => (
                                      <tr key={pe.port}>
                                        <td>
                                          <strong className="mono">:{pe.port}</strong>{' '}
                                          <span className="na-meta-muted">{pe.service_label}</span>
                                        </td>
                                        <td className="mono">
                                          {pe.listening ? pe.bind_addr || '—' : '未监听'}
                                        </td>
                                        <td>
                                          {!pe.listening ? (
                                            <span className="tag-chip">未开放</span>
                                          ) : pe.public_exposed ? (
                                            <span className="tag-chip danger">公网暴露</span>
                                          ) : (
                                            <span className="tag-chip teal">仅本地/内网</span>
                                          )}
                                        </td>
                                        <td className="mono tabular">
                                          {pe.active_conns} / {pe.syn_recv_conns}
                                        </td>
                                        <td className="mono tabular">
                                          {pe.recent_attempts > 0 ? (
                                            <span className="tag-chip danger">
                                              {pe.recent_attempts} 次
                                            </span>
                                          ) : (
                                            '0'
                                          )}
                                        </td>
                                      </tr>
                                    ))}
                                  </tbody>
                                </table>
                              </div>
                            </section>

                            <section className="mon-panel-card">
                              <div className="mon-panel-head">
                                <div>
                                  <div className="na-panel-title">受攻目标路径与端口热点分布</div>
                                  <div className="na-panel-sub">
                                    快速定位攻击者重点爆破的接口或探测端口
                                  </div>
                                </div>
                              </div>
                              {(detail.snapshot.top_targets || []).length === 0 ? (
                                <div className="mon-empty-inline">当前窗口无热点攻击目标</div>
                              ) : (
                                <div className="na-target-bars">
                                  {detail.snapshot.top_targets!.map((tg) => {
                                    const maxH = Math.max(
                                      1,
                                      detail.snapshot!.top_targets![0]?.hits || 1
                                    );
                                    const pct = Math.min(100, Math.round((tg.hits / maxH) * 100));
                                    return (
                                      <div key={`${tg.kind}-${tg.target}`} className="na-target-row">
                                        <div className="na-target-head">
                                          <span className="mono na-target-name">{tg.target}</span>
                                          <span className="na-meta-muted mono">
                                            {tg.hits} 次 · {tg.unique_ip} IP
                                          </span>
                                        </div>
                                        <div className="mon-progress-track">
                                          <div
                                            className="mon-progress-fill warn"
                                            style={{ width: `${pct}%` }}
                                          />
                                        </div>
                                      </div>
                                    );
                                  })}
                                </div>
                              )}
                            </section>
                          </div>
                        )}

                        {/* Instance Attackers Table */}
                        {detail.snapshot && (detail.snapshot.top_attackers || []).length > 0 && (
                          <section className="mon-panel-card">
                            <div className="mon-panel-head">
                              <div>
                                <div className="na-panel-title">本实例可疑来源 IP 详情</div>
                                <div className="na-panel-sub">
                                  可一键加白名单、生成终端处置命令（人工确认）或交给 AI 深度排查
                                </div>
                              </div>
                            </div>
                            <div className="na-table-scroll">
                              <table className="data-table na-compact-table">
                                <thead>
                                  <tr>
                                    <th>来源 IP</th>
                                    <th>攻击命中 / 总请求</th>
                                    <th>细分统计</th>
                                    <th>命中规则</th>
                                    <th style={{ textAlign: 'right' }}>操作</th>
                                  </tr>
                                </thead>
                                <tbody>
                                  {detail.snapshot.top_attackers!.map((att) => (
                                    <tr key={att.ip}>
                                      <td className="mono" style={{ fontWeight: 600 }}>
                                        {att.ip}{' '}
                                        {att.is_private_or_cdn && (
                                          <span className="tag-chip amber" style={{ fontSize: 10 }}>
                                            疑似内网/CDN
                                          </span>
                                        )}
                                      </td>
                                      <td className="mono tabular">
                                        <strong style={{ color: 'var(--danger-text)' }}>
                                          {att.attack_hits}
                                        </strong>{' '}
                                        / {att.total_hits}
                                      </td>
                                      <td className="mono" style={{ fontSize: 11.5 }}>
                                        登录:{att.login_fails || 0} · Key:{att.api_key_fails || 0} ·
                                        扫描:{att.scan_hits || 0} · 端口:{att.port_attempts || 0} ·
                                        429:{att.rate_limited_429 || 0}
                                      </td>
                                      <td>
                                        <div style={{ display: 'flex', gap: 4, flexWrap: 'wrap' }}>
                                          {(att.top_rules || []).map((rn) => (
                                            <span key={rn} className="tag-chip" style={{ fontSize: 10.5 }}>
                                              {rn}
                                            </span>
                                          ))}
                                        </div>
                                      </td>
                                      <td style={{ textAlign: 'right', whiteSpace: 'nowrap' }}>
                                        <button
                                          type="button"
                                          className="btn btn-xs btn-ghost"
                                          onClick={() =>
                                            void handleWhitelistIP(att.ip, detail.instance.id)
                                          }
                                        >
                                          加白名单
                                        </button>
                                        <button
                                          type="button"
                                          className="btn btn-xs"
                                          onClick={() =>
                                            setMitigationTarget({
                                              ip: att.ip,
                                              serverId: detail.instance.server_id,
                                              serverName: detail.server_name,
                                              instanceName: detail.instance.name,
                                              isPrivateOrCDN: !!att.is_private_or_cdn,
                                              accessLogPath:
                                                detail.snapshot?.resolved_log_path ||
                                                detail.instance.access_log_path,
                                              reason: (att.top_rules || []).join('、'),
                                            })
                                          }
                                        >
                                          <Terminal size={11} /> 处置命令
                                        </button>
                                        <button
                                          type="button"
                                          className="btn btn-xs btn-ghost"
                                          onClick={() =>
                                            handleDiagnoseAttackerWithAI(
                                              att,
                                              detail.instance.server_id,
                                              detail.instance.name
                                            )
                                          }
                                        >
                                          <Bot size={11} /> AI 排查
                                        </button>
                                      </td>
                                    </tr>
                                  ))}
                                </tbody>
                              </table>
                            </div>
                          </section>
                        )}
                      </>
                    )}
                  </>
                )}
              </div>
            )}

            {/* ============================================================= */}
            {/* TAB 3: SECURITY EVENTS TIMELINE                               */}
            {/* ============================================================= */}
            {subTab === 'events' && (
              <div className="na-stack">
                <div className="na-events-filter-bar">
                  <div className="group-pills" style={{ flexWrap: 'wrap' }}>
                    {Object.entries(RULE_CATEGORY_LABELS).map(([k, lbl]) => (
                      <button
                        key={k}
                        type="button"
                        className={`group-pill ${eventCatFilter === k ? 'active' : ''}`}
                        onClick={() => setEventCatFilter(k)}
                      >
                        {lbl}
                      </button>
                    ))}
                  </div>
                  <div className="na-events-filter-controls">
                    <div className="na-search-wrap">
                      <Search size={13} />
                      <input
                        className="input"
                        placeholder="搜索 IP、路径、实例名、规则..."
                        value={eventSearch}
                        onChange={(e) => setEventSearch(e.target.value)}
                      />
                    </div>
                    <select
                      className="input"
                      style={{ width: 120 }}
                      value={eventStatusFilter}
                      onChange={(e) => setEventStatusFilter(e.target.value)}
                    >
                      <option value="active">仅看未解决</option>
                      <option value="firing">仅看活跃</option>
                      <option value="acknowledged">仅看已知晓</option>
                      <option value="resolved">仅看已解决</option>
                      <option value="all">全部状态</option>
                    </select>
                    <select
                      className="input"
                      style={{ width: 110 }}
                      value={eventSeverityFilter}
                      onChange={(e) => setEventSeverityFilter(e.target.value)}
                    >
                      <option value="all">全部级别</option>
                      <option value="critical">严重</option>
                      <option value="warning">预警</option>
                      <option value="info">提示</option>
                    </select>
                    <button
                      type="button"
                      className="btn btn-sm btn-ghost"
                      onClick={() => void handleClearResolved()}
                    >
                      <Trash2 size={13} /> 清理已解决
                    </button>
                  </div>
                </div>

                {filteredEvents.length === 0 ? (
                  <div className="empty-state">
                    <CheckCircle2 size={26} style={{ color: 'var(--accent-teal)' }} />
                    <p>当前筛选条件下没有安全事件</p>
                  </div>
                ) : (
                  <div className="na-event-list">
                    {filteredEvents.map((ev) => {
                      const sev = severityMeta(ev.severity);
                      const st = statusMeta(ev.status);
                      return (
                        <article
                          key={ev.id}
                          className={`mon-panel-card na-event-card sev-${ev.severity}`}
                        >
                          <div className="na-event-card-head">
                            <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                              <span className={`tag-chip ${sev.tone}`}>{sev.label}</span>
                              <span className={`tag-chip ${st.tone}`}>{st.label}</span>
                              <span className="tag-chip">
                                {RULE_CATEGORY_LABELS[ev.category] || ev.category}
                              </span>
                              <strong>{ev.title}</strong>
                            </div>
                            <span className="na-meta-muted mono">
                              首次 {formatDateTime(ev.first_seen_at)} · 最近{' '}
                              {formatDateTime(ev.last_seen_at)}
                            </span>
                          </div>

                          <p className="na-event-summary">{ev.summary}</p>

                          <div className="na-event-meta-row">
                            <span className="tag-chip">
                              <Server size={11} /> {ev.server_name} · {ev.instance_name}
                            </span>
                            <span className="tag-chip">
                              来源: {DATA_SOURCE_LABELS[ev.data_source] || ev.data_source}
                            </span>
                            {ev.metric_text && (
                              <span className="tag-chip mono">
                                指标: {ev.metric_text}
                                {ev.threshold_text ? ` (${ev.threshold_text})` : ''}
                              </span>
                            )}
                            {ev.target_ports && ev.target_ports.length > 0 && (
                              <span className="tag-chip amber mono">
                                端口: {ev.target_ports.join(', ')}
                              </span>
                            )}
                            {ev.target_paths && ev.target_paths.length > 0 && (
                              <span className="tag-chip mono">
                                路径: {ev.target_paths.slice(0, 3).join(', ')}
                              </span>
                            )}
                          </div>

                          {ev.source_ips && ev.source_ips.length > 0 && (
                            <div className="na-event-ips">
                              <span className="na-meta-muted">来源 IP：</span>
                              {ev.source_ips.slice(0, 8).map((ip) => (
                                <span key={ip} className="na-ip-chip mono">
                                  {ip}
                                  <button
                                    type="button"
                                    className="na-ip-chip-btn"
                                    title="将该 IP 加入白名单"
                                    onClick={() => void handleWhitelistIP(ip, ev.instance_id)}
                                  >
                                    白名单
                                  </button>
                                  <button
                                    type="button"
                                    className="na-ip-chip-btn"
                                    title="生成安全处置命令（人工确认执行）"
                                    onClick={() =>
                                      setMitigationTarget({
                                        ip,
                                        serverId: ev.server_id,
                                        serverName: ev.server_name,
                                        instanceName: ev.instance_name,
                                        isPrivateOrCDN: false,
                                        reason: ev.title,
                                      })
                                    }
                                  >
                                    处置
                                  </button>
                                </span>
                              ))}
                            </div>
                          )}

                          {ev.evidence_samples && ev.evidence_samples.length > 0 && (
                            <div className="na-evidence-box">
                              <div className="na-evidence-title">
                                <Lock size={11} /> 脱敏日志证据样本（自动隐藏 sk- 密钥 / Token / 密码）
                              </div>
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
                                className="btn btn-xs"
                                onClick={() => void handleEventStatus(ev, 'acknowledged')}
                              >
                                <Check size={12} /> 确认知晓
                              </button>
                            )}
                            {ev.status !== 'resolved' && (
                              <button
                                type="button"
                                className="btn btn-xs btn-teal"
                                onClick={() => void handleEventStatus(ev, 'resolved')}
                              >
                                <CheckCircle2 size={12} /> 标记解决
                              </button>
                            )}
                            <button
                              type="button"
                              className="btn btn-xs btn-ghost"
                              onClick={() => openInstanceDetail(ev.instance_id)}
                            >
                              <Eye size={12} /> 查看实例透视
                            </button>
                            <button
                              type="button"
                              className="btn btn-xs btn-ghost"
                              onClick={() => handleDiagnoseEventWithAI(ev)}
                            >
                              <Bot size={12} /> 交给 AI 排查
                            </button>
                          </div>
                        </article>
                      );
                    })}
                  </div>
                )}
              </div>
            )}

            {/* ============================================================= */}
            {/* TAB 4: POLICY & ZERO-IMPACT GUARDRAILS                        */}
            {/* ============================================================= */}
            {subTab === 'policy' && policyDraft && (
              <div className="na-stack">
                <div className="mon-two-col">
                  {/* Zero-Impact Cadence & Overload Self-Protection */}
                  <section className="mon-panel-card">
                    <div className="mon-panel-head">
                      <div>
                        <div className="na-panel-title">零干扰采集节奏与过载自保护</div>
                        <div className="na-panel-sub">
                          远端均以 nice/ionice 低优先级只读执行，宿主机高负载自动跳过重型扫描
                        </div>
                      </div>
                      <label className="mon-check-row" style={{ margin: 0 }}>
                        <input
                          type="checkbox"
                          checked={policyDraft.enabled}
                          onChange={(e) =>
                            setPolicyDraft({ ...policyDraft, enabled: e.target.checked })
                          }
                        />
                        <span>启用 7×24 后台监控</span>
                      </label>
                    </div>

                    <div className="na-form-grid">
                      <div className="field">
                        <label className="field-label">常规轻量巡检间隔（秒）</label>
                        <input
                          type="number"
                          className="input mono"
                          min={20}
                          max={3600}
                          value={policyDraft.interval_sec}
                          onChange={(e) =>
                            setPolicyDraft({
                              ...policyDraft,
                              interval_sec: Number(e.target.value) || 60,
                            })
                          }
                        />
                        <span className="field-hint">默认 60s（最小 20s），包含容器、网站与增量日志</span>
                      </div>

                      <div className="field">
                        <label className="field-label">可选管理员 API 轮询间隔（秒）</label>
                        <input
                          type="number"
                          className="input mono"
                          min={60}
                          max={3600}
                          value={policyDraft.admin_api_interval_sec}
                          onChange={(e) =>
                            setPolicyDraft({
                              ...policyDraft,
                              admin_api_interval_sec: Number(e.target.value) || 180,
                            })
                          }
                        />
                        <span className="field-hint">默认 180s（3分钟），低频只读拉取避免数据库压力</span>
                      </div>

                      <div className="field">
                        <label className="field-label">单次日志扫描行数上限</label>
                        <input
                          type="number"
                          className="input mono"
                          min={200}
                          max={10000}
                          value={policyDraft.max_log_lines_per_sweep}
                          onChange={(e) =>
                            setPolicyDraft({
                              ...policyDraft,
                              max_log_lines_per_sweep: Number(e.target.value) || 2000,
                            })
                          }
                        />
                        <span className="field-hint">硬上限截断（默认 2000 行 / 512KB），防止大日志阻塞</span>
                      </div>

                      <div className="field">
                        <label className="field-label">过载退避宿主机 CPU 阈值（%）</label>
                        <input
                          type="number"
                          className="input mono"
                          min={50}
                          max={99}
                          value={policyDraft.overload_cpu_threshold}
                          onChange={(e) =>
                            setPolicyDraft({
                              ...policyDraft,
                              overload_cpu_threshold: Number(e.target.value) || 85,
                            })
                          }
                        />
                        <span className="field-hint">CPU 超过此值或站点 5xx 时自动跳过日志与管理 API 扫描</span>
                      </div>
                    </div>

                    <div className="field" style={{ marginTop: 12 }}>
                      <label className="field-label">全局可信来源 IP / CIDR 白名单（每行或逗号分隔）</label>
                      <textarea
                        className="input mono"
                        rows={3}
                        placeholder="例如：&#10;127.0.0.1&#10;10.0.0.0/8&#10;203.0.113.10"
                        value={policyTrustedText}
                        onChange={(e) => setPolicyTrustedText(e.target.value)}
                      />
                      <span className="field-hint">
                        白名单 IP 不触发爆破/扫描/CC 告警（仍计入总流量统计）
                      </span>
                    </div>
                  </section>

                  {/* Alert Center & Notification Routing */}
                  <section className="mon-panel-card">
                    <div className="mon-panel-head">
                      <div>
                        <div className="na-panel-title">告警联动与通知推送</div>
                        <div className="na-panel-sub">
                          复用现有告警中心、Webhook 与 QQBot 通道，也可指定独立 Webhook
                        </div>
                      </div>
                    </div>

                    <div className="na-check-list">
                      <label className="mon-check-row">
                        <input
                          type="checkbox"
                          checked={policyDraft.sync_to_alert_center}
                          onChange={(e) =>
                            setPolicyDraft({
                              ...policyDraft,
                              sync_to_alert_center: e.target.checked,
                            })
                          }
                        />
                        <span>双向同步至统一「告警信息」中心（确认/解决实时互通）</span>
                      </label>
                      <label className="mon-check-row">
                        <input
                          type="checkbox"
                          checked={policyDraft.notify_qqbot}
                          onChange={(e) =>
                            setPolicyDraft({ ...policyDraft, notify_qqbot: e.target.checked })
                          }
                        />
                        <span>联动推送至已配置的 QQ 机器人通知</span>
                        {onOpenQQBotNotifications && (
                          <button
                            type="button"
                            className="btn btn-xs btn-ghost"
                            onClick={onOpenQQBotNotifications}
                            style={{ marginLeft: 'auto' }}
                          >
                            配置 QQBot
                          </button>
                        )}
                      </label>
                      <label className="mon-check-row">
                        <input
                          type="checkbox"
                          checked={policyDraft.notify_webhook}
                          onChange={(e) =>
                            setPolicyDraft({ ...policyDraft, notify_webhook: e.target.checked })
                          }
                        />
                        <span>启用 Webhook 实时推送（飞书 / 钉钉 / 企微 / 自定义）</span>
                      </label>
                      <label className="mon-check-row">
                        <input
                          type="checkbox"
                          checked={policyDraft.reuse_monitor_webhook}
                          onChange={(e) =>
                            setPolicyDraft({
                              ...policyDraft,
                              reuse_monitor_webhook: e.target.checked,
                            })
                          }
                        />
                        <span>复用「状态监控」已配置的主 Webhook 地址</span>
                      </label>
                      <label className="mon-check-row">
                        <input
                          type="checkbox"
                          checked={policyDraft.reuse_ai_patrol_webhook}
                          onChange={(e) =>
                            setPolicyDraft({
                              ...policyDraft,
                              reuse_ai_patrol_webhook: e.target.checked,
                            })
                          }
                        />
                        <span>同时复用「AI 定时巡检」已启用的多通道 Webhook</span>
                      </label>
                    </div>

                    <div className="field" style={{ marginTop: 12 }}>
                      <label className="field-label">
                        独立 NewAPI 专用 Webhook URL（可选，加密保存）
                      </label>
                      <input
                        type="url"
                        className="input mono"
                        placeholder={
                          policyDraft.has_custom_webhook
                            ? `已配置 (${policyDraft.custom_webhook_display})，留空保持不变`
                            : 'https://open.feishu.cn/open-apis/bot/v2/hook/...'
                        }
                        value={policyCustomWebhook}
                        onChange={(e) => {
                          setPolicyCustomWebhook(e.target.value);
                          setPolicyClearWebhook(false);
                        }}
                      />
                      <div style={{ display: 'flex', gap: 8, marginTop: 8, alignItems: 'center' }}>
                        <button
                          type="button"
                          className="btn btn-sm"
                          disabled={testingWebhook}
                          onClick={() => void handleTestWebhook()}
                        >
                          <Sparkles size={13} />
                          {testingWebhook ? '发送测试中...' : '发送测试推送'}
                        </button>
                        {policyDraft.has_custom_webhook && (
                          <label className="mon-check-row" style={{ margin: 0 }}>
                            <input
                              type="checkbox"
                              checked={policyClearWebhook}
                              onChange={(e) => setPolicyClearWebhook(e.target.checked)}
                            />
                            <span>清空独立 Webhook</span>
                          </label>
                        )}
                      </div>
                    </div>

                    {policyDraft.ignored_discoveries.length > 0 && (
                      <div style={{ marginTop: 14, paddingTop: 12, borderTop: '1px solid var(--border-subtle)', display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                        <span className="field-hint" style={{ margin: 0 }}>
                          已忽略 {policyDraft.ignored_discoveries.length} 个自动发现候选项
                        </span>
                        <button
                          type="button"
                          className="btn btn-xs btn-ghost"
                          onClick={async () => {
                            await api.restoreNewAPIDiscoveries();
                            onNotify('已重置忽略列表，可重新点击「扫描发现 NewAPI」');
                            await loadOverview(true);
                          }}
                        >
                          恢复已忽略发现
                        </button>
                      </div>
                    )}
                  </section>
                </div>

                {/* 19-Rule Detection Policy Matrix */}
                <section className="mon-panel-card">
                  <div className="mon-panel-head">
                    <div>
                      <div className="na-panel-title">
                        全维度攻击与异常检测规则（共 {policyDraft.rules.length} 条）
                      </div>
                      <div className="na-panel-sub">
                        可按需开关单条规则或微调预警 / 严重阈值
                      </div>
                    </div>
                    <button
                      type="button"
                      className="btn btn-sm btn-primary"
                      disabled={savingPolicy}
                      onClick={() => void handleSavePolicy()}
                    >
                      <Save size={14} /> {savingPolicy ? '保存中...' : '保存策略与规则'}
                    </button>
                  </div>

                  <div className="group-pills" style={{ marginBottom: 12, flexWrap: 'wrap' }}>
                    {Object.entries(RULE_CATEGORY_LABELS).map(([k, lbl]) => (
                      <button
                        key={k}
                        type="button"
                        className={`group-pill ${policyRuleCat === k ? 'active' : ''}`}
                        onClick={() => setPolicyRuleCat(k)}
                      >
                        {lbl}
                      </button>
                    ))}
                  </div>

                  <div className="na-table-scroll">
                    <table className="data-table na-compact-table">
                      <thead>
                        <tr>
                          <th style={{ width: 58 }}>启用</th>
                          <th>规则名称与说明</th>
                          <th style={{ width: 130 }}>预警阈值</th>
                          <th style={{ width: 130 }}>严重阈值</th>
                        </tr>
                      </thead>
                      <tbody>
                        {policyDraft.rules
                          .filter(
                            (r) => policyRuleCat === 'all' || r.category === policyRuleCat
                          )
                          .map((r: NewAPIRule) => {
                            const updateRule = (patch: Partial<NewAPIRule>) => {
                              setPolicyDraft((prev) =>
                                prev
                                  ? {
                                      ...prev,
                                      rules: prev.rules.map((item) =>
                                        item.kind === r.kind ? { ...item, ...patch } : item
                                      ),
                                    }
                                  : prev
                              );
                            };
                            return (
                              <tr key={r.kind}>
                                <td>
                                  <input
                                    type="checkbox"
                                    checked={r.enabled}
                                    onChange={(e) => updateRule({ enabled: e.target.checked })}
                                  />
                                </td>
                                <td>
                                  <div style={{ fontWeight: 600 }}>
                                    {r.name}{' '}
                                    <span className="tag-chip" style={{ fontSize: 10 }}>
                                      {RULE_CATEGORY_LABELS[r.category] || r.category}
                                    </span>
                                  </div>
                                  <div className="field-hint" style={{ margin: '2px 0 0' }}>
                                    {r.description}
                                  </div>
                                </td>
                                <td>
                                  {r.state_based ? (
                                    <span className="na-meta-muted">状态触发</span>
                                  ) : (
                                    <div style={{ display: 'flex', alignItems: 'center', gap: 4 }}>
                                      <input
                                        type="number"
                                        className="input mono mon-rule-input"
                                        value={r.warning_threshold}
                                        onChange={(e) =>
                                          updateRule({
                                            warning_threshold: Number(e.target.value) || 0,
                                          })
                                        }
                                      />
                                      <span className="na-meta-muted">{r.unit}</span>
                                    </div>
                                  )}
                                </td>
                                <td>
                                  {r.state_based ? (
                                    <span className="na-meta-muted">状态触发</span>
                                  ) : (
                                    <div style={{ display: 'flex', alignItems: 'center', gap: 4 }}>
                                      <input
                                        type="number"
                                        className="input mono mon-rule-input"
                                        value={r.critical_threshold}
                                        onChange={(e) =>
                                          updateRule({
                                            critical_threshold: Number(e.target.value) || 0,
                                          })
                                        }
                                      />
                                      <span className="na-meta-muted">{r.unit}</span>
                                    </div>
                                  )}
                                </td>
                              </tr>
                            );
                          })}
                      </tbody>
                    </table>
                  </div>
                </section>
              </div>
            )}
          </>
        )}
      </div>

      {/* =================================================================== */}
      {/* MODAL: ADD / EDIT NEWAPI INSTANCE                                   */}
      {/* =================================================================== */}
      {modalOpen && (
        <div className="modal-backdrop" onClick={() => setModalOpen(false)}>
          <div
            className="modal-panel na-modal"
            onClick={(e) => e.stopPropagation()}
            role="dialog"
            aria-modal="true"
            aria-label={form.id ? '编辑 NewAPI 监控实例' : '添加 NewAPI 安全监控实例'}
          >
            <div className="modal-header">
              <div>
                <h2 className="modal-title">
                  {form.id ? '编辑 NewAPI 监控实例' : '添加 NewAPI 安全监控实例'}
                </h2>
                <p className="modal-subtitle">
                  零侵入免 Agent 监控；管理员 Token、防 WAF 请求头与代理地址均加密存储于 secrets.enc
                </p>
              </div>
              <button
                type="button"
                className="btn btn-sm btn-ghost btn-icon"
                onClick={() => setModalOpen(false)}
              >
                <X size={16} />
              </button>
            </div>

            <form onSubmit={handleSaveInstance} className="modal-body na-modal-body">
              <div className="na-form-grid">
                <div className="field">
                  <label className="field-label">实例名称 *</label>
                  <input
                    className="input"
                    required
                    placeholder="如：生产主站 NewAPI"
                    value={form.name}
                    onChange={(e) => setForm({ ...form, name: e.target.value })}
                  />
                </div>
                <div className="field">
                  <label className="field-label">所属主机 *</label>
                  <select
                    className="input"
                    required
                    value={form.server_id}
                    onChange={(e) => setForm({ ...form, server_id: e.target.value })}
                  >
                    <option value="">请选择主机...</option>
                    {servers.map((s) => (
                      <option key={s.id} value={s.id}>
                        {s.name} ({s.host})
                      </option>
                    ))}
                  </select>
                </div>

                <div className="field">
                  <label className="field-label">Docker 容器名</label>
                  <input
                    className="input mono"
                    placeholder="new-api"
                    value={form.container_name}
                    onChange={(e) => setForm({ ...form, container_name: e.target.value })}
                  />
                </div>
                <div className="field">
                  <label className="field-label">容器宿主机端口（用于回环对比）</label>
                  <input
                    type="number"
                    className="input mono"
                    min={1}
                    max={65535}
                    value={form.container_port}
                    onChange={(e) =>
                      setForm({ ...form, container_port: Number(e.target.value) || 3000 })
                    }
                  />
                </div>
              </div>

              <div className="na-form-section-title">对外网站拨测与反代日志</div>
              <div className="na-form-grid">
                <div className="field">
                  <label className="field-label">对外网站 URL</label>
                  <input
                    type="url"
                    className="input mono"
                    placeholder="https://api.example.com"
                    value={form.site_url}
                    onChange={(e) => setForm({ ...form, site_url: e.target.value })}
                  />
                </div>
                <div className="field">
                  <label className="field-label">反代类型</label>
                  <select
                    className="input"
                    value={form.reverse_proxy_type}
                    onChange={(e) => setForm({ ...form, reverse_proxy_type: e.target.value })}
                  >
                    <option value="auto">自动识别（推荐）</option>
                    <option value="nginx">Nginx / OpenResty</option>
                    <option value="1panel">1Panel OpenResty</option>
                    <option value="bt">宝塔 Nginx</option>
                    <option value="caddy">Caddy</option>
                    <option value="traefik">Traefik</option>
                    <option value="none">无反代（仅采容器日志）</option>
                  </select>
                </div>

                <div className="field" style={{ gridColumn: '1 / -1' }}>
                  <label className="field-label">反代访问日志路径（可选，留空自动探测并回退容器日志）</label>
                  <input
                    className="input mono"
                    placeholder="/var/log/nginx/api.example.com.access.log"
                    value={form.access_log_path}
                    onChange={(e) => setForm({ ...form, access_log_path: e.target.value })}
                  />
                </div>

                <div className="field">
                  <label className="field-label">自定义拨测 User-Agent（可选防 WAF）</label>
                  <input
                    className="input mono"
                    placeholder="留空使用默认探针 UA"
                    value={form.custom_user_agent}
                    onChange={(e) => setForm({ ...form, custom_user_agent: e.target.value })}
                  />
                </div>
                <div className="field">
                  <label className="field-label">HTTP 代理地址（可选，加密保存）</label>
                  <input
                    className="input mono"
                    placeholder={
                      form.has_http_proxy ? '已加密配置，留空保持不变' : 'http://127.0.0.1:7890'
                    }
                    value={form.http_proxy_url}
                    onChange={(e) => setForm({ ...form, http_proxy_url: e.target.value })}
                  />
                </div>
              </div>

              <div style={{ display: 'flex', gap: 18, flexWrap: 'wrap', marginTop: 6 }}>
                <label className="mon-check-row" style={{ margin: 0 }}>
                  <input
                    type="checkbox"
                    checked={form.check_homepage}
                    onChange={(e) => setForm({ ...form, check_homepage: e.target.checked })}
                  />
                  <span>同时校验首页 `/` 可达性</span>
                </label>
                <label className="mon-check-row" style={{ margin: 0 }}>
                  <input
                    type="checkbox"
                    checked={form.skip_tls_verify}
                    onChange={(e) => setForm({ ...form, skip_tls_verify: e.target.checked })}
                  />
                  <span>跳过自签名 TLS 证书校验</span>
                </label>
                <label className="mon-check-row" style={{ margin: 0 }}>
                  <input
                    type="checkbox"
                    checked={form.enabled}
                    onChange={(e) => setForm({ ...form, enabled: e.target.checked })}
                  />
                  <span>启用自动定时监控</span>
                </label>
                <label className="mon-check-row" style={{ margin: 0 }}>
                  <input
                    type="checkbox"
                    checked={form.inspect_now}
                    onChange={(e) => setForm({ ...form, inspect_now: e.target.checked })}
                  />
                  <span>保存后立即执行首次检测</span>
                </label>
              </div>

              <div className="na-form-section-title">敏感业务端口与白名单</div>
              <div className="na-form-grid">
                <div className="field">
                  <label className="field-label">重点守护敏感端口（逗号分隔）</label>
                  <input
                    className="input mono"
                    placeholder="3000, 3306, 5432, 6379, 2375, 8888, 9000"
                    value={form.sensitive_ports_text}
                    onChange={(e) => setForm({ ...form, sensitive_ports_text: e.target.value })}
                  />
                </div>
                <div className="field">
                  <label className="field-label">实例级可信 IP/CIDR 白名单</label>
                  <input
                    className="input mono"
                    placeholder="192.168.1.0/24, 1.2.3.4"
                    value={form.trusted_ips_text}
                    onChange={(e) => setForm({ ...form, trusted_ips_text: e.target.value })}
                  />
                </div>
              </div>

              <div className="na-form-section-title">
                可选：NewAPI 管理员 Token（开启额度暴耗 / 新用户激增 / 渠道自动禁用监测）
              </div>
              <div className="na-form-grid">
                <div className="field">
                  <label className="field-label">System Access Token（仅只读 GET，加密存储）</label>
                  <input
                    type="password"
                    className="input mono"
                    placeholder={
                      form.has_admin_token
                        ? '已加密保存（留空保持不变）'
                        : '可选：在 NewAPI 个人设置生成的系统访问令牌'
                    }
                    value={form.admin_token}
                    onChange={(e) => {
                      setForm({ ...form, admin_token: e.target.value, clear_admin_token: false });
                    }}
                  />
                  {form.has_admin_token && (
                    <label className="mon-check-row" style={{ marginTop: 4 }}>
                      <input
                        type="checkbox"
                        checked={form.clear_admin_token}
                        onChange={(e) => setForm({ ...form, clear_admin_token: e.target.checked })}
                      />
                      <span>清除已保存的管理员 Token</span>
                    </label>
                  )}
                </div>
                <div className="field">
                  <label className="field-label">管理员 User ID（New-Api-User 请求头）</label>
                  <input
                    type="number"
                    className="input mono"
                    min={1}
                    value={form.admin_user_id}
                    onChange={(e) =>
                      setForm({ ...form, admin_user_id: Number(e.target.value) || 1 })
                    }
                  />
                </div>
              </div>

              <div className="modal-footer" style={{ padding: '14px 0 0', borderTop: '1px solid var(--border-subtle)', marginTop: 14 }}>
                <button
                  type="button"
                  className="btn btn-sm btn-ghost"
                  onClick={() => setModalOpen(false)}
                >
                  取消
                </button>
                <button
                  type="submit"
                  className="btn btn-sm btn-primary"
                  disabled={savingForm}
                >
                  <Save size={14} /> {savingForm ? '保存中...' : form.id ? '保存修改' : '确认加入安全监控'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* =================================================================== */}
      {/* MODAL: SAFE MANUAL MITIGATION COMMANDS (ZERO AUTO-BAN)              */}
      {/* =================================================================== */}
      {mitigationTarget && (
        <div className="modal-backdrop" onClick={() => setMitigationTarget(null)}>
          <div
            className="modal-panel na-modal"
            style={{ maxWidth: 680 }}
            onClick={(e) => e.stopPropagation()}
            role="dialog"
            aria-modal="true"
            aria-label="安全处置建议命令"
          >
            <div className="modal-header">
              <div>
                <h2 className="modal-title" style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                  <Terminal size={17} style={{ color: 'var(--accent-teal)' }} />
                  来源 IP 安全处置命令 · <span className="mono">{mitigationTarget.ip}</span>
                </h2>
                <p className="modal-subtitle">
                  主机：{mitigationTarget.serverName} · 实例：{mitigationTarget.instanceName}
                  {mitigationTarget.reason ? ` · 触发原因：${mitigationTarget.reason}` : ''}
                </p>
              </div>
              <button
                type="button"
                className="btn btn-sm btn-ghost btn-icon"
                onClick={() => setMitigationTarget(null)}
              >
                <X size={16} />
              </button>
            </div>

            <div className="modal-body na-modal-body">
              {mitigationTarget.isPrivateOrCDN ? (
                <div className="alert alert-error" style={{ marginBottom: 12 }}>
                  <AlertTriangle size={15} />
                  <span>
                    <strong>防误封警告：</strong>
                    该地址疑似内网回环、Docker 网桥或 Cloudflare CDN 回源 IP！直接执行防火墙封禁会阻断所有经过反代/CDN 的正常用户流量，请先核查 Nginx{' '}
                    <code className="mono">set_real_ip_from</code> 配置。
                  </span>
                </div>
              ) : (
                <div className="alert" style={{ marginBottom: 12 }}>
                  <ShieldCheck size={15} />
                  <span>
                    为确保绝不干扰 NewAPI 正常业务，系统不会后台静默封禁任何 IP。点击「带入终端」仅预填命令，需你在终端内人工确认回车执行。
                  </span>
                </div>
              )}

              <div className="na-cmd-list">
                {buildMitigationCommands(mitigationTarget).map((item, idx) => {
                  const srvObj = serverById[mitigationTarget.serverId];
                  return (
                    <div key={idx} className="na-cmd-card">
                      <div className="na-cmd-card-head">
                        <span style={{ fontWeight: 600, fontSize: 13 }}>{item.label}</span>
                        <span
                          className={`tag-chip ${item.risk === 'readonly' ? 'teal' : 'amber'}`}
                          style={{ fontSize: 10.5 }}
                        >
                          {item.risk === 'readonly' ? '只读安全' : '变更需确认'}
                        </span>
                      </div>
                      <div className="field-hint" style={{ margin: '2px 0 6px' }}>
                        {item.desc}
                      </div>
                      <pre className="na-cmd-pre mono">{item.cmd}</pre>
                      <div className="na-cmd-actions">
                        <button
                          type="button"
                          className="btn btn-xs btn-ghost"
                          onClick={async () => {
                            await copyTextToClipboard(item.cmd);
                            onNotify('已复制处置命令到剪贴板');
                          }}
                        >
                          <Copy size={11} /> 复制
                        </button>
                        {srvObj && !item.cmd.startsWith('#') && (
                          <button
                            type="button"
                            className="btn btn-xs btn-primary"
                            onClick={() => {
                              setMitigationTarget(null);
                              onRunTerminalCommand(srvObj, item.cmd, false);
                            }}
                          >
                            <Terminal size={11} /> 带入终端人工确认
                          </button>
                        )}
                      </div>
                    </div>
                  );
                })}
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
