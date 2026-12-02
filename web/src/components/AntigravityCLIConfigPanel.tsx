import React, { useEffect, useState } from 'react';
import {
  Terminal,
  ShieldCheck,
  RefreshCw,
  Play,
  Sparkles,
  CheckCircle2,
  AlertTriangle,
  Lock,
  ChevronDown,
  ChevronRight,
  Cpu,
  Sliders,
  KeyRound,
  Copy,
  Check,
} from 'lucide-react';
import { api } from '../api';
import { copyTextToClipboard } from '../utils/clipboard';
import {
  ACTIVE_PROVIDER_ANTIGRAVITY_CLI,
  type AIOverviewResponse,
  type AIReasoningEffort,
  type AntigravityCLIConfig,
  type AntigravityCLIStatus,
  type AntigravityModelOption,
} from '../types';

interface AntigravityCLIConfigPanelProps {
  overview: AIOverviewResponse | null;
  onReloadOverview: () => Promise<void>;
  onNotify: (msg: string) => void;
}

const EFFORT_OPTIONS: { value: AIReasoningEffort; label: string }[] = [
  { value: '', label: '跟随模型默认' },
  { value: 'low', label: '低 (low)' },
  { value: 'medium', label: '中 (medium)' },
  { value: 'high', label: '高 (high)' },
  { value: 'max', label: '极高 (xhigh)' },
];

const EFFORT_EMBEDDED_SUFFIXES = [
  '-low',
  '-medium',
  '-high',
  '-xhigh',
  '-max',
  '_low',
  '_medium',
  '_high',
  '_xhigh',
  '_max',
];

function modelEmbedsOrForbidsEffort(slug: string): boolean {
  const low = slug.trim().toLowerCase();
  if (!low) return false;
  if (low.includes('orchestrator')) return true;
  return EFFORT_EMBEDDED_SUFFIXES.some((s) => low.endsWith(s));
}

export const AntigravityCLIConfigPanel: React.FC<AntigravityCLIConfigPanelProps> = ({
  overview,
  onReloadOverview,
  onNotify,
}) => {
  const initialCfg: AntigravityCLIConfig = overview?.antigravity_cli || {
    enabled: false,
    binary_path: '',
    model: '',
    effort: '',
    timeout_sec: 360,
    patrol_timeout_sec: 480,
    max_concurrent_runs: 1,
    disable_slash_commands: true,
    dangerously_skip_permissions: false,
  };

  const [enabled, setEnabled] = useState<boolean>(initialCfg.enabled);
  const [binaryPath, setBinaryPath] = useState<string>(initialCfg.binary_path || '');
  const [model, setModel] = useState<string>(initialCfg.model || '');
  const [effort, setEffort] = useState<AIReasoningEffort>(initialCfg.effort || '');
  const [timeoutSecStr, setTimeoutSecStr] = useState<string>(String(initialCfg.timeout_sec || 360));
  const [patrolTimeoutSecStr, setPatrolTimeoutSecStr] = useState<string>(
    String(initialCfg.patrol_timeout_sec || 480)
  );
  const [maxConcurrentRuns, setMaxConcurrentRuns] = useState<number>(
    initialCfg.max_concurrent_runs === 2 ? 2 : 1
  );
  const [disableSlashCommands, setDisableSlashCommands] = useState<boolean>(
    initialCfg.disable_slash_commands ?? true
  );
  const [dangerouslySkipPermissions, setDangerouslySkipPermissions] = useState<boolean>(
    Boolean(initialCfg.dangerously_skip_permissions)
  );

  const [status, setStatus] = useState<AntigravityCLIStatus | null>(
    overview?.antigravity_cli_status || null
  );
  const [models, setModels] = useState<AntigravityModelOption[]>(
    overview?.antigravity_cli_status?.models || []
  );

  const [saving, setSaving] = useState(false);
  const [refreshing, setRefreshing] = useState(false);
  const [fetchingModels, setFetchingModels] = useState(false);
  const [testing, setTesting] = useState(false);
  const [applyingPerm, setApplyingPerm] = useState(false);
  const [showAdvanced, setShowAdvanced] = useState(false);
  const [showAuthGuide, setShowAuthGuide] = useState(false);
  const [copiedKey, setCopiedKey] = useState('');
  const [testBanner, setTestBanner] = useState<{ ok: boolean; text: string } | null>(null);

  useEffect(() => {
    if (overview?.antigravity_cli) {
      const c = overview.antigravity_cli;
      setEnabled(Boolean(c.enabled));
      setBinaryPath(c.binary_path || '');
      setModel(c.model || '');
      setEffort(c.effort || '');
      setTimeoutSecStr(String(c.timeout_sec || 360));
      setPatrolTimeoutSecStr(String(c.patrol_timeout_sec || 480));
      setMaxConcurrentRuns(c.max_concurrent_runs === 2 ? 2 : 1);
      setDisableSlashCommands(c.disable_slash_commands ?? true);
      setDangerouslySkipPermissions(Boolean(c.dangerously_skip_permissions));
    }
    if (overview?.antigravity_cli_status) {
      setStatus(overview.antigravity_cli_status);
      if (overview.antigravity_cli_status.models?.length) {
        setModels(overview.antigravity_cli_status.models);
      }
    }
  }, [overview?.antigravity_cli, overview?.antigravity_cli_status]);

  const effortLockedByModel = modelEmbedsOrForbidsEffort(model);

  const isActive =
    overview?.active_provider_id === ACTIVE_PROVIDER_ANTIGRAVITY_CLI ||
    (Boolean(overview?.antigravity_cli?.enabled) &&
      !overview?.active_provider_id &&
      (overview?.providers?.length || 0) === 0);

  const clampInt = (raw: string, fallback: number, lo: number, hi: number) => {
    const n = Number(raw);
    if (!Number.isFinite(n)) return fallback;
    return Math.min(hi, Math.max(lo, Math.round(n)));
  };

  const handleSave = async (setActive: boolean) => {
    setSaving(true);
    try {
      const nextEnabled = setActive ? true : enabled;
      if (setActive && !enabled) setEnabled(true);
      const res = await api.updateAntigravityCLIConfig({
        enabled: nextEnabled,
        binary_path: binaryPath.trim(),
        model: model.trim(),
        effort: effortLockedByModel ? '' : effort,
        timeout_sec: clampInt(timeoutSecStr, 360, 30, 1800),
        patrol_timeout_sec: clampInt(patrolTimeoutSecStr, 480, 60, 1800),
        max_concurrent_runs: maxConcurrentRuns === 2 ? 2 : 1,
        disable_slash_commands: disableSlashCommands,
        dangerously_skip_permissions: dangerouslySkipPermissions,
        set_active: setActive,
      });
      setStatus(res.status);
      onNotify(
        setActive
          ? '已保存并切换全局默认引擎为 Antigravity CLI 无头运行时'
          : 'Antigravity CLI 无头运行时配置已加密保存'
      );
      await onReloadOverview();
    } catch (err: any) {
      onNotify(err?.message || '保存 Antigravity CLI 配置失败');
    } finally {
      setSaving(false);
    }
  };

  const handleRefreshStatus = async () => {
    setRefreshing(true);
    try {
      const res = await api.getAntigravityCLIStatus(false);
      setStatus(res.status);
      onNotify('已完成 Antigravity CLI 本机环境与合规状态自检');
    } catch (err: any) {
      onNotify(err?.message || '刷新环境自检失败');
    } finally {
      setRefreshing(false);
    }
  };

  const handleFetchModels = async () => {
    setFetchingModels(true);
    try {
      const res = await api.listAntigravityCLIModels(binaryPath.trim());
      setModels(res.models || []);
      onNotify(`已从官方 agy CLI 拉取 ${res.count} 款可用模型`);
    } catch (err: any) {
      onNotify(err?.message || '拉取 agy models 失败');
    } finally {
      setFetchingModels(false);
    }
  };

  const handleApplyPermissions = async () => {
    setApplyingPerm(true);
    try {
      const res = await api.applyAntigravityCLIPermissions();
      setStatus(res.status);
      onNotify(
        `已安全写入最小权限白名单 (${res.status.required_permission_rule}) 至 ${res.settings_path}`
      );
      await onReloadOverview();
    } catch (err: any) {
      onNotify(err?.message || '写入 MCP 权限白名单失败');
    } finally {
      setApplyingPerm(false);
    }
  };

  const handleTest = async () => {
    setTesting(true);
    setTestBanner(null);
    try {
      const res = await api.testAntigravityCLI({
        binary_path: binaryPath.trim() || undefined,
        model: model.trim() || undefined,
        effort: effortLockedByModel ? undefined : effort || undefined,
      });
      const usageTxt = res.usage?.total_tokens ? ` · Tokens ${res.usage.total_tokens}` : '';
      const msg = `连通成功（耗时 ${res.latency_ms}ms · ${res.model || 'agy 默认模型'}${usageTxt}）：${res.reply}`;
      setTestBanner({ ok: true, text: msg });
      onNotify(msg);
    } catch (err: any) {
      const msg = err?.message || 'Antigravity CLI 无头连通性测试失败';
      setTestBanner({ ok: false, text: msg });
      onNotify(msg);
    } finally {
      setTesting(false);
    }
  };

  const copySnippet = async (key: string, text: string, label: string) => {
    try {
      await copyTextToClipboard(text);
      setCopiedKey(key);
      onNotify(`已复制${label}`);
      setTimeout(() => setCopiedKey((cur) => (cur === key ? '' : cur)), 1800);
    } catch {
      onNotify('复制失败，请手动选中复制');
    }
  };

  return (
    <section
      className="sec-panel"
      id="antigravity-cli-headless-panel"
      style={{
        marginBottom: 18,
        borderColor: isActive ? 'var(--accent-teal-border)' : undefined,
      }}
    >
      <div
        style={{
          display: 'flex',
          alignItems: 'flex-start',
          justifyContent: 'space-between',
          gap: 12,
          flexWrap: 'wrap',
          marginBottom: 10,
        }}
      >
        <div style={{ minWidth: 0, flex: 1 }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
            <h3 style={{ margin: 0, display: 'inline-flex', alignItems: 'center', gap: 7 }}>
              <Terminal size={16} style={{ color: 'var(--accent-teal)' }} />
              Antigravity CLI 无头运行时 (`agy -p`)
            </h3>
            {isActive && (
              <span className="tag-chip teal">
                <Sparkles size={11} style={{ marginRight: 3 }} />
                当前全局默认引擎
              </span>
            )}
            {status?.installed ? (
              <span className="tag-chip teal">
                <CheckCircle2 size={11} style={{ marginRight: 3 }} />
                已检测到官方 agy{status.version ? ` · ${status.version}` : ''}
              </span>
            ) : (
              <span className="tag-chip amber">
                <AlertTriangle size={11} style={{ marginRight: 3 }} />
                未检测到 agy 二进制
              </span>
            )}
            {status?.mcp_permission_allowed || dangerouslySkipPermissions ? (
              <span className="tag-chip teal">
                <ShieldCheck size={11} style={{ marginRight: 3 }} />
                MCP 权限已放行
              </span>
            ) : (
              <span className="tag-chip amber">待授权 MCP 白名单</span>
            )}
            {status?.in_docker && <span className="tag-chip">Docker 容器模式</span>}
          </div>
          <p className="sec-panel-desc" style={{ marginTop: 6, marginBottom: 0 }}>
            直接拉起<strong>官方未修改的 `agy` 二进制</strong>无头模式作为原生 Agent 运行时，通过纯本机
            <code className="mono"> 127.0.0.1 </code>
            专属回环 MCP 闭环驱动 AI 运维对话、终端 Copilot、7×24 巡检与漏洞研判；无需填写 HTTP API Key 即可独立使用。
          </p>
        </div>

        <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
          <button
            type="button"
            className="btn btn-sm"
            disabled={refreshing}
            onClick={() => void handleRefreshStatus()}
          >
            <RefreshCw size={13} />
            {refreshing ? '自检中...' : '刷新自检'}
          </button>
          <button
            type="button"
            className="btn btn-sm"
            disabled={applyingPerm}
            onClick={() => void handleApplyPermissions()}
            title={`仅向 ~/.gemini/antigravity-cli/settings.json 追加 ${status?.required_permission_rule || 'mcp(serverneedsafe_headless/*)'} 与隔离工作区信任`}
          >
            <ShieldCheck size={13} />
            {applyingPerm ? '写入中...' : '一键写入 MCP 权限白名单'}
          </button>
          <button
            type="button"
            className="btn btn-sm"
            disabled={testing || !status?.installed}
            onClick={() => void handleTest()}
          >
            <Play size={13} />
            {testing ? '实测中...' : '连通性实测'}
          </button>
        </div>
      </div>

      {/* Google Policy & Compliance Guardrails Banner */}
      <div
        style={{
          padding: '10px 12px',
          borderRadius: 8,
          background: 'var(--bg-subtle)',
          border: '1px solid var(--border-subtle)',
          fontSize: 12,
          lineHeight: 1.55,
          marginBottom: 14,
          color: 'var(--text-secondary)',
        }}
      >
        <div style={{ display: 'flex', alignItems: 'center', gap: 6, fontWeight: 620, color: 'var(--text-primary)', marginBottom: 4 }}>
          <Lock size={13} style={{ color: 'var(--accent-teal)' }} />
          Google Antigravity 条款第 6 条合规与防封护栏（已内置生效）
        </div>
        <div>
          1) 仅调用官方未修改 `agy` 原生无头 Agent + MCP，绝不当作裸模型代理或外部循环后端；
          2) 绝不读取、存储或透传 OAuth Token 与系统钥匙串，SSH 密码/私钥物理隔离在 ServerNeedSafe 端；
          3) 默认串行并发上限 1（最高 2）+ 配额/鉴权异常即时熔断零重试；
          4) 个人账号请仅限单人自用，切勿共享/转售，并建议在 `agy /config` 中按需关闭 Telemetry 以保护运维日志隐私。
        </div>
      </div>

      {/* Diagnostic Issues / Live Status */}
      {status && (
        <div
          style={{
            display: 'grid',
            gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))',
            gap: 8,
            marginBottom: 12,
            fontSize: 12,
          }}
        >
          <div style={{ padding: '8px 10px', borderRadius: 7, background: 'var(--bg-subtle)', border: '1px solid var(--border-subtle)' }}>
            <div style={{ color: 'var(--text-muted)', marginBottom: 2 }}>二进制路径</div>
            <div className="mono" style={{ wordBreak: 'break-all', color: 'var(--text-primary)' }}>
              {status.binary_path || '未找到（请安装 agy 或手动填写）'}
            </div>
          </div>
          <div style={{ padding: '8px 10px', borderRadius: 7, background: 'var(--bg-subtle)', border: '1px solid var(--border-subtle)' }}>
            <div style={{ color: 'var(--text-muted)', marginBottom: 2 }}>鉴权方式（纯委托官方 agy）</div>
            <div style={{ color: 'var(--text-primary)' }}>{status.auth_summary}</div>
          </div>
          <div style={{ padding: '8px 10px', borderRadius: 7, background: 'var(--bg-subtle)', border: '1px solid var(--border-subtle)' }}>
            <div style={{ color: 'var(--text-muted)', marginBottom: 2 }}>隔离工作区（远离 secrets.enc）</div>
            <div className="mono" style={{ wordBreak: 'break-all', color: 'var(--text-primary)' }}>
              {status.workspace_root}
            </div>
          </div>
          <div style={{ padding: '8px 10px', borderRadius: 7, background: 'var(--bg-subtle)', border: '1px solid var(--border-subtle)' }}>
            <div style={{ color: 'var(--text-muted)', marginBottom: 2 }}>运行队列与熔断保护</div>
            <div style={{ color: 'var(--text-primary)' }}>
              活跃任务 {status.active_runs} / 上限 {status.max_concurrent_runs}
              {status.last_circuit_break_at ? (
                <span style={{ color: 'var(--amber-text)', marginLeft: 6 }}>
                  · 最近熔断：{new Date(status.last_circuit_break_at).toLocaleTimeString('zh-CN')}
                </span>
              ) : (
                <span style={{ color: 'var(--status-online)', marginLeft: 6 }}>· 状态正常</span>
              )}
            </div>
          </div>
        </div>
      )}

      {status?.issues && status.issues.length > 0 && (
        <div
          style={{
            padding: '9px 12px',
            borderRadius: 8,
            background: 'rgba(245, 158, 11, 0.1)',
            border: '1px solid rgba(245, 158, 11, 0.35)',
            color: 'var(--amber-text)',
            fontSize: 12,
            marginBottom: 12,
          }}
        >
          {status.issues.map((item, idx) => (
            <div key={idx} style={{ display: 'flex', alignItems: 'flex-start', gap: 6, marginBottom: idx < status.issues!.length - 1 ? 4 : 0 }}>
              <AlertTriangle size={13} style={{ flexShrink: 0, marginTop: 2 }} />
              <span>{item}</span>
            </div>
          ))}
        </div>
      )}

      {testBanner && (
        <div
          style={{
            padding: '9px 12px',
            borderRadius: 8,
            background: testBanner.ok ? 'var(--accent-teal-soft)' : 'rgba(239, 68, 68, 0.1)',
            border: `1px solid ${testBanner.ok ? 'var(--accent-teal-border)' : 'rgba(239, 68, 68, 0.35)'}`,
            color: testBanner.ok ? 'var(--accent-teal)' : 'var(--danger-text)',
            fontSize: 12.5,
            marginBottom: 12,
            wordBreak: 'break-word',
          }}
        >
          {testBanner.text}
        </div>
      )}

      {/* Configuration Form */}
      <div className="field-row">
        <div className="field">
          <label className="field-label">运行状态开关</label>
          <label style={{ display: 'inline-flex', alignItems: 'center', gap: 8, height: 36, fontSize: 13, cursor: 'pointer' }}>
            <input
              type="checkbox"
              id="agy-cli-enabled-checkbox"
              checked={enabled}
              onChange={(e) => setEnabled(e.target.checked)}
            />
            <span>启用 Antigravity CLI 无头模式引擎</span>
          </label>
        </div>

        <div className="field">
          <label className="field-label">
            官方 `agy` 可执行文件路径（留空自动扫描 PATH 与官方默认目录）
          </label>
          <input
            type="text"
            className="input mono"
            value={binaryPath}
            placeholder="留空自动发现，如 ~/.local/bin/agy 或 C:\\Users\\...\\agy.exe"
            onChange={(e) => setBinaryPath(e.target.value)}
          />
        </div>
      </div>

      <div className="field-row">
        <div className="field">
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8, marginBottom: 4 }}>
            <label className="field-label" style={{ margin: 0 }}>
              模型 Slug（留空跟随 `agy /model` 默认配置）
            </label>
            <button
              type="button"
              className="btn btn-ghost btn-sm"
              style={{ height: 24, fontSize: 11.5 }}
              disabled={fetchingModels || !status?.installed}
              onClick={() => void handleFetchModels()}
            >
              <Cpu size={11.5} />
              {fetchingModels ? '拉取中...' : '拉取 agy models'}
            </button>
          </div>
          {models.length > 0 ? (
            <div style={{ display: 'flex', gap: 6 }}>
              <select
                className="select mono"
                style={{ flex: 1 }}
                value={models.some((m) => m.id === model) ? model : '__custom__'}
                onChange={(e) => {
                  if (e.target.value !== '__custom__') {
                    setModel(e.target.value);
                    if (modelEmbedsOrForbidsEffort(e.target.value)) {
                      setEffort('');
                    }
                  }
                }}
              >
                <option value="">跟随 agy 默认模型</option>
                {models.map((m) => (
                  <option key={m.id} value={m.id}>
                    {m.name} ({m.id})
                  </option>
                ))}
                {model && !models.some((m) => m.id === model) && (
                  <option value="__custom__">自定义：{model}</option>
                )}
              </select>
              <input
                type="text"
                className="input mono"
                style={{ width: 170 }}
                value={model}
                placeholder="手动输入 slug"
                onChange={(e) => {
                  setModel(e.target.value);
                  if (modelEmbedsOrForbidsEffort(e.target.value)) {
                    setEffort('');
                  }
                }}
              />
            </div>
          ) : (
            <input
              type="text"
              className="input mono"
              value={model}
              placeholder="留空跟随 agy 默认；例如 gemini-4-neon-high"
              onChange={(e) => {
                setModel(e.target.value);
                if (modelEmbedsOrForbidsEffort(e.target.value)) {
                  setEffort('');
                }
              }}
            />
          )}
        </div>

        <div className="field">
          <label className="field-label">思考深度 (`--effort`)</label>
          <select
            className="select"
            disabled={effortLockedByModel}
            value={effortLockedByModel ? '' : effort}
            onChange={(e) => setEffort(e.target.value as AIReasoningEffort)}
          >
            {EFFORT_OPTIONS.map((opt) => (
              <option key={opt.value || 'default'} value={opt.value}>
                {opt.label}
              </option>
            ))}
          </select>
          {effortLockedByModel && (
            <div style={{ marginTop: 4, fontSize: 11.5, color: 'var(--text-muted)' }}>
              所选模型 Slug 已内置/固定思考深度，运行时将自动省略 <code className="mono">--effort</code> 避免参数冲突。
            </div>
          )}
        </div>
      </div>

      {/* Advanced & Anti-Abuse Limits */}
      <div style={{ marginTop: 4, marginBottom: 12 }}>
        <button
          type="button"
          className="btn btn-ghost btn-sm"
          style={{ paddingLeft: 2, fontSize: 12 }}
          onClick={() => setShowAdvanced((v) => !v)}
        >
          {showAdvanced ? <ChevronDown size={13} /> : <ChevronRight size={13} />}
          <Sliders size={12.5} />
          高级超时、并发防风控与权限安全选项
        </button>

        {showAdvanced && (
          <div
            style={{
              marginTop: 8,
              padding: 12,
              borderRadius: 8,
              background: 'var(--bg-subtle)',
              border: '1px solid var(--border-subtle)',
            }}
          >
            <div className="field-row">
              <div className="field">
                <label className="field-label">单轮排障超时 (秒, 30–1800)</label>
                <input
                  type="number"
                  min={30}
                  max={1800}
                  className="input mono"
                  value={timeoutSecStr}
                  onChange={(e) => setTimeoutSecStr(e.target.value)}
                />
              </div>
              <div className="field">
                <label className="field-label">7×24 巡检深度取证超时 (秒, 60–1800)</label>
                <input
                  type="number"
                  min={60}
                  max={1800}
                  className="input mono"
                  value={patrolTimeoutSecStr}
                  onChange={(e) => setPatrolTimeoutSecStr(e.target.value)}
                />
              </div>
              <div className="field">
                <label className="field-label">最大并发无头任务数（防风控上限）</label>
                <select
                  className="select"
                  value={maxConcurrentRuns}
                  onChange={(e) => setMaxConcurrentRuns(Number(e.target.value) === 2 ? 2 : 1)}
                >
                  <option value={1}>1（推荐 · 严格串行排队，最低风控风险）</option>
                  <option value={2}>2（允许对话与后台巡检轻度并行）</option>
                </select>
              </div>
            </div>

            <div style={{ display: 'flex', flexDirection: 'column', gap: 8, marginTop: 6, fontSize: 12.5 }}>
              <label style={{ display: 'inline-flex', alignItems: 'center', gap: 7, cursor: 'pointer' }}>
                <input
                  type="checkbox"
                  checked={disableSlashCommands}
                  onChange={(e) => setDisableSlashCommands(e.target.checked)}
                />
                <span>
                  启用 <code className="mono">--disable-slash-commands</code>（推荐：防止含 `/var/log` 等路径前缀的运维指令误触发 CLI 斜杠命令）
                </span>
              </label>

              <label
                style={{
                  display: 'inline-flex',
                  alignItems: 'center',
                  gap: 7,
                  cursor: 'pointer',
                  color: dangerouslySkipPermissions ? 'var(--amber-text)' : 'var(--text-secondary)',
                }}
              >
                <input
                  type="checkbox"
                  checked={dangerouslySkipPermissions}
                  onChange={(e) => setDangerouslySkipPermissions(e.target.checked)}
                />
                <span>
                  [高危高级项] 传递 <code className="mono">--dangerously-skip-permissions</code>（默认关闭；请优先使用上方「一键写入 MCP 权限白名单」，仅在强隔离容器且明确了解风险时开启）
                </span>
              </label>
            </div>
          </div>
        )}
      </div>

      {/* Action Buttons */}
      <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap', marginBottom: 10 }}>
        <button
          type="button"
          id="agy-cli-save-btn"
          className="btn"
          disabled={saving}
          onClick={() => void handleSave(false)}
        >
          {saving ? '保存中...' : '保存配置'}
        </button>
        <button
          type="button"
          id="agy-cli-save-activate-btn"
          className="btn btn-primary"
          disabled={saving}
          onClick={() => void handleSave(true)}
        >
          <Sparkles size={13.5} />
          {saving ? '保存中...' : isActive ? '保存并保持默认引擎' : '启用并设为全局默认 AI 引擎'}
        </button>
      </div>

      {/* Collapsible Official Auth & Docker Setup Guide */}
      <div>
        <button
          type="button"
          className="btn btn-ghost btn-sm"
          style={{ paddingLeft: 2, fontSize: 12 }}
          onClick={() => setShowAuthGuide((v) => !v)}
        >
          {showAuthGuide ? <ChevronDown size={13} /> : <ChevronRight size={13} />}
          <KeyRound size={12.5} />
          官方安装、无头登录与 Docker 合规部署指引
        </button>

        {showAuthGuide && (
          <div
            style={{
              marginTop: 8,
              padding: 12,
              borderRadius: 8,
              background: 'var(--bg-subtle)',
              border: '1px solid var(--border-subtle)',
              fontSize: 12,
              lineHeight: 1.6,
              display: 'flex',
              flexDirection: 'column',
              gap: 10,
            }}
          >
            <div>
              <strong>1. 宿主机 / Windows 桌面端（最推荐）：</strong>
              <div style={{ color: 'var(--text-secondary)' }}>
                使用官方脚本安装 `agy` 后，在本机终端交互运行一次 <code className="mono">agy</code> 完成登录，再点击上方「一键写入 MCP 权限白名单」即可。
              </div>
              <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', marginTop: 4 }}>
                <button
                  type="button"
                  className="btn btn-sm"
                  onClick={() =>
                    void copySnippet(
                      'install-unix',
                      'curl -fsSL https://antigravity.google/cli/install.sh | bash',
                      'Linux/macOS 官方安装命令'
                    )
                  }
                >
                  {copiedKey === 'install-unix' ? <Check size={12} /> : <Copy size={12} />}
                  复制 Linux/macOS 安装命令
                </button>
                <button
                  type="button"
                  className="btn btn-sm"
                  onClick={() =>
                    void copySnippet(
                      'install-win',
                      'irm https://antigravity.google/cli/install.ps1 | iex',
                      'Windows PowerShell 官方安装命令'
                    )
                  }
                >
                  {copiedKey === 'install-win' ? <Check size={12} /> : <Copy size={12} />}
                  复制 Windows 安装命令
                </button>
              </div>
            </div>

            <div>
              <strong>2. Docker 容器内合规认证（主镜像已基于 debian:bookworm-slim，原生支持 glibc）：</strong>
              <ul style={{ margin: '4px 0 0', paddingLeft: 18, color: 'var(--text-secondary)' }}>
                <li>
                  <strong>方式 A（个人/企业账号远程 OAuth）：</strong>挂载持久化 <code className="mono">/home/sns/.gemini</code> 卷，执行{' '}
                  <code className="mono">docker exec -it serverneedsafe agy</code>，按官方提示将授权链接复制到本地浏览器登录并回填授权码。
                </li>
                <li>
                  <strong>方式 B（Google Cloud ADC 企业无头）：</strong>挂载 ADC JSON 并设置环境变量{' '}
                  <code className="mono">AGY_ADC_AUTH=true</code> 与 <code className="mono">GOOGLE_APPLICATION_CREDENTIALS</code>。
                </li>
                <li>
                  <strong>方式 C（Gemini API Key）：</strong>在容器 <code className="mono">~/.gemini/antigravity-cli/settings.json</code> 写入{' '}
                  <code className="mono">{`{"modelProvider":"gemini"}`}</code> 并注入 <code className="mono">GEMINI_API_KEY</code> 环境变量。
                </li>
              </ul>
            </div>
          </div>
        )}
      </div>
    </section>
  );
};
