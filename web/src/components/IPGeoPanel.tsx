import React, { useCallback, useEffect, useRef, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Database,
  Download,
  Globe,
  HardDrive,
  RefreshCw,
  Save,
  Search,
  ShieldCheck,
  Upload,
} from 'lucide-react';
import { api } from '../api';
import type {
  IPGeoDBFileStatus,
  IPGeoLookupResponse,
  IPGeoStatusView,
} from '../types';
import {
  formatIPGeoBytes,
  ipGeoBadgeTone,
  ipGeoMirrorModeLabel,
  ipGeoOriginLabel,
} from '../utils/ipGeo';
import { formatDateTime } from './MonitorCharts';

export interface IPGeoPanelProps {
  onStatusChange?: (status: {
    enabled: boolean;
    ready: boolean;
    fullReady: boolean;
    syncing: boolean;
  }) => void;
  onNotify: (msg: string) => void;
}

const SAMPLE_IPS = [
  '114.114.114.114',
  '1.1.1.1',
  '2001:4860:4860::8888',
  '100.64.0.1',
  '192.168.1.1',
];

export const IPGeoPanel: React.FC<IPGeoPanelProps> = ({
  onStatusChange,
  onNotify,
}) => {
  const [status, setStatus] = useState<IPGeoStatusView | null>(null);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);

  // Config drafts
  const [enabled, setEnabled] = useState(true);
  const [autoUpdateEnabled, setAutoUpdateEnabled] = useState(true);
  const [updateIntervalDays, setUpdateIntervalDays] = useState(7);
  const [customV4Url, setCustomV4Url] = useState('');
  const [customV6Url, setCustomV6Url] = useState('');
  const [showAdvanced, setShowAdvanced] = useState(false);
  const [hydrated, setHydrated] = useState(false);

  // Action states
  const [saving, setSaving] = useState(false);
  const [syncingTarget, setSyncingTarget] = useState<'' | 'all' | 'v4' | 'v6'>('');
  const [uploadingTarget, setUploadingTarget] = useState<'' | 'auto' | 'v4' | 'v6'>('');
  const fileInputAutoRef = useRef<HTMLInputElement | null>(null);
  const fileInputV4Ref = useRef<HTMLInputElement | null>(null);
  const fileInputV6Ref = useRef<HTMLInputElement | null>(null);

  // Interactive test lookup state
  const [lookupInput, setLookupInput] = useState('');
  const [lookingUp, setLookingUp] = useState(false);
  const [lookupResult, setLookupResult] = useState<IPGeoLookupResponse | null>(null);
  const [lookupError, setLookupError] = useState('');

  const hydrateDrafts = useCallback((st: IPGeoStatusView) => {
    setEnabled(Boolean(st.settings.enabled));
    setAutoUpdateEnabled(Boolean(st.settings.auto_update_enabled));
    setUpdateIntervalDays(st.settings.update_interval_days || 7);
    setCustomV4Url(st.settings.custom_v4_url || '');
    setCustomV6Url(st.settings.custom_v6_url || '');
    if (st.settings.custom_v4_url || st.settings.custom_v6_url) {
      setShowAdvanced(true);
    }
    setHydrated(true);
  }, []);

  const reportStatus = useCallback(
    (st: IPGeoStatusView) => {
      onStatusChange?.({
        enabled: Boolean(st.settings.enabled),
        ready: Boolean(st.ready),
        fullReady: Boolean(st.full_ready),
        syncing: Boolean(st.syncing),
      });
    },
    [onStatusChange]
  );

  const loadStatus = useCallback(
    async (silent = false, resyncDrafts = false) => {
      if (!silent) setRefreshing(true);
      try {
        const st = await api.getIPGeoStatus();
        setStatus(st);
        reportStatus(st);
        if (!hydrated || resyncDrafts) {
          hydrateDrafts(st);
        }
      } catch (err: any) {
        if (!silent) {
          onNotify(err?.message || '加载 IP 归属库状态失败');
        }
      } finally {
        setLoading(false);
        setRefreshing(false);
      }
    },
    [hydrated, hydrateDrafts, onNotify, reportStatus]
  );

  useEffect(() => {
    void loadStatus(false, true);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  // Poll quietly while background sync is running
  useEffect(() => {
    const timer = window.setInterval(() => {
      if (document.hidden) return;
      if (status?.syncing || !status?.full_ready) {
        void loadStatus(true, false);
      }
    }, 5000);
    return () => window.clearInterval(timer);
  }, [loadStatus, status?.syncing, status?.full_ready]);

  const handleSaveConfig = async (e: React.FormEvent) => {
    e.preventDefault();
    setSaving(true);
    try {
      const clampedDays = Math.min(90, Math.max(1, Number(updateIntervalDays) || 7));
      const res = await api.updateIPGeoConfig({
        enabled,
        auto_update_enabled: autoUpdateEnabled,
        update_interval_days: clampedDays,
        custom_v4_url: customV4Url.trim(),
        custom_v6_url: customV6Url.trim(),
        initialized: true,
      });
      setStatus(res.status);
      reportStatus(res.status);
      hydrateDrafts(res.status);
      onNotify('已保存 IP 归属库配置');
    } catch (err: any) {
      onNotify(err?.message || '保存 IP 归属库配置失败');
    } finally {
      setSaving(false);
    }
  };

  const handleSync = async (target: 'all' | 'v4' | 'v6') => {
    setSyncingTarget(target);
    try {
      const res = await api.syncIPGeoNow(target);
      setStatus(res.status);
      reportStatus(res.status);
      const r = res.result;
      const errs = [
        r.ipv4_error ? `IPv4: ${r.ipv4_error}` : '',
        r.ipv6_error ? `IPv6: ${r.ipv6_error}` : '',
      ].filter(Boolean);
      if (errs.length > 0) {
        onNotify(`部分同步完成，存在异常：${errs.join('；')}`);
      } else {
        const label =
          target === 'v4'
            ? 'IPv4 归属库'
            : target === 'v6'
            ? 'IPv6 归属库'
            : 'IPv4 + IPv6 双栈归属库';
        onNotify(`${label}同步并热加载完成`);
      }
    } catch (err: any) {
      onNotify(err?.message || '同步 IP 归属库失败，可检查网络或尝试离线手动上传 .xdb');
      await loadStatus(true, false);
    } finally {
      setSyncingTarget('');
    }
  };

  const handleUploadFile = async (file: File | null, target: 'auto' | 'v4' | 'v6') => {
    if (!file) return;
    setUploadingTarget(target);
    const ver: 0 | 4 | 6 = target === 'v4' ? 4 : target === 'v6' ? 6 : 0;
    try {
      const res = await api.uploadIPGeoXDB(file, ver);
      setStatus(res.status);
      reportStatus(res.status);
      onNotify(`已成功校验并热加载 IPv${res.ip_version} 归属库 (${file.name})`);
    } catch (err: any) {
      onNotify(err?.message || '上传 .xdb 文件失败，请确认文件为有效的 ip2region v2/v3 数据库');
    } finally {
      setUploadingTarget('');
      if (fileInputAutoRef.current) fileInputAutoRef.current.value = '';
      if (fileInputV4Ref.current) fileInputV4Ref.current.value = '';
      if (fileInputV6Ref.current) fileInputV6Ref.current.value = '';
    }
  };

  const runLookup = async (ipStr: string) => {
    const trimmed = ipStr.trim();
    if (!trimmed) return;
    setLookupInput(trimmed);
    setLookingUp(true);
    setLookupError('');
    try {
      const res = await api.lookupIPGeo(trimmed);
      setLookupResult(res);
    } catch (err: any) {
      setLookupResult(null);
      setLookupError(err?.message || '查询失败');
    } finally {
      setLookingUp(false);
    }
  };

  const renderDBCard = (db: IPGeoDBFileStatus, target: 'v4' | 'v6') => {
    const isSyncingThis = syncingTarget === target || syncingTarget === 'all' || Boolean(status?.syncing);
    const isUploadingThis = uploadingTarget === target;
    const fileRef = target === 'v4' ? fileInputV4Ref : fileInputV6Ref;

    return (
      <div className={`ipgeo-db-card ${db.loaded ? 'is-loaded' : 'is-missing'}`}>
        <div className="ipgeo-db-head">
          <div className="ipgeo-db-title">
            <Database size={15} />
            <strong>IPv{db.ip_version} 离线库</strong>
            <span className="mono muted-inline">{db.file_name}</span>
          </div>
          {db.loaded ? (
            <span className="tag-chip teal">
              <CheckCircle2 size={11.5} /> 已加载
            </span>
          ) : (
            <span className="tag-chip amber">
              <AlertTriangle size={11.5} /> 未就绪
            </span>
          )}
        </div>

        <div className="kv-list" style={{ marginTop: 10 }}>
          <div className="kv-row">
            <span className="kv-key">文件体积 / 结构</span>
            <span className="kv-val mono">
              {db.loaded
                ? `${formatIPGeoBytes(db.file_size_bytes)} · XDB v${db.structure_version || 3} (VectorIndex ~512KB RAM)`
                : '尚未下载或上传'}
            </span>
          </div>
          <div className="kv-row">
            <span className="kv-key">来源渠道</span>
            <span className="kv-val">
              {ipGeoOriginLabel(db.origin)}
              {db.source_detail ? `（${db.source_detail}）` : ''}
            </span>
          </div>
          <div className="kv-row">
            <span className="kv-key">最近更新 / 库构建</span>
            <span className="kv-val mono" style={{ fontSize: 12 }}>
              {db.updated_at ? formatDateTime(db.updated_at) : '—'}
              {db.built_at ? ` · 库生成于 ${formatDateTime(db.built_at)}` : ''}
            </span>
          </div>
        </div>

        {db.last_error && (
          <div className="ipgeo-db-error">
            <AlertTriangle size={13} />
            <span>{db.last_error}</span>
          </div>
        )}

        <div className="ipgeo-db-actions">
          <button
            type="button"
            className="btn btn-sm"
            disabled={isSyncingThis || Boolean(uploadingTarget)}
            onClick={() => void handleSync(target)}
          >
            <Download size={13} className={syncingTarget === target ? 'spin-icon' : ''} />
            {syncingTarget === target ? '同步中...' : `拉取 IPv${db.ip_version}`}
          </button>
          <button
            type="button"
            className="btn btn-sm btn-ghost"
            disabled={Boolean(syncingTarget) || isUploadingThis}
            onClick={() => fileRef.current?.click()}
          >
            <Upload size={13} />
            {isUploadingThis ? '校验中...' : `上传 IPv${db.ip_version} .xdb`}
          </button>
          <input
            ref={fileRef}
            type="file"
            accept=".xdb,application/octet-stream"
            style={{ display: 'none' }}
            onChange={(e) => void handleUploadFile(e.target.files?.[0] || null, target)}
          />
        </div>
      </div>
    );
  };

  if (loading && !status) {
    return (
      <div className="empty-state">
        <RefreshCw size={20} className="spin-icon" />
        <p>正在加载 IP 归属库状态...</p>
      </div>
    );
  }

  return (
    <div className="ipgeo-panel" id="ipgeo-management-panel">
      {/* Top Overview Banner */}
      <div className="panel ipgeo-hero-card">
        <div className="ipgeo-hero-main">
          <div className="ipgeo-hero-title-row">
            <Globe size={18} style={{ color: 'var(--accent-teal)' }} />
            <h3>开源离线 IP 归属库（ip2region 双栈 IPv4 + IPv6）</h3>
            {!status?.settings.enabled ? (
              <span className="tag-chip">已停用</span>
            ) : status?.syncing ? (
              <span className="tag-chip amber">
                <RefreshCw size={11.5} className="spin-icon" /> 后台同步中
              </span>
            ) : status?.full_ready ? (
              <span className="tag-chip teal">
                <ShieldCheck size={11.5} /> 双栈已就绪
              </span>
            ) : status?.ready ? (
              <span className="tag-chip amber">部分就绪</span>
            ) : (
              <span className="tag-chip amber">待拉取（本地内网语义识别已生效）</span>
            )}
          </div>
          <p className="muted-inline" style={{ marginTop: 6, lineHeight: 1.55 }}>
            100% 本地离线微秒级查询（VectorIndex 仅占 ~1 MB 内存，绝不向外泄露告警 IP）。发生 SSH 爆破、新来源 IP 登录、异常外联、业务/NewAPI 攻击告警时，自动在告警卡片、Webhook（飞书/钉钉/企微）、QQ 机器人通知、AI/MCP 诊断上下文以及单机安全面板与攻击源榜单中显示归属地与运营商。
          </p>
          <div className="ipgeo-hero-meta mono">
            <span>
              <HardDrive size={12} /> 数据目录：{status?.data_dir || '—'}
            </span>
            <span>· 镜像策略：{ipGeoMirrorModeLabel(status?.mirror_mode)}（复用安全保险库设置）</span>
            <span>· 内存缓存：{status?.cache_entries ?? 0} 条</span>
            {status?.next_auto_sync_at && (
              <span>· 下次自动更新：{formatDateTime(status.next_auto_sync_at)}</span>
            )}
          </div>
        </div>

        <div className="ipgeo-hero-actions">
          <button
            type="button"
            className="btn btn-sm"
            disabled={refreshing}
            onClick={() => void loadStatus(false, false)}
          >
            <RefreshCw size={13} className={refreshing ? 'spin-icon' : ''} /> 刷新状态
          </button>
          <button
            type="button"
            className="btn btn-sm"
            disabled={Boolean(syncingTarget) || Boolean(uploadingTarget)}
            onClick={() => fileInputAutoRef.current?.click()}
            title="离线环境可直接上传 ip2region_v4.xdb 或 ip2region_v6.xdb，系统自动识别版本并热替换"
          >
            <Upload size={13} /> {uploadingTarget === 'auto' ? '校验导入中...' : '离线上传 .xdb'}
          </button>
          <input
            ref={fileInputAutoRef}
            type="file"
            accept=".xdb,application/octet-stream"
            style={{ display: 'none' }}
            onChange={(e) => void handleUploadFile(e.target.files?.[0] || null, 'auto')}
          />
          <button
            type="button"
            id="ipgeo-sync-all-btn"
            className="btn btn-primary btn-sm"
            disabled={Boolean(syncingTarget) || Boolean(status?.syncing) || Boolean(uploadingTarget)}
            onClick={() => void handleSync('all')}
          >
            <Download size={13.5} className={syncingTarget === 'all' || status?.syncing ? 'spin-icon' : ''} />
            {syncingTarget === 'all' || status?.syncing ? '同步中...' : '一键同步双栈库'}
          </button>
        </div>
      </div>

      {/* Dual-Stack Database Status Cards */}
      {status && (
        <div className="ipgeo-db-grid">
          {renderDBCard(status.ipv4, 'v4')}
          {renderDBCard(status.ipv6, 'v6')}
        </div>
      )}

      {/* Bottom 2-Column Area: Policy Form + Live IP Lookup Tester */}
      <div className="ipgeo-bottom-grid">
        <form className="panel ipgeo-config-card" onSubmit={(e) => void handleSaveConfig(e)}>
          <div className="panel-header-row" style={{ marginBottom: 12 }}>
            <strong>同步策略与运行开关</strong>
          </div>

          <div className="ipgeo-form-stack">
            <label className="field-check">
              <input
                type="checkbox"
                checked={enabled}
                onChange={(e) => setEnabled(e.target.checked)}
              />
              <span>
                <strong>启用告警与安全面板 IP 归属自动识别</strong>
                <span className="muted-inline" style={{ display: 'block' }}>
                  关闭后不再为告警/推送附加归属标签；开启后即使库尚未下载也会自动识别内网、回环与 Tailscale/CGNAT 组网地址
                </span>
              </span>
            </label>

            <label className="field-check">
              <input
                type="checkbox"
                checked={autoUpdateEnabled}
                onChange={(e) => setAutoUpdateEnabled(e.target.checked)}
              />
              <span>
                <strong>开启后台定期自动更新 ip2region 数据库</strong>
                <span className="muted-inline" style={{ display: 'block' }}>
                  通过安全保险库配置的 GitHub 镜像加速线路后台静默拉取并热切换，离线环境可关闭并改用手动上传
                </span>
              </span>
            </label>

            <div className="ipgeo-inline-field">
              <label htmlFor="ipgeo-interval-days">自动更新周期（天）</label>
              <input
                id="ipgeo-interval-days"
                type="number"
                className="input"
                min={1}
                max={90}
                value={updateIntervalDays}
                onChange={(e) => setUpdateIntervalDays(Number(e.target.value) || 7)}
                disabled={!autoUpdateEnabled}
                style={{ width: 110 }}
              />
              <span className="muted-inline">范围 1 ~ 90 天（默认 7 天）</span>
            </div>

            <div>
              <button
                type="button"
                className="btn btn-ghost btn-sm"
                style={{ paddingLeft: 0 }}
                onClick={() => setShowAdvanced((v) => !v)}
              >
                {showAdvanced ? <ChevronDown size={14} /> : <ChevronRight size={14} />}
                高级选项：自定义下载源地址（可选）
              </button>

              {showAdvanced && (
                <div className="ipgeo-advanced-box">
                  <div className="form-field">
                    <label>IPv4 .xdb 下载地址（留空使用官方源 + 镜像加速）</label>
                    <input
                      type="url"
                      className="input mono"
                      placeholder={status?.default_v4_url}
                      value={customV4Url}
                      onChange={(e) => setCustomV4Url(e.target.value)}
                    />
                  </div>
                  <div className="form-field">
                    <label>IPv6 .xdb 下载地址（留空使用官方源 + 镜像加速）</label>
                    <input
                      type="url"
                      className="input mono"
                      placeholder={status?.default_v6_url}
                      value={customV6Url}
                      onChange={(e) => setCustomV6Url(e.target.value)}
                    />
                  </div>
                </div>
              )}
            </div>

            <div style={{ display: 'flex', justifyContent: 'flex-end', marginTop: 4 }}>
              <button
                type="submit"
                id="ipgeo-save-config-btn"
                className="btn btn-primary btn-sm"
                disabled={saving}
              >
                <Save size={13.5} /> {saving ? '保存中...' : '保存策略'}
              </button>
            </div>
          </div>
        </form>

        {/* Live IP Lookup Tester */}
        <div className="panel ipgeo-tester-card">
          <div className="panel-header-row" style={{ marginBottom: 12 }}>
            <strong>IP 归属即时自测</strong>
          </div>
          <p className="muted-inline" style={{ marginBottom: 10 }}>
            输入任意 IPv4 或 IPv6 地址，验证当前本地离线库的解析精度与格式。
          </p>

          <form
            className="ipgeo-lookup-form"
            onSubmit={(e) => {
              e.preventDefault();
              void runLookup(lookupInput);
            }}
          >
            <input
              id="ipgeo-lookup-input"
              type="text"
              className="input mono"
              placeholder="例如 114.114.114.114 或 2001:4860:4860::8888"
              value={lookupInput}
              onChange={(e) => setLookupInput(e.target.value)}
            />
            <button
              type="submit"
              id="ipgeo-lookup-submit-btn"
              className="btn btn-primary btn-sm"
              disabled={lookingUp || !lookupInput.trim()}
            >
              <Search size={13.5} /> {lookingUp ? '查询中...' : '查询'}
            </button>
          </form>

          <div className="ipgeo-sample-chips">
            <span className="muted-inline">快捷示例：</span>
            {SAMPLE_IPS.map((sample) => (
              <button
                key={sample}
                type="button"
                className="group-pill mono"
                style={{ fontSize: 11.5, padding: '2px 8px' }}
                onClick={() => void runLookup(sample)}
              >
                {sample}
              </button>
            ))}
          </div>

          {lookupError && (
            <div className="ipgeo-db-error" style={{ marginTop: 12 }}>
              <AlertTriangle size={13.5} />
              <span>{lookupError}</span>
            </div>
          )}

          {lookupResult && (
            <div className="ipgeo-lookup-result" id="ipgeo-lookup-result">
              <div className="ipgeo-lookup-result-head">
                <span className="mono" style={{ fontWeight: 650 }}>
                  {lookupResult.ip}
                </span>
                <span className="tag-chip" style={{ fontSize: 11 }}>
                  IPv{lookupResult.ip_version}
                </span>
                {lookupResult.found && lookupResult.geo ? (
                  <span
                    className={`ipgeo-chip tone-${ipGeoBadgeTone(lookupResult.geo.scope)}`}
                  >
                    {lookupResult.geo.label}
                  </span>
                ) : (
                  <span className="tag-chip amber">
                    {lookupResult.db_loaded ? '未命中记录' : `IPv${lookupResult.ip_version} 库尚未加载`}
                  </span>
                )}
              </div>

              {lookupResult.found && lookupResult.geo && (
                <div className="kv-list" style={{ marginTop: 8 }}>
                  {lookupResult.geo.country && (
                    <div className="kv-row">
                      <span className="kv-key">国家/地区</span>
                      <span className="kv-val">
                        {lookupResult.geo.country}
                        {lookupResult.geo.country_code ? ` (${lookupResult.geo.country_code})` : ''}
                      </span>
                    </div>
                  )}
                  {(lookupResult.geo.province || lookupResult.geo.city) && (
                    <div className="kv-row">
                      <span className="kv-key">省 / 市</span>
                      <span className="kv-val">
                        {[lookupResult.geo.province, lookupResult.geo.city].filter(Boolean).join(' · ')}
                      </span>
                    </div>
                  )}
                  {lookupResult.geo.isp && (
                    <div className="kv-row">
                      <span className="kv-key">运营商 / 机构</span>
                      <span className="kv-val">{lookupResult.geo.isp}</span>
                    </div>
                  )}
                  <div className="kv-row">
                    <span className="kv-key">识别来源</span>
                    <span className="kv-val mono" style={{ fontSize: 12 }}>
                      {lookupResult.geo.source || 'builtin'} · scope={lookupResult.geo.scope}
                    </span>
                  </div>
                </div>
              )}
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
