import type { IPGeoInfo } from '../types';

/**
 * Normalizes an IP token that may carry a failure count suffix like "203.0.113.77(48)",
 * IPv6 brackets, port numbers, or interface zone IDs into a lookup key matching backend ip_geos maps.
 */
export function normalizeIPToken(raw?: string): string {
  if (!raw) return '';
  let s = raw.trim();
  const parenIdx = s.indexOf('(');
  if (parenIdx > 0) {
    s = s.slice(0, parenIdx).trim();
  }
  if (s.startsWith('[') && s.includes(']')) {
    const closeIdx = s.indexOf(']');
    s = s.slice(1, closeIdx);
  } else if (/^\d{1,3}(?:\.\d{1,3}){3}:\d+$/.test(s)) {
    s = s.slice(0, s.lastIndexOf(':'));
  }
  const pctIdx = s.indexOf('%');
  if (pctIdx > 0) {
    s = s.slice(0, pctIdx);
  }
  return s.trim();
}

export function lookupIPGeo(
  raw?: string,
  ipGeos?: Record<string, IPGeoInfo>
): IPGeoInfo | undefined {
  if (!raw || !ipGeos) return undefined;
  const direct = ipGeos[raw];
  if (direct && direct.label) return direct;
  const norm = normalizeIPToken(raw);
  if (!norm) return undefined;
  const found = ipGeos[norm] || ipGeos[norm.toLowerCase()];
  return found && found.label ? found : undefined;
}

export function ipGeoEntriesList(ipGeos?: Record<string, IPGeoInfo>): IPGeoInfo[] {
  if (!ipGeos) return [];
  return Object.entries(ipGeos)
    .filter(([, g]) => Boolean(g && g.label))
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([ip, g]) => ({ ...g, ip: g.ip || ip }));
}

export function ipGeoBadgeTone(scope?: string): 'public' | 'local' | 'reserved' {
  switch (scope) {
    case 'private':
    case 'loopback':
    case 'cgnat':
    case 'link_local':
      return 'local';
    case 'reserved':
      return 'reserved';
    default:
      return 'public';
  }
}

export function formatIPGeoBytes(bytes?: number): string {
  if (!bytes || bytes <= 0) return '—';
  if (bytes < 1024) return `${bytes} B`;
  const kb = bytes / 1024;
  if (kb < 1024) return `${kb.toFixed(1)} KB`;
  const mb = kb / 1024;
  return `${mb.toFixed(2)} MB`;
}

export function ipGeoOriginLabel(origin?: string): string {
  switch (origin) {
    case 'auto_sync':
      return '自动镜像同步';
    case 'manual_upload':
      return '离线手动上传';
    case 'local_disk':
      return '本地已有库';
    default:
      return '尚未加载';
  }
}

export function ipGeoMirrorModeLabel(mode?: string): string {
  switch (mode) {
    case 'direct':
      return 'GitHub 官方直连';
    case 'custom':
      return '自定义加速镜像';
    default:
      return '自动择优（直连 + 国内镜像池）';
  }
}

export function matchesIPGeoQuery(
  query: string,
  ipGeos?: Record<string, IPGeoInfo>
): boolean {
  if (!query || !ipGeos) return false;
  const q = query.trim().toLowerCase();
  if (!q) return false;
  for (const [ip, g] of Object.entries(ipGeos)) {
    const hay = [ip, g.label, g.country, g.country_code, g.province, g.city, g.isp]
      .filter(Boolean)
      .join(' ')
      .toLowerCase();
    if (hay.includes(q)) return true;
  }
  return false;
}
