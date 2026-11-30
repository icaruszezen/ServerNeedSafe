export function formatDurationMs(ms: number | undefined, live = false): string {
  if (ms === undefined || !Number.isFinite(ms) || ms < 0) {
    return live ? '0s' : '';
  }
  if (ms === 0) {
    return live ? '0s' : '';
  }
  if (live) {
    if (ms < 1000) return '<1s';
    const totalSec = Math.floor(ms / 1000);
    if (totalSec < 60) return `${totalSec}s`;
    const mins = Math.floor(totalSec / 60);
    const secs = totalSec % 60;
    return `${mins}m ${String(secs).padStart(2, '0')}s`;
  }
  if (ms < 1000) {
    return `${Math.round(ms)}ms`;
  }
  if (ms < 60_000) {
    return `${(ms / 1000).toFixed(1)}s`;
  }
  const totalSec = Math.round(ms / 1000);
  const mins = Math.floor(totalSec / 60);
  const secs = totalSec % 60;
  return `${mins}m ${String(secs).padStart(2, '0')}s`;
}

export function computeElapsedMs(
  startedAt: string | undefined,
  completedAt: string | undefined,
  recordedDurationMs: number | undefined,
  nowMs: number,
  isRunning: boolean
): number {
  if (!isRunning) {
    if (typeof recordedDurationMs === 'number' && Number.isFinite(recordedDurationMs) && recordedDurationMs > 0) {
      return recordedDurationMs;
    }
    if (startedAt && completedAt) {
      const start = Date.parse(startedAt);
      const end = Date.parse(completedAt);
      if (Number.isFinite(start) && Number.isFinite(end) && end >= start) {
        return end - start;
      }
    }
    return 0;
  }

  if (!startedAt) return 0;
  const start = Date.parse(startedAt);
  if (!Number.isFinite(start)) return 0;
  return Math.max(0, nowMs - start);
}

const TRANSIENT_HTTP_STATUSES = new Set([0, 408, 429, 502, 503, 504]);
const TRANSIENT_MSG_RE =
  /timeout|timed out|failed to fetch|networkerror|network error|load failed|gateway|econnreset|socket hang up|aborted/i;

export function isTransientApprovalNetworkError(err: unknown): boolean {
  if (!err || typeof err !== 'object') {
    return false;
  }
  const maybeStatus = (err as { status?: unknown }).status;
  if (typeof maybeStatus === 'number' && Number.isFinite(maybeStatus)) {
    if (TRANSIENT_HTTP_STATUSES.has(maybeStatus)) {
      return true;
    }
    // Explicit 4xx business / auth errors are not transient network drops.
    if (maybeStatus >= 400 && maybeStatus < 500) {
      return false;
    }
  }
  const name = typeof (err as { name?: unknown }).name === 'string' ? (err as { name: string }).name : '';
  if (name === 'AbortError' || err instanceof TypeError) {
    return true;
  }
  const msg = typeof (err as { message?: unknown }).message === 'string' ? (err as { message: string }).message : '';
  return TRANSIENT_MSG_RE.test(msg);
}

export function getApprovalPollIntervalMs(runningExtCount: number, recoveryWatchCount: number): number {
  return runningExtCount > 0 || recoveryWatchCount > 0 ? 1500 : 5000;
}
