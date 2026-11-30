import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createServer } from 'vite';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const webDir = path.resolve(__dirname, '..');

test('approvalProgress helpers format durations, track live elapsed time, and classify transient timeouts', async () => {
  const vite = await createServer({
    root: webDir,
    logLevel: 'silent',
    server: { middlewareMode: true },
    appType: 'custom',
  });

  try {
    const mod = await vite.ssrLoadModule('/src/utils/approvalProgress.ts');

    // 1. Duration formatting for finished vs live steps (including 30s~300s long steps)
    assert.equal(mod.formatDurationMs(0, false), '');
    assert.equal(mod.formatDurationMs(0, true), '0s');
    assert.equal(mod.formatDurationMs(420, false), '420ms');
    assert.equal(mod.formatDurationMs(420, true), '<1s');
    assert.equal(mod.formatDurationMs(27100, false), '27.1s');
    assert.equal(mod.formatDurationMs(27100, true), '27s');
    assert.equal(mod.formatDurationMs(185400, false), '3m 05s');
    assert.equal(mod.formatDurationMs(185400, true), '3m 05s');

    // 2. Live elapsed computation for running 30s~300s steps vs recorded terminal duration
    const startISO = '2026-11-30T09:14:33.487Z';
    const liveNowMs = Date.parse('2026-11-30T09:14:58.487Z'); // +25s
    assert.equal(mod.computeElapsedMs(startISO, undefined, 0, liveNowMs, true), 25_000);
    assert.equal(
      mod.computeElapsedMs(startISO, '2026-11-30T09:15:00.588Z', 27101, liveNowMs, false),
      27101
    );
    assert.equal(
      mod.computeElapsedMs(startISO, '2026-11-30T09:15:00.588Z', 0, liveNowMs, false),
      27101
    );

    // 3. Transient proxy/network timeout detection vs explicit 4xx business rejections
    assert.equal(mod.isTransientApprovalNetworkError({ status: 504, message: 'Gateway Timeout' }), true);
    assert.equal(mod.isTransientApprovalNetworkError({ status: 502, message: 'Bad Gateway' }), true);
    assert.equal(mod.isTransientApprovalNetworkError({ status: 408, message: 'Request Timeout' }), true);
    assert.equal(mod.isTransientApprovalNetworkError(new TypeError('Failed to fetch')), true);
    assert.equal(mod.isTransientApprovalNetworkError({ name: 'AbortError', message: 'The operation was aborted' }), true);
    assert.equal(mod.isTransientApprovalNetworkError({ status: 400, message: '该外部 AI 变更计划已处理' }), false);
    assert.equal(mod.isTransientApprovalNetworkError({ status: 403, message: 'Forbidden' }), false);
    assert.equal(mod.isTransientApprovalNetworkError({ status: 404, message: 'Not Found' }), false);

    // 4. Polling cadence stays fast while plans are running or recovering from a proxy timeout
    assert.equal(mod.getApprovalPollIntervalMs(1, 0), 1500);
    assert.equal(mod.getApprovalPollIntervalMs(0, 1), 1500);
    assert.equal(mod.getApprovalPollIntervalMs(0, 0), 5000);
  } finally {
    await vite.close();
  }
});
