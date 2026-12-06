import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createServer } from 'vite';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const webDir = path.resolve(__dirname, '..');

test('aiSessionStream reducers hydrate snapshots, handle multi-step syncs, cancel/error transitions, and track background completions', async () => {
  const vite = await createServer({
    root: webDir,
    logLevel: 'silent',
    server: { middlewareMode: true },
    appType: 'custom',
  });

  try {
    const mod = await vite.ssrLoadModule('/src/utils/aiSessionStream.ts');

    // 1. Hydrating from a live backend run_snapshot restores accumulated delta, reasoning, and tools
    const snap = {
      run_id: 'run-1',
      session_id: 'sess-a',
      kind: 'chat',
      status: 'running',
      started_at: '2026-12-06T08:00:00Z',
      updated_at: '2026-12-06T08:00:12Z',
      delta: '第一步：已完成磁盘检查。',
      reasoning: '先排查 /var/log 是否写满',
      tools: [
        {
          id: 'tool-1',
          name: 'exec_ssh_command',
          risk: 'read_only',
          status: 'executed',
          arguments: '{"command":"df -h"}',
          result: '/dev/vda1 96%',
        },
      ],
    };
    let state = mod.hydrateFromRunSnapshot(snap);
    assert.equal(state.streaming, true);
    assert.equal(state.runId, 'run-1');
    assert.equal(state.delta, '第一步：已完成磁盘检查。');
    assert.equal(state.reasoning, '先排查 /var/log 是否写满');
    assert.equal(state.tools.length, 1);

    // 2. Subsequent delta, reasoning_delta, and tool_start/tool_result upsert cleanly without losing snapshot data
    let tr = mod.applyStreamEvent(state, { type: 'reasoning_delta', reasoning_delta: '，继续检查大文件' });
    state = tr.nextState;
    assert.equal(state.reasoning, '先排查 /var/log 是否写满，继续检查大文件');

    tr = mod.applyStreamEvent(state, { type: 'delta', delta: '第二步：定位到 nginx 日志过大。' });
    state = tr.nextState;
    assert.equal(state.delta, '第一步：已完成磁盘检查。第二步：定位到 nginx 日志过大。');

    tr = mod.applyStreamEvent(state, {
      type: 'tool_start',
      tool: { id: 'tool-2', name: 'exec_ssh_command', risk: 'read_only', status: 'running', arguments: '{"command":"du -sh /var/log/*"}' },
    });
    state = tr.nextState;
    assert.equal(state.tools.length, 2);
    assert.equal(state.tools[1].status, 'running');

    tr = mod.applyStreamEvent(state, {
      type: 'tool_result',
      tool: { id: 'tool-2', name: 'exec_ssh_command', risk: 'read_only', status: 'executed', arguments: '{"command":"du -sh /var/log/*"}', result: '18G /var/log/nginx' },
    });
    state = tr.nextState;
    assert.equal(state.tools.length, 2);
    assert.equal(state.tools[1].status, 'executed');
    assert.equal(state.tools[1].result, '18G /var/log/nginx');

    // 3. Intermediate session_sync clears transient delta/reasoning/tools while KEEPING streaming=true
    tr = mod.applyStreamEvent(state, {
      type: 'session_sync',
      session: {
        id: 'sess-a',
        title: '磁盘满排查',
        messages: [
          { id: 'm1', role: 'user', content: '查磁盘', created_at: '2026-12-06T08:00:00Z' },
          { id: 'm2', role: 'assistant', content: '中间步骤已入库', created_at: '2026-12-06T08:00:15Z' },
        ],
      },
    });
    state = tr.nextState;
    assert.equal(state.streaming, true);
    assert.equal(state.delta, '');
    assert.equal(state.reasoning, '');
    assert.deepEqual(state.tools, []);
    assert.equal(tr.syncedSession.id, 'sess-a');

    // 4. Terminal done{cancelled:true} returns to idle and emits stop notice
    tr = mod.applyStreamEvent(state, { type: 'done', cancelled: true }, 'center');
    assert.equal(tr.nextState.streaming, false);
    assert.equal(tr.completed, true);
    assert.equal(tr.cancelled, true);
    assert.equal(tr.notice, '已停止本次 AI 生成');

    // Terminal copilot scope uses terminal-specific notice
    const termCancel = mod.applyStreamEvent(state, { type: 'done', cancelled: true }, 'terminal');
    assert.equal(termCancel.notice, '已停止终端副驾驶本次生成');

    // 5. Error suppression when an error assistant message was already synced in the same turn
    let errState = mod.createIdleStreamState();
    errState = mod.applyStreamEvent(errState, {
      type: 'session_sync',
      session: {
        id: 'sess-a',
        messages: [{ id: 'm3', role: 'assistant', content: '上游 502', is_error: true }],
      },
    }).nextState;
    assert.equal(errState.syncedErrorInTurn, true);
    const errTr = mod.applyStreamEvent(errState, { type: 'error', error: '上游 502' });
    assert.equal(errTr.nextState.streaming, false);
    assert.equal(errTr.nextState.streamError, '');
    assert.equal(errTr.notice, '上游 502');

    // Without synced error message, streamError banner should be populated
    const unsyncedErrTr = mod.applyStreamEvent(mod.createIdleStreamState(), { type: 'error', error: '网络超时' });
    assert.equal(unsyncedErrTr.nextState.streamError, '网络超时');

    // 6. Elapsed timer formatting
    const nowMs = Date.parse('2026-12-06T08:01:25Z');
    assert.equal(mod.computeRunElapsedSec('2026-12-06T08:00:00Z', nowMs), 85);
    assert.equal(mod.computeRunElapsedSec('2026-12-06T08:02:00Z', nowMs), 0);
    assert.equal(mod.formatRunElapsed(42), '42s');
    assert.equal(mod.formatRunElapsed(85), '1m 25s');

    // 7. Sidebar session running patch & background completion detection
    const baseSessions = [
      { id: 'sess-a', title: '排查 A', running: false, message_count: 1, updated_at: '2026-12-06T08:00:00Z' },
      { id: 'sess-b', title: '排查 B', running: true, run_started_at: '2026-12-06T08:00:00Z', run_kind: 'chat', message_count: 1, updated_at: '2026-12-06T08:00:00Z' },
    ];
    const patched = mod.patchSessionListRunning(baseSessions, 'sess-a', true, {
      startedAt: '2026-12-06T08:00:10Z',
      kind: 'chat',
      messageCount: 2,
    });
    assert.equal(patched[0].running, true);
    assert.equal(patched[0].run_kind, 'chat');
    assert.equal(patched[0].message_count, 2);

    // Suppose active session is sess-a; sess-b finishes in background
    const afterPoll = [
      { ...patched[0], running: true },
      { ...patched[1], running: false, run_started_at: undefined, run_kind: undefined },
    ];
    const completedBg = mod.detectCompletedBackgroundSessions(patched, afterPoll, 'sess-a');
    assert.equal(completedBg.length, 1);
    assert.equal(completedBg[0].id, 'sess-b');

    // Active session finishing should NOT trigger background-completion toast
    const activeDone = [
      { ...patched[0], running: false },
      { ...patched[1], running: true },
    ];
    assert.equal(mod.detectCompletedBackgroundSessions(patched, activeDone, 'sess-a').length, 0);
  } finally {
    await vite.close();
  }
});
