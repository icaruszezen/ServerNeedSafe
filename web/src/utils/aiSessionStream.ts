import type {
  AIChatSession,
  AIChatSessionSummary,
  AISessionRunSnapshot,
  AIStreamEvent,
  AIToolCallRecord,
} from '../types';

export interface LiveSessionStreamState {
  streaming: boolean;
  runId: string;
  startedAt: string;
  delta: string;
  reasoning: string;
  tools: AIToolCallRecord[];
  streamError: string;
  syncedErrorInTurn: boolean;
}

export interface StreamEventTransition {
  nextState: LiveSessionStreamState;
  syncedSession?: AIChatSession;
  completed?: boolean;
  cancelled?: boolean;
  notice?: string;
}

export function createIdleStreamState(preserveError = ''): LiveSessionStreamState {
  return {
    streaming: false,
    runId: '',
    startedAt: '',
    delta: '',
    reasoning: '',
    tools: [],
    streamError: preserveError,
    syncedErrorInTurn: false,
  };
}

export function hydrateFromRunSnapshot(snap: AISessionRunSnapshot): LiveSessionStreamState {
  const isRunning = snap.status === 'running';
  return {
    streaming: isRunning,
    runId: snap.run_id || '',
    startedAt: snap.started_at || '',
    delta: snap.delta || '',
    reasoning: snap.reasoning || '',
    tools: snap.tools ? [...snap.tools] : [],
    streamError: !isRunning && snap.error && !snap.cancelled ? snap.error : '',
    syncedErrorInTurn: false,
  };
}

export function upsertStreamTool(
  tools: AIToolCallRecord[],
  tool: AIToolCallRecord
): AIToolCallRecord[] {
  const idx = tools.findIndex((t) => t.id === tool.id);
  if (idx >= 0) {
    const next = [...tools];
    next[idx] = tool;
    return next;
  }
  return [...tools, tool];
}

export function applyStreamEvent(
  prev: LiveSessionStreamState,
  ev: AIStreamEvent,
  scope: 'center' | 'terminal' = 'center'
): StreamEventTransition {
  switch (ev.type) {
    case 'run_snapshot': {
      const snap = ev.run;
      const nextState = snap
        ? hydrateFromRunSnapshot(snap)
        : { ...prev, streaming: true };
      return {
        nextState,
        syncedSession: ev.session,
      };
    }
    case 'delta':
      if (!ev.delta) return { nextState: prev };
      return {
        nextState: {
          ...prev,
          streaming: true,
          delta: prev.delta + ev.delta,
        },
      };
    case 'reasoning_delta':
      if (!ev.reasoning_delta) return { nextState: prev };
      return {
        nextState: {
          ...prev,
          streaming: true,
          reasoning: prev.reasoning + ev.reasoning_delta,
        },
      };
    case 'tool_start':
    case 'tool_result':
      if (!ev.tool) return { nextState: prev };
      return {
        nextState: {
          ...prev,
          streaming: true,
          tools: upsertStreamTool(prev.tools, ev.tool),
        },
      };
    case 'memory_updated':
      return {
        nextState: prev,
        notice: ev.memory
          ? scope === 'terminal'
            ? `AI 已自动更新「${ev.memory.server_name}」主机画像`
            : `AI 已自动更新「${ev.memory.server_name}」主机环境画像`
          : undefined,
      };
    case 'memory_saved':
      return {
        nextState: prev,
        notice: ev.memory_entry ? `已沉淀长期运维记忆《${ev.memory_entry.title}》` : undefined,
      };
    case 'runbook_proposed':
      return {
        nextState: prev,
        notice: ev.proposal
          ? scope === 'terminal'
            ? `AI 已提炼排障技能草案《${ev.proposal.title}》`
            : `AI 已提炼排障技能草案《${ev.proposal.title}》，请确认是否归档`
          : undefined,
      };
    case 'agents_md_proposed':
      return {
        nextState: prev,
        notice: ev.agents_md_proposal
          ? scope === 'terminal'
            ? `AI 提议修订全局 AGENTS.md：《${ev.agents_md_proposal.summary}》`
            : `AI 提议修订全局 AGENTS.md：《${ev.agents_md_proposal.summary}》，请审阅 Diff`
          : undefined,
      };
    case 'context_compacted':
      return {
        nextState: prev,
        notice: ev.compaction?.triggered
          ? scope === 'terminal'
            ? `终端副驾驶已自动无损压缩前 ${ev.compaction.compacted_until_count} 条历史`
            : `长会话已自动无损压缩前 ${ev.compaction.compacted_until_count} 条历史（${ev.compaction.estimated_tokens_before} → ${ev.compaction.estimated_tokens_after} tokens）`
          : undefined,
      };
    case 'session_sync': {
      if (!ev.session) return { nextState: prev };
      const msgs = ev.session.messages || [];
      const lastMsg = msgs[msgs.length - 1];
      const syncedErr = Boolean(lastMsg?.role === 'assistant' && lastMsg?.is_error);
      return {
        nextState: {
          ...prev,
          delta: '',
          reasoning: '',
          tools: [],
          streamError: syncedErr ? '' : prev.streamError,
          syncedErrorInTurn: syncedErr ? true : prev.syncedErrorInTurn,
        },
        syncedSession: ev.session,
      };
    }
    case 'done': {
      const cancelled = Boolean(ev.cancelled || ev.run?.cancelled);
      return {
        nextState: {
          ...createIdleStreamState(prev.streamError),
          syncedErrorInTurn: prev.syncedErrorInTurn,
        },
        syncedSession: ev.session,
        completed: true,
        cancelled,
        notice: cancelled
          ? scope === 'terminal'
            ? '已停止终端副驾驶本次生成'
            : '已停止本次 AI 生成'
          : undefined,
      };
    }
    case 'error': {
      const errText = ev.error || 'AI 诊断对话中断';
      return {
        nextState: {
          ...createIdleStreamState(prev.syncedErrorInTurn ? '' : errText),
          syncedErrorInTurn: prev.syncedErrorInTurn,
        },
        completed: true,
        notice: errText,
      };
    }
    default:
      return { nextState: prev };
  }
}

export function computeRunElapsedSec(startedAt: string | undefined, nowMs: number): number {
  if (!startedAt) return 0;
  const startMs = Date.parse(startedAt);
  if (!Number.isFinite(startMs)) return 0;
  return Math.max(0, Math.floor((nowMs - startMs) / 1000));
}

export function formatRunElapsed(sec: number): string {
  const safe = Math.max(0, Math.floor(sec));
  if (safe < 60) return `${safe}s`;
  const m = Math.floor(safe / 60);
  const s = safe % 60;
  return `${m}m ${s}s`;
}

export function patchSessionListRunning(
  sessions: AIChatSessionSummary[],
  sessionId: string,
  running: boolean,
  opts?: { startedAt?: string; kind?: string; title?: string; messageCount?: number; updatedAt?: string }
): AIChatSessionSummary[] {
  let found = false;
  const next = sessions.map((s) => {
    if (s.id !== sessionId) return s;
    found = true;
    return {
      ...s,
      running,
      run_started_at: running ? opts?.startedAt || s.run_started_at : undefined,
      run_kind: running ? opts?.kind || s.run_kind : undefined,
      title: opts?.title || s.title,
      message_count: opts?.messageCount ?? s.message_count,
      updated_at: opts?.updatedAt || s.updated_at,
    };
  });
  return found ? next : sessions;
}

export function detectCompletedBackgroundSessions(
  prev: AIChatSessionSummary[],
  next: AIChatSessionSummary[],
  activeSessionId: string
): AIChatSessionSummary[] {
  const prevRunningIds = new Set(
    prev.filter((s) => s.running && s.id !== activeSessionId).map((s) => s.id)
  );
  if (prevRunningIds.size === 0) return [];
  return next.filter((s) => prevRunningIds.has(s.id) && !s.running);
}
