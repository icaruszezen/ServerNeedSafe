import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  Bot,
  X,
  Send,
  Plus,
  Sparkles,
  TerminalSquare,
  ShieldCheck,
  Layers,
  Minimize2,
  Square,
} from 'lucide-react';
import { api } from '../api';
import type {
  AIChatSession,
  AIExecutionMode,
  AISessionRunSnapshot,
  AIStreamEvent,
  SessionContextInspection,
} from '../types';
import {
  applyStreamEvent,
  computeRunElapsedSec,
  createIdleStreamState,
  formatRunElapsed,
  hydrateFromRunSnapshot,
  type LiveSessionStreamState,
} from '../utils/aiSessionStream';
import {
  AgentsMDProposalCard,
  CompactionDivider,
  ContextInspectorModal,
  FormattedMarkdownText,
  HITLApprovalCard,
  MessageUsagePill,
  ReasoningTraceBlock,
  RunbookProposalCard,
  ShellSnippetActionBar,
  ToolTraceStep,
  extractShellSnippets,
} from './AIMessageWidgets';

interface TerminalCopilotPanelProps {
  serverId: string;
  serverName: string;
  preferredSessionId?: string;
  preferredSessionNonce?: number;
  getTerminalContext: () => string;
  onInjectCommand: (cmd: string) => void;
  onNavigateAIConfig: () => void;
  onOpenAgentsMD?: () => void;
  onRefreshWorkspace?: () => Promise<void>;
  onApprovalMutated?: () => void;
  onNotify: (msg: string) => void;
  onClose: () => void;
}

export const TerminalCopilotPanel: React.FC<TerminalCopilotPanelProps> = ({
  serverId,
  serverName,
  preferredSessionId,
  preferredSessionNonce,
  getTerminalContext,
  onInjectCommand,
  onNavigateAIConfig,
  onOpenAgentsMD,
  onRefreshWorkspace,
  onApprovalMutated,
  onNotify,
  onClose,
}) => {
  const [hasProvider, setHasProvider] = useState<boolean>(true);
  const [session, setSession] = useState<AIChatSession | null>(null);
  const [mode, setMode] = useState<AIExecutionMode>('standard');
  const [attachPtyContext, setAttachPtyContext] = useState(true);
  const [input, setInput] = useState('');
  const [pendingUserMessage, setPendingUserMessage] = useState('');
  const [startingRun, setStartingRun] = useState(false);
  const [stoppingRun, setStoppingRun] = useState(false);
  const [liveStream, setLiveStream] = useState<LiveSessionStreamState>(() =>
    createIdleStreamState()
  );
  const [nowMs, setNowMs] = useState<number>(() => Date.now());
  const [contextInspection, setContextInspection] = useState<SessionContextInspection | null>(null);
  const [showInspector, setShowInspector] = useState(false);
  const [loadingContext, setLoadingContext] = useState(false);
  const [compacting, setCompacting] = useState(false);
  const bottomRef = useRef<HTMLDivElement | null>(null);
  const sessionIdRef = useRef<string>('');
  const liveStreamRef = useRef<LiveSessionStreamState>(liveStream);
  const viewStreamAbortRef = useRef<AbortController | null>(null);
  const viewTokenRef = useRef<number>(0);

  sessionIdRef.current = session?.id || '';
  liveStreamRef.current = liveStream;

  const streaming = liveStream.streaming;
  const streamError = liveStream.streamError;
  const streamDelta = liveStream.delta;
  const streamReasoning = liveStream.reasoning;
  const streamTools = liveStream.tools;
  const streamElapsedSec = computeRunElapsedSec(liveStream.startedAt, nowMs);

  const updateLiveStream = useCallback((next: LiveSessionStreamState) => {
    liveStreamRef.current = next;
    setLiveStream(next);
  }, []);

  const detachViewStream = useCallback(
    (preserveError = '') => {
      viewTokenRef.current += 1;
      if (viewStreamAbortRef.current) {
        viewStreamAbortRef.current.abort();
        viewStreamAbortRef.current = null;
      }
      setStoppingRun(false);
      setPendingUserMessage('');
      updateLiveStream(createIdleStreamState(preserveError));
    },
    [updateLiveStream]
  );

  useEffect(() => {
    if (!streaming) return;
    setNowMs(Date.now());
    const timer = window.setInterval(() => {
      setNowMs(Date.now());
    }, 1000);
    return () => window.clearInterval(timer);
  }, [streaming]);

  const refreshContext = useCallback(
    async (sid?: string) => {
      const targetId = sid ?? sessionIdRef.current;
      if (!targetId) {
        setContextInspection(null);
        return;
      }
      setLoadingContext(true);
      try {
        const { context } = await api.inspectAISessionContext(targetId);
        if (sessionIdRef.current === targetId) {
          setContextInspection(context);
        }
      } catch {
        // ignore transient
      } finally {
        setLoadingContext(false);
      }
    },
    []
  );

  const attachToSessionRun = useCallback(
    async (sessionId: string, initialRun?: AISessionRunSnapshot, retryAttempt = 0) => {
      if (!sessionId) return;
      detachViewStream();
      const token = viewTokenRef.current;
      const ac = new AbortController();
      viewStreamAbortRef.current = ac;

      const initialState = initialRun
        ? hydrateFromRunSnapshot(initialRun)
        : {
            ...createIdleStreamState(),
            streaming: true,
            startedAt: new Date().toISOString(),
          };
      updateLiveStream(initialState);
      setNowMs(Date.now());

      let reachedTerminal = false;
      const onEvent = (ev: AIStreamEvent) => {
        if (viewTokenRef.current !== token || sessionIdRef.current !== sessionId) return;
        const transition = applyStreamEvent(liveStreamRef.current, ev, 'terminal');
        updateLiveStream(transition.nextState);
        if (transition.syncedSession) {
          setSession(transition.syncedSession);
          setPendingUserMessage('');
        }
        if (transition.notice) {
          onNotify(transition.notice);
        }
        if (transition.completed) {
          reachedTerminal = true;
          setStoppingRun(false);
        }
      };

      try {
        await api.attachAISessionStream(sessionId, onEvent, ac.signal);
        if (viewTokenRef.current !== token || sessionIdRef.current !== sessionId) return;
        if (viewStreamAbortRef.current === ac) {
          viewStreamAbortRef.current = null;
        }
        setStoppingRun(false);
        if (!reachedTerminal) {
          updateLiveStream(createIdleStreamState(liveStreamRef.current.streamError));
        }
        try {
          const detail = await api.getAISession(sessionId);
          if (viewTokenRef.current === token && sessionIdRef.current === sessionId) {
            setSession(detail.session);
            if (detail.active_run?.status === 'running' && retryAttempt < 3) {
              void attachToSessionRun(sessionId, detail.active_run, retryAttempt + 1);
              return;
            }
          }
        } catch {
          // ignore
        }
        onApprovalMutated?.();
      } catch (err: any) {
        if (
          ac.signal.aborted ||
          err?.name === 'AbortError' ||
          viewTokenRef.current !== token ||
          sessionIdRef.current !== sessionId
        ) {
          // Pure local viewer detach (terminal tab switch or drawer close): backend keeps running!
          return;
        }
        if (viewStreamAbortRef.current === ac) {
          viewStreamAbortRef.current = null;
        }
        try {
          const detail = await api.getAISession(sessionId);
          if (viewTokenRef.current !== token || sessionIdRef.current !== sessionId) return;
          setSession(detail.session);
          if (detail.active_run?.status === 'running' && retryAttempt < 3) {
            updateLiveStream(hydrateFromRunSnapshot(detail.active_run));
            window.setTimeout(() => {
              if (viewTokenRef.current === token && sessionIdRef.current === sessionId) {
                void attachToSessionRun(sessionId, detail.active_run, retryAttempt + 1);
              }
            }, 1000);
            return;
          }
          setStoppingRun(false);
          updateLiveStream(createIdleStreamState());
          onApprovalMutated?.();
        } catch {
          if (viewTokenRef.current !== token || sessionIdRef.current !== sessionId) return;
          setStoppingRun(false);
          const msg = err?.message || '终端副驾驶实时流连接中断';
          onNotify(msg);
          updateLiveStream(
            createIdleStreamState(liveStreamRef.current.syncedErrorInTurn ? '' : msg)
          );
        }
      }
    },
    [detachViewStream, onApprovalMutated, onNotify, updateLiveStream]
  );

  const loadBoundSession = useCallback(async () => {
    const loadToken = viewTokenRef.current;
    try {
      const ov = await api.getAIOverview('terminal');
      if (viewTokenRef.current !== loadToken) return;
      setHasProvider((ov.providers || []).length > 0 || Boolean(ov.antigravity_cli?.enabled));
      if (preferredSessionId) {
        try {
          const detail = await api.getAISession(preferredSessionId);
          if (viewTokenRef.current !== loadToken) return;
          if (detail.session) {
            sessionIdRef.current = detail.session.id;
            setSession(detail.session);
            setMode(detail.session.mode || 'standard');
            if (detail.active_run?.status === 'running') {
              void attachToSessionRun(detail.session.id, detail.active_run);
            }
            return;
          }
        } catch {
          // Fall back to server-matched session below
        }
      }
      const matched = (ov.sessions || []).find((s) =>
        (s.server_ids || []).includes(serverId)
      );
      if (matched) {
        const detail = await api.getAISession(matched.id);
        if (viewTokenRef.current !== loadToken) return;
        sessionIdRef.current = detail.session.id;
        setSession(detail.session);
        setMode(detail.session.mode || 'standard');
        if (detail.active_run?.status === 'running') {
          void attachToSessionRun(detail.session.id, detail.active_run);
        }
      } else {
        sessionIdRef.current = '';
        setSession(null);
        setMode(ov.default_mode || 'standard');
      }
    } catch {
      // ignore transient
    }
  }, [attachToSessionRun, serverId, preferredSessionId, preferredSessionNonce]);

  useEffect(() => {
    // Switching servers or closing the drawer ONLY detaches the local SSE viewer;
    // any running terminal copilot turn keeps running safely on the backend!
    detachViewStream();
    void loadBoundSession();
    return () => {
      viewTokenRef.current += 1;
      viewStreamAbortRef.current?.abort();
      viewStreamAbortRef.current = null;
    };
  }, [detachViewStream, loadBoundSession]);

  useEffect(() => {
    if (session?.id) {
      void refreshContext(session.id);
    } else {
      setContextInspection(null);
    }
  }, [session?.id, session?.messages.length, session?.compaction_count, refreshContext]);

  useEffect(() => {
    bottomRef.current?.scrollIntoView({ behavior: 'smooth' });
  }, [session?.messages.length, streamDelta, streamReasoning, streamTools.length, streamError]);

  const startFreshSession = async () => {
    detachViewStream();
    try {
      const res = await api.createAISession({
        title: `终端副驾驶 · ${serverName}`,
        scope: 'terminal',
        server_ids: [serverId],
        mode,
      });
      sessionIdRef.current = res.session.id;
      setSession(res.session);
      return res.session;
    } catch (err: any) {
      onNotify(err?.message || '创建终端副驾驶会话失败');
      return null;
    }
  };

  const handleCompact = async (reset = false) => {
    if (!session || compacting || streaming) return;
    setCompacting(true);
    try {
      const res = await api.compactAISession(session.id, reset);
      setSession(res.session);
      setContextInspection(res.context);
      onNotify(
        reset
          ? '已清空终端副驾驶滚动摘要'
          : res.compaction.triggered
          ? `无损滚动压缩完成（${res.compaction.estimated_tokens_before} → ${res.compaction.estimated_tokens_after} tokens）`
          : '当前轮次较少，暂无需压缩'
      );
    } catch (err: any) {
      onNotify(err?.message || '上下文压缩失败');
    } finally {
      setCompacting(false);
    }
  };

  const sendCopilotPrompt = async (overrideMsg?: string, forceAttachPty = false) => {
    const text = (overrideMsg ?? input).trim();
    if (!text || streaming || startingRun) return;
    if (!hasProvider) {
      onNotify('请先启用 Antigravity CLI 无头运行时或配置大模型 API');
      onNavigateAIConfig();
      return;
    }

    let cur = session;
    if (!cur) {
      cur = await startFreshSession();
      if (!cur) return;
    }

    if (!overrideMsg) setInput('');
    setStartingRun(true);
    setPendingUserMessage(text);
    updateLiveStream(createIdleStreamState());

    const targetSessionId = cur.id;
    const ptyText = attachPtyContext || forceAttachPty ? getTerminalContext() : '';

    try {
      const res = await api.startAIChat(targetSessionId, {
        message: text,
        server_ids: [serverId],
        mode,
        terminal_context: ptyText || undefined,
      });
      if (sessionIdRef.current === res.session.id) {
        setSession(res.session);
        setPendingUserMessage('');
        void attachToSessionRun(res.session.id, res.run);
      } else {
        setPendingUserMessage('');
      }
    } catch (err: any) {
      setPendingUserMessage('');
      if (err?.code === 'SESSION_BUSY') {
        onNotify(err?.message || '终端副驾驶正在运行中，已重新连接实时输出');
        if (sessionIdRef.current === targetSessionId) {
          try {
            const detail = await api.getAISession(targetSessionId);
            setSession(detail.session);
            if (detail.active_run?.status === 'running') {
              void attachToSessionRun(targetSessionId, detail.active_run);
            }
          } catch {
            // ignore
          }
        }
        return;
      }
      const msg = err?.message || '终端副驾驶启动失败';
      onNotify(msg);
      if (sessionIdRef.current === targetSessionId) {
        updateLiveStream(createIdleStreamState(msg));
      }
    } finally {
      setStartingRun(false);
    }
  };

  const handleApproval = async (approvalId: string, approve: boolean) => {
    if (!session || streaming || startingRun) return;
    const sessId = session.id;
    setStartingRun(true);
    updateLiveStream(createIdleStreamState());
    try {
      const res = await api.startAIApproval(sessId, approvalId, approve);
      if (sessionIdRef.current === sessId) {
        setSession(res.session);
        void attachToSessionRun(sessId, res.run);
      }
      onApprovalMutated?.();
    } catch (err: any) {
      if (err?.code === 'SESSION_BUSY') {
        onNotify(err?.message || '终端副驾驶当前正在运行中，已重新连接实时输出');
        if (sessionIdRef.current === sessId) {
          try {
            const detail = await api.getAISession(sessId);
            setSession(detail.session);
            if (detail.active_run?.status === 'running') {
              void attachToSessionRun(sessId, detail.active_run);
            }
          } catch {
            // ignore
          }
        }
        return;
      }
      const msg = err?.message || '审批执行失败';
      onNotify(msg);
      if (sessionIdRef.current === sessId) {
        updateLiveStream(createIdleStreamState(msg));
      }
      await loadBoundSession();
      onApprovalMutated?.();
    } finally {
      setStartingRun(false);
    }
  };

  const handleStopCopilot = async () => {
    const sid = sessionIdRef.current;
    if (!sid || !liveStreamRef.current.streaming || stoppingRun) return;
    setStoppingRun(true);
    try {
      const res = await api.stopAISessionRun(sid);
      if (!res.stopped && sessionIdRef.current === sid) {
        detachViewStream();
        const detail = await api.getAISession(sid);
        if (sessionIdRef.current === sid) {
          setSession(detail.session);
        }
      }
    } catch (err: any) {
      setStoppingRun(false);
      onNotify(err?.message || '停止终端副驾驶生成失败');
    }
  };

  const approvalByToolCallId = useMemo(() => {
    const map = new Map<string, any>();
    for (const ap of session?.pending_approvals || []) {
      map.set(ap.tool_call_id, ap);
    }
    return map;
  }, [session?.pending_approvals]);

  return (
    <div className="copilot-container" id="terminal-copilot-drawer">
      <div className="copilot-header">
        <div style={{ display: 'flex', alignItems: 'center', gap: 7, minWidth: 0 }}>
          <Bot size={15} style={{ color: 'var(--accent-teal)', flexShrink: 0 }} />
          <strong
            style={{
              fontSize: 13,
              overflow: 'hidden',
              textOverflow: 'ellipsis',
              whiteSpace: 'nowrap',
            }}
          >
            AI 副驾驶 · {serverName}
          </strong>
        </div>

        <div style={{ display: 'flex', alignItems: 'center', gap: 4, flexWrap: 'wrap', maxWidth: '100%' }}>
          <div className="ai-mode-pill-group">
            {(['suggest', 'standard', 'autonomous'] as AIExecutionMode[]).map((m) => (
              <button
                key={m}
                type="button"
                className={`ai-mode-pill copilot-mode-pill ${m === 'autonomous' ? 'autonomous' : ''} ${
                  mode === m ? 'active' : ''
                }`}
                disabled={streaming || startingRun}
                onClick={async () => {
                  if (streaming || startingRun) return;
                  setMode(m);
                  if (session) {
                    try {
                      const updated = await api.updateAISessionMode(session.id, { mode: m });
                      setSession(updated.session);
                    } catch (err: any) {
                      onNotify(err?.message || '切换执行模式失败');
                    }
                  }
                }}
              >
                {m === 'suggest' ? '参谋' : m === 'standard' ? '受控' : '自治'}
              </button>
            ))}
          </div>

          {session && (
            <button
              type="button"
              id="copilot-context-inspector-btn"
              className={`ai-ctx-pill-btn compact ${contextInspection?.needs_compaction ? 'warn' : ''}`}
              onClick={() => {
                setShowInspector(true);
                void refreshContext(session.id);
              }}
              title="透视终端副驾驶注入的 AGENTS.md、记忆、监控快照与上下文占用"
            >
              <Layers size={11.5} />
              {contextInspection ? (
                <span className="mono">{contextInspection.usage_percent.toFixed(0)}%</span>
              ) : (
                <span>透视</span>
              )}
            </button>
          )}
          {session && session.messages.length >= 4 && (
            <button
              type="button"
              className="btn btn-ghost btn-sm btn-icon"
              disabled={compacting || streaming || startingRun}
              onClick={() => void handleCompact(false)}
              title="无损滚动压缩当前副驾驶会话历史"
            >
              <Minimize2 size={13} />
            </button>
          )}
          <button
            type="button"
            className="btn btn-ghost btn-sm btn-icon"
            onClick={() => void startFreshSession()}
            title="新建当前主机副驾驶对话"
          >
            <Plus size={14} />
          </button>
          <button
            type="button"
            className="btn btn-ghost btn-sm btn-icon"
            onClick={onClose}
            title="关闭 AI 副驾驶侧栏"
          >
            <X size={14} />
          </button>
        </div>
      </div>

      {/* Quick Context Action Bar */}
      <div
        style={{
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          gap: 6,
          padding: '7px 12px',
          borderBottom: '1px solid var(--border-subtle)',
          background: 'var(--bg-surface)',
          flexWrap: 'wrap',
        }}
      >
        <div style={{ display: 'flex', gap: 5, flexWrap: 'wrap' }}>
          <button
            type="button"
            className="ai-quick-prompt-btn"
            disabled={streaming || startingRun}
            onClick={() =>
              void sendCopilotPrompt(
                '请分析当前终端最近输出中的报错或异常原因，并给出精确的修复命令。',
                true
              )
            }
          >
            <Sparkles size={11} style={{ marginRight: 3 }} />
            解释终端最新报错
          </button>
          <button
            type="button"
            className="ai-quick-prompt-btn"
            disabled={streaming || startingRun}
            onClick={() =>
              void sendCopilotPrompt('请探测该主机的实时负载、监听端口与异常进程，给出健康小结。')
            }
          >
            快速探针诊断
          </button>
        </div>

        <label
          style={{
            display: 'inline-flex',
            alignItems: 'center',
            gap: 4,
            fontSize: 11,
            color: 'var(--text-muted)',
            cursor: 'pointer',
          }}
          title="开启后将自动附带当前终端最近回显文本作为上下文（绝不包含 SSH 密码或私钥）"
        >
          <input
            type="checkbox"
            checked={attachPtyContext}
            onChange={(e) => setAttachPtyContext(e.target.checked)}
          />
          附带终端回显
        </label>
      </div>

      {/* Messages Viewport */}
      <div
        style={{
          flex: 1,
          minHeight: 0,
          overflowY: 'auto',
          padding: '12px 14px',
          display: 'flex',
          flexDirection: 'column',
          gap: 12,
        }}
      >
        {!hasProvider ? (
          <div className="empty-state" style={{ padding: '36px 14px' }}>
            <Bot size={22} style={{ marginBottom: 8, color: 'var(--amber-text)' }} />
            <h3>尚未接入大模型</h3>
            <p>配置 OpenAI (Chat / Responses)、Anthropic Claude、Google Gemini、DeepSeek、通义千问或本地 Ollama 后即可启用终端副驾驶。</p>
            <button type="button" className="btn btn-primary btn-sm" onClick={onNavigateAIConfig}>
              前往配置大模型
            </button>
          </div>
        ) : (!session || session.messages.length === 0) && !streaming && !pendingUserMessage && !streamError ? (
          <div className="empty-state" style={{ padding: '36px 14px' }}>
            <TerminalSquare size={22} style={{ marginBottom: 8, color: 'var(--accent-teal)' }} />
            <h3>同屏感知终端上下文与记忆</h3>
            <p>
              自动共享全局 AGENTS.md、当前主机画像与长期记忆，可一键解析左侧 PTY 终端报错并将命令注入当前终端。
            </p>
            <div style={{ display: 'inline-flex', alignItems: 'center', gap: 5, fontSize: 11.5, color: 'var(--accent-teal)' }}>
              <ShieldCheck size={13} /> 当前模式：{mode === 'suggest' ? '参谋模式' : mode === 'standard' ? '标准受控' : '自治执行'}
            </div>
          </div>
        ) : (
          <>
            {session && (() => {
              const compactedUntil = session.compacted_until_count || 0;
              const visibleItems = session.messages
                .map((msg, rawIdx) => ({ msg, rawIdx }))
                .filter((x) => x.msg.role === 'user' || x.msg.role === 'assistant');
              let dividerShown = false;

              return visibleItems.map(({ msg, rawIdx }) => {
                const showDividerBefore =
                  !dividerShown && compactedUntil > 0 && rawIdx >= compactedUntil;
                if (showDividerBefore) dividerShown = true;

                if (msg.role === 'user') {
                  // Hide verbose attached PTY block in compact bubble display
                  const cleanUserText = msg.content.split('\n\n[附：当前活跃 SSH 终端最近输出回显]')[0];
                  return (
                    <React.Fragment key={msg.id}>
                      {showDividerBefore && (
                        <CompactionDivider
                          compactedUntilCount={compactedUntil}
                          compactionCount={session.compaction_count}
                          onInspect={() => setShowInspector(true)}
                        />
                      )}
                      <div className="ai-msg-row user" style={{ maxWidth: '88%' }}>
                        <div className="ai-msg-bubble" style={{ fontSize: 12.5, padding: '8px 12px' }}>
                          {cleanUserText}
                        </div>
                      </div>
                    </React.Fragment>
                  );
                }

                const linkedApprovals = (msg.tool_calls || [])
                  .map((tc) => approvalByToolCallId.get(tc.id))
                  .filter(Boolean);
                const snippets = extractShellSnippets(msg.content || '');

                return (
                  <React.Fragment key={msg.id}>
                    {showDividerBefore && (
                      <CompactionDivider
                        compactedUntilCount={compactedUntil}
                        compactionCount={session.compaction_count}
                        onInspect={() => setShowInspector(true)}
                      />
                    )}
                    <div className="ai-msg-row assistant">
                      {msg.reasoning_content && (
                        <ReasoningTraceBlock text={msg.reasoning_content} />
                      )}
                      {msg.tool_calls && msg.tool_calls.length > 0 && (
                        <div className="ai-tool-trace-list">
                          {msg.tool_calls.map((tc) => (
                            <ToolTraceStep key={tc.id} tool={tc} />
                          ))}
                        </div>
                      )}
                      {msg.content && (
                        <div
                          className={`ai-msg-bubble${msg.is_error ? ' is-error' : ''}`}
                          style={{ fontSize: 12.5, padding: '9px 12px' }}
                        >
                          <FormattedMarkdownText text={msg.content} />
                        </div>
                      )}
                      {msg.usage && <MessageUsagePill usage={msg.usage} />}
                      {snippets.length > 0 && (
                        <ShellSnippetActionBar
                          commands={snippets}
                          onInject={(cmd) => {
                            onInjectCommand(cmd);
                            onNotify('已将命令注入左侧当前终端');
                          }}
                          onNotify={onNotify}
                        />
                      )}
                      {linkedApprovals.map((ap) => (
                        <HITLApprovalCard
                          key={ap.id}
                          approval={ap}
                          busy={streaming || startingRun}
                          onDecide={(id, ok) => void handleApproval(id, ok)}
                          onInjectTerminal={(cmd) => {
                            onInjectCommand(cmd);
                            onNotify('已将待执行命令发送至当前终端');
                          }}
                        />
                      ))}
                    </div>
                  </React.Fragment>
                );
              });
            })()}

            {(() => {
              const matchedIds = new Set<string>();
              for (const m of session?.messages || []) {
                for (const tc of m.tool_calls || []) {
                  if (approvalByToolCallId.has(tc.id)) {
                    matchedIds.add(approvalByToolCallId.get(tc.id).id);
                  }
                }
              }
              const unmatched = (session?.pending_approvals || []).filter(
                (ap) => !matchedIds.has(ap.id)
              );
              return unmatched.map((ap) => (
                <div key={ap.id} className="ai-msg-row assistant">
                  <HITLApprovalCard
                    approval={ap}
                    busy={streaming || startingRun}
                    onDecide={(id, ok) => void handleApproval(id, ok)}
                    onInjectTerminal={(cmd) => {
                      onInjectCommand(cmd);
                      onNotify('已将待执行命令发送至当前终端');
                    }}
                  />
                </div>
              ));
            })()}

            {(session?.agents_md_proposals || []).map((prop) => (
              <AgentsMDProposalCard
                key={prop.id}
                proposal={prop}
                busy={streaming || startingRun}
                onResolve={async (id, accept) => {
                  try {
                    await api.resolveAgentsMDProposal(id, accept);
                    onNotify(accept ? '已合入全局 AGENTS.md' : '已忽略 AGENTS.md 修订建议');
                    await loadBoundSession();
                  } catch (err: any) {
                    onNotify(err?.message || '处理 AGENTS.md 修订建议失败');
                  }
                }}
              />
            ))}

            {(session?.runbook_proposals || []).map((prop) => (
              <RunbookProposalCard
                key={prop.id}
                proposal={prop}
                busy={streaming || startingRun}
                onResolve={async (id, accept, sync) => {
                  try {
                    await api.resolveRunbookProposal(id, accept, sync);
                    onNotify(accept ? '已保存至 Runbook 技能库' : '已忽略草案');
                    if (accept && sync && onRefreshWorkspace) {
                      await onRefreshWorkspace();
                    }
                    await loadBoundSession();
                  } catch (err: any) {
                    onNotify(err?.message || '处理 Runbook 草案失败');
                  }
                }}
              />
            ))}

            {pendingUserMessage && (
              <div className="ai-msg-row user" style={{ maxWidth: '88%' }}>
                <div className="ai-msg-bubble" style={{ fontSize: 12.5, padding: '8px 12px' }}>
                  {pendingUserMessage}
                </div>
              </div>
            )}

            {streaming && (
              <div className="ai-msg-row assistant">
                {streamReasoning && (
                  <ReasoningTraceBlock text={streamReasoning} streaming={!streamDelta} />
                )}
                {streamTools.length > 0 && (
                  <div className="ai-tool-trace-list">
                    {streamTools.map((tc) => (
                      <ToolTraceStep key={tc.id} tool={tc} />
                    ))}
                  </div>
                )}
                <div className="ai-msg-bubble" style={{ fontSize: 12.5, padding: '9px 12px' }}>
                  {streamDelta ? (
                    <FormattedMarkdownText text={streamDelta} />
                  ) : streamReasoning ? (
                    <span style={{ color: 'var(--text-muted)' }}>
                      思考完成，正在生成回答（已耗时 {formatRunElapsed(streamElapsedSec)}）...
                    </span>
                  ) : streamTools.length > 0 ? (
                    <span style={{ color: 'var(--text-muted)' }}>
                      正在深度推理与取证中（已执行 {streamTools.length} 步工具 · 已耗时{' '}
                      {formatRunElapsed(streamElapsedSec)}）...
                    </span>
                  ) : (
                    <span style={{ color: 'var(--text-muted)' }}>
                      正在分析终端上下文
                      {streamElapsedSec > 0 ? `（已耗时 ${formatRunElapsed(streamElapsedSec)}）` : ''}...
                    </span>
                  )}
                </div>
              </div>
            )}
            {!streaming && streamError && (
              <div className="ai-msg-row assistant">
                <div className="ai-stream-error-banner" role="alert">
                  <div style={{ display: 'flex', alignItems: 'flex-start', gap: 7, minWidth: 0 }}>
                    <AlertTriangle size={14} style={{ flexShrink: 0, marginTop: 2 }} />
                    <span>{streamError}</span>
                  </div>
                  <button
                    type="button"
                    className="btn btn-ghost btn-sm"
                    style={{ height: 22, padding: '0 6px', flexShrink: 0 }}
                    onClick={() => updateLiveStream({ ...liveStreamRef.current, streamError: '' })}
                    aria-label="关闭错误提示"
                  >
                    <X size={13} />
                  </button>
                </div>
              </div>
            )}
            <div ref={bottomRef} />
          </>
        )}
      </div>

      {/* Compact Composer */}
      <form
        className="copilot-composer-form"
        onSubmit={(e) => {
          e.preventDefault();
          void sendCopilotPrompt();
        }}
      >
        <input
          id="terminal-copilot-input"
          className="input copilot-composer-input"
          placeholder="自然语言转命令或排查当前终端问题..."
          value={input}
          onChange={(e) => setInput(e.target.value)}
        />
        {streaming ? (
          <button
            type="button"
            className="btn btn-sm copilot-composer-send"
            style={{ color: 'var(--danger-text)' }}
            title="停止本次生成"
            aria-label="停止本次生成"
            disabled={stoppingRun}
            onClick={() => void handleStopCopilot()}
          >
            <Square size={12} />
          </button>
        ) : (
          <button
            type="submit"
            className="btn btn-primary btn-sm copilot-composer-send"
            disabled={!input.trim() || startingRun}
          >
            <Send size={13} />
          </button>
        )}
      </form>

      {showInspector && (
        <ContextInspectorModal
          inspection={contextInspection}
          loading={loadingContext}
          compacting={compacting}
          onRefresh={() => void refreshContext(session?.id)}
          onCompact={(reset) => void handleCompact(Boolean(reset))}
          onClose={() => setShowInspector(false)}
          onOpenAgentsMD={onOpenAgentsMD || onNavigateAIConfig}
        />
      )}
    </div>
  );
};
