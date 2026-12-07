package aiops

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/icaruszezen/ServerNeedSafe/internal/vault"
)

var (
	// ErrSessionRunActive is returned when a caller tries to start a second concurrent turn or
	// mutate/compact a chat session that already has an active background run.
	ErrSessionRunActive = errors.New("该会话当前正在运行中，请等待完成或先点击停止生成")

	errSessionRunUserCancelled = errors.New("管理员手动中止了本次 AI 生成")
	errSessionRunDeleted       = errors.New("会话已被删除，已中止正在运行的任务")
	errSessionRunShutdown      = errors.New("服务重启或关闭导致会话运行中断")
)

// SessionRunSnapshot is a point-in-time JSON snapshot of an active or recently finished
// background AI troubleshooting run. It enables seamless reattachment after switching sessions,
// navigating across pages, or refreshing the browser without interrupting execution.
type SessionRunSnapshot struct {
	RunID       string                   `json:"run_id"`
	SessionID   string                   `json:"session_id"`
	Kind        string                   `json:"kind"` // "chat" or "approval"
	Status      string                   `json:"status"` // "running", "completed", "cancelled", "error"
	Engine      string                   `json:"engine,omitempty"`
	StartedAt   time.Time                `json:"started_at"`
	UpdatedAt   time.Time                `json:"updated_at"`
	FinishedAt  *time.Time               `json:"finished_at,omitempty"`
	UserMessage string                   `json:"user_message,omitempty"`
	Delta       string                   `json:"delta,omitempty"`
	Reasoning   string                   `json:"reasoning,omitempty"`
	Tools       []vault.AIToolCallRecord `json:"tools,omitempty"`
	Error       string                   `json:"error,omitempty"`
	Cancelled   bool                     `json:"cancelled,omitempty"`
}

type runSubscriber struct {
	ch       chan StreamEvent
	resyncCh chan struct{}
}

// SessionRun tracks one detached background AI turn (chat or HITL approval resumption) for a
// specific chat session. Its execution context derives from Service.baseCtx rather than any
// HTTP request context, so disconnecting or switching UI views never interrupts the turn.
type SessionRun struct {
	id          string
	sessionID   string
	kind        string
	engine      string
	userMessage string
	startedAt   time.Time
	cancel      context.CancelCauseFunc
	doneCh      chan struct{}

	mu          sync.Mutex
	status      string
	updatedAt   time.Time
	finishedAt  *time.Time
	delta       strings.Builder
	reasoning   strings.Builder
	tools       []vault.AIToolCallRecord
	lastSession *vault.AIChatSession
	lastUsage   *vault.AITokenUsage
	errMsg      string
	cancelled   bool
	emittedDone bool
	finished    bool
	subs        map[*runSubscriber]struct{}
}

func newSessionRun(
	sessionID string,
	kind string,
	engine string,
	userMessage string,
	initialSession *vault.AIChatSession,
	cancel context.CancelCauseFunc,
) *SessionRun {
	now := time.Now().UTC()
	return &SessionRun{
		id:          uuid.NewString(),
		sessionID:   sessionID,
		kind:        kind,
		engine:      engine,
		userMessage: userMessage,
		startedAt:   now,
		updatedAt:   now,
		cancel:      cancel,
		doneCh:      make(chan struct{}),
		status:      "running",
		lastSession: cloneSessionDeep(initialSession),
		subs:        make(map[*runSubscriber]struct{}),
	}
}

// Done returns a channel closed once the background session run has completely unwound.
func (r *SessionRun) Done() <-chan struct{} {
	if r == nil {
		ch := make(chan struct{})
		close(ch)
		return ch
	}
	return r.doneCh
}

// Snapshot returns a thread-safe point-in-time copy of this run's live state.
func (r *SessionRun) Snapshot() SessionRunSnapshot {
	if r == nil {
		return SessionRunSnapshot{}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.snapshotLocked()
}

func (r *SessionRun) snapshotLocked() SessionRunSnapshot {
	snap := SessionRunSnapshot{
		RunID:       r.id,
		SessionID:   r.sessionID,
		Kind:        r.kind,
		Status:      r.status,
		Engine:      r.engine,
		StartedAt:   r.startedAt,
		UpdatedAt:   r.updatedAt,
		UserMessage: r.userMessage,
		Delta:       r.delta.String(),
		Reasoning:   r.reasoning.String(),
		Tools:       slices.Clone(r.tools),
		Error:       r.errMsg,
		Cancelled:   r.cancelled,
	}
	if r.finishedAt != nil {
		t := *r.finishedAt
		snap.FinishedAt = &t
	}
	return snap
}

func (r *SessionRun) publish(ev StreamEvent) {
	if r == nil {
		return
	}
	cloned := cloneStreamEvent(ev)

	r.mu.Lock()
	defer r.mu.Unlock()
	if r.finished {
		return
	}

	r.updatedAt = time.Now().UTC()
	switch cloned.Type {
	case "delta":
		if cloned.Delta != "" {
			r.delta.WriteString(cloned.Delta)
		}
	case "reasoning_delta":
		if cloned.ReasoningDelta != "" {
			r.reasoning.WriteString(cloned.ReasoningDelta)
		}
	case "tool_start", "tool_result":
		if cloned.Tool != nil {
			upsertToolRecord(&r.tools, *cloned.Tool)
		}
	case "session_sync":
		if cloned.Session != nil {
			r.lastSession = cloneSessionDeep(cloned.Session)
		}
		if cloned.Usage != nil {
			r.lastUsage = cloneUsagePtr(cloned.Usage)
		}
		r.delta.Reset()
		r.reasoning.Reset()
		r.tools = nil
	case "done":
		r.emittedDone = true
		if cloned.Session != nil {
			r.lastSession = cloneSessionDeep(cloned.Session)
		}
		if cloned.Usage != nil {
			r.lastUsage = cloneUsagePtr(cloned.Usage)
		}
	}

	for sub := range r.subs {
		select {
		case sub.ch <- cloned:
		default:
			// Never block backend AI execution for a slow or stalled SSE viewer;
			// signal the viewer to resync cleanly from the latest snapshot.
			select {
			case sub.resyncCh <- struct{}{}:
			default:
			}
		}
	}
}

func (r *SessionRun) finish(runCtx context.Context, runErr error) {
	if r == nil {
		return
	}
	r.mu.Lock()
	if r.finished {
		r.mu.Unlock()
		return
	}
	now := time.Now().UTC()
	r.finished = true
	r.updatedAt = now
	r.finishedAt = &now

	cause := context.Cause(runCtx)
	isCancelled := errors.Is(cause, errSessionRunUserCancelled) ||
		errors.Is(cause, errSessionRunDeleted) ||
		errors.Is(cause, errSessionRunShutdown) ||
		errors.Is(cause, errApprovalServiceShutdown) ||
		errors.Is(runErr, context.Canceled)

	var terminalEv *StreamEvent
	switch {
	case isCancelled:
		r.status = "cancelled"
		r.cancelled = true
		snap := r.snapshotLocked()
		ev := StreamEvent{
			Type:      "done",
			Session:   cloneSessionDeep(r.lastSession),
			Usage:     cloneUsagePtr(r.lastUsage),
			Cancelled: true,
			Run:       &snap,
		}
		terminalEv = &ev
	case runErr != nil:
		r.status = "error"
		r.errMsg = runErr.Error()
		snap := r.snapshotLocked()
		ev := StreamEvent{
			Type:  "error",
			Error: runErr.Error(),
			Run:   &snap,
		}
		terminalEv = &ev
	default:
		r.status = "completed"
		if !r.emittedDone {
			snap := r.snapshotLocked()
			ev := StreamEvent{
				Type:    "done",
				Session: cloneSessionDeep(r.lastSession),
				Usage:   cloneUsagePtr(r.lastUsage),
				Run:     &snap,
			}
			terminalEv = &ev
		}
	}

	for sub := range r.subs {
		if terminalEv != nil {
			evCopy := cloneStreamEvent(*terminalEv)
			select {
			case sub.ch <- evCopy:
			default:
				// Drain stale intermediate chunks and guarantee final session_sync + terminal event delivery.
				drainSubscriberLocked(sub)
				if r.lastSession != nil {
					syncEv := StreamEvent{
						Type:    "session_sync",
						Session: cloneSessionDeep(r.lastSession),
						Usage:   cloneUsagePtr(r.lastUsage),
					}
					sub.ch <- syncEv
				}
				sub.ch <- evCopy
			}
		}
		close(sub.ch)
		delete(r.subs, sub)
	}
	close(r.doneCh)
	r.mu.Unlock()
}

func drainSubscriberLocked(sub *runSubscriber) {
	for {
		select {
		case <-sub.ch:
		default:
			goto drainedEvents
		}
	}
drainedEvents:
	for {
		select {
		case <-sub.resyncCh:
		default:
			return
		}
	}
}

func (r *SessionRun) unsubscribe(sub *runSubscriber) {
	if r == nil || sub == nil {
		return
	}
	r.mu.Lock()
	delete(r.subs, sub)
	r.mu.Unlock()
}

// StreamTo attaches an SSE viewer to this run, immediately replaying the current accumulated
// snapshot and then streaming live events until the run completes or ctx is cancelled.
// Cancelling ctx detaches ONLY this viewer and never interrupts the underlying run.
func (r *SessionRun) StreamTo(ctx context.Context, emit func(StreamEvent)) {
	r.AttachAndStream(ctx, emit, nil)
}

// AttachAndStream atomically subscribes a viewer and optionally invokes onSubscribed right after
// registration (used by POST /stream handlers to guarantee zero missed early events).
func (r *SessionRun) AttachAndStream(ctx context.Context, emit func(StreamEvent), onSubscribed func()) {
	if r == nil {
		if onSubscribed != nil {
			onSubscribed()
		}
		return
	}
	if emit == nil {
		emit = func(StreamEvent) {}
	}

	r.mu.Lock()
	if r.finished {
		snap := r.snapshotLocked()
		lastSess := cloneSessionDeep(r.lastSession)
		lastUsage := cloneUsagePtr(r.lastUsage)
		errMsg := r.errMsg
		cancelled := r.cancelled
		r.mu.Unlock()

		if onSubscribed != nil {
			onSubscribed()
		}
		if lastSess != nil {
			emit(StreamEvent{Type: "session_sync", Session: lastSess, Usage: lastUsage})
		}
		if errMsg != "" && !cancelled {
			emit(StreamEvent{Type: "error", Error: errMsg, Run: &snap})
		} else {
			emit(StreamEvent{Type: "done", Session: lastSess, Usage: lastUsage, Cancelled: cancelled, Run: &snap})
		}
		return
	}

	sub := &runSubscriber{
		ch:       make(chan StreamEvent, 512),
		resyncCh: make(chan struct{}, 1),
	}
	r.subs[sub] = struct{}{}
	snap := r.snapshotLocked()
	lastSess := cloneSessionDeep(r.lastSession)
	r.mu.Unlock()

	defer r.unsubscribe(sub)

	emit(StreamEvent{
		Type:    "run_snapshot",
		Run:     &snap,
		Session: lastSess,
	})
	if onSubscribed != nil {
		onSubscribed()
	}

	for {
		select {
		case <-ctx.Done():
			return
		case <-sub.resyncCh:
			r.mu.Lock()
			if r.finished {
				finSnap := r.snapshotLocked()
				finSess := cloneSessionDeep(r.lastSession)
				finUsage := cloneUsagePtr(r.lastUsage)
				finErr := r.errMsg
				finCancel := r.cancelled
				r.mu.Unlock()
				if finSess != nil {
					emit(StreamEvent{Type: "session_sync", Session: finSess, Usage: finUsage})
				}
				if finErr != "" && !finCancel {
					emit(StreamEvent{Type: "error", Error: finErr, Run: &finSnap})
				} else {
					emit(StreamEvent{Type: "done", Session: finSess, Usage: finUsage, Cancelled: finCancel, Run: &finSnap})
				}
				return
			}
			drainSubscriberLocked(sub)
			curSnap := r.snapshotLocked()
			curSess := cloneSessionDeep(r.lastSession)
			r.mu.Unlock()
			emit(StreamEvent{
				Type:    "run_snapshot",
				Run:     &curSnap,
				Session: curSess,
			})
		case ev, ok := <-sub.ch:
			if !ok {
				return
			}
			emit(ev)
		}
	}
}

func (s *Service) isSessionRunsClosing() bool {
	s.sessionRunMu.Lock()
	closing := s.sessionRunsClosed || (s.baseCtx != nil && s.baseCtx.Err() != nil)
	s.sessionRunMu.Unlock()
	return closing
}

// GetSessionRun returns the currently active background run for sessionID, or nil if idle.
func (s *Service) GetSessionRun(sessionID string) *SessionRun {
	if s == nil || strings.TrimSpace(sessionID) == "" {
		return nil
	}
	s.sessionRunMu.Lock()
	run := s.sessionRuns[sessionID]
	s.sessionRunMu.Unlock()
	return run
}

// GetActiveSessionRunSnapshot returns the live run snapshot for sessionID, or nil if idle.
func (s *Service) GetActiveSessionRunSnapshot(sessionID string) *SessionRunSnapshot {
	run := s.GetSessionRun(sessionID)
	if run == nil {
		return nil
	}
	snap := run.Snapshot()
	if snap.Status != "running" {
		return nil
	}
	return &snap
}

// IsSessionRunning reports whether sessionID currently has an active background AI turn.
func (s *Service) IsSessionRunning(sessionID string) bool {
	return s.GetSessionRun(sessionID) != nil
}

// ListActiveSessionRuns returns snapshots for all currently running background AI sessions.
func (s *Service) ListActiveSessionRuns() []SessionRunSnapshot {
	if s == nil {
		return []SessionRunSnapshot{}
	}
	s.sessionRunMu.Lock()
	runs := make([]*SessionRun, 0, len(s.sessionRuns))
	for _, r := range s.sessionRuns {
		runs = append(runs, r)
	}
	s.sessionRunMu.Unlock()

	out := make([]SessionRunSnapshot, 0, len(runs))
	for _, r := range runs {
		snap := r.Snapshot()
		if snap.Status == "running" {
			out = append(out, snap)
		}
	}
	slices.SortFunc(out, func(a, b SessionRunSnapshot) int {
		if a.StartedAt.After(b.StartedAt) {
			return -1
		}
		if b.StartedAt.After(a.StartedAt) {
			return 1
		}
		return strings.Compare(a.SessionID, b.SessionID)
	})
	return out
}

// CountActiveSessionRuns returns the number of AI chat sessions currently executing in the background.
func (s *Service) CountActiveSessionRuns() int {
	if s == nil {
		return 0
	}
	s.sessionRunMu.Lock()
	n := len(s.sessionRuns)
	s.sessionRunMu.Unlock()
	return n
}

// EnrichSessionSummaries annotates session summaries in-place with live background run indicators.
func (s *Service) EnrichSessionSummaries(summaries []vault.AIChatSessionSummary) {
	if s == nil || len(summaries) == 0 {
		return
	}
	s.sessionRunMu.Lock()
	if len(s.sessionRuns) == 0 {
		s.sessionRunMu.Unlock()
		return
	}
	active := make(map[string]*SessionRun, len(s.sessionRuns))
	for sid, run := range s.sessionRuns {
		active[sid] = run
	}
	s.sessionRunMu.Unlock()

	for i := range summaries {
		if run, ok := active[summaries[i].ID]; ok {
			snap := run.Snapshot()
			if snap.Status == "running" {
				t := snap.StartedAt
				summaries[i].Running = true
				summaries[i].RunStartedAt = &t
				summaries[i].RunKind = snap.Kind
			}
		}
	}
}

// StopSessionRun explicitly cancels an active background AI turn for sessionID (triggered by the user's Stop button).
// Returns true if an active run existed and was signalled to stop.
func (s *Service) StopSessionRun(sessionID string) bool {
	return s.cancelSessionRun(sessionID, errSessionRunUserCancelled) != nil
}

func (s *Service) cancelSessionRun(sessionID string, cause error) *SessionRun {
	if s == nil || strings.TrimSpace(sessionID) == "" {
		return nil
	}
	s.sessionRunMu.Lock()
	run := s.sessionRuns[sessionID]
	s.sessionRunMu.Unlock()
	if run == nil {
		return nil
	}
	if run.cancel != nil {
		run.cancel(cause)
	}
	return run
}

func (s *Service) registerSessionRun(
	sessionID string,
	kind string,
	engine string,
	userMessage string,
	initialSession *vault.AIChatSession,
) (*SessionRun, context.Context, error) {
	s.sessionRunMu.Lock()
	defer s.sessionRunMu.Unlock()

	if s.sessionRunsClosed || (s.baseCtx != nil && s.baseCtx.Err() != nil) {
		return nil, nil, errSessionRunShutdown
	}
	if s.sessionRuns == nil {
		s.sessionRuns = make(map[string]*SessionRun)
	}
	if _, exists := s.sessionRuns[sessionID]; exists {
		return nil, nil, ErrSessionRunActive
	}
	parentCtx := s.baseCtx
	if parentCtx == nil {
		parentCtx = context.Background()
	}
	runCtx, cancel := context.WithCancelCause(parentCtx)
	run := newSessionRun(sessionID, kind, engine, userMessage, initialSession, cancel)
	s.sessionRuns[sessionID] = run
	s.sessionRunWG.Add(1)
	return run, runCtx, nil
}

func (s *Service) unregisterSessionRun(run *SessionRun) {
	if s == nil || run == nil {
		return
	}
	s.sessionRunMu.Lock()
	if cur, ok := s.sessionRuns[run.sessionID]; ok && cur == run {
		delete(s.sessionRuns, run.sessionID)
	}
	s.sessionRunMu.Unlock()
}

// StartChatRun validates the request, persists the user message immediately, and launches a
// detached background AI troubleshooting run tied to Service.baseCtx.
func (s *Service) StartChatRun(req ChatRequest) (*vault.AIChatSession, *SessionRun, error) {
	sess, run, launch, err := s.StartChatRunDeferred(req)
	if err != nil {
		return nil, nil, err
	}
	launch()
	return sess, run, nil
}

// StartChatRunDeferred prepares and registers a detached background chat run and returns a
// launch function that starts execution. Callers MUST invoke launch() exactly once on success.
func (s *Service) StartChatRunDeferred(req ChatRequest) (*vault.AIChatSession, *SessionRun, func(), error) {
	msgText := strings.TrimSpace(req.Message)
	if msgText == "" {
		return nil, nil, nil, fmt.Errorf("%w: 请输入运维指令或问题描述", vault.ErrInvalidInput)
	}
	if s.isSessionRunsClosing() {
		return nil, nil, nil, errSessionRunShutdown
	}

	useAgy := s.store.IsAntigravityCLIActive()
	var prov *vault.AIProviderConfig
	var agyCfg vault.AntigravityCLIConfig
	engineName := "http"
	if useAgy {
		var err error
		agyCfg, err = s.store.GetAntigravityCLIConfig()
		if err != nil || !agyCfg.Enabled {
			return nil, nil, nil, fmt.Errorf("%w: Antigravity CLI 无头运行时未启用，请先前往「模型与引擎配置」开启并自检", vault.ErrInvalidInput)
		}
		engineName = vault.ActiveProviderAntigravityCLI
	} else {
		var err error
		prov, err = s.store.GetActiveAIProviderSecret()
		if err != nil || prov == nil {
			return nil, nil, nil, fmt.Errorf("%w: 尚未配置可用的大模型供应商或 Antigravity CLI 无头运行时，请先前往「模型与引擎配置」添加并激活", vault.ErrInvalidInput)
		}
	}

	if s.IsSessionRunning(req.SessionID) {
		return nil, nil, nil, ErrSessionRunActive
	}

	unlock := s.lockSession(req.SessionID)
	if _, err := s.store.GetAISession(req.SessionID); err != nil {
		unlock()
		return nil, nil, nil, err
	}
	run, runCtx, err := s.registerSessionRun(req.SessionID, "chat", engineName, msgText, nil)
	if err != nil {
		unlock()
		return nil, nil, nil, err
	}
	sess, userContent, err := s.prepareChatSessionLocked(req, msgText, useAgy)
	if err != nil {
		s.unregisterSessionRun(run)
		run.cancel(nil)
		s.sessionRunWG.Done()
		unlock()
		return nil, nil, nil, err
	}
	run.mu.Lock()
	run.lastSession = cloneSessionDeep(sess)
	run.mu.Unlock()
	unlock()

	var launchOnce sync.Once
	launch := func() {
		launchOnce.Do(func() {
			go func() {
				defer s.sessionRunWG.Done()
				defer run.cancel(nil)

				var runErr error
				defer func() {
					s.unregisterSessionRun(run)
					run.finish(runCtx, runErr)
				}()

				execUnlock := s.lockSession(req.SessionID)
				defer execUnlock()

				if runCtx.Err() != nil {
					runErr = runCtx.Err()
					return
				}
				latestSess, gErr := s.store.GetAISession(req.SessionID)
				if gErr != nil {
					runErr = gErr
					return
				}
				if useAgy {
					runErr = s.runAntigravityChatTurn(runCtx, latestSess, agyCfg, userContent, req.ClientIP, run.publish)
				} else {
					runErr = s.continueAgentLoop(runCtx, latestSess, *prov, req.ClientIP, run.publish)
				}
			}()
		})
	}

	return cloneSessionDeep(sess), run, launch, nil
}

// StartApprovalRun validates the pending approval and launches a detached background run that
// executes the approved/rejected action and resumes the AI troubleshooting loop.
func (s *Service) StartApprovalRun(sessionID, approvalID string, approve bool, clientIP string) (*vault.AIChatSession, *SessionRun, error) {
	sess, run, launch, err := s.StartApprovalRunDeferred(sessionID, approvalID, approve, clientIP)
	if err != nil {
		return nil, nil, err
	}
	launch()
	return sess, run, nil
}

// StartApprovalRunDeferred prepares and registers a detached background approval run and returns
// a launch function that starts execution. Callers MUST invoke launch() exactly once on success.
func (s *Service) StartApprovalRunDeferred(
	sessionID string,
	approvalID string,
	approve bool,
	clientIP string,
) (*vault.AIChatSession, *SessionRun, func(), error) {
	if s.isSessionRunsClosing() {
		return nil, nil, nil, errSessionRunShutdown
	}
	if s.IsSessionRunning(sessionID) {
		return nil, nil, nil, ErrSessionRunActive
	}

	unlock := s.lockSession(sessionID)
	sess, err := s.store.GetAISession(sessionID)
	if err != nil {
		unlock()
		return nil, nil, nil, err
	}
	apIdx := -1
	for i := range sess.PendingApprovals {
		if sess.PendingApprovals[i].ID == approvalID {
			apIdx = i
			break
		}
	}
	if apIdx < 0 {
		unlock()
		return nil, nil, nil, vault.ErrNotFound
	}
	if sess.PendingApprovals[apIdx].Status != "pending" {
		status := sess.PendingApprovals[apIdx].Status
		unlock()
		return nil, nil, nil, fmt.Errorf("%w: 该审批项已处理 (%s)", vault.ErrInvalidInput, status)
	}

	engineName := sess.Engine
	if engineName == "" {
		if s.store.IsAntigravityCLIActive() {
			engineName = vault.ActiveProviderAntigravityCLI
		} else {
			engineName = "http"
		}
	}
	run, runCtx, err := s.registerSessionRun(sessionID, "approval", engineName, "", sess)
	unlock()
	if err != nil {
		return nil, nil, nil, err
	}

	var launchOnce sync.Once
	launch := func() {
		launchOnce.Do(func() {
			go func() {
				defer s.sessionRunWG.Done()
				defer run.cancel(nil)

				var runErr error
				defer func() {
					s.unregisterSessionRun(run)
					run.finish(runCtx, runErr)
				}()

				execUnlock := s.lockSession(sessionID)
				defer execUnlock()

				if runCtx.Err() != nil {
					runErr = runCtx.Err()
					return
				}
				runErr = s.resolveApprovalLocked(runCtx, sessionID, approvalID, approve, clientIP, run.publish)
			}()
		})
	}

	return cloneSessionDeep(sess), run, launch, nil
}

// DeleteSession cancels any active background run for sessionID, waits for it to unwind cleanly
// so it cannot resurrect the session, deletes the session from store, and cleans up its workspace.
func (s *Service) DeleteSession(sessionID, clientIP string) error {
	if run := s.cancelSessionRun(sessionID, errSessionRunDeleted); run != nil {
		timer := time.NewTimer(5 * time.Second)
		select {
		case <-run.doneCh:
		case <-timer.C:
		}
		timer.Stop()
	}

	unlock := s.lockSession(sessionID)
	defer unlock()

	if err := s.store.DeleteAISession(sessionID, clientIP); err != nil {
		return err
	}
	s.CleanupAntigravitySession(sessionID)
	return nil
}

func upsertToolRecord(tools *[]vault.AIToolCallRecord, rec vault.AIToolCallRecord) {
	for i := range *tools {
		if (*tools)[i].ID == rec.ID {
			(*tools)[i] = rec
			return
		}
	}
	*tools = append(*tools, rec)
}

func cloneUsagePtr(u *vault.AITokenUsage) *vault.AITokenUsage {
	if u == nil {
		return nil
	}
	cp := *u
	return &cp
}

func cloneSessionDeep(cs *vault.AIChatSession) *vault.AIChatSession {
	if cs == nil {
		return nil
	}
	cp := *cs
	cp.ServerIDs = slices.Clone(cs.ServerIDs)
	cp.Messages = make([]vault.AIChatMessage, len(cs.Messages))
	for i, m := range cs.Messages {
		mc := m
		mc.ToolCalls = slices.Clone(m.ToolCalls)
		mc.Usage = cloneUsagePtr(m.Usage)
		if m.ProviderState != nil {
			ps := *m.ProviderState
			ps.AnthropicThinking = slices.Clone(m.ProviderState.AnthropicThinking)
			if m.ProviderState.GeminiToolSignatures != nil {
				ps.GeminiToolSignatures = maps.Clone(m.ProviderState.GeminiToolSignatures)
			}
			if m.ProviderState.GeminiToolIDs != nil {
				ps.GeminiToolIDs = maps.Clone(m.ProviderState.GeminiToolIDs)
			}
			ps.ResponsesReasoningRaw = slices.Clone(m.ProviderState.ResponsesReasoningRaw)
			mc.ProviderState = &ps
		}
		cp.Messages[i] = mc
	}
	cp.PendingApprovals = make([]vault.AIPendingApproval, len(cs.PendingApprovals))
	for i, ap := range cs.PendingApprovals {
		ac := ap
		ac.ServerIDs = slices.Clone(ap.ServerIDs)
		ac.ServerNames = slices.Clone(ap.ServerNames)
		if ap.ResolvedAt != nil {
			t := *ap.ResolvedAt
			ac.ResolvedAt = &t
		}
		cp.PendingApprovals[i] = ac
	}
	cp.RunbookProposals = make([]vault.AIRunbookProposal, len(cs.RunbookProposals))
	for i, rp := range cs.RunbookProposals {
		rc := rp
		rc.DiagnosticSteps = slices.Clone(rp.DiagnosticSteps)
		rc.FixCommands = slices.Clone(rp.FixCommands)
		cp.RunbookProposals[i] = rc
	}
	cp.AgentsMDProposals = make([]vault.AIAgentsMDProposal, len(cs.AgentsMDProposals))
	for i, ap := range cs.AgentsMDProposals {
		ac := ap
		if ap.ResolvedAt != nil {
			t := *ap.ResolvedAt
			ac.ResolvedAt = &t
		}
		cp.AgentsMDProposals[i] = ac
	}
	if cs.CompactedAt != nil {
		t := *cs.CompactedAt
		cp.CompactedAt = &t
	}
	return &cp
}

func cloneStreamEvent(ev StreamEvent) StreamEvent {
	cp := ev
	cp.Usage = cloneUsagePtr(ev.Usage)
	if ev.Tool != nil {
		t := *ev.Tool
		cp.Tool = &t
	}
	if ev.Approval != nil {
		a := *ev.Approval
		a.ServerIDs = slices.Clone(ev.Approval.ServerIDs)
		a.ServerNames = slices.Clone(ev.Approval.ServerNames)
		if ev.Approval.ResolvedAt != nil {
			t := *ev.Approval.ResolvedAt
			a.ResolvedAt = &t
		}
		cp.Approval = &a
	}
	if ev.Memory != nil {
		m := *ev.Memory
		m.KeyServices = slices.Clone(ev.Memory.KeyServices)
		m.DeployPaths = slices.Clone(ev.Memory.DeployPaths)
		if ev.Memory.MonitorSyncedAt != nil {
			t := *ev.Memory.MonitorSyncedAt
			m.MonitorSyncedAt = &t
		}
		cp.Memory = &m
	}
	if ev.MemoryEntry != nil {
		me := *ev.MemoryEntry
		me.ServerIDs = slices.Clone(ev.MemoryEntry.ServerIDs)
		me.Tags = slices.Clone(ev.MemoryEntry.Tags)
		if ev.MemoryEntry.LastUsedAt != nil {
			t := *ev.MemoryEntry.LastUsedAt
			me.LastUsedAt = &t
		}
		cp.MemoryEntry = &me
	}
	if ev.Proposal != nil {
		p := *ev.Proposal
		p.DiagnosticSteps = slices.Clone(ev.Proposal.DiagnosticSteps)
		p.FixCommands = slices.Clone(ev.Proposal.FixCommands)
		cp.Proposal = &p
	}
	if ev.AgentsMDProposal != nil {
		p := *ev.AgentsMDProposal
		if ev.AgentsMDProposal.ResolvedAt != nil {
			t := *ev.AgentsMDProposal.ResolvedAt
			p.ResolvedAt = &t
		}
		cp.AgentsMDProposal = &p
	}
	if ev.Compaction != nil {
		c := *ev.Compaction
		if ev.Compaction.CompactedAt != nil {
			t := *ev.Compaction.CompactedAt
			c.CompactedAt = &t
		}
		cp.Compaction = &c
	}
	if ev.Session != nil {
		cp.Session = cloneSessionDeep(ev.Session)
	}
	if ev.Run != nil {
		r := *ev.Run
		r.Tools = slices.Clone(ev.Run.Tools)
		if ev.Run.FinishedAt != nil {
			t := *ev.Run.FinishedAt
			r.FinishedAt = &t
		}
		cp.Run = &r
	}
	return cp
}
