package aiops

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/icaruszezen/ServerNeedSafe/internal/sshmanager"
	"github.com/icaruszezen/ServerNeedSafe/internal/vault"
)

func setupSessionRunTestEnv(t *testing.T, llmHandler http.HandlerFunc) (*vault.Store, *Service, *vault.ServerView, func()) {
	t.Helper()
	t.Setenv("NO_PROXY", "127.0.0.1,localhost")

	mockLLM := httptest.NewServer(llmHandler)
	vaultDir := filepath.Join(t.TempDir(), "vault.sns")
	store, err := vault.NewStore(vaultDir)
	if err != nil {
		mockLLM.Close()
		t.Fatalf("NewStore: %v", err)
	}
	if err := store.Setup("StrongMasterPass!2026", "127.0.0.1"); err != nil {
		mockLLM.Close()
		t.Fatalf("Setup: %v", err)
	}

	srv, err := store.CreateServer(vault.ServerMutationInput{
		Name:     "prod-web-01",
		Group:    "生产环境",
		Host:     "10.20.30.10",
		Port:     22,
		Username: "root",
		AuthType: vault.AuthPassword,
		Password: strPtr("SuperSecret#2026"),
	}, "127.0.0.1")
	if err != nil {
		mockLLM.Close()
		t.Fatalf("CreateServer: %v", err)
	}

	_, _, err = store.UpsertAIProvider(vault.AIProviderMutationInput{
		Name:      "Mock OpenAI",
		Protocol:  vault.AIProtocolOpenAI,
		BaseURL:   mockLLM.URL + "/v1",
		APIKey:    strPtr("sk-mock-session-runs-1234"),
		Model:     "gpt-5-mini",
		SetActive: true,
	}, "127.0.0.1")
	if err != nil {
		mockLLM.Close()
		t.Fatalf("UpsertAIProvider: %v", err)
	}

	sshMgr := sshmanager.NewManager(store)
	svc := NewService(store, sshMgr)

	cleanup := func() {
		svc.Close()
		mockLLM.Close()
	}
	return store, svc, srv, cleanup
}

func extractLastUserMessage(r *http.Request) string {
	var payload struct {
		Messages []struct {
			Role    string `json:"role"`
			Content any    `json:"content"`
		} `json:"messages"`
	}
	if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
		return ""
	}
	for i := len(payload.Messages) - 1; i >= 0; i-- {
		if payload.Messages[i].Role == "user" {
			if s, ok := payload.Messages[i].Content.(string); ok {
				return s
			}
		}
	}
	return ""
}

func TestDetachedSessionRunSurvivesViewerDisconnectAndReattach(t *testing.T) {
	part1Sent := make(chan struct{})
	releasePart2 := make(chan struct{})
	var upstreamCancelled sync.Map

	store, svc, srv, cleanup := setupSessionRunTestEnv(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/chat/completions" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		flusher := w.(http.Flusher)

		_, _ = fmt.Fprintf(w, "data: %s\n\n", `{"choices":[{"delta":{"reasoning_content":"先检查 Nginx 上游连接池状态"}}]}`)
		flusher.Flush()
		_, _ = fmt.Fprintf(w, "data: %s\n\n", `{"choices":[{"delta":{"content":"第一步：已定位 502 超时原因。"}}]}`)
		flusher.Flush()
		close(part1Sent)

		select {
		case <-releasePart2:
		case <-r.Context().Done():
			upstreamCancelled.Store("cancelled", true)
			return
		}

		_, _ = fmt.Fprintf(w, "data: %s\n\n", `{"choices":[{"delta":{"content":"第二步：建议调大 keepalive_timeout 并 reload。"}}]}`)
		flusher.Flush()
		_, _ = fmt.Fprintf(w, "data: [DONE]\n\n")
		flusher.Flush()
	})
	defer cleanup()

	sess, err := store.CreateAISession("网关 502 排查", "center", []string{srv.ID}, vault.AIModeStandard)
	if err != nil {
		t.Fatalf("CreateAISession: %v", err)
	}

	_, run, err := svc.StartChatRun(ChatRequest{
		SessionID: sess.ID,
		Message:   "帮我分析 prod-web-01 的 502 错误",
		ServerIDs: []string{srv.ID},
		Mode:      vault.AIModeStandard,
		ClientIP:  "127.0.0.1",
	})
	if err != nil {
		t.Fatalf("StartChatRun: %v", err)
	}

	// Viewer 1 attaches, receives part 1, then disconnects (simulating user switching to another session)
	v1Ctx, v1Cancel := context.WithCancel(context.Background())
	v1Done := make(chan struct{})
	var v1Delta strings.Builder
	go func() {
		defer close(v1Done)
		run.StreamTo(v1Ctx, func(ev StreamEvent) {
			if ev.Type == "run_snapshot" && ev.Run != nil {
				v1Delta.Reset()
				v1Delta.WriteString(ev.Run.Delta)
			} else if ev.Type == "delta" {
				v1Delta.WriteString(ev.Delta)
			}
			if strings.Contains(v1Delta.String(), "第一步：已定位 502 超时原因。") {
				v1Cancel()
			}
		})
	}()

	select {
	case <-part1Sent:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for part1Sent")
	}
	select {
	case <-v1Done:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for viewer 1 disconnect")
	}

	// Give any unintended cancellation a brief moment to surface if buggy
	time.Sleep(50 * time.Millisecond)

	if _, wasCancelled := upstreamCancelled.Load("cancelled"); wasCancelled {
		t.Fatal("upstream LLM request was cancelled when viewer 1 disconnected")
	}
	if !svc.IsSessionRunning(sess.ID) {
		t.Fatal("expected session run to remain active after viewer 1 disconnected")
	}
	snap := svc.GetActiveSessionRunSnapshot(sess.ID)
	if snap == nil || snap.Status != "running" {
		t.Fatalf("expected active running snapshot, got %+v", snap)
	}
	if snap.Delta != "第一步：已定位 502 超时原因。" || snap.Reasoning != "先检查 Nginx 上游连接池状态" {
		t.Fatalf("unexpected live snapshot accumulation: delta=%q reasoning=%q", snap.Delta, snap.Reasoning)
	}

	// Viewer 2 reattaches later (simulating user switching back to this session)
	var v2Mu sync.Mutex
	var v2Events []StreamEvent
	v2Subscribed := make(chan struct{})
	v2Done := make(chan struct{})
	go func() {
		defer close(v2Done)
		run.AttachAndStream(context.Background(), func(ev StreamEvent) {
			v2Mu.Lock()
			v2Events = append(v2Events, ev)
			v2Mu.Unlock()
		}, func() {
			close(v2Subscribed)
		})
	}()

	select {
	case <-v2Subscribed:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for viewer 2 subscription")
	}

	// Release part 2 and verify clean completion with zero duplicated or missed tokens
	close(releasePart2)

	select {
	case <-v2Done:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for viewer 2 completion")
	}
	select {
	case <-run.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for run.Done()")
	}

	v2Mu.Lock()
	events := append([]StreamEvent(nil), v2Events...)
	v2Mu.Unlock()

	if len(events) < 3 {
		t.Fatalf("expected run_snapshot + delta + session_sync + done events, got %d", len(events))
	}
	if events[0].Type != "run_snapshot" || events[0].Run == nil {
		t.Fatalf("expected first event on reattach to be run_snapshot, got %+v", events[0])
	}
	if events[0].Run.Delta != "第一步：已定位 502 超时原因。" {
		t.Fatalf("expected run_snapshot delta to carry part 1, got %q", events[0].Run.Delta)
	}

	var combined strings.Builder
	combined.WriteString(events[0].Run.Delta)
	sawDone := false
	for _, ev := range events[1:] {
		if ev.Type == "delta" {
			combined.WriteString(ev.Delta)
		}
		if ev.Type == "done" {
			sawDone = true
		}
	}
	wantFull := "第一步：已定位 502 超时原因。第二步：建议调大 keepalive_timeout 并 reload。"
	if combined.String() != wantFull {
		t.Fatalf("reattached stream mismatch (duplication or loss): got %q, want %q", combined.String(), wantFull)
	}
	if !sawDone {
		t.Fatal("expected terminal done event on viewer 2")
	}
	if svc.IsSessionRunning(sess.ID) {
		t.Fatal("expected session run to be unregistered after completion")
	}

	persisted, err := store.GetAISession(sess.ID)
	if err != nil {
		t.Fatalf("GetAISession: %v", err)
	}
	if len(persisted.Messages) < 2 {
		t.Fatalf("expected persisted user + assistant messages, got %d", len(persisted.Messages))
	}
	last := persisted.Messages[len(persisted.Messages)-1]
	if last.Role != "assistant" || last.Content != wantFull || last.ReasoningContent != "先检查 Nginx 上游连接池状态" || last.IsError {
		t.Fatalf("unexpected persisted assistant message: %+v", last)
	}
}

func TestConcurrentSessionsRunIndependentlyAndExplicitStopOnlyStopsTarget(t *testing.T) {
	aPart1 := make(chan struct{})
	bPart1 := make(chan struct{})
	releaseA := make(chan struct{})
	releaseB := make(chan struct{})

	store, svc, srv, cleanup := setupSessionRunTestEnv(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/chat/completions" {
			http.NotFound(w, r)
			return
		}
		msg := extractLastUserMessage(r)
		w.Header().Set("Content-Type", "text/event-stream")
		flusher := w.(http.Flusher)

		switch {
		case strings.Contains(msg, "SESSION_A"):
			_, _ = fmt.Fprintf(w, "data: %s\n\n", `{"choices":[{"delta":{"content":"A部分分析结果"}}]}`)
			flusher.Flush()
			close(aPart1)
			select {
			case <-releaseA:
				_, _ = fmt.Fprintf(w, "data: %s\n\n", `{"choices":[{"delta":{"content":"-A收尾"}}]}`)
				_, _ = fmt.Fprintf(w, "data: [DONE]\n\n")
				flusher.Flush()
			case <-r.Context().Done():
				return
			}
		case strings.Contains(msg, "SESSION_B"):
			_, _ = fmt.Fprintf(w, "data: %s\n\n", `{"choices":[{"delta":{"content":"B部分分析结果"}}]}`)
			flusher.Flush()
			close(bPart1)
			select {
			case <-releaseB:
				_, _ = fmt.Fprintf(w, "data: %s\n\n", `{"choices":[{"delta":{"content":"-B完整结论"}}]}`)
				_, _ = fmt.Fprintf(w, "data: [DONE]\n\n")
				flusher.Flush()
			case <-r.Context().Done():
				return
			}
		default:
			http.Error(w, "unexpected test message", http.StatusBadRequest)
		}
	})
	defer cleanup()

	sessA, err := store.CreateAISession("会话 A 排查", "center", []string{srv.ID}, vault.AIModeStandard)
	if err != nil {
		t.Fatalf("CreateAISession A: %v", err)
	}
	sessB, err := store.CreateAISession("会话 B 排查", "center", []string{srv.ID}, vault.AIModeStandard)
	if err != nil {
		t.Fatalf("CreateAISession B: %v", err)
	}

	_, runA, err := svc.StartChatRun(ChatRequest{SessionID: sessA.ID, Message: "SESSION_A", ServerIDs: []string{srv.ID}, Mode: vault.AIModeStandard})
	if err != nil {
		t.Fatalf("StartChatRun A: %v", err)
	}
	_, runB, err := svc.StartChatRun(ChatRequest{SessionID: sessB.ID, Message: "SESSION_B", ServerIDs: []string{srv.ID}, Mode: vault.AIModeStandard})
	if err != nil {
		t.Fatalf("StartChatRun B: %v", err)
	}

	for _, ch := range []chan struct{}{aPart1, bPart1} {
		select {
		case <-ch:
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for concurrent runs to emit part 1")
		}
	}

	waitDelta := func(run *SessionRun, want string) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			if strings.Contains(run.Snapshot().Delta, want) {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatalf("timed out waiting for run snapshot delta %q, got %q", want, run.Snapshot().Delta)
	}
	waitDelta(runA, "A部分分析结果")
	waitDelta(runB, "B部分分析结果")

	if got := svc.CountActiveSessionRuns(); got != 2 {
		t.Fatalf("expected 2 active runs, got %d", got)
	}
	if active := svc.ListActiveSessionRuns(); len(active) != 2 {
		t.Fatalf("expected ListActiveSessionRuns len 2, got %d", len(active))
	}

	summaries, err := store.ListAISessions("center")
	if err != nil {
		t.Fatalf("ListAISessions: %v", err)
	}
	svc.EnrichSessionSummaries(summaries)
	runningMap := map[string]vault.AIChatSessionSummary{}
	for _, s := range summaries {
		runningMap[s.ID] = s
	}
	if !runningMap[sessA.ID].Running || runningMap[sessA.ID].RunKind != "chat" || runningMap[sessA.ID].RunStartedAt == nil {
		t.Fatalf("expected session A enriched as running, got %+v", runningMap[sessA.ID])
	}
	if !runningMap[sessB.ID].Running || runningMap[sessB.ID].RunKind != "chat" || runningMap[sessB.ID].RunStartedAt == nil {
		t.Fatalf("expected session B enriched as running, got %+v", runningMap[sessB.ID])
	}

	// Guards: cannot start duplicate chat, update metadata, or compact a running session
	if _, _, err := svc.StartChatRun(ChatRequest{SessionID: sessA.ID, Message: "DUP"}); !errors.Is(err, ErrSessionRunActive) {
		t.Fatalf("expected ErrSessionRunActive on duplicate StartChatRun, got %v", err)
	}
	newTitle := "改名"
	if _, err := svc.UpdateSession(sessA.ID, vault.AIModeSuggest, nil, &newTitle); !errors.Is(err, ErrSessionRunActive) {
		t.Fatalf("expected ErrSessionRunActive on UpdateSession, got %v", err)
	}
	if _, _, _, err := svc.CompactSessionNow(context.Background(), sessA.ID, false); !errors.Is(err, ErrSessionRunActive) {
		t.Fatalf("expected ErrSessionRunActive on CompactSessionNow, got %v", err)
	}

	// Explicitly stop ONLY Session A
	if !svc.StopSessionRun(sessA.ID) {
		t.Fatal("expected StopSessionRun(A) to return true")
	}
	select {
	case <-runA.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for stopped runA to finish")
	}

	if snapA := runA.Snapshot(); snapA.Status != "cancelled" || !snapA.Cancelled {
		t.Fatalf("expected runA snapshot status=cancelled, got %+v", snapA)
	}
	if svc.IsSessionRunning(sessA.ID) {
		t.Fatal("expected session A to be idle after StopSessionRun")
	}
	if !svc.IsSessionRunning(sessB.ID) || svc.CountActiveSessionRuns() != 1 {
		t.Fatalf("expected session B to keep running unaffected (count=%d)", svc.CountActiveSessionRuns())
	}

	// Partial output of Session A should be durably persisted
	persistedA, err := store.GetAISession(sessA.ID)
	if err != nil {
		t.Fatalf("GetAISession A: %v", err)
	}
	lastA := persistedA.Messages[len(persistedA.Messages)-1]
	if lastA.Role != "assistant" || !lastA.IsError || !strings.Contains(lastA.Content, "A部分分析结果") || !strings.Contains(lastA.Content, "已手动中止") {
		t.Fatalf("expected partial output preserved on manual stop, got %+v", lastA)
	}

	// Release Session B and confirm it completes normally
	close(releaseB)
	select {
	case <-runB.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for runB completion")
	}
	persistedB, err := store.GetAISession(sessB.ID)
	if err != nil {
		t.Fatalf("GetAISession B: %v", err)
	}
	lastB := persistedB.Messages[len(persistedB.Messages)-1]
	if lastB.Role != "assistant" || lastB.IsError || lastB.Content != "B部分分析结果-B完整结论" {
		t.Fatalf("expected session B full completion, got %+v", lastB)
	}
}

func TestDeleteRunningSessionCancelsAndNeverResurrects(t *testing.T) {
	part1Sent := make(chan struct{})
	store, svc, srv, cleanup := setupSessionRunTestEnv(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		flusher := w.(http.Flusher)
		_, _ = fmt.Fprintf(w, "data: %s\n\n", `{"choices":[{"delta":{"content":"即将被删除的会话输出"}}]}`)
		flusher.Flush()
		close(part1Sent)
		<-r.Context().Done()
	})
	defer cleanup()

	sess, err := store.CreateAISession("待删除会话", "center", []string{srv.ID}, vault.AIModeStandard)
	if err != nil {
		t.Fatalf("CreateAISession: %v", err)
	}
	_, run, err := svc.StartChatRun(ChatRequest{SessionID: sess.ID, Message: "开始排查", ServerIDs: []string{srv.ID}})
	if err != nil {
		t.Fatalf("StartChatRun: %v", err)
	}
	select {
	case <-part1Sent:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for part1Sent")
	}

	if err := svc.DeleteSession(sess.ID, "127.0.0.1"); err != nil {
		t.Fatalf("DeleteSession: %v", err)
	}
	select {
	case <-run.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("expected run.Done() closed after DeleteSession")
	}

	if svc.IsSessionRunning(sess.ID) {
		t.Fatal("deleted session should no longer be running")
	}
	if _, err := store.GetAISession(sess.ID); !errors.Is(err, vault.ErrNotFound) {
		t.Fatalf("deleted running session was resurrected! got err=%v", err)
	}
}

func TestServiceCloseGracefullyStopsActiveSessionRuns(t *testing.T) {
	started := make(chan struct{})
	store, svc, srv, cleanup := setupSessionRunTestEnv(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		flusher := w.(http.Flusher)
		_, _ = fmt.Fprintf(w, "data: %s\n\n", `{"choices":[{"delta":{"content":"关机测试输出"}}]}`)
		flusher.Flush()
		close(started)
		<-r.Context().Done()
	})
	defer cleanup()

	sess, err := store.CreateAISession("关机测试", "center", []string{srv.ID}, vault.AIModeStandard)
	if err != nil {
		t.Fatalf("CreateAISession: %v", err)
	}
	_, run, err := svc.StartChatRun(ChatRequest{SessionID: sess.ID, Message: "长耗时分析", ServerIDs: []string{srv.ID}})
	if err != nil {
		t.Fatalf("StartChatRun: %v", err)
	}
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for run start")
	}

	svc.Close()

	select {
	case <-run.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("expected run.Done() after Service.Close()")
	}
	if snap := run.Snapshot(); snap.Status != "cancelled" || !snap.Cancelled {
		t.Fatalf("expected cancelled snapshot after Close(), got %+v", snap)
	}
	if _, _, err := svc.StartChatRun(ChatRequest{SessionID: sess.ID, Message: "关闭后请求"}); err == nil {
		t.Fatal("expected StartChatRun after Close() to fail")
	}
}
