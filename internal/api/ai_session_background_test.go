package api

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/icaruszezen/ServerNeedSafe/internal/aiops"
	"github.com/icaruszezen/ServerNeedSafe/internal/vault"
)

func readSSEEventsUntil(t *testing.T, body io.Reader, stop func(aiops.StreamEvent) bool) []aiops.StreamEvent {
	t.Helper()
	var events []aiops.StreamEvent
	scanner := bufio.NewScanner(body)
	scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if !strings.HasPrefix(line, "data:") {
			continue
		}
		raw := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
		if raw == "" {
			continue
		}
		var ev aiops.StreamEvent
		if err := json.Unmarshal([]byte(raw), &ev); err != nil {
			t.Fatalf("invalid SSE JSON %q: %v", raw, err)
		}
		events = append(events, ev)
		if stop != nil && stop(ev) {
			return events
		}
	}
	return events
}

func setupAIBackgroundAPITest(t *testing.T, llmHandler http.HandlerFunc) (*Server, *httptest.Server, *http.Client, string, func()) {
	t.Helper()
	t.Setenv("NO_PROXY", "127.0.0.1,localhost")

	mockLLM := httptest.NewServer(llmHandler)
	srv, ts := newTestServerInstance(t, t.TempDir(), 8*time.Hour)
	client := newCookieHTTPClient()
	setupAdminForRegression(t, ts, client, "BackgroundAI#2026!")

	// Create one server asset
	srvBody, _ := json.Marshal(map[string]any{
		"name":      "app-node-01",
		"group":     "生产环境",
		"host":      "10.10.0.11",
		"port":      22,
		"username":  "root",
		"auth_type": "password",
		"password":  "SecretSSH#2026",
	})
	res, err := client.Post(ts.URL+"/api/servers", "application/json", bytes.NewReader(srvBody))
	if err != nil || res.StatusCode != http.StatusOK {
		t.Fatalf("POST /api/servers: status=%v err=%v", res.StatusCode, err)
	}
	var srvResp struct {
		Server struct {
			ID string `json:"id"`
		} `json:"server"`
	}
	_ = json.NewDecoder(res.Body).Decode(&srvResp)
	res.Body.Close()

	// Create & activate OpenAI mock provider
	provBody, _ := json.Marshal(map[string]any{
		"name":       "Mock OpenAI BG",
		"protocol":   "openai",
		"base_url":   mockLLM.URL + "/v1",
		"api_key":    "sk-bg-test-key",
		"model":      "gpt-5-mini",
		"set_active": true,
	})
	res, err = client.Post(ts.URL+"/api/ai/providers", "application/json", bytes.NewReader(provBody))
	if err != nil || res.StatusCode != http.StatusOK {
		t.Fatalf("POST /api/ai/providers: status=%v err=%v", res.StatusCode, err)
	}
	res.Body.Close()

	cleanup := func() {
		ts.Close()
		srv.Close()
		mockLLM.Close()
	}
	return srv, ts, client, srvResp.Server.ID, cleanup
}

func createAISessionViaAPI(t *testing.T, ts *httptest.Server, client *http.Client, title string, serverID string) string {
	t.Helper()
	body, _ := json.Marshal(map[string]any{
		"title":      title,
		"scope":      "center",
		"server_ids": []string{serverID},
		"mode":       "standard",
	})
	res, err := client.Post(ts.URL+"/api/ai/sessions", "application/json", bytes.NewReader(body))
	if err != nil || res.StatusCode != http.StatusOK {
		t.Fatalf("POST /api/ai/sessions: status=%v err=%v", res.StatusCode, err)
	}
	var out struct {
		Session struct {
			ID string `json:"id"`
		} `json:"session"`
	}
	_ = json.NewDecoder(res.Body).Decode(&out)
	res.Body.Close()
	return out.Session.ID
}

func TestAISessionBackgroundRunAcrossSwitchAndReattachAPI(t *testing.T) {
	aPart1 := make(chan struct{})
	releaseA := make(chan struct{})
	bPart1 := make(chan struct{})
	releaseB := make(chan struct{})

	_, ts, client, serverID, cleanup := setupAIBackgroundAPITest(t, func(w http.ResponseWriter, r *http.Request) {
		var payload struct {
			Messages []struct {
				Role    string `json:"role"`
				Content string `json:"content"`
			} `json:"messages"`
		}
		_ = json.NewDecoder(r.Body).Decode(&payload)
		lastUser := ""
		for i := len(payload.Messages) - 1; i >= 0; i-- {
			if payload.Messages[i].Role == "user" {
				lastUser = payload.Messages[i].Content
				break
			}
		}

		w.Header().Set("Content-Type", "text/event-stream")
		flusher := w.(http.Flusher)

		switch {
		case strings.Contains(lastUser, "TASK_A"):
			_, _ = fmt.Fprintf(w, "data: %s\n\n", `{"choices":[{"delta":{"reasoning_content":"分析主机 A 内存趋势"}}]}`)
			flusher.Flush()
			_, _ = fmt.Fprintf(w, "data: %s\n\n", `{"choices":[{"delta":{"content":"会话A阶段1。"}}]}`)
			flusher.Flush()
			close(aPart1)
			select {
			case <-releaseA:
				_, _ = fmt.Fprintf(w, "data: %s\n\n", `{"choices":[{"delta":{"content":"会话A阶段2完成。"}}]}`)
				_, _ = fmt.Fprintf(w, "data: [DONE]\n\n")
				flusher.Flush()
			case <-r.Context().Done():
				return
			}
		case strings.Contains(lastUser, "TASK_B"):
			_, _ = fmt.Fprintf(w, "data: %s\n\n", `{"choices":[{"delta":{"content":"会话B并发分析中。"}}]}`)
			flusher.Flush()
			close(bPart1)
			select {
			case <-releaseB:
				_, _ = fmt.Fprintf(w, "data: %s\n\n", `{"choices":[{"delta":{"content":"会话B并发完成。"}}]}`)
				_, _ = fmt.Fprintf(w, "data: [DONE]\n\n")
				flusher.Flush()
			case <-r.Context().Done():
				return
			}
		default:
			http.Error(w, "unknown prompt", http.StatusBadRequest)
		}
	})
	defer cleanup()

	sessA := createAISessionViaAPI(t, ts, client, "内存泄漏排查 A", serverID)
	sessB := createAISessionViaAPI(t, ts, client, "磁盘满排查 B", serverID)

	// 1. Start Session A via fast JSON POST /api/ai/chat/start
	startBodyA, _ := json.Marshal(map[string]any{
		"session_id": sessA,
		"message":    "TASK_A 请排查 OOM",
		"server_ids": []string{serverID},
		"mode":       "standard",
	})
	res, err := client.Post(ts.URL+"/api/ai/chat/start", "application/json", bytes.NewReader(startBodyA))
	if err != nil || res.StatusCode != http.StatusOK {
		t.Fatalf("POST /api/ai/chat/start A: status=%v err=%v", res.StatusCode, err)
	}
	var startRespA struct {
		OK  bool                     `json:"ok"`
		Run aiops.SessionRunSnapshot `json:"run"`
	}
	_ = json.NewDecoder(res.Body).Decode(&startRespA)
	res.Body.Close()
	if !startRespA.OK || startRespA.Run.Status != "running" || startRespA.Run.SessionID != sessA {
		t.Fatalf("unexpected start response: %+v", startRespA)
	}

	select {
	case <-aPart1:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for A part 1")
	}

	// 2. Attach SSE viewer 1 to A, receive run_snapshot, then abort HTTP request (simulate switching to Session B)
	v1Ctx, v1Cancel := context.WithCancel(context.Background())
	v1Req, _ := http.NewRequestWithContext(v1Ctx, http.MethodGet, ts.URL+"/api/ai/sessions/"+sessA+"/stream", nil)
	v1Res, err := client.Do(v1Req)
	if err != nil || v1Res.StatusCode != http.StatusOK {
		t.Fatalf("GET /stream A (viewer 1): status=%v err=%v", v1Res.StatusCode, err)
	}
	v1Events := readSSEEventsUntil(t, v1Res.Body, func(ev aiops.StreamEvent) bool {
		if ev.Type == "run_snapshot" && ev.Run != nil && strings.Contains(ev.Run.Delta, "会话A阶段1。") {
			v1Cancel()
			return true
		}
		if ev.Type == "delta" && strings.Contains(ev.Delta, "会话A阶段1。") {
			v1Cancel()
			return true
		}
		return false
	})
	v1Res.Body.Close()
	if len(v1Events) == 0 {
		t.Fatal("viewer 1 expected at least one SSE event before disconnect")
	}

	// 3. Verify overview, bootstrap, approval summary, and GET /sessions/{A} all still report A running
	res, err = client.Get(ts.URL + "/api/ai/sessions/" + sessA)
	if err != nil || res.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/ai/sessions/A: status=%v err=%v", res.StatusCode, err)
	}
	var sessADetail struct {
		ActiveRun *aiops.SessionRunSnapshot `json:"active_run"`
	}
	_ = json.NewDecoder(res.Body).Decode(&sessADetail)
	res.Body.Close()
	if sessADetail.ActiveRun == nil || sessADetail.ActiveRun.Status != "running" || sessADetail.ActiveRun.Delta != "会话A阶段1。" {
		t.Fatalf("expected active_run still running with accumulated delta after disconnect, got %+v", sessADetail.ActiveRun)
	}

	// Verify 409 SESSION_BUSY if attempting duplicate start on A
	dupRes, err := client.Post(ts.URL+"/api/ai/chat/start", "application/json", bytes.NewReader(startBodyA))
	if err != nil {
		t.Fatalf("duplicate start request error: %v", err)
	}
	var errOut struct {
		Code string `json:"code"`
	}
	_ = json.NewDecoder(dupRes.Body).Decode(&errOut)
	dupRes.Body.Close()
	if dupRes.StatusCode != http.StatusConflict || errOut.Code != "SESSION_BUSY" {
		t.Fatalf("expected 409 SESSION_BUSY on duplicate start, got status=%d code=%q", dupRes.StatusCode, errOut.Code)
	}

	// 4. Start Session B concurrently while Session A is running in the background
	startBodyB, _ := json.Marshal(map[string]any{
		"session_id": sessB,
		"message":    "TASK_B 请检查磁盘",
		"server_ids": []string{serverID},
		"mode":       "standard",
	})
	res, err = client.Post(ts.URL+"/api/ai/chat/start", "application/json", bytes.NewReader(startBodyB))
	if err != nil || res.StatusCode != http.StatusOK {
		t.Fatalf("POST /api/ai/chat/start B: status=%v err=%v", res.StatusCode, err)
	}
	res.Body.Close()

	select {
	case <-bPart1:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for B part 1")
	}

	// Verify overview, bootstrap, and approval summary report 2 running AI sessions
	res, err = client.Get(ts.URL + "/api/ai/overview?scope=center")
	if err != nil || res.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/ai/overview: status=%v err=%v", res.StatusCode, err)
	}
	var overview struct {
		Sessions   []vault.AIChatSessionSummary `json:"sessions"`
		ActiveRuns []aiops.SessionRunSnapshot   `json:"active_runs"`
	}
	_ = json.NewDecoder(res.Body).Decode(&overview)
	res.Body.Close()
	if len(overview.ActiveRuns) != 2 {
		t.Fatalf("expected 2 active_runs in overview, got %d", len(overview.ActiveRuns))
	}
	runningCount := 0
	for _, s := range overview.Sessions {
		if s.Running {
			runningCount++
		}
	}
	if runningCount != 2 {
		t.Fatalf("expected 2 enriched running sessions in overview, got %d", runningCount)
	}

	res, err = client.Get(ts.URL + "/api/workspace/bootstrap")
	if err != nil || res.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/workspace/bootstrap: status=%v err=%v", res.StatusCode, err)
	}
	var boot struct {
		RunningAISessions int `json:"running_ai_sessions"`
	}
	_ = json.NewDecoder(res.Body).Decode(&boot)
	res.Body.Close()
	if boot.RunningAISessions != 2 {
		t.Fatalf("expected running_ai_sessions=2 in bootstrap, got %d", boot.RunningAISessions)
	}

	res, err = client.Get(ts.URL + "/api/ai/approvals?summary_only=1")
	if err != nil || res.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/ai/approvals?summary_only=1: status=%v err=%v", res.StatusCode, err)
	}
	var apSummary struct {
		RunningAISessions int `json:"running_ai_sessions"`
	}
	_ = json.NewDecoder(res.Body).Decode(&apSummary)
	res.Body.Close()
	if apSummary.RunningAISessions != 2 {
		t.Fatalf("expected running_ai_sessions=2 in approval summary, got %d", apSummary.RunningAISessions)
	}

	// 5. Reattach SSE viewer 2 to Session A, then release both A and B
	v2Res, err := client.Get(ts.URL + "/api/ai/sessions/" + sessA + "/stream")
	if err != nil || v2Res.StatusCode != http.StatusOK {
		t.Fatalf("GET /stream A (viewer 2): status=%v err=%v", v2Res.StatusCode, err)
	}
	var v2Events []aiops.StreamEvent
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		v2Events = readSSEEventsUntil(t, v2Res.Body, nil)
		v2Res.Body.Close()
	}()

	time.Sleep(40 * time.Millisecond)
	close(releaseA)
	close(releaseB)
	wg.Wait()

	if len(v2Events) == 0 || v2Events[0].Type != "run_snapshot" || v2Events[0].Run == nil || v2Events[0].Run.Delta != "会话A阶段1。" {
		t.Fatalf("expected reattach viewer 2 first event run_snapshot with stage 1, got %+v", v2Events)
	}
	var combined strings.Builder
	combined.WriteString(v2Events[0].Run.Delta)
	sawDone := false
	for _, ev := range v2Events[1:] {
		if ev.Type == "delta" {
			combined.WriteString(ev.Delta)
		}
		if ev.Type == "done" {
			sawDone = true
		}
	}
	if combined.String() != "会话A阶段1。会话A阶段2完成。" || !sawDone {
		t.Fatalf("unexpected reattached A output: %q sawDone=%v", combined.String(), sawDone)
	}

	// 6. Post-completion attach to Session B emits session_sync + done immediately
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		res, _ = client.Get(ts.URL + "/api/ai/sessions/" + sessB)
		var detail struct {
			ActiveRun *aiops.SessionRunSnapshot `json:"active_run"`
		}
		_ = json.NewDecoder(res.Body).Decode(&detail)
		res.Body.Close()
		if detail.ActiveRun == nil {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	postRes, err := client.Get(ts.URL + "/api/ai/sessions/" + sessB + "/stream")
	if err != nil || postRes.StatusCode != http.StatusOK {
		t.Fatalf("GET /stream B post-completion: status=%v err=%v", postRes.StatusCode, err)
	}
	postEvents := readSSEEventsUntil(t, postRes.Body, nil)
	postRes.Body.Close()
	if len(postEvents) < 2 || postEvents[0].Type != "session_sync" || postEvents[len(postEvents)-1].Type != "done" {
		t.Fatalf("expected session_sync + done on post-completion attach, got %+v", postEvents)
	}
	msgsB := postEvents[0].Session.Messages
	if len(msgsB) == 0 || msgsB[len(msgsB)-1].Content != "会话B并发分析中。会话B并发完成。" {
		t.Fatalf("unexpected persisted messages for Session B: %+v", msgsB)
	}
}

func TestAISessionExplicitStopAndDetachedLegacyStreamAPI(t *testing.T) {
	legacyPart1 := make(chan struct{})
	releaseLegacy := make(chan struct{})
	stopPart1 := make(chan struct{})

	_, ts, client, serverID, cleanup := setupAIBackgroundAPITest(t, func(w http.ResponseWriter, r *http.Request) {
		var payload struct {
			Messages []struct {
				Role    string `json:"role"`
				Content string `json:"content"`
			} `json:"messages"`
		}
		_ = json.NewDecoder(r.Body).Decode(&payload)
		lastUser := ""
		for i := len(payload.Messages) - 1; i >= 0; i-- {
			if payload.Messages[i].Role == "user" {
				lastUser = payload.Messages[i].Content
				break
			}
		}
		w.Header().Set("Content-Type", "text/event-stream")
		flusher := w.(http.Flusher)

		switch {
		case strings.Contains(lastUser, "LEGACY_DETACH"):
			_, _ = fmt.Fprintf(w, "data: %s\n\n", `{"choices":[{"delta":{"content":"旧版流开头。"}}]}`)
			flusher.Flush()
			close(legacyPart1)
			select {
			case <-releaseLegacy:
				_, _ = fmt.Fprintf(w, "data: %s\n\n", `{"choices":[{"delta":{"content":"旧版流后台完成。"}}]}`)
				_, _ = fmt.Fprintf(w, "data: [DONE]\n\n")
				flusher.Flush()
			case <-r.Context().Done():
				return
			}
		case strings.Contains(lastUser, "STOP_ME"):
			_, _ = fmt.Fprintf(w, "data: %s\n\n", `{"choices":[{"delta":{"content":"手动停止前已输出片段"}}]}`)
			flusher.Flush()
			close(stopPart1)
			<-r.Context().Done()
		default:
			http.Error(w, "unexpected prompt", http.StatusBadRequest)
		}
	})
	defer cleanup()

	// 1. Legacy POST /api/ai/chat/stream must also survive client disconnect
	sessLegacy := createAISessionViaAPI(t, ts, client, "旧接口断连测试", serverID)
	legacyBody, _ := json.Marshal(map[string]any{
		"session_id": sessLegacy,
		"message":    "LEGACY_DETACH",
		"server_ids": []string{serverID},
		"mode":       "standard",
	})
	lCtx, lCancel := context.WithCancel(context.Background())
	lReq, _ := http.NewRequestWithContext(lCtx, http.MethodPost, ts.URL+"/api/ai/chat/stream", bytes.NewReader(legacyBody))
	lReq.Header.Set("Content-Type", "application/json")
	lRes, err := client.Do(lReq)
	if err != nil || lRes.StatusCode != http.StatusOK {
		t.Fatalf("POST /api/ai/chat/stream: status=%v err=%v", lRes.StatusCode, err)
	}
	readSSEEventsUntil(t, lRes.Body, func(ev aiops.StreamEvent) bool {
		if ev.Type == "delta" && strings.Contains(ev.Delta, "旧版流开头。") {
			lCancel()
			return true
		}
		return false
	})
	lRes.Body.Close()

	select {
	case <-legacyPart1:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for legacyPart1")
	}

	// Release legacy run and verify it finishes cleanly in background
	close(releaseLegacy)
	deadline := time.Now().Add(5 * time.Second)
	var finalLegacyContent string
	for time.Now().Before(deadline) {
		res, err := client.Get(ts.URL + "/api/ai/sessions/" + sessLegacy)
		if err != nil {
			t.Fatalf("GET session legacy: %v", err)
		}
		var detail struct {
			Session   vault.AIChatSession       `json:"session"`
			ActiveRun *aiops.SessionRunSnapshot `json:"active_run"`
		}
		_ = json.NewDecoder(res.Body).Decode(&detail)
		res.Body.Close()
		if detail.ActiveRun == nil && len(detail.Session.Messages) >= 2 {
			finalLegacyContent = detail.Session.Messages[len(detail.Session.Messages)-1].Content
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if finalLegacyContent != "旧版流开头。旧版流后台完成。" {
		t.Fatalf("expected legacy /stream turn to complete in background after client disconnect, got %q", finalLegacyContent)
	}

	// 2. Explicit POST /api/ai/sessions/{id}/stop cancels active run, emits done{cancelled:true}, preserves partial output
	sessStop := createAISessionViaAPI(t, ts, client, "显式停止测试", serverID)
	stopStartBody, _ := json.Marshal(map[string]any{
		"session_id": sessStop,
		"message":    "STOP_ME",
		"server_ids": []string{serverID},
		"mode":       "standard",
	})
	res, err := client.Post(ts.URL+"/api/ai/chat/start", "application/json", bytes.NewReader(stopStartBody))
	if err != nil || res.StatusCode != http.StatusOK {
		t.Fatalf("start STOP_ME: status=%v err=%v", res.StatusCode, err)
	}
	res.Body.Close()

	select {
	case <-stopPart1:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for stopPart1")
	}

	streamRes, err := client.Get(ts.URL + "/api/ai/sessions/" + sessStop + "/stream")
	if err != nil || streamRes.StatusCode != http.StatusOK {
		t.Fatalf("attach stop stream: status=%v err=%v", streamRes.StatusCode, err)
	}
	var stopEvents []aiops.StreamEvent
	stopDeltaSeen := make(chan struct{})
	var stopDeltaOnce sync.Once
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		stopEvents = readSSEEventsUntil(t, streamRes.Body, func(ev aiops.StreamEvent) bool {
			if (ev.Type == "run_snapshot" && ev.Run != nil && strings.Contains(ev.Run.Delta, "手动停止前已输出片段")) ||
				(ev.Type == "delta" && strings.Contains(ev.Delta, "手动停止前已输出片段")) {
				stopDeltaOnce.Do(func() { close(stopDeltaSeen) })
			}
			return false
		})
		streamRes.Body.Close()
	}()

	select {
	case <-stopDeltaSeen:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for stop stream viewer to observe partial delta")
	}
	stopRes, err := client.Post(ts.URL+"/api/ai/sessions/"+sessStop+"/stop", "application/json", nil)
	if err != nil || stopRes.StatusCode != http.StatusOK {
		t.Fatalf("POST /stop: status=%v err=%v", stopRes.StatusCode, err)
	}
	var stopOut struct {
		OK      bool `json:"ok"`
		Stopped bool `json:"stopped"`
	}
	_ = json.NewDecoder(stopRes.Body).Decode(&stopOut)
	stopRes.Body.Close()
	if !stopOut.OK || !stopOut.Stopped {
		t.Fatalf("expected stopped=true, got %+v", stopOut)
	}

	wg.Wait()
	sawCancelledDone := false
	for _, ev := range stopEvents {
		if ev.Type == "done" && ev.Cancelled {
			sawCancelledDone = true
		}
	}
	if !sawCancelledDone {
		t.Fatalf("expected done event with cancelled=true, got %+v", stopEvents)
	}

	res, err = client.Get(ts.URL + "/api/ai/sessions/" + sessStop)
	if err != nil {
		t.Fatalf("GET stopped session: %v", err)
	}
	var stoppedDetail struct {
		Session   vault.AIChatSession       `json:"session"`
		ActiveRun *aiops.SessionRunSnapshot `json:"active_run"`
	}
	_ = json.NewDecoder(res.Body).Decode(&stoppedDetail)
	res.Body.Close()
	if stoppedDetail.ActiveRun != nil {
		t.Fatalf("expected active_run nil after stop, got %+v", stoppedDetail.ActiveRun)
	}
	lastMsg := stoppedDetail.Session.Messages[len(stoppedDetail.Session.Messages)-1]
	if !lastMsg.IsError || !strings.Contains(lastMsg.Content, "手动停止前已输出片段") {
		t.Fatalf("expected partial output preserved after explicit stop, got %+v", lastMsg)
	}
}

func TestAISessionApprovalBackgroundRunSurvivesDisconnectAPI(t *testing.T) {
	var callNum atomic.Int32
	var targetServerID atomic.Value
	followupPart1 := make(chan struct{})
	releaseFollowup := make(chan struct{})

	_, ts, client, serverID, cleanup := setupAIBackgroundAPITest(t, func(w http.ResponseWriter, r *http.Request) {
		n := callNum.Add(1)
		w.Header().Set("Content-Type", "text/event-stream")
		flusher := w.(http.Flusher)

		if n == 1 {
			srvID, _ := targetServerID.Load().(string)
			// Emit a mutating command to create a pending HITL approval
			chunk := fmt.Sprintf(`{"choices":[{"delta":{"tool_calls":[{"index":0,"id":"call_ap_1","function":{"name":"exec_ssh_command","arguments":"{\"server_ids\":[\"%s\"],\"command\":\"systemctl restart nginx\",\"purpose\":\"重启 Nginx\"}"}}]}}]}`, srvID)
			_, _ = fmt.Fprintf(w, "data: %s\n\n", chunk)
			_, _ = fmt.Fprintf(w, "data: [DONE]\n\n")
			flusher.Flush()
			return
		}

		// Follow-up turn after approval rejection: stream slowly and survive client disconnect
		_, _ = fmt.Fprintf(w, "data: %s\n\n", `{"choices":[{"delta":{"content":"已收到拒绝审批决策，"}}]}`)
		flusher.Flush()
		close(followupPart1)
		select {
		case <-releaseFollowup:
			_, _ = fmt.Fprintf(w, "data: %s\n\n", `{"choices":[{"delta":{"content":"为您整理手动安全回滚步骤。"}}]}`)
			_, _ = fmt.Fprintf(w, "data: [DONE]\n\n")
			flusher.Flush()
		case <-r.Context().Done():
			return
		}
	})
	defer cleanup()
	targetServerID.Store(serverID)

	sessID := createAISessionViaAPI(t, ts, client, "审批后台续跑测试", serverID)

	// Step 1: trigger pending approval
	startBody, _ := json.Marshal(map[string]any{
		"session_id": sessID,
		"message":    "请帮我重启 nginx",
		"server_ids": []string{serverID},
		"mode":       "standard",
	})
	res, err := client.Post(ts.URL+"/api/ai/chat/start", "application/json", bytes.NewReader(startBody))
	if err != nil || res.StatusCode != http.StatusOK {
		t.Fatalf("start approval seed chat: status=%v err=%v", res.StatusCode, err)
	}
	res.Body.Close()

	// Wait for pending approval to appear
	var approvalID string
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		res, _ = client.Get(ts.URL + "/api/ai/sessions/" + sessID)
		var detail struct {
			Session   vault.AIChatSession       `json:"session"`
			ActiveRun *aiops.SessionRunSnapshot `json:"active_run"`
		}
		_ = json.NewDecoder(res.Body).Decode(&detail)
		res.Body.Close()
		if detail.ActiveRun == nil && len(detail.Session.PendingApprovals) > 0 {
			approvalID = detail.Session.PendingApprovals[0].ID
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if approvalID == "" {
		t.Fatal("expected pending approval to be created")
	}

	// Step 2: start approval background run via POST /api/ai/approval/start
	apBody, _ := json.Marshal(map[string]any{
		"session_id":  sessID,
		"approval_id": approvalID,
		"approve":     false,
	})
	res, err = client.Post(ts.URL+"/api/ai/approval/start", "application/json", bytes.NewReader(apBody))
	if err != nil || res.StatusCode != http.StatusOK {
		t.Fatalf("POST /api/ai/approval/start: status=%v err=%v", res.StatusCode, err)
	}
	var apStart struct {
		OK  bool                     `json:"ok"`
		Run aiops.SessionRunSnapshot `json:"run"`
	}
	_ = json.NewDecoder(res.Body).Decode(&apStart)
	res.Body.Close()
	if !apStart.OK || apStart.Run.Kind != "approval" || apStart.Run.Status != "running" {
		t.Fatalf("unexpected approval start run: %+v", apStart)
	}

	select {
	case <-followupPart1:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for approval followup part 1")
	}

	// Attach and disconnect immediately to simulate switching away during approval follow-up
	dCtx, dCancel := context.WithCancel(context.Background())
	dReq, _ := http.NewRequestWithContext(dCtx, http.MethodGet, ts.URL+"/api/ai/sessions/"+sessID+"/stream", nil)
	dRes, err := client.Do(dReq)
	if err != nil || dRes.StatusCode != http.StatusOK {
		t.Fatalf("attach approval stream: status=%v err=%v", dRes.StatusCode, err)
	}
	readSSEEventsUntil(t, dRes.Body, func(ev aiops.StreamEvent) bool {
		if ev.Type == "run_snapshot" {
			dCancel()
			return true
		}
		return false
	})
	dRes.Body.Close()

	// Release follow-up and verify it completes in the background
	close(releaseFollowup)
	deadline = time.Now().Add(5 * time.Second)
	var finalMsg string
	for time.Now().Before(deadline) {
		res, _ = client.Get(ts.URL + "/api/ai/sessions/" + sessID)
		var detail struct {
			Session   vault.AIChatSession       `json:"session"`
			ActiveRun *aiops.SessionRunSnapshot `json:"active_run"`
		}
		_ = json.NewDecoder(res.Body).Decode(&detail)
		res.Body.Close()
		if detail.ActiveRun == nil && len(detail.Session.Messages) > 0 {
			last := detail.Session.Messages[len(detail.Session.Messages)-1]
			if strings.Contains(last.Content, "手动安全回滚步骤") {
				finalMsg = last.Content
				break
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	if finalMsg != "已收到拒绝审批决策，为您整理手动安全回滚步骤。" {
		t.Fatalf("expected approval follow-up to complete in background after disconnect, got %q", finalMsg)
	}
}
