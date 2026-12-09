package aiops

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/icaruszezen/ServerNeedSafe/internal/vault"
)

func TestParseAgyModelsOutput(t *testing.T) {
	raw := `
Available models:
gemini-4-neon-xhigh           Gemini 4 Neon (XHigh)
gemini-4-neon-high            Gemini 4 Neon (High)
gemini-4-hydrogen-medium      Gemini 4 Hydrogen (Medium)
gemini-4-neon-high            Duplicate Should Be Ignored
`
	models := parseAgyModelsOutput(raw)
	if len(models) != 3 {
		t.Fatalf("expected 3 unique models, got %d: %+v", len(models), models)
	}
	if models[0].ID != "gemini-4-neon-xhigh" || models[0].Name != "Gemini 4 Neon (XHigh)" {
		t.Fatalf("unexpected first model: %+v", models[0])
	}
	if models[2].ID != "gemini-4-hydrogen-medium" {
		t.Fatalf("unexpected third model: %+v", models[2])
	}
}

func TestParseAgyStreamJSONAndToolNormalization(t *testing.T) {
	ndjson := strings.Join([]string{
		`{"event":"init","conversation_id":"conv-123","init":{"cwd":"/tmp/ws","tools":["mcp__serverneedsafe_headless__exec_ssh_command"],"permission_mode":"request-review","model":"gemini-4-neon-high"}}`,
		`{"event":"step_update","step_update":{"conversation_id":"conv-123","step_index":1,"state":"ACTIVE","step_type":"thought","thought_delta":"Checking host load..."}}`,
		`{"event":"step_update","step_update":{"conversation_id":"conv-123","step_index":2,"state":"ACTIVE","step_type":"tool","tool_name":"mcp__serverneedsafe_headless__exec_ssh_command","tool_info":{"name":"mcp__serverneedsafe_headless__exec_ssh_command","parameters":{"command":"systemctl restart nginx"}}}}`,
		`{"event":"step_update","step_update":{"conversation_id":"conv-123","step_index":2,"state":"DONE","step_type":"tool","tool_name":"mcp__serverneedsafe_headless__exec_ssh_command","duration_seconds":0.25,"tool_info":{"name":"mcp__serverneedsafe_headless__exec_ssh_command","parameters":{"command":"systemctl restart nginx"},"output":"{\"status\":\"pending_approval\",\"approval_id\":\"ap-1\"}"}}}`,
		`{"event":"step_update","step_update":{"conversation_id":"conv-123","step_index":3,"state":"ACTIVE","step_type":"agent_response","text_delta":"已提交 "}}`,
		`{"event":"step_update","step_update":{"conversation_id":"conv-123","step_index":3,"state":"DONE","step_type":"agent_response","text_delta":"Nginx 重载审批卡片。"}}`,
		`{"event":"result","result":{"conversation_id":"conv-123","status":"SUCCESS","response":"已提交 Nginx 重载审批卡片。","duration_seconds":1.42,"num_turns":1,"usage":{"input_tokens":1200,"output_tokens":80,"thinking_tokens":45,"cache_read_tokens":500,"total_tokens":1280}}}`,
	}, "\n")

	var deltas []string
	var thoughts []string
	var startedTools []vault.AIToolCallRecord
	var doneTools []vault.AIToolCallRecord

	res, err := parseAgyStreamJSON(strings.NewReader(ndjson), AntigravityRunRequest{
		OnTextDelta:   func(s string) { deltas = append(deltas, s) },
		OnReasonDelta: func(s string) { thoughts = append(thoughts, s) },
		OnToolStart:   func(rec vault.AIToolCallRecord) { startedTools = append(startedTools, rec) },
		OnToolResult:  func(rec vault.AIToolCallRecord) { doneTools = append(doneTools, rec) },
	})
	if err != nil {
		t.Fatalf("parseAgyStreamJSON failed: %v", err)
	}
	if res.ConversationID != "conv-123" || res.Model != "gemini-4-neon-high" {
		t.Fatalf("unexpected meta: %+v", res)
	}
	if res.Response != "已提交 Nginx 重载审批卡片。" || strings.Join(deltas, "") != "已提交 Nginx 重载审批卡片。" {
		t.Fatalf("unexpected response/deltas: %q / %v", res.Response, deltas)
	}
	if res.ReasoningContent != "Checking host load..." || len(thoughts) != 1 {
		t.Fatalf("unexpected reasoning: %q / %v", res.ReasoningContent, thoughts)
	}
	if len(startedTools) != 1 || len(doneTools) != 1 || len(res.ToolCalls) != 1 {
		t.Fatalf("unexpected tool events: start=%d done=%d total=%d", len(startedTools), len(doneTools), len(res.ToolCalls))
	}
	tc := res.ToolCalls[0]
	if tc.Name != "exec_ssh_command" {
		t.Fatalf("expected MCP prefix stripped, got %q", tc.Name)
	}
	if tc.Status != "pending_approval" || tc.DurationMs != 250 {
		t.Fatalf("expected pending_approval & 250ms, got %+v", tc)
	}
	if res.Usage == nil || res.Usage.InputTokens != 1200 || res.Usage.ReasoningTokens != 45 || res.Usage.CachedInputTokens != 500 {
		t.Fatalf("unexpected usage: %+v", res.Usage)
	}
}

func TestApplySafePermissionsPreservesExistingSettings(t *testing.T) {
	homeDir := t.TempDir()
	dataDir := t.TempDir()
	runner := NewAntigravityRunner(dataDir)
	runner.homeDirFn = func() (string, error) { return homeDir, nil }

	settingsDir := filepath.Join(homeDir, ".gemini", "antigravity-cli")
	if err := os.MkdirAll(settingsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	settingsPath := filepath.Join(settingsDir, "settings.json")
	seed := `{
  "$schema": "https://antigravity.google/schemas/v1/settings.json",
  "colorScheme": "tokyo night",
  "permissions": {
    "allow": ["command(git status)"],
    "deny": ["command(rm -rf /)"]
  },
  "trustedWorkspaces": ["/existing/repo"]
}`
	if err := os.WriteFile(settingsPath, []byte(seed), 0o600); err != nil {
		t.Fatal(err)
	}

	outPath, err := runner.ApplySafePermissions()
	if err != nil {
		t.Fatalf("ApplySafePermissions failed: %v", err)
	}
	if outPath != settingsPath {
		t.Fatalf("unexpected settingsPath: %s", outPath)
	}

	raw, err := os.ReadFile(settingsPath)
	if err != nil {
		t.Fatal(err)
	}
	var parsed map[string]any
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatalf("settings.json corrupted: %v", err)
	}
	if parsed["colorScheme"] != "tokyo night" {
		t.Fatalf("existing user key lost: %+v", parsed)
	}
	if !hasAllowRule(parsed, agyHeadlessRequiredAllowRule) {
		t.Fatalf("expected %s in permissions.allow: %+v", agyHeadlessRequiredAllowRule, parsed)
	}
	if !hasAllowRule(parsed, "command(git status)") {
		t.Fatalf("existing allow rule clobbered: %+v", parsed)
	}
	// Must NEVER add host command(*) or write_file(*) rules!
	if hasAllowRule(parsed, "command(*)") || hasAllowRule(parsed, "write_file(*)") {
		t.Fatalf("unsafe host wildcard permission added: %+v", parsed)
	}
	if !hasTrustedWorkspace(parsed, runner.WorkspaceRoot()) {
		t.Fatalf("expected isolated workspace root trusted: %+v", parsed)
	}
	if !hasTrustedWorkspace(parsed, "/existing/repo") {
		t.Fatalf("existing trustedWorkspace lost: %+v", parsed)
	}

	// Verify InspectStatus reflects permission & workspace trust cleanly
	st := runner.InspectStatus(context.Background(), vault.DefaultAntigravityCLIConfig(), false)
	if !st.MCPPermissionAllowed || !st.WorkspaceTrusted {
		t.Fatalf("expected InspectStatus to see allowed MCP & trusted workspace, got %+v", st)
	}
}

func TestClassifyRunErrorAndCircuitBreaker(t *testing.T) {
	runner := NewAntigravityRunner(t.TempDir())

	errAuth := runner.classifyRunError("authentication required", "", nil)
	var hlErr *AntigravityHeadlessError
	if !errors.As(errAuth, &hlErr) || !hlErr.AuthRequired || !hlErr.CircuitBroken {
		t.Fatalf("expected AuthRequired+CircuitBroken error, got %#v", errAuth)
	}

	errQuota := runner.classifyRunError("", "HTTP 429 RESOURCE_EXHAUSTED quota limit", nil)
	if !errors.As(errQuota, &hlErr) || !hlErr.CircuitBroken {
		t.Fatalf("expected CircuitBroken on 429 quota, got %#v", errQuota)
	}

	st := runner.InspectStatus(context.Background(), vault.DefaultAntigravityCLIConfig(), false)
	if st.LastCircuitBreakAt == nil || st.LastCircuitBreakReason == "" {
		t.Fatalf("expected circuit-break telemetry recorded, got %+v", st)
	}
}

func TestAntigravityRunnerConcurrencyAndTokenScrubbing(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix shell stub test")
	}

	dataDir := t.TempDir()
	homeDir := t.TempDir()
	runner := NewAntigravityRunner(dataDir)
	runner.homeDirFn = func() (string, error) { return homeDir, nil }

	// Create a stub official-shaped `agy` script that verifies mcp_config.json exists during run,
	// sleeps briefly to exercise concurrency=1 serialization, and outputs valid JSON envelope.
	stubPath := filepath.Join(t.TempDir(), "fake-agy")
	script := `#!/bin/sh
if [ "$1" = "--version" ]; then
  echo "agy 1.9.0-test"
  exit 0
fi
if [ ! -f ".agents/mcp_config.json" ]; then
  echo '{"status":"ERROR","error":"missing mcp_config.json"}'
  exit 1
fi
sleep 0.15
echo '{"conversation_id":"conv-seq","status":"SUCCESS","response":"ok","duration_seconds":0.15,"num_turns":1}'
`
	if err := os.WriteFile(stubPath, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}

	cfg := vault.DefaultAntigravityCLIConfig()
	cfg.Enabled = true
	cfg.BinaryPath = stubPath
	cfg.MaxConcurrentRuns = 1

	ws1 := runner.SessionWorkspaceDir("sess-1")
	ws2 := runner.SessionWorkspaceDir("sess-2")

	var curActive atomic.Int32
	var maxObserved atomic.Int32
	var wg sync.WaitGroup
	errs := make(chan error, 2)

	runOne := func(ws string) {
		defer wg.Done()
		res, err := runner.RunHeadless(context.Background(), cfg, AntigravityRunRequest{
			Prompt:       "ping",
			WorkspaceDir: ws,
			OutputJSON:   true,
			MCPURL:       "http://127.0.0.1:19999/api/mcp",
			MCPToken:     "sns_hl_ephemeral_test_token",
			Timeout:      15 * time.Second,
		})
		if err != nil {
			errs <- err
			return
		}
		if res.Response != "ok" {
			errs <- errors.New("unexpected response: " + res.Response)
		}
	}

	// Poll runner.activeRuns concurrently to confirm semaphore never exceeds 1
	stopPoll := make(chan struct{})
	go func() {
		for {
			select {
			case <-stopPoll:
				return
			default:
				runner.mu.Lock()
				a := int32(runner.activeRuns)
				runner.mu.Unlock()
				curActive.Store(a)
				for {
					old := maxObserved.Load()
					if a <= old || maxObserved.CompareAndSwap(old, a) {
						break
					}
				}
				time.Sleep(5 * time.Millisecond)
			}
		}
	}()

	wg.Add(2)
	go runOne(ws1)
	go runOne(ws2)
	wg.Wait()
	close(stopPoll)
	close(errs)

	for err := range errs {
		t.Fatalf("concurrent run failed: %v", err)
	}
	if maxObserved.Load() > 1 {
		t.Fatalf("expected MaxConcurrentRuns=1 strictly enforced, observed %d concurrent runs", maxObserved.Load())
	}

	// Verify ephemeral mcp_config.json tokens were scrubbed immediately after completion
	for _, ws := range []string{ws1, ws2} {
		if _, err := os.Stat(filepath.Join(ws, ".agents", "mcp_config.json")); !os.IsNotExist(err) {
			t.Fatalf("expected ephemeral mcp_config.json scrubbed after run in %s", ws)
		}
	}
}

func TestBuildAgyHeadlessArgsEffortConflictGuard(t *testing.T) {
	hasFlag := func(args []string, flag string) (string, bool) {
		for i := 0; i < len(args); i++ {
			if args[i] == flag && i+1 < len(args) {
				return args[i+1], true
			}
		}
		return "", false
	}

	cases := []struct {
		name       string
		model      string
		effort     vault.AIReasoningEffort
		wantEffort string
		wantHas    bool
	}{
		{"suffixed_xhigh_omits_effort", "gemini-4-neon-xhigh", vault.AIReasoningHigh, "", false},
		{"suffixed_medium_omits_effort", "claude-opus-5-5-medium", vault.AIReasoningMax, "", false},
		{"orchestrator_omits_effort", "gemini-pro-orchestrator-neon", vault.AIReasoningMax, "", false},
		{"default_model_passes_effort", "", vault.AIReasoningHigh, "high", true},
		{"base_model_passes_xhigh", "gemini-4-neon", vault.AIReasoningMax, "xhigh", true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := vault.DefaultAntigravityCLIConfig()
			cfg.Model = tc.model
			cfg.Effort = tc.effort
			args := buildAgyHeadlessArgs(cfg, AntigravityRunRequest{Prompt: "ping"}, 360*time.Second)
			got, ok := hasFlag(args, "--effort")
			if ok != tc.wantHas || got != tc.wantEffort {
				t.Fatalf("model=%q effort=%q: got --effort=(%q, %v), want (%q, %v); args=%v",
					tc.model, tc.effort, got, ok, tc.wantEffort, tc.wantHas, args)
			}
		})
	}
}

func TestParseAgyStreamJSONCallMCPToolUnwrapAndTimeoutUsage(t *testing.T) {
	ndjson := strings.Join([]string{
		`{"event":"init","conversation_id":"conv-timeout","init":{"cwd":"/data/agy_workspace","model":"gemini-4-neon-xhigh"}}`,
		`{"event":"step_update","step_update":{"conversation_id":"conv-timeout","step_index":1,"state":"DONE","step_type":"agent_response","duration_seconds":12.1,"usage":{"input_tokens":5000,"output_tokens":300,"thinking_tokens":280,"cache_read_tokens":1000,"total_tokens":5300}}}`,
		`{"event":"step_update","step_update":{"conversation_id":"conv-timeout","step_index":2,"state":"ACTIVE","step_type":"tool","tool_name":"call_mcp_tool","tool_info":{"name":"call_mcp_tool","parameters":{"ServerName":"serverneedsafe_headless","ToolName":"sftp_read_file","Arguments":{"path":"/etc/fail2ban/jail.local","server_id":"srv-1"}}}}}`,
		`{"event":"step_update","step_update":{"conversation_id":"conv-timeout","step_index":2,"state":"DONE","step_type":"tool","tool_name":"call_mcp_tool","duration_seconds":0.42,"tool_info":{"name":"call_mcp_tool","output":"[sshd]\nenabled = true"}}}`,
		`{"event":"step_update","step_update":{"conversation_id":"conv-timeout","step_index":3,"state":"DONE","step_type":"tool","tool_name":"call_mcp_tool","duration_seconds":0.11,"tool_info":{"name":"call_mcp_tool","parameters":{"ServerName":"serverneedsafe_headless","ToolName":"exec_readonly_ssh","Arguments":{"command":"fail2ban-client status sshd","server_ids":["srv-1"]}},"output":"Status for the jail: sshd"}}}`,
		`{"event":"step_update","step_update":{"conversation_id":"conv-timeout","step_index":4,"state":"ERROR","step_type":"tool","tool_name":"call_mcp_tool","tool_info":{"name":"call_mcp_tool","parameters":{"ServerName":"serverneedsafe_headless","ToolName":"sftp_list_dir","Arguments":{"path":"/etc/missing"}},"error":{"type":"mcp_error","message":"no such file"}}}}`,
		`{"event":"result","result":{"conversation_id":"conv-timeout","status":"ERROR","response":"","error":"print timeout after 3m0s with the turn still in progress; the response is partial","finished_reason":"print_timeout","usage":{"input_tokens":0,"output_tokens":0,"thinking_tokens":0,"cache_read_tokens":0,"total_tokens":0}}}`,
	}, "\n")

	var starts []vault.AIToolCallRecord
	var results []vault.AIToolCallRecord

	res, err := parseAgyStreamJSON(strings.NewReader(ndjson), AntigravityRunRequest{
		OnToolStart:  func(rec vault.AIToolCallRecord) { starts = append(starts, rec) },
		OnToolResult: func(rec vault.AIToolCallRecord) { results = append(results, rec) },
	})
	if err == nil {
		t.Fatalf("expected timeout error from result envelope")
	}
	if res.FinishedReason != "print_timeout" {
		t.Fatalf("expected finished_reason=print_timeout, got %q", res.FinishedReason)
	}
	if len(res.ToolCalls) != 3 {
		t.Fatalf("expected 3 tool calls, got %d: %+v", len(res.ToolCalls), res.ToolCalls)
	}
	if res.ToolCalls[0].Name != "sftp_read_file" || !strings.Contains(res.ToolCalls[0].Arguments, "/etc/fail2ban/jail.local") || res.ToolCalls[0].Summary != "读取远程文件 /etc/fail2ban/jail.local" {
		t.Fatalf("expected unwrapped sftp_read_file preserved across DONE without params, got %+v", res.ToolCalls[0])
	}
	if res.ToolCalls[1].Name != "exec_readonly_ssh" || res.ToolCalls[1].Status != "completed" {
		t.Fatalf("expected DONE-only unwrapped exec_readonly_ssh, got %+v", res.ToolCalls[1])
	}
	if res.ToolCalls[2].Name != "sftp_list_dir" || res.ToolCalls[2].Status != "error" {
		t.Fatalf("expected ERROR step marked error, got %+v", res.ToolCalls[2])
	}
	if len(starts) != 1 || len(results) != 3 {
		t.Fatalf("unexpected callback counts: starts=%d results=%d", len(starts), len(results))
	}
	if res.Usage == nil || res.Usage.TotalTokens != 5300 || res.Usage.ReasoningTokens != 280 {
		t.Fatalf("expected per-step usage fallback preserved on timeout zero-usage result, got %+v", res.Usage)
	}
}

func TestClassifyRunErrorTimeoutAndModelConflict(t *testing.T) {
	runner := NewAntigravityRunner(t.TempDir())

	errTimeout := runner.classifyRunError("print timeout after 3m0s with the turn still in progress", "", nil)
	var hlErr *AntigravityHeadlessError
	if !errors.As(errTimeout, &hlErr) || !hlErr.TimedOut {
		t.Fatalf("expected TimedOut AntigravityHeadlessError, got %#v", errTimeout)
	}

	errConflict := runner.classifyRunError("", `error: invalid model selection (--model "gemini-4-neon-xhigh" --effort "high"): --model gemini-4-neon-xhigh conflicts with --effort=high`, nil)
	if !errors.As(errConflict, &hlErr) || !strings.Contains(hlErr.Message, "--effort") {
		t.Fatalf("expected actionable --effort conflict hint, got %#v", errConflict)
	}
}

func TestClassifyCommandFail2banAndFirewallReadOnly(t *testing.T) {
	readOnlyCmds := []string{
		"fail2ban-client status",
		"fail2ban-client status && fail2ban-client status sshd",
		"fail2ban-client get sshd bantime",
		"fail2ban-client banned",
		"nft list ruleset",
		"ipset list ssh-failban",
	}
	for _, cmd := range readOnlyCmds {
		cls, why := ClassifyCommand(cmd)
		if cls != RiskReadOnly {
			t.Fatalf("expected %q to be RiskReadOnly, got %s (%s)", cmd, cls, why)
		}
	}

	mutatingCmds := []string{
		"fail2ban-client set sshd banip 1.2.3.4",
		"fail2ban-client reload",
		"fail2ban-client unban --all",
		"nft flush ruleset",
		"ipset del ssh-failban 1.2.3.4",
	}
	for _, cmd := range mutatingCmds {
		cls, _ := ClassifyCommand(cmd)
		if cls != RiskMutating {
			t.Fatalf("expected %q to be RiskMutating, got %s", cmd, cls)
		}
	}
}

func TestBuildAntigravityPatrolPromptAndPartialEvidence(t *testing.T) {
	rec := &vault.PatrolRecord{
		ID:            "patrol-rec-1234",
		Status:        "warning",
		TotalServers:  3,
		HealthyCount:  2,
		WarningCount:  1,
		CriticalCount: 0,
		Findings: []vault.PatrolFinding{
			{ServerID: "srv-ok-1", ServerName: "web-ok-1", Host: "10.0.0.1:22", Reachable: true, Severity: "healthy"},
			{ServerID: "srv-ok-2", ServerName: "web-ok-2", Host: "10.0.0.2:22", Reachable: true, Severity: "healthy"},
			{
				ServerID:       "srv-warn-1",
				ServerName:     "edge-ssh",
				Host:           "10.0.0.9:22",
				Reachable:      true,
				Severity:       "warning",
				SSHFailCount1h: 21,
				Anomalies:      []string{"近 1 小时检测到 21 次 SSH 失败认证尝试"},
			},
		},
	}

	prompt := buildAntigravityPatrolPrompt(rec)
	if !strings.Contains(prompt, "巡检记录 ID: patrol-rec-1234") {
		t.Fatalf("expected patrol record ID marker in prompt, got:\n%s", prompt)
	}
	if !strings.Contains(prompt, "无需**调用 claim_patrol") {
		t.Fatalf("expected explicit instruction not to call claim_patrol, got:\n%s", prompt)
	}
	if !strings.Contains(prompt, "srv-warn-1") || !strings.Contains(prompt, "其余健康主机（2 台") {
		t.Fatalf("expected anomalous focus and healthy summary, got:\n%s", prompt)
	}

	// Verify skill markdown also omits stale claim_patrol directive
	skill := buildHeadlessSkillMarkdown()
	if !strings.Contains(skill, "无需调用 `claim_patrol`") {
		t.Fatalf("expected updated headless skill markdown, got:\n%s", skill)
	}

	// Verify per-record workspace isolation & cleanup
	runner := NewAntigravityRunner(t.TempDir())
	wsA := runner.PatrolWorkspaceDir("rec-alpha")
	wsB := runner.PatrolWorkspaceDir("rec-beta")
	if wsA == wsB {
		t.Fatalf("expected distinct patrol workspaces, both were %s", wsA)
	}
	if err := os.MkdirAll(wsA, 0o700); err != nil {
		t.Fatal(err)
	}
	runner.CleanupPatrolWorkspace("rec-alpha")
	if _, err := os.Stat(wsA); !os.IsNotExist(err) {
		t.Fatalf("expected patrol workspace cleaned up, stat err=%v", err)
	}

	// Verify partial forensic evidence extraction redacts & caps cleanly
	partial := extractPartialPatrolEvidence(&AntigravityRunResult{
		ToolCalls: []vault.AIToolCallRecord{
			{Name: "exec_readonly_ssh", Summary: "远程 SSH: journalctl -u ssh -n 30", Status: "completed", Output: "Failed password for root from 203.0.113.50"},
			{Name: "exec_readonly_ssh", Summary: "远程 SSH: ss -tulnp", Status: "interrupted", Output: ""},
		},
		Response: "初步确认存在来自 203.0.113.50 的 SSH 暴力破解",
	})
	if len(partial) != 3 {
		t.Fatalf("expected 3 partial evidence lines, got %d: %+v", len(partial), partial)
	}
	if !strings.Contains(partial[0], "203.0.113.50") || !strings.Contains(partial[1], "中断时执行中") {
		t.Fatalf("unexpected partial evidence formatting: %+v", partial)
	}
}
