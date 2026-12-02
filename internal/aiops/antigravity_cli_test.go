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
