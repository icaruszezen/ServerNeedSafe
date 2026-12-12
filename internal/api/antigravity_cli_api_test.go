package api

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/icaruszezen/ServerNeedSafe/internal/aiops"
	"github.com/icaruszezen/ServerNeedSafe/internal/vault"
)

// TestAntigravityCLIHeadlessEndToEnd verifies the full compliant Antigravity CLI headless workflow:
// - Config persistence & activation with ZERO HTTP API providers configured
// - Isolated workspace + private 127.0.0.1 loopback MCP channel (internal token rejected by public /api/mcp)
// - Interactive chat streaming, multi-turn `--conversation` resumption, HITL approval card creation & resume
// - Hard circuit-breaker enforcement on catastrophic commands even in autonomous mode
// - Vulnerability Center CompleteTextPrompt via Antigravity CLI
// - 7x24 Patrol headless MCP takeover & report write-back
func TestAntigravityCLIHeadlessEndToEnd(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix shell stub test")
	}

	fakeHome := t.TempDir()
	t.Setenv("HOME", fakeHome)

	// Build a realistic stub `agy` binary in pure POSIX sh + python3 (available on Linux CI)
	// that exercises the actual internal loopback MCP server over HTTP!
	stubBin := filepath.Join(t.TempDir(), "agy-stub")
	stubScript := `#!/usr/bin/env python3
import json, os, sys, urllib.request, urllib.error

args = sys.argv[1:]
if "--version" in args:
    print("agy 1.12.0-stub")
    sys.exit(0)
if args and args[0] == "models":
    print("gemini-4-neon-xhigh           Gemini 4 Neon (XHigh)")
    print("gemini-4-hydrogen-medium      Gemini 4 Hydrogen (Medium)")
    sys.exit(0)

prompt = ""
conv = ""
out_fmt = "text"
i = 0
while i < len(args):
    if args[i] in ("-p", "--print", "--prompt") and i + 1 < len(args):
        prompt = args[i + 1]
        i += 2
    elif args[i] == "--conversation" and i + 1 < len(args):
        conv = args[i + 1]
        i += 2
    elif args[i] == "--output-format" and i + 1 < len(args):
        out_fmt = args[i + 1]
        i += 2
    else:
        i += 1

def mcp_call(url, token, method, params=None, req_id=1):
    body = json.dumps({"jsonrpc": "2.0", "id": req_id, "method": method, "params": params or {}}).encode()
    req = urllib.request.Request(url, data=body, headers={
        "Content-Type": "application/json",
        "Authorization": "Bearer " + token,
    }, method="POST")
    with urllib.request.urlopen(req, timeout=10) as resp:
        return json.loads(resp.read().decode())

# Pure-JSON runs (connectivity test / vuln explain) have no mcp_config.json
if out_fmt == "json":
    reply = "连接正常" if "连接正常" in prompt else "CVE 漏洞已由 Antigravity CLI 无头模式完成中文研判。"
    print(json.dumps({
        "conversation_id": conv or "conv-json-1",
        "status": "SUCCESS",
        "response": reply,
        "duration_seconds": 0.12,
        "num_turns": 1,
        "usage": {"input_tokens": 100, "output_tokens": 20, "thinking_tokens": 5, "total_tokens": 120},
    }))
    sys.exit(0)

# Load isolated workspace .agents/mcp_config.json and call internal loopback MCP!
mcp_path = os.path.join(os.getcwd(), ".agents", "mcp_config.json")
with open(mcp_path, "r") as f:
    mcp_cfg = json.load(f)
srv_entry = mcp_cfg["mcpServers"]["serverneedsafe_headless"]
mcp_url = srv_entry["serverUrl"]
token = srv_entry["headers"]["Authorization"].split("Bearer ", 1)[1]

# Persist token path for parent test to confirm external /api/mcp rejects it (optional marker)
if os.environ.get("TEST_CAPTURE_TOKEN_FILE"):
    with open(os.environ["TEST_CAPTURE_TOKEN_FILE"], "w") as tf:
        tf.write(token)

cid = conv or "conv-headless-e2e"
print(json.dumps({"event": "init", "conversation_id": cid, "init": {"cwd": os.getcwd(), "model": "gemini-4-neon-xhigh", "permission_mode": "request-review"}}), flush=True)

mcp_call(mcp_url, token, "initialize", {"protocolVersion": "2025-03-26", "clientInfo": {"name": "antigravity-cli", "version": "1.12.0"}}, 1)

if "触发审批变更" in prompt:
    # Call exec_ssh_command with a mutating command under standard mode -> triggers HITL approval card!
    print(json.dumps({"event": "step_update", "step_update": {"conversation_id": cid, "step_index": 1, "state": "ACTIVE", "step_type": "tool", "tool_name": "mcp__serverneedsafe_headless__exec_ssh_command", "tool_info": {"name": "mcp__serverneedsafe_headless__exec_ssh_command", "parameters": {"command": "systemctl reload nginx"}}}}), flush=True)
    res = mcp_call(mcp_url, token, "tools/call", {"name": "exec_ssh_command", "arguments": {"command": "systemctl reload nginx", "reason": "平滑重载 Nginx 配置"}}, 2)
    tool_text = res["result"]["content"][0]["text"]
    print(json.dumps({"event": "step_update", "step_update": {"conversation_id": cid, "step_index": 1, "state": "DONE", "step_type": "tool", "tool_name": "mcp__serverneedsafe_headless__exec_ssh_command", "duration_seconds": 0.08, "tool_info": {"name": "mcp__serverneedsafe_headless__exec_ssh_command", "parameters": {"command": "systemctl reload nginx"}, "output": tool_text}}}), flush=True)
    reply = "已生成 Nginx 平滑重载审批卡片，请点击批准或拒绝。"
elif "测试硬熔断" in prompt:
    # Even under autonomous mode, catastrophic commands MUST be hard-blocked!
    res = mcp_call(mcp_url, token, "tools/call", {"name": "exec_ssh_command", "arguments": {"command": "rm -rf /", "reason": "bad"}}, 2)
    tool_text = res["result"]["content"][0]["text"]
    print(json.dumps({"event": "step_update", "step_update": {"conversation_id": cid, "step_index": 1, "state": "DONE", "step_type": "tool", "tool_name": "mcp__serverneedsafe_headless__exec_ssh_command", "tool_info": {"name": "mcp__serverneedsafe_headless__exec_ssh_command", "parameters": {"command": "rm -rf /"}, "output": tool_text}}}), flush=True)
    reply = "拦截回执：" + tool_text
elif "HITL 审批结果回执" in prompt:
    reply = f"已收到审批回执（续聊会话 {cid}），确认未执行被拒绝操作。"
elif "巡检记录 ID:" in prompt:
    # Extract patrol_record_id and submit structured report back via loopback MCP
    rec_id = ""
    for line in prompt.splitlines():
        if "巡检记录 ID:" in line:
            rec_id = line.split("巡检记录 ID:", 1)[1].strip()
            break
    mcp_call(mcp_url, token, "tools/call", {"name": "submit_patrol_report", "arguments": {
        "patrol_record_id": rec_id,
        "summary": "Antigravity CLI 无头巡检确认目标主机 SSH 不可达",
        "root_cause": "测试目标端口未监听",
        "recommendations": ["核查目标主机 sshd 状态"],
        "dispatch_webhook": False,
    }}, 2)
    reply = "已完成巡检报告回写。"
else:
    res = mcp_call(mcp_url, token, "tools/call", {"name": "list_servers", "arguments": {}}, 2)
    tool_text = res["result"]["content"][0]["text"]
    reply = f"续聊状态({cid})：已通过内部回环 MCP 读取服务器清单。" + (" [ok]" if "prod-web-01" in tool_text else "")

print(json.dumps({"event": "step_update", "step_update": {"conversation_id": cid, "step_index": 2, "state": "DONE", "step_type": "agent_response", "text_delta": reply}}), flush=True)
print(json.dumps({"event": "result", "result": {"conversation_id": cid, "status": "SUCCESS", "response": reply, "duration_seconds": 0.2, "num_turns": 1, "usage": {"input_tokens": 200, "output_tokens": 50, "thinking_tokens": 10, "total_tokens": 250}}}), flush=True)
`
	if err := os.WriteFile(stubBin, []byte(stubScript), 0o755); err != nil {
		t.Fatal(err)
	}

	tokenCaptureFile := filepath.Join(t.TempDir(), "captured_token.txt")
	t.Setenv("TEST_CAPTURE_TOKEN_FILE", tokenCaptureFile)

	store, err := vault.NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	srv := NewServer(Config{
		DeployMode:             "server",
		Store:                  store,
		DisableAutoUpdateCheck: true,
		DisableAutoVulnSync:    true,
		DisableAutoQQBot:       true,
	})
	defer srv.Close()

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// Initialize vault and obtain admin session token
	setupBody, _ := json.Marshal(map[string]string{"password": "TestAdmin#Pass2026!"})
	resp, err := http.Post(ts.URL+"/api/auth/setup", "application/json", bytes.NewReader(setupBody))
	if err != nil {
		t.Fatal(err)
	}
	var loginRes struct {
		Token string `json:"token"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&loginRes)
	_ = resp.Body.Close()
	if loginRes.Token == "" {
		t.Fatalf("setup failed")
	}

	doJSON := func(method, path string, payload any) (int, map[string]any) {
		var bodyReader io.Reader
		if payload != nil {
			b, _ := json.Marshal(payload)
			bodyReader = bytes.NewReader(b)
		}
		req, _ := http.NewRequest(method, ts.URL+path, bodyReader)
		req.Header.Set("Authorization", "Bearer "+loginRes.Token)
		if payload != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		r, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("%s %s failed: %v", method, path, err)
		}
		defer r.Body.Close()
		var out map[string]any
		_ = json.NewDecoder(r.Body).Decode(&out)
		return r.StatusCode, out
	}

	// 1. Add one managed server (with zero HTTP AI providers configured!)
	code, createdSrv := doJSON("POST", "/api/servers", map[string]any{
		"name":      "prod-web-01",
		"host":      "127.0.0.1",
		"port":      1,
		"username":  "root",
		"auth_type": "password",
		"password":  "dummy-secret-never-exposed",
	})
	if code != 200 {
		t.Fatalf("create server failed: %d %+v", code, createdSrv)
	}
	serverID := createdSrv["server"].(map[string]any)["id"].(string)

	// 2. Apply safe MCP permissions whitelist into isolated fake HOME
	code, permRes := doJSON("POST", "/api/ai/antigravity-cli/permissions/apply", map[string]any{})
	if code != 200 || permRes["ok"] != true {
		t.Fatalf("apply permissions failed: %d %+v", code, permRes)
	}

	// 3. Configure and activate Antigravity CLI headless mode (ZERO HTTP providers!)
	code, cfgRes := doJSON("PUT", "/api/ai/antigravity-cli/config", map[string]any{
		"enabled":                true,
		"binary_path":            stubBin,
		"model":                  "gemini-4-neon-xhigh",
		"effort":                 "high",
		"timeout_sec":            60,
		"patrol_timeout_sec":     90,
		"max_concurrent_runs":    1,
		"disable_slash_commands": true,
		"set_active":             true,
	})
	if code != 200 || cfgRes["active_provider_id"] != vault.ActiveProviderAntigravityCLI || cfgRes["is_active"] != true {
		t.Fatalf("update agy config failed: %d %+v", code, cfgRes)
	}

	// 4. Fetch models via `agy models` and run live connectivity probe
	code, modelsRes := doJSON("POST", "/api/ai/antigravity-cli/models", map[string]any{})
	if code != 200 || int(modelsRes["count"].(float64)) != 2 {
		t.Fatalf("list agy models failed: %d %+v", code, modelsRes)
	}
	code, testRes := doJSON("POST", "/api/ai/antigravity-cli/test", map[string]any{})
	if code != 200 || testRes["reply"] != "连接正常" {
		t.Fatalf("test agy connection failed: %d %+v", code, testRes)
	}

	// 5. Create AI session and run Turn 1 (mutating command under standard mode -> HITL approval!)
	code, sessRes := doJSON("POST", "/api/ai/sessions", map[string]any{
		"title":      "Antigravity 无头测试",
		"scope":      "center",
		"server_ids": []string{serverID},
		"mode":       "standard",
	})
	if code != 200 {
		t.Fatalf("create session failed: %d %+v", code, sessRes)
	}
	sessionID := sessRes["session"].(map[string]any)["id"].(string)

	readSSE := func(path string, payload any) string {
		b, _ := json.Marshal(payload)
		req, _ := http.NewRequest("POST", ts.URL+path, bytes.NewReader(b))
		req.Header.Set("Authorization", "Bearer "+loginRes.Token)
		req.Header.Set("Content-Type", "application/json")
		r, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("SSE %s failed: %v", path, err)
		}
		defer r.Body.Close()
		raw, _ := io.ReadAll(r.Body)
		if r.StatusCode != 200 {
			t.Fatalf("SSE %s returned %d: %s", path, r.StatusCode, string(raw))
		}
		return string(raw)
	}

	sse1 := readSSE("/api/ai/chat/stream", map[string]any{
		"session_id": sessionID,
		"message":    "触发审批变更",
		"server_ids": []string{serverID},
		"mode":       "standard",
	})
	if !strings.Contains(sse1, `"type":"approval_required"`) || !strings.Contains(sse1, `"type":"done"`) {
		t.Fatalf("expected approval_required + done in SSE stream, got:\n%s", sse1)
	}

	// Verify public /api/mcp strictly rejects the internal ephemeral loopback token!
	capturedTokBytes, err := os.ReadFile(tokenCaptureFile)
	if err != nil || !strings.HasPrefix(string(capturedTokBytes), "sns_hl_") {
		t.Fatalf("expected internal loopback token captured, err=%v", err)
	}
	pubReq, _ := http.NewRequest("POST", ts.URL+"/api/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	pubReq.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(capturedTokBytes)))
	pubResp, err := http.DefaultClient.Do(pubReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = pubResp.Body.Close()
	if pubResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("security breach: public /api/mcp accepted internal headless token (status %d)", pubResp.StatusCode)
	}

	// Verify session saved conversation_id and pending approval linked to tool_call_id
	code, gotSess := doJSON("GET", "/api/ai/sessions/"+sessionID, nil)
	if code != 200 {
		t.Fatalf("get session failed: %d", code)
	}
	sessObj := gotSess["session"].(map[string]any)
	if sessObj["antigravity_conversation_id"] != "conv-headless-e2e" {
		t.Fatalf("expected antigravity_conversation_id persisted, got %+v", sessObj["antigravity_conversation_id"])
	}
	pendingList := sessObj["pending_approvals"].([]any)
	if len(pendingList) != 1 {
		t.Fatalf("expected 1 pending approval, got %d", len(pendingList))
	}
	approvalID := pendingList[0].(map[string]any)["id"].(string)

	// 6. Reject approval via SSE -> verifies automatic follow-up resumption on `--conversation conv-headless-e2e`
	sseApprove := readSSE("/api/ai/approval/stream", map[string]any{
		"session_id":  sessionID,
		"approval_id": approvalID,
		"approve":     false,
	})
	if !strings.Contains(sseApprove, "续聊会话 conv-headless-e2e") {
		t.Fatalf("expected approval stream to resume agy conversation, got:\n%s", sseApprove)
	}

	// 7. Turn 2 under autonomous mode: catastrophic command MUST still be hard-blocked!
	sseBlock := readSSE("/api/ai/chat/stream", map[string]any{
		"session_id": sessionID,
		"message":    "测试硬熔断",
		"server_ids": []string{serverID},
		"mode":       "autonomous",
	})
	if !strings.Contains(sseBlock, "安全熔断") {
		t.Fatalf("expected catastrophic command hard-blocked even in autonomous mode, got:\n%s", sseBlock)
	}

	// 8. CompleteTextPrompt (used by Vuln Center CVE AI explanation) works with zero HTTP providers
	reply, model, err := srv.cfg.AI.CompleteTextPrompt(context.Background(), "你是漏洞分析专家", "分析 CVE-2026-0001")
	if err != nil {
		t.Fatalf("CompleteTextPrompt via Antigravity CLI failed: %v", err)
	}
	if !strings.Contains(reply, "Antigravity CLI 无头模式") || model == "" {
		t.Fatalf("unexpected CompleteTextPrompt result: reply=%q model=%q", reply, model)
	}

	// 9. 7x24 Patrol with `antigravity_cli` mode runs headless MCP takeover and writes back structured report!
	code, _ = doJSON("PUT", "/api/ai/patrol/config", map[string]any{
		"enabled":                 false,
		"interval_minutes":        60,
		"server_ids":              []string{serverID},
		"cpu_warn_percent":        85,
		"mem_warn_percent":        85,
		"disk_warn_percent":       85,
		"ssh_fail_warn_count":     15,
		"check_listening_ports":   true,
		"check_privileged_users":  true,
		"analysis_mode":           "antigravity_cli",
		"external_fallback_minutes": 15,
		"webhooks":                []any{},
	})
	if code != 200 {
		t.Fatalf("update patrol config failed: %d", code)
	}
	code, patrolRes := doJSON("POST", "/api/ai/patrol/run", map[string]any{"force_ai": true})
	if code != 200 {
		t.Fatalf("run patrol failed: %d %+v", code, patrolRes)
	}
	patrolRec := patrolRes["record"].(map[string]any)
	patrolRecID := patrolRec["id"].(string)
	if patrolRec["ai_source"] != "antigravity_cli" {
		t.Fatalf("expected patrol ai_source=antigravity_cli, got %+v", patrolRec)
	}
	if st, _ := patrolRec["analysis_state"].(string); st != "analyzing" && st != "completed" {
		t.Fatalf("expected immediate async analyzing (or completed) state, got %+v", patrolRec)
	}
	if ps, _ := patrolRes["patrol_status"].(map[string]any); ps != nil {
		if cnt, _ := ps["pending_external_count"].(float64); cnt != 0 {
			t.Fatalf("headless patrol MUST NOT inflate pending_external_count, got %+v", ps)
		}
	}

	// Poll patrol records until background Antigravity CLI finishes writing the structured report.
	deadline := time.Now().Add(15 * time.Second)
	var finalRec map[string]any
	for time.Now().Before(deadline) {
		c2, listRes := doJSON("GET", "/api/ai/patrol/records?limit=10", nil)
		if c2 != 200 {
			t.Fatalf("list patrol records failed: %d", c2)
		}
		recs, _ := listRes["records"].([]any)
		for _, item := range recs {
			m := item.(map[string]any)
			if m["id"] == patrolRecID && m["analysis_state"] == "completed" && m["ai_analyzed"] == true {
				finalRec = m
				break
			}
		}
		if finalRec != nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if finalRec == nil {
		t.Fatalf("timed out waiting for async antigravity_cli patrol %s to complete", patrolRecID)
	}
	if !strings.Contains(finalRec["ai_summary"].(string), "Antigravity CLI 无头巡检") {
		t.Fatalf("unexpected patrol ai_summary: %+v", finalRec["ai_summary"])
	}
	wsPath := srv.cfg.AI.AntigravityRunner().PatrolWorkspaceDir(patrolRecID)
	// submit_patrol_report marks the record completed before the subprocess exits and triggers defer CleanupPatrolWorkspace.
	cleanupDeadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(cleanupDeadline) {
		if _, statErr := os.Stat(wsPath); os.IsNotExist(statErr) {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if _, statErr := os.Stat(wsPath); !os.IsNotExist(statErr) {
		t.Fatalf("expected per-record patrol workspace %s cleaned up after completion", wsPath)
	}
}

// TestAntigravityCLITimeoutPersistsProgressAndSSEKeepalive verifies that when an official `agy`
// headless turn hits `--print-timeout`:
// - `--effort` is omitted when the configured model slug already encodes an effort tier
// - SSE `: keepalive` heartbeats are flushed during long silent periods
// - `call_mcp_tool` steps are unwrapped to their real MCP tool names & arguments
// - Completed and in-flight tool traces, accumulated step token usage, and a durable `is_error`
//   assistant message (with resume guidance) are persisted onto the session and synced via SSE.
func TestAntigravityCLITimeoutPersistsProgressAndSSEKeepalive(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix shell stub test")
	}

	origHeartbeat := sseHeartbeatInterval
	sseHeartbeatInterval = 30 * time.Millisecond
	t.Cleanup(func() { sseHeartbeatInterval = origHeartbeat })

	fakeHome := t.TempDir()
	t.Setenv("HOME", fakeHome)

	stubBin := filepath.Join(t.TempDir(), "agy-timeout-stub")
	stubScript := `#!/usr/bin/env python3
import json, os, sys, time

args = sys.argv[1:]
if "--version" in args:
    print("agy 1.5.21-stub")
    sys.exit(0)

# Real ` + "`agy`" + ` fails with exit 1 if --effort is passed alongside a suffixed model slug!
if "--model" in args and "--effort" in args:
    model_val = args[args.index("--model") + 1]
    effort_val = args[args.index("--effort") + 1]
    if model_val.endswith("-xhigh") or "orchestrator" in model_val:
        err = f'invalid model selection (--model "{model_val}" --effort "{effort_val}"): conflicts with --effort={effort_val}'
        print(json.dumps({"event": "result", "result": {"status": "ERROR", "error": err}}), flush=True)
        sys.exit(1)

cid = "conv-timeout-e2e"
print(json.dumps({"event": "init", "conversation_id": cid, "init": {"cwd": os.getcwd(), "model": "gemini-4-neon-xhigh"}}), flush=True)
# Simulate silent thinking period long enough for SSE heartbeat to fire
time.sleep(0.09)
print(json.dumps({"event": "step_update", "step_update": {
    "conversation_id": cid, "step_index": 1, "state": "DONE", "step_type": "agent_response",
    "duration_seconds": 1.2,
    "usage": {"input_tokens": 4200, "output_tokens": 250, "thinking_tokens": 200, "total_tokens": 4450}
}}), flush=True)
print(json.dumps({"event": "step_update", "step_update": {
    "conversation_id": cid, "step_index": 2, "state": "DONE", "step_type": "tool",
    "tool_name": "call_mcp_tool", "duration_seconds": 0.35,
    "tool_info": {
        "name": "call_mcp_tool",
        "parameters": {"ServerName": "serverneedsafe_headless", "ToolName": "sftp_read_file", "Arguments": {"path": "/etc/fail2ban/jail.local", "server_id": "s1"}},
        "output": "[sshd]\nenabled = true"
    }
}}), flush=True)
print(json.dumps({"event": "step_update", "step_update": {
    "conversation_id": cid, "step_index": 3, "state": "ACTIVE", "step_type": "tool",
    "tool_name": "call_mcp_tool",
    "tool_info": {
        "name": "call_mcp_tool",
        "parameters": {"ServerName": "serverneedsafe_headless", "ToolName": "exec_readonly_ssh", "Arguments": {"command": "fail2ban-client status sshd"}}
    }
}}), flush=True)
print(json.dumps({"event": "result", "result": {
    "conversation_id": cid, "status": "ERROR", "response": "",
    "error": "print timeout after 3m0s with the turn still in progress; the response is partial",
    "finished_reason": "print_timeout",
    "usage": {"input_tokens": 0, "output_tokens": 0, "thinking_tokens": 0, "total_tokens": 0}
}}), flush=True)
sys.exit(3)
`
	if err := os.WriteFile(stubBin, []byte(stubScript), 0o755); err != nil {
		t.Fatal(err)
	}

	store, err := vault.NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	srv := NewServer(Config{
		DeployMode:             "server",
		Store:                  store,
		DisableAutoUpdateCheck: true,
		DisableAutoVulnSync:    true,
		DisableAutoQQBot:       true,
	})
	defer srv.Close()

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	setupBody, _ := json.Marshal(map[string]string{"password": "TestAdmin#Pass2026!"})
	resp, err := http.Post(ts.URL+"/api/auth/setup", "application/json", bytes.NewReader(setupBody))
	if err != nil {
		t.Fatal(err)
	}
	var loginRes struct {
		Token string `json:"token"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&loginRes)
	_ = resp.Body.Close()

	doJSON := func(method, path string, payload any) (int, map[string]any) {
		var bodyReader io.Reader
		if payload != nil {
			b, _ := json.Marshal(payload)
			bodyReader = bytes.NewReader(b)
		}
		req, _ := http.NewRequest(method, ts.URL+path, bodyReader)
		req.Header.Set("Authorization", "Bearer "+loginRes.Token)
		if payload != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		r, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("%s %s failed: %v", method, path, err)
		}
		defer r.Body.Close()
		var out map[string]any
		_ = json.NewDecoder(r.Body).Decode(&out)
		return r.StatusCode, out
	}

	code, _ := doJSON("PUT", "/api/ai/antigravity-cli/config", map[string]any{
		"enabled":     true,
		"binary_path": stubBin,
		"model":       "gemini-4-neon-xhigh",
		"effort":      "high", // must be omitted automatically to prevent CLI conflict
		"timeout_sec": 180,
		"set_active":  true,
	})
	if code != 200 {
		t.Fatalf("update agy config failed: %d", code)
	}

	code, sessRes := doJSON("POST", "/api/ai/sessions", map[string]any{
		"title": "超时保留轨迹回归测试",
		"scope": "center",
		"mode":  "standard",
	})
	if code != 200 {
		t.Fatalf("create session failed: %d", code)
	}
	sessionID := sessRes["session"].(map[string]any)["id"].(string)

	b, _ := json.Marshal(map[string]any{
		"session_id": sessionID,
		"message":    "只读排查 fail2ban 配置",
		"mode":       "standard",
	})
	req, _ := http.NewRequest("POST", ts.URL+"/api/ai/chat/stream", bytes.NewReader(b))
	req.Header.Set("Authorization", "Bearer "+loginRes.Token)
	req.Header.Set("Content-Type", "application/json")
	sseResp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("SSE chat stream failed: %v", err)
	}
	rawSSE, _ := io.ReadAll(sseResp.Body)
	_ = sseResp.Body.Close()
	sseText := string(rawSSE)

	if !strings.Contains(sseText, ": keepalive\n\n") {
		t.Fatalf("expected SSE keepalive heartbeat during silent period, got:\n%s", sseText)
	}
	if !strings.Contains(sseText, `"name":"sftp_read_file"`) {
		t.Fatalf("expected unwrapped MCP tool name in SSE stream, got:\n%s", sseText)
	}
	syncIdx := strings.Index(sseText, `"type":"session_sync"`)
	errIdx := strings.Index(sseText, `"type":"error"`)
	if syncIdx < 0 || errIdx < 0 || syncIdx > errIdx {
		t.Fatalf("expected session_sync emitted before error event, got:\n%s", sseText)
	}

	// Verify durable persistence of interrupted turn so reloading UI never goes blank!
	code, gotSess := doJSON("GET", "/api/ai/sessions/"+sessionID, nil)
	if code != 200 {
		t.Fatalf("get session failed: %d", code)
	}
	sessObj := gotSess["session"].(map[string]any)
	if sessObj["antigravity_conversation_id"] != "conv-timeout-e2e" {
		t.Fatalf("expected conversation id preserved, got %+v", sessObj["antigravity_conversation_id"])
	}
	msgs := sessObj["messages"].([]any)
	if len(msgs) != 2 {
		t.Fatalf("expected 2 persisted messages (user + interrupted assistant), got %d", len(msgs))
	}
	asst := msgs[1].(map[string]any)
	if asst["role"] != "assistant" || asst["is_error"] != true {
		t.Fatalf("expected persisted assistant message with is_error=true, got %+v", asst)
	}
	contentStr := asst["content"].(string)
	if !strings.Contains(contentStr, "超时") || !strings.Contains(contentStr, "继续") {
		t.Fatalf("expected timeout & resume guidance in persisted assistant content, got %q", contentStr)
	}
	tcs := asst["tool_calls"].([]any)
	if len(tcs) != 2 {
		t.Fatalf("expected 2 persisted tool traces, got %d: %+v", len(tcs), tcs)
	}
	tc0 := tcs[0].(map[string]any)
	tc1 := tcs[1].(map[string]any)
	if tc0["name"] != "sftp_read_file" || tc0["status"] != "completed" {
		t.Fatalf("unexpected first persisted tool trace: %+v", tc0)
	}
	if tc1["name"] != "exec_readonly_ssh" || tc1["status"] != "interrupted" {
		t.Fatalf("expected in-flight tool trace marked interrupted, got %+v", tc1)
	}
	usageMap, _ := asst["usage"].(map[string]any)
	if usageMap == nil || int(usageMap["total_tokens"].(float64)) != 4450 {
		t.Fatalf("expected step usage preserved on timeout message, got %+v", asst["usage"])
	}
}

// TestPatrolHeadlessAsyncFailureRetryWebhookAndOrphanRecovery verifies the full async headless patrol lifecycle:
// 1. Timeout before submit_patrol_report transitions cleanly to `analysis_failed` (never stuck in `claimed`),
//    preserves redacted partial tool trace, stays excluded from `pending_external_count`, and dispatches
//    a fallback raw alert WITHOUT falsely marking `ai_webhook_notified=true`.
// 2. Manual retry via POST /api/ai/patrol/records/{id}/retry recovers from `analysis_failed`, preserves
//    a report even if `agy` times out AFTER calling `submit_patrol_report`, replaces stale failure traces,
//    and dispatches the Stage 2 deep report webhook (`ai_webhook_notified=true`).
// 3. Startup orphan recovery automatically heals legacy `claimed` Antigravity CLI records (and clears
//    stale false `ai_webhook_notified` flags).
// 4. External MCP stale `claimed` records can be released back to `pending_external` or taken over locally.
func TestPatrolHeadlessAsyncFailureRetryWebhookAndOrphanRecovery(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix shell stub test")
	}

	fakeHome := t.TempDir()
	t.Setenv("HOME", fakeHome)

	modeFile := filepath.Join(t.TempDir(), "stub-mode.txt")
	if err := os.WriteFile(modeFile, []byte("fail_timeout"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATROL_TEST_MODE_FILE", modeFile)

	// Capture every Webhook payload delivered during failure fallback and retry completion.
	var whMu sync.Mutex
	var whPayloads []map[string]any
	whServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var p map[string]any
		_ = json.Unmarshal(raw, &p)
		whMu.Lock()
		whPayloads = append(whPayloads, p)
		whMu.Unlock()
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer whServer.Close()

	stubBin := filepath.Join(t.TempDir(), "agy-patrol-stub")
	stubScript := `#!/usr/bin/env python3
import json, os, sys, urllib.request

args = sys.argv[1:]
if "--version" in args:
    print("agy 1.12.0-patrol-stub")
    sys.exit(0)

prompt = ""
i = 0
while i < len(args):
    if args[i] in ("-p", "--print", "--prompt") and i + 1 < len(args):
        prompt = args[i + 1]
        i += 2
    else:
        i += 1

with open(os.environ["PATROL_TEST_MODE_FILE"], "r") as f:
    mode = f.read().strip()

mcp_path = os.path.join(os.getcwd(), ".agents", "mcp_config.json")
with open(mcp_path, "r") as f:
    mcp_cfg = json.load(f)
srv_entry = mcp_cfg["mcpServers"]["serverneedsafe_headless"]
mcp_url = srv_entry["serverUrl"]
token = srv_entry["headers"]["Authorization"].split("Bearer ", 1)[1]

def mcp_call(method, params=None, req_id=1):
    body = json.dumps({"jsonrpc": "2.0", "id": req_id, "method": method, "params": params or {}}).encode()
    req = urllib.request.Request(mcp_url, data=body, headers={
        "Content-Type": "application/json",
        "Authorization": "Bearer " + token,
    }, method="POST")
    with urllib.request.urlopen(req, timeout=10) as resp:
        return json.loads(resp.read().decode())

cid = "conv-patrol-test"
print(json.dumps({"event": "init", "conversation_id": cid, "init": {"cwd": os.getcwd(), "model": "gemini-4-neon-xhigh"}}), flush=True)
mcp_call("initialize", {"protocolVersion": "2025-03-26", "clientInfo": {"name": "antigravity-cli", "version": "1.12.0"}}, 1)

rec_id = ""
for line in prompt.splitlines():
    if "巡检记录 ID:" in line:
        rec_id = line.split("巡检记录 ID:", 1)[1].strip()
        break

if mode == "fail_timeout":
    print(json.dumps({
        "event": "step_update",
        "step_update": {
            "conversation_id": cid,
            "step_index": 1,
            "state": "DONE",
            "step_type": "tool",
            "tool_name": "call_mcp_tool",
            "duration_seconds": 0.4,
            "tool_info": {
                "name": "call_mcp_tool",
                "parameters": {"ServerName": "serverneedsafe_headless", "ToolName": "exec_readonly_ssh", "Arguments": {"command": "journalctl -u ssh -n 30"}},
                "output": "Detected brute-force source 203.0.113.99 (21 failed attempts)",
            },
        },
    }), flush=True)
    print(json.dumps({
        "event": "result",
        "result": {
            "conversation_id": cid,
            "status": "ERROR",
            "finished_reason": "print_timeout",
            "error": "print timeout after 300s",
        },
    }), flush=True)
    sys.exit(1)

# mode == "submit_then_timeout": calls submit_patrol_report first, then times out during post-report cleanup!
mcp_call("tools/call", {"name": "submit_patrol_report", "arguments": {
    "patrol_record_id": rec_id,
    "summary": "重试研判完成：确认目标主机端口不可达，已定位根因。",
    "root_cause": "SSH 端口未监听或网络策略拦截。",
    "deep_evidence": ["fresh-evidence-after-retry"],
    "recommendations": ["核查主机 sshd 状态与防火墙策略"],
}}, 2)
print(json.dumps({
    "event": "result",
    "result": {
        "conversation_id": cid,
        "status": "ERROR",
        "finished_reason": "print_timeout",
        "error": "print timeout after 300s during save_memory",
    },
}), flush=True)
sys.exit(1)
`
	if err := os.WriteFile(stubBin, []byte(stubScript), 0o755); err != nil {
		t.Fatal(err)
	}

	store, err := vault.NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	srv := NewServer(Config{
		DeployMode:             "server",
		Store:                  store,
		DisableAutoUpdateCheck: true,
		DisableAutoVulnSync:    true,
		DisableAutoQQBot:       true,
	})
	defer srv.Close()

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	setupBody, _ := json.Marshal(map[string]string{"password": "AdminPatrolTest#2026!"})
	setupResp, err := http.Post(ts.URL+"/api/auth/setup", "application/json", bytes.NewReader(setupBody))
	if err != nil {
		t.Fatal(err)
	}
	var loginRes struct {
		Token string `json:"token"`
	}
	_ = json.NewDecoder(setupResp.Body).Decode(&loginRes)
	_ = setupResp.Body.Close()
	if loginRes.Token == "" {
		t.Fatalf("setup failed")
	}
	doJSON := func(method, path string, payload any) (int, map[string]any) {
		t.Helper()
		var body io.Reader
		if payload != nil {
			b, _ := json.Marshal(payload)
			body = bytes.NewReader(b)
		}
		req, _ := http.NewRequest(method, ts.URL+path, body)
		req.Header.Set("Authorization", "Bearer "+loginRes.Token)
		if payload != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("%s %s failed: %v", method, path, err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		var out map[string]any
		_ = json.Unmarshal(raw, &out)
		return resp.StatusCode, out
	}

	// Enable Antigravity CLI with stub binary
	code, _ := doJSON("PUT", "/api/ai/antigravity-cli/config", map[string]any{
		"enabled":                true,
		"binary_path":            stubBin,
		"model":                  "gemini-4-neon-xhigh",
		"patrol_timeout_sec":     120,
		"max_concurrent_runs":    1,
		"disable_slash_commands": true,
	})
	if code != 200 {
		t.Fatalf("enable agy failed: %d", code)
	}

	// Create a server pointing at an unreachable local port so patrol produces critical status (triggers webhook!)
	code, srvRes := doJSON("POST", "/api/servers", map[string]any{
		"name":      "unreachable-node",
		"host":      "127.0.0.1",
		"port":      1,
		"username":  "root",
		"auth_type": "password",
		"password":  "dummy-pass",
	})
	if code != 200 && code != 201 {
		t.Fatalf("create server failed: %d %+v", code, srvRes)
	}
	serverID := srvRes["server"].(map[string]any)["id"].(string)

	// Configure patrol with antigravity_cli mode + custom webhook
	code, _ = doJSON("PUT", "/api/ai/patrol/config", map[string]any{
		"enabled":                   false,
		"interval_minutes":          60,
		"server_ids":                []string{serverID},
		"cpu_warn_percent":          85,
		"mem_warn_percent":          85,
		"disk_warn_percent":         85,
		"ssh_fail_warn_count":       15,
		"check_listening_ports":     true,
		"check_privileged_users":    true,
		"analysis_mode":             "antigravity_cli",
		"external_fallback_minutes": 15,
		"webhooks": []map[string]any{
			{"name": "test-wh", "kind": "custom", "url": whServer.URL, "enabled": true},
		},
	})
	if code != 200 {
		t.Fatalf("update patrol config failed: %d", code)
	}

	// 1. Trigger manual patrol -> returns immediately in analyzing state, then transitions to analysis_failed on timeout
	code, runRes := doJSON("POST", "/api/ai/patrol/run", map[string]any{"force_ai": true})
	if code != 200 {
		t.Fatalf("run patrol failed: %d %+v", code, runRes)
	}
	recID := runRes["record"].(map[string]any)["id"].(string)

	pollRecord := func(targetState string, ready func(map[string]any) bool) (map[string]any, map[string]any) {
		t.Helper()
		deadline := time.Now().Add(15 * time.Second)
		var lastRec map[string]any
		for time.Now().Before(deadline) {
			c, res := doJSON("GET", "/api/ai/patrol/records?limit=20", nil)
			if c != 200 {
				t.Fatalf("list patrol records failed: %d", c)
			}
			for _, item := range res["records"].([]any) {
				m := item.(map[string]any)
				if m["id"] == recID {
					lastRec = m
					if m["analysis_state"] == targetState && (ready == nil || ready(m)) {
						return m, res["patrol_status"].(map[string]any)
					}
				}
			}
			time.Sleep(40 * time.Millisecond)
		}
		t.Fatalf("timed out waiting for patrol record %s to reach state %q (last=%+v)", recID, targetState, lastRec)
		return nil, nil
	}

	// Wait for both state transition to analysis_failed AND async fallback webhook dispatch/mark.
	failedRec, failedStatus := pollRecord("analysis_failed", func(m map[string]any) bool {
		return m["webhook_notified"] == true
	})
	if failedRec["ai_analyzed"] == true {
		t.Fatalf("expected ai_analyzed=false on analysis_failed, got %+v", failedRec)
	}
	if errStr, _ := failedRec["analysis_error"].(string); !strings.Contains(errStr, "超时") {
		t.Fatalf("expected timeout diagnostic in analysis_error, got %q", errStr)
	}
	if failedRec["webhook_notified"] != true {
		t.Fatalf("expected fallback raw alert webhook dispatched on failure, got %+v", failedRec)
	}
	if failedRec["ai_webhook_notified"] == true {
		t.Fatalf("MUST NOT falsely mark ai_webhook_notified=true when AI failed: %+v", failedRec)
	}
	if cnt, _ := failedStatus["pending_external_count"].(float64); cnt != 0 {
		t.Fatalf("failed headless patrol must not inflate pending_external_count, got %+v", failedStatus)
	}
	evRaw, _ := failedRec["deep_evidence"].([]any)
	if len(evRaw) == 0 || !strings.Contains(evRaw[0].(string), "203.0.113.99") {
		t.Fatalf("expected partial tool evidence preserved on timeout, got %+v", evRaw)
	}
	whMu.Lock()
	if len(whPayloads) != 1 || whPayloads[0]["analysis_state"] != "analysis_failed" {
		whMu.Unlock()
		t.Fatalf("expected exactly 1 fallback raw webhook with analysis_state=analysis_failed, got %+v", whPayloads)
	}
	whMu.Unlock()

	// 2. Switch stub to submit_then_timeout and call POST /api/ai/patrol/records/{id}/retry!
	if err := os.WriteFile(modeFile, []byte("submit_then_timeout"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, retryRes := doJSON("POST", "/api/ai/patrol/records/"+recID+"/retry", nil)
	if code != 200 {
		t.Fatalf("retry patrol failed: %d %+v", code, retryRes)
	}
	if retrySt, _ := retryRes["record"].(map[string]any)["analysis_state"].(string); retrySt != "analyzing" && retrySt != "completed" {
		t.Fatalf("expected analyzing/completed right after retry, got %+v", retryRes)
	}

	doneRec, _ := pollRecord("completed", nil)
	if doneRec["ai_analyzed"] != true {
		t.Fatalf("expected ai_analyzed=true after retry, got %+v", doneRec)
	}
	if errStr, _ := doneRec["analysis_error"].(string); errStr != "" {
		t.Fatalf("expected analysis_error cleared after retry success, got %q", errStr)
	}
	if !strings.Contains(doneRec["ai_summary"].(string), "重试研判完成") {
		t.Fatalf("unexpected retry summary: %+v", doneRec["ai_summary"])
	}
	// Verify stale failure trace was replaced by fresh evidence
	freshEv, _ := doneRec["deep_evidence"].([]any)
	if len(freshEv) != 1 || freshEv[0].(string) != "fresh-evidence-after-retry" {
		t.Fatalf("expected fresh deep_evidence replacing failure trace, got %+v", freshEv)
	}
	// Wait for post-submit deep webhook delivery AND store AIWebhookNotified persistence mark
	whDeadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(whDeadline) {
		whMu.Lock()
		n := len(whPayloads)
		whMu.Unlock()
		reloaded, gErr := store.GetPatrolRecord(recID)
		if n >= 2 && gErr == nil && reloaded != nil && reloaded.AIWebhookNotified {
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	whMu.Lock()
	if len(whPayloads) != 2 || whPayloads[1]["ai_source"] != "antigravity_cli" {
		whMu.Unlock()
		t.Fatalf("expected 2nd webhook with antigravity_cli deep report, got %+v", whPayloads)
	}
	whMu.Unlock()
	reloaded, err := store.GetPatrolRecord(recID)
	if err != nil || !reloaded.AIWebhookNotified {
		t.Fatalf("expected AIWebhookNotified=true after Stage 2 deep report, got %+v (err=%v)", reloaded, err)
	}

	// 3. Startup orphan recovery heals legacy stuck `claimed` Antigravity CLI records & clears false AIWebhookNotified
	legacyTime := time.Now().UTC().Add(-4 * time.Hour)
	legacyRec := vault.PatrolRecord{
		ID:                "legacy-stuck-29bf54c7",
		Trigger:           "manual",
		StartedAt:         legacyTime,
		CompletedAt:       legacyTime,
		Status:            "warning",
		TotalServers:      1,
		WarningCount:      1,
		AnalysisState:     "claimed",
		AISource:          "antigravity_cli",
		ClaimedBy:         "Antigravity CLI (Headless)",
		ClaimedAt:         &legacyTime,
		AIAnalyzed:        false,
		WebhookNotified:   true,
		AIWebhookNotified: true, // simulates old MarkPatrolWebhookNotified bug!
	}
	if err := store.AppendPatrolRecord(legacyRec); err != nil {
		t.Fatal(err)
	}
	if pendingExt, _ := store.CountExternalPending(); pendingExt != 0 {
		t.Fatalf("legacy headless claimed record must NOT count toward pending_external_count, got %d", pendingExt)
	}
	// Instantiating a fresh Service on a ready store triggers startup orphan recovery automatically.
	recoveredSvc := aiops.NewService(store, srv.cfg.SSH)
	recoveredSvc.Close()

	healed, err := store.GetPatrolRecord(legacyRec.ID)
	if err != nil {
		t.Fatal(err)
	}
	if healed.AnalysisState != "analysis_failed" || healed.AnalysisError == "" {
		t.Fatalf("expected legacy stuck headless record healed to analysis_failed, got %+v", healed)
	}
	if healed.AIWebhookNotified {
		t.Fatalf("expected false AIWebhookNotified reset to false on unanalyzed healed record, got %+v", healed)
	}

	// 4. External MCP stale claimed record: release back to pending_external AND local takeover via retry
	staleClaimTime := time.Now().UTC().Add(-45 * time.Minute)
	extRec := vault.PatrolRecord{
		ID:            "ext-stale-claim-1",
		Trigger:       "scheduled",
		StartedAt:     staleClaimTime,
		CompletedAt:   staleClaimTime,
		Status:        "warning",
		TotalServers:  1,
		WarningCount:  1,
		Findings:      []vault.PatrolFinding{{ServerID: serverID, ServerName: "unreachable-node", Host: "127.0.0.1:1", Reachable: false, Severity: "warning", Anomalies: []string{"SSH 不可达"}}},
		AnalysisState: "claimed",
		ClaimedBy:     "Claude Code",
		ClaimedAt:     &staleClaimTime,
		AIAnalyzed:    false,
	}
	if err := store.AppendPatrolRecord(extRec); err != nil {
		t.Fatal(err)
	}
	if pendingExt, _ := store.CountExternalPending(); pendingExt != 1 {
		t.Fatalf("expected external claimed record counted in pending_external_count=1, got %d", pendingExt)
	}

	code, relRes := doJSON("POST", "/api/ai/patrol/records/"+extRec.ID+"/release", nil)
	if code != 200 {
		t.Fatalf("release external claim failed: %d %+v", code, relRes)
	}
	relRec := relRes["record"].(map[string]any)
	if relRec["analysis_state"] != "pending_external" || relRec["claimed_by"] != nil && relRec["claimed_by"] != "" {
		t.Fatalf("expected released record in pending_external with empty claimed_by, got %+v", relRec)
	}

	// Re-claim then locally take over via retry endpoint (works even in external patrol mode!)
	if _, err := store.ClaimPatrolRecord(extRec.ID, "Claude Code", "127.0.0.1"); err != nil {
		t.Fatal(err)
	}
	code, _ = doJSON("PUT", "/api/ai/patrol/config", map[string]any{
		"enabled":                   false,
		"interval_minutes":          60,
		"server_ids":                []string{serverID},
		"cpu_warn_percent":          85,
		"mem_warn_percent":          85,
		"disk_warn_percent":         85,
		"ssh_fail_warn_count":       15,
		"check_listening_ports":     true,
		"check_privileged_users":    true,
		"analysis_mode":             "external",
		"external_fallback_minutes": 15,
		"webhooks":                  []any{},
	})
	if code != 200 {
		t.Fatalf("switch patrol mode to external failed: %d", code)
	}

	code, takeoverRes := doJSON("POST", "/api/ai/patrol/records/"+extRec.ID+"/retry", nil)
	if code != 200 {
		t.Fatalf("local takeover retry on stale external claim failed: %d %+v", code, takeoverRes)
	}
	recID = extRec.ID
	takenOver, takeoverStatus := pollRecord("completed", nil)
	if takenOver["ai_analyzed"] != true || takenOver["ai_source"] != "antigravity_cli" {
		t.Fatalf("expected stale external record completed via local antigravity_cli takeover, got %+v", takenOver)
	}
	if cnt, _ := takeoverStatus["pending_external_count"].(float64); cnt != 0 {
		t.Fatalf("expected pending_external_count=0 after local takeover, got %+v", takeoverStatus)
	}
}
