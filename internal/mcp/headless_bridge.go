package mcp

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/icaruszezen/ServerNeedSafe/internal/aiops"
	"github.com/icaruszezen/ServerNeedSafe/internal/vault"
)

type registeredHeadlessRun struct {
	tokenHash string
	binding   aiops.HeadlessMCPRunBinding
	createdAt time.Time
}

// HeadlessBridge exposes a private ephemeral 127.0.0.1:<random-port>/api/mcp listener
// exclusively for local official Antigravity CLI (`agy`) headless invocations.
// It is NEVER reachable from external networks and NEVER accepts public MCP tokens or Web cookies.
type HeadlessBridge struct {
	mcpServer *Server

	mu     sync.Mutex
	server *http.Server
	addr   string
	runs   map[string]*registeredHeadlessRun // keyed by runID
	closed bool
}

// NewHeadlessBridge creates an internal loopback MCP bridge backed by mcpServer.
func NewHeadlessBridge(mcpServer *Server) *HeadlessBridge {
	return &HeadlessBridge{
		mcpServer: mcpServer,
		runs:      make(map[string]*registeredHeadlessRun),
	}
}

func (b *HeadlessBridge) ensureListeningLocked() error {
	if b.closed {
		return fmt.Errorf("内部无头 MCP 桥接服务已关闭")
	}
	if b.server != nil && b.addr != "" {
		return nil
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return fmt.Errorf("启动内部回环 MCP 监听失败: %w", err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/api/mcp", b.serveHTTP)
	srv := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
	}
	b.server = srv
	b.addr = ln.Addr().String()
	go func(s *http.Server, l net.Listener) {
		_ = s.Serve(l)
	}(srv, ln)
	return nil
}

// RegisterRun binds a single local `agy` invocation to an ephemeral cryptographic Bearer token
// and returns the loopback URL, token, and immediate revocation cleanup function.
func (b *HeadlessBridge) RegisterRun(binding aiops.HeadlessMCPRunBinding) (string, string, func(), error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	if err := b.ensureListeningLocked(); err != nil {
		return "", "", nil, err
	}

	rawBytes := make([]byte, 32)
	if _, err := rand.Read(rawBytes); err != nil {
		return "", "", nil, fmt.Errorf("生成内部回环令牌失败: %w", err)
	}
	rawToken := "sns_hl_" + hex.EncodeToString(rawBytes)
	sum := sha256.Sum256([]byte(rawToken))
	hashHex := hex.EncodeToString(sum[:])

	runID := uuid.NewString()
	// Enforce patrol safety invariant: unattended patrols NEVER run in autonomous mutation mode.
	if binding.Kind == "patrol" {
		binding.Mode = vault.AIModeStandard
	}
	b.runs[runID] = &registeredHeadlessRun{
		tokenHash: hashHex,
		binding:   binding,
		createdAt: time.Now().UTC(),
	}

	endpointURL := fmt.Sprintf("http://%s/api/mcp", b.addr)
	cleanup := func() {
		b.mu.Lock()
		delete(b.runs, runID)
		b.mu.Unlock()
	}
	return endpointURL, rawToken, cleanup, nil
}

func (b *HeadlessBridge) authenticateToken(rawToken string) (*aiops.HeadlessMCPRunBinding, bool) {
	if !strings.HasPrefix(rawToken, "sns_hl_") {
		return nil, false
	}
	sum := sha256.Sum256([]byte(rawToken))
	cand := hex.EncodeToString(sum[:])

	b.mu.Lock()
	defer b.mu.Unlock()
	for _, run := range b.runs {
		if subtle.ConstantTimeCompare([]byte(run.tokenHash), []byte(cand)) == 1 {
			cp := run.binding
			cp.ServerIDs = slices.Clone(run.binding.ServerIDs)
			return &cp, true
		}
	}
	return nil, false
}

// Close shuts down the private ephemeral loopback listener and revokes all active run tokens.
func (b *HeadlessBridge) Close() {
	b.mu.Lock()
	b.closed = true
	srv := b.server
	b.server = nil
	b.addr = ""
	clear(b.runs)
	b.mu.Unlock()

	if srv != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_ = srv.Shutdown(ctx)
		cancel()
	}
}

func (b *HeadlessBridge) serveHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-store, no-cache, must-revalidate")
	if r.Method == http.MethodOptions {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if b.mcpServer == nil || b.mcpServer.store == nil || !b.mcpServer.store.IsReady() {
		writeHTTPError(w, http.StatusServiceUnavailable, "VAULT_NOT_READY", "ServerNeedSafe 保险库尚未就绪")
		return
	}

	rawToken := extractBearerToken(r)
	binding, ok := b.authenticateToken(rawToken)
	if !ok || binding == nil {
		w.Header().Set("WWW-Authenticate", `Bearer realm="ServerNeedSafe Internal Headless MCP"`)
		writeHTTPError(w, http.StatusUnauthorized, "MCP_UNAUTHORIZED", "无效或已失效的内部无头 MCP 令牌")
		return
	}

	switch r.Method {
	case http.MethodGet:
		w.Header().Set("Allow", "POST, DELETE, OPTIONS")
		writeHTTPError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "内部 MCP 端点仅支持 Streamable HTTP POST")
		return
	case http.MethodDelete:
		w.WriteHeader(http.StatusNoContent)
		return
	case http.MethodPost:
	default:
		w.Header().Set("Allow", "POST, DELETE, OPTIONS")
		writeHTTPError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "仅支持 POST / DELETE / OPTIONS")
		return
	}

	body, err := io.ReadAll(io.LimitReader(r.Body, maxMCPBodyBytes+1))
	if err != nil {
		writeHTTPError(w, http.StatusBadRequest, "BAD_BODY", "读取请求体失败")
		return
	}
	if len(body) > maxMCPBodyBytes {
		writeHTTPError(w, http.StatusRequestEntityTooLarge, "BODY_TOO_LARGE", "MCP 请求体过大")
		return
	}
	trimmed := strings.TrimSpace(string(body))
	if trimmed == "" {
		writeHTTPError(w, http.StatusBadRequest, "EMPTY_BODY", "请求体不能为空")
		return
	}

	syntheticToken := &vault.MCPToken{
		ID:         "internal-headless-" + binding.Kind,
		Name:       "Antigravity CLI (Headless)",
		ClientHint: "antigravity",
		Scope:      vault.MCPScopeOpsPropose,
		Enabled:    true,
	}
	callCtx := &mcpCallContext{
		reqCtx:       r.Context(),
		token:        syntheticToken,
		clientIP:     nonEmptyMCP(binding.ClientIP, "127.0.0.1"),
		sessionID:    strings.TrimSpace(r.Header.Get("Mcp-Session-Id")),
		headerClient: "Antigravity CLI",
		userAgent:    strings.TrimSpace(r.UserAgent()),
	}

	if strings.HasPrefix(trimmed, "[") {
		var batch []jsonRPCRequest
		if err := json.Unmarshal([]byte(trimmed), &batch); err != nil || len(batch) == 0 {
			writeJSONRPC(w, http.StatusBadRequest, jsonRPCResponse{
				JSONRPC: "2.0",
				ID:      nil,
				Error:   &jsonRPCError{Code: -32700, Message: "Parse error: invalid JSON-RPC batch"},
			})
			return
		}
		responses := make([]jsonRPCResponse, 0, len(batch))
		for _, req := range batch {
			resp, newSID := b.handleHeadlessRPC(callCtx, binding, req)
			if newSID != "" {
				w.Header().Set("Mcp-Session-Id", newSID)
				callCtx.sessionID = newSID
			}
			if resp != nil {
				responses = append(responses, *resp)
			}
		}
		if len(responses) == 0 {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(responses)
		return
	}

	var req jsonRPCRequest
	if err := json.Unmarshal([]byte(trimmed), &req); err != nil {
		writeJSONRPC(w, http.StatusBadRequest, jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      nil,
			Error:   &jsonRPCError{Code: -32700, Message: "Parse error: invalid JSON-RPC payload"},
		})
		return
	}
	resp, newSID := b.handleHeadlessRPC(callCtx, binding, req)
	if newSID != "" {
		w.Header().Set("Mcp-Session-Id", newSID)
	}
	if resp == nil {
		w.WriteHeader(http.StatusAccepted)
		return
	}
	writeJSONRPC(w, http.StatusOK, *resp)
}

func (b *HeadlessBridge) handleHeadlessRPC(c *mcpCallContext, binding *aiops.HeadlessMCPRunBinding, req jsonRPCRequest) (*jsonRPCResponse, string) {
	isNotification := len(req.ID) == 0 || string(req.ID) == "null"
	var parsedID any
	if !isNotification {
		_ = json.Unmarshal(req.ID, &parsedID)
	}
	if isNotification || strings.HasPrefix(req.Method, "notifications/") {
		return nil, ""
	}

	switch req.Method {
	case "initialize":
		resp, sid := b.mcpServer.handleRPC(c, req)
		return resp, sid

	case "tools/list":
		return &jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      parsedID,
			Result: map[string]any{
				"tools": b.listToolsForBinding(c.token, binding),
			},
		}, ""

	case "tools/call":
		var params struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
		}
		if err := json.Unmarshal(req.Params, &params); err != nil || strings.TrimSpace(params.Name) == "" {
			return &jsonRPCResponse{
				JSONRPC: "2.0",
				ID:      parsedID,
				Error:   &jsonRPCError{Code: -32602, Message: "Invalid params: missing tool name"},
			}, ""
		}
		resultText, isErr := b.callHeadlessTool(c, binding, strings.TrimSpace(params.Name), params.Arguments)
		return &jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      parsedID,
			Result: map[string]any{
				"content": []map[string]any{
					{
						"type": "text",
						"text": resultText,
					},
				},
				"isError": isErr,
			},
		}, ""

	default:
		return b.mcpServer.handleRPC(c, req)
	}
}

func (b *HeadlessBridge) listToolsForBinding(tok *vault.MCPToken, binding *aiops.HeadlessMCPRunBinding) []mcpToolDef {
	tools := b.mcpServer.listToolsForToken(tok)
	if binding.Kind != "chat" {
		// Patrol runs use strictly the standard MCP toolset (read-only forensics + submit_patrol_report + HITL propose_change_plan).
		return tools
	}

	// Add chat-session aligned tools (strictly obeying binding.Mode: suggest / standard / autonomous + hard circuit-breakers).
	tools = append(tools,
		mcpToolDef{
			Name:        "exec_ssh_command",
			Description: "在一台或多台受管服务器上执行非交互式 Shell 命令。严格按当前会话执行模式治理：参谋模式进入审批卡片；标准模式只读自动放行、变更进入对话内 HITL 审批卡片；全自动模式放行非熔断变更；毁灭性命令始终硬熔断拦截。",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"server_ids": map[string]any{
						"type":        "array",
						"items":       map[string]any{"type": "string"},
						"description": "目标服务器 server_id 列表（留空默认使用当前会话选定主机）",
					},
					"command":     map[string]any{"type": "string", "description": "要执行的单行非交互式 Shell 命令"},
					"reason":      map[string]any{"type": "string", "description": "执行目的与风险说明"},
					"timeout_sec": map[string]any{"type": "integer", "description": "超时秒数（默认 25，最大 90）"},
				},
				"required": []string{"command"},
			},
		},
		mcpToolDef{
			Name:        "sftp_write_file",
			Description: "通过 SFTP 写入或修改远程配置文件（服务端自动计算 Unified Diff，硬熔断禁止覆盖核心鉴权/保险库文件）。参谋与标准模式均会进入对话内 HITL 审批卡片；仅全自动模式直接写入并记录变更记忆。",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"server_id": map[string]any{"type": "string", "description": "目标服务器 server_id（留空默认取当前会话首台主机）"},
					"path":      map[string]any{"type": "string", "description": "远程配置文件完整路径"},
					"content":   map[string]any{"type": "string", "description": "修改后的完整文件内容"},
					"reason":    map[string]any{"type": "string", "description": "修改原因、影响范围与回滚方案"},
				},
				"required": []string{"path", "content"},
			},
		},
		mcpToolDef{
			Name:        "propose_runbook",
			Description: "将本次排查提炼成可复用的排障 SOP 草案卡片（展示在对话流中供管理员一键入库为 Runbook）。",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"title":            map[string]any{"type": "string"},
					"category":         map[string]any{"type": "string"},
					"symptom":          map[string]any{"type": "string"},
					"root_cause":       map[string]any{"type": "string"},
					"diagnostic_steps": map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
					"fix_commands":     map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
					"verification":     map[string]any{"type": "string"},
				},
				"required": []string{"title", "symptom", "diagnostic_steps", "fix_commands"},
			},
		},
		mcpToolDef{
			Name:        "propose_agents_md_update",
			Description: "当管理员提出适用于全部主机的长期运维规范修订时，生成全局 AGENTS.md Diff 提案卡片供审阅合入。",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"reason":          map[string]any{"type": "string"},
					"summary":         map[string]any{"type": "string"},
					"updated_content": map[string]any{"type": "string"},
				},
				"required": []string{"summary", "updated_content"},
			},
		},
	)
	return tools
}

func (b *HeadlessBridge) serverNamesFor(ids []string) []string {
	servers, _ := b.mcpServer.store.ListServers()
	lookup := make(map[string]string, len(servers))
	for _, srv := range servers {
		lookup[srv.ID] = srv.Name
	}
	names := make([]string, 0, len(ids))
	for _, id := range ids {
		names = append(names, nonEmptyMCP(lookup[id], id))
	}
	return names
}

func (b *HeadlessBridge) callHeadlessTool(c *mcpCallContext, binding *aiops.HeadlessMCPRunBinding, name string, rawArgs json.RawMessage) (string, bool) {
	if len(rawArgs) == 0 {
		rawArgs = json.RawMessage(`{}`)
	}

	// Patrol runs delegate directly to standard MCP tools (strictly read-only + submit_patrol_report + HITL propose_change_plan).
	if binding.Kind != "chat" {
		if name == "submit_patrol_report" {
			return b.handleHeadlessPatrolReport(c, binding, rawArgs)
		}
		return b.mcpServer.callTool(c, "Antigravity CLI", name, rawArgs)
	}

	// Chat-mode execution guardrails aligned with ServerNeedSafe's 3 modes (suggest / standard / autonomous).
	switch name {
	case "probe_server":
		if binding.Mode == vault.AIModeSuggest {
			var args struct {
				ServerID string `json:"server_id"`
			}
			_ = json.Unmarshal(rawArgs, &args)
			sid := strings.TrimSpace(args.ServerID)
			if sid == "" && len(binding.ServerIDs) > 0 {
				sid = binding.ServerIDs[0]
			}
			if sid == "" {
				return "缺少必填参数 server_id", true
			}
			ap := vault.AIPendingApproval{
				ID:            uuid.NewString(),
				SessionID:     binding.SessionID,
				ToolCallID:    "agy-" + uuid.NewString()[:8],
				ToolName:      "probe_server",
				ServerIDs:     []string{sid},
				ServerNames:   b.serverNamesFor([]string{sid}),
				RiskLevel:     "medium",
				Reason:        "当前处于「参谋模式」，远程探针需管理员确认后执行",
				ArgumentsJSON: string(rawArgs),
				Status:        "pending",
				CreatedAt:     time.Now().UTC(),
			}
			return b.enqueueSessionApproval(binding, ap), false
		}
		return b.mcpServer.callTool(c, "Antigravity CLI", name, rawArgs)

	case "sftp_list_dir":
		if binding.Mode == vault.AIModeSuggest {
			var args struct {
				ServerID string `json:"server_id"`
				Path     string `json:"path"`
			}
			_ = json.Unmarshal(rawArgs, &args)
			sid := strings.TrimSpace(args.ServerID)
			if sid == "" && len(binding.ServerIDs) > 0 {
				sid = binding.ServerIDs[0]
			}
			if sid == "" {
				return "缺少必填参数 server_id", true
			}
			ap := vault.AIPendingApproval{
				ID:            uuid.NewString(),
				SessionID:     binding.SessionID,
				ToolCallID:    "agy-" + uuid.NewString()[:8],
				ToolName:      "sftp_list_dir",
				ServerIDs:     []string{sid},
				ServerNames:   b.serverNamesFor([]string{sid}),
				RiskLevel:     "medium",
				Reason:        "参谋模式下读取远程目录需管理员确认",
				FilePath:      strings.TrimSpace(args.Path),
				ArgumentsJSON: string(rawArgs),
				Status:        "pending",
				CreatedAt:     time.Now().UTC(),
			}
			return b.enqueueSessionApproval(binding, ap), false
		}
		return b.mcpServer.callTool(c, "Antigravity CLI", name, rawArgs)

	case "sftp_read_file":
		var args struct {
			ServerID string `json:"server_id"`
			Path     string `json:"path"`
		}
		_ = json.Unmarshal(rawArgs, &args)
		filePath := strings.TrimSpace(args.Path)
		if aiops.IsBlockedReadPath(filePath) {
			b.mcpServer.store.RecordAudit("ai.blocked", args.ServerID+":"+filePath, "Antigravity CLI 无头模式尝试读取受保护敏感文件被硬拦截", c.clientIP, false)
			return fmt.Sprintf("安全护栏禁止读取敏感凭据/密钥文件 (%s)", filePath), true
		}
		if binding.Mode == vault.AIModeSuggest {
			sid := strings.TrimSpace(args.ServerID)
			if sid == "" && len(binding.ServerIDs) > 0 {
				sid = binding.ServerIDs[0]
			}
			if sid == "" {
				return "缺少必填参数 server_id", true
			}
			ap := vault.AIPendingApproval{
				ID:            uuid.NewString(),
				SessionID:     binding.SessionID,
				ToolCallID:    "agy-" + uuid.NewString()[:8],
				ToolName:      "sftp_read_file",
				ServerIDs:     []string{sid},
				ServerNames:   b.serverNamesFor([]string{sid}),
				RiskLevel:     "medium",
				Reason:        "参谋模式下读取远程文件需管理员确认",
				FilePath:      filePath,
				ArgumentsJSON: string(rawArgs),
				Status:        "pending",
				CreatedAt:     time.Now().UTC(),
			}
			return b.enqueueSessionApproval(binding, ap), false
		}
		return b.mcpServer.callTool(c, "Antigravity CLI", name, rawArgs)

	case "exec_readonly_ssh":
		if binding.Mode == vault.AIModeSuggest {
			var args struct {
				ServerIDs  []string `json:"server_ids"`
				Command    string   `json:"command"`
				Reason     string   `json:"reason"`
				TimeoutSec int      `json:"timeout_sec"`
			}
			_ = json.Unmarshal(rawArgs, &args)
			sids := args.ServerIDs
			if len(sids) == 0 {
				sids = slices.Clone(binding.ServerIDs)
			}
			if len(sids) == 0 || strings.TrimSpace(args.Command) == "" {
				return "缺少目标服务器 server_ids 或 command 参数", true
			}
			risk, why := aiops.ClassifyCommand(args.Command)
			if risk == aiops.RiskBlocked {
				b.mcpServer.store.RecordAudit("ai.blocked", strings.Join(sids, ","), fmt.Sprintf("Antigravity CLI 无头模式毁灭性命令被硬拦截: %.80s", args.Command), c.clientIP, false)
				return "安全熔断器拦截: " + why, true
			}
			ap := vault.AIPendingApproval{
				ID:            uuid.NewString(),
				SessionID:     binding.SessionID,
				ToolCallID:    "agy-" + uuid.NewString()[:8],
				ToolName:      "exec_ssh_command",
				ServerIDs:     sids,
				ServerNames:   b.serverNamesFor(sids),
				RiskLevel:     "medium",
				Reason:        nonEmptyMCP(strings.TrimSpace(args.Reason), "参谋模式下远程只读诊断命令需管理员确认"),
				Command:       strings.TrimSpace(args.Command),
				ArgumentsJSON: string(rawArgs),
				Status:        "pending",
				CreatedAt:     time.Now().UTC(),
			}
			return b.enqueueSessionApproval(binding, ap), false
		}
		return b.mcpServer.callTool(c, "Antigravity CLI", name, rawArgs)

	case "exec_ssh_command":
		var args struct {
			ServerIDs  []string `json:"server_ids"`
			Command    string   `json:"command"`
			Reason     string   `json:"reason"`
			TimeoutSec int      `json:"timeout_sec"`
		}
		if err := json.Unmarshal(rawArgs, &args); err != nil {
			return "参数解析失败: " + err.Error(), true
		}
		sids := args.ServerIDs
		if len(sids) == 0 {
			sids = slices.Clone(binding.ServerIDs)
		}
		cmd := strings.TrimSpace(args.Command)
		if len(sids) == 0 || cmd == "" {
			return "缺少目标服务器 server_ids 或 command 参数", true
		}
		names := b.serverNamesFor(sids)
		risk, riskWhy := aiops.ClassifyCommand(cmd)
		if risk == aiops.RiskBlocked {
			b.mcpServer.store.RecordAudit("ai.blocked", strings.Join(names, ","), fmt.Sprintf("Antigravity CLI 无头模式安全熔断拦截命令: %.80s (%s)", cmd, riskWhy), c.clientIP, false)
			return "安全熔断器拦截: " + riskWhy, true
		}

		needApproval := false
		switch binding.Mode {
		case vault.AIModeSuggest:
			needApproval = true
		case vault.AIModeAutonomous:
			needApproval = false
		default: // standard
			needApproval = (risk != aiops.RiskReadOnly)
		}

		if needApproval {
			reasonText := strings.TrimSpace(args.Reason)
			if reasonText == "" {
				reasonText = riskWhy
			} else if risk == aiops.RiskMutating {
				reasonText = fmt.Sprintf("%s（%s）", reasonText, riskWhy)
			}
			riskLevel := "medium"
			if risk == aiops.RiskMutating {
				riskLevel = "high"
			}
			ap := vault.AIPendingApproval{
				ID:            uuid.NewString(),
				SessionID:     binding.SessionID,
				ToolCallID:    "agy-" + uuid.NewString()[:8],
				ToolName:      "exec_ssh_command",
				ServerIDs:     sids,
				ServerNames:   names,
				RiskLevel:     riskLevel,
				Reason:        reasonText,
				Command:       cmd,
				ArgumentsJSON: string(rawArgs),
				Status:        "pending",
				CreatedAt:     time.Now().UTC(),
			}
			return b.enqueueSessionApproval(binding, ap), false
		}

		timeout := time.Duration(args.TimeoutSec) * time.Second
		if timeout <= 0 || timeout > 90*time.Second {
			timeout = 25 * time.Second
		}
		results := b.mcpServer.ssh.BatchExecute(sids, cmd, timeout, c.clientIP)
		hasErr := false
		for _, res := range results {
			if res.Error != "" || res.ExitCode != 0 {
				hasErr = true
				break
			}
		}
		auditAction := "ai.exec"
		if binding.Mode == vault.AIModeAutonomous && risk == aiops.RiskMutating {
			auditAction = "ai.headless_autonomous_exec"
		}
		b.mcpServer.store.RecordAudit(auditAction, strings.Join(names, ","), fmt.Sprintf("Antigravity CLI (%s/%s) 执行命令: %.70s", binding.Mode, risk, cmd), c.clientIP, !hasErr)
		if binding.Mode == vault.AIModeAutonomous && risk == aiops.RiskMutating && !hasErr {
			b.maybeRecordAutonomousChange(binding, "exec_ssh_command", sids, names, cmd, "", "", args.Reason)
		}
		return aiops.FormatBatchExecOutput(results), hasErr

	case "sftp_write_file":
		var args struct {
			ServerID string `json:"server_id"`
			Path     string `json:"path"`
			Content  string `json:"content"`
			Reason   string `json:"reason"`
		}
		if err := json.Unmarshal(rawArgs, &args); err != nil {
			return "参数解析失败: " + err.Error(), true
		}
		sid := strings.TrimSpace(args.ServerID)
		if sid == "" && len(binding.ServerIDs) > 0 {
			sid = binding.ServerIDs[0]
		}
		cleanPath := strings.TrimSpace(args.Path)
		if sid == "" || cleanPath == "" {
			return "缺少目标服务器 server_id 或文件路径 path", true
		}
		names := b.serverNamesFor([]string{sid})
		if aiops.IsBlockedWritePath(cleanPath) {
			why := fmt.Sprintf("安全熔断器禁止 AI 覆写系统核心鉴权或保险库文件 (%s)", cleanPath)
			b.mcpServer.store.RecordAudit("ai.blocked", names[0]+":"+cleanPath, why, c.clientIP, false)
			return why, true
		}
		oldContent, _ := b.mcpServer.ssh.SFTPReadText(sid, cleanPath, c.clientIP)
		diff := aiops.BuildUnifiedDiff(cleanPath, oldContent, args.Content)

		if binding.Mode != vault.AIModeAutonomous {
			ap := vault.AIPendingApproval{
				ID:            uuid.NewString(),
				SessionID:     binding.SessionID,
				ToolCallID:    "agy-" + uuid.NewString()[:8],
				ToolName:      "sftp_write_file",
				ServerIDs:     []string{sid},
				ServerNames:   names,
				RiskLevel:     "high",
				Reason:        nonEmptyMCP(strings.TrimSpace(args.Reason), fmt.Sprintf("修改远程配置文件 %s", cleanPath)),
				FilePath:      cleanPath,
				NewContent:    args.Content,
				DiffPreview:   diff,
				ArgumentsJSON: string(rawArgs),
				Status:        "pending",
				CreatedAt:     time.Now().UTC(),
			}
			return b.enqueueSessionApproval(binding, ap), false
		}

		if err := b.mcpServer.ssh.SFTPWriteText(sid, cleanPath, args.Content, c.clientIP); err != nil {
			return "SFTP 写入文件失败: " + err.Error(), true
		}
		b.mcpServer.store.RecordAudit("ai.headless_autonomous_sftp_write", names[0]+":"+cleanPath, "全自动模式下 Antigravity CLI 写入远程配置文件", c.clientIP, true)
		b.maybeRecordAutonomousChange(binding, "sftp_write_file", []string{sid}, names, "", cleanPath, diff, args.Reason)
		return fmt.Sprintf("已成功写入 %s:%s\n%s", names[0], cleanPath, diff), false

	case "update_host_memory":
		out, isErr := b.mcpServer.callTool(c, "Antigravity CLI", name, rawArgs)
		if !isErr && binding.OnEvent != nil {
			var parsed struct {
				HostMemory *vault.HostMemory `json:"host_memory"`
			}
			if json.Unmarshal([]byte(out), &parsed) == nil && parsed.HostMemory != nil {
				binding.OnEvent(aiops.StreamEvent{Type: "memory_updated", Memory: parsed.HostMemory})
			}
		}
		return out, isErr

	case "save_memory":
		out, isErr := b.mcpServer.callTool(c, "Antigravity CLI", name, rawArgs)
		if !isErr && binding.OnEvent != nil {
			var parsed struct {
				Memory *vault.AIMemoryEntry `json:"memory"`
			}
			if json.Unmarshal([]byte(out), &parsed) == nil && parsed.Memory != nil {
				binding.OnEvent(aiops.StreamEvent{Type: "memory_saved", MemoryEntry: parsed.Memory})
			}
		}
		return out, isErr

	case "propose_runbook":
		var args struct {
			Title           string   `json:"title"`
			Category        string   `json:"category"`
			Symptom         string   `json:"symptom"`
			RootCause       string   `json:"root_cause"`
			DiagnosticSteps []string `json:"diagnostic_steps"`
			FixCommands     []string `json:"fix_commands"`
			Verification    string   `json:"verification"`
		}
		if err := json.Unmarshal(rawArgs, &args); err != nil {
			return "参数解析失败: " + err.Error(), true
		}
		prop := vault.AIRunbookProposal{
			ID:              uuid.NewString(),
			SessionID:       binding.SessionID,
			Title:           nonEmptyMCP(strings.TrimSpace(args.Title), "排障经验 Runbook"),
			Category:        nonEmptyMCP(strings.TrimSpace(args.Category), "故障恢复"),
			Symptom:         args.Symptom,
			RootCause:       args.RootCause,
			DiagnosticSteps: args.DiagnosticSteps,
			FixCommands:     args.FixCommands,
			Verification:    args.Verification,
			Status:          "pending",
			CreatedAt:       time.Now().UTC(),
		}
		if binding.OnRunbookProp != nil {
			binding.OnRunbookProp(prop)
		}
		if binding.OnEvent != nil {
			binding.OnEvent(aiops.StreamEvent{Type: "runbook_proposed", Proposal: &prop})
		}
		return fmt.Sprintf("已生成 Runbook 技能草案卡片《%s》，等待管理员一键确认入库。", prop.Title), false

	case "propose_agents_md_update":
		var args struct {
			Reason         string `json:"reason"`
			Summary        string `json:"summary"`
			UpdatedContent string `json:"updated_content"`
		}
		if err := json.Unmarshal(rawArgs, &args); err != nil {
			return "参数解析失败: " + err.Error(), true
		}
		cleanNew := vault.RedactSensitiveText(strings.ReplaceAll(strings.TrimSpace(args.UpdatedContent), "\r\n", "\n"))
		if cleanNew == "" {
			return "提议的 AGENTS.md 内容不能为空", true
		}
		curAgentsMD, _ := b.mcpServer.store.GetAgentsMD()
		diff := aiops.BuildUnifiedDiff("AGENTS.md", curAgentsMD.Content, cleanNew)
		prop := vault.AIAgentsMDProposal{
			ID:              uuid.NewString(),
			SessionID:       binding.SessionID,
			Reason:          nonEmptyMCP(vault.RedactSensitiveText(strings.TrimSpace(args.Reason)), "沉淀团队全局运维规范"),
			Summary:         nonEmptyMCP(vault.RedactSensitiveText(strings.TrimSpace(args.Summary)), "更新全局 AGENTS.md 运维规范"),
			ProposedContent: cleanNew,
			DiffPreview:     diff,
			Status:          "pending",
			CreatedAt:       time.Now().UTC(),
		}
		if binding.OnAgentsMDProp != nil {
			binding.OnAgentsMDProp(prop)
		}
		if binding.OnEvent != nil {
			binding.OnEvent(aiops.StreamEvent{Type: "agents_md_proposed", AgentsMDProposal: &prop})
		}
		return fmt.Sprintf("已生成全局 AGENTS.md 修订提案卡片（%s），等待管理员审阅 Diff 后一键合入。", prop.Summary), false

	case "run_business_inspection", "run_business_dual_verification":
		if binding.Mode == vault.AIModeSuggest {
			return "当前处于「参谋模式」，禁止自动执行远端业务巡检、修复后双复验或自动闭环告警；请先向管理员说明核验建议，由管理员在 Web 端手动触发或切换至标准/自主模式。", true
		}
		return b.mcpServer.callTool(c, "Antigravity CLI", name, rawArgs)

	case "run_business_preflight_gate":
		if binding.Mode == vault.AIModeSuggest {
			var args struct {
				Refresh               *bool `json:"refresh"`
				IncludeActiveMutation bool  `json:"include_active_mutation"`
			}
			_ = json.Unmarshal(rawArgs, &args)
			wantsLive := args.Refresh == nil || *args.Refresh || args.IncludeActiveMutation
			if wantsLive {
				return "当前处于「参谋模式」，不允许自动发起远端实时探测；请传入 refresh:false 仅基于已缓存基线评估上线门禁，或切换至标准/自主模式。", true
			}
		}
		return b.mcpServer.callTool(c, "Antigravity CLI", name, rawArgs)

	default:
		return b.mcpServer.callTool(c, "Antigravity CLI", name, rawArgs)
	}
}

func (b *HeadlessBridge) enqueueSessionApproval(binding *aiops.HeadlessMCPRunBinding, ap vault.AIPendingApproval) string {
	if binding.OnApproval != nil {
		binding.OnApproval(ap)
	}
	if binding.OnEvent != nil {
		cp := ap
		binding.OnEvent(aiops.StreamEvent{Type: "approval_required", Approval: &cp})
	}
	return mustMarshalPretty(map[string]any{
		"status":       "pending_approval",
		"approval_id":  ap.ID,
		"tool_name":    ap.ToolName,
		"server_names": ap.ServerNames,
		"risk_level":   ap.RiskLevel,
		"diff_preview": ap.DiffPreview,
		"message":      "该操作已生成对话内 HITL 审批卡片（同时同步至左侧「执行审批」中心），等待管理员点击批准或拒绝。请立即停止重复调用该工具，并向管理员清晰说明变更目的、影响与回滚方案。",
	})
}

func (b *HeadlessBridge) maybeRecordAutonomousChange(
	binding *aiops.HeadlessMCPRunBinding,
	toolName string,
	serverIDs, serverNames []string,
	command, filePath, diffPreview, reason string,
) {
	memCfg, err := b.mcpServer.store.GetAIMemoryConfig()
	if err != nil || !memCfg.AutoRecordApprovedChanges {
		return
	}
	targets := nonEmptyMCP(strings.Join(serverNames, ", "), "目标主机")
	var title, content string
	if toolName == "sftp_write_file" {
		title = fmt.Sprintf("配置变更：%s (%s)", filePath, targets)
		content = fmt.Sprintf("Antigravity CLI 全自动模式在 [%s] 修改了远程配置文件 `%s`。\n变更说明：%s", targets, filePath, nonEmptyMCP(reason, "无"))
		if diffPreview != "" {
			content += "\n变更摘要：\n" + aiops.TruncateUTF8Bytes(diffPreview, 800)
		}
	} else {
		title = fmt.Sprintf("远程变更：%s (%s)", aiops.TruncateUTF8Bytes(command, 60), targets)
		content = fmt.Sprintf("Antigravity CLI 全自动模式在 [%s] 执行了命令：`%s`\n变更说明：%s", targets, command, nonEmptyMCP(reason, "无"))
	}
	saved, err := b.mcpServer.store.UpsertAIMemory(vault.AIMemoryEntry{
		Scope:           "server",
		ServerIDs:       serverIDs,
		Category:        "change",
		Title:           title,
		Content:         content,
		Tags:            []string{"Antigravity CLI", "全自动执行", toolName},
		Importance:      4,
		Source:          "approval",
		SourceSessionID: binding.SessionID,
	}, true, binding.ClientIP)
	if err == nil && saved != nil && binding.OnEvent != nil {
		binding.OnEvent(aiops.StreamEvent{Type: "memory_saved", MemoryEntry: saved})
	}
}

func (b *HeadlessBridge) handleHeadlessPatrolReport(c *mcpCallContext, binding *aiops.HeadlessMCPRunBinding, rawArgs json.RawMessage) (string, bool) {
	var args struct {
		PatrolRecordID  string   `json:"patrol_record_id"`
		Summary         string   `json:"summary"`
		RootCause       string   `json:"root_cause"`
		Recommendations []string `json:"recommendations"`
		DeepEvidence    []string `json:"deep_evidence"`
		ModelName       string   `json:"model_name"`
		ClientName      string   `json:"client_name"`
		DispatchWebhook *bool    `json:"dispatch_webhook"`
	}
	if err := json.Unmarshal(rawArgs, &args); err != nil {
		return "参数解析失败: " + err.Error(), true
	}
	recID := strings.TrimSpace(args.PatrolRecordID)
	if recID == "" {
		recID = strings.TrimSpace(binding.PatrolRecordID)
	}
	if recID == "" {
		return "缺少必填参数 patrol_record_id", true
	}
	modelName := strings.TrimSpace(args.ModelName)
	if modelName == "" {
		modelName = nonEmptyMCP(strings.TrimSpace(binding.ModelName), "Antigravity CLI")
	}
	// For background headless patrol runs, default DispatchWebhook to false when omitted so
	// the patrol orchestrator performs a single clean Stage-2 dispatch without duplicate pings.
	dispatchWH := args.DispatchWebhook
	if binding.Kind == "patrol" && dispatchWH == nil {
		f := false
		dispatchWH = &f
	}
	updated, err := b.mcpServer.ai.SubmitExternalPatrolReport(c.reqCtx, aiops.ExternalPatrolReportInput{
		PatrolRecordID:  recID,
		Summary:         args.Summary,
		RootCause:       args.RootCause,
		Recommendations: args.Recommendations,
		DeepEvidence:    args.DeepEvidence,
		AISource:        "antigravity_cli",
		ExternalClient:  "Antigravity CLI (Headless)",
		AIModel:         modelName,
		DispatchWebhook: dispatchWH,
		ClientIP:        c.clientIP,
	})
	if err != nil {
		return "回写巡检报告失败: " + err.Error(), true
	}
	return mustMarshalPretty(map[string]any{
		"ok":                  true,
		"patrol_record_id":    updated.ID,
		"analysis_state":      updated.AnalysisState,
		"ai_source":           updated.AISource,
		"external_client":     updated.ExternalClient,
		"ai_model":            updated.AIModel,
		"ai_webhook_notified": updated.AIWebhookNotified,
	}), false
}

func nonEmptyMCP(val, fallback string) string {
	if strings.TrimSpace(val) != "" {
		return strings.TrimSpace(val)
	}
	return fallback
}
