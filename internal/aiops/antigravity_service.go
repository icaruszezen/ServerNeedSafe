package aiops

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/icaruszezen/ServerNeedSafe/internal/vault"
)

// SetHeadlessMCPBridge wires the internal loopback MCP bridge used strictly by local `agy` subprocesses.
func (s *Service) SetHeadlessMCPBridge(bridge HeadlessMCPBridge) {
	s.mu.Lock()
	s.headlessBridge = bridge
	s.mu.Unlock()
}

func (s *Service) getHeadlessMCPBridge() HeadlessMCPBridge {
	s.mu.Lock()
	b := s.headlessBridge
	s.mu.Unlock()
	return b
}

// AntigravityRunner returns the managed official Antigravity CLI runner.
func (s *Service) AntigravityRunner() *AntigravityRunner {
	return s.agy
}

// GetAntigravityCLIStatus returns live diagnostics for the official `agy` CLI installation,
// non-credential auth environment, workspace trust, and MCP permission whitelist.
func (s *Service) GetAntigravityCLIStatus(ctx context.Context, includeModels bool) AntigravityCLIStatus {
	cfg, _ := s.store.GetAntigravityCLIConfig()
	return s.agy.InspectStatus(ctx, cfg, includeModels)
}

// ListAntigravityCLIModels invokes `agy models` using optional transient overrides (e.g. unsaved binary_path).
func (s *Service) ListAntigravityCLIModels(ctx context.Context, binaryPathOverride string) ([]AntigravityModelOption, error) {
	cfg, _ := s.store.GetAntigravityCLIConfig()
	if strings.TrimSpace(binaryPathOverride) != "" {
		cfg.BinaryPath = strings.TrimSpace(binaryPathOverride)
	}
	return s.agy.ListModels(ctx, cfg)
}

// TestAntigravityCLI runs a minimal real `agy -p` probe with optional transient overrides.
func (s *Service) TestAntigravityCLI(ctx context.Context, override *vault.AntigravityCLIConfig) (*AntigravityCLITestResult, error) {
	cfg, _ := s.store.GetAntigravityCLIConfig()
	if override != nil {
		if strings.TrimSpace(override.BinaryPath) != "" {
			cfg.BinaryPath = strings.TrimSpace(override.BinaryPath)
		}
		if strings.TrimSpace(override.Model) != "" {
			cfg.Model = strings.TrimSpace(override.Model)
		}
		if override.Effort != "" {
			cfg.Effort = override.Effort
		}
	}
	return s.agy.TestConnection(ctx, cfg)
}

// ApplyAntigravityCLIPermissions safely appends ONLY `mcp(serverneedsafe_headless/*)` and the isolated
// workspace path to `~/.gemini/antigravity-cli/settings.json` and records an audit log entry.
func (s *Service) ApplyAntigravityCLIPermissions(ctx context.Context, clientIP string) (string, AntigravityCLIStatus, error) {
	settingsPath, err := s.agy.ApplySafePermissions()
	if err != nil {
		return "", s.GetAntigravityCLIStatus(ctx, false), err
	}
	s.store.RecordAudit(
		"ai.antigravity_cli_permissions",
		settingsPath,
		fmt.Sprintf("一键写入 Antigravity CLI 安全权限白名单 (%s) 与隔离工作区信任", agyHeadlessRequiredAllowRule),
		clientIP,
		true,
	)
	return settingsPath, s.GetAntigravityCLIStatus(ctx, false), nil
}

// CleanupAntigravitySession deletes the isolated workspace directory belonging to a deleted chat session.
func (s *Service) CleanupAntigravitySession(sessionID string) {
	if s != nil && s.agy != nil {
		s.agy.CleanupSessionWorkspace(sessionID)
	}
}

func (s *Service) completeTextPromptWithAntigravity(ctx context.Context, systemPrompt, userPrompt string) (string, string, error) {
	cfg, err := s.store.GetAntigravityCLIConfig()
	if err != nil {
		return "", "", err
	}
	if !cfg.Enabled {
		return "", "", fmt.Errorf("Antigravity CLI 无头运行时未启用")
	}

	var combined strings.Builder
	if strings.TrimSpace(systemPrompt) != "" {
		combined.WriteString("【任务角色与输出要求】\n")
		combined.WriteString(strings.TrimSpace(systemPrompt))
		combined.WriteString("\n\n")
	}
	combined.WriteString("【待分析内容】\n")
	combined.WriteString(strings.TrimSpace(userPrompt))

	res, err := s.agy.RunHeadless(ctx, cfg, AntigravityRunRequest{
		Prompt:       combined.String(),
		WorkspaceDir: filepath.Join(s.agy.WorkspaceRoot(), "vuln"),
		Model:        cfg.Model,
		Effort:       cfg.Effort,
		Timeout:      90 * time.Second,
		OutputJSON:   true,
	})
	if err != nil {
		return "", nonEmpty(cfg.Model, "Antigravity CLI"), err
	}
	modelLabel := nonEmpty(res.Model, nonEmpty(cfg.Model, "Antigravity CLI"))
	return strings.TrimSpace(res.Response), modelLabel, nil
}

// runAntigravityChatTurn executes one interactive AI Ops or Terminal Copilot turn using the official
// unmodified `agy -p --output-format stream-json` runtime bound to the private loopback MCP bridge.
// Caller MUST hold s.lockSession(sess.ID).
func (s *Service) runAntigravityChatTurn(
	ctx context.Context,
	sess *vault.AIChatSession,
	cfg vault.AntigravityCLIConfig,
	turnMessage string,
	clientIP string,
	emit func(StreamEvent),
) error {
	if emit == nil {
		emit = func(StreamEvent) {}
	}
	bridge := s.getHeadlessMCPBridge()
	if bridge == nil {
		return fmt.Errorf("内部无头 MCP 桥接服务尚未就绪，请重启 ServerNeedSafe 后重试")
	}

	var captureMu sync.Mutex
	var newApprovals []vault.AIPendingApproval
	var newRunbookProps []vault.AIRunbookProposal
	var newAgentsMDProps []vault.AIAgentsMDProposal

	mcpURL, mcpToken, revokeToken, err := bridge.RegisterRun(HeadlessMCPRunBinding{
		Kind:      "chat",
		SessionID: sess.ID,
		Mode:      sess.Mode,
		ServerIDs: slices.Clone(sess.ServerIDs),
		ClientIP:  clientIP,
		ModelName: nonEmpty(cfg.Model, "Antigravity CLI"),
		OnApproval: func(ap vault.AIPendingApproval) {
			captureMu.Lock()
			newApprovals = append(newApprovals, ap)
			captureMu.Unlock()
		},
		OnRunbookProp: func(prop vault.AIRunbookProposal) {
			captureMu.Lock()
			newRunbookProps = append(newRunbookProps, prop)
			captureMu.Unlock()
		},
		OnAgentsMDProp: func(prop vault.AIAgentsMDProposal) {
			captureMu.Lock()
			newAgentsMDProps = append(newAgentsMDProps, prop)
			captureMu.Unlock()
		},
		OnEvent: emit,
	})
	if err != nil {
		return err
	}
	defer revokeToken()

	agentsMDContent := ""
	if amd, aErr := s.store.GetAgentsMD(); aErr == nil && amd.Enabled {
		agentsMDContent = amd.Content
	}

	prompt := s.buildAntigravityChatPrompt(sess, turnMessage)
	wsDir := s.agy.SessionWorkspaceDir(sess.ID)
	timeout := time.Duration(cfg.TimeoutSec) * time.Second

	res, runErr := s.agy.RunHeadless(ctx, cfg, AntigravityRunRequest{
		Prompt:         prompt,
		WorkspaceDir:   wsDir,
		ConversationID: sess.AntigravityConversationID,
		Model:          cfg.Model,
		Effort:         cfg.Effort,
		Timeout:        timeout,
		OutputJSON:     false,
		MCPURL:         mcpURL,
		MCPToken:       mcpToken,
		Mode:           sess.Mode,
		IncludeSkills:  true,
		AgentsMD:       agentsMDContent,
		OnTextDelta: func(chunk string) {
			emit(StreamEvent{Type: "delta", Delta: chunk})
		},
		OnReasonDelta: func(chunk string) {
			emit(StreamEvent{Type: "reasoning_delta", ReasoningDelta: chunk})
		},
		OnToolStart: func(rec vault.AIToolCallRecord) {
			cp := rec
			emit(StreamEvent{Type: "tool_start", Tool: &cp})
		},
		OnToolResult: func(rec vault.AIToolCallRecord) {
			cp := rec
			emit(StreamEvent{Type: "tool_result", Tool: &cp})
		},
	})

	// Capture any proposals/approvals created during the turn even if interrupted halfway,
	// aligning approval ToolCallIDs to matching stream tool records so chat cards render inline.
	captureMu.Lock()
	if len(newApprovals) > 0 && res != nil && len(res.ToolCalls) > 0 {
		usedTC := make(map[int]bool)
		for i := range newApprovals {
			for ti := range res.ToolCalls {
				if usedTC[ti] {
					continue
				}
				if res.ToolCalls[ti].Status == "pending_approval" || res.ToolCalls[ti].Name == newApprovals[i].ToolName {
					newApprovals[i].ToolCallID = res.ToolCalls[ti].ID
					res.ToolCalls[ti].Status = "pending_approval"
					usedTC[ti] = true
					break
				}
			}
		}
	}
	if len(newApprovals) > 0 {
		sess.PendingApprovals = append(sess.PendingApprovals, newApprovals...)
	}
	if len(newRunbookProps) > 0 {
		sess.RunbookProposals = append(sess.RunbookProposals, newRunbookProps...)
	}
	if len(newAgentsMDProps) > 0 {
		sess.AgentsMDProposals = append(sess.AgentsMDProposals, newAgentsMDProps...)
	}
	captureMu.Unlock()

	sess.Engine = vault.ActiveProviderAntigravityCLI
	if res != nil && strings.TrimSpace(res.ConversationID) != "" {
		sess.AntigravityConversationID = strings.TrimSpace(res.ConversationID)
	}

	if runErr != nil {
		if errors.Is(context.Cause(ctx), errSessionRunDeleted) {
			return runErr
		}
		// Preserve any completed/in-flight tool traces, partial response, and a durable error notice
		// in the conversation timeline so a timeout or CLI failure never leaves the chat blank.
		var toolCalls []vault.AIToolCallRecord
		var partialResp string
		var partialReason string
		var usage *vault.AITokenUsage
		if res != nil {
			toolCalls = slices.Clone(res.ToolCalls)
			for i := range toolCalls {
				if toolCalls[i].Status == "running" {
					toolCalls[i].Status = "interrupted"
					if strings.TrimSpace(toolCalls[i].Output) == "" {
						toolCalls[i].Output = "本轮无头执行因超时或中断而中止，未收到该步完整返回"
					}
				}
			}
			partialResp = strings.TrimSpace(res.Response)
			partialReason = strings.TrimSpace(res.ReasoningContent)
			usage = res.Usage
		}

		isUserCancel := errors.Is(runErr, context.Canceled) || errors.Is(ctx.Err(), context.Canceled)
		hasPartialProgress := partialResp != "" || partialReason != "" || len(toolCalls) > 0 || len(newApprovals) > 0

		if !isUserCancel || hasPartialProgress {
			var content strings.Builder
			if partialResp != "" {
				content.WriteString(partialResp)
				content.WriteString("\n\n---\n\n")
			}
			if isUserCancel {
				content.WriteString("⚠️ **本次无头生成已中止**：已保留上方已完成的取证轨迹。")
			} else {
				content.WriteString("⚠️ **Antigravity CLI 无头执行中断**\n\n")
				content.WriteString(runErr.Error())
				var hlErr *AntigravityHeadlessError
				if errors.As(runErr, &hlErr) && hlErr.TimedOut && sess.AntigravityConversationID != "" {
					content.WriteString("\n\n> 提示：已保留本轮会话上下文与上述已执行工具轨迹，您可以直接回复「继续」让其基于已有取证继续输出最终结论。")
				}
			}

			sess.Messages = append(sess.Messages, vault.AIChatMessage{
				ID:               uuid.NewString(),
				Role:             "assistant",
				Content:          content.String(),
				ReasoningContent: partialReason,
				Usage:            usage,
				ToolCalls:        toolCalls,
				IsError:          true,
				Timestamp:        time.Now().UTC(),
			})
			if err := s.store.SaveAISession(*sess); err == nil {
				emit(StreamEvent{Type: "session_sync", Session: sess, Usage: usage})
			}
		} else if len(newApprovals) > 0 || (res != nil && res.ConversationID != "") {
			_ = s.store.SaveAISession(*sess)
			emit(StreamEvent{Type: "session_sync", Session: sess, Usage: usage})
		} else {
			emit(StreamEvent{Type: "session_sync", Session: sess, Usage: usage})
		}
		return runErr
	}

	if errors.Is(context.Cause(ctx), errSessionRunDeleted) {
		return ctx.Err()
	}

	assistantText := strings.TrimSpace(res.Response)
	if assistantText == "" {
		switch {
		case len(newApprovals) > 0:
			assistantText = "已生成待审批变更卡片，请确认后点击「批准执行」或「拒绝」。"
		case len(res.ToolCalls) > 0:
			assistantText = "已完成上述工具取证操作，但 Antigravity CLI 未返回最终文本总结；您可以直接回复「请汇总上述排查结论」继续。"
		default:
			assistantText = "Antigravity CLI 已完成运行但未返回文本内容，请检查模型配置或重试。"
		}
	}

	assistantMsg := vault.AIChatMessage{
		ID:               uuid.NewString(),
		Role:             "assistant",
		Content:          assistantText,
		ReasoningContent: res.ReasoningContent,
		Usage:            res.Usage,
		ToolCalls:        res.ToolCalls,
		Timestamp:        time.Now().UTC(),
	}
	sess.Messages = append(sess.Messages, assistantMsg)
	if err := s.store.SaveAISession(*sess); err != nil {
		return err
	}

	emit(StreamEvent{Type: "session_sync", Session: sess, Usage: res.Usage})
	emit(StreamEvent{Type: "done", Session: sess, Usage: res.Usage})
	return nil
}

func (s *Service) buildAntigravityChatPrompt(sess *vault.AIChatSession, turnMessage string) string {
	servers, _ := s.store.ListServers()
	srvByID := make(map[string]vault.ServerView, len(servers))
	for _, srv := range servers {
		srvByID[srv.ID] = srv
	}

	var sb strings.Builder
	modeLabels := map[vault.AIExecutionMode]string{
		vault.AIModeSuggest:    "suggest（参谋模式：仅只读查态势并提交审批建议）",
		vault.AIModeStandard:   "standard（标准托管：只读自动诊断，变更走 HITL 审批卡片）",
		vault.AIModeAutonomous: "autonomous（全自动模式：非熔断变更可直接执行，毁灭性命令仍硬拦截）",
	}
	modeDesc := modeLabels[sess.Mode]
	if modeDesc == "" {
		modeDesc = modeLabels[vault.AIModeStandard]
	}

	sb.WriteString("[ServerNeedSafe 会话上下文]\n")
	sb.WriteString("- 执行模式: " + modeDesc + "\n")
	if len(sess.ServerIDs) > 0 {
		var targets []string
		for _, sid := range sess.ServerIDs {
			if srv, ok := srvByID[sid]; ok {
				targets = append(targets, fmt.Sprintf("%s (id=%s, %s:%d, OS=%s)", srv.Name, srv.ID, srv.Host, srv.Port, nonEmpty(srv.LastOSInfo, "未知")))
			} else {
				targets = append(targets, sid)
			}
		}
		sb.WriteString("- 当前聚焦受管服务器: " + strings.Join(targets, "; ") + "\n")
	} else {
		sb.WriteString(fmt.Sprintf("- 当前聚焦受管服务器: 未单独限定（共纳管 %d 台主机，可调用 list_servers 查看）\n", len(servers)))
	}

	// First turn on Antigravity CLI: provide concise prior history summary if this session previously ran on HTTP API.
	if sess.AntigravityConversationID == "" {
		sb.WriteString("- 工具约束: 请仅通过 `" + vault.AntigravityHeadlessMCPServerName + "` MCP 工具访问受管服务器、监控态势、主机画像与记忆；严禁执行任何宿主机本地命令或读写宿主机本地文件。\n")
		priorCount := len(sess.Messages) - 1 // exclude the newly appended user message
		if priorCount > 0 {
			sb.WriteString("\n[此前对话背景摘要（由其他引擎切换而来）]\n")
			startIdx := max(0, priorCount-6)
			for i := startIdx; i < priorCount; i++ {
				m := sess.Messages[i]
				if m.Role != "user" && m.Role != "assistant" {
					continue
				}
				body := strings.TrimSpace(m.Content)
				if body == "" {
					continue
				}
				sb.WriteString(fmt.Sprintf("- %s: %s\n", m.Role, truncateStr(body, 600)))
			}
		}
	}

	sb.WriteString("\n[管理员本轮指令]\n")
	sb.WriteString(strings.TrimSpace(turnMessage))
	return sb.String()
}

// enrichPatrolWithAntigravityCLI runs official `agy -p` connected to the private loopback MCP bridge
// (strictly read-only + submit_patrol_report + HITL propose_change_plan) to forensically diagnose patrol anomalies.
// On failure or timeout before `submit_patrol_report`, it returns any redacted partial forensic tool traces collected.
func (s *Service) enrichPatrolWithAntigravityCLI(ctx context.Context, rec *vault.PatrolRecord) ([]string, error) {
	cfg, err := s.store.GetAntigravityCLIConfig()
	if err != nil {
		return nil, err
	}
	if !cfg.Enabled {
		return nil, fmt.Errorf("Antigravity CLI 无头运行时未启用")
	}
	bridge := s.getHeadlessMCPBridge()
	if bridge == nil {
		return nil, fmt.Errorf("内部无头 MCP 桥接服务尚未就绪")
	}

	serverIDs := make([]string, 0, len(rec.Findings))
	for _, f := range rec.Findings {
		if f.ServerID != "" {
			serverIDs = append(serverIDs, f.ServerID)
		}
	}

	mcpURL, mcpToken, revokeToken, err := bridge.RegisterRun(HeadlessMCPRunBinding{
		Kind:           "patrol",
		Mode:           vault.AIModeStandard, // Enforced strictly non-autonomous for background patrols
		ServerIDs:      serverIDs,
		PatrolRecordID: rec.ID,
		ClientIP:       "patrol-antigravity-cli",
		ModelName:      nonEmpty(cfg.Model, "Antigravity CLI"),
	})
	if err != nil {
		return nil, err
	}
	defer revokeToken()

	agentsMDContent := ""
	if amd, aErr := s.store.GetAgentsMD(); aErr == nil && amd.Enabled {
		agentsMDContent = amd.Content
	}

	prompt := buildAntigravityPatrolPrompt(rec)
	patrolTimeout := time.Duration(cfg.PatrolTimeoutSec) * time.Second
	if patrolTimeout < 60*time.Second {
		patrolTimeout = 480 * time.Second
	}

	wsDir := s.agy.PatrolWorkspaceDir(rec.ID)
	defer s.agy.CleanupPatrolWorkspace(rec.ID)

	res, runErr := s.agy.RunHeadless(ctx, cfg, AntigravityRunRequest{
		Prompt:        prompt,
		WorkspaceDir:  wsDir,
		Model:         cfg.Model,
		Effort:        cfg.Effort,
		Timeout:       patrolTimeout,
		OutputJSON:    false,
		MCPURL:        mcpURL,
		MCPToken:      mcpToken,
		Mode:          vault.AIModeStandard,
		IncludeSkills: true,
		AgentsMD:      agentsMDContent,
	})

	// Always check the store BEFORE inspecting runErr: if `agy` already called `submit_patrol_report`
	// and only timed out or exited non-zero during post-report memory wrap-up, preserve the completed report!
	if latest, gErr := s.store.GetPatrolRecord(rec.ID); gErr == nil && latest != nil && latest.AIAnalyzed {
		*rec = *latest
		return nil, nil
	}

	partialEvidence := extractPartialPatrolEvidence(res)
	if runErr != nil {
		return partialEvidence, runErr
	}

	// Fallback parser: if agy responded cleanly in text/JSON without invoking submit_patrol_report,
	// still persist its conclusion onto the patrol record so no insight is lost.
	raw := ""
	if res != nil {
		raw = strings.TrimSpace(res.Response)
	}
	if raw == "" {
		return partialEvidence, fmt.Errorf("Antigravity CLI 完成运行但未回写巡检报告且输出为空")
	}

	summary := ""
	rootCause := ""
	var recommendations []string

	trimmedJSON := strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(strings.TrimPrefix(raw, "```json"), "```"), "```"))
	var parsed struct {
		Summary         string   `json:"summary"`
		RootCause       string   `json:"root_cause"`
		Recommendations []string `json:"recommendations"`
	}
	if json.Unmarshal([]byte(trimmedJSON), &parsed) == nil && strings.TrimSpace(parsed.Summary) != "" {
		summary = strings.TrimSpace(parsed.Summary)
		rootCause = strings.TrimSpace(parsed.RootCause)
		recommendations = parsed.Recommendations
	} else {
		firstLine := strings.SplitN(raw, "\n", 2)[0]
		summary = truncateStr(strings.TrimSpace(strings.TrimLeft(firstLine, "#*- ")), 140)
		rootCause = truncateStr(raw, 4000)
	}

	markUnread := rec.Status != "healthy"
	modelName := nonEmpty(cfg.Model, "Antigravity CLI")
	if res != nil && strings.TrimSpace(res.Model) != "" {
		modelName = strings.TrimSpace(res.Model)
	}
	updated, uErr := s.store.UpdatePatrolRecordAnalysis(rec.ID, vault.PatrolAnalysisUpdate{
		AnalysisState:       "completed",
		AISource:            "antigravity_cli",
		ExternalClient:      "Antigravity CLI (Headless)",
		AIModel:             modelName,
		AISummary:           summary,
		AIRootCause:         rootCause,
		AIRecommendations:   recommendations,
		DeepEvidence:        partialEvidence,
		ReplaceDeepEvidence: true,
		MarkUnread:          &markUnread,
	}, "patrol-antigravity-cli")
	if uErr != nil {
		return partialEvidence, uErr
	}
	*rec = *updated
	return nil, nil
}

func buildAntigravityPatrolPrompt(rec *vault.PatrolRecord) string {
	var anomalous []vault.PatrolFinding
	var healthyNames []string
	var anomalousIDs []string
	for _, f := range rec.Findings {
		if !f.Reachable || len(f.Anomalies) > 0 || (f.Severity != "" && f.Severity != "healthy") {
			anomalous = append(anomalous, f)
			if f.ServerID != "" {
				anomalousIDs = append(anomalousIDs, f.ServerID)
			}
		} else {
			healthyNames = append(healthyNames, fmt.Sprintf("%s (%s)", f.ServerName, f.Host))
		}
	}

	if len(anomalous) == 0 {
		evidenceBytes, _ := json.MarshalIndent(rec.Findings, "", "  ")
		return fmt.Sprintf(`请作为 ServerNeedSafe 资深 SRE 完成本次后台只读巡检汇总研判任务：
- 巡检记录 ID: %s
- 总体状态: %s（正常 %d 台 / 预警 %d 台 / 严重 %d 台）

请严格按以下高效 SOP 执行（严禁操作宿主机本地 Shell/文件，仅使用 %s MCP 工具）：
1. 本巡检单已由系统自动分配，**无需**调用 claim_patrol 或 list_patrol_records。
2. 当前所有主机指标均在基线范围内，无需逐台执行冗余 SSH 探测；可快速查阅 get_ops_context（可选）后，**立即调用** submit_patrol_report(patrol_record_id=%q, summary=..., root_cause=..., deep_evidence=[...], recommendations=[...], dispatch_webhook=false) 回写简洁的健康巡检总结。

各主机初始巡检发现 JSON:
%s`, rec.ID, rec.Status, rec.HealthyCount, rec.WarningCount, rec.CriticalCount, vault.AntigravityHeadlessMCPServerName, rec.ID, string(evidenceBytes))
	}

	anomalousBytes, _ := json.MarshalIndent(anomalous, "", "  ")
	healthyLine := "无"
	if len(healthyNames) > 0 {
		healthyLine = strings.Join(healthyNames, "、")
	}
	return fmt.Sprintf(`请作为 ServerNeedSafe 资深 SRE 接管本次后台只读安全与健康巡检研判任务：
- 巡检记录 ID: %s
- 总体状态: %s（正常 %d 台 / 预警 %d 台 / 严重 %d 台）
- 需重点排查的异常主机 server_ids: %s
- 其余健康主机（%d 台，指标正常无需重复探测）: %s

请严格按以下高效 SOP 执行（严禁操作宿主机本地 Shell/文件，仅使用 %s MCP 工具）：
1. 本巡检单已由系统直接分配并锁定，**无需**调用 claim_patrol 或 list_patrol_records。
2. 先调用 1 次 get_ops_context（仅传入异常主机 server_ids）查阅全局 AGENTS.md、受检主机画像（已知业务端口与避坑红线）及长期记忆。
3. **仅针对异常/不可达主机**执行精准轻量只读取证（区分 Linux 与 macOS 命令）：尽量合并为 1～2 次 exec_readonly_ssh 批量调用，所有日志/进程命令务必加时间窗口或行数上限（如 tail -n 40、--since "1 hour ago"、head -n 30），避免慢查询或逐台探测健康主机。
4. 拿到确凿证据后，**务必第一时间优先调用** submit_patrol_report(patrol_record_id=%q, summary=..., root_cause=..., deep_evidence=[...], recommendations=[...], dispatch_webhook=false) 将结构化研判结论落盘，防止在后续收尾阶段超时丢失报告。
5. 报告提交完成后，再按需轻量调用 update_host_memory / save_memory 沉淀新知识（严禁含凭据），或对明确安全的线上修复调用 propose_change_plan 提交 HITL 审批计划（绝不自动执行变更）。

异常主机初始巡检发现 JSON:
%s`,
		rec.ID,
		rec.Status,
		rec.HealthyCount,
		rec.WarningCount,
		rec.CriticalCount,
		strings.Join(anomalousIDs, ", "),
		len(healthyNames),
		healthyLine,
		vault.AntigravityHeadlessMCPServerName,
		rec.ID,
		string(anomalousBytes),
	)
}

func extractPartialPatrolEvidence(res *AntigravityRunResult) []string {
	if res == nil {
		return nil
	}
	var out []string
	for _, tc := range res.ToolCalls {
		if len(out) >= 6 {
			break
		}
		if tc.Name == "submit_patrol_report" && tc.Status == "completed" {
			continue
		}
		label := strings.TrimSpace(tc.Summary)
		if label == "" {
			label = nonEmpty(strings.TrimSpace(tc.Name), "工具调用")
		}
		statusLabel := "已执行"
		switch tc.Status {
		case "running", "interrupted":
			statusLabel = "中断时执行中"
		case "error":
			statusLabel = "执行异常"
		case "blocked":
			statusLabel = "安全拦截"
		}
		entry := fmt.Sprintf("[%s] %s", statusLabel, label)
		snippet := strings.Join(strings.Fields(strings.TrimSpace(vault.RedactSensitiveText(tc.Output))), " ")
		if snippet != "" {
			entry += " -> " + truncateStr(snippet, 160)
		}
		out = append(out, entry)
	}
	if partialResp := strings.Join(strings.Fields(strings.TrimSpace(vault.RedactSensitiveText(res.Response))), " "); partialResp != "" {
		out = append(out, "中断前部分研判输出: "+truncateStr(partialResp, 220))
	}
	return out
}
