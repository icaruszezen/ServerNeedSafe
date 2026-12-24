package api

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/icaruszezen/ServerNeedSafe/internal/aiops"
	"github.com/icaruszezen/ServerNeedSafe/internal/mcp"
	"github.com/icaruszezen/ServerNeedSafe/internal/monitor"
	"github.com/icaruszezen/ServerNeedSafe/internal/vault"
)

// ============================================================================
// 7x24 Server Status Monitoring & Time-Series Telemetry Handlers
// ============================================================================

func (s *Server) handleGetMonitorOverview(w http.ResponseWriter, r *http.Request) {
	ov, err := s.cfg.Store.GetMonitorOverview()
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"settings": ov.Settings,
		"kpi":      ov.KPI,
		"nodes":    ov.Nodes,
		"alerts":   ov.Alerts,
		"runtime":  s.cfg.Monitor.Status(),
	})
}

func (s *Server) handleGetServerMonitorDetail(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.URL.Query().Get("id"))
	rng := strings.TrimSpace(r.URL.Query().Get("range"))
	detail, err := s.cfg.Store.GetServerMonitorDetail(id, monitor.ParseHistoryRange(rng))
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"detail":  detail,
		"runtime": s.cfg.Monitor.Status(),
	})
}

func (s *Server) handleCollectAllMonitor(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ServerIDs []string `json:"server_ids"`
	}
	_ = decodeJSON(r, &req, 64*1024)
	snaps, err := s.cfg.Monitor.CollectAllNow(r.Context(), req.ServerIDs, extractClientIP(r))
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":        true,
		"count":     len(snaps),
		"snapshots": snaps,
		"runtime":   s.cfg.Monitor.Status(),
	})
}

func (s *Server) handleCollectServerMonitor(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID               string `json:"id"`
		TrustFingerprint string `json:"trust_fingerprint"`
	}
	if err := decodeJSON(r, &req, 64*1024); err != nil {
		writeError(w, http.StatusBadRequest, "BAD_JSON", "采集请求格式错误")
		return
	}
	snap, err := s.cfg.Monitor.CollectServerNow(r.Context(), req.ID, req.TrustFingerprint, extractClientIP(r))
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":       true,
		"snapshot": snap,
		"runtime":  s.cfg.Monitor.Status(),
	})
}

func (s *Server) handleAcceptPortBaseline(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID string `json:"id"`
	}
	if err := decodeJSON(r, &req, 32*1024); err != nil {
		writeError(w, http.StatusBadRequest, "BAD_JSON", "端口基线请求格式错误")
		return
	}
	base, err := s.cfg.Store.AcceptServerPortBaseline(req.ID, extractClientIP(r))
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":            true,
		"port_baseline": base,
	})
}

func (s *Server) handleUpdatePortDriftIgnore(w http.ResponseWriter, r *http.Request) {
	var req vault.PortDriftIgnoreMutation
	if err := decodeJSON(r, &req, 32*1024); err != nil {
		writeError(w, http.StatusBadRequest, "BAD_JSON", "端口漂移忽略规则请求格式错误")
		return
	}
	res, err := s.cfg.Store.UpdatePortDriftIgnoreRule(req, extractClientIP(r))
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":     true,
		"result": res,
	})
}

func (s *Server) handleAcceptSecurityBaseline(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID string `json:"id"`
	}
	if err := decodeJSON(r, &req, 32*1024); err != nil {
		writeError(w, http.StatusBadRequest, "BAD_JSON", "安全基线请求格式错误")
		return
	}
	base, err := s.cfg.Store.AcceptServerSecurityBaseline(req.ID, extractClientIP(r))
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                true,
		"security_baseline": base,
	})
}

func (s *Server) handleUpdateSSHLoginIPBaseline(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ServerID string `json:"server_id"`
		IP       string `json:"ip"`
		Action   string `json:"action"`
	}
	if err := decodeJSON(r, &req, 32*1024); err != nil {
		writeError(w, http.StatusBadRequest, "BAD_JSON", "SSH 登录 IP 基线请求格式错误")
		return
	}
	res, err := s.cfg.Store.UpdateServerSSHLoginIPBaseline(req.ServerID, req.IP, req.Action, extractClientIP(r))
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":     true,
		"result": res,
	})
}

func (s *Server) handleTestMonitorWebhook(w http.ResponseWriter, r *http.Request) {
	var req struct {
		WebhookURL            string `json:"webhook_url"`
		ReuseAIPatrolWebhooks *bool  `json:"reuse_ai_patrol_webhooks"`
	}
	if err := decodeJSON(r, &req, 32*1024); err != nil {
		writeError(w, http.StatusBadRequest, "BAD_JSON", "Webhook 测试参数格式错误")
		return
	}
	urlVal := strings.TrimSpace(req.WebhookURL)
	reuseAI := false
	if req.ReuseAIPatrolWebhooks != nil {
		reuseAI = *req.ReuseAIPatrolWebhooks
	} else if stored, _, err := s.cfg.Store.GetMonitorPolicy(); err == nil {
		reuseAI = stored.ReuseAIPatrolWebhooks
		if urlVal == "" {
			urlVal = stored.WebhookURL
		}
	}
	ctx, cancel := context.WithTimeout(r.Context(), 12*time.Second)
	defer cancel()
	if err := s.cfg.Monitor.TestWebhook(ctx, urlVal, reuseAI, extractClientIP(r)); err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"runtime": s.cfg.Monitor.Status(),
	})
}

func (s *Server) handleListMonitorAlerts(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	status := strings.TrimSpace(q.Get("status"))
	serverID := strings.TrimSpace(q.Get("server_id"))
	severity := strings.TrimSpace(strings.ToLower(q.Get("severity")))
	category := strings.TrimSpace(strings.ToLower(q.Get("category")))
	search := strings.TrimSpace(strings.ToLower(q.Get("search")))
	limit, _ := strconv.Atoi(q.Get("limit"))
	if limit <= 0 {
		limit = 300
	}

	allAlerts, err := s.cfg.Store.ListMonitorAlerts("", "", 0)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	summary := monitor.BuildAlertSummary(allAlerts, "")
	var scopedSummary *monitor.AlertSummaryStats
	if serverID != "" {
		sc := monitor.BuildAlertSummary(allAlerts, serverID)
		scopedSummary = &sc
	}

	filtered := make([]vault.MonitorAlert, 0, min(len(allAlerts), limit))
	for _, al := range allAlerts {
		if serverID != "" && al.ServerID != serverID {
			continue
		}
		switch status {
		case "active":
			if al.Status == vault.AlertStatusResolved {
				continue
			}
		case string(vault.AlertStatusFiring), string(vault.AlertStatusAcknowledged), string(vault.AlertStatusResolved):
			if string(al.Status) != status {
				continue
			}
		}
		if severity != "" && severity != "all" && strings.ToLower(string(al.Severity)) != severity {
			continue
		}
		if category != "" && category != "all" && monitor.RuleCategoryForKind(al.RuleKind) != category {
			continue
		}
		if search != "" {
			hay := strings.ToLower(al.Title + " " + al.Detail + " " + al.ServerName + " " + al.Host + " " + al.RuleName + " " + al.RuleKind + " " + al.MetricText + " " + vault.IPGeoSearchText(al.IPGeos))
			if !strings.Contains(hay, search) {
				continue
			}
		}
		filtered = append(filtered, al)
		if len(filtered) >= limit {
			break
		}
	}

	snapshots := s.cfg.Store.GetLatestMonitorSnapshotsMap()
	portBaselines := s.cfg.Store.GetPortBaselinesMap()
	runbooks, _ := s.cfg.Store.ListRunbooks()
	enriched := monitor.EnrichAlertsWithBaselines(filtered, snapshots, portBaselines, runbooks)

	payload := map[string]any{
		"alerts":  enriched,
		"summary": summary,
	}
	if scopedSummary != nil {
		payload["scoped_summary"] = scopedSummary
	}
	writeJSON(w, http.StatusOK, payload)
}

func (s *Server) handleAckMonitorAlert(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID string `json:"id"`
	}
	if err := decodeJSON(r, &req, 32*1024); err != nil {
		writeError(w, http.StatusBadRequest, "BAD_JSON", "确认告警参数格式错误")
		return
	}
	al, err := s.cfg.Store.AcknowledgeMonitorAlert(req.ID, extractClientIP(r))
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":    true,
		"alert": al,
	})
}

func (s *Server) handleAckMonitorAlertsBulk(w http.ResponseWriter, r *http.Request) {
	var req struct {
		IDs      []string `json:"ids"`
		ServerID string   `json:"server_id"`
	}
	if err := decodeJSON(r, &req, 128*1024); err != nil {
		writeError(w, http.StatusBadRequest, "BAD_JSON", "批量确认告警参数格式错误")
		return
	}
	acked, err := s.cfg.Store.AcknowledgeMonitorAlertsBulk(req.IDs, strings.TrimSpace(req.ServerID), extractClientIP(r))
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":           true,
		"acknowledged": acked,
	})
}

func (s *Server) handleResolveMonitorAlert(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID string `json:"id"`
	}
	if err := decodeJSON(r, &req, 32*1024); err != nil {
		writeError(w, http.StatusBadRequest, "BAD_JSON", "解决告警参数格式错误")
		return
	}
	al, err := s.cfg.Store.ResolveMonitorAlert(strings.TrimSpace(req.ID), extractClientIP(r))
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":    true,
		"alert": al,
	})
}

func (s *Server) handleClearResolvedMonitorAlerts(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ServerID string `json:"server_id"`
	}
	_ = decodeJSON(r, &req, 32*1024)
	removed, err := s.cfg.Store.ClearResolvedMonitorAlertsForServer(strings.TrimSpace(req.ServerID), extractClientIP(r))
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"removed": removed,
	})
}

func (s *Server) handleGetMonitorPolicy(w http.ResponseWriter, r *http.Request) {
	settings, rules, err := s.cfg.Store.GetMonitorPolicy()
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"settings":                            settings,
		"rules":                               rules,
		"runtime":                             s.cfg.Monitor.Status(),
		"default_port_drift_ignore_processes": vault.DefaultPortDriftIgnoreProcesses(),
	})
}

func (s *Server) handleUpdateMonitorPolicy(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Settings vault.MonitorSettings    `json:"settings"`
		Rules    []vault.MonitorAlertRule `json:"rules"`
	}
	if err := decodeJSON(r, &req, 256*1024); err != nil {
		writeError(w, http.StatusBadRequest, "BAD_JSON", "监控策略参数格式错误")
		return
	}
	settings, rules, err := s.cfg.Store.UpdateMonitorPolicy(req.Settings, req.Rules, extractClientIP(r))
	if err != nil {
		writeDomainError(w, err)
		return
	}
	s.cfg.Monitor.OnPolicyUpdated(settings)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":       true,
		"settings": settings,
		"rules":    rules,
		"runtime":  s.cfg.Monitor.Status(),
	})
}

func (s *Server) handleClearMonitorHistory(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ServerID string `json:"server_id"`
	}
	_ = decodeJSON(r, &req, 32*1024)
	if err := s.cfg.Store.ClearMonitorHistory(req.ServerID, extractClientIP(r)); err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleExportMonitorHistory(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	format := strings.TrimSpace(q.Get("format"))
	serverID := strings.TrimSpace(q.Get("server_id"))
	rng := strings.TrimSpace(q.Get("range"))
	raw, filename, contentType, err := monitor.ExportHistory(s.cfg.Store, format, serverID, rng, extractClientIP(r))
	if err != nil {
		writeDomainError(w, err)
		return
	}
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("X-Filename", filename)
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", filename))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(raw)
}

// ============================================================================
// 7x24 AI Ops Agent, SSE Streaming, Hybrid Memory, Runbooks & Scheduled Patrol
// ============================================================================

func (s *Server) handleGetAIOverview(w http.ResponseWriter, r *http.Request) {
	scope := strings.TrimSpace(r.URL.Query().Get("scope"))
	activeID, defaultMode, providers, patrolCfg, err := s.cfg.Store.GetAISettingsView()
	if err != nil {
		writeDomainError(w, err)
		return
	}
	agentsMD, err := s.cfg.Store.GetAgentsMD()
	if err != nil {
		writeDomainError(w, err)
		return
	}
	memoryCfg, err := s.cfg.Store.GetAIMemoryConfig()
	if err != nil {
		writeDomainError(w, err)
		return
	}
	hostMemories, err := s.cfg.Store.ListHostMemories()
	if err != nil {
		writeDomainError(w, err)
		return
	}
	longMemories, err := s.cfg.Store.ListAIMemories()
	if err != nil {
		writeDomainError(w, err)
		return
	}
	runbooks, err := s.cfg.Store.ListRunbooks()
	if err != nil {
		writeDomainError(w, err)
		return
	}
	sessions, err := s.cfg.Store.ListAISessions(scope)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	if s.cfg.AI != nil {
		s.cfg.AI.EnrichSessionSummaries(sessions)
	}
	records, unread, _ := s.cfg.Store.ListPatrolRecords(20, false)
	patrolStatus := s.cfg.AI.GetPatrolStatus()
	patrolStatus.UnreadAlerts = unread

	mcpCfg, _ := s.cfg.Store.GetMCPConfigView()
	mcpRuntime := s.buildMCPRuntimeStatus(r, mcpCfg)
	extApprovals, pendingExtAp, _ := s.cfg.Store.ListExternalApprovals("all", 60)
	agyCfg, _ := s.cfg.Store.GetAntigravityCLIConfig()
	agyCtx, agyCancel := context.WithTimeout(r.Context(), 5*time.Second)
	agyStatus := s.cfg.AI.GetAntigravityCLIStatus(agyCtx, false)
	agyCancel()

	writeJSON(w, http.StatusOK, map[string]any{
		"active_provider_id":         activeID,
		"default_mode":               defaultMode,
		"providers":                  providers,
		"antigravity_cli":            agyCfg,
		"antigravity_cli_status":     agyStatus,
		"presets":                    aiops.BuiltinProviderPresets(),
		"model_catalog":              s.cfg.AI.GetModelCatalogOverview(),
		"agents_md":                  agentsMD,
		"agents_md_template":         vault.DefaultAgentsMDTemplate(),
		"memory_config":              memoryCfg,
		"patrol_config":              patrolCfg,
		"patrol_status":              patrolStatus,
		"patrol_records":             records,
		"mcp_config":                 mcpCfg,
		"mcp_runtime":                mcpRuntime,
		"external_approvals":         extApprovals,
		"pending_external_approvals": pendingExtAp,
		"skill_markdown":             mcp.StandardPatrolSkillMarkdown(mcpRuntime.EffectiveEndpointURL),
		"host_memories":              hostMemories,
		"memories":                   longMemories,
		"runbooks":                   runbooks,
		"sessions":                   sessions,
		"active_runs":                s.cfg.AI.ListActiveSessionRuns(),
	})
}

func (s *Server) handleUpsertAIProvider(w http.ResponseWriter, r *http.Request) {
	var in vault.AIProviderMutationInput
	if err := decodeJSON(r, &in, 128*1024); err != nil {
		writeError(w, http.StatusBadRequest, "BAD_JSON", "AI 模型配置参数格式错误")
		return
	}
	provView, activeID, err := s.cfg.Store.UpsertAIProvider(in, extractClientIP(r))
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"provider":           provView,
		"active_provider_id": activeID,
	})
}

func (s *Server) handleSetActiveAIProvider(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ProviderID  string                `json:"provider_id"`
		DefaultMode vault.AIExecutionMode `json:"default_mode"`
	}
	if err := decodeJSON(r, &req, 64*1024); err != nil {
		writeError(w, http.StatusBadRequest, "BAD_JSON", "切换活跃模型参数格式错误")
		return
	}
	if err := s.cfg.Store.SetActiveAIProvider(req.ProviderID, req.DefaultMode, extractClientIP(r)); err != nil {
		writeDomainError(w, err)
		return
	}
	activeID, defMode, _, _, _ := s.cfg.Store.GetAISettingsView()
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                 true,
		"active_provider_id": activeID,
		"default_mode":       defMode,
	})
}

func (s *Server) handleDeleteAIProvider(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	activeID, err := s.cfg.Store.DeleteAIProvider(id, extractClientIP(r))
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                 true,
		"active_provider_id": activeID,
	})
}

func (s *Server) handleTestAIProvider(w http.ResponseWriter, r *http.Request) {
	var req vault.AIProviderMutationInput
	if err := decodeJSON(r, &req, 128*1024); err != nil {
		writeError(w, http.StatusBadRequest, "BAD_JSON", "测试连接参数格式错误")
		return
	}
	cfg, err := s.cfg.Store.ResolveAIProviderForTransientCall(req)
	if req.APIKey != nil {
		*req.APIKey = ""
	}
	if err != nil {
		writeDomainError(w, err)
		return
	}
	defer func() {
		cfg.APIKey = ""
		cfg.CustomHeaders = nil
	}()
	if cfg.BaseURL == "" || cfg.Model == "" {
		writeDomainError(w, fmt.Errorf("%w: 请填写接口地址与模型名称", vault.ErrInvalidInput))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 50*time.Second)
	defer cancel()
	res, err := s.cfg.AI.LLM().TestConnectionDetailed(ctx, *cfg)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                true,
		"latency_ms":        res.LatencyMs,
		"first_token_ms":    res.FirstTokenMs,
		"reply":             res.Reply,
		"reasoning_preview": res.ReasoningPreview,
		"protocol":          res.Protocol,
		"model":             res.Model,
		"usage":             res.Usage,
	})
}

func (s *Server) handleFetchAIProviderModels(w http.ResponseWriter, r *http.Request) {
	var req vault.AIProviderMutationInput
	if err := decodeJSON(r, &req, 128*1024); err != nil {
		writeError(w, http.StatusBadRequest, "BAD_JSON", "拉取模型列表参数格式错误")
		return
	}
	cfg, err := s.cfg.Store.ResolveAIProviderForTransientCall(req)
	if req.APIKey != nil {
		*req.APIKey = ""
	}
	if err != nil {
		writeDomainError(w, err)
		return
	}
	defer func() {
		cfg.APIKey = ""
		cfg.CustomHeaders = nil
	}()
	if cfg.BaseURL == "" {
		writeDomainError(w, fmt.Errorf("%w: 请先填写 API Base URL", vault.ErrInvalidInput))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
	defer cancel()
	models, err := s.cfg.AI.FetchProviderModels(ctx, *cfg)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":     true,
		"count":  len(models),
		"models": models,
	})
}

func (s *Server) handleSyncAIModelCatalog(w http.ResponseWriter, r *http.Request) {
	var req struct {
		CustomURL string `json:"custom_url"`
	}
	_ = decodeJSON(r, &req, 32*1024)
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	ov, err := s.cfg.AI.SyncModelCatalog(ctx, strings.TrimSpace(req.CustomURL))
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":            true,
		"model_catalog": ov,
	})
}

func (s *Server) handleListAISessions(w http.ResponseWriter, r *http.Request) {
	scope := strings.TrimSpace(r.URL.Query().Get("scope"))
	sessions, err := s.cfg.Store.ListAISessions(scope)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	if s.cfg.AI != nil {
		s.cfg.AI.EnrichSessionSummaries(sessions)
	}
	writeJSON(w, http.StatusOK, map[string]any{"sessions": sessions})
}

func (s *Server) handleCreateAISession(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Title     string                `json:"title"`
		Scope     string                `json:"scope"`
		ServerIDs []string              `json:"server_ids"`
		Mode      vault.AIExecutionMode `json:"mode"`
	}
	if err := decodeJSON(r, &req, 64*1024); err != nil {
		writeError(w, http.StatusBadRequest, "BAD_JSON", "创建会话参数格式错误")
		return
	}
	sess, err := s.cfg.Store.CreateAISession(req.Title, req.Scope, req.ServerIDs, req.Mode)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"session": sess})
}

func (s *Server) handleGetAISession(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	sess, err := s.cfg.Store.GetAISession(id)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	payload := map[string]any{"session": sess}
	if s.cfg.AI != nil {
		if activeRun := s.cfg.AI.GetActiveSessionRunSnapshot(id); activeRun != nil {
			payload["active_run"] = activeRun
		}
	}
	writeJSON(w, http.StatusOK, payload)
}

func (s *Server) handleUpdateAISession(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var req struct {
		Mode      vault.AIExecutionMode `json:"mode,omitempty"`
		ServerIDs *[]string             `json:"server_ids,omitempty"`
		Title     *string               `json:"title,omitempty"`
	}
	if err := decodeJSON(r, &req, 64*1024); err != nil {
		writeError(w, http.StatusBadRequest, "BAD_JSON", "更新会话参数格式错误")
		return
	}
	sess, err := s.cfg.AI.UpdateSession(id, req.Mode, req.ServerIDs, req.Title)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"session": sess})
}

func (s *Server) handleDeleteAISession(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if s.cfg.AI != nil {
		if err := s.cfg.AI.DeleteSession(id, extractClientIP(r)); err != nil {
			writeDomainError(w, err)
			return
		}
	} else {
		if err := s.cfg.Store.DeleteAISession(id, extractClientIP(r)); err != nil {
			writeDomainError(w, err)
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

var sseHeartbeatInterval = 15 * time.Second

func prepareSSEWriter(ctx context.Context, w http.ResponseWriter) (func(aiops.StreamEvent), func(), bool) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		return nil, nil, false
	}
	w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache, no-transform")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	flusher.Flush()

	var mu sync.Mutex
	closed := false
	emit := func(ev aiops.StreamEvent) {
		raw, err := json.Marshal(ev)
		if err != nil {
			return
		}
		mu.Lock()
		if !closed {
			_, _ = fmt.Fprintf(w, "data: %s\n\n", raw)
			flusher.Flush()
		}
		mu.Unlock()
	}

	stopCh := make(chan struct{})
	doneCh := make(chan struct{})
	go func() {
		defer close(doneCh)
		ticker := time.NewTicker(sseHeartbeatInterval)
		defer ticker.Stop()
		for {
			select {
			case <-stopCh:
				return
			case <-ctx.Done():
				return
			case <-ticker.C:
				mu.Lock()
				if !closed {
					_, _ = io.WriteString(w, ": keepalive\n\n")
					flusher.Flush()
				}
				mu.Unlock()
			}
		}
	}()

	var stopOnce sync.Once
	stop := func() {
		stopOnce.Do(func() {
			mu.Lock()
			closed = true
			mu.Unlock()
			close(stopCh)
			<-doneCh
		})
	}
	return emit, stop, true
}

func (s *Server) handleStartAIChat(w http.ResponseWriter, r *http.Request) {
	var req struct {
		SessionID       string                `json:"session_id"`
		Message         string                `json:"message"`
		ServerIDs       []string              `json:"server_ids,omitempty"`
		Mode            vault.AIExecutionMode `json:"mode,omitempty"`
		TerminalContext string                `json:"terminal_context,omitempty"`
	}
	if err := decodeJSON(r, &req, 512*1024); err != nil {
		writeError(w, http.StatusBadRequest, "BAD_JSON", "AI 对话请求格式错误")
		return
	}

	sess, run, err := s.cfg.AI.StartChatRun(aiops.ChatRequest{
		SessionID:       req.SessionID,
		Message:         req.Message,
		ServerIDs:       req.ServerIDs,
		Mode:            req.Mode,
		TerminalContext: req.TerminalContext,
		ClientIP:        extractClientIP(r),
	})
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"session": sess,
		"run":     run.Snapshot(),
	})
}

func (s *Server) handleStartAIApproval(w http.ResponseWriter, r *http.Request) {
	var req struct {
		SessionID  string `json:"session_id"`
		ApprovalID string `json:"approval_id"`
		Approve    bool   `json:"approve"`
	}
	if err := decodeJSON(r, &req, 64*1024); err != nil {
		writeError(w, http.StatusBadRequest, "BAD_JSON", "审批请求格式错误")
		return
	}

	sess, run, err := s.cfg.AI.StartApprovalRun(req.SessionID, req.ApprovalID, req.Approve, extractClientIP(r))
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"session": sess,
		"run":     run.Snapshot(),
	})
}

func (s *Server) handleAttachAISessionStream(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	sess, err := s.cfg.Store.GetAISession(id)
	if err != nil {
		writeDomainError(w, err)
		return
	}

	emit, stopSSE, ok := prepareSSEWriter(r.Context(), w)
	if !ok {
		writeError(w, http.StatusInternalServerError, "SSE_UNSUPPORTED", "当前 HTTP 连接不支持流式响应")
		return
	}
	defer stopSSE()

	if run := s.cfg.AI.GetSessionRun(id); run != nil {
		run.StreamTo(r.Context(), emit)
		return
	}

	// Run already completed right before attach: emit latest persisted session cleanly.
	if latest, gErr := s.cfg.Store.GetAISession(id); gErr == nil && latest != nil {
		sess = latest
	}
	emit(aiops.StreamEvent{Type: "session_sync", Session: sess})
	emit(aiops.StreamEvent{Type: "done", Session: sess})
}

func (s *Server) handleStopAISessionRun(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, err := s.cfg.Store.GetAISession(id); err != nil {
		writeDomainError(w, err)
		return
	}
	stopped := s.cfg.AI.StopSessionRun(id)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"stopped": stopped,
	})
}

func (s *Server) handleStreamAIChat(w http.ResponseWriter, r *http.Request) {
	var req struct {
		SessionID       string                `json:"session_id"`
		Message         string                `json:"message"`
		ServerIDs       []string              `json:"server_ids,omitempty"`
		Mode            vault.AIExecutionMode `json:"mode,omitempty"`
		TerminalContext string                `json:"terminal_context,omitempty"`
	}
	if err := decodeJSON(r, &req, 512*1024); err != nil {
		writeError(w, http.StatusBadRequest, "BAD_JSON", "AI 对话请求格式错误")
		return
	}
	if _, ok := w.(http.Flusher); !ok {
		writeError(w, http.StatusInternalServerError, "SSE_UNSUPPORTED", "当前 HTTP 连接不支持流式响应")
		return
	}

	_, run, launch, err := s.cfg.AI.StartChatRunDeferred(aiops.ChatRequest{
		SessionID:       req.SessionID,
		Message:         req.Message,
		ServerIDs:       req.ServerIDs,
		Mode:            req.Mode,
		TerminalContext: req.TerminalContext,
		ClientIP:        extractClientIP(r),
	})
	if err != nil {
		writeDomainError(w, err)
		return
	}

	emit, stopSSE, ok := prepareSSEWriter(r.Context(), w)
	if !ok {
		launch()
		return
	}
	defer stopSSE()

	run.AttachAndStream(r.Context(), emit, launch)
}

func (s *Server) handleStreamAIApproval(w http.ResponseWriter, r *http.Request) {
	var req struct {
		SessionID  string `json:"session_id"`
		ApprovalID string `json:"approval_id"`
		Approve    bool   `json:"approve"`
	}
	if err := decodeJSON(r, &req, 64*1024); err != nil {
		writeError(w, http.StatusBadRequest, "BAD_JSON", "审批请求格式错误")
		return
	}
	if _, ok := w.(http.Flusher); !ok {
		writeError(w, http.StatusInternalServerError, "SSE_UNSUPPORTED", "当前 HTTP 连接不支持流式响应")
		return
	}

	_, run, launch, err := s.cfg.AI.StartApprovalRunDeferred(req.SessionID, req.ApprovalID, req.Approve, extractClientIP(r))
	if err != nil {
		writeDomainError(w, err)
		return
	}

	emit, stopSSE, ok := prepareSSEWriter(r.Context(), w)
	if !ok {
		launch()
		return
	}
	defer stopSSE()

	run.AttachAndStream(r.Context(), emit, launch)
}

func (s *Server) handleUpsertHostMemory(w http.ResponseWriter, r *http.Request) {
	serverID := r.PathValue("serverId")
	var in vault.HostMemory
	if err := decodeJSON(r, &in, 256*1024); err != nil {
		writeError(w, http.StatusBadRequest, "BAD_JSON", "主机记忆参数格式错误")
		return
	}
	in.ServerID = serverID
	mem, err := s.cfg.Store.UpsertHostMemory(in, false, extractClientIP(r))
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"memory": mem})
}

func (s *Server) handleDeleteHostMemory(w http.ResponseWriter, r *http.Request) {
	serverID := r.PathValue("serverId")
	if err := s.cfg.Store.DeleteHostMemory(serverID, extractClientIP(r)); err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleSyncHostMemoryFromMonitor(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ServerID string `json:"server_id"`
	}
	_ = decodeJSON(r, &req, 32*1024)
	memories, syncedCount, err := s.cfg.Store.SyncHostMemoriesFromMonitor(strings.TrimSpace(req.ServerID), extractClientIP(r))
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":            true,
		"synced_count":  syncedCount,
		"host_memories": memories,
	})
}

func (s *Server) handleUpdateAgentsMD(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Enabled      bool   `json:"enabled"`
		Content      string `json:"content"`
		ResetDefault bool   `json:"reset_default"`
	}
	if err := decodeJSON(r, &req, 128*1024); err != nil {
		writeError(w, http.StatusBadRequest, "BAD_JSON", "AGENTS.md 请求参数格式错误")
		return
	}
	cfg, err := s.cfg.Store.UpdateAgentsMD(req.Enabled, req.Content, req.ResetDefault, extractClientIP(r))
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":        true,
		"agents_md": cfg,
	})
}

func (s *Server) handleUpdateAIMemoryConfig(w http.ResponseWriter, r *http.Request) {
	var in vault.AIMemoryConfig
	if err := decodeJSON(r, &in, 32*1024); err != nil {
		writeError(w, http.StatusBadRequest, "BAD_JSON", "记忆与上下文预算配置参数格式错误")
		return
	}
	cfg, err := s.cfg.Store.UpdateAIMemoryConfig(in, extractClientIP(r))
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":            true,
		"memory_config": cfg,
	})
}

func (s *Server) handleResolveAgentsMDProposal(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ProposalID string `json:"proposal_id"`
		Accept     bool   `json:"accept"`
	}
	if err := decodeJSON(r, &req, 64*1024); err != nil {
		writeError(w, http.StatusBadRequest, "BAD_JSON", "AGENTS.md 修订提案参数格式错误")
		return
	}
	cfg, prop, err := s.cfg.Store.ResolveAgentsMDProposal(strings.TrimSpace(req.ProposalID), req.Accept, extractClientIP(r))
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":        true,
		"agents_md": cfg,
		"proposal":  prop,
	})
}

func (s *Server) handleListAIMemories(w http.ResponseWriter, r *http.Request) {
	memories, err := s.cfg.Store.ListAIMemories()
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"memories": memories})
}

func (s *Server) handleUpsertAIMemory(w http.ResponseWriter, r *http.Request) {
	var in vault.AIMemoryEntry
	if err := decodeJSON(r, &in, 128*1024); err != nil {
		writeError(w, http.StatusBadRequest, "BAD_JSON", "长期记忆参数格式错误")
		return
	}
	saved, err := s.cfg.Store.UpsertAIMemory(in, false, extractClientIP(r))
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"memory": saved})
}

func (s *Server) handleDeleteAIMemory(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.cfg.Store.DeleteAIMemory(id, extractClientIP(r)); err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleInspectAISessionContext(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	inspection, err := s.cfg.AI.InspectSessionContext(id)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"context": inspection})
}

func (s *Server) handleCompactAISession(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var req struct {
		Reset bool `json:"reset"`
	}
	_ = decodeJSON(r, &req, 16*1024)
	sess, compInfo, inspection, err := s.cfg.AI.CompactSessionNow(r.Context(), id, req.Reset)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":         true,
		"session":    sess,
		"compaction": compInfo,
		"context":    inspection,
	})
}

func (s *Server) handleResolveRunbookProposal(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ProposalID  string `json:"proposal_id"`
		Accept      bool   `json:"accept"`
		SyncSnippet bool   `json:"sync_snippet"`
	}
	if err := decodeJSON(r, &req, 64*1024); err != nil {
		writeError(w, http.StatusBadRequest, "BAD_JSON", "经验卡提案审批参数格式错误")
		return
	}
	rb, err := s.cfg.Store.ResolveRunbookProposal(req.ProposalID, req.Accept, req.SyncSnippet, extractClientIP(r))
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"runbook": rb,
	})
}

func (s *Server) handleUpsertRunbook(w http.ResponseWriter, r *http.Request) {
	var req struct {
		vault.AIRunbook
		SyncSnippet bool `json:"sync_snippet"`
	}
	if err := decodeJSON(r, &req, 256*1024); err != nil {
		writeError(w, http.StatusBadRequest, "BAD_JSON", "Runbook 参数格式错误")
		return
	}
	rb, err := s.cfg.Store.UpsertRunbook(req.AIRunbook, req.SyncSnippet, extractClientIP(r))
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"runbook": rb})
}

func (s *Server) handleDeleteRunbook(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.cfg.Store.DeleteRunbook(id, extractClientIP(r)); err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleUpdatePatrolConfig(w http.ResponseWriter, r *http.Request) {
	var in vault.PatrolConfigMutationInput
	if err := decodeJSON(r, &in, 128*1024); err != nil {
		writeError(w, http.StatusBadRequest, "BAD_JSON", "定时巡检配置参数格式错误")
		return
	}
	view, err := s.cfg.Store.UpdatePatrolConfig(in, extractClientIP(r))
	if err != nil {
		writeDomainError(w, err)
		return
	}
	s.cfg.AI.NotifyPatrolConfigUpdated()
	writeJSON(w, http.StatusOK, map[string]any{
		"patrol_config": view,
		"patrol_status": s.cfg.AI.GetPatrolStatus(),
	})
}

func (s *Server) handleListPatrolRecords(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	if limit <= 0 || limit > 100 {
		limit = 30
	}
	markRead := q.Get("mark_read") == "true" || q.Get("mark_read") == "1"
	records, unread, err := s.cfg.Store.ListPatrolRecords(limit, markRead)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	st := s.cfg.AI.GetPatrolStatus()
	if markRead {
		st.UnreadAlerts = 0
	} else {
		st.UnreadAlerts = unread
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"records":       records,
		"unread_alerts": unread,
		"patrol_status": st,
	})
}

func (s *Server) handleRunPatrolNow(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ForceAI bool `json:"force_ai"`
	}
	_ = decodeJSON(r, &req, 16*1024)
	rec, err := s.cfg.AI.RunPatrolNow(r.Context(), "manual", req.ForceAI)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"record":        rec,
		"patrol_status": s.cfg.AI.GetPatrolStatus(),
	})
}

func (s *Server) handleRetryPatrolRecord(w http.ResponseWriter, r *http.Request) {
	recID := strings.TrimSpace(r.PathValue("id"))
	rec, err := s.cfg.AI.RetryPatrolAnalysis(recID, extractClientIP(r))
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"record":        rec,
		"patrol_status": s.cfg.AI.GetPatrolStatus(),
	})
}

func (s *Server) handleReleasePatrolRecord(w http.ResponseWriter, r *http.Request) {
	recID := strings.TrimSpace(r.PathValue("id"))
	rec, err := s.cfg.AI.ReleasePatrolClaim(recID, extractClientIP(r))
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"record":        rec,
		"patrol_status": s.cfg.AI.GetPatrolStatus(),
	})
}

func (s *Server) handleTestAIWebhook(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID     string `json:"id"`
		Name   string `json:"name"`
		Kind   string `json:"kind"`
		URL    string `json:"url"`
		Secret string `json:"secret"`
	}
	if err := decodeJSON(r, &req, 64*1024); err != nil {
		writeError(w, http.StatusBadRequest, "BAD_JSON", "Webhook 测试参数格式错误")
		return
	}
	ch := vault.WebhookChannel{
		ID:      req.ID,
		Name:    strings.TrimSpace(req.Name),
		Kind:    strings.TrimSpace(req.Kind),
		URL:     strings.TrimSpace(req.URL),
		Secret:  strings.TrimSpace(req.Secret),
		Enabled: true,
	}
	if req.ID != "" && (ch.URL == "" || ch.Secret == "") {
		if cfg, cErr := s.cfg.Store.GetPatrolConfigSecret(); cErr == nil && cfg != nil {
			for _, wch := range cfg.Webhooks {
				if wch.ID == req.ID {
					// Only sign with the stored secret when delivering to the STORED destination;
					// otherwise a session holder could harvest valid signatures on their own server.
					sameDest := (ch.URL == "" || vault.SameEndpointURL(ch.URL, wch.URL)) && (ch.Kind == "" || ch.Kind == wch.Kind)
					if ch.Secret == "" && wch.Secret != "" && !sameDest {
						writeDomainError(w, fmt.Errorf("%w: 更换 Webhook 地址或类型时必须重新填写签名密钥", vault.ErrInvalidInput))
						return
					}
					if ch.URL == "" {
						ch.URL = wch.URL
					}
					if ch.Secret == "" {
						ch.Secret = wch.Secret
					}
					if ch.Kind == "" {
						ch.Kind = wch.Kind
					}
					if ch.Name == "" {
						ch.Name = wch.Name
					}
					break
				}
			}
		}
	}
	req.Secret = ""
	if ch.URL == "" {
		writeDomainError(w, fmt.Errorf("%w: 请填写完整的 Webhook URL", vault.ErrInvalidInput))
		return
	}
	now := time.Now().UTC()
	sampleRec := vault.PatrolRecord{
		ID:            "test-webhook",
		Trigger:       "manual",
		StartedAt:     now,
		CompletedAt:   now,
		Status:        "warning",
		TotalServers:  2,
		HealthyCount:  1,
		WarningCount:  1,
		CriticalCount: 0,
		Findings: []vault.PatrolFinding{
			{
				ServerName: "示例业务节点 (连通性测试)",
				Host:       "10.0.0.10",
				Reachable:  true,
				Anomalies:  []string{"这是一条由 ServerNeedSafe 7×24 守护进程发出的巡检告警通道连通性测试消息"},
			},
		},
		AISummary:         "Webhook 通道签名与网络投递验证正常，当后台定时巡检发现真实异常时将自动推送至该群组。",
		AIRecommendations: []string{"无需人工处理，您已完成告警通知配置"},
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	if err := aiops.SendPatrolAlertWebhook(ctx, s.cfg.AI.LLM().Transport(), ch, sampleRec); err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}
