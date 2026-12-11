package api

import (
	"context"
	"net/http"
	"strings"
	"time"

	"github.com/icaruszezen/ServerNeedSafe/internal/business"
	"github.com/icaruszezen/ServerNeedSafe/internal/vault"
)

// ============================================================================
// Unified 7x24 Business & Defense-in-Depth Security Monitor Handlers
// ============================================================================

func (s *Server) handleGetBusinessOverview(w http.ResponseWriter, r *http.Request) {
	if s.cfg.Business == nil {
		writeError(w, http.StatusServiceUnavailable, "BUSINESS_UNAVAILABLE", "业务安全监控服务尚未就绪")
		return
	}
	ov, err := s.cfg.Business.BuildOverview()
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, ov)
}

func (s *Server) handleGetBusinessAssetDetail(w http.ResponseWriter, r *http.Request) {
	if s.cfg.Business == nil {
		writeError(w, http.StatusServiceUnavailable, "BUSINESS_UNAVAILABLE", "业务安全监控服务尚未就绪")
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		writeError(w, http.StatusBadRequest, "INVALID_INPUT", "缺少业务资产 ID")
		return
	}
	detail, err := s.cfg.Business.BuildAssetDetail(id)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, detail)
}

func (s *Server) handleDiscoverBusiness(w http.ResponseWriter, r *http.Request) {
	if s.cfg.Business == nil {
		writeError(w, http.StatusServiceUnavailable, "BUSINESS_UNAVAILABLE", "业务安全监控服务尚未就绪")
		return
	}
	var req struct {
		ServerIDs []string `json:"server_ids"`
	}
	_ = decodeJSON(r, &req, 64*1024)

	ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
	defer cancel()
	cands, err := s.cfg.Business.RunDiscoveryNow(ctx, req.ServerIDs)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	activeCnt, undiscCnt, chainCnt := s.cfg.Store.CountBusinessBadge()
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                     true,
		"discoveries":            cands,
		"runtime":                s.cfg.Business.RuntimeStatus(),
		"business_active_alerts": activeCnt,
		"business_undiscovered":  undiscCnt,
		"business_attack_chains": chainCnt,
	})
}

func (s *Server) handleIgnoreBusinessDiscovery(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Key string `json:"key"`
	}
	if err := decodeJSON(r, &req, 32*1024); err != nil {
		writeError(w, http.StatusBadRequest, "BAD_JSON", "忽略发现请求格式错误")
		return
	}
	if err := s.cfg.Store.IgnoreBusinessDiscovery(req.Key, extractClientIP(r)); err != nil {
		writeDomainError(w, err)
		return
	}
	activeCnt, undiscCnt, chainCnt := s.cfg.Store.CountBusinessBadge()
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                     true,
		"business_active_alerts": activeCnt,
		"business_undiscovered":  undiscCnt,
		"business_attack_chains": chainCnt,
	})
}

func (s *Server) handleRestoreBusinessDiscoveries(w http.ResponseWriter, r *http.Request) {
	if err := s.cfg.Store.RestoreIgnoredBusinessDiscoveries(extractClientIP(r)); err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleUpsertBusinessAsset(w http.ResponseWriter, r *http.Request) {
	if s.cfg.Business == nil {
		writeError(w, http.StatusServiceUnavailable, "BUSINESS_UNAVAILABLE", "业务安全监控服务尚未就绪")
		return
	}
	var req struct {
		vault.BusinessAssetMutationInput
		InspectNow         bool `json:"inspect_now"`
		IncludeHostPosture bool `json:"include_host_posture"`
	}
	if err := decodeJSON(r, &req, 256*1024); err != nil {
		writeError(w, http.StatusBadRequest, "BAD_JSON", "业务资产参数格式错误")
		return
	}
	saved, settingsView, err := s.cfg.Store.UpsertBusinessAsset(req.BusinessAssetMutationInput, extractClientIP(r))
	if err != nil {
		writeDomainError(w, err)
		return
	}
	s.cfg.Business.Wake()

	var snap *vault.BusinessAssetSnapshot
	if req.InspectNow && saved.Enabled {
		ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
		res, _ := s.cfg.Business.InspectNow(ctx, business.InspectOptions{
			AssetID:               saved.ID,
			IncludeHostPosture:    req.IncludeHostPosture,
			IncludeActiveMutation: saved.ActiveMutationProbe,
			ForceAdminAPI:         true,
		})
		cancel()
		if res != nil && len(res.AssetSnapshots) > 0 {
			snap = res.AssetSnapshots[0]
		}
	}

	activeCnt, undiscCnt, chainCnt := s.cfg.Store.CountBusinessBadge()
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                     true,
		"asset":                  saved,
		"snapshot":               snap,
		"settings":               settingsView,
		"business_active_alerts": activeCnt,
		"business_undiscovered":  undiscCnt,
		"business_attack_chains": chainCnt,
	})
}

func (s *Server) handleDeleteBusinessAsset(w http.ResponseWriter, r *http.Request) {
	if s.cfg.Business == nil {
		writeError(w, http.StatusServiceUnavailable, "BUSINESS_UNAVAILABLE", "业务安全监控服务尚未就绪")
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	settingsView, err := s.cfg.Store.DeleteBusinessAsset(id, extractClientIP(r))
	if err != nil {
		writeDomainError(w, err)
		return
	}
	activeCnt, undiscCnt, chainCnt := s.cfg.Store.CountBusinessBadge()
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                     true,
		"settings":               settingsView,
		"business_active_alerts": activeCnt,
		"business_undiscovered":  undiscCnt,
		"business_attack_chains": chainCnt,
	})
}

func (s *Server) handleInspectBusiness(w http.ResponseWriter, r *http.Request) {
	if s.cfg.Business == nil {
		writeError(w, http.StatusServiceUnavailable, "BUSINESS_UNAVAILABLE", "业务安全监控服务尚未就绪")
		return
	}
	var req business.InspectOptions
	req.IncludeHostPosture = true
	_ = decodeJSON(r, &req, 32*1024)

	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()
	res, err := s.cfg.Business.InspectNow(ctx, req)
	if err != nil {
		writeDomainError(w, err)
		return
	}

	activeCnt, undiscCnt, chainCnt := s.cfg.Store.CountBusinessBadge()
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                     true,
		"asset_snapshots":        res.AssetSnapshots,
		"host_snapshots":         res.HostSnapshots,
		"attack_chains":          res.AttackChains,
		"business_active_alerts": activeCnt,
		"business_undiscovered":  undiscCnt,
		"business_attack_chains": chainCnt,
	})
}

func (s *Server) handleUpdateBusinessPolicy(w http.ResponseWriter, r *http.Request) {
	if s.cfg.Business == nil {
		writeError(w, http.StatusServiceUnavailable, "BUSINESS_UNAVAILABLE", "业务安全监控服务尚未就绪")
		return
	}
	var req vault.BusinessSettingsUpdateInput
	if err := decodeJSON(r, &req, 256*1024); err != nil {
		writeError(w, http.StatusBadRequest, "BAD_JSON", "业务安全监控策略格式错误")
		return
	}
	settingsView, err := s.cfg.Store.UpdateBusinessSettings(req, extractClientIP(r))
	if err != nil {
		writeDomainError(w, err)
		return
	}
	s.cfg.Business.Wake()
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":       true,
		"settings": settingsView,
		"runtime":  s.cfg.Business.RuntimeStatus(),
	})
}

func (s *Server) handleAddBusinessWhitelist(w http.ResponseWriter, r *http.Request) {
	var req struct {
		IP      string `json:"ip"`
		AssetID string `json:"asset_id"`
	}
	if err := decodeJSON(r, &req, 32*1024); err != nil {
		writeError(w, http.StatusBadRequest, "BAD_JSON", "白名单参数格式错误")
		return
	}
	settingsView, err := s.cfg.Store.AddBusinessTrustedIP(req.IP, req.AssetID, extractClientIP(r))
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":       true,
		"settings": settingsView,
	})
}

func (s *Server) handleUpdateBusinessEventStatus(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID     string `json:"id"`
		Status string `json:"status"`
	}
	if err := decodeJSON(r, &req, 32*1024); err != nil {
		writeError(w, http.StatusBadRequest, "BAD_JSON", "事件状态参数格式错误")
		return
	}
	var target vault.AlertStatus
	switch strings.ToLower(strings.TrimSpace(req.Status)) {
	case "acknowledged", "ack":
		target = vault.AlertStatusAcknowledged
	case "resolved", "resolve":
		target = vault.AlertStatusResolved
	default:
		writeError(w, http.StatusBadRequest, "INVALID_INPUT", "仅支持 acknowledged 或 resolved 状态")
		return
	}
	if err := s.cfg.Store.UpdateBusinessEventStatus(req.ID, target, extractClientIP(r)); err != nil {
		writeDomainError(w, err)
		return
	}
	activeCnt, undiscCnt, chainCnt := s.cfg.Store.CountBusinessBadge()
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                     true,
		"business_active_alerts": activeCnt,
		"business_undiscovered":  undiscCnt,
		"business_attack_chains": chainCnt,
	})
}

func (s *Server) handleClearResolvedBusinessEvents(w http.ResponseWriter, r *http.Request) {
	var req struct {
		AssetID string `json:"asset_id"`
	}
	_ = decodeJSON(r, &req, 32*1024)
	removed := s.cfg.Store.ClearResolvedBusinessEvents(req.AssetID, extractClientIP(r))
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"removed": removed,
	})
}

func (s *Server) handleTestBusinessWebhook(w http.ResponseWriter, r *http.Request) {
	if s.cfg.Business == nil {
		writeError(w, http.StatusServiceUnavailable, "BUSINESS_UNAVAILABLE", "业务安全监控服务尚未就绪")
		return
	}
	var req struct {
		CustomWebhookURL     string `json:"custom_webhook_url"`
		ReuseMonitorWebhook  bool   `json:"reuse_monitor_webhook"`
		ReuseAIPatrolWebhook bool   `json:"reuse_ai_patrol_webhook"`
	}
	_ = decodeJSON(r, &req, 32*1024)

	ctx, cancel := context.WithTimeout(r.Context(), 12*time.Second)
	defer cancel()
	if err := s.cfg.Business.TestWebhook(ctx, req.CustomWebhookURL, req.ReuseMonitorWebhook, req.ReuseAIPatrolWebhook, extractClientIP(r)); err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"message": "测试通知已发送，请检查目标群机器人或 Webhook 接收端",
	})
}

// ============================================================================
// Phase 2 Handlers: Dual Verification, Pre-Flight Gate, Backup Resilience & CT Logs
// ============================================================================

func (s *Server) handleRunBusinessDualVerification(w http.ResponseWriter, r *http.Request) {
	if s.cfg.Business == nil {
		writeError(w, http.StatusServiceUnavailable, "BUSINESS_UNAVAILABLE", "业务安全监控服务尚未就绪")
		return
	}
	var req business.DualVerifyRequest
	if err := decodeJSON(r, &req, 64*1024); err != nil {
		writeError(w, http.StatusBadRequest, "BAD_JSON", "双复验参数格式错误")
		return
	}
	req.ClientIP = extractClientIP(r)
	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()

	report, err := s.cfg.Business.RunDualVerification(ctx, req)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	if req.ApprovalID != "" && s.cfg.AI != nil {
		_, _ = s.cfg.AI.AttachApprovalDualVerification(req.ApprovalID, report)
	}
	activeCnt, undiscCnt, chainCnt := s.cfg.Store.CountBusinessBadge()
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                     true,
		"report":                 report,
		"business_active_alerts": activeCnt,
		"business_undiscovered":  undiscCnt,
		"business_attack_chains": chainCnt,
	})
}

func (s *Server) handleListBusinessDualVerifications(w http.ResponseWriter, r *http.Request) {
	rt := s.cfg.Store.GetBusinessRuntimeState()
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":            true,
		"verifications": rt.DualVerifications,
	})
}

func (s *Server) handleRunBusinessPreFlightGate(w http.ResponseWriter, r *http.Request) {
	if s.cfg.Business == nil {
		writeError(w, http.StatusServiceUnavailable, "BUSINESS_UNAVAILABLE", "业务安全监控服务尚未就绪")
		return
	}
	var req business.PreFlightGateRequest
	_ = decodeJSON(r, &req, 64*1024)
	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()

	report, err := s.cfg.Business.RunPreFlightGate(ctx, req)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":     true,
		"report": report,
	})
}

func (s *Server) handleVerifyExternalApproval(w http.ResponseWriter, r *http.Request) {
	if s.cfg.Business == nil || s.cfg.AI == nil {
		writeError(w, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "业务监控或审批服务尚未就绪")
		return
	}
	approvalID := strings.TrimSpace(r.PathValue("id"))
	if approvalID == "" {
		writeError(w, http.StatusBadRequest, "INVALID_INPUT", "缺少审批单 ID")
		return
	}
	ap, err := s.cfg.Store.GetExternalApproval(approvalID)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	var req struct {
		AssetIDs              []string `json:"asset_ids,omitempty"`
		EventIDs              []string `json:"event_ids,omitempty"`
		ChainIDs              []string `json:"chain_ids,omitempty"`
		IncludeActiveMutation *bool    `json:"include_active_mutation,omitempty"`
		AutoResolve           *bool    `json:"auto_resolve,omitempty"`
	}
	_ = decodeJSON(r, &req, 32*1024)

	assetIDs := req.AssetIDs
	if len(assetIDs) == 0 {
		assetIDs = ap.BusinessAssetIDs
	}
	eventIDs := req.EventIDs
	if len(eventIDs) == 0 {
		eventIDs = ap.BusinessEventIDs
	}
	chainIDs := req.ChainIDs
	if len(chainIDs) == 0 {
		chainIDs = ap.AttackChainIDs
	}
	incActive := true
	if req.IncludeActiveMutation != nil {
		incActive = *req.IncludeActiveMutation
	}
	autoResolve := ap.AutoResolveOnPass
	if req.AutoResolve != nil {
		autoResolve = *req.AutoResolve
	}

	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()
	report, err := s.cfg.Business.RunDualVerification(ctx, business.DualVerifyRequest{
		TriggerSource:         "approval_manual",
		ApprovalID:            ap.ID,
		AssetIDs:              assetIDs,
		ServerIDs:             ap.ServerIDs,
		EventIDs:              eventIDs,
		ChainIDs:              chainIDs,
		IncludeActiveMutation: incActive,
		AutoResolve:           autoResolve,
		ClientIP:              extractClientIP(r),
	})
	if err != nil {
		writeDomainError(w, err)
		return
	}
	updatedAP, _ := s.cfg.AI.AttachApprovalDualVerification(ap.ID, report)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":       true,
		"report":   report,
		"approval": updatedAP,
	})
}

func (s *Server) handleUpsertBusinessBackupTarget(w http.ResponseWriter, r *http.Request) {
	if s.cfg.Business == nil {
		writeError(w, http.StatusServiceUnavailable, "BUSINESS_UNAVAILABLE", "业务安全监控服务尚未就绪")
		return
	}
	var req struct {
		vault.BusinessBackupTargetMutationInput
		InspectNow bool `json:"inspect_now"`
	}
	if err := decodeJSON(r, &req, 64*1024); err != nil {
		writeError(w, http.StatusBadRequest, "BAD_JSON", "备份监控任务参数格式错误")
		return
	}
	saved, settingsView, err := s.cfg.Store.UpsertBusinessBackupTarget(req.BusinessBackupTargetMutationInput, extractClientIP(r))
	if err != nil {
		writeDomainError(w, err)
		return
	}
	s.cfg.Business.Wake()

	var snap *vault.BackupTargetSnapshot
	if req.InspectNow && saved.Enabled {
		ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
		snaps, _ := s.cfg.Business.InspectBackupsNow(ctx, saved.ID)
		cancel()
		if len(snaps) > 0 {
			snap = snaps[0]
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":       true,
		"target":   saved,
		"snapshot": snap,
		"settings": settingsView,
	})
}

func (s *Server) handleDeleteBusinessBackupTarget(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	settingsView, err := s.cfg.Store.DeleteBusinessBackupTarget(id, extractClientIP(r))
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":       true,
		"settings": settingsView,
	})
}

func (s *Server) handleRecordBackupRestoreDrill(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	var req struct {
		Note string `json:"note"`
	}
	_ = decodeJSON(r, &req, 16*1024)
	saved, settingsView, err := s.cfg.Store.RecordBackupRestoreDrill(id, req.Note, extractClientIP(r))
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":       true,
		"target":   saved,
		"settings": settingsView,
	})
}

func (s *Server) handleInspectBusinessBackups(w http.ResponseWriter, r *http.Request) {
	if s.cfg.Business == nil {
		writeError(w, http.StatusServiceUnavailable, "BUSINESS_UNAVAILABLE", "业务安全监控服务尚未就绪")
		return
	}
	var req struct {
		TargetID string `json:"target_id"`
	}
	_ = decodeJSON(r, &req, 16*1024)
	ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
	defer cancel()
	snaps, err := s.cfg.Business.InspectBackupsNow(ctx, req.TargetID)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":        true,
		"snapshots": snaps,
	})
}

func (s *Server) handleRunBusinessCTScan(w http.ResponseWriter, r *http.Request) {
	if s.cfg.Business == nil {
		writeError(w, http.StatusServiceUnavailable, "BUSINESS_UNAVAILABLE", "业务安全监控服务尚未就绪")
		return
	}
	var req struct {
		Domains []string `json:"domains"`
	}
	_ = decodeJSON(r, &req, 32*1024)
	ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
	defer cancel()
	snaps, err := s.cfg.Business.RunCTScanNow(ctx, req.Domains)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":        true,
		"snapshots": snaps,
	})
}
