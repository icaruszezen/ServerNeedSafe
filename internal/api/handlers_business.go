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
