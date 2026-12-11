package api

import (
	"context"
	"net/http"
	"strings"
	"time"

	"github.com/icaruszezen/ServerNeedSafe/internal/vault"
)

// ============================================================================
// NewAPI Security & Attack Monitor Handlers
// ============================================================================

func (s *Server) handleGetNewAPIOverview(w http.ResponseWriter, r *http.Request) {
	if s.cfg.NewAPI == nil {
		writeError(w, http.StatusServiceUnavailable, "NEWAPI_UNAVAILABLE", "NewAPI 安全监控服务尚未就绪")
		return
	}
	ov, err := s.cfg.NewAPI.BuildOverview()
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, ov)
}

func (s *Server) handleGetNewAPIInstanceDetail(w http.ResponseWriter, r *http.Request) {
	if s.cfg.NewAPI == nil {
		writeError(w, http.StatusServiceUnavailable, "NEWAPI_UNAVAILABLE", "NewAPI 安全监控服务尚未就绪")
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		writeError(w, http.StatusBadRequest, "INVALID_INPUT", "缺少实例 ID")
		return
	}
	detail, err := s.cfg.NewAPI.BuildInstanceDetail(id)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, detail)
}

func (s *Server) handleDiscoverNewAPI(w http.ResponseWriter, r *http.Request) {
	if s.cfg.NewAPI == nil {
		writeError(w, http.StatusServiceUnavailable, "NEWAPI_UNAVAILABLE", "NewAPI 安全监控服务尚未就绪")
		return
	}
	var req struct {
		ServerIDs []string `json:"server_ids"`
	}
	_ = decodeJSON(r, &req, 64*1024)

	ctx, cancel := context.WithTimeout(r.Context(), 35*time.Second)
	defer cancel()
	cands, err := s.cfg.NewAPI.RunDiscoveryNow(ctx, req.ServerIDs)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	activeCnt, undiscCnt := s.cfg.Store.CountNewAPIBadge()
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                   true,
		"discoveries":          cands,
		"runtime":              s.cfg.NewAPI.RuntimeStatus(),
		"newapi_active_alerts": activeCnt,
		"newapi_undiscovered":  undiscCnt,
	})
}

func (s *Server) handleIgnoreNewAPIDiscovery(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Key string `json:"key"`
	}
	if err := decodeJSON(r, &req, 32*1024); err != nil {
		writeError(w, http.StatusBadRequest, "BAD_JSON", "忽略发现请求格式错误")
		return
	}
	if err := s.cfg.Store.IgnoreNewAPIDiscovery(req.Key, extractClientIP(r)); err != nil {
		writeDomainError(w, err)
		return
	}
	activeCnt, undiscCnt := s.cfg.Store.CountNewAPIBadge()
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                   true,
		"newapi_active_alerts": activeCnt,
		"newapi_undiscovered":  undiscCnt,
	})
}

func (s *Server) handleRestoreNewAPIDiscoveries(w http.ResponseWriter, r *http.Request) {
	if err := s.cfg.Store.RestoreIgnoredNewAPIDiscoveries(extractClientIP(r)); err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleUpsertNewAPIInstance(w http.ResponseWriter, r *http.Request) {
	if s.cfg.NewAPI == nil {
		writeError(w, http.StatusServiceUnavailable, "NEWAPI_UNAVAILABLE", "NewAPI 安全监控服务尚未就绪")
		return
	}
	var req struct {
		vault.NewAPIInstanceMutationInput
		InspectNow bool `json:"inspect_now"`
	}
	if err := decodeJSON(r, &req, 256*1024); err != nil {
		writeError(w, http.StatusBadRequest, "BAD_JSON", "NewAPI 实例参数格式错误")
		return
	}
	saved, settingsView, err := s.cfg.Store.UpsertNewAPIInstance(req.NewAPIInstanceMutationInput, extractClientIP(r))
	if err != nil {
		writeDomainError(w, err)
		return
	}
	s.cfg.NewAPI.Wake()

	var snap *vault.NewAPIInstanceSnapshot
	if req.InspectNow && saved.Enabled {
		ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
		snap, _ = s.cfg.NewAPI.InspectInstanceNow(ctx, saved.ID, true)
		cancel()
	}

	activeCnt, undiscCnt := s.cfg.Store.CountNewAPIBadge()
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                   true,
		"instance":             saved,
		"snapshot":             snap,
		"settings":             settingsView,
		"newapi_active_alerts": activeCnt,
		"newapi_undiscovered":  undiscCnt,
	})
}

func (s *Server) handleDeleteNewAPIInstance(w http.ResponseWriter, r *http.Request) {
	if s.cfg.NewAPI == nil {
		writeError(w, http.StatusServiceUnavailable, "NEWAPI_UNAVAILABLE", "NewAPI 安全监控服务尚未就绪")
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	settingsView, err := s.cfg.Store.DeleteNewAPIInstance(id, extractClientIP(r))
	if err != nil {
		writeDomainError(w, err)
		return
	}
	activeCnt, undiscCnt := s.cfg.Store.CountNewAPIBadge()
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                   true,
		"settings":             settingsView,
		"newapi_active_alerts": activeCnt,
		"newapi_undiscovered":  undiscCnt,
	})
}

func (s *Server) handleInspectNewAPI(w http.ResponseWriter, r *http.Request) {
	if s.cfg.NewAPI == nil {
		writeError(w, http.StatusServiceUnavailable, "NEWAPI_UNAVAILABLE", "NewAPI 安全监控服务尚未就绪")
		return
	}
	var req struct {
		InstanceID    string `json:"instance_id"`
		ForceAdminAPI bool   `json:"force_admin_api"`
	}
	_ = decodeJSON(r, &req, 32*1024)

	ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
	defer cancel()

	if strings.TrimSpace(req.InstanceID) != "" {
		snap, err := s.cfg.NewAPI.InspectInstanceNow(ctx, strings.TrimSpace(req.InstanceID), req.ForceAdminAPI)
		if err != nil {
			writeDomainError(w, err)
			return
		}
		activeCnt, undiscCnt := s.cfg.Store.CountNewAPIBadge()
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":                   true,
			"snapshot":             snap,
			"newapi_active_alerts": activeCnt,
			"newapi_undiscovered":  undiscCnt,
		})
		return
	}

	snaps, err := s.cfg.NewAPI.InspectAllNow(ctx)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	activeCnt, undiscCnt := s.cfg.Store.CountNewAPIBadge()
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                   true,
		"snapshots":            snaps,
		"newapi_active_alerts": activeCnt,
		"newapi_undiscovered":  undiscCnt,
	})
}

func (s *Server) handleUpdateNewAPIPolicy(w http.ResponseWriter, r *http.Request) {
	if s.cfg.NewAPI == nil {
		writeError(w, http.StatusServiceUnavailable, "NEWAPI_UNAVAILABLE", "NewAPI 安全监控服务尚未就绪")
		return
	}
	var in vault.NewAPISettingsUpdateInput
	if err := decodeJSON(r, &in, 256*1024); err != nil {
		writeError(w, http.StatusBadRequest, "BAD_JSON", "NewAPI 安全监控策略格式错误")
		return
	}
	view, err := s.cfg.Store.UpdateNewAPISettings(in, extractClientIP(r))
	if err != nil {
		writeDomainError(w, err)
		return
	}
	s.cfg.NewAPI.Wake()
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":       true,
		"settings": view,
		"runtime":  s.cfg.NewAPI.RuntimeStatus(),
	})
}

func (s *Server) handleAddNewAPIWhitelist(w http.ResponseWriter, r *http.Request) {
	var req struct {
		IP         string `json:"ip"`
		InstanceID string `json:"instance_id"`
	}
	if err := decodeJSON(r, &req, 32*1024); err != nil {
		writeError(w, http.StatusBadRequest, "BAD_JSON", "白名单请求格式错误")
		return
	}
	view, err := s.cfg.Store.AddNewAPITrustedIP(req.IP, req.InstanceID, extractClientIP(r))
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":       true,
		"settings": view,
	})
}

func (s *Server) handleUpdateNewAPIEventStatus(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID     string            `json:"id"`
		Status vault.AlertStatus `json:"status"`
	}
	if err := decodeJSON(r, &req, 32*1024); err != nil {
		writeError(w, http.StatusBadRequest, "BAD_JSON", "事件状态更新参数格式错误")
		return
	}
	if req.Status != vault.AlertStatusAcknowledged && req.Status != vault.AlertStatusResolved {
		writeError(w, http.StatusBadRequest, "INVALID_INPUT", "仅支持更新为 acknowledged 或 resolved")
		return
	}
	if err := s.cfg.Store.UpdateNewAPIEventStatus(req.ID, req.Status, extractClientIP(r)); err != nil {
		writeDomainError(w, err)
		return
	}
	activeCnt, undiscCnt := s.cfg.Store.CountNewAPIBadge()
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                   true,
		"newapi_active_alerts": activeCnt,
		"newapi_undiscovered":  undiscCnt,
	})
}

func (s *Server) handleClearResolvedNewAPIEvents(w http.ResponseWriter, r *http.Request) {
	var req struct {
		InstanceID string `json:"instance_id"`
	}
	_ = decodeJSON(r, &req, 32*1024)
	removed := s.cfg.Store.ClearResolvedNewAPIEvents(req.InstanceID, extractClientIP(r))
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"removed": removed,
	})
}

func (s *Server) handleTestNewAPIWebhook(w http.ResponseWriter, r *http.Request) {
	if s.cfg.NewAPI == nil {
		writeError(w, http.StatusServiceUnavailable, "NEWAPI_UNAVAILABLE", "NewAPI 安全监控服务尚未就绪")
		return
	}
	var req struct {
		CustomWebhookURL     string `json:"custom_webhook_url"`
		ReuseMonitorWebhook  bool   `json:"reuse_monitor_webhook"`
		ReuseAIPatrolWebhook bool   `json:"reuse_ai_patrol_webhook"`
	}
	if err := decodeJSON(r, &req, 32*1024); err != nil {
		writeError(w, http.StatusBadRequest, "BAD_JSON", "测试推送参数格式错误")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	if err := s.cfg.NewAPI.TestWebhook(ctx, req.CustomWebhookURL, req.ReuseMonitorWebhook, req.ReuseAIPatrolWebhook, extractClientIP(r)); err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"message": "NewAPI 安全监控测试通知已发送成功",
	})
}
