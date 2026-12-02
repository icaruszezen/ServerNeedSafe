package api

import (
	"context"
	"net/http"
	"strings"
	"time"

	"github.com/icaruszezen/ServerNeedSafe/internal/vault"
)

func (s *Server) handleGetAntigravityCLIStatus(w http.ResponseWriter, r *http.Request) {
	cfg, err := s.cfg.Store.GetAntigravityCLIConfig()
	if err != nil {
		writeDomainError(w, err)
		return
	}
	includeModels := r.URL.Query().Get("include_models") == "1" || strings.EqualFold(r.URL.Query().Get("include_models"), "true")
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	status := s.cfg.AI.GetAntigravityCLIStatus(ctx, includeModels)
	activeID, _, _, _, _ := s.cfg.Store.GetAISettingsView()
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                 true,
		"config":             cfg,
		"status":             status,
		"active_provider_id": activeID,
		"is_active":          s.cfg.Store.IsAntigravityCLIActive(),
	})
}

func (s *Server) handleUpdateAntigravityCLIConfig(w http.ResponseWriter, r *http.Request) {
	var in vault.AntigravityCLIMutationInput
	if err := decodeJSON(r, &in, 32*1024); err != nil {
		writeError(w, http.StatusBadRequest, "BAD_JSON", "Antigravity CLI 无头配置参数格式错误")
		return
	}
	cfg, activeID, err := s.cfg.Store.UpdateAntigravityCLIConfig(in, extractClientIP(r))
	if err != nil {
		writeDomainError(w, err)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()
	status := s.cfg.AI.GetAntigravityCLIStatus(ctx, false)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                 true,
		"config":             cfg,
		"status":             status,
		"active_provider_id": activeID,
		"is_active":          s.cfg.Store.IsAntigravityCLIActive(),
	})
}

func (s *Server) handleListAntigravityCLIModels(w http.ResponseWriter, r *http.Request) {
	var req struct {
		BinaryPath string `json:"binary_path"`
	}
	_ = decodeJSON(r, &req, 16*1024)
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	models, err := s.cfg.AI.ListAntigravityCLIModels(ctx, strings.TrimSpace(req.BinaryPath))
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

func (s *Server) handleTestAntigravityCLI(w http.ResponseWriter, r *http.Request) {
	var req struct {
		BinaryPath string                  `json:"binary_path"`
		Model      string                  `json:"model"`
		Effort     vault.AIReasoningEffort `json:"effort"`
	}
	_ = decodeJSON(r, &req, 16*1024)
	ctx, cancel := context.WithTimeout(r.Context(), 55*time.Second)
	defer cancel()
	res, err := s.cfg.AI.TestAntigravityCLI(ctx, &vault.AntigravityCLIConfig{
		BinaryPath: strings.TrimSpace(req.BinaryPath),
		Model:      strings.TrimSpace(req.Model),
		Effort:     req.Effort,
	})
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":              true,
		"latency_ms":      res.LatencyMs,
		"reply":           res.Reply,
		"model":           res.Model,
		"version":         res.Version,
		"binary_path":     res.BinaryPath,
		"conversation_id": res.ConversationID,
		"usage":           res.Usage,
	})
}

func (s *Server) handleApplyAntigravityCLIPermissions(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	settingsPath, status, err := s.cfg.AI.ApplyAntigravityCLIPermissions(ctx, extractClientIP(r))
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":            true,
		"settings_path": settingsPath,
		"status":        status,
	})
}
