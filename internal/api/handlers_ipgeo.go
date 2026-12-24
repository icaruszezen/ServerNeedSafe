package api

import (
	"context"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/icaruszezen/ServerNeedSafe/internal/ipgeo"
	"github.com/icaruszezen/ServerNeedSafe/internal/vault"
)

// ============================================================================
// Offline IP Geolocation Database (ip2region IPv4 + IPv6) Handlers
// ============================================================================

func (s *Server) handleGetIPGeoStatus(w http.ResponseWriter, r *http.Request) {
	if s.cfg.IPGeo == nil {
		writeError(w, http.StatusServiceUnavailable, "IPGEO_UNAVAILABLE", "IP 归属库服务尚未就绪")
		return
	}
	writeJSON(w, http.StatusOK, s.cfg.IPGeo.Status())
}

func (s *Server) handleUpdateIPGeoConfig(w http.ResponseWriter, r *http.Request) {
	if s.cfg.IPGeo == nil {
		writeError(w, http.StatusServiceUnavailable, "IPGEO_UNAVAILABLE", "IP 归属库服务尚未就绪")
		return
	}
	var req vault.IPGeoSettings
	if err := decodeJSON(r, &req, 64*1024); err != nil {
		writeError(w, http.StatusBadRequest, "BAD_JSON", "IP 归属库配置参数格式错误")
		return
	}
	req.Initialized = true
	saved, err := s.cfg.Store.UpdateIPGeoSettings(req, extractClientIP(r))
	if err != nil {
		writeDomainError(w, err)
		return
	}
	s.cfg.IPGeo.Wake()
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":       true,
		"settings": saved,
		"status":   s.cfg.IPGeo.Status(),
	})
}

func (s *Server) handleSyncIPGeoNow(w http.ResponseWriter, r *http.Request) {
	if s.cfg.IPGeo == nil {
		writeError(w, http.StatusServiceUnavailable, "IPGEO_UNAVAILABLE", "IP 归属库服务尚未就绪")
		return
	}
	var req struct {
		Target string `json:"target"` // "", "all", "v4", "v6"
	}
	_ = decodeOptionalJSON(r, &req, 32*1024)

	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Minute)
	defer cancel()
	res, err := s.cfg.IPGeo.SyncNow(ctx, req.Target, extractClientIP(r))
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{
			"ok":     false,
			"error":  err.Error(),
			"code":   "IPGEO_SYNC_FAILED",
			"result": res,
			"status": s.cfg.IPGeo.Status(),
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":     true,
		"result": res,
		"status": res.Status,
	})
}

func (s *Server) handleUploadIPGeoXDB(w http.ResponseWriter, r *http.Request) {
	if s.cfg.IPGeo == nil {
		writeError(w, http.StatusServiceUnavailable, "IPGEO_UNAVAILABLE", "IP 归属库服务尚未就绪")
		return
	}

	// Enforce strict bounded request body (128 MiB + multipart overhead).
	r.Body = http.MaxBytesReader(w, r.Body, ipgeo.XDBMaxFileBytes+2<<20)
	mr, err := r.MultipartReader()
	if err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_MULTIPART", "请使用 multipart/form-data 上传 .xdb 文件")
		return
	}

	expectedVer := 0
	if qv := strings.TrimSpace(r.URL.Query().Get("ip_version")); qv != "" {
		if n, convErr := strconv.Atoi(qv); convErr == nil && (n == 4 || n == 6) {
			expectedVer = n
		}
	}

	var uploadedVer int
	var status ipgeo.StatusView
	foundFile := false

	for {
		part, pErr := mr.NextPart()
		if pErr != nil {
			break
		}
		name := part.FormName()
		if name == "ip_version" {
			buf := make([]byte, 16)
			n, _ := part.Read(buf)
			if v, convErr := strconv.Atoi(strings.TrimSpace(string(buf[:n]))); convErr == nil && (v == 4 || v == 6) {
				expectedVer = v
			}
			_ = part.Close()
			continue
		}
		if name == "file" {
			foundFile = true
			ver, st, impErr := s.cfg.IPGeo.ImportUploadedXDB(expectedVer, part, part.FileName(), extractClientIP(r))
			_ = part.Close()
			if impErr != nil {
				writeDomainError(w, impErr)
				return
			}
			uploadedVer = ver
			status = st
			break
		}
		_ = part.Close()
	}

	if !foundFile {
		writeError(w, http.StatusBadRequest, "MISSING_FILE", "未找到上传的 .xdb 文件字段 (file)")
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":         true,
		"ip_version": uploadedVer,
		"status":     status,
	})
}

func (s *Server) handleLookupIPGeo(w http.ResponseWriter, r *http.Request) {
	if s.cfg.IPGeo == nil {
		writeError(w, http.StatusServiceUnavailable, "IPGEO_UNAVAILABLE", "IP 归属库服务尚未就绪")
		return
	}
	var req struct {
		IP string `json:"ip"`
	}
	if err := decodeJSON(r, &req, 16*1024); err != nil {
		writeError(w, http.StatusBadRequest, "BAD_JSON", "IP 查询请求格式错误")
		return
	}
	raw := strings.TrimSpace(req.IP)
	addr, norm, ok := ipgeo.NormalizeIP(raw)
	if !ok {
		writeError(w, http.StatusBadRequest, "INVALID_IP", "请输入合法的 IPv4 或 IPv6 地址")
		return
	}

	geo, found := s.cfg.IPGeo.LookupForce(norm)
	st := s.cfg.IPGeo.Status()
	ipVer := 4
	if addr.Is6() {
		ipVer = 6
	}
	dbLoaded := (ipVer == 4 && st.IPv4.Loaded) || (ipVer == 6 && st.IPv6.Loaded)

	resp := map[string]any{
		"ok":         true,
		"ip":         norm,
		"ip_version": ipVer,
		"found":      found,
		"enabled":    st.Settings.Enabled,
		"db_loaded":  dbLoaded,
	}
	if found {
		resp["geo"] = geo
	}
	writeJSON(w, http.StatusOK, resp)
}
