package newapi

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/icaruszezen/ServerNeedSafe/internal/vault"
)

const defaultProbeUserAgent = "ServerNeedSafe-NewAPIGuard/1.0 (+health-monitor)"

func buildProbeHTTPClient(baseClient *http.Client, inst vault.NewAPIInstance, timeout time.Duration) *http.Client {
	if baseClient != nil && inst.HTTPProxyURL == "" && !inst.SkipTLSVerify {
		cp := *baseClient
		cp.Timeout = timeout
		return &cp
	}

	tr := &http.Transport{
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: inst.SkipTLSVerify, //nolint:gosec // explicit operator opt-in for self-signed endpoints
			MinVersion:         tls.VersionTLS12,
		},
		MaxIdleConns:          4,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: timeout,
		DisableKeepAlives:     true,
	}
	if inst.HTTPProxyURL != "" {
		if pu, err := url.Parse(inst.HTTPProxyURL); err == nil {
			tr.Proxy = http.ProxyURL(pu)
		}
	} else {
		tr.Proxy = http.ProxyFromEnvironment
	}
	return &http.Client{
		Transport: tr,
		Timeout:   timeout,
	}
}

func applyProbeHeaders(req *http.Request, inst vault.NewAPIInstance) {
	ua := strings.TrimSpace(inst.CustomUserAgent)
	if ua == "" {
		ua = defaultProbeUserAgent
	}
	req.Header.Set("User-Agent", ua)
	req.Header.Set("Accept", "application/json, text/plain, */*")
	for k, v := range inst.CustomHeaders {
		ck := strings.TrimSpace(k)
		if ck != "" && !strings.EqualFold(ck, "Host") {
			req.Header.Set(ck, v)
		}
	}
}

// splitNewAPIBaseAndStatusURL derives a clean base URL (without trailing /api/status)
// and the /api/status endpoint URL, avoiding double-concatenation like /api/status/api/status
// or /api/status/api/log/.
func splitNewAPIBaseAndStatusURL(raw string) (baseURL string, statusEndpoint string) {
	trimmed := strings.TrimRight(strings.TrimSpace(raw), "/")
	if trimmed == "" {
		return "", ""
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Scheme == "" || u.Host == "" {
		lower := strings.ToLower(trimmed)
		if strings.HasSuffix(lower, "/api/status") {
			base := strings.TrimRight(trimmed[:len(trimmed)-len("/api/status")], "/")
			return base, trimmed
		}
		return trimmed, trimmed + "/api/status"
	}
	cleanPath := strings.TrimRight(u.Path, "/")
	if strings.HasSuffix(strings.ToLower(cleanPath), "/api/status") {
		baseU := *u
		baseU.Path = strings.TrimRight(cleanPath[:len(cleanPath)-len("/api/status")], "/")
		baseU.RawQuery = ""
		baseU.Fragment = ""
		return strings.TrimRight(baseU.String(), "/"), trimmed
	}
	baseU := *u
	baseU.Path = cleanPath
	baseU.RawQuery = ""
	baseU.Fragment = ""
	base := strings.TrimRight(baseU.String(), "/")
	statusU := baseU
	statusU.Path = cleanPath + "/api/status"
	statusU.RawQuery = u.RawQuery
	return base, statusU.String()
}

// ProbeExternalSite performs a lightweight external HTTP/HTTPS check against a NewAPI site's /api/status
// (plus optional homepage probe and TLS certificate expiry inspection).
func ProbeExternalSite(
	ctx context.Context,
	baseClient *http.Client,
	inst vault.NewAPIInstance,
	now time.Time,
) vault.NewAPISiteProbeStatus {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	siteURL := strings.TrimRight(strings.TrimSpace(inst.SiteURL), "/")
	if siteURL == "" {
		return vault.NewAPISiteProbeStatus{
			Configured: false,
		}
	}
	baseSiteURL, statusEndpoint := splitNewAPIBaseAndStatusURL(siteURL)

	st := vault.NewAPISiteProbeStatus{
		Configured: true,
		URL:        siteURL,
		CheckedAt:  &now,
	}
	if u, err := url.Parse(siteURL); err == nil && strings.EqualFold(u.Scheme, "https") {
		st.TLSEnabled = true
	}

	client := buildProbeHTTPClient(baseClient, inst, 8*time.Second)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, statusEndpoint, nil)
	if err != nil {
		st.Error = fmt.Sprintf("构造拨测请求失败: %v", err)
		return st
	}
	applyProbeHeaders(req, inst)

	start := time.Now()
	resp, err := client.Do(req)
	st.LatencyMs = max(1, time.Since(start).Milliseconds())
	if err != nil {
		st.Error = fmt.Sprintf("外部站点连接失败: %v", err)
		return st
	}
	defer resp.Body.Close()

	st.Reachable = true
	st.StatusCode = resp.StatusCode

	if resp.TLS != nil && len(resp.TLS.PeerCertificates) > 0 {
		cert := resp.TLS.PeerCertificates[0]
		st.TLSEnabled = true
		exp := cert.NotAfter.UTC()
		st.TLSExpiryAt = &exp
		daysLeft := int(exp.Sub(now).Hours() / 24.0)
		st.TLSDaysLeft = daysLeft
		st.TLSValid = now.After(cert.NotBefore) && now.Before(cert.NotAfter)
		if cert.Issuer.CommonName != "" {
			st.TLSIssuer = cert.Issuer.CommonName
		} else if len(cert.Issuer.Organization) > 0 {
			st.TLSIssuer = cert.Issuer.Organization[0]
		}
	}

	bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		var parsed struct {
			Success bool `json:"success"`
			Message string `json:"message"`
			Data    struct {
				Version    string `json:"version"`
				SystemName string `json:"system_name"`
			} `json:"data"`
		}
		if jErr := json.Unmarshal(bodyBytes, &parsed); jErr == nil && parsed.Success {
			st.APIStatusOK = true
			st.APIVersion = strings.TrimSpace(parsed.Data.Version)
			st.SystemName = strings.TrimSpace(parsed.Data.SystemName)
		} else {
			st.APIStatusOK = false
			if parsed.Message != "" {
				st.Error = "接口 /api/status 返回失败: " + parsed.Message
			} else {
				st.Error = "接口 /api/status 响应未包含有效的 success:true JSON（可能被 WAF 拦截或反代错误）"
			}
		}
	} else {
		st.Error = fmt.Sprintf("外部 /api/status 返回 HTTP %d", resp.StatusCode)
	}

	if inst.CheckHomepage && st.Reachable {
		homeReq, hErr := http.NewRequestWithContext(ctx, http.MethodGet, baseSiteURL+"/", nil)
		if hErr == nil {
			applyProbeHeaders(homeReq, inst)
			homeResp, doErr := client.Do(homeReq)
			if doErr == nil {
				_, _ = io.Copy(io.Discard, io.LimitReader(homeResp.Body, 8*1024))
				_ = homeResp.Body.Close()
				st.HomepageOK = homeResp.StatusCode >= 200 && homeResp.StatusCode < 400
				if !st.HomepageOK && st.Error == "" {
					st.Error = fmt.Sprintf("网站首页返回 HTTP %d", homeResp.StatusCode)
				}
			} else if st.Error == "" {
				st.Error = fmt.Sprintf("网站首页拨测失败: %v", doErr)
			}
		}
	} else {
		st.HomepageOK = st.APIStatusOK
	}

	return st
}

// PollBusinessTelemetry performs an optional, low-frequency, strictly read-only poll of NewAPI's
// admin endpoints to observe abnormal quota burn, sudden user registration spikes, and disabled channels.
func PollBusinessTelemetry(
	ctx context.Context,
	baseClient *http.Client,
	inst vault.NewAPIInstance,
	prevCursor vault.NewAPILogCursor,
	intervalSec int,
	now time.Time,
	force bool,
) (vault.NewAPIBusinessTelemetry, vault.NewAPILogCursor, bool) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if strings.TrimSpace(inst.AdminToken) == "" {
		return vault.NewAPIBusinessTelemetry{Enabled: false}, prevCursor, false
	}

	baseURL, _ := splitNewAPIBaseAndStatusURL(inst.AdminAPIEndpoint)
	if baseURL == "" {
		baseURL, _ = splitNewAPIBaseAndStatusURL(inst.SiteURL)
	}
	if baseURL == "" {
		return vault.NewAPIBusinessTelemetry{
			Enabled: true,
			Error:   "已配置管理员 Token，但未配置站点或管理 API 地址",
		}, prevCursor, false
	}

	if intervalSec < 60 {
		intervalSec = 180
	}
	if !force && prevCursor.LastAdminPollAt != nil && now.Sub(*prevCursor.LastAdminPollAt) < time.Duration(intervalSec)*time.Second {
		return vault.NewAPIBusinessTelemetry{
			Enabled:       true,
			PolledAt:      prevCursor.LastAdminPollAt,
			BaselineQuota: prevCursor.BaselineQuotaAvg,
		}, prevCursor, false
	}

	nextCursor := prevCursor
	polledAt := now
	nextCursor.LastAdminPollAt = &polledAt

	out := vault.NewAPIBusinessTelemetry{
		Enabled:       true,
		PolledAt:      &polledAt,
		BaselineQuota: prevCursor.BaselineQuotaAvg,
	}

	client := buildProbeHTTPClient(baseClient, inst, 5*time.Second)
	userIDStr := fmt.Sprintf("%d", max(1, inst.AdminUserID))
	doAdminGET := func(path string) ([]byte, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+path, nil)
		if err != nil {
			return nil, err
		}
		applyProbeHeaders(req, inst)
		req.Header.Set("Authorization", "Bearer "+inst.AdminToken)
		req.Header.Set("New-Api-User", userIDStr)
		resp, err := client.Do(req)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
		}
		return body, nil
	}

	var errs []string

	// 1. Recent usage & error logs (last 15m window)
	if raw, err := doAdminGET("/api/log/?p=0&page_size=50&type=0"); err != nil {
		errs = append(errs, fmt.Sprintf("拉取日志失败(%v)", err))
	} else {
		items := extractDataItems(raw)
		cutoff := now.Add(-15 * time.Minute).Unix()
		var windowQuota int64
		for _, item := range items {
			created := jsonInt64(item["created_at"])
			if created > 0 && created < cutoff {
				continue
			}
			out.RecentLogCount++
			q := jsonInt64(item["quota"])
			if q > 0 {
				windowQuota += q
			}
			logType := jsonInt64(item["type"])
			// In NewAPI / OneAPI: type 5 = Error; also check content hints
			if logType == 5 || strings.Contains(strings.ToLower(jsonString(item["content"])), "error") {
				out.RecentErrorLogs++
			}
		}
		out.WindowQuotaUsed = windowQuota
		if windowQuota > 0 {
			if nextCursor.QuotaSampleCount == 0 {
				// First sample establishes baseline without triggering ratio-based spike rules on itself.
				out.BaselineQuota = 0
				nextCursor.BaselineQuotaAvg = windowQuota
			} else {
				// Report prior baseline so detector compares current window against historical baseline
				// (computing EWMA before comparison makes >=8x mathematically impossible since 5W/(4B+W) < 5).
				out.BaselineQuota = prevCursor.BaselineQuotaAvg
				// Damp extreme spikes before updating EWMA so sudden attacks don't immediately hide themselves,
				// while sustained legitimate growth still adapts over time.
				sampleForEWMA := windowQuota
				if prevCursor.BaselineQuotaAvg > 0 && sampleForEWMA > prevCursor.BaselineQuotaAvg*2 {
					sampleForEWMA = prevCursor.BaselineQuotaAvg * 2
				}
				nextCursor.BaselineQuotaAvg = (prevCursor.BaselineQuotaAvg*4 + sampleForEWMA) / 5
			}
			nextCursor.QuotaSampleCount++
		}
	}

	// 2. Recent user registrations (best-effort; NewAPI user list ordered newest or inspect created_at/id)
	if raw, err := doAdminGET("/api/user/?p=0&page_size=30"); err == nil {
		items := extractDataItems(raw)
		cutoff := now.Add(-1 * time.Hour).Unix()
		for _, item := range items {
			created := jsonInt64(item["created_at"])
			if created == 0 {
				created = jsonInt64(item["created_time"])
			}
			if created >= cutoff {
				out.RecentNewUsers++
			}
		}
	}

	// 3. Upstream channels health (status 1=enabled, 2=manual disabled, 3=auto disabled)
	if raw, err := doAdminGET("/api/channel/?p=0&page_size=50"); err != nil {
		errs = append(errs, fmt.Sprintf("拉取渠道状态失败(%v)", err))
	} else {
		items := extractDataItems(raw)
		out.TotalChannels = len(items)
		for _, item := range items {
			status := jsonInt64(item["status"])
			switch status {
			case 2:
				out.DisabledChannels++
			case 3:
				out.AutoDisabledChannels++
			}
		}
	}

	if len(errs) > 0 {
		out.Error = strings.Join(errs, "；")
	}
	return out, nextCursor, true
}

// extractDataItems supports both NewAPI paginated {"data":{"items":[...]}} and OneAPI {"data":[...]} shapes.
func extractDataItems(raw []byte) []map[string]any {
	var env struct {
		Success bool            `json:"success"`
		Data    json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(raw, &env); err != nil || !env.Success || len(env.Data) == 0 {
		return nil
	}
	var arr []map[string]any
	if err := json.Unmarshal(env.Data, &arr); err == nil {
		return arr
	}
	var paged struct {
		Items []map[string]any `json:"items"`
		List  []map[string]any `json:"list"`
	}
	if err := json.Unmarshal(env.Data, &paged); err == nil {
		if len(paged.Items) > 0 {
			return paged.Items
		}
		return paged.List
	}
	return nil
}

func jsonInt64(v any) int64 {
	switch t := v.(type) {
	case float64:
		return int64(t)
	case int64:
		return t
	case int:
		return int64(t)
	case json.Number:
		n, _ := t.Int64()
		return n
	default:
		return 0
	}
}

func jsonString(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}
