package business

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/icaruszezen/ServerNeedSafe/internal/vault"
)

const defaultBusinessProbeUA = "ServerNeedSafe-BusinessGuard/1.0 (+defense-in-depth)"

// ScriptRunner abstracts pooled read-only SSH command execution so tests can inject deterministic fixtures.
type ScriptRunner func(ctx context.Context, serverID, script string, timeout time.Duration) (stdout, stderr string, reused bool, err error)

// targetRateLimiter enforces per-target QPS capping so Outside-In probes never flood or trigger WAF bans.
type targetRateLimiter struct {
	mu       sync.Mutex
	lastCall map[string]time.Time
}

func newTargetRateLimiter() *targetRateLimiter {
	return &targetRateLimiter{
		lastCall: make(map[string]time.Time),
	}
}

func (l *targetRateLimiter) Wait(ctx context.Context, targetKey string, maxQPS int) error {
	if l == nil {
		return nil
	}
	if maxQPS <= 0 {
		maxQPS = 4
	} else if maxQPS > 20 {
		maxQPS = 20
	}
	minGap := time.Second / time.Duration(maxQPS)
	key := strings.ToLower(strings.TrimSpace(targetKey))
	if key == "" {
		key = "_default"
	}

	l.mu.Lock()
	now := time.Now()
	prev := l.lastCall[key]
	var sleepDur time.Duration
	if !prev.IsZero() {
		nextAllowed := prev.Add(minGap)
		if nextAllowed.After(now) {
			sleepDur = nextAllowed.Sub(now)
			l.lastCall[key] = nextAllowed
		} else {
			l.lastCall[key] = now
		}
	} else {
		l.lastCall[key] = now
	}
	// Periodic cleanup to keep map small
	if len(l.lastCall) > 256 {
		cutoff := now.Add(-5 * time.Minute)
		for k, ts := range l.lastCall {
			if ts.Before(cutoff) {
				delete(l.lastCall, k)
			}
		}
	}
	l.mu.Unlock()

	if sleepDur <= 0 {
		return nil
	}
	t := time.NewTimer(sleepDur)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// buildAllowedProbeTargetSet builds the strict allowlist of hostnames and IPs owned/registered by the operator.
// Self-defense redline #3: Outside-In probing MUST ONLY target registered servers or registered business domains.
func buildAllowedProbeTargetSet(servers []vault.ServerView, assets []vault.BusinessAsset) map[string]bool {
	allowed := make(map[string]bool, len(servers)*2+len(assets)*3)
	add := func(raw string) {
		h := strings.ToLower(strings.TrimSpace(raw))
		h = strings.TrimPrefix(h, "[")
		h = strings.TrimSuffix(h, "]")
		if h != "" {
			allowed[h] = true
		}
	}
	for _, s := range servers {
		add(s.Host)
	}
	for _, a := range assets {
		add(a.OriginIP)
		for _, d := range a.Domains {
			add(d)
		}
		if a.SiteURL != "" {
			if u, err := url.Parse(a.SiteURL); err == nil {
				add(u.Hostname())
			}
		}
		for _, rt := range a.RetiredTargets {
			t := strings.TrimSpace(rt)
			if strings.Contains(t, "://") {
				if u, err := url.Parse(t); err == nil {
					add(u.Hostname())
				}
			} else if host, _, err := net.SplitHostPort(t); err == nil {
				add(host)
			} else {
				add(t)
			}
		}
	}
	return allowed
}

func isAllowedProbeHost(host string, allowed map[string]bool) bool {
	if len(allowed) == 0 {
		return false
	}
	h := strings.ToLower(strings.Trim(strings.TrimSpace(host), "[]"))
	return h != "" && allowed[h]
}

func effectiveProxyURL(asset vault.BusinessAsset, cfg vault.BusinessSettings) string {
	if strings.TrimSpace(asset.HTTPProxyURL) != "" {
		return strings.TrimSpace(asset.HTTPProxyURL)
	}
	return strings.TrimSpace(cfg.GlobalHTTPProxyURL)
}

func buildBusinessHTTPClient(baseClient *http.Client, proxyRaw string, skipTLS bool, timeout time.Duration, followRedirects bool) *http.Client {
	if timeout <= 0 {
		timeout = 8 * time.Second
	}
	var client *http.Client
	if baseClient != nil && strings.TrimSpace(proxyRaw) == "" && !skipTLS {
		cp := *baseClient
		cp.Timeout = timeout
		client = &cp
	} else {
		tr := &http.Transport{
			TLSClientConfig: &tls.Config{
				InsecureSkipVerify: skipTLS, //nolint:gosec // explicit operator opt-in or direct-origin IP TLS inspection
				MinVersion:         tls.VersionTLS12,
			},
			MaxIdleConns:          4,
			IdleConnTimeout:       30 * time.Second,
			TLSHandshakeTimeout:   5 * time.Second,
			ResponseHeaderTimeout: timeout,
			DisableKeepAlives:     true,
		}
		if strings.TrimSpace(proxyRaw) != "" {
			if pu, err := url.Parse(strings.TrimSpace(proxyRaw)); err == nil {
				tr.Proxy = http.ProxyURL(pu)
			}
		} else {
			tr.Proxy = http.ProxyFromEnvironment
		}
		client = &http.Client{
			Transport: tr,
			Timeout:   timeout,
		}
	}
	if !followRedirects {
		client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		}
	}
	return client
}

func applyBusinessProbeHeaders(req *http.Request, asset vault.BusinessAsset, cfg vault.BusinessSettings, includeAllowHeader bool) {
	ua := strings.TrimSpace(asset.CustomUserAgent)
	if ua == "" {
		ua = defaultBusinessProbeUA
	}
	req.Header.Set("User-Agent", ua)
	req.Header.Set("Accept", "application/json, text/html, text/plain, */*")
	for k, v := range asset.CustomHeaders {
		ck := strings.TrimSpace(k)
		if ck != "" && !strings.EqualFold(ck, "Host") {
			req.Header.Set(ck, v)
		}
	}
	if includeAllowHeader && strings.TrimSpace(cfg.ProbeAllowHeaderName) != "" && strings.TrimSpace(cfg.ProbeAllowHeaderValue) != "" {
		req.Header.Set(strings.TrimSpace(cfg.ProbeAllowHeaderName), strings.TrimSpace(cfg.ProbeAllowHeaderValue))
	}
}

func tlsVersionName(v uint16) string {
	switch v {
	case tls.VersionTLS10:
		return "TLS 1.0"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS13:
		return "TLS 1.3"
	default:
		return fmt.Sprintf("0x%04x", v)
	}
}

func isWeakCipherName(name string) bool {
	upper := strings.ToUpper(name)
	for _, weak := range []string{"RC4", "3DES", "DES_", "EXPORT", "NULL", "MD5", "CBC_SHA"} {
		if strings.Contains(upper, weak) {
			return true
		}
	}
	return false
}

func randomProbeSNI() string {
	var b [4]byte
	_, _ = rand.Read(b[:])
	return "sns-probe-" + hex.EncodeToString(b[:]) + ".invalid"
}

var cgnatIPPrefix = netip.MustParsePrefix("100.64.0.0/10")

// isPrivateOrLocalHost reports whether host is an RFC1918 private IP, Tailscale/CGNAT IP (100.64.0.0/10),
// IPv6 ULA (fc00::/7), loopback, link-local, unspecified, or local mDNS hostname.
func isPrivateOrLocalHost(host string) bool {
	h := strings.Trim(strings.TrimSpace(host), "[]")
	if h == "" || strings.EqualFold(h, "localhost") || strings.HasSuffix(strings.ToLower(h), ".local") {
		return true
	}
	if idx := strings.IndexByte(h, '%'); idx > 0 {
		h = h[:idx]
	}
	if addr, err := netip.ParseAddr(h); err == nil {
		addr = addr.Unmap()
		if addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() ||
			addr.IsUnspecified() || addr.IsPrivate() || cgnatIPPrefix.Contains(addr) {
			return true
		}
	}
	return false
}

func isPublicOrRoutableHost(host string) bool {
	return !isPrivateOrLocalHost(host)
}

// ProbeBlackhole443 verifies Pillar 1: connecting to <targetIP>:443 with NO SNI and with a RANDOM SNI
// must reject the TLS handshake (or return 444) without leaking any business certificate SANs, redirects, or server headers.
func ProbeBlackhole443(
	ctx context.Context,
	targetIP string,
	allowedHosts map[string]bool,
	cfg vault.BusinessSettings,
	runner ScriptRunner,
	probeServerName string,
	limiter *targetRateLimiter,
	now time.Time,
) vault.HostBlackhole443Result {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	ip := strings.Trim(strings.TrimSpace(targetIP), "[]")
	res := vault.HostBlackhole443Result{
		TargetIP:  ip,
		Status:    "unchecked",
		CheckedAt: &now,
	}
	if ip == "" || !isAllowedProbeHost(ip, allowedHosts) {
		res.Detail = "目标地址未在已登记资产白名单内，已跳过黑盒探测"
		return res
	}

	// Optional external SSH probe vantage node
	if cfg.ProbeServerID != "" && runner != nil {
		if remoteRes, ok := probeBlackhole443ViaSSH(ctx, ip, cfg.ProbeServerID, probeServerName, runner, now); ok {
			return remoteRes
		}
	}

	if err := limiter.Wait(ctx, ip+":443", cfg.ProbeMaxQPS); err != nil {
		res.Status = "error"
		res.Detail = err.Error()
		return res
	}

	res.Checked = true
	res.Vantage = "local"

	addr := net.JoinHostPort(ip, "443")
	dialer := &net.Dialer{Timeout: 4 * time.Second}
	rawConn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		res.Port443Open = false
		res.Status = "closed"
		res.Detail = "公网 :443 端口不可达或未开放"
		return res
	}
	_ = rawConn.Close()
	res.Port443Open = true

	var leakedSANs []string
	var leakedRedirect, leakedServer string

	probeOnce := func(serverName string) bool {
		if err := limiter.Wait(ctx, ip+":443", cfg.ProbeMaxQPS); err != nil {
			return false
		}
		d := &net.Dialer{Timeout: 4 * time.Second}
		conn, dErr := d.DialContext(ctx, "tcp", addr)
		if dErr != nil {
			return false
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(4 * time.Second))

		tlsCfg := &tls.Config{
			InsecureSkipVerify: true, //nolint:gosec // intentional blackhole leak test against raw IP
			ServerName:         serverName,
		}
		tlsConn := tls.Client(conn, tlsCfg)
		if hsErr := tlsConn.HandshakeContext(ctx); hsErr != nil {
			// Handshake rejected -> blackhole working!
			return false
		}
		state := tlsConn.ConnectionState()
		leaked := false
		if len(state.PeerCertificates) > 0 {
			cert := state.PeerCertificates[0]
			for _, dnsName := range cert.DNSNames {
				clean := strings.ToLower(strings.TrimSpace(dnsName))
				if clean != "" && !strings.HasSuffix(clean, ".invalid") && clean != "localhost" {
					if !slices.Contains(leakedSANs, clean) {
						leakedSANs = append(leakedSANs, clean)
					}
					leaked = true
				}
			}
			cn := strings.ToLower(strings.TrimSpace(cert.Subject.CommonName))
			if cn != "" && strings.Contains(cn, ".") && !strings.HasSuffix(cn, ".invalid") && cn != "localhost" {
				if !slices.Contains(leakedSANs, cn) {
					leakedSANs = append(leakedSANs, cn)
				}
				leaked = true
			}
		}

		// Also inspect HTTP response for 301 redirect or Server fingerprint if TLS handshake succeeded
		reqHost := ip
		if serverName != "" {
			reqHost = serverName
		}
		_, _ = fmt.Fprintf(tlsConn, "GET / HTTP/1.1\r\nHost: %s\r\nUser-Agent: %s\r\nConnection: close\r\n\r\n", reqHost, defaultBusinessProbeUA)
		buf, _ := io.ReadAll(io.LimitReader(tlsConn, 4096))
		headStr := string(buf)
		if idx := strings.Index(headStr, "\r\n\r\n"); idx >= 0 {
			headStr = headStr[:idx]
		}
		for _, line := range strings.Split(headStr, "\r\n") {
			low := strings.ToLower(line)
			if strings.HasPrefix(low, "location:") {
				val := strings.TrimSpace(line[len("location:"):])
				if val != "" && leakedRedirect == "" {
					leakedRedirect = val
					leaked = true
				}
			} else if strings.HasPrefix(low, "server:") {
				val := strings.TrimSpace(line[len("server:"):])
				if val != "" && leakedServer == "" {
					leakedServer = val
					leaked = true
				}
			}
		}
		return leaked
	}

	res.NoSNILeaked = probeOnce("")
	res.RandomSNILeaked = probeOnce(randomProbeSNI())
	res.LeakedSANs = leakedSANs
	res.LeakedRedirect = leakedRedirect
	res.LeakedServerHeader = leakedServer

	if res.NoSNILeaked || res.RandomSNILeaked {
		res.Status = "leaked"
		var reasons []string
		if len(leakedSANs) > 0 {
			limit := min(5, len(leakedSANs))
			reasons = append(reasons, fmt.Sprintf("泄露证书域名 SAN (%s)", strings.Join(leakedSANs[:limit], ", ")))
		}
		if leakedRedirect != "" {
			reasons = append(reasons, fmt.Sprintf("返回跳转头 Location: %s", leakedRedirect))
		}
		if leakedServer != "" {
			reasons = append(reasons, fmt.Sprintf("暴露 Server 指纹: %s", leakedServer))
		}
		if len(reasons) == 0 {
			reasons = append(reasons, "无/随机 SNI 仍完成了 TLS 握手并吐出默认站点响应")
		}
		res.Detail = strings.Join(reasons, "；")
	} else {
		res.Status = "protected"
		res.Detail = "无 SNI 与随机 SNI 直连 :443 均已正确断开握手或拒绝响应（黑洞有效）"
	}
	return res
}

func probeBlackhole443ViaSSH(
	ctx context.Context,
	targetIP string,
	probeServerID string,
	probeServerName string,
	runner ScriptRunner,
	now time.Time,
) (vault.HostBlackhole443Result, bool) {
	safeIP := sanitizeShellArg(targetIP)
	if safeIP == "" {
		return vault.HostBlackhole443Result{}, false
	}
	connectHost := safeIP
	urlHost := safeIP
	if strings.Contains(safeIP, ":") {
		connectHost = "[" + safeIP + "]"
		urlHost = "[" + safeIP + "]"
	}
	randSNI := randomProbeSNI()
	script := fmt.Sprintf(`[ -n "${ZSH_VERSION:-}" ] && emulate -L sh 2>/dev/null || true
export LC_ALL=C LANG=C PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
IP='%s'
CONN_HOST='%s'
URL_HOST='%s'
RSNI='%s'
echo "===SNS_BH443==="
if command -v timeout >/dev/null 2>&1; then TO="timeout 4"; else TO=""; fi
TCP_OPEN=0
if command -v nc >/dev/null 2>&1; then
  nc -z -w 3 "$IP" 443 >/dev/null 2>&1 && TCP_OPEN=1
elif command -v timeout >/dev/null 2>&1 && command -v bash >/dev/null 2>&1; then
  timeout 3 bash -c "</dev/tcp/${IP}/443" >/dev/null 2>&1 && TCP_OPEN=1
fi
printf "TCP443=%%s\n" "$TCP_OPEN"
if command -v openssl >/dev/null 2>&1; then
  OUT_NO=$($TO sh -c "echo | openssl s_client -connect '${CONN_HOST}:443' -noservername 2>/dev/null | openssl x509 -noout -subject -ext subjectAltName 2>/dev/null" || true)
  OUT_RD=$($TO sh -c "echo | openssl s_client -connect '${CONN_HOST}:443' -servername '${RSNI}' 2>/dev/null | openssl x509 -noout -subject -ext subjectAltName 2>/dev/null" || true)
  printf "NO_SNI_CERT=%%s\n" "$(printf "%%s" "$OUT_NO" | tr '\n' ';')"
  printf "RD_SNI_CERT=%%s\n" "$(printf "%%s" "$OUT_RD" | tr '\n' ';')"
fi
if command -v curl >/dev/null 2>&1; then
  HDR_OUT=$($TO curl -skI --max-time 3 "https://${URL_HOST}:443/" 2>/dev/null)
  CURL_RC=$?
  printf "CURL_RC=%%d\n" "$CURL_RC"
  printf "%%s\n" "$HDR_OUT" | tr -d '\r' | grep -iE '^(HTTP/|Location:|Server:)' | head -n 10 | sed 's/^/HDR_LINE=/' || true
fi
echo "===SNS_BH443_END==="
`, safeIP, connectHost, urlHost, randSNI)

	stdout, _, _, err := runner(ctx, probeServerID, script, 12*time.Second)
	if err != nil || !strings.Contains(stdout, "===SNS_BH443_END===") {
		return vault.HostBlackhole443Result{}, false
	}
	vantage := "remote:" + probeServerName
	if probeServerName == "" {
		vantage = "remote:" + probeServerID
	}
	res := vault.HostBlackhole443Result{
		Checked:   true,
		TargetIP:  targetIP,
		Vantage:   vantage,
		CheckedAt: &now,
	}
	var sans []string
	var noCert, rdCert string
	var hdrLines []string
	tcp443Open := false
	curlRC := -1
	for _, line := range strings.Split(stdout, "\n") {
		line = strings.TrimSpace(line)
		if line == "TCP443=1" {
			tcp443Open = true
		} else if strings.HasPrefix(line, "CURL_RC=") {
			if rc, err := strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(line, "CURL_RC="))); err == nil {
				curlRC = rc
			}
		} else if strings.HasPrefix(line, "NO_SNI_CERT=") {
			noCert = strings.TrimSpace(strings.TrimPrefix(line, "NO_SNI_CERT="))
		} else if strings.HasPrefix(line, "RD_SNI_CERT=") {
			rdCert = strings.TrimSpace(strings.TrimPrefix(line, "RD_SNI_CERT="))
		} else if strings.HasPrefix(line, "HDR_LINE=") {
			hdrLines = append(hdrLines, strings.TrimSpace(strings.TrimPrefix(line, "HDR_LINE=")))
		}
	}
	extractDNS := func(raw string) []string {
		var out []string
		for _, part := range strings.Split(raw, ",") {
			part = strings.TrimSpace(part)
			if idx := strings.Index(part, "DNS:"); idx >= 0 {
				d := strings.TrimSpace(strings.Trim(part[idx+4:], "; "))
				if d != "" && !strings.HasSuffix(d, ".invalid") && !slices.Contains(out, d) {
					out = append(out, d)
				}
			}
		}
		if len(out) == 0 && raw != "" {
			for _, seg := range strings.Split(raw, ";") {
				low := strings.ToLower(strings.TrimSpace(seg))
				if !strings.HasPrefix(low, "subject=") {
					continue
				}
				for _, field := range strings.FieldsFunc(seg, func(r rune) bool { return r == ',' || r == '/' }) {
					f := strings.TrimSpace(field)
					if len(f) >= 3 && strings.EqualFold(f[:2], "cn") {
						if eq := strings.IndexByte(f, '='); eq > 0 {
							cn := strings.TrimSpace(f[eq+1:])
							if cn != "" && strings.Contains(cn, ".") && !strings.HasSuffix(strings.ToLower(cn), ".invalid") && !slices.Contains(out, cn) {
								out = append(out, cn)
							}
						}
					}
				}
			}
		}
		return out
	}
	noSAN := extractDNS(noCert)
	rdSAN := extractDNS(rdCert)
	for _, d := range append(noSAN, rdSAN...) {
		if !slices.Contains(sans, d) {
			sans = append(sans, d)
		}
	}
	// curl exit code 35 (TLS handshake rejected, e.g. ssl_reject_handshake on), 52 (empty reply), 56 (connection reset / return 444)
	// also confirm TCP :443 is listening even on minimal hosts without nc/bash.
	curlProvedOpen := curlRC == 0 || curlRC == 35 || curlRC == 52 || curlRC == 56
	res.Port443Open = tcp443Open || curlProvedOpen || noCert != "" || rdCert != "" || len(hdrLines) > 0
	res.NoSNILeaked = len(noSAN) > 0
	res.RandomSNILeaked = len(rdSAN) > 0
	res.LeakedSANs = sans
	for _, p := range hdrLines {
		low := strings.ToLower(p)
		if strings.HasPrefix(low, "location:") && res.LeakedRedirect == "" {
			res.LeakedRedirect = strings.TrimSpace(p[len("location:"):])
			res.NoSNILeaked = true
		} else if strings.HasPrefix(low, "server:") && res.LeakedServerHeader == "" {
			res.LeakedServerHeader = strings.TrimSpace(p[len("server:"):])
			res.NoSNILeaked = true
		}
	}
	if !res.Port443Open {
		res.Status = "closed"
		res.Detail = "外部探测节点未检测到公网 :443 开放"
	} else if res.NoSNILeaked || res.RandomSNILeaked {
		res.Status = "leaked"
		res.Detail = fmt.Sprintf("外部探测节点 (%s) 直连 :443 检出默认证书/跳转泄露", vantage)
		if len(sans) > 0 {
			res.Detail += fmt.Sprintf("：SAN=%s", strings.Join(sans[:min(5, len(sans))], ", "))
		}
	} else {
		res.Status = "protected"
		res.Detail = fmt.Sprintf("外部探测节点 (%s) 验证 :443 默认黑洞有效", vantage)
	}
	return res, true
}

// ProbePublicTCPPorts performs bounded Outside-In TCP reachability checks on a registered host's ports
// for Pillar 2 (4-way network boundary reconciliation).
func ProbePublicTCPPorts(
	ctx context.Context,
	targetIP string,
	ports []int,
	allowedHosts map[string]bool,
	cfg vault.BusinessSettings,
	runner ScriptRunner,
	probeServerName string,
	limiter *targetRateLimiter,
) (map[int]string, string) {
	return ProbePublicTCPPortsWithKnownOpen(ctx, targetIP, ports, nil, allowedHosts, cfg, runner, probeServerName, limiter)
}

var tcpProbeDialContext = func(ctx context.Context, timeout time.Duration, addr string) (net.Conn, error) {
	d := &net.Dialer{Timeout: timeout}
	return d.DialContext(ctx, "tcp", addr)
}

const (
	// maxPublicTCPPortsPerSweep caps active Outside-In TCP port checks per host sweep
	// so multi-container hosts (e.g. 18+ exposed/Docker NAT ports) are fully covered while
	// remaining strictly bounded and non-abusive.
	maxPublicTCPPortsPerSweep = 32
	// publicTCPProbeConcurrency bounds simultaneous TCP port probes for both remote SSH
	// and local dialer paths so dropped ports overlap instead of timing out serially.
	publicTCPProbeConcurrency = 8
	// localTCPProbeDialTimeout matches the 2s remote nc/bash connect timeout so dropped ports
	// finish predictably within the 30s host posture sweep budget.
	localTCPProbeDialTimeout = 2 * time.Second
)

// ProbePublicTCPPortsWithKnownOpen performs bounded Outside-In TCP reachability checks and,
// when probing from the local vantage without an external ProbeServerID, runs a transparent-proxy
// sentinel check against two unused high ports (excluded from knownListeningPorts) so local
// TUN/TPROXY routers (e.g. OpenClash) that fake SYN-ACK handshakes never trigger false "open" alerts.
func ProbePublicTCPPortsWithKnownOpen(
	ctx context.Context,
	targetIP string,
	ports []int,
	knownListeningPorts map[int]bool,
	allowedHosts map[string]bool,
	cfg vault.BusinessSettings,
	runner ScriptRunner,
	probeServerName string,
	limiter *targetRateLimiter,
) (map[int]string, string) {
	out := make(map[int]string, len(ports))
	ip := strings.Trim(strings.TrimSpace(targetIP), "[]")
	if ip == "" || len(ports) == 0 || !isAllowedProbeHost(ip, allowedHosts) {
		return out, ""
	}
	// Deduplicate, validate, and cap checked ports per sweep while preserving caller priority order.
	checkedPorts := make([]int, 0, min(len(ports), maxPublicTCPPortsPerSweep))
	seenPort := make(map[int]bool, len(ports))
	for _, p := range ports {
		if p <= 0 || p > 65535 || seenPort[p] {
			continue
		}
		seenPort[p] = true
		checkedPorts = append(checkedPorts, p)
		if len(checkedPorts) >= maxPublicTCPPortsPerSweep {
			break
		}
	}
	if len(checkedPorts) == 0 {
		return out, ""
	}

	if cfg.ProbeServerID != "" && runner != nil {
		if resMap, ok := probePublicPortsViaSSH(ctx, ip, checkedPorts, cfg.ProbeServerID, runner); ok {
			vantage := "remote:" + probeServerName
			if probeServerName == "" {
				vantage = "remote:" + cfg.ProbeServerID
			}
			return resMap, vantage
		}
		if ctx.Err() != nil {
			for _, port := range checkedPorts {
				out[port] = "unchecked"
			}
			return out, ""
		}
	}

	workers := min(publicTCPProbeConcurrency, len(checkedPorts))
	portCh := make(chan int, len(checkedPorts))
	for _, port := range checkedPorts {
		portCh <- port
	}
	close(portCh)

	var (
		mu      sync.Mutex
		anyOpen bool
		wg      sync.WaitGroup
	)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for port := range portCh {
				if ctx.Err() != nil {
					mu.Lock()
					out[port] = "unchecked"
					mu.Unlock()
					continue
				}
				if err := limiter.Wait(ctx, ip, cfg.ProbeMaxQPS); err != nil {
					mu.Lock()
					out[port] = "unchecked"
					mu.Unlock()
					continue
				}
				conn, err := tcpProbeDialContext(ctx, localTCPProbeDialTimeout, net.JoinHostPort(ip, strconv.Itoa(port)))
				if err == nil {
					if conn != nil {
						_ = conn.Close()
					}
					mu.Lock()
					out[port] = "open"
					anyOpen = true
					mu.Unlock()
				} else if ctx.Err() != nil {
					mu.Lock()
					out[port] = "unchecked"
					mu.Unlock()
				} else {
					mu.Lock()
					out[port] = "closed"
					mu.Unlock()
				}
			}
		}()
	}
	wg.Wait()

	if anyOpen && detectLocalTransparentProxyInterference(ctx, ip, checkedPorts, knownListeningPorts) {
		for _, port := range checkedPorts {
			out[port] = "unchecked"
		}
		return out, "local:proxy_interference"
	}
	return out, "local"
}

var transparentProxySentinelCandidates = []int{59997, 61997, 62997, 63997, 58997, 57997}

func pickSentinelPorts(checkedPorts []int, knownListeningPorts map[int]bool, count int) []int {
	used := make(map[int]bool, len(checkedPorts)+len(knownListeningPorts))
	for _, p := range checkedPorts {
		used[p] = true
	}
	for p := range knownListeningPorts {
		used[p] = true
	}
	var picked []int
	for _, cand := range transparentProxySentinelCandidates {
		if !used[cand] {
			picked = append(picked, cand)
			if len(picked) >= count {
				break
			}
		}
	}
	return picked
}

// detectLocalTransparentProxyInterference probes two high unused sentinel ports on the same target IP.
// Transparent TCP proxies (e.g. OpenClash/Clash TUN/TPROXY) locally complete the 3-way handshake on
// EVERY destination port before dialing upstream, causing both non-listening sentinel ports to succeed.
func detectLocalTransparentProxyInterference(ctx context.Context, ip string, checkedPorts []int, knownListeningPorts map[int]bool) bool {
	if ctx.Err() != nil {
		return false
	}
	if addr, err := netip.ParseAddr(strings.Trim(strings.TrimSpace(ip), "[]")); err == nil && addr.Unmap().IsLoopback() {
		return false
	}
	sentinels := pickSentinelPorts(checkedPorts, knownListeningPorts, 2)
	if len(sentinels) < 2 {
		return false
	}
	for _, sp := range sentinels {
		conn, err := tcpProbeDialContext(ctx, 1200*time.Millisecond, net.JoinHostPort(ip, strconv.Itoa(sp)))
		if err != nil {
			return false
		}
		if conn != nil {
			_ = conn.Close()
		}
	}
	return true
}

func buildPublicPortProbeScript(safeIP string, ports []int) (string, bool) {
	if safeIP == "" {
		return "", false
	}
	pStrs := make([]string, 0, len(ports))
	for _, p := range ports {
		if p >= 1 && p <= 65535 {
			pStrs = append(pStrs, strconv.Itoa(p))
		}
	}
	if len(pStrs) == 0 {
		return "", false
	}
	script := fmt.Sprintf(`[ -n "${ZSH_VERSION:-}" ] && emulate -L sh 2>/dev/null || true
export LC_ALL=C LANG=C PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
IP='%s'
echo "===SNS_PORT_PROBE==="
HAS_TIMEOUT=0
if command -v timeout >/dev/null 2>&1 && timeout 1 true >/dev/null 2>&1; then HAS_TIMEOUT=1; fi
PROBE_MODE=""
if command -v nc >/dev/null 2>&1; then
  PROBE_MODE="nc"
elif [ "$HAS_TIMEOUT" -eq 1 ] && command -v bash >/dev/null 2>&1; then
  PROBE_MODE="bash"
fi
probe_one() {
  p="$1"
  if [ "$PROBE_MODE" = "nc" ]; then
    if [ "$HAS_TIMEOUT" -eq 1 ]; then
      if timeout 3 nc -z -w 2 "$IP" "$p" >/dev/null 2>&1; then printf 'P=%%s|open\n' "$p"; else printf 'P=%%s|closed\n' "$p"; fi
    else
      if nc -z -w 2 "$IP" "$p" >/dev/null 2>&1; then printf 'P=%%s|open\n' "$p"; else printf 'P=%%s|closed\n' "$p"; fi
    fi
  elif [ "$PROBE_MODE" = "bash" ]; then
    if timeout 2 bash -c "</dev/tcp/${IP}/${p}" >/dev/null 2>&1; then printf 'P=%%s|open\n' "$p"; else printf 'P=%%s|closed\n' "$p"; fi
  else
    printf 'P=%%s|unchecked\n' "$p"
  fi
}
set -- %s
if [ -z "$PROBE_MODE" ]; then
  for p in "$@"; do printf 'P=%%s|unchecked\n' "$p"; done
else
  MAX_PAR=%d
  N=0
  for p in "$@"; do
    probe_one "$p" &
    N=$((N + 1))
    if [ "$N" -ge "$MAX_PAR" ]; then
      wait
      N=0
    fi
  done
  wait
fi
echo "===SNS_PORT_PROBE_END==="
`, safeIP, strings.Join(pStrs, " "), publicTCPProbeConcurrency)
	return script, true
}

func probePublicPortsViaSSH(
	ctx context.Context,
	targetIP string,
	ports []int,
	probeServerID string,
	runner ScriptRunner,
) (map[int]string, bool) {
	safeIP := sanitizeShellArg(targetIP)
	script, ok := buildPublicPortProbeScript(safeIP, ports)
	if !ok {
		return nil, false
	}

	stdout, _, _, err := runner(ctx, probeServerID, script, 15*time.Second)
	if err != nil || !strings.Contains(stdout, "===SNS_PORT_PROBE_END===") {
		return nil, false
	}
	out := make(map[int]string, len(ports))
	for _, line := range strings.Split(stdout, "\n") {
		if !strings.HasPrefix(line, "P=") {
			continue
		}
		parts := strings.SplitN(strings.TrimPrefix(line, "P="), "|", 2)
		if len(parts) != 2 {
			continue
		}
		if p, pErr := strconv.Atoi(strings.TrimSpace(parts[0])); pErr == nil {
			out[p] = strings.TrimSpace(parts[1])
		}
	}
	return out, len(out) > 0
}

// ProbeBusinessSite performs Outside-In availability, TLS hygiene (expiry/SAN/weak TLS/0-RTT),
// HTTP :80 cleartext check, stack-trace leak check, and optional CDN origin direct-connect bypass check.
func ProbeBusinessSite(
	ctx context.Context,
	baseClient *http.Client,
	asset vault.BusinessAsset,
	originHost string,
	allowedHosts map[string]bool,
	cfg vault.BusinessSettings,
	includePosture bool,
	limiter *targetRateLimiter,
	now time.Time,
) vault.BusinessSiteProbeStatus {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	siteURL := strings.TrimRight(strings.TrimSpace(asset.SiteURL), "/")
	if siteURL == "" {
		return vault.BusinessSiteProbeStatus{Configured: false}
	}

	st := vault.BusinessSiteProbeStatus{
		Configured: true,
		URL:        siteURL,
		CheckedAt:  &now,
	}
	parsedURL, uErr := url.Parse(siteURL)
	if uErr != nil || parsedURL.Hostname() == "" {
		st.Error = "业务站点 URL 格式无效"
		return st
	}
	if !isAllowedProbeHost(parsedURL.Hostname(), allowedHosts) {
		st.Error = "目标域名未在已登记业务资产清单中，已拦截探测"
		return st
	}
	if strings.EqualFold(parsedURL.Scheme, "https") {
		st.TLSEnabled = true
	}

	if err := limiter.Wait(ctx, parsedURL.Hostname(), cfg.ProbeMaxQPS); err != nil {
		st.Error = err.Error()
		return st
	}

	proxyRaw := effectiveProxyURL(asset, cfg)
	client := buildBusinessHTTPClient(baseClient, proxyRaw, asset.SkipTLSVerify, 8*time.Second, true)
	origHost := strings.ToLower(strings.TrimSpace(parsedURL.Hostname()))
	client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) >= 6 {
			return fmt.Errorf("重定向次数过多")
		}
		targetHost := strings.ToLower(strings.TrimSpace(req.URL.Hostname()))
		if targetHost == "" || (targetHost != origHost && !isAllowedProbeHost(targetHost, allowedHosts)) {
			// Stop before following cross-origin redirects outside the registered asset allowlist (prevents redirect SSRF).
			return http.ErrUseLastResponse
		}
		if targetHost != origHost {
			for k := range asset.CustomHeaders {
				if ck := strings.TrimSpace(k); ck != "" {
					req.Header.Del(ck)
				}
			}
		}
		return nil
	}

	originBase := parsedURL.Scheme + "://" + parsedURL.Host
	endpoint := siteURL
	healthPath := strings.TrimSpace(asset.HealthPath)
	if healthPath != "" {
		if !strings.HasPrefix(healthPath, "/") {
			healthPath = "/" + healthPath
		}
		curPath := strings.TrimRight(parsedURL.Path, "/")
		if !strings.HasSuffix(strings.ToLower(curPath), strings.ToLower(strings.TrimRight(healthPath, "/"))) {
			uCopy := *parsedURL
			uCopy.Path = curPath + healthPath
			endpoint = uCopy.String()
		}
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		st.Error = fmt.Sprintf("构造拨测请求失败: %v", err)
		return st
	}
	applyBusinessProbeHeaders(req, asset, cfg, false)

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
	if srvHdr := strings.TrimSpace(resp.Header.Get("Server")); srvHdr != "" {
		st.ServerFingerprint = srvHdr
	}

	if resp.TLS != nil {
		st.TLSEnabled = true
		st.TLSVersion = tlsVersionName(resp.TLS.Version)
		st.CipherSuite = tls.CipherSuiteName(resp.TLS.CipherSuite)
		if resp.TLS.Version < tls.VersionTLS12 || isWeakCipherName(st.CipherSuite) {
			st.WeakTLSDetected = true
			st.WeakTLSDetail = fmt.Sprintf("协商版本 %s / 套件 %s", st.TLSVersion, st.CipherSuite)
		}
		if len(resp.TLS.PeerCertificates) > 0 {
			cert := resp.TLS.PeerCertificates[0]
			exp := cert.NotAfter.UTC()
			st.TLSExpiryAt = &exp
			st.TLSDaysLeft = int(exp.Sub(now).Hours() / 24.0)
			st.TLSValid = now.After(cert.NotBefore) && now.Before(cert.NotAfter)
			if cert.Issuer.CommonName != "" {
				st.TLSIssuer = cert.Issuer.CommonName
			} else if len(cert.Issuer.Organization) > 0 {
				st.TLSIssuer = cert.Issuer.Organization[0]
			}
			for _, san := range cert.DNSNames {
				clean := strings.ToLower(strings.TrimSpace(san))
				if clean != "" && !slices.Contains(st.CertSANs, clean) {
					st.CertSANs = append(st.CertSANs, clean)
				}
			}
		}
	}

	bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	bodyText := string(bodyBytes)
	st.StackTraceLeaked = detectStackTraceLeak(bodyText)

	if asset.Kind == vault.BusinessKindNewAPI {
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
	} else {
		// For private_admin, 401/403 (Zero Trust / Cloudflare Access / Basic Auth / mTLS challenge) means endpoint is reachable & protected!
		if resp.StatusCode >= 200 && resp.StatusCode < 400 {
			st.APIStatusOK = true
		} else if asset.Kind == vault.BusinessKindPrivateAdmin && (resp.StatusCode == 401 || resp.StatusCode == 403) {
			st.APIStatusOK = true
		} else {
			st.APIStatusOK = false
			st.Error = fmt.Sprintf("外部业务端点返回 HTTP %d", resp.StatusCode)
		}
	}

	if asset.CheckHomepage && st.Reachable && healthPath != "" && healthPath != "/" {
		homeReq, hErr := http.NewRequestWithContext(ctx, http.MethodGet, originBase+"/", nil)
		if hErr == nil {
			applyBusinessProbeHeaders(homeReq, asset, cfg, false)
			if homeResp, doErr := client.Do(homeReq); doErr == nil {
				_, _ = io.Copy(io.Discard, io.LimitReader(homeResp.Body, 8*1024))
				_ = homeResp.Body.Close()
				st.HomepageOK = (homeResp.StatusCode >= 200 && homeResp.StatusCode < 400) ||
					(asset.Kind == vault.BusinessKindPrivateAdmin && (homeResp.StatusCode == 401 || homeResp.StatusCode == 403))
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

	// Posture-tier Outside-In checks (weak TLS 1.0/1.1 acceptance, HTTP :80 cleartext open, CDN origin direct bypass)
	if includePosture {
		// 1. Weak TLS 1.0 / 1.1 acceptance check on HTTPS endpoints
		if st.TLSEnabled && !st.WeakTLSDetected && baseClient == nil && proxyRaw == "" {
			if weakVer := probeLegacyTLSVersion(ctx, parsedURL.Hostname(), parsedURL.Port(), limiter, cfg.ProbeMaxQPS); weakVer != "" {
				st.WeakTLSDetected = true
				st.WeakTLSDetail = fmt.Sprintf("服务端仍接受过时的 %s 握手", weakVer)
			}
		}

		// 2. HTTP :80 cleartext check for HTTPS assets
		if st.TLSEnabled && (parsedURL.Port() == "" || parsedURL.Port() == "443") {
			st.HTTP80CleartextOpen = probeHTTP80Cleartext(ctx, baseClient, parsedURL.Hostname(), healthPath, proxyRaw, asset, cfg, limiter)
		}

		// 3. CDN Origin Direct-Connect Bypass check (Pillar 1)
		if asset.BehindCDN {
			targetOrigin := strings.TrimSpace(asset.OriginIP)
			if targetOrigin == "" {
				targetOrigin = strings.TrimSpace(originHost)
			}
			if targetOrigin != "" && isAllowedProbeHost(targetOrigin, allowedHosts) {
				od := probeCDNOriginDirectBypass(ctx, targetOrigin, parsedURL.Hostname(), healthPath, asset, cfg, limiter)
				st.OriginDirect = &od
			}
		}
	}

	return st
}

func probeLegacyTLSVersion(ctx context.Context, host, port string, limiter *targetRateLimiter, maxQPS int) string {
	if port == "" {
		port = "443"
	}
	addr := net.JoinHostPort(host, port)
	for _, ver := range []struct {
		code uint16
		name string
	}{
		{tls.VersionTLS10, "TLS 1.0"},
		{tls.VersionTLS11, "TLS 1.1"},
	} {
		if err := limiter.Wait(ctx, host, maxQPS); err != nil {
			return ""
		}
		d := &net.Dialer{Timeout: 3 * time.Second}
		conn, err := d.DialContext(ctx, "tcp", addr)
		if err != nil {
			return ""
		}
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
		tc := tls.Client(conn, &tls.Config{
			InsecureSkipVerify: true, //nolint:gosec // probing deprecated TLS acceptance
			ServerName:         host,
			MinVersion:         ver.code,
			MaxVersion:         ver.code,
		})
		hsErr := tc.HandshakeContext(ctx)
		_ = tc.Close()
		if hsErr == nil {
			return ver.name
		}
	}
	return ""
}

func probeHTTP80Cleartext(
	ctx context.Context,
	baseClient *http.Client,
	host, healthPath, proxyRaw string,
	asset vault.BusinessAsset,
	cfg vault.BusinessSettings,
	limiter *targetRateLimiter,
) bool {
	if err := limiter.Wait(ctx, host+":80", cfg.ProbeMaxQPS); err != nil {
		return false
	}
	client := buildBusinessHTTPClient(baseClient, proxyRaw, false, 4*time.Second, false)
	p := healthPath
	if p == "" {
		p = "/"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+formatURLHost(host)+p, nil)
	if err != nil {
		return false
	}
	applyBusinessProbeHeaders(req, asset, cfg, false)
	resp, err := client.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	// 2xx directly over HTTP :80 (not 301/302/308 redirect to https:// and not 403/444 block)
	return resp.StatusCode >= 200 && resp.StatusCode < 300
}

func probeCDNOriginDirectBypass(
	ctx context.Context,
	originIP, domain, healthPath string,
	asset vault.BusinessAsset,
	cfg vault.BusinessSettings,
	limiter *targetRateLimiter,
) vault.OriginDirectResult {
	res := vault.OriginDirectResult{
		Checked:  false,
		OriginIP: originIP,
		Domain:   domain,
		Vantage:  "local",
	}
	if ctx.Err() != nil {
		res.Detail = ctx.Err().Error()
		return res
	}
	if err := limiter.Wait(ctx, originIP+":443", cfg.ProbeMaxQPS); err != nil {
		res.Detail = err.Error()
		return res
	}
	p := healthPath
	if p == "" {
		p = "/"
	}
	dialer := &net.Dialer{Timeout: 4 * time.Second}
	tr := &http.Transport{
		DialContext: func(dctx context.Context, network, _ string) (net.Conn, error) {
			return dialer.DialContext(dctx, network, net.JoinHostPort(originIP, "443"))
		},
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: true, //nolint:gosec // direct-to-origin IP verification with domain SNI
			ServerName:         domain,
		},
		TLSHandshakeTimeout:   4 * time.Second,
		ResponseHeaderTimeout: 5 * time.Second,
		DisableKeepAlives:     true,
	}
	client := &http.Client{
		Transport: tr,
		Timeout:   6 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+formatURLHost(domain)+p, nil)
	if err != nil {
		res.Detail = err.Error()
		return res
	}
	req.Host = domain
	applyBusinessProbeHeaders(req, asset, cfg, false)

	resp, err := client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			res.Checked = false
			res.Detail = ctx.Err().Error()
			return res
		}
		res.Checked = true
		res.DirectBypass = false
		res.Detail = "直连源站 IP:443 已被拒绝或超时（源站隔离有效）"
		return res
	}
	res.Checked = true
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	res.StatusCode = resp.StatusCode
	if resp.StatusCode >= 200 && resp.StatusCode < 400 {
		res.DirectBypass = true
		res.Detail = fmt.Sprintf("绕过 CDN 携带 Host: %s 直连源站 %s:443 返回 HTTP %d，存在源站直打绕过 WAF 风险", domain, originIP, resp.StatusCode)
	} else {
		res.DirectBypass = false
		res.Detail = fmt.Sprintf("直连源站 %s:443 返回 HTTP %d（已拦截）", originIP, resp.StatusCode)
	}
	return res
}

// AuditCertSANIsolation checks Pillar 1: flags if a business certificate's SAN list mixes domains
// belonging to a DIFFERENT sensitivity group (e.g. core + edge, or private_admin + edge).
func AuditCertSANIsolation(target vault.BusinessAsset, certSANs []string, allAssets []vault.BusinessAsset) []string {
	if len(certSANs) == 0 {
		return nil
	}
	// Map every known domain to its sensitivity group(s)
	domainGroups := make(map[string]map[vault.BusinessSensitivityGroup]string)
	for _, a := range allAssets {
		if a.ID == target.ID || a.SensitivityGroup == target.SensitivityGroup {
			continue
		}
		for _, d := range a.Domains {
			ld := strings.ToLower(strings.TrimSpace(d))
			if ld == "" {
				continue
			}
			if domainGroups[ld] == nil {
				domainGroups[ld] = make(map[vault.BusinessSensitivityGroup]string)
			}
			domainGroups[ld][a.SensitivityGroup] = a.Name
		}
	}

	var conflicts []string
	for _, san := range certSANs {
		ls := strings.ToLower(strings.TrimSpace(san))
		if ls == "" {
			continue
		}
		for dom, grpMap := range domainGroups {
			if domainMatchesSAN(dom, ls) {
				for grp, name := range grpMap {
					entry := fmt.Sprintf("%s (归属 %s / %s)", dom, grp, name)
					if !slices.Contains(conflicts, entry) {
						conflicts = append(conflicts, entry)
					}
				}
			}
		}
	}
	return conflicts
}

func domainMatchesSAN(domain, san string) bool {
	if domain == san {
		return true
	}
	if strings.HasPrefix(san, "*.") {
		suffix := san[1:] // ".example.com"
		if strings.HasSuffix(domain, suffix) {
			prefix := strings.TrimSuffix(domain, suffix)
			return prefix != "" && !strings.Contains(prefix, ".")
		}
	}
	return false
}

func detectStackTraceLeak(body string) bool {
	if body == "" {
		return false
	}
	low := strings.ToLower(body)
	markers := []string{
		"traceback (most recent call last):",
		"goroutine 1 [",
		"fatal error: uncaught",
		"whitelabel error page",
		"sqlstate[",
		"stack trace:",
		"xdebug",
		"django.core.exceptions",
		"at org.springframework.",
	}
	for _, m := range markers {
		if strings.Contains(low, m) {
			return true
		}
	}
	return false
}

// RunActiveMutationProbes executes opt-in harmless Pillar 3/4 black-box parsing-consistency probes:
// case mutation, double-slash, dot-segment, URL-encoded path, X-Forwarded-For spoofing, and sensitive path exposure.
func RunActiveMutationProbes(
	ctx context.Context,
	baseClient *http.Client,
	asset vault.BusinessAsset,
	allowedHosts map[string]bool,
	cfg vault.BusinessSettings,
	limiter *targetRateLimiter,
) []vault.ActiveMutationProbeResult {
	res, _ := runActiveMutationProbesDetailed(ctx, baseClient, asset, allowedHosts, cfg, limiter)
	return res
}

func runActiveMutationProbesDetailed(
	ctx context.Context,
	baseClient *http.Client,
	asset vault.BusinessAsset,
	allowedHosts map[string]bool,
	cfg vault.BusinessSettings,
	limiter *targetRateLimiter,
) ([]vault.ActiveMutationProbeResult, bool) {
	siteURL := strings.TrimRight(strings.TrimSpace(asset.SiteURL), "/")
	if siteURL == "" {
		return nil, false
	}
	u, err := url.Parse(siteURL)
	if err != nil || !isAllowedProbeHost(u.Hostname(), allowedHosts) {
		return nil, false
	}

	originBase := u.Scheme + "://" + u.Host
	proxyRaw := effectiveProxyURL(asset, cfg)
	client := buildBusinessHTTPClient(baseClient, proxyRaw, asset.SkipTLSVerify, 6*time.Second, false)
	attempted := 0
	succeeded := 0
	doProbe := func(path string, extraHeaders map[string]string) (int, string, string, error) {
		attempted++
		if wErr := limiter.Wait(ctx, u.Hostname(), cfg.ProbeMaxQPS); wErr != nil {
			return 0, "", "", wErr
		}
		req, rErr := http.NewRequestWithContext(ctx, http.MethodGet, originBase+path, nil)
		if rErr != nil {
			return 0, "", "", rErr
		}
		applyBusinessProbeHeaders(req, asset, cfg, true)
		for k, v := range extraHeaders {
			req.Header.Set(k, v)
		}
		resp, dErr := client.Do(req)
		if dErr != nil {
			return 0, "", "", dErr
		}
		defer resp.Body.Close()
		succeeded++
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 8192))
		return resp.StatusCode, strings.ToLower(resp.Header.Get("Content-Type")), string(b), nil
	}

	var results []vault.ActiveMutationProbeResult

	// 1. Sensitive non-business path probes (strictly content-validated to avoid SPA 200 index.html false positives)
	sensChecks := []struct {
		kind    string
		path    string
		markers []string
		desc    string
	}{
		{"sensitive_path", "/.git/HEAD", []string{"ref: refs/"}, "Git 仓库元数据 (.git/HEAD) 暴露"},
		{"sensitive_path", "/.env", []string{"app_key=", "db_password=", "secret_key=", "database_url=", "redis_password="}, "环境配置文件 (.env) 泄露"},
		{"sensitive_path", "/phpinfo.php", []string{"php version", "phpinfo()"}, "phpinfo 调试页面暴露"},
		{"sensitive_path", "/openapi.json", []string{"\"openapi\"", "\"paths\""}, "OpenAPI 文档未鉴权公开"},
		{"sensitive_path", "/backup.sql", []string{"create table", "insert into", "-- mysql dump", "-- postgresql"}, "数据库备份文件 (backup.sql) 暴露"},
	}
	if asset.Kind == vault.BusinessKindCMSEdge {
		sensChecks = append(sensChecks,
			struct {
				kind    string
				path    string
				markers []string
				desc    string
			}{"xmlrpc", "/xmlrpc.php", []string{"xml-rpc server accepts post", "xmlrpc"}, "WordPress xmlrpc.php 接口对外暴露"},
			struct {
				kind    string
				path    string
				markers []string
				desc    string
			}{"cms_rest", "/wp-json/wp/v2/users", []string{"\"slug\"", "\"avatar_urls\""}, "WordPress 用户枚举 REST 接口未限制"},
		)
	}

	for _, sc := range sensChecks {
		code, _, body, pErr := doProbe(sc.path, nil)
		if pErr != nil {
			continue
		}
		lowBody := strings.ToLower(body)
		matched := false
		if code >= 200 && code < 300 || (sc.kind == "xmlrpc" && code == 405) {
			for _, m := range sc.markers {
				if strings.Contains(lowBody, m) {
					matched = true
					break
				}
			}
		}
		if matched {
			results = append(results, vault.ActiveMutationProbeResult{
				Kind:       sc.kind,
				Target:     sc.path,
				StatusCode: code,
				Bypassed:   true,
				Detail:     fmt.Sprintf("%s (HTTP %d)", sc.desc, code),
			})
		} else if sc.kind == "xmlrpc" && (code == 403 || code == 404 || code == 410 || code == 444) {
			results = append(results, vault.ActiveMutationProbeResult{
				Kind:       sc.kind,
				Target:     sc.path,
				StatusCode: code,
				Bypassed:   false,
				Detail:     fmt.Sprintf("xmlrpc.php 已在反代侧有效阻断 (HTTP %d)", code),
			})
		}
	}

	// 2. Protected path normalization / case-bypass mutations (Pillar 3)
	protected := slices.Clone(asset.ProtectedPaths)
	if len(protected) == 0 && (asset.Kind == vault.BusinessKindPrivateAdmin || asset.Kind == vault.BusinessKindNewAPI) {
		if asset.Kind == vault.BusinessKindNewAPI {
			protected = []string{"/api/option"}
		} else {
			protected = []string{"/admin"}
		}
	}
	if len(protected) > 3 {
		protected = protected[:3]
	}

	// Probe one nonexistent canary path so SPA catch-all 200 index.html responses are never flagged as gateway bypasses.
	var canaryCode int
	var canaryCT, canaryBody string
	if len(protected) > 0 {
		var rnd [4]byte
		_, _ = rand.Read(rnd[:])
		cPath := "/sns-nonexistent-" + hex.EncodeToString(rnd[:])
		if cc, cct, cb, cErr := doProbe(cPath, nil); cErr == nil {
			canaryCode, canaryCT, canaryBody = cc, cct, strings.TrimSpace(cb)
		}
	}
	isSPAFallback := func(bp string, code int, ct, body string) bool {
		if code < 200 || code >= 300 {
			return false
		}
		trimmed := strings.TrimSpace(body)
		if canaryCode >= 200 && canaryCode < 300 {
			if trimmed == canaryBody {
				return true
			}
			// Same HTML SPA shell served on both nonexistent canary and mutated API route
			lowCanary := strings.ToLower(canaryBody)
			lowBody := strings.ToLower(trimmed)
			if (strings.Contains(canaryCT, "text/html") || strings.Contains(lowCanary, "<!doctype html") || strings.Contains(lowCanary, "<html")) &&
				(strings.Contains(ct, "text/html") || strings.Contains(lowBody, "<!doctype html") || strings.Contains(lowBody, "<html")) {
				return true
			}
		}
		// API route returning HTML index.html on mutated path is a classic SPA fallback, not an API bypass
		if strings.HasPrefix(strings.ToLower(bp), "/api/") &&
			(strings.Contains(ct, "text/html") || strings.Contains(strings.ToLower(trimmed), "<!doctype html")) {
			return true
		}
		return false
	}

	for _, basePath := range protected {
		bp := strings.TrimSpace(basePath)
		if bp == "" || bp == "/" {
			continue
		}
		if !strings.HasPrefix(bp, "/") {
			bp = "/" + bp
		}
		baseCode, _, _, bErr := doProbe(bp, nil)
		if bErr != nil || (baseCode != 401 && baseCode != 403 && baseCode != 404 && baseCode != 429) {
			continue
		}

		variants := []struct {
			kind string
			path string
			desc string
		}{
			{"case_bypass", strings.ToUpper(bp), "路径大小写变异绕过拦截"},
			{"double_slash", "/" + bp, "双斜杠 // 归一化差异绕过"},
			{"dot_segment", "/." + bp, "点段 /./ 归一化差异绕过"},
		}
		if len(bp) > 1 {
			enc := fmt.Sprintf("/%%%02x%s", bp[1], bp[2:])
			variants = append(variants, struct {
				kind string
				path string
				desc string
			}{"url_encoded", enc, "URL 编码路径差异绕过"})
		}

		for _, v := range variants {
			if v.path == bp {
				continue
			}
			vCode, vCT, vBody, vErr := doProbe(v.path, nil)
			if vErr != nil {
				continue
			}
			bypassed := vCode >= 200 && vCode < 300 && !isSPAFallback(bp, vCode, vCT, vBody)
			if bypassed {
				results = append(results, vault.ActiveMutationProbeResult{
					Kind:       v.kind,
					Target:     v.path,
					StatusCode: vCode,
					Bypassed:   true,
					Detail:     fmt.Sprintf("原路径 %s 返回 %d，但变异路径 %s 返回 %d（%s）", bp, baseCode, v.path, vCode, v.desc),
				})
			}
		}

		// XFF spoof comparison on restricted route
		xffCode, xCT, xBody, xErr := doProbe(bp, map[string]string{
			"X-Forwarded-For": "127.0.0.1",
			"X-Real-IP":       "127.0.0.1",
		})
		if xErr == nil && xffCode >= 200 && xffCode < 300 && !isSPAFallback(bp, xffCode, xCT, xBody) && (baseCode == 401 || baseCode == 403 || baseCode == 429) {
			results = append(results, vault.ActiveMutationProbeResult{
				Kind:       "xff_spoof",
				Target:     bp,
				StatusCode: xffCode,
				Bypassed:   true,
				Detail:     fmt.Sprintf("伪造 X-Forwarded-For: 127.0.0.1 将 %s 的响应从 HTTP %d 绕过为 HTTP %d", bp, baseCode, xffCode),
			})
		}
	}

	probeFailed := (attempted > 0 && succeeded == 0) || ctx.Err() != nil
	return results, probeFailed
}

// ProbeRetiredTargets verifies Pillar 1's "No-Resurrection" watchlist:
// retired domains, URLs, or IP:port pairs must stay dead (no DNS/HTTP/TCP/host listener).
func ProbeRetiredTargets(
	ctx context.Context,
	baseClient *http.Client,
	asset vault.BusinessAsset,
	hostListenPorts map[int]bool,
	allowedHosts map[string]bool,
	cfg vault.BusinessSettings,
	limiter *targetRateLimiter,
) vault.RetiredAssetAuditResult {
	seenRetired := make(map[string]bool)
	var targets []string
	addRetired := func(raw string) {
		t := strings.TrimSpace(raw)
		if t == "" {
			return
		}
		canon := strings.ToLower(strings.TrimRight(t, "/"))
		canon = strings.TrimPrefix(canon, "https://")
		canon = strings.TrimPrefix(canon, "http://")
		if seenRetired[canon] {
			return
		}
		seenRetired[canon] = true
		targets = append(targets, t)
	}
	for _, rt := range asset.RetiredTargets {
		addRetired(rt)
	}
	if asset.SiteURL != "" {
		addRetired(asset.SiteURL)
	}
	for _, d := range asset.Domains {
		addRetired(d)
	}
	res := vault.RetiredAssetAuditResult{
		Checked: true,
		Targets: make([]vault.RetiredTargetCheck, 0, len(targets)),
	}
	proxyRaw := effectiveProxyURL(asset, cfg)
	client := buildBusinessHTTPClient(baseClient, proxyRaw, true, 5*time.Second, false)

	for _, raw := range targets {
		t := strings.TrimSpace(raw)
		if t == "" {
			continue
		}
		chk := vault.RetiredTargetCheck{Target: t}
		var host string
		var port int
		var httpURL string

		if strings.HasPrefix(strings.ToLower(t), "http://") || strings.HasPrefix(strings.ToLower(t), "https://") {
			if u, err := url.Parse(t); err == nil {
				host = u.Hostname()
				httpURL = t
				if p, pErr := strconv.Atoi(u.Port()); pErr == nil {
					port = p
				}
			}
		} else if h, pStr, err := net.SplitHostPort(t); err == nil {
			host = h
			port, _ = strconv.Atoi(pStr)
		} else {
			host = strings.Trim(t, "[]")
			httpURL = "https://" + formatURLHost(host)
		}

		if host == "" || !isAllowedProbeHost(host, allowedHosts) {
			chk.Detail = "目标不在登记白名单中"
			res.Targets = append(res.Targets, chk)
			continue
		}

		// 1. Check host listening ports if port is known
		if port > 0 && hostListenPorts[port] {
			chk.HostListen = true
		}

		// 2. Check DNS resolution for domain names (skip raw IPs)
		if _, parseErr := netip.ParseAddr(host); parseErr != nil {
			dnsCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
			addrs, lErr := net.DefaultResolver.LookupHost(dnsCtx, host)
			cancel()
			if lErr == nil && len(addrs) > 0 {
				chk.DNSAlive = true
			}
		}

		// 3. Check TCP reachability when port is explicit
		if port > 0 {
			if err := limiter.Wait(ctx, host, cfg.ProbeMaxQPS); err == nil {
				d := &net.Dialer{Timeout: 2500 * time.Millisecond}
				if conn, dErr := d.DialContext(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(port))); dErr == nil {
					_ = conn.Close()
					chk.TCPAlive = true
				}
			}
		}

		// 4. Check HTTP/HTTPS liveness
		if httpURL != "" {
			if err := limiter.Wait(ctx, host, cfg.ProbeMaxQPS); err == nil {
				if req, rErr := http.NewRequestWithContext(ctx, http.MethodGet, httpURL, nil); rErr == nil {
					applyBusinessProbeHeaders(req, asset, cfg, false)
					if resp, doErr := client.Do(req); doErr == nil {
						_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1024))
						_ = resp.Body.Close()
						if resp.StatusCode < 500 && resp.StatusCode != 444 {
							chk.HTTPAlive = true
						}
					}
				}
			}
		}

		chk.Resurrected = chk.HostListen || chk.TCPAlive || chk.HTTPAlive || chk.DNSAlive
		if chk.Resurrected {
			res.ResurrectedCount++
			var parts []string
			if chk.HostListen {
				parts = append(parts, fmt.Sprintf("宿主机端口 %d 仍在监听", port))
			}
			if chk.TCPAlive {
				parts = append(parts, fmt.Sprintf("公网 TCP:%d 可达", port))
			}
			if chk.HTTPAlive {
				parts = append(parts, "HTTP/HTTPS 仍在响应")
			}
			if chk.DNSAlive {
				parts = append(parts, "DNS 解析记录尚未撤销")
			}
			chk.Detail = strings.Join(parts, "，")
		} else {
			chk.Detail = "确认已彻底下线（无解析/无监听/不可达）"
		}
		res.Targets = append(res.Targets, chk)
	}
	return res
}

func formatURLHost(host string) string {
	h := strings.TrimSpace(host)
	if strings.Contains(h, ":") && !strings.HasPrefix(h, "[") {
		return "[" + h + "]"
	}
	return h
}

func sanitizeShellArg(s string) string {
	var b strings.Builder
	for _, ch := range strings.TrimSpace(s) {
		if (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') ||
			ch == '.' || ch == '-' || ch == '_' || ch == ':' || ch == '/' || ch == '@' {
			b.WriteRune(ch)
		}
	}
	return b.String()
}
