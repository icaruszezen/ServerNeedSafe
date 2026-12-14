package business

import (
	"fmt"
	"net/netip"
	"net/url"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/icaruszezen/ServerNeedSafe/internal/newapi"
	"github.com/icaruszezen/ServerNeedSafe/internal/vault"
)

var (
	nginxCombinedLineRe = regexp.MustCompile(`^([0-9a-fA-F:.\-]+)\s+\S+\s+\S+\s+\[[^\]]+\]\s+"([A-Z]+)\s+([^\s"]+)(?:\s+HTTP/[0-9.]+)?"\s+(\d{3})\s+`)
	frpPortNumberRe     = regexp.MustCompile(`(?i)(?:bindPort|bind_port)\s*=\s*(\d+)`)
	frpDashboardPortRe  = regexp.MustCompile(`(?i)(?:webServer\.port|dashboard_port)\s*=\s*(\d+)`)
	frpDashboardAddrRe  = regexp.MustCompile(`(?i)(?:webServer\.addr|dashboard_addr)\s*=\s*["']?([^"'\s#]+)["']?`)
	frpAllowPortsRe     = regexp.MustCompile(`(?i)(?:allowPorts|allow_ports)\s*=\s*(.+)`)
	frpForceTLSInlineRe = regexp.MustCompile(`(?i)(?:transport\.tls\.force|tls_only)\s*=\s*true\b`)
	frpForceValRe       = regexp.MustCompile(`(?i)^\s*force\s*=\s*true\b`)
	frpTablePortRe      = regexp.MustCompile(`(?i)^\s*port\s*=\s*(\d+)`)
	frpTableAddrRe      = regexp.MustCompile(`(?i)^\s*addr\s*=\s*["']?([^"'\s#]+)["']?`)
	frpAllowPortFieldRe = regexp.MustCompile(`(?i)^\s*(?:start|end|single)\s*=\s*(\d+)`)
	frpUseEncryptionRe  = regexp.MustCompile(`(?i)(?:transport\.)?(?:useencryption|use_encryption)\s*=\s*true\b`)
	frpLocalTargetRe    = regexp.MustCompile(`(?i)(?:localIP|local_ip)\s*=\s*["']?([^"'\s#]+)["']?`)
	frpLocalPortRe      = regexp.MustCompile(`(?i)(?:localPort|local_port)\s*=\s*(\d+)`)
)

// BuildGenericAssetInspectionScript generates a bounded, read-only, low-priority POSIX script for
// non-NewAPI assets (web_api, private_admin, cms_edge, tunnel_mesh, data_internal).
func BuildGenericAssetInspectionScript(
	asset vault.BusinessAsset,
	cursor vault.NewAPILogCursor,
	maxLines int,
	includePosture bool,
	skipHeavy bool,
) string {
	if maxLines < 200 {
		maxLines = 200
	} else if maxLines > 10000 {
		maxLines = 10000
	}

	var b strings.Builder
	b.WriteString(`[ -n "${ZSH_VERSION:-}" ] && emulate -L sh 2>/dev/null || true
export LC_ALL=C LANG=C PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
SNS_OS=$(uname -s 2>/dev/null || echo Linux)
SNS_TO_MODE=0
if [ "$SNS_OS" != "Darwin" ] && command -v timeout >/dev/null 2>&1; then
  if timeout -k 1 2 true >/dev/null 2>&1; then SNS_TO_MODE=1
  elif timeout 2 true >/dev/null 2>&1; then SNS_TO_MODE=2
  fi
fi
HAS_NICE=0; command -v nice >/dev/null 2>&1 && HAS_NICE=1
HAS_IONICE=0; [ "$SNS_OS" != "Darwin" ] && command -v ionice >/dev/null 2>&1 && HAS_IONICE=1
sns_low() {
  _t="$1"; shift
  if [ "$HAS_IONICE" = "1" ] && [ "$HAS_NICE" = "1" ]; then
    if [ "$SNS_TO_MODE" = "1" ]; then timeout -k 1 "$_t" ionice -c 3 nice -n 19 "$@" 2>/dev/null
    elif [ "$SNS_TO_MODE" = "2" ]; then timeout "$_t" ionice -c 3 nice -n 19 "$@" 2>/dev/null
    else ionice -c 3 nice -n 19 "$@" 2>/dev/null
    fi
  elif [ "$HAS_NICE" = "1" ]; then
    if [ "$SNS_TO_MODE" = "1" ]; then timeout -k 1 "$_t" nice -n 19 "$@" 2>/dev/null
    elif [ "$SNS_TO_MODE" = "2" ]; then timeout "$_t" nice -n 19 "$@" 2>/dev/null
    else nice -n 19 "$@" 2>/dev/null
    fi
  else
    if [ "$SNS_TO_MODE" = "1" ]; then timeout -k 1 "$_t" "$@" 2>/dev/null
    elif [ "$SNS_TO_MODE" = "2" ]; then timeout "$_t" "$@" 2>/dev/null
    else "$@" 2>/dev/null
    fi
  fi
}
printf "NOW_UTC=%s\n" "$(date -u '+%Y-%m-%dT%H:%M:%SZ' 2>/dev/null || true)"
`)

	// 1. Container & Service Runtime Status
	b.WriteString("echo \"===BIZ_SEC:RUNTIME===\"\n")
	if ctr := sanitizeShellArg(asset.ContainerName); ctr != "" {
		fmt.Fprintf(&b, `CTR_REF='%s'
if command -v docker >/dev/null 2>&1; then
  INS=$(sns_low 3 docker inspect --format '{{.Id}}|{{.Name}}|{{.Config.Image}}|{{.State.Status}}|{{.State.Running}}|{{.State.OOMKilled}}|{{.State.ExitCode}}|{{.RestartCount}}|{{.State.StartedAt}}|{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}' "$CTR_REF")
  if [ -n "$INS" ]; then
    printf "CTR_INS=%%s\n" "$INS"
  else
    echo "CTR_MISSING=1"
  fi
fi
`, ctr)
	}
	if svc := sanitizeShellArg(asset.ServiceName); svc != "" {
		fmt.Fprintf(&b, `SVC_REF='%s'
if command -v systemctl >/dev/null 2>&1; then
  printf "SVC_STATE=%%s\n" "$(sns_low 2 systemctl is-active "$SVC_REF" || echo inactive)"
fi
`, svc)
	}

	// 2. Localhost Loopback Probe for Dual-Perspective Fault Domain Isolation
	if loopURL := strings.TrimSpace(asset.LoopbackURL); loopURL != "" {
		if u, err := url.Parse(loopURL); err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != "" {
			cleanLoop := strings.ReplaceAll(loopURL, "'", "")
			fmt.Fprintf(&b, `echo "===BIZ_SEC:LOOPBACK==="
if command -v curl >/dev/null 2>&1; then
  L_OUT=$(sns_low 4 curl -skS --max-time 3 -w '\n__LOOP_META__=%%{http_code}|%%{time_total}\n' '%s')
  if [ -n "$L_OUT" ]; then
    L_META=$(printf "%%s\n" "$L_OUT" | grep '^__LOOP_META__=' | tail -n 1)
    printf "LOOP_META=%%s\n" "${L_META#__LOOP_META__=}"
  else
    echo "LOOP_ERR=unreachable"
  fi
fi
`, cleanLoop)
		}
	}

	// 3. Reverse Proxy White-box Audit (Pillar 3) & TRUSTED_PROXIES Alignment — runs on posture sweeps for Web/Admin/CMS/NewAPI
	if includePosture && (asset.Kind == vault.BusinessKindWebAPI || asset.Kind == vault.BusinessKindPrivateAdmin ||
		asset.Kind == vault.BusinessKindCMSEdge || asset.Kind == vault.BusinessKindNewAPI) {
		b.WriteString(BuildGatewayAuditSnippet(asset))
	}

	// 4. Tunnel & Mesh Deep Audit (Pillar 6)
	if asset.Kind == vault.BusinessKindTunnelMesh {
		b.WriteString("echo \"===BIZ_SEC:TUNNEL===\"\n")
		tcfg := sanitizeShellArg(asset.TunnelConfigPath)
		fmt.Fprintf(&b, `TCFG='%s'
if [ -z "$TCFG" ]; then
  for p in /etc/frp/frps.toml /etc/frp/frps.ini /usr/local/frp/frps.toml /usr/local/frp/frps.ini /opt/frp/frps.toml /opt/frp/frps.ini; do
    [ -r "$p" ] && TCFG="$p" && break
  done
fi
if [ -n "$TCFG" ] && [ -r "$TCFG" ]; then
  printf "FRP_CFG_PATH=%%s\n" "$TCFG"
  # Strictly redact auth tokens/passwords on host before emitting lines!
  sns_low 2 awk '!/^[[:space:]]*#/ && NF>0 { low=tolower($0); if (low ~ /(token|password|passwd|secret)[[:space:]]*=/) next; print "FRP_CFG=" $0 }' "$TCFG" | head -n 140
fi
if command -v ss >/dev/null 2>&1; then
  sns_low 2 ss -tulnpH | awk 'tolower($0) ~ /frps/ {print "FRP_LISTEN=" $5}' | head -n 40
fi
if command -v journalctl >/dev/null 2>&1; then
  NONTLS=$(sns_low 2 journalctl -u frps --since "15 minutes ago" --no-pager -q -n 400 | grep -iEc 'non-tls|tls is required|handshake error|not tls' || true)
  printf "FRP_NONTLS_HITS=%%s\n" "${NONTLS:-0}"
fi
[ -r /proc/sys/net/ipv4/ip_forward ] && printf "MESH_IP_FWD=%%s\n" "$(cat /proc/sys/net/ipv4/ip_forward 2>/dev/null || echo 0)"
if command -v tailscale >/dev/null 2>&1; then
  TS_S=$(sns_low 3 tailscale status --json --peers=false || true)
  if [ -n "$TS_S" ]; then
    echo "TS_ACTIVE=1"
    printf "TS_SELF_JSON=%%s\n" "$(printf "%%s" "$TS_S" | tr -d '\r\n' | head -c 8192)"
  fi
fi
WG_LIVE_IFACES=""
if command -v wg >/dev/null 2>&1; then
  WG_AIP=$(sns_low 2 wg show all allowed-ips || true)
  if [ -n "$WG_AIP" ]; then
    printf "%%s\n" "$WG_AIP" | awk 'NF>=3 {ips=$3; for(i=4;i<=NF;i++) ips=ips "," $i; print "WG_PEER=" $1 "|" substr($2,1,8) "|" ips}' | head -n 40
    WG_LIVE_IFACES=$(printf "%%s\n" "$WG_AIP" | awk 'NF>=1 {print $1}' | sort -u | tr '\n' ' ')
  fi
fi
for wgcfg in /etc/wireguard/*.conf; do
  [ -r "$wgcfg" ] || continue
  wgbase=$(basename "$wgcfg" .conf)
  case " $WG_LIVE_IFACES " in *" $wgbase "*) continue ;; esac
  sns_low 2 awk -v ifn="$wgbase" '{low=tolower($0)} low ~ /^[[:space:]]*allowedips[[:space:]]*=/ {sub(/^[^=]*=[[:space:]]*/, ""); sub(/[[:space:]]*#.*/, ""); print "WG_CONF=" ifn "|" $0}' "$wgcfg" | head -n 20
done
if command -v ip >/dev/null 2>&1; then
  sns_low 2 ip rule show | head -n 40 | sed 's/^/IP_RULE=/'
  sns_low 2 ip route show table all | awk '/table[[:space:]]+/ && $0 !~ /table[[:space:]]+(local|main|default|253|254|255)([[:space:]]|$)/ {print "IP_RT=" $0}' | head -n 60
fi
`, tcfg)
	}

	// 5. CMS / WordPress Deep Audit (Pillar 4 + 8/9)
	if includePosture && asset.Kind == vault.BusinessKindCMSEdge {
		wr := sanitizeShellArg(asset.WebRoot)
		fmt.Fprintf(&b, `echo "===BIZ_SEC:CMS==="
WR='%s'
if [ -n "$WR" ] && [ -d "$WR" ]; then
  printf "CMS_ROOT=%%s\n" "$WR"
  [ -f "$WR/wp-config.php" ] && echo "CMS_DETECTED=wordpress"
  if [ -r "$WR/wp-includes/version.php" ]; then
    WPV=$(awk -F"'" '/\$wp_version[[:space:]]*=/ {print $2; exit}' "$WR/wp-includes/version.php" 2>/dev/null || true)
    [ -n "$WPV" ] && printf "CMS_WP_VER=%%s\n" "$WPV"
  fi
  [ -f "$WR/xmlrpc.php" ] && echo "CMS_XMLRPC_FILE=1"
  if [ -d "$WR/wp-content/plugins" ]; then
    ls -1 "$WR/wp-content/plugins" 2>/dev/null | head -n 50 | sed 's/^/CMS_PLUGIN=/'
    for pdir in "$WR/wp-content/plugins"/*; do
      [ -d "$pdir" ] || continue
      pslug=$(basename "$pdir")
      pver=$(sns_low 2 awk '{low=tolower($0)} low ~ /^[[:space:]*]*version:[[:space:]]*[0-9]/ {sub(/^[^:]*:[[:space:]]*/, ""); sub(/[[:space:]\r].*/, ""); print; exit}' "$pdir"/*.php 2>/dev/null | head -n 1 || true)
      [ -n "$pver" ] && printf "CMS_PVER=%%s|%%s\n" "$pslug" "$pver"
    done | head -n 40
  fi
  sns_low 3 find "$WR" -maxdepth 3 -type f \( -name '*.sql' -o -name '*.sql.gz' -o -name '*.bak' -o -name '*.tar.gz' -o -name '*.zip' -o -name '.env' \) 2>/dev/null | head -n 20 | sed 's/^/CMS_BAK=/'
  sns_low 3 find "$WR" -maxdepth 4 -type f \( -name '*.php' -o -name '*.phtml' \) -mtime -2 2>/dev/null | head -n 15 | sed 's/^/CMS_RECENT=/'
fi
`, wr)
	}

	// 6. Incremental Reverse Proxy Access Log Collection (Pillar 9 dynamic attack awareness)
	if !skipHeavy && (asset.Kind == vault.BusinessKindWebAPI || asset.Kind == vault.BusinessKindPrivateAdmin || asset.Kind == vault.BusinessKindCMSEdge) {
		logPath := sanitizeShellArg(asset.AccessLogPath)
		if logPath == "" {
			logPath = sanitizeShellArg(cursor.AccessLogPath)
		}
		dom := ""
		if len(asset.Domains) > 0 {
			dom = sanitizeShellArg(asset.Domains[0])
		}
		prevInode := sanitizeShellArg(cursor.AccessLogInode)
		prevOffset := max(int64(0), cursor.AccessLogOffset)
		fmt.Fprintf(&b, `echo "===BIZ_SEC:ACCESS_LOG==="
LOG_F='%s'
DOM_HINT='%s'
if [ -z "$LOG_F" ] && [ -n "$DOM_HINT" ]; then
  for cand in "/www/wwwlogs/${DOM_HINT}.log" "/var/log/nginx/${DOM_HINT}.access.log" "/var/log/nginx/${DOM_HINT}.log" "/var/log/nginx/access.log"; do
    [ -r "$cand" ] && LOG_F="$cand" && break
  done
fi
if [ -n "$LOG_F" ] && [ -r "$LOG_F" ]; then
  printf "LOG_PATH=%%s\n" "$LOG_F"
  CUR_ST=$(stat -c '%%i|%%s' "$LOG_F" 2>/dev/null || stat -f '%%i|%%z' "$LOG_F" 2>/dev/null || true)
  printf "LOG_STAT=%%s\n" "$CUR_ST"
  CUR_INO=$(printf "%%s" "$CUR_ST" | cut -d'|' -f1)
  CUR_SZ=$(printf "%%s" "$CUR_ST" | cut -d'|' -f2)
  PREV_INO='%s'
  PREV_OFF=%d
  if [ -n "$CUR_INO" ] && [ -n "$PREV_INO" ] && [ "$CUR_INO" = "$PREV_INO" ] && [ "${CUR_SZ:-0}" -gt "$PREV_OFF" ] 2>/dev/null; then
    DELTA=$((CUR_SZ - PREV_OFF))
    [ "$DELTA" -gt 1048576 ] && DELTA=1048576
    sns_low 3 tail -c "$DELTA" "$LOG_F" | tail -n %d | sed 's/^/ALOG=/'
  elif [ -z "$PREV_INO" ] || [ "$CUR_INO" != "$PREV_INO" ] || [ "${CUR_SZ:-0}" -lt "$PREV_OFF" ] 2>/dev/null; then
    sns_low 3 tail -n %d "$LOG_F" | sed 's/^/ALOG=/'
  fi
fi
`, logPath, dom, prevInode, prevOffset, maxLines, min(maxLines, 600))
	}

	b.WriteString("echo \"===SNS_BIZ_ASSET_END===\"\ntrue\n")
	return b.String()
}

// BuildPeerTunnelClientScript generates a POSIX/BusyBox-compatible (OpenWrt-safe!) script
// to audit frpc config encryption and probe whether local target ports are alive (detecting dead/zombie mappings).
func BuildPeerTunnelClientScript(clientConfigPath string) string {
	cfg := sanitizeShellArg(clientConfigPath)
	return fmt.Sprintf(`[ -n "${ZSH_VERSION:-}" ] && emulate -L sh 2>/dev/null || true
export LC_ALL=C LANG=C PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
echo "===BIZ_PEER_FRP==="
FCFG='%s'
if [ -z "$FCFG" ]; then
  for p in /etc/frp/frpc.toml /etc/frp/frpc.ini /etc/config/frpc /usr/local/frp/frpc.toml /opt/frp/frpc.toml; do
    [ -r "$p" ] && FCFG="$p" && break
  done
fi
if [ -n "$FCFG" ] && [ -r "$FCFG" ]; then
  printf "PEER_FRP_CFG=%%s\n" "$FCFG"
  awk '!/^[[:space:]]*#/ && NF>0 { low=tolower($0); if (low ~ /(token|password|passwd|secret)[[:space:]]*=/) next; print "PEER_LINE=" $0 }' "$FCFG" 2>/dev/null | head -n 180
fi
if command -v ss >/dev/null 2>&1; then
  ss -tuln 2>/dev/null | awk 'NR>1 {print "PEER_LP=" $5}' | head -n 100
elif command -v netstat >/dev/null 2>&1; then
  netstat -tuln 2>/dev/null | awk 'NR>2 {print "PEER_LP=" $4}' | head -n 100
fi
echo "===BIZ_PEER_FRP_END==="
true
`, cfg)
}

// EvaluateGenericAsset parses BuildGenericAssetInspectionScript output + Outside-In probe results
// into a BusinessAssetSnapshot, next log cursor, and deterministic BusinessSecurityEvents.
func EvaluateGenericAsset(
	asset vault.BusinessAsset,
	srvName string,
	srvHost string,
	cfg vault.BusinessSettings,
	site vault.BusinessSiteProbeStatus,
	activeMutations []vault.ActiveMutationProbeResult,
	retiredAudit *vault.RetiredAssetAuditResult,
	stdout string,
	peerOutputs map[string]string, // peerServerName -> peer script stdout
	prevCursor vault.NewAPILogCursor,
	includePosture bool,
	durationMs int64,
	now time.Time,
) (*vault.BusinessAssetSnapshot, vault.NewAPILogCursor, []vault.BusinessSecurityEvent) {
	if now.IsZero() {
		now = time.Now().UTC()
	}

	nextCursor := prevCursor
	snap := &vault.BusinessAssetSnapshot{
		AssetID:           asset.ID,
		AssetName:         asset.Name,
		Kind:              asset.Kind,
		SensitivityGroup:  asset.SensitivityGroup,
		ServerID:          asset.ServerID,
		ServerName:        srvName,
		ServerHost:        srvHost,
		CollectedAt:       now,
		CollectDurationMs: durationMs,
		ThreatLevel:       vault.BusinessThreatSafe,
		ThreatScore:       0,
		DefenseScore:      100,
		FaultDomain:       vault.BusinessFaultHealthy,
		FaultSummary:      "业务运行正常",
		Site:              site,
		RetiredAudit:      retiredAudit,
	}
	if includePosture {
		t := now
		snap.PostureCollectedAt = &t
	}
	if len(activeMutations) > 0 {
		t := now
		snap.ActiveProbeAt = &t
	}

	// Parse remote script sections
	var svcState string
	var gwLines, btConfs, frpCfgLines, frpListenLines, tsLines []string
	var tpEnvLines, tpBridgeSubnets, tpCtrSubnets []string
	tpChecked := false
	var wgPeerLines, wgConfLines, tunnelIPRules, tunnelIPRoutes []string
	var tsSelfJSON string
	var gwProxy string
	gwParsed := false
	hasRuntimeSection := strings.Contains(stdout, "===BIZ_SEC:RUNTIME===")
	ctrMissingExplicit := false
	frpCfgPath := ""
	frpNonTLSHits := 0
	meshIPFwd := false
	tsActive := false
	var cmsRoot, cmsDetected, cmsWPVer string
	cmsXMLRPCFile := false
	var cmsPlugins, cmsBaks, cmsRecent []string
	var cmsPluginVersions []vault.CMSPluginInfo
	var accessLogLines []string

	section := ""
	for _, rawLine := range strings.Split(stdout, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "===BIZ_SEC:") && strings.HasSuffix(line, "===") {
			section = strings.TrimSuffix(strings.TrimPrefix(line, "===BIZ_SEC:"), "===")
			continue
		}
		switch section {
		case "RUNTIME":
			if strings.HasPrefix(line, "CTR_INS=") {
				parts := strings.SplitN(strings.TrimPrefix(line, "CTR_INS="), "|", 10)
				if len(parts) >= 10 {
					snap.Container.Found = true
					snap.Container.ContainerID = parts[0]
					if len(snap.Container.ContainerID) > 12 {
						snap.Container.ContainerID = snap.Container.ContainerID[:12]
					}
					snap.Container.ContainerName = strings.TrimPrefix(parts[1], "/")
					snap.Container.Image = parts[2]
					snap.Container.State = parts[3]
					snap.Container.Running = strings.EqualFold(parts[4], "true")
					snap.Container.OOMKilled = strings.EqualFold(parts[5], "true")
					snap.Container.ExitCode, _ = strconv.Atoi(parts[6])
					snap.Container.RestartCount, _ = strconv.Atoi(parts[7])
					snap.Container.Health = parts[9]
				}
			} else if line == "CTR_MISSING=1" {
				ctrMissingExplicit = true
				snap.Container.Found = false
				snap.Container.State = "missing"
			} else if strings.HasPrefix(line, "SVC_STATE=") {
				svcState = strings.TrimSpace(strings.TrimPrefix(line, "SVC_STATE="))
			}

		case "LOOPBACK":
			snap.Loopback.Checked = true
			snap.Loopback.URL = asset.LoopbackURL
			if strings.HasPrefix(line, "LOOP_META=") {
				parts := strings.SplitN(strings.TrimPrefix(line, "LOOP_META="), "|", 2)
				if len(parts) == 2 {
					code, _ := strconv.Atoi(parts[0])
					secF, _ := strconv.ParseFloat(parts[1], 64)
					snap.Loopback.StatusCode = code
					snap.Loopback.LatencyMs = max(1, int64(secF*1000))
					snap.Loopback.Reachable = code > 0
					snap.Loopback.APIStatusOK = code >= 200 && code < 400
				}
			} else if strings.HasPrefix(line, "LOOP_ERR=") {
				snap.Loopback.Error = strings.TrimPrefix(line, "LOOP_ERR=")
			}

		case "GATEWAY":
			if strings.HasPrefix(line, "GW_PROXY=") {
				gwProxy = strings.TrimPrefix(line, "GW_PROXY=")
			} else if line == "GW_PARSED=1" {
				gwParsed = true
			} else if strings.HasPrefix(line, "GW_LINE=") {
				gwLines = append(gwLines, strings.TrimPrefix(line, "GW_LINE="))
			} else if strings.HasPrefix(line, "BT_CONF=") {
				btConfs = append(btConfs, strings.TrimPrefix(line, "BT_CONF="))
			} else if line == "TP_CHECKED=1" {
				tpChecked = true
			} else if strings.HasPrefix(line, "TP_ENV=") {
				tpEnvLines = append(tpEnvLines, strings.TrimPrefix(line, "TP_ENV="))
			} else if strings.HasPrefix(line, "TP_BR=") {
				if pfx, err := netip.ParsePrefix(strings.TrimSpace(strings.TrimPrefix(line, "TP_BR="))); err == nil {
					cidr := pfx.Masked().String()
					if !slices.Contains(tpBridgeSubnets, cidr) {
						tpBridgeSubnets = append(tpBridgeSubnets, cidr)
					}
				}
			} else if strings.HasPrefix(line, "TP_CTR_BR=") {
				if pfx, err := netip.ParsePrefix(strings.TrimSpace(strings.TrimPrefix(line, "TP_CTR_BR="))); err == nil {
					cidr := pfx.Masked().String()
					if !slices.Contains(tpCtrSubnets, cidr) {
						tpCtrSubnets = append(tpCtrSubnets, cidr)
					}
				}
			}

		case "TUNNEL":
			switch {
			case strings.HasPrefix(line, "FRP_CFG_PATH="):
				frpCfgPath = strings.TrimPrefix(line, "FRP_CFG_PATH=")
			case strings.HasPrefix(line, "FRP_CFG="):
				frpCfgLines = append(frpCfgLines, strings.TrimPrefix(line, "FRP_CFG="))
			case strings.HasPrefix(line, "FRP_LISTEN="):
				frpListenLines = append(frpListenLines, strings.TrimPrefix(line, "FRP_LISTEN="))
			case strings.HasPrefix(line, "FRP_NONTLS_HITS="):
				frpNonTLSHits, _ = strconv.Atoi(strings.TrimPrefix(line, "FRP_NONTLS_HITS="))
			case strings.HasPrefix(line, "MESH_IP_FWD="):
				meshIPFwd = strings.TrimPrefix(line, "MESH_IP_FWD=") == "1"
			case line == "TS_ACTIVE=1":
				tsActive = true
			case strings.HasPrefix(line, "TS_SELF_JSON="):
				tsSelfJSON = strings.TrimPrefix(line, "TS_SELF_JSON=")
			case strings.HasPrefix(line, "TS_LINE="):
				tsLines = append(tsLines, strings.TrimPrefix(line, "TS_LINE="))
			case strings.HasPrefix(line, "WG_PEER="):
				wgPeerLines = append(wgPeerLines, strings.TrimPrefix(line, "WG_PEER="))
			case strings.HasPrefix(line, "WG_CONF="):
				wgConfLines = append(wgConfLines, strings.TrimPrefix(line, "WG_CONF="))
			case strings.HasPrefix(line, "IP_RULE="):
				tunnelIPRules = append(tunnelIPRules, strings.TrimPrefix(line, "IP_RULE="))
			case strings.HasPrefix(line, "IP_RT="):
				tunnelIPRoutes = append(tunnelIPRoutes, strings.TrimPrefix(line, "IP_RT="))
			}

		case "CMS":
			switch {
			case strings.HasPrefix(line, "CMS_ROOT="):
				cmsRoot = strings.TrimPrefix(line, "CMS_ROOT=")
			case strings.HasPrefix(line, "CMS_DETECTED="):
				cmsDetected = strings.TrimPrefix(line, "CMS_DETECTED=")
			case strings.HasPrefix(line, "CMS_WP_VER="):
				cmsWPVer = strings.TrimSpace(strings.TrimPrefix(line, "CMS_WP_VER="))
			case line == "CMS_XMLRPC_FILE=1":
				cmsXMLRPCFile = true
			case strings.HasPrefix(line, "CMS_PLUGIN="):
				cmsPlugins = append(cmsPlugins, strings.TrimPrefix(line, "CMS_PLUGIN="))
			case strings.HasPrefix(line, "CMS_PVER="):
				parts := strings.SplitN(strings.TrimPrefix(line, "CMS_PVER="), "|", 2)
				if len(parts) == 2 && strings.TrimSpace(parts[0]) != "" {
					cmsPluginVersions = append(cmsPluginVersions, vault.CMSPluginInfo{
						Name:    strings.TrimSpace(parts[0]),
						Version: strings.TrimSpace(parts[1]),
					})
				}
			case strings.HasPrefix(line, "CMS_BAK="):
				cmsBaks = append(cmsBaks, strings.TrimPrefix(line, "CMS_BAK="))
			case strings.HasPrefix(line, "CMS_RECENT="):
				cmsRecent = append(cmsRecent, strings.TrimPrefix(line, "CMS_RECENT="))
			}

		case "ACCESS_LOG":
			switch {
			case strings.HasPrefix(line, "LOG_PATH="):
				snap.ResolvedLogPath = strings.TrimPrefix(line, "LOG_PATH=")
				nextCursor.AccessLogPath = snap.ResolvedLogPath
			case strings.HasPrefix(line, "LOG_STAT="):
				parts := strings.SplitN(strings.TrimPrefix(line, "LOG_STAT="), "|", 2)
				if len(parts) == 2 {
					nextCursor.AccessLogInode = parts[0]
					if sz, err := strconv.ParseInt(parts[1], 10, 64); err == nil {
						nextCursor.AccessLogOffset = sz
					}
				}
			case strings.HasPrefix(line, "ALOG="):
				accessLogLines = append(accessLogLines, strings.TrimPrefix(line, "ALOG="))
			}
		}
	}

	rulesByKind := make(map[string]vault.BusinessRule, len(cfg.Rules))
	for _, r := range cfg.Rules {
		rulesByKind[r.Kind] = r
	}
	ruleEnabled := func(kind string) bool {
		if r, ok := rulesByKind[kind]; ok {
			return r.Enabled
		}
		return true
	}

	var events []vault.BusinessSecurityEvent
	addEvent := func(ruleKind, cat string, sev vault.AlertSeverity, title, summary, metric, thresh, dataSrc, layer, choke, hint string, ips, paths []string, ports []int, samples []string, hits int) {
		if !ruleEnabled(ruleKind) {
			return
		}
		rName := ruleKind
		if r, ok := rulesByKind[ruleKind]; ok {
			rName = r.Name
		}
		ev := vault.BusinessSecurityEvent{
			DedupKey:         fmt.Sprintf("biz|%s|%s", asset.ID, ruleKind),
			Scope:            "business",
			Layer:            layer,
			AssetID:          asset.ID,
			AssetName:        asset.Name,
			AssetKind:        asset.Kind,
			SensitivityGroup: asset.SensitivityGroup,
			ServerID:         asset.ServerID,
			ServerName:       srvName,
			Category:         cat,
			RuleKind:         ruleKind,
			RuleName:         rName,
			Severity:         sev,
			Status:           vault.AlertStatusFiring,
			Title:            title,
			Summary:          summary,
			MetricText:       metric,
			ThresholdText:    thresh,
			DataSource:       dataSrc,
			ChokePoint:       choke,
			RemediationHint:  hint,
			SourceIPs:        ips,
			TargetPaths:      paths,
			TargetPorts:      ports,
			HitCount:         max(1, hits),
			EvidenceSamples:  samples,
			FirstSeenAt:      now,
			LastSeenAt:       now,
		}
		events = append(events, ev)
		if sev == vault.SeverityCritical {
			snap.ThreatScore = min(100, snap.ThreatScore+32)
			snap.DefenseScore = max(0, snap.DefenseScore-24)
		} else {
			snap.ThreatScore = min(100, snap.ThreatScore+15)
			snap.DefenseScore = max(0, snap.DefenseScore-12)
		}
	}

	// --- 1. Container / Service Runtime Health ---
	ctrDown := hasRuntimeSection && asset.ContainerName != "" && (ctrMissingExplicit || (snap.Container.Found && (!snap.Container.Running || snap.Container.OOMKilled)))
	svcDown := hasRuntimeSection && asset.ServiceName != "" && svcState != "" && svcState != "active"
	if ctrDown && svcDown {
		snap.FaultDomain = vault.BusinessFaultContainerDown
		snap.FaultSummary = fmt.Sprintf("关联容器 %s (%s) 与守护服务 %s (%s) 均异常", asset.ContainerName, snap.Container.State, asset.ServiceName, svcState)
		addEvent("biz_runtime_down", "availability", vault.SeverityCritical,
			fmt.Sprintf("业务容器 %s 与守护服务 %s 均异常停止", asset.ContainerName, asset.ServiceName),
			fmt.Sprintf("容器状态=%s (OOMKilled=%v, ExitCode=%d)；systemctl is-active %s=%s", snap.Container.State, snap.Container.OOMKilled, snap.Container.ExitCode, asset.ServiceName, svcState),
			fmt.Sprintf("%s / %s", snap.Container.State, svcState), "running / active", "runtime_inspect", "inside_out",
			"排查容器退出原因/OOM 内存限额与 journalctl 服务日志并恢复运行", "", nil, nil, nil, nil, 1)
	} else if ctrDown {
		snap.FaultDomain = vault.BusinessFaultContainerDown
		snap.FaultSummary = fmt.Sprintf("关联容器 %s 状态异常 (%s)", asset.ContainerName, snap.Container.State)
		addEvent("biz_runtime_down", "availability", vault.SeverityCritical,
			fmt.Sprintf("业务容器 %s 停止或异常退出", asset.ContainerName),
			fmt.Sprintf("容器状态=%s，OOMKilled=%v，ExitCode=%d", snap.Container.State, snap.Container.OOMKilled, snap.Container.ExitCode),
			snap.Container.State, "running", "container_inspect", "inside_out",
			"排查容器退出原因/OOM 内存限额并恢复服务", "", nil, nil, nil, nil, 1)
	} else if svcDown {
		snap.FaultDomain = vault.BusinessFaultServiceDown
		snap.FaultSummary = fmt.Sprintf("关联服务 %s 状态为 %s", asset.ServiceName, svcState)
		addEvent("biz_runtime_down", "availability", vault.SeverityCritical,
			fmt.Sprintf("业务守护服务 %s 非活跃 (%s)", asset.ServiceName, svcState),
			fmt.Sprintf("systemctl is-active %s 返回 %s", asset.ServiceName, svcState),
			svcState, "active", "systemd_inspect", "inside_out",
			"排查 journalctl 服务日志并恢复守护进程", "", nil, nil, nil, nil, 1)
	}

	// --- 2. Outside-In Site Availability, Latency, TLS, SAN, CDN Origin, Stacktrace ---
	if site.Configured {
		if !site.Reachable || !site.APIStatusOK || (asset.CheckHomepage && !site.HomepageOK) {
			if snap.FaultDomain == vault.BusinessFaultHealthy {
				if snap.Loopback.Checked && snap.Loopback.APIStatusOK {
					snap.FaultDomain = vault.BusinessFaultProxyOrNetwork
					snap.FaultSummary = "本地回环健康但外部不可达（反代/CDN/防火墙故障）"
				} else if snap.Loopback.Checked && !snap.Loopback.APIStatusOK {
					snap.FaultDomain = vault.BusinessFaultAppUnresponsive
					snap.FaultSummary = "外部与本机回环均不可达（应用进程无响应）"
				} else {
					snap.FaultDomain = vault.BusinessFaultProxyOrNetwork
					snap.FaultSummary = fallbackString(site.Error, "外部业务端点不可达")
				}
			}
			addEvent("biz_site_down", "availability", vault.SeverityCritical,
				"业务对外端点不可达或健康检查失败",
				fallbackString(site.Error, fmt.Sprintf("HTTP %d", site.StatusCode)),
				fmt.Sprintf("HTTP %d", site.StatusCode), "2xx/3xx", "site_probe", "outside_in",
				"对照本地回环与反代日志排查上游进程或 CDN/网关故障", "", nil, nil, nil, nil, 1)
		} else {
			if r, ok := rulesByKind["biz_site_slow"]; ok && r.Enabled {
				if float64(site.LatencyMs) >= r.CriticalThreshold {
					snap.FaultDomain = vault.BusinessFaultDegraded
					addEvent("biz_site_slow", "availability", vault.SeverityCritical,
						"业务对外响应延迟严重过高", fmt.Sprintf("拨测耗时 %dms", site.LatencyMs),
						fmt.Sprintf("%dms", site.LatencyMs), fmt.Sprintf(">=%.0fms", r.CriticalThreshold), "site_probe", "outside_in",
						"排查慢查询、上游超时或慢速 DoS 攻击", "", nil, nil, nil, nil, 1)
				} else if float64(site.LatencyMs) >= r.WarningThreshold {
					addEvent("biz_site_slow", "availability", vault.SeverityWarning,
						"业务对外响应延迟偏高", fmt.Sprintf("拨测耗时 %dms", site.LatencyMs),
						fmt.Sprintf("%dms", site.LatencyMs), fmt.Sprintf(">=%.0fms", r.WarningThreshold), "site_probe", "outside_in",
						"核查网络链路与反代上游负载", "", nil, nil, nil, nil, 1)
				}
			}
		}

		// TLS expiry
		if site.TLSEnabled && site.TLSExpiryAt != nil {
			warnD := 14.0
			critD := 3.0
			if r, ok := rulesByKind["biz_tls_expiring"]; ok {
				if r.WarningThreshold > 0 {
					warnD = r.WarningThreshold
				}
				if r.CriticalThreshold > 0 {
					critD = r.CriticalThreshold
				}
			}
			if !site.TLSValid || float64(site.TLSDaysLeft) <= critD {
				if snap.FaultDomain == vault.BusinessFaultHealthy {
					snap.FaultDomain = vault.BusinessFaultTLSWarning
				}
				addEvent("biz_tls_expiring", "availability", vault.SeverityCritical,
					"业务 HTTPS 证书已失效或即将过期",
					fmt.Sprintf("剩余 %d 天，签发者: %s", site.TLSDaysLeft, site.TLSIssuer),
					fmt.Sprintf("%d 天", site.TLSDaysLeft), fmt.Sprintf("<=%.0f 天", critD), "site_probe", "outside_in",
					"立即检查 ACME / Certbot 自动续期任务并更新证书", "", nil, nil, nil, nil, 1)
			} else if float64(site.TLSDaysLeft) <= warnD {
				addEvent("biz_tls_expiring", "availability", vault.SeverityWarning,
					"业务 HTTPS 证书剩余有效期不足",
					fmt.Sprintf("剩余 %d 天，签发者: %s", site.TLSDaysLeft, site.TLSIssuer),
					fmt.Sprintf("%d 天", site.TLSDaysLeft), fmt.Sprintf("<=%.0f 天", warnD), "site_probe", "outside_in",
					"检查证书自动续期任务状态", "", nil, nil, nil, nil, 1)
			}
		}

		// Pillar 1: Cert SAN cross-group isolation
		if len(site.CertSANCrossGroup) > 0 {
			addEvent("biz_cert_san_cross_group", "anti_osint", vault.SeverityWarning,
				"TLS 证书 SAN 跨敏感度分组混签",
				fmt.Sprintf("当前业务分组为 %s，但证书 SAN 同时包含其他分组域名：%s", asset.SensitivityGroup, strings.Join(site.CertSANCrossGroup, "；")),
				fmt.Sprintf("%d 个混签域名", len(site.CertSANCrossGroup)), "同组隔离", "site_probe", "outside_in",
				"为核心生产、私有管理面与边缘站拆分独立单域名/同组证书，阻断 CT 日志与 SAN 串联", "", nil, nil, nil, site.CertSANCrossGroup, 1)
		}

		// Pillar 1: CDN Origin Direct-Connect Bypass
		if site.OriginDirect != nil && site.OriginDirect.DirectBypass {
			addEvent("biz_cdn_origin_bypass", "anti_osint", vault.SeverityCritical,
				"CDN/WAF 源站 IP 可携带 Host 头直连绕过",
				site.OriginDirect.Detail,
				fmt.Sprintf("HTTP %d", site.OriginDirect.StatusCode), "拒绝直连", "origin_direct_probe", "outside_in",
				"源站防火墙仅放行 CDN 回源网段或开启 Authenticated Origin Pulls 双向校验", "", nil, nil, []int{443}, []string{site.OriginDirect.Detail}, 1)
		}

		// Pillar 3: HTTP :80 cleartext & stacktrace (Weak TLS / 0-RTT consolidated below to avoid duplicate events)
		if site.HTTP80CleartextOpen && (asset.SensitivityGroup == vault.SensitivityCore || asset.SensitivityGroup == vault.SensitivityPrivateAdmin) {
			addEvent("biz_http_cleartext_open", "gateway_tls", vault.SeverityWarning,
				"高敏业务明文 HTTP :80 直接返回内容未跳转 HTTPS",
				fmt.Sprintf("访问 http://%s 直接返回 HTTP 2xx，存在明文凭据窃听与降级风险", firstOrEmpty(asset.Domains)),
				":80 明文开放", "301→HTTPS/444", "site_probe", "outside_in",
				"除 /.well-known/acme-challenge/ 外全面将 :80 301 跳转 HTTPS 或直接返回 444", "", nil, nil, []int{80}, nil, 1)
		}
		if site.StackTraceLeaked {
			addEvent("biz_error_stacktrace_leak", "app_admin", vault.SeverityWarning,
				"应用响应泄露内部异常堆栈或调试指纹",
				"外部拨测响应体包含后端框架堆栈、SQL 错误或调试页特征", "堆栈泄露", "关闭调试输出", "site_probe", "outside_in",
				"关闭生产环境 Debug 模式并在反代统一拦截异常页面", "", nil, nil, nil, nil, 1)
		}
	}

	// --- 3. Pillar 3: Gateway White-box + Active Mutation Probes ---
	var tlsWeakReasons []string
	var tlsWeakSamples []string
	tlsWeakDataSrc := "site_probe"
	tlsWeakLayer := "outside_in"
	if site.Configured && site.WeakTLSDetected {
		tlsWeakReasons = append(tlsWeakReasons, fallbackString(site.WeakTLSDetail, "外部探测到弱 TLS 协议/套件"))
		if site.WeakTLSDetail != "" {
			tlsWeakSamples = append(tlsWeakSamples, site.WeakTLSDetail)
		}
	}

	if includePosture || len(activeMutations) > 0 {
		gw := analyzeGatewayConfig(asset, gwProxy, gwParsed, gwLines, btConfs, activeMutations)
		if gw == nil && (tpChecked || len(tpEnvLines) > 0) {
			gw = &vault.GatewayAuditResult{
				Checked:   true,
				ProxyType: fallbackString(gwProxy, asset.ReverseProxyType),
			}
		}
		if gw != nil {
			if tpChecked || len(tpEnvLines) > 0 {
				effectiveBridges := tpBridgeSubnets
				if len(tpCtrSubnets) > 0 {
					effectiveBridges = tpCtrSubnets
				}
				tpAud := analyzeTrustedProxies(asset, gw, tpChecked, tpEnvLines, effectiveBridges)
				gw.TrustedProxyAudit = tpAud
				if tpAud != nil && len(tpAud.Issues) > 0 {
					sev := vault.SeverityWarning
					if tpAud.WildcardRisk {
						sev = vault.SeverityCritical
					}
					addEvent("biz_trusted_proxies_mismatch", "gateway_tls", sev,
						"后端 TRUSTED_PROXIES 与反代/Docker 网桥不对齐",
						strings.Join(tpAud.Issues, "；"),
						fallbackString(strings.Join(tpAud.ConfiguredValues, ","), "未配置"),
						"精确匹配反代/网桥 CIDR", "trusted_proxies_audit", "cross_layer",
						"将容器/服务 TRUSTED_PROXIES 精确配置为反代回环或 Docker 网桥 CIDR（严禁 0.0.0.0/0 或 *）",
						"", nil, nil, nil, tpAud.Issues, 1)
				}
			}
			snap.GatewayAudit = gw
			if len(gw.WeakTLSConfig) > 0 && !(site.Configured && site.WeakTLSDetected) {
				tlsWeakReasons = append(tlsWeakReasons, gw.WeakTLSConfig...)
				tlsWeakSamples = append(tlsWeakSamples, gw.WeakTLSConfig...)
				tlsWeakDataSrc = "gateway_config"
				tlsWeakLayer = "inside_out"
			}
			if gw.EarlyDataEnabled && (asset.SensitivityGroup == vault.SensitivityCore || asset.SensitivityGroup == vault.SensitivityPrivateAdmin) {
				snap.Site.EarlyData0RTT = true
				tlsWeakReasons = append(tlsWeakReasons, "关键业务反代启用了 TLS 1.3 0-RTT (ssl_early_data on)，存在非幂等请求重放风险")
				tlsWeakSamples = append(tlsWeakSamples, "ssl_early_data on")
				if len(tlsWeakReasons) == 1 {
					tlsWeakDataSrc = "gateway_config"
					tlsWeakLayer = "inside_out"
				} else {
					tlsWeakLayer = "cross_layer"
				}
			}
			if gw.XFFAppendRisk || hasMutationBypassKind(activeMutations, "xff_spoof") {
				addEvent("biz_gateway_xff_spoof", "gateway_tls", vault.SeverityCritical,
					"反代真实 IP 链可被公网伪造 X-Forwarded-For",
					"检测到边缘反代拼接 $proxy_add_x_forwarded_for 或伪造 XFF 可绕过限流/访问控制",
					"XFF 风险", "覆写 $remote_addr", "gateway_audit", "cross_layer",
					"边缘反代强制覆写 X-Forwarded-For 为 $remote_addr（或校验后的 CDN 可信头）并校准后端 TRUSTED_PROXIES", "", nil, nil, nil, gw.Issues, 1)
			}
			var bypassSamples []string
			for _, m := range activeMutations {
				if m.Bypassed && m.Kind != "xff_spoof" {
					bypassSamples = append(bypassSamples, m.Detail)
				}
			}
			if gw.UploadExecRisk {
				bypassSamples = append(bypassSamples, "上传目录缺少禁止 PHP/脚本执行拦截规则")
			}
			if len(gw.SensitivePathsUnblocked) > 0 {
				bypassSamples = append(bypassSamples, "未在反代拦截敏感路径: "+strings.Join(gw.SensitivePathsUnblocked, ", "))
			}
			if len(gw.CaseInsensitiveBypassRisk) > 0 {
				bypassSamples = append(bypassSamples, gw.CaseInsensitiveBypassRisk...)
			}
			if len(gw.BaotaOverwriteRisk) > 0 {
				bypassSamples = append(bypassSamples, gw.BaotaOverwriteRisk...)
			}
			if len(bypassSamples) > 0 {
				sev := vault.SeverityWarning
				if hasNonXFFMutationBypass(activeMutations) || gw.UploadExecRisk {
					sev = vault.SeverityCritical
				}
				addEvent("biz_gateway_bypass_risk", "gateway_tls", sev,
					"Web 网关解析一致性 / 敏感路径 / 上传隔离存在绕过风险",
					strings.Join(bypassSamples[:min(3, len(bypassSamples))], "；"),
					fmt.Sprintf("%d 项风险", len(bypassSamples)), "全部阻断", "gateway_audit", "cross_layer",
					"在反代补齐严格区分大小写/归一化路径拦截、.git/.env 阻断及上传目录禁脚本执行", "", nil, nil, nil, bypassSamples[:min(6, len(bypassSamples))], 1)
			}
		}
	}
	if len(tlsWeakReasons) > 0 {
		title := "检测到弱 TLS 协议/套件或 0-RTT 重放风险"
		metric := fallbackString(site.TLSVersion, "弱 TLS / 0-RTT")
		if snap.Site.EarlyData0RTT && !site.WeakTLSDetected && (snap.GatewayAudit == nil || len(snap.GatewayAudit.WeakTLSConfig) == 0) {
			title = "关键鉴权/核心业务反代启用了 TLS 1.3 0-RTT (ssl_early_data)"
			metric = "0-RTT ON"
		}
		addEvent("biz_tls_weak_or_0rtt", "gateway_tls", vault.SeverityWarning,
			title,
			strings.Join(tlsWeakReasons, "；"),
			metric, "TLS 1.2+ 且关闭 0-RTT", tlsWeakDataSrc, tlsWeakLayer,
			"在反代禁用 TLSv1/TLSv1.1 与 3DES/RC4 弱套件，仅保留 TLSv1.2 TLSv1.3，并在核心业务关闭 ssl_early_data off", "", nil, nil, []int{443}, tlsWeakSamples, 1)
	}

	// --- 4. Pillar 4: Private Admin Plane Exposure Baseline ---
	if asset.Kind == vault.BusinessKindPrivateAdmin {
		adminAud := analyzePrivateAdminPosture(asset, site, snap.GatewayAudit)
		snap.AdminAudit = adminAud
		if len(adminAud.MissingHardening) > 0 && adminAud.PublicExposed {
			sev := vault.SeverityWarning
			if len(adminAud.ControlsDeclared) == 0 && len(adminAud.DetectedControls) == 0 {
				sev = vault.SeverityCritical
			}
			addEvent("biz_private_admin_exposed", "app_admin", sev,
				"私有管理面暴露公网且缺乏纵深强鉴权/限流护栏",
				adminAud.RiskSummary,
				fmt.Sprintf("缺失 %d 项防护", len(adminAud.MissingHardening)), "Zero Trust/mTLS/MFA+限流", "admin_baseline", "cross_layer",
				"将私有管理面收口至内网/Zero Trust Access/mTLS，并补齐 MFA 与反代 limit_req 严格限流", "", nil, nil, nil, adminAud.MissingHardening, 1)
		}
	}

	// --- 5. Pillar 6: Intranet Tunnel & Mesh Cross-Node Audit ---
	if asset.Kind == vault.BusinessKindTunnelMesh {
		ta := analyzeTunnelMeshAudit(asset, frpCfgPath, frpCfgLines, frpListenLines, frpNonTLSHits, tsActive, tsSelfJSON, tsLines, meshIPFwd, peerOutputs)
		for _, wp := range wgPeerLines {
			parts := strings.SplitN(wp, "|", 3)
			if len(parts) == 3 {
				if iface := strings.TrimSpace(parts[0]); iface != "" && !slices.Contains(ta.WireGuardInterfaces, iface) {
					ta.WireGuardInterfaces = append(ta.WireGuardInterfaces, iface)
				}
				for _, b := range findBroadWireGuardAllowedIPs(strings.TrimSpace(parts[0]), strings.TrimSpace(parts[1]), strings.TrimSpace(parts[2])) {
					if !slices.Contains(ta.WireGuardBroadPeers, b) {
						ta.WireGuardBroadPeers = append(ta.WireGuardBroadPeers, b)
					}
				}
			}
		}
		for _, wc := range wgConfLines {
			parts := strings.SplitN(wc, "|", 2)
			if len(parts) == 2 {
				if iface := strings.TrimSpace(parts[0]); iface != "" && !slices.Contains(ta.WireGuardInterfaces, iface) {
					ta.WireGuardInterfaces = append(ta.WireGuardInterfaces, iface)
				}
				for _, b := range findBroadWireGuardAllowedIPs(strings.TrimSpace(parts[0]), "conf", strings.TrimSpace(parts[1])) {
					if !slices.Contains(ta.WireGuardBroadPeers, b) {
						ta.WireGuardBroadPeers = append(ta.WireGuardBroadPeers, b)
					}
				}
			}
		}
		ta.PolicyRouteAnomalies = detectPolicyRouteAnomalies(tunnelIPRules, tunnelIPRoutes, tsActive)
		snap.TunnelAudit = ta
		var cryptoIssues, policyIssues, meshIssues []string
		if ta.ForceTLS != nil && !*ta.ForceTLS {
			cryptoIssues = append(cryptoIssues, "FRP 服务端未强制开启 transport.tls.force = true")
		}
		if ta.PerProxyEncryption != nil && !*ta.PerProxyEncryption {
			cryptoIssues = append(cryptoIssues, "对端客户端存在未开启端到端加密 (useEncryption) 的代理条目")
		}
		if ta.DefaultControlPort {
			cryptoIssues = append(cryptoIssues, "控制面仍使用默认端口 7000（易被全网批量撞击扫描）")
		}
		if ta.DashboardExposed {
			cryptoIssues = append(cryptoIssues, "FRP Dashboard 绑定 0.0.0.0 对外暴露")
		}
		if ta.NonTLSProbeHits > 0 {
			cryptoIssues = append(cryptoIssues, fmt.Sprintf("近 15 分钟日志检出 %d 次非 TLS 明文撞击控制口尝试", ta.NonTLSProbeHits))
		}
		if len(cryptoIssues) > 0 {
			addEvent("biz_tunnel_crypto_missing", "tunnel_mesh", vault.SeverityCritical,
				"内网穿透控制面或数据面加密基线不达标",
				strings.Join(cryptoIssues, "；"),
				fmt.Sprintf("%d 项加密风险", len(cryptoIssues)), "强制 TLS + 全量加密", "tunnel_audit", "inside_out",
				"开启 frps transport.tls.force=true、客户端每条代理 useEncryption=true、更改默认控制口并关闭公网 Dashboard",
				"", nil, nil, nil, cryptoIssues, 1)
		}

		if ta.MixedSyntaxDetected {
			policyIssues = append(policyIssues, "检测到 INI 与 TOML 配置语法混写，可能导致自定义端口或安全配置静默失效")
		}
		if ta.ConfigRuntimePortDrift {
			policyIssues = append(policyIssues, fmt.Sprintf("配置声明控制口 %d 与进程实际监听口 %v 不一致", ta.DeclaredControlPort, ta.ActualControlPorts))
		}
		if ta.ConfigPath != "" && !ta.AllowPortsConfigured {
			policyIssues = append(policyIssues, "服务端未配置 allowPorts 端口白名单（客户端被控后可任意开放公网端口）")
		}
		if len(ta.DeadTargets) > 0 {
			policyIssues = append(policyIssues, fmt.Sprintf("发现 %d 条僵尸死代理（内网目标端口已无监听却仍挂在公网）：%s", len(ta.DeadTargets), strings.Join(ta.DeadTargets, ", ")))
		}
		if len(policyIssues) > 0 {
			addEvent("biz_tunnel_policy_or_zombie", "tunnel_mesh", vault.SeverityCritical,
				"内网穿透缺少端口白名单 / 语法漂移 / 僵尸代理",
				strings.Join(policyIssues, "；"),
				fmt.Sprintf("%d 项策略异常", len(policyIssues)), "白名单+无死代理", "tunnel_audit", "inside_out",
				"服务端硬性配置 allowPorts，统一改为纯 TOML 语法并双侧清理僵尸死代理",
				"", nil, nil, nil, policyIssues, 1)
		}

		if ta.MeshExitNode || len(ta.MeshSubnetRoutes) > 0 {
			for _, r := range ta.MeshSubnetRoutes {
				if !slices.Contains(asset.MeshExpectedSubnets, r) {
					meshIssues = append(meshIssues, "未授权子网路由: "+r)
				}
			}
			if ta.MeshExitNode {
				meshIssues = append(meshIssues, "节点开启了 Exit Node 出口路由")
			}
		}
		for _, wb := range ta.WireGuardBroadPeers {
			if !isWireGuardFindingAllowlisted(wb, asset.MeshExpectedSubnets) {
				meshIssues = append(meshIssues, wb)
			}
		}
		meshIssues = append(meshIssues, ta.PolicyRouteAnomalies...)
		if len(meshIssues) > 0 {
			addEvent("biz_mesh_route_drift", "tunnel_mesh", vault.SeverityWarning,
				"虚拟组网路由 / WireGuard / Exit Node 漂移",
				strings.Join(meshIssues[:min(3, len(meshIssues))], "；"),
				fmt.Sprintf("%d 项漂移", len(meshIssues)), "按预期路由收敛", "tunnel_audit", "inside_out",
				"取消非预期 Subnet Route / Exit Node 发布、收敛 WireGuard AllowedIPs 并核查 Linux 策略路由表", "", nil, nil, nil, meshIssues[:min(6, len(meshIssues))], 1)
		}
	}

	// --- 6. Pillar 4 & 8/9: CMS / Edge Audit ---
	if asset.Kind == vault.BusinessKindCMSEdge && (cmsRoot != "" || len(activeMutations) > 0) {
		gwBlocksXMLRPC := strings.Contains(strings.ToLower(strings.Join(gwLines, "\n")), "xmlrpc")
		xmlrpcExposed := hasMutationBypassKind(activeMutations, "xmlrpc") || (cmsXMLRPCFile && !gwBlocksXMLRPC && !hasActiveProbeChecked(activeMutations, "xmlrpc"))
		cmsAud := &vault.CMSAuditResult{
			Checked:               true,
			CMSType:               fallbackString(cmsDetected, asset.CMSType),
			CoreVersion:           cmsWPVer,
			WebRoot:               cmsRoot,
			PluginCount:           len(cmsPlugins),
			Plugins:               cmsPlugins,
			PluginVersions:        cmsPluginVersions,
			XMLRPCExposed:         xmlrpcExposed,
			RestUsersExposed:      hasMutationBypassKind(activeMutations, "cms_rest"),
			BackupResidues:        cmsBaks,
			RecentModifiedScripts: cmsRecent,
			UploadDirExecRisk:     snap.GatewayAudit != nil && snap.GatewayAudit.UploadExecRisk,
		}
		if cmsAud.XMLRPCExposed {
			cmsAud.Issues = append(cmsAud.Issues, "WordPress xmlrpc.php 存在且未在反代彻底阻断")
		}
		if cmsAud.RestUsersExposed {
			cmsAud.Issues = append(cmsAud.Issues, "REST API /wp-json/wp/v2/users 暴露用户名枚举")
		}
		if cmsAud.PluginCount >= 15 {
			cmsAud.Issues = append(cmsAud.Issues, fmt.Sprintf("已安装 %d 个插件，攻击面偏大，建议物理清理未使用插件", cmsAud.PluginCount))
		}
		snap.CMSAudit = cmsAud
		if len(cmsAud.Issues) > 0 {
			addEvent("biz_cms_hardening_risk", "app_admin", vault.SeverityWarning,
				"CMS / 边缘站点存在高危入口暴露或插件收敛风险",
				strings.Join(cmsAud.Issues, "；"),
				fmt.Sprintf("%d 个插件 / %d 项风险", cmsAud.PluginCount, len(cmsAud.Issues)), "最小化收敛", "cms_audit", "cross_layer",
				"在反代阻断 xmlrpc.php 与敏感 REST 端点、物理删除无用插件，并将边缘 CMS 与核心业务拆机隔离",
				"", nil, nil, nil, cmsAud.Issues, 1)
		}
		if len(cmsBaks) > 0 || len(cmsRecent) > 0 {
			var iocSamples []string
			for _, p := range cmsBaks {
				iocSamples = append(iocSamples, "残留备份: "+p)
			}
			for _, p := range cmsRecent {
				iocSamples = append(iocSamples, "48h内变更脚本: "+p)
			}
			sev := vault.SeverityWarning
			if len(cmsBaks) > 0 {
				sev = vault.SeverityCritical
			}
			addEvent("biz_webroot_ioc_or_backup", "ioc_attack", sev,
				"CMS 目录检出备份文件残留或近期脚本变动",
				strings.Join(iocSamples[:min(3, len(iocSamples))], "；"),
				fmt.Sprintf("%d 项 IOC", len(iocSamples)), "零残留", "cms_audit", "inside_out",
				"立即删除 Web 目录下的 .sql/.bak/.zip/.env 文件并核查近期修改的 PHP 脚本",
				"", nil, nil, nil, iocSamples[:min(6, len(iocSamples))], 1)
		}
	}

	// --- 7. Pillar 1: Retired "No-Resurrection" Asset Check ---
	if asset.Kind == vault.BusinessKindRetired && retiredAudit != nil && retiredAudit.ResurrectedCount > 0 {
		snap.FaultDomain = vault.BusinessFaultResurrected
		snap.FaultSummary = fmt.Sprintf("检测到 %d 个退役资产异常复活", retiredAudit.ResurrectedCount)
		var samples []string
		for _, t := range retiredAudit.Targets {
			if t.Resurrected {
				samples = append(samples, fmt.Sprintf("%s: %s", t.Target, t.Detail))
			}
		}
		addEvent("biz_retired_resurrected", "anti_osint", vault.SeverityCritical,
			fmt.Sprintf("禁复活清单告警：%d 个已退役资产重新存活", retiredAudit.ResurrectedCount),
			strings.Join(samples[:min(3, len(samples))], "；"),
			fmt.Sprintf("%d 项复活", retiredAudit.ResurrectedCount), "全部下线", "retired_probe", "cross_layer",
			"立刻撤销旧域名 DNS 记录、停掉废弃服务监听并清理残留反代配置", "", nil, nil, nil, samples, retiredAudit.ResurrectedCount)
	}

	// --- 8. Pillar 9: Incremental Access Log Dynamic Attack Detection ---
	if len(accessLogLines) > 0 {
		snap.LogSourceUsed = "reverse_proxy_log"
		snap.LinesScanned = len(accessLogLines)
		analyzeGenericAccessLogs(snap, accessLogLines, rulesByKind, asset, cfg, addEvent, now)
	}

	// Finalize threat level
	switch {
	case snap.ThreatScore >= 60 || snap.DefenseScore < 45:
		snap.ThreatLevel = vault.BusinessThreatCritical
	case snap.WindowAttackHits > 0 || snap.ThreatScore >= 30:
		snap.ThreatLevel = vault.BusinessThreatUnderAttack
	case snap.DefenseScore < 85 || snap.ThreatScore > 0:
		snap.ThreatLevel = vault.BusinessThreatElevated
	default:
		snap.ThreatLevel = vault.BusinessThreatSafe
	}

	return snap, nextCursor, events
}

func analyzeGatewayConfig(
	asset vault.BusinessAsset,
	proxyType string,
	parsed bool,
	lines []string,
	btConfs []string,
	activeMutations []vault.ActiveMutationProbeResult,
) *vault.GatewayAuditResult {
	if !parsed && len(lines) == 0 && len(btConfs) == 0 && len(activeMutations) == 0 {
		return nil
	}
	res := &vault.GatewayAuditResult{
		Checked:               true,
		ProxyType:             fallbackString(proxyType, asset.ReverseProxyType),
		ConfigParsed:          parsed || len(lines) > 0,
		ActiveMutationResults: activeMutations,
	}
	// Strip comment-only lines so commented-out directives (e.g. `# ssl_protocols TLSv1;`)
	// or nginx -T file header comments (`# configuration file ...`) do not cause false positives.
	var activeLines []string
	for _, l := range lines {
		t := strings.TrimSpace(l)
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		activeLines = append(activeLines, t)
	}
	joined := strings.ToLower(strings.Join(activeLines, "\n"))

	if res.ConfigParsed {
		isCaddy := strings.EqualFold(res.ProxyType, "caddy")
		isTraefik := strings.EqualFold(res.ProxyType, "traefik")

		// Slice Nginx config strictly by server_name so unrelated virtual hosts never bleed into this asset's audit!
		scopedLines := activeLines
		hasGlobal443Blackhole := false
		if !isCaddy && !isTraefik && len(asset.Domains) > 0 {
			slicedLines, matchedNames, globalBH, sliced := sliceNginxConfigForDomains(activeLines, asset.Domains)
			hasGlobal443Blackhole = globalBH
			if sliced {
				scopedLines = slicedLines
				res.SlicedByDomain = true
				res.MatchedServerNames = matchedNames
			}
		} else if isCaddy && len(asset.Domains) > 0 {
			slicedLines, matchedNames, sliced := sliceCaddyfileForDomains(activeLines, asset.Domains)
			if sliced {
				scopedLines = slicedLines
				res.SlicedByDomain = true
				res.MatchedServerNames = matchedNames
			}
		}
		scopedJoined := strings.ToLower(strings.Join(scopedLines, "\n"))

		if isTraefik {
			analyzeTraefikGateway(res, asset, scopedLines, scopedJoined)
		} else if isCaddy {
			analyzeCaddyGateway(res, asset, scopedLines, scopedJoined)
		} else {
			// 1. 443 default_server blackhole (checked against full nginx -T because default_server lives in its own server block!)
			has443 := strings.Contains(joined, "443")
			hasBlackhole := hasGlobal443Blackhole ||
				strings.Contains(joined, "ssl_reject_handshake on") ||
				(strings.Contains(joined, "default_server") && strings.Contains(joined, "return 444"))
			if has443 && !hasBlackhole {
				res.Missing443Blackhole = true
				res.Issues = append(res.Issues, "反代配置未检出 443 default_server 黑洞（ssl_reject_handshake on / return 444）")
			}

			// 2. Weak TLS protocols/ciphers & 0-RTT (evaluated on domain-sliced lines)
			weakProtoFound := false
			weakCipherFound := false
			for _, al := range scopedLines {
				lowLine := strings.ToLower(al)
				if strings.HasPrefix(lowLine, "ssl_protocols") || strings.HasPrefix(lowLine, "protocols") {
					for _, tok := range strings.Fields(strings.TrimRight(lowLine, ";")) {
						tok = strings.Trim(tok, `"'`)
						if tok == "tlsv1" || tok == "tlsv1.0" || tok == "tlsv1.1" || tok == "tls1.0" || tok == "tls1.1" {
							weakProtoFound = true
							break
						}
					}
				}
				if strings.HasPrefix(lowLine, "ssl_ciphers") || strings.HasPrefix(lowLine, "ciphers") {
					rest := strings.TrimRight(lowLine, ";")
					if idx := strings.IndexAny(rest, " \t"); idx > 0 {
						rest = strings.TrimSpace(rest[idx+1:])
					}
					rest = strings.Trim(rest, `"'`)
					for _, tok := range strings.FieldsFunc(rest, func(r rune) bool {
						return r == ':' || r == ' ' || r == '\t' || r == ',' || r == ';'
					}) {
						tok = strings.Trim(tok, `"'`)
						if tok == "" || strings.HasPrefix(tok, "!") || strings.HasPrefix(tok, "-") {
							continue // explicitly excluded cipher
						}
						if strings.Contains(tok, "3des") || strings.Contains(tok, "rc4") {
							weakCipherFound = true
							break
						}
					}
				}
			}
			if weakProtoFound {
				res.WeakTLSConfig = append(res.WeakTLSConfig, "ssl_protocols 包含过时的 TLSv1 / TLSv1.1")
				res.Issues = append(res.Issues, "ssl_protocols 包含过时的 TLSv1 / TLSv1.1")
			}
			if weakCipherFound {
				res.WeakTLSConfig = append(res.WeakTLSConfig, "ssl_ciphers 包含弱加密套件 (3DES/RC4)")
				res.Issues = append(res.Issues, "ssl_ciphers 包含弱加密套件 (3DES/RC4)")
			}
			if strings.Contains(scopedJoined, "ssl_early_data on") {
				res.EarlyDataEnabled = true
				res.Issues = append(res.Issues, "开启了 ssl_early_data on (TLS 1.3 0-RTT 重放风险)")
			}

			// 3. X-Forwarded-For blind append risk (Nginx)
			if strings.Contains(scopedJoined, "$proxy_add_x_forwarded_for") &&
				!strings.Contains(scopedJoined, "set_real_ip_from") &&
				!strings.Contains(joined, "set_real_ip_from") &&
				!strings.Contains(scopedJoined, "proxy_set_header x-forwarded-for $remote_addr") {
				res.XFFAppendRisk = true
				res.Issues = append(res.Issues, "反代使用 $proxy_add_x_forwarded_for 拼接且未配置可信来源校验，公网客户端可伪造 XFF 头")
			}

			// 4. Rate limit detection
			res.RateLimitDetected = strings.Contains(scopedJoined, "limit_req") || strings.Contains(scopedJoined, "rate_limit")

			// 5. Sensitive path blocks (Nginx) — only required for static/webroot sites (CMS or non-container sites);
			// pure reverse-proxied Go/Docker apps like NewAPI have no on-disk webroot .git/.env (active mutation still probes live leaks).
			blocksDotfiles := strings.Contains(scopedJoined, ".git") || strings.Contains(scopedJoined, `\.(`) ||
				strings.Contains(scopedJoined, `/\.`) || strings.Contains(scopedJoined, `\.env`)
			if !blocksDotfiles && requiresStaticDotfileBlock(asset) {
				res.SensitivePathsUnblocked = append(res.SensitivePathsUnblocked, ".git/.env")
			}
			if asset.Kind == vault.BusinessKindCMSEdge && !strings.Contains(scopedJoined, "uploads") {
				res.UploadExecRisk = true
				res.Issues = append(res.Issues, "CMS 反代配置未检出 uploads 上传目录禁止脚本执行规则")
			}

			// 6. Case-insensitive map trap check
			if strings.Contains(scopedJoined, "map $") && !strings.Contains(scopedJoined, "~*") && !strings.Contains(scopedJoined, "map $uri") {
				if strings.Contains(scopedJoined, "/admin") || strings.Contains(scopedJoined, "/api/") {
					res.CaseInsensitiveBypassRisk = append(res.CaseInsensitiveBypassRisk, "Nginx map 路径规则需使用严格正则并覆盖大小写与双斜杠归一化变体")
				}
			}
		}
	}

	// 7. Baota panel overwrite-safe naming convention check (Pillar 3)
	for _, confPath := range btConfs {
		base := filepath.Base(strings.TrimSpace(confPath))
		low := strings.ToLower(base)
		if strings.Contains(low, "custom") || strings.Contains(low, "blackhole") || strings.Contains(low, "default") {
			if !strings.HasPrefix(base, "0.") && !strings.HasPrefix(base, "_") {
				res.BaotaOverwriteRisk = append(res.BaotaOverwriteRisk, fmt.Sprintf("宝塔非面板自定义 Nginx 配置 %s 未使用防覆写前缀（如 0.xxx.conf），重载面板时可能被删除", base))
			}
		}
	}

	if len(res.Issues) > 0 {
		res.Summary = strings.Join(res.Issues[:min(3, len(res.Issues))], "；")
	} else {
		res.Summary = "反代配置核心纵深基线检查通过"
	}
	return res
}

func analyzePrivateAdminPosture(
	asset vault.BusinessAsset,
	site vault.BusinessSiteProbeStatus,
	gw *vault.GatewayAuditResult,
) *vault.PrivateAdminAuditResult {
	res := &vault.PrivateAdminAuditResult{
		Checked:          true,
		PublicExposed:    site.Configured && site.Reachable,
		ControlsDeclared: slices.Clone(asset.AuthHardening),
	}
	if gw != nil && gw.RateLimitDetected {
		res.RateLimitConfigured = true
		res.DetectedControls = append(res.DetectedControls, "rate_limit")
	}
	if site.Configured && (site.StatusCode == 401 || site.StatusCode == 403) {
		res.DetectedControls = append(res.DetectedControls, "edge_auth_challenge")
	}
	if asset.BehindCDN && strings.EqualFold(asset.CDNProvider, "cloudflare") {
		res.DetectedControls = append(res.DetectedControls, "cdn_waf")
	}

	hasStrongAccess := false
	for _, c := range asset.AuthHardening {
		switch c {
		case "cloudflare_access", "mtls", "vpn_only", "ip_whitelist":
			hasStrongAccess = true
		}
	}
	hasMFA := slices.Contains(asset.AuthHardening, "mfa")
	hasRateLimit := res.RateLimitConfigured || slices.Contains(asset.AuthHardening, "rate_limit")

	if res.PublicExposed {
		if !hasStrongAccess {
			res.MissingHardening = append(res.MissingHardening, "未配置前置零信任访问控制（Cloudflare Access / mTLS / IP 白名单 / 仅内网访问）")
		}
		if !hasMFA && !hasStrongAccess {
			res.MissingHardening = append(res.MissingHardening, "未声明强多因子认证（Passkey / TOTP MFA）")
		}
		if !hasRateLimit {
			res.MissingHardening = append(res.MissingHardening, "未检出登录口严格限流策略（limit_req / 锁定护栏）")
		}
	}
	if len(res.MissingHardening) > 0 {
		res.RiskSummary = strings.Join(res.MissingHardening, "；")
	} else {
		res.RiskSummary = "私有管理面已具备前置访问控制与纵深防护"
	}
	return res
}

func analyzeTunnelMeshAudit(
	asset vault.BusinessAsset,
	cfgPath string,
	cfgLines []string,
	listenLines []string,
	nonTLSHits int,
	tsActive bool,
	tsSelfJSON string,
	tsLines []string,
	meshIPFwd bool,
	peerOutputs map[string]string,
) *vault.TunnelAuditResult {
	res := &vault.TunnelAuditResult{
		Checked:         true,
		Tech:            fallbackString(asset.TunnelTech, "frp"),
		ConfigPath:      cfgPath,
		NonTLSProbeHits: nonTLSHits,
		MeshIPForward:   meshIPFwd,
	}

	// Parse FRP server config
	if len(cfgLines) > 0 {
		joined := strings.Join(cfgLines, "\n")
		low := strings.ToLower(joined)
		hasINI := strings.Contains(low, "[common]") || strings.Contains(low, "bind_port") || strings.Contains(low, "allow_ports")
		hasTOML := strings.Contains(low, "bindport") || strings.Contains(low, "transport.tls") || strings.Contains(low, "[[proxies]]")
		switch {
		case hasINI && hasTOML:
			res.ConfigFormat = "mixed"
			res.MixedSyntaxDetected = true
			res.Issues = append(res.Issues, "检测到 INI 与 TOML 配置语法混写")
		case hasTOML:
			res.ConfigFormat = "toml"
		default:
			res.ConfigFormat = "ini"
		}

		if m := frpPortNumberRe.FindStringSubmatch(joined); len(m) == 2 {
			res.DeclaredControlPort, _ = strconv.Atoi(m[1])
		} else if asset.TunnelControlPort > 0 {
			res.DeclaredControlPort = asset.TunnelControlPort
		}
		if res.DeclaredControlPort == 7000 {
			res.DefaultControlPort = true
		}

		forceTLS := frpForceTLSInlineRe.MatchString(joined)
		dashPortFound := false
		dashAddr := ""
		var allowPortParts []string
		section := ""
		for _, cl := range cfgLines {
			tl := strings.ToLower(strings.TrimSpace(cl))
			if strings.HasPrefix(tl, "[") {
				section = tl
				continue
			}
			switch section {
			case "[transport.tls]":
				if frpForceValRe.MatchString(cl) {
					forceTLS = true
				}
			case "[webserver]":
				if m := frpTablePortRe.FindStringSubmatch(cl); len(m) == 2 {
					dashPortFound = true
				}
				if m := frpTableAddrRe.FindStringSubmatch(cl); len(m) == 2 {
					dashAddr = strings.TrimSpace(m[1])
				}
			case "[[allowports]]":
				if m := frpAllowPortFieldRe.FindStringSubmatch(cl); len(m) == 2 {
					allowPortParts = append(allowPortParts, m[1])
				}
			}
		}
		res.ForceTLS = &forceTLS

		if m := frpAllowPortsRe.FindStringSubmatch(joined); len(m) == 2 {
			val := strings.TrimSpace(m[1])
			if val != "" && val != "[]" {
				res.AllowPortsConfigured = true
				res.AllowPortsValue = val
			}
		} else if len(allowPortParts) > 0 {
			res.AllowPortsConfigured = true
			res.AllowPortsValue = strings.Join(allowPortParts, ",")
		}

		if m := frpDashboardPortRe.FindStringSubmatch(joined); len(m) == 2 {
			dashPortFound = true
			if am := frpDashboardAddrRe.FindStringSubmatch(joined); len(am) == 2 {
				dashAddr = strings.TrimSpace(am[1])
			}
		}
		if dashPortFound {
			if dashAddr == "" {
				dashAddr = "0.0.0.0"
			}
			if dashAddr == "0.0.0.0" || dashAddr == "::" {
				res.DashboardExposed = true
			}
		}
	}

	// Compare declared port with actual ss listening ports
	for _, ll := range listenLines {
		if m := ssHostPortRe.FindStringSubmatch(ll); len(m) == 3 {
			if p, err := strconv.Atoi(m[2]); err == nil && p > 0 && !slices.Contains(res.ActualControlPorts, p) {
				res.ActualControlPorts = append(res.ActualControlPorts, p)
			}
		}
	}
	if res.DeclaredControlPort > 0 && len(res.ActualControlPorts) > 0 && !slices.Contains(res.ActualControlPorts, res.DeclaredControlPort) {
		res.ConfigRuntimePortDrift = true
	}

	// Cross-node Peer Client Audit (frpc / OpenWrt)
	if len(peerOutputs) > 0 {
		allEncrypted := true
		sawProxy := false
		peerNames := make([]string, 0, len(peerOutputs))
		for pn := range peerOutputs {
			peerNames = append(peerNames, pn)
		}
		sort.Strings(peerNames)
		for _, peerName := range peerNames {
			pout := peerOutputs[peerName]
			res.PeerNodesChecked = append(res.PeerNodesChecked, peerName)
			peerListenPorts := make(map[int]bool)
			var peerCfgLines []string
			for _, l := range strings.Split(pout, "\n") {
				l = strings.TrimSpace(l)
				if strings.HasPrefix(l, "PEER_LP=") {
					if m := ssHostPortRe.FindStringSubmatch(strings.TrimPrefix(l, "PEER_LP=")); len(m) == 3 {
						if p, err := strconv.Atoi(m[2]); err == nil && p > 0 {
							peerListenPorts[p] = true
						}
					}
				} else if strings.HasPrefix(l, "PEER_LINE=") {
					peerCfgLines = append(peerCfgLines, strings.TrimPrefix(l, "PEER_LINE="))
				}
			}

			// Parse proxy blocks & check useEncryption + local target liveness
			curIP := "127.0.0.1"
			curPort := 0
			curEnc := false
			flushProxy := func() {
				if curPort <= 0 {
					return
				}
				sawProxy = true
				if !curEnc {
					allEncrypted = false
				}
				if (curIP == "127.0.0.1" || curIP == "localhost" || curIP == "::1") && len(peerListenPorts) > 0 && !peerListenPorts[curPort] {
					res.DeadTargets = append(res.DeadTargets, fmt.Sprintf("%s -> %s:%d", peerName, curIP, curPort))
				}
				curIP = "127.0.0.1"
				curPort = 0
				curEnc = false
			}
			for _, pl := range peerCfgLines {
				low := strings.ToLower(strings.TrimSpace(pl))
				if strings.HasPrefix(low, "[[proxies]]") {
					flushProxy()
					continue
				}
				// TOML sub-tables of the current proxy block (e.g. [proxies.transport], [proxies.plugin])
				// belong to the active proxy and must NOT flush it prematurely.
				if strings.HasPrefix(low, "[proxies.") && strings.HasSuffix(low, "]") {
					continue
				}
				if strings.HasPrefix(low, "[") && strings.HasSuffix(low, "]") {
					if low != "[common]" {
						flushProxy()
					}
					continue
				}
				if m := frpLocalTargetRe.FindStringSubmatch(pl); len(m) == 2 {
					curIP = strings.TrimSpace(m[1])
				}
				if m := frpLocalPortRe.FindStringSubmatch(pl); len(m) == 2 {
					curPort, _ = strconv.Atoi(m[1])
				}
				if frpUseEncryptionRe.MatchString(pl) {
					curEnc = true
				}
			}
			flushProxy()
		}
		if sawProxy {
			res.PerProxyEncryption = &allEncrypted
		}
	}

	// Tailscale mesh lines (prefer Self-only JSON to avoid matching remote peers in the tailnet)
	if tsActive {
		if tsSelfJSON != "" {
			exitOpt, routes := parseTailscaleSelfJSON(tsSelfJSON)
			res.MeshExitNode = exitOpt
			res.MeshSubnetRoutes = append(res.MeshSubnetRoutes, routes...)
		} else {
			for _, tl := range tsLines {
				if strings.Contains(tl, `"ExitNodeOption": true`) {
					res.MeshExitNode = true
				}
				if strings.Contains(tl, `"PrimaryRoutes"`) && !strings.Contains(tl, "null") && !strings.Contains(tl, "[]") {
					res.MeshSubnetRoutes = append(res.MeshSubnetRoutes, tl)
				}
			}
		}
	}

	return res
}

func analyzeGenericAccessLogs(
	snap *vault.BusinessAssetSnapshot,
	lines []string,
	rulesByKind map[string]vault.BusinessRule,
	asset vault.BusinessAsset,
	cfg vault.BusinessSettings,
	addEvent func(ruleKind, cat string, sev vault.AlertSeverity, title, summary, metric, thresh, dataSrc, layer, choke, hint string, ips, paths []string, ports []int, samples []string, hits int),
	now time.Time,
) {
	isTrusted := buildIPOrCIDRMatcher(cfg.TrustedIPs, asset.TrustedIPs)
	isCustomCDN := buildIPOrCIDRMatcher(cfg.TrustedCDNCIDRs)

	type ipAgg struct {
		stat    vault.NewAPIAttackerStat
		samples []string
	}
	byIP := make(map[string]*ipAgg)
	var bruteSamples, ccSamples []string
	var brutePaths []string
	bruteHits := 0
	scanHits := 0
	nonLLM429 := 0
	nonLLM5xx := 0

	for _, line := range lines {
		m := nginxCombinedLineRe.FindStringSubmatch(line)
		if len(m) != 5 {
			continue
		}
		rawIP := strings.TrimSpace(m[1])
		parsedIP, ipErr := netip.ParseAddr(rawIP)
		if ipErr != nil {
			continue
		}
		ip := parsedIP.Unmap().String()
		reqPath := strings.TrimSpace(m[3])
		code, _ := strconv.Atoi(m[4])
		if isTrusted(ip) {
			continue
		}
		isLLMPath := newapi.IsLLMInferencePath(reqPath, cfg.CCIgnorePaths, asset.CCIgnorePaths)

		snap.WindowRequests++
		if code >= 400 && code < 500 {
			snap.Window4xx++
		}
		if code >= 500 {
			snap.Window5xx++
			if !isLLMPath {
				nonLLM5xx++
			}
		}
		if code == 429 {
			snap.Window429++
			if !isLLMPath {
				nonLLM429++
			}
		}

		agg, ok := byIP[ip]
		if !ok {
			agg = &ipAgg{
				stat: vault.NewAPIAttackerStat{
					IP:             ip,
					MaxSeverity:    vault.SeverityInfo,
					IsPrivateOrCDN: newapi.IsPrivateOrCDNIP(ip) || isCustomCDN(ip),
					LastSeenAt:     now,
				},
			}
			byIP[ip] = agg
		}
		agg.stat.TotalHits++
		if code == 429 && !isLLMPath {
			agg.stat.RateLimited429++
		}

		lowPath := strings.ToLower(reqPath)
		isMutation := strings.Contains(reqPath, "//") || strings.Contains(lowPath, "%2e") || strings.Contains(lowPath, "%2f") ||
			(strings.Contains(lowPath, "/api/") && !strings.Contains(reqPath, "/api/"))
		isVulnScan := strings.Contains(lowPath, "/.env") || strings.Contains(lowPath, "/.git") ||
			strings.Contains(lowPath, "/xmlrpc.php") || strings.Contains(lowPath, "/wp-login") ||
			strings.Contains(lowPath, "/phpmyadmin") || strings.Contains(lowPath, "/actuator") ||
			strings.Contains(lowPath, "union%20select") || strings.Contains(lowPath, "../")
		isLoginFail := (code == 401 || code == 403) && !isLLMPath && (strings.Contains(lowPath, "login") || strings.Contains(lowPath, "auth") || strings.Contains(lowPath, "admin"))

		if isLoginFail || isMutation || isVulnScan {
			snap.WindowAttackHits++
			agg.stat.AttackHits++
			if isLoginFail {
				snap.WindowLoginFail++
				agg.stat.LoginFails++
				bruteHits++
			}
			if isMutation || isVulnScan {
				snap.WindowScanHits++
				agg.stat.ScanHits++
				scanHits++
			}
			if agg.stat.MaxSeverity == vault.SeverityInfo {
				agg.stat.MaxSeverity = vault.SeverityWarning
			}
			if len(agg.stat.SamplePaths) < 5 && !slices.Contains(agg.stat.SamplePaths, reqPath) {
				agg.stat.SamplePaths = append(agg.stat.SamplePaths, reqPath)
			}
			if len(brutePaths) < 8 && !slices.Contains(brutePaths, reqPath) {
				brutePaths = append(brutePaths, reqPath)
			}
			if len(bruteSamples) < 5 {
				bruteSamples = append(bruteSamples, newapi.RedactLogEvidence(line))
			}
		}
		if (code >= 500 || code == 429) && !isLLMPath {
			if len(ccSamples) < 5 {
				ccSamples = append(ccSamples, newapi.RedactLogEvidence(line))
			}
		}
	}

	var attackerIPs []string
	for _, agg := range byIP {
		if agg.stat.AttackHits > 0 || agg.stat.RateLimited429 >= 10 {
			if agg.stat.AttackHits >= 20 {
				agg.stat.MaxSeverity = vault.SeverityCritical
			}
			snap.TopAttackers = append(snap.TopAttackers, agg.stat)
		}
	}
	sort.Slice(snap.TopAttackers, func(i, j int) bool {
		if snap.TopAttackers[i].MaxSeverity != snap.TopAttackers[j].MaxSeverity {
			return snap.TopAttackers[i].MaxSeverity == vault.SeverityCritical
		}
		if snap.TopAttackers[i].AttackHits != snap.TopAttackers[j].AttackHits {
			return snap.TopAttackers[i].AttackHits > snap.TopAttackers[j].AttackHits
		}
		return snap.TopAttackers[i].IP < snap.TopAttackers[j].IP
	})
	if len(snap.TopAttackers) > 15 {
		snap.TopAttackers = snap.TopAttackers[:15]
	}
	for _, a := range snap.TopAttackers {
		attackerIPs = append(attackerIPs, a.IP)
	}

	totalAttack := bruteHits + scanHits
	warnT := 10.0
	critT := 30.0
	if r, ok := rulesByKind["biz_log_bruteforce_or_scan"]; ok {
		if r.WarningThreshold > 0 {
			warnT = r.WarningThreshold
		}
		if r.CriticalThreshold > 0 {
			critT = r.CriticalThreshold
		}
	}
	if float64(totalAttack) >= warnT {
		sev := vault.SeverityWarning
		if float64(totalAttack) >= critT {
			sev = vault.SeverityCritical
		}
		addEvent("biz_log_bruteforce_or_scan", "ioc_attack", sev,
			"反代日志检出活跃爆破 / 路径变异 / 漏洞探测",
			fmt.Sprintf("窗口期内捕获 %d 次高危探测（登录失败 %d，路径变异/漏洞扫描 %d）", totalAttack, bruteHits, scanHits),
			fmt.Sprintf("%d 次命中", totalAttack), fmt.Sprintf(">=%.0f 次", warnT), "reverse_proxy_log", "inside_out",
			"核查来源 IP 并在 WAF/反代加固限流与路径拦截规则（切勿误封 CDN 回源段）", "",
			attackerIPs, brutePaths, nil, bruteSamples, totalAttack)
	}

	ccCount := nonLLM429 + nonLLM5xx
	ccWarn := 20.0
	ccCrit := 80.0
	if r, ok := rulesByKind["biz_log_cc_or_5xx"]; ok {
		if r.WarningThreshold > 0 {
			ccWarn = r.WarningThreshold
		}
		if r.CriticalThreshold > 0 {
			ccCrit = r.CriticalThreshold
		}
	}
	if float64(ccCount) >= ccWarn {
		sev := vault.SeverityWarning
		if float64(ccCount) >= ccCrit {
			sev = vault.SeverityCritical
		}
		addEvent("biz_log_cc_or_5xx", "ioc_attack", sev,
			"业务触发高频 429 限流或网关 5xx 异常激增",
			fmt.Sprintf("窗口期内非推理路径统计到 429=%d 次、5xx=%d 次（总请求 %d）", nonLLM429, nonLLM5xx, snap.WindowRequests),
			fmt.Sprintf("429:%d / 5xx:%d", nonLLM429, nonLLM5xx), fmt.Sprintf(">=%.0f 次", ccWarn), "reverse_proxy_log", "inside_out",
			"排查 CC 洪峰来源与上游服务超时瓶颈，校验 TRUSTED_PROXIES 避免共桶误伤", "",
			attackerIPs, nil, nil, ccSamples, ccCount)
	}
}

func hasActiveProbeChecked(results []vault.ActiveMutationProbeResult, kind string) bool {
	for _, r := range results {
		if r.Kind == kind {
			return true
		}
	}
	return false
}

func buildIPOrCIDRMatcher(lists ...[]string) func(string) bool {
	addrs := make(map[netip.Addr]bool)
	var prefixes []netip.Prefix
	for _, list := range lists {
		for _, raw := range list {
			t := strings.TrimSpace(raw)
			if t == "" {
				continue
			}
			if pfx, err := netip.ParsePrefix(t); err == nil {
				prefixes = append(prefixes, pfx)
				continue
			}
			if addr, err := netip.ParseAddr(t); err == nil {
				addrs[addr.Unmap()] = true
			}
		}
	}
	return func(ipStr string) bool {
		addr, err := netip.ParseAddr(strings.TrimSpace(ipStr))
		if err != nil {
			return false
		}
		addr = addr.Unmap()
		if addrs[addr] {
			return true
		}
		for _, pfx := range prefixes {
			if pfx.Contains(addr) {
				return true
			}
		}
		return false
	}
}

func hasMutationBypassKind(results []vault.ActiveMutationProbeResult, kind string) bool {
	for _, r := range results {
		if r.Bypassed && r.Kind == kind {
			return true
		}
	}
	return false
}

func hasAnyMutationBypass(results []vault.ActiveMutationProbeResult) bool {
	for _, r := range results {
		if r.Bypassed {
			return true
		}
	}
	return false
}

func hasNonXFFMutationBypass(results []vault.ActiveMutationProbeResult) bool {
	for _, r := range results {
		if r.Bypassed && r.Kind != "xff_spoof" {
			return true
		}
	}
	return false
}

func firstOrEmpty(list []string) string {
	if len(list) == 0 {
		return ""
	}
	return list[0]
}

func fallbackString(val, fallback string) string {
	if strings.TrimSpace(val) != "" {
		return strings.TrimSpace(val)
	}
	return fallback
}

// ============================================================================
// Phase 2 Module 4: Nginx per-server_name Slicing, Traefik/Caddy & TRUSTED_PROXIES
// ============================================================================

// BuildGatewayAuditSnippet emits the strictly read-only reverse proxy & TRUSTED_PROXIES collection section.
// Reused by both BuildGenericAssetInspectionScript and NewAPI posture inspection.
func BuildGatewayAuditSnippet(asset vault.BusinessAsset) string {
	var b strings.Builder
	b.WriteString("echo \"===BIZ_SEC:GATEWAY===\"\n")
	dom := ""
	if len(asset.Domains) > 0 {
		dom = sanitizeShellArg(asset.Domains[0])
	}
	cfgPath := sanitizeShellArg(asset.ProxyConfigPath)
	proxyHint := strings.ToLower(sanitizeShellArg(asset.ReverseProxyType))
	ctrRef := sanitizeShellArg(asset.ContainerName)
	svcRef := sanitizeShellArg(asset.ServiceName)
	fmt.Fprintf(&b, `GW_DOM='%s'
GW_CFG='%s'
GW_HINT='%s'
sns_emit_gw_redacted() {
  _f="$1"; _lim="$2"
  sns_low 2 awk 'BEGIN{n=0} n>=lim{exit} {low=tolower($0); if(low ~ /(basicauth|basic_auth|password|passwd|secret|api[_-]?key|api[_-]?token|auth[_-]?token|authorization[[:space:]:]|dns[_-]?token|cf_api|cloudflare_api)/ && low !~ /^[[:space:]]*#/) next; print "GW_LINE=" $0; n++}' lim="$_lim" "$_f"
}
sns_collect_nginx() {
  if command -v nginx >/dev/null 2>&1; then
    echo "GW_PROXY=nginx"
    NGT=$(sns_low 4 nginx -T || true)
    if [ -n "$NGT" ]; then
      echo "GW_PARSED=1"
      # Preserve EVERY brace-bearing line ({ or }) so nested if/limit_except/upstream blocks never corrupt server_name brace depth!
      printf "%%s\n" "$NGT" | grep -v '^[[:space:]]*#' | grep -iE '(\{|\}|server_name[[:space:]]|listen[[:space:]]+.*443|default_server|ssl_reject_handshake|return[[:space:]]+444|ssl_protocols|ssl_ciphers|ssl_early_data|X-Forwarded-For|proxy_add_x_forwarded_for|set_real_ip_from|real_ip_header|limit_req|location[[:space:]]+~.*/\\\.|location.*\.(git|env|sql|bak)|xmlrpc|uploads|deny[[:space:]]+all|map[[:space:]]+\$)' | head -n 900 | sed 's/^/GW_LINE=/'
    fi
    if [ -d /www/server/panel/vhost/nginx ]; then
      ls -1 /www/server/panel/vhost/nginx/*.conf 2>/dev/null | head -n 40 | sed 's/^/BT_CONF=/'
    fi
  fi
}
if [ -n "$GW_CFG" ] && [ -r "$GW_CFG" ]; then
  if [ "$GW_HINT" = "traefik" ] || printf "%%s" "$GW_CFG" | grep -qiE 'traefik|\.(ya?ml)$'; then
    echo "GW_PROXY=traefik"
  elif [ "$GW_HINT" = "caddy" ] || printf "%%s" "$GW_CFG" | grep -qi 'caddy'; then
    echo "GW_PROXY=caddy"
  elif [ "$GW_HINT" = "nginx" ] || printf "%%s" "$GW_CFG" | grep -qi 'nginx'; then
    echo "GW_PROXY=nginx"
  else
    echo "GW_PROXY=custom"
  fi
  echo "GW_PARSED=1"
  sns_emit_gw_redacted "$GW_CFG" 300
elif [ "$GW_HINT" = "nginx" ]; then
  sns_collect_nginx
elif [ "$GW_HINT" = "traefik" ] || { [ "$GW_HINT" != "caddy" ] && { [ -r /etc/traefik/traefik.yml ] || [ -r /etc/traefik/traefik.yaml ] || [ -r /etc/traefik/traefik.toml ]; }; }; then
  TF_FOUND=0
  for tf in /etc/traefik/traefik.yml /etc/traefik/traefik.yaml /etc/traefik/traefik.toml /etc/traefik/dynamic/*.yml /etc/traefik/dynamic/*.yaml; do
    [ -r "$tf" ] && TF_FOUND=1 && break
  done
  if [ "$TF_FOUND" = "1" ]; then
    echo "GW_PROXY=traefik"
    echo "GW_PARSED=1"
    for tf in /etc/traefik/traefik.yml /etc/traefik/traefik.yaml /etc/traefik/traefik.toml /etc/traefik/dynamic/*.yml /etc/traefik/dynamic/*.yaml; do
      [ -r "$tf" ] || continue
      sns_emit_gw_redacted "$tf" 120
    done | head -n 300
  fi
elif [ "$GW_HINT" = "caddy" ] || [ -r /etc/caddy/Caddyfile ]; then
  if [ -r /etc/caddy/Caddyfile ]; then
    echo "GW_PROXY=caddy"
    echo "GW_PARSED=1"
    sns_emit_gw_redacted /etc/caddy/Caddyfile 260
  fi
else
  sns_collect_nginx
fi
TP_CTR='%s'
TP_SVC='%s'
if [ -n "$TP_CTR" ] && command -v docker >/dev/null 2>&1; then
  echo "TP_CHECKED=1"
  sns_low 3 docker inspect --format '{{range .Config.Env}}{{println .}}{{end}}' -- "$TP_CTR" | awk -F= 'toupper($1) ~ /^(TRUSTED_PROXIES|GIN_TRUSTED_PROXIES|FORWARDED_ALLOW_IPS|REAL_IP_TRUSTED_PROXIES|X_FORWARDED_TRUSTED_PROXIES|TRUST_PROXY)$/ {print "TP_ENV=" $1 "=" substr($0, index($0, "=")+1)}' | head -n 10
  sns_low 3 docker inspect --format '{{range .NetworkSettings.Networks}}{{if .Gateway}}{{.Gateway}}/{{.IPPrefixLen}}{{println}}{{end}}{{end}}' -- "$TP_CTR" | awk 'NF>0 {print "TP_CTR_BR=" $1}' | head -n 8
fi
if [ -n "$TP_SVC" ] && command -v systemctl >/dev/null 2>&1; then
  echo "TP_CHECKED=1"
  # Parse systemd Environment respecting quoted values containing spaces (e.g. "TRUSTED_PROXIES=127.0.0.1, 172.17.0.0/16")
  sns_low 2 systemctl show "$TP_SVC" -p Environment --value | awk '{
    s=$0; i=1; n=length(s);
    while(i<=n){
      while(i<=n && substr(s,i,1)==" ") i++;
      if(i>n) break;
      tok="";
      if(substr(s,i,1)=="\""){
        i++;
        while(i<=n && substr(s,i,1)!="\""){ tok=tok substr(s,i,1); i++ }
        if(i<=n) i++;
      } else {
        while(i<=n && substr(s,i,1)!=" "){ tok=tok substr(s,i,1); i++ }
      }
      eq=index(tok,"=");
      if(eq>1){
        k=toupper(substr(tok,1,eq-1));
        if(k ~ /^(TRUSTED_PROXIES|GIN_TRUSTED_PROXIES|FORWARDED_ALLOW_IPS|REAL_IP_TRUSTED_PROXIES|X_FORWARDED_TRUSTED_PROXIES|TRUST_PROXY)$/) print "TP_ENV=" tok;
      }
    }
  }' | head -n 10
  for ef in $(sns_low 2 systemctl show "$TP_SVC" -p EnvironmentFiles --value | awk '{for(i=1;i<=NF;i++){f=$i; sub(/^-/,"",f); if(f ~ /^\//) print f}}' | head -n 4); do
    [ -r "$ef" ] || continue
    sns_low 2 awk -F= '!/^[[:space:]]*#/ {k=$1; gsub(/^[[:space:]]+|[[:space:]]+$/,"",k); if(toupper(k) ~ /^(TRUSTED_PROXIES|GIN_TRUSTED_PROXIES|FORWARDED_ALLOW_IPS|REAL_IP_TRUSTED_PROXIES|X_FORWARDED_TRUSTED_PROXIES|TRUST_PROXY)$/){v=substr($0,index($0,"=")+1); gsub(/^[[:space:]"]+|[[:space:]"]+$/,"",v); print "TP_ENV=" k "=" v}}' "$ef" | head -n 6
  done
fi
if command -v ip >/dev/null 2>&1; then
  sns_low 2 ip -4 -o addr show | awk '$2 ~ /^(docker|br-)/ {print "TP_BR=" $4}' | head -n 12
fi
`, dom, cfgPath, proxyHint, ctrRef, svcRef)
	return b.String()
}

// ParseAndEvaluateGatewaySection parses a standalone ===BIZ_SEC:GATEWAY=== stdout block (e.g., for NewAPI posture sweeps).
func ParseAndEvaluateGatewaySection(
	asset vault.BusinessAsset,
	stdout string,
	activeMutations []vault.ActiveMutationProbeResult,
) (*vault.GatewayAuditResult, *vault.TrustedProxyAudit) {
	var gwProxy string
	gwParsed := false
	var gwLines, btConfs, tpEnvLines, tpBridgeSubnets, tpCtrSubnets []string
	tpChecked := false
	inGW := false
	for _, rawLine := range strings.Split(stdout, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "===BIZ_SEC:") && strings.HasSuffix(line, "===") {
			inGW = (line == "===BIZ_SEC:GATEWAY===")
			continue
		}
		if strings.HasPrefix(line, "===") && strings.HasSuffix(line, "===") {
			inGW = false
			continue
		}
		if !inGW {
			continue
		}
		switch {
		case strings.HasPrefix(line, "GW_PROXY="):
			gwProxy = strings.TrimPrefix(line, "GW_PROXY=")
		case line == "GW_PARSED=1":
			gwParsed = true
		case strings.HasPrefix(line, "GW_LINE="):
			gwLines = append(gwLines, strings.TrimPrefix(line, "GW_LINE="))
		case strings.HasPrefix(line, "BT_CONF="):
			btConfs = append(btConfs, strings.TrimPrefix(line, "BT_CONF="))
		case line == "TP_CHECKED=1":
			tpChecked = true
		case strings.HasPrefix(line, "TP_ENV="):
			tpEnvLines = append(tpEnvLines, strings.TrimPrefix(line, "TP_ENV="))
		case strings.HasPrefix(line, "TP_BR="):
			if pfx, err := netip.ParsePrefix(strings.TrimSpace(strings.TrimPrefix(line, "TP_BR="))); err == nil {
				cidr := pfx.Masked().String()
				if !slices.Contains(tpBridgeSubnets, cidr) {
					tpBridgeSubnets = append(tpBridgeSubnets, cidr)
				}
			}
		case strings.HasPrefix(line, "TP_CTR_BR="):
			if pfx, err := netip.ParsePrefix(strings.TrimSpace(strings.TrimPrefix(line, "TP_CTR_BR="))); err == nil {
				cidr := pfx.Masked().String()
				if !slices.Contains(tpCtrSubnets, cidr) {
					tpCtrSubnets = append(tpCtrSubnets, cidr)
				}
			}
		}
	}
	gw := analyzeGatewayConfig(asset, gwProxy, gwParsed, gwLines, btConfs, activeMutations)
	if gw == nil && (tpChecked || len(tpEnvLines) > 0) {
		gw = &vault.GatewayAuditResult{
			Checked:   true,
			ProxyType: fallbackString(gwProxy, asset.ReverseProxyType),
		}
	}
	var tpAud *vault.TrustedProxyAudit
	if gw != nil && (tpChecked || len(tpEnvLines) > 0) {
		effectiveBridges := tpBridgeSubnets
		if len(tpCtrSubnets) > 0 {
			effectiveBridges = tpCtrSubnets
		}
		tpAud = analyzeTrustedProxies(asset, gw, tpChecked, tpEnvLines, effectiveBridges)
		gw.TrustedProxyAudit = tpAud
	}
	return gw, tpAud
}

func stripInlineHashComment(line string) string {
	inSingle, inDouble := false, false
	for i := 0; i < len(line); i++ {
		ch := line[i]
		if ch == '\\' && i+1 < len(line) {
			i++
			continue
		}
		if ch == '\'' && !inDouble {
			inSingle = !inSingle
		} else if ch == '"' && !inSingle {
			inDouble = !inDouble
		} else if ch == '#' && !inSingle && !inDouble {
			return strings.TrimSpace(line[:i])
		}
	}
	return strings.TrimSpace(line)
}

// sliceNginxConfigForDomains isolates server { ... } blocks matching any of the asset's registered domains
// while retaining http-level inherited directives and separately detecting the global 443 default_server blackhole.
func sliceNginxConfigForDomains(lines []string, domains []string) (scoped []string, matchedNames []string, hasGlobal443Blackhole bool, sliced bool) {
	if len(lines) == 0 || len(domains) == 0 {
		return lines, nil, false, false
	}
	wantDomains := make([]string, 0, len(domains))
	for _, d := range domains {
		if clean := strings.ToLower(strings.TrimSpace(d)); clean != "" {
			wantDomains = append(wantDomains, clean)
		}
	}
	if len(wantDomains) == 0 {
		return lines, nil, false, false
	}

	type serverBlock struct {
		lines []string
		names []string
	}
	var httpInherited []string
	var blocks []serverBlock
	inServer := false
	depth := 0
	var cur *serverBlock

	for _, line := range lines {
		trim := stripInlineHashComment(line)
		if trim == "" {
			continue
		}
		low := strings.ToLower(trim)
		openBraces := strings.Count(trim, "{")
		closeBraces := strings.Count(trim, "}")

		if !inServer && (low == "server{" || strings.HasPrefix(low, "server{") || strings.HasPrefix(low, "server {") || (strings.HasPrefix(low, "server ") && strings.Contains(low, "{"))) {
			inServer = true
			depth = openBraces - closeBraces
			cur = &serverBlock{lines: []string{trim}}
			if depth <= 0 {
				blocks = append(blocks, *cur)
				cur = nil
				inServer = false
				depth = 0
			}
			continue
		}

		if inServer && cur != nil {
			cur.lines = append(cur.lines, trim)
			if strings.HasPrefix(low, "server_name ") || strings.HasPrefix(low, "server_name\t") {
				rest := strings.TrimRight(strings.TrimSpace(trim[len("server_name"):]), "; ")
				for _, tok := range strings.Fields(rest) {
					sn := strings.ToLower(strings.Trim(strings.TrimRight(tok, ";"), `"'`))
					if sn != "" && sn != "_" {
						cur.names = append(cur.names, sn)
					}
				}
			}
			depth += openBraces - closeBraces
			if depth <= 0 {
				blocks = append(blocks, *cur)
				cur = nil
				inServer = false
				depth = 0
			}
		} else {
			// http-level or global directive outside server blocks
			httpInherited = append(httpInherited, trim)
		}
	}
	if inServer && cur != nil {
		blocks = append(blocks, *cur)
	}

	if len(blocks) == 0 {
		return lines, nil, false, false
	}

	var matchedLines []string
	matchedLines = append(matchedLines, httpInherited...)
	matchedAny := false

	for _, blk := range blocks {
		blkJoined := strings.ToLower(strings.Join(blk.lines, "\n"))
		if strings.Contains(blkJoined, "443") &&
			(strings.Contains(blkJoined, "ssl_reject_handshake on") ||
				(strings.Contains(blkJoined, "default_server") && strings.Contains(blkJoined, "return 444"))) {
			hasGlobal443Blackhole = true
		}

		blockMatches := false
		for _, sn := range blk.names {
			for _, wd := range wantDomains {
				if nginxServerNameMatches(sn, wd) {
					blockMatches = true
					if !slices.Contains(matchedNames, sn) {
						matchedNames = append(matchedNames, sn)
					}
				}
			}
		}
		if blockMatches {
			matchedAny = true
			matchedLines = append(matchedLines, blk.lines...)
		}
	}

	if !matchedAny {
		return lines, nil, hasGlobal443Blackhole, false
	}
	return matchedLines, matchedNames, hasGlobal443Blackhole, true
}

func nginxServerNameMatches(serverName, domain string) bool {
	sn := strings.ToLower(strings.TrimSpace(serverName))
	d := strings.ToLower(strings.TrimSpace(domain))
	if sn == "" || d == "" {
		return false
	}
	if sn == d {
		return true
	}
	if strings.HasPrefix(sn, "~*") || strings.HasPrefix(sn, "~") {
		pat := strings.TrimPrefix(strings.TrimPrefix(sn, "~*"), "~")
		if len(pat) > 0 && len(pat) <= 128 {
			if re, err := regexp.Compile("(?i)" + pat); err == nil && re.MatchString(d) {
				return true
			}
		}
		return false
	}
	if strings.HasPrefix(sn, "*.") {
		suffix := strings.TrimPrefix(sn, "*")
		return strings.HasSuffix(d, suffix) && len(d) > len(suffix)
	}
	if strings.HasPrefix(sn, ".") {
		return d == strings.TrimPrefix(sn, ".") || strings.HasSuffix(d, sn)
	}
	return false
}

// sliceCaddyfileForDomains extracts site blocks in a Caddyfile whose header matches one of the asset's domains,
// preserving global options and imported reusable (snippet) blocks.
func sliceCaddyfileForDomains(lines []string, domains []string) ([]string, []string, bool) {
	if len(lines) == 0 || len(domains) == 0 {
		return lines, nil, false
	}
	want := make([]string, 0, len(domains))
	for _, d := range domains {
		if c := strings.ToLower(strings.TrimSpace(d)); c != "" {
			want = append(want, c)
		}
	}
	var globalLines, outLines, matchedNames []string
	snippets := make(map[string][]string)
	inBlock := false
	inGlobal := false
	curSnippet := ""
	blockMatched := false
	depth := 0
	for _, line := range lines {
		trim := stripInlineHashComment(line)
		if trim == "" {
			continue
		}
		openB := strings.Count(trim, "{")
		closeB := strings.Count(trim, "}")
		if !inBlock && openB > 0 {
			header := strings.TrimSpace(strings.TrimSuffix(trim, "{"))
			inBlock = true
			depth = openB - closeB
			curSnippet = ""
			if header == "" {
				inGlobal = true
				blockMatched = false
				globalLines = append(globalLines, trim)
			} else if strings.HasPrefix(header, "(") && strings.HasSuffix(header, ")") {
				inGlobal = false
				blockMatched = false
				curSnippet = strings.TrimSpace(header[1 : len(header)-1])
				snippets[curSnippet] = append(snippets[curSnippet], trim)
			} else {
				inGlobal = false
				blockMatched = false
				for _, tok := range strings.FieldsFunc(header, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' }) {
					h := strings.ToLower(strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(tok), "https://"), "http://"))
					if idx := strings.IndexByte(h, ':'); idx > 0 {
						h = h[:idx]
					}
					for _, wd := range want {
						if nginxServerNameMatches(h, wd) {
							blockMatched = true
							if !slices.Contains(matchedNames, h) {
								matchedNames = append(matchedNames, h)
							}
						}
					}
				}
				if blockMatched {
					outLines = append(outLines, trim)
				}
			}
			if depth <= 0 {
				inBlock = false
				inGlobal = false
				curSnippet = ""
				blockMatched = false
			}
			continue
		}
		if inBlock {
			if inGlobal {
				globalLines = append(globalLines, trim)
			} else if curSnippet != "" {
				snippets[curSnippet] = append(snippets[curSnippet], trim)
			} else if blockMatched {
				outLines = append(outLines, trim)
			}
			depth += openB - closeB
			if depth <= 0 {
				inBlock = false
				inGlobal = false
				curSnippet = ""
				blockMatched = false
			}
		}
	}
	if len(outLines) == 0 {
		return lines, nil, false
	}
	var expanded []string
	expanded = append(expanded, globalLines...)
	for _, l := range outLines {
		expanded = append(expanded, l)
		fields := strings.Fields(l)
		if len(fields) >= 2 && strings.EqualFold(fields[0], "import") {
			if snip, ok := snippets[fields[1]]; ok {
				expanded = append(expanded, snip...)
			}
		}
	}
	return expanded, matchedNames, true
}

func requiresStaticDotfileBlock(asset vault.BusinessAsset) bool {
	if asset.Kind == vault.BusinessKindCMSEdge || strings.TrimSpace(asset.WebRoot) != "" {
		return true
	}
	if asset.Kind == vault.BusinessKindNewAPI {
		return false
	}
	return strings.TrimSpace(asset.ContainerName) == ""
}

func analyzeTraefikGateway(res *vault.GatewayAuditResult, asset vault.BusinessAsset, lines []string, joined string) {
	// 1. Weak TLS minVersion in Traefik YAML/TOML
	if strings.Contains(joined, "versiontls10") || strings.Contains(joined, "versiontls11") {
		res.WeakTLSConfig = append(res.WeakTLSConfig, "Traefik TLS minVersion 允许过时的 TLS 1.0/1.1")
		res.Issues = append(res.Issues, "Traefik TLS minVersion 允许过时的 TLS 1.0/1.1")
	}
	// 2. forwardedHeaders.insecure: true -> XFF spoofing risk; 3. api.insecure: true -> Dashboard exposed
	inFwd := false
	inAPI := false
	apiInsecure := false
	for _, l := range lines {
		low := strings.ToLower(stripInlineHashComment(l))
		if low == "" {
			continue
		}
		if strings.HasPrefix(low, "[") && strings.HasSuffix(low, "]") {
			inFwd = strings.Contains(low, "forwardedheaders")
			inAPI = low == "[api]" || strings.HasSuffix(low, ".api]")
			continue
		}
		if strings.Contains(low, "forwardedheaders") {
			inFwd = true
			inAPI = false
		} else if low == "api:" {
			inAPI = true
			inFwd = false
		} else if strings.HasSuffix(low, ":") && !strings.HasPrefix(low, "insecure") && !strings.HasPrefix(low, "trustedips") && !strings.HasPrefix(low, "dashboard") && !strings.HasPrefix(low, "debug") && !strings.HasPrefix(low, "-") {
			inFwd = false
			inAPI = false
		}
		isInsecureTrue := strings.Contains(low, "insecure: true") || strings.Contains(low, "insecure = true")
		if (inFwd && isInsecureTrue) || strings.Contains(low, "forwardedheaders.insecure=true") {
			if !res.XFFAppendRisk {
				res.XFFAppendRisk = true
				res.Issues = append(res.Issues, "Traefik 开启 forwardedHeaders.insecure=true，允许任意公网客户端伪造 X-Forwarded-For")
			}
		}
		if (inAPI && isInsecureTrue) || strings.Contains(low, "api.insecure=true") {
			apiInsecure = true
		}
	}
	if apiInsecure {
		res.SensitivePathsUnblocked = append(res.SensitivePathsUnblocked, "traefik-api-insecure")
		res.Issues = append(res.Issues, "Traefik 配置包含 api.insecure=true，可能将管理仪表盘直接暴露在非鉴权端口")
	}
	// 4. RateLimit middleware detection
	res.RateLimitDetected = strings.Contains(joined, "ratelimit") || strings.Contains(joined, "rate_limit")
	// 5. Sensitive path blocks
	if !strings.Contains(joined, ".git") && !strings.Contains(joined, ".env") && requiresStaticDotfileBlock(asset) {
		res.SensitivePathsUnblocked = append(res.SensitivePathsUnblocked, ".git/.env")
	}
}

func analyzeCaddyGateway(res *vault.GatewayAuditResult, asset vault.BusinessAsset, lines []string, joined string) {
	// 1. Weak TLS protocols in Caddyfile (handles multi-line and inline `tls { protocols tls1.0 ... }`)
	for _, l := range lines {
		low := strings.ToLower(stripInlineHashComment(l))
		if strings.Contains(low, "protocols") && (strings.Contains(low, "tls1.0") || strings.Contains(low, "tls1.1")) {
			res.WeakTLSConfig = append(res.WeakTLSConfig, "Caddyfile protocols 包含过时的 tls1.0 / tls1.1")
			res.Issues = append(res.Issues, "Caddyfile protocols 包含过时的 tls1.0 / tls1.1")
			break
		}
	}
	// 2. XFF / trusted_proxies wildcard risk in Caddyfile (check on trusted_proxies directive line itself)
	for _, l := range lines {
		low := strings.ToLower(stripInlineHashComment(l))
		if strings.Contains(low, "trusted_proxies") && (strings.Contains(low, "0.0.0.0/0") || strings.Contains(low, "::/0")) {
			res.XFFAppendRisk = true
			res.Issues = append(res.Issues, "Caddyfile trusted_proxies 配置了 0.0.0.0/0 或 ::/0，允许任意公网伪造 X-Forwarded-For")
			break
		}
	}
	// 3. Rate limit detection
	res.RateLimitDetected = strings.Contains(joined, "rate_limit")
	// 4. Sensitive paths
	if !strings.Contains(joined, ".git") && !strings.Contains(joined, ".env") && requiresStaticDotfileBlock(asset) {
		res.SensitivePathsUnblocked = append(res.SensitivePathsUnblocked, ".git/.env")
	}
	if asset.Kind == vault.BusinessKindCMSEdge && !strings.Contains(joined, "uploads") {
		res.UploadExecRisk = true
		res.Issues = append(res.Issues, "CMS Caddyfile 未检出 uploads 上传目录禁脚本执行规则")
	}
}

// analyzeTrustedProxies reconciles sanitized TRUSTED_PROXIES env tokens (CIDR/IP only) against Docker bridge
// subnets and reverse-proxy posture to detect wildcard exposure, missing configuration, or CIDR mismatch.
func analyzeTrustedProxies(
	asset vault.BusinessAsset,
	gw *vault.GatewayAuditResult,
	checked bool,
	envLines []string,
	bridgeSubnets []string,
) *vault.TrustedProxyAudit {
	if !checked && len(envLines) == 0 {
		return nil
	}
	aud := &vault.TrustedProxyAudit{
		Checked:             true,
		DockerBridgeSubnets: slices.Clone(bridgeSubnets),
	}

	var parsedPrefixes []netip.Prefix
	for _, raw := range envLines {
		eq := strings.IndexByte(raw, '=')
		if eq <= 0 {
			continue
		}
		key := strings.TrimSpace(raw[:eq])
		val := strings.TrimSpace(raw[eq+1:])
		if aud.EnvVarName == "" {
			aud.EnvVarName = key
		}
		for _, tok := range strings.FieldsFunc(val, func(r rune) bool {
			return r == ',' || r == ';' || r == ' ' || r == '\t'
		}) {
			t := strings.Trim(strings.TrimSpace(tok), `"'`)
			if t == "" {
				continue
			}
			low := strings.ToLower(t)
			// Strictly accept ONLY IP/CIDR/wildcard/known keyword tokens (never echo arbitrary env strings!)
			if low == "*" || low == "all" || low == "0.0.0.0/0" || low == "::/0" || low == "true" {
				aud.WildcardRisk = true
				if !slices.Contains(aud.ConfiguredValues, t) {
					aud.ConfiguredValues = append(aud.ConfiguredValues, t)
				}
				continue
			}
			if low == "loopback" || low == "linklocal" || low == "uniquelocal" {
				if !slices.Contains(aud.ConfiguredValues, low) {
					aud.ConfiguredValues = append(aud.ConfiguredValues, low)
				}
				if low == "loopback" {
					if p, err := netip.ParsePrefix("127.0.0.1/32"); err == nil {
						parsedPrefixes = append(parsedPrefixes, p)
					}
				} else if low == "uniquelocal" {
					for _, priv := range []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"} {
						if p, err := netip.ParsePrefix(priv); err == nil {
							parsedPrefixes = append(parsedPrefixes, p)
						}
					}
				}
				continue
			}
			if pfx, err := netip.ParsePrefix(t); err == nil {
				if pfx.Bits() == 0 {
					aud.WildcardRisk = true
				}
				norm := pfx.Masked().String()
				if !slices.Contains(aud.ConfiguredValues, norm) {
					aud.ConfiguredValues = append(aud.ConfiguredValues, norm)
				}
				parsedPrefixes = append(parsedPrefixes, pfx)
				continue
			}
			if addr, err := netip.ParseAddr(t); err == nil {
				norm := addr.Unmap().String()
				if !slices.Contains(aud.ConfiguredValues, norm) {
					aud.ConfiguredValues = append(aud.ConfiguredValues, norm)
				}
				parsedPrefixes = append(parsedPrefixes, netip.PrefixFrom(addr.Unmap(), addr.Unmap().BitLen()))
			}
		}
	}

	if aud.WildcardRisk {
		aud.Issues = append(aud.Issues, fmt.Sprintf("环境变量 %s 包含全放通通配符 (%s)，公网客户端可直接伪造 X-Forwarded-For 绕过限流与审计", aud.EnvVarName, strings.Join(aud.ConfiguredValues, ", ")))
	}

	behindProxy := (gw != nil && gw.ConfigParsed) || asset.BehindCDN || (asset.ReverseProxyType != "" && asset.ReverseProxyType != "none")
	if len(aud.ConfiguredValues) == 0 && behindProxy && asset.ContainerName != "" &&
		(asset.Kind == vault.BusinessKindNewAPI || asset.Kind == vault.BusinessKindWebAPI || asset.Kind == vault.BusinessKindPrivateAdmin) &&
		(gw != nil && gw.XFFAppendRisk) {
		aud.MissingWhenProxied = true
		aud.Issues = append(aud.Issues, "业务容器位于反向代理之后且存在 XFF 风险，但容器环境变量未显式配置 TRUSTED_PROXIES")
	}

	// If configured without wildcard and host has Docker bridge subnets, check whether configured proxies overlap at least one bridge or loopback
	if len(parsedPrefixes) > 0 && !aud.WildcardRisk && len(bridgeSubnets) > 0 && asset.ContainerName != "" {
		coversLoopOrBridge := false
		for _, p := range parsedPrefixes {
			if p.Addr().IsLoopback() {
				coversLoopOrBridge = true
				break
			}
			for _, bs := range bridgeSubnets {
				if bp, err := netip.ParsePrefix(bs); err == nil && (p.Overlaps(bp) || bp.Overlaps(p)) {
					coversLoopOrBridge = true
					break
				}
			}
			if coversLoopOrBridge {
				break
			}
		}
		if !coversLoopOrBridge {
			aud.SubnetMismatch = true
			aud.Issues = append(aud.Issues, fmt.Sprintf("环境变量 %s (%s) 与宿主机实际 Docker 网桥 (%s) 及回环均不重叠，可能导致后端无法识别真实客户端 IP",
				aud.EnvVarName, strings.Join(aud.ConfiguredValues, ", "), strings.Join(bridgeSubnets, ", ")))
		}
	}

	return aud
}
