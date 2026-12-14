package newapi

import (
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/icaruszezen/ServerNeedSafe/internal/vault"
)

// HostInspectionResult holds all parsed zero-impact remote telemetry for one NewAPI instance sweep.
type HostInspectionResult struct {
	Complete           bool
	Container          vault.NewAPIContainerStatus
	Loopback           vault.NewAPILoopbackStatus
	SensitivePorts     []vault.NewAPIPortExposure
	ResolvedLogPath    string
	InferredServerAddr string // server_address extracted from verified /api/status JSON
	DetectedHostPort   int    // mapped host TCP port discovered from docker port
	AccessLogLines     []string
	DockerLogLines     []string
	FirewallLogLines   []string
	Fail2BanLines      []string
	CompanionAuthLogs  []string
	SkippedHeavy       bool
}

var (
	memUsagePairRe = regexp.MustCompile(`([0-9.]+)\s*([KMGTP]?i?B)\s*/\s*([0-9.]+)\s*([KMGTP]?i?B)`)
	ssLocalAddrRe  = regexp.MustCompile(`^(.+):(\d+)$`)
	ssProcNameRe   = regexp.MustCompile(`users:\(\("([^"]+)"`)
)

// BuildInspectionScript generates a bounded, read-only, low-priority POSIX shell script
// to collect container health, loopback reachability, sensitive port exposure/attempts,
// and incremental reverse-proxy/container logs without impacting NewAPI performance.
func BuildInspectionScript(
	inst vault.NewAPIInstance,
	cursor vault.NewAPILogCursor,
	maxLines int,
	skipHeavy bool,
) string {
	if maxLines < 200 {
		maxLines = 200
	} else if maxLines > 10000 {
		maxLines = 10000
	}

	ctrRef := sanitizeShellIdent(inst.ContainerName)
	if ctrRef == "" {
		ctrRef = sanitizeShellIdent(inst.ContainerID)
	}
	port := inst.ContainerPort
	if port <= 0 || port > 65535 {
		port = 3000
	}
	hasExplicitLoop := strings.TrimSpace(inst.LoopbackURL) != ""
	loopURL := vault.NormalizeNewAPILoopbackURL(inst.LoopbackURL, port)
	if loopURL == "" {
		loopURL = fmt.Sprintf("http://127.0.0.1:%d/api/status", port)
	}
	// Validate loopback URL strictly before embedding in shell script
	if u, err := url.Parse(loopURL); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		loopURL = fmt.Sprintf("http://127.0.0.1:%d/api/status", port)
		hasExplicitLoop = false
	}
	loopURL = strings.ReplaceAll(loopURL, "'", "")
	loopExplicitFlag := "0"
	if hasExplicitLoop {
		loopExplicitFlag = "1"
	}

	ports := slices.Clone(inst.SensitivePorts)
	if !slices.Contains(ports, port) {
		ports = append([]int{port}, ports...)
	}
	if len(ports) == 0 {
		ports = vault.DefaultNewAPISensitivePorts()
	}
	portStrs := make([]string, 0, len(ports))
	for _, p := range ports {
		if p >= 1 && p <= 65535 {
			portStrs = append(portStrs, strconv.Itoa(p))
		}
	}
	portRegex := strings.Join(portStrs, "|")

	logPath := sanitizeLogPath(inst.AccessLogPath)
	if logPath == "" {
		logPath = sanitizeLogPath(cursor.AccessLogPath)
	}
	siteHost := ""
	if inst.SiteURL != "" {
		if u, err := url.Parse(inst.SiteURL); err == nil {
			siteHost = sanitizeShellIdent(u.Hostname())
		}
	}

	prevInode := sanitizeShellIdent(cursor.AccessLogInode)
	prevOffset := cursor.AccessLogOffset
	if prevOffset < 0 {
		prevOffset = 0
	}

	dockerSince := "3m"
	if cursor.LastDockerSinceUTC != "" {
		if t, err := time.Parse(time.RFC3339, cursor.LastDockerSinceUTC); err == nil {
			// Guard against stale cursors (>15m old) so we never pull huge historical logs
			if time.Since(t) <= 15*time.Minute && time.Since(t) >= 0 {
				dockerSince = t.UTC().Format(time.RFC3339)
			}
		}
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

	// 1. Container Inspection (instantaneous & zero-impact)
	b.WriteString("echo \"===NA_SEC:CONTAINER===\"\n")
	if ctrRef != "" {
		fmt.Fprintf(&b, `CTR_REF='%s'
if command -v docker >/dev/null 2>&1; then
  echo "DOCKER_BIN=1"
  INS=$(sns_low 3 docker inspect --format '{{.Id}}|{{.Name}}|{{.Config.Image}}|{{.State.Status}}|{{.State.Running}}|{{.State.OOMKilled}}|{{.State.ExitCode}}|{{.RestartCount}}|{{.State.StartedAt}}|{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}' "$CTR_REF")
  if [ -n "$INS" ]; then
    printf "CTR_INS=%%s\n" "$INS"
    PUB_P=$(sns_low 2 docker port "$CTR_REF" | tr '\n' ';' | sed 's/;$//')
    printf "CTR_PORTS=%%s\n" "$PUB_P"
  else
    echo "CTR_MISSING=1"
  fi
`, ctrRef)
		if !skipHeavy {
			b.WriteString(`  if [ -n "$INS" ]; then
    ST=$(sns_low 3 docker stats --no-stream --format '{{.CPUPerc}}|{{.MemUsage}}|{{.MemPerc}}' "$CTR_REF")
    [ -n "$ST" ] && printf "CTR_STATS=%s\n" "$ST"
  fi
`)
		}
		b.WriteString("fi\n")
	}

	// 2. Localhost Loopback Probe for Fault-Domain Isolation
	// Evaluates the full response body (up to 512KB) in a single awk pass so large NewAPI /api/status
	// JSON payloads (where Go serializes "data" before "success":true) are never truncated.
	fmt.Fprintf(&b, `echo "===NA_SEC:LOOPBACK==="
LOOP_URL='%s'
LOOP_EXPLICIT='%s'
sns_probe_loop() {
  _u="$1"
  _res=$(sns_low 4 curl -skS --noproxy '*' --max-time 3 -w '\n__LOOP_META__=%%{http_code}|%%{time_total}\n' "$_u" | awk '
    /^__LOOP_META__=/ { sub(/^__LOOP_META__=/, ""); meta = $0; next }
    {
      if (bytes < 524288) {
        bytes += length($0) + 1
        if ($0 ~ /"success"[ \t]*:[ \t]*true/) ok = 1
        if (srv == "" && match($0, /"server_address"[ \t]*:[ \t]*"[^"]*"/)) {
          s = substr($0, RSTART, RLENGTH)
          sub(/^"server_address"[ \t]*:[ \t]*"/, "", s)
          sub(/"$/, "", s)
          srv = s
        }
        if (length(snip) < 240) {
          line = $0
          gsub(/[\r\n\t]+/, " ", line)
          snip = snip (snip == "" ? "" : " ") line
          if (length(snip) > 240) snip = substr(snip, 1, 240)
        }
      }
    }
    END {
      if (meta != "") {
        printf "META=%%s\nOK=%%d\nSRV=%%s\nSNIP=%%s\n", meta, ok+0, srv, snip
      }
    }
  ')
  LP_URL="$_u"
  LP_META=$(printf "%%s\n" "$_res" | sed -n 's/^META=//p' | head -n 1)
  LP_OK=$(printf "%%s\n" "$_res" | sed -n 's/^OK=//p' | head -n 1)
  LP_SRV=$(printf "%%s\n" "$_res" | sed -n 's/^SRV=//p' | head -n 1)
  LP_SNIP=$(printf "%%s\n" "$_res" | sed -n 's/^SNIP=//p' | head -n 1)
  LP_CODE=$(printf "%%s" "$LP_META" | awk -F'|' '{print $1+0}')
  [ "$LP_CODE" -ge 200 ] && [ "$LP_CODE" -lt 300 ] && [ "$LP_OK" = "1" ]
}
if command -v curl >/dev/null 2>&1; then
  MAP_PORT=""
  if [ -n "${PUB_P:-}" ]; then
    MAP_PORT=$(printf "%%s" "$PUB_P" | tr ';' '\n' | awk '/^3000\/tcp/ {sub(/.*:/, ""); print; exit}')
    if [ -z "$MAP_PORT" ]; then
      MAP_PORT=$(printf "%%s" "$PUB_P" | tr ';' '\n' | awk '/\/tcp/ {sub(/.*:/, ""); print; exit}')
    fi
    case "$MAP_PORT" in
      ''|*[!0-9]*) MAP_PORT="" ;;
      *) printf "LOOP_HOST_PORT=%%s\n" "$MAP_PORT" ;;
    esac
  fi
  _probed=0
  if [ "$LOOP_EXPLICIT" = "0" ] && [ -n "${CTR_REF:-}" ] && [ -n "${INS:-}" ] && command -v docker >/dev/null 2>&1; then
    _netmode=$(sns_low 2 docker inspect --format '{{.HostConfig.NetworkMode}}' "$CTR_REF" | head -n 1)
    _cip=$(sns_low 2 docker inspect --format '{{range .NetworkSettings.Networks}}{{if .IPAddress}}{{.IPAddress}}{{println}}{{end}}{{end}}' "$CTR_REF" | head -n 1)
    _eport=$(sns_low 2 docker inspect --format '{{range .Config.Env}}{{println .}}{{end}}' "$CTR_REF" | awk -F= '$1 == "PORT" && $2 ~ /^[0-9]+$/ {print $2; exit}')
    _cport="${_eport:-3000}"
    if [ -n "$MAP_PORT" ]; then
      _probed=1
      _cand="http://127.0.0.1:${MAP_PORT}/api/status"
      if ! sns_probe_loop "$_cand"; then
        _saved_url="$LP_URL"; _saved_meta="$LP_META"; _saved_ok="$LP_OK"; _saved_srv="$LP_SRV"; _saved_snip="$LP_SNIP"
        if [ -z "$_cip" ] || ! sns_probe_loop "http://${_cip}:${_cport}/api/status"; then
          LP_URL="$_saved_url"; LP_META="$_saved_meta"; LP_OK="$_saved_ok"; LP_SRV="$_saved_srv"; LP_SNIP="$_saved_snip"
        fi
      fi
    elif [ "$_netmode" != "host" ] && [ -n "$_cip" ]; then
      # Bridge-only container with no host port mapping: probe container IP directly and never hit an unrelated host :3000 listener.
      _probed=1
      sns_probe_loop "http://${_cip}:${_cport}/api/status" || true
    elif [ "$_netmode" = "host" ] && [ -n "$_eport" ]; then
      _probed=1
      sns_probe_loop "http://127.0.0.1:${_eport}/api/status" || true
    fi
  fi
  if [ "$_probed" = "0" ]; then
    if ! sns_probe_loop "$LOOP_URL"; then
      if [ "$LOOP_EXPLICIT" = "0" ] && [ -n "${CTR_REF:-}" ] && command -v docker >/dev/null 2>&1; then
        _saved_url="$LP_URL"; _saved_meta="$LP_META"; _saved_ok="$LP_OK"; _saved_srv="$LP_SRV"; _saved_snip="$LP_SNIP"
        _fb_hit=0
        if [ -n "$MAP_PORT" ]; then
          _cand="http://127.0.0.1:${MAP_PORT}/api/status"
          if [ "$_cand" != "$LOOP_URL" ] && sns_probe_loop "$_cand"; then
            _fb_hit=1
          fi
        fi
        if [ "$_fb_hit" = "0" ]; then
          _cip=$(sns_low 2 docker inspect --format '{{range .NetworkSettings.Networks}}{{if .IPAddress}}{{.IPAddress}}{{println}}{{end}}{{end}}' "$CTR_REF" | head -n 1)
          if [ -n "$_cip" ]; then
            _cand="http://${_cip}:3000/api/status"
            if sns_probe_loop "$_cand"; then
              _fb_hit=1
            fi
          fi
        fi
        if [ "$_fb_hit" = "0" ]; then
          LP_URL="$_saved_url"; LP_META="$_saved_meta"; LP_OK="$_saved_ok"; LP_SRV="$_saved_srv"; LP_SNIP="$_saved_snip"
        fi
      fi
    fi
  fi
  printf "LOOP_URL_USED=%%s\n" "$LP_URL"
  if [ -n "$LP_META" ]; then
    printf "LOOP_META=%%s\n" "$LP_META"
    printf "LOOP_OK=%%s\n" "${LP_OK:-0}"
    [ -n "$LP_SRV" ] && printf "LOOP_SRV_ADDR=%%s\n" "$LP_SRV"
    [ "${LP_OK:-0}" != "1" ] && [ -n "$LP_SNIP" ] && printf "LOOP_SNIPPET=%%s\n" "$LP_SNIP"
  else
    echo "LOOP_ERR=unreachable"
  fi
else
  echo "LOOP_ERR=no_curl"
fi
`, loopURL, loopExplicitFlag)

	// 3. Sensitive Business Ports Listening & Connection Snapshot (zero-lock ss)
	fmt.Fprintf(&b, `echo "===NA_SEC:PORTS==="
PORT_RE=':(%s)$'
if command -v ss >/dev/null 2>&1; then
  sns_low 3 ss -tulnpH | awk -v pre="$PORT_RE" '$5 ~ pre {print "LP=" $1 "|" $5 "|" $7}' | head -n 60
  sns_low 3 ss -ntH | awk -v pre="$PORT_RE" '
    $4 ~ pre {
      st=$1; ep=$4;
      sub(/.*:/, "", ep);
      tot[ep]++;
      if (st == "SYN-RECV") syn[ep]++;
      else if (st == "CLOSE-WAIT") cw[ep]++;
    }
    END {
      for (p in tot) printf "PC=%%s|%%d|%%d|%%d\n", p, tot[p]+0, syn[p]+0, cw[p]+0;
    }'
fi
`, portRegex)

	if skipHeavy {
		b.WriteString("echo \"===NA_SKIP_HEAVY=1===\"\n")
		b.WriteString("echo \"===SNS_NEWAPI_END===\"\n")
		return b.String()
	}

	// 4. Reverse Proxy Access Log Incremental Bounded Read
	fmt.Fprintf(&b, `echo "===NA_SEC:ACCESS_LOG==="
LOG_FILE='%s'
SITE_HOST='%s'
PROXY_TYPE='%s'
if [ -z "$LOG_FILE" ] && [ "$PROXY_TYPE" != "none" ]; then
  if [ -n "$SITE_HOST" ]; then
    for cand in \
      "/var/log/nginx/${SITE_HOST}.access.log" \
      "/var/log/nginx/${SITE_HOST}_access.log" \
      "/www/wwwlogs/${SITE_HOST}.log" \
      "/opt/1panel/apps/openresty/openresty/log/${SITE_HOST}.access.log" \
      "/var/log/caddy/${SITE_HOST}.log"; do
      if [ -r "$cand" ]; then LOG_FILE="$cand"; break; fi
    done
  fi
  if [ -z "$LOG_FILE" ]; then
    for cand in /var/log/nginx/access.log /www/wwwlogs/access.log /var/log/caddy/access.log; do
      if [ -r "$cand" ]; then LOG_FILE="$cand"; break; fi
    done
  fi
fi
if [ -n "$LOG_FILE" ] && [ -r "$LOG_FILE" ]; then
  printf "LOG_PATH=%%s\n" "$LOG_FILE"
  if [ "$SNS_OS" = "Darwin" ]; then
    STAT_OUT=$(stat -f '%%i %%z' "$LOG_FILE" 2>/dev/null || echo "0 0")
  else
    STAT_OUT=$(stat -c '%%i %%s' "$LOG_FILE" 2>/dev/null || echo "0 0")
  fi
  CUR_INO=$(printf "%%s" "$STAT_OUT" | awk '{print $1}')
  CUR_SZ=$(printf "%%s" "$STAT_OUT" | awk '{print $2}')
  printf "LOG_STAT=%%s|%%s\n" "$CUR_INO" "$CUR_SZ"
  PREV_INO='%s'
  PREV_OFF=%d
  MAX_LINES=%d
  if [ -n "$PREV_INO" ] && [ "$CUR_INO" = "$PREV_INO" ] && [ "$CUR_SZ" -gt "$PREV_OFF" ] 2>/dev/null; then
    DELTA=$((CUR_SZ - PREV_OFF))
    if [ "$DELTA" -gt 524288 ]; then
      sns_low 3 tail -c 524288 "$LOG_FILE" | tail -n "$MAX_LINES" | awk '{s=$0; if(length(s)>420) s=substr(s,1,420); print "ALOG=" s}'
    else
      sns_low 3 tail -c +"$((PREV_OFF + 1))" "$LOG_FILE" | tail -n "$MAX_LINES" | awk '{s=$0; if(length(s)>420) s=substr(s,1,420); print "ALOG=" s}'
    fi
  elif [ -z "$PREV_INO" ] || [ "$CUR_INO" != "$PREV_INO" ] || [ "$CUR_SZ" -lt "$PREV_OFF" ] 2>/dev/null; then
    sns_low 3 tail -n "$MAX_LINES" "$LOG_FILE" | awk '{s=$0; if(length(s)>420) s=substr(s,1,420); print "ALOG=" s}'
  fi
fi
`, logPath, siteHost, sanitizeShellIdent(inst.ReverseProxyType), prevInode, prevOffset, maxLines)

	// 5. NewAPI Container Incremental Docker Logs
	b.WriteString("echo \"===NA_SEC:DOCKER_LOGS===\"\n")
	if ctrRef != "" {
		fmt.Fprintf(&b, `if command -v docker >/dev/null 2>&1; then
  sns_low 4 docker logs --since '%s' --tail %d '%s' 2>&1 | awk '{s=$0; if(length(s)>420) s=substr(s,1,420); print "DLOG=" s}'
fi
`, dockerSince, maxLines, ctrRef)
	}

	// 6. Host Firewall / Fail2Ban / Companion DB & Redis Auth Failures (bounded read-only)
	fmt.Fprintf(&b, `echo "===NA_SEC:HOST_SEC==="
if command -v journalctl >/dev/null 2>&1; then
  sns_low 3 journalctl -k --since "5 minutes ago" --no-pager -q -n 200 | grep -Ei "UFW BLOCK|IPTABLES|NFT|DPT=(%s)\b" | tail -n 120 | awk '{s=$0; if(length(s)>320) s=substr(s,1,320); print "FWLOG=" s}'
fi
if [ -r /var/log/fail2ban.log ]; then
  F2B_RECENT=1
  if command -v find >/dev/null 2>&1; then
    F2B_MCHECK=$(find /var/log/fail2ban.log -mmin -6 2>/dev/null)
    if [ $? -eq 0 ] && [ -z "$F2B_MCHECK" ]; then F2B_RECENT=0; fi
  fi
  if [ "$F2B_RECENT" = "1" ]; then
    F2B_CUTOFF=$(date -d '5 minutes ago' '+%%Y-%%m-%%d %%H:%%M:%%S' 2>/dev/null || date -d "@$(( $(date +%%s) - 300 ))" '+%%Y-%%m-%%d %%H:%%M:%%S' 2>/dev/null || true)
    sns_low 2 tail -n 120 /var/log/fail2ban.log | grep -Ei "Ban |Found " | awk -v cut="$F2B_CUTOFF" '{if (cut != "" && $1 ~ /^[0-9]{4}-[0-9]{2}-[0-9]{2}$/ && substr($2,1,8) ~ /^[0-9]{2}:[0-9]{2}:[0-9]{2}$/) { ts=$1 " " substr($2,1,8); if (ts < cut) next; } s=$0; if(length(s)>320) s=substr(s,1,320); print "F2B=" s}' | tail -n 80
  fi
fi
if command -v docker >/dev/null 2>&1; then
  for dbctr in $(sns_low 2 docker ps --format '{{.Names}}|{{.Image}}' | awk -F'|' 'tolower($1 $2) ~ /(mysql|mariadb|postgres|redis|mongo)/ {print $1}' | head -n 6); do
    sns_low 2 docker logs --since 5m --tail 80 "$dbctr" 2>&1 | grep -Ei "Access denied|authentication failed|NOAUTH|WRONGPASS|password authentication failed|invalid password|too many connections" | tail -n 40 | awk -v c="$dbctr" '{s=$0; if(length(s)>300) s=substr(s,1,300); printf "DBLOG=%%s|%%s\n", c, s}'
  done
fi
echo "===SNS_NEWAPI_END==="
`, portRegex)

	return b.String()
}

// ParseInspectionOutput parses raw remote collector output and updates the incremental log cursor.
func ParseInspectionOutput(
	raw string,
	inst vault.NewAPIInstance,
	prevCursor vault.NewAPILogCursor,
	now time.Time,
) (*HostInspectionResult, vault.NewAPILogCursor) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	nextCursor := prevCursor
	res := &HostInspectionResult{
		Complete: strings.Contains(raw, "===SNS_NEWAPI_END==="),
		Container: vault.NewAPIContainerStatus{
			ContainerID:   inst.ContainerID,
			ContainerName: inst.ContainerName,
			Image:         inst.ContainerImage,
			State:         "missing",
		},
		Loopback: vault.NewAPILoopbackStatus{
			URL: vault.NormalizeNewAPILoopbackURL(inst.LoopbackURL, inst.ContainerPort),
		},
	}
	if res.Loopback.URL == "" {
		port := inst.ContainerPort
		if port <= 0 {
			port = 3000
		}
		res.Loopback.URL = fmt.Sprintf("http://127.0.0.1:%d/api/status", port)
	}

	portMap := make(map[int]*vault.NewAPIPortExposure)
	for _, p := range inst.SensitivePorts {
		if p > 0 && p <= 65535 {
			portMap[p] = &vault.NewAPIPortExposure{
				Port:         p,
				ServiceLabel: SensitivePortLabel(p, inst.ContainerPort),
			}
		}
	}
	if inst.ContainerPort > 0 {
		if _, ok := portMap[inst.ContainerPort]; !ok {
			portMap[inst.ContainerPort] = &vault.NewAPIPortExposure{
				Port:         inst.ContainerPort,
				ServiceLabel: SensitivePortLabel(inst.ContainerPort, inst.ContainerPort),
			}
		}
	}

	serverNowUTC := ""
	loopBody := ""
	loopSnippet := ""
	hasLoopOK := false
	loopOK := false

	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimRight(line, "\r")
		switch {
		case strings.HasPrefix(line, "NOW_UTC="):
			serverNowUTC = strings.TrimSpace(strings.TrimPrefix(line, "NOW_UTC="))

		case strings.HasPrefix(line, "===NA_SKIP_HEAVY=1==="):
			res.SkippedHeavy = true

		case strings.HasPrefix(line, "CTR_MISSING=1"):
			res.Container.Found = false
			res.Container.State = "missing"
			res.Container.Running = false

		case strings.HasPrefix(line, "CTR_INS="):
			parts := strings.SplitN(strings.TrimPrefix(line, "CTR_INS="), "|", 10)
			if len(parts) >= 9 {
				res.Container.Found = true
				id := strings.TrimSpace(parts[0])
				if len(id) > 12 {
					id = id[:12]
				}
				res.Container.ContainerID = id
				res.Container.ContainerName = strings.TrimPrefix(strings.TrimSpace(parts[1]), "/")
				res.Container.Image = strings.TrimSpace(parts[2])
				res.Container.State = strings.ToLower(strings.TrimSpace(parts[3]))
				res.Container.Running = strings.EqualFold(strings.TrimSpace(parts[4]), "true")
				res.Container.OOMKilled = strings.EqualFold(strings.TrimSpace(parts[5]), "true")
				res.Container.ExitCode, _ = strconv.Atoi(strings.TrimSpace(parts[6]))
				rc, _ := strconv.Atoi(strings.TrimSpace(parts[7]))
				res.Container.RestartCount = rc
				if prevCursor.HasRestartBaseline && rc >= prevCursor.LastRestartCount {
					res.Container.RestartDelta = rc - prevCursor.LastRestartCount
				}
				nextCursor.LastRestartCount = rc
				nextCursor.HasRestartBaseline = true

				if started, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(parts[8])); err == nil && started.Year() > 1990 {
					t := started.UTC()
					res.Container.StartedAt = &t
					if res.Container.Running && now.After(t) {
						res.Container.UptimeSec = int64(now.Sub(t).Seconds())
					}
				}
				if len(parts) >= 10 {
					res.Container.Health = strings.ToLower(strings.TrimSpace(parts[9]))
				}
				res.Container.StatusText = formatContainerStatusSummary(res.Container)
			}

		case strings.HasPrefix(line, "CTR_PORTS="):
			rawPorts := strings.TrimSpace(strings.TrimPrefix(line, "CTR_PORTS="))
			if rawPorts != "" {
				var pubBindings []string
				for _, entry := range strings.Split(rawPorts, ";") {
					entry = strings.TrimSpace(entry)
					if entry == "" {
						continue
					}
					if strings.Contains(entry, "0.0.0.0:") || strings.Contains(entry, "[::]:") || strings.Contains(entry, ":::") {
						res.Container.ExposedPublicly = true
						pubBindings = append(pubBindings, entry)
					}
				}
				res.Container.PublicBindings = pubBindings
			}

		case strings.HasPrefix(line, "CTR_STATS="):
			parts := strings.SplitN(strings.TrimPrefix(line, "CTR_STATS="), "|", 3)
			if len(parts) == 3 {
				res.Container.CPUPercent = parsePercentFloat(parts[0])
				usedMB, limMB := parseDockerMemUsage(parts[1])
				res.Container.MemUsedMB = usedMB
				res.Container.MemLimitMB = limMB
				res.Container.MemPercent = parsePercentFloat(parts[2])
			}

		case strings.HasPrefix(line, "LOOP_URL_USED="):
			if u := strings.TrimSpace(strings.TrimPrefix(line, "LOOP_URL_USED=")); u != "" {
				res.Loopback.URL = u
			}

		case strings.HasPrefix(line, "LOOP_HOST_PORT="):
			if hp, err := strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(line, "LOOP_HOST_PORT="))); err == nil && hp > 0 && hp <= 65535 {
				res.DetectedHostPort = hp
			}

		case strings.HasPrefix(line, "LOOP_META="):
			res.Loopback.Checked = true
			parts := strings.SplitN(strings.TrimPrefix(line, "LOOP_META="), "|", 2)
			if len(parts) >= 1 {
				code, _ := strconv.Atoi(strings.TrimSpace(parts[0]))
				res.Loopback.StatusCode = code
				res.Loopback.Reachable = code > 0
			}
			if len(parts) >= 2 {
				if sec, err := strconv.ParseFloat(strings.TrimSpace(parts[1]), 64); err == nil && sec >= 0 {
					res.Loopback.LatencyMs = max(1, int64(sec*1000))
				}
			}

		case strings.HasPrefix(line, "LOOP_OK="):
			hasLoopOK = true
			loopOK = strings.TrimSpace(strings.TrimPrefix(line, "LOOP_OK=")) == "1"

		case strings.HasPrefix(line, "LOOP_SRV_ADDR="):
			res.InferredServerAddr = strings.TrimRight(strings.TrimSpace(strings.TrimPrefix(line, "LOOP_SRV_ADDR=")), "/")

		case strings.HasPrefix(line, "LOOP_SNIPPET="):
			loopSnippet = strings.TrimSpace(strings.TrimPrefix(line, "LOOP_SNIPPET="))

		case strings.HasPrefix(line, "LOOP_BODY="):
			loopBody = strings.TrimSpace(strings.TrimPrefix(line, "LOOP_BODY="))

		case strings.HasPrefix(line, "LOOP_ERR="):
			res.Loopback.Checked = true
			res.Loopback.Reachable = false
			res.Loopback.Error = strings.TrimSpace(strings.TrimPrefix(line, "LOOP_ERR="))

		case strings.HasPrefix(line, "LP="):
			parts := strings.SplitN(strings.TrimPrefix(line, "LP="), "|", 3)
			if len(parts) >= 2 {
				bind, port := splitHostPort(strings.TrimSpace(parts[1]))
				if port > 0 {
					pe, ok := portMap[port]
					if !ok {
						pe = &vault.NewAPIPortExposure{
							Port:         port,
							ServiceLabel: SensitivePortLabel(port, inst.ContainerPort),
						}
						portMap[port] = pe
					}
					pe.Listening = true
					if pe.BindAddr == "" || isPublicBindAddr(bind) {
						pe.BindAddr = bind
					}
					if isPublicBindAddr(bind) {
						pe.PublicExposed = true
					}
					if len(parts) >= 3 && pe.Process == "" {
						if m := ssProcNameRe.FindStringSubmatch(parts[2]); len(m) == 2 {
							pe.Process = m[1]
						}
					}
				}
			}

		case strings.HasPrefix(line, "PC="):
			parts := strings.SplitN(strings.TrimPrefix(line, "PC="), "|", 4)
			if len(parts) == 4 {
				p, _ := strconv.Atoi(strings.TrimSpace(parts[0]))
				tot, _ := strconv.Atoi(strings.TrimSpace(parts[1]))
				syn, _ := strconv.Atoi(strings.TrimSpace(parts[2]))
				if p > 0 {
					pe, ok := portMap[p]
					if !ok {
						pe = &vault.NewAPIPortExposure{
							Port:         p,
							ServiceLabel: SensitivePortLabel(p, inst.ContainerPort),
						}
						portMap[p] = pe
					}
					pe.ActiveConns = tot
					pe.SynRecvConns = syn
				}
			}

		case strings.HasPrefix(line, "LOG_PATH="):
			res.ResolvedLogPath = strings.TrimSpace(strings.TrimPrefix(line, "LOG_PATH="))
			nextCursor.AccessLogPath = res.ResolvedLogPath

		case strings.HasPrefix(line, "LOG_STAT="):
			parts := strings.SplitN(strings.TrimPrefix(line, "LOG_STAT="), "|", 2)
			if len(parts) == 2 {
				nextCursor.AccessLogInode = strings.TrimSpace(parts[0])
				if off, err := strconv.ParseInt(strings.TrimSpace(parts[1]), 10, 64); err == nil && off >= 0 {
					nextCursor.AccessLogOffset = off
				}
			}

		case strings.HasPrefix(line, "ALOG="):
			res.AccessLogLines = append(res.AccessLogLines, strings.TrimPrefix(line, "ALOG="))

		case strings.HasPrefix(line, "DLOG="):
			res.DockerLogLines = append(res.DockerLogLines, strings.TrimPrefix(line, "DLOG="))

		case strings.HasPrefix(line, "FWLOG="):
			res.FirewallLogLines = append(res.FirewallLogLines, strings.TrimPrefix(line, "FWLOG="))

		case strings.HasPrefix(line, "F2B="):
			res.Fail2BanLines = append(res.Fail2BanLines, strings.TrimPrefix(line, "F2B="))

		case strings.HasPrefix(line, "DBLOG="):
			res.CompanionAuthLogs = append(res.CompanionAuthLogs, strings.TrimPrefix(line, "DBLOG="))
		}
	}

	if res.Loopback.Checked {
		if !res.Loopback.Reachable {
			if res.Loopback.Error == "" {
				res.Loopback.Error = fmt.Sprintf("回环 %s 连接失败（端口未监听或连接被拒绝）", res.Loopback.URL)
			}
		} else if res.Loopback.StatusCode >= 200 && res.Loopback.StatusCode < 300 {
			if hasLoopOK {
				res.Loopback.APIStatusOK = loopOK
			} else if loopBody == "" || strings.Contains(loopBody, `"success":true`) || strings.Contains(loopBody, `"success": true`) {
				res.Loopback.APIStatusOK = true
			}
			if !res.Loopback.APIStatusOK {
				snip := RedactLogEvidence(loopSnippet)
				if snip == "" && loopBody != "" {
					snip = RedactLogEvidence(loopBody)
				}
				if len(snip) > 120 {
					snip = snip[:120] + "..."
				}
				if snip != "" {
					res.Loopback.Error = fmt.Sprintf("回环 %s 返回 HTTP %d 但非 NewAPI success JSON（摘要: %s）", res.Loopback.URL, res.Loopback.StatusCode, snip)
				} else {
					res.Loopback.Error = fmt.Sprintf("回环 %s 返回 HTTP %d 但未包含 success:true 状态", res.Loopback.URL, res.Loopback.StatusCode)
				}
			}
		} else if res.Loopback.StatusCode >= 300 && res.Loopback.StatusCode < 400 {
			res.Loopback.APIStatusOK = false
			res.Loopback.Error = fmt.Sprintf("回环 %s 返回 HTTP %d 重定向（请确认协议 http/https 及端口是否指向容器直连端口）", res.Loopback.URL, res.Loopback.StatusCode)
		} else {
			res.Loopback.APIStatusOK = false
			res.Loopback.Error = fmt.Sprintf("回环 %s 返回 HTTP %d", res.Loopback.URL, res.Loopback.StatusCode)
		}
	}

	if serverNowUTC != "" {
		nextCursor.LastDockerSinceUTC = serverNowUTC
	} else {
		nextCursor.LastDockerSinceUTC = now.UTC().Format(time.RFC3339)
	}

	// Build sorted sensitive ports list
	portsOut := make([]vault.NewAPIPortExposure, 0, len(portMap))
	for _, pe := range portMap {
		portsOut = append(portsOut, *pe)
	}
	slices.SortFunc(portsOut, func(a, b vault.NewAPIPortExposure) int {
		return a.Port - b.Port
	})
	res.SensitivePorts = portsOut

	return res, nextCursor
}

func formatContainerStatusSummary(c vault.NewAPIContainerStatus) string {
	if !c.Found {
		return "未找到目标容器"
	}
	base := c.State
	if c.Running {
		base = "running"
		if c.Health != "" && c.Health != "none" {
			base += " (" + c.Health + ")"
		}
	} else if c.OOMKilled {
		base = fmt.Sprintf("%s (OOMKilled, exit=%d)", c.State, c.ExitCode)
	} else if c.ExitCode != 0 {
		base = fmt.Sprintf("%s (exit=%d)", c.State, c.ExitCode)
	}
	return base
}

func parsePercentFloat(raw string) float64 {
	s := strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(raw), "%"))
	v, err := strconv.ParseFloat(s, 64)
	if err != nil || v < 0 {
		return 0
	}
	return v
}

func parseDockerMemUsage(raw string) (usedMB float64, limitMB float64) {
	m := memUsagePairRe.FindStringSubmatch(raw)
	if len(m) != 5 {
		return 0, 0
	}
	return memToMB(m[1], m[2]), memToMB(m[3], m[4])
}

func memToMB(numStr, unit string) float64 {
	v, err := strconv.ParseFloat(numStr, 64)
	if err != nil {
		return 0
	}
	switch strings.ToUpper(unit) {
	case "B":
		return v / (1024 * 1024)
	case "KB", "KIB":
		return v / 1024
	case "MB", "MIB":
		return v
	case "GB", "GIB":
		return v * 1024
	case "TB", "TIB":
		return v * 1024 * 1024
	default:
		return v
	}
}

func splitHostPort(raw string) (string, int) {
	m := ssLocalAddrRe.FindStringSubmatch(strings.TrimSpace(raw))
	if len(m) != 3 {
		return raw, 0
	}
	p, _ := strconv.Atoi(m[2])
	return strings.Trim(m[1], "[]"), p
}

func isPublicBindAddr(bind string) bool {
	b := strings.TrimSpace(strings.Trim(bind, "[]"))
	if idx := strings.IndexByte(b, '%'); idx > 0 {
		b = b[:idx]
	}
	switch b {
	case "", "0.0.0.0", "*", "::":
		return true
	case "127.0.0.1", "::1", "localhost":
		return false
	}
	addr, err := netip.ParseAddr(b)
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	if addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsPrivate() {
		return false
	}
	if cgnat, err := netip.ParsePrefix("100.64.0.0/10"); err == nil && cgnat.Contains(addr) {
		return false
	}
	return true
}
