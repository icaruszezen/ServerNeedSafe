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

var (
	newapiNameHintRe   = regexp.MustCompile(`(?i)(^|[^a-z0-9])(new[-_]?api|calciumion/new-api)([^a-z0-9]|$)`)
	infraImageBaseSet  = map[string]bool{
		"postgres":      true,
		"postgresql":    true,
		"postgis":       true,
		"timescaledb":   true,
		"mysql":         true,
		"mariadb":       true,
		"redis":         true,
		"valkey":        true,
		"mongo":         true,
		"mongodb":       true,
		"memcached":     true,
		"nginx":         true,
		"openresty":     true,
		"caddy":         true,
		"traefik":       true,
		"haproxy":       true,
		"clickhouse":    true,
		"elasticsearch": true,
		"rabbitmq":      true,
		"minio":         true,
		"adminer":       true,
		"phpmyadmin":    true,
		"pgadmin":       true,
		"pgadmin4":      true,
	}
	hostPortBindingRe  = regexp.MustCompile(`(?:0\.0\.0\.0|127\.0\.0\.1|\[::\]|::|\*):(\d+)->(\d+)/tcp`)
	simplePortBindRe   = regexp.MustCompile(`(\d+)->(\d+)/tcp`)
	safeWordStripRe    = regexp.MustCompile(`[^a-zA-Z0-9._:@/-]`)
	knownSensitiveMap  = map[int]string{
		3000:  "NewAPI 内部端口",
		3306:  "MySQL / MariaDB",
		5432:  "PostgreSQL",
		6379:  "Redis",
		27017: "MongoDB",
		2375:  "Docker Daemon (未加密)",
		2376:  "Docker Daemon TLS",
		8888:  "宝塔 / 运维面板",
		9000:  "Portainer / 管理端口",
		9999:  "1Panel / 管理面板",
		10086: "运维面板端口",
	}
)

// SensitivePortLabel returns a human-readable service name for a watched business port.
func SensitivePortLabel(port int, containerPort int) string {
	if containerPort > 0 && port == containerPort {
		return "NewAPI 业务端口"
	}
	if lbl, ok := knownSensitiveMap[port]; ok {
		return lbl
	}
	return fmt.Sprintf("业务端口 %d", port)
}

// DiscoverFromMonitorSnapshots passively scans existing host monitoring snapshots for unmonitored
// NewAPI containers without making any extra SSH calls (zero overhead).
func DiscoverFromMonitorSnapshots(
	servers []vault.ServerConfig,
	snapshots map[string]*vault.ServerMonitorSnapshot,
	now time.Time,
) []vault.NewAPIDiscoveredCandidate {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	srvByID := make(map[string]vault.ServerConfig, len(servers))
	for _, s := range servers {
		srvByID[s.ID] = s
	}

	var out []vault.NewAPIDiscoveredCandidate
	for sid, snap := range snapshots {
		if snap == nil || !snap.Reachable || !snap.Docker.Installed {
			continue
		}
		srv, ok := srvByID[sid]
		if !ok {
			continue
		}
		sensPorts := extractSensitivePortsFromSnapshot(snap, 3000)
		for _, ctr := range snap.Docker.Containers {
			reasons := matchContainerNameOrImage(ctr.Name, ctr.Image)
			if len(reasons) == 0 {
				continue
			}
			port := 3000
			for _, lp := range snap.ListeningPorts {
				if lp.Port == 3000 {
					port = 3000
					break
				}
			}
			out = append(out, vault.NewAPIDiscoveredCandidate{
				Key:                 vault.NewAPIDiscoveryKey(srv.ID, ctr.Name),
				ServerID:            srv.ID,
				ServerName:          srv.Name,
				ServerHost:          srv.Host,
				ContainerID:         ctr.ID,
				ContainerName:       ctr.Name,
				ContainerImage:      ctr.Image,
				ContainerState:      ctr.State,
				ContainerStatus:     ctr.Status,
				DetectedPort:        port,
				InferredLoopbackURL: fmt.Sprintf("http://127.0.0.1:%d/api/status", port),
				SensitivePorts:      ensurePortIncluded(sensPorts, port),
				Confidence:          "high",
				MatchReasons:        reasons,
				DiscoveredAt:        now,
			})
		}
	}
	return out
}

// IsInfrastructureContainerImage reports whether a container image belongs to a known database,
// cache, reverse-proxy, or admin utility (so e.g. postgres_newapi_1650 is never misclassified as NewAPI).
func IsInfrastructureContainerImage(image string) bool {
	img := strings.ToLower(strings.TrimSpace(image))
	if img == "" {
		return false
	}
	if idx := strings.IndexByte(img, '@'); idx >= 0 {
		img = img[:idx]
	}
	if slash := strings.LastIndexByte(img, '/'); slash >= 0 {
		img = img[slash+1:]
	}
	if colon := strings.IndexByte(img, ':'); colon >= 0 {
		img = img[:colon]
	}
	return infraImageBaseSet[img]
}

// MatchNewAPIContainer reports whether a Docker container name/image looks like an actual NewAPI service,
// excluding companion database/cache/proxy infrastructure images (e.g. postgres:15 named postgres_newapi_1650).
func MatchNewAPIContainer(name, image string) []string {
	if IsInfrastructureContainerImage(image) {
		return nil
	}
	var reasons []string
	if newapiNameHintRe.MatchString(image) {
		reasons = append(reasons, "Docker 镜像匹配 NewAPI ("+image+")")
	}
	if newapiNameHintRe.MatchString(name) {
		reasons = append(reasons, "Docker 容器名匹配 NewAPI ("+name+")")
	}
	return reasons
}

func matchContainerNameOrImage(name, image string) []string {
	return MatchNewAPIContainer(name, image)
}

func extractSensitivePortsFromSnapshot(snap *vault.ServerMonitorSnapshot, containerPort int) []int {
	ports := []int{}
	if containerPort > 0 {
		ports = append(ports, containerPort)
	}
	if snap == nil {
		return ensureDefaultSensitivePorts(ports)
	}
	for _, lp := range snap.ListeningPorts {
		if _, isKnown := knownSensitiveMap[lp.Port]; isKnown {
			if !slices.Contains(ports, lp.Port) {
				ports = append(ports, lp.Port)
			}
		}
	}
	if len(ports) <= 1 {
		return ensureDefaultSensitivePorts(ports)
	}
	return ports
}

func ensureDefaultSensitivePorts(ports []int) []int {
	out := slices.Clone(ports)
	for _, p := range vault.DefaultNewAPISensitivePorts() {
		if !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	return out
}

func ensurePortIncluded(ports []int, p int) []int {
	out := slices.Clone(ports)
	if p > 0 && !slices.Contains(out, p) {
		out = append([]int{p}, out...)
	}
	return out
}

// BuildDiscoveryScript builds a lightweight, strictly read-only, timeout-guarded shell script that:
//   - Lists Docker containers (ID, Name, Image, State, Status, Ports)
//   - Inspects ONLY env var key names (never secret values) + probes local /api/status for renamed/custom containers
//   - Scans Nginx / OpenResty / 1Panel / BaoTa / Caddy configs to infer public SiteURL and access_log path
//   - Lists listening companion sensitive ports (MySQL, Postgres, Redis, Docker, panels)
func BuildDiscoveryScript() string {
	return `[ -n "${ZSH_VERSION:-}" ] && emulate -L sh 2>/dev/null || true
export LC_ALL=C LANG=C PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
SNS_TO() {
  _t="$1"; shift
  if command -v timeout >/dev/null 2>&1; then
    timeout "$_t" "$@" 2>/dev/null
  else
    "$@" 2>/dev/null
  fi
}
echo "===NEWAPI_DISC_START==="
if command -v docker >/dev/null 2>&1; then
  echo "DOCKER_BIN=1"
  DK_LIST=$(SNS_TO 4 docker ps -a --format '{{.ID}}|{{.Names}}|{{.Image}}|{{.State}}|{{.Status}}|{{.Ports}}')
  if [ -n "$DK_LIST" ]; then
    printf "%s\n" "$DK_LIST" | head -n 120 | while IFS= read -r line; do
      [ -z "$line" ] && continue
      printf "CTR=%s\n" "$line"
    done
    # Inspect env KEY names only (never secret values) for up to 25 running containers
    printf "%s\n" "$DK_LIST" | awk -F'|' '$4 == "running" {print $1 "|" $2 "|" $3 "|" $6}' | head -n 25 | while IFS='|' read -r cid cname cimg cports; do
      ENV_KEYS=$(SNS_TO 2 docker inspect --format '{{range .Config.Env}}{{println .}}{{end}}' "$cid" | awk -F= '{print $1}' | grep -E '^(SQL_DSN|SESSION_SECRET|REDIS_CONN_STRING|CRYPTO_SECRET|MEMORY_CACHE_ENABLED|SYNC_FREQUENCY|BATCH_UPDATE_ENABLED|CHANNEL_TEST_FREQUENCY|GLOBAL_API_RATE_LIMIT|NEW_API)' | tr '\n' ',' | sed 's/,$//')
      if [ -n "$ENV_KEYS" ]; then
        printf "CTR_ENV=%s|%s|%s\n" "$cname" "$cid" "$ENV_KEYS"
      fi
      # Extract first mapped TCP port for lightweight local /api/status check when candidate looks plausible
      HPORT=$(printf "%s" "$cports" | sed -n 's/.*:\([0-9][0-9]*\)->3000\/tcp.*/\1/p' | head -n 1)
      if [ -z "$HPORT" ] && printf "%s %s %s" "$cname" "$cimg" "$ENV_KEYS" | grep -Eiq 'new[-_]?api|calciumion|SQL_DSN.*SESSION_SECRET|SESSION_SECRET.*SQL_DSN|REDIS_CONN_STRING'; then
        HPORT=$(printf "%s" "$cports" | sed -n 's/.*:\([0-9][0-9]*\)->[0-9][0-9]*\/tcp.*/\1/p' | head -n 1)
      fi
      if [ -n "$HPORT" ] && command -v curl >/dev/null 2>&1; then
        API_META=$(SNS_TO 3 curl -skS --noproxy '*' --max-time 2 "http://127.0.0.1:${HPORT}/api/status" | awk '
          {
            if (bytes < 524288) {
              bytes += length($0) + 1
              if ($0 ~ /"success"[ \t]*:[ \t]*true/) ok = 1
              if ($0 ~ /"(system_name|quota_per_unit|turnstile_check|github_oauth|email_verification|new-api|server_address|version)"/) hits++
              if (ver == "" && match($0, /"version"[ \t]*:[ \t]*"[^"]*"/)) {
                v = substr($0, RSTART, RLENGTH); sub(/^"version"[ \t]*:[ \t]*"/, "", v); sub(/"$/, "", v); ver = v
              }
              if (sys == "" && match($0, /"system_name"[ \t]*:[ \t]*"[^"]*"/)) {
                v = substr($0, RSTART, RLENGTH); sub(/^"system_name"[ \t]*:[ \t]*"/, "", v); sub(/"$/, "", v); sys = v
              }
              if (srv == "" && match($0, /"server_address"[ \t]*:[ \t]*"[^"]*"/)) {
                v = substr($0, RSTART, RLENGTH); sub(/^"server_address"[ \t]*:[ \t]*"/, "", v); sub(/"$/, "", v); srv = v
              }
            }
          }
          END {
            if (ok == 1 && hits >= 2) {
              printf "{\"success\":true,\"data\":{\"version\":\"%s\",\"system_name\":\"%s\",\"server_address\":\"%s\"}}", ver, sys, srv
            }
          }
        ')
        if [ -n "$API_META" ]; then
          printf "API_STATUS=%s|%s|%s\n" "$cname" "$HPORT" "$API_META"
        fi
      fi
    done
  fi
fi

echo "===NEWAPI_DISC_PORTS==="
if command -v ss >/dev/null 2>&1; then
  SNS_TO 2 ss -tulnH | awk '{print $5}' | sed -n 's/.*:\([0-9][0-9]*\)$/\1/p' | sort -un | grep -E '^(3000|3306|5432|6379|27017|2375|2376|8888|9000|9999|10086)$' | while read -r p; do
    printf "LISTEN_PORT=%s\n" "$p"
  done
fi

echo "===NEWAPI_DISC_PROXY==="
# Read-only bounded reverse proxy config scan (Nginx / OpenResty / 1Panel / BaoTa / Caddy), strictly isolated per server{} block
for dir in /etc/nginx/sites-enabled /etc/nginx/conf.d /etc/nginx/vhost /www/server/panel/vhost/nginx /www/server/panel/vhost/openresty /opt/1panel/apps/openresty/openresty/conf/conf.d /usr/local/openresty/nginx/conf/vhost /etc/openresty/conf.d; do
  [ -d "$dir" ] || continue
  for f in "$dir"/*; do
    [ -f "$f" ] && [ -r "$f" ] || continue
    case "$f" in *.bak|*.disabled|*.off|*.old|*~) continue ;; esac
    BASE_NAME=$(basename "$f" .conf)
    EXTRA_PROXY=""
    for pdir in \
      "/www/server/panel/vhost/nginx/proxy/${BASE_NAME}" \
      "/www/server/panel/vhost/openresty/proxy/${BASE_NAME}" \
      "/opt/1panel/apps/openresty/openresty/www/sites/${BASE_NAME}/proxy"; do
      if [ -d "$pdir" ]; then
        for pf in "$pdir"/*.conf; do
          [ -f "$pf" ] && [ -r "$pf" ] && EXTRA_PROXY="$EXTRA_PROXY $pf"
        done
      fi
    done
    for inc in $(awk '/^[[:space:]]*include[[:space:]]+.*proxy/ {p=$2; sub(/;.*/, "", p); print p}' "$f" 2>/dev/null | head -n 6); do
      for pf in $inc; do
        [ -f "$pf" ] && [ -r "$pf" ] && EXTRA_PROXY="$EXTRA_PROXY $pf"
      done
    done
    EXTRA_PP=""
    if [ -n "$EXTRA_PROXY" ]; then
      EXTRA_PP=$(awk '
        /^[[:space:]]*#/ { next }
        /proxy_pass[[:space:]]+http/ {
          p=$0; sub(/.*proxy_pass[[:space:]]+/, "", p); sub(/[[:space:];].*/, "", p);
          if (p != "" && index("," pp ",", "," p ",") == 0) pp = (pp == "" ? p : pp "," p);
        }
        END { print pp }
      ' $EXTRA_PROXY 2>/dev/null)
    fi
    awk -v fname="$f" -v epp="$EXTRA_PP" '
      function strip_q(s) {
        gsub(/\{[0-9]+(,[0-9]*)?\}/, "", s)
        return s
      }
      function count_ch(s, ch,    i, c) {
        c = 0
        for (i = 1; i <= length(s); i++) if (substr(s, i, 1) == ch) c++
        return c
      }
      /^[[:space:]]*#/ { next }
      {
        line = $0
        sub(/[[:space:]]+#.*$/, "", line)
        if (!in_srv && line ~ /^[[:space:]]*server[[:space:]]*\{/) {
          in_srv = 1; depth = 0; sname = ""; has_ssl = 0; alog = ""; pps = ""; saw_inc = 0; srv_cnt++
        }
        if (in_srv) {
          if (line ~ /server_name[[:space:]]+/) {
            s = line; sub(/.*server_name[[:space:]]+/, "", s); sub(/;.*/, "", s)
            gsub(/^[[:space:]]+|[[:space:]]+$/, "", s)
            if (s != "" && s != "_" && s != "localhost") sname = (sname == "" ? s : sname " " s)
          }
          if (line ~ /listen[[:space:]]+.*(443|ssl)/) has_ssl = 1
          if (line ~ /access_log[[:space:]]+\//) {
            a = line; sub(/.*access_log[[:space:]]+/, "", a); sub(/[[:space:];].*/, "", a)
            if (a != "" && a != "off" && alog == "") alog = a
          }
          if (line ~ /include[[:space:]]+.*proxy/) saw_inc = 1
          if (line ~ /proxy_pass[[:space:]]+http/) {
            p = line; sub(/.*proxy_pass[[:space:]]+/, "", p); sub(/[[:space:];].*/, "", p)
            if (p != "" && index("," pps ",", "," p ",") == 0) pps = (pps == "" ? p : pps "," p)
          }
          clean = strip_q(line)
          depth += count_ch(clean, "{") - count_ch(clean, "}")
          if (depth <= 0) {
            if (saw_inc && epp != "") {
              n = split(epp, earr, ",")
              for (i = 1; i <= n; i++) {
                if (earr[i] != "" && index("," pps ",", "," earr[i] ",") == 0) pps = (pps == "" ? earr[i] : pps "," earr[i])
              }
            }
            if (sname != "" && pps != "") {
              n = split(pps, parr, ",")
              for (i = 1; i <= n; i++) {
                if (parr[i] ~ /:(3000|[0-9]{4,5})([^0-9]|$)|new[-_]?api/i) {
                  printf "NGINX_SITE=%s|%s|%d|%s|%s\n", fname, sname, has_ssl, parr[i], alog
                }
              }
            }
            if (srv_cnt == 1) { s1_name = sname; s1_ssl = has_ssl; s1_alog = alog; s1_pps = pps }
            in_srv = 0
          }
        }
      }
      END {
        if (srv_cnt == 1 && s1_name != "" && s1_pps == "" && epp != "") {
          n = split(epp, earr, ",")
          for (i = 1; i <= n; i++) {
            if (earr[i] ~ /:(3000|[0-9]{4,5})([^0-9]|$)|new[-_]?api/i) {
              printf "NGINX_SITE=%s|%s|%d|%s|%s\n", fname, s1_name, s1_ssl, earr[i], s1_alog
            }
          }
        }
      }
    ' "$f" 2>/dev/null | head -n 12
  done | head -n 80
done

for cf in /etc/caddy/Caddyfile /etc/caddy/conf.d/*.caddy; do
  [ -f "$cf" ] || continue
  awk -v fname="$cf" '
    /^[[:space:]]*#/ { next }
    /^(https?:\/\/)?[a-zA-Z0-9._-]+\.[a-zA-Z]{2,}([[:space:],]+[^\{]*)?[[:space:]]*\{/ {
      cur=$1; sub(/\{.*/, "", cur); sub(/,.*/, "", cur); sub(/^https?:\/\//, "", cur);
    }
    /reverse_proxy/ {
      line=$0; gsub(/^[[:space:]]+/, "", line);
      if (cur != "" && line ~ /:(3000|[0-9]{4,5})([^0-9]|$)|new[-_]?api/i) {
        printf "CADDY_SITE=%s|%s|%s\n", fname, cur, line;
      }
    }
  ' "$cf" 2>/dev/null | head -n 20
done
echo "===NEWAPI_DISC_END==="
`
}

type rawDiscoveredContainer struct {
	id      string
	name    string
	image   string
	state   string
	status  string
	ports   string
	envKeys []string
	apiPort int
	apiBody string
}

type rawProxyRoute struct {
	proxyType string
	domain    string
	hasSSL    bool
	upstream  string
	accessLog string
}

// ParseDiscoveryOutput converts raw SSH discovery output into structured unmonitored NewAPI candidates.
func ParseDiscoveryOutput(srv vault.ServerConfig, raw string, now time.Time) []vault.NewAPIDiscoveredCandidate {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	var containers []*rawDiscoveredContainer
	byName := make(map[string]*rawDiscoveredContainer)
	var routes []rawProxyRoute
	var listenPorts []int

	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(line, "CTR="):
			parts := strings.SplitN(strings.TrimPrefix(line, "CTR="), "|", 6)
			if len(parts) < 5 {
				continue
			}
			c := &rawDiscoveredContainer{
				id:     strings.TrimSpace(parts[0]),
				name:   strings.TrimSpace(parts[1]),
				image:  strings.TrimSpace(parts[2]),
				state:  strings.ToLower(strings.TrimSpace(parts[3])),
				status: strings.TrimSpace(parts[4]),
			}
			if len(parts) >= 6 {
				c.ports = strings.TrimSpace(parts[5])
			}
			containers = append(containers, c)
			byName[c.name] = c

		case strings.HasPrefix(line, "CTR_ENV="):
			parts := strings.SplitN(strings.TrimPrefix(line, "CTR_ENV="), "|", 3)
			if len(parts) == 3 {
				if c, ok := byName[strings.TrimSpace(parts[0])]; ok {
					for _, k := range strings.Split(parts[2], ",") {
						if k = strings.TrimSpace(k); k != "" {
							c.envKeys = append(c.envKeys, k)
						}
					}
				}
			}

		case strings.HasPrefix(line, "API_STATUS="):
			parts := strings.SplitN(strings.TrimPrefix(line, "API_STATUS="), "|", 3)
			if len(parts) == 3 {
				if c, ok := byName[strings.TrimSpace(parts[0])]; ok {
					c.apiPort, _ = strconv.Atoi(strings.TrimSpace(parts[1]))
					c.apiBody = strings.TrimSpace(parts[2])
				}
			}

		case strings.HasPrefix(line, "LISTEN_PORT="):
			if p, err := strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(line, "LISTEN_PORT="))); err == nil && p > 0 {
				if !slices.Contains(listenPorts, p) {
					listenPorts = append(listenPorts, p)
				}
			}

		case strings.HasPrefix(line, "NGINX_SITE="):
			parts := strings.SplitN(strings.TrimPrefix(line, "NGINX_SITE="), "|", 5)
			if len(parts) >= 4 {
				cfgFile := strings.ToLower(parts[0])
				pType := "nginx"
				if strings.Contains(cfgFile, "1panel") {
					pType = "1panel"
				} else if strings.Contains(cfgFile, "/www/server/") {
					pType = "bt"
				}
				domains := strings.Fields(parts[1])
				domain := ""
				for _, d := range domains {
					if d != "_" && !strings.HasPrefix(d, "~") && strings.Contains(d, ".") {
						domain = strings.TrimPrefix(d, "*.")
						break
					}
				}
				al := ""
				if len(parts) >= 5 {
					al = strings.TrimSpace(parts[4])
				}
				routes = append(routes, rawProxyRoute{
					proxyType: pType,
					domain:    domain,
					hasSSL:    strings.TrimSpace(parts[2]) == "1",
					upstream:  strings.TrimSpace(parts[3]),
					accessLog: al,
				})
			}

		case strings.HasPrefix(line, "CADDY_SITE="):
			parts := strings.SplitN(strings.TrimPrefix(line, "CADDY_SITE="), "|", 3)
			if len(parts) == 3 {
				routes = append(routes, rawProxyRoute{
					proxyType: "caddy",
					domain:    strings.TrimSpace(parts[1]),
					hasSSL:    true,
					upstream:  strings.TrimSpace(parts[2]),
				})
			}
		}
	}

	var out []vault.NewAPIDiscoveredCandidate
	for _, c := range containers {
		reasons := matchContainerNameOrImage(c.name, c.image)
		confidence := "medium"
		if len(reasons) > 0 {
			confidence = "high"
		}

		// Env key signature check for renamed / self-built images
		hasSQL := slices.Contains(c.envKeys, "SQL_DSN")
		hasSess := slices.Contains(c.envKeys, "SESSION_SECRET")
		hasRedis := slices.Contains(c.envKeys, "REDIS_CONN_STRING")
		hasNewAPIEnv := false
		for _, k := range c.envKeys {
			if strings.HasPrefix(k, "NEW_API") || k == "CRYPTO_SECRET" || k == "GLOBAL_API_RATE_LIMIT" || k == "BATCH_UPDATE_ENABLED" {
				hasNewAPIEnv = true
				break
			}
		}
		if (hasSQL && hasSess) || (hasSess && hasRedis) || hasNewAPIEnv {
			reasons = append(reasons, "容器环境变量特征匹配 NewAPI")
		}

		// Local /api/status signature verification
		apiVer := ""
		sysName := ""
		srvAddr := ""
		if c.apiBody != "" && looksLikeNewAPIStatusBody(c.apiBody) {
			reasons = append(reasons, fmt.Sprintf("本地 :%d/api/status 响应符合 NewAPI 业务特征", c.apiPort))
			confidence = "high"
			apiVer = extractJSONStringField(c.apiBody, "version")
			sysName = extractJSONStringField(c.apiBody, "system_name")
			srvAddr = extractJSONStringField(c.apiBody, "server_address")
		}

		if len(reasons) == 0 {
			continue
		}

		detectedPort := c.apiPort
		if detectedPort <= 0 {
			detectedPort = ExtractMappedHostPort(c.ports)
		}
		if detectedPort <= 0 {
			detectedPort = 3000
		}
		loopbackURL := fmt.Sprintf("http://127.0.0.1:%d/api/status", detectedPort)

		// Match reverse proxy config by exact port boundary or exact container hostname (never substring ":3000" matching ":30001")
		siteURL := ""
		proxyType := "auto"
		logPath := ""
		for _, rt := range routes {
			if routeMatchesUpstreamPortOrName(rt.upstream, detectedPort, c.name) {
				proxyType = rt.proxyType
				if rt.domain != "" && siteURL == "" {
					scheme := "http"
					if rt.hasSSL {
						scheme = "https"
					}
					if u, err := url.Parse(scheme + "://" + rt.domain); err == nil && u.Host != "" {
						siteURL = u.String()
					}
				}
				if rt.accessLog != "" && logPath == "" {
					logPath = rt.accessLog
				}
			}
		}
		if siteURL == "" && IsPublicExternalSiteURL(srvAddr) {
			siteURL = strings.TrimRight(strings.TrimSpace(srvAddr), "/")
		}

		sensPorts := ensurePortIncluded(listenPorts, detectedPort)
		if len(sensPorts) <= 1 {
			sensPorts = ensureDefaultSensitivePorts(sensPorts)
		}

		out = append(out, vault.NewAPIDiscoveredCandidate{
			Key:                 vault.NewAPIDiscoveryKey(srv.ID, c.name),
			ServerID:            srv.ID,
			ServerName:          srv.Name,
			ServerHost:          srv.Host,
			ContainerID:         c.id,
			ContainerName:       c.name,
			ContainerImage:      c.image,
			ContainerState:      c.state,
			ContainerStatus:     c.status,
			DetectedPort:        detectedPort,
			InferredSiteURL:     siteURL,
			InferredLoopbackURL: loopbackURL,
			InferredProxy:       proxyType,
			InferredLogPath:     logPath,
			SensitivePorts:      sensPorts,
			Confidence:          confidence,
			MatchReasons:        reasons,
			APIStatusVersion:    apiVer,
			SystemName:          sysName,
			DiscoveredAt:        now,
		})
	}
	return out
}

func routeMatchesUpstreamPortOrName(upstream string, port int, containerName string) bool {
	lowCtr := strings.ToLower(strings.TrimSpace(containerName))
	for _, tok := range strings.Fields(upstream) {
		tok = strings.TrimRight(strings.TrimSpace(tok), ";")
		if tok == "" || strings.EqualFold(tok, "reverse_proxy") || strings.HasPrefix(tok, "-") || strings.HasPrefix(tok, "@") {
			continue
		}
		cand := tok
		if strings.HasPrefix(cand, ":") {
			cand = "http://127.0.0.1" + cand
		} else if !strings.Contains(cand, "://") {
			cand = "http://" + cand
		}
		if u, err := url.Parse(cand); err == nil && u.Host != "" {
			h := strings.ToLower(strings.TrimSpace(u.Hostname()))
			if lowCtr != "" && h == lowCtr {
				return true
			}
			if port > 0 && u.Port() != "" {
				if p, pErr := strconv.Atoi(u.Port()); pErr == nil && p == port {
					return true
				}
			}
		}
	}
	return false
}

// ExtractMappedHostPort parses a Docker `{{.Ports}}` string (e.g. "127.0.0.1:13000->3000/tcp, 0.0.0.0:3001->3000/tcp")
// and returns the mapped host TCP port, preferring bindings targeting container port 3000.
func ExtractMappedHostPort(portsRaw string) int {
	// Prefer binding mapping to internal container port 3000
	for _, m := range hostPortBindingRe.FindAllStringSubmatch(portsRaw, -1) {
		if len(m) == 3 && m[2] == "3000" {
			if hp, err := strconv.Atoi(m[1]); err == nil && hp > 0 {
				return hp
			}
		}
	}
	if m := hostPortBindingRe.FindStringSubmatch(portsRaw); len(m) == 3 {
		if hp, err := strconv.Atoi(m[1]); err == nil && hp > 0 {
			return hp
		}
	}
	if m := simplePortBindRe.FindStringSubmatch(portsRaw); len(m) == 3 {
		if hp, err := strconv.Atoi(m[1]); err == nil && hp > 0 {
			return hp
		}
	}
	return 0
}

// IsPublicExternalSiteURL reports whether raw is a valid http(s) URL pointing to a non-localhost,
// non-private external domain or public IP (suitable for auto-filling NewAPI SiteURL from server_address).
func IsPublicExternalSiteURL(raw string) bool {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return false
	}
	u, err := url.Parse(trimmed)
	if err != nil || u == nil || (u.Scheme != "http" && u.Scheme != "https") {
		return false
	}
	host := strings.ToLower(strings.TrimSpace(u.Hostname()))
	if host == "" || host == "localhost" || strings.HasSuffix(host, ".local") || strings.HasSuffix(host, ".localhost") {
		return false
	}
	if addr, pErr := netip.ParseAddr(host); pErr == nil {
		addr = addr.Unmap()
		if addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() || addr.IsUnspecified() {
			return false
		}
		if cgnat, cErr := netip.ParsePrefix("100.64.0.0/10"); cErr == nil && cgnat.Contains(addr) {
			return false
		}
		return true
	}
	return strings.Contains(host, ".")
}

func looksLikeNewAPIStatusBody(body string) bool {
	if !strings.Contains(body, `"success"`) || !strings.Contains(body, `true`) {
		return false
	}
	markers := []string{
		`"system_name"`, `"quota_per_unit"`, `"turnstile_check"`,
		`"github_oauth"`, `"email_verification"`, `"new-api"`, `"server_address"`, `"version"`,
	}
	hits := 0
	for _, m := range markers {
		if strings.Contains(body, m) {
			hits++
		}
	}
	return hits >= 2
}

func extractJSONStringField(body, field string) string {
	re := regexp.MustCompile(`"` + regexp.QuoteMeta(field) + `"\s*:\s*"([^"]{1,120})"`)
	if m := re.FindStringSubmatch(body); len(m) == 2 {
		return strings.TrimSpace(m[1])
	}
	return ""
}

func sanitizeShellIdent(raw string) string {
	s := strings.TrimSpace(raw)
	s = safeWordStripRe.ReplaceAllString(s, "")
	if len(s) > 160 {
		s = s[:160]
	}
	return s
}

func sanitizeLogPath(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" || !strings.HasPrefix(s, "/") || strings.Contains(s, "..") {
		return ""
	}
	for _, r := range s {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') ||
			r == '/' || r == '.' || r == '-' || r == '_' || r == '@') {
			return ""
		}
	}
	return s
}
