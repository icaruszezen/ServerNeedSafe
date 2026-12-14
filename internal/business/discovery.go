package business

import (
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/icaruszezen/ServerNeedSafe/internal/newapi"
	"github.com/icaruszezen/ServerNeedSafe/internal/vault"
)

// DiscoverPassiveFromMonitorSnapshots scans existing host monitoring snapshots with zero SSH cost
// to surface NewAPI containers, databases/internal services, panels, and tunnel servers.
func DiscoverPassiveFromMonitorSnapshots(
	servers []vault.ServerView,
	snapshots map[string]*vault.ServerMonitorSnapshot,
	now time.Time,
) []vault.BusinessDiscoveredCandidate {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	srvByID := make(map[string]vault.ServerView, len(servers))
	legacySrvs := make([]vault.ServerConfig, 0, len(servers))
	for _, s := range servers {
		srvByID[s.ID] = s
		legacySrvs = append(legacySrvs, vault.ServerConfig{
			ID:   s.ID,
			Name: s.Name,
			Host: s.Host,
			Port: s.Port,
		})
	}

	var out []vault.BusinessDiscoveredCandidate
	seen := make(map[string]bool)
	add := func(c vault.BusinessDiscoveredCandidate) {
		lk := strings.ToLower(c.Key)
		if lk == "" || seen[lk] {
			return
		}
		seen[lk] = true
		out = append(out, c)
	}

	// 1. Reuse existing passive NewAPI discovery cleanly
	for _, nc := range newapi.DiscoverFromMonitorSnapshots(legacySrvs, snapshots, now) {
		loopURL := nc.InferredLoopbackURL
		if loopURL == "" && nc.DetectedPort > 0 {
			loopURL = fmt.Sprintf("http://127.0.0.1:%d/api/status", nc.DetectedPort)
		}
		add(vault.BusinessDiscoveredCandidate{
			Key:                 vault.BusinessDiscoveryKey(nc.ServerID, vault.BusinessKindNewAPI, nc.ContainerName),
			Kind:                vault.BusinessKindNewAPI,
			SuggestedGroup:      vault.SensitivityCore,
			Name:                fmt.Sprintf("%s · %s", nc.ServerName, nc.ContainerName),
			ServerID:            nc.ServerID,
			ServerName:          nc.ServerName,
			ServerHost:          nc.ServerHost,
			ContainerID:         nc.ContainerID,
			ContainerName:       nc.ContainerName,
			ContainerImage:      nc.ContainerImage,
			ContainerState:      nc.ContainerState,
			ContainerStatus:     nc.ContainerStatus,
			DetectedPort:        nc.DetectedPort,
			InferredLoopbackURL: loopURL,
			SensitivePorts:      nc.SensitivePorts,
			Confidence:          nc.Confidence,
			MatchReasons:        nc.MatchReasons,
			APIStatusVersion:    nc.APIStatusVersion,
			SystemName:          nc.SystemName,
			DiscoveredAt:        now,
		})
	}

	// 2. Discover CMS / Admin Panels / Databases / Tunnels from snapshots
	for sid, snap := range snapshots {
		if snap == nil || !snap.Reachable {
			continue
		}
		srv, ok := srvByID[sid]
		if !ok {
			continue
		}

		// Containers -> CMS (WordPress/Halo/Typecho) & Private Admin (Portainer/Gitea/Grafana)
		for _, ctr := range snap.Docker.Containers {
			lowImg := strings.ToLower(ctr.Image)
			lowName := strings.ToLower(ctr.Name)
			switch {
			case strings.Contains(lowImg, "wordpress") || strings.Contains(lowImg, "halo") || strings.Contains(lowImg, "typecho") || strings.Contains(lowImg, "ghost"):
				add(vault.BusinessDiscoveredCandidate{
					Key:             vault.BusinessDiscoveryKey(srv.ID, vault.BusinessKindCMSEdge, ctr.Name),
					Kind:            vault.BusinessKindCMSEdge,
					SuggestedGroup:  vault.SensitivityEdge,
					Name:            fmt.Sprintf("%s · %s", srv.Name, ctr.Name),
					ServerID:        srv.ID,
					ServerName:      srv.Name,
					ServerHost:      srv.Host,
					ContainerID:     ctr.ID,
					ContainerName:   ctr.Name,
					ContainerImage:  ctr.Image,
					ContainerState:  ctr.State,
					ContainerStatus: ctr.Status,
					Confidence:      "high",
					MatchReasons:    []string{"Docker 容器匹配 CMS/内容站点 (" + ctr.Image + ")"},
					DiscoveredAt:    now,
				})
			case strings.Contains(lowImg, "portainer") || strings.Contains(lowImg, "1panel") || strings.Contains(lowImg, "adminer") || strings.Contains(lowImg, "phpmyadmin") || strings.Contains(lowImg, "grafana"):
				add(vault.BusinessDiscoveredCandidate{
					Key:             vault.BusinessDiscoveryKey(srv.ID, vault.BusinessKindPrivateAdmin, ctr.Name),
					Kind:            vault.BusinessKindPrivateAdmin,
					SuggestedGroup:  vault.SensitivityPrivateAdmin,
					Name:            fmt.Sprintf("%s · %s", srv.Name, ctr.Name),
					ServerID:        srv.ID,
					ServerName:      srv.Name,
					ServerHost:      srv.Host,
					ContainerID:     ctr.ID,
					ContainerName:   ctr.Name,
					ContainerImage:  ctr.Image,
					ContainerState:  ctr.State,
					ContainerStatus: ctr.Status,
					Confidence:      "high",
					MatchReasons:    []string{"Docker 容器匹配私有管理面/运维后台 (" + ctr.Image + ")"},
					DiscoveredAt:    now,
				})
			case strings.Contains(lowName, "frps") || strings.Contains(lowImg, "frps") || strings.Contains(lowImg, "frp"):
				add(vault.BusinessDiscoveredCandidate{
					Key:             vault.BusinessDiscoveryKey(srv.ID, vault.BusinessKindTunnelMesh, ctr.Name),
					Kind:            vault.BusinessKindTunnelMesh,
					SuggestedGroup:  vault.SensitivityTunnel,
					Name:            fmt.Sprintf("%s · FRP 穿透 (%s)", srv.Name, ctr.Name),
					ServerID:        srv.ID,
					ServerName:      srv.Name,
					ServerHost:      srv.Host,
					ContainerID:     ctr.ID,
					ContainerName:   ctr.Name,
					ContainerImage:  ctr.Image,
					ContainerState:  ctr.State,
					ContainerStatus: ctr.Status,
					TunnelTech:      "frp",
					DetectedPort:    7000,
					Confidence:      "high",
					MatchReasons:    []string{"Docker 容器匹配 FRP 内网穿透 (" + ctr.Image + ")"},
					DiscoveredAt:    now,
				})
			}
		}

		// Listening ports -> FRP, Panels, Publicly exposed Databases
		for _, lp := range snap.ListeningPorts {
			lowProc := strings.ToLower(lp.Process)
			switch {
			case strings.Contains(lowProc, "frps"):
				add(vault.BusinessDiscoveredCandidate{
					Key:            vault.BusinessDiscoveryKey(srv.ID, vault.BusinessKindTunnelMesh, "frps"),
					Kind:           vault.BusinessKindTunnelMesh,
					SuggestedGroup: vault.SensitivityTunnel,
					Name:           fmt.Sprintf("%s · FRP 服务端 (:%d)", srv.Name, lp.Port),
					ServerID:       srv.ID,
					ServerName:     srv.Name,
					ServerHost:     srv.Host,
					ServiceName:    "frps",
					TunnelTech:     "frp",
					DetectedPort:   lp.Port,
					Confidence:     "high",
					MatchReasons:   []string{fmt.Sprintf("进程 %s 监听 :%d", lp.Process, lp.Port)},
					DiscoveredAt:   now,
				})
			case lp.Port == 8888 || lp.Port == 9999:
				label := "宝塔面板"
				if lp.Port == 9999 {
					label = "1Panel 管理面板"
				}
				add(vault.BusinessDiscoveredCandidate{
					Key:            vault.BusinessDiscoveryKey(srv.ID, vault.BusinessKindPrivateAdmin, fmt.Sprintf("panel-%d", lp.Port)),
					Kind:           vault.BusinessKindPrivateAdmin,
					SuggestedGroup: vault.SensitivityPrivateAdmin,
					Name:           fmt.Sprintf("%s · %s (:%d)", srv.Name, label, lp.Port),
					ServerID:       srv.ID,
					ServerName:     srv.Name,
					ServerHost:     srv.Host,
					DetectedPort:   lp.Port,
					SensitivePorts: []int{lp.Port},
					Confidence:     "medium",
					MatchReasons:   []string{fmt.Sprintf("检测到运维面板监听端口 :%d (%s)", lp.Port, lp.BindAddr)},
					DiscoveredAt:   now,
				})
			case lp.PublicExposed && (lp.Port == 3306 || lp.Port == 5432 || lp.Port == 6379 || lp.Port == 27017 || lp.Port == 2375):
				info := highRiskInternalPorts[lp.Port]
				add(vault.BusinessDiscoveredCandidate{
					Key:            vault.BusinessDiscoveryKey(srv.ID, vault.BusinessKindDataInternal, fmt.Sprintf("db-%d", lp.Port)),
					Kind:           vault.BusinessKindDataInternal,
					SuggestedGroup: vault.SensitivityInternal,
					Name:           fmt.Sprintf("%s · %s (:%d)", srv.Name, info.label, lp.Port),
					ServerID:       srv.ID,
					ServerName:     srv.Name,
					ServerHost:     srv.Host,
					DetectedPort:   lp.Port,
					SensitivePorts: []int{lp.Port},
					Confidence:     "high",
					MatchReasons:   []string{fmt.Sprintf("高敏内部服务 %s 绑定 %s:%d 对外监听", info.label, lp.BindAddr, lp.Port)},
					DiscoveredAt:   now,
				})
			}
		}
	}

	return out
}

// BuildFullStackDiscoveryScript constructs a strictly read-only low-priority POSIX script to discover
// NewAPI containers, Nginx/Baota/1Panel/Caddy vhosts & domains, WordPress/CMS roots, FRP, and Tailscale.
func BuildFullStackDiscoveryScript() string {
	return `[ -n "${ZSH_VERSION:-}" ] && emulate -L sh 2>/dev/null || true
export LC_ALL=C LANG=C PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
SNS_OS=$(uname -s 2>/dev/null || echo Linux)
SNS_TO_MODE=0
if [ "$SNS_OS" != "Darwin" ] && command -v timeout >/dev/null 2>&1; then
  if timeout -k 1 2 true >/dev/null 2>&1; then SNS_TO_MODE=1
  elif timeout 2 true >/dev/null 2>&1; then SNS_TO_MODE=2
  fi
fi
sns_to() {
  _t="$1"; shift
  if [ "$SNS_TO_MODE" = "1" ]; then timeout -k 1 "$_t" "$@" 2>/dev/null
  elif [ "$SNS_TO_MODE" = "2" ]; then timeout "$_t" "$@" 2>/dev/null
  else "$@" 2>/dev/null
  fi
}
echo "===BIZ_DISC_START==="
if command -v docker >/dev/null 2>&1; then
  DK_LIST=$(sns_to 4 docker ps -a --format '{{.ID}}|{{.Names}}|{{.Image}}|{{.State}}|{{.Status}}|{{.Ports}}' | head -n 60)
  if [ -n "$DK_LIST" ]; then
    printf "%s\n" "$DK_LIST" | while IFS= read -r line; do
      [ -z "$line" ] && continue
      printf "CTR=%s\n" "$line"
    done
    # Inspect running NewAPI/port-3000 candidate containers for exact IP, PORT env, and live /api/status metadata
    printf "%s\n" "$DK_LIST" | awk -F'|' '$4 == "running" {print $1 "|" $2 "|" $3 "|" $6}' | head -n 25 | while IFS='|' read -r cid cname cimg cports; do
      IS_NA=0
      if printf "%s %s" "$cname" "$cimg" | grep -Eiq 'new[-_]?api|calciumion'; then
        IS_NA=1
      elif printf "%s" "$cports" | grep -q -- '->3000/tcp'; then
        IS_NA=1
      fi
      [ "$IS_NA" = "1" ] || continue
      CIP=$(sns_to 2 docker inspect --format '{{range .NetworkSettings.Networks}}{{if .IPAddress}}{{.IPAddress}}{{println}}{{end}}{{end}}' "$cid" | head -n 1)
      [ -n "$CIP" ] && printf "CTR_IP=%s|%s\n" "$cname" "$CIP"
      EPORT=$(sns_to 2 docker inspect --format '{{range .Config.Env}}{{println .}}{{end}}' "$cid" | awk -F= '$1 == "PORT" && $2 ~ /^[0-9]+$/ {print $2; exit}')
      [ -n "$EPORT" ] && printf "CTR_ENV_PORT=%s|%s\n" "$cname" "$EPORT"
      HPORT=$(printf "%s" "$cports" | sed -n 's/.*:\([0-9][0-9]*\)->3000\/tcp.*/\1/p' | head -n 1)
      if [ -z "$HPORT" ]; then
        HPORT=$(printf "%s" "$cports" | sed -n 's/.*:\([0-9][0-9]*\)->[0-9][0-9]*\/tcp.*/\1/p' | head -n 1)
      fi
      if [ -z "$HPORT" ] && [ -n "$EPORT" ]; then
        HPORT="$EPORT"
      fi
      if command -v curl >/dev/null 2>&1; then
        PROBE_CANDS=""
        [ -n "$HPORT" ] && PROBE_CANDS="http://127.0.0.1:${HPORT}/api/status"
        if [ -n "$CIP" ]; then
          _cp="${EPORT:-3000}"
          if [ -n "$PROBE_CANDS" ]; then
            PROBE_CANDS="${PROBE_CANDS} http://${CIP}:${_cp}/api/status"
          else
            PROBE_CANDS="http://${CIP}:${_cp}/api/status"
          fi
        fi
        for _pu in $PROBE_CANDS; do
          API_ROW=$(sns_to 3 curl -skS --noproxy '*' --max-time 2 "$_pu" | awk -v cn="$cname" -v lu="$_pu" '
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
                printf "CTR_API=%s|%s|%s|%s|%s\n", cn, lu, ver, sys, srv
              }
            }
          ')
          if [ -n "$API_ROW" ]; then
            printf "%s\n" "$API_ROW"
            break
          fi
        done
      fi
    done
  fi
fi

# Nginx / Baota / 1Panel vhosts (prefer expanded nginx -T so includes & upstreams resolve cleanly, then supplement with file scan)
NGT_DONE=0
if command -v nginx >/dev/null 2>&1; then
  NGT=$(sns_to 4 nginx -T)
  if [ -n "$NGT" ]; then
    NGT_DONE=1
    printf "%s\n" "$NGT" | awk '
      function count_ch(s, ch,    i, c) {
        c = 0
        for (i = 1; i <= length(s); i++) if (substr(s, i, 1) == ch) c++
        return c
      }
      /^# configuration file / {
        cf = $0; sub(/^# configuration file /, "", cf); sub(/:[ \t]*$/, "", cf)
        next
      }
      /^[ \t]*#/ { next }
      {
        line = $0
        sub(/[ \t]#.*$/, "", line)
        if (!in_up && match(line, /^[ \t]*upstream[ \t]+[A-Za-z0-9._-]+[ \t]*\{/)) {
          up_name = line
          sub(/^[ \t]*upstream[ \t]+/, "", up_name)
          sub(/[ \t]*\{.*$/, "", up_name)
          in_up = 1; up_depth = count_ch(line, "{") - count_ch(line, "}"); up_srvs = ""
          if (up_depth <= 0) in_up = 0
          next
        }
        if (in_up) {
          if (line ~ /^[ \t]*server[ \t]+/) {
            sv = line; sub(/^[ \t]*server[ \t]+/, "", sv); sub(/[; \t].*$/, "", sv)
            if (sv != "") up_srvs = (up_srvs == "" ? sv : up_srvs "," sv)
          }
          up_depth += count_ch(line, "{") - count_ch(line, "}")
          if (up_depth <= 0) {
            if (up_name != "" && up_srvs != "") printf "UPSTREAM=%s|%s\n", up_name, up_srvs
            in_up = 0; up_name = ""; up_srvs = ""
          }
          next
        }
        if (!in_srv && line ~ /^[ \t]*server[ \t]*\{/) {
          in_srv = 1; srv_depth = 0; srv_file = cf
          sn = ""; ssl = 0; pp = ""; rt = ""; al = ""
        }
        if (in_srv) {
          if (line ~ /server_name[ \t]+/) {
            s = line; sub(/.*server_name[ \t]+/, "", s); sub(/;.*/, "", s)
            gsub(/[ \t]+/, " ", s)
            if (s != "" && s != "_" && s != "localhost") sn = sn " " s
          }
          if (line ~ /listen[ \t]+.*(443|ssl)/) ssl = 1
          if (line ~ /proxy_pass[ \t]+/) {
            p = line; sub(/.*proxy_pass[ \t]+/, "", p); sub(/;.*/, "", p)
            gsub(/^[ \t]+|[ \t]+$/, "", p)
            if (p != "" && index("," pp ",", "," p ",") == 0) pp = (pp == "" ? p : pp "," p)
          }
          if (line ~ /^[ \t]*root[ \t]+/) {
            r = line; sub(/.*root[ \t]+/, "", r); sub(/;.*/, "", r)
            gsub(/^[ \t]+|[ \t]+$/, "", r)
            if (rt == "") rt = r
          }
          if (line ~ /access_log[ \t]+\//) {
            a = line; sub(/.*access_log[ \t]+/, "", a); sub(/[ \t;].*/, "", a)
            if (al == "" && a != "off") al = a
          }
          srv_depth += count_ch(line, "{") - count_ch(line, "}")
          if (srv_depth <= 0) {
            gsub(/^[ \t]+|[ \t]+$/, "", sn)
            if (sn != "") printf "VHOST=%s|%s|%d|%s|%s|%s\n", srv_file, sn, ssl+0, pp, rt, al
            in_srv = 0
          }
        }
      }
    ' | head -n 80
  fi
fi

# Fallback file-based Nginx / Baota / 1Panel OpenResty scan (covers containerized 1Panel OpenResty & split proxy/*.conf includes)
for dir in /etc/nginx/conf.d /etc/nginx/sites-enabled /www/server/panel/vhost/nginx /opt/1panel/apps/openresty/openresty/conf/conf.d /usr/local/openresty/nginx/conf/vhost; do
  [ -d "$dir" ] || continue
  for f in "$dir"/*; do
    [ -f "$f" ] && [ -r "$f" ] || continue
    BASE_NAME=$(basename "$f" .conf)
    EXTRA_PROXY=""
    for pdir in \
      "/www/server/panel/vhost/nginx/proxy/${BASE_NAME}" \
      "/opt/1panel/apps/openresty/openresty/www/sites/${BASE_NAME}/proxy"; do
      if [ -d "$pdir" ]; then
        for pf in "$pdir"/*.conf; do
          [ -f "$pf" ] && [ -r "$pf" ] && EXTRA_PROXY="$EXTRA_PROXY $pf"
        done
      fi
    done
    # Also resolve explicit include lines pointing to proxy/*.conf
    for inc in $(awk '/^[ \t]*include[ \t]+.*proxy/ {p=$2; sub(/;.*/, "", p); print p}' "$f" 2>/dev/null | head -n 6); do
      for pf in $inc; do
        [ -f "$pf" ] && [ -r "$pf" ] && EXTRA_PROXY="$EXTRA_PROXY $pf"
      done
    done
    awk -v f="$f" '
      /^[ \t]*#/ { next }
      /server_name[ \t]+/ {
        s=$0; sub(/.*server_name[ \t]+/, "", s); sub(/;.*/, "", s);
        gsub(/[ \t]+/, " ", s);
        if (s != "" && s != "_" && s != "localhost") sn = sn " " s;
      }
      /listen[ \t]+.*(443|ssl)/ { ssl=1 }
      /proxy_pass[ \t]+/ {
        p=$0; sub(/.*proxy_pass[ \t]+/, "", p); sub(/;.*/, "", p);
        gsub(/^[ \t]+|[ \t]+$/, "", p);
        if (p != "" && index("," pp ",", "," p ",") == 0) pp = (pp == "" ? p : pp "," p);
      }
      /^[ \t]*root[ \t]+/ {
        r=$0; sub(/.*root[ \t]+/, "", r); sub(/;.*/, "", r);
        gsub(/^[ \t]+|[ \t]+$/, "", r);
        if (rt == "") rt = r;
      }
      /access_log[ \t]+\// {
        a=$0; sub(/.*access_log[ \t]+/, "", a); sub(/[ \t;].*/, "", a);
        if (al == "" && a != "off") al = a;
      }
      END {
        gsub(/^[ \t]+|[ \t]+$/, "", sn);
        if (sn != "") printf "VHOST=%s|%s|%d|%s|%s|%s\n", f, sn, ssl+0, pp, rt, al;
      }
    ' "$f" $EXTRA_PROXY 2>/dev/null
  done
done | head -n 60

# Caddyfile domains + reverse_proxy upstreams
for cf in /etc/caddy/Caddyfile /etc/caddy/conf.d/*.caddy; do
  [ -r "$cf" ] || continue
  awk -v fname="$cf" '
    function count_ch(s, ch,    i, c) {
      c = 0
      for (i = 1; i <= length(s); i++) if (substr(s, i, 1) == ch) c++
      return c
    }
    /^[ \t]*#/ { next }
    {
      line = $0; sub(/[ \t]#.*$/, "", line)
      if (!in_blk && line ~ /^[a-zA-Z0-9._:-]+\.[a-zA-Z]{2,}([ \t]*\{|$)/) {
        dom = $1; sub(/\{.*/, "", dom); sub(/^https?:\/\//, "", dom)
        in_blk = 1; depth = count_ch(line, "{") - count_ch(line, "}"); ups = ""
        if (depth <= 0 && line !~ /\{/) {
          printf "CADDY_SITE=%s|%s|\n", fname, dom
          in_blk = 0; dom = ""
        }
        next
      }
      if (in_blk) {
        if (line ~ /reverse_proxy[ \t]+/) {
          u = line; sub(/.*reverse_proxy[ \t]+/, "", u); sub(/\{.*/, "", u)
          gsub(/^[ \t]+|[ \t]+$/, "", u)
          if (u != "") ups = (ups == "" ? u : ups "," u)
        }
        depth += count_ch(line, "{") - count_ch(line, "}")
        if (depth <= 0) {
          if (dom != "") printf "CADDY_SITE=%s|%s|%s\n", fname, dom, ups
          in_blk = 0; dom = ""; ups = ""
        }
      }
    }
  ' "$cf" 2>/dev/null | head -n 30
done

# WordPress markers in common webroots
for wr in /var/www/* /www/wwwroot/*; do
  [ -d "$wr" ] || continue
  if [ -f "$wr/wp-config.php" ]; then
    printf "WP_ROOT=%s\n" "$wr"
  fi
done | head -n 20

# FRP & Tailscale
for p in /etc/frp/frps.toml /etc/frp/frps.ini /usr/local/frp/frps.toml /opt/frp/frps.toml; do
  [ -r "$p" ] && printf "FRP_SERVER=%s\n" "$p"
done
for p in /etc/frp/frpc.toml /etc/frp/frpc.ini /etc/config/frpc /usr/local/frp/frpc.toml; do
  [ -r "$p" ] && printf "FRP_CLIENT=%s\n" "$p"
done
if command -v tailscale >/dev/null 2>&1; then
  if sns_to 2 tailscale status >/dev/null 2>&1; then
    echo "TAILSCALE=1"
  fi
fi
echo "===BIZ_DISC_END==="
true
`
}

// ParseFullStackDiscoveryOutput converts BuildFullStackDiscoveryScript output into typed BusinessDiscoveredCandidates.
func ParseFullStackDiscoveryOutput(srv vault.ServerView, stdout string, now time.Time) []vault.BusinessDiscoveredCandidate {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if !strings.Contains(stdout, "===BIZ_DISC_END===") {
		return nil
	}

	type rawCtr struct {
		cid    string
		cname  string
		image  string
		state  string
		status string
		ports  string
	}
	type rawAPIMeta struct {
		loopURL    string
		version    string
		systemName string
		serverAddr string
	}
	type rawVHost struct {
		confPath  string
		namesRaw  string
		ssl       bool
		proxyPass string
		webRoot   string
		logPath   string
		proxyType string
		isCaddy   bool
	}

	var ctrs []rawCtr
	ctrIPs := make(map[string]string)
	ctrEnvPorts := make(map[string]int)
	ctrAPIs := make(map[string]rawAPIMeta)
	upstreams := make(map[string][]string)
	var vhosts []rawVHost
	wpRoots := make(map[string]bool)
	var frpServers []string
	hasTailscale := false

	for _, rawLine := range strings.Split(stdout, "\n") {
		line := strings.TrimSpace(rawLine)
		switch {
		case strings.HasPrefix(line, "WP_ROOT="):
			wpRoots[strings.TrimSpace(strings.TrimPrefix(line, "WP_ROOT="))] = true

		case strings.HasPrefix(line, "CTR="):
			parts := strings.SplitN(strings.TrimPrefix(line, "CTR="), "|", 6)
			if len(parts) < 5 {
				continue
			}
			rc := rawCtr{
				cid:    strings.TrimSpace(parts[0]),
				cname:  strings.TrimSpace(parts[1]),
				image:  strings.TrimSpace(parts[2]),
				state:  strings.TrimSpace(parts[3]),
				status: strings.TrimSpace(parts[4]),
			}
			if len(parts) >= 6 {
				rc.ports = strings.TrimSpace(parts[5])
			}
			ctrs = append(ctrs, rc)

		case strings.HasPrefix(line, "CTR_IP="):
			parts := strings.SplitN(strings.TrimPrefix(line, "CTR_IP="), "|", 2)
			if len(parts) == 2 && strings.TrimSpace(parts[0]) != "" && strings.TrimSpace(parts[1]) != "" {
				ctrIPs[strings.TrimSpace(parts[0])] = strings.TrimSpace(parts[1])
			}

		case strings.HasPrefix(line, "CTR_ENV_PORT="):
			parts := strings.SplitN(strings.TrimPrefix(line, "CTR_ENV_PORT="), "|", 2)
			if len(parts) == 2 {
				if p, err := strconv.Atoi(strings.TrimSpace(parts[1])); err == nil && p > 0 && p <= 65535 {
					ctrEnvPorts[strings.TrimSpace(parts[0])] = p
				}
			}

		case strings.HasPrefix(line, "CTR_API="):
			parts := strings.SplitN(strings.TrimPrefix(line, "CTR_API="), "|", 5)
			if len(parts) >= 2 && strings.TrimSpace(parts[0]) != "" {
				m := rawAPIMeta{loopURL: strings.TrimSpace(parts[1])}
				if len(parts) >= 3 {
					m.version = strings.TrimSpace(parts[2])
				}
				if len(parts) >= 4 {
					m.systemName = strings.TrimSpace(parts[3])
				}
				if len(parts) >= 5 {
					m.serverAddr = strings.TrimRight(strings.TrimSpace(parts[4]), "/")
				}
				ctrAPIs[strings.TrimSpace(parts[0])] = m
			}

		case strings.HasPrefix(line, "UPSTREAM="):
			parts := strings.SplitN(strings.TrimPrefix(line, "UPSTREAM="), "|", 2)
			if len(parts) == 2 {
				uname := strings.ToLower(strings.TrimSpace(parts[0]))
				if uname != "" {
					for _, sv := range strings.Split(parts[1], ",") {
						if sv = strings.TrimSpace(sv); sv != "" && !slices.Contains(upstreams[uname], sv) {
							upstreams[uname] = append(upstreams[uname], sv)
						}
					}
				}
			}

		case strings.HasPrefix(line, "VHOST="):
			parts := strings.SplitN(strings.TrimPrefix(line, "VHOST="), "|", 6)
			if len(parts) < 6 {
				continue
			}
			confPath := strings.TrimSpace(parts[0])
			proxyType := "nginx"
			if strings.Contains(confPath, "/www/server/panel/vhost/nginx") {
				proxyType = "bt"
			} else if strings.Contains(confPath, "1panel") {
				proxyType = "1panel"
			}
			vhosts = append(vhosts, rawVHost{
				confPath:  confPath,
				namesRaw:  parts[1],
				ssl:       strings.TrimSpace(parts[2]) == "1",
				proxyPass: strings.TrimSpace(parts[3]),
				webRoot:   strings.TrimSpace(parts[4]),
				logPath:   strings.TrimSpace(parts[5]),
				proxyType: proxyType,
			})

		case strings.HasPrefix(line, "CADDY_SITE="):
			parts := strings.SplitN(strings.TrimPrefix(line, "CADDY_SITE="), "|", 3)
			if len(parts) >= 2 {
				up := ""
				if len(parts) >= 3 {
					up = strings.TrimSpace(parts[2])
				}
				vhosts = append(vhosts, rawVHost{
					confPath:  strings.TrimSpace(parts[0]),
					namesRaw:  strings.TrimSpace(parts[1]),
					ssl:       true,
					proxyPass: up,
					proxyType: "caddy",
					isCaddy:   true,
				})
			}

		case strings.HasPrefix(line, "CADDY_DOM="):
			dom := strings.TrimSpace(strings.TrimPrefix(line, "CADDY_DOM="))
			if dom != "" {
				vhosts = append(vhosts, rawVHost{
					confPath:  "/etc/caddy/Caddyfile",
					namesRaw:  dom,
					ssl:       true,
					proxyType: "caddy",
					isCaddy:   true,
				})
			}

		case strings.HasPrefix(line, "FRP_SERVER="):
			if cfgPath := strings.TrimSpace(strings.TrimPrefix(line, "FRP_SERVER=")); cfgPath != "" {
				frpServers = append(frpServers, cfgPath)
			}

		case line == "TAILSCALE=1":
			hasTailscale = true
		}
	}

	var out []vault.BusinessDiscoveredCandidate
	seen := make(map[string]bool)
	add := func(c vault.BusinessDiscoveredCandidate) int {
		lk := strings.ToLower(c.Key)
		if lk == "" || seen[lk] {
			return -1
		}
		seen[lk] = true
		out = append(out, c)
		return len(out) - 1
	}

	type newapiCandMeta struct {
		outIdx     int
		hostPort   int
		ctrName    string
		ctrIP      string
		serverAddr string
	}
	var newapiMetas []newapiCandMeta

	// Pass 1: Process Docker containers (NewAPI, CMS, Private Admin)
	for _, rc := range ctrs {
		lowImg := strings.ToLower(rc.image)
		newapiReasons := newapi.MatchNewAPIContainer(rc.cname, rc.image)
		apiMeta, hasAPI := ctrAPIs[rc.cname]
		if len(newapiReasons) == 0 && hasAPI && !newapi.IsInfrastructureContainerImage(rc.image) {
			newapiReasons = append(newapiReasons, "本地 /api/status 响应符合 NewAPI 业务特征")
		} else if len(newapiReasons) > 0 && hasAPI {
			newapiReasons = append(newapiReasons, "本地 /api/status 校验通过")
		}

		switch {
		case len(newapiReasons) > 0:
			mappedHostPort := newapi.ExtractMappedHostPort(rc.ports)
			detectedPort := mappedHostPort
			if detectedPort <= 0 && hasAPI {
				if pu, err := url.Parse(apiMeta.loopURL); err == nil && pu.Port() != "" {
					if p, pErr := strconv.Atoi(pu.Port()); pErr == nil && p > 0 {
						detectedPort = p
					}
				}
			}
			if detectedPort <= 0 && ctrEnvPorts[rc.cname] > 0 {
				detectedPort = ctrEnvPorts[rc.cname]
			}
			if detectedPort <= 0 {
				detectedPort = 3000
			}

			loopURL := ""
			if hasAPI && apiMeta.loopURL != "" {
				loopURL = vault.NormalizeNewAPILoopbackURL(apiMeta.loopURL, detectedPort)
			} else if mappedHostPort > 0 || ctrIPs[rc.cname] == "" {
				loopURL = fmt.Sprintf("http://127.0.0.1:%d/api/status", detectedPort)
			} else {
				loopURL = fmt.Sprintf("http://%s:%d/api/status", ctrIPs[rc.cname], detectedPort)
			}

			sensPorts := vault.DefaultNewAPISensitivePorts()
			if !slices.Contains(sensPorts, detectedPort) {
				sensPorts = append([]int{detectedPort}, sensPorts...)
			}

			idx := add(vault.BusinessDiscoveredCandidate{
				Key:                 vault.BusinessDiscoveryKey(srv.ID, vault.BusinessKindNewAPI, rc.cname),
				Kind:                vault.BusinessKindNewAPI,
				SuggestedGroup:      vault.SensitivityCore,
				Name:                fmt.Sprintf("%s · %s", srv.Name, rc.cname),
				ServerID:            srv.ID,
				ServerName:          srv.Name,
				ServerHost:          srv.Host,
				ContainerID:         rc.cid,
				ContainerName:       rc.cname,
				ContainerImage:      rc.image,
				ContainerState:      rc.state,
				ContainerStatus:     rc.status,
				DetectedPort:        detectedPort,
				InferredLoopbackURL: loopURL,
				SensitivePorts:      sensPorts,
				Confidence:          "high",
				MatchReasons:        newapiReasons,
				APIStatusVersion:    apiMeta.version,
				SystemName:          apiMeta.systemName,
				DiscoveredAt:        now,
			})
			if idx >= 0 {
				newapiMetas = append(newapiMetas, newapiCandMeta{
					outIdx:     idx,
					hostPort:   detectedPort,
					ctrName:    rc.cname,
					ctrIP:      ctrIPs[rc.cname],
					serverAddr: apiMeta.serverAddr,
				})
			}

		case strings.Contains(lowImg, "wordpress") || strings.Contains(lowImg, "halo") || strings.Contains(lowImg, "typecho"):
			add(vault.BusinessDiscoveredCandidate{
				Key:             vault.BusinessDiscoveryKey(srv.ID, vault.BusinessKindCMSEdge, rc.cname),
				Kind:            vault.BusinessKindCMSEdge,
				SuggestedGroup:  vault.SensitivityEdge,
				Name:            fmt.Sprintf("%s · %s", srv.Name, rc.cname),
				ServerID:        srv.ID,
				ServerName:      srv.Name,
				ServerHost:      srv.Host,
				ContainerID:     rc.cid,
				ContainerName:   rc.cname,
				ContainerImage:  rc.image,
				ContainerState:  rc.state,
				ContainerStatus: rc.status,
				Confidence:      "high",
				MatchReasons:    []string{"Docker 容器匹配 CMS (" + rc.image + ")"},
				DiscoveredAt:    now,
			})
		case strings.Contains(lowImg, "portainer") || strings.Contains(lowImg, "grafana") || strings.Contains(lowImg, "adminer"):
			add(vault.BusinessDiscoveredCandidate{
				Key:             vault.BusinessDiscoveryKey(srv.ID, vault.BusinessKindPrivateAdmin, rc.cname),
				Kind:            vault.BusinessKindPrivateAdmin,
				SuggestedGroup:  vault.SensitivityPrivateAdmin,
				Name:            fmt.Sprintf("%s · %s", srv.Name, rc.cname),
				ServerID:        srv.ID,
				ServerName:      srv.Name,
				ServerHost:      srv.Host,
				ContainerID:     rc.cid,
				ContainerName:   rc.cname,
				ContainerImage:  rc.image,
				ContainerState:  rc.state,
				ContainerStatus: rc.status,
				Confidence:      "high",
				MatchReasons:    []string{"Docker 容器匹配私有管理面 (" + rc.image + ")"},
				DiscoveredAt:    now,
			})
		}
	}

	// Pass 2: Process Nginx / Baota / 1Panel / Caddy routes and match any same-host NewAPI upstream regardless of domain naming
	for _, vh := range vhosts {
		var doms []string
		for _, tok := range strings.Fields(vh.namesRaw) {
			clean := strings.ToLower(strings.TrimSpace(tok))
			clean = strings.TrimPrefix(clean, "https://")
			clean = strings.TrimPrefix(clean, "http://")
			if idx := strings.IndexByte(clean, ':'); idx > 0 {
				clean = clean[:idx]
			}
			if clean != "" && clean != "_" && clean != "localhost" && strings.Contains(clean, ".") &&
				!strings.HasPrefix(clean, "~") && !strings.HasPrefix(clean, ".") && !strings.Contains(clean, "*") {
				if !slices.Contains(doms, clean) {
					doms = append(doms, clean)
				}
			}
		}
		if len(doms) == 0 {
			continue
		}
		primaryDom := doms[0]
		scheme := "http"
		if vh.ssl {
			scheme = "https"
		}
		siteURL := fmt.Sprintf("%s://%s", scheme, primaryDom)
		resolvedTargets := expandProxyTargets(vh.proxyPass, upstreams)

		// Match against discovered NewAPI containers on this host by port, container name, or container IP
		matchedNewAPI := false
		for _, meta := range newapiMetas {
			if !routeMatchesNewAPIContainer(resolvedTargets, meta.hostPort, meta.ctrName, meta.ctrIP, srv.Host) {
				continue
			}
			dst := &out[meta.outIdx]
			// Prefer HTTPS over HTTP when a domain has both :80 and :443 server blocks
			if dst.InferredSiteURL == "" || (vh.ssl && strings.HasPrefix(strings.ToLower(dst.InferredSiteURL), "http://")) {
				dst.InferredSiteURL = siteURL
			}
			if dst.InferredProxy == "" || dst.InferredProxy == "auto" {
				dst.InferredProxy = vh.proxyType
			}
			if dst.InferredLogPath == "" && vh.logPath != "" {
				dst.InferredLogPath = vh.logPath
			}
			if dst.InferredConfigPath == "" && vh.confPath != "" {
				dst.InferredConfigPath = vh.confPath
			}
			for _, d := range doms {
				if !slices.Contains(dst.Domains, d) {
					dst.Domains = append(dst.Domains, d)
				}
			}
			reason := fmt.Sprintf("关联反代域名 %s (%s)", primaryDom, vh.confPath)
			if !slices.Contains(dst.MatchReasons, reason) {
				dst.MatchReasons = append(dst.MatchReasons, reason)
			}
			matchedNewAPI = true
			break
		}
		if matchedNewAPI {
			continue
		}

		kind := vault.BusinessKindWebAPI
		grp := vault.SensitivityCore
		reasons := []string{fmt.Sprintf("从反代配置 %s 自动识别站点域名 %s", vh.confPath, primaryDom)}
		if vh.isCaddy {
			reasons = []string{"从 Caddyfile 自动发现业务域名 " + primaryDom}
		}

		lowDom := strings.ToLower(primaryDom)
		if wpRoots[vh.webRoot] || strings.Contains(lowDom, "blog.") || strings.Contains(lowDom, "cms.") || strings.Contains(lowDom, "wp.") {
			kind = vault.BusinessKindCMSEdge
			grp = vault.SensitivityEdge
			reasons = append(reasons, "命中 WordPress / 边缘展示站点特征")
		} else if strings.Contains(lowDom, "admin.") || strings.Contains(lowDom, "panel.") || strings.Contains(lowDom, "ops.") || strings.Contains(lowDom, "manage.") {
			kind = vault.BusinessKindPrivateAdmin
			grp = vault.SensitivityPrivateAdmin
			reasons = append(reasons, "域名特征匹配私有管理面/运维后台")
		} else if !vh.isCaddy && strings.Contains(vh.proxyPass, ":3000") && (strings.Contains(lowDom, "api.") || strings.Contains(lowDom, "ai.") || strings.Contains(lowDom, "newapi")) {
			reasons = append(reasons, "反代转发至 :3000 且匹配 AI/API 中转特征")
		}

		detectedPort := extractFirstTargetPort(resolvedTargets)
		add(vault.BusinessDiscoveredCandidate{
			Key:                vault.BusinessDiscoveryKey(srv.ID, kind, primaryDom),
			Kind:               kind,
			SuggestedGroup:     grp,
			Name:               primaryDom,
			ServerID:           srv.ID,
			ServerName:         srv.Name,
			ServerHost:         srv.Host,
			DetectedPort:       detectedPort,
			Domains:            doms,
			InferredSiteURL:    siteURL,
			InferredProxy:      vh.proxyType,
			InferredLogPath:    vh.logPath,
			InferredConfigPath: vh.confPath,
			InferredWebRoot:    vh.webRoot,
			Confidence:         "high",
			MatchReasons:       reasons,
			DiscoveredAt:       now,
		})
	}

	// Pass 3: Fallback SiteURL from verified /api/status server_address when reverse proxy config didn't match
	for _, meta := range newapiMetas {
		dst := &out[meta.outIdx]
		if dst.InferredSiteURL == "" && newapi.IsPublicExternalSiteURL(meta.serverAddr) {
			dst.InferredSiteURL = meta.serverAddr
			if u, err := url.Parse(meta.serverAddr); err == nil {
				if h := strings.ToLower(strings.TrimSpace(u.Hostname())); h != "" && !slices.Contains(dst.Domains, h) {
					dst.Domains = append(dst.Domains, h)
				}
			}
			dst.MatchReasons = append(dst.MatchReasons, "从 /api/status server_address 自动识别对外站点")
		}
	}

	for _, cfgPath := range frpServers {
		add(vault.BusinessDiscoveredCandidate{
			Key:                vault.BusinessDiscoveryKey(srv.ID, vault.BusinessKindTunnelMesh, "frps"),
			Kind:               vault.BusinessKindTunnelMesh,
			SuggestedGroup:     vault.SensitivityTunnel,
			Name:               fmt.Sprintf("%s · FRP 穿透服务端", srv.Name),
			ServerID:           srv.ID,
			ServerName:         srv.Name,
			ServerHost:         srv.Host,
			ServiceName:        "frps",
			TunnelTech:         "frp",
			InferredConfigPath: cfgPath,
			Confidence:         "high",
			MatchReasons:       []string{"发现 FRP 服务端配置 " + cfgPath},
			DiscoveredAt:       now,
		})
	}
	if hasTailscale {
		add(vault.BusinessDiscoveredCandidate{
			Key:            vault.BusinessDiscoveryKey(srv.ID, vault.BusinessKindTunnelMesh, "tailscale"),
			Kind:           vault.BusinessKindTunnelMesh,
			SuggestedGroup: vault.SensitivityTunnel,
			Name:           fmt.Sprintf("%s · Tailscale 虚拟组网", srv.Name),
			ServerID:       srv.ID,
			ServerName:     srv.Name,
			ServerHost:     srv.Host,
			TunnelTech:     "tailscale",
			Confidence:     "medium",
			MatchReasons:   []string{"检测到已运行 Tailscale 虚拟组网节点"},
			DiscoveredAt:   now,
		})
	}

	return out
}

func expandProxyTargets(raw string, upstreams map[string][]string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	var targets []string
	addTarget := func(t string) {
		t = strings.TrimSpace(t)
		if t != "" && !slices.Contains(targets, t) {
			targets = append(targets, t)
		}
	}
	for _, chunk := range strings.Split(raw, ",") {
		for _, tok := range strings.Fields(chunk) {
			tok = strings.TrimRight(strings.TrimSpace(tok), ";")
			if tok == "" || strings.HasPrefix(tok, "@") || strings.HasPrefix(tok, "-") {
				continue
			}
			addTarget(tok)
			// If proxy_pass references an Nginx upstream block (e.g. http://newapi_backend), expand its servers.
			if u, err := url.Parse(tok); err == nil && u.Hostname() != "" && u.Port() == "" {
				if servers, ok := upstreams[strings.ToLower(u.Hostname())]; ok {
					for _, sv := range servers {
						addTarget(sv)
					}
				}
			} else if servers, ok := upstreams[strings.ToLower(tok)]; ok {
				for _, sv := range servers {
					addTarget(sv)
				}
			}
		}
	}
	return targets
}

func extractTargetHostPort(raw string) (host string, port int) {
	t := strings.TrimSpace(raw)
	if t == "" {
		return "", 0
	}
	if strings.HasPrefix(t, ":") {
		if p, err := strconv.Atoi(strings.TrimPrefix(t, ":")); err == nil && p > 0 && p <= 65535 {
			return "127.0.0.1", p
		}
		return "", 0
	}
	candidate := t
	if !strings.Contains(candidate, "://") {
		candidate = "http://" + candidate
	}
	if u, err := url.Parse(candidate); err == nil && u.Host != "" {
		h := strings.ToLower(strings.TrimSpace(u.Hostname()))
		p := 0
		if u.Port() != "" {
			p, _ = strconv.Atoi(u.Port())
		}
		return h, p
	}
	if idx := strings.LastIndex(t, ":"); idx > 0 {
		rest := t[idx+1:]
		if slash := strings.IndexByte(rest, '/'); slash >= 0 {
			rest = rest[:slash]
		}
		if p, err := strconv.Atoi(strings.TrimSpace(rest)); err == nil && p > 0 && p <= 65535 {
			return strings.ToLower(strings.Trim(strings.TrimSpace(t[:idx]), "[]")), p
		}
	}
	return "", 0
}

func extractFirstTargetPort(targets []string) int {
	for _, t := range targets {
		if _, p := extractTargetHostPort(t); p > 0 {
			return p
		}
	}
	return 0
}

func routeMatchesNewAPIContainer(targets []string, hostPort int, ctrName string, ctrIP string, srvHost string) bool {
	lowCtr := strings.ToLower(strings.TrimSpace(ctrName))
	lowCtrIP := strings.ToLower(strings.TrimSpace(ctrIP))
	lowSrvHost := strings.ToLower(strings.TrimSpace(srvHost))
	for _, t := range targets {
		h, p := extractTargetHostPort(t)
		if lowCtr != "" && h == lowCtr {
			return true
		}
		if lowCtrIP != "" && h == lowCtrIP {
			return true
		}
		if hostPort > 0 && p == hostPort {
			if h == "" || h == "127.0.0.1" || h == "localhost" || h == "::1" || h == "0.0.0.0" ||
				h == "host.docker.internal" || (lowSrvHost != "" && h == lowSrvHost) {
				return true
			}
		}
	}
	return false
}
