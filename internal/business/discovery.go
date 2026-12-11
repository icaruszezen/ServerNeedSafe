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
		add(vault.BusinessDiscoveredCandidate{
			Key:              vault.BusinessDiscoveryKey(nc.ServerID, vault.BusinessKindNewAPI, nc.ContainerName),
			Kind:             vault.BusinessKindNewAPI,
			SuggestedGroup:   vault.SensitivityCore,
			Name:             fmt.Sprintf("%s · %s", nc.ServerName, nc.ContainerName),
			ServerID:         nc.ServerID,
			ServerName:       nc.ServerName,
			ServerHost:       nc.ServerHost,
			ContainerID:      nc.ContainerID,
			ContainerName:    nc.ContainerName,
			ContainerImage:   nc.ContainerImage,
			ContainerState:   nc.ContainerState,
			ContainerStatus:  nc.ContainerStatus,
			DetectedPort:     nc.DetectedPort,
			SensitivePorts:   nc.SensitivePorts,
			Confidence:       nc.Confidence,
			MatchReasons:     nc.MatchReasons,
			APIStatusVersion: nc.APIStatusVersion,
			SystemName:       nc.SystemName,
			DiscoveredAt:     now,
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
	return `export LC_ALL=C LANG=C PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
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
  sns_to 4 docker ps -a --format 'CTR={{.ID}}|{{.Names}}|{{.Image}}|{{.State}}|{{.Status}}|{{.Ports}}' | head -n 60
fi

# Nginx / Baota / 1Panel vhosts (domain, ssl, proxy_pass, root, access_log)
for dir in /etc/nginx/conf.d /etc/nginx/sites-enabled /www/server/panel/vhost/nginx /opt/1panel/apps/openresty/openresty/conf/conf.d; do
  [ -d "$dir" ] || continue
  for f in "$dir"/*; do
    [ -f "$f" ] && [ -r "$f" ] || continue
    awk -v f="$f" '
      /^[[:space:]]*#/ { next }
      /server_name[[:space:]]+/ {
        s=$0; sub(/.*server_name[[:space:]]+/, "", s); sub(/;.*/, "", s);
        gsub(/[[:space:]]+/, " ", s);
        if (s != "" && s != "_" && s != "localhost") sn = sn " " s;
      }
      /listen[[:space:]]+.*443/ { ssl=1 }
      /proxy_pass[[:space:]]+/ {
        p=$0; sub(/.*proxy_pass[[:space:]]+/, "", p); sub(/;.*/, "", p);
        gsub(/^[[:space:]]+|[[:space:]]+$/, "", p);
        if (pp == "") pp = p;
      }
      /^[[:space:]]*root[[:space:]]+/ {
        r=$0; sub(/.*root[[:space:]]+/, "", r); sub(/;.*/, "", r);
        gsub(/^[[:space:]]+|[[:space:]]+$/, "", r);
        if (rt == "") rt = r;
      }
      /access_log[[:space:]]+\// {
        a=$0; sub(/.*access_log[[:space:]]+/, "", a); sub(/[[:space:];].*/, "", a);
        if (al == "" && a != "off") al = a;
      }
      END {
        gsub(/^[[:space:]]+|[[:space:]]+$/, "", sn);
        if (sn != "") printf "VHOST=%s|%s|%d|%s|%s|%s\n", f, sn, ssl+0, pp, rt, al;
      }
    ' "$f" 2>/dev/null
  done
done | head -n 50

# Caddyfile domains
if [ -r /etc/caddy/Caddyfile ]; then
  awk '/^[a-zA-Z0-9._-]+\.[a-zA-Z]{2,}([[:space:]]*\{|$)/ { gsub(/[[:space:]]*\{.*/, "", $1); print "CADDY_DOM=" $1 }' /etc/caddy/Caddyfile 2>/dev/null | head -n 20
fi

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
	var out []vault.BusinessDiscoveredCandidate
	seen := make(map[string]bool)
	wpRoots := make(map[string]bool)

	// First pass: gather WordPress webroots
	for _, line := range strings.Split(stdout, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "WP_ROOT=") {
			wpRoots[strings.TrimSpace(strings.TrimPrefix(line, "WP_ROOT="))] = true
		}
	}

	add := func(c vault.BusinessDiscoveredCandidate) {
		lk := strings.ToLower(c.Key)
		if lk == "" || seen[lk] {
			return
		}
		seen[lk] = true
		out = append(out, c)
	}

	for _, rawLine := range strings.Split(stdout, "\n") {
		line := strings.TrimSpace(rawLine)
		switch {
		case strings.HasPrefix(line, "CTR="):
			parts := strings.SplitN(strings.TrimPrefix(line, "CTR="), "|", 6)
			if len(parts) < 5 {
				continue
			}
			cid, cname, image, state, status := parts[0], parts[1], parts[2], parts[3], parts[4]
			lowImg := strings.ToLower(image)
			lowName := strings.ToLower(cname)
			switch {
			case strings.Contains(lowImg, "new-api") || strings.Contains(lowName, "new-api") || strings.Contains(lowName, "newapi"):
				add(vault.BusinessDiscoveredCandidate{
					Key:             vault.BusinessDiscoveryKey(srv.ID, vault.BusinessKindNewAPI, cname),
					Kind:            vault.BusinessKindNewAPI,
					SuggestedGroup:  vault.SensitivityCore,
					Name:            fmt.Sprintf("%s · %s", srv.Name, cname),
					ServerID:        srv.ID,
					ServerName:      srv.Name,
					ServerHost:      srv.Host,
					ContainerID:     cid,
					ContainerName:   cname,
					ContainerImage:  image,
					ContainerState:  state,
					ContainerStatus: status,
					DetectedPort:    3000,
					SensitivePorts:  vault.DefaultNewAPISensitivePorts(),
					Confidence:      "high",
					MatchReasons:    []string{"Docker 容器匹配 NewAPI (" + image + ")"},
					DiscoveredAt:    now,
				})
			case strings.Contains(lowImg, "wordpress") || strings.Contains(lowImg, "halo") || strings.Contains(lowImg, "typecho"):
				add(vault.BusinessDiscoveredCandidate{
					Key:             vault.BusinessDiscoveryKey(srv.ID, vault.BusinessKindCMSEdge, cname),
					Kind:            vault.BusinessKindCMSEdge,
					SuggestedGroup:  vault.SensitivityEdge,
					Name:            fmt.Sprintf("%s · %s", srv.Name, cname),
					ServerID:        srv.ID,
					ServerName:      srv.Name,
					ServerHost:      srv.Host,
					ContainerID:     cid,
					ContainerName:   cname,
					ContainerImage:  image,
					ContainerState:  state,
					ContainerStatus: status,
					Confidence:      "high",
					MatchReasons:    []string{"Docker 容器匹配 CMS (" + image + ")"},
					DiscoveredAt:    now,
				})
			case strings.Contains(lowImg, "portainer") || strings.Contains(lowImg, "grafana") || strings.Contains(lowImg, "adminer"):
				add(vault.BusinessDiscoveredCandidate{
					Key:             vault.BusinessDiscoveryKey(srv.ID, vault.BusinessKindPrivateAdmin, cname),
					Kind:            vault.BusinessKindPrivateAdmin,
					SuggestedGroup:  vault.SensitivityPrivateAdmin,
					Name:            fmt.Sprintf("%s · %s", srv.Name, cname),
					ServerID:        srv.ID,
					ServerName:      srv.Name,
					ServerHost:      srv.Host,
					ContainerID:     cid,
					ContainerName:   cname,
					ContainerImage:  image,
					ContainerState:  state,
					ContainerStatus: status,
					Confidence:      "high",
					MatchReasons:    []string{"Docker 容器匹配私有管理面 (" + image + ")"},
					DiscoveredAt:    now,
				})
			}

		case strings.HasPrefix(line, "VHOST="):
			parts := strings.SplitN(strings.TrimPrefix(line, "VHOST="), "|", 6)
			if len(parts) < 6 {
				continue
			}
			confPath, namesRaw, sslStr, proxyPass, webRoot, logPath := parts[0], parts[1], parts[2], parts[3], parts[4], parts[5]
			var doms []string
			for _, tok := range strings.Fields(namesRaw) {
				clean := strings.ToLower(strings.TrimSpace(tok))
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
			if sslStr == "1" {
				scheme = "https"
			}
			proxyType := "nginx"
			if strings.Contains(confPath, "/www/server/panel/vhost/nginx") {
				proxyType = "bt"
			} else if strings.Contains(confPath, "1panel") {
				proxyType = "1panel"
			}

			kind := vault.BusinessKindWebAPI
			grp := vault.SensitivityCore
			reasons := []string{fmt.Sprintf("从反代配置 %s 自动识别站点域名 %s", confPath, primaryDom)}

			lowDom := strings.ToLower(primaryDom)
			if wpRoots[webRoot] || strings.Contains(lowDom, "blog.") || strings.Contains(lowDom, "cms.") || strings.Contains(lowDom, "wp.") {
				kind = vault.BusinessKindCMSEdge
				grp = vault.SensitivityEdge
				reasons = append(reasons, "命中 WordPress / 边缘展示站点特征")
			} else if strings.Contains(lowDom, "admin.") || strings.Contains(lowDom, "panel.") || strings.Contains(lowDom, "ops.") || strings.Contains(lowDom, "manage.") {
				kind = vault.BusinessKindPrivateAdmin
				grp = vault.SensitivityPrivateAdmin
				reasons = append(reasons, "域名特征匹配私有管理面/运维后台")
			} else if strings.Contains(proxyPass, ":3000") && (strings.Contains(lowDom, "api.") || strings.Contains(lowDom, "ai.") || strings.Contains(lowDom, "newapi")) {
				// If a NewAPI container was already discovered on this server, enrich it with vhost domain/URL/log instead of emitting a containerless duplicate.
				enriched := false
				for i := range out {
					if out[i].Kind == vault.BusinessKindNewAPI && out[i].ServerID == srv.ID && out[i].ContainerName != "" {
						if out[i].InferredSiteURL == "" {
							out[i].InferredSiteURL = fmt.Sprintf("%s://%s", scheme, primaryDom)
						}
						if out[i].InferredProxy == "" {
							out[i].InferredProxy = proxyType
						}
						if out[i].InferredLogPath == "" {
							out[i].InferredLogPath = logPath
						}
						if out[i].InferredConfigPath == "" {
							out[i].InferredConfigPath = confPath
						}
						for _, d := range doms {
							if !slices.Contains(out[i].Domains, d) {
								out[i].Domains = append(out[i].Domains, d)
							}
						}
						out[i].MatchReasons = append(out[i].MatchReasons, fmt.Sprintf("关联反代域名 %s (%s)", primaryDom, confPath))
						enriched = true
						break
					}
				}
				if enriched {
					continue
				}
				// Without a confirmed NewAPI Docker container, classify as web_api so one-click adoption succeeds cleanly.
				kind = vault.BusinessKindWebAPI
				grp = vault.SensitivityCore
				reasons = append(reasons, "反代转发至 :3000 且匹配 AI/API 中转特征")
			}

			var detectedPort int
			if pu, pErr := url.Parse(strings.TrimSpace(proxyPass)); pErr == nil && pu.Port() != "" {
				if p, err := strconv.Atoi(pu.Port()); err == nil && p > 0 {
					detectedPort = p
				}
			} else if idx := strings.LastIndex(proxyPass, ":"); idx > 0 {
				rest := proxyPass[idx+1:]
				if slash := strings.IndexByte(rest, '/'); slash >= 0 {
					rest = rest[:slash]
				}
				if p, err := strconv.Atoi(strings.TrimSpace(rest)); err == nil && p > 0 {
					detectedPort = p
				}
			}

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
				InferredSiteURL:    fmt.Sprintf("%s://%s", scheme, primaryDom),
				InferredProxy:      proxyType,
				InferredLogPath:    logPath,
				InferredConfigPath: confPath,
				InferredWebRoot:    webRoot,
				Confidence:         "high",
				MatchReasons:       reasons,
				DiscoveredAt:       now,
			})

		case strings.HasPrefix(line, "CADDY_DOM="):
			dom := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(line, "CADDY_DOM=")))
			if dom == "" || !strings.Contains(dom, ".") || strings.Contains(dom, "*") || strings.HasPrefix(dom, ".") {
				continue
			}
			add(vault.BusinessDiscoveredCandidate{
				Key:                vault.BusinessDiscoveryKey(srv.ID, vault.BusinessKindWebAPI, dom),
				Kind:               vault.BusinessKindWebAPI,
				SuggestedGroup:     vault.SensitivityCore,
				Name:               dom,
				ServerID:           srv.ID,
				ServerName:         srv.Name,
				ServerHost:         srv.Host,
				Domains:            []string{dom},
				InferredSiteURL:    "https://" + dom,
				InferredProxy:      "caddy",
				InferredConfigPath: "/etc/caddy/Caddyfile",
				Confidence:         "high",
				MatchReasons:       []string{"从 Caddyfile 自动发现业务域名 " + dom},
				DiscoveredAt:       now,
			})

		case strings.HasPrefix(line, "FRP_SERVER="):
			cfgPath := strings.TrimSpace(strings.TrimPrefix(line, "FRP_SERVER="))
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

		case line == "TAILSCALE=1":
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
	}

	return out
}
