package business

import (
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/icaruszezen/ServerNeedSafe/internal/vault"
)

// SynthesizeAttackChains correlates Layer A (Host Defense Snapshots) and Layer B (Business Asset Snapshots)
// to synthesize the 5 canonical cross-layer attack chains from the blueprint with blast radius and optimal choke points.
func SynthesizeAttackChains(
	servers []vault.ServerView,
	assets []vault.BusinessAsset,
	hostSnaps map[string]*vault.HostDefenseSnapshot,
	assetSnaps map[string]*vault.BusinessAssetSnapshot,
	now time.Time,
) ([]vault.AttackChainFinding, []vault.BusinessSecurityEvent) {
	if now.IsZero() {
		now = time.Now().UTC()
	}

	srvByID := make(map[string]vault.ServerView, len(servers))
	for _, s := range servers {
		srvByID[s.ID] = s
	}
	assetsByServer := make(map[string][]vault.BusinessAsset)
	for _, a := range assets {
		if a.Enabled && a.ServerID != "" {
			assetsByServer[a.ServerID] = append(assetsByServer[a.ServerID], a)
		}
	}

	var chains []vault.AttackChainFinding

	// -------------------------------------------------------------------------
	// Chain 1: ① 跨业务 OSINT → SSRF 穿内网链
	// Trigger: (443 blackhole leaked OR SAN cross-group leak) + same-host SSRF co-location with tunnel/internal port (or zombie tunnel)
	// -------------------------------------------------------------------------
	for sid, hsnap := range hostSnaps {
		if hsnap == nil || !hsnap.Reachable {
			continue
		}
		if len(srvByID) > 0 {
			if _, exists := srvByID[sid]; !exists {
				continue
			}
		}
		hasOSINTLeak := hsnap.Blackhole443.Status == "leaked" && !hsnap.Blackhole443.PolicyExempted
		osintEvidence := hsnap.Blackhole443.Detail

		var relatedAssetIDs, relatedAssetNames []string
		hasEdgeOrWeb := hsnap.SSRFRisk.HasPublicWebExposure
		hasZombieTunnel := false
		for _, a := range assetsByServer[sid] {
			asnap := assetSnaps[a.ID]
			if a.Kind == vault.BusinessKindCMSEdge || a.Kind == vault.BusinessKindWebAPI || a.Kind == vault.BusinessKindNewAPI {
				hasEdgeOrWeb = true
				relatedAssetIDs = append(relatedAssetIDs, a.ID)
				relatedAssetNames = append(relatedAssetNames, a.Name)
			}
			if asnap != nil {
				if len(asnap.Site.CertSANCrossGroup) > 0 {
					hasOSINTLeak = true
					osintEvidence = "证书 SAN 跨敏感组混签：" + strings.Join(asnap.Site.CertSANCrossGroup[:min(3, len(asnap.Site.CertSANCrossGroup))], "；")
				}
				if asnap.TunnelAudit != nil && len(asnap.TunnelAudit.DeadTargets) > 0 {
					hasZombieTunnel = true
					relatedAssetIDs = append(relatedAssetIDs, a.ID)
					relatedAssetNames = append(relatedAssetNames, a.Name)
				}
			}
		}

		if hasEdgeOrWeb && hsnap.SSRFRisk.RiskLevel != "safe" && (hasOSINTLeak || hsnap.SSRFRisk.HasTunnelServer || hasZombieTunnel) {
			var steps []vault.AttackChainStep
			if hasOSINTLeak {
				steps = append(steps, vault.AttackChainStep{
					Stage:      "recon",
					Layer:      "outside_in",
					Title:      "公网 OSINT 暴露同机业务拓扑",
					Evidence:   fallbackString(osintEvidence, "IP:443 无 SNI 泄露证书 SAN 或跳转指纹"),
					SourceRule: "biz_443_blackhole_missing",
				})
			}
			steps = append(steps,
				vault.AttackChainStep{
					Stage:      "bypass",
					Layer:      "application",
					Title:      "公网 Web / 边缘站点成为 SSRF 入口面",
					Evidence:   strings.Join(hsnap.SSRFRisk.PublicWebIndicators, "、"),
					SourceRule: "biz_cms_hardening_risk",
				},
				vault.AttackChainStep{
					Stage:      "pivot",
					Layer:      "host",
					Title:      "命中同机本机高敏/穿透跳板监听口",
					Evidence:   hsnap.SSRFRisk.Summary,
					SourceRule: "biz_ssrf_colocation_jump",
				},
			)
			sev := vault.SeverityWarning
			conf := "medium"
			if hsnap.SSRFRisk.RiskLevel == "critical" || (hasOSINTLeak && hsnap.SSRFRisk.HasTunnelServer) {
				sev = vault.SeverityCritical
				conf = "high"
			}
			choke443Step, _ := blackhole443RemediationGuidance(hsnap.Blackhole443.ListenerProcess)
			chains = append(chains, vault.AttackChainFinding{
				ID:          "chain-osint-ssrf-" + sid,
				ChainType:   "osint_ssrf_intranet",
				Title:       fmt.Sprintf("[%s] 跨业务 OSINT → 同机 SSRF 穿内网攻击链", hsnap.ServerName),
				Severity:    sev,
				Confidence:  conf,
				BlastRadius: "私有内网主机或同机内部高敏服务沦陷",
				ChokePoint:  "立刻停用多余本地穿透监听与面板 + 补齐 443 默认黑洞 + 边缘 CMS 与跳板机拆离",
				RemediationSteps: []string{
					"从客户端与服务端双侧清理已停用或非必要的本地穿透监听端口",
					choke443Step + "，并拆分跨组 SAN 证书",
					"高风险 CMS / 可拉取外部 URL 的 Web 服务与穿透服务端物理拆机隔离，并在应用出网侧封禁无关私有网段与元数据地址",
				},
				ServerIDs:   []string{sid},
				ServerNames: []string{hsnap.ServerName},
				AssetIDs:    dedupeSlice(relatedAssetIDs),
				AssetNames:  dedupeSlice(relatedAssetNames),
				Steps:       steps,
				DetectedAt:  now,
				UpdatedAt:   now,
			})
		}
	}

	// -------------------------------------------------------------------------
	// Chain 2: ② Web 低权 → 权限倒挂提权链
	// Trigger: Host has public Web/CMS/API exposure AND critical/warning Privilege Inversion on UID=0 process
	// -------------------------------------------------------------------------
	for sid, hsnap := range hostSnaps {
		if hsnap == nil || !hsnap.Reachable || len(hsnap.PrivilegeInversions) == 0 {
			continue
		}
		if len(srvByID) > 0 {
			if _, exists := srvByID[sid]; !exists {
				continue
			}
		}
		if !hsnap.SSRFRisk.HasPublicWebExposure && len(assetsByServer[sid]) == 0 {
			continue
		}
		var relatedAssetIDs, relatedAssetNames []string
		for _, a := range assetsByServer[sid] {
			if a.Kind != vault.BusinessKindRetired {
				relatedAssetIDs = append(relatedAssetIDs, a.ID)
				relatedAssetNames = append(relatedAssetNames, a.Name)
			}
		}
		topPI := hsnap.PrivilegeInversions[0]
		hasCriticalPI := false
		for _, pi := range hsnap.PrivilegeInversions {
			if pi.Severity == "critical" || pi.WritableByNonRoot {
				topPI = pi
				hasCriticalPI = true
				break
			}
		}
		chainSev := vault.SeverityWarning
		chainConf := "medium"
		chainTitle := fmt.Sprintf("[%s] 公网 Web 低权 → 敏感配置权限倒挂泄露链", hsnap.ServerName)
		if hasCriticalPI {
			chainSev = vault.SeverityCritical
			chainConf = "high"
			chainTitle = fmt.Sprintf("[%s] 公网 Web 低权 → 权限倒挂秒提 Root 攻击链", hsnap.ServerName)
		}
		firstStep := fmt.Sprintf("立即修正配置文件 %s 属主为 root:root 并收紧权限为 0600/0640（当前 %s / %s）", topPI.Path, topPI.Owner, topPI.Mode)
		switch topPI.PathKind {
		case "exe":
			firstStep = fmt.Sprintf("立即修正可执行文件 %s 属主为 root:root 并收紧权限为 0750/0700（保留执行位 +x，当前 %s / %s）", topPI.Path, topPI.Owner, topPI.Mode)
		case "parent_dir":
			firstStep = fmt.Sprintf("立即修正父目录 %s 属主为 root:root（或 root:<服务组>）并收紧权限为 0755/0750（防止非 root 替换二进制，当前 %s / %s）", topPI.Path, topPI.Owner, topPI.Mode)
		}
		chains = append(chains, vault.AttackChainFinding{
			ID:          "chain-web-privinv-" + sid,
			ChainType:   "web_priv_inversion_root",
			Title:       chainTitle,
			Severity:    chainSev,
			Confidence:  chainConf,
			BlastRadius: "整台宿主机 Root 失陷并横向波及同集群其他节点",
			ChokePoint:  "立即消除权限倒挂（可执行文件 root:root 0750/0700 保留 +x、父目录 0755/0750、敏感配置 0600/0640 + 守护进程降权与 systemd 沙箱）",
			RemediationSteps: []string{
				firstStep,
				"核实同目录低权子进程对日志/数据子目录的写需求，避免盲目递归 chown -R 影响服务",
				"为端口 >1024 的业务或穿透守护进程创建专用 nologin 系统账号，并在 systemd unit 开启 NoNewPrivileges=yes、ProtectSystem=strict、PrivateTmp=yes",
			},
			ServerIDs:   []string{sid},
			ServerNames: []string{hsnap.ServerName},
			AssetIDs:    dedupeSlice(relatedAssetIDs),
			AssetNames:  dedupeSlice(relatedAssetNames),
			Steps: []vault.AttackChainStep{
				{
					Stage:      "recon",
					Layer:      "application",
					Title:      "公网 Web / 应用暴露面可成为低权入口",
					Evidence:   fallbackString(strings.Join(hsnap.SSRFRisk.PublicWebIndicators, "、"), "存在公网暴露业务"),
					SourceRule: "biz_cms_hardening_risk",
				},
				{
					Stage:      "privesc",
					Layer:      "host",
					Title:      fmt.Sprintf("发现 %d 处 UID=0 进程文件/配置权限倒挂", len(hsnap.PrivilegeInversions)),
					Evidence:   topPI.Detail,
					SourceRule: "biz_privilege_inversion",
				},
				{
					Stage:    "impact",
					Layer:    "host",
					Title:    "低权 Shell 篡改配置/二进制即可接管整机 Root",
					Evidence: "攻击者无需内核 0-day，直接覆写非 root 可写路径或读取凭据即可完成提权",
				},
			},
			DetectedAt: now,
			UpdatedAt:  now,
		})
	}

	// -------------------------------------------------------------------------
	// Chain 3: ③ 网关解析绕过 → 管理面失陷链
	// Trigger: private_admin exposed without strong hardening + (gateway bypass / XFF spoof / active brute-force)
	// -------------------------------------------------------------------------
	for _, a := range assets {
		if !a.Enabled || a.Kind != vault.BusinessKindPrivateAdmin {
			continue
		}
		asnap := assetSnaps[a.ID]
		if asnap == nil || asnap.AdminAudit == nil || !asnap.AdminAudit.PublicExposed || len(asnap.AdminAudit.MissingHardening) == 0 {
			continue
		}
		hasGatewayGap := asnap.GatewayAudit != nil && (asnap.GatewayAudit.XFFAppendRisk || hasAnyMutationBypass(asnap.GatewayAudit.ActiveMutationResults) || len(asnap.GatewayAudit.CaseInsensitiveBypassRisk) > 0)
		hasActiveAttack := asnap.WindowLoginFail > 0 || asnap.WindowAttackHits > 0
		if !hasGatewayGap && !hasActiveAttack {
			continue
		}
		srvName := asnap.ServerName
		if srvName == "" && a.ServerID != "" {
			srvName = srvByID[a.ServerID].Name
		}
		var steps []vault.AttackChainStep
		steps = append(steps, vault.AttackChainStep{
			Stage:      "recon",
			Layer:      "application",
			Title:      fmt.Sprintf("私有管理面 %s 裸露公网且缺少强认证/限流", a.Name),
			Evidence:   asnap.AdminAudit.RiskSummary,
			SourceRule: "biz_private_admin_exposed",
		})
		if hasGatewayGap {
			steps = append(steps, vault.AttackChainStep{
				Stage:      "bypass",
				Layer:      "gateway",
				Title:      "反代存在 XFF 伪造或路径解析一致性缺口",
				Evidence:   fallbackString(asnap.GatewayAudit.Summary, "可绕过限流或路径拦截"),
				SourceRule: "biz_gateway_bypass_risk",
			})
		}
		if hasActiveAttack {
			steps = append(steps, vault.AttackChainStep{
				Stage:      "impact",
				Layer:      "application",
				Title:      "日志已捕获针对该管理面的活跃撞库/探测流量",
				Evidence:   fmt.Sprintf("窗口期内命中攻击 %d 次（登录失败 %d 次）", asnap.WindowAttackHits, asnap.WindowLoginFail),
				SourceRule: "biz_log_bruteforce_or_scan",
			})
		}
		var srvIDs, srvNames []string
		if a.ServerID != "" {
			srvIDs = []string{a.ServerID}
			srvNames = []string{srvName}
		}
		chains = append(chains, vault.AttackChainFinding{
			ID:          "chain-gw-admin-" + a.ID,
			ChainType:   "gateway_bypass_admin",
			Title:       fmt.Sprintf("[%s] 网关解析绕过 → 私有管理面失陷攻击链", a.Name),
			Severity:    vault.SeverityCritical,
			Confidence:  "high",
			BlastRadius: "核心管理控制面沦陷与全量上游密钥泄露",
			ChokePoint:  "私有管理面收敛（Zero Trust / mTLS / MFA）+ 严格正则拦截与强制覆写真实 IP",
			RemediationSteps: []string{
				"为管理面接入 Cloudflare Access / 客户端双向证书 (mTLS) 或仅允许内网/VPN 访问",
				"边缘反代强制覆写 X-Forwarded-For 为 $remote_addr 并校准后端 TRUSTED_PROXIES",
				"对登录与管理路由实施严格大小写/归一化拦截与分层限流锁定",
			},
			ServerIDs:   srvIDs,
			ServerNames: srvNames,
			AssetIDs:    []string{a.ID},
			AssetNames:  []string{a.Name},
			Steps:       steps,
			DetectedAt:  now,
			UpdatedAt:   now,
		})
	}

	// -------------------------------------------------------------------------
	// Chain 4: ④ 源站泄露 → 绕过 WAF 直打链
	// Trigger: CDN-fronted business has DirectBypass == true
	// -------------------------------------------------------------------------
	for _, a := range assets {
		if !a.Enabled || !a.BehindCDN {
			continue
		}
		asnap := assetSnaps[a.ID]
		if asnap == nil || asnap.Site.OriginDirect == nil || !asnap.Site.OriginDirect.DirectBypass {
			continue
		}
		var steps []vault.AttackChainStep
		if hsnap := hostSnaps[a.ServerID]; hsnap != nil && hsnap.Blackhole443.Status == "leaked" {
			steps = append(steps, vault.AttackChainStep{
				Stage:      "recon",
				Layer:      "outside_in",
				Title:      "源站 IP :443 缺默认黑洞暴露业务证书域名",
				Evidence:   hsnap.Blackhole443.Detail,
				SourceRule: "biz_443_blackhole_missing",
			})
		} else if len(asnap.Site.CertSANCrossGroup) > 0 {
			steps = append(steps, vault.AttackChainStep{
				Stage:      "recon",
				Layer:      "outside_in",
				Title:      "多域名 SAN 证书混签导致源站关联泄露",
				Evidence:   strings.Join(asnap.Site.CertSANCrossGroup, "；"),
				SourceRule: "biz_cert_san_cross_group",
			})
		}
		steps = append(steps,
			vault.AttackChainStep{
				Stage:      "bypass",
				Layer:      "outside_in",
				Title:      "携带 Host 头直连源站绕过 CDN/WAF 实测成功",
				Evidence:   asnap.Site.OriginDirect.Detail,
				SourceRule: "biz_cdn_origin_bypass",
			},
			vault.AttackChainStep{
				Stage:    "impact",
				Layer:    "network",
				Title:    "CDN 清洗与 WAF 规则全面失效",
				Evidence: "攻击者可直接对源站 IP 发起暴力压测或利用应用漏洞，不受 WAF 任何拦截",
			},
		)
		var srvIDs, srvNames []string
		if a.ServerID != "" {
			srvIDs = []string{a.ServerID}
			srvNames = []string{fallbackString(asnap.ServerName, srvByID[a.ServerID].Name)}
		}
		chains = append(chains, vault.AttackChainFinding{
			ID:          "chain-origin-waf-" + a.ID,
			ChainType:   "origin_leak_waf_bypass",
			Title:       fmt.Sprintf("[%s] 源站泄露 → 绕过 CDN/WAF 直打攻击链", a.Name),
			Severity:    vault.SeverityCritical,
			Confidence:  "high",
			BlastRadius: "WAF 防护彻底失效，源站直接暴露在 CC 压测与漏洞利用火力下",
			ChokePoint:  "源站防火墙仅放行 CDN 回源 IP 段（或开启 Authenticated Origin Pulls）+ 补齐 443 默认黑洞",
			RemediationSteps: []string{
				"在云安全组与宿主机防火墙将 :80/:443 入站规则收紧为仅允许 CDN 回源网段",
				"在 Nginx 启用 Cloudflare Authenticated Origin Pulls (ssl_verify_client on)",
				"拆分高敏核心业务与边缘站点证书并补齐 443 default_server 黑洞",
			},
			ServerIDs:   srvIDs,
			ServerNames: srvNames,
			AssetIDs:    []string{a.ID},
			AssetNames:  []string{a.Name},
			Steps:       steps,
			DetectedAt:  now,
			UpdatedAt:   now,
		})
	}

	// -------------------------------------------------------------------------
	// Chain 5: ⑤ Docker 绕过防火墙 → 数据库裸奔链
	// Trigger: Host has Docker NAT bypassing firewall exposing internal DB/Redis/Mongo/Docker API
	// -------------------------------------------------------------------------
	for sid, hsnap := range hostSnaps {
		if hsnap == nil || !hsnap.Reachable {
			continue
		}
		if len(srvByID) > 0 {
			if _, exists := srvByID[sid]; !exists {
				continue
			}
		}
		var bypassedDBs []string
		var ports []int
		for _, nb := range hsnap.NetworkBoundary {
			procHint := nb.Process
			if nb.Process == "docker-nat" && nb.DockerContainer != "" {
				procHint = nb.DockerContainer
			}
			_, treatAsHigh := isHighRiskInternalBoundaryPort(nb.Port, procHint, nb.ExpectedAllowed)
			if nb.BypassFirewall && (treatAsHigh || (nb.PublicReachable == "open" && !nb.ExpectedAllowed)) {
				if !slices.Contains(ports, nb.Port) {
					bypassedDBs = append(bypassedDBs, fmt.Sprintf(":%d %s (%s)", nb.Port, nb.ServiceLabel, nb.DockerContainer))
					ports = append(ports, nb.Port)
				}
			}
		}
		if len(bypassedDBs) == 0 {
			continue
		}
		chains = append(chains, vault.AttackChainFinding{
			ID:          "chain-docker-db-" + sid,
			ChainType:   "docker_bypass_db_exposure",
			Title:       fmt.Sprintf("[%s] Docker NAT 绕过防火墙 → 数据库/高敏口裸奔攻击链", hsnap.ServerName),
			Severity:    vault.SeverityCritical,
			Confidence:  "high",
			BlastRadius: "全量业务数据被拖库、篡改或勒索加密",
			ChokePoint:  "容器内部端口改为仅绑定 127.0.0.1 或私有 Docker 网络 + 四方网络边界自动对账",
			RemediationSteps: []string{
				fmt.Sprintf("立即将容器映射端口（%s）改为 127.0.0.1:<port>:<port> 或取消宿主机端口发布", strings.Join(bypassedDBs, "、")),
				"在宿主机 iptables DOCKER-USER 链增加公网入站拒绝规则，杜绝 Docker 自动放行绕过 UFW/firewalld",
				"轮换可能已暴露数据库或 Redis 的访问凭据并核查异常连接日志",
			},
			ServerIDs:   []string{sid},
			ServerNames: []string{hsnap.ServerName},
			Steps: []vault.AttackChainStep{
				{
					Stage:      "bypass",
					Layer:      "network",
					Title:      "Docker 自动插入 iptables DOCKER NAT 链绕过宿主机防火墙",
					Evidence:   fmt.Sprintf("宿主机防火墙未放行，但 Docker NAT 将 %s 暴露至 0.0.0.0", strings.Join(bypassedDBs, "、")),
					SourceRule: "biz_docker_bypass_firewall",
				},
				{
					Stage:      "impact",
					Layer:      "network",
					Title:      "数据库 / 缓存 / 内部控制口面临公网爆破与未授权访问",
					Evidence:   fmt.Sprintf("涉及端口: %v", ports),
					SourceRule: "biz_internal_port_public",
				},
			},
			DetectedAt: now,
			UpdatedAt:  now,
		})
	}

	sort.Slice(chains, func(i, j int) bool {
		if chains[i].Severity != chains[j].Severity {
			return chains[i].Severity == vault.SeverityCritical
		}
		return chains[i].ID < chains[j].ID
	})

	// Convert synthesized chains into BusinessSecurityEvents so they sync to AlertCenter + Webhook + QQBot!
	var chainEvents []vault.BusinessSecurityEvent
	for _, ch := range chains {
		srvID := ""
		srvName := ""
		if len(ch.ServerIDs) > 0 {
			srvID = ch.ServerIDs[0]
		}
		if len(ch.ServerNames) > 0 {
			srvName = ch.ServerNames[0]
		}
		assetID := ""
		assetName := ""
		if len(ch.AssetIDs) > 0 {
			assetID = ch.AssetIDs[0]
		}
		if len(ch.AssetNames) > 0 {
			assetName = ch.AssetNames[0]
		}
		var stepEvidences []string
		for i, st := range ch.Steps {
			stepEvidences = append(stepEvidences, fmt.Sprintf("%d) %s: %s", i+1, st.Title, st.Evidence))
		}
		chainEvents = append(chainEvents, vault.BusinessSecurityEvent{
			DedupKey:        "bizchain|" + ch.ID,
			Scope:           "attack_chain",
			Layer:           "cross_layer",
			AssetID:         assetID,
			AssetName:       assetName,
			ServerID:        srvID,
			ServerName:      srvName,
			Category:        "attack_chain",
			RuleKind:        "biz_attack_chain_detected",
			RuleName:        "跨层组合攻击链形成告警",
			Severity:        ch.Severity,
			Status:          vault.AlertStatusFiring,
			Title:           ch.Title,
			Summary:         fmt.Sprintf("爆炸半径：%s", ch.BlastRadius),
			MetricText:      fmt.Sprintf("%d 环串联", len(ch.Steps)),
			DataSource:      "attack_chain_synthesizer",
			ChokePoint:      ch.ChokePoint,
			RemediationHint: strings.Join(ch.RemediationSteps, "；"),
			HitCount:        1,
			EvidenceSamples: stepEvidences,
			FirstSeenAt:     now,
			LastSeenAt:      now,
		})
	}

	return chains, chainEvents
}

func dedupeSlice(in []string) []string {
	out := make([]string, 0, len(in))
	seen := make(map[string]bool, len(in))
	for _, s := range in {
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}
