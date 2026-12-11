package business

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/icaruszezen/ServerNeedSafe/internal/vault"
)

// DualVerifyRequest configures a post-remediation Positive + Negative dual verification run.
type DualVerifyRequest struct {
	TriggerSource         string   `json:"trigger_source,omitempty"` // manual_business, manual_event, manual_chain, approval_auto, approval_manual, mcp
	ApprovalID            string   `json:"approval_id,omitempty"`
	AssetIDs              []string `json:"asset_ids,omitempty"`
	ServerIDs             []string `json:"server_ids,omitempty"`
	EventIDs              []string `json:"event_ids,omitempty"`
	ChainIDs              []string `json:"chain_ids,omitempty"`
	IncludeActiveMutation bool     `json:"include_active_mutation,omitempty"`
	AutoResolve           bool     `json:"auto_resolve,omitempty"`
	AllowedServerIDs      []string `json:"-"` // Optional MCP token scope
	ClientIP              string   `json:"-"`
}

// PreFlightGateRequest configures a read-only pre-release security gate evaluation.
type PreFlightGateRequest struct {
	AssetIDs              []string `json:"asset_ids,omitempty"`
	ServerIDs             []string `json:"server_ids,omitempty"`
	Refresh               *bool    `json:"refresh,omitempty"` // Default true: execute fresh live read-only probes
	Strict                bool     `json:"strict,omitempty"`  // When true, any warning also fails the gate
	IncludeActiveMutation bool     `json:"include_active_mutation,omitempty"`
	AllowedServerIDs      []string `json:"-"`
}

// RunDualVerification executes a structured Positive (business liveness, zero regression) +
// Negative (targeted security-rule fix confirmation) dual verification workflow and persists the report.
func (s *Service) RunDualVerification(ctx context.Context, req DualVerifyRequest) (*vault.DualVerificationReport, error) {
	if s.store == nil || !s.store.IsReady() {
		return nil, vault.ErrVaultNotInit
	}
	cfg, err := s.store.GetBusinessSettings()
	if err != nil {
		return nil, err
	}
	servers, _ := s.store.ListServers()
	srvByID := make(map[string]vault.ServerView, len(servers))
	for _, srv := range servers {
		srvByID[srv.ID] = srv
	}
	assetByID := make(map[string]vault.BusinessAsset, len(cfg.Assets))
	for _, a := range cfg.Assets {
		assetByID[a.ID] = a
	}

	rtBefore := s.store.GetBusinessRuntimeState()
	started := time.Now().UTC()

	triggerSrc := strings.TrimSpace(req.TriggerSource)
	if triggerSrc == "" {
		triggerSrc = "manual_business"
	}

	// Build allowed apex domain set for scoped CT event authorization
	allowedApexes := make(map[string]bool)
	for _, a := range cfg.Assets {
		if len(req.AllowedServerIDs) > 0 && !assetWithinServerScope(a, req.AllowedServerIDs) {
			continue
		}
		for _, d := range a.Domains {
			if ap := ExtractApexDomain(d); ap != "" {
				allowedApexes[ap] = true
			}
		}
	}

	// 1. Resolve target assets, servers, events, and attack chains (enforcing AllowedServerIDs across ALL dimensions)
	targetAssetIDs := make([]string, 0, len(req.AssetIDs))
	targetServerIDs := make([]string, 0, len(req.ServerIDs))
	targetEventIDs := make([]string, 0, len(req.EventIDs))
	targetChainIDs := make([]string, 0, len(req.ChainIDs))
	explicitBackupTargetIDs := make([]string, 0)
	explicitCTApexes := make([]string, 0)

	addAsset := func(aid string) {
		aid = strings.TrimSpace(aid)
		if aid == "" || slices.Contains(targetAssetIDs, aid) {
			return
		}
		if a, ok := assetByID[aid]; ok {
			if len(req.AllowedServerIDs) > 0 && !assetWithinServerScope(a, req.AllowedServerIDs) {
				return
			}
			targetAssetIDs = append(targetAssetIDs, aid)
			if a.ServerID != "" && !slices.Contains(targetServerIDs, a.ServerID) {
				targetServerIDs = append(targetServerIDs, a.ServerID)
			}
		}
	}
	addServer := func(sid string) {
		sid = strings.TrimSpace(sid)
		if sid == "" || slices.Contains(targetServerIDs, sid) {
			return
		}
		if len(req.AllowedServerIDs) > 0 && !slices.Contains(req.AllowedServerIDs, sid) {
			return
		}
		if _, ok := srvByID[sid]; ok {
			targetServerIDs = append(targetServerIDs, sid)
		}
	}

	chainByIDBefore := make(map[string]vault.AttackChainFinding, len(rtBefore.AttackChains))
	for _, ch := range rtBefore.AttackChains {
		chainByIDBefore[ch.ID] = ch
	}
	chainWithinScope := func(ch vault.AttackChainFinding) bool {
		if len(req.AllowedServerIDs) == 0 {
			return true
		}
		for _, sid := range ch.ServerIDs {
			if sid != "" && !slices.Contains(req.AllowedServerIDs, sid) {
				return false
			}
		}
		for _, aid := range ch.AssetIDs {
			if a, ok := assetByID[aid]; ok && !assetWithinServerScope(a, req.AllowedServerIDs) {
				return false
			}
		}
		return true
	}
	eventWithinScope := func(ev vault.BusinessSecurityEvent) bool {
		if len(req.AllowedServerIDs) == 0 {
			return true
		}
		if ev.ServerID != "" && !slices.Contains(req.AllowedServerIDs, ev.ServerID) {
			return false
		}
		if ev.AssetID != "" {
			if a, ok := assetByID[ev.AssetID]; !ok || !assetWithinServerScope(a, req.AllowedServerIDs) {
				return false
			}
		}
		if ev.Scope == "ct" {
			apex := strings.ToLower(strings.TrimSpace(ev.AssetName))
			if apex == "" && strings.HasPrefix(ev.DedupKey, "bizct|") {
				parts := strings.Split(ev.DedupKey, "|")
				if len(parts) >= 2 {
					apex = strings.ToLower(strings.TrimSpace(parts[1]))
				}
			}
			return apex != "" && allowedApexes[apex]
		}
		if ev.Scope == "attack_chain" {
			cid := strings.TrimPrefix(ev.DedupKey, "bizchain|")
			if ch, ok := chainByIDBefore[cid]; ok {
				return chainWithinScope(ch)
			}
			return false
		}
		return ev.ServerID != "" || ev.AssetID != ""
	}

	for _, id := range req.AssetIDs {
		addAsset(id)
	}
	for _, id := range req.ServerIDs {
		addServer(id)
	}

	// Resolve events -> infer associated asset/server/backup/ct target (rejecting unauthorized events)
	eventByIDBefore := make(map[string]vault.BusinessSecurityEvent, len(rtBefore.Events))
	for _, ev := range rtBefore.Events {
		eventByIDBefore[ev.ID] = ev
	}
	for _, eid := range req.EventIDs {
		eid = strings.TrimSpace(eid)
		if ev, ok := eventByIDBefore[eid]; ok {
			if !eventWithinScope(ev) {
				return nil, fmt.Errorf("%w: 无权复验事件 %s（超出令牌作用域）", vault.ErrForbidden, eid)
			}
			if !slices.Contains(targetEventIDs, eid) {
				targetEventIDs = append(targetEventIDs, eid)
			}
			if ev.Scope == "backup" && strings.HasPrefix(ev.DedupKey, "bizbak|") {
				parts := strings.Split(ev.DedupKey, "|")
				if len(parts) >= 2 && parts[1] != "" && !slices.Contains(explicitBackupTargetIDs, parts[1]) {
					explicitBackupTargetIDs = append(explicitBackupTargetIDs, parts[1])
				}
			} else if ev.Scope == "ct" {
				apex := strings.ToLower(strings.TrimSpace(ev.AssetName))
				if apex == "" && strings.HasPrefix(ev.DedupKey, "bizct|") {
					parts := strings.Split(ev.DedupKey, "|")
					if len(parts) >= 2 {
						apex = strings.ToLower(strings.TrimSpace(parts[1]))
					}
				}
				if apex != "" && !slices.Contains(explicitCTApexes, apex) {
					explicitCTApexes = append(explicitCTApexes, apex)
				}
			} else {
				if ev.AssetID != "" {
					addAsset(ev.AssetID)
				}
				if ev.ServerID != "" {
					addServer(ev.ServerID)
				}
			}
		}
	}

	// Resolve attack chains -> infer associated assets/servers (rejecting unauthorized chains)
	for _, cid := range req.ChainIDs {
		cid = strings.TrimSpace(cid)
		if ch, ok := chainByIDBefore[cid]; ok {
			if !chainWithinScope(ch) {
				return nil, fmt.Errorf("%w: 无权复验攻击链 %s（超出令牌作用域）", vault.ErrForbidden, cid)
			}
			if !slices.Contains(targetChainIDs, cid) {
				targetChainIDs = append(targetChainIDs, cid)
			}
			for _, aid := range ch.AssetIDs {
				addAsset(aid)
			}
			for _, sid := range ch.ServerIDs {
				addServer(sid)
			}
		}
	}

	// If servers were targeted (e.g., from an Approval), also include enabled assets hosted on those servers!
	for _, sid := range targetServerIDs {
		for _, a := range cfg.Assets {
			if a.Enabled && a.ServerID == sid {
				addAsset(a.ID)
			}
		}
	}

	if len(targetAssetIDs) == 0 && len(targetServerIDs) == 0 && len(explicitBackupTargetIDs) == 0 && len(explicitCTApexes) == 0 {
		return nil, fmt.Errorf("%w: 请至少指定一个目标业务资产、服务器、事件或攻击链进行双复验", vault.ErrInvalidInput)
	}

	// Collect active events within target scope BEFORE re-inspection (excluding unrelated backup/ct events from implicit sweeps)
	var scopedEventsBefore []vault.BusinessSecurityEvent
	seenScopedEv := make(map[string]bool)
	for _, eid := range targetEventIDs {
		if ev, ok := eventByIDBefore[eid]; ok {
			scopedEventsBefore = append(scopedEventsBefore, ev)
			seenScopedEv[ev.ID] = true
		}
	}
	for _, ev := range rtBefore.Events {
		if ev.Status == vault.AlertStatusResolved || seenScopedEv[ev.ID] {
			continue
		}
		if ev.Scope == "backup" || ev.Scope == "ct" {
			continue
		}
		if !eventWithinScope(ev) {
			continue
		}
		if (ev.AssetID != "" && slices.Contains(targetAssetIDs, ev.AssetID)) ||
			(ev.ServerID != "" && slices.Contains(targetServerIDs, ev.ServerID)) {
			scopedEventsBefore = append(scopedEventsBefore, ev)
			seenScopedEv[ev.ID] = true
		}
	}

	beforeSummary := fmt.Sprintf("复验前：涉及 %d 个业务资产、%d 台主机，活跃安全事件 %d 条，目标攻击链 %d 条",
		len(targetAssetIDs), len(targetServerIDs), len(scopedEventsBefore), len(targetChainIDs))

	// 2. Run fresh live inspections (waiting on any in-flight sweep, surfacing real probe errors,
	// and deferring stateful alert auto-closure strictly until Step 5 when BOTH Positive and Negative pass!)
	verifyOpts := inspectOpts{
		suppressStatefulClose: true,
		waitInFlight:          true,
		returnProbeError:      true,
	}
	var inspectErrors []string
	for _, sid := range targetServerIDs {
		if ctx.Err() != nil {
			inspectErrors = append(inspectErrors, fmt.Sprintf("主机巡检被超时/取消中断: %v", ctx.Err()))
			break
		}
		srv := srvByID[sid]
		if hs, hErr := s.inspectHostWithOpts(ctx, srv, req.AllowedServerIDs, verifyOpts); hErr != nil {
			inspectErrors = append(inspectErrors, fmt.Sprintf("主机 %s 巡检失败: %v", srv.Name, hErr))
		} else if hs == nil || !hs.Reachable {
			inspectErrors = append(inspectErrors, fmt.Sprintf("主机 %s 不可达，无法完成实态复验", srv.Name))
		}
	}
	for _, aid := range targetAssetIDs {
		if ctx.Err() != nil {
			inspectErrors = append(inspectErrors, fmt.Sprintf("业务巡检被超时/取消中断: %v", ctx.Err()))
			break
		}
		asset := assetByID[aid]
		if !asset.Enabled {
			continue
		}
		doActive := req.IncludeActiveMutation && asset.ActiveMutationProbe
		if !doActive && asset.ActiveMutationProbe {
			for _, ev := range scopedEventsBefore {
				if ev.AssetID == aid && (ev.RuleKind == "biz_gateway_bypass_risk" || ev.RuleKind == "biz_gateway_xff_spoof" || ev.RuleKind == "biz_cms_hardening_risk") {
					doActive = true
					break
				}
			}
		}
		if asnap, aErr := s.inspectAssetWithOpts(ctx, asset, true, doActive, true, req.AllowedServerIDs, verifyOpts); aErr != nil {
			inspectErrors = append(inspectErrors, fmt.Sprintf("业务 %s 巡检失败: %v", asset.Name, aErr))
		} else if asnap != nil && asnap.Error != "" {
			inspectErrors = append(inspectErrors, fmt.Sprintf("业务 %s 采集存在异常: %s", asset.Name, asnap.Error))
		}
	}
	for _, tid := range explicitBackupTargetIDs {
		if ctx.Err() != nil {
			inspectErrors = append(inspectErrors, fmt.Sprintf("备份巡检超时中断: %v", ctx.Err()))
			break
		}
		snaps, bErr := s.InspectBackupsNow(ctx, tid)
		if bErr != nil {
			inspectErrors = append(inspectErrors, fmt.Sprintf("备份任务 %s 复测失败: %v", tid, bErr))
		} else if len(snaps) > 0 && snaps[0].Status == "error" {
			inspectErrors = append(inspectErrors, fmt.Sprintf("备份任务 %s 采集报错: %s", snaps[0].TargetName, snaps[0].Error))
		}
	}
	if len(explicitCTApexes) > 0 {
		if ctx.Err() != nil {
			inspectErrors = append(inspectErrors, fmt.Sprintf("CT 复测超时中断: %v", ctx.Err()))
		} else {
			ctSnaps, ctErr := s.RunCTScanNow(ctx, explicitCTApexes)
			if ctErr != nil {
				inspectErrors = append(inspectErrors, fmt.Sprintf("CT 日志复测失败: %v", ctErr))
			} else {
				for _, cs := range ctSnaps {
					if cs != nil && cs.Error != "" {
						inspectErrors = append(inspectErrors, fmt.Sprintf("域名 %s CT 日志拉取报错: %s", cs.ApexDomain, cs.Error))
					}
				}
			}
		}
	}
	// Evaluate fresh attack chains in-memory without prematurely auto-resolving chain alerts before verdict!
	freshChains := s.recomputeAttackChainsWithOpts(true, nil, nil)
	rtAfter := s.store.GetBusinessRuntimeState()

	// 3. Evaluate POSITIVE checks (business normal pages / health endpoints / loopback / runtime -> zero regression)
	var posChecks []vault.DualVerificationCheckItem
	for _, aid := range targetAssetIDs {
		asset := assetByID[aid]
		if !asset.Enabled || asset.Kind == vault.BusinessKindRetired {
			continue
		}
		asnap := rtAfter.AssetSnapshots[aid]
		prevSnap := rtBefore.AssetSnapshots[aid]
		if asnap == nil {
			posChecks = append(posChecks, vault.DualVerificationCheckItem{
				Direction: "positive",
				Kind:      "asset_snapshot",
				Target:    asset.Name,
				Title:     fmt.Sprintf("[%s] 业务实时快照采集", asset.Name),
				Passed:    false,
				Detail:    "复验后未获取到有效业务快照",
			})
			continue
		}

		// Public site / health endpoint liveness
		if asnap.Site.Configured {
			passed := asnap.Site.Reachable && asnap.Site.APIStatusOK && (!asset.CheckHomepage || asnap.Site.HomepageOK)
			beforeStr := "未知"
			if prevSnap != nil && prevSnap.Site.Configured {
				beforeStr = fmt.Sprintf("HTTP %d (%dms)", prevSnap.Site.StatusCode, prevSnap.Site.LatencyMs)
			}
			afterStr := fmt.Sprintf("HTTP %d (%dms)", asnap.Site.StatusCode, asnap.Site.LatencyMs)
			if !asnap.Site.Reachable {
				afterStr = fallbackString(asnap.Site.Error, "不可达")
			}
			detail := fmt.Sprintf("公网业务探活 %s 返回 %s（正常业务零误伤）", asnap.Site.URL, afterStr)
			if !passed {
				detail = fmt.Sprintf("正向探活失败：%s 返回 %s，请检查修复配置是否误伤正常业务流量", asnap.Site.URL, afterStr)
			}
			posChecks = append(posChecks, vault.DualVerificationCheckItem{
				Direction:   "positive",
				Kind:        "site_health",
				Target:      asset.Name,
				Title:       fmt.Sprintf("[%s] 对外业务页面与健康接口探活", asset.Name),
				Passed:      passed,
				BeforeState: beforeStr,
				AfterState:  afterStr,
				Detail:      detail,
				DurationMs:  asnap.Site.LatencyMs,
			})
		}

		// Localhost loopback liveness
		if asnap.Loopback.Checked {
			passed := asnap.Loopback.Reachable && asnap.Loopback.APIStatusOK
			afterStr := fmt.Sprintf("HTTP %d (%dms)", asnap.Loopback.StatusCode, asnap.Loopback.LatencyMs)
			if !asnap.Loopback.Reachable {
				afterStr = fallbackString(asnap.Loopback.Error, "不可达")
			}
			posChecks = append(posChecks, vault.DualVerificationCheckItem{
				Direction:  "positive",
				Kind:       "loopback_health",
				Target:     asset.Name,
				Title:      fmt.Sprintf("[%s] 本机回环接口探活", asset.Name),
				Passed:     passed,
				AfterState: afterStr,
				Detail:     fmt.Sprintf("回环 %s 返回 %s", asnap.Loopback.URL, afterStr),
				DurationMs: asnap.Loopback.LatencyMs,
			})
		}

		// Container / Systemd runtime check (must also fail when SSH collection errored!)
		if asset.ContainerName != "" || asset.ServiceName != "" {
			passed := asnap.Error == "" && asnap.FaultDomain != vault.BusinessFaultContainerDown && asnap.FaultDomain != vault.BusinessFaultServiceDown
			afterStr := string(asnap.FaultDomain)
			if asnap.Error != "" {
				afterStr = asnap.Error
			} else if asnap.Container.Found {
				afterStr = fmt.Sprintf("container=%s (running=%v)", asnap.Container.State, asnap.Container.Running)
			}
			posChecks = append(posChecks, vault.DualVerificationCheckItem{
				Direction:  "positive",
				Kind:       "runtime_health",
				Target:     asset.Name,
				Title:      fmt.Sprintf("[%s] 容器 / 守护进程运行态", asset.Name),
				Passed:     passed,
				AfterState: afterStr,
				Detail:     fallbackString(asnap.Error, asnap.FaultSummary),
			})
		}
	}

	// ALWAYS verify host SSH reachability for every target server (even when web assets exist on the same host)
	// so a remediation that locks out SSH can NEVER pass positive verification!
	for _, sid := range targetServerIDs {
		hs := rtAfter.HostSnapshots[sid]
		srv := srvByID[sid]
		passed := hs != nil && hs.Reachable
		afterStr := "SSH 在线可达"
		if !passed {
			afterStr = "主机不可达"
			if hs != nil && hs.Error != "" {
				afterStr = hs.Error
			}
		}
		posChecks = append(posChecks, vault.DualVerificationCheckItem{
			Direction:  "positive",
			Kind:       "host_reachability",
			Target:     srv.Name,
			Title:      fmt.Sprintf("[%s] 主机 SSH 与核心服务连通性", srv.Name),
			Passed:     passed,
			AfterState: afterStr,
			Detail:     "确认修复变更后主机管理通道保持可达",
		})
	}
	if len(posChecks) == 0 {
		for _, tid := range explicitBackupTargetIDs {
			bs := rtAfter.BackupSnapshots[tid]
			passed := bs != nil && bs.Status != "error"
			afterStr := "备份采集通道正常"
			tName := tid
			if bs != nil && bs.TargetName != "" {
				tName = bs.TargetName
			}
			if !passed {
				afterStr = "备份采集失败"
				if bs != nil && bs.Error != "" {
					afterStr = bs.Error
				}
			}
			posChecks = append(posChecks, vault.DualVerificationCheckItem{
				Direction:  "positive",
				Kind:       "backup_probe_health",
				Target:     tName,
				Title:      "备份任务实态采集通道连通性",
				Passed:     passed,
				AfterState: afterStr,
				Detail:     "确认备份主机 SSH 通道与目录巡检正常返回",
			})
		}
		for _, apex := range explicitCTApexes {
			cs := rtAfter.CTSnapshots[apex]
			passed := cs != nil && cs.Error == ""
			afterStr := "CT 日志接口可达"
			if !passed {
				afterStr = "CT 日志拉取失败"
				if cs != nil && cs.Error != "" {
					afterStr = cs.Error
				}
			}
			posChecks = append(posChecks, vault.DualVerificationCheckItem{
				Direction:  "positive",
				Kind:       "ct_probe_health",
				Target:     apex,
				Title:      fmt.Sprintf("[%s] 外部 CT 日志查询可用性", apex),
				Passed:     passed,
				AfterState: afterStr,
				Detail:     "确认 crt.sh 日志拉取与 JSON 解析成功",
			})
		}
	}

	// 4. Evaluate NEGATIVE checks (targeted verification that triggered vulnerabilities/chains are remediated)
	var negChecks []vault.DualVerificationCheckItem
	checkedNegKeys := make(map[string]bool)

	addNegCheck := func(dedup string, item vault.DualVerificationCheckItem) {
		if checkedNegKeys[dedup] {
			return
		}
		checkedNegKeys[dedup] = true
		negChecks = append(negChecks, item)
	}

	// 4a. Check every scoped event's exact rule
	for _, ev := range scopedEventsBefore {
		item := evaluateNegativeRuleCheck(ev, rtBefore, rtAfter, freshChains, chainByIDBefore)
		addNegCheck("ev|"+ev.DedupKey, item)
	}

	// 4b. Check explicitly requested attack chains (require every involved host to be reachable!)
	activeChainSet := make(map[string]bool, len(freshChains))
	for _, ch := range freshChains {
		activeChainSet[ch.ID] = true
	}
	for _, cid := range targetChainIDs {
		ch := chainByIDBefore[cid]
		allHostsReachable := true
		for _, sid := range ch.ServerIDs {
			hs := rtAfter.HostSnapshots[sid]
			if hs == nil || !hs.Reachable {
				allHostsReachable = false
				break
			}
		}
		broken := allHostsReachable && !activeChainSet[cid]
		afterState := "攻击链已阻断清零"
		detail := fmt.Sprintf("跨层攻击链「%s」在复验后已不再成立", ch.Title)
		if !allHostsReachable {
			afterState = "关联主机不可达，无法确认攻击链已阻断"
			detail = fmt.Sprintf("跨层攻击链「%s」关联主机复验时不可达，拒绝判定为已阻断", ch.Title)
		} else if activeChainSet[cid] {
			afterState = "攻击链仍处于触发状态"
			detail = fmt.Sprintf("跨层攻击链「%s」复验后仍然存在，请核对最优阻断点：%s", ch.Title, ch.ChokePoint)
		}
		addNegCheck("chain|"+cid, vault.DualVerificationCheckItem{
			Direction:   "negative",
			Kind:        "attack_chain_broken",
			Target:      ch.Title,
			Title:       fmt.Sprintf("跨层攻击链阻断复验：%s", ch.Title),
			Passed:      broken,
			BeforeState: "攻击链成立 (" + string(ch.Severity) + ")",
			AfterState:  afterState,
			Detail:      detail,
		})
	}

	// 4c. If no prior active events/chains existed (clean baseline manual re-verify), run core negative baseline checks!
	if len(negChecks) == 0 {
		for _, sid := range targetServerIDs {
			hs := rtAfter.HostSnapshots[sid]
			srv := srvByID[sid]
			if hs == nil || !hs.Reachable {
				addNegCheck("host|"+sid+"|unreach", vault.DualVerificationCheckItem{
					Direction:  "negative",
					Kind:       "host_posture_unreachable",
					Target:     srv.Name,
					Title:      fmt.Sprintf("[%s] 主机纵深负向基线采集", srv.Name),
					Passed:     false,
					AfterState: "主机不可达",
					Detail:     "主机 SSH 不可达，无法验证端口/权限/黑洞等负向安全基线",
				})
				continue
			}
			if hs.Blackhole443.Checked {
				addNegCheck("host|"+sid+"|443", vault.DualVerificationCheckItem{
					Direction:  "negative",
					Kind:       "biz_443_blackhole_missing",
					Target:     srv.Name,
					Title:      fmt.Sprintf("[%s] 公网 IP :443 无/随机 SNI 黑洞拦截", srv.Name),
					Passed:     hs.Blackhole443.Status != "leaked" && hs.Blackhole443.Status != "error" && hs.Blackhole443.Status != "unchecked",
					AfterState: hs.Blackhole443.Status,
					Detail:     fallbackString(hs.Blackhole443.Detail, "443 黑洞已阻断无效 SNI 握手"),
				})
			}
			addNegCheck("host|"+sid+"|priv", vault.DualVerificationCheckItem{
				Direction:  "negative",
				Kind:       "biz_privilege_inversion",
				Target:     srv.Name,
				Title:      fmt.Sprintf("[%s] UID=0 权限倒挂清零核验", srv.Name),
				Passed:     len(hs.PrivilegeInversions) == 0,
				AfterState: fmt.Sprintf("%d 处倒挂", len(hs.PrivilegeInversions)),
				Detail:     "确认无非 root 可写可执行文件或凭据泄露配置",
			})
			dockerBypass := 0
			for _, nb := range hs.NetworkBoundary {
				if nb.BypassFirewall {
					dockerBypass++
				}
			}
			addNegCheck("host|"+sid+"|docker", vault.DualVerificationCheckItem{
				Direction:  "negative",
				Kind:       "biz_docker_bypass_firewall",
				Target:     srv.Name,
				Title:      fmt.Sprintf("[%s] Docker NAT 绕过防火墙清零核验", srv.Name),
				Passed:     dockerBypass == 0,
				AfterState: fmt.Sprintf("%d 个绕过端口", dockerBypass),
				Detail:     "确认无容器绕过宿主机防火墙暴露高敏端口",
			})
			if hs.SSHDPosture.Checked {
				addNegCheck("host|"+sid+"|sshd", vault.DualVerificationCheckItem{
					Direction:  "negative",
					Kind:       "biz_sshd_effective_weak",
					Target:     srv.Name,
					Title:      fmt.Sprintf("[%s] sshd -T 生效强认证基线核验", srv.Name),
					Passed:     len(hs.SSHDPosture.WeakFindings) == 0,
					AfterState: fmt.Sprintf("%d 项弱配置", len(hs.SSHDPosture.WeakFindings)),
					Detail:     "确认 sshd -T 生效配置禁用密码与空密码认证",
				})
			}
		}
		for _, aid := range targetAssetIDs {
			asset := assetByID[aid]
			asnap := rtAfter.AssetSnapshots[aid]
			if asnap == nil {
				continue
			}
			if asset.BehindCDN && asnap.Site.OriginDirect != nil && asnap.Site.OriginDirect.Checked {
				addNegCheck("asset|"+aid+"|cdn", vault.DualVerificationCheckItem{
					Direction:  "negative",
					Kind:       "biz_cdn_origin_bypass",
					Target:     asset.Name,
					Title:      fmt.Sprintf("[%s] CDN 源站直连拦截核验", asset.Name),
					Passed:     !asnap.Site.OriginDirect.DirectBypass,
					AfterState: fallbackString(asnap.Site.OriginDirect.Detail, "已阻断直连"),
					Detail:     "验证直接向源站 IP 发送 Host 请求已被拦截",
				})
			}
			if asnap.GatewayAudit != nil && asnap.GatewayAudit.Checked && asnap.Error == "" {
				gwOK := !asnap.GatewayAudit.XFFAppendRisk && !hasAnyMutationBypass(asnap.GatewayAudit.ActiveMutationResults) &&
					len(asnap.GatewayAudit.SensitivePathsUnblocked) == 0 && !asnap.GatewayAudit.UploadExecRisk &&
					len(asnap.GatewayAudit.CaseInsensitiveBypassRisk) == 0 && len(asnap.GatewayAudit.BaotaOverwriteRisk) == 0
				addNegCheck("asset|"+aid+"|gw", vault.DualVerificationCheckItem{
					Direction:  "negative",
					Kind:       "biz_gateway_bypass_risk",
					Target:     asset.Name,
					Title:      fmt.Sprintf("[%s] 反代网关解析一致性与 XFF 拦截核验", asset.Name),
					Passed:     gwOK,
					AfterState: asnap.GatewayAudit.Summary,
					Detail:     "核验 .git/.env 拦截、XFF 覆写及主动变异拦截结果",
				})
			}
		}
		if len(negChecks) == 0 && len(inspectErrors) == 0 && len(targetAssetIDs) > 0 && len(targetServerIDs) == 0 {
			addNegCheck("standalone|baseline", vault.DualVerificationCheckItem{
				Direction:  "negative",
				Kind:       "standalone_baseline",
				Target:     assetByID[targetAssetIDs[0]].Name,
				Title:      "纯外部站点基线核验（无关联主机与历史风险事件）",
				Passed:     true,
				Skipped:    true,
				AfterState: "无活跃风险项",
				Detail:     "该资产未绑定宿主机/CDN/白盒反代且无待清除安全事件",
			})
		}
	}

	posPassed := len(posChecks) > 0
	for _, c := range posChecks {
		if !c.Skipped && !c.Passed {
			posPassed = false
			break
		}
	}
	negPassed := len(negChecks) > 0
	for _, c := range negChecks {
		if !c.Skipped && !c.Passed {
			negPassed = false
			break
		}
	}

	status := "failed"
	switch {
	case len(inspectErrors) == 0 && posPassed && negPassed:
		status = "passed"
	case posPassed || negPassed:
		status = "partial"
	default:
		status = "failed"
	}

	// 5. Auto-resolve linked events & AlertCenter alerts ONLY when BOTH positive AND negative pass cleanly with zero probe errors!
	var autoResolved []string
	if req.AutoResolve && status == "passed" {
		var toResolve []string
		for _, ev := range scopedEventsBefore {
			if ev.Status != vault.AlertStatusResolved {
				toResolve = append(toResolve, ev.ID)
			}
		}
		if len(toResolve) > 0 {
			autoResolved = s.store.ResolveBusinessEventsByIDs(toResolve, req.ClientIP)
		}
		s.recomputeAndDispatchAttackChains()
	}

	completed := time.Now().UTC()
	posOKCnt, negOKCnt := 0, 0
	for _, c := range posChecks {
		if c.Passed {
			posOKCnt++
		}
	}
	for _, c := range negChecks {
		if c.Passed {
			negOKCnt++
		}
	}
	afterSummary := fmt.Sprintf("复验后：正向业务探活 %d/%d 通过，负向安全复测 %d/%d 通过", posOKCnt, len(posChecks), negOKCnt, len(negChecks))
	if len(autoResolved) > 0 {
		afterSummary += fmt.Sprintf("，已自动关闭 %d 条关联事件与告警", len(autoResolved))
	}

	report := vault.DualVerificationReport{
		ID:                   "dver-" + uuid.NewString()[:8],
		TriggerSource:        triggerSrc,
		ApprovalID:           strings.TrimSpace(req.ApprovalID),
		AssetIDs:             targetAssetIDs,
		ServerIDs:            targetServerIDs,
		EventIDs:             targetEventIDs,
		ChainIDs:             targetChainIDs,
		Status:               status,
		PositivePassed:       posPassed,
		NegativePassed:       negPassed,
		PositiveChecks:       posChecks,
		NegativeChecks:       negChecks,
		BeforeSummary:        beforeSummary,
		AfterSummary:         afterSummary,
		AutoResolveRequested: req.AutoResolve,
		AutoResolvedEvents:   autoResolved,
		StartedAt:            started,
		CompletedAt:          completed,
		DurationMs:           max(1, completed.Sub(started).Milliseconds()),
		Error:                strings.Join(inspectErrors, "；"),
	}
	s.store.RecordDualVerificationReport(report)
	return &report, nil
}

func evaluateNegativeRuleCheck(
	ev vault.BusinessSecurityEvent,
	rtBefore *vault.BusinessRuntimeState,
	rtAfter *vault.BusinessRuntimeState,
	freshChains []vault.AttackChainFinding,
	chainByIDBefore map[string]vault.AttackChainFinding,
) vault.DualVerificationCheckItem {
	target := fallbackString(ev.AssetName, ev.ServerName)
	beforeState := fallbackString(ev.MetricText, ev.Summary)
	if beforeState == "" {
		beforeState = "告警触发中"
	}

	hsnapAfter := rtAfter.HostSnapshots[ev.ServerID]
	asnapAfter := rtAfter.AssetSnapshots[ev.AssetID]

	switch ev.RuleKind {
	case "biz_443_blackhole_missing":
		passed := hsnapAfter != nil && hsnapAfter.Reachable && hsnapAfter.Blackhole443.Checked &&
			hsnapAfter.Blackhole443.Status != "leaked" && hsnapAfter.Blackhole443.Status != "error" && hsnapAfter.Blackhole443.Status != "unchecked"
		after := "未检测到"
		if hsnapAfter != nil {
			after = fmt.Sprintf("status=%s (%s)", hsnapAfter.Blackhole443.Status, hsnapAfter.Blackhole443.Detail)
		}
		return vault.DualVerificationCheckItem{
			Direction: "negative", Kind: ev.RuleKind, Target: target,
			Title: fmt.Sprintf("[%s] 443 默认黑洞握手拦截复测", target),
			Passed: passed, BeforeState: beforeState, AfterState: after,
			Detail: "无 SNI 与随机 SNI 探测公网 IP:443 必须断开握手且不泄露任何业务 SAN",
		}

	case "biz_cdn_origin_bypass":
		passed := asnapAfter != nil && asnapAfter.Site.OriginDirect != nil && asnapAfter.Site.OriginDirect.Checked && !asnapAfter.Site.OriginDirect.DirectBypass
		after := "未复测"
		if asnapAfter != nil && asnapAfter.Site.OriginDirect != nil {
			after = fallbackString(asnapAfter.Site.OriginDirect.Detail, fmt.Sprintf("direct_bypass=%v", asnapAfter.Site.OriginDirect.DirectBypass))
		}
		return vault.DualVerificationCheckItem{
			Direction: "negative", Kind: ev.RuleKind, Target: target,
			Title: fmt.Sprintf("[%s] CDN 源站直连拦截复测", target),
			Passed: passed, BeforeState: beforeState, AfterState: after,
			Detail: "向源站 IP 携带业务 Host 头直连必须被防火墙/AOP 拦截",
		}

	case "biz_gateway_bypass_risk":
		evidenceValid := asnapAfter != nil && asnapAfter.Error == "" && asnapAfter.GatewayAudit != nil &&
			(asnapAfter.GatewayAudit.ConfigParsed || asnapAfter.ActiveProbeAt != nil)
		passed := evidenceValid &&
			!hasNonXFFMutationBypass(asnapAfter.GatewayAudit.ActiveMutationResults) &&
			len(asnapAfter.GatewayAudit.SensitivePathsUnblocked) == 0 &&
			!asnapAfter.GatewayAudit.UploadExecRisk &&
			len(asnapAfter.GatewayAudit.CaseInsensitiveBypassRisk) == 0 &&
			len(asnapAfter.GatewayAudit.BaotaOverwriteRisk) == 0
		after := "网关配置/变异探针未检出绕过"
		if !evidenceValid {
			after = "未能采集到有效反代配置或主动变异探针结果，无法确认已修复"
		} else if !passed && asnapAfter != nil && asnapAfter.GatewayAudit != nil {
			after = fallbackString(asnapAfter.GatewayAudit.Summary, "仍存在绕过或敏感路径暴露")
		}
		return vault.DualVerificationCheckItem{
			Direction: "negative", Kind: ev.RuleKind, Target: target,
			Title: fmt.Sprintf("[%s] 大小写/双斜杠/敏感路径网关拦截复测", target),
			Passed: passed, BeforeState: beforeState, AfterState: after,
			Detail: "白盒配置与主动变异探针（大小写、双斜杠、.git/.env）需全部返回 403/404 拦截",
		}

	case "biz_gateway_xff_spoof":
		evidenceValid := asnapAfter != nil && asnapAfter.Error == "" && asnapAfter.GatewayAudit != nil &&
			(asnapAfter.GatewayAudit.ConfigParsed || asnapAfter.ActiveProbeAt != nil)
		passed := evidenceValid &&
			!asnapAfter.GatewayAudit.XFFAppendRisk &&
			!hasMutationBypassKind(asnapAfter.GatewayAudit.ActiveMutationResults, "xff_spoof")
		after := "XFF 链已强制覆写"
		if !evidenceValid {
			after = "未能采集到有效反代配置或主动探针结果，无法确认 XFF 风险已清除"
		} else if !passed {
			after = "仍检出 X-Forwarded-For 伪造风险"
		}
		return vault.DualVerificationCheckItem{
			Direction: "negative", Kind: ev.RuleKind, Target: target,
			Title: fmt.Sprintf("[%s] X-Forwarded-For 伪造阻断复测", target),
			Passed: passed, BeforeState: beforeState, AfterState: after,
			Detail: "核验边缘反代已覆写 XFF 头且不再透传客户端伪造值",
		}

	case "biz_trusted_proxies_mismatch":
		var tp *vault.TrustedProxyAudit
		if asnapAfter != nil && asnapAfter.GatewayAudit != nil {
			tp = asnapAfter.GatewayAudit.TrustedProxyAudit
		}
		passed := asnapAfter != nil && asnapAfter.Error == "" && tp != nil && tp.Checked && len(tp.Issues) == 0
		after := "TRUSTED_PROXIES 已与反代/网桥对齐"
		if tp == nil || !tp.Checked {
			after = "未成功采集容器/服务 TRUSTED_PROXIES"
		} else if len(tp.Issues) > 0 {
			after = strings.Join(tp.Issues, "；")
		}
		return vault.DualVerificationCheckItem{
			Direction: "negative", Kind: ev.RuleKind, Target: target,
			Title: fmt.Sprintf("[%s] TRUSTED_PROXIES 跨层对齐复测", target),
			Passed: passed, BeforeState: beforeState, AfterState: after,
			Detail: "核验后端信任代理变量已移除通配符并与实际反代/网桥一致",
		}

	case "biz_privilege_inversion":
		passed := hsnapAfter != nil && hsnapAfter.Reachable && len(hsnapAfter.PrivilegeInversions) == 0
		cnt := -1
		if hsnapAfter != nil {
			cnt = len(hsnapAfter.PrivilegeInversions)
		}
		return vault.DualVerificationCheckItem{
			Direction: "negative", Kind: ev.RuleKind, Target: target,
			Title: fmt.Sprintf("[%s] UID=0 权限倒挂清零复测", target),
			Passed: passed, BeforeState: beforeState, AfterState: fmt.Sprintf("剩余 %d 处倒挂", cnt),
			Detail: "核验所有 root 进程可执行文件、配置与父目录均已收紧属主与权限",
		}

	case "biz_docker_bypass_firewall":
		bypassCnt := 0
		if hsnapAfter != nil {
			for _, nb := range hsnapAfter.NetworkBoundary {
				if nb.BypassFirewall {
					bypassCnt++
				}
			}
		}
		passed := hsnapAfter != nil && hsnapAfter.Reachable && bypassCnt == 0
		return vault.DualVerificationCheckItem{
			Direction: "negative", Kind: ev.RuleKind, Target: target,
			Title: fmt.Sprintf("[%s] Docker NAT 绕过防火墙清零复测", target),
			Passed: passed, BeforeState: beforeState, AfterState: fmt.Sprintf("剩余 %d 个绕过端口", bypassCnt),
			Detail: "核验容器端口不再绕过宿主机 UFW/firewalld/nftables 暴露公网",
		}

	case "biz_sshd_effective_weak":
		passed := hsnapAfter != nil && hsnapAfter.Reachable && hsnapAfter.SSHDPosture.Checked && len(hsnapAfter.SSHDPosture.WeakFindings) == 0
		after := "sshd -T 已全部收敛"
		if hsnapAfter != nil && len(hsnapAfter.SSHDPosture.WeakFindings) > 0 {
			after = strings.Join(hsnapAfter.SSHDPosture.WeakFindings, "；")
		}
		return vault.DualVerificationCheckItem{
			Direction: "negative", Kind: ev.RuleKind, Target: target,
			Title: fmt.Sprintf("[%s] sshd -T 生效配置强认证复测", target),
			Passed: passed, BeforeState: beforeState, AfterState: after,
			Detail: "核验 sshd -T 运行态生效指令已禁用密码与空密码登录",
		}

	case "biz_imdsv1_exposed":
		passed := hsnapAfter != nil && hsnapAfter.Reachable && hsnapAfter.EgressAudit.IMDSv1Checked && !hsnapAfter.EgressAudit.IMDSv1Exposed
		after := "IMDSv1 已阻断"
		if hsnapAfter == nil || !hsnapAfter.Reachable {
			after = "主机不可达，无法复测 IMDSv1"
		} else if !hsnapAfter.EgressAudit.IMDSv1Checked {
			after = "未成功执行 IMDSv1 探测（缺少 curl 或探测异常）"
		} else if hsnapAfter.EgressAudit.IMDSv1Exposed {
			after = "169.254.169.254 仍返回 HTTP 200"
		}
		return vault.DualVerificationCheckItem{
			Direction: "negative", Kind: ev.RuleKind, Target: target,
			Title: fmt.Sprintf("[%s] 云元数据 IMDSv2 强制复测", target),
			Passed: passed, BeforeState: beforeState, AfterState: after,
			Detail: "无 Token 请求 169.254.169.254 不再返回 HTTP 200",
		}

	case "biz_attack_chain_detected":
		chainID := strings.TrimPrefix(ev.DedupKey, "bizchain|")
		allHostsReachable := true
		if prevCh, ok := chainByIDBefore[chainID]; ok {
			for _, sid := range prevCh.ServerIDs {
				hs := rtAfter.HostSnapshots[sid]
				if hs == nil || !hs.Reachable {
					allHostsReachable = false
					break
				}
			}
		} else if ev.ServerID != "" {
			if hs := rtAfter.HostSnapshots[ev.ServerID]; hs == nil || !hs.Reachable {
				allHostsReachable = false
			}
		}
		stillActive := false
		for _, ch := range freshChains {
			if ch.ID == chainID {
				stillActive = true
				break
			}
		}
		passed := allHostsReachable && !stillActive
		after := "跨层攻击链已阻断"
		if !allHostsReachable {
			after = "关联主机不可达，无法确认攻击链已阻断"
		} else if stillActive {
			after = "跨层攻击链仍成立"
		}
		return vault.DualVerificationCheckItem{
			Direction: "negative", Kind: ev.RuleKind, Target: target,
			Title: fmt.Sprintf("跨层攻击链阻断复测：%s", ev.Title),
			Passed: passed, BeforeState: beforeState, AfterState: after,
			Detail: "确认修复阻断点后该组合攻击链不再被合成",
		}

	default:
		if ev.Scope == "backup" && strings.HasPrefix(ev.DedupKey, "bizbak|") {
			parts := strings.Split(ev.DedupKey, "|")
			if len(parts) >= 2 {
				if bs := rtAfter.BackupSnapshots[parts[1]]; bs == nil || bs.Status == "error" {
					return vault.DualVerificationCheckItem{
						Direction: "negative", Kind: ev.RuleKind, Target: target,
						Title: fmt.Sprintf("[%s] 规则定向复测：%s", target, fallbackString(ev.RuleName, ev.RuleKind)),
						Passed: false, BeforeState: beforeState, AfterState: "备份采集异常，无法确认已恢复",
						Detail: ev.Summary,
					}
				}
			}
		}
		if ev.Scope == "ct" {
			apex := strings.ToLower(strings.TrimSpace(ev.AssetName))
			if cs := rtAfter.CTSnapshots[apex]; cs == nil || cs.Error != "" {
				return vault.DualVerificationCheckItem{
					Direction: "negative", Kind: ev.RuleKind, Target: target,
					Title: fmt.Sprintf("[%s] 规则定向复测：%s", target, fallbackString(ev.RuleName, ev.RuleKind)),
					Passed: false, BeforeState: beforeState, AfterState: "CT 日志拉取异常，无法确认影子域名已清除",
					Detail: ev.Summary,
				}
			}
		}
		if ev.ServerID != "" && (hsnapAfter == nil || !hsnapAfter.Reachable) {
			return vault.DualVerificationCheckItem{
				Direction: "negative", Kind: ev.RuleKind, Target: target,
				Title: fmt.Sprintf("[%s] 规则定向复测：%s", target, fallbackString(ev.RuleName, ev.RuleKind)),
				Passed: false, BeforeState: beforeState, AfterState: "主机不可达，无法确认已恢复",
				Detail: ev.Summary,
			}
		}
		stillFiring := false
		for _, cur := range rtAfter.Events {
			if cur.DedupKey == ev.DedupKey && cur.Status != vault.AlertStatusResolved {
				if ev.Scope == "backup" || ev.Scope == "ct" {
					stillFiring = true
				} else if cur.LastSeenAt.After(ev.LastSeenAt) {
					stillFiring = true
				}
				break
			}
		}
		after := "已恢复清零"
		if stillFiring {
			after = "复测后仍处于告警状态"
		}
		_ = rtBefore
		return vault.DualVerificationCheckItem{
			Direction: "negative", Kind: ev.RuleKind, Target: target,
			Title: fmt.Sprintf("[%s] 规则定向复测：%s", target, fallbackString(ev.RuleName, ev.RuleKind)),
			Passed: !stillFiring, BeforeState: beforeState, AfterState: after,
			Detail: ev.Summary,
		}
	}
}

// RunPreFlightGate performs a strictly read-only pre-release security gate check across specified (or all) assets & hosts.
// When refresh=true, live read-only probes execute in-memory without mutating runtime state, AlertCenter, or dispatching notifications.
func (s *Service) RunPreFlightGate(ctx context.Context, req PreFlightGateRequest) (*vault.PreFlightGateReport, error) {
	if s.store == nil || !s.store.IsReady() {
		return nil, vault.ErrVaultNotInit
	}
	start := time.Now()
	cfg, err := s.store.GetBusinessSettings()
	if err != nil {
		return nil, err
	}
	servers, _ := s.store.ListServers()
	srvByID := make(map[string]vault.ServerView, len(servers))
	for _, srv := range servers {
		srvByID[srv.ID] = srv
	}
	assetByID := make(map[string]vault.BusinessAsset, len(cfg.Assets))
	for _, a := range cfg.Assets {
		assetByID[a.ID] = a
	}

	explicitFilter := len(req.AssetIDs) > 0 || len(req.ServerIDs) > 0
	targetAssetIDs := make([]string, 0)
	targetServerIDs := make([]string, 0)
	for _, aid := range req.AssetIDs {
		aid = strings.TrimSpace(aid)
		if aid == "" {
			continue
		}
		a, ok := assetByID[aid]
		if !ok {
			return nil, fmt.Errorf("%w: 未找到目标业务资产 %s", vault.ErrNotFound, aid)
		}
		if len(req.AllowedServerIDs) > 0 && !assetWithinServerScope(a, req.AllowedServerIDs) {
			return nil, fmt.Errorf("%w: 无权检验业务资产 %s", vault.ErrForbidden, aid)
		}
		if !slices.Contains(targetAssetIDs, aid) {
			targetAssetIDs = append(targetAssetIDs, aid)
		}
		if a.ServerID != "" && !slices.Contains(targetServerIDs, a.ServerID) {
			targetServerIDs = append(targetServerIDs, a.ServerID)
		}
	}
	for _, sid := range req.ServerIDs {
		sid = strings.TrimSpace(sid)
		if sid == "" {
			continue
		}
		if len(req.AllowedServerIDs) > 0 && !slices.Contains(req.AllowedServerIDs, sid) {
			return nil, fmt.Errorf("%w: 无权检验服务器 %s", vault.ErrForbidden, sid)
		}
		if _, ok := srvByID[sid]; !ok {
			return nil, fmt.Errorf("%w: 未找到目标受管主机 %s", vault.ErrNotFound, sid)
		}
		if !slices.Contains(targetServerIDs, sid) {
			targetServerIDs = append(targetServerIDs, sid)
		}
	}
	if len(req.ServerIDs) > 0 && len(req.AssetIDs) == 0 {
		for _, sid := range targetServerIDs {
			for _, a := range cfg.Assets {
				if a.Enabled && a.Kind != vault.BusinessKindRetired && a.ServerID == sid {
					if len(req.AllowedServerIDs) > 0 && !assetWithinServerScope(a, req.AllowedServerIDs) {
						continue
					}
					if !slices.Contains(targetAssetIDs, a.ID) {
						targetAssetIDs = append(targetAssetIDs, a.ID)
					}
				}
			}
		}
	}
	if !explicitFilter {
		for _, a := range cfg.Assets {
			if !a.Enabled || a.Kind == vault.BusinessKindRetired {
				continue
			}
			if len(req.AllowedServerIDs) > 0 && !assetWithinServerScope(a, req.AllowedServerIDs) {
				continue
			}
			targetAssetIDs = append(targetAssetIDs, a.ID)
			if a.ServerID != "" && !slices.Contains(targetServerIDs, a.ServerID) {
				targetServerIDs = append(targetServerIDs, a.ServerID)
			}
		}
		for _, srv := range servers {
			if !srv.MonitorEnabled {
				continue
			}
			if len(req.AllowedServerIDs) > 0 && !slices.Contains(req.AllowedServerIDs, srv.ID) {
				continue
			}
			if !slices.Contains(targetServerIDs, srv.ID) {
				targetServerIDs = append(targetServerIDs, srv.ID)
			}
		}
	}
	if len(targetAssetIDs) == 0 && len(targetServerIDs) == 0 {
		return nil, fmt.Errorf("%w: 当前范围内没有可供安全门禁检验的业务资产或受管主机", vault.ErrInvalidInput)
	}

	rt := s.store.GetBusinessRuntimeState()
	hostSnaps := make(map[string]*vault.HostDefenseSnapshot, len(targetServerIDs))
	assetSnaps := make(map[string]*vault.BusinessAssetSnapshot, len(targetAssetIDs))
	for _, sid := range targetServerIDs {
		hostSnaps[sid] = rt.HostSnapshots[sid]
	}
	for _, aid := range targetAssetIDs {
		assetSnaps[aid] = rt.AssetSnapshots[aid]
	}
	activeChains := rt.AttackChains

	refresh := true
	if req.Refresh != nil {
		refresh = *req.Refresh
	}
	if refresh {
		dryOpts := inspectOpts{dryRun: true, waitInFlight: true, returnProbeError: true}
		for _, sid := range targetServerIDs {
			if ctx.Err() != nil {
				hostSnaps[sid] = &vault.HostDefenseSnapshot{
					ServerID: sid, ServerName: srvByID[sid].Name, Reachable: false,
					Error: fmt.Sprintf("门禁实时巡检超时中止: %v", ctx.Err()),
				}
				continue
			}
			hs, hErr := s.inspectHostWithOpts(ctx, srvByID[sid], req.AllowedServerIDs, dryOpts)
			if hs != nil {
				hostSnaps[sid] = hs
			} else if hErr != nil {
				hostSnaps[sid] = &vault.HostDefenseSnapshot{
					ServerID: sid, ServerName: srvByID[sid].Name, Reachable: false,
					Error: hErr.Error(),
				}
			}
		}
		for _, aid := range targetAssetIDs {
			a := assetByID[aid]
			if ctx.Err() != nil {
				assetSnaps[aid] = &vault.BusinessAssetSnapshot{
					AssetID: aid, AssetName: a.Name,
					Error: fmt.Sprintf("门禁实时巡检超时中止: %v", ctx.Err()),
				}
				continue
			}
			doActive := req.IncludeActiveMutation && a.ActiveMutationProbe
			asnap, aErr := s.inspectAssetWithOpts(ctx, a, true, doActive, false, req.AllowedServerIDs, dryOpts)
			if asnap != nil {
				assetSnaps[aid] = asnap
			} else if aErr != nil {
				assetSnaps[aid] = &vault.BusinessAssetSnapshot{
					AssetID: aid, AssetName: a.Name,
					Error: aErr.Error(),
				}
			}
		}
		activeChains = s.recomputeAttackChainsWithOpts(true, hostSnaps, assetSnaps)
	}

	var checks []vault.PreFlightCheckItem
	var blocking []string

	recordCheck := func(item vault.PreFlightCheckItem) {
		if req.Strict && item.Status == "warn" {
			item.Status = "fail"
		}
		checks = append(checks, item)
		if item.Status == "fail" {
			blocking = append(blocking, fmt.Sprintf("[%s] %s: %s", item.Target, item.Title, item.Detail))
		}
	}

	// Host-level Pre-Flight Gate Checks
	for _, sid := range targetServerIDs {
		srv := srvByID[sid]
		hs := hostSnaps[sid]
		if hs == nil || !hs.Reachable {
			detail := "无法获取最新主机纵深基线快照（主机离线或尚未巡检）"
			if hs != nil && hs.Error != "" {
				detail = hs.Error
			}
			recordCheck(vault.PreFlightCheckItem{
				Category: "host", RuleKind: "host_reachable", Target: srv.Name,
				Title: "主机可达性与基线采集", Status: "fail", Severity: "critical",
				Detail:      detail,
				Remediation: "确认 SSH 连通性并执行一次主机纵深巡检",
			})
			continue
		}

		// 1. 443 blackhole (fail-closed on leaked/error; warn if public 443 unchecked)
		hasPublic443 := false
		for _, nb := range hs.NetworkBoundary {
			if nb.Port == 443 && nb.PublicReachable != "closed" {
				hasPublic443 = true
				break
			}
		}
		if hs.Blackhole443.Status == "leaked" {
			recordCheck(vault.PreFlightCheckItem{
				Category: "anti_osint", RuleKind: "biz_443_blackhole_missing", Target: srv.Name,
				Title: "公网 IP :443 默认黑洞", Status: "fail", Severity: "critical",
				Detail:      hs.Blackhole443.Detail,
				Remediation: "在 Nginx/Caddy 配置 default_server 443 + ssl_reject_handshake on",
			})
		} else if hs.Blackhole443.Status == "error" || (isPublicOrRoutableHost(srv.Host) && hasPublic443 && (!hs.Blackhole443.Checked || hs.Blackhole443.Status == "unchecked" || hs.Blackhole443.Status == "")) {
			recordCheck(vault.PreFlightCheckItem{
				Category: "anti_osint", RuleKind: "biz_443_blackhole_missing", Target: srv.Name,
				Title: "公网 IP :443 默认黑洞", Status: "warn", Severity: "warning",
				Detail:      fallbackString(hs.Blackhole443.Detail, "公网 :443 黑洞探测未完成或出错，无法确认拦截状态"),
				Remediation: "核查外网探测节点连通性并验证 443 default_server ssl_reject_handshake on",
			})
		} else {
			recordCheck(vault.PreFlightCheckItem{
				Category: "anti_osint", RuleKind: "biz_443_blackhole_missing", Target: srv.Name,
				Title: "公网 IP :443 默认黑洞", Status: "pass", Severity: "info",
				Detail: fallbackString(hs.Blackhole443.Detail, "已阻断无/随机 SNI 握手或未开放 443"),
			})
		}

		// 2. Privilege inversion
		if len(hs.PrivilegeInversions) > 0 {
			st := "warn"
			sev := "warning"
			for _, pi := range hs.PrivilegeInversions {
				if pi.Severity == "critical" || pi.WritableByNonRoot {
					st = "fail"
					sev = "critical"
					break
				}
			}
			recordCheck(vault.PreFlightCheckItem{
				Category: "host_privilege", RuleKind: "biz_privilege_inversion", Target: srv.Name,
				Title: "UID=0 权限倒挂基线", Status: st, Severity: sev,
				Detail:      fmt.Sprintf("检出 %d 处权限倒挂：%s", len(hs.PrivilegeInversions), hs.PrivilegeInversions[0].Detail),
				Remediation: "将 root 进程程序与配置属主收紧为 root:root 并取消低权写入权限",
			})
		} else {
			recordCheck(vault.PreFlightCheckItem{
				Category: "host_privilege", RuleKind: "biz_privilege_inversion", Target: srv.Name,
				Title: "UID=0 权限倒挂基线", Status: "pass", Severity: "info",
				Detail: "未检出权限倒挂风险",
			})
		}

		// 3. High-risk port & Docker NAT boundary
		var critPorts []string
		for _, nb := range hs.NetworkBoundary {
			if nb.BypassFirewall || nb.RiskLevel == "critical" {
				critPorts = append(critPorts, fmt.Sprintf(":%d(%s)", nb.Port, nb.ServiceLabel))
			}
		}
		if len(critPorts) > 0 {
			recordCheck(vault.PreFlightCheckItem{
				Category: "network_boundary", RuleKind: "biz_docker_bypass_firewall", Target: srv.Name,
				Title: "高敏端口与 Docker NAT 防火墙边界", Status: "fail", Severity: "critical",
				Detail:      "检出高危公网暴露或绕过防火墙端口：" + strings.Join(critPorts, "、"),
				Remediation: "将数据库/缓存/内部管理端口改为 127.0.0.1 绑定并收紧 DOCKER-USER 链",
			})
		} else {
			recordCheck(vault.PreFlightCheckItem{
				Category: "network_boundary", RuleKind: "biz_docker_bypass_firewall", Target: srv.Name,
				Title: "高敏端口与 Docker NAT 防火墙边界", Status: "pass", Severity: "info",
				Detail: "未检出 Docker NAT 绕过防火墙或高敏端口裸露",
			})
		}

		// 4. sshd -T effective auth
		if hs.SSHDPosture.Checked {
			if len(hs.SSHDPosture.WeakFindings) > 0 {
				st := "warn"
				sev := "warning"
				if hs.SSHDPosture.PermitEmptyPasswords == "yes" ||
					(hs.SSHDPosture.PermitRootLogin == "yes" && (hs.SSHDPosture.PasswordAuth == "yes" || hs.SSHDPosture.KbdInteractiveAuth == "yes")) {
					st = "fail"
					sev = "critical"
				}
				recordCheck(vault.PreFlightCheckItem{
					Category: "host_privilege", RuleKind: "biz_sshd_effective_weak", Target: srv.Name,
					Title: "SSH 生效强认证 (sshd -T)", Status: st, Severity: sev,
					Detail:      strings.Join(hs.SSHDPosture.WeakFindings, "；"),
					Remediation: "禁用 PasswordAuthentication 与 KbdInteractiveAuthentication",
				})
			} else {
				recordCheck(vault.PreFlightCheckItem{
					Category: "host_privilege", RuleKind: "biz_sshd_effective_weak", Target: srv.Name,
					Title: "SSH 生效强认证 (sshd -T)", Status: "pass", Severity: "info",
					Detail: "sshd -T 生效认证配置达标",
				})
			}
		}

		// 5. IMDSv1
		if hs.EgressAudit.IMDSv1Exposed {
			recordCheck(vault.PreFlightCheckItem{
				Category: "ssrf_colocation", RuleKind: "biz_imdsv1_exposed", Target: srv.Name,
				Title: "云元数据 IMDSv2 强制校验", Status: "fail", Severity: "critical",
				Detail:      "无 Token 请求 169.254.169.254 返回 HTTP 200（IMDSv1 未禁用）",
				Remediation: "在云主机元数据配置强制 HttpTokens=required (IMDSv2)",
			})
		}
	}

	// Asset-level Pre-Flight Gate Checks
	for _, aid := range targetAssetIDs {
		asset := assetByID[aid]
		asnap := assetSnaps[aid]
		if asnap == nil {
			recordCheck(vault.PreFlightCheckItem{
				Category: "availability", RuleKind: "asset_snapshot_missing", Target: asset.Name,
				Title: "业务资产实时基线快照", Status: "fail", Severity: "critical",
				Detail:      "未能获取到该业务资产的最新运行态与安全基线快照",
				Remediation: "请确认宿主机与站点连通后重新触发门禁刷新",
			})
			continue
		}
		if asnap.Error != "" {
			recordCheck(vault.PreFlightCheckItem{
				Category: "availability", RuleKind: "asset_probe_error", Target: asset.Name,
				Title: "业务资产实态采集完整性", Status: "fail", Severity: "critical",
				Detail:      asnap.Error,
				Remediation: "排查宿主机 SSH 连通性或业务巡检超时后重试门禁",
			})
		}
		// 0. Site liveness, TLS validity & container/service runtime health
		if asnap.Site.Configured {
			if !asnap.Site.Reachable || !asnap.Site.APIStatusOK {
				recordCheck(vault.PreFlightCheckItem{
					Category: "availability", RuleKind: "biz_site_down", Target: asset.Name,
					Title: "对外业务端点可达性与状态码", Status: "fail", Severity: "critical",
					Detail:      fallbackString(asnap.Site.Error, fmt.Sprintf("HTTP %d (可达=%v)", asnap.Site.StatusCode, asnap.Site.Reachable)),
					Remediation: "确认对外业务站点恢复 2xx/3xx 正常响应后再放行上线",
				})
			} else if asnap.Site.TLSEnabled && asnap.Site.TLSExpiryAt != nil && (!asnap.Site.TLSValid || asnap.Site.TLSDaysLeft <= 3) {
				recordCheck(vault.PreFlightCheckItem{
					Category: "availability", RuleKind: "biz_tls_expiring", Target: asset.Name,
					Title: "业务 HTTPS 证书有效性", Status: "fail", Severity: "critical",
					Detail:      fmt.Sprintf("TLS 证书校验失败或即将过期（有效=%v，剩余 %d 天）", asnap.Site.TLSValid, asnap.Site.TLSDaysLeft),
					Remediation: "立即续签并重载有效 TLS 证书",
				})
			} else {
				recordCheck(vault.PreFlightCheckItem{
					Category: "availability", RuleKind: "biz_site_down", Target: asset.Name,
					Title: "对外业务端点可达性与证书", Status: "pass", Severity: "info",
					Detail: fmt.Sprintf("HTTP %d (%dms)", asnap.Site.StatusCode, asnap.Site.LatencyMs),
				})
			}
		}
		if asnap.FaultDomain == vault.BusinessFaultContainerDown || asnap.FaultDomain == vault.BusinessFaultServiceDown {
			recordCheck(vault.PreFlightCheckItem{
				Category: "availability", RuleKind: "biz_runtime_down", Target: asset.Name,
				Title: "容器 / 守护进程运行态健康", Status: "fail", Severity: "critical",
				Detail:      fallbackString(asnap.FaultSummary, string(asnap.FaultDomain)),
				Remediation: "恢复目标容器或 systemd 守护进程至运行态",
			})
		}

		// 1. Gateway sensitive paths & active mutations
		if asnap.GatewayAudit != nil && asnap.GatewayAudit.Checked {
			hasMutBypass := hasNonXFFMutationBypass(asnap.GatewayAudit.ActiveMutationResults)
			hasPathGap := len(asnap.GatewayAudit.SensitivePathsUnblocked) > 0 || asnap.GatewayAudit.UploadExecRisk
			if hasMutBypass || asnap.GatewayAudit.UploadExecRisk {
				recordCheck(vault.PreFlightCheckItem{
					Category: "gateway_tls", RuleKind: "biz_gateway_bypass_risk", Target: asset.Name,
					Title: "敏感路径阻断与解析一致性", Status: "fail", Severity: "critical",
					Detail:      fallbackString(asnap.GatewayAudit.Summary, "检出网关解析绕过或上传目录脚本执行风险"),
					Remediation: "在反代补齐 .git/.env/uploads 严格阻断与路径归一化拦截",
				})
			} else if hasPathGap || len(asnap.GatewayAudit.CaseInsensitiveBypassRisk) > 0 || len(asnap.GatewayAudit.BaotaOverwriteRisk) > 0 {
				var gapDetails []string
				if len(asnap.GatewayAudit.SensitivePathsUnblocked) > 0 {
					gapDetails = append(gapDetails, "未阻断敏感路径: "+strings.Join(asnap.GatewayAudit.SensitivePathsUnblocked, ", "))
				}
				if len(asnap.GatewayAudit.CaseInsensitiveBypassRisk) > 0 {
					gapDetails = append(gapDetails, strings.Join(asnap.GatewayAudit.CaseInsensitiveBypassRisk, "；"))
				}
				if len(asnap.GatewayAudit.BaotaOverwriteRisk) > 0 {
					gapDetails = append(gapDetails, strings.Join(asnap.GatewayAudit.BaotaOverwriteRisk, "；"))
				}
				recordCheck(vault.PreFlightCheckItem{
					Category: "gateway_tls", RuleKind: "biz_gateway_bypass_risk", Target: asset.Name,
					Title: "敏感路径阻断与解析一致性", Status: "warn", Severity: "warning",
					Detail:      strings.Join(gapDetails, "；"),
					Remediation: "补充反代敏感路径拦截规则并避免面板覆写覆盖",
				})
			} else {
				recordCheck(vault.PreFlightCheckItem{
					Category: "gateway_tls", RuleKind: "biz_gateway_bypass_risk", Target: asset.Name,
					Title: "敏感路径阻断与解析一致性", Status: "pass", Severity: "info",
					Detail: "反代敏感路径与解析一致性校验通过",
				})
			}

			// 2. XFF & TRUSTED_PROXIES
			tpRisk := asnap.GatewayAudit.TrustedProxyAudit != nil && len(asnap.GatewayAudit.TrustedProxyAudit.Issues) > 0
			tpCrit := asnap.GatewayAudit.TrustedProxyAudit != nil && asnap.GatewayAudit.TrustedProxyAudit.WildcardRisk
			if asnap.GatewayAudit.XFFAppendRisk || hasMutationBypassKind(asnap.GatewayAudit.ActiveMutationResults, "xff_spoof") || tpCrit {
				detail := "反代存在 X-Forwarded-For 伪造风险"
				if tpCrit {
					detail = strings.Join(asnap.GatewayAudit.TrustedProxyAudit.Issues, "；")
				}
				recordCheck(vault.PreFlightCheckItem{
					Category: "gateway_tls", RuleKind: "biz_gateway_xff_spoof", Target: asset.Name,
					Title: "真实 IP 链 (XFF) 与 TRUSTED_PROXIES 对齐", Status: "fail", Severity: "critical",
					Detail:      detail,
					Remediation: "边缘反代强制覆写 X-Forwarded-For 为 $remote_addr 并校准后端 TRUSTED_PROXIES",
				})
			} else if tpRisk {
				recordCheck(vault.PreFlightCheckItem{
					Category: "gateway_tls", RuleKind: "biz_trusted_proxies_mismatch", Target: asset.Name,
					Title: "真实 IP 链 (XFF) 与 TRUSTED_PROXIES 对齐", Status: "warn", Severity: "warning",
					Detail:      strings.Join(asnap.GatewayAudit.TrustedProxyAudit.Issues, "；"),
					Remediation: "核对容器/服务 TRUSTED_PROXIES 与 Docker 网桥 CIDR",
				})
			} else {
				recordCheck(vault.PreFlightCheckItem{
					Category: "gateway_tls", RuleKind: "biz_gateway_xff_spoof", Target: asset.Name,
					Title: "真实 IP 链 (XFF) 与 TRUSTED_PROXIES 对齐", Status: "pass", Severity: "info",
					Detail: "XFF 链与 TRUSTED_PROXIES 基线校验通过",
				})
			}
		}

		// 3. CDN Origin direct-connect protection
		if asset.BehindCDN && asnap.Site.OriginDirect != nil && asnap.Site.OriginDirect.Checked {
			if asnap.Site.OriginDirect.DirectBypass {
				recordCheck(vault.PreFlightCheckItem{
					Category: "anti_osint", RuleKind: "biz_cdn_origin_bypass", Target: asset.Name,
					Title: "CDN/WAF 源站防直连绕过", Status: "fail", Severity: "critical",
					Detail:      asnap.Site.OriginDirect.Detail,
					Remediation: "源站防火墙仅放行 CDN 回源网段或开启 Authenticated Origin Pulls",
				})
			} else {
				recordCheck(vault.PreFlightCheckItem{
					Category: "anti_osint", RuleKind: "biz_cdn_origin_bypass", Target: asset.Name,
					Title: "CDN/WAF 源站防直连绕过", Status: "pass", Severity: "info",
					Detail: "源站直连探测已拦截",
				})
			}
		}

		// 4. Private admin hardening baseline
		if asset.Kind == vault.BusinessKindPrivateAdmin && asnap.AdminAudit != nil && asnap.AdminAudit.PublicExposed {
			if len(asnap.AdminAudit.MissingHardening) > 0 {
				st := "warn"
				sev := "warning"
				if len(asnap.AdminAudit.ControlsDeclared) == 0 && len(asnap.AdminAudit.DetectedControls) == 0 {
					st = "fail"
					sev = "critical"
				}
				recordCheck(vault.PreFlightCheckItem{
					Category: "app_admin", RuleKind: "biz_private_admin_exposed", Target: asset.Name,
					Title: "私有管理面强访问控制护栏", Status: st, Severity: sev,
					Detail:      asnap.AdminAudit.RiskSummary,
					Remediation: "收敛管理面至 Zero Trust / mTLS / VPN-only 并补齐 MFA 与限流",
				})
			} else {
				recordCheck(vault.PreFlightCheckItem{
					Category: "app_admin", RuleKind: "biz_private_admin_exposed", Target: asset.Name,
					Title: "私有管理面强访问控制护栏", Status: "pass", Severity: "info",
					Detail: "私有管理面已具备前置访问控制",
				})
			}
		}
	}

	// Cross-layer attack chains affecting target assets or servers
	for _, ch := range activeChains {
		matchesScope := false
		for _, sid := range ch.ServerIDs {
			if slices.Contains(targetServerIDs, sid) {
				matchesScope = true
				break
			}
		}
		if !matchesScope {
			for _, aid := range ch.AssetIDs {
				if slices.Contains(targetAssetIDs, aid) {
					matchesScope = true
					break
				}
			}
		}
		if matchesScope {
			st := "warn"
			if ch.Severity == vault.SeverityCritical {
				st = "fail"
			}
			recordCheck(vault.PreFlightCheckItem{
				Category: "attack_chain", RuleKind: "biz_attack_chain_detected", Target: ch.Title,
				Title: "跨层组合攻击链清零门禁", Status: st, Severity: string(ch.Severity),
				Detail:      fmt.Sprintf("存在活跃攻击链（爆炸半径：%s）", ch.BlastRadius),
				Remediation: ch.ChokePoint,
			})
		}
	}

	passedCnt, warnCnt, failCnt := 0, 0, 0
	for _, c := range checks {
		switch c.Status {
		case "pass":
			passedCnt++
		case "warn":
			warnCnt++
		case "fail":
			failCnt++
		}
	}

	verdict := "pass"
	if failCnt > 0 {
		verdict = "fail"
	} else if warnCnt > 0 {
		verdict = "warn"
	}

	return &vault.PreFlightGateReport{
		Verdict:         verdict,
		Strict:          req.Strict,
		Refreshed:       refresh,
		AssetIDs:        targetAssetIDs,
		ServerIDs:       targetServerIDs,
		PassedCount:     passedCnt,
		WarnCount:       warnCnt,
		FailCount:       failCnt,
		Checks:          checks,
		BlockingReasons: blocking,
		CheckedAt:       time.Now().UTC(),
		DurationMs:      max(1, time.Since(start).Milliseconds()),
	}, nil
}
