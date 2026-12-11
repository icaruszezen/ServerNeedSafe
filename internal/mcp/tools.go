package mcp

import (
	"encoding/json"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/icaruszezen/ServerNeedSafe/internal/aiops"
	"github.com/icaruszezen/ServerNeedSafe/internal/business"
	"github.com/icaruszezen/ServerNeedSafe/internal/monitor"
	"github.com/icaruszezen/ServerNeedSafe/internal/vault"
)

type mcpToolDef struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
}

func (s *Server) listToolsForToken(tok *vault.MCPToken) []mcpToolDef {
	tools := []mcpToolDef{
		{
			Name:        "list_servers",
			Description: "列出当前 MCP 令牌授权访问的所有受管服务器清单（含 server_id、分组、地址、OS、实时延迟，严格隔离 SSH 密码与私钥）。",
			InputSchema: map[string]any{"type": "object", "properties": map[string]any{}},
		},
		{
			Name:        "get_monitor_overview",
			Description: "获取 7×24 全维服务器状态监控总览：集群 KPI、各主机最新健康快照（CPU/内存/磁盘/负载/Docker/端口/安全态势）与活跃告警列表。",
			InputSchema: map[string]any{"type": "object", "properties": map[string]any{}},
		},
		{
			Name:        "get_server_detail",
			Description: "获取指定服务器的深度 7×24 监控详情：最新全维快照、端口基线、历史时序点与告警。",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"server_id": map[string]any{"type": "string", "description": "目标服务器 server_id"},
					"range":     map[string]any{"type": "string", "description": "时序范围：15m / 1h / 6h / 24h / 7d（默认 1h）"},
				},
				"required": []string{"server_id"},
			},
		},
		{
			Name:        "get_business_overview",
			Description: "获取 7×24 统一「业务监控」与纵深安全巡检总览：集群纵深评分、各业务资产状态（Web/API/NewAPI/私有管理面/CMS/内网穿透/数据库/退役清单）、主机四方网络边界与权限倒挂快照、以及跨层攻击链摘要（严格隔离密钥与凭据）。",
			InputSchema: map[string]any{"type": "object", "properties": map[string]any{}},
		},
		{
			Name:        "get_business_detail",
			Description: "获取指定业务资产的深度安全与运行详情：双视角可用性、TLS/SAN 隔离、CDN 源站直连、网关解析一致性、FRP/Tailscale 跨端审计、CMS/Web IOC、关联主机纵深边界与活跃事件。",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"asset_id": map[string]any{"type": "string", "description": "目标业务资产 asset_id"},
				},
				"required": []string{"asset_id"},
			},
		},
		{
			Name:        "list_business_attack_chains",
			Description: "列出当前由跨层安全信号自动合成的组合攻击链清单，每条均包含串联步骤、爆炸半径与最优阻断点（Choke Point）加固建议。",
			InputSchema: map[string]any{"type": "object", "properties": map[string]any{}},
		},
		{
			Name:        "run_business_inspection",
			Description: "主动发起一次只读业务与主机纵深安全巡检（可按 asset_id 或 server_id 局部触发，或全量巡检），实时刷新四方网络边界、443 黑洞、权限倒挂与跨层攻击链。",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"asset_id":                map[string]any{"type": "string", "description": "可选：指定巡检的业务资产 asset_id"},
					"server_id":               map[string]any{"type": "string", "description": "可选：指定巡检的受管服务器 server_id"},
					"include_host_posture":    map[string]any{"type": "boolean", "description": "是否包含主机纵深基线（443黑洞、四方边界、权限倒挂、sshd -T，默认 true）"},
					"include_active_mutation": map[string]any{"type": "boolean", "description": "是否执行已显式授权业务的无害主动变异探测（默认 false）"},
				},
			},
		},
		{
			Name:        "run_business_dual_verification",
			Description: "【修复后正负向双复验】对指定业务资产、服务器、安全事件、攻击链或已完成的审批单执行正向（正常页面/健康接口/回环探活零误伤）+ 负向（原触发规则定向复测已清零）双复验，返回修复前后对比报告。",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"asset_ids":               map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "可选：目标业务资产 ID 列表"},
					"server_ids":              map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "可选：目标服务器 ID 列表"},
					"event_ids":               map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "可选：待复验的安全事件 ID 列表"},
					"chain_ids":               map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "可选：待复验的跨层攻击链 ID 列表"},
					"approval_id":             map[string]any{"type": "string", "description": "可选：关联的变更审批单 ID"},
					"include_active_mutation": map[string]any{"type": "boolean", "description": "是否对已开启授权的业务执行无害主动变异复测（默认 true）"},
					"auto_resolve":            map[string]any{"type": "boolean", "description": "正负向全部通过时是否自动将关联事件与告警标记 resolved（默认 false）"},
				},
			},
		},
		{
			Name:        "run_business_preflight_gate",
			Description: "【只读 · 上线前安全门禁 Pre-Flight Gate】在发布或上线前一键检验目标业务与主机的 443 黑洞、敏感路径拦截、XFF 与 TRUSTED_PROXIES、权限倒挂、sshd -T、IMDSv2、高敏端口边界及跨层攻击链是否达标，返回 pass / warn / fail 门禁裁决与逐项清单。",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"asset_ids":               map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "可选：指定检验的业务资产 ID 列表（留空则检查全部授权资产与主机）"},
					"server_ids":              map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "可选：指定检验的服务器 ID 列表"},
					"refresh":                 map[string]any{"type": "boolean", "description": "是否发起实时只读探针刷新（默认 true；false 则秒级评估最新巡检缓存）"},
					"strict":                  map[string]any{"type": "boolean", "description": "严格模式：为 true 时任何 warning 也会触发门禁 FAIL（默认 false，仅 critical 判 FAIL）"},
					"include_active_mutation": map[string]any{"type": "boolean", "description": "是否对已开启主动变异授权的业务一并做无害变异复测（默认 false）"},
				},
			},
		},
		{
			Name:        "list_alerts",
			Description: "查询 7×24 监控告警列表（默认返回 firing 活跃告警）。",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"status":    map[string]any{"type": "string", "description": "告警状态过滤：firing / acknowledged / resolved / 留空为全部"},
					"server_id": map[string]any{"type": "string", "description": "可选：按 server_id 过滤"},
					"limit":     map[string]any{"type": "integer", "description": "最大返回条数（默认 50）"},
				},
			},
		},
		{
			Name:        "run_patrol",
			Description: "主动发起一次只读安全与健康巡检（采集 CPU/内存/磁盘、监听端口基线变化、SSH 近 1h 爆破次数、UID=0 特权账户、故障 systemd 服务），返回带 patrol_record_id 的巡检证据供你深度钻取并回写报告。",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"server_ids": map[string]any{
						"type":        "array",
						"items":       map[string]any{"type": "string"},
						"description": "可选：指定巡检的 server_id 列表；留空则按巡检配置或令牌授权范围全量巡检",
					},
				},
			},
		},
		{
			Name:        "list_patrol_records",
			Description: "查询历史巡检记录或待外部 AI 接管研判的巡检队列（建议先传 pending_only=true 检查后台定时巡检留下的异常单）。",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"pending_only": map[string]any{"type": "boolean", "description": "为 true 时仅返回待外部 AI 研判 (pending_external / claimed) 的巡检任务"},
					"limit":        map[string]any{"type": "integer", "description": "返回最大条数（默认 15，最大 50）"},
				},
			},
		},
		{
			Name:        "claim_patrol",
			Description: "认领一条巡检记录并一次性获取其完整巡检发现、全局 AGENTS.md 规范、主机画像与相关长期运维记忆，准备展开深度排查。",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"patrol_record_id": map[string]any{"type": "string", "description": "要认领分析的巡检记录 ID"},
				},
				"required": []string{"patrol_record_id"},
			},
		},
		{
			Name:        "submit_patrol_report",
			Description: "将你完成深度取证后的结构化巡检结论回写到 ServerNeedSafe 巡检记录中，展示在 Web 面板并按需触发飞书/钉钉/企微/自定义 Webhook 推送。",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"patrol_record_id": map[string]any{"type": "string", "description": "对应的巡检记录 ID"},
					"summary":          map[string]any{"type": "string", "description": "一句话核心健康/风险总结（建议 80 字以内）"},
					"root_cause":       map[string]any{"type": "string", "description": "结合监控指标、只读取证证据、主机画像与安全基线的根因分析"},
					"recommendations": map[string]any{
						"type":        "array",
						"items":       map[string]any{"type": "string"},
						"description": "具体可执行的排查或加固建议列表",
					},
					"deep_evidence": map[string]any{
						"type":        "array",
						"items":       map[string]any{"type": "string"},
						"description": "可选：本次通过只读 SSH/SFTP 钻取到的关键取证线索摘要（严禁包含密码/密钥）",
					},
					"model_name":       map[string]any{"type": "string", "description": "可选：当前使用的模型名称（如 claude-sonnet-4-5 / gpt-5-codex / gemini-2.5-pro）"},
					"client_name":      map[string]any{"type": "string", "description": "可选：外部 AI 软件名称（如 Claude Code / Codex / Antigravity / Cursor）"},
					"dispatch_webhook": map[string]any{"type": "boolean", "description": "可选：是否立即推送巡检报告至已启用的告警 Webhook（异常记录默认 true）"},
				},
				"required": []string{"patrol_record_id", "summary"},
			},
		},
		{
			Name:        "probe_server",
			Description: "对单台受管主机执行实时无损 SSH 探针，获取连通延迟、OS 内核、负载、内存与根分区水位。",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"server_id": map[string]any{"type": "string", "description": "目标服务器 server_id"},
				},
				"required": []string{"server_id"},
			},
		},
		{
			Name:        "exec_readonly_ssh",
			Description: "在受管服务器上执行严格只读的 Linux / macOS 诊断命令（强制经由 ServerNeedSafe ClassifyCommand 只读白名单校验，如 Linux 的 ss、journalctl、ps、df、free、systemctl status，以及 macOS 的 sw_vers、vm_stat、sysctl、netstat、lsof、launchctl list、log show、docker ps/logs、nginx -t 等；任何变更或高危命令都会被立即拒绝）。",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"server_ids": map[string]any{
						"type":        "array",
						"items":       map[string]any{"type": "string"},
						"description": "要执行只读命令的目标 server_id 列表",
					},
					"command":     map[string]any{"type": "string", "description": "单行非交互式只读 Shell 命令"},
					"reason":      map[string]any{"type": "string", "description": "诊断目的说明（记录至审计日志）"},
					"timeout_sec": map[string]any{"type": "integer", "description": "超时秒数（默认 20，最大 60）"},
				},
				"required": []string{"server_ids", "command"},
			},
		},
		{
			Name:        "sftp_list_dir",
			Description: "通过 SFTP 只读浏览目标服务器指定目录的文件列表、权限与大小。",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"server_id": map[string]any{"type": "string", "description": "目标服务器 server_id"},
					"path":      map[string]any{"type": "string", "description": "目录路径（如 /etc/nginx/conf.d）"},
				},
				"required": []string{"server_id", "path"},
			},
		},
		{
			Name:        "sftp_read_file",
			Description: "通过 SFTP 只读查看目标服务器上的配置文件或日志文本（硬禁止读取 /etc/shadow、SSH 私钥、保险库文件等敏感凭据）。",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"server_id": map[string]any{"type": "string", "description": "目标服务器 server_id"},
					"path":      map[string]any{"type": "string", "description": "远程文件完整路径"},
				},
				"required": []string{"server_id", "path"},
			},
		},
		{
			Name:        "get_ops_context",
			Description: "获取全局 AGENTS.md 运维规范、指定主机的环境画像 (HostMemory)、高优长期运维记忆与 Runbook 目录索引。",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"server_ids": map[string]any{
						"type":        "array",
						"items":       map[string]any{"type": "string"},
						"description": "可选：聚焦的主机 server_id 列表",
					},
				},
			},
		},
		{
			Name:        "search_memory",
			Description: "按关键词、分类或主机 ID 深度检索 ServerNeedSafe 长期记忆库与主机画像。",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"query":     map[string]any{"type": "string", "description": "检索关键词（空格分隔多词）"},
					"server_id": map[string]any{"type": "string", "description": "可选：过滤特定主机"},
					"category":  map[string]any{"type": "string", "description": "可选：preference / topology / incident / change / lesson"},
					"limit":     map[string]any{"type": "integer", "description": "返回最大条数（默认 8，最大 20）"},
				},
			},
		},
		{
			Name:        "get_runbook",
			Description: "调阅已沉淀的排障 SOP (Runbook) 完整步骤、推荐修复命令与验证方案。",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"runbook_id": map[string]any{"type": "string", "description": "Runbook ID"},
					"query":      map[string]any{"type": "string", "description": "按标题/症状/标签模糊检索"},
				},
			},
		},
		{
			Name:        "update_host_memory",
			Description: "增量更新某台受管主机的客观环境画像（角色摘要、OS/架构、关键服务、部署路径、端口用途、避坑红线与备注；自动脱敏严禁记录凭据）。",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"server_id":    map[string]any{"type": "string", "description": "目标服务器 server_id"},
					"summary":      map[string]any{"type": "string", "description": "主机角色与业务摘要"},
					"os_arch":      map[string]any{"type": "string", "description": "发行版与架构"},
					"key_services": map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "运行的关键服务"},
					"deploy_paths": map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "关键部署或配置路径"},
					"ports_note":   map[string]any{"type": "string", "description": "监听端口业务用途说明"},
					"constraints":  map[string]any{"type": "string", "description": "运维红线与禁忌"},
					"notes":        map[string]any{"type": "string", "description": "其他客观备注"},
				},
				"required": []string{"server_id"},
			},
		},
		{
			Name:        "save_memory",
			Description: "沉淀或更新一条跨会话长期运维记忆（故障根因、拓扑依赖、运维经验、变更结论等，系统自动脱敏）。",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"scope":      map[string]any{"type": "string", "enum": []string{"global", "server"}, "description": "global 或 server"},
					"server_ids": map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "当 scope=server 时关联的主机列表"},
					"category":   map[string]any{"type": "string", "enum": []string{"preference", "topology", "incident", "change", "lesson"}, "description": "记忆分类"},
					"title":      map[string]any{"type": "string", "description": "简明标题（25 字以内）"},
					"content":    map[string]any{"type": "string", "description": "事实、根因或经验详情（严禁含密码/私钥/Token）"},
					"tags":       map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "检索标签"},
					"importance": map[string]any{"type": "integer", "description": "重要度 1-5（默认 3）"},
					"pinned":     map[string]any{"type": "boolean", "description": "是否置顶"},
				},
				"required": []string{"category", "title", "content"},
			},
		},
		{
			Name:        "save_runbook",
			Description: "将巡检或排障中总结出的可复用 SOP 沉淀到 ServerNeedSafe Runbook 技能库。",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"title":            map[string]any{"type": "string", "description": "Runbook 标题"},
					"category":         map[string]any{"type": "string", "description": "分类（如 安全加固 / 故障恢复 / 性能优化）"},
					"tags":             map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
					"symptom":          map[string]any{"type": "string", "description": "适用症状或告警特征"},
					"root_cause":       map[string]any{"type": "string", "description": "典型根因"},
					"diagnostic_steps": map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "标准排查步骤"},
					"fix_commands":     map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "推荐修复命令"},
					"verification":     map[string]any{"type": "string", "description": "修复后验证方法"},
				},
				"required": []string{"title", "symptom", "diagnostic_steps", "fix_commands"},
			},
		},
		{
			Name:        "list_approvals",
			Description: "列出外部 AI 提交的 HITL 变更计划审批记录（支持按 pending / running / active / completed / partial_failed / failed / cancelled / rejected / all 过滤），返回每份计划及步骤摘要。",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"status": map[string]any{"type": "string", "description": "状态过滤：pending / running / active / completed / partial_failed / failed / cancelled / rejected / all（默认 pending）"},
					"limit":  map[string]any{"type": "integer", "description": "最大返回条数（默认 20）"},
				},
			},
		},
		{
			Name:        "get_approval_status",
			Description: "查询某份外部 AI 变更计划审批单 (approval_id) 的最新总状态、执行进度及每一步的远端执行状态、回显 (execution_out)、报错与耗时。",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"approval_id": map[string]any{"type": "string", "description": "变更计划审批单 ID"},
				},
				"required": []string{"approval_id"},
			},
		},
		{
			Name:        "wait_for_approval",
			Description: "等待某份外部 AI 变更计划 (approval_id) 完成审批并执行到终态（completed / partial_failed / failed / cancelled / rejected）后立即返回每步完整结果；若超过 timeout_sec 尚未结束，会友好返回当前进度快照 (timed_out=true) 而非报错。",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"approval_id": map[string]any{"type": "string", "description": "变更计划审批单 ID"},
					"timeout_sec": map[string]any{"type": "integer", "description": "最长等待秒数（默认 30，最大 120）"},
				},
				"required": []string{"approval_id"},
			},
		},
	}

	if tok != nil && tok.Scope == vault.MCPScopeOpsPropose {
		tools = append(tools,
			mcpToolDef{
				Name:        "propose_change_plan",
				Description: "【受控变更 · HITL 统一入口】一次性提交包含 1~20 个有序步骤的变更执行计划进入 ServerNeedSafe Web 端审批队列。可在同一列表中混合编排 SSH 命令 (exec_ssh_command) 与 SFTP 配置文件修改 (sftp_write_file)，每步可独立指定目标主机、超时时间与 continue_on_error（默认 false 遇错即停）。提案绝不会自动执行；命中安全熔断的高危步骤会被标红锁定且无法执行。管理员可一键批准整份列表（或剔除个别步骤）按你给定的顺序依次执行，随后可调用 wait_for_approval 或 get_approval_status 获取每步回显。",
				InputSchema: map[string]any{
					"type": "object",
					"properties": map[string]any{
						"title":                  map[string]any{"type": "string", "description": "变更计划简明标题（如：调整 Nginx 超时并平滑重载）"},
						"reason":                 map[string]any{"type": "string", "description": "整体变更目的、业务影响范围与回滚方案（展示在审批卡片与聚合 Webhook 通知中）"},
						"patrol_record_id":       map[string]any{"type": "string", "description": "可选：关联的巡检记录 ID"},
						"business_asset_ids":     map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "可选：关联修复的业务资产 ID 列表（用于执行完成后自动触发正负向双复验）"},
						"business_event_ids":     map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "可选：关联修复的业务安全事件 ID 列表"},
						"attack_chain_ids":       map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "可选：关联阻断的跨层攻击链 ID 列表"},
						"auto_verify_after_exec": map[string]any{"type": "boolean", "description": "可选：变更计划全部执行完成后是否自动触发正负向双复验（默认 true）"},
						"auto_resolve_on_pass":   map[string]any{"type": "boolean", "description": "可选：双复验正负向全部通过后是否自动关闭关联事件与告警（默认 false）"},
						"steps": map[string]any{
							"type":        "array",
							"minItems":    1,
							"maxItems":    aiops.MaxExternalPlanSteps,
							"description": "按期望执行顺序排列的变更步骤列表（1~20 步；单步变更传 1 个元素）",
							"items": map[string]any{
								"type": "object",
								"properties": map[string]any{
									"type":              map[string]any{"type": "string", "enum": []string{"exec_ssh_command", "sftp_write_file"}, "description": "步骤类型：exec_ssh_command（远程命令）或 sftp_write_file（配置文件修改，服务端自动生成 Unified Diff）"},
									"title":             map[string]any{"type": "string", "description": "可选：本步骤简短标题（如：修改 nginx.conf / 校验配置语法 / 重载服务）"},
									"reason":            map[string]any{"type": "string", "description": "可选：本步骤目的说明"},
									"server_ids":        map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "目标服务器 server_id 列表（exec_ssh_command 支持单/多台主机；sftp_write_file 仅限单台主机，也可直接传 server_id）"},
									"server_id":         map[string]any{"type": "string", "description": "单台目标服务器 server_id（sftp_write_file 推荐填写，exec_ssh_command 单机时也可使用）"},
									"command":           map[string]any{"type": "string", "description": "当 type=exec_ssh_command 时必填：拟执行的非交互式 Shell 命令"},
									"timeout_sec":       map[string]any{"type": "integer", "description": "可选：SSH 步骤超时秒数（默认 45，最大 300）"},
									"path":              map[string]any{"type": "string", "description": "当 type=sftp_write_file 时必填：远程配置文件完整路径"},
									"content":           map[string]any{"type": "string", "description": "当 type=sftp_write_file 时必填：修改后的完整文件内容"},
									"continue_on_error": map[string]any{"type": "boolean", "description": "可选：本步骤执行失败时是否继续执行后续步骤（默认 false，遇错即停并跳过后续步骤）"},
								},
								"required": []string{"type"},
							},
						},
					},
					"required": []string{"title", "reason", "steps"},
				},
			},
		)
	}

	return tools
}

func (s *Server) listResources() []map[string]any {
	return []map[string]any{
		{
			"uri":         "serverneedsafe://agents-md",
			"name":        "Global AGENTS.md SRE Charter",
			"description": "ServerNeedSafe 全局运维智能体规范宪章（AGENTS.md）",
			"mimeType":    "text/markdown",
		},
		{
			"uri":         "serverneedsafe://patrol/pending",
			"name":        "Pending External Patrol Queue",
			"description": "等待外部 AI 认领与深度研判的巡检异常任务队列 (JSON)",
			"mimeType":    "application/json",
		},
		{
			"uri":         "serverneedsafe://monitor/overview",
			"name":        "7x24 Fleet Monitor Overview",
			"description": "全集群 7×24 监控实时态势、KPI 与活跃告警 (JSON)",
			"mimeType":    "application/json",
		},
		{
			"uri":         "serverneedsafe://business/overview",
			"name":        "7x24 Business & Defense-in-Depth Overview",
			"description": "统一业务安全监控总览、主机纵深边界与跨层攻击链 (JSON)",
			"mimeType":    "application/json",
		},
		{
			"uri":         "serverneedsafe://approvals/pending",
			"name":        "Pending External AI HITL Approvals",
			"description": "待管理员在 Web 端审批的外部 AI 变更提案队列 (JSON)",
			"mimeType":    "application/json",
		},
	}
}

func (s *Server) readResource(tok *vault.MCPToken, uri string) (mime string, text string, err error) {
	switch uri {
	case "serverneedsafe://agents-md":
		cfg, err := s.store.GetAgentsMD()
		if err != nil {
			return "", "", err
		}
		return "text/markdown", cfg.Content, nil

	case "serverneedsafe://patrol/pending":
		recs, err := s.store.ListPendingExternalPatrols(20)
		if err != nil {
			return "", "", err
		}
		filtered := filterPatrolRecordsByToken(tok, recs)
		return "application/json", mustMarshalPretty(map[string]any{
			"pending_count": len(filtered),
			"records":       filtered,
		}), nil

	case "serverneedsafe://monitor/overview":
		ov, err := s.store.GetMonitorOverview()
		if err != nil {
			return "", "", err
		}
		ov = s.filterMonitorOverviewByToken(tok, ov)
		return "application/json", mustMarshalPretty(ov), nil

	case "serverneedsafe://business/overview":
		if s.business == nil {
			return "", "", fmt.Errorf("业务安全监控服务尚未就绪")
		}
		ov, err := s.business.BuildOverview()
		if err != nil {
			return "", "", err
		}
		return "application/json", mustMarshalPretty(s.filterBusinessOverviewByToken(tok, ov)), nil

	case "serverneedsafe://approvals/pending":
		aps, _, err := s.store.ListExternalApprovals("pending", 0)
		if err != nil {
			return "", "", err
		}
		aps = filterApprovalsByToken(tok, aps)
		pendingCount := len(aps)
		if len(aps) > 50 {
			aps = aps[:50]
		}
		return "application/json", mustMarshalPretty(map[string]any{
			"pending_count": pendingCount,
			"approvals":     aps,
		}), nil

	default:
		return "", "", fmt.Errorf("未知资源 URI: %s", uri)
	}
}

func (s *Server) listPrompts() []map[string]any {
	return []map[string]any{
		{
			"name":        "patrol_triage",
			"description": "【推荐】认领 ServerNeedSafe 后台巡检队列中的待研判异常任务，结合 AGENTS.md 与只读取证完成根因分析并回写报告",
			"arguments": []map[string]any{
				{
					"name":        "patrol_record_id",
					"description": "可选：指定巡检记录 ID；留空则自动拉取全部待研判任务",
					"required":    false,
				},
			},
		},
		{
			"name":        "full_security_patrol",
			"description": "主动对受管服务器发起一次全面只读健康与安全基线巡检，钻取异常根因、回写巡检报告并沉淀主机记忆",
			"arguments": []map[string]any{
				{
					"name":        "server_ids",
					"description": "可选：逗号分隔的目标 server_id；留空则全量巡检",
					"required":    false,
				},
			},
		},
		{
			"name":        "host_deep_audit",
			"description": "对单台服务器执行深度只读安全基线与性能体检（SSH 配置、端口、进程、容器、磁盘日志）并更新主机画像",
			"arguments": []map[string]any{
				{
					"name":        "server_name",
					"description": "目标服务器名称或 server_id",
					"required":    true,
				},
			},
		},
	}
}

func (s *Server) getPrompt(name string, args map[string]string) (string, []map[string]any, error) {
	switch name {
	case "patrol_triage":
		targetHint := "先调用 `list_patrol_records(pending_only=true)` 获取所有待外部 AI 研判的巡检异常单"
		if id := strings.TrimSpace(args["patrol_record_id"]); id != "" {
			targetHint = fmt.Sprintf("先调用 `claim_patrol(patrol_record_id=%q)` 认领该巡检任务", id)
		}
		text := fmt.Sprintf(`请作为 ServerNeedSafe 资深 Linux SRE 接管本次 AI 巡检研判，严格按以下 SOP 执行：
1. %s（若无待研判任务，可汇报当前集群 7×24 态势是否健康）。
2. 对每条待研判任务调用 `+"`claim_patrol`"+`，仔细阅读返回的全局 AGENTS.md 运维规范、受检主机环境画像（含端口备注与避坑红线）及长期记忆，避免将已知正常业务端口或预期缓存误判为异常。
3. 针对每台出现告警或异常的主机，使用 `+"`exec_readonly_ssh`"+`（例如 `+"`journalctl`"+`、`+"`ss -tulnp`"+`、`+"`ps aux --sort=-%%cpu | head -n 15`"+`、`+"`df -h`"+`、`+"`systemctl status`"+`）或 `+"`sftp_read_file`"+` 进行深一层只读取证，拿到确凿根因证据。
4. 调用 `+"`submit_patrol_report`"+` 将结构化的 `+"`summary`"+`、`+"`root_cause`"+`、`+"`deep_evidence`"+` 与 `+"`recommendations`"+` 回写到 ServerNeedSafe 面板并推送告警。
5. 若发现新的主机服务、端口用途或典型故障根因，调用 `+"`update_host_memory`"+` / `+"`save_memory`"+` 沉淀知识（严禁写入任何明文凭据）。
6. 若确认需要线上修复或配置加固且拥有 `+"`ops_propose`"+` 权限，使用 `+"`propose_change_plan`"+` 一次性提交完整的有序变更步骤列表（可在同一计划内混合编排 `+"`sftp_write_file`"+` 与 `+"`exec_ssh_command`"+`，并关联 `+"`patrol_record_id`"+`），等待管理员一键批准按序执行后通过 `+"`wait_for_approval`"+` 或 `+"`get_approval_status`"+` 核验每步回显。`, targetHint)
		return "认领并完成 ServerNeedSafe 巡检队列的深度研判与回写", []map[string]any{
			{"role": "user", "content": map[string]any{"type": "text", "text": text}},
		}, nil

	case "full_security_patrol":
		scopeHint := "所有授权受管服务器"
		if sids := strings.TrimSpace(args["server_ids"]); sids != "" {
			scopeHint = fmt.Sprintf("指定服务器 (%s)", sids)
		}
		text := fmt.Sprintf(`请对 %s 执行一次主动全量只读安全与健康巡检：
1. 调用 `+"`get_ops_context`"+` 与 `+"`get_monitor_overview`"+` 了解当前运维规范、主机画像与 7×24 监控态势。
2. 调用 `+"`run_patrol`"+` 触发一次全量只读安全基线扫描，拿到 `+"`patrol_record_id`"+` 与各主机实时指标。
3. 对任何出现高负载、高内存/磁盘、新监听端口、SSH 爆破或异常 systemd 服务的主机，使用 `+"`exec_readonly_ssh`"+` 进行深度只读核查。
4. 调用 `+"`submit_patrol_report`"+` 将完整研判报告回写至 ServerNeedSafe 巡检中心，并在需要时更新主机画像或提交受控修复审批提案。`, scopeHint)
		return "主动发起 ServerNeedSafe 全量安全与健康巡检", []map[string]any{
			{"role": "user", "content": map[string]any{"type": "text", "text": text}},
		}, nil

	case "host_deep_audit":
		target := strings.TrimSpace(args["server_name"])
		if target == "" {
			return "", nil, fmt.Errorf("缺少必需参数 server_name")
		}
		text := fmt.Sprintf(`请对主机「%s」执行深度只读安全基线与性能体检：
1. 调用 `+"`list_servers`"+` 找到该主机的 `+"`server_id`"+`，再调用 `+"`get_server_detail`"+` 与 `+"`get_ops_context`"+` 查阅现有态势、端口基线与运维红线。
2. 使用 `+"`exec_readonly_ssh`"+` 与 `+"`sftp_read_file`"+` 检查系统负载、Top 进程、公网监听端口、SSH 登录安全配置 (/etc/ssh/sshd_config)、近期认证失败日志、磁盘/Inode 水位与失败服务。
3. 调用 `+"`update_host_memory`"+` 补齐最新服务与端口画像，并输出「结论先行 → 关键证据 → 加固建议」的中文报告；如需配置修改与服务重载，通过 `+"`propose_change_plan`"+` 一次性提交包含 `+"`sftp_write_file`"+`（含 Diff 预览）、语法校验与服务重载的有序变更计划单。`, target)
		return "单主机深度只读安全基线体检", []map[string]any{
			{"role": "user", "content": map[string]any{"type": "text", "text": text}},
		}, nil

	default:
		return "", nil, fmt.Errorf("未知 Prompt 名称: %s", name)
	}
}

func (s *Server) callTool(c *mcpCallContext, clientName, name string, rawArgs json.RawMessage) (string, bool) {
	if len(rawArgs) == 0 {
		rawArgs = json.RawMessage(`{}`)
	}

	switch name {
	case "list_servers":
		servers, err := s.store.ListServers()
		if err != nil {
			return "获取服务器列表失败: " + err.Error(), true
		}
		allowed := filterServersByToken(c.token, servers)
		return mustMarshalPretty(map[string]any{
			"total":   len(allowed),
			"servers": allowed,
		}), false

	case "get_monitor_overview":
		ov, err := s.store.GetMonitorOverview()
		if err != nil {
			return "获取 7×24 监控总览失败: " + err.Error(), true
		}
		ov = s.filterMonitorOverviewByToken(c.token, ov)
		return mustMarshalPretty(ov), false

	case "get_server_detail":
		var args struct {
			ServerID string `json:"server_id"`
			Range    string `json:"range"`
		}
		_ = json.Unmarshal(rawArgs, &args)
		sid := strings.TrimSpace(args.ServerID)
		if sid == "" {
			return "缺少必填参数 server_id", true
		}
		if !isServerAllowed(c.token, sid) {
			return fmt.Sprintf("当前 MCP 令牌无权访问服务器 %s", sid), true
		}
		detail, err := s.store.GetServerMonitorDetail(sid, monitor.ParseHistoryRange(args.Range))
		if err != nil {
			return "获取服务器监控详情失败: " + err.Error(), true
		}
		if c.token != nil && len(c.token.AllowedServers) > 0 && detail != nil {
			cp := *detail
			cp.Alerts = s.filterAndSanitizeMonitorAlerts(c.token, detail.Alerts)
			return mustMarshalPretty(&cp), false
		}
		return mustMarshalPretty(detail), false

	case "get_business_overview":
		if s.business == nil {
			return "业务安全监控服务尚未就绪", true
		}
		ov, err := s.business.BuildOverview()
		if err != nil {
			return "获取业务安全监控总览失败: " + err.Error(), true
		}
		return mustMarshalPretty(s.filterBusinessOverviewByToken(c.token, ov)), false

	case "get_business_detail":
		if s.business == nil {
			return "业务安全监控服务尚未就绪", true
		}
		var args struct {
			AssetID string `json:"asset_id"`
		}
		_ = json.Unmarshal(rawArgs, &args)
		aid := strings.TrimSpace(args.AssetID)
		if aid == "" {
			return "缺少必填参数 asset_id", true
		}
		detail, err := s.business.BuildAssetDetail(aid)
		if err != nil {
			return "获取业务资产详情失败: " + err.Error(), true
		}
		if !isBusinessAssetAllowedByToken(c.token, detail.Asset) {
			return fmt.Sprintf("当前 MCP 令牌无权访问该业务资产 (%s)", aid), true
		}
		if c.token != nil && len(c.token.AllowedServers) > 0 {
			var extraHosts []vault.HostDefenseSnapshot
			if detail.HostSnapshot != nil {
				extraHosts = []vault.HostDefenseSnapshot{*detail.HostSnapshot}
			}
			vantageScope := s.buildVantageScope(c.token, extraHosts)
			disallowedAssets, disallowedChains := s.buildDisallowedBusinessScope(c.token)
			cp := *detail
			if detail.HostSnapshot != nil {
				hs := sanitizeHostDefenseSnapshotForToken(*detail.HostSnapshot, vantageScope)
				cp.HostSnapshot = &hs
			}
			cp.AttackChains = filterAttackChainsByToken(c.token, detail.AttackChains, disallowedAssets, vantageScope)
			allowedChainDedup := make(map[string]bool, len(cp.AttackChains))
			for _, ch := range cp.AttackChains {
				allowedChainDedup["bizchain|"+ch.ID] = true
			}
			filteredEvents := make([]vault.BusinessSecurityEvent, 0, len(detail.Events))
			for _, ev := range detail.Events {
				if ev.ServerID != "" && !isServerAllowed(c.token, ev.ServerID) {
					continue
				}
				if ev.AssetID != "" && disallowedAssets[ev.AssetID] {
					continue
				}
				if ev.Scope == "attack_chain" && (disallowedChains[ev.DedupKey] || !allowedChainDedup[ev.DedupKey]) {
					continue
				}
				filteredEvents = append(filteredEvents, sanitizeBusinessEventForToken(ev, vantageScope))
			}
			cp.Events = filteredEvents
			return mustMarshalPretty(&cp), false
		}
		return mustMarshalPretty(detail), false

	case "list_business_attack_chains":
		if s.business == nil {
			return "业务安全监控服务尚未就绪", true
		}
		ov, err := s.business.BuildOverview()
		if err != nil {
			return "获取跨层攻击链失败: " + err.Error(), true
		}
		filtered := s.filterBusinessOverviewByToken(c.token, ov)
		return mustMarshalPretty(map[string]any{
			"total":         len(filtered.AttackChains),
			"attack_chains": filtered.AttackChains,
		}), false

	case "run_business_inspection":
		if s.business == nil {
			return "业务安全监控服务尚未就绪", true
		}
		var args struct {
			AssetID               string `json:"asset_id"`
			ServerID              string `json:"server_id"`
			IncludeHostPosture    *bool  `json:"include_host_posture"`
			IncludeActiveMutation bool   `json:"include_active_mutation"`
		}
		_ = json.Unmarshal(rawArgs, &args)
		sid := strings.TrimSpace(args.ServerID)
		aid := strings.TrimSpace(args.AssetID)
		if sid != "" && !isServerAllowed(c.token, sid) {
			return fmt.Sprintf("当前 MCP 令牌无权巡检服务器 %s", sid), true
		}
		includeActive := args.IncludeActiveMutation
		if aid != "" {
			det, dErr := s.business.BuildAssetDetail(aid)
			if dErr != nil {
				return "获取目标业务资产失败: " + dErr.Error(), true
			}
			if !isBusinessAssetAllowedByToken(c.token, det.Asset) {
				return fmt.Sprintf("当前 MCP 令牌无权巡检该业务资产 (%s)", aid), true
			}
			includeActive = args.IncludeActiveMutation && det.Asset.ActiveMutationProbe
		}
		incHost := true
		if args.IncludeHostPosture != nil {
			incHost = *args.IncludeHostPosture
		}
		var allowedServers []string
		if c.token != nil && len(c.token.AllowedServers) > 0 {
			allowedServers = c.token.AllowedServers
		}
		if len(allowedServers) > 0 && sid == "" && aid == "" {
			var allChains []vault.AttackChainFinding
			totalHosts := 0
			totalAssets := 0
			for _, allowedSID := range allowedServers {
				r, rErr := s.business.InspectNow(c.reqCtx, business.InspectOptions{
					ServerID:              allowedSID,
					IncludeHostPosture:    incHost,
					IncludeActiveMutation: includeActive,
					ForceAdminAPI:         true,
					AllowedServerIDs:      allowedServers,
				})
				if rErr == nil && r != nil {
					totalHosts += len(r.HostSnapshots)
					totalAssets += len(r.AssetSnapshots)
					allChains = r.AttackChains
				}
			}
			if ov, oErr := s.business.BuildOverview(); oErr == nil && ov != nil {
				allChains = s.filterBusinessOverviewByToken(c.token, ov).AttackChains
			} else {
				disallowedAssets, _ := s.buildDisallowedBusinessScope(c.token)
				allChains = filterAttackChainsByToken(c.token, allChains, disallowedAssets, s.buildVantageScope(c.token, nil))
			}
			return mustMarshalPretty(map[string]any{
				"ok":                   true,
				"audited_assets_count": totalAssets,
				"audited_hosts_count":  totalHosts,
				"attack_chains_count":  len(allChains),
				"attack_chains":        allChains,
			}), false
		}
		res, err := s.business.InspectNow(c.reqCtx, business.InspectOptions{
			AssetID:               aid,
			ServerID:              sid,
			IncludeHostPosture:    incHost,
			IncludeActiveMutation: includeActive,
			ForceAdminAPI:         true,
			AllowedServerIDs:      allowedServers,
		})
		if err != nil {
			return "执行业务安全巡检失败: " + err.Error(), true
		}
		chains := res.AttackChains
		if len(allowedServers) > 0 {
			if ov, oErr := s.business.BuildOverview(); oErr == nil && ov != nil {
				chains = s.filterBusinessOverviewByToken(c.token, ov).AttackChains
			} else {
				disallowedAssets, _ := s.buildDisallowedBusinessScope(c.token)
				chains = filterAttackChainsByToken(c.token, chains, disallowedAssets, s.buildVantageScope(c.token, nil))
			}
		}
		return mustMarshalPretty(map[string]any{
			"ok":                   true,
			"audited_assets_count": len(res.AssetSnapshots),
			"audited_hosts_count":  len(res.HostSnapshots),
			"attack_chains_count":  len(chains),
			"attack_chains":        chains,
		}), false

	case "run_business_dual_verification":
		if s.business == nil {
			return "业务安全监控服务尚未就绪", true
		}
		var args struct {
			AssetIDs              []string `json:"asset_ids"`
			ServerIDs             []string `json:"server_ids"`
			EventIDs              []string `json:"event_ids"`
			ChainIDs              []string `json:"chain_ids"`
			ApprovalID            string   `json:"approval_id"`
			IncludeActiveMutation *bool    `json:"include_active_mutation"`
			AutoResolve           bool     `json:"auto_resolve"`
		}
		if len(strings.TrimSpace(string(rawArgs))) > 0 {
			if err := json.Unmarshal(rawArgs, &args); err != nil {
				return "双复验参数 JSON 解析失败: " + err.Error(), true
			}
		}
		approvalID := strings.TrimSpace(args.ApprovalID)
		if c.token != nil && c.token.Scope == vault.MCPScopePatrolReadOnly {
			if args.AutoResolve {
				return "当前 MCP 令牌为只读巡检权限 (patrol_readonly)，不允许使用 auto_resolve 自动关闭事件与告警", true
			}
			if approvalID != "" {
				return "当前 MCP 令牌为只读巡检权限 (patrol_readonly)，不允许向审批单挂载双复验报告", true
			}
		}
		trimSlice := func(in []string) []string {
			out := make([]string, 0, len(in))
			for _, v := range in {
				if t := strings.TrimSpace(v); t != "" {
					out = append(out, t)
				}
			}
			return out
		}
		args.ServerIDs = trimSlice(args.ServerIDs)
		args.AssetIDs = trimSlice(args.AssetIDs)
		args.EventIDs = trimSlice(args.EventIDs)
		args.ChainIDs = trimSlice(args.ChainIDs)
		for _, sid := range args.ServerIDs {
			if !isServerAllowed(c.token, sid) {
				return fmt.Sprintf("当前 MCP 令牌无权复验服务器 %s", sid), true
			}
		}
		for _, aid := range args.AssetIDs {
			if det, dErr := s.business.BuildAssetDetail(aid); dErr == nil && !isBusinessAssetAllowedByToken(c.token, det.Asset) {
				return fmt.Sprintf("当前 MCP 令牌无权复验业务资产 %s", aid), true
			}
		}
		if approvalID != "" {
			if s.ai == nil {
				return "审批服务尚未就绪", true
			}
			ap, aErr := s.store.GetExternalApproval(approvalID)
			if aErr != nil {
				return "查询目标审批单失败: " + aErr.Error(), true
			}
			if !isApprovalAllowedByToken(c.token, *ap) {
				return fmt.Sprintf("当前 MCP 令牌无权操作审批单 %s", approvalID), true
			}
			if !vault.IsExternalApprovalVerifiable(ap.Status) {
				return fmt.Sprintf("审批单 %s 当前状态为 %s，仅已完成或部分完成的审批单可挂载修复后双复验报告", approvalID, ap.Status), true
			}
		}
		incActive := true
		if args.IncludeActiveMutation != nil {
			incActive = *args.IncludeActiveMutation
		}
		var allowedServers []string
		if c.token != nil && len(c.token.AllowedServers) > 0 {
			allowedServers = c.token.AllowedServers
		}
		report, err := s.business.RunDualVerification(c.reqCtx, business.DualVerifyRequest{
			TriggerSource:         "mcp",
			ApprovalID:            approvalID,
			AssetIDs:              args.AssetIDs,
			ServerIDs:             args.ServerIDs,
			EventIDs:              args.EventIDs,
			ChainIDs:              args.ChainIDs,
			IncludeActiveMutation: incActive,
			AutoResolve:           args.AutoResolve,
			AllowedServerIDs:      allowedServers,
			ClientIP:              c.clientIP,
		})
		if err != nil {
			return "执行修复后双复验失败: " + err.Error(), true
		}
		if approvalID != "" && s.ai != nil {
			if _, aErr := s.ai.AttachApprovalDualVerification(approvalID, report); aErr != nil {
				return "挂载审批单双复验报告失败: " + aErr.Error(), true
			}
		}
		vantageScope := s.buildVantageScope(c.token, nil)
		sanitized := sanitizeDualVerificationForToken(*report, vantageScope)
		return mustMarshalPretty(sanitized), false

	case "run_business_preflight_gate":
		if s.business == nil {
			return "业务安全监控服务尚未就绪", true
		}
		var args struct {
			AssetIDs              []string `json:"asset_ids"`
			ServerIDs             []string `json:"server_ids"`
			Refresh               *bool    `json:"refresh"`
			Strict                bool     `json:"strict"`
			IncludeActiveMutation bool     `json:"include_active_mutation"`
		}
		if len(strings.TrimSpace(string(rawArgs))) > 0 {
			if err := json.Unmarshal(rawArgs, &args); err != nil {
				return "上线前安全门禁参数 JSON 解析失败: " + err.Error(), true
			}
		}
		for i := range args.ServerIDs {
			args.ServerIDs[i] = strings.TrimSpace(args.ServerIDs[i])
			if args.ServerIDs[i] != "" && !isServerAllowed(c.token, args.ServerIDs[i]) {
				return fmt.Sprintf("当前 MCP 令牌无权检验服务器 %s", args.ServerIDs[i]), true
			}
		}
		for i := range args.AssetIDs {
			args.AssetIDs[i] = strings.TrimSpace(args.AssetIDs[i])
			if args.AssetIDs[i] != "" {
				if det, dErr := s.business.BuildAssetDetail(args.AssetIDs[i]); dErr == nil && !isBusinessAssetAllowedByToken(c.token, det.Asset) {
					return fmt.Sprintf("当前 MCP 令牌无权检验业务资产 %s", args.AssetIDs[i]), true
				}
			}
		}
		var allowedServers []string
		if c.token != nil && len(c.token.AllowedServers) > 0 {
			allowedServers = c.token.AllowedServers
		}
		report, err := s.business.RunPreFlightGate(c.reqCtx, business.PreFlightGateRequest{
			AssetIDs:              args.AssetIDs,
			ServerIDs:             args.ServerIDs,
			Refresh:               args.Refresh,
			Strict:                args.Strict,
			IncludeActiveMutation: args.IncludeActiveMutation,
			AllowedServerIDs:      allowedServers,
		})
		if err != nil {
			return "执行上线前安全门禁失败: " + err.Error(), true
		}
		vantageScope := s.buildVantageScope(c.token, nil)
		sanitized := sanitizePreFlightGateForToken(*report, vantageScope)
		return mustMarshalPretty(sanitized), false

	case "list_alerts":
		var args struct {
			Status   string `json:"status"`
			ServerID string `json:"server_id"`
			Limit    int    `json:"limit"`
		}
		_ = json.Unmarshal(rawArgs, &args)
		if args.Limit <= 0 || args.Limit > 200 {
			args.Limit = 50
		}
		if sid := strings.TrimSpace(args.ServerID); sid != "" && !isServerAllowed(c.token, sid) {
			return fmt.Sprintf("当前 MCP 令牌无权访问服务器 %s", sid), true
		}
		alerts, err := s.store.ListMonitorAlerts(strings.TrimSpace(args.Status), strings.TrimSpace(args.ServerID), args.Limit)
		if err != nil {
			return "获取告警列表失败: " + err.Error(), true
		}
		filtered := s.filterAndSanitizeMonitorAlerts(c.token, alerts)
		return mustMarshalPretty(map[string]any{
			"count":  len(filtered),
			"alerts": filtered,
		}), false

	case "run_patrol":
		var args struct {
			ServerIDs []string `json:"server_ids"`
		}
		_ = json.Unmarshal(rawArgs, &args)
		targetIDs := args.ServerIDs
		if len(targetIDs) > 0 {
			for _, sid := range targetIDs {
				if !isServerAllowed(c.token, sid) {
					return fmt.Sprintf("当前 MCP 令牌无权巡检服务器 %s", sid), true
				}
			}
		} else if len(c.token.AllowedServers) > 0 {
			targetIDs = slices.Clone(c.token.AllowedServers)
		}
		rec, err := s.ai.RunPatrolForServers(c.reqCtx, "external_mcp", true, targetIDs, clientName)
		if err != nil {
			return "触发只读巡检失败: " + err.Error(), true
		}
		srvIDs := make([]string, 0, len(rec.Findings))
		for _, f := range rec.Findings {
			srvIDs = append(srvIDs, f.ServerID)
		}
		return mustMarshalPretty(map[string]any{
			"patrol_record": rec,
			"ops_context":   s.ai.BuildPatrolContextBlock(srvIDs),
			"next_step":     "请结合 ops_context 与 findings 评估异常，必要时使用 exec_readonly_ssh / sftp_read_file 深度取证，然后调用 submit_patrol_report 回写结构化结论。",
		}), false

	case "list_patrol_records":
		var args struct {
			PendingOnly bool `json:"pending_only"`
			Limit       int  `json:"limit"`
		}
		_ = json.Unmarshal(rawArgs, &args)
		if args.Limit <= 0 || args.Limit > 50 {
			args.Limit = 15
		}
		var recs []vault.PatrolRecord
		var err error
		if args.PendingOnly {
			recs, err = s.store.ListPendingExternalPatrols(args.Limit)
		} else {
			recs, _, err = s.store.ListPatrolRecords(args.Limit, false)
		}
		if err != nil {
			return "获取巡检记录失败: " + err.Error(), true
		}
		filtered := filterPatrolRecordsByToken(c.token, recs)
		return mustMarshalPretty(map[string]any{
			"count":        len(filtered),
			"pending_only": args.PendingOnly,
			"records":      filtered,
		}), false

	case "claim_patrol":
		var args struct {
			PatrolRecordID string `json:"patrol_record_id"`
		}
		_ = json.Unmarshal(rawArgs, &args)
		recID := strings.TrimSpace(args.PatrolRecordID)
		if recID == "" {
			return "缺少必填参数 patrol_record_id", true
		}
		existing, err := s.store.GetPatrolRecord(recID)
		if err != nil {
			return "认领巡检记录失败: " + err.Error(), true
		}
		if !isPatrolRecordAllowedForWrite(c.token, *existing) {
			return "当前 MCP 令牌无权认领包含未授权服务器的巡检记录", true
		}
		rec, err := s.store.ClaimPatrolRecord(recID, clientName, c.clientIP)
		if err != nil {
			return "认领巡检记录失败: " + err.Error(), true
		}
		filtered := filterSinglePatrolRecordByToken(c.token, *rec)
		srvIDs := make([]string, 0, len(filtered.Findings))
		for _, f := range filtered.Findings {
			srvIDs = append(srvIDs, f.ServerID)
		}
		if len(srvIDs) == 0 && c.token != nil && len(c.token.AllowedServers) > 0 {
			srvIDs = slices.Clone(c.token.AllowedServers)
		}
		return mustMarshalPretty(map[string]any{
			"patrol_record": filtered,
			"ops_context":   s.ai.BuildPatrolContextBlock(srvIDs),
			"instructions":  "任务已认领。请先核对 AGENTS.md 与主机画像（避免误报），使用 exec_readonly_ssh / sftp_read_file 钻取日志或端口证据后，调用 submit_patrol_report 回写研判报告。",
		}), false

	case "submit_patrol_report":
		var args struct {
			PatrolRecordID  string   `json:"patrol_record_id"`
			Summary         string   `json:"summary"`
			RootCause       string   `json:"root_cause"`
			Recommendations []string `json:"recommendations"`
			DeepEvidence    []string `json:"deep_evidence"`
			ModelName       string   `json:"model_name"`
			ClientName      string   `json:"client_name"`
			DispatchWebhook *bool    `json:"dispatch_webhook"`
		}
		if err := json.Unmarshal(rawArgs, &args); err != nil {
			return "参数解析失败: " + err.Error(), true
		}
		recID := strings.TrimSpace(args.PatrolRecordID)
		if recID == "" {
			return "缺少必填参数 patrol_record_id", true
		}
		existing, err := s.store.GetPatrolRecord(recID)
		if err != nil {
			return "回写巡检报告失败: " + err.Error(), true
		}
		if !isPatrolRecordAllowedForWrite(c.token, *existing) {
			return "当前 MCP 令牌无权回写包含未授权服务器的巡检报告", true
		}
		extClient := strings.TrimSpace(args.ClientName)
		if extClient == "" {
			extClient = clientName
		} else {
			extClient = friendlyClientName(extClient)
		}
		updated, err := s.ai.SubmitExternalPatrolReport(c.reqCtx, aiops.ExternalPatrolReportInput{
			PatrolRecordID:  recID,
			Summary:         args.Summary,
			RootCause:       args.RootCause,
			Recommendations: args.Recommendations,
			DeepEvidence:    args.DeepEvidence,
			ExternalClient:  extClient,
			AIModel:         strings.TrimSpace(args.ModelName),
			DispatchWebhook: args.DispatchWebhook,
			ClientIP:        c.clientIP,
		})
		if err != nil {
			return "回写巡检报告失败: " + err.Error(), true
		}
		return mustMarshalPretty(map[string]any{
			"ok":                  true,
			"patrol_record_id":    updated.ID,
			"analysis_state":      updated.AnalysisState,
			"external_client":     updated.ExternalClient,
			"ai_model":            updated.AIModel,
			"ai_webhook_notified": updated.AIWebhookNotified,
		}), false

	case "probe_server":
		var args struct {
			ServerID string `json:"server_id"`
		}
		_ = json.Unmarshal(rawArgs, &args)
		sid := strings.TrimSpace(args.ServerID)
		if sid == "" {
			return "缺少必填参数 server_id", true
		}
		if !isServerAllowed(c.token, sid) {
			return fmt.Sprintf("当前 MCP 令牌无权探测服务器 %s", sid), true
		}
		probe, err := s.ssh.ProbeServer(sid, "", c.clientIP)
		if err != nil {
			return "探针执行失败: " + err.Error(), true
		}
		s.store.RecordAudit("mcp.probe", probe.ServerName, fmt.Sprintf("外部 AI (%s) 执行只读连通探针", clientName), c.clientIP, true)
		return mustMarshalPretty(probe), false

	case "exec_readonly_ssh":
		var args struct {
			ServerIDs  []string `json:"server_ids"`
			Command    string   `json:"command"`
			Reason     string   `json:"reason"`
			TimeoutSec int      `json:"timeout_sec"`
		}
		if err := json.Unmarshal(rawArgs, &args); err != nil {
			return "参数解析失败: " + err.Error(), true
		}
		if len(args.ServerIDs) == 0 {
			return "缺少必填参数 server_ids", true
		}
		for _, sid := range args.ServerIDs {
			if !isServerAllowed(c.token, sid) {
				return fmt.Sprintf("当前 MCP 令牌无权访问服务器 %s", sid), true
			}
		}
		cmd := strings.TrimSpace(args.Command)
		risk, why := aiops.ClassifyCommand(cmd)
		if risk == aiops.RiskBlocked {
			s.store.RecordAudit("mcp.blocked", strings.Join(args.ServerIDs, ","), fmt.Sprintf("外部 AI (%s) 只读接口尝试执行毁灭性命令被拦截: %.80s", clientName, cmd), c.clientIP, false)
			return "安全熔断器硬拦截: " + why, true
		}
		if risk != aiops.RiskReadOnly {
			s.store.RecordAudit("mcp.readonly_denied", strings.Join(args.ServerIDs, ","), fmt.Sprintf("外部 AI (%s) 只读接口拒绝状态变更命令: %.80s (%s)", clientName, cmd, why), c.clientIP, false)
			return fmt.Sprintf("已拒绝在只读接口执行非只读命令（原因：%s）。如需执行状态变更或修复命令，请调用 propose_change_plan 提交有序变更计划至 ServerNeedSafe Web 端 HITL 审批队列。", why), true
		}
		timeout := time.Duration(args.TimeoutSec) * time.Second
		if timeout <= 0 || timeout > 60*time.Second {
			timeout = 20 * time.Second
		}
		results := s.ssh.BatchExecute(args.ServerIDs, cmd, timeout, c.clientIP)
		s.store.RecordAudit("mcp.exec_readonly", strings.Join(args.ServerIDs, ","), fmt.Sprintf("外部 AI (%s) 执行只读取证: %.75s", clientName, cmd), c.clientIP, true)
		return aiops.FormatBatchExecOutput(results), false

	case "sftp_list_dir":
		var args struct {
			ServerID string `json:"server_id"`
			Path     string `json:"path"`
		}
		_ = json.Unmarshal(rawArgs, &args)
		sid := strings.TrimSpace(args.ServerID)
		if sid == "" {
			return "缺少必填参数 server_id", true
		}
		if !isServerAllowed(c.token, sid) {
			return fmt.Sprintf("当前 MCP 令牌无权访问服务器 %s", sid), true
		}
		resp, err := s.ssh.SFTPList(sid, strings.TrimSpace(args.Path), c.clientIP)
		if err != nil {
			return "SFTP 目录列举失败: " + err.Error(), true
		}
		s.store.RecordAudit("mcp.sftp_list", sid+":"+args.Path, fmt.Sprintf("外部 AI (%s) 只读列举目录", clientName), c.clientIP, true)
		return mustMarshalPretty(resp), false

	case "sftp_read_file":
		var args struct {
			ServerID string `json:"server_id"`
			Path     string `json:"path"`
		}
		_ = json.Unmarshal(rawArgs, &args)
		sid := strings.TrimSpace(args.ServerID)
		filePath := strings.TrimSpace(args.Path)
		if sid == "" || filePath == "" {
			return "缺少必填参数 server_id 或 path", true
		}
		if !isServerAllowed(c.token, sid) {
			return fmt.Sprintf("当前 MCP 令牌无权访问服务器 %s", sid), true
		}
		if aiops.IsBlockedReadPath(filePath) {
			s.store.RecordAudit("mcp.blocked", sid+":"+filePath, fmt.Sprintf("外部 AI (%s) 尝试读取受保护敏感文件被硬拦截", clientName), c.clientIP, false)
			return fmt.Sprintf("安全护栏禁止读取敏感凭据/密钥文件 (%s)", filePath), true
		}
		content, err := s.ssh.SFTPReadText(sid, filePath, c.clientIP)
		if err != nil {
			return "SFTP 读取文件失败: " + err.Error(), true
		}
		s.store.RecordAudit("mcp.sftp_read", sid+":"+filePath, fmt.Sprintf("外部 AI (%s) 只读查看远程文件", clientName), c.clientIP, true)
		if len(content) > 24000 {
			content = aiops.TruncateUTF8Bytes(content, 24000) + "\n... [文件内容过长已截断]"
		}
		return content, false

	case "get_ops_context":
		var args struct {
			ServerIDs []string `json:"server_ids"`
		}
		_ = json.Unmarshal(rawArgs, &args)
		for _, sid := range args.ServerIDs {
			trimmed := strings.TrimSpace(sid)
			if trimmed != "" && !isServerAllowed(c.token, trimmed) {
				return fmt.Sprintf("当前 MCP 令牌无权获取服务器 %s 的运维上下文", trimmed), true
			}
		}
		sids := filterServerIDsByToken(c.token, args.ServerIDs)
		agentsMD, _ := s.store.GetAgentsMD()
		runbooks, _ := s.store.ListRunbooks()
		rbIndex := make([]map[string]any, 0, len(runbooks))
		for _, rb := range runbooks {
			rbIndex = append(rbIndex, map[string]any{
				"id":       rb.ID,
				"title":    rb.Title,
				"category": rb.Category,
				"symptom":  rb.Symptom,
				"tags":     rb.Tags,
			})
		}
		return mustMarshalPretty(map[string]any{
			"agents_md_enabled": agentsMD.Enabled,
			"agents_md":         agentsMD.Content,
			"patrol_context":    s.ai.BuildPatrolContextBlock(sids),
			"runbook_index":     rbIndex,
		}), false

	case "search_memory":
		var args struct {
			Query    string `json:"query"`
			ServerID string `json:"server_id"`
			Category string `json:"category"`
			Limit    int    `json:"limit"`
		}
		_ = json.Unmarshal(rawArgs, &args)
		if sid := strings.TrimSpace(args.ServerID); sid != "" && !isServerAllowed(c.token, sid) {
			return fmt.Sprintf("当前 MCP 令牌无权检索服务器 %s 的记忆", sid), true
		}
		var allowed []string
		if c.token != nil && len(c.token.AllowedServers) > 0 {
			allowed = c.token.AllowedServers
		}
		out, _ := s.ai.SearchMemoryScoped(args.Query, args.ServerID, args.Category, args.Limit, allowed)
		return out, false

	case "get_runbook":
		var args struct {
			RunbookID string `json:"runbook_id"`
			Query     string `json:"query"`
		}
		_ = json.Unmarshal(rawArgs, &args)
		out, found := s.ai.GetRunbookText(args.RunbookID, args.Query)
		return out, !found

	case "update_host_memory":
		var args struct {
			ServerID    string   `json:"server_id"`
			Summary     string   `json:"summary"`
			OSArch      string   `json:"os_arch"`
			KeyServices []string `json:"key_services"`
			DeployPaths []string `json:"deploy_paths"`
			PortsNote   string   `json:"ports_note"`
			Constraints string   `json:"constraints"`
			Notes       string   `json:"notes"`
		}
		if err := json.Unmarshal(rawArgs, &args); err != nil {
			return "参数解析失败: " + err.Error(), true
		}
		sid := strings.TrimSpace(args.ServerID)
		if sid == "" {
			return "缺少必填参数 server_id", true
		}
		if !isServerAllowed(c.token, sid) {
			return fmt.Sprintf("当前 MCP 令牌无权更新服务器 %s 的画像", sid), true
		}
		mem, err := s.store.UpsertHostMemory(vault.HostMemory{
			ServerID:    sid,
			Summary:     args.Summary,
			OSArch:      args.OSArch,
			KeyServices: args.KeyServices,
			DeployPaths: args.DeployPaths,
			PortsNote:   args.PortsNote,
			Constraints: args.Constraints,
			Notes:       args.Notes,
		}, true, c.clientIP)
		if err != nil {
			return "更新主机画像失败: " + err.Error(), true
		}
		s.store.RecordAudit("mcp.host_memory_update", mem.ServerName, fmt.Sprintf("外部 AI (%s) 增量更新主机画像", clientName), c.clientIP, true)
		return mustMarshalPretty(map[string]any{"ok": true, "host_memory": mem}), false

	case "save_memory":
		var args struct {
			Scope      string   `json:"scope"`
			ServerIDs  []string `json:"server_ids"`
			Category   string   `json:"category"`
			Title      string   `json:"title"`
			Content    string   `json:"content"`
			Tags       []string `json:"tags"`
			Importance int      `json:"importance"`
			Pinned     bool     `json:"pinned"`
		}
		if err := json.Unmarshal(rawArgs, &args); err != nil {
			return "参数解析失败: " + err.Error(), true
		}
		for _, sid := range args.ServerIDs {
			if !isServerAllowed(c.token, sid) {
				return fmt.Sprintf("当前 MCP 令牌无权写入服务器 %s 的记忆", sid), true
			}
		}
		tags := append(slices.Clone(args.Tags), clientName)
		saved, err := s.store.UpsertAIMemory(vault.AIMemoryEntry{
			Scope:      args.Scope,
			ServerIDs:  args.ServerIDs,
			Category:   args.Category,
			Title:      args.Title,
			Content:    args.Content,
			Tags:       tags,
			Importance: args.Importance,
			Pinned:     args.Pinned,
			Source:     "ai",
		}, true, c.clientIP)
		if err != nil {
			return "保存长期记忆失败: " + err.Error(), true
		}
		return mustMarshalPretty(map[string]any{"ok": true, "memory": saved}), false

	case "save_runbook":
		var args struct {
			Title           string   `json:"title"`
			Category        string   `json:"category"`
			Tags            []string `json:"tags"`
			Symptom         string   `json:"symptom"`
			RootCause       string   `json:"root_cause"`
			DiagnosticSteps []string `json:"diagnostic_steps"`
			FixCommands     []string `json:"fix_commands"`
			Verification    string   `json:"verification"`
		}
		if err := json.Unmarshal(rawArgs, &args); err != nil {
			return "参数解析失败: " + err.Error(), true
		}
		rb, err := s.store.UpsertRunbook(vault.AIRunbook{
			Title:           args.Title,
			Category:        args.Category,
			Tags:            append(slices.Clone(args.Tags), clientName),
			Symptom:         args.Symptom,
			RootCause:       args.RootCause,
			DiagnosticSteps: args.DiagnosticSteps,
			FixCommands:     args.FixCommands,
			Verification:    args.Verification,
		}, false, c.clientIP)
		if err != nil {
			return "保存 Runbook 失败: " + err.Error(), true
		}
		return mustMarshalPretty(map[string]any{"ok": true, "runbook": rb}), false

	case "propose_ssh_command", "propose_sftp_write":
		return fmt.Sprintf("工具 %s 已下线并统一收口至 propose_change_plan。请改用 propose_change_plan 提交有序步骤列表 steps（单步变更传 1 个元素，多步可按执行顺序混合编排 exec_ssh_command 与 sftp_write_file）。", name), true

	case "propose_change_plan":
		if c.token.Scope != vault.MCPScopeOpsPropose {
			return "权限不足：当前 MCP 令牌作用域为 patrol_readonly，仅支持只读取证与报告回写；如需提交变更审批计划，请使用 ops_propose 作用域令牌。", true
		}
		var args struct {
			Title               string   `json:"title"`
			Reason              string   `json:"reason"`
			PatrolRecordID      string   `json:"patrol_record_id"`
			BusinessAssetIDs    []string `json:"business_asset_ids"`
			BusinessEventIDs    []string `json:"business_event_ids"`
			AttackChainIDs      []string `json:"attack_chain_ids"`
			AutoVerifyAfterExec *bool    `json:"auto_verify_after_exec"`
			AutoResolveOnPass   bool     `json:"auto_resolve_on_pass"`
			Steps               []struct {
				Type            string   `json:"type"`
				Title           string   `json:"title"`
				Reason          string   `json:"reason"`
				ServerIDs       []string `json:"server_ids"`
				ServerID        string   `json:"server_id"`
				Command         string   `json:"command"`
				TimeoutSec      int      `json:"timeout_sec"`
				Path            string   `json:"path"`
				Content         string   `json:"content"`
				ContinueOnError bool     `json:"continue_on_error"`
			} `json:"steps"`
		}
		if err := json.Unmarshal(rawArgs, &args); err != nil {
			return "参数解析失败: " + err.Error(), true
		}
		if len(args.Steps) == 0 {
			return "缺少必填参数 steps（至少包含 1 个有序变更步骤）", true
		}
		stepInputs := make([]aiops.ExternalApprovalStepInput, 0, len(args.Steps))
		for idx, st := range args.Steps {
			sids := make([]string, 0, len(st.ServerIDs)+1)
			for _, sid := range st.ServerIDs {
				sid = strings.TrimSpace(sid)
				if sid != "" && !slices.Contains(sids, sid) {
					sids = append(sids, sid)
				}
			}
			if single := strings.TrimSpace(st.ServerID); single != "" && !slices.Contains(sids, single) {
				sids = append(sids, single)
			}
			if len(sids) == 0 {
				return fmt.Sprintf("第 %d 步缺少目标服务器参数 server_id 或 server_ids", idx+1), true
			}
			for _, sid := range sids {
				if !isServerAllowed(c.token, sid) {
					return fmt.Sprintf("当前 MCP 令牌无权对第 %d 步指定的服务器 %s 提交变更计划", idx+1, sid), true
				}
			}
			stepInputs = append(stepInputs, aiops.ExternalApprovalStepInput{
				Title:           st.Title,
				ToolName:        strings.TrimSpace(st.Type),
				ServerIDs:       sids,
				Command:         st.Command,
				TimeoutSec:      st.TimeoutSec,
				FilePath:        st.Path,
				NewContent:      st.Content,
				Reason:          st.Reason,
				ContinueOnError: st.ContinueOnError,
			})
		}

		cleanBizAssets := make([]string, 0, len(args.BusinessAssetIDs))
		for _, rawAid := range args.BusinessAssetIDs {
			aid := strings.TrimSpace(rawAid)
			if aid == "" {
				continue
			}
			if s.business != nil {
				det, dErr := s.business.BuildAssetDetail(aid)
				if dErr != nil {
					return fmt.Sprintf("关联业务资产 %s 不存在或不可访问", aid), true
				}
				if !isBusinessAssetAllowedByToken(c.token, det.Asset) {
					return fmt.Sprintf("当前 MCP 令牌无权关联业务资产 %s", aid), true
				}
			}
			if !slices.Contains(cleanBizAssets, aid) {
				cleanBizAssets = append(cleanBizAssets, aid)
			}
		}
		cleanBizEvents := make([]string, 0, len(args.BusinessEventIDs))
		cleanChains := make([]string, 0, len(args.AttackChainIDs))
		if len(args.BusinessEventIDs) > 0 || len(args.AttackChainIDs) > 0 {
			rt := s.store.GetBusinessRuntimeState()
			evByID := make(map[string]vault.BusinessSecurityEvent, len(rt.Events))
			for _, ev := range rt.Events {
				evByID[ev.ID] = ev
			}
			chByID := make(map[string]vault.AttackChainFinding, len(rt.AttackChains))
			for _, ch := range rt.AttackChains {
				chByID[ch.ID] = ch
			}
			for _, rawEid := range args.BusinessEventIDs {
				eid := strings.TrimSpace(rawEid)
				if eid == "" {
					continue
				}
				if ev, ok := evByID[eid]; ok {
					if ev.ServerID != "" && !isServerAllowed(c.token, ev.ServerID) {
						return fmt.Sprintf("当前 MCP 令牌无权关联事件 %s", eid), true
					}
					if ev.AssetID != "" && s.business != nil {
						if det, dErr := s.business.BuildAssetDetail(ev.AssetID); dErr == nil && !isBusinessAssetAllowedByToken(c.token, det.Asset) {
							return fmt.Sprintf("当前 MCP 令牌无权关联事件 %s", eid), true
						}
					}
				}
				if !slices.Contains(cleanBizEvents, eid) {
					cleanBizEvents = append(cleanBizEvents, eid)
				}
			}
			for _, rawCid := range args.AttackChainIDs {
				cid := strings.TrimSpace(rawCid)
				if cid == "" {
					continue
				}
				if ch, ok := chByID[cid]; ok {
					for _, sid := range ch.ServerIDs {
						if sid != "" && !isServerAllowed(c.token, sid) {
							return fmt.Sprintf("当前 MCP 令牌无权关联攻击链 %s", cid), true
						}
					}
				}
				if !slices.Contains(cleanChains, cid) {
					cleanChains = append(cleanChains, cid)
				}
			}
		}
		var planAllowedServers []string
		if c.token != nil && len(c.token.AllowedServers) > 0 {
			planAllowedServers = slices.Clone(c.token.AllowedServers)
		}

		ap, err := s.ai.CreateExternalChangePlan(c.reqCtx, aiops.ExternalChangePlanInput{
			Title:               args.Title,
			Reason:              args.Reason,
			PatrolRecordID:      args.PatrolRecordID,
			BusinessAssetIDs:    cleanBizAssets,
			BusinessEventIDs:    cleanBizEvents,
			AttackChainIDs:      cleanChains,
			AllowedServerIDs:    planAllowedServers,
			AutoVerifyAfterExec: args.AutoVerifyAfterExec,
			AutoResolveOnPass:   args.AutoResolveOnPass,
			TokenID:             c.token.ID,
			TokenName:           c.token.Name,
			ClientName:          clientName,
			Steps:               stepInputs,
			ClientIP:            c.clientIP,
		})
		if err != nil {
			return "提交变更审批计划失败: " + err.Error(), true
		}

		stepSummary := make([]map[string]any, 0, len(ap.Steps))
		for _, st := range ap.Steps {
			item := map[string]any{
				"id":                st.ID,
				"index":             st.Index,
				"title":             st.Title,
				"type":              st.ToolName,
				"server_ids":        st.ServerIDs,
				"server_names":      st.ServerNames,
				"status":            st.Status,
				"blocked":           st.Blocked,
				"continue_on_error": st.ContinueOnError,
			}
			if st.BlockedReason != "" {
				item["blocked_reason"] = st.BlockedReason
			}
			if st.DiffPreview != "" {
				item["diff_preview"] = st.DiffPreview
			}
			stepSummary = append(stepSummary, item)
		}
		msg := fmt.Sprintf("已将包含 %d 个有序步骤的变更计划提交至 ServerNeedSafe Web 端左侧「执行审批」，等待管理员一键批准后按序执行。可调用 wait_for_approval 或 get_approval_status 查询每步执行进度与输出。", ap.TotalSteps)
		if ap.BlockedSteps > 0 {
			msg = fmt.Sprintf("变更计划已进入审批队列，但其中 %d/%d 步命中安全熔断已被标红锁定且无法执行（其余 %d 步待管理员审阅批准）。", ap.BlockedSteps, ap.TotalSteps, ap.ExecutableSteps)
		}
		return mustMarshalPretty(map[string]any{
			"ok":                true,
			"approval_id":       ap.ID,
			"title":             ap.Title,
			"status":            ap.Status,
			"total_steps":       ap.TotalSteps,
			"executable_steps":  ap.ExecutableSteps,
			"blocked_steps":     ap.BlockedSteps,
			"has_blocked_steps": ap.BlockedSteps > 0,
			"webhook_notified":  ap.WebhookNotified,
			"steps":             stepSummary,
			"message":           msg,
		}), false

	case "list_approvals":
		var args struct {
			Status string `json:"status"`
			Limit  int    `json:"limit"`
		}
		_ = json.Unmarshal(rawArgs, &args)
		status := strings.TrimSpace(args.Status)
		if status == "" {
			status = "pending"
		}
		if args.Limit <= 0 || args.Limit > 100 {
			args.Limit = 20
		}
		allAps, _, err := s.store.ListExternalApprovals("all", 0)
		if err != nil {
			return "获取审批列表失败: " + err.Error(), true
		}
		allowedAll := filterApprovalsByToken(c.token, allAps)
		pendingTotal := 0
		runningTotal := 0
		filtered := make([]vault.ExternalApproval, 0, min(args.Limit, len(allowedAll)))
		statusFilter := strings.ToLower(status)
		for _, ap := range allowedAll {
			if ap.Status == "pending" {
				pendingTotal++
			} else if ap.Status == "running" {
				runningTotal++
			}
			if !matchMCPApprovalStatusFilter(ap.Status, statusFilter) {
				continue
			}
			if len(filtered) < args.Limit {
				filtered = append(filtered, ap)
			}
		}
		return mustMarshalPretty(map[string]any{
			"pending_total": pendingTotal,
			"running_total": runningTotal,
			"count":         len(filtered),
			"approvals":     filtered,
		}), false

	case "get_approval_status":
		var args struct {
			ApprovalID string `json:"approval_id"`
		}
		_ = json.Unmarshal(rawArgs, &args)
		apID := strings.TrimSpace(args.ApprovalID)
		if apID == "" {
			return "缺少必填参数 approval_id", true
		}
		ap, err := s.store.GetExternalApproval(apID)
		if err != nil {
			return "查询审批单失败: " + err.Error(), true
		}
		if !isApprovalAllowedByToken(c.token, *ap) {
			return "当前 MCP 令牌无权查看该审批单", true
		}
		return mustMarshalPretty(sanitizeApprovalForMCP(*ap, false)), false

	case "wait_for_approval":
		var args struct {
			ApprovalID string `json:"approval_id"`
			TimeoutSec int    `json:"timeout_sec"`
		}
		_ = json.Unmarshal(rawArgs, &args)
		apID := strings.TrimSpace(args.ApprovalID)
		if apID == "" {
			return "缺少必填参数 approval_id", true
		}
		existing, err := s.store.GetExternalApproval(apID)
		if err != nil {
			return "查询审批单失败: " + err.Error(), true
		}
		if !isApprovalAllowedByToken(c.token, *existing) {
			return "当前 MCP 令牌无权查看该审批单", true
		}
		timeoutSec := args.TimeoutSec
		if timeoutSec <= 0 {
			timeoutSec = 30
		} else if timeoutSec > 120 {
			timeoutSec = 120
		}
		ap, timedOut, err := s.ai.WaitForExternalApproval(c.reqCtx, apID, time.Duration(timeoutSec)*time.Second)
		if err != nil {
			return "等待审批单状态失败: " + err.Error(), true
		}
		sanitized := sanitizeApprovalForMCP(*ap, false)
		return mustMarshalPretty(map[string]any{
			"ok":        true,
			"timed_out": timedOut,
			"terminal":  vault.IsExternalApprovalTerminal(sanitized.Status),
			"approval":  sanitized,
		}), false

	default:
		return "未知工具名称: " + name, true
	}
}

func isServerAllowed(tok *vault.MCPToken, serverID string) bool {
	if tok == nil || len(tok.AllowedServers) == 0 {
		return true
	}
	return slices.Contains(tok.AllowedServers, serverID)
}

func filterServerIDsByToken(tok *vault.MCPToken, requested []string) []string {
	if tok == nil || len(tok.AllowedServers) == 0 {
		return requested
	}
	if len(requested) == 0 {
		return slices.Clone(tok.AllowedServers)
	}
	out := make([]string, 0, len(requested))
	for _, sid := range requested {
		if slices.Contains(tok.AllowedServers, sid) {
			out = append(out, sid)
		}
	}
	return out
}

func filterServersByToken(tok *vault.MCPToken, servers []vault.ServerView) []vault.ServerView {
	if tok == nil || len(tok.AllowedServers) == 0 {
		return servers
	}
	out := make([]vault.ServerView, 0, len(servers))
	for _, srv := range servers {
		if slices.Contains(tok.AllowedServers, srv.ID) {
			out = append(out, srv)
		}
	}
	return out
}

func (s *Server) filterMonitorOverviewByToken(tok *vault.MCPToken, ov *vault.MonitorOverviewData) *vault.MonitorOverviewData {
	if ov == nil || tok == nil || len(tok.AllowedServers) == 0 {
		return ov
	}
	cp := *ov
	nodes := make([]vault.ServerMonitorCardItem, 0, len(ov.Nodes))
	for _, n := range ov.Nodes {
		if slices.Contains(tok.AllowedServers, n.Server.ID) {
			nodes = append(nodes, n)
		}
	}
	cp.Nodes = nodes
	cp.Alerts = s.filterAndSanitizeMonitorAlerts(tok, ov.Alerts)
	return &cp
}

func (s *Server) filterAndSanitizeMonitorAlerts(tok *vault.MCPToken, alerts []vault.MonitorAlert) []vault.MonitorAlert {
	if tok == nil || len(tok.AllowedServers) == 0 {
		return alerts
	}
	vantageScope := s.buildVantageScope(tok, nil)
	disallowedAssets, disallowedChains := s.buildDisallowedBusinessScope(tok)
	filtered := make([]vault.MonitorAlert, 0, len(alerts))
	for _, al := range alerts {
		if !isServerAllowed(tok, al.ServerID) {
			continue
		}
		if isDisallowedBusinessAlertDedup(al.DedupKey, disallowedAssets, disallowedChains) {
			continue
		}
		al.Detail = redactRemoteVantageInText(al.Detail, vantageScope)
		filtered = append(filtered, al)
	}
	return filtered
}

func isDisallowedBusinessAlertDedup(dedupKey string, disallowedAssets, disallowedChains map[string]bool) bool {
	if dedupKey == "" {
		return false
	}
	if strings.HasPrefix(dedupKey, "bizchain|") {
		return disallowedChains[dedupKey]
	}
	for _, pfx := range []string{"biz|", "newapi|"} {
		if strings.HasPrefix(dedupKey, pfx) {
			rest := strings.TrimPrefix(dedupKey, pfx)
			if sep := strings.IndexByte(rest, '|'); sep > 0 {
				return disallowedAssets[rest[:sep]]
			}
		}
	}
	return false
}

func filterSinglePatrolRecordByToken(tok *vault.MCPToken, rec vault.PatrolRecord) vault.PatrolRecord {
	if tok == nil || len(tok.AllowedServers) == 0 {
		return rec
	}
	cp := rec
	findings := make([]vault.PatrolFinding, 0, len(rec.Findings))
	for _, f := range rec.Findings {
		if slices.Contains(tok.AllowedServers, f.ServerID) {
			findings = append(findings, f)
		}
	}
	cp.Findings = findings
	return cp
}

func filterPatrolRecordsByToken(tok *vault.MCPToken, recs []vault.PatrolRecord) []vault.PatrolRecord {
	if tok == nil || len(tok.AllowedServers) == 0 {
		return recs
	}
	out := make([]vault.PatrolRecord, 0, len(recs))
	for _, r := range recs {
		filtered := filterSinglePatrolRecordByToken(tok, r)
		if len(filtered.Findings) > 0 || len(r.Findings) == 0 {
			out = append(out, filtered)
		}
	}
	return out
}

func isPatrolRecordAllowedForWrite(tok *vault.MCPToken, rec vault.PatrolRecord) bool {
	if tok == nil || len(tok.AllowedServers) == 0 {
		return true
	}
	for _, f := range rec.Findings {
		if f.ServerID != "" && !slices.Contains(tok.AllowedServers, f.ServerID) {
			return false
		}
	}
	return true
}

func isApprovalAllowedByToken(tok *vault.MCPToken, ap vault.ExternalApproval) bool {
	if tok == nil || len(tok.AllowedServers) == 0 {
		return true
	}
	for _, sid := range ap.ServerIDs {
		if !slices.Contains(tok.AllowedServers, sid) {
			return false
		}
	}
	for _, st := range ap.Steps {
		for _, sid := range st.ServerIDs {
			if !slices.Contains(tok.AllowedServers, sid) {
				return false
			}
		}
	}
	return true
}

func sanitizeApprovalForMCP(ap vault.ExternalApproval, compactList bool) vault.ExternalApproval {
	cp := ap
	cp.NewContent = ""
	if compactList {
		cp.DiffPreview = ""
		cp.ExecutionOut = ""
	}
	if len(ap.Steps) > 0 {
		steps := make([]vault.ExternalApprovalStep, len(ap.Steps))
		for i, st := range ap.Steps {
			st.NewContent = ""
			if compactList {
				st.DiffPreview = ""
				st.ExecutionOut = ""
			}
			steps[i] = st
		}
		cp.Steps = steps
	}
	return cp
}

func matchMCPApprovalStatusFilter(actual, filter string) bool {
	if filter == "" || filter == "all" {
		return true
	}
	switch filter {
	case "active":
		return actual == "pending" || actual == "running"
	case "approved":
		return actual == "completed" || actual == "partial_failed" || actual == "failed" || actual == "cancelled" || actual == "running" || actual == "approved"
	default:
		return actual == filter
	}
}

func filterApprovalsByToken(tok *vault.MCPToken, aps []vault.ExternalApproval) []vault.ExternalApproval {
	out := make([]vault.ExternalApproval, 0, len(aps))
	for _, ap := range aps {
		if !isApprovalAllowedByToken(tok, ap) {
			continue
		}
		out = append(out, sanitizeApprovalForMCP(ap, true))
	}
	return out
}

func isBusinessAssetAllowedByToken(tok *vault.MCPToken, a vault.BusinessAssetView) bool {
	if tok == nil || len(tok.AllowedServers) == 0 {
		return true
	}
	if a.ServerID != "" && !isServerAllowed(tok, a.ServerID) {
		return false
	}
	for _, pid := range a.PeerServerIDs {
		if pid != "" && !isServerAllowed(tok, pid) {
			return false
		}
	}
	return true
}

type mcpVantageScope struct {
	allowedLabels     map[string]bool
	disallowedMarkers []string // "remote:<id>" / "remote:<name>" for unauthorized servers, longest-first
}

func (vs mcpVantageScope) active() bool {
	return len(vs.allowedLabels) > 0 || len(vs.disallowedMarkers) > 0
}

func (s *Server) buildDisallowedBusinessScope(tok *vault.MCPToken) (map[string]bool, map[string]bool) {
	if tok == nil || len(tok.AllowedServers) == 0 || s == nil || s.store == nil {
		return nil, nil
	}
	disallowedAssets := make(map[string]bool)
	if cfgView, err := s.store.GetBusinessSettingsView(); err == nil {
		for _, av := range cfgView.Assets {
			if !isBusinessAssetAllowedByToken(tok, av) {
				disallowedAssets[av.ID] = true
			}
		}
	}
	disallowedChains := make(map[string]bool)
	if rt := s.store.GetBusinessRuntimeState(); rt != nil {
		for _, ch := range rt.AttackChains {
			allowed := true
			for _, sid := range ch.ServerIDs {
				if sid != "" && !isServerAllowed(tok, sid) {
					allowed = false
					break
				}
			}
			if allowed && len(disallowedAssets) > 0 {
				for _, aid := range ch.AssetIDs {
					if disallowedAssets[aid] {
						allowed = false
						break
					}
				}
			}
			if !allowed {
				disallowedChains["bizchain|"+ch.ID] = true
			}
		}
	}
	return disallowedAssets, disallowedChains
}

func (s *Server) buildVantageScope(tok *vault.MCPToken, extraSnapshots []vault.HostDefenseSnapshot) mcpVantageScope {
	if tok == nil || len(tok.AllowedServers) == 0 {
		return mcpVantageScope{}
	}
	allowedIDs := make(map[string]bool, len(tok.AllowedServers))
	allowedNames := make(map[string]bool, len(tok.AllowedServers))
	disallowedNames := make(map[string]bool)
	markerSet := make(map[string]bool)

	for _, sid := range tok.AllowedServers {
		if trimmed := strings.TrimSpace(sid); trimmed != "" {
			allowedIDs[trimmed] = true
		}
	}
	for _, hs := range extraSnapshots {
		if isServerAllowed(tok, hs.ServerID) && strings.TrimSpace(hs.ServerName) != "" {
			allowedNames[strings.TrimSpace(hs.ServerName)] = true
		}
	}
	if s != nil && s.store != nil {
		if servers, err := s.store.ListServers(); err == nil {
			for _, srv := range servers {
				trimmedID := strings.TrimSpace(srv.ID)
				trimmedName := strings.TrimSpace(srv.Name)
				if isServerAllowed(tok, srv.ID) {
					if trimmedName != "" {
						allowedNames[trimmedName] = true
					}
				} else {
					if trimmedID != "" {
						markerSet["remote:"+trimmedID] = true
					}
					if trimmedName != "" {
						disallowedNames[trimmedName] = true
						markerSet["remote:"+trimmedName] = true
					}
				}
			}
		}
	}
	// Fail closed if an unauthorized server shares the exact same display name as an allowed server.
	for name := range disallowedNames {
		delete(allowedNames, name)
	}
	allowed := make(map[string]bool, len(allowedIDs)+len(allowedNames))
	for name := range allowedNames {
		allowed[name] = true
	}
	for id := range allowedIDs {
		allowed[id] = true
	}
	markers := make([]string, 0, len(markerSet))
	for m := range markerSet {
		markers = append(markers, m)
	}
	sort.Slice(markers, func(i, j int) bool {
		if len(markers[i]) != len(markers[j]) {
			return len(markers[i]) > len(markers[j])
		}
		return markers[i] < markers[j]
	})
	return mcpVantageScope{
		allowedLabels:     allowed,
		disallowedMarkers: markers,
	}
}

func isRemoteVantageAllowed(vantage string, scope mcpVantageScope) bool {
	if !strings.HasPrefix(vantage, "remote:") {
		return true
	}
	label := strings.TrimSpace(strings.TrimPrefix(vantage, "remote:"))
	return label != "" && scope.allowedLabels[label]
}

func isVantageTokenBoundary(rest string) bool {
	if rest == "" {
		return true
	}
	switch rest[0] {
	case ' ', '\t', '\r', '\n', ')', ']', '}', ',', ';', ':', '.', '"', '\'', '|', '/':
		return true
	}
	for _, p := range []string{"）", "，", "；", "：", "。", "、", "】", "》", "」", "”", "’"} {
		if strings.HasPrefix(rest, p) {
			return true
		}
	}
	return false
}

func redactRemoteVantageInText(text string, scope mcpVantageScope) string {
	if text == "" || !scope.active() || !strings.Contains(text, "remote:") {
		return text
	}
	out := text
	if strings.Contains(out, "(remote:") {
		var b strings.Builder
		rest := out
		for {
			idx := strings.Index(rest, "(remote:")
			if idx < 0 {
				b.WriteString(rest)
				break
			}
			end := -1
			matchedDisallowed := false
			afterOpen := rest[idx+1:]
			for _, marker := range scope.disallowedMarkers {
				if strings.HasPrefix(afterOpen, marker) && len(afterOpen) > len(marker) && afterOpen[len(marker)] == ')' {
					end = idx + 1 + len(marker)
					matchedDisallowed = true
					break
				}
			}
			if !matchedDisallowed {
				depth := 0
				for i := idx; i < len(rest); i++ {
					if rest[i] == '(' {
						depth++
					} else if rest[i] == ')' {
						depth--
						if depth == 0 {
							end = i
							break
						}
					}
				}
			}
			if end < 0 {
				// Fallback for probe server names containing an unbalanced '('
				if relEnd := strings.IndexByte(rest[idx+len("(remote:"):], ')'); relEnd >= 0 {
					end = idx + len("(remote:") + relEnd
				}
			}
			if end < 0 {
				b.WriteString(rest[:idx])
				b.WriteString("(remote)")
				rest = ""
				break
			}
			vantage := rest[idx+1 : end]
			b.WriteString(rest[:idx])
			if !matchedDisallowed && isRemoteVantageAllowed(vantage, scope) {
				b.WriteString(rest[idx : end+1])
			} else {
				b.WriteString("(remote)")
			}
			rest = rest[end+1:]
		}
		out = b.String()
	}
	// Also redact unparenthesized "remote:<disallowed>" tokens on clear token boundaries.
	if len(scope.disallowedMarkers) > 0 && strings.Contains(out, "remote:") {
		for _, marker := range scope.disallowedMarkers {
			if !strings.Contains(out, marker) {
				continue
			}
			var b strings.Builder
			rest := out
			for {
				idx := strings.Index(rest, marker)
				if idx < 0 {
					b.WriteString(rest)
					break
				}
				after := rest[idx+len(marker):]
				if isVantageTokenBoundary(after) {
					b.WriteString(rest[:idx])
					b.WriteString("remote")
					rest = after
				} else {
					b.WriteString(rest[:idx+len(marker)])
					rest = after
				}
			}
			out = b.String()
		}
	}
	return out
}

func sanitizeBusinessEventForToken(ev vault.BusinessSecurityEvent, scope mcpVantageScope) vault.BusinessSecurityEvent {
	if !scope.active() {
		return ev
	}
	ev.Summary = redactRemoteVantageInText(ev.Summary, scope)
	if len(ev.EvidenceSamples) > 0 {
		samples := slices.Clone(ev.EvidenceSamples)
		for i := range samples {
			samples[i] = redactRemoteVantageInText(samples[i], scope)
		}
		ev.EvidenceSamples = samples
	}
	return ev
}

func sanitizeHostDefenseSnapshotForToken(hs vault.HostDefenseSnapshot, scope mcpVantageScope) vault.HostDefenseSnapshot {
	if !scope.active() {
		return hs
	}
	if hs.Blackhole443.Vantage != "" && !isRemoteVantageAllowed(hs.Blackhole443.Vantage, scope) {
		orig := hs.Blackhole443.Vantage
		hs.Blackhole443.Vantage = "remote"
		if hs.Blackhole443.Detail != "" {
			hs.Blackhole443.Detail = strings.ReplaceAll(hs.Blackhole443.Detail, orig, "remote")
		}
	}
	if hs.Blackhole443.Detail != "" {
		hs.Blackhole443.Detail = redactRemoteVantageInText(hs.Blackhole443.Detail, scope)
	}
	if len(hs.NetworkBoundary) > 0 {
		nbCopy := slices.Clone(hs.NetworkBoundary)
		for i := range nbCopy {
			if nbCopy[i].PublicProbeVantage != "" && !isRemoteVantageAllowed(nbCopy[i].PublicProbeVantage, scope) {
				nbCopy[i].PublicProbeVantage = "remote"
			}
		}
		hs.NetworkBoundary = nbCopy
	}
	return hs
}

func filterAttackChainsByToken(tok *vault.MCPToken, chains []vault.AttackChainFinding, disallowedAssetIDs map[string]bool, scope mcpVantageScope) []vault.AttackChainFinding {
	if tok == nil || len(tok.AllowedServers) == 0 {
		return chains
	}
	out := make([]vault.AttackChainFinding, 0, len(chains))
	for _, ch := range chains {
		allowed := true
		for _, sid := range ch.ServerIDs {
			if sid != "" && !isServerAllowed(tok, sid) {
				allowed = false
				break
			}
		}
		if allowed && len(disallowedAssetIDs) > 0 {
			for _, aid := range ch.AssetIDs {
				if disallowedAssetIDs[aid] {
					allowed = false
					break
				}
			}
		}
		if allowed {
			if scope.active() && len(ch.Steps) > 0 {
				steps := slices.Clone(ch.Steps)
				for i := range steps {
					steps[i].Evidence = redactRemoteVantageInText(steps[i].Evidence, scope)
				}
				ch.Steps = steps
			}
			out = append(out, ch)
		}
	}
	return out
}

func (s *Server) filterBusinessOverviewByToken(tok *vault.MCPToken, ov *business.OverviewResponse) *business.OverviewResponse {
	if ov == nil || tok == nil || len(tok.AllowedServers) == 0 {
		return ov
	}
	vantageScope := s.buildVantageScope(tok, ov.HostSnapshots)
	cp := *ov
	cp.Runtime = ov.Runtime
	if cp.Runtime.ProbeServerID != "" && !isServerAllowed(tok, cp.Runtime.ProbeServerID) {
		cp.Runtime.ProbeServerID = ""
	}
	cp.Settings = ov.Settings
	if cp.Settings.ProbeServerID != "" && !isServerAllowed(tok, cp.Settings.ProbeServerID) {
		cp.Settings.ProbeServerID = ""
	}
	disallowedAssetIDs := make(map[string]bool)
	filteredSettingsAssets := make([]vault.BusinessAssetView, 0, len(ov.Settings.Assets))
	for _, av := range ov.Settings.Assets {
		if isBusinessAssetAllowedByToken(tok, av) {
			filteredSettingsAssets = append(filteredSettingsAssets, av)
		} else {
			disallowedAssetIDs[av.ID] = true
		}
	}
	cp.Settings.Assets = filteredSettingsAssets
	filteredBackupTargets := make([]vault.BusinessBackupTarget, 0, len(ov.Settings.BackupTargets))
	for _, bt := range ov.Settings.BackupTargets {
		if isServerAllowed(tok, bt.ServerID) && (bt.AssetID == "" || !disallowedAssetIDs[bt.AssetID]) {
			filteredBackupTargets = append(filteredBackupTargets, bt)
		}
	}
	cp.Settings.BackupTargets = filteredBackupTargets

	allowedApexes := make(map[string]bool)
	cp.Assets = make([]business.AssetCardItem, 0, len(ov.Assets))
	for _, item := range ov.Assets {
		if isBusinessAssetAllowedByToken(tok, item.Asset) {
			cp.Assets = append(cp.Assets, item)
			for _, d := range item.Asset.Domains {
				if ap := business.ExtractApexDomain(d); ap != "" {
					allowedApexes[ap] = true
				}
			}
		} else {
			disallowedAssetIDs[item.Asset.ID] = true
		}
	}
	cp.HostSnapshots = make([]vault.HostDefenseSnapshot, 0, len(ov.HostSnapshots))
	for _, hs := range ov.HostSnapshots {
		if isServerAllowed(tok, hs.ServerID) {
			cp.HostSnapshots = append(cp.HostSnapshots, sanitizeHostDefenseSnapshotForToken(hs, vantageScope))
		}
	}
	cp.BackupSnapshots = make([]vault.BackupTargetSnapshot, 0, len(ov.BackupSnapshots))
	for _, bs := range ov.BackupSnapshots {
		if isServerAllowed(tok, bs.ServerID) && (bs.AssetID == "" || !disallowedAssetIDs[bs.AssetID]) {
			cp.BackupSnapshots = append(cp.BackupSnapshots, bs)
		}
	}
	cp.CTSnapshots = make([]vault.CTDomainSnapshot, 0, len(ov.CTSnapshots))
	for _, cs := range ov.CTSnapshots {
		if allowedApexes[strings.ToLower(cs.ApexDomain)] {
			cp.CTSnapshots = append(cp.CTSnapshots, cs)
		}
	}
	cp.DualVerifications = make([]vault.DualVerificationReport, 0, len(ov.DualVerifications))
	for _, dv := range ov.DualVerifications {
		ok := true
		for _, sid := range dv.ServerIDs {
			if !isServerAllowed(tok, sid) {
				ok = false
				break
			}
		}
		if ok {
			for _, aid := range dv.AssetIDs {
				if disallowedAssetIDs[aid] {
					ok = false
					break
				}
			}
		}
		if ok {
			cp.DualVerifications = append(cp.DualVerifications, sanitizeDualVerificationForToken(dv, vantageScope))
		}
	}
	cp.Discoveries = make([]vault.BusinessDiscoveredCandidate, 0, len(ov.Discoveries))
	for _, d := range ov.Discoveries {
		if d.ServerID == "" || isServerAllowed(tok, d.ServerID) {
			cp.Discoveries = append(cp.Discoveries, d)
		}
	}
	cp.AttackChains = filterAttackChainsByToken(tok, ov.AttackChains, disallowedAssetIDs, vantageScope)
	allowedChainDedup := make(map[string]bool, len(cp.AttackChains))
	for _, ch := range cp.AttackChains {
		allowedChainDedup["bizchain|"+ch.ID] = true
	}
	cp.Events = make([]vault.BusinessSecurityEvent, 0, len(ov.Events))
	for _, ev := range ov.Events {
		if ev.ServerID != "" && !isServerAllowed(tok, ev.ServerID) {
			continue
		}
		if ev.AssetID != "" && disallowedAssetIDs[ev.AssetID] {
			continue
		}
		if ev.Scope == "attack_chain" && !allowedChainDedup[ev.DedupKey] {
			continue
		}
		if ev.Scope == "ct" {
			apex := strings.ToLower(strings.TrimSpace(ev.AssetName))
			if apex == "" && strings.HasPrefix(ev.DedupKey, "bizct|") {
				parts := strings.Split(ev.DedupKey, "|")
				if len(parts) >= 2 {
					apex = strings.ToLower(strings.TrimSpace(parts[1]))
				}
			}
			if !allowedApexes[apex] {
				continue
			}
		}
		cp.Events = append(cp.Events, sanitizeBusinessEventForToken(ev, vantageScope))
	}

	// Recompute KPI & TopAttackers strictly from token-authorized enabled scope so unauthorized or disabled assets never skew counters.
	kpi := business.OverviewKPI{
		TotalAssets:        len(cp.Assets),
		UndiscoveredCount:  len(cp.Discoveries),
		AttackChainCount:   len(cp.AttackChains),
		BackupTargetsTotal: len(cp.Settings.BackupTargets),
	}
	enabledBackupIDs := make(map[string]bool, len(cp.Settings.BackupTargets))
	for _, bt := range cp.Settings.BackupTargets {
		if bt.Enabled {
			enabledBackupIDs[bt.ID] = true
		}
	}
	for _, bs := range cp.BackupSnapshots {
		if enabledBackupIDs[bs.TargetID] && bs.Status != "healthy" {
			kpi.BackupUnhealthy++
		}
	}
	for _, cs := range cp.CTSnapshots {
		kpi.CTShadowCount += len(cs.ShadowSubdomains)
	}
	for _, ch := range cp.AttackChains {
		if ch.Severity == vault.SeverityCritical {
			kpi.CriticalChainCount++
		}
	}
	scoreSum := 0
	scoreCnt := 0
	attackerAgg := make(map[string]*vault.NewAPIAttackerStat)
	for _, item := range cp.Assets {
		if !item.Asset.Enabled {
			continue
		}
		kpi.EnabledAssets++
		if snap := item.Snapshot; snap != nil {
			scoreSum += snap.DefenseScore
			scoreCnt++
			kpi.WindowRequests += snap.WindowRequests
			kpi.WindowAttackHits += snap.WindowAttackHits
			if snap.FaultDomain == vault.BusinessFaultHealthy && snap.ThreatLevel != vault.BusinessThreatCritical && snap.ThreatLevel != vault.BusinessThreatUnderAttack {
				kpi.HealthyAssets++
			} else {
				kpi.AbnormalAssets++
			}
			if snap.Site.TLSEnabled && snap.Site.TLSExpiryAt != nil && (!snap.Site.TLSValid || snap.Site.TLSDaysLeft <= 14) {
				kpi.ExpiringTLSCount++
			}
			for _, a := range snap.TopAttackers {
				cur, exists := attackerAgg[a.IP]
				if !exists {
					ac := a
					attackerAgg[a.IP] = &ac
				} else {
					cur.TotalHits += a.TotalHits
					cur.AttackHits += a.AttackHits
					cur.LoginFails += a.LoginFails
					cur.APIKeyFails += a.APIKeyFails
					cur.ScanHits += a.ScanHits
					cur.PortAttempts += a.PortAttempts
					cur.RateLimited429 += a.RateLimited429
					if a.MaxSeverity == vault.SeverityCritical {
						cur.MaxSeverity = vault.SeverityCritical
					}
				}
			}
		}
	}
	for _, hs := range cp.HostSnapshots {
		if hs.Reachable {
			kpi.AuditedHosts++
			scoreSum += hs.DefenseScore
			scoreCnt++
			kpi.HostRedlineFindings += hs.ActiveIssueCount
		}
	}
	if scoreCnt > 0 {
		kpi.AvgDefenseScore = scoreSum / scoreCnt
	} else {
		kpi.AvgDefenseScore = 100
	}
	for _, ev := range cp.Events {
		if ev.Status != vault.AlertStatusResolved {
			kpi.ActiveEvents++
			if ev.Status == vault.AlertStatusFiring {
				kpi.FiringEvents++
			}
			if ev.Severity == vault.SeverityCritical {
				kpi.CriticalEvents++
			}
		}
	}
	topAttackers := make([]vault.NewAPIAttackerStat, 0, len(attackerAgg))
	for _, a := range attackerAgg {
		topAttackers = append(topAttackers, *a)
	}
	sort.Slice(topAttackers, func(i, j int) bool {
		if topAttackers[i].MaxSeverity != topAttackers[j].MaxSeverity {
			return topAttackers[i].MaxSeverity == vault.SeverityCritical
		}
		if topAttackers[i].AttackHits != topAttackers[j].AttackHits {
			return topAttackers[i].AttackHits > topAttackers[j].AttackHits
		}
		if topAttackers[i].TotalHits != topAttackers[j].TotalHits {
			return topAttackers[i].TotalHits > topAttackers[j].TotalHits
		}
		return topAttackers[i].IP < topAttackers[j].IP
	})
	kpi.UniqueAttackerIPs = len(topAttackers)
	if len(topAttackers) > 20 {
		topAttackers = topAttackers[:20]
	}
	cp.TopAttackers = topAttackers
	cp.KPI = kpi
	return &cp
}

func sanitizeDualVerificationForToken(rep vault.DualVerificationReport, scope mcpVantageScope) vault.DualVerificationReport {
	cp := rep
	cp.BeforeSummary = redactRemoteVantageInText(cp.BeforeSummary, scope)
	cp.AfterSummary = redactRemoteVantageInText(cp.AfterSummary, scope)
	cp.Error = redactRemoteVantageInText(cp.Error, scope)
	if len(cp.PositiveChecks) > 0 {
		pos := make([]vault.DualVerificationCheckItem, len(cp.PositiveChecks))
		for i, c := range cp.PositiveChecks {
			c.BeforeState = redactRemoteVantageInText(c.BeforeState, scope)
			c.AfterState = redactRemoteVantageInText(c.AfterState, scope)
			c.Detail = redactRemoteVantageInText(c.Detail, scope)
			pos[i] = c
		}
		cp.PositiveChecks = pos
	}
	if len(cp.NegativeChecks) > 0 {
		neg := make([]vault.DualVerificationCheckItem, len(cp.NegativeChecks))
		for i, c := range cp.NegativeChecks {
			c.BeforeState = redactRemoteVantageInText(c.BeforeState, scope)
			c.AfterState = redactRemoteVantageInText(c.AfterState, scope)
			c.Detail = redactRemoteVantageInText(c.Detail, scope)
			neg[i] = c
		}
		cp.NegativeChecks = neg
	}
	return cp
}

func sanitizePreFlightGateForToken(rep vault.PreFlightGateReport, scope mcpVantageScope) vault.PreFlightGateReport {
	cp := rep
	if len(cp.Checks) > 0 {
		checks := make([]vault.PreFlightCheckItem, len(cp.Checks))
		for i, c := range cp.Checks {
			c.Detail = redactRemoteVantageInText(c.Detail, scope)
			c.Remediation = redactRemoteVantageInText(c.Remediation, scope)
			checks[i] = c
		}
		cp.Checks = checks
	}
	if len(cp.BlockingReasons) > 0 {
		reasons := make([]string, len(cp.BlockingReasons))
		for i, r := range cp.BlockingReasons {
			reasons[i] = redactRemoteVantageInText(r, scope)
		}
		cp.BlockingReasons = reasons
	}
	return cp
}

func mustMarshalPretty(v any) string {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return fmt.Sprintf(`{"error": %q}`, err.Error())
	}
	return string(b)
}
