# Changelog

All notable changes to **ServerNeedSafe** are documented in this file.
本文件记录 **ServerNeedSafe** 每个正式版本的中英文更新日志。

## v2.15.0 (2026-12-24)

## 中文更新说明

> 本版本新增 ip2region 双栈离线 IP 归属能力，并全面增强 NewAPI/业务监控准确性、主机公网端口巡检、UFW 误报治理及多端界面稳定性。

### ✨ 新功能与核心增强
- 新增基于开源 `ip2region` 的纯 Go 双栈离线 IP 归属引引擎，支持 IPv4 与 IPv6 的按需拉取、定期更新、断网运行及本地 `.xdb` 热上传；后续更新不会膨胀 Git 仓库或 `.sns` 备份。(#66)
- 为告警中心、单机安全视图、业务监控和 NewAPI 攻击视图自动补充 IP 地域、国家、运营商及内网、回环、Tailscale、CGNAT 等归属标签，并支持复制 IP 和按归属关键词搜索。(#66)
- IP 归属信息已贯通飞书、钉钉、企业微信、通用 Webhook、QQ 机器人、告警智能建议、AI 深度诊断及外部 MCP 提示词。(#66)
- 「告警信息」新增 **IP 归属库** 子标签，可独立管理 IPv4/IPv6 数据库、更新周期、自定义下载源，并即时查询任意 IP。(#66)
- 新增业务资产域名**实时重新自动识别**接口；资产编辑弹窗可按本机反代、`/api/status` 和同机其他反代来源分类展示候选站点，一键核对填入且不会覆盖手工配置。(#64)

### 🔒 安全监控与误报治理
- 修正 NewAPI 与通用业务监控误判：大模型推理、静态资源、常见 `400/403/404/429/5xx`、控制台及成功充值场景不再重复触发流量、漏洞扫描、API Key 爆破或网关告警；全局策略和单资产均支持自定义 `cc_ignore_paths`。(#63)
- 收紧 NewAPI 攻击规则：`/v1beta/*` 等推理路径仍可观测，但仅将真实 `401` 计入 API Key 枚举；充值爆破仅统计失败的 `POST /api/user/topup`，成功充值不再误报。(#63)
- 修复 `/console` 被漏洞扫描误伤、Docker 日志生成虚假 `401`、推理路径上游 5xx 虚报及纯反代容器因缺少 `.git/.env` 被判定为高危的连带问题。(#63)
- 严格优先采用本机反代域名，并隔离 Nginx `server {}` 块与容器端口边界，修复类似 `[OVH]1650 · new-api_1650` 被串识别为无关域名的问题；本机映射端口和容器 IP 不再依赖硬编码 `:3000`。(#64)
- 扩展宝塔、OpenResty、1Panel 和 `nginx -T` 配置发现能力，同时修正端口子串匹配，避免 `:3000` 误中 `:30001`。(#64)
- 加固 UFW 审计采集：使用 `ufw status verbose`，不过度截断 ALLOW/LIMIT 规则，并可在超时或无输出时降级读取 `ufw-user-input` 的 IPv4/IPv6 规则。(#64)
- 修正 UFW 解析对多端口逗号、端口范围、目标 IP 前缀及全局/单 IP 黑名单的区分，仅把真正的全局 `DENY Anywhere` 计入拒绝策略。(#64)
- 新增主机级 `expected_public_ports` 公网端口白名单，并支持在零 SSH/无 SSH 场景下即时重算安全巡检结论，避免合法自定义公网端口持续漂移。(#64)

### 🐛 问题修复与稳定性提升
- 修复漏洞监测页面和弹窗在桌面端、移动端无法正常纵向滚动的问题；统一使用标准工作区高度约束，解耦滚动容器与 Flex 布局，并保护弹窗、抽屉及底部操作栏不被挤出视口。(#61)
- 完善移动端漏洞监测底部抽屉全宽适配，并补充滚动壳层、筛选区、空状态、同步表单及弹窗样式的静态回归测试。(#61)
- 修复 NewAPI 自动发现去重和反代关联缺陷：主动发现解析出的站点、端口、反代及日志路径不再被信息不足的被动发现覆盖；发现数据会合并升级而非直接替换。(#63)
- 修复同机 NewAPI 对外网站与本机回环地址未预填或静默回填、容器内真实本机地址仍被探测成错误状态的问题。(#63)
- 修复站点发现中映射端口解析、循环地址探测、同机容器发现及域名优先级问题，使巡检与表单回填保持一致。(#63)
- 将远程 SSH 和本地公网 TCP 探测改为并发执行：支持最多 8 个并行作业、32 端口单轮上限、限流、超时与上下文取消精确标记。父级上下文取消时不再误判为端口关闭或盲目回退本地探测。(#65)
- 当外网探针就是巡检目标主机或指向相同主机 IP 时自动跳过自环 SSH 探测，保留透明代理哨兵并回退本地安全视角；端口按风险、Docker NAT 和普通监听口排序，探测任务并行执行以缩短巡检耗时。(#65)

### ⚙️ 工程构建与运维体验
- 补充 IPv4/IPv6 双栈、热替换、上游真实数据库校验、告警格式化和 IP 归属 API 的端到端测试。(#66)
- 补充 NewAPI 误报、业务表单、域名识别、UFW 端口解析及主机策略回归测试。(#63)(#64)
- 补充漏洞监测布局、桌面/移动端弹窗滚动及弹窗表单回归测试。(#61)
- 补充 18/32 端口并发探测、限流重叠、上下文取消、真实 SSH 脚本及 POSIX/zsh 语法测试，并已完成 Go 与前端构建、Race 与静态验证。(#65)(#66)

---

## English Release Notes

> This release adds dual-stack offline IP geolocation and significantly improves NewAPI and business monitoring accuracy, public TCP port auditing, UFW false-positive handling, and UI reliability.

### ✨ New Features & Highlights
- Added a zero-CGO Go engine powered by open-source `ip2region` for dual-stack IPv4 and IPv6 offline IP geolocation, with configurable synchronization, scheduled updates, offline operation, and hot replacement of local `.xdb` files. Database updates do not inflate the Git repository or `.sns` backups. (#66)
- Automatically enriches the Alert Center, single-host security view, business monitoring, and NewAPI attack views with country, region, ISP, and classifications such as private network, loopback, Tailscale, and CGNAT. IP tags are copyable, and alert search now recognizes geographic keywords. (#66)
- IP geolocation metadata now flows through Feishu, DingTalk, WeCom, generic Webhooks, QQ Bot notifications, alert advice, AI diagnostics, and external MCP prompts. (#66)
- Added an **IP Geolocation Database** subtab under Alert Information for independent IPv4/IPv6 database management, update scheduling, custom source URLs, and live lookups for arbitrary addresses. (#66)
- Added live business-domain re-identification: the asset editor now shows categorized candidates from local reverse proxies, `/api/status`, and other reverse proxies on the same host for one-click review, while preserving manually configured values. (#64)

### 🔒 Security Monitoring & Hardening
- Reduced NewAPI and general business-monitor false positives for LLM inference and static-resource paths, common `400/403/404/429/5xx` responses, console activity, and successful top-up operations. Global and per-asset rules now support custom `cc_ignore_paths`. (#63)
- Tightened NewAPI attack detection: `/v1beta/*` and other inference prefixes remain observable, but only genuine `401` responses count toward API-key brute force; redemption brute-force now counts only failed `POST /api/user/topup` requests. (#63)
- Fixed related false positives involving `/console` vulnerability scans, Docker log entries that fabricated client `401`s, inference-route upstream `5xx` events, and pure reverse-proxy containers being classified as high-risk without `.git/.env`. (#63)
- Made local reverse-proxy matches authoritative over `/api/status` `server_address`, isolated Nginx `server {}` blocks and container port boundaries, and fixed names such as `[OVH]1650 · new-api_1650` being linked to an unrelated domain. (#64)
- Added detection support for Baota, OpenResty, 1Panel, and `nginx -T` configurations, including proxy subconfiguration discovery and exact port matching so `:3000` no longer matches `:30001`. (#64)
- Hardened UFW auditing by using `ufw status verbose`, preserving all ALLOW/LIMIT rules, and falling back to IPv4/IPv6 `ufw-user-input` rules through `iptables` or `ip6tables` when collection times out or returns no data. (#64)
- Improved UFW parsing for comma-separated ports, ranges such as `39000:40000/tcp`, target-IP prefixes, and the distinction between global and per-IP deny rules. Only genuine global `DENY Anywhere` entries now affect the policy result. (#64)
- Added host-level `expected_public_ports` allowlists and instant policy recalculation for SSH-disabled hosts, preventing legitimate custom public ports from drifting into recurring alerts. (#64)

### 🐛 Bug Fixes & Reliability
- Fixed vertical page and modal scrolling in the vulnerability monitor on desktop and mobile. Vulnerability views now use the standard workspace-height constraint and correctly separate scroll containers from Flex layout. (#61)
- Improved mobile bottom-drawer dialogs and protected modal headers, bodies, tabs, footers, and action bars from overflow; added layout regression coverage for scrolling shells, filters, empty states, and settings forms. (#61)
- Fixed NewAPI discovery deduplication and reverse-proxy correlation: passive discoveries no longer overwrite richer, actively resolved site, port, proxy, and log-path data. Discovery candidates now merge and upgrade existing records. (#63)
- Fixed automatic discovery for on-host NewAPI public sites and loopback addresses, including silent form prefilling and container-internal loopback probing. (#63)
- Fixed mapped-port parsing, loopback probing, same-host container discovery, and domain priority so discovery and asset audit behavior remain consistent. (#63)
- Parallelized remote SSH and local public-TCP port probes with bounded worker pools, a 32-port-per-round limit, rate limiting, cancellation handling, and explicit `unchecked` states. Cancellation no longer causes a false closed result or an unnecessary local fallback. (#65)
- Automatically skips a self-vantage probe when the probe host is the target server or shares its normalized IP/host; probes now run in parallel and are ordered by sensitive internal ports, Docker NAT ports, and remaining listeners. (#65)

### ⚙️ Build, CI/CD & Developer Experience
- Added dual-stack IP geolocation tests covering IPv4/IPv6 lookup, hot replacement, real upstream database validation, Webhook formatting, and API integration. (#66)
- Added NewAPI false-positive, business form, domain re-identification, UFW parsing, and host-policy regression coverage. (#63)(#64)
- Added vulnerability-monitor layout and desktop/mobile modal scrolling tests. (#61)
- Added concurrency coverage for 18/32-port probing, limiter overlap, parent-context cancellation, real SSH probe scripts, and POSIX/zsh syntax; Go and frontend builds, race tests, vet, and static tests pass. (#65)(#66)

---

### Included Changes / 包含的变更

- #61 fix(web): fix vulnerability monitor page and modal vertical scrolling (@icaruszezen)
- #63 fix(newapi): 修复大模型 API 误报、自动识别预填/静默回填与回环 /api/status 探测 (@icaruszezen)
- #64 fix(business,newapi,web): 修复 NewAPI 域名误识别、UFW 黑名单截断误判并补齐主机级预期公网端口白名单 (@icaruszezen)
- #65 fix(business): parallelize public TCP port probing and skip self-vantage probes (@icaruszezen)
- #66 feat(ipgeo): 接入开源 ip2region 双栈离线 IP 归属库并在告警与安全视图中自动展示 (@icaruszezen)

**Full Changelog**: https://github.com/icaruszezen/ServerNeedSafe/compare/v2.14.0...v2.15.0

## v2.14.0 (2026-12-12)

## 中文更新说明

> 本次版本新增分层按主机安全策略管理，显著降低生产环境误报，同时强化容器、SSRF、SSH 与基础监控的精准诊断和即时重算能力。

### ✨ 新功能与核心增强
- 新增按主机保存和管理审计豁免策略的 UI 与 `PUT /api/business/hosts/{id}/policy` 接口，支持配置 SSH 密码登录、关闭防火墙告警、内网动态来源 IP 放行、预期本地端口、容器检查豁免及业务规则豁免；策略保存后立即重算防御评分、主机快照、攻击链及监控告警，无需等待下一轮 SSH巡检。（#59）
- 容器安全基线支持按精确容器名称或 `*` 豁免单项检查，包括 `docker.sock`、`hostNetwork`、`hostPID`、特权模式、内存上限和 PID 上限，并保留同一容器中未豁免检查项的告警。（#59）
- 新增非公网本地端口白名单及 443 缺失黑洞、SSRF 共驻、Egress 隔离、SSH 弱认证、容器基线、Systemd 沙箱和虚拟组网等可选主机规则豁免；`0.0.0.0`/`::` 公网暴露监听端口不会因白名单而豁免。（#59）

### 🔒 安全与权限加固
- 强制保留安全硬红线：`PermitEmptyPasswords=yes`、UID=0 权限倒挂、IMDSv1 裸奔、Docker 绕过防火墙、公网暴露高敏端口及 Web 目录备份/IOC 残留均不可豁免；API 和评估层双重校验非法豁免请求并拒绝无效规则。（#59）
- 完善 SSRF 与出网审计降噪：裸金属或无元数据服务主机不再强制阻断 IMDS 地址，云主机返回异常/开放状态时仍要求阻断；仅存在非公网本地数据库或管理监听且已验证有效 Egress 隔离时，可将同机跳板告警降级为安全状态。（#59）
- 新增基础监控按主机豁免能力，可允许关闭防火墙，或忽略 RFC1918、Tailscale/CGNAT 等内网来源 IP 的 SSH 新登录告警；未知公网来源仍强制告警，策略变更会立即同步消除既有监控告警。（#59）

### 🐛 问题修复与稳定性提升
- 修复内存采集中的可疑出网误报：入站连接落在本机 `:443`、`:80`、`:22` 等监听端口时不再因随机高源端口撞库而误判为挖矿或反连流量，同时保留真正的本地向外连接告警。（#59）
- 修正特权倒挂和攻击链修复建议，按可执行文件、父目录和配置文件分别给出保留执行位的 `0750/0700`、目录 `0755/0750` 或配置文件 `0600/0640` 权限方案。（#59）
- 根据实际监听进程优化 `:443` 黑洞建议：Xray/V2Ray/Sing-box 等代理进程提示启用 `rejectUnknownSni: true` 或迁移到独立防护方案；不再对代理监听误套用 Nginx `default_server` 方案。（#59）

---

## English Release Notes

> This release introduces layered per-host security policies, substantially reducing false positives while improving container, SSRF, SSH, monitoring, and instant recalculation capabilities.

### ✨ New Features & Highlights
- Added a persisted per-host audit policy UI and `PUT /api/business/hosts/{id}/policy` API for SSH password authentication, firewall monitoring, private SSH source IPs, expected local ports, container exemptions, and host-level rule exemptions. Saving a policy immediately recalculates host snapshots, defense scores, attack chains, and monitoring alerts without waiting for the next SSH sweep. (#59)
- Added container-specific baseline exemptions by exact container name or `*`, covering `docker.sock`, `hostNetwork`, `hostPID`, privileged mode, memory limits, and PID limits while preserving alerts for checks that remain active on the same container. (#59)
- Added an expected non-public local-port allowlist and opt-outs for 443 blackhole, SSRF co-location, Egress isolation, SSH weak-auth, container baseline, systemd sandbox, and network mesh drift findings. Public listeners bound to `0.0.0.0` or `::` are never exempted through the allowlist. (#59)

### 🔒 Security & Hardening
- Preserved strict hard-redline protections for `PermitEmptyPasswords=yes`, UID=0 privilege inversion, exposed IMDSv1 metadata, Docker firewall bypass, publicly exposed sensitive ports, and web-root backup/IOC residue. Invalid exemption requests are rejected by both API validation and the evaluation layer. (#59)
- Improved SSRF and Egress audit accuracy: bare-metal or metadata-less hosts no longer require IMDS blocking, while cloud hosts that expose metadata or return unexpected reachable states still require blocking. Local database/admin listeners can be treated as controlled when effective application Egress filtering is detected. (#59)
- Added per-host infrastructure monitoring options to allow inactive firewalls or ignore private/RFC1918, Tailscale, and CGNAT SSH source-IP alerts. Unknown public sources remain alerting, and policy updates immediately reconcile and resolve existing matching monitor alerts. (#59)

### 🐛 Bug Fixes & Reliability
- Fixed suspicious-outbound false positives where inbound client source ports collided with mining-pool or reverse-shell destinations on local listening ports such as `:443`, `:80`, and `:22`, while retaining genuine outbound high-risk connections. (#59)
- Corrected privilege-inversion remediation by file type: executable files receive `0750/0700` guidance with execute permissions preserved, parent directories receive `0755/0750`, and configuration files receive `0600/0640`. (#59)
- Made `:443` blackhole remediation listener-aware: Xray, V2Ray, Sing-box, and similar proxy listeners now receive `rejectUnknownSni: true` or Reality/isolation guidance instead of an incorrect Nginx `default_server` recommendation. (#59)

---

### Included Changes / 包含的变更

- #59 feat: per-host audit policy exemptions & false-positive rule optimizations (@icaruszezen)

**Full Changelog**: https://github.com/icaruszezen/ServerNeedSafe/compare/v2.13.2...v2.14.0

## v2.13.2 (2026-12-12)

## 中文更新说明

> 增强终端会话退出提示的可靠性，并消除巡检异步 webhook 测试中的竞态问题。

### 🐛 问题修复与稳定性提升
- 修复终端 WebSocket 在会话注销或过期时可能下发重复 `exit` 帧的问题：新增原子操作守卫确保每条连接仅发送一次权威退出信息，并避免后续关闭回调覆盖前端提示，从而提升失效会话提示的一致性与准确性 (#57)。
- 调整终端关闭流程，在关闭 WebSocket 连接后再触发会话关闭回道，避免 SSH 关闭回调抢先向仍在使用中的退出连接写入重复或冲突的状态信息 (#57)。
- 增强巡检异步 webhook 的测试与轮询逻辑：在失败回退及重试成功阶段等待异步通知落盘完成后再进行断言，覆盖第二条 webhook 与持久化通知标记，降低 CI 偶发失败并提升并发时序可靠性 (#57)。

---

## English Release Notes

> Improves terminal session exit notification reliability and eliminates racing in patrol asynchronous webhook tests.

### 🐛 Bug Fixes & Reliability
- Prevented terminal WebSocket sessions from emitting duplicate `exit` frames when a session is revoked or expires. An atomic guard now ensures each connection sends only one authoritative exit notification, avoiding later close callbacks that could overwrite the user-facing terminal message (#57).
- Improved terminal shutdown ordering by closing the WebSocket connection before closing the SSH session, preventing session callbacks from racing to write conflicting exit state onto an already prepared connection (#57).
- Strengthened patrol asynchronous webhook polling and assertions. Tests now wait for fallback webhook delivery and persistence state in failure scenarios, and for the second webhook plus storage notification state after a successful retry, reducing flaky CI timing failures (#57).

---

### Included Changes / 包含的变更

- #57 fix(api): prevent duplicate terminal exit frames and flaky patrol webhook assertions (@icaruszezen)

**Full Changelog**: https://github.com/icaruszezen/ServerNeedSafe/compare/v2.13.1...v2.13.2

## v2.13.1 (2026-12-12)

## 中文更新说明

> 本次更新显著降低宿主机审计误报，并全面修复业务安全监控的滚动、策略配置、图表和移动端弹窗体验。

### 🔒 安全审计与误报修复
- 修复宿主机权限倒挂审计误报：自动跳过内核线程、空命令行进程及容错容器进程，并避免将宿主机独立 mount namespace 服务误判为容器进程 (#52)。
- 对可执行文件、配置文件及其父目录统一使用符号链接目标解析与 `stat -L`，可正确处理软链二进制、软链配置、软链父目录和悬空软链，同时保留目标目录与软链所在目录的双重审计 (#52)。
- 增强 Go 解析层防御：过滤 PID 2、`/proc`、`/sys`、已删除文件等无效路径，并按路径类型与路径去重权限倒挂发现，减少重复告警刷屏 (#52)。

### 🐛 业务监控界面修复
- 修复整页无法滚动的问题，统一接入工作区、固定页头、二级导航和独立可滚动页面主体；切换子标签或进入、返回详情时自动回顶 (#54)。
- 补齐缺失的页头、KPI、筛选胶囊、输入控件、面板、图表和状态样式，并修正筛选下拉框宽度、悬停变量、Linux 缺字图标、时序折线及单点图表渲染 (#54)。
- 将原始 emoji 替换为 Lucide 矢量图标，改善高 DPI 与 Linux 环境下的渲染一致性 (#54)。
- 修复安全事件筛选布局与过滤操作，并改善业务资产、主机、备份和详情区域在窄屏及首屏之外的展示与滚动体验 (#54)。

### ✨ 策略与规则配置体验
- 全面重构「策略与规则」界面，按调度周期与性能护栏、外部探测与防误封、可信 IP/CDN 白名单、告警路由、CT 日志监控及纵深巡检规则等维度分组展示 (#54)。
- 新增策略状态与未保存变更横幅，支持放弃修改、一键保存全部策略，以及周期、探测频率、QPS 等常用预设胶囊和折叠式高级容量参数 (#54)。
- 使用真正的多行文本控件管理 IP/CIDR、域名白名单和通知配置；修正开关卡片与嵌套操作控件，分离 QQ 机器人配置入口并避免误切换开关 (#54)。
- 为规则矩阵增加分类筛选、名称搜索、已启用规则计数及阈值方向提示，编辑结果可在全屏规则面板内直接保存，减少反复滚动 (#54)。
- 将弹窗底部操作栏移出可滚动正文，在桌面端固定在底部，并在移动端采用底部抽屉式布局；长表单操作始终可见 (#54)。

### ⚙️ 回归与稳定性保障
- 新增宿主机审计脚本加固断言、Go 解析去重与真实 Linux `/proc`/软链场景测试，覆盖内核线程、容器进程、独立 namespace 服务、ENOENT、`(deleted)` 和悬空软链 (#52)。
- 新增 Chromium 端到端与表单回归测试，覆盖业务监控页面布局、滚动、策略保存及响应式交互 (#54)。

---

## English Release Notes

> This release significantly reduces host-audit false positives and comprehensively improves BusinessMonitor scrolling, policy configuration, charts, and mobile dialogs.

### 🔒 Security Audit and False-Positive Fixes
- Fixed privilege-inversion audit false positives by excluding kernel threads, empty-cmdline processes, and container-process misclassification, while preserving independent host systemd services with separate mount namespaces (#52).
- Applied symlink-target resolution and `stat -L` consistently to executables, configuration files, and parent directories, correctly handling symlinked binaries, configs, parent directories, and dangling configs (#52).
- Strengthened Go-side parsing to discard invalid PID 2, `/proc`, `/sys`, and deleted-file paths, and deduplicate findings by path kind and path to prevent repeated alert noise (#52).

### 🐛 BusinessMonitor Reliability
- Restored whole-page scrolling with the standard workspace, fixed header, subnavigation, and independently scrollable `.page-body` structure; subtab changes and detail navigation now reset to the top (#54).
- Added the missing KPI, header, filter, input, panel, chart, and status styles, and fixed dropdown widths, hover variables, Linux icon rendering, sparkline scaling, and single-point chart display (#54).
- Replaced raw emoji with Lucide vector icons for consistent rendering in Linux and high-DPI environments (#54).
- Corrected the event filtering layout and reset behavior, and improved scrolling and presentation for assets, hosts, backups, and detail views (#54).

### ✨ Policy and Rules Configuration
- Redesigned the “Policy & Rules” experience into clear cards covering collection schedules and overload guards, external probing and false-ban protection, trusted IP/CDN whitelists, alert routing, CT monitoring, and the full security-rule matrix (#54).
- Added policy status and unsaved-change banners with discard and save-all actions, plus schedule/QPS presets, advanced capacity settings, and collapsible performance controls (#54).
- Added proper multiline inputs for IP/CIDR and domain lists, isolated QQ Bot configuration from switch controls, and introduced clear toggle cards and field labels (#54).
- Added rule-category filters, rule search, enabled-rule counts, threshold units and comparison hints, making it possible to edit and save rules without scrolling back to the top (#54).
- Moved modal footers outside scrollable bodies and adapted them into mobile bottom sheets so primary actions remain visible in long forms (#54).

### ⚙️ Regression and Stability Coverage
- Added host-audit hardening assertions and Linux `/proc` regression tests covering kernel threads, container processes, namespace separation, ENOENT, deleted executables, symlinks, and dangling links (#52).
- Added Chromium end-to-end and form tests covering BusinessMonitor layout, scrolling, policy saving, and responsive interactions (#54).

---

### Included Changes / 包含的变更

- #52 fix(business): skip kernel threads and dereference symlinks in host_priv_audit (@icaruszezen)
- #54 fix(web): overhaul BusinessMonitor scrolling, layout, modals, and policy settings UI (@icaruszezen)

**Full Changelog**: https://github.com/icaruszezen/ServerNeedSafe/compare/v2.13.0...v2.13.1

## v2.13.0 (2026-12-11)

## 中文更新说明

> 本版本将 NewAPI 监控升级为统一业务纵深安全平台，并新增漏洞实态去噪、修复复验、备份韧性、上线门禁和证书透明度等闭环能力。

### ✨ 新功能与核心增强
- 新增独立「NewAPI 监控」能力，支持自动发现与一键纳管、只读 Docker 容器巡检、外网与同机回环双视角 `/api/status` 可用性拨测、TLS/证书监测以及可配置的 19 条攻击检测规则；覆盖凭证爆破、接口滥用、后台探测、敏感端口暴露、CC/DoS 洪峰和可选业务额度监控，并统一接入告警中心、Webhook 和 QQBot。（#47）
- 将 NewAPI 专项升级为统一「业务监控」工作台，内置 NewAPI、公网 Web/API、私有管理面、CMS/边缘站、内网穿透/组网、数据库/内部基础和退役资产共 7 类模板，支持主服务器与 FRP/OpenWrt 等多对端节点绑定及 6 级敏感度隔离；启动和导入旧备份时会自动迁移原有 NewAPI 配置与运行状态。（#49）
- 新增三层纵深巡检：主机边界与权限基线、业务专项黑盒及白盒巡检、跨层攻击链合成；自动串联 SSRF、权限倒挂提权、网关绕过、源站绕过和 Docker 防火墙绕过等攻击链，并输出爆炸半径和最优阻断点。（#49）
- 新增漏洞实态可利用性评估，复用主机/业务巡检中的发行版、包版本、Nginx 模块和 WordPress 组件信息，支持 Debian/Ubuntu 安全回移识别及 `exploitable_now`、`mitigated_internal`、`scheduled_upgrade`、`not_affected` 和 `unknown` 分级，并提供只推送真实受影响漏洞的降噪选项。（#51）
- 新增修复后正负向双复验及上线前只读安全门禁：可按业务、主机、事件、攻击链或审批单触发，支持标准/严格模式，并在全部通过时自动闭环关联事件和告警。（#51）
- 新增数据备份韧性专项监控，可登记宿主机或独立备份机任务，检查目录、文件龄期、体积突降、归档完整性、恢复演练周期及只读数据库备份权限，并支持恢复演练登记和告警同步。（#51）
- 补强 Phase 2 主机及虚拟组网巡检，包括云元数据 IMDSv1、出网封禁、WireGuard `AllowedIPs`、Linux 策略路由、Traefik/Caddy 细粒度网关审计，以及 `TRUSTED_PROXIES` 与反代/Docker 网桥的跨层对账。（#51）
- 新增可选、默认关闭的外部证书透明度（CT）日志监控，通过全局代理低频查询 `crt.sh`，发现未登记影子子域名和近期异常新签发证书，并支持合法子域名白名单。（#51）

### 🔒 安全与权限加固
- NewAPI 和统一业务巡检均采用只读远端采集、低优先级、超时和日志截断保护；主动探测严格限于已登记资产，支持 QPS 封顶、加白 Header 和外部探测节点，并不会后台自动封禁 IP。（#47 #49）
- 强化日志证据脱敏，隐藏 `sk-...`、`Bearer ...` 和 `password=...` 等敏感信息；支持全局及实例级 IP/CIDR 白名单，并识别内网与 CDN 防止误封。（#47）
- 漏洞告警与修复通知会突出 `[真实可打穿]` 结果；业务巡检、备份韧性和真实可利用漏洞只会同步到当前授权范围，并支持优先推送到告警中心、Webhook 和 QQBot。（#51）
- MCP 新增统一业务只读工具与资源，包括总览、资产详情、攻击链、主动巡检、修复后双复验和上线前门禁，并继续遵循多租户服务器范围与 Token 授权边界。（#49 #51）

### 🐛 问题修复与稳定性提升
- 修复业务告警被主机巡检或静默策略误清除的问题，确保 `biz_*`、`newapi_*` 和外部资产告警不会与主机告警生命周期混淆；也修正了纯外部资产空 `ServerID` 的告警统计。（#50）
- 修复快路径、SSH 短暂断线或站点不可达时慢路径巡检快照丢失问题，保留网关审计、主动变异、CMS/隧道、弱 TLS、HTTP 80 和 NewAPI 业务快照，并仅清除本轮实际评估过的规则告警。（#50）
- 加强巡检调度并发保护、定向发现合并、指定服务器巡检主机基线联动以及业务 Webhook 测试；同时收紧 MCP 作用域隔离并修正前端表单和状态交互。（#50）
- 补齐 NewAPI 规则启用校验、慢路径 TLS/HTTP 棧检测、额度告警基线、站点不可达降载和业务告警缓存等边界处理，减少误报、漏报和重复告警。（#50）

---

## English Release Notes

> This release evolves NewAPI monitoring into a unified business defense-in-depth platform and adds real-world vulnerability filtering, remediation verification, backup resilience, pre-flight gating, and certificate-transparency monitoring.

### ✨ New Features & Highlights
- Added a dedicated NewAPI Monitor with automatic discovery and onboarding, read-only Docker inspection, dual external/loopback `/api/status` probing, TLS and certificate monitoring, and 19 configurable attack-detection rules covering credential brute force, API abuse, admin probing, exposed sensitive ports, traffic floods, and optional business-level quota monitoring. Findings integrate with the Alert Center, Webhooks, and QQBot. (#47)
- Elevated NewAPI monitoring into a unified Business Monitor workspace with 7 asset templates: NewAPI, public Web/API, private admin panels, CMS/edge sites, tunnels/networking, databases/internal infrastructure, and retired assets. It supports primary-server and multi-peer bindings, sensitivity isolation, and lossless migration of existing NewAPI settings and runtime state. (#49)
- Added three monitoring layers: host boundary and privilege posture, application-level inside/outside testing, and cross-layer attack-chain synthesis. The engine connects SSRF-to-internal networks, privilege reversals, gateway bypass, origin exposure, and Docker firewall bypass scenarios, with blast-radius and choke-point recommendations. (#49)
- Added real-world vulnerability exploitability assessment, reusing OS, package, Nginx-module, and WordPress-component facts collected during host and business inspections. It distinguishes `exploitable_now`, `mitigated_internal`, `scheduled_upgrade`, `not_affected`, and `unknown`, with distro-aware Debian/Ubuntu range matching and optional notifications only for affected advisories. (#51)
- Added positive-and-negative remediation verification and a read-only pre-flight security gate. Operators can verify assets, hosts, events, attack chains, or approvals in standard or strict mode, and automatically resolve linked events and alerts only after all checks pass. (#51)
- Added backup resilience monitoring for host or independent backup servers, covering directory presence, backup age, size anomalies, archive integrity, restore-drill schedules, and read-only database backup permissions, with drill recording and Alert Center synchronization. (#51)
- Extended Phase 2 host and virtual-network auditing with cloud IMDSv1 exposure, egress restrictions, WireGuard `AllowedIPs`, Linux policy-routing anomalies, finer Traefik/Caddy gateway parsing, and `TRUSTED_PROXIES` alignment with reverse proxies and Docker bridge CIDRs. (#51)
- Added optional, default-off Certificate Transparency monitoring through `crt.sh`, reusing the global HTTP proxy to discover unregistered shadow subdomains and recently issued certificates, with configurable legitimate-subdomain allowlists. (#51)

### 🔒 Security & Hardening
- NewAPI and business inspections use bounded, low-priority, read-only remote collection with SSH reuse and explicit timeouts; active probes are restricted to registered assets, optional allowlists and QPS limits, and never automatically block IP addresses. (#47 #49)
- Strengthened evidence sanitization to mask `sk-...`, `Bearer ...`, and `password=...` secrets, with global and per-instance IP/CIDR allowlists and internal/CDN-aware false-positive protection. (#47)
- Vulnerability notifications and remediation actions now prioritize `[real exploitable]` findings, while business, backup, and vulnerable-component alerts remain scoped to authorized servers and synchronize with the Alert Center, Webhooks, and QQBot. (#51)
- Added MCP tools and resources for business overview/detail, attack-chain listing, inspection, dual verification, and pre-flight gates, with strict server-scope and token authorization boundaries. (#49 #51)

### 🐛 Bug Fixes & Reliability
- Prevented business alerts from being cleared by host-monitor sweeps or silence-policy updates, preserving `biz_*`, `newapi_*`, and external-domain alerts with no misleading server ID. (#50)
- Preserved slow-tier snapshots during fast-only sweeps, transient SSH outages, and unreachable sites, retaining gateway, mutation, CMS/tunnel, weak-TLS, HTTP-80, and NewAPI findings instead of invalidating them. (#50)
- Added scheduler re-entry protection, server-scoped discovery merging, linked host-baseline inspection for targeted assets, business Webhook testing, and stricter MCP tenant isolation; also corrected affected frontend forms and state transitions. (#50)
- Completed NewAPI rule gating and slow-tier TLS/HTTP validation, improved quota baselines and unreachable-site handling, and reduced duplicate business alerts and false state transitions. (#50)

---

### Included Changes / 包含的变更

- #47 feat(newapi): 新增 NewAPI 安全监控与攻击检测专属页面 (@icaruszezen)
- #49 feat(business): upgrade NewAPI Monitor into unified Business & Defense-in-Depth Security Monitor (@icaruszezen)
- #50 fix(business): harden business & NewAPI security monitoring after PR #47/#49 review (@icaruszezen)
- #51 feat(business): 业务安全纵深监控第二期（漏洞实态去噪、正负向双复验、备份韧性与纵深补强） (@icaruszezen)

**Full Changelog**: https://github.com/icaruszezen/ServerNeedSafe/compare/v2.12.1...v2.13.0

## v2.12.1 (2026-12-09)

## 中文更新说明

> 巡检改为异步执行并增强失败恢复，避免任务因请求中断或服务重启而卡死，同时修正报告推送状态。

### 🐛 巡检稳定性与恢复
- SSH 只读探针完成后立即返回巡检结果，由后台独立执行 Antigravity CLI 研判，不再受浏览器关闭、刷新或反向代理超时影响；每条巡检使用独立工作区，并在完成后清理。（#45）
- 新增明确的研判失败状态和错误原因；启动及保险库就绪时自动回收遗留的研判任务，并修正旧任务中误标的报告通知状态。（#45）
- 新增重新研判/本机接管与释放外部 MCP 认领的操作，便于恢复失败或断连的任务；状态视图区分正在研判的任务与等待外部 AI 处理的任务。（#45）

### 🔔 报告通知与 AI Ops 体验
- 仅在 AI 分析成功后标记深度报告已通知，避免未生成报告却显示已推送；改进相关通知处理。（#45）
- 更新 AI Ops 巡检界面与状态展示，支持查看研判进度、失败信息及恢复操作。（#45）

---

## English Release Notes

> Patrols now run asynchronously with stronger failure recovery, preventing stuck tasks after request interruptions or restarts and correcting report-notification status.

### 🐛 Patrol Reliability & Recovery
- Patrols now return as soon as the read-only SSH probes finish, while Antigravity CLI analysis continues in the background independently of browser disconnects or proxy timeouts. Each patrol gets its own workspace, which is cleaned up when processing ends. (#45)
- Added an explicit analysis-failed state with an error reason, automatic recovery of orphaned analyses at startup and when the vault becomes ready, and correction of stale report-notification flags. (#45)
- Added controls to retry analysis or take over locally, and to release an external MCP claim after a disconnect. Status views now distinguish active analysis from work awaiting external AI review. (#45)

### 🔔 Report Notifications & AI Ops
- Deep-report notifications are now marked only after successful AI analysis, preventing tasks without a generated report from appearing as notified; related notification handling was also improved. (#45)
- Updated the AI Ops patrol interface to show analysis progress and failures and provide recovery actions. (#45)

---

### Included Changes / 包含的变更

- #45 fix(patrol): decouple Antigravity CLI headless patrol asynchronously and add failure/stale-claim recovery (@icaruszezen)

**Full Changelog**: https://github.com/icaruszezen/ServerNeedSafe/compare/v2.12.0...v2.12.1

## v2.12.0 (2026-12-07)

## 中文更新说明

> AI 排障任务现在可在 SSE 断开或切换会话后继续运行，并支持按会话恢复进度、重连和主动停止。

### ✨ AI 运维后台运行与会话切换
- AI 对话和审批续跑不再绑定 SSE/HTTP 请求的生命周期；断开连接、切换会话或离开页面不会中止后台排障任务，可在之后重新连接并继续接收进度。(#43)
- 增加按会话追踪运行状态、恢复运行快照及续接实时事件的能力，并支持多个会话并行运行。(#43)
- 新增 `POST /api/ai/chat/start`、`POST /api/ai/approval/start`、`GET /api/ai/sessions/{id}/stream` 和 `POST /api/ai/sessions/{id}/stop`；原有流式接口保持向后兼容。(#43)
- AI 运维中心与终端 AI 副驾驶支持后台任务状态跟踪、断线重连及显式停止，让用户切换会话或终端标签时无需中断排障。(#43)

### 🐛 稳定性与运行状态
- 同一会话已有任务运行时，重复发起对话、修改配置或手动压缩会明确返回 `409 SESSION_BUSY`，避免并发操作冲突。(#43)
- 删除运行中的会话时会取消并等待任务退出，避免后台写入导致会话被重新创建；手动停止也会正确保存已生成内容并标记为中止。(#43)
- 在 AI 概览、会话详情、工作区初始化及审批摘要中提供运行状态和活动任务信息，便于掌握后台排障情况。(#43)

---

## English Release Notes

> AI troubleshooting runs can now continue across SSE disconnects and session switches, with per-session recovery, reconnection, and explicit stop controls.

### ✨ Background AI Ops and Session Switching
- AI chats and approval continuations are no longer tied to the lifetime of an SSE/HTTP request. Runs continue in the background when a connection drops, a session changes, or the user leaves the page, and can be reattached to later. (#43)
- Added per-session run tracking, snapshot recovery, and seamless continuation of live events, with support for concurrent runs across multiple sessions. (#43)
- Added `POST /api/ai/chat/start`, `POST /api/ai/approval/start`, `GET /api/ai/sessions/{id}/stream`, and `POST /api/ai/sessions/{id}/stop`; the existing streaming endpoints remain backward-compatible. (#43)
- The AI Ops Center and Terminal AI Copilot now track background runs, reconnect after disconnections, and provide explicit stop controls, so switching sessions or terminal tabs no longer interrupts troubleshooting. (#43)

### 🐛 Reliability and Run Status
- Attempts to start another chat, change configuration, or manually compact a session with an active run now return `409 SESSION_BUSY`, preventing conflicting operations. (#43)
- Deleting a session with an active run cancels and waits for the run to exit, preventing background writes from recreating it; manual stops now correctly save generated content and mark the run as stopped. (#43)
- AI overview, session details, workspace bootstrap, and approval summaries now expose run status and active-run information for better visibility into background troubleshooting. (#43)

---

### Included Changes / 包含的变更

- #43 fix(aiops): decouple AI troubleshooting runs from SSE disconnects and support background session switching (@icaruszezen)

**Full Changelog**: https://github.com/icaruszezen/ServerNeedSafe/compare/v2.11.1...v2.12.0

## v2.11.1 (2026-12-02)

## 中文更新说明

> 提升 Antigravity CLI 多主机排查的可靠性与可续聊体验，改进 MCP 工具识别、SSE 保活和流式步骤展示。

### 🐛 问题修复与稳定性提升
- 超时或异常中断时，保存已完成的工具轨迹、部分输出、用量和错误提示，并提供可续聊的会话记录；同时延长进程退出宽限时间，改善长时间排查的可靠性。(#41)
- SSE 流新增定期心跳，减少长时间静默期间连接中断；前端对快速完成的工具步骤进行更新或补录，避免步骤未显示。(#41)
- 修复 Antigravity CLI 模型选择与 `--effort` 参数组合导致执行立即失败的问题。(#41)

### ✨ AI Ops 体验改进
- 识别并解包 Antigravity CLI 通过 `call_mcp_tool` 封装的 MCP 调用，使工具名称、参数和执行轨迹更易读，也有助于审批关联。(#41)
- 在 AI Ops 和终端 Copilot 中保留中断错误提示，并展示流式执行耗时与工具步骤进度；错误消息采用更醒目的呈现方式。(#41)

---

## English Release Notes

> Makes Antigravity CLI multi-host investigations more reliable and resumable, with clearer MCP tool tracking, SSE keepalives, and streaming progress.

### 🐛 Bug Fixes & Reliability
- Preserve completed tool traces, partial output, usage, and clear error details when a run times out or is interrupted, leaving a resumable session record. The longer process shutdown grace period also improves reliability during extended investigations. (#41)
- Add periodic SSE keepalives to reduce disconnects during quiet periods, and upsert quickly completed tool steps so they are not lost from the UI. (#41)
- Fix Antigravity CLI runs that failed immediately when model selection was combined with the `--effort` option. (#41)

### ✨ AI Ops Experience
- Unwrap MCP calls nested inside Antigravity CLI's `call_mcp_tool` wrapper, making tool names, arguments, and execution traces clearer and helping associate calls with approvals. (#41)
- Keep interruption errors visible in AI Ops and Terminal Copilot, show elapsed time and tool-step progress while streaming, and make error messages more prominent. (#41)

---

### Included Changes / 包含的变更

- #41 fix(aiops): preserve Antigravity CLI headless timeout progress, unwrap MCP tools, and harden SSE streaming (@icaruszezen)

**Full Changelog**: https://github.com/icaruszezen/ServerNeedSafe/compare/v2.11.0...v2.11.1

## v2.11.0 (2026-12-02)

## 中文更新说明

> 新增 Google Antigravity CLI 无头运行时，支持 AI 运维对话与巡检，并通过隔离工作区、审批和高危操作拦截强化安全边界。

### ✨ 新功能与核心增强
- 新增 Google Antigravity CLI（`agy`）无头运行时，可在无需配置 HTTP 模型供应商的情况下运行 AI 运维对话，并接入 7×24 自动巡检；支持动态模型发现、运行状态诊断、连通性测试及多轮会话续接。 (#39)
- 增加 Antigravity CLI 配置面板与执行引擎切换，可配置并发限制和超时、应用最小权限 MCP 白名单，并查看 Docker/容器登录指引。 (#39)
- 将 AI 运维聊天、巡检和漏洞库文本提示集成到该运行时，并支持 `suggest`、`standard`、`autonomous` 三种运维模式及审批结果上下文续接。 (#39)

### 🔒 安全与权限加固
- MCP 工具通过仅监听环回地址的私有桥接服务提供，使用单次运行临时令牌；运行后清理凭据，且公网 MCP 接口拒绝内部令牌。运行时不读取、提取或缓存 OAuth Token 或系统 Keyring 凭据。 (#39)
- 将 AI 工作区与密钥文件隔离，并提供仅追加必要 MCP 配置和工作区信任的最小权限助手；不会自动启用 `--dangerously-skip-permissions`。 (#39)
- 高危毁灭性命令和敏感文件操作即使在自主模式下仍会被拦截并记录审计信息；同时加入并发限制、超时控制，以及认证、配额和 429 错误的快速熔断。 (#39)

---

## English Release Notes

> Adds a Google Antigravity CLI headless runtime for AI operations chat and patrols, with workspace isolation, approval workflows, and safeguards for high-risk actions.

### ✨ New Features & Highlights
- Adds a Google Antigravity CLI (`agy`) headless runtime for AI operations chat without an HTTP model-provider configuration, and brings it into 24/7 automated patrols. Includes runtime diagnostics, dynamic model discovery, connectivity testing, and multi-turn conversation continuation. (#39)
- Adds an Antigravity CLI configuration panel and execution-engine switching, with concurrency and timeout settings, a least-privilege MCP allowlist helper, and Docker/container login guidance. (#39)
- Integrates AI operations chat, patrols, and vulnerability-database text prompts with the runtime. Supports `suggest`, `standard`, and `autonomous` modes, with approval outcomes carried forward as conversation context. (#39)

### 🔒 Security & Hardening
- Serves MCP tools through a private bridge bound to loopback, using a per-run temporary token that is cleared afterward; the public MCP endpoint rejects internal tokens. The runtime does not read, extract, or cache OAuth tokens or system keyring credentials. (#39)
- Isolates the AI workspace from key files and provides a least-privilege helper that only appends the required MCP configuration and workspace trust. It does not automatically enable `--dangerously-skip-permissions`. (#39)
- Blocks destructive high-risk commands and sensitive-file operations even in autonomous mode, while recording audit information. Adds concurrency limits, timeouts, and fast circuit breaking for authentication, quota, and HTTP 429 errors. (#39)

---

### Included Changes / 包含的变更

- #39 feat(aiops): integrate compliant Antigravity CLI headless mode runtime (@icaruszezen)

**Full Changelog**: https://github.com/icaruszezen/ServerNeedSafe/compare/v2.10.1...v2.11.0

## v2.10.1 (2026-11-29)

## 中文更新说明

> 通过确定性的持久化结构化采集、精准逐项 Diff 与无缝基线迁移，大幅减少误报并提升安全告警的可追溯性。

### 🐛 问题修复与稳定性提升
- 重构持久化配置采集逻辑，彻底移除会受目录 `mtime`、硬链接计数和 `total` 行影响的 `ls -la` 快照，避免 Ubuntu `ldconfig`、apt 定时任务、宝塔任务及 snap 动态挂载刷新目录时间戳时误触发告警（#35）。
- 新增确定性 v2 采集格式，按规范化绝对路径、权限、数字 UID/GID 和文件 SHA-256 指纹或软链接目标生成持久化项，并通过 `LC_ALL=C sort -u` 保持稳定排序（#35）。
- 覆盖常见 crontab、Anacron、rc.local、Cron 目录、Alpine `/etc/crontabs`、systemd 服务与定时器及其 `.wants`、`.requires`、drop-in 配置，并自动去重 `/var/spool/cron/crontabs` 指向 `/etc/crontabs` 的符号链接目录（#35）。
- 双层过滤 `snap-*.mount` 动态挂载单元及其符号链接，避免 snapd 自动刷新轮换造成持久化指纹漂移（#35）。

### 🔒 安全告警与可观测性增强
- 安全基线与实时安全状态新增持久化采集版本和逐项指纹；告警现在可明确列出新增、修改和删除的持久化路径，而不再仅报告笼统的“持久化项变更”（#35）。
- 单次告警最多展示 10 条逐项漂移详情，并附带真实漂移总数，便于运维快速定位计划任务、systemd 单元或软链接变更（#35）。
- “采纳安全基线”操作会同步更新结构化持久化指纹和条目，并清除已解决的漂移状态；核心文件 FIM 基线保持独立（#35）。
- 从旧版 `ls -la` 基线升级时自动无声迁移至 v2，不会因采集格式变化触发一次性 `security_file_drift` 告警（#35）。
- 监控详情界面可显示持久化基线版本及已监控的持久化项数量，便于核实采集状态（#35）。

### ⚙️ 构建兼容性与运维体验
- 持久化采集兼容 GNU/BusyBox `stat -c`、BSD `stat -f`、`ls -nd` 权限读取，以及 `sha256sum` 和 `shasum -a 256`（#35）。
- 权限、哈希或文件状态无法读取时使用规范化降级值，不再因为目录时间戳或不可读文件状态变化而引入虚假漂移（#35）。
- 新增跨 Linux 发行版、POSIX 发行版布局、不可读文件、目录假象、snap 动态挂载、基线迁移和逐项 Diff 回归测试，覆盖误报消除及真实篡改检测（#35）。

---

## English Release Notes

> Deterministic structured persistence collection, precise item-level drift diffs, and seamless baseline migration significantly reduce false alarms and improve security alert traceability.

### 🐛 Bug Fixes & Reliability
- Reworked persistence collection to remove the `ls -la` snapshots that were sensitive to parent-directory `mtime`, hard-link counts, `total` lines, and unrelated filesystem activity, eliminating false alarms caused by Ubuntu `ldconfig`, scheduled apt work, Baota tasks, or snap mount refreshes (#35).
- Added a deterministic v2 inventory format that fingerprints each item by normalized absolute path, permissions, numeric UID/GID, and SHA-256 file content or symlink target, with `LC_ALL=C sort -u` ensuring stable output (#35).
- Expanded coverage to common crontab, Anacron, `rc.local`, Cron directories, Alpine `/etc/crontabs`, systemd services and timers, `.wants`/`.requires` links, and drop-in configuration directories while deduplicating linked cron directories (#35).
- Added collection and parsing filters for dynamically generated `snap-*.mount` units and their symlinks, preventing snapd refresh cycles from being reported as persistence drift (#35).

### 🔒 Security & Alerting Improvements
- Added persistence schema version and per-item inventory fields to security baselines and live posture snapshots, allowing alerts to identify exactly which persistence paths were added, modified, or deleted instead of showing only a generic drift notice (#35).
- Drift alerts now present up to 10 precise item details while retaining the true total drift count, making it easier to investigate scheduled-task, systemd-unit, and symlink changes (#35).
- Accepting a security baseline now updates the structured persistence inventory and clears resolved drift state, while preserving the independent FIM baseline for core security files (#35).
- Legacy `ls -la` baselines migrate silently to v2 on the first structured sweep, without generating a one-time `security_file_drift` alert simply because the fingerprint format changed (#35).
- The monitor detail view now exposes persistence baseline version and item counts, making collection state easier to verify (#35).

### ⚙️ Compatibility & Testing
- Persistence collection supports GNU/BusyBox `stat -c`, BSD `stat -f`, `ls -nd` permission fallback, `sha256sum`, and `shasum -a 256` across diverse Linux and Unix-like hosts (#35).
- Unreadable files and unavailable metadata use documented fallback fingerprints, reducing false drift from file readability or directory timestamp changes (#35).
- Added regression coverage for Linux and Alpine layouts, unreadable files, directory metadata noise, snap mount exclusions, silent baseline migration, item-level diffs, and genuine tampering detection (#35).

---

### Included Changes / 包含的变更

- #35 fix(monitor): eliminate security_file_drift persistence_hash false positives (@icaruszezen)

**Full Changelog**: https://github.com/icaruszezen/ServerNeedSafe/compare/v2.10.0...v2.10.1

## v2.10.0 (2026-11-28)

## 中文更新说明

> 本版本扩展了 QQ 机器人全平台告警通知能力，并为事件型监控告警提供更精准的人工处置与来源 IP 基线管理。

### ✨ 新功能与核心增强
- 新增 QQ 开放平台 API v2 WebSocket 网关与通知中心：支持生产、沙箱和自定义代理端点，提供配置、连接诊断、目标管理、连通性测试及运行状态监控。 (#33)
- QQ 通知支持单聊、QQ群和频道子频道三类目标，可配置纯文本或 Markdown；Markdown 失败时自动降级为纯文本，并支持主动推送与近期被动回复窗口复用。 (#33)
- 新增状态监控告警、AI 巡检异常、外部 MCP 待审批变更和高危漏洞情报等事件推送，并可分别启停。 (#33)
- 自动发现 QQ 单聊、群聊和频道目标，支持生成 10 分钟一次有效的 6 位绑定验证码；在已绑定目标中开放只读 `/status`、`/alerts`、`/help` 和 `/id` 指令，陌生会话不会泄露主机状态。 (#33)
- 为事件型告警新增人工关闭机制：`ssh_new_login_ip`、`unexpected_reboot`、`oom_kill` 和 `kernel_error` 默认不再因快照窗口滑出而自动恢复，也不会发送虚假恢复通知。 (#32)
- 调整 SSH 新来源 IP 告警去重为“主机 + 来源 IP”独立建单，保留旧去重键兼容，并允许每个 IP 独立告警、处置和推送。 (#32)
- 新增单条 SSH 来源 IP 信任基线接口与「信任该 IP」快捷操作，不影响 FIM 文件基线或持久化基线，窗口过期后仍可准确写入已知登录 IP。 (#32)
- 单机监控详情页新增已知可信 SSH 登录 IP 列表，支持逐条移除、添加信任和实时查看基线状态。 (#32)

### 🔒 安全与权限加固
- QQ App Secret、生产/沙箱配置、网关参数、推送目标与通知策略采用加密存储；Web API 不返回明文密钥，并保留审计日志。 (#33)
- 完善 QQ AccessToken 缓冲与刷新：过期前 90 秒预刷新、HTTP 401 或 Token 错误码自动失效重试，并支持令牌与业务接口分离配置。 (#33)
- WebSocket 网关覆盖心跳 RTT、连续失联、断线续传、会话重试和官方关闭码分类；权限不足、封禁或下架等情况会暂停重连并提供诊断状态。 (#33)
- 入站事件支持消息与事件去重、单次绑定验证码、目标绑定授权及只读指令边界；未绑定陌生会话无法查询告警或主机状态。 (#33)
- 标记事件告警已解决时记录处置指纹，窗口内相同旧日志或会话不会重复触发；未信任 IP 再次登录或新增内核错误仍会立即重新告警。 (#32)
- 在线 SSH 会话检测同时检查近期登录记录与 `ActiveUsers`，并通过严格 IP 解析过滤 `:0`、`tmux` 等非远程来源。 (#32)

### 🐛 问题修复与稳定性提升
- 修复瞬时事件告警因采集快照滑出窗口而自动恢复的问题；规则关闭、主机静音或人工处置后才关闭告警，人工关闭不会向 Webhook 发送误恢复通知。 (#32)
- 增强 Linux/macOS 日志采集与解析，保留完整 SSH 登录时分秒、`sshd[PID]` 会话标识和多格式 `WHO` 解析，并保存最近 20 条独立登录事件。 (#32)
- 告警中心在需人工关闭事件的卡片上展示明确标签，并支持直接进行单 IP 信任处置。 (#32)
- 联动主机健康快照：`firing` 状态持续影响健康灯和健康分，确认知晓或解决/信任后立即重算健康状态，实时指标恢复正常即可重新转绿。 (#32)
- QQ 网关补充重连退避、配置指纹失效、手动重连、事件和推送诊断历史、被动回复配额及主动推送失败兜底等运行可靠性处理。 (#33)

### ⚙️ 工程构建与运维体验
- QQ 通知界面新增 Intent 位图、分片参数、沙箱模式、通知类别、绑定目标、目标发现、推送历史及最近事件等可视化配置与诊断面板，并适配移动端。 (#33)
- 新增 QQ Bot 客户端、网关状态机、协议解析、目标绑定、只读指令、推送降级和多场景通知的后端测试，以及前端 Intent 工具测试和告警中心集成测试。 (#33)
- 补充告警生命周期、指纹防重、脚本解析、SSH IP 基线及相关 API 集成测试，并覆盖告警中心与监控详情页交互。 (#32)
- 增加前后端构建与运行时诊断覆盖，确保通知、告警处置、IP 基线、断线恢复和页面交互在全平台部署下保持一致。 (#32, #33)

---

## English Release Notes

> This release expands QQ Bot notifications across operational events and improves manual alert handling with per-IP SSH trust controls.

### ✨ New Features & Highlights
- Adds a QQ Open Platform API v2 WebSocket gateway and notification console with production and sandbox endpoints, custom proxy support, connectivity probes, target management, diagnostics, and live runtime status. (#33)
- Supports QQ direct messages, group chats, and guild sub-channels, plus plain-text or Markdown delivery. Markdown failures automatically fall back to plain text, with proactive and passive-reply delivery modes. (#33)
- Dispatches notifications for monitor alerts, AI patrol anomalies, external MCP approval requests, and vulnerability advisories, with independent subscription switches for each category. (#33)
- Automatically discovers C2C, group, and channel targets and generates 10-minute, single-use 6-character bind codes. Bound targets can use read-only `/status`, `/alerts`, `/help`, and `/id` commands without exposing host data to strangers. (#33)
- Adds manual resolution for event alerts: `ssh_new_login_ip`, `unexpected_reboot`, `oom_kill`, and `kernel_error` no longer resolve simply because their data snapshot leaves the collection window. (#32)
- Keys SSH new-login-IP alerts independently by “server + source IP,” preserving legacy key compatibility while allowing separate incidents, responses, and notifications for each IP. (#32)
- Adds a per-IP SSH baseline API and “Trust this IP” action that affects only the SSH login-IP baseline, not FIM files or the persisted file baseline. (#32)
- Adds a trusted SSH login-IP list to host monitoring with one-click removal and trust controls for individual addresses. (#32)

### 🔒 Security & Hardening
- Encrypts QQ App Secrets, endpoint settings, gateway parameters, targets, and notification policies; Web API responses redact credentials and retain auditable configuration actions. (#33)
- Implements AccessToken caching and pre-refresh 90 seconds before expiry, plus HTTP 401 and token-error invalidation/retry behavior, with separate API and token base URL overrides. (#33)
- Covers heartbeat RTT, missed-heartbeat detection, reconnect/resume behavior, session state, and official WebSocket close codes. Insufficient permissions, bans, and bot removal are surfaced and stop automatic retries safely. (#33)
- Deduplicates inbound events and message IDs, validates bind codes, authorizes targets, and restricts bot commands to bound targets. Unbound users cannot query alerts or host state. (#33)
- Records handled-event fingerprints when alerts are acknowledged or resolved, preventing repeated notifications for the same old log or session within the window. A new login from an untrusted IP or another kernel error still raises immediately. (#32)
- Checks both recent SSH login logs and active user sessions, using strict address parsing to exclude pseudo-sources such as `:0` and `tmux`. (#32)

### 🐛 Bug Fixes & Reliability
- Fixes event alerts that previously resolved because collected events aged out of a 15-minute snapshot. Alerts now resolve only on rule disablement, host mute, or manual disposition. (#32)
- Enhances Linux/macOS collection for complete HH:MM:SS timestamps, `sshd[PID]` session identifiers, multiple `WHO` formats, and the latest 20 distinct login events. (#32)
- Labels alerts that require manual closure in the alert center and provides direct per-IP trust actions from each alert. (#32)
- Immediately recalculates host health after acknowledgement or resolution; once live metrics are healthy again, the host snapshot returns to green. (#32)
- Hardens QQ gateway lifecycle handling with exponential reconnect backoff, configuration-fingerprint invalidation, manual reconnects, passive-reply quotas, delivery fallbacks, and retained event/push diagnostics. (#33)

### ⚙️ Build, CI/CD & Developer Experience
- Adds a responsive QQ notification configuration and diagnostics panel for Intent masks, sharding, sandbox mode, notification categories, binding, target discovery, push history, and recent events. (#33)
- Adds backend coverage for QQ token handling, gateway state, protocol parsing, target discovery, command binding, delivery fallback, and multi-channel notifications, along with frontend Intent and integration tests. (#33)
- Adds alert lifecycle, fingerprint deduplication, SSH script parsing, IP baseline, and API integration coverage, including alert-center and host-monitor interactions. (#32)
- Expands build and runtime diagnostics so alert disposition, SSH IP trust, gateway recovery, and notification delivery behave consistently across Docker and desktop deployments. (#32, #33)

---

### Included Changes / 包含的变更

- #32 feat(monitor): 事件型告警需人工确认关闭与 SSH 新来源 IP 精细化处置 (@icaruszezen)
- #33 feat(notifications): 事件通知接入 QQ 开放平台 API v2 WebSocket 网关 (@icaruszezen)

**Full Changelog**: https://github.com/icaruszezen/ServerNeedSafe/compare/v2.9.0...v2.10.0

## v2.9.0 (2026-11-27)

## 中文更新说明

> 新增官方漏洞监测与独立执行审批中心，并进一步打通告警、外部 AI 和服务器分组的日常运维体验。

### ✨ 新功能与核心增强
- 新增「漏洞监测」一级功能模块，支持滚动快讯、动态情报流、CVSS 等级与 CISA KEV 标识、官方修复版本、星标、已读、忽略及多维筛选，并提供详情侧滑抽屉与按需 AI 中文解读入口 (#30)。
- 集成 6 大领域、35 款主流应用目录与快捷场景预设；默认监看 Linux Kernel、OpenSSH、OpenSSL 和 Nginx，并支持 GitHub 仓库、OSV 包或自定义应用订阅 (#30)。
- 新增多源官方漏洞聚合引擎，整合 OSV.dev、GitHub Security Advisories、厂商安全公告和 CISA KEV；支持 CVE/GHSA 去重、代理、GitHub Token、AI 解读缓存以及可选高严重性或在野利用告警推送 (#30)。
- 新增侧边栏「执行审批」中心，统一展示 MCP 与内置 AI 的待审批、执行中、历史审批和异常记录，提供按步确认、安全熔断、一键批准/拒绝/中止、Unified Diff、实时进度及关联巡检跳转 (#28)。
- 执行审批中心支持按状态、来源、主机和关键词筛选，并可定位原排障会话或打开对应主机的终端 Copilot 面板；记录保持只读审计留痕 (#28)。
- 告警卡片在「AI 深度诊断」旁新增「复制 MCP 文案」按钮，可一键复制包含主机现场、告警指标、只读排查命令、修复参考和 MCP 工具链的结构化外部 AI 排障提示 (#31)。
- MCP 告警提示词由后端根据告警详情和实时快照生成，并兼容前端兜底构建；针对离线、主机密钥变更、告警恢复及 macOS/Darwin 主机提供差异化安全引导 (#31)。

### 🔒 安全与权限加固
- 新增统一 `GET /api/ai/approvals` 审批聚合接口及轻量摘要轮询，工作区启动数据拆分巡检未读数与待审批数；AI 运维徽标不再混入审批计数 (#28)。
- 控制台登录后每 12 秒轻量轮询审批摘要，页面隐藏时暂停、恢复前台时立即同步，并在出现新审批时更新徽标与 Toast 提醒 (#28)。
- 将漏洞监测设置和可选代理、GitHub Token 纳入加密存储，情报运行数据独立防抖落盘至 `vuln_runtime.json`，并接入备份、跨端同步快照及磁盘占用统计 (#30)。
- 为漏洞监测提供鉴权 API、级别与来源筛选、只读审计相关状态管理，并支持通过风险场景预设和自定义订阅控制监看范围 (#30)。
- 外部 AI MCP 配置页收起审批队列和轮询，仅保留轻量「前往执行审批」入口，飞书、钉钉、企微 Webhook、变更计划提示及巡检引导已同步指向新审批中心 (#28)。

### 🐛 问题修复与稳定性提升
- 替换服务器分组原生 `<datalist>`，新增可搜索、自定义定位的分组选择组件；展开时即使已有预填值也会完整展示候选分组，支持模糊筛选、键盘导航、IME 保护和一键清空 (#27)。
- 修复分组数据同步问题，合并服务器列表和分组配置中的去重分组并统计主机数；保存与新建分组前统一清理首尾空格 (#27)。
- 下拉菜单通过 `createPortal` 渲染并动态计算视口位置，窄屏自动约束宽度、空间不足时向上翻转、锚点移出视口时收起，同时适配弹窗裁剪、鼠标、触摸、浅色和暗黑主题 (#27)。

### ⚙️ 工程构建与运维体验
- 前端补充移动端分组下拉切换、独立审批中心、漏洞中心及告警 MCP 文案按钮的响应式与端到端测试覆盖 (#27, #28, #30, #31)。
- 新增漏洞源、CVSS、审批聚合、徽标解耦、鉴权和提示词等后端测试，前端单位测试与生产构建均已通过；相关 Go 包通过静态检查和竞态测试 (#28, #30, #31)。

---

## English Release Notes

> Adds an official vulnerability monitoring center and standalone execution approvals, while improving alert handling, external AI workflows, and server-group management.

### ✨ New Features & Highlights
- Adds a new “Vulnerability Monitoring” workspace for live security bulletins, an evolving intelligence feed, CVSS severity and CISA KEV indicators, official fixed versions, starring, read/ignored states, and advanced filtering (#30).
- Includes six categories and 35 mainstream applications, plus preset scenarios and custom subscriptions for GitHub repositories or OSV packages; Linux Kernel, OpenSSH, OpenSSL, and Nginx are monitored by default (#30).
- Introduces a multi-source intelligence engine aggregating OSV.dev, GitHub Security Advisories, vendor feeds, and CISA KEV, with CVE/GHSA deduplication, proxy support, GitHub token authentication, cached AI analysis, and optional push notifications for severe or actively exploited advisories (#30).
- Adds a dedicated “Execution Approvals” sidebar entry that consolidates MCP and built-in AI pending, running, completed, rejected, and failed approval records into one auditable center (#28).
- The approval center supports step-by-step confirmation, fail-safe locking, approve/reject/abort actions, Unified Diff previews, 1.5-second execution updates, inspection links, status/source/host/keyword filters, and direct navigation back to source sessions or terminal Copilot panels (#28).
- Alert cards now provide a “Copy MCP Prompt” action beside “AI Deep Diagnosis,” generating a structured external-AI troubleshooting prompt with host context, metrics, thresholds, read-only commands, remediation guidance, Runbook matches, and MCP tool steps (#31).
- MCP prompt generation is handled by the backend with a frontend fallback, and includes tailored safety guidance for offline hosts, host-key changes, resolved alerts, and macOS/Darwin systems (#31).

### 🔒 Security & Hardening
- Adds unified `GET /api/ai/approvals` aggregation and lightweight summary polling, while separating patrol unread counts from pending approvals in workspace bootstrap data (#28).
- Keeps approval status synchronized through a 12-second global poll that pauses while the page is hidden and resumes immediately when the foreground becomes active, with badge updates and Toast notifications for new requests (#28).
- Encrypts vulnerability settings, optional HTTP/SOCKS5 proxy configuration, and GitHub tokens in `secrets.enc`, while storing high-frequency intelligence independently in `vuln_runtime.json` and including it in backup, sync, and disk-usage views (#30).
- Protects vulnerability APIs with authentication and provides severity, source, application, KEV, patch, and read-state controls for managing monitored risk (#30).
- Removes the approval queue and polling from the external AI MCP configuration page, replacing it with a lightweight link to Execution Approvals; Feishu, DingTalk, WeCom webhooks and AI guidance now direct users to the new center (#28).

### 🐛 Bug Fixes & Reliability
- Replaces the browser-native `<datalist>` used for server groups with a searchable, custom-positioned selector that always exposes all existing groups even when a default value is prefilled (#27).
- Fixes group data synchronization by merging and deduplicating groups from server records and group configuration, with host counts and consistent trimming before save or creation (#27).
- Adds fuzzy filtering, IME composition protection, keyboard navigation, clear actions, mouse and touch support, and accurate mobile positioning for the new server-group selector (#27).
- Renders the dropdown through `createPortal`, constrains it to narrow viewports, flips it upward when needed, and closes it when its anchor leaves the viewport to prevent modal overflow and clipping issues (#27).

### ⚙️ Build, CI/CD & Developer Experience
- Expands responsive and E2E coverage for server-group switching, the approvals center, vulnerability monitoring, and alert MCP prompt actions (#27, #28, #30, #31).
- Adds backend coverage for intelligence sources, CVSS, approval aggregation, badge decoupling, authentication, and prompt generation; frontend unit tests and production builds pass, and Go vet/race tests complete successfully (#28, #30, #31).

---

### Included Changes / 包含的变更

- #27 fix(servers): 修复新建/编辑服务器时所属分组下拉框交互问题 (@icaruszezen)
- #28 feat(approvals): 将 MCP 执行审批独立为侧边栏「执行审批」中心 (@icaruszezen)
- #30 feat(vuln): 新增 7×24 主流应用官方漏洞监测中心与自选监看应用管理 (@icaruszezen)
- #31 feat(alerts): 告警卡片新增一键复制外部 MCP AI 诊断文案按钮 (@icaruszezen)

**Full Changelog**: https://github.com/icaruszezen/ServerNeedSafe/compare/v2.8.0...v2.9.0

## v2.8.0 (2026-11-27)

## 中文更新说明

> 本版本全面升级 AI 运维与多模型接入能力，新增批量审批执行、敏感信息一键屏蔽和最新模型参数适配，同时强化安全、可观测性与交互稳定性。

### ✨ 新功能与核心增强
- 新增统一的 `propose_change_plan` MCP 工具，可在一个有序计划中混合编排 SSH 命令与 SFTP 写入，最多支持 20 步，并为每一步设置独立主机、超时和遇错继续策略。外部大模型可通过 `wait_for_approval` 等待终态并立即获取完整进度与步骤结果。 (#23)
- 外部变更审批升级为完整批量工作流：界面按序展示全部步骤，支持局部勾选跳过、默认全选、安全拦截红框提示、实时执行回显和一键中止；批准后立即进入后台异步顺序执行，遇错时可停止后续步骤或按计划继续。 (#23)
- 支持前后步骤修改同一文件时自动生成链式 Unified Diff，并在计划合并为一条 Webhook 通知和一条自动变更记忆。守护进程重启时会恢复遗留运行任务的终态状态，同时兼容读取历史单步审批记录。 (#23)
- 新增「一键屏蔽关键信息」开关，默认关闭，可在展示层统一屏蔽 IP、域名、端口、服务器路径、凭据、密钥、邮件、手机号及常见敏感运维词汇，而不修改底层加密资产。 (#25)
- 屏蔽功能已覆盖全局 AGENTS.md、长期记忆、主机画像 2.0 和 Runbook 技能库，并与当前服务器清单、主机画像部署路径和自定义 SSH 参数联动；开启后会阻止编辑与保存以防止 `***` 被误写入存储。 (#25)
- AGENTS.md 屏蔽后可导出为 `AGENTS.masked.md`，Markdown 加粗、代码块与格式化渲染通过哨兵机制保持完整，恢复显示只会恢复原始明文且不会修改数据。 (#25)
- 大模型接入全面支持 OpenAI Chat Completions、OpenAI Responses、Anthropic Messages 和 Google Gemini 原生协议，并兼容第三方中转的智能补全、完整地址直连及 Bearer、`x-api-key`、`x-goog-api-key`、URL Query、免密等认证方式。 (#26)
- 排障对话、终端副驾驶、流式连通测试、后台巡检和上下文压缩均强制使用 SSE 流式请求，流式传输升级为建连、响应头和空闲超时；首字延迟与真实 Token Usage 可直接用于连通性诊断。 (#26)
- 新增最新模型目录快照，并支持从 `models.dev/api.json` 联网同步、在 OpenRouter 中回退，以及从当前接口的 `/models` 拉取可用模型；选定模型可自动回填上下文窗口、最大输入与最大输出参数。 (#26)
- 完全开放上下文窗口、输入输出 Token、温度、Top P 和推理强度等自定义配置，支持留空或设为 `0` 使用模型默认值，并可通过加密 `custom_headers` 与无字段白名单限制的 `extra_body_json` 深度合并任意参数。 (#26)

### 🔒 安全与权限加固
- MCP Token 越权主机、参数错误等请求继续在网关层直接拒绝；命中危险命令或敏感写入路径的步骤会以 `blocked` 状态安全入队、审计并禁止执行。 (#23)
- 批量计划支持审批时逐步跳过、实时取消及严格按原始顺序执行，并对续错策略和后台中止行为进行边界保护。 (#23)
- 敏感信息屏蔽引擎覆盖网络端点、SSH 配置、数据库连接串、PEM/SSH 密钥、JWT、Bearer、云厂商凭据、环境变量、身份证和手机号等高风险信息，同时保留时间、版本号、百分比等非敏感运维信息。 (#25)
- 模型配置继续采用加密存储和零知识防泄漏规则：敏感请求头自动脱敏，克隆端点可复用同端点加密 API Key；更换地址或协议时必须重新填写敏感头，防止凭据被带入错误接口。 (#26)
- 模型参数适配覆盖 GPT-5/6、Claude 4.6/5.5 Adaptive Thinking、Gemini 3/4、DeepSeek V4 和 Qwen4 等推理模型，包括模型族温度冲突规避、`reasoning` 与工具调用签名透传及最新 `thinkingLevel` / `thinkingBudget` 参数。 (#26)

### 🐛 问题修复与稳定性提升
- 修复外部 AI MCP 逐条审批无法表达多步运维序列、缺少执行进度、无法中途停止及旧任务状态恢复不完整的问题。 (#23)
- 修正批量审批列表对完整 Diff 和敏感正文的脱敏与精简展示，避免新内容或预览中意外暴露敏感信息。 (#23)
- 修复多类屏蔽规则中的误伤和泄漏边界，并用哨兵机制确保脱敏后的 Markdown、代码块和粗体渲染不会被破坏。 (#25)
- 修正模型连通性测试不再强制截断为 `max_tokens=64`，避免短输出掩盖真实接入问题，并正确拒绝非 SSE 反代响应及处理流式空闲超时。 (#26)
- 补强多轮工具调用中的思考签名、`reasoning_content`、Anthropic `redacted_thinking` 和 Responses API `reasoning` 项透传，避免多轮推理和工具执行后续轮次丢失上下文。 (#26)

### ⚙️ 工程构建与运维体验
- 新增敏感屏蔽引引擎的 11 组规则与边界测试、Markdown 记忆中心渲染测试，并将前端单元测试接入构建发布工作流。 (#25)
- AI 运维界面新增可折叠的实时思考过程卡片、流式首字延迟和用量结果展示，便于区分连接问题、推理延迟与实际模型输出。 (#26)
- 配置界面支持一键同步公开模型目录、一键拉取接口模型列表、复制同端点为新模型，以及在编辑或克隆时复用加密密钥并进行安全校验。 (#26)

---

## English Release Notes

> This release substantially upgrades AI operations and multi-provider integration with ordered batch approvals, one-click sensitive-data masking, and modern model parameter support, while improving security and runtime reliability.

### ✨ New Features & Highlights
- Added the unified `propose_change_plan` MCP tool, allowing one ordered plan to mix SSH commands and SFTP writes in up to 20 steps, with per-step host, timeout, and `continue_on_error` settings. External models can use `wait_for_approval` to wait for the terminal state and receive complete step progress and results. (#23)
- Upgraded external-change approvals into a full batch workflow: the console now displays every step in order, supports individual skips before approval, highlights blocked steps, streams live execution output, and provides one-click cancellation. Approved plans run asynchronously in the AI-defined sequence, stopping on errors or continuing only where configured. (#23)
- Added chained Unified Diffs when consecutive steps modify the same file on the same host, plus one aggregated Webhook notification and one consolidated automatic change-memory entry per plan. Restarting the daemon restores interrupted legacy tasks to terminal states and remains compatible with historical single-step approvals. (#23)
- Added a default-off “Mask Sensitive Information” switch that replaces IPs, domains, ports, server paths, credentials, keys, email addresses, phone numbers, and common sensitive operations terms in the display layer without changing encrypted stored data. (#25)
- Applied masking across global AGENTS.md, the long-term memory library, Host Memory 2.0, and the Runbook library, with dynamic awareness of server inventory, deployment paths, custom SSH ports, and host usernames. Editing and saving are blocked while masking is enabled to prevent placeholders from being written back to storage. (#25)
- Masked AGENTS.md content can be exported as `AGENTS.masked.md`. Sentinel handling preserves bold text, code blocks, and Markdown formatting, while restoring the view reveals the original plaintext without any data modification. (#25)
- Expanded native AI provider support to OpenAI Chat Completions, OpenAI Responses, Anthropic Messages, and Google Gemini, including third-party relay compatibility for smart URL completion, direct full-URL connections, and multiple authentication modes such as Bearer, `x-api-key`, `x-goog-api-key`, URL query keys, and no-auth. (#26)
- Made SSE streaming mandatory across troubleshooting chat, Terminal Copilot, connectivity tests, patrol analysis, and context compaction. The transport now separates connection, response-header, and idle timeouts, reports first-token latency, and exposes real usage statistics. (#26)
- Added an offline model-catalog snapshot plus online synchronization from `models.dev/api.json`, with OpenRouter fallback and provider `/models` discovery for OpenAI, Anthropic, and Gemini. Selecting a model automatically fills context-window, input, and output defaults. (#26)
- Removed frontend and backend numeric limits for context-window, input/output token, temperature, top-p, and reasoning-effort settings. Zero or blank values can defer to model defaults, while encrypted custom headers and RFC 7396 deep-merging `extra_body_json` allow unrestricted compatible parameters. (#26)

### 🔒 Security & Hardening
- Keeps MCP authorization and parameter validation at the gateway boundary; steps that trigger blocked commands or sensitive write-path rules are queued as `blocked`, audited, red-highlighted, and prohibited from execution. (#23)
- Added approval-time step skipping, cancellation, strict original-order execution, and guarded handling for error continuation and interrupted background tasks. (#23)
- Masked sensitive network endpoints, SSH configuration, database connection strings, PEM and SSH keys, JWT/Bearer credentials, cloud tokens, environment assignments, identities, and phone numbers while preserving timestamps, versions, and percentages. (#25)
- Retained zero-knowledge and encrypted credential protections for provider configuration: sensitive headers are masked, same-endpoint cloning reuses the encrypted API key, and changing a base URL or protocol requires re-entering sensitive custom headers. (#26)
- Added model-family adaptations for GPT-5/6, Claude 4.6/5.5 Adaptive Thinking, Gemini 3/4, DeepSeek V4, and Qwen4, covering reasoning parameter conflicts, thought signatures, and the latest `thinkingLevel` / `thinkingBudget` formats. (#26)

### 🐛 Bug Fixes & Reliability
- Fixed the inability of external MCP workflows to represent ordered multi-step operations, track progress, stop mid-run, or recover legacy-running approvals reliably. (#23)
- Improved batch approval previews and lists so full Diff content and sensitive proposal text are safely summarized or masked. (#23)
- Hardened masking boundaries against false positives and accidental leaks, while ensuring placeholders do not break Markdown, code, or bold formatting. (#25)
- Removed the forced `max_tokens=64` truncation from connectivity tests, preventing misleading connection checks, and now rejects non-SSE proxy responses and reports streaming idle timeouts explicitly. (#26)
- Strengthened multi-turn reasoning and tool-call state transfer for `reasoning_content`, Anthropic `redacted_thinking`, interleaved signatures, and Responses API `reasoning` items. (#26)

### ⚙️ Build, CI/CD & Developer Experience
- Added 11 rule and boundary tests for the masking engine plus Markdown memory-center rendering tests, with frontend test coverage integrated into the build workflow. (#25)
- Added collapsible live reasoning cards, first-token latency, and usage reporting to AI conversation and Terminal Copilot interfaces. (#26)
- Improved provider configuration with one-click catalog synchronization, `/models` discovery, same-endpoint cloning, automatic model-default backfill, and encrypted API-key reuse safeguards. (#26)

---

### Included Changes / 包含的变更

- #23 feat(mcp): 外部 AI 变更审批升级为有序批量执行计划与一键按序批准 (@icaruszezen)
- #25 feat(ai-memory): Agent 与记忆中心新增一键屏蔽关键信息功能 (@icaruszezen)
- #26 feat(aiops): 优化大模型 API 接入（四协议纯流式、最新模型参数适配、模型目录拉取与无限制自定义配置） (@icaruszezen)

**Full Changelog**: https://github.com/icaruszezen/ServerNeedSafe/compare/v2.7.1...v2.8.0

## v2.7.1 (2026-11-27)

## 中文更新说明

> 统一复制操作并增加兼容降级方案，让 HTTP 局域网访问及受限浏览器环境中的常用复制功能更加可靠。

### 🐛 问题修复与稳定性提升
- 新增统一的剪贴板复制工具：安全上下文优先使用浏览器剪贴板 API；在 HTTP 等非安全上下文或原生写入失败时，自动尝试兼容性降级方案，避免复制操作直接报错。（#21）
- 将该方案应用于 MCP 地址、令牌及客户端配置，告警处置命令、升级命令、AI 建议命令和 SSH 公钥复制；降级操作完成后会清理临时元素并恢复原选区与焦点。（#21）

---

## English Release Notes

> Unified clipboard handling with a compatibility fallback makes common copy actions more reliable over HTTP and in restricted browser environments.

### 🐛 Bug Fixes & Reliability
- Added a shared clipboard utility that prefers the browser Clipboard API in secure contexts and falls back to a compatibility method when accessed over HTTP or when native writes fail, preventing copy actions from failing outright. (#21)
- Applied the fallback to MCP endpoints, tokens and client configuration, alert remediation and upgrade commands, AI suggestions, and SSH public keys. Temporary elements are cleaned up, and the previous selection and focus are restored afterward. (#21)

---

### Included Changes / 包含的变更

- #21 fix(web): add clipboard copy fallback for HTTP/non-secure contexts (@icaruszezen)

**Full Changelog**: https://github.com/icaruszezen/ServerNeedSafe/compare/v2.7.0...v2.7.1

## v2.7.0 (2026-11-27)

## 中文更新说明

> 本版本显著降低动态端口与 VPN 网络中的告警误报，并提升告警中心可读性、兼容性与运维排障体验。

### ✨ 新功能与核心增强
- 告警中心新增卡片式三段布局、语义状态条、实测指标焦点卡、处置建议预览与结果汇总栏，并支持一键展开或收起全部修复建议，便于快速分辨告警级别和处置状态 (#18)。
- 端口漂移检测升级为策略版本 3，并可从既有 v2 配置平滑迁移；新增全局及单机级进程豁免、端口豁免、临时 UDP 端口豁免和端口区间规则，支持通配符及 `tcp:`、`udp:` 协议限定 (#19)。
- 新增按端口独立计数的防抖机制，可避免动态端口短时间频繁轮换触发重复告警；告警面板支持一键忽略动态端口进程或端口，并在策略、基线和忽略配置变更时同步更新活跃告警 (#19)。
- 补充全局端口漂移策略接口及告警中心忽略操作入口，使运维人员可以直接管理持续误报源，无需手工修改配置 (#19)。
- README 已全面更新并补充顶部徽章、目录、分层加密与 7×24 架构图、部署模式、环境变量、目录结构及构建测试说明，并提供 Docker、Windows 桌面端和 Linux 二进制部署指引 (#17)。

### 🔒 安全与权限加固
- 端口暴露分类补充 RFC 6598 `100.64.0.0/10` 和 Tailscale IPv6 ULA `fd7a:115c:a1e0::/48`，避免 CGNAT、Tailscale 等私有或覆盖网络地址被误标记为公网监听 (#19)。
- 内置常见动态端口进程与应用豁免，包括 RustDesk、ToDesk、Tailscale、P2P/远程桌面、代理软件及 macOS 动态端口进程，降低误报同时保留真实公网监听告警 (#19)。
- 深色与浅色主题共 44组前景/背景配色均已校验达到 WCAG AA（≥ 4.5:1），包括徽标、辅助文字和状态指示元素 (#18)。

### 🐛 问题修复与稳定性提升
- 修复 RustDesk、ToDesk、syslogd、replicatord 等应用在 UDP `>= 32768` 临时端口间频繁轮换时持续产生端口漂移误报的问题 (#19)。
- 修复 `tailscaled` PeerAPI 动态端口因私网/覆盖网络地址分类错误而触发的漂移告警，并覆盖部分代理与系统瞬态端口场景 (#19)。
- 修复 macOS 15/26 `netstat -anv` 解析偏移：不再将 `rhiwat`、`shiwat` 等窗口尺寸误当作 PID，并提升完整进程名解析准确性 (#19)。
- 修复端口漂移智能建议仅展示前 5 个基线端口、未展示实际漂移端口的问题；建议现在会提供与实际漂移证据相符的排障信息，并按 macOS/Linux 平台返回合适命令 (#19)。
- 修复采集脚本超时路径读取并发缓冲区导致的数据竞争，并限制 Linux 磁盘采集对 `virtiofs`、`9p`、FUSE 等宿主机挂载可能造成的阻塞风险 (#19)。
- 告警界面同步优化深浅主题视觉层级、移动端紧凑指标卡和窄屏堆叠布局；在 768px 及以下保持可用，在 420px 以下避免横向溢出，输入控件尺寸保持不低于 16px (#18)。
- 修复单机忽略进程、忽略端口、策略变更、基线提取及漂移计算各环节的状态同步，并为配置变更实时执行活跃告警和快照一致性处理 (#19)。

### ⚙️ 工程构建与文档体验
- 新增 9 张高清 Retina 运行截图，覆盖监控概览、告警中心、资产路由、终端与 SFTP、AI 智能运维、MCP 网关及安全存储界面，并支持浅色/深色主题适配 (#17)。
- 优化 `.dockerignore` 构建上下文，已忽略文档目录以避免截图资源放大 Docker 镜像构建体积 (#17)。
- 补充端口漂移及 macOS/Linux 采集相关回归测试、告警中心 API 测试和策略迁移测试，前端构建、Go 静态检查、发布脚本测试均已纳入验证范围 (#19)。

---

## English Release Notes

> This release substantially reduces false alarms for dynamic ports and VPN networks while improving alert readability, compatibility, and troubleshooting workflows.

### ✨ New Features & Highlights
- Redesigned Alert Center cards with a clear header, content, and footer structure, semantic status markers, prominent measured values, remediation previews, and result summaries (#18).
- Added one-click controls to expand or collapse all remediation suggestions and to ignore recurring processes or ports directly from the alert workflow (#19).
- Upgraded port-drift policy handling to policy version 3 with seamless migration from v2; global and per-server rules now support ignored processes, ignored ports, ephemeral UDP suppression, wildcard matching, protocol prefixes, and port ranges (#19).
- Added independent debounce counters per drifted port, preventing short-lived dynamic-port rotation from creating duplicate or repeatedly resetting alerts (#19).
- Added global port-drift policy APIs and per-server ignore controls, allowing operators to manage false-positive sources without manual configuration edits (#19).
- Reworked the README with a badge header, table of contents, Mermaid security and 7×24 storage architecture diagrams, deployment modes, environment variables, directory structure, and build/test instructions (#17).

### 🔒 Security & Hardening
- Extended bind exposure classification to recognize RFC 6598 `100.64.0.0/10` and Tailscale IPv6 ULA `fd7a:115c:a1e0::/48`, preventing CGNAT and VPN overlay addresses from being labeled as public IP exposure (#19).
- Added built-in ignore rules for common dynamic-port applications and processes, including RustDesk, ToDesk, Tailscale, P2P and remote-desktop tools, proxy software, and macOS transient services (#19).
- Verified 44 light/dark-theme foreground and background combinations against WCAG AA contrast requirements; every checked pairing meets or exceeds the 4.5:1 ratio (#18).

### 🐛 Bug Fixes & Reliability
- Reduced false port-drift alerts for RustDesk, ToDesk, syslogd, replicatord, and other applications that rapidly rotate UDP ports at or above `32768` (#19).
- Fixed false drift detection for `tailscaled` PeerAPI ports and comparable proxy or system transient ports caused by incorrect private-network exposure classification (#19).
- Fixed macOS 15/26 `netstat -anv` parsing offsets that could interpret window-size fields such as `rhiwat` or `shiwat` as PIDs, improving full process-name resolution (#19).
- Fixed port-drift remediation evidence to report the actual drifted ports instead of only the first five baseline ports, with platform-appropriate diagnostic commands for macOS and Linux (#19).
- Removed a data race in collection timeout paths by avoiding concurrent reads of stdout and stderr buffers, and reduced the risk of hangs on host `virtiofs`, `9p`, and FUSE mounts during disk collection (#19).
- Improved alert contrast and information hierarchy across light and dark themes, with compact metric cards on screens up to 768px and stacked layouts below 420px without horizontal overflow (#18).
- Fixed reconciliation of active alerts and snapshots when server ignore lists, global policies, baseline extraction, or drift calculations change (#19).

### ⚙️ Build, CI/CD & Developer Experience
- Added nine high-resolution Retina screenshots covering monitoring, alerts, assets and routing, terminal/SFTP, AI operations, MCP gateway, and vault security, with light/dark theme support (#17).
- Reduced Docker build-context size by excluding the `docs` directory through `.dockerignore` (#17).
- Expanded regression coverage for port drift, macOS and Linux collection paths, alert-center APIs, and policy migration; frontend builds, Go vet checks, and release-bot tests are included in the validation workflow (#19).

---

### Included Changes / 包含的变更

- #17 docs(readme): 根据最新代码更新 README、优化排版并附带高清运行截图 (@icaruszezen)
- #18 feat(alerts): optimize alert card readability, separation, and contrast (@icaruszezen)
- #19 feat(monitor): optimize port drift detection for dynamic-port apps and VPN overlays (@icaruszezen)

**Full Changelog**: https://github.com/icaruszezen/ServerNeedSafe/compare/v2.6.0...v2.7.0

## v2.6.0 (2026-11-27)

## 中文更新说明

> 本版本新增独立告警中心与智能处置能力，全链路加固 AI 智能运维，并建立自动化双语版本发布流水线。

### ✨ 新功能与核心增强
- 新增独立「告警信息」菜单页，将告警与事件记录从「状态监控」中拆分，并提供活跃告警、确认、处理状态、级别、分类、服务器和关键词等多维筛选，以及「时间流 / 按主机分组」双视图。 (#15)
- 支持在状态监控、集群态势、单机透视、主机资产等页面直接点击告警标志，自动跳转至「告警信息」并定位到对应服务器；工作区启动数据新增各服务器的活跃告警数。 (#15)
- 新增上下文感知智能修复建议引擎，覆盖全部 34 类内置监控告警规则，可结合操作系统、挂载分区、进程、systemd、Docker、端口、SSH 爆破、防火墙等实时主机快照给出根因、证据、排查步骤和处置建议。 (#15)
- 智能建议支持只读命令在终端执行、变更类命令填入终端待确认、复制命令以及端口和安全基线的采纳、复测操作；「AI 深度诊断」可一键携带告警上下文跳转至 AI 智能运维并预填排障提示词。 (#15)
- 新增告警批量确认、人工标记已解决并重置防抖计数、按服务器清理已恢复告警等后端接口与存储能力。 (#15)
- 新增合并 PR 后自动生成双语版本 PR 和一键发布工作流：连续合并的 PR 可增量并入未合并的版本 PR，并自动重新评估 SemVer 和版本说明。 (#14)
- 发布时支持自动打 annotated Tag、创建包含中英文说明的 Draft GitHub Release、调度全平台构建，并清理临时分支和更新发布状态标签。 (#14)
- 新增零依赖 Node.js 发布核心、AI 多引擎适配与发布机器人，支持 Merge、Squash、Rebase 等合并方式，并保留维护者对 PR 描述或 `CHANGELOG.md` 的手动编辑。 (#14)

### 🐛 问题修复与稳定性提升
- 修复新建 AI 运维会话首条消息流式回复不可见、切换会话或主机时流未停止，以及流式 Markdown 和乐观用户消息气泡不完整的问题，并补充停止生成按钮。 (#13)
- 修复移动端网格、缺失的审批操作 Flex 布局、窄屏横向溢出、巡检未读徽章漏计、MCP 状态芯片展示和终端 Copilot 深链跳转等界面问题。 (#13)
- 修复数字输入删除或连续输入时跳变、弹窗 Escape 与键盘访问、IME 组合态误发送，以及已有主机画像切换下拉时误覆盖其他主机的问题。 (#13)
- 修复 AI 运维流式协议和模型兼容性：规范化 SSE 换行与尾部缓冲、解析 OpenAI / Anthropic 内联错误事件、合并连续同角色 Anthropic 消息，并避免跨轮次 ToolCall ID 冲突。 (#13)
- 修复外部 AI MCP 网关、巡检调度、主机长期记忆、Webhook、审批及后台任务的并发、状态同步和边界行为，并在达到最大 ReAct 迭代次数时返回明确总结。 (#13)
- 修复 MCP 令牌创建、启停、删除后的状态同步与错误提示，并补强 AI 运维中心、终端 Copilot 与相关弹窗的交互一致性。 (#13)

### 🔒 安全与权限加固
- 智能修复建议对动态参数实施严格白名单校验和 Shell 转义，防止告警快照中的异常内容造成命令注入；同时区分只读排查与状态变更操作。 (#15)
- 加固外部 AI MCP、HITL 审批、巡检和后台任务的并发与安全边界，补充模型流式异常、无效状态和审批失效后的处理。 (#13)
- 发布自动化中隔离并限制 Copilot CLI 环境变量，优先使用 GitHub 原生 Copilot CLI，并限制 AI 返回结果通过护栏校验后才影响版本号和说明。 (#14)

### ⚙️ 工程构建与运维体验
- 发布流水线升级构建产物范围，支持 Windows 桌面版、Linux 服务端二进制、多架构 GHCR Docker 镜像，并可按标签或手动参数触发。 (#14)
- 发布脚本覆盖 SemVer 解析与防冲突递增、Conventional Commits 和 `bump:*` 标签识别、双语说明与 `CHANGELOG.md` 渲染，以及前端版本号同步更新。 (#14)
- 新增发布工作流及浏览器、API、并发和 Shell 注入防护回归测试，并将发布脚本测试纳入现有构建流水线。 (#13, #14, #15)

---

## English Release Notes

> This release introduces a standalone alert center and intelligent remediation tools, hardens the AI Ops workflow end to end, and adds automated bilingual release automation.

### ✨ New Features & Highlights
- Added a standalone “Alert Center” navigation page, separating alerts and event history from “Status Monitoring” and providing filtering by status, severity, category, server, and keywords, plus “Timeline / By Server” views. (#15)
- Added cross-page alert navigation: alert badges on monitoring cards, cluster and host views, and Server Manager cards now jump to the Alert Center and focus the relevant server. Workspace bootstrap data now includes active alert counts per server. (#15)
- Introduced a context-aware remediation engine covering all 34 built-in monitoring rules. It combines live host snapshots with alert context to generate root-cause analysis, evidence, troubleshooting steps, severity levels, and recovery guidance. (#15)
- Remediation cards support copying commands, running read-only checks in the terminal, safely filling mutating commands for manual confirmation, adopting baselines, and immediately retesting port or security drift. “AI Deep Diagnosis” opens AI Ops with the target host and a prefilled diagnostic prompt. (#15)
- Added bulk alert acknowledgment, manual resolution with debounce reset, and server-scoped cleanup of resolved alerts. (#15)
- Added PR-triggered automation that creates or updates a bilingual next-release PR and incrementally incorporates additional merged PRs while reevaluating the SemVer version and release notes. (#14)
- Added one-click release publication that creates an annotated Tag, a bilingual Draft GitHub Release, scheduled platform builds, and cleanups for temporary release branches and labels. (#14)
- Added a zero-dependency Node.js release core, AI adapter, and release bot with Merge, Squash, and Rebase support, structured fallback notes, and preservation of maintainer edits to the PR description or `CHANGELOG.md`. (#14)

### 🐛 Bug Fixes & Reliability
- Fixed first-message streaming responses in newly created AI Ops sessions, ensured streams stop on session or host changes, and restored complete streaming Markdown, optimistic user messages, and stop-generation controls. (#13)
- Fixed responsive grid layout, missing approval-action styles, narrow-screen overflow, patrol unread badges, MCP status-chip visibility, and deep links from Terminal Copilot to specific AI Ops tabs. (#13)
- Fixed numeric input jumps, missing Escape and keyboard handling, unintended IME Enter submission, and host-memory edits accidentally overwriting data for a different server after switching the dropdown selection. (#13)
- Hardened AI provider and SSE behavior: normalized CRLF and EOF buffering, surfaced inline OpenAI / Anthropic stream errors, merged consecutive Anthropic messages safely, and prevented ToolCall ID collisions across ReAct rounds. (#13)
- Improved concurrency, scheduling, state synchronization, and boundary handling across external MCP, patrols, host memory, Webhooks, approvals, and background tasks; exhausted ReAct iterations now produce an explicit summary. (#13)
- Fixed MCP token creation, enable/disable, deletion, status synchronization, and error feedback across the AI Ops and MCP interfaces. (#13)

### 🔒 Security & Hardening
- Added strict allowlisting and Shell escaping for dynamic remediation parameters to prevent command injection from host snapshot data, while separating read-only checks from mutating actions. (#15)
- Strengthened concurrency and security boundaries around external AI MCP, HITL approvals, patrol scheduling, and background execution, including safer handling of stream failures and stale approvals. (#13)
- Restricted the Copilot CLI environment in release automation, prioritized GitHub-native Copilot CLI, and validated AI-generated SemVer and release-note output before allowing it to affect the release. (#14)

### ⚙️ Build, CI/CD & Developer Experience
- Extended the release pipeline for Windows desktop builds, Linux server binaries, and multi-architecture GHCR Docker images, with support for tag-driven and manual workflow dispatch. (#14)
- Added SemVer parsing and conflict-safe increments, Conventional Commit and `bump:*` label detection, bilingual Markdown and `CHANGELOG.md` rendering, and frontend package-version synchronization. (#14)
- Added release automation, browser, API, concurrency, and Shell-injection regression tests, and integrated the release-bot test suite into the existing build pipeline. (#13, #14, #15)

---

### Included Changes / 包含的变更

- #13 fix(aiops): AI 智能运维全链路 Review 与修复（UI / 逻辑 / 并发与安全） (@icaruszezen)
- #14 feat(release): 新增 PR 合并后 AI 自动生成双语版本 PR 与一键发布工作流 (@icaruszezen)
- #15 feat(alerts): 独立「告警信息」菜单页、跨页服务器告警跳转与智能修复建议引擎 (@icaruszezen)

**Full Changelog**: https://github.com/icaruszezen/ServerNeedSafe/compare/v2.5.1...v2.6.0
