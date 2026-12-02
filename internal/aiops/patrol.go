package aiops

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/icaruszezen/ServerNeedSafe/internal/vault"
)

// PatrolStatusView reports live background scheduler state and external AI queue counts to the UI.
type PatrolStatusView struct {
	Running               bool                     `json:"running"`
	VaultReady            bool                     `json:"vault_ready"`
	AnalysisMode          vault.PatrolAnalysisMode `json:"analysis_mode"`
	LastRunAt             *time.Time               `json:"last_run_at,omitempty"`
	NextRunAt             *time.Time               `json:"next_run_at,omitempty"`
	UnreadAlerts          int                      `json:"unread_alerts"`
	PendingExternalCount  int                      `json:"pending_external_count"`
	PendingApprovalsCount int                      `json:"pending_approvals_count"`
}

const patrolReadOnlyShellScript = `
SNS_OS=$(uname -s 2>/dev/null || echo Linux)
if [ "$SNS_OS" = "Darwin" ]; then
  PATH="$PATH:/opt/homebrew/sbin:/opt/homebrew/bin:$HOME/.orbstack/bin:/Applications/Docker.app/Contents/Resources/bin"
  export PATH
  CORES=$(sysctl -n hw.ncpu 2>/dev/null || echo 1)
  LOAD1=$(sysctl -n vm.loadavg 2>/dev/null | awk '{gsub(/[{}]/, ""); print ($1 != "" ? $1 : "0")}')
  MEM_TOTAL_B=$(sysctl -n hw.memsize 2>/dev/null || echo 0)
  PAGE_SZ=$(sysctl -n hw.pagesize 2>/dev/null || pagesize 2>/dev/null || echo 4096)
  MEM_LINE=$(vm_stat 2>/dev/null | awk -v total_b="$MEM_TOTAL_B" -v pgsz="$PAGE_SZ" '
    BEGIN { if (pgsz+0 <= 0) pgsz = 4096; }
    /page size of [0-9]+ bytes/ { s=$0; sub(/.*page size of /, "", s); sub(/ bytes.*/, "", s); if (s+0 > 0) pgsz = s+0; }
    /^Pages active:/ { gsub(/[^0-9]/, "", $NF); p_active = $NF+0 }
    /^Pages wired down:/ { gsub(/[^0-9]/, "", $NF); p_wired = $NF+0 }
    /^Pages purgeable:/ { gsub(/[^0-9]/, "", $NF); p_purge = $NF+0 }
    /^Anonymous pages:/ { gsub(/[^0-9]/, "", $NF); p_anon = $NF+0; has_anon = 1 }
    /^Pages occupied by compressor:/ { gsub(/[^0-9]/, "", $NF); p_comp = $NF+0 }
    END {
      t = int((total_b+0) / 1024);
      if (t <= 0) { print "0"; exit }
      if (has_anon) { app = p_anon - p_purge; if (app < 0) app = 0; up = app + p_wired + p_comp; }
      else { up = p_active + p_wired + p_comp; }
      u = int(up * pgsz / 1024);
      if (u > t) u = t;
      printf "%.1f", u * 100.0 / t;
    }' || echo 0)
  DISK_LINE=$( (df -Pk / 2>/dev/null || df -Pk . 2>/dev/null) | awk 'NR==2 && NF>=5 {
    t=$2+0; u=$3+0; a=$4+0;
    if (t>0 && a>=0 && (t-a)>u) u = t-a;
    if (t>0) printf "%.1f", u * 100.0 / t; else print "0";
  }' || echo 0)
  printf "METRIC_CORES=%s\nMETRIC_LOAD1=%s\nMETRIC_MEM=%s\nMETRIC_DISK=%s\n" "${CORES:-1}" "${LOAD1:-0}" "${MEM_LINE:-0}" "${DISK_LINE:-0}"

  SSH_FAILS=0
  if command -v log >/dev/null 2>&1; then
    SSH_FAILS=$(log show --style syslog --last 1h --predicate '(processImagePath ENDSWITH "/sshd" OR processImagePath ENDSWITH "/sshd-session") AND (eventMessage CONTAINS "Failed password" OR eventMessage CONTAINS "Invalid user" OR eventMessage CONTAINS "authentication failure")' 2>/dev/null | grep -c . || true)
  fi
  printf "METRIC_SSH_FAILS=%s\n" "${SSH_FAILS:-0}"

  UID0=$(dscl . -list /Users UniqueID 2>/dev/null | awk '$2 == 0 {print $1}' | tr '\n' ',' | sed 's/,$//')
  if [ -z "$UID0" ] && [ -r /etc/passwd ]; then
    UID0=$(awk -F: '!/^#/ && $3 == "0" {print $1}' /etc/passwd 2>/dev/null | tr '\n' ',' | sed 's/,$//')
  fi
  printf "METRIC_UID0=%s\n" "$UID0"

  PORTS=$( (netstat -an -p tcp 2>/dev/null | awk '$1 ~ /^tcp/ && $6 == "LISTEN" {print $4}'; netstat -an -p udp 2>/dev/null | awk '$1 ~ /^udp/ && $5 == "*.*" {n=split($4, a, "."); p=a[n]; if (p ~ /^[0-9]+$/ && p+0 > 0 && p+0 < 32768) print $4}') | awk '{n=split($0, a, "."); p=a[n]; if (p ~ /^[0-9]+$/ && p+0 > 0) print p}' | sort -u | tr '\n' ',' | sed 's/,$//' )
  printf "METRIC_PORTS=%s\n" "$PORTS"

  FAILED_UNITS=$(launchctl list 2>/dev/null | awk '$1 == "-" && $2 ~ /^[1-9][0-9]*$/ && $3 ~ /^homebrew\.mxcl\./ {n=$3; sub(/^homebrew\.mxcl\./, "", n); print n}' | head -n 5 | tr '\n' ',' | sed 's/,$//')
  printf "METRIC_FAILED_UNITS=%s\n" "$FAILED_UNITS"
else
  CORES=$(nproc 2>/dev/null || grep -c '^processor' /proc/cpuinfo 2>/dev/null || echo 1)
  LOAD1=$(awk '{print $1}' /proc/loadavg 2>/dev/null || echo 0)
  MEM_LINE=$(awk '/^MemTotal:/ {t=$2} /^MemAvailable:/ {a=$2} END {if(t>0){printf "%.1f", (t-a)*100/t} else {print "0"}}' /proc/meminfo 2>/dev/null || echo 0)
  DISK_LINE=$( (df -Pk / 2>/dev/null || df -Pk . 2>/dev/null) | awk 'NR==2 && NF>=5 {gsub(/%/,"",$(NF-1)); print $(NF-1)}' || echo 0)
  printf "METRIC_CORES=%s\nMETRIC_LOAD1=%s\nMETRIC_MEM=%s\nMETRIC_DISK=%s\n" "$CORES" "$LOAD1" "$MEM_LINE" "$DISK_LINE"

  SSH_FAILS=0
  if command -v journalctl >/dev/null 2>&1; then
    SSH_FAILS=$(journalctl -u ssh -u sshd --since "1 hour ago" --no-pager 2>/dev/null | grep -Ec "Failed password|Invalid user|authentication failure" || true)
  elif [ -r /var/log/auth.log ]; then
    SSH_FAILS=$(tail -n 400 /var/log/auth.log 2>/dev/null | grep -Ec "Failed password|Invalid user" || true)
  elif [ -r /var/log/secure ]; then
    SSH_FAILS=$(tail -n 400 /var/log/secure 2>/dev/null | grep -Ec "Failed password|Invalid user" || true)
  fi
  printf "METRIC_SSH_FAILS=%s\n" "${SSH_FAILS:-0}"

  UID0=$(awk -F: '($3 == 0) {print $1}' /etc/passwd 2>/dev/null | tr '\n' ',' | sed 's/,$//')
  printf "METRIC_UID0=%s\n" "$UID0"

  PORTS=$( (if command -v ss >/dev/null 2>&1; then ss -tulnH 2>/dev/null | awk '{pr=tolower($1); n=split($5, a, ":"); p=a[n]; if (p ~ /^[0-9]+$/ && p+0 > 0) { if (pr ~ /^udp/ && p+0 >= 32768) next; print p }}'; else netstat -tuln 2>/dev/null | awk 'NR>2 {pr=tolower($1); n=split($4, a, ":"); p=a[n]; if (p ~ /^[0-9]+$/ && p+0 > 0) { if (pr ~ /^udp/ && p+0 >= 32768) next; print p }}'; fi) | sort -u | tr '\n' ',' | sed 's/,$//' )
  printf "METRIC_PORTS=%s\n" "$PORTS"

  FAILED_UNITS=""
  if command -v systemctl >/dev/null 2>&1; then
    FAILED_UNITS=$(systemctl --failed --no-legend --plain 2>/dev/null | awk '{print $1}' | head -n 5 | tr '\n' ',' | sed 's/,$//')
  fi
  printf "METRIC_FAILED_UNITS=%s\n" "$FAILED_UNITS"
fi
`

func (s *Service) patrolSchedulerLoop() {
	loopCtx, loopCancel := context.WithCancel(context.Background())
	defer loopCancel()
	go func() {
		<-s.stopCh
		loopCancel()
	}()

	ticker := time.NewTicker(20 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-s.stopCh:
			return
		case <-s.patrolWakeCh:
		case <-ticker.C:
		}

		if !s.store.IsReady() {
			continue
		}

		// Always check expired external-AI patrol fallback deadlines regardless of periodic schedule toggle
		s.ProcessExpiredExternalPatrolFallbacks(loopCtx)

		cfg, err := s.store.GetPatrolConfigSecret()
		if err != nil || !cfg.Enabled {
			s.mu.Lock()
			s.nextPatrolAt = nil
			s.mu.Unlock()
			continue
		}

		interval := time.Duration(cfg.IntervalMinutes) * time.Minute
		if interval < 5*time.Minute {
			interval = 5 * time.Minute
		}

		s.mu.Lock()
		if s.patrolRunning {
			s.mu.Unlock()
			continue
		}
		now := time.Now().UTC()
		if s.nextPatrolAt == nil {
			next := now.Add(interval)
			if s.lastPatrolAt != nil {
				candidate := s.lastPatrolAt.Add(interval)
				if candidate.After(now) {
					next = candidate
				} else {
					next = now
				}
			}
			s.nextPatrolAt = &next
		}
		due := !now.Before(*s.nextPatrolAt)
		s.mu.Unlock()

		if due {
			_, _ = s.RunPatrolNow(loopCtx, "scheduled", false)
		}
	}
}

// NotifyPatrolConfigUpdated wakes up the patrol loop to recalculate next execution schedule immediately.
func (s *Service) NotifyPatrolConfigUpdated() {
	s.mu.Lock()
	s.nextPatrolAt = nil
	s.mu.Unlock()
	select {
	case s.patrolWakeCh <- struct{}{}:
	default:
	}
}

// GetPatrolStatus returns current background patrol scheduler status (which stays active across Web logins/logouts).
func (s *Service) GetPatrolStatus() PatrolStatusView {
	vaultReady := s.store.IsReady()
	var unread int
	var pendingExt int
	var pendingAp int
	mode := vault.PatrolAnalysisBuiltin
	if vaultReady {
		_, unread, _ = s.store.ListPatrolRecords(1, false)
		pendingExt, pendingAp = s.store.CountExternalPending()
		if cfg, err := s.store.GetPatrolConfigSecret(); err == nil && cfg != nil {
			mode = vault.NormalizePatrolAnalysisMode(cfg.AnalysisMode)
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	st := PatrolStatusView{
		Running:               s.patrolRunning,
		VaultReady:            vaultReady,
		AnalysisMode:          mode,
		UnreadAlerts:          unread,
		PendingExternalCount:  pendingExt,
		PendingApprovalsCount: pendingAp,
	}
	if s.lastPatrolAt != nil {
		t := *s.lastPatrolAt
		st.LastRunAt = &t
	}
	if vaultReady && s.nextPatrolAt != nil {
		t := *s.nextPatrolAt
		st.NextRunAt = &t
	}
	return st
}

// RunPatrolNow executes a strictly read-only inspection across configured servers,
// invokes either the built-in LLM or queues for external MCP AI takeover according to PatrolConfig.AnalysisMode,
// and dispatches configured Webhooks.
func (s *Service) RunPatrolNow(ctx context.Context, trigger string, forceAI bool) (*vault.PatrolRecord, error) {
	return s.RunPatrolForServers(ctx, trigger, forceAI, nil, "")
}

// RunPatrolForServers executes a read-only inspection across either serverIDsOverride (if non-empty) or configured patrol servers.
// When trigger == "external_mcp", built-in LLM invocation is skipped and the record is immediately claimed by claimedBy so the
// external AI client can perform deeper SSH/SFTP forensics and call SubmitExternalPatrolReport.
func (s *Service) RunPatrolForServers(ctx context.Context, trigger string, forceAI bool, serverIDsOverride []string, claimedBy string) (*vault.PatrolRecord, error) {
	if !s.store.IsReady() {
		return nil, vault.ErrVaultLocked
	}
	cfg, err := s.store.GetPatrolConfigSecret()
	if err != nil {
		return nil, err
	}
	servers, err := s.store.ListServers()
	if err != nil {
		return nil, err
	}

	s.mu.Lock()
	if s.patrolRunning {
		s.mu.Unlock()
		return nil, fmt.Errorf("当前已有巡检任务正在运行中，请稍候")
	}
	s.patrolRunning = true
	s.mu.Unlock()

	defer func() {
		now := time.Now().UTC()
		latestCfg := cfg
		if fresh, cErr := s.store.GetPatrolConfigSecret(); cErr == nil && fresh != nil {
			latestCfg = fresh
		}
		s.mu.Lock()
		s.patrolRunning = false
		s.lastPatrolAt = &now
		if latestCfg != nil && latestCfg.Enabled {
			next := now.Add(time.Duration(max(5, latestCfg.IntervalMinutes)) * time.Minute)
			s.nextPatrolAt = &next
		} else {
			s.nextPatrolAt = nil
		}
		s.mu.Unlock()
	}()

	// Filter target servers
	filterIDs := cfg.ServerIDs
	if len(serverIDsOverride) > 0 {
		filterIDs = serverIDsOverride
	}
	targets := make([]vault.ServerView, 0, len(servers))
	for _, srv := range servers {
		if len(filterIDs) == 0 || slices.Contains(filterIDs, srv.ID) {
			targets = append(targets, srv)
		}
	}

	startedAt := time.Now().UTC()
	findings := make([]vault.PatrolFinding, len(targets))

	if len(targets) > 0 {
		targetIDs := make([]string, len(targets))
		for i, srv := range targets {
			targetIDs[i] = srv.ID
		}
		execResults := s.ssh.BatchExecute(targetIDs, patrolReadOnlyShellScript, 20*time.Second, "patrol-engine")

		var wg sync.WaitGroup
		for i, srv := range targets {
			wg.Add(1)
			go func(idx int, server vault.ServerView, er string, reachable bool, latencyMs int64, errMsg string) {
				defer wg.Done()
				findings[idx] = s.evaluateServerPatrol(server, cfg, er, reachable, latencyMs, errMsg)
			}(i, srv, execResults[i].Stdout, execResults[i].Error == "", execResults[i].DurationMs, execResults[i].Error)
		}
		wg.Wait()
	}

	healthyCnt, warnCnt, critCnt := 0, 0, 0
	overall := "healthy"
	for _, f := range findings {
		switch f.Severity {
		case "critical":
			critCnt++
		case "warning":
			warnCnt++
		default:
			healthyCnt++
		}
	}
	if critCnt > 0 {
		overall = "critical"
	} else if warnCnt > 0 {
		overall = "warning"
	}

	now := time.Now().UTC()
	rec := vault.PatrolRecord{
		ID:            uuid.NewString(),
		StartedAt:     startedAt,
		CompletedAt:   now,
		Trigger:       trigger,
		TotalServers:  len(targets),
		HealthyCount:  healthyCnt,
		WarningCount:  warnCnt,
		CriticalCount: critCnt,
		Status:        overall,
		Findings:      findings,
		AnalysisState: "none",
		Unread:        overall != "healthy",
	}

	mode := vault.NormalizePatrolAnalysisMode(cfg.AnalysisMode)
	needsAI := (overall != "healthy" || forceAI) && len(targets) > 0
	alreadyPersisted := false

	if trigger == "external_mcp" && len(targets) > 0 {
		// External MCP client initiated the patrol and is actively analyzing it now.
		claimer := strings.TrimSpace(claimedBy)
		if claimer == "" {
			claimer = "External MCP AI"
		}
		rec.AnalysisState = "claimed"
		rec.ClaimedBy = claimer
		rec.ClaimedAt = &now
	} else if needsAI {
		switch mode {
		case vault.PatrolAnalysisExternal:
			rec.AnalysisState = "pending_external"
		case vault.PatrolAnalysisExternalWithFallback:
			rec.AnalysisState = "pending_external"
			fallbackMins := cfg.ExternalFallbackMinutes
			if fallbackMins <= 0 {
				fallbackMins = 15
			}
			deadline := now.Add(time.Duration(fallbackMins) * time.Minute)
			rec.ExternalDeadlineAt = &deadline
		case vault.PatrolAnalysisAntigravityCLI, vault.PatrolAnalysisAntigravityCLIWithFallback:
			// Persist initial patrol record first so official `agy -p` can claim/update it via loopback MCP.
			rec.AnalysisState = "claimed"
			rec.AISource = "antigravity_cli"
			rec.ClaimedBy = "Antigravity CLI (Headless)"
			rec.ClaimedAt = &now
			if err := s.store.AppendPatrolRecord(rec); err != nil {
				return nil, err
			}
			alreadyPersisted = true

			if agyErr := s.enrichPatrolWithAntigravityCLI(ctx, &rec); agyErr != nil {
				s.store.RecordAudit("ai.patrol_agy_failed", rec.ID, fmt.Sprintf("Antigravity CLI 无头巡检研判失败: %s", truncateStr(agyErr.Error(), 240)), "patrol-antigravity-cli", false)
				if mode == vault.PatrolAnalysisAntigravityCLIWithFallback {
					if prov, pErr := s.store.GetActiveAIProviderSecret(); pErr == nil && prov != nil {
						s.enrichPatrolWithLLM(ctx, *prov, &rec)
						if rec.AIAnalyzed {
							markUnread := rec.Status != "healthy"
							if updated, uErr := s.store.UpdatePatrolRecordAnalysis(rec.ID, vault.PatrolAnalysisUpdate{
								AnalysisState:     "fallback_completed",
								AISource:          "builtin",
								AIModel:           rec.AIModel,
								AISummary:         rec.AISummary,
								AIRootCause:       rec.AIRootCause,
								AIRecommendations: rec.AIRecommendations,
								MarkUnread:        &markUnread,
							}, "patrol-fallback"); uErr == nil && updated != nil {
								rec = *updated
							}
						}
					}
				}
			}
		default:
			if prov, pErr := s.store.GetActiveAIProviderSecret(); pErr == nil && prov != nil {
				s.enrichPatrolWithLLM(ctx, *prov, &rec)
				if rec.AIAnalyzed {
					analyzedAt := time.Now().UTC()
					rec.AnalysisState = "completed"
					rec.AISource = "builtin"
					rec.AIAnalyzedAt = &analyzedAt
				}
			}
		}
	}

	rec.CompletedAt = time.Now().UTC()

	// Dispatch Stage 1 Webhooks for scheduled/manual runs when warning or critical.
	// For external_mcp runs, SubmitExternalPatrolReport dispatches the enriched report to avoid duplicate pings.
	if overall != "healthy" && trigger != "external_mcp" {
		notified := s.dispatchPatrolWebhooks(ctx, cfg.Webhooks, rec)
		rec.WebhookNotified = notified
		if notified && rec.AIAnalyzed {
			rec.AIWebhookNotified = true
		}
		if alreadyPersisted && notified {
			s.store.MarkPatrolWebhookNotified(rec.ID)
		}
	}

	if !alreadyPersisted {
		if err := s.store.AppendPatrolRecord(rec); err != nil {
			return nil, err
		}
	}
	s.notifyPersist()
	return &rec, nil
}

func (s *Service) dispatchPatrolWebhooks(ctx context.Context, webhooks []vault.WebhookChannel, rec vault.PatrolRecord) bool {
	notified := false
	for _, wh := range webhooks {
		if !wh.Enabled || wh.URL == "" {
			continue
		}
		if wErr := SendPatrolAlertWebhook(ctx, s.llm.Transport(), wh, rec); wErr == nil {
			notified = true
		}
	}
	s.mu.Lock()
	hook := s.patrolNotifyHook
	s.mu.Unlock()
	if hook != nil && hook(ctx, rec) {
		notified = true
	}
	return notified
}

// ProcessExpiredExternalPatrolFallbacks checks pending external patrol records past their ExternalDeadlineAt
// and enriches them via the built-in LLM provider when configured in external_with_fallback mode.
func (s *Service) ProcessExpiredExternalPatrolFallbacks(ctx context.Context) int {
	if !s.store.IsReady() {
		return 0
	}
	expired, err := s.store.ListExpiredExternalPatrols(time.Now().UTC())
	if err != nil || len(expired) == 0 {
		return 0
	}
	prov, pErr := s.store.GetActiveAIProviderSecret()
	if pErr != nil || prov == nil {
		return 0
	}
	cfg, _ := s.store.GetPatrolConfigSecret()

	processed := 0
	for _, rec := range expired {
		working := rec
		s.enrichPatrolWithLLM(ctx, *prov, &working)
		if !working.AIAnalyzed {
			continue
		}
		working.AnalysisState = "fallback_completed"
		working.AISource = "builtin"
		analyzedAt := time.Now().UTC()
		working.AIAnalyzedAt = &analyzedAt

		// Atomically commit fallback analysis ONLY if an external MCP client did not submit a report
		// while the built-in fallback LLM request was in flight.
		markUnread := working.Status != "healthy"
		updated, uErr := s.store.UpdatePatrolRecordAnalysis(working.ID, vault.PatrolAnalysisUpdate{
			AnalysisState:     "fallback_completed",
			AISource:          "builtin",
			AIModel:           working.AIModel,
			AISummary:         working.AISummary,
			AIRootCause:       working.AIRootCause,
			AIRecommendations: working.AIRecommendations,
			MarkUnread:        &markUnread,
			OnlyIfNotAnalyzed: true,
		}, "patrol-fallback")
		if uErr != nil {
			continue
		}
		processed++

		if updated.Status != "healthy" {
			var hooks []vault.WebhookChannel
			if cfg != nil {
				hooks = cfg.Webhooks
			}
			if notified := s.dispatchPatrolWebhooks(ctx, hooks, *updated); notified {
				s.store.MarkPatrolWebhookNotified(working.ID)
			}
		}
	}
	if processed > 0 {
		s.notifyPersist()
	}
	return processed
}

func (s *Service) evaluateServerPatrol(
	srv vault.ServerView,
	cfg *vault.PatrolConfig,
	rawOut string,
	reachable bool,
	latencyMs int64,
	errMsg string,
) vault.PatrolFinding {
	finding := vault.PatrolFinding{
		ServerID:   srv.ID,
		ServerName: srv.Name,
		Host:       fmt.Sprintf("%s:%d", srv.Host, srv.Port),
		Reachable:  reachable,
		LatencyMs:  latencyMs,
		Severity:   "healthy",
		Anomalies:  []string{},
	}

	if !reachable {
		finding.Severity = "critical"
		finding.MetricsSummary = "SSH 探针连接不可达"
		finding.Anomalies = append(finding.Anomalies, fmt.Sprintf("SSH 巡检拨号失败: %s", errMsg))
		return finding
	}

	kv := make(map[string]string)
	for _, line := range strings.Split(rawOut, "\n") {
		line = strings.TrimSpace(line)
		if idx := strings.IndexByte(line, '='); idx > 0 {
			kv[line[:idx]] = strings.TrimSpace(line[idx+1:])
		}
	}

	cores, _ := strconv.Atoi(kv["METRIC_CORES"])
	if cores <= 0 {
		cores = 1
	}
	load1, _ := strconv.ParseFloat(kv["METRIC_LOAD1"], 64)
	cpuPct := float64(int((load1/float64(cores))*1000)) / 10.0
	memPct, _ := strconv.ParseFloat(kv["METRIC_MEM"], 64)
	diskPct, _ := strconv.ParseFloat(kv["METRIC_DISK"], 64)
	sshFails, _ := strconv.Atoi(kv["METRIC_SSH_FAILS"])

	finding.CPULoadPercent = cpuPct
	finding.MemPercent = memPct
	finding.DiskPercent = diskPct
	finding.SSHFailCount1h = sshFails
	finding.MetricsSummary = fmt.Sprintf("CPU负载 %.1f%% · 内存 %.1f%% · 磁盘 %.1f%% · 近1h登录失败 %d 次", cpuPct, memPct, diskPct, sshFails)

	bumpSeverity := func(level string) {
		if level == "critical" {
			finding.Severity = "critical"
		} else if level == "warning" && finding.Severity == "healthy" {
			finding.Severity = "warning"
		}
	}

	if cpuPct >= cfg.CPUWarnPercent {
		bumpSeverity(ternaryStr(cpuPct >= 95, "critical", "warning"))
		finding.Anomalies = append(finding.Anomalies, fmt.Sprintf("CPU 归一化负载偏高 (%.1f%% >= %.0f%%)", cpuPct, cfg.CPUWarnPercent))
	}
	if memPct >= cfg.MemWarnPercent {
		bumpSeverity(ternaryStr(memPct >= 95, "critical", "warning"))
		finding.Anomalies = append(finding.Anomalies, fmt.Sprintf("内存使用率越界 (%.1f%% >= %.0f%%)", memPct, cfg.MemWarnPercent))
	}
	if diskPct >= cfg.DiskWarnPercent {
		bumpSeverity(ternaryStr(diskPct >= 95, "critical", "warning"))
		finding.Anomalies = append(finding.Anomalies, fmt.Sprintf("根分区磁盘空间告警 (%.1f%% >= %.0f%%)", diskPct, cfg.DiskWarnPercent))
	}
	if sshFails >= cfg.SSHFailWarnCount {
		bumpSeverity(ternaryStr(sshFails >= cfg.SSHFailWarnCount*3, "critical", "warning"))
		finding.Anomalies = append(finding.Anomalies, fmt.Sprintf("近 1 小时检测到 %d 次 SSH 失败认证尝试（疑似口令爆破）", sshFails))
	}

	ports := splitCSVNonEmpty(kv["METRIC_PORTS"])
	uid0 := splitCSVNonEmpty(kv["METRIC_UID0"])
	failedUnits := splitCSVNonEmpty(kv["METRIC_FAILED_UNITS"])

	if len(failedUnits) > 0 {
		bumpSeverity("warning")
		finding.Anomalies = append(finding.Anomalies, fmt.Sprintf("存在异常退出的系统服务: %s", strings.Join(failedUnits, ", ")))
	}

	baseline, _ := s.store.GetPatrolBaseline(srv.ID)
	if cfg.CheckPrivilegedUsers {
		for _, u := range uid0 {
			if u != "root" {
				bumpSeverity("critical")
				finding.Anomalies = append(finding.Anomalies, fmt.Sprintf("发现非 root 的 UID=0 超级特权账户: %s", u))
			}
		}
	}

	hasUnexpectedPorts := false
	if cfg.CheckListeningPorts && baseline != nil && len(baseline.ListeningPorts) > 0 {
		var newPorts []string
		for _, p := range ports {
			if !slices.Contains(baseline.ListeningPorts, p) {
				newPorts = append(newPorts, p)
			}
		}
		if len(newPorts) > 0 {
			hasUnexpectedPorts = true
			bumpSeverity("warning")
			finding.NewPorts = newPorts
			finding.Anomalies = append(finding.Anomalies, fmt.Sprintf("相比基线新增监听端口: %s", strings.Join(newPorts, ", ")))
		}
	}

	// Only establish initial baseline or update when no suspicious new ports were detected,
	// so newly exposed ports are NOT silently absorbed into the trusted baseline on the next cycle.
	if baseline == nil || len(baseline.ListeningPorts) == 0 || !hasUnexpectedPorts {
		_ = s.store.SavePatrolBaseline(vault.ServerBaselineSnapshot{
			ServerID:       srv.ID,
			ListeningPorts: ports,
			UIDZeroUsers:   uid0,
		})
	}
	return finding
}

func (s *Service) enrichPatrolWithLLM(ctx context.Context, prov vault.AIProviderConfig, rec *vault.PatrolRecord) {
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()

	serverIDs := make([]string, 0, len(rec.Findings))
	for _, f := range rec.Findings {
		if f.ServerID != "" {
			serverIDs = append(serverIDs, f.ServerID)
		}
	}
	patrolCtx := s.BuildPatrolContextBlock(serverIDs)

	evidenceBytes, _ := json.MarshalIndent(rec.Findings, "", "  ")
	sysPrompt := `你是 ServerNeedSafe 的资深 Linux SRE 与主机安全分析专家。
后台只读巡检刚刚采集到受管服务器的遥测与安全基线比对数据。请结合提供的全局 AGENTS.md 运维规范、受检主机环境画像（含已知端口用途与避坑红线）及长期运维记忆进行研判，避免将已知正常业务端口或预期缓存内存误报为异常。
请严格仅输出一个合法的 JSON 对象（不要使用 Markdown 代码块包裹，不要附加任何解释性前后缀），格式如下：
{
  "summary": "一句话总结本次巡检的核心健康或风险结论（80字以内）",
  "root_cause": "结合异常指标、主机画像、历史变更记忆与安全基线，分析最可能的根因与风险影响",
  "recommendations": ["具体可执行的只读核查或安全修复建议 1", "建议 2", "建议 3"]
}`

	var userBody strings.Builder
	if patrolCtx != "" {
		userBody.WriteString(patrolCtx)
		userBody.WriteString("\n\n")
	}
	userBody.WriteString(fmt.Sprintf("巡检总体状态: %s\n各主机巡检证据 JSON:\n%s", rec.Status, string(evidenceBytes)))

	turn, err := s.llm.StreamChat(ctx, prov, sysPrompt, []vault.AIChatMessage{
		{
			Role:    "user",
			Content: userBody.String(),
		},
	}, nil, StreamCallbacks{})
	if err != nil || turn == nil {
		return
	}

	raw := strings.TrimSpace(turn.Content)
	if raw == "" {
		return
	}
	rec.AIAnalyzed = true
	rec.AIModel = prov.Model

	raw = strings.TrimPrefix(raw, "```json")
	raw = strings.TrimPrefix(raw, "```")
	raw = strings.TrimSuffix(raw, "```")
	raw = strings.TrimSpace(raw)

	var parsed struct {
		Summary         string   `json:"summary"`
		RootCause       string   `json:"root_cause"`
		Recommendations []string `json:"recommendations"`
	}
	if json.Unmarshal([]byte(raw), &parsed) == nil && parsed.Summary != "" {
		rec.AISummary = parsed.Summary
		rec.AIRootCause = parsed.RootCause
		rec.AIRecommendations = parsed.Recommendations
	} else {
		rec.AISummary = truncateStr(raw, 400)
	}
}

func splitCSVNonEmpty(s string) []string {
	if strings.TrimSpace(s) == "" {
		return []string{}
	}
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" && !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	return out
}

func ternaryStr(cond bool, a, b string) string {
	if cond {
		return a
	}
	return b
}
