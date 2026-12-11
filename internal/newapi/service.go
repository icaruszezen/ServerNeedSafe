package newapi

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/icaruszezen/ServerNeedSafe/internal/monitor"
	"github.com/icaruszezen/ServerNeedSafe/internal/vault"
)

// ScriptRunner abstracts pooled SSH remote execution so unit tests can inject deterministic fixtures.
type ScriptRunner func(ctx context.Context, serverID, script string, timeout time.Duration) (stdout, stderr string, reused bool, err error)

// ServiceConfig wires dependencies for the 7x24 NewAPI security monitoring engine.
type ServiceConfig struct {
	Store           *vault.Store
	Monitor         *monitor.Engine
	HTTPClient      *http.Client
	ScriptRunner    ScriptRunner // Optional override (defaults to Monitor.RunPooledScript)
	DisableAutoLoop bool
}

// RuntimeStatus summarizes live scheduler and discovery status for the UI header.
type RuntimeStatus struct {
	Running            bool       `json:"running"`
	Enabled            bool       `json:"enabled"`
	Discovering        bool       `json:"discovering"`
	InFlightCount      int        `json:"in_flight_count"`
	IntervalSec        int        `json:"interval_sec"`
	AdminAPIInterval   int        `json:"admin_api_interval_sec"`
	OverloadThreshold  float64    `json:"overload_cpu_threshold"`
	LastSweepAt        *time.Time `json:"last_sweep_at,omitempty"`
	NextSweepAt        *time.Time `json:"next_sweep_at,omitempty"`
	LastDiscoveryAt    *time.Time `json:"last_discovery_at,omitempty"`
	LastDiscoveryError string     `json:"last_discovery_error,omitempty"`
}

// OverviewKPI aggregates fleet-wide NewAPI security & health counters.
type OverviewKPI struct {
	TotalInstances     int `json:"total_instances"`
	EnabledInstances   int `json:"enabled_instances"`
	HealthyContainers  int `json:"healthy_containers"`
	AbnormalContainers int `json:"abnormal_containers"`
	HealthySites       int `json:"healthy_sites"`
	AbnormalSites      int `json:"abnormal_sites"`
	ExpiringTLSCount   int `json:"expiring_tls_count"`
	ActiveEvents       int `json:"active_events"`
	CriticalEvents     int `json:"critical_events"`
	UndiscoveredCount  int `json:"undiscovered_count"`
	UniqueAttackerIPs  int `json:"unique_attacker_ips"`
	LoadSheddingCount  int `json:"load_shedding_count"`
	WindowAttackHits   int `json:"window_attack_hits"`
	WindowRequests     int `json:"window_requests"`
}

// InstanceCardItem pairs a redacted instance config with its host info, latest snapshot, and compact sparkline.
type InstanceCardItem struct {
	Instance   vault.NewAPIInstanceView      `json:"instance"`
	ServerName string                        `json:"server_name"`
	ServerHost string                        `json:"server_host"`
	Snapshot   *vault.NewAPIInstanceSnapshot `json:"snapshot,omitempty"`
	Sparkline  []vault.NewAPISamplePoint     `json:"sparkline"`
}

// OverviewResponse is the primary payload for the dedicated NewAPI Security Monitor page.
type OverviewResponse struct {
	Runtime      RuntimeStatus                     `json:"runtime"`
	Settings     vault.NewAPISettingsView          `json:"settings"`
	KPI          OverviewKPI                       `json:"kpi"`
	Discoveries  []vault.NewAPIDiscoveredCandidate `json:"discoveries"`
	Instances    []InstanceCardItem                `json:"instances"`
	Events       []vault.NewAPISecurityEvent       `json:"events"`
	TopAttackers []vault.NewAPIAttackerStat        `json:"top_attackers"`
}

// InstanceDetailResponse returns full telemetry, history, and events for a single NewAPI instance.
type InstanceDetailResponse struct {
	Instance   vault.NewAPIInstanceView      `json:"instance"`
	ServerName string                        `json:"server_name"`
	ServerHost string                        `json:"server_host"`
	Snapshot   *vault.NewAPIInstanceSnapshot `json:"snapshot,omitempty"`
	Series     []vault.NewAPISamplePoint     `json:"series"`
	Events     []vault.NewAPISecurityEvent   `json:"events"`
}

// Service manages background NewAPI auto-discovery, zero-impact container/website/log inspections,
// overload protection, and bidirectional alerting.
type Service struct {
	store           *vault.Store
	monitor         *monitor.Engine
	httpClient      *http.Client
	scriptRunner    ScriptRunner
	disableAutoLoop bool

	mu             sync.Mutex
	started        bool
	closed         bool
	discovering    bool
	stopCh         chan struct{}
	wakeCh         chan struct{}
	svcCtx         context.Context
	svcCancel      context.CancelFunc
	inFlight       map[string]chan struct{}
	lastPolled     map[string]time.Time
	lastSweepAt    *time.Time
	nextSweepAt    *time.Time
	lastDiscovery  time.Time
	tickInterval   time.Duration
}

// NewService constructs a NewAPI monitoring engine wired to Vault Store and Monitor Engine.
func NewService(cfg ServiceConfig) *Service {
	runner := cfg.ScriptRunner
	if runner == nil && cfg.Monitor != nil {
		runner = cfg.Monitor.RunPooledScript
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &Service{
		store:           cfg.Store,
		monitor:         cfg.Monitor,
		httpClient:      cfg.HTTPClient,
		scriptRunner:    runner,
		disableAutoLoop: cfg.DisableAutoLoop,
		stopCh:          make(chan struct{}),
		wakeCh:          make(chan struct{}, 1),
		svcCtx:          ctx,
		svcCancel:       cancel,
		inFlight:        make(map[string]chan struct{}),
		lastPolled:      make(map[string]time.Time),
		tickInterval:    2 * time.Second,
	}
}

// Start launches the 7x24 background discovery & inspection scheduler (idempotent).
func (s *Service) Start() {
	s.mu.Lock()
	if s.started || s.closed {
		s.mu.Unlock()
		return
	}
	s.started = true
	s.mu.Unlock()

	if s.disableAutoLoop {
		return
	}
	go s.schedulerLoop()
	s.Wake()
}

// Close gracefully terminates the background scheduler and cancels in-flight background probes.
func (s *Service) Close() {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	cancel := s.svcCancel
	close(s.stopCh)
	s.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

// Wake nudges the scheduler to re-evaluate due instances promptly.
func (s *Service) Wake() {
	select {
	case s.wakeCh <- struct{}{}:
	default:
	}
}

// RuntimeStatus returns live scheduler, discovery, and overload threshold telemetry.
func (s *Service) RuntimeStatus() RuntimeStatus {
	var cfg vault.NewAPISettings
	if s.store != nil && s.store.IsReady() {
		if c, err := s.store.GetNewAPISettings(); err == nil {
			cfg = c
		}
	}
	rt := s.store.GetNewAPIRuntimeState()

	s.mu.Lock()
	defer s.mu.Unlock()
	st := RuntimeStatus{
		Running:            s.started && !s.closed,
		Enabled:            cfg.Enabled,
		Discovering:        s.discovering,
		InFlightCount:      len(s.inFlight),
		IntervalSec:        cfg.IntervalSec,
		AdminAPIInterval:   cfg.AdminAPIIntervalSec,
		OverloadThreshold:  cfg.OverloadCPUThreshold,
		LastDiscoveryAt:    rt.LastDiscoveryAt,
		LastDiscoveryError: rt.LastDiscoveryError,
	}
	if s.lastSweepAt != nil {
		t := *s.lastSweepAt
		st.LastSweepAt = &t
	}
	if cfg.Enabled && s.nextSweepAt != nil {
		t := *s.nextSweepAt
		st.NextSweepAt = &t
	}
	return st
}

func (s *Service) schedulerLoop() {
	ticker := time.NewTicker(s.tickInterval)
	defer ticker.Stop()

	for {
		select {
		case <-s.stopCh:
			return
		case <-ticker.C:
			s.tickOnce()
		case <-s.wakeCh:
			s.tickOnce()
		}
	}
}

func (s *Service) tickOnce() {
	if s.store == nil || !s.store.IsReady() {
		return
	}
	cfg, err := s.store.GetNewAPISettings()
	if err != nil || !cfg.Enabled {
		return
	}

	now := time.Now().UTC()
	interval := time.Duration(max(20, cfg.IntervalSec)) * time.Second
	discInterval := time.Duration(max(5, cfg.DiscoveryIntervalMin)) * time.Minute

	// 1. Passive discovery refresh from monitor snapshots (zero SSH cost)
	s.refreshPassiveDiscoveries()

	// 2. Periodic active deep SSH discovery when interval elapsed
	s.mu.Lock()
	shouldDiscover := !s.discovering && (s.lastDiscovery.IsZero() || now.Sub(s.lastDiscovery) >= discInterval)
	s.mu.Unlock()
	if shouldDiscover {
		go func() {
			ctx, cancel := context.WithTimeout(s.svcCtx, 30*time.Second)
			defer cancel()
			_, _ = s.RunDiscoveryNow(ctx, nil)
		}()
	}

	// 3. Collect due NewAPI instances
	var due []vault.NewAPIInstance
	var earliestNext time.Time
	s.mu.Lock()
	for _, inst := range cfg.Instances {
		if !inst.Enabled {
			continue
		}
		if _, busy := s.inFlight[inst.ID]; busy {
			continue
		}
		lp := s.lastPolled[inst.ID]
		if lp.IsZero() || now.Sub(lp) >= interval {
			due = append(due, inst)
		} else {
			nxt := lp.Add(interval)
			if earliestNext.IsZero() || nxt.Before(earliestNext) {
				earliestNext = nxt
			}
		}
	}
	if !earliestNext.IsZero() {
		t := earliestNext
		s.nextSweepAt = &t
	} else if len(due) > 0 {
		t := now.Add(interval)
		s.nextSweepAt = &t
	}
	s.mu.Unlock()

	if len(due) == 0 {
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(s.svcCtx, 45*time.Second)
		defer cancel()
		for _, inst := range due {
			_, _ = s.InspectInstanceNow(ctx, inst.ID, false)
		}
	}()
}

// refreshPassiveDiscoveries merges newly seen NewAPI containers from existing host monitor snapshots
// without running any extra SSH command.
func (s *Service) refreshPassiveDiscoveries() {
	if s.store == nil || !s.store.IsReady() {
		return
	}
	servers, _, err := s.store.ListAllServerConfigs()
	if err != nil || len(servers) == 0 {
		return
	}
	snaps := s.store.GetLatestMonitorSnapshots()
	passive := DiscoverFromMonitorSnapshots(servers, snaps, time.Now().UTC())
	if len(passive) == 0 {
		return
	}
	rt := s.store.GetNewAPIRuntimeState()
	existing := make(map[string]vault.NewAPIDiscoveredCandidate, len(rt.Discoveries))
	for _, d := range rt.Discoveries {
		existing[strings.ToLower(d.Key)] = d
	}
	changed := false
	for _, p := range passive {
		lk := strings.ToLower(p.Key)
		if _, ok := existing[lk]; !ok {
			existing[lk] = p
			changed = true
		}
	}
	if changed {
		merged := make([]vault.NewAPIDiscoveredCandidate, 0, len(existing))
		for _, v := range existing {
			merged = append(merged, v)
		}
		s.store.SetNewAPIDiscoveries(merged, rt.LastDiscoveryError)
	}
}

// RunDiscoveryNow performs deep read-only SSH auto-discovery across managed servers (bounded concurrency)
// and merges results with passive monitor snapshot findings.
func (s *Service) RunDiscoveryNow(ctx context.Context, serverIDs []string) ([]vault.NewAPIDiscoveredCandidate, error) {
	if s.store == nil || !s.store.IsReady() {
		return nil, vault.ErrVaultNotInit
	}
	s.mu.Lock()
	if s.discovering {
		s.mu.Unlock()
		return s.store.GetNewAPIRuntimeState().Discoveries, nil
	}
	s.discovering = true
	s.lastDiscovery = time.Now().UTC()
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		s.discovering = false
		s.mu.Unlock()
	}()

	servers, _, err := s.store.ListAllServerConfigs()
	if err != nil {
		return nil, err
	}
	var targets []vault.ServerConfig
	for _, srv := range servers {
		if len(serverIDs) > 0 && !slices.Contains(serverIDs, srv.ID) {
			continue
		}
		targets = append(targets, srv)
	}

	now := time.Now().UTC()
	// Start from zero-SSH passive discoveries; when serverIDs is scoped, preserve other servers' existing discoveries.
	byKey := make(map[string]vault.NewAPIDiscoveredCandidate)
	if len(serverIDs) > 0 {
		rtPrev := s.store.GetNewAPIRuntimeState()
		for _, prev := range rtPrev.Discoveries {
			if !slices.Contains(serverIDs, prev.ServerID) {
				byKey[strings.ToLower(prev.Key)] = prev
			}
		}
	}
	passive := DiscoverFromMonitorSnapshots(targets, s.store.GetLatestMonitorSnapshots(), now)
	for _, p := range passive {
		byKey[strings.ToLower(p.Key)] = p
	}

	var mu sync.Mutex
	var errs []string
	if s.scriptRunner != nil && len(targets) > 0 {
		script := BuildDiscoveryScript()
		sem := make(chan struct{}, 4) // bounded concurrency to stay ultra-lightweight
		var wg sync.WaitGroup
		for _, srv := range targets {
			wg.Add(1)
			go func(server vault.ServerConfig) {
				defer wg.Done()
				select {
				case sem <- struct{}{}:
					defer func() { <-sem }()
				case <-ctx.Done():
					return
				}
				stdout, _, _, runErr := s.scriptRunner(ctx, server.ID, script, 12*time.Second)
				if runErr != nil && !strings.Contains(stdout, "===NEWAPI_DISC_END===") {
					mu.Lock()
					errs = append(errs, fmt.Sprintf("%s: %v", server.Name, runErr))
					mu.Unlock()
					return
				}
				found := ParseDiscoveryOutput(server, stdout, now)
				mu.Lock()
				for _, c := range found {
					// Deep discovery enriches/overrides passive match
					byKey[strings.ToLower(c.Key)] = c
				}
				mu.Unlock()
			}(srv)
		}
		wg.Wait()
	}

	all := make([]vault.NewAPIDiscoveredCandidate, 0, len(byKey))
	for _, c := range byKey {
		all = append(all, c)
	}
	scanErr := ""
	if len(errs) > 0 {
		scanErr = strings.Join(errs, "；")
	}
	s.store.SetNewAPIDiscoveries(all, scanErr)
	return s.store.GetNewAPIRuntimeState().Discoveries, nil
}

func (s *Service) acquireInstanceSlot(ctx context.Context, instanceID string) error {
	for {
		s.mu.Lock()
		ch, busy := s.inFlight[instanceID]
		if !busy {
			s.inFlight[instanceID] = make(chan struct{})
			s.mu.Unlock()
			return nil
		}
		s.mu.Unlock()
		select {
		case <-ch:
		case <-ctx.Done():
			return ctx.Err()
		case <-s.stopCh:
			return errors.New("NewAPI 监控服务已停止")
		}
	}
}

func (s *Service) releaseInstanceSlot(instanceID string) {
	s.mu.Lock()
	if ch, ok := s.inFlight[instanceID]; ok {
		delete(s.inFlight, instanceID)
		close(ch)
	}
	s.mu.Unlock()
}

// InspectInstanceNow executes a single-instance security & health sweep with overload protection,
// persists results & events, and dispatches AlertCenter / Webhook / QQBot notifications.
func (s *Service) InspectInstanceNow(ctx context.Context, instanceID string, forceAdminAPI bool) (*vault.NewAPIInstanceSnapshot, error) {
	if s.store == nil || !s.store.IsReady() {
		return nil, vault.ErrVaultNotInit
	}
	cfg, err := s.store.GetNewAPISettings()
	if err != nil {
		return nil, err
	}
	var inst *vault.NewAPIInstance
	for i := range cfg.Instances {
		if cfg.Instances[i].ID == instanceID {
			cp := cfg.Instances[i]
			inst = &cp
			break
		}
	}
	if inst == nil {
		return nil, vault.ErrNotFound
	}

	servers, _, err := s.store.ListAllServerConfigs()
	if err != nil {
		return nil, err
	}
	var srv vault.ServerConfig
	srvFound := false
	for _, sc := range servers {
		if sc.ID == inst.ServerID {
			srv = sc
			srvFound = true
			break
		}
	}
	if !srvFound {
		return nil, fmt.Errorf("%w: 所属主机 %s 不存在", vault.ErrNotFound, inst.ServerID)
	}

	if err := s.acquireInstanceSlot(ctx, inst.ID); err != nil {
		return nil, err
	}
	defer s.releaseInstanceSlot(inst.ID)

	start := time.Now()
	now := start.UTC()
	prevCursor := s.store.GetNewAPILogCursor(inst.ID)

	// Step 1: External website health & TLS probe (zero load on target host when proxied/CDN or minimal /api/status GET)
	siteStatus := ProbeExternalSite(ctx, s.httpClient, *inst, now)

	// Step 2: Overload Self-Protection check (Requirement 5: never impact a stressed NewAPI server!)
	loadShedding := false
	var shedReasons []string
	hostCPU, hasHostCPU := s.store.GetLatestHostCPUPercent(inst.ServerID)
	if hasHostCPU && hostCPU >= cfg.OverloadCPUThreshold {
		loadShedding = true
		shedReasons = append(shedReasons, fmt.Sprintf("宿主机 CPU %.1f%% ≥ %.0f%%", hostCPU, cfg.OverloadCPUThreshold))
	}
	if siteStatus.Configured && siteStatus.Reachable && (siteStatus.StatusCode >= 500 || siteStatus.LatencyMs >= 4000) {
		loadShedding = true
		shedReasons = append(shedReasons, fmt.Sprintf("NewAPI 外部响应压力过高 (HTTP %d / %dms)", siteStatus.StatusCode, siteStatus.LatencyMs))
	}
	loadShedReason := strings.Join(shedReasons, "；")

	// Step 3: Remote read-only SSH collection via shared SSH connection pool
	var hostRes *HostInspectionResult
	nextCursor := prevCursor
	remoteErrMsg := ""
	if s.scriptRunner != nil {
		script := BuildInspectionScript(*inst, prevCursor, cfg.MaxLogLinesPerSweep, loadShedding)
		stdout, stderr, _, runErr := s.scriptRunner(ctx, srv.ID, script, 14*time.Second)
		if stdout != "" {
			hostRes, nextCursor = ParseInspectionOutput(stdout, *inst, prevCursor, now)
		}
		if runErr != nil && (hostRes == nil || !hostRes.Complete) {
			remoteErrMsg = strings.TrimSpace(stderr)
			if remoteErrMsg == "" {
				remoteErrMsg = runErr.Error()
			}
		}
	}

	prevRT := s.store.GetNewAPIRuntimeState()
	prevSnap := prevRT.Snapshots[inst.ID]

	// Step 4: Optional low-frequency read-only NewAPI Admin API telemetry (skipped under overload!)
	var bizStatus vault.NewAPIBusinessTelemetry
	var cachedBizDisplay *vault.NewAPIBusinessTelemetry
	adminPolled := false
	if loadShedding {
		if prevSnap != nil && prevSnap.Business.Enabled {
			cp := prevSnap.Business
			cachedBizDisplay = &cp
		}
		// Pass unpolled telemetry (PolledAt == nil) to EvaluateInspection so cached admin API
		// data does NOT re-trigger already-resolved business events every 60s.
		bizStatus = vault.NewAPIBusinessTelemetry{
			Enabled:       strings.TrimSpace(inst.AdminToken) != "",
			BaselineQuota: prevCursor.BaselineQuotaAvg,
		}
	} else {
		bizStatus, nextCursor, adminPolled = PollBusinessTelemetry(ctx, s.httpClient, *inst, nextCursor, cfg.AdminAPIIntervalSec, now, forceAdminAPI)
		if !adminPolled {
			if prevSnap != nil && prevSnap.Business.Enabled {
				cp := prevSnap.Business
				cachedBizDisplay = &cp
			}
			bizStatus.PolledAt = nil
		}
	}

	// Step 5: Evaluate all enabled security, availability, container, port, and business rules
	durationMs := max(1, time.Since(start).Milliseconds())
	snap, sample, events := EvaluateInspection(
		*inst, srv, cfg, hostRes, siteStatus, bizStatus,
		loadShedding, loadShedReason, hostCPU, durationMs, now,
	)
	if !adminPolled && cachedBizDisplay != nil {
		snap.Business = *cachedBizDisplay
	}
	if remoteErrMsg != "" {
		snap.Error = "远端主机采集受限: " + remoteErrMsg
	}

	// Only auto-resolve stateful rules that were actually evaluated on this sweep.
	statefulResolve := map[string]bool{
		"newapi_site_down":    siteStatus.Configured,
		"newapi_site_slow":    siteStatus.Configured && siteStatus.Reachable,
		"newapi_tls_expiring": siteStatus.Configured && siteStatus.TLSEnabled && siteStatus.TLSExpiryAt != nil,
	}
	if hostRes != nil && hostRes.Complete {
		statefulResolve["newapi_container_down"] = true
		statefulResolve["newapi_container_restarting"] = true
		statefulResolve["newapi_port_public_exposure"] = true
		if !loadShedding {
			statefulResolve["newapi_container_resource"] = true
		}
	}
	if adminPolled && bizStatus.Enabled && bizStatus.Error == "" {
		statefulResolve["newapi_channel_abnormal"] = true
	}

	triggered, resolved, recErr := s.store.RecordNewAPIInspection(snap, sample, nextCursor, events, statefulResolve)
	if recErr != nil {
		return nil, recErr
	}

	fin := time.Now().UTC()
	s.mu.Lock()
	s.lastPolled[inst.ID] = fin
	s.lastSweepAt = &fin
	s.mu.Unlock()

	// Step 6: Dispatch notifications through existing Webhook & QQBot pipeline
	if s.monitor != nil && (len(triggered) > 0 || len(resolved) > 0) {
		s.monitor.DispatchExternalAlerts(
			triggered,
			resolved,
			cfg.CustomWebhookURL,
			cfg.ReuseMonitorWebhook,
			cfg.ReuseAIPatrolWebhook,
			cfg.NotifyWebhook,
			cfg.NotifyQQBot,
		)
	}

	return snap, nil
}

// InspectAllNow runs inspections across all enabled NewAPI instances with bounded concurrency.
func (s *Service) InspectAllNow(ctx context.Context) ([]*vault.NewAPIInstanceSnapshot, error) {
	if s.store == nil || !s.store.IsReady() {
		return nil, vault.ErrVaultNotInit
	}
	cfg, err := s.store.GetNewAPISettings()
	if err != nil {
		return nil, err
	}
	var targets []vault.NewAPIInstance
	for _, inst := range cfg.Instances {
		if inst.Enabled {
			targets = append(targets, inst)
		}
	}
	if len(targets) == 0 {
		return []*vault.NewAPIInstanceSnapshot{}, nil
	}

	results := make([]*vault.NewAPIInstanceSnapshot, len(targets))
	sem := make(chan struct{}, 3)
	var wg sync.WaitGroup
	for i, inst := range targets {
		wg.Add(1)
		go func(idx int, id string) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				return
			}
			if snap, iErr := s.InspectInstanceNow(ctx, id, true); iErr == nil {
				results[idx] = snap
			}
		}(i, inst.ID)
	}
	wg.Wait()

	out := make([]*vault.NewAPIInstanceSnapshot, 0, len(results))
	for _, snap := range results {
		if snap != nil {
			out = append(out, snap)
		}
	}
	return out, nil
}

// BuildOverview assembles the complete overview payload for the NewAPI Security Monitor page.
func (s *Service) BuildOverview() (*OverviewResponse, error) {
	if s.store == nil || !s.store.IsReady() {
		return nil, vault.ErrVaultNotInit
	}
	// Refresh zero-SSH passive discoveries opportunistically so newly monitored hosts appear immediately
	s.refreshPassiveDiscoveries()

	cfgView, err := s.store.GetNewAPISettingsView()
	if err != nil {
		return nil, err
	}
	rt := s.store.GetNewAPIRuntimeState()
	servers, _ := s.store.ListServers()
	srvMap := make(map[string]vault.ServerView, len(servers))
	for _, sv := range servers {
		srvMap[sv.ID] = sv
	}

	kpi := OverviewKPI{
		TotalInstances:    len(cfgView.Instances),
		UndiscoveredCount: len(rt.Discoveries),
	}

	cards := make([]InstanceCardItem, 0, len(cfgView.Instances))
	attackerAgg := make(map[string]*vault.NewAPIAttackerStat)

	for _, iv := range cfgView.Instances {
		if iv.Enabled {
			kpi.EnabledInstances++
		}
		srv := srvMap[iv.ServerID]
		snap := rt.Snapshots[iv.ID]
		hist := rt.HistoryByInstance[iv.ID]
		spark := hist
		if len(spark) > 36 {
			spark = slices.Clone(hist[len(hist)-36:])
		} else {
			spark = slices.Clone(hist)
		}

		if snap != nil {
			if snap.Container.Found && snap.Container.Running && !snap.Container.OOMKilled && snap.Container.Health != "unhealthy" {
				kpi.HealthyContainers++
			} else if iv.ContainerName != "" {
				kpi.AbnormalContainers++
			}
			if snap.Site.Configured {
				if snap.Site.Reachable && snap.Site.APIStatusOK && (!iv.CheckHomepage || snap.Site.HomepageOK) {
					kpi.HealthySites++
				} else {
					kpi.AbnormalSites++
				}
				if snap.Site.TLSEnabled && snap.Site.TLSExpiryAt != nil && (!snap.Site.TLSValid || snap.Site.TLSDaysLeft <= 14) {
					kpi.ExpiringTLSCount++
				}
			}
			if snap.LoadSheddingActive {
				kpi.LoadSheddingCount++
			}
			kpi.WindowAttackHits += snap.WindowAttackHits
			kpi.WindowRequests += snap.WindowRequests

			for _, a := range snap.TopAttackers {
				cur, ok := attackerAgg[a.IP]
				if !ok {
					cp := a
					cp.TopRules = slices.Clone(a.TopRules)
					cp.SamplePaths = slices.Clone(a.SamplePaths)
					attackerAgg[a.IP] = &cp
				} else {
					cur.TotalHits += a.TotalHits
					cur.AttackHits += a.AttackHits
					cur.LoginFails += a.LoginFails
					cur.APIKeyFails += a.APIKeyFails
					cur.ScanHits += a.ScanHits
					cur.PortAttempts += a.PortAttempts
					cur.RateLimited429 += a.RateLimited429
					if sevRankLocal(a.MaxSeverity) > sevRankLocal(cur.MaxSeverity) {
						cur.MaxSeverity = a.MaxSeverity
					}
					if a.LastSeenAt.After(cur.LastSeenAt) {
						cur.LastSeenAt = a.LastSeenAt
					}
					for _, rn := range a.TopRules {
						if !slices.Contains(cur.TopRules, rn) {
							cur.TopRules = append(cur.TopRules, rn)
						}
					}
					for _, sp := range a.SamplePaths {
						if len(cur.SamplePaths) < 6 && !slices.Contains(cur.SamplePaths, sp) {
							cur.SamplePaths = append(cur.SamplePaths, sp)
						}
					}
				}
			}
		}

		cards = append(cards, InstanceCardItem{
			Instance:   iv,
			ServerName: srv.Name,
			ServerHost: srv.Host,
			Snapshot:   snap,
			Sparkline:  spark,
		})
	}

	for _, ev := range rt.Events {
		if ev.Status != vault.AlertStatusResolved {
			kpi.ActiveEvents++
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
		if sevRankLocal(topAttackers[i].MaxSeverity) != sevRankLocal(topAttackers[j].MaxSeverity) {
			return sevRankLocal(topAttackers[i].MaxSeverity) > sevRankLocal(topAttackers[j].MaxSeverity)
		}
		return topAttackers[i].AttackHits > topAttackers[j].AttackHits
	})
	kpi.UniqueAttackerIPs = len(topAttackers)
	if len(topAttackers) > 20 {
		topAttackers = topAttackers[:20]
	}

	return &OverviewResponse{
		Runtime:      s.RuntimeStatus(),
		Settings:     cfgView,
		KPI:          kpi,
		Discoveries:  rt.Discoveries,
		Instances:    cards,
		Events:       rt.Events,
		TopAttackers: topAttackers,
	}, nil
}

// BuildInstanceDetail returns deep telemetry, historical trend series, and events for one NewAPI instance.
func (s *Service) BuildInstanceDetail(instanceID string) (*InstanceDetailResponse, error) {
	if s.store == nil || !s.store.IsReady() {
		return nil, vault.ErrVaultNotInit
	}
	cfgView, err := s.store.GetNewAPISettingsView()
	if err != nil {
		return nil, err
	}
	var target *vault.NewAPIInstanceView
	for i := range cfgView.Instances {
		if cfgView.Instances[i].ID == instanceID {
			cp := cfgView.Instances[i]
			target = &cp
			break
		}
	}
	if target == nil {
		return nil, vault.ErrNotFound
	}

	servers, _ := s.store.ListServers()
	var srvName, srvHost string
	for _, sv := range servers {
		if sv.ID == target.ServerID {
			srvName = sv.Name
			srvHost = sv.Host
			break
		}
	}

	rt := s.store.GetNewAPIRuntimeState()
	instEvents := make([]vault.NewAPISecurityEvent, 0)
	for _, ev := range rt.Events {
		if ev.InstanceID == instanceID {
			instEvents = append(instEvents, ev)
		}
	}
	series := rt.HistoryByInstance[instanceID]
	if series == nil {
		series = []vault.NewAPISamplePoint{}
	}

	return &InstanceDetailResponse{
		Instance:   *target,
		ServerName: srvName,
		ServerHost: srvHost,
		Snapshot:   rt.Snapshots[instanceID],
		Series:     series,
		Events:     instEvents,
	}, nil
}

// TestWebhook sends a synthetic NewAPI security test notification using configured webhook routing.
func (s *Service) TestWebhook(ctx context.Context, customWebhookURL string, reuseMonitor, reuseAIPatrol bool, clientIP string) error {
	if s.monitor == nil {
		return errors.New("监控通知引擎未初始化")
	}
	urlToUse := strings.TrimSpace(customWebhookURL)
	if urlToUse == "" && s.store != nil {
		if cfg, err := s.store.GetNewAPISettings(); err == nil {
			urlToUse = cfg.CustomWebhookURL
		}
	}
	return s.monitor.TestNewAPIWebhook(ctx, urlToUse, reuseMonitor, reuseAIPatrol, clientIP)
}
