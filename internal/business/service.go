package business

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/icaruszezen/ServerNeedSafe/internal/monitor"
	"github.com/icaruszezen/ServerNeedSafe/internal/newapi"
	"github.com/icaruszezen/ServerNeedSafe/internal/vault"
)

// ServiceConfig wires dependencies for the unified 7x24 Business & Defense-in-Depth Security Monitor.
type ServiceConfig struct {
	Store           *vault.Store
	Monitor         *monitor.Engine
	HTTPClient      *http.Client
	ScriptRunner    ScriptRunner // Optional override for tests (defaults to Monitor.RunPooledScript)
	CTBaseURL       string       // Optional override for CT log queries in tests (defaults to https://crt.sh)
	DisableAutoLoop bool
}

// RuntimeStatus summarizes live scheduler, discovery, and posture sweep state for UI headers.
type RuntimeStatus struct {
	Running                bool       `json:"running"`
	Enabled                bool       `json:"enabled"`
	Discovering            bool       `json:"discovering"`
	InFlightCount          int        `json:"in_flight_count"`
	IntervalSec            int        `json:"interval_sec"`
	PostureIntervalMin     int        `json:"posture_interval_min"`
	ActiveProbeIntervalMin int        `json:"active_probe_interval_min"`
	OverloadThreshold      float64    `json:"overload_cpu_threshold"`
	ProbeServerID          string     `json:"probe_server_id,omitempty"`
	LastSweepAt            *time.Time `json:"last_sweep_at,omitempty"`
	NextSweepAt            *time.Time `json:"next_sweep_at,omitempty"`
	LastPostureSweepAt     *time.Time `json:"last_posture_sweep_at,omitempty"`
	LastDiscoveryAt        *time.Time `json:"last_discovery_at,omitempty"`
	LastDiscoveryError     string     `json:"last_discovery_error,omitempty"`
	LastCTScanAt           *time.Time `json:"last_ct_scan_at,omitempty"`
}

// OverviewKPI aggregates fleet-wide business health, host defense-in-depth, and attack-chain counters.
type OverviewKPI struct {
	TotalAssets         int `json:"total_assets"`
	EnabledAssets       int `json:"enabled_assets"`
	HealthyAssets       int `json:"healthy_assets"`
	AbnormalAssets      int `json:"abnormal_assets"`
	ExpiringTLSCount    int `json:"expiring_tls_count"`
	AuditedHosts        int `json:"audited_hosts"`
	AvgDefenseScore     int `json:"avg_defense_score"`
	AttackChainCount    int `json:"attack_chain_count"`
	CriticalChainCount  int `json:"critical_chain_count"`
	ActiveEvents        int `json:"active_events"`
	FiringEvents        int `json:"firing_events"`
	CriticalEvents      int `json:"critical_events"`
	UndiscoveredCount   int `json:"undiscovered_count"`
	UniqueAttackerIPs   int `json:"unique_attacker_ips"`
	WindowAttackHits    int `json:"window_attack_hits"`
	WindowRequests      int `json:"window_requests"`
	HostRedlineFindings int `json:"host_redline_findings"`
	BackupTargetsTotal  int `json:"backup_targets_total"`
	BackupUnhealthy     int `json:"backup_unhealthy"`
	CTShadowCount       int `json:"ct_shadow_count"`
}

// AssetCardItem pairs a redacted business asset config with its host info, latest snapshot, and sparkline.
type AssetCardItem struct {
	Asset      vault.BusinessAssetView      `json:"asset"`
	ServerName string                       `json:"server_name,omitempty"`
	ServerHost string                       `json:"server_host,omitempty"`
	Snapshot   *vault.BusinessAssetSnapshot `json:"snapshot,omitempty"`
	Sparkline  []vault.BusinessSamplePoint  `json:"sparkline"`
}

// OverviewResponse is the primary payload for the unified Business Security Monitor page.
type OverviewResponse struct {
	Runtime           RuntimeStatus                       `json:"runtime"`
	Settings          vault.BusinessSettingsView          `json:"settings"`
	KPI               OverviewKPI                         `json:"kpi"`
	Discoveries       []vault.BusinessDiscoveredCandidate `json:"discoveries"`
	AttackChains      []vault.AttackChainFinding          `json:"attack_chains"`
	Assets            []AssetCardItem                     `json:"assets"`
	HostSnapshots     []vault.HostDefenseSnapshot         `json:"host_snapshots"`
	BackupSnapshots   []vault.BackupTargetSnapshot        `json:"backup_snapshots"`
	CTSnapshots       []vault.CTDomainSnapshot            `json:"ct_snapshots"`
	DualVerifications []vault.DualVerificationReport      `json:"dual_verifications"`
	Events            []vault.BusinessSecurityEvent       `json:"events"`
	TopAttackers      []vault.NewAPIAttackerStat          `json:"top_attackers"`
}

// AssetDetailResponse returns full telemetry, history, host defense context, and events for one business asset.
type AssetDetailResponse struct {
	Asset        vault.BusinessAssetView       `json:"asset"`
	ServerName   string                        `json:"server_name,omitempty"`
	ServerHost   string                        `json:"server_host,omitempty"`
	Snapshot     *vault.BusinessAssetSnapshot  `json:"snapshot,omitempty"`
	HostSnapshot *vault.HostDefenseSnapshot    `json:"host_snapshot,omitempty"`
	Series       []vault.BusinessSamplePoint   `json:"series"`
	Events       []vault.BusinessSecurityEvent `json:"events"`
	AttackChains []vault.AttackChainFinding    `json:"attack_chains"`
}

// InspectOptions configures on-demand business and host defense-in-depth sweeps.
type InspectOptions struct {
	AssetID               string   `json:"asset_id,omitempty"`
	ServerID              string   `json:"server_id,omitempty"`
	IncludeHostPosture    bool     `json:"include_host_posture"`
	IncludeActiveMutation bool     `json:"include_active_mutation"`
	ForceAdminAPI         bool     `json:"force_admin_api"`
	AllowedServerIDs      []string `json:"-"` // Optional internal caller scope (e.g. MCP scoped token)
}

// InspectResult reports outcomes from an on-demand inspection trigger.
type InspectResult struct {
	AssetSnapshots []*vault.BusinessAssetSnapshot `json:"asset_snapshots,omitempty"`
	HostSnapshots  []*vault.HostDefenseSnapshot   `json:"host_snapshots,omitempty"`
	AttackChains   []vault.AttackChainFinding     `json:"attack_chains,omitempty"`
}

// Service manages 7x24 unified business monitoring, host defense-in-depth posture sweeps,
// full-stack discovery, cross-layer attack chain synthesis, and bidirectional AlertCenter/Webhook/QQBot delivery.
type Service struct {
	store               *vault.Store
	monitor             *monitor.Engine
	httpClient          *http.Client
	scriptRunner        ScriptRunner
	ctBaseURL           string
	disableAutoLoop     bool
	limiter             *targetRateLimiter
	postHostSweepHook   func()
	postHostHookRunning bool
	postHostHookPending bool

	mu                 sync.Mutex
	started            bool
	closed             bool
	discovering        bool
	ctScanning         bool
	sweepRunning       bool
	stopCh             chan struct{}
	wakeCh             chan struct{}
	svcCtx             context.Context
	svcCancel          context.CancelFunc
	inFlight           map[string]chan struct{}
	lastPolledAsset    map[string]time.Time
	lastPostureAsset   map[string]time.Time
	lastActiveAsset    map[string]time.Time
	lastPostureHost    map[string]time.Time
	lastBackupSweep    map[string]time.Time
	lastSweepAt        *time.Time
	nextSweepAt        *time.Time
	lastDiscovery      time.Time
	lastCTScan         time.Time
	lastPassiveRefresh time.Time
	tickInterval       time.Duration
}

// NewService constructs a unified Business Security Monitor service.
func NewService(cfg ServiceConfig) *Service {
	runner := cfg.ScriptRunner
	if runner == nil && cfg.Monitor != nil {
		runner = cfg.Monitor.RunPooledScript
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &Service{
		store:            cfg.Store,
		monitor:          cfg.Monitor,
		httpClient:       cfg.HTTPClient,
		scriptRunner:     runner,
		ctBaseURL:        strings.TrimSpace(cfg.CTBaseURL),
		disableAutoLoop:  cfg.DisableAutoLoop,
		limiter:          newTargetRateLimiter(),
		stopCh:           make(chan struct{}),
		wakeCh:           make(chan struct{}, 1),
		svcCtx:           ctx,
		svcCancel:        cancel,
		inFlight:         make(map[string]chan struct{}),
		lastPolledAsset:  make(map[string]time.Time),
		lastPostureAsset: make(map[string]time.Time),
		lastActiveAsset:  make(map[string]time.Time),
		lastPostureHost:  make(map[string]time.Time),
		lastBackupSweep:  make(map[string]time.Time),
		tickInterval:     2 * time.Second,
	}
}

// Start launches the 7x24 background discovery, fast-tier business sweep, and slow-tier posture scheduler.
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

// Close gracefully terminates the background scheduler and cancels in-flight probes.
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

// Wake nudges the scheduler to re-evaluate due assets/hosts promptly.
func (s *Service) Wake() {
	select {
	case s.wakeCh <- struct{}{}:
	default:
	}
}

// SetPostHostSweepHook registers a callback invoked after a host defense posture sweep persists
// fresh component fingerprints (used to refresh VulnCenter exploitable_now AlertCenter sync).
func (s *Service) SetPostHostSweepHook(fn func()) {
	s.mu.Lock()
	s.postHostSweepHook = fn
	s.mu.Unlock()
}

// triggerPostHostSweepHook coalesces rapid per-host/CMS hook triggers so fleet sweeps don't spawn N concurrent sync goroutines.
func (s *Service) triggerPostHostSweepHook() {
	s.mu.Lock()
	if s.postHostSweepHook == nil || s.closed {
		s.mu.Unlock()
		return
	}
	if s.postHostHookRunning {
		s.postHostHookPending = true
		s.mu.Unlock()
		return
	}
	s.postHostHookRunning = true
	s.postHostHookPending = false
	s.mu.Unlock()

	go func() {
		for {
			s.mu.Lock()
			hook := s.postHostSweepHook
			closed := s.closed
			s.mu.Unlock()
			if hook == nil || closed {
				s.mu.Lock()
				s.postHostHookRunning = false
				s.postHostHookPending = false
				s.mu.Unlock()
				return
			}
			hook()
			s.mu.Lock()
			if !s.postHostHookPending || s.closed {
				s.postHostHookRunning = false
				s.postHostHookPending = false
				s.mu.Unlock()
				return
			}
			s.postHostHookPending = false
			s.mu.Unlock()
		}
	}()
}

// RuntimeStatus returns live scheduler, discovery, and posture telemetry.
func (s *Service) RuntimeStatus() RuntimeStatus {
	var cfg vault.BusinessSettings
	rt := &vault.BusinessRuntimeState{}
	if s.store != nil {
		if s.store.IsReady() {
			if c, err := s.store.GetBusinessSettings(); err == nil {
				cfg = c
			}
		}
		if got := s.store.GetBusinessRuntimeState(); got != nil {
			rt = got
		}
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	st := RuntimeStatus{
		Running:                s.started && !s.closed,
		Enabled:                cfg.Enabled,
		Discovering:            s.discovering,
		InFlightCount:          len(s.inFlight),
		IntervalSec:            cfg.IntervalSec,
		PostureIntervalMin:     cfg.PostureIntervalMin,
		ActiveProbeIntervalMin: cfg.ActiveProbeIntervalMin,
		OverloadThreshold:      cfg.OverloadCPUThreshold,
		ProbeServerID:          cfg.ProbeServerID,
		LastPostureSweepAt:     rt.LastPostureSweepAt,
		LastDiscoveryAt:        rt.LastDiscoveryAt,
		LastDiscoveryError:     rt.LastDiscoveryError,
		LastCTScanAt:           rt.LastCTScanAt,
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
	cfg, err := s.store.GetBusinessSettings()
	if err != nil || !cfg.Enabled {
		return
	}

	now := time.Now().UTC()
	fastInterval := time.Duration(max(20, cfg.IntervalSec)) * time.Second
	postureInterval := time.Duration(max(5, cfg.PostureIntervalMin)) * time.Minute
	activeInterval := time.Duration(max(30, cfg.ActiveProbeIntervalMin)) * time.Minute
	discInterval := time.Duration(max(5, cfg.DiscoveryIntervalMin)) * time.Minute

	// 1. Zero-SSH passive discovery refresh from Monitor snapshots (throttled to avoid deep-cloning runtime state every 2s)
	s.mu.Lock()
	shouldPassive := s.lastPassiveRefresh.IsZero() || now.Sub(s.lastPassiveRefresh) >= 30*time.Second
	if shouldPassive {
		s.lastPassiveRefresh = now
	}
	s.mu.Unlock()
	if shouldPassive {
		s.refreshPassiveDiscoveries()
	}

	// 2. Periodic full-stack active discovery
	s.mu.Lock()
	shouldDiscover := !s.discovering && (s.lastDiscovery.IsZero() || now.Sub(s.lastDiscovery) >= discInterval)
	if shouldDiscover {
		s.discovering = true
		s.lastDiscovery = now
	}
	s.mu.Unlock()
	if shouldDiscover {
		go func() {
			defer func() {
				s.mu.Lock()
				s.discovering = false
				s.mu.Unlock()
			}()
			ctx, cancel := context.WithTimeout(s.svcCtx, 45*time.Second)
			defer cancel()
			_, _ = s.RunDiscoveryNow(ctx, nil)
		}()
	}

	// 2b. Optional low-frequency Certificate Transparency (CT) Log scan (off by default)
	if cfg.CTMonitorEnabled {
		ctInterval := time.Duration(max(6, cfg.CTIntervalHours)) * time.Hour
		s.mu.Lock()
		shouldCT := !s.ctScanning && (s.lastCTScan.IsZero() || now.Sub(s.lastCTScan) >= ctInterval)
		if shouldCT {
			s.ctScanning = true
			s.lastCTScan = now
		}
		s.mu.Unlock()
		if shouldCT {
			go func() {
				defer func() {
					s.mu.Lock()
					s.ctScanning = false
					s.mu.Unlock()
				}()
				ctx, cancel := context.WithTimeout(s.svcCtx, 45*time.Second)
				defer cancel()
				_, _ = s.RunCTScanNow(ctx, nil)
			}()
		}
	}

	// 3. Identify due business assets (fast tier + optional slow posture / opt-in active mutation)
	type dueAssetTask struct {
		asset         vault.BusinessAsset
		doPosture     bool
		doActiveProbe bool
	}
	var dueAssets []dueAssetTask
	var dueHosts []vault.ServerView
	var dueBackups []vault.BusinessBackupTarget
	servers, _ := s.store.ListServers()

	s.mu.Lock()
	if s.sweepRunning {
		s.mu.Unlock()
		return
	}
	for _, a := range cfg.Assets {
		if !a.Enabled {
			continue
		}
		if _, busy := s.inFlight["asset:"+a.ID]; busy {
			continue
		}
		lastFast := s.lastPolledAsset[a.ID]
		if !lastFast.IsZero() && now.Sub(lastFast) < fastInterval {
			continue
		}
		lastPos := s.lastPostureAsset[a.ID]
		doPosture := lastPos.IsZero() || now.Sub(lastPos) >= postureInterval
		lastAct := s.lastActiveAsset[a.ID]
		doActive := cfg.ActiveMutationGlobalEnabled && a.ActiveMutationProbe &&
			(lastAct.IsZero() || now.Sub(lastAct) >= activeInterval)
		dueAssets = append(dueAssets, dueAssetTask{
			asset:         a,
			doPosture:     doPosture,
			doActiveProbe: doActive,
		})
	}

	for _, srv := range servers {
		if !srv.MonitorEnabled {
			continue
		}
		if _, busy := s.inFlight["host:"+srv.ID]; busy {
			continue
		}
		lastHost := s.lastPostureHost[srv.ID]
		if lastHost.IsZero() || now.Sub(lastHost) >= postureInterval {
			dueHosts = append(dueHosts, srv)
		}
	}
	for _, bt := range cfg.BackupTargets {
		if !bt.Enabled || bt.ServerID == "" {
			continue
		}
		lastB := s.lastBackupSweep[bt.ID]
		if lastB.IsZero() || now.Sub(lastB) >= postureInterval {
			dueBackups = append(dueBackups, bt)
		}
	}
	if len(dueAssets) == 0 && len(dueHosts) == 0 && len(dueBackups) == 0 {
		s.mu.Unlock()
		return
	}
	s.sweepRunning = true
	s.mu.Unlock()

	// Bounded concurrency so we stay polite on SSH pools and remote hosts
	go func() {
		defer func() {
			s.mu.Lock()
			s.sweepRunning = false
			s.mu.Unlock()
		}()
		var wg sync.WaitGroup
		sem := make(chan struct{}, 3)
		postureRan := false
		var postureMu sync.Mutex

		for _, srv := range dueHosts {
			srvCopy := srv
			wg.Add(1)
			go func() {
				defer wg.Done()
				select {
				case sem <- struct{}{}:
					defer func() { <-sem }()
				case <-s.stopCh:
					return
				}
				ctx, cancel := context.WithTimeout(s.svcCtx, 30*time.Second)
				defer cancel()
				_, _ = s.inspectHostInternal(ctx, srvCopy, nil)
				postureMu.Lock()
				postureRan = true
				postureMu.Unlock()
			}()
		}

		for _, task := range dueAssets {
			tCopy := task
			wg.Add(1)
			go func() {
				defer wg.Done()
				select {
				case sem <- struct{}{}:
					defer func() { <-sem }()
				case <-s.stopCh:
					return
				}
				ctx, cancel := context.WithTimeout(s.svcCtx, 30*time.Second)
				defer cancel()
				_, _ = s.inspectAssetInternal(ctx, tCopy.asset, tCopy.doPosture, tCopy.doActiveProbe, false, nil)
				if tCopy.doPosture || tCopy.doActiveProbe {
					postureMu.Lock()
					postureRan = true
					postureMu.Unlock()
				}
			}()
		}

		for _, bt := range dueBackups {
			btCopy := bt
			wg.Add(1)
			go func() {
				defer wg.Done()
				select {
				case sem <- struct{}{}:
					defer func() { <-sem }()
				case <-s.stopCh:
					return
				}
				ctx, cancel := context.WithTimeout(s.svcCtx, 25*time.Second)
				defer cancel()
				_, _ = s.InspectBackupsNow(ctx, btCopy.ID)
			}()
		}

		wg.Wait()
		if postureRan || len(dueAssets) > 0 {
			s.recomputeAndDispatchAttackChains()
		}
		doneAt := time.Now().UTC()
		nextAt := doneAt.Add(fastInterval)
		s.mu.Lock()
		s.lastSweepAt = &doneAt
		s.nextSweepAt = &nextAt
		s.mu.Unlock()
	}()
}

func (s *Service) refreshPassiveDiscoveries() {
	if s.store == nil || !s.store.IsReady() {
		return
	}
	servers, err := s.store.ListServers()
	if err != nil || len(servers) == 0 {
		return
	}
	snaps := s.store.GetLatestMonitorSnapshots()
	passive := DiscoverPassiveFromMonitorSnapshots(servers, snaps, time.Now().UTC())
	if len(passive) == 0 {
		return
	}
	rt := s.store.GetBusinessRuntimeState()
	merged := make([]vault.BusinessDiscoveredCandidate, 0, len(rt.Discoveries)+len(passive))
	seen := make(map[string]bool, len(rt.Discoveries)+len(passive))
	for _, existing := range rt.Discoveries {
		lk := strings.ToLower(existing.Key)
		seen[lk] = true
		merged = append(merged, existing)
	}
	added := false
	for _, p := range passive {
		lk := strings.ToLower(p.Key)
		if !seen[lk] {
			seen[lk] = true
			merged = append(merged, p)
			added = true
		}
	}
	if added {
		s.store.SetBusinessDiscoveries(merged, rt.LastDiscoveryError)
	}
}

// RunDiscoveryNow performs full-stack passive + active read-only discovery across managed servers.
func (s *Service) RunDiscoveryNow(ctx context.Context, serverIDs []string) ([]vault.BusinessDiscoveredCandidate, error) {
	if s.store == nil || !s.store.IsReady() {
		return nil, vault.ErrVaultNotInit
	}
	servers, err := s.store.ListServers()
	if err != nil {
		return nil, err
	}
	filter := make(map[string]bool, len(serverIDs))
	for _, id := range serverIDs {
		if trimmed := strings.TrimSpace(id); trimmed != "" {
			filter[trimmed] = true
		}
	}
	var targets []vault.ServerView
	for _, srv := range servers {
		if len(filter) > 0 && !filter[srv.ID] {
			continue
		}
		if !srv.MonitorEnabled && len(filter) == 0 {
			continue
		}
		targets = append(targets, srv)
	}

	now := time.Now().UTC()
	snaps := s.store.GetLatestMonitorSnapshots()
	candidates := DiscoverPassiveFromMonitorSnapshots(targets, snaps, now)
	// When serverIDs is scoped, preserve existing discovered candidates from unaffected servers.
	if len(filter) > 0 {
		prevRT := s.store.GetBusinessRuntimeState()
		for _, prev := range prevRT.Discoveries {
			if !filter[prev.ServerID] {
				candidates = append(candidates, prev)
			}
		}
	}
	var activeCandidates []vault.BusinessDiscoveredCandidate
	var errMsgs []string

	if s.scriptRunner != nil && len(targets) > 0 {
		script := BuildFullStackDiscoveryScript()
		var mu sync.Mutex
		var wg sync.WaitGroup
		sem := make(chan struct{}, 4)

		for _, srv := range targets {
			srvCopy := srv
			wg.Add(1)
			go func() {
				defer wg.Done()
				select {
				case sem <- struct{}{}:
					defer func() { <-sem }()
				case <-ctx.Done():
					return
				}
				stdout, _, _, runErr := s.scriptRunner(ctx, srvCopy.ID, script, 15*time.Second)
				if runErr != nil {
					mu.Lock()
					errMsgs = append(errMsgs, fmt.Sprintf("%s: %v", srvCopy.Name, runErr))
					mu.Unlock()
					return
				}
				parsed := ParseFullStackDiscoveryOutput(srvCopy, stdout, now)
				if len(parsed) > 0 {
					mu.Lock()
					candidates = append(candidates, parsed...)
					activeCandidates = append(activeCandidates, parsed...)
					mu.Unlock()
				}
			}()
		}
		wg.Wait()
	}

	// Automatically backfill empty SiteURL / LoopbackURL / Proxy fields on already-monitored same-host NewAPI assets.
	if len(activeCandidates) > 0 {
		s.backfillMonitoredNewAPIAssetsFromCandidates(activeCandidates)
	}

	scanErr := ""
	if len(errMsgs) > 0 {
		scanErr = strings.Join(errMsgs[:min(3, len(errMsgs))], "；")
	}
	s.store.SetBusinessDiscoveries(candidates, scanErr)
	rt := s.store.GetBusinessRuntimeState()
	return rt.Discoveries, nil
}

func (s *Service) backfillMonitoredNewAPIAssetsFromCandidates(cands []vault.BusinessDiscoveredCandidate) {
	if s == nil || s.store == nil || !s.store.IsReady() || len(cands) == 0 {
		return
	}
	cfg, err := s.store.GetBusinessSettings()
	if err != nil {
		return
	}
	byServer := make(map[string][]vault.BusinessDiscoveredCandidate)
	for _, c := range cands {
		if c.Kind == vault.BusinessKindNewAPI && c.ServerID != "" {
			byServer[c.ServerID] = append(byServer[c.ServerID], c)
		}
	}
	for _, a := range cfg.Assets {
		if a.Kind != vault.BusinessKindNewAPI || a.ServerID == "" {
			continue
		}
		list := byServer[a.ServerID]
		if len(list) == 0 {
			continue
		}
		var matched *vault.BusinessDiscoveredCandidate
		for i := range list {
			if a.ContainerName != "" && strings.EqualFold(list[i].ContainerName, a.ContainerName) {
				matched = &list[i]
				break
			}
		}
		if matched == nil && len(list) == 1 && a.ContainerName == "" {
			matched = &list[0]
		}
		if matched == nil {
			continue
		}
		_, _ = s.store.BackfillNewAPIAssetAutoFields(a.ID, vault.NewAPIAssetAutoFillPatch{
			SiteURL:          matched.InferredSiteURL,
			Domains:          matched.Domains,
			LoopbackURL:      matched.InferredLoopbackURL,
			ContainerPort:    matched.DetectedPort,
			ReverseProxyType: matched.InferredProxy,
			ProxyConfigPath:  matched.InferredConfigPath,
			AccessLogPath:    matched.InferredLogPath,
		})
	}
}

// RedetectAssetConfig runs a live read-only full-stack discovery on the target host and returns
// ranked site URL candidates (matched local reverse-proxy vhosts, /api/status server_address,
// and other same-host vhosts) plus inferred loopback/proxy metadata without modifying saved config.
func (s *Service) RedetectAssetConfig(ctx context.Context, req AssetRedetectRequest) (*AssetRedetectResult, error) {
	if s == nil || s.store == nil || !s.store.IsReady() {
		return nil, vault.ErrVaultNotInit
	}
	if s.scriptRunner == nil {
		return nil, fmt.Errorf("SSH 脚本执行器未就绪")
	}

	serverID := strings.TrimSpace(req.ServerID)
	if req.AssetID != "" {
		if cfg, err := s.store.GetBusinessSettings(); err == nil {
			for _, a := range cfg.Assets {
				if a.ID == strings.TrimSpace(req.AssetID) {
					if serverID == "" {
						serverID = a.ServerID
					}
					if req.ContainerName == "" {
						req.ContainerName = a.ContainerName
					}
					if req.ContainerPort <= 0 {
						req.ContainerPort = a.ContainerPort
					}
					if req.Kind == "" {
						req.Kind = string(a.Kind)
					}
					if req.LoopbackURL == "" {
						req.LoopbackURL = a.LoopbackURL
					}
					break
				}
			}
		}
	}
	if serverID == "" {
		return nil, fmt.Errorf("%w: 请先选择目标服务器", vault.ErrInvalidInput)
	}
	servers, err := s.store.ListServers()
	if err != nil {
		return nil, err
	}
	var target *vault.ServerView
	for i := range servers {
		if servers[i].ID == serverID {
			target = &servers[i]
			break
		}
	}
	if target == nil {
		return nil, fmt.Errorf("%w: 未找到目标服务器", vault.ErrNotFound)
	}

	stdout, stderr, _, runErr := s.scriptRunner(ctx, target.ID, BuildFullStackDiscoveryScript(), 15*time.Second)
	if runErr != nil {
		detail := strings.TrimSpace(stderr)
		if detail != "" {
			return nil, fmt.Errorf("SSH 自动识别失败: %v (%s)", runErr, detail)
		}
		return nil, fmt.Errorf("SSH 自动识别失败: %w", runErr)
	}
	res := BuildAssetRedetectResult(*target, stdout, req, time.Now().UTC())
	return &res, nil
}

// InspectNow runs an immediate on-demand inspection of a specific asset, a specific host, or the entire fleet.
func (s *Service) InspectNow(ctx context.Context, opts InspectOptions) (*InspectResult, error) {
	if s.store == nil || !s.store.IsReady() {
		return nil, vault.ErrVaultNotInit
	}
	cfg, err := s.store.GetBusinessSettings()
	if err != nil {
		return nil, err
	}
	servers, _ := s.store.ListServers()
	res := &InspectResult{}

	// 1. Specific host audit (also inspects enabled business assets hosted on this server)
	if sid := strings.TrimSpace(opts.ServerID); sid != "" {
		if len(opts.AllowedServerIDs) > 0 && !slices.Contains(opts.AllowedServerIDs, sid) {
			return nil, fmt.Errorf("服务器 %s 超出当前授权巡检范围", sid)
		}
		var target *vault.ServerView
		for i := range servers {
			if servers[i].ID == sid {
				target = &servers[i]
				break
			}
		}
		if target == nil {
			return nil, vault.ErrNotFound
		}
		if opts.IncludeHostPosture {
			hsnap, hErr := s.inspectHostInternal(ctx, *target, opts.AllowedServerIDs)
			if hErr != nil {
				return nil, hErr
			}
			if hsnap != nil {
				res.HostSnapshots = append(res.HostSnapshots, hsnap)
			}
		}
		for _, a := range cfg.Assets {
			if !a.Enabled || a.ServerID != sid {
				continue
			}
			if !assetWithinServerScope(a, opts.AllowedServerIDs) {
				continue
			}
			doActive := opts.IncludeActiveMutation && a.ActiveMutationProbe
			if asnap, _ := s.inspectAssetInternal(ctx, a, opts.IncludeHostPosture, doActive, opts.ForceAdminAPI, opts.AllowedServerIDs); asnap != nil {
				res.AssetSnapshots = append(res.AssetSnapshots, asnap)
			}
		}
		res.AttackChains = s.recomputeAndDispatchAttackChains()
		return res, nil
	}

	// 2. Specific business asset audit
	if aid := strings.TrimSpace(opts.AssetID); aid != "" {
		var target *vault.BusinessAsset
		for i := range cfg.Assets {
			if cfg.Assets[i].ID == aid {
				cp := cfg.Assets[i]
				target = &cp
				break
			}
		}
		if target == nil {
			return nil, vault.ErrNotFound
		}
		if len(opts.AllowedServerIDs) > 0 && !assetWithinServerScope(*target, opts.AllowedServerIDs) {
			return nil, fmt.Errorf("业务资产 %s 超出当前授权巡检范围", aid)
		}
		if opts.IncludeHostPosture && target.ServerID != "" {
			for _, srv := range servers {
				if srv.ID == target.ServerID {
					if hsnap, _ := s.inspectHostInternal(ctx, srv, opts.AllowedServerIDs); hsnap != nil {
						res.HostSnapshots = append(res.HostSnapshots, hsnap)
					}
					break
				}
			}
		}
		asnap, aErr := s.inspectAssetInternal(ctx, *target, opts.IncludeHostPosture, opts.IncludeActiveMutation, opts.ForceAdminAPI, opts.AllowedServerIDs)
		if aErr != nil {
			return nil, aErr
		}
		if asnap != nil {
			res.AssetSnapshots = append(res.AssetSnapshots, asnap)
		}
		res.AttackChains = s.recomputeAndDispatchAttackChains()
		return res, nil
	}

	// 3. Full-fleet inspection (bounded concurrency)
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, 3)

	if opts.IncludeHostPosture {
		for _, srv := range servers {
			if !srv.MonitorEnabled {
				continue
			}
			if len(opts.AllowedServerIDs) > 0 && !slices.Contains(opts.AllowedServerIDs, srv.ID) {
				continue
			}
			srvCopy := srv
			wg.Add(1)
			go func() {
				defer wg.Done()
				select {
				case sem <- struct{}{}:
					defer func() { <-sem }()
				case <-ctx.Done():
					return
				}
				if hsnap, _ := s.inspectHostInternal(ctx, srvCopy, opts.AllowedServerIDs); hsnap != nil {
					mu.Lock()
					res.HostSnapshots = append(res.HostSnapshots, hsnap)
					mu.Unlock()
				}
			}()
		}
	}

	for _, a := range cfg.Assets {
		if !a.Enabled {
			continue
		}
		if !assetWithinServerScope(a, opts.AllowedServerIDs) {
			continue
		}
		aCopy := a
		wg.Add(1)
		go func() {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				return
			}
			doActive := opts.IncludeActiveMutation && aCopy.ActiveMutationProbe
			if asnap, _ := s.inspectAssetInternal(ctx, aCopy, opts.IncludeHostPosture, doActive, opts.ForceAdminAPI, opts.AllowedServerIDs); asnap != nil {
				mu.Lock()
				res.AssetSnapshots = append(res.AssetSnapshots, asnap)
				mu.Unlock()
			}
		}()
	}
	wg.Wait()

	res.AttackChains = s.recomputeAndDispatchAttackChains()
	now := time.Now().UTC()
	s.mu.Lock()
	s.lastSweepAt = &now
	s.mu.Unlock()
	return res, nil
}

func (s *Service) acquireInFlight(key string) (func(), bool) {
	s.mu.Lock()
	if _, busy := s.inFlight[key]; busy {
		s.mu.Unlock()
		return nil, false
	}
	ch := make(chan struct{})
	s.inFlight[key] = ch
	s.mu.Unlock()
	return func() {
		s.mu.Lock()
		delete(s.inFlight, key)
		close(ch)
		s.mu.Unlock()
	}, true
}

type inspectOpts struct {
	dryRun                bool // Pure in-memory read-only evaluation (zero disk writes, zero AlertCenter/webhook side effects)
	suppressStatefulClose bool // Persist fresh snapshot/firing events without prematurely auto-resolving stateful alerts
	waitInFlight          bool // Wait for an ongoing sweep on the same target before collecting fresh telemetry
	returnProbeError      bool // Return non-nil error when SSH/probe transport fails
}

func (s *Service) acquireInFlightWait(ctx context.Context, key string) (func(), error) {
	for {
		s.mu.Lock()
		if ch, busy := s.inFlight[key]; busy {
			s.mu.Unlock()
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-ch:
				continue
			}
		}
		ch := make(chan struct{})
		s.inFlight[key] = ch
		s.mu.Unlock()
		return func() {
			s.mu.Lock()
			delete(s.inFlight, key)
			close(ch)
			s.mu.Unlock()
		}, nil
	}
}

func (s *Service) inspectHostInternal(ctx context.Context, srv vault.ServerView, allowedServerIDs []string) (*vault.HostDefenseSnapshot, error) {
	return s.inspectHostWithOpts(ctx, srv, allowedServerIDs, inspectOpts{})
}

func (s *Service) inspectHostWithOpts(ctx context.Context, srv vault.ServerView, allowedServerIDs []string, opts inspectOpts) (*vault.HostDefenseSnapshot, error) {
	if !opts.dryRun {
		var release func()
		if opts.waitInFlight {
			var wErr error
			release, wErr = s.acquireInFlightWait(ctx, "host:"+srv.ID)
			if wErr != nil {
				return nil, wErr
			}
		} else {
			var ok bool
			release, ok = s.acquireInFlight("host:" + srv.ID)
			if !ok {
				rt := s.store.GetBusinessRuntimeState()
				return rt.HostSnapshots[srv.ID], nil
			}
		}
		defer release()
	} else if opts.waitInFlight && ctx.Err() != nil {
		return nil, ctx.Err()
	}

	start := time.Now()
	now := start.UTC()
	cfg, err := s.store.GetBusinessSettings()
	if err != nil {
		return nil, err
	}
	servers, _ := s.store.ListServers()
	allowedHosts := buildAllowedProbeTargetSet(servers, cfg.Assets)
	probeCfg := cfg
	probeSrvName := ""
	if probeCfg.ProbeServerID != "" {
		if strings.TrimSpace(probeCfg.ProbeServerID) == strings.TrimSpace(srv.ID) {
			// Skip self-probing when the target host IS the configured external vantage node
			// so hairpin/loopback routing cannot distort cloud security-group visibility.
			probeCfg.ProbeServerID = ""
		} else if len(allowedServerIDs) > 0 && !slices.Contains(allowedServerIDs, probeCfg.ProbeServerID) {
			probeCfg.ProbeServerID = ""
		} else {
			srvHostNorm := strings.ToLower(strings.Trim(strings.TrimSpace(srv.Host), "[]"))
			for _, ps := range servers {
				if ps.ID == probeCfg.ProbeServerID {
					psHostNorm := strings.ToLower(strings.Trim(strings.TrimSpace(ps.Host), "[]"))
					if srvHostNorm != "" && psHostNorm == srvHostNorm {
						probeCfg.ProbeServerID = ""
					} else {
						probeSrvName = ps.Name
					}
					break
				}
			}
		}
	}

	var hostedAssets []vault.BusinessAsset
	var webRoots []string
	for _, a := range cfg.Assets {
		if a.ServerID == srv.ID {
			hostedAssets = append(hostedAssets, a)
			if a.WebRoot != "" {
				webRoots = append(webRoots, a.WebRoot)
			}
		}
	}

	// Host CPU overload shedding protection
	skipHeavy := false
	if cpu, known := s.store.GetLatestHostCPUPercent(srv.ID); known && cpu >= cfg.OverloadCPUThreshold {
		skipHeavy = true
	}

	// 1. Inside-Out read-only SSH host defense script
	var raw HostAuditRawData
	var sshErr error
	if s.scriptRunner != nil {
		script := BuildHostDefenseScript(webRoots, skipHeavy)
		stdout, _, _, runErr := s.scriptRunner(ctx, srv.ID, script, 22*time.Second)
		if runErr != nil {
			sshErr = runErr
		} else {
			raw = ParseHostDefenseOutput(stdout)
		}
	}

	if sshErr != nil {
		snap := &vault.HostDefenseSnapshot{
			ServerID:     srv.ID,
			ServerName:   srv.Name,
			ServerHost:   srv.Host,
			CollectedAt:  now,
			DurationMs:   max(1, time.Since(start).Milliseconds()),
			Reachable:    false,
			DefenseScore: 0,
			RiskLevel:    vault.BusinessThreatUnknown,
			Error:        sshErr.Error(),
		}
		// Never overwrite previously healthy host snapshots on caller context timeout/cancel or dryRun,
		// and preserve previously collected component fingerprints across transient SSH hiccups so VulnCenter doesn't flap!
		if !opts.dryRun && ctx.Err() == nil {
			prev := s.store.GetBusinessRuntimeState().HostSnapshots[srv.ID]
			if prev != nil && len(prev.Components) > 0 {
				snap.OSDistroID = prev.OSDistroID
				snap.OSDistroVersion = prev.OSDistroVersion
				snap.Components = slices.Clone(prev.Components)
			}
			_, _, _ = s.store.RecordHostDefenseSweep(snap, nil, nil)
			s.mu.Lock()
			s.lastPostureHost[srv.ID] = now
			s.mu.Unlock()
		}
		if opts.returnProbeError {
			return snap, sshErr
		}
		return snap, nil
	}

	// 2. Outside-In Pillar 1 (443 default blackhole) + Pillar 2 (public TCP port reconciliation)
	var blackhole vault.HostBlackhole443Result
	var pubReach map[int]string
	var pubVantage string

	if isPublicOrRoutableHost(srv.Host) {
		has443 := false
		var portsToCheck []int
		highRiskPortSet := make(map[int]bool)
		knownListening := make(map[int]bool, len(raw.Listening)+len(raw.DockerNATPorts))
		for _, lp := range raw.Listening {
			if lp.Port > 0 {
				knownListening[lp.Port] = true
			}
			if lp.Port == 443 && lp.PublicExposed {
				has443 = true
			}
			if strings.HasPrefix(lp.Proto, "tcp") && (lp.PublicExposed || raw.DockerNATPorts[lp.Port] != "") {
				_, isHigh := highRiskInternalPortInfo(lp.Port, lp.Process)
				if isHigh {
					highRiskPortSet[lp.Port] = true
				}
				// Prioritize high-risk ports, Docker NAT ports, and non-80/443/SSH ports
				if isHigh || raw.DockerNATPorts[lp.Port] != "" || (lp.Port != 80 && lp.Port != 443 && lp.Port != srv.Port) {
					if !slices.Contains(portsToCheck, lp.Port) {
						portsToCheck = append(portsToCheck, lp.Port)
					}
				}
			}
		}
		// Include Docker NAT ports not listed in ss (e.g. --userland-proxy=false)
		for p, ctr := range raw.DockerNATPorts {
			if p > 0 {
				knownListening[p] = true
			}
			if p == 443 {
				has443 = true
			}
			if _, isHigh := highRiskInternalPortInfo(p, ctr); isHigh {
				highRiskPortSet[p] = true
			}
			if !slices.Contains(portsToCheck, p) {
				portsToCheck = append(portsToCheck, p)
			}
		}
		// Order by security risk tier (high-risk internal -> Docker NAT -> other public TCP), then port ascending
		portPriority := func(p int) int {
			if highRiskPortSet[p] {
				return 0
			}
			if raw.DockerNATPorts[p] != "" {
				return 1
			}
			return 2
		}
		sort.Slice(portsToCheck, func(i, j int) bool {
			pi, pj := portPriority(portsToCheck[i]), portPriority(portsToCheck[j])
			if pi != pj {
				return pi < pj
			}
			return portsToCheck[i] < portsToCheck[j]
		})
		var probeWG sync.WaitGroup
		if has443 {
			probeWG.Add(1)
			go func() {
				defer probeWG.Done()
				blackhole = ProbeBlackhole443(ctx, srv.Host, allowedHosts, probeCfg, s.scriptRunner, probeSrvName, s.limiter, now)
			}()
		} else {
			blackhole = vault.HostBlackhole443Result{
				Checked:   true,
				TargetIP:  srv.Host,
				Status:    "closed",
				Detail:    "主机未监听公网 :443 端口",
				CheckedAt: &now,
			}
		}
		if len(portsToCheck) > 0 {
			probeWG.Add(1)
			go func() {
				defer probeWG.Done()
				pubReach, pubVantage = ProbePublicTCPPortsWithKnownOpen(ctx, srv.Host, portsToCheck, knownListening, allowedHosts, probeCfg, s.scriptRunner, probeSrvName, s.limiter)
			}()
		}
		probeWG.Wait()
	} else {
		blackhole = vault.HostBlackhole443Result{
			Checked:   false,
			TargetIP:  srv.Host,
			Status:    "unchecked",
			Detail:    "私网/局域网节点，已自动跳过公网 :443 黑洞与外网端口探测",
			CheckedAt: &now,
		}
	}

	durationMs := max(1, time.Since(start).Milliseconds())
	hostPolicy := s.store.GetHostAuditPolicy(srv.ID)
	snap, hostEvents := BuildHostDefenseSnapshotWithPolicy(srv, raw, blackhole, pubReach, pubVantage, hostedAssets, hostPolicy, durationMs, now)
	snap.SkippedHeavy = skipHeavy

	// Preserve previous webroot IOC findings when heavy filesystem scan was shed due to host CPU overload.
	if skipHeavy {
		prevRT := s.store.GetBusinessRuntimeState()
		if prevHost := prevRT.HostSnapshots[srv.ID]; prevHost != nil && len(prevHost.WebrootFindings) > 0 {
			snap.WebrootFindings = slices.Clone(prevHost.WebrootFindings)
		}
	}

	// Filter events by rule enablement
	enabledRules := make(map[string]bool, len(cfg.Rules))
	for _, r := range cfg.Rules {
		enabledRules[r.Kind] = r.Enabled
	}
	var activeEvents []vault.BusinessSecurityEvent
	for _, ev := range hostEvents {
		if en, ok := enabledRules[ev.RuleKind]; !ok || en {
			activeEvents = append(activeEvents, ev)
		}
	}

	statefulHostRules := map[string]bool{
		"biz_docker_bypass_firewall":      true,
		"biz_internal_port_public":        true,
		"biz_fourway_boundary_drift":      true,
		"biz_ssrf_colocation_jump":        true,
		"biz_imdsv1_exposed":              true,
		"biz_egress_unrestricted":         true,
		"biz_privilege_inversion":         true,
		"biz_sshd_effective_weak":         true,
		"biz_container_security_baseline": true,
		"biz_systemd_sandbox_missing":     true,
		"biz_mesh_route_drift":            true,
	}
	if blackhole.Checked && blackhole.Status != "unchecked" && blackhole.Status != "error" {
		statefulHostRules["biz_443_blackhole_missing"] = true
	}
	if !skipHeavy {
		statefulHostRules["biz_webroot_ioc_or_backup"] = true
	}
	if opts.dryRun {
		return snap, nil
	}
	resolveMap := statefulHostRules
	if opts.suppressStatefulClose {
		resolveMap = nil
	}
	triggered, resolved, _ := s.store.RecordHostDefenseSweep(snap, activeEvents, resolveMap)
	s.dispatchAlerts(cfg, triggered, resolved)

	s.mu.Lock()
	s.lastPostureHost[srv.ID] = now
	s.mu.Unlock()
	if len(snap.Components) > 0 {
		s.triggerPostHostSweepHook()
	}
	return snap, nil
}

// ReconcileHostPolicy immediately re-evaluates a host's latest cached HostDefenseSnapshot against its updated
// HostAuditPolicy in memory (no SSH roundtrip required), resolves/re-opens stateful host alerts in both
// business_runtime and AlertCenter, and re-synthesizes cross-layer attack chains.
func (s *Service) ReconcileHostPolicy(serverID string) (*vault.HostDefenseSnapshot, []vault.AttackChainFinding, error) {
	if s == nil || s.store == nil || !s.store.IsReady() {
		return nil, nil, vault.ErrVaultLocked
	}
	sid := strings.TrimSpace(serverID)
	if sid == "" {
		return nil, nil, vault.ErrInvalidInput
	}
	cfg, err := s.store.GetBusinessSettings()
	if err != nil {
		return nil, nil, err
	}
	rt := s.store.GetBusinessRuntimeState()
	prev := rt.HostSnapshots[sid]
	if prev == nil || !prev.Reachable {
		chains := s.recomputeAndDispatchAttackChains()
		return prev, chains, nil
	}

	srvPort := 22
	if servers, sErr := s.store.ListServers(); sErr == nil {
		for _, srv := range servers {
			if srv.ID == sid {
				srvPort = srv.Port
				break
			}
		}
	}

	now := time.Now().UTC()
	hostPolicy := s.store.GetHostAuditPolicy(sid)
	updatedSnap, hostEvents := EvaluateHostDefenseSnapshot(prev, srvPort, hostPolicy, now)

	enabledRules := make(map[string]bool, len(cfg.Rules))
	for _, r := range cfg.Rules {
		enabledRules[r.Kind] = r.Enabled
	}
	var activeEvents []vault.BusinessSecurityEvent
	for _, ev := range hostEvents {
		if en, ok := enabledRules[ev.RuleKind]; !ok || en {
			activeEvents = append(activeEvents, ev)
		}
	}

	statefulHostRules := map[string]bool{
		"biz_docker_bypass_firewall":      true,
		"biz_internal_port_public":        true,
		"biz_fourway_boundary_drift":      true,
		"biz_ssrf_colocation_jump":        true,
		"biz_imdsv1_exposed":              true,
		"biz_egress_unrestricted":         true,
		"biz_privilege_inversion":         true,
		"biz_sshd_effective_weak":         true,
		"biz_container_security_baseline": true,
		"biz_systemd_sandbox_missing":     true,
		"biz_mesh_route_drift":            true,
	}
	if updatedSnap.Blackhole443.Checked && updatedSnap.Blackhole443.Status != "unchecked" && updatedSnap.Blackhole443.Status != "error" {
		statefulHostRules["biz_443_blackhole_missing"] = true
	}
	if !updatedSnap.SkippedHeavy {
		statefulHostRules["biz_webroot_ioc_or_backup"] = true
	}

	triggered, resolved, recErr := s.store.RecordHostDefenseSweep(updatedSnap, activeEvents, statefulHostRules)
	if recErr != nil {
		return nil, nil, recErr
	}
	s.dispatchAlerts(cfg, triggered, resolved)
	chains := s.recomputeAndDispatchAttackChains()
	return updatedSnap, chains, nil
}

func (s *Service) inspectAssetInternal(
	ctx context.Context,
	asset vault.BusinessAsset,
	includePosture bool,
	includeActiveMutation bool,
	forceAdminAPI bool,
	allowedServerIDs []string,
) (*vault.BusinessAssetSnapshot, error) {
	return s.inspectAssetWithOpts(ctx, asset, includePosture, includeActiveMutation, forceAdminAPI, allowedServerIDs, inspectOpts{})
}

func (s *Service) inspectAssetWithOpts(
	ctx context.Context,
	asset vault.BusinessAsset,
	includePosture bool,
	includeActiveMutation bool,
	forceAdminAPI bool,
	allowedServerIDs []string,
	opts inspectOpts,
) (*vault.BusinessAssetSnapshot, error) {
	if !opts.dryRun {
		var release func()
		if opts.waitInFlight {
			var wErr error
			release, wErr = s.acquireInFlightWait(ctx, "asset:"+asset.ID)
			if wErr != nil {
				return nil, wErr
			}
		} else {
			var ok bool
			release, ok = s.acquireInFlight("asset:" + asset.ID)
			if !ok {
				rt := s.store.GetBusinessRuntimeState()
				return rt.AssetSnapshots[asset.ID], nil
			}
		}
		defer release()
	} else if opts.waitInFlight && ctx.Err() != nil {
		return nil, ctx.Err()
	}

	start := time.Now()
	now := start.UTC()
	cfg, err := s.store.GetBusinessSettings()
	if err != nil {
		return nil, err
	}
	servers, _ := s.store.ListServers()
	srvByID := make(map[string]vault.ServerView, len(servers))
	for _, srv := range servers {
		srvByID[srv.ID] = srv
	}
	primarySrv := srvByID[asset.ServerID]
	allowedHosts := buildAllowedProbeTargetSet(servers, cfg.Assets)
	prevCursor := s.store.GetBusinessLogCursor(asset.ID)

	// Host CPU overload shedding protection
	skipHeavy := false
	hostCPU := 0.0
	if asset.ServerID != "" {
		if cpu, known := s.store.GetLatestHostCPUPercent(asset.ServerID); known {
			hostCPU = cpu
			if cpu >= cfg.OverloadCPUThreshold {
				skipHeavy = true
			}
		}
	}

	prevSnap := s.store.GetBusinessRuntimeState().AssetSnapshots[asset.ID]

	// Specialist path for kind == "newapi" (100% legacy NewAPI parity + defense-in-depth posture!)
	if asset.Kind == vault.BusinessKindNewAPI {
		snap, sshOK, err := s.inspectNewAPIAsset(ctx, asset, primarySrv, cfg, allowedHosts, prevCursor, prevSnap, includePosture, includeActiveMutation, forceAdminAPI, skipHeavy, hostCPU, start, now, opts)
		if !opts.dryRun && err == nil {
			activePolled := includeActiveMutation && (snap == nil || !snap.Site.Configured || snap.Site.Reachable)
			s.markAssetPolled(asset.ID, now, includePosture && sshOK, activePolled)
		}
		return snap, err
	}

	// General path for web_api, private_admin, cms_edge, tunnel_mesh, data_internal, retired
	var site vault.BusinessSiteProbeStatus
	if asset.SiteURL != "" && asset.Kind != vault.BusinessKindRetired {
		site = ProbeBusinessSite(ctx, s.httpClient, asset, primarySrv.Host, allowedHosts, cfg, includePosture, s.limiter, now)
		if len(site.CertSANs) > 0 {
			site.CertSANCrossGroup = AuditCertSANIsolation(asset, site.CertSANs, cfg.Assets)
		}
	}

	var activeMutations []vault.ActiveMutationProbeResult
	activeMutProbeFailed := false
	if includeActiveMutation && site.Configured && site.Reachable && asset.Kind != vault.BusinessKindRetired {
		activeMutations, activeMutProbeFailed = runActiveMutationProbesDetailed(ctx, s.httpClient, asset, allowedHosts, cfg, s.limiter)
	}

	var retiredAud *vault.RetiredAssetAuditResult
	if asset.Kind == vault.BusinessKindRetired {
		hostListen := make(map[int]bool)
		if asset.ServerID != "" {
			if monSnaps := s.store.GetLatestMonitorSnapshots(); monSnaps[asset.ServerID] != nil {
				for _, lp := range monSnaps[asset.ServerID].ListeningPorts {
					hostListen[lp.Port] = true
				}
			}
		}
		ra := ProbeRetiredTargets(ctx, s.httpClient, asset, hostListen, allowedHosts, cfg, s.limiter)
		retiredAud = &ra
	}

	var stdout string
	var sshErr error
	sshRan := false
	if asset.ServerID != "" && s.scriptRunner != nil && asset.Kind != vault.BusinessKindRetired {
		sshRan = true
		script := BuildGenericAssetInspectionScript(asset, prevCursor, cfg.MaxLogLinesPerSweep, includePosture, skipHeavy)
		out, _, _, runErr := s.scriptRunner(ctx, asset.ServerID, script, 20*time.Second)
		if runErr != nil {
			sshErr = runErr
		} else {
			stdout = out
		}
	}

	// Cross-node Peer Client inspection for Tunnel/Mesh assets (e.g. OpenWrt frpc)
	var peerOutputs map[string]string
	peerAllOK := true
	if asset.Kind == vault.BusinessKindTunnelMesh && len(asset.PeerServerIDs) > 0 && s.scriptRunner != nil {
		peerOutputs = make(map[string]string, len(asset.PeerServerIDs))
		peerScript := BuildPeerTunnelClientScript(asset.TunnelClientConfigPath)
		for _, pid := range asset.PeerServerIDs {
			if len(allowedServerIDs) > 0 && !slices.Contains(allowedServerIDs, pid) {
				peerAllOK = false
				continue
			}
			peerSrv, ok := srvByID[pid]
			if !ok {
				continue
			}
			if pout, _, _, pErr := s.scriptRunner(ctx, pid, peerScript, 15*time.Second); pErr == nil {
				peerOutputs[peerSrv.Name] = pout
			} else {
				peerAllOK = false
			}
		}
	}

	durationMs := max(1, time.Since(start).Milliseconds())
	snap, nextCursor, events := EvaluateGenericAsset(
		asset, primarySrv.Name, primarySrv.Host, cfg, site, activeMutations, retiredAud,
		stdout, peerOutputs, prevCursor, includePosture, durationMs, now,
	)
	snap.HostCPUPercent = hostCPU
	if sshErr != nil {
		snap.Error = "远端主机采集受限: " + sshErr.Error()
	}
	if skipHeavy {
		snap.LoadSheddingActive = true
		snap.LoadSheddingReason = fmt.Sprintf("宿主机 CPU %.1f%% >= 过载阈值 %.0f%%，已跳过重型日志扫描", hostCPU, cfg.OverloadCPUThreshold)
	}

	// Carry forward slow-tier posture & active-mutation results on fast ticks (or transient SSH / probe errors)
	// so UI posture panels, DefenseScore, and AttackChains never disappear between slow sweeps!
	if prevSnap != nil {
		carrySlowTierSnapshot(snap, prevSnap, asset, includePosture, includeActiveMutation && !activeMutProbeFailed, sshErr != nil)
	}
	// If PrivateAdmin fast tick had no fresh GatewayAudit but carried one forward, re-sync AdminAudit rate-limit detection.
	if asset.Kind == vault.BusinessKindPrivateAdmin && !includePosture && snap.GatewayAudit != nil && snap.AdminAudit != nil && snap.GatewayAudit.RateLimitDetected && !snap.AdminAudit.RateLimitConfigured {
		snap.AdminAudit = analyzePrivateAdminPosture(asset, snap.Site, snap.GatewayAudit)
		// Drop false biz_private_admin_exposed if carrying forward GatewayAudit satisfied all hardening controls
		if len(snap.AdminAudit.MissingHardening) == 0 {
			events = slices.DeleteFunc(events, func(ev vault.BusinessSecurityEvent) bool {
				return ev.RuleKind == "biz_private_admin_exposed"
			})
		}
	}

	pt := &vault.BusinessSamplePoint{
		Timestamp:     now,
		SiteOK:        !site.Configured || (site.Reachable && site.APIStatusOK && (!asset.CheckHomepage || site.HomepageOK)),
		RuntimeOK:     snap.FaultDomain != vault.BusinessFaultContainerDown && snap.FaultDomain != vault.BusinessFaultServiceDown,
		SiteLatencyMs: site.LatencyMs,
		LoopLatencyMs: snap.Loopback.LatencyMs,
		Requests:      snap.WindowRequests,
		AttackHits:    snap.WindowAttackHits,
		Status4xx:     snap.Window4xx,
		Status5xx:     snap.Window5xx,
		Status429:     snap.Window429,
		PortAttempts:  snap.WindowPortAttempts,
		ThreatScore:   snap.ThreatScore,
		DefenseScore:  snap.DefenseScore,
	}

	// Only auto-resolve stateful rules that were ACTUALLY evaluated on this sweep!
	statefulAssetRules := map[string]bool{}
	if site.Configured {
		statefulAssetRules["biz_site_down"] = true
		if site.Reachable {
			statefulAssetRules["biz_site_slow"] = true
			statefulAssetRules["biz_error_stacktrace_leak"] = true
			if site.TLSEnabled && site.TLSExpiryAt != nil {
				statefulAssetRules["biz_tls_expiring"] = true
			}
			if len(site.CertSANs) > 0 {
				statefulAssetRules["biz_cert_san_cross_group"] = true
			}
		}
	}
	if asset.Kind == vault.BusinessKindRetired && retiredAud != nil && retiredAud.Checked {
		statefulAssetRules["biz_retired_resurrected"] = true
	}
	if sshRan && sshErr == nil {
		statefulAssetRules["biz_runtime_down"] = true
	}
	activeMutationClean := includeActiveMutation && !activeMutProbeFailed && site.Configured && site.Reachable
	if includePosture {
		if site.Configured && site.Reachable {
			statefulAssetRules["biz_cdn_origin_bypass"] = true
			statefulAssetRules["biz_http_cleartext_open"] = true
			if !sshRan || sshErr == nil {
				statefulAssetRules["biz_tls_weak_or_0rtt"] = true
			}
		}
		if !sshRan || sshErr == nil {
			statefulAssetRules["biz_cms_hardening_risk"] = true
			statefulAssetRules["biz_webroot_ioc_or_backup"] = true
			if snap.GatewayAudit != nil && snap.GatewayAudit.TrustedProxyAudit != nil && snap.GatewayAudit.TrustedProxyAudit.Checked {
				statefulAssetRules["biz_trusted_proxies_mismatch"] = true
			}
			hasCarriedNonXFFBypass := !activeMutationClean && snap.GatewayAudit != nil && hasNonXFFMutationBypass(snap.GatewayAudit.ActiveMutationResults)
			if !hasCarriedNonXFFBypass && !activeMutProbeFailed {
				statefulAssetRules["biz_gateway_bypass_risk"] = true
			}
			hasCarriedXFFMutation := !activeMutationClean && snap.GatewayAudit != nil && hasMutationBypassKind(snap.GatewayAudit.ActiveMutationResults, "xff_spoof")
			if !hasCarriedXFFMutation && !activeMutProbeFailed {
				statefulAssetRules["biz_gateway_xff_spoof"] = true
			}
		}
	} else if activeMutationClean {
		// Active-mutation-only sweep on reachable site: auto-resolve mutation alerts if white-box config
		// does not carry unresolved white-box findings for the same rule.
		wbHasBypass := snap.GatewayAudit != nil && (snap.GatewayAudit.UploadExecRisk ||
			len(snap.GatewayAudit.SensitivePathsUnblocked) > 0 ||
			len(snap.GatewayAudit.CaseInsensitiveBypassRisk) > 0 ||
			len(snap.GatewayAudit.BaotaOverwriteRisk) > 0)
		if !wbHasBypass {
			statefulAssetRules["biz_gateway_bypass_risk"] = true
		}
		wbHasXFF := snap.GatewayAudit != nil && snap.GatewayAudit.XFFAppendRisk
		if !wbHasXFF {
			statefulAssetRules["biz_gateway_xff_spoof"] = true
		}
	}
	if asset.Kind == vault.BusinessKindPrivateAdmin && (!site.Configured || (site.Reachable && (includePosture || !sshRan || prevSnap == nil || prevSnap.GatewayAudit == nil))) {
		statefulAssetRules["biz_private_admin_exposed"] = true
	}
	if asset.Kind == vault.BusinessKindTunnelMesh && sshRan && sshErr == nil {
		statefulAssetRules["biz_mesh_route_drift"] = true
		if peerAllOK {
			statefulAssetRules["biz_tunnel_crypto_missing"] = true
			statefulAssetRules["biz_tunnel_policy_or_zombie"] = true
		}
	}

	if opts.dryRun {
		if opts.returnProbeError && sshErr != nil {
			return snap, sshErr
		}
		return snap, nil
	}
	if ctx.Err() != nil && sshErr != nil {
		if opts.returnProbeError {
			return snap, sshErr
		}
		return snap, nil
	}
	resolveMap := statefulAssetRules
	if opts.suppressStatefulClose {
		resolveMap = nil
	}
	triggered, resolved, _ := s.store.RecordBusinessAssetSweep(snap, pt, nextCursor, events, resolveMap)
	s.dispatchAlerts(cfg, triggered, resolved)
	activePolled := includeActiveMutation && !activeMutProbeFailed && (!site.Configured || site.Reachable)
	s.markAssetPolled(asset.ID, now, includePosture && sshErr == nil, activePolled)
	if snap.CMSAudit != nil && (snap.CMSAudit.CoreVersion != "" || len(snap.CMSAudit.PluginVersions) > 0) {
		s.triggerPostHostSweepHook()
	}
	if opts.returnProbeError && sshErr != nil {
		return snap, sshErr
	}
	return snap, nil
}

func (s *Service) inspectNewAPIAsset(
	ctx context.Context,
	asset vault.BusinessAsset,
	primarySrv vault.ServerView,
	cfg vault.BusinessSettings,
	allowedHosts map[string]bool,
	prevCursor vault.NewAPILogCursor,
	prevSnap *vault.BusinessAssetSnapshot,
	includePosture bool,
	includeActiveMutation bool,
	forceAdminAPI bool,
	skipHeavy bool,
	hostCPU float64,
	start time.Time,
	now time.Time,
	opts inspectOpts,
) (*vault.BusinessAssetSnapshot, bool, error) {
	legacyInst := asset.ToLegacyNewAPIInstance(cfg.GlobalHTTPProxyURL)

	ruleEnabled := func(kind string) bool {
		for _, r := range cfg.Rules {
			if r.Kind == kind {
				return r.Enabled
			}
		}
		return true
	}

	// Convert BusinessSettings -> legacy NewAPISettings for NewAPI specialist evaluation
	legacyRules := make([]vault.NewAPIRule, 0, 20)
	for _, r := range cfg.Rules {
		if strings.HasPrefix(r.Kind, "newapi_") {
			legacyRules = append(legacyRules, vault.NewAPIRule{
				Kind:              r.Kind,
				Category:          r.Category,
				Name:              r.Name,
				Description:       r.Description,
				Unit:              r.Unit,
				Enabled:           r.Enabled,
				StateBased:        r.StateBased,
				LowerIsWorse:      r.LowerIsWorse,
				WarningThreshold:  r.WarningThreshold,
				CriticalThreshold: r.CriticalThreshold,
				WindowMinutes:     r.WindowMinutes,
			})
		}
	}
	legacyCfg := vault.NewAPISettings{
		Enabled:              cfg.Enabled,
		IntervalSec:          cfg.IntervalSec,
		AdminAPIIntervalSec:  cfg.AdminAPIIntervalSec,
		MaxLogLinesPerSweep:  cfg.MaxLogLinesPerSweep,
		OverloadCPUThreshold: cfg.OverloadCPUThreshold,
		TrustedIPs:           cfg.TrustedIPs,
		TrustedCDNCIDRs:      cfg.TrustedCDNCIDRs,
		CCIgnorePaths:        cfg.CCIgnorePaths,
		Rules:                legacyRules,
	}

	// 1. Run proven NewAPI host collector (+ reverse-proxy & TRUSTED_PROXIES white-box posture section on posture sweeps)
	var hostRes *newapi.HostInspectionResult
	nextCursor := prevCursor
	var sshErr error
	var rawHostStdout string
	if asset.ServerID != "" && s.scriptRunner != nil {
		script := newapi.BuildInspectionScript(legacyInst, prevCursor, cfg.MaxLogLinesPerSweep, skipHeavy)
		if includePosture {
			script += "\n" + BuildGatewayAuditSnippet(asset)
		}
		stdout, _, _, runErr := s.scriptRunner(ctx, asset.ServerID, script, 22*time.Second)
		if runErr != nil {
			sshErr = runErr
		} else {
			rawHostStdout = stdout
			hostRes, nextCursor = newapi.ParseInspectionOutput(stdout, legacyInst, prevCursor, now)
			if hostRes != nil {
				hostRes.SkippedHeavy = skipHeavy
			}
		}
	}

	// 1b. Silent auto-backfill empty SiteURL / LoopbackURL / AccessLogPath / Proxy fields from verified host telemetry.
	// Local reverse-proxy vhost discovery strictly takes precedence over /api/status server_address so shared-DB or
	// CDN front-end server_address values never hijack the host's own reverse-proxy domain.
	if !opts.dryRun && hostRes != nil && sshErr == nil {
		patch := vault.NewAPIAssetAutoFillPatch{}
		if asset.LoopbackURL == "" && hostRes.Loopback.APIStatusOK && hostRes.Loopback.URL != "" {
			patch.LoopbackURL = hostRes.Loopback.URL
			patch.ContainerPort = hostRes.DetectedHostPort
		}
		if asset.AccessLogPath == "" && hostRes.ResolvedLogPath != "" {
			patch.AccessLogPath = hostRes.ResolvedLogPath
		}
		if asset.SiteURL == "" && asset.ServerID != "" && s.scriptRunner != nil {
			if discOut, _, _, dErr := s.scriptRunner(ctx, asset.ServerID, BuildFullStackDiscoveryScript(), 12*time.Second); dErr == nil {
				for _, c := range ParseFullStackDiscoveryOutput(primarySrv, discOut, now) {
					if c.Kind == vault.BusinessKindNewAPI &&
						(asset.ContainerName == "" || strings.EqualFold(c.ContainerName, asset.ContainerName)) {
						if c.InferredSiteURL != "" {
							patch.SiteURL = c.InferredSiteURL
							patch.Domains = c.Domains
						}
						if patch.LoopbackURL == "" && c.InferredLoopbackURL != "" {
							patch.LoopbackURL = c.InferredLoopbackURL
							if patch.ContainerPort <= 0 {
								patch.ContainerPort = c.DetectedPort
							}
						}
						if patch.ReverseProxyType == "" && c.InferredProxy != "" {
							patch.ReverseProxyType = c.InferredProxy
						}
						if patch.ProxyConfigPath == "" && c.InferredConfigPath != "" {
							patch.ProxyConfigPath = c.InferredConfigPath
						}
						if patch.AccessLogPath == "" && c.InferredLogPath != "" {
							patch.AccessLogPath = c.InferredLogPath
						}
						break
					}
				}
			}
		}
		if asset.SiteURL == "" && patch.SiteURL == "" && newapi.IsPublicExternalSiteURL(hostRes.InferredServerAddr) {
			patch.SiteURL = hostRes.InferredServerAddr
			if u, uErr := url.Parse(hostRes.InferredServerAddr); uErr == nil {
				if h := strings.ToLower(strings.TrimSpace(u.Hostname())); h != "" {
					patch.Domains = []string{h}
				}
			}
		}
		if wrote, updated := s.store.BackfillNewAPIAssetAutoFields(asset.ID, patch); wrote {
			asset = updated
			legacyInst = asset.ToLegacyNewAPIInstance(cfg.GlobalHTTPProxyURL)
			for _, d := range asset.Domains {
				if clean := strings.ToLower(strings.TrimSpace(d)); clean != "" {
					if allowedHosts == nil {
						allowedHosts = make(map[string]bool)
					}
					allowedHosts[clean] = true
				}
			}
			if asset.SiteURL != "" {
				if u, uErr := url.Parse(asset.SiteURL); uErr == nil {
					if h := strings.ToLower(strings.TrimSpace(u.Hostname())); h != "" {
						if allowedHosts == nil {
							allowedHosts = make(map[string]bool)
						}
						allowedHosts[h] = true
					}
				}
			}
		}
	}

	// 2. Run enhanced Business Outside-In Site Probe (TLS/SAN/CDN/HTTP80/WeakTLS + /api/status)
	bizSite := ProbeBusinessSite(ctx, s.httpClient, asset, primarySrv.Host, allowedHosts, cfg, includePosture, s.limiter, now)
	if len(bizSite.CertSANs) > 0 {
		bizSite.CertSANCrossGroup = AuditCertSANIsolation(asset, bizSite.CertSANs, cfg.Assets)
	}
	legacySite := vault.NewAPISiteProbeStatus{
		Configured:  bizSite.Configured,
		URL:         bizSite.URL,
		Reachable:   bizSite.Reachable,
		StatusCode:  bizSite.StatusCode,
		LatencyMs:   bizSite.LatencyMs,
		TLSEnabled:  bizSite.TLSEnabled,
		TLSValid:    bizSite.TLSValid,
		TLSExpiryAt: bizSite.TLSExpiryAt,
		TLSDaysLeft: bizSite.TLSDaysLeft,
		TLSIssuer:   bizSite.TLSIssuer,
		APIStatusOK: bizSite.APIStatusOK,
		APIVersion:  bizSite.APIVersion,
		SystemName:  bizSite.SystemName,
		HomepageOK:  bizSite.HomepageOK,
		Error:       bizSite.Error,
		CheckedAt:   bizSite.CheckedAt,
	}

	// 3. Optional NewAPI Admin Business Telemetry (quota burn, user register surge, channels) — skipped under overload!
	var bizTel vault.NewAPIBusinessTelemetry
	var cachedBizDisplay *vault.NewAPIBusinessTelemetry
	adminPolled := false
	if skipHeavy {
		if prevSnap != nil && prevSnap.NewAPIBusiness.Enabled {
			cp := prevSnap.NewAPIBusiness
			cachedBizDisplay = &cp
		}
		// Keep PolledAt == nil when not freshly polled so cached Admin API telemetry does NOT
		// re-fire already-resolved alerts on every 60s fast tick.
		bizTel = vault.NewAPIBusinessTelemetry{
			Enabled:       strings.TrimSpace(legacyInst.AdminToken) != "",
			BaselineQuota: prevCursor.BaselineQuotaAvg,
		}
	} else {
		bizTel, nextCursor, adminPolled = newapi.PollBusinessTelemetry(ctx, s.httpClient, legacyInst, nextCursor, cfg.AdminAPIIntervalSec, now, forceAdminAPI)
		if !adminPolled {
			if prevSnap != nil && prevSnap.NewAPIBusiness.Enabled {
				cp := prevSnap.NewAPIBusiness
				cachedBizDisplay = &cp
			}
			bizTel.PolledAt = nil
		}
	}

	// 4. Evaluate all 19 NewAPI specialist rules via existing proven detector
	durationMs := max(1, time.Since(start).Milliseconds())
	loadShedReason := ""
	if skipHeavy {
		loadShedReason = fmt.Sprintf("宿主机 CPU %.1f%% >= 过载阈值 %.0f%%，已跳过重型日志扫描", hostCPU, cfg.OverloadCPUThreshold)
	}
	srvMeta := vault.ServerConfig{
		ID:   primarySrv.ID,
		Name: primarySrv.Name,
		Host: primarySrv.Host,
		Port: primarySrv.Port,
	}
	naSnap, _, naEvents := newapi.EvaluateInspection(legacyInst, srvMeta, legacyCfg, hostRes, legacySite, bizTel, skipHeavy, loadShedReason, hostCPU, durationMs, now)

	snap := &vault.BusinessAssetSnapshot{
		AssetID:            asset.ID,
		AssetName:          asset.Name,
		Kind:               vault.BusinessKindNewAPI,
		SensitivityGroup:   asset.SensitivityGroup,
		ServerID:           asset.ServerID,
		ServerName:         primarySrv.Name,
		ServerHost:         primarySrv.Host,
		CollectedAt:        now,
		CollectDurationMs:  durationMs,
		ThreatLevel:        vault.BusinessThreatLevel(naSnap.ThreatLevel),
		ThreatScore:        naSnap.ThreatScore,
		DefenseScore:       max(0, 100-naSnap.ThreatScore),
		FaultDomain:        vault.BusinessFaultDomain(naSnap.FaultDomain),
		FaultSummary:       naSnap.FaultSummary,
		Container:          naSnap.Container,
		Site:               bizSite,
		Loopback:           naSnap.Loopback,
		LogSourceUsed:      naSnap.LogSourceUsed,
		ResolvedLogPath:    naSnap.ResolvedLogPath,
		LinesScanned:       naSnap.LinesScanned,
		WindowRequests:     naSnap.WindowRequests,
		Window4xx:          naSnap.Window4xx,
		Window5xx:          naSnap.Window5xx,
		Window429:          naSnap.Window429,
		WindowAttackHits:   naSnap.WindowAttackHits,
		WindowLoginFail:    naSnap.WindowLoginFail,
		WindowAPIKeyFail:   naSnap.WindowAPIKeyFail,
		WindowScanHits:     naSnap.WindowScanHits,
		WindowPortAttempts: naSnap.WindowPortAttempts,
		TopAttackers:       naSnap.TopAttackers,
		TopTargets:         naSnap.TopTargets,
		SensitivePorts:     naSnap.SensitivePorts,
		NewAPIBusiness:     naSnap.Business,
		LoadSheddingActive: naSnap.LoadSheddingActive,
		LoadSheddingReason: naSnap.LoadSheddingReason,
		HostCPUPercent:     hostCPU,
	}
	if !adminPolled && cachedBizDisplay != nil {
		snap.NewAPIBusiness = *cachedBizDisplay
	}
	if includePosture {
		t := now
		snap.PostureCollectedAt = &t
	}
	if sshErr != nil {
		snap.Error = sshErr.Error()
	}

	// Convert NewAPI specialist events into unified BusinessSecurityEvents
	var events []vault.BusinessSecurityEvent
	for _, ev := range naEvents {
		events = append(events, vault.BusinessSecurityEvent{
			DedupKey:         fmt.Sprintf("biz|%s|%s", asset.ID, ev.RuleKind),
			Scope:            "business",
			Layer:            "cross_layer",
			AssetID:          asset.ID,
			AssetName:        asset.Name,
			AssetKind:        vault.BusinessKindNewAPI,
			SensitivityGroup: asset.SensitivityGroup,
			ServerID:         asset.ServerID,
			ServerName:       primarySrv.Name,
			Category:         mapNewAPICategory(ev.Category),
			RuleKind:         ev.RuleKind,
			RuleName:         ev.RuleName,
			Severity:         ev.Severity,
			Status:           ev.Status,
			Title:            ev.Title,
			Summary:          ev.Summary,
			MetricText:       ev.MetricText,
			ThresholdText:    ev.ThresholdText,
			DataSource:       ev.DataSource,
			SourceIPs:        ev.SourceIPs,
			TargetPaths:      ev.TargetPaths,
			TargetPorts:      ev.TargetPorts,
			HitCount:         ev.HitCount,
			EvidenceSamples:  ev.EvidenceSamples,
			FirstSeenAt:      ev.FirstSeenAt,
			LastSeenAt:       ev.LastSeenAt,
		})
	}

	// 5. Layer additional defense-in-depth findings (respecting cfg.Rules enablement!)
	if len(bizSite.CertSANCrossGroup) > 0 && ruleEnabled("biz_cert_san_cross_group") {
		events = append(events, vault.BusinessSecurityEvent{
			DedupKey:         fmt.Sprintf("biz|%s|biz_cert_san_cross_group", asset.ID),
			Scope:            "business",
			Layer:            "outside_in",
			AssetID:          asset.ID,
			AssetName:        asset.Name,
			AssetKind:        vault.BusinessKindNewAPI,
			SensitivityGroup: asset.SensitivityGroup,
			ServerID:         asset.ServerID,
			ServerName:       primarySrv.Name,
			Category:         "anti_osint",
			RuleKind:         "biz_cert_san_cross_group",
			RuleName:         "TLS 证书 SAN 跨敏感度分组混签",
			Severity:         vault.SeverityWarning,
			Status:           vault.AlertStatusFiring,
			Title:            "NewAPI 业务证书 SAN 跨敏感度分组混签",
			Summary:          strings.Join(bizSite.CertSANCrossGroup, "；"),
			DataSource:       "site_probe",
			ChokePoint:       "为核心生产 NewAPI 与边缘站/管理面拆分独立证书",
			HitCount:         1,
			EvidenceSamples:  bizSite.CertSANCrossGroup,
			FirstSeenAt:      now,
			LastSeenAt:       now,
		})
		snap.DefenseScore = max(0, snap.DefenseScore-12)
	}
	if bizSite.OriginDirect != nil && bizSite.OriginDirect.DirectBypass && ruleEnabled("biz_cdn_origin_bypass") {
		events = append(events, vault.BusinessSecurityEvent{
			DedupKey:         fmt.Sprintf("biz|%s|biz_cdn_origin_bypass", asset.ID),
			Scope:            "business",
			Layer:            "outside_in",
			AssetID:          asset.ID,
			AssetName:        asset.Name,
			AssetKind:        vault.BusinessKindNewAPI,
			SensitivityGroup: asset.SensitivityGroup,
			ServerID:         asset.ServerID,
			ServerName:       primarySrv.Name,
			Category:         "anti_osint",
			RuleKind:         "biz_cdn_origin_bypass",
			RuleName:         "CDN/WAF 源站 IP 可携带 Host 头直连绕过",
			Severity:         vault.SeverityCritical,
			Status:           vault.AlertStatusFiring,
			Title:            "NewAPI 源站可绕过 CDN/WAF 直连",
			Summary:          bizSite.OriginDirect.Detail,
			DataSource:       "origin_direct_probe",
			ChokePoint:       "源站仅放行 CDN 回源网段或开启 Authenticated Origin Pulls",
			HitCount:         1,
			EvidenceSamples:  []string{bizSite.OriginDirect.Detail},
			FirstSeenAt:      now,
			LastSeenAt:       now,
		})
		snap.DefenseScore = max(0, snap.DefenseScore-25)
	}
	if bizSite.WeakTLSDetected && ruleEnabled("biz_tls_weak_or_0rtt") {
		events = append(events, vault.BusinessSecurityEvent{
			DedupKey:         fmt.Sprintf("biz|%s|biz_tls_weak_or_0rtt", asset.ID),
			Scope:            "business",
			Layer:            "outside_in",
			AssetID:          asset.ID,
			AssetName:        asset.Name,
			AssetKind:        vault.BusinessKindNewAPI,
			SensitivityGroup: asset.SensitivityGroup,
			ServerID:         asset.ServerID,
			ServerName:       primarySrv.Name,
			Category:         "gateway_tls",
			RuleKind:         "biz_tls_weak_or_0rtt",
			RuleName:         "弱 TLS 协议/套件告警",
			Severity:         vault.SeverityWarning,
			Status:           vault.AlertStatusFiring,
			Title:            "NewAPI 站点检测到过时弱 TLS 协议或弱加密套件",
			Summary:          bizSite.WeakTLSDetail,
			DataSource:       "site_probe",
			ChokePoint:       "在反代禁用 TLSv1/TLSv1.1 与 3DES/RC4/CBC 弱套件，仅保留 TLSv1.2 TLSv1.3",
			HitCount:         1,
			EvidenceSamples:  []string{bizSite.WeakTLSDetail},
			FirstSeenAt:      now,
			LastSeenAt:       now,
		})
		snap.DefenseScore = max(0, snap.DefenseScore-12)
	}
	if bizSite.HTTP80CleartextOpen && ruleEnabled("biz_http_cleartext_open") {
		events = append(events, vault.BusinessSecurityEvent{
			DedupKey:         fmt.Sprintf("biz|%s|biz_http_cleartext_open", asset.ID),
			Scope:            "business",
			Layer:            "outside_in",
			AssetID:          asset.ID,
			AssetName:        asset.Name,
			AssetKind:        vault.BusinessKindNewAPI,
			SensitivityGroup: asset.SensitivityGroup,
			ServerID:         asset.ServerID,
			ServerName:       primarySrv.Name,
			Category:         "gateway_tls",
			RuleKind:         "biz_http_cleartext_open",
			RuleName:         "明文 HTTP :80 未强制跳转/拒绝",
			Severity:         vault.SeverityWarning,
			Status:           vault.AlertStatusFiring,
			Title:            "NewAPI 明文 HTTP :80 直接返回内容未跳转 HTTPS",
			Summary:          fmt.Sprintf("访问 http://%s 直接返回 HTTP 2xx，存在 API Key 明文窃听风险", firstOrEmpty(asset.Domains)),
			DataSource:       "site_probe",
			ChokePoint:       "将 :80 301 跳转至 HTTPS 或直接返回 444",
			TargetPorts:      []int{80},
			HitCount:         1,
			FirstSeenAt:      now,
			LastSeenAt:       now,
		})
		snap.DefenseScore = max(0, snap.DefenseScore-12)
	}
	if bizSite.StackTraceLeaked && ruleEnabled("biz_error_stacktrace_leak") {
		events = append(events, vault.BusinessSecurityEvent{
			DedupKey:         fmt.Sprintf("biz|%s|biz_error_stacktrace_leak", asset.ID),
			Scope:            "business",
			Layer:            "outside_in",
			AssetID:          asset.ID,
			AssetName:        asset.Name,
			AssetKind:        vault.BusinessKindNewAPI,
			SensitivityGroup: asset.SensitivityGroup,
			ServerID:         asset.ServerID,
			ServerName:       primarySrv.Name,
			Category:         "app_admin",
			RuleKind:         "biz_error_stacktrace_leak",
			RuleName:         "应用响应泄露内部堆栈/调试信息",
			Severity:         vault.SeverityWarning,
			Status:           vault.AlertStatusFiring,
			Title:            "NewAPI 响应泄露内部异常堆栈或调试指纹",
			Summary:          "外部拨测响应体包含后端框架堆栈或调试页特征",
			DataSource:       "site_probe",
			ChokePoint:       "关闭 Debug 输出并在反代统一拦截异常页",
			HitCount:         1,
			FirstSeenAt:      now,
			LastSeenAt:       now,
		})
		snap.DefenseScore = max(0, snap.DefenseScore-12)
	}
	var muts []vault.ActiveMutationProbeResult
	mutProbeFailed := false
	if includeActiveMutation && bizSite.Configured && bizSite.Reachable {
		muts, mutProbeFailed = runActiveMutationProbesDetailed(ctx, s.httpClient, asset, allowedHosts, cfg, s.limiter)
		if !mutProbeFailed {
			t := now
			snap.ActiveProbeAt = &t
		}
	}
	if includePosture || len(muts) > 0 {
		gw, tpAud := ParseAndEvaluateGatewaySection(asset, rawHostStdout, muts)
		if gw == nil && includeActiveMutation && !mutProbeFailed && bizSite.Configured && bizSite.Reachable {
			gw = &vault.GatewayAuditResult{
				Checked:               true,
				ProxyType:             asset.ReverseProxyType,
				ActiveMutationResults: muts,
			}
		}
		if gw != nil {
			snap.GatewayAudit = gw
			if tpAud != nil && len(tpAud.Issues) > 0 && ruleEnabled("biz_trusted_proxies_mismatch") {
				sev := vault.SeverityWarning
				if tpAud.WildcardRisk {
					sev = vault.SeverityCritical
					snap.DefenseScore = max(0, snap.DefenseScore-24)
				} else {
					snap.DefenseScore = max(0, snap.DefenseScore-12)
				}
				events = append(events, vault.BusinessSecurityEvent{
					DedupKey:         fmt.Sprintf("biz|%s|biz_trusted_proxies_mismatch", asset.ID),
					Scope:            "business",
					Layer:            "cross_layer",
					AssetID:          asset.ID,
					AssetName:        asset.Name,
					AssetKind:        vault.BusinessKindNewAPI,
					SensitivityGroup: asset.SensitivityGroup,
					ServerID:         asset.ServerID,
					ServerName:       primarySrv.Name,
					Category:         "gateway_tls",
					RuleKind:         "biz_trusted_proxies_mismatch",
					RuleName:         "后端 TRUSTED_PROXIES 与反代/Docker 网桥不对齐",
					Severity:         sev,
					Status:           vault.AlertStatusFiring,
					Title:            "NewAPI 后端 TRUSTED_PROXIES 配置异常",
					Summary:          strings.Join(tpAud.Issues, "；"),
					DataSource:       "trusted_proxies_audit",
					ChokePoint:       "将 NewAPI 容器 TRUSTED_PROXIES 精确收紧为反代回环或 Docker 网桥 CIDR（严禁 0.0.0.0/0 或 *）",
					HitCount:         1,
					EvidenceSamples:  tpAud.Issues,
					FirstSeenAt:      now,
					LastSeenAt:       now,
				})
			}
			if (gw.XFFAppendRisk || hasMutationBypassKind(muts, "xff_spoof")) && ruleEnabled("biz_gateway_xff_spoof") {
				events = append(events, vault.BusinessSecurityEvent{
					DedupKey:         fmt.Sprintf("biz|%s|biz_gateway_xff_spoof", asset.ID),
					Scope:            "business",
					Layer:            "cross_layer",
					AssetID:          asset.ID,
					AssetName:        asset.Name,
					AssetKind:        vault.BusinessKindNewAPI,
					SensitivityGroup: asset.SensitivityGroup,
					ServerID:         asset.ServerID,
					ServerName:       primarySrv.Name,
					Category:         "gateway_tls",
					RuleKind:         "biz_gateway_xff_spoof",
					RuleName:         "反代真实 IP 链 XFF 伪造风险",
					Severity:         vault.SeverityCritical,
					Status:           vault.AlertStatusFiring,
					Title:            "检测到 NewAPI 反代 X-Forwarded-For 伪造绕过风险",
					Summary:          "反代配置拼接 $proxy_add_x_forwarded_for 或伪造 XFF 头可绕过限流，请强制覆写 X-Forwarded-For 为 $remote_addr",
					DataSource:       "gateway_audit",
					ChokePoint:       "边缘反代强制覆写 X-Forwarded-For 为 $remote_addr 并校准 TRUSTED_PROXIES",
					HitCount:         1,
					EvidenceSamples:  gw.Issues,
					FirstSeenAt:      now,
					LastSeenAt:       now,
				})
				snap.DefenseScore = max(0, snap.DefenseScore-24)
			}
			var bypassSamples []string
			for _, m := range muts {
				if m.Bypassed && m.Kind != "xff_spoof" {
					bypassSamples = append(bypassSamples, m.Detail)
				}
			}
			if len(gw.SensitivePathsUnblocked) > 0 {
				bypassSamples = append(bypassSamples, "未在反代拦截敏感路径: "+strings.Join(gw.SensitivePathsUnblocked, ", "))
			}
			if len(gw.CaseInsensitiveBypassRisk) > 0 {
				bypassSamples = append(bypassSamples, gw.CaseInsensitiveBypassRisk...)
			}
			if len(gw.BaotaOverwriteRisk) > 0 {
				bypassSamples = append(bypassSamples, gw.BaotaOverwriteRisk...)
			}
			if len(bypassSamples) > 0 && ruleEnabled("biz_gateway_bypass_risk") {
				events = append(events, vault.BusinessSecurityEvent{
					DedupKey:         fmt.Sprintf("biz|%s|biz_gateway_bypass_risk", asset.ID),
					Scope:            "business",
					Layer:            "cross_layer",
					AssetID:          asset.ID,
					AssetName:        asset.Name,
					AssetKind:        vault.BusinessKindNewAPI,
					SensitivityGroup: asset.SensitivityGroup,
					ServerID:         asset.ServerID,
					ServerName:       primarySrv.Name,
					Category:         "gateway_tls",
					RuleKind:         "biz_gateway_bypass_risk",
					RuleName:         "Web 网关解析绕过 / 敏感路径暴露",
					Severity:         vault.SeverityCritical,
					Status:           vault.AlertStatusFiring,
					Title:            "网关审计发现拦截绕过或敏感路径泄露",
					Summary:          strings.Join(bypassSamples[:min(3, len(bypassSamples))], "；"),
					DataSource:       "gateway_audit",
					ChokePoint:       "在反代补齐大小写/双斜杠归一化严格拦截与 .git/.env 阻断",
					HitCount:         len(bypassSamples),
					EvidenceSamples:  bypassSamples,
					FirstSeenAt:      now,
					LastSeenAt:       now,
				})
				snap.DefenseScore = max(0, snap.DefenseScore-25)
			}
		}
	}

	// Carry forward slow-tier posture & active mutation results on fast ticks so they aren't wiped!
	if prevSnap != nil {
		carrySlowTierSnapshot(snap, prevSnap, asset, includePosture, includeActiveMutation && !mutProbeFailed, sshErr != nil)
	}

	pt := &vault.BusinessSamplePoint{
		Timestamp:     now,
		SiteOK:        !bizSite.Configured || (bizSite.Reachable && bizSite.APIStatusOK && (!asset.CheckHomepage || bizSite.HomepageOK)),
		RuntimeOK:     hostRes == nil || snap.Container.Running,
		SiteLatencyMs: bizSite.LatencyMs,
		LoopLatencyMs: snap.Loopback.LatencyMs,
		Requests:      snap.WindowRequests,
		AttackHits:    snap.WindowAttackHits,
		Status4xx:     snap.Window4xx,
		Status5xx:     snap.Window5xx,
		Status429:     snap.Window429,
		PortAttempts:  snap.WindowPortAttempts,
		ThreatScore:   snap.ThreatScore,
		DefenseScore:  snap.DefenseScore,
	}

	// Only auto-resolve stateful rules that were actually evaluated on this sweep!
	statefulNewAPIRules := map[string]bool{}
	if hostRes != nil && hostRes.Complete {
		statefulNewAPIRules["newapi_container_down"] = true
		statefulNewAPIRules["newapi_container_restarting"] = true
		statefulNewAPIRules["newapi_port_public_exposure"] = true
		if !skipHeavy {
			statefulNewAPIRules["newapi_container_resource"] = true
		}
	}
	if bizSite.Configured {
		statefulNewAPIRules["newapi_site_down"] = true
		if bizSite.Reachable {
			statefulNewAPIRules["newapi_site_slow"] = true
			statefulNewAPIRules["biz_error_stacktrace_leak"] = true
			if bizSite.TLSEnabled && bizSite.TLSExpiryAt != nil {
				statefulNewAPIRules["newapi_tls_expiring"] = true
			}
			if len(bizSite.CertSANs) > 0 {
				statefulNewAPIRules["biz_cert_san_cross_group"] = true
			}
			if includePosture {
				statefulNewAPIRules["biz_cdn_origin_bypass"] = true
				statefulNewAPIRules["biz_tls_weak_or_0rtt"] = true
				statefulNewAPIRules["biz_http_cleartext_open"] = true
			}
		}
	}
	if includePosture && sshErr == nil && snap.GatewayAudit != nil && snap.GatewayAudit.TrustedProxyAudit != nil && snap.GatewayAudit.TrustedProxyAudit.Checked {
		statefulNewAPIRules["biz_trusted_proxies_mismatch"] = true
	}
	if ((includeActiveMutation && !mutProbeFailed && bizSite.Configured && bizSite.Reachable) || (includePosture && sshErr == nil && snap.GatewayAudit != nil && snap.GatewayAudit.ConfigParsed)) && !mutProbeFailed {
		statefulNewAPIRules["biz_gateway_bypass_risk"] = true
		statefulNewAPIRules["biz_gateway_xff_spoof"] = true
	}
	if adminPolled && bizTel.Enabled && bizTel.Error == "" {
		statefulNewAPIRules["newapi_channel_abnormal"] = true
	}

	if opts.dryRun {
		if opts.returnProbeError && sshErr != nil {
			return snap, false, sshErr
		}
		return snap, sshErr == nil, nil
	}
	if ctx.Err() != nil && sshErr != nil {
		if opts.returnProbeError {
			return snap, false, sshErr
		}
		return snap, false, nil
	}
	resolveMap := statefulNewAPIRules
	if opts.suppressStatefulClose {
		resolveMap = nil
	}
	triggered, resolved, _ := s.store.RecordBusinessAssetSweep(snap, pt, nextCursor, events, resolveMap)
	s.dispatchAlerts(cfg, triggered, resolved)
	if opts.returnProbeError && sshErr != nil {
		return snap, false, sshErr
	}
	return snap, sshErr == nil, nil
}

// carrySlowTierSnapshot preserves slow-tier posture and active-mutation audit fields across fast-tier sweeps
// (or transient SSH errors) so UI cards, DefenseScore, and AttackChains stay consistent between slow sweeps.
func carrySlowTierSnapshot(
	snap *vault.BusinessAssetSnapshot,
	prev *vault.BusinessAssetSnapshot,
	asset vault.BusinessAsset,
	includePosture bool,
	includeActiveMutation bool,
	sshFailed bool,
) {
	if snap == nil || prev == nil {
		return
	}
	if !includePosture && prev.PostureCollectedAt != nil {
		t := *prev.PostureCollectedAt
		snap.PostureCollectedAt = &t
	}
	if snap.Site.Configured && (!includePosture || !snap.Site.Reachable) {
		if snap.Site.OriginDirect == nil && prev.Site.OriginDirect != nil && asset.BehindCDN {
			od := *prev.Site.OriginDirect
			snap.Site.OriginDirect = &od
			if od.DirectBypass {
				snap.DefenseScore = max(0, snap.DefenseScore-24)
			}
		}
		if !snap.Site.WeakTLSDetected && prev.Site.WeakTLSDetected {
			snap.Site.WeakTLSDetected = true
			snap.Site.WeakTLSDetail = prev.Site.WeakTLSDetail
			snap.DefenseScore = max(0, snap.DefenseScore-12)
		}
		if !snap.Site.HTTP80CleartextOpen && prev.Site.HTTP80CleartextOpen {
			snap.Site.HTTP80CleartextOpen = true
			snap.DefenseScore = max(0, snap.DefenseScore-12)
		}
		if !snap.Site.EarlyData0RTT && prev.Site.EarlyData0RTT {
			snap.Site.EarlyData0RTT = true
			snap.DefenseScore = max(0, snap.DefenseScore-12)
		}
	}

	// Preserve GatewayAudit white-box & active-mutation results independently across partial sweeps
	// or transient SSH / site reachability failures.
	if prev.GatewayAudit != nil {
		needCarryWhitebox := (!includePosture || sshFailed) && prev.GatewayAudit.ConfigParsed
		needCarryMutation := (!includeActiveMutation || (snap.Site.Configured && !snap.Site.Reachable)) && len(prev.GatewayAudit.ActiveMutationResults) > 0

		if needCarryWhitebox || needCarryMutation {
			if snap.GatewayAudit == nil {
				snap.GatewayAudit = &vault.GatewayAuditResult{
					Checked:   true,
					ProxyType: fallbackString(prev.GatewayAudit.ProxyType, asset.ReverseProxyType),
				}
			}
			if needCarryWhitebox && !snap.GatewayAudit.ConfigParsed {
				snap.GatewayAudit.ConfigParsed = prev.GatewayAudit.ConfigParsed
				snap.GatewayAudit.Missing443Blackhole = prev.GatewayAudit.Missing443Blackhole
				snap.GatewayAudit.WeakTLSConfig = slices.Clone(prev.GatewayAudit.WeakTLSConfig)
				snap.GatewayAudit.EarlyDataEnabled = prev.GatewayAudit.EarlyDataEnabled
				snap.GatewayAudit.XFFAppendRisk = prev.GatewayAudit.XFFAppendRisk
				snap.GatewayAudit.UploadExecRisk = prev.GatewayAudit.UploadExecRisk
				snap.GatewayAudit.SensitivePathsUnblocked = slices.Clone(prev.GatewayAudit.SensitivePathsUnblocked)
				snap.GatewayAudit.CaseInsensitiveBypassRisk = slices.Clone(prev.GatewayAudit.CaseInsensitiveBypassRisk)
				snap.GatewayAudit.BaotaOverwriteRisk = slices.Clone(prev.GatewayAudit.BaotaOverwriteRisk)
				snap.GatewayAudit.RateLimitDetected = prev.GatewayAudit.RateLimitDetected
				snap.GatewayAudit.SlicedByDomain = prev.GatewayAudit.SlicedByDomain
				snap.GatewayAudit.MatchedServerNames = slices.Clone(prev.GatewayAudit.MatchedServerNames)
				if prev.GatewayAudit.TrustedProxyAudit != nil {
					tp := *prev.GatewayAudit.TrustedProxyAudit
					tp.ConfiguredValues = slices.Clone(prev.GatewayAudit.TrustedProxyAudit.ConfiguredValues)
					tp.DockerBridgeSubnets = slices.Clone(prev.GatewayAudit.TrustedProxyAudit.DockerBridgeSubnets)
					tp.Issues = slices.Clone(prev.GatewayAudit.TrustedProxyAudit.Issues)
					snap.GatewayAudit.TrustedProxyAudit = &tp
				}
				if len(snap.GatewayAudit.Issues) == 0 {
					snap.GatewayAudit.Issues = slices.Clone(prev.GatewayAudit.Issues)
					snap.GatewayAudit.Summary = prev.GatewayAudit.Summary
				}
				if prev.GatewayAudit.XFFAppendRisk || prev.GatewayAudit.UploadExecRisk ||
					(prev.GatewayAudit.TrustedProxyAudit != nil && prev.GatewayAudit.TrustedProxyAudit.WildcardRisk) {
					snap.DefenseScore = max(0, snap.DefenseScore-24)
				} else if len(prev.GatewayAudit.Issues) > 0 || len(prev.GatewayAudit.SensitivePathsUnblocked) > 0 ||
					(prev.GatewayAudit.TrustedProxyAudit != nil && len(prev.GatewayAudit.TrustedProxyAudit.Issues) > 0) {
					snap.DefenseScore = max(0, snap.DefenseScore-12)
				}
			}
			if needCarryMutation && len(snap.GatewayAudit.ActiveMutationResults) == 0 {
				snap.GatewayAudit.ActiveMutationResults = slices.Clone(prev.GatewayAudit.ActiveMutationResults)
				if prev.ActiveProbeAt != nil {
					t := *prev.ActiveProbeAt
					snap.ActiveProbeAt = &t
				}
				if hasAnyMutationBypass(snap.GatewayAudit.ActiveMutationResults) {
					snap.DefenseScore = max(0, snap.DefenseScore-24)
				}
			}
		}
		if snap.ActiveProbeAt == nil && prev.ActiveProbeAt != nil && (!includeActiveMutation || (snap.Site.Configured && !snap.Site.Reachable)) {
			t := *prev.ActiveProbeAt
			snap.ActiveProbeAt = &t
		}
	}

	if (!includePosture || sshFailed) && snap.CMSAudit == nil && prev.CMSAudit != nil && asset.Kind == vault.BusinessKindCMSEdge {
		ca := *prev.CMSAudit
		ca.Plugins = slices.Clone(prev.CMSAudit.Plugins)
		ca.PluginVersions = slices.Clone(prev.CMSAudit.PluginVersions)
		ca.BackupResidues = slices.Clone(prev.CMSAudit.BackupResidues)
		ca.RecentModifiedScripts = slices.Clone(prev.CMSAudit.RecentModifiedScripts)
		ca.Issues = slices.Clone(prev.CMSAudit.Issues)
		snap.CMSAudit = &ca
		if len(ca.BackupResidues) > 0 {
			snap.DefenseScore = max(0, snap.DefenseScore-24)
		} else if len(ca.Issues) > 0 || len(ca.RecentModifiedScripts) > 0 {
			snap.DefenseScore = max(0, snap.DefenseScore-12)
		}
	}
	if sshFailed && prev.TunnelAudit != nil && asset.Kind == vault.BusinessKindTunnelMesh {
		ta := *prev.TunnelAudit
		if prev.TunnelAudit.ForceTLS != nil {
			b := *prev.TunnelAudit.ForceTLS
			ta.ForceTLS = &b
		}
		if prev.TunnelAudit.PerProxyEncryption != nil {
			b := *prev.TunnelAudit.PerProxyEncryption
			ta.PerProxyEncryption = &b
		}
		ta.ActualControlPorts = slices.Clone(prev.TunnelAudit.ActualControlPorts)
		ta.DeadTargets = slices.Clone(prev.TunnelAudit.DeadTargets)
		ta.MeshSubnetRoutes = slices.Clone(prev.TunnelAudit.MeshSubnetRoutes)
		ta.WireGuardInterfaces = slices.Clone(prev.TunnelAudit.WireGuardInterfaces)
		ta.WireGuardBroadPeers = slices.Clone(prev.TunnelAudit.WireGuardBroadPeers)
		ta.PolicyRouteAnomalies = slices.Clone(prev.TunnelAudit.PolicyRouteAnomalies)
		ta.PeerNodesChecked = slices.Clone(prev.TunnelAudit.PeerNodesChecked)
		ta.Issues = slices.Clone(prev.TunnelAudit.Issues)
		snap.TunnelAudit = &ta
	}

	// Re-align ThreatLevel if carried-forward posture degraded DefenseScore
	if snap.DefenseScore < 45 && snap.ThreatLevel != vault.BusinessThreatCritical {
		snap.ThreatLevel = vault.BusinessThreatCritical
	} else if snap.DefenseScore < 85 && snap.ThreatLevel == vault.BusinessThreatSafe {
		snap.ThreatLevel = vault.BusinessThreatElevated
	}
}

func mapNewAPICategory(cat string) string {
	switch cat {
	case "container_health", "site_availability":
		return "availability"
	case "sensitive_port_probe":
		return "network_boundary"
	case "business_anomaly":
		return "newapi_business"
	default:
		return "ioc_attack"
	}
}

func (s *Service) markAssetPolled(assetID string, now time.Time, posture, active bool) {
	s.mu.Lock()
	s.lastPolledAsset[assetID] = now
	if posture {
		s.lastPostureAsset[assetID] = now
	}
	if active {
		s.lastActiveAsset[assetID] = now
	}
	s.mu.Unlock()
}

func (s *Service) recomputeAndDispatchAttackChains() []vault.AttackChainFinding {
	return s.recomputeAttackChainsWithOpts(false, nil, nil)
}

func (s *Service) recomputeAttackChainsWithOpts(
	dryRun bool,
	hostOverrides map[string]*vault.HostDefenseSnapshot,
	assetOverrides map[string]*vault.BusinessAssetSnapshot,
) []vault.AttackChainFinding {
	if s.store == nil || !s.store.IsReady() {
		return nil
	}
	cfg, err := s.store.GetBusinessSettings()
	if err != nil {
		return nil
	}
	servers, _ := s.store.ListServers()
	rt := s.store.GetBusinessRuntimeState()
	hostSnaps := rt.HostSnapshots
	if len(hostOverrides) > 0 {
		hostSnaps = make(map[string]*vault.HostDefenseSnapshot, len(rt.HostSnapshots)+len(hostOverrides))
		for k, v := range rt.HostSnapshots {
			hostSnaps[k] = v
		}
		for k, v := range hostOverrides {
			hostSnaps[k] = v
		}
	}
	assetSnaps := rt.AssetSnapshots
	if len(assetOverrides) > 0 {
		assetSnaps = make(map[string]*vault.BusinessAssetSnapshot, len(rt.AssetSnapshots)+len(assetOverrides))
		for k, v := range rt.AssetSnapshots {
			assetSnaps[k] = v
		}
		for k, v := range assetOverrides {
			assetSnaps[k] = v
		}
	}

	now := time.Now().UTC()
	chains, chainEvents := SynthesizeAttackChains(servers, cfg.Assets, hostSnaps, assetSnaps, now)

	// Never treat an SSH-unreachable host as having remediated its active host-derived attack chains!
	// Carry forward prior chains whose involved host is currently unreachable so transient SSH loss
	// never causes active Critical attack chains to vanish and auto-resolve in AlertCenter.
	seenChainID := make(map[string]bool, len(chains))
	for _, ch := range chains {
		seenChainID[ch.ID] = true
	}
	unreachableHosts := make(map[string]bool)
	for sid, hs := range hostSnaps {
		if hs != nil && !hs.Reachable {
			unreachableHosts[sid] = true
		}
	}
	if len(unreachableHosts) > 0 {
		for _, prevCh := range rt.AttackChains {
			if seenChainID[prevCh.ID] {
				continue
			}
			involvesUnreachable := false
			for _, sid := range prevCh.ServerIDs {
				if unreachableHosts[sid] {
					involvesUnreachable = true
					break
				}
			}
			if involvesUnreachable {
				chains = append(chains, prevCh)
				seenChainID[prevCh.ID] = true
				chainEvents = append(chainEvents, vault.BusinessSecurityEvent{
					DedupKey:        "bizchain|" + prevCh.ID,
					Scope:           "attack_chain",
					Layer:           "cross_layer",
					AssetName:       strings.Join(prevCh.AssetNames, ", "),
					Category:        "attack_chain",
					RuleKind:        "biz_attack_chain_detected",
					RuleName:        "跨层组合攻击链检出",
					Severity:        prevCh.Severity,
					Status:          vault.AlertStatusFiring,
					Title:           prevCh.Title,
					Summary:         prevCh.BlastRadius,
					MetricText:      fmt.Sprintf("%d 跳攻击链", len(prevCh.Steps)),
					ThresholdText:   "0 条攻击链",
					DataSource:      "attack_chain_synthesizer",
					ChokePoint:      prevCh.ChokePoint,
					RemediationHint: prevCh.BlastRadius,
					HitCount:        1,
					FirstSeenAt:     prevCh.DetectedAt,
					LastSeenAt:      now,
				})
			}
		}
	}

	if dryRun {
		return chains
	}

	// Check if attack_chain rule is enabled
	chainEnabled := true
	for _, r := range cfg.Rules {
		if r.Kind == "biz_attack_chain_detected" {
			chainEnabled = r.Enabled
			break
		}
	}
	if !chainEnabled {
		chainEvents = nil
	}

	triggered, resolved, _ := s.store.RecordAttackChains(chains, chainEvents, now)
	s.dispatchAlerts(cfg, triggered, resolved)
	return chains
}

func (s *Service) dispatchAlerts(cfg vault.BusinessSettings, triggered, resolved []vault.MonitorAlert) {
	if s.monitor == nil || (len(triggered) == 0 && len(resolved) == 0) {
		return
	}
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

// BuildOverview compiles the complete unified Business Monitor dashboard response.
func (s *Service) BuildOverview() (*OverviewResponse, error) {
	if s.store == nil || !s.store.IsReady() {
		return nil, vault.ErrVaultNotInit
	}
	cfgView, err := s.store.GetBusinessSettingsView()
	if err != nil {
		return nil, err
	}
	servers, _ := s.store.ListServers()
	srvByID := make(map[string]vault.ServerView, len(servers))
	for _, srv := range servers {
		srvByID[srv.ID] = srv
	}
	rt := s.store.GetBusinessRuntimeState()

	kpi := OverviewKPI{
		TotalAssets:       len(cfgView.Assets),
		UndiscoveredCount: len(rt.Discoveries),
		AttackChainCount:  len(rt.AttackChains),
	}
	for _, ch := range rt.AttackChains {
		if ch.Severity == vault.SeverityCritical {
			kpi.CriticalChainCount++
		}
	}

	attackerAgg := make(map[string]*vault.NewAPIAttackerStat)
	cards := make([]AssetCardItem, 0, len(cfgView.Assets))
	scoreSum := 0
	scoreCnt := 0

	for _, av := range cfgView.Assets {
		if av.Enabled {
			kpi.EnabledAssets++
		}
		srv := srvByID[av.ServerID]
		snap := rt.AssetSnapshots[av.ID]
		series := rt.HistoryByAsset[av.ID]
		spark := series
		if len(spark) > 36 {
			spark = slices.Clone(spark[len(spark)-36:])
		} else {
			spark = slices.Clone(spark)
		}

		if av.Enabled && snap != nil {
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
					if a.LastSeenAt.After(cur.LastSeenAt) {
						cur.LastSeenAt = a.LastSeenAt
					}
					if a.MaxSeverity == vault.SeverityCritical {
						cur.MaxSeverity = vault.SeverityCritical
					}
				}
			}
		}

		cards = append(cards, AssetCardItem{
			Asset:      av,
			ServerName: srv.Name,
			ServerHost: srv.Host,
			Snapshot:   snap,
			Sparkline:  spark,
		})
	}

	hostSnaps := make([]vault.HostDefenseSnapshot, 0, len(rt.HostSnapshots))
	for _, hs := range rt.HostSnapshots {
		if hs == nil {
			continue
		}
		hostSnaps = append(hostSnaps, *hs)
		if hs.Reachable {
			kpi.AuditedHosts++
			scoreSum += hs.DefenseScore
			scoreCnt++
			kpi.HostRedlineFindings += hs.ActiveIssueCount
		}
	}
	sort.Slice(hostSnaps, func(i, j int) bool {
		if hostSnaps[i].DefenseScore != hostSnaps[j].DefenseScore {
			return hostSnaps[i].DefenseScore < hostSnaps[j].DefenseScore
		}
		return hostSnaps[i].ServerName < hostSnaps[j].ServerName
	})

	if scoreCnt > 0 {
		kpi.AvgDefenseScore = scoreSum / scoreCnt
	} else {
		kpi.AvgDefenseScore = 100
	}

	for _, ev := range rt.Events {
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
		cp := *a
		if info, ok := s.store.ResolveIPGeo(cp.IP); ok {
			g := info
			cp.Geo = &g
		}
		topAttackers = append(topAttackers, cp)
	}
	sort.Slice(topAttackers, func(i, j int) bool {
		if topAttackers[i].MaxSeverity != topAttackers[j].MaxSeverity {
			return topAttackers[i].MaxSeverity == vault.SeverityCritical
		}
		return topAttackers[i].AttackHits > topAttackers[j].AttackHits
	})
	kpi.UniqueAttackerIPs = len(topAttackers)
	if len(topAttackers) > 20 {
		topAttackers = topAttackers[:20]
	}

	// Dynamically enrich historical/live business events with current IP geolocation metadata
	for i := range rt.Events {
		if len(rt.Events[i].SourceIPs) > 0 {
			if resolved := s.store.ResolveIPGeoMap(rt.Events[i].SourceIPs); len(resolved) > 0 {
				rt.Events[i].IPGeos = resolved
			}
		}
	}

	enabledBackupIDs := make(map[string]bool, len(cfgView.BackupTargets))
	for _, bt := range cfgView.BackupTargets {
		if bt.Enabled {
			enabledBackupIDs[bt.ID] = true
		}
	}
	backupSnaps := make([]vault.BackupTargetSnapshot, 0, len(rt.BackupSnapshots))
	kpi.BackupTargetsTotal = len(cfgView.BackupTargets)
	for _, bs := range rt.BackupSnapshots {
		if bs == nil {
			continue
		}
		backupSnaps = append(backupSnaps, *bs)
		if enabledBackupIDs[bs.TargetID] && bs.Status != "healthy" {
			kpi.BackupUnhealthy++
		}
	}
	sort.Slice(backupSnaps, func(i, j int) bool {
		return backupSnaps[i].TargetName < backupSnaps[j].TargetName
	})

	ctSnaps := make([]vault.CTDomainSnapshot, 0, len(rt.CTSnapshots))
	for _, cs := range rt.CTSnapshots {
		if cs == nil {
			continue
		}
		ctSnaps = append(ctSnaps, *cs)
		kpi.CTShadowCount += len(cs.ShadowSubdomains)
	}
	sort.Slice(ctSnaps, func(i, j int) bool {
		return ctSnaps[i].ApexDomain < ctSnaps[j].ApexDomain
	})

	dualVers := rt.DualVerifications
	if len(dualVers) > 30 {
		dualVers = slices.Clone(dualVers[:30])
	}

	return &OverviewResponse{
		Runtime:           s.RuntimeStatus(),
		Settings:          cfgView,
		KPI:               kpi,
		Discoveries:       rt.Discoveries,
		AttackChains:      rt.AttackChains,
		Assets:            cards,
		HostSnapshots:     hostSnaps,
		BackupSnapshots:   backupSnaps,
		CTSnapshots:       ctSnaps,
		DualVerifications: dualVers,
		Events:            rt.Events,
		TopAttackers:      topAttackers,
	}, nil
}

// BuildAssetDetail returns deep telemetry, historical trend series, host defense context, and events for one asset.
func (s *Service) BuildAssetDetail(assetID string) (*AssetDetailResponse, error) {
	if s.store == nil || !s.store.IsReady() {
		return nil, vault.ErrVaultNotInit
	}
	cfgView, err := s.store.GetBusinessSettingsView()
	if err != nil {
		return nil, err
	}
	var target *vault.BusinessAssetView
	for i := range cfgView.Assets {
		if cfgView.Assets[i].ID == assetID {
			cp := cfgView.Assets[i]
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

	rt := s.store.GetBusinessRuntimeState()
	assetEvents := make([]vault.BusinessSecurityEvent, 0)
	for _, ev := range rt.Events {
		if ev.AssetID == assetID || (target.ServerID != "" && ev.Scope == "host" && ev.ServerID == target.ServerID) {
			if len(ev.SourceIPs) > 0 {
				if resolved := s.store.ResolveIPGeoMap(ev.SourceIPs); len(resolved) > 0 {
					ev.IPGeos = resolved
				}
			}
			assetEvents = append(assetEvents, ev)
		}
	}
	assetSnap := rt.AssetSnapshots[assetID]
	if assetSnap != nil && len(assetSnap.TopAttackers) > 0 {
		for i := range assetSnap.TopAttackers {
			if info, ok := s.store.ResolveIPGeo(assetSnap.TopAttackers[i].IP); ok {
				g := info
				assetSnap.TopAttackers[i].Geo = &g
			}
		}
	}
	assetChains := make([]vault.AttackChainFinding, 0)
	for _, ch := range rt.AttackChains {
		if slices.Contains(ch.AssetIDs, assetID) || (target.ServerID != "" && slices.Contains(ch.ServerIDs, target.ServerID)) {
			assetChains = append(assetChains, ch)
		}
	}
	series := rt.HistoryByAsset[assetID]
	if series == nil {
		series = []vault.BusinessSamplePoint{}
	}

	var hostSnap *vault.HostDefenseSnapshot
	if target.ServerID != "" {
		hostSnap = rt.HostSnapshots[target.ServerID]
	}

	return &AssetDetailResponse{
		Asset:        *target,
		ServerName:   srvName,
		ServerHost:   srvHost,
		Snapshot:     assetSnap,
		HostSnapshot: hostSnap,
		Series:       series,
		Events:       assetEvents,
		AttackChains: assetChains,
	}, nil
}

// TestWebhook sends a synthetic Business Security Monitor test notification across configured webhook targets.
func (s *Service) TestWebhook(ctx context.Context, customWebhookURL string, reuseMonitor, reuseAIPatrol bool, clientIP string) error {
	if s.monitor == nil {
		return errors.New("监控通知引擎未初始化")
	}
	urlToUse := strings.TrimSpace(customWebhookURL)
	if urlToUse == "" && s.store != nil {
		if cfg, err := s.store.GetBusinessSettings(); err == nil {
			urlToUse = cfg.CustomWebhookURL
		}
	}
	return s.monitor.TestBusinessWebhook(ctx, urlToUse, reuseMonitor, reuseAIPatrol, clientIP)
}

func assetWithinServerScope(a vault.BusinessAsset, allowedServerIDs []string) bool {
	if len(allowedServerIDs) == 0 {
		return true
	}
	if a.ServerID != "" && !slices.Contains(allowedServerIDs, a.ServerID) {
		return false
	}
	for _, pid := range a.PeerServerIDs {
		if pid != "" && !slices.Contains(allowedServerIDs, pid) {
			return false
		}
	}
	return true
}
