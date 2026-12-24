package ipgeo

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/icaruszezen/ServerNeedSafe/internal/updater"
	"github.com/icaruszezen/ServerNeedSafe/internal/vault"
)

const (
	DefaultV4URL = "https://raw.githubusercontent.com/lionsoul2014/ip2region/master/data/ip2region_v4.xdb"
	DefaultV6URL = "https://raw.githubusercontent.com/lionsoul2014/ip2region/master/data/ip2region_v6.xdb"

	v4FileName       = "ip2region_v4.xdb"
	v6FileName       = "ip2region_v6.xdb"
	metadataFileName = "metadata.json"

	ipGeoUserAgent  = "ServerNeedSafe-IPGeo/1.0"
	maxCacheEntries = 4096
)

// Config configures the dual-stack ip2region lookup & sync service.
type Config struct {
	Store           *vault.Store
	DataDir         string // Optional override; defaults to Store.DataDir()
	HTTPClient      *http.Client
	DisableAutoLoop bool
	InitialDelay    time.Duration
}

// DBFileStatus reports live readiness, file size, build time, and origin for one .xdb database.
type DBFileStatus struct {
	IPVersion        int        `json:"ip_version"` // 4 or 6
	FileName         string     `json:"file_name"`
	Loaded           bool       `json:"loaded"`
	StructureVersion uint16     `json:"structure_version,omitempty"`
	FileSizeBytes    int64      `json:"file_size_bytes,omitempty"`
	BuiltAt          *time.Time `json:"built_at,omitempty"`
	UpdatedAt        *time.Time `json:"updated_at,omitempty"`
	Origin           string     `json:"origin,omitempty"` // "auto_sync", "manual_upload", "local_disk"
	SourceDetail     string     `json:"source_detail,omitempty"`
	LastError        string     `json:"last_error,omitempty"`
}

// StatusView summarizes settings, IPv4/IPv6 database status, sync progress, and mirror context for the Web UI.
type StatusView struct {
	Settings       vault.IPGeoSettings `json:"settings"`
	DataDir        string              `json:"data_dir"`
	Ready          bool                `json:"ready"`      // At least IPv4 or IPv6 loaded
	FullReady      bool                `json:"full_ready"` // Both IPv4 and IPv6 loaded
	Syncing        bool                `json:"syncing"`
	IPv4           DBFileStatus        `json:"ipv4"`
	IPv6           DBFileStatus        `json:"ipv6"`
	LastSyncAt     *time.Time          `json:"last_sync_at,omitempty"`
	LastSyncError  string              `json:"last_sync_error,omitempty"`
	NextAutoSyncAt *time.Time          `json:"next_auto_sync_at,omitempty"`
	MirrorMode     string              `json:"mirror_mode"`
	CacheEntries   int                 `json:"cache_entries"`
	DefaultV4URL   string              `json:"default_v4_url"`
	DefaultV6URL   string              `json:"default_v6_url"`
}

// SyncResult describes the outcome of a manual or scheduled dual-stack .xdb sync run.
type SyncResult struct {
	IPv4Updated bool       `json:"ipv4_updated"`
	IPv6Updated bool       `json:"ipv6_updated"`
	IPv4Error   string     `json:"ipv4_error,omitempty"`
	IPv6Error   string     `json:"ipv6_error,omitempty"`
	Status      StatusView `json:"status"`
}

type dbFileMeta struct {
	UpdatedAt    *time.Time `json:"updated_at,omitempty"`
	Origin       string     `json:"origin,omitempty"`
	SourceDetail string     `json:"source_detail,omitempty"`
	LastError    string     `json:"last_error,omitempty"`
}

type diskMetadata struct {
	IPv4          dbFileMeta `json:"ipv4"`
	IPv6          dbFileMeta `json:"ipv6"`
	LastSyncAt    *time.Time `json:"last_sync_at,omitempty"`
	LastSyncError string     `json:"last_sync_error,omitempty"`
}

// Service manages offline ip2region v4/v6 XDB readers, concurrency-safe hot-reloads,
// mirror-accelerated background/manual downloads, and offline manual .xdb uploads.
type Service struct {
	store           *vault.Store
	ipdbDir         string
	httpClient      *http.Client
	disableAutoLoop bool
	initialDelay    time.Duration

	rwMu      sync.RWMutex
	v4        *XDBReader
	v6        *XDBReader
	meta      diskMetadata
	syncing   bool
	lastRetry time.Time
	failCount int

	syncMu sync.Mutex // serializes SyncNow / ImportUploadedXDB writes

	cacheMu sync.RWMutex
	cache   map[string]vault.IPGeoInfo

	startOnce sync.Once
	closeOnce sync.Once
	started   bool
	stopCh    chan struct{}
	wakeCh    chan struct{}
	doneCh    chan struct{}
}

// NewService creates a new dual-stack ip2region service and loads any existing .xdb files from disk immediately.
func NewService(cfg Config) *Service {
	baseDir := strings.TrimSpace(cfg.DataDir)
	if baseDir == "" && cfg.Store != nil {
		baseDir = cfg.Store.DataDir()
	}
	if baseDir == "" {
		baseDir = "./data"
	}
	ipdbDir := filepath.Join(baseDir, "ipdb")

	client := cfg.HTTPClient
	if client == nil {
		client = &http.Client{
			Timeout: 90 * time.Second,
		}
	}
	delay := cfg.InitialDelay
	if delay <= 0 {
		delay = 3 * time.Second
	}

	s := &Service{
		store:           cfg.Store,
		ipdbDir:         ipdbDir,
		httpClient:      client,
		disableAutoLoop: cfg.DisableAutoLoop,
		initialDelay:    delay,
		cache:           make(map[string]vault.IPGeoInfo, 256),
		stopCh:          make(chan struct{}),
		wakeCh:          make(chan struct{}, 1),
		doneCh:          make(chan struct{}),
	}

	s.loadDiskMetadata()
	s.loadExistingFromDisk()
	return s
}

// Start launches the non-blocking background auto-download & periodic refresh loop.
func (s *Service) Start() {
	if s.disableAutoLoop {
		return
	}
	s.startOnce.Do(func() {
		s.started = true
		if s.store != nil {
			s.store.RegisterOnReady(func() {
				s.Wake()
			})
		}
		go s.supervisorLoop()
	})
}

// Close stops the background loop and closes open XDB file handles cleanly.
func (s *Service) Close() {
	s.closeOnce.Do(func() {
		close(s.stopCh)
		if s.started {
			<-s.doneCh
		}
		s.rwMu.Lock()
		if s.v4 != nil {
			_ = s.v4.Close()
			s.v4 = nil
		}
		if s.v6 != nil {
			_ = s.v6.Close()
			s.v6 = nil
		}
		s.rwMu.Unlock()
	})
}

// Wake nudges the background supervisor (e.g., after settings update or vault initialization).
func (s *Service) Wake() {
	s.clearCache()
	select {
	case s.wakeCh <- struct{}{}:
	default:
	}
}

func (s *Service) currentSettings() vault.IPGeoSettings {
	if s.store != nil && s.store.IsReady() {
		if cfg, err := s.store.GetIPGeoSettings(); err == nil {
			return cfg
		}
	}
	return vault.DefaultIPGeoSettings()
}

func (s *Service) currentUpdateSettings() vault.UpdateSettings {
	if s.store != nil && s.store.IsReady() {
		if app, err := s.store.GetSettings(); err == nil && app.Update != nil {
			return vault.NormalizeUpdateSettings(*app.Update)
		}
	}
	return vault.DefaultUpdateSettings()
}

func (s *Service) loadDiskMetadata() {
	raw, err := os.ReadFile(filepath.Join(s.ipdbDir, metadataFileName))
	if err != nil || len(raw) == 0 {
		return
	}
	var m diskMetadata
	if json.Unmarshal(raw, &m) == nil {
		s.rwMu.Lock()
		s.meta = m
		s.rwMu.Unlock()
	}
}

func (s *Service) saveDiskMetadataLocked() {
	if err := os.MkdirAll(s.ipdbDir, 0o700); err != nil {
		return
	}
	raw, err := json.MarshalIndent(s.meta, "", "  ")
	if err != nil {
		return
	}
	tmp := filepath.Join(s.ipdbDir, metadataFileName+".tmp")
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return
	}
	_ = replaceFile(tmp, filepath.Join(s.ipdbDir, metadataFileName))
}

func (s *Service) loadExistingFromDisk() {
	for _, spec := range []struct {
		ver  int
		name string
	}{
		{4, v4FileName},
		{6, v6FileName},
	} {
		path := filepath.Join(s.ipdbDir, spec.name)
		st, err := os.Stat(path)
		if err != nil || st.IsDir() || st.Size() == 0 {
			continue
		}
		reader, err := OpenXDB(path)
		if err != nil {
			log.Printf("[IPGeo] 忽略本地损坏的 %s: %v", spec.name, err)
			s.rwMu.Lock()
			if spec.ver == 4 {
				s.meta.IPv4.LastError = err.Error()
			} else {
				s.meta.IPv6.LastError = err.Error()
			}
			s.rwMu.Unlock()
			continue
		}
		if reader.ipVersion != spec.ver {
			_ = reader.Close()
			continue
		}
		modTime := st.ModTime().UTC()
		s.rwMu.Lock()
		if spec.ver == 4 {
			if s.v4 != nil {
				_ = s.v4.Close()
			}
			s.v4 = reader
			s.meta.IPv4.LastError = ""
			if s.meta.IPv4.UpdatedAt == nil {
				s.meta.IPv4.UpdatedAt = &modTime
			}
			if s.meta.IPv4.Origin == "" {
				s.meta.IPv4.Origin = "local_disk"
			}
		} else {
			if s.v6 != nil {
				_ = s.v6.Close()
			}
			s.v6 = reader
			s.meta.IPv6.LastError = ""
			if s.meta.IPv6.UpdatedAt == nil {
				s.meta.IPv6.UpdatedAt = &modTime
			}
			if s.meta.IPv6.Origin == "" {
				s.meta.IPv6.Origin = "local_disk"
			}
		}
		s.rwMu.Unlock()
	}
}

func (s *Service) clearCache() {
	s.cacheMu.Lock()
	clear(s.cache)
	s.cacheMu.Unlock()
}

// LookupForVault implements vault.IPGeoResolver and respects the user's Enabled toggle.
func (s *Service) LookupForVault(rawIP string) (vault.IPGeoInfo, bool) {
	if s == nil {
		return vault.IPGeoInfo{}, false
	}
	if !s.currentSettings().Enabled {
		return vault.IPGeoInfo{}, false
	}
	return s.lookupInternal(rawIP)
}

// Lookup resolves rawIP when IPGeo is enabled.
func (s *Service) Lookup(rawIP string) (vault.IPGeoInfo, bool) {
	return s.LookupForVault(rawIP)
}

// LookupForce resolves rawIP regardless of the Enabled toggle (used by the interactive test box).
func (s *Service) LookupForce(rawIP string) (vault.IPGeoInfo, bool) {
	if s == nil {
		return vault.IPGeoInfo{}, false
	}
	return s.lookupInternal(rawIP)
}

func (s *Service) lookupInternal(rawIP string) (vault.IPGeoInfo, bool) {
	addr, ipStr, ok := NormalizeIP(rawIP)
	if !ok {
		return vault.IPGeoInfo{}, false
	}

	// Fast path: check in-memory lookup cache.
	s.cacheMu.RLock()
	cached, hit := s.cache[ipStr]
	s.cacheMu.RUnlock()
	if hit {
		return cached, cached.Label != ""
	}

	// Built-in local / private / loopback / CGNAT / Tailscale classification works even offline.
	if localInfo, isLocal := ClassifyLocalIP(addr); isLocal {
		s.putCache(ipStr, localInfo)
		return localInfo, true
	}

	// Consult VectorIndex-accelerated XDB reader under shared RLock.
	s.rwMu.RLock()
	var reader *XDBReader
	source := "ip2region_v4"
	if addr.Is4() {
		reader = s.v4
	} else {
		reader = s.v6
		source = "ip2region_v6"
	}
	if reader == nil {
		s.rwMu.RUnlock()
		return vault.IPGeoInfo{}, false
	}
	rawRegion, err := reader.Search(addr)
	structVer := reader.header.Version
	s.rwMu.RUnlock()

	if err != nil || strings.TrimSpace(rawRegion) == "" {
		return vault.IPGeoInfo{}, false
	}
	info := ParseRegionString(ipStr, rawRegion, structVer, source)
	if info.Label == "" {
		return vault.IPGeoInfo{}, false
	}
	s.putCache(ipStr, info)
	return info, true
}

func (s *Service) putCache(ipStr string, info vault.IPGeoInfo) {
	s.cacheMu.Lock()
	if len(s.cache) >= maxCacheEntries {
		clear(s.cache)
	}
	s.cache[ipStr] = info
	s.cacheMu.Unlock()
}

// Status returns a full snapshot of the IPGeo configuration, loaded databases, and sync state.
func (s *Service) Status() StatusView {
	settings := s.currentSettings()
	updSettings := s.currentUpdateSettings()

	s.cacheMu.RLock()
	cacheCnt := len(s.cache)
	s.cacheMu.RUnlock()

	s.rwMu.RLock()
	v4Status := buildDBStatusLocked(4, v4FileName, s.v4, s.meta.IPv4)
	v6Status := buildDBStatusLocked(6, v6FileName, s.v6, s.meta.IPv6)
	syncing := s.syncing
	var lastSync *time.Time
	if s.meta.LastSyncAt != nil {
		t := *s.meta.LastSyncAt
		lastSync = &t
	}
	lastSyncErr := s.meta.LastSyncError
	s.rwMu.RUnlock()

	var nextAuto *time.Time
	if settings.Enabled && settings.AutoUpdateEnabled {
		interval := time.Duration(settings.UpdateIntervalDays) * 24 * time.Hour
		var base *time.Time
		if v4Status.UpdatedAt != nil && v6Status.UpdatedAt != nil {
			if v4Status.UpdatedAt.Before(*v6Status.UpdatedAt) {
				base = v4Status.UpdatedAt
			} else {
				base = v6Status.UpdatedAt
			}
		} else if lastSync != nil {
			base = lastSync
		}
		if base != nil {
			t := base.Add(interval)
			nextAuto = &t
		}
	}

	return StatusView{
		Settings:       settings,
		DataDir:        s.ipdbDir,
		Ready:          v4Status.Loaded || v6Status.Loaded,
		FullReady:      v4Status.Loaded && v6Status.Loaded,
		Syncing:        syncing,
		IPv4:           v4Status,
		IPv6:           v6Status,
		LastSyncAt:     lastSync,
		LastSyncError:  lastSyncErr,
		NextAutoSyncAt: nextAuto,
		MirrorMode:     updSettings.MirrorMode,
		CacheEntries:   cacheCnt,
		DefaultV4URL:   DefaultV4URL,
		DefaultV6URL:   DefaultV6URL,
	}
}

func buildDBStatusLocked(ver int, name string, reader *XDBReader, meta dbFileMeta) DBFileStatus {
	st := DBFileStatus{
		IPVersion:    ver,
		FileName:     name,
		Loaded:       reader != nil,
		Origin:       meta.Origin,
		SourceDetail: meta.SourceDetail,
		LastError:    meta.LastError,
	}
	if meta.UpdatedAt != nil {
		t := *meta.UpdatedAt
		st.UpdatedAt = &t
	}
	if reader != nil {
		st.StructureVersion = reader.header.Version
		st.FileSizeBytes = reader.fileSize
		if reader.header.CreatedAt > 0 {
			bt := time.Unix(int64(reader.header.CreatedAt), 0).UTC()
			st.BuiltAt = &bt
		}
	}
	return st
}

func (s *Service) supervisorLoop() {
	defer close(s.doneCh)

	// Short startup delay so HTTP listener comes up immediately.
	initTimer := time.NewTimer(s.initialDelay)
	select {
	case <-s.stopCh:
		initTimer.Stop()
		return
	case <-s.wakeCh:
		initTimer.Stop()
	case <-initTimer.C:
	}

	s.maybeAutoSync()

	ticker := time.NewTicker(1 * time.Hour)
	defer ticker.Stop()

	for {
		select {
		case <-s.stopCh:
			return
		case <-s.wakeCh:
			s.maybeAutoSync()
		case <-ticker.C:
			s.maybeAutoSync()
		}
	}
}

func (s *Service) maybeAutoSync() {
	if s.store != nil && !s.store.IsReady() {
		return
	}
	settings := s.currentSettings()
	if !settings.Enabled {
		return
	}

	now := time.Now().UTC()
	interval := time.Duration(settings.UpdateIntervalDays) * 24 * time.Hour

	s.rwMu.RLock()
	needV4 := s.v4 == nil || (settings.AutoUpdateEnabled && (s.meta.IPv4.UpdatedAt == nil || now.Sub(*s.meta.IPv4.UpdatedAt) >= interval))
	needV6 := s.v6 == nil || (settings.AutoUpdateEnabled && (s.meta.IPv6.UpdatedAt == nil || now.Sub(*s.meta.IPv6.UpdatedAt) >= interval))
	// Respect retry backoff after transient failures when files are missing.
	backoff := 15 * time.Minute
	if s.failCount >= 3 {
		backoff = 6 * time.Hour
	} else if s.failCount >= 2 {
		backoff = 1 * time.Hour
	}
	tooSoon := !s.lastRetry.IsZero() && now.Sub(s.lastRetry) < backoff
	s.rwMu.RUnlock()

	if (!needV4 && !needV6) || tooSoon {
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	// Abort sync cleanly if service closes.
	go func() {
		select {
		case <-s.stopCh:
			cancel()
		case <-ctx.Done():
		}
	}()

	res, err := s.syncInternal(ctx, needV4, needV6, "auto_sync", "system")
	if err != nil || (needV4 && !res.IPv4Updated && res.IPv4Error != "") || (needV6 && !res.IPv6Updated && res.IPv6Error != "") {
		s.rwMu.Lock()
		s.lastRetry = time.Now().UTC()
		s.failCount++
		s.rwMu.Unlock()
	} else {
		s.rwMu.Lock()
		s.failCount = 0
		s.lastRetry = time.Time{}
		s.rwMu.Unlock()
	}
}

// SyncNow triggers an immediate download & hot-reload of IPv4 and/or IPv6 ip2region databases.
// target can be "", "all", "v4", or "v6".
func (s *Service) SyncNow(ctx context.Context, target, clientIP string) (*SyncResult, error) {
	doV4 := true
	doV6 := true
	switch strings.ToLower(strings.TrimSpace(target)) {
	case "v4", "ipv4":
		doV6 = false
	case "v6", "ipv6":
		doV4 = false
	}
	return s.syncInternal(ctx, doV4, doV6, "auto_sync", clientIP)
}

func (s *Service) syncInternal(ctx context.Context, doV4, doV6 bool, origin, clientIP string) (*SyncResult, error) {
	s.syncMu.Lock()
	defer s.syncMu.Unlock()

	if err := os.MkdirAll(s.ipdbDir, 0o700); err != nil {
		return nil, fmt.Errorf("创建 ipdb 目录失败: %w", err)
	}

	s.rwMu.Lock()
	s.syncing = true
	s.rwMu.Unlock()
	defer func() {
		s.rwMu.Lock()
		s.syncing = false
		s.rwMu.Unlock()
	}()

	settings := s.currentSettings()
	updSettings := s.currentUpdateSettings()
	mirrors := updater.ResolveCandidateMirrors(updSettings, updater.DefaultBuiltinMirrors())

	v4URL := strings.TrimSpace(settings.CustomV4URL)
	if v4URL == "" {
		v4URL = DefaultV4URL
	}
	v6URL := strings.TrimSpace(settings.CustomV6URL)
	if v6URL == "" {
		v6URL = DefaultV6URL
	}

	res := &SyncResult{}
	var errs []string

	if doV4 {
		srcDetail, err := s.downloadAndInstall(ctx, 4, v4FileName, v4URL, mirrors, origin)
		if err != nil {
			res.IPv4Error = err.Error()
			errs = append(errs, "IPv4: "+err.Error())
			s.rwMu.Lock()
			s.meta.IPv4.LastError = err.Error()
			s.saveDiskMetadataLocked()
			s.rwMu.Unlock()
		} else {
			res.IPv4Updated = true
			log.Printf("[IPGeo] IPv4 归属库同步成功 (%s)", srcDetail)
		}
	}

	if doV6 {
		srcDetail, err := s.downloadAndInstall(ctx, 6, v6FileName, v6URL, mirrors, origin)
		if err != nil {
			res.IPv6Error = err.Error()
			errs = append(errs, "IPv6: "+err.Error())
			s.rwMu.Lock()
			s.meta.IPv6.LastError = err.Error()
			s.saveDiskMetadataLocked()
			s.rwMu.Unlock()
		} else {
			res.IPv6Updated = true
			log.Printf("[IPGeo] IPv6 归属库同步成功 (%s)", srcDetail)
		}
	}

	now := time.Now().UTC()
	s.rwMu.Lock()
	s.meta.LastSyncAt = &now
	s.meta.LastSyncError = strings.Join(errs, "；")
	s.saveDiskMetadataLocked()
	s.rwMu.Unlock()

	if s.store != nil && clientIP != "" && clientIP != "system" {
		summary := fmt.Sprintf("IPv4=%v, IPv6=%v", res.IPv4Updated, res.IPv6Updated)
		if len(errs) > 0 {
			summary += " (" + strings.Join(errs, "; ") + ")"
		}
		s.store.RecordAudit("ipgeo.sync", "ipdb", summary, clientIP, len(errs) == 0)
	}

	res.Status = s.Status()
	if len(errs) > 0 && !res.IPv4Updated && !res.IPv6Updated {
		return res, errors.New(strings.Join(errs, "；"))
	}
	return res, nil
}

func isGitHubHostedURL(rawURL string) bool {
	u, err := url.Parse(rawURL)
	if err != nil {
		return false
	}
	h := strings.ToLower(u.Hostname())
	return h == "github.com" || h == "raw.githubusercontent.com" || strings.HasSuffix(h, ".githubusercontent.com")
}

func (s *Service) downloadAndInstall(
	ctx context.Context,
	ipVersion int,
	fileName string,
	rawURL string,
	mirrors []updater.MirrorNode,
	origin string,
) (string, error) {
	type attempt struct {
		label string
		url   string
	}
	var attempts []attempt
	if isGitHubHostedURL(rawURL) && len(mirrors) > 0 {
		for _, m := range mirrors {
			attempts = append(attempts, attempt{
				label: m.Name,
				url:   updater.BuildMirroredURL(m, rawURL),
			})
		}
	} else {
		attempts = append(attempts, attempt{
			label: "自定义地址",
			url:   rawURL,
		})
	}

	tmpPath := filepath.Join(s.ipdbDir, fmt.Sprintf("%s.download.%d.tmp", fileName, time.Now().UnixNano()))
	defer func() { _ = os.Remove(tmpPath) }()

	var lastErr error
	for _, att := range attempts {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		if err := s.fetchToFile(ctx, att.url, tmpPath); err != nil {
			lastErr = fmt.Errorf("%s: %w", att.label, err)
			continue
		}
		if _, _, err := VerifyXDBFile(tmpPath, ipVersion); err != nil {
			lastErr = fmt.Errorf("%s: 校验失败 (%w)", att.label, err)
			_ = os.Remove(tmpPath)
			continue
		}
		if err := s.installVerifiedFile(tmpPath, ipVersion, fileName, origin, att.label); err != nil {
			return "", err
		}
		return att.label, nil
	}
	if lastErr == nil {
		lastErr = errors.New("未找到可用下载线路")
	}
	return "", lastErr
}

func (s *Service) fetchToFile(ctx context.Context, fetchURL, dstTmp string) error {
	reqCtx, cancel := context.WithTimeout(ctx, 75*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, fetchURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", ipGeoUserAgent)

	resp, err := s.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}

	out, err := os.OpenFile(dstTmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}

	written, copyErr := io.Copy(out, io.LimitReader(resp.Body, XDBMaxFileBytes+1))
	closeErr := out.Close()
	if copyErr != nil {
		return copyErr
	}
	if closeErr != nil {
		return closeErr
	}
	if written > XDBMaxFileBytes {
		return fmt.Errorf("文件大小超过 %d MB 安全上限", XDBMaxFileBytes>>20)
	}
	if written <= XDBMinFileBytes {
		return fmt.Errorf("下载内容不完整 (%d 字节)", written)
	}
	return nil
}

// ImportUploadedXDB validates and atomically installs a manually uploaded ip2region .xdb file.
// If expectedIPVersion is 0, the IP protocol version (4 or 6) is auto-detected from the XDB header.
func (s *Service) ImportUploadedXDB(expectedIPVersion int, r io.Reader, filename, clientIP string) (int, StatusView, error) {
	s.syncMu.Lock()
	defer s.syncMu.Unlock()

	if err := os.MkdirAll(s.ipdbDir, 0o700); err != nil {
		return 0, s.Status(), fmt.Errorf("创建 ipdb 目录失败: %w", err)
	}

	tmpPath := filepath.Join(s.ipdbDir, fmt.Sprintf("upload.%d.tmp", time.Now().UnixNano()))
	defer func() { _ = os.Remove(tmpPath) }()

	out, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return 0, s.Status(), fmt.Errorf("创建临时文件失败: %w", err)
	}
	written, copyErr := io.Copy(out, io.LimitReader(r, XDBMaxFileBytes+1))
	closeErr := out.Close()
	if copyErr != nil {
		return 0, s.Status(), fmt.Errorf("读取上传文件失败: %w", copyErr)
	}
	if closeErr != nil {
		return 0, s.Status(), fmt.Errorf("写入临时文件失败: %w", closeErr)
	}
	if written > XDBMaxFileBytes {
		return 0, s.Status(), fmt.Errorf("%w: 上传文件超过 %d MB 限制", vault.ErrInvalidInput, XDBMaxFileBytes>>20)
	}

	hdr, _, err := VerifyXDBFile(tmpPath, expectedIPVersion)
	if err != nil {
		return 0, s.Status(), fmt.Errorf("%w: %v", vault.ErrInvalidInput, err)
	}

	targetName := v4FileName
	if hdr.IPVersion == 6 {
		targetName = v6FileName
	}
	detail := strings.TrimSpace(filepath.Base(filename))
	if detail == "" || detail == "." || detail == "/" {
		detail = targetName
	}

	if err := s.installVerifiedFile(tmpPath, hdr.IPVersion, targetName, "manual_upload", "手动上传: "+detail); err != nil {
		return 0, s.Status(), err
	}

	if s.store != nil {
		s.store.RecordAudit("ipgeo.upload", targetName, fmt.Sprintf("手动上传 IPv%d 归属库 (%s, %.2f MB)", hdr.IPVersion, detail, float64(written)/(1024*1024)), clientIP, true)
	}
	return hdr.IPVersion, s.Status(), nil
}

// installVerifiedFile performs a Windows-safe atomic swap and hot-reload of an already-verified XDB file.
func (s *Service) installVerifiedFile(tmpPath string, ipVersion int, targetName, origin, sourceDetail string) error {
	dstPath := filepath.Join(s.ipdbDir, targetName)
	now := time.Now().UTC()

	s.rwMu.Lock()
	defer s.rwMu.Unlock()

	// Close current handle first so Windows never hits a file-sharing lock during os.Rename.
	if ipVersion == 4 && s.v4 != nil {
		_ = s.v4.Close()
		s.v4 = nil
	} else if ipVersion == 6 && s.v6 != nil {
		_ = s.v6.Close()
		s.v6 = nil
	}

	if err := replaceFile(tmpPath, dstPath); err != nil {
		// Best-effort restore existing handle if swap failed before replacing dstPath.
		if old, oErr := OpenXDB(dstPath); oErr == nil {
			if ipVersion == 4 {
				s.v4 = old
			} else {
				s.v6 = old
			}
		}
		return fmt.Errorf("替换 %s 失败: %w", targetName, err)
	}

	reader, err := OpenXDB(dstPath)
	if err != nil {
		return fmt.Errorf("加载新库 %s 失败: %w", targetName, err)
	}

	if ipVersion == 4 {
		s.v4 = reader
		s.meta.IPv4 = dbFileMeta{
			UpdatedAt:    &now,
			Origin:       origin,
			SourceDetail: sourceDetail,
			LastError:    "",
		}
	} else {
		s.v6 = reader
		s.meta.IPv6 = dbFileMeta{
			UpdatedAt:    &now,
			Origin:       origin,
			SourceDetail: sourceDetail,
			LastError:    "",
		}
	}
	s.saveDiskMetadataLocked()
	s.clearCache()
	return nil
}

func replaceFile(src, dst string) error {
	if err := os.Rename(src, dst); err == nil {
		return nil
	} else if runtime.GOOS == "windows" {
		_ = os.Remove(dst)
		return os.Rename(src, dst)
	} else {
		return err
	}
}
