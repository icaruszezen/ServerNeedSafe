package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"log"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/icaruszezen/ServerNeedSafe/internal/aiops"
	"github.com/icaruszezen/ServerNeedSafe/internal/auth"
	"github.com/icaruszezen/ServerNeedSafe/internal/business"
	"github.com/icaruszezen/ServerNeedSafe/internal/ipgeo"
	"github.com/icaruszezen/ServerNeedSafe/internal/mcp"
	"github.com/icaruszezen/ServerNeedSafe/internal/monitor"
	"github.com/icaruszezen/ServerNeedSafe/internal/newapi"
	"github.com/icaruszezen/ServerNeedSafe/internal/qqbot"
	"github.com/icaruszezen/ServerNeedSafe/internal/sshmanager"
	"github.com/icaruszezen/ServerNeedSafe/internal/updater"
	"github.com/icaruszezen/ServerNeedSafe/internal/vault"
	"github.com/icaruszezen/ServerNeedSafe/internal/version"
	"github.com/icaruszezen/ServerNeedSafe/internal/vuln"
)

const (
	desktopGuardCookieName = "sns_desktop_guard"
	adminSessionCookieName = "sns_admin_session"
)

// Config holds dependencies for the ServerNeedSafe HTTP/WebSocket daemon.
// Store, SSH, Monitor, and AI run natively in-process 7x24 with split encrypted secrets +
// non-encrypted runtime storage so background monitoring & patrol never lock or stall.
type Config struct {
	DeployMode             string // "server" or "desktop"
	Store                  *vault.Store
	SSH                    *sshmanager.Manager
	Monitor                *monitor.Engine
	NewAPI                 *newapi.Service
	Business               *business.Service
	AI                     *aiops.Service
	Vuln                   *vuln.Service
	QQBot                  *qqbot.Service
	IPGeo                  *ipgeo.Service
	Updater                *updater.Service
	Auth                   *auth.Manager
	StaticFS               fs.FS // Embedded frontend dist FS (optional in pure API unit tests)
	OnRestart              func(exePath, backupPath string) error
	DisableAutoUpdateCheck bool
	DisableAutoVulnSync    bool
	DisableAutoQQBot       bool
	DisableAutoNewAPI      bool
	DisableAutoBusiness    bool
	DisableAutoIPGeo       bool
}

type Server struct {
	cfg         Config
	mux         *http.ServeMux
	mcpServer   *mcp.Server
	mcpLoopback *desktopMCPLoopback
}

func NewServer(cfg Config) *Server {
	if cfg.DeployMode == "" {
		cfg.DeployMode = "server"
	}
	if cfg.Auth == nil {
		cfg.Auth, _ = auth.NewManager(auth.DefaultSessionTTL, false)
	}
	if cfg.Store != nil {
		if cfg.SSH == nil {
			cfg.SSH = sshmanager.NewManager(cfg.Store)
		}
		if cfg.IPGeo == nil {
			cfg.IPGeo = ipgeo.NewService(ipgeo.Config{
				Store:           cfg.Store,
				DisableAutoLoop: cfg.DisableAutoIPGeo || cfg.DisableAutoUpdateCheck,
			})
		}
		if cfg.IPGeo != nil {
			cfg.Store.SetIPGeoResolver(cfg.IPGeo.LookupForVault)
		}
		if cfg.Monitor == nil {
			cfg.Monitor = monitor.NewEngine(cfg.Store, cfg.SSH)
		}
		if cfg.NewAPI == nil {
			// Legacy NewAPI background scheduler stays paused by default because unified BusinessMonitor
			// migrates and polls all NewAPI assets without double-polling.
			cfg.NewAPI = newapi.NewService(newapi.ServiceConfig{
				Store:           cfg.Store,
				Monitor:         cfg.Monitor,
				DisableAutoLoop: true,
			})
		}
		if cfg.Business == nil {
			cfg.Business = business.NewService(business.ServiceConfig{
				Store:           cfg.Store,
				Monitor:         cfg.Monitor,
				DisableAutoLoop: cfg.DisableAutoBusiness || cfg.DisableAutoUpdateCheck,
			})
		}
		if cfg.AI == nil {
			cfg.AI = aiops.NewService(cfg.Store, cfg.SSH)
		}
		if cfg.QQBot == nil {
			cfg.QQBot = qqbot.NewService(qqbot.ServiceConfig{
				Store:           cfg.Store,
				DisableAutoLoop: cfg.DisableAutoQQBot,
			})
		}
		qqSvc := cfg.QQBot
		if cfg.Monitor != nil && qqSvc != nil {
			cfg.Monitor.SetAlertEventHook(func(ctx context.Context, triggered, resolved []vault.MonitorAlert) {
				qqSvc.NotifyMonitorAlerts(ctx, triggered, resolved)
			})
		}
		if cfg.AI != nil && qqSvc != nil {
			cfg.AI.SetEventNotifyHooks(qqSvc.NotifyPatrolRecord, qqSvc.NotifyExternalApproval)
		}
		if cfg.Vuln == nil {
			aiSvc := cfg.AI
			var vulnNotifier func(ctx context.Context, hits []vault.VulnAdvisory) bool
			if qqSvc != nil {
				vulnNotifier = qqSvc.NotifyVulnAdvisories
			}
			cfg.Vuln = vuln.NewService(vuln.Config{
				Store:           cfg.Store,
				AICompleter:     aiSvc.CompleteTextPrompt,
				EventNotifier:   vulnNotifier,
				DisableAutoLoop: cfg.DisableAutoVulnSync || cfg.DisableAutoUpdateCheck,
			})
		}
		if cfg.Business != nil && cfg.Vuln != nil {
			vulnSvc := cfg.Vuln
			cfg.Business.SetPostHostSweepHook(func() {
				vulnSvc.SyncExploitableAlerts()
			})
		}
		if cfg.AI != nil && cfg.Business != nil {
			bizSvc := cfg.Business
			storeRef := cfg.Store
			cfg.AI.SetApprovalPostExecHook(func(ctx context.Context, ap vault.ExternalApproval) *vault.DualVerificationReport {
				// Auto-run dual verification when approval explicitly links business targets OR targets servers
				// that host enabled business assets / have active business security events.
				hasTargets := len(ap.BusinessAssetIDs) > 0 || len(ap.BusinessEventIDs) > 0 || len(ap.AttackChainIDs) > 0
				incActive := false
				if storeRef != nil {
					if bcfg, bErr := storeRef.GetBusinessSettings(); bErr == nil {
						incActive = bcfg.ActiveMutationGlobalEnabled
						if !hasTargets && len(ap.ServerIDs) > 0 {
							for _, a := range bcfg.Assets {
								if a.Enabled && slices.Contains(ap.ServerIDs, a.ServerID) {
									hasTargets = true
									break
								}
							}
						}
					}
					if !hasTargets && len(ap.ServerIDs) > 0 {
						rt := storeRef.GetBusinessRuntimeState()
						for _, ev := range rt.Events {
							if ev.Status != vault.AlertStatusResolved && ev.ServerID != "" && slices.Contains(ap.ServerIDs, ev.ServerID) {
								hasTargets = true
								break
							}
						}
					}
				}
				if !hasTargets {
					return nil
				}
				rep, err := bizSvc.RunDualVerification(ctx, business.DualVerifyRequest{
					TriggerSource:         "approval_auto",
					ApprovalID:            ap.ID,
					AssetIDs:              ap.BusinessAssetIDs,
					ServerIDs:             ap.ServerIDs,
					EventIDs:              ap.BusinessEventIDs,
					ChainIDs:              ap.AttackChainIDs,
					IncludeActiveMutation: incActive,
					AutoResolve:           ap.AutoResolveOnPass,
					AllowedServerIDs:      ap.AllowedServerIDs,
					ClientIP:              "approval-auto",
				})
				if err != nil {
					log.Printf("[ServerNeedSafe] 审批单 %s 执行后自动双复验失败: %v", ap.ID, err)
					return nil
				}
				return rep
			})
		}
	}
	if cfg.Updater == nil {
		cfg.Updater = updater.NewService(updater.Config{
			DeployMode: cfg.DeployMode,
			Store:      cfg.Store,
			ActiveSSHCount: func() int {
				if cfg.SSH == nil {
					return 0
				}
				return len(cfg.SSH.ListActiveSessions())
			},
			OnRestart:       cfg.OnRestart,
			DisableAutoLoop: cfg.DisableAutoUpdateCheck || cfg.Store == nil,
		})
	}

	s := &Server{
		cfg:         cfg,
		mux:         http.NewServeMux(),
		mcpServer:   mcp.NewServer(cfg.Store, cfg.SSH, cfg.Monitor, cfg.AI),
		mcpLoopback: newDesktopMCPLoopback(),
	}
	if s.mcpServer != nil && s.cfg.Business != nil {
		s.mcpServer.SetBusinessService(s.cfg.Business)
	}
	if s.cfg.AI != nil && s.mcpServer != nil {
		s.cfg.AI.SetHeadlessMCPBridge(mcp.NewHeadlessBridge(s.mcpServer))
	}
	if s.cfg.Monitor != nil {
		s.cfg.Monitor.Start()
	}
	if s.cfg.NewAPI != nil {
		s.cfg.NewAPI.Start()
	}
	if s.cfg.Business != nil {
		s.cfg.Business.Start()
	}
	if s.cfg.Vuln != nil {
		s.cfg.Vuln.Start()
	}
	if s.cfg.QQBot != nil {
		s.cfg.QQBot.Start()
	}
	if s.cfg.IPGeo != nil {
		s.cfg.IPGeo.Start()
	}
	if s.cfg.Updater != nil {
		s.cfg.Updater.Start()
	}
	if s.cfg.Store != nil && s.cfg.DeployMode == "desktop" {
		s.cfg.Store.RegisterOnReady(func() {
			s.syncDesktopMCPLoopback()
		})
		if s.cfg.Store.IsReady() {
			s.syncDesktopMCPLoopback()
		}
	}
	s.registerRoutes()
	return s
}

func (s *Server) Close() {
	if s.mcpLoopback != nil {
		s.mcpLoopback.Close()
	}
	if s.cfg.AI != nil {
		s.cfg.AI.Close()
	}
	if s.cfg.Business != nil {
		s.cfg.Business.Close()
	}
	if s.cfg.NewAPI != nil {
		s.cfg.NewAPI.Close()
	}
	if s.cfg.Monitor != nil {
		s.cfg.Monitor.Close()
	}
	if s.cfg.Updater != nil {
		s.cfg.Updater.Close()
	}
	if s.cfg.Vuln != nil {
		s.cfg.Vuln.Close()
	}
	if s.cfg.QQBot != nil {
		s.cfg.QQBot.Close()
	}
	if s.cfg.IPGeo != nil {
		s.cfg.IPGeo.Close()
	}
	if s.cfg.SSH != nil {
		s.cfg.SSH.CloseAllSessions()
	}
	if s.cfg.Store != nil {
		s.cfg.Store.Close()
	}
}

func (s *Server) isDaemonReady() bool {
	return s.cfg.Store != nil && s.cfg.Store.IsReady()
}

func (s *Server) Handler() http.Handler {
	return s.securityHeadersMiddleware(s.mux)
}

func (s *Server) securityHeadersMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")

		if strings.HasPrefix(r.URL.Path, "/api/") {
			w.Header().Set("Cache-Control", "no-store, no-cache, must-revalidate")
			if s.cfg.Auth.DesktopGuardEnabled() {
				c, err := r.Cookie(desktopGuardCookieName)
				if err != nil || !s.cfg.Auth.VerifyDesktopCookie(c.Value) {
					writeError(w, http.StatusForbidden, "FORBIDDEN_ORIGIN", "本地桌面安全隔离策略已拦截外部未授权进程访问")
					return
				}
			} else if r.URL.Path != "/api/mcp" {
				if origin := r.Header.Get("Origin"); origin != "" && !isSameHostOrigin(r, origin) {
					// Support cross-origin bearer-authenticated sync/API requests cleanly.
					w.Header().Set("Access-Control-Allow-Origin", origin)
					w.Header().Set("Vary", "Origin")
					w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type")
					w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
					if r.Method == http.MethodOptions {
						w.WriteHeader(http.StatusNoContent)
						return
					}
				}
			}
		}
		next.ServeHTTP(w, r)
	})
}

func isSameHostOrigin(r *http.Request, origin string) bool {
	if origin == "" {
		return true
	}
	u, err := url.Parse(origin)
	if err != nil || u.Host == "" {
		return false
	}
	if strings.EqualFold(u.Host, r.Host) {
		return true
	}
	if fwdHost := strings.TrimSpace(strings.Split(r.Header.Get("X-Forwarded-Host"), ",")[0]); fwdHost != "" {
		return strings.EqualFold(u.Host, fwdHost)
	}
	return false
}

func (s *Server) registerRoutes() {
	// Desktop bootstrap route (sets HttpOnly local instance cookie)
	s.mux.HandleFunc("GET /__desktop_boot", s.handleDesktopBoot)

	// Public healthcheck
	s.mux.HandleFunc("GET /api/health", func(w http.ResponseWriter, r *http.Request) {
		curVer := version.Current()
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":             true,
			"mode":           s.cfg.DeployMode,
			"version":        curVer.Version,
			"build":          curVer,
			"initialized":    s.cfg.Store != nil && s.cfg.Store.IsInitialized(),
			"daemon_mode":    true,
			"daemon_running": s.isDaemonReady() || (s.cfg.Store != nil && !s.cfg.Store.IsInitialized()),
		})
	})

	// Authentication & Session Lifecycle
	s.mux.HandleFunc("GET /api/auth/status", s.handleAuthStatus)
	s.mux.HandleFunc("POST /api/auth/setup", s.handleAuthSetup)
	s.mux.HandleFunc("POST /api/auth/login", s.handleAuthLogin)
	s.mux.HandleFunc("POST /api/auth/logout", s.requireAuth(s.handleAuthLogout))
	s.mux.HandleFunc("POST /api/auth/lock", s.requireAuth(s.handleAuthLock))
	s.mux.HandleFunc("POST /api/auth/password", s.requireAuth(s.handleChangePassword))

	// Vault Security Settings, Password-Encrypted Backup Export/Import & Simplified Cross-Instance Sync
	s.mux.HandleFunc("GET /api/vault/security", s.requireAuth(s.handleGetVaultSecurity))
	s.mux.HandleFunc("PUT /api/vault/settings", s.requireAuth(s.handleUpdateVaultSettings))
	s.mux.HandleFunc("DELETE /api/vault/known-hosts", s.requireAuth(s.handleDeleteKnownHost))
	s.mux.HandleFunc("POST /api/vault/export", s.requireAuth(s.handleExportVaultBackup))
	s.mux.HandleFunc("POST /api/vault/import/file", s.handleImportVaultFile)
	s.mux.HandleFunc("GET /api/vault/sync/snapshot", s.requireAuth(s.handleVaultSyncSnapshot))
	s.mux.HandleFunc("POST /api/vault/sync/apply", s.requireAuth(s.handleVaultSyncApply))
	s.mux.HandleFunc("POST /api/vault/sync/push", s.requireAuth(s.handleVaultSyncPush))
	s.mux.HandleFunc("POST /api/vault/sync/pull", s.requireAuth(s.handleVaultSyncPull))

	// Workspace Bootstrap, Servers, Groups, Credentials, Snippets & Batch SSH
	s.mux.HandleFunc("GET /api/workspace/bootstrap", s.requireAuth(s.handleWorkspaceBootstrap))
	s.mux.HandleFunc("GET /api/servers", s.requireAuth(s.handleListServers))
	s.mux.HandleFunc("POST /api/servers", s.requireAuth(s.handleCreateServer))
	s.mux.HandleFunc("PUT /api/servers/{id}", s.requireAuth(s.handleUpdateServer))
	s.mux.HandleFunc("DELETE /api/servers/{id}", s.requireAuth(s.handleDeleteServer))
	s.mux.HandleFunc("POST /api/servers/{id}/probe", s.requireAuth(s.handleProbeServer))
	s.mux.HandleFunc("POST /api/groups", s.requireAuth(s.handleAddGroup))
	s.mux.HandleFunc("DELETE /api/groups", s.requireAuth(s.handleDeleteGroup))

	s.mux.HandleFunc("GET /api/credentials", s.requireAuth(s.handleListCredentials))
	s.mux.HandleFunc("POST /api/credentials", s.requireAuth(s.handleCreateCredential))
	s.mux.HandleFunc("POST /api/credentials/import-file", s.requireAuth(s.handleImportCredentialFile))
	s.mux.HandleFunc("PUT /api/credentials/{id}", s.requireAuth(s.handleUpdateCredential))
	s.mux.HandleFunc("DELETE /api/credentials/{id}", s.requireAuth(s.handleDeleteCredential))
	s.mux.HandleFunc("POST /api/ssh/keygen", s.requireAuth(s.handleGenerateKeyPair))
	s.mux.HandleFunc("POST /api/ssh/deploy-key", s.requireAuth(s.handleDeployPublicKey))

	s.mux.HandleFunc("GET /api/snippets", s.requireAuth(s.handleListSnippets))
	s.mux.HandleFunc("POST /api/snippets", s.requireAuth(s.handleUpsertSnippet))
	s.mux.HandleFunc("DELETE /api/snippets/{id}", s.requireAuth(s.handleDeleteSnippet))
	s.mux.HandleFunc("POST /api/ssh/batch-exec", s.requireAuth(s.handleBatchExec))

	// Native SFTP File Management
	s.mux.HandleFunc("POST /api/sftp/list", s.requireAuth(s.handleSFTPList))
	s.mux.HandleFunc("POST /api/sftp/read", s.requireAuth(s.handleSFTPRead))
	s.mux.HandleFunc("POST /api/sftp/write", s.requireAuth(s.handleSFTPWrite))
	s.mux.HandleFunc("POST /api/sftp/upload", s.requireAuth(s.handleSFTPUpload))
	s.mux.HandleFunc("POST /api/sftp/download", s.requireAuth(s.handleSFTPDownload))
	s.mux.HandleFunc("POST /api/sftp/mkdir", s.requireAuth(s.handleSFTPMkdir))
	s.mux.HandleFunc("POST /api/sftp/rename", s.requireAuth(s.handleSFTPRename))
	s.mux.HandleFunc("POST /api/sftp/delete", s.requireAuth(s.handleSFTPDelete))
	s.mux.HandleFunc("POST /api/sftp/chmod", s.requireAuth(s.handleSFTPChmod))

	// 7x24 Server Status Monitoring & Telemetry
	s.mux.HandleFunc("GET /api/monitor/overview", s.requireAuth(s.handleGetMonitorOverview))
	s.mux.HandleFunc("GET /api/monitor/detail", s.requireAuth(s.handleGetServerMonitorDetail))
	s.mux.HandleFunc("POST /api/monitor/collect-all", s.requireAuth(s.handleCollectAllMonitor))
	s.mux.HandleFunc("POST /api/monitor/collect-server", s.requireAuth(s.handleCollectServerMonitor))
	s.mux.HandleFunc("POST /api/monitor/port-baseline", s.requireAuth(s.handleAcceptPortBaseline))
	s.mux.HandleFunc("POST /api/monitor/port-drift/ignore", s.requireAuth(s.handleUpdatePortDriftIgnore))
	s.mux.HandleFunc("POST /api/monitor/security-baseline", s.requireAuth(s.handleAcceptSecurityBaseline))
	s.mux.HandleFunc("POST /api/monitor/security-baseline/ssh-ip", s.requireAuth(s.handleUpdateSSHLoginIPBaseline))
	s.mux.HandleFunc("POST /api/monitor/test-webhook", s.requireAuth(s.handleTestMonitorWebhook))
	s.mux.HandleFunc("GET /api/monitor/alerts", s.requireAuth(s.handleListMonitorAlerts))
	s.mux.HandleFunc("POST /api/monitor/alerts/ack", s.requireAuth(s.handleAckMonitorAlert))
	s.mux.HandleFunc("POST /api/monitor/alerts/ack-bulk", s.requireAuth(s.handleAckMonitorAlertsBulk))
	s.mux.HandleFunc("POST /api/monitor/alerts/resolve", s.requireAuth(s.handleResolveMonitorAlert))
	s.mux.HandleFunc("POST /api/monitor/alerts/clear-resolved", s.requireAuth(s.handleClearResolvedMonitorAlerts))
	s.mux.HandleFunc("GET /api/monitor/policy", s.requireAuth(s.handleGetMonitorPolicy))
	s.mux.HandleFunc("PUT /api/monitor/policy", s.requireAuth(s.handleUpdateMonitorPolicy))
	s.mux.HandleFunc("POST /api/monitor/clear-history", s.requireAuth(s.handleClearMonitorHistory))
	s.mux.HandleFunc("GET /api/monitor/export", s.requireAuth(s.handleExportMonitorHistory))

	// 7x24 NewAPI Attack & Security Monitor
	s.mux.HandleFunc("GET /api/newapi/overview", s.requireAuth(s.handleGetNewAPIOverview))
	s.mux.HandleFunc("GET /api/newapi/instances/{id}", s.requireAuth(s.handleGetNewAPIInstanceDetail))
	s.mux.HandleFunc("POST /api/newapi/discover", s.requireAuth(s.handleDiscoverNewAPI))
	s.mux.HandleFunc("POST /api/newapi/discover/ignore", s.requireAuth(s.handleIgnoreNewAPIDiscovery))
	s.mux.HandleFunc("POST /api/newapi/discover/restore", s.requireAuth(s.handleRestoreNewAPIDiscoveries))
	s.mux.HandleFunc("POST /api/newapi/instances", s.requireAuth(s.handleUpsertNewAPIInstance))
	s.mux.HandleFunc("DELETE /api/newapi/instances/{id}", s.requireAuth(s.handleDeleteNewAPIInstance))
	s.mux.HandleFunc("POST /api/newapi/inspect", s.requireAuth(s.handleInspectNewAPI))
	s.mux.HandleFunc("PUT /api/newapi/policy", s.requireAuth(s.handleUpdateNewAPIPolicy))
	s.mux.HandleFunc("POST /api/newapi/whitelist", s.requireAuth(s.handleAddNewAPIWhitelist))
	s.mux.HandleFunc("POST /api/newapi/events/status", s.requireAuth(s.handleUpdateNewAPIEventStatus))
	s.mux.HandleFunc("POST /api/newapi/events/clear-resolved", s.requireAuth(s.handleClearResolvedNewAPIEvents))
	s.mux.HandleFunc("POST /api/newapi/test-webhook", s.requireAuth(s.handleTestNewAPIWebhook))

	// Unified 7x24 Business & Defense-in-Depth Security Monitor
	s.mux.HandleFunc("GET /api/business/overview", s.requireAuth(s.handleGetBusinessOverview))
	s.mux.HandleFunc("GET /api/business/assets/{id}", s.requireAuth(s.handleGetBusinessAssetDetail))
	s.mux.HandleFunc("POST /api/business/discover", s.requireAuth(s.handleDiscoverBusiness))
	s.mux.HandleFunc("POST /api/business/discover/ignore", s.requireAuth(s.handleIgnoreBusinessDiscovery))
	s.mux.HandleFunc("POST /api/business/discover/restore", s.requireAuth(s.handleRestoreBusinessDiscoveries))
	s.mux.HandleFunc("POST /api/business/assets", s.requireAuth(s.handleUpsertBusinessAsset))
	s.mux.HandleFunc("POST /api/business/assets/redetect", s.requireAuth(s.handleRedetectBusinessAsset))
	s.mux.HandleFunc("DELETE /api/business/assets/{id}", s.requireAuth(s.handleDeleteBusinessAsset))
	s.mux.HandleFunc("POST /api/business/inspect", s.requireAuth(s.handleInspectBusiness))
	s.mux.HandleFunc("PUT /api/business/policy", s.requireAuth(s.handleUpdateBusinessPolicy))
	s.mux.HandleFunc("PUT /api/business/hosts/{id}/policy", s.requireAuth(s.handleUpdateBusinessHostPolicy))
	s.mux.HandleFunc("POST /api/business/whitelist", s.requireAuth(s.handleAddBusinessWhitelist))
	s.mux.HandleFunc("POST /api/business/events/status", s.requireAuth(s.handleUpdateBusinessEventStatus))
	s.mux.HandleFunc("POST /api/business/events/clear-resolved", s.requireAuth(s.handleClearResolvedBusinessEvents))
	s.mux.HandleFunc("POST /api/business/test-webhook", s.requireAuth(s.handleTestBusinessWebhook))
	s.mux.HandleFunc("POST /api/business/verify", s.requireAuth(s.handleRunBusinessDualVerification))
	s.mux.HandleFunc("GET /api/business/verifications", s.requireAuth(s.handleListBusinessDualVerifications))
	s.mux.HandleFunc("POST /api/business/preflight-gate", s.requireAuth(s.handleRunBusinessPreFlightGate))
	s.mux.HandleFunc("POST /api/business/backups", s.requireAuth(s.handleUpsertBusinessBackupTarget))
	s.mux.HandleFunc("DELETE /api/business/backups/{id}", s.requireAuth(s.handleDeleteBusinessBackupTarget))
	s.mux.HandleFunc("POST /api/business/backups/{id}/drill", s.requireAuth(s.handleRecordBackupRestoreDrill))
	s.mux.HandleFunc("POST /api/business/backups/inspect", s.requireAuth(s.handleInspectBusinessBackups))
	s.mux.HandleFunc("POST /api/business/ct-scan", s.requireAuth(s.handleRunBusinessCTScan))

	// 7x24 AI Ops Agent, SSE Streaming, Global AGENTS.md, Hybrid Memory, Runbooks & Scheduled Patrol
	s.mux.HandleFunc("GET /api/ai/overview", s.requireAuth(s.handleGetAIOverview))
	s.mux.HandleFunc("POST /api/ai/providers", s.requireAuth(s.handleUpsertAIProvider))
	s.mux.HandleFunc("PUT /api/ai/active-provider", s.requireAuth(s.handleSetActiveAIProvider))
	s.mux.HandleFunc("DELETE /api/ai/providers/{id}", s.requireAuth(s.handleDeleteAIProvider))
	s.mux.HandleFunc("POST /api/ai/test-provider", s.requireAuth(s.handleTestAIProvider))
	s.mux.HandleFunc("POST /api/ai/provider-models", s.requireAuth(s.handleFetchAIProviderModels))
	s.mux.HandleFunc("POST /api/ai/model-catalog/sync", s.requireAuth(s.handleSyncAIModelCatalog))
	s.mux.HandleFunc("GET /api/ai/antigravity-cli/status", s.requireAuth(s.handleGetAntigravityCLIStatus))
	s.mux.HandleFunc("PUT /api/ai/antigravity-cli/config", s.requireAuth(s.handleUpdateAntigravityCLIConfig))
	s.mux.HandleFunc("POST /api/ai/antigravity-cli/models", s.requireAuth(s.handleListAntigravityCLIModels))
	s.mux.HandleFunc("POST /api/ai/antigravity-cli/test", s.requireAuth(s.handleTestAntigravityCLI))
	s.mux.HandleFunc("POST /api/ai/antigravity-cli/permissions/apply", s.requireAuth(s.handleApplyAntigravityCLIPermissions))
	s.mux.HandleFunc("PUT /api/ai/agents-md", s.requireAuth(s.handleUpdateAgentsMD))
	s.mux.HandleFunc("PUT /api/ai/memory-config", s.requireAuth(s.handleUpdateAIMemoryConfig))
	s.mux.HandleFunc("POST /api/ai/agents-md-proposals/resolve", s.requireAuth(s.handleResolveAgentsMDProposal))
	s.mux.HandleFunc("GET /api/ai/sessions", s.requireAuth(s.handleListAISessions))
	s.mux.HandleFunc("POST /api/ai/sessions", s.requireAuth(s.handleCreateAISession))
	s.mux.HandleFunc("GET /api/ai/sessions/{id}", s.requireAuth(s.handleGetAISession))
	s.mux.HandleFunc("PUT /api/ai/sessions/{id}", s.requireAuth(s.handleUpdateAISession))
	s.mux.HandleFunc("DELETE /api/ai/sessions/{id}", s.requireAuth(s.handleDeleteAISession))
	s.mux.HandleFunc("GET /api/ai/sessions/{id}/context", s.requireAuth(s.handleInspectAISessionContext))
	s.mux.HandleFunc("POST /api/ai/sessions/{id}/compact", s.requireAuth(s.handleCompactAISession))
	s.mux.HandleFunc("GET /api/ai/sessions/{id}/stream", s.requireAuth(s.handleAttachAISessionStream))
	s.mux.HandleFunc("POST /api/ai/sessions/{id}/stop", s.requireAuth(s.handleStopAISessionRun))
	s.mux.HandleFunc("POST /api/ai/chat/start", s.requireAuth(s.handleStartAIChat))
	s.mux.HandleFunc("POST /api/ai/chat/stream", s.requireAuth(s.handleStreamAIChat))
	s.mux.HandleFunc("POST /api/ai/approval/start", s.requireAuth(s.handleStartAIApproval))
	s.mux.HandleFunc("POST /api/ai/approval/stream", s.requireAuth(s.handleStreamAIApproval))
	s.mux.HandleFunc("PUT /api/ai/host-memory/{serverId}", s.requireAuth(s.handleUpsertHostMemory))
	s.mux.HandleFunc("DELETE /api/ai/host-memory/{serverId}", s.requireAuth(s.handleDeleteHostMemory))
	s.mux.HandleFunc("POST /api/ai/host-memory/sync-monitor", s.requireAuth(s.handleSyncHostMemoryFromMonitor))
	s.mux.HandleFunc("GET /api/ai/memories", s.requireAuth(s.handleListAIMemories))
	s.mux.HandleFunc("POST /api/ai/memories", s.requireAuth(s.handleUpsertAIMemory))
	s.mux.HandleFunc("DELETE /api/ai/memories/{id}", s.requireAuth(s.handleDeleteAIMemory))
	s.mux.HandleFunc("POST /api/ai/runbook-proposals/resolve", s.requireAuth(s.handleResolveRunbookProposal))
	s.mux.HandleFunc("POST /api/ai/runbooks", s.requireAuth(s.handleUpsertRunbook))
	s.mux.HandleFunc("DELETE /api/ai/runbooks/{id}", s.requireAuth(s.handleDeleteRunbook))
	s.mux.HandleFunc("PUT /api/ai/patrol/config", s.requireAuth(s.handleUpdatePatrolConfig))
	s.mux.HandleFunc("GET /api/ai/patrol/records", s.requireAuth(s.handleListPatrolRecords))
	s.mux.HandleFunc("POST /api/ai/patrol/run", s.requireAuth(s.handleRunPatrolNow))
	s.mux.HandleFunc("POST /api/ai/patrol/records/{id}/retry", s.requireAuth(s.handleRetryPatrolRecord))
	s.mux.HandleFunc("POST /api/ai/patrol/records/{id}/release", s.requireAuth(s.handleReleasePatrolRecord))
	s.mux.HandleFunc("POST /api/ai/test-webhook", s.requireAuth(s.handleTestAIWebhook))

	// External AI Takeover (MCP Streamable HTTP Gateway, Persistent Scoped Tokens & External HITL Approvals)
	s.mux.HandleFunc("GET /api/ai/mcp/overview", s.requireAuth(s.handleGetMCPOverview))
	s.mux.HandleFunc("PUT /api/ai/mcp/config", s.requireAuth(s.handleUpdateMCPConfig))
	s.mux.HandleFunc("POST /api/ai/mcp/tokens", s.requireAuth(s.handleCreateMCPToken))
	s.mux.HandleFunc("PUT /api/ai/mcp/tokens/{id}", s.requireAuth(s.handleUpdateMCPToken))
	s.mux.HandleFunc("DELETE /api/ai/mcp/tokens/{id}", s.requireAuth(s.handleDeleteMCPToken))
	s.mux.HandleFunc("GET /api/ai/approvals", s.requireAuth(s.handleListUnifiedApprovals))
	s.mux.HandleFunc("GET /api/ai/external-approvals", s.requireAuth(s.handleListExternalApprovals))
	s.mux.HandleFunc("GET /api/ai/external-approvals/{id}", s.requireAuth(s.handleGetExternalApproval))
	s.mux.HandleFunc("POST /api/ai/external-approvals/{id}/resolve", s.requireAuth(s.handleResolveExternalApproval))
	s.mux.HandleFunc("POST /api/ai/external-approvals/{id}/cancel", s.requireAuth(s.handleCancelExternalApproval))
	s.mux.HandleFunc("POST /api/ai/external-approvals/{id}/verify", s.requireAuth(s.handleVerifyExternalApproval))

	// Built-in MCP Streamable HTTP endpoint (authenticates strictly via scoped MCP Bearer Token, never admin session)
	if s.mcpServer != nil {
		s.mux.Handle("/api/mcp", s.mcpServer.HTTPHandler(false))
	}

	// 7x24 Vulnerability Monitor (Multi-Source Official Advisory Rolling Feed)
	s.mux.HandleFunc("GET /api/vulns/overview", s.requireAuth(s.handleGetVulnOverview))
	s.mux.HandleFunc("POST /api/vulns/sync", s.requireAuth(s.handleSyncVulnsNow))
	s.mux.HandleFunc("PUT /api/vulns/config", s.requireAuth(s.handleUpdateVulnConfig))
	s.mux.HandleFunc("POST /api/vulns/custom-apps", s.requireAuth(s.handleUpsertCustomVulnApp))
	s.mux.HandleFunc("DELETE /api/vulns/custom-apps/{id}", s.requireAuth(s.handleDeleteCustomVulnApp))
	s.mux.HandleFunc("POST /api/vulns/state", s.requireAuth(s.handleUpdateVulnState))
	s.mux.HandleFunc("POST /api/vulns/mark-all-read", s.requireAuth(s.handleMarkAllVulnsRead))
	s.mux.HandleFunc("POST /api/vulns/{id}/explain", s.requireAuth(s.handleExplainVuln))
	s.mux.HandleFunc("POST /api/vulns/test-webhook", s.requireAuth(s.handleTestVulnWebhook))

	// 7x24 QQ Open Platform API v2 WebSocket Event Notification Gateway
	s.mux.HandleFunc("GET /api/notifications/qqbot/overview", s.requireAuth(s.handleGetQQBotOverview))
	s.mux.HandleFunc("PUT /api/notifications/qqbot/config", s.requireAuth(s.handleUpdateQQBotConfig))
	s.mux.HandleFunc("POST /api/notifications/qqbot/targets", s.requireAuth(s.handleUpsertQQBotTarget))
	s.mux.HandleFunc("DELETE /api/notifications/qqbot/targets/{id}", s.requireAuth(s.handleDeleteQQBotTarget))
	s.mux.HandleFunc("POST /api/notifications/qqbot/bind-code", s.requireAuth(s.handleGenerateQQBotBindCode))
	s.mux.HandleFunc("POST /api/notifications/qqbot/probe", s.requireAuth(s.handleProbeQQBot))
	s.mux.HandleFunc("POST /api/notifications/qqbot/reconnect", s.requireAuth(s.handleReconnectQQBot))
	s.mux.HandleFunc("POST /api/notifications/qqbot/test-push", s.requireAuth(s.handleTestQQBotPush))
	s.mux.HandleFunc("POST /api/notifications/qqbot/clear-logs", s.requireAuth(s.handleClearQQBotLogs))

	// Offline IP Geolocation Database (ip2region IPv4 + IPv6)
	s.mux.HandleFunc("GET /api/system/ipgeo/status", s.requireAuth(s.handleGetIPGeoStatus))
	s.mux.HandleFunc("PUT /api/system/ipgeo/config", s.requireAuth(s.handleUpdateIPGeoConfig))
	s.mux.HandleFunc("POST /api/system/ipgeo/sync", s.requireAuth(s.handleSyncIPGeoNow))
	s.mux.HandleFunc("POST /api/system/ipgeo/upload", s.requireAuth(s.handleUploadIPGeoXDB))
	s.mux.HandleFunc("POST /api/system/ipgeo/lookup", s.requireAuth(s.handleLookupIPGeo))

	// GitHub Release Auto-Detection, China Mirror Probing & Self-Update
	s.mux.HandleFunc("GET /api/system/update/status", s.requireAuth(s.handleGetUpdateStatus))
	s.mux.HandleFunc("POST /api/system/update/check", s.requireAuth(s.handleCheckUpdateNow))
	s.mux.HandleFunc("POST /api/system/update/mirrors/probe", s.requireAuth(s.handleProbeUpdateMirrors))
	s.mux.HandleFunc("PUT /api/system/update/config", s.requireAuth(s.handleUpdateUpdateConfig))
	s.mux.HandleFunc("POST /api/system/update/skip", s.requireAuth(s.handleSkipUpdateVersion))
	s.mux.HandleFunc("POST /api/system/update/apply", s.requireAuth(s.handleApplyUpdate))

	// Native WebSocket Interactive SSH PTY Terminal
	s.mux.HandleFunc("GET /api/ws/terminal", s.requireAuth(s.handleWebSocketTerminal))

	// Embedded Lightweight Single-Page Web Application
	if s.cfg.StaticFS != nil {
		fileServer := http.FileServer(http.FS(s.cfg.StaticFS))
		s.mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
			if strings.HasPrefix(r.URL.Path, "/api/") {
				writeError(w, http.StatusNotFound, "NOT_FOUND", "API 路径不存在")
				return
			}
			cleanPath := strings.TrimPrefix(r.URL.Path, "/")
			if strings.HasPrefix(cleanPath, "assets/") {
				w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
			} else {
				w.Header().Set("Cache-Control", "no-cache")
			}
			if cleanPath == "" {
				cleanPath = "index.html"
			}
			if _, err := fs.Stat(s.cfg.StaticFS, cleanPath); err != nil {
				w.Header().Set("Cache-Control", "no-cache")
				r2 := new(http.Request)
				*r2 = *r
				r2.URL = new(url.URL)
				*r2.URL = *r.URL
				r2.URL.Path = "/"
				fileServer.ServeHTTP(w, r2)
				return
			}
			fileServer.ServeHTTP(w, r)
		})
	}
}

func extractSessionToken(r *http.Request) string {
	hdr := strings.TrimSpace(r.Header.Get("Authorization"))
	if strings.HasPrefix(strings.ToLower(hdr), "bearer ") {
		if tok := strings.TrimSpace(hdr[7:]); tok != "" {
			return tok
		}
	}
	if c, err := r.Cookie(adminSessionCookieName); err == nil && strings.TrimSpace(c.Value) != "" {
		return strings.TrimSpace(c.Value)
	}
	return ""
}

func isRequestHTTPS(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}
	return strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")), "https")
}

func (s *Server) setAdminSessionCookie(w http.ResponseWriter, r *http.Request, token string) {
	http.SetCookie(w, &http.Cookie{
		Name:     adminSessionCookieName,
		Value:    token,
		Path:     "/",
		MaxAge:   int(s.cfg.Auth.SessionTTL().Seconds()),
		HttpOnly: true,
		Secure:   isRequestHTTPS(r),
		SameSite: http.SameSiteLaxMode,
	})
}

func (s *Server) clearAdminSessionCookie(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{
		Name:     adminSessionCookieName,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   isRequestHTTPS(r),
		SameSite: http.SameSiteLaxMode,
	})
}

func (s *Server) currentSessionIdleTimeout() time.Duration {
	if s.isDaemonReady() {
		if settings, err := s.cfg.Store.GetSettings(); err == nil {
			if settings.AutoLockMinutes <= 0 {
				return 0
			}
			return time.Duration(settings.AutoLockMinutes) * time.Minute
		}
	}
	return 0
}

func (s *Server) validateRequestSession(r *http.Request, touch bool) (*auth.Session, bool) {
	if s.cfg.Store == nil || !s.cfg.Store.IsReady() {
		return nil, false
	}
	tok := extractSessionToken(r)
	if tok == "" {
		return nil, false
	}
	authVer := s.cfg.Store.AuthVersion()
	sess, err := s.cfg.Auth.ValidateSessionWithIdle(tok, authVer, s.currentSessionIdleTimeout(), touch)
	if err != nil {
		return nil, false
	}
	return sess, true
}

func (s *Server) requireAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.cfg.Store == nil || !s.cfg.Store.IsInitialized() {
			writeError(w, http.StatusUnauthorized, "VAULT_NOT_INIT", vault.ErrVaultNotInit.Error())
			return
		}
		if _, ok := s.validateRequestSession(r, true); !ok {
			writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "尚未登录管理后台或会话已过期，请重新输入管理员密码")
			return
		}
		next(w, r)
	}
}

func decodeJSON(r *http.Request, dst any, maxBytes int64) error {
	if maxBytes <= 0 {
		maxBytes = 16 * 1024 * 1024
	}
	dec := json.NewDecoder(http.MaxBytesReader(nil, r.Body, maxBytes))
	return dec.Decode(dst)
}

func decodeOptionalJSON(r *http.Request, dst any, maxBytes int64) error {
	if r == nil || r.Body == nil {
		return nil
	}
	err := decodeJSON(r, dst, maxBytes)
	if errors.Is(err, io.EOF) {
		return nil
	}
	return err
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeError(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, map[string]any{
		"error": message,
		"code":  code,
	})
}

func writeDomainError(w http.ResponseWriter, err error) {
	var hkErr *sshmanager.HostKeyUntrustedError
	switch {
	case errors.As(err, &hkErr):
		writeJSON(w, http.StatusConflict, map[string]any{
			"error":    hkErr.Error(),
			"code":     "HOST_KEY_UNTRUSTED",
			"host_key": hkErr,
		})
	case errors.Is(err, aiops.ErrSessionRunActive):
		writeError(w, http.StatusConflict, "SESSION_BUSY", err.Error())
	case errors.Is(err, vault.ErrVaultNotInit):
		writeError(w, http.StatusBadRequest, "VAULT_NOT_INIT", err.Error())
	case errors.Is(err, vault.ErrVaultAlreadyInit):
		writeError(w, http.StatusConflict, "VAULT_ALREADY_INIT", err.Error())
	case errors.Is(err, vault.ErrVaultLocked):
		writeError(w, http.StatusConflict, "LEGACY_MIGRATION_REQUIRED", err.Error())
	case errors.Is(err, vault.ErrInvalidPassword):
		writeError(w, http.StatusUnauthorized, "INVALID_PASSWORD", err.Error())
	case errors.Is(err, vault.ErrWeakPassword), errors.Is(err, vault.ErrInvalidInput):
		writeError(w, http.StatusBadRequest, "INVALID_INPUT", err.Error())
	case errors.Is(err, vault.ErrNotFound):
		writeError(w, http.StatusNotFound, "NOT_FOUND", err.Error())
	case errors.Is(err, vault.ErrForbidden):
		writeError(w, http.StatusForbidden, "FORBIDDEN", err.Error())
	case errors.Is(err, vault.ErrCorruptedVault):
		writeError(w, http.StatusBadRequest, "CORRUPTED_VAULT", err.Error())
	default:
		writeError(w, http.StatusBadRequest, "OPERATION_FAILED", err.Error())
	}
}
