package aiops

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/icaruszezen/ServerNeedSafe/internal/vault"
)

const (
	agyHeadlessRequiredAllowRule = "mcp(" + vault.AntigravityHeadlessMCPServerName + "/*)"
	agyMaxScannerTokenBytes      = 10 * 1024 * 1024
	agyMaxStderrBytes            = 64 * 1024
)

// HeadlessMCPRunBinding cryptographically binds a single local official `agy -p` invocation
// to its exact ServerNeedSafe chat session or patrol context on the private 127.0.0.1 loopback MCP bridge.
type HeadlessMCPRunBinding struct {
	Kind           string // "chat" or "patrol"
	SessionID      string
	Mode           vault.AIExecutionMode
	ServerIDs      []string
	PatrolRecordID string
	ClientIP       string
	ModelName      string
	OnApproval     func(ap vault.AIPendingApproval)
	OnRunbookProp  func(prop vault.AIRunbookProposal)
	OnAgentsMDProp func(prop vault.AIAgentsMDProposal)
	OnEvent        func(ev StreamEvent)
}

// HeadlessMCPBridge serves an internal-only 127.0.0.1:<ephemeral-port>/api/mcp endpoint
// exclusively for local unmodified `agy` subprocesses spawned by ServerNeedSafe.
type HeadlessMCPBridge interface {
	RegisterRun(binding HeadlessMCPRunBinding) (endpointURL string, rawToken string, cleanup func(), err error)
	Close()
}

// AntigravityModelOption represents one model slug returned by `agy models`.
type AntigravityModelOption struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// AntigravityCLIStatus reports live non-credential diagnostics for the official `agy` binary,
// workspace isolation, MCP permission whitelist, and anti-abuse concurrency guardrails.
type AntigravityCLIStatus struct {
	Installed              bool                     `json:"installed"`
	BinaryPath             string                   `json:"binary_path,omitempty"`
	Version                string                   `json:"version,omitempty"`
	InDocker               bool                     `json:"in_docker"`
	WorkspaceRoot          string                   `json:"workspace_root"`
	SettingsPath           string                   `json:"settings_path"`
	SettingsExists         bool                     `json:"settings_exists"`
	MCPPermissionAllowed   bool                     `json:"mcp_permission_allowed"`
	WorkspaceTrusted       bool                     `json:"workspace_trusted"`
	AuthModeHint           string                   `json:"auth_mode_hint"` // "native_account", "gemini_api_key", "gcp_adc", "api_key_missing"
	AuthSummary            string                   `json:"auth_summary"`
	RequiredPermissionRule string                   `json:"required_permission_rule"`
	ActiveRuns             int                      `json:"active_runs"`
	MaxConcurrentRuns      int                      `json:"max_concurrent_runs"`
	LastCircuitBreakAt     *time.Time               `json:"last_circuit_break_at,omitempty"`
	LastCircuitBreakReason string                   `json:"last_circuit_break_reason,omitempty"`
	Issues                 []string                 `json:"issues,omitempty"`
	Ready                  bool                     `json:"ready"`
	Models                 []AntigravityModelOption `json:"models,omitempty"`
}

// AntigravityCLITestResult captures real `agy -p` headless connectivity probe output.
type AntigravityCLITestResult struct {
	LatencyMs      int64               `json:"latency_ms"`
	Reply          string              `json:"reply"`
	Model          string              `json:"model,omitempty"`
	Version        string              `json:"version,omitempty"`
	BinaryPath     string              `json:"binary_path,omitempty"`
	ConversationID string              `json:"conversation_id,omitempty"`
	Usage          *vault.AITokenUsage `json:"usage,omitempty"`
}

// AntigravityHeadlessError distinguishes quota/auth circuit-break and timeout failures from generic CLI errors.
type AntigravityHeadlessError struct {
	Message       string
	CircuitBroken bool
	AuthRequired  bool
	MCPDenied     bool
	TimedOut      bool
}

func (e *AntigravityHeadlessError) Error() string {
	if e == nil {
		return ""
	}
	return e.Message
}

// AntigravityRunRequest specifies one non-interactive `agy -p` headless turn.
type AntigravityRunRequest struct {
	Prompt         string
	WorkspaceDir   string
	ConversationID string
	Model          string
	Effort         vault.AIReasoningEffort
	Timeout        time.Duration
	OutputJSON     bool // true = `--output-format json`; false = `--output-format stream-json`
	JSONSchema     string
	MCPURL         string
	MCPToken       string
	Mode           vault.AIExecutionMode
	IncludeSkills  bool
	AgentsMD       string
	OnTextDelta    func(chunk string)
	OnReasonDelta  func(chunk string)
	OnToolStart    func(rec vault.AIToolCallRecord)
	OnToolResult   func(rec vault.AIToolCallRecord)
}

// AntigravityRunResult summarizes the completed `agy -p` turn.
type AntigravityRunResult struct {
	ConversationID   string
	Status           string
	FinishedReason   string
	Response         string
	ReasoningContent string
	StructuredOutput json.RawMessage
	Model            string
	DurationSeconds  float64
	NumTurns         int
	Usage            *vault.AITokenUsage
	ToolCalls        []vault.AIToolCallRecord
	Stderr           string
}

// AntigravityRunner manages compliant invocation of the official unmodified `agy` CLI binary,
// workspace isolation, concurrency queuing, and circuit-break telemetry.
type AntigravityRunner struct {
	dataDir string

	mu                     sync.Mutex
	activeRuns             int
	slotCond               *sync.Cond
	lastCircuitBreakAt     *time.Time
	lastCircuitBreakReason string

	// Overridable in unit tests for deterministic home/settings isolation.
	homeDirFn func() (string, error)
}

func NewAntigravityRunner(dataDir string) *AntigravityRunner {
	r := &AntigravityRunner{
		dataDir:   dataDir,
		homeDirFn: os.UserHomeDir,
	}
	r.slotCond = sync.NewCond(&r.mu)
	return r
}

func (r *AntigravityRunner) userHomeDir() string {
	if r != nil && r.homeDirFn != nil {
		if h, err := r.homeDirFn(); err == nil && strings.TrimSpace(h) != "" {
			return h
		}
	}
	h, _ := os.UserHomeDir()
	return h
}

// WorkspaceRoot returns the dedicated isolated workspace root for `agy` headless runs,
// strictly separated from `<dataDir>/secrets.enc` and `<dataDir>/master.key`.
func (r *AntigravityRunner) WorkspaceRoot() string {
	base := strings.TrimSpace(r.dataDir)
	if base == "" {
		base = "."
	}
	abs, err := filepath.Abs(filepath.Join(base, "agy_workspace"))
	if err != nil {
		return filepath.Clean(filepath.Join(base, "agy_workspace"))
	}
	return abs
}

// SessionWorkspaceDir returns the persistent isolated workspace directory for one chat session
// so `agy -p --conversation <id>` resumes in the exact same trusted cwd across turns.
func (r *AntigravityRunner) SessionWorkspaceDir(sessionID string) string {
	safe := sanitizeWorkspaceSegment(sessionID)
	if safe == "" {
		safe = "default"
	}
	return filepath.Join(r.WorkspaceRoot(), "sessions", safe)
}

// CleanupSessionWorkspace removes the isolated session workspace when a chat session is deleted.
func (r *AntigravityRunner) CleanupSessionWorkspace(sessionID string) {
	if r == nil || strings.TrimSpace(sessionID) == "" {
		return
	}
	dir := r.SessionWorkspaceDir(sessionID)
	if strings.HasPrefix(dir, filepath.Join(r.WorkspaceRoot(), "sessions")+string(os.PathSeparator)) {
		_ = os.RemoveAll(dir)
	}
}

// PatrolWorkspaceDir returns a per-record isolated workspace directory under `<WorkspaceRoot>/patrol/<recordID>`
// so concurrent retries or overlapping patrol runs never overwrite each other's ephemeral `.agents/mcp_config.json`.
func (r *AntigravityRunner) PatrolWorkspaceDir(recordID string) string {
	safe := sanitizeWorkspaceSegment(recordID)
	if safe == "" {
		safe = uuid.NewString()[:8]
	}
	return filepath.Join(r.WorkspaceRoot(), "patrol", safe)
}

// CleanupPatrolWorkspace removes the temporary per-record patrol workspace directory after a run finishes.
func (r *AntigravityRunner) CleanupPatrolWorkspace(recordID string) {
	if r == nil || strings.TrimSpace(recordID) == "" {
		return
	}
	dir := r.PatrolWorkspaceDir(recordID)
	if strings.HasPrefix(dir, filepath.Join(r.WorkspaceRoot(), "patrol")+string(os.PathSeparator)) {
		_ = os.RemoveAll(dir)
	}
}

// SettingsPath returns the official Antigravity CLI settings path (`~/.gemini/antigravity-cli/settings.json`).
func (r *AntigravityRunner) SettingsPath() string {
	home := r.userHomeDir()
	if home == "" {
		return ""
	}
	return filepath.Join(home, ".gemini", "antigravity-cli", "settings.json")
}

// IsRunningInDocker detects whether ServerNeedSafe is executing inside a container.
func IsRunningInDocker() bool {
	if strings.EqualFold(strings.TrimSpace(os.Getenv("SNS_IN_DOCKER")), "1") ||
		strings.EqualFold(strings.TrimSpace(os.Getenv("SNS_IN_DOCKER")), "true") {
		return true
	}
	if _, err := os.Stat("/.dockerenv"); err == nil {
		return true
	}
	return false
}

// ResolveBinaryPath locates the official `agy` binary either from configuredPath, PATH,
// or official OS default install directories.
func (r *AntigravityRunner) ResolveBinaryPath(configuredPath string) (string, error) {
	cfgPath := strings.TrimSpace(configuredPath)
	if cfgPath != "" {
		if strings.HasPrefix(cfgPath, "~/") || strings.HasPrefix(cfgPath, "~\\") {
			if home := r.userHomeDir(); home != "" {
				cfgPath = filepath.Join(home, cfgPath[2:])
			}
		}
		if strings.ContainsAny(cfgPath, `/\`) {
			info, err := os.Stat(cfgPath)
			if err != nil {
				return "", fmt.Errorf("指定的 agy 可执行文件不存在: %s (%v)", cfgPath, err)
			}
			if info.IsDir() {
				return "", fmt.Errorf("指定的路径是目录而非 agy 可执行文件: %s", cfgPath)
			}
			abs, err := filepath.Abs(cfgPath)
			if err == nil {
				return abs, nil
			}
			return cfgPath, nil
		}
		p, err := exec.LookPath(cfgPath)
		if err != nil {
			return "", fmt.Errorf("在 PATH 中找不到指定命令 %q: %w", cfgPath, err)
		}
		return p, nil
	}

	if p, err := exec.LookPath("agy"); err == nil && p != "" {
		return p, nil
	}

	home := r.userHomeDir()
	var candidates []string
	if runtime.GOOS == "windows" {
		if localAppData := strings.TrimSpace(os.Getenv("LOCALAPPDATA")); localAppData != "" {
			candidates = append(candidates, filepath.Join(localAppData, "agy", "bin", "agy.exe"))
		}
		if home != "" {
			candidates = append(candidates,
				filepath.Join(home, "AppData", "Local", "agy", "bin", "agy.exe"),
				filepath.Join(home, ".local", "bin", "agy.exe"),
			)
		}
	} else {
		if home != "" {
			candidates = append(candidates, filepath.Join(home, ".local", "bin", "agy"))
		}
		candidates = append(candidates,
			"/usr/local/bin/agy",
			"/opt/homebrew/bin/agy",
			"/usr/bin/agy",
		)
	}

	for _, cand := range candidates {
		if info, err := os.Stat(cand); err == nil && !info.IsDir() {
			return cand, nil
		}
	}
	return "", fmt.Errorf("未检测到官方 Antigravity CLI (`agy`)，请先按官方指引安装或填写自定义路径")
}

// InspectStatus checks binary availability, CLI version, non-secret settings.json permissions,
// and auth environment mode without ever reading or accessing Google OAuth tokens.
func (r *AntigravityRunner) InspectStatus(ctx context.Context, cfg vault.AntigravityCLIConfig, includeModels bool) AntigravityCLIStatus {
	cfg = vault.SanitizeAntigravityCLIConfig(cfg)
	st := AntigravityCLIStatus{
		InDocker:               IsRunningInDocker(),
		WorkspaceRoot:          r.WorkspaceRoot(),
		SettingsPath:           r.SettingsPath(),
		RequiredPermissionRule: agyHeadlessRequiredAllowRule,
		MaxConcurrentRuns:      cfg.MaxConcurrentRuns,
	}

	r.mu.Lock()
	st.ActiveRuns = r.activeRuns
	if r.lastCircuitBreakAt != nil {
		t := *r.lastCircuitBreakAt
		st.LastCircuitBreakAt = &t
	}
	st.LastCircuitBreakReason = r.lastCircuitBreakReason
	r.mu.Unlock()

	binPath, err := r.ResolveBinaryPath(cfg.BinaryPath)
	if err == nil && binPath != "" {
		st.Installed = true
		st.BinaryPath = binPath
		if ver, vErr := r.readVersion(ctx, binPath); vErr == nil {
			st.Version = ver
		}
		if includeModels {
			if models, mErr := r.ListModels(ctx, cfg); mErr == nil {
				st.Models = models
			}
		}
	} else {
		st.Issues = append(st.Issues, "未检测到官方 agy 可执行文件；请先通过官方安装脚本安装 Antigravity CLI，或在下方手动指定二进制路径。")
	}

	// Inspect non-credential ~/.gemini/antigravity-cli/settings.json
	modelProvider := ""
	if st.SettingsPath != "" {
		if raw, rErr := os.ReadFile(st.SettingsPath); rErr == nil {
			st.SettingsExists = true
			var parsed map[string]any
			if json.Unmarshal(raw, &parsed) == nil && parsed != nil {
				if mp, ok := parsed["modelProvider"].(string); ok {
					modelProvider = strings.ToLower(strings.TrimSpace(mp))
				}
				st.MCPPermissionAllowed = hasAllowRule(parsed, agyHeadlessRequiredAllowRule)
				st.WorkspaceTrusted = hasTrustedWorkspace(parsed, st.WorkspaceRoot)
			}
		}
	}

	// Determine non-sensitive auth mode hint (NEVER reads OAuth tokens or OS keyring)
	hasAPIKeyEnv := strings.TrimSpace(os.Getenv("GEMINI_API_KEY")) != ""
	hasADCEnv := strings.EqualFold(strings.TrimSpace(os.Getenv("AGY_ADC_AUTH")), "true")
	switch {
	case modelProvider == "gemini" && hasAPIKeyEnv:
		st.AuthModeHint = "gemini_api_key"
		st.AuthSummary = "检测到 modelProvider=gemini 且已注入 GEMINI_API_KEY 环境变量（官方直连 Gemini API 无头模式）"
	case modelProvider == "gemini" && !hasAPIKeyEnv:
		st.AuthModeHint = "api_key_missing"
		st.AuthSummary = "settings.json 中 modelProvider 已设为 gemini，但当前进程未检测到 GEMINI_API_KEY 环境变量"
		st.Issues = append(st.Issues, st.AuthSummary)
	case hasADCEnv:
		st.AuthModeHint = "gcp_adc"
		st.AuthSummary = "检测到 AGY_ADC_AUTH=true（官方 Google Cloud ADC 企业/无头认证模式）"
	default:
		st.AuthModeHint = "native_account"
		if st.InDocker {
			st.AuthSummary = "委托官方 agy 原生账号认证（容器环境请在容器内执行 `agy` 完成远程 OAuth 登录，或配置 GCP ADC / GEMINI_API_KEY）"
		} else {
			st.AuthSummary = "委托官方 agy 原生钥匙串/账号登录态（ServerNeedSafe 绝不读取或接触 OAuth 凭据）"
		}
	}

	if !st.MCPPermissionAllowed && !cfg.DangerouslySkipPermissions {
		st.Issues = append(st.Issues, fmt.Sprintf("~/.gemini/antigravity-cli/settings.json 尚未放行 %s，无头模式下 MCP 工具将被默认软拒绝；可点击「一键写入 MCP 权限白名单」自动补齐。", agyHeadlessRequiredAllowRule))
	}

	st.Ready = st.Installed && (st.MCPPermissionAllowed || cfg.DangerouslySkipPermissions) && st.AuthModeHint != "api_key_missing"
	return st
}

// ApplySafePermissions adds ONLY the scoped ServerNeedSafe internal MCP allowlist rule
// (`mcp(serverneedsafe_headless/*)`) and the isolated workspace root to `~/.gemini/antigravity-cli/settings.json`,
// preserving all existing user settings verbatim and keeping host shell/file tools untouched.
func (r *AntigravityRunner) ApplySafePermissions() (string, error) {
	settingsPath := r.SettingsPath()
	if settingsPath == "" {
		return "", fmt.Errorf("无法确定当前用户主目录，无法写入 ~/.gemini/antigravity-cli/settings.json")
	}
	if err := os.MkdirAll(filepath.Dir(settingsPath), 0o700); err != nil {
		return "", fmt.Errorf("创建 Antigravity CLI 配置目录失败: %w", err)
	}
	if err := os.MkdirAll(r.WorkspaceRoot(), 0o700); err != nil {
		return "", fmt.Errorf("创建无头隔离工作区失败: %w", err)
	}

	root := make(map[string]any)
	if raw, err := os.ReadFile(settingsPath); err == nil && len(bytes.TrimSpace(raw)) > 0 {
		if err := json.Unmarshal(raw, &root); err != nil {
			return "", fmt.Errorf("现有 %s 不是合法 JSON，已拒绝覆盖以保护您的配置: %w", settingsPath, err)
		}
	}

	// Merge permissions.allow safely without touching deny/ask or other allow rules
	perms, _ := root["permissions"].(map[string]any)
	if perms == nil {
		perms = make(map[string]any)
	}
	allowList := toStringSlice(perms["allow"])
	if !slices.Contains(allowList, agyHeadlessRequiredAllowRule) {
		allowList = append(allowList, agyHeadlessRequiredAllowRule)
	}
	perms["allow"] = allowList
	root["permissions"] = perms

	// Merge trustedWorkspaces safely so isolated agy_workspace loads .agents/mcp_config.json cleanly
	trusted := toStringSlice(root["trustedWorkspaces"])
	wsRoot := r.WorkspaceRoot()
	if !containsNormalizedPath(trusted, wsRoot) {
		trusted = append(trusted, wsRoot)
	}
	root["trustedWorkspaces"] = trusted

	encoded, err := json.MarshalIndent(root, "", "  ")
	if err != nil {
		return "", err
	}
	encoded = append(encoded, '\n')

	tmpPath := settingsPath + ".sns.tmp." + uuid.NewString()[:8]
	if err := os.WriteFile(tmpPath, encoded, 0o600); err != nil {
		return "", fmt.Errorf("写入临时配置文件失败: %w", err)
	}
	if err := os.Rename(tmpPath, settingsPath); err != nil {
		_ = os.Remove(tmpPath)
		return "", fmt.Errorf("原子替换 %s 失败: %w", settingsPath, err)
	}
	return settingsPath, nil
}

// ListModels invokes `agy models` to discover available model slugs from the installed official CLI.
func (r *AntigravityRunner) ListModels(ctx context.Context, cfg vault.AntigravityCLIConfig) ([]AntigravityModelOption, error) {
	binPath, err := r.ResolveBinaryPath(cfg.BinaryPath)
	if err != nil {
		return nil, err
	}
	runCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()

	cmd := exec.CommandContext(runCtx, binPath, "models")
	cmd.Stdin = nil
	out, err := cmd.CombinedOutput()
	models := parseAgyModelsOutput(string(out))
	if err != nil && len(models) == 0 {
		msg := strings.TrimSpace(string(out))
		if msg == "" {
			msg = err.Error()
		}
		return nil, fmt.Errorf("执行 `agy models` 失败: %s", truncateStr(msg, 320))
	}
	return models, nil
}

// TestConnection performs a minimal real `agy -p` probe (no MCP tools) to verify binary execution,
// native account/API auth, and selected model availability.
func (r *AntigravityRunner) TestConnection(ctx context.Context, cfg vault.AntigravityCLIConfig) (*AntigravityCLITestResult, error) {
	cfg = vault.SanitizeAntigravityCLIConfig(cfg)
	binPath, err := r.ResolveBinaryPath(cfg.BinaryPath)
	if err != nil {
		return nil, err
	}
	ver, _ := r.readVersion(ctx, binPath)

	probeDir := filepath.Join(r.WorkspaceRoot(), "probe")
	start := time.Now()
	res, err := r.RunHeadless(ctx, cfg, AntigravityRunRequest{
		Prompt:       "请仅回复“连接正常”四个字用于连通性自检，不要调用任何工具。",
		WorkspaceDir: probeDir,
		Model:        cfg.Model,
		Effort:       cfg.Effort,
		Timeout:      45 * time.Second,
		OutputJSON:   true,
	})
	if err != nil {
		return nil, err
	}

	reply := strings.TrimSpace(res.Response)
	if reply == "" {
		reply = "连接正常"
	}
	modelLabel := nonEmpty(res.Model, cfg.Model)
	if modelLabel == "" {
		modelLabel = "agy 默认模型"
	}
	return &AntigravityCLITestResult{
		LatencyMs:      max(int64(1), time.Since(start).Milliseconds()),
		Reply:          reply,
		Model:          modelLabel,
		Version:        ver,
		BinaryPath:     binPath,
		ConversationID: res.ConversationID,
		Usage:          res.Usage,
	}, nil
}

// RunHeadless executes a single official `agy -p` headless run inside an isolated workspace,
// enforcing concurrency limits, streaming NDJSON updates, and classifying quota/auth circuit breaks.
func (r *AntigravityRunner) RunHeadless(ctx context.Context, cfg vault.AntigravityCLIConfig, req AntigravityRunRequest) (*AntigravityRunResult, error) {
	cfg = vault.SanitizeAntigravityCLIConfig(cfg)
	binPath, err := r.ResolveBinaryPath(cfg.BinaryPath)
	if err != nil {
		return nil, err
	}

	if err := r.acquireSlot(ctx, cfg.MaxConcurrentRuns); err != nil {
		return nil, err
	}
	defer r.releaseSlot()

	wsDir := strings.TrimSpace(req.WorkspaceDir)
	if wsDir == "" {
		wsDir = filepath.Join(r.WorkspaceRoot(), "ephemeral", uuid.NewString()[:8])
		defer func() { _ = os.RemoveAll(wsDir) }()
	}

	cleanupMCP, err := r.prepareWorkspace(wsDir, req)
	if err != nil {
		return nil, err
	}
	defer cleanupMCP()

	timeout := req.Timeout
	if timeout <= 0 {
		timeout = time.Duration(cfg.TimeoutSec) * time.Second
	}
	if timeout < 15*time.Second {
		timeout = 15 * time.Second
	}

	// Give `agy` a 30s grace buffer above `--print-timeout` so CLI startup/silent auth/MCP init
	// overhead never triggers a premature SIGKILL before `agy` flushes its structured timeout result.
	runCtx, cancel := context.WithTimeout(ctx, timeout+30*time.Second)
	defer cancel()

	args := buildAgyHeadlessArgs(cfg, req, timeout)
	cmd := exec.CommandContext(runCtx, binPath, args...)
	cmd.Dir = wsDir
	cmd.Stdin = nil

	stdoutPipe, err := cmd.StdoutPipe()
	if err != nil {
		return nil, fmt.Errorf("创建 agy 标准输出管道失败: %w", err)
	}
	stderrPipe, err := cmd.StderrPipe()
	if err != nil {
		return nil, fmt.Errorf("创建 agy 标准错误管道失败: %w", err)
	}

	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("启动官方 agy 进程失败: %w", err)
	}

	// Read bounded stderr concurrently so subprocess never blocks on stderr pipe.
	var stderrBuf bytes.Buffer
	var stderrWG sync.WaitGroup
	stderrWG.Add(1)
	go func() {
		defer stderrWG.Done()
		_, _ = io.Copy(&stderrBuf, io.LimitReader(stderrPipe, agyMaxStderrBytes))
		_, _ = io.Copy(io.Discard, stderrPipe)
	}()

	var parseRes *AntigravityRunResult
	var parseErr error
	if req.OutputJSON {
		rawOut, rErr := io.ReadAll(io.LimitReader(stdoutPipe, agyMaxScannerTokenBytes))
		if rErr != nil {
			parseErr = fmt.Errorf("读取 agy JSON 输出失败: %w", rErr)
		} else {
			parseRes, parseErr = parseAgyJSONEnvelope(rawOut)
		}
	} else {
		parseRes, parseErr = parseAgyStreamJSON(stdoutPipe, req)
	}

	waitErr := cmd.Wait()
	stderrWG.Wait()

	stderrText := strings.TrimSpace(stderrBuf.String())
	if parseRes == nil {
		parseRes = &AntigravityRunResult{}
	}
	parseRes.Stderr = stderrText

	if ctx.Err() != nil {
		return parseRes, ctx.Err()
	}
	if runCtx.Err() == context.DeadlineExceeded || strings.EqualFold(parseRes.FinishedReason, "print_timeout") {
		return parseRes, &AntigravityHeadlessError{
			Message:  fmt.Sprintf("Antigravity CLI 无头执行达到单轮超时上限（%s），当前排查仍在进行中；可在「Antigravity CLI 高级选项」中调大单轮超时或直接发送「继续」接续排查。", timeout.Round(time.Second)),
			TimedOut: true,
		}
	}

	// Check explicit non-success status or process exit error.
	if parseErr != nil {
		return parseRes, r.classifyRunError(parseErr.Error(), stderrText, waitErr)
	}
	if parseRes.Status != "" && !strings.EqualFold(parseRes.Status, "SUCCESS") {
		errMsg := parseRes.Response
		if waitErr != nil && errMsg == "" {
			errMsg = waitErr.Error()
		}
		return parseRes, r.classifyRunError(fmt.Sprintf("status=%s %s", parseRes.Status, errMsg), stderrText, waitErr)
	}
	if waitErr != nil {
		return parseRes, r.classifyRunError(waitErr.Error(), stderrText, waitErr)
	}

	return parseRes, nil
}

func buildAgyHeadlessArgs(cfg vault.AntigravityCLIConfig, req AntigravityRunRequest, timeout time.Duration) []string {
	format := "stream-json"
	if req.OutputJSON {
		format = "json"
	}
	args := []string{
		"-p", req.Prompt,
		"--output-format", format,
	}
	if cid := strings.TrimSpace(req.ConversationID); cid != "" {
		args = append(args, "--conversation", cid)
	}
	model := strings.TrimSpace(req.Model)
	if model == "" {
		model = strings.TrimSpace(cfg.Model)
	}
	if model != "" {
		args = append(args, "--model", model)
	}
	effort := req.Effort
	if effort == "" {
		effort = cfg.Effort
	}
	// Official `agy` rejects `--effort` when `--model` already carries an effort tier suffix
	// (e.g. `gemini-4-neon-xhigh`, `claude-opus-5-5-high`) or is an orchestrator model.
	if !modelEmbedsOrForbidsEffort(model) {
		if cliEffort := mapEffortToAgyFlag(effort); cliEffort != "" {
			args = append(args, "--effort", cliEffort)
		}
	}
	if schema := strings.TrimSpace(req.JSONSchema); schema != "" {
		args = append(args, "--json-schema", schema)
	}
	if timeout > 0 {
		args = append(args, "--print-timeout", fmt.Sprintf("%ds", int(timeout.Seconds())))
	}
	if cfg.DisableSlashCommands {
		args = append(args, "--disable-slash-commands")
	}
	if cfg.DangerouslySkipPermissions {
		args = append(args, "--dangerously-skip-permissions")
	}
	return args
}

// modelEmbedsOrForbidsEffort returns true when the selected `agy` model slug already fixes its
// reasoning effort tier (suffix `-low`/`-medium`/`-high`/`-xhigh`/`-max`) or forbids `--effort`
// (such as `gemini-pro-orchestrator*`).
func modelEmbedsOrForbidsEffort(model string) bool {
	low := strings.ToLower(strings.TrimSpace(model))
	if low == "" {
		return false
	}
	if strings.Contains(low, "orchestrator") {
		return true
	}
	for _, suffix := range []string{"-low", "-medium", "-high", "-xhigh", "-max", "_low", "_medium", "_high", "_xhigh", "_max"} {
		if strings.HasSuffix(low, suffix) {
			return true
		}
	}
	return false
}

func mapEffortToAgyFlag(effort vault.AIReasoningEffort) string {
	switch vault.NormalizeAIReasoningEffort(effort) {
	case vault.AIReasoningLow:
		return "low"
	case vault.AIReasoningMedium:
		return "medium"
	case vault.AIReasoningHigh:
		return "high"
	case vault.AIReasoningMax:
		return "xhigh"
	default:
		return ""
	}
}

func (r *AntigravityRunner) prepareWorkspace(wsDir string, req AntigravityRunRequest) (func(), error) {
	agentsDir := filepath.Join(wsDir, ".agents")
	if err := os.MkdirAll(agentsDir, 0o700); err != nil {
		return nil, fmt.Errorf("创建 agy 隔离工作区失败: %w", err)
	}

	mcpConfigPath := filepath.Join(agentsDir, "mcp_config.json")
	cleanup := func() {
		// Always scrub the ephemeral Bearer token file right after the turn ends.
		_ = os.Remove(mcpConfigPath)
	}

	if strings.TrimSpace(req.MCPURL) != "" && strings.TrimSpace(req.MCPToken) != "" {
		mcpTimeout := int(req.Timeout.Seconds())
		if mcpTimeout < 180 {
			mcpTimeout = 180
		}
		mcpCfg := map[string]any{
			"mcpServers": map[string]any{
				vault.AntigravityHeadlessMCPServerName: map[string]any{
					"serverUrl": req.MCPURL,
					"headers": map[string]any{
						"Authorization": "Bearer " + req.MCPToken,
					},
					"timeoutSeconds": mcpTimeout,
				},
			},
		}
		raw, err := json.MarshalIndent(mcpCfg, "", "  ")
		if err != nil {
			return nil, err
		}
		if err := os.WriteFile(mcpConfigPath, raw, 0o600); err != nil {
			return nil, fmt.Errorf("写入隔离工作区 mcp_config.json 失败: %w", err)
		}
	} else {
		// Ensure no stale MCP config exists for pure-text runs (e.g. probe / vuln explain).
		_ = os.Remove(mcpConfigPath)
	}

	// Write strict host-isolation & SRE rules into .agents/rules/
	rulesDir := filepath.Join(agentsDir, "rules")
	if err := os.MkdirAll(rulesDir, 0o700); err == nil {
		rulesText := buildHeadlessWorkspaceRules(req.Mode, req.AgentsMD, strings.TrimSpace(req.MCPURL) != "")
		_ = os.WriteFile(filepath.Join(rulesDir, "serverneedsafe-ops.md"), []byte(rulesText), 0o600)
	}

	if req.IncludeSkills && strings.TrimSpace(req.MCPURL) != "" {
		skillDir := filepath.Join(agentsDir, "skills", "serverneedsafe-ops")
		if err := os.MkdirAll(skillDir, 0o700); err == nil {
			_ = os.WriteFile(filepath.Join(skillDir, "SKILL.md"), []byte(buildHeadlessSkillMarkdown()), 0o600)
		}
	}

	return cleanup, nil
}

func buildHeadlessWorkspaceRules(mode vault.AIExecutionMode, agentsMD string, hasMCP bool) string {
	var sb strings.Builder
	sb.WriteString("# ServerNeedSafe 无头运维安全红线 (自动生成)\n\n")
	sb.WriteString("1. **严格宿主机隔离**：你当前运行在 ServerNeedSafe 的隔离无头工作区中，**严禁**调用任何本地宿主机 Shell 命令（如 `run_command`）或读写本地宿主机文件（如 `read_file` / `write_file` / `edit_file`）。\n")
	if hasMCP {
		sb.WriteString("2. **唯一运维通道**：所有受管服务器的监控查询、SSH 诊断、SFTP 读写、记忆管理与变更审批均必须通过 `" + vault.AntigravityHeadlessMCPServerName + "` MCP 工具完成；切勿向管理员索要 SSH 密码或私钥。\n")
		switch mode {
		case vault.AIModeSuggest:
			sb.WriteString("3. **当前执行模式：参谋模式 (suggest)**：只查本地监控/上下文并给出建议；任何远程探针/SSH/SFTP 工具调用都会进入审批卡片，提交后请勿重复调用，直接向管理员清晰说明原因并等待批准。\n")
		case vault.AIModeAutonomous:
			sb.WriteString("3. **当前执行模式：全自动模式 (autonomous)**：只读诊断与非熔断变更可直接通过 `exec_ssh_command` / `sftp_write_file` 执行，但毁灭性命令与系统鉴权文件仍受服务端硬熔断保护；变更前先做好只读核查并在变更后验证生效。\n")
		default:
			sb.WriteString("3. **当前执行模式：标准托管模式 (standard)**：无损只读诊断可直接执行；任何状态变更命令（`exec_ssh_command` 非只读命令）或配置文件写入（`sftp_write_file`）会生成对话内 HITL 审批卡片（返回 `pending_approval`）。看到 `pending_approval` 后请立即停止重复调用，向管理员简要说明变更影响与回滚思路，等待管理员点击批准。\n")
		}
		sb.WriteString("4. **高效取证与输出风格**：核查多台主机或多份配置时，优先使用 `exec_readonly_ssh` 传入多台 `server_ids` 一次性合并采集，避免零散逐文件串行拉取拖长耗时；输出使用简洁专业的中文 Markdown（结论先行 → 关键证据 → 建议/处置结果），严禁泄露任何敏感凭据或 Token。\n")
	} else {
		sb.WriteString("2. **纯文本研判任务**：本次调用无需工具执行，请直接依据提示信息输出精准、简洁的中文分析结果。\n")
	}
	if strings.TrimSpace(agentsMD) != "" {
		sb.WriteString("\n---\n\n## 全局运维宪章 (AGENTS.md)\n\n")
		sb.WriteString(truncateStr(strings.TrimSpace(agentsMD), 6000))
		sb.WriteString("\n")
	}
	return sb.String()
}

func buildHeadlessSkillMarkdown() string {
	return `---
name: serverneedsafe-ops
description: 通过 ServerNeedSafe 内部回环 MCP 网关执行多服务器监控诊断、只读 SSH/SFTP 取证、记忆沉淀与受控变更。
---

# ServerNeedSafe 无头 AI 运维指引

- 始终优先利用 ` + "`get_ops_context`" + `、` + "`get_monitor_overview`" + `、` + "`get_server_detail`" + ` 与 ` + "`list_alerts`" + ` 了解受管主机现状与运维红线，避免重复探测。
- 诊断 Linux 与 macOS/Darwin 主机时注意区分系统命令（Linux 用 ` + "`ss`/`journalctl`/`free`/`systemctl`" + `，macOS 用 ` + "`netstat`/`lsof`/`vm_stat`/`launchctl`/`log show`" + `）。
- 发现新服务拓扑、端口用途或典型故障根因时，调用 ` + "`update_host_memory`" + ` 或 ` + "`save_memory`" + ` 沉淀知识（严禁含明文密码/密钥）。
- 后台 7×24 巡检研判时：巡检单已由系统直接分配，无需调用 ` + "`claim_patrol`" + `；优先针对异常主机调用 ` + "`get_ops_context`" + ` -> 用 ` + "`exec_readonly_ssh`" + ` / ` + "`sftp_read_file`" + ` 合并轻量只读取证 -> 第一时间调用 ` + "`submit_patrol_report`" + ` 回写结论（最后再按需沉淀记忆或用 ` + "`propose_change_plan`" + ` 提交修复计划）。
`
}

func (r *AntigravityRunner) readVersion(ctx context.Context, binPath string) (string, error) {
	vCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(vCtx, binPath, "--version")
	cmd.Stdin = nil
	out, err := cmd.CombinedOutput()
	trimmed := strings.TrimSpace(string(out))
	if trimmed != "" {
		firstLine := strings.SplitN(trimmed, "\n", 2)[0]
		return strings.TrimSpace(firstLine), nil
	}
	return "", err
}

func (r *AntigravityRunner) acquireSlot(ctx context.Context, maxConcurrent int) error {
	if maxConcurrent < 1 {
		maxConcurrent = 1
	} else if maxConcurrent > 2 {
		maxConcurrent = 2
	}

	stopWake := context.AfterFunc(ctx, func() {
		r.mu.Lock()
		r.slotCond.Broadcast()
		r.mu.Unlock()
	})
	defer stopWake()

	r.mu.Lock()
	defer r.mu.Unlock()
	for r.activeRuns >= maxConcurrent {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		r.slotCond.Wait()
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	r.activeRuns++
	return nil
}

func (r *AntigravityRunner) releaseSlot() {
	r.mu.Lock()
	if r.activeRuns > 0 {
		r.activeRuns--
	}
	r.slotCond.Signal()
	r.mu.Unlock()
}

func (r *AntigravityRunner) recordCircuitBreak(reason string) {
	now := time.Now().UTC()
	r.mu.Lock()
	r.lastCircuitBreakAt = &now
	r.lastCircuitBreakReason = truncateStr(strings.TrimSpace(reason), 240)
	r.mu.Unlock()
}

func (r *AntigravityRunner) classifyRunError(errText, stderrText string, waitErr error) error {
	combined := strings.TrimSpace(strings.Join([]string{errText, stderrText}, "\n"))
	low := strings.ToLower(combined)

	if strings.Contains(low, "authentication required") ||
		strings.Contains(low, "not authenticated") ||
		strings.Contains(low, "please sign in") ||
		strings.Contains(low, "gemini_api_key is not set") ||
		strings.Contains(low, "login required") ||
		strings.Contains(low, "unauthenticated") {
		msg := "Antigravity CLI 尚未完成登录认证：请先在运行 ServerNeedSafe 的宿主机（或 `docker exec -it <容器> agy`）交互执行官方 `agy` 完成登录，或配置官方 GCP ADC (`AGY_ADC_AUTH=true`) / `GEMINI_API_KEY`。"
		r.recordCircuitBreak(msg)
		return &AntigravityHeadlessError{Message: msg, CircuitBroken: true, AuthRequired: true}
	}

	if strings.Contains(low, "quota") ||
		strings.Contains(low, "rate limit") ||
		strings.Contains(low, "resource_exhausted") ||
		strings.Contains(low, "429") ||
		strings.Contains(low, "too many requests") ||
		strings.Contains(low, "suspended") ||
		strings.Contains(low, "permission_denied") {
		detail := truncateStr(nonEmpty(stderrText, errText), 240)
		msg := fmt.Sprintf("Antigravity CLI 触发限流/配额或访问受限，已自动熔断并停止重试（%s）", detail)
		r.recordCircuitBreak(msg)
		return &AntigravityHeadlessError{Message: msg, CircuitBroken: true}
	}

	if strings.Contains(low, "print_timeout") || strings.Contains(low, "print timeout after") {
		msg := fmt.Sprintf("Antigravity CLI 无头执行达到单轮超时上限（%s）；可在「Antigravity CLI 高级选项」中调大单轮超时或直接发送「继续」接续排查。", truncateStr(nonEmpty(errText, stderrText), 200))
		return &AntigravityHeadlessError{Message: msg, TimedOut: true}
	}

	if strings.Contains(low, "invalid model selection") || strings.Contains(low, "conflicts with --effort") || strings.Contains(low, "--effort is not supported") {
		msg := fmt.Sprintf("Antigravity CLI 模型与思考深度参数不兼容：请将「思考深度 (--effort)」保持为「跟随模型默认」或改选受支持的模型 Slug。（详情：%s）", truncateStr(nonEmpty(errText, stderrText), 240))
		return &AntigravityHeadlessError{Message: msg}
	}

	if strings.Contains(low, "soft-denied") || (strings.Contains(low, "mcp") && strings.Contains(low, "permission")) {
		msg := fmt.Sprintf("Antigravity CLI 无头模式拒绝调用 MCP 工具：请先点击「一键写入 MCP 权限白名单」放行 %s。（详情：%s）", agyHeadlessRequiredAllowRule, truncateStr(combined, 220))
		return &AntigravityHeadlessError{Message: msg, MCPDenied: true}
	}

	if combined == "" && waitErr != nil {
		combined = waitErr.Error()
	}
	return &AntigravityHeadlessError{
		Message: fmt.Sprintf("Antigravity CLI 执行失败: %s", truncateStr(combined, 420)),
	}
}

// --- Official `agy` JSON / NDJSON Stream Parsing ---

type agyUsageWire struct {
	InputTokens     int `json:"input_tokens"`
	OutputTokens    int `json:"output_tokens"`
	ThinkingTokens  int `json:"thinking_tokens"`
	CacheReadTokens int `json:"cache_read_tokens"`
	TotalTokens     int `json:"total_tokens"`
}

func (u *agyUsageWire) toVaultUsage() *vault.AITokenUsage {
	if u == nil {
		return nil
	}
	return finalizeUsage(&vault.AITokenUsage{
		InputTokens:       u.InputTokens,
		OutputTokens:      u.OutputTokens,
		ReasoningTokens:   u.ThinkingTokens,
		CachedInputTokens: u.CacheReadTokens,
		TotalTokens:       u.TotalTokens,
	})
}

type agyResultWire struct {
	ConversationID   string          `json:"conversation_id"`
	Status           string          `json:"status"`
	FinishedReason   string          `json:"finished_reason"`
	Response         string          `json:"response"`
	Error            string          `json:"error"`
	DurationSeconds  float64         `json:"duration_seconds"`
	NumTurns         int             `json:"num_turns"`
	StructuredOutput json.RawMessage `json:"structured_output"`
	Usage            *agyUsageWire   `json:"usage"`
}

type agyStreamLine struct {
	Event          string `json:"event"`
	ConversationID string `json:"conversation_id"`
	Init           *struct {
		Cwd            string   `json:"cwd"`
		Tools          []string `json:"tools"`
		PermissionMode string   `json:"permission_mode"`
		Model          string   `json:"model"`
		Agent          string   `json:"agent"`
	} `json:"init"`
	StepUpdate *struct {
		ConversationID  string        `json:"conversation_id"`
		StepIndex       int           `json:"step_index"`
		State           string        `json:"state"`
		StepType        string        `json:"step_type"`
		ToolName        string        `json:"tool_name"`
		TextDelta       string        `json:"text_delta"`
		ThoughtDelta    string        `json:"thought_delta"`
		DurationSeconds float64       `json:"duration_seconds"`
		Usage           *agyUsageWire `json:"usage"`
		ToolInfo        *struct {
			Name       string          `json:"name"`
			Parameters json.RawMessage `json:"parameters"`
			Output     string          `json:"output"`
			Error      *struct {
				Type    string `json:"type"`
				Message string `json:"message"`
			} `json:"error"`
		} `json:"tool_info"`
	} `json:"step_update"`
	Result *agyResultWire `json:"result"`
}

func parseAgyJSONEnvelope(raw []byte) (*AntigravityRunResult, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, errors.New("agy 未返回有效 JSON 输出")
	}
	// If multiple lines were printed, prefer the last JSON object line.
	lines := bytes.Split(trimmed, []byte("\n"))
	var candidate []byte
	for i := len(lines) - 1; i >= 0; i-- {
		ln := bytes.TrimSpace(lines[i])
		if bytes.HasPrefix(ln, []byte("{")) && bytes.HasSuffix(ln, []byte("}")) {
			candidate = ln
			break
		}
	}
	if len(candidate) == 0 {
		candidate = trimmed
	}

	var env agyResultWire
	if err := json.Unmarshal(candidate, &env); err != nil {
		return nil, fmt.Errorf("解析 agy JSON 响应失败: %w (%s)", err, truncateStr(string(trimmed), 240))
	}
	res := &AntigravityRunResult{
		ConversationID:   strings.TrimSpace(env.ConversationID),
		Status:           strings.TrimSpace(env.Status),
		FinishedReason:   strings.TrimSpace(env.FinishedReason),
		Response:         env.Response,
		StructuredOutput: env.StructuredOutput,
		DurationSeconds:  env.DurationSeconds,
		NumTurns:         env.NumTurns,
		Usage:            env.Usage.toVaultUsage(),
	}
	if strings.TrimSpace(env.Error) != "" {
		return res, errors.New(strings.TrimSpace(env.Error))
	}
	return res, nil
}

func parseAgyStreamJSON(r io.Reader, req AntigravityRunRequest) (*AntigravityRunResult, error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), agyMaxScannerTokenBytes)

	res := &AntigravityRunResult{}
	var textBuf strings.Builder
	var reasonBuf strings.Builder
	toolIndexByStep := make(map[int]int)
	seenUsageSteps := make(map[int]bool)
	var stepUsage vault.AITokenUsage
	hasStepUsage := false
	var explicitErr string

	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 || line[0] != '{' {
			continue
		}
		var ev agyStreamLine
		if err := json.Unmarshal(line, &ev); err != nil {
			continue
		}
		if cid := strings.TrimSpace(ev.ConversationID); cid != "" {
			res.ConversationID = cid
		}

		switch ev.Event {
		case "init":
			if ev.Init != nil && strings.TrimSpace(ev.Init.Model) != "" {
				res.Model = strings.TrimSpace(ev.Init.Model)
			}

		case "step_update":
			su := ev.StepUpdate
			if su == nil {
				continue
			}
			if cid := strings.TrimSpace(su.ConversationID); cid != "" {
				res.ConversationID = cid
			}
			stepType := strings.ToLower(strings.TrimSpace(su.StepType))
			state := strings.ToUpper(strings.TrimSpace(su.State))

			if state == "DONE" && su.Usage != nil && !seenUsageSteps[su.StepIndex] {
				if u := su.Usage.toVaultUsage(); u != nil {
					seenUsageSteps[su.StepIndex] = true
					stepUsage.InputTokens += u.InputTokens
					stepUsage.OutputTokens += u.OutputTokens
					stepUsage.ReasoningTokens += u.ReasoningTokens
					stepUsage.CachedInputTokens += u.CachedInputTokens
					stepUsage.TotalTokens += u.TotalTokens
					hasStepUsage = true
				}
			}

			switch stepType {
			case "agent_response", "response", "text":
				if su.TextDelta != "" {
					textBuf.WriteString(su.TextDelta)
					if req.OnTextDelta != nil {
						req.OnTextDelta(su.TextDelta)
					}
				}
				if su.ThoughtDelta != "" {
					reasonBuf.WriteString(su.ThoughtDelta)
					if req.OnReasonDelta != nil {
						req.OnReasonDelta(su.ThoughtDelta)
					}
				}

			case "thought", "thinking", "reasoning":
				chunk := su.ThoughtDelta
				if chunk == "" {
					chunk = su.TextDelta
				}
				if chunk != "" {
					reasonBuf.WriteString(chunk)
					if req.OnReasonDelta != nil {
						req.OnReasonDelta(chunk)
					}
				}

			case "tool", "tool_call", "mcp_tool":
				rawToolName := strings.TrimSpace(su.ToolName)
				var rawParams json.RawMessage
				if su.ToolInfo != nil {
					if strings.TrimSpace(su.ToolInfo.Name) != "" {
						rawToolName = strings.TrimSpace(su.ToolInfo.Name)
					}
					rawParams = su.ToolInfo.Parameters
				}
				cleanName, effectiveParams := unwrapAgyMCPToolCall(rawToolName, rawParams)
				recID := fmt.Sprintf("agy-step-%d", su.StepIndex)
				rec := vault.AIToolCallRecord{
					ID:        recID,
					Name:      cleanName,
					Summary:   summarizeAgyToolCall(cleanName, effectiveParams),
					RiskLevel: string(RiskReadOnly),
					Status:    "running",
				}
				if len(bytes.TrimSpace(effectiveParams)) > 0 {
					rec.Arguments = string(bytes.TrimSpace(effectiveParams))
				}
				if su.ToolInfo != nil {
					if su.ToolInfo.Output != "" {
						rec.Output = truncateStr(vault.RedactSensitiveText(su.ToolInfo.Output), 4000)
					}
					if su.ToolInfo.Error != nil && strings.TrimSpace(su.ToolInfo.Error.Message) != "" {
						rec.Status = "error"
						rec.Output = truncateStr(vault.RedactSensitiveText(su.ToolInfo.Error.Message), 4000)
					}
				}
				if su.DurationSeconds > 0 {
					rec.DurationMs = int64(su.DurationSeconds * 1000)
				}
				isTerminal := false
				switch state {
				case "DONE":
					isTerminal = true
					if rec.Status == "running" {
						rec.Status = "completed"
						if strings.Contains(rec.Output, `"status": "pending_approval"`) || strings.Contains(rec.Output, `"status":"pending_approval"`) {
							rec.Status = "pending_approval"
							rec.RiskLevel = string(RiskMutating)
						} else if strings.Contains(rec.Output, "安全熔断") {
							rec.Status = "blocked"
							rec.RiskLevel = string(RiskBlocked)
						}
					}
				case "ERROR", "FAILED", "CANCELLED", "CANCELED":
					isTerminal = true
					if rec.Status == "running" {
						rec.Status = "error"
					}
				}

				if idx, exists := toolIndexByStep[su.StepIndex]; exists {
					prev := res.ToolCalls[idx]
					// Preserve unwrapped MCP tool name, arguments, and summary if DONE event omitted parameters
					if (rec.Name == "" || rec.Name == "call_mcp_tool") && prev.Name != "" && prev.Name != "call_mcp_tool" {
						rec.Name = prev.Name
						if rec.Arguments == "" {
							rec.Arguments = prev.Arguments
						}
						rec.Summary = prev.Summary
					}
					if rec.Arguments == "" {
						rec.Arguments = prev.Arguments
					}
					if rec.Summary == "" || rec.Summary == "调用工具 call_mcp_tool" {
						rec.Summary = prev.Summary
					}
					res.ToolCalls[idx] = rec
				} else {
					toolIndexByStep[su.StepIndex] = len(res.ToolCalls)
					res.ToolCalls = append(res.ToolCalls, rec)
				}

				if isTerminal {
					if req.OnToolResult != nil {
						req.OnToolResult(rec)
					}
				} else {
					if req.OnToolStart != nil {
						req.OnToolStart(rec)
					}
				}
			}

		case "result":
			if ev.Result == nil {
				continue
			}
			if cid := strings.TrimSpace(ev.Result.ConversationID); cid != "" {
				res.ConversationID = cid
			}
			res.Status = strings.TrimSpace(ev.Result.Status)
			res.FinishedReason = strings.TrimSpace(ev.Result.FinishedReason)
			res.DurationSeconds = ev.Result.DurationSeconds
			res.NumTurns = ev.Result.NumTurns
			res.StructuredOutput = ev.Result.StructuredOutput
			if u := ev.Result.Usage.toVaultUsage(); u != nil {
				res.Usage = u
			}
			if strings.TrimSpace(ev.Result.Error) != "" {
				explicitErr = strings.TrimSpace(ev.Result.Error)
			}
			if textBuf.Len() == 0 && strings.TrimSpace(ev.Result.Response) != "" {
				textBuf.WriteString(ev.Result.Response)
				if req.OnTextDelta != nil {
					req.OnTextDelta(ev.Result.Response)
				}
			}
		}
	}

	if err := sc.Err(); err != nil {
		return res, fmt.Errorf("读取 agy 流式事件失败: %w", err)
	}
	if res.Usage == nil && hasStepUsage {
		res.Usage = finalizeUsage(&stepUsage)
	}
	res.Response = strings.TrimSpace(textBuf.String())
	res.ReasoningContent = strings.TrimSpace(reasonBuf.String())
	if explicitErr != "" {
		return res, errors.New(explicitErr)
	}
	return res, nil
}

// unwrapAgyMCPToolCall extracts the inner MCP tool name and arguments when official `agy`
// emits a wrapped `call_mcp_tool` step (`{"ServerName":"...","ToolName":"...","Arguments":{...}}`).
func unwrapAgyMCPToolCall(rawToolName string, rawParams json.RawMessage) (string, json.RawMessage) {
	trimmedName := strings.TrimSpace(rawToolName)
	lowName := strings.ToLower(trimmedName)
	if lowName != "call_mcp_tool" && !strings.HasSuffix(lowName, ".call_mcp_tool") {
		return normalizeAgyToolName(trimmedName), rawParams
	}
	if len(bytes.TrimSpace(rawParams)) == 0 {
		return "call_mcp_tool", rawParams
	}
	var wrapper map[string]json.RawMessage
	if err := json.Unmarshal(rawParams, &wrapper); err != nil || wrapper == nil {
		return "call_mcp_tool", rawParams
	}
	extractStr := func(keys ...string) string {
		for _, k := range keys {
			if raw, ok := wrapper[k]; ok && len(raw) > 0 {
				var s string
				if json.Unmarshal(raw, &s) == nil && strings.TrimSpace(s) != "" {
					return strings.TrimSpace(s)
				}
			}
		}
		return ""
	}
	innerName := extractStr("ToolName", "tool_name", "toolName", "name")
	if innerName == "" {
		return "call_mcp_tool", rawParams
	}
	cleanName := normalizeAgyToolName(innerName)
	for _, k := range []string{"Arguments", "arguments", "args"} {
		if raw, ok := wrapper[k]; ok && len(bytes.TrimSpace(raw)) > 0 {
			trimmed := bytes.TrimSpace(raw)
			if len(trimmed) > 0 && trimmed[0] == '"' {
				var encoded string
				if json.Unmarshal(trimmed, &encoded) == nil {
					if candidate := bytes.TrimSpace([]byte(encoded)); len(candidate) > 0 && json.Valid(candidate) {
						return cleanName, candidate
					}
				}
			}
			return cleanName, trimmed
		}
	}
	return cleanName, json.RawMessage(`{}`)
}

func normalizeAgyToolName(raw string) string {
	s := strings.TrimSpace(raw)
	for _, prefix := range []string{
		"mcp__" + vault.AntigravityHeadlessMCPServerName + "__",
		vault.AntigravityHeadlessMCPServerName + "__",
		vault.AntigravityHeadlessMCPServerName + "/",
		"mcp_" + vault.AntigravityHeadlessMCPServerName + "_",
	} {
		if strings.HasPrefix(s, prefix) {
			return strings.TrimPrefix(s, prefix)
		}
	}
	return s
}

func summarizeAgyToolCall(cleanName string, rawParams json.RawMessage) string {
	var args map[string]any
	if len(bytes.TrimSpace(rawParams)) > 0 {
		_ = json.Unmarshal(rawParams, &args)
	}
	switch cleanName {
	case "list_servers":
		return "列出受管服务器清单"
	case "get_monitor_overview":
		return "获取 7×24 全集群监控总览"
	case "get_server_detail":
		if sid, _ := args["server_id"].(string); sid != "" {
			return fmt.Sprintf("查询服务器监控详情 (%s)", sid)
		}
		return "查询服务器监控详情"
	case "list_alerts":
		return "查询活跃监控告警"
	case "list_approvals":
		return "查询变更审批队列"
	case "probe_server":
		if sid, _ := args["server_id"].(string); sid != "" {
			return fmt.Sprintf("执行无损 SSH 探针 (%s)", sid)
		}
		return "执行无损 SSH 探针"
	case "exec_readonly_ssh", "exec_ssh_command":
		if cmd, _ := args["command"].(string); strings.TrimSpace(cmd) != "" {
			return "远程 SSH: " + truncateStr(strings.TrimSpace(cmd), 72)
		}
		return "执行远程 SSH 命令"
	case "sftp_list_dir":
		if p, _ := args["path"].(string); p != "" {
			return "浏览远程目录 " + p
		}
		return "浏览远程目录"
	case "sftp_read_file":
		if p, _ := args["path"].(string); p != "" {
			return "读取远程文件 " + p
		}
		return "读取远程文件"
	case "sftp_write_file":
		if p, _ := args["path"].(string); p != "" {
			return "修改远程配置 " + p
		}
		return "修改远程配置文件"
	case "get_ops_context":
		return "加载 AGENTS.md、主机画像与运维记忆"
	case "search_memory":
		if q, _ := args["query"].(string); q != "" {
			return "检索长期记忆: " + truncateStr(q, 48)
		}
		return "检索长期运维记忆"
	case "get_runbook":
		return "调阅排障 Runbook"
	case "update_host_memory":
		return "增量更新主机环境画像"
	case "save_memory":
		if t, _ := args["title"].(string); t != "" {
			return "沉淀长期记忆: " + truncateStr(t, 40)
		}
		return "沉淀长期运维记忆"
	case "propose_change_plan":
		if t, _ := args["title"].(string); t != "" {
			return "提交 HITL 变更计划: " + truncateStr(t, 48)
		}
		return "提交 HITL 变更计划"
	case "submit_patrol_report":
		return "回写巡检研判报告"
	case "claim_patrol":
		return "认领巡检任务与上下文"
	case "read_file", "view_file":
		p, _ := args["Path"].(string)
		if p == "" {
			p, _ = args["path"].(string)
		}
		if p != "" {
			return "读取上下文文件 " + filepath.Base(p)
		}
		return "读取工作区上下文"
	case "update_steps":
		return "更新排障步骤清单"
	default:
		if cleanName != "" {
			return "调用工具 " + cleanName
		}
		return "工具调用"
	}
}

var agyModelLineRe = regexp.MustCompile(`^([a-zA-Z0-9][a-zA-Z0-9._:/-]{2,})\s+(.+)$`)

func parseAgyModelsOutput(raw string) []AntigravityModelOption {
	var out []AntigravityModelOption
	seen := make(map[string]bool)
	for _, line := range strings.Split(raw, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(strings.ToLower(trimmed), "available models") {
			continue
		}
		m := agyModelLineRe.FindStringSubmatch(trimmed)
		if len(m) == 3 {
			slug := strings.TrimSpace(m[1])
			label := strings.TrimSpace(m[2])
			// Skip table headers like "MODEL  DESCRIPTION"
			if strings.EqualFold(slug, "model") || strings.EqualFold(slug, "slug") || strings.EqualFold(slug, "id") {
				continue
			}
			if !seen[slug] {
				seen[slug] = true
				out = append(out, AntigravityModelOption{ID: slug, Name: label})
			}
		}
	}
	return out
}

func sanitizeWorkspaceSegment(id string) string {
	var b strings.Builder
	for _, r := range strings.TrimSpace(id) {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func toStringSlice(v any) []string {
	arr, ok := v.([]any)
	if !ok {
		if strArr, ok2 := v.([]string); ok2 {
			return slices.Clone(strArr)
		}
		return []string{}
	}
	out := make([]string, 0, len(arr))
	for _, item := range arr {
		if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
			out = append(out, strings.TrimSpace(s))
		}
	}
	return out
}

func hasAllowRule(settings map[string]any, rule string) bool {
	perms, _ := settings["permissions"].(map[string]any)
	if perms == nil {
		return false
	}
	for _, item := range toStringSlice(perms["allow"]) {
		if item == rule || item == "mcp(*)" {
			return true
		}
	}
	return false
}

func hasTrustedWorkspace(settings map[string]any, wsRoot string) bool {
	return containsNormalizedPath(toStringSlice(settings["trustedWorkspaces"]), wsRoot)
}

func containsNormalizedPath(list []string, target string) bool {
	normTarget := filepath.Clean(target)
	for _, item := range list {
		normItem := filepath.Clean(item)
		if runtime.GOOS == "windows" {
			if strings.EqualFold(normItem, normTarget) {
				return true
			}
		} else if normItem == normTarget {
			return true
		}
	}
	return false
}
