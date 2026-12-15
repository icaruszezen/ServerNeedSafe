package business

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os/exec"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/icaruszezen/ServerNeedSafe/internal/vault"
)

func TestProbePublicTCPPortsWithKnownOpen_ConcurrentLocalProbingAndCap(t *testing.T) {
	origDial := tcpProbeDialContext
	t.Cleanup(func() { tcpProbeDialContext = origDial })

	fakeConn := func() net.Conn {
		c1, c2 := net.Pipe()
		_ = c2.Close()
		return c1
	}

	allowed := map[string]bool{"125.64.108.126": true}
	cfg := vault.DefaultBusinessSettings()

	// 1. 18-port host (matching multi-container + BT-Panel + custom sshd host) probes concurrently,
	//    covers all 18 ports (including 20221 / 35432 / 39100 beyond the old 16-port cap),
	//    bounds concurrency <= publicTCPProbeConcurrency, and finishes far faster than serial.
	t.Run("concurrent_18_ports_bounded", func(t *testing.T) {
		ports18 := []int{
			2283, 3030, 5000, 6099, 6185, 6195, 6196, 6199, 13001, 19000, 19001, 35432,
			20221, 22350, 22351, 22352, 22359, 39100,
		}
		openSet := map[int]bool{
			20221: true, 22350: true, 22351: true, 22352: true, 22359: true, 39100: true,
		}
		var inFlight atomic.Int32
		var maxInFlight atomic.Int32

		tcpProbeDialContext = func(ctx context.Context, _ time.Duration, addr string) (net.Conn, error) {
			cur := inFlight.Add(1)
			for {
				prev := maxInFlight.Load()
				if cur <= prev || maxInFlight.CompareAndSwap(prev, cur) {
					break
				}
			}
			defer inFlight.Add(-1)

			_, portStr, _ := net.SplitHostPort(addr)
			p, _ := strconv.Atoi(portStr)
			if openSet[p] {
				return fakeConn(), nil
			}
			// Simulate firewalled DROP delay on the 12 closed Docker NAT ports (and fast fail on sentinels)
			if p < 50000 {
				select {
				case <-time.After(120 * time.Millisecond):
				case <-ctx.Done():
					return nil, ctx.Err()
				}
			}
			return nil, errors.New("i/o timeout")
		}

		start := time.Now()
		res, vantage := ProbePublicTCPPortsWithKnownOpen(context.Background(), "125.64.108.126", ports18, nil, allowed, cfg, nil, "", nil)
		elapsed := time.Since(start)

		if vantage != "local" {
			t.Fatalf("vantage = %q, want local", vantage)
		}
		if len(res) != len(ports18) {
			t.Fatalf("expected all %d ports probed, got %d (%v)", len(ports18), len(res), res)
		}
		for _, p := range ports18 {
			want := "closed"
			if openSet[p] {
				want = "open"
			}
			if res[p] != want {
				t.Errorf("port %d = %q, want %q", p, res[p], want)
			}
		}
		peak := int(maxInFlight.Load())
		if peak < 2 {
			t.Errorf("expected concurrent local port probing (peak >= 2), got peak=%d", peak)
		}
		if peak > publicTCPProbeConcurrency {
			t.Errorf("expected concurrency bounded by %d, got peak=%d", publicTCPProbeConcurrency, peak)
		}
		// Serial 12 dropped ports * 120ms = 1440ms; concurrent 8-way takes ~240ms (+ small overhead).
		if elapsed > 1000*time.Millisecond {
			t.Errorf("concurrent 18-port local probe took %v (expected < 1s vs serial ~1.44s)", elapsed)
		}
	})

	// 2. Deduplication, invalid filtering, and maxPublicTCPPortsPerSweep (32) cap preserving priority order.
	t.Run("dedup_and_cap_32", func(t *testing.T) {
		var mu sync.Mutex
		probed := make(map[int]int)
		tcpProbeDialContext = func(_ context.Context, _ time.Duration, addr string) (net.Conn, error) {
			_, portStr, _ := net.SplitHostPort(addr)
			p, _ := strconv.Atoi(portStr)
			mu.Lock()
			probed[p]++
			mu.Unlock()
			return nil, errors.New("connection refused")
		}
		var input []int
		input = append(input, 0, -5, 70000, 3306, 3306)
		for p := 10001; p <= 10040; p++ {
			input = append(input, p)
		}
		res, vantage := ProbePublicTCPPortsWithKnownOpen(context.Background(), "125.64.108.126", input, nil, allowed, cfg, nil, "", nil)
		if vantage != "local" {
			t.Fatalf("vantage = %q, want local", vantage)
		}
		if len(res) != maxPublicTCPPortsPerSweep {
			t.Fatalf("expected exactly %d capped ports, got %d", maxPublicTCPPortsPerSweep, len(res))
		}
		if res[3306] != "closed" || probed[3306] != 1 {
			t.Fatalf("expected priority port 3306 probed once, got status=%q count=%d", res[3306], probed[3306])
		}
		if _, exists := res[10040]; exists {
			t.Fatalf("expected trailing port 10040 beyond cap 32 to be omitted")
		}
	})

	// 3. Real targetRateLimiter + concurrent workers overlap dropped-port timeouts while obeying ProbeMaxQPS.
	t.Run("concurrent_with_rate_limiter", func(t *testing.T) {
		ports := []int{2283, 3030, 5000, 6099, 6185, 6195, 20221, 39100}
		var inFlight atomic.Int32
		var maxInFlight atomic.Int32
		tcpProbeDialContext = func(ctx context.Context, _ time.Duration, addr string) (net.Conn, error) {
			cur := inFlight.Add(1)
			for {
				prev := maxInFlight.Load()
				if cur <= prev || maxInFlight.CompareAndSwap(prev, cur) {
					break
				}
			}
			defer inFlight.Add(-1)
			_, portStr, _ := net.SplitHostPort(addr)
			p, _ := strconv.Atoi(portStr)
			if p == 20221 || p == 39100 {
				return fakeConn(), nil
			}
			if p < 50000 {
				select {
				case <-time.After(150 * time.Millisecond):
				case <-ctx.Done():
					return nil, ctx.Err()
				}
			}
			return nil, errors.New("i/o timeout")
		}
		rateCfg := vault.DefaultBusinessSettings()
		rateCfg.ProbeMaxQPS = 20 // 50ms spacing; 6 dropped * 150ms overlap across workers
		start := time.Now()
		res, vantage := ProbePublicTCPPortsWithKnownOpen(context.Background(), "125.64.108.126", ports, nil, allowed, rateCfg, nil, "", newTargetRateLimiter())
		elapsed := time.Since(start)
		if vantage != "local" || res[20221] != "open" || res[39100] != "open" || res[2283] != "closed" {
			t.Fatalf("unexpected rate-limited probe result: vantage=%q res=%v", vantage, res)
		}
		if maxInFlight.Load() < 2 {
			t.Errorf("expected overlapping dials under rate limiter (peak >= 2), got peak=%d", maxInFlight.Load())
		}
		// Serial would be >= 6*150ms + 7*50ms = 1250ms; overlapped is ~500ms.
		if elapsed > 1000*time.Millisecond {
			t.Errorf("rate-limited concurrent probe took %v (expected < 1s)", elapsed)
		}
	})

	// 4. Parent context cancellation mid-dial must report "unchecked", NEVER false "closed".
	t.Run("parent_ctx_cancel_marks_unchecked", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		tcpProbeDialContext = func(dctx context.Context, _ time.Duration, _ string) (net.Conn, error) {
			cancel()
			<-dctx.Done()
			return nil, dctx.Err()
		}
		ports := []int{20221, 22350, 22351, 22352}
		res, _ := ProbePublicTCPPortsWithKnownOpen(ctx, "125.64.108.126", ports, nil, allowed, cfg, nil, "", nil)
		for _, p := range ports {
			if res[p] != "unchecked" {
				t.Errorf("port %d = %q after parent ctx cancel, want unchecked", p, res[p])
			}
		}
	})
}

func TestProbePublicPortsViaSSH_ConcurrentScriptExecutionAndCancelFallback(t *testing.T) {
	ports18 := []int{
		2283, 3030, 5000, 6099, 6185, 6195, 6196, 6199, 13001, 19000, 19001, 35432,
		20221, 22350, 22351, 22352, 22359, 39100,
	}
	script, ok := buildPublicPortProbeScript("125.64.108.126", ports18)
	if !ok {
		t.Fatalf("buildPublicPortProbeScript returned ok=false")
	}
	for _, want := range []string{
		fmt.Sprintf("MAX_PAR=%d", publicTCPProbeConcurrency),
		`probe_one "$p" &`,
		"wait",
		"===SNS_PORT_PROBE===",
		"===SNS_PORT_PROBE_END===",
		"20221",
		"35432",
		"39100",
	} {
		if !strings.Contains(script, want) {
			t.Errorf("generated SSH port probe script missing %q", want)
		}
	}

	// Execute the generated POSIX shell script live on non-Windows hosts with real open + closed TCP sockets.
	if runtime.GOOS != "windows" {
		if shPath, err := exec.LookPath("sh"); err == nil {
			ln1, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatalf("net.Listen 1: %v", err)
			}
			defer ln1.Close()
			ln2, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatalf("net.Listen 2: %v", err)
			}
			defer ln2.Close()

			openPort1 := ln1.Addr().(*net.TCPAddr).Port
			openPort2 := ln2.Addr().(*net.TCPAddr).Port

			// Allocate 12 ephemeral closed ports by binding and immediately closing
			closedPorts := make([]int, 0, 12)
			for i := 0; i < 12; i++ {
				tmp, lErr := net.Listen("tcp", "127.0.0.1:0")
				if lErr != nil {
					t.Fatalf("net.Listen closed %d: %v", i, lErr)
				}
				p := tmp.Addr().(*net.TCPAddr).Port
				_ = tmp.Close()
				if p != openPort1 && p != openPort2 && !slices.Contains(closedPorts, p) {
					closedPorts = append(closedPorts, p)
				}
			}
			allPorts := append([]int{openPort1, openPort2}, closedPorts...)
			res, gotOK := probePublicPortsViaSSH(context.Background(), "127.0.0.1", allPorts, "probe-local-sh", func(ctx context.Context, _, sc string, timeout time.Duration) (string, string, bool, error) {
				cmdCtx, cancel := context.WithTimeout(ctx, timeout)
				defer cancel()
				out, runErr := exec.CommandContext(cmdCtx, shPath, "-c", sc).CombinedOutput()
				return string(out), "", false, runErr
			})
			if !gotOK {
				t.Fatalf("probePublicPortsViaSSH live sh execution failed")
			}
			if len(res) != len(allPorts) {
				t.Fatalf("expected %d port results, got %d (%v)", len(allPorts), len(res), res)
			}
			// Only assert exact open/closed when either nc or timeout+bash is available on this runner.
			if res[openPort1] != "unchecked" {
				if res[openPort1] != "open" || res[openPort2] != "open" {
					t.Errorf("expected open ports (%d,%d) to report open, got %q and %q", openPort1, openPort2, res[openPort1], res[openPort2])
				}
				for _, cp := range closedPorts {
					if res[cp] != "closed" {
						t.Errorf("expected closed port %d to report closed, got %q", cp, res[cp])
					}
				}
			}
		}
	}

	// If parent ctx expires while remote SSH probe fails, do NOT fall back to local dialer.
	t.Run("expired_ctx_skips_local_fallback", func(t *testing.T) {
		origDial := tcpProbeDialContext
		t.Cleanup(func() { tcpProbeDialContext = origDial })
		var localDialed atomic.Int32
		tcpProbeDialContext = func(_ context.Context, _ time.Duration, _ string) (net.Conn, error) {
			localDialed.Add(1)
			return nil, errors.New("should not dial locally")
		}
		ctx, cancel := context.WithCancel(context.Background())
		cfg := vault.DefaultBusinessSettings()
		cfg.ProbeServerID = "probe-node"
		allowed := map[string]bool{"125.64.108.126": true}
		res, vantage := ProbePublicTCPPortsWithKnownOpen(ctx, "125.64.108.126", []int{20221, 39100}, nil, allowed, cfg, func(_ context.Context, _, _ string, _ time.Duration) (string, string, bool, error) {
			cancel()
			return "", "", false, context.Canceled
		}, "probe-node", nil)
		if localDialed.Load() != 0 {
			t.Fatalf("expected 0 local dials after expired ctx in SSH probe, got %d", localDialed.Load())
		}
		if vantage != "" || res[20221] != "unchecked" || res[39100] != "unchecked" {
			t.Fatalf("expected unchecked results on expired ctx, got vantage=%q res=%v", vantage, res)
		}
	})
}

func TestInspectNow_SkipsSelfProbeVantage_And_ConcurrentlyProbesHost(t *testing.T) {
	origDial := tcpProbeDialContext
	t.Cleanup(func() { tcpProbeDialContext = origDial })
	tcpProbeDialContext = func(_ context.Context, _ time.Duration, _ string) (net.Conn, error) {
		return nil, errors.New("connection refused")
	}

	store, err := vault.NewStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	defer store.Close()
	if err := store.Setup("StrongPass#2026!", "127.0.0.1"); err != nil {
		t.Fatalf("Setup: %v", err)
	}

	pw := "secret"
	probeSelfSrv, err := store.CreateServer(vault.ServerMutationInput{
		Name: "[腾讯云]硅谷", Host: "tencent-sg.invalid", Port: 22, Username: "root", AuthType: vault.AuthPassword, Password: &pw,
	}, "127.0.0.1")
	if err != nil {
		t.Fatalf("CreateServer probeSelfSrv: %v", err)
	}
	sameIPSrv, err := store.CreateServer(vault.ServerMutationInput{
		Name: "[腾讯云]硅谷-别名", Host: "TENCENT-SG.INVALID", Port: 2222, Username: "root", AuthType: vault.AuthPassword, Password: &pw,
	}, "127.0.0.1")
	if err != nil {
		t.Fatalf("CreateServer sameIPSrv: %v", err)
	}
	targetSrv, err := store.CreateServer(vault.ServerMutationInput{
		Name: "[枫丹云]四川德阳", Host: "fengdanyun.invalid", Port: 22, Username: "root", AuthType: vault.AuthPassword, Password: &pw,
	}, "127.0.0.1")
	if err != nil {
		t.Fatalf("CreateServer targetSrv: %v", err)
	}
	maxQPS := 20
	if _, err := store.UpdateBusinessSettings(vault.BusinessSettingsUpdateInput{
		ProbeServerID: &probeSelfSrv.ID,
		ProbeMaxQPS:   &maxQPS,
	}, "127.0.0.1"); err != nil {
		t.Fatalf("UpdateBusinessSettings: %v", err)
	}

	// Build a host output with :443 + 18 public/Docker NAT TCP ports (mirroring [枫丹云]四川德阳).
	multiPortHostOut := `===BIZ_HOST:LISTEN===
LP=tcp|0.0.0.0:22|users:(("sshd",pid=10,fd=3))
LP=tcp|0.0.0.0:80|users:(("nginx",pid=11,fd=4))
LP=tcp|0.0.0.0:443|users:(("nginx",pid=11,fd=5))
LP=tcp|0.0.0.0:2283|users:(("docker-proxy",pid=12,fd=4))
LP=tcp|0.0.0.0:3030|users:(("docker-proxy",pid=13,fd=4))
LP=tcp|0.0.0.0:5000|users:(("docker-proxy",pid=14,fd=4))
LP=tcp|0.0.0.0:6099|users:(("docker-proxy",pid=15,fd=4))
LP=tcp|0.0.0.0:6185|users:(("docker-proxy",pid=16,fd=4))
LP=tcp|0.0.0.0:6195|users:(("docker-proxy",pid=17,fd=4))
LP=tcp|0.0.0.0:6196|users:(("docker-proxy",pid=18,fd=4))
LP=tcp|0.0.0.0:6199|users:(("docker-proxy",pid=19,fd=4))
LP=tcp|0.0.0.0:13001|users:(("docker-proxy",pid=20,fd=4))
LP=tcp|0.0.0.0:19000|users:(("docker-proxy",pid=21,fd=4))
LP=tcp|0.0.0.0:19001|users:(("docker-proxy",pid=22,fd=4))
LP=tcp|0.0.0.0:35432|users:(("docker-proxy",pid=23,fd=4))
LP=tcp|0.0.0.0:20221|users:(("BT-Panel",pid=24,fd=4))
LP=tcp|0.0.0.0:22350|users:(("sshd",pid=25,fd=4))
LP=tcp|0.0.0.0:22351|users:(("sshd",pid=26,fd=4))
LP=tcp|0.0.0.0:22352|users:(("sshd",pid=27,fd=4))
LP=tcp|0.0.0.0:22359|users:(("sshd",pid=28,fd=4))
LP=tcp|0.0.0.0:39100|users:(("sshd",pid=29,fd=4))
===BIZ_HOST:FIREWALL===
FW_BACKEND=ufw
FW_RULE=22/tcp ALLOW IN Anywhere
FW_RULE=80/tcp ALLOW IN Anywhere
FW_RULE=443/tcp ALLOW IN Anywhere
FW_RULE=20221/tcp ALLOW IN Anywhere
FW_RULE=22350/tcp ALLOW IN Anywhere
FW_RULE=22351/tcp ALLOW IN Anywhere
FW_RULE=22352/tcp ALLOW IN Anywhere
FW_RULE=22359/tcp ALLOW IN Anywhere
FW_RULE=39100/tcp ALLOW IN Anywhere
===BIZ_HOST:DOCKER===
DOCKER_BIN=1
DOCKER_USER_RULES=1
DOCKER_PORT=app1|0.0.0.0:2283->2283/tcp, 0.0.0.0:3030->3030/tcp, 0.0.0.0:5000->5000/tcp, 0.0.0.0:6099->6099/tcp
DOCKER_PORT=app2|0.0.0.0:6185->6185/tcp, 0.0.0.0:6195->6195/tcp, 0.0.0.0:6196->6196/tcp, 0.0.0.0:6199->6199/tcp
DOCKER_PORT=app3|0.0.0.0:13001->13001/tcp, 0.0.0.0:19000->19000/tcp, 0.0.0.0:19001->19001/tcp, 0.0.0.0:35432->35432/tcp
===BIZ_HOST:SSHD===
SSHD=passwordauthentication=no
SSHD=kbdinteractiveauthentication=no
SSHD=permitrootlogin=prohibit-password
SSHD=permitemptypasswords=no
===BIZ_HOST:PRIV_INV===
===BIZ_HOST:SYSTEMD_SANDBOX===
===BIZ_HOST:TUNNEL_MESH===
===BIZ_HOST:WEBROOT===
===SNS_BIZ_HOST_END===`

	type sshCall struct {
		serverID string
		kind     string
		script   string
	}
	var mu sync.Mutex
	var calls []sshCall
	var probeConcurrent atomic.Int32
	var probePeak atomic.Int32

	svc := NewService(ServiceConfig{
		Store:           store,
		DisableAutoLoop: true,
		ScriptRunner: func(ctx context.Context, serverID, script string, timeout time.Duration) (string, string, bool, error) {
			kind := "host_audit"
			if strings.Contains(script, "SNS_BH443") {
				kind = "bh443"
			} else if strings.Contains(script, "SNS_PORT_PROBE") {
				kind = "port_probe"
			}
			mu.Lock()
			calls = append(calls, sshCall{serverID: serverID, kind: kind, script: script})
			mu.Unlock()

			if kind == "bh443" || kind == "port_probe" {
				cur := probeConcurrent.Add(1)
				for {
					prev := probePeak.Load()
					if cur <= prev || probePeak.CompareAndSwap(prev, cur) {
						break
					}
				}
				time.Sleep(80 * time.Millisecond)
				probeConcurrent.Add(-1)
			}

			switch kind {
			case "bh443":
				return "===SNS_BH443===\nTCP443=1\nCURL_RC=35\n===SNS_BH443_END===", "", true, nil
			case "port_probe":
				return "===SNS_PORT_PROBE===\n" +
					"P=2283|closed\nP=3030|closed\nP=5000|closed\nP=6099|closed\n" +
					"P=6185|closed\nP=6195|closed\nP=6196|closed\nP=6199|closed\n" +
					"P=13001|closed\nP=19000|closed\nP=19001|closed\nP=35432|closed\n" +
					"P=20221|open\nP=22350|open\nP=22351|open\nP=22352|open\nP=22359|open\nP=39100|open\n" +
					"===SNS_PORT_PROBE_END===", "", true, nil
			default:
				return multiPortHostOut, "", true, nil
			}
		},
	})

	// Case A: Inspecting ProbeServerID itself must SKIP remote SSH self-probing and fall back to local vantage.
	resSelf, err := svc.InspectNow(context.Background(), InspectOptions{
		ServerID:           probeSelfSrv.ID,
		IncludeHostPosture: true,
	})
	if err != nil {
		t.Fatalf("InspectNow probeSelfSrv: %v", err)
	}
	mu.Lock()
	selfCalls := slices.Clone(calls)
	calls = nil
	mu.Unlock()
	for _, c := range selfCalls {
		if c.kind == "bh443" || c.kind == "port_probe" {
			t.Fatalf("ProbeServerID == srv.ID must skip remote SSH self-probe, but got call: server=%s kind=%s", c.serverID, c.kind)
		}
	}
	if len(resSelf.HostSnapshots) != 1 {
		t.Fatalf("expected 1 snapshot for probeSelfSrv, got %d", len(resSelf.HostSnapshots))
	}
	if resSelf.HostSnapshots[0].Blackhole443.Vantage != "local" {
		t.Fatalf("expected local fallback for self-probe Blackhole443, got %q", resSelf.HostSnapshots[0].Blackhole443.Vantage)
	}
	for _, nb := range resSelf.HostSnapshots[0].NetworkBoundary {
		if strings.HasPrefix(nb.PublicProbeVantage, "remote:") {
			t.Fatalf("expected local fallback PublicProbeVantage for self-probe, got %q on port %d", nb.PublicProbeVantage, nb.Port)
		}
	}

	// Case B: Inspecting another server record sharing the same Host IP as ProbeServerID also skips self-probing.
	if _, err := svc.InspectNow(context.Background(), InspectOptions{
		ServerID:           sameIPSrv.ID,
		IncludeHostPosture: true,
	}); err != nil {
		t.Fatalf("InspectNow sameIPSrv: %v", err)
	}
	mu.Lock()
	sameIPCalls := slices.Clone(calls)
	calls = nil
	mu.Unlock()
	for _, c := range sameIPCalls {
		if c.serverID == probeSelfSrv.ID {
			t.Fatalf("same-host-IP target must skip remote SSH probing via ProbeServerID, got call kind=%s", c.kind)
		}
	}

	// Case C: Inspecting a distinct target host uses ProbeServerID concurrently for BH443 + all 18 ports.
	probePeak.Store(0)
	resTarget, err := svc.InspectNow(context.Background(), InspectOptions{
		ServerID:           targetSrv.ID,
		IncludeHostPosture: true,
	})
	if err != nil {
		t.Fatalf("InspectNow targetSrv: %v", err)
	}
	mu.Lock()
	targetCalls := slices.Clone(calls)
	mu.Unlock()

	var portProbeScript string
	sawBH443 := false
	for _, c := range targetCalls {
		if c.serverID == probeSelfSrv.ID && c.kind == "bh443" {
			sawBH443 = true
		}
		if c.serverID == probeSelfSrv.ID && c.kind == "port_probe" {
			portProbeScript = c.script
		}
	}
	if !sawBH443 || portProbeScript == "" {
		t.Fatalf("expected both remote bh443 and port_probe calls on ProbeServerID, calls=%v", targetCalls)
	}
	if probePeak.Load() < 2 {
		t.Errorf("expected BH443 and port_probe to run concurrently (peak >= 2), got peak=%d", probePeak.Load())
	}
	for _, p := range []string{"20221", "35432", "39100"} {
		if !strings.Contains(portProbeScript, p) {
			t.Errorf("expected remote port probe script to include port %s, script=%s", p, portProbeScript)
		}
	}
	hs := resTarget.HostSnapshots[0]
	if hs.Blackhole443.Vantage != "remote:[腾讯云]硅谷" {
		t.Fatalf("expected remote:[腾讯云]硅谷 vantage, got %q", hs.Blackhole443.Vantage)
	}
	found20221 := false
	found39100 := false
	for _, nb := range hs.NetworkBoundary {
		if nb.Port == 20221 {
			found20221 = true
			if nb.PublicReachable != "open" || nb.PublicProbeVantage != "remote:[腾讯云]硅谷" {
				t.Errorf("port 20221 got reachable=%q vantage=%q, want open / remote:[腾讯云]硅谷", nb.PublicReachable, nb.PublicProbeVantage)
			}
		}
		if nb.Port == 39100 {
			found39100 = true
			if nb.PublicReachable != "open" || nb.PublicProbeVantage != "remote:[腾讯云]硅谷" {
				t.Errorf("port 39100 got reachable=%q vantage=%q, want open / remote:[腾讯云]硅谷", nb.PublicReachable, nb.PublicProbeVantage)
			}
		}
	}
	if !found20221 || !found39100 {
		t.Fatalf("expected ports 20221 and 39100 in NetworkBoundary, got %+v", hs.NetworkBoundary)
	}
}
