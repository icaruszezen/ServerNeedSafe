package monitor

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/icaruszezen/ServerNeedSafe/internal/vault"
)

func TestMonitor_SuspiciousOutbound_SkipsInboundListeningPorts(t *testing.T) {
	// 1. Parser-level defense-in-depth: inbound client to local TCP :443 with ephemeral source port 14433
	// must be ignored, while genuine outbound connection from ephemeral local port 51822 to remote :14433 alerts.
	raw := `===SNS_SEC:PORTS===
tcp LISTEN 0 511 0.0.0.0:443 0.0.0.0:* users:(("nginx",pid=476777,fd=6))
tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=1001,fd=3))
===SNS_SEC:SEC_DEEP===
OUTB=43.175.119.174|14433|476777|nginx|miner_pool_port|443
OUTB=103.236.66.243|45700|476777|nginx|miner_pool_port|443
OUTB=198.51.100.20|14433|9999|xmrig|miner_pool_port|51822
OUTB=203.0.113.55|4444|8888|bash|reverse_shell_port
`
	snap := &vault.ServerMonitorSnapshot{ServerID: "srv-1", ServerName: "los9950x", Host: "38.92.27.62", Port: 22}
	ParseDeepTelemetry(raw, snap, nil)
	if len(snap.ListeningPorts) < 2 {
		t.Fatalf("expected parsed listening ports, got %+v", snap.ListeningPorts)
	}
	if len(snap.Security.SuspiciousOutbound) != 2 {
		t.Fatalf("expected exactly 2 real outbound connections (inbound :443 filtered out), got %+v", snap.Security.SuspiciousOutbound)
	}
	for _, oc := range snap.Security.SuspiciousOutbound {
		if oc.Process == "nginx" || oc.RemoteIP == "43.175.119.174" || oc.RemoteIP == "103.236.66.243" {
			t.Errorf("inbound nginx connection collided on client ephemeral source port should be skipped: %+v", oc)
		}
	}

	// 2. Script-level end-to-end check with POSIX sh -n and fake `ss` output
	script := buildDeepTelemetryScript(vault.MonitorSettings{
		CollectPortsAndServices: true,
		CollectSecurity:         true,
	}, nil)

	if shPath, err := exec.LookPath("sh"); err == nil {
		cmd := exec.Command(shPath, "-n")
		cmd.Stdin = strings.NewReader(script)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("buildDeepTelemetryScript failed sh -n syntax check: %v\n%s", err, string(out))
		}
	}

	// Verify the L3.4 awk filter directly with a stub `ss`
	startMarker := "# L3.4 High-risk outbound port scan"
	endMarker := "# L3.5 SSH weak configuration posture"
	iStart := strings.Index(script, startMarker)
	iEnd := strings.Index(script, endMarker)
	if iStart < 0 || iEnd <= iStart {
		t.Fatalf("could not extract L3.4 snippet from buildDeepTelemetryScript")
	}
	snippet := script[iStart:iEnd]

	tmp := t.TempDir()
	fakeSS := `#!/bin/sh
if [ "$1" = "-Htnl" ]; then
  cat <<'EOF'
LISTEN 0 511 0.0.0.0:443 0.0.0.0:*
LISTEN 0 128 0.0.0.0:22 0.0.0.0:*
EOF
else
  cat <<'EOF'
0 0 38.92.27.62:443 43.175.119.174:14433 users:(("nginx",pid=476777,fd=12))
0 0 38.92.27.62:443 103.236.66.243:45700 users:(("nginx",pid=476777,fd=13))
0 0 38.92.27.62:51822 198.51.100.20:14433 users:(("xmrig",pid=9999,fd=9))
EOF
fi
`
	if err := os.WriteFile(filepath.Join(tmp, "ss"), []byte(fakeSS), 0o755); err != nil {
		t.Fatalf("write fake ss: %v", err)
	}
	runner := "export PATH=\"" + tmp + ":$PATH\"\nsns_to() { shift; \"$@\"; }\n" + snippet
	outBytes, err := exec.Command("sh", "-c", runner).CombinedOutput()
	if err != nil {
		t.Fatalf("L3.4 snippet execution failed: %v\n%s", err, string(outBytes))
	}
	outStr := strings.TrimSpace(string(outBytes))
	if strings.Contains(outStr, "43.175.119.174") || strings.Contains(outStr, "103.236.66.243") {
		t.Errorf("expected inbound connections to local :443 to be filtered out, got:\n%s", outStr)
	}
	if !strings.Contains(outStr, "OUTB=198.51.100.20|14433|9999|xmrig|miner_pool_port|51822") {
		t.Errorf("expected genuine outbound xmrig connection to be emitted with local port, got:\n%s", outStr)
	}
}
