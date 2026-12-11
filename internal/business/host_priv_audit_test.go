package business

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func extractHostScriptSection(t *testing.T, script, startMarker, endMarker string) string {
	t.Helper()
	startIdx := strings.Index(script, startMarker)
	if startIdx < 0 {
		t.Fatalf("missing start marker %q in BuildHostDefenseScript", startMarker)
	}
	rest := script[startIdx:]
	endIdx := strings.Index(rest, endMarker)
	if endIdx < 0 {
		t.Fatalf("missing end marker %q after %q in BuildHostDefenseScript", endMarker, startMarker)
	}
	return rest[:endIdx]
}

func TestHostPrivAudit_ScriptHardening(t *testing.T) {
	script := BuildHostDefenseScript([]string{"/var/www/html"}, true)
	sec := extractHostScriptSection(t, script, `echo "===BIZ_HOST:PRIV_INV==="`, `echo "===BIZ_HOST:SYSTEMD_SANDBOX==="`)

	requiredSnippets := []string{
		`HOST_ROOT_ID=$(stat -L -c '%d:%i' /proc/1/root`,
		`HOST_PID_NS=$(readlink /proc/1/ns/pid`,
		`ps -eo pid=,ppid=,uid=,comm=,args=`,
		`$1 != 2 && $2 != 2`,
		`"/proc/$pid/cmdline"`,
		`tr -d '\0'`,
		`exe=$(readlink -f "/proc/$pid/exe" 2>/dev/null || true)`,
		`/proc|/proc/*|/sys|/sys/*|*" (deleted)"`,
		`stat -L -c '%U|%G|%a' "$exe"`,
		`stat -L -c '%U|%G|%a' "$pdir"`,
		`stat -L -c '%U|%G|%a' "$cfg"`,
		`stat -L -c '%U|%G|%a' "$cdir"`,
		`stat -L -c '%U|%G|%a' "$rcdir"`,
	}
	for _, want := range requiredSnippets {
		if !strings.Contains(sec, want) {
			t.Fatalf("PRIV_INV script missing expected hardening %q\nsection:\n%s", want, sec)
		}
	}

	forbiddenSnippets := []string{
		`|| readlink "/proc/$pid/exe"`,
		`[ -s "/proc/$pid/cmdline" ]`,
		`stat -c '%U|%G|%a'`,
	}
	for _, bad := range forbiddenSnippets {
		if strings.Contains(sec, bad) {
			t.Fatalf("PRIV_INV script must NOT contain %q\nsection:\n%s", bad, sec)
		}
	}
}

func TestHostPrivAudit_ParserDefenseInDepthAndDedup(t *testing.T) {
	raw := `===BIZ_HOST:PRIV_INV===
PI=exe|2|kthreadd|/proc/2/exe|root|root|777
PI=exe|2|kthreadd|/opt/custom/kthread-fake|www-data|www-data|777
PI=exe|15|kworker/0:1|/proc/15/exe|root|root|777
PI=parent_dir|15|kworker/0:1|/proc/15|root|root|777
PI=config|88|sysagent|/sys/kernel/debug/conf|root|root|777
PI=exe|101|frps|/opt/frp/frps (deleted)|www-data|www-data|755
PI=exe|301|frps|/opt/frp/frps|www-data|www-data|755
PI=exe|302|frps|/opt/frp/frps|www-data|www-data|755
PI=parent_dir|301|frps|/opt/frp|www-data|www-data|755
PI=parent_dir|301|frps|/opt/frp|www-data|www-data|755
PI=config|301|frps|/opt/frp/frps.toml|root|root|644
PI=config|302|frps|/opt/frp/frps.toml|root|root|644
PI=exe|404|dropper|/dev/shm/dropper|root|root|777
===SNS_BIZ_HOST_END===`

	parsed := ParseHostDefenseOutput(raw)
	if !parsed.Complete {
		t.Fatalf("expected Complete=true")
	}

	// Expected surviving deduplicated findings:
	// 1. (exe, /opt/frp/frps)
	// 2. (parent_dir, /opt/frp)
	// 3. (config, /opt/frp/frps.toml)
	// 4. (exe, /dev/shm/dropper)  -- real writable tmpfs binary must NOT be suppressed
	if len(parsed.PrivilegeInversions) != 4 {
		t.Fatalf("expected 4 deduplicated findings after defense-in-depth filtering, got %d: %+v", len(parsed.PrivilegeInversions), parsed.PrivilegeInversions)
	}

	gotKeys := make([]string, 0, len(parsed.PrivilegeInversions))
	for _, f := range parsed.PrivilegeInversions {
		gotKeys = append(gotKeys, f.PathKind+"|"+f.Path+"|"+f.Severity)
	}
	wantKeys := []string{
		"exe|/opt/frp/frps|critical",
		"parent_dir|/opt/frp|critical",
		"config|/opt/frp/frps.toml|warning",
		"exe|/dev/shm/dropper|critical",
	}
	for i, want := range wantKeys {
		if gotKeys[i] != want {
			t.Fatalf("finding[%d] = %q, want %q (all=%v)", i, gotKeys[i], want, gotKeys)
		}
	}
}

func TestHostPrivAudit_ShellExecutionRegression(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("shell procfs execution regression test requires Linux")
	}
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("sh not available")
	}

	// 1. Verify our cmdline check works on REAL Linux procfs (where st_size == 0 makes [ -s ] false).
	realProcCmd := exec.Command("sh", "-c", `_cmd=$(head -c 256 "/proc/$$/cmdline" 2>/dev/null | tr -d '\0' || true); [ -n "$_cmd" ] && printf "OK"`)
	if out, err := realProcCmd.CombinedOutput(); err != nil || string(out) != "OK" {
		t.Fatalf("real /proc/$$/cmdline check failed: err=%v out=%q", err, string(out))
	}

	// 2. Execute the verbatim PRIV_INV section from BuildHostDefenseScript against a controlled fake procfs & ps.
	tmp := t.TempDir()
	fakeProc := filepath.Join(tmp, "proc")
	fakeBin := filepath.Join(tmp, "bin")
	hostRoot := filepath.Join(tmp, "host_root")
	containerRoot := filepath.Join(tmp, "container_root")
	realBinDir := filepath.Join(tmp, "opt_real_bin")
	linkBinDir := filepath.Join(tmp, "opt_link_bin")
	realCfgDir := filepath.Join(tmp, "etc_real_cfg")
	linkCfgDir := filepath.Join(tmp, "etc_link_cfg")
	releaseCfgDir := filepath.Join(tmp, "opt_releases_v1")

	for _, d := range []string{fakeProc, fakeBin, hostRoot, containerRoot, realBinDir, linkBinDir, realCfgDir, linkCfgDir, releaseCfgDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", d, err)
		}
	}
	if err := os.Chmod(realCfgDir, 0o750); err != nil {
		t.Fatalf("chmod realCfgDir: %v", err)
	}
	if err := os.Chmod(linkCfgDir, 0o755); err != nil {
		t.Fatalf("chmod linkCfgDir: %v", err)
	}
	if err := os.Chmod(releaseCfgDir, 0o750); err != nil {
		t.Fatalf("chmod releaseCfgDir: %v", err)
	}
	currentCfgDirLink := filepath.Join(tmp, "opt_current")
	if err := os.Symlink(releaseCfgDir, currentCfgDirLink); err != nil {
		t.Fatalf("symlink currentCfgDirLink: %v", err)
	}
	releaseCfg := filepath.Join(releaseCfgDir, "app.toml")
	if err := os.WriteFile(releaseCfg, []byte("secret = 'x'\n"), 0o640); err != nil {
		t.Fatalf("write releaseCfg: %v", err)
	}
	cfgViaDirLink := filepath.Join(currentCfgDirLink, "app.toml")

	realBin := filepath.Join(realBinDir, "my-daemon")
	if err := os.WriteFile(realBin, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatalf("write realBin: %v", err)
	}
	binLink := filepath.Join(linkBinDir, "my-daemon-link")
	if err := os.Symlink(realBin, binLink); err != nil {
		t.Fatalf("symlink binLink: %v", err)
	}

	realCfg := filepath.Join(realCfgDir, "frps.toml")
	if err := os.WriteFile(realCfg, []byte("bindPort = 7000\n"), 0o600); err != nil {
		t.Fatalf("write realCfg: %v", err)
	}
	cfgLink := filepath.Join(linkCfgDir, "frps.toml")
	if err := os.Symlink(realCfg, cfgLink); err != nil {
		t.Fatalf("symlink cfgLink: %v", err)
	}
	brokenCfgLink := filepath.Join(linkCfgDir, "broken.toml")
	if err := os.Symlink(filepath.Join(realCfgDir, "does-not-exist.toml"), brokenCfgLink); err != nil {
		t.Fatalf("symlink brokenCfgLink: %v", err)
	}
	plainCfg := filepath.Join(realCfgDir, "plain.toml")
	if err := os.WriteFile(plainCfg, []byte("token = 'abc'\n"), 0o644); err != nil {
		t.Fatalf("write plainCfg: %v", err)
	}

	makeFakeProc := func(pid int, cmdline []byte, rootTarget, pidNS, exeTarget string) {
		pdir := filepath.Join(fakeProc, fmt.Sprintf("%d", pid))
		nsDir := filepath.Join(pdir, "ns")
		if err := os.MkdirAll(nsDir, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", nsDir, err)
		}
		if cmdline != nil {
			if err := os.WriteFile(filepath.Join(pdir, "cmdline"), cmdline, 0o444); err != nil {
				t.Fatalf("write cmdline pid %d: %v", pid, err)
			}
		}
		if rootTarget != "" {
			if err := os.Symlink(rootTarget, filepath.Join(pdir, "root")); err != nil {
				t.Fatalf("symlink root pid %d: %v", pid, err)
			}
		}
		if pidNS != "" {
			if err := os.Symlink(pidNS, filepath.Join(nsDir, "pid")); err != nil {
				t.Fatalf("symlink ns/pid %d: %v", pid, err)
			}
		}
		if exeTarget != "" {
			if err := os.Symlink(exeTarget, filepath.Join(pdir, "exe")); err != nil {
				t.Fatalf("symlink exe pid %d: %v", pid, err)
			}
		}
	}

	const hostPIDNS = "pid:[4026531836]"
	const containerPIDNS = "pid:[4026539999]"

	// PID 1: host init
	makeFakeProc(1, []byte("/sbin/init\x00"), hostRoot, hostPIDNS, "/sbin/init")
	// PID 2: kthreadd (pid==2, empty cmdline, dangling exe) -> MUST skip
	makeFakeProc(2, []byte{}, hostRoot, hostPIDNS, filepath.Join(tmp, "enoent_kthreadd"))
	// PID 15: kworker (ppid==2, empty cmdline, dangling exe) -> MUST skip
	makeFakeProc(15, []byte{}, hostRoot, hostPIDNS, filepath.Join(tmp, "enoent_kworker"))
	// PID 100: kernel thread / zombie with ppid!=2 but empty cmdline & dangling exe + config arg -> MUST skip
	makeFakeProc(100, []byte{}, hostRoot, hostPIDNS, filepath.Join(tmp, "enoent_zombie"))
	// PID 200: container process (different root AND different pid ns) -> MUST skip
	makeFakeProc(200, []byte("/app/server\x00-c\x00"+plainCfg+"\x00"), containerRoot, containerPIDNS, realBin)
	// PID 201: container with --pid=host (same pid ns, different root) -> MUST skip
	makeFakeProc(201, []byte("/app/server\x00-c\x00"+plainCfg+"\x00"), containerRoot, hostPIDNS, realBin)
	// PID 300: host userspace root process whose /proc/300/exe is ENOENT (dangling in existing dir, so GNU readlink -f exits 0!)
	// -> MUST skip exe (never 777!), MUST still audit -c plainCfg (644)
	makeFakeProc(300, []byte("/opt/missing\x00-c\x00"+plainCfg+"\x00"), hostRoot, hostPIDNS, filepath.Join(tmp, "nonexistent_last_component"))
	// PID 301: host userspace root process whose exe points to "(deleted)" binary -> MUST skip exe
	makeFakeProc(301, []byte("/opt/app\x00"), hostRoot, hostPIDNS, filepath.Join(realBinDir, "my-daemon (deleted)"))
	// PID 302: host userspace root process whose /proc/302/exe points back to /proc/302/exe -> MUST skip exe (never 777!)
	makeFakeProc(302, []byte("/opt/loop\x00"), hostRoot, hostPIDNS, "/proc/302/exe")
	// PID 400: host systemd service (even with its own ns/mnt from PrivateTmp=yes) with symlinked binary AND symlinked config
	// -> MUST still be audited, stat -L real modes (755/600, NOT 777), and check both linkCfgDir and realCfgDir
	makeFakeProc(400, []byte(binLink+"\x00-c\x00"+cfgLink+"\x00"), hostRoot, hostPIDNS, binLink)
	if err := os.Symlink("mnt:[4026531840]", filepath.Join(fakeProc, "1", "ns", "mnt")); err != nil {
		t.Fatalf("symlink pid 1 ns/mnt: %v", err)
	}
	if err := os.Symlink("mnt:[4026538888]", filepath.Join(fakeProc, "400", "ns", "mnt")); err != nil {
		t.Fatalf("symlink pid 400 ns/mnt: %v", err)
	}
	// PID 401: host userspace root process with dangling symlink config -> MUST skip broken config (never 777!)
	makeFakeProc(401, []byte("/usr/bin/app\x00-c\x00"+brokenCfgLink+"\x00"), hostRoot, hostPIDNS, "/usr/bin/env")
	// PID 402: host userspace root process with config under a symlinked parent dir (/opt_current -> /opt_releases_v1)
	// -> stat -L on cdir MUST yield 750 (NOT symlink 777!)
	makeFakeProc(402, []byte("/usr/bin/app\x00--config="+cfgViaDirLink+"\x00"), hostRoot, hostPIDNS, "/usr/bin/env")
	// PID 500: non-root process (uid=1000) -> MUST skip
	makeFakeProc(500, []byte(realBin+"\x00-c\x00"+plainCfg+"\x00"), hostRoot, hostPIDNS, realBin)

	fakePSLines := []string{
		"1 0 0 systemd /sbin/init",
		"2 0 0 kthreadd [kthreadd]",
		"15 2 0 kworker/0:1 [kworker/0:1]",
		fmt.Sprintf("100 1 0 zproc [zproc] -c %s", plainCfg),
		fmt.Sprintf("200 1 0 cproc /app/server -c %s", plainCfg),
		fmt.Sprintf("201 1 0 chostpid /app/server -c %s", plainCfg),
		fmt.Sprintf("300 1 0 noexe /opt/missing -c %s", plainCfg),
		"301 1 0 delproc /opt/app",
		"302 1 0 procexe /opt/loop",
		fmt.Sprintf("400 1 0 frps %s -c %s", binLink, cfgLink),
		fmt.Sprintf("401 1 0 brokencfg /usr/bin/app -c %s", brokenCfgLink),
		fmt.Sprintf("402 1 0 dirlink /usr/bin/app --config=%s", cfgViaDirLink),
		fmt.Sprintf("500 1 1000 nonroot %s -c %s", realBin, plainCfg),
	}
	fakePS := filepath.Join(fakeBin, "ps")
	fakePSContent := "#!/bin/sh\ncat <<'EOF'\n" + strings.Join(fakePSLines, "\n") + "\nEOF\n"
	if err := os.WriteFile(fakePS, []byte(fakePSContent), 0o755); err != nil {
		t.Fatalf("write fake ps: %v", err)
	}

	fullScript := BuildHostDefenseScript(nil, true)
	sec := extractHostScriptSection(t, fullScript, `echo "===BIZ_HOST:PRIV_INV==="`, `echo "===BIZ_HOST:SYSTEMD_SANDBOX==="`)
	// Redirect /proc lookups in the verbatim section to fakeProc while keeping literal /proc/* case guard intact.
	secRewritten := strings.ReplaceAll(sec, "[ -d /proc ]", fmt.Sprintf("[ -d '%s' ]", fakeProc))
	secRewritten = strings.ReplaceAll(secRewritten, "/proc/1/", fakeProc+"/1/")
	secRewritten = strings.ReplaceAll(secRewritten, `"/proc/$pid/`, `"`+fakeProc+`/$pid/`)

	wrapper := fmt.Sprintf(`#!/bin/sh
export PATH="%s:$PATH"
SNS_OS=Linux
sns_low() { shift; "$@"; }
%s
`, fakeBin, secRewritten)

	cmd := exec.Command("sh", "-c", wrapper)
	outBytes, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("PRIV_INV script execution failed: %v\noutput:\n%s", err, string(outBytes))
	}
	out := string(outBytes)

	type piRow struct {
		kind string
		pid  string
		comm string
		path string
		mode string
	}
	var rows []piRow
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "PI=") {
			continue
		}
		parts := strings.Split(strings.TrimPrefix(line, "PI="), "|")
		if len(parts) != 7 {
			t.Fatalf("unexpected PI line format: %q", line)
		}
		rows = append(rows, piRow{
			kind: parts[0],
			pid:  parts[1],
			comm: parts[2],
			path: parts[3],
			mode: parts[6],
		})
	}

	// Never emit mode 777 from any symlink and never emit rows for skipped PIDs.
	skippedPIDs := map[string]bool{"2": true, "15": true, "100": true, "200": true, "201": true, "301": true, "302": true, "401": true, "500": true}
	for _, r := range rows {
		if skippedPIDs[r.pid] {
			t.Fatalf("skipped PID %s leaked into PI output: %+v\nfull output:\n%s", r.pid, r, out)
		}
		if r.mode == "777" {
			t.Fatalf("symlink 0777 mode leaked into PI output: %+v\nfull output:\n%s", r, out)
		}
		if r.pid == "300" && r.kind == "exe" {
			t.Fatalf("ENOENT exe for PID 300 should have been skipped, got: %+v\nfull output:\n%s", r, out)
		}
	}

	hasRow := func(kind, pid, path, mode string) bool {
		for _, r := range rows {
			if r.kind == kind && r.pid == pid && r.path == path && r.mode == mode {
				return true
			}
		}
		return false
	}

	// PID 300: exe failed ENOENT -> skipped, but -c plainCfg (0644) and its parent dir (0750) MUST still be audited!
	if !hasRow("config", "300", plainCfg, "644") {
		t.Fatalf("expected PID 300 config %s (644) to still be audited when exe is ENOENT; rows=%+v", plainCfg, rows)
	}
	if !hasRow("parent_dir", "300", realCfgDir, "750") {
		t.Fatalf("expected PID 300 config parent_dir %s (750); rows=%+v", realCfgDir, rows)
	}

	// PID 400: symlinked exe & symlinked config -> real target modes (755, 600) and BOTH symlink & canonical config parent dirs!
	if !hasRow("exe", "400", realBin, "755") {
		t.Fatalf("expected PID 400 canonical exe %s (755); rows=%+v", realBin, rows)
	}
	if !hasRow("parent_dir", "400", realBinDir, "755") {
		t.Fatalf("expected PID 400 exe parent_dir %s (755); rows=%+v", realBinDir, rows)
	}
	if !hasRow("config", "400", cfgLink, "600") {
		t.Fatalf("expected PID 400 symlink config %s dereferenced to mode 600; rows=%+v", cfgLink, rows)
	}
	if !hasRow("parent_dir", "400", linkCfgDir, "755") {
		t.Fatalf("expected PID 400 symlink config original parent_dir %s (755); rows=%+v", linkCfgDir, rows)
	}
	if !hasRow("parent_dir", "400", realCfgDir, "750") {
		t.Fatalf("expected PID 400 symlink config canonical target parent_dir %s (750); rows=%+v", realCfgDir, rows)
	}

	// PID 402: config under symlinked parent dir -> dereferenced via stat -L to 640 / 750 (never 777!)
	if !hasRow("config", "402", cfgViaDirLink, "640") {
		t.Fatalf("expected PID 402 config %s (640); rows=%+v", cfgViaDirLink, rows)
	}
	if !hasRow("parent_dir", "402", currentCfgDirLink, "750") {
		t.Fatalf("expected PID 402 symlinked parent_dir %s dereferenced to mode 750; rows=%+v", currentCfgDirLink, rows)
	}
	if !hasRow("parent_dir", "402", releaseCfgDir, "750") {
		t.Fatalf("expected PID 402 canonical parent_dir %s (750); rows=%+v", releaseCfgDir, rows)
	}
}
