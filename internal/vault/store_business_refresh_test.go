package vault

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestRecordHostDefenseSweep_StatefulRefreshReplacesEvidenceAndAllowsDowngrade(t *testing.T) {
	store, err := NewStore(filepath.Join(t.TempDir(), "vault.sns"))
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	defer store.Close()
	if err := store.Setup("StrongTestPass#2026", "127.0.0.1"); err != nil {
		t.Fatalf("Setup: %v", err)
	}

	t0 := time.Now().UTC().Add(-5 * time.Minute)
	t1 := t0.Add(2 * time.Minute)
	stateful := map[string]bool{
		"biz_privilege_inversion": true,
	}

	// Sweep 1: critical event with stale kthreadd evidence
	snap1 := &HostDefenseSnapshot{
		ServerID:    "srv-1",
		ServerName:  "us4",
		ServerHost:  "45.151.148.133",
		CollectedAt: t0,
		Reachable:   true,
	}
	ev1 := BusinessSecurityEvent{
		DedupKey:        "bizhost|srv-1|biz_privilege_inversion",
		Scope:           "host",
		Layer:           "inside_out",
		ServerID:        "srv-1",
		ServerName:      "us4",
		Category:        "host_privilege",
		RuleKind:        "biz_privilege_inversion",
		RuleName:        "高危权限倒挂检测",
		Severity:        SeverityCritical,
		Status:          AlertStatusFiring,
		Title:           "检测到 2 处 root 进程文件/配置权限倒挂",
		Summary:         "root 进程 kthreadd (PID 2) 关联的 exe (/proc/2/exe) 权限 777",
		TargetPorts:     []int{888},
		EvidenceSamples: []string{"kthreadd /proc/2/exe 777", "/opt/frp/frps.toml 644"},
		HitCount:        1,
		FirstSeenAt:     t0,
		LastSeenAt:      t0,
	}
	if _, _, err := store.RecordHostDefenseSweep(snap1, []BusinessSecurityEvent{ev1}, stateful); err != nil {
		t.Fatalf("RecordHostDefenseSweep #1: %v", err)
	}

	// Sweep 2: kthreadd is gone; only a warning-level config finding remains
	snap2 := &HostDefenseSnapshot{
		ServerID:    "srv-1",
		ServerName:  "us4",
		ServerHost:  "45.151.148.133",
		CollectedAt: t1,
		Reachable:   true,
	}
	ev2 := BusinessSecurityEvent{
		DedupKey:        "bizhost|srv-1|biz_privilege_inversion",
		Scope:           "host",
		Layer:           "inside_out",
		ServerID:        "srv-1",
		ServerName:      "us4",
		Category:        "host_privilege",
		RuleKind:        "biz_privilege_inversion",
		RuleName:        "高危权限倒挂检测",
		Severity:        SeverityWarning,
		Status:          AlertStatusFiring,
		Title:           "检测到 1 处 root 进程文件/配置权限倒挂",
		Summary:         "root 进程 frps (PID 301) 关联的 config (/opt/frp/frps.toml) 敏感配置权限 644",
		TargetPorts:     nil,
		EvidenceSamples: []string{"/opt/frp/frps.toml 644"},
		HitCount:        1,
		FirstSeenAt:     t1,
		LastSeenAt:      t1,
	}
	if _, _, err := store.RecordHostDefenseSweep(snap2, []BusinessSecurityEvent{ev2}, stateful); err != nil {
		t.Fatalf("RecordHostDefenseSweep #2: %v", err)
	}

	// Verify businessRT.Events refreshed in place: no stale kthreadd sample, empty TargetPorts, downgraded to warning
	store.rtMu.RLock()
	defer store.rtMu.RUnlock()

	var foundEv *BusinessSecurityEvent
	for i := range store.businessRT.Events {
		if store.businessRT.Events[i].DedupKey == ev1.DedupKey {
			foundEv = &store.businessRT.Events[i]
			break
		}
	}
	if foundEv == nil {
		t.Fatalf("expected active business event %s", ev1.DedupKey)
	}
	if foundEv.Severity != SeverityWarning {
		t.Errorf("expected severity downgraded to warning, got %q", foundEv.Severity)
	}
	if !slices.Equal(foundEv.EvidenceSamples, []string{"/opt/frp/frps.toml 644"}) {
		t.Errorf("expected stale EvidenceSamples replaced, got %v", foundEv.EvidenceSamples)
	}
	if len(foundEv.TargetPorts) != 0 {
		t.Errorf("expected TargetPorts replaced with empty slice, got %v", foundEv.TargetPorts)
	}

	// Verify mirrored AlertCenter record also downgraded severity and dropped stale kthreadd text
	var foundAl *MonitorAlert
	for i := range store.monitorRT.Alerts {
		if store.monitorRT.Alerts[i].DedupKey == ev1.DedupKey {
			foundAl = &store.monitorRT.Alerts[i]
			break
		}
	}
	if foundAl == nil {
		t.Fatalf("expected mirrored monitor alert %s", ev1.DedupKey)
	}
	if foundAl.Severity != SeverityWarning {
		t.Errorf("expected mirrored alert severity downgraded to warning, got %q", foundAl.Severity)
	}
	if strings.Contains(foundAl.Detail, "kthreadd") {
		t.Errorf("expected mirrored alert detail to clear stale kthreadd, got %q", foundAl.Detail)
	}
}
