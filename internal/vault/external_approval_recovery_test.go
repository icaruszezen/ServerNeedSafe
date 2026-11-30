package vault

import (
	"strings"
	"testing"
	"time"
)

func TestRunningExternalApprovalSurvivesMonitorSnapshotsAndConfigSync(t *testing.T) {
	tmpDir := t.TempDir()
	store, err := NewStore(tmpDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	defer store.Close()

	if err := store.Setup("TestAdminPass!2026", "127.0.0.1"); err != nil {
		t.Fatalf("Setup: %v", err)
	}
	pw := "secret"
	srv, err := store.CreateServer(ServerMutationInput{
		Name:     "prod-web-01",
		Group:    "生产环境",
		Host:     "10.0.0.10",
		Port:     22,
		Username: "ops",
		AuthType: "password",
		Password: &pw,
	}, "127.0.0.1")
	if err != nil {
		t.Fatalf("CreateServer: %v", err)
	}

	now := time.Now().UTC()
	created, err := store.CreateExternalApproval(ExternalApproval{
		ID:         "live-running-plan-001",
		Title:      "多步变更计划监控并发回归测试",
		ClientName: "Claude Code",
		Reason:     "verify RecordMonitorSnapshots never corrupts active plan",
		Steps: []ExternalApprovalStep{
			{ID: "st-1", Index: 1, ToolName: "sftp_write_file", ServerIDs: []string{srv.ID}, ServerNames: []string{srv.Name}, FilePath: "/etc/app.conf", Selected: true, Status: "succeeded"},
			{ID: "st-2", Index: 2, ToolName: "exec_ssh_command", ServerIDs: []string{srv.ID}, ServerNames: []string{srv.Name}, Command: "sleep 10", Selected: true, Status: "running", StartedAt: &now},
			{ID: "st-3", Index: 3, ToolName: "exec_ssh_command", ServerIDs: []string{srv.ID}, ServerNames: []string{srv.Name}, Command: "systemctl reload nginx", Selected: true, Status: "pending"},
			{ID: "st-4", Index: 4, ToolName: "exec_ssh_command", ServerIDs: []string{srv.ID}, ServerNames: []string{srv.Name}, Command: "curl -fsS http://127.0.0.1/health", Selected: true, Status: "pending"},
		},
	}, "127.0.0.1")
	if err != nil {
		t.Fatalf("CreateExternalApproval: %v", err)
	}

	// Transition plan into active running state (Step 1 succeeded, Step 2 running, Steps 3-4 pending)
	created.Status = "running"
	created.StartedAt = &now
	created.Steps[0].Status = "succeeded"
	created.Steps[1].Status = "running"
	created.Steps[1].StartedAt = &now
	created.Steps[2].Status = "pending"
	created.Steps[3].Status = "pending"
	if err := store.UpdateExternalApproval(*created); err != nil {
		t.Fatalf("UpdateExternalApproval: %v", err)
	}

	// 1. Trigger multiple live 7x24 monitor snapshot writes while the plan is running
	for round := 0; round < 5; round++ {
		_, _, _, rErr := store.RecordMonitorSnapshots([]*ServerMonitorSnapshot{
			{
				ServerID:       srv.ID,
				ServerName:     srv.Name,
				Host:           srv.Host,
				Port:           srv.Port,
				Reachable:      true,
				CollectionTier: "fast",
				CollectedAt:    time.Now().UTC(),
				OS:             "Ubuntu 24.04",
				Kernel:         "6.8.0",
				CPUPercent:     12.5,
				MemPercent:     35.0,
				DiskPercent:    40.0,
				LatencyMs:      8,
			},
		})
		if rErr != nil {
			t.Fatalf("RecordMonitorSnapshots round %d failed: %v", round, rErr)
		}
	}

	// 2. Also trigger a config-only sync snapshot (includeRuntime=false) while the plan is running
	bundle, err := store.BuildBackupBundle(false)
	if err != nil {
		t.Fatalf("BuildBackupBundle(false): %v", err)
	}
	if err := store.ApplySyncSnapshot(bundle, false, "", "127.0.0.1", "vault.sync"); err != nil {
		t.Fatalf("ApplySyncSnapshot(includeRuntime=false): %v", err)
	}

	// 3. Assert the live running plan and all its steps are completely untouched!
	got, err := store.GetExternalApproval(created.ID)
	if err != nil {
		t.Fatalf("GetExternalApproval: %v", err)
	}
	if got.Status != "running" {
		t.Fatalf("live running plan was corrupted during monitor/config-sync! got status=%q error=%q", got.Status, got.ExecutionError)
	}
	if got.Steps[0].Status != "succeeded" ||
		got.Steps[1].Status != "running" ||
		got.Steps[2].Status != "pending" ||
		got.Steps[3].Status != "pending" {
		t.Fatalf("live running steps were mutated unexpectedly: %+v", got.Steps)
	}
	for _, st := range got.Steps {
		if strings.Contains(st.ExecutionError, "服务重启") {
			t.Fatalf("live step must never contain restart error: %+v", st)
		}
	}

	// 4. Now simulate a real cold daemon restart: flush disk state and open a fresh Store instance.
	if err := store.FlushNow(); err != nil {
		t.Fatalf("FlushNow: %v", err)
	}
	restarted, err := NewStore(tmpDir)
	if err != nil {
		t.Fatalf("NewStore (restart): %v", err)
	}
	defer restarted.Close()

	recovered, err := restarted.GetExternalApproval(created.ID)
	if err != nil {
		t.Fatalf("GetExternalApproval after restart: %v", err)
	}
	if recovered.Status != "partial_failed" {
		t.Fatalf("expected restart recovery partial_failed, got %q", recovered.Status)
	}
	if !strings.Contains(recovered.ExecutionError, "服务重启") {
		t.Fatalf("expected restart recovery top-level error, got %q", recovered.ExecutionError)
	}
	if recovered.Steps[0].Status != "succeeded" ||
		recovered.Steps[1].Status != "failed" ||
		recovered.Steps[1].ExecutionError != "服务重启导致步骤执行中断" ||
		recovered.Steps[2].Status != "cancelled" ||
		recovered.Steps[2].ExecutionError != "服务重启导致前序执行中断，剩余步骤未执行" ||
		recovered.Steps[3].Status != "cancelled" ||
		recovered.Steps[3].ExecutionError != "服务重启导致前序执行中断，剩余步骤未执行" {
		t.Fatalf("unexpected restart recovery step states: %+v", recovered.Steps)
	}
}

func TestFullRuntimeSnapshotImportRecoversImportedOrphanedPlans(t *testing.T) {
	srcDir := t.TempDir()
	src, err := NewStore(srcDir)
	if err != nil {
		t.Fatalf("NewStore src: %v", err)
	}
	defer src.Close()
	if err := src.Setup("SrcAdminPass!2026", "127.0.0.1"); err != nil {
		t.Fatalf("Setup src: %v", err)
	}
	now := time.Now().UTC()
	ap, err := src.CreateExternalApproval(ExternalApproval{
		ID:         "imported-orphan-001",
		Title:      "导入快照中的残留执行任务",
		ClientName: "Codex",
		Reason:     "backup taken mid-flight",
		Steps: []ExternalApprovalStep{
			{ID: "i1", Index: 1, ToolName: "exec_ssh_command", ServerIDs: []string{"s1"}, ServerNames: []string{"n1"}, Command: "sleep 30", Selected: true, Status: "running", StartedAt: &now},
			{ID: "i2", Index: 2, ToolName: "exec_ssh_command", ServerIDs: []string{"s1"}, ServerNames: []string{"n1"}, Command: "echo done", Selected: true, Status: "pending"},
		},
	}, "127.0.0.1")
	if err != nil {
		t.Fatalf("CreateExternalApproval: %v", err)
	}
	ap.Status = "running"
	ap.Steps[0].Status = "running"
	ap.Steps[1].Status = "pending"
	if err := src.UpdateExternalApproval(*ap); err != nil {
		t.Fatalf("UpdateExternalApproval: %v", err)
	}

	fullBundle, err := src.BuildBackupBundle(true)
	if err != nil {
		t.Fatalf("BuildBackupBundle(true): %v", err)
	}

	dstDir := t.TempDir()
	dst, err := NewStore(dstDir)
	if err != nil {
		t.Fatalf("NewStore dst: %v", err)
	}
	defer dst.Close()
	if err := dst.ApplySyncSnapshot(fullBundle, true, "DstAdminPass!2026", "127.0.0.1", "vault.import"); err != nil {
		t.Fatalf("ApplySyncSnapshot(true): %v", err)
	}

	got, err := dst.GetExternalApproval("imported-orphan-001")
	if err != nil {
		t.Fatalf("GetExternalApproval dst: %v", err)
	}
	if got.Status != "failed" || got.Steps[0].Status != "failed" || got.Steps[1].Status != "cancelled" {
		t.Fatalf("expected imported running plan to be recovered on full-runtime import, got status=%s steps=%+v", got.Status, got.Steps)
	}
}
