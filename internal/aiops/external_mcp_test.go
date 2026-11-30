package aiops

import (
	"strings"
	"testing"

	"github.com/icaruszezen/ServerNeedSafe/internal/vault"
)

func TestFinalizeExternalApprovalOutcomeAggregation(t *testing.T) {
	t.Run("partial succeeded with remaining selected cancelled must not be completed", func(t *testing.T) {
		ap := &vault.ExternalApproval{
			ID:     "ap-partial-cancelled",
			Status: "running",
			Steps: []vault.ExternalApprovalStep{
				{ID: "s1", Index: 1, Selected: true, Status: "succeeded"},
				{ID: "s2", Index: 2, Selected: true, Status: "succeeded"},
				{ID: "s3", Index: 3, Selected: true, Status: "cancelled", ExecutionError: "中断"},
				{ID: "s4", Index: 4, Selected: true, Status: "cancelled", ExecutionError: "中断"},
				{ID: "s5", Index: 5, Selected: true, Status: "cancelled", ExecutionError: "中断"},
			},
		}
		FinalizeExternalApprovalOutcome(ap, false, false)
		if ap.Status == "completed" {
			t.Fatalf("top-level status MUST NOT be completed when selected steps were cancelled: %+v", ap)
		}
		if ap.Status != "partial_failed" {
			t.Fatalf("expected partial_failed, got %q (err=%q)", ap.Status, ap.ExecutionError)
		}
		if ap.CompletedSteps != 2 || ap.FailedSteps != 0 || ap.SkippedSteps != 3 {
			t.Fatalf("unexpected summary counts: completed=%d failed=%d skipped=%d", ap.CompletedSteps, ap.FailedSteps, ap.SkippedSteps)
		}
		if ap.ExecutionError == "" {
			t.Fatalf("expected non-empty execution_error when selected steps did not complete")
		}
	})

	t.Run("all selected cancelled without completed steps becomes cancelled", func(t *testing.T) {
		ap := &vault.ExternalApproval{
			ID:     "ap-all-cancelled",
			Status: "running",
			Steps: []vault.ExternalApprovalStep{
				{ID: "s1", Index: 1, Selected: true, Status: "cancelled"},
				{ID: "s2", Index: 2, Selected: true, Status: "cancelled"},
			},
		}
		FinalizeExternalApprovalOutcome(ap, false, false)
		if ap.Status != "cancelled" {
			t.Fatalf("expected cancelled, got %q", ap.Status)
		}
	})

	t.Run("selected steps skipped or left pending without failed count must not be completed", func(t *testing.T) {
		ap := &vault.ExternalApproval{
			ID:     "ap-partial-skipped",
			Status: "running",
			Steps: []vault.ExternalApprovalStep{
				{ID: "s1", Index: 1, Selected: true, Status: "succeeded"},
				{ID: "s2", Index: 2, Selected: true, Status: "skipped"},
				{ID: "s3", Index: 3, Selected: true, Status: "pending"},
			},
		}
		FinalizeExternalApprovalOutcome(ap, false, false)
		if ap.Status == "completed" || ap.Status != "partial_failed" {
			t.Fatalf("expected partial_failed when selected steps were skipped/pending, got %q", ap.Status)
		}
	})

	t.Run("blocked and admin-unchecked steps do not prevent completed when all selected succeed", func(t *testing.T) {
		ap := &vault.ExternalApproval{
			ID:     "ap-selected-all-ok",
			Status: "running",
			Steps: []vault.ExternalApprovalStep{
				{ID: "s1", Index: 1, Selected: true, Status: "succeeded"},
				{ID: "s2", Index: 2, Blocked: true, Selected: false, Status: "blocked"},
				{ID: "s3", Index: 3, Selected: false, Status: "skipped", ExecutionError: "管理员审批前取消勾选，已跳过"},
				{ID: "s4", Index: 4, Selected: true, Status: "succeeded"},
			},
		}
		FinalizeExternalApprovalOutcome(ap, false, false)
		if ap.Status != "completed" || ap.ExecutionError != "" {
			t.Fatalf("expected completed with empty error when all selected steps succeeded, got status=%q err=%q", ap.Status, ap.ExecutionError)
		}
	})

	t.Run("service shutdown distinguishes partial_failed vs failed with restart reason", func(t *testing.T) {
		apPartial := &vault.ExternalApproval{
			ID:     "ap-shutdown-partial",
			Status: "running",
			Steps: []vault.ExternalApprovalStep{
				{ID: "s1", Index: 1, Selected: true, Status: "succeeded"},
				{ID: "s2", Index: 2, Selected: true, Status: "failed", ExecutionError: "服务重启导致步骤执行中断"},
				{ID: "s3", Index: 3, Selected: true, Status: "cancelled", ExecutionError: "服务重启导致前序执行中断，剩余步骤未执行"},
			},
		}
		FinalizeExternalApprovalOutcome(apPartial, false, true)
		if apPartial.Status != "partial_failed" || !strings.Contains(apPartial.ExecutionError, "服务重启") {
			t.Fatalf("expected partial_failed with restart message, got status=%q err=%q", apPartial.Status, apPartial.ExecutionError)
		}

		apZero := &vault.ExternalApproval{
			ID:     "ap-shutdown-zero",
			Status: "running",
			Steps: []vault.ExternalApprovalStep{
				{ID: "s1", Index: 1, Selected: true, Status: "failed", ExecutionError: "服务重启导致步骤执行中断"},
				{ID: "s2", Index: 2, Selected: true, Status: "cancelled", ExecutionError: "服务重启导致前序执行中断，剩余步骤未执行"},
			},
		}
		FinalizeExternalApprovalOutcome(apZero, false, true)
		if apZero.Status != "failed" || !strings.Contains(apZero.ExecutionError, "服务重启") {
			t.Fatalf("expected failed with restart message, got status=%q err=%q", apZero.Status, apZero.ExecutionError)
		}
	})

	t.Run("admin cancel never attributes interruption to service restart", func(t *testing.T) {
		ap := &vault.ExternalApproval{
			ID:     "ap-admin-cancel",
			Status: "running",
			Steps: []vault.ExternalApprovalStep{
				{ID: "s1", Index: 1, Selected: true, Status: "succeeded"},
				{ID: "s2", Index: 2, Selected: true, Status: "cancelled", ExecutionError: "管理员中止执行"},
			},
		}
		FinalizeExternalApprovalOutcome(ap, true, false)
		if ap.Status != "cancelled" {
			t.Fatalf("expected cancelled, got %q", ap.Status)
		}
		if strings.Contains(ap.ExecutionError, "服务重启") {
			t.Fatalf("admin cancel must never blame service restart: %q", ap.ExecutionError)
		}
	})

	t.Run("late shutdown after all selected steps succeeded keeps completed", func(t *testing.T) {
		ap := &vault.ExternalApproval{
			ID:     "ap-done-before-shutdown",
			Status: "running",
			Steps: []vault.ExternalApprovalStep{
				{ID: "s1", Index: 1, Selected: true, Status: "succeeded"},
				{ID: "s2", Index: 2, Selected: true, Status: "succeeded"},
			},
		}
		FinalizeExternalApprovalOutcome(ap, false, true)
		if ap.Status != "completed" || ap.ExecutionError != "" {
			t.Fatalf("expected completed when all steps already succeeded, got status=%q err=%q", ap.Status, ap.ExecutionError)
		}
	})
}
