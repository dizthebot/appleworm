package learning

import (
	"strings"
	"testing"
)

func TestAnalyzeVerificationCommandRejectsMaskedSuccess(t *testing.T) {
	tests := []string{
		"pytest || true",
		"go test ./... ; true",
		"go test ./... | tee test.log",
		"go test ./... &",
	}
	for _, cmd := range tests {
		got := AnalyzeVerificationCommand(cmd, 0)
		if got.Safe {
			t.Fatalf("AnalyzeVerificationCommand(%q) Safe=true, want false", cmd)
		}
		if got.RejectReason == "" {
			t.Fatalf("AnalyzeVerificationCommand(%q) missing reject reason", cmd)
		}
	}
}

func TestAnalyzeVerificationCommandAllowsSimpleVerifier(t *testing.T) {
	got := AnalyzeVerificationCommand("go test ./...", 0)
	if !got.Safe {
		t.Fatalf("go test should be safe: %+v", got)
	}
	if got.Kind != "go-test" {
		t.Fatalf("kind=%q want go-test", got.Kind)
	}
	if got.CanonicalCommand != "go test ./..." {
		t.Fatalf("canonical=%q", got.CanonicalCommand)
	}
}

func TestAnalyzeVerificationArgvAvoidsShellParsing(t *testing.T) {
	got := AnalyzeVerificationArgv([]string{"go", "test", "./internal/huntstrategy/learning"})
	if !got.Safe {
		t.Fatalf("argv verifier should be safe: %+v", got)
	}
	if got.Kind != "go-test" {
		t.Fatalf("kind=%q want go-test", got.Kind)
	}
	if got.CanonicalCommand != "go test ./internal/huntstrategy/learning" {
		t.Fatalf("canonical=%q", got.CanonicalCommand)
	}
}

func TestAnalyzeVerificationArgvRejectsShellWrapper(t *testing.T) {
	got := AnalyzeVerificationArgv([]string{"sh", "-c", "go test ./... || true"})
	if got.Safe {
		t.Fatalf("shell wrapper argv should be rejected: %+v", got)
	}
	if !strings.Contains(got.RejectReason, "shell wrapper") {
		t.Fatalf("reject reason=%q", got.RejectReason)
	}
}

func TestAnalyzeVerificationCommandAllowsAndChainOnlyWhenPassed(t *testing.T) {
	passed := AnalyzeVerificationCommand("prepare-fixture && pytest tests/unit", 0)
	if !passed.Safe || passed.Kind != "pytest" {
		t.Fatalf("successful && verifier should count: %+v", passed)
	}

	failed := AnalyzeVerificationCommand("prepare-fixture && pytest tests/unit", 1)
	if failed.Safe {
		t.Fatalf("nonzero && chain should be rejected because verifier execution is ambiguous: %+v", failed)
	}
	if !strings.Contains(failed.RejectReason, "does not prove") {
		t.Fatalf("reject reason=%q", failed.RejectReason)
	}
}

func TestRecordVerificationEvidenceRecordsRejectedRows(t *testing.T) {
	SetDataRoot(t.TempDir())
	rec, err := RecordVerificationEvidence(VerificationEvidenceRecord{
		SessionID: "session-a",
		Command:   "pytest || true",
		ExitCode:  0,
		Scope:     "self-change",
	})
	if err != nil {
		t.Fatalf("RecordVerificationEvidence: %v", err)
	}
	if rec.Status != "rejected" {
		t.Fatalf("status=%q want rejected", rec.Status)
	}
	if rec.RejectReason == "" {
		t.Fatalf("rejected row missing reason: %+v", rec)
	}
	stats := VerificationEvidenceStatsFor(10)
	if stats.Total != 1 || stats.Rejected != 1 || stats.Passed != 0 {
		t.Fatalf("unexpected stats: %+v", stats)
	}
}

func TestRecordVerificationEvidenceAcceptsArgvWithoutCommand(t *testing.T) {
	SetDataRoot(t.TempDir())
	rec, err := RecordVerificationEvidence(VerificationEvidenceRecord{
		SessionID: "session-a",
		Argv:      []string{"go", "test", "./internal/runners/huntlog"},
		ExitCode:  0,
		Scope:     "self-change",
	})
	if err != nil {
		t.Fatalf("RecordVerificationEvidence(argv): %v", err)
	}
	if rec.Status != "passed" || rec.Kind != "go-test" {
		t.Fatalf("unexpected argv record: %+v", rec)
	}
	if rec.Command != rec.CanonicalCommand {
		t.Fatalf("command=%q canonical=%q", rec.Command, rec.CanonicalCommand)
	}
}

func TestRecordVerificationEvidencePassedRequiresZeroExit(t *testing.T) {
	SetDataRoot(t.TempDir())
	_, err := RecordVerificationEvidence(VerificationEvidenceRecord{
		Command:  "go test ./...",
		Status:   "passed",
		ExitCode: 1,
	})
	if err == nil {
		t.Fatal("expected passed nonzero exit to be rejected")
	}
}
