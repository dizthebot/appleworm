package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// Adversarial pair for quarantine -> live-twin terminal propagation.
//
// RED: quarantine MOVES the evidence artifact out of submissions/<id>-<slug>/, leaving the live dir
// with an empty apple/evidence/ and status draft. package-lint then reports "referenced file
// missing" forever and yield_next re-serves the live dir as kind=package-repair at its frozen
// priority, an unsatisfiable row whose own reject_if forbids the only repair it admits. Observed
// 2026-09-17 on 1787574855-crashwatch-ImageIOXPCService-out-of-process (TOP yield item, priority
// 167, $1M ceiling) while its quarantine twin already read cause=insufficient-impact.
//
// GREEN: a terminal structured cause propagates a terminal status onto the live twin.
//
// The opposite edge is what keeps this from becoming an over-suppression bug: a REPAIRABLE cause
// (bijective-evidence-mapping, package-lint-blocker, other) must leave the live twin actionable, and
// one repairable sibling must veto suppression for the whole submission id.

func writeQuarantineTwinFixture(t *testing.T, root, rel, cause, triggerRule string) string {
	t.Helper()
	dir := filepath.Join(root, rel)
	if err := os.MkdirAll(filepath.Join(dir, "apple"), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", dir, err)
	}
	if err := os.WriteFile(filepath.Join(dir, "REPORT.md"), []byte("# report\n"), 0o644); err != nil {
		t.Fatalf("write report: %v", err)
	}
	if cause != "" {
		meta := packageQuarantineMeta{Cause: cause, TriggerRule: triggerRule, Package: rel}
		body, err := json.MarshalIndent(meta, "", "  ")
		if err != nil {
			t.Fatalf("marshal meta: %v", err)
		}
		if err := os.WriteFile(filepath.Join(dir, packageQuarantineMetaFilename), body, 0o644); err != nil {
			t.Fatalf("write meta: %v", err)
		}
	}
	return dir
}

// chdirToFixtureRoot is required because live twins are resolved against the submissions/ tree
// relative to the process working directory, exactly as the shipping command runs it.
func chdirToFixtureRoot(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	prev, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	if err := os.Chdir(root); err != nil {
		t.Fatalf("chdir: %v", err)
	}
	t.Cleanup(func() { _ = os.Chdir(prev) })
	// t.TempDir can hand back a symlinked path (/var -> /private/var on darwin); resolve so
	// comparisons against filepath.Glob output stay stable.
	resolved, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd resolved: %v", err)
	}
	return resolved
}

func TestQuarantineLiveTwinTerminalCausePropagates(t *testing.T) {
	root := chdirToFixtureRoot(t)
	qroot := filepath.Join("submissions", "quarantine")

	writeQuarantineTwinFixture(t, root, filepath.Join(qroot, "1787574855-crashwatch-imageio"), "insufficient-impact", "4")
	live := writeQuarantineTwinFixture(t, root, filepath.Join("submissions", "1787574855-crashwatch-imageio"), "", "")
	writePackageStatusFile(live, "draft", "Gate-4 incomplete")

	res, err := reconcileQuarantineLiveTwins(qroot, false)
	if err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if res.Suppressed != 1 {
		t.Fatalf("expected 1 suppressed live twin, got %d (%+v)", res.Suppressed, res.Resolved)
	}

	rec := readPackageStatusFile(live)
	if !packageStatusSuppressesPackageWork(rec) {
		t.Fatalf("live twin must stop being served as package-repair, got status=%q reason=%q", rec.Status, rec.Reason)
	}
	if rec.Reason != packageStatusReasonQuarantineTwinTerminal {
		t.Fatalf("expected typed reason %q, got %q", packageStatusReasonQuarantineTwinTerminal, rec.Reason)
	}
	if rec.BlockerClass != "insufficient-impact" {
		t.Fatalf("blocker class must carry the structured cause, got %q", rec.BlockerClass)
	}
	if res.Resolved[0].PriorStatus != "draft" {
		t.Fatalf("resolution must record the prior status it replaced, got %q", res.Resolved[0].PriorStatus)
	}
}

func TestQuarantineLiveTwinRepairableCauseIsLeftActionable(t *testing.T) {
	// Opposite edge: 21 of 32 live quarantine dirs carry bijective-evidence-mapping. If the fix
	// suppressed those, it would silently kill a large slice of genuinely repairable packages.
	for _, cause := range []string{"bijective-evidence-mapping", "package-lint-blocker", "other"} {
		t.Run(cause, func(t *testing.T) {
			root := chdirToFixtureRoot(t)
			qroot := filepath.Join("submissions", "quarantine")

			writeQuarantineTwinFixture(t, root, filepath.Join(qroot, "1787054040-macos-process"), cause, "1")
			live := writeQuarantineTwinFixture(t, root, filepath.Join("submissions", "1787054040-macos-process"), "", "")
			writePackageStatusFile(live, "draft", "repairable packaging defect")

			res, err := reconcileQuarantineLiveTwins(qroot, false)
			if err != nil {
				t.Fatalf("reconcile: %v", err)
			}
			if res.Suppressed != 0 {
				t.Fatalf("cause %q is repairable and must NOT suppress its live twin (suppressed=%d)", cause, res.Suppressed)
			}
			if res.Repairable != 1 {
				t.Fatalf("cause %q must be counted repairable, got %d", cause, res.Repairable)
			}
			rec := readPackageStatusFile(live)
			if packageStatusSuppressesPackageWork(rec) {
				t.Fatalf("cause %q must leave the live twin actionable, got status=%q", cause, rec.Status)
			}
		})
	}
}

func TestQuarantineLiveTwinRepairableSiblingVetoesSuppression(t *testing.T) {
	// One submission id can have many quarantine dirs. A single repairable sibling means the live
	// dir still has real repair work, so a terminal sibling must not suppress it.
	root := chdirToFixtureRoot(t)
	qroot := filepath.Join("submissions", "quarantine")

	writeQuarantineTwinFixture(t, root, filepath.Join(qroot, "1787054040-a"), "insufficient-impact", "4")
	writeQuarantineTwinFixture(t, root, filepath.Join(qroot, "1787054040-b"), "bijective-evidence-mapping", "1")
	live := writeQuarantineTwinFixture(t, root, filepath.Join("submissions", "1787054040-live"), "", "")
	writePackageStatusFile(live, "draft", "mixed siblings")

	res, err := reconcileQuarantineLiveTwins(qroot, false)
	if err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if res.Suppressed != 0 {
		t.Fatalf("a repairable sibling must veto suppression, got suppressed=%d", res.Suppressed)
	}
	if rec := readPackageStatusFile(live); packageStatusSuppressesPackageWork(rec) {
		t.Fatalf("live twin must stay actionable, got status=%q", rec.Status)
	}
}

func TestQuarantineLiveTwinDoesNotRewriteTerminalOrGuessWithoutMeta(t *testing.T) {
	root := chdirToFixtureRoot(t)
	qroot := filepath.Join("submissions", "quarantine")

	// Already terminal: must be counted, never rewritten (preserves the human/hunter disposition).
	writeQuarantineTwinFixture(t, root, filepath.Join(qroot, "1787574397-already"), "insufficient-impact", "5")
	already := writeQuarantineTwinFixture(t, root, filepath.Join("submissions", "1787574397-already"), "", "")
	writePackageStatusFileWithReason(already, "suppressed", "killed-fp by hunter", "killed-fp")

	// No structured meta: the taxonomy must stay silent rather than infer a cause from prose.
	writeQuarantineTwinFixture(t, root, filepath.Join(qroot, "1788000000-nometa"), "", "")
	if err := os.WriteFile(filepath.Join(root, qroot, "1788000000-nometa", "QUARANTINE_REASON.txt"),
		[]byte("insufficient impact, NEG recoverable DoS, duplicate of canonical package\n"), 0o644); err != nil {
		t.Fatalf("write reason: %v", err)
	}
	noMeta := writeQuarantineTwinFixture(t, root, filepath.Join("submissions", "1788000000-nometa"), "", "")
	writePackageStatusFile(noMeta, "draft", "still repairable")

	res, err := reconcileQuarantineLiveTwins(qroot, false)
	if err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if res.Suppressed != 0 {
		t.Fatalf("expected no new suppressions, got %d (%+v)", res.Suppressed, res.Resolved)
	}
	if res.AlreadyTerminal != 1 {
		t.Fatalf("expected the terminal twin to be counted once, got %d", res.AlreadyTerminal)
	}
	if rec := readPackageStatusFile(already); rec.Reason != "killed-fp" {
		t.Fatalf("an already-terminal twin must keep its original reason, got %q", rec.Reason)
	}
	if rec := readPackageStatusFile(noMeta); packageStatusSuppressesPackageWork(rec) {
		t.Fatalf("prose alone must never suppress a live twin: structured cause is the only gate (status=%q)", rec.Status)
	}
}

func TestQuarantineLiveTwinDryRunWritesNothing(t *testing.T) {
	root := chdirToFixtureRoot(t)
	qroot := filepath.Join("submissions", "quarantine")

	writeQuarantineTwinFixture(t, root, filepath.Join(qroot, "1787575100-storage"), "insufficient-impact", "4")
	live := writeQuarantineTwinFixture(t, root, filepath.Join("submissions", "1787575100-storage"), "", "")
	writePackageStatusFile(live, "draft", "untouched")

	res, err := reconcileQuarantineLiveTwins(qroot, true)
	if err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if res.Suppressed != 1 {
		t.Fatalf("dry-run must still report what it would change, got %d", res.Suppressed)
	}
	if rec := readPackageStatusFile(live); packageStatusSuppressesPackageWork(rec) {
		t.Fatalf("dry-run must not write: status=%q", rec.Status)
	}
}
