package learning

import (
	"os"
	"path/filepath"
	"testing"
)

// An ignored row whose lead is an open escalation must auto-resolve: the finding is being actively converted,
// so the re-observation is the same tracked bug, not a dropped Gate-0 artifact.
func TestReconcileIgnoredAuditResolvesOpenEscalationLead(t *testing.T) {
	dir := t.TempDir()
	SetDataRoot(filepath.Join(dir, "learning"))
	t.Cleanup(func() { SetDataRoot("data/learning") })

	evidence := filepath.Join(dir, "readback_result.txt")
	if err := os.WriteFile(evidence, []byte("itype1 iosurface readback result\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	recordIgnoredSubmission(AttemptResult{
		Surface: "imageioxpcservice", Strategy: "complex-crafting", Outcome: "crashed",
		Lead: "crashwatch-imageioxpcservice-out-of-process", Evidence: evidence,
	}, "no runtime artifact: leak side-effect evidence only")

	// Still suspicious: no submitted surface, no sent submission, no open escalation yet.
	if got := AuditIgnoredSubmissions(50).Suspicious; got != 1 {
		t.Fatalf("precondition: want 1 suspicious row, got %d", got)
	}
	if n, err := ReconcileIgnoredAuditAutoResolutions(50); err != nil || n != 0 {
		t.Fatalf("no open escalation yet: want 0 resolved, got %d err=%v", n, err)
	}

	OpenPrimitiveEscalation("crashwatch-imageioxpcservice-out-of-process", "imageioxpcservice", "work/leads/x/crash.ips", "write-candidate")

	n, err := ReconcileIgnoredAuditAutoResolutions(50)
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("open escalation for the lead must auto-resolve the ignored row, got %d", n)
	}
	if got := AuditIgnoredSubmissions(50).Suspicious; got != 0 {
		t.Fatalf("after reconcile want 0 suspicious, got %d", got)
	}
}

// A suspicious crash whose proc is already an open escalation at stage >= artifact must auto-resolve; the
// artifact is acknowledged, not ignored. A crash for an UNrelated proc must stay suspicious.
func TestReconcileCrashAuditResolvesProcWithOpenArtifactEscalation(t *testing.T) {
	dir := t.TempDir()
	SetDataRoot(filepath.Join(dir, "learning"))
	t.Cleanup(func() { SetDataRoot("data/learning") })
	root := filepath.Join(dir, "crashes")
	writeTestCrash(t, filepath.Join(root, "etc-a.ips"), `"procName":"ImageIOXPCService" "procPath":"\/System\/Library\/Frameworks\/ImageIO.framework\/Support\/ImageIOXPCService" "signal":"SIGSEGV" "type":"EXC_BAD_ACCESS" "symbol":"nv::DecompressETC_EAC" KERN_PROTECTION_FAILURE at 0x000000012a4c0000 vmRegionInfo: MALLOC_LARGE 0x000000012a400000-0x000000012a500000`)
	writeTestCrash(t, filepath.Join(root, "etc-b.ips"), `"procName":"ImageIOXPCService" "procPath":"\/System\/Library\/Frameworks\/ImageIO.framework\/Support\/ImageIOXPCService" "signal":"SIGSEGV" "type":"EXC_BAD_ACCESS" "symbol":"nv::DecompressETC_EAC" KERN_PROTECTION_FAILURE at 0x000000012a4d0000 vmRegionInfo: MALLOC_LARGE 0x000000012a400000-0x000000012a500000`)

	opts := CrashCorpusAuditOptions{Roots: []string{root}}
	if got := AuditCrashCorpus(opts).Suspicious; got != 1 {
		t.Fatalf("precondition: want 1 suspicious crash, got %d", got)
	}
	// An escalation for a DIFFERENT proc must not resolve it.
	OpenEscalation("other-lead", "someotherdaemon", "0x1", "work/leads/other/crash.ips")
	if n, err := ReconcileCrashCorpusAuditAutoResolutions(opts); err != nil || n != 0 {
		t.Fatalf("unrelated escalation must not resolve the crash: got %d err=%v", n, err)
	}

	// An artifact-stage escalation whose ComponentClass names the proc resolves it.
	OpenEscalation("crashwatch-imageioxpcservice-out-of-process", "ImageIOXPCService ETC decode", "0x12a4c0000", "work/leads/x/crash.ips")

	n, err := ReconcileCrashCorpusAuditAutoResolutions(opts)
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("an open artifact-stage escalation for the crashed proc must auto-resolve it, got %d", n)
	}
	if got := AuditCrashCorpus(opts).Suspicious; got != 0 {
		t.Fatalf("after reconcile want 0 suspicious crashes, got %d", got)
	}
}
