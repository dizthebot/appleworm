package intelligence

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/hazcod/appleworm/internal/huntstrategy/learning"
)

// writeTestReachableLedger points the learning store at a temp root and writes a
// reachable_parsers.tsv carrying a CVE-anchored CoreGraphics render row plus an
// unrelated sibling lane. Returns the temp repo root and the repo-relative ledger
// path the obligation must name.
func writeTestReachableLedger(t *testing.T, rows string) (string, string) {
	t.Helper()
	dir := t.TempDir()
	dataDir := filepath.Join(dir, "data", "learning")
	if err := os.MkdirAll(dataDir, 0o755); err != nil {
		t.Fatal(err)
	}
	// The ledger is a SIBLING of the learning store dir, exactly as
	// learning.ReachableParserFile() resolves it (Dir(root)/reachable_parsers.tsv).
	if err := os.WriteFile(filepath.Join(dir, "data", "reachable_parsers.tsv"), []byte(rows), 0o644); err != nil {
		t.Fatal(err)
	}
	learning.SetDataRoot(dataDir)
	t.Cleanup(func() { learning.SetDataRoot("data/learning") })
	return dir, filepath.Join("data", "reachable_parsers.tsv")
}

const testLedgerHeader = "# boundary\tprocess\tparser\tformat\tclass\tmethod\ttrigger\tnote\tartifact_watcher\ttarget_flag_class\tvictim_runner\tlast_distinct_victim_result\thard_wall_status\tcoverage_key\n"

// coregraphics rows mirror the live ledger: a memory-safety-codec CGPDF lane is
// listed BEFORE the render-materialization lanes, and only the path-rasterizer row
// names the CVE in its note. A naive "first/best" pick without derived lane
// affinity would name the parser lane and re-create the 86950 miss.
const testCoreGraphicsLedger = testLedgerHeader +
	"QuickLook PDF\tqlmanage\tCoreGraphics CGPDF page/object parser\tpdf\tmemory-safety-codec\tdisasm-diff\ttrigger\tCVE-2026-86950 class before parse\tw\tcommpage-user\tv\tu\topen\tcoregraphics-cgpdf:file-parser:pdf\n" +
	"CoreGraphics render\tqlmanage\tCoreGraphics CGImage/CGPDF destination geometry\timage/pdf render\trender-materialization\tcaller-parameter-geometry\ttrigger\tnothing\tw\tcommpage-user\tv\tu\topen\tcoregraphics-caller-parameter-geometry:render-dest\n" +
	"QuickLook PDF path render\tqlmanage\tCoreGraphics CGPath anti-aliased rasterizer\tpdf/path render\trender-materialization\trender-materialization\ttrigger\tCVE-2026-86950 class lives after parse in AA path materialization\tw\tcommpage-user\tv\tu\topen\tcoregraphics-path-rasterizer:pdf-path\n"

func TestDeriveAppleCVEPrescribedFixPicksExactCVEAnchoredLane(t *testing.T) {
	repoRoot, ledgerRel := writeTestReachableLedger(t, testCoreGraphicsLedger)
	row := AppleCVEMatrixRow{
		CVEID:      "CVE-2026-86950",
		Component:  "CoreGraphics",
		Category:   "remote_code_execution",
		VulnClass:  "memory corruption",
		Impact:     "Processing maliciously crafted file may lead to arbitrary code execution.",
		Description: "An out-of-bounds write issue addressed via improved bounds checking.",
	}
	fix, reason := DeriveAppleCVEPrescribedFix(row, repoRoot)
	if reason != "" {
		t.Fatalf("reason=%q, want resolved", reason)
	}
	if fix.LedgerPath != ledgerRel {
		t.Fatalf("ledgerPath=%q, want %q", fix.LedgerPath, ledgerRel)
	}
	if fix.MatchKey != "coregraphics-path-rasterizer:pdf-path" {
		t.Fatalf("matchKey=%q, want coregraphics-path-rasterizer:pdf-path (not the sibling parser lane)", fix.MatchKey)
	}
	// The derived obligation must resolve through the SAME exact checker the audit
	// uses, or a completed review would still be flagged stale-provenance.
	if !appleCVELedgerContainsKey(filepath.Join(repoRoot, fix.LedgerPath), fix.MatchKey) {
		t.Fatalf("derived obligation %q does not resolve in %s", fix.MatchKey, fix.LedgerPath)
	}
}

func TestDeriveAppleCVEPrescribedFixIsDeterministic(t *testing.T) {
	repoRoot, _ := writeTestReachableLedger(t, testCoreGraphicsLedger)
	row := AppleCVEMatrixRow{CVEID: "CVE-2026-86950", Component: "CoreGraphics", VulnClass: "memory corruption"}
	first, _ := DeriveAppleCVEPrescribedFix(row, repoRoot)
	for i := 0; i < 5; i++ {
		got, _ := DeriveAppleCVEPrescribedFix(row, repoRoot)
		if got != first {
			t.Fatalf("run %d drifted: %+v != %+v", i, got, first)
		}
	}
}

// Default-OPEN: a component with no eligible ledger row must SURFACE, not be
// silently dropped as if it had a satisfiable obligation.
func TestDeriveAppleCVEPrescribedFixSurfacesUnknownComponent(t *testing.T) {
	repoRoot, _ := writeTestReachableLedger(t, testCoreGraphicsLedger)
	row := AppleCVEMatrixRow{CVEID: "CVE-2026-99999", Component: "NoSuchFramework", VulnClass: "memory corruption"}
	fix, reason := DeriveAppleCVEPrescribedFix(row, repoRoot)
	if fix.MatchKey != "" || fix.LedgerPath != "" {
		t.Fatalf("unknown component produced an obligation: %+v", fix)
	}
	if reason != AppleCVEAppleObligationUnresolved {
		t.Fatalf("reason=%q, want %q", reason, AppleCVEAppleObligationUnresolved)
	}
}

// CVE-2026-113926 (Kernel, "bypass Pointer Authentication") was once classified
// privacy_bypass/authorization bypass, which routed its prescribed fix to the
// policy-bypass quarantine lane. A classified row must resolve to the PAC lane
// that cites the CVE, never the sibling policy-bypass kernel lane.
func TestDeriveAppleCVEPrescribedFixPointerAuthenticationKernel(t *testing.T) {
	ledger := testLedgerHeader +
		"XNU VFS quarantine\tkernel_task\tvfs mount flags\tvfs\tpolicy-bypass\txnu-source-diff\ttrigger\tCVE-2026-28954 quarantine\tw\tcommpage-user\tv\tu\topen\txnu-kernel-quarantine-propagation:disk-image-mount:policy-bypass\n" +
		"XNU kernel PAC bypass\tkernel_task\tkernel PAC signers\tkernel-objects\tpac-bypass\txnu-source-diff\ttrigger\tLane missing before CVE-2026-113926\tw\tcommpage-kernel\tv\tu\topen\txnu-kernel-pac-krw-assumed:kernel-rw-holder:pac-bypass\n"
	repoRoot, _ := writeTestReachableLedger(t, ledger)
	impact := "An app with arbitrary kernel read and write capability may be able to bypass Pointer Authentication"
	category, class := classifyAppleCVE("Kernel", impact, "An authorization issue was addressed with improved state management.")
	row := AppleCVEMatrixRow{CVEID: "CVE-2026-113926", Component: "Kernel", Category: category, VulnClass: class, Impact: impact}
	fix, _ := DeriveAppleCVEPrescribedFix(row, repoRoot)
	if fix.MatchKey != "xnu-kernel-pac-krw-assumed:kernel-rw-holder:pac-bypass" {
		t.Fatalf("matchKey=%q (category=%s class=%s), want PAC lane", fix.MatchKey, category, class)
	}
}
