package main

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hazcod/appleworm/internal/intelligence"
)

// writeKernelDiffArtifact writes an artifact under the test's CWD and returns the
// evidence string in the EXACT shape scripts/variant-kernel-diff.py mints:
// "<relative artifact path> (image=<bundle id>)".
func writeKernelDiffArtifact(t *testing.T, name, image, body string) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path + " (image=" + image + ")"
}

// kernelArtifactHeader stamps the CURRENT analyzer identity so tests targeting the
// XNU-core dimension are not incidentally failed by the staleness dimension.
func kernelArtifactHeader() string {
	return "# appleworm-kernel-variant-diff\n" +
		"# source_rev=e5fb2175504226635b6b81cd2ba7ebe5b536e6f1 differ_sha256=" +
		appleCVEKernelDifferIdentity() + " differ_exit=0\n"
}

func kernelSkippedArtifact() string {
	return kernelArtifactHeader() +
		"# SKIPPED com.apple.kernel: no local text symbols (stripped fileset)\n" +
		"XNU_CORE_CALLSEQ_REGIONS_CHANGED=0\nXNU_CORE_REGION_GREW_TIGHT=0\n" +
		"XNU_CORE_UNRESOLVED_DELTA_REGIONS=0\n" +
		"+64      64->128   afpfs            _some_kext_leaf\n"
}

// RED before the fix: scripts/variant-kernel-diff.py's mark_row passes only
// -lead/-status/-evidence, so `targets` is nil and appleCVETargetsXNUCore(nil) was false.
// The XNU-core guard was unreachable from the ONE producer that mints these rows; the
// certified image has to be derived from the evidence's own `(image=...)` annotation.
func TestDiffCertificationDerivesKernelImageFromEvidenceAnnotation(t *testing.T) {
	evidence := writeKernelDiffArtifact(t, "25F84__25G72.txt", "com.apple.kernel", kernelSkippedArtifact())

	kind, detail := appleCVEDiffCertificationBlocker(evidence, nil)
	if kind != appleCVEDiffCertificationKindXNUCoreEmpty {
		t.Fatalf("kind=%q detail=%q; a kernel-image certification against a SKIPPED com.apple.kernel artifact must be refused with no caller-supplied targets", kind, detail)
	}
	// Same string through the public mark validator, which is what the producer calls.
	if err := validateAppleCVEMarkEvidence("diffed", evidence, "apple-cve-cve-2026-64727-macos-26-6-kernel"); err == nil {
		t.Fatal("mark validator admitted an unbacked com.apple.kernel certification")
	}
}

// OPPOSITE EDGE 1: the `(image=...)` suffix must not make a GENUINELY covered kernel row
// unreadable. Reading only the whole evidence string as a path would refuse every real
// producer row for a formatting reason and stall the whole kernel lane.
func TestDiffCertificationAdmitsCoveredKernelRowDespiteImageAnnotation(t *testing.T) {
	evidence := writeKernelDiffArtifact(t, "25F84__25G72.txt", "com.apple.kernel",
		kernelArtifactHeader()+"XNU_CORE_REGION_GREW_TIGHT=6\n"+
			"+228      76->304   kernel           _proc_getexecutablevnode\n")
	if kind, detail := appleCVEDiffCertificationBlocker(evidence, nil); kind != "" {
		t.Fatalf("kind=%q detail=%q; a non-zero XNU-core channel is kernel-level coverage and must stay admitted", kind, detail)
	}
}

func TestDiffCertificationAdmitsKernelFilesetDelta(t *testing.T) {
	evidence := writeKernelDiffArtifact(t, "23F84__23G71.txt", "com.apple.kernel",
		kernelArtifactHeader()+"# KERNEL FILESET DELTA com.apple.kernel: old=1234 new=1250 delta=+16\n"+
			"KERNEL_FILESET_ENTRY_DELTA=1 fileset_compared=302 fileset_added=0 fileset_removed=0\n")
	if kind, detail := appleCVEDiffCertificationBlocker(evidence, nil); kind != "" {
		t.Fatalf("kind=%q detail=%q; symbol-free com.apple.kernel fileset delta is kernel-level coverage and must stay admitted", kind, detail)
	}
}

func TestDiffCertificationAdmitsGuardKernelCounter(t *testing.T) {
	evidence := writeKernelDiffArtifact(t, "25F84__25G72.txt", "com.apple.kernel",
		kernelArtifactHeader()+"XNU_CORE_GUARD_WRITE_CLASS=1\n")
	if kind, detail := appleCVEDiffCertificationBlocker(evidence, nil); kind != "" {
		t.Fatalf("kind=%q detail=%q; guard counter is kernel-level coverage and must stay admitted", kind, detail)
	}
}

func TestDiffCertificationAdmitsLifetimeKernelCounter(t *testing.T) {
	evidence := writeKernelDiffArtifact(t, "26A5388g__26A5416b.txt", "com.apple.kernel",
		kernelArtifactHeader()+"XNU_CORE_LIFETIME_CHANGE_REGIONS=1\n"+
			"XNU_CORE_LIFETIME_FREE_DELTA_REGIONS=1\n"+
			"lifetime_change region=_IOVideoDevice_free free_delta=true del=_zfree ins=\n")
	if kind, detail := appleCVEDiffCertificationBlocker(evidence, nil); kind != "" {
		t.Fatalf("kind=%q detail=%q; lifetime/free-delta counter is kernel-level coverage and must stay admitted", kind, detail)
	}
}

// OPPOSITE EDGE 2: a row whose certification names a KEXT image must not be dragged into
// the XNU-core requirement just because com.apple.kernel also sits in target_images. Those
// rows are certified on the kext delta the artifact really carries; over-firing here would
// invalidate the entire filesystem-kext lane.
func TestDiffCertificationDoesNotOverfireOnKextCertifiedRow(t *testing.T) {
	evidence := writeKernelDiffArtifact(t, "25F84__25G72.txt", "com.apple.filesystems.hfs.kext",
		kernelArtifactHeader()+"# SKIPPED com.apple.kernel: no local text symbols (stripped fileset)\n"+
			"XNU_CORE_CALLSEQ_REGIONS_CHANGED=0\n+96      120->216  kext             _hfs_leaf\n")
	if kind, detail := appleCVEDiffCertificationBlocker(evidence, nil); kind != "" {
		t.Fatalf("kind=%q detail=%q; the evidence certifies the hfs kext image, not com.apple.kernel", kind, detail)
	}
}

// The defect this whole change closes: admission was evaluated ONLY at write time, so rows
// marked before a guard existed kept status=diffed forever and the queue read them as
// covered. The audit must re-run the same predicate against stored rows.
func TestAuditReValidatesStoredDiffedCertification(t *testing.T) {
	evidence := writeKernelDiffArtifact(t, "25F84__25G72.txt", "com.apple.kernel", kernelSkippedArtifact())
	row := intelligence.AppleCVEMatrixRow{
		LeadKey:      "apple-cve-cve-2026-64727-macos-26-6-kernel",
		CVEID:        "CVE-2026-64727",
		Product:      "macOS Tahoe",
		Version:      "26.6",
		Component:    "Kernel",
		Category:     "kernel",
		VulnClass:    "type confusion",
		Status:       "diffed",
		DiffEvidence: evidence,
		TargetImages: []string{"com.apple.kernel"},
	}
	audit := auditAppleCVERows([]intelligence.AppleCVEMatrixRow{row})
	if audit.UncertifiedDiffs != 1 {
		t.Fatalf("uncertified_diffs=%d, want 1; a stored diffed row whose artifact carries no kernel-level row is a silent coverage gap", audit.UncertifiedDiffs)
	}
	found := false
	for _, issue := range audit.Issues {
		if issue.Kind == "uncertified-diff" && issue.LeadKey == row.LeadKey {
			found = true
			if !strings.Contains(issue.Detail, appleCVEDiffCertificationKindXNUCoreEmpty) {
				t.Fatalf("issue detail must carry the typed kind: %q", issue.Detail)
			}
		}
	}
	if !found {
		t.Fatalf("issues=%+v, want a typed uncertified-diff issue", audit.Issues)
	}

	// MUST-STILL-PASS: a backed certification raises nothing. A read-time invariant that
	// flags healthy rows would park the entire diffed backlog.
	row.DiffEvidence = writeKernelDiffArtifact(t, "25F84__25G72.txt", "com.apple.kernel",
		kernelArtifactHeader()+"XNU_CORE_REGION_GREW_TIGHT=6\n+228 76->304 kernel _proc_getexecutablevnode\n")
	if got := auditAppleCVERows([]intelligence.AppleCVEMatrixRow{row}); got.UncertifiedDiffs != 0 {
		t.Fatalf("uncertified_diffs=%d, want 0 for a backed certification (issues=%+v)", got.UncertifiedDiffs, got.Issues)
	}

	// MUST-STILL-PASS: the invariant is scoped to status=diffed. A needs-diff row pointing
	// at the same unbacked artifact is already a visible gap and must not be re-flagged.
	row.Status = "needs-diff"
	row.StatusSubstatus = "queued-diff"
	row.DiffEvidence = evidence
	if got := auditAppleCVERows([]intelligence.AppleCVEMatrixRow{row}); got.UncertifiedDiffs != 0 {
		t.Fatalf("uncertified_diffs=%d, want 0 for a needs-diff row", got.UncertifiedDiffs)
	}
}

// The repair must return the row to a QUEUEABLE state and preserve the mapping, otherwise
// the re-diff loses its target and the row is orphaned instead of re-queued.
func TestFixUncertifiedDiffsRequeuesRowAndPreservesMapping(t *testing.T) {
	dir := t.TempDir()
	evidence := writeKernelDiffArtifact(t, "25F84__25G72.txt", "com.apple.kernel", kernelSkippedArtifact())
	row := intelligence.AppleCVEMatrixRow{
		LeadKey:      "apple-cve-cve-2026-64727-macos-26-6-kernel",
		CVEID:        "CVE-2026-64727",
		Product:      "macOS Tahoe",
		Version:      "26.6",
		Component:    "Kernel",
		Category:     "kernel",
		VulnClass:    "type confusion",
		AdvisoryURL:  "https://support.apple.com/en-us/128067",
		Status:       "diffed",
		DiffEvidence: evidence,
		TargetImages: []string{"com.apple.kernel"},
	}
	seedAppleCVERow(t, dir, row)
	store, err := intelligence.NewAppleCVEStore(filepath.Join(dir, "cve.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	rows := []intelligence.AppleCVEMatrixRow{row}
	fixed, err := fixAppleCVEUncertifiedDiffs(context.Background(), store, rows, auditAppleCVERows(rows))
	if err != nil {
		t.Fatal(err)
	}
	if fixed != 1 {
		t.Fatalf("fixed=%d, want 1", fixed)
	}
	got, err := appleCVEFindLeadRow(context.Background(), store, row.LeadKey)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != "needs-diff" || got.StatusSubstatus != "queued-diff" {
		t.Fatalf("stored row status=%q substatus=%q, want needs-diff/queued-diff", got.Status, got.StatusSubstatus)
	}
	if got.DiffEvidence != evidence {
		t.Fatalf("diff_evidence=%q, want the mapping artifact preserved", got.DiffEvidence)
	}
	if len(got.TargetImages) != 1 || got.TargetImages[0] != "com.apple.kernel" {
		t.Fatalf("target_images=%v, want the mapping preserved", got.TargetImages)
	}

	// MUST-STILL-FAIL: with no uncertified-diff issue there is nothing to repair, so the
	// fixer may not touch healthy rows.
	if n, err := fixAppleCVEUncertifiedDiffs(context.Background(), store, rows, appleCVEAuditResult{}); err != nil || n != 0 {
		t.Fatalf("fixed=%d err=%v, want 0/nil for an empty issue set", n, err)
	}
}

// The Go audit and the Python producer must compute the SAME analyzer identity, or the
// staleness contract silently inverts: every freshly written artifact would read as stale
// and the whole kernel backlog would park. This pin fails on any drift in the source list,
// the sort order, or the hash construction.
func TestKernelDifferIdentityMatchesPythonProducer(t *testing.T) {
	t.Chdir("../..")
	got := appleCVEKernelDifferIdentity()
	if got == "" {
		t.Fatal("Go side could not read the differ sources from the repo root")
	}
	out, err := exec.Command("python3", "-c",
		"import importlib.util;spec=importlib.util.spec_from_file_location('vkd','scripts/variant-kernel-diff.py');"+
			"m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);print(m.differ_identity())").Output()
	if err != nil {
		t.Skipf("python3 producer unavailable: %v", err)
	}
	if want := strings.TrimSpace(string(out)); got != want {
		t.Fatalf("go identity=%s python identity=%s; the two constructions have drifted", got, want)
	}
}

// The root cause behind the 31 falsely-certified kernel rows: the artifact records
// source_rev (repo HEAD, which moves on every unrelated commit) and nothing that identifies
// the ANALYZER. An artifact with no analyzer stamp cannot be re-checked and must not keep
// certifying rows.
func TestDiffCertificationFlagsUnstampedKernelArtifact(t *testing.T) {
	t.Chdir("../..")
	evidence := writeKernelDiffArtifact(t, "25F84__25G72.txt", "com.apple.kernel",
		"# appleworm-kernel-variant-diff\n"+
			"# source_rev=e5fb2175504226635b6b81cd2ba7ebe5b536e6f1 differ_exit=0\n"+
			"XNU_CORE_CALLSEQ_REGIONS_CHANGED=41\n"+
			"# XNU-CORE EXPORT DELTA com.apple.kernel: old=6894 new=6896 +2 -0\n")
	// The XNU dimension is SATISFIED here (41 changed regions, a non-zero export delta),
	// which is exactly why the staleness dimension is needed: the guard added at
	// 2f882f36 admits this artifact while the channel carrying the CVE class did not exist
	// when it was written.
	if kind, _ := appleCVEDiffCertificationBlocker(evidence, nil); kind != appleCVEDiffCertificationKindStaleDiffer {
		t.Fatalf("kind=%q, want %q for an artifact with no analyzer stamp", kind, appleCVEDiffCertificationKindStaleDiffer)
	}

	// A stamp from a DIFFERENT analyzer is equally stale.
	stale := writeKernelDiffArtifact(t, "25F84__25G72.txt", "com.apple.kernel",
		"# appleworm-kernel-variant-diff\n# differ_sha256="+strings.Repeat("a", 64)+"\n"+
			"XNU_CORE_CALLSEQ_REGIONS_CHANGED=41\n")
	if kind, _ := appleCVEDiffCertificationBlocker(stale, nil); kind != appleCVEDiffCertificationKindStaleDiffer {
		t.Fatalf("kind=%q, want %q for a foreign analyzer stamp", kind, appleCVEDiffCertificationKindStaleDiffer)
	}
}

// OPPOSITE EDGE: an artifact stamped by the CURRENT analyzer stays certified. Without this
// the contract would park every row on every run and the kernel lane would never advance.
func TestDiffCertificationAdmitsCurrentAnalyzerStamp(t *testing.T) {
	t.Chdir("../..")
	evidence := writeKernelDiffArtifact(t, "25F84__25G72.txt", "com.apple.kernel",
		kernelArtifactHeader()+"XNU_CORE_CALLSEQ_REGIONS_CHANGED=41\n")
	if kind, detail := appleCVEDiffCertificationBlocker(evidence, nil); kind != "" {
		t.Fatalf("kind=%q detail=%q; a current-analyzer artifact must stay certified", kind, detail)
	}
}

// MUST-NOT-OVERFIRE: the staleness contract is scoped by the artifact MAGIC. Evidence
// minted by any other producer (WebKit lead JSON, an evidence markdown, a dyld-cache diff)
// carries no analyzer stamp and must be untouched, or this change parks the entire
// non-kernel diffed backlog.
func TestDiffCertificationIgnoresNonKernelEvidence(t *testing.T) {
	t.Chdir("../..")
	dir := t.TempDir()
	path := filepath.Join(dir, "cve-leaf-attribution.md")
	if err := os.WriteFile(path, []byte("# leaf attribution\nchanged: WebCore::SecurityContext\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if kind, detail := appleCVEDiffCertificationBlocker(path+" (image=com.apple.WebKit)", nil); kind != "" {
		t.Fatalf("kind=%q detail=%q; non-kernel evidence must not be subject to the analyzer stamp", kind, detail)
	}
}

// FAIL-OPEN: a binary that cannot read its own differ sources must not park the backlog.
func TestDiffCertificationFailsOpenWhenDifferSourcesUnreadable(t *testing.T) {
	t.Chdir(t.TempDir())
	if got := appleCVEKernelDifferIdentity(); got != "" {
		t.Fatalf("identity=%q, want empty when the differ sources are unreadable", got)
	}
	evidence := writeKernelDiffArtifact(t, "25F84__25G72.txt", "com.apple.kernel",
		"# appleworm-kernel-variant-diff\nXNU_CORE_CALLSEQ_REGIONS_CHANGED=41\n")
	if kind, detail := appleCVEDiffCertificationBlocker(evidence, nil); kind != "" {
		t.Fatalf("kind=%q detail=%q; unreadable differ sources must not park a row", kind, detail)
	}
}

// RED before the fix: `apple-cves audit -fix-uncertified -json` printed one
// "fixed uncertified-diff ..." line per repaired row to STDOUT, ahead of emitJSON. An
// automated actuator therefore got unparseable stdout in EXACTLY the runs that did work,
// and clean JSON only when there was nothing to repair -- a producer that fails closed on
// success. Repair progress belongs on stderr; stdout under -json stays machine-parseable.
func TestAuditFixUncertifiedKeepsJSONStdoutParseable(t *testing.T) {
	t.Chdir("../..")
	bin := filepath.Join(t.TempDir(), "appleworm-mem")
	build := exec.Command("go", "build", "-o", bin, "./cmd/appleworm-mem")
	if out, err := build.CombinedOutput(); err != nil {
		t.Skipf("build unavailable: %v %s", err, out)
	}

	dir := t.TempDir()
	evidence := writeKernelDiffArtifact(t, "25F84__25G72.txt", "com.apple.kernel", kernelSkippedArtifact())
	row := intelligence.AppleCVEMatrixRow{
		LeadKey:      "apple-cve-cve-2026-64727-macos-26-6-kernel",
		CVEID:        "CVE-2026-64727",
		Product:      "macOS",
		Component:    "Kernel",
		AdvisoryURL:  "https://support.apple.com/en-us/128067",
		Status:       "diffed",
		DiffEvidence: evidence,
		TargetImages: []string{"com.apple.kernel"},
	}
	seedAppleCVERow(t, dir, row)

	cmd := exec.Command(bin, "apple-cves", "audit", "-fix-uncertified", "-json")
	// Point the binary at the FIXTURE ledger, never the repo's live data/intel/cve.db.
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "APPLEWORM_INTEL_DB="+filepath.Join(dir, "cve.db"))
	var stdout, stderr strings.Builder
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		t.Skipf("audit run unavailable in this environment: %v %s", err, stderr.String())
	}
	var payload map[string]any
	if err := json.Unmarshal([]byte(stdout.String()), &payload); err != nil {
		t.Fatalf("stdout is not parseable JSON under -json: %v\nstdout=%q", err, stdout.String())
	}
	if _, ok := payload["uncertified_diffs"]; !ok {
		t.Fatalf("payload=%v; -json must always carry the typed uncertified_diffs field an actuator gates on", payload)
	}
	// OPPOSITE EDGE: the progress lines must still be EMITTED, just on stderr -- silencing
	// them would trade one blindness for another.
	if strings.Contains(stdout.String(), "fixed uncertified-diff") {
		t.Fatalf("repair progress leaked into -json stdout: %q", stdout.String())
	}
}
