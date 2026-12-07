package main

import (
	"path/filepath"
	"strings"
	"testing"
)

// A submission package whose Apple-facing report still sits at the legacy root
// (<dir>/REPORT.md, no apple/REPORT.md yet) used to be invisible to the entire loop.
// packageDirHasReport only ever stat'd <dir>/apple/REPORT.md, so yieldNextFromPackages hit
// `continue` before package-lint ran: no queue row, no repair item, no quarantine decision.
// The doctor sweep could not catch it either, because both packageReadyishStatus and
// packageActiveStatus are false for an unset PACKAGE_STATUS. Observed live on two packages
// carrying real evidence (kernel logs, a crash IPS) that produced zero yield rows and zero
// findings for hours. package-lint already classifies the legacy shape as a blocker;
// resolution only has to make the package reachable so that blocker is emitted.
func TestYieldPackageLaneSeesLegacyRootReport(t *testing.T) {
	dir := t.TempDir()
	setYieldNextFixtureEnv(t, dir)
	root := filepath.Join(dir, "submissions")
	pkg := filepath.Join(root, "1788000001-legacy-root-report")
	writeTestFile(t, filepath.Join(pkg, "REPORT.md"), legacyRootReportFixture)
	writeTestFile(t, filepath.Join(pkg, "evidence", "crash.ips"), "Gate-0 runtime artifact\n")
	writeTestFile(t, filepath.Join(pkg, "poc.m"), "int main(void){return 0;}\n")

	if !packageDirHasReport(pkg) {
		t.Fatal("package with a legacy root REPORT.md must be recognized as a package")
	}
	if !strings.Contains(readPackageClaimText(pkg), "LEGACY-ROOT-CLAIM") {
		t.Fatalf("claim text must resolve the legacy root report, got %q", readPackageClaimText(pkg))
	}

	items := yieldNextFromPackages(yieldNextOptions{PackageRoot: root})
	var got *yieldNextItem
	for i := range items {
		if strings.Contains(items[i].PackageDir, "legacy-root-report") {
			got = &items[i]
		}
	}
	if got == nil {
		t.Fatalf("legacy-root-report package produced no yield row; items=%+v", items)
	}
	if !strings.Contains(strings.Join(got.Blockers, " | "), "legacy root REPORT.md") {
		t.Fatalf("expected the legacy-payload blocker to be surfaced, got blockers=%+v", got.Blockers)
	}
}

// Opposite edge: apple/REPORT.md stays authoritative. The fallback must never let a stale
// pre-migration root copy shadow the real Apple-facing payload, and a canonical package must
// keep the row it already had.
func TestYieldPackageLanePrefersApplePayloadReport(t *testing.T) {
	dir := t.TempDir()
	setYieldNextFixtureEnv(t, dir)
	root := filepath.Join(dir, "submissions")
	pkg := filepath.Join(root, "1788000002-both-reports")
	writeTestFile(t, filepath.Join(pkg, packageApplePayloadDir, "REPORT.md"), applePayloadReportFixture)
	writeTestFile(t, filepath.Join(pkg, "REPORT.md"), staleRootReportFixture)
	writeTestFile(t, filepath.Join(pkg, packageApplePayloadDir, "poc.m"), "int main(void){return 0;}\n")
	writeTestFile(t, filepath.Join(pkg, packageApplePayloadDir, "evidence_sandboxed.log"), "Gate-0 runtime artifact\n")

	claim := readPackageClaimText(pkg)
	if !strings.Contains(claim, "AUTHORITATIVE-APPLE-PAYLOAD") {
		t.Fatalf("apple/REPORT.md must remain the claim text, got %q", claim)
	}
	if strings.Contains(claim, "STALE-ROOT-COPY") {
		t.Fatalf("stale root REPORT.md must not shadow apple/REPORT.md, got %q", claim)
	}
	if !packageDirHasReport(pkg) {
		t.Fatal("package with apple/REPORT.md must still be recognized")
	}
	found := false
	for _, it := range yieldNextFromPackages(yieldNextOptions{PackageRoot: root}) {
		if strings.Contains(it.PackageDir, "both-reports") {
			found = true
		}
	}
	if !found {
		t.Fatal("canonical apple/ package must keep its yield row")
	}
}

// Must still fail closed: a directory with no REPORT.md anywhere is not a package and must
// stay out of the lane. Without this the fallback would turn every stray directory under
// submissions/ into queue work.
func TestYieldPackageLaneStillSkipsReportlessDir(t *testing.T) {
	dir := t.TempDir()
	setYieldNextFixtureEnv(t, dir)
	root := filepath.Join(dir, "submissions")
	pkg := filepath.Join(root, "1788000003-no-report-anywhere")
	writeTestFile(t, filepath.Join(pkg, "evidence", "notes.txt"), "scratch\n")

	if packageDirHasReport(pkg) {
		t.Fatal("directory without any REPORT.md must not be treated as a package")
	}
	if txt := strings.TrimSpace(readPackageClaimText(pkg)); txt != "" {
		t.Fatalf("reportless directory must yield no claim text, got %q", txt)
	}
	for _, it := range yieldNextFromPackages(yieldNextOptions{PackageRoot: root}) {
		if strings.Contains(it.PackageDir, "no-report-anywhere") {
			t.Fatalf("reportless directory must not produce a yield row: %+v", it)
		}
	}
}

const legacyRootReportFixture = `# LEGACY-ROOT-CLAIM

Worst-case impact: proven App Sandbox confused deputy reaches protected bytes; denied baseline shows the same sandboxed caller cannot access the public path directly.

Reproduction:
1. Build poc.m.
2. Run and inspect evidence/crash.ips.

Runtime artifact: evidence/crash.ips shows the Gate-0 side effect in a distinct victim process.
Attached: poc.m, evidence/crash.ips
`

const applePayloadReportFixture = `# AUTHORITATIVE-APPLE-PAYLOAD

Worst-case impact: proven App Sandbox confused deputy reaches protected bytes; denied baseline shows the same sandboxed caller cannot access the public path directly.

Reproduction:
1. Build poc.m.
2. Run and inspect evidence_sandboxed.log.

Runtime artifact: evidence_sandboxed.log shows the Gate-0 side effect in a distinct victim process.
Attached: poc.m, evidence_sandboxed.log
`

const staleRootReportFixture = `# STALE-ROOT-COPY

Outdated pre-migration draft that must not be read as the claim.
`
