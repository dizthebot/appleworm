package main

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/hazcod/appleworm/internal/huntstrategy/learning"
)

const fbdLead = "synthetic-xls-crossdoc-leak"

// fbdFixture builds a submissions/ root holding one scaffolded draft whose typed PACKAGE_STATUS names lead.
func fbdFixture(t *testing.T, status map[string]any) (root, dir string) {
	t.Helper()
	data := t.TempDir()
	setYieldNextFixtureEnv(t, data)
	root = filepath.Join(data, "submissions")
	dir = addendumWriteStatus(t, root, "1700000100-synthetic-draft", status)
	writeTestFile(t, filepath.Join(dir, "apple", "REPORT.md"), "# Synthetic draft\n\nScaffold boilerplate.\n")
	// the same two lint issues the live scaffold carried: PoC branding and a missing root ZIP.
	writeTestFile(t, filepath.Join(dir, "xcode-poc", "Info.plist"), "<plist><string>APPLEWORM</string></plist>\n")
	return root, dir
}

func fbdRow(t *testing.T, items []yieldNextItem, dir string) yieldNextItem {
	t.Helper()
	for _, it := range items {
		if it.PackageDir == dir {
			return it
		}
	}
	t.Fatalf("no queue row for %s in %+v", dir, items)
	return yieldNextItem{}
}

func fbdOpts(root string) yieldNextOptions {
	return yieldNextOptions{PackageRoot: root, ledgersLoaded: true}
}

func fbdDraftStatus(owner string) map[string]any {
	st := map[string]any{"status": "draft", "lead": fbdLead, "updated_unix": 1700000100}
	if owner != "" {
		st["owner"] = owner
	}
	return st
}

func fbdFinding(lead string) learning.Finding {
	return learning.Finding{Unix: 1700000050, Lead: lead, Surface: "synthetic", Kind: "leak", Sig: "leak|lead:" + lead}
}

func TestFindingBackedDraftGetsPriorityFloor(t *testing.T) {
	root, dir := fbdFixture(t, fbdDraftStatus("autonomous"))
	base := fbdRow(t, yieldNextFromPackages(fbdOpts(root)), dir)
	if base.Priority >= findingBackedDraftPriorityFloor {
		t.Fatalf("fixture baseline %d already at the floor; test would prove nothing", base.Priority)
	}
	// the finding lead carries the signature wrapper; identity is compared canonically and exactly.
	opts := fbdOpts(root)
	opts.findings = []learning.Finding{fbdFinding("yield:leak|lead:" + strings.ToUpper(fbdLead))}
	row := fbdRow(t, yieldNextFromPackages(opts), dir)
	if row.Kind != base.Kind || row.Priority != findingBackedDraftPriorityFloor {
		t.Fatalf("finding-backed draft: kind=%s priority=%d, want kind=%s priority=%d", row.Kind, row.Priority, base.Kind, findingBackedDraftPriorityFloor)
	}
}

func TestFindingBackedDraftFloorFromArtifactEscalation(t *testing.T) {
	root, dir := fbdFixture(t, fbdDraftStatus(""))
	opts := fbdOpts(root)
	opts.openEscalations = []learning.Escalation{{LeadKey: "yield:" + fbdLead, Stage: learning.StageArtifact, Status: learning.StatusOpen}}
	if got := fbdRow(t, yieldNextFromPackages(opts), dir).Priority; got != findingBackedDraftPriorityFloor {
		t.Fatalf("artifact-stage escalation must lift the draft, got %d", got)
	}
	opts.openEscalations[0].Stage = learning.StagePrimitive
	if got := fbdRow(t, yieldNextFromPackages(opts), dir).Priority; got >= findingBackedDraftPriorityFloor {
		t.Fatalf("pre-artifact escalation must not lift the draft, got %d", got)
	}
}

func TestDraftWithoutMatchingFindingKeepsOldPriority(t *testing.T) {
	root, dir := fbdFixture(t, fbdDraftStatus("autonomous"))
	want := fbdRow(t, yieldNextFromPackages(fbdOpts(root)), dir).Priority
	opts := fbdOpts(root)
	// a different lead, and a lead that merely contains ours as a suffix/substring, must not match.
	opts.findings = []learning.Finding{fbdFinding("other-lead"), fbdFinding("prefix-" + fbdLead), fbdFinding(fbdLead + "-v2")}
	if got := fbdRow(t, yieldNextFromPackages(opts), dir).Priority; got != want {
		t.Fatalf("unmatched draft priority changed %d -> %d", want, got)
	}
}

func TestOperatorOwnedFindingBackedPackageIsUnaffected(t *testing.T) {
	root, dir := fbdFixture(t, fbdDraftStatus("operator"))
	plain := yieldNextFromPackages(fbdOpts(root))
	opts := fbdOpts(root)
	opts.findings = []learning.Finding{fbdFinding(fbdLead)}
	backed := yieldNextFromPackages(opts)
	if len(plain) != len(backed) {
		t.Fatalf("row count changed %d -> %d", len(plain), len(backed))
	}
	for _, it := range backed {
		if it.PackageDir == dir && it.Priority >= findingBackedDraftPriorityFloor {
			t.Fatalf("operator-owned package was lifted to %d", it.Priority)
		}
	}
}

func TestFindingBackedDraftWithNoProgressAttemptRotatesBelowFloor(t *testing.T) {
	root, dir := fbdFixture(t, fbdDraftStatus("autonomous"))
	opts := fbdOpts(root)
	opts.findings = []learning.Finding{fbdFinding(fbdLead)}
	lifted := fbdRow(t, yieldNextFromPackages(opts), dir)
	for i := 0; i < 2; i++ {
		opts.feedback = append(opts.feedback, learning.FeedbackRecord{
			Kind: "observation", Lead: filepath.Base(dir), Outcome: "hold", NextAction: "suppress package", FailureClass: "no-distinct-victim", Unix: int64(10 + i),
		})
	}
	row := fbdRow(t, yieldNextFromPackages(opts), dir)
	if lifted.Priority != findingBackedDraftPriorityFloor || row.Priority != findingBackedDraftPriorityFloor-55 {
		t.Fatalf("rotated priority=%d, want floor-55=%d (lifted=%d)", row.Priority, findingBackedDraftPriorityFloor-55, lifted.Priority)
	}
}

// After the probe scaffold stopped emitting internal branding (1b031403), a fresh finding scaffold
// carries ONLY scaffold residue (missing root ZIP), which packageLintIssueRecordsAreInertScaffoldDraft
// classifies as inert and drops from the queue entirely. A finding-backed draft is never inert: it must
// still be served (at the floor), while a scaffold with no finding/escalation behind it stays skipped.
func TestFindingBackedResidueOnlyScaffoldIsNotSkippedAsInert(t *testing.T) {
	data := t.TempDir()
	setYieldNextFixtureEnv(t, data)
	root := filepath.Join(data, "submissions")
	dir := addendumWriteStatus(t, root, "1700000200-synthetic-clean-scaffold", fbdDraftStatus("autonomous"))
	writeTestFile(t, filepath.Join(dir, "apple", "REPORT.md"), "# Synthetic draft\n\nScaffold boilerplate.\n")
	for _, it := range yieldNextFromPackages(fbdOpts(root)) {
		if it.PackageDir == dir {
			t.Skipf("residue-only scaffold is not classified inert in this fixture (%s/%d); nothing to prove", it.Kind, it.Priority)
		}
	}
	opts := fbdOpts(root)
	opts.findings = []learning.Finding{fbdFinding(fbdLead)}
	row := fbdRow(t, yieldNextFromPackages(opts), dir)
	if row.Priority < findingBackedDraftPriorityFloor {
		t.Fatalf("finding-backed residue-only scaffold served at %d, want >= %d", row.Priority, findingBackedDraftPriorityFloor)
	}
}
