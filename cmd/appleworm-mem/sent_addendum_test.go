package main

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hazcod/appleworm/internal/huntstrategy/learning"
)

const (
	addendumTestSentDir = "1700000001-synthetic-sent-package"
	addendumTestEscKey  = "leak|lead:synthetic-addendum-lead"
	addendumTestSentAt  = int64(1_700_000_100)
)

func addendumWriteStatus(t *testing.T, root, name string, rec map[string]any) string {
	t.Helper()
	dir := filepath.Join(root, name)
	raw, err := json.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, filepath.Join(dir, "PACKAGE_STATUS.json"), string(raw))
	return dir
}

// addendumFixture builds a temp data root with one sent package and returns (dataDir, submissionsRoot).
func addendumFixture(t *testing.T) (string, string) {
	t.Helper()
	dir := t.TempDir()
	setYieldNextFixtureEnv(t, dir)
	root := filepath.Join(dir, "submissions")
	addendumWriteStatus(t, root, addendumTestSentDir, map[string]any{"status": "sent", "lead": "synthetic", "updated_unix": addendumTestSentAt})
	return dir, root
}

func addendumEscalation(base string, stage learning.Stage, progress int64) learning.Escalation {
	return learning.Escalation{
		LeadKey: addendumTestEscKey, Surface: "synthetic-surface", Stage: stage, Status: learning.StatusOpen,
		BasePackage: base, OpenedUnix: addendumTestSentAt - 50, LastProgressUnix: progress,
	}
}

func addendumRows(items []yieldNextItem) []yieldNextItem {
	var out []yieldNextItem
	for _, it := range items {
		if it.AddendumBasePackage != "" {
			out = append(out, it)
		}
	}
	return out
}

// (a) a sent package, a linked escalation that progressed later, and no addendum yields exactly one row.
func TestSentAddendumLinkedProgressedEscalationYieldsOneRow(t *testing.T) {
	dir, root := addendumFixture(t)
	flWriteEscalations(t, dir, []learning.Escalation{addendumEscalation("submissions/"+addendumTestSentDir, learning.StageFlag, addendumTestSentAt+500)})
	rows := addendumRows(yieldNextFromPackages(yieldNextOptions{PackageRoot: root}))
	if len(rows) != 1 {
		t.Fatalf("want exactly one addendum row, got %d: %+v", len(rows), rows)
	}
	row := rows[0]
	if row.Kind != yieldQueueKindImpactUpgrade || row.AddendumBasePackage != "submissions/"+addendumTestSentDir {
		t.Fatalf("unexpected row: kind=%s base=%s", row.Kind, row.AddendumBasePackage)
	}
	if len(row.RelatedLeadKeys) != 1 || row.RelatedLeadKeys[0] != addendumTestEscKey {
		t.Fatalf("row must name the escalation it was emitted for: %v", row.RelatedLeadKeys)
	}
	// The sent package is never mutated.
	if got := readPackageStatusFile(filepath.Join(root, addendumTestSentDir)); got.Status != "sent" || got.UpdatedUnix != addendumTestSentAt {
		t.Fatalf("sent package status mutated: %+v", got)
	}
}

// (b) a newer addendum-ready package naming the base removes the row; an older one does not.
func TestSentAddendumRowSuppressedByNewerAddendumPackage(t *testing.T) {
	dir, root := addendumFixture(t)
	progress := addendumTestSentAt + 500
	flWriteEscalations(t, dir, []learning.Escalation{addendumEscalation("submissions/"+addendumTestSentDir, learning.StageFlag, progress)})
	base := "submissions/" + addendumTestSentDir
	addendumWriteStatus(t, root, "1700000002-synthetic-stale-addendum", map[string]any{"status": "addendum-ready", "base_package": base, "updated_unix": progress - 1})
	if n := len(addendumRows(yieldNextFromPackages(yieldNextOptions{PackageRoot: root}))); n != 1 {
		t.Fatalf("an addendum older than the escalation progress must not suppress the row, got %d rows", n)
	}
	addendumWriteStatus(t, root, "1700000003-synthetic-addendum", map[string]any{"status": "addendum-ready", "base_package": base, "updated_unix": progress + 1})
	if n := len(addendumRows(yieldNextFromPackages(yieldNextOptions{PackageRoot: root}))); n != 0 {
		t.Fatalf("a newer addendum-ready package must remove the row, got %d rows", n)
	}
}

// (c) an unlinked escalation yields nothing; so do a link to a non-sent package, a pre-artifact stage, and
// progress that is not later than the package.
func TestSentAddendumUnlinkedOrIneligibleEscalationYieldsNothing(t *testing.T) {
	dir, root := addendumFixture(t)
	addendumWriteStatus(t, root, "1700000009-synthetic-hold-package", map[string]any{"status": "hold", "updated_unix": addendumTestSentAt})
	cases := map[string]learning.Escalation{
		"unlinked":            addendumEscalation("", learning.StageFlag, addendumTestSentAt+500),
		"base-not-sent":       addendumEscalation("submissions/1700000009-synthetic-hold-package", learning.StageFlag, addendumTestSentAt+500),
		"base-missing":        addendumEscalation("submissions/does-not-exist", learning.StageFlag, addendumTestSentAt+500),
		"pre-artifact-stage":  addendumEscalation("submissions/"+addendumTestSentDir, learning.StagePrimitive, addendumTestSentAt+500),
		"progress-not-later":  addendumEscalation("submissions/"+addendumTestSentDir, learning.StageFlag, addendumTestSentAt),
		"stage-boundary-only": addendumEscalation("submissions/"+addendumTestSentDir, learning.StageBoundary, addendumTestSentAt+500),
	}
	for name, esc := range cases {
		flWriteEscalations(t, dir, []learning.Escalation{esc})
		if rows := addendumRows(yieldNextFromPackages(yieldNextOptions{PackageRoot: root})); len(rows) != 0 {
			t.Fatalf("%s: want no addendum rows, got %+v", name, rows)
		}
	}
}

// One row per (package, escalation), not one per package.
func TestSentAddendumOneRowPerPackageEscalationPair(t *testing.T) {
	dir, root := addendumFixture(t)
	a := addendumEscalation("submissions/"+addendumTestSentDir, learning.StageFlag, addendumTestSentAt+500)
	b := addendumEscalation("submissions/"+addendumTestSentDir, learning.StageArtifact, addendumTestSentAt+600)
	b.LeadKey = "leak|lead:synthetic-second-lead"
	flWriteEscalations(t, dir, []learning.Escalation{a, b})
	rows := addendumRows(yieldNextFromPackages(yieldNextOptions{PackageRoot: root}))
	if len(rows) != 2 || rows[0].LeaseKey == rows[1].LeaseKey {
		t.Fatalf("want two distinct rows, got %+v", rows)
	}
}

// (d) the link validation refuses a non-sent package, and the CLI exits non-zero without touching the ledger.
func TestValidateSentBasePackageRefusesNonSent(t *testing.T) {
	_, root := addendumFixture(t)
	addendumWriteStatus(t, root, "1700000009-synthetic-hold-package", map[string]any{"status": "hold"})
	if key, err := validateSentBasePackage(root, "submissions/"+addendumTestSentDir); err != nil || key != "submissions/"+addendumTestSentDir {
		t.Fatalf("sent package must validate: %q %v", key, err)
	}
	for _, bad := range []string{"submissions/1700000009-synthetic-hold-package", "submissions/nope", ""} {
		if _, err := validateSentBasePackage(root, bad); err == nil {
			t.Fatalf("%q must be refused", bad)
		}
	}
}

func TestEscalateLinkBasePackageCLIRefusesNonSentAndDryRunWritesNothing(t *testing.T) {
	if os.Getenv("ADDENDUM_LINK_HELPER") == "1" {
		learning.SetDataRoot(os.Getenv("ADDENDUM_DATA_ROOT"))
		cmdEscalateLinkBasePackage(strings.Fields(os.Getenv("ADDENDUM_LINK_ARGS")))
		return
	}
	dir, root := addendumFixture(t)
	addendumWriteStatus(t, root, "1700000009-synthetic-hold-package", map[string]any{"status": "hold"})
	flWriteEscalations(t, dir, []learning.Escalation{addendumEscalation("", learning.StageFlag, addendumTestSentAt+500)})
	run := func(args string) (string, error) {
		cmd := exec.Command(os.Args[0], "-test.run=^TestEscalateLinkBasePackageCLIRefusesNonSentAndDryRunWritesNothing$")
		cmd.Env = append(os.Environ(), "ADDENDUM_LINK_HELPER=1", "ADDENDUM_LINK_ARGS="+args,
			"ADDENDUM_DATA_ROOT="+filepath.Join(dir, "learning"))
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	linked := func() string {
		for _, e := range learning.ListEscalations("") {
			if e.LeadKey == addendumTestEscKey {
				return e.BasePackage
			}
		}
		return "<missing>"
	}
	if out, err := run(fmt.Sprintf("-lead %s -package submissions/1700000009-synthetic-hold-package -package-root %s", addendumTestEscKey, root)); err == nil {
		t.Fatalf("non-sent package must be refused with a non-zero exit; out=%s", out)
	}
	if got := linked(); got != "" {
		t.Fatalf("refused link must not write, base_package=%q", got)
	}
	out, err := run(fmt.Sprintf("-lead %s -package submissions/%s -package-root %s -dry-run", addendumTestEscKey, addendumTestSentDir, root))
	if err != nil || !strings.Contains(out, "addendum rows emitted by the producer after this link: 1") {
		t.Fatalf("dry-run must report one row: err=%v out=%s", err, out)
	}
	if got := linked(); got != "" {
		t.Fatalf("dry-run must not write, base_package=%q", got)
	}
	if out, err := run(fmt.Sprintf("-lead %s -package submissions/%s -package-root %s", addendumTestEscKey, addendumTestSentDir, root)); err != nil {
		t.Fatalf("link of a sent package must succeed: %v %s", err, out)
	}
	if got := linked(); got != "submissions/"+addendumTestSentDir {
		t.Fatalf("link not persisted: %q", got)
	}
}

// package-lint: addendum-ready must name an existing sent base package that is a different dir.
func TestPackageAddendumBaseIssues(t *testing.T) {
	_, root := addendumFixture(t)
	base := "submissions/" + addendumTestSentDir
	noBase := addendumWriteStatus(t, root, "1700000004-synthetic-no-base", map[string]any{"status": "addendum-ready"})
	badBase := addendumWriteStatus(t, root, "1700000005-synthetic-bad-base", map[string]any{"status": "addendum-ready", "base_package": "submissions/missing"})
	goodDir := addendumWriteStatus(t, root, "1700000006-synthetic-good", map[string]any{"status": "addendum-ready", "base_package": base})
	selfDir := addendumWriteStatus(t, root, "1700000007-synthetic-self", map[string]any{"status": "addendum-ready", "base_package": "submissions/1700000007-synthetic-self"})
	for name, dir := range map[string]string{"no-base": noBase, "bad-base": badBase, "self": selfDir} {
		if issues, ok := packageAddendumBaseIssues(dir, "addendum-ready"); ok || len(issues) == 0 {
			t.Fatalf("%s must be refused: ok=%v issues=%v", name, ok, issues)
		}
	}
	if issues, ok := packageAddendumBaseIssues(goodDir, "addendum-ready"); !ok || len(issues) != 0 {
		t.Fatalf("valid addendum refused: ok=%v issues=%v", ok, issues)
	}
	if issues, ok := packageAddendumBaseIssues(goodDir, "submit-ready"); ok || len(issues) != 0 {
		t.Fatalf("other statuses are not subject to the addendum contract: ok=%v issues=%v", ok, issues)
	}
}

// package-status round trip: base_package is normalized, persisted, and survives a later status write.
func TestPackageStatusBasePackageRoundTrip(t *testing.T) {
	_, root := addendumFixture(t)
	dir := filepath.Join(root, "1700000008-synthetic-addendum")
	writePackageStatusRecord(dir, packageStatusRecord{Status: "hold", BasePackage: "/abs/elsewhere/submissions/" + addendumTestSentDir})
	if got := readPackageStatusFile(dir).BasePackage; got != "submissions/"+addendumTestSentDir {
		t.Fatalf("base_package not normalized/persisted: %q", got)
	}
	writePackageStatusRecord(dir, packageStatusRecord{Status: "draft"})
	if got := readPackageStatusFile(dir).BasePackage; got != "submissions/"+addendumTestSentDir {
		t.Fatalf("base_package erased by a later write: %q", got)
	}
}

// The queue dedupe must not collapse two addendum rows for one sent package onto its package dir.
func TestSentAddendumRowsSurviveQueueDedupe(t *testing.T) {
	dir, root := addendumFixture(t)
	a := addendumEscalation("submissions/"+addendumTestSentDir, learning.StageFlag, addendumTestSentAt+500)
	b := addendumEscalation("submissions/"+addendumTestSentDir, learning.StageArtifact, addendumTestSentAt+600)
	b.LeadKey = "leak|lead:synthetic-second-lead"
	flWriteEscalations(t, dir, []learning.Escalation{a, b})
	rows := addendumRows(dedupeYieldNextItems(yieldNextFromPackages(yieldNextOptions{PackageRoot: root})))
	if len(rows) != 2 {
		t.Fatalf("queue dedupe collapsed addendum rows: %+v", rows)
	}
}

// The addendum row must stay hunter-runnable. The hunter skips any queue row whose status is a terminal
// package status (sent/suppressed/duplicate-*), so a row that copied the BASE package's `sent` status was
// emitted but could never be leased: the lane was dead on arrival (live 2026-12-14).
func TestSentAddendumRowStatusIsNotTerminal(t *testing.T) {
	dir, root := addendumFixture(t)
	flWriteEscalations(t, dir, []learning.Escalation{addendumEscalation("submissions/"+addendumTestSentDir, learning.StageFlag, addendumTestSentAt+500)})
	rows := addendumRows(yieldNextFromPackages(yieldNextOptions{PackageRoot: root}))
	if len(rows) != 1 {
		t.Fatalf("want exactly one addendum row, got %d", len(rows))
	}
	switch canonicalYieldNextPackageStatus(rows[0].Status) {
	case "sent", "suppressed", "duplicate-sent", "duplicate-suppressed", "follow-up-evidence", "addendum-ready":
		t.Fatalf("addendum row status %q is terminal/quiet for the hunter; the row would never be leased", rows[0].Status)
	}
	if rows[0].Status != addendumRequiredStatus {
		t.Fatalf("addendum row status = %q, want %q", rows[0].Status, addendumRequiredStatus)
	}
}
