package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hazcod/appleworm/internal/huntstrategy/learning"
)

func addendumClosureRows(t *testing.T, dir, root string, esc learning.Escalation) []yieldNextItem {
	t.Helper()
	flWriteEscalations(t, dir, []learning.Escalation{esc})
	return addendumRows(yieldNextFromPackages(yieldNextOptions{PackageRoot: root}))
}

// A re-proof after the sent time with no closure emits the row, and the row names the typed closure
// command for the no-tier-change outcome next to the build-a-new-package instruction.
func TestSentAddendumClosureProgressWithoutClosureEmitsRow(t *testing.T) {
	dir, root := addendumFixture(t)
	esc := addendumEscalation("submissions/"+addendumTestSentDir, learning.StageFlag, addendumTestSentAt+500)
	rows := addendumClosureRows(t, dir, root, esc)
	if len(rows) != 1 {
		t.Fatalf("want one row, got %d", len(rows))
	}
	want := "./bin/appleworm-mem escalate-addendum-close -lead " + shellQuote(addendumTestEscKey)
	if !strings.Contains(rows[0].NextCommand, want) {
		t.Fatalf("NextCommand lacks the typed closure action %q: %s", want, rows[0].NextCommand)
	}
	if !strings.Contains(rows[0].NextCommand, "-status addendum-ready") {
		t.Fatalf("NextCommand must keep the tier-change package instruction: %s", rows[0].NextCommand)
	}
}

// Closure at or after the last progress silences the row; later progress re-emits it.
func TestSentAddendumClosureSuppressesUntilNewProgress(t *testing.T) {
	dir, root := addendumFixture(t)
	base := "submissions/" + addendumTestSentDir
	progress := addendumTestSentAt + 500
	esc := addendumEscalation(base, learning.StageFlag, progress)
	esc.AddendumClosedUnix = progress + 10
	if rows := addendumClosureRows(t, dir, root, esc); len(rows) != 0 {
		t.Fatalf("closure after progress must suppress the row, got %+v", rows)
	}
	esc.AddendumClosedUnix = progress
	if rows := addendumClosureRows(t, dir, root, esc); len(rows) != 0 {
		t.Fatalf("closure equal to progress must suppress the row, got %+v", rows)
	}
	esc.LastProgressUnix = progress + 11
	if rows := addendumClosureRows(t, dir, root, esc); len(rows) != 1 {
		t.Fatalf("progress after the closure must re-emit the row, got %+v", rows)
	}
}

func TestEscalateAddendumCloseCLISetsFieldAndRejectsUnknownLead(t *testing.T) {
	if os.Getenv("ADDENDUM_CLOSE_HELPER") == "1" {
		learning.SetDataRoot(os.Getenv("ADDENDUM_DATA_ROOT"))
		cmdEscalateAddendumClose(strings.Fields(os.Getenv("ADDENDUM_CLOSE_ARGS")))
		return
	}
	dir, _ := addendumFixture(t)
	flWriteEscalations(t, dir, []learning.Escalation{addendumEscalation("submissions/"+addendumTestSentDir, learning.StageFlag, addendumTestSentAt+500)})
	run := func(args string) (string, int) {
		cmd := exec.Command(os.Args[0], "-test.run=^TestEscalateAddendumCloseCLISetsFieldAndRejectsUnknownLead$")
		cmd.Env = append(os.Environ(), "ADDENDUM_CLOSE_HELPER=1", "ADDENDUM_CLOSE_ARGS="+args,
			"ADDENDUM_DATA_ROOT="+filepath.Join(dir, "learning"))
		out, err := cmd.CombinedOutput()
		code := 0
		if ee, ok := err.(*exec.ExitError); ok {
			code = ee.ExitCode()
		} else if err != nil {
			t.Fatal(err)
		}
		return string(out), code
	}
	closed := func() int64 {
		for _, e := range learning.ListEscalations("") {
			if e.LeadKey == addendumTestEscKey {
				return e.AddendumClosedUnix
			}
		}
		return -1
	}
	if out, code := run("-lead nope"); code != 2 {
		t.Fatalf("unknown lead must exit 2, got %d: %s", code, out)
	}
	if out, code := run(""); code != 2 {
		t.Fatalf("missing lead must exit 2, got %d: %s", code, out)
	}
	if got := closed(); got != 0 {
		t.Fatalf("refused runs must not write, got %d", got)
	}
	out, code := run("-lead " + addendumTestEscKey)
	if code != 0 {
		t.Fatalf("close must succeed: %d %s", code, out)
	}
	got := closed()
	if got <= 0 {
		t.Fatalf("closure not persisted: %d", got)
	}
	if !strings.Contains(out, addendumTestEscKey) || !strings.Contains(out, fmt.Sprint(got)) {
		t.Fatalf("output must print the lead and unix time: %s", out)
	}
}
