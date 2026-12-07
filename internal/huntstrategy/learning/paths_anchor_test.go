package learning

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The defect this file pins: dataRoot was resolved against the process working
// directory, so `appleworm-mem feedback action` run from any subdirectory wrote to
// <cwd>/data/learning and reported success, while the paired
// `feedback observation` run from the checkout root read the real ledger and
// failed with `-id ... has no matching action`. Reproduced on the live tree
// before the fix; stranded rows were found under submissions/*/data/learning and
// work/leads/*/{tmp,evidence}/data/learning.

func writeAPPLEWORMCheckout(t *testing.T, dir, modulePath string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(dir, defaultDataRoot), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module "+modulePath+"\n\ngo 1.26.2\n"), 0o644); err != nil {
		t.Fatal(err)
	}
}

// GREEN: a nested working directory resolves back to the checkout that owns the
// store, so an action written from submissions/<pkg>/ and its observation
// written from the repo root address the same feedback.jsonl.
func TestFindCheckoutRootAnchorsNestedWorkingDirectory(t *testing.T) {
	module := mainModulePath()
	if module == "" {
		t.Skip("no build info in this test binary")
	}
	rootDir := t.TempDir()
	writeAPPLEWORMCheckout(t, rootDir, module)
	nested := filepath.Join(rootDir, "submissions", "1787841058-example", "apple")
	if err := os.MkdirAll(nested, 0o755); err != nil {
		t.Fatal(err)
	}

	got := findCheckoutRoot(nested)
	want, err := filepath.EvalSymlinks(rootDir)
	if err != nil {
		want = rootDir
	}
	gotEval, err := filepath.EvalSymlinks(got)
	if err != nil {
		gotEval = got
	}
	if gotEval != want {
		t.Fatalf("findCheckoutRoot(%q)=%q, want %q", nested, got, want)
	}
}

// Opposite edge 1 (must still NOT resolve): a directory tree that is a Go module
// but not THIS module must never capture the learning store, or a sibling
// checkout would silently steal another checkout's ledger.
func TestFindCheckoutRootRejectsForeignModule(t *testing.T) {
	if mainModulePath() == "" {
		t.Skip("no build info in this test binary")
	}
	rootDir := t.TempDir()
	writeAPPLEWORMCheckout(t, rootDir, "example.com/not/the/appleworm/module")
	nested := filepath.Join(rootDir, "work", "leads", "x")
	if err := os.MkdirAll(nested, 0o755); err != nil {
		t.Fatal(err)
	}

	if got := findCheckoutRoot(nested); got != "" {
		t.Fatalf("findCheckoutRoot on foreign module = %q, want \"\" (no capture)", got)
	}
}

// Opposite edge 2 (must still NOT resolve): the right module but no data/learning
// store yet. Anchoring to it would invent a store in a checkout that has none
// instead of leaving the caller on the documented relative fallback.
func TestFindCheckoutRootRejectsModuleWithoutStore(t *testing.T) {
	module := mainModulePath()
	if module == "" {
		t.Skip("no build info in this test binary")
	}
	rootDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(rootDir, "go.mod"), []byte("module "+module+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	nested := filepath.Join(rootDir, "internal", "variantdiff")
	if err := os.MkdirAll(nested, 0o755); err != nil {
		t.Fatal(err)
	}

	if got := findCheckoutRoot(nested); got != "" {
		t.Fatalf("findCheckoutRoot without data/learning = %q, want \"\" (no capture)", got)
	}
}

// Opposite edge 3 (must still hold): under `go test` the sentinel stays
// CWD-relative. Package tests chdir into t.TempDir() and several restore
// SetDataRoot(defaultDataRoot); if anchoring applied under test, those tests
// would write into the LIVE data/learning ledger.
func TestAnchoredDataRootStaysRelativeUnderTest(t *testing.T) {
	t.Chdir(t.TempDir())
	if got := anchoredDataRoot(); got != defaultDataRoot {
		t.Fatalf("anchoredDataRoot() under test = %q, want sentinel %q", got, defaultDataRoot)
	}
}

// Opposite edge 4 (must still hold): an explicit root — SetDataRoot, which is how
// APPLEWORM_LEARNING_DIR is applied in cmd/appleworm-mem/main.go — always outranks anchoring.
func TestExplicitDataRootOutranksAnchoring(t *testing.T) {
	explicit := filepath.Join(t.TempDir(), "learning")
	SetDataRoot(explicit)
	t.Cleanup(func() { SetDataRoot(defaultDataRoot) })

	if got := root(); got != explicit {
		t.Fatalf("root()=%q, want explicit %q", got, explicit)
	}
	if got := dataPath("feedback.jsonl"); got != filepath.Join(explicit, "feedback.jsonl") {
		t.Fatalf("dataPath()=%q, want under explicit root", got)
	}
}

// FeedbackRecords used a bufio.Scanner with a 1MB cap and no error return, so one
// oversized row stopped the read and hid every LATER row. The caller-visible
// symptom is identical to the CWD-fork defect above (`-id ... has no matching
// action`) and it silently under-counts doctor's pairing/stale-action/effect
// statistics. -input and -memory-write are free text, so the cap is reachable.
func TestFeedbackRecordsReadsPastOversizedRow(t *testing.T) {
	dir := t.TempDir()
	SetDataRoot(dir)
	t.Cleanup(func() { SetDataRoot(defaultDataRoot) })

	huge := `{"kind":"action","id":"huge","lead":"oversize","input":"` +
		strings.Repeat("A", 2*1024*1024) + `"}`
	body := `{"kind":"action","id":"before","lead":"a"}` + "\n" +
		huge + "\n" +
		`{"kind":"action","id":"after","lead":"b"}` + "\n"
	if err := os.WriteFile(feedbackFile(), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}

	ids := map[string]bool{}
	for _, r := range FeedbackRecords(0) {
		ids[r.ID] = true
	}
	// The row AFTER the oversized one is the whole point: it is the one a fresh
	// `feedback action` appends and a following `feedback observation` must find.
	for _, want := range []string{"before", "huge", "after"} {
		if !ids[want] {
			t.Fatalf("FeedbackRecords lost row %q; got %v", want, ids)
		}
	}
	if _, ok := feedbackActionByID("after"); !ok {
		t.Fatal("feedbackActionByID could not pair the row after an oversized line")
	}
}

// Opposite edge: a malformed (non-JSON) line must STILL be skipped rather than
// aborting the read or being surfaced as a record. Widening the reader must not
// turn the ledger into a permissive parser.
func TestFeedbackRecordsStillSkipsMalformedRows(t *testing.T) {
	dir := t.TempDir()
	SetDataRoot(dir)
	t.Cleanup(func() { SetDataRoot(defaultDataRoot) })

	body := `{"kind":"action","id":"good1","lead":"a"}` + "\n" +
		"this is not json\n" +
		"\n" +
		`{"kind":"action","id":"good2","lead":"b"}` + "\n"
	if err := os.WriteFile(feedbackFile(), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}

	rows := FeedbackRecords(0)
	if len(rows) != 2 {
		t.Fatalf("FeedbackRecords()=%d rows, want 2 (malformed and blank lines skipped)", len(rows))
	}
	if rows[0].ID != "good1" || rows[1].ID != "good2" {
		t.Fatalf("rows=%q,%q, want good1,good2", rows[0].ID, rows[1].ID)
	}
}

// Opposite edge: a final line with no trailing newline must still be read. The
// ledger is append-only and a writer can be mid-flush.
func TestFeedbackRecordsReadsUnterminatedFinalRow(t *testing.T) {
	dir := t.TempDir()
	SetDataRoot(dir)
	t.Cleanup(func() { SetDataRoot(defaultDataRoot) })

	body := `{"kind":"action","id":"first","lead":"a"}` + "\n" +
		`{"kind":"action","id":"last","lead":"b"}`
	if err := os.WriteFile(feedbackFile(), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}

	if _, ok := feedbackActionByID("last"); !ok {
		t.Fatal("FeedbackRecords dropped the unterminated final row")
	}
}

// A nearer module is a boundary even when an otherwise valid APPLEWORM checkout
// surrounds it. This is independent of where the test's temporary directory lives.
func TestFindCheckoutRootDoesNotCrossNestedModuleBoundary(t *testing.T) {
	module := mainModulePath()
	if module == "" {
		t.Skip("no build info in this test binary")
	}
	for _, childModule := range []string{"example.com/foreign/module", module} {
		t.Run(childModule, func(t *testing.T) {
			parent := t.TempDir()
			writeAPPLEWORMCheckout(t, parent, module)
			child := filepath.Join(parent, "nested-module")
			nested := filepath.Join(child, "work", "leads", "fixture")
			if err := os.MkdirAll(nested, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(child, "go.mod"), []byte("module "+childModule+"\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			if got := findCheckoutRoot(nested); got != "" {
				t.Fatalf("crossed nested module %q into outer learning store %q", childModule, got)
			}
		})
	}
}
