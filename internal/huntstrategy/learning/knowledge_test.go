package learning

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

// The cure for the 179x stuck-record: the same idea, re-asserted, must NOT create a
// second entry — it bumps Seen. This test is the structural guarantee.
func TestRecordLearningDedup(t *testing.T) {
	SetDataRoot(t.TempDir())
	if rec, err := RecordLearning("fuzz:exr", "32-bit dim-product mul; grep sibling codecs", false, 0); err != nil || !rec {
		t.Fatalf("first assertion should be new: rec=%v err=%v", rec, err)
	}
	// same claim, different casing/whitespace/punctuation => still the same note
	if rec, _ := RecordLearning("fuzz:exr", "  32-Bit Dim-product MUL; grep sibling codecs.  ", false, 0); rec {
		t.Fatal("re-assertion must NOT be new (dedup failed — stuck-record pathology)")
	}
	notes := allNotesForTest()
	if len(notes) != 1 {
		t.Fatalf("stored %d notes want 1 (dedup)", len(notes))
	}
	if notes[0].Seen != 2 {
		t.Fatalf("Seen=%d want 2", notes[0].Seen)
	}
}

func TestOutcomeGating(t *testing.T) {
	SetDataRoot(t.TempDir())
	RecordLearning("s", "hypothesis only", false, 0)
	RecordLearning("s", "backed by a crash", true, RewardNovelCrash)
	v := ValidatedLearnings("s")
	if len(v) != 1 || v[0].Claim != "backed by a crash" {
		t.Fatalf("validated filter wrong: %+v", v)
	}
	// re-asserting the hypothesis WITH an outcome promotes it to validated
	RecordLearning("s", "hypothesis only", true, RewardCrash)
	if len(ValidatedLearnings("s")) != 2 {
		t.Fatalf("outcome should promote a prior hypothesis to validated")
	}
}

func TestKnowledgeSummaryValidatedFirst(t *testing.T) {
	SetDataRoot(t.TempDir())
	RecordLearning("s", "weak hypothesis", false, 0)
	RecordLearning("s", "strong validated", true, RewardNovelCrash)
	out := KnowledgeSummary()
	if out == "" {
		t.Fatal("summary empty")
	}
	// validated note must appear before the hypothesis
	iv := indexOf(out, "strong validated")
	ih := indexOf(out, "weak hypothesis")
	if iv < 0 || ih < 0 || iv > ih {
		t.Fatalf("validated should rank first: iv=%d ih=%d", iv, ih)
	}
}

// A fresh unvalidated zero-reward note scores the global minimum, so in a full
// store it is evicted in the same call. RecordLearning must report that truth
// (ErrNoteEvicted + recorded=false) rather than the old silent "recorded (new)"
// for a note that vanished — the defect that stranded an AppleCLCD2 needs-reach note.
func TestRecordLearningEvictedNoteReportsNotRecorded(t *testing.T) {
	SetDataRoot(t.TempDir())
	for i := 0; i < knowledgeCap; i++ {
		rec, err := RecordLearning("s", fmt.Sprintf("validated seed note %d", i), true, RewardNovelCrash)
		if err != nil || !rec {
			t.Fatalf("seed note %d should be new: rec=%v err=%v", i, rec, err)
		}
	}
	rec, err := RecordLearning("s", "weak unvalidated hand-authored note", false, 0)
	if rec {
		t.Fatal("an immediately-evicted note must not report recorded-new")
	}
	if !errors.Is(err, ErrNoteEvicted) {
		t.Fatalf("want ErrNoteEvicted, got %v", err)
	}
}

// A real write failure must surface as an error and recorded=false, not the old
// swallowed-error "recorded (new)" (return-code != proof in the memory spine).
func TestRecordLearningWriteErrorReportsNotRecorded(t *testing.T) {
	f := filepath.Join(t.TempDir(), "iamafile")
	if err := os.WriteFile(f, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	SetDataRoot(filepath.Join(f, "store")) // parent is a file => the store dir cannot be created
	rec, err := RecordLearning("s", "note that cannot be persisted", false, 0)
	if rec {
		t.Fatal("a failed write must not report recorded-new")
	}
	if err == nil || errors.Is(err, ErrNoteEvicted) {
		t.Fatalf("want a write error (not eviction), got %v", err)
	}
}

// helpers
func allNotesForTest() []KnowledgeNote {
	knowMu.Lock()
	defer knowMu.Unlock()
	m := loadKnowledge()
	out := make([]KnowledgeNote, 0, len(m))
	for _, n := range m {
		out = append(out, *n)
	}
	return out
}

func indexOf(haystack, needle string) int {
	for i := 0; i+len(needle) <= len(haystack); i++ {
		if haystack[i:i+len(needle)] == needle {
			return i
		}
	}
	return -1
}
