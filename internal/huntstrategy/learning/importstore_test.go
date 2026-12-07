package learning

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestImportFromMergesAndIsIdempotent(t *testing.T) {
	local := t.TempDir()
	SetDataRoot(local)
	from := t.TempDir()

	m := map[string]*KnowledgeNote{
		noteKey("video-codec", "structure-preserving mp4 mutation reaches VTDecoder; blind does not"): {
			Surface: "video-codec", Claim: "structure-preserving mp4 mutation reaches VTDecoder; blind does not", Validated: true, Reward: 1.0,
		},
	}
	b, _ := json.Marshal(m)
	if err := os.WriteFile(filepath.Join(from, "knowledge.json"), b, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(from, "corpus", "mp4"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(from, "corpus", "mp4", "deadbeef.seed"), []byte("crashing-mp4-bytes"), 0o644); err != nil {
		t.Fatal(err)
	}
	writeStandingProtectionLedgerForTest(t, filepath.Join(from, "suppress.json"), "suppress", "mdquery-tcc")

	st, err := ImportFrom(from)
	if err != nil {
		t.Fatalf("ImportFrom: %v", err)
	}
	if st.NewHeuristics != 1 || st.NewCrashers != 1 || st.SuppressAdded != 1 {
		t.Fatalf("first import = %+v, want 1/1/1", st)
	}
	// the merged knowledge.json must now hold the imported claim
	if data, _ := os.ReadFile(filepath.Join(local, "knowledge.json")); !strings.Contains(string(data), "VTDecoder") {
		t.Fatalf("imported heuristic not persisted to local knowledge.json")
	}
	// idempotent: re-import adds nothing
	st2, _ := ImportFrom(from)
	if st2.NewHeuristics != 0 || st2.NewCrashers != 0 || st2.SuppressAdded != 0 {
		t.Fatalf("re-import not idempotent: %+v", st2)
	}
}
