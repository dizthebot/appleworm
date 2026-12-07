package learning

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// corpusEvidence writes a talk transcript inside the third-party research corpus, exactly the shape
// of the 13 rows that banked reward and scaffolded Apple drafts in the 1787054040 batch
// (evidence: data/learning/external-talks/objective-for-the-we-v4.0/<talk>/transcript.txt).
func corpusEvidence(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "data", "learning", ExternalResearchCorpusDirName, "objective-for-the-we-v4.0", "Broken_Isolation")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "transcript.txt")
	body := "so if the app has com.apple.security.cs.disable-library-validation you can inject with DYLD_INSERT_LIBRARIES\n"
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func corpusAttempt(evidence string) AttemptResult {
	return AttemptResult{
		Lead:     "macos-hardened-runtime-exception-injection",
		Surface:  "macos:process-isolation:hardened-runtime-exceptions",
		Strategy: "enumerate-apps-with-exceptions",
		Outcome:  "leaked",
		Novel:    true,
		Evidence: evidence,
		Note:     "apps shipping disable-library-validation allow same-uid injection",
	}
}

// RED half: research-corpus text must never satisfy Gate 0. Before this gate leakEvidenceOK only
// checked "persisted, non-empty, path-like regular file", so a YouTube transcript banked the
// novel-artifact reward, wrote a curated findings.jsonl row, and let the packager mint an Apple draft.
func TestObserveRejectsExternalResearchCorpusEvidence(t *testing.T) {
	SetDataRoot(t.TempDir())
	ev := corpusEvidence(t)
	if HasArtifact(corpusAttempt(ev)) {
		t.Fatalf("HasArtifact accepted external-research corpus evidence %q", ev)
	}
	reward := Observe(corpusAttempt(ev))
	if got := ConfirmedFindings(); len(got) != 0 {
		t.Fatalf("corpus text banked %d confirmed finding(s): %+v", len(got), got)
	}
	if reward >= RewardLeak {
		t.Fatalf("corpus text banked artifact-tier reward %v", reward)
	}
	ign := ListIgnoredSubmissions(10)
	if len(ign) == 0 {
		t.Fatal("downgrade was silent: no ignored_submissions row")
	}
	if !strings.Contains(ign[0].Reason, "external-research corpus") {
		t.Fatalf("ignored row does not name the corpus reason: %q", ign[0].Reason)
	}
}

// GREEN opposite edge: the SAME attempt with a real captured side-effect artifact OUTSIDE the corpus
// still banks. The only variable is the evidence path, so the gate cannot be passing by suppressing
// every leak.
func TestObserveStillBanksLeakEvidenceOutsideCorpus(t *testing.T) {
	SetDataRoot(t.TempDir())
	ev := leakEvidence(t)
	if !HasArtifact(corpusAttempt(ev)) {
		t.Fatalf("HasArtifact rejected a legitimate captured leak artifact %q", ev)
	}
	Observe(corpusAttempt(ev))
	got := ConfirmedFindings()
	if len(got) != 1 || got[0].Kind != "leak" || got[0].Evidence != ev {
		t.Fatalf("legitimate leak did not bank: %+v", got)
	}
}

// A path merely NAMED after the corpus is not corpus material: the guard matches a full path segment,
// so it neither over-blocks nor depends on a hardcoded filename list.
func TestExternalResearchCorpusGateMatchesSegmentNotSubstring(t *testing.T) {
	if evidenceFromExternalResearchCorpus("/tmp/external-talks-notes/leak.log") {
		t.Fatal("segment guard over-matched a similarly named directory")
	}
	if evidenceFromExternalResearchCorpus("") {
		t.Fatal("empty evidence must not be classified as corpus material")
	}
	// Absolute path from a DIFFERENT checkout (how the 13 poisoned rows were recorded) still matches.
	if !evidenceFromExternalResearchCorpus("/Users/x/Source/research/apple/data/learning/" + ExternalResearchCorpusDirName + "/talk/slides_text.txt") {
		t.Fatal("guard missed a corpus path recorded from another checkout")
	}
}

// MUST-STILL-FAIL: a missing artifact stays rejected. Adding the corpus reason to
// artifactRejectionReason must not accidentally short-circuit the pre-existing no-evidence gate.
func TestObserveStillRejectsMissingArtifact(t *testing.T) {
	SetDataRoot(t.TempDir())
	a := corpusAttempt(filepath.Join(t.TempDir(), "does-not-exist.log"))
	if HasArtifact(a) {
		t.Fatal("missing evidence file passed Gate 0")
	}
	Observe(a)
	if got := ConfirmedFindings(); len(got) != 0 {
		t.Fatalf("missing-artifact claim banked a finding: %+v", got)
	}
}

// Retroactive half: rows banked BEFORE the gate landed stay in the append-only ledger but stop
// counting as confirmed findings, so they cannot be re-packaged or sit in the audit backlog.
func TestConfirmedFindingsDropsPreGateCorpusRows(t *testing.T) {
	root := t.TempDir()
	SetDataRoot(root)
	if err := os.MkdirAll(filepath.Dir(FindingsFile()), 0o755); err != nil {
		t.Fatal(err)
	}
	writeJSONLine(t, FindingsFile(), Finding{
		Unix: 1787054040, Lead: "macos-hardened-runtime-exception-injection",
		Surface: "macos:process-isolation:hardened-runtime-exceptions", Strategy: "enumerate-apps-with-exceptions",
		Kind: "leak", Reward: 5, Sig: "leak|lead:macos-hardened-runtime-exception-injection",
		Evidence: "/Users/x/Source/research/apple/data/learning/" + ExternalResearchCorpusDirName + "/objective-for-the-we-v4.0/Broken_Isolation/transcript.txt",
	})
	real := leakEvidence(t)
	writeJSONLine(t, FindingsFile(), Finding{
		Unix: 1787054041, Lead: "real-lead", Surface: "sideeffect:tcc", Strategy: "mdquery-gps",
		Kind: "leak", Reward: 5, Sig: "leak|lead:real-lead", Evidence: real,
	})
	got := ConfirmedFindings()
	if len(got) != 1 || got[0].Lead != "real-lead" {
		t.Fatalf("corpus-evidenced row still counted as confirmed: %+v", got)
	}
}
