package learning

import (
	"os"
	"strings"
	"testing"
)

func TestRecordFalsePositiveDedupsBySig(t *testing.T) {
	SetDataRoot(t.TempDir())
	r := AttemptResult{Surface: "fuzz:exr", Strategy: "dimprod", Lead: "exr-dimprod"}
	if err := RecordFalsePositive(r, "kernel pointer in log", "fixed __TEXT address printed by design", 30); err != nil {
		t.Fatalf("RecordFalsePositive first: %v", err)
	}
	if err := RecordFalsePositive(r, "kernel pointer in log", "fixed __TEXT address printed by design", 30); err != nil {
		t.Fatalf("RecordFalsePositive second: %v", err)
	}
	fps := FalsePositives()
	if len(fps) != 1 {
		t.Fatalf("want 1 false positive, got %d", len(fps))
	}
	if fps[0].CostMinutes != 30 {
		t.Fatalf("want cost_minutes=30, got %d", fps[0].CostMinutes)
	}
}

func TestFalsePositiveBanked(t *testing.T) {
	SetDataRoot(t.TempDir())
	r := AttemptResult{Surface: "fuzz:exr", Strategy: "dimprod", Lead: "exr-dimprod"}
	if err := RecordFalsePositive(r, "kernel pointer in log", "fixed __TEXT address printed by design", 30); err != nil {
		t.Fatalf("RecordFalsePositive: %v", err)
	}
	if !FalsePositiveBanked("exr-dimprod", "fuzz:exr", "kernel pointer in log") {
		t.Fatal("expected exact sig to be banked")
	}
	if FalsePositiveBanked("exr-dimprod", "fuzz:exr", "different artifact") {
		t.Fatal("expected different artifact not to be banked")
	}
}

func TestFalsePositiveBankedForArtifact(t *testing.T) {
	SetDataRoot(t.TempDir())
	r := AttemptResult{Surface: "fuzz:exr", Strategy: "dimprod"}
	if err := RecordFalsePositive(r, "kernel pointer in log", "fixed __TEXT address printed by design", 30); err != nil {
		t.Fatalf("RecordFalsePositive: %v", err)
	}
	if !FalsePositiveBankedForArtifact("kernel pointer") {
		t.Fatal("expected substring in artifact to match")
	}
	if !FalsePositiveBankedForArtifact("fixed __TEXT") {
		t.Fatal("expected substring in disproof to match")
	}
	if FalsePositiveBankedForArtifact("arbitrary write") {
		t.Fatal("expected unrelated substring not to match")
	}
}

func TestFalsePositiveKilledArmReusesCachedLedger(t *testing.T) {
	SetDataRoot(t.TempDir())
	r := AttemptResult{Surface: "WebKit", Strategy: "variant-diff", Lead: "ipsw-cross-version-diff:macos:cached", Build: "26A428"}
	if err := RecordFalsePositive(r, "cached static diff", "compiler codegen phantom", 15); err != nil {
		t.Fatalf("RecordFalsePositive: %v", err)
	}
	if !FalsePositiveKilledArm(r) {
		t.Fatal("warmup lookup must match the killed-fp arm")
	}
	path := FalsePositivesFile()
	if err := os.Chmod(path, 0o000); err != nil {
		t.Fatalf("chmod false positives ledger unreadable: %v", err)
	}
	t.Cleanup(func() { _ = os.Chmod(path, 0o600) })
	if !FalsePositiveKilledArm(r) {
		t.Fatal("second lookup should reuse the cached false-positive ledger instead of reopening it")
	}
}

func TestFalsePositiveKilledArmHotTargetUsesRecordedLeafStrategy(t *testing.T) {
	SetDataRoot(t.TempDir())
	leaf := AttemptResult{Lead: "reachable-parser:volume-header", Surface: "disk image mount", Strategy: "volume-header-count", Build: "26A428"}
	if err := RecordFalsePositiveClassified(leaf, "guarded count", "bounds check precedes use", "input-validated-before-use", 10); err != nil {
		t.Fatal(err)
	}
	query := AttemptResult{Lead: leaf.Lead, Strategy: "reachable-parser-hot-target", Build: leaf.Build}
	if !FalsePositiveKilledArm(query) {
		t.Fatal("synthetic hot-target arm must recognize a disproof recorded under its leaf strategy")
	}
	for _, other := range []AttemptResult{
		{Lead: "reachable-parser:other-volume", Strategy: query.Strategy, Build: query.Build},
		{Lead: query.Lead, Strategy: query.Strategy, Build: "26A429"},
		{Lead: query.Lead, Strategy: "different-leaf-method", Build: query.Build},
	} {
		if FalsePositiveKilledArm(other) {
			t.Fatalf("unrelated arm must remain eligible: %+v", other)
		}
	}
}

func TestFalsePositiveCacheInvalidatesAfterAppend(t *testing.T) {
	SetDataRoot(t.TempDir())
	first := AttemptResult{Surface: "WebKit", Strategy: "variant-diff", Lead: "ipsw-cross-version-diff:macos:first", Build: "26A428"}
	second := AttemptResult{Surface: "WebKit", Strategy: "variant-diff", Lead: "ipsw-cross-version-diff:macos:second", Build: "26A428"}
	if err := RecordFalsePositive(first, "first static diff", "compiler codegen phantom", 15); err != nil {
		t.Fatalf("RecordFalsePositive(first): %v", err)
	}
	if !FalsePositiveKilledArm(first) {
		t.Fatal("first lookup must warm the cache")
	}
	if FalsePositiveKilledArm(second) {
		t.Fatal("second arm must not match before it is appended")
	}
	if err := RecordFalsePositive(second, "second static diff", "compiler codegen phantom", 15); err != nil {
		t.Fatalf("RecordFalsePositive(second): %v", err)
	}
	if !FalsePositiveKilledArm(second) {
		t.Fatal("append must invalidate the false-positive cache")
	}
}

func TestFalsePositiveSigStability(t *testing.T) {
	s1 := falsePositiveSig("lead-A", "fuzz:exr", "kernel pointer in log")
	s2 := falsePositiveSig("lead-A", "fuzz:exr", "kernel pointer in log")
	if s1 != s2 {
		t.Fatalf("sig not stable: %q vs %q", s1, s2)
	}
	s3 := falsePositiveSig("lead-B", "fuzz:exr", "kernel pointer in log")
	if s1 == s3 {
		t.Fatal("expected different leads to produce different sigs")
	}
}

func TestFalsePositiveDefaultArtifact(t *testing.T) {
	SetDataRoot(t.TempDir())
	r := AttemptResult{Surface: "fuzz:exr", Strategy: "dimprod"}
	if err := RecordFalsePositive(r, "  ", "no real primitive", 10); err != nil {
		t.Fatalf("RecordFalsePositive: %v", err)
	}
	fps := FalsePositives()
	if len(fps) != 1 {
		t.Fatalf("want 1 false positive, got %d", len(fps))
	}
	if fps[0].Artifact != "unspecified" {
		t.Fatalf("expected default artifact, got %q", fps[0].Artifact)
	}
}

func TestFalsePositiveProvenanceFromBuild(t *testing.T) {
	SetDataRoot(t.TempDir())
	r := AttemptResult{Surface: "fuzz:exr", Strategy: "dimprod", Build: "25G72"}
	if err := RecordFalsePositive(r, "log leak", "by-design", 5); err != nil {
		t.Fatalf("RecordFalsePositive: %v", err)
	}
	fps := FalsePositives()
	if len(fps) != 1 || !strings.Contains(fps[0].Provenance, "25G72") {
		t.Fatalf("expected provenance to include build, got %q", fps[0].Provenance)
	}
}

func TestRecordFalsePositiveStoresDisproofClass(t *testing.T) {
	SetDataRoot(t.TempDir())
	r := AttemptResult{Surface: "fuzz:exr", Strategy: "dimprod", Lead: "exr-dimprod"}
	if err := RecordFalsePositiveClassified(r, "registration delay", "SMTP timeout, not SQL injection", "environment-side-effect", 20); err != nil {
		t.Fatalf("RecordFalsePositiveClassified: %v", err)
	}
	fps := FalsePositives()
	if len(fps) != 1 {
		t.Fatalf("want 1 false positive, got %d", len(fps))
	}
	if fps[0].DisproofClass != "environment-side-effect" {
		t.Fatalf("disproof_class=%q", fps[0].DisproofClass)
	}
}

func TestNormalizeFalsePositiveDisproofClassAcceptsCompilerCodegenPhantom(t *testing.T) {
	if got := NormalizeFalsePositiveDisproofClass("compiler_codegen_phantom"); got != "compiler-codegen-phantom" {
		t.Fatalf("NormalizeFalsePositiveDisproofClass() = %q, want compiler-codegen-phantom", got)
	}
}

func TestNormalizeFalsePositiveDisproofClassAcceptsSymbolRemanglePhantom(t *testing.T) {
	if got := NormalizeFalsePositiveDisproofClass("symbol_remangle_phantom"); got != "symbol-remangle-phantom" {
		t.Fatalf("NormalizeFalsePositiveDisproofClass() = %q, want symbol-remangle-phantom", got)
	}
}

func TestNormalizeFalsePositiveDisproofClassAcceptsMisidentifiedDataAsCode(t *testing.T) {
	if got := NormalizeFalsePositiveDisproofClass("misidentified_data_as_code"); got != "misidentified-data-as-code" {
		t.Fatalf("NormalizeFalsePositiveDisproofClass() = %q, want misidentified-data-as-code", got)
	}
}

func TestNormalizeFalsePositiveDisproofClassRejectsUntypedClass(t *testing.T) {
	for _, class := range []string{"compiler-codegen", "codegen-phantom", "phantom", "compiler codegen phantom", "lifetime-overlap"} {
		if got := NormalizeFalsePositiveDisproofClass(class); got != "" {
			t.Fatalf("NormalizeFalsePositiveDisproofClass(%q) = %q, want empty (untyped classes must not be accepted)", class, got)
		}
	}
	for _, class := range []string{"by-design-constant", "loopback-attacker-supplied", "oracle-tautology", "unknown"} {
		if got := NormalizeFalsePositiveDisproofClass(class); got != class {
			t.Fatalf("NormalizeFalsePositiveDisproofClass(%q) = %q, want unchanged (existing taxonomy must keep working)", class, got)
		}
	}
}

func TestNormalizeFalsePositiveDisproofClassAcceptsLifetimeDisjoint(t *testing.T) {
	if got := NormalizeFalsePositiveDisproofClass("lifetime_disjoint"); got != "lifetime-disjoint" {
		t.Fatalf("NormalizeFalsePositiveDisproofClass() = %q, want lifetime-disjoint", got)
	}
}

func TestRecordFalsePositiveAcceptsInputValidatedBeforeUse(t *testing.T) {
	SetDataRoot(t.TempDir())
	r := AttemptResult{Surface: "parser:wall", Strategy: "static-audit", Lead: "parser-input-validated"}
	if err := RecordFalsePositiveClassified(r, "count-field candidate", "current bytes validate the count before use", "input-validated-before-use", 15); err != nil {
		t.Fatalf("RecordFalsePositiveClassified: %v", err)
	}
	fps := FalsePositives()
	if len(fps) != 1 {
		t.Fatalf("want 1 false positive, got %d", len(fps))
	}
	if fps[0].DisproofClass != "input-validated-before-use" {
		t.Fatalf("disproof_class=%q", fps[0].DisproofClass)
	}
}

func TestRecordFalsePositiveAcceptsMisidentifiedDataAsCode(t *testing.T) {
	SetDataRoot(t.TempDir())
	r := AttemptResult{Surface: "variant-diff", Strategy: "static-audit", Lead: "removed-function-data"}
	if err := RecordFalsePositiveClassified(r, "removed function-start UDF table", "function-start census pointed at jump-table data, not executable code", "misidentified-data-as-code", 8); err != nil {
		t.Fatalf("RecordFalsePositiveClassified: %v", err)
	}
	fps := FalsePositives()
	if len(fps) != 1 {
		t.Fatalf("want 1 false positive, got %d", len(fps))
	}
	if fps[0].DisproofClass != "misidentified-data-as-code" {
		t.Fatalf("disproof_class=%q", fps[0].DisproofClass)
	}
}

func TestFalsePositiveDisproofClassDefaultsUnknown(t *testing.T) {
	SetDataRoot(t.TempDir())
	r := AttemptResult{Surface: "fuzz:exr", Strategy: "dimprod", Lead: "exr-dimprod"}
	if err := RecordFalsePositive(r, "opaque claim", "operator-specific causal note", 5); err != nil {
		t.Fatalf("RecordFalsePositive: %v", err)
	}
	fps := FalsePositives()
	if len(fps) != 1 {
		t.Fatalf("want 1 false positive, got %d", len(fps))
	}
	if fps[0].DisproofClass != "unknown" {
		t.Fatalf("disproof_class=%q, want unknown", fps[0].DisproofClass)
	}
}

// TestRecordFalsePositiveRejectsUnanchoredCodegenPhantom locks the data-layer
// invariant: a compiler-codegen-phantom killed-fp with no binary:function
// location must be refused at the record layer, so a stale CLI binary or any
// programmatic caller cannot mint a row that suppresses nothing.
func TestRecordFalsePositiveRejectsUnanchoredCodegenPhantom(t *testing.T) {
	SetDataRoot(t.TempDir())

	// must-fail: codegen-phantom with no location is rejected.
	rNoLoc := AttemptResult{Surface: "com.apple.kernel", Lead: "cve-x", Build: "26A434"}
	if err := RecordFalsePositiveClassified(rNoLoc, "size-delta row", "rebase-only churn", "compiler-codegen-phantom", 3); err == nil {
		t.Fatal("expected unanchored compiler-codegen-phantom to be rejected")
	}
	if len(FalsePositives()) != 0 {
		t.Fatalf("rejected phantom must not be persisted, got %d rows", len(FalsePositives()))
	}

	// must-pass: codegen-phantom WITH a binary:function location is accepted.
	rLoc := AttemptResult{Surface: "com.apple.kernel", Lead: "cve-x", Build: "26A434", Location: "com.apple.kernel:_tb_forwarding_connection_destruct"}
	if err := RecordFalsePositiveClassified(rLoc, "size-delta row anchored", "rebase-only churn", "compiler-codegen-phantom", 3); err != nil {
		t.Fatalf("anchored compiler-codegen-phantom must be accepted: %v", err)
	}

	// must-pass (neighboring valid behavior): a non-phantom class without a
	// location is unaffected by the new guard.
	rOther := AttemptResult{Surface: "fuzz:exr", Lead: "exr", Build: "26A434"}
	if err := RecordFalsePositiveClassified(rOther, "loopback bytes", "loopback attacker supplied", "loopback-attacker-supplied", 10); err != nil {
		t.Fatalf("non-phantom killed-fp without location must still be accepted: %v", err)
	}
	if len(FalsePositives()) != 2 {
		t.Fatalf("want 2 persisted rows (anchored phantom + loopback), got %d", len(FalsePositives()))
	}
}

func TestBenignCodegenLocationSymbol(t *testing.T) {
	cases := map[string]string{
		"":                 "",
		"com.apple.kernel": "",
		":onlysymbol":      "",
		"bin:":             "",
		"bin:*":            "",
		"bin:_foo":         "_foo",
		"coretext.framework:TJustEngine::GenerateMaximaList": "TJustEngine::GenerateMaximaList",
	}
	for in, want := range cases {
		if got := BenignCodegenLocationSymbol(in); got != want {
			t.Fatalf("BenignCodegenLocationSymbol(%q)=%q want %q", in, got, want)
		}
	}
}

func TestRetractFalsePositive(t *testing.T) {
	SetDataRoot(t.TempDir())
	r := AttemptResult{Surface: "nfs", Strategy: "static-audit", Lead: "nfs41"}
	if err := RecordFalsePositive(r, "fabricated-surface", "does not exist", 5); err != nil {
		t.Fatal(err)
	}
	other := AttemptResult{Surface: "exr", Strategy: "x", Lead: "exr"}
	if err := RecordFalsePositive(other, "a", "b", 1); err != nil {
		t.Fatal(err)
	}
	sig := falsePositiveSig("nfs41", "nfs", "fabricated-surface")
	if _, err := RetractFalsePositive(sig, "o", "", ""); err == nil {
		t.Fatal("retract without reason/evidence must fail")
	}
	if n, err := RetractFalsePositive("nosuchsig", "o", "r", "e"); err != nil || n != 0 {
		t.Fatalf("unknown sig: n=%d err=%v", n, err)
	}
	if n, err := RetractFalsePositive(sig, "o", "symbols exist", "ev.txt"); err != nil || n != 1 {
		t.Fatalf("retract: n=%d err=%v", n, err)
	}
	if FalsePositiveBanked("nfs41", "nfs", "fabricated-surface") {
		t.Fatal("retracted row still banked")
	}
	if !FalsePositiveBanked("exr", "exr", "a") || len(FalsePositives()) != 1 {
		t.Fatalf("unrelated row must survive: %d", len(FalsePositives()))
	}
	// A later re-record is live again.
	if err := RecordFalsePositive(r, "fabricated-surface", "re-disproved", 5); err != nil {
		t.Fatal(err)
	}
	if !FalsePositiveBanked("nfs41", "nfs", "fabricated-surface") {
		t.Fatal("re-record after retraction must be live")
	}
}
