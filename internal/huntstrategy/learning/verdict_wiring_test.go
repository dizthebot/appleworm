package learning

import (
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestVerdictRealizedFactor_PaidVerdictRaisesHotTargetScore is the lead-EV regression for the realized
// Apple verdict channel: a paid verdict in a class must raise the reachable-parser hot-target score of
// targets in THAT class (score = classBaseScore * VerdictRealizedFactor + ...) and leave other classes
// untouched. Promote-only: the delta is exactly classBaseScore*(factor-1) and never negative.
func TestVerdictRealizedFactor_PaidVerdictRaisesHotTargetScore(t *testing.T) {
	dir := t.TempDir()
	learnDir := filepath.Join(dir, "learning")
	if err := os.MkdirAll(learnDir, 0o755); err != nil {
		t.Fatal(err)
	}
	SetDataRoot(learnDir)
	defer SetDataRoot("data/learning")
	body := "boundary\tprocess\tparser\tformat\tclass\tmethod\ttrigger\tnote\n" +
		"QuickLook\tqlmanage\tAppleJPEG\tjpeg\tmemory-safety-codec\tstructure-preserving-fuzz\tqlmanage -t sample.jpg\tfresh\n" +
		"QuickLook\tqlmanage\tWebKit WebArchive\twebarchive\ttype-confusion\tstructure-preserving-fuzz\tqlmanage -t sample.webarchive\tfresh\n"
	if err := os.WriteFile(filepath.Join(dir, "reachable_parsers.tsv"), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	score := func() map[string]float64 {
		out := map[string]float64{}
		for _, h := range HotTargets(10) {
			out[h.Target.Parser] = h.Score
		}
		return out
	}
	before := score()
	if len(before) != 2 {
		t.Fatalf("want 2 hot targets, got %v", before)
	}
	RecordVerdict(AppleVerdict{Ticket: "OE9000000000031", Surface: "AppleJPEG parser", Class: "memory-safety-codec", Status: "paid", Tier: "A", USD: 50000})
	after := score()
	factor := VerdictRealizedFactor("memory-safety-codec")
	if factor <= 1.0 {
		t.Fatalf("a paid tier-A verdict must promote its class above neutral, got factor %v", factor)
	}
	wantDelta := classBaseScore("memory-safety-codec") * (factor - 1.0)
	if got := after["AppleJPEG"] - before["AppleJPEG"]; math.Abs(got-wantDelta) > 1e-6 || got <= 0 {
		t.Fatalf("paid verdict must raise the paid class's lead EV by %.3f, got delta %.3f (before=%v after=%v)", wantDelta, got, before, after)
	}
	if after["WebKit WebArchive"] != before["WebKit WebArchive"] {
		t.Fatalf("a paid verdict in one class must not move another class's lead EV: before=%v after=%v", before, after)
	}
}

// SurfaceVerdictNegative had zero production callers and matched by substring in both directions, which
// the structured-signals rule forbids for any selection signal. It must be a typed (normalized-exact)
// predicate before anything consumes it.
func TestSurfaceVerdictNegative_TypedExactNotSubstring(t *testing.T) {
	useVerdictTestRoot(t)
	RecordVerdict(AppleVerdict{Ticket: "OE9000000000032", Surface: "xpc:com.apple.printuitool.agent", Status: "rejected"})
	if !SurfaceVerdictNegative("  XPC:com.apple.PrintUITool.agent ") {
		t.Fatal("normalized-exact surface (case/space-insensitive) must read as negative")
	}
	for _, other := range []string{
		"xpc:com.apple.printuitool", // prefix of the rejected surface
		"printuitool",               // bare token inside it
		"xpc:com.apple.printuitool.agent.extra-primitive", // longer surface that merely contains it
		"",
	} {
		if SurfaceVerdictNegative(other) {
			t.Fatalf("substring/prefix match must NOT read as negative: %q", other)
		}
	}
}

// Apple's CURRENT answer decides: a rejected ticket later accepted on appeal is not a turned-down
// surface, and a surface with one rejected and one accepted ticket is productive, not negative.
func TestSurfaceVerdictNegative_LatestVerdictWinsAndAcceptedSurfaceExempt(t *testing.T) {
	useVerdictTestRoot(t)
	RecordVerdict(AppleVerdict{Unix: 100, Ticket: "OE9000000000033", Surface: "appeal:surface", Status: "rejected"})
	if !SurfaceVerdictNegative("appeal:surface") {
		t.Fatal("rejected surface must read negative")
	}
	RecordVerdict(AppleVerdict{Unix: 200, Ticket: "OE9000000000033", Surface: "appeal:surface", Status: "accepted", Tier: "C"})
	if SurfaceVerdictNegative("appeal:surface") {
		t.Fatal("a later accepted verdict on the same ticket supersedes the rejection")
	}
	RecordVerdict(AppleVerdict{Unix: 300, Ticket: "OE9000000000034", Surface: "mixed:surface", Status: "rejected"})
	RecordVerdict(AppleVerdict{Unix: 301, Ticket: "OE9000000000035", Surface: "mixed:surface", Status: "paid", Tier: "B", USD: 25000})
	if SurfaceVerdictNegative("mixed:surface") {
		t.Fatal("a surface Apple has also accepted/paid is productive; one rejected ticket must not mark it negative")
	}
}

// The recall digest is the production consumer of the verdict ledger (learning.Summary -> every hunt
// and overseer prompt). Turned-down surfaces must be visible there, phrased as per-submission evidence
// guidance and never as class/surface avoidance.
func TestVerdictSummary_NamesTurnedDownSurfaces(t *testing.T) {
	useVerdictTestRoot(t)
	RecordVerdict(AppleVerdict{Unix: 100, Ticket: "OE9000000000036", Surface: "smbfs-nextentry-oob-read", Status: "rejected"})
	RecordVerdict(AppleVerdict{Unix: 101, Ticket: "OE9000000000037", Surface: "ok:surface", Status: "accepted", Tier: "C"})
	s := VerdictSummary()
	if !strings.Contains(s, "smbfs-nextentry-oob-read") {
		t.Fatalf("recall digest must name the surface Apple turned down:\n%s", s)
	}
	if strings.Contains(s, "ok:surface (") {
		t.Fatalf("an accepted surface must not be listed as turned down:\n%s", s)
	}
	low := strings.ToLower(s)
	for _, bad := range []string{"net-negative", "do not resubmit", "; avoid"} {
		if strings.Contains(low, bad) {
			t.Fatalf("turned-down block must not carry avoidance directive %q:\n%s", bad, s)
		}
	}
	if !strings.Contains(low, "hunt") || !strings.Contains(low, "distinct") {
		t.Fatalf("turned-down block must keep per-finding hunting + stronger-artifact guidance:\n%s", s)
	}
}
