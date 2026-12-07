package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hazcod/appleworm/internal/huntstrategy/learning"
)

var defaultSLO = fuzzSLOThresholds{graceHours: 12, cyclesCeiling: 100}

// coretext-font real stats: 51.5h, 447 cycles, 0 favored pending, 0 crashes -> exhausted.
func TestEvalFuzzSLO_ExhaustedRetires(t *testing.T) {
	st := aflStats{runTime: 185583, cyclesDone: 447, pendingFavs: 0, savedCrashes: 0, edgesFound: 385, execsDone: 45399486, bitmapCvg: 0.59}
	v := evalFuzzSLO(fuzzCampaign{ID: "coretext-font-afl"}, st, defaultSLO)
	if !v.Stalled {
		t.Fatalf("real coretext exhaustion stats must be flagged stalled: %s", v.Reason)
	}
}

// imageio real retired stats (121h, 6444 cycles, 0 crashes) must also flag — validates the rule
// against the operator's own ground-truth manual retire.
func TestEvalFuzzSLO_MatchesOperatorImageioRetire(t *testing.T) {
	st := aflStats{runTime: 437368, cyclesDone: 6444, pendingFavs: 0, savedCrashes: 0, edgesFound: 171, execsDone: 73190958}
	if v := evalFuzzSLO(fuzzCampaign{ID: "imageio-afl"}, st, defaultSLO); !v.Stalled {
		t.Fatalf("imageio operator-retired stats must be flagged: %s", v.Reason)
	}
}

// Each spare condition must hold individually.
func TestEvalFuzzSLO_SparesHealthy(t *testing.T) {
	base := aflStats{runTime: 200000, cyclesDone: 447, pendingFavs: 0, savedCrashes: 0}
	cases := []struct {
		name string
		st   aflStats
	}{
		{"within-grace", func() aflStats { s := base; s.runTime = 3600 * 4; return s }()},
		{"has-crash", func() aflStats { s := base; s.savedCrashes = 1; return s }()},
		{"favored-pending", func() aflStats { s := base; s.pendingFavs = 3; return s }()},
		{"still-early", func() aflStats { s := base; s.cyclesDone = 40; return s }()},
	}
	for _, c := range cases {
		if v := evalFuzzSLO(fuzzCampaign{ID: c.name}, c.st, defaultSLO); v.Stalled {
			t.Errorf("%s must be spared, got stalled: %s", c.name, v.Reason)
		}
	}
}

func writeCampaign(t *testing.T, root, id, outDir string, retired bool, stats map[string]string) string {
	t.Helper()
	specDir := filepath.Join(root, "config", "campaigns")
	if err := os.MkdirAll(specDir, 0o755); err != nil {
		t.Fatal(err)
	}
	spec := "{\n  \"id\": \"" + id + "\",\n  \"out_dir\": \"" + outDir + "\""
	if retired {
		spec += ",\n  \"retired\": true"
	}
	spec += "\n}\n"
	specPath := filepath.Join(specDir, id+".json")
	if err := os.WriteFile(specPath, []byte(spec), 0o644); err != nil {
		t.Fatal(err)
	}
	if stats != nil {
		sd := filepath.Join(root, outDir, "default")
		if err := os.MkdirAll(sd, 0o755); err != nil {
			t.Fatal(err)
		}
		var b strings.Builder
		for k, v := range stats {
			b.WriteString(k + " : " + v + "\n")
		}
		if err := os.WriteFile(filepath.Join(sd, "fuzzer_stats"), []byte(b.String()), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return specPath
}

func TestReadAFLStats_ParsesFields(t *testing.T) {
	root := t.TempDir()
	writeCampaign(t, root, "c1", "work/cf/c1/out", false, map[string]string{
		"run_time": "185583", "cycles_done": "447", "pending_favs": "0",
		"saved_crashes": "0", "edges_found": "385", "execs_done": "45399486", "bitmap_cvg": "0.59%",
	})
	st, ok := readAFLStats(root, "work/cf/c1/out")
	if !ok || st.runTime != 185583 || st.cyclesDone != 447 || st.edgesFound != 385 || st.bitmapCvg != 0.59 {
		t.Fatalf("bad parse: ok=%v st=%+v", ok, st)
	}
}

func TestLoadFuzzCampaigns_SkipsRetiredAtScan(t *testing.T) {
	root := t.TempDir()
	writeCampaign(t, root, "live", "work/cf/live/out", false, nil)
	writeCampaign(t, root, "dead", "work/cf/dead/out", true, nil)
	cs, err := loadFuzzCampaigns(root)
	if err != nil {
		t.Fatal(err)
	}
	var live, dead bool
	for _, c := range cs {
		if c.ID == "live" && !c.Retired {
			live = true
		}
		if c.ID == "dead" && c.Retired {
			dead = true
		}
	}
	if !live || !dead {
		t.Fatalf("loader must surface retired flag: live=%v dead=%v", live, dead)
	}
}

// applyFuzzRetire must set the durable spec flag AND drop the RETIRED.txt marker the launcher honors.
func TestApplyFuzzRetire_MarksSpecAndMarker(t *testing.T) {
	root := t.TempDir()
	learning.SetDataRoot(t.TempDir()) // isolate the structured-issue write
	specPath := writeCampaign(t, root, "coretext-font-afl", "work/cf/coretext/out", false, nil)
	c := fuzzCampaign{ID: "coretext-font-afl", OutDir: "work/cf/coretext/out", specPath: specPath}
	v := fuzzSLOVerdict{Campaign: c.ID, Stalled: true, Reason: "exhausted"}
	if err := applyFuzzRetire(root, c, v); err != nil {
		t.Fatalf("apply failed: %v", err)
	}
	spec, _ := os.ReadFile(specPath)
	if !strings.Contains(string(spec), "\"retired\": true") {
		t.Fatalf("spec not marked retired:\n%s", spec)
	}
	marker := filepath.Join(root, "work/cf/coretext", "RETIRED.txt")
	if _, err := os.Stat(marker); err != nil {
		t.Fatalf("RETIRED.txt marker not written at %s: %v", marker, err)
	}
}

// After a retire, the gitignored RETIRED.txt marker must make the campaign look handled even if the
// spec retired:true was reverted (blast-radius guard) — so an autonomous cron re-run stays idempotent.
func TestRetiredMarkerExists_DurableAcrossSpecRevert(t *testing.T) {
	root := t.TempDir()
	outDir := "work/cf/coretext/out"
	if retiredMarkerExists(root, outDir) {
		t.Fatal("no marker yet, must be false")
	}
	markerDir := filepath.Join(root, "work/cf/coretext")
	if err := os.MkdirAll(markerDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(markerDir, "RETIRED.txt"), []byte("exhausted\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if !retiredMarkerExists(root, outDir) {
		t.Fatal("marker present, must be true (idempotent skip even if spec reverted)")
	}
}

// campaignProcMatch must return a specific campaign-dir pattern for real out_dirs and refuse
// (return "") for anything too broad to pkill safely — a broad match could kill unrelated processes.
func TestCampaignProcMatch_SafeAndSpecific(t *testing.T) {
	if got := campaignProcMatch("work/coverage-fuzz/coretext-font/out"); got != "work/coverage-fuzz/coretext-font" {
		t.Fatalf("expected campaign dir match, got %q", got)
	}
	for _, unsafe := range []string{"", "out", "/", "."} {
		if got := campaignProcMatch(unsafe); got != "" {
			t.Errorf("unsafe out_dir %q must yield empty match, got %q", unsafe, got)
		}
	}
}

func TestSetSpecRetired_IdempotentAndValidJSON(t *testing.T) {
	root := t.TempDir()
	specPath := writeCampaign(t, root, "x", "work/cf/x/out", false, nil)
	if err := setSpecRetired(specPath, "first"); err != nil {
		t.Fatal(err)
	}
	// second call must be a no-op (already retired) and leave valid JSON
	if err := setSpecRetired(specPath, "second"); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(specPath)
	if strings.Count(string(b), "\"retired\"") != 1 {
		t.Fatalf("retire not idempotent:\n%s", b)
	}
}
