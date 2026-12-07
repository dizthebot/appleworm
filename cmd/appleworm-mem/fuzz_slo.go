package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/hazcod/appleworm/internal/huntstrategy/learning"
)

// fuzz-slo enforces the operator policy "ONLY LLM/AI-steered fuzzing": it detects managed AFL++
// campaigns that AFL itself reports EXHAUSTED — cycled their whole favored corpus with no crash —
// and retires them so compute returns to the LLM-steered disasm-diff/runtime-trace hunt. The retire
// signal is AFL's own state (saved_crashes / pending_favs / cycles_done), not an arbitrary coverage
// percentage: bitmap_cvg is map-size-relative and any fixed floor mis-fires across harnesses. This
// rule reproduces the operator's own manual retire of imageio-afl (6444 cycles, 0 crashes), so it is
// calibrated to a real ground-truth decision. It drives the launcher's existing retire mechanism
// (spec retired:true + RETIRED.txt marker) and records a structured issue the overseer repairs from.

type fuzzCampaign struct {
	ID       string `json:"id"`
	OutDir   string `json:"out_dir"`
	Retired  bool   `json:"retired"`
	specPath string // populated by the loader, not from JSON
}

// aflStats is the subset of AFL++ fuzzer_stats the SLO reads. edgesFound / bitmapCvg are
// informational only (map-size-relative); the retire decision uses the exhaustion fields.
type aflStats struct {
	runTime      int64
	cyclesDone   int64
	pendingFavs  int64
	savedCrashes int64
	edgesFound   int64
	execsDone    int64
	bitmapCvg    float64
}

type fuzzSLOVerdict struct {
	Campaign     string  `json:"campaign"`
	OutDir       string  `json:"out_dir"`
	RunHours     float64 `json:"run_hours"`
	CyclesDone   int64   `json:"cycles_done"`
	PendingFavs  int64   `json:"pending_favs"`
	SavedCrashes int64   `json:"saved_crashes"`
	EdgesFound   int64   `json:"edges_found"`
	BitmapCvg    float64 `json:"bitmap_cvg_pct"`
	Stalled      bool    `json:"stalled"`
	Reason       string  `json:"reason"`
	Retired      bool    `json:"retired_applied,omitempty"`
}

type fuzzSLOThresholds struct {
	graceHours    float64
	cyclesCeiling int64
}

// evalFuzzSLO decides whether an active campaign is exhausted. A campaign is retired only when ALL
// hold: it has run past the grace period, AFL saved zero crashes, AFL has no favored paths left to
// fuzz, and AFL has cycled the whole corpus cyclesCeiling+ times. Any one of "still within grace",
// "found a crash", "favored work pending", or "still early" spares it — conservative by design.
func evalFuzzSLO(c fuzzCampaign, st aflStats, th fuzzSLOThresholds) fuzzSLOVerdict {
	v := fuzzSLOVerdict{
		Campaign:     c.ID,
		OutDir:       c.OutDir,
		RunHours:     float64(st.runTime) / 3600.0,
		CyclesDone:   st.cyclesDone,
		PendingFavs:  st.pendingFavs,
		SavedCrashes: st.savedCrashes,
		EdgesFound:   st.edgesFound,
		BitmapCvg:    st.bitmapCvg,
	}
	switch {
	case v.RunHours < th.graceHours:
		v.Reason = fmt.Sprintf("within grace (%.1fh < %.1fh)", v.RunHours, th.graceHours)
	case st.savedCrashes > 0:
		v.Reason = fmt.Sprintf("productive: %d crash(es) saved", st.savedCrashes)
	case st.pendingFavs > 0:
		v.Reason = fmt.Sprintf("still expanding: %d favored path(s) pending", st.pendingFavs)
	case st.cyclesDone < th.cyclesCeiling:
		v.Reason = fmt.Sprintf("early: %d cycles < %d ceiling", st.cyclesDone, th.cyclesCeiling)
	default:
		v.Stalled = true
		v.Reason = fmt.Sprintf("exhausted: %.1fh run, %d cycles, 0 favored pending, 0 crashes, %d edges over %d execs — AFL re-ground the whole corpus with no crash; needs an LLM-steered harness/seed/mutator refresh, not more runtime",
			v.RunHours, st.cyclesDone, st.edgesFound, st.execsDone)
	}
	return v
}

func fuzzStatField(s string) int64 {
	fields := strings.Fields(s)
	if len(fields) == 0 {
		return 0
	}
	n, _ := strconv.ParseInt(fields[0], 10, 64)
	return n
}

func fuzzStatPct(s string) float64 {
	f := strings.Fields(s)
	if len(f) == 0 {
		return 0
	}
	v, _ := strconv.ParseFloat(strings.TrimSuffix(f[0], "%"), 64)
	return v
}

func readAFLStats(root, outDir string) (aflStats, bool) {
	f, err := os.Open(filepath.Join(root, outDir, "default", "fuzzer_stats"))
	if err != nil {
		return aflStats{}, false
	}
	defer f.Close()
	st := aflStats{}
	sawRunTime := false
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		i := strings.Index(line, ":")
		if i < 0 {
			continue
		}
		key := strings.TrimSpace(line[:i])
		val := strings.TrimSpace(line[i+1:])
		switch key {
		case "run_time":
			st.runTime = fuzzStatField(val)
			sawRunTime = true
		case "cycles_done":
			st.cyclesDone = fuzzStatField(val)
		case "pending_favs":
			st.pendingFavs = fuzzStatField(val)
		case "saved_crashes":
			st.savedCrashes = fuzzStatField(val)
		case "edges_found":
			st.edgesFound = fuzzStatField(val)
		case "execs_done":
			st.execsDone = fuzzStatField(val)
		case "bitmap_cvg":
			st.bitmapCvg = fuzzStatPct(val)
		}
	}
	return st, sawRunTime
}

// retiredMarkerExists reports whether the launcher's RETIRED.txt marker is present for a campaign.
// The marker lives in the out_dir's parent (gitignored work/), so it survives the blast-radius guard
// reverting an uncommitted spec retired:true. It is the durable "already handled" signal, which keeps
// an autonomous cron run idempotent even when the spec flag has been reverted.
func retiredMarkerExists(root, outDir string) bool {
	if strings.TrimSpace(outDir) == "" {
		return false
	}
	_, err := os.Stat(filepath.Join(root, filepath.Dir(outDir), "RETIRED.txt"))
	return err == nil
}

func loadFuzzCampaigns(root string) ([]fuzzCampaign, error) {
	dir := filepath.Join(root, "config", "campaigns")
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var out []fuzzCampaign
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		p := filepath.Join(dir, e.Name())
		b, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		var c fuzzCampaign
		if json.Unmarshal(b, &c) != nil || strings.TrimSpace(c.OutDir) == "" {
			continue
		}
		c.specPath = p
		out = append(out, c)
	}
	return out, nil
}

// setSpecRetired marks a campaign spec retired:true durably (survives a work/ wipe) by injecting the
// two fields right after the opening brace — preserving the rest of the file's order and content —
// then validating the result still parses. Idempotent: a spec already carrying "retired" is left alone.
func setSpecRetired(specPath, reason string) error {
	b, err := os.ReadFile(specPath)
	if err != nil {
		return err
	}
	s := string(b)
	if strings.Contains(s, "\"retired\"") {
		return nil
	}
	idx := strings.Index(s, "{")
	if idx < 0 {
		return fmt.Errorf("no json object in %s", specPath)
	}
	reasonJSON, _ := json.Marshal(reason)
	inject := fmt.Sprintf("{\n  \"retired\": true,\n  \"retired_reason\": %s,", string(reasonJSON))
	s = s[:idx] + inject + s[idx+1:]
	var probe map[string]any
	if err := json.Unmarshal([]byte(s), &probe); err != nil {
		return fmt.Errorf("retire injection broke JSON for %s: %w", specPath, err)
	}
	return os.WriteFile(specPath, []byte(s), 0o644)
}

func applyFuzzRetire(root string, c fuzzCampaign, v fuzzSLOVerdict) error {
	reason := fmt.Sprintf("%s auto-retired by fuzz-slo: %s", time.Now().UTC().Format("2006-01-02T15:04:05Z"), v.Reason)
	if err := setSpecRetired(c.specPath, reason); err != nil {
		return err
	}
	// RETIRED.txt marker in the out_dir's parent — the launcher's retire gate checks exactly here
	// (dirname of out_dir) and exits 0 on the next relaunch instead of re-spawning AFL.
	marker := filepath.Join(root, filepath.Dir(c.OutDir), "RETIRED.txt")
	if err := os.MkdirAll(filepath.Dir(marker), 0o755); err == nil {
		_ = os.WriteFile(marker, []byte(reason+"\n"), 0o644)
	}
	learning.RecordFeedbackIssue(learning.FeedbackIssue{
		Source:        "fuzz-slo",
		Severity:      "warn",
		Label:         "coverage-exhausted-campaign-retired",
		Scope:         c.ID,
		Detail:        fmt.Sprintf("managed fuzz campaign %q auto-retired: %s", c.ID, v.Reason),
		Fingerprint:   "fuzz-slo:exhausted:" + c.ID,
		ResolutionKey: "fuzz-slo:exhausted:" + c.ID,
		Context:       "AFL reports the campaign exhausted (cycled its whole favored corpus, 0 crashes). Operator policy: ONLY LLM/AI-steered fuzzing — blind AFL byte-mutation is not permitted.",
		Reproduce:     fmt.Sprintf("cat %s/default/fuzzer_stats", c.OutDir),
		Resolver:      "confirm the surface is still worked by the LLM-steered disasm-diff/runtime-trace hunt (appleworm-mem coverage). Re-enable the campaign ONLY with a genuine disasm-steered mutator (a -x dictionary or AFL_CUSTOM_MUTATOR_LIBRARY derived from the leaf disasm); otherwise keep it retired.",
		Verify:        "appleworm-mem fuzz-slo -json shows the campaign retired; the launcher retire gate exits 0 on relaunch.",
		Evidence:      fmt.Sprintf("%s/default/fuzzer_stats; %s", c.OutDir, c.specPath),
	})
	return nil
}

// campaignProcMatch returns a pkill -f match string that uniquely identifies a campaign's process
// tree (runner, afl-fuzz, harness, resource-guard all carry the campaign dir in their argv), or ""
// when the path is too broad to kill safely. The campaign dir (out_dir's parent, e.g.
// work/coverage-fuzz/coretext-font) is specific enough to never match an unrelated process.
func campaignProcMatch(outDir string) string {
	dir := strings.TrimSpace(filepath.Dir(outDir))
	if dir == "" || dir == "." || dir == "/" || !strings.Contains(dir, "/") {
		return ""
	}
	return dir
}

// killCampaignProcs terminates any running fuzzer process tree for a campaign. The launcher's retire
// gate only blocks the NEXT relaunch; a KeepAlive campaign already past the gate keeps running until
// it exits, so a retire is not complete until the live afl instance is stopped too.
func killCampaignProcs(outDir string) {
	match := campaignProcMatch(outDir)
	if match == "" {
		return
	}
	_ = exec.Command("pkill", "-TERM", "-f", match).Run()
}

func cmdFuzzSLO(args []string) {
	fs := flag.NewFlagSet("fuzz-slo", flag.ExitOnError)
	root := fs.String("root", ".", "repo root containing config/campaigns and work/")
	apply := fs.Bool("apply", false, "retire exhausted campaigns (spec retired:true + RETIRED.txt + structured issue)")
	jsonOut := fs.Bool("json", false, "machine-readable JSON")
	graceHours := fs.Float64("grace-hours", 12, "minimum run_time (hours) before exhaustion can be flagged")
	cyclesCeiling := fs.Int64("cycles-ceiling", 100, "cycles_done at/above this, with 0 favored pending and 0 crashes, is exhausted")
	_ = fs.Parse(args)

	campaigns, err := loadFuzzCampaigns(*root)
	if err != nil {
		fmt.Fprintf(os.Stderr, "fuzz-slo: %v\n", err)
		os.Exit(2)
	}
	th := fuzzSLOThresholds{graceHours: *graceHours, cyclesCeiling: *cyclesCeiling}
	var verdicts []fuzzSLOVerdict
	stalled := 0
	for _, c := range campaigns {
		if c.Retired || retiredMarkerExists(*root, c.OutDir) {
			// Enforce the invariant "retired => no live fuzzer": a KeepAlive campaign can relaunch in
			// the gap before a retire lands and then run past the launch gate, so sweep its procs too.
			if *apply {
				killCampaignProcs(c.OutDir)
			}
			continue
		}
		st, ok := readAFLStats(*root, c.OutDir)
		if !ok {
			continue
		}
		v := evalFuzzSLO(c, st, th)
		if v.Stalled {
			stalled++
			if *apply {
				if err := applyFuzzRetire(*root, c, v); err != nil {
					fmt.Fprintf(os.Stderr, "fuzz-slo: retire %s failed: %v\n", c.ID, err)
				} else {
					killCampaignProcs(c.OutDir)
					v.Retired = true
				}
			}
		}
		verdicts = append(verdicts, v)
	}

	if *jsonOut {
		b, _ := json.MarshalIndent(verdicts, "", "  ")
		fmt.Println(string(b))
	} else if len(verdicts) == 0 {
		fmt.Println("fuzz-slo: no active campaigns with fuzzer_stats")
	} else {
		for _, v := range verdicts {
			tag := "ok"
			if v.Stalled {
				tag = "STALLED"
				if v.Retired {
					tag = "RETIRED"
				}
			}
			fmt.Printf("[%s] %s — %.1fh, cycles=%d, favs_pending=%d, crashes=%d, edges=%d, cvg=%.2f%% :: %s\n",
				tag, v.Campaign, v.RunHours, v.CyclesDone, v.PendingFavs, v.SavedCrashes, v.EdgesFound, v.BitmapCvg, v.Reason)
		}
	}
	if stalled > 0 && !*apply {
		os.Exit(1)
	}
}
