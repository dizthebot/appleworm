package learning

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"runtime/debug"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Crash re-gate: self-healing for gate / IPS-classifier changes.
//
// Observe judges a claim ONCE, with the gates of the binary that ran at the time, and the verdict is
// frozen into the append-only ledgers (a "[gate: ...] downgraded" outcome, an ignored-submission row).
// When a gate or classifier is later fixed, nothing re-evaluated those rows, so mis-gated crashes
// stayed downgraded until a human found them, and rows banked under a too-lenient gate stayed banked.
//
// RegateCrashArtifacts closes both directions on every overseer pass (escalate-reconcile):
//   - FORWARD: an ignored-submission row (typed ReasonClass invalid-gate0 | no-runtime-artifact, outcome
//     crashed|leaked) whose evidence now passes HasArtifact, and whose lead has no escalation row, is
//     routed through the SAME path Observe uses (recordFinding + routeEscalation).
//   - REVERSE: a banked crash finding, or an open/captured escalation at artifact stage or above, whose
//     crash artifact FAILS the current gates is surfaced (persisted, read by doctor), never closed.
//
// It evaluates with the live gate functions (HasArtifact, crashIPSProves via HasArtifact,
// routeEscalation) and keys off typed ledger fields, never note prose.

type RegateAction string

const (
	RegateRoute   RegateAction = "route"
	RegateSurface RegateAction = "surface"
	RegateSkip    RegateAction = "skip"
	// RegateRouteImplicitConversion: a plain leaked/crashed outcome row, recorded before Observe claimed
	// implicit conversions, whose lead's escalation is STILL open at a sub-artifact stage and which passes
	// today's gates as an implicit conversion. Banked and advanced without a new outcome row or bandit update.
	RegateRouteImplicitConversion RegateAction = "route-implicit-conversion"
)

// Typed skip reasons (Reason column) so a probe can say WHY a row was not routed.
const (
	RegateSkipHasRow         = "escalation-row-exists"
	RegateSkipStillFails     = "still-fails-current-gates"
	RegateSkipStandingGate   = "standing-gate"
	RegateSkipLiveRefuses    = "live-routing-refuses"
	RegateSkipDuplicateInRun = "same-lead-already-routed"
	// RegateSkipImplicitGate: the implicit claim was nominated but a current gate (impact, suppress,
	// submitted-surface, quarantine, killed-fp, repeat-conversion) stripped it.
	RegateSkipImplicitGate = "implicit-claim-stripped-by-gate"
)

// regateImplicitWindowEnv overrides the implicit-conversion replay window, in days.
const regateImplicitWindowEnv = "AVHS_REGATE_IMPLICIT_WINDOW_DAYS"

const regateImplicitWindowDefaultDays = 30

type RegateOptions struct {
	DryRun bool // evaluate only: write no escalation, finding, cache, or surfaced state
	// ImplicitWindowDays bounds the implicit-conversion replay to outcome rows newer than this many days.
	// 0 = AVHS_REGATE_IMPLICIT_WINDOW_DAYS, else 30.
	ImplicitWindowDays int
}

type RegateRow struct {
	Lead     string       `json:"lead"`
	Surface  string       `json:"surface"`
	Proc     string       `json:"proc,omitempty"`
	Verdict  string       `json:"verdict,omitempty"`
	FAR      string       `json:"far,omitempty"`
	Evidence string       `json:"evidence,omitempty"`
	Action   RegateAction `json:"action"`
	Reason   string       `json:"reason,omitempty"`
}

type RegateReport struct {
	Revision string      `json:"revision,omitempty"`
	CacheHit bool        `json:"cache_hit"`
	Scanned  int         `json:"scanned"`
	Routed   int         `json:"routed"`
	Surfaced int         `json:"surfaced"`
	Rows     []RegateRow `json:"rows,omitempty"`
}

// regateRevision is the binary's VCS revision (runtime/debug build info). Empty when the binary carries
// no revision or was built from a modified tree: a dirty build cannot be told apart by revision, so it
// never trusts or writes the cache. A var so tests can pin it.
var regateRevision = func() string {
	bi, ok := debug.ReadBuildInfo()
	if !ok || bi == nil {
		return ""
	}
	rev, modified := "", false
	for _, s := range bi.Settings {
		switch s.Key {
		case "vcs.revision":
			rev = s.Value
		case "vcs.modified":
			modified = s.Value == "true"
		}
	}
	if modified {
		return ""
	}
	return rev
}

type regateVerdict struct {
	Pass    bool   `json:"pass"`
	Verdict string `json:"verdict,omitempty"`
	Proc    string `json:"proc,omitempty"`
	Crash   bool   `json:"crash"`
}

type regateCache struct {
	loaded   map[string]bool          // keys that came from disk (a same-run reuse is not a cache hit)
	Revision string                   `json:"revision"`
	Entries  map[string]regateVerdict `json:"entries"`
}

type regateSurfacedDoc struct {
	Revision string      `json:"revision,omitempty"`
	Rows     []RegateRow `json:"rows"`
}

func regateCacheFile() string    { return dataPath("regate_cache.json") }
func regateSurfacedFile() string { return dataPath("regate_surfaced.json") }

// RegateSurfaced returns the banked artifacts that failed the current gates on the last pass.
func RegateSurfaced() []RegateRow {
	var f regateSurfacedDoc
	if b, err := os.ReadFile(regateSurfacedFile()); err == nil {
		_ = json.Unmarshal(b, &f)
	}
	return f.Rows
}

func regateKey(r AttemptResult) string {
	h := sha256.New()
	fmt.Fprintf(h, "%s|%s|%s|%s|%s|%s|%s|%s", r.Outcome, r.Surface, r.Strategy, r.Lead, r.FAR, evidenceFileSHA(r.Evidence), r.Evidence, r.Note)
	return fmt.Sprintf("%x", h.Sum(nil))[:32]
}

// regateEvaluate runs the live Gate-0 artifact gate on a reconstructed claim. The result (and the typed
// IPS verdict/proc for the report) is cached per revision+artifact so an unchanged classifier does not
// re-triage every artifact every pass.
func regateEvaluate(r AttemptResult, cache *regateCache, hit *bool) regateVerdict {
	key := regateKey(r)
	if v, ok := cache.Entries[key]; ok {
		if cache.loaded[key] {
			*hit = true
		}
		return v
	}
	kind, rep := classifyCrashArtifact(r.Evidence)
	v := regateVerdict{Pass: HasArtifact(r), Crash: kind != crashArtifactNone, Verdict: rep.Verdict, Proc: rep.Proc}
	cache.Entries[key] = v
	return v
}

// regateStandingGate names the first standing (ledger-backed) gate Observe applies after the artifact
// gate, using the same predicates. "" means none blocks.
func regateStandingGate(r AttemptResult) string {
	o := strings.ToLower(strings.TrimSpace(r.Outcome))
	if m, ok := SubmittedSurfaceMatch(r); ok {
		return "submitted-surface " + m.String()
	}
	if o == "leaked" {
		if m, ok := SuppressedLeadMatch(r); ok {
			return "suppress " + m.String()
		}
	}
	kind := "leak"
	if o == "crashed" {
		kind = "crash"
	}
	if findingSigInactiveByStatus(findingSig(r.Lead, r.Surface, kind, r.FAR, r.Strategy, "")) {
		return "banked finding quarantined/suppressed"
	}
	if FalsePositiveKilledArm(r) {
		return "killed-fp arm"
	}
	if attemptStoppedPreTarget(r) {
		return "pre-target"
	}
	return ""
}

func regateAttempt(ig IgnoredSubmission, evs []OutcomeEvent) AttemptResult {
	r := AttemptResult{
		Surface: ig.Surface, Strategy: ig.Strategy, Outcome: ig.Outcome, Lead: ig.Lead,
		Evidence: ig.Evidence, FAR: ig.FAR, Note: ig.Note, Novel: true,
	}
	// Enrich with the typed fields of the outcome row written in the same Observe call.
	var best *OutcomeEvent
	var bestD int64 = 31
	for i := range evs {
		e := &evs[i]
		if e.Lead != ig.Lead || e.Surface != ig.Surface || e.Evidence != ig.Evidence || e.Outcome != ig.Outcome {
			continue
		}
		d := e.Unix - ig.Unix
		if d < 0 {
			d = -d
		}
		if d < bestD {
			best, bestD = e, d
		}
	}
	if best != nil {
		er := attemptFromOutcomeEvent(*best)
		er.FAR, er.Note, er.Novel = ig.FAR, ig.Note, true
		er.SandboxImpact = best.SandboxImpact
		r = er
	}
	r.Lead = leadKey(r)
	if kind, rep := classifyCrashArtifact(r.Evidence); kind != crashArtifactNone {
		r.SelfHarness = rep.SelfHarness
	}
	return r
}

func stageAtLeastArtifact(s Stage) bool {
	switch s {
	case StageArtifact, StageControl, StageFlag, StagePC, StageRCE:
		return true
	}
	return false
}

// RegateCrashArtifacts re-evaluates downgraded and banked crash artifacts against the current gates.
func RegateCrashArtifacts(opts RegateOptions) RegateReport {
	rev := regateRevision()
	rep := RegateReport{Revision: rev}
	cache := &regateCache{Revision: rev, Entries: map[string]regateVerdict{}}
	if rev != "" {
		var disk regateCache
		if b, err := os.ReadFile(regateCacheFile()); err == nil && json.Unmarshal(b, &disk) == nil && disk.Revision == rev && disk.Entries != nil {
			disk.loaded = map[string]bool{}
			for k := range disk.Entries {
				disk.loaded[k] = true
			}
			cache = &disk
		}
	}
	hit := false
	evs := readAllCached()
	rows := map[string]Escalation{}
	withEscalationLock(func() { rows = readEscalations() })
	routedKeys := map[string]bool{}

	// FORWARD: downgraded claims that pass now.
	for _, ig := range ListIgnoredSubmissions(0) {
		oc := strings.ToLower(strings.TrimSpace(ig.Outcome))
		if oc != "crashed" && oc != "leaked" {
			continue
		}
		rc := ig.ReasonClass
		if rc == "" {
			rc = ignoredReasonClass(ig.Reason)
		}
		if rc != "invalid-gate0" && rc != "no-runtime-artifact" {
			continue // other classes are standing gates (duplicate/suppressed/killed-fp), still in force
		}
		rep.Scanned++
		r := regateAttempt(ig, evs)
		v := regateEvaluate(r, cache, &hit)
		row := RegateRow{Lead: r.Lead, Surface: r.Surface, Proc: v.Proc, Verdict: v.Verdict, FAR: r.FAR, Evidence: r.Evidence}
		key := escalationRouteKey(leadKey(r))
		switch {
		case !v.Pass:
			// Still fails: stays downgraded. Only a dry run lists it, so a probe can show WHY.
			if opts.DryRun && v.Crash {
				row.Action, row.Reason = RegateSkip, RegateSkipStillFails
				rep.Rows = append(rep.Rows, row)
			}
			continue
		case routedKeys[key]:
			row.Action, row.Reason = RegateSkip, RegateSkipDuplicateInRun
		case rows[key].LeadKey != "":
			row.Action, row.Reason = RegateSkip, RegateSkipHasRow
		case regateStandingGate(r) != "":
			row.Action, row.Reason = RegateSkip, RegateSkipStandingGate+": "+regateStandingGate(r)
		case !escalationActionable(Escalation{LeadKey: key, Surface: r.Surface, Stage: StageArtifact}):
			row.Action, row.Reason = RegateSkip, RegateSkipLiveRefuses
		default:
			row.Action = RegateRoute
			routedKeys[key] = true
			rep.Routed++
			if !opts.DryRun {
				recordFinding(r, Reward(r))
				routeEscalation(r)
			}
		}
		rep.Rows = append(rep.Rows, row)
	}

	// IMPLICIT: plain artifact rows recorded before implicit conversion existed.
	regateImplicitConversions(opts, evs, rows, routedKeys, &rep)

	// REVERSE: banked, but failing the current gates. Surfaced, never closed.
	surfaced := map[string]RegateRow{}
	for _, f := range ConfirmedFindings() {
		if f.Kind != "crash" || findingSigInactiveByStatus(f.Sig) {
			continue
		}
		r := AttemptResult{Surface: f.Surface, Strategy: f.Strategy, Outcome: "crashed", Lead: f.Lead, FAR: f.FAR, Evidence: f.Evidence, Note: f.Note, Novel: true}
		r.Lead = leadKey(r)
		if kind, ir := classifyCrashArtifact(r.Evidence); kind != crashArtifactNone {
			r.SelfHarness = ir.SelfHarness
		}
		rep.Scanned++
		if v := regateEvaluate(r, cache, &hit); v.Crash && !v.Pass {
			surfaced[escalationRouteKey(r.Lead)] = RegateRow{Lead: r.Lead, Surface: r.Surface, Proc: v.Proc, Verdict: v.Verdict, FAR: r.FAR, Evidence: r.Evidence, Action: RegateSurface, Reason: "banked finding fails current gates"}
		}
	}
	for k, e := range rows {
		if (e.Status != StatusOpen && e.Status != StatusCaptured) || !stageAtLeastArtifact(e.Stage) || strings.TrimSpace(e.Evidence) == "" {
			continue
		}
		r := AttemptResult{Surface: e.Surface, Strategy: e.Strategy, Outcome: "crashed", Lead: e.LeadKey, FAR: e.FAR, Evidence: e.Evidence, Novel: true}
		if kind, ir := classifyCrashArtifact(r.Evidence); kind != crashArtifactNone {
			r.SelfHarness = ir.SelfHarness
		}
		rep.Scanned++
		if v := regateEvaluate(r, cache, &hit); v.Crash && !v.Pass {
			surfaced[k] = RegateRow{Lead: e.LeadKey, Surface: e.Surface, Proc: v.Proc, Verdict: v.Verdict, FAR: e.FAR, Evidence: e.Evidence, Action: RegateSurface, Reason: "banked escalation fails current gates"}
		}
	}
	keys := make([]string, 0, len(surfaced))
	for k := range surfaced {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var surfacedRows []RegateRow
	for _, k := range keys {
		surfacedRows = append(surfacedRows, surfaced[k])
	}
	rep.Surfaced = len(surfacedRows)
	rep.Rows = append(rep.Rows, surfacedRows...)
	rep.CacheHit = hit

	if !opts.DryRun {
		if b, err := json.Marshal(regateSurfacedDoc{Revision: rev, Rows: surfacedRows}); err == nil {
			_ = atomicWriteFile(regateSurfacedFile(), b, 0o644)
		}
		if rev != "" {
			if b, err := json.Marshal(cache); err == nil {
				_ = atomicWriteFile(regateCacheFile(), b, 0o644)
			}
		}
	}
	return rep
}

func regateImplicitWindow(opts RegateOptions) time.Duration {
	days := opts.ImplicitWindowDays
	if days <= 0 {
		if v, err := strconv.Atoi(strings.TrimSpace(os.Getenv(regateImplicitWindowEnv))); err == nil && v > 0 {
			days = v
		}
	}
	if days <= 0 {
		days = regateImplicitWindowDefaultDays
	}
	return time.Duration(days) * 24 * time.Hour
}

// regateReplayAttempt rebuilds the attempt Observe saw for a recorded outcome row: the routing fields
// attemptFromOutcomeEvent carries plus the typed fields the claim gates read.
func regateReplayAttempt(ev OutcomeEvent) AttemptResult {
	r := attemptFromOutcomeEvent(ev)
	r.FAR, r.Class, r.RootCauseLocation, r.Method, r.Location, r.CoverageKey = ev.FAR, ev.Class, ev.RootCauseLocation, ev.Method, ev.Location, ev.CoverageKey
	r.SandboxImpact, r.ExfilSink, r.LeakSensitivity, r.CrashVerdict = ev.SandboxImpact, ev.ExfilSink, ev.LeakSensitivity, ev.CrashVerdict
	r.SelfHarness, r.BoundaryUIDsReported, r.AttackerUID, r.VictimUID = ev.SelfHarness, ev.BoundaryUIDsReported, ev.AttackerUID, ev.VictimUID
	r.AttackerSandboxed, r.EntitlementGated, r.AttackerCSPlatformBinary = ev.AttackerSandboxed, ev.EntitlementGated, ev.AttackerCSPlatformBinary
	r.Lead = leadKey(r)
	if kind, rep := classifyCrashArtifact(r.Evidence); kind != crashArtifactNone && rep.SelfHarness {
		r.SelfHarness = true
	}
	return r
}

// regateImplicitConversions replays stranded plain leaked/crashed rows. Observe claims an implicit
// conversion only at write time, so a row observed before that claim existed was recorded plain, banked
// no finding, and counted as no-progress against an escalation it actually decided. Each candidate runs
// through applyClaimGates, the SAME chain live Observe applies, against the pass-local escalation
// snapshot. A pass banks it (recordFinding) and advances the escalation (routeEscalation); it writes no
// outcome row and does not touch the strategy bandit. Replaying advances the escalation off the
// sub-artifact stage, and at most one row per escalation key routes per run, so reruns are no-ops.
func regateImplicitConversions(opts RegateOptions, evs []OutcomeEvent, rows map[string]Escalation, routedKeys map[string]bool, rep *RegateReport) {
	cutoff := time.Now().Add(-regateImplicitWindow(opts)).Unix()
	lookup := func(key string) (Escalation, bool) { e, ok := rows[key]; return e, ok }
	noIgnore := func(AttemptResult, string) {}
	order := make([]int, 0, len(evs))
	for i, ev := range evs {
		if ev.Unix >= cutoff {
			order = append(order, i)
		}
	}
	sort.SliceStable(order, func(a, b int) bool { return evs[order[a]].Unix > evs[order[b]].Unix }) // newest first
	for _, i := range order {
		ev := evs[i]
		oc := strings.ToLower(strings.TrimSpace(ev.Outcome))
		if (oc != "leaked" && oc != "crashed") || ev.Novel || ev.Converted || ev.ImplicitConversion {
			continue
		}
		r := regateReplayAttempt(ev)
		key := escalationAttemptKey(r, r.Lead)
		if key == "" {
			continue
		}
		if e, ok := rows[key]; !ok || e.Status != StatusOpen || (e.Stage != StagePrimitive && e.Stage != StageBoundary) {
			continue // the escalation is not waiting on this artifact (or was already advanced)
		}
		row := RegateRow{Lead: r.Lead, Surface: r.Surface, FAR: r.FAR, Evidence: r.Evidence}
		if routedKeys[key] {
			row.Action, row.Reason = RegateSkip, RegateSkipDuplicateInRun
			rep.Rows = append(rep.Rows, row)
			continue
		}
		rep.Scanned++
		if _, ok := implicitConversionStageIn(r, lookup); !ok {
			row.Action, row.Reason = RegateSkip, RegateSkipStillFails
			rep.Rows = append(rep.Rows, row)
			continue
		}
		g, _ := applyClaimGates(r, lookup, noIgnore)
		if !g.ImplicitConversion || !g.Converted {
			row.Action, row.Reason = RegateSkip, RegateSkipImplicitGate
			rep.Rows = append(rep.Rows, row)
			continue
		}
		row.Action = RegateRouteImplicitConversion
		routedKeys[key] = true
		rep.Routed++
		if !opts.DryRun {
			recordFinding(g, Reward(g))
			routeEscalation(g)
		}
		rep.Rows = append(rep.Rows, row)
	}
}
