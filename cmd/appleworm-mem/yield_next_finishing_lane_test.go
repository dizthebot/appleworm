package main

import (
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/hazcod/appleworm/internal/huntstrategy/learning"
	"github.com/hazcod/appleworm/internal/intelligence"
)

// Finishing-lane regression suite.
//
// Measured funnel (discovery_backlog_gate.go, M2 ledger 2026-07-31): escalation open 511 -> primitive 506,
// artifact 5, captured 0. The only queue lane aimed at that gap (conversion-pressure) went dark the instant
// ONE conversion landed in its outcome window, emitted a single chain-composed lead, and scored +8
// against +135 for breadth continuation. These tests pin the repaired behaviour; several of them would
// fail if any of those three defects came back.

// yieldNextVerdictFactorProduction is the production wiring of the realized-verdict factor, captured
// before init() neutralizes it for the rest of the suite.
var yieldNextVerdictFactorProduction = yieldNextVerdictFactorFor

// The Go-side verdict term reads the verdict ledger under the learning data root. Tests that never set a
// data root resolve it to the real checkout (which holds real Apple verdicts), so the term is neutralized
// for the whole test binary: ordering assertions elsewhere in the suite must not depend on which tickets
// Apple has accepted. Tests that exercise the term install their own factor source and restore this one.
func init() {
	yieldNextVerdictFactorFor = func(string) float64 { return 1.0 }
}

func flResetVerdictFactorCache() {
	yieldNextVerdictFactorMu.Lock()
	defer yieldNextVerdictFactorMu.Unlock()
	yieldNextVerdictFactors = map[string]float64{}
	yieldNextVerdictFactorRoot = ""
	yieldNextVerdictFactorAt = time.Time{}
}

// flUseVerdictFactors installs a per-class factor source for one test and restores the neutral one.
func flUseVerdictFactors(t *testing.T, factors map[string]float64) {
	t.Helper()
	old := yieldNextVerdictFactorFor
	yieldNextVerdictFactorFor = func(class string) float64 {
		if f, ok := factors[class]; ok {
			return f
		}
		return 1.0
	}
	flResetVerdictFactorCache()
	t.Cleanup(func() {
		yieldNextVerdictFactorFor = old
		flResetVerdictFactorCache()
	})
}

// flEscalation builds an open, primitive-stage, runtime-positive escalation with a named victim.
func flEscalation(lead string, mutate ...func(*learning.Escalation)) learning.Escalation {
	now := time.Now().Unix()
	e := learning.Escalation{
		LeadKey:          lead,
		Surface:          "surface of " + lead,
		Strategy:         "finishing-lane-fixture",
		Stage:            learning.StagePrimitive,
		Status:           learning.StatusOpen,
		Primitive:        "oob-write-in-parser",
		Boundary:         "crafted file -> stock Apple consumer",
		ComponentClass:   "victim-of-" + lead,
		Evidence:         "evidence-" + lead + ".txt",
		NextMutation:     "drive the primitive across the boundary",
		Attempts:         1,
		OpenedUnix:       now - 3600,
		LastProgressUnix: now - 3600,
		LastAttemptUnix:  now - 3600,
	}
	for _, m := range mutate {
		m(&e)
	}
	return e
}

func flHeld(n int, mutate ...func(*learning.Escalation)) []learning.Escalation {
	rows := make([]learning.Escalation, 0, n)
	for i := 0; i < n; i++ {
		rows = append(rows, flEscalation(fmt.Sprintf("held-lead-%02d", i), mutate...))
	}
	return rows
}

func flOpts(rows []learning.Escalation, mutate ...func(*yieldNextOptions)) yieldNextOptions {
	opts := yieldNextOptions{ledgersLoaded: true, openEscalations: rows}
	for _, m := range mutate {
		m(&opts)
	}
	return opts
}

// flFixture isolates every ledger the producer reads (leases, submitted surfaces, chain graph, lanes) under
// a temp dir and pins the zero-progress park budget.
func flFixture(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	setYieldNextFixtureEnv(t, dir)
	t.Setenv(learning.EscalationParkAfterEnv, "20")
	return dir
}

func flLeadKeys(items []yieldNextItem) map[string]yieldNextItem {
	out := map[string]yieldNextItem{}
	for _, item := range items {
		out[item.LeadKey] = item
	}
	return out
}

func flWriteEscalations(t *testing.T, dir string, rows []learning.Escalation) {
	t.Helper()
	m := map[string]learning.Escalation{}
	for _, e := range rows {
		m[e.LeadKey] = e
	}
	raw, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, filepath.Join(dir, "learning", "escalations.json"), string(raw))
}

// flConvertedWindow is the outcome window the old lane died on: enough positive, artifact-backed events to
// satisfy the data-sufficiency floors, with exactly one converted.
func flConvertedWindow() []learning.OutcomeEvent {
	events := make([]learning.OutcomeEvent, 0, 60)
	for i := 0; i < 60; i++ {
		events = append(events, learning.OutcomeEvent{
			Unix: int64(1000 + i), Surface: fmt.Sprintf("artifact-%d", i), Strategy: "hold", Outcome: "hold",
			Reward: 0.5, Evidence: fmt.Sprintf("work/evidence-%d.txt", i), Converted: i == 59,
		})
	}
	return events
}

// --- discovery_backlog_gate.go: typed stage census, cliff, sizing ----------------------------------

func TestDiscoveryBacklogStageCensusIsTyped(t *testing.T) {
	now := time.Now()
	open := []learning.Escalation{
		{LeadKey: "a", Stage: learning.StagePrimitive},
		// Prose claiming a higher rung must not move a primitive-stage row.
		{LeadKey: "b", Stage: learning.StagePrimitive, Evidence: "stage: artifact FAR captured", NextMutation: "artifact reached"},
		{LeadKey: "c", Stage: learning.StageArtifact},
		{LeadKey: "d", Stage: learning.StageControl},
		{LeadKey: "e", Stage: learning.StageFlag},
		{LeadKey: "f", Stage: learning.StagePC},
		{LeadKey: "g", Stage: learning.StageRCE},
		{LeadKey: "h", Stage: learning.Stage("legacy-unknown")},
	}
	st := DiscoveryBacklogFromEscalations(open, 3, now)
	if st.Primitive != 2 || st.Artifact != 5 {
		t.Fatalf("typed stage census = primitive %d artifact %d, want 2 and 5", st.Primitive, st.Artifact)
	}
	if st.Open != len(open) || st.Captured != 3 {
		t.Fatalf("existing census fields regressed: %+v", st)
	}
}

func TestPrimitiveArtifactCliffUsesTypedCounts(t *testing.T) {
	live := DiscoveryBacklogState{Open: 511, Primitive: 506, Artifact: 5}
	if !live.PrimitiveArtifactCliff() {
		t.Fatal("the measured 506 -> 5 funnel must register as a cliff")
	}
	if got, want := live.FunnelSummary(), "open 511 -> primitive 506, artifact 5, captured 0"; got != want {
		t.Fatalf("funnel summary = %q, want %q", got, want)
	}
	cases := []struct {
		name string
		st   DiscoveryBacklogState
		want bool
	}{
		{"queue too small for the ratio to mean anything", DiscoveryBacklogState{Primitive: finishingCliffMinPrimitives - 1}, false},
		{"healthy funnel: primitives barely outnumber artifacts", DiscoveryBacklogState{Primitive: 506, Artifact: 60}, false},
		{"exactly at the ratio", DiscoveryBacklogState{Primitive: 200, Artifact: 20}, true},
		{"no artifact at all", DiscoveryBacklogState{Primitive: finishingCliffMinPrimitives}, true},
		{"empty queue", DiscoveryBacklogState{}, false},
	}
	for _, tc := range cases {
		if got := tc.st.PrimitiveArtifactCliff(); got != tc.want {
			t.Errorf("%s: cliff = %v, want %v (%+v)", tc.name, got, tc.want, tc.st)
		}
	}
}

func TestFinishingLaneRowsSizing(t *testing.T) {
	if got := (DiscoveryBacklogState{Artifact: 9}).FinishingLaneRows(); got != 0 {
		t.Fatalf("no held primitive => no finishing rows, got %d", got)
	}
	if got := (DiscoveryBacklogState{Primitive: 1}).FinishingLaneRows(); got != finishingLaneBaseRows {
		t.Fatalf("healthy funnel with a held primitive => standing presence %d, got %d", finishingLaneBaseRows, got)
	}
	if got := (DiscoveryBacklogState{Primitive: 506, Artifact: 5}).FinishingLaneRows(); got != finishingLaneCliffRows {
		t.Fatalf("large cliff => raised emission %d, got %d", finishingLaneCliffRows, got)
	}
	if finishingLaneCliffRows <= finishingLaneBaseRows {
		t.Fatalf("the cliff must raise emission above the standing presence: base=%d cliff=%d", finishingLaneBaseRows, finishingLaneCliffRows)
	}
}

// Discovery freeze must keep working, and must not freeze the lane that drains the backlog.
func TestDiscoveryFreezeStillWorksAndSparesFinishingLane(t *testing.T) {
	now := time.Now()
	fresh := now.Add(-time.Hour).Unix()
	open := make([]learning.Escalation, 0, 511)
	for i := 0; i < 511; i++ {
		e := learning.Escalation{LeadKey: fmt.Sprintf("lead-%03d", i), Stage: learning.StagePrimitive, Attempts: 1, OpenedUnix: fresh}
		if i < 221 {
			e.Attempts = 0
		}
		if i >= 506 {
			e.Stage = learning.StageArtifact
		}
		open = append(open, e)
	}
	st := DiscoveryBacklogFromEscalations(open, 0, now)
	frozen, why := DiscoveryFrozen(st)
	if !frozen || why == "" {
		t.Fatalf("the live 221/511 fresh backlog must still freeze discovery: frozen=%v why=%q", frozen, why)
	}
	if !st.PrimitiveArtifactCliff() || st.FinishingLaneRows() != finishingLaneCliffRows {
		t.Fatalf("the same census must size the finishing lane: %+v rows=%d", st, st.FinishingLaneRows())
	}
	for _, kind := range []string{"lead-brainstorm", "brainstorm", "chain-synthesis", "hardware-synthesis"} {
		if !SuppressDiscoveryKind(kind, frozen) {
			t.Errorf("speculative discovery kind %q must stay suppressed while frozen", kind)
		}
	}
	// new-surface-scout (pre-vetted approved neglected-surface deep-hunt target) must NOT be suppressed by
	// the freeze — the conversion-deadlock fix (2026-10-23) that unstarves the hunter of neglected surfaces.
	if SuppressDiscoveryKind("new-surface-scout", frozen) {
		t.Error("new-surface-scout (approved neglected-surface scout) must flow even while discovery is frozen")
	}
	if SuppressDiscoveryKind(yieldQueueKindConversionPressure, frozen) {
		t.Error("the finishing lane (conversion-pressure) must never be suppressed by the discovery freeze")
	}
}

// --- yieldNextFromFinishingLane ---------------------------------------------------------------------

// The lane self-kill: a landed conversion in the outcome window must not stop reached primitives being served.
func TestFinishingLaneEmitsRowsWhenConversionLanded(t *testing.T) {
	flFixture(t)
	window := flConvertedWindow()
	if stats := recentYieldConversionPressureFromEvents(window); stats.Converted == 0 || stats.Window < 50 || stats.Artifacts < 10 {
		t.Fatalf("fixture must reproduce the old self-kill window (Converted>0), got %+v", stats)
	}
	opts := flOpts(flHeld(3), func(o *yieldNextOptions) { o.outcomes, o.chainOutcomes = window, window })
	items := yieldNextFromFinishingLane(opts)
	if len(items) != 3 {
		t.Fatalf("a converted outcome in the window must not stop the finishing lane: got %d rows, want 3: %+v", len(items), items)
	}
}

func TestFinishingLaneEmitsOneRowPerHeldPrimitive(t *testing.T) {
	flFixture(t)
	rows := flHeld(3)
	items := yieldNextFromFinishingLane(flOpts(rows))
	if len(items) != len(rows) {
		t.Fatalf("N held primitives must produce N finish-me rows: got %d for %d", len(items), len(rows))
	}
	byLead := flLeadKeys(items)
	for _, e := range rows {
		item, ok := byLead[e.LeadKey]
		if !ok {
			t.Fatalf("held primitive %q has no finish-me row: %+v", e.LeadKey, items)
		}
		if item.Kind != yieldQueueKindConversionPressure || !item.FinishMe || item.Stage != string(learning.StagePrimitive) {
			t.Errorf("%s: row is not a typed finish-me conversion row: %+v", e.LeadKey, item)
		}
		if item.FinishVictim != e.ComponentClass {
			t.Errorf("%s: finish victim = %q, want %q", e.LeadKey, item.FinishVictim, e.ComponentClass)
		}
		if !strings.HasPrefix(item.RequiredArtifact, yieldNextConversionRequiredArtifact) || item.RejectIf != yieldNextConversionRejectIf {
			t.Errorf("%s: row must carry (at least) the shared distinct-victim conversion contract as its prefix: required=%q reject=%q", e.LeadKey, item.RequiredArtifact, item.RejectIf)
		}
		cc := item.ConversionContract
		if cc == nil || cc.Consumer != e.ComponentClass || cc.TrustedField != e.Primitive || cc.Observer == "" || cc.TriggerCommand == "" || cc.RejectIf != yieldNextConversionRejectIf {
			t.Errorf("%s: conversion contract must name the victim, the primitive and the observer: %+v", e.LeadKey, cc)
		}
		if !strings.Contains(item.NextCommand, "workspace -lead "+e.LeadKey) {
			t.Errorf("%s: next command must open the lead workspace: %q", e.LeadKey, item.NextCommand)
		}
		if !strings.Contains(item.Why, e.ComponentClass) {
			t.Errorf("%s: why must name the candidate victim: %q", e.LeadKey, item.Why)
		}
		if SuppressDiscoveryKind(item.Kind, true) || packageReadyBlockingItem(item) {
			t.Errorf("%s: finish-me rows are conversion work: never discovery-suppressed, never package-ready blocking without a package: %+v", e.LeadKey, item)
		}
	}
}

func TestFinishingLaneRowsAreBounded(t *testing.T) {
	flFixture(t)
	// Healthy funnel (fewer held primitives than the cliff floor): standing presence only.
	healthy := yieldNextFromFinishingLane(flOpts(flHeld(finishingCliffMinPrimitives - 1)))
	if len(healthy) != finishingLaneBaseRows {
		t.Fatalf("healthy funnel must emit exactly the standing presence %d, got %d", finishingLaneBaseRows, len(healthy))
	}
	// Large cliff (506 vs 5 in miniature): raised to the hard bound, never beyond it.
	cliff := flHeld(40)
	// artifact rung WITH a victim: past the victim rung, so NOT served by the widening either.
	for i := 0; i < 2; i++ {
		cliff = append(cliff, flEscalation(fmt.Sprintf("artifact-with-victim-%d", i), func(e *learning.Escalation) { e.Stage = learning.StageArtifact }))
	}
	// artifact rung with NO victim (mis-stamped reached primitive): eligible, but still inside the bound.
	for i := 0; i < 2; i++ {
		cliff = append(cliff, flEscalation(fmt.Sprintf("artifact-mis-stamped-%d", i), func(e *learning.Escalation) {
			e.Stage, e.ComponentClass = learning.StageArtifact, ""
		}))
	}
	rows := yieldNextFromFinishingLane(flOpts(cliff))
	if len(rows) != finishingLaneCliffRows {
		t.Fatalf("cliff must emit exactly the hard bound %d, got %d", finishingLaneCliffRows, len(rows))
	}
	for _, item := range rows {
		if strings.HasPrefix(item.LeadKey, "artifact-with-victim-") {
			t.Fatalf("an artifact rung that already recorded a victim is not a finish-me row, got %+v", item)
		}
	}
}

func TestFinishingLaneRanksNamedVictimsFirstThenFreshest(t *testing.T) {
	flFixture(t)
	rows := []learning.Escalation{
		flEscalation("unnamed-fresh", func(e *learning.Escalation) { e.ComponentClass = "" }),
		flEscalation("named-stale", func(e *learning.Escalation) { e.AttemptsSinceProgress = 6 }),
		flEscalation("named-fresh"),
	}
	items := yieldNextFromFinishingLane(flOpts(rows))
	if len(items) != 3 {
		t.Fatalf("want 3 rows, got %+v", items)
	}
	got := []string{items[0].LeadKey, items[1].LeadKey, items[2].LeadKey}
	want := []string{"named-fresh", "named-stale", "unnamed-fresh"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("order = %v, want named victims first, fresher before staler: %v", got, want)
	}
	if items[0].Priority <= items[1].Priority {
		t.Fatalf("a no-progress attempt must lower Priority so fresher reached primitives rotate ahead: %d vs %d", items[0].Priority, items[1].Priority)
	}
}

// The held set is selected by TYPED runtime-positive signals, never by what a note says.
func TestFinishingLaneSelectsByTypedRuntimePositiveSignal(t *testing.T) {
	flFixture(t)
	evFile := filepath.Join(t.TempDir(), "evidence.txt")
	if err := os.WriteFile(evFile, []byte("crash"), 0o644); err != nil {
		t.Fatal(err)
	}
	untyped := func(e *learning.Escalation) {
		e.Primitive, e.Boundary = "", ""
		e.Evidence = "RUNTIME-CONFIRMED primitive fired, controlled write reached victim"
		e.NextMutation = "RUNTIME-CONFIRMED: capture the artifact"
	}
	cases := []struct {
		name    string
		mutate  func(*learning.Escalation)
		outcome *learning.OutcomeEvent
		want    bool
	}{
		{"typed primitive with on-disk evidence", func(e *learning.Escalation) { e.Boundary, e.Evidence = "", evFile }, nil, true},
		{"typed primitive with missing evidence file is unevidenced", func(e *learning.Escalation) { e.Boundary, e.Evidence = "", "/nonexistent/ips.ips" }, nil, false},
		{"typed primitive with no evidence is unevidenced", func(e *learning.Escalation) { e.Boundary, e.Evidence = "", "" }, nil, false},
		{"typed boundary on the row", func(e *learning.Escalation) { e.Primitive = "" }, nil, true},
		{"prose-only claim is not a signal", untyped, nil, false},
		{"hold outcome with typed primitive and boundary", untyped, &learning.OutcomeEvent{Outcome: "hold", Primitive: "oob-read", Boundary: "xpc"}, true},
		{"hold outcome with only prose", untyped, &learning.OutcomeEvent{Outcome: "hold", Note: "RUNTIME-CONFIRMED primitive fired"}, false},
		{"converted outcome", untyped, &learning.OutcomeEvent{Outcome: "parsed", Converted: true}, true},
		{"captured crash verdict", untyped, &learning.OutcomeEvent{Outcome: "crashed", CrashVerdict: "controlled-write-candidate"}, true},
		{"distinct-victim exfil sink", untyped, &learning.OutcomeEvent{Outcome: "leaked", ExfilSink: "daemon-response"}, true},
		{"exfil sink none", untyped, &learning.OutcomeEvent{Outcome: "leaked", ExfilSink: learning.ExfilSinkNone}, false},
		{"unknown exfil sink fails closed", untyped, &learning.OutcomeEvent{Outcome: "leaked", ExfilSink: "made-up-sink"}, false},
		{"pre-target-blocked hold never exercised the primitive", untyped, &learning.OutcomeEvent{Outcome: "hold", Primitive: "oob-read", Boundary: "xpc", PreTargetBlockedSet: true, PreTargetBlocked: true}, false},
	}
	for _, tc := range cases {
		e := flEscalation("signal-lead", tc.mutate)
		opts := flOpts([]learning.Escalation{e})
		if tc.outcome != nil {
			ev := *tc.outcome
			ev.Lead = "signal-lead"
			opts.chainOutcomes = []learning.OutcomeEvent{ev}
		}
		got := len(yieldNextFromFinishingLane(opts)) == 1
		if got != tc.want {
			t.Errorf("%s: selected = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestFinishingLaneHonoursTypedHolds(t *testing.T) {
	dir := flFixture(t)
	now := time.Now().Unix()
	writeStandingProtectionLedgerForTest(t, filepath.Join(dir, "submitted_surfaces.json"), "submitted-surfaces", "calaccessd forged cadobjectid")
	if !learning.LeaseLead("leased-lead", "other-worker", 600) {
		t.Fatal("could not lease fixture lead")
	}

	rows := []learning.Escalation{
		flEscalation("ok-lead"),
		flEscalation("artifact-stage", func(e *learning.Escalation) { e.Stage = learning.StageArtifact }),
		flEscalation("walled-status", func(e *learning.Escalation) { e.Status = learning.StatusWalled }),
		flEscalation("captured-status", func(e *learning.Escalation) { e.Status = learning.StatusCaptured }),
		flEscalation("resource-blocked", func(e *learning.Escalation) { e.ResourceBlockerSubtype = "tart-vm" }),
		flEscalation("tool-contract-broken", func(e *learning.Escalation) { e.ToolContractBrokenUnix = now }),
		flEscalation("pre-target-blocked", func(e *learning.Escalation) { e.PreTargetBlockedSet, e.PreTargetBlocked = true, true }),
		// A zero-progress park requires a persistent resource subtype, so it is always also a resource-blocked
		// row: the clauses overlap by construction. It is listed to pin the typed park state itself.
		flEscalation("zero-progress-park", func(e *learning.Escalation) {
			e.PreTargetBlockedSet, e.PreTargetBlocked, e.ResourceBlockerSubtype = true, true, "tart-vm"
			e.AttemptsSinceProgress = learning.EscalationParkAfter()
		}),
		// A stale no-progress cooldown is the ONE OVERRIDABLE lease block, so the lane serves it (see
		// TestFinishingLaneServesCooledPrimitive); it is listed here against the HARD holds below.
		flEscalation("stale-cooldown", func(e *learning.Escalation) { e.AttemptsSinceProgress, e.LastAttemptUnix = 20, now-60 }),
		flEscalation("leased-lead"),
		flEscalation("walled-twin"),
		flEscalation("finish-calaccessd-forged-cadobjectid-write"),
		flEscalation("suppressed-by-feedback"),
	}
	opts := flOpts(rows, func(o *yieldNextOptions) {
		o.walledEscalations = []learning.Escalation{{LeadKey: "walled-twin", Status: learning.StatusWalled, WallReason: "root-caused hard wall"}}
		o.feedback = []learning.FeedbackRecord{{
			Kind: "observation", Lead: "suppressed-by-feedback", Outcome: "wall", FailureClass: "no-distinct-victim", NextAction: "suppress", Unix: now,
		}}
	})
	// Only rows free of a HARD typed hold may be served. stale-cooldown is excluded from that set on
	// purpose: its block is overridable, so the lane serves it (the hunter's own no-progress cooldown
	// throttles the actual re-lease).
	items := yieldNextFromFinishingLane(opts)
	got := flLeadKeys(items)
	for _, want := range []string{"ok-lead", "stale-cooldown"} {
		if _, ok := got[want]; !ok {
			t.Fatalf("%s must be served: %v", want, yieldNextKindsForTest(items))
		}
	}
	if len(items) != 2 {
		t.Fatalf("only the rows free of a hard typed hold may be served; got %v", yieldNextKindsForTest(items))
	}
	for _, held := range []string{
		"artifact-stage", "walled-status", "captured-status", "resource-blocked", "tool-contract-broken",
		"pre-target-blocked", "zero-progress-park", "leased-lead", "walled-twin",
		"finish-calaccessd-forged-cadobjectid-write", "suppressed-by-feedback",
	} {
		if _, ok := got[held]; ok {
			t.Fatalf("%s carries a hard typed hold and must not be served: %v", held, yieldNextKindsForTest(items))
		}
	}
}

// TestFinishingLaneServesCooledPrimitive pins the SECOND dropout of the only lane that drains the
// primitive -> artifact cliff. escalationImmediatelyEligible (and thus rankedEscalationCandidates /
// NextEscalation) refuses a STUCK primitive while its stale no-progress cooldown is running, and
// finishingLaneHeld mirrored that clause -- so the lane withheld exactly the rows it exists to serve.
//
// But the stale cooldown is the ONE overridable lease block (escalationLeaseBlockReason returns
// overridable=true for it; EscalationHardLeaseBlocks excludes it), the hunter always leases with
// -override-new-method, and the hunter has its OWN independent no-progress cooldown
// (modelNoProgressCooldown) that defers a lead it just worked. So the cooldown is a re-attempt
// THROTTLE, not a "do not surface" gate: withholding it here made the lane emit 1 of 4 held
// primitives (live 2026-10-27: 3 open primitives at asp 16-20 sat cooled, only billboard escaped).
//
// Measured live 2026-10-27: 4 open primitives, 3 cooled -> finishing lane emitted 1 row, 0 in the
// served -n 8 -autonomous window.
func TestFinishingLaneServesCooledPrimitive(t *testing.T) {
	flFixture(t)
	now := time.Now().Unix()
	// asp 20 is past staleAttemptThreshold(8); base primitive cooldown is 3h, so 60s elapsed is cooled.
	cooled := flEscalation("cooled-primitive", func(e *learning.Escalation) {
		e.AttemptsSinceProgress, e.LastAttemptUnix = 20, now-60
	})
	unblocked := flEscalation("unblocked-primitive")
	items := yieldNextFromFinishingLane(flOpts([]learning.Escalation{cooled, unblocked}))
	got := flLeadKeys(items)
	if _, ok := got["cooled-primitive"]; !ok {
		t.Fatalf("a cooled reached primitive must be SERVED by the finishing lane, not withheld: %v", yieldNextKindsForTest(items))
	}
	if _, ok := got["unblocked-primitive"]; !ok {
		t.Fatalf("the unblocked primitive must still be served: %v", yieldNextKindsForTest(items))
	}
	if got["cooled-primitive"].Status != "" {
		t.Fatalf("a served cooled row must carry no front-blocking status (cooled-no-progress is in HUNTER_DEFERRED_YIELD_STATUSES and would be skipped): %q", got["cooled-primitive"].Status)
	}
	// Ordering: equal victim, so the freshly-progressed row sorts first (lower no-progress penalty).
	if items[0].LeadKey != "unblocked-primitive" {
		t.Fatalf("freshest primitive must rank first, got %v", yieldNextKindsForTest(items))
	}
}

func TestFinishingLaneRespectsResourceDeltaPark(t *testing.T) {
	flFixture(t)
	now := time.Now().Unix()
	blocked := flEscalation("awaiting-resource")
	opts := flOpts([]learning.Escalation{blocked, flEscalation("free-lead")}, func(o *yieldNextOptions) {
		o.feedback = []learning.FeedbackRecord{{
			ID: "obs-1", Kind: "observation", Lead: "awaiting-resource", Outcome: "hold",
			FailureClass: "transient-infra", FailureSubtype: "tart-vm", NextAction: "retry-later", Unix: now,
		}}
	})
	items := yieldNextFromFinishingLane(opts)
	if len(items) != 1 || items[0].LeadKey != "free-lead" {
		t.Fatalf("a lead parked on a typed resource absence must wait for the resource delta, not be re-served: %+v", items)
	}
}

func TestFinishingLaneCollapsesAliasTwins(t *testing.T) {
	flFixture(t)
	rows := []learning.Escalation{
		flEscalation("yield:twin-lead", func(e *learning.Escalation) { e.ComponentClass = "yield-twin-victim" }),
		flEscalation("twin-lead", func(e *learning.Escalation) { e.ComponentClass = "plain-twin-victim" }),
		flEscalation("yield:yield:deep-twin"),
		flEscalation("deep-twin"),
	}
	items := yieldNextFromFinishingLane(flOpts(rows))
	if len(items) != 2 {
		t.Fatalf("alias twins must collapse to one row per lead, got %d: %+v", len(items), items)
	}
	byLead := flLeadKeys(items)
	if got := byLead["twin-lead"].FinishVictim; got != "plain-twin-victim" {
		t.Fatalf("the plain (non-yield:) twin is the one NextEscalation would lease; got victim %q", got)
	}
	if _, ok := byLead["deep-twin"]; !ok {
		t.Fatalf("yield:yield: prefixes must fold too: %+v", items)
	}
}

func TestFinishingLaneVictimIsTypedAndOptional(t *testing.T) {
	flFixture(t)
	rows := []learning.Escalation{
		flEscalation("consumer-wins", func(e *learning.Escalation) {
			e.ExploitStage = &learning.ExploitStageContract{NextConsumer: "QuickLookThumbnailsAgent"}
		}),
		flEscalation("no-victim", func(e *learning.Escalation) { e.ComponentClass = "" }),
		// The attacker-side surface and the delivery boundary are not victims.
		flEscalation("surface-only", func(e *learning.Escalation) {
			e.ComponentClass = ""
			e.Surface = "ImageIO parser"
			e.Boundary = "ImageIO"
		}),
	}
	items := flLeadKeys(yieldNextFromFinishingLane(flOpts(rows)))
	if got := items["consumer-wins"].FinishVictim; got != "QuickLookThumbnailsAgent" {
		t.Fatalf("exploit-stage next consumer must be the victim, got %q", got)
	}
	for _, lead := range []string{"no-victim", "surface-only"} {
		item, ok := items[lead]
		if !ok || !item.FinishMe || item.FinishVictim != "" {
			t.Fatalf("%s: a primitive with no typed victim stays queued as finish-me with an empty victim, got %+v", lead, item)
		}
		if yieldNextFinishMeWork(item) {
			t.Fatalf("%s: no named victim => no finish-me bonus", lead)
		}
		if !strings.Contains(item.Why, "no candidate victim") {
			t.Fatalf("%s: the row must tell the hunter the victim is still to be identified: %q", lead, item.Why)
		}
	}
}

func TestFinishingLaneRoutesToMatchedYieldLane(t *testing.T) {
	dir := flFixture(t)
	writeTestFile(t, filepath.Join(dir, "lanes.json"), `{"version":1,"updated_at":"2026-10-22","sources":[],"lanes":[{
  "id":"sandbox-tcc-sensitive-data-lane","title":"Sandbox TCC data","scope":"macOS","reward_ceiling_usd":100000,
  "skill":"sandbox-tcc-bypass","match_any":["calaccessd","tcc"],"required_artifacts":["protected bytes"],"next_upgrade":"protected bytes"}]}`)
	writeTestFile(t, filepath.Join(dir, "chain.json"), `{"version":1,"nodes":[{
  "lead_key":"routed-lead","surface":"calaccessd tcc","strategy":"conversion","stage":"sandbox-data-primitive","artifact":"hold",
  "current_tier":"C","target_tier":"B","reward_ceiling_usd":100000,"next_upgrade":"protected bytes","status":"open","source":"manual"}]}`)
	items := flLeadKeys(yieldNextFromFinishingLane(flOpts([]learning.Escalation{
		flEscalation("routed-lead"),
		flEscalation("lane-less-lead"),
	})))

	routed := items["routed-lead"]
	if !strings.Contains(routed.NextCommand, "yield-plan harness -lane sandbox-tcc-sensitive-data-lane") ||
		routed.Skill != "sandbox-tcc-bypass" || routed.RewardCeilingUSD != 100000 {
		t.Fatalf("a primitive matching a yield lane must route to its harness, skill and ceiling: %+v", routed)
	}
	laneless, ok := items["lane-less-lead"]
	if !ok {
		t.Fatal("lane keyword coverage must never be able to hide a held primitive")
	}
	if !strings.Contains(laneless.NextCommand, "yield-plan for -text") || laneless.Skill != finishingLaneDefaultSkill {
		t.Fatalf("a lane-less primitive routes through yield-plan for + the default conversion skill: %+v", laneless)
	}
}

func TestFinishingLaneProducerIsScheduledAheadOfTheAdvisoryTail(t *testing.T) {
	if got := yieldNextProducerDeadlinePriority(yieldNextFinishingLaneProducer); got >= yieldNextProducerTailPriority {
		t.Fatalf("the finishing lane must not sit in the starved tail: priority %d", got)
	}
	if got := yieldNextProducerDeadlinePriority(yieldQueueKindConversionPressure); got != yieldNextProducerTailPriority {
		t.Fatalf("the legacy conversion-pressure producer keeps its tail priority, got %d", got)
	}
	producers := []yieldNextProducer{{name: "chain-bridges"}, {name: yieldNextFinishingLaneProducer}, {name: "memunsafe-radar"}, {name: "packages"}}
	for rotation := 0; rotation < 4; rotation++ {
		order := yieldNextProducerRunOrder(producers, 25*time.Second, rotation)
		pos := map[string]int{}
		for i, idx := range order {
			pos[producers[idx].name] = i
		}
		if pos["packages"] != 0 || pos[yieldNextFinishingLaneProducer] != 1 {
			t.Fatalf("rotation %d: finishing lane must run right behind packages under a deadline, order=%v", rotation, pos)
		}
	}
}

// --- scoring ---------------------------------------------------------------------------------------

func flFinishMeRow(mutate ...func(*yieldNextItem)) yieldNextItem {
	item := yieldNextItem{
		Kind: yieldQueueKindConversionPressure, Priority: 140, LeadKey: "finish-row", Stage: "primitive",
		FinishMe: true, FinishVictim: "QuickLookThumbnailsAgent", NextCommand: "./bin/appleworm-mem workspace -lead finish-row -json",
	}
	for _, m := range mutate {
		m(&item)
	}
	return item
}

func TestFinishMeBonusMatchesBreadthContinuation(t *testing.T) {
	// Both are untyped constants, so assert them separately: vet folds `a != b || a != 135` to a no-op.
	const continuationBonus = yieldNextRuntimeMutationContinuationBonus
	if yieldNextFinishMeBonus < continuationBonus {
		t.Fatalf("finish-me must be at least comparable to breadth continuation, got +%d vs +%d", yieldNextFinishMeBonus, continuationBonus)
	}
	if got := yieldNextActionabilityScore(yieldNextItem{Kind: yieldQueueKindVariantMutation, Priority: 100,
		ExecutionIntent: &yieldExecutionIntent{Kind: "apple-cve-variant-mutation", LeadKey: "cve-lead"}, NextCommand: "x", RewardCeilingUSD: 100000}) -
		yieldNextActionabilityScore(yieldNextItem{Kind: yieldQueueKindVariantMutation, Priority: 100, NextCommand: "x", RewardCeilingUSD: 100000}); got < continuationBonus {
		t.Fatalf("fixture must reproduce the continuation bonus the finish-me bonus is defined against: delta=%d", got)
	}
	named := flFinishMeRow()
	plain := flFinishMeRow(func(i *yieldNextItem) { i.FinishMe = false })
	if delta := yieldNextActionabilityScore(named) - yieldNextActionabilityScore(plain); delta != yieldNextFinishMeBonus {
		t.Fatalf("a named-victim finish-me row must earn exactly the bonus: delta=%d want %d", delta, yieldNextFinishMeBonus)
	}
	for name, row := range map[string]yieldNextItem{
		"no named victim":  flFinishMeRow(func(i *yieldNextItem) { i.FinishVictim = "  " }),
		"blocked status":   flFinishMeRow(func(i *yieldNextItem) { i.Status = "cooled-no-progress" }),
		"hardware gated":   flFinishMeRow(func(i *yieldNextItem) { i.HardwareGated = true }),
		"not conversion":   flFinishMeRow(func(i *yieldNextItem) { i.Kind = yieldQueueKindHighRewardLead }),
		"prose imitation":  flFinishMeRow(func(i *yieldNextItem) { i.FinishMe = false; i.Why = "finish-me: reached primitive, candidate victim X" }),
		"typed marker off": flFinishMeRow(func(i *yieldNextItem) { i.FinishMe = false }),
	} {
		if yieldNextFinishMeWork(row) {
			t.Errorf("%s must not earn the finish-me bonus: %+v", name, row)
		}
	}
}

// Before the fix a reached primitive scored +8 (the shared chain-upgrade/conversion-pressure case) and
// lost to every fresh breadth lead. A named-victim finish-me row must now outrank one, and sorting must agree.
func TestFinishMeRowWithNamedVictimOutscoresFreshBreadthLead(t *testing.T) {
	// A realistic fresh breadth lead, shaped like yieldNextItemForBountyRow output for a $2M ceiling.
	breadth := yieldNextItem{
		Kind: yieldQueueKindHighRewardLead, Priority: 70 + rewardPriority(2000000) + 30, LeadKey: "research-intel-fresh-breadth",
		CueID: "fresh-breadth", RewardCeilingUSD: 2000000, NextCommand: "./bin/appleworm-mem workspace -lead fresh-breadth -json",
	}
	named := flFinishMeRow()
	unnamed := flFinishMeRow(func(i *yieldNextItem) { i.FinishVictim = "" })
	if yieldNextActionabilityScore(named) <= yieldNextActionabilityScore(breadth) {
		t.Fatalf("a reached primitive with a named victim must outscore a fresh breadth lead: finish-me=%d breadth=%d",
			yieldNextActionabilityScore(named), yieldNextActionabilityScore(breadth))
	}
	if !yieldNextItemRanksAhead(named, breadth) || yieldNextItemRanksAhead(breadth, named) {
		t.Fatal("named-victim finish-me row must rank ahead of the fresh breadth lead, not the reverse")
	}
	// Documents the old +8 behaviour: without a named victim the row is queued but does not jump breadth.
	if yieldNextItemRanksAhead(unnamed, breadth) {
		t.Fatalf("a finish-me row with no named victim must not jump fresh breadth: unnamed=%d breadth=%d",
			yieldNextActionabilityScore(unnamed), yieldNextActionabilityScore(breadth))
	}
	items := []yieldNextItem{breadth, unnamed, named}
	sortYieldNextItems(items)
	if items[0].FinishVictim == "" || !items[0].FinishMe {
		t.Fatalf("sorted queue must lead with the named-victim finish-me row: %+v", items)
	}
}

// The same sort -> dedupe -> diversify tail yieldNextItems runs, fed a REAL fresh breadth row built by the
// bounty producer plus the lane's rows. A named-victim finish-me row must come out ahead of the breadth row;
// before the fix a reached primitive scored +8 and sat behind it.
func TestFinishMeRowsLeadTheFinalQueueAheadOfFreshBreadth(t *testing.T) {
	flFixture(t)
	cue := intelligence.ResearchIntelCue{
		ID: "browser-webcontent-sandbox-escape-reward-lane", Title: "Browser WebContent sandbox escape reward lane",
		Status: "open", Priority: 95, Component: "Safari WebKit WebContent GPUProcess",
		Boundary: "malicious webpage to WebContent to GPUProcess broker", BugClass: "browser-sandbox-escape",
		Primitive: "IPC lifetime confusion", AttackerModel: "malicious webpage", Preconditions: "stock SIP-on macOS",
		HarnessIdea: "Safari stock victim trigger", ArtifactRequirement: "Safari/WebContent victim-side sandbox escape artifact",
		RejectionRisk: "public cue only",
	}
	breadth := yieldNextItemForBountyRow(bountyRankRow{
		LeadKey: cue.LeadKey(), CueID: cue.ID, Title: cue.Title, Component: cue.Component, BugClass: cue.BugClass,
		MaxRewardUSD: 1000000, ExpectedValue: 123456, BountyTier: "A", NextUpgrade: "sandbox escape side effect",
		RequiredArtifact: "fallback Gate-0 artifact",
		LeaseCommand:     "./bin/appleworm-mem lease -key research-intel-browser-webcontent-sandbox-escape-reward-lane -surface 'Safari WebKit' -strategy bounty-ranked -class browser-sandbox-escape -method exploit-escalation -location 'Safari WebKit'",
	}, cue)
	if breadth.Kind != yieldQueueKindHighRewardLead {
		t.Fatalf("fixture must produce a fresh high-reward-lead breadth row, got %+v", breadth)
	}
	finish := yieldNextFromFinishingLane(flOpts(flHeld(4)))
	if len(finish) != 4 {
		t.Fatalf("fixture must produce 4 finish-me rows, got %d", len(finish))
	}

	items := append([]yieldNextItem{breadth}, finish...)
	sortYieldNextItems(items)
	items = dedupeYieldNextItems(items)
	items = diversifyYieldNextItems(items, 20)

	if !items[0].FinishMe {
		t.Fatalf("a named-victim finish-me row must lead the final queue, not fresh breadth: %+v", items[0])
	}
	firstBreadth := -1
	finishBefore := 0
	for i, item := range items {
		if item.Kind == yieldQueueKindHighRewardLead {
			firstBreadth = i
			break
		}
		if item.FinishMe {
			finishBefore++
		}
	}
	if firstBreadth < 0 || finishBefore == 0 {
		t.Fatalf("expected finish-me rows ahead of the breadth row, breadth at %d with %d finish-me rows before it: %+v", firstBreadth, finishBefore, items)
	}
	if got := countYieldItems(items, func(item yieldNextItem) bool { return item.FinishMe }); got != 4 {
		t.Fatalf("no finish-me row may be lost by the diversify tail, got %d of 4", got)
	}
}

// --- realized-verdict term (Go half of the verdict feed) ----------------------------------------------

func TestYieldNextVerdictTermPromotesRealizedClass(t *testing.T) {
	flUseVerdictFactors(t, map[string]float64{"race-toctou": 1.3})
	paid := yieldNextItem{Kind: yieldQueueKindHighRewardLead, Priority: 100, LeadKey: "lead-a", Skill: "race-toctou"}
	other := yieldNextItem{Kind: yieldQueueKindHighRewardLead, Priority: 100, LeadKey: "lead-b", Skill: "auth-bypass"}
	if got := yieldNextVerdictScoreTerm(paid); got != 30 {
		t.Fatalf("factor 1.3 must add +30, got %d", got)
	}
	if got := yieldNextVerdictScoreTerm(other); got != 0 {
		t.Fatalf("a class with no verdict history must stay neutral, got %d", got)
	}
	if delta := yieldNextActionabilityScore(paid) - yieldNextActionabilityScore(other); delta != 30 {
		t.Fatalf("score delta between otherwise-equal rows = %d, want the verdict term 30", delta)
	}
	if !yieldNextItemRanksAhead(paid, other) || yieldNextItemRanksAhead(other, paid) {
		t.Fatal("realized accepts must reorder Go-side selection between otherwise-equal rows")
	}
}

func TestYieldNextVerdictTermIsTwoSidedAndSkipsBlockedRows(t *testing.T) {
	factors := map[string]float64{"race-toctou": 1.6, "auth-bypass": 0.5}
	flUseVerdictFactors(t, factors)
	base := yieldNextItem{Kind: yieldQueueKindHighRewardLead, Priority: 100, LeadKey: "lead", Skill: "race-toctou"}
	if got := yieldNextVerdictScoreTerm(base); got != 60 {
		t.Fatalf("the 1.6 ceiling must add +60, got %d", got)
	}
	if got := yieldNextVerdictScoreTerm(yieldNextItem{Skill: "auth-bypass", LeadKey: "x"}); got != -50 {
		t.Fatalf("the 0.5 demote floor must subtract 50, got %d", got)
	}
	plainScore := func(item yieldNextItem) int {
		flUseVerdictFactors(t, map[string]float64{})
		defer flUseVerdictFactors(t, factors)
		return yieldNextActionabilityScore(item)
	}
	for _, skill := range []string{"race-toctou", "auth-bypass"} {
		for name, mutate := range map[string]func(*yieldNextItem){
			"front-blocked":  func(i *yieldNextItem) { i.Status = "cooled-no-progress" },
			"hardware-gated": func(i *yieldNextItem) { i.HardwareGated = true },
			"known-wall":     func(i *yieldNextItem) { i.Kind = "known-wall" },
		} {
			row := base
			row.Skill = skill
			mutate(&row)
			if got, want := yieldNextActionabilityScore(row), plainScore(row); got != want {
				t.Errorf("%s/%s: the verdict term must not move a blocked row (score %d, neutral %d)", skill, name, got, want)
			}
		}
	}
}

// The selection term was written (372f30f7) against the promote-only VerdictRealizedFactor while b14384cc made
// that factor two-sided on a parallel branch. After the merge it clamped every factor below 1.0 to zero, so the
// bounty, coverage and hot-target rankers demoted a class Apple keeps rejecting while the yield plan the hunter
// is served from still ranked it like a never-tried class: a struck row one priority point up beat a paid one.
func TestYieldNextVerdictTermDemotesAStruckClassAtSelection(t *testing.T) {
	flUseVerdictFactors(t, map[string]float64{"race-toctou": 0.55, "auth-bypass": 1.1})
	struck := yieldNextItem{Kind: yieldQueueKindHighRewardLead, Priority: 111, LeadKey: "lead-a", Skill: "race-toctou"}
	paid := yieldNextItem{Kind: yieldQueueKindHighRewardLead, Priority: 100, LeadKey: "lead-b", Skill: "auth-bypass"}
	if got := yieldNextVerdictScoreTerm(struck); got != -45 {
		t.Fatalf("factor 0.55 must subtract 45, got %d", got)
	}
	if !yieldNextItemRanksAhead(paid, struck) || yieldNextItemRanksAhead(struck, paid) {
		t.Fatalf("a paid class must outrank a struck class a few priority points up: struck score %d, paid score %d",
			yieldNextActionabilityScore(struck), yieldNextActionabilityScore(paid))
	}
}

func TestYieldNextVerdictTermUsesRealLedger(t *testing.T) {
	dir := t.TempDir()
	learning.SetDataRoot(dir)
	t.Cleanup(func() { learning.SetDataRoot("data/learning") })
	old := yieldNextVerdictFactorFor
	yieldNextVerdictFactorFor = yieldNextVerdictFactorProduction
	flResetVerdictFactorCache()
	t.Cleanup(func() { yieldNextVerdictFactorFor = old; flResetVerdictFactorCache() })

	item := yieldNextItem{Kind: yieldQueueKindHighRewardLead, Priority: 100, LeadKey: "lead", Skill: "race-toctou"}
	if got := yieldNextVerdictScoreTerm(item); got != 0 {
		t.Fatalf("an empty verdict ledger leaves every ordering unchanged, got %d", got)
	}
	learning.RecordVerdict(learning.AppleVerdict{Ticket: "OE9000000000063", Surface: "toctou race fixture", Class: "race-toctou", Status: "paid", Tier: "A", USD: 50000})
	flResetVerdictFactorCache()
	want := int(float64(learning.VerdictRealizedFactor("race-toctou")-1.0)*yieldNextVerdictScoreWeight + 0.5)
	if want <= 0 {
		t.Fatalf("fixture must produce a promotion, factor=%v", learning.VerdictRealizedFactor("race-toctou"))
	}
	if got := yieldNextVerdictScoreTerm(item); got != want {
		t.Fatalf("a paid verdict must reach the Go selector through learning.VerdictRealizedFactor: term=%d want %d", got, want)
	}

	// Three unanswered rejects and nothing accepted is the demote the bounty ranker already applies.
	struck := yieldNextItem{Kind: yieldQueueKindHighRewardLead, Priority: 100, LeadKey: "lead-s", Skill: "auth-bypass"}
	for i, ticket := range []string{"OE9000000000065", "OE9000000000066", "OE9000000000067"} {
		learning.RecordVerdict(learning.AppleVerdict{Ticket: ticket, Surface: fmt.Sprintf("auth fixture %d", i), Class: "auth-bypass", Status: "rejected"})
	}
	flResetVerdictFactorCache()
	factor := learning.VerdictRealizedFactor("auth-bypass")
	if factor >= 1.0 {
		t.Fatalf("fixture must produce a demotion, factor=%v", factor)
	}
	if got, want := yieldNextVerdictScoreTerm(struck), int(math.Round((factor-1.0)*yieldNextVerdictScoreWeight)); got != want || got >= 0 {
		t.Fatalf("a struck class must reach the Go selector as a demotion: term=%d want %d", got, want)
	}
}

func TestYieldNextVerdictFactorIsMemoizedPerClass(t *testing.T) {
	calls := map[string]int{}
	old := yieldNextVerdictFactorFor
	yieldNextVerdictFactorFor = func(class string) float64 { calls[class]++; return 1.2 }
	flResetVerdictFactorCache()
	t.Cleanup(func() { yieldNextVerdictFactorFor = old; flResetVerdictFactorCache() })
	item := yieldNextItem{Kind: yieldQueueKindHighRewardLead, Priority: 100, LeadKey: "lead", Skill: "race-toctou"}
	for i := 0; i < 200; i++ {
		yieldNextActionabilityScore(item) // sort comparators call this thousands of times per queue build
	}
	if calls["race-toctou"] != 1 {
		t.Fatalf("the verdict ledger must be read once per class per TTL, not once per comparison: %v", calls)
	}
}

// --- end to end through yieldNextItems ------------------------------------------------------------

// flE2EFixture writes the chain/lane/outcome fixtures of the old self-kill test (one converted outcome in a
// 60-event window) plus an escalation ledger of held primitives.
func flE2EFixture(t *testing.T, held []learning.Escalation) string {
	t.Helper()
	dir := flFixture(t)
	writeTestFile(t, filepath.Join(dir, "lanes.json"), `{
  "version": 1, "updated_at": "2026-07-14", "sources": [],
  "lanes": [{"id": "kernel-control-target-flag", "title": "Kernel Target Flag conversion", "scope": "product",
    "reward_ceiling_usd": 500000, "skill": "pac-dataonly-escalation", "target_flag_required": true,
    "match_any": ["kernel", "controlled write", "target flag"],
    "required_artifacts": ["kernel Target Flag capture in shipping victim"], "next_upgrade": "capture kernel Target Flag"}]
}`)
	writeTestFile(t, filepath.Join(dir, "chain.json"), `{"version": 1, "nodes": [{
  "lead_key": "kernel-controlled-write", "surface": "IOKit kernel controlled write", "strategy": "target flag conversion",
  "stage": "controlled-primitive", "artifact": "controlled write crash", "current_tier": "B", "target_tier": "S",
  "reward_ceiling_usd": 500000, "next_upgrade": "kernel Target Flag capture", "status": "open", "source": "manual",
  "updated_at": "2026-07-14T00:00:00Z"}]}`)
	writeTestFile(t, filepath.Join(dir, "intel.json"), researchIntelFixture(""))
	writeTestFile(t, filepath.Join(dir, "rewards.json"), bountyRewardsFixture(""))
	var rows []string
	for i := 0; i < 60; i++ {
		converted := ""
		if i == 59 {
			converted = `,"converted":true`
		}
		rows = append(rows, fmt.Sprintf(`{"unix":%d,"surface":"artifact-%d","strategy":"hold","outcome":"hold","reward":0.5,"evidence":"work/evidence-%d.txt"%s}`, 1000+i, i, i, converted))
	}
	writeTestFile(t, filepath.Join(dir, "learning", "outcomes.jsonl"), strings.Join(rows, "\n")+"\n")
	flWriteEscalations(t, dir, held)
	return dir
}

func flAssertFinishMeServed(t *testing.T, items []yieldNextItem, held []learning.Escalation, want int) {
	t.Helper()
	byLead := flLeadKeys(items)
	served := 0
	for _, e := range held {
		if item, ok := byLead[e.LeadKey]; ok && item.FinishMe {
			served++
		}
	}
	if served != want {
		t.Fatalf("finish-me rows served = %d, want %d of %d held primitives: %+v", served, want, len(held), items)
	}
}

// The 506 -> 5 scenario in miniature: held primitives, ONE converted outcome in the window. The lane must
// keep draining, the legacy chain-composed row must survive, and a named-victim finish-me row leads.
func TestYieldNextItemsKeepsDrainingPrimitivesAfterConversionLands(t *testing.T) {
	held := flHeld(3)
	flE2EFixture(t, held)

	items := yieldNextItems(yieldNextOptions{Limit: 20, MinReward: 100000, StaleDays: 3, PackageRoot: ""})
	flAssertFinishMeServed(t, items, held, 3)
	if !yieldNextHasLead(items, yieldQueueKindConversionPressure, "kernel-controlled-write") {
		t.Fatalf("the chain-composed conversion row must also survive a landed conversion: %+v", items)
	}
	// Front-window presence, not strict index 0: promoteYieldNextOutputConversionFront deliberately moves a
	// conversion row with a KNOWN >= $100k ceiling (the chain-composed kernel-controlled-write row here)
	// to the very front, and a lane-less finish-me row has no ceiling to qualify by. The requirement is that
	// the lane's rows are not buried; dominance over breadth is pinned by
	// TestFinishMeRowWithNamedVictimOutscoresFreshBreadthLead and TestFinishMeRowsLeadTheFinalQueueAheadOfFreshBreadth.
	front := items
	if len(front) > 3 {
		front = front[:3]
	}
	if countYieldItems(front, func(item yieldNextItem) bool { return item.FinishMe && item.FinishVictim != "" }) == 0 {
		t.Fatalf("a named-victim finish-me row must be in the front window of the queue: %+v", items)
	}
}

func TestYieldNextItemsFinishingLaneSurvivesAutonomousFilters(t *testing.T) {
	old := tartVerificationAvailableForYieldNext
	tartVerificationAvailableForYieldNext = func() (bool, string) { return true, "stubbed available" }
	t.Cleanup(func() { tartVerificationAvailableForYieldNext = old })
	stubHostOSForYieldNext(t, "26.5.2", "25F84")
	held := flHeld(3)
	dir := flE2EFixture(t, held)

	items := yieldNextItems(yieldNextOptions{Limit: 20, MinReward: 100000, StaleDays: 3, PackageRoot: filepath.Join(dir, "submissions"), Autonomous: true})
	flAssertFinishMeServed(t, items, held, 3)
}

func TestYieldNextItemsFinishingLaneRunsUnderDiscoveryFreeze(t *testing.T) {
	now := time.Now().Unix()
	held := flHeld(25)
	// 25 held primitives + 25 never-attempted rows with no typed signal: 50 open, 80% fresh and unattempted.
	rows := append([]learning.Escalation(nil), held...)
	for i := range rows {
		rows[i].Attempts = 0
	}
	for i := 0; i < 25; i++ {
		rows = append(rows, learning.Escalation{
			LeadKey: fmt.Sprintf("untouched-%02d", i), Surface: fmt.Sprintf("untouched surface %02d", i), Stage: learning.StagePrimitive,
			Status: learning.StatusOpen, Evidence: "x", Attempts: 0, OpenedUnix: now - 3600, LastAttemptUnix: now - 3600, LastProgressUnix: now - 3600,
		})
	}
	dir := flE2EFixture(t, rows)
	listed := learning.ListEscalations("open")
	st := DiscoveryBacklogFromEscalations(listed, 0, time.Now())
	if frozen, _ := DiscoveryFrozen(st); !frozen {
		t.Fatalf("fixture must put the backlog under a discovery freeze: %+v", st)
	}
	if !st.PrimitiveArtifactCliff() || st.FinishingLaneRows() != finishingLaneCliffRows {
		t.Fatalf("fixture must reproduce a large primitive -> artifact cliff: %+v", st)
	}
	_ = dir

	items := yieldNextItems(yieldNextOptions{Limit: 30, MinReward: 100000, StaleDays: 3, PackageRoot: ""})
	served := countYieldItems(items, func(item yieldNextItem) bool { return item.FinishMe })
	if served != finishingLaneCliffRows {
		t.Fatalf("under a freeze with a large cliff the finishing lane must still emit its raised bound %d, got %d", finishingLaneCliffRows, served)
	}
	for _, item := range items {
		if SuppressDiscoveryKind(item.Kind, true) {
			t.Fatalf("the freeze must still withhold discovery kinds, but %q survived: %+v", item.Kind, item)
		}
	}
}

// --- reserved slot in the served window ------------------------------------------------------------
//
// Live 2026-10-27 on a5ef3cfe: 4 held primitives produced finish-me rows at rank 29 and 41 of a
// 400-row window, yet they were ABSENT from the `-n 8 -autonomous` window the hunter actually serves
// (yieldNextSummary, PROMPT_YIELD_N=8). The lane with the strongest claim on a cycle -- the only one
// draining the 506 -> 5 primitive -> artifact cliff (discovery_backlog_gate.go) -- was the only
// structural lane with no reserved slot. variant-triage, cve-miss-review and variant-needs-diff all own
// one; without it the conversion lane runs only when an agent happens to name it. APPLEWORM_FINISH_ME_FLOOR
// is that floor: a small reservation, not a pin.

func finishMeFloorRow(i int) yieldNextItem {
	return yieldNextItem{
		Kind: yieldQueueKindConversionPressure, Priority: 85 - i, LeadKey: fmt.Sprintf("finish-me-%02d", i),
		Stage: "primitive", FinishMe: true, FinishVictim: fmt.Sprintf("victim-%02d", i), NextCommand: "x",
	}
}

// finishMeFloorFiller is a fresh high-payout breadth row: its actionability beats a finish-me row
// outright, exactly the live shape where breadth buries a reached primitive.
func finishMeFloorFiller(n int) []yieldNextItem {
	items := make([]yieldNextItem, 0, n)
	for i := 0; i < n; i++ {
		items = append(items, yieldNextItem{
			Kind: yieldQueueKindHighRewardLead, Priority: 200 - i%3, RewardCeilingUSD: 2000000, NextCommand: "x",
			LeadKey: fmt.Sprintf("breadth-lead-%02d", i),
		})
	}
	return items
}

func countFinishMeRows(items []yieldNextItem) int {
	return countYieldItems(items, func(it yieldNextItem) bool { return it.FinishMe })
}

func TestFinishMeFloorRowIsBuriedByBreadthWithoutTheFloor(t *testing.T) {
	items := append(finishMeFloorFiller(24), finishMeFloorRow(0), finishMeFloorRow(1), finishMeFloorRow(2))
	if len(items) <= 8 {
		t.Fatal("fixture must rank the finish-me rows past the 8-row window")
	}
	t.Setenv(yieldNextFinishMeFloorEnv, "0")
	got := diversifyYieldNextItems(items, 8)
	if n := countFinishMeRows(got[:8]); n != 0 {
		t.Fatalf("without the floor a buried finish-me row must not appear in the hunter window: %v", yieldNextKindsForTest(got[:8]))
	}
}

func TestFinishMeFloorServesTheHunterWindow(t *testing.T) {
	t.Setenv(yieldNextFinishMeFloorEnv, "")
	items := append(finishMeFloorFiller(24), finishMeFloorRow(0), finishMeFloorRow(1), finishMeFloorRow(2))
	got := diversifyYieldNextItems(items, 8)
	if n := countFinishMeRows(got[:8]); n < 2 {
		t.Fatalf("the hunter window must carry the finish-me floor, got %d: %v", n, yieldNextKindsForTest(got[:8]))
	}
	// A floor, not a pin: breadth still owns most of the window.
	if n := countYieldItems(got[:8], func(it yieldNextItem) bool { return it.Kind == yieldQueueKindHighRewardLead }); n < 5 {
		t.Fatalf("the finish-me floor must not pin the 8-row window: %v", yieldNextKindsForTest(got[:8]))
	}
	if len(got) != len(items) {
		t.Fatalf("the floor reorders, it must not add or drop rows: %d -> %d", len(items), len(got))
	}
}

func TestFinishMeFloorStarvesNothing(t *testing.T) {
	t.Run("zero finish-me rows leaves the queue untouched", func(t *testing.T) {
		items := finishMeFloorFiller(24)
		t.Setenv(yieldNextFinishMeFloorEnv, "0")
		off := diversifyYieldNextItems(items, 8)
		t.Setenv(yieldNextFinishMeFloorEnv, "2")
		on := diversifyYieldNextItems(items, 8)
		if !reflect.DeepEqual(leadKeysOf(off), leadKeysOf(on)) {
			t.Fatalf("with zero finish-me rows the floor must change nothing:\noff=%v\non =%v", yieldNextKindsForTest(off), yieldNextKindsForTest(on))
		}
	})
	t.Run("a window that already holds the floor is not touched", func(t *testing.T) {
		t.Setenv(yieldNextFinishMeFloorEnv, "2")
		items := []yieldNextItem{finishMeFloorRow(0), finishMeFloorRow(1)}
		items = append(items, finishMeFloorFiller(22)...)
		before := leadKeysOf(items[:8])
		after := reassertYieldNextFinishMeFloor(items, 8)
		if !reflect.DeepEqual(before, leadKeysOf(after[:8])) {
			t.Fatalf("floor already met: the floor pass must be a no-op\nbefore=%v\nafter =%v", before, leadKeysOf(after[:8]))
		}
	})
	t.Run("fewer finish-me rows than the floor pulls what exists", func(t *testing.T) {
		t.Setenv(yieldNextFinishMeFloorEnv, "2")
		items := append(finishMeFloorFiller(24), finishMeFloorRow(0))
		got := diversifyYieldNextItems(items, 8)
		if n := countFinishMeRows(got[:8]); n != 1 {
			t.Fatalf("the single queued finish-me row must be served, got %d: %v", n, yieldNextKindsForTest(got[:8]))
		}
	})
	t.Run("blocked and victimless candidates do not earn the floor", func(t *testing.T) {
		t.Setenv(yieldNextFinishMeFloorEnv, "2")
		blocked := finishMeFloorRow(0)
		blocked.Status = "cooled-no-progress"
		victimless := finishMeFloorRow(1)
		victimless.FinishVictim = ""
		items := append(finishMeFloorFiller(24), blocked, victimless)
		got := diversifyYieldNextItems(items, 8)
		if n := countFinishMeRows(got[:8]); n != 0 {
			t.Fatalf("a front-blocked or victimless finish-me row is not runnable and must not be pulled: %v", yieldNextKindsForTest(got[:8]))
		}
	})
	t.Run("env 0 disables the floor", func(t *testing.T) {
		t.Setenv(yieldNextFinishMeFloorEnv, "0")
		items := append(finishMeFloorFiller(24), finishMeFloorRow(0), finishMeFloorRow(1))
		got := diversifyYieldNextItems(items, 8)
		if n := countFinishMeRows(got[:8]); n != 0 {
			t.Fatalf("APPLEWORM_FINISH_ME_FLOOR=0 must serve no finish-me row: %v", yieldNextKindsForTest(got[:8]))
		}
	})
}

// The finish-me floor and the variant-triage floor must coexist: neither may evict the other.
func TestFinishMeFloorCoexistsWithVariantTriageFloor(t *testing.T) {
	t.Setenv("APPLEWORM_VARIANT_TRIAGE_FLOOR", "")
	t.Setenv(yieldNextFinishMeFloorEnv, "")
	items := append(finishMeFloorFiller(16), triageFloorItem(0), triageFloorItem(1), triageFloorItem(2))
	items = append(items, finishMeFloorRow(0), finishMeFloorRow(1), finishMeFloorRow(2))
	got := diversifyYieldNextItems(items, 12)
	if n := countFinishMeRows(got[:12]); n < 3 {
		t.Fatalf("finish-me floor must survive the triage floor, got %d: %v", n, yieldNextKindsForTest(got[:12]))
	}
	if n := countTriageRows(got[:12]); n < 3 {
		t.Fatalf("triage floor must survive the finish-me floor, got %d: %v", n, yieldNextKindsForTest(got[:12]))
	}
}

func TestFinishMeFloorConfiguration(t *testing.T) {
	// sN is the reserved slot count for a served window of N rows. The live Codex prompt window is
	// APPLEWORM_CODEX_PROMPT_YIELD_N=3 (run-autonomous.sh), so s3/s4 are the decisive columns: before
	// 2026-10-28 the min-window gate was 6 and limit/4 floored to zero, so s3==s4==0 and the only lane
	// draining the primitive -> artifact cliff was OFF at the size the hunter actually serves.
	cases := []struct {
		env             string
		floor           int
		s20, s8, s4, s3 int
	}{
		{env: "", floor: 3, s20: 3, s8: 2, s4: 1, s3: 1},
		{env: "0", floor: 0, s20: 0, s8: 0, s4: 0, s3: 0},
		{env: "2", floor: 2, s20: 2, s8: 2, s4: 1, s3: 1},
		{env: "9", floor: 9, s20: 5, s8: 2, s4: 1, s3: 1},
		{env: "-1", floor: 3, s20: 3, s8: 2, s4: 1, s3: 1},
		{env: "many", floor: 3, s20: 3, s8: 2, s4: 1, s3: 1},
	}
	for _, tc := range cases {
		t.Setenv(yieldNextFinishMeFloorEnv, tc.env)
		if got := yieldNextFinishMeFloor(); got != tc.floor {
			t.Errorf("env %q: floor = %d, want %d", tc.env, got, tc.floor)
		}
		if got := yieldNextFinishMeFloorSlots(20); got != tc.s20 {
			t.Errorf("env %q: slots(20) = %d, want %d", tc.env, got, tc.s20)
		}
		if got := yieldNextFinishMeFloorSlots(8); got != tc.s8 {
			t.Errorf("env %q: slots(8) = %d, want %d", tc.env, got, tc.s8)
		}
		if got := yieldNextFinishMeFloorSlots(4); got != tc.s4 {
			t.Errorf("env %q: slots(4) = %d, want %d (a live-sized window MUST reserve a slot)", tc.env, got, tc.s4)
		}
		if got := yieldNextFinishMeFloorSlots(3); got != tc.s3 {
			t.Errorf("env %q: slots(3) = %d, want %d (the live APPLEWORM_CODEX_PROMPT_YIELD_N window)", tc.env, got, tc.s3)
		}
		if got := yieldNextFinishMeFloorSlots(1); got != 0 {
			t.Errorf("env %q: a one-row window carries no floor, got %d", tc.env, got)
		}
	}
}

// --- mis-stamped artifact rung (the stage-derivation blind spot) -------------------------------------
//
// OpenEscalation / BackfillEscalationsFromFindings stamp StageArtifact by DEFAULT; only the far rarer
// OpenPrimitiveEscalation mints StagePrimitive. A reached primitive that arrived through the default
// path therefore sits on the artifact rung with no distinct-victim artifact, and the lane's bare
// `Stage != StagePrimitive` filter could not see it. Live 2026-10-28: 45 open artifact rows, 11 with a
// typed Primitive/Boundary, 6 with no component class -- 6 reached primitives the only draining lane
// never served. These tests pin the widened held set AND its conservative boundaries.

// TestFinishingLaneServesMisStampedArtifactPrimitive is the RED test for the widening: an artifact-stage
// row carrying a typed primitive and no victim is a reached primitive that needs finishing.
func TestFinishingLaneServesMisStampedArtifactPrimitive(t *testing.T) {
	flFixture(t)
	rows := []learning.Escalation{
		flEscalation("plain-primitive"),
		flEscalation("mis-stamped-artifact", func(e *learning.Escalation) {
			e.Stage = learning.StageArtifact
			e.ComponentClass = "" // reached a primitive, no candidate victim recorded yet
		}),
	}
	items := yieldNextFromFinishingLane(flOpts(rows))
	got := flLeadKeys(items)
	for _, want := range []string{"plain-primitive", "mis-stamped-artifact"} {
		item, ok := got[want]
		if !ok {
			t.Fatalf("%s is a reached primitive needing a distinct-victim artifact and must be served: %v", want, yieldNextKindsForTest(items))
		}
		if !item.FinishMe || item.Kind != yieldQueueKindConversionPressure {
			t.Errorf("%s: widened row must be a typed finish-me conversion row: %+v", want, item)
		}
	}
}

// TestFinishingLaneWideningIsConservative pins the boundary of the widening, so it does not collapse into
// "serve every artifact row" (which would flood the lane and duplicate breadth).
func TestFinishingLaneWideningIsConservative(t *testing.T) {
	flFixture(t)
	rows := []learning.Escalation{
		// half of the fixture: exactly the six shapes that decide eligibility
		flEscalation("nil-primitive-nil-boundary", func(e *learning.Escalation) {
			e.Stage, e.Primitive, e.Boundary, e.ComponentClass = learning.StageArtifact, "", "", ""
		}),
		flEscalation("typed-primitive-no-victim", func(e *learning.Escalation) {
			e.Stage, e.ComponentClass = learning.StageArtifact, ""
		}),
		flEscalation("typed-boundary-only-no-victim", func(e *learning.Escalation) {
			e.Stage, e.Primitive, e.ComponentClass = learning.StageArtifact, "", ""
		}),
		flEscalation("typed-primitive-WITH-victim", func(e *learning.Escalation) {
			e.Stage = learning.StageArtifact // victim set -> left for the separate widening
		}),
		flEscalation("flag-rung-with-victim", func(e *learning.Escalation) { e.Stage = learning.StageFlag }),
	}
	items := yieldNextFromFinishingLane(flOpts(rows))
	got := flLeadKeys(items)
	for _, want := range []string{"typed-primitive-no-victim", "typed-boundary-only-no-victim"} {
		if _, ok := got[want]; !ok {
			t.Errorf("%s must be served (typed primitive/boundary, no victim): %v", want, yieldNextKindsForTest(items))
		}
	}
	for _, want := range []string{"typed-primitive-WITH-victim", "flag-rung-with-victim"} {
		if _, ok := got[want]; ok {
			t.Errorf("%s is past the victim rung and must NOT be served by this widening: %v", want, yieldNextKindsForTest(items))
		}
	}
	// A nil-primitive/nil-boundary artifact row with no victim is NOT a reached primitive: it has no
	// typed runtime-positive signal, so the lane leaves it to breadth.
	if _, ok := got["nil-primitive-nil-boundary"]; ok {
		t.Errorf("an artifact row with no typed primitive/boundary is not a reached primitive: %v", yieldNextKindsForTest(items))
	}
	// A primitive-STAGE row with no typed primitive/boundary but a runtime-positive OUTCOME is still
	// served (that is the pre-existing held-set path, unchanged by the widening).
	opts := flOpts(append(rows, flEscalation("stage-primitive-outcome-positive", func(e *learning.Escalation) {
		e.Primitive, e.Boundary = "", ""
	})), func(o *yieldNextOptions) {
		o.chainOutcomes = []learning.OutcomeEvent{{Lead: "stage-primitive-outcome-positive", Outcome: "hold", Primitive: "oob-read"}}
	})
	if _, ok := flLeadKeys(yieldNextFromFinishingLane(opts))["stage-primitive-outcome-positive"]; !ok {
		t.Errorf("the widening must not narrow the StagePrimitive held set: %v", yieldNextKindsForTest(yieldNextFromFinishingLane(opts)))
	}
}

// TestFinishingLaneNeverGoesDarkWithZeroPrimitiveStageRows pins the second half of the fix: when the
// primitive-STAGE census is 0 (every eligible row is mis-stamped at the artifact rung) the sizer returns
// 0 and the lane used to return nil before it ever looked at the candidates.
func TestFinishingLaneNeverGoesDarkWithZeroPrimitiveStageRows(t *testing.T) {
	flFixture(t)
	rows := []learning.Escalation{
		flEscalation("stamped-1", func(e *learning.Escalation) { e.Stage, e.ComponentClass = learning.StageArtifact, "" }),
		flEscalation("stamped-2", func(e *learning.Escalation) { e.Stage, e.ComponentClass = learning.StageArtifact, "" }),
	}
	opts := flOpts(rows)
	if backlog := DiscoveryBacklogFromEscalations(opts.openEscalations, 0, time.Now()); backlog.Primitive != 0 {
		t.Fatalf("fixture must have zero primitive-STAGE rows to exercise the sizer-zero path: %+v", backlog)
	}
	items := yieldNextFromFinishingLane(opts)
	if len(items) != len(rows) {
		t.Fatalf("with no primitive-STAGE row the lane must still serve the mis-stamped reached primitives: got %d, want %d", len(items), len(rows))
	}
}

// TestFinishMeFloorServesALiveSizedWindowWithAProtectedBackHalf encodes the exact live failure of
// 2026-10-28. The Codex prompt window is APPLEWORM_CODEX_PROMPT_YIELD_N=3 (run-autonomous.sh), and at that
// size the back half of the window is one row that is routinely a protected lane (blocker-unlock /
// variant lifecycle / a reserved-slot owner). Before this fix the min-window gate was 6 (so slots==0)
// AND limit/4 floored to zero, so the ONLY lane draining the primitive -> artifact cliff served NOTHING
// at the size the hunter actually runs: `yield-plan next -n 3` and `-n 4` emitted ZERO finish-me rows
// while `-n 8` emitted two. This locks both halves: a floor slot is reserved at n=3, and it still holds
// when no back-half row is displaceable (the front-half fallback).
func TestFinishMeFloorServesALiveSizedWindowWithAProtectedBackHalf(t *testing.T) {
	t.Setenv(yieldNextFinishMeFloorEnv, "")
	// The one finish-me row ranks BELOW every breadth filler (its live shape), and the back half of the
	// 3-row window is a blocker-unlock -- a protected row the floor may never displace. Only the
	// front-half fallback can rescue it, and only because the min-window gate now admits a 3-row window.
	fm := finishMeFloorRow(0)
	fm.Priority = 40
	blocker := yieldNextItem{Kind: "blocker-unlock", Priority: 300, LeadKey: "bu", NextCommand: "x"}
	items := []yieldNextItem{finishMeFloorFiller(1)[0], fm, blocker}
	items = append(items, finishMeFloorFiller(20)...)

	got := diversifyYieldNextItems(items, 3)
	if n := countFinishMeRows(got[:3]); n != 1 {
		t.Fatalf("a live 3-row window must reserve a finish-me slot even when the back half is protected, got %d: %v",
			n, yieldNextKindsForTest(got[:3]))
	}
	if len(got) != len(items) {
		t.Fatalf("the floor reorders, it must not add or drop rows: %d -> %d", len(items), len(got))
	}

	// The bare formula must reserve a slot for every window from the min up; only a one-row window
	// may serve none.
	for _, w := range []int{2, 3, 4, 5, 6, 8} {
		if got := yieldNextFinishMeFloorSlots(w); got < 1 {
			t.Errorf("slots(%d) = %d, want >= 1 (the live prompt window is 3)", w, got)
		}
	}
	if got := yieldNextFinishMeFloorSlots(1); got != 0 {
		t.Errorf("slots(1) = %d, want 0", got)
	}
}

func TestFinishingLaneHeldUntypedPreTargetParkExpires(t *testing.T) {
	now := time.Now().Unix()
	row := learning.Escalation{LeadKey: "x", Status: learning.StatusOpen, Stage: learning.StageArtifact,
		PreTargetBlocked: true, PreTargetBlockedSet: true, AttemptsSinceProgress: 3, LastAttemptUnix: now - 60}
	if !finishingLaneHeld(row, now) {
		t.Fatal("untyped park inside its window must be held")
	}
	row.LastAttemptUnix = now - 30*86400
	if finishingLaneHeld(row, now) {
		t.Fatal("untyped park past its window must be released to the finishing lane")
	}
	row.ResourceBlockerSubtype = "gui-session"
	if !finishingLaneHeld(row, now) {
		t.Fatal("typed park must stay held at any age")
	}
}
