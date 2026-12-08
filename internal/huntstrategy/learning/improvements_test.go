package learning

import (
	"math"
	"os"
	"testing"
)

// TestHoldOpensConversionLead locks the conversion engine: a proven-primitive hold opens a
// StagePrimitive escalation lead that survives the finding-backed filter (so the primary backend's
// escalate-first path works it), while a self-boundary dead-end hold opens nothing.
func TestHoldOpensConversionLead(t *testing.T) {
	SetDataRoot(t.TempDir())
	// A confirmed finding for an UNRELATED surface makes activeFindingLeadKeys() non-empty — the filter
	// that used to hide unbacked conversion leads.
	if err := os.WriteFile(FindingsFile(), []byte(`{"unix":1,"surface":"other:surface","strategy":"s","kind":"leak","reward":5,"evidence":"x","sig":"sig1","lead":"other-surface"}`+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if rw := Observe(AttemptResult{Surface: "rapportd:nwpid", Strategy: "spoof", Outcome: "hold", Primitive: "zero audit-token check on this path", Evidence: "/tmp/ev.txt", Note: "RUNTIME-CONFIRMED primitive; zero audit-token check on this path"}); rw != RewardHold {
		t.Fatalf("proven-primitive hold must score RewardHold(%v), got %v", RewardHold, rw)
	}
	e, ok := NextEscalation("w1", 0)
	if !ok || e.Stage != StagePrimitive {
		t.Fatalf("hold must open a StagePrimitive conversion lead returnable despite active findings; ok=%v stage=%q", ok, e.Stage)
	}

	// A self-boundary dead-end hold must NOT open a conversion lead.
	SetDataRoot(t.TempDir())
	Observe(AttemptResult{Surface: "ditto:parent-symlink", Strategy: "race", Outcome: "hold", Note: "primitive PROVEN but SELF-BOUNDARY: attacker overwrites its own uid-501 files, no privileged consumer"})
	if _, ok := NextEscalation("w2", 0); ok {
		t.Fatalf("a self-boundary dead-end hold must not open a conversion lead")
	}
}

func TestClassifierOnlyHoldDoesNotOpenPrimitiveEscalation(t *testing.T) {
	SetDataRoot(t.TempDir())

	Observe(AttemptResult{
		Lead:     "apple-cve-cve-2025-43333-macos-26-spotlight",
		Surface:  "variant-map",
		Strategy: "meta-evolve",
		Outcome:  "hold",
		Note:     "overseer classifier repair requested; mapping artifact remains parsed; TARGET_TRIGGER_SENT=0",
	})

	if _, ok := NextEscalation("w", 0); ok {
		t.Fatalf("classifier-only hold must not open a primitive escalation")
	}
	for _, e := range ListEscalations("open") {
		if e.LeadKey == "apple-cve-cve-2025-43333-macos-26-spotlight" {
			t.Fatalf("classifier-only hold opened escalation: %+v", e)
		}
	}
}

func TestPreTargetBlockedObserveIsAuditOnly(t *testing.T) {
	SetDataRoot(t.TempDir())

	reward := Observe(AttemptResult{
		Surface:             "Siri / Spotlight lockstate observer",
		Strategy:            "observer-contract-repair",
		Class:               "tcc/sandbox-data",
		Method:              "runtime-trace",
		Location:            "Siri / Spotlight lockstate observer:observer-contract-repair",
		Build:               "26A5416b",
		Outcome:             "hold",
		Note:                "TARGET_TRIGGER_SENT=0 PAYLOAD_SENT=0; packet producer missing",
		PreTargetBlockedSet: true,
		PreTargetBlocked:    true,
		FailureSubtype:      "producer-absent",
	})
	if reward != 0 {
		t.Fatalf("pre-target blocked attempt rewarded progress: got %v", reward)
	}
	rows := readAll()
	if len(rows) != 1 {
		t.Fatalf("expected one audit row, got %d", len(rows))
	}
	if !rows[0].PreTargetBlockedSet || !rows[0].PreTargetBlocked {
		t.Fatalf("pre-target blocker was not preserved in audit row: %#v", rows[0])
	}
	if rows[0].Reward != 0 {
		t.Fatalf("audit row recorded non-zero reward for pre-target block: %v", rows[0].Reward)
	}
	if got := CoverageCellCount(); got != 0 {
		t.Fatalf("pre-target blocked attempt wrote coverage cells: got %d", got)
	}
	if got := RankStrategies("Siri / Spotlight lockstate observer"); len(got) != 0 {
		t.Fatalf("pre-target blocked attempt updated strategy ranking: %#v", got)
	}

	SetDataRoot(t.TempDir())
	reward = Observe(AttemptResult{
		Surface:             "Siri / Spotlight lockstate observer",
		Strategy:            "observer-contract-repair",
		Class:               "tcc/sandbox-data",
		Method:              "runtime-trace",
		Location:            "Siri / Spotlight lockstate observer:observer-contract-repair",
		Build:               "26A5416b",
		Outcome:             "hold",
		Primitive:           "runtime-confirmed primitive reached the Apple target", // typed runtime-positive (was prose-only in the Note)
		Note:                "RUNTIME-CONFIRMED primitive reached the Apple target",
		PreTargetBlockedSet: true,
		PreTargetBlocked:    false,
	})
	if reward != RewardHold {
		t.Fatalf("explicit pre-target false hold should keep normal reward: got %v want %v", reward, RewardHold)
	}
	if got := CoverageCellCount(); got != 1 {
		t.Fatalf("explicit pre-target false hold should write one coverage cell, got %d", got)
	}
	if got := RankStrategies("Siri / Spotlight lockstate observer"); len(got) != 1 || got[0].Attempts != 1 {
		t.Fatalf("explicit pre-target false hold should update strategy ranking once: %#v", got)
	}
}

func TestLegacyPreTargetMarkersNormalizeToAuditOnly(t *testing.T) {
	SetDataRoot(t.TempDir())

	reward := Observe(AttemptResult{
		Surface:  "WebKit",
		Strategy: "variant-diff",
		Class:    "memory-safety-codec",
		Method:   "disasm-diff",
		Location: "WebKit:variant-diff",
		Build:    "26A5416b",
		Outcome:  "hold",
		Note:     "failure_class=transient-infra failure_subtype=tart-vm TARGET_TRIGGER_SENT=0 PAYLOAD_SENT=0 MEMORY_WRITES=NONE GATE0_ARTIFACT=NONE",
	})
	if reward != 0 {
		t.Fatalf("legacy pre-target marker rewarded progress: got %v", reward)
	}
	rows := readAll()
	if len(rows) != 1 {
		t.Fatalf("expected one audit row, got %d", len(rows))
	}
	if !rows[0].PreTargetBlockedSet || !rows[0].PreTargetBlocked {
		t.Fatalf("legacy pre-target marker was not normalized into typed audit row: %#v", rows[0])
	}
	if got := CoverageCellCount(); got != 0 {
		t.Fatalf("legacy pre-target marker wrote coverage cells: got %d", got)
	}
	if got := RankStrategies("WebKit"); len(got) != 0 {
		t.Fatalf("legacy pre-target marker updated strategy ranking: %#v", got)
	}
}

func TestRepairPreTargetAggregateProgressPreservesUnrelatedSeeds(t *testing.T) {
	SetDataRoot(t.TempDir())

	blocked := AttemptResult{
		Surface:  "WebKit",
		Strategy: "variant-diff",
		Class:    "memory-safety-codec",
		Method:   "disasm-diff",
		Location: "WebKit:variant-diff",
		Build:    "26A5416b",
		Outcome:  "hold",
		Note:     "failure_class=transient-infra failure_subtype=tart-vm TARGET_TRIGGER_SENT=0 PAYLOAD_SENT=0 GATE0_ARTIFACT=NONE",
	}
	reached := blocked
	reached.Outcome = "rejected"
	reached.Note = "TARGET_TRIGGER_SENT=1 selector rejected"

	RecordOutcome(blocked)
	RecordOutcome(reached)
	RecordCoverage(blocked.Class, blocked.Method, blocked.Location, blocked.Build, blocked.Outcome, false, "", blocked.Note, 10)
	UpdateStrategy(blocked.Surface, blocked.Strategy, RewardHold, false)

	seedCoverageKey := "ios-apple-watch-bluetooth|transcript-analysis|OFTW_Nils_Rollshausen|ios:apple-watch:bluetooth-protocol-stack|OFTW_Nils_Rollshausen"
	coverageMu.Lock()
	cm, loadErr := loadCoverageLocked()
	if loadErr != nil {
		t.Fatal(loadErr)
	}
	cm[seedCoverageKey] = CoverageCell{
		Class: "ios-apple-watch-bluetooth|transcript-analysis|OFTW_Nils_Rollshausen", Method: "transcript-analysis",
		Location: "ios:apple-watch:bluetooth-protocol-stack", Build: "OFTW_Nils_Rollshausen",
	}
	saveCoverageLocked(cm)
	coverageMu.Unlock()

	seedStrategyKey := "external-seed" + armSep + "manual-prior"
	stratMu.Lock()
	sm := loadStrategy()
	sm[seedStrategyKey] = &StratStat{Surface: "external-seed", Strategy: "manual-prior"}
	saveStrategy(sm)
	stratMu.Unlock()

	if n := RepairPreTargetCoverageProgress(); n != 1 {
		t.Fatalf("coverage repair touched %d keys, want 1", n)
	}
	if n := RepairPreTargetStrategyProgress(); n != 1 {
		t.Fatalf("strategy repair touched %d arms, want 1", n)
	}
	cells := CoverageCells("memory-safety-codec", "disasm-diff", "WebKit:variant-diff", "26A5416b")
	if len(cells) != 1 || cells[0].Attempts != 1 || cells[0].OutcomeTier != "rejected" {
		t.Fatalf("bad repaired coverage cell: %#v", cells)
	}
	if _, ok := loadCoverage()[seedCoverageKey]; !ok {
		t.Fatalf("unrelated generated coverage seed was dropped")
	}
	arms := RankStrategies("WebKit")
	if len(arms) != 1 || arms[0].Strategy != "variant-diff" || arms[0].Attempts != 1 || arms[0].SumReward != RewardRejected {
		t.Fatalf("bad repaired strategy arm: %#v", arms)
	}
	stratMu.Lock()
	_, ok := loadStrategy()[seedStrategyKey]
	stratMu.Unlock()
	if !ok {
		t.Fatalf("unrelated generated strategy seed was dropped")
	}
}

// TestPrimitiveGraduatesToArtifact locks that a proven primitive advances off the StagePrimitive rung
// once it produces a real Gate-0 artifact, rather than being stuck at "primitive" forever.
func TestPrimitiveGraduatesToArtifact(t *testing.T) {
	SetDataRoot(t.TempDir())
	Observe(AttemptResult{Surface: "svc:x", Strategy: "s", Outcome: "hold", Primitive: "proven", Evidence: "/tmp/ev.txt", Note: "primitive PROVEN runtime-positive"})
	Observe(AttemptResult{Surface: "svc:x", Strategy: "s", Outcome: "crashed", Novel: true, FAR: "0x12340000", Evidence: writeCrashIPS(t)})
	found := false
	for _, e := range ListEscalations("open") {
		if e.Surface == "svc:x" {
			found = true
			if e.Stage != StageArtifact {
				t.Fatalf("a converted primitive must graduate to StageArtifact, got %q", e.Stage)
			}
		}
	}
	if !found {
		t.Fatalf("expected the graduated lead to remain open")
	}
}

// TestStaleLeadSunkBelowFreshPrimitive locks that a stuck (many-no-progress) lead yields to a fresh
// proven primitive, so escalation cycles stop chewing on near-unconvertible stale leads.
func TestStaleLeadSunkBelowFreshPrimitive(t *testing.T) {
	SetDataRoot(t.TempDir())
	OpenEscalation("stale-lead", "sideeffect:tcc", "0x41", "/tmp/x.ips") // artifact-stage, will be made stale
	for i := 0; i < staleAttemptThreshold+2; i++ {
		bumpAttempt("stale-lead")
	}
	Observe(AttemptResult{Surface: "fresh:primitive", Strategy: "s", Outcome: "hold", Primitive: "proven", Evidence: "/tmp/ev.txt", Note: "primitive PROVEN runtime-positive"})
	e, ok := NextEscalation("w", 0)
	if !ok || e.Surface != "fresh:primitive" {
		t.Fatalf("a fresh proven primitive must outrank a stale stuck lead; got ok=%v surface=%q", ok, e.Surface)
	}
}

// TestVerdictLedgerFeedsFactorAndSummary locks the realized-Apple-verdict channel: paid classes rank
// up; rejected/threatened classes are NEVER avoided (they stay >= neutral — standing protection
// is per-submission, not hunt allocation); a rejected surface is still flagged negative.
func TestVerdictLedgerFeedsFactorAndSummary(t *testing.T) {
	SetDataRoot(t.TempDir())
	if f := VerdictRealizedFactor("tcc/sandbox-data"); f != 1.0 {
		t.Fatalf("no verdicts must be neutral 1.0, got %v", f)
	}
	RecordVerdict(AppleVerdict{Ticket: "OE1", Surface: "sideeffect:tcc:gps", Class: "tcc/sandbox-data", Status: "paid", USD: 50000})
	if f := VerdictRealizedFactor("tcc/sandbox-data"); f <= 1.0 {
		t.Fatalf("a paid class must rank up (>1.0), got %v", f)
	}
	RecordVerdict(AppleVerdict{Ticket: "OE2", Surface: "ogpu:finish", Class: "memory-safety-codec", Status: "threatened"})
	if f := VerdictRealizedFactor("memory-safety-codec"); f < 1.0 {
		t.Fatalf("a standing-strike class must NOT be avoided; it stays >= neutral (per-submission gates protect standing), got %v", f)
	}
	if !SurfaceVerdictNegative("ogpu:finish") {
		t.Fatalf("a struck surface must read as negative")
	}
	if SurfaceVerdictNegative("sideeffect:tcc:gps") {
		t.Fatalf("a paid surface must not read as negative")
	}
	if VerdictSummary() == "" {
		t.Fatalf("verdict summary must be non-empty once verdicts exist")
	}
}

// TestLearnedClassFactorFromBandit locks that the bandit's learned mean mechanically feeds ranking.
func TestLearnedClassFactorFromBandit(t *testing.T) {
	SetDataRoot(t.TempDir())
	now := int64(1_800_000_000)
	if f := LearnedClassFactor("tcc/sandbox-data", now); f != 1.0 {
		t.Fatalf("cold class must be neutral 1.0, got %v", f)
	}
	// A profitable arm in the class lifts the factor above neutral.
	UpdateStrategy("sideeffect:tcc", "mdquery-gps", RewardLeak, true)
	if f := LearnedClassFactor("tcc/sandbox-data", now); f <= 1.0 {
		t.Fatalf("a class with a positive learned mean must lift the factor, got %v", f)
	}
}

// TestDecayedMeanHalfLife locks the ~21-day half-life on stale arm means.
func TestDecayedMeanHalfLife(t *testing.T) {
	base := int64(1_800_000_000)
	e := &StratStat{Attempts: 4, MeanReward: 8.0, LastUnix: base}
	if got := decayedMean(e, base); got != 8.0 {
		t.Fatalf("fresh arm must not decay, got %v", got)
	}
	oneHalfLife := base + int64(rewardHalfLifeDays*86400)
	if got := decayedMean(e, oneHalfLife); math.Abs(got-4.0) > 1e-6 {
		t.Fatalf("one half-life must halve the mean, got %v want ~4.0", got)
	}
}

// TestNoveltyVerifiedFromLedger locks that a leaked/flagged claim whose signature is already a banked
// confirmed finding does NOT re-earn reward on a re-assert of -novel (the novelty reward-farm).
func TestNoveltyVerifiedFromLedger(t *testing.T) {
	SetDataRoot(t.TempDir())
	ev := writeTextEvidence(t, "leak.log", "baseline denied; daemon returned protected value\n")
	// First novel leak: banks RewardLeak and enters the findings sink.
	if rw := Observe(AttemptResult{Surface: "se:x", Strategy: "mdq", Outcome: "leaked", Novel: true, Evidence: ev}); rw != RewardLeak {
		t.Fatalf("first novel leak must score %v, got %v", RewardLeak, rw)
	}
	// Same signature (surface+strategy), re-asserted novel: ledger already has it → downgraded to 0.
	if rw := Observe(AttemptResult{Surface: "se:x", Strategy: "mdq", Outcome: "leaked", Novel: true, Evidence: ev}); rw != 0 {
		t.Fatalf("re-confirm of a banked signature must downgrade to reward 0, got %v", rw)
	}
	if got := ConfirmedFindings(); len(got) != 1 {
		t.Fatalf("re-confirm must not add a second finding, got %d", len(got))
	}
	// A genuinely different stable lead on the same surface still earns reward;
	// strategy renames alone are not a new bug identity.
	if rw := Observe(AttemptResult{Lead: "se-x-distinct-bug", Surface: "se:x", Strategy: "mdq2", Outcome: "leaked", Novel: true, Evidence: ev}); rw != RewardLeak {
		t.Fatalf("distinct stable lead must still score %v, got %v", RewardLeak, rw)
	}
}

// TestGatedClaimDoesNotStampArtifactCoverage locks the coverage-downgrade fix: a flagged/leaked claim
// with no Gate-0 artifact must not mark its coverage cell as cracked (which would suppress a real target).
func TestGatedClaimDoesNotStampArtifactCoverage(t *testing.T) {
	SetDataRoot(t.TempDir())
	// Flagged claim with no evidence → gated out (downgraded).
	Observe(AttemptResult{Surface: "type-confusion:x", Strategy: "deserialize", Outcome: "flagged", Novel: true,
		Class: "type-confusion", Method: "static-audit", Location: "Foundation:decode"})
	for key, c := range loadCoverage() {
		if coverageTierRank(c.OutcomeTier) >= coverageTierRank("leaked") {
			t.Fatalf("gated fake artifact stamped an artifact-tier coverage cell %q: tier=%q", key, c.OutcomeTier)
		}
	}
	// Control: a real evidence-backed leak SHOULD stamp an artifact-tier cell.
	SetDataRoot(t.TempDir())
	Observe(AttemptResult{Surface: "sideeffect:tcc", Strategy: "mdq", Outcome: "leaked", Novel: true,
		Evidence: writeTextEvidence(t, "leak.log", "baseline denied; daemon returned protected value\n"),
		Class:    "tcc/sandbox-data", Method: "runtime-trace", Location: "mds:query"})
	sawArtifact := false
	for _, c := range loadCoverage() {
		if coverageTierRank(c.OutcomeTier) >= coverageTierRank("leaked") {
			sawArtifact = true
		}
	}
	if !sawArtifact {
		t.Fatalf("a real evidence-backed leak must stamp an artifact-tier coverage cell")
	}
}

// TestMetaRowsExcludedFromTrend locks that self-improvement bookkeeping rows do not pollute the payoff mean.
func TestMetaRowsExcludedFromTrend(t *testing.T) {
	SetDataRoot(t.TempDir())
	RecordOutcome(AttemptResult{Surface: "meta", Strategy: "overseer-yield-queue", Outcome: "crashed", Novel: true, FAR: "0x1234"})
	RecordOutcome(AttemptResult{Surface: "s", Strategy: "x", Outcome: "rejected"})
	tr := RewardTrend(0)
	if tr.N != 1 {
		t.Fatalf("meta row must be excluded from trend N, got N=%d", tr.N)
	}
	if tr.MeanReward != RewardRejected {
		t.Fatalf("trend mean must reflect only the real row (%v), got %v", RewardRejected, tr.MeanReward)
	}
	if tr.NovelCrashes != 0 {
		t.Fatalf("meta crash must not count as a novel artifact, got %d", tr.NovelCrashes)
	}
}

// TestFindingSigPrefersFaultingFn locks that a faulting function keys the crash signature across
// heap/ASLR-varying fault addresses, while the fault-page fallback still applies when no fn is known.
func TestFindingSigPrefersFaultingFn(t *testing.T) {
	// Same function, different fault pages → same signature (survives ASLR slide).
	a := findingSig("lead", "surf", "crash", "0xAAAA0000", "st", "CGImageRead")
	b := findingSig("lead", "surf", "crash", "0xBBBB0000", "st", "CGImageRead")
	if a != b {
		t.Fatalf("same faulting fn must dedup across fault pages: %q vs %q", a, b)
	}
	// Different functions → distinct signatures.
	if findingSig("lead", "surf", "crash", "0xAAAA0000", "st", "fnA") == findingSig("lead", "surf", "crash", "0xAAAA0000", "st", "fnB") {
		t.Fatalf("distinct faulting fns must produce distinct signatures")
	}
	// No fn → fall back to fault-page behavior (same page dedups, different page does not).
	if findingSig("lead", "surf", "crash", "0xCAFE0000", "st", "") != findingSig("lead", "surf", "crash", "0xCAFE0001", "st", "") {
		t.Fatalf("no-fn same-page crashes must dedup via page fallback")
	}
	if findingSig("lead", "surf", "crash", "0xCAFE0000", "st", "") == findingSig("lead", "surf", "crash", "0xBEEF0000", "st", "") {
		t.Fatalf("no-fn different-page crashes must not collapse")
	}
}
