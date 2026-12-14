package learning

import (
	"strconv"
	"strings"
	"time"
)

// ObserveDiagnostics carries the STRUCTURED side-channel results of an Observe call that the bare
// reward float cannot express. Today that is the coverage-cell refusal: Observe writes the outcome
// row and the reward regardless, so a dropped cell is invisible to a caller that only reads the
// float. Consumers gate on the typed fields, never on prose.
type ObserveDiagnostics struct {
	// CoverageReject is CoverageRejectNone when the cell was written (or when no cell was due,
	// e.g. a pre-target attempt that coverage does not admit). Any other value means the coverage
	// ledger REFUSED the write for this attempt.
	CoverageReject CoverageReject
	// CoverageAttempted is true when Observe actually called the coverage writer for this attempt.
	CoverageAttempted bool
	// The exact rejected triple, so the caller can name it back to the agent.
	CoverageClass  string
	CoverageMethod string
	CoverageBuild  string
}

// Observe is the single call the hunt loop makes after each attempt: it scores the
// outcome into the append-only ledger AND folds the reward into the strategy bandit.
// Corpus promotion stays a separate explicit call (it needs the input bytes).
// Returns the reward so the caller can log/act on it.
func Observe(r AttemptResult) float64 {
	rw, _ := ObserveWithDiagnostics(r)
	return rw
}

// ObserveWithDiagnostics is Observe with the typed coverage-write result returned alongside the
// reward. Callers that must not silently lose a coverage cell (the `observe` CLI) use this.
func ObserveWithDiagnostics(r AttemptResult) (float64, ObserveDiagnostics) {
	var diag ObserveDiagnostics
	// Materialize the documented fallback once, before any scorer, deduper, finding,
	// escalation, or workspace consumer sees the attempt. Leaving Lead empty made
	// each renamed leak/flag strategy a distinct confirmed finding and package even
	// though the escalation layer already treated slug(Surface) as one stable lead.
	r.Lead = leadKey(r)
	r = normalizePreTargetBlocked(r)
	// Implicit-conversion claim + the whole artifact/standing gate chain live in applyClaimGates so the
	// regate replay of stranded plain rows judges them with exactly this code, not a hand-kept copy.
	r, downgraded := applyClaimGates(r, liveEscalationLookup, recordIgnoredSubmission)
	// A lead's existing typed method is stronger provenance than heuristic text
	// inference. Hydrate it first so a method-omitted observation cannot invent a
	// fuzz campaign and rewrite the coverage/dossier history.
	r = inheritLeadWorkspaceMethod(r)
	r = ApplyCoverageDefaults(r)
	// Pin the pre-target coverage admission NOW, while the evidence file is still on disk, and
	// persist it on the ledger row. A rebuild months later then replays a typed decision instead
	// of re-running os.Stat against a lead workspace that lease release has already reaped.
	if attemptStoppedPreTarget(r) {
		r.CoverageAdmitted = coverageAdmitsPreTargetAttempt(r)
		r.CoverageAdmittedSet = true
	}
	rw := RecordOutcome(r)
	_ = RecordLeadWorkspace(r, rw)
	if attemptStoppedPreTarget(r) {
		// A static method (disasm-diff / static-audit / string scan) NEVER sends a target trigger,
		// so the pre-target early return silently dropped every cell it earned. Admit those — and
		// only those, and only with a persisted evidence file — before parking. Reward, strategy,
		// escalation routing and Gate 0 stay untouched below the return.
		if r.CoverageAdmitted {
			preBuild := strings.TrimSpace(r.Build)
			if preBuild == "" {
				preBuild = CurrentBuild()
			}
			_, reject := RecordCoverageScopedReason(r.Class, r.Method, r.Location, preBuild, r.CoverageKey, r.Outcome, r.Walled, r.Evidence, r.Note, time.Now().Unix())
			diag = ObserveDiagnostics{CoverageReject: reject, CoverageAttempted: true, CoverageClass: r.Class, CoverageMethod: r.Method, CoverageBuild: preBuild}
		}
		ParkEscalationPreTargetAttempt(r)
		return rw, diag
	}
	build := strings.TrimSpace(r.Build)
	if build == "" {
		build = CurrentBuild()
	}
	covOutcome := r.Outcome
	if downgraded {
		// No Gate-0 artifact was produced. Record the reach at a non-artifact tier so hot_targets does
		// not treat the cell as cracked. "crashed" already canonicalises to crashed-NEG (below artifact
		// tiers); flagged/leaked would otherwise stamp promoted/leaked, so demote those to a clean reach.
		switch strings.ToLower(strings.TrimSpace(r.Outcome)) {
		case "flagged", "leaked":
			covOutcome = "parsed"
		}
	}
	_, coverageReject := RecordCoverageScopedReason(r.Class, r.Method, r.Location, build, r.CoverageKey, covOutcome, r.Walled, r.Evidence, r.Note, time.Now().Unix())
	diag = ObserveDiagnostics{CoverageReject: coverageReject, CoverageAttempted: true, CoverageClass: r.Class, CoverageMethod: r.Method, CoverageBuild: build}
	o := strings.ToLower(strings.TrimSpace(r.Outcome))
	// A captured Target Flag or side-effect is a Gate-0 artifact like a crash — count it toward the
	// arm's artifact tally so the bandit credits flag- and side-effect-producing surfaces, not just crashers.
	artifact := isArtifactOutcome(o)
	UpdateStrategy(r.Surface, r.Strategy, rw, artifact)
	// Mirror confirmed new artifacts into the central findings sink (Slack/operator read this).
	recordFinding(r, rw)
	// Fold the attempt into the depth-first escalation queue: open on a confirmed artifact, advance on
	// conversion, capture (and keep climbing) on a flag, wall only on a REAL root-caused wall. A
	// gated-out claim (downgraded above) cannot reach the open/advance branches, so it never opens a lead.
	// An outcome row that got PAST the tool contract is repair evidence too. The
	// yield repair producer retires its row on exactly this signal, so releasing
	// here keeps the escalation park and the queued unlock row in lockstep. The
	// pre-target early return above guarantees a failing pre-target cycle can
	// never reach this line.
	ReleaseEscalationToolContractOnOutcome(r)
	routeEscalation(r)
	return rw, diag
}

// escalationLookup resolves one escalation row by route key. Live Observe reads the ledger; the regate
// replay reads its pass-local snapshot so a dry run and a real run see the same rows.
type escalationLookup func(key string) (Escalation, bool)

// ignoredSink receives a claim a gate strips. Live Observe records it in the ignored-submission ledger;
// the replay passes a no-op because re-judging a historical row must not mint new ledger rows.
type ignoredSink func(r AttemptResult, reason string)

func liveEscalationLookup(key string) (Escalation, bool) {
	var e Escalation
	var ok bool
	withEscalationLock(func() { e, ok = readEscalations()[key] })
	return e, ok
}

// applyClaimGates is the single source of truth for what happens to an attempt between "the producer
// reported it" and "it is scored/banked/routed": the implicit-conversion claim, then every Gate-0,
// impact, standing-suppression and repeat-conversion gate. It returns the attempt as the later stages
// must see it and whether a gate downgraded a claimed artifact. Observe and RegateCrashArtifacts'
// implicit-conversion replay both call it.
func applyClaimGates(r AttemptResult, lookup escalationLookup, ignore ignoredSink) (AttemptResult, bool) {
	// Implicit conversion claim: a decisive leaked/crashed Gate-0 artifact on a lead that sits at a
	// sub-artifact rung IS the conversion, whether or not the producer remembered -converted. Claim it
	// here so every gate below (artifact, sandbox impact, suppress, submitted surface, quarantine,
	// killed-fp, repeat-conversion) judges it exactly like an explicit claim; a claim any gate strips
	// is rolled back to the attempt as recorded and routes as it always did.
	preImplicit := r
	if stage, ok := implicitConversionStageIn(r, lookup); ok {
		r.Converted = true
		r.ImplicitConversion = true
		r.Note = "[implicit conversion: artifact captured on open " + string(stage) + "-stage escalation] " + r.Note
	}
	// Gate-0 mechanization: a flagged/crashed/leaked claim marked novel/converted but WITHOUT a runtime
	// artifact (FLAG_CAPTURED evidence for a flag, non-zero FAR for a crash, captured evidence for a leak) is downgraded to a plain
	// re-fire (reward 0) and kept out of the findings sink. Stops an over-eager cycle from minting a
	// false "confirmed" finding (FAR=0 NULL-deref DoS, or a leak with no captured bytes).
	oc := strings.ToLower(strings.TrimSpace(r.Outcome))
	// Novelty verified from the ledger, not just the caller's -novel bool: a leaked/flagged claim whose
	// signature is ALREADY a banked confirmed finding is a re-confirm, not a new artifact. Downgrading
	// Novel here closes the "fresh -surface string mints another +reward" farm the base loop is prone to.
	// Crashes keep watcher-driven novelty (seen-crashes.json) + per-page finding dedup, so they stay untouched.
	if (oc == "leaked" || oc == "flagged") && r.Novel && !r.Converted {
		kind := "leak"
		if oc == "flagged" {
			kind = "flag"
		}
		if findingSigBanked(findingSig(r.Lead, r.Surface, kind, r.FAR, r.Strategy, "")) {
			r.Novel = false
			r.Note = "[novelty: signature already banked in findings ledger — re-confirm, not novel] " + r.Note
		}
	}
	// downgraded marks a claimed artifact that produced NO Gate-0 artifact (the first gate below). Such a
	// claim must not stamp an artifact-tier coverage cell, else hot_targets marks a still-uncracked target
	// as "cracked" and suppresses it. The suppressed/submitted gates below are REAL artifacts, so they keep
	// their coverage tier and only lose reward/novelty.
	downgraded := false
	if (oc == "flagged" || oc == "crashed" || oc == "leaked") && (r.Novel || r.Converted) && !HasArtifact(r) {
		reason := artifactRejectionReason(r)
		ignore(r, reason)
		r.Novel = false
		r.Converted = false
		r.Note = "[gate: " + reason + " — downgraded] " + r.Note
		downgraded = true
	}
	// Gate impact separately from Gate-0 reach. A real App-Sandbox boundary crossing remains a
	// runtime-positive primitive, but it must not bank as a finding when the only readback is an
	// attacker-controlled/local-development fixture. Reclassify it as HOLD so the escalation queue
	// keeps the primitive alive for conversion to victim-sensitive bytes or a concrete security effect.
	if oc == "leaked" && (r.Novel || r.Converted) && !sandboxLeakImpactProven(r) {
		ignore(r, "App-Sandbox boundary proven but security impact unproven; require typed -sandbox-impact victim-sensitive-data|memory-disclosure|security-state-change|authorization-bypass")
		r.Outcome = "hold"
		r.Novel = false
		r.Converted = false
		r.Note = "[impact gate: real App-Sandbox boundary, but no proven victim-sensitive data, memory disclosure, security-state change, or authorization bypass; runtime-positive primitive retained for conversion] " + r.Note
		downgraded = true
	}
	// Known-submitted / dead-lead suppression (leak analogue of the crash known-submitted-duplicate
	// gate in panic_capture.go): a captured side-effect matching an already-submitted or triaged-dead
	// lead in suppress.json is downgraded so it does not re-bank reward, re-fire a CONFIRMED Slack
	// alert, or re-scaffold a draft for a bug already sent to Apple.
	if oc == "leaked" && (r.Novel || r.Converted) {
		if m, ok := SuppressedLeadMatch(r); ok {
			// Name the exact curated row. A bare "matched suppress.json" reason forced a hunter to
			// reverse-engineer which token blocked a real artifact; the attribution makes that a
			// read of the ignored-submission row instead of a burnt cycle.
			ignore(r, "already-submitted/dead lead matched data/learning/suppress.json: "+m.String())
			r.Novel = false
			r.Converted = false
			r.Note = "[gate: already-submitted/dead lead (suppress.json) — downgraded; " + m.String() + "] " + r.Note
		}
	}
	// Already-submitted SURFACE suppression (crash/flag analogue, reads data/submitted_surfaces.json —
	// the SAME denylist packageFinding uses): a crashed/flagged/leaked claim on a surface already sent to
	// Apple is downgraded so it banks reward 0, de-ranks the bandit arm, and is never re-scaffolded.
	// Without this the bandit kept favoring a submitted surface (EXR CompressedInterleave4 re-fired
	// reward-5 every cycle) even though packageFinding skipped the draft.
	if (oc == "flagged" || oc == "crashed" || oc == "leaked") && (r.Novel || r.Converted) {
		if m, ok := SubmittedSurfaceMatch(r); ok {
			// Attribution matters most here: an UNSCOPED whole-surface token (m.Scoped == false)
			// blocks every future finding on the surface regardless of leaf or primitive, which is
			// exactly how a proven distinct-victim CoreSymbolication Gate-0 artifact was silently
			// refused on 2026-09-04. The row now says which token to re-scope.
			ignore(r, "already-submitted surface matched data/submitted_surfaces.json: "+m.String())
			r.Novel = false
			r.Converted = false
			r.Note = "[gate: already-submitted surface (submitted_surfaces.json) — downgraded; " + m.String() + "] " + r.Note
		}
	}
	// Structured terminal-status suppression (STRUCTURED-field replacement for the per-arm token/phrase
	// denylists above): if this artifact's bug signature was already banked and its packaged submission is
	// quarantined or suppressed, bank reward 0 automatically. Closes the whole quarantined/suppressed class
	// off the ledger's structured status, so a dead arm no longer needs a human to add a token AFTER it
	// re-banks +5 (the ~11 consecutive NO-HELP one-off gate edits in the effect ledger). Keys off
	// findingPackageStatus (structured status enum), never note/prose substrings.
	if (oc == "flagged" || oc == "crashed" || oc == "leaked") && (r.Novel || r.Converted) {
		kind := "leak"
		switch oc {
		case "crashed":
			kind = "crash"
		case "flagged":
			kind = "flag"
		}
		if findingSigInactiveByStatus(findingSig(r.Lead, r.Surface, kind, r.FAR, r.Strategy, "")) {
			ignore(r, "banked finding is quarantined/suppressed (structured package status)")
			r.Novel = false
			r.Converted = false
			r.Note = "[gate: banked finding quarantined/suppressed (structured status) — downgraded] " + r.Note
		}
	}
	// Structured killed-fp suppression (STRUCTURED-field gate for CLAUDE.md's KILLED-FP rule).
	// A lead+strategy arm already investigated and disproved via `observe -outcome killed-fp`
	// must not re-bank a novel artifact reward under its own exact identity. Without this the
	// false-positive ledger is telemetry only and a disproved arm keeps its bandit mean until a
	// human hand-writes a token into suppress.json / submitted_surfaces.json — the same failure
	// mode the submitted-surface gate above was added for. Keys off the typed (lead, strategy)
	// pair in false_positives.jsonl, never note/prose substrings.
	if (oc == "flagged" || oc == "crashed" || oc == "leaked") && (r.Novel || r.Converted) && FalsePositiveKilledArm(r) {
		ignore(r, "arm already disproved in data/learning/false_positives.jsonl (killed-fp)")
		r.Novel = false
		r.Converted = false
		r.Note = "[gate: arm already killed-fp (false_positives.jsonl) — downgraded] " + r.Note
	}
	// Repeat-conversion suppression (STRUCTURED-field gate closing the last unchecked artifact
	// signal in this function). Converted=true is the only claim Observe pays without checking it
	// against typed ledger state, AND it exempts the row from the findingSigBanked novelty-strip
	// above (which fires only for Novel && !Converted). A lead may therefore re-bank
	// RewardConverted forever by minting a fresh strategy string per attempt. Live: twelve
	// leaked+converted rows walked one SMB length field 1055..1066 and banked 5.0 each (60 total)
	// with identical structured identity and an all-zero, FLAG_NOT_CAPTURED result. Credit a
	// conversion once per (lead, structured impact identity); a repeat banks the bare re-fire
	// reward. Keys off typed fields only, never note/strategy prose.
	if (oc == "flagged" || oc == "crashed" || oc == "leaked") && convertedRepeatsBankedImpact(r) {
		ignore(r, "converted claim repeats an already-credited structured impact identity for this lead")
		r.Converted = false
		r.Note = "[gate: converted re-asserts an already-credited impact identity (tier/boundary/primitive/root-cause/class/build unchanged) — downgraded] " + r.Note
	}
	if r.ImplicitConversion && !r.Converted {
		r = preImplicit
		downgraded = false
	}
	return r, downgraded
}

// Summary is the full experiential-memory prompt block for the hunting/seeder
// agents: outcome signal + strategy memory + corpus depth. Empty if nothing has
// been learned yet. This is the POSITIVE, self-written complement to the static
// prior-research digest and the negative coverage/wall ledger — it is what lets the
// daemon get smarter run over run instead of restarting from a fixed list.
func Summary(window int) string {
	// Keep live control signals before the long knowledge block so backend prompt
	// clipping preserves current payoff/coverage direction instead of only old notes.
	parts := []string{VerdictSummary(), EscalationSummary(), OutcomeSummary(window), Gate0YieldSummary(window), CoverageSummary(), StrategySummary(), CorpusSummary(), KnowledgeSummary()}
	var nonEmpty []string
	for _, p := range parts {
		if strings.TrimSpace(p) != "" {
			nonEmpty = append(nonEmpty, p)
		}
	}
	return strings.Join(nonEmpty, "\n")
}

// convertedImpactKey is the STRUCTURED impact identity of a converted artifact claim.
// It is built only from typed fields -- never note/strategy/prose -- so a producer cannot
// mint a fresh identity by renaming its strategy string.
//
// Axes and why each is present:
//   - tier: canonicalTier(outcome) rank. leaked -> flagged is a real tier advance.
//   - Build: a re-conversion on a NEW build is legitimate regression/re-verification work
//     (CLAUDE.md requires re-probing hardened surfaces on a build bump), so build must
//     re-open crediting.
//   - Class: a genuinely different coverage bug-class on the same lead is a different
//     conversion.
//   - ComponentClass/Boundary/Primitive/RootCauseLocation: the existing structured duplicate
//     identity fields. Any real impact advance (new boundary, new primitive, new root cause)
//     changes at least one of them.
//
// Location is deliberately EXCLUDED: producers commonly echo "<surface>:<strategy>" into it,
// so including it would let a strategy rename re-open the farm this gate exists to close.
func convertedImpactKey(tier int, componentClass, boundary, primitive, rootCause, class, build string) string {
	norm := func(s string) string { return strings.ToLower(strings.TrimSpace(s)) }
	return strings.Join([]string{
		strconv.Itoa(tier),
		norm(componentClass), norm(boundary), norm(primitive),
		norm(rootCause), norm(class), norm(build),
	}, "|")
}

// convertedRepeatsBankedImpact reports whether a non-novel `-converted` claim re-asserts an
// impact identity this lead has ALREADY been paid for.
//
// Why this gate exists. `Converted` is the only artifact signal in Observe taken purely on the
// caller's word: HasArtifact, findingSigBanked, IsSubmittedSurface, findingSigInactiveByStatus and
// FalsePositiveKilledArm all check the claim against typed ledger state, but a bare Converted=true
// both (a) pays RewardConverted unconditionally in Reward(), and (b) exempts the row from the
// findingSigBanked novelty-strip, which fires only for `Novel && !Converted`. That makes the maker
// the checker of its own conversion claim.
//
// Live evidence (data/learning/outcomes.jsonl, lead
// blocker-unlock:method-rotation:bridge-wkwebviewconfig-...-filesystem-kext, build 26A5421a):
// twelve consecutive leaked+converted rows walked the SMB response length 1055..1066 -- one fresh
// strategy string per decrement -- and banked RewardConverted (5.0) twelve times, 60 reward total.
// Every row carried an identical structured identity (no component/boundary/primitive/root-cause,
// class=info-leak/aslr, build=26A5421a) and every note recorded the same non-result: the
// server-unsupplied tail was ALL ZERO, FLAG_NOT_CAPTURED. The lead's own finding-audit row calls the
// walk "anti-productive for disclosure" and "not another decrement-only claim". Meanwhile the one
// genuinely novel leak on that lead paid RewardLeak (3.0), so churn out-paid discovery and the
// bandit ranked the dead walk as a top arm.
//
// Contract: a conversion is credited once per (lead, structured impact identity). Re-asserting the
// same identity is a re-confirm and banks the bare re-fire reward (0 for leaked/crashed), exactly as
// an un-converted re-fire already does. A producer that genuinely advanced impact must say so in a
// STRUCTURED field (tier, boundary, primitive, root-cause location, class, or build) -- per
// CLAUDE.md's structured-signals rule, a gate needing a signal requires the producer to populate
// that field rather than the gate to parse prose.
//
// Novel claims are untouched: this only fires for Converted && !Novel.
func convertedRepeatsBankedImpact(r AttemptResult) bool {
	if !r.Converted || r.Novel {
		return false
	}
	if strings.TrimSpace(r.Lead) == "" {
		return false
	}
	buildOf := func(b string) string {
		if s := strings.TrimSpace(b); s != "" {
			return s
		}
		return CurrentBuild()
	}
	key := convertedImpactKey(
		coverageTierRank(canonicalTier(r.Outcome)),
		r.ComponentClass, r.Boundary, r.Primitive, r.RootCauseLocation, r.Class, buildOf(r.Build),
	)
	for _, prev := range OutcomeEventsForLead(r.Lead) {
		if !prev.Converted || prev.Reward <= 0 {
			continue
		}
		prevKey := convertedImpactKey(
			coverageTierRank(canonicalTier(prev.Outcome)),
			prev.ComponentClass, prev.Boundary, prev.Primitive, prev.RootCauseLocation, prev.Class, buildOf(prev.Build),
		)
		if prevKey == key {
			return true
		}
	}
	return false
}

// implicitConversionStage reports whether an attempt that carries no -novel/-converted claim is
// nonetheless the decisive artifact for an OPEN sub-artifact escalation (StagePrimitive or
// StageBoundary), and which stage it would convert from. It only nominates the claim: the caller
// feeds it through the same gate chain as an explicit -converted, and routeEscalation re-checks
// HasArtifact before advancing. Self-harness and same-uid captures cross no boundary and never
// nominate. The escalation lookups take and release the ledger lock independently, so they cannot
// deadlock against the routing write later in the same Observe.
func implicitConversionStage(r AttemptResult) (Stage, bool) {
	return implicitConversionStageIn(r, liveEscalationLookup)
}

// implicitConversionStageIn is implicitConversionStage against a provided escalation lookup.
func implicitConversionStageIn(r AttemptResult, lookup escalationLookup) (Stage, bool) {
	oc := strings.ToLower(strings.TrimSpace(r.Outcome))
	if (oc != "leaked" && oc != "crashed") || r.Novel || r.Converted {
		return "", false
	}
	if attemptStoppedPreTarget(r) || r.SelfHarness || SameUIDNoBoundary(r) || !HasArtifact(r) {
		return "", false
	}
	key := escalationAttemptKey(r, r.Lead)
	if key == "" {
		return "", false
	}
	e, ok := lookup(key)
	if !ok || e.Status != StatusOpen {
		return "", false
	}
	if e.Stage != StagePrimitive && e.Stage != StageBoundary {
		return "", false
	}
	return e.Stage, true
}
