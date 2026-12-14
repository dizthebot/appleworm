package learning

import (
	"bufio"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/hazcod/appleworm/internal/ips"
)

// Reward tiers. The hunt's SIGNAL is payoff-shaped, not telemetry-shaped: a NEW
// runtime artifact (a crash on a surface that never crashed before) is the
// unattended proxy for "bounty earned". Everything grades down from there. This is
// what self-improvement optimises toward — hit-rate, not "the daemon runs cleanly".
const (
	// Allocation must follow REALIZED Apple outcomes, not the artifact's perceived prestige. Realized
	// verdict ledger, 2026-10-22 (32 Apple dispositions): Target Flag submissions 0 accepted / 2 rejected
	// (both fabricated loopback captures), while every realized A/B/C/D win was a crash, leak, converted
	// primitive, sandbox escape or TCC bypass. The flag arm used to pay 8.0 -- the top of the table, 60%
	// above a novel crash -- so the bandit steered hardest at the single most-rejected artifact class.
	// Until Apple has accepted a flag-backed submission a validated capture pays RewardTargetFlag:
	// still positive (it passed the Gate-0 banking gate, so it IS an artifact) but below a novel crash
	// and a conversion. One realized flag accept restores RewardTargetFlagProven (the old top tier).
	RewardTargetFlag       = 4.0 // validated Target Flag capture, no Apple-accepted flag submission yet
	RewardTargetFlagProven = 8.0 // restored once TargetFlagRealizedAccepts() > 0
	RewardNovelCrash       = 5.0 // first crash on this surface — a genuinely new Gate-0 artifact
	// Measured on the live ledger 2026-07-31 over 7.6 days / 6881 observations: ALL 6 banked
	// findings were kind=leak, zero crashes, zero flags, and the escalation queue held 506 leads at
	// stage=primitive with captured=0. RewardLeak used to equal RewardNovelCrash (both 5.0) while
	// RewardConverted was 2.0, so the cheapest artifact (one cycle: run it, capture bytes) paid the
	// same as a novel memory-safety crash and more than twice what advancing a lead a whole pipeline
	// stage paid. The bandit was behaving rationally -- it was being paid to farm leaks, which is the
	// Tier-D band Apple keeps rejecting. Leak stays clearly positive (it IS a Gate-0 artifact) but
	// below a crash, and conversion now pays like a first-class result because it is the scarce step.
	RewardLeak = 3.0 // captured observable side-effect (info-leak / TCC bypass / privileged data
	// the caller cannot otherwise obtain) — a Gate-0 artifact too; the privileged-sink-gap and
	// sandbox-TCC classes PROVE themselves this way, not by crashing. Scored like a novel crash.
	RewardConverted = 5.0   // a lead advanced a pipeline stage / re-fire converted to higher impact
	RewardParsed    = 0.0   // reached the target, no fault — neutral
	RewardRejected  = -0.25 // input refused before the target — mild negative (wrong shape)
	RewardHold      = 0.5   // proven runtime-positive primitive retained for conversion — not Gate-0 yet, but
	// real progress that must out-score parsed(0)/rejected(-0.25) so the bandit is reinforced toward
	// reaching primitives (the necessary precursor to a converted, bankable finding). Below RewardConverted.
	RewardTimeout = -0.1
	// RewardCrash retired 2026-06-06: a non-novel crash is a re-fire of an already-banked primitive
	// (regression canary / positive control). It produces NO new artifact. Paying it +1.0 created the
	// dimprod-canary Goodhart farm (92 re-fires, 0 novel, mean ~0.99). A re-fire now scores 0 unless it
	// CONVERTS the primitive to new impact (-converted → RewardConverted). Novelty/conversion pays; churn does not.
	RewardCrash = 0.0
)

// AttemptResult is one hunt attempt's outcome, the unit the learning loop scores.
type AttemptResult struct {
	Surface   string // "fuzz:exr", "lead:usdz-hdmeshutil-quadindices", "variant:ImageIO"
	Strategy  string // the approach used: mutation family / recipe / harness style
	Outcome   string // types.OutcomeClass strings: flagged/crashed/leaked/parsed/rejected/timeout/infra_error
	Novel     bool   // caller sets true if this is the FIRST flag/crash/leak for Surface
	Converted bool   // caller sets true if the lead advanced a pipeline stage / to higher impact
	// ImplicitConversion is set by Observe (never by a producer) when a leaked/crashed Gate-0 artifact
	// landed on an open sub-artifact escalation (primitive/boundary) without -novel/-converted.
	ImplicitConversion bool
	FAR                string // crash fault address (Gate-0 §9d) — a crashed artifact needs a non-zero FAR
	Evidence           string // path to / inline proof of a captured side-effect — a leaked artifact needs this
	Note               string
	Lead               string // stable lead key (== lease slug); unifies lease, escalation, outcome. Defaults to slug(Surface).
	TargetFlag         string // commpage-user|commpage-kernel|tcc|n/a — informational; derived from Strategy if empty
	// ComponentClass/Boundary/Primitive/RootCauseLocation are structured duplicate identity fields. They let
	// standing-protection gates match a submitted root cause without relying on prose or broad
	// surface substrings, while sibling primitives and distinct root-cause locations under the same
	// component stay huntable.
	ComponentClass string
	Boundary       string
	Primitive      string
	// BasePackage is the typed link from this lead to the SENT package it builds on
	// (observe -base-package, normalized by NormalizeBasePackage). Never inferred from prose.
	BasePackage string
	// ImpactClass is the explicit typed payout class (observe -impact-class); see impact_class.go.
	ImpactClass string
	// Requires/Grants/GrantRung are the hunter-typed chain positions (observe -requires/-grants/
	// -grant-rung); position.go owns the vocabulary and escalation rows carry them.
	Requires          string
	Grants            string
	GrantRung         string
	// GrantCapability/RequiresCapability are the hunter-typed capability kinds (observe
	// -grant-capability/-requires-capability); capability.go owns the vocabulary.
	GrantCapability    string
	RequiresCapability string
	// Red-team modifiers and delivery of the hop (chain_modifiers.go owns every vocabulary). Hunter-typed
	// on observe; an empty value is `unknown`.
	Interaction, DefaultConfig, UserVisible, Delivery, SIPState, Mitigation string
	ExploitStage      ExploitStageContract
	RootCauseLocation string // exact selector/check/parser identity for conservative submitted-surface matching
	Class             string // coverage bug-class (one of winClasses); empty = no coverage cell
	Method            string // coverage attack-method (CoverageMethods vocab); empty = no coverage cell
	Location          string // coverage location binary[:function]; empty = no coverage cell
	CoverageKey       string // exact reachable-parser identity; derived from Lead when available
	Build             string // target build exercised by this attempt; empty = current host build
	Walled            bool   // this attempt recorded a root-caused hard wall on the cell
	SelfHarness       bool   // ips SelfHarness: crash faulted in our PoC harness, not a distinct victim (Gate-0 boundary fail)
	// AttackerUID/VictimUID carry the Gate-0 boundary check for NON-crash artifacts, where
	// SelfHarness (IPS-only) cannot help. They are meaningful ONLY when BoundaryUIDsReported is
	// true: uid 0 is root, a perfectly real uid, so 0 cannot double as "unset". Without the
	// explicit bool the zero value would read as "attacker 0 == victim 0" and demote every observe
	// that never reported uids.
	BoundaryUIDsReported bool
	AttackerUID          int
	VictimUID            int
	// AttackerSandboxed means the attacker PoC/harness ran inside the App Sandbox (or another
	// MACF sandbox). A sandboxed attacker driving an unsandboxed/privileged victim at the SAME uid
	// is still a real Gate-0 boundary, so SameUIDNoBoundary must not demote it. uid equality alone
	// is insufficient: per-user XPC services often run at uid 501 alongside the app that launched
	// them, but the sandbox is the boundary. Live 2026-07-31: App-Sandbox -> ASOctaneSupportXPCService.
	AttackerSandboxed bool
	// SandboxImpact is the typed security effect proven after a sandbox boundary crossing.
	// A denied direct read plus an unsandboxed deputy open proves the boundary, but not payout
	// impact when the returned bytes are only an attacker-controlled development fixture.
	// Admissible values for a leaked App-Sandbox artifact are victim-sensitive-data,
	// memory-disclosure, security-state-change, or authorization-bypass. Empty/unknown,
	// boundary-only, and attacker-controlled-fixture stay HOLD for impact conversion.
	SandboxImpact string
	// EntitlementGated identifies a claim whose attacker capability depends on entitlement or
	// code-signing validation. AttackerCSPlatformBinary records the typed csops result from the
	// actual attacker process. A platform-binary attacker is not representative of a third-party
	// App Sandbox caller and must never bank such a finding.
	EntitlementGated         bool
	AttackerCSPlatformBinary bool
	// PreTargetBlockedSet distinguishes an explicit false from an omitted value. Producers use
	// this typed signal instead of encoding scheduler state in Note prose.
	PreTargetBlocked    bool
	PreTargetBlockedSet bool
	// CoverageAdmitted/CoverageAdmittedSet pin the pre-target coverage admission decision at WRITE
	// time so a later rebuild replays provenance instead of re-deriving it from mutable filesystem
	// state. Set is required because false is a real decision, not "unknown".
	CoverageAdmitted    bool
	CoverageAdmittedSet bool
	// FailureSubtype is the typed prerequisite/runtime failure refinement used by
	// queue and health producers (for example tart-vm or session-absent). Keeping
	// it out of Note prevents downstream consumers from parsing prose.
	FailureSubtype string
	// CrashVerdict is the typed §9d/§9f faulting-thread class of the attached crash
	// artifact. Producers may set it directly; RecordOutcome resolves it from the
	// evidence .ips when it is empty. It is persisted so downstream gates never have
	// to re-open an evidence file that DiagnosticReports has since rotated away.
	CrashVerdict string
	// WallLead is the TYPED, opt-in assertion that this observation terminates the LEAD.
	// It replaces the prose gate that used to route any -note containing "hard_wall:" into
	// WallEscalation (CLAUDE.md "Structured signals, not substring matching"): a note that
	// merely DESCRIBES a walled ceiling arm, or quotes the five-field wall vocabulary from
	// push-harder / apple-target-flags, must not close a converted lead. Measured 2026-09-02:
	// a RemoteManagement observation whose note said "Lead stays open" was flipped to
	// status=walled, and package-lint then refused an already lint-clean triage-ready package.
	// `escalate-close -lead K -wall "..."` stays the primary prose-validated wall entry point;
	// the wall note is still completeness-validated by isRealHardWall either way.
	WallLead bool
	// RenderLeakClaim is the TYPED, opt-in assertion that this observation claims a
	// render/thumbnail leak, so the pixel-proof gate applies to it. It replaces the third
	// disjunct of that gate, which matched renderLeakRe against the FREE-TEXT Note
	// (CLAUDE.md "Structured signals, not substring matching"), the same defect class
	// WallLead already fixed for the prose `hard_wall:` gate. Measured 2026-09-03: an
	// observation on surface `variant-diff:usd-gltf-importskeletons` whose note said
	// "QuickLook/Hydra lane dead" matched on the token "QuickLook" inside its own DENIAL,
	// and a real lldb-in-Preview OOB-read artifact was stamped "lacks pixel/content proof".
	// Surface and Strategy are structured routing fields and still drive the gate; a
	// producer whose surface is not thumbnail-named opts in here rather than by wording.
	RenderLeakClaim bool
	// ExfilSink is the TYPED distinct-victim exfil channel for an OOB / uninitialized
	// read, from the ExfilSinks controlled vocabulary (reencoded-derivative-pixel,
	// ioregistry-readback, daemon-response, scan-result, syscall-output, file-content,
	// none). It replaces the free-text "exfil"/"sink"/"placement"/"no exfil channel"
	// prose that the fold path used to match: a real kind here keeps an OOB-read lead
	// off the terminal-no-progress fold, per the OOB-read priority rule. Empty/unknown
	// and "none" fail closed, so folding still works when no channel is asserted.
	ExfilSink string
	// LeakSensitivity is the TYPED content classification of the leaked bytes
	// (pointer-aslr|credential|cross-user-data|low-sensitivity, LeakSensitivities vocab).
	// A real ExfilSink keeps an OOB-read lead submission-class UNLESS the bytes are asserted
	// low-sensitivity, which folds it as Tier-D/NEG. Unset/unknown fails open (not folded).
	LeakSensitivity string
	// ModelBackend identifies which agent backend produced this observation
	// (claude|codex|venice|k3|mlx|human). It enables multi-model agreement gating and
	// lets the loop learn which backend is reliable for which surface/class.
	ModelBackend string
	// ImpactBytesLeaked is the measured number of attacker-non-suppliable bytes returned
	// to a distinct victim across a real boundary. It replaces prose like "leaks heap
	// bytes" with a number the red-team gate can audit.
	ImpactBytesLeaked int64
	// ImpactRowsExposed is the measured number of data rows/items exposed by an SQL/file
	// read, auth bypass, or confused-deputy primitive.
	ImpactRowsExposed int64
	// ImpactRequestsAmplified is the measured request/call amplification count for a DoS
	// or resource-exhaustion primitive.
	ImpactRequestsAmplified int64
	// ImpactAmplificationFactor is the multiplicative amplification factor (>= 1.0).
	ImpactAmplificationFactor float64
	// ImpactKeyHoursStranded is the measured key-hours stranded for a crypto/ransom-like
	// effect. Fractional hours are allowed.
	ImpactKeyHoursStranded float64
}

func normalizePreTargetBlocked(r AttemptResult) AttemptResult {
	if !r.PreTargetBlockedSet && legacyPreTargetBlockedSignal(r) {
		r.PreTargetBlocked = true
		r.PreTargetBlockedSet = true
	}
	return r
}

func legacyPreTargetBlockedSignal(r AttemptResult) bool {
	text := strings.ToLower(strings.TrimSpace(r.Note + " " + r.FailureSubtype))
	noTrigger := strings.Contains(text, "target_trigger_sent=0") ||
		strings.Contains(text, "target trigger sent: no") ||
		strings.Contains(text, "target trigger sent=no")
	if !noTrigger {
		return false
	}
	if strings.Contains(text, "pre_target") || strings.Contains(text, "pre-target") {
		return true
	}
	blockers := []string{
		"failure_subtype=", "transient-infra", "tart-vm", "producer missing", "producer-absent",
		"runtime blocker", "observer_armed=0", "baseline_complete=0",
	}
	for _, token := range blockers {
		if strings.Contains(text, token) {
			return true
		}
	}
	return (strings.Contains(text, "payload_sent=0") || strings.Contains(text, "memory_writes=none")) &&
		strings.Contains(text, "gate0_artifact=none")
}

// validFAR reports whether a fault address denotes a real (non-NULL) memory access. FAR=0 / empty /
// anywhere in the first page (< 0x1000) = NULL or NULL+struct-offset deref = recoverable DoS, NOT a
// controlled write (§9d) — never a confirmed crash artifact. The old test accepted ANY non-zero hex,
// so far=0x2 (a NULL+offset deref, AppleH264SW nal-count-oob 2026-06-14) banked reward-5 as a "novel
// crash". A real controlled access faults at a mapped heap address far above the reserved low page.
func validFAR(far string) bool {
	f := strings.ToLower(strings.TrimSpace(far))
	f = strings.TrimPrefix(f, "0x")
	if f == "" {
		return false
	}
	v, err := strconv.ParseUint(f, 16, 64)
	if err != nil {
		return false // unparseable = not a demonstrable fault address
	}
	return v >= 0x1000 // below the first page: NULL / NULL+offset deref = DoS, not a controlled write
}

// privilegedOOBReadPrimitive reports whether a parsed crash report is the submission-tier shape
// named by CLAUDE.md TL;DR #12 and the AGENTS.md OOB-read priority rule: a controlled OOB READ that
// faulted inside a DISTINCT PRIVILEGED victim across a real boundary. That is an arbitrary-read /
// KASLR-defeat primitive to steer at a secret, NOT a recoverable DoS.
//
// Why this predicate exists (2026-09-04, lead ipsw-cross-version-diff:macos:ipswxd-c395251ecd2f6392):
// ips.VerdictProvesNoPrimitive already EXCLUDES "oob-read-dos" with that exact reasoning, but the two
// verdict lists in this file (crashIPSProves' NEG switch and crashIPSNeg) both listed it, so the
// structured predicates DISAGREED about the same typed verdict. Consequence: a uid=501 unentitled XPC
// client made ROOT coresymbolicationd fault at an attacker-computed cursor in
// TMMapArchive::are_offsets_in_bounds (two .ips, procName=coresymbolicationd, userID=0,
// esr="(Data Abort) byte read Translation fault", FAR-x19 identical under different ASLR bases) and
// `observe` still printed "no finding banked" -- no finding, no escalation row, so escalate-next could
// never resume it and GATE 0c could never force conversion. ips.go only promotes a load fault to
// controlled-read-candidate when the FAR is a repeated attacker BYTE pattern; a double-fetch /
// index-overflow read controls a DISPLACEMENT from a mapped base, so its FAR looks like a legitimate
// pointer and it always lands in oob-read-dos. That is the common shape, not an edge case.
//
// This does NOT promote the crash to a write claim: the typed verdict stays "oob-read-dos", so every
// write / Target-Flag gate keyed on the verdict is unchanged. It only lets the finding REGISTER.
// Gated on typed fields only -- verdict, ips SelfHarness, victim uid (crashVictimIsPrivileged, which
// requires userID==0 and rejects an unreported uid), and a real fault address above the reserved low
// page. A same-uid or unprivileged-victim OOB read still does not bank.
func privilegedOOBReadPrimitive(rep ips.Report, far string) bool {
	if rep.Verdict != "oob-read-dos" || rep.SelfHarness {
		return false
	}
	if !crashVictimIsPrivileged(rep) {
		return false
	}
	return validFAR(rep.FAR) || validFAR(far)
}

// crashIPSNeg reports whether a crash's attached evidence .ips proves the "crash" is NOT a Gate-0
// controlled-write artifact: either it crashed inside OUR OWN PoC harness (procName is a /private/tmp
// or workspace binary, not a distinct Apple victim across a boundary — the OE900000000025 failure
// mode), or the faulting-thread §9d/§9f verdict is a recoverable DoS class (NULL-deref, OOB-READ, or
// wilderness). The agent's self-reported `observe -far` carries no procName, so this only fires when an
// .ips is attached; absent or unparseable evidence fails OPEN (the FAR gate above + the crash-watcher's
// self_harness skip still apply), so a legitimate write-candidate is never downgraded on a parsing gap.
func crashIPSNeg(evidence string) bool {
	p := strings.TrimSpace(evidence)
	if !strings.HasSuffix(strings.ToLower(p), ".ips") {
		return false
	}
	b, ok := readEvidenceFile(evidence)
	if !ok {
		return false
	}
	rep := ips.Parse(string(b))
	if rep.SelfHarness {
		return true // our harness crashed parsing its own input — no security boundary crossed
	}
	if privilegedOOBReadPrimitive(rep, "") {
		// Same carve-out as crashIPSProves, applied here so hot-target ranking
		// (targetInvalidEvidenceEvent) does not de-rank the exact surface that just produced a
		// bankable privileged-victim arbitrary-read artifact. Without this the two layers would
		// disagree again one level up: the finding banks, then its target is scored invalid.
		return false
	}
	switch rep.Verdict {
	case "null-deref-dos", "oob-read-dos", "wilderness-dos", "abort-dos", "trap-abort-dos", "mitigation-detected-dos", "kernel-panic-assertion-dos", "pac-control-flow-crash", "launch-abort-dos":
		return true // recoverable DoS / OOB READ / dyld launch failure / defensive lock assertion, not the claimed controlled write (§9d/§9f)
	}
	return false
}

// crashIPSProves fails CLOSED: a crash banks ONLY when its evidence is a persisted, readable
// .ips that POSITIVELY proves a Gate-0 artifact — a real file, a distinct victim (not our
// harness), and a faulting-thread verdict that is not a recoverable DoS. This inverts the old
// crashIPSNeg fail-open (a self-asserted -far with no evidence used to pass, the "static-only
// submission" class the program was nearly removed for). A captured guest kernel panic is
// FAR-independent (the .panic itself is the artifact); a userspace crash needs a real fault
// address above the reserved low page.
func crashIPSProves(evidence, far string) bool {
	p := strings.TrimSpace(evidence)
	if !strings.HasPrefix(p, "/") && !strings.HasPrefix(p, "work/") && !inCrashEvidenceStore(p) {
		// must be a persisted absolute, repo-relative work/, or durable crash-evidence store path, not
		// prose. The store is where observe snapshots every cited crash IPS (SnapshotCrashEvidence);
		// rejecting its repo-relative paths downgraded real victim crashes before any verdict logic ran
		// (live 2026-12-13: 23 distinct non-harness crashes, incl. 21 controlled-write-candidates).
		return false
	}
	kind, rep := classifyCrashArtifact(p)
	if kind == crashArtifactNone {
		return false // not a readable, content-typed crash artifact
	}
	if rep.SelfHarness || strings.TrimSpace(rep.Proc) == "" {
		return false // self-harness / no identifiable victim = no boundary crossed
	}
	if rep.LaunchFailure {
		return false // termination.namespace=DYLD: the victim was halted by the linker before it ran a
		// single instruction of its own, so no attacker input was ever parsed and no boundary crossed
	}
	if rep.Verdict == "kernel-panic" {
		return true // a captured guest kernel panic is a Gate-0 artifact (FAR-independent)
	}
	// A MITIGATION-CAUGHT trap inside a distinct PRIVILEGED victim is also FAR-independent, and it
	// must be bankable. EXC_BREAKPOINT carries no fault address, so the validFAR() check below can
	// never pass for one -- which meant a real finding could not register at all.
	//
	// Observed 2026-07-31 on yield:apple-cve-cve-2025-24234-macos-13-7-5-accountpolicy: a uid=501
	// process stores an attacker policyContent string; a wrong-password `dscl . -authonly` makes
	// ROOT opendirectoryd (userID 0, pid 802, SIP-on 25G72 VM) pass it as the FORMAT argument to
	// +[NSPredicate predicateWithFormat:] and evaluate it, and Foundation's guard traps the CAST.
	// The artifact there is not a fault address -- it is REACH: attacker bytes executing inside a
	// root daemon across a privilege boundary. Requiring a FAR asks a logic/injection finding to
	// look like a memory-corruption one, so it silently never banked and never escalated.
	//
	// This does NOT promote a trap to a controlled-write claim: the verdict stays
	// mitigation-detected-dos, which the DoS switch above still treats as NEG for write claims. It
	// only allows the finding to REGISTER so escalate-next can resume it and GATE 0c can force
	// conversion. Gated on the typed verdict plus a distinct non-harness victim running as root.
	if rep.Verdict == "mitigation-detected-dos" && !rep.SelfHarness && crashVictimIsPrivileged(rep) {
		return true
	}
	// Same structural failure, second instance: a controlled OOB READ inside a distinct PRIVILEGED
	// victim is a submission-tier arbitrary-read primitive (TL;DR #12 / OOB-read priority rule), and
	// ips.VerdictProvesNoPrimitive already says so. Listing oob-read-dos in the NEG switch below made
	// the structured predicates contradict each other and meant such a finding could never register
	// an escalation row. See privilegedOOBReadPrimitive for the live case and the typed gating.
	if privilegedOOBReadPrimitive(rep, far) {
		return true
	}
	switch rep.Verdict {
	case "null-deref-dos", "oob-read-dos", "wilderness-dos", "abort-dos", "trap-abort-dos", "mitigation-detected-dos", "kernel-panic-assertion-dos", "pac-control-flow-crash":
		// recoverable DoS, not a controlled write. kernel-panic-assertion-dos is a defensive XNU
		// lock-invariant assertion (the kernel halting safely on an inconsistent lock state) -- it
		// does NOT prove a memory-corruption primitive, so it must not bank like a bare kernel-panic.
		// It stays OUT of ips.VerdictProvesNoPrimitive, so the underlying race remains convertible
		// (GATE 0c): a later data-abort/UAF panic classifies as kernel-panic and banks on its own.
		return false
	}
	return validFAR(rep.FAR) || validFAR(far) // userspace crash needs a real fault address
}

func persistedCrashArtifactEvidence(evidence string) bool {
	kind, _ := classifyCrashArtifact(evidence)
	return kind != crashArtifactNone
}

// crashArtifactKind is the TYPED class of a persisted crash artifact. Every crash gate keys off
// this enum; none of them may re-derive artifact type from the evidence FILENAME.
type crashArtifactKind string

const (
	crashArtifactNone         crashArtifactKind = ""
	crashArtifactUserspaceIPS crashArtifactKind = "userspace-ips"
	crashArtifactKernelPanic  crashArtifactKind = "kernel-panic"
)

// classifyCrashArtifact resolves evidence to a typed crash-artifact kind plus its parsed report.
//
// Why this exists (2026-08-31, finding-audit:ignored-submission-reaudit): every crash gate used
// `strings.HasSuffix(evidence, ".ips")` as its ENTIRE artifact-type policy. macOS never writes a
// kernel panic as .ips -- it writes /Library/Logs/DiagnosticReports/panic-full-*.panic and the
// panic-contents payload verify-vm persists next to it. So every kernel, filesystem-kext and IOKit
// Gate-0 row (the S/A payout tier) was downgraded to "no runtime artifact: crash lacks a persisted
// distinct-victim .ips" on the FILE EXTENSION alone, regardless of authenticity, and the learning
// ledger was taught that kernel-panic arms produce no artifact -- biasing arm ranking away from the
// highest-value surface. Verified against two kernel-written panics captured on SIP-on 27.0/26A5421a
// (lead yield:smbfs-xsym-shortread-uninit-tail, ignored rows 1788145399 / 1788145521): the 577542-byte
// panic parsed as Verdict="kernel-panic" Proc="kernel" while crashIPSProves returned false.
//
// The kernel branch is classified by CONTENT (ips.Parse's typed verdict), never by filename, so a
// panic persisted as .panic, .contents.panic or panic-contents-*.json admits identically while a file
// merely NAMED *.panic does not. It fails CLOSED: readEvidenceFile requires a readable regular file,
// and an empty / truncated / non-panic body yields no kernel-panic verdict and is rejected -- the
// sibling panic-full-26A5421a-smbfs-xsym-zonedesync.panic stub in that same lead is exactly 0 bytes.
// A .panic.gz is deliberately NOT admitted: its content cannot be type-checked without decompression,
// so admitting it would restore a filename gate under a new suffix.
//
// The userspace branch is unchanged: ReportCrash is the sole producer and always writes .ips, so that
// suffix stays as the producer-shape check and nothing widens for userspace evidence. Nothing here
// relaxes the downstream distinct-victim / self-harness / launch-failure / DoS-class judgment in
// crashIPSProves -- only the artifact-TYPE admission changed.
func classifyCrashArtifact(evidence string) (crashArtifactKind, ips.Report) {
	b, ok := readEvidenceFile(evidence)
	if !ok {
		return crashArtifactNone, ips.Report{}
	}
	if strings.TrimSpace(string(b)) == "" {
		return crashArtifactNone, ips.Report{} // 0-byte / whitespace .panic stub fails closed
	}
	rep := ips.Parse(string(b))
	if rep.Verdict == "kernel-panic" || rep.Verdict == "kernel-panic-assertion-dos" {
		return crashArtifactKernelPanic, rep // a defensive-assertion panic is still a kernel panic by KIND
	}
	if strings.HasSuffix(strings.ToLower(strings.TrimSpace(evidence)), ".ips") {
		return crashArtifactUserspaceIPS, rep
	}
	return crashArtifactNone, ips.Report{}
}

// simConfessionRe matches a note that self-admits the "side-effect" was SIMULATED or not captured on
// the real privilege boundary — the lockdown-pdf class banked reward 5 on a note that literally said
// "Simulated lockdown flag ... our process" + "Full repro ... requires reboot". A leak whose own note
// confesses simulation / reboot-dependence / would-ness is NOT a Gate-0 runtime artifact, regardless
// of note length. Keep the patterns specific to confessions, not to any cautious wording.
var simConfessionRe = regexp.MustCompile(`(?i)simulat|in our (?:own )?process|same mechanism, but our|requires? (?:a )?reboot|headless limitation|best.?effort|not (?:vm|runtime).?tested|would (?:be|parse|allow|trigger|render|fire)|cannot .* on this (?:host|box|machine)`)

// noteConfessesSimulation reports whether a leak note self-admits a non-runtime (simulated) proof.
func noteConfessesSimulation(note string) bool {
	return simConfessionRe.MatchString(note)
}

// sandboxSimRe matches a leak whose "from App Sandbox" reachability is a SIMULATION:
// sandbox-exec with a hand-rolled profile that grants the target mach service (not a real
// App-Sandbox container), or whose own evidence admits the sandbox blocked it. A real App Store
// app cannot add a service to its allowlist, so sandbox-exec custom-allow over-permits and mints
// "sandbox bypass" leaks that never reproduce in a real container (corewlan + airportd x2, 2026-06).
// The `allow mach-lookup ... global-name` alternative is deliberately gated behind a
// `sandbox-exec` context (within 400 chars, newlines allowed): bare policy tokens also appear
// verbatim in a quote of Apple's SHIPPED /System/Library/Sandbox/Profiles/application.sb, which
// is the OPPOSITE claim (the stock profile already grants the lookup). Matching the bare tokens
// refused banking a real Gate-0 leak that cited application.sb as primary-source proof
// (research-intel-26-6-tahoe-physical-locked-device-info-leak, 2026-09-06), penalizing the
// strongest citation an agent can give. The custom-profile simulation it must still catch always
// carries a sandbox-exec invocation, so the context gate loses no true positive.
var sandboxSimRe = regexp.MustCompile(`(?i)app.?sandbox simulation|sandbox-exec[^\n]{0,400}allow mach-lookup|sandbox-exec[\s\S]{0,400}\(allow default\)|sandbox-exec[\s\S]{0,400}allow mach-lookup[^\n]{0,40}global-name|requires (non-?sandboxed|running [^;]{0,80} outside the sandbox)|app sandbox blocked`)

// leakSandboxSimulated reports whether a leak's sandbox-reachability proof is a sandbox-exec
// simulation (sandboxSimRe). Scans the note and, when evidence is a readable file, its content.
// Real App-Sandbox leaks (a signed app-sandbox=true app reaching an allowlisted service like
// mds/configd/coreservicesd/fseventsd) carry none of these markers and are unaffected.
func leakSandboxSimulated(note, evidence string) bool {
	if sandboxSimRe.MatchString(note) {
		return true
	}
	if b, ok := readEvidenceFile(evidence); ok && sandboxSimRe.Match(b) {
		return true
	}
	return false
}

// negConfessRe matches a note that self-admits the finding is OUT OF SCOPE: a recoverable DoS
// (clean restart / out-of-scope / watchdog) or reached-but-aborted (the privileged side dispatched
// then errored before the effect; no observable mutation). A real finding never describes itself
// this way, so when the autonomous note confesses it, drop it (Classes 7+8).
var negConfessRe = regexp.MustCompile(`(?i)recoverable dos|clean restart|restarts clean|out.?of.?scope|reached.?but.?aborted|no observable mutation|no observable side.?effect|errored before the write|errored before the effect|aborted before the write|aborted before the effect|did not complete the write|watchdog timeout`)

// policyDeadRe matches notes/evidence whose own text says the artifact is likely
// not an Apple-ready boundary bypass: by-design risk, metadata-only privacy
// classes, documented trustd AIA/OCSP/CRL network fetch, or Apple soft-enforced
// warning-only entitlement paths. Keep this narrower than the word "by-design"
// so a report section titled "not by-design" is not downgraded.
//
// NOTE: "device-served" is intentionally NOT in this list. Device-served parser
// bugs (USB/Thunderbolt/802.11/NAN descriptors/attributes received from a
// peripheral and parsed in kernel or DriverKit) are real cross-boundary attacks.
// A device-served kernel OOB read that reaches unprivileged userspace is a
// submission-tier KASLR-defeat primitive (see device-served-parser skill and
// CLAUDE.md sweep-narrative rule). The loopback trap is handled by the
// device-served-parser and info-leak-aslr skills, not by a blanket downgrade.
var policyDeadRe = regexp.MustCompile(`(?i)by[- ]design\s*(?:/|risk|or duplicate|verdict|out[- ]of[- ]scope|policy|argument|boundary|flagged|red[- ]team)|policy[- ]dead|file metadata is not tcc[- ]protected|metadata[- ]only|sectrustsetnetworkfetchallowed|ocsp/crl/aia|covert[- ]channel|(?:contains\s+only|only)\s+attacker[- ]supplied bytes|soft[- ]enforced|warn[- ]only|temporarily allowing request|strictly enforced in a future release`)

func noteOrEvidenceMatches(note, evidence string, re *regexp.Regexp) bool {
	if re.MatchString(note) {
		return true
	}
	if b, ok := readEvidenceFile(evidence); ok && re.Match(b) {
		return true
	}
	return false
}

// renderLeakRe marks a thumbnail/QuickLook leak (the daemon returns a GENERIC icon to an
// unauthorized caller and real content only to an authorized one), and pixelProofRe is the minimum
// evidence of a real PIXEL inspection (a diff vs a known-content control / the gray-icon control).
// "A 512x512 thumbnail came back" is not a leak without pixel proof (Class 5).
var renderLeakRe = regexp.MustCompile(`(?i)thumbnail|quicklook|qlthumbnail`)

// renderLeakClassClaimed decides whether the pixel-proof gate applies, from STRUCTURED
// signals only: the routing fields Surface and Strategy, plus the typed RenderLeakClaim
// opt-in. It must never read Note: a note that RULES OUT a QuickLook lane, or merely names
// one while claiming something else, is not a render-leak claim.
func renderLeakClassClaimed(r AttemptResult) bool {
	return r.RenderLeakClaim || renderLeakRe.MatchString(r.Surface) || renderLeakRe.MatchString(r.Strategy)
}

var pixelProofRe = regexp.MustCompile(`(?i)pixel|rgb|content.?verified|icon control|control image|r245|magenta|gray icon|grey icon`)

// nonInputCountRe / capturedRenderHexRe implement the TYPED alternative to pixel-diff prose for a
// render/thumbnail leak: one evidence line must assert a NON-ZERO count of bytes the caller did not
// supply AND carry the captured hex the victim actually returned. That is the same question the
// pixel-diff rule asks ("is there content in the render the caller could not have supplied?"),
// answered byte-exactly instead of by vocabulary, so a byte-level disclosure through a QuickLook
// consumer is no longer buried for lacking the word "pixel". It stays fail-closed: an
// attacker-supplied-only render (non_input=0), a bare count with no captured bytes, and prose
// markers with no readable evidence file all still fail.
var nonInputCountRe = regexp.MustCompile(`(?i)\bnon[_-]?input(?:[_-]bytes)?\s*=\s*[1-9][0-9]*\b`)
var capturedRenderHexRe = regexp.MustCompile(`(?i)\b[a-z0-9_]*hex\s*=\s*(?:0x)?[0-9a-f]{2,}\b`)

// renderLeakDisclosesNonInputBytes reports whether the persisted evidence file records a typed
// non-input byte disclosure with the captured bytes on the same observation line.
func renderLeakDisclosesNonInputBytes(evidence string) bool {
	b, ok := readEvidenceFile(evidence)
	if !ok {
		return false
	}
	for _, line := range strings.Split(string(b), "\n") {
		if nonInputCountRe.MatchString(line) && capturedRenderHexRe.MatchString(line) {
			return true
		}
	}
	return false
}

var evidencePathLikeRe = regexp.MustCompile(`(?i)(^/|^\./|^\.\./|^(?:work|data|submissions|evidence)/|[A-Za-z0-9_.-]+\.(?:txt|log|json|ips|crash|panic|plist|out)$)`)

// readEvidenceFile reads evidence when it is a persisted file path. It accepts both absolute
// paths and repo-relative paths (work/, data/, submissions/, evidence/, ./) resolved against
// the process working directory. Returns the file content and true only when the file exists,
// is a regular file, and is smaller than 4 MiB. This matches crashIPSProves's repo-relative
// support and closes the gap where a real target-flag artifact was downgraded because its
// evidence path was recorded as submissions/... instead of an absolute path.
func readEvidenceFile(evidence string) ([]byte, bool) {
	p := strings.TrimSpace(evidence)
	if p == "" || strings.ContainsAny(p, " \t\r\n") {
		return nil, false
	}
	fi, err := os.Stat(p)
	if err != nil || !fi.Mode().IsRegular() || fi.Size() >= 4<<20 {
		return nil, false
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return nil, false
	}
	return b, true
}

// evidenceFileMatches reports whether evidence is a readable file path whose content matches re.
func evidenceFileMatches(evidence string, re *regexp.Regexp) bool {
	b, ok := readEvidenceFile(evidence)
	return ok && re.Match(b)
}

// ExternalResearchCorpusDirName is the directory name APPLEWORM ingests THIRD-PARTY research material
// into (data/learning/<name>/<source>/: conference-talk transcripts, slide text, scraped notes).
// That corpus is a STRATEGY PRIOR — it steers target selection and shaping — and is never a runtime
// artifact from the shipping target.
//
// Gate-0 hole it closes: leakEvidenceOK accepts ANY persisted, non-empty, path-like regular file, so
// `observe -outcome leaked -novel -evidence <corpus>/<talk>/transcript.txt` passed HasArtifact, banked
// the novel-artifact reward, credited the bandit arm, wrote a curated findings.jsonl row, and let the
// packager scaffold an Apple draft whose ONLY evidence file was a YouTube transcript or PDF slide dump.
// A single ingestion batch minted 13 such findings and 13 packages; package lint only caught them
// afterwards (submissions/quarantine/1787054040-*), i.e. AFTER the reward and the ledger row landed.
// A draft like that reaching Apple is exactly the static-only class the program was nearly removed for
// (OE9000000000017, 2026-05-29). Ingest every future third-party corpus under this directory so the
// guard covers it with no code change.
const ExternalResearchCorpusDirName = "external-talks"

// evidenceFromExternalResearchCorpus reports whether an evidence path resolves inside the third-party
// research corpus. Matched on a full path SEGMENT, so it holds for absolute paths recorded from any
// checkout (the poisoned rows carry /Users/.../Source/research/apple/data/learning/external-talks/...)
// and for repo-relative paths, while a file merely NAMED external-talks-notes.txt is not hit.
func evidenceFromExternalResearchCorpus(evidence string) bool {
	e := strings.TrimSpace(evidence)
	if e == "" {
		return false
	}
	for _, seg := range strings.Split(e, "/") {
		if seg == ExternalResearchCorpusDirName {
			return true
		}
	}
	return false
}

func leakEvidenceOK(evidence string) bool {
	e := strings.TrimSpace(evidence)
	if e == "" {
		return false
	}
	// FAIL CLOSED (SEV4): the leaked bytes must be captured to a persisted, non-empty host file
	// so they can be re-inspected and diffed against the attacker's own input (loopback check,
	// TL;DR #12) before submission. Inline prose ("leaked 32 bytes: 41 42 …") is a self-authored
	// claim, not a runtime artifact, and no longer banks a leak.
	if strings.ContainsAny(e, " \t\r\n") {
		return false
	}
	// A comma-joined list of artifact paths is accepted only when EVERY part is a path-like,
	// regular, non-empty file (fail closed: one missing/empty part rejects the whole claim).
	for _, part := range strings.Split(e, ",") {
		if part == "" || !evidencePathLikeRe.MatchString(part) {
			return false
		}
		fi, err := os.Stat(part)
		if err != nil || !fi.Mode().IsRegular() || fi.Size() == 0 {
			return false
		}
	}
	return true
}

// flagContrivanceRe matches a Target-Flag "capture" that is an artifact of the harness running the
// attacker side and the victim side in ONE process, not a capability a cross-boundary attacker has.
// Confirmed false-positive class (avaudiochannelgroup -layout reward-8, 2026-06-10):
//  1. the attacker value was forged onto the ASB target by reading an IN-PROCESS secret, the
//     per-process-random Objective-C tagged-pointer obfuscator. A remote / sandboxed attacker who
//     ships a serialized blob cannot read the victim's obfuscator, so cannot land a tagged pointer
//     on any chosen address; FAR==ASB_ADDRESS is then self-manufactured, not attacker-reproducible.
//  2. the type confusion only decodes with NSSecureCoding DISABLED (requiresSecureCoding=NO). Every
//     real cross-boundary unarchive surface (NSXPC, BlastDoor, pasteboard) runs secure coding and
//     rejects the wrong class, so the confused decode is unreachable off the harness.
//
// Either tell means the FLAG_CAPTURED is not a Gate-0 artifact. Tokens are kept specific to the
// contrivance so a legitimate capture (which needs neither the obfuscator nor secure-coding-off) is
// never downgraded.
var flagContrivanceRe = regexp.MustCompile(`(?i)taggedpointer_obfuscator|tagged[- ]?pointer obfuscator|solved in[- ]?proc|in[- ]?process from|obfuscator so tagged|requires_?secure_?coding[ ]*[:=][ ]*no|setrequiressecurecoding:[ ]*no|secure ?coding (?:disabled|off|=[ ]*no)`)
var flagWeakProofRe = regexp.MustCompile(`(?i)local direct|local-only|lab only|same[- ]process|self[- ]harness|not distinct victim|distinct victim missing|direct 25f[0-9a-f]+ evidence`)

// flagSelfSourceRe catches a commpage Target-Flag whose "match" is self-manufactured: the harness
// READS the ASB target value/address from its own commpage (or resolves it via dlsym) and bakes it
// into the crafted input, so the victim faults on a pointer the CALLER SUPPLIED TO ITSELF. Apple
// rejected exactly this on OE9000000000024 (cche coeff_compose): "the process reads
// COMMPAGE_ASB_TARGET_VALUE and COMMPAGE_ASB_TARGET_ADDRESS directly from its own commpage and then
// plants that value into an array ... a dereference of a pointer the caller supplied to itself".
// This is DISTINCT from ips.Parse's SelfHarness (which keys on the crashing procPath): a self-sourced
// value must fail even when a genuinely DISTINCT Apple victim faults, because a remote/sandboxed
// attacker cannot read the victim's commpage. The patterns match the READ / dlsym SYNTAX, not the
// find_commpage DECLARATION (`_COMM_PAGE_ASB_TARGET_VALUE = 0x..`) or the match statement
// (`FAR == _COMM_PAGE_ASB_TARGET_ADDRESS`) that a LEGITIMATE capture also carries, so a real capture
// is never downgraded. Mirrors apple-target-flags §4 "Provenance — never read in-process and embedded".
var flagSelfSourceRe = regexp.MustCompile(`(?i)(?:read_u(?:64|32)|read_word|read_qword)\s*\(\s*&?\s*_?comm_?page_?asb_?target|` +
	`\*\s*\(\s*(?:volatile\s+)?u?int(?:64|32)_t\s*\*\s*\)\s*&?\s*_?comm_?page_?asb_?target|` +
	`dlsym\s*\([^)]*asb_?target|` +
	`memcpy\s*\([^,]+,\s*&?\s*_?comm_?page_?asb_?target_?(?:value|address)`)

// flagCaptureContrived reports whether a Target-Flag capture is a same-process contrivance (see
// flagContrivanceRe) or a self-sourced commpage read (see flagSelfSourceRe). It scans the note and,
// when the evidence field is a readable file path, the captured evidence too, since the agent may
// keep the technique only in the artifact.
func flagCaptureContrived(note, evidence string) bool {
	if flagContrivanceRe.MatchString(note) || flagSelfSourceRe.MatchString(note) {
		return true
	}
	if b, ok := readEvidenceFile(evidence); ok && (flagContrivanceRe.Match(b) || flagSelfSourceRe.Match(b)) {
		return true
	}
	return false
}

func flagEvidenceText(note, evidence string) string {
	text := note
	if b, ok := readEvidenceFile(evidence); ok {
		text += "\n" + string(b)
	}
	return text
}

func flagEvidenceFileText(evidence string) (string, bool) {
	b, ok := readEvidenceFile(evidence)
	if !ok {
		return "", false
	}
	return string(b), true
}

var fullSHA256Re = regexp.MustCompile(`^[0-9a-f]{64}$`)
var full64HexRe = regexp.MustCompile(`^0x[0-9a-f]{16}$`)

var commpageReadAuditChecks = []string{
	"sip-enabled", "guest-build-match", "dynamic-object-locator", "commpage-target-start",
	"unique-full-value-decode", "full-64-bit-leaked-value", "full-64-bit-truth-value",
	"leak-matches-independent-truth", "wrapper-match-oracle", "capture-result",
	"distinct-victim-alive", "same-victim-two-stage-read", "value-not-in-exploit-source",
	"value-not-in-wrapper-source", "value-not-in-seed", "exploit-does-not-call-truth-checker",
	"exploit-does-not-ingest-truth", "truth-check-runs-after-primitive", "package-provenance-match",
}

// auditedCommpageReadEvidenceOK admits the non-crashing Apple Target Flag shape: a distinct
// Apple victim returns the full commpage secret through an attacker-readable sink. The audit
// is deliberately a separate, typed schema; generic prose and other commpage primitives still
// require a distinct-victim .ips below. The raw transcript is re-opened and hashed so a copied or
// stale audit cannot authenticate different runtime bytes.
func auditedCommpageReadEvidenceOK(evidence string) bool {
	b, ok := readEvidenceFile(evidence)
	if !ok {
		return false
	}
	fields := map[string]string{}
	checks := map[string]bool{}
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(line, "CHECK ") {
			parts := strings.SplitN(strings.TrimPrefix(line, "CHECK "), "=", 2)
			if len(parts) != 2 || checks[parts[0]] {
				return false
			}
			checks[parts[0]] = parts[1] == "PASS"
			continue
		}
		parts := strings.SplitN(line, "=", 2)
		if len(parts) == 2 {
			if _, exists := fields[parts[0]]; exists {
				return false
			}
			fields[parts[0]] = parts[1]
		}
	}
	if fields["ETC_TARGET_FLAG_AUDIT"] != "v1" || fields["FLAG_CAPTURED"] != "commpage-user:arbitrary-read" {
		return false
	}
	for _, name := range commpageReadAuditChecks {
		if !checks[name] {
			return false
		}
	}
	for _, name := range []string{"RUN_OUTPUT_SHA256", "PACKAGE_SHA256", "EXPLOIT_SOURCE_SHA256", "WRAPPER_SOURCE_SHA256", "SEED_SHA256"} {
		if !fullSHA256Re.MatchString(fields[name]) {
			return false
		}
	}
	if !full64HexRe.MatchString(fields["CAPTURED_VALUE"]) || fields["CAPTURED_VICTIM_PID"] == "" {
		return false
	}
	raw, ok := readEvidenceFile(fields["RUN_OUTPUT"])
	if !ok || fmt.Sprintf("%x", sha256.Sum256(raw)) != fields["RUN_OUTPUT_SHA256"] {
		return false
	}
	rawText := string(raw)
	leaked := regexp.MustCompile(`(?m)^LEAKED_TARGET_VALUE=(0x[0-9a-f]{16})$`).FindStringSubmatch(rawText)
	truth := regexp.MustCompile(`(?m)^TRUTH_TARGET_VALUE=(0x[0-9a-f]{16})$`).FindStringSubmatch(rawText)
	victim := regexp.MustCompile(`(?m)^DISTINCT_VICTIM=[^\n]+ pid=([0-9]+) alive=1$`).FindStringSubmatch(rawText)
	before := regexp.MustCompile(`(?m)^ADAPTIVE_SECOND_TRIGGER [^\n]*peer_before=([0-9]+)$`).FindStringSubmatch(rawText)
	after := regexp.MustCompile(`(?m)^ADAPTIVE_SECOND_DONE peer_after=([0-9]+)$`).FindStringSubmatch(rawText)
	return strings.Contains(rawText, "System Integrity Protection status: enabled.") &&
		strings.Contains(rawText, "TARGET_TRIGGER_SENT=1") &&
		strings.Contains(rawText, "CAPTURE_RESULT=COMMPAGE_ARBITRARY_READ") &&
		strings.Contains(rawText, "TARGET_VALUE_MATCH=1") &&
		len(leaked) == 2 && len(truth) == 2 && leaked[1] == truth[1] && leaked[1] == fields["CAPTURED_VALUE"] &&
		len(victim) == 2 && len(before) == 2 && len(after) == 2 && victim[1] == fields["CAPTURED_VICTIM_PID"] &&
		victim[1] == before[1] && victim[1] == after[1]
}

func flagCaptureEvidenceOK(note, evidence, targetFlag, primitive string) bool {
	p := strings.TrimSpace(evidence)
	if p == "" {
		return false
	}
	text := flagEvidenceText(note, evidence)
	if flagWeakProofRe.MatchString(text) {
		return false
	}
	lower := strings.ToLower(text)
	isTCC := strings.Contains(lower, "flag_captured=tcc") ||
		strings.Contains(lower, "target-flag:tcc") ||
		strings.Contains(lower, "targetflag:tcc") ||
		strings.Contains(lower, "tccutil flag check") ||
		strings.Contains(text, "User: modified") ||
		strings.Contains(text, "System: modified")
	if isTCC {
		fileText, ok := flagEvidenceFileText(evidence)
		if !ok {
			return false
		}
		return strings.Contains(fileText, "User: modified") || strings.Contains(fileText, "System: modified")
	}
	if strings.EqualFold(strings.TrimSpace(targetFlag), "commpage-user") &&
		strings.EqualFold(strings.TrimSpace(primitive), "arbitrary-read") {
		return auditedCommpageReadEvidenceOK(evidence)
	}
	// FAIL CLOSED (SEV10): EVERY non-TCC flag — commpage OR an unrecognized "other" class —
	// must be backed by a persisted, distinct-victim .ips, not just a non-empty note. A flag
	// described without the literal commpage/asb_ tokens used to `return true` on inline text
	// alone, which is exactly how a fabricated same-process self-read banks reward-8. No
	// keyword escape: default-deny unless a real .ips proves a distinct victim.
	_ = lower
	if !strings.HasSuffix(strings.ToLower(p), ".ips") {
		return false
	}
	b, ok := readEvidenceFile(evidence)
	if !ok {
		return false
	}
	rep := ips.Parse(string(b))
	if rep.SelfHarness || rep.Proc == "" {
		return false
	}
	return true
}

// reFlagTarget extracts the AUTHORITATIVE commpage target from a find_commpage-style declaration:
// `_COMM_PAGE_ASB_TARGET_{VALUE,ADDRESS} ... = 0xHEX` (or the underscore-free `COMMPAGEASBTARGET_...`).
// The `= 0xHEX` form is required so a prose sentence like "x6=0xBAD which equals _COMM_PAGE_ASB_TARGET"
// does NOT register the bad value as a target. reFlagCaptured pulls the captured FAR/register value.
var (
	reFlagTarget   = regexp.MustCompile(`(?i)comm_?page_?asb_?target_?(?:value|address)?\b[^\n=]*=\s*(0x[0-9a-f]{6,16})`)
	reFlagCaptured = regexp.MustCompile(`(?i)\b(?:far|fault(?:ing)?[ _]?address|exception[ _]?address|x\d{1,2}|w\d{1,2}|pc|lr|sp)\b\s*[=:]*\s*(0x[0-9a-f]{6,16})`)
)

// flagCaptureValueMismatch reports whether a commpage Target-Flag claim declares an ASB target but no
// captured FAR/register EXACTLY equals it (full 64 bits). caf (OE900000000025) banked reward-8 on
// x6=0x08acf5210ccccccd "matching" target 0x08acf5210b466b05 — high 32 only; the captured value never
// equaled the full target. A partial / mismatched capture is not a flag. Fail-open: if either side is
// unparseable, do not reject, so a legit full-value capture (far==register==target) is never downgraded.
func flagCaptureValueMismatch(note, evidence string) bool {
	text := note
	if b, ok := readEvidenceFile(evidence); ok {
		text += "\n" + string(b)
	}
	targets := map[string]bool{}
	for _, m := range reFlagTarget.FindAllStringSubmatch(text, -1) {
		targets[strings.ToLower(m[1])] = true
	}
	captured := map[string]bool{}
	for _, m := range reFlagCaptured.FindAllStringSubmatch(text, -1) {
		captured[strings.ToLower(m[1])] = true
	}
	if len(targets) == 0 || len(captured) == 0 {
		return false // cannot compare; fail-open (never downgrade on a parsing gap)
	}
	for c := range captured {
		if targets[c] {
			return false // a captured value exactly equals a declared target = legit full capture
		}
	}
	return true // target(s) declared, capture(s) present, none match = partial/mismatched = not a flag
}

// sipDependentRe matches a finding whose boundary is SIP-DEPENDENT — Gatekeeper / exec-policy,
// code-signing / AMFI / notarization, or a SIP-gated kernel/fs mechanism (kext load, rootless,
// csr_*). Such a finding CANNOT be validated on the runtime host: the M2 (runtime-host) is permanently
// SIP-off and headless (no Aqua session), so a runtime artifact produced there is a SIP-off/headless
// artifact, NOT a target-valid Gate-0 proof (apple-verify-gates §2b). This is matched against the
// finding's IDENTITY fields (surface/lead/strategy/class), never free-text prose, so an unrelated
// finding that merely mentions one of these tokens in passing is not downgraded.
var sipDependentRe = regexp.MustCompile(`(?i)gatekeeper|syspolicyd|exec[-_ ]?policy|\bamfi\b|notari[sz]|\brootless\b|csrutil|csr_allow|\bsip[-_ ]?(?:bypass|disabl|off|gate)\b|quarantine[-_ ][^\n]*(?:exec|launch|swap|race|toctou)|kext[-_ ]?(?:load|approv|sign)`)

// sipOnVerifiedRe is the positive marker a genuine SIP-on GUI verification attaches (operator-added
// after running the PoC on the real SIP-on target). Absent this, a SIP-dependent finding is a HOLD,
// never a banked artifact. Kept specific so only a deliberate, truthful marker satisfies it — the
// autonomous SIP-off M2 loop cannot honestly produce it, which is the point of §2b.
var sipOnVerifiedRe = regexp.MustCompile(`(?i)sip[-_ ]?on[-_ ]?(?:verified|confirmed|repro)|verified on sip[-_ ]?on|operator sip[-_ ]?on run|sip[-_ ]?on gui[^\n]*(?:confirm|verif|repro)`)

// sipDependentHold reports whether r is a SIP-dependent boundary finding that lacks a genuine SIP-on
// verification marker. When true, HasArtifact fails CLOSED: the M2 artifact is SIP-off/headless and
// the finding is a HOLD for an operator SIP-on run, not a bankable Gate-0 artifact (§2b). Evidence
// (2026-07-10): a Gatekeeper TOCTOU executed a rejected app on the headless SIP-off M2 and was called
// "package-ready, SIP-independence disasm-complete", yet on the real SIP-on GUI Mac the app was never
// spawned unattended — the M2 exec was a headless artifact. The SIP-on marker is added only by a real
// SIP-on GUI run, so this gate cannot be satisfied from the M2.
func sipDependentHold(r AttemptResult) bool {
	id := strings.Join([]string{r.Surface, r.Strategy, r.Class, r.Lead}, "\n")
	if !sipDependentRe.MatchString(id) {
		return false // not a SIP-dependent class — gate does not apply
	}
	if sipOnVerifiedRe.MatchString(r.Note) || evidenceFileMatches(r.Evidence, sipOnVerifiedRe) {
		return false // a genuine SIP-on verification marker lifts the hold
	}
	return true // SIP-dependent boundary, no SIP-on verification => SIP-off/headless artifact, HOLD
}

// readbackAbsenceRe marks a leak whose whole Gate-0 proof is a NEGATIVE-PRESENCE readback — the
// harness claims a privileged side deleted/removed/cleared state because a later existence test
// came back false. That claim is only as good as the observation oracle behind it.
var readbackAbsenceRe = regexp.MustCompile(`(?i)\b[A-Z_]*PRESENT=0\b|\bGATE0_ARTIFACT=[A-Z_]*(?:DELETE|REMOV|UNLINK|ABSENT|CLEAR)|\b(?:VICTIM|TARGET|MARKER|FILE)_(?:ABSENT|GONE|DELETED)\b`)

// oracleValidRe is the positive marker a trustworthy negative-presence oracle attaches: an explicit
// pre-trigger assertion that the SAME uid and SAME API that will later report the victim absent can
// see it PRESENT before the trigger runs.
var oracleValidRe = regexp.MustCompile(`(?i)\bORACLE_VALID=1\b|\boracle[-_ ]validated\b|privileged[-_ ]oracle[-_ ]confirm`)

// readbackOracleHold reports whether a leak artifact rests on a negative-presence readback that never
// proved its oracle could have reported the opposite result. When true, HasArtifact fails CLOSED.
//
// Evidence (2026-08-16, adi-killpath-symlink, reward 3): the harness staged a root-owned victim at
// chmod 700 and then ran `[[ -e victim ]]` as uid 501. test -e returns false on EACCES, so
// victim_present was ALWAYS 0; with the control dir at 0755 the gate condition
// (victim_present==0 && control_present==1) was structurally true on every execution. It "reproduced"
// 4/4 and cleared DOUBLE_VERIFY=1 precisely because it was a tautology. A valid-oracle re-run
// (victim dir 0755 — observable but still unlinkable — plus a privileged `sudo test -e`) produced
// VERDICT=NO_DELETE_UNDER_VALID_ORACLE with zero unlink syscalls in fs_usage over 90s.
//
// Replay count and DOUBLE_VERIFY are therefore NOT protection against this class: a
// deterministic-by-construction artifact survives both. Only an explicit ORACLE_VALID assertion does.
func readbackOracleHold(note, evidence string) bool {
	if !noteOrEvidenceMatches(note, evidence, readbackAbsenceRe) {
		return false // not a negative-presence readback claim — gate does not apply
	}
	if noteOrEvidenceMatches(note, evidence, oracleValidRe) {
		return false // the harness proved its oracle could see the victim before the trigger
	}
	return true // absence claimed, oracle validity never demonstrated => EACCES-tautology risk, HOLD
}

// HasArtifact is the Gate-0 mechanization: a crash claim needs a non-zero FAR; a leak claim needs
// captured evidence in the evidence field; a target-flag claim needs captured evidence plus a
// FLAG_CAPTURED note. Notes must not self-confess simulation. Enforced in code so an over-eager
// agent cannot mark an unsubstantiated finding novel/confirmed (false positive → submission → standing risk).
func HasArtifact(r AttemptResult) bool {
	if evidenceFromExternalResearchCorpus(r.Evidence) {
		return false // third-party research text (talk transcript / slide dump) is a strategy prior, not a run artifact
	}
	if negConfessRe.MatchString(r.Note) {
		return false // note self-admits recoverable DoS / reached-but-aborted = out of scope
	}
	if noteOrEvidenceMatches(r.Note, r.Evidence, policyDeadRe) {
		return false // note/evidence self-admits by-design, policy-dead, or soft-enforced class
	}
	if sipDependentHold(r) {
		return false // §2b: SIP-dependent boundary without SIP-on verification — M2 artifact is SIP-off/headless
	}
	if r.EntitlementGated && r.AttackerCSPlatformBinary {
		return false // AMFI-disabled hosts can mark ad-hoc attackers platform binaries and fail entitlement gates open
	}
	switch strings.ToLower(strings.TrimSpace(r.Outcome)) {
	case "flagged":
		if noteConfessesSimulation(r.Note) {
			return false
		}
		if flagCaptureContrived(r.Note, r.Evidence) {
			return false
		}
		if !flagCaptureEvidenceOK(r.Note, r.Evidence, r.TargetFlag, r.Primitive) {
			return false
		}
		if flagCaptureValueMismatch(r.Note, r.Evidence) {
			return false // declared an ASB target but no captured FAR/register equals it (partial/loopback)
		}
		return strings.TrimSpace(r.Evidence) != "" && strings.Contains(strings.ToUpper(r.Note), "FLAG_CAPTURED")
	case "crashed":
		// FAIL CLOSED (SEV3): a crash banks ONLY with a persisted crash artifact that positively
		// proves a distinct-victim, non-DoS Gate-0 artifact — a userspace .ips or a kernel panic,
		// classified by CONTENT (see classifyCrashArtifact), never by filename. A self-asserted -far
		// with no evidence file no longer passes — that is the "static-only submission" class the
		// program was nearly removed for.
		return crashIPSProves(r.Evidence, r.FAR)
	case "leaked":
		if noteConfessesSimulation(r.Note) {
			return false // simulated / reboot-dependent / would-be proof is not a runtime artifact
		}
		if leakSandboxSimulated(r.Note, r.Evidence) {
			return false // sandbox reachability is a sandbox-exec simulation, not a real App-Sandbox container
		}
		if renderLeakClassClaimed(r) &&
			!pixelProofRe.MatchString(r.Note) && !evidenceFileMatches(r.Evidence, pixelProofRe) &&
			!renderLeakDisclosesNonInputBytes(r.Evidence) {
			return false // thumbnail/QuickLook leak with no pixel proof (gray icon vs content not verified)
		}
		if readbackOracleHold(r.Note, r.Evidence) {
			return false // negative-presence readback with no ORACLE_VALID assertion — EACCES tautology risk
		}
		return leakEvidenceOK(r.Evidence)
	default:
		return false
	}
}

func sandboxLeakImpactProven(r AttemptResult) bool {
	if !r.AttackerSandboxed || !strings.EqualFold(strings.TrimSpace(r.Outcome), "leaked") {
		return true
	}
	impact := strings.ReplaceAll(strings.ToLower(strings.TrimSpace(r.SandboxImpact)), "_", "-")
	switch impact {
	case "victim-sensitive-data", "memory-disclosure", "security-state-change", "authorization-bypass":
		return true
	default:
		return false
	}
}

func artifactRejectionReason(r AttemptResult) string {
	outcome := strings.ToLower(strings.TrimSpace(r.Outcome))
	if evidenceFromExternalResearchCorpus(r.Evidence) {
		return "no runtime artifact: evidence is third-party external-research corpus text (talk transcript / slide dump) — a strategy prior, not a run artifact from the shipping target"
	}
	if negConfessRe.MatchString(r.Note) {
		if outcome == "crashed" && persistedCrashArtifactEvidence(r.Evidence) {
			return "invalid Gate-0: note self-admits out-of-scope DoS or no observable effect"
		}
		return "no runtime artifact: note self-admits out-of-scope DoS or no observable effect"
	}
	if noteOrEvidenceMatches(r.Note, r.Evidence, policyDeadRe) {
		return "no runtime artifact: note/evidence self-admits by-design, policy-dead, metadata-only, or soft-enforced class"
	}
	if sipDependentHold(r) {
		return "no runtime artifact: SIP-dependent boundary (Gatekeeper/exec-policy/AMFI/SIP-gated) not verified on a real SIP-on target — M2 artifact is SIP-off/headless (apple-verify-gates §2b); HOLD for operator SIP-on run"
	}
	if r.EntitlementGated && r.AttackerCSPlatformBinary {
		return "no runtime artifact: entitlement/code-signing claim used a CS_PLATFORM_BINARY attacker; third-party attacker boundary was not exercised"
	}
	switch outcome {
	case "flagged":
		if noteConfessesSimulation(r.Note) {
			return "no runtime artifact: Target Flag proof note self-admits simulation or host-only limitation"
		}
		if flagCaptureContrived(r.Note, r.Evidence) {
			return "no runtime artifact: Target Flag capture is same-process, secure-coding-disabled, or self-sourced (harness read the ASB target from its own commpage) harness artifact"
		}
		if strings.TrimSpace(r.Evidence) == "" {
			return "no runtime artifact: Target Flag claim missing evidence path"
		}
		if !flagCaptureEvidenceOK(r.Note, r.Evidence, r.TargetFlag, r.Primitive) {
			return "no runtime artifact: Target Flag evidence missing, unreadable, weak, or not from distinct victim"
		}
		if flagCaptureValueMismatch(r.Note, r.Evidence) {
			return "no runtime artifact: Target Flag declared ASB target but captured value/address does not match"
		}
		if !strings.Contains(strings.ToUpper(r.Note), "FLAG_CAPTURED") {
			return "no runtime artifact: Target Flag claim missing FLAG_CAPTURED marker"
		}
	case "crashed":
		if !crashIPSProves(r.Evidence, r.FAR) {
			if persistedCrashArtifactEvidence(r.Evidence) {
				return "invalid Gate-0: crash artifact is self-harness, DoS-class, or otherwise not a bankable controlled crash"
			}
			return "no runtime artifact: crash lacks a persisted distinct-victim crash artifact -- readable userspace .ips or kernel panic (self-asserted FAR, self-harness, DoS-class verdict, empty/stub artifact, or missing evidence file)"
		}
	case "leaked":
		if noteConfessesSimulation(r.Note) {
			return "no runtime artifact: leak note self-admits simulation, reboot dependence, or would-be proof"
		}
		if leakSandboxSimulated(r.Note, r.Evidence) {
			return "no runtime artifact: sandbox reachability proof used sandbox-exec simulation"
		}
		if renderLeakClassClaimed(r) &&
			!pixelProofRe.MatchString(r.Note) && !evidenceFileMatches(r.Evidence, pixelProofRe) &&
			!renderLeakDisclosesNonInputBytes(r.Evidence) {
			return "no runtime artifact: QuickLook/thumbnail leak lacks pixel/content proof"
		}
		if readbackOracleHold(r.Note, r.Evidence) {
			return "no runtime artifact: negative-presence readback (X_PRESENT=0 / GATE0_ARTIFACT=*DELETE) with no ORACLE_VALID=1 assertion — a `test -e` staged behind a chmod-700 dir returns false on EACCES, so the absence may be unreadability, not deletion (apple-verify-gates §12); restage the victim observable-but-immutable and re-run"
		}
		if !leakEvidenceOK(r.Evidence) {
			return "no runtime artifact: leak side-effect evidence missing, empty, or path-like evidence file is unreadable"
		}
	}
	return "no runtime artifact: missing or weak runtime evidence"
}

// targetFlagReward is the reward for a validated Target Flag capture (the HasArtifact /
// flagCaptureContrived / flagCaptureEvidenceOK banking gate has already run; this only prices it).
// It reads the typed realized-verdict count, never prose: RewardTargetFlag until Apple has
// accepted or paid at least one flag-backed submission, RewardTargetFlagProven afterwards.
func targetFlagReward() float64 {
	if TargetFlagRealizedAccepts() > 0 {
		return RewardTargetFlagProven
	}
	return RewardTargetFlag
}

// Reward maps an attempt to its scalar reward. infra_error returns 0 and is
// excluded by callers (a gridlocked box is not a failed lead — the false-wall rule).
func Reward(r AttemptResult) float64 {
	if attemptStoppedPreTarget(r) {
		return 0
	}
	switch strings.ToLower(strings.TrimSpace(r.Outcome)) {
	case "flagged":
		if r.Novel || r.Converted {
			return targetFlagReward()
		}
		return 0
	case "crashed":
		if r.Novel {
			return RewardNovelCrash
		}
		// Non-novel crash = re-firing an already-banked primitive (regression canary). No new
		// artifact. Worth reward ONLY when it converts the primitive to higher impact (new tier /
		// new sink); a bare re-fire scores 0 so the bandit stops farming the canary.
		if r.Converted {
			return RewardConverted
		}
		return RewardCrash
	case "leaked":
		// A captured observable side-effect (info-leak / TCC bypass / privileged data the caller
		// cannot otherwise obtain) IS a Gate-0 artifact. Scored like a crash: novel = new finding,
		// re-confirm = 0 unless it converts to higher impact.
		if r.Novel {
			return RewardLeak
		}
		if r.Converted {
			return RewardConverted
		}
		return 0
	case "parsed":
		b := RewardParsed
		if r.Converted {
			b += RewardConverted
		}
		return b
	case "hold":
		// Credit a hold ONLY on a typed runtime-positive signal, never on note prose. A bare
		// prerequisite-missing hold scored +0.5 and the bandit farmed stalls (2026-10-17: every
		// positive-reward row in the window was a hold, and the overseer read that as "progress").
		// Reward feeds only bandit arm weighting, never the escalation/finding gates, so an untyped
		// legacy hold scoring 0 at worst under-credits a strategy; it cannot suppress a finding.
		if holdRuntimePositive(r) {
			return RewardHold
		}
		return 0
	case "rejected":
		return RewardRejected
	case "timeout":
		return RewardTimeout
	default: // infra_error and unknowns: excluded
		return 0
	}
}

func attemptStoppedPreTarget(r AttemptResult) bool {
	return r.PreTargetBlockedSet && r.PreTargetBlocked
}

// holdRuntimePositive reports whether a hold carries a TYPED runtime-positive signal: a reached
// primitive or proven boundary, a captured crash verdict, a real distinct-victim exfil sink, or a
// pipeline conversion. It reads only typed fields — never the Note — so a differently-worded proven
// primitive is credited and a prose-only "RUNTIME-CONFIRMED ..." stall is not.
func holdRuntimePositive(r AttemptResult) bool {
	if r.Converted {
		return true
	}
	if strings.TrimSpace(r.CrashVerdict) != "" {
		return true
	}
	if hasRealExfilSink(r.ExfilSink) {
		return true
	}
	return strings.TrimSpace(r.Primitive) != "" || strings.TrimSpace(r.Boundary) != ""
}

// OutcomeEvent is one scored attempt, appended to the ledger.
type OutcomeEvent struct {
	Unix               int64                 `json:"unix"`
	Surface            string                `json:"surface"`
	Strategy           string                `json:"strategy"`
	Outcome            string                `json:"outcome"`
	Lead               string                `json:"lead,omitempty"`
	Novel              bool                  `json:"novel"`
	Converted          bool                  `json:"converted,omitempty"`
	ImplicitConversion bool                  `json:"implicit_conversion,omitempty"`
	Reward             float64               `json:"reward"`
	FAR                string                `json:"far,omitempty"`
	Evidence           string                `json:"evidence,omitempty"`
	Artifact           string                `json:"artifact,omitempty"`
	Note               string                `json:"note,omitempty"`
	ComponentClass     string                `json:"component_class,omitempty"`
	Boundary           string                `json:"boundary,omitempty"`
	Primitive          string                `json:"primitive,omitempty"`
	BasePackage        string                `json:"base_package,omitempty"`
	ExploitStage       *ExploitStageContract `json:"exploit_stage,omitempty"`
	RootCauseLocation  string                `json:"root_cause_location,omitempty"`
	Class              string                `json:"class,omitempty"`
	Method             string                `json:"method,omitempty"`
	Location           string                `json:"location,omitempty"`
	CoverageKey        string                `json:"coverage_key,omitempty"`
	Build              string                `json:"build,omitempty"`
	SandboxImpact      string                `json:"sandbox_impact,omitempty"`
	// Typed Gate-0 boundary facts, persisted so a later replay (regate) judges a row with the same
	// SelfHarness / SameUIDNoBoundary / sandbox-impact inputs Observe saw. Absent on older rows.
	SelfHarness              bool `json:"self_harness,omitempty"`
	BoundaryUIDsReported     bool `json:"boundary_uids_reported,omitempty"`
	AttackerUID              int  `json:"attacker_uid,omitempty"`
	VictimUID                int  `json:"victim_uid,omitempty"`
	AttackerSandboxed        bool `json:"attacker_sandboxed,omitempty"`
	EntitlementGated         bool `json:"entitlement_gated,omitempty"`
	AttackerCSPlatformBinary bool `json:"attacker_cs_platform_binary,omitempty"`
	// PreTargetBlockedSet/PreTargetBlocked are the durable scheduler-state fields
	// for attempts that stopped before the Apple target trigger. Consumers must
	// key off these instead of parsing note prose.
	PreTargetBlocked    bool   `json:"pre_target_blocked,omitempty"`
	PreTargetBlockedSet bool   `json:"pre_target_blocked_set,omitempty"`
	CoverageAdmitted    bool   `json:"coverage_admitted,omitempty"`
	CoverageAdmittedSet bool   `json:"coverage_admitted_set,omitempty"`
	FailureSubtype      string `json:"failure_subtype,omitempty"`
	// CrashVerdict is the typed ips.Report verdict of the attached crash artifact,
	// captured at write time. Log rotation deletes the .ips within hours, so a gate
	// that re-parses evidence later sees nothing; this field is the durable copy.
	CrashVerdict string `json:"crash_verdict,omitempty"`
	// ExfilSink is the durable typed distinct-victim exfil channel (ExfilSinks vocab).
	// The fold path (terminalNoProgressHoldEvent) reads it here instead of substring-
	// matching note prose, so an OOB-read lead with a declared sink is never auto-parked.
	ExfilSink string `json:"exfil_sink,omitempty"`
	// LeakSensitivity is the durable typed content classification of the leaked bytes
	// (LeakSensitivities vocab). The fold path uses it to NEG-fold a low-sensitivity leak.
	LeakSensitivity string `json:"leak_sensitivity,omitempty"`
	// ModelBackend identifies which agent backend produced this observation.
	ModelBackend string `json:"model_backend,omitempty"`
	// Impact metrics are durable measured-impact numbers for Gate-0 artifacts. They are
	// optional; when present they must have passed cmdObserve validation.
	ImpactBytesLeaked         int64   `json:"impact_bytes_leaked,omitempty"`
	ImpactRowsExposed         int64   `json:"impact_rows_exposed,omitempty"`
	ImpactRequestsAmplified   int64   `json:"impact_requests_amplified,omitempty"`
	ImpactAmplificationFactor float64 `json:"impact_amplification_factor,omitempty"`
	ImpactKeyHoursStranded    float64 `json:"impact_key_hours_stranded,omitempty"`
}

var outMu sync.Mutex

func outcomeFile() string { return dataPath("outcomes.jsonl") }

// outcomeReadAllCache avoids re-parsing outcomes.jsonl multiple times per command.
// yield-plan next calls OutcomeEventsForLead for many leads; without caching each
// call re-reads and unmarshals the entire ledger. TTL is short (2s) so concurrent
// writers are reflected quickly, but long enough for a single command to amortize.
type outcomeReadAllCache struct {
	evts  []OutcomeEvent
	mtime int64
	size  int64
	ts    time.Time
}

var (
	outcomeReadAllCached outcomeReadAllCache
	outcomeReadAllMu     sync.Mutex
	outcomeReadAllTTL    = 2 * time.Second
)

func readAllCached() []OutcomeEvent {
	outcomeReadAllMu.Lock()
	defer outcomeReadAllMu.Unlock()
	fi, err := os.Stat(outcomeFile())
	mtime, size := int64(0), int64(0)
	if err == nil {
		mtime = fi.ModTime().Unix()
		size = fi.Size()
	}
	if outcomeReadAllCached.mtime == mtime && outcomeReadAllCached.size == size && outcomeReadAllCached.evts != nil {
		if time.Since(outcomeReadAllCached.ts) < outcomeReadAllTTL {
			return outcomeReadAllCached.evts
		}
	}
	evts := readAll()
	outcomeReadAllCached = outcomeReadAllCache{evts: evts, mtime: mtime, size: size, ts: time.Now()}
	return evts
}

func invalidateOutcomeReadAllCache() {
	outcomeReadAllMu.Lock()
	defer outcomeReadAllMu.Unlock()
	outcomeReadAllCached = outcomeReadAllCache{}
}

// resolveCrashVerdict pins the typed §9d/§9f crash class into the ledger row at write
// time. The .ips only exists for a few hours (DiagnosticReports rotates it), so a
// downstream gate that re-parses `evidence` later sees an unreadable path and cannot
// tell a controlled-write candidate from a NULL-deref DoS. Resolving here, while the
// file is still on disk, makes the verdict a durable STRUCTURED ledger column instead of
// prose inside Note.
func resolveCrashVerdict(r AttemptResult) string {
	if v := strings.TrimSpace(r.CrashVerdict); v != "" {
		return v
	}
	kind, rep := classifyCrashArtifact(r.Evidence)
	if kind == crashArtifactNone {
		return ""
	}
	return strings.TrimSpace(rep.Verdict)
}

// RecordOutcome appends one scored event to the append-only ledger and returns the
// reward. Append-only so the full payoff history is auditable (unlike coverage's
// read-modify-write state). Call from activities, not workflow code (wall-clock).
func RecordOutcome(r AttemptResult) float64 {
	r = normalizePreTargetBlocked(r)
	r = applyReachableTargetCoverageKey(r)
	rw := Reward(r)
	build := strings.TrimSpace(r.Build)
	if build == "" {
		build = CurrentBuild()
	}
	ev := OutcomeEvent{
		Unix: time.Now().Unix(), Surface: r.Surface, Strategy: r.Strategy,
		Outcome: r.Outcome, Lead: r.Lead, Novel: r.Novel, Converted: r.Converted, ImplicitConversion: r.ImplicitConversion, Reward: rw,
		FAR: r.FAR, Evidence: r.Evidence, Note: r.Note,
		ComponentClass: r.ComponentClass, Boundary: r.Boundary, Primitive: r.Primitive,
		BasePackage:       NormalizeBasePackage(r.BasePackage),
		ExploitStage:      mergeExploitStageContract(nil, r.ExploitStage),
		RootCauseLocation: r.RootCauseLocation,
		Class:             r.Class, Method: r.Method, Location: r.Location, CoverageKey: r.CoverageKey, Build: build,
		SandboxImpact: strings.TrimSpace(r.SandboxImpact),
		SelfHarness:   r.SelfHarness, BoundaryUIDsReported: r.BoundaryUIDsReported,
		AttackerUID: r.AttackerUID, VictimUID: r.VictimUID, AttackerSandboxed: r.AttackerSandboxed,
		EntitlementGated: r.EntitlementGated, AttackerCSPlatformBinary: r.AttackerCSPlatformBinary,
		PreTargetBlocked: r.PreTargetBlocked, PreTargetBlockedSet: r.PreTargetBlockedSet,
		CoverageAdmitted: r.CoverageAdmitted, CoverageAdmittedSet: r.CoverageAdmittedSet,
		FailureSubtype:            strings.TrimSpace(r.FailureSubtype),
		CrashVerdict:              resolveCrashVerdict(r),
		ExfilSink:                 strings.TrimSpace(r.ExfilSink),
		LeakSensitivity:           strings.TrimSpace(r.LeakSensitivity),
		ModelBackend:              strings.TrimSpace(r.ModelBackend),
		ImpactBytesLeaked:         r.ImpactBytesLeaked,
		ImpactRowsExposed:         r.ImpactRowsExposed,
		ImpactRequestsAmplified:   r.ImpactRequestsAmplified,
		ImpactAmplificationFactor: r.ImpactAmplificationFactor,
		ImpactKeyHoursStranded:    r.ImpactKeyHoursStranded,
	}
	line, err := json.Marshal(ev)
	if err != nil {
		return rw
	}
	outMu.Lock()
	defer outMu.Unlock()
	_ = appendLineLocked(outcomeFile(), append(line, '\n'))
	invalidateOutcomeReadAllCache()
	return rw
}

// TrendStat summarises recent reward — the self-improvement loop's GROUND signal,
// replacing telemetry. A flat/negative mean over a window means the current
// direction is not paying; escalate the intervention (SOFT -> HARD -> MODEL).
type TrendStat struct {
	N            int
	MeanReward   float64
	NovelCrashes int
	Crashes      int
}

// RewardTrend reads the last `window` events. window<=0 reads all.
func RewardTrend(window int) TrendStat {
	outMu.Lock()
	defer outMu.Unlock()
	var evs []OutcomeEvent
	if window > 0 {
		evs = readRecentOutcomeEvents(window)
	} else {
		evs = readAll()
	}
	var st TrendStat
	var sum float64
	for _, e := range evs {
		if isMetaOutcome(e) {
			continue // self-improvement bookkeeping is not a hunt attempt; keep it out of the payoff mean
		}
		if isInfraOutcome(e) {
			continue // gridlocked box is not a failed lead — false-wall rule (Reward doc contract)
		}
		st.N++
		sum += e.Reward
		// Captured flags and side-effects are Gate-0 artifacts like crashes — count all so the
		// self-tune trend sees flag and side-effect progress, not just memory-safety crashes.
		if isArtifactOutcome(e.Outcome) {
			st.Crashes++
			if e.Novel {
				st.NovelCrashes++
			}
		}
	}
	if st.N > 0 {
		st.MeanReward = sum / float64(st.N)
	}
	return st
}

// RewardSince summarises reward over events at or after `unix`. Used to judge whether
// an intervention recorded at that moment actually improved the payoff afterward.
func RewardSince(unix int64) TrendStat { return RewardSinceScoped(unix, "") }

// RewardSinceScoped is RewardSince restricted to events whose surface/class matches `scope`. This is
// what makes intervention effectiveness CAUSAL rather than confounded: a change that targeted, say,
// "tcc/sandbox-data" is judged on tcc outcomes, not on every unrelated lead that happened to run after
// it. An empty scope means global (all non-meta outcomes).
func RewardSinceScoped(unix int64, scope string) TrendStat {
	outMu.Lock()
	events := readAll()
	outMu.Unlock()
	return scopedTrendFromEvents(events, unix, scope)
}

// scopedTrendFromEvents computes the reward trend over an already-loaded event slice for events at or
// after unix, restricted to scope (empty = global, non-meta). Kept separate from RewardSinceScoped so a
// caller judging MANY windows (JudgeInterventions) can read the ledger ONCE instead of per-window
// (previously O(interventions × outcomes) — a full readAll per intervention every overseer pass).
func scopedTrendFromEvents(events []OutcomeEvent, unix int64, scope string) TrendStat {
	return scopedTrendFromPrepared(prepareInterventionOutcomes(events), unix, scope)
}

// preparedInterventionOutcome caches the normalized fields and regex-derived win class used by
// intervention attribution. JudgeInterventions compares every intervention with every outcome;
// deriving the class inside that nested loop made the effect command scale as
// interventions × outcomes × win-class regexes and eventually exceed the overseer's timeout.
type preparedInterventionOutcome struct {
	event        OutcomeEvent
	surfaceLower string
	classLower   string
	derivedClass string
	meta         bool
}

func prepareInterventionOutcomes(events []OutcomeEvent) []preparedInterventionOutcome {
	prepared := make([]preparedInterventionOutcome, 0, len(events))
	for _, e := range events {
		prepared = append(prepared, preparedInterventionOutcome{
			event:        e,
			surfaceLower: strings.ToLower(e.Surface),
			classLower:   strings.ToLower(strings.TrimSpace(e.Class)),
			derivedClass: classify(e.Surface),
			meta:         isMetaOutcome(e),
		})
	}
	return prepared
}

func scopedTrendFromPrepared(events []preparedInterventionOutcome, unix int64, scope string) TrendStat {
	scope = strings.ToLower(strings.TrimSpace(scope))
	var st TrendStat
	var sum float64
	for _, prepared := range events {
		e := prepared.event
		if e.Unix < unix {
			continue
		}
		if prepared.meta {
			continue // exclude self-improvement bookkeeping from intervention-effectiveness scoring
		}
		if isInfraOutcome(e) {
			continue // gridlocked box is not a failed lead — keep infra outages out of causal intervention scoring
		}
		if scope != "" && !preparedOutcomeMatchesScope(prepared, scope) {
			continue
		}
		st.N++
		sum += e.Reward
		if isArtifactOutcome(e.Outcome) {
			st.Crashes++
			if e.Novel {
				st.NovelCrashes++
			}
		}
	}
	if st.N > 0 {
		st.MeanReward = sum / float64(st.N)
	}
	return st
}

func preparedOutcomeMatchesScope(e preparedInterventionOutcome, scope string) bool {
	return e.classLower == scope || e.derivedClass == scope || strings.Contains(e.surfaceLower, scope)
}

// allOutcomeEvents returns the full ledger once (locked). Used by JudgeInterventions for a single-scan
// effectiveness pass.
func allOutcomeEvents() []OutcomeEvent {
	outMu.Lock()
	defer outMu.Unlock()
	return readAllCached()
}

// AllOutcomeEvents returns the full outcome ledger. Prefer RecentOutcomeEvents for hot paths;
// this is for cross-cutting audits that need every historical row (e.g., dead-lead suppression).
func AllOutcomeEvents() []OutcomeEvent {
	return allOutcomeEvents()
}

// OutcomeEventsForLead returns every outcome event whose Lead field matches lead exactly.
func OutcomeEventsForLead(lead string) []OutcomeEvent {
	lead = strings.TrimSpace(lead)
	if lead == "" {
		return nil
	}
	out := outcomeEventsByLead(allOutcomeEvents())[lead]
	// Clip capacity: callers append to this result (e.g. merging a legacy lead key),
	// and the backing array is shared with the memoized index. A full-capacity slice
	// would let append scribble into the cache.
	return out[:len(out):len(out)]
}

// outcomeEventsByLead groups the ledger by exact trimmed lead key. Callers used to
// linear-scan the whole ledger once per lead; yield-plan's variant-diff producer does
// that for thousands of leads per run, which is quadratic and was a major contributor
// to the producer blowing its deadline. The grouping is memoized against the identity
// of the cached ledger slice, so it is rebuilt only when readAllCached refreshes.
var (
	outcomeLeadIndexMu   sync.Mutex
	outcomeLeadIndexHead *OutcomeEvent
	outcomeLeadIndexLen  int
	outcomeLeadIndex     map[string][]OutcomeEvent
)

func outcomeEventsByLead(evts []OutcomeEvent) map[string][]OutcomeEvent {
	if len(evts) == 0 {
		return nil
	}
	outcomeLeadIndexMu.Lock()
	defer outcomeLeadIndexMu.Unlock()
	if outcomeLeadIndex != nil && outcomeLeadIndexHead == &evts[0] && outcomeLeadIndexLen == len(evts) {
		return outcomeLeadIndex
	}
	idx := make(map[string][]OutcomeEvent, len(evts)/4+1)
	for _, e := range evts {
		key := strings.TrimSpace(e.Lead)
		if key == "" {
			continue
		}
		idx[key] = append(idx[key], e)
	}
	outcomeLeadIndex, outcomeLeadIndexHead, outcomeLeadIndexLen = idx, &evts[0], len(evts)
	return idx
}

// outcomeMatchesScope reports whether an outcome falls under a scope token, which may be a win-class
// name, an explicit event class, or a surface substring.
func outcomeMatchesScope(e OutcomeEvent, scope string) bool {
	if strings.ToLower(strings.TrimSpace(e.Class)) == scope {
		return true
	}
	if classify(e.Surface) == scope {
		return true
	}
	return strings.Contains(strings.ToLower(e.Surface), scope)
}

func isArtifactOutcome(outcome string) bool {
	switch strings.ToLower(strings.TrimSpace(outcome)) {
	case "flagged", "crashed", "leaked":
		return true
	default:
		return false
	}
}

// isMetaOutcome reports whether an event is a self-improvement/overseer bookkeeping row rather than a
// real hunt attempt. These were polluting the hunt reward mean (16 rows on the M2), making the loop
// look busier and the trend noisier than the actual hunting warranted. They are kept in the audit
// ledger but excluded from RewardTrend/RewardSince so the payoff signal reflects hunting only.
func isMetaOutcome(e OutcomeEvent) bool {
	s := strings.ToLower(strings.TrimSpace(e.Surface))
	st := strings.ToLower(strings.TrimSpace(e.Strategy))
	if s == "meta" || strings.HasPrefix(s, "meta:") || strings.HasPrefix(s, "overseer") {
		return true
	}
	return strings.HasPrefix(st, "meta-evolve") || strings.HasPrefix(st, "overseer") || strings.Contains(st, "overseer-")
}

// isInfraOutcome reports whether an event is a gridlocked-box infra failure rather than a real hunt
// attempt. Reward() already scores infra_error 0 and its doc contract says infra_error "is excluded by
// callers (a gridlocked box is not a failed lead — the false-wall rule)". That exclusion was never
// implemented in the trend consumers, so a burst of infra_error (VM/device/session outage) silently
// dragged the payoff mean toward 0 and made the self-improvement loop read a false "direction not
// paying" wall. These rows stay in the audit ledger but are excluded from RewardTrend/RewardSince so the
// payoff signal reflects hunting only, matching the documented contract and the meta exclusion.
func isInfraOutcome(e OutcomeEvent) bool {
	return strings.ToLower(strings.TrimSpace(e.Outcome)) == "infra_error"
}

func readAll() []OutcomeEvent {
	f, err := os.Open(outcomeFile())
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []OutcomeEvent
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var e OutcomeEvent
		if json.Unmarshal([]byte(line), &e) == nil {
			out = append(out, e)
		}
	}
	return out
}

// readRecentOutcomeEvents returns newest parsed outcome rows in file order without retaining
// the full append-only ledger when prompt summaries only need a bounded window.
func readRecentOutcomeEvents(limit int) []OutcomeEvent {
	if limit <= 0 {
		return readAll()
	}
	out := make([]OutcomeEvent, 0, limit)
	for _, line := range readRecentJSONLLines(outcomeFile(), recentJSONLScanLimit(limit)) {
		var e OutcomeEvent
		if json.Unmarshal(line, &e) != nil {
			continue
		}
		out = append(out, e)
	}
	if len(out) > limit {
		out = out[len(out)-limit:]
	}
	return out
}

func RecentOutcomeEvents(limit int) []OutcomeEvent {
	return readRecentOutcomeEvents(limit)
}

// OutcomeSummary is a compact prompt digest of recent payoff.
func OutcomeSummary(window int) string {
	t := RewardTrend(window)
	if t.N == 0 {
		return ""
	}
	return fmt.Sprintf("OUTCOME SIGNAL (last %d attempts): mean reward %.2f, %d artifacts (%d NOVEL). "+
		"Mean<=0 means the current direction is not paying — change strategy or pivot surface.\n",
		t.N, t.MeanReward, t.Crashes, t.NovelCrashes)
}

// crashVictimIsPrivileged reports whether a crash .ips shows a privileged, non-harness victim.
//
// Used only to let a mitigation-caught trap REGISTER as a finding (see crashIPSProves). A trap has
// no fault address, so victim privilege is the signal that separates "attacker bytes reached a root
// daemon across a boundary" from an ordinary user-process abort. Typed field (ips.Result.UserID
// parsed from the report body), never prose. A report with no userID (-1) does NOT qualify.
func crashVictimIsPrivileged(rep ips.Report) bool {
	if strings.TrimSpace(rep.Proc) == "" {
		return false
	}
	// uid 0 is a privilege boundary only when the system ran the victim as root. A root victim whose
	// parent is the harness's shell / sudo / interpreter ran as root because the attacker already was
	// root (live 2026-12-13: qlmanage under the harness's bash, the only uid-0 crash in the corpus).
	return rep.UserID == 0 && !ips.HarnessLaunchedParent(rep.ParentProc)
}

// SameUIDNoBoundary reports whether the attacker and victim are KNOWN to run at the same uid, which
// means no privilege boundary was crossed no matter how distinct the two processes are.
//
// GATE 0 boundary clause needs a distinct victim AND a delivery/privilege boundary. Until now only
// the CRASH path checked that (ips SelfHarness, set solely by IPS parsing), so a `leaked` artifact
// backed by an oslog had NO boundary validation at all. Live case 2026-07-31: a uid=501 harness drove
// ASOctaneSupportXPCService -- a distinct pid, but a PER-USER service also running as uid=501 -- and
// routed as a ready artifact. Distinct process is not distinct privilege.
//
// Fails OPEN when uids were not reported, so introducing this cannot retroactively demote the
// existing corpus of observes that predate the flags.
func SameUIDNoBoundary(r AttemptResult) bool {
	if !r.BoundaryUIDsReported {
		return false
	}
	// A sandboxed attacker driving a same-uid victim crosses the sandbox boundary, so uid equality
	// alone is not a boundary failure. The Gate-0 clause specifically asks for "a sandboxed source"
	// as an acceptable boundary when a different uid is not reachable.
	if r.AttackerSandboxed {
		return false
	}
	return r.AttackerUID == r.VictimUID
}
