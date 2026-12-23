package learning

// Depth-first escalation queue: once a cycle produces a confirmed Gate-0 artifact (a novel crash with
// a non-zero FAR, or a captured leak), the lead is OPENED here and resumed across cycles, pushed up the
// impact ladder until it reaches the class ceiling (full RCE) or a REAL, root-caused hard wall. This is
// the depth counterpart to the breadth brainstorm: a confirmed lead is never dropped on a soft excuse,
// and a captured flag is never the stopping point — payout scales with tier, so the lead keeps climbing
// (flag -> PC -> RCE) until the maximum impact is proven or honestly walled.

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Stage is how far a lead has climbed the impact ladder.
type Stage string

const (
	StageBoundary  Stage = "boundary"  // a PROVEN reachability/privilege boundary (the victim ingested attacker input across it and responded) with NO primitive yet — the un-hunted-angle depth rung, one below primitive
	StagePrimitive Stage = "primitive" // a proven primitive (Observe "hold") with NO distinct-victim Gate-0 artifact yet — the conversion rung
	StageArtifact  Stage = "artifact"  // a novel crash (FAR) or captured leak exists
	StageControl   Stage = "control"   // the fault is a controlled write / aimed disclosure
	StageFlag      Stage = "flag"      // a Target Flag was captured
	StagePC        Stage = "pc"        // PC / code-exec control
	StageRCE       Stage = "rce"       // full RCE / max-tier chain — the ceiling, terminal-by-stage
)

// staleAttemptThreshold: an open lead with more than this many no-progress attempts is "stuck" and is
// sunk below fresh leads in NextEscalation, so the rare escalation cycles stop chewing on stale,
// near-unconvertible leads (600h-old policy-dead leaks) while fresh proven primitives sit idle.
const staleAttemptThreshold = 8

// staleReattemptCooldownSec rate-limits re-attempts on a STUCK lead (past staleAttemptThreshold with
// no progress) to at most once per this interval, instead of re-leasing it every cycle. A
// hardware-gated escalation whose cheap-filter skips each cycle (rapportd-rti reached 434 attempts),
// or a lead whose oracle is down, otherwise burns a selection slot every cycle for nothing. The
// cooldown parks it but still re-checks periodically, so it auto-resumes the moment the blocker
// clears (companion hardware appears, verify-vm returns) — no permanent wall.
const staleReattemptCooldownSec int64 = 3 * 3600

// staleReattemptCooldownCapSec caps the backoff so even a chronically-stuck lead still re-checks every
// few days — the blocker (companion hardware, verify-vm, a SIP-on target) may clear, and any real
// progress resets AttemptsSinceProgress to 0 and drops the lead straight back to the base interval, so
// the backoff never becomes a permanent wall.
const staleReattemptCooldownCapSec int64 = 72 * 3600 // 3 days

// autoBacklogDeferReason is the wall reason for zero-attempt open rows that have sat untouched for
// longer than the discovery-backlog stale threshold. They are NOT root-caused hard walls; they are
// queue rot (minted but never leased, cache never arrived, or duplicate). Keeping them open inflated
// the backlog and kept discovery frozen. They can be reopened with escalate-reopen if circumstances
// change.
const autoBacklogDeferReason = "backlog-deferred: zero attempts, never leased; queue rot, reopen if blocker clears"
const malformedEscalationReason = "invalid-command: malformed escalation identity or missing primitive conversion contract"

// killedFalsePositiveTerminalReason marks an exact false-positive ledger match
// as inactive without requiring a runtime hard-wall: the primitive was disproved
// already, so reopening the arm is queue corruption, not exploit progress.
const killedFalsePositiveTerminalReason = "killed-fp: exact false-positive ledger match; terminalized without runtime hard-wall"

// BacklogDeferStaleThreshold matches cmd/appleworm-mem/discovery_backlog_gate.go so the cleanup command
// and the freeze decision agree on what counts as stale rot.
const BacklogDeferStaleThreshold = 48 * time.Hour

// preTargetPrerequisiteRecheckSec is retained only for legacy row migration
// tests. Typed pre-target scheduler state is event-driven: elapsed time alone
// does not make a source/build/resource/inbound-anchor delta exist.
const preTargetPrerequisiteRecheckSec int64 = 6 * 3600

// staleCooldownSec is the re-attempt cooldown for a STUCK lead, backing off the longer it stays stuck.
// A freshly-stuck lead (AttemptsSinceProgress just past the threshold) re-checks at the base interval;
// a lead stuck for many no-progress attempts (rapportd-rti reached 458 attempts, all no-progress, so
// at a flat 3h cooldown it re-burned a selection slot every 3h indefinitely) backs off geometrically
// toward the cap. The doubling is keyed to the threshold: base for the first staleAttemptThreshold
// attempts past it, then 2x, 4x, ... capped. Any progress resets AttemptsSinceProgress, so a lead that
// starts advancing again returns to the base interval on the next cycle — the backoff is not a wall.
func staleCooldownSec(attemptsSinceProgress int) int64 {
	over := attemptsSinceProgress - staleAttemptThreshold
	if over <= 0 {
		return staleReattemptCooldownSec
	}
	shift := over / staleAttemptThreshold
	if shift > 6 { // clamp before the shift can overflow; the seconds cap dominates well before this
		shift = 6
	}
	return min(staleReattemptCooldownSec<<uint(shift), staleReattemptCooldownCapSec)
}

// StaleCooldownRemaining reports how long a stuck lead should stay out of
// scheduler-facing lanes. It lets yield/package planning obey the same
// no-progress backoff as NextEscalation.
func StaleCooldownRemaining(attemptsSinceProgress int, lastAttemptUnix, nowUnix int64) int64 {
	return staleCooldownRemainingFor(attemptsSinceProgress, lastAttemptUnix, nowUnix, staleCooldownSec(attemptsSinceProgress))
}

func staleCooldownRemainingFor(attemptsSinceProgress int, lastAttemptUnix, nowUnix, cooldown int64) int64 {
	if attemptsSinceProgress <= staleAttemptThreshold {
		return 0
	}
	elapsed := nowUnix - lastAttemptUnix
	if elapsed < 0 {
		elapsed = 0
	}
	if elapsed >= cooldown {
		return 0
	}
	return cooldown - elapsed
}

// EscalationStaleCooldownRemaining is the STAGE-AWARE backoff: a PRIMITIVE row re-checks at the base
// interval, everything else keeps the exponential sink. A reached primitive is unfinished conversion
// work, not a stuck breadth lead, so it must not inherit a backoff tuned for breadth leads that
// cheap-skip forever. Measured on the live ledger 2026-10-2x, three open primitives at asp 17-19 sat
// on a 6h interval (>5h remaining, one 2.3h) while a 3h base would free two of them immediately; the
// exponential sink starved the one lane whose whole job is their conversion.
//
// This is the single admission contract: EscalationCoolingDown, the `lease` gate
// (escalationLeaseBlockReason) and the `escalate-list` reporter all route through it so a lead the
// scheduler admits can never be refused by the lease gate (and vice versa).
func EscalationStaleCooldownRemaining(e Escalation, nowUnix int64) int64 {
	if e.Stage == StagePrimitive {
		return staleCooldownRemainingFor(e.AttemptsSinceProgress, e.LastAttemptUnix, nowUnix, staleReattemptCooldownSec)
	}
	return StaleCooldownRemaining(e.AttemptsSinceProgress, e.LastAttemptUnix, nowUnix)
}

func EscalationCoolingDown(e Escalation, nowUnix int64) bool {
	return EscalationStaleCooldownRemaining(e, nowUnix) > 0
}

func EscalationPreTargetPrerequisiteCoolingDown(e Escalation, nowUnix int64) bool {
	return preTargetParkActive(e, nowUnix)
}

// escalationImmediatelyEligible is the shared admission contract for scheduler
// selection and prompt recall. A lead that NextEscalation cannot lease must not
// be advertised to a model as "resume depth-first" work, because prompt-driven
// cycles can otherwise bypass the scheduler and repeat the blocked attempt.
func escalationImmediatelyEligible(e Escalation, nowUnix int64) bool {
	// Typed lifecycle gate, read from Status and never from prose: only an OPEN row is leasable, so
	// a walled (terminal) row can never be advertised or leased even if a caller forgets to
	// pre-filter on status.
	if e.Status != StatusOpen {
		return false
	}
	if !escalationActionable(e) {
		return false
	}
	// Zero-progress park: persistent external blocker AND a spent no-progress budget. Named here so
	// the park is a first-class typed state of this contract rather than only a side effect of the
	// broader resource-blocker clause below.
	if EscalationZeroProgressParked(e) {
		return false
	}
	if EscalationCoolingDown(e, nowUnix) {
		return false
	}
	return strings.TrimSpace(e.ResourceBlockerSubtype) == "" &&
		e.ToolContractBrokenUnix == 0 &&
		!EscalationPreTargetPrerequisiteCoolingDown(e, nowUnix)
}

// EscalationParkAfterEnv overrides how many no-progress attempts a pre-target-blocked lead on a
// PERSISTENT external resource may burn before it is parked.
const EscalationParkAfterEnv = "APPLEWORM_ESCALATION_PARK_AFTER"

// escalationParkAfterDefault is the no-progress budget when EscalationParkAfterEnv is unset or invalid.
const escalationParkAfterDefault = 20

// EscalationParkAfter returns the zero-progress park budget: APPLEWORM_ESCALATION_PARK_AFTER when it is a
// positive integer, else 20. A non-positive or unparsable value falls back to the default instead of
// disabling the park, so a typo cannot silently re-open a thousands-of-attempts churn.
func EscalationParkAfter() int {
	if raw := strings.TrimSpace(os.Getenv(EscalationParkAfterEnv)); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 {
			return n
		}
	}
	return escalationParkAfterDefault
}

// escalationPersistentResourceSubtype reports whether a typed resource_blocker_subtype names a
// PERSISTENT external prerequisite: a staged producer/input, a peer session, a device or companion,
// a consumer app, absent hardware, a Tart base, or a GUI session. Elapsed time alone never makes one
// of these appear, so retrying the lead on a timer is churn.
//
// Deliberately NOT persistent: signing-profile (refutable by a measured capability), host-policy
// (nested-sandbox seat state the loop itself inflicts), an empty subtype, and every transient class
// (transient-infra, hunter-timeout, slack-webhook, provider-cap). Those clear on their own, so they
// keep re-leasing.
func escalationPersistentResourceSubtype(subtype string) bool {
	switch strings.ToLower(strings.TrimSpace(subtype)) {
	case "producer-absent", "prerequisite-missing", "session-absent", "device-absent",
		"companion-absent", "consumer-absent", "hardware-absent", "tart-vm", "gui-session":
		return true
	default:
		return false
	}
}

// EscalationZeroProgressParked reports whether a lead is PARKED: pre-target-blocked on a persistent
// external resource after EscalationParkAfter() attempts that all made zero progress. Measured on the
// runtime host: 81 leads with pre_target_blocked=true, attempts>=20 and attempts_since_progress==attempts
// accounted for 4,582 re-lease attempts that produced nothing.
//
// Typed fields only: status, pre_target_blocked, resource_blocker_subtype, attempts_since_progress. The
// park is DERIVED from them, never stored, so it cannot drift from the row and it lifts the instant the
// typed state changes through an existing path (see EscalationParkReprobeFor). It therefore cannot
// become a permanent wall. Captured and submitted rows are finished work, not parks.
func EscalationZeroProgressParked(e Escalation) bool {
	switch e.Status {
	case StatusOpen, StatusWalled:
	default:
		return false
	}
	return e.PreTargetBlocked &&
		escalationPersistentResourceSubtype(e.ResourceBlockerSubtype) &&
		e.AttemptsSinceProgress >= EscalationParkAfter()
}

// EscalationParkReprobe is the typed exit condition of a zero-progress park. It is computed from the
// row's own fields, so it always describes the CURRENT park and can never go stale.
type EscalationParkReprobe struct {
	// ResourceDeltaSubtype: a resource_delta observation recorded for THIS lead and naming this subtype
	// releases the park (applyFeedbackEscalationResourceStateLocked). A fleet-wide delta from another
	// lead does not: a lead past one no-progress attempt already consumed the fleet clear
	// (escalationFleetDeltaSpeaksForLead), which is what keeps a repeatedly-blocked lead from
	// bouncing back on every unrelated smoke run.
	ResourceDeltaSubtype string
	// CapabilityMetric is non-empty when the bounded re-probe (`appleworm-mem escalate-reprobe`, see
	// ReprobeAppSandboxResourceParks) covers this subtype: once that measured admission capability is
	// positive the lead is re-admitted for ONE honest retest per rot window, then re-parks.
	CapabilityMetric string
}

// String renders the condition for operator logs. Nothing gates on this text.
func (r EscalationParkReprobe) String() string {
	out := "resource_delta:" + r.ResourceDeltaSubtype
	if r.CapabilityMetric != "" {
		out += "|capability:" + r.CapabilityMetric
	}
	return out
}

// EscalationParkReprobeFor returns the typed exit condition for a parked lead. ok is false when the row
// carries no resource blocker. Real progress (attempts_since_progress back to 0) and an explicit
// pre_target_blocked=false observation also lift the park; both change the typed fields it reads.
func EscalationParkReprobeFor(e Escalation) (EscalationParkReprobe, bool) {
	subtype := strings.ToLower(strings.TrimSpace(e.ResourceBlockerSubtype))
	if subtype == "" {
		return EscalationParkReprobe{}, false
	}
	return EscalationParkReprobe{
		ResourceDeltaSubtype: subtype,
		CapabilityMetric:     resourceReprobeRequiredCapability(subtype),
	}, true
}

// escalationTerminalWall reports a walled lead with nothing left to try: typed status walled and no
// pending next mutation.
//
// The two loop-authored administrative sentinels are the one exception, and only while the normalizer
// would reopen them. isAdministrativeParkReason compares against package constants, never prose, and
// administrativeParkContradicted is the exact predicate ReconcileEscalationAliases applies: a
// backlog-deferred row (a never-leased lead parked as queue rot) is always reopened, and a quarantine
// is reopened when a confirmed finding backs the row or it is a primitive conversion lead. Such a row
// is on its way back to open, so withholding its queue rows would lose the lead instead of reclaiming
// cycles. An administrative park the normalizer leaves walled (a genuinely orphaned quarantine) is as
// terminal as any other.
func escalationTerminalWall(e Escalation, active findingIdentities) bool {
	if e.Status != StatusWalled || strings.TrimSpace(e.NextMutation) != "" {
		return false
	}
	if isAdministrativeParkReason(e.WallReason) && administrativeParkContradicted(e, active) {
		return false
	}
	return true
}

// EscalationQueueKey is the identity under which an escalation row and a yield-queue row name the SAME
// lead: lower-cased, because leadKey writes every ledger key lower-cased while queue rows and hunter
// lease keys keep the hunter's spelling (build ids such as 25G72, product names such as AppleRAID), and
// stripped of every leading "yield:".
func EscalationQueueKey(key string) string {
	return strings.ToLower(strings.TrimSpace(trimYieldPrefix(key)))
}

// EscalationWithholdKind types why the autonomous yield queue must not (re-)serve a lead key.
type EscalationWithholdKind string

const (
	// EscalationWithholdZeroProgressPark is a lead parked by EscalationZeroProgressParked.
	EscalationWithholdZeroProgressPark EscalationWithholdKind = "zero-progress-park"
	// EscalationWithholdTerminalWall is a walled lead with no pending next mutation.
	EscalationWithholdTerminalWall EscalationWithholdKind = "terminal-wall"
)

// EscalationWithhold is one typed queue-withholding decision.
type EscalationWithhold struct {
	Kind EscalationWithholdKind
	// Reprobe is the exit condition of a zero-progress park; the zero value for a terminal wall, which
	// only an explicit reopen (escalate-reopen / wall-audit) lifts.
	Reprobe EscalationParkReprobe
	// Reason is a typed token for operators and logs; nothing gates on its text.
	Reason string
}

// EscalationQueueWithholds indexes, by EscalationQueueKey, the leads the autonomous yield queue must
// not re-serve: every zero-progress park (open or walled) and every terminal wall.
//
// EscalationHardLeaseBlocks already withholds an OPEN row that carries a resource blocker, but it keys
// on the ledger's lower-cased spelling and only looks at open rows. This index adds what it cannot see:
// a walled lead, which the lease gate never checks (so a walled lead with no next mutation kept being
// served and leased), and the case-folded identity (so a mixed-case queue row for a parked lead stops
// sailing past the exact-case lookup). A terminal wall outranks a park when one folded key carries both.
func EscalationQueueWithholds(nowUnix int64) map[string]EscalationWithhold {
	out := map[string]EscalationWithhold{}
	active := activeFindingIdentities()
	for mapKey, e := range readEscalations() {
		var w EscalationWithhold
		switch {
		case escalationTerminalWall(e, active):
			w = EscalationWithhold{Kind: EscalationWithholdTerminalWall, Reason: "escalation-walled-terminal"}
		case EscalationZeroProgressParked(e):
			reprobe, _ := EscalationParkReprobeFor(e)
			w = EscalationWithhold{Kind: EscalationWithholdZeroProgressPark, Reprobe: reprobe, Reason: fmt.Sprintf(
				"escalation-zero-progress-park attempts_since_progress=%d park_after=%d reprobe=%s",
				e.AttemptsSinceProgress, EscalationParkAfter(), reprobe)}
		default:
			continue
		}
		for _, raw := range []string{e.LeadKey, mapKey} {
			key := EscalationQueueKey(raw)
			if key == "" {
				continue
			}
			if prev, ok := out[key]; ok && !escalationWithholdOutranks(w, prev) {
				continue
			}
			out[key] = w
		}
	}
	return out
}

// escalationWithholdOutranks orders duplicate folded keys deterministically (map iteration is
// random): terminal wall first, then the lexically smaller reason.
func escalationWithholdOutranks(a, b EscalationWithhold) bool {
	if a.Kind != b.Kind {
		return a.Kind == EscalationWithholdTerminalWall
	}
	return a.Reason < b.Reason
}

func escalationActionable(e Escalation) bool {
	key := strings.ToLower(strings.Trim(strings.TrimSpace(e.LeadKey), "-_"))
	if key == "" || key == "help" || key == "h" || key == "usage" {
		return false
	}
	if e.Stage != StagePrimitive {
		return true
	}
	if len([]rune(strings.TrimSpace(e.Surface))) < 2 {
		return false
	}
	evidence := strings.TrimSpace(e.Evidence)
	next := strings.TrimSpace(e.NextMutation)
	return (evidence != "" && !strings.EqualFold(evidence, "none")) ||
		(next != "" && next != autoBacklogDeferReason)
}

func preTargetPrerequisiteBlocked(e Escalation) bool {
	return e.PreTargetBlockedSet && e.PreTargetBlocked
}

// untypedParkFloorSec is the minimum time an UNTYPED pre-target park (PreTargetBlocked with no
// ResourceBlockerSubtype) withholds a lead. Untyped parks carry no capability to re-probe and no
// release event, so without a time bound they never lift.
const untypedParkFloorSec int64 = 6 * 3600

// untypedParkCapSec bounds the window so a chronically re-parked lead still gets one honest retest.
const untypedParkCapSec = staleReattemptCooldownCapSec

// untypedParkWindowSec grows with attempts_since_progress along the existing stale-cooldown curve,
// clamped to [untypedParkFloorSec, untypedParkCapSec].
func untypedParkWindowSec(attemptsSinceProgress int) int64 {
	w := staleCooldownSec(attemptsSinceProgress)
	if w < untypedParkFloorSec {
		w = untypedParkFloorSec
	}
	return min(w, untypedParkCapSec)
}

// preTargetParkActive is the SINGLE predicate scheduling consults for a pre-target park. A typed park
// (ResourceBlockerSubtype set) is event-driven and holds regardless of age; an untyped park holds only
// for untypedParkWindowSec since LastAttemptUnix (every re-park refreshes it), after which the lead is
// leasable for one retest. Structured fields only.
func preTargetParkActive(e Escalation, nowUnix int64) bool {
	if !preTargetPrerequisiteBlocked(e) {
		return false
	}
	if strings.TrimSpace(e.ResourceBlockerSubtype) != "" {
		return true
	}
	return nowUnix < e.LastAttemptUnix+untypedParkWindowSec(e.AttemptsSinceProgress)
}

// legacyPreTargetPrerequisiteBlocked is migration-only. Runtime scheduling never parses prose.
func legacyPreTargetPrerequisiteBlocked(e Escalation) bool {
	note := strings.ToLower(e.NextMutation)
	triggerWithheld := strings.Contains(note, "target_trigger_sent=0") ||
		strings.Contains(note, "target_triggered=0") || strings.Contains(note, "target_triggers=0")
	prerequisite := strings.Contains(note, "failure_subtype=session-absent") ||
		strings.Contains(note, "failure_subtype=producer-absent") ||
		strings.Contains(note, "failure_subtype=prerequisite-missing") ||
		strings.Contains(note, "pre_target_no_admission_delta")
	return triggerWithheld && prerequisite
}

// EscStatus is the lifecycle of a lead. A lead leaves "open" by reaching RCE,
// a REAL hard wall, or submission (terminal-inactive, distinct from walled).
type EscStatus string

const (
	StatusOpen      EscStatus = "open"
	StatusCaptured  EscStatus = "captured"
	StatusWalled    EscStatus = "walled"
	StatusSubmitted EscStatus = "submitted"
)

// Escalation is one confirmed lead being driven depth-first up the impact ladder.
type Escalation struct {
	LeadKey        string `json:"lead_key"`
	Surface        string `json:"surface"`
	Strategy       string `json:"strategy,omitempty"`
	Build          string `json:"build,omitempty"`
	Stage          Stage  `json:"stage"`
	TargetFlag     string `json:"target_flag,omitempty"`
	ComponentClass string `json:"component_class,omitempty"`
	Boundary       string `json:"boundary,omitempty"`
	Primitive      string `json:"primitive,omitempty"`
	// BasePackage is the typed link to the SENT package this lead builds on (submissions/<dir>).
	// It is the only join from an escalation to a sent package; the sent-ticket addendum producer
	// never infers it from evidence prose.
	BasePackage string `json:"base_package,omitempty"`
	// ImpactClass is the TYPED payout-impact class (impact_class.go), stamped by the producer
	// (SetEscalationImpactClass) from typed signals only; never parsed from Boundary/Surface prose.
	ImpactClass ImpactClass `json:"impact_class,omitempty"`
	// Requires/Grants are the TYPED attacker position this lead must be triggered from and the
	// position its primitive grants (position.go). GrantRung is the internal/ips rung the grant is
	// proven at. PositionProvenance is "hunter" (observe -requires/-grants) or "backfill-v1" (derived
	// from the legacy Boundary prose by BackfillEscalationPositions). Chain composition reads ONLY
	// these typed fields, never Boundary.
	Requires           Position `json:"requires,omitempty"`
	Grants             Position `json:"grants,omitempty"`
	GrantRung          string   `json:"grant_rung,omitempty"`
	GrantRungSource    string   `json:"grant_rung_source,omitempty"`
	GrantCapability    string   `json:"grant_capability,omitempty"`
	RequiresCapability string   `json:"requires_capability,omitempty"`
	// Red-team modifiers (chain_modifiers.go): interaction, default config, what the user sees, the typed
	// delivery channel, the SIP state of the artifact run and the PAC/MIE mitigation status. Empty = unknown.
	Interaction        string                `json:"interaction,omitempty"`
	DefaultConfig      string                `json:"default_config,omitempty"`
	UserVisible        string                `json:"user_visible,omitempty"`
	Delivery           string                `json:"delivery,omitempty"`
	SIPState           string                `json:"sip_state,omitempty"`
	Mitigation         string                `json:"mitigation,omitempty"`
	PositionProvenance string                `json:"position_provenance,omitempty"`
	ExploitStage       *ExploitStageContract `json:"exploit_stage,omitempty"`
	// ChainDemand* is the TYPED, bounded steering bonus the chain composer (chain_candidates.go) stamps
	// on the weakest open link of a high-EV, not-yet-composable chain. Recomputed from scratch on every
	// ApplyChainDemand pass (cleared when the chain disappears), capped at ChainDemandBonusCap, and read
	// by yield-next as an additive priority. Never persisted as a verdict.
	ChainDemandID    string    `json:"chain_demand_id,omitempty"`
	ChainDemandEV    float64   `json:"chain_demand_ev,omitempty"`
	ChainDemandRole  string    `json:"chain_demand_role,omitempty"`
	ChainDemandBonus int       `json:"chain_demand_bonus,omitempty"`
	ChainDemandUnix  int64     `json:"chain_demand_unix,omitempty"`
	Status           EscStatus `json:"status"`
	FAR              string    `json:"far,omitempty"`
	Evidence         string    `json:"evidence,omitempty"`
	// EvidenceMissing is computed at list time (never persisted): Evidence names a
	// filesystem path that no longer exists, so the banked artifact must be re-captured.
	EvidenceMissing       bool   `json:"evidence_missing,omitempty"`
	Attempts              int    `json:"attempts"`
	AttemptsSinceProgress int    `json:"attempts_since_progress"`
	OpenedUnix            int64  `json:"opened_unix"`
	LastProgressUnix      int64  `json:"last_progress_unix"`
	LastAttemptUnix       int64  `json:"last_attempt_unix"`
	NextMutation          string `json:"next_mutation,omitempty"`
	WallReason            string `json:"wall_reason,omitempty"`
	// AuditResolution is the STRUCTURED outcome of a hardware/state synthesis audit:
	// "resolved" (the audit ran and the blocker was addressed, or the lead was explicitly
	// parked with a reason) or "open". This used to be inferred by matching two dozen
	// accreted phrases in the free-text LeadKey/Surface/NextMutation/WallReason blob, so
	// rewording a wall note silently flipped a lead between resolved and open. Writers set
	// this; the phrase matcher survives only for rows written before the field existed.
	AuditResolution  string `json:"audit_resolution,omitempty"`
	ImpactTierChange bool   `json:"impact_tier_change,omitempty"`
	// AddendumClosedUnix is the typed record that the sent-ticket addendum lane reviewed this escalation's
	// progress and decided no new addendum is owed (impact tier unchanged). Progress after it re-opens the lane.
	AddendumClosedUnix  int64 `json:"addendum_closed_unix,omitempty"`
	PreTargetBlocked    bool  `json:"pre_target_blocked,omitempty"`
	PreTargetBlockedSet bool  `json:"pre_target_blocked_set,omitempty"`
	// ParkOrigin/ParkHostBuild/ParkUnix are the typed origin of a DeferStaleBacklogRows /
	// DeferStalledNoProgressRows wall: which deferrer parked the row, the host build it was parked
	// on, and when. ReconcileEscalationAliases reopens such a row only on a typed delta
	// (deferParkDeltaPresent), so the defer and the alias normalizer no longer oscillate.
	ParkOrigin    string `json:"park_origin,omitempty"`
	ParkHostBuild string `json:"park_host_build,omitempty"`
	ParkUnix      int64  `json:"park_unix,omitempty"`
	// ParkReleased is set by an own-lead resource_delta: the typed release for a defer park.
	ParkReleased           bool   `json:"park_released,omitempty"`
	ResourceBlockerSubtype string `json:"resource_blocker_subtype,omitempty"`
	// Typed lab-base demand carried by the feedback row that parked this lead (RequiredBuild/
	// RequiredBase/SIPEnabled). The resource reprobe re-admits a lab-base-absent park only when THIS
	// demand is registered in the typed lab inventory; cleared with the park.
	RequiredBuild string `json:"required_build,omitempty"`
	RequiredBase  string `json:"required_base,omitempty"`
	RequiredSIPOn bool   `json:"required_sip_on,omitempty"`
	// RequiredHostBuild is the typed HostEnv.Build of the feedback row that parked this lead. When it
	// equals RequiredBuild the park asked for "the live host's own base", and the reprobe treats it as
	// superseded once the host runs another build whose base is registered
	// (hostExactRequirementSuperseded). Empty (legacy rows, no HostEnv) means no supersession.
	RequiredHostBuild string `json:"required_host_build,omitempty"`
	// RetainedArtifactSHA is the sha256 of this lead's distinct-victim runtime
	// artifact (crash IPS / captured side-effect). It is the EXACT join key to the
	// sent-artifact ledger: an open escalation whose RetainedArtifactSHA matches a
	// sent package's artifact is a precise already-sent duplicate, independent of
	// surface/strategy drift (which is why the coarse component-overlap tier missed
	// browser-webcontent, whose strategy had drifted from the submitted token).
	RetainedArtifactSHA string `json:"retained_artifact_sha,omitempty"`
	// ToolContractBrokenUnix parks a lead whose HARNESS/TOOL CONTRACT failed
	// before the Apple target was ever touched (failure_class=invalid-command).
	// This is a distinct channel from ResourceBlockerSubtype: no fleet resource
	// is missing, the command itself is wrong, so a resource_delta must not
	// release it. Cleared by ApplyFeedbackEscalationToolContractState when the
	// repair lane reports a non-invalid-command result.
	ToolContractBrokenUnix int64 `json:"tool_contract_broken_unix,omitempty"`
	// ResourceReprobeUnix stamps the last bounded re-admission of a resource-
	// parked lead by ReprobeAppSandboxResourceParks. It makes the re-probe
	// idempotent: a lead re-admitted once is not re-selected until the rot window
	// elapses again, even if its own retest never updates LastAttemptUnix.
	ResourceReprobeUnix int64 `json:"resource_reprobe_unix,omitempty"`
}

// SetEscalationPreTargetBlocked writes the typed pre-target park state for a
// lead. It operates on the SAME alias key set ParkEscalationPreTargetAttempt
// parks (the lead as recorded plus its `yield:` alias). The park path always
// wrote both keys while this setter wrote only one, so a lead parked as
// `yield:<lead>` could never be un-parked by an observation recorded against
// `<lead>`: the flag was effectively write-once and the row stayed invisible to
// escalationImmediatelyEligible forever.
// SetEscalationRetainedArtifact records the sha256 of a lead's distinct-victim
// artifact so the precise sent-dup join (sha to sent-artifact ledger) can fire.
func SetEscalationRetainedArtifact(key, sha string) bool {
	key = strings.TrimSpace(key)
	var ok bool
	sha, ok = NormalizeSentArtifactSHA(sha)
	if key == "" || !ok {
		return false
	}
	matched := false
	withEscalationLock(func() {
		m := readEscalations()
		changed := false
		for _, k := range escalationResourceLeadKeys(key) {
			e, ok := m[k]
			if !ok {
				continue
			}
			matched = true
			if e.RetainedArtifactSHA != sha {
				e.RetainedArtifactSHA = sha
				m[k] = e
				changed = true
			}
		}
		if changed {
			writeEscalations(m)
		}
	})
	return matched
}

func SetEscalationPreTargetBlocked(key string, blocked bool) {
	keys := escalationResourceLeadKeys(strings.TrimSpace(key))
	if len(keys) == 0 {
		return
	}
	withEscalationLock(func() {
		m := readEscalations()
		changed := false
		for _, k := range keys {
			e, ok := m[k]
			if !ok {
				continue
			}
			e.PreTargetBlocked = blocked
			e.PreTargetBlockedSet = true
			if !blocked {
				e.ResourceBlockerSubtype = ""
			}
			m[k] = e
			changed = true
		}
		if changed {
			writeEscalations(m)
		}
	})
}

// ApplyFeedbackEscalationPreTargetState projects a TYPED not-blocked pre-target
// observation onto the depth-first queue.
//
// `appleworm-mem feedback observation -pre-target-blocked=false` is the explicit
// operator/hunter assertion that the Apple target executed and no pre-target
// resource was missing (the CLI already refuses the flag without evidence). The
// feedback path previously routed only ApplyFeedbackEscalationResourceState,
// which returns early unless the row names a resource-ABSENCE subtype, so a
// not-blocked observation cleared nothing: the row kept PreTargetBlocked=true,
// EscalationPreTargetPrerequisiteCoolingDown kept it out of
// escalationImmediatelyEligible, and escalationResourceParkCleared kept its
// closed dossier suppressed. Measured on 26A5425a: 19 open rows carried a later
// explicit not-blocked observation and stayed parked anyway.
//
// Typed fields only: this never inspects note/oracle prose.
func ApplyFeedbackEscalationPreTargetState(r FeedbackRecord) {
	withEscalationLock(func() {
		m := readEscalations()
		if applyFeedbackEscalationPreTargetClearLocked(m, r) {
			writeEscalations(m)
		}
	})
}

func applyFeedbackEscalationPreTargetClearLocked(m map[string]Escalation, r FeedbackRecord) bool {
	if !strings.EqualFold(strings.TrimSpace(r.Kind), "observation") {
		return false
	}
	if !r.PreTargetBlockedSet || r.PreTargetBlocked {
		return false
	}
	changed := false
	for _, key := range escalationResourceLeadKeys(r.Lead) {
		e, ok := m[key]
		if !ok || e.Status != StatusOpen {
			continue
		}
		if !e.PreTargetBlockedSet || !e.PreTargetBlocked {
			continue
		}
		// Ordering guard: a park recorded AFTER this observation is newer
		// evidence and must win, both live and on historical replay.
		if r.Unix > 0 && e.LastAttemptUnix > 0 && r.Unix < e.LastAttemptUnix {
			continue
		}
		e.PreTargetBlocked = false
		e.PreTargetBlockedSet = true
		e.ResourceBlockerSubtype = ""
		m[key] = e
		changed = true
	}
	return changed
}

// ParkEscalationPreTargetAttempt projects a typed pre-target outcome onto an
// already-open escalation before Observe returns audit-only. Without this, the
// outcome ledger correctly records no target execution, but the depth-first
// scheduler can keep re-leasing the stale escalation snapshot.
// TartRunSlotSubtype types verify-vm run-slot ADMISSION contention: every Tart run slot was held by
// another VM (a base build, another lead's verify-vm), so the lead never reached its target. It is
// NOT a resource absence: the fleet and the base exist and the holder releases the slot by itself.
// Typed as tart-vm it parked live conversions behind the fleet-delta bound for the 7-day re-probe
// window (2026-12-13: a 44-minute packer build parked the OfficeImport leak conversion at asp 20).
const TartRunSlotSubtype = "tart-run-slot"

// AdmissionContentionSubtype reports whether a typed failure subtype names transient admission
// contention rather than an absent resource. Contention never parks an escalation and never counts
// as an attempt: the lead was not attempted, only queued behind another holder.
func AdmissionContentionSubtype(subtype string) bool {
	return strings.EqualFold(strings.TrimSpace(subtype), TartRunSlotSubtype)
}

func ParkEscalationPreTargetAttempt(r AttemptResult) {
	if !r.PreTargetBlockedSet || !r.PreTargetBlocked {
		return
	}
	keys := escalationResourceLeadKeys(leadKey(r))
	if len(keys) == 0 {
		return
	}
	subtype := strings.ToLower(strings.TrimSpace(r.FailureSubtype))
	if AdmissionContentionSubtype(subtype) {
		return
	}
	now := time.Now().Unix()
	withEscalationLock(func() {
		m := readEscalations()
		changed := false
		for _, key := range keys {
			e, ok := m[key]
			if !ok || e.Status != StatusOpen {
				continue
			}
			e.PreTargetBlocked = true
			e.PreTargetBlockedSet = true
			if escalationResourceAbsenceSubtype(subtype) {
				e.ResourceBlockerSubtype = subtype
			}
			if note := strings.TrimSpace(r.Note); note != "" {
				e.NextMutation = note
			}
			e.Attempts++
			e.AttemptsSinceProgress++
			e.LastAttemptUnix = now
			m[key] = e
			changed = true
		}
		if changed {
			writeEscalations(m)
		}
	})
}

// ApplyFeedbackEscalationResourceState projects typed feedback resource state
// into the depth-first queue. A pre-target external absence is event-driven:
// elapsed time alone cannot make a device, peer/session, producer, or VM exist.
// A newer typed resource_delta for the same subtype clears every escalation
// parked on that fleet resource class; unrelated resource classes stay parked.
func ApplyFeedbackEscalationResourceState(r FeedbackRecord) {
	withEscalationLock(func() {
		m := readEscalations()
		if applyFeedbackEscalationResourceStateLocked(m, r, false) {
			writeEscalations(m)
		}
	})
}

func applyFeedbackEscalationResourceStateLocked(m map[string]Escalation, r FeedbackRecord, historicalReplay bool) bool {
	if !strings.EqualFold(strings.TrimSpace(r.Kind), "observation") {
		return false
	}
	// A lab-base-absent claim refuted on read (labBaseDemandRegisteredRefutation: the row's own typed
	// demand is now registered) releases THAT lead's park, like an own-lead resource_delta. Only parks
	// that are untyped or typed lab-base-absent are released; a park on any other subtype keeps it.
	if strings.EqualFold(strings.TrimSpace(r.FailureSubtypeRefuted), labBaseAbsentSubtype) &&
		strings.TrimSpace(r.FailureSubtypeRefutedBy) == LabBaseRegisteredCapabilityMetric {
		changed := false
		for _, key := range escalationResourceLeadKeys(r.Lead) {
			e, ok := m[key]
			if !ok || e.Status != StatusOpen || !e.PreTargetBlocked {
				continue
			}
			sub := strings.ToLower(strings.TrimSpace(e.ResourceBlockerSubtype))
			if sub != "" && sub != labBaseAbsentSubtype {
				continue
			}
			if r.Unix > 0 && e.OpenedUnix > 0 && e.OpenedUnix > r.Unix {
				continue
			}
			// A typed lab-base park that carries its own demand is released only when THAT demand is
			// registered; another build's refuted row does not speak for it. A refuted row that asked for this
			// park's own demand first merges its host build (mergeParkHostBuild): FeedbackRecords refutes a
			// host-exact row on read, so this branch is the only place the row that parked a legacy park can
			// supersede it, while a specific requirement still holds.
			if sub == labBaseAbsentSubtype && (e.RequiredBuild != "" || e.RequiredBase != "") {
				if r.HostEnv != nil && sameResourceDemand(e, r) {
					if merged := mergeParkHostBuild(e.RequiredHostBuild, r.HostEnv.Build, e.RequiredBuild); merged != e.RequiredHostBuild {
						e.RequiredHostBuild = merged
						m[key] = e
						changed = true
					}
				}
				if !labBaseParkRegistered(e) {
					continue
				}
			}
			e.PreTargetBlocked = false
			e.PreTargetBlockedSet = true
			e.ResourceBlockerSubtype = ""
			e.RequiredBuild, e.RequiredBase, e.RequiredSIPOn, e.RequiredHostBuild = "", "", false, ""
			m[key] = e
			changed = true
		}
		return changed
	}

	subtype := strings.ToLower(strings.TrimSpace(r.FailureSubtype))
	if !escalationResourceAbsenceSubtype(subtype) {
		return false
	}
	applies := func(e Escalation) bool {
		if !historicalReplay {
			return true
		}
		// A capability-proven re-probe supersedes every resource observation recorded at or before it.
		// Replaying an older (or undated) absence row must not re-park the lead without a fresh retest:
		// 2026-12-13, escalate-reconcile re-parked 6 leads re-probed at 14:54Z from Oct/Nov absence rows
		// (last_attempt unchanged), and resource_reprobe_unix then excluded them as "young" for 7 days.
		if e.ResourceReprobeUnix > 0 && (r.Unix <= 0 || r.Unix <= e.ResourceReprobeUnix) {
			return false
		}
		return r.Unix <= 0 || e.OpenedUnix <= 0 || e.OpenedUnix <= r.Unix
	}
	setState := func(key string, e Escalation, blocked bool, blockerSubtype string) bool {
		if !applies(e) {
			return false
		}
		reqBuild, reqBase, reqSIP, reqHost := "", "", false, ""
		if blocked {
			reqBuild, reqBase, reqSIP = strings.TrimSpace(r.RequiredBuild), strings.TrimSpace(r.RequiredBase), r.SIPEnabled
			if r.HostEnv != nil {
				reqHost = strings.TrimSpace(r.HostEnv.Build)
			}
		}
		// A repeated typed park (same subtype and demand) MERGES its host build rather than taking the latest row's
		// (mergeParkHostBuild), so replaying rows in any order converges and a reconcile never flip-flops it.
		samePark := blocked && e.PreTargetBlocked && e.ResourceBlockerSubtype == blockerSubtype && sameResourceDemand(e, r)
		if samePark {
			reqHost = mergeParkHostBuild(e.RequiredHostBuild, reqHost, reqBuild)
		}
		// Backfill for parks written before RequiredHostBuild existed: historical replay skips rows older than the
		// lead's last attempt (below), so the same typed park only gains the merged host build here. Nothing else
		// changes, so a later attempt on the lead is not overwritten.
		if historicalReplay && samePark && e.RequiredHostBuild != reqHost {
			e.RequiredHostBuild = reqHost
			m[key] = e
			return true
		}
		// Historical replay re-applies every resource row ever written, but a later ATTEMPT on the lead is
		// recorded in the escalation (LastAttemptUnix, ParkEscalationPreTargetAttempt), not in feedback. When
		// the lead was attempted after this row, the attempt is the newer evidence: the row may only fill in
		// the TYPE of an untyped park (the attempt path drops subtypes it does not recognise). It must not park
		// a live lead, release a park, or retype a typed park. 2026-12-13: stale Dec-3 lab-base rows would have
		// parked the active OfficeImport leak conversion, and a Nov-9 "resource_delta + retry-later" lab-base
		// row released a tart-vm park the lead's own attempt had recorded 6 minutes after it.
		if historicalReplay && r.Unix > 0 && e.LastAttemptUnix > r.Unix &&
			!(blocked && e.PreTargetBlocked && strings.TrimSpace(e.ResourceBlockerSubtype) == "") {
			return false
		}
		if e.PreTargetBlockedSet && e.PreTargetBlocked == blocked && e.ResourceBlockerSubtype == blockerSubtype &&
			e.RequiredBuild == reqBuild && e.RequiredBase == reqBase && e.RequiredSIPOn == reqSIP && e.RequiredHostBuild == reqHost {
			return false
		}
		e.ResourceBlockerSubtype = blockerSubtype
		e.PreTargetBlocked = blocked
		e.PreTargetBlockedSet = true
		e.RequiredBuild, e.RequiredBase, e.RequiredSIPOn, e.RequiredHostBuild = reqBuild, reqBase, reqSIP, reqHost
		m[key] = e
		return true
	}

	changed := false
	if r.ResourceDelta {
		// An own-lead resource_delta is the typed release for a defer park.
		for _, key := range escalationResourceLeadKeys(r.Lead) {
			if e, ok := m[key]; ok && e.Status == StatusWalled && strings.TrimSpace(e.ParkOrigin) != "" && !e.ParkReleased && r.Unix > e.ParkUnix {
				e.ParkReleased = true
				m[key] = e
				changed = true
			}
		}
		if escalationFleetScopedResourceDelta(subtype) {
			// A delta recorded for a lead is always authoritative for THAT
			// lead: it proves the exact instance that lead needs exists. That
			// is the release valve that keeps the bound below from becoming a
			// permanent wall.
			own := map[string]bool{}
			for _, key := range escalationResourceLeadKeys(r.Lead) {
				own[key] = true
			}
			for key, e := range m {
				if !strings.EqualFold(strings.TrimSpace(e.ResourceBlockerSubtype), subtype) {
					continue
				}
				if !own[key] && !escalationFleetDeltaSpeaksForLead(e) {
					continue
				}
				changed = setState(key, e, false, "") || changed
			}
			return changed
		}
		// static-input: the recovered producer is this lead's exact input, so
		// only this lead (and its yield: alias) may be unparked.
		for _, key := range escalationResourceLeadKeys(r.Lead) {
			e, ok := m[key]
			if !ok || !strings.EqualFold(strings.TrimSpace(e.ResourceBlockerSubtype), subtype) {
				continue
			}
			changed = setState(key, e, false, "") || changed
		}
		return changed
	}

	failureClass := strings.ToLower(strings.TrimSpace(r.FailureClass))
	if (failureClass != "transient-infra" && failureClass != "reachability-wall") ||
		!strings.EqualFold(strings.TrimSpace(r.NextAction), "retry-later") {
		return false
	}
	for _, key := range escalationResourceLeadKeys(r.Lead) {
		e, ok := m[key]
		if !ok {
			continue
		}
		changed = setState(key, e, true, subtype) || changed
	}
	return changed
}

func escalationResourceAbsenceSubtype(subtype string) bool {
	return escalationResourceAbsenceClass(subtype) != ""
}

// escalationResourceAbsenceClass maps a typed resource-absence subtype to the
// CLASS of resource it names, mirroring the yield-queue taxonomy
// (cmd/appleworm-mem/yield_next.go resourceAbsenceClass). "runtime-lab" is a HOST
// resource class -- Tart bases, the GUI session, attached devices/companions,
// signing identities, live consumer processes. The CLASS is host-wide; the
// concrete instance is keyed (config/lab-resources.yaml declares Tart bases as a
// build+SIP+role set), so a recovery on one instance is not automatically a fact
// about every lead parked on the class -- see escalationFleetDeltaSpeaksForLead.
// "static-input" is a PER-LEAD staged artifact. An unknown subtype returns "" and
// is not an admission signal.
// ResourceAbsenceClass is the ONE definition of the typed resource-absence subtypes and the
// class of resource each names. Every consumer derives from it: the escalation park/clear path
// (escalationResourceAbsenceClass), the feedback external-blocker set
// (feedbackExternalBlockerSubtype) and the yield queue (cmd/appleworm-mem resourceAbsenceClass).
// Until 2026-12-13 those were three hand-kept copies; the escalation copy lacked lab-base-absent
// and external-admission, so applyFeedbackLabBaseAbsentRetype (tart-vm -> lab-base-absent) turned a
// typed, reprobe-able park into an UNTYPED one: ParkEscalationPreTargetAttempt set pre_target_blocked
// with no subtype, ApplyFeedbackEscalationResourceState ignored the rows, and the parks could never be
// re-probed or cleared (8 open rows, incl. the 26C5056a NFSv4.1 and OfficeImport leak re-checks).
func ResourceAbsenceClass(subtype string) string {
	switch strings.ToLower(strings.TrimSpace(subtype)) {
	case "producer-absent", "prerequisite-missing":
		return "static-input"
	case "hardware-absent", "device-absent", "companion-absent",
		"consumer-absent", "session-absent", "gui-session", "signing-profile", "external-admission", "tart-vm", "host-policy", "lab-base-absent":
		return "runtime-lab"
	default:
		return ""
	}
}

func escalationResourceAbsenceClass(subtype string) string {
	return ResourceAbsenceClass(subtype)
}

// escalationFleetScopedResourceDelta reports whether ONE lead proving a resource
// class recovered proves that resource is available to EVERY lead parked on it.
//
// True for runtime-lab: a host-wide outage of the lab (Tart daemon, GUI session,
// attached device, signing identity) recovers for every lead at once and a
// per-lead delta for each of hundreds of siblings would never be emitted. The
// clear is additionally bounded by escalationFleetDeltaSpeaksForLead, because the
// recovery is only a fact about the instance the delta's oracle actually probed.
//
// False for static-input (producer-absent). The "producer" is a per-lead EXACT
// input: an exact affected/fixed build pair, an exact historical image, an exact
// stock producer app. Staging 25D2140->25E246 says nothing about a lead that
// needs Sequoia 24G517->24G624. Fleet-clearing it turned one lead's producer
// discovery into a global unpark -- the 2026-08-22 ShareKit-producer delta
// recorded on blocker-unlock:method-rotation:...appsandbox wiped
// resource_blocker_subtype from every producer-absent escalation row, re-admitting
// ~130 exact-pair leads that each burned a cycle to re-derive producer-absent
// (5006 no-progress attempts across 358 rows). A static-input block therefore
// clears only on a resource_delta recorded for the SAME lead.
func escalationFleetScopedResourceDelta(subtype string) bool {
	return escalationResourceAbsenceClass(subtype) == "runtime-lab"
}

// escalationFleetDeltaSpeaksForLead bounds the fleet-scoped clear above to the
// leads a fleet recovery can actually speak for.
//
// A runtime-lab resource is only a singleton at the CLASS level. The concrete
// instance is keyed: config/lab-resources.yaml declares Tart bases as a
// build+SIP+role SET, not one image, and the deterministic producer of a
// tart-vm resource_delta (cmd/appleworm-mem/yield_next.go
// feedback-remediation-tart-vm) proves exactly one thing -- that the two
// CONFIGURED host-exact bases pass doctor + verify-vm smoke. It cannot prove an
// absent historical cve-victim base exists. Fleet-clearing on it re-admitted
// every lead parked on tart-vm, including leads whose blocker was a base the
// smoke never touched.
//
// The lead itself is the oracle that settles this. AttemptsSinceProgress is
// reset by real progress and incremented by each no-progress attempt
// (ParkEscalationPreTargetAttempt), so a lead that has burned MORE THAN ONE
// no-progress attempt under this resource subtype has already consumed a fleet
// clear and re-derived the same block: the fleet fact demonstrably does not
// describe its blocker. Such a lead is released only by a resource_delta
// recorded for the SAME lead, or by real progress resetting the counter.
//
// This keeps the legitimate first-outage case (a genuine transient host-wide
// Tart/GUI/device outage parks a lead once, the recovery delta releases it)
// while stopping the permanent churn loop where one unrelated smoke run
// re-advertises structurally blocked leads to the hunter as depth-first work.
// It is the runtime-lab twin of the static-input over-clear fixed above.
func escalationFleetDeltaSpeaksForLead(e Escalation) bool {
	return e.AttemptsSinceProgress <= 1
}

// escalationToolContractRepairPrefix is the lead namespace that
// yieldNextFromInvalidCommandRepairs mints its repair rows under. The gate below
// and that producer derive their key the SAME way, so a parked lead always has a
// queued unlock row and the two can never disagree about identity.
const escalationToolContractRepairPrefix = "capability-opportunity:harness-invalid-command-repair:"

// escalationToolContractKey compacts a lead key to the identity the
// invalid-command repair producer uses (cmd/appleworm-mem/yield_next.go
// invalidCommandRepairFeedbackKey -> compactLeadKey), stripping the yield: and
// repair-lane prefixes so an observation on the repair lane resolves to the
// vulnerable lead it repairs.
func escalationToolContractKey(lead string) string {
	low := strings.ToLower(strings.TrimSpace(lead))
	if low == "" {
		return ""
	}
	low = trimYieldPrefix(low)
	if strings.HasPrefix(low, escalationToolContractRepairPrefix) {
		low = low[len(escalationToolContractRepairPrefix):]
		low = strings.TrimPrefix(low, "group:")
		if idx := strings.Index(low, ":sample:"); idx >= 0 {
			low = low[:idx]
		}
	}
	var b strings.Builder
	for _, r := range low {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// escalationToolContractBroken mirrors the repair producer's group contract
// EXACTLY: only failure_class=invalid-command with next_action=modify mints a
// `capability-opportunity:harness-invalid-command-repair:<key>` row. Parking any
// other state would strand a lead with no queued unlock lane.
func escalationToolContractBroken(r FeedbackRecord) bool {
	return strings.EqualFold(strings.TrimSpace(r.FailureClass), "invalid-command") &&
		strings.EqualFold(strings.TrimSpace(r.NextAction), "modify")
}

// escalationToolContractRepaired reports whether an observation is evidence the
// command contract now runs. It mirrors invalidCommandRepairRecoveredObservation
// (any non-invalid-command result), plus the terminal next actions that retire a
// key outright, MINUS pre-target-blocked rows: a failing cycle also writes its
// own `hold` PRE_TARGET row, and counting that as recovery is precisely how a
// lead silences its own repair signal (see invalidCommandRepairRecoveredOutcome).
func escalationToolContractRepaired(r FeedbackRecord) bool {
	failure := strings.ToLower(strings.TrimSpace(r.FailureClass))
	if failure == "invalid-command" {
		switch strings.ToLower(strings.TrimSpace(r.NextAction)) {
		case "suppress", "revoke":
			return true
		}
		return false
	}
	if failure == "" && strings.TrimSpace(r.Outcome) == "" {
		return false
	}
	preTargetBlocked := r.PreTarget
	if r.PreTargetBlockedSet {
		preTargetBlocked = r.PreTargetBlocked
	}
	return !preTargetBlocked
}

// ReleaseEscalationToolContractOnOutcome clears a tool-contract park from an
// `observe` OUTCOME row that got past the command contract.
//
// It exists so the escalation park and the queued repair row can never diverge:
// yieldNextFromInvalidCommandRepairs retires a repair group on a recovering
// OUTCOME (invalidCommandRepairOutcomeRecoveryUnix / invalidCommandRepairRecovered
// Outcome), which reads outcomes.jsonl, while the feedback projector above reads
// feedback.jsonl. Without this hook a lead could lose its visible unlock row while
// its escalation stayed parked — starvation with no lane to fix it.
//
// Callers must invoke this only AFTER the pre-target early return in Observe: a
// pre-target-blocked row is the failing state itself, never recovery.
func ReleaseEscalationToolContractOnOutcome(r AttemptResult) {
	switch strings.ToLower(strings.TrimSpace(r.Outcome)) {
	case "parsed", "hold", "completed_no_crash", "runnable", "crashed",
		"crashed_unverified", "leaked", "flagged", "wall", "rejected":
	default:
		return
	}
	if strings.TrimSpace(r.Evidence) == "" && strings.TrimSpace(r.Note) == "" {
		return
	}
	key := escalationToolContractKey(r.Lead)
	if key == "" {
		return
	}
	withEscalationLock(func() {
		m := readEscalations()
		changed := false
		for mapKey, e := range m {
			if e.ToolContractBrokenUnix == 0 {
				continue
			}
			if escalationToolContractKey(e.LeadKey) != key && escalationToolContractKey(mapKey) != key {
				continue
			}
			e.ToolContractBrokenUnix = 0
			m[mapKey] = e
			changed = true
		}
		if changed {
			writeEscalations(m)
		}
	})
}

// ApplyFeedbackEscalationToolContractState parks a depth-first escalation whose
// harness contract is broken, and releases it when the repair lane reports a
// runnable contract.
//
// Measured 2026-08-23 on the live ledger: 118 of the last 2000 observations were
// failure_class=invalid-command next_action=modify and 63 of those were repeats
// of a lead that had already reported the same broken command
// (quicklook-security-qlgenerator-oob-read-conversion alone burned 21 cycles).
// An invalid-command row carries no failure_subtype, so
// ApplyFeedbackEscalationResourceState — which keys on typed RESOURCE subtypes —
// never parked it and the scheduler re-served the identical broken command every
// cycle. Those cycles never reach the Apple target, so they can produce neither a
// Gate-0 artifact nor a wall; they are pure re-tread and show up as the
// "coverage-flat / loop re-treading" pipeline alert.
func ApplyFeedbackEscalationToolContractState(r FeedbackRecord) {
	if !strings.EqualFold(strings.TrimSpace(r.Kind), "observation") {
		return
	}
	key := escalationToolContractKey(r.Lead)
	if key == "" {
		return
	}
	broken := escalationToolContractBroken(r)
	if !broken && !escalationToolContractRepaired(r) {
		return
	}
	stamp := r.Unix
	if stamp <= 0 {
		stamp = time.Now().Unix()
	}
	withEscalationLock(func() {
		m := readEscalations()
		changed := false
		for mapKey, e := range m {
			if escalationToolContractKey(e.LeadKey) != key && escalationToolContractKey(mapKey) != key {
				continue
			}
			if broken {
				if e.ToolContractBrokenUnix != 0 {
					continue
				}
				e.ToolContractBrokenUnix = stamp
			} else {
				if e.ToolContractBrokenUnix == 0 {
					continue
				}
				e.ToolContractBrokenUnix = 0
			}
			m[mapKey] = e
			changed = true
		}
		if changed {
			writeEscalations(m)
		}
	})
}

func SetEscalationIdentity(key string, r AttemptResult) {
	key = strings.TrimSpace(key)
	if key == "" || !attemptHasStructuredIdentity(r) {
		return
	}
	withEscalationLock(func() {
		m := readEscalations()
		e, ok := m[key]
		if !ok {
			return
		}
		if v := strings.TrimSpace(r.Strategy); v != "" {
			e.Strategy = v
		}
		if v := strings.TrimSpace(r.Build); v != "" {
			e.Build = v
		}
		if v := strings.TrimSpace(r.ComponentClass); v != "" {
			e.ComponentClass = v
		}
		if v := strings.TrimSpace(r.Boundary); v != "" {
			e.Boundary = v
		}
		if v := strings.TrimSpace(r.Primitive); v != "" {
			e.Primitive = v
		}
		if v := NormalizeBasePackage(r.BasePackage); v != "" {
			e.BasePackage = v
		}
		if applyHunterPositions(&e, r) {
			e.PositionProvenance = PositionProvenanceHunter
		}
		e.ExploitStage = mergeExploitStageContract(e.ExploitStage, r.ExploitStage)
		m[key] = e
		writeEscalations(m)
	})
}

func attemptHasStructuredIdentity(r AttemptResult) bool {
	return strings.TrimSpace(r.Strategy) != "" ||
		strings.TrimSpace(r.Build) != "" ||
		strings.TrimSpace(r.ComponentClass) != "" ||
		strings.TrimSpace(r.Boundary) != "" ||
		strings.TrimSpace(r.Primitive) != "" ||
		strings.TrimSpace(r.BasePackage) != "" ||
		strings.TrimSpace(r.Requires) != "" || strings.TrimSpace(r.Grants) != "" || strings.TrimSpace(r.GrantRung) != "" ||
		strings.TrimSpace(r.GrantCapability) != "" || strings.TrimSpace(r.RequiresCapability) != "" ||
		strings.TrimSpace(r.Interaction) != "" || strings.TrimSpace(r.DefaultConfig) != "" || strings.TrimSpace(r.UserVisible) != "" ||
		strings.TrimSpace(r.Delivery) != "" || strings.TrimSpace(r.SIPState) != "" || strings.TrimSpace(r.Mitigation) != "" ||
		!normalizeExploitStageContract(r.ExploitStage).Empty()
}

// applyHunterPositions copies the hunter-typed position fields of an attempt onto an escalation row.
// Only values on the closed vocabulary are applied (the observe command already rejected the rest), so
// a stray string can never become a position. Returns true when any field was applied.
func applyHunterPositions(e *Escalation, r AttemptResult) bool {
	applied := false
	if p, ok := ParsePosition(r.Requires); ok && p != PositionUnknown {
		e.Requires, applied = p, true
	}
	if p, ok := ParsePosition(r.Grants); ok && p != PositionUnknown {
		e.Grants, applied = p, true
	}
	if v := NormalizeGrantRung(r.GrantRung); v != "" {
		e.GrantRung, applied = v, true
	}
	if c, ok := ParseCapability(r.GrantCapability); ok && c != CapabilityUnknown {
		e.GrantCapability, applied = string(c), true
	}
	if c, ok := ParseCapability(r.RequiresCapability); ok && c != CapabilityUnknown {
		e.RequiresCapability, applied = string(c), true
	}
	if v, ok := ParseInteraction(r.Interaction); ok && v != InteractionUnknown {
		e.Interaction, applied = string(v), true
	}
	if v, ok := ParseDefaultConfig(r.DefaultConfig); ok && v != ConfigUnknown {
		e.DefaultConfig, applied = string(v), true
	}
	if v, ok := ParseUserVisible(r.UserVisible); ok && v != VisibleUnknown {
		e.UserVisible, applied = string(v), true
	}
	if v, ok := ParseDelivery(r.Delivery); ok && v != DeliveryUnknown {
		e.Delivery, applied = string(v), true
	}
	if v, ok := ParseSIPState(r.SIPState); ok && v != SIPUnknown {
		e.SIPState, applied = string(v), true
	}
	if v, ok := ParseMitigation(r.Mitigation); ok && v != MitigationUnknown {
		e.Mitigation, applied = string(v), true
	}
	return applied
}

func escalationsFile() string { return dataPath("escalations.json") }
func escalationsLock() string { return dataPath("escalations.lock") }

// withEscalationLock holds an exclusive cross-process flock for the read-modify-write so concurrent
// appleworm-mem invocations (parallel cycles) cannot corrupt the queue. Mirrors withLeaseLock.
func withEscalationLock(fn func()) {
	_ = withStoreFileLock(escalationsLock(), func() error {
		fn()
		return nil
	})
}

func readEscalations() map[string]Escalation {
	for attempt := 0; attempt < 6; attempt++ {
		m, ok := readEscalationsOnce()
		if ok {
			return m
		}
		time.Sleep(time.Duration(25*(1<<attempt)) * time.Millisecond)
	}
	m, _ := readEscalationsOnce()
	return m
}

func readEscalationsOnce() (map[string]Escalation, bool) {
	m := map[string]Escalation{}
	b, err := os.ReadFile(escalationsFile())
	if os.IsNotExist(err) {
		return m, true
	}
	if err == nil {
		if strings.TrimSpace(string(b)) == "" {
			return m, false
		}
		if err := json.Unmarshal(b, &m); err != nil {
			return m, false
		}
		return m, true
	}
	return m, false
}

func writeEscalations(m map[string]Escalation) {
	b, _ := json.MarshalIndent(m, "", "  ")
	_ = atomicWriteFile(escalationsFile(), b, 0o644)
}

var slugRe = regexp.MustCompile(`[^a-z0-9]+`)

// leadKey returns the stable identifier for a lead: the explicit Lead field, else a slug of Surface.
func leadKey(r AttemptResult) string {
	if k := strings.TrimSpace(r.Lead); k != "" {
		// Case-normalize, because every consumer already compares lowercased
		// (admission_watch.go, yield_next.go) while this returned the raw string. An observe passing
		// `-lead fsl_ios_23f84_...` therefore FORKED a second escalation row from the canonical
		// `fsl_ios_23F84_...`, and both rows lease independently -- two GATE-0c lanes grinding one
		// lead. Observed live 2026-07-31 (three rows for the StoreKit/Octane lead).
		//
		// Deliberately NOT slugRe here: lead keys legitimately contain underscores, and slugging
		// would rewrite every existing key into a non-matching one.
		return strings.ToLower(k)
	}
	s := strings.ToLower(strings.TrimSpace(r.Surface))
	s = slugRe.ReplaceAllString(s, "-")
	return strings.Trim(s, "-")
}

var findingSigKindRe = regexp.MustCompile(`^[a-z0-9_-]+$`)

// leadRoutingIdentity is the lead an escalation key names once every routing prefix is removed:
// lower-cased, every leading "yield:" (yield-queue alias) and "<kind>|lead:" (finding signature, see
// findingSig) stripped in any interleaving ("yield:leak|lead:leak|lead:yield:X" -> "x"). It is ONLY the
// identity used to credit an observation to the row being worked. Alias grouping and verdict
// propagation keep escalationAliasKey: a finding-signature twin may carry its own root-caused verdict
// that must not fan out to live rows (ReconcileEscalationAliases copies walls across a group).
// LeadRoutingIdentity exports the canonical lead identity (leadRoutingIdentity) so cmd-side matchers
// compare leads exactly instead of re-deriving identity from key substrings.
func LeadRoutingIdentity(key string) string { return leadRoutingIdentity(key) }

func leadRoutingIdentity(key string) string {
	k := strings.ToLower(strings.TrimSpace(key))
	for {
		prev := k
		k = trimYieldPrefix(k)
		if i := strings.Index(k, findingLeadSigSep); i > 0 && findingSigKindRe.MatchString(k[:i]) {
			k = strings.TrimSpace(k[i+len(findingLeadSigSep):])
		}
		if k == prev {
			return k
		}
	}
}

// escalationRouteKey picks the escalation row an observation credits. The hunter records -lead in the
// spelling it typed ("X") while the row it leased may carry a routing prefix ("yield:X",
// "leak|lead:X"). Exact-key routing then credited NOTHING (bumpAttempt / AdvanceEscalation /
// SetEscalationIdentity no-op on a missing key) or forked a parallel row (OpenEscalation /
// CaptureEscalation create one). Live 2026-12-13: a current-build `leaked` SceneKit outcome and two
// IconServices outcomes landed on no row while their twins sat open, so the worked rows' progress
// counters never moved. An existing exact row (any status) always wins. Otherwise a sole OPEN twin
// under leadRoutingIdentity is credited; among several, the one this worker ($APPLEWORM_WORKER) holds a
// lease on (yield-insensitive, as the orchestrator leases "yield:"+key), else the
// preferEscalationAliasCandidate winner.
func escalationRouteKey(key string) string {
	key = strings.TrimSpace(key)
	if key == "" {
		return key
	}
	var m map[string]Escalation
	withEscalationLock(func() { m = readEscalations() })
	if _, ok := m[key]; ok {
		return key
	}
	id := leadRoutingIdentity(key)
	if id == "" {
		return key
	}
	twins := []string{}
	for k, e := range m {
		if e.Status == StatusOpen && leadRoutingIdentity(k) == id {
			twins = append(twins, k)
		}
	}
	switch len(twins) {
	case 0:
		return key
	case 1:
		return twins[0]
	}
	sort.Strings(twins)
	held := map[string]bool{}
	for _, lk := range WorkerLeaseKeys(os.Getenv("APPLEWORM_WORKER")) {
		held[EscalationQueueKey(lk)] = true
	}
	bestKey := ""
	for _, k := range twins {
		if held[EscalationQueueKey(k)] {
			return k
		}
		if bestKey == "" || preferEscalationAliasCandidate(m[k], m[bestKey]) {
			bestKey = k
		}
	}
	return bestKey
}

func findingLeadKey(f Finding) string {
	s := surfaceStrategyLeadKey(f.Surface, f.Strategy)
	if s == "" {
		s = strings.ToLower(strings.TrimSpace(f.Sig))
		s = slugRe.ReplaceAllString(s, "-")
		s = strings.Trim(s, "-")
	}
	return s
}

// surfaceStrategyLeadKey is the discovered-target identity: the slug of Surface+Strategy that a
// banked finding's escalation row is keyed by (findingLeadKey) and that a blocker-unlock discovery
// is re-keyed to (escalationAttemptKey), so the two meet on one row. "" when both are empty.
func surfaceStrategyLeadKey(surface, strategy string) string {
	s := strings.ToLower(strings.TrimSpace(surface + "-" + strategy))
	if s == "-" || s == "" {
		return ""
	}
	s = slugRe.ReplaceAllString(s, "-")
	return strings.Trim(s, "-")
}

// blockerUnlockLeadStem is the single definition of the blocker-unlock meta-lead namespace. The
// yield lane mints "blocker-unlock:<class>[:<hash>]" task leads; the hunter often records them as
// "yield:blocker-unlock:<class>", and some producers use the "blocker-unlock_" spelling.
const blockerUnlockLeadStem = "blocker-unlock"

// BlockerUnlockLeadPrefix is the canonical minted prefix ("blocker-unlock:"). Producers build leads
// with BlockerUnlockLead; consumers test with BlockerUnlockLeadKey.
const BlockerUnlockLeadPrefix = blockerUnlockLeadStem + ":"

// BlockerUnlockLead mints a blocker-unlock meta lead from its suffix ("<class>" or "<class>:<hash>").
func BlockerUnlockLead(suffix string) string { return BlockerUnlockLeadPrefix + suffix }

// BlockerUnlockLeadKey reports whether key is a blocker-unlock meta lead, tolerating any "yield:"
// routing prefix, case, and the "blocker-unlock_" underscore spelling.
func BlockerUnlockLeadKey(key string) bool {
	k := trimYieldPrefix(strings.ToLower(key))
	return strings.HasPrefix(k, BlockerUnlockLeadPrefix) || strings.HasPrefix(k, blockerUnlockLeadStem+"_")
}

// blockerUnlockDiscoveryKey returns the escalation key of the NEW target a blocker-unlock meta-task
// attempt discovered, or "" when the attempt is not a discovery. A discovery is a blocker-unlock lead
// whose attempt carries a typed Primitive or typed Boundary and a typed Surface: the hunter found a
// primitive/boundary on a victim while working the meta task. Keyed by the meta lead, every discovery
// overwrote the last one in a single row sharing one no-progress counter (live row
// yield:blocker-unlock:boundary-artifact, asp=43, four distinct victims). A WallLead assertion
// terminates the meta task itself, so it is never a discovery.
func blockerUnlockDiscoveryKey(r AttemptResult) string {
	if r.WallLead || !BlockerUnlockLeadKey(r.Lead) {
		return ""
	}
	if strings.TrimSpace(r.Primitive) == "" && strings.TrimSpace(r.Boundary) == "" {
		return ""
	}
	if strings.TrimSpace(r.Surface) == "" {
		return ""
	}
	return surfaceStrategyLeadKey(r.Surface, r.Strategy)
}

// escalationAttemptKey picks the escalation row an attempt credits. recordedKey is the lead as the
// caller spelled it (leadKey(r) in routeEscalation, r.Lead in implicitConversionStage). A
// blocker-unlock discovery routes to its discovered target identity (twin-resolved like any key);
// everything else keeps escalationRouteKey(recordedKey) exactly. Only the routing key changes: the
// outcome row keeps the meta Lead for lease and bandit accounting.
func escalationAttemptKey(r AttemptResult, recordedKey string) string {
	if dk := blockerUnlockDiscoveryKey(r); dk != "" {
		return escalationRouteKey(dk)
	}
	return escalationRouteKey(recordedKey)
}

// autoQuarantineReason marks an escalation walled by ReconcileEscalationsWithFindings purely
// for having no backing confirmed finding (as opposed to a real, root-caused hard_wall). Only
// rows carrying this exact reason are eligible for RepairWrongfulWalls.
const autoQuarantineReason = "quarantined: no active confirmed finding"

const capabilityOpportunityLeadPrefix = "capability-opportunity:"
const capabilityOpportunityEscalationReason = "self-improvement row: routed to capability queue, not Gate-0 escalation"

// selfAuditLeadPrefix is the namespace the self-audit / coverage-recovery lane mints
// (cmd/appleworm-mem/yield_next.go emits LeadKey "self-audit:coverage-flat"; main.go and
// runner/pipeline-metrics.mjs route the same prefix as an exploration-recovery / self-audit
// maintenance kind). Like a capability-opportunity row it is APPLEWORM self-improvement work with no
// distinct-victim Apple boundary, so it must never enter the Gate-0 escalation lifecycle. Left
// unguarded, "yield:self-audit:coverage-flat" sat status=open at attempts_since_progress=74 with
// its control-plane blocker already resolved (dossier note + 4 passing focused tests + a retired
// source request), re-surfacing a phantom "retry after overseer patches learning.go" as resume-now
// depth-first work every overseer pass and mis-steering the whole loop.
const selfAuditLeadPrefix = "self-audit:"

func escalationIsSelfImprovementRow(e Escalation) bool {
	key := trimYieldPrefix(strings.TrimSpace(e.LeadKey))
	return strings.HasPrefix(key, capabilityOpportunityLeadPrefix) ||
		strings.HasPrefix(key, selfAuditLeadPrefix)
}

// findingIdentities holds the reconciliation keys of the confirmed findings: the
// stable Finding.Lead, the Surface-Strategy lead key, FAR, and evidence path. An escalation row is
// keyed by the observe -lead (via leadKey) — often a CVE-variant name — while the finding's evidence
// path can legitimately lag a later double-verify or conversion artifact because confirmed findings
// dedupe on the original bug signature. FAR/evidence remain the strong shared identities for older
// rows whose lead key differs.
type findingIdentities struct {
	leads    map[string]bool
	fars     map[string]bool
	evidence map[string]bool
}

func activeFindingIdentities() findingIdentities {
	id := findingIdentities{leads: map[string]bool{}, fars: map[string]bool{}, evidence: map[string]bool{}}
	for _, f := range ConfirmedFindings() {
		if key := leadKey(AttemptResult{Lead: f.Lead}); key != "" {
			id.leads[key] = true
		}
		if key := findingLeadKey(f); key != "" {
			id.leads[key] = true
		}
		if v := strings.TrimSpace(f.FAR); v != "" {
			id.fars[v] = true
		}
		if v := strings.TrimSpace(f.Evidence); v != "" {
			id.evidence[v] = true
		}
	}
	return id
}

func (id findingIdentities) empty() bool {
	return len(id.leads) == 0 && len(id.fars) == 0 && len(id.evidence) == 0
}

// backs reports whether e is backed by a confirmed finding — by lead key, or (crucially) by a
// matching FAR or evidence path when the escalation was opened under a different -lead name.
func (id findingIdentities) backs(e Escalation) bool {
	if id.leads[e.LeadKey] {
		return true
	}
	if v := strings.TrimSpace(e.FAR); v != "" && id.fars[v] {
		return true
	}
	if v := strings.TrimSpace(e.Evidence); v != "" && id.evidence[v] {
		return true
	}
	return false
}

func activeEscalation(e Escalation, id findingIdentities) bool {
	if escalationStageBelowArtifact(e.Stage) {
		return true // a proven boundary/primitive conversion lead is intentionally NOT backed by a confirmed finding yet
	}
	return id.empty() || id.backs(e)
}

// StaleOpenEscalationCount reports open escalation rows whose backing finding is
// no longer active, for example because a legacy weak Target Flag row was quarantined.
func StaleOpenEscalationCount() int {
	active := activeFindingIdentities()
	if active.empty() {
		return 0
	}
	n := 0
	withEscalationLock(func() {
		for _, e := range readEscalations() {
			if e.Status == StatusOpen && !activeEscalation(e, active) {
				n++
			}
		}
	})
	return n
}

// ReconcileEscalationsWithFindings walls open rows no longer backed by an active
// confirmed finding. Raw rows are kept for audit, but the runner must not resume
// work from quarantined legacy proof.
func ReconcileEscalationsWithFindings() int {
	active := activeFindingIdentities()
	feedback := FeedbackRecords(0)
	n := 0
	withEscalationLock(func() {
		m := readEscalations()
		resourceStateChanged := false
		for _, row := range feedback {
			resourceStateChanged = applyFeedbackEscalationResourceStateLocked(m, row, true) || resourceStateChanged
			resourceStateChanged = applyFeedbackEscalationPreTargetClearLocked(m, row) || resourceStateChanged
		}
		now := time.Now().Unix()
		for key, e := range m {
			if e.Status != StatusOpen {
				continue
			}
			if !escalationActionable(e) {
				e.Status = StatusWalled
				e.WallReason = malformedEscalationReason
				e.LastAttemptUnix = now
				m[key] = e
				n++
				continue
			}
			if escalationIsSelfImprovementRow(e) {
				e.Status = StatusWalled
				e.WallReason = capabilityOpportunityEscalationReason
				e.LastAttemptUnix = now
				m[key] = e
				n++
				continue
			}
			if active.empty() || activeEscalation(e, active) {
				continue
			}
			e.Status = StatusWalled
			e.WallReason = autoQuarantineReason
			e.LastAttemptUnix = now
			m[key] = e
			n++
		}
		if n > 0 || resourceStateChanged {
			writeEscalations(m)
		}
	})
	return n
}

// DeferStaleBacklogRows walls open escalation rows that have never been attempted and are older than
// the stale threshold. They are queue rot, not real backlog, and keeping them open keeps the
// discovery backlog gate frozen and wastes selection slots. The wall reason is autoBacklogDeferReason
// (not a root-caused hard wall), so escalate-reopen can resurrect them if a blocker clears.
// Submitted/shipped rows and rows already captured/walled are skipped.
func DeferStaleBacklogRows(threshold time.Duration) int {
	n := 0
	withEscalationLock(func() {
		m := readEscalations()
		now := time.Now().Unix()
		repaired := repairServicedZeroAttemptRowsLocked(m, now)
		for key, e := range m {
			if e.Status != StatusOpen || e.Attempts != 0 {
				continue
			}
			if strings.HasPrefix(strings.TrimSpace(e.LeadKey), "submissions/") {
				continue
			}
			age := time.Now().Sub(time.Unix(e.OpenedUnix, 0))
			if age < threshold {
				continue
			}
			e.Status = StatusWalled
			e.WallReason = autoBacklogDeferReason
			e.LastAttemptUnix = now
			stampDeferPark(&e, parkOriginBacklogDefer, now)
			m[key] = e
			n++
		}
		if n > 0 || repaired > 0 {
			writeEscalations(m)
		}
	})
	return n
}

// stalledNoProgress* bound the attempted-but-stalled defer. A lead attempted at least
// stalledNoProgressMinAttempts times with ZERO progress for at least stalledNoProgressStaleDays,
// and NOT waiting on a resource / pre-target / tool-contract prerequisite, is a stuck investigative
// rot that re-leases forever without converting (measured 2026-11-05: 8/10 oldest open artifact
// leads rotted 40-75 days at asp 10-19). Both env-overridable for tuning.
const (
	stalledNoProgressMinAttempts = 10
	stalledNoProgressStaleDays   = 30
	// stalledNoProgressHardAttempts bounds attempts_since_progress even when a lead churns
	// faster than stalledNoProgressStaleDays: asp past this hard cap is an unambiguous stall and
	// defers on the attempt count alone (env APPLEWORM_STALLED_NO_PROGRESS_HARD_ATTEMPTS, 0 disables).
	stalledNoProgressHardAttempts = 20
)

// StalledNoProgressThresholds returns the attempted-but-stalled defer bounds, honoring the
// APPLEWORM_STALLED_NO_PROGRESS_MIN_ATTEMPTS / APPLEWORM_STALLED_NO_PROGRESS_STALE_DAYS overrides.
func StalledNoProgressThresholds() (minAttempts int, stale time.Duration, hardAttempts int) {
	minAttempts = stalledNoProgressMinAttempts
	if v := strings.TrimSpace(os.Getenv("APPLEWORM_STALLED_NO_PROGRESS_MIN_ATTEMPTS")); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			minAttempts = n
		}
	}
	days := stalledNoProgressStaleDays
	if v := strings.TrimSpace(os.Getenv("APPLEWORM_STALLED_NO_PROGRESS_STALE_DAYS")); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			days = n
		}
	}
	hardAttempts = stalledNoProgressHardAttempts
	if v := strings.TrimSpace(os.Getenv("APPLEWORM_STALLED_NO_PROGRESS_HARD_ATTEMPTS")); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 0 {
			hardAttempts = n
		}
	}
	return minAttempts, time.Duration(days) * 24 * time.Hour, hardAttempts
}

// DeferStalledNoProgressRows defers OPEN escalations that have been ATTEMPTED repeatedly with zero
// progress for a long time and are NOT blocked on a resource / pre-target / tool-contract
// prerequisite (the zero-progress resource park + reprobe own those). This is the twin of
// DeferStaleBacklogRows, which only defers ZERO-attempt rows: an attempted-but-stalled,
// non-resource-blocked lead otherwise has NO rot handler and re-leases forever without converting,
// starving leads that can actually reach an artifact. The wall reason is autoBacklogDeferReason, so
// the defer is recoverable (isAdministrativeParkReason) and reopens on blocker-clear / build-bump —
// never a terminal verdict. submissions/ rows (shipped reports) are left walled-or-open as-is.
// hardAttempts > 0 adds an attempts-only arm: a non-resource-blocked lead whose attempts_since_progress
// reaches hardAttempts defers on the attempt count alone, even before the stale window, so a fast
// churner cannot re-lease hundreds of times inside one stale window (measured 2026-12-23: asp hit 362).
func DeferStalledNoProgressRows(minAttempts int, stale time.Duration, hardAttempts int) int {
	if minAttempts <= 0 || stale <= 0 {
		return 0
	}
	n := 0
	withEscalationLock(func() {
		m := readEscalations()
		now := time.Now().Unix()
		for key, e := range m {
			if e.Status != StatusOpen {
				continue
			}
			if e.Attempts == 0 || e.AttemptsSinceProgress < minAttempts {
				continue
			}
			if strings.HasPrefix(strings.TrimSpace(e.LeadKey), "submissions/") {
				continue
			}
			// Resource / pre-target / tool-contract waits are not investigative stalls; deferring
			// them here would hide a lead that only needs a VM/device/session/repair to resume. An
			// untyped park past its window is re-leased like any lead (preTargetParkActive), so it is
			// a stall again and this defer is its rot bound.
			if preTargetParkActive(e, now) || strings.TrimSpace(e.ResourceBlockerSubtype) != "" || e.ToolContractBrokenUnix != 0 {
				continue
			}
			last := e.LastProgressUnix
			if last == 0 {
				last = e.OpenedUnix
			}
			hardStuck := hardAttempts > 0 && e.AttemptsSinceProgress >= hardAttempts
			if !hardStuck && time.Unix(now, 0).Sub(time.Unix(last, 0)) < stale {
				continue
			}
			e.Status = StatusWalled
			e.WallReason = autoBacklogDeferReason
			e.LastAttemptUnix = now
			stampDeferPark(&e, parkOriginStalledDefer, now)
			m[key] = e
			n++
		}
		if n > 0 {
			writeEscalations(m)
		}
	})
	return n
}

// servicedEvents is the per-alias ledger of serviced events (outcomes plus action/observation
// feedback) with their timestamps, so a row's attempts-since-progress can be derived from the
// events that happened after its own baseline instead of the full history.
type servicedEvents struct {
	total   int
	unixes  []int64 // event timestamps; zero/unknown timestamps are kept as 0
	maxUnix int64
}

// after counts events strictly newer than baseline; events with an unknown timestamp never count.
func (s servicedEvents) after(baseline int64) int {
	n := 0
	for _, u := range s.unixes {
		if u > 0 && u > baseline {
			n++
		}
	}
	return n
}

// servicedFor resolves the ledger for an escalation row by lead key, falling back to the map key.
func servicedFor(ledger map[string]servicedEvents, key string, e Escalation) servicedEvents {
	if s := ledger[escalationAliasKey(e.LeadKey)]; s.total > 0 {
		return s
	}
	return ledger[escalationAliasKey(key)]
}

// servicedBaseline is the instant after which a row's events count as attempts since progress.
func servicedBaseline(e Escalation) int64 {
	if e.LastProgressUnix != 0 {
		return e.LastProgressUnix
	}
	return e.OpenedUnix
}

func repairServicedZeroAttemptRowsLocked(m map[string]Escalation, now int64) int {
	_ = now // never stamp "now": a repair is bookkeeping, not an attempt
	ledger := servicedLeadEvents()
	if len(ledger) == 0 {
		return 0
	}
	changed := 0
	for key, e := range m {
		if e.Status != StatusOpen {
			continue
		}
		s := servicedFor(ledger, key, e)
		if s.total == 0 {
			continue
		}
		post := s.after(servicedBaseline(e))
		switch {
		case e.Attempts == 0:
			e.Attempts = s.total
			e.AttemptsSinceProgress = post
			if s.maxUnix > e.LastAttemptUnix {
				e.LastAttemptUnix = s.maxUnix
			}
		case !strings.HasPrefix(strings.TrimSpace(e.LeadKey), "submissions/") &&
			e.Attempts == s.total && e.AttemptsSinceProgress == s.total && post < e.AttemptsSinceProgress:
			// Row inflated by the earlier full-history import: correct it to the post-baseline count.
			e.AttemptsSinceProgress = post
			if s.maxUnix > 0 {
				e.LastAttemptUnix = s.maxUnix
			}
		default:
			continue
		}
		m[key] = e
		changed++
	}
	return changed
}

func servicedLeadAttempts() map[string]int {
	out := map[string]int{}
	for alias, s := range servicedLeadEvents() {
		out[alias] = s.total
	}
	return out
}

func servicedLeadEvents() map[string]servicedEvents {
	out := map[string]servicedEvents{}
	add := func(lead string, unix int64) {
		alias := escalationAliasKey(strings.ToLower(strings.TrimSpace(lead)))
		if alias == "" {
			return
		}
		s := out[alias]
		s.total++
		s.unixes = append(s.unixes, unix)
		if unix > s.maxUnix {
			s.maxUnix = unix
		}
		out[alias] = s
	}
	for _, event := range readAll() {
		add(event.Lead, event.Unix)
	}
	for _, record := range FeedbackRecords(0) {
		if strings.EqualFold(strings.TrimSpace(record.Kind), "action") || strings.EqualFold(strings.TrimSpace(record.Kind), "observation") {
			add(record.Lead, record.Unix)
		}
	}
	return out
}

// RepairWrongfulWalls re-opens escalation rows that ReconcileEscalationsWithFindings
// auto-quarantined as "no active confirmed finding" but that ARE in fact backed by a confirmed
// finding — matched by FAR or evidence, the strong shared identities the lead key alone missed —
// or that the current reconcile policy (activeEscalation) no longer quarantines at all, e.g. the
// pre-artifact StageBoundary rows walled before that rung was exempt.
// It undoes the mislabel where an escalation keyed by the observe -lead (e.g. a CVE-variant
// name the Finding does not store) was walled because its key differs from the finding's
// Surface-Strategy key. Rows carrying a real root-caused hard_wall reason are left untouched,
// and explicitly-submitted rows (lead_key "submissions/...") stay walled so the runner does not
// re-work a shipped report. Returns the number of rows re-opened.
func RepairWrongfulWalls() int {
	reopenedKeys := []string{}
	repaired := 0
	withEscalationLock(func() {
		m := readEscalations()
		n, keys := repairHardwareStateWallsLocked(m, time.Now().Unix())
		if n > 0 {
			writeEscalations(m)
			repaired += n
			reopenedKeys = append(reopenedKeys, keys...)
		}
	})
	for _, key := range reopenedKeys {
		ReleaseLead(key)
	}

	active := activeFindingIdentities()
	if active.empty() {
		return repaired
	}
	n := 0
	withEscalationLock(func() {
		m := readEscalations()
		now := time.Now().Unix()
		for key, e := range m {
			if e.Status == StatusOpen && e.WallReason == "" && e.NextMutation == autoQuarantineReason && activeEscalation(e, active) {
				e.NextMutation = ""
				m[key] = e
				n++
				continue
			}
			if e.Status != StatusWalled || e.WallReason != autoQuarantineReason {
				continue // only auto-quarantined rows; real hard_wall verdicts stay walled
			}
			if strings.HasPrefix(strings.TrimSpace(e.LeadKey), "submissions/") || e.Status == StatusSubmitted {
				continue // already shipped — do not resurrect
			}
			if !activeEscalation(e, active) {
				continue // genuinely orphaned — correctly walled
			}
			e.Status = StatusOpen
			e.WallReason = ""
			if e.NextMutation == autoQuarantineReason {
				e.NextMutation = ""
			}
			e.LastAttemptUnix = now
			m[key] = e
			n++
		}
		if n > 0 {
			writeEscalations(m)
		}
	})
	return repaired + n
}

// BackfillEscalationsFromFindings creates open escalation rows for confirmed
// findings that predate the escalation queue. It never overwrites existing rows.
func BackfillEscalationsFromFindings() int {
	findings := ConfirmedFindings()
	added := 0
	withEscalationLock(func() {
		m := readEscalations()
		for _, f := range findings {
			key := findingLeadKey(f)
			candidate := Escalation{LeadKey: key, Surface: f.Surface, Stage: StageArtifact}
			if !escalationActionable(candidate) {
				continue
			}
			if _, ok := m[key]; ok {
				continue
			}
			stage := StageArtifact
			if f.Kind == "flag" {
				stage = StageFlag
			}
			m[key] = Escalation{
				LeadKey:          key,
				Surface:          f.Surface,
				Strategy:         f.Strategy,
				Stage:            stage,
				Status:           StatusOpen,
				FAR:              f.FAR,
				Evidence:         f.Evidence,
				ComponentClass:   f.ComponentClass,
				Boundary:         f.Boundary,
				Primitive:        f.Primitive,
				BasePackage:      f.BasePackage,
				OpenedUnix:       f.Unix,
				LastProgressUnix: f.Unix,
				LastAttemptUnix:  f.Unix,
			}
			added++
		}
		writeEscalations(m)
	})
	return added
}

func escalationOpen(key string) bool {
	var open bool
	withEscalationLock(func() {
		e, ok := readEscalations()[key]
		open = ok && e.Status == StatusOpen
	})
	return open
}

// BackfillBlockerUnlockDiscoveries opens the escalation rows that blocker-unlock discoveries recorded
// before the routing re-key were folded away from. For every discovered target identity
// (surfaceStrategyLeadKey) with NO ledger row of any status or routing twin, it opens one from the
// newest qualifying outcome: OpenPrimitiveEscalation when a typed Primitive (with evidence) is set,
// else OpenBoundaryEscalation with the typed Boundary. A qualifying outcome is a hold that passes the
// same typed gates routeEscalation applies (not a dead-end note, not pre-target-blocked). It never
// touches an existing row, so walled rows stay walled, and a second run is a no-op. Returns the
// number of rows opened.
func BackfillBlockerUnlockDiscoveries() int {
	type pick struct {
		ev  OutcomeEvent
		idx int
	}
	newest := map[string]pick{}
	for i, ev := range AllOutcomeEvents() {
		if !strings.EqualFold(strings.TrimSpace(ev.Outcome), "hold") {
			continue
		}
		r := attemptFromOutcomeEvent(ev)
		key := blockerUnlockDiscoveryKey(r)
		if key == "" || holdIsDeadEnd(r) {
			continue
		}
		if !holdHasPrimitiveEvidence(r) && !holdHasProvenBoundary(r) {
			continue
		}
		if p, ok := newest[key]; !ok || ev.Unix >= p.ev.Unix {
			newest[key] = pick{ev: ev, idx: i}
		}
	}
	keys := make([]string, 0, len(newest))
	for k := range newest {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	opened := 0
	for _, key := range keys {
		var exists bool
		id := leadRoutingIdentity(key)
		withEscalationLock(func() {
			for k := range readEscalations() {
				if k == key || leadRoutingIdentity(k) == id {
					exists = true
					return
				}
			}
		})
		if exists {
			continue
		}
		r := attemptFromOutcomeEvent(newest[key].ev)
		if strings.TrimSpace(r.Primitive) != "" && holdHasPrimitiveEvidence(r) {
			OpenPrimitiveEscalation(key, r.Surface, r.Evidence, r.Note)
		} else {
			OpenBoundaryEscalation(key, r.Surface, r.Evidence, r.Boundary, r.Note)
		}
		if escalationOpen(key) {
			SetEscalationIdentity(key, r)
			opened++
		}
	}
	return opened
}

// attemptFromOutcomeEvent rebuilds the routing-relevant typed fields of an attempt from its ledger row.
func attemptFromOutcomeEvent(ev OutcomeEvent) AttemptResult {
	r := AttemptResult{
		Surface: ev.Surface, Strategy: ev.Strategy, Outcome: ev.Outcome, Lead: ev.Lead,
		Evidence: ev.Evidence, Note: ev.Note, ComponentClass: ev.ComponentClass, Boundary: ev.Boundary,
		Primitive: ev.Primitive, Build: ev.Build, BasePackage: ev.BasePackage,
		PreTargetBlocked: ev.PreTargetBlocked, PreTargetBlockedSet: ev.PreTargetBlockedSet,
	}
	if ev.ExploitStage != nil {
		r.ExploitStage = *ev.ExploitStage
	}
	return r
}

// OpenEscalation creates an open lead at stage=artifact if none exists for key. Idempotent: a re-fire
// of an already-open lead does not reset its stage or progress.
// evidenceFileSHA returns the sha256 of a regular evidence file, or "" when unreadable.
func evidenceFileSHA(path string) string {
	path = strings.TrimSpace(path)
	if path == "" {
		return ""
	}
	b, err := os.ReadFile(path)
	if err != nil || len(b) == 0 {
		return ""
	}
	return fmt.Sprintf("%x", sha256.Sum256(b))
}

// walledTwinWithArtifact reports whether a different lead_key already holds a walled row
// carrying the identical retained artifact sha (same-bug predicate: same crash bytes).
func walledTwinWithArtifact(m map[string]Escalation, key, sha string) bool {
	for k, e := range m {
		if k != key && e.Status == StatusWalled && e.RetainedArtifactSHA == sha {
			return true
		}
	}
	return false
}

func OpenEscalation(key, surface, far, evidence string) {
	key = strings.TrimSpace(key)
	if !escalationActionable(Escalation{LeadKey: key, Surface: surface, Stage: StageArtifact}) {
		return
	}
	withEscalationLock(func() {
		m := readEscalations()
		if e, ok := m[key]; ok && e.Status == StatusOpen {
			if e.Stage == StagePrimitive {
				// A proven primitive just produced a real Gate-0 artifact: graduate it off the
				// sub-artifact conversion rung so it climbs the impact ladder from artifact upward.
				now := time.Now().Unix()
				e.Stage = StageArtifact
				if far != "" {
					e.FAR = far
				}
				if evidence != "" {
					e.Evidence = evidence
				}
				e.AttemptsSinceProgress = 0
				e.LastProgressUnix = now
				e.LastAttemptUnix = now
				m[key] = e
				writeEscalations(m)
			}
			return
		}
		sha := evidenceFileSHA(evidence)
		if sha != "" && walledTwinWithArtifact(m, key, sha) {
			// Same crash artifact already walled under another lead_key alias: do not
			// mint a parallel open row that the finishing lane would re-lease.
			return
		}
		now := time.Now().Unix()
		m[key] = Escalation{
			LeadKey: key, Surface: surface, Stage: StageArtifact, Status: StatusOpen,
			RetainedArtifactSHA: sha,
			FAR:                 far, Evidence: evidence, OpenedUnix: now, LastProgressUnix: now, LastAttemptUnix: now,
		}
		writeEscalations(m)
	})
}

// OpenPrimitiveEscalation opens a CONVERSION lead for a proven primitive (an Observe "hold" with a
// runtime-positive result) at the sub-artifact StagePrimitive rung, so the loop drives it toward a
// distinct-victim Gate-0 artifact instead of letting the proof evaporate into breadth-prompt text.
// Idempotent: if the lead is already open it only refreshes the conversion hint. The hold note is
// stored as NextMutation so the escalation prompt shows the concrete next-artifact target.
func OpenPrimitiveEscalation(key, surface, evidence, note string) {
	key = strings.TrimSpace(key)
	note = strings.TrimSpace(note)
	if !escalationActionable(Escalation{LeadKey: key, Surface: surface, Stage: StagePrimitive, Evidence: evidence, NextMutation: note}) {
		return
	}
	withEscalationLock(func() {
		m := readEscalations()
		if e, ok := m[key]; ok && e.Status == StatusOpen && e.Stage == StageBoundary {
			// A reached primitive on a proven-boundary row is the rung climb OpenBoundaryEscalation
			// promises (boundary -> primitive): promote it and credit progress. Counting it as a
			// repeat hold left the Quarantine.kext XProtect-tamper lead at boundary with a typed
			// primitive and runtime evidence (live 2026-12-13), invisible to the finishing lane.
			now := time.Now().Unix()
			e.Stage = StagePrimitive
			e.Attempts++
			e.AttemptsSinceProgress = 0
			e.LastProgressUnix = now
			e.LastAttemptUnix = now
			if strings.TrimSpace(evidence) != "" {
				e.Evidence = evidence
			}
			if note != "" {
				e.NextMutation = note
			}
			if strings.TrimSpace(e.Surface) == "" {
				e.Surface = surface
			}
			m[key] = e
			writeEscalations(m)
			return
		}
		if e, ok := m[key]; ok && e.Status == StatusOpen {
			// A repeat hold on an already-open conversion lead is a NO-PROGRESS attempt, not a
			// free refresh. Previously this branch wrote only NextMutation/LastAttemptUnix, so a
			// lead whose failure mode is "HOLD every cycle" -- the most common outcome in the
			// ledger -- could never cross staleAttemptThreshold: EscalationCoolingDown stayed
			// false and effRank's stale sink never applied. Measured cost: 28 open rows with >=8
			// recorded holds still at attempts_since_progress<=8, absorbing 519 hold cycles
			// (worst: holds=55 asp=0). Real stage progress still resets the counter via
			// AdvanceEscalation / OpenEscalation's primitive->artifact graduation, so bumping
			// here cannot mask a converting lead.
			e.Attempts++
			e.AttemptsSinceProgress++
			e.LastAttemptUnix = time.Now().Unix()
			if note != "" && e.Stage == StagePrimitive {
				e.NextMutation = note
			}
			m[key] = e
			writeEscalations(m)
			return
		}
		now := time.Now().Unix()
		m[key] = Escalation{
			LeadKey: key, Surface: surface, Stage: StagePrimitive, Status: StatusOpen,
			Evidence: evidence, NextMutation: note, OpenedUnix: now, LastProgressUnix: now, LastAttemptUnix: now,
		}
		writeEscalations(m)
	})
}

// ListEscalations returns records with the given status (empty status = all), newest-opened first.
// OpenBoundaryEscalation records a PROVEN boundary (the privileged victim ingested attacker input
// across the boundary and responded) that has NO primitive yet, as a persistent StageBoundary row.
// It mirrors OpenPrimitiveEscalation one rung lower: the finishing lane drives such a lead by
// enumerating the victim's un-hunted input-handling leafs and reaching a primitive on one, instead
// of the breadth scorer abandoning the proven boundary (the srvsvc uid-501->root lead rotted for
// weeks as a prose memory note because no structured row ever held it). A later reached-primitive
// promotes the same lead to StagePrimitive via OpenPrimitiveEscalation.
func OpenBoundaryEscalation(key, surface, evidence, boundary, note string) {
	key = strings.TrimSpace(key)
	note = strings.TrimSpace(note)
	boundary = strings.TrimSpace(boundary)
	if boundary == "" {
		return
	}
	if !escalationActionable(Escalation{LeadKey: key, Surface: surface, Stage: StageBoundary, Boundary: boundary, Evidence: evidence, NextMutation: note}) {
		return
	}
	withEscalationLock(func() {
		m := readEscalations()
		if e, ok := m[key]; ok && e.Status == StatusOpen {
			// Never downgrade a lead that already climbed to a primitive-or-higher rung.
			if e.Stage != StageBoundary {
				return
			}
			e.Attempts++
			e.AttemptsSinceProgress++
			e.LastAttemptUnix = time.Now().Unix()
			if e.Boundary == "" {
				e.Boundary = boundary
			}
			if note != "" {
				e.NextMutation = note
			}
			m[key] = e
			writeEscalations(m)
			return
		}
		now := time.Now().Unix()
		m[key] = Escalation{
			LeadKey: key, Surface: surface, Stage: StageBoundary, Status: StatusOpen, Boundary: boundary,
			Evidence: evidence, NextMutation: note, OpenedUnix: now, LastProgressUnix: now, LastAttemptUnix: now,
		}
		writeEscalations(m)
	})
}

func ListEscalations(status string) []Escalation {
	status = strings.ToLower(strings.TrimSpace(status))
	var out []Escalation
	withEscalationLock(func() {
		for _, e := range readEscalations() {
			if status == "" || string(e.Status) == status {
				if status == string(StatusOpen) && !escalationLifecycleEligible(e) {
					continue
				}
				e = refreshEscalationFromLeadDossier(e)
				e.EvidenceMissing = escalationEvidencePathMissing(e.Evidence)
				out = append(out, e)
			}
		}
	})
	sort.Slice(out, func(i, j int) bool { return out[i].OpenedUnix > out[j].OpenedUnix })
	return out
}

// escalationEvidencePathMissing reports whether evidence is a single path token
// (contains a separator, no whitespace) that is absent on disk. Prose evidence
// is never judged missing.
func escalationEvidencePathMissing(evidence string) bool {
	v := strings.TrimSpace(evidence)
	if v == "" || strings.ContainsAny(v, " \t\n") || !strings.Contains(v, "/") {
		return false
	}
	_, err := os.Stat(v)
	return err != nil && os.IsNotExist(err)
}

// nextStage returns the next rung up the ladder; StageRCE is terminal-by-stage.
func nextStage(s Stage) Stage {
	switch s {
	case StageBoundary:
		return StagePrimitive // one rung: a proven boundary that yields a captured artifact has reached a primitive
	case StagePrimitive:
		return StageArtifact
	case StageArtifact:
		return StageControl
	case StageControl:
		return StageFlag
	case StageFlag:
		return StagePC
	case StagePC:
		return StageRCE
	default:
		return StageRCE
	}
}

// stageRank orders stages by closeness to the ceiling (higher = more impact / work first).
func stageRank(s Stage) int {
	switch s {
	case StageRCE:
		return 5
	case StagePC:
		return 4
	case StageFlag:
		return 3
	case StageControl:
		return 2
	case StageArtifact:
		return 1
	default: // StagePrimitive — the lowest rung (proven, not yet a distinct-victim artifact)
		return 0
	}
}

// escalationStageBelowArtifact reports whether s sits below the artifact rung (StageBoundary,
// StagePrimitive, or any rung stageRank does not place at/above StageArtifact). A row on such a rung
// exists precisely because no confirmed finding backs it yet -- reaching one is its job -- so the
// finding-backed reconcile must never quarantine it. Derived from stageRank, so a new pre-artifact rung
// is exempt by default instead of silently quarantined (StageBoundary was, 2026-11-05..12-13: 197/200
// boundary rows walled, 128 within an hour of opening).
func escalationStageBelowArtifact(s Stage) bool {
	return stageRank(s) < stageRank(StageArtifact)
}

// stageCaptureCeiling is the highest rung a Target Flag capture proves on its own. PC / RCE need a
// typed rung signal the observe schema does not carry yet, so no capture stages above it.
const stageCaptureCeiling = StageFlag

// stageArtifactConversionCeiling is the highest rung a crash/leak conversion that is NOT a Target
// Flag capture proves: register control or a controlled read/write primitive.
const stageArtifactConversionCeiling = StageControl

// ClampUnprovenCeilingStages lowers OPEN rows staged above stageCaptureCeiling back to it. No code
// path stages pc/rce from typed evidence, so an open pc/rce row was staged by the removed note-prose
// reader (which matched "rce" inside "source"/"resource"/"force") or by one-rung-per-conversion
// climbing; clamping keeps the finishing lane from pursuing -- and a report from claiming -- a rung
// nobody proved. Terminal rows are history and stay untouched. Idempotent.
func ClampUnprovenCeilingStages() int {
	n := 0
	withEscalationLock(func() {
		m := readEscalations()
		for key, e := range m {
			if e.Status != StatusOpen || stageRank(e.Stage) <= stageRank(stageCaptureCeiling) {
				continue
			}
			e.Stage = stageCaptureCeiling
			m[key] = e
			n++
		}
		if n > 0 {
			writeEscalations(m)
		}
	})
	return n
}

// AdvanceEscalation moves an open lead one rung up the ladder and resets the no-progress counter.
// Called when an attempt converts the primitive to higher impact (-converted).
func AdvanceEscalation(key, evidence string) {
	advanceEscalation(key, evidence, false)
}

// AdvanceEscalationWithArtifact is AdvanceEscalation for a conversion backed by a Gate-0 artifact
// (routeEscalation's converted+HasArtifact branch). An artifact is by definition the artifact rung,
// so the stage is floored at StageArtifact: a boundary row lands there (as OpenEscalation does for a
// -novel artifact) instead of stopping one rung short at primitive.
func AdvanceEscalationWithArtifact(key, evidence string) {
	advanceEscalation(key, evidence, true)
}

func advanceEscalation(key, evidence string, artifactBacked bool) {
	key = strings.TrimSpace(key)
	withEscalationLock(func() {
		m := readEscalations()
		e, ok := m[key]
		if !ok || e.Status != StatusOpen {
			return
		}
		next := nextStage(e.Stage)
		if artifactBacked && stageRank(next) < stageRank(StageArtifact) {
			next = StageArtifact
		}
		// A crash/leak conversion that is not a Target Flag capture proves at most control. Climbing
		// one rung per conversion staged an OOB-read extension theft at pc (live 2026-12-13). The
		// conversion is still progress -- the counters below reset -- it just does not relabel the rung.
		if artifactBacked && stageRank(next) > stageRank(stageArtifactConversionCeiling) {
			next = e.Stage
		}
		e.Stage = next
		if evidence != "" {
			e.Evidence = evidence
		}
		now := time.Now().Unix()
		e.Attempts++
		e.AttemptsSinceProgress = 0
		e.LastProgressUnix = now
		e.LastAttemptUnix = now
		m[key] = e
		writeEscalations(m)
	})
}

// CaptureEscalation records that a lead reached a captured rung (Target Flag / PC / RCE). The finding
// itself is banked separately by Observe.recordFinding. To ALWAYS maximize impact, a capture BELOW the
// ceiling does NOT close the lead: it advances the achieved stage, resets progress, and keeps the lead
// OPEN so the next cycle pushes the next tier (flag -> pc -> rce). Only reaching RCE closes it
// captured; a REAL hard wall on a higher rung closes it walled, and the banked lower-rung win survives.
func CaptureEscalation(key, evidence, note string) {
	key = strings.TrimSpace(key)
	withEscalationLock(func() {
		m := readEscalations()
		e, ok := m[key]
		if !ok {
			e = Escalation{LeadKey: key, OpenedUnix: time.Now().Unix()}
		}
		// A Target Flag capture proves the flag rung. Staging from the capture NOTE (substring
		// "rce" also matches "source"/"resource"/"force") could close a lead captured at RCE.
		if stageRank(stageCaptureCeiling) > stageRank(e.Stage) {
			e.Stage = stageCaptureCeiling
		}
		if evidence != "" {
			e.Evidence = evidence
		}
		now := time.Now().Unix()
		e.AttemptsSinceProgress = 0
		e.LastProgressUnix = now
		e.LastAttemptUnix = now
		if e.Stage == StageRCE {
			e.Status = StatusCaptured // ceiling: nothing higher to climb
		} else {
			e.Status = StatusOpen // keep maximizing impact: pursue the next tier
		}
		m[key] = e
		if e.Status == StatusCaptured {
			// Terminal: fan out so the ceiling verdict is not re-admitted under an alias twin.
			for _, k := range escalationAliasTwinKeys(m, key) {
				t := m[k]
				if k == key || t.Status != StatusOpen {
					continue
				}
				t.Status = StatusCaptured
				t.Stage = e.Stage
				t.LastAttemptUnix = now
				m[k] = t
			}
		}
		writeEscalations(m)
	})
}

// bumpAttempt records a resumed attempt that made no progress; grows AttemptsSinceProgress so a stuck
// lead sinks in NextEscalation priority (the no-cap deprioritizer) without leaving the queue.
func bumpAttempt(key string) {
	key = strings.TrimSpace(key)
	withEscalationLock(func() {
		m := readEscalations()
		e, ok := m[key]
		if !ok || e.Status != StatusOpen {
			return
		}
		e.Attempts++
		e.AttemptsSinceProgress++
		e.LastAttemptUnix = time.Now().Unix()
		m[key] = e
		writeEscalations(m)
	})
}

// softExcuseRe matches notes that are NOT a hard wall but an early-quit excuse. A wall containing any
// of these is downgraded to a temporary blocker no matter what other fields it carries.
var softExcuseRe = regexp.MustCompile(`(?i)ran once|out of (?:time|budget)|no time|budget exhaust|` +
	`probably patched|maybe patched|uncertain|not sure|no crash yet|best.?effort|gave up|too hard|will try later`)

// hardWallFieldRe requires the five fields the apple-target-flags skill mandates for a REAL wall.
var hardWallFieldRe = []*regexp.Regexp{
	regexp.MustCompile(`(?i)hard_wall:\s*\S`),     // 1. exact primitive (text after hard_wall:)
	regexp.MustCompile(`(?i)flag\s*=\s*\S`),       // 2. target flag attempted
	regexp.MustCompile(`(?i)failed\s*=\s*\S`),     // 3. failed conversion step
	regexp.MustCompile(`(?i)alternate\s*=\s*\S`),  // 4. at least one alternate shaping
	regexp.MustCompile(`(?i)root_cause\s*=\s*\S`), // 5. root cause
}

var hardWallPrefixRe = regexp.MustCompile(`(?i)hard_wall:\s*`)
var typedHardWallPrimitiveRe = regexp.MustCompile(`(?i)hard_wall:\s*primitive\s*=`)

// canonicalHardWallNote preserves the accepted legacy CLI shape
// "hard_wall:<primitive>" while making the implicit first field explicit for
// manifests, metrics, and every downstream contract consumer.
func canonicalHardWallNote(note string) string {
	if !hardWallPrefixRe.MatchString(note) || typedHardWallPrimitiveRe.MatchString(note) {
		return note
	}
	return hardWallPrefixRe.ReplaceAllStringFunc(note, func(prefix string) string {
		return prefix + "primitive="
	})
}

// isRealHardWall reports whether a close note is a root-caused wall that would survive red-team: all
// five fields present, and no soft-excuse phrasing. Enforced in code so the loop cannot retire a lead
// on "ran once / probably patched" — it keeps trying until a real wall or a captured flag.
func isRealHardWall(note string) bool {
	if !strings.Contains(strings.ToLower(note), "hard_wall") {
		return false
	}
	if softExcuseRe.MatchString(note) {
		return false
	}
	for _, re := range hardWallFieldRe {
		if !re.MatchString(note) {
			return false
		}
	}
	return true
}

var hardwareStateWallRe = regexp.MustCompile(`(?is)\b(?:requires?|needs?)\b[\s\S]{0,160}\b(?:live|owned|physical|paired|connected|attached|active|usable|authenticated)\b[\s\S]{0,160}\b(?:iphone|ipad|ios\s+device|companion|companionlink|universal\s+control|mirroring|sidecar|session|accessor(?:y|ies)|peripheral|device|peer|transmitter|controller|usb|cynthion|facedancer|removable|external\s+volume|smb|netauth)\b|\b(?:absent\s+on\s+m2|m2\s+lacks|host\s+lacks|no\s+paired\s+live\s+session|no\s+paired\s+(?:device|companion)|no\s+usable\s+controller|no\s+owned\s+(?:peer|device|accessory)|no\s+(?:iphone|ios\s+device|usb|cynthion|facedancer)\s+(?:found|attached|enumerable|connected))\b|\bsoftware\s+substitutes?\b[\s\S]{0,120}\b(?:cannot|can\s+not|do\s+not|fails?\s+to)\b[\s\S]{0,120}\b(?:mint|provide|reproduce|cross)\b[\s\S]{0,120}\b(?:endpoint|hardware|physical|authenticated|paired|device|session|state)\b|\bphysically[- ]connected\s+paired\b|\bheadless\b[\s\S]{0,120}\bstructurally\s+lacks\b`)

var semanticHardWallRe = regexp.MustCompile(`(?is)\b(?:immutable|in-?band\s+mig\s+copyin|source\s+buffer\s+is\s+not\s+user-writable|not\s+user-writable|cannot\s+mutate|bounds?-check(?:ed|s)?|clamp(?:ed)?|independently\s+safe|primitive\s+structurally\s+absent|no\s+attacker-mutable\s+primitive|different\s+bug|separate\s+lead|patched-public|duplicate|cryptographic(?:ally)?\s+sound|same-uid\s+only|zero\s+bytes|zero\s+content|no\s+exfil\s+channel|constant\s+(?:result|resultcode|reply)|resultcode\s+invariant|no\s+caller-controlled|audit-token|entitlement\s+allowlist)\b`)

// isHardwareStateOnlyWall catches notes that satisfy the syntactic hard_wall contract
// but whose root cause is the current host lacking required physical/device/session
// state. Those rows stay open and cooled so they auto-resume when hardware appears.
func isHardwareStateOnlyWall(note string) bool {
	text := strings.ToLower(strings.TrimSpace(note))
	if !strings.Contains(text, "hard_wall") {
		return false
	}
	if !hardwareStateWallRe.MatchString(text) {
		return false
	}
	if semanticHardWallRe.MatchString(text) {
		return false
	}
	return true
}

func hardwareStateBlockedMutation(note string) string {
	note = strings.TrimSpace(note)
	if note == "" {
		return "hardware/state blocker: keep open and parked; re-run synthesis audit and cheap preflight when required device/session state appears"
	}
	return "hardware/state blocker: keep open and parked; re-run synthesis audit and cheap preflight when required device/session state appears. Prior false wall: " + note
}

func repairHardwareStateWallsLocked(m map[string]Escalation, now int64) (int, []string) {
	n := 0
	reopened := []string{}
	for key, e := range m {
		if e.Status != StatusWalled || !isHardwareStateOnlyWall(e.WallReason) {
			continue
		}
		if strings.HasPrefix(strings.TrimSpace(e.LeadKey), "submissions/") {
			continue
		}
		e.Status = StatusOpen
		e.NextMutation = hardwareStateBlockedMutation(e.WallReason)
		e.WallReason = ""
		e.LastAttemptUnix = now
		if e.AttemptsSinceProgress <= staleAttemptThreshold {
			e.AttemptsSinceProgress = staleAttemptThreshold + 1
		}
		m[key] = e
		n++
		reopened = append(reopened, e.LeadKey)
	}
	return n, reopened
}

// WallEscalation closes a lead as walled ONLY for a real, root-caused hard wall. A weak wall keeps the
// lead open, bumps the no-progress counter, and stores the note as the next-mutation hint. Returns true
// iff the lead was actually walled.
func WallEscalation(key, note string) bool {
	return WallEscalationWithResult(key, note) == EscalationWallApplied
}

// EscalationWallResult distinguishes a rejected wall from an absent row.
type EscalationWallResult string

const (
	EscalationWallApplied  EscalationWallResult = "walled"
	EscalationWallRejected EscalationWallResult = "weak-wall"
	EscalationWallNotFound EscalationWallResult = "no-escalation-row"
)

// WallEscalationWithResult checks existence and applies the wall under the same
// lock, so callers can report missing rows without a separate racy lookup.
func WallEscalationWithResult(key, note string) EscalationWallResult {
	key = strings.TrimSpace(key)
	result := EscalationWallNotFound
	if !isRealHardWall(note) || isHardwareStateOnlyWall(note) {
		withEscalationLock(func() {
			m := readEscalations()
			e, ok := m[key]
			if !ok {
				return
			}
			result = EscalationWallRejected
			if e.Status == StatusOpen {
				e.Attempts++
				e.AttemptsSinceProgress++
				e.LastAttemptUnix = time.Now().Unix()
				if isHardwareStateOnlyWall(note) {
					e.NextMutation = hardwareStateBlockedMutation(note)
				} else {
					e.NextMutation = note
				}
				m[key] = e
				writeEscalations(m)
			}
		})
		return result
	}
	note = canonicalHardWallNote(note)
	withEscalationLock(func() {
		m := readEscalations()
		e, ok := m[key]
		if !ok {
			return
		}
		now := time.Now().Unix()
		// Fan out to alias twins: walling only the exact key leaves "yield:X" open, and the
		// alias grouping in NextEscalation then serves the open twin as the sole candidate.
		for _, k := range escalationAliasTwinKeys(m, key) {
			t := m[k]
			if t.Status != StatusOpen && k != key {
				continue // already terminal under its own verdict; do not overwrite it
			}
			t.Status = StatusWalled
			t.WallReason = note
			t.LastAttemptUnix = now
			m[k] = t
		}
		e = m[key]
		e.Status = StatusWalled
		e.WallReason = note
		e.LastAttemptUnix = now
		m[key] = e
		writeEscalations(m)
		result = EscalationWallApplied
	})
	if result == EscalationWallApplied {
		_ = CloseLeadWorkspace(key, note)
	}
	return result
}

// InvalidRecordWallPrefix types a revoke of an escalation whose lead record is invalid input (not a
// target verdict). It is never a hard wall and never counts as target coverage.
const InvalidRecordWallPrefix = "invalid-record: "

// garbledRecordField reports a surface/location/boundary carrying control characters (newlines, NULs),
// the typed signature of a model-garbled lead record.
func garbledRecordField(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f || r == '\u300d' {
			return true
		}
	}
	return false
}

// fabricatedEvidenceRef reports a row whose own Evidence reference is non-empty and names a file that
// does not exist on disk (a fabricated artifact reference). Structured stat check, no text matching.
func fabricatedEvidenceRef(evidence string) bool {
	v := strings.TrimSpace(evidence)
	if v == "" {
		return false
	}
	_, err := os.Stat(v)
	return err != nil && os.IsNotExist(err)
}

// RevokeInvalidRecordEscalation walls an open escalation as invalid input. It requires (1) the row to
// carry a garbled Surface/Boundary/Primitive field and (2) an existing evidence file, so it cannot be
// used to fold a real lead. Returns the typed refusal reason when not applied.
func RevokeInvalidRecordEscalation(key, evidencePath string) (bool, string) {
	key = strings.TrimSpace(key)
	evidencePath = strings.TrimSpace(evidencePath)
	if evidencePath == "" {
		return false, "evidence-required"
	}
	if st, err := os.Stat(evidencePath); err != nil || st.IsDir() {
		return false, "evidence-missing"
	}
	applied, reason := false, "no-escalation-row"
	withEscalationLock(func() {
		m := readEscalations()
		e, ok := m[key]
		if !ok {
			return
		}
		if e.Status != StatusOpen {
			reason = "not-open"
			return
		}
		if !garbledRecordField(e.Surface) && !garbledRecordField(e.Boundary) && !garbledRecordField(e.Primitive) && !fabricatedEvidenceRef(e.Evidence) {
			reason = "record-not-garbled"
			return
		}
		e.Status = StatusWalled
		e.WallReason = InvalidRecordWallPrefix + evidencePath
		e.LastAttemptUnix = time.Now().Unix()
		m[key] = e
		writeEscalations(m)
		applied = true
	})
	if applied {
		_ = CloseLeadWorkspace(key, InvalidRecordWallPrefix+evidencePath)
		return true, ""
	}
	return false, reason
}

// SubmittedEscalation marks a lead as terminal-inactive because its package was
// submitted to Apple. This is NOT a hard wall; it simply stops the runner from
// re-working a shipped report. Returns true iff the lead existed and was open.
func SubmittedEscalation(key, ticket, note string) bool {
	key = strings.TrimSpace(key)
	if key == "" {
		return false
	}
	submitted := false
	withEscalationLock(func() {
		m := readEscalations()
		e, ok := m[key]
		if !ok || e.Status != StatusOpen {
			return
		}
		reason := "submitted: " + strings.TrimSpace(ticket) + "; " + strings.TrimSpace(note)
		now := time.Now().Unix()
		// Fan out: a shipped report must stop re-work under every alias identity, else the
		// "yield:X" twin keeps re-serving an already-submitted package.
		for _, k := range escalationAliasTwinKeys(m, key) {
			t := m[k]
			if t.Status != StatusOpen {
				continue
			}
			t.Status = StatusSubmitted
			t.WallReason = reason
			t.LastAttemptUnix = now
			m[k] = t
		}
		writeEscalations(m)
		submitted = true
	})
	if submitted {
		_ = CloseLeadWorkspace(key, "submitted")
	}
	return submitted
}

// ReopenEscalation reverts an operator-confirmed false wall without erasing the
// attempt history. It is intentionally narrow: missing/open rows are left alone.
func ReopenEscalation(key, reason string) bool {
	key = strings.TrimSpace(key)
	if key == "" {
		return false
	}
	reopened := false
	withEscalationLock(func() {
		m := readEscalations()
		e, ok := m[key]
		if !ok || e.Status != StatusWalled {
			return
		}
		e.Status = StatusOpen
		e.WallReason = ""
		e.NextMutation = strings.TrimSpace(reason)
		e.LastAttemptUnix = time.Now().Unix()
		m[key] = e
		writeEscalations(m)
		reopened = true
	})
	if reopened {
		_ = ReopenLeadWorkspace(key, reason)
		ReleaseLead(key)
	}
	return reopened
}

// SetEscalationImpactTierChange is the explicit operator/control-plane override
// that permits an already-sent package to re-enter depth-first scheduling.
// Gate 4 otherwise keeps sent packages quiet to prevent duplicate submission work.
func SetEscalationImpactTierChange(key string, active bool) bool {
	key = strings.TrimSpace(key)
	if key == "" {
		return false
	}
	updated := false
	withEscalationLock(func() {
		m := readEscalations()
		e, ok := m[key]
		if !ok {
			return
		}
		e.ImpactTierChange = active
		m[key] = e
		writeEscalations(m)
		updated = true
	})
	if updated {
		ReleaseLead(key)
	}
	return updated
}

// CloseEscalationAddendum records, as typed state, that the sent-ticket addendum lane reviewed the escalation's
// latest progress and no new addendum is owed. The producer skips the escalation until it progresses again.
func CloseEscalationAddendum(leadKey string, nowUnix int64) (Escalation, error) {
	leadKey = strings.TrimSpace(leadKey)
	var out Escalation
	if leadKey == "" {
		return out, fmt.Errorf("lead key is empty")
	}
	found := false
	withEscalationLock(func() {
		m := readEscalations()
		e, ok := m[leadKey]
		if !ok {
			return
		}
		e.AddendumClosedUnix = nowUnix
		m[leadKey] = e
		writeEscalations(m)
		out, found = e, true
	})
	if !found {
		return out, fmt.Errorf("no escalation %q", leadKey)
	}
	return out, nil
}

func escalationAliasKey(key string) string {
	key = strings.TrimSpace(key)
	if key == "" {
		return ""
	}
	// Normalise the yield: prefix FIRST and idempotently. A single TrimPrefix left
	// "yield:yield:X" as "yield:X", which the submission-name fallback below then hands back
	// verbatim -- a THIRD identity for the same lead that escaped alias grouping entirely
	// (live row: yield:yield:coverage-recovery-typeconfusion-runtime-jsc-literalparser-25g72,
	// 13 recorded holds). Stripping before the package-name lookup makes the alias stable for
	// every prefix depth.
	key = trimYieldPrefix(key)
	name := submissionPackageNameFromEscalationKey(key)
	if name != "" {
		return "submission:" + name
	}
	return key
}

// isAdministrativeParkReason reports whether a wall reason is one of the two loop-authored
// housekeeping sentinels rather than a verdict about the lead itself. Both explicitly invite reopen.
// Exact equality against the package constants, never a substring match over free-text prose.
func isAdministrativeParkReason(reason string) bool {
	switch strings.TrimSpace(reason) {
	case autoBacklogDeferReason, autoQuarantineReason:
		return true
	}
	return false
}

// administrativeParkContradicted reports whether an administrative park is provably FALSE for this
// row, i.e. whether normalizing it back to open is a REPAIR rather than an undo of a peer repairer.
//
// autoQuarantineReason is not scheduler backoff: it is a lifecycle verdict authored by
// ReconcileEscalationsWithFindings against the confirmed-finding ledger, and doctor's "stale
// escalation quarantine" gate enforces it. Re-opening such a row with no delta made the two
// repairers oscillate. Observed live on the M2 (26A5421a, 2026-08-29): the overseer's per-cycle
// escalate-reconcile walled 20 orphaned rows, the next `escalate-reconcile aliases` re-opened all
// 20, doctor flapped PASS/WARN on identical ledger state, self_audit --strict flapped RED, and the
// orphans kept re-entering the selection queue. Only re-open the quarantine when it is demonstrably
// wrong -- StagePrimitive conversion lead, empty finding index, or a confirmed finding backing the
// row by lead key / FAR / evidence -- which is the same predicate wall_audit.go already applies.
//
// autoBacklogDeferReason keeps normalizing unconditionally: it IS scheduler backoff, no peer
// repairer asserts the opposite, and GATE 0c forbids folding a zero-attempt row into a verdict.
func administrativeParkContradicted(e Escalation, active findingIdentities) bool {
	switch strings.TrimSpace(e.WallReason) {
	case autoBacklogDeferReason:
		if strings.TrimSpace(e.ParkOrigin) == "" {
			return true // legacy un-stamped park: normalize as before
		}
		return deferParkDeltaPresent(e, currentHostBuildCached())
	case autoQuarantineReason:
		if e.Stage == StagePrimitive && strings.HasPrefix(strings.TrimSpace(e.LeadKey), "yield:") {
			// A yield-prefixed primitive row is an alias projection of the same underlying lead, not
			// an independent conversion lane. If its non-primitive twin was quarantined for lacking a
			// backing confirmed finding, reopening the projection here makes alias reconcile
			// oscillate. Standalone primitive leads still flow through activeEscalation below.
			return active.empty() || active.backs(e)
		}
		return activeEscalation(e, active)
	}
	return false
}

// Typed origins of an autoBacklogDeferReason wall (Escalation.ParkOrigin).
const (
	parkOriginBacklogDefer = "backlog-defer"
	parkOriginStalledDefer = "stalled-defer"
)

var (
	hostBuildMu        sync.Mutex
	hostBuildAt        time.Time
	hostBuildValue     string
	currentHostBuildFn = CurrentHostBuild
)

// currentHostBuildCached memoizes the live host build for a minute so the per-row predicate does not
// fork sw_vers for every escalation.
func currentHostBuildCached() string {
	hostBuildMu.Lock()
	defer hostBuildMu.Unlock()
	if time.Since(hostBuildAt) > time.Minute {
		hostBuildValue, hostBuildAt = strings.TrimSpace(currentHostBuildFn()), time.Now()
	}
	return hostBuildValue
}

func stampDeferPark(e *Escalation, origin string, now int64) {
	e.ParkOrigin, e.ParkHostBuild, e.ParkUnix = origin, currentHostBuildCached(), now
}

// deferParkDeltaPresent is the typed release condition of a stamped defer park: the host build moved
// since the park, the lead recorded progress after it, or an own-lead resource_delta set
// ParkReleased (applyFeedbackEscalationResourceStateLocked). Pure typed fields; no prose.
func deferParkDeltaPresent(e Escalation, hostBuild string) bool {
	if e.ParkReleased {
		return true
	}
	if pb := strings.TrimSpace(e.ParkHostBuild); pb != "" && hostBuild != "" && pb != hostBuild {
		return true
	}
	return e.ParkUnix > 0 && e.LastProgressUnix > e.ParkUnix
}

// trimYieldPrefix removes every leading "yield:" so alias normalisation is idempotent.
func trimYieldPrefix(key string) string {
	key = strings.TrimSpace(key)
	for strings.HasPrefix(key, "yield:") {
		key = strings.TrimPrefix(key, "yield:")
	}
	return key
}

// escalationAliasTwinKeys returns every map key that normalises to the same alias as key, including
// key itself when present. Lifecycle writers fan out over this so a terminal verdict recorded against
// one identity ("X") cannot be re-admitted under its twin ("yield:X"): NextEscalation filters
// Status!=open BEFORE alias grouping, so a walled twin is dropped from the group and the open twin
// becomes the sole alias candidate -- the wall actively selects the survivor.
func escalationAliasTwinKeys(m map[string]Escalation, key string) []string {
	alias := escalationAliasKey(key)
	if alias == "" {
		return nil
	}
	out := make([]string, 0, 2)
	for k := range m {
		if escalationAliasKey(k) == alias {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

// ReconcileEscalationAliases applies an existing terminal verdict (walled/submitted/captured) to the
// OPEN twins in the same alias group. It repairs rows split by the pre-fan-out lifecycle writers.
// Idempotent: a second run finds no mixed groups and reports 0. Returns the count and the exact keys
// closed, so the caller can log each one.
func ReconcileEscalationAliases() (int, []string) {
	n := 0
	migrated := 0
	reopenedAdministrative := 0
	countersRepaired := 0
	var closed []string
	activeFindings := activeFindingIdentities()
	withEscalationLock(func() {
		m := readEscalations()
		now := time.Now().Unix()
		holdTimes := map[string][]int64{}
		for _, event := range readAll() {
			if strings.EqualFold(strings.TrimSpace(event.Outcome), "hold") {
				key := strings.ToLower(strings.TrimSpace(event.Lead))
				if key != "" {
					holdTimes[key] = append(holdTimes[key], event.Unix)
				}
			}
		}
		for key, e := range m {
			if e.Status == StatusWalled && administrativeParkContradicted(e, activeFindings) {
				// A CONTRADICTED administrative park is scheduler backoff or a demonstrably false
				// quarantine, not a lifecycle verdict. Leaving it encoded as walled creates a
				// permanent walled/open alias contradiction. Normalize it to open and retain the
				// reason as the next-mutation hint; stale-attempt cooldown still prevents an
				// immediate hot loop. A genuinely orphaned autoQuarantineReason row stays walled so
				// this normalizer cannot oscillate against ReconcileEscalationsWithFindings.
				e.Status = StatusOpen
				e.NextMutation = e.WallReason
				e.WallReason = ""
				if strings.TrimSpace(e.ParkOrigin) != "" {
					// Typed delta reopen of a defer park: the counters and last-attempt clock are the
					// row's own history, not scheduler state to reset (that reset is what made the
					// deferrer re-wall it on the next pass).
					e.ParkOrigin, e.ParkHostBuild, e.ParkUnix, e.ParkReleased = "", "", 0, false
				} else {
					e.LastAttemptUnix = now
					if e.AttemptsSinceProgress <= staleAttemptThreshold {
						e.AttemptsSinceProgress = staleAttemptThreshold + 1
					}
				}
				m[key] = e
				reopenedAdministrative++
			}
			if e.Status == StatusOpen && FalsePositiveKilledEscalation(e) {
				e.Status = StatusWalled
				e.WallReason = killedFalsePositiveTerminalReason
				e.LastAttemptUnix = now
				m[key] = e
				n++
				closed = append(closed, key)
			}
			if e.PreTargetBlockedSet || !legacyPreTargetPrerequisiteBlocked(e) {
				// Continue below: hold counters are an independent legacy migration.
			} else {
				e.PreTargetBlocked = true
				e.PreTargetBlockedSet = true
				m[key] = e
				migrated++
			}
			holdsSinceProgress := 0
			for _, unix := range holdTimes[strings.ToLower(strings.TrimSpace(e.LeadKey))] {
				if unix > e.LastProgressUnix {
					holdsSinceProgress++
				}
			}
			if holdsSinceProgress > e.AttemptsSinceProgress {
				e.AttemptsSinceProgress = holdsSinceProgress
				m[key] = e
				countersRepaired++
			}
		}
		// Group keys by alias, and pick the terminal verdict to propagate per group.
		groups := map[string][]string{}
		for k := range m {
			alias := escalationAliasKey(k)
			if alias == "" {
				continue
			}
			groups[alias] = append(groups[alias], k)
		}
		for _, keys := range groups {
			if len(keys) < 2 {
				continue
			}
			sort.Strings(keys)
			var donor Escalation
			found := false
			quarantinePrimitiveOnly := false
			for _, k := range keys {
				e := m[k]
				if isAdministrativeParkReason(e.WallReason) {
					// GATE 0c: an administrative park is NOT a verdict about the lead. Both
					// sentinels say "reopen if the blocker clears", so propagating one across
					// the alias group would silently retire leads that the surviving twin was
					// legitimately keeping alive (measured: it swept the rank-5 high-reward
					// research-intel-pac-bypass-controlled-call-escalation row). Only a
					// root-caused hard wall, a submission, or a capture may fan out.
					continue
				}
				switch e.Status {
				case StatusWalled, StatusSubmitted, StatusCaptured:
					// Prefer the most recently decided terminal row as the donor verdict.
					if !found || e.LastAttemptUnix > donor.LastAttemptUnix {
						donor, found = e, true
					}
				}
			}
			if !found {
				hasOpenPrimitive := false
				for _, k := range keys {
					e := m[k]
					if e.Status == StatusOpen && e.Stage == StagePrimitive {
						hasOpenPrimitive = true
						break
					}
				}
				if hasOpenPrimitive {
					for _, k := range keys {
						e := m[k]
						if e.Status != StatusWalled || e.WallReason != autoQuarantineReason {
							continue
						}
						if !found || e.LastAttemptUnix > donor.LastAttemptUnix {
							donor, found = e, true
							quarantinePrimitiveOnly = true
						}
					}
				}
			}
			if !found {
				continue
			}
			for _, k := range keys {
				t := m[k]
				if t.Status != StatusOpen {
					continue
				}
				if quarantinePrimitiveOnly && t.Stage != StagePrimitive {
					continue
				}
				t.Status = donor.Status
				t.WallReason = donor.WallReason
				t.LastAttemptUnix = now
				m[k] = t
				n++
				closed = append(closed, k)
			}
		}
		if n > 0 || migrated > 0 || reopenedAdministrative > 0 || countersRepaired > 0 {
			writeEscalations(m)
		}
	})
	sort.Strings(closed)
	return n, closed
}

func submissionPackageNameFromEscalationKey(key string) string {
	key = trimYieldPrefix(key)
	key = strings.TrimPrefix(key, "./")
	parts := strings.FieldsFunc(key, func(r rune) bool { return r == '/' || r == '\\' })
	for i, part := range parts {
		if part != "submissions" {
			continue
		}
		j := i + 1
		if j < len(parts) && parts[j] == "quarantine" {
			j++
		}
		if j < len(parts) {
			return parts[j]
		}
	}
	if key != "" && filepath.Base(key) == key {
		return key
	}
	return ""
}

func submissionsRoot() string {
	r := filepath.Clean(root())
	if filepath.Base(r) == "learning" && filepath.Base(filepath.Dir(r)) == "data" {
		return filepath.Join(filepath.Dir(filepath.Dir(r)), "submissions")
	}
	return "submissions"
}

func escalationPackageStatus(e Escalation) string {
	name := submissionPackageNameFromEscalationKey(e.LeadKey)
	if name != "" {
		for _, base := range []string{submissionsRoot(), filepath.Join(submissionsRoot(), "quarantine"), filepath.Join(submissionsRoot(), "sent")} {
			p := filepath.Join(base, name)
			if info, err := os.Stat(p); err != nil || !info.IsDir() {
				continue
			}
			return needsAuditPackageStatus(p)
		}
	}
	for _, f := range ConfirmedFindings() {
		if escalationBackedByFinding(e, f) {
			if status := findingPackageStatus(f); status != "missing-package-status" && status != "blank-package-status" {
				return status
			}
		}
	}
	return "missing-package-status"
}

func escalationBackedByFinding(e Escalation, f Finding) bool {
	eKey := trimYieldPrefix(strings.TrimSpace(e.LeadKey))
	if eKey != "" && leadKey(AttemptResult{Lead: f.Lead, Surface: f.Surface}) == eKey {
		return true
	}
	if eKey != "" && findingLeadKey(f) == eKey {
		return true
	}
	if strings.TrimSpace(e.FAR) != "" && strings.TrimSpace(e.FAR) == strings.TrimSpace(f.FAR) {
		return true
	}
	if strings.TrimSpace(e.Evidence) != "" && strings.TrimSpace(e.Evidence) == strings.TrimSpace(f.Evidence) {
		return true
	}
	return false
}

func escalationLifecycleEligible(e Escalation) bool {
	if e.Status == StatusSubmitted {
		return false
	}
	if FalsePositiveKilledEscalation(e) {
		return false
	}
	// Capability opportunities are APPLEWORM self-improvement work, not Apple primitives.
	// Their typed namespace is served by yield-next's capability queue and must never
	// enter the distinct-victim/Target-Flag escalation lifecycle.
	if escalationIsSelfImprovementRow(e) {
		return false
	}
	// The dossier is the canonical lifecycle authority. Escalation rows are append-only
	// audit history, so a primitive row can remain status=open after the dossier closes;
	// it must no longer be projected into recall or leased. Check the direct key and the
	// common yield: alias, while treating missing/unreadable dossiers as still actionable.
	keys := []string{strings.TrimSpace(e.LeadKey)}
	if key := trimYieldPrefix(strings.TrimSpace(e.LeadKey)); key != "" && key != keys[0] {
		keys = append(keys, key)
	}
	for _, key := range keys {
		info, err := LeadWorkspaceForKey(key)
		if err != nil {
			continue
		}
		if dossier, ok := LeadDossierFor(info); ok && strings.EqualFold(strings.TrimSpace(dossier.Status), "closed") {
			// A closure that only names a typed PRE_TARGET resource/admission
			// blocker is a park, not a verdict. Once a typed resource_delta has
			// cleared this row's park the resource is proven present again and
			// the stale closure must stop deleting the lead.
			if leadDossierClosureSuppressesEscalation(e, dossier) {
				return false
			}
		} else if ok && leadDossierTerminallyRetiresEscalation(e, dossier) {
			return false
		}
	}
	// The next action belongs to the operator (packaged and waiting on a human decision, or the
	// tier-upgrade addendum is already filed-ready): leasing it only burns a no-progress cycle.
	if _, waiting := EscalationAwaitingOperator(e); waiting {
		return false
	}
	switch escalationPackageStatus(e) {
	case "sent":
		return e.ImpactTierChange
	case "suppressed", "quarantined", "not-ready":
		return false
	default:
		return true
	}
}

// leadDossierTerminallyRetiresEscalation reports whether an OPEN lead dossier positively retires an
// open primitive escalation row. The dossier is only consulted here when it is not itself "closed"
// (closed dossiers go through leadDossierClosureSuppressesEscalation), i.e. this is the case of a
// still-open dossier whose LAST attempt ended terminal-ish. TERMINAL outcomes are wall/quarantined/
// illegal; "rejected" is a non-terminal "this attempt did not produce the artifact" and retires the
// row only when the note says so explicitly (superseded / no-change+pivot).
func leadDossierTerminallyRetiresEscalation(e Escalation, m LeadWorkspaceManifest) bool {
	if e.Stage != StagePrimitive || m.Version == 0 {
		return false
	}
	if m.UpdatedUnix > 0 && m.UpdatedUnix < max(e.LastAttemptUnix, e.LastProgressUnix) {
		return false
	}
	eStrategy := strings.TrimSpace(e.Strategy)
	mStrategy := strings.TrimSpace(m.Strategy)
	if eStrategy != "" && mStrategy != "" && !strings.EqualFold(eStrategy, mStrategy) {
		return false
	}
	if eStrategy == "" && mStrategy == "" && strings.TrimSpace(m.Method) == "" && strings.TrimSpace(m.Location) == "" {
		return false
	}
	outcome := strings.ToLower(strings.TrimSpace(m.LastOutcome))
	note := strings.ToLower(strings.TrimSpace(firstNonEmpty(m.LastNote, m.NextMutation)))
	switch outcome {
	case "wall", "quarantined", "illegal":
		return true
	}
	// "rejected" is NOT terminal on its own for a primitive row. This function only runs for
	// stage=primitive, i.e. the arm ALREADY reached a primitive; a later rejected attempt on a
	// sibling shaper cannot retire unfinished conversion work. Only an explicit supersession /
	// no-change+pivot note retires it here; the stale cooldown throttles the re-attempt rate.
	// Live 2026-10-2x: 3 of 4 open primitive arms carried last_outcome=rejected (one dossier's own
	// next_mutation read "PRIMITIVE REACHED: ...") and were silently retired from recall and lease,
	// so the finishing lane had nothing to serve.
	return strings.Contains(note, "superseded") ||
		(strings.Contains(note, "no_change") && strings.Contains(note, "pivot"))
}

func preferEscalationAliasCandidate(a, b Escalation) bool {
	aYield := strings.HasPrefix(strings.TrimSpace(a.LeadKey), "yield:")
	bYield := strings.HasPrefix(strings.TrimSpace(b.LeadKey), "yield:")
	if aYield != bYield {
		return !aYield
	}
	ar, br := stageRank(a.Stage), stageRank(b.Stage)
	if ar != br {
		return ar > br
	}
	if a.AttemptsSinceProgress != b.AttemptsSinceProgress {
		return a.AttemptsSinceProgress < b.AttemptsSinceProgress
	}
	return a.LastAttemptUnix > b.LastAttemptUnix
}

// refreshEscalationFromLeadDossier prevents the depth-first queue from serving a
// stale snapshot after later workspace attempts have replaced its evidence and
// blocker. The escalation ledger remains the lifecycle authority; the dossier
// may only refresh navigation fields when it is strictly newer, and only an
// evidence path that still exists may replace the queue's evidence.
func refreshEscalationFromLeadDossier(e Escalation) Escalation {
	info, err := LeadWorkspaceForKey(e.LeadKey)
	if err != nil {
		return e
	}
	m := readLeadManifest(info)
	if m.Version == 0 {
		return e
	}
	refreshEvidence := func() {
		for i := len(m.Evidence) - 1; i >= 0; i-- {
			candidate := strings.TrimSpace(firstNonEmpty(m.Evidence[i].Path, m.Evidence[i].Source))
			if candidate == "" {
				continue
			}
			if st, err := os.Stat(candidate); err == nil && !st.IsDir() {
				e.Evidence = candidate
				break
			}
		}
	}
	if st, err := os.Stat(strings.TrimSpace(e.Evidence)); strings.TrimSpace(e.Evidence) == "" || err != nil || st.IsDir() {
		refreshEvidence()
	}
	if m.UpdatedUnix <= max(e.LastAttemptUnix, e.LastProgressUnix) {
		return e
	}
	if next := strings.TrimSpace(firstNonEmpty(m.NextMutation, m.LastNote)); next != "" {
		e.NextMutation = next
	}
	refreshEvidence()
	return e
}

// escalationStale reports whether an open lead has burned more no-progress attempts than the stuck
// threshold. Any progress resets AttemptsSinceProgress, so this is a live property, not a wall.
func escalationStale(e Escalation) bool { return e.AttemptsSinceProgress > staleAttemptThreshold }

// escalationHighRewardBoost lifts concrete $500K+ escalations so they do not sit behind stale or
// zero-reward breadth leads. Combined with stage rank, a high-reward primitive can outrank a fresh
// low-reward artifact.
// The boosts key off producer-owned lead-key namespaces only. A free-text NextMutation keyword
// ("forced_unblocker", +85, no producer ever wrote it) and a hardcoded surface substring ("rapportd",
// +70) used to outrank every rung of the stage ladder; payout tier now comes from the typed
// ImpactClass tiebreak in rankedEscalationCandidates instead.
func escalationHighRewardBoost(e Escalation) int {
	switch {
	case strings.HasPrefix(e.LeadKey, "high-reward-recovery:blocked-bounty"):
		return 100
	case strings.HasPrefix(e.LeadKey, "high-reward-recovery:target-flag-upgrade"):
		return 90
	case strings.HasPrefix(e.LeadKey, "research-intel-kernel-primitive-conversion-target-flag-upgrade"):
		return 80
	case strings.HasPrefix(e.LeadKey, "submissions/"):
		return 60
	default:
		return 0
	}
}

// escalationEffRank sinks stale (stuck) leads below every fresh one so escalation cycles work fresh
// proven primitives instead of chewing on 600h-old near-unconvertible leads. High-reward boosts are
// added only while the lead is not stale, keeping stuck high-reward leads from starving fresh proven
// primitives indefinitely.
func escalationEffRank(e Escalation) int {
	if escalationStale(e) {
		return -1
	}
	return stageRank(e.Stage) + escalationHighRewardBoost(e)
}

// rankedEscalationCandidates is the SINGLE admission + alias-dedup + ranking contract shared by
// NextEscalationMatching (which lead a cycle is leased) and EscalationSummary (which leads the hunt
// prompt tells a model to resume depth-first). They used to disagree: selection deduped by alias and
// sank stale leads, while the prompt block listed every open row ordered by OpenedUnix. Measured on
// the live ledger 2026-09-10 that emitted 25 stale rows ahead of 2 fresh ones and printed 4 duplicate
// alias pairs (yield:X next to X), i.e. the prompt ordered the model onto exactly the stuck leads the
// scheduler was built to sink. Keeping one function means the two can never diverge again.
func rankedEscalationCandidates(nowUnix int64, admit func(Escalation) bool) []Escalation {
	var candidates []Escalation
	active := activeFindingIdentities()
	withEscalationLock(func() {
		byAlias := map[string]Escalation{}
		for _, e := range readEscalations() {
			if e.Status != StatusOpen || !activeEscalation(e, active) || !escalationLifecycleEligible(e) {
				continue
			}
			if admit != nil && !admit(e) {
				continue
			}
			alias := escalationAliasKey(e.LeadKey)
			if alias == "" {
				alias = e.LeadKey
			}
			if prev, ok := byAlias[alias]; ok && !preferEscalationAliasCandidate(e, prev) {
				continue
			}
			byAlias[alias] = e
		}
		for _, e := range byAlias {
			// Cooldown a STUCK lead so it is not re-leased + cheap-skipped every cycle (the
			// rapportd-rti hardware gate burned 434 attempts). Re-checked at most once per
			// cooldown; auto-resumes when the blocker clears. A fresh/progressing lead is
			// unaffected (AttemptsSinceProgress resets to 0 on any progress).
			if !escalationImmediatelyEligible(e, nowUnix) {
				continue
			}
			candidates = append(candidates, e)
		}
	})
	sort.Slice(candidates, func(i, j int) bool {
		ri, rj := escalationEffRank(candidates[i]), escalationEffRank(candidates[j])
		if ri != rj {
			return ri > rj
		}
		// Same rung: the typed payout class decides (S > A > B > unclassified), as in the yield
		// critical-impact lane, before the no-progress count.
		if ci, cj := EscalationImpactClass(candidates[i]).Rank(), EscalationImpactClass(candidates[j]).Rank(); ci != cj {
			return ci > cj
		}
		if candidates[i].AttemptsSinceProgress != candidates[j].AttemptsSinceProgress {
			return candidates[i].AttemptsSinceProgress < candidates[j].AttemptsSinceProgress
		}
		if candidates[i].LastProgressUnix != candidates[j].LastProgressUnix {
			return candidates[i].LastProgressUnix > candidates[j].LastProgressUnix
		}
		// Stable final tiebreak: map iteration above is unordered, so without this the prompt
		// block reshuffles equal-ranked rows every cycle and "depth-first" means nothing.
		return candidates[i].LeadKey < candidates[j].LeadKey
	})
	return candidates
}

// NextEscalation atomically picks the highest-priority open lead not already leased and leases it to
// worker, returning it. Priority: stage closeness to the ceiling, then FEWER no-progress attempts (a
// stuck lead sinks), then fresher progress. Empty when nothing open is claimable.
//
// The pick reads the queue under the escalation lock, then claims via LeaseLead (its own lock). Two
// workers racing the same top candidate are resolved by LeaseLead (one wins); the loser falls through
// to the next candidate. Lock order is never nested, so no deadlock.
func NextEscalation(worker string, ttlSec int64) (Escalation, bool) {
	return NextEscalationMatching(worker, ttlSec, nil)
}

// NextEscalationMatching applies a caller-owned typed admission predicate before
// acquiring a lease. This keeps control-plane ownership decisions out of the
// generic escalation store without creating release/re-lease loops.
func NextEscalationMatching(worker string, ttlSec int64, admit func(Escalation) bool) (Escalation, bool) {
	for _, e := range rankedEscalationCandidates(time.Now().Unix(), admit) {
		if LeaseLead(e.LeadKey, worker, ttlSec) {
			return refreshEscalationFromLeadDossier(e), true
		}
	}
	return Escalation{}, false
}

// EscalationExcludeAdmit builds an admission predicate that rejects every candidate whose lead key,
// or whose alias identity (escalationAliasKey, so "yield:X" and "X" are one lead), matches an excluded
// key. The runner uses it to walk past a cooled head-of-queue lead to the next candidate instead of
// re-leasing the same top row every cycle. Blank keys are ignored; with no usable key it returns nil,
// which NextEscalationMatching treats as "admit everything" (behaviour unchanged).
func EscalationExcludeAdmit(keys []string) func(Escalation) bool {
	excluded := map[string]bool{}
	for _, k := range keys {
		k = strings.TrimSpace(k)
		if k == "" {
			continue
		}
		excluded[k] = true
		excluded[escalationAdmitIdentity(k)] = true
	}
	if len(excluded) == 0 {
		return nil
	}
	return func(e Escalation) bool {
		return !excluded[e.LeadKey] && !excluded[escalationAdmitIdentity(e.LeadKey)]
	}
}

func escalationAdmitIdentity(key string) string {
	if alias := escalationAliasKey(key); alias != "" {
		return alias
	}
	return key
}

// escalationSummaryStaleCap bounds how many STUCK rows the recall block prints. Stale rows are
// backoff re-probes, not fresh work: on the live ledger 2026-09-10 the unbounded block printed 25
// stale rows against 2 fresh ones, so the "resume depth-first" mandate pointed the model at rot. The
// cap is never a silent truncation -- the withheld count and the exact listing command are printed.
const escalationSummaryStaleCap = 5

// EscalationSummary is the recall block telling a cycle which confirmed leads are OPEN and must be
// resumed depth-first before any brainstorm. Empty when the queue is empty.
//
// It shares rankedEscalationCandidates with NextEscalationMatching so the lead the prompt names first
// is the lead the scheduler would actually lease: same alias dedup, same stale sink, same tiebreaks.
func EscalationSummary() string {
	candidates := rankedEscalationCandidates(time.Now().Unix(), nil)
	if len(candidates) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("OPEN ESCALATIONS (resume these depth-first; do NOT brainstorm while any is open; climb to max impact):\n")
	staleShown, staleWithheld := 0, 0
	for _, e := range candidates {
		stale := escalationStale(e)
		if stale {
			if staleShown >= escalationSummaryStaleCap {
				staleWithheld++
				continue
			}
			staleShown++
		}
		e = refreshEscalationFromLeadDossier(e)
		b.WriteString("  [" + string(e.Stage) + "] " + e.LeadKey + " — surface=" + e.Surface)
		if stale {
			b.WriteString(fmt.Sprintf(" stale=asp%d/%dd(backoff re-probe, not fresh work)", e.AttemptsSinceProgress, staleEscalationAgeDays(e)))
		}
		if e.FAR != "" {
			b.WriteString(" far=" + e.FAR)
		}
		if contract := summarizeExploitStageContract(e.ExploitStage); contract != "" {
			b.WriteString(" " + contract)
		}
		if e.NextMutation != "" {
			b.WriteString(" next=" + e.NextMutation)
		}
		b.WriteString("\n")
	}
	if staleWithheld > 0 {
		b.WriteString(fmt.Sprintf("  (+%d more stale escalation row(s) withheld from this block, not closed; list them with './bin/appleworm-mem escalate list -status open')\n", staleWithheld))
	}
	return b.String()
}

// staleEscalationAgeDays reports whole days since the last attempt on a stuck lead, so the prompt can
// distinguish "stuck since this morning" from "stuck for a month" without a second lookup.
func staleEscalationAgeDays(e Escalation) int {
	last := max(e.LastAttemptUnix, e.LastProgressUnix)
	if last <= 0 {
		return 0
	}
	d := (time.Now().Unix() - last) / 86400
	if d < 0 {
		return 0
	}
	return int(d)
}

// routeEscalation folds an Observe call into the escalation queue. Called from Observe after the
// outcome is scored (and after Observe's own no-artifact / suppress downgrade), so a gated-out claim
// (FAR=0, no evidence) never opens or advances a lead.
func routeEscalation(r AttemptResult) {
	recordedKey := leadKey(r)
	if recordedKey == "" {
		return
	}
	key := escalationAttemptKey(r, recordedKey)
	o := strings.ToLower(strings.TrimSpace(r.Outcome))
	switch {
	// NOTE: deliberately NOT gated on a typed TargetFlag value. That was tried on 2026-07-31 and
	// backed out: HasArtifact already fails CLOSED for `flagged` via flagCaptureEvidenceOK (a TCC
	// flag needs "User: modified" in a persisted file; every non-TCC flag needs a distinct-victim
	// .ips). The StoreKit/Octane oslog that prompted the idea never passed that gate to begin with.
	// Requiring producers to also pass -target-flag added no safety and would have demoted genuine
	// captures from cycles that simply omitted the flag — a false negative, the worse failure.
	case o == "flagged" && (r.Novel || r.Converted) && HasArtifact(r):
		CaptureEscalation(key, r.Evidence, r.Note)
	case r.WallLead:
		// TYPED opt-in only. Deriving this from `hard_wall:` in the free-text note walled leads
		// whose note merely described a walled sub-arm; WallEscalation still prose-VALIDATES the
		// five wall fields, so a real wall closes and a weak/hardware-state wall stays open + bumped.
		WallEscalation(key, r.Note)
	case (o == "crashed" || o == "leaked") && r.Converted && HasArtifact(r):
		AdvanceEscalationWithArtifact(key, r.Evidence)
	case (o == "crashed" || o == "leaked") && r.Novel && HasArtifact(r) && SameUIDNoBoundary(r):
		// Same-uid twin of the SelfHarness clause below. SelfHarness is set only by IPS parsing, so
		// a NON-crash artifact (an oslog, a captured side-effect) had no boundary check whatsoever.
		// Live 2026-07-31: a uid=501 harness drove ASOctaneSupportXPCService -- a distinct pid, but a
		// PER-USER service also at uid=501 -- and routed as a ready artifact. A distinct process at
		// the same privilege crosses nothing.
		OpenPrimitiveEscalation(key, r.Surface, r.Evidence, "same-uid victim: distinct process but no privilege boundary (Gate 0) — reach a victim at a different uid, or a sandboxed source, before this counts as an artifact")
	case (o == "crashed" || o == "leaked") && r.Novel && HasArtifact(r) && r.SelfHarness:
		// Gate-0 boundary clause: the crash faulted inside OUR PoC harness (ips SelfHarness), not a
		// distinct victim across a boundary. Do NOT promote it to a ready artifact escalation -- that
		// is the self-inflicted-crash path that produced the fabricated captures and the "primitive"
		// churn graveyard. Open a needs-boundary HOLD so the loop must reach a real victim to advance.
		OpenPrimitiveEscalation(key, r.Surface, r.Evidence, "self-harness crash: needs distinct-victim boundary (Gate 0) before this counts as an artifact")
	case (o == "crashed" || o == "leaked") && r.Novel && HasArtifact(r):
		OpenEscalation(key, r.Surface, r.FAR, r.Evidence)
	case o == "hold" && !holdIsDeadEnd(r) && holdHasPrimitiveEvidence(r):
		// A proven primitive that has not yet produced a distinct-victim Gate-0 artifact. Open a
		// conversion lead so the loop drives it the last mile instead of discarding the proof.
		OpenPrimitiveEscalation(key, r.Surface, r.Evidence, r.Note)
	case o == "hold" && !holdIsDeadEnd(r) && holdHasProvenBoundary(r):
		// A PROVEN boundary (the privileged victim ingested attacker input across it and responded)
		// with NO primitive yet. Hold it as a persistent StageBoundary depth target so the finishing
		// lane drives its un-hunted angles to a primitive, instead of the breadth scorer abandoning
		// the proven boundary and the lead rotting as a prose note (the srvsvc uid-501->root case).
		OpenBoundaryEscalation(key, r.Surface, r.Evidence, r.Boundary, r.Note)
	default:
		bumpAttempt(key) // a resume that made no progress; no-op if the lead isn't open
		if dk := blockerUnlockDiscoveryKey(r); dk != "" && key != recordedKey && !escalationOpen(key) {
			// A discovery-shaped attempt that opened/advanced nothing (dead-end or evidence-free
			// hold, plain rejection): no discovered row to charge, so the no-progress attempt still
			// counts against the meta task exactly as before the re-key.
			bumpAttempt(recordedKey)
		}
	}
	SetEscalationIdentity(key, r)
	SetEscalationImpactClass(key, r)
	if r.PreTargetBlockedSet {
		// The recorded key keeps its own yield-alias fan-out; the credited twin is parked/unparked too.
		SetEscalationPreTargetBlocked(recordedKey, r.PreTargetBlocked)
		if key != recordedKey {
			SetEscalationPreTargetBlocked(key, r.PreTargetBlocked)
		}
	}
}

// holdDeadEndRe matches hold notes that describe a genuinely unconvertible primitive — a self-inflicted
// (same-uid) effect with no privileged consumer, a by-design/policy-dead behaviour, or a recoverable
// DoS. Such holds must NOT open a conversion lead (e.g. the ditto parent-symlink race is real but
// overwrites the attacker's OWN files, so there is no boundary to cross).
var holdDeadEndRe = regexp.MustCompile(`(?i)self-boundary|no privileged|no boundary|policy-dead|by-design|by design|out of scope|out-of-scope|recoverable dos|same-uid|own uid|its own|attacker'?s own`)

func holdIsDeadEnd(r AttemptResult) bool {
	return holdDeadEndRe.MatchString(r.Note)
}

var holdPrimitiveEvidenceRe = regexp.MustCompile(`(?i)(runtime-confirmed|runtime-positive)\s+primitive|primitive\s+(proven|reached|ready|fired|runtime-positive)`)

// holdHasProvenBoundary reports whether a hold carries a TYPED proven boundary with no primitive:
// the privileged victim ingested attacker input across the boundary and responded (r.Boundary set),
// and the attempt actually reached the target (not pre-target-blocked). It mirrors the boundary arm
// of holdRuntimePositive / finishingLaneOutcomeRuntimePositive, so the same typed signal the
// finishing lane already trusts as runtime-positive is what opens the StageBoundary row. A reached
// primitive takes the earlier primitive branch, so this only fires for boundary-without-primitive.
func holdHasProvenBoundary(r AttemptResult) bool {
	if r.PreTargetBlockedSet && r.PreTargetBlocked {
		return false
	}
	// A PROVEN boundary needs recorded evidence (typed Evidence path), not just boundary prose: a
	// model-written boundary with no evidence (placeholder/garbled records from weak backends) must
	// not consume a persistent escalation lease. Keyed off the typed field, never the prose.
	ev := strings.TrimSpace(r.Evidence)
	if ev == "" || strings.EqualFold(ev, "none") {
		return false
	}
	return strings.TrimSpace(r.Boundary) != "" && strings.TrimSpace(r.Primitive) == ""
}

func holdHasPrimitiveEvidence(r AttemptResult) bool {
	if r.PreTargetBlockedSet && r.PreTargetBlocked {
		return false
	}
	// A primitive claim needs a typed Primitive AND recorded evidence. A model-written prose note
	// or an evidence-free typed row (ckg-mds "OOB Read"/IOPCBALstate, netajl getnamedstream) must not
	// open a StagePrimitive conversion lead: it was re-leased 10-16x on a fabricated primitive.
	ev := strings.TrimSpace(r.Evidence)
	return strings.TrimSpace(r.Primitive) != "" && ev != "" && !strings.EqualFold(ev, "none")
}

// escalationResourceLeadKeys is the exact-lead key set a typed resource
// observation may park or unpark: the lead as recorded, its yield: alias, and
// the lower-cased forms of both. It deliberately does NOT normalize further -- a
// resource fact is asserted about one lead, and widening the identity here would
// re-create the fleet-clear leak that escalationFleetScopedResourceDelta closes.
//
// The lower-cased forms are the SAME lead, not a wider one: leadKey lower-cases
// every ledger key, so ParkEscalationPreTargetAttempt (which is handed the
// already-lowered key) parks the row `appleraid-var2-...` while a feedback
// observation recorded under the hunter's spelling `AppleRAID-var2-...` looked up
// only the as-typed key and could never find the row to unpark. A park with no
// working exit is a permanent wall.
func escalationResourceLeadKeys(lead string) []string {
	lead = strings.TrimSpace(lead)
	if lead == "" {
		return nil
	}
	keys := []string{lead}
	if trimmed := strings.TrimPrefix(lead, "yield:"); trimmed != lead && trimmed != "" {
		keys = append(keys, trimmed)
	}
	if !strings.HasPrefix(lead, "yield:") {
		keys = append(keys, "yield:"+lead)
	}
	for _, k := range keys[:len(keys):len(keys)] {
		if lower := strings.ToLower(k); lower != k {
			keys = append(keys, lower)
		}
	}
	return keys
}

// NormalizeBasePackage canonicalizes a base-package reference to "submissions/<dir>" (the shape of
// packageYieldLeadKey). Empty in, empty out.
func NormalizeBasePackage(p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return ""
	}
	base := filepath.Base(filepath.Clean(p))
	if base == "" || base == "." || base == string(filepath.Separator) {
		return ""
	}
	return "submissions/" + base
}

// StageAtOrAboveArtifact reports whether the stage is a distinct-victim artifact rung or higher.
func StageAtOrAboveArtifact(s Stage) bool { return stageRank(s) >= stageRank(StageArtifact) }

// SetEscalationBasePackage sets (or, with an empty pkg, clears) the typed base-package link on an
// existing escalation. It returns the updated row and whether the key exists. It validates nothing
// about the package: callers that own the submissions root do that.
func SetEscalationBasePackage(key, pkg string) (Escalation, bool) {
	key = strings.TrimSpace(key)
	var out Escalation
	found := false
	if key == "" {
		return out, false
	}
	withEscalationLock(func() {
		m := readEscalations()
		e, ok := m[key]
		if !ok {
			return
		}
		e.BasePackage = NormalizeBasePackage(pkg)
		m[key] = e
		writeEscalations(m)
		out, found = e, true
	})
	return out, found
}

// mergeParkHostBuild joins the host build of a repeated typed park. Rank: none < host-exact (the row asked for the
// parking host's own base) < specific (the row asked for this build from a host that did not run it). A specific
// requirement is never downgraded: once any row asked for the build from another host it is the lead's real
// requirement, and host-exact supersession must not release it. Equal ranks keep the current value (two specific
// hosts mean the same thing), so the merge is order-independent and a second replay changes nothing.
func mergeParkHostBuild(current, incoming, requiredBuild string) string {
	rank := func(host string) int {
		switch {
		case strings.TrimSpace(host) == "":
			return 0
		case hostExactRequirement(host, requiredBuild):
			return 1
		}
		return 2
	}
	if rank(incoming) > rank(current) {
		return strings.TrimSpace(incoming)
	}
	return current
}

// sameResourceDemand reports whether a feedback row asked for exactly the typed demand (build, base, SIP mode) an
// escalation is parked on: the one comparison shared by the park host-build merge and the refuted-row release.
func sameResourceDemand(e Escalation, r FeedbackRecord) bool {
	return e.RequiredBuild == strings.TrimSpace(r.RequiredBuild) && e.RequiredBase == strings.TrimSpace(r.RequiredBase) &&
		e.RequiredSIPOn == r.SIPEnabled
}

// GrantRung provenance sources (single source of truth: the crash backfill actuator AND the hunter
// observe / submitted-ledger stamping paths all set Escalation.GrantRungSource to one of these). Only a
// crash-sourced grant is capped at register-control, because a crash proves only a fault at a controlled
// address -- never the attacker value+address an arbitrary-write needs or the readback an arbitrary-read
// needs. Vetted (observe / submitted-ledger) rungs carry real control facts and are never capped.
const (
	GrantRungSourceCrash           = "crash"
	GrantRungSourceObserve         = "observe"
	GrantRungSourceSubmittedLedger = "submitted-ledger"
)
