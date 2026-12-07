package learning

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"os"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// FeedbackRecord is the COMPILOT-style action/observation ledger for APPLEWORM.
// It is deliberately separate from outcomes.jsonl: outcomes score reward,
// feedback explains why a concrete action was legal, illegal, useful, or
// blocked so the next action can adapt without re-learning the same wall.
type FeedbackRecord struct {
	Unix             int64  `json:"unix"`
	ID               string `json:"id,omitempty"`
	Kind             string `json:"kind"` // action | observation
	Lead             string `json:"lead"`
	ActionType       string `json:"action_type,omitempty"`
	Boundary         string `json:"boundary,omitempty"`
	Target           string `json:"target,omitempty"`
	Input            string `json:"input,omitempty"`
	CheapFilter      string `json:"cheap_filter,omitempty"`
	Oracle           string `json:"oracle,omitempty"`
	ExpectedArtifact string `json:"expected_artifact,omitempty"`
	Provenance       string `json:"provenance,omitempty"`
	ConfirmationRole string `json:"confirmation_role,omitempty"` // reachability-checker|dataflow-checker|gate0-checker
	StopRule         string `json:"stop_rule,omitempty"`
	LoopKind         string `json:"loop_kind,omitempty"`    // turn|goal|time|proactive
	LoopTrigger      string `json:"loop_trigger,omitempty"` // user-prompt|lease|timer|schedule|event|feedback-row|resource-delta
	ProgressMarker   string `json:"progress_marker,omitempty"`
	Outcome          string `json:"outcome,omitempty"`
	OracleResult     string `json:"oracle_result,omitempty"`
	Artifact         string `json:"artifact,omitempty"`
	FailureClass     string `json:"failure_class,omitempty"`
	FailureSubtype   string `json:"failure_subtype,omitempty"` // typed refinement, e.g. tart-vm|gui-session|signing-profile
	// FailureSubtypeRefuted / FailureSubtypeRefutedBy record a typed
	// resource-absence subtype that was CLEARED because the measured
	// admission-watch capability snapshot proves the resource the harness
	// actually consumes is already present. The claim stays auditable while no
	// longer parking the lead. See capability_refutation.go.
	FailureSubtypeRefuted string `json:"failure_subtype_refuted,omitempty"`
	// RequiredBase / RequiredBuild name the EXACT lab guest a blocked row needs:
	// the typed tart base name and/or the macOS build of the victim image. They
	// are what distinguishes the two disjoint blocker classes that used to share
	// failure_subtype=tart-vm:
	//
	//  1. lane health / fleet contention - the base IS registered, the clone,
	//     boot, cap, or guest agent failed. A host-exact verify-vm smoke clears
	//     it and the fleet-scoped resource_delta route unparks it.
	//  2. absent historical base - the lead needs a pre-fix victim build that is
	//     not in typed tart.bases. No host-exact smoke can ever produce that
	//     guest, so a fleet delta unparks the lead only for it to re-park.
	//
	// Measured on data/learning/feedback.jsonl 2026-09-11: 1371 tart-vm rows, of
	// which the majority name an absent build. See
	// work/overseer-source-requests/2026-09-11-tart-vm-subtype-conflates-lane-health-with-absent-historical-base.md
	RequiredBase  string `json:"required_base,omitempty"`
	RequiredBuild string `json:"required_build,omitempty"`
	// RequiredCapability is the typed lab capability whose absence blocked this
	// action. RequiredResource is operator-facing detail only; routing and
	// retirement must key exclusively on RequiredCapability.
	RequiredCapability string `json:"required_capability,omitempty"`
	RequiredResource   string `json:"required_resource,omitempty"`
	LeadPriority       int    `json:"lead_priority,omitempty"`
	// FailureSubtypeRetyped / FailureSubtypeRetypedBy preserve a typed subtype
	// that was CORRECTED (not cleared) at the write point because the row's own
	// typed required base/build proves it belongs to a different blocker class.
	// This mirrors FailureSubtypeRefuted/RefutedBy: the original claim stays
	// auditable instead of being silently rewritten. See capability_refutation.go.
	FailureSubtypeRetyped   string `json:"failure_subtype_retyped,omitempty"`
	FailureSubtypeRetypedBy string `json:"failure_subtype_retyped_by,omitempty"`
	// BlockerClass is the STRUCTURED blocker taxonomy for a transient-infra failure, e.g.
	// "historical-pair" (an n-1/old-new cache pair the run could not obtain) or "live-target".
	// Remediation routing used to infer this by substring-matching Lead, Input, OracleResult,
	// Provenance and MemoryWrite joined into one blob against phrase lists like "historical",
	// "n-1" and "old_cache", so a note that merely mentioned a build pair was routed as a
	// historical blocker. Writers set this; the phrase matcher remains only for older rows.
	BlockerClass            string `json:"blocker_class,omitempty"`
	FailureSubtypeRefutedBy string `json:"failure_subtype_refuted_by,omitempty"`
	NextAction              string `json:"next_action,omitempty"`
	MemoryWrite             string `json:"memory_write,omitempty"`
	ResolutionKey           string `json:"resolution_key,omitempty"`
	ResolvedBy              string `json:"resolved_by,omitempty"`
	ReconcileAfterUnix      int64  `json:"reconcile_after_unix,omitempty"`
	Smoke                   bool   `json:"smoke,omitempty"`
	PreTarget               bool   `json:"pre_target,omitempty"`
	PreTargetBlocked        bool   `json:"pre_target_blocked,omitempty"`
	PreTargetBlockedSet     bool   `json:"pre_target_blocked_set,omitempty"`
	SIPEnabled              bool   `json:"sip_enabled,omitempty"`
	GuestMacOSVersion       string `json:"guest_macos_version,omitempty"`
	GuestBuild              string `json:"guest_build,omitempty"`
	ResourceDelta           bool   `json:"resource_delta,omitempty"`
	// HostEnv is the security posture of the machine that produced this record.
	// SIPEnabled/GuestBuild above describe the tart GUEST; this describes the HOST.
	HostEnv *HostEnv `json:"host_env,omitempty"`
	// MemoryWriteKind is the TYPED classification of MemoryWrite. MemoryWrite itself is
	// free-text prose and must never be gated on directly.
	MemoryWriteKind MemoryWriteKind `json:"memory_write_kind,omitempty"`
}

// NormalizeFeedbackConfirmationRole canonicalizes the small verifier-role
// vocabulary used by queue confirmation debt. Package readiness still depends
// on Gate-0 artifacts and verifier skills, not on this advisory field.
func NormalizeFeedbackConfirmationRole(role string) string {
	role = strings.ReplaceAll(strings.ToLower(strings.TrimSpace(role)), "_", "-")
	switch role {
	case "reachability-checker", "dataflow-checker", "gate0-checker":
		return role
	default:
		return ""
	}
}

// NormalizeFeedbackLoopKind canonicalizes the loop-shape vocabulary used by
// self-improvement and hunt feedback records.
func NormalizeFeedbackLoopKind(kind string) string {
	kind = strings.ReplaceAll(strings.ToLower(strings.TrimSpace(kind)), "_", "-")
	switch kind {
	case "turn", "goal", "time", "proactive":
		return kind
	default:
		return ""
	}
}

// NormalizeFeedbackLoopTrigger canonicalizes the event that opened a loop pass.
func NormalizeFeedbackLoopTrigger(trigger string) string {
	trigger = strings.ReplaceAll(strings.ToLower(strings.TrimSpace(trigger)), "_", "-")
	trigger = strings.Join(strings.Fields(trigger), "-")
	switch trigger {
	case "user":
		return "user-prompt"
	case "feedback":
		return "feedback-row"
	case "resource":
		return "resource-delta"
	case "user-prompt", "lease", "timer", "schedule", "event", "feedback-row", "resource-delta":
		return trigger
	default:
		return ""
	}
}

// NormalizeFeedbackNextAction canonicalizes the typed next-action vocabulary
// without rewriting free-form legacy prose that older package/status paths may
// still carry.
func NormalizeFeedbackNextAction(action string) string {
	raw := strings.TrimSpace(action)
	key := strings.ReplaceAll(strings.ToLower(raw), "_", "-")
	key = strings.Join(strings.Fields(key), "-")
	switch key {
	case "none":
		return ""
	case "retry", "retrylater":
		return "retry-later"
	case "continue", "convert", "extend", "measure", "modify", "no-change", "package", "pivot", "retry-later", "reorder", "revoke", "suppress":
		return key
	case "hold-until-new-protected-capability-anchor":
		return key
	default:
		return raw
	}
}

// MemoryWriteKind classifies what a record's MemoryWrite field actually is.
//
// It exists because the loop's hygiene gate tested only `TrimSpace(MemoryWrite) == ""`, so any
// non-empty prose satisfied it. On 2026-07-31 that let a real Tier-C finding
// (project_kctl_reg_list_kaslr_leak: App Sandbox reads net.systm.kctl.reg_list and recovers 61
// kernel VAs) reach a packaged, gated-review submission WITHOUT ever being registered as a
// finding: its MemoryWrite was the prose "project_kctl_reg_list_kaslr_leak.md ... SIP-on ...",
// naming a memory file rather than invoking `appleworm-mem observe`. With no finding, escalate-backfill
// created no escalation row; with no escalation row, escalate-next never resumed it and GATE 0c /
// push-harder never fired. The lead stopped one cycle deep at a pointer-disclosure primitive
// instead of being driven toward the kASLR-slide conversion.
//
// Measured over the ledger at that time: 3747 observations carried a real observe command, 2982
// carried prose, 15 carried a literal none — i.e. 44% of observations never registered anything,
// while the gate reported missing_memory_write=0.
type MemoryWriteKind string

const (
	MemoryWriteObserve MemoryWriteKind = "observe-command"
	MemoryWriteNone    MemoryWriteKind = "none"
	MemoryWriteProse   MemoryWriteKind = "prose"
	// MemoryWriteCommand is an executable APPLEWORM memory update that does not bank a
	// finding, such as `appleworm-mem learn` or `appleworm-mem intervene`.
	MemoryWriteCommand MemoryWriteKind = "memory-command"
	// MemoryWriteObserveIncomplete is an `appleworm-mem observe` that CANNOT bank a finding because it
	// omits the flags recordFinding requires. Distinguishing it matters: an observe command in
	// memory_write is not proof anything registered.
	//
	// Observed 2026-07-31 on yield:apple-cve-cve-2025-24234-macos-13-7-5-accountpolicy — an
	// attacker-controlled NSPredicate reached ROOT opendirectoryd (distinct victim, SIP-on VM,
	// self_harness=false) and the cycle correctly set next_action=convert, but its observe carried
	// neither -novel/-converted nor -evidence/-far, so recordFinding returned at its first switch.
	// Zero findings, zero escalation rows. The first version of this classifier scored that record
	// as observe-command and reported it clean, missing a second lost lead.
	MemoryWriteObserveIncomplete MemoryWriteKind = "observe-incomplete"
)

// ClassifyMemoryWrite derives the typed kind from the free-text field. Producers should set
// MemoryWriteKind explicitly; this is the fallback so existing callers and historical rows still
// classify. Parsing the prose HERE is legitimate — it is how the structured field gets populated.
// Gates must read MemoryWriteKind, never re-parse MemoryWrite.
func ClassifyMemoryWrite(memoryWrite string) MemoryWriteKind {
	trimmed := strings.TrimSpace(memoryWrite)
	if trimmed == "" {
		return MemoryWriteNone
	}
	switch strings.ToUpper(trimmed) {
	case "NONE", "N/A", "-":
		return MemoryWriteNone
	}
	if memoryWriteHasSubcommand(trimmed, "observe") {
		// recordFinding banks only a NOVEL or CONVERTED flag/crash/leak carrying its Gate-0 artifact
		// flag. Demand those ONLY when the command's own -outcome asserts a finding: a bare
		// `observe -outcome hold` is complete and correct precisely because it banks nothing, and
		// flagging it would bury the real signal under the majority of the ledger.
		if !FeedbackOutcomeAssertsFinding(observeOutcomeFlag(trimmed)) {
			return MemoryWriteObserve
		}
		claimsNew := strings.Contains(trimmed, "-novel") || strings.Contains(trimmed, "-converted")
		hasArtifact := strings.Contains(trimmed, "-evidence") || strings.Contains(trimmed, "-far")
		if !claimsNew || !hasArtifact {
			return MemoryWriteObserveIncomplete
		}
		return MemoryWriteObserve
	}
	if memoryWriteHasSubcommand(trimmed, "learn") ||
		memoryWriteHasSubcommand(trimmed, "intervene") ||
		memoryWriteHasSubcommands(trimmed, "feedback", "issue") {
		return MemoryWriteCommand
	}
	return MemoryWriteProse
}

func memoryWriteHasSubcommand(memoryWrite string, subcommand string) bool {
	return memoryWriteHasSubcommands(memoryWrite, subcommand)
}

func memoryWriteHasSubcommands(memoryWrite string, subcommands ...string) bool {
	fields := strings.Fields(memoryWrite)
	for i := 0; i+len(subcommands) < len(fields); i++ {
		token := strings.Trim(fields[i], "\"'`()[]{};,")
		if token == "appleworm-mem" || strings.HasSuffix(token, "/appleworm-mem") {
			matched := true
			for j, subcommand := range subcommands {
				next := strings.Trim(fields[i+1+j], "\"'`()[]{};,")
				if next != subcommand {
					matched = false
					break
				}
			}
			if matched {
				return true
			}
		}
	}
	return false
}

// observeOutcomeFlag pulls the -outcome value out of a recorded observe command line.
func observeOutcomeFlag(cmd string) string {
	idx := strings.Index(cmd, "-outcome")
	if idx < 0 {
		return ""
	}
	rest := strings.TrimSpace(cmd[idx+len("-outcome"):])
	rest = strings.TrimPrefix(rest, "=")
	rest = strings.TrimSpace(rest)
	if i := strings.IndexAny(rest, " \t\n'\""); i >= 0 {
		rest = rest[:i]
	}
	return rest
}

// RegistersFinding reports whether this record actually wrote a finding into experiential memory.
// This is the predicate gates should use.
func (k MemoryWriteKind) RegistersFinding() bool { return k == MemoryWriteObserve }

func (k MemoryWriteKind) StructuredMemoryWrite() bool {
	switch k {
	case MemoryWriteObserve, MemoryWriteCommand:
		return true
	default:
		return false
	}
}

func normalizedFeedbackMemoryWriteKind(r FeedbackRecord) MemoryWriteKind {
	kind := r.MemoryWriteKind
	if kind == "" {
		return ClassifyMemoryWrite(r.MemoryWrite)
	}
	if kind == MemoryWriteProse {
		if current := ClassifyMemoryWrite(r.MemoryWrite); current != MemoryWriteProse {
			return current
		}
	}
	return kind
}

// HostEnv is the typed snapshot of the runtime host's security posture at the moment
// a record was written.
//
// It exists because a silent host-config change invalidated a week of runtime
// verdicts with no signal in the ledger: Lockdown Mode was enabled on the M2 through
// 2026-07-30, so Messages blocked attachment types and WebContent ran JIT-disabled.
// Reachability walls recorded in that window looked like properties of the target
// when they were properties of the test host, and the only reason it was findable at
// all was that one lead happened to write LDMGlobalEnabled into free-text provenance.
// Capturing it as a typed field per record makes that class of contamination a query
// instead of an archaeology exercise.
type HostEnv struct {
	Host         string `json:"host,omitempty"`
	Build        string `json:"build,omitempty"`
	LockdownMode bool   `json:"lockdown_mode"`
	SIPEnabled   bool   `json:"sip_enabled"`
	// NestedSandboxExec is "unavailable" when the writer ran inside the APPLEWORM hunter
	// protected-source sandbox (runner/hunter-source-sandbox.mjs exports
	// APPLEWORM_HUNTER_SOURCE_SANDBOX=enforced). macOS refuses sandbox_apply from a process
	// already confined by that profile, so any sandbox-exec denied baseline in that seat
	// fails for an APPLEWORM-internal reason, not a host policy. It describes the writer's
	// process seat, not the machine posture, so Equal ignores it.
	NestedSandboxExec string `json:"nested_sandbox_exec,omitempty"`
}

// HunterSourceSandboxEnv and HunterSourceSandboxEnforced mirror the constants in
// runner/hunter-source-sandbox.mjs.
const (
	HunterSourceSandboxEnv       = "APPLEWORM_HUNTER_SOURCE_SANDBOX"
	HunterSourceSandboxEnforced  = "enforced"
	NestedSandboxExecUnavailable = "unavailable"
)

// Equal reports whether two snapshots describe the same security posture. Host and
// Build are included: a verdict from a different machine or OS build is not
// comparable evidence either.
func (h *HostEnv) Equal(other *HostEnv) bool {
	if h == nil || other == nil {
		return h == other
	}
	return h.Host == other.Host && h.Build == other.Build && h.LockdownMode == other.LockdownMode && h.SIPEnabled == other.SIPEnabled
}

// nestedSandboxExecPosture reports the writer seat's nested sandbox-exec posture from the
// structured env field the hunter wrapper exports. It is read per call, not cached with the
// machine posture, because the same binary runs both inside and outside the wrapper.
func nestedSandboxExecPosture() string {
	if strings.TrimSpace(os.Getenv(HunterSourceSandboxEnv)) == HunterSourceSandboxEnforced {
		return NestedSandboxExecUnavailable
	}
	return ""
}

var (
	hostEnvOnce   sync.Once
	hostEnvCached *HostEnv
)

// CaptureHostEnv reads the host posture once per process and caches it. Lockdown Mode
// and SIP both require a reboot to change, so a per-process read cannot go stale
// within the lifetime of a command.
func CaptureHostEnv() *HostEnv {
	hostEnvOnce.Do(func() {
		env := &HostEnv{}
		if name, err := os.Hostname(); err == nil {
			env.Host = strings.TrimSpace(name)
		}
		env.Build = strings.TrimSpace(hostEnvCommand("sw_vers", "-buildVersion"))
		// `defaults read -g LDMGlobalEnabled` prints 1 when Lockdown Mode is on and
		// errors when the key has never been set.
		env.LockdownMode = strings.TrimSpace(hostEnvCommand("defaults", "read", "-g", "LDMGlobalEnabled")) == "1"
		// csrutil prints "System Integrity Protection status: enabled." / "disabled."
		env.SIPEnabled = strings.Contains(strings.ToLower(hostEnvCommand("csrutil", "status")), "status: enabled")
		hostEnvCached = env
	})
	if hostEnvCached == nil {
		return nil
	}
	env := *hostEnvCached
	env.NestedSandboxExec = nestedSandboxExecPosture()
	return &env
}

func hostEnvCommand(name string, args ...string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, name, args...).Output()
	if err != nil {
		return ""
	}
	return string(out)
}

type FeedbackStats struct {
	Total                int
	Actions              int
	Observations         int
	MissingID            int
	MissingMemoryWrite   int
	UnpairedActions      int
	AbandonedActions     int
	UnpairedObservations int
	TransientInfra       int
	TransientInfraRate   float64
	LastUnix             int64
	ByFailureClass       map[string]int
	ByOutcome            map[string]int
	ByLoopKind           map[string]int
	ByLoopTrigger        map[string]int
	// UnregisteredMemoryWrite counts observations whose MemoryWriteKind is not observe-command,
	// i.e. nothing was written into experiential memory. UnregisteredFindingOutcome narrows that
	// to outcomes asserting a real result, which is the subset that silently costs findings:
	// no observe -> no finding -> no escalation row -> GATE 0c never fires.
	UnregisteredMemoryWrite    int
	UnregisteredFindingOutcome int
	// ReconciledActions counts observations in the window that the stale-action watchdog
	// SYNTHESIZED because the hunt cycle died before writing its own observation (stall kill,
	// backend timeout, killed process group). Those rows keep UnpairedActions/AbandonedActions
	// at zero and are deliberately excluded from the transient-infra skew rate, so before this
	// counter existed a cycle-abandonment regression was invisible to every gate: measured
	// 2026-08-27 the ledger carried 5% reconciliation historically but 12-15% over the last
	// three days while doctor, pipeline metrics, and the stall counters all reported zero.
	ReconciledActions     int
	ReconciledActionRate  float64
	ReconciledActionLeads []string
	// UnregisteredFindingLeads names the leads behind UnregisteredFindingOutcome. A bare count is
	// not actionable -- rescuing a lost finding means re-running observe for a SPECIFIC lead, so
	// the doctor check has to say which one. Bounded by unregisteredFindingLeadsMax.
	UnregisteredFindingLeads []string
}

// unregisteredFindingLeadsMax bounds the retained lead keys so a pathological ledger cannot grow
// the doctor detail string without limit. The count stays exact regardless.
const unregisteredFindingLeadsMax = 8

// reconciledActionLeadsMax bounds the retained lead keys behind ReconciledActions for the same
// reason unregisteredFindingLeadsMax exists: a bare rate is not actionable, the repair is per-lead.
const reconciledActionLeadsMax = 8

// FeedbackReconciledActionWatchThreshold / FeedbackReconciledActionMinActions gate the doctor
// warning on watchdog-reconciled actions. The threshold is derived from the ledger itself, not
// picked: the all-time reconciliation rate is ~5% and the steady-state daily rate sits at 1-6%,
// so 10% over a window with enough actions to be a rate rather than noise marks a real regression
// in completed-cycle share rather than ordinary stall churn.
const (
	FeedbackReconciledActionWatchThreshold = 0.10
	FeedbackReconciledActionMinActions     = 40
)

// FeedbackOutcomeAssertsFinding reports whether an outcome claims a real result worth registering
// and escalating, as opposed to a blocker/no-op. Typed enum membership, not prose matching.
func FeedbackOutcomeAssertsFinding(outcome string) bool {
	switch strings.ToLower(strings.TrimSpace(outcome)) {
	// "success" is deliberately EXCLUDED. It is the outcome the capability-opportunity and
	// harness-invalid-command-repair lanes use for infrastructure bookkeeping -- observed live
	// 2026-07-31: `outcome=success ... "tokens daily returns valid JSON"`. Counting it inflated the
	// unregistered-finding alarm with CLI repairs that were never findings. Only outcomes that
	// assert a Gate-0 artifact belong here.
	case "flagged", "leaked", "crashed":
		return true
	}
	return false
}

type FeedbackReconcileOptions struct {
	LeadPrefix   string
	ActionType   string
	MinAge       time.Duration
	Limit        int
	WindowLimit  int
	DryRun       bool
	Reason       string
	Now          time.Time
	FailureClass string
	NextAction   string
}

type FeedbackReconcileCandidate struct {
	ID         string
	Lead       string
	ActionType string
	Age        time.Duration
	Unix       int64
	Target     string
	Input      string
}

type FeedbackReconcileResult struct {
	Candidates []FeedbackReconcileCandidate
	Written    int
}

type FeedbackIssue struct {
	Source        string `json:"source"`
	Severity      string `json:"severity"`
	Label         string `json:"label"`
	Scope         string `json:"scope,omitempty"`
	Detail        string `json:"detail"`
	Fingerprint   string `json:"fingerprint,omitempty"`
	ResolutionKey string `json:"resolution_key,omitempty"`
	Context       string `json:"context"`
	Reproduce     string `json:"reproduce"`
	Resolver      string `json:"resolver"`
	Verify        string `json:"verify"`
	Evidence      string `json:"evidence"`
}

type FeedbackIssueList struct {
	Active     []FeedbackIssueListItem `json:"active"`
	Resolved   []FeedbackIssueListItem `json:"resolved"`
	Suppressed int                     `json:"suppressed"`
	Deduped    int                     `json:"deduped"`
	Ignored    int                     `json:"ignored"`
}

type FeedbackIssueListItem struct {
	Unix          int64  `json:"unix"`
	ID            string `json:"id,omitempty"`
	Source        string `json:"source,omitempty"`
	Lead          string `json:"lead,omitempty"`
	Target        string `json:"target,omitempty"`
	Result        string `json:"result,omitempty"`
	Next          string `json:"next,omitempty"`
	Input         string `json:"input,omitempty"`
	Resolver      string `json:"resolver,omitempty"`
	Verify        string `json:"verify,omitempty"`
	Evidence      string `json:"evidence,omitempty"`
	ResolutionKey string `json:"resolution_key,omitempty"`
	ActiveKey     string `json:"active_key,omitempty"`
	Resolved      bool   `json:"resolved"`
	Resolution    string `json:"resolution,omitempty"`
}

func (issue FeedbackIssue) failureClass() string {
	source := strings.ToLower(strings.TrimSpace(issue.Source))
	label := strings.ToLower(strings.TrimSpace(issue.Label))
	switch {
	case source == "package-lint" || strings.Contains(label, "package_lint") || strings.Contains(label, "package-lint"):
		return "package-lint"
	case source == "pipeline" || strings.Contains(label, "pipeline_alert") || strings.Contains(label, "pipeline-alert"):
		return "pipeline-alert"
	case source == "doctor":
		return "doctor-health"
	case source == "self-audit":
		return "self-audit"
	case source == "capability":
		return "capability-health"
	case source == "cli":
		return "cli-health"
	case source == "overseer":
		return "overseer-health"
	default:
		return "loop-health"
	}
}

var feedbackMu sync.Mutex

const (
	feedbackPairingDebtGraceSec       = 30 * 60
	feedbackLongRunningActionGraceSec = 4*60*60 + 10*60
	feedbackMaxActionDeadlineGraceSec = 24 * 60 * 60
	feedbackOrphanCutoffSec           = 6 * 60 * 60
	feedbackIssueDedupeSec            = 6 * 60 * 60
)

func feedbackFile() string { return dataPath("feedback.jsonl") }

func RecordFeedback(r FeedbackRecord) (FeedbackRecord, error) {
	r.Kind = strings.ToLower(strings.TrimSpace(r.Kind))
	r.ID = strings.TrimSpace(r.ID)
	r.Lead = strings.TrimSpace(r.Lead)
	r.ActionType = strings.TrimSpace(r.ActionType)
	r.CheapFilter = strings.TrimSpace(r.CheapFilter)
	r.Oracle = strings.TrimSpace(r.Oracle)
	r.ExpectedArtifact = strings.TrimSpace(r.ExpectedArtifact)
	r.Provenance = strings.TrimSpace(r.Provenance)
	r.ConfirmationRole = strings.TrimSpace(r.ConfirmationRole)
	r.StopRule = strings.TrimSpace(r.StopRule)
	r.ProgressMarker = strings.TrimSpace(r.ProgressMarker)
	if r.LoopKind != "" {
		r.LoopKind = NormalizeFeedbackLoopKind(r.LoopKind)
		if r.LoopKind == "" {
			return r, fmt.Errorf("feedback: invalid loop_kind; want turn, goal, time, or proactive")
		}
	}
	if r.LoopTrigger != "" {
		r.LoopTrigger = NormalizeFeedbackLoopTrigger(r.LoopTrigger)
		if r.LoopTrigger == "" {
			return r, fmt.Errorf("feedback: invalid loop_trigger; want user-prompt, lease, timer, schedule, event, feedback-row, or resource-delta")
		}
	}
	if r.ConfirmationRole != "" {
		r.ConfirmationRole = NormalizeFeedbackConfirmationRole(r.ConfirmationRole)
		if r.ConfirmationRole == "" {
			return r, fmt.Errorf("feedback: invalid confirmation_role; want reachability-checker, dataflow-checker, or gate0-checker")
		}
	}
	r.Outcome = strings.TrimSpace(r.Outcome)
	r.OracleResult = strings.TrimSpace(r.OracleResult)
	r.FailureClass = strings.TrimSpace(r.FailureClass)
	r.FailureSubtype = strings.TrimSpace(r.FailureSubtype)
	r.NextAction = NormalizeFeedbackNextAction(r.NextAction)
	if r.Kind == "observation" &&
		strings.EqualFold(r.FailureClass, "reachability-wall") &&
		(r.FailureSubtype == "" || strings.EqualFold(r.FailureSubtype, "none")) {
		return r, fmt.Errorf("feedback: failure-subtype required for reachability-wall observation")
	}
	r.FailureSubtype = normalizeFeedbackFailureSubtype(r)
	r.RequiredBase = strings.TrimSpace(r.RequiredBase)
	r.RequiredBuild = strings.TrimSpace(r.RequiredBuild)
	r.RequiredCapability = normalizeLabCapability(r.RequiredCapability)
	r.RequiredResource = strings.TrimSpace(r.RequiredResource)
	if r.LeadPriority < 0 {
		return r, fmt.Errorf("feedback: lead_priority must be non-negative")
	}
	r = applyFeedbackLabBaseAbsentRetype(r)
	r = applyFeedbackCapabilityRefutation(r)
	if strings.EqualFold(r.FailureClass, "reachability-wall") && r.FailureSubtype == "" {
		r.FailureSubtype = normalizeFeedbackFailureSubtype(r)
	}
	if FeedbackInvalidCommandIsMistyped(r) {
		r.FailureClass = "transient-infra"
	}
	r.MemoryWrite = strings.TrimSpace(r.MemoryWrite)
	r = normalizeFeedbackPreTargetBlocked(r)
	r.ResolutionKey = strings.TrimSpace(r.ResolutionKey)
	r.ResolvedBy = strings.TrimSpace(r.ResolvedBy)
	if r.HostEnv == nil {
		r.HostEnv = CaptureHostEnv()
	}
	if r.MemoryWriteKind == "" {
		r.MemoryWriteKind = ClassifyMemoryWrite(r.MemoryWrite)
	}
	now := time.Now()
	if r.Unix == 0 {
		r.Unix = now.Unix()
	}
	if r.Lead == "" {
		return r, fmt.Errorf("feedback: lead required")
	}
	switch r.Kind {
	case "action":
		if r.ID == "" {
			r.ID = generatedFeedbackID(r.Lead, now)
		}
		if r.ReconcileAfterUnix == 0 {
			if grace := feedbackEnvActionDeadlineGraceSec(); grace > 0 {
				r.ReconcileAfterUnix = now.Unix() + grace
			}
		}
		if err := ValidateFeedbackAction(r); err != nil {
			return r, err
		}
	case "observation":
		if !r.ResourceDelta && r.FailureSubtype == labBaseAbsentSubtype && r.RequiredBuild == "" && r.RequiredBase == "" {
			return r, fmt.Errorf("feedback observation: lab-base-absent requires -required-build or -required-base so the missing guest enters typed base demand")
		}
		if r.ID == "" {
			r.ID = latestFeedbackActionID(r.Lead)
		}
		if r.ID == "" {
			return r, fmt.Errorf("feedback observation: no matching action for lead %q; record feedback action first or pass -id for an existing action", r.Lead)
		}
		action, ok := feedbackActionByID(r.ID)
		if !ok {
			return r, fmt.Errorf("feedback observation: -id %q has no matching action", r.ID)
		}
		if r.ResolutionKey == "" {
			r.ResolutionKey = action.ResolutionKey
		}
		if r.Provenance == "" {
			r.Provenance = action.Provenance
		}
		legacyInvalidActionLoop := validateFeedbackLoopShape(action) != nil || validateFeedbackProgressMarker(action) != nil
		if legacyInvalidActionLoop && IsStaleActionReconcilerRecord(r) {
			r.LoopKind = ""
			r.LoopTrigger = ""
			r.ProgressMarker = ""
		} else {
			if r.LoopKind == "" {
				r.LoopKind = action.LoopKind
			}
			if r.LoopTrigger == "" {
				r.LoopTrigger = action.LoopTrigger
			}
			if r.ProgressMarker == "" {
				r.ProgressMarker = action.ProgressMarker
			}
			if err := validateFeedbackObservationLoopBinding(r, action); err != nil {
				return r, err
			}
		}
		if err := validateFeedbackProvenance(r); err != nil {
			return r, err
		}
		if err := validateFeedbackLoopShape(r); err != nil {
			return r, err
		}
		if err := validateFeedbackProgressMarker(r); err != nil {
			return r, err
		}
		if r.Outcome == "" || r.OracleResult == "" || r.FailureClass == "" || r.NextAction == "" {
			return r, fmt.Errorf("feedback observation: -outcome, -oracle-result, -failure-class, and -next-action required")
		}
		if r.MemoryWrite == "" {
			return r, fmt.Errorf("feedback observation: -memory-write required")
		}
		if err := validateFeedbackObservationStructuredFields(r); err != nil {
			return r, err
		}
		if err := validateFeedbackObservationSemantics(r); err != nil {
			return r, err
		}
		if err := validateFeedbackObservationArtifactProvenance(r); err != nil {
			return r, err
		}
		if err := validateFeedbackObservationSourceRevDrift(r); err != nil {
			return r, err
		}
		// Validate the classified value, not just non-empty text. Callers historically
		// used the sentinel "NONE" to close an invalid attempt; it is non-empty but
		// classifies as no memory write and immediately makes doctor unhealthy. Keep
		// this after semantic validation so more specific verdict errors stay visible.
		if r.MemoryWriteKind == MemoryWriteNone {
			return r, fmt.Errorf("feedback observation: -memory-write required")
		}
		// A finding-asserting outcome is not telemetry: it must register the artifact that
		// downstream escalation and duplicate gates consume. Reject prose and incomplete
		// observe commands here, before they can create an unbanked doctor warning. Issue
		// records describe loop health rather than target findings and are intentionally
		// excluded from this target-artifact contract.
		if FeedbackOutcomeAssertsFinding(r.Outcome) &&
			!strings.HasPrefix(strings.ToLower(r.Lead), "appleworm-issue:") &&
			!r.MemoryWriteKind.RegistersFinding() {
			return r, fmt.Errorf("feedback observation: finding-asserting -memory-write must include -novel or -converted and -evidence or -far")
		}
	default:
		return r, fmt.Errorf("feedback: kind must be action or observation")
	}
	feedbackMu.Lock()
	defer feedbackMu.Unlock()
	err := withStoreFileLock(feedbackFile()+".lock", func() error {
		if err := os.MkdirAll(dataPath(), 0o755); err != nil {
			return err
		}
		if r.Kind == "action" {
			if existing, ok := matchingUnresolvedFeedbackAction(r); ok {
				return fmt.Errorf("feedback action: matching unresolved action %q already exists for lead %q; pair its observation before retrying the same method", existing.ID, r.Lead)
			}
			if prior, ok := matchingActiveResourceBlock(r); ok {
				return fmt.Errorf("feedback action: lead %q remains parked by prior %s observation %q; record a resource delta before another %s action", r.Lead, prior.FailureSubtype, prior.ID, r.ActionType)
			}
			if prior, ok := matchingRecurringNoProgressObservation(r); ok {
				return fmt.Errorf("feedback action: prior recurring action %q for lead %q ended retry-later without resource delta for progress_marker %q; record a resource-delta trigger, change the method/progress marker, or pair a repair before retrying the same loop", prior.ID, r.Lead, r.ProgressMarker)
			}
		}
		if r.Kind == "observation" {
			if matchingFeedbackObservation(r) {
				return fmt.Errorf("feedback observation: matching observation already exists for action %q; record a new observation only when the oracle result changes", r.ID)
			}
		}
		line, err := json.Marshal(r)
		if err != nil {
			return err
		}
		return appendLineUnlocked(feedbackFile(), append(line, '\n'))
	})
	return r, err
}

func matchingActiveResourceBlock(candidate FeedbackRecord) (FeedbackRecord, bool) {
	if recurringLoopHasExternalDelta(candidate) {
		return FeedbackRecord{}, false
	}
	switch strings.ToLower(strings.TrimSpace(candidate.ActionType)) {
	case "verify", "mutation", "target-flag":
	default:
		return FeedbackRecord{}, false
	}
	rows := FeedbackRecords(0)
	actionByID := map[string]FeedbackRecord{}
	for _, r := range rows {
		if strings.EqualFold(strings.TrimSpace(r.Kind), "action") && strings.TrimSpace(r.ID) != "" {
			actionByID[strings.TrimSpace(r.ID)] = r
		}
	}
	for i := len(rows) - 1; i >= 0; i-- {
		r := rows[i]
		if !strings.EqualFold(strings.TrimSpace(r.Kind), "observation") ||
			strings.TrimSpace(r.Lead) != strings.TrimSpace(candidate.Lead) {
			continue
		}
		if r.ResourceDelta {
			return FeedbackRecord{}, false
		}
		if escalationResourceAbsenceSubtype(strings.TrimSpace(r.FailureSubtype)) &&
			strings.EqualFold(strings.TrimSpace(r.NextAction), "retry-later") {
			if legacyVariantMutationRecipeDiscoveryResourceBlock(candidate, r, actionByID[strings.TrimSpace(r.ID)]) {
				continue
			}
			return r, true
		}
		return FeedbackRecord{}, false
	}
	return FeedbackRecord{}, false
}

// LeadResourceParkSubtype reports the failure-subtype of the resource block that
// currently parks `lead` for `actionType`, if any. It is a thin wrapper over the
// exact admission scan RecordFeedback enforces (matchingActiveResourceBlock), so
// a caller that pre-clears a stale park and the gate that would reject it can
// never diverge -- a second hand-written "is this lead parked" predicate is the
// parallel-copy drift the single-source rule forbids. actionType must be one the
// block applies to (verify|mutation|target-flag); any other is never parked and
// returns ("", false). A lead already un-parked by a typed resource_delta also
// returns ("", false), so the query is safe to poll idempotently.
func LeadResourceParkSubtype(lead, actionType string) (string, bool) {
	rec, ok := matchingActiveResourceBlock(FeedbackRecord{Lead: lead, ActionType: actionType})
	if !ok {
		return "", false
	}
	return strings.TrimSpace(rec.FailureSubtype), true
}

// ParkedTartBaseAbsenceLeads returns the verify-vm leads whose newest observation is an
// un-cleared Tart base-absent park (failure_subtype=tart-vm, next_action=retry-later). It is a
// single pass that mirrors the newest-observation verdict matchingActiveResourceBlock enforces
// for this subtype -- a later ResourceDelta observation un-parks the lead -- so a caller that
// sweeps provenance-stale parks and the admission gate agree on which leads are parked. It is
// scoped to the tart-vm base-absent subtype, the only resource-absence a verify-vm base lead
// carries, so it can never mis-handle a gui-session/device park that base provenance cannot
// speak to.
func ParkedTartBaseAbsenceLeads() []string {
	rows := FeedbackRecords(0)
	newest := map[string]FeedbackRecord{}
	order := []string{}
	for _, r := range rows {
		if !strings.EqualFold(strings.TrimSpace(r.Kind), "observation") {
			continue
		}
		lead := strings.TrimSpace(r.Lead)
		if !strings.HasPrefix(lead, "verify-vm:") {
			continue
		}
		if _, seen := newest[lead]; !seen {
			order = append(order, lead)
		}
		newest[lead] = r
	}
	out := []string{}
	for _, lead := range order {
		r := newest[lead]
		if r.ResourceDelta {
			continue
		}
		if strings.TrimSpace(r.FailureSubtype) == "tart-vm" &&
			strings.EqualFold(strings.TrimSpace(r.NextAction), "retry-later") {
			out = append(out, lead)
		}
	}
	return out
}

func legacyVariantMutationRecipeDiscoveryResourceBlock(candidate, observation, action FeedbackRecord) bool {
	return strings.EqualFold(strings.TrimSpace(candidate.ActionType), "mutation") &&
		strings.EqualFold(strings.TrimSpace(observation.FailureClass), "transient-infra") &&
		strings.EqualFold(strings.TrimSpace(observation.FailureSubtype), "prerequisite-missing") &&
		strings.EqualFold(strings.TrimSpace(action.ActionType), "mutation") &&
		strings.EqualFold(strings.TrimSpace(action.Oracle), "variant-mutation recipe discovery")
}

func matchingFeedbackObservation(candidate FeedbackRecord) bool {
	resolutionKey := strings.TrimSpace(candidate.ResolutionKey)
	if resolutionKey == "" {
		return false
	}
	for _, r := range FeedbackRecords(0) {
		if !strings.EqualFold(strings.TrimSpace(r.Kind), "observation") ||
			strings.TrimSpace(r.ID) != strings.TrimSpace(candidate.ID) ||
			strings.TrimSpace(r.ResolutionKey) != resolutionKey {
			continue
		}
		if strings.TrimSpace(r.Lead) == strings.TrimSpace(candidate.Lead) &&
			strings.EqualFold(strings.TrimSpace(r.Outcome), strings.TrimSpace(candidate.Outcome)) &&
			strings.TrimSpace(r.OracleResult) == strings.TrimSpace(candidate.OracleResult) &&
			strings.EqualFold(strings.TrimSpace(r.FailureClass), strings.TrimSpace(candidate.FailureClass)) &&
			strings.EqualFold(normalizeFeedbackFailureSubtype(r), normalizeFeedbackFailureSubtype(candidate)) &&
			strings.EqualFold(strings.TrimSpace(r.NextAction), strings.TrimSpace(candidate.NextAction)) {
			return true
		}
	}
	return false
}

func matchingUnresolvedFeedbackAction(candidate FeedbackRecord) (FeedbackRecord, bool) {
	rows := FeedbackRecords(0)
	observed := map[string]bool{}
	for _, r := range rows {
		if strings.EqualFold(strings.TrimSpace(r.Kind), "observation") {
			observed[strings.TrimSpace(r.ID)] = true
		}
	}
	for i := len(rows) - 1; i >= 0; i-- {
		r := rows[i]
		if !strings.EqualFold(strings.TrimSpace(r.Kind), "action") ||
			observed[strings.TrimSpace(r.ID)] ||
			!sameFeedbackActionTask(r, candidate) {
			continue
		}
		return r, true
	}
	return FeedbackRecord{}, false
}

func matchingRecurringNoProgressObservation(candidate FeedbackRecord) (FeedbackRecord, bool) {
	if !recurringFeedbackLoop(candidate.LoopKind) ||
		strings.TrimSpace(candidate.ProgressMarker) == "" ||
		recurringLoopHasExternalDelta(candidate) {
		return FeedbackRecord{}, false
	}
	rows := FeedbackRecords(0)
	actions := map[string]FeedbackRecord{}
	for _, r := range rows {
		if strings.EqualFold(strings.TrimSpace(r.Kind), "action") && strings.TrimSpace(r.ID) != "" {
			actions[strings.TrimSpace(r.ID)] = r
		}
	}
	for i := len(rows) - 1; i >= 0; i-- {
		r := rows[i]
		if !strings.EqualFold(strings.TrimSpace(r.Kind), "observation") ||
			strings.TrimSpace(r.ID) == "" ||
			!strings.EqualFold(strings.TrimSpace(r.NextAction), "retry-later") ||
			recurringLoopHasExternalDelta(r) ||
			!strings.EqualFold(strings.TrimSpace(r.ProgressMarker), strings.TrimSpace(candidate.ProgressMarker)) {
			continue
		}
		action, ok := actions[strings.TrimSpace(r.ID)]
		if !ok || !recurringFeedbackLoop(action.LoopKind) || !sameFeedbackActionTask(action, candidate) {
			continue
		}
		return r, true
	}
	return FeedbackRecord{}, false
}

func recurringFeedbackLoop(kind string) bool {
	switch strings.TrimSpace(kind) {
	case "time", "proactive":
		return true
	default:
		return false
	}
}

func recurringLoopHasExternalDelta(r FeedbackRecord) bool {
	return r.ResourceDelta || strings.EqualFold(strings.TrimSpace(r.LoopTrigger), "resource-delta")
}

// ValidateFeedbackAction is the single shape contract every feedback ACTION must
// satisfy, whether it arrives from the CLI or from a command string a queue
// producer generated for a hunter to run. It is pure: no ledger reads, no writes,
// no clock. RecordFeedback calls it so the persisted contract and the contract a
// generated `next_command` is checked against cannot drift apart.
//
// State-dependent admission (duplicate unresolved action for the same lead,
// recurring retry-without-resource-delta) deliberately stays in RecordFeedback:
// that is ledger state, not command shape, and a generated command must not be
// called defective because the ledger happens to hold an open action today.
func ValidateFeedbackAction(r FeedbackRecord) error {
	r.Kind = "action"
	r.Lead = strings.TrimSpace(r.Lead)
	r.ActionType = strings.TrimSpace(r.ActionType)
	r.CheapFilter = strings.TrimSpace(r.CheapFilter)
	r.Oracle = strings.TrimSpace(r.Oracle)
	r.ExpectedArtifact = strings.TrimSpace(r.ExpectedArtifact)
	r.StopRule = strings.TrimSpace(r.StopRule)
	r.ProgressMarker = strings.TrimSpace(r.ProgressMarker)
	r.Provenance = strings.TrimSpace(r.Provenance)
	if raw := strings.TrimSpace(r.LoopKind); raw != "" {
		if r.LoopKind = NormalizeFeedbackLoopKind(raw); r.LoopKind == "" {
			return fmt.Errorf("feedback: invalid loop_kind; want turn, goal, time, or proactive")
		}
	} else {
		r.LoopKind = ""
	}
	if raw := strings.TrimSpace(r.LoopTrigger); raw != "" {
		if r.LoopTrigger = NormalizeFeedbackLoopTrigger(raw); r.LoopTrigger == "" {
			return fmt.Errorf("feedback: invalid loop_trigger; want user-prompt, lease, timer, schedule, event, feedback-row, or resource-delta")
		}
	} else {
		r.LoopTrigger = ""
	}
	if r.Lead == "" {
		return fmt.Errorf("feedback: lead required")
	}
	if r.ActionType == "" || r.CheapFilter == "" || r.Oracle == "" {
		return fmt.Errorf("feedback action: -action-type, -cheap-filter, and -oracle required")
	}
	if r.ExpectedArtifact == "" {
		return fmt.Errorf("feedback action: -expected-artifact required")
	}
	if err := validateFeedbackLoopShape(r); err != nil {
		return err
	}
	if err := validateFeedbackProgressMarker(r); err != nil {
		return err
	}
	if err := validateFeedbackActionStopRule(r.StopRule); err != nil {
		return err
	}
	return validateFeedbackProvenance(r)
}

func validateFeedbackLoopShape(r FeedbackRecord) error {
	trigger := strings.TrimSpace(r.LoopTrigger)
	switch r.LoopKind {
	case "":
		if trigger != "" {
			return fmt.Errorf("feedback %s: -loop-kind required when -loop-trigger is set", r.Kind)
		}
		return nil
	case "turn", "goal":
		switch trigger {
		case "", "user-prompt", "lease":
			return nil
		default:
			return fmt.Errorf("feedback %s: -loop-trigger %q is not compatible with -loop-kind %s; use time/proactive for scheduled, event, feedback-row, or resource-delta loops", r.Kind, r.LoopTrigger, r.LoopKind)
		}
	case "time", "proactive":
		if trigger == "" {
			return fmt.Errorf("feedback %s: -loop-trigger required when -loop-kind is %s", r.Kind, r.LoopKind)
		}
		switch trigger {
		case "timer", "schedule", "event", "feedback-row", "resource-delta":
			return nil
		default:
			return fmt.Errorf("feedback %s: -loop-trigger %q is not compatible with -loop-kind %s; use turn/goal for manual or lease-driven work", r.Kind, r.LoopTrigger, r.LoopKind)
		}
	default:
		return fmt.Errorf("feedback: invalid loop_kind; want turn, goal, time, or proactive")
	}
}

func validateFeedbackProgressMarker(r FeedbackRecord) error {
	if r.Kind != "action" {
		return nil
	}
	switch r.LoopKind {
	case "time", "proactive":
		marker := strings.TrimSpace(r.ProgressMarker)
		if marker == "" {
			return fmt.Errorf("feedback action: -progress-marker required when -loop-kind is %s; name the artifact, counter, typed row, or state delta that proves this iteration changed something", r.LoopKind)
		}
		if feedbackObservationPlaceholderValue(marker) || strings.EqualFold(marker, "none") || strings.EqualFold(marker, "n/a") {
			return fmt.Errorf("feedback action: -progress-marker contains placeholder value %q; record the objective per-iteration delta", r.ProgressMarker)
		}
		if feedbackSelfAssessmentSignal(marker) {
			return fmt.Errorf("feedback action: -progress-marker must name an external artifact, counter, typed row, or state delta, got self-assessment value %q", r.ProgressMarker)
		}
	}
	return nil
}

func validateFeedbackObservationLoopBinding(observation, action FeedbackRecord) error {
	if !feedbackObservationLeadMatchesAction(observation, action) {
		return fmt.Errorf("feedback observation: -lead %q does not match paired action %q", observation.Lead, action.Lead)
	}
	if strings.TrimSpace(observation.LoopKind) != strings.TrimSpace(action.LoopKind) {
		return fmt.Errorf("feedback observation: -loop-kind %q does not match paired action %q", observation.LoopKind, action.LoopKind)
	}
	if strings.TrimSpace(observation.LoopTrigger) != strings.TrimSpace(action.LoopTrigger) {
		return fmt.Errorf("feedback observation: -loop-trigger %q does not match paired action %q", observation.LoopTrigger, action.LoopTrigger)
	}
	if strings.TrimSpace(observation.ProgressMarker) != strings.TrimSpace(action.ProgressMarker) {
		return fmt.Errorf("feedback observation: -progress-marker %q does not match paired action %q", observation.ProgressMarker, action.ProgressMarker)
	}
	return nil
}

func feedbackObservationLeadMatchesAction(observation, action FeedbackRecord) bool {
	if strings.TrimSpace(observation.Lead) == strings.TrimSpace(action.Lead) {
		return true
	}
	observationKey, ok := feedbackIssueResolutionObservation(observation)
	if !ok {
		return false
	}
	return observationKey != "" && observationKey == feedbackIssueRecordResolutionKey(action)
}

func sameFeedbackActionTask(a, b FeedbackRecord) bool {
	if strings.TrimSpace(a.ResolutionKey) != "" || strings.TrimSpace(b.ResolutionKey) != "" {
		return strings.TrimSpace(a.ResolutionKey) != "" &&
			strings.TrimSpace(a.ResolutionKey) == strings.TrimSpace(b.ResolutionKey)
	}
	return strings.TrimSpace(a.Lead) == strings.TrimSpace(b.Lead) &&
		strings.EqualFold(strings.TrimSpace(a.ActionType), strings.TrimSpace(b.ActionType)) &&
		strings.EqualFold(strings.TrimSpace(a.Target), strings.TrimSpace(b.Target)) &&
		strings.EqualFold(strings.TrimSpace(a.Oracle), strings.TrimSpace(b.Oracle))
}

func validateFeedbackActionStopRule(stopRule string) error {
	stopRule = strings.TrimSpace(stopRule)
	if stopRule == "" {
		return fmt.Errorf("feedback action: -stop-rule required")
	}
	normalized := strings.ToLower(strings.Join(strings.Fields(strings.Trim(stopRule, " \t\r\n\"'`.,:;!?")), " "))
	switch normalized {
	case "until done", "until confident", "keep going", "best effort", "until it works", "until works", "until success":
		return fmt.Errorf("feedback action: -stop-rule must be objective and checkable, got vague value %q", stopRule)
	default:
		if feedbackSelfAssessmentSignal(stopRule) {
			return fmt.Errorf("feedback action: -stop-rule must name an external checker or artifact, got self-assessment value %q", stopRule)
		}
		return nil
	}
}

func feedbackSelfAssessmentSignal(value string) bool {
	normalized := strings.ToLower(value)
	normalized = strings.NewReplacer("_", " ", "-", " ", "/", " ").Replace(normalized)
	normalized = strings.Join(strings.Fields(strings.Trim(normalized, " \t\r\n\"'`.,:;!?()[]{}")), " ")
	if normalized == "" {
		return false
	}
	for _, phrase := range []string{
		"i think",
		"i believe",
		"my assessment",
		"my judgement",
		"my judgment",
		"own assessment",
		"own judgement",
		"own judgment",
		"self assessment",
		"self assessed",
		"self verification",
		"self verified",
		"looks good",
		"seems fixed",
		"seems resolved",
		"model confidence",
		"llm confidence",
		"agent confidence",
		"claude confidence",
		"codex confidence",
		"kimi confidence",
		"mlx confidence",
		"overseer confidence",
		"hunter confidence",
	} {
		if strings.Contains(normalized, phrase) {
			return true
		}
	}
	actors := []string{"model", "llm", "agent", "claude", "codex", "kimi", "mlx", "overseer", "hunter"}
	judgments := []string{"says", "said", "claims", "declares", "judges", "believes", "thinks", "assesses", "decides", "confident"}
	fields := strings.Fields(normalized)
	for i, field := range fields {
		if !feedbackStringIn(field, actors) {
			continue
		}
		for j := i + 1; j < len(fields) && j <= i+4; j++ {
			if feedbackStringIn(fields[j], judgments) {
				return true
			}
		}
	}
	return false
}

func feedbackStringIn(value string, set []string) bool {
	for _, candidate := range set {
		if value == candidate {
			return true
		}
	}
	return false
}

func validateFeedbackObservationStructuredFields(r FeedbackRecord) error {
	for _, field := range []struct {
		name  string
		value string
	}{
		{name: "oracle-result", value: r.OracleResult},
		{name: "failure-class", value: r.FailureClass},
		{name: "next-action", value: r.NextAction},
	} {
		if feedbackObservationPlaceholderValue(field.value) {
			return fmt.Errorf("feedback observation: -%s contains placeholder value %q; record the real typed result", field.name, field.value)
		}
	}
	return nil
}

func feedbackObservationPlaceholderValue(value string) bool {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "t", "todo", "tbd", "fixme", "replace_me", "replace-me", "placeholder":
		return true
	default:
		return false
	}
}

func validateFeedbackObservationSemantics(r FeedbackRecord) error {
	outcome := strings.ToLower(strings.TrimSpace(r.Outcome))
	nextAction := strings.ToLower(strings.TrimSpace(r.NextAction))
	artifact := strings.TrimSpace(r.Artifact)
	terminalVerdict := outcome == "rejected" || outcome == "wall" || outcome == "quarantined" || outcome == "illegal"
	if terminalVerdict && (artifact == "" || strings.EqualFold(artifact, "NONE")) {
		return fmt.Errorf("feedback observation: durable -artifact required for terminal outcome %q or next action %q", r.Outcome, r.NextAction)
	}
	if !strings.EqualFold(strings.TrimSpace(r.FailureClass), "transient-infra") {
		return nil
	}
	switch outcome {
	case "rejected", "wall", "quarantined", "illegal":
		return fmt.Errorf("feedback observation: transient-infra cannot use negative outcome %q; use hold/infra_error and retry or resteer", r.Outcome)
	}
	switch nextAction {
	case "suppress", "package":
		return fmt.Errorf("feedback observation: transient-infra cannot use terminal next action %q; use retry-later, modify, revoke, or pivot", r.NextAction)
	}
	if outcome := feedbackMemoryWriteAttemptOutcome(r.MemoryWrite); outcome == "rejected" {
		return fmt.Errorf("feedback observation: transient-infra cannot write negative attempt outcome %q; use infra_error or hold", outcome)
	}
	return nil
}

func validateFeedbackObservationArtifactProvenance(r FeedbackRecord) error {
	artifact := strings.TrimSpace(r.Artifact)
	if artifact == "" || strings.EqualFold(artifact, "NONE") {
		return nil
	}
	want, ok := feedbackProvenanceValue(r.Provenance, "artifact_sha256")
	if !ok {
		return nil
	}
	want = strings.TrimPrefix(strings.ToLower(strings.TrimSpace(want)), "sha256:")
	switch want {
	case "", "pending", "unknown", "none":
		return nil
	}
	if len(want) != 64 {
		return fmt.Errorf("feedback observation: artifact_sha256 must be 64 hex chars for %q, got %q", artifact, want)
	}
	for _, r := range want {
		if !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'f')) {
			return fmt.Errorf("feedback observation: artifact_sha256 must be lowercase hex for %q, got %q", artifact, want)
		}
	}

	f, err := os.Open(artifact)
	if err != nil {
		return nil
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return fmt.Errorf("feedback observation: artifact_sha256 validation failed for %q: %w", artifact, err)
	}
	got := fmt.Sprintf("%x", h.Sum(nil))
	if got != want {
		return fmt.Errorf("feedback observation: artifact_sha256 mismatch for %q: provenance=%s actual=%s", artifact, want, got)
	}
	return nil
}

func validateFeedbackProvenance(r FeedbackRecord) error {
	provenance := strings.TrimSpace(r.Provenance)
	if provenance == "" {
		return nil
	}
	for _, key := range []string{"source_rev", "target_build", "input_sha256", "artifact_sha256"} {
		value, ok := feedbackProvenanceValue(provenance, key)
		if !ok {
			continue
		}
		normalized := strings.ToLower(strings.TrimSpace(value))
		switch {
		case normalized == "":
			continue
		case strings.Contains(normalized, "placeholder"),
			normalized == "todo",
			normalized == "tbd",
			normalized == "fixme",
			normalized == "replace_me",
			normalized == "replace-me":
			return fmt.Errorf("feedback %s: provenance %s contains placeholder value %q; compute real source/build/input provenance before recording", r.Kind, key, value)
		}
	}
	return nil
}

func feedbackProvenanceValue(provenance, key string) (string, bool) {
	var value string
	found := false
	for _, part := range strings.Split(provenance, ";") {
		name, val, ok := strings.Cut(strings.TrimSpace(part), "=")
		if !ok {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(name), key) {
			value = strings.TrimSpace(val)
			found = true
		}
	}
	return value, found
}

func feedbackMemoryWriteAttemptOutcome(command string) string {
	fields := strings.Fields(command)
	for i := 0; i+1 < len(fields); i++ {
		if strings.Trim(fields[i], `"'`) != "-outcome" {
			continue
		}
		return strings.ToLower(strings.Trim(fields[i+1], `"'`))
	}
	return ""
}

func feedbackEnvActionDeadlineGraceSec() int64 {
	raw := strings.TrimSpace(os.Getenv("APPLEWORM_FEEDBACK_ACTION_RECONCILE_AFTER_SEC"))
	if raw == "" {
		return 0
	}
	n, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || n <= 0 {
		return 0
	}
	if n < feedbackPairingDebtGraceSec {
		return feedbackPairingDebtGraceSec
	}
	if n > feedbackMaxActionDeadlineGraceSec {
		return feedbackMaxActionDeadlineGraceSec
	}
	return n
}

func feedbackLongRunningActionType(r FeedbackRecord) bool {
	switch strings.ToLower(strings.TrimSpace(r.ActionType)) {
	case "diff", "static-audit", "mutation", "target-flag":
		return true
	default:
		return false
	}
}

func feedbackActionDeadlineUnix(r FeedbackRecord, minAge time.Duration) int64 {
	if r.ReconcileAfterUnix > 0 {
		return r.ReconcileAfterUnix
	}
	if r.Unix == 0 {
		return 0
	}
	grace := int64(minAge / time.Second)
	if minAge%time.Second != 0 {
		grace++
	}
	if grace < feedbackPairingDebtGraceSec {
		grace = feedbackPairingDebtGraceSec
	}
	if feedbackLongRunningActionType(r) && grace < feedbackLongRunningActionGraceSec {
		grace = feedbackLongRunningActionGraceSec
	}
	return r.Unix + grace
}

func normalizeFeedbackFailureSubtype(r FeedbackRecord) string {
	subtype := strings.TrimSpace(r.FailureSubtype)
	if strings.EqualFold(subtype, "none") {
		subtype = ""
	}
	if subtype != "" {
		return subtype
	}
	if strings.ToLower(strings.TrimSpace(r.Kind)) != "observation" {
		return ""
	}
	if strings.EqualFold(strings.TrimSpace(r.FailureClass), "reachability-wall") {
		return "legacy-untyped"
	}
	if strings.ToLower(strings.TrimSpace(r.FailureClass)) != "transient-infra" {
		return ""
	}
	text := strings.ToLower(strings.Join([]string{
		r.Lead,
		r.ActionType,
		r.Target,
		r.Input,
		r.Oracle,
		r.OracleResult,
		r.Artifact,
		r.MemoryWrite,
	}, "\n"))
	if feedbackSigningProfileBlocker(text) {
		return "signing-profile"
	}
	hasVMContext := strings.Contains(text, "verify-vm") || strings.Contains(text, "tart")
	if !hasVMContext {
		return ""
	}
	// An ABSENT base is a different blocker class from a base that is registered
	// but whose clone/boot failed: no host-exact smoke and no fleet lane-health
	// resource_delta can ever produce a guest that is not in typed tart.bases.
	// Mapping this phrase to tart-vm parked those leads on the fleet key, where
	// every unrelated smoke un-parked them to re-derive the same block. Typed
	// rows are decided by applyFeedbackLabBaseAbsentRetype from -required-build;
	// this legacy inference only covers rows written before that flag existed.
	if strings.Contains(text, "tart base missing") {
		return labBaseAbsentSubtype
	}
	switch {
	case strings.Contains(text, "clone failed"),
		strings.Contains(text, "failed before guest"),
		strings.Contains(text, "before guest boot"),
		strings.Contains(text, "pre-guest"),
		strings.Contains(text, "pre boot"),
		strings.Contains(text, "pre-boot"),
		strings.Contains(text, "boot_timeout"),
		strings.Contains(text, "boot timeout"),
		strings.Contains(text, "utimes(2)"),
		strings.Contains(text, "utimes(") && strings.Contains(text, "operation not permitted"):
		return "tart-vm"
	}
	return ""
}

func normalizeFeedbackPreTargetBlocked(r FeedbackRecord) FeedbackRecord {
	if r.PreTargetBlockedSet || !strings.EqualFold(strings.TrimSpace(r.Kind), "observation") {
		return r
	}
	text := strings.ToLower(strings.Join([]string{
		r.OracleResult,
		r.Artifact,
		r.FailureClass,
		r.FailureSubtype,
		r.NextAction,
		r.MemoryWrite,
	}, "\n"))
	switch {
	case strings.Contains(text, "-pre-target-blocked=true"),
		strings.Contains(text, "pre_target_blocked=true"),
		strings.Contains(text, "pre-target-blocked true"):
		r.PreTarget = true
		r.PreTargetBlocked = true
		r.PreTargetBlockedSet = true
		return r
	}
	noTrigger := strings.Contains(text, "target_trigger_sent=0") ||
		strings.Contains(text, "target trigger sent: no") ||
		strings.Contains(text, "target trigger sent=no")
	if !noTrigger {
		return r
	}
	blocked := strings.Contains(text, "pre_target") ||
		strings.Contains(text, "pre-target") ||
		((strings.EqualFold(strings.TrimSpace(r.FailureClass), "transient-infra") ||
			strings.EqualFold(strings.TrimSpace(r.FailureClass), "reachability-wall")) &&
			strings.EqualFold(strings.TrimSpace(r.NextAction), "retry-later") &&
			feedbackExternalBlockerSubtype(r.FailureSubtype))
	if blocked {
		r.PreTarget = true
		r.PreTargetBlocked = true
		r.PreTargetBlockedSet = true
	}
	return r
}

// FeedbackInvalidCommandIsMistyped reports whether an invalid-command row is
// actually a transient-infra blocker wearing the wrong class.
//
// invalid-command is the maker-repairable harness-contract class: a malformed
// command/script (awk syntax, command not found, bad link flag, deadline on an
// UNBOUNDED call that aged into watchdog reconciliation) that a human or the
// maker must REPAIR before the lane is retried. Its only honest remediations are
// repair/modify; it is routed to harness-invalid-command-repair and can defer
// the lead. Two typed, structured signals prove a row was mistyped:
//
//  1. Its typed failure_subtype is a known external/resource blocker
//     (feedbackExternalBlockerSubtype) - a resource was absent, nothing in the
//     command needs repair. (Pre-existing rule.)
//  2. Its typed failure_subtype is a bounded-call deadline/timeout
//     (feedbackDeadlineTimeoutSubtype: scoped-diff-deadline-no-artifact,
//     target-deadline). A bounded call that hit its deadline with cleanup is a
//     transient blocker per BLOCKING_CALL_DEADLINE_CONTRACT, no matter what
//     next_action the writer picked: you cannot REPAIR a command that was well
//     formed and merely ran out of time. target-deadline is the canonical
//     timeout subtype verifyVMRunFailure returns for context.DeadlineExceeded
//     (paired with class "timeout", never "invalid-command"), so an
//     invalid-command row carrying it is self-contradictory. This is the
//     DOMINANT historical form: deadline rows were written with next_action=modify
//     (142 deadline rows: 100 modify, only 29 retry-later), so a next_action-only
//     gate missed them and they kept building harness-invalid-command-repair rows
//     that deferred live CVE variant-diff leads - the lane that feeds the top queue.
//  3. Its normalized next_action is retry-later - the writer themselves declared
//     the lane retryable WITHOUT repair, which directly contradicts invalid-command.
//
// A genuinely malformed command sets next_action=modify with a repair subtype
// (e.g. script-contract) and no timeout subtype, so this gate never hides a real
// repair. Keys on the typed next_action and failure_subtype enums only, never on
// prose (next_action is normalized by NormalizeFeedbackNextAction before this runs;
// rows whose timeout was left with an empty subtype are indistinguishable from a
// genuine malformed command by typed fields and are deliberately left alone - the
// producer must stamp the typed subtype for those).
func FeedbackInvalidCommandIsMistyped(r FeedbackRecord) bool {
	if !strings.EqualFold(strings.TrimSpace(r.FailureClass), "invalid-command") {
		return false
	}
	// A terminal-negative outcome is a real verdict on the command/lane, not a
	// transient hold: never retype it out from under the writer, and transient-infra
	// is forbidden from carrying such an outcome anyway (validateFeedbackObservationSemantics).
	switch strings.ToLower(strings.TrimSpace(r.Outcome)) {
	case "rejected", "wall", "quarantined", "illegal":
		return false
	}
	if feedbackExternalBlockerSubtype(r.FailureSubtype) {
		return true
	}
	if feedbackDeadlineTimeoutSubtype(r.FailureSubtype) {
		return true
	}
	return strings.EqualFold(strings.TrimSpace(r.NextAction), "retry-later")
}

// feedbackDeadlineTimeoutSubtype reports whether a typed failure_subtype names a
// bounded-call deadline/timeout. Such a subtype is a transient-infra blocker by
// BLOCKING_CALL_DEADLINE_CONTRACT regardless of failure_class or next_action: a
// well-formed command that ran out of its own deadline is retry-later, not a
// maker-repairable invalid-command. target-deadline is what verifyVMRunFailure
// returns for context.DeadlineExceeded; scoped-diff-deadline-no-artifact is the
// bounded `appleworm-mem diff` DEADLINE_EXCEEDED=1 subtype.
func feedbackDeadlineTimeoutSubtype(subtype string) bool {
	switch strings.ToLower(strings.TrimSpace(subtype)) {
	case "scoped-diff-deadline-no-artifact", "target-deadline":
		return true
	default:
		return false
	}
}

func feedbackExternalBlockerSubtype(subtype string) bool {
	switch strings.ToLower(strings.TrimSpace(subtype)) {
	// lab-base-absent: the exact build+role Tart base is not registered in the
	// typed lab inventory. External/resource blocker like the rest of this set;
	// distinct from tart-vm, which means a REGISTERED base failed to clone/boot.
	case "hardware-absent", "producer-absent", "prerequisite-missing", "gui-session", "session-absent", "consumer-absent", "device-absent", "companion-absent", "signing-profile", "external-admission", "tart-vm", "host-policy", "lab-base-absent":
		return true
	default:
		return false
	}
}

func feedbackSigningProfileBlocker(text string) bool {
	switch {
	case strings.Contains(text, "signing-profile"):
		return true
	case strings.Contains(text, "0 valid code-signing identit"):
		return true
	case strings.Contains(text, "0 valid code signing identit"):
		return true
	case strings.Contains(text, "no valid code-signing identit"):
		return true
	case strings.Contains(text, "no valid code signing identit"):
		return true
	case strings.Contains(text, "no code-signing identit"):
		return true
	case strings.Contains(text, "no code signing identit"):
		return true
	case strings.Contains(text, "security find-identity") && strings.Contains(text, "0 valid identit"):
		return true
	case strings.Contains(text, "find-identity") && strings.Contains(text, "0 valid code-signing"):
		return true
	case strings.Contains(text, "codesign") && strings.Contains(text, "identity") && strings.Contains(text, "not found"):
		return true
	default:
		return false
	}
}

func RecordFeedbackIssue(issue FeedbackIssue) (bool, error) {
	issue.Source = strings.TrimSpace(issue.Source)
	issue.Severity = strings.ToUpper(strings.TrimSpace(issue.Severity))
	issue.Label = strings.TrimSpace(issue.Label)
	issue.Scope = strings.TrimSpace(issue.Scope)
	issue.Detail = strings.TrimSpace(issue.Detail)
	issue.Fingerprint = strings.TrimSpace(issue.Fingerprint)
	issue.ResolutionKey = strings.TrimSpace(issue.ResolutionKey)
	issue.Context = strings.TrimSpace(issue.Context)
	issue.Reproduce = strings.TrimSpace(issue.Reproduce)
	issue.Resolver = strings.TrimSpace(issue.Resolver)
	issue.Verify = strings.TrimSpace(issue.Verify)
	issue.Evidence = strings.TrimSpace(issue.Evidence)
	if issue.Source == "" {
		return false, fmt.Errorf("feedback issue: source required")
	}
	if issue.Severity == "" {
		return false, fmt.Errorf("feedback issue: severity required")
	}
	if issue.Label == "" {
		return false, fmt.Errorf("feedback issue: label required")
	}
	if issue.Detail == "" {
		return false, fmt.Errorf("feedback issue: detail required")
	}
	if issue.Context == "" {
		return false, fmt.Errorf("feedback issue: context required")
	}
	if issue.Reproduce == "" {
		return false, fmt.Errorf("feedback issue: reproduce required")
	}
	if issue.Resolver == "" {
		return false, fmt.Errorf("feedback issue: resolver required")
	}
	if issue.Verify == "" {
		return false, fmt.Errorf("feedback issue: verify required")
	}
	if issue.Evidence == "" {
		return false, fmt.Errorf("feedback issue: evidence required")
	}
	if issue.ResolutionKey == "" {
		issue.ResolutionKey = feedbackIssueDefaultResolutionKey(issue.Source, issue.feedbackFingerprint())
	}
	id := feedbackIssueID(issue.Source, issue.Label, issue.feedbackFingerprint())
	nowTime := time.Now()
	now := nowTime.Unix()
	for _, r := range FeedbackRecords(0) {
		if strings.ToLower(strings.TrimSpace(r.Kind)) != "observation" {
			continue
		}
		if !strings.HasPrefix(strings.TrimSpace(r.Lead), "appleworm-issue:") {
			continue
		}
		if _, resolved := feedbackIssueResolutionObservation(r); resolved {
			continue
		}
		if strings.TrimSpace(feedbackIssueRecordResolutionKey(r)) == issue.ResolutionKey && now-r.Unix < feedbackIssueDedupeSec {
			return false, nil
		}
	}
	id = feedbackIssueUniqueID(id, nowTime)
	lead := "appleworm-issue:" + safeName(issue.Source+"-"+issue.Label)
	if issue.Scope != "" {
		lead += ":" + safeName(issue.Scope)
	}
	input := issue.feedbackInput()
	memoryWrite := feedbackIssueMemoryWriteCommand(issue)
	action := FeedbackRecord{
		Kind:             "action",
		ID:               id,
		Lead:             lead,
		ActionType:       "meta-evolve",
		Boundary:         "APPLEWORM control-plane issue intake",
		Target:           issue.Label,
		Input:            input,
		CheapFilter:      issue.Source + " emitted " + issue.Severity,
		Oracle:           issue.Source,
		ExpectedArtifact: issue.Resolver,
		StopRule:         issue.Verify,
		ResolutionKey:    issue.ResolutionKey,
	}
	if _, err := RecordFeedback(action); err != nil {
		return false, err
	}
	observation := FeedbackRecord{
		Kind:             "observation",
		ID:               id,
		Lead:             lead,
		ActionType:       "meta-evolve",
		Boundary:         "APPLEWORM control-plane issue intake",
		Target:           issue.Label,
		Input:            input,
		CheapFilter:      issue.Source + " emitted " + issue.Severity,
		Oracle:           issue.Source,
		ExpectedArtifact: issue.Resolver,
		StopRule:         issue.Verify,
		Outcome:          "parsed",
		OracleResult:     issue.Severity + ": " + issue.Detail,
		Artifact:         issue.Evidence,
		FailureClass:     issue.failureClass(),
		NextAction:       "modify",
		MemoryWrite:      memoryWrite,
		ResolutionKey:    issue.ResolutionKey,
	}
	if _, err := RecordFeedback(observation); err != nil {
		return true, err
	}
	return true, nil
}

func feedbackIssueMemoryWriteCommand(issue FeedbackIssue) string {
	parts := []string{
		"./bin/appleworm-mem", "feedback", "issue",
		"-source", feedbackShellQuote(issue.Source),
		"-severity", feedbackShellQuote(issue.Severity),
		"-label", feedbackShellQuote(issue.Label),
		"-detail", feedbackShellQuote(issue.Detail),
		"-resolution-key", feedbackShellQuote(issue.ResolutionKey),
		"-context", feedbackShellQuote(issue.Context),
		"-reproduce", feedbackShellQuote(issue.Reproduce),
		"-resolver", feedbackShellQuote(issue.Resolver),
		"-verify", feedbackShellQuote(issue.Verify),
		"-evidence", feedbackShellQuote(issue.Evidence),
	}
	if issue.Scope != "" {
		parts = append(parts, "-scope", feedbackShellQuote(issue.Scope))
	}
	if issue.Fingerprint != "" {
		parts = append(parts, "-fingerprint", feedbackShellQuote(issue.Fingerprint))
	}
	return strings.Join(parts, " ")
}

func feedbackShellQuote(value string) string {
	return "'" + strings.ReplaceAll(value, "'", "'\"'\"'") + "'"
}

func (issue FeedbackIssue) feedbackInput() string {
	fields := []string{
		"detail=" + issue.Detail,
		"fingerprint=" + issue.feedbackFingerprint(),
		"resolution_key=" + issue.ResolutionKey,
		"context=" + issue.Context,
		"reproduce=" + issue.Reproduce,
		"verify=" + issue.Verify,
		"evidence=" + issue.Evidence,
	}
	if issue.Scope != "" {
		fields = append([]string{"scope=" + issue.Scope}, fields...)
	}
	return strings.Join(fields, "\n")
}

func (issue FeedbackIssue) feedbackFingerprint() string {
	if issue.Fingerprint != "" {
		return issue.Fingerprint
	}
	return issue.Detail
}

func feedbackIssueDefaultResolutionKey(source, fingerprint string) string {
	source = strings.ToLower(strings.TrimSpace(source))
	fingerprint = strings.TrimSpace(fingerprint)
	if source == "" || fingerprint == "" {
		return ""
	}
	if source == "package-lint" {
		fingerprint = strings.TrimPrefix(fingerprint, "package:")
	}
	return source + ":" + fingerprint
}

func feedbackIssueRecordResolutionKey(r FeedbackRecord) string {
	if key := strings.TrimSpace(r.ResolutionKey); key != "" {
		return key
	}
	id := strings.TrimSpace(r.ID)
	if strings.HasPrefix(id, "appleworm-issue_") || strings.HasPrefix(id, "appleworm-issue-") {
		return "feedback-issue-id:" + id
	}
	if !strings.HasPrefix(strings.TrimSpace(r.Lead), "appleworm-issue:") {
		return ""
	}
	if key := feedbackInputField(r.Input, "resolution_key"); key != "" {
		return key
	}
	if key := feedbackIssueDefaultResolutionKey(r.Oracle, feedbackInputField(r.Input, "fingerprint")); key != "" {
		return key
	}
	// Legacy structured-issue rows predate the resolution_key/fingerprint input
	// fields, so both the record ResolutionKey and the input fingerprint are empty.
	// The producer always sets Target=label and Oracle=source; for these issues the
	// fingerprint defaults to the label, so source+label reconstructs the same stable
	// key the current producer writes. Without this fallback each legacy row falls
	// back to its per-detail issue ID (which the old feedbackIssueID hashed from a
	// fluctuating metric like the pairing-debt count), leaking one un-collapsible
	// phantom active issue per historical count value that can never be resolved.
	return feedbackIssueDefaultResolutionKey(r.Oracle, strings.TrimSpace(r.Target))
}

func feedbackInputField(input, key string) string {
	key = strings.ToLower(strings.TrimSpace(key))
	if key == "" {
		return ""
	}
	for _, line := range strings.Split(input, "\n") {
		name, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		if strings.ToLower(strings.TrimSpace(name)) == key {
			return strings.TrimSpace(value)
		}
	}
	return ""
}

func feedbackIssueResolutionObservation(r FeedbackRecord) (string, bool) {
	if strings.ToLower(strings.TrimSpace(r.Kind)) != "observation" {
		return "", false
	}
	key := feedbackIssueRecordResolutionKey(r)
	if key == "" || strings.TrimSpace(r.ResolvedBy) == "" {
		return "", false
	}
	if failure := strings.ToLower(strings.TrimSpace(r.FailureClass)); failure != "" && failure != "none" {
		return "", false
	}
	switch strings.ToLower(strings.ReplaceAll(strings.TrimSpace(r.Outcome), "_", "-")) {
	case "parsed", "runnable", "leaked", "crashed", "flagged", "rejected", "wall", "quarantined":
		return key, true
	default:
		return "", false
	}
}

func feedbackIssueID(source, label, detail string) string {
	base := safeName("issue-" + source + "-" + label)
	h := fnv.New32a()
	_, _ = h.Write([]byte(strings.ToLower(strings.TrimSpace(source)) + "\x00" + strings.ToLower(strings.TrimSpace(label)) + "\x00" + strings.ToLower(strings.TrimSpace(detail))))
	return fmt.Sprintf("%s-%08x", base, h.Sum32())
}

func feedbackIssueUniqueID(base string, now time.Time) string {
	base = strings.TrimSpace(base)
	if base == "" || !feedbackRecordIDExists(base) {
		return base
	}
	suffix := strconv.FormatInt(now.UnixNano(), 36)
	candidate := base + "-" + suffix
	for i := 2; feedbackRecordIDExists(candidate); i++ {
		candidate = fmt.Sprintf("%s-%s-%d", base, suffix, i)
	}
	return candidate
}

func generatedFeedbackID(lead string, now time.Time) string {
	return safeName(lead) + "-" + strconv.FormatInt(now.UnixNano(), 36)
}

func latestFeedbackActionID(lead string) string {
	action, ok := latestFeedbackAction(lead)
	if !ok {
		return ""
	}
	return action.ID
}

func latestFeedbackAction(lead string) (FeedbackRecord, bool) {
	lead = strings.TrimSpace(lead)
	rows := FeedbackRecords(0)
	for i := len(rows) - 1; i >= 0; i-- {
		r := rows[i]
		if r.Kind == "action" && strings.TrimSpace(r.Lead) == lead && strings.TrimSpace(r.ID) != "" {
			return r, true
		}
	}
	return FeedbackRecord{}, false
}

func feedbackActionIDExists(id string) bool {
	_, ok := feedbackActionByID(id)
	return ok
}

func feedbackRecordIDExists(id string) bool {
	id = strings.TrimSpace(id)
	if id == "" {
		return false
	}
	for _, r := range FeedbackRecords(0) {
		if strings.TrimSpace(r.ID) == id {
			return true
		}
	}
	return false
}

func feedbackActionByID(id string) (FeedbackRecord, bool) {
	id = strings.TrimSpace(id)
	if id == "" {
		return FeedbackRecord{}, false
	}
	for _, r := range FeedbackRecords(0) {
		if strings.ToLower(strings.TrimSpace(r.Kind)) == "action" && strings.TrimSpace(r.ID) == id {
			return r, true
		}
	}
	return FeedbackRecord{}, false
}

func FeedbackRecords(limit int) []FeedbackRecord {
	f, err := os.Open(feedbackFile())
	if err != nil {
		return nil
	}
	defer f.Close()
	var rows []FeedbackRecord
	// bufio.Scanner was wrong here: it stops at the first line longer than its cap
	// and FeedbackRecords has no error return, so a single oversized row (the -input
	// and -memory-write fields are free text) silently truncated the ledger and made
	// every LATER action invisible. That reads to the caller exactly like the
	// CWD-fork defect this reader already suffered — `feedback observation -id ...
	// has no matching action` — and it would also silently under-count doctor's
	// pairing, stale-action, and effect statistics. bufio.Reader has no token limit,
	// so a long row is parsed rather than becoming a truncation point.
	br := bufio.NewReaderSize(f, 64*1024)
	for {
		line, err := br.ReadBytes('\n')
		if len(line) > 0 {
			var r FeedbackRecord
			if json.Unmarshal(bytes.TrimRight(line, "\r\n"), &r) == nil {
				r.FailureSubtype = normalizeFeedbackFailureSubtype(r)
				r = applyFeedbackLabBaseAbsentRetype(r)
				r = applyFeedbackCapabilityRefutation(r)
				r = normalizeFeedbackPreTargetBlocked(r)
				rows = append(rows, r)
			}
		}
		if err != nil {
			break
		}
	}
	if limit > 0 && len(rows) > limit {
		rows = rows[len(rows)-limit:]
	}
	return rows
}

// bankedLeadKeys returns the set of lowercased lead keys that already have a confirmed
// finding. FeedbackStatsFor uses this to avoid reporting a lead as "unbanked" when it was
// rescued through a different observation/path.
func bankedLeadKeys() map[string]bool {
	m := map[string]bool{}
	for _, f := range ConfirmedFindings() {
		if k := strings.ToLower(strings.TrimSpace(f.Lead)); k != "" {
			m[k] = true
		}
	}
	return m
}

func FeedbackStatsFor(limit int) FeedbackStats {
	stats := FeedbackStats{
		ByFailureClass: map[string]int{},
		ByOutcome:      map[string]int{},
		ByLoopKind:     map[string]int{},
		ByLoopTrigger:  map[string]int{},
	}
	all := FeedbackRecords(0)
	banked := bankedLeadKeys()
	actionIDs := map[string]int{}
	observationIDs := map[string]int{}
	latestObservationIndex := map[string]int{}
	seenUnbanked := map[string]bool{}
	seenReconciled := map[string]bool{}
	// resolvedKeys mirrors the ReconcileStaleFeedbackActions predicate (see line
	// ~698): a resolution_key that already carries a REAL (non-reconciler)
	// observation proves the underlying task ran, so any sibling action id sharing
	// that key is NOT genuine pairing debt. The reconciler skips those siblings and
	// never synthesizes an observation for them, so without this the doctor stat
	// (which pairs strictly by action id) kept counting them as UnpairedActions
	// until the independent feedbackOrphanCutoffSec aged them out, a recurring
	// false-positive doctor WARN driven by the every-cycle finding-audit spot-check
	// loop, whose sibling actions share one deterministic resolution_key.
	resolvedKeys := map[string]bool{}
	for i, r := range all {
		id := strings.TrimSpace(r.ID)
		if id == "" {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(r.Kind)) {
		case "action":
			actionIDs[id]++
		case "observation":
			observationIDs[id]++
			latestObservationIndex[id] = i
			if IsStaleActionReconcilerRecord(r) {
				continue
			}
			if key := feedbackIssueRecordResolutionKey(r); key != "" {
				resolvedKeys[key] = true
			}
		}
	}
	rows := all
	rowsStart := 0
	if limit > 0 && len(rows) > limit {
		rowsStart = len(rows) - limit
		rows = rows[len(rows)-limit:]
	}
	now := time.Now().Unix()
	windowActionIDs := map[string]int64{}
	windowActions := map[string]FeedbackRecord{}
	windowActionKeys := map[string]string{}
	windowActionDeadlines := map[string]int64{}
	windowObservationIDs := map[string]bool{}
	for rowIndex, r := range rows {
		stats.Total++
		if r.Unix > stats.LastUnix {
			stats.LastUnix = r.Unix
		}
		id := strings.TrimSpace(r.ID)
		if id == "" {
			stats.MissingID++
		}
		switch strings.ToLower(strings.TrimSpace(r.Kind)) {
		case "action":
			stats.Actions++
			loopKind := strings.TrimSpace(r.LoopKind)
			if loopKind == "" {
				loopKind = "unspecified"
			}
			stats.ByLoopKind[loopKind]++
			loopTrigger := strings.TrimSpace(r.LoopTrigger)
			if loopTrigger == "" {
				loopTrigger = "unspecified"
			}
			stats.ByLoopTrigger[loopTrigger]++
			if id != "" {
				windowActionIDs[id] = r.Unix
				windowActions[id] = r
				windowActionKeys[id] = feedbackIssueRecordResolutionKey(r)
				windowActionDeadlines[id] = r.ReconcileAfterUnix
			}
		case "observation":
			stats.Observations++
			if id != "" {
				windowObservationIDs[id] = true
			}
			// Memory-write health describes the current disposition of an action, not every
			// historical attempt. RecordFeedback deliberately permits a later observation for
			// the same action ID when its oracle result changes; that is how an invalid command
			// is corrected without rewriting the append-only ledger. Diagnose only that latest
			// observation. Keep total/outcome/failure counts above historical.
			if id != "" && latestObservationIndex[id] != rowsStart+rowIndex {
				continue
			}
			// Gate on the TYPED kind, not on the free-text field being non-empty: prose used to
			// satisfy this check while registering nothing (see MemoryWriteKind).
			kind := normalizedFeedbackMemoryWriteKind(r)
			if kind == MemoryWriteNone {
				stats.MissingMemoryWrite++
			}
			if !kind.StructuredMemoryWrite() {
				stats.UnregisteredMemoryWrite++
			}
			// An outcome that asserts a real result is the case that actually costs findings:
			// it packages and stops instead of registering + escalating.
			if !kind.RegistersFinding() && FeedbackOutcomeAssertsFinding(r.Outcome) {
				lead := strings.ToLower(strings.TrimSpace(r.Lead))
				// A lead that already has a confirmed finding is not "unbanked" even if one
				// historical observation used an incomplete observe command. Without this filter
				// the doctor kept crying wolf on leads rescued through a different path.
				// Observed live 2026-07-31: fsl_ios_23f84 already had a findings.jsonl row but
				// still appeared in UnregisteredFindingLeads.
				// Infrastructure/meta issue leads (appleworm-issue:*) are not hunting leads; using a
				// finding outcome like "leaked" to resolve a feedback issue is a category error,
				// not a lost finding. Exclude them so the gate stays actionable.
				if !banked[lead] && !strings.HasPrefix(lead, "appleworm-issue:") {
					stats.UnregisteredFindingOutcome++
					if lead != "" && len(stats.UnregisteredFindingLeads) < unregisteredFindingLeadsMax && !seenUnbanked[lead] {
						seenUnbanked[lead] = true
						stats.UnregisteredFindingLeads = append(stats.UnregisteredFindingLeads, lead)
					}
				}
			}
			fc := strings.TrimSpace(r.FailureClass)
			if fc == "" {
				fc = "unspecified"
			}
			if fc == "transient-infra" && FeedbackObservationCountsForInfraSkew(r) {
				stats.TransientInfra++
			}
			// Counted on the LATEST observation only (the `continue` above), so an action that
			// was watchdog-reconciled and LATER received a real observation for the same id is
			// correctly no longer counted as an abandoned cycle.
			if IsStaleActionReconcilerRecord(r) {
				stats.ReconciledActions++
				if lead := strings.TrimSpace(r.Lead); lead != "" && len(stats.ReconciledActionLeads) < reconciledActionLeadsMax && !seenReconciled[lead] {
					seenReconciled[lead] = true
					stats.ReconciledActionLeads = append(stats.ReconciledActionLeads, lead)
				}
			}
			stats.ByFailureClass[fc]++
			oc := strings.TrimSpace(r.Outcome)
			if oc == "" {
				oc = "unspecified"
			}
			stats.ByOutcome[oc]++
		}
	}
	// feedbackOrphanCutoffSec: an action with no observation older than this ceiling was
	// orphaned by a stall-killed / timed-out hunt cycle (stall budget is 90 min + timeout),
	// so no observation is ever coming. Counting it as pairing "debt" forever kept the doctor
	// WARN permanently lit and growing (stall-kills recur), masking real in-flight pairing
	// gaps. Age these out into AbandonedActions (still visible) so UnpairedActions reflects
	// only cycles that can still be paired.
	for id, actionUnix := range windowActionIDs {
		if observationIDs[id] != 0 {
			continue
		}
		// A sibling action sharing this deterministic resolution_key already has a
		// real observation, so the task ran and this id is not genuine pairing debt.
		// This matches the ReconcileStaleFeedbackActions skip rule; without it the
		// reconciler never synthesizes an observation for the sibling id yet the
		// doctor stat counted it as UnpairedActions, lighting a false-positive WARN.
		if key := windowActionKeys[id]; key != "" && resolvedKeys[key] {
			continue
		}
		deadline := windowActionDeadlines[id]
		if deadline == 0 {
			deadline = feedbackActionDeadlineUnix(windowActions[id], time.Duration(feedbackPairingDebtGraceSec)*time.Second)
		}
		if deadline > now {
			continue
		}
		if actionUnix != 0 && now-actionUnix >= feedbackOrphanCutoffSec {
			stats.AbandonedActions++
			continue
		}
		if actionUnix == 0 || now >= deadline {
			stats.UnpairedActions++
		}
	}
	for id := range windowObservationIDs {
		if actionIDs[id] == 0 {
			stats.UnpairedObservations++
		}
	}
	if stats.Observations > 0 {
		stats.TransientInfraRate = float64(stats.TransientInfra) / float64(stats.Observations)
	}
	if stats.Actions > 0 {
		stats.ReconciledActionRate = float64(stats.ReconciledActions) / float64(stats.Actions)
	}
	return stats
}

// StaleActionReconcilerOracle is the structured oracle marker that
// ReconcileStaleFeedbackActions stamps on every observation it synthesizes for
// an action that crossed the pairing-debt grace window. It is the ONLY reliable
// identifier for those rows: their outcome/failure_class/next_action are
// caller-supplied (FailureClass defaults to "loop-health") and their
// oracle_result/memory_write wording is free text that drifts.
const StaleActionReconcilerOracle = "feedback stale-action reconciler"

// IsStaleActionReconcilerRecord reports whether a feedback record was
// synthesized by the stale-action watchdog rather than produced by a real
// oracle run. Such a row is an absence-of-data marker, not evidence about the
// lead, so gates that count attempts, progress, walls, or smoke results MUST
// key off this structured field instead of substring-matching prose.
func IsStaleActionReconcilerRecord(r FeedbackRecord) bool {
	return strings.EqualFold(strings.TrimSpace(r.Oracle), StaleActionReconcilerOracle)
}

func FeedbackObservationCountsForInfraSkew(r FeedbackRecord) bool {
	if strings.ToLower(strings.TrimSpace(r.Kind)) != "observation" {
		return false
	}
	lead := strings.ToLower(strings.TrimSpace(r.Lead))
	actionType := strings.ToLower(strings.TrimSpace(r.ActionType))
	if IsStaleActionReconcilerRecord(r) {
		return false
	}
	if strings.HasPrefix(lead, "feedback-transient-infra") ||
		strings.HasPrefix(lead, "overseer-self-improvement") ||
		strings.HasPrefix(lead, "appleworm-issue:") {
		return false
	}
	if actionType == "meta-evolve" {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(normalizeFeedbackFailureSubtype(r))) {
	case "hardware-absent", "device-absent", "companion-absent", "producer-absent", "consumer-absent", "session-absent", "gui-session", "signing-profile", "prerequisite-missing", "external-admission", "host-policy":
		return false
	}
	return true
}

func ReconcileStaleFeedbackActions(opts FeedbackReconcileOptions) (FeedbackReconcileResult, error) {
	now := opts.Now
	if now.IsZero() {
		now = time.Now()
	}
	minAge := opts.MinAge
	if minAge <= 0 {
		minAge = 90 * time.Minute
	}
	failureClass := strings.TrimSpace(opts.FailureClass)
	if failureClass == "" {
		failureClass = "loop-health"
	}
	nextAction := strings.TrimSpace(opts.NextAction)
	if nextAction == "" {
		nextAction = "modify"
	}
	reason := strings.TrimSpace(opts.Reason)
	if reason == "" {
		reason = "stale action had no matching observation before producer disappeared"
	}
	leadPrefix := strings.TrimSpace(opts.LeadPrefix)
	actionType := strings.TrimSpace(opts.ActionType)

	allRows := FeedbackRecords(0)
	observed := map[string]bool{}
	// resolvedKeys tracks resolution_keys that already carry a REAL (non-reconciler)
	// observation. The same deterministic task can be issued under multiple action
	// ids (e.g. finding-audit spot-checks that share resolution_key
	// "ignored-audit-clean:34:13"); when the LLM writes one real observation, the
	// sibling ids must not be flagged stale, or the watchdog synthesizes phantom
	// invalid/transient-infra rows that inflate recurring-error signatures.
	resolvedKeys := map[string]bool{}
	realObservationsByLead := map[string][]FeedbackRecord{}
	for _, r := range allRows {
		if strings.ToLower(strings.TrimSpace(r.Kind)) != "observation" {
			continue
		}
		if strings.TrimSpace(r.ID) != "" {
			observed[strings.TrimSpace(r.ID)] = true
		}
		// A reconciler-synthesized observation does not prove the task ran; only a
		// real observation (any other oracle) satisfies the resolution_key debt.
		if IsStaleActionReconcilerRecord(r) {
			continue
		}
		realObservationsByLead[strings.TrimSpace(r.Lead)] = append(realObservationsByLead[strings.TrimSpace(r.Lead)], r)
		if key := feedbackIssueRecordResolutionKey(r); key != "" {
			resolvedKeys[key] = true
		}
	}
	rows := allRows
	if opts.WindowLimit > 0 && len(rows) > opts.WindowLimit {
		rows = rows[len(rows)-opts.WindowLimit:]
	}
	var candidates []FeedbackRecord
	for _, r := range rows {
		if strings.ToLower(strings.TrimSpace(r.Kind)) != "action" {
			continue
		}
		id := strings.TrimSpace(r.ID)
		if id == "" || observed[id] {
			continue
		}
		// Sibling action with the same deterministic resolution_key already has a
		// real observation: the task ran, so this id is not a genuine pairing debt.
		if key := feedbackIssueRecordResolutionKey(r); key != "" && resolvedKeys[key] {
			continue
		}
		if leadPrefix != "" && !strings.HasPrefix(strings.TrimSpace(r.Lead), leadPrefix) {
			continue
		}
		if actionType != "" && strings.TrimSpace(r.ActionType) != actionType {
			continue
		}
		deadline := feedbackActionDeadlineUnix(r, minAge)
		if deadline == 0 || now.Unix() < deadline {
			continue
		}
		candidates = append(candidates, r)
	}
	sort.Slice(candidates, func(i, j int) bool {
		if candidates[i].Unix == candidates[j].Unix {
			return candidates[i].ID < candidates[j].ID
		}
		return candidates[i].Unix < candidates[j].Unix
	})
	if opts.Limit > 0 && len(candidates) > opts.Limit {
		candidates = candidates[:opts.Limit]
	}

	res := FeedbackReconcileResult{}
	for _, r := range candidates {
		age := now.Sub(time.Unix(r.Unix, 0))
		res.Candidates = append(res.Candidates, FeedbackReconcileCandidate{
			ID:         r.ID,
			Lead:       r.Lead,
			ActionType: r.ActionType,
			Age:        age,
			Unix:       r.Unix,
			Target:     r.Target,
			Input:      r.Input,
		})
		if opts.DryRun {
			continue
		}
		mirrorLead := "yield:" + strings.TrimSpace(r.Lead)
		if strings.HasPrefix(strings.TrimSpace(r.Lead), "yield:") {
			mirrorLead = strings.TrimPrefix(strings.TrimSpace(r.Lead), "yield:")
		}
		pairedBySibling := ""
		for _, sibling := range realObservationsByLead[mirrorLead] {
			if sibling.Unix >= r.Unix && sibling.Unix <= feedbackActionDeadlineUnix(r, minAge) && sibling.ActionType == r.ActionType {
				pairedBySibling = sibling.ID
				break
			}
		}
		rowFailureClass, rowNextAction := failureClass, nextAction
		oracleResult := fmt.Sprintf("%s after %s without matching observation; original oracle=%s", reason, age.Round(time.Second), emptyFeedbackDash(r.Oracle))
		if pairedBySibling != "" {
			rowFailureClass, rowNextAction = "none", "continue"
			oracleResult = fmt.Sprintf("paired by sibling observation %s on %s", pairedBySibling, mirrorLead)
		}
		_, err := RecordFeedback(FeedbackRecord{
			ID:               r.ID,
			Kind:             "observation",
			Lead:             r.Lead,
			ActionType:       r.ActionType,
			Boundary:         r.Boundary,
			Target:           r.Target,
			Input:            r.Input,
			CheapFilter:      r.CheapFilter,
			Oracle:           StaleActionReconcilerOracle,
			ExpectedArtifact: r.ExpectedArtifact,
			StopRule:         r.StopRule,
			Outcome:          "invalid",
			OracleResult:     oracleResult,
			Artifact:         "NONE",
			FailureClass:     rowFailureClass,
			NextAction:       rowNextAction,
			MemoryWrite:      "feedback stale-action reconciled; no vulnerability outcome changed",
		})
		if err != nil {
			return res, err
		}
		res.Written++
	}
	return res, nil
}

func FeedbackSummary(limit int) string {
	stats := FeedbackStatsFor(limit)
	if stats.Total == 0 {
		return "FEEDBACK LOOP LEDGER — no typed feedback records yet. Prompt hooks are active; next hunt cycle should use `appleworm-mem feedback action|observation` around non-trivial attempts.\n"
	}
	var b strings.Builder
	window := "all"
	if limit > 0 {
		window = fmt.Sprintf("last %d", limit)
	}
	b.WriteString(fmt.Sprintf("FEEDBACK LOOP LEDGER — %s records: total %d, actions %d, observations %d, missing id %d, unpaired actions %d, abandoned actions %d, unpaired observations %d, missing memory_write %d, reconciled actions %d\n",
		window, stats.Total, stats.Actions, stats.Observations, stats.MissingID, stats.UnpairedActions, stats.AbandonedActions, stats.UnpairedObservations, stats.MissingMemoryWrite, stats.ReconciledActions))
	writeTopCounts(&b, "loop kinds", stats.ByLoopKind)
	writeTopCounts(&b, "loop triggers", stats.ByLoopTrigger)
	writeTopCounts(&b, "failure classes", stats.ByFailureClass)
	writeTopCounts(&b, "outcomes", stats.ByOutcome)
	if stats.Observations >= 5 && stats.TransientInfraRate >= 0.50 {
		b.WriteString(fmt.Sprintf("- loop friction: transient-infra %.0f%% (%d/%d observations); fix tooling/infra before deeper hunting on those leads\n",
			stats.TransientInfraRate*100, stats.TransientInfra, stats.Observations))
	}
	if stats.Actions >= FeedbackReconciledActionMinActions && stats.ReconciledActionRate >= FeedbackReconciledActionWatchThreshold {
		detail := ""
		if len(stats.ReconciledActionLeads) > 0 {
			detail = "; leads: " + strings.Join(stats.ReconciledActionLeads, ", ")
		}
		b.WriteString(fmt.Sprintf("- ABANDONED CYCLES: %d/%d action(s) (%.0f%%) were auto-closed by the stale-action watchdog, i.e. the cycle died before writing its own observation; those rows are excluded from transient-infra skew, so this is the only signal that the loop is losing cycles%s\n",
			stats.ReconciledActions, stats.Actions, stats.ReconciledActionRate*100, detail))
	}
	if stats.UnregisteredFindingOutcome > 0 {
		b.WriteString(fmt.Sprintf("- UNREGISTERED FINDINGS: %d observation(s) assert a real outcome but wrote no `appleworm-mem observe`, so no finding and no escalation row exists — GATE 0c cannot fire on them and they stop where they are (%d/%d observations registered nothing at all)\n",
			stats.UnregisteredFindingOutcome, stats.UnregisteredMemoryWrite, stats.Observations))
	} else if stats.UnregisteredMemoryWrite > 0 {
		b.WriteString(fmt.Sprintf("- memory-write hygiene: %d/%d observation(s) wrote prose instead of an `appleworm-mem observe` command; none assert a finding outcome, so nothing is lost yet\n",
			stats.UnregisteredMemoryWrite, stats.Observations))
	}
	if drift := FeedbackHostEnvDrift(limit); drift != "" {
		b.WriteString(drift)
	}
	return b.String()
}

// FeedbackHostEnvDrift reports records in the window whose host posture differs from
// the posture right now. A verdict produced under a different posture — Lockdown Mode
// on, SIP flipped, a different machine or OS build — is not comparable evidence, and
// the drift is worth re-running before it is trusted.
func FeedbackHostEnvDrift(limit int) string {
	current := CaptureHostEnv()
	rows := FeedbackRecords(limit)
	drift := map[string]int{}
	unknown := 0
	for _, r := range rows {
		if r.HostEnv == nil {
			unknown++
			continue
		}
		if r.HostEnv.Equal(current) {
			continue
		}
		drift[describeHostEnv(r.HostEnv)]++
	}
	if len(drift) == 0 && unknown == 0 {
		return ""
	}
	var b strings.Builder
	if len(drift) > 0 {
		b.WriteString(fmt.Sprintf("- host-env drift: current=%s; records produced under a different posture:\n", describeHostEnv(current)))
		keys := make([]string, 0, len(drift))
		for k := range drift {
			keys = append(keys, k)
		}
		sort.Slice(keys, func(i, j int) bool {
			if drift[keys[i]] != drift[keys[j]] {
				return drift[keys[i]] > drift[keys[j]]
			}
			return keys[i] < keys[j]
		})
		for _, k := range keys {
			b.WriteString(fmt.Sprintf("    %-58s %d record(s) — re-run before trusting\n", k, drift[k]))
		}
	}
	if unknown > 0 {
		b.WriteString(fmt.Sprintf("- host-env unknown: %d record(s) predate host_env capture; posture at write time is unrecoverable\n", unknown))
	}
	return b.String()
}

func describeHostEnv(env *HostEnv) string {
	if env == nil {
		return "unknown"
	}
	lockdown := "lockdown=off"
	if env.LockdownMode {
		lockdown = "lockdown=ON"
	}
	sip := "sip=off"
	if env.SIPEnabled {
		sip = "sip=on"
	}
	host := env.Host
	if host == "" {
		host = "unknown-host"
	}
	build := env.Build
	if build == "" {
		build = "unknown-build"
	}
	return fmt.Sprintf("%s/%s %s %s", host, build, lockdown, sip)
}

func FeedbackIssueSummary(limit int) string {
	return FeedbackIssueSummaryFiltered(limit, nil)
}

func FeedbackIssueListFiltered(limit int, resolved func(FeedbackRecord) bool) FeedbackIssueList {
	rows := FeedbackRecords(0)
	resolvedAfter := map[string]int{}
	terminalSuccessAfter := map[string]int{}
	for i, r := range rows {
		if key, ok := feedbackIssueResolutionObservation(r); ok {
			resolvedAfter[key] = i
		}
		if feedbackIssueTerminalSuccessObservation(r) {
			if lead := strings.TrimSpace(r.Lead); lead != "" {
				terminalSuccessAfter[lead] = i
			}
			if key := feedbackIssueActiveKey(r); key != "" {
				terminalSuccessAfter[key] = i
			}
		}
	}
	var out FeedbackIssueList
	activeSeen := map[string]bool{}
	for i := len(rows) - 1; i >= 0; i-- {
		r := rows[i]
		if strings.ToLower(strings.TrimSpace(r.Kind)) != "observation" {
			continue
		}
		if !strings.HasPrefix(strings.TrimSpace(r.Lead), "appleworm-issue:") {
			continue
		}
		if _, ok := feedbackIssueResolutionObservation(r); ok {
			continue
		}
		if !feedbackIssueActionableObservation(r) {
			out.Ignored++
			continue
		}
		typedResolved := false
		resolution := ""
		if key := feedbackIssueRecordResolutionKey(r); key != "" {
			typedResolved = resolvedAfter[key] > i
			if typedResolved {
				resolution = "typed-resolution"
			}
		}
		if !typedResolved {
			if lead := strings.TrimSpace(r.Lead); lead != "" && terminalSuccessAfter[lead] > i {
				typedResolved = true
				resolution = "terminal-success"
			}
		}
		if !typedResolved {
			if key := feedbackIssueActiveKey(r); key != "" && terminalSuccessAfter[key] > i {
				typedResolved = true
				resolution = "terminal-success"
			}
		}
		currentResolved := false
		if !typedResolved && resolved != nil && resolved(r) {
			currentResolved = true
			resolution = "current-state"
		}
		activeKey := feedbackIssueActiveKey(r)
		if typedResolved || currentResolved {
			out.Suppressed++
			if len(out.Resolved) < 1000 {
				out.Resolved = append(out.Resolved, feedbackIssueListItem(r, activeKey, true, resolution))
			}
			continue
		}
		if activeKey != "" {
			if activeSeen[activeKey] {
				out.Deduped++
				continue
			}
			activeSeen[activeKey] = true
		}
		out.Active = append(out.Active, feedbackIssueListItem(r, activeKey, false, ""))
		if limit > 0 && len(out.Active) >= limit {
			break
		}
	}
	return out
}

func feedbackIssueListItem(r FeedbackRecord, activeKey string, resolved bool, resolution string) FeedbackIssueListItem {
	return FeedbackIssueListItem{
		Unix:          r.Unix,
		ID:            r.ID,
		Source:        r.Oracle,
		Lead:          r.Lead,
		Target:        r.Target,
		Result:        r.OracleResult,
		Next:          r.NextAction,
		Input:         r.Input,
		Resolver:      r.ExpectedArtifact,
		Verify:        r.StopRule,
		Evidence:      r.Artifact,
		ResolutionKey: feedbackIssueRecordResolutionKey(r),
		ActiveKey:     activeKey,
		Resolved:      resolved,
		Resolution:    resolution,
	}
}

func FeedbackIssueSummaryFiltered(limit int, resolved func(FeedbackRecord) bool) string {
	list := FeedbackIssueListFiltered(limit, resolved)
	if len(list.Active) == 0 {
		if list.Suppressed > 0 || list.Deduped > 0 || list.Ignored > 0 {
			return feedbackIssueSummaryHeader(0, list.Suppressed, list.Deduped, list.Ignored) + ".\n"
		}
		return "FEEDBACK ISSUES — none recorded.\n"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s:\n", feedbackIssueSummaryHeader(len(list.Active), list.Suppressed, list.Deduped, list.Ignored))
	for _, item := range list.Active {
		fmt.Fprintf(&b, "- id=%s source=%s lead=%s target=%s result=%s next=%s\n",
			emptyFeedbackDash(item.ID), emptyFeedbackDash(item.Source), emptyFeedbackDash(item.Lead),
			emptyFeedbackDash(item.Target), clipFeedbackText(item.Result, 240), emptyFeedbackDash(item.Next))
		if strings.TrimSpace(item.Input) != "" {
			fmt.Fprintf(&b, "  context=%s\n", clipFeedbackText(strings.ReplaceAll(item.Input, "\n", " | "), 500))
		}
		fmt.Fprintf(&b, "  resolver=%s\n", clipFeedbackText(item.Resolver, 320))
		fmt.Fprintf(&b, "  verify=%s\n", clipFeedbackText(item.Verify, 320))
		fmt.Fprintf(&b, "  evidence=%s\n", clipFeedbackText(item.Evidence, 320))
		if item.ResolutionKey != "" {
			fmt.Fprintf(&b, "  resolution_key=%s\n", clipFeedbackText(item.ResolutionKey, 320))
		}
	}
	return b.String()
}

func feedbackIssueActiveKey(r FeedbackRecord) string {
	if key := feedbackIssuePackageLintActiveKey(r); key != "" {
		return key
	}
	if key := feedbackIssueMirroredDoctorActiveKey(r); key != "" {
		return key
	}
	if key := feedbackIssueRecordResolutionKey(r); key != "" {
		return "resolution:" + key
	}
	if id := strings.TrimSpace(r.ID); id != "" {
		return "id:" + id
	}
	lead := strings.TrimSpace(r.Lead)
	oracle := strings.TrimSpace(r.Oracle)
	target := strings.TrimSpace(r.Target)
	if lead == "" && oracle == "" && target == "" {
		return ""
	}
	return "issue:" + lead + "\x00" + oracle + "\x00" + target
}

func feedbackIssueActionableObservation(r FeedbackRecord) bool {
	if feedbackIssueNonActionableBookkeepingObservation(r) {
		return false
	}
	if feedbackIssueTerminalSuccessObservation(r) {
		return false
	}
	if strings.TrimSpace(r.Oracle) != "" || strings.TrimSpace(r.Target) != "" {
		return true
	}
	if strings.TrimSpace(r.ExpectedArtifact) != "" || strings.TrimSpace(r.StopRule) != "" || strings.TrimSpace(r.Artifact) != "" {
		return true
	}
	if strings.TrimSpace(r.ResolutionKey) != "" || feedbackIssueRecordResolutionKey(r) != "" {
		return true
	}
	if strings.TrimSpace(feedbackInputField(r.Input, "detail")) != "" || strings.TrimSpace(feedbackInputField(r.Input, "fingerprint")) != "" {
		return true
	}
	return false
}

func feedbackIssueTerminalSuccessObservation(r FeedbackRecord) bool {
	if strings.ToLower(strings.TrimSpace(r.Kind)) != "observation" {
		return false
	}
	if !strings.HasPrefix(strings.TrimSpace(r.Lead), "appleworm-issue:") {
		return false
	}
	outcome := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(r.Outcome), "_", "-"))
	switch outcome {
	case "parsed", "runnable", "leaked", "crashed", "flagged", "quarantined":
	default:
		return false
	}
	switch strings.ToLower(strings.TrimSpace(r.NextAction)) {
	case "continue", "extend", "suppress", "reorder", "pivot":
	default:
		return false
	}
	failure := strings.ToLower(strings.TrimSpace(r.FailureClass))
	if failure != "" && failure != "none" && outcome != "quarantined" {
		return false
	}
	return true
}

func feedbackIssueNonActionableBookkeepingObservation(r FeedbackRecord) bool {
	source := strings.ToLower(strings.TrimSpace(r.Oracle))
	if source == "doctor" && strings.EqualFold(strings.TrimSpace(r.Target), "payout loop open") {
		return true
	}
	if source == "self-audit" {
		text := feedbackInputField(r.Input, "detail")
		if text == "" {
			text = r.OracleResult
		}
		if strings.EqualFold(strings.TrimSpace(feedbackIssueDoctorLabelFromSelfAuditText(text)), "payout loop open") {
			return true
		}
	}
	return false
}

func feedbackIssueMirroredDoctorActiveKey(r FeedbackRecord) string {
	if !strings.EqualFold(strings.TrimSpace(r.Oracle), "self-audit") {
		return ""
	}
	text := feedbackInputField(r.Input, "detail")
	if text == "" {
		text = r.OracleResult
	}
	label := feedbackIssueDoctorLabelFromSelfAuditText(text)
	if label == "" {
		return ""
	}
	return "resolution:doctor:" + strings.ToLower(label)
}

func feedbackIssueDoctorLabelFromSelfAuditText(text string) string {
	text = strings.TrimSpace(text)
	if text == "" {
		return ""
	}
	start := -1
	for _, level := range []string{"WARN", "FAIL", "CRIT"} {
		marker := "doctor " + level + ": [" + level + "] "
		if i := strings.Index(text, marker); i >= 0 {
			start = i + len(marker)
			break
		}
	}
	if start < 0 {
		return ""
	}
	label := strings.TrimSpace(text[start:])
	cut := len(label)
	for _, sep := range []string{" — ", " - ", " | ", "\n"} {
		if j := strings.Index(label, sep); j >= 0 && j < cut {
			cut = j
		}
	}
	label = strings.TrimSpace(label[:cut])
	if label == "" {
		return ""
	}
	return label
}

func feedbackIssuePackageLintActiveKey(r FeedbackRecord) string {
	source := strings.ToLower(strings.TrimSpace(r.Oracle))
	failure := strings.ToLower(strings.TrimSpace(r.FailureClass))
	lead := strings.ToLower(strings.TrimSpace(r.Lead))
	resolutionKey := strings.TrimSpace(feedbackIssueRecordResolutionKey(r))
	if source != "package-lint" &&
		failure != "package-lint" &&
		!strings.HasPrefix(lead, "appleworm-issue:package-lint-") &&
		!strings.HasPrefix(lead, "appleworm-issue:package_lint-") &&
		!strings.HasPrefix(resolutionKey, "package-lint:") {
		return ""
	}
	for _, candidate := range []string{
		resolutionKey,
		feedbackInputField(r.Input, "scope"),
		feedbackInputField(r.Input, "fingerprint"),
		feedbackInputField(r.Input, "detail"),
		r.OracleResult,
	} {
		if pkg := feedbackIssueSubmissionPackageFromText(candidate); pkg != "" {
			return "package-lint:" + pkg
		}
	}
	return ""
}

func feedbackIssueSubmissionPackageFromText(text string) string {
	text = strings.TrimSpace(text)
	if text == "" {
		return ""
	}
	for _, prefix := range []string{"package-lint:", "package:"} {
		if strings.HasPrefix(text, prefix) {
			text = strings.TrimSpace(strings.TrimPrefix(text, prefix))
		}
	}
	upper := strings.ToUpper(text)
	for _, prefix := range []string{"FAIL:", "WARN:", "CRIT:"} {
		if strings.HasPrefix(upper, prefix) {
			text = strings.TrimSpace(text[len(prefix):])
			break
		}
	}
	normalized := strings.ReplaceAll(text, "\\", "/")
	start := feedbackIssueSubmissionPathStart(normalized)
	if start < 0 {
		return ""
	}
	rest := normalized[start+len("submissions/"):]
	first, rest, ok := feedbackIssueNextPathSegment(rest)
	if !ok {
		return ""
	}
	if first == "quarantine" {
		second, _, ok := feedbackIssueNextPathSegment(rest)
		if !ok {
			return ""
		}
		return "submissions/quarantine/" + second
	}
	return "submissions/" + first
}

func feedbackIssueSubmissionPathStart(text string) int {
	offset := 0
	for {
		i := strings.Index(text[offset:], "submissions/")
		if i < 0 {
			return -1
		}
		start := offset + i
		if start == 0 || strings.ContainsRune("/= \t\n\r", rune(text[start-1])) {
			return start
		}
		offset = start + len("submissions/")
		if offset >= len(text) {
			return -1
		}
	}
}

func feedbackIssueNextPathSegment(text string) (string, string, bool) {
	if text == "" {
		return "", "", false
	}
	end := len(text)
	for i, r := range text {
		if r == '/' || r == ':' || r == ';' || r == '|' || r == ' ' || r == '\t' || r == '\n' || r == '\r' {
			end = i
			break
		}
	}
	if end == 0 {
		return "", "", false
	}
	segment := strings.TrimSpace(text[:end])
	if segment == "" {
		return "", "", false
	}
	if end < len(text) && text[end] == '/' {
		return segment, text[end+1:], true
	}
	return segment, "", true
}

func feedbackIssueSummaryHeader(active, suppressed, deduped, ignored int) string {
	var b strings.Builder
	if active == 0 {
		b.WriteString("FEEDBACK ISSUES — none active")
	} else if suppressed > 0 || deduped > 0 || ignored > 0 {
		fmt.Fprintf(&b, "FEEDBACK ISSUES — %d most recent active structured issue(s)", active)
	} else {
		fmt.Fprintf(&b, "FEEDBACK ISSUES — %d most recent structured issue(s)", active)
	}
	var parts []string
	if suppressed > 0 {
		parts = append(parts, fmt.Sprintf("suppressed %d resolved issue(s)", suppressed))
	}
	if deduped > 0 {
		parts = append(parts, fmt.Sprintf("deduped %d duplicate issue row(s)", deduped))
	}
	if ignored > 0 {
		parts = append(parts, fmt.Sprintf("ignored %d bookkeeping row(s)", ignored))
	}
	if len(parts) > 0 {
		b.WriteString("; ")
		b.WriteString(strings.Join(parts, ", "))
	}
	return b.String()
}

func writeTopCounts(b *strings.Builder, label string, counts map[string]int) {
	if len(counts) == 0 {
		return
	}
	type kv struct {
		Key string
		N   int
	}
	var rows []kv
	for k, n := range counts {
		rows = append(rows, kv{k, n})
	}
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].N == rows[j].N {
			return rows[i].Key < rows[j].Key
		}
		return rows[i].N > rows[j].N
	})
	if len(rows) > 8 {
		rows = rows[:8]
	}
	b.WriteString("- " + label + ":")
	for _, r := range rows {
		b.WriteString(fmt.Sprintf(" %s=%d", r.Key, r.N))
	}
	b.WriteString("\n")
}

func emptyFeedbackDash(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return "-"
	}
	return s
}

func clipFeedbackText(s string, n int) string {
	s = strings.TrimSpace(s)
	if n <= 0 || len(s) <= n {
		return emptyFeedbackDash(s)
	}
	if n <= 3 {
		return s[:n]
	}
	return s[:n-3] + "..."
}

// feedbackGitSHA reports whether value is a full 40-char lowercase-normalized
// hex commit id. Prefixes are deliberately rejected: appleworm-pass-provenance
// requires exact identities, and a prefix cannot be compared for ancestry
// without an extra resolution step that can silently match the wrong object.
func feedbackGitSHA(value string) bool {
	if len(value) != 40 {
		return false
	}
	for _, r := range value {
		if !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'f')) {
			return false
		}
	}
	return true
}

// feedbackSourceRevAncestry reports whether recorded is an ancestor of actual in
// the checkout's git history. decided=false means git could not answer (git
// missing, no repository, or an object this checkout does not have), and every
// caller must fail open on that: an undecidable history is not evidence.
func feedbackSourceRevAncestry(recorded, actual string) (ancestor bool, decided bool) {
	if !feedbackGitSHA(recorded) || !feedbackGitSHA(actual) {
		return false, false
	}
	if _, err := exec.LookPath("git"); err != nil {
		return false, false
	}
	for _, rev := range []string{recorded, actual} {
		if err := exec.Command("git", "cat-file", "-e", rev+"^{commit}").Run(); err != nil {
			return false, false
		}
	}
	err := exec.Command("git", "merge-base", "--is-ancestor", recorded, actual).Run()
	if err == nil {
		return true, true
	}
	var exit *exec.ExitError
	if errors.As(err, &exit) && exit.ExitCode() == 1 {
		return false, true
	}
	return false, false
}

// validateFeedbackObservationSourceRevDrift rejects the self-invalidating pattern
// where a cycle abandons real work because the checkout HEAD advanced while the
// action ran.
//
// Why: the overseer commits source/control-plane fixes CONCURRENTLY with hunt
// cycles by design, so `git rev-parse HEAD` legitimately differs between an
// action and its paired observation. Two live cycles read that drift as a broken
// command and threw the whole attempt away as outcome=invalid /
// failure_class=invalid-command (a crash-corpus finding audit and a root-victim
// admission scan), which is pure waste: nothing about the target changed.
//
// The gate keys on the STRUCTURED provenance pair source_rev + actual_source_rev,
// never on oracle prose. When the recorded rev is an ancestor of the observed
// rev, the pass simply moved forward in history: the correct move is to re-run
// the oracle on the current checkout, or -- only when the evidence-bearing paths
// actually changed between the two revs -- to record stale-evidence/retry-later,
// which this gate deliberately still allows. A divergent or undecidable pair is
// left alone: that can be a genuinely different checkout.
func validateFeedbackObservationSourceRevDrift(r FeedbackRecord) error {
	if !strings.EqualFold(strings.TrimSpace(r.FailureClass), "invalid-command") {
		return nil
	}
	recorded, ok := feedbackProvenanceValue(r.Provenance, "source_rev")
	if !ok {
		return nil
	}
	actual, ok := feedbackProvenanceValue(r.Provenance, "actual_source_rev")
	if !ok {
		return nil
	}
	recorded = strings.ToLower(strings.TrimSpace(recorded))
	actual = strings.ToLower(strings.TrimSpace(actual))
	if recorded == "" || actual == "" || recorded == actual {
		return nil
	}
	ancestor, decided := feedbackSourceRevAncestry(recorded, actual)
	if !decided || !ancestor {
		return nil
	}
	return fmt.Errorf("feedback observation: source_rev %s is an ancestor of actual_source_rev %s, so the checkout only advanced while the action ran (the overseer commits concurrently); that is expected pass drift, not invalid-command. Re-run the action's oracle on the current checkout, or record -failure-class stale-evidence -next-action retry-later only if the evidence-bearing paths changed (git diff --quiet %s %s -- <evidence paths>)", recorded, actual, recorded, actual)
}
