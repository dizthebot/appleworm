package main

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"runtime/pprof"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/hazcod/appleworm/internal/huntstrategy/learning"
	"github.com/hazcod/appleworm/internal/intelligence"
	"github.com/hazcod/appleworm/internal/ips"
	"github.com/hazcod/appleworm/internal/labresources"
	"github.com/hazcod/appleworm/internal/variantdiff"
)

type yieldNextOptions struct {
	Limit             int
	MinReward         int
	StaleDays         int
	PackageRoot       string
	Autonomous        bool
	feedback          []learning.FeedbackRecord
	bountyFeedback    []learning.FeedbackRecord
	outcomes          []learning.OutcomeEvent
	bountyOutcomes    []learning.OutcomeEvent
	chainOutcomes     []learning.OutcomeEvent
	findings          []learning.Finding
	openEscalations   []learning.Escalation
	walledEscalations []learning.Escalation
	recoveredHardware map[string]bool
	ledgersLoaded     bool
	newestBuild       string
}

type yieldNextProducer struct {
	name string
	fn   func(yieldNextOptions) []yieldNextItem
}

type yieldNextProducerResult struct {
	items   []yieldNextItem
	elapsed time.Duration
}

const yieldNextProducerWorkers = 4
const autonomousYieldNextProducerDeadline = 120 * time.Second

func autonomousYieldNextProducerDeadlineForEnv() time.Duration {
	raw := strings.TrimSpace(os.Getenv("APPLEWORM_YIELD_NEXT_DEADLINE_MS"))
	if raw == "" {
		return autonomousYieldNextProducerDeadline
	}
	ms, err := strconv.Atoi(raw)
	if err != nil || ms <= 0 {
		return autonomousYieldNextProducerDeadline
	}
	return time.Duration(ms) * time.Millisecond
}

// yieldNextProducerTailPriority is the deadline run-order priority every
// producer NOT explicitly ranked in yieldNextProducerDeadlinePriority falls
// into. Under the shared worker/deadline budget the ranked producers saturate
// every worker, so a fixed-order tail is permanently starved (the same
// chain-bridge / capability-opportunity / synthesis lanes never run, cycle
// after cycle). yieldNextProducerRunOrder promotes one rotating tail producer
// into the window each invocation so no unranked lane can starve forever.
const yieldNextProducerTailPriority = 50

// yieldNextProducerPromotedTailPriority places the rotating promoted tail
// producer alongside the concrete CVE producers (priority 4) so it actually
// wins a worker within the deadline. It stays behind packages/quarantine/
// conversion so draining concrete work is never displaced.
const yieldNextProducerPromotedTailPriority = 4

func runYieldNextProducers(opts yieldNextOptions, producers []yieldNextProducer, workers int) []yieldNextItem {
	return runYieldNextProducersWithDeadline(opts, producers, workers, 0)
}

func runYieldNextProducersWithDeadline(opts yieldNextOptions, producers []yieldNextProducer, workers int, deadline time.Duration) []yieldNextItem {
	return runYieldNextProducersWithDeadlineRotated(opts, producers, workers, deadline, 0)
}

func runYieldNextProducersWithDeadlineRotated(opts yieldNextOptions, producers []yieldNextProducer, workers int, deadline time.Duration, rotation int) []yieldNextItem {
	if len(producers) == 0 {
		return nil
	}
	if workers < 1 {
		workers = 1
	}
	if workers > len(producers) {
		workers = len(producers)
	}
	results := make([]yieldNextProducerResult, len(producers))
	completed := make([]bool, len(producers))
	jobs := make(chan int, len(producers))
	for _, i := range yieldNextProducerRunOrder(producers, deadline, rotation) {
		jobs <- i
	}
	close(jobs)
	type producerCompletion struct {
		index  int
		result yieldNextProducerResult
	}
	resultCh := make(chan producerCompletion, len(producers))
	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				t0 := time.Now()
				resultCh <- producerCompletion{
					index:  i,
					result: yieldNextProducerResult{items: producers[i].fn(opts), elapsed: time.Since(t0)},
				}
			}
		}()
	}
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()

	remaining := len(producers)
	record := func(got producerCompletion) {
		if got.index < 0 || got.index >= len(producers) || completed[got.index] {
			return
		}
		results[got.index] = got.result
		completed[got.index] = true
		remaining--
	}
	var timeout <-chan time.Time
	var timer *time.Timer
	if deadline > 0 {
		timer = time.NewTimer(deadline)
		timeout = timer.C
		defer timer.Stop()
	}
collect:
	for remaining > 0 {
		select {
		case got := <-resultCh:
			record(got)
		case <-done:
			for remaining > 0 {
				record(<-resultCh)
			}
			break collect
		case <-timeout:
			var pending []string
			for i, ok := range completed {
				if !ok {
					pending = append(pending, producers[i].name)
				}
			}
			if len(pending) > 0 {
				fmt.Fprintf(os.Stderr, "[yield-plan next] producers timed out after %v: %s\n", deadline.Round(time.Millisecond), strings.Join(pending, ","))
			}
			break collect
		}
	}

	var items []yieldNextItem
	for i, result := range results {
		if !completed[i] {
			continue
		}
		items = append(items, result.items...)
		if result.elapsed > 2*time.Second {
			fmt.Fprintf(os.Stderr, "[yield-plan next] producer %s took %v\n", producers[i].name, result.elapsed.Round(time.Millisecond))
		}
	}
	return items
}

func yieldNextProducerRunOrder(producers []yieldNextProducer, deadline time.Duration, rotation int) []int {
	order := make([]int, len(producers))
	for i := range producers {
		order[i] = i
	}
	if deadline <= 0 {
		return order
	}
	// Fairness: pick one producer from the starved tail (everything not
	// explicitly ranked, priority == yieldNextProducerTailPriority) and rotate
	// which one across invocations, so the deadline cannot pin the same
	// unranked lanes at the back forever. This is what keeps chain-bridge,
	// capability-opportunity and the synthesis lanes from going hundreds of
	// cycles without service. Rotation is deterministic given the rotation
	// seed; the command path derives it from the wall clock so consecutive
	// hunt cycles promote different tail lanes and every tail producer gets a
	// window slot within len(tail) invocations.
	var tail []int
	for _, i := range order {
		if yieldNextProducerDeadlinePriority(producers[i].name) == yieldNextProducerTailPriority {
			tail = append(tail, i)
		}
	}
	promoted := -1
	if len(tail) > 0 {
		r := rotation % len(tail)
		if r < 0 {
			r += len(tail)
		}
		promoted = tail[r]
	}
	effPriority := func(idx int) int {
		if idx == promoted {
			return yieldNextProducerPromotedTailPriority
		}
		return yieldNextProducerDeadlinePriority(producers[idx].name)
	}
	sort.SliceStable(order, func(i, j int) bool {
		return effPriority(order[i]) < effPriority(order[j])
	})
	return order
}

func yieldNextProducerDeadlinePriority(name string) int {
	switch name {
	case "packages":
		return 0
	case "quarantine":
		return 1
	case "artifact-to-impact-upgrade", "critical-output-stale", yieldNextFinishingLaneProducer:
		// The finishing lane drains the primitive -> artifact cliff, so it is conversion work and
		// must be started before the advisory tail: left at the tail priority it would be starved
		// under the deadline, which is the failure it exists to fix.
		return 2
	case "feedback", "invalid-command-repairs", "feedback-failure-class-remediation":
		return 3
	case "variant-diff-leads", "apple-cves":
		// These emit concrete CVE/changed-leaf work. Start them before
		// advisory scouts so their bounded scans can finish by the deadline.
		return 4
	case yieldQueueKindFindingAudit, "ignored-audit", "crash-corpus-audit":
		return 5
	case "bounty-intel", "reachable-parser-hot-targets", yieldQueueKindZeroClickScout, "approved-research-scouts":
		return 6
	default:
		return 50
	}
}

type yieldNextItem struct {
	Kind          string `json:"kind"`
	HardwareGated bool   `json:"hardware_gated,omitempty"`
	Priority      int    `json:"priority"`
	LeadKey       string `json:"lead_key,omitempty"`
	LeaseKey      string `json:"lease_key,omitempty"`
	ChangedLeaf   string `json:"-"`
	CVEID         string `json:"cve_id,omitempty"`
	CVEProduct    string `json:"cve_product,omitempty"`
	CVEVersion    string `json:"cve_version,omitempty"`
	CVEComponent  string `json:"cve_component,omitempty"`
	CVECategory   string `json:"cve_category,omitempty"`
	// ImpactClass is the TYPED payout-impact class (learning.ImpactClass) derived from typed sources only;
	// empty = unknown = default-open. CriticalReserved marks a row the reserved critical-impact lane
	// promoted into the window. Both let provider_calls / the hunter attribute critical-lane work.
	ImpactClass        string                   `json:"impact_class,omitempty"`
	CriticalReserved   bool                     `json:"critical_reserved,omitempty"`
	CVEAdvisoryURL     string                   `json:"cve_advisory_url,omitempty"`
	CVEReleaseDate     string                   `json:"cve_release_date,omitempty"`
	RelatedLeadKeys    []string                 `json:"related_lead_keys,omitempty"`
	Vicinity           string                   `json:"vicinity,omitempty"`
	CueID              string                   `json:"cue_id,omitempty"`
	PackageDir         string                   `json:"package_dir,omitempty"`
	Stage              string                   `json:"stage,omitempty"`
	DisasmSignatures   []string                 `json:"disasm_signatures,omitempty"`
	VariantAxes        []string                 `json:"variant_axes,omitempty"`
	RewardCeilingUSD   int                      `json:"reward_ceiling_usd,omitempty"`
	ExpectedValue      float64                  `json:"expected_value,omitempty"`
	ChainProbability   float64                  `json:"chain_probability,omitempty"`
	ConfirmationDebt   int                      `json:"confirmation_debt,omitempty"`
	Skill              string                   `json:"skill,omitempty"`
	NextCommand        string                   `json:"next_command"`
	ExecutionIntent    *yieldExecutionIntent    `json:"execution_intent,omitempty"`
	Why                string                   `json:"why"`
	RequiredArtifact   string                   `json:"required_artifact"`
	RejectIf           string                   `json:"reject_if,omitempty"`
	OracleContract     *yieldOracleContract     `json:"oracle_contract,omitempty"`
	ConversionContract *yieldConversionContract `json:"conversion_contract,omitempty"`
	SynthesisDepth     int                      `json:"synthesis_depth,omitempty"`
	SynthesisRoots     []string                 `json:"synthesis_roots,omitempty"`
	Status             string                   `json:"status,omitempty"`
	StatusSubstatus    string                   `json:"status_substatus,omitempty"`
	StatusNote         string                   `json:"status_note,omitempty"`
	HoldExpired        bool                     `json:"hold_expired,omitempty"`
	StopRule           string                   `json:"stop_rule,omitempty"`
	LoopKind           string                   `json:"loop_kind,omitempty"`
	LoopTrigger        string                   `json:"loop_trigger,omitempty"`
	ProgressMarker     string                   `json:"progress_marker,omitempty"`
	BlockerReason      string                   `json:"blocker_reason,omitempty"`
	FailureClass       string                   `json:"failure_class,omitempty"`
	FailureSubtype     string                   `json:"failure_subtype,omitempty"`
	NextAction         string                   `json:"next_action,omitempty"`
	BlockerClass       string                   `json:"blocker_class,omitempty"`
	BlockerCodes       []string                 `json:"blocker_codes,omitempty"`
	Owner              string                   `json:"owner,omitempty"`
	MissingArtifact    string                   `json:"missing_artifact,omitempty"`
	UnlockCondition    string                   `json:"unlock_condition,omitempty"`
	LastFailedStep     string                   `json:"last_failed_step,omitempty"`
	NextUnblockCommand string                   `json:"next_unblock_command,omitempty"`
	// BlockedNextCommand preserves the lane command a blocked row would have
	// served, after the blocker contract promotes the unblock command into
	// NextCommand. Kept so the already-run action stays visible as context
	// without being served as the headline next action.
	BlockedNextCommand string `json:"blocked_next_command,omitempty"`

	// AddendumBasePackage marks a sent-ticket addendum row: the sent package (submissions/<dir>) whose
	// finding a typed-linked escalation has since upgraded. Empty on every other row.
	AddendumBasePackage string `json:"addendum_base_package,omitempty"`
	// NextCommandPivot marks a row whose NextCommand was DELIBERATELY rewritten by
	// a lane-specific no-progress pivot (variant-needs-diff staging repair,
	// chain-compose rotation). Those pivots already replace the already-run lane
	// command with a delta-producing action, so the generic blocker-contract
	// promotion must not clobber them with the coarser unblock command.
	NextCommandPivot bool `json:"next_command_pivot,omitempty"`
	// CheapFilterSatisfied is the TYPED result of the PRODUCER's own deterministic evaluation of
	// the mechanical precondition its CheapFilter prose describes. nil => not deterministically
	// evaluable (judgment lead) or not evaluated => PROCEED (default-OPEN). true => precondition
	// holds, real work exists => PROCEED. false => precondition already cleared, the model cycle
	// would be wasted => the orchestrator SKIPS + SURFACES the row (DeterministicSkipReason says
	// why). Set ONLY from state the producer already read to build the row; never a hand-kept
	// lead whitelist. Evaluation lives in the Go producer (owns the ledgers) so the mjs consumer
	// re-implements no ledger logic -> single source of truth, no Go/mjs drift.
	CheapFilterSatisfied    *bool    `json:"cheap_filter_satisfied,omitempty"`
	DeterministicSkipReason string   `json:"deterministic_skip_reason,omitempty"`
	Blockers                []string `json:"blockers,omitempty"`
	// FinishMe is the TYPED marker of a finishing-lane row (yieldNextFromFinishingLane): an OPEN
	// escalation parked at the primitive rung with a typed runtime-positive signal and NO
	// distinct-victim Gate-0 artifact yet. Ranking and scoring read this field, never the Why text.
	// FinishVictim is the typed candidate victim (ExploitStage.NextConsumer, else the component
	// class, else the boundary); empty means the victim still has to be identified.
	FinishMe     bool   `json:"finish_me,omitempty"`
	FinishVictim string `json:"finish_victim,omitempty"`
	// CandidateVictim / BoundaryKind are the #3 distinct-victim ENTRY signal (candidateVictimFamily):
	// the typed distinct victim + boundary a lead would cross, derived from its STRUCTURED component
	// family at lead creation and scored at SELECTION in both scorers so a lead that names a reachable
	// distinct victim across a real boundary outranks one that does not. Empty = no known victim family
	// (no boost, never a penalty). The property every realized Apple win shares.
	CandidateVictim string `json:"candidate_victim,omitempty"`
	BoundaryKind    string `json:"boundary_kind,omitempty"`
}

type yieldExecutionIntent struct {
	Kind                    string                         `json:"kind"`
	LeadKey                 string                         `json:"lead_key,omitempty"`
	AppleCVEVariantDiff     *appleCVEVariantDiffIntent     `json:"apple_cve_variant_diff,omitempty"`
	AppleCVEVariantTriage   *appleCVEVariantTriageIntent   `json:"apple_cve_variant_triage,omitempty"`
	AppleCVEVariantMutation *appleCVEVariantMutationIntent `json:"apple_cve_variant_mutation,omitempty"`
}

type appleCVEVariantDiffIntent struct {
	LeadKey         string   `json:"lead_key"`
	Artifact        string   `json:"artifact"`
	ExpectedLeaf    string   `json:"expected_leaf,omitempty"`
	Kernel          bool     `json:"kernel,omitempty"`
	Platform        string   `json:"platform,omitempty"`
	OldVersion      string   `json:"old_version"`
	NewVersion      string   `json:"new_version"`
	OldBuild        string   `json:"old_build"`
	NewBuild        string   `json:"new_build"`
	OldCache        string   `json:"old_cache"`
	NewCache        string   `json:"new_cache"`
	Images          []string `json:"images"`
	TargetSymbols   []string `json:"target_symbols,omitempty"`
	WorkDir         string   `json:"work_dir"`
	MaxLeads        int      `json:"max_leads"`
	Top             int      `json:"top"`
	TimeoutSeconds  int      `json:"timeout_seconds"`
	DeadlineSeconds int      `json:"deadline_seconds"`
}

type appleCVEVariantTriageIntent struct {
	LeadKey          string   `json:"lead_key"`
	SourceEvidence   string   `json:"source_evidence"`
	TriageArtifact   string   `json:"triage_artifact"`
	StatusSubstatus  string   `json:"status_substatus"`
	StatusReason     string   `json:"status_reason"`
	TargetImages     []string `json:"target_images,omitempty"`
	MaxEvidenceBytes int      `json:"max_evidence_bytes"`
}

const appleCVEVariantTriageInlineEvidenceRef = "inline:diff_evidence"

type appleCVEVariantMutationIntent struct {
	LeadKey              string   `json:"lead_key"`
	SourceArtifact       string   `json:"source_artifact"`
	MutationPlanArtifact string   `json:"mutation_plan_artifact"`
	Target               string   `json:"target,omitempty"`
	Input                string   `json:"input,omitempty"`
	Boundary             string   `json:"boundary,omitempty"`
	Provenance           string   `json:"provenance,omitempty"`
	PreviousOracleResult string   `json:"previous_oracle_result,omitempty"`
	TargetImages         []string `json:"target_images,omitempty"`
	MaxArtifactBytes     int      `json:"max_artifact_bytes"`
}

type yieldConversionContract struct {
	ChangedLeaf    string `json:"changed_leaf,omitempty"`
	PatternKind    string `json:"pattern_kind,omitempty"`
	TrustedField   string `json:"trusted_field,omitempty"`
	VariantScope   string `json:"variant_scope,omitempty"`
	Consumer       string `json:"consumer,omitempty"`
	InputShape     string `json:"input_shape,omitempty"`
	TriggerCommand string `json:"trigger_command,omitempty"`
	Observer       string `json:"observer,omitempty"`
	RejectIf       string `json:"reject_if,omitempty"`
}

type yieldOracleContract struct {
	Kind             string   `json:"kind"`
	Target           string   `json:"target,omitempty"`
	RequiredArtifact string   `json:"required_artifact,omitempty"`
	RejectIf         string   `json:"reject_if,omitempty"`
	Oracle           string   `json:"oracle"`
	Metric           string   `json:"metric"`
	SatisfiedBy      []string `json:"satisfied_by,omitempty"`
	HardWallFields   []string `json:"hard_wall_fields,omitempty"`
}

type highRewardBountyNoProgressBlocker struct {
	LeadKey        string
	Reward         int
	Reason         string
	Class          bountyNoProgressClass
	FailureClass   string
	FailureSubtype string
	NextAction     string
}

var feedbackRecordsForYieldNext = learning.FeedbackRecords
var outcomeEventsForYieldNext = learning.RecentOutcomeEvents
var escalationsForYieldNext = learning.ListEscalations
var tartVerificationAvailableForYieldNext = defaultTartVerificationAvailableForYieldNext
var localCheckoutDisabledForYieldNext = localCheckoutDisabled
var hostOSForYieldNext = readDoctorHostOS

func yieldNextNestedFetchCommand() string {
	return fmt.Sprintf("./bin/appleworm-mem yield-plan next -json -n %d", yieldNextNestedFetchLimit)
}

const (
	yieldNextFeedbackWindow       = 250
	yieldNextBountyHistoryWindow  = 0 // all feedback rows; proof-quality walls must not age out by ledger churn
	yieldNextOutcomeWindow        = 2000
	yieldNextNestedFetchLimit     = 20
	findingAuditLeadKey           = "finding-audit:needs-audit-backlog"
	ignoredAuditLeadKey           = "finding-audit:ignored-submission-reaudit"
	crashAuditLeadKey             = "finding-audit:crash-corpus-reaudit"
	ignoredAuditSpotcheckLeadKey  = "finding-audit:ignored-submission-spotcheck"
	crashAuditSpotcheckLeadKey    = "finding-audit:crash-corpus-spotcheck"
	yieldNextQueueRecoveryLeadKey = "queue-recovery:fresh-primitive-discovery"
	// yieldNextQueueRecoveryStuckThreshold: once the recovery lane's own escalation has made no
	// progress for this many attempts, it is proven ineffective and must stop force-prepending
	// itself above the capability-opportunity / blocker-unlock lanes it was starving. 2x the
	// escalation stale threshold (learning.staleAttemptThreshold == 8) so a genuinely fresh
	// recovery lane keeps the front until it is unambiguously stuck.
	yieldNextQueueRecoveryStuckThreshold = 16
	// yieldNextQueueRecoveryStuckPriority: demoted priority a stuck recovery lane is inserted at
	// (with its aspirational reward ceiling zeroed) so a live capability-opportunity row
	// (Priority + kind bonus ~= 166) reliably outranks it and takes the front.
	yieldNextQueueRecoveryStuckPriority = 60
	findingAuditRecentServiceWindow     = 80
	auditSpotcheckFreshness             = 24 * time.Hour

	feedbackInfraLongWindow              = 250
	feedbackInfraFreshWindow             = 80
	feedbackInfraWatchThreshold          = 0.20
	feedbackInfraBlockThreshold          = 0.50
	feedbackInfraSustainedThreshold      = 0.35
	feedbackInfraSustainedFreshThreshold = 0.30
	feedbackInfraMinObservations         = 5
	feedbackInfraFreshObservations       = 5
	chainLaneClusterMinRows              = 4
)

func cmdYieldNext(args []string) {
	fs := flag.NewFlagSet("yield-plan next", flag.ExitOnError)
	limit := fs.Int("n", 10, "maximum opportunity rows")
	minReward := fs.Int("min-reward", 100000, "minimum reward ceiling for public-intel leads")
	staleDays := fs.Int("stale-days", 3, "days without stage advancement before stale alert")
	packageRoot := fs.String("package-root", "submissions", "submission package root to scan; empty disables")
	autonomous := fs.Bool("autonomous", false, "hide human-only handoff rows such as submit-ready portal uploads")
	jsonOut := fs.Bool("json", false, "emit JSON")
	healthProbe := fs.Bool("health-probe", false, "validate command flags and JSON output without scanning queue producers")
	cpuProfile := fs.String("cpuprofile", "", "write cpu profile to file (debug only)")
	_ = fs.Parse(args)
	if *healthProbe {
		if !*jsonOut {
			fmt.Fprintln(os.Stderr, "yield-plan next: -health-probe requires -json")
			os.Exit(2)
		}
		emitJSON([]yieldNextItem{})
		return
	}

	// Hard guard: the runner and hunters must never ask for an unbounded autonomous/json
	// queue scan. Keep this aligned with the scheduler/metrics deep-scan window so
	// artifact-producing rows behind administrative preconditions remain visible.
	const maxAutonomousLimit = 300
	if (*autonomous || *jsonOut) && *limit > maxAutonomousLimit {
		fmt.Fprintf(os.Stderr, "[yield-plan next] clamping -n %d to %d (autonomous/json hard cap)\n", *limit, maxAutonomousLimit)
		*limit = maxAutonomousLimit
	}

	if *cpuProfile != "" {
		f, err := os.Create(*cpuProfile)
		if err != nil {
			fmt.Fprintf(os.Stderr, "yield-plan next: cpuprofile: %v\n", err)
			os.Exit(2)
		}
		defer f.Close()
		_ = pprof.StartCPUProfile(f)
		defer pprof.StopCPUProfile()
	}

	items := yieldNextItems(yieldNextOptions{
		Limit:       *limit,
		MinReward:   *minReward,
		StaleDays:   *staleDays,
		PackageRoot: *packageRoot,
		Autonomous:  *autonomous,
	})
	if *jsonOut {
		emitJSON(items)
		return
	}
	printYieldNextItems(items)
}

func yieldNextItems(opts yieldNextOptions) []yieldNextItem {
	if opts.MinReward <= 0 {
		opts.MinReward = 100000
	}
	if opts.StaleDays <= 0 {
		opts.StaleDays = 3
	}
	// Yield producers share the same cooldown oracle. Load its large ledgers once
	// per command so adding another producer cannot multiply full-ledger scans.
	opts = opts.withLedgers()

	producers := []yieldNextProducer{
		{"apple-cves", func(o yieldNextOptions) []yieldNextItem { return yieldNextFromAppleCVEs(o) }},
		{"self-audit", func(yieldNextOptions) []yieldNextItem { return yieldNextFromSelfAudit() }},
		{"parser-audit-backlog", func(yieldNextOptions) []yieldNextItem { return yieldNextFromParserAuditBacklog() }},
		{yieldQueueKindChainSynthesis, func(o yieldNextOptions) []yieldNextItem { return yieldNextFromChainSynthesis(o) }},
		{"chain-bridges", func(o yieldNextOptions) []yieldNextItem { return yieldNextFromChainBridges(o) }},
		{yieldQueueKindChainCompose, func(o yieldNextOptions) []yieldNextItem { return yieldNextFromChainCompose(o) }},
		{"chain", func(o yieldNextOptions) []yieldNextItem { return yieldNextFromChain(o) }},
		{yieldQueueKindConversionPressure, func(o yieldNextOptions) []yieldNextItem { return yieldNextFromConversionPressure(o) }},
		{yieldNextFinishingLaneProducer, func(o yieldNextOptions) []yieldNextItem { return yieldNextFromFinishingLane(o) }},
		{yieldQueueKindHardwareSynthesis, func(o yieldNextOptions) []yieldNextItem { return yieldNextFromHardwareSynthesis(o) }},
		{"lead-manifests", func(o yieldNextOptions) []yieldNextItem { return yieldNextFromLeadManifests(o) }},
		{"webkit-sanitizer-leads", func(o yieldNextOptions) []yieldNextItem { return yieldNextFromWebKitSanitizerLeads(o) }},
		{"webkit-pattern-seeds", func(o yieldNextOptions) []yieldNextItem {
			if !o.Autonomous {
				return nil
			}
			return yieldNextFromWebKitPatternSeeds(o)
		}},
		{"variant-diff-leads", func(o yieldNextOptions) []yieldNextItem { return yieldNextFromVariantDiffLeads(o) }},
		{"memunsafe-radar", func(o yieldNextOptions) []yieldNextItem { return yieldNextFromMemunsafeRadar(o) }},
		{"static-leads", func(o yieldNextOptions) []yieldNextItem { return yieldNextFromStaticLeads(o) }},
		{"packages", func(o yieldNextOptions) []yieldNextItem { return yieldNextFromPackages(o) }},
		{"quarantine", func(o yieldNextOptions) []yieldNextItem { return yieldNextFromQuarantine(o) }},
		{"feedback", func(o yieldNextOptions) []yieldNextItem { return yieldNextFromFeedback(o) }},
		{"invalid-command-repairs", func(o yieldNextOptions) []yieldNextItem { return yieldNextFromInvalidCommandRepairs(o) }},
		{"artifact-to-impact-upgrade", func(o yieldNextOptions) []yieldNextItem { return yieldNextFromArtifactToImpactUpgrade(o) }},
		{"critical-output-stale", func(o yieldNextOptions) []yieldNextItem { return yieldNextFromCriticalOutputStale(o) }},
		{"feedback-failure-class-remediation", func(o yieldNextOptions) []yieldNextItem { return yieldNextFromFeedbackFailureClassRemediation(o) }},
		{yieldQueueKindFindingAudit, func(o yieldNextOptions) []yieldNextItem { return yieldNextFromFindingAudit(o) }},
		{"ignored-audit", func(o yieldNextOptions) []yieldNextItem { return yieldNextFromIgnoredAudit(o) }},
		{"crash-corpus-audit", func(o yieldNextOptions) []yieldNextItem { return yieldNextFromCrashCorpusAudit(o) }},
		{"bounty-intel", func(o yieldNextOptions) []yieldNextItem { return yieldNextFromBountyIntel(o) }},
		{"reachable-parser-hot-targets", func(o yieldNextOptions) []yieldNextItem { return yieldNextFromReachableParserHotTargets(o) }},
		{yieldQueueKindZeroClickScout, func(o yieldNextOptions) []yieldNextItem { return yieldNextFromZeroClickScouts(o) }},
		{"approved-research-scouts", func(o yieldNextOptions) []yieldNextItem { return yieldNextFromApprovedResearchScouts(o) }},
	}
	// Discovery backlog gate: while the open queue is mostly leads nobody has attempted, withhold
	// the lanes whose job is to mint MORE leads. Conversion/packaging/repair lanes always run --
	// draining the backlog is the point. See discovery_backlog_gate.go for the measured rationale.
	backlog := DiscoveryBacklogFromEscalations(learning.ListEscalations("open"), len(learning.ListEscalations("captured")), time.Now())
	discoveryFrozen, discoveryFreezeWhy := DiscoveryFrozen(backlog)
	if discoveryFrozen {
		fmt.Fprintf(os.Stderr, "[yield-plan next] %s\n", discoveryFreezeWhy)
	}
	// The freeze above only stops the backlog growing. The same census sizes the finishing lane
	// (yieldNextFromFinishingLane) that actually drains it, so say so when the cliff is large.
	if backlog.PrimitiveArtifactCliff() {
		fmt.Fprintf(os.Stderr, "[yield-plan next] primitive->artifact cliff (%s): finishing lane emits up to %d finish-me rows\n", backlog.FunnelSummary(), backlog.FinishingLaneRows())
	}

	producerDeadline := time.Duration(0)
	if opts.Autonomous {
		producerDeadline = autonomousYieldNextProducerDeadlineForEnv()
	}
	// Rotate the promoted tail lane across cycles. Wall-clock seconds change
	// between consecutive hunt cycles, so each cycle promotes a different
	// starved tail producer; over len(tail) cycles every one gets a slot.
	tailRotation := int(time.Now().Unix())
	items := runYieldNextProducersWithDeadlineRotated(opts, producers, yieldNextProducerWorkers, producerDeadline, tailRotation)
	if discoveryFrozen {
		kept := items[:0]
		for _, it := range items {
			if SuppressDiscoveryKind(it.Kind, true) {
				continue
			}
			kept = append(kept, it)
		}
		items = kept
	}
	items = filterBlockedPackageReadyItems(items)
	if opts.Autonomous {
		items = filterAutonomousYieldItems(items)
		items = annotateTartVerificationBlockedItems(items)
	}
	items = annotateYieldNextStructuralContracts(items)
	items = annotateYieldImpactClass(items, criticalImpactEscalationIndex(opts.openEscalations, opts.outcomes))
	if opts.Autonomous {
		items = append(items, yieldNextBlockerUnlockItems(items, feedbackRecordsForYieldNext(0))...)
		items = filterAutonomousBlockedProducerRows(items)
	}
	t0 := time.Now()
	items = attachYieldOracleContracts(items)
	if d := time.Since(t0); d > 2*time.Second {
		fmt.Fprintf(os.Stderr, "[yield-plan next] attach-oracles took %v\n", d.Round(time.Millisecond))
	}
	t0 = time.Now()
	sortYieldNextItems(items)
	items = dedupeYieldNextItems(items)
	if d := time.Since(t0); d > 2*time.Second {
		fmt.Fprintf(os.Stderr, "[yield-plan next] sort+dedupe took %v\n", d.Round(time.Millisecond))
	}
	if opts.Autonomous && cloudCapModeActive() {
		items = applyCloudCapModeShaping(items)
	}
	t0 = time.Now()
	items = diversifyYieldNextItems(items, opts.Limit)
	if d := time.Since(t0); d > 2*time.Second {
		fmt.Fprintf(os.Stderr, "[yield-plan next] diversify took %v\n", d.Round(time.Millisecond))
	}
	items = reserveCriticalImpactSlots(items, opts.Limit, criticalImpactSharePct(), buildCriticalImpactGates(opts))
	if opts.Autonomous {
		items = prependYieldNextAllBlockedQueueRecovery(items)
	}
	if opts.Limit > 0 && len(items) > opts.Limit {
		return items[:opts.Limit]
	}
	return items
}

func findingAuditFeedbackActionCommand(lead, target, input, resolutionKey, cheapFilter, oracle, expectedArtifact, followup string) string {
	stopRule := expectedArtifact + "; pair observation with deterministic classification before closing the action"
	parts := []string{
		"./bin/appleworm-mem feedback action",
		"-lead " + shellQuote(lead),
		"-action-type package",
		"-boundary " + shellQuote("APPLEWORM finding/package audit queue -> deterministic package status"),
		"-target " + shellQuote(target),
		"-input " + shellQuote(input),
		"-cheap-filter " + shellQuote(cheapFilter),
	}
	if resolutionKey != "" {
		parts = append(parts, "-resolution-key "+shellQuote(resolutionKey))
	}
	parts = append(parts,
		"-oracle "+shellQuote(oracle),
		"-expected-artifact "+shellQuote(expectedArtifact),
		"-stop-rule "+shellQuote(stopRule),
		`-provenance "source_rev=$(git rev-parse HEAD 2>/dev/null || echo UNKNOWN);target_build=control-plane;input_sha256=NONE"`,
	)
	command := strings.Join(parts, " ")
	if followup != "" {
		command += " && " + followup
	}
	return command
}

func yieldNextFromFindingAudit(opts yieldNextOptions) []yieldNextItem {
	opts = opts.withLedgers()
	findings := learning.ConfirmedFindings()
	stats := learning.NeedsAuditStatsForFindings(findings)
	if stats.UnresolvedRows == 0 {
		return nil
	}
	nonAuditPackages := learning.NonAuditFindingPackageStatusStats(findings)
	active := nonAuditPackages.ActiveRows
	awaitingAppleOutcome := nonAuditPackages.AwaitingAppleOutcomeRows
	pathSummary := stats.UnresolvedPathSummary(5)
	if pathSummary == "" {
		pathSummary = "data/learning/needs_audit.jsonl"
	}
	priority := minInt(235, 180+minInt(40, stats.UnresolvedRows)+minInt(15, stats.MatchedUnresolvedFindingRows))
	status := "needs-audit-backlog"
	statusNote := fmt.Sprintf("%d unresolved audit row(s), %d resolved, %d unresolved overlap raw finding candidate row(s), %d active package-decision row(s), %d sent awaiting Apple outcome", stats.UnresolvedRows, stats.ResolvedRows, stats.MatchedUnresolvedFindingRows, active, awaitingAppleOutcome)
	whySuffix := ""
	if detail, ok := findingAuditRecentService(opts.feedback); ok {
		priority = minInt(priority, 105+minInt(35, stats.UnresolvedRows/2))
		status = "recently-serviced"
		statusNote = detail
		whySuffix = "; recently serviced (" + detail + "), rotate high-reward recovery before more audit backlog"
	}
	input := fmt.Sprintf("needs_audit=%d unresolved=%d resolved=%d overlap_findings=%d unresolved_overlap_findings=%d non_audit_rows=%d non_audit_inactive=%d active_package_decision=%d awaiting_apple_outcome=%d latest_unresolved=%s", stats.Total, stats.UnresolvedRows, stats.ResolvedRows, stats.MatchedFindingRows, stats.MatchedUnresolvedFindingRows, nonAuditPackages.TotalNonAuditRows, nonAuditPackages.InactiveRows, active, awaitingAppleOutcome, pathSummary)
	cheapFilter := "data/learning/needs_audit.jsonl has unresolved rows; check each recorded package path for existence before choosing the audit action"
	// A recorded path can be absent after a package is moved or retired, just as
	// runner/notify.mjs can record a blank path before materialization. Neither
	// case has a package directory to stamp; both need the typed disposition exit.
	oracle := "classify the latest unresolved needs_audit rows using package and archive evidence; write PACKAGE_STATUS.json for an existing package directory, or use 'appleworm-mem needs-audit disposition -unix N -surface S -strategy T -disposition " + strings.Join(learning.NeedsAuditTerminalDispositions(), "|") + "' for a blank path or missing package directory; write a paired observation"
	expected := "audit note with evidence and classification, plus PACKAGE_STATUS for an existing package or typed disposition for a blank/missing package"
	return []yieldNextItem{{
		Kind:             yieldQueueKindFindingAudit,
		Priority:         priority,
		LeadKey:          findingAuditLeadKey,
		Stage:            "candidate-audit",
		Skill:            "feedback-loop-optimizer",
		NextCommand:      findingAuditFeedbackActionCommand(findingAuditLeadKey, "needs_audit unresolved finding candidate backlog", input, "", cheapFilter, oracle, expected, "./bin/appleworm-mem needs-audit list -unresolved"),
		Why:              fmt.Sprintf("finding candidate ledger has audit/reject overlap: %s; raw findings rows must not masquerade as Slack-visible confirmed bugs%s", stats.Detail(3, 3), whySuffix),
		RequiredArtifact: "bounded audit artifact naming latest unresolved needs_audit rows reviewed, each row classified with evidence, with PACKAGE_STATUS.json for an existing package directory and 'appleworm-mem needs-audit disposition' for a blank path or missing package directory, plus a feedback observation, so the backlog count shrinks",
		RejectIf:         "cycle only repeats counts or tails needs_audit without classifying rows and recording the result in structured PACKAGE_STATUS.json / needs-audit disposition / feedback; a recorded path whose package directory is missing must be classified from surviving evidence, never stamped as an existing package",
		Status:           status,
		StatusNote:       statusNote,
	}}
}

func yieldNextFromIgnoredAudit(opts yieldNextOptions) []yieldNextItem {
	opts = opts.withLedgers()
	audit := learning.AuditIgnoredSubmissions(250)
	if audit.Suspicious == 0 {
		return yieldNextFromIgnoredAuditSpotcheck(opts, audit)
	}
	priority := minInt(230, 175+minInt(45, audit.Suspicious*3))
	status := "ignored-submission-reaudit"
	statusNote := audit.Detail(5)
	whySuffix := ""
	resolutionKey := audit.ResolutionKey()
	if detail, ok := ignoredAuditRecentService(opts.feedback, resolutionKey); ok {
		priority = minInt(priority, 105+minInt(35, audit.Suspicious))
		status = "recently-serviced"
		statusNote = detail
		whySuffix = "; recently serviced (" + detail + "), rotate high-reward recovery before more ignored-row audit"
	}
	input := fmt.Sprintf("ignored_rows=%d suspicious=%d sample=%s", audit.Total, audit.Suspicious, audit.Detail(5))
	cheapFilter := "ignored-audit reports suspicious rows and resolution_key matches the current ignored_submissions audit summary"
	oracle := "LLM may steer evidence replay and rank next deterministic checks, but must not decide final validity alone; run ./bin/appleworm-mem ignored-audit -n 250 -json; classify each suspicious row as invalid-Gate0, duplicate-sent, duplicate-suppressed, chain-only, reopened-hold, or reopened-escalation using IPS/package/evidence artifacts; for every classified row run ./bin/appleworm-mem ignored-audit record -unix <row> -lead <lead> -disposition <disp> -note <deterministic evidence>; then pair observation with the same resolution-key"
	expected := "ignored_submissions_audit.jsonl row plus paired feedback observation naming ignored row unix/lead and final classification plus any PACKAGE_STATUS/needs_audit/escalate update"
	return []yieldNextItem{{
		Kind:             yieldQueueKindFindingAudit,
		Priority:         priority,
		LeadKey:          ignoredAuditLeadKey,
		Stage:            "candidate-audit",
		Skill:            "feedback-loop-optimizer",
		NextCommand:      findingAuditFeedbackActionCommand(ignoredAuditLeadKey, "ignored_submissions suspicious downgrade rows", input, resolutionKey, cheapFilter, oracle, expected, "./bin/appleworm-mem ignored-audit -n 25"),
		Why:              fmt.Sprintf("ignored_submissions has evidence-backed or PAC-HOLD downgrade rows: %s; ignored counters must not bury real conversion opportunities%s", audit.Detail(5), whySuffix),
		RequiredArtifact: "bounded ignored-submission re-audit artifact naming row unix/lead, deterministic evidence checked, ignored-audit record disposition written, and final state: invalid-Gate0, duplicate-sent, duplicate-suppressed, chain-only, reopened-HOLD, or reopened-escalation with paired feedback observation carrying the current resolution-key",
		RejectIf:         "cycle only repeats ignored counts or asks LLM to decide validity without checking evidence paths, IPS verdicts, package status, writing ignored-audit record, and recording structured observation with matching resolution-key",
		OracleContract: &yieldOracleContract{
			Kind:             "llm-steered-deterministic-audit",
			Target:           "ignored_submissions suspicious downgrade rows",
			RequiredArtifact: "ignored_submissions_audit.jsonl disposition row plus paired feedback observation for each resolved suspicious row carrying resolution_key=" + resolutionKey,
			RejectIf:         "LLM-only validity decision, missing evidence path/IPS/package-status check, or no ignored-audit record",
			Oracle:           "LLM may steer replay order, hypotheses, and next checks; deterministic IPS parsing, package ledgers, evidence files, and Gate-0 boundary rules own the final disposition.",
			Metric:           "suspicious ignored rows monotonically decrease only when a structured resolution record exists, otherwise they remain visible in ignored-audit",
			SatisfiedBy: []string{
				"ignored-audit record disposition with deterministic note",
				"needs_audit/escalation reopen artifact plus resolution record",
				"paired feedback observation naming unix/lead and final state",
			},
		},
		Status:     status,
		StatusNote: statusNote,
	}}
}

func yieldNextFromIgnoredAuditSpotcheck(opts yieldNextOptions, audit learning.IgnoredSubmissionAuditSummary) []yieldNextItem {
	if audit.Total == 0 || audit.Resolved == 0 {
		return nil
	}
	resolutionKey := ignoredAuditCleanSpotcheckResolutionKey(audit)
	if _, ok := auditSpotcheckRecentService(opts.auditSpotcheckFeedback(), ignoredAuditSpotcheckLeadKey, resolutionKey); ok {
		return nil
	}
	input := fmt.Sprintf("ignored_rows=%d suspicious=0 resolved=%d detail=%s", audit.Total, audit.Resolved, audit.Detail(5))
	cheapFilter := "ignored-audit reports suspicious=0 with resolved rows available for spot-check and resolution_key matches current audit summary"
	oracle := "LLM should choose the most questionable resolved/downgraded row from ignored-list plus ignored_submissions_audit ledger and steer deterministic replay; final state must still use evidence paths, IPS/package ledgers, Gate-0 boundary, and package/escalation records; if the prior downgrade was wrong, reopen HOLD/escalation and record the deterministic correction, otherwise pair a no-change observation naming the row checked"
	expected := "paired feedback observation naming unix/lead checked and deterministic reason; if wrong, ignored-audit record plus needs_audit/escalation/package update"
	return []yieldNextItem{{
		Kind:             yieldQueueKindFindingAudit,
		Priority:         72,
		LeadKey:          ignoredAuditSpotcheckLeadKey,
		Stage:            "candidate-audit",
		Skill:            "feedback-loop-optimizer",
		NextCommand:      findingAuditFeedbackActionCommand(ignoredAuditSpotcheckLeadKey, "spot-check resolved ignored_submissions downgrade rows", input, resolutionKey, cheapFilter, oracle, expected, "./bin/appleworm-mem ignored-list -n 80 && ./bin/appleworm-mem ignored-audit -n 250 -json && (tail -n 80 data/learning/ignored_submissions_audit.jsonl 2>/dev/null || true)"),
		Why:              fmt.Sprintf("ignored_submissions audit is currently clean but has %d resolved downgrade row(s); run an LLM-steered spot-check so real findings cannot stay buried behind old ignore decisions", audit.Resolved),
		RequiredArtifact: "spot-check observation naming unix/lead reviewed, evidence path and deterministic Gate-0/package checks performed, with reopen/escalation/package update if the prior ignore was wrong",
		RejectIf:         "LLM-only validity decision, no concrete row named, no evidence/IPS/package-ledger check, or no paired feedback observation with current resolution-key",
		OracleContract: &yieldOracleContract{
			Kind:             "llm-steered-deterministic-audit-spotcheck",
			Target:           "resolved ignored_submissions downgrade rows",
			RequiredArtifact: "paired feedback observation carrying resolution_key=" + resolutionKey + " and naming the ignored row checked",
			RejectIf:         "LLM-only validity decision, missing evidence path/IPS/package-status check, or no row-specific observation",
			Oracle:           "LLM ranks the weakest prior downgrade and proposes replay checks; deterministic evidence files, package ledgers, IPS parsing, and Gate-0 boundary rules own final disposition.",
			Metric:           "clean ignored audit remains clean only after periodic row-specific spot-check observations; wrong downgrades become reopened HOLD/escalation rows",
			SatisfiedBy: []string{
				"paired feedback observation naming unix/lead and no-change reason",
				"ignored-audit/escalation/package correction if prior downgrade was wrong",
			},
		},
		Status:     "clean-spotcheck",
		StatusNote: audit.Detail(5),
	}}
}

func yieldNextFromCrashCorpusAudit(opts yieldNextOptions) []yieldNextItem {
	opts = opts.withLedgers()
	audit := learning.AuditCrashCorpus(learning.CrashCorpusAuditOptions{Limit: 50})
	if audit.Suspicious == 0 {
		return yieldNextFromCrashCorpusAuditSpotcheck(opts, audit)
	}
	priority := minInt(225, 170+minInt(45, audit.Suspicious*2))
	status := "crash-corpus-reaudit"
	statusNote := audit.Detail(5)
	whySuffix := ""
	resolutionKey := audit.ResolutionKey()
	if detail, ok := crashAuditRecentService(opts.feedback, resolutionKey); ok {
		priority = minInt(priority, 105+minInt(35, audit.Suspicious))
		status = "recently-serviced"
		statusNote = detail
		whySuffix = "; recently serviced (" + detail + "), rotate high-reward recovery before more crash-corpus audit"
	}
	input := fmt.Sprintf("crash_files=%d scanned=%d suspicious_signatures=%d sample=%s", audit.Total, audit.Scanned, audit.Suspicious, audit.Detail(5))
	return []yieldNextItem{{
		Kind:     yieldQueueKindFindingAudit,
		Priority: priority,
		LeadKey:  crashAuditLeadKey,
		Stage:    "candidate-audit",
		Skill:    "feedback-loop-optimizer",
		NextCommand: findingAuditFeedbackActionCommand(
			"finding-audit:crash-corpus-reaudit",
			"raw crash corpus unresolved Apple victim signatures",
			input,
			resolutionKey,
			"run crash-audit summary and confirm suspicious signatures remain unresolved before opening IPS evidence",
			"LLM may rank crash signatures and choose evidence replay order, but final classification must use ./bin/appleworm-mem crash-audit -json plus deterministic IPS verdict, procPath/Gate-0 boundary, PACKAGE_STATUS/submitted-surface ledgers, and concrete evidence files; for each resolved row run ./bin/appleworm-mem crash-audit record -row-key <key> -disposition <disp> -note <deterministic evidence>; pair observation same resolution-key",
			"crash_corpus_audit.jsonl disposition row plus paired feedback observation naming row_key/proc/verdict final classification plus any PACKAGE_STATUS/needs_audit/escalate update",
			"./bin/appleworm-mem crash-audit -n 25",
		),
		Why:              fmt.Sprintf("raw crash corpus has unresolved Apple-victim write/PAC/mitigation crash signatures: %s; crash dumps must not disappear outside finding/package ledgers%s", audit.Detail(5), whySuffix),
		RequiredArtifact: "bounded crash-corpus re-audit artifact naming row_key/path/proc/verdict, deterministic IPS checked, package/submitted ledgers checked, crash-audit record written, final state: invalid-Gate0, duplicate-sent, duplicate-suppressed, chain-only, reopened-HOLD, reopened-escalation, or converted-finding paired feedback observation carrying current resolution-key",
		RejectIf:         "cycle only repeats crash counts, asks LLM to decide validity without checking IPS/procPath/Gate-0/package ledgers, leaves PAC promoted to write primitive, skips crash-audit record, or omits structured observation matching resolution-key",
		OracleContract: &yieldOracleContract{
			Kind:             "llm-steered-deterministic-crash-audit",
			Target:           "raw crash corpus unresolved Apple victim signatures",
			RequiredArtifact: "crash_corpus_audit.jsonl disposition row plus paired feedback observation for each resolved crash signature carrying resolution_key=" + resolutionKey,
			RejectIf:         "LLM-only crash validity decision, missing IPS/procPath/package-status check, PAC promoted to write primitive, or no crash-audit record",
			Oracle:           "LLM may steer signature ranking, hypotheses, and next checks; deterministic IPS parsing, package ledgers, evidence files, and Gate-0 boundary rules own final disposition.",
			Metric:           "suspicious crash signatures monotonically decrease only when structured resolution records exist, otherwise they remain visible in crash-audit",
			SatisfiedBy: []string{
				"crash-audit record disposition with deterministic note",
				"needs_audit/escalation reopen artifact plus resolution record",
				"paired feedback observation naming row_key/proc/verdict final state",
			},
		},
		Status:     status,
		StatusNote: statusNote,
	}}
}

func yieldNextFromCrashCorpusAuditSpotcheck(opts yieldNextOptions, audit learning.CrashCorpusAuditSummary) []yieldNextItem {
	if audit.Total == 0 || audit.Resolved == 0 {
		return nil
	}
	resolutionKey := crashAuditCleanSpotcheckResolutionKey(audit)
	if _, ok := auditSpotcheckRecentService(opts.auditSpotcheckFeedback(), crashAuditSpotcheckLeadKey, resolutionKey); ok {
		return nil
	}
	input := fmt.Sprintf("crash_files=%d scanned=%d suspicious=0 resolved=%d detail=%s", audit.Total, audit.Scanned, audit.Resolved, audit.Detail(5))
	return []yieldNextItem{{
		Kind:     yieldQueueKindFindingAudit,
		Priority: 75,
		LeadKey:  crashAuditSpotcheckLeadKey,
		Stage:    "candidate-audit",
		Skill:    "feedback-loop-optimizer",
		NextCommand: findingAuditFeedbackActionCommand(
			crashAuditSpotcheckLeadKey,
			"spot-check resolved crash corpus signatures",
			input,
			resolutionKey,
			"confirm the crash audit is clean and at least one resolved signature exists before replaying IPS evidence",
			"LLM should choose the most questionable resolved crash signature from crash_corpus_audit ledger and steer deterministic replay order; final state must still use ./bin/appleworm-mem triage -ips, ./bin/appleworm-mem crash-audit -json, procPath/Gate-0 boundary, PACKAGE_STATUS/submitted-surface ledgers, and concrete evidence files; PAC remains HOLD/upgrade backlog unless a deterministic hard wall or converted primitive exists; if prior disposition was wrong, reopen HOLD/escalation or converted-finding and record the deterministic correction, otherwise pair a no-change observation naming the row checked",
			"paired feedback observation naming row_key/path/proc/verdict checked and deterministic reason; if wrong, crash-audit record plus needs_audit/escalation/package update",
			"./bin/appleworm-mem crash-audit -n 50 -json && (tail -n 80 data/learning/crash_corpus_audit.jsonl 2>/dev/null || true)",
		),
		Why:              fmt.Sprintf("crash corpus audit is currently clean but has %d resolved crash signature(s); run an LLM-steered spot-check so PAC/write/mitigation crashes cannot stay buried behind old dispositions", audit.Resolved),
		RequiredArtifact: "spot-check observation naming row_key/path/proc/verdict reviewed, deterministic IPS/procPath/Gate-0/package-ledger checks performed, with reopen/escalation/package update if prior disposition was wrong",
		RejectIf:         "LLM-only crash validity decision, no concrete crash row/path named, no IPS/procPath/package-ledger check, PAC promoted write primitive, or no paired feedback observation with current resolution-key",
		OracleContract: &yieldOracleContract{
			Kind:             "llm-steered-deterministic-crash-audit-spotcheck",
			Target:           "resolved crash corpus signatures",
			RequiredArtifact: "paired feedback observation carrying resolution_key=" + resolutionKey + " and naming the crash row/path checked",
			RejectIf:         "LLM-only crash validity decision, missing IPS/procPath/package-status check, PAC promoted write primitive, or no row-specific observation",
			Oracle:           "LLM ranks the weakest prior crash disposition and proposes replay checks; deterministic IPS parsing, evidence files, package ledgers, and Gate-0 boundary rules own final disposition.",
			Metric:           "clean crash audit remains clean only after periodic row-specific spot-check observations; wrong dispositions become reopened HOLD/escalation or converted findings",
			SatisfiedBy: []string{
				"paired feedback observation naming row_key/path/proc/verdict and no-change reason",
				"crash-audit/escalation/package correction if prior disposition was wrong",
			},
		},
		Status:     "clean-spotcheck",
		StatusNote: audit.Detail(5),
	}}
}

func ignoredAuditCleanSpotcheckResolutionKey(audit learning.IgnoredSubmissionAuditSummary) string {
	return fmt.Sprintf("ignored-audit-clean:%d:%d", audit.Total, audit.Resolved)
}

func crashAuditCleanSpotcheckResolutionKey(audit learning.CrashCorpusAuditSummary) string {
	return fmt.Sprintf("crash-audit-clean:%d:%d:%d", audit.Total, audit.Scanned, audit.Resolved)
}

func crashAuditRecentService(records []learning.FeedbackRecord, resolutionKey string) (string, bool) {
	return auditRecentService(records, crashAuditLeadKey, resolutionKey)
}

func ignoredAuditRecentService(records []learning.FeedbackRecord, resolutionKey string) (string, bool) {
	return auditRecentService(records, ignoredAuditLeadKey, resolutionKey)
}

func auditSpotcheckRecentService(records []learning.FeedbackRecord, leadKey, resolutionKey string) (string, bool) {
	return auditRecentServiceWithin(records, leadKey, resolutionKey, auditSpotcheckFreshness)
}

func auditRecentService(records []learning.FeedbackRecord, leadKey, resolutionKey string) (string, bool) {
	return auditRecentServiceWithin(records, leadKey, resolutionKey, 0)
}

func auditRecentServiceWithin(records []learning.FeedbackRecord, leadKey, resolutionKey string, freshness time.Duration) (string, bool) {
	resolutionKey = strings.TrimSpace(resolutionKey)
	if resolutionKey == "" {
		return "", false
	}
	now := time.Now()
	start := 0
	if freshness <= 0 && len(records) > findingAuditRecentServiceWindow {
		start = len(records) - findingAuditRecentServiceWindow
	}
	for i := len(records) - 1; i >= start; i-- {
		r := records[i]
		if !strings.EqualFold(strings.TrimSpace(r.Kind), "observation") {
			continue
		}
		lead := strings.TrimPrefix(strings.TrimSpace(r.Lead), "yield:")
		if !strings.EqualFold(lead, leadKey) {
			continue
		}
		if strings.TrimSpace(r.ResolutionKey) != resolutionKey {
			continue
		}
		if freshness > 0 {
			if r.Unix <= 0 {
				continue
			}
			if now.Sub(time.Unix(r.Unix, 0)) > freshness {
				continue
			}
		}
		parts := []string{}
		if outcome := normalizeBountyAttemptState(r.Outcome); outcome != "" {
			parts = append(parts, "outcome="+outcome)
		}
		if failure := normalizeBountyAttemptState(r.FailureClass); failure != "" {
			parts = append(parts, "failure="+failure)
		}
		if next := normalizeBountyAttemptState(r.NextAction); next != "" {
			parts = append(parts, "next="+next)
		}
		if len(parts) == 0 {
			parts = append(parts, "observation=recorded")
		}
		return strings.Join(parts, " "), true
	}
	return "", false
}

func findingAuditRecentService(records []learning.FeedbackRecord) (string, bool) {
	start := 0
	if len(records) > findingAuditRecentServiceWindow {
		start = len(records) - findingAuditRecentServiceWindow
	}
	for i := len(records) - 1; i >= start; i-- {
		r := records[i]
		if !strings.EqualFold(strings.TrimSpace(r.Kind), "observation") {
			continue
		}
		lead := strings.TrimPrefix(strings.TrimSpace(r.Lead), "yield:")
		if !strings.EqualFold(lead, findingAuditLeadKey) {
			continue
		}
		parts := []string{}
		if outcome := normalizeBountyAttemptState(r.Outcome); outcome != "" {
			parts = append(parts, "outcome="+outcome)
		}
		if failure := normalizeBountyAttemptState(r.FailureClass); failure != "" {
			parts = append(parts, "failure="+failure)
		}
		if next := normalizeBountyAttemptState(r.NextAction); next != "" {
			parts = append(parts, "next="+next)
		}
		if len(parts) == 0 {
			parts = append(parts, "observation=recorded")
		}
		return strings.Join(parts, " "), true
	}
	return "", false
}

func annotateTartVerificationBlockedItems(items []yieldNextItem) []yieldNextItem {
	available, detail := tartVerificationAvailableForYieldNext()
	if available {
		return items
	}
	detail = compactYieldNextResourceDetail(detail, 260)
	if detail == "" {
		detail = "Tart verification availability unknown"
	}
	out := append([]yieldNextItem(nil), items...)
	blockedLeads := map[string]bool{}
	for i := range out {
		if !yieldNextItemRequiresTartVerification(out[i]) {
			continue
		}
		annotateTartVerificationBlockedItem(&out[i], detail)
		if key := strings.TrimSpace(out[i].LeadKey); key != "" {
			blockedLeads[key] = true
		}
	}
	for i := range out {
		key := strings.TrimSpace(out[i].LeadKey)
		if key == "" || !blockedLeads[key] || out[i].Status == "verification-lab-blocked" {
			continue
		}
		annotateTartVerificationBlockedItem(&out[i], detail)
	}
	return out
}

func annotateTartVerificationBlockedItem(item *yieldNextItem, detail string) {
	item.HardwareGated = true
	item.Status = "verification-lab-blocked"
	item.StatusNote = detail
	item.Why = strings.TrimSpace(item.Why + "; verification lab unavailable (" + detail + "), park verify-vm/Tart conversion until SIP-on/off bases recover")
	item.RequiredArtifact = strings.TrimSpace(item.RequiredArtifact + "; re-entry prerequisite: doctor Tart VM health PASS or fresh pipeline capability gates sip-on-tart and verify-vm-tart healthy")
	if strings.TrimSpace(item.RejectIf) != "" {
		item.RejectIf = "runs verify-vm/Tart-dependent conversion while Tart VM health is blocked; " + item.RejectIf
	} else {
		item.RejectIf = "runs verify-vm/Tart-dependent conversion while Tart VM health is blocked"
	}
	item.Blockers = append(item.Blockers, "Tart VM health: "+detail)
}

func yieldNextItemRequiresTartVerification(item yieldNextItem) bool {
	if !yieldNextTartVerificationSkill(item.Skill) {
		return false
	}
	switch strings.TrimSpace(item.Kind) {
	case yieldQueueKindConversionPressure:
		return true
	case yieldQueueKindChainUpgrade:
		return strings.TrimSpace(item.Stage) == "race-primitive" || item.RewardCeilingUSD >= 500000
	case yieldQueueKindHighRewardLead:
		return item.RewardCeilingUSD >= 500000
	default:
		return false
	}
}

func yieldNextTartVerificationSkill(skill string) bool {
	switch strings.TrimSpace(skill) {
	case "kernel-groom-matrix", "pac-dataonly-escalation", "target-flag-harness-factory":
		return true
	default:
		return false
	}
}

func defaultTartVerificationAvailableForYieldNext() (bool, string) {
	if localCheckoutDisabledForYieldNext() {
		return true, "local disabled checkout; M2 runtime owns Tart/verify-vm state"
	}
	if ok, detail, known := tartVMCapabilityStateFromPipelineLatest(filepath.Join("data", "learning", "pipeline_latest.json"), time.Now()); known {
		return ok, detail
	}
	ok, _, detail := doctorTartVMHealth()
	return ok, detail
}

func compactYieldNextResourceDetail(s string, max int) string {
	s = strings.Join(strings.Fields(strings.TrimSpace(s)), " ")
	if max <= 0 || len(s) <= max {
		return s
	}
	if max <= 3 {
		return s[:max]
	}
	return s[:max-3] + "..."
}

func attachYieldOracleContracts(items []yieldNextItem) []yieldNextItem {
	for i := range items {
		if items[i].OracleContract == nil {
			items[i].OracleContract = yieldOracleContractForItem(items[i])
		}
	}
	return items
}

func yieldOracleContractForItem(item yieldNextItem) *yieldOracleContract {
	required := strings.TrimSpace(item.RequiredArtifact)
	rejectIf := strings.TrimSpace(item.RejectIf)
	if required == "" && rejectIf == "" {
		return nil
	}
	target := firstNonEmpty([]string{item.LeadKey, item.CueID, item.PackageDir, item.Stage, item.Kind}, "queue-row")
	return &yieldOracleContract{
		Kind:             "required-artifact/reject-if",
		Target:           target,
		RequiredArtifact: required,
		RejectIf:         rejectIf,
		Oracle:           "paired feedback/outcome artifact must satisfy required_artifact, reject_if must be false or resolved by typed observation",
		Metric:           "row advances only with matching artifact or exits with complete hard-wall/NEG fields",
		SatisfiedBy: []string{
			"feedback observation with artifact path and failure_class=none",
			"outcome row with evidence/artifact path and parsed/leaked/crashed/flagged progress",
			"hard-wall/NEG observation naming primitive, target, failed step, alternate shaping, and root cause",
		},
		HardWallFields: []string{"primitive", "target", "failed_step", "alternate_shaping", "root_cause"},
	}
}

type invalidCommandRepairCandidate struct {
	key          string
	label        string
	target       string
	input        string
	oracleResult string
	count        int
	latestUnix   int64
}

func yieldNextFromInvalidCommandRepairs(opts yieldNextOptions) []yieldNextItem {
	opts = opts.withLedgers()
	if len(opts.feedback) == 0 {
		return nil
	}
	recovered := map[string]bool{}
	pendingAction := map[string]bool{}
	actionByID := map[string]learning.FeedbackRecord{}
	// answered marks keys whose newest feedback row is an observation that already
	// reported the failure. Without it, a non-terminal invalid-command observation
	// that neither recovers nor groups would leave its own paired action looking
	// like an in-flight repair and suppress the whole group.
	answered := map[string]bool{}
	quickLookAPIRecovered := map[string]bool{}
	outcomeRecovered := invalidCommandRepairOutcomeRecoveryUnix(opts.outcomes)
	for _, record := range opts.feedback {
		key := invalidCommandRepairFeedbackKey(record)
		if key == "" {
			continue
		}
		if invalidCommandQuickLookAPIRecoveredObservation(record) {
			quickLookAPIRecovered[key] = true
		}
		if strings.EqualFold(strings.TrimSpace(record.Kind), "action") && strings.TrimSpace(record.ID) != "" {
			actionByID[strings.TrimSpace(record.ID)] = record
		}
	}
	groups := map[string]*invalidCommandRepairCandidate{}
	for i := len(opts.feedback) - 1; i >= 0; i-- {
		record := opts.feedback[i]
		kind := strings.ToLower(strings.TrimSpace(record.Kind))
		key := invalidCommandRepairFeedbackKey(record)
		if key == "" {
			continue
		}
		if kind == "action" {
			if !recovered[key] && groups[key] == nil && !answered[key] {
				pendingAction[key] = true
			}
			continue
		}
		if kind != "observation" {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(record.FailureClass), "invalid-command") && !learning.FeedbackInvalidCommandIsMistyped(record) && !bountyNoProgressPrerequisiteSubtype(record.FailureSubtype) && normalizeBountyAttemptState(record.FailureSubtype) != "tart-vm" {
			if appleCVEVariantDiffNoProgressBlocker(record, actionByID[strings.TrimSpace(record.ID)]) {
				recovered[key] = true
				continue
			}
			if !strings.EqualFold(strings.TrimSpace(record.NextAction), "modify") {
				if invalidCommandRepairArtifactBackedTypedPivot(record) {
					recovered[key] = true
					continue
				}
				// A still-failing invalid-command observation is not evidence the
				// tool contract recovered, whatever the agent declares next. Only a
				// terminal decision (the key is suppressed/revoked, so nothing will
				// retry it) clears the group; pivot/retry-later/extend leave the
				// broken contract in place and must not erase the older modify loop.
				// Live 2026-08-23: one pivot row silenced six consecutive
				// invalid-command/modify cycles on
				// quicklook-security-qlgenerator-oob-read-conversion.
				if invalidCommandRepairTerminalNextAction(record.NextAction) {
					recovered[key] = true
				} else {
					answered[key] = true
				}
				continue
			}
			if invalidCommandRepairOutcomeRecoveredAfter(outcomeRecovered, key, record.Unix) {
				recovered[key] = true
				continue
			}
			recordText := invalidCommandRepairRecordText(record)
			if invalidCommandQuickLookProducerFailure(recordText) && (quickLookAPIRecovered[key] || invalidCommandQuickLookAPIRecoveryText(recordText)) {
				recovered[key] = true
				continue
			}
			if pendingAction[key] {
				continue
			}
			if recovered[key] {
				continue
			}
			group := groups[key]
			if group == nil {
				group = &invalidCommandRepairCandidate{
					key:          key,
					label:        invalidCommandRepairLabel(record),
					target:       strings.TrimSpace(record.Target),
					input:        strings.TrimSpace(record.Input),
					oracleResult: strings.TrimSpace(record.OracleResult),
					latestUnix:   record.Unix,
				}
				groups[key] = group
			}
			group.count++
			continue
		}
		if invalidCommandRepairRecoveredObservation(record) {
			recovered[key] = true
		}
	}
	if len(groups) == 0 {
		return nil
	}
	items := make([]yieldNextItem, 0, len(groups))
	for _, group := range groups {
		lead := "capability-opportunity:harness-invalid-command-repair:" + group.key
		label := firstNonEmpty([]string{group.label, group.target, group.input}, group.key)
		target := firstNonEmpty([]string{group.target, label}, "invalid-command contract")
		input := firstNonEmpty([]string{group.input, group.oracleResult}, "latest feedback failure_class=invalid-command")
		count := group.count
		if count <= 0 {
			count = 1
		}
		priority := minInt(235, 210+count*5)
		plan := invalidCommandRepairPlanFor(group)
		cheapFilter := fmt.Sprintf("latest feedback for %s still has unrecovered failure_class=invalid-command before source/tool repair", label)
		stopRule := "paired feedback observation shows the failing command was reproduced, the contract was repaired, and the follow-up compile/smoke reaches the target or records a non-invalid-command blocker"
		progressMarker := fmt.Sprintf("latest invalid-command repair state for %s changes or paired non-invalid-command blocker observation is recorded", compactLeadKey(label))
		items = append(items, yieldNextItem{
			Kind:             yieldQueueKindCapabilityOpportunity,
			Priority:         priority,
			LeadKey:          lead,
			Stage:            "tool-contract-repair",
			Skill:            "feedback-loop-optimizer",
			NextCommand:      fmt.Sprintf("./bin/appleworm-mem feedback action -lead %s -action-type %s -target %s -input %s -cheap-filter %s -oracle %s -expected-artifact %s -stop-rule %s -loop-kind proactive -loop-trigger feedback-row -progress-marker %s", shellQuote(lead), shellQuote(plan.actionType), shellQuote(target), shellQuote(input), shellQuote(cheapFilter), shellQuote(plan.oracle), shellQuote(plan.expectedArtifact), shellQuote(stopRule), shellQuote(progressMarker)),
			Why:              fmt.Sprintf("structured feedback has %d unrecovered invalid-command modify observation(s) for %s; %s", count, label, plan.whySuffix),
			RequiredArtifact: plan.requiredArtifact,
			RejectIf:         plan.rejectIf,
			StopRule:         stopRule,
			LoopKind:         "proactive",
			LoopTrigger:      "feedback-row",
			ProgressMarker:   progressMarker,
		})
	}
	sortYieldNextItems(items)
	return items
}

type invalidCommandRepairPlan struct {
	actionType       string
	oracle           string
	expectedArtifact string
	whySuffix        string
	requiredArtifact string
	rejectIf         string
}

func invalidCommandRepairPlanFor(group *invalidCommandRepairCandidate) invalidCommandRepairPlan {
	generic := invalidCommandRepairPlan{
		actionType:       feedbackActionTypeHarnessBuild,
		oracle:           "repair invalid-command contract and run one compile/smoke before retrying the high-reward lane",
		expectedArtifact: "paired observation for this capability lead with failure_class none or a non-invalid-command blocker plus artifact path",
		whySuffix:        "command/tool contract failed before target behavior, so repair it before spending another high-reward lease",
		requiredArtifact: "paired feedback action/observation showing the failing command was reproduced, the contract was repaired, and the follow-up compile/smoke either reaches the target or records a non-invalid-command blocker",
		rejectIf:         "same vulnerable surface or lane is retried while the latest structured feedback for this key remains failure_class=invalid-command",
	}
	if group == nil {
		return generic
	}
	text := strings.Join([]string{group.label, group.target, group.input, group.oracleResult}, " ")
	if invalidCommandSandboxedTCCUtilFailure(text) {
		return invalidCommandRepairPlan{
			actionType:       "tccutil-sandbox-split-preflight",
			oracle:           "split-seat TCC preflight: run tccutil and the before/after state observer from an unsandboxed setup/observer seat, launch only the target request from the genuine sandboxed trigger, and preserve ordered observer/baseline/trigger/cleanup markers",
			expectedArtifact: "paired observation includes unsandboxed tccutil reset/check output, sandboxed denied baseline and target reply, after-state readback, and failure_class none or a concrete non-invalid-command blocker",
			whySuffix:        "tccutil cannot execute inside App Sandbox, so separate setup/observation from the sandboxed attacker seat before spending another target lease",
			requiredArtifact: "split-seat artifact with unsandboxed before/after TCC state and a genuine sandboxed trigger reaching the target, or a non-tool blocker after setup succeeds",
			rejectIf:         "tccutil reset/check or unified-log observation is executed inside the sandboxed producer, or target behavior is inferred before BASELINE_COMPLETE and TARGET_TRIGGER_SENT",
		}
	}
	if invalidCommandResourceLimitFailure(text) {
		return invalidCommandRepairPlan{
			actionType:       "resource-limit-groom-preflight",
			oracle:           "resource-limit preflight: capture ulimit -n/RLIMIT_NOFILE inside the same host or VM lane, raise the soft limit when permitted or reduce pipe/fd groom counts below measured headroom, then rerun a minimal groom smoke before target trigger",
			expectedArtifact: "paired observation includes ulimit/RLIMIT_NOFILE values, requested versus available pipe/fd groom count, smoke result, and follow-up failure_class none or a concrete non-invalid-command blocker",
			whySuffix:        "fd/pipe groom exhausted the lane resource limit before target behavior, so bound the groom contract before spending another high-reward lease",
			requiredArtifact: "resource-limit preflight artifact plus follow-up groom smoke showing fd/pipe setup completes or records a non-tool blocker before target trigger",
			rejectIf:         "same IOSurface/OOL/pipe-groom lane retried while setup still fails with EMFILE/errno=24/too many open files and no measured rlimit headroom",
		}
	}
	if invalidCommandPlistDottedKeyFailure(text) {
		return invalidCommandRepairPlan{
			actionType:       "plist-literal-key-preflight",
			oracle:           "entitlement plist preflight: create the literal dotted key with /usr/libexec/PlistBuddy or a here-doc plist, then verify codesign -d --entitlements prints it before verify-vm",
			expectedArtifact: "paired observation includes plutil -lint success, PlistBuddy/codesign entitlement dump containing the literal dotted entitlement key, and follow-up compile/smoke with failure_class none or a non-invalid-command blocker",
			whySuffix:        "plutil treated a dotted entitlement as a key path before target behavior, so make literal plist-key construction explicit before another VM lease",
			requiredArtifact: "literal-key plist preflight artifact plus follow-up smoke showing the entitlement survives codesign, or a separate non-tool blocker recorded after compile succeeds",
			rejectIf:         "plutil dotted-key construction or verify-vm is retried before entitlement dump proves the literal key exists",
		}
	}
	if invalidCommandVerifyVMDurationFailure(text) {
		return invalidCommandRepairPlan{
			actionType:       "verify-vm-duration-preflight",
			oracle:           "verify-vm duration preflight: normalize -boot/-timeout to bare integer seconds, run help/argument smoke, then retry the target command",
			expectedArtifact: "paired observation shows verify-vm accepted integer -boot/-timeout flags and the follow-up run reached guest build/run or recorded a non-invalid-command blocker",
			whySuffix:        "verify-vm rejected a duration suffix before clone/guest execution, so normalize wrapper flag syntax before spending another target lease",
			requiredArtifact: "verify-vm argument preflight plus follow-up guest attempt showing target reached, VM/runtime blocker, or non-tool blocker",
			rejectIf:         "verify-vm is invoked with suffixed duration flags such as 150s/2m while latest feedback remains failure_class=invalid-command",
		}
	}
	if invalidCommandShellSyntaxFailure(text) {
		return invalidCommandRepairPlan{
			actionType:       "shell-script-syntax-preflight",
			oracle:           "shell syntax preflight: move generated VM orchestration into one lead-local executable script, run /bin/zsh -n locally and in verify-vm -build against {{POC}}, then run /bin/zsh {{POC}} for one follow-up smoke before target retry",
			expectedArtifact: "paired observation includes script path, script SHA-256, local and guest /bin/zsh -n output, verify-vm build/run command, and follow-up failure_class none or a concrete non-invalid-command blocker",
			whySuffix:        "generated shell failed syntax/quoting before target behavior, so promote the command to a syntax-checked uploaded script before spending another VM lease",
			requiredArtifact: "syntax-checked uploaded script artifact plus follow-up smoke showing the guest reached target setup or recorded a non-tool blocker before target trigger",
			rejectIf:         "same VM lane is retried with nested inline shell, unmatched quotes/parentheses, or without /bin/zsh -n {{POC}} while latest feedback remains failure_class=invalid-command",
		}
	}
	if invalidCommandRootInstrumentationFailure(text) {
		return invalidCommandRepairPlan{
			actionType:       "root-instrumentation-preflight",
			oracle:           "root-instrumentation preflight for launchctl debug: prove a root-capable lane or use non-root spawn/log/LLDB attach fallback before retrying the target",
			expectedArtifact: "paired observation includes a preflight artifact and follow-up smoke with failure_class none or a concrete non-tool blocker",
			whySuffix:        "root-only instrumentation failed before target behavior, so make the privilege lane explicit before spending another high-reward lease",
			requiredArtifact: "root-instrumentation preflight artifact plus follow-up smoke showing launchctl debug ran through a root-capable lane, or a non-root fallback reached service spawn and recorded the target result separately from instrumentation privilege failure",
			rejectIf:         "launchctl debug is retried from a non-root or unprovisioned lane, or the vulnerable surface lane is retried while the latest structured feedback for this key remains failure_class=invalid-command",
		}
	}
	if invalidCommandQuickLookProducerFailure(text) {
		return invalidCommandRepairPlan{
			actionType:       "quicklook-producer-contract",
			oracle:           "QuickLook producer preflight: package a QLThumbnailGenerator API trigger in the SIP-on VM, prove PREVIEW_OBSERVER_READY before trigger and PREVIEW_WINDOW_COMPLETE after a bounded window, then collect fresh IPS/log deltas",
			expectedArtifact: "paired observation includes guest QLThumbnailGenerator source/bundle, seed SHA/type preflight, PREVIEW_OBSERVER_READY/PREVIEW_WINDOW_COMPLETE markers, and follow-up smoke with failure_class none or a concrete non-invalid-command blocker",
			whySuffix:        "qlmanage stopped before the QuickLook completion window, so use the API thumbnail producer contract before spending another QuickLook lease",
			requiredArtifact: "QLThumbnailGenerator API guest producer artifact plus observer/window markers proving delivery reached ThumbnailsAgent/Hydra or recorded a non-tool blocker",
			rejectIf:         "qlmanage thumbnail delivery is retried for this QuickLook lane while latest feedback remains failure_class=invalid-command or before the API producer preflight has completed",
		}
	}
	if invalidCommandUnifiedLogBuiltinFailure(text) {
		return invalidCommandRepairPlan{
			actionType:       "unified-log-command-preflight",
			oracle:           "unified log preflight: invoke /usr/bin/log explicitly, quote predicate/style arguments, and prove the bounded query exits zero before retrying target delivery",
			expectedArtifact: "paired observation includes /usr/bin/log --help or bounded log show smoke, exact command line, and follow-up target smoke with failure_class none or a non-invalid-command blocker",
			whySuffix:        "zsh resolved log as a shell builtin before the target observer ran, so make the unified-log command absolute and quoted before spending another lease",
			requiredArtifact: "explicit /usr/bin/log preflight artifact plus follow-up target smoke showing the observer ran, reached victim logs, or recorded a concrete non-tool blocker",
			rejectIf:         "bare log command is retried from zsh or the vulnerable surface lane is retried while latest feedback remains failure_class=invalid-command",
		}
	}
	return generic
}

func invalidCommandSandboxedTCCUtilFailure(text string) bool {
	low := strings.ToLower(text)
	return strings.Contains(low, "tccutil") &&
		strings.Contains(low, "sandbox") &&
		containsAny(low, "operation not permitted", "denied", "cannot run while sandboxed")
}

func invalidCommandPlistDottedKeyFailure(text string) bool {
	low := strings.ToLower(text)
	return strings.Contains(low, "plutil") &&
		strings.Contains(low, "key path not found") &&
		(strings.Contains(low, "dotted") || strings.Contains(low, "com.apple.developer.") || strings.Contains(low, "entitlement"))
}

func invalidCommandVerifyVMDurationFailure(text string) bool {
	low := strings.ToLower(text)
	return strings.Contains(low, "verify-vm") &&
		strings.Contains(low, "flag") &&
		strings.Contains(low, "integer seconds")
}

func invalidCommandResourceLimitFailure(text string) bool {
	low := strings.ToLower(text)
	if !containsAny(low, "errno=24", "emfile", "too many open files", "rlimit_nofile", "rlimit nofile", "ulimit -n") {
		return false
	}
	return containsAny(low, "pipe", "fd", "file descriptor", "ool", "iosurface", "groom")
}

func invalidCommandShellSyntaxFailure(text string) bool {
	low := strings.ToLower(text)
	if !containsAny(low, "zsh", "bash", "sh", "shell", "verify-vm", "quote", "quoting", "parenthesis", "heredoc", "here-doc") {
		return false
	}
	return containsAny(low,
		"unexpected eof",
		"unmatched quote",
		"unmatched \"",
		"unmatched '",
		"looking for matching parenthesis",
		"syntax error",
		"parse error",
		"shell quoting",
		"pre-target shell",
		"bad substitution",
	)
}

func invalidCommandRootInstrumentationFailure(text string) bool {
	low := strings.ToLower(text)
	if !strings.Contains(low, "launchctl debug") {
		return false
	}
	for _, marker := range []string{"requires root privileges", "root privileges", "required root", "not privileged", "operation not permitted", "permission denied"} {
		if strings.Contains(low, marker) {
			return true
		}
	}
	return false
}

func invalidCommandQuickLookProducerFailure(text string) bool {
	low := strings.ToLower(text)
	if !strings.Contains(low, "qlmanage") {
		return false
	}
	if !containsAny(low, "quicklook", "hydra", "ql_window_complete", "thumbnail") {
		return false
	}
	return containsAny(low, "run_error", "before ql_window_complete", "headless", "managed")
}

func invalidCommandQuickLookAPIRecoveredObservation(record learning.FeedbackRecord) bool {
	if !strings.EqualFold(strings.TrimSpace(record.Kind), "observation") {
		return false
	}
	if strings.EqualFold(strings.TrimSpace(record.FailureClass), "invalid-command") {
		return false
	}
	outcome := strings.ToLower(strings.TrimSpace(record.Outcome))
	if !containsAny(outcome, "parsed", "completed_no_crash", "runnable", "crashed", "leaked", "hold") {
		return false
	}
	return invalidCommandQuickLookAPIRecoveryText(invalidCommandRepairRecordText(record))
}

func invalidCommandQuickLookAPIRecoveryText(text string) bool {
	low := strings.ToLower(text)
	if containsAny(low, "qlthumbnailgenerator", "qlthumbnail", "thumbnailgenerator") && containsAny(low, "thumbnailsagent", "hydra", "preview_window_complete") {
		return true
	}
	return strings.Contains(low, "api delivery reached hydra")
}

func invalidCommandRepairRecordText(record learning.FeedbackRecord) string {
	return strings.Join([]string{
		record.Lead,
		record.Target,
		record.Input,
		record.OracleResult,
		record.MemoryWrite,
	}, " ")
}

func invalidCommandUnifiedLogBuiltinFailure(text string) bool {
	low := strings.ToLower(text)
	if !strings.Contains(low, "log") {
		return false
	}
	builtinCollision := strings.Contains(low, "resolved log as builtin") ||
		strings.Contains(low, "log as builtin") ||
		(strings.Contains(low, "zsh") && strings.Contains(low, "builtin"))
	commandDidNotRun := strings.Contains(low, "too many arguments") ||
		strings.Contains(low, "did not execute") ||
		strings.Contains(low, "query did not execute")
	return builtinCollision && commandDidNotRun
}

const invalidCommandRepairLeadPrefix = "capability-opportunity:harness-invalid-command-repair:"

func invalidCommandRepairCanonicalRaw(raw string) string {
	raw = strings.TrimSpace(raw)
	if strings.HasPrefix(strings.ToLower(raw), invalidCommandRepairLeadPrefix) {
		raw = raw[len(invalidCommandRepairLeadPrefix):]
		if strings.HasPrefix(strings.ToLower(raw), "group:") {
			raw = raw[len("group:"):]
			if idx := strings.Index(strings.ToLower(raw), ":sample:"); idx >= 0 {
				raw = raw[:idx]
			}
		}
	}
	for strings.HasPrefix(strings.ToLower(raw), "yield:") {
		raw = strings.TrimSpace(raw[len("yield:"):])
	}
	return raw
}

func invalidCommandRepairFeedbackKey(record learning.FeedbackRecord) string {
	for _, raw := range []string{record.Lead, record.Target, record.Input} {
		raw = invalidCommandRepairCanonicalRaw(raw)
		compact := compactLeadKey(raw)
		if compact != "" {
			return compact
		}
	}
	return ""
}

func invalidCommandRepairOutcomeKey(event learning.OutcomeEvent) string {
	for _, raw := range []string{event.Lead, event.Surface, event.Strategy} {
		raw = invalidCommandRepairCanonicalRaw(raw)
		compact := compactLeadKey(raw)
		if compact != "" {
			return compact
		}
	}
	return ""
}

func invalidCommandRepairLabel(record learning.FeedbackRecord) string {
	return firstNonEmpty([]string{
		strings.TrimSpace(record.Lead),
		strings.TrimSpace(record.Target),
		strings.TrimSpace(record.Input),
	}, "unknown invalid-command lead")
}

func invalidCommandRepairRecoveredObservation(record learning.FeedbackRecord) bool {
	failure := strings.ToLower(strings.TrimSpace(record.FailureClass))
	outcome := strings.ToLower(strings.TrimSpace(record.Outcome))
	if failure == "invalid-command" {
		return false
	}
	return failure != "" || outcome != ""
}

// invalidCommandRepairArtifactBackedTypedPivot retires only the exhausted
// command shape. The typed pre-target bit proves the target was not reached,
// while the durable artifact and explicit pivot prove the failed oracle was
// preserved and the next attempt will use a different producer. A prose-only
// pivot remains unrecovered and continues to emit a repair row.
func invalidCommandRepairArtifactBackedTypedPivot(record learning.FeedbackRecord) bool {
	return strings.EqualFold(strings.TrimSpace(record.FailureClass), "invalid-command") &&
		strings.EqualFold(strings.TrimSpace(record.NextAction), "pivot") &&
		record.PreTargetBlockedSet && record.PreTargetBlocked &&
		strings.TrimSpace(record.Artifact) != "" &&
		strings.TrimSpace(record.OracleResult) != ""
}

// invalidCommandRepairTerminalNextAction names the structured next actions that
// retire a key instead of retrying it. Everything else (modify, pivot,
// retry-later, extend, ...) means the same lane will be attempted again, so a
// still-broken command contract stays a repair candidate.
func invalidCommandRepairTerminalNextAction(next string) bool {
	switch strings.ToLower(strings.TrimSpace(next)) {
	case "suppress", "revoke":
		return true
	default:
		return false
	}
}

func invalidCommandRepairRecoveredOutcome(event learning.OutcomeEvent) bool {
	outcome := strings.ToLower(strings.TrimSpace(event.Outcome))
	switch outcome {
	case "parsed", "hold", "completed_no_crash", "runnable", "crashed", "crashed_unverified", "leaked", "flagged", "wall", "rejected":
	default:
		return false
	}
	// A pre-target-blocked row stopped BEFORE the Apple target trigger, which is
	// the invalid-command failure state itself — every failing harness cycle also
	// writes its own `observe -outcome hold` PRE_TARGET row. Counting that as
	// recovery let a lead silence its own repair signal forever (135 of the last
	// 400 outcome rows are hold+pre_target_blocked). Recovery must be a row that
	// actually got past the tool contract; keys off the typed
	// pre_target_blocked field, never note prose.
	if event.PreTargetBlockedSet && event.PreTargetBlocked {
		return false
	}
	return strings.TrimSpace(event.Evidence) != "" || strings.TrimSpace(event.Artifact) != "" || strings.TrimSpace(event.Note) != ""
}

func invalidCommandRepairOutcomeRecoveryUnix(outcomes []learning.OutcomeEvent) map[string]int64 {
	recovered := map[string]int64{}
	for _, event := range outcomes {
		if !invalidCommandRepairRecoveredOutcome(event) {
			continue
		}
		key := invalidCommandRepairOutcomeKey(event)
		if key == "" {
			continue
		}
		if event.Unix >= recovered[key] {
			recovered[key] = event.Unix
		}
	}
	return recovered
}

func invalidCommandRepairOutcomeRecoveredAfter(recovered map[string]int64, key string, unix int64) bool {
	recoveredUnix := recovered[key]
	if recoveredUnix <= 0 {
		return false
	}
	return unix <= 0 || recoveredUnix >= unix
}

// outcomeHasUpgradeableRuntimeArtifact admits only outcome classes that encode
// a captured runtime security effect. Evidence paths alone are not an artifact
// type: parsed target maps, static audits, provenance notes, and blocker files
// all legitimately carry evidence paths and must not enter the conversion lane.
func outcomeHasUpgradeableRuntimeArtifact(event learning.OutcomeEvent) bool {
	if strings.TrimSpace(event.Evidence) == "" && strings.TrimSpace(event.Artifact) == "" {
		return false
	}
	lead := strings.ToLower(strings.TrimSpace(event.Lead))
	for strings.HasPrefix(lead, "yield:") {
		lead = strings.TrimPrefix(lead, "yield:")
	}
	// Capability opportunities are routing records, not primitive identities.
	// Admitting their outcomes here recursively wraps the same underlying lead,
	// giving every retry a new key and bypassing resource/cooldown decisions.
	if strings.HasPrefix(lead, "capability-opportunity:") {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(event.Outcome)) {
	case "crashed":
		return crashArtifactIsUpgradeable(event)
	case "flagged", "leaked":
		return true
	default:
		return false
	}
}

// crashArtifactIsUpgradeable decides whether a crashed row carries a primitive the
// conversion lane can actually steer, keying off the STRUCTURED §9d/§9f verdict rather
// than the free-text note the crash watcher writes it into.
//
// The defect this closes: the reward path (crashIPSNeg/crashIPSProves) already refused
// DoS-class crashes via ips.Parse, but this queue admitted every crashed row with any
// evidence path. A single watcher lead re-fired 106 reward-0 null-deref-dos rows into the
// window, so artifact-to-impact-upgrade kept re-leasing the same non-lead (three leases in
// one hour on crashwatch-mdworker-shared) while the hunter re-derived "no causal payload,
// parser leaf, or input hash" each time.
//
// GATE 0c: this rejects ONLY verdicts whose own §9d reason states there is nothing to
// steer (see ips.VerdictProvesNoPrimitive). oob-read-dos, wilderness-dos,
// mitigation-detected-dos, pac-control-flow-crash, needs-triage, no-far and both
// controlled-* candidates all stay admitted.
func crashArtifactIsUpgradeable(event learning.OutcomeEvent) bool {
	// Durable structured column wins: it was resolved at write time, while the .ips
	// still existed on disk.
	if verdict := strings.TrimSpace(event.CrashVerdict); verdict != "" {
		return !ips.VerdictProvesNoPrimitive(verdict)
	}
	evidence := strings.TrimSpace(firstNonEmpty([]string{event.Evidence, event.Artifact}, ""))
	if !strings.HasSuffix(strings.ToLower(evidence), ".ips") {
		// Non-.ips crash evidence has no §9d verdict to consult. Admit it only when
		// the outcome producer recorded the typed boundary, primitive, and root-cause
		// location needed to distinguish a victim-side runtime artifact from an
		// arbitrary log attachment or signal-injected watcher record.
		return strings.TrimSpace(event.Boundary) != "" &&
			strings.TrimSpace(event.Primitive) != "" &&
			strings.TrimSpace(event.RootCauseLocation) != ""
	}
	body, err := os.ReadFile(evidence)
	if err != nil {
		// A rotated-away .ips can neither be re-triaged nor packaged into a Gate-0
		// ZIP, so it cannot be upgraded to a submission by definition.
		return false
	}
	report := ips.Parse(string(body))
	if report.SelfHarness {
		return false // no boundary crossed (GATE 0 boundary clause)
	}
	return !ips.VerdictProvesNoPrimitive(report.Verdict)
}

// highestPotentialArtifactLead selects the unconverted runtime artifact with
// the highest reward signal. Ties and zero-reward rows fall back to the most
// recent eligible artifact lead so the loop always has a concrete target.
func highestPotentialArtifactLead(events []learning.OutcomeEvent) (lead string, reward float64) {
	var best learning.OutcomeEvent
	bestScore := -1.0
	for _, event := range events {
		if !outcomeHasUpgradeableRuntimeArtifact(event) || event.Converted {
			continue
		}
		if packageArtifactLeadMatchesSubmittedSurface(event.Lead) {
			continue
		}
		score := event.Reward
		if score <= 0 {
			score = 0
		}
		if strings.TrimSpace(event.Lead) == "" {
			continue
		}
		if score > bestScore || (score == bestScore && event.Unix > best.Unix) {
			bestScore = score
			best = event
		}
	}
	return best.Lead, best.Reward
}

// yieldNextFromArtifactToImpactUpgrade emits a capability-opportunity when the
// recent outcome window contains artifact-backed rows but zero converted
// outcomes. This forces the loop to upgrade one held primitive to a boundary
// artifact before chasing new breadth.
func yieldNextFromArtifactToImpactUpgrade(opts yieldNextOptions) []yieldNextItem {
	opts = opts.withLedgers()
	artifacts := 0
	converted := 0
	positive := 0
	latestArtifactLead := ""
	for _, event := range opts.outcomes {
		if outcomeHasUpgradeableRuntimeArtifact(event) {
			if packageArtifactLeadMatchesSubmittedSurface(event.Lead) {
				continue
			}
			artifacts++
			if strings.TrimSpace(event.Lead) != "" {
				latestArtifactLead = event.Lead
			}
		}
		if event.Converted {
			converted++
		}
		if event.Reward > 0 {
			positive++
		}
	}
	if artifacts == 0 || converted > 0 {
		return nil
	}
	targetLead, targetReward := highestPotentialArtifactLead(opts.outcomes)
	if targetLead == "" {
		targetLead = latestArtifactLead
	}
	lead := "capability-opportunity:artifact-to-impact-upgrade"
	if targetLead != "" {
		lead += ":" + compactLeadKey(targetLead)
	}
	if artifactToImpactUpgradeSuppressedByFeedback(lead, opts.feedback) {
		return nil
	}
	// Patch-status gate (operator 2026-10-15): if this primitive's only runtime proof sits
	// on a build OLDER than the newest build present in the lab, re-verify liveness on the
	// newest build BEFORE spending impact-upgrade cycles. A bug patched on the newest build
	// cannot be shipped at any impact tier. Keys off the structured OutcomeEvent.Build and
	// the present-base builds, never note prose.
	newestBuild := strings.TrimSpace(opts.newestBuild)
	if newestBuild == "" {
		newestBuild = newestPresentBuild()
	}
	if targetArtifactBuild := newestUpgradeableArtifactBuild(opts.outcomes, targetLead); newestBuild != "" && targetArtifactBuild != "" && buildNewer(newestBuild, targetArtifactBuild) {
		verifyLead := "capability-opportunity:verify-on-latest-before-upgrade"
		if targetLead != "" {
			verifyLead += ":" + compactLeadKey(targetLead)
		}
		if artifactToImpactUpgradeSuppressedByFeedback(verifyLead, opts.feedback) {
			return nil
		}
		vInput := fmt.Sprintf("held artifact %s last proven on build %s; newest present build is %s", firstNonEmpty([]string{targetLead}, "unknown"), targetArtifactBuild, newestBuild)
		vCheap := "newest present build differs from the build this artifact was last proven on"
		vOracle := fmt.Sprintf("re-run the %s primitive on a %s guest: if the Gate-0 artifact reproduces, record a fresh outcome with build=%s (upgrade admits next window); if it no longer fires, record patch-sufficiency verdict=sufficient build=%s and close the upgrade as patched-on-newest", firstNonEmpty([]string{targetLead}, "unknown"), newestBuild, newestBuild, newestBuild)
		vStop := fmt.Sprintf("a fresh Gate-0 artifact on build=%s is recorded, or a patch-sufficiency row on build=%s marks it patched/closed", newestBuild, newestBuild)
		vProgress := fmt.Sprintf("patch-status for %s on newest build %s is recorded (fresh artifact or patch-sufficiency verdict)", compactLeadKey(targetLead), newestBuild)
		return []yieldNextItem{{
			Kind:             yieldQueueKindCapabilityOpportunity,
			Priority:         80,
			LeadKey:          verifyLead,
			Stage:            "verify-on-latest",
			Skill:            "appleworm-pass-provenance",
			NextCommand:      fmt.Sprintf("./bin/appleworm-mem yield-plan stage -text %s -json && ./bin/appleworm-mem feedback action -lead %s -action-type verify -target %s -input %s -cheap-filter %s -oracle %s -expected-artifact %s -stop-rule %s -loop-kind proactive -loop-trigger feedback-row -progress-marker %s", shellQuote(targetLead), shellQuote(verifyLead), shellQuote("verify-on-latest:"+targetLead), shellQuote(vInput), shellQuote(vCheap), shellQuote(vOracle), shellQuote("fresh Gate-0 artifact on build="+newestBuild+" or patch-sufficiency row"), shellQuote(vStop), shellQuote(vProgress)),
			Why:              fmt.Sprintf("artifact-to-impact-upgrade would spend cycles on %s whose only runtime proof is build %s, older than the newest present build %s; verify liveness on %s first so an already-patched bug is not chased", firstNonEmpty([]string{targetLead}, "unknown"), targetArtifactBuild, newestBuild, newestBuild),
			RequiredArtifact: fmt.Sprintf("fresh Gate-0 artifact on build=%s, or patch-sufficiency row (build=%s) closing it as patched", newestBuild, newestBuild),
			RejectIf:         "impact-upgrade cycles are spent before the primitive is re-verified live on the newest present build",
			StopRule:         vStop,
			LoopKind:         "proactive",
			LoopTrigger:      "feedback-row",
			ProgressMarker:   vProgress,
		}}
	}
	input := fmt.Sprintf("recent window: %d artifact(s), %d converted, %d positive; highest-potential artifact lead=%s reward=%.0f", artifacts, converted, positive, firstNonEmpty([]string{targetLead}, "unknown"), targetReward)
	oracle := fmt.Sprintf("drive the highest-potential held artifact (%s) through yield-plan stage to Target Flag/PC/PAC/distinct-victim side effect; arm observer before trigger, keep payload structure-preserving, and if every conversion path fails record a complete hard-wall observation", firstNonEmpty([]string{targetLead}, "unknown"))
	cheapFilter := "yield-plan stage admits this artifact and no current converted outcome or complete hard-wall observation already exists for it"
	stopRule := "one boundary-crossing Gate-0 artifact is recorded, or paired hard-wall observation names primitive, target, failed conversion step, alternate shaping, and root cause"
	progressMarker := fmt.Sprintf("artifact-to-impact conversion state changes for %s or paired hard-wall observation records exact blocker", compactLeadKey(targetLead))
	return []yieldNextItem{{
		Kind:             yieldQueueKindCapabilityOpportunity,
		Priority:         79,
		LeadKey:          lead,
		Stage:            "conversion-oracle",
		Skill:            "feedback-loop-optimizer",
		NextCommand:      fmt.Sprintf("./bin/appleworm-mem yield-plan stage -text %s -json && ./bin/appleworm-mem feedback action -lead %s -action-type verify -target %s -input %s -cheap-filter %s -oracle %s -expected-artifact %s -stop-rule %s -loop-kind proactive -loop-trigger feedback-row -progress-marker %s", shellQuote(targetLead), shellQuote(lead), shellQuote("artifact-to-impact-upgrade:"+targetLead), shellQuote(input), shellQuote(cheapFilter), shellQuote(oracle), shellQuote("conversion artifact (crash/log/FLAG/protected readback) or hard-wall note with primitive, target, failed_step, alternate_shaping, root_cause"), shellQuote(stopRule), shellQuote(progressMarker)),
		Why:              fmt.Sprintf("recent outcome window has %d artifact(s) but zero converted outcomes; focus highest-potential artifact %s on target-flag/PC/PAC/distinct-victim upgrade before new breadth", artifacts, firstNonEmpty([]string{targetLead}, "unknown")),
		RequiredArtifact: "one artifact converted to a boundary-crossing Gate-0 outcome, or a complete hard-wall observation naming primitive, target, failed conversion step, alternate shaping, and root cause",
		RejectIf:         "new breadth lead is chased while this artifact remains unconverted and no hard-wall observation exists",
		StopRule:         stopRule,
		LoopKind:         "proactive",
		LoopTrigger:      "feedback-row",
		ProgressMarker:   progressMarker,
	}}
}

func artifactToImpactUpgradeSuppressedByFeedback(lead string, records []learning.FeedbackRecord) bool {
	lead = yieldNextCanonicalLeadKey(lead)
	if lead == "" {
		return false
	}
	latestSeq := -1
	var latest learning.FeedbackRecord
	for i, record := range records {
		if record.Kind != "observation" || yieldNextCanonicalLeadKey(record.Lead) != lead {
			continue
		}
		if latestSeq < 0 || record.Unix > latest.Unix || (record.Unix == latest.Unix && i > latestSeq) {
			latest = record
			latestSeq = i
		}
	}
	if latestSeq < 0 || latest.ResourceDelta {
		return false
	}
	if strings.TrimSpace(latest.Artifact) == "" {
		return false
	}
	failureClass := normalizeBountyAttemptState(latest.FailureClass)
	nextAction := normalizeBountyAttemptState(latest.NextAction)
	if failureClass == "reachability-wall" && nextAction == "suppress" {
		return true
	}
	outcome := normalizeBountyAttemptState(latest.Outcome)
	if (outcome == "wall" || outcome == "walled" || outcome == "rejected") &&
		(failureClass == "" || failureClass == "none" || failureClass == "reachability-wall") &&
		(nextAction == "pivot" || nextAction == "suppress" || nextAction == "no-change") {
		return true
	}
	return false
}

func yieldNextCanonicalLeadKey(lead string) string {
	lead = strings.TrimSpace(lead)
	for strings.HasPrefix(lead, "yield:") {
		lead = strings.TrimPrefix(lead, "yield:")
	}
	return lead
}

// yieldNextFromFeedbackFailureClassRemediation emits a capability-opportunity
// for the most common non-none failure class in recent structured feedback.
// It routes the next self-improvement pass to the measured blocker instead of
// letting the class silently accumulate.
func yieldNextFromFeedbackFailureClassRemediation(opts yieldNextOptions) []yieldNextItem {
	opts = opts.withLedgers()
	counts := map[string]int{}
	subtypeCounts := map[string]map[string]int{}
	specificCounts := map[string]int{}
	latestFailure := map[string]int64{}
	latestRemediation := map[string]int64{}
	latestUnix := int64(0)
	const remediationPrefix = "capability-opportunity:feedback-failure-class-remediation:"
	for i, record := range opts.feedback {
		if strings.ToLower(strings.TrimSpace(record.Kind)) != "observation" {
			continue
		}
		fc := strings.ToLower(strings.TrimSpace(record.FailureClass))
		st := feedbackFailureClassRemediationSubtype(fc, record.FailureSubtype)
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(record.Lead)), remediationPrefix) {
			if leadClass, leadSubtype, ok := feedbackFailureClassRemediationLeadParts(record.Lead); ok {
				if fc == "" || fc == "none" {
					fc = leadClass
					st = leadSubtype
				} else if fc == leadClass && leadSubtype != "" && (st == "" || st == "unknown") {
					// A remediation row typed with the class but no subtype is
					// keyed by the subtype its lead names, else it never parks
					// the subtype-specific re-lease loop.
					st = leadSubtype
				}
			}
			if fc == "" || fc == "none" {
				continue
			}
			key := fc + "\x00" + st
			if record.Unix > latestRemediation[key] {
				latestRemediation[key] = record.Unix
			}
			continue
		}
		if fc == "" || fc == "none" {
			continue
		}
		if feedbackFailureClassRemediationHistoricalTartVMBlocker(record, fc, st) {
			continue
		}
		if fc == "reachability-wall" && st == "guard-present" {
			// A per-lead target-hardening verdict (the guard exists on that
			// build), not a loop defect: a meta-evolve cycle can only end
			// NO-CHANGE, so it never counts toward the remediation lane.
			continue
		}
		if feedbackFailureClassRemediationIssueLaneOwned(record, fc) {
			continue
		}
		if feedbackFailureClassRemediationSuperseded(opts.feedback, i, record, fc, st) {
			continue
		}
		key := fc + "\x00" + st
		counts[fc]++
		if subtypeCounts[fc] == nil {
			subtypeCounts[fc] = map[string]int{}
		}
		if st != "" {
			subtypeCounts[fc][st]++
		}
		if specificKey := feedbackFailureClassRemediationSpecificKey(record, fc, st); specificKey != "" {
			specificCounts[specificKey]++
		}
		if record.Unix > latestFailure[key] {
			latestFailure[key] = record.Unix
		}
		if record.Unix > latestUnix {
			latestUnix = record.Unix
		}
	}
	if len(counts) == 0 {
		return nil
	}
	var topClass string
	var topCount int
	for class, count := range counts {
		if count > topCount {
			topClass = class
			topCount = count
		}
	}
	if topClass == "" || topCount < 3 {
		return nil
	}
	topSubtype := ""
	var topSubtypeCount int
	for st, count := range subtypeCounts[topClass] {
		if count > topSubtypeCount {
			topSubtype = st
			topSubtypeCount = count
		}
	}
	remediationCount := topCount
	if topSubtype != "" {
		remediationCount = topSubtypeCount
		if remediationCount < 3 {
			return nil
		}
	}
	// Do not re-emit if a recent action already targets this exact class/subtype
	// without a paired observation.
	pendingAction := false
	actionUnix := int64(0)
	for _, record := range opts.feedback {
		if strings.ToLower(strings.TrimSpace(record.Kind)) != "action" {
			continue
		}
		if feedbackFailureClassRemediationLeadMatches(record.Lead, topClass, topSubtype) {
			pendingAction = true
			if record.Unix > actionUnix {
				actionUnix = record.Unix
			}
		}
	}
	if pendingAction {
		for _, record := range opts.feedback {
			if record.Unix <= actionUnix {
				continue
			}
			if strings.ToLower(strings.TrimSpace(record.Kind)) == "observation" &&
				feedbackFailureClassRemediationLeadMatches(record.Lead, topClass, topSubtype) {
				pendingAction = false
				break
			}
		}
	}
	if pendingAction {
		return nil
	}
	if topSubtype == "producer-absent" {
		// A static producer is an exact lead/build-pair input, not a fleet
		// resource like a VM, GUI session, or attached device. Even repeated
		// producer-absent rows do not carry the concrete producer, consumer,
		// trigger, observer, and denied-baseline commands needed to generate an
		// executable packet. Per-lead resource gates already park these rows
		// until a structured producer resource_delta appears; emitting a generic
		// capability packet only creates TODO-only churn.
		return nil
	}
	if topClass == "transient-infra" && topSubtype == "lab-base-absent" {
		// Missing exact Tart bases are routed by the typed base-demand queue.
		// A generic remediation row makes historical CVE-victim demand look
		// like current Tart health repair after host-exact bases are healthy.
		return nil
	}
	key := topClass + "\x00" + topSubtype
	if latestRemediation[key] >= latestFailure[key] {
		return nil
	}
	// A completed remediation that confirms an external resource is still absent
	// must not be re-run merely because another lead encounters the same absent
	// resource. Reopen only after a newer, subtype-matched structured resource
	// delta. Non-resource failures retain the ordinary new-failure retry policy.
	if latestRemediation[key] > 0 && resourceAbsenceSubtype(topSubtype) {
		if resourceAbsenceClass(topSubtype) == "static-input" {
			// A seed or staged build belongs to one lead. Its resource_delta
			// admits that lead through the per-lead gate; it cannot repair a
			// heterogeneous fleet-wide prerequisite-missing cluster.
			return nil
		}
		resourceRecovered := false
		for _, record := range opts.feedback {
			if record.Unix <= latestRemediation[key] || !record.ResourceDelta {
				continue
			}
			if strings.EqualFold(strings.TrimSpace(record.FailureSubtype), topSubtype) {
				resourceRecovered = true
				break
			}
		}
		if !resourceRecovered {
			return nil
		}
	}
	lead := "capability-opportunity:feedback-failure-class-remediation:" + topClass
	if topSubtype != "" {
		lead += ":" + topSubtype
	}
	displaySubtype := firstNonEmpty([]string{topSubtype}, "none")
	input := fmt.Sprintf("top feedback observation failure class=%s count=%d subtype=%s", topClass, remediationCount, displaySubtype)
	nextCommand := feedbackFailureClassRemediationCommand(lead, topClass, topSubtype, input, remediationCount)
	requiredArtifact := "feedback action/observation pair named with failure_class and, when applicable, failure_subtype; or a typed NO-CHANGE observation with root cause"
	if topClass == "reachability-wall" && topSubtype == "legacy-untyped" {
		requiredArtifact = "source/test evidence that future reachability-wall retry-later observations carry a typed failure_subtype, or a paired legacy-untyped migration observation; do not infer subtypes from historical prose"
	}
	return []yieldNextItem{{
		Kind:             yieldQueueKindCapabilityOpportunity,
		Priority:         76,
		LeadKey:          lead,
		Stage:            "feedback-class-remediation",
		Skill:            "feedback-loop-optimizer",
		NextCommand:      nextCommand,
		Why:              fmt.Sprintf("top feedback observation failure class %s count=%d subtype=%s; route next self-change to this measured blocker", topClass, remediationCount, displaySubtype),
		RequiredArtifact: requiredArtifact,
		RejectIf:         "failure class is suppressed without a paired observation or the next unrelated lead is chased without addressing the measured blocker",
		OracleContract: &yieldOracleContract{
			Kind:             "blocker-specific-learning-cycle",
			Target:           topClass + ":" + displaySubtype,
			RequiredArtifact: requiredArtifact,
			RejectIf:         "remediation is claimed without a newer paired feedback observation for the same typed failure_class/failure_subtype, or without a typed NO-CHANGE root cause",
			Oracle:           "feedback ledger plus the checker named in the emitted feedback action",
			Metric:           "latest remediation observation for the exact failure_class/failure_subtype is newer than the latest triggering failure, or records typed NO-CHANGE with root cause",
		},
		FailureClass:   topClass,
		FailureSubtype: topSubtype,
		NextAction:     "modify",
	}}
}

func feedbackFailureClassRemediationSuperseded(records []learning.FeedbackRecord, index int, record learning.FeedbackRecord, class, subtype string) bool {
	lead := strings.ToLower(strings.TrimSpace(record.Lead))
	if lead == "" {
		return false
	}
	class = strings.ToLower(strings.TrimSpace(class))
	subtype = strings.ToLower(strings.TrimSpace(subtype))
	for i := index + 1; i < len(records); i++ {
		later := records[i]
		if strings.ToLower(strings.TrimSpace(later.Kind)) != "observation" {
			continue
		}
		if strings.ToLower(strings.TrimSpace(later.Lead)) != lead {
			continue
		}
		if later.Unix < record.Unix {
			continue
		}
		laterClass := strings.ToLower(strings.TrimSpace(later.FailureClass))
		laterSubtype := feedbackFailureClassRemediationSubtype(laterClass, later.FailureSubtype)
		if laterClass == class && laterSubtype == subtype {
			continue
		}
		return true
	}
	return false
}

// feedbackFailureClassRemediationIssueLaneOwned reports whether an observation
// belongs to the structured issue-intake lane rather than to class remediation.
// Rows on appleworm-issue:* leads are routed and retired by their own resolution_key
// owner lane; failure_class=pipeline-alert is the intake envelope itself, not a
// root-cause class. Counting them here re-opened the class-remediation row on
// every new intake alert, so each serve burned a lease with no possible progress
// (work/overseer-source-requests/20261015-pipeline-alert-class-remediation-envelope-loop.md).
func feedbackFailureClassRemediationIssueLaneOwned(record learning.FeedbackRecord, class string) bool {
	if !strings.HasPrefix(strings.ToLower(strings.TrimSpace(record.Lead)), "appleworm-issue:") {
		return false
	}
	if strings.ToLower(strings.TrimSpace(class)) == "pipeline-alert" {
		return true
	}
	return strings.TrimSpace(record.ResolutionKey) != ""
}

// feedbackFailureClassRemediationHistoricalTartVMBlocker prefers the record's STRUCTURED
// BlockerClass and only falls back to the phrase matcher for rows written before the field.
// The matcher joins five free-text fields and looks for words like "historical" or "n-1", so a
// note that merely mentioned a build pair was routed as a historical blocker.
func feedbackFailureClassRemediationHistoricalTartVMBlocker(record learning.FeedbackRecord, class, subtype string) bool {
	if strings.ToLower(strings.TrimSpace(class)) != "transient-infra" || strings.ToLower(strings.TrimSpace(subtype)) != "tart-vm" {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(record.BlockerClass)) {
	case "historical-pair":
		return true
	case "live-target":
		return false
	}
	return feedbackFailureClassRemediationHistoricalTartVMBlockerFromText(record, class, subtype)
}

func feedbackFailureClassRemediationHistoricalTartVMBlockerFromText(record learning.FeedbackRecord, class, subtype string) bool {
	if strings.ToLower(strings.TrimSpace(class)) != "transient-infra" || strings.ToLower(strings.TrimSpace(subtype)) != "tart-vm" {
		return false
	}
	text := strings.ToLower(strings.Join([]string{
		record.Lead,
		record.Input,
		record.OracleResult,
		record.Provenance,
		record.MemoryWrite,
	}, " "))
	hasHistoricalContext := containsAnySubstring(text,
		"historical",
		"n-1",
		"old/new",
		"build_pair=",
		"input_pair=",
		"old_cache",
		"new_cache",
		"cve-victim",
		"stock victim",
		"exact-cache",
		"exact caches",
	)
	if !hasHistoricalContext {
		return false
	}
	hasExactAbsence := strings.Contains(text, "no exact") ||
		strings.Contains(text, "lacks exact") ||
		(strings.Contains(text, "absent") && (strings.Contains(text, "base") || strings.Contains(text, "victim"))) ||
		strings.Contains(text, "not admitted")
	hasRuntimeResource := strings.Contains(text, "base") ||
		strings.Contains(text, "victim") ||
		strings.Contains(text, "lab inventory") ||
		strings.Contains(text, "tart inventory")
	return hasExactAbsence && hasRuntimeResource
}

func containsAnySubstring(text string, needles ...string) bool {
	for _, needle := range needles {
		if strings.Contains(text, needle) {
			return true
		}
	}
	return false
}

func feedbackFailureClassRemediationSpecificKey(record learning.FeedbackRecord, class, subtype string) string {
	class = strings.ToLower(strings.TrimSpace(class))
	subtype = strings.ToLower(strings.TrimSpace(subtype))
	if subtype != "producer-absent" {
		return ""
	}
	lead := strings.ToLower(strings.TrimSpace(record.Lead))
	if lead == "" {
		return ""
	}
	return class + "\x00" + subtype + "\x00" + lead
}

func feedbackFailureClassRemediationMaxSpecificCount(counts map[string]int, class, subtype string) int {
	prefix := strings.ToLower(strings.TrimSpace(class)) + "\x00" + strings.ToLower(strings.TrimSpace(subtype)) + "\x00"
	maxCount := 0
	for key, count := range counts {
		if strings.HasPrefix(key, prefix) && count > maxCount {
			maxCount = count
		}
	}
	return maxCount
}

func feedbackFailureClassRemediationLeadParts(lead string) (class, subtype string, ok bool) {
	const prefix = "capability-opportunity:feedback-failure-class-remediation:"
	lead = strings.ToLower(strings.TrimSpace(lead))
	if !strings.HasPrefix(lead, prefix) {
		return "", "", false
	}
	parts := strings.Split(strings.TrimPrefix(lead, prefix), ":")
	if len(parts) == 0 || strings.TrimSpace(parts[0]) == "" {
		return "", "", false
	}
	class = strings.TrimSpace(parts[0])
	if len(parts) > 1 {
		subtype = strings.TrimSpace(parts[1])
	}
	return class, subtype, true
}

func feedbackFailureClassRemediationLeadMatches(lead, class, subtype string) bool {
	gotClass, gotSubtype, ok := feedbackFailureClassRemediationLeadParts(lead)
	if !ok {
		return false
	}
	return gotClass == strings.ToLower(strings.TrimSpace(class)) &&
		gotSubtype == strings.ToLower(strings.TrimSpace(subtype))
}

func feedbackFailureClassRemediationSubtype(class, subtype string) string {
	class = strings.ToLower(strings.TrimSpace(class))
	subtype = strings.ToLower(strings.TrimSpace(subtype))
	if subtype == "none" {
		subtype = ""
	}
	if class == "reachability-wall" && subtype == "" {
		return "legacy-untyped"
	}
	return subtype
}

func feedbackFailureClassRemediationProgressMarker(class, subtype string) string {
	class = firstNonEmpty([]string{strings.TrimSpace(class)}, "unknown")
	subtype = firstNonEmpty([]string{strings.TrimSpace(subtype)}, "none")
	return fmt.Sprintf("latest feedback remediation observation changes failure_class=%s failure_subtype=%s state or records typed NO-CHANGE root cause", class, subtype)
}

// feedbackFailureClassRemediationCommand returns a concrete remediation command
// for transient-infra subtypes when appleworm-mem doctor is healthy. For other
// classes or when doctor is not healthy, it falls back to the meta-evolve
// action so the loop does not pretend to auto-resolve an unknown blocker.
func feedbackFailureClassRemediationCommand(lead, class, subtype, input string, count int) string {
	displaySubtype := firstNonEmpty([]string{subtype}, "none")
	metaEvolveOracle := fmt.Sprintf("make the next self-change target failure_class=%s failure_subtype=%s or explicitly choose NO-CHANGE", class, displaySubtype)
	metaEvolveExpected := "feedback action/observation pair named with failure_class; top failure class count stops increasing in recent feedback view"
	metaEvolveCheapFilter := "confirm the same failure_class/failure_subtype still dominates recent feedback before changing source or recording NO-CHANGE"
	metaEvolveStopRule := fmt.Sprintf("paired feedback observation for failure_class=%s failure_subtype=%s is recorded, or a typed NO-CHANGE observation names the root cause", class, displaySubtype)
	progressMarker := feedbackFailureClassRemediationProgressMarker(class, displaySubtype)
	if class == "reachability-wall" && subtype == "legacy-untyped" {
		metaEvolveOracle = "repair the feedback producer/schema boundary so future reachability-wall retry-later observations carry a typed failure_subtype; do not infer historical subtypes from prose"
		metaEvolveExpected = "source/test evidence for typed reachability-wall subtype emission, or a paired legacy-untyped migration observation with root cause"
		metaEvolveCheapFilter = "confirm recent reachability-wall observations still lack failure_subtype; treat legacy-untyped as a migration target, not a real boundary subtype"
		metaEvolveStopRule = "future reachability-wall retry-later observations require failure_subtype, or a typed legacy-untyped NO-CHANGE observation names the migration blocker"
	}
	metaEvolve := fmt.Sprintf("./bin/appleworm-mem feedback action -lead %s -action-type meta-evolve -target %s -input %s -cheap-filter %s -oracle %s -expected-artifact %s -stop-rule %s -loop-kind proactive -loop-trigger feedback-row -progress-marker %s",
		shellQuote(lead), shellQuote("feedback failure class remediation"), shellQuote(input), shellQuote(metaEvolveCheapFilter), shellQuote(metaEvolveOracle), shellQuote(metaEvolveExpected), shellQuote(metaEvolveStopRule), shellQuote(progressMarker))
	if class != "transient-infra" {
		return metaEvolve
	}
	transientAction := func(target, oracle, expected string) string {
		cheapFilter := fmt.Sprintf("doctor PASS and recent feedback still shows failure_class=transient-infra failure_subtype=%s before rerunning this recheck", subtype)
		stopRule := fmt.Sprintf("paired observation records whether failure_subtype=%s cleared with resource_delta or remains a typed blocker", subtype)
		return fmt.Sprintf("./bin/appleworm-mem feedback action -lead %s -action-type verify -target %s -input %s -cheap-filter %s -oracle %s -expected-artifact %s -stop-rule %s -loop-kind proactive -loop-trigger feedback-row -progress-marker %s",
			shellQuote(lead), shellQuote(target), shellQuote(input), shellQuote(cheapFilter), shellQuote(oracle), shellQuote(expected), shellQuote(stopRule), shellQuote(feedbackFailureClassRemediationProgressMarker("transient-infra", displaySubtype)))
	}
	switch subtype {
	case "tart-vm":
		return fmt.Sprintf("id=feedback-remediation-tart-vm-$(date -u +%%Y%%m%%dT%%H%%M%%SZ); ./bin/appleworm-mem feedback action -id \"$id\" -lead %s -action-type verify -target %s -input %s -cheap-filter %s -oracle %s -expected-artifact %s -stop-rule %s -loop-kind proactive -loop-trigger feedback-row -progress-marker %s && if ./bin/appleworm-mem doctor && ./bin/appleworm-mem verify-vm -sip-on -smoke && ./bin/appleworm-mem verify-vm -sip-off -smoke; then ./bin/appleworm-mem feedback observation -id \"$id\" -lead %s -outcome runnable -oracle-result %s -artifact NONE -failure-class none -failure-subtype tart-vm -next-action extend -resource-delta -memory-write %s; else rc=$?; ./bin/appleworm-mem feedback observation -id \"$id\" -lead %s -outcome hold -oracle-result \"Tart VM health smoke failed rc=$rc; transient-infra tart-vm count=%d remains\" -artifact NONE -failure-class transient-infra -failure-subtype tart-vm -next-action retry-later -memory-write %s; exit $rc; fi",
			shellQuote(lead),
			shellQuote("Tart VM health remediation"),
			shellQuote(input),
			shellQuote("recent feedback still shows failure_class=transient-infra failure_subtype=tart-vm before rerunning smoke"),
			shellQuote("doctor plus SIP-on/SIP-off verify-vm smoke"),
			shellQuote("paired observation records Tart VM smoke PASS resource_delta or typed tart-vm blocker"),
			shellQuote("resource_delta if both SIP-on and SIP-off verify-vm smoke pass, otherwise retry-later typed tart-vm blocker observation"),
			shellQuote(feedbackFailureClassRemediationProgressMarker("transient-infra", "tart-vm")),
			shellQuote(lead),
			shellQuote(fmt.Sprintf("Tart VM health confirmed after doctor PASS; transient-infra tart-vm count=%d cleared", count)),
			shellQuote("./bin/appleworm-mem intervene -tier loop -scope tart-vm -change 'Tart VM health smoke PASS for SIP-on and SIP-off'"),
			shellQuote(lead),
			count,
			shellQuote("./bin/appleworm-mem intervene -tier loop -scope tart-vm -change 'Tart VM health smoke still failing; keep Tart-gated leads retry-later'"),
		)
	case "producer-absent":
		packetPath := fmt.Sprintf("work/producers/%s/producer-packet.json", compactLeadKey(lead))
		return fmt.Sprintf("./bin/appleworm-mem doctor && ./scripts/producer-materialize.sh --lead %s --out %s && %s",
			shellQuote(lead), shellQuote(packetPath),
			transientAction("producer-materialization:"+lead, "fill the generated producer packet with exact producer, consumer, trigger, and observer commands, then run the trigger with observer armed before payload delivery", "producer/consumer/trigger/observer packet with denied baseline and artifact path"))
	case "session-absent":
		return "./bin/appleworm-mem doctor && " + transientAction("coredevice-session:"+lead, "check attached device/simulator session and record whether the session absent failure reproduces after doctor PASS", "paired observation naming failure_class=transient-infra failure_subtype=session-absent and whether session is available")
	case "slack-webhook":
		return "./bin/appleworm-mem doctor && " + transientAction("slack-webhook-delivery:"+lead, "test Slack webhook delivery and record whether the transient delivery failure reproduces after doctor PASS", "paired observation naming failure_class=transient-infra failure_subtype=slack-webhook and delivery result")
	case "hunter-timeout":
		return "./bin/appleworm-mem doctor && " + transientAction("hunter-timeout-policy:"+lead, "inspect killed-cycle transcript for too-soon kill versus true no-progress and record the classification", "paired observation naming failure_class=transient-infra failure_subtype=hunter-timeout and whether timeout policy adjustment is warranted")
	case "harness-signal":
		return "./bin/appleworm-mem doctor && " + transientAction("verify-vm-harness-signal:"+lead, "inspect verify-vm action closure and stale Tart runner cleanup, then run one SIP-on smoke after doctor PASS", "paired observation naming failure_class=transient-infra failure_subtype=harness-signal and whether verify-vm writes its own observation before exit")
	case "resource-pressure":
		return "./bin/appleworm-mem doctor && " + transientAction("resource-pressure:"+lead, "measure heavy-job coexistence and MLX batch size under doctor PASS, then record resource posture delta", "paired observation naming failure_class=transient-infra failure_subtype=resource-pressure and resource posture improvement")
	case "provider-cap":
		return "./bin/appleworm-mem doctor && " + transientAction("cloud-provider-cap:"+lead, "confirm provider cap cleared or route the next window to deterministic/offline work and record provider heartbeat", "paired observation naming failure_class=transient-infra failure_subtype=provider-cap and provider state")
	default:
		return metaEvolve
	}
}

func (opts yieldNextOptions) withLedgers() yieldNextOptions {
	if !opts.ledgersLoaded {
		opts.bountyFeedback = feedbackRecordsForYieldNext(yieldNextBountyHistoryWindow)
		opts.feedback = opts.bountyFeedback
		if len(opts.feedback) > yieldNextFeedbackWindow {
			opts.feedback = opts.feedback[len(opts.feedback)-yieldNextFeedbackWindow:]
		}
		opts.chainOutcomes = outcomeEventsForYieldNext(yieldNextOutcomeWindow)
		opts.bountyOutcomes = opts.chainOutcomes
		opts.outcomes = opts.chainOutcomes
		if len(opts.outcomes) > yieldNextFeedbackWindow {
			opts.outcomes = opts.outcomes[len(opts.outcomes)-yieldNextFeedbackWindow:]
		}
		opts.findings = learning.ConfirmedFindings()
		opts.openEscalations = escalationsForYieldNext("open")
		opts.walledEscalations = escalationsForYieldNext("walled")
		opts.ledgersLoaded = true
	}
	return opts
}

func (opts yieldNextOptions) auditSpotcheckFeedback() []learning.FeedbackRecord {
	if len(opts.bountyFeedback) > 0 {
		return opts.bountyFeedback
	}
	return opts.feedback
}

func filterBlockedPackageReadyItems(items []yieldNextItem) []yieldNextItem {
	blockedPackages := map[string]bool{}
	hasSubmittedPackageReady := false
	for _, item := range items {
		if item.Kind == yieldQueueKindPackageReady && packageDirMatchesSubmittedSurface(item.PackageDir) {
			hasSubmittedPackageReady = true
		}
		if !packageReadyBlockingItem(item) {
			continue
		}
		blockedPackages[filepath.Clean(item.PackageDir)] = true
	}
	if len(blockedPackages) == 0 && !hasSubmittedPackageReady {
		return items
	}
	out := make([]yieldNextItem, 0, len(items))
	for _, item := range items {
		if item.Kind == yieldQueueKindPackageReady && packageDirMatchesSubmittedSurface(item.PackageDir) {
			continue
		}
		if item.Kind == yieldQueueKindPackageReady && item.PackageDir != "" && blockedPackages[filepath.Clean(item.PackageDir)] {
			continue
		}
		out = append(out, item)
	}
	return out
}

func packageReadyBlockingItem(item yieldNextItem) bool {
	if item.PackageDir == "" || item.Kind == yieldQueueKindPackageReady || !packageReadyBlockingKind(item.Kind) {
		return false
	}
	status := canonicalYieldNextPackageStatus(item.Status)
	if yieldNextPackageReadyBlockingSuppressedByStatus(item, item.Status) || yieldNextPackageReadyBlockingSuppressedByStatus(item, item.StatusSubstatus) {
		return false
	}
	switch status {
	case "submit-ready":
		return packageReadyConversionRepairItem(item)
	default:
		return true
	}
}

func canonicalYieldNextPackageStatus(raw string) string {
	if canon, err := canonicalPackageStatus(raw); err == nil {
		return canon
	}
	return strings.ToLower(strings.TrimSpace(raw))
}

func yieldNextPackageReadyBlockingSuppressedByStatus(item yieldNextItem, raw string) bool {
	status := canonicalYieldNextPackageStatus(raw)
	switch status {
	case "sent", "suppressed", "duplicate-sent", "duplicate-suppressed", "follow-up-evidence", "addendum-ready", "quarantined":
		return true
	case "submit-ready":
		return !packageReadyConversionRepairItem(item)
	case "hold", "gated-review":
		owner := strings.ToLower(strings.TrimSpace(item.Owner))
		return owner == "operator" || owner == "external"
	default:
		return false
	}
}

func packageReadyConversionRepairItem(item yieldNextItem) bool {
	owner := strings.ToLower(strings.TrimSpace(item.Owner))
	if owner == "operator" || owner == "external" {
		return false
	}
	switch item.Kind {
	case yieldQueueKindTargetFlagUpgrade, yieldQueueKindImpactUpgrade:
		return true
	default:
		return false
	}
}

func packageReadyBlockingKind(kind string) bool {
	switch kind {
	case yieldQueueKindPackageBlocker, yieldQueueKindPackageRepair, yieldQueueKindPackageUpgrade, yieldQueueKindPackageQuarantine, yieldQueueKindChainComponent, yieldQueueKindChainUpgrade, yieldQueueKindChainLaneCluster, yieldQueueKindCombinedVicinity, yieldQueueKindConversionPressure, yieldQueueKindStaleStage, yieldQueueKindTargetFlagUpgrade, yieldQueueKindImpactUpgrade:
		return true
	default:
		return false
	}
}

// yieldNextItemAutonomousPreTargetBlocked reports rows gated by a typed
// pre-target resource/admission prerequisite rather than target execution.
// Autonomous hunters should spend slots on the paired blocker-unlock row, not
// repeatedly re-lease the original target row before the resource changes.
func yieldNextItemAutonomousPreTargetBlocked(item yieldNextItem) bool {
	switch item.Kind {
	case "blocker-unlock", "queue-recovery", yieldQueueKindCapabilityOpportunity:
		return false
	}
	status := normalizeBountyAttemptState(item.Status)
	substatus := normalizeBountyAttemptState(item.StatusSubstatus)
	blockerClass := normalizeBountyAttemptState(item.BlockerClass)
	failureClass := normalizeBountyAttemptState(item.FailureClass)
	failureSubtype := normalizeBountyAttemptState(item.FailureSubtype)
	nextAction := normalizeBountyAttemptState(item.NextAction)
	if blockerClass == "producer-materialization" {
		return true
	}
	if status == "producer-materialization-required" || substatus == "producer-materialization-required" {
		return true
	}
	if item.HardwareGated {
		return true
	}
	if status == "verification-lab-blocked" || substatus == "verification-lab-blocked" {
		return true
	}
	if resourceAbsenceClass(failureSubtype) == "" {
		return false
	}
	if yieldNextAutonomousPreTargetBlockerClass(blockerClass) && yieldNextRowBlockerNoProgressStatus(item) {
		return true
	}
	if !yieldNextAutonomousPreTargetFailureClass(failureClass) {
		return false
	}
	if nextAction != "" && nextAction != "retry-later" {
		return false
	}
	return yieldNextAutonomousPreTargetStatus(status) ||
		yieldNextAutonomousPreTargetStatus(substatus) ||
		yieldNextRowBlockerNoProgressStatus(item)
}

func yieldNextAutonomousPreTargetBlockerClass(class string) bool {
	switch normalizeBountyAttemptState(class) {
	case "producer-materialization", "external-admission", "admission-delta-required", "verification-lab":
		return true
	default:
		return false
	}
}

func yieldNextAutonomousPreTargetFailureClass(class string) bool {
	switch normalizeBountyAttemptState(class) {
	case "transient-infra", "reachability-wall":
		return true
	default:
		return false
	}
}

func yieldNextAutonomousPreTargetStatus(status string) bool {
	switch normalizeBountyAttemptState(status) {
	case "prerequisite-gated", "verification-lab-blocked", "producer-materialization-required":
		return true
	default:
		return false
	}
}

func filterAutonomousBlockedProducerRows(items []yieldNextItem) []yieldNextItem {
	now := time.Now().Unix()
	hardLeaseBlocks := yieldNextFoldEscalationKeys(learning.EscalationHardLeaseBlocks(now))
	withholds := learning.EscalationQueueWithholds(now)
	awaiting := awaitingOperatorEscalationsForYieldNext()
	out := make([]yieldNextItem, 0, len(items))
	dropped, parked, walled := 0, 0, 0
	awaitingOperator := map[string]bool{}
	for _, item := range items {
		if yieldNextItemAutonomousPreTargetBlocked(item) || yieldNextItemWorkspaceManifestBlocksAutonomous(item) {
			continue
		}
		if esc, ok := yieldNextItemAwaitingOperator(item, awaiting); ok {
			awaitingOperator[esc.LeadKey] = true
			continue
		}
		if w, ok := yieldNextItemEscalationWithheld(item, withholds); ok {
			switch w.Kind {
			case learning.EscalationWithholdTerminalWall:
				walled++
			default:
				parked++
			}
			continue
		}
		if yieldNextItemEscalationLeaseBlocked(item, hardLeaseBlocks) {
			dropped++
			continue
		}
		out = append(out, item)
	}
	if len(awaitingOperator) > 0 {
		keys := make([]string, 0, len(awaitingOperator))
		for k := range awaitingOperator {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		fmt.Fprintf(os.Stderr, "[yield-plan next] awaiting-operator: withheld rows for %d escalation(s) whose next action is the operator's (packaged decision or filed-ready addendum); they re-enter when the package owner/status changes or the escalation progresses: %s\n", len(keys), strings.Join(keys, ", "))
	}
	if dropped > 0 {
		fmt.Fprintf(os.Stderr, "[yield-plan next] withheld %d row(s) whose lease key carries a hard escalation lease block (resource/pre-target/tool-contract); clear the typed blocker to re-admit\n", dropped)
	}
	if parked > 0 {
		fmt.Fprintf(os.Stderr, "[yield-plan next] withheld %d row(s) parked after %d zero-progress attempts on a persistent resource blocker; lifts on a lead-scoped resource_delta, escalate-reprobe, or real progress\n", parked, learning.EscalationParkAfter())
	}
	if walled > 0 {
		fmt.Fprintf(os.Stderr, "[yield-plan next] withheld %d row(s) whose escalation is walled with no pending next mutation; escalate-reopen or wall-audit re-admits\n", walled)
	}
	return out
}

// awaitingOperatorEscalationsForYieldNext is swappable so tests can inject the typed set.
var awaitingOperatorEscalationsForYieldNext = learning.AwaitingOperatorEscalations

// yieldNextAwaitingOperatorExemptKind lists rows that ARE the operator-facing or package-handling work
// for the lead (packaging, repair, the addendum lane) and the control-plane kinds; every other lane that
// would re-serve the lead for runtime work (conversion-pressure, chain-*, target-flag-upgrade,
// stale-stage, finish-me, high-reward-lead, ...) is withheld while the escalation awaits the operator.
func yieldNextAwaitingOperatorExemptKind(kind string) bool {
	switch kind {
	case "blocker-unlock", "queue-recovery", yieldQueueKindCapabilityOpportunity,
		yieldQueueKindPackageBlocker, yieldQueueKindPackageRepair, yieldQueueKindPackageUpgrade,
		yieldQueueKindPackageQuarantine, yieldQueueKindPackageReady, yieldQueueKindImpactUpgrade:
		return true
	}
	return yieldNextCoverageReservedKind(kind)
}

// yieldNextItemAwaitingOperator reports whether the row re-serves a lead that
// learning.EscalationAwaitingOperator holds for the operator. Identity is the canonical routing identity
// (learning.LeadRoutingIdentity strips "yield:" and "<kind>|lead:" wrappers) compared EXACTLY, never a
// key substring or row prose. A chain-synthesis row re-serves the lead only when that lead is its sole
// root (the whole remainder after the prefix); a multi-root chain is distinct cross-lead work and stays
// served.
func yieldNextItemAwaitingOperator(item yieldNextItem, awaiting []learning.Escalation) (learning.Escalation, bool) {
	if len(awaiting) == 0 || yieldNextAwaitingOperatorExemptKind(item.Kind) {
		return learning.Escalation{}, false
	}
	for _, raw := range []string{yieldNextItemLeaseLeadKey(item), item.LeadKey} {
		key := learning.EscalationQueueKey(raw)
		if key == "" {
			continue
		}
		ids := []string{learning.LeadRoutingIdentity(key)}
		if root, ok := strings.CutPrefix(key, chainSynthesisLeadKeyPrefix); ok {
			ids = append(ids, learning.LeadRoutingIdentity(root))
		}
		for _, esc := range awaiting {
			escID := learning.LeadRoutingIdentity(esc.LeadKey)
			if escID == "" {
				continue
			}
			for _, id := range ids {
				if id == escID {
					return esc, true
				}
			}
		}
	}
	return learning.Escalation{}, false
}

// yieldNextItemLeaseLeadKey mirrors the hunter's yieldQueueLeaseLeadKey: an explicit lease_key
// wins, else the row identity the hunter leases under, with any yield: prefix trimmed.
func yieldNextItemLeaseLeadKey(item yieldNextItem) string {
	for _, k := range []string{item.LeaseKey, item.LeadKey, item.CueID, item.PackageDir} {
		k = strings.TrimSpace(k)
		for strings.HasPrefix(k, "yield:") {
			k = strings.TrimSpace(strings.TrimPrefix(k, "yield:"))
		}
		if k != "" {
			return k
		}
	}
	return ""
}

// yieldNextItemEscalationLeaseBlocked reports whether `appleworm-mem lease -override-new-method`
// would refuse this row. Control-plane kinds that exist to clear blockers stay admitted.
//
// The lookup is deliberately case-insensitive (learning.EscalationQueueKey): the ledger keys every
// escalation by the LOWER-CASED lead while queue rows keep the hunter's spelling, and the lease
// check itself is exact-case, so a mixed-case row (build ids like 25G72, names like AppleRAID) for a
// blocked lead was served, leased, re-attempted pre-target and re-parked indefinitely. Withholding
// it here, at the queue, is what stops that loop.
func yieldNextItemEscalationLeaseBlocked(item yieldNextItem, hardLeaseBlocks map[string]string) bool {
	if len(hardLeaseBlocks) == 0 {
		return false
	}
	switch item.Kind {
	case "blocker-unlock", "queue-recovery", yieldQueueKindCapabilityOpportunity:
		return false
	}
	key := yieldNextItemLeaseLeadKey(item)
	if key == "" {
		return false
	}
	if _, blocked := hardLeaseBlocks[key]; blocked {
		return true
	}
	_, blocked := hardLeaseBlocks[learning.EscalationQueueKey(key)]
	return blocked
}

// yieldNextFoldEscalationKeys re-keys an escalation index by learning.EscalationQueueKey so a legacy
// mixed-case ledger key and a lower-cased queue key still meet. Two keys folding together keep the
// lexically smaller reason, so the result does not depend on map iteration order.
func yieldNextFoldEscalationKeys(in map[string]string) map[string]string {
	out := make(map[string]string, len(in))
	for key, reason := range in {
		folded := learning.EscalationQueueKey(key)
		if folded == "" {
			continue
		}
		if prev, ok := out[folded]; ok && prev <= reason {
			continue
		}
		out[folded] = reason
	}
	return out
}

// yieldNextEscalationWithholdExemptKind reports queue kinds a zero-progress park or a terminal wall
// must never withhold. Control-plane kinds exist to clear blockers (the paired blocker-unlock row is
// the way OUT of a park). The coverage lanes that own a reserved slot (known-wall REPORTS a wall;
// cve-miss-review / variant-miss-review are retrospective bookkeeping; variant-needs-diff stages the
// missing producer input that a producer-absent park is waiting for) and the packaging /
// chain-conversion kinds (which repair or convert; chain nodes already fold a walled escalation into a
// known-wall row) resolve the state rather than re-run the wall, so withholding them would hide the
// very rows that lift it. The reserved set is DERIVED from the tail-coverage / lifecycle tables.
func yieldNextEscalationWithholdExemptKind(kind string) bool {
	switch kind {
	case "blocker-unlock", "queue-recovery", yieldQueueKindCapabilityOpportunity:
		return true
	}
	return yieldNextCoverageReservedKind(kind) || packageReadyBlockingKind(kind)
}

// yieldNextItemEscalationWithheld reports whether the autonomous queue must not serve this row
// because its lead is a zero-progress park or a terminal wall (typed escalation state, see
// learning.EscalationQueueWithholds). Both the lease key and the lead key are checked: the hunter
// leases under the former and observes under the latter.
func yieldNextItemEscalationWithheld(item yieldNextItem, withholds map[string]learning.EscalationWithhold) (learning.EscalationWithhold, bool) {
	if len(withholds) == 0 || yieldNextEscalationWithholdExemptKind(item.Kind) {
		return learning.EscalationWithhold{}, false
	}
	for _, raw := range []string{yieldNextItemLeaseLeadKey(item), item.LeadKey} {
		key := learning.EscalationQueueKey(raw)
		if key == "" {
			continue
		}
		if w, ok := withholds[key]; ok {
			return w, true
		}
	}
	return learning.EscalationWithhold{}, false
}

func yieldNextItemWorkspaceManifestBlocksAutonomous(item yieldNextItem) bool {
	leadKey := strings.TrimSpace(item.LeadKey)
	if leadKey == "" {
		return false
	}
	status, _, ok := leadManifestHasNoProgressStatus(leadKey)
	return ok && yieldNextQueueNoProgressStatus(status)
}

func filterAutonomousYieldItems(items []yieldNextItem) []yieldNextItem {
	out := make([]yieldNextItem, 0, len(items))
	for _, item := range items {
		if item.Kind == yieldQueueKindPackageReady {
			continue
		}
		if yieldNextHumanOnlyPackageReview(item) {
			continue
		}
		if yieldNextHumanPackageHandoffStatus(item) || yieldNextHumanPackageHandoffSubstatus(item) {
			continue
		}
		// Cooled-no-progress rows can sink below zero priority. Serving them
		// to autonomous hunters wastes cycles and starves actionable work.
		if item.Priority <= 0 {
			continue
		}
		out = append(out, item)
	}
	return out
}

func yieldNextHumanOnlyPackageReview(item yieldNextItem) bool {
	return item.Kind == yieldQueueKindPackageUpgrade &&
		item.PackageDir != "" &&
		packageStatusReviewOnly(item.Status, item.StatusNote)
}

func yieldNextFromAppleCVEs(opts yieldNextOptions) []yieldNextItem {
	opts = opts.withLedgers()
	resourceFeedback := opts.auditSpotcheckFeedback()
	store, err := intelligence.NewAppleCVEStore(intelDBPath())
	if err != nil {
		return nil
	}
	defer store.Close()

	ctx := context.Background()
	var items []yieldNextItem
	appendRow := func(row intelligence.AppleCVEMatrixRow, kind string) {
		item := yieldNextItemForAppleCVE(row, kind)
		if yieldNextLeadLeaseActive(item.LeadKey) {
			return
		}
		if !appleCVERepeatedMethodAdmissible(item, resourceFeedback) {
			return
		}
		applyAppleCVERepeatedMethodPivotGate(&item, resourceFeedback)
		items = append(items, item)
	}
	var missReviewRows []intelligence.AppleCVEMatrixRow
	for _, reviewStatus := range []string{"in-progress", "required"} {
		// Miss-review is APPLEWORM learning debt, not platform-specific variant work:
		// every published Apple CVE needs a structural "could we have found this?"
		// answer even when runtime proof later stays macOS-focused. Sample both
		// ends of the publication stream plus high-priority rows; newest-only
		// windows let old miss-review debt rot forever when the matrix is large.
		var windows [][]intelligence.AppleCVEMatrixRow
		for _, query := range []intelligence.AppleCVEQuery{
			{Product: "all", Status: "all", MissReviewStatus: reviewStatus, Limit: 64, NewestFirst: true},
			{Product: "all", Status: "all", MissReviewStatus: reviewStatus, Limit: 64},
			{Product: "all", Status: "all", MissReviewStatus: reviewStatus, Limit: 64, OldestFirst: true},
		} {
			rows, err := store.Matrix(ctx, query)
			if err == nil {
				windows = append(windows, rows)
			}
		}
		missReviewRows = append(missReviewRows, interleaveAppleCVEMatrixRowWindows(windows)...)
	}
	for _, row := range dedupeAppleCVEMissReviewGroupRows(missReviewRows, 24) {
		if intelligence.AppleCVEMissReviewParkedOnSourceRequest(row) {
			continue
		}
		appendRow(row, yieldQueueKindCVEMissReview)
	}
	needsDiff, err := store.Matrix(ctx, intelligence.AppleCVEQuery{Product: "all", Status: "needs-diff", Limit: appleCVEVariantCandidateLimit(opts), NewestFirst: true})
	if err == nil {
		var ready []intelligence.AppleCVEMatrixRow
		var repair []intelligence.AppleCVEMatrixRow
		for _, row := range needsDiff {
			if appleCVEVariantDiffCacheReady(row) {
				if appleCVEChangedLeafBlockerAwaitingDiffProgress(row, resourceFeedback) {
					continue
				}
				if appleCVEVariantDiffArtifactHandedOff(row) {
					continue
				}
				if appleCVELeadAwaitingResourceDeltaForStage(row.LeadKey, yieldQueueKindVariantDiff, resourceFeedback) {
					continue
				}
				if !appleCVERepeatedMethodAdmissible(yieldNextItemForAppleCVE(row, yieldQueueKindVariantDiff), resourceFeedback) {
					continue
				}
				ready = append(ready, row)
			} else if appleCVEVariantNeedsDiffRepairReady(row) {
				if appleCVELeadAwaitingResourceDeltaForStage(row.LeadKey, yieldQueueKindVariantNeedsDiff, resourceFeedback) {
					continue
				}
				if !appleCVERepeatedMethodAdmissible(yieldNextItemForAppleCVE(row, yieldQueueKindVariantNeedsDiff), resourceFeedback) {
					continue
				}
				repair = append(repair, row)
			}
		}
		for _, row := range dedupeAppleCVEVariantDiffReadyRows(ready, appleCVEVariantDiffReadyEmitLimit(opts, ready)) {
			appendRow(row, yieldQueueKindVariantDiff)
		}
		for _, row := range dedupeAppleCVELeadRows(repair, 4) {
			appendRow(row, yieldQueueKindVariantNeedsDiff)
		}
	}
	diffed, err := store.Matrix(ctx, intelligence.AppleCVEQuery{Product: "all", Status: "diffed", Limit: appleCVEVariantCandidateLimit(opts), NewestFirst: true})
	if err == nil {
		var ready []intelligence.AppleCVEMatrixRow
		var needsLeaf []intelligence.AppleCVEMatrixRow
		var mutations []yieldNextItem
		for _, row := range diffed {
			if item, ok := appleCVEVariantMutationContinuationItem(row, resourceFeedback); ok {
				mutations = append(mutations, item)
				continue
			}
			if appleCVEVariantMutationEvidenceReady(row, resourceFeedback) {
				continue
			}
			if appleCVEVariantMutationBlockedAfterRuntimeTrigger(row.LeadKey, resourceFeedback) {
				continue
			}
			if appleCVELeadAwaitingResourceDeltaForStage(row.LeadKey, yieldQueueKindVariantTriage, resourceFeedback) {
				continue
			}
			if !appleCVERepeatedMethodAdmissible(yieldNextItemForAppleCVE(row, yieldQueueKindVariantTriage), resourceFeedback) {
				continue
			}
			if appleCVEVariantTriageReady(row) {
				ready = append(ready, row)
				continue
			}
			if appleCVEVariantDiffCacheReady(row) &&
				!appleCVEChangedLeafBlockerAwaitingDiffProgress(row, resourceFeedback) &&
				!appleCVELeadAwaitingResourceDeltaForStage(row.LeadKey, yieldQueueKindVariantDiff, resourceFeedback) &&
				appleCVERepeatedMethodAdmissible(yieldNextItemForAppleCVE(row, yieldQueueKindVariantDiff), resourceFeedback) {
				needsLeaf = append(needsLeaf, row)
			}
		}
		for _, row := range dedupeAppleCVEVariantDiffReadyRows(needsLeaf, appleCVEVariantDiffReadyEmitLimit(opts, needsLeaf)) {
			appendRow(row, yieldQueueKindVariantDiff)
		}
		// A pool wider than the final ceiling (diversifyYieldNextItems trims it back AFTER the
		// autonomous filters): the matrix order puts the newest, most-hammered rows first, and a
		// fixed cut of 8 left the lane empty once the filters took those. See the variant-triage
		// floor block.
		for _, row := range dedupeAppleCVELeadRows(ready, yieldNextVariantTriagePoolCap()) {
			appendRow(row, yieldQueueKindVariantTriage)
		}
		items = append(items, mutations...)
	}
	unmapped, err := store.Matrix(ctx, intelligence.AppleCVEQuery{Product: "all", Status: "unmapped", Limit: appleCVEVariantCandidateLimit(opts), NewestFirst: true})
	if err == nil {
		var ready []intelligence.AppleCVEMatrixRow
		for _, row := range unmapped {
			if appleCVELeadAwaitingResourceDeltaForStage(row.LeadKey, yieldQueueKindVariantMap, resourceFeedback) {
				continue
			}
			if !appleCVERepeatedMethodAdmissible(yieldNextItemForAppleCVE(row, yieldQueueKindVariantMap), resourceFeedback) {
				continue
			}
			if appleCVEHostActionableForStage(row, yieldQueueKindVariantMap) {
				ready = append(ready, row)
			}
		}
		for _, row := range dedupeAppleCVELeadRows(ready, 8) {
			appendRow(row, yieldQueueKindVariantMap)
		}
	}
	return items
}

func interleaveAppleCVEMatrixRowWindows(windows [][]intelligence.AppleCVEMatrixRow) []intelligence.AppleCVEMatrixRow {
	maxLen := 0
	total := 0
	for _, window := range windows {
		if len(window) > maxLen {
			maxLen = len(window)
		}
		total += len(window)
	}
	if total == 0 {
		return nil
	}
	out := make([]intelligence.AppleCVEMatrixRow, 0, total)
	for i := 0; i < maxLen; i++ {
		for _, window := range windows {
			if i < len(window) {
				out = append(out, window[i])
			}
		}
	}
	return out
}

func appleCVEVariantMutationEvidenceReady(row intelligence.AppleCVEMatrixRow, records []learning.FeedbackRecord) bool {
	_, _, _, ok := appleCVEVariantMutationIntentForRow(row, records)
	return ok
}

func appleCVEVariantMutationContinuationItem(row intelligence.AppleCVEMatrixRow, records []learning.FeedbackRecord) (yieldNextItem, bool) {
	if !strings.EqualFold(strings.TrimSpace(row.Status), "diffed") ||
		!appleCVEVariantHighValue(row) ||
		!appleCVEHostActionableForStage(row, yieldQueueKindVariantMutation) ||
		appleCVELeadAwaitingResourceDeltaForStage(row.LeadKey, yieldQueueKindVariantMutation, records) ||
		!appleCVERepeatedMethodAdmissible(yieldNextItem{Kind: yieldQueueKindVariantMutation, LeadKey: row.LeadKey}, records) ||
		yieldNextLeadLeaseActive(row.LeadKey) {
		return yieldNextItem{}, false
	}
	intent, record, artifact, ok := appleCVEVariantMutationIntentForRow(row, records)
	if !ok {
		return yieldNextItem{}, false
	}
	item := yieldNextItem{
		Kind:             yieldQueueKindVariantMutation,
		Priority:         appleCVEYieldPriority(row, yieldQueueKindVariantMutation),
		LeadKey:          row.LeadKey,
		CVEID:            row.CVEID,
		CVEProduct:       row.Product,
		CVEVersion:       row.Version,
		CVEComponent:     row.Component,
		CVECategory:      row.Category,
		CVEAdvisoryURL:   row.AdvisoryURL,
		CVEReleaseDate:   row.ReleaseDate,
		Stage:            "runtime-mutation",
		RewardCeilingUSD: appleCVERewardCeiling(row),
		Skill:            appleCVESkill(row),
		NextCommand:      appleCVEVariantMutationExecuteCommand(intent),
		ExecutionIntent: &yieldExecutionIntent{
			Kind:                    "apple-cve-variant-mutation",
			LeadKey:                 row.LeadKey,
			AppleCVEVariantMutation: intent,
		},
		Why:              fmt.Sprintf("Latest typed runtime observation for %s reached the target and ended no-crash with next_action=modify; continue from artifact=%s instead of re-running generic CVE triage", row.LeadKey, artifact),
		RequiredArtifact: "one fresh SIP-on verify-vm artifact derived from the previous artifact/evidence note, with TARGET_TRIGGER_SENT state, IPS/panic/leak collection, and a paired feedback observation carrying parsed/no-crash next mutation, typed blocker, or Gate-0 outcome",
		RejectIf:         "the cycle rereads generic diff evidence only, skips the prior runtime artifact, runs without SIP-on verify-vm, records no paired observation, or spends model tokens on multiple breadth mutations before one bounded external checker run",
		Status:           "mutation-required",
		StatusNote:       strings.TrimSpace(record.OracleResult),
		NextAction:       "modify",
		ProgressMarker:   "new verify-vm artifact supersedes " + artifact,
	}
	// Carry the repeated-method demotion onto the emitted continuation item. The
	// guard above already parks the lead once the no-progress run reaches the
	// rotation threshold; below it, this stamps the graduated priority penalty so a
	// repeatedly-no-crash lead stops monopolizing the top of the queue.
	applyAppleCVERepeatedMethodPivotGate(&item, records)
	return item, true
}

// appleCVEVariantRowDivertedFromTriage reports whether a diffed row is handled by
// the variant-mutation lane instead of variant-triage. yieldNextFromAppleCVEs
// routes such a row to a variant-mutation item (continuation path) or drops it
// pending its mutation evidence BEFORE the triage gates, so any triage-stage
// accounting that does not mirror this diversion will count a row already queued
// under kind=variant-mutation as an un-queued triage backlog. That mismatch made
// appleCVELifecycleQueueAdmission report variant-triage {ready:N, queued:0,
// admissible>=1} while the row was in fact serviced as variant-mutation, firing a
// permanent "diffed artifacts awaiting triage but yield queue has no
// variant-triage" WARN every pass. Both the emitter and the admission must gate
// on the same predicate; this is that single source of truth.
func appleCVEVariantRowDivertedFromTriage(row intelligence.AppleCVEMatrixRow, records []learning.FeedbackRecord) bool {
	if _, ok := appleCVEVariantMutationContinuationItem(row, records); ok {
		return true
	}
	if appleCVEVariantMutationBlockedAfterRuntimeTrigger(row.LeadKey, records) {
		return true
	}
	return appleCVEVariantMutationEvidenceReady(row, records)
}

func appleCVEVariantMutationIntentForRow(row intelligence.AppleCVEMatrixRow, records []learning.FeedbackRecord) (*appleCVEVariantMutationIntent, learning.FeedbackRecord, string, bool) {
	record, action, artifact, ok := appleCVELatestRuntimeMutationObservation(row.LeadKey, records)
	if !ok {
		return nil, learning.FeedbackRecord{}, "", false
	}
	target := firstNonEmpty([]string{
		strings.TrimSpace(record.Target),
		strings.TrimSpace(action.Target),
		strings.Join(row.TargetImages, ","),
		strings.TrimSpace(row.Component),
	}, row.LeadKey)
	input := firstNonEmpty([]string{
		strings.TrimSpace(record.Input),
		strings.TrimSpace(action.Input),
		"previous artifact " + artifact,
	}, artifact)
	boundary := firstNonEmpty([]string{
		strings.TrimSpace(record.Boundary),
		strings.TrimSpace(action.Boundary),
		"real Apple victim/consumer boundary from prior reach artifact",
	}, "real Apple victim/consumer boundary from prior reach artifact")
	provenance := firstNonEmpty([]string{strings.TrimSpace(record.Provenance), strings.TrimSpace(action.Provenance)}, "source_rev="+currentGitHead()+";target_build=current")
	return &appleCVEVariantMutationIntent{
		LeadKey:              strings.TrimSpace(row.LeadKey),
		SourceArtifact:       artifact,
		MutationPlanArtifact: appleCVEVariantMutationPlanArtifactForLead(row.LeadKey),
		Target:               target,
		Input:                input,
		Boundary:             boundary,
		Provenance:           provenance,
		PreviousOracleResult: strings.TrimSpace(record.OracleResult),
		TargetImages:         uniqueNonEmptyStrings(row.TargetImages),
		MaxArtifactBytes:     2 << 20,
	}, record, artifact, true
}

func appleCVEVariantMutationPlanArtifactForLead(lead string) string {
	for _, root := range []string{
		filepath.Join("work", "leads", strings.TrimSpace(lead)),
		filepath.Join("work", "leads", compactLeadKey(lead)),
	} {
		if info, err := os.Stat(root); err == nil && info.IsDir() {
			return filepath.Join(root, "evidence", "APPLEWORM-VARIANT-MUTATION-PLAN.md")
		}
	}
	return filepath.Join("work", "leads", compactLeadKey(lead), "evidence", "APPLEWORM-VARIANT-MUTATION-PLAN.md")
}

func appleCVELatestRuntimeMutationObservation(lead string, records []learning.FeedbackRecord) (learning.FeedbackRecord, learning.FeedbackRecord, string, bool) {
	leadKeys := leadKeyAliasesForResourceGate(lead)
	actionByID := feedbackActionsByID(records)
	var latest learning.FeedbackRecord
	var latestAction learning.FeedbackRecord
	var latestArtifact string
	var blocker learning.FeedbackRecord
	var blockerAction learning.FeedbackRecord
	for _, record := range feedbackRecordsForLeads(records, leadKeysSlice(leadKeys)...) {
		if !leadKeys[strings.TrimSpace(record.Lead)] ||
			!strings.EqualFold(strings.TrimSpace(record.Kind), "observation") ||
			bountyFeedbackWatchdogOnlyNoOutcome(record) {
			continue
		}
		action := actionByID[strings.TrimSpace(record.ID)]
		if appleCVERuntimeMutationObservation(record, action) {
			artifact, ok := appleCVEFeedbackExistingArtifact(record.Artifact)
			if ok && appleCVEFeedbackArtifactShowsTargetTriggered(artifact) && record.Unix >= latest.Unix {
				latest = record
				latestAction = action
				latestArtifact = artifact
			}
			continue
		}
		if artifact, ok := appleCVEVariantTriageMutationRequiredArtifact(record, action); ok {
			if record.Unix >= latest.Unix {
				latest = record
				latestAction = action
				latestArtifact = artifact
			}
			continue
		}
		if appleCVERuntimeMutationContinuationBlocker(record, action) && record.Unix >= blocker.Unix {
			blocker = record
			blockerAction = action
		}
	}
	if latest.Unix == 0 {
		return learning.FeedbackRecord{}, learning.FeedbackRecord{}, "", false
	}
	if blocker.Unix > latest.Unix {
		if appleCVERuntimeMutationRecipeBlockerCanContinue(lead, latest, latestAction, latestArtifact, blocker, blockerAction, records) {
			latest.Artifact = latestArtifact
			return latest, latestAction, latest.Artifact, true
		}
		return learning.FeedbackRecord{}, learning.FeedbackRecord{}, "", false
	}
	latest.Artifact = latestArtifact
	return latest, latestAction, latest.Artifact, true
}

func appleCVEVariantMutationBlockedAfterRuntimeTrigger(lead string, records []learning.FeedbackRecord) bool {
	leadKeys := leadKeyAliasesForResourceGate(lead)
	actionByID := feedbackActionsByID(records)
	var latestTriggeredUnix int64
	var latestBlocker learning.FeedbackRecord
	var latestBlockerAction learning.FeedbackRecord
	for _, record := range feedbackRecordsForLeads(records, leadKeysSlice(leadKeys)...) {
		if !leadKeys[strings.TrimSpace(record.Lead)] ||
			!strings.EqualFold(strings.TrimSpace(record.Kind), "observation") ||
			bountyFeedbackWatchdogOnlyNoOutcome(record) {
			continue
		}
		action := actionByID[strings.TrimSpace(record.ID)]
		if appleCVERuntimeMutationObservation(record, action) {
			artifact, ok := appleCVEFeedbackExistingArtifact(record.Artifact)
			if ok && appleCVEFeedbackArtifactShowsTargetTriggered(artifact) && record.Unix > latestTriggeredUnix {
				latestTriggeredUnix = record.Unix
			}
			continue
		}
		if appleCVECurrentRecipeDiscoveryBlocker(record, action) && record.Unix >= latestBlocker.Unix {
			latestBlocker = record
			latestBlockerAction = action
		}
	}
	return latestTriggeredUnix > 0 &&
		latestBlocker.Unix > latestTriggeredUnix &&
		appleCVECurrentRecipeDiscoveryBlocker(latestBlocker, latestBlockerAction)
}

func appleCVERuntimeMutationRecipeBlockerCanContinue(lead string, latest, latestAction learning.FeedbackRecord, latestArtifact string, blocker, blockerAction learning.FeedbackRecord, records []learning.FeedbackRecord) bool {
	if !appleCVECurrentRecipeDiscoveryBlocker(blocker, blockerAction) {
		return false
	}
	source, err := os.ReadFile(latestArtifact)
	if err != nil || len(source) == 0 || len(source) > 2<<20 {
		return false
	}
	intent := &appleCVEVariantMutationIntent{
		LeadKey:              strings.TrimSpace(lead),
		SourceArtifact:       latestArtifact,
		MutationPlanArtifact: firstNonEmpty([]string{strings.TrimSpace(blocker.Artifact)}, appleCVEVariantMutationPlanArtifactForLead(lead)),
		Target:               firstNonEmpty([]string{strings.TrimSpace(latest.Target), strings.TrimSpace(latestAction.Target)}, strings.TrimSpace(lead)),
		Input:                firstNonEmpty([]string{strings.TrimSpace(latest.Input), strings.TrimSpace(latestAction.Input)}, "previous artifact "+latestArtifact),
		Boundary:             firstNonEmpty([]string{strings.TrimSpace(latest.Boundary), strings.TrimSpace(latestAction.Boundary)}, "real Apple victim/consumer boundary from prior reach artifact"),
		Provenance:           firstNonEmpty([]string{strings.TrimSpace(latest.Provenance), strings.TrimSpace(latestAction.Provenance)}, "source_rev="+currentGitHead()+";target_build=current"),
		MaxArtifactBytes:     2 << 20,
	}
	_, _, ok, _, err := selectAppleCVEVariantMutationRecipeWithRecords(intent, source, records)
	if err != nil || !ok {
		return false
	}
	return true
}

func appleCVECurrentRecipeDiscoveryBlocker(record, action learning.FeedbackRecord) bool {
	failureClass := strings.ToLower(strings.TrimSpace(record.FailureClass))
	if failureClass != "format-gate" {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(record.FailureSubtype)) {
	case "mutation-recipe-missing", "mutation-space-exhausted":
	default:
		return false
	}
	return strings.EqualFold(strings.TrimSpace(action.ActionType), feedbackActionTypeMutation) &&
		strings.EqualFold(strings.TrimSpace(action.Oracle), "variant-mutation recipe discovery")
}

func appleCVERuntimeMutationSpaceExhausted(record learning.FeedbackRecord) bool {
	return strings.EqualFold(strings.TrimSpace(record.FailureSubtype), "mutation-space-exhausted")
}

func appleCVEVariantMutationBlockerSourceStale(blocker learning.FeedbackRecord, source []byte) bool {
	provenance := semicolonKeyValues(blocker.Provenance)
	if expected := strings.TrimSpace(provenance["source_artifact_sha256"]); expected != "" &&
		!strings.EqualFold(expected, sha256HexBytes(source)) {
		return true
	}
	if recorded := strings.TrimSpace(provenance["source_rev"]); recorded != "" {
		if head := currentGitHead(); head != "" && !sameGitHead(recorded, head) {
			return true
		}
	}
	return false
}

func appleCVEVariantMutationRecipeFileFreshAfterBlocker(recipePath string, blocker learning.FeedbackRecord) bool {
	recipePath = strings.TrimSpace(recipePath)
	if recipePath == "" || strings.HasPrefix(recipePath, "derived:") || blocker.Unix <= 0 {
		return false
	}
	info, err := os.Stat(recipePath)
	if err != nil || !info.Mode().IsRegular() {
		return false
	}
	return info.ModTime().Unix() > blocker.Unix
}

func semicolonKeyValues(raw string) map[string]string {
	out := map[string]string{}
	for _, part := range strings.Split(raw, ";") {
		key, value, ok := strings.Cut(part, "=")
		if !ok {
			continue
		}
		key = strings.TrimSpace(key)
		if key == "" {
			continue
		}
		out[key] = strings.TrimSpace(value)
	}
	return out
}

func appleCVERuntimeMutationContinuationBlocker(record, action learning.FeedbackRecord) bool {
	failureClass := strings.ToLower(strings.TrimSpace(record.FailureClass))
	if failureClass == "" || failureClass == "none" {
		return false
	}
	if appleCVECurrentRecipeDiscoveryBlocker(record, action) {
		return true
	}
	if appleCVEFeedbackRecordHasTargetTriggeredArtifact(record) {
		return false
	}
	if failureClass == "invalid-command" {
		return false
	}
	switch failureClass {
	case "transient-infra":
		if appleCVELegacyRecipeDiscoveryTransientBlocker(record, action) {
			return false
		}
		return strings.EqualFold(strings.TrimSpace(record.NextAction), "retry-later")
	case "format-gate", "legality-wall", "reachability-wall", "no-distinct-victim", "self-boundary", "sip-artifact", "target-flag-provenance", "public-api-differential", "stale-evidence", "not-apple", "submitted-duplicate":
		return true
	default:
		return false
	}
}

func appleCVELegacyRecipeDiscoveryTransientBlocker(record, action learning.FeedbackRecord) bool {
	return strings.EqualFold(strings.TrimSpace(record.FailureSubtype), "prerequisite-missing") &&
		strings.EqualFold(strings.TrimSpace(record.NextAction), "retry-later") &&
		strings.EqualFold(strings.TrimSpace(action.ActionType), feedbackActionTypeMutation) &&
		strings.EqualFold(strings.TrimSpace(action.Oracle), "variant-mutation recipe discovery")
}

func appleCVERuntimeMutationObservation(record, action learning.FeedbackRecord) bool {
	if !strings.EqualFold(strings.TrimSpace(record.FailureClass), "none") {
		return false
	}
	if !strings.EqualFold(strings.TrimSpace(record.NextAction), "modify") {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(record.Outcome)) {
	case "parsed", "runnable":
	default:
		return false
	}
	return feedbackActionTypeIsRuntimeMutation(firstNonEmpty([]string{record.ActionType, action.ActionType}, ""))
}

func appleCVEVariantTriageMutationRequiredArtifact(record, action learning.FeedbackRecord) (string, bool) {
	if !strings.EqualFold(strings.TrimSpace(record.FailureClass), "none") {
		return "", false
	}
	switch strings.ToLower(strings.TrimSpace(record.Outcome)) {
	case "parsed", "runnable":
	default:
		return "", false
	}
	if !strings.EqualFold(strings.TrimSpace(record.NextAction), "extend") {
		return "", false
	}
	actionType := normalizeBountyAttemptState(firstNonEmpty([]string{record.ActionType, action.ActionType}, ""))
	if actionType != feedbackActionTypeDiff {
		return "", false
	}
	target := strings.TrimSpace(firstNonEmpty([]string{record.Target, action.Target}, ""))
	if !strings.HasPrefix(target, "apple-cve-variant-triage:") {
		return "", false
	}
	artifact, ok := appleCVEFeedbackExistingArtifact(record.Artifact)
	if !ok || !appleCVEFeedbackArtifactShowsTargetTriggered(artifact) {
		return "", false
	}
	return artifact, true
}

func appleCVEFeedbackExistingArtifact(raw string) (string, bool) {
	for _, token := range strings.FieldsFunc(raw, func(r rune) bool {
		return r == ';' || r == ',' || r == '\n' || r == '\t' || r == ' '
	}) {
		token = strings.Trim(strings.TrimSpace(token), `'"`)
		if token == "" || strings.EqualFold(token, "none") {
			continue
		}
		info, err := os.Stat(token)
		if err == nil && !info.IsDir() {
			return token, true
		}
	}
	return "", false
}

type appleCVETriggerArtifactMemoEntry struct {
	size      int64
	mtime     time.Time
	triggered bool
}

var appleCVETriggerArtifactMemo = struct {
	sync.Mutex
	entries map[string]appleCVETriggerArtifactMemoEntry
}{entries: make(map[string]appleCVETriggerArtifactMemoEntry)}

func appleCVEFeedbackArtifactShowsTargetTriggered(path string) bool {
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() == 0 {
		return false
	}
	appleCVETriggerArtifactMemo.Lock()
	if cached, ok := appleCVETriggerArtifactMemo.entries[path]; ok && cached.size == info.Size() && cached.mtime.Equal(info.ModTime()) {
		appleCVETriggerArtifactMemo.Unlock()
		return cached.triggered
	}
	appleCVETriggerArtifactMemo.Unlock()
	triggered := appleCVEFeedbackArtifactShowsTargetTriggeredUncached(path)
	appleCVETriggerArtifactMemo.Lock()
	appleCVETriggerArtifactMemo.entries[path] = appleCVETriggerArtifactMemoEntry{size: info.Size(), mtime: info.ModTime(), triggered: triggered}
	appleCVETriggerArtifactMemo.Unlock()
	return triggered
}

func appleCVEFeedbackArtifactShowsTargetTriggeredUncached(path string) bool {
	raw, err := os.ReadFile(path)
	if err != nil || len(raw) == 0 {
		return false
	}
	if len(raw) > 2<<20 {
		raw = raw[:2<<20]
	}
	value, ok := appleCVEFeedbackArtifactTargetTriggerValue(raw)
	if !ok {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "1", "true", "yes", "sent":
		return true
	default:
		return false
	}
}

func appleCVEFeedbackArtifactTargetTriggerValue(raw []byte) (string, bool) {
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err == nil && len(doc) > 0 {
		if value, ok := appleCVEFeedbackJSONTargetTriggerValue(doc); ok {
			return value, true
		}
	}
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "{") || !strings.HasSuffix(line, "}") {
			continue
		}
		var lineDoc map[string]any
		if err := json.Unmarshal([]byte(line), &lineDoc); err != nil || len(lineDoc) == 0 {
			continue
		}
		if value, ok := appleCVEFeedbackJSONTargetTriggerValue(lineDoc); ok {
			return value, true
		}
	}
	markers := appleCVEVariantTriageMarkers(string(raw))
	value := strings.ToLower(strings.TrimSpace(firstNonEmpty([]string{
		markers["target_trigger_sent"],
		markers["target_trigger"],
	}, "")))
	if value == "" {
		return "", false
	}
	return value, true
}

func appleCVEFeedbackJSONTargetTriggerValue(doc map[string]any) (string, bool) {
	value, ok := doc["target_trigger_sent"]
	if !ok {
		return "", false
	}
	switch v := value.(type) {
	case bool:
		if v {
			return "true", true
		}
		return "false", true
	case string:
		return strings.TrimSpace(v), true
	case float64:
		return strconv.FormatFloat(v, 'f', -1, 64), true
	default:
		return strings.TrimSpace(fmt.Sprint(v)), true
	}
}

func appleCVEChangedLeafBlockerAwaitingDiffProgress(row intelligence.AppleCVEMatrixRow, records []learning.FeedbackRecord) bool {
	if !strings.EqualFold(strings.TrimSpace(row.Status), "needs-diff") {
		return false
	}
	if appleCVEVariantDiffNoProgressAwaitingDelta(row, records) {
		return true
	}
	substatus := strings.TrimSpace(row.StatusSubstatus)
	var blockerUnix int64
	switch {
	case strings.EqualFold(substatus, intelligence.AppleCVESubstatusChangedLeafRequired):
		blockerUnix = row.UpdatedAt.Unix()
		if blockerUnix <= 0 {
			blockerUnix = appleCVEChangedLeafBlockerEvidenceUnix(row)
		}
	case strings.EqualFold(substatus, "queued-diff"):
		path, unix, ok := appleCVEChangedLeafBlockerEvidence(row)
		if !ok || path == "" {
			return false
		}
		blockerUnix = unix
	default:
		return false
	}
	leadKeys := leadKeyAliasesForResourceGate(row.LeadKey)
	for _, record := range records {
		if !leadKeys[strings.TrimSpace(record.Lead)] || !strings.EqualFold(strings.TrimSpace(record.Kind), "observation") {
			continue
		}
		if record.Unix <= blockerUnix {
			continue
		}
		if record.ResourceDelta || appleCVEFeedbackObservationShowsProgress(record) {
			return false
		}
	}
	return true
}

func appleCVEVariantDiffNoProgressAwaitingDelta(row intelligence.AppleCVEMatrixRow, records []learning.FeedbackRecord) bool {
	leadKeys := leadKeyAliasesForResourceGate(row.LeadKey)
	actionByID := feedbackActionsByID(records)
	var blockerUnix int64
	var releaseUnix int64
	for _, record := range feedbackRecordsForLeads(records, leadKeysSlice(leadKeys)...) {
		if !leadKeys[strings.TrimSpace(record.Lead)] ||
			!strings.EqualFold(strings.TrimSpace(record.Kind), "observation") ||
			bountyFeedbackWatchdogOnlyNoOutcome(record) {
			continue
		}
		if record.ResourceDelta || appleCVEFeedbackObservationShowsProgress(record) {
			if record.Unix >= releaseUnix {
				releaseUnix = record.Unix
			}
			continue
		}
		action := actionByID[strings.TrimSpace(record.ID)]
		if appleCVEVariantDiffNoProgressBlocker(record, action) && record.Unix >= blockerUnix {
			blockerUnix = record.Unix
		}
	}
	if blockerUnix == 0 {
		return false
	}
	if releaseUnix > blockerUnix {
		return false
	}
	if row.UpdatedAt.Unix() > blockerUnix {
		return false
	}
	if appleCVEVariantDiffArtifactFreshAfter(row, blockerUnix) {
		return false
	}
	return true
}

func appleCVEVariantDiffNoProgressBlocker(record, action learning.FeedbackRecord) bool {
	actionType := normalizeBountyAttemptState(firstNonEmpty([]string{record.ActionType, action.ActionType}, ""))
	if actionType != feedbackActionTypeDiff {
		return false
	}
	next := normalizeBountyAttemptState(record.NextAction)
	if next != "modify" && next != "retry-later" && next != "pivot" {
		return false
	}
	if variantDiffFeedbackIsIntentNotRunnable(record) {
		// "lead does not derive a runnable intent" is yield-plan execute's typed
		// pre-target exit (exitYieldIntentNotRunnable in yield_execute.go): the
		// diff never ran because the row is not diffable under this kind right now
		// (wrong product, kernel-only input, caches unstaged, no diffable image).
		// That is structural no-progress on a diff attempt, not a repairable
		// tool-contract bug, so it must never mint a harness-invalid-command-repair
		// lane -- doing so deadlocks the CVE lead beneath a priority 215-220
		// make-work row above the live variant-diff queue, and the lead can never
		// run post-fix to write the recovery observation that clears the group.
		// Recognized by the typed intent-not-runnable subtype (rows written after
		// the failure_class=none routing fix) and by yield-plan execute's own exact
		// error sentinel (older rows misclassified as invalid-command/modify that
		// predate that fix). This is additive: a genuinely malformed diff command
		// carries neither signal and still mints its repair lane below.
		return true
	}
	failureClass := normalizeBountyAttemptState(record.FailureClass)
	failureSubtype := normalizeBountyAttemptState(record.FailureSubtype)
	switch failureClass {
	case "format-gate":
	case "invalid-command", "transient-infra":
		if !appleCVEVariantDiffNoProgressSubtype(failureSubtype) {
			return false
		}
	case "none":
		// Older direct-yield wrappers could close a killed full-image diff as
		// parsed/none while still setting pre_target_blocked=true and retry-later.
		// That is not CVE progress: the diff never reached a changed leaf or victim.
		// Treat only that explicit pre-target retry shape as no-progress so the
		// scheduler rotates to another high-EV CVE instead of re-serving the same
		// unproductive Foundation/Messages/CoreMedia diff.
		if !record.PreTarget && !(record.PreTargetBlockedSet && record.PreTargetBlocked) {
			return false
		}
	default:
		return false
	}
	if record.PreTargetBlockedSet {
		return record.PreTargetBlocked
	}
	if record.PreTarget {
		return true
	}
	return variantDiffFeedbackSaysTargetNotTriggered(record)
}

func appleCVEVariantDiffNoProgressSubtype(subtype string) bool {
	switch normalizeBountyAttemptState(subtype) {
	case "", "changed-leaf-required", "scoped-diff-deadline-no-artifact", "deadline-no-artifact", "target-deadline", "diff-no-progress", "diff-budget-exhausted", "over-cap-handoff-pending", "diff-complete-no-qualified-leads":
		return true
	default:
		return false
	}
}

// variantDiffIntentNotRunnableSentinel is the exact, stable text of
// yieldIntentNotRunnableError.Error() ("lead <x> does not derive a runnable
// <kind> intent") emitted by yield-plan execute on its typed pre-target exit.
// Matching this fixed sentinel from our own tool is the same controlled approach
// variantDiffTextSaysTargetNotTriggered already uses for TARGET_TRIGGER_SENT=0;
// it is not free-text prose gating.
const variantDiffIntentNotRunnableSentinel = "does not derive a runnable"

// variantDiffFeedbackIsIntentNotRunnable reports whether a feedback row is the
// yield-plan execute "lead does not derive a runnable intent" class. Prefers the
// typed failure_subtype (rows written after the failure_class=none routing fix),
// then falls back to the exact tool sentinel in the oracle result / memory write
// for older rows that were misclassified as invalid-command before that fix.
func variantDiffFeedbackIsIntentNotRunnable(record learning.FeedbackRecord) bool {
	if normalizeBountyAttemptState(record.FailureSubtype) == "intent-not-runnable" {
		return true
	}
	for _, text := range []string{record.OracleResult, record.MemoryWrite} {
		if strings.Contains(strings.ToLower(text), variantDiffIntentNotRunnableSentinel) {
			return true
		}
	}
	return false
}

func appleCVEVariantDiffArtifactFreshAfter(row intelligence.AppleCVEMatrixRow, unix int64) bool {
	intent, ok := appleCVEVariantDiffIntentForRow(row)
	if !ok || strings.TrimSpace(intent.Artifact) == "" || unix <= 0 {
		return false
	}
	info, err := os.Stat(intent.Artifact)
	if err != nil || info.IsDir() || info.Size() == 0 {
		return false
	}
	return info.ModTime().Unix() > unix
}

// appleCVEVariantDiffArtifactHandedOff reports whether this row's derived diff
// artifact is still absent and already queued for the out-of-cycle producer in
// <workdir>/over-cap-intents.jsonl (written by runner/hunt-orchestrator.mjs when the
// typed dry-run deadline exceeds the in-cycle cap, drained by
// scripts/variant-over-cap-drain.sh). Sibling CVE rows sharing that artifact
// cannot make in-cycle progress, so they are not served as direct work; they
// return as soon as the artifact exists or the intent is retired.
func appleCVEVariantDiffArtifactHandedOff(row intelligence.AppleCVEMatrixRow) bool {
	intent, ok := appleCVEVariantDiffIntentForRow(row)
	if !ok || strings.TrimSpace(intent.Artifact) == "" {
		return false
	}
	return variantDiffArtifactHandedOff(intent.Artifact)
}

func variantDiffArtifactHandedOff(artifact string) bool {
	artifact = filepath.Clean(strings.TrimSpace(artifact))
	if artifact == "." || artifact == "" {
		return false
	}
	if info, err := os.Stat(artifact); err == nil && !info.IsDir() && info.Size() > 0 {
		return false
	}
	intents := filepath.Join(filepath.Dir(filepath.Dir(artifact)), "over-cap-intents.jsonl")
	data, err := os.ReadFile(intents)
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(data), "\n") {
		var row struct {
			Artifact string `json:"artifact"`
		}
		if json.Unmarshal([]byte(strings.TrimSpace(line)), &row) != nil {
			continue
		}
		if filepath.Clean(strings.TrimSpace(row.Artifact)) == artifact {
			return true
		}
	}
	return false
}

func appleCVEChangedLeafBlockerEvidenceUnix(row intelligence.AppleCVEMatrixRow) int64 {
	for _, token := range appleCVEEvidenceTokens(row.DiffEvidence) {
		if !appleCVELocalEvidenceRefToken(token) {
			continue
		}
		path := appleCVEResolveEvidenceRef(token, row.LeadKey)
		info, err := os.Stat(path)
		if err == nil && !info.IsDir() {
			return info.ModTime().Unix()
		}
	}
	return 0
}

func appleCVEChangedLeafBlockerEvidence(row intelligence.AppleCVEMatrixRow) (string, int64, bool) {
	for _, token := range appleCVEEvidenceTokens(row.DiffEvidence) {
		if !appleCVELocalEvidenceRefToken(token) {
			continue
		}
		path := appleCVEResolveEvidenceRef(token, row.LeadKey)
		info, err := os.Stat(path)
		if err != nil || info.IsDir() || info.Size() > 1<<20 {
			continue
		}
		ext := strings.ToLower(filepath.Ext(path))
		if ext != ".md" && ext != ".txt" {
			continue
		}
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		if appleCVEChangedLeafBlockerText(string(data)) {
			return path, info.ModTime().Unix(), true
		}
	}
	return "", 0, false
}

func appleCVEChangedLeafBlockerText(text string) bool {
	changedLeafRequired := false
	targetNotSent := false
	noGate0 := false
	for _, line := range strings.Split(text, "\n") {
		key, value, ok := appleCVEEvidenceKeyValue(line)
		if !ok {
			continue
		}
		switch key {
		case "failure_subtype", "status_substatus":
			if value == "changed-leaf-required" {
				changedLeafRequired = true
			}
		case "target_trigger_sent":
			targetNotSent = value == "0" || value == "false" || value == "no"
		case "gate0_artifact":
			noGate0 = value == "none"
		}
	}
	return changedLeafRequired && targetNotSent && noGate0
}

func appleCVEEvidenceKeyValue(line string) (string, string, bool) {
	line = strings.TrimSpace(line)
	if line == "" {
		return "", "", false
	}
	key, value, ok := strings.Cut(line, ":")
	if !ok {
		key, value, ok = strings.Cut(line, "=")
	}
	if !ok {
		return "", "", false
	}
	key = strings.ToLower(strings.TrimSpace(key))
	key = strings.ReplaceAll(key, "-", "_")
	value = strings.ToLower(strings.TrimSpace(value))
	return key, value, key != ""
}

func appleCVEFeedbackObservationShowsProgress(record learning.FeedbackRecord) bool {
	failureClass := strings.ToLower(strings.TrimSpace(record.FailureClass))
	if failureClass != "" && failureClass != "none" {
		return false
	}
	next := strings.ToLower(strings.TrimSpace(record.NextAction))
	switch next {
	case "extend", "modify", "convert", "package":
	default:
		return false
	}
	outcome := strings.ToLower(strings.TrimSpace(record.Outcome))
	switch outcome {
	case "runnable", "parsed", "crashed", "flagged", "leaked":
		return true
	default:
		return false
	}
}

// applyAppleCVERepeatedMethodPivotGate carries the lease oracle's exact-lead
// no-progress decision into queue admission. Previously the Apple-CVE producer
// honored next_action=pivot but not the equivalent typed stale-evidence /
// retry-later result, so unchanged attribution passes immediately returned at
// full priority and starved fresh work. Keep the row visible as a method-rotation
// task until a newer observation records a concrete method or provenance delta.
func appleCVERepeatedMethodAdmissible(item yieldNextItem, records []learning.FeedbackRecord) bool {
	applyAppleCVERepeatedMethodPivotGate(&item, records)
	return item.BlockerClass != "method-rotation"
}

func appleCVELeadParkedForStage(lead, stage string, records []learning.FeedbackRecord) bool {
	return appleCVELeadAwaitingResourceDeltaForStage(lead, stage, records) ||
		!appleCVERepeatedMethodAdmissible(yieldNextItem{Kind: stage, LeadKey: lead}, records)
}

func applyAppleCVERepeatedMethodPivotGate(item *yieldNextItem, records []learning.FeedbackRecord) {
	if item == nil || strings.TrimSpace(item.LeadKey) == "" {
		return
	}
	leads := map[string]bool{item.LeadKey: true, "yield:" + item.LeadKey: true}
	var latest learning.FeedbackRecord
	for _, record := range feedbackRecordsForLeads(records, item.LeadKey, "yield:"+item.LeadKey) {
		if !leads[strings.TrimSpace(record.Lead)] || !strings.EqualFold(strings.TrimSpace(record.Kind), "observation") {
			continue
		}
		if record.Unix >= latest.Unix {
			latest = record
		}
	}
	if latest.ResourceDelta {
		return
	}
	// A rotation without a new observation is a temporary queue cooldown. Once
	// the needs-diff window has elapsed, admit the row for fresh attribution.
	// An indefinite park leaves otherwise ready map/diff/triage rows in limbo.
	staticStage := item.Kind == yieldQueueKindVariantMap || item.Kind == yieldQueueKindVariantNeedsDiff ||
		item.Kind == yieldQueueKindVariantDiff || item.Kind == yieldQueueKindVariantTriage
	if staticStage && latest.Unix > 0 && time.Since(time.Unix(latest.Unix, 0)) >= 7*24*time.Hour {
		return
	}
	pivot := strings.EqualFold(strings.TrimSpace(latest.NextAction), "pivot")
	retryLater := strings.EqualFold(strings.TrimSpace(latest.NextAction), "retry-later")
	staleEvidenceRetry := retryLater && strings.EqualFold(strings.TrimSpace(latest.FailureClass), "stale-evidence")
	if pivot || staleEvidenceRetry {
		reason := strings.TrimSpace(latest.OracleResult)
		if reason == "" {
			reason = "exact lead requires a new method, seed, or boundary"
		}
		item.Priority -= 85
		item.Status = "routed-no-progress"
		item.StatusNote = reason
		item.BlockerClass = "method-rotation"
		item.Why = fmt.Sprintf("%s; exact-lead lease oracle requires method rotation (%s)", item.Why, reason)
		return
	}
	// A lead that keeps reaching the target and ending no-crash re-emits
	// next_action=modify (never pivot), so the explicit-signal branch above never
	// fires. Without a count on that run, one stagnant variant lead
	// (apple-cve-cve-2026-43719-macos-27-smb was observed re-firing 37+ times)
	// re-ranks at full priority every cycle and starves the rest of the queue.
	// Apply a graduated priority penalty so sibling rows get airtime while the
	// lead still iterates. The lead stays admissible on purpose: parking is owned
	// by the explicit pivot/stale-evidence signals above and by the
	// mutation-space-exhausted / axis-derivable requeue logic, so a newly derivable
	// recipe, axis, or resource delta can still re-promote the lead instead of this
	// counter silently killing a genuinely advancing mutation campaign.
	noProgress := appleCVEConsecutiveNoProgressObservations(leads, records)
	if noProgress <= 0 {
		return
	}
	item.Priority -= 45 * minInt(noProgress, 3)
	item.Why = fmt.Sprintf("%s; %d consecutive no-progress attempts de-ranked for sibling airtime", item.Why, noProgress)
}

// appleCVEConsecutiveNoProgressObservations counts the trailing run of
// no-crash / no-progress observation outcomes (hold|parsed|rejected) for the
// lead, newest-first, stopping at the first progress outcome (crashed, flagged,
// leaked, converted, ...) or at a resource delta. It is the variant-stage twin
// of recentNoProgressChainAttemptFromEvents: it lets
// applyAppleCVERepeatedMethodPivotGate de-rank a variant lead that keeps reaching
// the target and ending no-crash with next_action=modify, which the explicit
// pivot/stale-evidence branch never catches.
func appleCVEConsecutiveNoProgressObservations(leads map[string]bool, records []learning.FeedbackRecord) int {
	var obs []learning.FeedbackRecord
	for _, record := range feedbackRecordsForLeads(records, leadKeysSlice(leads)...) {
		if !leads[strings.TrimSpace(record.Lead)] || !strings.EqualFold(strings.TrimSpace(record.Kind), "observation") {
			continue
		}
		obs = append(obs, record)
	}
	if len(obs) == 0 {
		return 0
	}
	sort.SliceStable(obs, func(i, j int) bool { return obs[i].Unix < obs[j].Unix })
	count := 0
	for i := len(obs) - 1; i >= 0; i-- {
		r := obs[i]
		if r.ResourceDelta {
			break
		}
		switch strings.ToLower(strings.TrimSpace(r.Outcome)) {
		case "hold", "parsed", "rejected":
			count++
		default:
			return count
		}
	}
	return count
}

// dedupeAppleCVEVariantDiffReadyRows partitions variant-diff-ready CVE rows by
// host-native product (macOS vs everything else) and deduplicates each bucket
// separately. This prevents a flood of cross-platform iOS/iPadOS rows that map
// to the same macOS binary cache from starving the actual macOS rows that the
// host can diff most efficiently.
func dedupeAppleCVEVariantDiffReadyRows(rows []intelligence.AppleCVEMatrixRow, limit int) []intelligence.AppleCVEMatrixRow {
	if limit <= 0 {
		limit = 8
	}
	hostVersion := normalizeAppleCVEVariantVersion(hostOSForYieldNext().Version)
	currentLimit := 0
	if appleCVECurrentHostVariantDiffReadyPressure(rows, hostVersion) {
		currentLimit = minInt(limit, maxInt(12, limit/2))
	}
	macLimit := (limit - currentLimit) / 2
	if macLimit < 2 {
		macLimit = 2
	}
	if currentLimit > 0 && macLimit+currentLimit > limit {
		macLimit = maxInt(0, limit-currentLimit)
	}
	otherLimit := limit - currentLimit - macLimit
	var currentRows, macRows, otherRows []intelligence.AppleCVEMatrixRow
	for _, row := range rows {
		if appleCVECurrentHostVariantDiffReadyRow(row, hostVersion) {
			currentRows = append(currentRows, row)
		} else if appleCVEHostActionableProduct(row) {
			macRows = append(macRows, row)
		} else {
			otherRows = append(otherRows, row)
		}
	}
	out := make([]intelligence.AppleCVEMatrixRow, 0, limit)
	out = append(out, dedupeAppleCVELeadRows(currentRows, currentLimit)...)
	out = append(out, dedupeAppleCVELeadRows(macRows, macLimit)...)
	out = append(out, dedupeAppleCVELeadRows(otherRows, otherLimit)...)
	return out
}

func dedupeAppleCVELeadRowsPreferPublicPoC(rows []intelligence.AppleCVEMatrixRow, limit int) []intelligence.AppleCVEMatrixRow {
	out := dedupeAppleCVELeadRows(rows, limit)
	if limit <= 0 || len(out) < limit || appleCVERowsContainPublicPoC(out) {
		return out
	}
	seen := map[string]bool{}
	for _, row := range out {
		seen[appleCVERowDedupeKey(row)] = true
	}
	for _, row := range rows {
		if !intelligence.AppleCVEPublicResearchHasPOC(row) {
			continue
		}
		key := appleCVERowDedupeKey(row)
		if seen[key] {
			continue
		}
		out[len(out)-1] = row
		return out
	}
	return out
}

func appleCVERowsContainPublicPoC(rows []intelligence.AppleCVEMatrixRow) bool {
	for _, row := range rows {
		if intelligence.AppleCVEPublicResearchHasPOC(row) {
			return true
		}
	}
	return false
}

func appleCVERowDedupeKey(row intelligence.AppleCVEMatrixRow) string {
	return strings.ToLower(row.CVEID + "|" + row.Product + "|" + row.Version + "|" + row.Component)
}

func appleCVEVariantDiffReadyEmitLimit(opts yieldNextOptions, rows []intelligence.AppleCVEMatrixRow) int {
	limit := 8
	if appleCVECurrentHostVariantDiffReadyPressure(rows, normalizeAppleCVEVariantVersion(hostOSForYieldNext().Version)) {
		limit = 24
		if opts.Limit > 0 {
			limit = maxInt(12, minInt(limit, opts.Limit))
		}
	}
	return limit
}

func appleCVECurrentHostVariantDiffReadyPressure(rows []intelligence.AppleCVEMatrixRow, hostVersion string) bool {
	count := 0
	for _, row := range rows {
		if appleCVECurrentHostVariantDiffReadyRow(row, hostVersion) {
			count++
		}
	}
	return count >= 6
}

func appleCVECurrentHostVariantDiffReadyRow(row intelligence.AppleCVEMatrixRow, hostVersion string) bool {
	if strings.ToLower(strings.TrimSpace(row.Product)) != "macos" {
		return false
	}
	if !appleCVEVersionSameLine(row.Version, hostVersion) {
		return false
	}
	return appleCVEVariantHighValue(row)
}

func appleCVEVersionSameLine(a, b string) bool {
	return intelligence.AppleOSVersionSameLine(a, b)
}

func appleCVEVariantCandidateLimit(opts yieldNextOptions) int {
	if opts.Limit <= 0 {
		return 512
	}
	limit := opts.Limit * 64
	if limit < 128 {
		return 128
	}
	if limit > 2048 {
		return 2048
	}
	return limit
}

func yieldNextFromSelfAudit() []yieldNextItem {
	if item, ok, authoritative := yieldNextFromSelfAuditFindings(); ok {
		return []yieldNextItem{item}
	} else if authoritative {
		return nil
	}
	summaryPath := os.Getenv("APPLEWORM_SELF_AUDIT_SUMMARY")
	if strings.TrimSpace(summaryPath) == "" {
		summaryPath = filepath.Join("data", "self_audit_summary.json")
	}
	summaryText, err := readSelfAuditSummaryText(summaryPath)
	if err != nil {
		return nil
	}
	for _, line := range strings.Split(summaryText, "\n") {
		line = strings.Join(strings.Fields(strings.TrimSpace(line)), " ")
		if finding, ok := yieldNextSelfAuditFrameSummaryLine(line); ok {
			return []yieldNextItem{yieldNextFrameRecoveryItem(finding)}
		}
		if !strings.HasPrefix(line, "WARN:exploration ") || !strings.Contains(line, "coverage cells flat") {
			continue
		}
		if _, ok := yieldNextCoverageFlatRecoveryCell(); !ok {
			return nil
		}
		detail := strings.TrimSpace(strings.TrimPrefix(line, "WARN:exploration"))
		return []yieldNextItem{{
			Kind:             yieldQueueKindExplorationRecovery,
			Priority:         yieldNextCoverageFlatRecoveryPriority(0),
			LeadKey:          "self-audit:coverage-flat",
			LeaseKey:         yieldNextCoverageFlatRecoveryLeaseKey(),
			Stage:            "coverage-flat",
			Skill:            "attack-surface-map",
			NextCommand:      yieldNextCoverageFlatRecoveryCommand(),
			Why:              yieldNextCoverageFlatRecoveryWhy(detail),
			RequiredArtifact: yieldNextCoverageFlatRecoveryArtifact(),
			RejectIf:         "generic surface mapping or another covered-surface retry runs without mutating a coverage cell, Apple-CVE status, package status, chain stage, or typed feedback blocker",
		}}
	}
	return nil
}

type selfAuditFinding struct {
	Level  string `json:"level"`
	Key    string `json:"key"`
	Code   string `json:"code,omitempty"`
	Detail string `json:"detail"`

	CoverageCells int `json:"coverage_cells,omitempty"`
	FlatTicks     int `json:"flat_ticks,omitempty"`
}

type parserAuditBacklogRow struct {
	ID             string `json:"id"`
	Class          string `json:"class"`
	Artifact       string `json:"artifact"`
	Surface        string `json:"surface"`
	MissMode       string `json:"miss_mode"`
	Status         string `json:"status"`
	RequiredAction string `json:"required_action"`
}

const (
	yieldNextCoverageFlatBasePriority      = 78
	yieldNextCoverageFlatThresholdTicks    = 6
	yieldNextCoverageFlatInterruptTicks    = yieldNextCoverageFlatThresholdTicks + 3
	yieldNextCoverageFlatInterruptPriority = 205
	yieldNextCoverageFlatMaxPriority       = 220
	yieldNextFrameRecoveryPriority         = 225
)

func yieldNextFromParserAuditBacklog() []yieldNextItem {
	rows := openParserAuditBacklogRows(filepath.Join("data", "parser_audit_backlog.json"))
	if len(rows) == 0 {
		return nil
	}
	items := make([]yieldNextItem, 0, len(rows))
	for i, row := range rows {
		items = append(items, yieldNextItemForParserAuditBacklogRow(row, i))
	}
	return items
}

func openParserAuditBacklogRows(path string) []parserAuditBacklogRow {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var doc struct {
		Rows []json.RawMessage `json:"rows"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil
	}
	var rows []parserAuditBacklogRow
	for _, rawRow := range doc.Rows {
		var row parserAuditBacklogRow
		if err := json.Unmarshal(rawRow, &row); err != nil {
			continue
		}
		if !parserAuditBacklogRowActionable(row) {
			continue
		}
		rows = append(rows, row)
	}
	return rows
}

func parserAuditBacklogRowActionable(row parserAuditBacklogRow) bool {
	return strings.EqualFold(strings.TrimSpace(row.Status), "open") &&
		strings.TrimSpace(row.ID) != "" &&
		strings.TrimSpace(row.Class) != "" &&
		strings.TrimSpace(row.Artifact) != "" &&
		strings.TrimSpace(row.RequiredAction) != ""
}

func yieldNextItemForParserAuditBacklogRow(row parserAuditBacklogRow, index int) yieldNextItem {
	lead := "parser-audit-backlog:" + compactLeadKey(row.ID)
	if lead == "parser-audit-backlog:" {
		lead = "parser-audit-backlog:open-row"
	}
	target := firstNonEmpty([]string{row.Surface, row.ID}, "legacy parser NEG migration")
	required := parserAuditBacklogRequiredArtifact(row)
	rejectIf := parserAuditBacklogRejectIf(row)
	oracle := "scripts/self_audit.py --strict plus parser_audit_backlog_health; final closure requires structured backlog status and artifact bytes, not LLM-only review"
	return yieldNextItem{
		Kind:             "parser-audit-backlog",
		Priority:         maxInt(150, 168-index),
		LeadKey:          lead,
		Stage:            "parser-neg-migration",
		Skill:            "feedback-loop-optimizer",
		NextCommand:      parserAuditBacklogNextCommand(lead, target, row, required, oracle),
		Why:              parserAuditBacklogWhy(row),
		RequiredArtifact: required,
		RejectIf:         rejectIf,
		Status:           "migration-open",
		StatusNote:       fmt.Sprintf("%s -> %s", strings.TrimSpace(row.ID), strings.TrimSpace(row.Artifact)),
		OracleContract: &yieldOracleContract{
			Kind:             "parser-neg-migration",
			Target:           target,
			RequiredArtifact: required,
			RejectIf:         rejectIf,
			Oracle:           oracle,
			Metric:           "open parser_audit_backlog rows decrease only when the artifact carries machine-checkable parser-switch/leaf coverage or per-leaf re-open records with source/build provenance",
			SatisfiedBy: []string{
				"PARSER_SWITCH_AUDIT or equivalent per-leaf structured parser inventory added to the named artifact",
				"data/parser_audit_backlog.json row closed only with structured resolution naming the artifact change",
				"paired feedback observation with provenance and self-audit result for this backlog id",
			},
		},
	}
}

func parserAuditBacklogNextCommand(lead, target string, row parserAuditBacklogRow, required, oracle string) string {
	artifact := strings.TrimSpace(row.Artifact)
	input := compactYieldNextResourceDetail(fmt.Sprintf("id=%s class=%s artifact=%s required_action=%s", strings.TrimSpace(row.ID), strings.TrimSpace(row.Class), artifact, strings.TrimSpace(row.RequiredAction)), 700)
	cheapFilter := fmt.Sprintf("row status=open in data/parser_audit_backlog.json and artifact path is %s", artifact)
	stopRule := fmt.Sprintf("scripts/self_audit.py --strict no longer reports backlog id %s, or paired observation records exact still-open parser leaf/migration blocker with current source/build provenance", strings.TrimSpace(row.ID))
	provenance := fmt.Sprintf("prov=\"source_rev=$(git rev-parse HEAD 2>/dev/null || echo UNKNOWN);target_build=control-plane;input_sha256=$(shasum -a 256 %s 2>/dev/null | awk '{print $1}')\"", shellQuote(artifact))
	action := strings.Join([]string{
		"./bin/appleworm-mem feedback action",
		"-lead " + shellQuote(lead),
		"-action-type static-audit",
		"-boundary " + shellQuote("APPLEWORM parser audit memory/control-plane"),
		"-target " + shellQuote(target),
		"-input " + shellQuote(input),
		"-cheap-filter " + shellQuote(cheapFilter),
		"-oracle " + shellQuote(oracle),
		"-expected-artifact " + shellQuote(required),
		"-stop-rule " + shellQuote(stopRule),
		"-provenance \"$prov\"",
	}, " ")
	return fmt.Sprintf("%s; %s && if test -f %s; then sed -n '1,220p' %s; else printf 'missing artifact: %%s\\n' %s; fi",
		provenance, action, shellQuote(artifact), shellQuote(artifact), shellQuote(artifact))
}

func parserAuditBacklogRequiredArtifact(row parserAuditBacklogRow) string {
	requiredAction := strings.TrimSpace(row.RequiredAction)
	if requiredAction == "" {
		requiredAction = "convert legacy parser NEG prose to a structured parser audit inventory or reopen the leaves with build-bounded reasons"
	}
	return fmt.Sprintf("%s; artifact=%s; required_action=%s; include source_rev/build provenance and paired feedback observation", "machine-checkable parser-switch/leaf inventory (PARSER_SWITCH_AUDIT or equivalent structured per-leaf rows) or explicit per-leaf build-bounded re-open records", strings.TrimSpace(row.Artifact), requiredAction)
}

func parserAuditBacklogRejectIf(row parserAuditBacklogRow) string {
	return fmt.Sprintf("backlog id %s is marked resolved, NEG, ready, duplicate, or suppressed from prose/table review only; closure lacks machine-checkable parser-switch/leaf inventory, per-leaf source/build provenance, or paired self-audit feedback", strings.TrimSpace(row.ID))
}

func parserAuditBacklogWhy(row parserAuditBacklogRow) string {
	parts := []string{strings.TrimSpace(row.Surface), strings.TrimSpace(row.MissMode)}
	detail := compactYieldNextResourceDetail(strings.Join(uniqueStringsPreserveOrder(parts), "; "), 500)
	if detail == "" {
		detail = strings.TrimSpace(row.ID)
	}
	return "strict self-audit parser NEG migration debt remains open: " + detail
}

func yieldNextCoverageFlatRecoveryPriority(flatTicks int) int {
	if flatTicks <= yieldNextCoverageFlatThresholdTicks {
		return yieldNextCoverageFlatBasePriority
	}
	priority := yieldNextCoverageFlatBasePriority + (flatTicks-yieldNextCoverageFlatThresholdTicks)*5
	if flatTicks >= yieldNextCoverageFlatInterruptTicks && priority < yieldNextCoverageFlatInterruptPriority {
		priority = yieldNextCoverageFlatInterruptPriority
	}
	if priority > yieldNextCoverageFlatMaxPriority {
		return yieldNextCoverageFlatMaxPriority
	}
	return priority
}

func yieldNextCoverageFlatRecoveryStatus(flatTicks int) string {
	if flatTicks >= yieldNextCoverageFlatInterruptTicks {
		return "interrupt"
	}
	return ""
}

func yieldNextCoverageFlatRecoveryStatusNote(flatTicks, coverageCells int) string {
	if flatTicks < yieldNextCoverageFlatInterruptTicks {
		return ""
	}
	if coverageCells > 0 {
		return fmt.Sprintf("coverage cells flat %d ticks at %d cells; recovery can preempt high-payout retries until one fresh coverage/progress cell lands", flatTicks, coverageCells)
	}
	return fmt.Sprintf("coverage cells flat %d ticks; recovery can preempt high-payout retries until one fresh coverage/progress cell lands", flatTicks)
}

func yieldNextCoverageFlatRecoveryCommand() string {
	if cell, ok := yieldNextCoverageFlatRecoveryCell(); ok {
		lead := yieldNextCoverageFlatRecoveryLead(cell)
		surface := fmt.Sprintf("coverage recovery / %s / %s / %s", cell.Class, cell.Method, cell.Location)
		return fmt.Sprintf("./bin/appleworm-mem coverage -gaps -json -class %s -method %s -location %s && ./bin/appleworm-mem workspace -lead %s -surface %s -strategy coverage-flat-recovery -class %s -method %s -location %s -json && ./bin/appleworm-mem lease -key %s -surface %s -strategy coverage-flat-recovery -class %s -method %s -location %s -override-new-method",
			shellQuote(cell.Class), shellQuote(cell.Method), shellQuote(cell.Location),
			shellQuote(lead), shellQuote(surface), shellQuote(cell.Class), shellQuote(cell.Method), shellQuote(cell.Location),
			shellQuote(lead), shellQuote(surface), shellQuote(cell.Class), shellQuote(cell.Method), shellQuote(cell.Location))
	}
	lead := "coverage-recovery-unselected"
	surface := "coverage recovery / uncovered high-payout gap"
	return fmt.Sprintf("./bin/appleworm-mem coverage -gaps -json && ./bin/appleworm-mem workspace -lead %s -surface %s -strategy coverage-flat-recovery -json && ./bin/appleworm-mem lease -key %s -surface %s -strategy coverage-flat-recovery -override-new-method",
		shellQuote(lead), shellQuote(surface), shellQuote(lead), shellQuote(surface))
}

func yieldNextCoverageFlatRecoveryLead(cell learning.CoverageCell) string {
	compact := compactLeadKey(strings.Join([]string{cell.Class, cell.Method, cell.Location}, "-"))
	if compact == "" {
		return "coverage-recovery"
	}
	if len(compact) > 96 {
		compact = compact[:96]
	}
	return "coverage-recovery-" + compact
}

func yieldNextCoverageFlatRecoveryLeaseKey() string {
	if cell, ok := yieldNextCoverageFlatRecoveryCell(); ok {
		return yieldNextCoverageFlatRecoveryLead(cell)
	}
	return ""
}

func yieldNextCoverageFlatRecoveryWhy(detail string) string {
	detail = strings.TrimSpace(detail)
	if cell, ok := yieldNextCoverageFlatRecoveryCell(); ok {
		target := fmt.Sprintf("target reopened high-payout coverage cell class=%s method=%s location=%s older_build=%s attempts=%d tier=%s",
			cell.Class, cell.Method, cell.Location, cell.Build, cell.Attempts, cell.OutcomeTier)
		if detail == "" {
			return target
		}
		return detail + "; " + target
	}
	return detail
}

func yieldNextCoverageFlatRecoveryArtifact() string {
	if cell, ok := yieldNextCoverageFlatRecoveryCell(); ok {
		return fmt.Sprintf("one fresh current-build experiment for reopened high-payout coverage cell class=%s method=%s location=%s, then record observe -class %s -method %s -location %s with evidence or exact typed blocker",
			cell.Class, cell.Method, cell.Location, shellQuote(cell.Class), shellQuote(cell.Method), shellQuote(cell.Location))
	}
	return "select one uncovered high-payout coverage cell from coverage -gaps, then record the result with observe -class/-method/-location so coverage changes or the exact blocker is typed"
}

func yieldNextCoverageFlatRecoveryCell() (learning.CoverageCell, bool) {
	cells := learning.CoverageReopened(learning.CurrentBuild())
	feedback := learning.FeedbackRecords(0)
	filtered := cells[:0]
	for _, cell := range cells {
		if cell.Walled || coverageRecoveryTerminalTier(cell.OutcomeTier) || coverageRecoveryArtifactPositiveTier(cell.OutcomeTier) ||
			coverageRecoveryProvenanceMismatch(cell, feedback) ||
			coverageRecoveryAwaitingResourceDelta(cell, feedback) ||
			strings.TrimSpace(cell.OutcomeTier) == "" ||
			!coverageRecoveryEvidenceExists(cell.Evidence) ||
			strings.TrimSpace(cell.Class) == "" || strings.TrimSpace(cell.Method) == "" || strings.TrimSpace(cell.Location) == "" {
			continue
		}
		filtered = append(filtered, cell)
	}
	sort.SliceStable(filtered, func(i, j int) bool {
		si := yieldNextCoverageFlatRecoveryScore(filtered[i])
		sj := yieldNextCoverageFlatRecoveryScore(filtered[j])
		if si != sj {
			return si > sj
		}
		if filtered[i].LastUnix != filtered[j].LastUnix {
			return filtered[i].LastUnix > filtered[j].LastUnix
		}
		return filtered[i].Location < filtered[j].Location
	})
	if len(filtered) == 0 {
		return learning.CoverageCell{}, false
	}
	return filtered[0], true
}

// coverageRecoveryAwaitingResourceDelta skips a reopened coverage cell whose
// derived recovery lead already carries a typed PRE-TARGET runtime-lab blocker
// (transient-infra/reachability-wall + tart-vm|gui-session|device-absent|... +
// retry-later) that no newer structured resource_delta has cleared.
//
// Every other filter here asks "is this cell worth research"; none asked "can
// this cell run at all right now". The coverage-flat lane always selects the one
// highest-scoring reopened cell, and the ranker deliberately front-locks that
// interrupt and refuses to defer it (yieldNextActionableInterruptCoverageRecovery,
// yieldNextDeferrableFrontWork). So a cell that needs an absent lab resource is
// re-served every single tick: on 2026-08-25 an absent host-exact SIP-on Tart base
// burned 10+ consecutive hunter cycles on one Security.qlgenerator PKCS#12 cell,
// each cycle writing an identical transient-infra/tart-vm/retry-later observation
// with TARGET_TRIGGER_SENT=0. Skipping the parked cell ROTATES the lane to the
// next reopened gap rather than emptying it, so coverage recovery keeps making
// progress, and the fleet-scoped resource_delta clear inside
// leadAwaitingPreTargetRuntimeResourceDelta re-admits the cell automatically the
// moment that lab resource returns. The blocker must be pre-target: a cell whose
// lab blocker fired AFTER the target was triggered did real work and stays
// selectable.
func coverageRecoveryAwaitingResourceDelta(cell learning.CoverageCell, records []learning.FeedbackRecord) bool {
	lead := yieldNextCoverageFlatRecoveryLead(cell)
	if strings.TrimSpace(lead) == "" || lead == "coverage-recovery" {
		return false
	}
	if leadAwaitingPreTargetResourceDelta(lead, records, "runtime-lab", "static-input") {
		return true
	}
	return coverageRecoveryCanonicalLeadAwaitingResourceDelta(cell, records)
}

func coverageRecoveryCanonicalLeadAwaitingResourceDelta(cell learning.CoverageCell, records []learning.FeedbackRecord) bool {
	target := normalizeCoverageRecoveryTarget(cell.Location)
	if target == "" {
		return false
	}
	leadKeys := leadKeyAliasesForResourceGate("self-audit:coverage-flat")
	actionTargets := coverageRecoveryCanonicalActionTargets(records, leadKeys)
	var blockedUnix int64
	var blockedSubtype string
	var resourceDeltaUnix int64
	for _, record := range feedbackRecordsForLeads(records, leadKeysSlice(leadKeys)...) {
		if !leadKeys[strings.TrimSpace(record.Lead)] ||
			!strings.EqualFold(strings.TrimSpace(record.Kind), "observation") ||
			!coverageRecoveryCanonicalRecordTargetsCell(record, actionTargets, target) {
			continue
		}
		if record.ResourceDelta && record.Unix >= resourceDeltaUnix {
			resourceDeltaUnix = record.Unix
		}
		preTargetBlocked := record.PreTarget
		if record.PreTargetBlockedSet {
			preTargetBlocked = record.PreTargetBlocked
		}
		if !preTargetBlocked {
			continue
		}
		if appleCVEFeedbackRecordHasTargetTriggeredArtifact(record) {
			continue
		}
		failureClass := strings.ToLower(strings.TrimSpace(record.FailureClass))
		if (failureClass != "transient-infra" && failureClass != "reachability-wall") ||
			!strings.EqualFold(strings.TrimSpace(record.NextAction), "retry-later") {
			continue
		}
		subtype := strings.ToLower(strings.TrimSpace(record.FailureSubtype))
		if class := resourceAbsenceClass(subtype); class != "runtime-lab" && class != "static-input" {
			continue
		}
		if record.Unix >= blockedUnix {
			blockedUnix = record.Unix
			blockedSubtype = subtype
		}
	}
	if blockedUnix == 0 {
		return false
	}
	if resourceDeltaUnix > blockedUnix {
		return false
	}
	if resourceAbsenceClass(blockedSubtype) == "runtime-lab" {
		if fleetUnix := resourceDeltaUnixBySubtypeCached(records)[blockedSubtype]; fleetUnix > blockedUnix &&
			fleetResourceDeltaSpeaksForLead(leadKeys, records, blockedSubtype, resourceDeltaUnix) {
			return false
		}
	}
	return true
}

func coverageRecoveryCanonicalActionTargets(records []learning.FeedbackRecord, leadKeys map[string]bool) map[string]string {
	out := map[string]string{}
	for _, record := range feedbackRecordsForLeads(records, leadKeysSlice(leadKeys)...) {
		if !leadKeys[strings.TrimSpace(record.Lead)] ||
			!strings.EqualFold(strings.TrimSpace(record.Kind), "action") ||
			strings.TrimSpace(record.ID) == "" {
			continue
		}
		if target := normalizeCoverageRecoveryTarget(record.Target); target != "" {
			out[strings.TrimSpace(record.ID)] = target
		}
	}
	return out
}

func coverageRecoveryCanonicalRecordTargetsCell(record learning.FeedbackRecord, actionTargets map[string]string, target string) bool {
	if normalizeCoverageRecoveryTarget(record.Target) == target {
		return true
	}
	if strings.TrimSpace(record.ID) == "" {
		return false
	}
	return actionTargets[strings.TrimSpace(record.ID)] == target
}

func normalizeCoverageRecoveryTarget(value string) string {
	return strings.ToLower(strings.Join(strings.Fields(strings.TrimSpace(value)), " "))
}

func coverageRecoveryEvidenceExists(evidence string) bool {
	path := strings.TrimSpace(evidence)
	if path == "" {
		return false
	}
	for _, candidate := range coverageRecoveryEvidenceCandidatePaths(path) {
		info, err := os.Stat(candidate)
		if err == nil && info.Mode().IsRegular() {
			return true
		}
	}
	return false
}

func coverageRecoveryEvidenceCandidatePaths(evidence string) []string {
	if filepath.IsAbs(evidence) {
		return []string{evidence}
	}
	out := []string{evidence}
	if root := strings.TrimSpace(os.Getenv("APPLEWORM_ROOT")); root != "" {
		out = append(out, filepath.Join(root, evidence))
	}
	if learningDir := strings.TrimSpace(os.Getenv("APPLEWORM_LEARNING_DIR")); filepath.IsAbs(learningDir) {
		out = append(out, filepath.Join(filepath.Dir(learningDir), evidence))
	}
	return uniqueStringsPreserveOrder(out)
}

func uniqueStringsPreserveOrder(values []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" || seen[value] {
			continue
		}
		seen[value] = true
		out = append(out, value)
	}
	return out
}

// coverageRecoveryProvenanceMismatch rejects legacy coverage cells whose derived
// build identity conflicts with the paired runtime feedback. Before AttemptResult
// carried Build, Observe stamped every VM/device experiment with the host build;
// treating those cells as current-build gaps sends the hunter back to historical,
// often patched-only primitives. A paired runtime observation with no target_build
// is also held: once a target artifact exists, missing build provenance cannot be
// interpreted as a current-host experiment. Rows without paired feedback still
// fail open for backward compatibility.
func coverageRecoveryProvenanceMismatch(cell learning.CoverageCell, records []learning.FeedbackRecord) bool {
	evidence := strings.TrimSpace(cell.Evidence)
	build := strings.TrimSpace(cell.Build)
	if evidence == "" || build == "" {
		return false
	}
	for i := len(records) - 1; i >= 0; i-- {
		record := records[i]
		if !strings.EqualFold(strings.TrimSpace(record.Kind), "observation") ||
			strings.TrimSpace(record.Artifact) != evidence {
			continue
		}
		for _, field := range strings.Split(record.Provenance, ";") {
			key, value, ok := strings.Cut(strings.TrimSpace(field), "=")
			if ok && strings.EqualFold(strings.TrimSpace(key), "target_build") {
				targetBuild := strings.TrimSpace(value)
				return targetBuild != "" && !strings.EqualFold(targetBuild, build)
			}
		}
		return true
	}
	return false
}

// coverageRecoveryArtifactPositiveTier prevents the coverage-flat interrupt from replaying
// completed findings. Coverage-flat exists to reach new code; a leaked, flagged, or promoted
// cell already has an artifact and belongs in conversion/package lifecycle instead. Reopening
// it on every host build cannot expand coverage and can preempt genuinely nonterminal parsed
// cells indefinitely.
func coverageRecoveryArtifactPositiveTier(tier string) bool {
	switch strings.ToLower(strings.TrimSpace(tier)) {
	case "leaked", "flagged", "promoted":
		return true
	default:
		return false
	}
}

// coverageRecoveryTerminalTier keeps the exploration-recovery lane from reviving cells whose
// strongest historical result is already a target-negative terminal. CoverageReopened is a
// build-delta view, not a retry recommendation by itself: rejected and crash-only/DoS cells may
// legitimately remain visible in `coverage -gaps`, but they must not steer the hunter back to a
// dead class merely because a new build exists.
func coverageRecoveryTerminalTier(tier string) bool {
	switch strings.ToLower(strings.TrimSpace(tier)) {
	case "rejected", "crashed", "crashed-neg":
		return true
	default:
		return false
	}
}

func yieldNextCoverageFlatRecoveryScore(cell learning.CoverageCell) int {
	score := 0
	class := strings.ToLower(cell.Class)
	switch {
	case strings.Contains(class, "browser-sandbox-escape"),
		strings.Contains(class, "wireless-proximity-0click"),
		strings.Contains(class, "target-flag"),
		strings.Contains(class, "kernel"):
		score += 1000
	case strings.Contains(class, "memory-safety"),
		strings.Contains(class, "type-confusion"),
		strings.Contains(class, "race-toctou"):
		score += 700
	case strings.Contains(class, "tcc"),
		strings.Contains(class, "file-read"),
		strings.Contains(class, "spoofed-injection"):
		score += 500
	default:
		score += 100
	}
	switch strings.ToLower(cell.Method) {
	case "exploit-escalation":
		score += 80
	case "runtime-trace", "differential":
		score += 60
	case "structure-preserving-fuzz":
		score += 50
	case "disasm-diff":
		score += 40
	case "static-audit":
		score += 10
	}
	switch strings.ToLower(cell.OutcomeTier) {
	case "flagged", "promoted", "leaked":
		score += 100
	case "parsed":
		score += 40
	case "clean-parse":
		score += 15
	case "rejected":
		score -= 250
	}
	if cell.Attempts > 4 {
		score -= (cell.Attempts - 4) * 10
	}
	return score
}

func yieldNextFromSelfAuditFindings() (yieldNextItem, bool, bool) {
	findingsPath := os.Getenv("APPLEWORM_SELF_AUDIT_FINDINGS")
	if strings.TrimSpace(findingsPath) == "" {
		findingsPath = filepath.Join("data", "self_audit_findings.json")
	}
	raw, err := os.ReadFile(findingsPath)
	if err != nil {
		return yieldNextItem{}, false, false
	}
	var findings []selfAuditFinding
	if err := json.Unmarshal(raw, &findings); err != nil {
		return yieldNextItem{}, false, false
	}
	for _, finding := range findings {
		if strings.EqualFold(strings.TrimSpace(finding.Level), "OK") {
			continue
		}
		if yieldNextSelfAuditFrameFinding(finding) {
			return yieldNextFrameRecoveryItem(finding), true, true
		}
		if strings.TrimSpace(finding.Key) != "exploration" || strings.TrimSpace(finding.Code) != "coverage-flat" {
			continue
		}
		if _, ok := yieldNextCoverageFlatRecoveryCell(); !ok {
			return yieldNextItem{}, false, true
		}
		detail := strings.Join(strings.Fields(strings.TrimSpace(finding.Detail)), " ")
		if detail == "" {
			detail = "coverage cells flat; completed cycles are not reaching new code"
		}
		return yieldNextItem{
			Kind:             yieldQueueKindExplorationRecovery,
			Priority:         yieldNextCoverageFlatRecoveryPriority(finding.FlatTicks),
			LeadKey:          "self-audit:coverage-flat",
			LeaseKey:         yieldNextCoverageFlatRecoveryLeaseKey(),
			Stage:            "coverage-flat",
			Skill:            "attack-surface-map",
			NextCommand:      yieldNextCoverageFlatRecoveryCommand(),
			Why:              yieldNextCoverageFlatRecoveryWhy(detail),
			RequiredArtifact: yieldNextCoverageFlatRecoveryArtifact(),
			RejectIf:         "generic surface mapping or another covered-surface retry runs without mutating a coverage cell, Apple-CVE status, package status, chain stage, or typed feedback blocker",
			Status:           yieldNextCoverageFlatRecoveryStatus(finding.FlatTicks),
			StatusNote:       yieldNextCoverageFlatRecoveryStatusNote(finding.FlatTicks, finding.CoverageCells),
		}, true, true
	}
	return yieldNextItem{}, false, true
}

func yieldNextSelfAuditFrameFinding(finding selfAuditFinding) bool {
	return strings.TrimSpace(finding.Key) == "frame"
}

func yieldNextSelfAuditFrameSummaryLine(line string) (selfAuditFinding, bool) {
	fields := strings.Fields(strings.TrimSpace(line))
	if len(fields) == 0 {
		return selfAuditFinding{}, false
	}
	level, key, ok := strings.Cut(fields[0], ":")
	if !ok || !strings.EqualFold(strings.TrimSpace(key), "frame") {
		return selfAuditFinding{}, false
	}
	level = strings.ToUpper(strings.TrimSpace(level))
	if level != "CRIT" && level != "FAIL" {
		return selfAuditFinding{}, false
	}
	return selfAuditFinding{
		Level:  level,
		Key:    "frame",
		Detail: strings.TrimSpace(strings.TrimPrefix(line, fields[0])),
	}, true
}

func yieldNextFrameRecoveryItem(finding selfAuditFinding) yieldNextItem {
	detail := strings.Join(strings.Fields(strings.TrimSpace(finding.Detail)), " ")
	if detail == "" {
		detail = "no new finding in the frame window; question target, method, and payout frame"
	}
	lead := "self-audit:frame"
	target := "frame-stale high-payout methodology"
	input := "self-audit frame " + strings.ToUpper(strings.TrimSpace(finding.Level)) + ": " + detail
	cheapFilter := "confirm self-audit key=frame is still active and no validated finding landed inside FRAME_STALE_H"
	oracle := "serve one current high-payout row with a changed target/method, or record a typed external resource delta/hard-wall with primitive,target,failed_step,alternate_shaping,root_cause"
	expectedArtifact := "validated security-impact finding, fresh Gate-0/Target-Flag artifact, or typed resource-delta/hard-wall observation proving why the selected frame cannot currently produce"
	stopRule := "new finding/validated artifact landed; or paired feedback observation records exact typed external blocker/resource delta; no generic no-progress"
	progressMarker := "model_cycle_progress or feedback observation for self-audit:frame with candidate_findings/verified_artifacts/resource_delta/hard_wall fields"
	return yieldNextItem{
		Kind:             yieldQueueKindExplorationRecovery,
		Priority:         yieldNextFrameRecoveryPriority,
		LeadKey:          lead,
		LeaseKey:         "frame-recovery-high-payout-methodology",
		Stage:            "frame-stale",
		Skill:            "feedback-loop-optimizer",
		NextCommand:      fmt.Sprintf("./bin/appleworm-mem feedback action -lead %s -action-type meta-evolve -target %s -input %s -cheap-filter %s -oracle %s -expected-artifact %s -stop-rule %s -loop-kind proactive -loop-trigger feedback-row -progress-marker %s", shellQuote(lead), shellQuote(target), shellQuote(input), shellQuote(cheapFilter), shellQuote(oracle), shellQuote(expectedArtifact), shellQuote(stopRule), shellQuote(progressMarker)),
		Why:              "self-audit frame CRIT means the loop is not producing validated security-impact findings; route one bounded methodology change instead of another ordinary lead retry",
		RequiredArtifact: expectedArtifact,
		RejectIf:         "generic brainstorming, stale queue review, another retry of the same target/method, memory-only intervene/learn row, or no-progress without typed blocker fields",
		Status:           "interrupt",
		StatusNote:       detail,
		StopRule:         stopRule,
		LoopKind:         "proactive",
		LoopTrigger:      "feedback-row",
		ProgressMarker:   progressMarker,
	}
}

// appleCVEStageAdmission is the structured, per-stage admission verdict for the
// Apple CVE lifecycle queue. Admissible is the ONLY count a consumer may use to
// assert "this stage has work the queue refuses to emit": Ready alone counts
// rows the queue deliberately suppresses, so an alert keyed on Ready can never
// be cleared by any action the hunter is allowed to take.
type appleCVEStageAdmission struct {
	Stage       string   `json:"stage"`
	Ready       int      `json:"ready"`
	Queued      int      `json:"queued"`
	Parked      int      `json:"parked"`
	Leased      int      `json:"leased"`
	Admissible  int      `json:"admissible"`
	ParkedLeads []string `json:"parked_leads"`
}

// appleCVEQueueAdmission is the single authoritative snapshot shared by the
// doctor check and the `apple-cves queue-admission -json` producer, so external
// consumers (pipeline metrics alerts) never re-implement or prose-parse the
// queue's own admission predicate.
type appleCVEQueueAdmission struct {
	Rows                 int                               `json:"rows"`
	Statuses             map[string]int                    `json:"statuses"`
	Stages               map[string]appleCVEStageAdmission `json:"stages"`
	TerminalSiblingDrift []string                          `json:"terminal_sibling_drift"`
	OK                   bool                              `json:"ok"`
	Detail               string                            `json:"detail"`
}

func newAppleCVEStageAdmission(stage string, ready, queued, parked, leased int, parkedLeads []string) appleCVEStageAdmission {
	admissible := ready - parked - leased
	if admissible < 0 {
		admissible = 0
	}
	if parkedLeads == nil {
		parkedLeads = []string{}
	}
	return appleCVEStageAdmission{
		Stage:       stage,
		Ready:       ready,
		Queued:      queued,
		Parked:      parked,
		Leased:      leased,
		Admissible:  admissible,
		ParkedLeads: parkedLeads,
	}
}

func appleCVELifecycleQueueAdmission() appleCVEQueueAdmission {
	store, err := intelligence.NewAppleCVEStore(intelDBPath())
	if err != nil {
		return appleCVEQueueAdmission{
			Statuses:             map[string]int{},
			Stages:               map[string]appleCVEStageAdmission{},
			TerminalSiblingDrift: []string{},
			OK:                   true,
			Detail:               fmt.Sprintf("Apple CVE store unavailable: %v", err),
		}
	}
	defer store.Close()
	ctx := context.Background()
	summary, _ := store.Summary(ctx)
	// Every input here is UNBOUNDED by construction. These four sets back the
	// doctor/self-audit verdict and the queue-admission OK predicate, so a paged
	// window makes the gate report a green count it never measured:
	//   * allRows was a 1000-row newest-first page of a 3539-row matrix, so
	//     terminal-sibling drift for CVE-2026-43750 macOS Wi-Fi (covered 26.6 +
	//     needs-diff 15.7.8/14.8.8) grouped as "no active siblings" and the gate
	//     printed terminal-sibling-drift=0 while pipeline-metrics, reading the
	//     full macOS matrix, alerted on that exact group every pass.
	//   * the stage caps were 512 while needs-diff alone holds 1525 rows, so the
	//     reported diff backlog was a third of the real one.
	// Do not reintroduce a limit: use MatrixStatusIndex / an unlimited query so
	// the count cannot silently drift from the store again.
	allRows, _ := store.MatrixStatusIndex(ctx)
	needsDiff, _ := store.Matrix(ctx, intelligence.AppleCVEQuery{Product: "all", Status: "needs-diff", NewestFirst: true})
	diffed, _ := store.Matrix(ctx, intelligence.AppleCVEQuery{Product: "all", Status: "diffed", NewestFirst: true})
	unmapped, _ := store.Matrix(ctx, intelligence.AppleCVEQuery{Product: "all", Status: "unmapped", NewestFirst: true})
	// Parked counts use the SAME stage-aware admission predicate as the queue, so
	// a ready-but-unqueued row is always explained by exactly one of "queued" or
	// "parked on a resource class this stage consumes". Without this, the summary
	// counts a backlog the queue silently suppresses and the WARN can never be
	// actioned or cleared.
	resourceFeedback := yieldNextOptions{}.withLedgers().auditSpotcheckFeedback()
	readyDiff, parkedDiff, leasedDiff := 0, 0, 0
	parkedDiffLeads := []string{}
	for _, row := range needsDiff {
		if !appleCVEVariantDiffCacheReady(row) {
			continue
		}
		readyDiff++
		if yieldNextLeadLeaseActive(row.LeadKey) {
			leasedDiff++
			continue
		}
		if appleCVELeadParkedForStage(row.LeadKey, yieldQueueKindVariantDiff, resourceFeedback) {
			parkedDiff++
			parkedDiffLeads = append(parkedDiffLeads, row.LeadKey)
		}
	}
	readyRepair, parkedRepair, leasedRepair := 0, 0, 0
	parkedRepairLeads := []string{}
	for _, row := range needsDiff {
		if !appleCVEVariantNeedsDiffRepairReady(row) {
			continue
		}
		readyRepair++
		if yieldNextLeadLeaseActive(row.LeadKey) {
			leasedRepair++
			continue
		}
		if appleCVELeadParkedForStage(row.LeadKey, yieldQueueKindVariantNeedsDiff, resourceFeedback) {
			parkedRepair++
			parkedRepairLeads = append(parkedRepairLeads, row.LeadKey)
		}
	}
	readyTriage, parkedTriage, leasedTriage := 0, 0, 0
	parkedTriageLeads := []string{}
	for _, row := range diffed {
		// Mirror the emitter: a diffed row diverted to the variant-mutation lane
		// is not a triage candidate and must not be counted as triage-ready, or
		// the admission reports it as an un-queued triage backlog while it is in
		// fact queued under kind=variant-mutation.
		if appleCVEVariantRowDivertedFromTriage(row, resourceFeedback) {
			continue
		}
		if !appleCVEVariantTriageReady(row) {
			continue
		}
		readyTriage++
		if yieldNextLeadLeaseActive(row.LeadKey) {
			leasedTriage++
			continue
		}
		if appleCVELeadParkedForStage(row.LeadKey, yieldQueueKindVariantTriage, resourceFeedback) {
			parkedTriage++
			parkedTriageLeads = append(parkedTriageLeads, row.LeadKey)
		}
	}
	actionableUnmapped, parkedMap, leasedMap := 0, 0, 0
	parkedMapLeads := []string{}
	for _, row := range unmapped {
		if !appleCVEHostActionableForStage(row, yieldQueueKindVariantMap) {
			continue
		}
		actionableUnmapped++
		if yieldNextLeadLeaseActive(row.LeadKey) {
			leasedMap++
			continue
		}
		if appleCVELeadParkedForStage(row.LeadKey, yieldQueueKindVariantMap, resourceFeedback) {
			parkedMap++
			parkedMapLeads = append(parkedMapLeads, row.LeadKey)
		}
	}
	queue := yieldNextFromAppleCVEs(yieldNextOptions{Limit: 128, MinReward: 100000, StaleDays: 3, PackageRoot: ""})
	queuedDiff := countYieldNextItems(queue, func(item yieldNextItem) bool { return item.Kind == yieldQueueKindVariantDiff })
	queuedRepair := countYieldNextItems(queue, func(item yieldNextItem) bool { return item.Kind == yieldQueueKindVariantNeedsDiff })
	queuedMissReview := countYieldNextItems(queue, func(item yieldNextItem) bool { return item.Kind == yieldQueueKindCVEMissReview })
	queuedTriage := countYieldNextItems(queue, func(item yieldNextItem) bool { return item.Kind == yieldQueueKindVariantTriage })
	queuedMap := countYieldNextItems(queue, func(item yieldNextItem) bool { return item.Kind == yieldQueueKindVariantMap })
	drift := appleCVETerminalSiblingDrift(allRows)
	if drift == nil {
		drift = []string{}
	}
	stages := map[string]appleCVEStageAdmission{
		yieldQueueKindCVEMissReview:    newAppleCVEStageAdmission(yieldQueueKindCVEMissReview, summary.MissReviewStatuses["required"]+summary.MissReviewStatuses["in-progress"], queuedMissReview, 0, 0, nil),
		yieldQueueKindVariantMap:       newAppleCVEStageAdmission(yieldQueueKindVariantMap, actionableUnmapped, queuedMap, parkedMap, leasedMap, parkedMapLeads),
		yieldQueueKindVariantDiff:      newAppleCVEStageAdmission(yieldQueueKindVariantDiff, readyDiff, queuedDiff, parkedDiff, leasedDiff, parkedDiffLeads),
		yieldQueueKindVariantNeedsDiff: newAppleCVEStageAdmission(yieldQueueKindVariantNeedsDiff, readyRepair, queuedRepair, parkedRepair, leasedRepair, parkedRepairLeads),
		yieldQueueKindVariantTriage:    newAppleCVEStageAdmission(yieldQueueKindVariantTriage, readyTriage, queuedTriage, parkedTriage, leasedTriage, parkedTriageLeads),
	}
	ok := (summary.MissReviewStatuses["required"]+summary.MissReviewStatuses["in-progress"] == 0 || queuedMissReview > 0) &&
		(readyDiff == 0 || queuedDiff > 0 || leasedDiff == readyDiff) &&
		(readyRepair == 0 || queuedRepair > 0 || leasedRepair == readyRepair) &&
		(readyTriage == 0 || queuedTriage > 0 || leasedTriage == readyTriage) &&
		(actionableUnmapped == 0 || queuedMap > 0 || leasedMap == actionableUnmapped) &&
		len(drift) == 0
	detail := fmt.Sprintf("rows=%d statuses=%v; actionable-unmapped=%d/%d queued-map=%d parked-map=%d leased-map=%d; ready-needs-diff=%d queued-diff=%d parked-diff=%d leased-diff=%d; repair-needs-diff=%d queued-repair=%d parked-repair=%d leased-repair=%d; diffed-triage-ready=%d queued-triage=%d parked-triage=%d leased-triage=%d; terminal-sibling-drift=%d",
		summary.Rows, summary.Statuses, actionableUnmapped, len(unmapped), queuedMap, parkedMap, leasedMap, readyDiff, queuedDiff, parkedDiff, leasedDiff, readyRepair, queuedRepair, parkedRepair, leasedRepair, readyTriage, queuedTriage, parkedTriage, leasedTriage, len(drift))
	if len(drift) > 0 {
		detail += "; sample=" + strings.Join(drift[:minInt(len(drift), 3)], "; ")
	}
	statuses := summary.Statuses
	if statuses == nil {
		statuses = map[string]int{}
	}
	return appleCVEQueueAdmission{
		Rows:                 summary.Rows,
		Statuses:             statuses,
		Stages:               stages,
		TerminalSiblingDrift: drift,
		OK:                   ok,
		Detail:               detail,
	}
}

func appleCVELifecycleQueueHealth() (bool, string) {
	return appleCVELifecycleQueueHealthFrom(appleCVELifecycleQueueAdmission, doctorAppleCVELifecycleTimeout())
}

func doctorAppleCVELifecycleTimeout() time.Duration {
	// Full-matrix admission scans thousands of rows and is also invoked by the
	// pipeline with a 180s budget. Leave headroom for concurrent hunter load.
	const fallback = 120 * time.Second
	raw := strings.TrimSpace(os.Getenv("APPLEWORM_DOCTOR_APPLE_CVE_LIFECYCLE_TIMEOUT"))
	if raw == "" {
		raw = strings.TrimSpace(os.Getenv("APPLEWORM_DOCTOR_APPLE_CVE_LIFECYCLE_TIMEOUT_SEC"))
	}
	if raw == "" {
		return fallback
	}
	if d, err := time.ParseDuration(raw); err == nil && d > 0 {
		return d
	}
	if n, err := strconv.Atoi(raw); err == nil && n > 0 {
		return time.Duration(n) * time.Second
	}
	return fallback
}

func appleCVELifecycleQueueHealthFrom(fetch func() appleCVEQueueAdmission, timeout time.Duration) (bool, string) {
	if timeout <= 0 {
		admission := fetch()
		return admission.OK, admission.Detail
	}
	ch := make(chan appleCVEQueueAdmission, 1)
	go func() {
		ch <- fetch()
	}()
	select {
	case admission := <-ch:
		return admission.OK, admission.Detail
	case <-time.After(timeout):
		return false, fmt.Sprintf("Apple CVE lifecycle queue admission timed out after %s; inspect apple-cves queue-admission/yield-plan producer performance", timeout)
	}
}

func appleCVELifecycleQueueHealthDirect() (bool, string) {
	admission := appleCVELifecycleQueueAdmission()
	return admission.OK, admission.Detail
}

func appleCVETerminalSiblingDrift(rows []intelligence.AppleCVEMatrixRow) []string {
	type group struct {
		terminal []intelligence.AppleCVEMatrixRow
		active   []intelligence.AppleCVEMatrixRow
	}
	groups := map[string]*group{}
	for _, row := range rows {
		key := strings.Join([]string{row.CVEID, row.Product, row.Component}, "\x00")
		g := groups[key]
		if g == nil {
			g = &group{}
			groups[key] = g
		}
		switch strings.ToLower(strings.TrimSpace(row.Status)) {
		case "covered", "dead":
			g.terminal = append(g.terminal, row)
		case "diffed", "needs-diff", "unmapped":
			g.active = append(g.active, row)
		}
	}
	var out []string
	for _, g := range groups {
		if len(g.terminal) == 0 || len(g.active) == 0 {
			continue
		}
		first := g.active[0]
		out = append(out, fmt.Sprintf("%s %s %s terminal=%d active=%d first_active=%s/%s",
			first.CVEID, first.Product, first.Component, len(g.terminal), len(g.active), first.Version, first.Status))
	}
	sort.Strings(out)
	return out
}

func countYieldNextItems(items []yieldNextItem, match func(yieldNextItem) bool) int {
	n := 0
	for _, item := range items {
		if match(item) {
			n++
		}
	}
	return n
}

func yieldNextItemForAppleCVE(row intelligence.AppleCVEMatrixRow, kind string) yieldNextItem {
	target := strings.TrimSpace(strings.Join([]string{row.CVEID, row.Product, row.Version, row.Component}, " "))
	if row.Impact != "" {
		target += ": " + row.Impact
	}
	status := row.Status
	if status == "" {
		status = strings.TrimPrefix(kind, "variant-")
	}
	item := yieldNextItem{
		Kind:             kind,
		Priority:         appleCVEYieldPriority(row, kind),
		LeadKey:          row.LeadKey,
		CVEID:            row.CVEID,
		CVEProduct:       row.Product,
		CVEVersion:       row.Version,
		CVEComponent:     row.Component,
		CVECategory:      row.Category,
		CVEAdvisoryURL:   row.AdvisoryURL,
		CVEReleaseDate:   row.ReleaseDate,
		Stage:            status,
		RewardCeilingUSD: appleCVERewardCeiling(row),
		Skill:            appleCVESkill(row),
		Why:              appleCVEWhy(row, kind),
		RequiredArtifact: "mapped target binary/function, N-1 vs N diff evidence, and one concrete runtime reach plan",
		RejectIf:         "CVE row is marked diffed/covered without a concrete binary/function, diff evidence, and Gate-0 path",
		StatusNote:       fmt.Sprintf("after concrete mapping/diff evidence exists, mark %s diffed with mapped binary:function or diff JSON evidence", row.LeadKey),
	}
	// #3 distinct-victim ENTRY signal: derive the typed victim+boundary from the CVE's structured
	// component/product/skill so a lead on a proven winning surface outranks a victimless one at selection.
	item.CandidateVictim, item.BoundaryKind = candidateVictimFamily(row.Component, row.Product, item.Skill)
	if kind == yieldQueueKindVariantDiff {
		item.StatusNote = fmt.Sprintf("when a CVE-specific root cause is mapped, mark %s diffed in the same cycle: ./bin/appleworm-mem apple-cves mark -lead %s -status diffed -blocker none -target-images <mapped-image> -evidence <concrete-diff-artifact>; confirm the row no longer appears as needs-diff", row.LeadKey, shellQuote(row.LeadKey))
		item.RequiredArtifact += "; typed diffed lifecycle transition for a mapped CVE-specific root cause"
		item.RejectIf += "; a mapped root cause is recorded only in workspace facts while the CVE row remains needs-diff"
		if intent, ok := appleCVEKernelVariantDiffIntentForRow(row); ok {
			item.ExecutionIntent = &yieldExecutionIntent{
				Kind:                "apple-cve-variant-diff",
				LeadKey:             row.LeadKey,
				AppleCVEVariantDiff: intent,
			}
			item.NextCommand = appleCVEVariantDiffExecuteCommand(intent)
			item.RequiredArtifact = fmt.Sprintf("kernel variant-diff artifact at %s, with the row advanced to diffed when a CVE-specific image signal is present or parked as changed-leaf-required when the pair carries no row-specific leaf", intent.Artifact)
			item.RejectIf = "kernel/cache-backed CVE row is worked through generic matrix prose, the kernel differ is not run, or a completed pair artifact leaves the row queued-diff with no changed-leaf-required blocker"
		} else if intent, ok := appleCVEVariantDiffIntentForRow(row); ok {
			artifact := intent.Artifact
			item.ExecutionIntent = &yieldExecutionIntent{
				Kind:                "apple-cve-variant-diff",
				LeadKey:             row.LeadKey,
				AppleCVEVariantDiff: intent,
			}
			item.NextCommand = appleCVEVariantDiffExecuteCommand(intent)
			item.RequiredArtifact = fmt.Sprintf("non-empty targeted appleworm-mem diff JSON at %s containing target_binary plus target_function/changed_function for the requested CVE images, followed by a runtime reach plan", artifact)
			item.RejectIf = "diff runs without -images scoped to this row's concrete targets, artifact is empty/default-watchlist-only, or the row is marked diffed from placeholder/generic matrix evidence"
		}
	}
	if kind == yieldQueueKindVariantMap {
		// If the cross-platform component has a deterministic macOS target
		// mapping, surface it directly so the hunter (or auto-map) can mark
		// needs-diff with concrete evidence instead of burning a cycle on the
		// generic matrix template.
		if images, evidence, ok := appleCVEAutoMapTarget(row); ok {
			item.NextCommand = fmt.Sprintf("./bin/appleworm-mem apple-cves auto-map -lead %s && ./bin/appleworm-mem apple-cves mark -lead %s -status needs-diff -evidence %s",
				shellQuote(row.LeadKey), shellQuote(row.LeadKey), shellQuote(evidence))
			item.RequiredArtifact = "needs-diff evidence names a concrete target image/binary/framework/kext/staged cache path; blocker-only or provenance-only notes must be marked deferred"
			item.Why += fmt.Sprintf("; auto-mapped macOS targets=%s", strings.Join(images, ","))
		} else {
			item.StatusNote = strings.TrimSpace(item.StatusNote + "; " + fmt.Sprintf("after concrete target evidence exists, mark %s needs-diff with target-image evidence or defer with exact blocker evidence", row.LeadKey))
			item.RequiredArtifact = "needs-diff evidence names a concrete target image/binary/framework/kext/staged cache path; blocker-only or provenance-only notes must be marked deferred"
		}
		item.RejectIf = "needs-diff is marked with a generic reason, provenance-only file, artifact_sha256=PENDING/no-trigger-only note, or any blocker that should be deferred"
	}
	if kind == yieldQueueKindVariantNeedsDiff {
		item.Status = "missing-version-cache"
		item.StatusNote = appleCVEVariantNeedsDiffRepairNote(row)
		stager := "scripts/macos-variant-stage.sh"
		refresh := " && (APPLEWORM_VARIANT_TARGET_LIMIT=0 bash scripts/variant-refresh.sh --platform macos || true)"
		if appleCVERequiresKernelVariantInput(row) {
			stager = "scripts/macos-kernel-stage.sh"
			refresh = ""
		}
		item.NextCommand = fmt.Sprintf("./bin/appleworm-mem apple-cves leads -status needs-diff -n 20 -include-blocked && (bash %s || true)%s && ./bin/appleworm-mem apple-cves repair-cache -all", stager, refresh)
		item.NextCommandPivot = true
		item.RequiredArtifact = "durable CVE row repair: either needs-diff evidence names exact old/new staged dyld/kernelcache inputs for this version and mapped target, or deferred evidence records the exact missing version/cache blocker"
		item.RejectIf = "row stays high-value needs-diff without version cache, is marked diffed without a concrete old/new diff artifact, repair-cache is skipped, or the cycle only repeats the dashboard alert without writing apple-cves status/evidence"
	}
	if kind == yieldQueueKindVariantTriage {
		if intent, ok := appleCVEVariantTriageIntentForRow(row); ok {
			item.ExecutionIntent = &yieldExecutionIntent{
				Kind:                  "apple-cve-variant-triage",
				LeadKey:               row.LeadKey,
				AppleCVEVariantTriage: intent,
			}
			item.NextCommand = appleCVEVariantTriageExecuteCommand(intent)
		}
		if strings.EqualFold(strings.TrimSpace(row.StatusSubstatus), intelligence.AppleCVESubstatusNeedsReach) {
			item.Status = intelligence.AppleCVESubstatusNeedsReach
			item.StatusSubstatus = intelligence.AppleCVESubstatusNeedsReach
			item.StatusNote = "variant diff leaf attributed; runtime reachability unresolved"
			item.Stage = "runtime-reach"
			if item.ExecutionIntent != nil {
				item.StatusNote = strings.TrimSpace(item.StatusNote + "; " + fmt.Sprintf("reach plan required for %s", row.LeadKey))
			} else {
				item.NextCommand = appleCVEVariantReachInspectCommand(row)
				item.StatusNote = strings.TrimSpace(item.StatusNote + "; " + fmt.Sprintf("bounded reach pass required for %s: enumerate current-build service/userclient/entrypoint paths to the attributed leaf, record denied/open baseline and TARGET_TRIGGER_SENT, then mark diffed/needs-reach with updated evidence or deferred with exact reachability blocker", row.LeadKey))
			}
			item.RequiredArtifact = "runtime reachability artifact: current-build target identity, attributed binary:function leaf, current-build service/userclient/entrypoint or caller path, TARGET_TRIGGER_SENT=0 blocker if unreached, distinct Apple victim/boundary decision, and next SIP-on harness target"
			item.RejectIf = "generic diff triage is rerun without enumerating runtime entrypoints; row is marked covered/dead/deferred without current-build reachability artifact, TARGET_TRIGGER_SENT state, and exact failure_subtype"
		} else {
			if item.ExecutionIntent == nil {
				item.StatusNote = strings.TrimSpace(item.StatusNote + "; " + fmt.Sprintf("after triage, mark %s covered|dead|deferred with triage-verdict-or-harness-artifact evidence", row.LeadKey))
			}
			item.RequiredArtifact = "operator-readable diff triage: exploitable primitive hypothesis, reachable victim/entrypoint, next harness target, or dead/deferred verdict"
			item.RejectIf = "diffed CVE artifact remains untriaged or is marked covered/dead/deferred without explaining reachability and Gate-0 impact"
		}
	}
	if kind == yieldQueueKindCVEMissReview {
		item.Stage = emptyAppleCVEValue(row.MissReviewStatus, "required")
		item.Status = item.Stage
		item.Skill = "feedback-loop-optimizer,appleworm-pass-provenance"
		groupKey := appleCVEMissReviewGroupKey(row)
		item.NextCommand = fmt.Sprintf("./bin/appleworm-mem apple-cves miss-reviews -status %s -grouped -n 20 && %s",
			item.Stage,
			shellPrintLine(fmt.Sprintf("NEXT: after retrospective review and durable APPLEWORM change, run ./bin/appleworm-mem apple-cves mark-miss-review -group-key %s -status complete -root-cause typed-root-cause -appleworm-change typed-change -evidence source-commit-skill-intel-requeue-or-no-change-note", groupKey)))
		item.RequiredArtifact = "typed miss review answering why APPLEWORM did not find the published CVE plus a durable APPLEWORM change: source/skill/rulebook/intel patch, coverage requeue, lab-resource escalation, or explicit no-change justification"
		item.RejectIf = "row is left miss_review_status=required, closed without root-cause/appleworm-change/evidence, or variant status is treated as a substitute for retrospective review"
	}
	applyAppleCVEPublicPoCRefreshContract(&item, row)
	return item
}

func applyAppleCVEPublicPoCRefreshContract(item *yieldNextItem, row intelligence.AppleCVEMatrixRow) {
	if item == nil || !strings.HasPrefix(strings.TrimSpace(item.Kind), "variant-") || !intelligence.AppleCVEPublicResearchHasPOC(row) {
		return
	}
	urls := intelligence.AppleCVEPublicResearchPOCURLs(row)
	url := "public-research-link"
	if len(urls) > 0 {
		url = urls[0]
	}
	item.Why = strings.TrimSpace(item.Why + fmt.Sprintf("; public PoC refresh required url=%s", url))
	item.RequiredArtifact = strings.TrimSpace(item.RequiredArtifact + "; public PoC refresh audit naming PoC URL, source commit/hash, exact fixed-CVE replay result, current-build target/build, and the refreshed current-build changed-leaf/Gate-0 plan or exact covered/deferred reason")
	item.RejectIf = strings.TrimSpace(item.RejectIf + "; public PoC replay is treated as submission proof, or the row is advanced without current-build changed leaf/reachability/Gate-0 evidence")
	if item.ExecutionIntent == nil {
		item.StatusNote = strings.TrimSpace(item.StatusNote + "; " + fmt.Sprintf("public PoC refresh audit required for %s from %s; record clone commit/hash, compare exact fixed CVE vs current build, then mark covered/deferred/diffed with evidence. Replay alone is not Gate-0.", row.LeadKey, url))
	}
}

func appleCVEKernelVariantDiffIntentForRow(row intelligence.AppleCVEMatrixRow) (*appleCVEVariantDiffIntent, bool) {
	if !appleCVEHostActionableProduct(row) || !appleCVERequiresKernelVariantInput(row) || !appleCVEVariantKernelInputsReady(row) {
		return nil, false
	}
	currentVersion, currentBuild, priorVersion, priorBuild := appleCVEMacOSKernelBuildPairForVersion(row.Version)
	if strings.TrimSpace(currentBuild) == "" || strings.TrimSpace(priorBuild) == "" {
		return nil, false
	}
	if currentVersion == "" {
		currentVersion = strings.TrimSpace(row.Version)
	}
	oldCache, _ := appleCVEVariantKernelPathForBuild(priorBuild)
	newCache, _ := appleCVEVariantKernelPathForBuild(currentBuild)
	artifact := appleCVEKernelDiffArtifactPath(priorBuild, currentBuild)
	return &appleCVEVariantDiffIntent{
		LeadKey:         strings.TrimSpace(row.LeadKey),
		Artifact:        artifact,
		Kernel:          true,
		Platform:        "macos",
		OldVersion:      priorVersion,
		NewVersion:      currentVersion,
		OldBuild:        priorBuild,
		NewBuild:        currentBuild,
		OldCache:        oldCache,
		NewCache:        newCache,
		WorkDir:         filepath.Join("work", "variant-kernel"),
		DeadlineSeconds: 90 * 60,
	}, true
}

// appleCVEMacOSCarrierIndexEntry is one macOS release-line row that carries a CVE.
type appleCVEMacOSCarrierIndexEntry struct {
	version string
	major   int
}

var (
	appleCVEMacOSCarrierIndexMu    sync.Mutex
	appleCVEMacOSCarrierIndexCache = map[string]map[string][]appleCVEMacOSCarrierIndexEntry{}
)

// appleCVEMacOSCarrierIndex maps cve id -> the macOS RELEASE-LINE versions that
// carry it. Memoised per intel-db path: yield next resolves a carrier once per
// non-macOS variant-diff row, and the index is a narrow full-table scan.
//
// Keyed per db path so a test fixture db never inherits another test's index.
func appleCVEMacOSCarrierIndex() map[string][]appleCVEMacOSCarrierIndexEntry {
	dbPath := intelDBPath()
	appleCVEMacOSCarrierIndexMu.Lock()
	defer appleCVEMacOSCarrierIndexMu.Unlock()
	if cached, hit := appleCVEMacOSCarrierIndexCache[dbPath]; hit {
		return cached
	}
	index := map[string][]appleCVEMacOSCarrierIndexEntry{}
	store, err := intelligence.NewAppleCVEStore(dbPath)
	if err == nil {
		defer store.Close()
		rows, err := store.MacOSCarrierRows(context.Background())
		if err == nil {
			for _, row := range rows {
				// The advisory ingest labels per-app rows (Compressor 4.11.1,
				// Keynote 15.1) with product=macOS while the release NAME carries
				// the real line. Those versions are not macOS releases and must
				// never be offered as a carrier.
				if !appleCVERowOnMacOSVersionLine(row) {
					continue
				}
				version := normalizeAppleCVEVariantVersion(row.Version)
				if version == "" {
					continue
				}
				order, orderable := appleCVEVariantVersionOrder(version)
				if !orderable {
					continue
				}
				cveID := strings.ToUpper(strings.TrimSpace(row.CVEID))
				if cveID == "" {
					continue
				}
				index[cveID] = append(index[cveID], appleCVEMacOSCarrierIndexEntry{version: version, major: order[0]})
			}
		}
	}
	appleCVEMacOSCarrierIndexCache[dbPath] = index
	return index
}

// appleCVECarrierMacOSVersion resolves the macOS version whose dyld cache pair
// actually CARRIES this row's fix.
//
// A macOS release-line row carries its own fix, so it keeps its own version. Any
// other row (Safari, Xcode) numbers its own product, and those numbers COLLIDE
// with macOS release numbers: Safari 26.6.1 and macOS 26.6.1 are unrelated
// releases. Feeding the Safari version into the macOS variant manifest therefore
// SILENTLY SUCCEEDED against the wrong release and emitted -old 26.6/25G72 -new
// 26.6.1/25G76 for CVE-2026-64715, whose real Tahoe carrier is 26.6.2/25G83. The
// two caches of that bogus pair are byte-identical over JavaScriptCore/WebKit/
// WebCore, so the diff wrote an EMPTY lead file that is indistinguishable from
// "no change found" -- a silent false negative, measured on 155 live rows.
//
// The carrier is derived from the matrix itself: the macOS sibling rows sharing
// this cve id. Among several (one CVE is often fixed on Tahoe, Sequoia and
// Sonoma at once) prefer a sibling on the row's OWN major line, then the newest,
// so a Safari 26.x row maps to the Tahoe carrier rather than to Sonoma.
//
// Fails CLOSED for non-macOS rows: with no derivable carrier this returns false
// and the row falls through to the typed missing-pair blocker path. Failing
// "open" here would mean emitting exactly the wrong-pair command this resolves.
func appleCVECarrierMacOSVersion(row intelligence.AppleCVEMatrixRow) (string, bool) {
	if appleCVERowOnMacOSVersionLine(row) {
		version := strings.TrimSpace(row.Version)
		return version, version != ""
	}
	cveID := strings.ToUpper(strings.TrimSpace(row.CVEID))
	if cveID == "" {
		return "", false
	}
	siblings := appleCVEMacOSCarrierIndex()[cveID]
	if len(siblings) == 0 {
		return "", false
	}
	rowMajor, hasMajor := 0, false
	if order, ok := appleCVEVariantVersionOrder(row.Version); ok && len(order) > 0 {
		rowMajor, hasMajor = order[0], true
	}
	best := ""
	bestSameMajor := false
	for _, sibling := range siblings {
		sameMajor := hasMajor && sibling.major == rowMajor
		switch {
		case best == "":
		case sameMajor && !bestSameMajor:
		case sameMajor == bestSameMajor && appleCVEVariantVersionOlder(best, sibling.version):
		default:
			continue
		}
		best, bestSameMajor = sibling.version, sameMajor
	}
	return best, best != ""
}

func appleCVEVariantDiffCommand(row intelligence.AppleCVEMatrixRow) (command, artifact string, ok bool) {
	intent, ok := appleCVEVariantDiffIntentForRow(row)
	if !ok {
		return "", "", false
	}
	return appleCVEVariantDiffExecuteCommand(intent), intent.Artifact, true
}

func appleCVEVariantDiffExecuteCommand(intent *appleCVEVariantDiffIntent) string {
	if intent == nil {
		return "./bin/appleworm-mem yield-plan execute -kind apple-cve-variant-diff -lead ''"
	}
	return fmt.Sprintf("./bin/appleworm-mem yield-plan execute -kind apple-cve-variant-diff -lead %s", shellQuote(intent.LeadKey))
}

func appleCVEVariantTriageExecuteCommand(intent *appleCVEVariantTriageIntent) string {
	if intent == nil {
		return "./bin/appleworm-mem yield-plan execute -kind apple-cve-variant-triage -lead ''"
	}
	return fmt.Sprintf("./bin/appleworm-mem yield-plan execute -kind apple-cve-variant-triage -lead %s", shellQuote(intent.LeadKey))
}

func appleCVEVariantReachInspectCommand(row intelligence.AppleCVEMatrixRow) string {
	return fmt.Sprintf("./bin/appleworm-mem apple-cves leads -lead %s -include-blocked", shellQuote(row.LeadKey))
}

func appleCVEVariantMutationExecuteCommand(intent *appleCVEVariantMutationIntent) string {
	if intent == nil {
		return "./bin/appleworm-mem yield-plan execute -kind apple-cve-variant-mutation -lead ''"
	}
	return fmt.Sprintf("./bin/appleworm-mem yield-plan execute -kind apple-cve-variant-mutation -lead %s", shellQuote(intent.LeadKey))
}

func appleCVEVariantTriageIntentForRow(row intelligence.AppleCVEMatrixRow) (*appleCVEVariantTriageIntent, bool) {
	if !strings.EqualFold(strings.TrimSpace(row.Status), "diffed") || !appleCVEVariantTriageReady(row) {
		return nil, false
	}
	evidence, source, ok := appleCVEVariantTriageEvidenceSource(row)
	if !ok {
		return nil, false
	}
	targets := preferredAppleCVEConcreteTargetsForComponent(row.TargetImages, row.Component)
	if len(targets) == 0 {
		targets = preferredAppleCVEConcreteTargetsForComponent(appleCVEEvidenceLocationTokens(row.DiffEvidence), row.Component)
	}
	analysis := analyzeAppleCVEVariantTriageEvidence(row, &appleCVEVariantTriageIntent{
		LeadKey:        strings.TrimSpace(row.LeadKey),
		SourceEvidence: evidence,
		TargetImages:   uniqueNonEmptyStrings(targets),
	}, source)
	if strings.EqualFold(strings.TrimSpace(row.StatusSubstatus), intelligence.AppleCVESubstatusNeedsReach) && !analysis.TargetTriggered {
		return nil, false
	}
	return &appleCVEVariantTriageIntent{
		LeadKey:          strings.TrimSpace(row.LeadKey),
		SourceEvidence:   evidence,
		TriageArtifact:   filepath.Join("work", "leads", compactLeadKey(row.LeadKey), "evidence", "APPLEWORM-VARIANT-TRIAGE-INDEX.md"),
		StatusSubstatus:  intelligence.AppleCVESubstatusNeedsReach,
		StatusReason:     "variant diff leaf attributed; runtime reachability unresolved",
		TargetImages:     uniqueNonEmptyStrings(targets),
		MaxEvidenceBytes: 1 << 20,
	}, true
}

func appleCVEVariantDiffIntentForRow(row intelligence.AppleCVEMatrixRow) (*appleCVEVariantDiffIntent, bool) {
	if !appleCVEHostActionableProduct(row) || appleCVERequiresKernelVariantInput(row) {
		return nil, false
	}
	carrierVersion, ok := appleCVECarrierMacOSVersion(row)
	if !ok {
		return nil, false
	}
	currentVersion, currentBuild, priorVersion, priorBuild := appleCVEMacOSVersionBuildPairForVersion(carrierVersion)
	if currentBuild == "" || priorBuild == "" {
		return nil, false
	}
	oldCache, ok := appleCVEMacOSDyldCachePathForBuild(priorBuild, "old")
	if !ok {
		return nil, false
	}
	newCache, ok := appleCVEMacOSDyldCachePathForBuild(currentBuild, "new")
	if !ok {
		return nil, false
	}
	images := preferredAppleCVEConcreteTargetsForComponent(row.TargetImages, row.Component)
	if len(images) == 0 {
		images = preferredAppleCVEConcreteTargetsForComponent(appleCVEEvidenceLocationTokens(row.DiffEvidence), row.Component)
	}
	if len(images) == 0 {
		images = preferredAppleCVEConcreteTargetsForComponent(appleCVEComponentImagesOnly(row), row.Component)
	}
	if len(images) == 0 {
		return nil, false
	}
	images = uniqueNonEmptyStrings(images)
	// Preserve the historical comma transport semantics for artifact identity so
	// existing cache keys and evidence paths remain stable while execution moves
	// from shell text to typed Go intent.
	images = parseDiffImagesFlag(strings.Join(images, ","))
	if len(images) == 0 {
		return nil, false
	}
	// An attributed leaf with an exact binary path can run as one bounded image.
	// Keep the full scope if provenance does not name an image in this target set.
	expectedLeaf, attributedBinary := appleCVEChangedLeafAttribution(row)
	var targetSymbols []string
	if owner := appleCVEChangedLeafImage(attributedBinary, images); owner != "" && expectedLeaf != "" {
		images = []string{owner}
		targetSymbols = []string{expectedLeaf}
	}
	if currentVersion == "" {
		currentVersion = strings.TrimSpace(row.Version)
	}
	workDir := defaultDiffWorkDir()
	deadline := variantDiffDeadlineForImageCount(len(images))
	in := variantdiff.Input{
		OldVersion:       priorVersion,
		NewVersion:       currentVersion,
		OldBuild:         priorBuild,
		NewBuild:         currentBuild,
		Platform:         "macos",
		OldDyldCachePath: oldCache,
		NewDyldCachePath: newCache,
		DyldArch:         "arm64e",
		TargetImages:     append([]string(nil), images...),
		TargetSymbols:    append([]string(nil), targetSymbols...),
		MaxLeads:         100,
		WorkDir:          workDir,
		CommandTimeout:   5 * time.Minute,
	}.WithDefaults()
	artifact := filepath.Join(workDir, "leads", diffCacheKey(in)+".json")
	return &appleCVEVariantDiffIntent{
		LeadKey:         strings.TrimSpace(row.LeadKey),
		Artifact:        artifact,
		ExpectedLeaf:    expectedLeaf,
		OldVersion:      priorVersion,
		NewVersion:      currentVersion,
		OldBuild:        priorBuild,
		NewBuild:        currentBuild,
		OldCache:        oldCache,
		NewCache:        newCache,
		Images:          append([]string(nil), images...),
		TargetSymbols:   append([]string(nil), targetSymbols...),
		WorkDir:         workDir,
		MaxLeads:        100,
		Top:             20,
		TimeoutSeconds:  int((5 * time.Minute).Seconds()),
		DeadlineSeconds: int(deadline.Seconds()),
	}, true
}

func appleCVEChangedLeafImage(binary string, images []string) string {
	binary = strings.TrimSpace(binary)
	if binary == "" {
		return ""
	}
	for _, image := range images {
		if image == binary {
			return image
		}
	}
	return ""
}

func appleCVEChangedLeafAttribution(row intelligence.AppleCVEMatrixRow) (string, string) {
	for _, path := range appleCVEEvidenceTokens(row.DiffEvidence) {
		data, err := os.ReadFile(path)
		if err != nil || strings.ToLower(filepath.Ext(path)) != ".json" {
			continue
		}
		var artifact struct {
			ChangedLeaf  string `json:"changed_leaf"`
			TargetBinary string `json:"target_binary"`
		}
		if json.Unmarshal(data, &artifact) == nil && strings.TrimSpace(artifact.ChangedLeaf) != "" {
			return strings.TrimSpace(artifact.ChangedLeaf), strings.TrimSpace(artifact.TargetBinary)
		}
	}
	return "", ""
}

// variantDiffTranche is the wall-clock budget granted per three resolved
// images. The prior 30m tranche had no margin: a measured WebKit-family run of
// three small images already consumed 1548s (25.8m), leaving ~13% slack. Worse,
// the attributed-leaf path (yield_next) deliberately scopes a CVE diff down to
// ONE image when a leaf is attributed to a specific binary, which under a
// count-based budget collapses the highest-value runs to the SMALLEST tranche.
// Large single frameworks (Foundation, Messages, CoreMedia) then expired at
// exactly 30m every cycle (budget=30m0s in feedback.jsonl), permanently wedging
// those $100K-ceiling rows as "transient-infra" retries that never progressed.
// 45m restores real margin over the measured near-miss for small scopes and
// gives a single large framework room to finish, while staying an objective cap.
const variantDiffTranche = 45 * time.Minute

// variantDiffDeadlineForImageCount bounds image-scoped diffs without making a
// widened scope structurally impossible: one tranche per three resolved images.
func variantDiffDeadlineForImageCount(imageCount int) time.Duration {
	if imageCount < 1 {
		imageCount = 1
	}
	tranches := (imageCount + 2) / 3
	return time.Duration(tranches) * variantDiffTranche
}

func appleCVERequiresKernelVariantInput(row intelligence.AppleCVEMatrixRow) bool {
	if appleCVETargetsRequireKernelcache(row.TargetImages) {
		return true
	}
	return appleCVETargetsRequireKernelcache(appleCVEEvidenceLocationTokens(row.DiffEvidence))
}

func appleCVEVariantDiffLeafCheckPython() string {
	return `
import json,subprocess,sys
PLACEHOLDER_FUNCTIONS={"standalone_binary_file_hash_diff","standalone_component_file_hash_diff","binary_file_hash_diff","file_hash_diff"}
def text(v):
    return "" if v is None else str(v).strip()
def metadata(row, key):
    meta=row.get("metadata")
    if isinstance(meta, dict):
        return text(meta.get(key))
    return ""
def trueish(v):
    return text(v).lower() in {"1","true","yes"}
def placeholder_function(v):
    lower=text(v).lower()
    return (not lower) or lower in PLACEHOLDER_FUNCTIONS or lower.endswith("_file_hash_diff")
def recompile_or_file_hash_marker(row):
    return (
        trueish(metadata(row, "recompile_dominated")) or
        metadata(row, "function_starts_status").lower()=="recompile-dominated" or
        metadata(row, "target_function_source").lower()=="file-hash-marker" or
        text(row.get("lead_type")).lower()=="modified_surface_binary"
    )
def semantic_evidence(row):
    lower=" ".join([
        text(row.get("lead_type")),
        text(row.get("hypothesis")),
        text(row.get("evidence")),
        metadata(row, "target_function_source"),
    ]).lower()
    if "standalone component file sha256 changed" in lower or "file-hash-marker" in lower:
        return False
    if text(row.get("lead_type")).lower() in {"patched_function","changed_function","sibling_function","patched_predicate","removed_function"}:
        return True
    return any(token in lower for token in ("semantic", "guard", "bounds", "overflow", "underflow", "use-after-free", "uaf", "oob", "function-starts-body-hash"))
def concrete_leaf(row):
    if not isinstance(row, dict) or not text(row.get("target_binary")):
        return False
    if recompile_or_file_hash_marker(row):
        return False
    funcs=[row.get("target_function"), row.get("changed_function"), row.get("sibling_function")]
    if not any(not placeholder_function(fn) for fn in funcs):
        return False
    return semantic_evidence(row)
rows=json.load(open(sys.argv[1]))
expected=text(sys.argv[2]) if len(sys.argv)>2 else ""
def leaf_identity(v):
    return "".join(text(v).lower().split())
def demangled_identity(v):
    value=text(v)
    if not value.startswith(("_Z", "__Z")):
        return leaf_identity(value)
    try:
        result=subprocess.run(["c++filt", value], capture_output=True, text=True, timeout=2, check=True)
    except (OSError, subprocess.SubprocessError):
        return leaf_identity(value)
    return leaf_identity(result.stdout)
def attributed_leaf(row):
    if not concrete_leaf(row):
        return False
    if not expected:
        return True
    funcs=[row.get("target_function"), row.get("changed_function"), row.get("sibling_function")]
    expected_id=leaf_identity(expected)
    if expected_id.endswith("(...)"):
        qualified_name=expected_id[:-5]
        return any(demangled_identity(fn).startswith(qualified_name+"(") for fn in funcs)
    return any(demangled_identity(fn)==expected_id for fn in funcs)
ok=isinstance(rows,list) and any(attributed_leaf(r) for r in rows)
raise SystemExit(0 if ok else 1)`
}

func appleCVEVariantTriageReady(row intelligence.AppleCVEMatrixRow) bool {
	evidence := strings.TrimSpace(row.DiffEvidence)
	if evidence == "" || appleCVERowBlocksDiff(row) {
		return false
	}
	ref, source, ok := appleCVEVariantTriageEvidenceSource(row)
	if !ok {
		return false
	}
	targets := preferredAppleCVEConcreteTargetsForComponent(row.TargetImages, row.Component)
	if len(targets) == 0 {
		targets = preferredAppleCVEConcreteTargetsForComponent(appleCVEEvidenceLocationTokens(row.DiffEvidence), row.Component)
	}
	analysis := analyzeAppleCVEVariantTriageEvidence(row, &appleCVEVariantTriageIntent{
		LeadKey:        strings.TrimSpace(row.LeadKey),
		SourceEvidence: ref,
		TargetImages:   uniqueNonEmptyStrings(targets),
	}, source)
	return analysis.ReadyForReach
}

func appleCVEVariantTriageEvidenceSource(row intelligence.AppleCVEMatrixRow) (string, []byte, bool) {
	if path, ok := appleCVEVariantTriageEvidenceFile(row); ok {
		source, err := os.ReadFile(path)
		if err != nil || len(source) == 0 || len(source) > 1<<20 {
			return "", nil, false
		}
		return path, source, true
	}
	ref := appleCVEVariantTriageEvidenceRef(row)
	if appleCVELocalEvidenceRefToken(ref) {
		return "", nil, false
	}
	evidence := strings.TrimSpace(row.DiffEvidence)
	if evidence == "" {
		return "", nil, false
	}
	if len(evidence) > 1<<20 {
		return "", nil, false
	}
	return appleCVEVariantTriageInlineEvidenceRef, []byte(evidence), true
}

func appleCVEVariantTriageEvidenceRef(row intelligence.AppleCVEMatrixRow) string {
	var local []string
	for _, token := range appleCVEEvidenceTokens(row.DiffEvidence) {
		if appleCVELocalEvidenceRefToken(token) {
			local = append(local, token)
		}
	}
	if len(local) > 0 {
		for _, suffix := range []string{".json", ".md"} {
			for _, token := range local {
				if strings.HasSuffix(strings.ToLower(strings.TrimSpace(token)), suffix) {
					return token
				}
			}
		}
		return local[0]
	}
	return strings.TrimSpace(row.DiffEvidence)
}

func appleCVEVariantTriageEvidenceCommand(row intelligence.AppleCVEMatrixRow) string {
	if path, ok := appleCVEVariantTriageEvidenceFile(row); ok {
		return fmt.Sprintf("sed -n '1,220p' %s", shellQuote(path))
	}
	evidence := strings.TrimSpace(row.DiffEvidence)
	if evidence == "" {
		evidence = "NONE"
	}
	return fmt.Sprintf("printf 'diff_evidence=%%s\\n' %s", shellQuote(evidence))
}

func appleCVEVariantTriageEvidenceFile(row intelligence.AppleCVEMatrixRow) (string, bool) {
	ref := appleCVEVariantTriageEvidenceRef(row)
	if ref == "" || !appleCVELocalEvidenceRefToken(ref) {
		return "", false
	}
	low := strings.ToLower(ref)
	textSuffixes := []string{".json", ".log", ".txt", ".trace", ".plist", ".md"}
	hasTextSuffix := false
	for _, suffix := range textSuffixes {
		if strings.HasSuffix(low, suffix) {
			hasTextSuffix = true
			break
		}
	}
	if !hasTextSuffix {
		return "", false
	}
	path := appleCVEResolveEvidenceRef(ref, row.LeadKey)
	info, err := os.Stat(path)
	if err != nil || info.IsDir() || info.Size() > 1<<20 {
		return "", false
	}
	return path, true
}

func appleCVEVariantNeedsDiffRepairReady(row intelligence.AppleCVEMatrixRow) bool {
	if !strings.EqualFold(strings.TrimSpace(row.Status), "needs-diff") {
		return false
	}
	if !appleCVEVariantHighValue(row) || !appleCVEVariantHasMappedTarget(row) {
		return false
	}
	if appleCVERowBlocksDiff(row) {
		return false
	}
	if appleCVEHostActionableProduct(row) && !appleCVEMacOSVariantManifestHasVersion(row.Version) {
		return false
	}
	if !appleCVEHostActionableForStage(row, yieldQueueKindVariantNeedsDiff) {
		return false
	}
	return !appleCVEVariantDiffCacheReady(row)
}

func appleCVEVariantNeedsDiffRepairNote(row intelligence.AppleCVEMatrixRow) string {
	version := strings.TrimSpace(row.Version)
	if version == "" {
		version = "unknown-version"
	}
	return fmt.Sprintf("high-value mapped needs-diff row lacks staged old/new version cache for %s", version)
}

func appleCVEVariantDiffCacheReady(row intelligence.AppleCVEMatrixRow) bool {
	isMacOS := appleCVEHostActionableProduct(row)
	product := strings.ToLower(strings.Join([]string{row.Product, row.ReleaseName}, " "))
	isIOS := strings.Contains(product, "ios") || strings.Contains(product, "ipados")
	if !isMacOS && !isIOS {
		return false
	}
	if isIOS && !appleCVEVariantHasIOSStagedInputs(row) && !appleCVEComponentLikelyCrossPlatform(row.Component) {
		return false
	}
	if appleCVERowBlocksDiff(row) {
		return false
	}
	if appleCVERequiresKernelVariantInput(row) {
		return appleCVEVariantKernelInputsReady(row)
	}
	if appleCVEVariantKernelInputsReady(row) {
		return true
	}
	if isMacOS && appleCVEMacOSAdjacentDyldPairReady(row.Version) && appleCVEMacOSStandaloneTargetsReady(row) {
		return true
	}
	version := strings.ToLower(strings.TrimSpace(row.Version))
	needles := appleCVEVariantDiffNeedles(row)
	if len(needles) == 0 {
		return false
	}
	entries := appleCVEVariantDiffCacheEntries()
	if len(entries) == 0 {
		return false
	}
	wantVersion := normalizeAppleCVEVariantVersion(version)
	for _, entry := range entries {
		if version != "" && (wantVersion == "" || !entry.versions[wantVersion]) {
			continue
		}
		for _, needle := range needles {
			if strings.Contains(entry.lower, needle) {
				return true
			}
		}
	}
	return false
}

// appleCVEMacOSAdjacentDyldPairReady answers the input-readiness question
// independently of component-specific diff output. Requiring an existing lead
// for the same component is circular: the staged pair is what lets the diff
// producer create that component's first lead.
func appleCVEMacOSAdjacentDyldPairReady(version string) bool {
	oldBuild, newBuild, ok := appleCVEMacOSAdjacentVariantBuildPair(version)
	return ok && appleCVEMacOSDyldInputReady(oldBuild) && appleCVEMacOSDyldInputReady(newBuild)
}

type appleCVEMacOSVariantChainEntry struct {
	Version    string `json:"version"`
	Build      string `json:"build"`
	SourceKind string `json:"source_type,omitempty"`
}

type appleCVEMacOSVariantChainMemoEntry struct {
	size    int64
	mtime   time.Time
	targets []appleCVEMacOSVariantChainEntry
	ok      bool
}

var (
	appleCVEMacOSVariantChainMemoMu sync.Mutex
	appleCVEMacOSVariantChainMemo   = map[string]appleCVEMacOSVariantChainMemoEntry{}
)

// appleCVEMacOSVariantChain returns the typed macOS variant-target chain and
// whether the manifest was actually READABLE. The second return exists so
// callers can tell "this version is not in the chain" (a real, derivable
// verdict) apart from "the chain could not be read at all" (unobservable).
// Deferring rows on an unreadable manifest would mass-park the whole matrix on
// any host missing the file, so every gate built on this must fail OPEN.
func appleCVEMacOSVariantChain() ([]appleCVEMacOSVariantChainEntry, bool) {
	manifest := strings.TrimSpace(os.Getenv("APPLEWORM_MACOS_VARIANT_TARGETS"))
	if manifest == "" {
		manifest = filepath.Join("data", "intel", "macos_variant_targets.json")
	}
	key, err := filepath.Abs(manifest)
	if err != nil {
		key = manifest
	}
	if info, err := os.Stat(manifest); err == nil {
		appleCVEMacOSVariantChainMemoMu.Lock()
		if memo, ok := appleCVEMacOSVariantChainMemo[key]; ok && memo.size == info.Size() && memo.mtime.Equal(info.ModTime()) {
			out := append([]appleCVEMacOSVariantChainEntry(nil), memo.targets...)
			appleCVEMacOSVariantChainMemoMu.Unlock()
			return out, memo.ok
		}
		appleCVEMacOSVariantChainMemoMu.Unlock()
	}
	var targets []appleCVEMacOSVariantChainEntry
	b, err := os.ReadFile(manifest)
	if err != nil || json.Unmarshal(b, &targets) != nil {
		return nil, false
	}
	if info, err := os.Stat(manifest); err == nil {
		appleCVEMacOSVariantChainMemoMu.Lock()
		appleCVEMacOSVariantChainMemo[key] = appleCVEMacOSVariantChainMemoEntry{
			size:    info.Size(),
			mtime:   info.ModTime(),
			targets: append([]appleCVEMacOSVariantChainEntry(nil), targets...),
			ok:      true,
		}
		appleCVEMacOSVariantChainMemoMu.Unlock()
	}
	return append([]appleCVEMacOSVariantChainEntry(nil), targets...), true
}

// appleCVEMacOSVariantPredecessorIndex returns the index of the entry that is the
// true N-1 side for the chain entry at index i, or -1 when the chain has none.
//
// Manifest POSITION is not release order. data/intel/macos_variant_targets.json is
// APPENDED to as builds ship, so newer entries routinely sit above older ones and
// older entries get appended at the bottom (measured 2026-09-05: 26.6.2/25G83 sat
// above the 27.0 betas, and 26.1/26.2/26.3 were appended below 26.3.2). Taking
// targets[i+1] therefore returned a predecessor NEWER than the current build for
// 5 of 16 live entries, which diffs newer->older and inverts every ADDED guard
// into a removed one, and returned no predecessor at all for the entry appended
// last. Derive the predecessor by version COMPARISON instead -- the same
// principle appleCVEMacOSVariantChainFloor already applies to the floor.
//
// A same-version run is a BETA TRAIN and keeps manifest adjacency: the N-1 of
// 27.0/26A5425a is the next 27.0 build, not the previous release line. Widening
// that to "newest strictly older version" would turn every beta diff into a
// whole-release diff.
//
// Fails OPEN: a version this loop cannot ORDER falls back to manifest adjacency
// rather than losing its predecessor, so an unorderable chain is never evidence
// that a row is undiffable.
func appleCVEMacOSVariantPredecessorIndex(targets []appleCVEMacOSVariantChainEntry, i int) int {
	if i < 0 || i >= len(targets) {
		return -1
	}
	current := normalizeAppleCVEVariantVersion(targets[i].Version)
	// Beta train: the next entry sharing this exact version is the N-1 build.
	// A release build paired with a same-version SEED keeps that pre-release as
	// N-1, but a release paired with another same-version release (27.2/26B123
	// beside 27.2/26B118) already carries
	// every fix of that version, so pairing them diffs fixed against fixed and
	// returns no-qualified-leads for every CVE of the version; fall through to
	// the strictly-older version instead.
	currentSeed := appleCVEVariantBuildIsSeed(targets[i].Build)
	for j := i + 1; j < len(targets); j++ {
		if normalizeAppleCVEVariantVersion(targets[j].Version) != current {
			continue
		}
		if !currentSeed && !appleCVEVariantBuildIsSeed(targets[j].Build) {
			continue
		}
		return j
	}
	if _, orderable := appleCVEVariantVersionOrder(current); !orderable {
		if i+1 < len(targets) {
			return i + 1
		}
		return -1
	}
	// Otherwise the predecessor is the NEWEST entry strictly older than this one,
	// wherever it sits in the file. Ties keep manifest order, which lists the
	// newest build of a version first.
	best := -1
	for j := range targets {
		if j == i {
			continue
		}
		candidate := normalizeAppleCVEVariantVersion(targets[j].Version)
		if !appleCVEVariantVersionOlder(candidate, current) {
			continue
		}
		if best == -1 || appleCVEVariantVersionOlder(normalizeAppleCVEVariantVersion(targets[best].Version), candidate) {
			best = j
		}
	}
	return best
}

// appleCVEVariantBuildIsSeed reports whether an Apple build string names a seed
// (beta) build. Apple suffixes seed builds with a lowercase letter after the
// build counter (26B5112a, 26C5047e); release builds (26B118, 25G342) never
// carry one. Derived from the structured build field, not the title.
func appleCVEVariantBuildIsSeed(build string) bool {
	build = strings.TrimSpace(build)
	if build == "" {
		return false
	}
	last := build[len(build)-1]
	return last >= 'a' && last <= 'z'
}

func appleCVEMacOSAdjacentVariantBuildPair(version string) (string, string, bool) {
	targets, ok := appleCVEMacOSVariantChain()
	if !ok {
		return "", "", false
	}
	want := normalizeAppleCVEVariantVersion(version)
	for i, current := range targets {
		if !appleCVEVersionSameLine(current.Version, want) {
			continue
		}
		prior := appleCVEMacOSVariantPredecessorIndex(targets, i)
		if prior < 0 {
			continue
		}
		return strings.TrimSpace(targets[prior].Build), strings.TrimSpace(current.Build), true
	}
	// Loose-version fallback, exact-match first. Apple publishes advisories under
	// loose version strings that are not chain entries themselves ("macOS Golden
	// Gate 27", "macOS Tahoe 26.7") while the manifest carries only fully dotted
	// builds; appleCVEVersionSameLine("27.2","27") is false, so the loop above
	// returned false for every such row. appleCVEVariantReleaseLineIndexes now
	// resolves those lines for the pairs producer, but the readiness gate calls
	// THIS function, so without the same fallback here a row can still never be
	// ready. Mirrors that helper: deeper dotted line first, then whole train.
	if idx := appleCVEVariantReleaseLineIndexes(targets, want); len(idx) > 0 {
		newest := idx[len(idx)-1]
		if prior := appleCVEMacOSVariantPredecessorIndex(targets, newest); prior >= 0 {
			return strings.TrimSpace(targets[prior].Build), strings.TrimSpace(targets[newest].Build), true
		}
	}
	return "", "", false
}

// appleCVEVariantFirstOfTrainVersion reports that a version string names the
// FIRST release of its train, i.e. it carries no minor component ("26", "15").
// The fix for such a row landed in the train's initial GA build, whose same-line
// N-1 is a pre-release seed Apple never publishes, so no same-line old/new pair
// can exist. Derived purely from the version's shape; no version is hardcoded.
func appleCVEVariantFirstOfTrainVersion(version string) bool {
	v := normalizeAppleCVEVariantVersion(version)
	if v == "" || strings.Contains(v, ".") {
		return false
	}
	for _, r := range v {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// appleCVEVariantNoSameLinePredecessor reports that NO staging action available
// to the loop can ever produce a same-line old/new pair for this row: its fix
// version is the first release of its train, so the N-1 side would have to be a
// pre-release seed that Apple does not publish. This is the typed form of a
// verdict prior cycles already reached by hand, one row at a time, in prose
// ("deferred=no-same-line-predecessor: macOS Tahoe 26 (26.0) is the FIRST Tahoe
// build so no same-line N-1 dyld cache can exist").
//
// Deliberately narrow. A dotted version ("14.8.8", "26.4") always HAS a same-line
// predecessor even when that predecessor is merely unstaged, and those rows stay
// in the ordinary stageable needs-diff lane so the producer still services them.
//
// Fails OPEN twice over: an unreadable chain manifest and a version the chain
// already resolves both return false. An unobservable chain is never evidence
// that a row is undiffable.
func appleCVEVariantNoSameLinePredecessor(row intelligence.AppleCVEMatrixRow) bool {
	if !appleCVEHostActionableProduct(row) {
		return false
	}
	if !appleCVEVariantFirstOfTrainVersion(row.Version) {
		return false
	}
	if _, ok := appleCVEMacOSVariantChain(); !ok {
		return false
	}
	// First-of-train advisory rows commonly carry a train-only version such as
	// "27", while the manifest correctly names the public beta/GM line as
	// "27.0".  The typed pair producer already reconciles those shapes and is
	// authoritative for every usable pair kind.  Parking is valid only when that
	// derivation also has no pair; consulting the same-line helper alone creates
	// a closed loop that hides the row from variant-demand.
	if len(appleCVEMacOSVariantPairsForVersion(row.Version)) > 0 {
		return false
	}
	// If the producer ever does stage this version with a predecessor, the chain
	// resolves and the row is diffable after all: never park it.
	_, _, resolved := appleCVEMacOSAdjacentVariantBuildPair(row.Version)
	return !resolved
}

// appleCVEVariantVersionOrder parses a dotted numeric release version into a
// comparable component list. Returns ok=false for anything non-numeric so every
// caller can fail OPEN rather than guess an ordering it cannot derive.
func appleCVEVariantVersionOrder(version string) ([]int, bool) {
	return intelligence.AppleOSVersionOrder(version)
}

// appleCVEVariantVersionOlder reports a < b for two dotted numeric versions.
// Unparseable input on either side returns false: an unorderable version is
// never evidence that a row is below the chain floor.
func appleCVEVariantVersionOlder(a, b string) bool {
	return intelligence.AppleOSVersionOlder(a, b)
}

// appleCVEMacOSVariantChainFloor returns the OLDEST version the variant-target
// chain covers. Derived by comparison rather than by trusting manifest order, so
// a re-sorted manifest cannot silently raise the floor and mass-park rows: the
// comparison can only ever resolve a lower (safer) floor than a bad assumption.
func appleCVEMacOSVariantChainFloor() (string, bool) {
	targets, ok := appleCVEMacOSVariantChain()
	if !ok || len(targets) == 0 {
		return "", false
	}
	floor := ""
	for _, entry := range targets {
		version := normalizeAppleCVEVariantVersion(entry.Version)
		if version == "" {
			continue
		}
		if _, parsed := appleCVEVariantVersionOrder(version); !parsed {
			continue
		}
		if floor == "" || appleCVEVariantVersionOlder(version, floor) {
			floor = version
		}
	}
	if floor == "" {
		return "", false
	}
	return floor, true
}

// appleCVERowOnMacOSVersionLine reports that the row's VERSION belongs to the
// macOS release line, i.e. that comparing it against the macOS variant-target
// chain is meaningful at all.
//
// Keyed on the release NAME, never the product field alone. The advisory ingest
// labels per-app rows with product=macOS while the release name carries the real
// line -- measured on the live matrix 2026-09-01 that is "Compressor 4.11.1",
// "GarageBand 10.4.11/10.4.12", "Keynote 15.1" and "Pages 15.1". Those apps
// carry their own numbering, so measuring Compressor 4.11.1 against a macOS
// 26.3.2 floor would attach a FALSE unlock ("add 4.11.1 to
// macos_variant_targets.json") to a row no macOS installer can ever cover.
//
// Fails open when there is no release name to contradict the product field.
func appleCVERowOnMacOSVersionLine(row intelligence.AppleCVEMatrixRow) bool {
	release := strings.ToLower(strings.TrimSpace(row.ReleaseName))
	if release == "" {
		return strings.Contains(strings.ToLower(row.Product), "macos")
	}
	return strings.Contains(release, "macos")
}

// appleCVEVariantBelowChainFloor reports that NO producer run can ever stage an
// old/new pair for this row because its version is OLDER than the oldest release
// the variant-target chain covers. The chain is sourced from the installers
// Apple currently advertises, so a below-floor version has no resolvable URL and
// re-serving the row costs one lease per pass forever.
//
// Deliberately narrow, and it fails OPEN at every step:
//   - macOS VERSION-LINE rows only (release name, not the product field). The
//     chain is a macOS release chain, so a Safari/Xcode row and a per-app row the
//     ingest mislabels product=macOS ("Compressor 4.11.1") are never measured
//     against it.
//   - an unreadable/empty chain, an unparseable row version, and an unparseable
//     floor all return false; an unobservable chain is not evidence.
//   - a version the chain already resolves to an adjacent build pair returns
//     false, so ordinary unstaged producer lag stays in the needs-diff lane.
//   - a version NEWER than the chain (a release that just shipped) is producer
//     lag, not a floor problem, and is never parked.
func appleCVEVariantBelowChainFloor(row intelligence.AppleCVEMatrixRow) bool {
	if !appleCVERowOnMacOSVersionLine(row) {
		return false
	}
	version := normalizeAppleCVEVariantVersion(row.Version)
	if _, ok := appleCVEVariantVersionOrder(version); !ok {
		return false
	}
	floor, ok := appleCVEMacOSVariantChainFloor()
	if !ok {
		return false
	}
	if _, _, resolved := appleCVEMacOSAdjacentVariantBuildPair(row.Version); resolved {
		return false
	}
	return appleCVEVariantVersionOlder(version, floor)
}

// appleCVEVariantChainCoverage renders the chain span so the parked row's
// status_reason names the exact obtainable window instead of a bare "blocked".
// Derived from the manifest every call; nothing about the span is hardcoded.
func appleCVEVariantChainCoverage() string {
	targets, ok := appleCVEMacOSVariantChain()
	if !ok || len(targets) == 0 {
		return "unavailable"
	}
	newest := targets[0]
	oldest := targets[len(targets)-1]
	return fmt.Sprintf("%s/%s..%s/%s (%d entries)",
		strings.TrimSpace(oldest.Version), strings.TrimSpace(oldest.Build),
		strings.TrimSpace(newest.Version), strings.TrimSpace(newest.Build), len(targets))
}

func appleCVEMacOSStandaloneTargetsReady(row intelligence.AppleCVEMatrixRow) bool {
	targets := appleCVEVariantStandaloneComponentTargets(row.TargetImages)
	if len(targets) == 0 {
		return true
	}
	oldBuild, newBuild, ok := appleCVEMacOSAdjacentVariantBuildPair(row.Version)
	if !ok {
		return false
	}
	for _, target := range targets {
		if !appleCVEMacOSStandaloneInputReady(oldBuild, target) || !appleCVEMacOSStandaloneInputReady(newBuild, target) {
			return false
		}
	}
	return true
}

func appleCVEVariantStandaloneComponentTargets(images []string) []string {
	var out []string
	for _, image := range images {
		clean := filepath.Clean("/" + strings.TrimSpace(image))
		if clean == "/" || !appleCVEVariantTargetNeedsComponentTree(clean) {
			continue
		}
		out = append(out, clean)
	}
	return out
}

// appleCVEVariantFrameworkMainBinary reports whether cleanLowerImage is a
// framework's own main binary (X.framework/X or X.framework/Versions/<v>/X).
// Those are dyld_shared_cache dylibs on every staged macOS build, never
// standalone on-disk executables, so they can only be satisfied by the dyld
// lane. Classifying DiskImages.framework/DiskImages and
// DiskImages2.framework/DiskImages2 as component-tree targets (via the broad
// privateframeworks/diskimages prefix) left 17 demanded builds permanently
// "missing components" even with a provenance-valid cache staged.
func appleCVEVariantFrameworkMainBinary(cleanLowerImage string) bool {
	parts := strings.Split(strings.TrimPrefix(cleanLowerImage, "/"), "/")
	for i, part := range parts {
		if !strings.HasSuffix(part, ".framework") {
			continue
		}
		name := strings.TrimSuffix(part, ".framework")
		rest := parts[i+1:]
		if len(rest) == 1 && rest[0] == name {
			return true
		}
		if len(rest) == 3 && rest[0] == "versions" && rest[2] == name {
			return true
		}
		return false
	}
	return false
}

func appleCVEVariantTargetNeedsComponentTree(image string) bool {
	low := strings.ToLower(filepath.Clean("/" + strings.TrimSpace(image)))
	if appleCVEVariantFrameworkMainBinary(low) {
		return false
	}
	switch {
	case strings.HasPrefix(low, "/system/library/components/"):
		return true
	case strings.HasPrefix(low, "/system/library/printers/"):
		return true
	case strings.HasPrefix(low, "/system/library/filesystems/"):
		return true
	case strings.HasPrefix(low, "/system/library/privateframeworks/gamecenter"):
		return true
	case strings.HasPrefix(low, "/system/library/privateframeworks/printingprivate"):
		return true
	case strings.HasPrefix(low, "/system/library/privateframeworks/printkit"):
		return true
	case strings.HasPrefix(low, "/system/library/privateframeworks/diskimages"):
		return true
	case appleCVEVariantPrivateFrameworkStandaloneExecutableTarget(low):
		return true
	case low == "/usr/libexec/gamed" || low == "/usr/sbin/cupsd":
		return true
	default:
		return false
	}
}

func appleCVEVariantPrivateFrameworkStandaloneExecutableTarget(cleanLowerImage string) bool {
	parts := strings.Split(strings.TrimPrefix(filepath.Clean(cleanLowerImage), string(filepath.Separator)), string(filepath.Separator))
	if len(parts) < 6 || parts[0] != "system" || parts[1] != "library" || parts[2] != "privateframeworks" {
		return false
	}
	frameworkIdx := -1
	for i := 3; i < len(parts); i++ {
		if strings.HasSuffix(parts[i], ".framework") {
			frameworkIdx = i
			break
		}
	}
	if frameworkIdx < 0 {
		return false
	}
	for i := frameworkIdx + 1; i < len(parts); i++ {
		switch parts[i] {
		case "support":
			return i+1 < len(parts)
		case "xpcservices":
			return appleCVEVariantPrivateFrameworkXPCExecutable(parts[i+1:])
		}
	}
	return false
}

func appleCVEVariantPrivateFrameworkXPCExecutable(parts []string) bool {
	for i := 0; i+3 < len(parts); i++ {
		if strings.HasSuffix(parts[i], ".xpc") && parts[i+1] == "contents" && parts[i+2] == "macos" {
			return parts[i+3] != ""
		}
	}
	return false
}

// appleCVEMacOSStagedBuildRoots returns every build-scoped staging root for
// build under work/variant-diff/<side>/. The stager (variant-refresh.sh)
// writes device-labelled roots such as <build>__Mac14,5 whenever ipsw labels
// the device, and the legacy <build>__MacOS root otherwise. Readiness
// predicates that only probed <build>__MacOS reported every device-labelled
// build as missing forever, so variant demand could never drain (48 builds /
// 2147 rows stuck while 25G83, 26A428, 26A5388g caches sat staged).
// Quarantine/reason artifacts (suffix with '-' or '.') are excluded; dyld
// provenance validation remains the real gate on the bytes.
func appleCVEMacOSStagedBuildRoots(side, build string) []string {
	build = strings.TrimSpace(build)
	if build == "" || strings.ContainsAny(build, "*?[/") {
		return nil
	}
	base := filepath.Join(defaultDiffWorkDir(), side)
	roots := []string{filepath.Join(base, build+"__MacOS")}
	matches, _ := filepath.Glob(filepath.Join(base, build+"__*"))
	sort.Strings(matches)
	for _, m := range matches {
		suffix := strings.TrimPrefix(filepath.Base(m), build+"__")
		if suffix == "" || suffix == "MacOS" || strings.ContainsAny(suffix, "-.") {
			continue
		}
		if info, err := os.Stat(m); err != nil || !info.IsDir() {
			continue
		}
		roots = append(roots, m)
	}
	return roots
}

func appleCVEMacOSStandaloneInputReady(build, image string) bool {
	build = strings.TrimSpace(build)
	image = filepath.Clean("/" + strings.TrimSpace(image))
	if build == "" || image == "/" {
		return false
	}
	rel := strings.TrimPrefix(image, string(filepath.Separator))
	for _, side := range []string{"old", "new"} {
		for _, root := range appleCVEMacOSStagedBuildRoots(side, build) {
			p := filepath.Join(root, "components", rel)
			if info, err := os.Stat(p); err == nil && info.Mode().IsRegular() && info.Size() >= 0 {
				return true
			}
		}
	}
	if appleCVEHostBuildVersion() == build {
		if info, err := os.Stat(image); err == nil && info.Mode().IsRegular() && info.Size() >= 0 {
			return true
		}
	}
	return false
}

type appleCVEKernelBuildReadyMemoEntry struct {
	path string
	ok   bool
}

var (
	appleCVEReadinessMemoMu             sync.Mutex
	appleCVEHostBuildMemo               = map[string]string{}
	appleCVEMacOSDyldInputReadyMemo     = map[string]bool{}
	appleCVEVariantKernelBuildReadyMemo = map[string]appleCVEKernelBuildReadyMemoEntry{}
)

func appleCVEReadinessCacheKey(parts ...string) string {
	wd, _ := os.Getwd()
	all := append([]string{wd}, parts...)
	return strings.Join(all, "\x00")
}

func appleCVEPathStatCacheToken(path string) string {
	path = filepath.Clean(path)
	info, err := os.Stat(path)
	if err != nil {
		return path + ":missing"
	}
	return fmt.Sprintf("%s:%d:%d:%d", path, info.Size(), info.ModTime().UnixNano(), info.Mode())
}

func appleCVEMacOSDyldInputReadyCacheKey(build string) string {
	parts := []string{"dyld-input", defaultDiffWorkDir(), appleCVEHostBuildVersion(), build}
	for _, side := range []string{"old", "new"} {
		for _, root := range appleCVEMacOSStagedBuildRoots(side, build) {
			cache := filepath.Join(root, "dyld_shared_cache_arm64e")
			parts = append(parts,
				appleCVEPathStatCacheToken(filepath.Dir(cache)),
				appleCVEPathStatCacheToken(cache),
				appleCVEPathStatCacheToken(cache+".appleworm-provenance.json"),
			)
		}
	}
	const live = "/System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld/dyld_shared_cache_arm64e"
	parts = append(parts, appleCVEPathStatCacheToken(live))
	return appleCVEReadinessCacheKey(parts...)
}

func appleCVEVariantKernelBuildReadyCacheKey(build string) string {
	parts := []string{"kernel-build", build}
	for _, root := range appleCVEVariantKernelRoots() {
		base := filepath.Join(root, build)
		parts = append(parts, root, appleCVEPathStatCacheToken(base))
	}
	return appleCVEReadinessCacheKey(parts...)
}

func appleCVEHostBuildVersion() string {
	key := os.Getenv("PATH")
	appleCVEReadinessMemoMu.Lock()
	if build, ok := appleCVEHostBuildMemo[key]; ok {
		appleCVEReadinessMemoMu.Unlock()
		return build
	}
	appleCVEReadinessMemoMu.Unlock()

	build := ""
	if out, err := exec.Command("sw_vers", "-buildVersion").Output(); err == nil {
		build = strings.TrimSpace(string(out))
	}

	appleCVEReadinessMemoMu.Lock()
	appleCVEHostBuildMemo[key] = build
	appleCVEReadinessMemoMu.Unlock()
	return build
}

func appleCVEMacOSDyldInputReady(build string) bool {
	build = strings.TrimSpace(build)
	if build == "" {
		return false
	}
	key := appleCVEMacOSDyldInputReadyCacheKey(build)
	appleCVEReadinessMemoMu.Lock()
	if ready, ok := appleCVEMacOSDyldInputReadyMemo[key]; ok {
		appleCVEReadinessMemoMu.Unlock()
		return ready
	}
	appleCVEReadinessMemoMu.Unlock()

	ready := appleCVEMacOSDyldInputReadyUncached(build)
	appleCVEReadinessMemoMu.Lock()
	appleCVEMacOSDyldInputReadyMemo[key] = ready
	appleCVEReadinessMemoMu.Unlock()
	return ready
}

func appleCVEMacOSDyldInputReadyUncached(build string) bool {
	for _, side := range []string{"old", "new"} {
		for _, root := range appleCVEMacOSStagedBuildRoots(side, build) {
			p := filepath.Join(root, "dyld_shared_cache_arm64e")
			if appleCVEMacOSDyldCacheComplete(p) && variantdiff.ValidateStagedDyldCacheProvenance(p, build) == nil {
				return true
			}
		}
	}
	if appleCVEHostBuildVersion() == build {
		const live = "/System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld/dyld_shared_cache_arm64e"
		if appleCVEMacOSDyldCacheComplete(live) {
			return true
		}
	}
	return false
}

func appleCVEMacOSDyldCacheComplete(cache string) bool {
	info, err := os.Stat(cache)
	if err != nil || !info.Mode().IsRegular() || info.Size() == 0 {
		return false
	}
	entries, err := os.ReadDir(filepath.Dir(cache))
	if err != nil {
		return false
	}
	base := filepath.Base(cache)
	hasSubcache := false
	for _, entry := range entries {
		if entry.IsDir() || entry.Name() == base || !strings.HasPrefix(entry.Name(), base+".") {
			continue
		}
		if entry.Name() == base+".appleworm-provenance.json" || entry.Name() == base+".a2s" {
			continue
		}
		hasSubcache = true
		if strings.HasPrefix(entry.Name(), base+".01") {
			return true
		}
	}
	return !hasSubcache
}

// appleCVEVariantDiffCacheEntry is one staged variant-diff lead cache file, decoded
// once into the two shapes the readiness predicate actually needs: the lowercased
// text for needle matching, and the set of normalized version strings the cache
// declares.
type appleCVEVariantDiffCacheEntry struct {
	path     string
	lower    string
	versions map[string]bool
}

type appleCVEVariantDiffCacheMemoEntry struct {
	size  int64
	mtime time.Time
	entry appleCVEVariantDiffCacheEntry
}

type appleCVEVariantDiffCachePathRevision struct {
	path  string
	size  int64
	mtime time.Time
}

type appleCVEVariantDiffCacheSnapshot struct {
	revision string
	entries  []appleCVEVariantDiffCacheEntry
}

var (
	appleCVEVariantDiffCacheMemoMu    sync.Mutex
	appleCVEVariantDiffCacheMemo      = map[string]appleCVEVariantDiffCacheMemoEntry{}
	appleCVEVariantDiffCacheSnapshots = map[string]appleCVEVariantDiffCacheSnapshot{}
)

// appleCVEVariantDiffCacheEntries decodes every staged variant-diff lead cache at
// most once per (path,size,mtime) for the life of the process.
//
// The readiness predicate runs per CVE row, and the Apple CVE matrix is thousands
// of rows, so re-reading, re-lowercasing and re-JSON-parsing the whole staged lead
// corpus inside the row loop made the work O(rows x corpus_bytes). That is what
// pushed `appleworm-mem doctor` past the self-audit probe budget (the Apple CVE
// lifecycle check alone cost ~108s of a ~134s run, dominated by strings.ToLower
// and encoding/json.Unmarshal under appleCVEVariantDiffCacheReady) and produced a
// CRIT "doctor FAIL: doctor exit 124" that is a timeout, not a health failure.
//
// The memo is revalidated by a cheap glob/stat revision rather than load-once
// so producer writes, rewrites, and removals are observed immediately while
// JSON decode/lowercasing still happens once per unchanged file revision.
func appleCVEVariantDiffCacheEntries() []appleCVEVariantDiffCacheEntry {
	key := strings.Join(appleCVEVariantDiffWorkDirs(), "\x00")
	appleCVEVariantDiffCacheMemoMu.Lock()
	defer appleCVEVariantDiffCacheMemoMu.Unlock()
	paths := appleCVEVariantDiffCachePaths()
	pathRevisions, revision := appleCVEVariantDiffCachePathRevisions(paths)
	if snapshot, ok := appleCVEVariantDiffCacheSnapshots[key]; ok && snapshot.revision == revision {
		return snapshot.entries
	}
	out := make([]appleCVEVariantDiffCacheEntry, 0, len(pathRevisions))
	live := make(map[string]bool, len(pathRevisions))
	for _, pathRevision := range pathRevisions {
		p := pathRevision.path
		live[p] = true
		if memo, ok := appleCVEVariantDiffCacheMemo[p]; ok && memo.size == pathRevision.size && memo.mtime.Equal(pathRevision.mtime) {
			out = append(out, memo.entry)
			continue
		}
		b, err := os.ReadFile(p)
		if err != nil || len(b) == 0 {
			continue
		}
		entry := appleCVEVariantDiffCacheEntry{
			path:     p,
			lower:    strings.ToLower(string(b)),
			versions: appleCVEVariantCacheVersions(b),
		}
		appleCVEVariantDiffCacheMemo[p] = appleCVEVariantDiffCacheMemoEntry{size: pathRevision.size, mtime: pathRevision.mtime, entry: entry}
		out = append(out, entry)
	}
	for p := range appleCVEVariantDiffCacheMemo {
		if !live[p] {
			delete(appleCVEVariantDiffCacheMemo, p)
		}
	}
	appleCVEVariantDiffCacheSnapshots[key] = appleCVEVariantDiffCacheSnapshot{revision: revision, entries: out}
	return out
}

func appleCVEVariantDiffCachePathRevisions(paths []string) ([]appleCVEVariantDiffCachePathRevision, string) {
	out := make([]appleCVEVariantDiffCachePathRevision, 0, len(paths))
	var b strings.Builder
	for _, p := range paths {
		info, err := os.Stat(p)
		if err != nil || !info.Mode().IsRegular() || info.Size() == 0 {
			continue
		}
		mtime := info.ModTime()
		out = append(out, appleCVEVariantDiffCachePathRevision{path: p, size: info.Size(), mtime: mtime})
		b.WriteString(p)
		b.WriteByte('\x00')
		b.WriteString(strconv.FormatInt(info.Size(), 10))
		b.WriteByte('@')
		b.WriteString(strconv.FormatInt(mtime.UnixNano(), 10))
		b.WriteByte('\x00')
	}
	return out, b.String()
}

func appleCVEVariantDiffCachePaths() []string {
	var out []string
	for _, root := range appleCVEVariantDiffWorkDirs() {
		matches, err := filepath.Glob(filepath.Join(root, "leads", "*.json"))
		if err != nil {
			continue
		}
		out = append(out, matches...)
	}
	return out
}

func appleCVEVariantDiffWorkDirs() []string {
	roots := []string{defaultDiffWorkDir()}
	if d := os.Getenv("APPLEWORM_IOS_DIFF_WORKDIR"); d != "" {
		roots = append(roots, d)
	} else {
		roots = append(roots, filepath.Join(filepath.Dir(defaultDiffWorkDir()), "variant-diff-ios"))
	}
	if d := os.Getenv("APPLEWORM_IPADOS_DIFF_WORKDIR"); d != "" {
		roots = append(roots, d)
	} else {
		roots = append(roots, filepath.Join(filepath.Dir(defaultDiffWorkDir()), "variant-diff-ipados"))
	}
	return roots
}

// appleCVEVariantCacheVersions collects every normalized version string a staged
// lead cache declares, so the per-row readiness predicate can answer "does this
// cache cover version X" with a map lookup instead of re-parsing the file.
//
// A label that names its BUILD ("26.3 (25D2140)") is resolved through the typed
// manifest instead of being trusted verbatim: build ids are stable identity, the
// version prose is generator output and has demonstrably drifted. On 2026-08-31
// eight distinct labels in work/variant-diff/leads disagreed with
// data/intel/macos_variant_targets.json -- 25D2140 appeared as "26.3" and
// "26.3.1" (it is 26.3.2), 25F84 as "26.5" and "26.5.1" (it is 26.5.2), 25E253
// as "26.4" (it is 26.4.1). Because this map IS the variant-diff readiness key,
// each mislabel silently advertised inputs for a version nothing had staged, so
// apple-cves leads served those rows as cache-ready, a hunter leased one,
// discovered producer-absent, and filed another staging source request. That is
// the loop that produced the standing "PRE_TARGET producer-absent ...
// TARGET_TRIGGER_SENT=0" escalations and the variant-stage request cluster.
func appleCVEVariantCacheVersions(data []byte) map[string]bool {
	out := map[string]bool{}
	var value any
	if err := json.Unmarshal(data, &value); err != nil {
		return out
	}
	builds := appleCVEMacOSVariantBuildVersions()
	var visit func(any)
	visit = func(current any) {
		switch typed := current.(type) {
		case map[string]any:
			for key, child := range typed {
				if key == "version" || key == "old_version" || key == "new_version" {
					if got, ok := child.(string); ok {
						if normalized := appleCVEVariantCacheVersionLabel(got, builds); normalized != "" {
							out[normalized] = true
						}
					}
				}
				visit(child)
			}
		case []any:
			for _, child := range typed {
				visit(child)
			}
		}
	}
	visit(value)
	return out
}

// appleCVEMacOSVariantBuildVersions is the manifest's authoritative build ->
// version mapping. Derived from the same typed chain every other gate reads; no
// build or version is hardcoded. Returns nil when the manifest is unreadable so
// callers fall back to the artifact's own label rather than mass-parking rows.
func appleCVEMacOSVariantBuildVersions() map[string]string {
	targets, ok := appleCVEMacOSVariantChain()
	if !ok {
		return nil
	}
	out := make(map[string]string, len(targets))
	for _, target := range targets {
		build := strings.ToLower(strings.TrimSpace(target.Build))
		version := normalizeAppleCVEVariantVersion(target.Version)
		if build == "" || version == "" {
			continue
		}
		out[build] = version
	}
	return out
}

// appleCVEVariantCacheVersionLabel resolves one generated "<version> (<build>)"
// label to the version the typed manifest assigns that build.
//
// Fails OPEN in every unobservable case: an unreadable manifest (nil map), a
// label carrying no build, and a build the manifest does not list all keep the
// declared version. Only a build the manifest DOES list is corrected, so this
// can never remove a version the loop had no authoritative answer for.
func appleCVEVariantCacheVersionLabel(label string, builds map[string]string) string {
	declared := normalizeAppleCVEVariantVersion(label)
	if len(builds) == 0 {
		return declared
	}
	build := appleCVEVariantCacheLabelBuild(label)
	if build == "" {
		return declared
	}
	if authoritative, ok := builds[strings.ToLower(build)]; ok {
		return authoritative
	}
	return declared
}

// appleCVEVariantCacheLabelBuild extracts the parenthesised build id from a
// generated version label. Returns "" when the label carries no build, which is
// the fail-open path in appleCVEVariantCacheVersionLabel.
func appleCVEVariantCacheLabelBuild(label string) string {
	open := strings.LastIndex(label, "(")
	if open < 0 {
		return ""
	}
	rest := label[open+1:]
	end := strings.Index(rest, ")")
	if end < 0 {
		return ""
	}
	return strings.TrimSpace(rest[:end])
}

func appleCVEVariantCacheHasExactVersion(data []byte, version string) bool {
	want := normalizeAppleCVEVariantVersion(version)
	if want == "" {
		return false
	}
	return appleCVEVariantCacheVersions(data)[want]
}

func normalizeAppleCVEVariantVersion(version string) string {
	return intelligence.AppleOSVersionToken(version)
}

// appleCVEProductBundleRoots lists the filesystem roots scanned for installed
// Apple application bundles. Derived, not hardcoded per product; overridable with
// APPLEWORM_PRODUCT_BUNDLE_ROOTS (colon-separated) for tests and alternate hosts.
func appleCVEProductBundleRoots() []string {
	if raw := strings.TrimSpace(os.Getenv("APPLEWORM_PRODUCT_BUNDLE_ROOTS")); raw != "" {
		roots := []string{}
		for _, part := range strings.Split(raw, ":") {
			if part = strings.TrimSpace(part); part != "" {
				roots = append(roots, part)
			}
		}
		return roots
	}
	return []string{
		"/Applications",
		"/Applications/Utilities",
		"/System/Applications",
		"/System/Applications/Utilities",
	}
}

var (
	appleCVEProductBundleMu    sync.Mutex
	appleCVEProductBundleCache = map[string]string{}
)

// appleCVEBundleIdentifier reads CFBundleIdentifier from an Info.plist. plutil
// handles both the XML and binary plist encodings, so this works for stock
// App-Store-installed bundles as well as hand-written fixtures.
func appleCVEBundleIdentifier(plistPath string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "/usr/bin/plutil", "-extract", "CFBundleIdentifier", "raw", "-o", "-", plistPath).Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

// appleCVEInstalledProductBundle resolves an advisory product name (e.g. "Xcode")
// to an Apple-authored application bundle installed on this host, or "" when the
// product does not ship here. The Apple-identity check keeps a third-party bundle
// that happens to share an Apple product name out of the queue.
func appleCVEInstalledProductBundle(product string) string {
	name := strings.TrimSpace(product)
	if name == "" || strings.ContainsAny(name, `/\`) || strings.Contains(name, "..") {
		return ""
	}
	roots := appleCVEProductBundleRoots()
	key := strings.Join(roots, ":") + "|" + strings.ToLower(name)
	appleCVEProductBundleMu.Lock()
	cached, ok := appleCVEProductBundleCache[key]
	appleCVEProductBundleMu.Unlock()
	if ok {
		return cached
	}
	resolved := ""
	for _, root := range roots {
		bundle := filepath.Join(root, name+".app")
		info := filepath.Join(bundle, "Contents", "Info.plist")
		st, err := os.Stat(info)
		if err != nil || st.IsDir() {
			continue
		}
		if !strings.HasPrefix(appleCVEBundleIdentifier(info), "com.apple.") {
			continue
		}
		resolved = bundle
		break
	}
	appleCVEProductBundleMu.Lock()
	appleCVEProductBundleCache[key] = resolved
	appleCVEProductBundleMu.Unlock()
	return resolved
}

// appleCVEHostActionableProduct reports whether the row's product can actually be
// reversed on this host: macOS/Safari are the OS itself, and any other Apple
// product qualifies when its bundle is installed here. The installed-bundle probe
// replaces the old "macos|safari" substring test, which permanently parked every
// row whose product is a shipping Apple app (Xcode, Pages, ...) even when that app
// is on disk and its component == the product name.
func appleCVEHostActionableProduct(row intelligence.AppleCVEMatrixRow) bool {
	product := strings.ToLower(strings.Join([]string{row.Product, row.ReleaseName}, " "))
	if strings.Contains(product, "macos") || strings.Contains(product, "safari") {
		return true
	}
	return appleCVEInstalledProductBundle(row.Product) != ""
}

// appleCVEHasMacOSEvidence reports whether the row carries concrete macOS-specific
// staged inputs or evidence paths. This lets iOS-labeled CVEs that also affect macOS
// (e.g., WebKit, JavaScriptCore, libxslt) enter the macOS host pipeline when the
// actual runtime/diff artifacts are for macOS.
func appleCVEHasMacOSEvidence(row intelligence.AppleCVEMatrixRow) bool {
	text := strings.ToLower(strings.TrimSpace(row.DiffEvidence))
	return containsAny(text, "macos", "dyld_shared_cache", "kernelcache.release", "tahoe", "sonoma", "sequoia", "ventura") ||
		strings.Contains(text, "/system/library/") || strings.Contains(text, "/system/library/privateframeworks/")
}

// appleCVEComponentLikelyCrossPlatform reports components that commonly ship on both
// macOS and iOS/iPadOS. Used for variant-map gating: we can map an iOS-labeled row to
// the corresponding macOS binary when the component is shared.
func appleCVEComponentLikelyCrossPlatform(component string) bool {
	switch strings.ToLower(strings.TrimSpace(component)) {
	case "webkit", "javascriptcore", "webcore", "libxslt", "libxml2", "icu", "coretext",
		"imageio", "audiobox", "audiotoolbox", "coreaudio", "coremedia", "coregraphics",
		"iosurface", "modelio", "scenekit", "spritekit", "quicklook", "thumbnail",
		"thumbnailsagent", "safari", "safari services", "cfnetwork", "security",
		"corefoundation", "foundation", "libarchive", "zlib", "curl", "libcurl",
		"web extensions", "gpu drivers", "iogpufamily", "webrtc", "metal", "coreimage", "corevideo",
		"gamecontroller", "replaykit",
		// File-system / storage / network components with concrete macOS targets below.
		"hfs", "cd9660", "webdav", "afpfs", "smb", "apfs",
		"disk images", "disk arbitration", "storagekit", "netauth",
		"printing", "game center", "cups", "mdnsresponder":
		return true
	default:
		return false
	}
}

// appleCVEComponentMacOSImages maps advisory components to concrete macOS
// binary/framework/kext/fileset identities. These become the target images for
// variant-diff once an unmapped CVE is auto-mapped on the macOS host. Keep this
// table narrow and evidence-backed: every entry must name a path or fileset
// identity present in a stock macOS dyld cache, System volume, or kernelcache.
func appleCVEComponentMacOSImages(component string) []string {
	switch strings.ToLower(strings.TrimSpace(component)) {
	case "kernel":
		return []string{"com.apple.kernel"}
	case "hfs":
		return []string{"com.apple.filesystems.hfs.kext"}
	case "cd9660":
		return []string{"com.apple.filesystems.cd9660"}
	case "webdav":
		return []string{"com.apple.filesystems.webdav"}
	case "webcontentfilter":
		return []string{"com.apple.kernel"}
	case "avevideoencoder":
		return []string{"com.apple.driver.AppleAVE2"}
	case "iosurfaceaccelerator":
		return []string{"com.apple.driver.AppleM2ScalerCSCDriver"}
	case "wi-fi":
		return []string{
			"com.apple.iokit.IO80211Family",
			"com.apple.driver.AppleBCMWLANCore",
		}
	case "iohidfamily":
		return []string{"com.apple.iokit.IOHIDFamily"}
	case "applemobilefileintegrity":
		return []string{"com.apple.driver.AppleMobileFileIntegrity"}
	case "intel graphics driver":
		return []string{"com.apple.iokit.IOGraphicsFamily"}
	case "asp tcp":
		return []string{"com.apple.nke.asp_tcp"}
	case "pro res":
		return []string{"com.apple.driver.AppleProResHW"}
	case "afpfs":
		return []string{"com.apple.filesystems.afpfs"}
	case "xsan":
		return []string{"com.apple.filesystems.acfs"}
	case "game center":
		return []string{"/usr/libexec/gamed"}
	case "sharedfilelist":
		return []string{"/System/Library/CoreServices/sharedfilelistd"}
	case "apple account":
		return []string{
			"/System/Library/PrivateFrameworks/AppleAccount.framework/Versions/A/AppleAccount",
		}
	case "accounts":
		return []string{
			"/System/Library/Frameworks/Accounts.framework/Versions/A/Accounts",
			"/System/Library/PrivateFrameworks/AccountsDaemon.framework/Versions/A/AccountsDaemon",
		}
	case "system extensions":
		return []string{
			"/System/Library/Frameworks/SystemExtensions.framework/Versions/A/Helpers/sysextd",
		}
	case "disk images":
		return []string{
			"/System/Library/PrivateFrameworks/DiskImages.framework/DiskImages",
			"/System/Library/PrivateFrameworks/DiskImages2.framework/DiskImages2",
		}
	case "mdnsresponder":
		return []string{"/usr/sbin/mDNSResponder"}
	case "cups":
		return []string{"/usr/sbin/cupsd"}
	case "xar":
		return []string{"/usr/lib/libxar.1.dylib"}
	case "printing":
		return []string{
			"/usr/sbin/cupsd",
			"/System/Library/PrivateFrameworks/PrintingPrivate.framework/Versions/A/PrintUITool",
			"/System/Library/PrivateFrameworks/PrintKit.framework/Versions/A/XPCServices/com.apple.PrintKit.PrinterTool.xpc/Contents/MacOS/com.apple.PrintKit.PrinterTool",
		}
	case "webkit", "webcore", "javascriptcore":
		// Canonical family, not a private copy. The old inline list omitted
		// WebCore, so a row whose component is literally "webcore" was scoped to
		// images that cannot contain the fix (CVE-2026-64728).
		return variantdiff.WebKitFamilyImages()
	case "web extensions", "safari", "safari services":
		return []string{
			"/System/Library/Frameworks/WebKit.framework/WebKit",
			"/System/Library/PrivateFrameworks/SafariServices.framework/SafariServices",
			"/Applications/Safari.app/Contents/MacOS/Safari",
		}
	case "gpu drivers", "iogpufamily":
		return []string{
			"/System/Library/Extensions/IOGPUFamily.kext/Contents/MacOS/IOGPUFamily",
		}
	case "iosurface":
		return []string{
			"/System/Library/Frameworks/IOSurface.framework/IOSurface",
		}
	case "coretext":
		return []string{
			"/System/Library/Frameworks/CoreText.framework/CoreText",
		}
	case "imageio":
		return []string{
			"/System/Library/Frameworks/ImageIO.framework/ImageIO",
		}
	case "coremedia":
		return []string{
			"/System/Library/Frameworks/CoreMedia.framework/CoreMedia",
		}
	case "audiotoolbox", "coreaudio":
		return []string{
			"/System/Library/Frameworks/AudioToolbox.framework/AudioToolbox",
			"/System/Library/Frameworks/CoreAudio.framework/CoreAudio",
		}
	case "coregraphics":
		return []string{
			"/System/Library/Frameworks/CoreGraphics.framework/CoreGraphics",
		}
	case "coreimage", "metal", "corevideo":
		return []string{
			"/System/Library/Frameworks/CoreImage.framework/CoreImage",
			"/System/Library/Frameworks/CoreVideo.framework/CoreVideo",
		}
	case "quicklook", "thumbnail", "thumbnailsagent":
		return []string{
			"/System/Library/Frameworks/QuickLook.framework/QuickLook",
			"/System/Library/PrivateFrameworks/QuickLookThumbnailing.framework/QuickLookThumbnailing",
		}
	case "security", "corefoundation", "foundation":
		return []string{
			"/System/Library/Frameworks/Security.framework/Security",
			"/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation",
		}
	case "libarchive", "libxml2", "libxslt", "zlib", "curl", "libcurl":
		return []string{
			"/usr/lib/libarchive.dylib",
			"/usr/lib/libxml2.dylib",
			"/usr/lib/libxslt.dylib",
			"/usr/lib/libz.dylib",
			"/usr/lib/libcurl.dylib",
		}
	case "cfnetwork":
		return []string{
			"/System/Library/Frameworks/CFNetwork.framework/CFNetwork",
		}
	case "gamecontroller":
		return []string{
			"/System/Library/Frameworks/GameController.framework/GameController",
		}
	case "replaykit":
		return []string{
			"/System/Library/Frameworks/ReplayKit.framework/ReplayKit",
		}
	case "webrtc":
		return []string{
			"/System/Library/Frameworks/WebKit.framework/Versions/A/Frameworks/WebCore.framework/Versions/A/Frameworks/libwebrtc.dylib",
		}
	case "modelio", "model i/o":
		return []string{
			"/System/Library/Frameworks/ModelIO.framework/ModelIO",
		}
	case "scenekit":
		return []string{
			"/System/Library/Frameworks/SceneKit.framework/SceneKit",
		}
	case "spritekit":
		return []string{
			"/System/Library/Frameworks/SpriteKit.framework/SpriteKit",
		}
	case "apfs":
		return []string{"com.apple.filesystems.apfs"}
	case "smb":
		return []string{"com.apple.filesystems.smbfs"}
	case "netauth":
		return []string{"/System/Library/PrivateFrameworks/NetAuth.framework/NetAuth"}
	case "storagekit":
		return []string{"/System/Library/PrivateFrameworks/StorageKit.framework/StorageKit"}
	case "disk arbitration":
		return []string{"/System/Library/Frameworks/DiskArbitration.framework/DiskArbitration"}
	case "packagekit":
		return []string{"/System/Library/PrivateFrameworks/PackageKit.framework/PackageKit"}
	case "nehelper":
		return []string{"/usr/libexec/nehelper"}
	}
	return nil
}

// appleCVEAutoMapTarget maps an unmapped CVE row to a concrete macOS target
// image or fileset identity and a durable evidence note naming the expected
// N-1/N staged cache pair. It returns the target images, evidence text, and true
// when a mapping was produced. This lets APPLEWORM decrease the variant-map queue
// without burning an LLM cycle on deterministic component→binary translation.
func appleCVEAutoMapTarget(row intelligence.AppleCVEMatrixRow) ([]string, string, bool) {
	if intelligence.AppleCVERequiresProductSpecificTargetEvidence(row.Product) {
		return nil, "", false
	}
	var inventoryBuild string
	images := make([]string, 0, len(row.TargetImages))
	for _, image := range row.TargetImages {
		if image = strings.TrimSpace(image); image != "" {
			images = append(images, image)
		}
	}
	if len(images) == 0 {
		images, inventoryBuild = appleCVEComponentTargetsForRow(row)
	}
	if len(images) == 0 {
		return nil, "", false
	}
	host := hostOSForYieldNext()
	version := strings.TrimSpace(row.Version)
	if version == "" {
		version = strings.TrimSpace(host.Version)
	}
	if version == "" {
		version = "host-current"
	}
	macOSBuild, priorBuild := appleCVEMacOSBuildPairForVersion(version)
	if appleCVETargetsRequireKernelcache(images) {
		// Kernel targets read kernelcache dirs, so name the build whose kernel inputs are staged.
		_, macOSBuild, _, priorBuild = appleCVEMacOSKernelBuildPairForVersion(version)
	}
	// A host fallback is safe only when the structured row version exactly
	// matches the structured host version. Historical rows must not inherit it.
	if macOSBuild == "" && normalizeAppleCVEVariantVersion(version) == normalizeAppleCVEVariantVersion(host.Version) {
		macOSBuild = strings.TrimSpace(host.Build)
		if macOSBuild == "" {
			macOSBuild = strings.TrimSpace(learning.CurrentBuild())
		}
		if macOSBuild != "" && !strings.EqualFold(macOSBuild, "unknown-build") {
			priorBuild = priorVariantDiffBuildForHost(macOSBuild)
		} else {
			macOSBuild = ""
		}
	}
	pair := appleCVEAutoMapInputContract(images, version, priorBuild, macOSBuild)
	if appleCVETargetsRequireKernelcache(images) {
		pair = fmt.Sprintf("; stage the exact N-1/N kernelcache.release* pair for version=%s under work/variant-kernel/", version)
		if priorBuild != "" {
			pair = fmt.Sprintf("; expected N-1/N kernelcache.release* pair under work/variant-kernel/ (build dirs %s vs %s)", priorBuild, macOSBuild)
		}
	}
	evidence := fmt.Sprintf("auto-mapped deterministic component=%s to macOS targets=%s version=%s build=%s prior=%s%s; next=disasm-diff",
		row.Component, strings.Join(images, ","), version, emptyDoctorField(macOSBuild), emptyDoctorField(priorBuild), pair)
	if inventoryBuild != "" {
		evidence = fmt.Sprintf("auto-mapped from host-inventory component=%s vuln_class=%s to macOS targets=%s inventory_build=%s version=%s build=%s prior=%s%s; next=disasm-diff",
			row.Component, emptyDoctorField(strings.TrimSpace(row.VulnClass)), strings.Join(images, ","), inventoryBuild, version, emptyDoctorField(macOSBuild), emptyDoctorField(priorBuild), pair)
	}
	return images, evidence, true
}

func appleCVEAutoMapInputContract(images []string, version, priorBuild, currentBuild string) string {
	var componentTargets []string
	needsDyld := false
	for _, image := range images {
		if appleCVETargetRequiresOnDiskComponent(image) {
			componentTargets = append(componentTargets, strings.TrimPrefix(filepath.Clean(image), "/"))
		} else {
			needsDyld = true
		}
	}
	var contracts []string
	if needsDyld {
		if priorBuild != "" && currentBuild != "" {
			contracts = append(contracts, fmt.Sprintf("expected N-1/N dyld_shared_cache pair under work/variant-diff/ (e.g. %s__MacOS/dyld_shared_cache_arm64e vs %s__MacOS/dyld_shared_cache_arm64e)", priorBuild, currentBuild))
		} else {
			contracts = append(contracts, fmt.Sprintf("stage the exact N-1/N dyld_shared_cache pair for version=%s under work/variant-diff/", version))
		}
	}
	for _, target := range componentTargets {
		contracts = append(contracts, fmt.Sprintf("stage the exact N-1/N on-disk component pair for version=%s under work/variant-diff/<side>/<build>__MacOS/components/%s", version, target))
	}
	return "; " + strings.Join(contracts, "; ")
}

// appleCVETargetStandaloneMachOOnHost reports whether the target install name resolves to a real
// standalone Mach-O file on this host. Per DYLD_CACHE_IMAGE_CONTRACT the shared cache leaves NO
// standalone file behind for the images it absorbs, so a readable Mach-O at the install-name path
// is positive evidence that the diff input is an on-disk component rather than a cache image.
//
// This exists because the path list below is an allowlist, and an allowlist can only classify the
// shapes somebody remembered to enumerate. It misrouted /System/Library/CoreServices/ReportCrash
// (MH_EXECUTE, no matching prefix and no bundle segment) into a dyld_shared_cache hint that no
// producer can ever satisfy -- the defect reported in
// work/overseer-source-requests/applecves-automap-wrong-input-class-and-build-pair-2026-08-06.md.
// Deriving the answer from the file itself classifies shapes nobody enumerated.
//
// It is additive and fails closed: a target absent from this host (every cache-resident framework,
// and every historical target for an older release train) falls through to the path heuristic
// unchanged, so no previously-correct classification changes.
func appleCVETargetStandaloneMachOOnHost(image string) bool {
	image = strings.TrimSpace(image)
	if image == "" || !filepath.IsAbs(image) {
		return false
	}
	info, err := os.Stat(image)
	if err != nil || info.IsDir() || !info.Mode().IsRegular() {
		return false
	}
	f, err := os.Open(image)
	if err != nil {
		return false
	}
	defer f.Close()
	var magic [4]byte
	if _, err := io.ReadFull(f, magic[:]); err != nil {
		return false
	}
	switch binary.BigEndian.Uint32(magic[:]) {
	// MH_MAGIC / MH_CIGAM / MH_MAGIC_64 / MH_CIGAM_64, then FAT_MAGIC / FAT_CIGAM.
	case 0xfeedface, 0xcefaedfe, 0xfeedfacf, 0xcffaedfe, 0xcafebabe, 0xbebafeca:
		return true
	}
	return false
}

func appleCVETargetRequiresOnDiskComponent(image string) bool {
	if appleCVETargetStandaloneMachOOnHost(image) {
		return true
	}
	clean := filepath.Clean(strings.TrimSpace(image))
	for _, prefix := range []string{"/bin/", "/sbin/", "/usr/bin/", "/usr/sbin/", "/usr/libexec/"} {
		if strings.HasPrefix(clean, prefix) {
			return true
		}
	}
	lower := strings.ToLower(clean)
	if strings.Contains(lower, ".framework/versions/") {
		slashPath := filepath.ToSlash(clean)
		parts := strings.Split(slashPath, "/")
		for i, part := range parts {
			if !strings.HasSuffix(strings.ToLower(part), ".framework") {
				continue
			}
			if i+3 >= len(parts) || !strings.EqualFold(parts[i+1], "Versions") {
				continue
			}
			frameworkName := strings.TrimSuffix(part, filepath.Ext(part))
			if i+3 == len(parts)-1 && !strings.EqualFold(parts[i+3], frameworkName) {
				return true
			}
		}
	}
	return strings.Contains(lower, ".app/contents/macos/") ||
		strings.Contains(lower, ".bundle/contents/macos/") ||
		strings.Contains(lower, ".appex/contents/macos/") ||
		strings.Contains(lower, ".xpc/contents/macos/") ||
		strings.Contains(lower, "/support/")
}

// appleCVEMacOSBuildPairForVersion resolves build identity from the same
// version-indexed manifest used by cache admission. Auto-mapping target
// identity is valid for historical rows, but those rows must never inherit the
// live host's unrelated build pair merely because the host is current.
func appleCVEMacOSBuildPairForVersion(version string) (currentBuild, priorBuild string) {
	_, currentBuild, _, priorBuild = appleCVEMacOSVersionBuildPairForVersion(version)
	return currentBuild, priorBuild
}

func appleCVEMacOSVariantManifestHasVersion(version string) bool {
	currentVersion, currentBuild, _, _ := appleCVEMacOSVersionBuildPairForVersion(version)
	return strings.TrimSpace(currentVersion) != "" && strings.TrimSpace(currentBuild) != ""
}

// appleCVEMacOSVersionBuildPairForVersion resolves the old/new version+build pair
// the variant differ should run for a macOS version.
//
// Reads the chain through appleCVEMacOSVariantChain and selects the predecessor
// through appleCVEMacOSVariantPredecessorIndex. Both were duplicated here as a
// second manifest reader with its own targets[i+1] predecessor, which is why the
// positional-ordering defect had to be fixed in two places at once; there is now
// one reader and one ordering rule.
func appleCVEMacOSVersionBuildPairForVersion(version string) (currentVersion, currentBuild, priorVersion, priorBuild string) {
	targets, ok := appleCVEMacOSVariantChain()
	if !ok {
		return "", "", "", ""
	}
	want := normalizeAppleCVEVariantVersion(version)
	for i, current := range targets {
		if !appleCVEVersionSameLine(current.Version, want) {
			continue
		}
		currentVersion = strings.TrimSpace(current.Version)
		currentBuild = strings.TrimSpace(current.Build)
		if prior := appleCVEMacOSVariantPredecessorIndex(targets, i); prior >= 0 {
			priorVersion = strings.TrimSpace(targets[prior].Version)
			priorBuild = strings.TrimSpace(targets[prior].Build)
		}
		return currentVersion, currentBuild, priorVersion, priorBuild
	}
	return "", "", "", ""
}

func appleCVEMacOSDyldCachePathForBuild(build, preferredSide string) (string, bool) {
	build = strings.TrimSpace(build)
	if build == "" {
		return "", false
	}
	var sides []string
	preferredSide = strings.TrimSpace(preferredSide)
	if preferredSide != "" {
		sides = append(sides, preferredSide)
	}
	for _, side := range []string{"old", "new"} {
		if !slices.Contains(sides, side) {
			sides = append(sides, side)
		}
	}
	for _, side := range sides {
		for _, root := range appleCVEMacOSStagedBuildRoots(side, build) {
			p := filepath.Join(root, "dyld_shared_cache_arm64e")
			if appleCVEMacOSDyldCacheComplete(p) && variantdiff.ValidateStagedDyldCacheProvenance(p, build) == nil {
				return p, true
			}
		}
	}
	if appleCVEHostBuildVersion() == build {
		const live = "/System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld/dyld_shared_cache_arm64e"
		if appleCVEMacOSDyldCacheComplete(live) {
			return live, true
		}
	}
	return "", false
}

func appleCVETargetsRequireKernelcache(images []string) bool {
	for _, image := range images {
		clean := strings.ToLower(strings.TrimSpace(image))
		if strings.Contains(clean, ".kext") ||
			strings.HasPrefix(clean, "com.apple.kernel") ||
			strings.HasPrefix(clean, "com.apple.driver.") ||
			strings.HasPrefix(clean, "com.apple.iokit.") ||
			strings.HasPrefix(clean, "com.apple.nke.") ||
			strings.HasPrefix(clean, "com.apple.filesystems.") ||
			strings.HasPrefix(clean, "work/variant-kernel/") {
			return true
		}
	}
	return false
}

func priorVariantDiffBuildForHost(hostBuild string) string {
	hostBuild = strings.TrimSpace(hostBuild)
	if hostBuild == "" {
		return ""
	}
	seen := map[string]bool{}
	addFromName := func(name string) {
		parts := strings.Split(filepath.Base(name), "__")
		if len(parts) < 2 {
			return
		}
		oldBuild := strings.TrimSpace(parts[0])
		newBuild := strings.TrimSpace(parts[1])
		if oldBuild != "" && newBuild == hostBuild && oldBuild != hostBuild {
			seen[oldBuild] = true
		}
	}
	if paths, err := filepath.Glob(filepath.Join("work", "variant-diff*", "leads", "*.json")); err == nil {
		for _, path := range paths {
			addFromName(path)
		}
	}
	if paths, err := filepath.Glob(filepath.Join("work", yieldQueueKindVariantDiff, "*__MacOS")); err == nil {
		for _, path := range paths {
			name := strings.TrimSuffix(filepath.Base(path), "__MacOS")
			if name != "" && name != hostBuild {
				seen[name] = true
			}
		}
	}
	if len(seen) == 0 {
		return ""
	}
	var candidates []string
	for build := range seen {
		candidates = append(candidates, build)
	}
	sort.Strings(candidates)
	return candidates[len(candidates)-1]
}

// appleCVEVariantHasIOSStagedInputs reports whether the row has concrete iOS/iPadOS
// staged inputs (IPSW, iPhone/iPad kernelcache, etc). Used to gate iOS-specific
// variant-diff work on a macOS host.
func appleCVEVariantHasIOSStagedInputs(row intelligence.AppleCVEMatrixRow) bool {
	text := strings.ToLower(strings.Join(append(append([]string{}, row.TargetImages...), row.DiffEvidence), " "))
	return containsAny(text, "iphone", "ipad", "ipod", "ipsw", "kernelcache.release.iphone", "kernelcache.release.ipad")
}

func appleCVEHostActionableForStage(row intelligence.AppleCVEMatrixRow, kind string) bool {
	if appleCVEHostActionableProduct(row) {
		return true
	}
	switch kind {
	case yieldQueueKindVariantMap:
		if intelligence.AppleCVERequiresProductSpecificTargetEvidence(row.Product) {
			return appleCVEVariantHasIOSStagedInputs(row)
		}
		return appleCVEComponentLikelyCrossPlatform(row.Component)
	case yieldQueueKindVariantTriage, yieldQueueKindVariantMutation:
		return appleCVEHasMacOSEvidence(row)
	case yieldQueueKindVariantDiff:
		return appleCVEHasMacOSEvidence(row) || appleCVEVariantHasIOSStagedInputs(row)
	case yieldQueueKindVariantNeedsDiff:
		return appleCVEVariantHasIOSStagedInputs(row)
	}
	return false
}

func appleCVEVariantHighValue(row intelligence.AppleCVEMatrixRow) bool {
	if appleCVERewardCeiling(row) >= 100000 || row.Priority >= 80 {
		return true
	}
	// High-value variant CLASSES are worth hunting regardless of the as-delivered payout ceiling: an
	// information-disclosure or memory-corruption instance that prices at the FLOOR on its own
	// (ea6d707c de-inflated the single un-chained finding) is still submission-tier CHAIN FUEL -- a
	// KASLR-defeat / sandbox-escape / kernel-write component. Admission keys off the structured bug
	// CLASS, decoupled from the dollar ceiling (which used to be these classes' ONLY admit path and
	// silently stopped admitting them when the floor fix landed -- the exact silent fold the tests
	// guard). Structured category token only. Mirrors runner/pipeline-metrics.mjs variantRowHighValue;
	// keep the two in sync (Go/JS parallel copy, CLAUDE.md single-source rule).
	switch strings.ToLower(strings.TrimSpace(row.Category)) {
	case "information_disclosure", "memory_corruption", "remote_code_execution",
		"code_execution", "privilege_escalation", "sandbox_escape", "privacy_bypass":
		return true
	}
	// Structured admission for the submission-tier OOB-read-mislabeled-as-DoS
	// class (CLAUDE.md OOB-read priority rule; reference instance
	// CVE-2026-43777 screensharingd SendRSAResponsePlainAuthentication). A
	// denial_of_service row with real CVSS that already maps to a concrete
	// 0-click / device-served / network-facing parser image must be diffed so
	// the DoS label is falsifiable, not folded at the floor off advisory prose.
	// Component set is DERIVED from the existing target-image mapping, never
	// hardcoded.
	if strings.EqualFold(strings.TrimSpace(row.Category), "denial_of_service") && row.CVSSScore >= 6.0 &&
		len(preferredAppleCVEDiffImagesForComponent(row.TargetImages, row.Component)) > 0 {
		return true
	}
	// Breadth heuristic (NOT a verdict gate): match the high-value bug-class vocabulary across the
	// row's structured fields AND Apple's advisory Description, exactly as the pipeline twin
	// (runner/pipeline-metrics.mjs variantRowHighValue) does, so a row whose only class signal is the
	// advisory prose ("A memory corruption issue was addressed ...") is still queued for a falsifiable
	// diff instead of folded at the floor. A reversible "hunt more of this" signal -- not a dedup /
	// wall / suppression gate -- so it is not bound by the structured-only rule those gates carry.
	text := strings.ToLower(strings.Join([]string{row.Component, row.Category, row.VulnClass, row.Impact, row.Description}, " "))
	return containsAny(text,
		"sandbox", "kernel", "privilege", "arbitrary code", "sensitive", "tcc",
		"memory corruption", "out-of-bounds", "out of bounds", "use-after-free", "use after free", "type confusion",
		"device-served", "billboard", "kaslr", "memory disclosure")
}

func appleCVEVariantHasMappedTarget(row intelligence.AppleCVEMatrixRow) bool {
	if len(preferredAppleCVEDiffImagesForComponent(row.TargetImages, row.Component)) > 0 {
		return true
	}
	return len(preferredAppleCVEDiffImagesForComponent(appleCVEEvidenceLocationTokens(row.DiffEvidence), row.Component)) > 0
}

func appleCVEVariantKernelInputsReady(row intelligence.AppleCVEMatrixRow) bool {
	low := strings.ToLower(strings.Join([]string{row.Component, row.Category, row.VulnClass, row.DiffEvidence, strings.Join(row.TargetImages, " ")}, " "))
	if !appleCVETargetsRequireKernelcache(row.TargetImages) &&
		!containsAny(low, "kernel", "iokit", "iographics", "iohid", "iosurface", "kext", "kernelcache") {
		return false
	}
	seen := map[string]bool{}
	readyBuilds := map[string]bool{}
	for _, token := range appleCVEEvidenceLocationTokens(row.DiffEvidence) {
		token = strings.TrimSpace(token)
		tokenLow := strings.ToLower(token)
		if !strings.HasPrefix(token, "work/variant-kernel/") || !strings.Contains(tokenLow, "kernelcache") {
			continue
		}
		if seen[token] {
			continue
		}
		seen[token] = true
		if !appleCVEKernelPathMatchesReleaseVersion(token, row.Version) {
			continue
		}
		if appleCVEVariantKernelPathReady(token) {
			if build := appleCVEKernelInputBuildFromPath(token); build != "" {
				readyBuilds[build] = true
			}
		}
	}
	oldBuild, newBuild, ok := appleCVEMacOSKernelAdjacentBuildPair(row.Version)
	if ok {
		if appleCVEVariantKernelBuildReady(oldBuild) {
			readyBuilds[strings.ToUpper(strings.TrimSpace(oldBuild))] = true
		}
		if appleCVEVariantKernelBuildReady(newBuild) {
			readyBuilds[strings.ToUpper(strings.TrimSpace(newBuild))] = true
		}
	}
	return len(readyBuilds) >= 2
}

func appleCVEKernelPathMatchesReleaseVersion(path, version string) bool {
	majorText := strings.Split(strings.TrimSpace(version), ".")[0]
	macOSMajor, err := strconv.Atoi(majorText)
	if err != nil || macOSMajor < 11 {
		return false
	}
	darwinMajor := macOSMajor + 9
	if macOSMajor >= 26 {
		darwinMajor = macOSMajor - 1
	}
	wantDarwinMajor := strconv.Itoa(darwinMajor)
	parts := strings.Split(filepath.ToSlash(path), "/")
	for i, part := range parts {
		if part != "variant-kernel" || i+1 >= len(parts) {
			continue
		}
		build := strings.ToUpper(strings.TrimSpace(parts[i+1]))
		digits := strings.TrimLeftFunc(build, func(r rune) bool { return r >= '0' && r <= '9' })
		buildMajor := strings.TrimSuffix(build, digits)
		return buildMajor == wantDarwinMajor
	}
	return false
}

func appleCVEVariantPathExists(p string) bool {
	p = strings.TrimSpace(p)
	if p == "" {
		return false
	}
	for _, candidate := range appleCVEVariantPathCandidates(p) {
		if _, err := os.Stat(candidate); err == nil {
			return true
		}
	}
	return false
}

func appleCVEVariantKernelPathReady(p string) bool {
	p = strings.TrimSpace(p)
	if p == "" {
		return false
	}
	for _, candidate := range appleCVEVariantPathCandidates(p) {
		if appleCVEKernelcachePathReady(candidate) {
			return true
		}
	}
	return false
}

func appleCVEVariantKernelBuildReady(build string) bool {
	build = strings.ToUpper(strings.TrimSpace(build))
	if build == "" {
		return false
	}
	key := appleCVEVariantKernelBuildReadyCacheKey(build)
	appleCVEReadinessMemoMu.Lock()
	if entry, ok := appleCVEVariantKernelBuildReadyMemo[key]; ok {
		appleCVEReadinessMemoMu.Unlock()
		return entry.ok
	}
	appleCVEReadinessMemoMu.Unlock()

	path, ok := appleCVEVariantKernelPathForBuild(build)
	appleCVEReadinessMemoMu.Lock()
	appleCVEVariantKernelBuildReadyMemo[key] = appleCVEKernelBuildReadyMemoEntry{path: path, ok: ok}
	appleCVEReadinessMemoMu.Unlock()
	return ok
}

func appleCVEVariantKernelPathForBuild(build string) (string, bool) {
	build = strings.ToUpper(strings.TrimSpace(build))
	if build == "" {
		return "", false
	}
	for _, root := range appleCVEVariantKernelRoots() {
		base := filepath.Join(root, build)
		info, err := os.Stat(base)
		if err != nil || !info.IsDir() {
			continue
		}
		ready := ""
		_ = filepath.WalkDir(base, func(path string, d os.DirEntry, err error) error {
			if err != nil || ready != "" {
				return nil
			}
			if d.IsDir() {
				return nil
			}
			name := filepath.Base(path)
			if !strings.HasPrefix(name, "kernelcache.release") && !strings.HasSuffix(name, ".kc") && name != "kernel.live" {
				return nil
			}
			if appleCVEKernelcachePathReady(path) {
				ready = path
			}
			return nil
		})
		if ready != "" {
			return ready, true
		}
	}
	return "", false
}

func appleCVEVariantKernelRoots() []string {
	var roots []string
	add := func(root string) {
		root = strings.TrimSpace(root)
		if root == "" {
			return
		}
		for _, existing := range roots {
			if existing == root {
				return
			}
		}
		roots = append(roots, root)
	}
	add(os.Getenv("APPLEWORM_MACOS_KERNEL_ROOT"))
	diffParent := filepath.Dir(defaultDiffWorkDir())
	add(filepath.Join(diffParent, "variant-kernel"))
	add(filepath.Join(diffParent, "work", "variant-kernel"))
	add(filepath.Join("work", "variant-kernel"))
	return roots
}

func appleCVEKernelcachePathReady(path string) bool {
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() == 0 {
		return false
	}
	return appleCVEKernelcacheHeaderArm64(path)
}

func appleCVEKernelcacheHeaderArm64(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	var hdr [8]byte
	n, err := f.Read(hdr[:])
	if err != nil || n < len(hdr) {
		return false
	}
	// Mach-O 64-bit arm64/arm64e: little-endian cf fa ed fe with CPU type
	// 0x0100000c, or the big-endian byte order equivalent.
	if hdr[0] == 0xcf && hdr[1] == 0xfa && hdr[2] == 0xed && hdr[3] == 0xfe {
		return hdr[4] == 0x0c && hdr[5] == 0x00 && hdr[6] == 0x00 && hdr[7] == 0x01
	}
	if hdr[0] == 0xfe && hdr[1] == 0xed && hdr[2] == 0xfa && hdr[3] == 0xcf {
		return hdr[4] == 0x01 && hdr[5] == 0x00 && hdr[6] == 0x00 && hdr[7] == 0x0c
	}
	return false
}

func appleCVEKernelInputBuildFromPath(path string) string {
	parts := strings.Split(filepath.ToSlash(path), "/")
	for i, part := range parts {
		if part == "variant-kernel" && i+1 < len(parts) {
			return strings.ToUpper(strings.TrimSpace(parts[i+1]))
		}
		if build, _, ok := strings.Cut(part, "__"); ok && build != "" {
			return strings.ToUpper(strings.TrimSpace(build))
		}
	}
	return ""
}

func appleCVEVariantPathCandidates(p string) []string {
	var candidates []string
	add := func(candidate string) {
		candidate = strings.TrimSpace(candidate)
		if candidate == "" {
			return
		}
		for _, existing := range candidates {
			if existing == candidate {
				return
			}
		}
		candidates = append(candidates, candidate)
	}
	add(p)
	if i := strings.Index(p, ","); i > 0 {
		add(p[:i])
	}
	if !filepath.IsAbs(p) {
		// Preserve the legacy parent-of-default-diff-workdir root so relative
		// work/variant-kernel/... paths and other work/ subdirs still resolve.
		add(filepath.Join(filepath.Dir(defaultDiffWorkDir()), p))
		if i := strings.Index(p, ","); i > 0 {
			add(filepath.Join(filepath.Dir(defaultDiffWorkDir()), p[:i]))
		}
		// Also allow platform-specific diff workdirs (iOS/iPadOS) to host
		// relative evidence paths.
		for _, root := range appleCVEVariantDiffWorkDirs() {
			add(filepath.Join(root, p))
			if i := strings.Index(p, ","); i > 0 {
				add(filepath.Join(root, p[:i]))
			}
		}
	}
	return candidates
}

func appleCVEVariantDiffNeedles(row intelligence.AppleCVEMatrixRow) []string {
	var out []string
	for _, image := range row.TargetImages {
		image = strings.ToLower(strings.TrimSpace(image))
		if image == "" {
			continue
		}
		out = append(out, image)
		if base := strings.ToLower(filepath.Base(image)); base != "" && base != "." && base != "/" {
			out = append(out, base)
		}
	}
	component := strings.ToLower(strings.TrimSpace(row.Component))
	if component != "" && component != "kernel" {
		out = append(out, component)
	}
	for _, token := range appleCVEEvidenceLocationTokens(row.DiffEvidence) {
		token = strings.ToLower(strings.TrimSpace(token))
		if token == "" {
			continue
		}
		out = append(out, token)
		if base := strings.ToLower(filepath.Base(token)); base != "" && base != "." && base != "/" {
			out = append(out, base)
		}
	}
	return uniqueLowerStrings(out)
}

func appleCVEYieldPriority(row intelligence.AppleCVEMatrixRow, kind string) int {
	p := int(row.Priority)
	cvssBoost := appleCVEYieldCVSSPriorityBoost(row.CVSSScore)
	vulnLookupBoost := intelligence.AppleCVEVulnLookupPriorityBoost(row)
	publicResearchBoost := appleCVEPublicResearchYieldBoost(row, kind)
	switch kind {
	case yieldQueueKindCVEMissReview:
		return 105 + p/10 + cvssBoost/2 + vulnLookupBoost/2 + publicResearchBoost/2
	case yieldQueueKindVariantDiff:
		return 175 + p/5 + cvssBoost + vulnLookupBoost + publicResearchBoost
	case yieldQueueKindVariantMutation:
		return 174 + p/5 + cvssBoost + vulnLookupBoost + publicResearchBoost
	case yieldQueueKindVariantTriage:
		return 170 + p/5 + cvssBoost + vulnLookupBoost + publicResearchBoost
	case yieldQueueKindVariantNeedsDiff:
		return 150 + p/5 + cvssBoost + vulnLookupBoost + publicResearchBoost
	case yieldQueueKindVariantMap:
		return 145 + p/5 + cvssBoost + vulnLookupBoost + publicResearchBoost
	default:
		return 120 + p/10 + cvssBoost/2 + vulnLookupBoost/2 + publicResearchBoost/2
	}
}

func appleCVEPublicResearchYieldBoost(row intelligence.AppleCVEMatrixRow, kind string) int {
	boost := intelligence.AppleCVEPublicResearchPriorityBoost(row)
	switch kind {
	case "":
		return boost
	case yieldQueueKindCVEMissReview:
		return boost
	case yieldQueueKindVariantDiff, yieldQueueKindVariantMutation, yieldQueueKindVariantTriage, yieldQueueKindVariantNeedsDiff, yieldQueueKindVariantMap:
		return 0
	default:
		return boost / 2
	}
}

func appleCVEYieldCVSSPriorityBoost(score float64) int {
	switch {
	case score >= 9.8:
		return 24
	case score >= 9.0:
		return 18
	case score >= 8.0:
		return 10
	case score >= 7.0:
		return 5
	default:
		return 0
	}
}

// appleCVERewardCeiling prefers the row's STRUCTURED reward_ceiling. The keyword scorer that
// remains as a fallback matches Category, VulnClass, Component, Impact and Description joined
// into one blob, so an incidental phrase in an advisory description moved the payout ceiling.
func appleCVERewardCeiling(row intelligence.AppleCVEMatrixRow) int {
	if row.RewardCeiling > 0 {
		return row.RewardCeiling
	}
	return appleCVERewardCeilingFromText(row)
}

func appleCVERewardCeilingFromText(row intelligence.AppleCVEMatrixRow) int {
	// Prefer the TYPED class the advisory Category/Component prove, priced through the Apple-table
	// single source of truth (learning.ApplePayoutCeilingUSD / learning.Payout* constants) so no
	// site re-guesses a payout from a bug-class keyword (the old body did, inflated and endpoint-
	// blind). De-inflated to the DELIVERED reality: a macOS sandbox escape is the A-tier $100K
	// (sandbox -> user data), NOT $250K; $500K is reserved for a composed sandbox -> kernel
	// (ImpactKernelRCEPAC), and floor classes (TCC/privacy, userspace info-leak) price as floor.
	if cls := learning.ImpactClassForCVE(row.Component, row.Category); cls != "" {
		return learning.ApplePayoutCeilingUSD(cls, "", learning.DeliveryUnknown, learning.InteractionUnknown)
	}
	// Categories the class table does not map (information_disclosure / memory_corruption /
	// remote_code_execution) priced from the TYPED Category plus a STRUCTURED kernel signal.
	switch strings.ToLower(strings.TrimSpace(row.Category)) {
	case "information_disclosure":
		if appleCVERowIsKernel(row) {
			return learning.PayoutKASLRDefeat // kernel info-leak = KASLR defeat / chain component
		}
		return learning.PayoutFloor // userspace info-leak without sensitive data
	case "memory_corruption":
		if appleCVERowIsKernel(row) {
			return learning.PayoutSandboxToKernel // kernel memory corruption (code-exec potential)
		}
		return learning.PayoutSandboxToData // userspace memory corruption (RCE potential, A-tier)
	case "remote_code_execution":
		if appleCVERowIsKernel(row) {
			return learning.PayoutBrowserKernel // remote / browser -> kernel
		}
		return learning.PayoutSandboxToData // WebContent / userspace RCE
	}
	return learning.PayoutFloor // unclassified advisory
}

// appleCVERowIsKernel reports a kernel-domain advisory row from STRUCTURED signals: a kernel/xnu
// Component, a target image that is a kext / IOKit / driver / filesystem bundle, or a typed VulnClass
// that names the kernel. Used only to disambiguate the advisory categories the class table omits.
func appleCVERowIsKernel(row intelligence.AppleCVEMatrixRow) bool {
	switch strings.ToLower(strings.TrimSpace(row.Component)) {
	case "kernel", "xnu", "kernel_task":
		return true
	}
	for _, img := range row.TargetImages {
		l := strings.ToLower(img)
		if strings.Contains(l, ".kext") || strings.Contains(l, "com.apple.iokit.") ||
			strings.Contains(l, "com.apple.driver.") || strings.Contains(l, "com.apple.filesystems.") {
			return true
		}
	}
	return strings.Contains(strings.ToLower(row.VulnClass), "kernel")
}

// appleCVESkill prefers the row's STRUCTURED skill route; the keyword router is the fallback
// for rows that predate the field.
func appleCVESkill(row intelligence.AppleCVEMatrixRow) string {
	if skill := strings.TrimSpace(row.Skill); skill != "" {
		return skill
	}
	return appleCVESkillFromText(row)
}

func appleCVESkillFromText(row intelligence.AppleCVEMatrixRow) string {
	low := strings.ToLower(strings.Join(append([]string{row.Component, row.Category, row.VulnClass, row.Impact, row.Description, row.DiffEvidence}, row.TargetImages...), " "))
	if appleCVELocalAppPrivacyBroker(row) {
		if strings.Contains(strings.ToLower(row.VulnClass), "authorization") || containsAny(low, "authorization issue", "authentication") {
			return "auth-bypass"
		}
		return "sandbox-tcc-bypass"
	}
	switch {
	case containsAny(low, "webkit", "javascriptcore", "safari"):
		return "browser-sandbox-chain"
	case containsAny(low, "imageio", "heif", "jpeg", "png", "image"):
		return "image-codec-overflow"
	case containsAny(low, "wi-fi", "awdl", "bluetooth", "airdrop", "sharingd", "wireless"):
		return "device-served-parser"
	case containsAny(low, "cd9660", "hfs", "msdos", "exfat", "udf", "webdav", "afpfs", "smb", "filesystem"):
		return "filesystem-kext"
	case appleCVEKernelInfoLeakRow(row):
		return "info-leak-aslr"
	case strings.Contains(strings.ToLower(row.VulnClass), "auth bypass"):
		return "auth-bypass"
	case containsAny(low, "kernel", "iokit"):
		return "kernel-groom-matrix"
	case containsAny(low, "maps", "mapkit", "geoservices"):
		return "app-bundle-sandbox-escape"
	case containsAny(low, "sandbox", "tcc", "path", "file"):
		return "sandbox-tcc-bypass"
	default:
		return "lead-brainstorm"
	}
}

// appleCVEKernelInfoLeakRow routes a kernel-side information-disclosure row to the
// uninitialized-read / KASLR methodology. It keys off the TYPED category enum that
// classifyAppleCVE produces plus a kernel signal, not off a second free-text conjunct.
//
// The previous arm required BOTH Category to contain "information_disclosure" AND VulnClass to
// contain the literal "kernel memory disclosure". Whenever either string drifted, the row fell
// through to the generic containsAny(low, "kernel", "iokit") arm below and loaded
// kernel-groom-matrix -- a zone-lifetime/PAC methodology with no uninitialized-read census -- for
// a bug whose class-correct skill is info-leak-aslr. Measured on CVE-2026-84622, where an adjective
// Apple interposed in the impact sentence broke the classifier and then both conjuncts here.
//
// Component-specific arms (WebKit, ImageIO, wireless, filesystem) are evaluated BEFORE this one,
// so a kernel info-leak reached through one of those parsers keeps its parser skill.
func appleCVEKernelInfoLeakRow(row intelligence.AppleCVEMatrixRow) bool {
	if strings.TrimSpace(strings.ToLower(row.Category)) != "information_disclosure" {
		return false
	}
	if strings.Contains(strings.ToLower(row.VulnClass), "kernel memory disclosure") {
		return true
	}
	return containsAny(strings.ToLower(strings.Join([]string{row.Component, row.VulnClass, row.Impact}, " ")),
		"kernel", "iokit", "kext", "xnu")
}

func appleCVELocalAppPrivacyBroker(row intelligence.AppleCVEMatrixRow) bool {
	if strings.TrimSpace(row.Category) != "privacy_bypass" {
		return false
	}
	component := strings.ToLower(strings.TrimSpace(row.Component))
	if containsAny(component, "webkit", "javascriptcore", "webrtc", "web extensions") {
		return false
	}
	low := strings.ToLower(strings.Join([]string{row.Component, row.VulnClass, row.Impact, row.Description}, " "))
	return containsAny(low, "an app may", "application may", "malicious app", "local attacker") &&
		containsAny(low, "sensitive user data", "user-sensitive data", "protected data", "data protection", "authorization", "privacy", "tcc", "keychain")
}

func appleCVEWhy(row intelligence.AppleCVEMatrixRow, kind string) string {
	bugs := strings.Join(row.BugzillaIDs, ",")
	images := strings.Join(row.TargetImages, ",")
	priority := appleCVEQueuePriorityTextForKind(row, kind)
	vulnLookup := appleCVEVulnLookupWhySuffix(row)
	switch kind {
	case yieldQueueKindCVEMissReview:
		return fmt.Sprintf("Published Apple CVE requires retrospective: %s %s %s %s%s; ask why APPLEWORM missed it and land source/skill/intel/coverage fix before closing", row.ReleaseName, row.Component, row.VulnClass, priority, vulnLookup)
	case yieldQueueKindVariantDiff:
		return fmt.Sprintf("Apple CVE still needs variant diff: %s %s %s %s%s bugs=%s images=%s", row.ReleaseName, row.Component, row.VulnClass, priority, vulnLookup, bugs, images)
	case yieldQueueKindVariantTriage:
		return fmt.Sprintf("Apple CVE diff artifact needs exploitability triage: %s %s %s %s%s evidence=%s bugs=%s images=%s", row.ReleaseName, row.Component, row.VulnClass, priority, vulnLookup, row.DiffEvidence, bugs, images)
	case yieldQueueKindVariantMutation:
		return fmt.Sprintf("Apple CVE runtime artifact needs one bounded mutation: %s %s %s %s%s bugs=%s images=%s", row.ReleaseName, row.Component, row.VulnClass, priority, vulnLookup, bugs, images)
	case yieldQueueKindVariantMap:
		return fmt.Sprintf("Apple CVE is unmapped high-priority backlog: %s %s %s %s%s; map component to concrete binary before more chain work", row.ReleaseName, row.Component, row.VulnClass, priority, vulnLookup)
	default:
		return fmt.Sprintf("Apple CVE variant lane: %s %s %s%s", row.Component, row.VulnClass, priority, vulnLookup)
	}
}

func appleCVEQueuePriorityText(row intelligence.AppleCVEMatrixRow) string {
	return appleCVEQueuePriorityTextForKind(row, "")
}

func appleCVEQueuePriorityTextForKind(row intelligence.AppleCVEMatrixRow, kind string) string {
	parts := []string{fmt.Sprintf("priority=%.0f", row.Priority)}
	if row.CVSSScore > 0 {
		parts = append(parts, fmt.Sprintf("cvss=%.1f", row.CVSSScore))
	}
	if boost := intelligence.AppleCVEVulnLookupPriorityBoost(row); boost > 0 {
		parts = append(parts, fmt.Sprintf("vulnlookup_boost=%d", boost))
	}
	if boost := appleCVEPublicResearchYieldBoost(row, kind); boost > 0 {
		parts = append(parts, fmt.Sprintf("public_research_boost=%d", boost))
	}
	return strings.Join(parts, " ")
}

func appleCVEVulnLookupWhySuffix(row intelligence.AppleCVEMatrixRow) string {
	var parts []string
	if intelligence.AppleCVEVulnLookupPriorityBoost(row) > 0 {
		parts = append(parts, "vulnlookup=["+appleCVEVulnLookupSignalText(row)+"]")
	}
	if intelligence.AppleCVEPublicResearchPriorityBoost(row) > 0 {
		parts = append(parts, "public_research=["+appleCVEPublicResearchSignalText(row)+"]")
	}
	if len(parts) == 0 {
		return ""
	}
	return " " + strings.Join(parts, " ")
}

func appleCVEVulnLookupSignalText(row intelligence.AppleCVEMatrixRow) string {
	e := row.VulnLookup
	if e == nil {
		return ""
	}
	var parts []string
	if e.KEVCount > 0 {
		parts = append(parts, fmt.Sprintf("kev=%d", e.KEVCount))
	}
	if e.SightingCount > 0 {
		parts = append(parts, fmt.Sprintf("sightings=%d", e.SightingCount))
	}
	if e.BundleCount > 0 {
		parts = append(parts, fmt.Sprintf("bundles=%d", e.BundleCount))
	}
	if e.CommentCount > 0 {
		parts = append(parts, fmt.Sprintf("comments=%d", e.CommentCount))
	}
	if e.ExternalCVSSScore > 0 {
		parts = append(parts, fmt.Sprintf("external_cvss=%.1f", e.ExternalCVSSScore))
	}
	if len(e.ExternalCWEs) > 0 {
		parts = append(parts, "cwes="+strings.Join(limitStrings(e.ExternalCWEs, 4), ","))
	}
	if e.EPSSScore > 0 {
		parts = append(parts, fmt.Sprintf("epss=%.5f", e.EPSSScore))
	}
	if e.EPSSPercentile > 0 {
		parts = append(parts, fmt.Sprintf("epss_pct=%.3f", e.EPSSPercentile))
	}
	if len(parts) == 0 && strings.TrimSpace(e.FetchedAt) != "" {
		parts = append(parts, "fetched="+strings.TrimSpace(e.FetchedAt))
	}
	return strings.Join(parts, " ")
}

func appleCVEPublicResearchSignalText(row intelligence.AppleCVEMatrixRow) string {
	r := row.PublicResearch
	if r == nil {
		return ""
	}
	var parts []string
	if r.StrongPOCCount > 0 {
		parts = append(parts, fmt.Sprintf("strong_poc=%d", r.StrongPOCCount))
	} else if r.POCCount > 0 {
		parts = append(parts, fmt.Sprintf("poc=%d", r.POCCount))
	}
	if r.WriteupCount > 0 {
		parts = append(parts, fmt.Sprintf("writeup=%d", r.WriteupCount))
	}
	if r.SlidesCount > 0 {
		parts = append(parts, fmt.Sprintf("slides=%d", r.SlidesCount))
	}
	if r.SuspiciousCount > 0 {
		parts = append(parts, fmt.Sprintf("suspicious=%d", r.SuspiciousCount))
	}
	if len(r.Links) > 0 {
		parts = append(parts, "url="+r.Links[0].URL)
	}
	if len(parts) == 0 && strings.TrimSpace(r.FetchedAt) != "" {
		parts = append(parts, "fetched="+strings.TrimSpace(r.FetchedAt))
	}
	return strings.Join(parts, " ")
}

func yieldNextFromFeedback(options ...yieldNextOptions) []yieldNextItem {
	var opts yieldNextOptions
	if len(options) > 0 {
		opts = options[0]
	}
	opts = opts.withLedgers()
	longStats := feedbackStatsFromYieldRecords(opts.feedback, feedbackInfraLongWindow)
	if longStats.Observations < feedbackInfraMinObservations || longStats.TransientInfraRate < feedbackInfraWatchThreshold {
		return nil
	}
	freshStats := feedbackStatsFromYieldRecords(opts.feedback, feedbackInfraFreshWindow)
	kind := "infra-watch"
	priority := 65 + int(longStats.TransientInfraRate*40)
	why := fmt.Sprintf("historical transient-infra %.0f%% (%d/%d observations over last %d records); fresh window %.0f%% (%d/%d over last %d records); inspect top recurring signatures before treating this as a hunting wall",
		longStats.TransientInfraRate*100, longStats.TransientInfra, longStats.Observations, feedbackInfraLongWindow,
		freshStats.TransientInfraRate*100, freshStats.TransientInfra, freshStats.Observations, feedbackInfraFreshWindow)
	freshDominates := freshStats.Observations >= feedbackInfraFreshObservations && freshStats.TransientInfraRate >= feedbackInfraBlockThreshold
	sustainedFresh := freshStats.Observations >= feedbackInfraFreshObservations &&
		longStats.TransientInfraRate >= feedbackInfraSustainedThreshold &&
		freshStats.TransientInfraRate >= feedbackInfraSustainedFreshThreshold
	if freshDominates || sustainedFresh {
		kind = "infra-blocker"
		rate := freshStats.TransientInfraRate
		if longStats.TransientInfraRate > rate {
			rate = longStats.TransientInfraRate
		}
		priority = 90 + int(rate*60)
		if sustainedFresh && !freshDominates && priority < 112 {
			priority = 112
		}
		why = fmt.Sprintf("fresh transient-infra %.0f%% (%d/%d observations over last %d records); historical %.0f%% (%d/%d over last %d records); fix top recurring infra signatures before deeper hunting on affected leads",
			freshStats.TransientInfraRate*100, freshStats.TransientInfra, freshStats.Observations, feedbackInfraFreshWindow,
			longStats.TransientInfraRate*100, longStats.TransientInfra, longStats.Observations, feedbackInfraLongWindow)
		if sustainedFresh && !freshDominates {
			why += "; sustained fresh infra skew exceeded 30% while historical exceeded 35%, so do not bury this behind broad chain work"
		}
	}
	return []yieldNextItem{{
		Kind:             kind,
		Priority:         priority,
		LeadKey:          "feedback-transient-infra",
		Skill:            "feedback-loop-optimizer",
		NextCommand:      fmt.Sprintf("./bin/appleworm-mem feedback summary -n %d && python3 scripts/top-recurring-errors.py 20", feedbackInfraFreshWindow),
		Why:              why,
		RequiredArtifact: "tooling/cache/oracle fix plus follow-up fresh feedback summary showing retry-later/transient-infra no longer dominates recent observations",
		RejectIf:         "aggregate historical transient-infra percentage is treated as a hardware or target wall without a fresh recurring signature",
	}}
}

func feedbackStatsFromYieldRecords(records []learning.FeedbackRecord, limit int) learning.FeedbackStats {
	if limit > 0 && len(records) > limit {
		records = records[len(records)-limit:]
	}
	stats := learning.FeedbackStats{}
	for _, record := range records {
		if !strings.EqualFold(strings.TrimSpace(record.Kind), "observation") {
			continue
		}
		stats.Observations++
		if strings.EqualFold(strings.TrimSpace(record.FailureClass), "transient-infra") &&
			learning.FeedbackObservationCountsForInfraSkew(record) {
			stats.TransientInfra++
		}
	}
	if stats.Observations > 0 {
		stats.TransientInfraRate = float64(stats.TransientInfra) / float64(stats.Observations)
	}
	return stats
}

func yieldNextFromChain(opts yieldNextOptions) []yieldNextItem {
	opts = opts.withLedgers()
	lanes, _ := loadAppleYieldLanes(appleYieldLanesPath())
	feedbackRecords := opts.feedback
	terminalFeedbackRecords := opts.bountyFeedback
	if len(terminalFeedbackRecords) == 0 {
		terminalFeedbackRecords = feedbackRecords
	}
	outcomeEvents := opts.outcomes
	packageIndex := loadPackageStageStatusIndex(opts.PackageRoot)
	var items []yieldNextItem
	var activeNodes []chainNode
	mutateChainGraph(func(graph *chainGraph) bool {
		graphChanged := backfillChainGraphWithOptions(graph, opts) > 0
		activeNodes = make([]chainNode, 0, len(graph.Nodes))
		for i := range graph.Nodes {
			node := graph.Nodes[i]
			if strings.ToLower(strings.TrimSpace(node.Status)) != "open" {
				continue
			}
			// Infrastructure and feedback-loop nodes have their own typed queue producers.
			// Admitting them to the vulnerability node set lets the generic stale-stage
			// projection assign stock-target artifacts and vulnerability skills to loop
			// maintenance placeholders, which can then outrank real hunt work in tactics.
			if chainNodeIsInfrastructure(node) {
				continue
			}
			if chainNodeHasTerminalSuppression(node, terminalFeedbackRecords) {
				continue
			}
			// A newer, exact-lead package handoff is a stage transition, not another
			// hunt attempt. Preserve the historical graph node for provenance while
			// leaving subsequent work to the package-state producers.
			if chainNodeHasSatisfiedPackageHandoff(node, terminalFeedbackRecords) {
				continue
			}
			if reason, ok := chainNodeKnownWallWithOptions(node, opts); ok {
				graph.Nodes[i].Status = "walled"
				graph.Nodes[i].NextUpgrade = reason
				graph.Nodes[i].UpdatedAt = time.Now().UTC().Format(time.RFC3339)
				graphChanged = true
				items = append(items, yieldNextItem{
					Kind:             "known-wall",
					Priority:         65,
					LeadKey:          node.LeadKey,
					Stage:            node.Stage,
					Skill:            "known-walls",
					NextCommand:      fmt.Sprintf("./bin/appleworm-mem chain record -lead %s -stage %s -next %s -status walled", shellQuote(node.LeadKey), shellQuote(node.Stage), shellQuote(reason)),
					Why:              reason,
					RequiredArtifact: "tier-changing new evidence before this surface can re-enter the queue",
					RejectIf:         "same submitted/dead or metadata-only claim is packaged or re-hunted",
				})
				continue
			}
			// Admission rows are pre-primitive contracts, not package upgrades. A fuzzy
			// package identity match (for example nehelper CacheManager versus
			// AssetCacheManagerService) must not erase a newly admitted Apple boundary.
			// Exact terminal feedback and satisfied package handoffs above still close
			// the same lead when its lifecycle genuinely advances.
			if !chainNodeIsRunnableAdmission(node) && packageIndex.Suppresses(node) {
				continue
			}
			activeNodes = append(activeNodes, node)
		}
		return graphChanged
	})
	conversionNodes := make([]chainNode, 0, len(activeNodes))
	openEscalations := opts.openEscalations
	for _, node := range activeNodes {
		if chainNodeIsRunnableAdmission(node) {
			if chainAdmissionSupersededByEscalation(node, openEscalations) {
				continue
			}
			stats := chainCompositionAdvisoryStats(chainComposition{
				LeadKey:         node.LeadKey,
				Surface:         node.Surface,
				Strategy:        node.Strategy,
				FAR:             node.FAR,
				Stage:           node.Stage,
				CurrentTier:     node.CurrentTier,
				TargetTier:      node.TargetTier,
				CurrentArtifact: node.Artifact,
			}, feedbackRecords, outcomeEvents, "", false)
			item := yieldNextItem{
				Kind:             yieldQueueKindChainAdmission,
				Priority:         175 + rewardPriority(node.RewardCeiling) + tierPriority(node.TargetTier),
				LeadKey:          node.LeadKey,
				Stage:            node.Stage,
				RewardCeilingUSD: node.RewardCeiling,
				NextCommand:      node.NextUpgrade,
				Why:              fmt.Sprintf("open admission contract for %s retains a concrete first verification command", node.Surface),
				RequiredArtifact: "distinct Apple victim runtime artifact or a typed pre-target blocker that changes this admission contract",
				RejectIf:         "generic brainstorming, same-process proof, or prose-only disposition without running the retained first verification command",
			}
			chainApplyAdvisoryToItem(&item, stats)
			items = append(items, item)
			continue
		}
		conversionNodes = append(conversionNodes, node)
	}
	items = append(items, combinedVicinityItems(conversionNodes, feedbackRecords, terminalFeedbackRecords)...)

	if lanes != nil {
		chainRows := composeChainNodesWithOptions(conversionNodes, lanes.Lanes, 0, opts)
		laneResourceFeedback := opts.bountyFeedback
		if len(laneResourceFeedback) == 0 {
			laneResourceFeedback = feedbackRecords
		}
		chainRows = slices.DeleteFunc(chainRows, func(row chainComposition) bool {
			return leadAwaitingResourceDeltaForStage(row.LeadKey, yieldQueueKindChainUpgrade, laneResourceFeedback)
		})
		// One row per lead: routing-prefix twins of the same lead must not each lease a chain upgrade.
		chainRows = dedupeChainRowsByRoutingIdentity(chainRows)
		// A typed lane-satisfied observation (lead + lane + clean artifact + convert/package) retires that lane for that lead.
		chainRows = slices.DeleteFunc(chainRows, func(row chainComposition) bool {
			return chainLaneSatisfiedByFeedback(row.LeadKey, row.RecommendedLane, feedbackRecords)
		})
		laneClusterItems, clusteredLanes := chainLaneClusterItems(chainRows, laneResourceFeedback, feedbackRecords, outcomeEvents)
		items = append(items, laneClusterItems...)
		for _, row := range chainRows {
			priority := 95 + rewardPriority(row.RewardCeilingUSD) + tierPriority(row.TargetTier)
			why := fmt.Sprintf("%s artifact can move from tier %s to %s via %s", row.CurrentArtifact, row.CurrentTier, row.TargetTier, row.RecommendedLane)
			nextCommand := fmt.Sprintf("./bin/appleworm-mem yield-plan harness -lane %s", shellQuote(row.RecommendedLane))
			status := ""
			statusNote := ""
			blockerClass := ""
			nextCommandPivot := false
			if ev, consecutive, ok := recentNoProgressChainAttemptFromEvents(row, outcomeEvents); ok {
				priority -= 45 * min(consecutive, 3)
				why = fmt.Sprintf("%s; recent %s outcome already tried this lead, rotate to another conversion path unless new method", why, ev.Outcome)
				if consecutive >= 3 {
					status = "cooled-no-progress"
					statusNote = fmt.Sprintf("%d consecutive terminal no-progress outcomes on this lead; requires a structured progress outcome before re-lease", consecutive)
					blockerClass = "method-rotation"
				}
			}
			requiredArtifact := firstNonEmpty(row.MissingArtifacts, "higher-tier Gate-0 artifact for the recommended lane")
			rejectIf := "same low-tier artifact is packaged without the printed missing artifact"
			if reason, class, ok := recentNoProgressLaneAttemptClassFromRecords(row.RecommendedLane, feedbackRecords, outcomeEvents); ok {
				nextCommand = fmt.Sprintf("./bin/appleworm-mem workspace -lead %s -json && ./bin/appleworm-mem chain compose -json -n 12", shellQuote(row.LeadKey))
				nextCommandPivot = true
				item := &yieldNextItem{
					Why:              why,
					RequiredArtifact: requiredArtifact,
					RejectIf:         rejectIf,
				}
				applyChainLaneNoProgressGate(item, row.RecommendedLane, reason, class)
				priority += item.Priority // applyChainLaneNoProgressGate subtracts from a zero-priority dummy
				status = item.Status
				statusNote = item.StatusNote
				why = item.Why
				requiredArtifact = item.RequiredArtifact
				rejectIf = item.RejectIf
				blockerClass = item.BlockerClass
				if item.HardwareGated {
					row.HardwareGated = true
				}
			}
			if clusteredLanes[row.RecommendedLane] {
				priority -= 45
				status = "routed-lane-cluster"
				statusNote = "covered by chain-lane-cluster:" + row.RecommendedLane + "; lease the cluster row before child rows"
				why = fmt.Sprintf("%s; routed through chain-lane-cluster:%s so one lane preflight handles sibling rows first", why, row.RecommendedLane)
			}
			stats := chainCompositionAdvisoryStats(row, feedbackRecords, outcomeEvents, status, row.HardwareGated)
			item := yieldNextItem{
				Kind:             yieldQueueKindChainUpgrade,
				HardwareGated:    row.HardwareGated,
				Priority:         priority,
				LeadKey:          row.LeadKey,
				Stage:            row.Stage,
				RewardCeilingUSD: row.RewardCeilingUSD,
				Skill:            row.Skill,
				NextCommand:      nextCommand,
				NextCommandPivot: nextCommandPivot,
				Why:              why,
				RequiredArtifact: requiredArtifact,
				RejectIf:         rejectIf,
				Status:           status,
				StatusNote:       statusNote,
				BlockerClass:     blockerClass,
			}
			chainApplyAdvisoryToItem(&item, stats)
			items = append(items, item)
		}
	}

	for _, node := range conversionNodes {
		stageText, updatedRaw, updated := staleExploitStageInputs(node, openEscalations)
		stage := exploitStagePlanForText(stageText, node.LeadKey, updatedRaw, updated, opts.StaleDays)
		if !stage.Stale {
			continue
		}
		priority := 85 + rewardPriority(maxInt(stage.RewardCeilingUSD, node.RewardCeiling)) + stage.Score
		why := stage.StaleReason
		nextCommand := fmt.Sprintf("./bin/appleworm-mem yield-plan stage -text %s", shellQuote(strings.Join([]string{node.LeadKey, node.Surface, node.Stage, node.Artifact}, " ")))
		status := ""
		statusNote := ""
		blockerClass := ""
		nextCommandPivot := false
		if reason, ok := recentNoProgressLeadAttemptFromRecords(node, feedbackRecords, outcomeEvents); ok {
			priority -= 45
			why = fmt.Sprintf("%s; recent %s already tried this lead, rotate to another stage or host unless new method", why, reason)
		}
		// A stale row whose LANE has repeated no-progress feedback must carry the same lane-cooled
		// annotation the chain-upgrade path emits — otherwise a blocked lane keeps surfacing stale rows
		// with no "prefer another lane" signal, and the hunter re-hammers it.
		requiredArtifact := firstNonEmpty(stage.RequiredEvidence, "stage-advancing runtime artifact")
		rejectIf := "the next run repeats the same primitive without Target Flag/control/delivery progress"
		hardwareGated := false
		if reason, class, ok := recentNoProgressLaneAttemptClassFromRecords(node.Strategy, feedbackRecords, outcomeEvents); ok {
			nextCommand = fmt.Sprintf("./bin/appleworm-mem workspace -lead %s -json && ./bin/appleworm-mem chain compose -json -n 12", shellQuote(node.LeadKey))
			nextCommandPivot = true
			item := &yieldNextItem{
				Why:              why,
				RequiredArtifact: requiredArtifact,
				RejectIf:         rejectIf,
			}
			applyChainLaneNoProgressGate(item, node.Strategy, reason, class)
			priority += item.Priority
			status = item.Status
			statusNote = item.StatusNote
			why = item.Why
			requiredArtifact = item.RequiredArtifact
			rejectIf = item.RejectIf
			hardwareGated = item.HardwareGated
			blockerClass = item.BlockerClass
		}
		stats := chainCompositionAdvisoryStats(chainComposition{
			LeadKey:         node.LeadKey,
			Surface:         node.Surface,
			Strategy:        node.Strategy,
			FAR:             node.FAR,
			Stage:           stage.Stage,
			CurrentTier:     node.CurrentTier,
			TargetTier:      node.TargetTier,
			CurrentArtifact: node.Artifact,
		}, feedbackRecords, outcomeEvents, status, hardwareGated)
		item := yieldNextItem{
			Kind:             yieldQueueKindStaleStage,
			HardwareGated:    hardwareGated,
			Priority:         priority,
			LeadKey:          node.LeadKey,
			Stage:            stage.Stage,
			RewardCeilingUSD: maxInt(stage.RewardCeilingUSD, node.RewardCeiling),
			Skill:            skillForNextStage(stage.NextStage),
			NextCommand:      nextCommand,
			NextCommandPivot: nextCommandPivot,
			Why:              why,
			RequiredArtifact: requiredArtifact,
			RejectIf:         rejectIf,
			Status:           status,
			StatusNote:       statusNote,
			BlockerClass:     blockerClass,
		}
		chainApplyAdvisoryToItem(&item, stats)
		items = append(items, item)
	}
	return items
}

func chainNodeIsRunnableAdmission(node chainNode) bool {
	return strings.EqualFold(strings.TrimSpace(node.Stage), "admission") &&
		strings.TrimSpace(node.NextUpgrade) != ""
}

func chainAdmissionSupersededByEscalation(node chainNode, openEscalations []learning.Escalation) bool {
	e, ok := chainAdmissionMatchingEscalation(node, openEscalations)
	if !ok {
		return false
	}
	switch e.Stage {
	case learning.StageBoundary, learning.StagePrimitive, learning.StageArtifact, learning.StageControl, learning.StageFlag, learning.StagePC, learning.StageRCE:
		return true
	default:
		return false
	}
}

func chainAdmissionMatchingEscalation(node chainNode, openEscalations []learning.Escalation) (learning.Escalation, bool) {
	wantLead := strings.TrimSpace(node.LeadKey)
	if wantLead == "" {
		return learning.Escalation{}, false
	}
	for _, e := range openEscalations {
		if strings.TrimSpace(e.LeadKey) == wantLead {
			return e, true
		}
	}
	return learning.Escalation{}, false
}

func yieldNextCompactDuration(seconds int64) string {
	if seconds < 0 {
		seconds = 0
	}
	d := time.Duration(seconds) * time.Second
	if d >= time.Hour {
		h := int(d.Round(time.Minute) / time.Hour)
		m := int((d.Round(time.Minute) % time.Hour) / time.Minute)
		if m == 0 {
			return fmt.Sprintf("%dh", h)
		}
		return fmt.Sprintf("%dh%02dm", h, m)
	}
	if d >= time.Minute {
		return fmt.Sprintf("%dm", int(d.Round(time.Second)/time.Minute))
	}
	return fmt.Sprintf("%ds", int(d/time.Second))
}

func chainNodeHasTerminalSuppression(node chainNode, records []learning.FeedbackRecord) bool {
	want := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(node.LeadKey)), "yield:")
	if want == "" {
		return false
	}
	updated, _ := time.Parse(time.RFC3339, strings.TrimSpace(node.UpdatedAt))
	scoped := feedbackRecordsForLeads(records, want)
	for i := len(scoped) - 1; i >= 0; i-- {
		record := scoped[i]
		if !strings.EqualFold(strings.TrimSpace(record.Kind), "observation") || bountyFeedbackWatchdogOnlyNoOutcome(record) {
			continue
		}
		got := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(record.Lead)), "yield:")
		if got != want {
			continue
		}
		if !updated.IsZero() && record.Unix <= updated.Unix() {
			continue
		}
		if !strings.EqualFold(strings.TrimSpace(record.FailureClass), "none") || !strings.EqualFold(strings.TrimSpace(record.NextAction), "suppress") {
			return false
		}
		switch strings.ToLower(strings.TrimSpace(record.Outcome)) {
		case "parsed", "leaked", "crashed", "flagged", "rejected", "wall", "quarantined":
		default:
			return false
		}
		artifact := strings.TrimSpace(record.Artifact)
		return artifact != "" && !strings.EqualFold(artifact, "NONE") && chainEvidencePathExists(artifact)
	}
	return false
}

func chainNodeHasSatisfiedPackageHandoff(node chainNode, records []learning.FeedbackRecord) bool {
	lead := strings.ToLower(strings.TrimSpace(node.LeadKey))
	if lead == "" {
		return false
	}
	updated, _ := time.Parse(time.RFC3339, strings.TrimSpace(node.UpdatedAt))
	for i := len(records) - 1; i >= 0; i-- {
		record := records[i]
		if !strings.EqualFold(strings.TrimSpace(record.Kind), "observation") ||
			strings.ToLower(strings.TrimSpace(record.Lead)) != lead {
			continue
		}
		if !updated.IsZero() && record.Unix <= updated.Unix() {
			continue
		}
		if !strings.EqualFold(strings.TrimSpace(record.FailureClass), "none") ||
			!strings.EqualFold(strings.TrimSpace(record.NextAction), "package") {
			return false
		}
		switch strings.ToLower(strings.TrimSpace(record.Outcome)) {
		case "parsed", "leaked", "crashed", "flagged":
		default:
			return false
		}
		artifact := strings.TrimSpace(record.Artifact)
		return artifact != "" && !strings.EqualFold(artifact, "NONE") && chainEvidencePathExists(artifact)
	}
	return false
}

type chainAdvisoryStats struct {
	ChainProbability float64
	ConfirmationDebt int
}

const chainConfirmationTargetRoles = 3

func chainCompositionAdvisoryStats(row chainComposition, feedbackRecords []learning.FeedbackRecord, outcomeEvents []learning.OutcomeEvent, status string, hardwareGated bool) chainAdvisoryStats {
	totalSteps := 3
	confirmedSteps := chainConfirmedStepFloor(row.Stage)
	if chainCurrentArtifactPresent(row.CurrentArtifact) {
		confirmedSteps = maxInt(confirmedSteps, 1)
	}
	roles := chainConfirmationRolesForComposition(row, feedbackRecords, outcomeEvents)
	if roles["reachability-checker"] {
		confirmedSteps = maxInt(confirmedSteps, 1)
	}
	if roles["dataflow-checker"] {
		confirmedSteps = maxInt(confirmedSteps, 2)
	}
	if roles["gate0-checker"] {
		confirmedSteps = maxInt(confirmedSteps, 3)
	}
	confirmedSteps = minInt(totalSteps, confirmedSteps)
	blockerProbability := chainBlockerProbability(status, hardwareGated)
	probability := chainClampProbability((float64(confirmedSteps) / float64(totalSteps)) * (1 - blockerProbability))
	debt := maxInt(0, chainConfirmationTargetRoles-len(roles))
	return chainAdvisoryStats{ChainProbability: probability, ConfirmationDebt: debt}
}

func chainBridgeAdvisoryStats(bridge chainBridge, records []learning.FeedbackRecord) chainAdvisoryStats {
	roles := chainConfirmationRolesForLead(bridge.BridgeKey, records, nil)
	probability := chainClampProbability(float64(bridge.Confidence) / 100)
	if probability == 0 && len(roles) > 0 {
		probability = chainClampProbability(float64(len(roles)) / chainConfirmationTargetRoles)
	}
	return chainAdvisoryStats{
		ChainProbability: probability,
		ConfirmationDebt: maxInt(0, chainConfirmationTargetRoles-len(roles)),
	}
}

func chainClusterAdvisoryStats(rows []chainComposition) chainAdvisoryStats {
	bestProbability := 0.0
	bestDebt := chainConfirmationTargetRoles
	for _, row := range rows {
		if row.ChainProbability > bestProbability {
			bestProbability = row.ChainProbability
		}
		if row.ConfirmationDebt < bestDebt {
			bestDebt = row.ConfirmationDebt
		}
	}
	if len(rows) == 0 {
		bestDebt = 0
	}
	return chainAdvisoryStats{ChainProbability: bestProbability, ConfirmationDebt: bestDebt}
}

func chainApplyAdvisoryToItem(item *yieldNextItem, stats chainAdvisoryStats) {
	if item == nil {
		return
	}
	item.ChainProbability = chainClampProbability(stats.ChainProbability)
	item.ConfirmationDebt = maxInt(0, stats.ConfirmationDebt)
}

func chainConfirmedStepFloor(stage string) int {
	switch normalizeBountyAttemptState(stage) {
	case "target-flag", "target-flag-captured", "flag", "flag-captured", "pc-control", "pac-control", "rce", "submit-ready":
		return 3
	case "gate0-artifact", "distinct-victim-artifact", "side-effect", "sandbox-foothold", "kernel-primitive", "controlled-primitive", "browser-primitive":
		return 2
	case "primitive", "primitive-captured", "race-primitive", "parser-primitive", "runtime-artifact":
		return 1
	default:
		return 0
	}
}

func chainCurrentArtifactPresent(artifact string) bool {
	switch strings.ToLower(strings.TrimSpace(artifact)) {
	case "", "hold", "none", "n/a", "na", "pending", "todo":
		return false
	default:
		return true
	}
}

func chainBlockerProbability(status string, hardwareGated bool) float64 {
	if hardwareGated {
		return 0.70
	}
	switch normalizeBountyAttemptState(status) {
	case "prerequisite-gated", "verification-lab-blocked", "producer-materialization-required":
		return 0.65
	case "routed-no-progress", "cooled-no-progress", "cooldown":
		return 0.40
	case "build-frozen-wall":
		return 0.95
	default:
		return 0
	}
}

func chainConfirmationRolesForComposition(row chainComposition, records []learning.FeedbackRecord, outcomes []learning.OutcomeEvent) map[string]bool {
	roles := map[string]bool{}
	actionByID := map[string]learning.FeedbackRecord{}
	for _, record := range records {
		if strings.EqualFold(strings.TrimSpace(record.Kind), "action") && strings.TrimSpace(record.ID) != "" {
			actionByID[strings.TrimSpace(record.ID)] = record
		}
	}
	for _, record := range records {
		if !strings.EqualFold(strings.TrimSpace(record.Kind), "observation") || !chainFeedbackMatchesCompositionIdentity(row, record) {
			continue
		}
		if !strings.EqualFold(strings.TrimSpace(record.FailureClass), "none") {
			continue
		}
		action := actionByID[strings.TrimSpace(record.ID)]
		for role := range chainFeedbackConfirmationRoles(record, action) {
			roles[role] = true
		}
	}
	for _, event := range outcomes {
		if !chainAttemptMatchesComposition(row, event) {
			continue
		}
		for role := range chainOutcomeConfirmationRoles(event) {
			roles[role] = true
		}
	}
	return roles
}

func chainConfirmationRolesForLead(lead string, records []learning.FeedbackRecord, outcomes []learning.OutcomeEvent) map[string]bool {
	roles := map[string]bool{}
	actionByID := map[string]learning.FeedbackRecord{}
	for _, record := range records {
		if strings.EqualFold(strings.TrimSpace(record.Kind), "action") && strings.TrimSpace(record.ID) != "" {
			actionByID[strings.TrimSpace(record.ID)] = record
		}
	}
	for _, record := range records {
		if !strings.EqualFold(strings.TrimSpace(record.Kind), "observation") || !feedbackRecordMatchesLeadIdentity(lead, record.Lead) {
			continue
		}
		if !strings.EqualFold(strings.TrimSpace(record.FailureClass), "none") {
			continue
		}
		action := actionByID[strings.TrimSpace(record.ID)]
		for role := range chainFeedbackConfirmationRoles(record, action) {
			roles[role] = true
		}
	}
	for _, event := range outcomes {
		if !feedbackRecordMatchesLeadIdentity(lead, event.Lead) {
			continue
		}
		for role := range chainOutcomeConfirmationRoles(event) {
			roles[role] = true
		}
	}
	return roles
}

func chainFeedbackMatchesCompositionIdentity(row chainComposition, record learning.FeedbackRecord) bool {
	return feedbackRecordMatchesLeadIdentity(row.LeadKey, record.Lead)
}

func feedbackRecordMatchesLeadIdentity(want, got string) bool {
	want = strings.TrimPrefix(strings.ToLower(strings.TrimSpace(want)), "yield:")
	got = strings.TrimPrefix(strings.ToLower(strings.TrimSpace(got)), "yield:")
	if want == "" || got == "" {
		return false
	}
	if want == got {
		return true
	}
	wantToken := compactLeadKey(want)
	gotToken := compactLeadKey(got)
	return wantToken != "" && gotToken != "" && (strings.HasSuffix(wantToken, gotToken) || strings.HasSuffix(gotToken, wantToken))
}

func chainFeedbackConfirmationRoles(record, action learning.FeedbackRecord) map[string]bool {
	roles := map[string]bool{}
	if role := chainNormalizeConfirmationRole(record.ConfirmationRole); role != "" {
		roles[role] = true
	}
	actionType := normalizeBountyAttemptState(firstNonEmpty([]string{record.ActionType, action.ActionType}, ""))
	nextAction := normalizeBountyAttemptState(record.NextAction)
	outcome := normalizeBountyAttemptState(record.Outcome)
	artifactPresent := chainCurrentArtifactPresent(record.Artifact)
	switch {
	case feedbackActionTypeIsDataflowChecker(actionType):
		roles["dataflow-checker"] = true
	case feedbackActionTypeIsReachabilityChecker(actionType):
		roles["reachability-checker"] = true
	}
	switch outcome {
	case "flagged", "leaked", "crashed":
		if artifactPresent {
			roles["gate0-checker"] = true
			roles["reachability-checker"] = true
		}
	case "parsed", "runnable":
		roles["reachability-checker"] = true
	}
	switch nextAction {
	case "convert":
		roles["reachability-checker"] = true
	case "package":
		roles["reachability-checker"] = true
		if artifactPresent {
			roles["gate0-checker"] = true
		}
	case "extend":
		roles["reachability-checker"] = true
	}
	return roles
}

func chainOutcomeConfirmationRoles(event learning.OutcomeEvent) map[string]bool {
	roles := map[string]bool{}
	switch normalizeBountyAttemptState(event.Outcome) {
	case "flagged", "leaked", "crashed":
		if chainCurrentArtifactPresent(firstNonEmpty([]string{event.Evidence, event.Artifact}, "")) {
			roles["gate0-checker"] = true
			roles["reachability-checker"] = true
		}
	case "parsed":
		roles["reachability-checker"] = true
	}
	if event.Converted {
		roles["reachability-checker"] = true
	}
	return roles
}

func chainNormalizeConfirmationRole(role string) string {
	switch normalizeBountyAttemptState(role) {
	case "reachability-checker", "dataflow-checker", "gate0-checker":
		return normalizeBountyAttemptState(role)
	default:
		return ""
	}
}

func chainClampProbability(p float64) float64 {
	if p < 0 {
		return 0
	}
	if p > 1 {
		return 1
	}
	return p
}

func chainLaneClusterItems(rows []chainComposition, resourceFeedback, noProgressFeedback []learning.FeedbackRecord, outcomeEvents []learning.OutcomeEvent) ([]yieldNextItem, map[string]bool) {
	clustered := map[string]bool{}
	if len(rows) < chainLaneClusterMinRows {
		return nil, clustered
	}
	groups := map[string][]chainComposition{}
	for _, row := range rows {
		lane := strings.TrimSpace(row.RecommendedLane)
		if lane == "" {
			continue
		}
		groups[lane] = append(groups[lane], row)
	}
	lanes := make([]string, 0, len(groups))
	for lane, group := range groups {
		if len(group) >= chainLaneClusterMinRows {
			lanes = append(lanes, lane)
		}
	}
	sort.Strings(lanes)
	var items []yieldNextItem
	for _, lane := range lanes {
		// A typed VM/device/session blocker is a prerequisite on the shared
		// preflight itself. Re-emitting the cluster before that prerequisite
		// changes only re-runs the same children under the same absent resource.
		// The common resource gate also handles yield: aliases and fleet-scoped
		// recovery observations, so a newer matching resource_delta reopens it.
		if leadAwaitingResourceDelta("chain-lane-cluster:"+lane, resourceFeedback) {
			continue
		}
		// A lane cluster exists to force one shared preflight before child retries. Once
		// that preflight has repeatedly recorded no progress, recreating the cluster
		// makes completed work look starved forever. Leave its children to the existing
		// lane cooldown path so a genuinely new method can still surface individually.
		if _, completed := recentNoProgressLaneAttemptFromRecords(lane, noProgressFeedback, outcomeEvents); completed {
			continue
		}
		group := append([]chainComposition(nil), groups[lane]...)
		sort.SliceStable(group, func(i, j int) bool {
			if group[i].RewardCeilingUSD != group[j].RewardCeilingUSD {
				return group[i].RewardCeilingUSD > group[j].RewardCeilingUSD
			}
			return group[i].LeadKey < group[j].LeadKey
		})
		clustered[lane] = true
		related := make([]string, 0, len(group))
		stages := map[string]bool{}
		maxReward := 0
		maxTierPriority := 0
		skill := ""
		hardwareGated := false
		for _, row := range group {
			if row.LeadKey != "" {
				related = append(related, row.LeadKey)
			}
			if row.Stage != "" {
				stages[row.Stage] = true
			}
			maxReward = maxInt(maxReward, row.RewardCeilingUSD)
			maxTierPriority = maxInt(maxTierPriority, tierPriority(row.TargetTier))
			if skill == "" {
				skill = row.Skill
			}
			if row.HardwareGated {
				hardwareGated = true
			}
		}
		if skill == "" {
			skill = "lead-combiner"
		}
		priority := minInt(178, 118+minInt(24, len(group)*2)+rewardPriority(maxReward)+maxTierPriority)
		why := fmt.Sprintf("%d open chain-upgrade rows share %s; run one lane-level preflight record shared progress/blocker before burning child rows, selecting only non-submitted related_lead_keys candidates", len(group), lane)
		requiredArtifact := fmt.Sprintf("one %s lane preflight: choose the best non-submitted candidate from related_lead_keys only (%d related chain-upgrade rows), run harness once, then record shared blocker or progress against related leads", lane, len(group))
		rejectIf := "a child chain-upgrade row from lane is retried before lane-level preflight/outcome is recorded; selected candidate is outside related_lead_keys, matches sent/suppressed PACKAGE_STATUS, or matches standing-protection ledgers"
		status := "lane-cluster"
		statusNote := fmt.Sprintf("covers %d chain-upgrade rows for %s", len(group), lane)
		var blockers []string
		stats := chainClusterAdvisoryStats(group)
		if hardwareGated {
			priority -= 120
			status = "prerequisite-gated"
			statusNote = fmt.Sprintf("hardware-gated lane cluster %s; external device/radio/proximity rig required before autonomous lane preflight", lane)
			why = fmt.Sprintf("%s; %s is hardware-gated, park autonomous cluster until structured device/radio/proximity availability changes or a no-hardware method exists", why, lane)
			requiredArtifact = fmt.Sprintf("%s; re-entry prerequisite: structured device/radio/proximity availability marker or trigger method that does not require absent hardware", requiredArtifact)
			rejectIf = fmt.Sprintf("re-enters hardware-gated lane cluster without structured hardware availability or no-hardware method; %s", rejectIf)
			blockers = append(blockers, "hardware-gated lane: "+lane)
			stats = chainCompositionAdvisoryStats(chainComposition{
				Stage:           strings.Join(sortedStringKeys(stages), "+"),
				CurrentArtifact: firstNonEmpty(groupArtifactSummaries(group), ""),
				HardwareGated:   true,
			}, nil, nil, status, true)
		}
		item := yieldNextItem{
			Kind:             yieldQueueKindChainLaneCluster,
			HardwareGated:    hardwareGated,
			Priority:         priority,
			LeadKey:          "chain-lane-cluster:" + lane,
			RelatedLeadKeys:  limitStrings(related, 16),
			Stage:            strings.Join(sortedStringKeys(stages), "+"),
			RewardCeilingUSD: maxReward,
			Skill:            skill,
			NextCommand:      fmt.Sprintf("./bin/appleworm-mem workspace -search %s && ./bin/appleworm-mem yield-plan harness -lane %s && ./bin/appleworm-mem chain compose -json -n 20", shellQuote(lane), shellQuote(lane)),
			Why:              why,
			RequiredArtifact: requiredArtifact,
			RejectIf:         rejectIf,
			Status:           status,
			StatusNote:       statusNote,
			Blockers:         blockers,
		}
		chainApplyAdvisoryToItem(&item, stats)
		items = append(items, item)
	}
	return items, clustered
}

func groupArtifactSummaries(rows []chainComposition) []string {
	out := make([]string, 0, len(rows))
	for _, row := range rows {
		if strings.TrimSpace(row.CurrentArtifact) != "" {
			out = append(out, row.CurrentArtifact)
		}
	}
	return out
}

type yieldConversionPressureStats struct {
	Window    int
	Positive  int
	Artifacts int
	Converted int
}

func recentYieldConversionPressure(window int) yieldConversionPressureStats {
	return recentYieldConversionPressureFromEvents(outcomeEventsForYieldNext(window))
}

func recentYieldConversionPressureFromEvents(events []learning.OutcomeEvent) yieldConversionPressureStats {
	stats := yieldConversionPressureStats{Window: len(events)}
	for _, ev := range events {
		if ev.Reward > 0 {
			stats.Positive++
		}
		if strings.TrimSpace(ev.Evidence) != "" || strings.TrimSpace(ev.Artifact) != "" {
			stats.Artifacts++
		}
		if ev.Converted {
			stats.Converted++
		}
	}
	return stats
}

// Distinct-victim conversion contract shared by every conversion-pressure row, the chain-composed
// pressure row and the finishing-lane finish-me rows alike. Kept as constants so the two producers
// can never drift apart on what "converted" has to prove.
const (
	yieldNextConversionRequiredArtifact = "one exact conversion attempt on artifact: Target Flag/PC/PAC/distinct-victim side effect, or FLAG_NOT_CAPTURED=hard_wall/PAC_HARD_WALL/PC_HARD_WALL with exact primitive, target, failed conversion step, materially different shaping tried, root cause"
	yieldNextConversionRejectIf         = "new breadth artifact generic retry starts before resolving conversion row, or hard-wall/NEG lacks exact failed conversion fields"
)

func yieldNextFromConversionPressure(opts yieldNextOptions) []yieldNextItem {
	opts = opts.withLedgers()
	stats := recentYieldConversionPressureFromEvents(opts.outcomes)
	// Window/Positive/Artifacts are data-sufficiency floors: there must be enough recent evidence to
	// say conversion is lagging. There is deliberately NO "Converted > 0 => nothing to do" clause.
	// It used to be here, and it made the whole lane go dark the instant ONE conversion landed in
	// the window, while the escalation ledger still held 506 primitive-stage leads against 5
	// artifacts (discovery_backlog_gate.go). One conversion proves the path works, not that the
	// backlog is drained, so it is the signal to run the lane MORE, never to stop it.
	if stats.Window < 50 || stats.Positive < 5 || stats.Artifacts < 10 {
		return nil
	}
	graph := loadChainGraph()
	lanes, _ := loadAppleYieldLanes(appleYieldLanesPath())
	if lanes == nil {
		return nil
	}
	activeNodes := make([]chainNode, 0, len(graph.Nodes))
	for _, node := range graph.Nodes {
		if strings.ToLower(strings.TrimSpace(node.Status)) != "open" {
			continue
		}
		if _, ok := chainNodeKnownWallWithOptions(node, opts); ok {
			continue
		}
		activeNodes = append(activeNodes, node)
	}
	rows := composeChainNodesWithOptions(activeNodes, lanes.Lanes, 0, opts)
	rows = filterSuppressedConversionPressureCompositions(rows, opts.feedback)
	resourceFeedback := opts.bountyFeedback
	if len(resourceFeedback) == 0 {
		resourceFeedback = opts.feedback
	}
	rows = slices.DeleteFunc(rows, func(row chainComposition) bool {
		return leadAwaitingResourceDelta(row.LeadKey, resourceFeedback)
	})
	if len(rows) == 0 {
		return nil
	}
	row := rows[0]
	bestPriority := minInt(180, 130+rewardPriority(row.RewardCeilingUSD)+tierPriority(row.TargetTier))
	if _, consecutive, ok := recentNoProgressChainAttemptFromEvents(row, opts.outcomes); ok {
		bestPriority -= 45 * min(consecutive, 3)
	}
	for _, candidate := range rows[1:] {
		candidatePriority := minInt(180, 130+rewardPriority(candidate.RewardCeilingUSD)+tierPriority(candidate.TargetTier))
		if _, consecutive, ok := recentNoProgressChainAttemptFromEvents(candidate, opts.outcomes); ok {
			candidatePriority -= 45 * min(consecutive, 3)
		}
		if candidatePriority > bestPriority {
			row = candidate
			bestPriority = candidatePriority
		}
	}
	priority := minInt(180, 130+rewardPriority(row.RewardCeilingUSD)+tierPriority(row.TargetTier))
	why := fmt.Sprintf("recent conversion pressure: %d positive and %d artifact-backed outcome(s) in %d attempts, but %d converted; force one exact %s -> %s upgrade instead of new breadth", stats.Positive, stats.Artifacts, stats.Window, stats.Converted, row.CurrentTier, row.TargetTier)
	nextCommand := fmt.Sprintf("./bin/appleworm-mem workspace -lead %s -json && ./bin/appleworm-mem yield-plan harness -lane %s", shellQuote(row.LeadKey), shellQuote(row.RecommendedLane))
	status := ""
	statusNote := ""
	blockerClass := ""
	nextCommandPivot := false
	hardwareGated := row.HardwareGated
	requiredArtifact := yieldNextConversionRequiredArtifact
	rejectIf := yieldNextConversionRejectIf
	if ev, consecutive, ok := recentNoProgressChainAttemptFromEvents(row, opts.outcomes); ok {
		priority -= 45 * min(consecutive, 3)
		why = fmt.Sprintf("%s; recent %s outcome already tried this conversion row, use materially different shaping or pick next artifact", why, ev.Outcome)
		if consecutive >= 3 {
			status = "cooled-no-progress"
			statusNote = fmt.Sprintf("%d consecutive terminal no-progress outcomes on this lead; requires a structured progress outcome before re-lease", consecutive)
			blockerClass = "method-rotation"
		}
	}
	if reason, class, ok := recentNoProgressLaneAttemptClassFromRecords(row.RecommendedLane, opts.feedback, opts.outcomes); ok {
		blockerClass = yieldNextBlockerClassForBountyNoProgress(class)
		if class == bountyNoProgressPrerequisiteMissing {
			priority -= 120
			status = "prerequisite-gated"
			statusNote = reason
			hardwareGated = true
			why = fmt.Sprintf("%s; recent lane-level prerequisite gate %s (%s), retry only after structured hardware/producer availability changes or a new no-hardware method exists", why, row.RecommendedLane, reason)
			requiredArtifact = fmt.Sprintf("%s; re-entry prerequisite: structured hardware/producer availability marker or new trigger method that does not require the absent target", requiredArtifact)
			rejectIf = fmt.Sprintf("re-enters same hardware/prerequisite wall without structured availability or new producer evidence; %s", rejectIf)
		} else {
			priority -= laneNoProgressCooldownPenalty(reason)
			status = "routed-no-progress"
			statusNote = reason
			if laneNoProgressIsInvalidCommand(reason) {
				why = fmt.Sprintf("%s; recent lane-level no-progress %s (%s; lane command contract failed), repair lane before retrying", why, row.RecommendedLane, reason)
			} else {
				why = fmt.Sprintf("%s; recent lane-level no-progress %s (%s), use a different consumer/host/path before retrying", why, row.RecommendedLane, reason)
			}
		}
		nextCommand = fmt.Sprintf("./bin/appleworm-mem workspace -lead %s -json && ./bin/appleworm-mem chain compose -json -n 12", shellQuote(row.LeadKey))
		nextCommandPivot = true
	}
	advisoryStats := chainCompositionAdvisoryStats(row, opts.feedback, opts.outcomes, status, hardwareGated)
	item := yieldNextItem{
		Kind:             yieldQueueKindConversionPressure,
		HardwareGated:    hardwareGated,
		Priority:         priority,
		LeadKey:          row.LeadKey,
		Stage:            row.Stage,
		RewardCeilingUSD: row.RewardCeilingUSD,
		Skill:            row.Skill,
		NextCommand:      nextCommand,
		NextCommandPivot: nextCommandPivot,
		Why:              why,
		RequiredArtifact: requiredArtifact,
		RejectIf:         rejectIf,
		Status:           status,
		StatusNote:       statusNote,
		BlockerClass:     blockerClass,
	}
	chainApplyAdvisoryToItem(&item, advisoryStats)
	return []yieldNextItem{item}
}

// yieldNextFinishingLaneProducer names the finishing-lane producer in the producer registry and in the
// deadline priority table.
const yieldNextFinishingLaneProducer = "finishing-lane"

const (
	// finishingLaneScanCap bounds how many ranked candidates one call runs through the per-candidate
	// ledger checks (lease, feedback, submitted-surface denylist, walled twins), so a ledger holding
	// hundreds of reached primitives cannot turn into hundreds of file reads per queue build.
	finishingLaneScanCap = 64
	// finishingLaneNoProgressPenalty is the Priority a finish-me row loses per no-progress attempt, up
	// to finishingLaneNoProgressPenaltyCap attempts. It rotates fresher reached primitives ahead of
	// stale ones (the ordering NextEscalation applies), while the typed cooldown, not this penalty,
	// is what removes a stuck lead.
	finishingLaneNoProgressPenalty    = 10
	finishingLaneNoProgressPenaltyCap = 8
	// finishingLaneDefaultSkill routes a reached primitive no yield lane matched, the first skill the
	// hunter's stage=primitive conversion prompt names.
	finishingLaneDefaultSkill = "reachability-harness-generator"
)

// finishingLaneCandidate is one held reached primitive under consideration by the finishing lane.
type finishingLaneCandidate struct {
	esc      learning.Escalation
	key      string // learning.EscalationQueueKey(esc.LeadKey): lower-cased, every yield: prefix trimmed
	victim   string // typed candidate victim, "" when none is named
	node     chainNode
	lane     yieldPlanRow
	hasLane  bool
	ceiling  int
	priority int
}

// yieldNextFromFinishingLane is the finishing lane: it enumerates every HELD reached primitive as a
// first-class finish-me row, so the stage that drives a primitive to a distinct-victim Gate-0 artifact
// is a scheduled queue lane and not a side effect of one escalate-next lease per cycle.
//
// Why it exists. The live escalation ledger (discovery_backlog_gate.go) holds 506 leads at the
// primitive rung against 5 at the artifact rung and 0 captured. The only queue lane aimed at that gap,
// yieldNextFromConversionPressure, (1) went dark the instant ONE conversion landed in its outcome
// window, (2) emitted a single chain-composed lead, and (3) scored +8 against +135 for breadth
// continuation, so even alive it lost to breadth. This producer is typed end to end:
//   - held set: OPEN escalation at StagePrimitive OR a row mis-stamped at the artifact rung (a typed
//     Primitive/Boundary with no ComponentClass yet -- see finishingLaneStageEligible), carrying a typed
//     runtime-positive signal (a typed Primitive/Boundary on the row, or a lead outcome carrying a
//     conversion, a captured CrashVerdict, a distinct-victim ExfilSink, or a typed primitive/boundary on
//     a hold), the same concept as learning.holdRuntimePositive;
//   - candidate victim: ExploitStage.NextConsumer, else ComponentClass. A row with a named victim earns
//     the finish-me actionability bonus (yieldNextFinishMeWork); a row without one is still queued, so the
//     gap is visible, but earns nothing until a victim is recorded;
//   - emission: DiscoveryBacklogState.FinishingLaneRows (4 while the funnel is healthy, 8 once the
//     primitive -> artifact cliff is large). If that sizer returns 0 (no primitive-STAGE row exists) but
//     eligible mis-stamped rows do, the standing presence is used so the lane never goes dark on the
//     stage-derivation artifact, ranked named-victim first, then Priority;
//   - respects every typed hold the escalation machinery already enforces (zero-progress park, stale
//     cooldown, resource blocker, broken tool contract, pre-target prerequisite) and the walled, submitted,
//     leased and resource-delta gates the chain-composed lane applies. There is deliberately no
//     "a conversion already landed" kill: one conversion proves the path works, not that the backlog drained.
func yieldNextFromFinishingLane(opts yieldNextOptions) []yieldNextItem {
	opts = opts.withLedgers()
	if len(opts.openEscalations) == 0 {
		return nil
	}
	now := time.Now()
	backlog := DiscoveryBacklogFromEscalations(opts.openEscalations, 0, now)
	cands := finishingLaneCandidates(opts, now.Unix())
	if len(cands) == 0 {
		return nil
	}
	limit := backlog.FinishingLaneRows()
	if limit <= 0 {
		// Eligible finish-me rows exist (a reached primitive mis-stamped at the artifact rung with a
		// typed Primitive/Boundary) even when the primitive-STAGE census is empty, so the lane never
		// goes dark on the stage-derivation artifact described on finishingLaneStageEligible.
		limit = finishingLaneBaseRows
	}

	var lanes []yieldLane
	if loaded, _ := loadAppleYieldLanes(appleYieldLanesPath()); loaded != nil {
		lanes = loaded.Lanes
	}
	graphNodes := map[string]chainNode{}
	for _, node := range loadChainGraph().Nodes {
		if key := learning.EscalationQueueKey(node.LeadKey); key != "" {
			if _, dup := graphNodes[key]; !dup {
				graphNodes[key] = node
			}
		}
	}
	criticalIdx := criticalImpactEscalationIndex(opts.openEscalations, opts.outcomes)
	for i := range cands {
		finishingLaneEnrich(&cands[i], graphNodes, lanes)
		if e, ok := criticalIdx[learning.EscalationQueueKey(cands[i].esc.LeadKey)]; ok {
			cands[i].esc.ImpactClass = learning.MaxImpactClass(cands[i].esc.ImpactClass, e.ImpactClass)
		}
	}
	sortFinishingLaneCandidates(cands)

	resourceFeedback := opts.bountyFeedback
	if len(resourceFeedback) == 0 {
		resourceFeedback = opts.feedback
	}
	items := make([]yieldNextItem, 0, limit)
	unnamed := 0
	for i, cand := range cands {
		if i >= finishingLaneScanCap || len(items) >= limit {
			break
		}
		if !finishingLaneAdmissible(cand, opts, resourceFeedback) {
			continue
		}
		items = append(items, finishingLaneItem(cand, backlog, opts))
		if cand.victim == "" {
			unnamed++
		}
	}
	if unnamed > 0 {
		fmt.Fprintf(os.Stderr, "[yield-plan next] finishing lane: %d of %d finish-me row(s) have no typed candidate victim (ExploitStage.NextConsumer / component class); they are queued without the finish-me bonus until one is recorded\n", unnamed, len(items))
	}
	return items
}

// finishingLaneStageEligible is the typed held-set predicate for the finishing lane: is this row a
// reached primitive that still needs a distinct-victim Gate-0 artifact, whatever rung its Stage label
// currently sits on?
//
// Why a helper and not `Stage == StagePrimitive`. The mint path lies. OpenEscalation and
// BackfillEscalationsFromFindings both stamp StageArtifact by DEFAULT, and only OpenPrimitiveEscalation
// (called far more rarely) mints StagePrimitive. So a reached primitive that was opened or backfilled
// lands on the artifact rung with no artifact, and the lane's bare `Stage != StagePrimitive` filter --
// whose whole job is to drain exactly that gap -- could never see it. Live 2026-10-28: 45 open artifact
// rows, 11 carrying a typed Primitive/Boundary, of which 6 have no component class at all: 6 reached
// primitives permanently absent from the only lane that drives them to an artifact.
//
// The typed signal is therefore NOT the stage label: it is a typed Primitive/Boundary (the row reached a
// primitive) with no recorded candidate victim yet (ComponentClass empty -- the downstream consumer the
// distinct-victim artifact must be built against). StagePrimitive rows keep their unconditional pass so
// the original held set is never narrowed. Rows already past the victim rung are left alone: they are a
// separate widening (they may legitimately hold a crash FAR), and gating them here would flood the lane.
func finishingLaneStageEligible(e learning.Escalation) bool {
	if e.Stage == learning.StagePrimitive {
		return true
	}
	// A PROVEN boundary (victim ingested attacker input across it and responded) with no primitive
	// yet is a depth target one rung below primitive: drive its un-hunted angles to a primitive
	// instead of abandoning it to breadth. Gated on the typed Boundary so a bare stage can't flood.
	if e.Stage == learning.StageBoundary {
		return strings.TrimSpace(e.Boundary) != ""
	}
	return e.Stage == learning.StageArtifact &&
		(strings.TrimSpace(e.Primitive) != "" || strings.TrimSpace(e.Boundary) != "") &&
		strings.TrimSpace(e.ComponentClass) == ""
}

// finishingLaneCandidates selects the held set from cheap typed predicates only (no file IO beyond the
// ledgers already loaded into opts), collapsing yield: alias twins to the one identity
// NextEscalation would lease before applying the hold checks to it.
func finishingLaneCandidates(opts yieldNextOptions, nowUnix int64) []finishingLaneCandidate {
	positive := finishingLaneRuntimePositiveLeads(opts.chainOutcomes)
	byKey := map[string]int{}
	var winners []finishingLaneCandidate
	for _, e := range opts.openEscalations {
		if e.Status != learning.StatusOpen || !finishingLaneStageEligible(e) {
			continue
		}
		key := learning.EscalationQueueKey(e.LeadKey)
		if key == "" || !finishingLaneRuntimePositive(e, key, positive) {
			continue
		}
		cand := finishingLaneCandidate{esc: e, key: key, victim: finishingLaneVictim(e)}
		if idx, dup := byKey[key]; dup {
			if finishingLanePrefer(cand.esc, winners[idx].esc) {
				winners[idx] = cand
			}
			continue
		}
		byKey[key] = len(winners)
		winners = append(winners, cand)
	}
	out := winners[:0]
	for _, cand := range winners {
		if finishingLaneHeld(cand.esc, nowUnix) {
			continue
		}
		out = append(out, cand)
	}
	return out
}

// finishingLaneVictim is the typed candidate victim of a held primitive: the downstream consumer its
// exploit-stage contract names, else the Apple component/victim class recorded at observe time. The
// surface (the attacker-side label) and the boundary (where, not who) are not victims and never count.
// candidateVictimFamily maps a lead's STRUCTURED identity fields (component/product/surface/strategy/
// skill — typed identifiers, never free-text report prose) to the typed distinct victim + boundary
// kind it would cross, drawn from the realized-ledger WINNING families (the surfaces Apple actually
// credited/paid). Returns empty/empty when no known family matches: absence of a victim signal, never
// a guessed one. This is the #3 distinct-victim ENTRY-term source — the property every landed Apple
// bug shares, scored at selection instead of only recorded as a post-hoc failure class.
func candidateVictimFamily(fields ...string) (victim, boundary string) {
	s := strings.ToLower(strings.Join(fields, " "))
	has := func(subs ...string) bool {
		for _, sub := range subs {
			if sub != "" && strings.Contains(s, sub) {
				return true
			}
		}
		return false
	}
	switch {
	case has("imageio", "cmphoto", "heif", "exr", "jpeg", "jpegxl", "h264", "h265", "hevc", "applejpeg", "coremedia", "videotoolbox", "coretext", "sbix", "font", "dng", "usdz", "modelio", "rawcamera", "scenekit"):
		return "QuickLookThumbnailsAgent|BlastDoor", "zero-click-media"
	case has("screensharing", "nfs", "smbx", "smbfs", "rapportd", "mdnsresponder", "bluetoothd", "sharingd", "racoon", "wifip2p", "searchpartyd", "airdrop", "remotepd"):
		return "unauth-LAN-peer", "network-preauth"
	case has("usb", "bluetooth", "thunderbolt", "iousbhost", "ftdi", "uarp", "billboard", "nfc", "hidfamily", "appleusb"):
		return "IORegistry|unprivileged-userspace", "device-served"
	case has("tcc", "sandbox", "seatbelt", "quarantine", "gatekeeper", "mdquery", "spotlight", "fsevents", "launchservices", "iconservices"):
		return "cross-uid|protected-data", "sandbox-tcc"
	case has("xpc", "viewservice", "helperd", "agentd", "daemon", "configd", "installd", "cfprefsd", "userauthd", "authd"):
		return "privileged-daemon", "xpc-deputy"
	default:
		return "", ""
	}
}

// annotateYieldNextCandidateVictim is the universal #3 distinct-victim ENTRY-signal pass. Every yielded
// row gets the typed victim+boundary derived from its STRUCTURED identity fields (lead key, vicinity,
// CVE component/product, skill, changed leaf) when no producer already set them -- variant rows and
// finishing-lane rows set them at build time from richer escalation fields, and this pass is a no-op
// for those. It reuses candidateVictimFamily (single source of truth) so a lead on a realized-ledger
// WINNING family carries the +60 selection prior even when it arrives through a producer that never
// knew the victim. Absence stays absent: a family that does not match sets nothing, never a guess.
func annotateYieldNextCandidateVictim(item *yieldNextItem) {
	if item == nil {
		return
	}
	if strings.TrimSpace(item.CandidateVictim) != "" && strings.TrimSpace(item.BoundaryKind) != "" {
		return
	}
	victim, boundary := candidateVictimFamily(item.LeadKey, item.Vicinity, item.CVEComponent, item.CVEProduct, item.Skill, item.ChangedLeaf)
	if victim == "" || boundary == "" {
		return
	}
	item.CandidateVictim, item.BoundaryKind = victim, boundary
}

func finishingLaneVictim(e learning.Escalation) string {
	if e.ExploitStage != nil {
		if consumer := strings.TrimSpace(e.ExploitStage.NextConsumer); consumer != "" {
			return consumer
		}
	}
	// Deliberately strict: the FinishVictim that earns the +135 bonus must be an EXPLICITLY recorded
	// consumer (NextConsumer / ComponentClass), never inferred from the attacker-side surface or the
	// delivery boundary (those are not victims). Inferring a victim from the surface family is a SELECTION
	// prior only — it lives on yieldNextItem.CandidateVictim (candidateVictimFamily), not here. The
	// finishing lane's victim bonus firing more often is a separate follow-up: record NextConsumer on
	// reached-primitive escalations. A primitive without a recorded victim still queues as finish-me.
	return strings.TrimSpace(e.ComponentClass)
}

// finishingLaneRuntimePositive reports whether the held primitive carries a typed runtime-positive
// signal: a typed Primitive/Boundary on the escalation row itself, or one in the lead's outcome history.
func finishingLaneRuntimePositive(e learning.Escalation, key string, positive map[string]bool) bool {
	if strings.TrimSpace(e.Boundary) != "" || positive[key] {
		return true
	}
	// A typed Primitive alone is a model-writable claim (venice rows named symbols absent from the
	// build). It admits the row only when its Evidence names a regular file that exists on disk.
	return strings.TrimSpace(e.Primitive) != "" && finishingLaneEvidenceExists(e.Evidence)
}

func finishingLaneEvidenceExists(evidence string) bool {
	evidence = strings.TrimSpace(evidence)
	if evidence == "" || strings.EqualFold(evidence, "none") {
		return false
	}
	st, err := os.Stat(evidence)
	return err == nil && st.Mode().IsRegular()
}

// finishingLaneRuntimePositiveLeads indexes the leads whose outcome history carries a typed
// runtime-positive signal (see finishingLaneOutcomeRuntimePositive). Only events recorded with an
// explicit lead are joinable; the rest rely on the escalation row's own typed fields.
func finishingLaneRuntimePositiveLeads(outcomes []learning.OutcomeEvent) map[string]bool {
	out := map[string]bool{}
	for _, ev := range outcomes {
		key := learning.EscalationQueueKey(ev.Lead)
		if key == "" || out[key] {
			continue
		}
		if finishingLaneOutcomeRuntimePositive(ev) {
			out[key] = true
		}
	}
	return out
}

// finishingLaneOutcomeRuntimePositive mirrors learning.holdRuntimePositive on a recorded event: a
// conversion, a captured crash verdict, or a real distinct-victim exfil sink on any outcome, and a typed
// primitive/boundary on a hold (elsewhere those fields are only duplicate-identity metadata). An attempt
// that stopped before the Apple target never exercised the primitive and counts for nothing.
func finishingLaneOutcomeRuntimePositive(ev learning.OutcomeEvent) bool {
	if ev.PreTargetBlockedSet && ev.PreTargetBlocked {
		return false
	}
	if ev.Converted || strings.TrimSpace(ev.CrashVerdict) != "" {
		return true
	}
	if spec, ok := learning.ExfilSinkSpecs[strings.TrimSpace(ev.ExfilSink)]; ok && spec.DistinctVictim {
		return true
	}
	if strings.EqualFold(strings.TrimSpace(ev.Outcome), "hold") {
		return strings.TrimSpace(ev.Primitive) != "" || strings.TrimSpace(ev.Boundary) != ""
	}
	return false
}

// finishingLaneHeld reports whether a reached primitive is subject to a HARD lease block right now, so
// the lane must not waste a slot on it. These are exactly the non-overridable clauses of the shared
// lease gate (escalationLeaseBlockReason): a resource blocker, a broken tool contract, or a pre-target
// prerequisite. The zero-progress park is subsumed by the resource-blocker clause (a park requires a
// PERSISTENT resource subtype), and conversion-pressure rows are exempt from the generic park withhold
// downstream (packageReadyBlockingKind), so the lane honours the typed state itself.
//
// The stale no-progress cooldown is deliberately NOT a hole here. It is the ONE overridable lease block
// (escalationLeaseBlockReason returns overridable=true; EscalationHardLeaseBlocks excludes it), the
// hunter always leases with -override-new-method, and the hunter already has its OWN independent
// no-progress cooldown (modelNoProgressCooldown) that defers a lead it just worked. So the cooldown is a
// re-attempt THROTTLE, not a "do not surface" gate. Mirroring escalationImmediatelyEligible made the
// lane emit 1 of 4 held primitives (live 2026-10-27: three open primitives at asp 16-20 sat cooled,
// only billboard escaped) -- the only lane aimed at the primitive -> artifact cliff withheld exactly the
// rows it exists to serve. A served cooled row carries no front-blocking Status (cooled-no-progress IS in
// HUNTER_DEFERRED_YIELD_STATUSES, so a marked row would be skipped): the hunter's own cooldown throttles.
func finishingLaneHeld(e learning.Escalation, nowUnix int64) bool {
	return learning.EscalationZeroProgressParked(e) ||
		learning.EscalationPreTargetPrerequisiteCoolingDown(e, nowUnix) ||
		strings.TrimSpace(e.ResourceBlockerSubtype) != "" ||
		e.ToolContractBrokenUnix != 0
}

// finishingLanePrefer orders alias twins the way learning.preferEscalationAliasCandidate does.
func finishingLanePrefer(a, b learning.Escalation) bool {
	aYield := strings.HasPrefix(strings.TrimSpace(a.LeadKey), "yield:")
	bYield := strings.HasPrefix(strings.TrimSpace(b.LeadKey), "yield:")
	if aYield != bYield {
		return !aYield
	}
	if a.AttemptsSinceProgress != b.AttemptsSinceProgress {
		return a.AttemptsSinceProgress < b.AttemptsSinceProgress
	}
	return a.LastAttemptUnix > b.LastAttemptUnix
}

// finishingLaneEnrich attaches the chain node, yield lane, reward ceiling and Priority a candidate is
// ranked by. The lane only supplies payout ceiling, skill and harness plan; a primitive no lane matches
// is still a candidate (lane-less), because lane-keyword coverage must never be able to hide a held primitive.
func finishingLaneEnrich(c *finishingLaneCandidate, graphNodes map[string]chainNode, lanes []yieldLane) {
	if node, ok := graphNodes[c.key]; ok {
		c.node = node
	} else {
		c.node = chainNode{
			LeadKey:     c.key,
			Surface:     c.esc.Surface,
			Strategy:    c.esc.Strategy,
			Stage:       "validated-primitive",
			Artifact:    "hold",
			Evidence:    c.esc.Evidence,
			FAR:         c.esc.FAR,
			CurrentTier: "D",
			TargetTier:  "B",
			NextUpgrade: "drive the reached primitive into a distinct Apple victim or privileged/default consumer and capture a Gate-0 artifact",
			Status:      "open",
			Source:      "escalation-primitive",
		}
	}
	text := strings.ToLower(strings.Join([]string{
		c.node.LeadKey, c.node.Surface, c.node.Strategy, c.node.Stage, c.node.Artifact, c.node.NextUpgrade,
		c.victim, c.esc.Primitive, c.esc.Boundary,
	}, " "))
	c.ceiling = c.node.RewardCeiling
	if matches := rankYieldLanes(text, chainNodeEligibleYieldLanes(c.node, lanes), 1); len(matches) > 0 {
		c.lane, c.hasLane = matches[0], true
		c.ceiling = c.lane.RewardCeilingUSD
	}
	c.priority = minInt(180, 130+rewardPriority(c.ceiling)+tierPriority(c.node.TargetTier))
	c.priority -= finishingLaneNoProgressPenalty * min(c.esc.AttemptsSinceProgress, finishingLaneNoProgressPenaltyCap)
	// Chain demand: the typed, bounded bonus the chain composer stamps on the weakest open link of a
	// high-EV chain that is not composable yet. Capped so it can never outrank another lane outright.
	c.priority += min(learning.ChainDemandBonusCap, max(0, c.esc.ChainDemandBonus))
}

// finishingLaneAdmissible applies the per-candidate ledger checks the chain-composed lane applies to its
// rows. They read files, so they run only on ranked candidates (finishingLaneScanCap).
func finishingLaneAdmissible(c finishingLaneCandidate, opts yieldNextOptions, resourceFeedback []learning.FeedbackRecord) bool {
	// Host resource blockers / admin rows (hardware-synthesis:*, capability-opportunity:*, blocker-unlock:*)
	// are never reached primitives, even when an observe row stamped a typed -primitive on them.
	if hardwareSynthesisAdminLeadKey(c.esc.LeadKey) || hardwareSynthesisAdminLeadKey(c.key) {
		return false
	}
	if status := strings.ToLower(strings.TrimSpace(c.node.Status)); status != "" && status != "open" {
		return false
	}
	if chainNodeIsInfrastructure(c.node) || chainNodeMatchesSubmittedSurface(c.node) {
		return false
	}
	if learning.FalsePositiveKilledEscalation(c.esc) {
		return false
	}
	if _, walled := chainNodeKnownWallWithOptions(c.node, opts); walled {
		return false
	}
	if yieldNextLeadLeaseActive(c.key) || leadAwaitingResourceDelta(c.key, resourceFeedback) {
		return false
	}
	row := chainComposition{LeadKey: c.key, Surface: c.esc.Surface, Strategy: c.esc.Strategy, FAR: c.esc.FAR}
	if _, suppressed := recentSuppressedConversionPressureFeedback(row, opts.feedback); suppressed {
		return false
	}
	return true
}

// finishingLaneItem renders one finish-me row. Required artifact and reject-if are the SAME distinct-victim
// conversion contract the chain-composed conversion-pressure row carries; the typed FinishMe/FinishVictim
// fields, never the Why text, are what ranking and scoring read.
func finishingLaneItem(c finishingLaneCandidate, backlog DiscoveryBacklogState, opts yieldNextOptions) yieldNextItem {
	e := c.esc
	victimClause := "no candidate victim is recorded yet (set ExploitStage.NextConsumer or the component class)"
	if c.victim != "" {
		victimClause = "candidate victim " + c.victim
	}
	boundaryRung := e.Stage == learning.StageBoundary
	why := fmt.Sprintf("finish-me: reached primitive on %s (stage=%s, %d no-progress attempt(s)) has a typed runtime-positive signal and no distinct-victim Gate-0 artifact yet; %s; %d held primitive(s) vs %d at artifact or above, so drive this one across the boundary instead of minting new breadth",
		firstNonEmpty([]string{strings.TrimSpace(e.Surface), c.key}, c.key), e.Stage, e.AttemptsSinceProgress, victimClause, backlog.Primitive, backlog.Artifact)
	if boundaryRung {
		// One rung below a reached primitive: the boundary is PROVEN, no primitive yet. Tee up the
		// operator/hunter to enumerate the victim's un-hunted input-handling angles and reach a
		// primitive on one, rather than abandoning the proven boundary to a fresh breadth lead.
		why = fmt.Sprintf("finish-me (proven boundary, no primitive yet): the privileged victim on %s ingested attacker input across %q and responded (%d no-progress attempt(s)); enumerate its un-hunted parser/handler angles and drive ONE to a reached primitive before minting new breadth. %s. If every angle walls with a typed root-cause, this is a teed-up operator-taste handoff, not a silent fold.",
			firstNonEmpty([]string{strings.TrimSpace(e.Surface), c.key}, c.key), strings.TrimSpace(e.Boundary), e.AttemptsSinceProgress, victimClause)
	}

	skill := finishingLaneDefaultSkill
	nextCommand := fmt.Sprintf("./bin/appleworm-mem workspace -lead %s -json", shellQuote(firstNonEmpty([]string{strings.TrimSpace(c.node.LeadKey)}, c.key)))
	if c.hasLane {
		skill = firstNonEmpty([]string{strings.TrimSpace(c.lane.Skill)}, finishingLaneDefaultSkill)
		nextCommand += fmt.Sprintf(" && ./bin/appleworm-mem yield-plan harness -lane %s", shellQuote(c.lane.LaneID))
	} else {
		nextCommand += fmt.Sprintf(" && ./bin/appleworm-mem yield-plan for -text %s -n 3",
			shellQuote(compactYieldNextResourceDetail(strings.Join(strings.Fields(strings.Join([]string{c.victim, e.Primitive, e.Boundary, e.Surface}, " ")), " "), 160)))
	}

	// Chain-derived producers key their rows by the graph node's spelling while the escalation ledger
	// lower-cases every key, and dedupeYieldNextItems collapses on the exact LeadKey. Use the node's
	// spelling when the lead has one so a lead that is both chain-composed and held collapses to ONE row.
	leadKey := firstNonEmpty([]string{strings.TrimSpace(c.node.LeadKey)}, c.key)
	item := yieldNextItem{
		Kind:             yieldQueueKindConversionPressure,
		Priority:         c.priority,
		LeadKey:          leadKey,
		Stage:            string(e.Stage),
		RewardCeilingUSD: c.ceiling,
		Skill:            skill,
		NextCommand:      nextCommand,
		Why:              why,
		RequiredArtifact: yieldNextConversionRequiredArtifact,
		RejectIf:         yieldNextConversionRejectIf,
		FinishMe:         true,
		FinishVictim:     c.victim,
	}
	if boundaryRung {
		// The boundary rung's deliverable is a REACHED PRIMITIVE on one of the victim's un-hunted
		// angles (the next rung), not a distinct-victim Gate-0 artifact (that is the primitive's
		// rung). When every angle walls with a typed root-cause, the deliverable is a structured
		// operator handoff naming the proven boundary and the walled angles — never a prose note.
		item.RequiredArtifact = "a reached primitive on one of the proven victim's un-hunted input-handling angles (a leaf that trusts an attacker length/count/index/type/entitlement/path), OR a structured operator handoff naming the boundary and each angle walled with its typed root-cause"
		item.RejectIf = "folding the proven boundary to a fresh breadth lead, or recording the wall as a prose memory note instead of a typed handoff; a proven boundary is persisted until a primitive is reached or every angle is walled with a root-cause"
	}

	// A reached primitive whose typed GRANT position is unknown can never compose into a chain
	// -- the composer reads the typed Grants, never prose -- yet the finishing lane re-leases it
	// every cycle without ever asking for the grant, so it rots as composition fuel forever (the
	// gap that left 44 reached primitives uncomposable, 2026-12-22). Make typing the grant part of
	// the conversion deliverable so the LOOP closes this itself each pass, instead of an operator
	// typing positions by hand (a one-off the loop never repeats).
	if !boundaryRung && !e.Grants.Known() {
		item.Why += "; GRANT POSITION UNTYPED (grants=unknown) so the chain composer cannot chain this primitive -- as part of conversion record the typed grant: `appleworm-mem observe -lead " + leadKey + " -surface " + shellQuote(firstNonEmpty([]string{strings.TrimSpace(e.Surface)}, leadKey)) + " -outcome hold -grants <position> -grant-rung <rung> -grant-capability <cap>` for the position/rung the primitive actually lands at (see the observe -grants vocabulary)"
		item.RequiredArtifact += " ALSO record the typed grant position (observe -grants <position>, plus -grant-rung/-grant-capability when proven); until the grant is typed this primitive cannot compose into any chain."
	}
	// #3 distinct-victim ENTRY signal for the finishing lane. CandidateVictim/BoundaryKind were wired
	// ONLY for variant rows, so a held primitive on a realized-ledger WINNING surface scored victimless
	// and lost the +60 entry prior at selection (live 2026-10-28: 3 finish-me rows, 0 candidate_victim,
	// while 11 of 15 held primitives resolve to a family). Derived from the lead's STRUCTURED identity
	// (component class / surface / strategy / skill / lead key) exactly as the variant path derives it
	// from component/product/skill. This is a SELECTION prior and stays DISTINCT from the strictly
	// recorded FinishVictim above; absence stays absent, never a guess.
	if e.ChainDemandBonus > 0 {
		item.Why += fmt.Sprintf("; chain demand +%d: weakest link of chain %q (EV %.2f)", min(learning.ChainDemandBonusCap, e.ChainDemandBonus), e.ChainDemandID, e.ChainDemandEV)
	}
	item.CandidateVictim, item.BoundaryKind = candidateVictimFamily(e.ComponentClass, e.Surface, e.Strategy, item.Skill, e.LeadKey)
	consumer, inputShape := yieldNextRuntimeConsumerAndInput(item)
	if c.victim != "" {
		consumer = c.victim
	}
	trustedField := strings.TrimSpace(e.Primitive)
	if boundaryRung {
		trustedField = "enumerate the proven victim's un-hunted input-handling angles (each parser/handler/opnum leaf) and reach a primitive on one: find a length/count/index/type/entitlement/path field the leaf trusts without bounding it"
	} else if trustedField == "" {
		trustedField = "derive the exact trusted length/count/index/type/entitlement/path field the reached primitive controls from its recorded evidence"
	}
	item.ConversionContract = &yieldConversionContract{
		ChangedLeaf:    c.key,
		TrustedField:   trustedField,
		Consumer:       consumer,
		InputShape:     inputShape,
		TriggerCommand: "materialize the stock-victim trigger command before running; do not treat setup success or a return code alone as proof",
		Observer:       "arm the distinct-victim crash/log/protected readback/Target Flag observer before the trigger; prefer SIP-on unless the boundary is SIP-independent",
		RejectIf:       yieldNextConversionRejectIf,
	}
	if c.hasLane {
		if reason, class, ok := recentNoProgressLaneAttemptClassFromRecords(c.lane.LaneID, opts.feedback, opts.outcomes); ok {
			applyChainLaneNoProgressGate(&item, c.lane.LaneID, reason, class)
			item.NextCommand = fmt.Sprintf("./bin/appleworm-mem workspace -lead %s -json && ./bin/appleworm-mem chain compose -json -n 12", shellQuote(leadKey))
			item.NextCommandPivot = true
		}
	}
	return item
}

func combinedVicinityItems(nodes []chainNode, feedbackRecords ...[]learning.FeedbackRecord) []yieldNextItem {
	type group struct {
		key       string
		label     string
		nodes     []chainNode
		maxReward int
	}
	groups := map[string]*group{}
	for _, node := range nodes {
		key, label := chainNodeVicinity(node)
		if key == "" {
			continue
		}
		g := groups[key]
		if g == nil {
			g = &group{key: key, label: label}
			groups[key] = g
		}
		g.nodes = append(g.nodes, node)
		g.maxReward = maxInt(g.maxReward, node.RewardCeiling)
	}
	var out []yieldNextItem
	recentRecords := []learning.FeedbackRecord(nil)
	terminalRecords := []learning.FeedbackRecord(nil)
	if len(feedbackRecords) > 0 {
		recentRecords = feedbackRecords[0]
		terminalRecords = recentRecords
	}
	if len(feedbackRecords) > 1 {
		terminalRecords = feedbackRecords[1]
	}
	for _, g := range groups {
		if len(g.nodes) < 2 {
			continue
		}
		leadKey := "combined-vicinity:" + g.key
		if combinedVicinityTerminallySuppressed(leadKey, terminalRecords) {
			continue
		}
		sort.SliceStable(g.nodes, func(i, j int) bool {
			if g.nodes[i].RewardCeiling != g.nodes[j].RewardCeiling {
				return g.nodes[i].RewardCeiling > g.nodes[j].RewardCeiling
			}
			return g.nodes[i].LeadKey < g.nodes[j].LeadKey
		})
		related := make([]string, 0, len(g.nodes))
		stages := map[string]bool{}
		for _, node := range g.nodes {
			related = append(related, node.LeadKey)
			if strings.TrimSpace(node.Stage) != "" {
				stages[node.Stage] = true
			}
		}
		priority := 85 + rewardPriority(g.maxReward) + minInt(12, len(g.nodes)*2)
		why := fmt.Sprintf("%d open leads share %s vicinity; combine producer/trigger/observer and test one boundary instead of retrying child leads independently", len(g.nodes), g.label)
		if len(recentRecords) > 0 {
			if reason, ok := recentNoProgressVicinityAttempt(g.key, g.label, related, recentRecords); ok {
				priority -= 55
				why = fmt.Sprintf("%s; recent shared vicinity blocker (%s), require fresh SIP-on/external-state delta before retrying child leads", why, reason)
			}
		}
		out = append(out, yieldNextItem{
			Kind:             yieldQueueKindCombinedVicinity,
			Priority:         priority,
			LeadKey:          leadKey,
			RelatedLeadKeys:  related,
			Vicinity:         g.label,
			Stage:            strings.Join(sortedStringKeys(stages), "+"),
			RewardCeilingUSD: g.maxReward,
			Skill:            "lead-combiner",
			NextCommand:      fmt.Sprintf("./bin/appleworm-mem workspace -search %s && ./bin/appleworm-mem chain compose -search %s -json -n 20", shellQuote(g.label), shellQuote(g.label)),
			Why:              why,
			RequiredArtifact: "one shared conversion plan covering the related lead keys, then a Gate-0 artifact or one exact shared blocker that applies to every child lead",
			RejectIf:         "a child lead is retried alone without checking sibling primitives, delivery path, and missing boundary step",
		})
	}
	sortYieldNextItems(out)
	return out
}

func combinedVicinityTerminallySuppressed(leadKey string, records []learning.FeedbackRecord) bool {
	want := strings.TrimPrefix(strings.TrimSpace(leadKey), "yield:")
	for i := len(records) - 1; i >= 0; i-- {
		record := records[i]
		if !strings.EqualFold(strings.TrimSpace(record.Kind), "observation") || bountyFeedbackWatchdogOnlyNoOutcome(record) {
			continue
		}
		got := strings.TrimPrefix(strings.TrimSpace(record.Lead), "yield:")
		if !strings.EqualFold(got, want) {
			continue
		}
		outcome := normalizeBountyAttemptState(record.Outcome)
		next := normalizeBountyAttemptState(record.NextAction)
		return next == "suppress" && (outcome == "rejected" || outcome == "wall" || outcome == "quarantined")
	}
	return false
}

func recentNoProgressVicinityAttempt(key, label string, related []string, records []learning.FeedbackRecord) (string, bool) {
	tokens := map[string]bool{}
	addTokens := func(raw string) {
		for _, tok := range identityTokens(raw) {
			if len(tok) >= 4 && !genericIdentityToken(tok) {
				tokens[tok] = true
			}
		}
		if compact := compactLeadKey(raw); compact != "" {
			tokens[compact] = true
		}
	}
	addTokens(key)
	addTokens(label)
	for _, lead := range related {
		addTokens(lead)
	}
	for i := len(records) - 1; i >= 0; i-- {
		r := records[i]
		if strings.ToLower(strings.TrimSpace(r.Kind)) != "observation" {
			continue
		}
		outcome := strings.ToLower(strings.TrimSpace(r.Outcome))
		failure := strings.ToLower(strings.TrimSpace(r.FailureClass))
		next := strings.ToLower(strings.TrimSpace(r.NextAction))
		if !containsAny(outcome, "hold", "parsed", "rejected", "invalid", "quarantined", "runnable") &&
			!containsAny(failure, "transient-infra", "reachability-wall") &&
			!containsAny(next, "retry-later") {
			continue
		}
		text := strings.ToLower(strings.Join([]string{r.Lead, r.Target, r.Boundary, r.Input, r.OracleResult, r.Artifact, r.MemoryWrite, r.NextAction}, " "))
		if !vicinityTextMatchesTokens(text, tokens) {
			continue
		}
		if !containsAny(text, "sip disabled", "sip-on gui", "no sip-on", "tart root", "guest_booted=0", "payloads=0", "victims=0", "protected_bytes=0", "shared blocker", "shared lane", "external-state") {
			continue
		}
		if containsAny(text, "sip disabled", "no sip-on", "sip-on gui") {
			return "sip-on-gui precondition", true
		}
		return bountyNoProgressReason(outcome, failure, next), true
	}
	return "", false
}

func vicinityTextMatchesTokens(text string, tokens map[string]bool) bool {
	if text == "" || len(tokens) == 0 {
		return false
	}
	compact := compactLeadKey(text)
	matches := 0
	for tok := range tokens {
		if len(tok) < 4 {
			continue
		}
		if strings.Contains(text, tok) || strings.Contains(compact, tok) {
			matches++
			if matches >= 2 || len(tok) >= 18 {
				return true
			}
		}
	}
	return false
}

func chainNodeVicinity(node chainNode) (string, string) {
	text := strings.Join([]string{node.Surface, node.LeadKey, node.Strategy, node.NextUpgrade}, " ")
	tokens := structuredVicinityTokens(text)
	entityKey, entityLabel, entityCount := singleVicinityAlias(tokens, vicinityEntityAliases)
	if entityCount != 1 {
		return "", ""
	}
	qualifierKey, qualifierLabel := preferredVicinityAlias(tokens, vicinityQualifierAliases)
	if qualifierKey == "" {
		return "", ""
	}
	return entityKey + ":" + qualifierKey, entityLabel + " " + qualifierLabel
}

type vicinityAlias struct {
	key    string
	label  string
	tokens []string
}

var vicinityEntityAliases = []vicinityAlias{
	{key: "audioaccessoryd", label: "audioaccessoryd", tokens: []string{"audioaccessoryd"}},
	{key: "bluetoothd", label: "bluetoothd", tokens: []string{"bluetoothd"}},
	{key: "diagnosticd", label: "diagnosticd", tokens: []string{"diagnosticd"}},
	{key: "diskimagesiod", label: "diskimagesiod", tokens: []string{"diskimagesiod"}},
	{key: "ditto", label: "ditto", tokens: []string{"ditto"}},
	{key: "gsscred", label: "gsscred", tokens: []string{"gsscred"}},
	{key: "iosurface", label: "IOSurface", tokens: []string{"iosurface"}},
	{key: "keyboardservices", label: "KeyboardServices", tokens: []string{"keyboardservices"}},
	{key: "mdworker", label: "mdworker", tokens: []string{"mdworker", "mdimporter", "spotlight"}},
	{key: "modelmanagerd", label: "modelmanagerd", tokens: []string{"modelmanagerd"}},
	{key: "quicklook", label: "QuickLook", tokens: []string{"quicklook", "quicklookd", "qlmanage", "qlthumbnail", "qlthumbnails", "thumbnailsagent", "quicklookthumbnailsagent"}},
	{key: "rapportd", label: "rapportd", tokens: []string{"rapportd"}},
	{key: "safari-webkit", label: "Safari/WebKit", tokens: []string{"safari", "webkit", "webcontent", "javascriptcore", "jsc"}},
	{key: "scopedbookmarkagent", label: "ScopedBookmarkAgent", tokens: []string{"scopedbookmarkagent", "scopedbookmarks"}},
	{key: "sharingd", label: "sharingd", tokens: []string{"sharingd"}},
	{key: "windowserver", label: "WindowServer", tokens: []string{"windowserver"}},
}

var vicinityQualifierAliases = []vicinityAlias{
	{key: "rti", label: "RemoteTextInput/RTI", tokens: []string{"rti", "remotetextinput", "rtiinputsystemservice", "inputsystemservice"}},
	{key: "rpnw-network-agent", label: "RPNW network agent", tokens: []string{"rpnw", "rpnwnetworkagent", "nwpid", "networkagent"}},
	{key: "log-stream", label: "log stream", tokens: []string{"oslog", "oslogeventproxy", "logstream", "log", "stream"}},
	{key: "quicklook-thumbnail", label: "thumbnail pipeline", tokens: []string{"thumbnail", "thumbnails", "thumbnailing", "qlthumbnail", "qlmanage", "preview"}},
	{key: "browser-sandbox", label: "browser sandbox", tokens: []string{"browser", "sandbox", "webcontent", "gpu", "broker", "wkwebviewconfiguration"}},
	{key: "archive-extraction", label: "archive extraction", tokens: []string{"archive", "archives", "extraction", "extract", "extractparentdir", "nonatomic"}},
	{key: "bluetooth-accessory", label: "Bluetooth accessory", tokens: []string{"bluetooth", "airpods", "audioaccessory", "audioaccessories", "bt", "ble", "peripheral", "headset", "smartrouting", "wx", "route"}},
	{key: "bookmark-extension", label: "bookmark extension", tokens: []string{"bookmark", "bookmarks", "scopedbookmark", "scopedbookmarks", "extension", "extensions"}},
	{key: "continuity-wireless", label: "Continuity/AirDrop", tokens: []string{"airdrop", "awdl", "continuity", "nearby", "nearbyaction", "nearbyinfo", "companion", "handoff", "wirelessproxd"}},
	{key: "disk-image", label: "disk image", tokens: []string{"diskimage", "diskimages", "dmg", "hdiutil", "mount", "mounting"}},
	{key: "fda-file-read", label: "FDA file-read", tokens: []string{"fda", "fileread", "file", "read", "traversal", "confused", "deputy", "xcontainer"}},
	{key: "gpu-broker", label: "GPU/broker", tokens: []string{"gpu", "broker", "iokit", "iosurface", "surface"}},
	{key: "tcc", label: "TCC", tokens: []string{"tcc", "calendar", "contacts", "camera", "microphone", "location", "tccd"}},
}

func structuredVicinityTokens(text string) map[string]bool {
	raw := strings.FieldsFunc(strings.ToLower(text), func(r rune) bool {
		return !((r >= 'a' && r <= 'z') || (r >= '0' && r <= '9'))
	})
	out := map[string]bool{}
	for _, tok := range raw {
		tok = strings.TrimSpace(tok)
		if len(tok) < 2 || genericVicinityToken(tok) {
			continue
		}
		out[tok] = true
	}
	return out
}

func singleVicinityAlias(tokens map[string]bool, aliases []vicinityAlias) (string, string, int) {
	matched := map[string]string{}
	for _, alias := range aliases {
		for _, tok := range alias.tokens {
			if tokens[tok] {
				matched[alias.key] = alias.label
				break
			}
		}
	}
	if len(matched) != 1 {
		return "", "", len(matched)
	}
	for key, label := range matched {
		return key, label, 1
	}
	return "", "", 0
}

func preferredVicinityAlias(tokens map[string]bool, aliases []vicinityAlias) (string, string) {
	for _, alias := range aliases {
		for _, tok := range alias.tokens {
			if tokens[tok] {
				return alias.key, alias.label
			}
		}
	}
	return "", ""
}

func genericVicinityToken(tok string) bool {
	if genericIdentityToken(tok) || genericEscalationMatchToken(tok) {
		return true
	}
	switch tok {
	case "yield", "submissions", "submission", "package", "blocker", "stale", "static", "lab", "lead", "leads", "bounty", "ranked", "conversion", "converted", "chain", "upgrade", "component", "metadata", "history", "runtime", "stock", "target", "artifact", "stage", "primitive", "open", "surface", "strategy",
		"denied", "deny", "baseline", "blocked", "failed", "failure", "missing", "absent", "walled", "wall", "hard", "gate", "proof", "required", "requires", "needed", "needs":
		return true
	case "infra", "infrastructure", "feedback", "transient", "verify", "verification", "verifyvm", "appleworm":
		return true
	default:
		return len(tok) < 5
	}
}

func sortedStringKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func recentNoProgressLeadAttempt(node chainNode) (string, bool) {
	return recentNoProgressLeadAttemptFromRecords(node, feedbackRecordsForYieldNext(250), outcomeEventsForYieldNext(250))
}

func recentNoProgressLeadAttemptFromRecords(node chainNode, records []learning.FeedbackRecord, outcomes []learning.OutcomeEvent) (string, bool) {
	keys := chainNodeIdentitySet(node)
	if len(keys) == 0 {
		return "", false
	}
	for i := len(records) - 1; i >= 0; i-- {
		r := records[i]
		if strings.ToLower(strings.TrimSpace(r.Kind)) != "observation" || !feedbackMatchesLead(keys, r) {
			continue
		}
		outcome := strings.ToLower(strings.TrimSpace(r.Outcome))
		failure := strings.ToLower(strings.TrimSpace(r.FailureClass))
		next := strings.ToLower(strings.TrimSpace(r.NextAction))
		if containsAny(outcome, "hold", "wall", "rejected", "invalid") ||
			containsAny(failure, "no-distinct-victim", "reachability-wall", "transient-infra") ||
			containsAny(next, "retry-later", "convert") {
			return bountyNoProgressReason(outcome, failure, next), true
		}
	}
	for _, event := range outcomes {
		if !outcomeMatchesLead(keys, event) {
			continue
		}
		outcome := strings.ToLower(strings.TrimSpace(event.Outcome))
		if containsAny(outcome, "hold", "parsed", "rejected", "invalid", "infra_error") {
			return strings.ReplaceAll(outcome, "_", "-") + " outcome", true
		}
	}
	return "", false
}

func chainNodeIdentitySet(node chainNode) map[string]bool {
	keys := map[string]bool{}
	for _, raw := range []string{node.LeadKey, node.Surface, node.Strategy} {
		raw = strings.TrimSpace(raw)
		for _, key := range []string{strings.ToLower(raw), compactLeadKey(raw)} {
			if key != "" {
				keys[key] = true
			}
		}
		for _, tok := range identityTokens(raw) {
			keys[tok] = true
		}
	}
	return keys
}

func feedbackMatchesLead(keys map[string]bool, r learning.FeedbackRecord) bool {
	lead := strings.ToLower(strings.TrimSpace(r.Lead))
	if lead != "" && keys[lead] {
		return true
	}
	if compact := compactLeadKey(r.Lead); compact != "" && keys[compact] {
		return true
	}
	return bountyTextOverlaps(keys, r.Lead+" "+r.Target+" "+r.Boundary+" "+r.Input+" "+r.OracleResult+" "+r.Artifact)
}

func outcomeMatchesLead(keys map[string]bool, e learning.OutcomeEvent) bool {
	for _, raw := range []string{e.Surface, e.Strategy, e.Location} {
		if key := strings.ToLower(strings.TrimSpace(raw)); key != "" && keys[key] {
			return true
		}
		if compact := compactLeadKey(raw); compact != "" && keys[compact] {
			return true
		}
	}
	return bountyTextOverlaps(keys, e.Surface+" "+e.Strategy+" "+e.Location)
}

func recentNoProgressChainAttempt(row chainComposition) (learning.OutcomeEvent, bool) {
	event, _, ok := recentNoProgressChainAttemptFromEvents(row, outcomeEventsForYieldNext(250))
	return event, ok
}

func filterSuppressedConversionPressureCompositions(rows []chainComposition, records []learning.FeedbackRecord) []chainComposition {
	if len(rows) == 0 || len(records) == 0 {
		return rows
	}
	out := make([]chainComposition, 0, len(rows))
	for _, row := range rows {
		if _, ok := recentSuppressedConversionPressureFeedback(row, records); ok {
			continue
		}
		out = append(out, row)
	}
	return out
}

func recentSuppressedConversionPressureFeedback(row chainComposition, records []learning.FeedbackRecord) (string, bool) {
	for i := len(records) - 1; i >= 0; i-- {
		r := records[i]
		if strings.ToLower(strings.TrimSpace(r.Kind)) != "observation" || !feedbackMatchesChainComposition(row, r) {
			continue
		}
		outcome := normalizeBountyAttemptState(r.Outcome)
		failure := normalizeBountyAttemptState(r.FailureClass)
		next := normalizeBountyAttemptState(r.NextAction)
		if (next == "suppress" || next == "revoke") && (bountyFeedbackBlockerFailure(failure) || bountyFeedbackBlockerOutcome(outcome)) {
			return bountyNoProgressReason(outcome, failure, next), true
		}
		return "", false
	}
	return "", false
}

func feedbackMatchesChainComposition(row chainComposition, r learning.FeedbackRecord) bool {
	rowLead := strings.ToLower(strings.TrimSpace(row.LeadKey))
	recordLead := strings.ToLower(strings.TrimSpace(r.Lead))
	if rowLead != "" && rowLead == recordLead {
		return true
	}
	rowToken := compactLeadKey(row.LeadKey)
	recordToken := compactLeadKey(r.Lead)
	if rowToken != "" && recordToken != "" && (strings.HasSuffix(rowToken, recordToken) || strings.HasSuffix(recordToken, rowToken)) {
		return true
	}
	if rowLead != "" && recordLead != "" {
		return false
	}
	rowText := strings.Join([]string{row.LeadKey, row.Surface, row.Strategy, row.FAR}, " ")
	recordText := strings.Join([]string{r.Lead, r.Target, r.Boundary, r.Input, r.OracleResult, r.Artifact, r.MemoryWrite}, " ")
	return distinctiveTokenOverlap(rowText, recordText) >= 2
}

func recentNoProgressChainAttemptFromEvents(row chainComposition, outcomes []learning.OutcomeEvent) (learning.OutcomeEvent, int, bool) {
	leadKey := strings.ToLower(strings.TrimSpace(row.LeadKey))
	if leadKey == "" && strings.TrimSpace(row.Surface+row.Strategy+row.FAR) == "" {
		return learning.OutcomeEvent{}, 0, false
	}
	var latest learning.OutcomeEvent
	count := 0
	for i := len(outcomes) - 1; i >= 0; i-- {
		event := outcomes[i]
		if !chainAttemptMatchesComposition(row, event) {
			continue
		}
		outcome := strings.ToLower(strings.TrimSpace(event.Outcome))
		switch outcome {
		case "hold", "parsed", "rejected":
			if count == 0 {
				latest = event
			}
			count++
		default:
			return learning.OutcomeEvent{}, 0, false
		}
	}
	return latest, count, count > 0
}

// chainLaneSatisfiedByFeedback reports whether a typed observation already satisfied the lane for the lead:
// same lead, typed Lane equal to the lane, outcome not a no-progress class, failure_class none, a non-empty
// artifact, and next_action convert|package. Keys off typed fields only, never prose.
func chainLaneSatisfiedByFeedback(leadKey, lane string, records []learning.FeedbackRecord) bool {
	leadKey = strings.TrimSpace(leadKey)
	lane = strings.TrimSpace(lane)
	if leadKey == "" || lane == "" {
		return false
	}
	for _, r := range records {
		if strings.ToLower(strings.TrimSpace(r.Kind)) != "observation" ||
			!strings.EqualFold(strings.TrimSpace(r.Lane), lane) ||
			!strings.EqualFold(strings.TrimSpace(r.Lead), leadKey) {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(r.Outcome)) {
		case "", "hold", "wall", "rejected", "invalid", "illegal", "error", "blocked":
			continue
		}
		if fc := strings.ToLower(strings.TrimSpace(r.FailureClass)); fc != "" && fc != "none" {
			continue
		}
		if strings.TrimSpace(r.Artifact) == "" {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(r.NextAction)) {
		case "convert", "package":
			return true
		}
	}
	return false
}

func recentNoProgressLaneAttempt(lane string) (string, bool) {
	return recentNoProgressLaneAttemptFromRecords(lane, feedbackRecordsForYieldNext(250), outcomeEventsForYieldNext(250))
}

func recentNoProgressLaneAttemptFromRecords(lane string, records []learning.FeedbackRecord, outcomeRecords ...[]learning.OutcomeEvent) (string, bool) {
	reason, _, ok := recentNoProgressLaneAttemptClassFromRecords(lane, records, outcomeRecords...)
	return reason, ok
}

func recentNoProgressLaneAttemptClassFromRecords(lane string, records []learning.FeedbackRecord, outcomeRecords ...[]learning.OutcomeEvent) (string, bountyNoProgressClass, bool) {
	lane = strings.ToLower(strings.TrimSpace(lane))
	if lane == "" {
		return "", "", false
	}
	count := 0
	reason := ""
	class := bountyNoProgressGeneric
	for i := len(records) - 1; i >= 0; i-- {
		r := records[i]
		if strings.ToLower(strings.TrimSpace(r.Kind)) != "observation" {
			continue
		}
		text := strings.ToLower(strings.Join([]string{r.Lead, r.Target, r.Boundary, r.Input, r.OracleResult, r.Artifact, r.MemoryWrite}, " "))
		if !strings.Contains(text, lane) {
			continue
		}
		outcome := strings.ToLower(strings.TrimSpace(r.Outcome))
		failure := strings.ToLower(strings.TrimSpace(r.FailureClass))
		next := strings.ToLower(strings.TrimSpace(r.NextAction))
		if feedbackResourceDeltaClearsBlocker(records, r) {
			continue
		}
		if !containsAny(outcome, "hold", "wall", "rejected", "invalid") &&
			!containsAny(failure, "no-distinct-victim", "reachability-wall", "transient-infra", "sip-artifact") &&
			!containsAny(next, "retry-later", "convert") {
			continue
		}
		recordClass := bountyNoProgressClassForFeedback(failure, r.FailureSubtype)
		if structuredTerminalLaneObservation(lane, r, outcome, failure, next) {
			return bountyNoProgressReason(outcome, failure, next), recordClass, true
		}
		// A typed resource absence is already an event-driven park. Requiring a
		// second identical miss only burns another worker cycle before the queue
		// reflects the state that feedback admission already enforces.
		if next == "retry-later" && (recordClass == bountyNoProgressPrerequisiteMissing || recordClass == bountyNoProgressTransientInfraTart) {
			return bountyNoProgressReason(outcome, failure, next), recordClass, true
		}
		count++
		if reason == "" {
			reason = bountyNoProgressReason(outcome, failure, next)
			class = recordClass
		}
		if count >= 2 {
			return reason, class, true
		}
	}
	outcomes := []learning.OutcomeEvent(nil)
	if len(outcomeRecords) > 0 {
		outcomes = outcomeRecords[0]
	} else {
		outcomes = outcomeEventsForYieldNext(250)
	}
	for _, event := range outcomes {
		if !strings.Contains(strings.ToLower(strings.Join([]string{event.Surface, event.Strategy, event.Location, event.Note}, " ")), lane) {
			continue
		}
		outcome := strings.ToLower(strings.TrimSpace(event.Outcome))
		if !containsAny(outcome, "hold", "parsed", "rejected", "invalid", "infra_error") {
			continue
		}
		count++
		if reason == "" {
			reason = strings.ReplaceAll(outcome, "_", "-") + " outcome"
			class = bountyNoProgressClassForOutcome(outcome)
		}
		if count >= 2 {
			return reason, class, true
		}
	}
	return "", "", false
}

func feedbackResourceDeltaClearsBlocker(records []learning.FeedbackRecord, blocker learning.FeedbackRecord) bool {
	subtype := strings.ToLower(strings.TrimSpace(blocker.FailureSubtype))
	if subtype == "" {
		return false
	}
	perLead := subtype == "producer-absent" || subtype == "prerequisite-missing"
	for _, delta := range records {
		if !delta.ResourceDelta || delta.Unix <= blocker.Unix ||
			!strings.EqualFold(strings.TrimSpace(delta.FailureSubtype), subtype) {
			continue
		}
		if !perLead || strings.TrimSpace(delta.Lead) == strings.TrimSpace(blocker.Lead) {
			return true
		}
	}
	return false
}

func structuredTerminalLaneObservation(lane string, r learning.FeedbackRecord, outcome, failure, next string) bool {
	lead := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(r.Lead)), "yield:")
	if lead != "chain-lane-cluster:"+lane {
		return false
	}
	switch outcome {
	case "wall", "rejected":
		return true
	}
	switch failure {
	case "no-distinct-victim", "reachability-wall", "sip-artifact":
		return true
	}
	switch next {
	case "suppress", "pivot":
		return true
	}
	return false
}

func laneNoProgressCooldownPenalty(reason string) int {
	if laneNoProgressIsInvalidCommand(reason) {
		return 85
	}
	return 35
}

func laneNoProgressIsInvalidCommand(reason string) bool {
	low := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(reason), "_", "-"))
	return strings.Contains(low, "invalid-command") || strings.Contains(low, "invalid command")
}

// applyChainLaneNoProgressGate upgrades a chain-upgrade or stale-stage row from a weak
// "routed-no-progress" annotation to a structural gate when the lane-level blocker is one
// that will not change without an external prerequisite delta (missing producer/hardware,
// signing profile, Tart VM, or a paired current-build reachability wall). This stops the
// same high-reward lead from re-surfacing every cycle and only lets it back in when the
// prerequisite actually changes.
func applyChainLaneNoProgressGate(item *yieldNextItem, lane, reason string, class bountyNoProgressClass) {
	// Hardware-gated lanes (iOS/iPadOS device, wireless proximity) cannot be
	// unblocked by method rotation alone. If the no-progress class is generic,
	// upgrade it to prerequisite-missing so the queue routes it to
	// external-admission instead of method-rotation.
	if class == bountyNoProgressGeneric && laneIDHardwareGated(lane) {
		class = bountyNoProgressPrerequisiteMissing
	}
	item.BlockerClass = yieldNextBlockerClassForBountyNoProgress(class)
	switch class {
	case bountyNoProgressPrerequisiteMissing, bountyNoProgressTransientInfraTart:
		item.Priority -= 120
		item.Status = "prerequisite-gated"
		item.StatusNote = reason
		item.HardwareGated = true
		item.Why = fmt.Sprintf("%s; recent lane-level prerequisite gate %s (%s), retry only after structured hardware/producer availability changes or a new no-hardware method exists", item.Why, lane, reason)
		item.RequiredArtifact = fmt.Sprintf("%s; re-entry prerequisite: structured hardware/producer availability marker or new trigger method that does not require the absent target", item.RequiredArtifact)
		item.RejectIf = fmt.Sprintf("re-enters same hardware/prerequisite wall without structured availability or new producer evidence; %s", item.RejectIf)
	case bountyNoProgressCurrentBuildWall:
		item.Priority -= 90
		item.Status = "build-frozen-wall"
		item.StatusNote = reason
		item.Why = fmt.Sprintf("%s; current build has a paired reachability-wall result (%s), retry only after build change or a new concrete method/mediator", item.Why, reason)
		item.RequiredArtifact = fmt.Sprintf("%s; re-entry prerequisite: current build differs from the paired wall or a new concrete method/mediator is evidenced before repeating this lane", item.RequiredArtifact)
		item.RejectIf = fmt.Sprintf("re-enters same current-build reachability wall without build change or new method/mediator evidence; %s", item.RejectIf)
	default:
		item.Priority -= laneNoProgressCooldownPenalty(reason)
		item.Status = "routed-no-progress"
		item.StatusNote = reason
		if laneNoProgressIsInvalidCommand(reason) {
			item.Why = fmt.Sprintf("%s; recent lane-level no-progress for %s (%s; lane command contract failed), repair lane before retrying", item.Why, lane, reason)
		} else {
			item.Why = fmt.Sprintf("%s; recent lane-level no-progress for %s (%s), prefer another lane or host unless new method", item.Why, lane, reason)
		}
	}
}

func chainAttemptMatchesComposition(row chainComposition, event learning.OutcomeEvent) bool {
	rowLead := strings.ToLower(strings.TrimSpace(row.LeadKey))
	eventExplicitLead := strings.ToLower(strings.TrimSpace(event.Lead))
	if rowLead != "" && eventExplicitLead != "" {
		if rowLead == eventExplicitLead {
			return true
		}
		rowToken := compactLeadKey(row.LeadKey)
		eventToken := compactLeadKey(event.Lead)
		if rowToken != "" && eventToken != "" &&
			(strings.HasSuffix(rowToken, eventToken) || strings.HasSuffix(eventToken, rowToken)) {
			return true
		}
		return false
	}
	eventLead := strings.ToLower(strings.TrimSpace(event.Surface + ":" + event.Strategy))
	if rowLead != "" && eventLead == rowLead {
		return true
	}
	rowSurface := strings.ToLower(strings.TrimSpace(row.Surface))
	rowStrategy := strings.ToLower(strings.TrimSpace(row.Strategy))
	eventSurface := strings.ToLower(strings.TrimSpace(event.Surface))
	eventStrategy := strings.ToLower(strings.TrimSpace(event.Strategy))
	if rowSurface != "" && rowSurface == eventSurface && rowStrategy != "" && rowStrategy == eventStrategy {
		return true
	}
	rowFAR := strings.ToLower(strings.TrimSpace(row.FAR))
	eventFAR := strings.ToLower(strings.TrimSpace(event.FAR))
	if rowFAR != "" && rowFAR == eventFAR {
		return true
	}
	rowToken := compactLeadKey(strings.Join([]string{row.LeadKey, row.Surface, row.Strategy}, " "))
	eventToken := compactLeadKey(strings.Join([]string{event.Surface, event.Strategy}, " "))
	if rowToken != "" && eventToken != "" &&
		(strings.HasSuffix(rowToken, eventToken) || strings.HasSuffix(eventToken, rowToken)) {
		return true
	}
	return distinctiveTokenOverlap(
		strings.Join([]string{row.LeadKey, row.Surface, row.Strategy}, " "),
		strings.Join([]string{event.Surface, event.Strategy, event.Location}, " "),
	) >= 2
}

func distinctiveTokenOverlap(a, b string) int {
	seenA := map[string]bool{}
	for _, tok := range identityTokens(a) {
		seenA[tok] = true
	}
	overlap := 0
	seenB := map[string]bool{}
	for _, tok := range identityTokens(b) {
		if seenB[tok] {
			continue
		}
		seenB[tok] = true
		if seenA[tok] {
			overlap++
		}
	}
	return overlap
}

func distinctiveEscalationTokenOverlap(a, b string) int {
	seenA := map[string]bool{}
	for _, tok := range identityTokens(a) {
		if genericEscalationMatchToken(tok) {
			continue
		}
		seenA[tok] = true
	}
	overlap := 0
	seenB := map[string]bool{}
	for _, tok := range identityTokens(b) {
		if genericEscalationMatchToken(tok) || seenB[tok] {
			continue
		}
		seenB[tok] = true
		if seenA[tok] {
			overlap++
		}
	}
	return overlap
}

func genericEscalationMatchToken(tok string) bool {
	switch tok {
	case "apple", "bounty", "ranked", "system", "systems", "service", "services", "xpc", "mach", "runtime", "trace", "disasm", "diff":
		return true
	default:
		return false
	}
}

func identityTokens(s string) []string {
	raw := strings.FieldsFunc(strings.ToLower(s), func(r rune) bool {
		return !((r >= 'a' && r <= 'z') || (r >= '0' && r <= '9'))
	})
	var out []string
	for _, tok := range raw {
		if len(tok) < 4 || genericIdentityToken(tok) {
			continue
		}
		out = append(out, tok)
	}
	return out
}

func genericIdentityToken(tok string) bool {
	switch tok {
	case "work", "hold", "parsed", "rejected", "outcome", "runtime", "primitive", "conversion",
		"lane", "target", "flag", "harness", "factory", "current", "build", "focus",
		"structure", "preserving", "fuzz", "apple", "macos", "crash", "evidence",
		"attempt", "privileged", "consumer", "default", "sandbox", "protected",
		"control", "controlled", "upgrade", "stage", "finding", "chain", "type", "confusion",
		"app", "apps", "application", "applications", "leak", "leaks", "denied", "baseline",
		"kernel", "parser", "producer", "owned", "route", "reach", "plus", "25f84":
		return true
	case "race", "toctou", "symlink", "archive", "extraction":
		return true
	default:
		return false
	}
}

func chainNodeKnownWall(node chainNode) (string, bool) {
	return chainNodeKnownWallWithOptions(node, yieldNextOptions{}.withLedgers())
}

func chainNodeKnownWallWithOptions(node chainNode, opts yieldNextOptions) (string, bool) {
	low := strings.ToLower(strings.Join([]string{
		node.LeadKey,
		node.Surface,
		node.Strategy,
		node.Stage,
		node.Artifact,
		node.Evidence,
		node.NextUpgrade,
	}, " "))
	identity := strings.ToLower(strings.Join([]string{node.LeadKey, node.Surface, node.Strategy}, " "))
	if packageTextMatchesDenylist(identity) {
		return "matches submitted/dead surface denylist; hunt an unfixed sibling instead", true
	}
	if containsAny(low, "metadata", "path leak", "history", "fsevents", "recentitems") &&
		!containsAny(low, "protected bytes", "pixels", "credentials", "tcc.db", "flag_captured", "arbitrary read", "controlled read", "location readback") {
		return "metadata/path/history-only impact is policy-dead unless upgraded to protected contents or state mutation", true
	}
	if reason, ok := chainNodeWalledEscalationReason(node, opts); ok {
		return reason, true
	}
	if reason, ok := chainNodeClosedRelatedHardWallReason(node); ok {
		return reason, true
	}
	return "", false
}

func chainNodeWalledEscalationReason(node chainNode, opts yieldNextOptions) (string, bool) {
	opts = opts.withLedgers()
	for _, esc := range opts.walledEscalations {
		if !chainNodeMatchesEscalation(node, esc) {
			continue
		}
		reason := strings.TrimSpace(esc.WallReason)
		if reason == "" {
			reason = "matched walled escalation; tier-changing new evidence required before chain-upgrade"
		}
		return reason, true
	}
	return "", false
}

func chainNodeMatchesEscalation(node chainNode, esc learning.Escalation) bool {
	nodeLead := strings.ToLower(strings.TrimSpace(node.LeadKey))
	escLead := strings.ToLower(strings.TrimSpace(esc.LeadKey))
	if nodeLead != "" && nodeLead == escLead {
		return true
	}
	nodeToken := compactLeadKey(nodeLead)
	escToken := compactLeadKey(escLead)
	if nodeToken != "" && escToken != "" &&
		(strings.HasSuffix(nodeToken, escToken) || strings.HasSuffix(escToken, nodeToken)) {
		return true
	}
	if nodeSurfaceAliasMatchesEscalation(node, esc) {
		return true
	}
	nodeSurface := strings.ToLower(strings.TrimSpace(node.Surface))
	escSurface := strings.ToLower(strings.TrimSpace(esc.Surface))
	nodeFAR := strings.ToLower(strings.TrimSpace(node.FAR))
	escFAR := strings.ToLower(strings.TrimSpace(esc.FAR))
	if nodeSurface != "" && nodeSurface == escSurface && nodeFAR != "" && nodeFAR == escFAR {
		return true
	}
	if nodeSurface != "" && nodeSurface == escSurface {
		nodeEvidence := strings.ToLower(strings.TrimSpace(node.Evidence))
		escEvidence := strings.ToLower(strings.TrimSpace(esc.Evidence))
		if nodeEvidence != "" && escEvidence != "" && nodeEvidence == escEvidence {
			return true
		}
		nodeSpecific := strings.Join([]string{node.LeadKey, node.Strategy, node.Evidence}, " ")
		escSpecific := strings.Join([]string{esc.LeadKey, esc.Evidence}, " ")
		return distinctiveEscalationTokenOverlap(nodeSpecific, escSpecific) >= 2
	}
	return false
}

func nodeSurfaceAliasMatchesEscalation(node chainNode, esc learning.Escalation) bool {
	nodeAliases := structuredChainSurfaceAliases(node.LeadKey, node.Surface, node.Strategy)
	escAliases := structuredChainSurfaceAliases(esc.LeadKey, esc.Surface, "")
	if len(nodeAliases) == 0 || len(escAliases) == 0 {
		return false
	}
	for alias := range nodeAliases {
		if escAliases[alias] {
			return true
		}
	}
	return false
}

func structuredChainSurfaceAliases(parts ...string) map[string]bool {
	aliases := map[string]bool{}
	lows := make([]string, 0, len(parts))
	for _, raw := range parts {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		lows = append(lows, strings.ToLower(raw))
		compact := compactLeadKey(raw)
		switch {
		case strings.Contains(compact, "scsitaskuserclient"):
			aliases["scsitaskuserclient"] = true
		}
	}
	if browserWebContentFirstStageAlias(lows) {
		aliases["browser-webcontent-first-stage-prerequisite"] = true
	}
	return aliases
}

func browserWebContentFirstStageAlias(lows []string) bool {
	if browserWebContentWallAlias(lows) {
		return true
	}
	return safariWebContentGPUBrokerBountyAlias(lows)
}

func browserWebContentWallAlias(lows []string) bool {
	for _, low := range lows {
		normalized := strings.Join(strings.Fields(low), " ")
		switch normalized {
		case "browser:webcontent", "browser/webcontent", "browser webcontent", "browser-webcontent":
			return true
		}
		if strings.HasPrefix(normalized, "browser:webcontent:") || strings.HasPrefix(normalized, "browser/webcontent/") {
			return true
		}
	}
	return false
}

func safariWebContentGPUBrokerBountyAlias(lows []string) bool {
	hasSurface := false
	hasBountyChain := false
	for _, low := range lows {
		compact := compactLeadKey(low)
		if strings.HasPrefix(compact, "safariwebkitwebcontentgpubroker") ||
			strings.HasPrefix(compact, "safariwebkitjavascriptcorewebcontentgpuandbrokerservices") {
			hasSurface = true
		}
		if strings.Contains(compact, "bountyranked") ||
			strings.Contains(compact, "browsersandboxescape") ||
			strings.Contains(compact, "browserchainlane") {
			hasBountyChain = true
		}
	}
	return hasSurface && hasBountyChain
}

func compactLeadKey(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func bountyLeadIdentityVariants(raw string) []string {
	seen := map[string]bool{}
	var out []string
	add := func(s string) {
		s = strings.ToLower(strings.TrimSpace(s))
		if s == "" || seen[s] {
			return
		}
		seen[s] = true
		out = append(out, s)
	}
	addWithCompact := func(s string) {
		add(s)
		if compact := compactLeadKey(s); compact != "" {
			add(compact)
		}
	}
	base := strings.ToLower(strings.TrimSpace(raw))
	if base == "" {
		return nil
	}
	addWithCompact(base)
	stripped := strings.TrimPrefix(base, "yield:")
	addWithCompact(stripped)
	for i := 0; i < len(out); i++ {
		for _, alias := range knownBountyLeadAliases(out[i]) {
			addWithCompact(alias)
		}
	}
	return out
}

func bountyLeadLeaseIdentityVariants(raw string) []string {
	seen := map[string]bool{}
	var out []string
	add := func(s string) {
		s = strings.ToLower(strings.TrimSpace(s))
		if s == "" || seen[s] {
			return
		}
		seen[s] = true
		out = append(out, s)
	}
	base := strings.ToLower(strings.TrimSpace(raw))
	if base == "" {
		return nil
	}
	add(base)
	stripped := strings.TrimPrefix(base, "yield:")
	add(stripped)
	add("yield:" + stripped)
	for i := 0; i < len(out); i++ {
		for _, alias := range knownBountyLeadAliases(out[i]) {
			alias = strings.TrimPrefix(alias, "yield:")
			add(alias)
			add("yield:" + alias)
		}
	}
	return out
}

func knownBountyLeadAliases(raw string) []string {
	key := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(raw)), "yield:")
	switch key {
	case "research-intel-thumbnail-zero-click-victim-artifact-template":
		return []string{"research-intel-thumbnail-zero-client-victim-artifact-template"}
	case "research-intel-thumbnail-zero-client-victim-artifact-template":
		return []string{"research-intel-thumbnail-zero-click-victim-artifact-template"}
	case "thumbnail-zero-click-victim-artifact-template":
		return []string{"thumbnail-zero-client-victim-artifact-template"}
	case "thumbnail-zero-client-victim-artifact-template":
		return []string{"thumbnail-zero-click-victim-artifact-template"}
	default:
		return nil
	}
}

func hardwareGatedSubmissionPackageNames(root string, options ...yieldNextOptions) map[string]bool {
	blocked := map[string]bool{}
	var opts yieldNextOptions
	if len(options) > 0 {
		opts = options[0]
	}
	opts = opts.withLedgers()
	for _, e := range opts.openEscalations {
		name := submissionPackageNameFromLead(e.LeadKey)
		if name == "" {
			continue
		}
		gated := escalationRequiresAbsentHardware(e)
		if !gated && strings.TrimSpace(root) != "" {
			gated = packageRequiresAbsentHardware(filepath.Join(root, name))
		}
		if !gated {
			continue
		}
		blocked[name] = true
	}
	return blocked
}

func packageDirHardwareGated(dir string, blocked map[string]bool) bool {
	if len(blocked) == 0 {
		return false
	}
	return blocked[filepath.Base(filepath.Clean(dir))]
}

func submissionPackageNameFromLead(raw string) string {
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(s, "yield:")
	s = strings.TrimPrefix(s, "./")
	parts := strings.FieldsFunc(s, func(r rune) bool { return r == '/' || r == '\\' })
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
	return ""
}

func escalationRequiresAbsentHardware(e learning.Escalation) bool {
	return absentHardwareLabelFromText(hardwareEscalationText(e)) != ""
}

func packageRequiresAbsentHardware(dir string) bool {
	text := strings.ToLower(strings.Join([]string{filepath.Base(dir), readPackageText(dir)}, " "))
	return absentHardwareLabelFromText(text) != ""
}

type hardwareSynthesisGroup struct {
	key         string
	label       string
	escalations []learning.Escalation
	maxAttempts int
}

func yieldNextFromHardwareSynthesis(options ...yieldNextOptions) []yieldNextItem {
	var opts yieldNextOptions
	if len(options) > 0 {
		opts = options[0]
	}
	opts = opts.withLedgers()
	openEscalations := opts.openEscalations
	if len(openEscalations) == 0 {
		return nil
	}
	recovered := opts.recoveredHardware
	if recovered == nil {
		recovered = recoveredHardwareSynthesisClasses()
	}
	groups := map[string]*hardwareSynthesisGroup{}
	for _, e := range openEscalations {
		key, label := activeHardwareSynthesisClass(e, recovered)
		if key == "" {
			continue
		}
		g := groups[key]
		if g == nil {
			g = &hardwareSynthesisGroup{key: key, label: label}
			groups[key] = g
		}
		g.escalations = append(g.escalations, e)
		g.maxAttempts = maxInt(g.maxAttempts, maxInt(e.AttemptsSinceProgress, e.Attempts))
	}
	if len(groups) == 0 {
		return nil
	}
	out := make([]yieldNextItem, 0, len(groups))
	resourceFeedback := opts.bountyFeedback
	if len(resourceFeedback) == 0 {
		resourceFeedback = opts.feedback
	}
	for _, g := range groups {
		if hardwareSynthesisGroupResolved(g) {
			continue
		}
		leadKey := "hardware-synthesis:" + g.key
		if leadAwaitingResourceDelta(leadKey, resourceFeedback) {
			continue
		}
		sort.SliceStable(g.escalations, func(i, j int) bool {
			ai := maxInt(g.escalations[i].AttemptsSinceProgress, g.escalations[i].Attempts)
			aj := maxInt(g.escalations[j].AttemptsSinceProgress, g.escalations[j].Attempts)
			if ai != aj {
				return ai > aj
			}
			return g.escalations[i].LeadKey < g.escalations[j].LeadKey
		})
		related := make([]string, 0, len(g.escalations))
		for _, e := range g.escalations {
			if key := strings.TrimSpace(e.LeadKey); key != "" {
				related = append(related, key)
			}
		}
		priority := 88 + minInt(12, len(g.escalations)*3) + minInt(14, g.maxAttempts/20)
		out = append(out, yieldNextItem{
			Kind:             yieldQueueKindHardwareSynthesis,
			Priority:         priority,
			LeadKey:          leadKey,
			RelatedLeadKeys:  limitStrings(related, 12),
			Skill:            "lead-brainstorm",
			NextCommand:      fmt.Sprintf("./bin/appleworm-mem workspace -search %s && ./bin/appleworm-mem escalate-list -status open", shellQuote(g.label)),
			Why:              fmt.Sprintf("%d open escalation(s) cheap-skip on %s; run one synthesis audit instead of burning per-lead cycles", len(g.escalations), g.label),
			RequiredArtifact: hardwareSynthesisRequiredArtifact(g.key),
			RejectIf:         "the row is treated as permanent hardware wall without a software substitute attempt, replay/virtualization audit, or exact physical-only root cause recorded against related leads",
		})
	}
	sortYieldNextItems(out)
	return out
}

func hardwareEscalationText(e learning.Escalation) string {
	return strings.ToLower(strings.Join([]string{e.LeadKey, e.Surface, e.NextMutation, e.WallReason}, " "))
}

func hardwareSynthesisClass(e learning.Escalation) (string, string) {
	if key, label := explicitHardwareSynthesisLeadClass(e.LeadKey); key != "" {
		return key, label
	}
	text := hardwareEscalationText(e)
	label := absentHardwareLabelFromText(text)
	if label == "" {
		return "", ""
	}
	switch label {
	case "bluetooth":
		return "bluetooth", "Bluetooth peripheral/accessory blocker"
	case "companion":
		return "companion", "paired companion iPhone/iPad blocker"
	case "external-volume":
		return "external-volume", "external/removable volume blocker"
	case "smb-netauth":
		return "smb-netauth", "SMB/NetAuth producer-session blocker"
	case "tart-vm":
		return "tart-vm", "SIP-on Tart/verify-vm resource blocker"
	case "gui-session":
		return "gui-session", "unlocked GUI/console session blocker"
	case "specific":
		return hardwareSpecificSynthesisClass(text)
	default:
		return label, label + " blocker"
	}
}

func activeHardwareSynthesisClass(e learning.Escalation, recovered map[string]bool) (string, string) {
	if hardwareSynthesisAdminLeadKey(e.LeadKey) {
		return "", ""
	}
	key, label := hardwareSynthesisClass(e)
	if key == "" || !recovered[key] {
		return key, label
	}
	return "", ""
}

func hardwareSynthesisAdminLeadKey(leadKey string) bool {
	key := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(leadKey, "yield:")))
	return strings.HasPrefix(key, "hardware-synthesis:") ||
		strings.HasPrefix(key, "hardware-synthesis_") ||
		strings.HasPrefix(key, "yield-hardware-synthesis-") ||
		strings.HasPrefix(key, "capability-opportunity:") ||
		strings.HasPrefix(key, "capability-opportunity_") ||
		learning.BlockerUnlockLeadKey(key)
}

func hardwareSynthesisGroupResolved(g *hardwareSynthesisGroup) bool {
	for _, e := range g.escalations {
		if hardwareSynthesisAuditResolved(e) {
			return true
		}
	}
	return false
}

// hardwareSynthesisAuditResolved prefers the escalation's STRUCTURED AuditResolution and only
// falls back to the phrase matcher for rows written before the field existed. The matcher reads
// two dozen accreted phrases out of a free-text blob, so rewording a wall note used to flip a
// lead between resolved and open with no change in substance.
func hardwareSynthesisAuditResolved(e learning.Escalation) bool {
	switch strings.ToLower(strings.TrimSpace(e.AuditResolution)) {
	case "resolved":
		return true
	case "open":
		return false
	}
	return hardwareSynthesisAuditResolvedText(hardwareEscalationText(e))
}

func hardwareSynthesisAuditResolvedText(text string) bool {
	text = strings.ToLower(strings.Join(strings.Fields(text), " "))
	if text == "" {
		return false
	}
	if strings.Contains(text, "required artifact satisfied") {
		return true
	}
	if strings.Contains(text, "hardware/state blocker") &&
		strings.Contains(text, "keep open") &&
		strings.Contains(text, "parked") {
		return true
	}
	if strings.Contains(text, "after synthesis audit") &&
		strings.Contains(text, "keep parked") {
		return true
	}
	if containsAny(text,
		"fresh synthesis audit",
		"fresh shared audit",
		"shared synthesis audit",
		"shared 25f84 synthesis audit",
	) {
		return true
	}
	if strings.Contains(text, "no new") &&
		strings.Contains(text, "delta") &&
		containsAny(text, "owned smb/session", "smb session", "smb/server", "endpoint delta") {
		return true
	}
	if strings.Contains(text, "retry only after") &&
		strings.Contains(text, "delta") &&
		containsAny(text, "owned smb", "smb/session", "smb session", "endpoint delta") {
		return true
	}
	if strings.Contains(text, "cgssessionscreenislocked") &&
		containsAny(text, "no operator unlock", "no unlock creds", "locked since") {
		return true
	}
	if containsAny(text, "fresh verify-gate", "pre-parser") &&
		containsAny(text, "controllerinfo nil", "power0", "no distinct peer replay capture") {
		return true
	}
	return false
}

func recoveredHardwareSynthesisClasses() map[string]bool {
	out := map[string]bool{}
	if tartVMCapabilityRecoveredFromPipelineLatest(filepath.Join("data", "learning", "pipeline_latest.json"), time.Now()) {
		out["tart-vm"] = true
	}
	return out
}

type yieldPipelineLatestSnapshot struct {
	GeneratedAt string `json:"generated_at"`
	Metrics     struct {
		CapabilityGates struct {
			Rows []yieldCapabilityGateRow `json:"rows"`
		} `json:"capability_gates"`
	} `json:"metrics"`
}

type yieldCapabilityGateRow struct {
	Key         string `json:"key"`
	Configured  string `json:"configured"`
	Present     bool   `json:"present"`
	Fresh       bool   `json:"fresh"`
	LatestState string `json:"latest_state"`
}

func tartVMCapabilityRecoveredFromPipelineLatest(path string, now time.Time) bool {
	ok, _, known := tartVMCapabilityStateFromPipelineLatest(path, now)
	return known && ok
}

func tartVMCapabilityStateFromPipelineLatest(path string, now time.Time) (bool, string, bool) {
	info, err := os.Stat(path)
	if err != nil || now.Sub(info.ModTime()) > 2*time.Hour {
		return false, "", false
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return false, "", false
	}
	var doc yieldPipelineLatestSnapshot
	if err := json.Unmarshal(raw, &doc); err != nil {
		return false, "", false
	}
	if doc.GeneratedAt == "" {
		return false, "", false
	}
	generated, err := time.Parse(time.RFC3339Nano, doc.GeneratedAt)
	if err != nil {
		return false, "", false
	}
	if age := now.Sub(generated); age < -5*time.Minute || age > 2*time.Hour {
		return false, "", false
	}
	required := []string{"sip-on-tart", "verify-vm-tart"}
	var details []string
	for _, key := range required {
		row, ok := yieldCapabilityGateByKey(doc.Metrics.CapabilityGates.Rows, key)
		if !ok {
			return false, "", false
		}
		details = append(details, yieldCapabilityGateDetail(row))
		if !yieldCapabilityGateRowHealthy(row) {
			return false, "pipeline capability gates blocked: " + strings.Join(details, "; "), true
		}
	}
	return true, "pipeline capability gates healthy: " + strings.Join(details, "; "), true
}

func yieldCapabilityGateHealthy(rows []yieldCapabilityGateRow, key string) bool {
	row, ok := yieldCapabilityGateByKey(rows, key)
	return ok && yieldCapabilityGateRowHealthy(row)
}

func yieldCapabilityGateByKey(rows []yieldCapabilityGateRow, key string) (yieldCapabilityGateRow, bool) {
	for _, row := range rows {
		if strings.TrimSpace(row.Key) == key {
			return row, true
		}
	}
	return yieldCapabilityGateRow{}, false
}

func yieldCapabilityGateRowHealthy(row yieldCapabilityGateRow) bool {
	if strings.TrimSpace(row.Configured) == "" {
		return false
	}
	if !row.Present || !row.Fresh {
		return false
	}
	return strings.EqualFold(strings.TrimSpace(row.LatestState), "healthy")
}

func yieldCapabilityGateDetail(row yieldCapabilityGateRow) string {
	return fmt.Sprintf("%s configured=%s present=%t fresh=%t state=%s",
		strings.TrimSpace(row.Key),
		strings.TrimSpace(row.Configured),
		row.Present,
		row.Fresh,
		strings.TrimSpace(row.LatestState))
}

func explicitHardwareSynthesisLeadClass(leadKey string) (string, string) {
	key := strings.TrimSpace(strings.TrimPrefix(leadKey, "yield:"))
	if !strings.HasPrefix(key, "hardware-synthesis:") {
		return "", ""
	}
	key = strings.TrimSpace(strings.TrimPrefix(key, "hardware-synthesis:"))
	if key == "" {
		return "", ""
	}
	switch key {
	case "bluetooth":
		return "bluetooth", "Bluetooth peripheral/accessory blocker"
	case "companion":
		return "companion", "paired companion iPhone/iPad blocker"
	case "external-volume":
		return "external-volume", "external/removable volume blocker"
	case "smb-netauth":
		return "smb-netauth", "SMB/NetAuth producer-session blocker"
	case "tart-vm":
		return "tart-vm", "SIP-on Tart/verify-vm resource blocker"
	case "gui-session":
		return "gui-session", "unlocked GUI/console session blocker"
	case "usb-device":
		return "usb-device", "USB/DFU peripheral blocker"
	case "thunderbolt":
		return "thunderbolt", "Thunderbolt/SPI hardware blocker"
	case "nfc-smartcard":
		return "nfc-smartcard", "NFC/smartcard blocker"
	case "av-capture-device":
		return "av-capture-device", "camera/microphone hardware blocker"
	default:
		return key, key + " blocker"
	}
}

func hardwareSpecificSynthesisClass(text string) (string, string) {
	switch {
	case containsAny(text, "cynthion", "usbserial", "ftdi", "apollo", "dfu", "uasp", "usb"):
		return "usb-device", "USB/DFU peripheral blocker"
	case containsAny(text, "thunderbolt"):
		return "thunderbolt", "Thunderbolt/SPI hardware blocker"
	case containsAny(text, "nfc", "smartcard", "smart card"):
		return "nfc-smartcard", "NFC/smartcard blocker"
	case containsAny(text, "camera", "microphone"):
		return "av-capture-device", "camera/microphone hardware blocker"
	default:
		return "specific", "specific hardware blocker"
	}
}

func hardwareSynthesisRequiredArtifact(key string) string {
	switch key {
	case "bluetooth":
		return "one Bluetooth synthesis audit: prove CoreBluetooth/AudioAccessory virtual peer, replay, local radio loop, or exact physical-only peripheral requirement; record observations for each related lead"
	case "companion":
		return "one companion-device synthesis audit: prove simulator/lockdown pairing/replay/Handoff substitute, or exact physical iPhone/iPad-only requirement; record observations for each related lead"
	case "external-volume":
		return "one removable-volume synthesis audit: create a real APFS/USB/DMG-backed volume or prove the primitive requires physical non-attacker media; record observations for each related lead"
	case "smb-netauth":
		return "one SMB/NetAuth synthesis audit: prove a local/VM/container SMB producer reaches NetAuthSysAgent with a benign control, or exact external SMB session requirement; record observations for each related lead"
	case "tart-vm":
		return "one Tart resource-gate audit: run doctor plus SIP-on/off verify-vm smoke, repair or refresh Tart bases if unhealthy, otherwise keep parked until fresh SIP-on VM lane exists"
	case "gui-session":
		return "one GUI/session resource-gate audit: record locked/unlocked console and keychain state; resume proof work only after unlocked stock GUI or explicit operator-provided signing/session state exists"
	case "usb-device":
		return "one USB synthesis audit: try virtual USB/IOUSBHost replay, fixture stub, or exact attached-device-only reason; record observations for each related lead"
	default:
		return "one hardware synthesis audit: attempted software harness/replay/virtual device OR exact physical-only reason; record observations for each related lead to stop repeated cheap-skip cycles"
	}
}

func absentHardwareLabelFromText(text string) string {
	text = strings.ToLower(strings.Join(strings.Fields(text), " "))
	if text == "" {
		return ""
	}
	bluetoothTerms := []string{"bluetooth", "bluetooth controller", "bt audio", "airpods", "audio accessory", "audioaccessory", "peripheral"}
	companionTerms := []string{"companion", "paired", "paired iphone", "paired ipad", "paired device", "lockdown", "handoff", "universal control", "iphone", "ipad", "mirroring", "sidecar", "remote text input", "rti coordinator", "rti session", "rti-", "autofill", "continuity"}
	externalVolumeTerms := []string{"external volume", "removable", "physical volume", "physical media", "usb/sd", "sd reader", "/volumes", ".trashes"}
	smbNetAuthTerms := []string{"smb", "smb server", "smb listener", "smb session", "owned smb", "mount_smbfs", "netfsmounturlsync", "netauth", "netauthsysagent", "tcp/445"}
	specificTerms := []string{"cynthion", "usb", "ftdi", "apollo", "dfu", "thunderbolt", "nfc", "smartcard", "camera", "microphone"}
	tartTerms := []string{"tart", "verify-vm", "guest boot", "pre-guest", "clone failed", "utimes(2)", "base vm", "vm base", "available tart bases", "tart_root_writable", "zero sip-on"}
	guiTerms := []string{"cgssessionscreenislocked", "screenislocked", "screen locked", "locked gui", "console unlock", "operator unlock", "unlocked gui", "gui session", "screen-sharing", "login.keychain", "keychain", "errsecinternalcomponent", "headless", "normal unsandboxed gui", "operator session", "managed verify-gate", "nested sandbox", "pgrep/sysmond", "log show exit64"}

	if hardwareTermPresent(text, bluetoothTerms) && (absentHardwareNear(text, bluetoothTerms) || containsAny(text, "no-device", "host lacks", "cheap-skip", "cheap skips")) {
		return "bluetooth"
	}
	if hardwareTermPresent(text, bluetoothTerms) && containsAny(text,
		"no usable controller",
		"controllerinfo nil",
		"power0",
		"power 0",
		"no distinct peer",
		"no accepted injector",
		"zero frames",
		"owned peer/capture",
		"legal baseline exchange",
	) {
		return "bluetooth"
	}
	if absentHardwareNear(text, companionTerms) ||
		(hardwareTermPresent(text, companionTerms) && containsAny(text,
			"no accepted remote-backed companion",
			"no accepted remote backed companion",
			"no live owned companion",
			"no live retained stock rti",
			"no live stock continuity session",
			"no attached ios usb",
			"no retained distinct victim endpoint",
			"remote-backed companion/session",
			"payload_sent=0",
		)) {
		return "companion"
	}
	// NOTE: "sip disabled" is intentionally NOT in this list. A report that says
	// "captured on a SIP-disabled host and needs a SIP-on rerun" is a package caveat,
	// not a Tart-VM absence signal. Only genuine Tart infrastructure failures or an
	// explicit lack of a SIP-on base should gate work here.
	if hardwareTermPresent(text, tartTerms) && containsAny(text,
		"transient-infra",
		"failed before guest",
		"clone failed",
		"utimes(2)",
		"boot_timeout",
		"no target verdict",
		"both bases stopped",
		"no payload delivered",
		"no payload ran",
		"available tart bases",
		"zero sip-on",
		"base drift",
		"tart drift",
		"sip-on base unavailable",
		"no sip-on base",
	) {
		return "tart-vm"
	}
	if hardwareTermPresent(text, guiTerms) && containsAny(text,
		"locked",
		"no unlock",
		"unlock creds",
		"headless",
		"inaccessible",
		"retry only",
		"rerun",
		"block",
		"blocks",
		"blocked",
		"prevent",
		"prevents",
		"prevented",
		"required",
		"requires",
		"needs",
		"presenting autofill",
		"screen-sharing",
		"errsecinternalcomponent",
	) {
		return "gui-session"
	}
	if absentHardwareNear(text, externalVolumeTerms) {
		return "external-volume"
	}
	if hardwareTermPresent(text, smbNetAuthTerms) && (absentHardwareNear(text, smbNetAuthTerms) || containsAny(text,
		"retry only with live owned smb",
		"live owned smb server/session",
		"no smb mount",
		"no smb listener",
		"no smb mount/listener",
		"no configured smb service/listener",
		"no new owned smb/session",
		"no new owned smb",
		"localhost tcp/445 denied",
		"tcp/445 denied",
		"tcp/445 operation not permitted",
	)) {
		return "smb-netauth"
	}
	if absentHardwareNear(text, specificTerms) || containsAny(text, "accessible cynthion", "cynthion control", "target cable require", "target cable requires", "target cable required") {
		return "specific"
	}
	// Provider-backed IOKit rows may name only a generic hardware/provider
	// availability contract. Keep this explicit: broad "device ... no" matching
	// also catches host-independent DeviceInformation metadata findings.
	if containsAny(text,
		"hardware-hold", "hardware hold", "hw-hold", "hw hold", "blocked on hardware",
		"hardware-absent", "hardware absent",
		"hardware-required", "hardware required", "hardware-capable", "hardware capable",
		"provider availability", "provider unavailable", "provider absent", "lacks provider", "missing provider",
		"device absent", "device unavailable", "device availability",
	) {
		return "specific"
	}
	return ""
}

func hardwareTermPresent(text string, terms []string) bool {
	for _, term := range terms {
		if hardwareTermIndex(text, term, 0) >= 0 {
			return true
		}
	}
	return false
}

func absentHardwareNear(text string, terms []string) bool {
	for _, term := range terms {
		offset := 0
		for {
			idx := hardwareTermIndex(text, term, offset)
			if idx < 0 {
				break
			}
			start := maxInt(0, idx-120)
			end := minInt(len(text), idx+len(term)+120)
			if absentHardwarePhrase(text[start:end]) {
				return true
			}
			offset = idx + len(term)
		}
	}
	return false
}

func hardwareTermIndex(text, term string, start int) int {
	term = strings.TrimSpace(strings.ToLower(term))
	if term == "" || start >= len(text) {
		return -1
	}
	for {
		idx := strings.Index(text[start:], term)
		if idx < 0 {
			return -1
		}
		idx += start
		if hardwareTermBoundaryOK(text, idx, len(term)) {
			return idx
		}
		start = idx + 1
		if start >= len(text) {
			return -1
		}
	}
}

func hardwareTermBoundaryOK(text string, idx, n int) bool {
	if n <= 0 || idx < 0 || idx+n > len(text) {
		return false
	}
	if isHardwareTermWordByte(text[idx]) && idx > 0 && isHardwareTermWordByte(text[idx-1]) {
		return false
	}
	last := idx + n - 1
	if isHardwareTermWordByte(text[last]) && last+1 < len(text) && isHardwareTermWordByte(text[last+1]) {
		return false
	}
	return true
}

func isHardwareTermWordByte(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9')
}

func absentHardwarePhrase(text string) bool {
	return containsAny(text,
		"missing", "absent", "without", "lacks", "not connected", "not attached", "not present",
		"requires", "required", "needs", "host lacks", "cannot mint", "cannot instantiate",
		"retry with owned", "retry restored producer", "use owned", "owned paired", "distinct owned", "no consumer-held endpoint",
		"cheap-skip", "cheap skips", "cheap filter", "pre-lease", "stop gate",
		"lack", "no-device", "no device", "no usb", "no bluetooth", "no positive", "controller nil",
	)
}

func yieldNextFromPackages(opts yieldNextOptions) []yieldNextItem {
	opts = opts.withLedgers()
	resourceFeedback := opts.auditSpotcheckFeedback()
	root := strings.TrimSpace(opts.PackageRoot)
	if root == "" {
		return nil
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		return nil
	}
	hardwareBlocked := hardwareGatedSubmissionPackageNames(root, opts)
	findingBacked := findingBackedLeadIdentities(opts)
	var items []yieldNextItem
	now := time.Now()
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		dir := filepath.Join(root, entry.Name())
		if packageDirHardwareGated(dir, hardwareBlocked) {
			continue
		}
		if packageDirSuperseded(dir) {
			continue
		}
		if !packageDirHasReport(dir) {
			continue
		}
		statusRec := readPackageStatusFile(dir)
		holdExpired := packageStatusHoldExpired(statusRec, now)
		// Terminal non-hold packages cannot re-enter this lane. Check their
		// status before the per-package scan of the full feedback ledger.
		if canonicalYieldNextPackageStatus(statusRec.Status) != "hold" &&
			packageStatusSuppressesPackageWork(statusRec) && !holdExpired {
			continue
		}
		// A terminal duplicate observation closes this exact package even when
		// PACKAGE_STATUS still says draft. The quarantine lane already applies
		// the same typed predicate; keep normal package work consistent with it.
		if packageFeedbackTerminalDuplicate(dir, opts.bountyFeedback) {
			continue
		}
		issueRecords := packageLintIssueRecords(dir)
		issues := packageLintIssueMessages(issueRecords)
		report := readPackageText(dir)
		claim := readPackageClaimText(dir)
		if strings.TrimSpace(claim) == "" {
			claim = report
		}
		status := statusRec.Status
		score := scoreYieldCandidate(claim)
		review := analystReviewForPackage(dir, claim)
		reward := packageRewardCeiling(report)
		if item, ok := packageStatusLabBaseHoldItem(dir, statusRec, reward); ok {
			items = append(items, item)
			continue
		}
		if packageStatusSuppressesPackageWork(statusRec) && !holdExpired {
			continue
		}
		// A scaffold drafted from a typed finding (or an artifact-stage escalation) is the closest-to-payout
		// packaging work, not inert residue: keep it in the repair queue, where the floor and the no-progress
		// rotation below govern it.
		if packageLintIssueRecordsAreInertScaffoldDraft(status, issueRecords) && !packageStatusFindingBackedDraft(statusRec, findingBacked) {
			continue
		}
		if packageStatusAutonomousRepairable(statusRec) && len(issues) == 0 {
			item := packageStatusAutonomousRepairItem(dir, statusRec, score, review, reward, nil)
			liftFindingBackedDraft(&item, dir, statusRec, findingBacked, opts.feedback, true)
			items = append(items, item)
			continue
		}
		if packageIssueRecordsAreYieldUpgradeOnly(issueRecords) {
			if item, ok := packageUpgradeItem(dir, statusRec, claim, score, review, reward); ok {
				if holdExpired {
					annotateExpiredPackageHoldItem(&item, statusRec)
				}
				if packageUpgradeAllowedByMinReward(item, opts) && !leadAwaitingResourceDeltaForStage(item.LeadKey, item.Kind, resourceFeedback) {
					liftFindingBackedDraft(&item, dir, statusRec, findingBacked, opts.feedback, true)
					items = append(items, item)
				}
				continue
			}
		}
		if len(issues) == 0 {
			if holdExpired {
				items = append(items, packageExpiredHoldUpgradeItem(dir, statusRec, reward))
				continue
			}
			if item, ok := packageUpgradeItem(dir, statusRec, claim, score, review, reward); ok {
				if holdExpired {
					annotateExpiredPackageHoldItem(&item, statusRec)
				}
				if packageUpgradeAllowedByMinReward(item, opts) && !leadAwaitingResourceDeltaForStage(item.LeadKey, item.Kind, resourceFeedback) {
					liftFindingBackedDraft(&item, dir, statusRec, findingBacked, opts.feedback, true)
					items = append(items, item)
				}
				continue
			}
			if status == "submit-ready" {
				items = append(items, yieldNextItem{
					Kind:             yieldQueueKindPackageReady,
					Priority:         180 + rewardPriority(reward),
					LeadKey:          packageYieldLeadKey(dir),
					PackageDir:       dir,
					RewardCeilingUSD: reward,
					Skill:            "apple-submission-report",
					NextCommand:      fmt.Sprintf("./bin/appleworm-mem package-status -dir %s -status sent -note OE...", shellQuote(dir)),
					Why:              "package-lint OK and PACKAGE_STATUS=submit-ready; full package queue clear; human portal upload or sent marker still pending",
					RequiredArtifact: "Apple portal ticket recorded, then PACKAGE_STATUS.json updated to Status: sent",
					RejectIf:         "duplicate/submitted token appears, package-lint no longer exits zero, or human red-team reopens a blocker",
					Status:           packageStatusLabel(status),
					StatusNote:       statusRec.Note,
				})
			}
			continue
		}
		kind := yieldQueueKindPackageRepair
		blockerReason := ""
		priority := packageBlockPriorityForRecords(issueRecords, score, review)
		if packageIssueRecordsHaveReportTemplatePlaceholder(issueRecords) {
			blockerReason = "report-template-placeholder"
		}
		if packageShouldQuarantineRecords(issueRecords, report) {
			kind = yieldQueueKindPackageQuarantine
			blockerReason = "chain-only"
			priority = packageQuarantinePriorityForRecords(issueRecords, review)
			reward = 0
		} else if packageIssueRecordsAreChainOnly(issueRecords) || packageIssueRecordsAreChainComponentCleanup(issueRecords) {
			kind = yieldQueueKindChainComponent
			blockerReason = "chain-only"
			priority = 65
		} else if packageIssueRecordsHaveChainComponentBlocker(issueRecords) {
			priority = minInt(priority, 160)
		}
		requiredArtifact := packageRequiredArtifactForRecords(issueRecords, score, review)
		statusImpactBlocked := packageStatusImpactBlocked(statusRec)
		if statusImpactBlocked {
			requiredArtifact = packageStatusImpactRequiredArtifact(statusRec)
		}
		skill := "apple-submission-report"
		nextCommand := packageRepairNextCommand(dir, issues)
		rejectIf := packageRepairRejectIf(issues)
		if packageIssueRecordsRequireTargetFlagConversion(issueRecords) && !packageIssueRecordsHaveNonTargetFlagBlocker(issueRecords) {
			kind = yieldQueueKindTargetFlagUpgrade
			blockerReason = "target-flag"
			priority = maxInt(packageUpgradePriority(status, score, review, reward), 170+rewardPriority(reward))
			skill = "apple-target-flags"
			nextCommand = packageTargetFlagUpgradeNextCommand(dir, requiredArtifact)
			rejectIf = "package is marked submit-ready before FLAG_CAPTURED or complete FLAG_NOT_CAPTURED=hard_wall evidence"
		} else if statusImpactBlocked || packageLintIssueRecordsContain(issueRecords, packageLintIssueInsufficientImpact) {
			kind = yieldQueueKindImpactUpgrade
			blockerReason = "insufficient-impact"
			priority = maxInt(packageUpgradePriority(status, score, review, reward), 160+rewardPriority(reward))
			skill = "sideeffect-to-impact-upgrade"
			nextCommand = packageImpactUpgradeNextCommand(dir, requiredArtifact)
			rejectIf = "package is marked submit-ready before non-attacker-supplied sensitive data, protected-state mutation, or an explicit lower-tier HOLD"
		}
		blockerClass := firstNonEmpty([]string{packageLintIssueRecordsPrimaryBlockerClass(issueRecords), statusRec.BlockerClass}, "")
		if statusImpactBlocked {
			blockerClass = firstNonEmpty([]string{statusRec.BlockerClass, "insufficient-impact"}, "")
		}
		owner := firstNonEmpty([]string{statusRec.Owner, packageLintIssueRecordsOwner(issueRecords)}, "")
		item := yieldNextItem{
			Kind:             kind,
			Priority:         priority,
			LeadKey:          packageYieldLeadKey(dir),
			PackageDir:       dir,
			RewardCeilingUSD: reward,
			Skill:            skill,
			NextCommand:      nextCommand,
			Why:              strings.Join(limitStrings(issues, 3), " | "),
			RequiredArtifact: requiredArtifact,
			RejectIf:         rejectIf,
			Status:           packageStatusLabel(status),
			StatusNote:       statusRec.Note,
			BlockerReason:    blockerReason,
			BlockerClass:     blockerClass,
			BlockerCodes:     packageLintIssueRecordCodes(issueRecords),
			Owner:            owner,
			NextAction:       statusRec.NextAction,
			Blockers:         limitStrings(issues, 12),
		}
		// A typed HOLD awaiting a new runtime artifact is conversion work. A
		// missing PoC file in that state cannot be fixed by repackaging the
		// current evidence, so keep it behind executable discovery work.
		if packageHoldNeedsArtifactUpgrade(statusRec, issueRecords) && item.Kind == yieldQueueKindPackageRepair {
			item.Kind = yieldQueueKindPackageUpgrade
			item.Priority = minInt(item.Priority, 105)
			item.NextCommand = packageUpgradeNextCommand(dir)
			item.RequiredArtifact = strings.TrimSpace(statusRec.NextAction)
			item.RejectIf = "new runtime/boundary artifact is absent; repackaging alone does not resolve the typed hold"
			item.BlockerReason = "missing-artifact"
		}
		if holdExpired {
			annotateExpiredPackageHoldItem(&item, statusRec)
		}
		if packageStatusAutonomousRepairable(statusRec) && item.Kind == yieldQueueKindPackageRepair {
			item = packageStatusAutonomousRepairItem(dir, statusRec, score, review, reward, issues)
		}
		if packageIssueRecordsRequireSIPOnContentAudit(issueRecords) {
			item.Kind = yieldQueueKindPackageBlocker
			item.BlockerReason = "sip-on-content-audit"
			item.Priority = maxInt(item.Priority, 160)
		}
		// Floor first, rotation second: a finding-backed draft the hunter cannot finish
		// still rotates down by the no-progress penalty below.
		liftFindingBackedDraft(&item, dir, statusRec, findingBacked, opts.feedback, false)
		if reason, ok := recentNoProgressPackageAttemptFromRecords(dir, opts.feedback); ok {
			item.Priority -= 55
			item.Why = fmt.Sprintf("%s; recent %s already suppressed this package, rotate to chain/variant work unless new tier-changing artifact", item.Why, reason)
		}
		items = append(items, item)
	}
	items = append(items, yieldNextSentAddenda(root)...)
	return items
}

// quarantineRepairableCause reports whether a quarantined package's structured cause
// (and free-text reason) suggests the package can be repaired automatically rather than
// being a dead duplicate, invalid-provenance, or structural wall.
// quarantinePackageMatchesSubmittedSurface reports whether a quarantined package's
// canonical surface/strategy appears on the submitted-surface denylist. It checks
// only the directory base name (after stripping the submission-id prefix), because
// the full report/claim text and QUARANTINE_REASON often mention off-surface evidence
// files that were swept in by a strategy glob. Using only the canonical base name
// avoids over-suppressing repairable packages while still catching true same-surface
// re-fires; package-lint's explicit submitted/dead-surface check catches any
// remaining duplicates before promotion.
func quarantinePackageMatchesSubmittedSurface(dir, reason string) bool {
	return packageDirMatchesSubmittedSurfaceText(dir, reason)
}

func packageArtifactLeadMatchesSubmittedSurface(lead string) bool {
	dir, ok := packageDirFromArtifactLead(lead)
	if !ok {
		return false
	}
	return packageDirMatchesSubmittedSurface(dir)
}

func packageDirFromArtifactLead(lead string) (string, bool) {
	lead = strings.TrimSpace(lead)
	if lead == "" {
		return "", false
	}
	lead = strings.TrimPrefix(lead, "yield:")
	if strings.HasPrefix(lead, "submissions/") || strings.HasPrefix(lead, "submissions"+string(filepath.Separator)) {
		return filepath.FromSlash(lead), true
	}
	if filepath.IsAbs(lead) && strings.Contains(filepath.ToSlash(lead), "/submissions/") {
		return lead, true
	}
	return "", false
}

func packageDirMatchesSubmittedSurface(dir string) bool {
	return packageDirMatchesSubmittedSurfaceText(dir, "")
}

func packageDirMatchesSubmittedSurfaceText(dir, note string) bool {
	dir = strings.TrimSpace(dir)
	if dir == "" {
		return false
	}
	dir = resolvePackageDirCaseInsensitive(dir)
	if yieldNextTerminalPackageStatus(readPackageStatusFile(dir).Status) {
		return true
	}
	base := filepath.Base(dir)
	// Strip submission-id prefix (178xxxxxxxx-) if present.
	if i := strings.Index(base, "-"); i > 0 && len(base) > i+1 {
		prefix := base[:i]
		if submissionIDRe.MatchString(prefix) {
			base = base[i+1:]
		}
	}
	candidates := []string{base}
	candidates = append(candidates, packageClaimIdentity(dir)...)
	candidates = append(candidates, packageStructuredIdentity(dir)...)
	candidates = append(candidates, readPackageText(dir))
	for _, raw := range candidates {
		if learning.IsSubmittedSurface(learning.AttemptResult{Surface: raw, Note: note}) {
			return true
		}
	}
	return false
}

func resolvePackageDirCaseInsensitive(dir string) string {
	clean := filepath.Clean(dir)
	if _, err := os.Stat(clean); err == nil {
		return clean
	}
	parent := filepath.Dir(clean)
	base := filepath.Base(clean)
	entries, err := os.ReadDir(parent)
	if err != nil {
		return clean
	}
	for _, entry := range entries {
		if entry.IsDir() && strings.EqualFold(entry.Name(), base) {
			return filepath.Join(parent, entry.Name())
		}
	}
	return clean
}

// packageIssuesIndicateSubmittedSurface reports whether package-lint has already
// classified the package as matching the submitted/dead surface denylist. Such
// packages cannot be repaired into a net-new submission.
func packageIssuesIndicateSubmittedSurface(issues []string) bool {
	return packageIssueRecordsIndicateSubmittedSurface(packageLintIssueRecordsForMessages(issues))
}

func packageIssueRecordsIndicateSubmittedSurface(records []packageLintIssue) bool {
	return packageLintIssueRecordsContain(records, packageLintIssueSubmittedDeadSurface)
}

func quarantineRepairableCause(cause, reason string) bool {
	lowCause := strings.ToLower(strings.TrimSpace(cause))
	if lowCause == "bijective-evidence-mapping" || lowCause == "package-lint-blocker" {
		return true
	}
	// Legacy backfilled quarantines often carry cause=other but the reason names the
	// bijective-mapping / strategy-glob contamination pattern that package-lint -fix can
	// now strip. Treat those as repairable too.
	lowReason := strings.ToLower(reason)
	if strings.Contains(lowReason, "bijective") && strings.Contains(lowReason, "mapping") {
		return true
	}
	if strings.Contains(lowReason, "package-lint") && !strings.Contains(lowReason, "do not promote") && !strings.Contains(lowReason, "superseded") {
		return true
	}
	return false
}

// yieldNextFromQuarantine surfaces recoverable quarantined packages as package-repair work.
// Dead duplicates are handled by quarantine-reconcile; this lane targets packages whose
// only blocker is curatable evidence pollution or package-lint hygiene, so the autonomous
// loop can move them back to submissions/ instead of leaving them in limbo.
func yieldNextFromQuarantine(opts yieldNextOptions) []yieldNextItem {
	root := filepath.Join(strings.TrimSpace(opts.PackageRoot), "quarantine")
	entries, err := os.ReadDir(root)
	if err != nil {
		return nil
	}
	quarantineDebug := os.Getenv("APPLEWORM_DEBUG_QUARANTINE") == "1"
	var items []yieldNextItem
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		dir := filepath.Join(root, entry.Name())
		if !packageQuarantineDirLooksLikePackage(dir) {
			continue
		}
		statusRec := readPackageStatusFile(dir)
		if packageStatusSuppressesPackageWork(statusRec) {
			if quarantineDebug {
				log.Printf("[quarantine-debug] %s dropped: status suppresses work (status=%q reason=%q)", filepath.Base(dir), statusRec.Status, statusRec.Reason)
			}
			continue
		}
		if packageStatusSuppressesQuarantineRepair(statusRec) {
			if quarantineDebug {
				log.Printf("[quarantine-debug] %s dropped: status blocks quarantine repair (status=%q reason=%q blocker_class=%q)", filepath.Base(dir), statusRec.Status, statusRec.Reason, statusRec.BlockerClass)
			}
			continue
		}
		metaPath := filepath.Join(dir, packageQuarantineMetaFilename)
		meta, metaOk := readPackageQuarantineMeta(metaPath)
		reasonPath := filepath.Join(dir, "QUARANTINE_REASON.txt")
		reason := packageOptionalText(reasonPath)
		if !quarantineRepairableCause(meta.Cause, reason) || meta.Terminal {
			if quarantineDebug {
				log.Printf("[quarantine-debug] %s dropped: cause not repairable (cause=%q terminal=%v)", filepath.Base(dir), meta.Cause, meta.Terminal)
			}
			continue
		}
		// Do not burn repair cycles on a surface/strategy that is already on the
		// submitted-surface denylist. quarantine-reconcile handles exact duplicate
		// directories; this guard catches same-surface re-fires that package-lint
		// cannot turn into a net-new submission.
		if quarantinePackageMatchesSubmittedSurface(dir, reason) {
			if quarantineDebug {
				log.Printf("[quarantine-debug] %s dropped: matches submitted/dead surface", filepath.Base(dir))
			}
			continue
		}
		// A typed submitted-duplicate+suppress observation is an adjudication, not
		// ordinary no-progress. Keep the exact package out of autonomous repair
		// unless a newer observation explicitly reopens it.
		if packageFeedbackTerminalDuplicate(dir, opts.bountyFeedback) {
			if quarantineDebug {
				log.Printf("[quarantine-debug] %s dropped: feedback terminal duplicate", filepath.Base(dir))
			}
			continue
		}
		if meta.RepairAttempts >= maxQuarantineRepairAttempts {
			if quarantineDebug {
				log.Printf("[quarantine-debug] %s dropped: repair attempts exhausted (%d)", filepath.Base(dir), meta.RepairAttempts)
			}
			continue
		}
		issueRecords := packageLintIssueRecords(dir)
		issues := packageLintIssueMessages(issueRecords)
		// package-lint may already have flagged the package as matching the
		// submitted/dead surface denylist. Repair cannot produce a net-new
		// submission from that state, so keep it out of the repair queue.
		if packageIssueRecordsIndicateSubmittedSurface(issueRecords) {
			if quarantineDebug {
				log.Printf("[quarantine-debug] %s dropped: lint indicates submitted surface", filepath.Base(dir))
			}
			continue
		}
		if len(issues) == 0 {
			// Lint clean but still in quarantine → promote back to submissions/
			issues = []string{"quarantine package lint-clean; awaiting promotion to submissions/"}
			issueRecords = packageLintIssueRecordsForMessages(issues)
		}
		report := readPackageText(dir)
		claim := readPackageClaimText(dir)
		if strings.TrimSpace(claim) == "" {
			claim = report
		}
		score := scoreYieldCandidate(claim)
		review := analystReviewForPackage(dir, claim)
		reward := packageRewardCeiling(report)
		priority := packageBlockPriorityForRecords(issueRecords, score, review)
		if metaOk && meta.Cause == "bijective-evidence-mapping" {
			priority = maxInt(priority, 120+rewardPriority(reward))
		}
		requiredArtifact := packageRequiredArtifactForRecords(issueRecords, score, review)
		why := strings.Join(limitStrings(issues, 3), " | ")
		if noProgressReason, ok := recentNoProgressPackageAttemptFromRecords(dir, opts.feedback); ok {
			priority -= 55
			why = fmt.Sprintf("%s; recent no-progress (%s), rotate unless new artifact", why, noProgressReason)
		}
		// Structural queue-fairness guard: quarantined packages that require manual
		// curation (EDIT placeholder, missing evidence, analyst reject, target-flag
		// audit, etc.) cannot be fixed by mechanical package-quarantine-repair. If they
		// keep their high reward ceiling, they permanently block actionable variant-diff
		// and finding-audit work. Cap their priority so they stay in the repair queue
		// without starving lanes that can produce Gate-0 artifacts now.
		manualEvidenceShouldCap := packageIssueRecordsNeedManualEvidence(issueRecords)
		if packageIssueRecordsMissingPoCWithOnlyMechanicalFixers(issueRecords) {
			manualEvidenceShouldCap = false
		}
		if manualEvidenceShouldCap {
			priority = minInt(priority, 105)
		}
		rejectIf := "package-quarantine-repair leaves the package in quarantine without a concrete blocker or returns it to submissions/ without package-lint passing"
		if manualEvidenceShouldCap {
			rejectIf = packageRepairRejectIf(issues)
		}
		items = append(items, yieldNextItem{
			Kind:             yieldQueueKindPackageRepair,
			Priority:         priority,
			LeadKey:          packageYieldLeadKey(dir),
			PackageDir:       dir,
			RewardCeilingUSD: reward,
			Skill:            "apple-submission-report",
			NextCommand:      packageQuarantineRepairNextCommand(dir, issues),
			Why:              why,
			RequiredArtifact: requiredArtifact,
			RejectIf:         rejectIf,
			Status:           packageStatusLabel(statusRec.Status),
			StatusNote:       statusRec.Note,
			BlockerReason:    meta.Cause,
			BlockerClass:     firstNonEmpty([]string{packageLintIssueRecordsPrimaryBlockerClass(issueRecords), statusRec.BlockerClass}, ""),
			BlockerCodes:     packageLintIssueRecordCodes(issueRecords),
			Owner:            firstNonEmpty([]string{statusRec.Owner, packageLintIssueRecordsOwner(issueRecords)}, ""),
			Blockers:         limitStrings(issues, 12),
		})
	}
	return items
}

// yieldNextFromLeadManifests surfaces concrete firmware-derived lead workspaces that
// have been emitted by scripts/variant-firmware-static-leads.sh and
// scripts/variant-bootrom-pattern-replay.sh but are not yet represented in the
// research-intel/Apple-CVE bounty queues. These are high-signal artifact leads:
// hardcoded keys, suspicious certs, and BootROM-derived memory-corruption patterns.
// The producer is capped and freshness-gated so stale static extractions cannot
// flood the autonomous queue and starve higher-actionability lanes.
func yieldNextFromLeadManifests(opts yieldNextOptions) []yieldNextItem {
	opts = opts.withLedgers()
	root := learning.LeadWorkRoot()
	entries, err := os.ReadDir(root)
	if err != nil {
		return nil
	}
	const (
		maxFirmwareStaticLead   = 15
		maxBootromReplay        = 5
		maxTxRollback           = 6
		maxGameKitPathTraversal = 8
		staleDays               = 14
	)
	cutoff := time.Now().Add(-staleDays * 24 * time.Hour).Unix()
	var fsl, bpr, txr, gkt []yieldNextItem
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		dir := filepath.Join(root, entry.Name())
		raw, err := os.ReadFile(filepath.Join(dir, "manifest.json"))
		if err != nil {
			continue
		}
		var m learning.LeadWorkspaceManifest
		if err := json.Unmarshal(raw, &m); err != nil {
			continue
		}
		if strings.ToLower(strings.TrimSpace(m.Status)) != "open" {
			continue
		}
		strategy := strings.ToLower(strings.TrimSpace(m.Strategy))
		if strategy != yieldQueueKindFirmwareStaticLead && strategy != yieldQueueKindBootromPatternReplay && strategy != yieldQueueKindVariantTransactionalRollback && strategy != yieldQueueKindGameKitXPCPathTraversal {
			continue
		}
		if strings.TrimSpace(m.LeadKey) == "" {
			continue
		}
		class := strings.ToLower(strings.TrimSpace(m.Class))
		// Legacy generator versions classified password-protected, unparsed PKCS#12
		// containers as encrypted-key-material and wrote empty key.pem evidence.
		// This typed class proves no private key was extracted, so it is inventory
		// rather than a Gate-0 conversion lead.
		if strategy == yieldQueueKindFirmwareStaticLead && class == "encrypted-key-material" {
			continue
		}
		// Suspicious certificates extracted from firmware are not submission-ready on their
		// own: they need a distinct Apple victim/consumer that accepts attacker-influenced
		// input derived from the cert across a real trust boundary. Without a runtime reach
		// artifact they are pure static signal and would otherwise starve the yield queue.
		if strategy == yieldQueueKindFirmwareStaticLead && class == "suspicious-certificate" {
			continue
		}
		// Freshness gate: a static lead that has been attempted multiple times with no
		// progress and not updated recently is unlikely to suddenly pay off. Park it so
		// the queue stays actionable.
		updated := m.UpdatedUnix
		if updated == 0 {
			updated = m.OpenedUnix
		}
		lastOutcome := strings.ToLower(strings.TrimSpace(m.LastOutcome))
		producedArtifact := lastOutcome == "crashed" || lastOutcome == "leaked" || lastOutcome == "flagged"
		// Freshness gate: a static lead that is no longer fresh and has produced no runtime
		// artifact is inventory, not actionable work. Park it on age + no-artifact ALONE.
		//
		// The previous gate also required attempts > 2 (maxStaleAttempts). That created a
		// starvation deadlock: an obvious dead-static key/cert lead (class=key-material-leak
		// -> leadManifestRewardCeilingUSD == $1M -> Priority 70+rewardPriority == 115) that no
		// hunter ever leases keeps attempts at 0-1 forever, so it never satisfied
		// attempts>2 and never aged out. It sat at the front of the yield queue by aspirational
		// reward and starved the actionable capability-opportunity / package-repair lanes for
		// 12+ observed cycles (pipeline "queue starvation: firmware-static-lead" alert). Age +
		// no-artifact is the correct park predicate; attempt count only masked the deadlock.
		// Fresh leads (updated within staleDays) and any lead that produced a crash/leak/flag
		// artifact are unaffected, and a new-build regeneration refreshes updated_unix so the
		// lead re-surfaces. updated > 0 guards the degenerate no-timestamp manifest: a
		// missing timestamp is not positive evidence of staleness, so those leads fall
		// through to the suppression/dedup/lease filters below rather than being parked here.
		if updated > 0 && updated < cutoff && !producedArtifact {
			continue
		}
		if leadManifestHasTerminalSuppression(m.LeadKey, opts.bountyFeedback) {
			continue
		}
		if leadAwaitingResourceDelta(m.LeadKey, opts.bountyFeedback) {
			continue
		}
		if leadManifestMaterialTerminalSuppressed(m.Surface, m.Location, opts.bountyFeedback) {
			continue
		}
		if yieldNextLeadLeaseActive(m.LeadKey) {
			continue
		}
		reward := leadManifestRewardCeilingUSD(m)
		if opts.MinReward > 0 && reward < opts.MinReward {
			continue
		}
		skill := "firmware-static-leads"
		if strategy == yieldQueueKindBootromPatternReplay {
			skill = "apple-verify-memsafety"
		} else if strategy == yieldQueueKindVariantTransactionalRollback {
			skill = "iokit-userclient-reach"
		} else if strategy == yieldQueueKindGameKitXPCPathTraversal {
			skill = yieldQueueKindGameKitXPCPathTraversal
		}
		stage := "static-audit"
		if strings.TrimSpace(m.Method) != "" {
			stage = m.Method
		}
		why := fmt.Sprintf("Concrete firmware-derived lead: %s (%s)", m.Surface, m.Class)
		if strings.TrimSpace(m.Location) != "" {
			why += fmt.Sprintf(" at %s", m.Location)
		}
		requiredArtifact := "Gate-0 artifact proving the static finding is reachable in a production Apple code path: distinct victim accepts attacker-controlled input derived from the leaked key/cert"
		rejectIf := "static extraction alone is treated as proof; same-process harness self-corruption; no distinct victim/consumer boundary"
		if strategy == yieldQueueKindBootromPatternReplay {
			requiredArtifact = "Gate-0 artifact: decoded instruction trace, 2+ caller frames, and proof attacker-controlled length/index reaches the faulting site across a real trust boundary"
			rejectIf = "pattern match alone is treated as proof; no disasm context; no controlled input reaching the site"
		} else if strategy == yieldQueueKindVariantTransactionalRollback {
			why = fmt.Sprintf("Concrete transactional rollback diff lead: %s (%s)", m.Surface, m.Class)
			requiredArtifact = "Gate-0 kernel artifact: real IOKit/userclient delivery reaches the mutating helper, callee failure occurs after partial insertion, and privileged-side panic/log/dtrace proves attacker-controlled state crossed the boundary"
			rejectIf = "static diff alone is treated as proof; fake object/context harness; same-process or SIP-disabled-only Target Flag capture; no failing partial-insertion runtime artifact"
		} else if strategy == yieldQueueKindGameKitXPCPathTraversal {
			why = fmt.Sprintf("Concrete GameKit XPC path-traversal lead: %s (%s)", m.Surface, m.Class)
			requiredArtifact = "Gate-0 artifact: real XPC delivery from a sandboxed/unprivileged caller to gamed/GameKitServices, privileged-side open/read/write/delete of the caller-supplied path, and captured bytes or side-effect from a file outside the caller's container/sandbox"
			rejectIf = "static-only finding treated as proof; no real XPC delivery; no captured bytes; same-process or SIP-disabled-only capture; path is canonicalized and confined by the daemon"
		}
		nextCommand := fmt.Sprintf("./bin/appleworm-mem workspace -lead %s -json && ./bin/appleworm-mem lease -key %s -surface %s -strategy %s -override-new-method && cat %s/notes/initial_evidence.md",
			shellQuote(m.LeadKey), shellQuote(m.LeadKey), shellQuote(m.Surface), shellQuote(strategy), shellQuote(dir))
		item := yieldNextItem{
			Kind:             strategy,
			Priority:         70 + rewardPriority(reward),
			LeadKey:          m.LeadKey,
			RewardCeilingUSD: reward,
			Skill:            skill,
			Stage:            stage,
			NextCommand:      nextCommand,
			Why:              why,
			RequiredArtifact: requiredArtifact,
			RejectIf:         rejectIf,
			Status:           "open",
		}
		if strategy == yieldQueueKindBootromPatternReplay {
			bpr = append(bpr, item)
		} else if strategy == yieldQueueKindVariantTransactionalRollback {
			txr = append(txr, item)
		} else if strategy == yieldQueueKindGameKitXPCPathTraversal {
			gkt = append(gkt, item)
		} else {
			fsl = append(fsl, item)
		}
	}
	// Sort by reward descending, then recency descending, and keep only the top capped
	// window so this low-actionability producer cannot monopolize the queue.
	sortYieldNextItemsByRewardThenRecency(fsl)
	sortYieldNextItemsByRewardThenRecency(bpr)
	sortYieldNextItemsByRewardThenRecency(txr)
	sortYieldNextItemsByRewardThenRecency(gkt)
	if len(fsl) > maxFirmwareStaticLead {
		fsl = fsl[:maxFirmwareStaticLead]
	}
	if len(bpr) > maxBootromReplay {
		bpr = bpr[:maxBootromReplay]
	}
	if len(txr) > maxTxRollback {
		txr = txr[:maxTxRollback]
	}
	if len(gkt) > maxGameKitPathTraversal {
		gkt = gkt[:maxGameKitPathTraversal]
	}
	return append(append(append(fsl, bpr...), txr...), gkt...)
}

func sortYieldNextItemsByRewardThenRecency(items []yieldNextItem) {
	sort.SliceStable(items, func(i, j int) bool {
		if items[i].RewardCeilingUSD != items[j].RewardCeilingUSD {
			return items[i].RewardCeilingUSD > items[j].RewardCeilingUSD
		}
		return items[i].Priority > items[j].Priority
	})
}

func yieldNextFromWebKitSanitizerLeads(opts yieldNextOptions) []yieldNextItem {
	opts = opts.withLedgers()
	rows := readWebKitSanitizerLeads()
	if len(rows) == 0 {
		return nil
	}
	sort.SliceStable(rows, func(i, j int) bool {
		if rows[i].Unix != rows[j].Unix {
			return rows[i].Unix > rows[j].Unix
		}
		return rows[i].LeadKey < rows[j].LeadKey
	})
	const maxWebKitSanitizerRows = 25
	seen := map[string]bool{}
	var items []yieldNextItem
	for _, lead := range rows {
		lead = normalizeWebKitSanitizerLead(lead)
		if strings.TrimSpace(lead.LeadKey) == "" || seen[lead.LeadKey] {
			continue
		}
		seen[lead.LeadKey] = true
		if strings.TrimSpace(lead.Artifact) == "" {
			continue
		}
		if info, err := os.Stat(lead.Artifact); err != nil || info.IsDir() {
			continue
		}
		if yieldNextLeadLeaseActive(lead.LeadKey) {
			continue
		}
		if leadManifestHasTerminalSuppression(lead.LeadKey, opts.bountyFeedback) {
			continue
		}
		if leadAwaitingResourceDelta(lead.LeadKey, opts.bountyFeedback) {
			continue
		}
		reward := webKitSanitizerReward(lead)
		if opts.MinReward > 0 && reward < opts.MinReward {
			continue
		}
		rejectIf := webKitSanitizerRejectIf(lead)
		item := yieldNextItem{
			Kind:               "webkit-sanitizer-lead",
			Priority:           webKitSanitizerPriority(lead),
			LeadKey:            lead.LeadKey,
			ChangedLeaf:        lead.TopFrame,
			RewardCeilingUSD:   reward,
			Skill:              "webkit-source-hunt",
			Stage:              lead.Stage,
			DisasmSignatures:   webKitSanitizerDisasmSignatures(lead),
			VariantAxes:        webKitSanitizerVariantAxes(lead),
			Status:             lead.Status,
			StatusNote:         webKitSanitizerStatusNote(lead),
			NextCommand:        webKitSanitizerNextCommand(lead),
			Why:                webKitSanitizerWhy(lead),
			RequiredArtifact:   webKitSanitizerRequiredArtifact(lead),
			RejectIf:           rejectIf,
			ConversionContract: webKitSanitizerConversionContract(lead, rejectIf),
			OracleContract:     webKitSanitizerOracleContract(lead, rejectIf),
		}
		items = append(items, item)
		if len(items) >= maxWebKitSanitizerRows {
			break
		}
	}
	sort.SliceStable(items, func(i, j int) bool { return items[i].Priority > items[j].Priority })
	return items
}

func normalizeWebKitSanitizerLead(lead webKitSanitizerLead) webKitSanitizerLead {
	lead.Source = strings.ToLower(strings.TrimSpace(lead.Source))
	lead.SignalClass = strings.ToLower(strings.TrimSpace(lead.SignalClass))
	lead.VictimClass = strings.ToLower(strings.TrimSpace(lead.VictimClass))
	lead.Status = strings.ToLower(strings.TrimSpace(lead.Status))
	lead.Stage = strings.ToLower(strings.TrimSpace(lead.Stage))
	if lead.SignalClass == "" {
		lead.SignalClass = "crash"
	}
	if lead.Source == "" {
		lead.Source = "unknown"
	}
	if lead.VictimClass == "" {
		lead.VictimClass = "unknown"
	}
	if lead.Stage == "" || lead.Status == "" {
		lead.Stage, lead.Status = webKitLeadStageStatus(lead.Source, lead.VictimClass, lead.SignalClass, lead.StockVictim)
	}
	if len(lead.DisasmAnchors) == 0 {
		lead.DisasmAnchors = webKitDisasmAnchorsForLead(lead)
	}
	if len(lead.VariantHints) == 0 {
		lead.VariantHints = webKitVariantHintsForLead(lead)
	}
	return lead
}

func webKitSanitizerReward(lead webKitSanitizerLead) int {
	if lead.VictimClass == "jsc-shell" || lead.Source == "fuzzilli" {
		return 750000
	}
	if lead.StockVictim && (lead.VictimClass == "webcontent" || lead.VictimClass == "gpu-process" || lead.VictimClass == "safari") {
		return 1000000
	}
	return 750000
}

func webKitSanitizerPriority(lead webKitSanitizerLead) int {
	priority := 92 + rewardPriority(webKitSanitizerReward(lead))
	switch lead.SignalClass {
	case "uaf", "type-confusion":
		priority += 38
	case "data-race":
		priority += 34
	case "heap-buffer-overflow", "stack-buffer-overflow", "global-buffer-overflow", "oob":
		priority += 28
	case "crash":
		priority += 12
	}
	switch lead.VictimClass {
	case "webcontent", "gpu-process":
		priority += 28
	case "safari":
		priority += 22
	case "jsc-shell":
		priority -= 18
	default:
		priority -= 8
	}
	switch lead.Source {
	case "ips":
		priority += 18
	case "asan", "tsan":
		priority += 10
	case "fuzzilli":
		priority -= 12
	}
	if lead.StockVictim {
		priority += 18
	}
	if strings.TrimSpace(lead.TopFrame) == "" {
		priority -= 20
	}
	return minInt(priority, 220)
}

func webKitSanitizerNextCommand(lead webKitSanitizerLead) string {
	surface := "browser:WebContent"
	switch lead.VictimClass {
	case "gpu-process":
		surface = "browser:GPUProcess"
	case "jsc-shell":
		surface = "browser:JSC"
	case "safari":
		surface = "browser:Safari"
	}
	method := firstNonEmpty([]string{lead.Source}, "artifact") + "-artifact-conversion"
	location := firstNonEmpty([]string{lead.TopFrame}, "WebKit sanitizer artifact")
	return fmt.Sprintf("./bin/appleworm-mem webkit-leads list -n 20 && ./bin/appleworm-mem workspace -lead %s -surface %s -strategy webkit-source-hunt -class %s -method %s -location %s -json && ./bin/appleworm-mem lease -key %s -surface %s -strategy webkit-source-hunt -class %s -method %s -location %s -override-new-method && sed -n '1,220p' %s",
		shellQuote(lead.LeadKey), shellQuote(surface), shellQuote(lead.SignalClass), shellQuote(method), shellQuote(location),
		shellQuote(lead.LeadKey), shellQuote(surface), shellQuote(lead.SignalClass), shellQuote(method), shellQuote(location),
		shellQuote(lead.Artifact))
}

func webKitSanitizerWhy(lead webKitSanitizerLead) string {
	parts := []string{
		fmt.Sprintf("typed WebKit %s artifact reports %s in %s", lead.Source, lead.SignalClass, lead.VictimClass),
	}
	if lead.TopFrame != "" {
		parts = append(parts, "top_frame="+lead.TopFrame)
	}
	if len(lead.DisasmAnchors) > 0 {
		parts = append(parts, "disasm_anchor="+lead.DisasmAnchors[0].Kind)
	}
	if len(lead.VariantHints) > 0 {
		parts = append(parts, "variant_scope="+lead.VariantHints[0].Scope)
	}
	if lead.StockVictim {
		parts = append(parts, "stock_victim=true")
	} else {
		parts = append(parts, "stock_victim=false")
	}
	return strings.Join(parts, "; ")
}

func webKitSanitizerDisasmSignatures(lead webKitSanitizerLead) []string {
	var out []string
	for _, anchor := range lead.DisasmAnchors {
		out = append(out, anchor.DisasmSignatures...)
	}
	return uniqueStringsPreserveOrder(out)
}

func webKitSanitizerVariantAxes(lead webKitSanitizerLead) []string {
	var out []string
	for _, anchor := range lead.DisasmAnchors {
		out = append(out, anchor.VariantAxes...)
	}
	return uniqueStringsPreserveOrder(out)
}

func webKitSanitizerStatusNote(lead webKitSanitizerLead) string {
	if lead.Source == "fuzzilli" || lead.VictimClass == "jsc-shell" {
		return "JSC/Fuzzilli shell crash is a browser-port seed only"
	}
	if !lead.StockVictim {
		return "sanitizer/lab artifact requires stock Safari/WebContent/GPU reproduction"
	}
	return "stock victim crash seed still requires source/disasm root cause and impact conversion"
}

func webKitSanitizerRequiredArtifact(lead webKitSanitizerLead) string {
	base := "stock Safari/WebContent/GPU default-runtime artifact on the current build, not sanitizer-only: crash IPS/log/readback with process name, faulting WebKit/JSC frame, 2+ caller frames, artifact sha256, source_rev/target_build provenance, and source/disasm anchor"
	switch lead.SignalClass {
	case "uaf":
		base += "; UAF proof must name allocation/free/use stacks or equivalent ownership transition plus the post-free load/call in source/disassembly"
	case "data-race":
		base += "; race proof must name the shared field/object, both attacker-steerable threads/queues, lock/affinity gap, and deterministic TSan or crash correlation"
	case "type-confusion":
		base += "; type-confusion proof must name the runtime type discriminator and sibling unchecked cast/call sites"
	case "heap-buffer-overflow", "stack-buffer-overflow", "global-buffer-overflow", "oob":
		base += "; OOB proof must name the trusted length/count/index/type field and the structure-preserving mutation that keeps the parser state valid"
	default:
		base += "; generic crash proof must first classify the primitive from source/disassembly"
	}
	base += "; sibling variant note must enumerate sibling call sites or N-1/N guard diffs before any package-ready claim"
	return base
}

func webKitSanitizerRejectIf(lead webKitSanitizerLead) string {
	return "ASan-only, TSan-only, Fuzzilli-only, JSC shell-only, same-process harness, prose-only exploitability, stale/missing provenance, missing source/disasm trusted field, no sibling variant audit, no distinct stock WebContent/GPU/Safari victim, or blind/random fuzzing is treated as proof"
}

func webKitSanitizerConversionContract(lead webKitSanitizerLead, rejectIf string) *yieldConversionContract {
	consumer := "stock Safari/WebContent or GPUProcess victim reached by attacker-controlled HTML/JS/resource input"
	if lead.VictimClass == "jsc-shell" || lead.Source == "fuzzilli" {
		consumer = "stock Safari/WebContent browser path that reproduces the JSC shell seed; shell-only remains HOLD"
	} else if lead.VictimClass == "gpu-process" {
		consumer = "stock WebContent to GPUProcess path with the GPU process as the distinct victim or broker"
	}
	return &yieldConversionContract{
		ChangedLeaf:    firstNonEmpty([]string{lead.TopFrame}, "WebKit/JSC faulting leaf from artifact"),
		PatternKind:    webKitSanitizerPatternKind(lead),
		TrustedField:   webKitSanitizerTrustedField(lead),
		VariantScope:   webKitSanitizerVariantScope(lead),
		Consumer:       consumer,
		InputShape:     webKitSanitizerInputShape(lead),
		TriggerCommand: "materialize a stock Safari/WebContent/GPU trigger after RE: preserve HTML/JS/resource grammar, mutate only the named trusted field, and arm DiagnosticReports/log observer before trigger",
		Observer:       "current-build stock WebContent/GPU/Safari IPS or log plus source/disasm note and artifact sha256",
		RejectIf:       rejectIf,
	}
}

func webKitSanitizerPatternKind(lead webKitSanitizerLead) string {
	if len(lead.DisasmAnchors) > 0 && strings.TrimSpace(lead.DisasmAnchors[0].Kind) != "" {
		return strings.TrimSpace(lead.DisasmAnchors[0].Kind)
	}
	return "faulting-frame-attribution"
}

func webKitSanitizerTrustedField(lead webKitSanitizerLead) string {
	if len(lead.DisasmAnchors) > 0 && strings.TrimSpace(lead.DisasmAnchors[0].TrustedField) != "" {
		return "RE/disasm first: " + lead.DisasmAnchors[0].TrustedField
	}
	return "RE/disasm first: exact trusted length/count/index/type/lifetime/lock field consumed by " + firstNonEmpty([]string{lead.TopFrame}, "the faulting WebKit leaf")
}

func webKitSanitizerVariantScope(lead webKitSanitizerLead) string {
	for _, hint := range lead.VariantHints {
		scope := strings.TrimSpace(hint.Scope)
		if scope != "" && scope != "appleworm-variant-key" {
			return scope + ": " + strings.TrimSpace(hint.Rationale)
		}
	}
	return "sibling call sites and N-1/N guard/lifetime/type/race diffs around " + firstNonEmpty([]string{lead.TopFrame}, "the faulting WebKit leaf")
}

func webKitSanitizerInputShape(lead webKitSanitizerLead) string {
	switch lead.SignalClass {
	case "uaf":
		return "structure-preserving HTML/JS/DOM/IPC trigger that preserves object graph validity while steering lifetime, GC, callback, or async teardown order"
	case "data-race":
		return "two-sided main-thread/worker/GPU pressure harness that preserves default scheduling and names the shared field, without artificial scheduler tricks"
	case "type-confusion":
		return "valid JS/DOM/IPC object graph preserving class/tag grammar while shifting the typed discriminator observed in source/disassembly"
	case "heap-buffer-overflow", "stack-buffer-overflow", "global-buffer-overflow", "oob":
		return "valid resource or JS sample with lengths/checksums/parser state self-consistent except the named trusted count/index/type relation"
	default:
		return "valid browser-delivered sample preserving parser/runtime state while mutating only the RE-derived trusted field"
	}
}

type webKitPatternSeed struct {
	LeadKey          string
	SignalClass      string
	PatternKind      string
	Surface          string
	Method           string
	Location         string
	Target           string
	TrustedField     string
	VariantScope     string
	Query            string
	InputShape       string
	DisasmSignatures []string
	VariantAxes      []string
	Priority         int
}

func yieldNextFromWebKitPatternSeeds(opts yieldNextOptions) []yieldNextItem {
	opts = opts.withLedgers()
	const reward = 1000000
	if opts.MinReward > reward {
		return nil
	}
	seeds := webKitPatternSeeds()
	items := make([]yieldNextItem, 0, len(seeds))
	for _, seed := range seeds {
		if strings.TrimSpace(seed.LeadKey) == "" {
			continue
		}
		if yieldNextLeadLeaseActive(seed.LeadKey) {
			continue
		}
		if leadManifestHasTerminalSuppression(seed.LeadKey, opts.bountyFeedback) {
			continue
		}
		if leadAwaitingResourceDelta(seed.LeadKey, opts.bountyFeedback) {
			continue
		}
		rejectIf := webKitPatternSeedRejectIf(seed)
		items = append(items, yieldNextItem{
			Kind:               "webkit-pattern-seed",
			Priority:           seed.Priority,
			LeadKey:            seed.LeadKey,
			ChangedLeaf:        seed.Target,
			RewardCeilingUSD:   reward,
			Skill:              "webkit-source-hunt",
			Stage:              "source-disasm-anchor",
			DisasmSignatures:   append([]string(nil), seed.DisasmSignatures...),
			VariantAxes:        append([]string(nil), seed.VariantAxes...),
			Status:             "pattern-seed",
			StatusNote:         "source/disasm pattern seed; not evidence until a stock WebContent/GPU/Safari artifact exists",
			NextCommand:        webKitPatternSeedNextCommand(seed),
			Why:                webKitPatternSeedWhy(seed),
			RequiredArtifact:   webKitPatternSeedRequiredArtifact(seed),
			RejectIf:           rejectIf,
			ConversionContract: webKitPatternSeedConversionContract(seed, rejectIf),
			OracleContract:     webKitPatternSeedOracleContract(seed, rejectIf),
		})
	}
	sort.SliceStable(items, func(i, j int) bool {
		if items[i].Priority != items[j].Priority {
			return items[i].Priority > items[j].Priority
		}
		return items[i].LeadKey < items[j].LeadKey
	})
	return items
}

func webKitPatternSeeds() []webKitPatternSeed {
	return []webKitPatternSeed{
		{
			LeadKey:      "webkit-pattern:uaf:ipc-gc-lifetime-window",
			SignalClass:  "uaf",
			PatternKind:  "refcount-lifetime-window",
			Surface:      "browser:WebContent",
			Method:       "disasm-pattern-variant",
			Location:     "WebKit/JSC IPC callback and GC lifetime paths",
			Target:       "WebKit/JSC RefPtr WeakPtr raw-pointer lifetime transition",
			TrustedField: "object lifetime/refcount/WeakPtr validity across async callback, GC, IPC, or release path",
			VariantScope: "Source/WebKit WebProcess/GPUProcess IPC callbacks plus JavaScriptCore GC/finalizer siblings sharing the same owner class",
			Query:        `WEBKIT_SRC=${WEBKIT_SRC:-$HOME/Source/WebKit}; test -d "$WEBKIT_SRC/Source" && rg -n 'RefPtr<|WeakPtr<|CheckedPtr<|WTFMove|releaseSoon|deref\(|adoptRef|raw pointer' "$WEBKIT_SRC/Source/WebKit" "$WEBKIT_SRC/Source/JavaScriptCore"`,
			InputShape:   "valid HTML/JS/IPC object graph preserving ownership invariants while steering lifetime, callback, GC, or teardown order",
			DisasmSignatures: []string{
				"release/deref/teardown or async reply cleanup before later ldr/blr/objc_msgSend from same receiver/backing store",
				"patched sibling adds WeakPtr/CheckedPtr/RefPtr/protectedThis/ensureProtected before dispatch, callback, or deref",
				"unchanged sibling preserves the same field-load or indirect-call sink and lacks the added guard signature",
			},
			VariantAxes: []string{"IPC message family", "owner/refcount class", "GC/finalizer callback", "async teardown ordering", "WebContent/GPU handoff"},
			Priority:    68,
		},
		{
			LeadKey:      "webkit-pattern:uaf:document-renderer-detach-callback",
			SignalClass:  "uaf",
			PatternKind:  "refcount-lifetime-window",
			Surface:      "browser:WebContent",
			Method:       "disasm-pattern-variant",
			Location:     "WebCore Document/Node/RenderObject detach and async callbacks",
			Target:       "WebCore Document Node Frame RenderObject post-detach callback lifetime window",
			TrustedField: "DOM/render-tree object lifetime across detach, layout, event callback, microtask, timer, or worker callback",
			VariantScope: "Source/WebCore dom/rendering/page/workers siblings where detach/layout/event paths share owner objects but only one path gained a lifetime guard",
			Query:        `WEBKIT_SRC=${WEBKIT_SRC:-$HOME/Source/WebKit}; test -d "$WEBKIT_SRC/Source" && rg -n 'detach|removedFrom|willBeDestroyed|Document::|Node::|RenderObject::|Frame::|Timer|Microtask|WeakPtr|protectedThis|ensureProtected' "$WEBKIT_SRC/Source/WebCore/dom" "$WEBKIT_SRC/Source/WebCore/rendering" "$WEBKIT_SRC/Source/WebCore/page" "$WEBKIT_SRC/Source/WebCore/workers"`,
			InputShape:   "valid DOM/SVG/layout testcase preserving tree invariants while steering detach/layout/event callback lifetime order",
			DisasmSignatures: []string{
				"patched path adds WeakPtr/protectedThis/ensureProtected around detach/layout/event callback",
				"sibling path dereferences receiver/member after detach, timer, microtask, or worker callback without the same guard",
				"stock artifact must fault in com.apple.WebKit.WebContent, not a JS shell or local harness",
			},
			VariantAxes: []string{"DOM class family", "detach callback", "layout invalidation path", "timer/microtask boundary", "worker callback"},
			Priority:    67,
		},
		{
			LeadKey:      "webkit-pattern:race:graphics-worker-shared-state",
			SignalClass:  "data-race",
			PatternKind:  "unlocked-shared-state",
			Surface:      "browser:WebContent",
			Method:       "disasm-pattern-variant",
			Location:     "WebCore graphics/canvas shared mutable state",
			Target:       "PathCG GraphicsContext ImageBuffer IOSurface shared-state race",
			TrustedField: "shared field/object touched from main thread, Worker, GPU, or paint thread without one covering lock or affinity guard",
			VariantScope: "Source/WebCore/platform/graphics/cg, rendering, html/canvas, workers, and GPUProcess paths that touch the same graphics state",
			Query:        `WEBKIT_SRC=${WEBKIT_SRC:-$HOME/Source/WebKit}; test -d "$WEBKIT_SRC/Source" && rg -n 'PathCG|GraphicsContextCG|ImageBuffer|IOSurface|OffscreenCanvas|Locker<|LockHolder|ASSERT\(isMainThread|WorkQueue|dispatch\(' "$WEBKIT_SRC/Source/WebCore" "$WEBKIT_SRC/Source/WebKit/GPUProcess"`,
			InputShape:   "two-sided default-runtime main-thread/worker/GPU pressure harness preserving real scheduling and naming the shared field",
			DisasmSignatures: []string{
				"patched side adds WTF::Lock/Locker/LockHolder, os_unfair_lock, pthread_mutex, dispatch_assert_queue, or isMainThread guard",
				"candidate sibling has matching ldr/str field offsets or shared IOSurface/ImageBuffer/CG state use without the covering guard",
				"runtime plan names two attacker-steerable queues/threads and avoids artificial scheduler tricks",
			},
			VariantAxes: []string{"shared field offset", "main-thread path", "worker/offscreen-canvas path", "GPU process resource owner", "paint/layout invalidation"},
			Priority:    66,
		},
		{
			LeadKey:      "webkit-pattern:bounds:argumentcoder-dom-length",
			SignalClass:  "oob",
			PatternKind:  "trusted-length-index",
			Surface:      "browser:WebContent",
			Method:       "disasm-pattern-variant",
			Location:     "ArgumentCoder DOM/resource length and type decode",
			Target:       "ArgumentCoder/DOM/resource parser length-count-index relation",
			TrustedField: "attacker-controlled length/count/index/type relation that reaches allocation, copy, vector access, or decoder downcast",
			VariantScope: "Source/WebKit IPC ArgumentCoder plus WebCore resource/DOM decoders with sibling missing guards or shared discriminators",
			Query:        `WEBKIT_SRC=${WEBKIT_SRC:-$HOME/Source/WebKit}; test -d "$WEBKIT_SRC/Source" && rg -n 'ArgumentCoder|decode\(.*Decoder|byteLength|length\(|capacity\(|Vector<|FixedVector|offset|index|jsCast|StructureID|downcast|classInfo' "$WEBKIT_SRC/Source/WebKit" "$WEBKIT_SRC/Source/WebCore" "$WEBKIT_SRC/Source/JavaScriptCore"`,
			InputShape:   "valid HTML/JS/resource/IPC sample with lengths and parser state self-consistent except the named trusted relation",
			DisasmSignatures: []string{
				"patched path adds cmp/bounds branch, checked arithmetic helper, overflow-high-half, or size-exact validation before allocation/copy/vector access",
				"candidate sibling preserves arithmetic/copy/allocation/index sink and lacks the added guard signature",
				"reject no-input getters, send-side encoders, and static accessors before leasing the sibling",
			},
			VariantAxes: []string{"decoder class", "IPC message schema", "length/count field", "offset/index relation", "allocation/copy/vector sink"},
			Priority:    64,
		},
		{
			LeadKey:      "webkit-pattern:type:jsc-structure-butterfly-discriminator",
			SignalClass:  "type-confusion",
			PatternKind:  "dynamic-type-assumption",
			Surface:      "browser:WebContent",
			Method:       "disasm-pattern-variant",
			Location:     "JavaScriptCore StructureID/classInfo/butterfly type assumptions",
			Target:       "JSC StructureID classInfo butterfly unchecked cast/type assumption",
			TrustedField: "JSCell StructureID/classInfo/typeInfo or DOM wrapper type that gates butterfly/vtable/field access",
			VariantScope: "Source/JavaScriptCore runtime/dfg/ftl/wasm and WebCore binding siblings sharing the same typed discriminator",
			Query:        `WEBKIT_SRC=${WEBKIT_SRC:-$HOME/Source/WebKit}; test -d "$WEBKIT_SRC/Source" && rg -n 'StructureID|classInfo|typeInfo|butterfly|jsCast|jsDynamicCast|checkedDowncast|JSType|Wasm|DFG|FTL' "$WEBKIT_SRC/Source/JavaScriptCore" "$WEBKIT_SRC/Source/WebCore/bindings"`,
			InputShape:   "valid JS/DOM object graph preserving engine invariants while steering the exact type discriminator observed in source/disassembly",
			DisasmSignatures: []string{
				"patched path adds StructureID/classInfo/typeInfo/jsDynamicCast/checkedDowncast validation before butterfly/vtable/member access",
				"candidate sibling reaches the same butterfly, vtable, or field sink without the discriminator guard",
				"JSC shell findings are only seeds until ported to stock WebContent/Safari",
			},
			VariantAxes: []string{"JSCell family", "StructureID transition", "DFG/FTL/Wasm lowering", "DOM binding wrapper", "butterfly/vtable sink"},
			Priority:    63,
		},
	}
}

func webKitPatternSeedNextCommand(seed webKitPatternSeed) string {
	location := firstNonEmpty([]string{seed.Location, seed.Target}, "WebKit pattern seed")
	return fmt.Sprintf("sed -n '1,220p' skills/webkit-source-hunt/SKILL.md && ./bin/appleworm-mem workspace -lead %s -surface %s -strategy webkit-source-hunt -class %s -method %s -location %s -json && ./bin/appleworm-mem lease -key %s -surface %s -strategy webkit-source-hunt -class %s -method %s -location %s -override-new-method && %s",
		shellQuote(seed.LeadKey), shellQuote(seed.Surface), shellQuote(seed.SignalClass), shellQuote(seed.Method), shellQuote(location),
		shellQuote(seed.LeadKey), shellQuote(seed.Surface), shellQuote(seed.SignalClass), shellQuote(seed.Method), shellQuote(location),
		webKitPatternSeedProbeCommand(seed))
}

func webKitPatternSeedProbeCommand(seed webKitPatternSeed) string {
	sourceQuery := strings.TrimSpace(seed.Query)
	const sourceProbePrefix = `WEBKIT_SRC=${WEBKIT_SRC:-$HOME/Source/WebKit}; test -d "$WEBKIT_SRC/Source" && `
	sourceQuery = strings.TrimSpace(strings.TrimPrefix(sourceQuery, sourceProbePrefix))
	if sourceQuery == "" {
		sourceQuery = `rg -n 'WebCore::|WebKit::|JSC::|WTF::' "$WEBKIT_SRC/Source"`
	}
	return fmt.Sprintf(`WEBKIT_SRC=${WEBKIT_SRC:-$HOME/Source/WebKit}; if test -d "$WEBKIT_SRC/Source"; then git -C "$WEBKIT_SRC" rev-parse HEAD; %s || true; else printf 'WEBKIT_SOURCE_ABSENT=%%s\n' "$WEBKIT_SRC/Source"; cache=/System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld/dyld_shared_cache_arm64e; build=$(sw_vers -buildVersion 2>/dev/null || true); image=$(find work/variant-diff/extract -path "*/$build/WebKit" -type f -print 2>/dev/null | head -1); if test -z "$image"; then image=$(find work/variant-diff/extract -path '*/WebKit' -type f -print 2>/dev/null | sort | tail -1); fi; test -f "$cache" && shasum -a 256 "$cache" || true; test -n "$image" && test -f "$image" && file -bL "$image" && shasum -a 256 "$image" || true; a2s="$image.a2s"; test -n "$image" && test -f "$a2s" && strings -a "$a2s" | rg 'ArgumentCoder|VectorArgumentCoder|WebCore::|WebKit::|JSC::|WTF::' | head -n 120 || true; fi`, sourceQuery)
}

func webKitPatternSeedWhy(seed webKitPatternSeed) string {
	signatures := strings.Join(seed.DisasmSignatures, " | ")
	axes := strings.Join(seed.VariantAxes, ",")
	return fmt.Sprintf("bounded WebKit %s variant seed: pattern_kind=%s; target=%s; trusted_field=%s; variant_scope=%s; disasm_signatures=%s; variant_axes=%s", seed.SignalClass, seed.PatternKind, seed.Target, seed.TrustedField, seed.VariantScope, signatures, axes)
}

func webKitPatternSeedRequiredArtifact(seed webKitPatternSeed) string {
	return fmt.Sprintf("WEBKIT_SOURCE_DISASM_ANCHOR note before mutation with pattern_kind=%s, trusted_field=%s, variant_scope=%s, disasm_signatures=%s, variant_axes=%s; source or exact-cache disasm excerpt for one concrete leaf; sibling audit of at least three related call sites or an N-1/N fix diff; then a stock Safari/WebContent/GPU current-build artifact or typed HOLD/retry-later with exact failure_class and TARGET_TRIGGER_SENT marker", seed.PatternKind, seed.TrustedField, seed.VariantScope, strings.Join(seed.DisasmSignatures, " | "), strings.Join(seed.VariantAxes, ","))
}

func webKitPatternSeedRejectIf(seed webKitPatternSeed) string {
	return "blank-page source audit, mutation before source/disasm trusted field, ASan/TSan-only proof, JSC shell-only proof, same-process harness self-corruption, no sibling variant audit, no distinct stock WebContent/GPU/Safari victim, or blind/random fuzzing"
}

func webKitPatternSeedConversionContract(seed webKitPatternSeed, rejectIf string) *yieldConversionContract {
	return &yieldConversionContract{
		ChangedLeaf:    seed.Target,
		PatternKind:    seed.PatternKind,
		TrustedField:   strings.TrimSpace(seed.TrustedField + "; disasm_signatures=" + strings.Join(seed.DisasmSignatures, " | ")),
		VariantScope:   strings.TrimSpace(seed.VariantScope + "; variant_axes=" + strings.Join(seed.VariantAxes, ",")),
		Consumer:       "stock Safari/WebContent/GPUProcess victim reached by attacker-controlled HTML/JS/resource input",
		InputShape:     seed.InputShape,
		TriggerCommand: "only after the WEBKIT_SOURCE_DISASM_ANCHOR exists, build a structure-preserving browser trigger that mutates the named field and runs under default runtime",
		Observer:       "current-build stock WebContent/GPU/Safari IPS/log plus source/disasm note and input artifact sha256",
		RejectIf:       rejectIf,
	}
}

func webKitPatternSeedOracleContract(seed webKitPatternSeed, rejectIf string) *yieldOracleContract {
	return &yieldOracleContract{
		Kind:             "webkit-pattern-seed",
		Target:           seed.Target,
		RequiredArtifact: webKitPatternSeedRequiredArtifact(seed),
		RejectIf:         rejectIf,
		Oracle:           "LLM may choose the best sibling and mutation field, but a source/disasm anchor plus stock victim artifact or typed blocker owns progress.",
		Metric:           "row advances only when the workspace records pattern_kind/trusted_field/variant_scope and a paired feedback observation with artifact/provenance",
		SatisfiedBy: []string{
			"WEBKIT_SOURCE_DISASM_ANCHOR note naming pattern_kind, trusted_field, and variant_scope",
			"sibling variant audit or N-1/N fix diff tied to the same typed pattern",
			"stock WebContent/GPU/Safari artifact, or typed HOLD/retry-later blocker before target trigger",
		},
		HardWallFields: []string{"primitive", "target", "failed_step", "alternate_shaping", "root_cause"},
	}
}

func webKitSanitizerOracleContract(lead webKitSanitizerLead, rejectIf string) *yieldOracleContract {
	target := firstNonEmpty([]string{lead.TopFrame, lead.LeadKey}, "WebKit sanitizer lead")
	return &yieldOracleContract{
		Kind:             "webkit-sanitizer-candidate",
		Target:           target,
		RequiredArtifact: webKitSanitizerRequiredArtifact(lead),
		RejectIf:         rejectIf,
		Oracle:           "LLM may rank and steer source/disasm/variant work, but sanitizer/Fuzzilli output is detection evidence only; deterministic stock victim artifact plus typed provenance owns promotion.",
		Metric:           "lead advances only when workspace records current-build stock victim proof, source/disasm trusted-field note, and sibling variant audit; otherwise write HOLD/retry-later feedback with exact failure_class",
		SatisfiedBy: []string{
			"stock WebContent/GPU/Safari crash IPS or log on current build",
			"source/disassembly note naming changed/faulting leaf and trusted field",
			"sibling variant audit or N-1/N diff rows tied to the same typed pattern",
			"paired feedback observation carrying artifact path and provenance",
		},
		HardWallFields: []string{"primitive", "target", "failed_step", "alternate_shaping", "root_cause"},
	}
}

// leadManifestTerminalHardWallFailureClasses are negative verdicts that settle the lead
// permanently: re-trying the same static material (key, cert, pattern) cannot succeed because
// the Apple boundary or consumer is absent. These may be recorded with artifact="NONE" because
// the negative oracle result itself is the evidence, so the artifact-path guard is relaxed.
var leadManifestTerminalHardWallFailureClasses = map[string]bool{
	"not-apple":                true,
	"no-distinct-victim":       true,
	"producer-absent":          true,
	"consumer-absent":          true,
	"walled":                   true,
	"wall":                     true,
	"policy-dead":              true,
	"invalid-provenance":       true,
	"insufficient-impact":      true,
	"submission-scanner-noise": true,
	"audited-neg":              true,
	"known-neg":                true,
	"dead":                     true,
}

func leadManifestHasTerminalSuppression(leadKey string, records []learning.FeedbackRecord) bool {
	want := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(leadKey)), "yield:")
	if want == "" {
		return false
	}
	scoped := feedbackRecordsForLeads(records, want)
	for i := len(scoped) - 1; i >= 0; i-- {
		record := scoped[i]
		if !strings.EqualFold(strings.TrimSpace(record.Kind), "observation") || bountyFeedbackWatchdogOnlyNoOutcome(record) {
			continue
		}
		got := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(record.Lead)), "yield:")
		if got != want {
			continue
		}
		outcome := normalizeBountyAttemptState(record.Outcome)
		failure := normalizeBountyAttemptState(record.FailureClass)
		next := normalizeBountyAttemptState(record.NextAction)
		// Hard-wall structural failures settle the lead regardless of whether the hunter
		// remembered to set next_action=suppress; the observation itself is the evidence.
		if leadManifestTerminalHardWallFailureClasses[failure] {
			switch outcome {
			case "rejected", "wall", "walled", "quarantined":
				return true
			}
		}
		// Legacy explicit suppress action still works, but only when backed by a real artifact.
		if next != "suppress" {
			return false
		}
		if failure == "transient-infra" || failure == "invalid-command" {
			return false
		}
		switch outcome {
		case "rejected", "wall", "quarantined":
		default:
			return false
		}
		artifact := strings.TrimSpace(record.Artifact)
		return artifact != "" && !strings.EqualFold(artifact, "NONE") && chainEvidencePathExists(artifact)
	}
	return false
}

func leadManifestHasNoProgressStatus(leadKey string) (string, string, bool) {
	for _, key := range bountyLeadLeaseIdentityVariants(leadKey) {
		info, err := learning.LeadWorkspaceForKey(key)
		if err != nil {
			continue
		}
		dossier, ok := learning.LeadDossierFor(info)
		if !ok {
			continue
		}
		status := strings.TrimSpace(dossier.Status)
		if dossier.ConsecutiveNoProgressHolds >= 2 && strings.EqualFold(strings.TrimSpace(dossier.LastOutcome), "hold") {
			note := firstNonEmpty([]string{
				strings.TrimSpace(dossier.CoolReason),
				strings.TrimSpace(dossier.CloseReason),
				strings.TrimSpace(dossier.LastNote),
				strings.TrimSpace(dossier.NextMutation),
			}, fmt.Sprintf("%d consecutive no-progress holds", dossier.ConsecutiveNoProgressHolds))
			return "cooled-no-progress", note, true
		}
		if !yieldNextQueueNoProgressStatus(status) {
			if status, note, ok := leadManifestHasLocalPreTargetHold(dossier); ok {
				return status, note, true
			}
			continue
		}
		note := firstNonEmpty([]string{
			strings.TrimSpace(dossier.CoolReason),
			strings.TrimSpace(dossier.CloseReason),
		}, status)
		return status, note, true
	}
	return "", "", false
}

func leadManifestHasLocalPreTargetHold(dossier learning.LeadWorkspaceManifest) (string, string, bool) {
	if !strings.EqualFold(strings.TrimSpace(dossier.LastOutcome), "hold") {
		return "", "", false
	}
	parts := []string{dossier.LastNote, dossier.NextMutation}
	for i := len(dossier.Recent) - 1; i >= 0 && len(parts) < 12; i-- {
		parts = append(parts, dossier.Recent[i].Outcome, dossier.Recent[i].Note)
	}
	text := strings.ToLower(strings.Join(parts, "\n"))
	compact := strings.NewReplacer(" ", "", "\t", "", "\n", "", "\r", "").Replace(text)
	if !strings.Contains(compact, "target_trigger_sent=0") {
		return "", "", false
	}
	if !containsAny(text,
		"exact-build",
		"exact build",
		"wrong build",
		"build differs",
		"runtime host",
		"stale promoted",
		"historical base",
		"base absent",
		"bases absent",
		"lab inventory",
		"control build",
		"base resource delta",
		"source-only",
		"gate-0 absent",
		"gate0 absent",
		"not verified",
		"unproven",
		"disasm anchor",
		"leaf/field",
		"no exact leaf",
		"no leaf/field",
		"trusted field",
		"field/offset",
		"review-lane packet",
		"review packet",
		"progress-marker",
		"progress marker",
		"source/build",
		"replay on exact build",
	) {
		return "", "", false
	}
	note := firstNonEmpty([]string{
		strings.TrimSpace(dossier.CoolReason),
		strings.TrimSpace(dossier.CloseReason),
		strings.TrimSpace(dossier.LastNote),
		strings.TrimSpace(dossier.NextMutation),
	}, "pre-target hold requires exact-build/anchor replay")
	return "precondition-missing", note, true
}

func leadManifestHasNoProgressPivot(leadKey string, records []learning.FeedbackRecord) bool {
	want := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(leadKey)), "yield:")
	if want == "" {
		return false
	}
	scoped := feedbackRecordsForLeads(records, want)
	for i := len(scoped) - 1; i >= 0; i-- {
		record := scoped[i]
		if !strings.EqualFold(strings.TrimSpace(record.Kind), "observation") || bountyFeedbackWatchdogOnlyNoOutcome(record) {
			continue
		}
		got := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(record.Lead)), "yield:")
		if got != want {
			continue
		}
		next := normalizeBountyAttemptState(record.NextAction)
		if next != "pivot" && next != "suppress" {
			return false
		}
		switch normalizeBountyAttemptState(record.Outcome) {
		case "hold", "rejected", "quarantined":
		default:
			return false
		}
		switch normalizeBountyAttemptState(record.FailureClass) {
		case "no-distinct-victim", "self-boundary":
			return true
		case "reachability-wall":
			artifact := strings.TrimSpace(record.Artifact)
			return artifact != "" && !strings.EqualFold(artifact, "NONE") && chainEvidencePathExists(artifact)
		default:
			return false
		}
	}
	return false
}

// leadManifestMaterialTerminalSuppressed stops per-build re-minting of the same static material
// under fresh lead_key hashes. A firmware-static lead (e.g., HealthUI DonateLife p12 or
// ASOctane OctaneSigningKey.p12) can resurface on every new IPSW build with a different hash
// suffix; once the material is proven not-apple/producer-absent, every lead that points at the
// same file/surface should be suppressed.
func leadManifestMaterialTerminalSuppressed(surface, location string, records []learning.FeedbackRecord) bool {
	surface = strings.ToLower(strings.TrimSpace(surface))
	location = strings.ToLower(strings.TrimSpace(location))
	if surface == "" && location == "" {
		return false
	}
	actionByID := map[string]learning.FeedbackRecord{}
	for _, record := range records {
		id := strings.TrimSpace(record.ID)
		if id == "" || !strings.EqualFold(strings.TrimSpace(record.Kind), "action") {
			continue
		}
		actionByID[id] = record
	}
	for i := len(records) - 1; i >= 0; i-- {
		record := records[i]
		if !strings.EqualFold(strings.TrimSpace(record.Kind), "observation") || bountyFeedbackWatchdogOnlyNoOutcome(record) {
			continue
		}
		failure := normalizeBountyAttemptState(record.FailureClass)
		if !leadManifestTerminalHardWallFailureClasses[failure] {
			continue
		}
		outcome := normalizeBountyAttemptState(record.Outcome)
		switch outcome {
		case "rejected", "wall", "walled", "quarantined":
		default:
			continue
		}
		target := strings.ToLower(strings.TrimSpace(record.Target))
		if target == "" {
			if action := actionByID[strings.TrimSpace(record.ID)]; feedbackRecordMatchesLeadIdentity(record.Lead, action.Lead) {
				target = strings.ToLower(strings.TrimSpace(action.Target))
			}
		}
		if target == "" {
			continue
		}
		// Target is usually a concrete file path (e.g. HealthUI.framework/donateLifePrivate.p12).
		// Prefer the manifest location; only fall back to surface text when no location exists.
		// Otherwise a generic build-scoped surface target can suppress unrelated material files.
		haystack := location
		if haystack == "" {
			haystack = surface
		}
		targetBase := filepath.Base(target)
		if strings.Contains(haystack, target) || (targetBase != "" && strings.Contains(haystack, targetBase)) {
			return true
		}
	}
	return false
}

func leadManifestRewardCeilingUSD(m learning.LeadWorkspaceManifest) int {
	class := strings.ToLower(strings.TrimSpace(m.Class))
	strategy := strings.ToLower(strings.TrimSpace(m.Strategy))
	switch strategy {
	case yieldQueueKindFirmwareStaticLead:
		switch class {
		case "key-material-leak":
			return 1000000
		case "encrypted-key-material":
			return 250000
		case "suspicious-certificate":
			return 500000
		case "trust-boundary-signal":
			return 250000
		default:
			return 100000
		}
	case yieldQueueKindBootromPatternReplay:
		return 500000
	case yieldQueueKindVariantTransactionalRollback:
		return 500000
	default:
		return 100000
	}
}

// classifyVariantDiffPlatform maps a variant-diff directory name to a platform
// label. Explicit -ios/-ipados suffixes win; everything else (the legacy
// work/variant-diff root, -broad campaign dirs, etc.) defaults to macos so new
// cross-version campaigns surface without code changes.
func classifyVariantDiffPlatform(dir string) string {
	base := strings.ToLower(filepath.Base(dir))
	switch {
	case strings.HasSuffix(base, "-ios"):
		return "ios"
	case strings.HasSuffix(base, "-ipados"):
		return "ipados"
	default:
		return "macos"
	}
}

type variantDiffCoverageMarker struct {
	OldBuild string `json:"old_build"`
	OldInput string `json:"old_input"`
	NewBuild string `json:"new_build"`
	NewInput string `json:"new_input"`
}

// variantDiffLeadFileHasInvalidCachePair rejects stale lead batches generated
// from one cache under two build labels. A live host cache is valid only for the
// current host-build side of a pair; historical N-1 sides need immutable inputs.
func variantDiffLeadFileHasInvalidCachePair(leadPath string) bool {
	if variantDiffLeadSidecarBuildMismatch(leadPath) != "" {
		return true
	}
	marker, ok := variantDiffCoverageMarkerForLeadFile(leadPath)
	if !ok {
		return false
	}
	oldBuild := strings.TrimSpace(marker.OldBuild)
	newBuild := strings.TrimSpace(marker.NewBuild)
	if oldBuild == "" || newBuild == "" || oldBuild == newBuild {
		return false
	}
	if variantDiffInputsSameFile(marker.OldInput, marker.NewInput) {
		return true
	}
	hostBuild := strings.TrimSpace(hostOSForYieldNext().Build)
	if hostBuild == "" {
		return false
	}
	if oldBuild != hostBuild && variantDiffInputLooksLikeLiveCache(marker.OldInput) {
		return true
	}
	if newBuild != hostBuild && variantDiffInputLooksLikeLiveCache(marker.NewInput) {
		return true
	}
	return false
}

// variantDiffLeadSidecarBuildMismatch applies the shared build-identity
// predicate to the leads artifact's OWN sidecar. The coverage marker records
// what a refresh run was ASKED to pair; the sidecar records which caches the
// diff engine actually READ. Those two disagreed on
// work/variant-diff/leads/26A5421a__26A5425a__arm64e__0abae7bb.json -- marker
// old_input=<26A5421a IPSW>, sidecar old_cache=.../25D2140__MacOS/... -- so
// yield-next served 25 ImageIO rows (the two $300K "dest buffer size overflow"
// rows at queue rank 2 and 3) whose old-side addresses resolve in a six-build-old
// cache and land on Metal/CoreMedia in the advertised one.
func variantDiffLeadSidecarBuildMismatch(leadPath string) string {
	raw, err := os.ReadFile(leadPath + ".sidecar")
	if err != nil {
		return ""
	}
	var sidecar diffCacheSidecar
	if json.Unmarshal(raw, &sidecar) != nil {
		return ""
	}
	return diffCacheBuildIdentityMismatch(leadPath, sidecar)
}

func variantDiffCoverageMarkerForLeadFile(leadPath string) (variantDiffCoverageMarker, bool) {
	base := filepath.Base(leadPath)
	parts := strings.Split(base, "__")
	if len(parts) < 2 {
		return variantDiffCoverageMarker{}, false
	}
	root := filepath.Dir(filepath.Dir(leadPath))
	markerPath := filepath.Join(root, "coverage", parts[0]+"__"+parts[1]+".json")
	raw, err := os.ReadFile(markerPath)
	if err != nil {
		return variantDiffCoverageMarker{}, false
	}
	var marker variantDiffCoverageMarker
	if err := json.Unmarshal(raw, &marker); err != nil {
		return variantDiffCoverageMarker{}, false
	}
	if strings.TrimSpace(marker.OldBuild) == "" {
		marker.OldBuild = parts[0]
	}
	if strings.TrimSpace(marker.NewBuild) == "" {
		marker.NewBuild = parts[1]
	}
	return marker, true
}

func variantDiffInputsSameFile(a, b string) bool {
	a = strings.TrimSpace(a)
	b = strings.TrimSpace(b)
	if a == "" || b == "" {
		return false
	}
	aInfo, aErr := os.Stat(a)
	bInfo, bErr := os.Stat(b)
	if aErr == nil && bErr == nil && os.SameFile(aInfo, bInfo) {
		return true
	}
	aResolved, aErr := filepath.EvalSymlinks(a)
	bResolved, bErr := filepath.EvalSymlinks(b)
	return aErr == nil && bErr == nil && aResolved == bResolved
}

func variantDiffInputLooksLikeLiveCache(path string) bool {
	path = strings.TrimSpace(path)
	if path == "" {
		return false
	}
	if strings.HasPrefix(path, "/System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld/dyld_shared_cache") {
		return true
	}
	target, err := os.Readlink(path)
	if err == nil && strings.HasPrefix(target, "/System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld/dyld_shared_cache") {
		return true
	}
	resolved, err := filepath.EvalSymlinks(path)
	return err == nil && strings.HasPrefix(resolved, "/System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld/dyld_shared_cache")
}

// yieldNextFromVariantDiffLeads surfaces concrete IPSW cross-version diff leads
// produced by scripts/variant-refresh.sh for macOS, iOS, and iPadOS. These are
// changed-function or unpatched-sibling hypotheses grounded in real N-1 -> N
// dyld/kernelcache diffs, but they are not submission proof until a Gate-0
// runtime artifact is produced.
func yieldNextFromVariantDiffLeads(opts yieldNextOptions) []yieldNextItem {
	opts = opts.withLedgers()
	type entry struct {
		Lead     variantdiff.Lead
		Path     string
		Platform string
	}
	var entries []entry
	seenID := map[string]bool{}

	// Discover every variant-diff lead directory dynamically instead of
	// hard-coding platforms. New cross-version diff campaigns (e.g.
	// variant-diff-25F80-25F84-broad) must surface automatically.
	variantDiffDirs, err := filepath.Glob("work/variant-diff*")
	if err != nil {
		variantDiffDirs = nil
	}
	for _, root := range variantDiffDirs {
		info, err := os.Stat(root)
		if err != nil || !info.IsDir() {
			continue
		}
		leadsDir := filepath.Join(root, "leads")
		info, err = os.Stat(leadsDir)
		if err != nil || !info.IsDir() {
			continue
		}
		platform := classifyVariantDiffPlatform(root)
		dirEntries, err := os.ReadDir(leadsDir)
		if err != nil {
			continue
		}
		for _, dirEntry := range dirEntries {
			if dirEntry.IsDir() || !strings.HasSuffix(strings.ToLower(dirEntry.Name()), ".json") {
				continue
			}
			path := filepath.Join(leadsDir, dirEntry.Name())
			if variantDiffLeadFileHasInvalidCachePair(path) {
				continue
			}
			raw, err := os.ReadFile(path)
			if err != nil {
				continue
			}
			var leads []variantdiff.Lead
			if err := json.Unmarshal(raw, &leads); err != nil {
				continue
			}
			for _, lead := range leads {
				id := strings.TrimSpace(lead.ID)
				if id == "" {
					continue
				}
				seenKey := platform + ":" + id
				if seenID[seenKey] {
					continue
				}
				seenID[seenKey] = true
				entries = append(entries, entry{Lead: lead, Path: path, Platform: platform})
			}
		}
	}
	if len(entries) == 0 {
		return nil
	}
	// Cross-hash / cross-platform dead-symbol suppression. The same stable function
	// symbol can appear under different lead hashes (different version labels or diff
	// json filenames) and keep resurfacing. Once any variant-diff lead for a symbol is
	// terminally rejected/walled, treat that symbol as dead and skip other queued leads
	// that target it. This stops the WebKit IPC cluster from burning cycles under fresh
	// aliases (e.g. IPC::Connection::dispatchMessage / processIncomingMessage / ArgumentCoder
	// <WebsiteDataStoreParameters>::decode).
	// Dead-symbol suppression is scoped to the platform directory: a wall on iOS does
	// not suppress the same symbol on iPadOS or macOS (the underlying IDs used to be
	// identical).
	idToSymbols := make(map[string]map[string]bool, len(entries))
	for _, e := range entries {
		idToSymbols[e.Platform+":"+e.Lead.ID] = variantDiffLeadSymbols(e.Lead)
	}
	deadSymbols := make(map[string]map[string]bool)
	terminalBodyPairs := make(map[string]bool)
	for _, e := range entries {
		leadKey := variantDiffLeadKey(e.Platform, e.Lead.ID)
		if variantDiffLeadOutcomeWalledForPair(leadKey, opts.bountyFeedback, variantDiffLeadPairBuilds(e.Lead)) {
			if deadSymbols[e.Platform] == nil {
				deadSymbols[e.Platform] = make(map[string]bool)
			}
			for sym := range idToSymbols[e.Platform+":"+e.Lead.ID] {
				deadSymbols[e.Platform][sym] = true
			}
			if pair := variantDiffLeadBodyPair(e.Lead); pair != "" {
				terminalBodyPairs[pair] = true
			}
		}
	}

	var items []yieldNextItem
	for _, e := range entries {
		lead := e.Lead
		// Older cached files can predate the producer's no-changed-function gate.
		if strings.EqualFold(strings.TrimSpace(lead.Metadata["function_starts_status"]), "no-changed-function") {
			continue
		}
		// Cached lead files may predate the generator's IPC dispatch-wrapper
		// suppressor. Apply the same predicate at read time so stale batches
		// cannot reintroduce removed-function codegen phantoms.
		if strings.EqualFold(strings.TrimSpace(lead.LeadType), "removed_function") &&
			(variantdiff.IsLocalIPCHandleMessageCodegenFunction(lead.TargetFunction) ||
				variantdiff.IsLocalIPCHandleMessageCodegenFunction(lead.ChangedFunction)) {
			continue
		}
		// Same read-time re-application for the seed->GA churn gate: batches
		// written before it (e.g. 26A5425a->26A428 CoreBluetooth sub_ rows)
		// must not keep ranking pre-release churn as removed-code seeds.
		if variantdiff.RemovedFunctionLeadIsSeedToGAChurn(lead) {
			continue
		}
		leadKey := variantDiffLeadKey(e.Platform, lead.ID)
		if yieldNextLeadLeaseActive(leadKey) {
			continue
		}
		if leadManifestHasTerminalSuppression(leadKey, opts.bountyFeedback) {
			continue
		}
		itemKind := yieldQueueKindVariantDiff
		if variantDiffLeadIsNewSurfaceBinary(lead) {
			itemKind = "new-surface-scout"
			if learning.IsSubmittedComponent(lead.TargetBinary) {
				continue
			}
		}
		if leadAwaitingPreTargetRuntimeResourceDelta(leadKey, opts.bountyFeedback) {
			continue
		}
		if leadAwaitingResourceDeltaForStage(leadKey, itemKind, opts.bountyFeedback) {
			continue
		}
		if itemKind == "new-surface-scout" && leadAwaitingNewSurfaceProtectedCapabilityAnchor(leadKey, opts.bountyFeedback) {
			continue
		}
		if variantDiffLeadOutcomeWalledForPair(leadKey, opts.bountyFeedback, variantDiffLeadPairBuilds(lead)) {
			continue
		}
		if pair := variantDiffLeadBodyPair(lead); pair != "" && terminalBodyPairs[pair] {
			continue
		}
		// Suppress already-queued unpatched-sibling leads whose sibling is a send-side
		// allocator/refcount thunk. The emitter fix prevents new ones; this catches the
		// backlog that aliases across changed-function templates (e.g. IPC::Encoder::operator
		// new paired with every changed Connection::sendSync<T>).
		if strings.EqualFold(strings.TrimSpace(lead.LeadType), "unpatched_sibling") && variantdiff.IsSendSideDeadCodeSibling(lead.TargetFunction) {
			continue
		}
		// Cross-hash dead-symbol suppression within the same platform: if another
		// variant-diff lead with the same stable function symbol was terminally
		// rejected/walled on this platform, the symbol is a dead end regardless of alias.
		if variantDiffLeadMatchesDeadSymbol(lead, deadSymbols[e.Platform]) {
			continue
		}
		skill := variantDiffLeadSkill(lead)
		reward := variantDiffLeadReward(lead, skill)
		if opts.MinReward > 0 && reward < opts.MinReward {
			continue
		}
		binary := filepath.Base(strings.TrimSpace(lead.TargetBinary))
		fn := strings.TrimSpace(lead.TargetFunction)
		if fn == "" {
			fn = strings.TrimSpace(lead.ChangedFunction)
		}
		surface := binary
		if surface == "" || surface == "." {
			surface = yieldQueueKindVariantDiff
		}
		why := fmt.Sprintf("[%s] %s -> %s: %s in %s (confidence %.2f, rank %.2f)", e.Platform, lead.OldVersion, lead.NewVersion, fn, binary, lead.Confidence, lead.Rank)
		if strings.TrimSpace(lead.Hypothesis) != "" {
			why = fmt.Sprintf("[%s] %s", e.Platform, strings.TrimSpace(lead.Hypothesis))
		}
		if itemKind == yieldQueueKindVariantDiff && variantDiffLeadNeedsMissRetrospectiveReview(leadKey, lead, opts.bountyFeedback) {
			items = append(items, variantDiffMissRetrospectiveReviewItem(leadKey, e.Path, surface, skill, reward, why, lead))
			continue
		}
		if itemKind == yieldQueueKindVariantDiff && variantDiffLeadBudgetBlocked(surface) {
			continue
		}
		if itemKind == "new-surface-scout" {
			rejectIf := variantDiffNewSurfaceRejectIf()
			conversion := variantDiffNewSurfaceConversionContract(e.Platform, lead, skill, rejectIf)
			priority := 45 + (rewardPriority(reward) / 2) + int(lead.Confidence*15) + int(lead.Rank*10)
			nextCommand := fmt.Sprintf("./bin/appleworm-mem workspace -lead %s -surface %s -strategy new-surface-scout -class %s -method service-boundary-audit -json && ./bin/appleworm-mem lease -key %s -surface %s -strategy new-surface-scout -class %s -method service-boundary-audit -override-new-method && cat %s",
				shellQuote(leadKey), shellQuote(surface), shellQuote(skillCoverageClass(skill, surface)),
				shellQuote(leadKey), shellQuote(surface), shellQuote(skillCoverageClass(skill, surface)),
				shellQuote(e.Path))
			items = append(items, yieldNextItem{
				Kind:               itemKind,
				Priority:           priority,
				LeadKey:            leadKey,
				RewardCeilingUSD:   reward,
				Skill:              skill,
				Stage:              "new-surface-admission",
				NextCommand:        nextCommand,
				Why:                why,
				RequiredArtifact:   variantDiffNewSurfaceRequiredArtifact(lead, conversion),
				RejectIf:           rejectIf,
				Status:             "service-boundary-admission",
				ConversionContract: conversion,
			})
			continue
		}
		nextCommand := fmt.Sprintf("./bin/appleworm-mem workspace -lead %s -surface %s -strategy variant-diff -class %s -method static-audit -json && ./bin/appleworm-mem lease -key %s -surface %s -strategy variant-diff -class %s -method static-audit -location %s && cat %s",
			shellQuote(leadKey), shellQuote(surface), shellQuote(skillCoverageClass(skill, surface)),
			shellQuote(leadKey), shellQuote(surface), shellQuote(skillCoverageClass(skill, surface)), shellQuote(variantDiffLeadBudgetLocation(surface)),
			shellQuote(e.Path))
		priority := variantDiffYieldPriority(lead, reward, skill)
		rejectIf := variantDiffRejectIf(lead)
		conversion := variantDiffConversionContract(e.Platform, lead, fn, skill, rejectIf)
		items = append(items, yieldNextItem{
			Kind:               yieldQueueKindVariantDiff,
			Priority:           priority,
			LeadKey:            leadKey,
			ChangedLeaf:        fn,
			RewardCeilingUSD:   reward,
			Skill:              skill,
			Stage:              "static-audit",
			NextCommand:        nextCommand,
			Why:                why,
			RequiredArtifact:   variantDiffRequiredArtifact(lead, conversion),
			RejectIf:           rejectIf,
			Status:             variantDiffQueueStatus(lead),
			ConversionContract: conversion,
		})
	}
	sort.SliceStable(items, func(i, j int) bool { return items[i].Priority > items[j].Priority })
	return items
}

func variantDiffQueueStatus(lead variantdiff.Lead) string {
	if variantDiffNonDiagnosticLiteral(lead) {
		return variantDiffLowSignalLiteralStatus
	}
	return "open"
}

func variantDiffLeadBudgetBlocked(surface string) bool {
	location := variantDiffLeadBudgetLocation(surface)
	for _, block := range learning.LeadBudgetBlocks(0) {
		if !strings.EqualFold(strings.TrimSpace(block.Strategy), yieldQueueKindVariantDiff) {
			continue
		}
		if !strings.EqualFold(strings.TrimSpace(block.Method), "static-audit") {
			continue
		}
		if !strings.EqualFold(strings.TrimSpace(block.Location), location) {
			continue
		}
		if block.Surface != "" && !strings.EqualFold(strings.TrimSpace(block.Surface), strings.TrimSpace(surface)) {
			continue
		}
		return true
	}
	return false
}

func variantDiffLeadBudgetLocation(surface string) string {
	surface = strings.TrimSpace(surface)
	if surface == "" || surface == "." {
		return yieldQueueKindVariantDiff
	}
	return surface + ":variant-diff"
}

// yieldNextFromStaticLeads surfaces APPLEWORM-native disassembly/source hypotheses
// imported through `appleworm-mem static-lead`. These rows are only work queue
// material: the required artifact always names Gate-0 runtime proof, and terminal
// static statuses keep stale hypotheses out of the queue.
func yieldNextFromStaticLeads(opts yieldNextOptions) []yieldNextItem {
	opts = opts.withLedgers()
	var items []yieldNextItem
	currentTargetBuild := memunsafeRadarTargetBuild()
	falsePositives := learning.FalsePositives()
	for _, lead := range learning.StaticLeads() {
		if strings.TrimSpace(lead.ID) == "" {
			continue
		}
		if learning.StaticLeadTerminalStatus(lead.Status) {
			continue
		}
		if staticLeadDisprovedCurrentArtifact(lead, currentTargetBuild, falsePositives) {
			continue
		}
		if staticLeadMemunsafeRadarBuildMismatch(lead, currentTargetBuild) {
			continue
		}
		if opts.Autonomous && !staticLeadHasExactAnchor(lead) {
			continue
		}
		if staticLeadMemunsafeRadarGenericNeedsAnchor(lead, opts.bountyFeedback) {
			continue
		}
		if yieldNextLeadLeaseActive(lead.ID) {
			continue
		}
		if leadManifestHasTerminalSuppression(lead.ID, opts.bountyFeedback) {
			continue
		}
		if leadManifestHasNoProgressPivot(lead.ID, opts.bountyFeedback) {
			continue
		}
		if staticLeadAwaitingFreshProvenance(lead, opts.bountyFeedback) {
			continue
		}
		if staticLeadAwaitingExactAnchorFromDossier(lead) {
			continue
		}
		if leadAwaitingResourceDeltaForStage(lead.ID, yieldQueueKindStaticLead, opts.bountyFeedback) {
			continue
		}
		reward := staticLeadRewardCeiling(lead)
		if opts.MinReward > 0 && reward < opts.MinReward {
			continue
		}
		skill := staticLeadYieldSkill(lead)
		rejectIf := staticLeadRejectIf()
		conversion := staticLeadYieldConversionContract(lead, rejectIf)
		items = append(items, yieldNextItem{
			Kind:               yieldQueueKindStaticLead,
			Priority:           staticLeadYieldPriority(lead, reward),
			LeadKey:            lead.ID,
			ChangedLeaf:        firstNonEmpty([]string{lead.Function, staticLeadTarget(lead)}, ""),
			RewardCeilingUSD:   reward,
			Skill:              skill,
			Stage:              "static-audit",
			NextCommand:        staticLeadYieldNextCommand(lead, skill),
			Why:                staticLeadYieldWhy(lead),
			RequiredArtifact:   staticLeadYieldRequiredArtifact(lead, conversion),
			RejectIf:           rejectIf,
			Status:             firstNonEmpty([]string{lead.Status}, "open"),
			StatusNote:         staticLeadYieldStatusNote(lead),
			DisasmSignatures:   staticLeadYieldDisasmSignatures(lead),
			VariantAxes:        staticLeadYieldVariantAxes(lead),
			ConversionContract: conversion,
		})
	}
	sort.SliceStable(items, func(i, j int) bool { return items[i].Priority > items[j].Priority })
	return items
}

// A typed disproof retires only the exact scanner image on the checked build.
// A later import is a new hypothesis even when it reuses the stable lead ID.
func staticLeadDisprovedCurrentArtifact(lead learning.StaticLead, currentBuild string, fps []learning.FalsePositive) bool {
	imageSHA := strings.ToLower(strings.TrimSpace(lead.ImageSHA256))
	build := strings.TrimSpace(currentBuild)
	if imageSHA == "" {
		// A lead with no pinned target_build is judged against the current
		// host build; an unknown current build must still suppress nothing.
		if pinned := strings.TrimSpace(lead.TargetBuild); pinned != "" {
			build = pinned
		}
	}
	if build == "" || strings.EqualFold(build, "unknown") {
		return false
	}
	for _, fp := range fps {
		if fp.Lead != lead.ID || fp.Strategy != yieldQueueKindStaticLead || fp.DisproofClass == "" || fp.Unix < lead.Unix || fp.Provenance != build {
			continue
		}
		if imageSHA == "" || strings.Contains(strings.ToLower(fp.Artifact), "image_sha256="+imageSHA) {
			return true
		}
	}
	return false
}

func staticLeadMemunsafeRadarBuildMismatch(lead learning.StaticLead, currentBuild string) bool {
	id := strings.ToLower(strings.TrimSpace(lead.ID))
	source := strings.ToLower(strings.TrimSpace(lead.Source))
	targetBuild := strings.TrimSpace(lead.TargetBuild)
	if source != "memunsafe-radar" && !(strings.HasPrefix(id, "static-lead:memunsafe-radar-") && targetBuild != "") {
		return false
	}
	currentBuild = strings.TrimSpace(currentBuild)
	if currentBuild == "" || strings.EqualFold(currentBuild, "unknown") {
		return false
	}
	return targetBuild == "" || targetBuild != currentBuild
}

func staticLeadAwaitingFreshProvenance(lead learning.StaticLead, records []learning.FeedbackRecord) bool {
	want := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(lead.ID)), "yield:")
	if want == "" {
		return false
	}
	scoped := feedbackRecordsForLeads(records, want)
	for i := len(scoped) - 1; i >= 0; i-- {
		record := scoped[i]
		if !strings.EqualFold(strings.TrimSpace(record.Kind), "observation") || bountyFeedbackWatchdogOnlyNoOutcome(record) {
			continue
		}
		got := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(record.Lead)), "yield:")
		if got != want {
			continue
		}
		if lead.Unix > 0 && record.Unix > 0 && lead.Unix > record.Unix {
			return false
		}
		// A later observation can describe progress on the old bytes. Only a
		// refreshed static-lead row (checked by Unix above) proves that the
		// source/build anchor was replaced.
		if normalizeBountyAttemptState(record.FailureClass) != "stale-evidence" ||
			normalizeBountyAttemptState(record.NextAction) != "retry-later" {
			continue
		}
		switch normalizeBountyAttemptState(record.Outcome) {
		case "hold", "rejected":
		default:
			return false
		}
		artifact := strings.TrimSpace(record.Artifact)
		return artifact != "" && !strings.EqualFold(artifact, "NONE") && chainEvidencePathExists(artifact)
	}
	return false
}

func staticLeadAwaitingExactAnchorFromDossier(lead learning.StaticLead) bool {
	if staticLeadHasExactAnchor(lead) {
		return false
	}
	info, err := learning.LeadWorkspaceForKey(lead.ID)
	if err != nil {
		return false
	}
	dossier, ok := learning.LeadDossierFor(info)
	if !ok {
		return false
	}
	if lead.Unix > 0 && dossier.UpdatedUnix > 0 && lead.Unix > dossier.UpdatedUnix {
		return false
	}
	if strategy := strings.TrimSpace(dossier.Strategy); strategy != "" && !strings.EqualFold(strategy, yieldQueueKindStaticLead) {
		return false
	}
	switch normalizeBountyAttemptState(dossier.LastOutcome) {
	case "hold", "rejected", "wall", "walled", "quarantined":
	default:
		return false
	}
	return dossier.AttemptCount > 0 || len(dossier.Recent) > 0 || len(dossier.Evidence) > 0
}

func staticLeadHasExactAnchor(lead learning.StaticLead) bool {
	return strings.TrimSpace(lead.Function) != "" ||
		strings.TrimSpace(lead.VAddr) != "" ||
		strings.TrimSpace(lead.TrustedFieldOffset) != "" ||
		strings.TrimSpace(lead.WitnessPath) != ""
}

func staticLeadRewardCeiling(lead learning.StaticLead) int {
	if lead.RewardCeilingUSD > 0 {
		return lead.RewardCeilingUSD
	}
	return 100000
}

func staticLeadYieldPriority(lead learning.StaticLead, reward int) int {
	priority := 55 + rewardPriority(reward)
	if strings.TrimSpace(lead.TrustedField) != "" || strings.TrimSpace(lead.TrustedFieldOffset) != "" {
		priority += 8
	}
	if strings.TrimSpace(lead.BoundaryHypothesis) != "" {
		priority += 6
	}
	if strings.TrimSpace(lead.RequiredRuntimeArtifact) != "" {
		priority += 6
	}
	if strings.TrimSpace(lead.DisasmArtifact) != "" {
		priority += 4
	}
	return priority
}

func staticLeadYieldSkill(lead learning.StaticLead) string {
	if strings.TrimSpace(lead.Skill) != "" {
		return strings.TrimSpace(lead.Skill)
	}
	text := strings.ToLower(strings.Join([]string{
		lead.ID,
		lead.ImagePath,
		lead.Function,
		lead.BoundaryHypothesis,
		lead.PatternKind,
		lead.Notes,
	}, " "))
	switch {
	case strings.Contains(text, "webkit") || strings.Contains(text, "safari") || strings.Contains(text, "webcontent"):
		return "browser-sandbox-chain"
	case strings.Contains(text, "xpc") || strings.Contains(text, "mach service"):
		return "xpc-lifetime-confusion"
	case strings.Contains(text, "iokit") || strings.Contains(text, "kernel") || strings.Contains(text, "kext"):
		return "pac-dataonly-escalation"
	case strings.Contains(text, "tcc") || strings.Contains(text, "sandbox") || strings.Contains(text, "privacy"):
		return "sandbox-tcc-bypass"
	case strings.Contains(text, "quicklook") || strings.Contains(text, "mdworker") || strings.Contains(text, "spotlight") || strings.Contains(text, "imageio") || strings.Contains(text, "coregraphics"):
		return "reachability-harness-generator"
	default:
		return "lead-brainstorm"
	}
}

func staticLeadYieldNextCommand(lead learning.StaticLead, skill string) string {
	surface := staticLeadYieldSurface(lead)
	target := staticLeadTarget(lead)
	return fmt.Sprintf("./bin/appleworm-mem workspace -lead %s -surface %s -strategy static-lead -class %s -method static-audit -location %s -json && ./bin/appleworm-mem lease -key %s -surface %s -strategy static-lead -class %s -method static-audit -location %s -override-new-method && ./bin/appleworm-mem static-lead promote -id %s -json",
		shellQuote(lead.ID), shellQuote(surface), shellQuote(skillCoverageClass(skill, surface, lead.PatternKind, lead.Sink)), shellQuote(target),
		shellQuote(lead.ID), shellQuote(surface), shellQuote(skillCoverageClass(skill, surface, lead.PatternKind, lead.Sink)), shellQuote(target),
		shellQuote(lead.ID))
}

func staticLeadYieldSurface(lead learning.StaticLead) string {
	if base := strings.TrimSpace(filepath.Base(lead.ImagePath)); base != "" && base != "." && base != "/" {
		return base
	}
	return firstNonEmpty([]string{lead.Function, lead.ID}, yieldQueueKindStaticLead)
}

func staticLeadYieldWhy(lead learning.StaticLead) string {
	boundary := firstNonEmpty([]string{staticLeadYieldConsumer(lead), lead.BoundaryHypothesis}, "must be materialized")
	return fmt.Sprintf("static disasm/source lead %s: pattern=%s trusted_field=%s sink=%s boundary=%s",
		staticLeadTarget(lead),
		firstNonEmpty([]string{lead.PatternKind}, "unknown"),
		firstNonEmpty([]string{lead.TrustedField, lead.TrustedFieldOffset}, "unnamed"),
		firstNonEmpty([]string{lead.Sink}, "unnamed"),
		boundary,
	)
}

func staticLeadYieldRequiredArtifact(lead learning.StaticLead, contract *yieldConversionContract) string {
	pattern := firstNonEmpty([]string{lead.PatternKind}, "static-pattern")
	trusted := firstNonEmpty([]string{lead.TrustedField, lead.TrustedFieldOffset}, "exact trusted field named from disasm")
	consumer := firstNonEmpty([]string{lead.BoundaryHypothesis}, "distinct Apple victim/consumer")
	artifact := firstNonEmpty([]string{lead.RequiredRuntimeArtifact}, "crash/log/readback/Target Flag artifact from a stock Apple victim")
	if contract != nil {
		pattern = firstNonEmpty([]string{contract.PatternKind}, pattern)
		trusted = firstNonEmpty([]string{contract.TrustedField}, trusted)
		consumer = firstNonEmpty([]string{contract.Consumer}, consumer)
	}
	if staticLeadHasXPCServiceSignal(lead) && staticLeadArtifactLooksKernelScoped(artifact) {
		artifact = "crash/log/readback/Target Flag artifact from a stock Apple XPC/Mach service victim"
	}
	return fmt.Sprintf("Gate-0 runtime proof for static lead: %s; pattern_kind=%s; trusted_field=%s; consumer=%s; distinct Apple victim/consumer required; include source_rev/source_build/target_build/input_sha256/artifact_sha256 and proof attacker input crosses the real boundary",
		artifact,
		pattern,
		trusted,
		consumer,
	)
}

func staticLeadYieldConversionContract(lead learning.StaticLead, rejectIf string) *yieldConversionContract {
	pattern := firstNonEmpty([]string{lead.PatternKind}, "static-pattern")
	return &yieldConversionContract{
		ChangedLeaf:    firstNonEmpty([]string{lead.Function, staticLeadTarget(lead)}, "static lead target leaf"),
		PatternKind:    pattern,
		TrustedField:   firstNonEmpty([]string{lead.TrustedField, lead.TrustedFieldOffset}, "name the trusted length/count/index/type/entitlement/path field from disasm before mutation"),
		VariantScope:   staticLeadYieldVariantScope(lead),
		Consumer:       staticLeadYieldConsumer(lead),
		InputShape:     staticLeadYieldInputShape(pattern),
		TriggerCommand: "materialize a stock Apple consumer trigger before running; mutate only the named trusted field and arm the observer first",
		Observer:       firstNonEmpty([]string{lead.RequiredRuntimeArtifact}, "distinct-victim crash/log/readback/Target Flag observer") + "; record source/build/artifact provenance",
		RejectIf:       rejectIf,
	}
}

func staticLeadYieldVariantScope(lead learning.StaticLead) string {
	parts := []string{}
	if lead.RuleID != "" {
		parts = append(parts, "rule="+lead.RuleID)
	}
	if lead.SourceBuild != "" || lead.TargetBuild != "" {
		parts = append(parts, "build="+strings.Trim(strings.Join([]string{lead.SourceBuild, lead.TargetBuild}, "->"), "->"))
	}
	if len(lead.CallerChain) > 0 {
		parts = append(parts, "caller_chain="+strings.Join(lead.CallerChain, " <- "))
	}
	if len(parts) == 0 {
		return "same parser family and sibling consumers for the named static pattern"
	}
	return strings.Join(parts, "; ")
}

func staticLeadYieldConsumer(lead learning.StaticLead) string {
	if staticLeadHasXPCServiceSignal(lead) {
		return "real Apple XPC/Mach service receiving low-privileged attacker input across its service boundary"
	}
	if strings.TrimSpace(lead.BoundaryHypothesis) != "" {
		return strings.TrimSpace(lead.BoundaryHypothesis)
	}
	text := strings.ToLower(strings.Join([]string{lead.ImagePath, lead.Function, lead.Skill, lead.Notes}, " "))
	switch {
	case strings.Contains(text, "webkit") || strings.Contains(text, "safari"):
		return "Safari/WebContent/GPUProcess or another stock browser victim that receives attacker-controlled content"
	case strings.Contains(text, "xpc") || strings.Contains(text, "mach service") || strings.Contains(text, "xpcservices"):
		return "real Apple XPC/Mach service receiving low-privileged attacker input across its service boundary"
	case strings.Contains(text, "iokit") || strings.Contains(text, "kernel") || strings.Contains(text, "kext"):
		return "stock SIP-on kernel/IOKit consumer reached by unprivileged user or device-served input"
	case strings.Contains(text, "quicklook") || strings.Contains(text, "mdworker") || strings.Contains(text, "spotlight"):
		return "QuickLookThumbnailsAgent, mdworker, Preview, or another stock document consumer"
	default:
		return "distinct Apple victim/consumer receiving attacker input across a real delivery or privilege boundary"
	}
}

func staticLeadHasXPCServiceSignal(lead learning.StaticLead) bool {
	text := strings.ToLower(strings.Join([]string{lead.ImagePath, lead.Function, lead.Skill, lead.Notes}, " "))
	return strings.Contains(text, ".xpc") ||
		strings.Contains(text, "xpcservices") ||
		strings.Contains(text, "xpc_connection") ||
		strings.Contains(text, "mach service") ||
		strings.Contains(text, "launchdaemon") ||
		strings.Contains(text, "launchagent")
}

func staticLeadMemunsafeRadarGenericNeedsAnchor(lead learning.StaticLead, records []learning.FeedbackRecord) bool {
	id := strings.ToLower(strings.TrimSpace(lead.ID))
	source := strings.ToLower(strings.TrimSpace(lead.Source))
	if source != "memunsafe-radar" && !strings.HasPrefix(id, "static-lead:memunsafe-radar-") {
		return false
	}
	if staticLeadHasExactAnchor(lead) {
		return false
	}
	if staticLeadHasNewerProgressObservation(lead, records) {
		return false
	}
	return true
}

func staticLeadHasNewerProgressObservation(lead learning.StaticLead, records []learning.FeedbackRecord) bool {
	want := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(lead.ID)), "yield:")
	if want == "" {
		return false
	}
	for i := len(records) - 1; i >= 0; i-- {
		record := records[i]
		if lead.Unix > 0 && record.Unix <= lead.Unix {
			continue
		}
		if !strings.EqualFold(strings.TrimSpace(record.Kind), "observation") {
			continue
		}
		got := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(record.Lead)), "yield:")
		if got != want {
			continue
		}
		if appleCVEFeedbackObservationShowsProgress(record) {
			return true
		}
	}
	return false
}

func staticLeadArtifactLooksKernelScoped(artifact string) bool {
	text := strings.ToLower(artifact)
	return strings.Contains(text, "kernel") ||
		strings.Contains(text, "iokit") ||
		strings.Contains(text, "kext") ||
		strings.Contains(text, "device-served")
}

func staticLeadYieldInputShape(pattern string) string {
	switch strings.ToLower(strings.TrimSpace(pattern)) {
	case "trusted-length-index", "added-guard-diff":
		return "valid decoded sample with lengths/counts/indexes/checksums self-consistent except the named trusted relation"
	case "overflow-or-allocation-size-guard":
		return "valid sample preserving parse state while mutating only the named size/count product or allocation length"
	case "refcount-lifetime-window":
		return "valid object graph or message sequence preserving ownership semantics while steering lifetime/callback order"
	case "unlocked-shared-state":
		return "two-sided default-runtime trigger preserving real queue/thread semantics while naming the shared field"
	case "dynamic-type-assumption":
		return "valid encoded object/IPC/DOM graph preserving grammar while shifting the named type discriminator"
	default:
		return "structure-preserving input based on a decoding sample; no blind/random mutation"
	}
}

func staticLeadYieldStatusNote(lead learning.StaticLead) string {
	parts := []string{}
	if lead.Source != "" {
		parts = append(parts, "source="+lead.Source)
	}
	if lead.SourceBuild != "" {
		parts = append(parts, "source_build="+lead.SourceBuild)
	}
	if lead.TargetBuild != "" {
		parts = append(parts, "target_build="+lead.TargetBuild)
	}
	if lead.RuleID != "" {
		parts = append(parts, "rule="+lead.RuleID)
	}
	if lead.Notes != "" {
		parts = append(parts, lead.Notes)
	}
	return strings.Join(parts, "; ")
}

func staticLeadYieldDisasmSignatures(lead learning.StaticLead) []string {
	var out []string
	if lead.Function != "" {
		out = append(out, lead.Function)
	}
	if lead.VAddr != "" {
		out = append(out, lead.VAddr)
	}
	if lead.DisasmArtifact != "" {
		out = append(out, lead.DisasmArtifact)
	}
	return out
}

func staticLeadYieldVariantAxes(lead learning.StaticLead) []string {
	var out []string
	if lead.RuleID != "" {
		out = append(out, "rule:"+lead.RuleID)
	}
	if lead.PatternKind != "" {
		out = append(out, "pattern:"+lead.PatternKind)
	}
	if lead.SourceBuild != "" || lead.TargetBuild != "" {
		out = append(out, "build:"+strings.Trim(strings.Join([]string{lead.SourceBuild, lead.TargetBuild}, "->"), "->"))
	}
	return out
}

func variantDiffRejectIf(lead variantdiff.Lead) string {
	return "static disassembly diff alone is treated as proof; missing pattern_kind/trusted_field source-disasm note; no sibling variant audit for the same typed pattern; same-process harness self-corruption; no distinct victim/consumer boundary; no proof attacker input reaches the site; blind/random fuzzing"
}

func variantDiffLeadIsNewSurfaceBinary(lead variantdiff.Lead) bool {
	leadType := strings.ToLower(strings.TrimSpace(lead.LeadType))
	if leadType == "new_surface_binary" || leadType == "new-surface-binary" {
		return true
	}
	return hasAnyVariantDiffTag(lead.Tags, "new-surface-binary")
}

func variantDiffNewSurfaceRejectIf() string {
	return "new surface presence or static Info.plist is treated as vulnerability proof; row is routed back to changed-leaf/N-1 attribution; service registration or launchd/Mach/XPC reach is omitted; denied baseline is omitted; stock Apple victim/consumer artifact is missing; same-process harness or blind/random fuzzing is used"
}

func variantDiffNewSurfaceRequiredArtifact(lead variantdiff.Lead, contract *yieldConversionContract) string {
	consumer := "stock Apple victim/consumer"
	if contract != nil && strings.TrimSpace(contract.Consumer) != "" {
		consumer = contract.Consumer
	}
	return fmt.Sprintf("service registration and reach map for the newly present binary, denied baseline for the same client/action, and stock Apple victim/consumer artifact (%s) proving attacker-controlled input crosses the real service boundary; include source_rev/source_build/target_build/input_sha256/artifact_sha256 and do not require an N-1 vulnerable function", consumer)
}

func variantDiffNewSurfaceConversionContract(platform string, lead variantdiff.Lead, skill, rejectIf string) *yieldConversionContract {
	binary := filepath.Base(strings.TrimSpace(lead.TargetBinary))
	if binary == "" || binary == "." {
		binary = "new Apple service"
	}
	return &yieldConversionContract{
		PatternKind:    "new-surface-service-boundary",
		TrustedField:   "derive the first attacker-controlled service selector, message field, entitlement/path value, or file/protocol input accepted by the newly present service",
		VariantScope:   fmt.Sprintf("%s %s service registration, launchd/Mach/XPC name, entitlements, Info.plist, and sibling client call sites", platformDisplayNameForQueue(platform), binary),
		Consumer:       fmt.Sprintf("stock Apple service %s reached by a low-privileged or App-Sandbox client across its real boundary", binary),
		InputShape:     "schema-correct XPC/Mach/NSXPC message or file/protocol input; no N-1 changed leaf is required for this present-only surface",
		TriggerCommand: "materialize a service-boundary admission command: prove denied baseline, then trigger the stock service through verify-gate or verify-vm with observer armed",
		Observer:       "distinct-victim crash/log/protected readback/Target Flag observer naming the service process and exact provenance",
		RejectIf:       rejectIf,
	}
}

func variantDiffRequiredArtifact(lead variantdiff.Lead, contract *yieldConversionContract) string {
	pattern := "changed-leaf-attribution"
	trusted := "exact trusted field consumed by the N-1 leaf"
	scope := "same-function family and sibling call sites"
	if contract != nil {
		pattern = firstNonEmpty([]string{contract.PatternKind}, pattern)
		trusted = firstNonEmpty([]string{contract.TrustedField}, trusted)
		scope = firstNonEmpty([]string{contract.VariantScope}, scope)
	}
	return fmt.Sprintf("Gate-0 artifact plus source/disasm pattern note: pattern_kind=%s, trusted_field=%s, variant_scope=%s; attacker-controlled input reaching the N-1 vulnerable function in a distinct Apple victim process; crash/ASAN trace or verifier output with process name, caller frames, artifact/source/build provenance, and proof the patched guard/lifetime/type/race condition was relevant on N-1", pattern, trusted, scope)
}

func variantDiffConversionContract(platform string, lead variantdiff.Lead, fn, skill, rejectIf string) *yieldConversionContract {
	pattern := variantDiffPatternKind(lead)
	return &yieldConversionContract{
		ChangedLeaf:    firstNonEmpty([]string{fn, lead.TargetFunction, lead.ChangedFunction}, "variant-diff changed leaf"),
		PatternKind:    pattern,
		TrustedField:   variantDiffTrustedField(lead, pattern),
		VariantScope:   variantDiffVariantScope(platform, lead, pattern),
		Consumer:       variantDiffConsumer(lead, skill),
		InputShape:     variantDiffInputShape(lead, pattern),
		TriggerCommand: "after source/disasm anchoring, build a structure-preserving trigger that mutates only the named trusted field and arms the observer before sending the target input",
		Observer:       "current-build/N-1 stock victim crash/log/readback plus source_rev, target_build, input sha256, and disasm evidence path",
		RejectIf:       rejectIf,
	}
}

func variantDiffPatternKind(lead variantdiff.Lead) string {
	if pattern := variantDiffExplicitPatternKind(lead); pattern != "" {
		return pattern
	}
	tags := variantDiffNormalizedTags(lead)
	switch {
	case tags["missing-overflow-high-half"] || tags["overflow-high-half"] || variantDiffMetadataHasGuardPattern(lead, "overflow-high-half"):
		return "overflow-or-allocation-size-guard"
	case tags["missing-checked-arithmetic-helper"] || tags["checked-arithmetic-helper"] || variantDiffMetadataHasGuardPattern(lead, "checked-arithmetic-helper"):
		return "overflow-or-allocation-size-guard"
	case tags["missing-bounds-branch"] || tags["bounds-branch"] || variantDiffMetadataHasGuardPattern(lead, "bounds-branch"):
		return "trusted-length-index"
	case tags["missing-lifetime-retain-release"] || tags["lifetime-retain-release"] || tags["refcount-lifetime-window"] || tags["uaf"] || tags["webkit-uaf"] || tags["use-after-free"] || tags["lifetime"] || variantDiffMetadataHasGuardPattern(lead, "lifetime-retain-release"):
		return "refcount-lifetime-window"
	case tags["missing-lock-or-thread-affinity"] || tags["lock-or-thread-affinity"] || tags["unlocked-shared-state"] || tags["data-race"] || tags["webkit-race"] || tags["webcontent-race"] || tags["race"] || variantDiffMetadataHasGuardPattern(lead, "lock-or-thread-affinity"):
		return "unlocked-shared-state"
	case tags["missing-type-discriminator-check"] || tags["type-discriminator-check"] || tags["dynamic-type-assumption"] || tags["type-confusion"] || tags["webkit-type-confusion"] || tags["unchecked-cast"] || variantDiffMetadataHasGuardPattern(lead, "type-discriminator-check"):
		return "dynamic-type-assumption"
	case variantDiffMetadataHasNonSizeExactGuardPattern(lead):
		return "added-guard-diff"
	default:
		return "changed-leaf-attribution"
	}
}

// variantDiffNonDiagnosticLiteral reports whether a cstring-channel lead carries a
// producer guard_string_class that was NOT admitted as a diagnostic (resource blob,
// opaque identifier, or plain added literal). Such a literal names no guarded
// expression, so it must not inherit the payout-ceiling priority of a real guard.
func variantDiffNonDiagnosticLiteral(lead variantdiff.Lead) bool {
	if !strings.EqualFold(strings.TrimSpace(lead.Metadata["diff_channel"]), "cstring") {
		return false
	}
	class := strings.TrimSpace(lead.Metadata["guard_string_class"])
	if class == "" {
		return false
	}
	return !variantdiff.GuardStringClassIsDiagnostic(class)
}

// variantDiffLowSignalLiteralStatus is the typed queue status for non-diagnostic
// cstring leads; hunt-actionability penalises it so these rows cannot win focus.
const variantDiffLowSignalLiteralStatus = "low-signal-literal"

func variantDiffYieldPriority(lead variantdiff.Lead, reward int, skill string) int {
	if variantDiffPatternKind(lead) == "mangled-signature-churn" || variantDiffNonDiagnosticLiteral(lead) {
		// ABI-only replacements remain visible as feature-audit seeds, but do not
		// inherit payout-ceiling or browser boosts intended for concrete security
		// deltas. Their priority is derived solely from the bounded producer score.
		return 35 + int(lead.Confidence*10) + int(lead.Rank*5)
	}
	priority := 60 + rewardPriority(reward) + int(lead.Confidence*20) + int(lead.Rank*10)
	// Boost browser-sandbox-chain variants because they are the highest-ceiling
	// actionable class across all platforms, but do not give mobile surfaces an
	// unconditional front bias now that iOS/iPadOS leads are no longer suppressed
	// by cross-platform ID collisions.
	if skill == "browser-sandbox-chain" {
		priority += 12
	}
	return priority
}

func variantDiffExplicitPatternKind(lead variantdiff.Lead) string {
	for _, key := range []string{"pattern_kind", "disasm_pattern_kind", "appleworm_pattern_kind"} {
		if pattern := canonicalVariantDiffPatternKind(lead.Metadata[key]); pattern != "" {
			// An equality branch is also used for internal state and enum dispatch.
			// It proves a length contract only when the producer records both sides
			// of the attacker-dataflow relation, not merely a field name.
			if pattern == "trusted-length-index" && (strings.EqualFold(strings.TrimSpace(lead.Metadata[key]), "size-exact") || variantDiffMetadataHasGuardPattern(lead, "size-exact")) &&
				(strings.TrimSpace(lead.Metadata["decoded_field"]) == "" || strings.TrimSpace(lead.Metadata["sink_relation"]) == "") {
				return "changed-leaf-attribution"
			}
			return pattern
		}
	}
	return ""
}

func canonicalVariantDiffPatternKind(value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	switch value {
	case "overflow-or-allocation-size-guard", "overflow-high-half", "checked-arithmetic-helper":
		return "overflow-or-allocation-size-guard"
	case "trusted-length-index", "bounds-branch", "size-exact":
		return "trusted-length-index"
	case "added-guard-diff":
		return "added-guard-diff"
	case "refcount-lifetime-window", "lifetime-retain-release", "weakptr-lifetime", "uaf", "use-after-free":
		return "refcount-lifetime-window"
	case "unlocked-shared-state", "lock-or-thread-affinity", "data-race", "race":
		return "unlocked-shared-state"
	case "dynamic-type-assumption", "type-discriminator-check", "type-confusion", "unchecked-cast":
		return "dynamic-type-assumption"
	case "changed-leaf-attribution":
		return "changed-leaf-attribution"
	case "mangled-signature-churn":
		return "mangled-signature-churn"
	default:
		return ""
	}
}

func variantDiffNormalizedTags(lead variantdiff.Lead) map[string]bool {
	out := make(map[string]bool, len(lead.Tags))
	for _, tag := range lead.Tags {
		tag = strings.ToLower(strings.TrimSpace(tag))
		if tag != "" {
			out[tag] = true
		}
	}
	return out
}

func variantDiffMetadataHasGuardPattern(lead variantdiff.Lead, want string) bool {
	want = strings.ToLower(strings.TrimSpace(want))
	if want == "" || len(lead.Metadata) == 0 {
		return false
	}
	for _, key := range []string{"guard_patterns_added", "missing_guard_patterns", "guard_patterns_new", "guard_patterns_old"} {
		for _, token := range strings.FieldsFunc(strings.ToLower(lead.Metadata[key]), func(r rune) bool {
			return r == ',' || r == ';' || r == ' ' || r == '\t' || r == '\n' || r == '\r'
		}) {
			if strings.TrimSpace(token) == want {
				return true
			}
		}
	}
	return false
}

func variantDiffMetadataHasNonSizeExactGuardPattern(lead variantdiff.Lead) bool {
	if len(lead.Metadata) == 0 {
		return false
	}
	for _, key := range []string{"guard_patterns_added", "missing_guard_patterns", "guard_patterns_new", "guard_patterns_old"} {
		for _, token := range strings.FieldsFunc(strings.ToLower(lead.Metadata[key]), func(r rune) bool {
			return r == ',' || r == ';' || r == ' ' || r == '\t' || r == '\n' || r == '\r'
		}) {
			if token = strings.TrimSpace(token); token != "" && token != "size-exact" {
				return true
			}
		}
	}
	return false
}

func variantDiffTrustedField(lead variantdiff.Lead, pattern string) string {
	if strings.TrimSpace(lead.Metadata["trusted_field"]) != "" {
		return strings.TrimSpace(lead.Metadata["trusted_field"])
	}
	if overlap := strings.TrimSpace(lead.Metadata["data_shape_overlap"]); overlap != "" {
		return "disasm data-shape overlap: " + overlap
	}
	switch pattern {
	case "overflow-or-allocation-size-guard":
		return "attacker-controlled size/count product or allocation length reaching the changed guard"
	case "trusted-length-index", "added-guard-diff":
		if missing := strings.TrimSpace(lead.Metadata["missing_guard_patterns"]); missing != "" {
			return "trusted length/count/index relation missing guard(s): " + missing
		}
		if added := strings.TrimSpace(lead.Metadata["guard_patterns_added"]); added != "" {
			return "trusted length/count/index relation behind added guard(s): " + added
		}
		return "attacker-controlled length/count/index/capacity relation consumed by the leaf"
	case "refcount-lifetime-window":
		return "object lifetime/refcount/WeakPtr validity across async callback, GC, IPC, or release path"
	case "unlocked-shared-state":
		return "shared field/object touched from two attacker-steerable threads or queues without one covering lock"
	case "dynamic-type-assumption":
		return "runtime type discriminator, class tag, StructureID, IPC enum, or decoded class reaching cast/call"
	default:
		return "exact trusted field must be named from source/disassembly before mutation"
	}
}

func variantDiffVariantScope(platform string, lead variantdiff.Lead, pattern string) string {
	binary := filepath.Base(strings.TrimSpace(lead.TargetBinary))
	fn := firstNonEmpty([]string{lead.TargetFunction, lead.SiblingFunction, lead.ChangedFunction}, "target leaf")
	scope := fmt.Sprintf("%s %s sibling call sites and N-1/N guard/lifetime/type/race diffs", platformDisplayNameForQueue(platform), binary)
	if pattern == "refcount-lifetime-window" {
		scope += "; prioritize same owner class, IPC callbacks, GC finalizers, and release/deref siblings"
	} else if pattern == "unlocked-shared-state" {
		scope += "; prioritize paired main-thread/worker/GPU paths touching the same field"
	} else if pattern == "dynamic-type-assumption" {
		scope += "; prioritize sibling casts/decoders sharing the same discriminator"
	}
	return strings.TrimSpace(scope + " around " + fn)
}

func platformDisplayNameForQueue(platform string) string {
	switch strings.ToLower(strings.TrimSpace(platform)) {
	case "ios":
		return "iOS"
	case "ipados":
		return "iPadOS"
	default:
		return "macOS"
	}
}

func variantDiffConsumer(lead variantdiff.Lead, skill string) string {
	text := strings.ToLower(strings.Join([]string{lead.TargetBinary, lead.TargetFunction, lead.Hypothesis, skill}, " "))
	switch {
	case strings.Contains(text, "webkit") || strings.Contains(text, "safari") || strings.Contains(text, "browser"):
		return "stock Safari/WebContent/GPUProcess victim reached by attacker-controlled HTML/JS/resource or IPC path"
	case strings.Contains(text, "kernel") || strings.Contains(text, "iokit") || strings.Contains(text, "kext"):
		return "stock SIP-on kernel/IOKit consumer reached through a public user-client or system-mediated boundary"
	case strings.Contains(text, "xpc"):
		return "real Apple XPC service receiving low-privileged attacker input across its service boundary"
	case strings.Contains(text, "tcc") || strings.Contains(text, "privacy"):
		return "Apple privacy/TCC mediator with denied-baseline plus protected read/write side effect"
	default:
		return "distinct Apple victim/consumer for the target binary; harness may only produce attacker input"
	}
}

func variantDiffInputShape(lead variantdiff.Lead, pattern string) string {
	switch pattern {
	case "overflow-or-allocation-size-guard", "trusted-length-index", "added-guard-diff":
		return "valid decoded sample with lengths, offsets, checksums, and parser state self-consistent except the named trusted relation"
	case "refcount-lifetime-window":
		return "valid object graph/HTML/JS/IPC sequence preserving ownership invariants while steering lifetime, callback, or teardown order"
	case "unlocked-shared-state":
		return "two-sided default-runtime pressure harness that preserves real thread/queue semantics and names the shared field"
	case "dynamic-type-assumption":
		return "valid encoded object/JS/DOM/IPC graph preserving grammar while shifting the named type discriminator"
	default:
		return "valid target-delivered input shaped only after the trusted field is named from source/disassembly"
	}
}

// variantDiffLeadBodyPair returns a content-addressed identity for a complete
// N-1/N function pair. Exact machine-code hashes are safe to share across
// platform namespaces; symbol names alone are not, because the same function
// may have platform-specific behavior.
func variantDiffLeadBodyPair(lead variantdiff.Lead) string {
	oldHash := strings.ToLower(strings.TrimSpace(lead.Metadata["old_hash"]))
	newHash := strings.ToLower(strings.TrimSpace(lead.Metadata["new_hash"]))
	if !isSHA256Hex(oldHash) || !isSHA256Hex(newHash) {
		return ""
	}
	return oldHash + ":" + newHash
}

func isSHA256Hex(value string) bool {
	if len(value) != 64 {
		return false
	}
	for _, c := range value {
		if !strings.ContainsRune("0123456789abcdef", c) {
			return false
		}
	}
	return true
}

// resourceAbsenceSubtypes are the typed pre-target blockers that describe a
// missing RESOURCE (VM, device, companion, producer/consumer process, GUI
// session, signing profile, external admission, host policy) rather than a property of the lead
// itself. Resource presence is a host/fleet fact, so its recovery is shared by
// every lead parked on the same subtype.
func resourceAbsenceSubtype(subtype string) bool {
	return resourceAbsenceClass(subtype) != ""
}

// resourceAbsenceClass maps a typed resource-absence subtype to the CLASS of
// resource it names. "static-input" is a staged artifact a desk-analysis stage
// reads; "runtime-lab" is a live victim VM, GUI session, device, companion, or
// signing identity that only an execution stage can consume. An unknown subtype
// returns "" and is not an admission signal.
func resourceAbsenceClass(subtype string) string {
	return learning.ResourceAbsenceClass(subtype)
}

// yieldStageConsumesResourceClass reports whether a queue kind can genuinely be
// blocked by an absent resource of the given class.
//
// A resource blocker is not only a fleet fact rather than a lead fact, it is
// also STAGE-scoped. Desk-analysis stages operate on artifacts that already
// exist on the row, so an absent VM/session/device/companion can never block
// them. Parking such a stage on a runtime-lab blocker is a permanent deadlock:
// the desk stage is the only thing that would have run, so it never emits the
// resource_delta that unparks the lead, and the row is starved forever while the
// dashboard keeps reporting it as ready. An empty kind means "unclassified
// stage" and keeps the historical all-classes behaviour.
func yieldStageConsumesResourceClass(kind, class string) bool {
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case yieldQueueKindVariantTriage, yieldQueueKindVariantDiff, yieldQueueKindVariantNeedsDiff, yieldQueueKindVariantMap:
		// These stages read or materialise staged diff/cache/binary artifacts.
		// They never boot a victim, open a GUI session, or attach a device.
		return class == "static-input"
	case yieldQueueKindVariantMutation:
		return class == "runtime-lab"
	case "new-surface-scout":
		// New-surface admission starts from an already-emitted present-only row.
		// A producer-absent blocker from a previous changed-leaf attempt must not
		// park the scout, because the scout no longer consumes an N-1 function body.
		return class == "runtime-lab"
	default:
		return true
	}
}

// resourceDeltaUnixBySubtype indexes structured resource_delta observations by
// the typed resource class they recovered. Only rows that name a
// resourceAbsenceSubtype participate; an untyped resource_delta stays
// lead-scoped so it cannot silently unpark unrelated resource classes.
func resourceDeltaUnixBySubtype(records []learning.FeedbackRecord) map[string]int64 {
	out := map[string]int64{}
	for _, record := range records {
		if !record.ResourceDelta || !strings.EqualFold(strings.TrimSpace(record.Kind), "observation") {
			continue
		}
		subtype := strings.ToLower(strings.TrimSpace(record.FailureSubtype))
		if !resourceAbsenceSubtype(subtype) {
			continue
		}
		if record.Unix >= out[subtype] {
			out[subtype] = record.Unix
		}
	}
	return out
}

// leadAwaitingResourceDelta prevents a typed pre-target resource blocker from
// re-leasing the same exact lead every cycle. Re-entry is automatic when a newer
// exact-lead observation carries resource_delta, or when a newer resource_delta
// observation on ANY lead names the same typed resource subtype: the absent
// resource is a fleet fact, not a lead fact, so one proven recovery releases
// every lead parked on that resource class. Prose notes and oracle text are
// intentionally not admission signals, and an untyped resource_delta still only
// clears its own lead.
//
// Without the fleet-scoped clear the gate is a one-way ratchet: nothing in the
// pipeline emits a per-lead resource_delta for the hundreds of siblings that
// share one VM/device/session, so a single transient Tart or device outage parks
// those leads permanently. Re-parking is self-limiting because the retry writes a
// fresh typed blocker with a newer timestamp than the recovery it consumed.
func leadAwaitingResourceDelta(leadKey string, records []learning.FeedbackRecord) bool {
	return leadAwaitingResourceDeltaForStage(leadKey, "", records)
}

func appleCVELeadAwaitingResourceDeltaForStage(leadKey, kind string, records []learning.FeedbackRecord) bool {
	if yieldStageConsumesResourceClass(kind, "runtime-lab") && leadAwaitingPreTargetRuntimeResourceDelta(leadKey, records) {
		return true
	}
	return leadAwaitingResourceDeltaForStage(leadKey, kind, records)
}

func leadKeyAliasesForResourceGate(leadKey string) map[string]bool {
	leadKey = strings.TrimSpace(leadKey)
	leadKeys := map[string]bool{leadKey: true}
	if strings.HasPrefix(leadKey, "yield:") {
		leadKeys[strings.TrimPrefix(leadKey, "yield:")] = true
	} else {
		leadKeys["yield:"+leadKey] = true
	}
	if legacy := legacyVariantDiffLeadKey(leadKey); legacy != "" {
		leadKeys[legacy] = true
	}
	return leadKeys
}

// leadAwaitingResourceDeltaForStage is leadAwaitingResourceDelta scoped to the
// queue kind that is about to be emitted. Only a blocker naming a resource class
// the stage actually consumes may park it; see yieldStageConsumesResourceClass.
func leadAwaitingResourceDeltaForStage(leadKey, kind string, records []learning.FeedbackRecord) bool {
	leadKeys := leadKeyAliasesForResourceGate(leadKey)
	matching := feedbackRecordsForLeads(records, leadKeysSlice(leadKeys)...)
	actions := map[string]learning.FeedbackRecord{}
	for _, record := range matching {
		if leadKeys[strings.TrimSpace(record.Lead)] && strings.EqualFold(strings.TrimSpace(record.Kind), "action") && strings.TrimSpace(record.ID) != "" {
			actions[strings.TrimSpace(record.ID)] = record
		}
	}
	var blockedUnix int64
	var blockedSubtype string
	var resourceDeltaUnix int64
	for _, record := range matching {
		if !leadKeys[strings.TrimSpace(record.Lead)] ||
			!strings.EqualFold(strings.TrimSpace(record.Kind), "observation") {
			continue
		}
		if record.ResourceDelta && record.Unix >= resourceDeltaUnix {
			resourceDeltaUnix = record.Unix
		}
		if appleCVEFeedbackRecordHasTargetTriggeredArtifact(record) {
			continue
		}
		failureClass := strings.ToLower(strings.TrimSpace(record.FailureClass))
		if (failureClass != "transient-infra" && failureClass != "reachability-wall") ||
			!strings.EqualFold(strings.TrimSpace(record.NextAction), "retry-later") {
			continue
		}
		subtype := strings.ToLower(strings.TrimSpace(record.FailureSubtype))
		class := resourceAbsenceClass(subtype)
		if class == "" {
			continue
		}
		// A blocker only parks a stage that can actually consume the absent
		// resource class. Otherwise a runtime-lab outage recorded at the verify
		// stage would starve this lead's desk-analysis stages forever.
		if !yieldStageConsumesResourceClass(kind, class) {
			continue
		}
		// A runtime action can report producer-absent for its victim harness or
		// delivery path. That does not describe the staged source needed by a
		// static CVE stage, even when both share the same lead key. Preserve
		// untyped legacy rows until their producer supplies action_type.
		if class == "static-input" && !yieldStageConsumesResourceClass(kind, "runtime-lab") {
			action := actions[strings.TrimSpace(record.ID)]
			actionType := normalizeBountyAttemptState(firstNonEmpty([]string{record.ActionType, action.ActionType}, ""))
			target := strings.ToLower(strings.TrimSpace(firstNonEmpty([]string{record.Target, action.Target}, "")))
			producerStage := ""
			for _, stage := range []string{yieldQueueKindVariantMap, yieldQueueKindVariantNeedsDiff, yieldQueueKindVariantDiff, yieldQueueKindVariantTriage} {
				if strings.HasPrefix(target, "apple-cve-"+stage+":") {
					producerStage = stage
					break
				}
			}
			switch actionType {
			case feedbackActionTypeDiff:
				// A diff usually belongs to variant-diff, but the executor
				// also uses diff actions for explicitly named triage tasks.
				// Preserve that exact stage when the target carries it.
				if producerStage == "" {
					producerStage = yieldQueueKindVariantDiff
				}
				if kind != producerStage {
					continue
				}
			case feedbackActionTypeHarnessBuild, feedbackActionTypeVerify, feedbackActionTypeMutation, feedbackActionTypeTargetFlag, feedbackActionTypePackage:
				continue
			default:
				// static-audit and harness-build can serve more than one
				// desk stage. Scope only an explicitly typed target; legacy
				// ambiguous actions keep their conservative park.
				if producerStage != "" && kind != producerStage {
					continue
				}
			}
		}
		if record.Unix >= blockedUnix {
			blockedUnix = record.Unix
			blockedSubtype = subtype
		}
	}
	if blockedUnix == 0 {
		return false
	}
	if resourceDeltaUnix > blockedUnix {
		return false
	}
	// A fleet-wide delta only speaks for SINGLETON lab resources (one VM, one GUI
	// session, one device/companion, one signing identity). A static-input
	// (producer-absent) blocker names this lead's EXACT staged input -- an exact
	// affected/fixed build pair or historical image -- so another lead proving ITS
	// producer exists says nothing here. Fleet-clearing static-input re-admitted
	// ~130 exact-pair leads at once off a single unrelated producer delta, and each
	// re-derived producer-absent. Only the lead-scoped delta above may clear it.
	if resourceAbsenceClass(blockedSubtype) == "runtime-lab" {
		if fleetUnix := resourceDeltaUnixBySubtypeCached(records)[blockedSubtype]; fleetUnix > blockedUnix &&
			fleetResourceDeltaSpeaksForLead(leadKeys, records, blockedSubtype, resourceDeltaUnix) {
			return false
		}
	}
	return true
}

func appleCVEFeedbackRecordHasTargetTriggeredArtifact(record learning.FeedbackRecord) bool {
	for _, token := range strings.FieldsFunc(record.Artifact, func(r rune) bool {
		return r == ';' || r == ',' || r == '\n' || r == '\t' || r == ' '
	}) {
		token = strings.Trim(strings.TrimSpace(token), `'"`)
		if token == "" || strings.EqualFold(token, "none") {
			continue
		}
		info, err := os.Stat(token)
		if err != nil || info.IsDir() {
			continue
		}
		if appleCVEFeedbackArtifactShowsTargetTriggered(token) {
			return true
		}
	}
	return false
}

// fleetResourceDeltaSpeaksForLead bounds the fleet-scoped clear above to the
// leads a fleet recovery can actually speak for. It is the yield-queue twin of
// learning.escalationFleetDeltaSpeaksForLead; both gates must agree or a lead is
// parked in one lane and leased in the other.
//
// A runtime-lab resource is only host-wide at the CLASS level. The concrete
// instance is keyed: config/lab-resources.yaml declares Tart bases as a
// build+SIP+role SET, and the deterministic producer of a tart-vm resource_delta
// (feedback-remediation-tart-vm, above) proves exactly one thing -- that the two
// CONFIGURED host-exact bases pass doctor + verify-vm smoke. It cannot prove an
// absent historical cve-victim base exists.
//
// The lead's own ledger settles it. A lead that recorded MORE THAN ONE typed
// retry-later blocker on this subtype since its last own-lead resource_delta has
// already consumed a fleet clear and re-derived the same block: the fleet fact
// demonstrably does not describe its blocker, so only its own delta (or real
// progress) may release it. The first genuine host-wide outage still clears
// fleet-wide, which is what keeps hundreds of siblings from stranding.
func fleetResourceDeltaSpeaksForLead(leadKeys map[string]bool, records []learning.FeedbackRecord, subtype string, sinceUnix int64) bool {
	subtype = strings.ToLower(strings.TrimSpace(subtype))
	if subtype == "" {
		return true
	}
	blockers := 0
	for _, record := range feedbackRecordsForLeads(records, leadKeysSlice(leadKeys)...) {
		if !leadKeys[strings.TrimSpace(record.Lead)] ||
			!strings.EqualFold(strings.TrimSpace(record.Kind), "observation") {
			continue
		}
		if record.Unix <= sinceUnix {
			continue
		}
		failureClass := strings.ToLower(strings.TrimSpace(record.FailureClass))
		if (failureClass != "transient-infra" && failureClass != "reachability-wall") ||
			!strings.EqualFold(strings.TrimSpace(record.NextAction), "retry-later") {
			continue
		}
		if !strings.EqualFold(strings.TrimSpace(record.FailureSubtype), subtype) {
			continue
		}
		blockers++
		if blockers > 1 {
			return false
		}
	}
	return true
}

func leadAwaitingPreTargetRuntimeResourceDelta(leadKey string, records []learning.FeedbackRecord) bool {
	return leadAwaitingPreTargetResourceDelta(leadKey, records, "runtime-lab")
}

func leadAwaitingPreTargetResourceDelta(leadKey string, records []learning.FeedbackRecord, resourceClasses ...string) bool {
	leadKeys := leadKeyAliasesForResourceGate(leadKey)
	allowedClasses := map[string]bool{}
	for _, class := range resourceClasses {
		class = strings.ToLower(strings.TrimSpace(class))
		if class != "" {
			allowedClasses[class] = true
		}
	}
	var blockedUnix int64
	var blockedSubtype string
	var resourceDeltaUnix int64
	for _, record := range feedbackRecordsForLeads(records, leadKeysSlice(leadKeys)...) {
		if !leadKeys[strings.TrimSpace(record.Lead)] ||
			!strings.EqualFold(strings.TrimSpace(record.Kind), "observation") {
			continue
		}
		if record.ResourceDelta && record.Unix >= resourceDeltaUnix {
			resourceDeltaUnix = record.Unix
		}
		preTargetBlocked := record.PreTarget
		if record.PreTargetBlockedSet {
			preTargetBlocked = record.PreTargetBlocked
		}
		if !preTargetBlocked {
			continue
		}
		if appleCVEFeedbackRecordHasTargetTriggeredArtifact(record) {
			continue
		}
		failureClass := strings.ToLower(strings.TrimSpace(record.FailureClass))
		if (failureClass != "transient-infra" && failureClass != "reachability-wall") ||
			!strings.EqualFold(strings.TrimSpace(record.NextAction), "retry-later") {
			continue
		}
		subtype := strings.ToLower(strings.TrimSpace(record.FailureSubtype))
		class := resourceAbsenceClass(subtype)
		if class == "" || (len(allowedClasses) > 0 && !allowedClasses[class]) {
			continue
		}
		if record.Unix >= blockedUnix {
			blockedUnix = record.Unix
			blockedSubtype = subtype
		}
	}
	if blockedUnix == 0 {
		return false
	}
	if resourceDeltaUnix > blockedUnix {
		return false
	}
	if resourceAbsenceClass(blockedSubtype) == "runtime-lab" {
		if fleetUnix := resourceDeltaUnixBySubtypeCached(records)[blockedSubtype]; fleetUnix > blockedUnix &&
			fleetResourceDeltaSpeaksForLead(leadKeys, records, blockedSubtype, resourceDeltaUnix) {
			return false
		}
	}
	return true
}

func leadAwaitingNewSurfaceProtectedCapabilityAnchor(leadKey string, records []learning.FeedbackRecord) bool {
	leadKeys := leadKeyAliasesForResourceGate(leadKey)
	var holdUnix int64
	var releaseUnix int64
	for _, record := range feedbackRecordsForLeads(records, leadKeysSlice(leadKeys)...) {
		if !leadKeys[strings.TrimSpace(record.Lead)] ||
			!strings.EqualFold(strings.TrimSpace(record.Kind), "observation") ||
			bountyFeedbackWatchdogOnlyNoOutcome(record) {
			continue
		}
		if record.ResourceDelta && record.Unix >= releaseUnix {
			releaseUnix = record.Unix
		}
		if newSurfaceArtifactOutcome(record) && record.Unix >= releaseUnix {
			releaseUnix = record.Unix
		}
		if !newSurfaceAdmissionAwaitingCapabilityAnchor(record) {
			continue
		}
		if record.Unix >= holdUnix {
			holdUnix = record.Unix
		}
	}
	return holdUnix > 0 && releaseUnix <= holdUnix
}

func newSurfaceAdmissionAwaitingCapabilityAnchor(record learning.FeedbackRecord) bool {
	return normalizeBountyAttemptState(record.Outcome) == "parsed" &&
		normalizeBountyAttemptState(record.FailureClass) == "none" &&
		normalizeBountyAttemptState(record.NextAction) == "hold-until-new-protected-capability-anchor" &&
		bountyHasStructuredArtifact(record.Artifact)
}

func newSurfaceArtifactOutcome(record learning.FeedbackRecord) bool {
	if normalizeBountyAttemptState(record.FailureClass) != "none" || !bountyHasStructuredArtifact(record.Artifact) {
		return false
	}
	switch normalizeBountyAttemptState(record.Outcome) {
	case "leaked", "crashed", "flagged":
		return true
	default:
		return false
	}
}

// variantDiffLeadKey namespaces a variant-diff lead by its platform directory so
// outcomes, leases, and dead-symbol suppression are scoped per platform. The legacy
// key (without platform) is preserved for old outcome rows, but new ingestion uses
// the platform-qualified form to stop iOS rejections from hiding iPadOS/macOS siblings.
func variantDiffLeadKey(platform, leadID string) string {
	platform = strings.ToLower(strings.TrimSpace(platform))
	if platform == "" {
		platform = "macos"
	}
	return "ipsw-cross-version-diff:" + platform + ":" + strings.TrimSpace(leadID)
}

// variantDiffLeadSymbols returns the set of stable function symbols associated with a
// variant-diff lead. These symbols are used for cross-hash/cross-platform dead-symbol
// suppression so a terminally rejected function does not keep resurfacing under fresh
// lead hashes.
func variantDiffLeadSymbols(lead variantdiff.Lead) map[string]bool {
	out := make(map[string]bool)
	for _, sym := range []string{lead.TargetFunction, lead.ChangedFunction, lead.SiblingFunction} {
		sym = strings.TrimSpace(sym)
		if sym != "" {
			out[sym] = true
		}
	}
	return out
}

// variantDiffLeadMatchesDeadSymbol reports whether any stable function symbol of the
// lead appears in the dead-symbol set built from terminally rejected/walled variant-diff
// leads.
func variantDiffLeadMatchesDeadSymbol(lead variantdiff.Lead, deadSymbols map[string]bool) bool {
	if len(deadSymbols) == 0 {
		return false
	}
	for sym := range variantDiffLeadSymbols(lead) {
		if deadSymbols[sym] {
			return true
		}
	}
	return false
}

// variantDiffTerminalRejectThreshold is the number of terminal `rejected` outcomes at
// which a variant-diff lead is treated as a falsified static-diff hypothesis and stops
// re-serving. A variant-diff lead is one static IPSW N-1/N diff hypothesis (a byte or
// guard change at one function); unlike an escalation lead where `rejected` can be a
// transient shaping miss worth another push, repeated `rejected` on a variant-diff lead
// means the diff did not yield a reachable/attacker-controlled bug (phantom diff,
// byte-identical body, reachability wall, unrelated address). Three independent
// rejections is a settled falsification, not a "keep pushing" state.
const variantDiffTerminalRejectThreshold = 3

// variantDiffLeadOutcomeWalled reports whether the lead has been terminally resolved in the
// outcome ledger and must stop re-serving. Variant-diff leads are produced from static IPSW
// diffs and do NOT get escalation-ledger rows, so escalate-close cannot flip them to WALLED;
// without this gate they re-serve every cycle even after the hard wall is recorded. It
// suppresses structured terminal signals:
//   - any `walled`/`wall` outcome (explicit hard wall via observe -outcome walled),
//   - `dead` / `patched-public` / `audited-neg` / `known-neg` / `submitted` outcomes (the diff
//     hypothesis is settled negative or already ticketed), and
//   - >= variantDiffTerminalRejectThreshold `rejected` outcomes (a falsified static-diff
//     hypothesis). Without these arms, a dead variant-diff lead keeps re-serving at top
//     priority and starves the variant-map, firmware-static-lead, and combined-vicinity lanes.
func variantDiffLeadOutcomeWalled(leadKey string) bool {
	return variantDiffLeadOutcomeWalledWithFeedback(leadKey, learning.FeedbackRecords(0))
}

// variantDiffLeadOutcomeWalledWithFeedback uses the command-scoped feedback
// snapshot loaded by yieldNextOptions.withLedgers. The variant producer calls
// this for every lead and legacy alias, so re-reading the full append-only
// feedback ledger here makes queue generation scale as leads × ledger size.
func variantDiffLeadOutcomeWalledWithFeedback(leadKey string, feedback []learning.FeedbackRecord) bool {
	return variantDiffLeadOutcomeWalledForPair(leadKey, feedback, nil)
}

// variantDiffLeadPairBuilds returns the build identifiers of the lead's own
// diff pair. Lead files record versions as "26.5 (23F77)"; a bare build token
// is accepted too. A variant-diff hypothesis is about this exact pair, so a
// killed-fp anchored to either side of it is a valid disproof even when the
// pair is not the host build (iOS/iPadOS rows can never match the macOS host).
func variantDiffLeadPairBuilds(lead variantdiff.Lead) []string {
	var builds []string
	for _, v := range []string{lead.OldVersion, lead.NewVersion} {
		v = strings.TrimSpace(v)
		if v == "" {
			continue
		}
		if open := strings.LastIndex(v, "("); open >= 0 {
			if close := strings.Index(v[open:], ")"); close > 1 {
				if b := strings.TrimSpace(v[open+1 : open+close]); b != "" {
					builds = append(builds, b)
				}
				continue
			}
		}
		if !strings.ContainsAny(v, " .") {
			builds = append(builds, v)
		}
	}
	return builds
}

func variantDiffLeadOutcomeWalledForPair(leadKey string, feedback []learning.FeedbackRecord, pairBuilds []string) bool {
	anchorBuilds := []string{learning.CurrentBuild()}
	for _, b := range pairBuilds {
		if b = strings.TrimSpace(b); b != "" && !strings.EqualFold(b, anchorBuilds[0]) {
			anchorBuilds = append(anchorBuilds, b)
		}
	}
	buildAnchored := func(build string) bool {
		build = strings.TrimSpace(build)
		if build == "" {
			return false
		}
		for _, b := range anchorBuilds {
			if strings.EqualFold(build, strings.TrimSpace(b)) {
				return true
			}
		}
		return false
	}
	if variantDiffLeadHasTerminalTypedMiss(leadKey, feedback) {
		return true
	}
	rejected := 0
	// Platform-qualified variant-diff keys (ipsw-cross-version-diff:<platform>:<id>)
	// were introduced after many static hypotheses had already been resolved under the
	// legacy unqualified key (ipsw-cross-version-diff:<id>). Inherit terminal
	// observations from the legacy namespace so the migration does not re-serve dead
	// leads, but do NOT inherit retry-later/transient infra observations.
	events := learning.OutcomeEventsForLead(leadKey)
	feedbackLeads := []string{leadKey}
	if legacy := legacyVariantDiffLeadKey(leadKey); legacy != "" && legacy != leadKey {
		events = append(events, learning.OutcomeEventsForLead(legacy)...)
		feedbackLeads = append(feedbackLeads, legacy)
	}
	for _, lead := range feedbackLeads {
		for _, build := range anchorBuilds {
			if strings.TrimSpace(build) == "" {
				continue
			}
			if learning.FalsePositiveKilledArm(learning.AttemptResult{
				Lead: lead, Strategy: yieldQueueKindVariantDiff, Build: build,
			}) {
				return true
			}
		}
	}
	for _, e := range events {
		outcome := strings.ToLower(strings.TrimSpace(e.Outcome))
		switch {
		case outcome == "walled" || outcome == "wall":
			return true
		case outcome == "dead" || outcome == "patched-public" || outcome == "audited-neg" || outcome == "known-neg" || outcome == "submitted":
			return true
		case outcome == "killed-fp":
			// A disproof only retires this hypothesis on the build where it was
			// checked: the host build or one side of the lead's own diff pair.
			// A missing build or an unrelated build requires re-audit.
			if buildAnchored(e.Build) {
				return true
			}
		case outcome == "rejected":
			rejected++
			if rejected >= variantDiffTerminalRejectThreshold {
				return true
			}
		}
	}
	// Also honor COMPILOT-style feedback observations that record terminal static-
	// hypothesis decisions. Transient-infra retry-later observations must remain
	// eligible so the queue retries once the resource delta is satisfied.
	if variantDiffLatestNoTrustedFieldStaticHold(feedbackLeads, feedback) {
		return true
	}
	for _, lead := range feedbackLeads {
		for _, r := range feedbackRecordsForLeads(feedback, lead) {
			if strings.TrimSpace(r.Lead) != lead {
				continue
			}
			if strings.ToLower(strings.TrimSpace(r.Kind)) != "observation" {
				continue
			}
			next := strings.ToLower(strings.TrimSpace(r.NextAction))
			fc := strings.ToLower(strings.TrimSpace(r.FailureClass))
			outcome := strings.ToLower(strings.TrimSpace(r.Outcome))
			artifactBacked := strings.TrimSpace(r.Artifact) != "" && strings.TrimSpace(r.Artifact) != "NONE"
			if next == "retry-later" && fc == "transient-infra" {
				continue
			}
			if next == "suppress" || next == "wall" || next == "dead" || outcome == "walled" || outcome == "wall" ||
				(next == "pivot" && (fc == "none" || fc == "reachability-wall") && artifactBacked) {
				return true
			}
		}
	}
	return false
}

func variantDiffLatestNoTrustedFieldStaticHold(leadKeys []string, feedback []learning.FeedbackRecord) bool {
	var latest *learning.FeedbackRecord
	for _, lead := range leadKeys {
		for _, record := range feedbackRecordsForLeads(feedback, lead) {
			if strings.TrimSpace(record.Lead) != lead {
				continue
			}
			if !strings.EqualFold(strings.TrimSpace(record.Kind), "observation") || bountyFeedbackWatchdogOnlyNoOutcome(record) {
				continue
			}
			record := record
			if latest == nil || record.Unix > latest.Unix {
				latest = &record
			}
		}
	}
	if latest == nil || appleCVEFeedbackObservationShowsProgress(*latest) {
		return false
	}
	artifactBacked := strings.TrimSpace(latest.Artifact) != "" && !strings.EqualFold(strings.TrimSpace(latest.Artifact), "NONE")
	return variantDiffNoTrustedFieldStaticHold(*latest, artifactBacked)
}

// variantDiffNoTrustedFieldStaticHold parks static diff glue/wrapper leads whose
// artifact proves no trusted attacker field and no target trigger was sent.
func variantDiffNoTrustedFieldStaticHold(record learning.FeedbackRecord, artifactBacked bool) bool {
	if !artifactBacked || !chainEvidencePathExists(record.Artifact) {
		return false
	}
	if normalizeBountyAttemptState(record.FailureClass) != "format-gate" ||
		normalizeBountyAttemptState(record.FailureSubtype) != "no-trusted-field" {
		return false
	}
	next := normalizeBountyAttemptState(record.NextAction)
	if next != "pivot" && next != "suppress" && next != "retry-later" {
		return false
	}
	return variantDiffFeedbackSaysTargetNotTriggered(record)
}

func variantDiffFeedbackSaysTargetNotTriggered(record learning.FeedbackRecord) bool {
	if variantDiffTextSaysTargetNotTriggered(record.OracleResult) ||
		variantDiffTextSaysTargetNotTriggered(record.MemoryWrite) {
		return true
	}
	artifact := strings.TrimSpace(record.Artifact)
	if artifact == "" || strings.EqualFold(artifact, "NONE") {
		return false
	}
	data, err := os.ReadFile(artifact)
	if err != nil || len(data) > 1<<20 {
		return false
	}
	return variantDiffTextSaysTargetNotTriggered(string(data))
}

func variantDiffTextSaysTargetNotTriggered(text string) bool {
	for _, line := range strings.Split(text, "\n") {
		key, value, ok := appleCVEEvidenceKeyValue(line)
		if !ok {
			continue
		}
		if key == "target_trigger_sent" {
			return value == "0" || value == "false" || value == "no"
		}
	}
	return strings.Contains(strings.ToUpper(text), "TARGET_TRIGGER_SENT=0")
}

// variantDiffLeadHasTerminalTypedMiss retires an exact diff hypothesis when the
// miss-retrospective ledger has classified it as benign compiler/codegen churn
// or an exact semantic detector false positive.
// This uses the structured miss class and exact lead id rather than growing a
// list of note substrings. Other miss classes (especially coverage-gap) describe
// work APPLEWORM still needs to do and must not close the lead.
func variantDiffLeadHasTerminalTypedMiss(leadKey string, feedback []learning.FeedbackRecord) bool {
	return variantDiffLeadHasTypedMissClass(leadKey, feedback,
		string(variantdiff.MissClassBenignCodegenFalseNegative),
		string(variantdiff.MissClassSemanticFalsePositive))
}

func variantDiffLeadNeedsMissRetrospectiveReview(leadKey string, lead variantdiff.Lead, feedback []learning.FeedbackRecord) bool {
	if !variantDiffLeadIsMissRetrospective(lead) {
		return false
	}
	if variantDiffLeadHasAnyTypedMiss(leadKey, feedback) {
		return false
	}
	class := strings.ToLower(strings.TrimSpace(lead.Metadata["miss_retrospective_class"]))
	return class == "" || class == "tbd" || class == "unknown"
}

func variantDiffLeadIsMissRetrospective(lead variantdiff.Lead) bool {
	if hasAnyVariantDiffTag(lead.Tags, "miss-retrospective") {
		return true
	}
	if len(lead.Metadata) == 0 {
		return false
	}
	return strings.TrimSpace(lead.Metadata["miss_retrospective_command"]) != "" ||
		strings.TrimSpace(lead.Metadata["miss_retrospective_contract"]) != "" ||
		strings.TrimSpace(lead.Metadata["miss_retrospective_class"]) != ""
}

func variantDiffLeadHasAnyTypedMiss(leadKey string, feedback []learning.FeedbackRecord) bool {
	return variantDiffLeadHasTypedMissClass(leadKey, feedback, variantDiffMissRetrospectiveClassLabels()...)
}

func variantDiffLeadHasTypedMissClass(leadKey string, feedback []learning.FeedbackRecord, classes ...string) bool {
	id := strings.ToLower(strings.TrimSpace(variantDiffLeadIDForMissFeedback(leadKey)))
	if id == "" || len(classes) == 0 {
		return false
	}
	wants := make(map[string]bool, len(classes))
	keys := make([]string, 0, len(classes))
	for _, class := range classes {
		class = strings.ToLower(strings.TrimSpace(class))
		if class == "" {
			continue
		}
		key := "variant-miss:" + class + ":" + id
		wants[key] = true
		keys = append(keys, key)
	}
	scoped := feedbackRecordsForLeads(feedback, keys...)
	for i := len(scoped) - 1; i >= 0; i-- {
		record := scoped[i]
		if !strings.EqualFold(strings.TrimSpace(record.Kind), "observation") ||
			!wants[strings.ToLower(strings.TrimSpace(record.Lead))] {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(record.Outcome)) {
		case "parsed", "rejected", "wall", "walled":
			return true
		}
	}
	return false
}

func variantDiffLeadIDForMissFeedback(leadKey string) string {
	legacy := legacyVariantDiffLeadKey(leadKey)
	if legacy == "" {
		legacy = leadKey
	}
	id := strings.TrimPrefix(strings.TrimSpace(legacy), "ipsw-cross-version-diff:")
	if id == "" || id == legacy {
		return ""
	}
	return id
}

func variantDiffMissRetrospectiveClassLabels() []string {
	return []string{
		string(variantdiff.MissClassMissingGuardPattern),
		string(variantdiff.MissClassMissingSurface),
		string(variantdiff.MissClassMissingSymbol),
		string(variantdiff.MissClassBenignCodegenFalseNegative),
		string(variantdiff.MissClassSemanticFalsePositive),
		string(variantdiff.MissClassNewAttackClass),
		string(variantdiff.MissClassCoverageGap),
	}
}

func variantDiffMissRetrospectiveReviewItem(leadKey, leadPath, surface, skill string, reward int, why string, lead variantdiff.Lead) yieldNextItem {
	commandContract := strings.TrimSpace(lead.Metadata["miss_retrospective_command"])
	if commandContract == "" {
		commandContract = fmt.Sprintf("./bin/appleworm-mem variant-miss-fix -lead %s -class <CLASS> -details '<why missed>' [-image %s] [-symbol %s] [-keyword <keyword>] [-pattern <pattern>]",
			variantDiffLeadIDForMissFeedback(leadKey), strings.TrimSpace(lead.TargetBinary), strings.TrimSpace(lead.TargetFunction))
	}
	nextCommand := fmt.Sprintf("./bin/appleworm-mem workspace -lead %s -surface %s -strategy variant-miss-review -class meta-evolve -method miss-retrospective -json && ./bin/appleworm-mem lease -key %s -surface %s -strategy variant-miss-review -class meta-evolve -method miss-retrospective -override-new-method && cat %s && %s",
		shellQuote(leadKey), shellQuote(surface),
		shellQuote(leadKey), shellQuote(surface),
		shellQuote(leadPath),
		shellPrintLine("APPLEWORM_VARIANT_MISS_REVIEW: classify the miss root cause, then run "+commandContract))
	return yieldNextItem{
		Kind:             yieldQueueKindVariantMissReview,
		Priority:         variantDiffMissReviewPriority(lead),
		LeadKey:          leadKey,
		ChangedLeaf:      firstNonEmpty([]string{lead.TargetFunction, lead.ChangedFunction}, ""),
		RewardCeilingUSD: reward,
		Skill:            "feedback-loop-optimizer",
		Stage:            "miss-retrospective-classification",
		NextCommand:      nextCommand,
		Why:              why,
		RequiredArtifact: "Classify miss_retrospective_class away from TBD and apply the structured fix with ./bin/appleworm-mem variant-miss-fix; required evidence is a paired feedback observation under variant-miss:<class>:<lead_id> plus any watchlist/correction file modified by that command.",
		RejectIf:         "The row is audited as ordinary variant-diff exploit work while miss_retrospective_class is still TBD, or the worker records prose without running variant-miss-fix.",
		Status:           "needs-classification",
		StatusNote:       strings.Join(variantDiffMissRetrospectiveClassLabels(), ","),
	}
}

func variantDiffMissReviewPriority(lead variantdiff.Lead) int {
	return 35 + int(lead.Confidence*5) + int(lead.Rank*5)
}

// legacyVariantDiffLeadKey returns the pre-platform-migration key for a
// platform-qualified variant-diff lead. If the key is already unqualified or
// does not match the variant-diff prefix, it returns the empty string.
func legacyVariantDiffLeadKey(leadKey string) string {
	const prefix = "ipsw-cross-version-diff:"
	if !strings.HasPrefix(leadKey, prefix) {
		return ""
	}
	tail := strings.TrimPrefix(leadKey, prefix)
	parts := strings.SplitN(tail, ":", 2)
	if len(parts) < 2 {
		// Already unqualified.
		return ""
	}
	return prefix + parts[1]
}

// variantDiffLeadSkill prefers the lead's STRUCTURED skill route and only falls back to the
// keyword router for leads that predate the field. The router joins TargetBinary,
// TargetFunction, Hypothesis and Tags into one blob, so a lead whose hypothesis merely
// mentions another surface was routed to the wrong skill.
func variantDiffLeadSkill(lead variantdiff.Lead) string {
	if skill := strings.TrimSpace(lead.Skill); skill != "" {
		return skill
	}
	return variantDiffLeadSkillFromText(lead)
}

func variantDiffLeadSkillFromText(lead variantdiff.Lead) string {
	text := strings.ToLower(strings.Join(append([]string{lead.TargetBinary, lead.TargetFunction, lead.Hypothesis}, lead.Tags...), " "))
	// Order cases by reward ceiling (highest first) so a lead matching multiple
	// surfaces is routed to the most valuable skill. This prevents, for example,
	// an XPC plist parser tagged with "security-relevant-image" from being
	// downgraded to image-codec-overflow.
	switch {
	case hasAnyVariantDiffTag(lead.Tags, "kernel", "iokit", "kext", "driver") || strings.Contains(text, "kernel") || strings.Contains(text, "iokit") || strings.Contains(text, "kext"):
		return "iokit-userclient-reach"
	case hasAnyVariantDiffTag(lead.Tags, "webkit-source", "webkit-race", "webcontent-race", "pathcg", "double-free", "shared-scratch", "cgcontext") ||
		(strings.Contains(text, "webkit") && (strings.Contains(text, "race") || strings.Contains(text, "source") || strings.Contains(text, "pathcg") || strings.Contains(text, "double-free") || strings.Contains(text, "shared scratch") || strings.Contains(text, "cgcontext"))):
		return "webkit-source-hunt"
	case hasAnyVariantDiffTag(lead.Tags, "webkit", "safari", "browser", "html", "js") || strings.Contains(text, "webkit") || strings.Contains(text, "safari") || strings.Contains(text, "browser"):
		return "browser-sandbox-chain"
	case hasAnyVariantDiffTag(lead.Tags, "xpc") || strings.Contains(text, "xpc"):
		return "xpc-lifetime-confusion"
	case hasAnyVariantDiffTag(lead.Tags, "tcc", "privacy") || strings.Contains(text, "tcc"):
		return "tcc-sandbox-data"
	case hasAnyVariantDiffTag(lead.Tags, "sandbox") || strings.Contains(text, "sandbox"):
		return "sandbox-mount-trashes"
	case hasAnyVariantDiffTag(lead.Tags, "image", "heif", "exr", "jpeg", "jpg", "png", "tiff", "webp", "avif", "media") || strings.Contains(text, "image") || strings.Contains(text, "codec") || strings.Contains(text, "exr") || strings.Contains(text, "heif"):
		return "image-codec-overflow"
	case hasAnyVariantDiffTag(lead.Tags, "usd", "usdz", "mesh") || strings.Contains(text, "usd") || strings.Contains(text, "mesh"):
		return "usd-mesh-bounds"
	case hasAnyVariantDiffTag(lead.Tags, "crypto", "certificate", "trust", "key") || strings.Contains(text, "cert") || strings.Contains(text, "trust") || strings.Contains(text, "key"):
		return "firmware-static-leads"
	case hasAnyVariantDiffTag(lead.Tags, "memory", "buffer", "overflow", "heap", "uaf", "use-after-free") || strings.Contains(text, "overflow") || strings.Contains(text, "heap") || strings.Contains(text, "buffer"):
		return "apple-verify-memsafety"
	default:
		return "apple-verify-memsafety"
	}
}

func hasAnyVariantDiffTag(tags []string, want ...string) bool {
	set := make(map[string]bool, len(want))
	for _, w := range want {
		set[strings.ToLower(strings.TrimSpace(w))] = true
	}
	for _, t := range tags {
		if set[strings.ToLower(strings.TrimSpace(t))] {
			return true
		}
	}
	return false
}

func variantDiffLeadReward(lead variantdiff.Lead, skill string) int {
	switch skill {
	case "iokit-userclient-reach", "pac-dataonly-escalation":
		return 1000000
	case "browser-sandbox-chain":
		return 750000
	case "tcc-sandbox-data", "sandbox-mount-trashes", "xpc-lifetime-confusion":
		return 500000
	case "image-codec-overflow", "usd-mesh-bounds":
		return 300000
	case "firmware-static-leads":
		return 250000
	default:
		return 100000
	}
}

func packageUpgradeAllowedByMinReward(item yieldNextItem, opts yieldNextOptions) bool {
	if opts.MinReward <= 0 || item.RewardCeilingUSD >= opts.MinReward {
		return true
	}
	switch item.Status {
	case "hold", "not-ready":
	default:
		return true
	}
	switch item.Kind {
	case yieldQueueKindTargetFlagUpgrade, yieldQueueKindImpactUpgrade:
		return true
	default:
		return false
	}
}

func packageYieldLeadKey(dir string) string {
	base := strings.TrimSpace(filepath.Base(filepath.Clean(dir)))
	if base == "" || base == "." || base == string(filepath.Separator) {
		return ""
	}
	return filepath.ToSlash(filepath.Join("submissions", base))
}

func packageUpgradeItem(dir string, statusRec packageStatusRecord, report string, score yieldScore, review analystReview, reward int) (yieldNextItem, bool) {
	status := strings.ToLower(strings.TrimSpace(statusRec.Status))
	statusReason := strings.TrimSpace(statusRec.Reason)
	statusNote := strings.TrimSpace(statusRec.Note)
	if status == "sent" || status == "suppressed" {
		return yieldNextItem{}, false
	}
	if status == "submit-ready" && strings.TrimSpace(statusReason) == packageStatusReasonRedTeamComplete {
		return yieldNextItem{}, false
	}
	if packageStatusReviewOnly(status, statusNote) && !score.LowCeiling {
		score.PackageBlock = false
		score.NextUpgrade = ""
	}
	if !packageNeedsUpgrade(status, report, score, review) {
		return yieldNextItem{}, false
	}
	requiredArtifact := packageUpgradeRequiredArtifact(status, statusNote, report, score, review)
	if packageStatusImpactBlocked(statusRec) {
		requiredArtifact = packageStatusImpactRequiredArtifact(statusRec)
	}
	kind := yieldQueueKindPackageUpgrade
	skill := "apple-submission-report"
	nextCommand := packageUpgradeNextCommand(dir)
	rejectIf := "package is marked submit-ready before maximality/SIP-on/default-runtime blocker is resolved or explicitly recorded as HOLD"
	if packageUpgradeRequiresTargetFlag(requiredArtifact) {
		kind = yieldQueueKindTargetFlagUpgrade
		skill = "apple-target-flags"
		nextCommand = packageTargetFlagUpgradeNextCommand(dir, requiredArtifact)
		rejectIf = "package is marked submit-ready before FLAG_CAPTURED or complete FLAG_NOT_CAPTURED=hard_wall evidence"
	} else if packageStatusImpactBlocked(statusRec) || packageUpgradeRequiresImpactConversion(requiredArtifact) {
		kind = yieldQueueKindImpactUpgrade
		skill = "sideeffect-to-impact-upgrade"
		nextCommand = packageImpactUpgradeNextCommand(dir, requiredArtifact)
		rejectIf = "package is marked submit-ready before protected bytes/pixels/location/credentials/TCC.db mutation, denied baseline, or exact HOLD"
	}
	item := yieldNextItem{
		Kind:             kind,
		Priority:         packageUpgradePriority(status, score, review, reward),
		LeadKey:          packageYieldLeadKey(dir),
		PackageDir:       dir,
		RewardCeilingUSD: reward,
		Skill:            skill,
		NextCommand:      nextCommand,
		Why:              packageUpgradeWhy(status, score, review),
		RequiredArtifact: requiredArtifact,
		RejectIf:         rejectIf,
		Status:           packageStatusLabel(status),
		StatusNote:       statusNote,
		Blockers:         packageUpgradeBlockers(status, statusNote, report, score, review),
	}
	applyPackageStatusBlockerFields(&item, statusRec)
	return item, true
}

func applyPackageStatusBlockerFields(item *yieldNextItem, rec packageStatusRecord) {
	if item == nil {
		return
	}
	if packageStatusChainOnlyImpactDecision(rec) {
		item.BlockerReason = "chain-only"
	} else if reason := strings.TrimSpace(rec.Reason); reason != "" {
		item.BlockerReason = reason
	}
	if class := packageStatusBlockerClassForYieldNext(rec); class != "" {
		item.BlockerClass = class
		if original := strings.TrimSpace(rec.BlockerClass); original != "" && original != class {
			item.Blockers = append(item.Blockers, "package_status_blocker_class="+original)
		}
	}
	if owner := strings.TrimSpace(rec.Owner); owner != "" {
		item.Owner = owner
	}
	if next := strings.TrimSpace(rec.NextAction); next != "" {
		item.NextAction = next
	}
}

func packageStatusBlockerClassForYieldNext(rec packageStatusRecord) string {
	class := strings.TrimSpace(rec.BlockerClass)
	reason := strings.ToLower(strings.TrimSpace(rec.Reason))
	switch strings.ToLower(class) {
	case "producer-materialization", "poc-missing", "missing-poc-source":
		return "producer-materialization"
	}
	switch reason {
	case "missing-artifact", "missing-poc-source":
		return "producer-materialization"
	}
	return class
}

const defaultPackageHoldTimeoutDays = 7

func packageStatusHoldExpired(rec packageStatusRecord, now time.Time) bool {
	if canonicalYieldNextPackageStatus(rec.Status) != "hold" {
		return false
	}
	updated := packageStatusUpdatedAt(rec)
	if updated.IsZero() {
		return false
	}
	return !now.Before(updated.Add(packageHoldTimeoutDuration()))
}

func packageStatusUpdatedAt(rec packageStatusRecord) time.Time {
	if rec.UpdatedUnix > 0 {
		return time.Unix(rec.UpdatedUnix, 0)
	}
	raw := strings.TrimSpace(rec.UpdatedAt)
	if raw == "" {
		return time.Time{}
	}
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339, "2006-01-02"} {
		if parsed, err := time.Parse(layout, raw); err == nil {
			return parsed
		}
	}
	return time.Time{}
}

func packageHoldTimeoutDuration() time.Duration {
	days := defaultPackageHoldTimeoutDays
	if raw := strings.TrimSpace(os.Getenv("APPLEWORM_PACKAGE_HOLD_TIMEOUT_DAYS")); raw != "" {
		if parsed, err := strconv.Atoi(raw); err == nil && parsed > 0 {
			days = parsed
		}
	}
	return time.Duration(days) * 24 * time.Hour
}

func packageExpiredHoldUpgradeItem(dir string, rec packageStatusRecord, reward int) yieldNextItem {
	note := strings.TrimSpace(rec.Note)
	why := fmt.Sprintf("PACKAGE_STATUS hold exceeded %dd and requires completion or explicit closure", int(packageHoldTimeoutDuration()/(24*time.Hour)))
	if note != "" {
		why += ": " + truncate(note, 260)
	}
	blockers := []string{}
	if reason := strings.TrimSpace(rec.Reason); reason != "" {
		blockers = append(blockers, "package_status_reason="+reason)
	}
	if note != "" {
		blockers = append(blockers, "package_status_note="+note)
	}
	return yieldNextItem{
		Kind:             yieldQueueKindPackageUpgrade,
		Priority:         170,
		LeadKey:          packageYieldLeadKey(dir),
		PackageDir:       dir,
		RewardCeilingUSD: reward,
		Skill:            "apple-submission-report",
		NextCommand:      packageUpgradeNextCommand(dir),
		Why:              why,
		RequiredArtifact: "stale PACKAGE_STATUS hold completion or closure: package completed to submit-ready, closed with a terminal status, or refreshed hold with an exact current blocker",
		RejectIf:         "PACKAGE_STATUS remains stale hold without terminal status, submit-ready package, or refreshed current blocker",
		Status:           packageStatusLabel(rec.Status),
		StatusNote:       rec.Note,
		HoldExpired:      true,
		BlockerReason:    "stale-package-hold",
		Owner:            rec.Owner,
		Blockers:         limitStrings(blockers, 12),
	}
}

func annotateExpiredPackageHoldItem(item *yieldNextItem, rec packageStatusRecord) {
	item.HoldExpired = true
	item.BlockerReason = firstNonEmpty([]string{"stale-package-hold", item.BlockerReason}, "stale-package-hold")
	if item.Priority < 170 {
		item.Priority = 170
	}
	if strings.TrimSpace(item.RequiredArtifact) == "" || !strings.Contains(strings.ToLower(item.RequiredArtifact), "completion or closure") {
		item.RequiredArtifact = strings.TrimSpace(item.RequiredArtifact + "; stale PACKAGE_STATUS hold completion or closure: package completed to submit-ready, closed with a terminal status, or refreshed hold with an exact current blocker")
	}
	if strings.TrimSpace(item.RejectIf) == "" {
		item.RejectIf = "PACKAGE_STATUS remains stale hold without terminal status, submit-ready package, or refreshed current blocker"
	}
	if strings.TrimSpace(item.Owner) == "" {
		item.Owner = rec.Owner
	}
	if reason := strings.TrimSpace(rec.Reason); reason != "" {
		item.Blockers = append(item.Blockers, "package_status_reason="+reason)
	}
}

// packageStatusTypedLabBaseHold reports whether a hold is waiting on a Tart base: the operator-gated
// lab-base-absent class, or any vm-actionable class (package_blocker_classes.json: sip-on-proof, sip-on-qa,
// app-sandbox-proof, ...) that names the exact required_base / required_build it needs. Admitting only
// lab-base-absent left typed sip-on-proof holds stranded once their base was materialized: they fell through to
// the hold suppressor or the hold-package min-reward gate, so a package one capture from shippable never
// re-entered the queue (2026-10-30: two packages typed required_base=macos-27.2-26b118-sipon were absent from
// every served row although that base was registered). Resolving here, ahead of the min-reward gate, is
// deliberate: the remaining cost is one verification run, so the payout floor for fresh work does not apply.
func packageStatusTypedLabBaseHold(rec packageStatusRecord) bool {
	class := strings.ToLower(strings.TrimSpace(rec.BlockerClass))
	if class == "lab-base-absent" {
		return true
	}
	if packageBlockerClassCategories[class] != "vm-actionable" {
		return false
	}
	return strings.TrimSpace(rec.RequiredBase) != "" || strings.TrimSpace(rec.RequiredBuild) != ""
}

func packageStatusLabBaseHoldItem(dir string, rec packageStatusRecord, reward int) (yieldNextItem, bool) {
	if canonicalYieldNextPackageStatus(rec.Status) != "hold" {
		return yieldNextItem{}, false
	}
	if !packageStatusTypedLabBaseHold(rec) {
		return yieldNextItem{}, false
	}
	registered, declared, inventoryOK := packageStatusRequiredLabBaseRegistered(rec)
	blockers := packageStatusLabBaseBlockers(rec)
	lead := packageYieldLeadKey(dir)
	if !declared {
		return yieldNextItem{
			Kind:             yieldQueueKindPackageRepair,
			Priority:         176,
			LeadKey:          lead,
			PackageDir:       dir,
			RewardCeilingUSD: reward,
			Skill:            "apple-submission-report",
			NextCommand:      fmt.Sprintf("./bin/appleworm-mem package-status -dir %s -status hold -reason target-exact-vm-base-missing -blocker-class lab-base-absent -owner autonomous -required-build BUILD -required-sip on", shellQuote(dir)),
			Why:              "PACKAGE_STATUS has blocker_class=lab-base-absent but no typed required_build or required_base; prose next_action cannot auto-resolve",
			RequiredArtifact: "PACKAGE_STATUS.json records required_build or required_base and optional required_sip for the exact Tart base blocker",
			RejectIf:         "resolver infers build/base from next_action, note, report prose, package directory, or any untyped text",
			Status:           packageStatusLabel(rec.Status),
			StatusNote:       rec.Note,
			BlockerReason:    "lab-base-absent-untyped",
			BlockerClass:     "lab-base-absent",
			Owner:            "autonomous",
			Blockers:         limitStrings(blockers, 12),
		}, true
	}
	if !inventoryOK {
		return yieldNextItem{
			Kind:             yieldQueueKindPackageRepair,
			Priority:         172,
			LeadKey:          lead,
			PackageDir:       dir,
			RewardCeilingUSD: reward,
			Skill:            "apple-submission-report",
			NextCommand:      "./bin/appleworm-mem lab-resources -json",
			Why:              "PACKAGE_STATUS has typed lab-base requirement, but lab resource inventory is unreadable; resolver cannot prove missing or present",
			RequiredArtifact: "readable lab resource inventory, then rerun yield-next so required_build/required_base is compared against typed tart.bases",
			RejectIf:         "PACKAGE_STATUS lab-base hold is cleared while lab resource inventory is unreadable",
			Status:           packageStatusLabel(rec.Status),
			StatusNote:       rec.Note,
			BlockerReason:    "lab-base-inventory-unreadable",
			BlockerClass:     "lab-base-absent",
			Owner:            "autonomous",
			Blockers:         limitStrings(blockers, 12),
		}, true
	}
	if !registered {
		return yieldNextItem{
			Kind:             yieldQueueKindPackageBlocker,
			Priority:         168,
			LeadKey:          lead,
			PackageDir:       dir,
			RewardCeilingUSD: reward,
			Skill:            "apple-submission-report",
			NextCommand:      "./bin/appleworm-mem lab-resources -base-demand -json",
			Why:              "PACKAGE_STATUS typed lab-base requirement is still absent from typed tart.bases; keep package parked on resource production",
			RequiredArtifact: "register the exact required Tart base/build/SIP in config/lab-resources.yaml or update PACKAGE_STATUS required_* if the blocker target changed",
			RejectIf:         "package verification is re-run before the typed required base/build is registered",
			Status:           packageStatusLabel(rec.Status),
			StatusNote:       rec.Note,
			BlockerReason:    "lab-base-absent",
			BlockerClass:     "external-admission",
			FailureClass:     "transient-infra",
			FailureSubtype:   "lab-base-absent",
			Owner:            "autonomous",
			Blockers:         limitStrings(blockers, 12),
		}, true
	}
	return yieldNextItem{
		Kind:             yieldQueueKindPackageUpgrade,
		Priority:         178 + rewardPriority(reward),
		LeadKey:          lead,
		PackageDir:       dir,
		RewardCeilingUSD: reward,
		Skill:            "apple-submission-report",
		NextCommand:      packageLabBaseResolvedNextCommand(dir, rec),
		Why:              "PACKAGE_STATUS lab-base blocker has typed required base/build now registered in typed tart.bases; stale hold must re-enter verification/package review",
		RequiredArtifact: "fresh verify-vm evidence on the registered required base/build, then PACKAGE_STATUS updated to submit-ready or refreshed hold with current typed blocker",
		RejectIf:         "required_build/required_base is no longer registered, verify-vm does not reach the target build, or package is marked submit-ready without fresh evidence",
		Status:           packageStatusLabel(rec.Status),
		StatusNote:       rec.Note,
		BlockerReason:    "lab-base-resolved",
		BlockerClass:     "lab-base-absent",
		Owner:            "autonomous",
		Blockers:         limitStrings(blockers, 12),
	}, true
}

func packageLabBaseResolvedNextCommand(dir string, rec packageStatusRecord) string {
	parts := []string{fmt.Sprintf("./bin/appleworm-mem package-lint -dir %s", shellQuote(dir))}
	if base := strings.TrimSpace(rec.RequiredBase); base != "" {
		parts = append(parts, fmt.Sprintf("./bin/appleworm-mem verify-vm -base %s -smoke", shellQuote(base)))
	} else {
		switch strings.ToLower(strings.TrimSpace(rec.RequiredSIP)) {
		case "on":
			parts = append(parts, "./bin/appleworm-mem verify-vm -sip-on -smoke")
		case "off":
			parts = append(parts, "./bin/appleworm-mem verify-vm -sip-off -smoke")
		default:
			parts = append(parts, "./bin/appleworm-mem lab-resources -base-demand -json")
		}
	}
	parts = append(parts, fmt.Sprintf("./bin/appleworm-mem workspace -lead %s -surface %s -json", shellQuote(packageYieldLeadKey(dir)), shellQuote(dir)))
	return strings.Join(parts, " && ")
}

func packageStatusRequiredLabBaseRegistered(rec packageStatusRecord) (registered, declared, inventoryOK bool) {
	base := strings.TrimSpace(rec.RequiredBase)
	build := strings.TrimSpace(rec.RequiredBuild)
	sip := strings.ToLower(strings.TrimSpace(rec.RequiredSIP))
	if base == "" && build == "" {
		return false, false, true
	}
	res, err := loadLabResources("")
	if err != nil {
		return false, true, false
	}
	if base != "" && res.TartBaseRegisteredByName(base) {
		return true, true, true
	}
	if build != "" {
		if res.TartBaseRegisteredForBuild(build, sip) {
			return true, true, true
		}
		if sip == "" && res.TartBaseRegisteredForBuild(build, "") {
			return true, true, true
		}
	}
	return false, true, true
}

func packageStatusLabBaseBlockers(rec packageStatusRecord) []string {
	var blockers []string
	if reason := strings.TrimSpace(rec.Reason); reason != "" {
		blockers = append(blockers, "package_status_reason="+reason)
	}
	if blocker := strings.TrimSpace(rec.BlockerClass); blocker != "" {
		blockers = append(blockers, "package_status_blocker_class="+blocker)
	}
	if base := strings.TrimSpace(rec.RequiredBase); base != "" {
		blockers = append(blockers, "required_base="+base)
	}
	if build := strings.TrimSpace(rec.RequiredBuild); build != "" {
		blockers = append(blockers, "required_build="+build)
	}
	if sip := strings.TrimSpace(rec.RequiredSIP); sip != "" {
		blockers = append(blockers, "required_sip="+sip)
	}
	if note := strings.TrimSpace(rec.Note); note != "" {
		blockers = append(blockers, "package_status_note="+note)
	}
	return blockers
}

func packageStatusSuppressesPackageWork(rec packageStatusRecord) bool {
	status := canonicalYieldNextPackageStatus(rec.Status)
	reason := strings.TrimSpace(rec.Reason)
	switch status {
	case "sent", "suppressed", "duplicate-sent", "duplicate-suppressed", "follow-up-evidence", "addendum-ready", "quarantined":
		return true
	}
	if packageStatusBlockingOwnerState(status) {
		if category := packageBlockerClassCategories[strings.ToLower(strings.TrimSpace(rec.BlockerClass))]; category == "dead" && !packageStatusAutonomousWorkBlockerClass(rec.BlockerClass) {
			return true
		}
		if packageStatusAttributedOperatorOwner(rec) {
			return true
		}
	}
	if packageStatusBlockingOwnerState(status) && strings.EqualFold(rec.Owner, "external") && packageStatusExternalResourceClass(rec.BlockerClass) {
		return true
	}
	if packageStatusAutonomousRepairable(rec) {
		return false
	}
	if status == "hold" && strings.EqualFold(strings.TrimSpace(rec.Owner), "autonomous") &&
		packageStatusAutonomousWorkBlockerClass(rec.BlockerClass) {
		// operator-set is the package-status CLI default reason, not proof of
		// a human decision; an autonomous-work blocker class keeps the hold
		// visible to the hunter instead of parking it as human work.
		return false
	}
	if (status == "hold" && (reason == packageStatusReasonLabResourceHardwall ||
		reason == packageStatusReasonYieldScorePackageBlock ||
		reason == packageStatusReasonEvidenceIntegrityHold ||
		reason == packageStatusReasonPackageLintTerminal)) ||
		(status == "gated-review" && reason == packageStatusReasonOperatorSet) {
		return true
	}
	return false
}

func packageStatusSuppressesQuarantineRepair(rec packageStatusRecord) bool {
	if packageStatusAutonomousRepairable(rec) {
		return false
	}
	status := canonicalYieldNextPackageStatus(rec.Status)
	if status != "hold" && status != "not-ready" && status != "gated-review" {
		return false
	}
	reason := strings.ToLower(strings.TrimSpace(rec.Reason))
	blocker := strings.ToLower(strings.TrimSpace(rec.BlockerClass))
	switch reason {
	case packageStatusReasonImpactEvidenceAbsent, packageStatusReasonEffectEvidenceAbsent, "insufficient-impact":
		return true
	}
	switch blocker {
	case "impact-evidence-absent", "effect-evidence-absent", "insufficient-impact":
		return true
	}
	return false
}

func packageStatusImpactBlocked(rec packageStatusRecord) bool {
	status := canonicalYieldNextPackageStatus(rec.Status)
	if status != "hold" && status != "not-ready" && status != "gated-review" {
		return false
	}
	for _, value := range []string{rec.Reason, rec.BlockerClass} {
		switch strings.ToLower(strings.TrimSpace(value)) {
		case "insufficient-impact", packageStatusReasonImpactEvidenceAbsent, packageStatusReasonEffectEvidenceAbsent:
			return true
		}
	}
	return false
}

func packageStatusChainOnlyImpactDecision(rec packageStatusRecord) bool {
	if !packageStatusImpactBlocked(rec) {
		return false
	}
	reason := strings.ToLower(strings.TrimSpace(rec.Reason))
	blocker := strings.ToLower(strings.TrimSpace(rec.BlockerClass))
	if reason != packageStatusReasonImpactEvidenceAbsent && reason != packageStatusReasonEffectEvidenceAbsent && blocker != "chain-review" {
		return false
	}
	text := strings.ToLower(strings.Join([]string{rec.NextAction, rec.Note}, " "))
	return containsAny(text, "chain component", "chain-only") && containsAny(text, "do not submit", "do not apple-submit", "do not package")
}

func packageStatusImpactRequiredArtifact(rec packageStatusRecord) string {
	if next := strings.TrimSpace(rec.NextAction); next != "" {
		return next
	}
	if note := strings.TrimSpace(rec.Note); note != "" {
		return "clear PACKAGE_STATUS note: " + truncate(note, 520)
	}
	return "current-build non-attacker-supplied sensitive data, protected-state mutation, or explicit lower-tier HOLD/chain-component decision"
}

func packageStatusAutonomousRepairable(rec packageStatusRecord) bool {
	status := canonicalYieldNextPackageStatus(rec.Status)
	if status == "sent" || status == "suppressed" || status == "duplicate-sent" || status == "duplicate-suppressed" || status == "follow-up-evidence" || status == "addendum-ready" || status == "quarantined" {
		return false
	}
	owner := strings.ToLower(strings.TrimSpace(rec.Owner))
	blocker := strings.ToLower(strings.TrimSpace(rec.BlockerClass))
	if blocker == "repackage-needed" || blocker == "package-lint" {
		return owner == "" || owner == "autonomous"
	}
	return false
}

func packageStatusAutonomousRepairItem(dir string, rec packageStatusRecord, score yieldScore, review analystReview, reward int, issues []string) yieldNextItem {
	blocker := strings.TrimSpace(rec.BlockerClass)
	if blocker == "" {
		blocker = "package-lint"
	}
	next := strings.TrimSpace(rec.NextAction)
	if next == "" {
		next = inferPackageStatusNextAction(dir, rec)
	}
	if next == "" {
		next = packageRepairNextCommand(dir, issues)
	}
	blockers := append([]string{}, limitStrings(issues, 10)...)
	if note := strings.TrimSpace(rec.Note); note != "" {
		blockers = append(blockers, "package_status_note="+note)
	}
	blockers = append(blockers, "package_status_blocker_class="+blocker)
	priority := maxInt(packageBlockPriority(issues, score, review), 125+rewardPriority(reward))
	return yieldNextItem{
		Kind:             yieldQueueKindPackageRepair,
		Priority:         priority,
		LeadKey:          packageYieldLeadKey(dir),
		PackageDir:       dir,
		RewardCeilingUSD: reward,
		Skill:            "apple-submission-report",
		NextCommand:      next,
		Why:              "PACKAGE_STATUS owner=autonomous blocker_class=" + blocker,
		RequiredArtifact: "package-lint clean after autonomous package repair; PACKAGE_STATUS updated to gated-review, submit-ready, hold, or suppressed with typed blocker",
		RejectIf:         "repair cannot clear package-lint or deterministic Gate-0 policy blockers; then set a terminal typed status instead of requeuing prose HOLD",
		Status:           packageStatusLabel(rec.Status),
		StatusNote:       rec.Note,
		BlockerReason:    blocker,
		BlockerClass:     blocker,
		Owner:            "autonomous",
		NextAction:       next,
		Blockers:         limitStrings(blockers, 12),
	}
}

// findingBackedDraftPriorityFloor is the minimum queue priority for an autonomous draft package whose
// typed PACKAGE_STATUS lead resolves to a typed finding row or an open escalation at stage artifact or
// higher. A fresh scaffold's REPORT is boilerplate, so the report-derived repair priority (100 + review
// risk/2 + lint bonuses, ~117) ranked the closest-to-payout work behind ~40 breadth rows. 200 sits above
// the breadth lanes (high-reward-lead 195, zero-click-scout 190, conversion-pressure 173) and below the
// blocker-unlock / CVE variant-triage rows (>= 219), and is not applied to terminal, held, or
// operator-owned packages. The no-progress rotation (-55) still follows the floor, so a draft the hunter
// cannot finish drops to 145 instead of pinning the queue.
const findingBackedDraftPriorityFloor = 200

// findingBackedLeadIdentities returns the canonical routing identities (learning.LeadRoutingIdentity) of
// every lead backed by a confirmed finding row or by an open escalation at stage artifact or higher.
func findingBackedLeadIdentities(opts yieldNextOptions) map[string]bool {
	out := map[string]bool{}
	for _, f := range opts.findings {
		if id := learning.LeadRoutingIdentity(f.Lead); id != "" {
			out[id] = true
		}
	}
	for _, e := range opts.openEscalations {
		if !learning.StageAtOrAboveArtifact(e.Stage) {
			continue
		}
		if id := learning.LeadRoutingIdentity(e.LeadKey); id != "" {
			out[id] = true
		}
	}
	return out
}

// packageStatusFindingBackedDraft reports whether the typed PACKAGE_STATUS makes this package eligible
// for the finding-backed floor: autonomous (or unowned), not held, lead present in backed.
func packageStatusFindingBackedDraft(rec packageStatusRecord, backed map[string]bool) bool {
	if len(backed) == 0 {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(rec.Owner)) {
	case "", "autonomous":
	default:
		return false
	}
	if canonicalYieldNextPackageStatus(rec.Status) == "hold" {
		return false
	}
	id := learning.LeadRoutingIdentity(rec.Lead)
	return id != "" && backed[id]
}

// liftFindingBackedDraft raises a package-repair / package-upgrade / impact-upgrade row of an eligible
// finding-backed draft to the floor. When rotate is true the no-progress penalty is applied here after
// the lift (the main repair path applies its own penalty afterwards, so it passes false).
func liftFindingBackedDraft(item *yieldNextItem, dir string, rec packageStatusRecord, backed map[string]bool, feedback []learning.FeedbackRecord, rotate bool) bool {
	switch item.Kind {
	case yieldQueueKindPackageRepair, yieldQueueKindPackageUpgrade, yieldQueueKindImpactUpgrade:
	default:
		return false
	}
	if !packageStatusFindingBackedDraft(rec, backed) || item.Priority >= findingBackedDraftPriorityFloor {
		return false
	}
	item.Priority = findingBackedDraftPriorityFloor
	item.Why = strings.TrimSpace(item.Why + "; finding-backed draft: PACKAGE_STATUS lead resolves to a typed finding/escalation, finish the package before breadth work")
	if rotate {
		if reason, ok := recentNoProgressPackageAttemptFromRecords(dir, feedback); ok {
			item.Priority -= 55
			item.Why = fmt.Sprintf("%s; recent %s already suppressed this package, rotate", item.Why, reason)
		}
	}
	return true
}

func packageStatusLabel(status string) string {
	status = strings.ToLower(strings.TrimSpace(status))
	if status == "" {
		return "unset"
	}
	return status
}

func packageStatusReviewOnly(status, note string) bool {
	status = strings.ToLower(strings.TrimSpace(status))
	if status != "triage-ready" && status != "gated-review" {
		return false
	}
	low := strings.ToLower(note)
	if !containsAny(low, "gate-4", "gate 4", "content complete", "gate complete") {
		return false
	}
	if !containsAny(low, "package-lint clean", "package-lint ok", "package-lint pass") {
		return false
	}
	if containsAny(low,
		"still needs",
		"needs protected",
		"needs target",
		"needs sip",
		"missing",
		"blocker",
		"impact upgrade",
		"target flag capture",
		"flag_captured",
		"flag_not_captured",
	) {
		return false
	}
	return containsAny(low, "human red-team", "red-team", "review", "portal")
}

func packageNeedsUpgrade(status, report string, score yieldScore, review analystReview) bool {
	if status == "" || status == "draft" || status == "triage-ready" || status == "gated-review" || status == "hold" || status == "not-ready" {
		return true
	}
	low := strings.ToLower(report)
	return score.PackageBlock || score.LowCeiling || review.RiskScore > 0 ||
		containsAny(low, "not maximal", "non-maximal", "needs upgrade", "needs conversion", "target flag", "flag_not_captured", "default-runtime", "draft") ||
		packageSIPProofRequiresUpgrade(low)
}

func packageUpgradePriority(status string, score yieldScore, review analystReview, reward int) int {
	priority := 108 + rewardPriority(reward) + review.RiskScore/4
	if status == "hold" || status == "not-ready" {
		priority += 12
	}
	if score.LowCeiling || score.PackageBlock {
		priority += 18
	}
	return priority
}

func packageUpgradeWhy(status string, score yieldScore, review analystReview) string {
	var parts []string
	if status == "" {
		parts = append(parts, "PACKAGE_STATUS unset")
	} else {
		parts = append(parts, "PACKAGE_STATUS="+status)
	}
	if score.LowCeiling {
		parts = append(parts, "current package is below best reward tier")
	}
	if score.PackageBlock {
		parts = append(parts, "yield score says more proof/impact is needed")
	}
	if review.RiskScore > 0 {
		parts = append(parts, fmt.Sprintf("red-team risk=%d", review.RiskScore))
	}
	if len(parts) == 1 {
		parts = append(parts, "needs red-team/maximality decision before submit-ready")
	}
	return strings.Join(parts, "; ")
}

func packageUpgradeBlockers(status, statusNote, report string, score yieldScore, review analystReview) []string {
	var blockers []string
	label := packageStatusLabel(status)
	switch label {
	case "unset", "draft", "triage-ready", "gated-review", "hold", "not-ready":
		blockers = append(blockers, "PACKAGE_STATUS="+label)
	}
	if note := strings.TrimSpace(statusNote); note != "" {
		blockers = append(blockers, "PACKAGE_STATUS note: "+note)
	}
	if score.LowCeiling {
		blockers = append(blockers, "current package below best reward tier")
	}
	if score.PackageBlock {
		if next := strings.TrimSpace(score.NextUpgrade); next != "" {
			blockers = append(blockers, "yield score: "+next)
		} else {
			blockers = append(blockers, "yield score says more proof/impact is needed")
		}
	}
	if review.RiskScore > 0 {
		text := fmt.Sprintf("analyst risk=%d verdict=%s", review.RiskScore, review.Verdict)
		if next := strings.TrimSpace(review.NextAction); next != "" {
			text += ": " + next
		}
		blockers = append(blockers, text)
	}
	if artifact := strings.TrimSpace(packageUpgradeRequiredArtifact(status, statusNote, report, score, review)); artifact != "" {
		blockers = append(blockers, "required artifact: "+artifact)
	}
	if len(blockers) == 0 {
		blockers = append(blockers, "red-team/maximality decision before submit-ready")
	}
	return limitStrings(blockers, 12)
}

func packageUpgradeRequiredArtifact(status, statusNote, report string, score yieldScore, review analystReview) string {
	if review.RiskScore >= 60 && strings.TrimSpace(review.NextAction) != "" {
		return review.NextAction
	}
	if artifact := packageStatusNoteRequiredArtifact(status, statusNote); artifact != "" {
		return artifact
	}
	if score.PackageBlock && strings.TrimSpace(score.NextUpgrade) != "" {
		return score.NextUpgrade
	}
	low := strings.ToLower(report)
	switch {
	case packageSIPProofRequiresUpgrade(low):
		return "SIP-on/default-runtime rerun transcript or exact HOLD reason why the primitive is SIP-dependent"
	case packageTargetFlagMentionRequiresUpgrade(low):
		return "Target Flag capture, or FLAG_NOT_CAPTURED=hard_wall with primitive, target, failed conversion step, alternate shaping, and root cause"
	case containsAny(low, "metadata", "identifier", "tracking"):
		return "protected bytes, user-visible state change, Target Flag, or clear lower-tier HOLD decision"
	default:
		return "red-team maximality pass: best reachable tier attempted, then PACKAGE_STATUS set to submit-ready, hold, or not-ready with exact blocker"
	}
}

func packageStatusNoteRequiredArtifact(status, statusNote string) string {
	note := strings.TrimSpace(statusNote)
	if note == "" {
		return ""
	}
	switch packageStatusLabel(status) {
	case "hold", "gated-review", "not-ready":
		return "clear PACKAGE_STATUS note: " + truncate(note, 520)
	default:
		return ""
	}
}

func packageTargetFlagMentionRequiresUpgrade(low string) bool {
	if containsAny(low,
		"target flag not applicable",
		"target flag: not applicable",
		"target flag is not applicable",
		"target_flag=not_applicable",
		"target_flag: not_applicable",
		"target_flag not_applicable",
	) {
		return false
	}
	return containsAny(low, "flag_not_captured", "flag not captured", "target flag", "target-flag", "target_flag")
}

func packageSIPProofRequiresUpgrade(text string) bool {
	low := strings.ToLower(text)
	if !containsAny(low, "sip disabled", "sip-off") {
		return false
	}
	if packageHasSIPOnProof(low) {
		return false
	}
	return !packageHasSandboxSIPExemption(low)
}

func packageHasSIPOnProof(text string) bool {
	low := strings.ToLower(text)
	return containsAny(low,
		"sip-enabled",
		"sip enabled",
		"sip-on",
		"sip on",
		"csrutil \"system integrity protection status: enabled",
		"system integrity protection status: enabled",
		"verify-vm -sip-on",
		"verify-vm sip-on",
	)
}

func packageHasSandboxSIPExemption(text string) bool {
	low := strings.ToLower(text)
	return containsAny(low, "app sandbox", "seatbelt", "sandbox") &&
		hasDeniedBaselineProof(low) &&
		containsAny(low, "sip-independent", "sip independent", "independent of sip", "seatbelt enforcement", "kernel seatbelt", "boundary being bypassed")
}

func packageUpgradeRequiresTargetFlag(requiredArtifact string) bool {
	low := strings.ToLower(requiredArtifact)
	if packageCapturedTargetFlagAuditArtifact(low) {
		return false
	}
	return containsAny(low, "target flag capture", "target-flag capture", "flag_captured", "flag captured", "flag_not_captured", "flag not captured", "target_flag")
}

func packageCapturedTargetFlagAuditArtifact(low string) bool {
	return containsAny(low, "target_flag_audit=captured", "target-flag-audit=captured")
}

func packageUpgradeRequiresImpactConversion(requiredArtifact string) bool {
	low := strings.ToLower(requiredArtifact)
	return containsAny(low, "upgrade metadata/path/history", "protected bytes", "protected data", "pixels", "location", "credentials", "tcc.db mutation", "tcc database mutation")
}

func packageUpgradeNextCommand(dir string) string {
	return fmt.Sprintf("./bin/appleworm-mem package-lint -dir %s && ./bin/appleworm-mem workspace -lead %s -surface %s -json",
		shellQuote(dir), shellQuote(packageYieldLeadKey(dir)), shellQuote(dir))
}

func packageTargetFlagUpgradeNextCommand(dir, requiredArtifact string) string {
	text := strings.TrimSpace(filepath.Base(dir) + " " + requiredArtifact)
	return fmt.Sprintf("./bin/appleworm-mem yield-plan flags -text %s && ./bin/appleworm-mem package-lint -dir %s && ./bin/appleworm-mem workspace -lead %s -surface %s -json",
		shellQuote(text), shellQuote(dir), shellQuote(packageYieldLeadKey(dir)), shellQuote(dir))
}

func packageImpactUpgradeNextCommand(dir, requiredArtifact string) string {
	text := strings.TrimSpace(filepath.Base(dir) + " " + requiredArtifact)
	return fmt.Sprintf("./bin/appleworm-mem yield-plan stage -text %s && ./bin/appleworm-mem yield-plan xcode -dir %s -text %s -json && ./bin/appleworm-mem workspace -lead %s -surface %s -json",
		shellQuote(text), shellQuote(dir), shellQuote(requiredArtifact), shellQuote(packageYieldLeadKey(dir)), shellQuote(dir))
}

func packageRepairNextCommand(dir string, issues []string) string {
	if packageIssuesHaveReportTemplatePlaceholder(issues) {
		return fmt.Sprintf("./bin/appleworm-mem workspace -lead %s -surface %s -json; ./bin/appleworm-mem package-lint -dir %s",
			shellQuote(packageYieldLeadKey(dir)), shellQuote(dir), shellQuote(dir))
	}
	if packageIssuesNeedManualEvidence(issues) {
		workspace := fmt.Sprintf("./bin/appleworm-mem workspace -lead %s -surface %s -json",
			shellQuote(packageYieldLeadKey(dir)), shellQuote(dir))
		for _, issue := range packageLintIssueRecordsForMessages(issues) {
			if strings.TrimSpace(issue.Fixer) != "" {
				return workspace + fmt.Sprintf("; ./bin/appleworm-mem package-lint -dir %s -fix; ./bin/appleworm-mem package-lint -dir %s",
					shellQuote(dir), shellQuote(dir))
			}
		}
		return workspace
	}
	base := fmt.Sprintf("./bin/appleworm-mem package-lint -dir %s -fix; ./bin/appleworm-mem package-lint -dir %s",
		shellQuote(dir), shellQuote(dir))
	return base
}

// packageQuarantineRepairNextCommand routes recoverable quarantine packages to the
// right tool. Manual evidence must exist before a repair attempt is consumed;
// purely mechanical lint blockers can go straight to package-quarantine-repair.
func packageQuarantineRepairNextCommand(dir string, issues []string) string {
	repair := fmt.Sprintf("./bin/appleworm-mem package-quarantine-repair -dir %s", shellQuote(dir))
	if packageIssuesHaveReportTemplatePlaceholder(issues) || packageIssuesNeedManualEvidence(issues) {
		return fmt.Sprintf("./bin/appleworm-mem workspace -lead %s -surface %s -json",
			shellQuote(packageYieldLeadKey(dir)), shellQuote(dir))
	}
	return repair
}

func packageIssuesHaveReportTemplatePlaceholder(issues []string) bool {
	return packageIssueRecordsHaveReportTemplatePlaceholder(packageLintIssueRecordsForMessages(issues))
}

func packageIssueRecordsHaveReportTemplatePlaceholder(records []packageLintIssue) bool {
	return packageLintIssueRecordsContain(records, packageLintIssueEditPlaceholder)
}

func packageIssuesNeedManualEvidence(issues []string) bool {
	return packageIssueRecordsNeedManualEvidence(packageLintIssueRecordsForMessages(issues))
}

func packageIssueRecordsNeedManualEvidence(records []packageLintIssue) bool {
	return packageLintIssueRecordsAny(records, packageIssueRecordNeedsManualEvidence)
}

func packageIssueRecordNeedsManualEvidence(rec packageLintIssue) bool {
	switch rec.Code {
	case packageLintIssueMissingReferencedFile,
		packageLintIssueMissingManifestReference,
		packageLintIssueZipMissingReference,
		packageLintIssueMissingPoCSource,
		packageLintIssueNoRuntimeArtifact,
		packageLintIssuePoCReturnCodeOnly,
		packageLintIssuePoCFixtureValidation,
		packageLintIssueEditPlaceholder,
		packageLintIssueSubmitReadySIPOnQA,
		packageLintIssueSIPOffWaiver,
		packageLintIssueTargetFlagStaleStatus,
		packageLintIssueTargetFlagNeedsCapture,
		packageLintIssueTargetFlagSelfRead,
		packageLintIssueTargetFlagInvalidProvenance,
		packageLintIssueUncapturedTargetFlag,
		packageLintIssueAppSandboxXcodeProject,
		packageLintIssueAppSandboxProof,
		packageLintIssueSandboxExecSimulation,
		packageLintIssueDocRevSIPOnContentAudit,
		packageLintIssueInsufficientImpact,
		packageLintIssueClaimContradiction,
		packageLintIssueXcodePlaceholder:
		return true
	default:
		return false
	}
}

func packageIssueRecordsMissingPoCWithOnlyMechanicalFixers(records []packageLintIssue) bool {
	hasMissingPoC := false
	hasMechanicalFixer := false
	for _, rec := range records {
		if rec.Code == packageLintIssueMissingPoCSource {
			hasMissingPoC = true
			continue
		}
		if strings.TrimSpace(rec.Fixer) != "" {
			hasMechanicalFixer = true
			continue
		}
		return false
	}
	return hasMissingPoC && hasMechanicalFixer
}

func packageIssuesRequireTargetFlagConversion(issues []string) bool {
	return packageIssueRecordsRequireTargetFlagConversion(packageLintIssueRecordsForMessages(issues))
}

func packageIssueRecordsRequireTargetFlagConversion(records []packageLintIssue) bool {
	return packageLintIssueRecordsAny(records, packageIssueRecordIsTargetFlagConversion)
}

func packageIssuesHaveNonTargetFlagBlocker(issues []string) bool {
	return packageIssueRecordsHaveNonTargetFlagBlocker(packageLintIssueRecordsForMessages(issues))
}

func packageIssueRecordsHaveNonTargetFlagBlocker(records []packageLintIssue) bool {
	for _, rec := range records {
		if !packageIssueRecordIsTargetFlagConversion(rec) {
			return true
		}
	}
	return false
}

func packageIssueIsTargetFlagConversion(low string) bool {
	return packageIssueRecordIsTargetFlagConversion(packageLintIssueRecordFor(low))
}

func packageIssueRecordIsTargetFlagConversion(rec packageLintIssue) bool {
	switch rec.Code {
	case packageLintIssueUncapturedTargetFlag, packageLintIssueTargetFlagNeedsCapture,
		// Register control is a captured flag one rung short of Apple's higher tier: the work is
		// the same flag-harness conversion (jump/write check in the same victim).
		packageLintIssuePrimitiveRungUpgrade:
		return true
	default:
		return false
	}
}

func packageRepairRejectIf(issues []string) string {
	if packageIssuesNeedManualEvidence(issues) {
		return "repair only renames text or refreshes ZIP without adding the missing PoC/evidence/SIP-on/default-runtime artifact"
	}
	return "package still contains EDIT/static-only/same-process/missing-evidence blockers after package-lint -fix"
}

func recentNoProgressPackageAttempt(dir string) (string, bool) {
	return recentNoProgressPackageAttemptFromRecords(dir, feedbackRecordsForYieldNext(250))
}

func recentNoProgressPackageAttemptFromRecords(dir string, records []learning.FeedbackRecord) (string, bool) {
	keys := packageIdentitySet(dir)
	if len(keys) == 0 {
		return "", false
	}
	count := 0
	reason := ""
	for i := len(records) - 1; i >= 0; i-- {
		r := records[i]
		if strings.ToLower(strings.TrimSpace(r.Kind)) != "observation" {
			continue
		}
		if !packageFeedbackMatches(keys, r) {
			continue
		}
		if !packageFeedbackSuppresses(r) {
			continue
		}
		count++
		if reason == "" {
			reason = bountyNoProgressReason(
				strings.ToLower(strings.TrimSpace(r.Outcome)),
				strings.ToLower(strings.TrimSpace(r.FailureClass)),
				strings.ToLower(strings.TrimSpace(r.NextAction)),
			)
		}
		if count >= 2 {
			return reason, true
		}
	}
	return "", false
}

func packageFeedbackTerminalDuplicate(dir string, records []learning.FeedbackRecord) bool {
	keys := packageIdentitySet(dir)
	if len(keys) == 0 {
		return false
	}
	var latest learning.FeedbackRecord
	latestSeq := -1
	for seq, r := range records {
		if strings.ToLower(strings.TrimSpace(r.Kind)) != "observation" || !packageFeedbackMatches(keys, r) {
			continue
		}
		if latestSeq >= 0 && (r.Unix < latest.Unix || (r.Unix == latest.Unix && seq < latestSeq)) {
			continue
		}
		latest = r
		latestSeq = seq
	}
	if latestSeq < 0 {
		return false
	}
	if normalizeBountyAttemptState(latest.FailureClass) != "submitted-duplicate" {
		return false
	}
	switch normalizeBountyAttemptState(latest.NextAction) {
	case "suppress", "suppressed", "hold":
		return true
	default:
		return false
	}
}

func packageIdentitySet(dir string) map[string]bool {
	keys := map[string]bool{}
	base := filepath.Base(dir)
	rel := filepath.ToSlash(strings.TrimPrefix(strings.TrimSpace(dir), "./"))
	for _, raw := range []string{
		dir,
		rel,
		base,
		filepath.ToSlash(filepath.Join("submissions", base)),
		"yield:" + filepath.ToSlash(filepath.Join("submissions", base)),
		"yield_" + compactLeadKey(filepath.ToSlash(filepath.Join("submissions", base))),
	} {
		raw = strings.TrimSpace(raw)
		for _, key := range []string{strings.ToLower(raw), compactLeadKey(raw)} {
			if key != "" {
				keys[key] = true
			}
		}
		for _, tok := range identityTokens(raw) {
			keys[tok] = true
		}
	}
	return keys
}

type packageStageStatus struct {
	Dir    string
	Status string
	Keys   map[string]bool
}

type packageStageStatusList []packageStageStatus

func loadPackageStageStatusIndex(root string) packageStageStatusList {
	if strings.TrimSpace(root) == "" {
		return nil
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		return nil
	}
	var out packageStageStatusList
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		dir := filepath.Join(root, entry.Name())
		status := readPackageStatusFile(dir).Status
		if !packageSuppressesStage(dir, status) {
			continue
		}
		keys := packageIdentitySet(dir)
		for _, raw := range packageClaimIdentity(dir) {
			addPackageIdentityKeys(keys, raw)
		}
		for _, raw := range packageStructuredIdentity(dir) {
			addPackageIdentityKeys(keys, raw)
		}
		out = append(out, packageStageStatus{Dir: dir, Status: status, Keys: keys})
	}
	return out
}

func packageStatusSuppressesStage(status string) bool {
	if canon, err := canonicalPackageStatus(status); err == nil {
		status = canon
	}
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "submit-ready", "sent", "suppressed", "duplicate-sent", "duplicate-suppressed", "follow-up-evidence", "addendum-ready":
		return true
	default:
		return false
	}
}

func packageSuppressesStage(dir, status string) bool {
	if packageStatusSuppressesStage(status) {
		return true
	}
	if packageStatusSuppressesPackageWork(packageStatusRecord{Status: status}) || !packageDirHasReport(dir) {
		return false
	}
	if len(packageLintIssues(dir)) != 0 {
		return false
	}
	claim := readPackageClaimText(dir)
	if strings.TrimSpace(claim) == "" {
		claim = readPackageText(dir)
	}
	score := scoreYieldCandidate(claim)
	return !score.PackageBlock && !score.LowCeiling
}

func packageClaimIdentity(dir string) []string {
	text := readPackageClaimText(dir)
	if strings.TrimSpace(text) == "" {
		text = readPackageText(dir)
	}
	var out []string
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		out = append(out, line)
		if len(out) >= 12 {
			break
		}
	}
	return out
}

func packageStructuredIdentity(dir string) []string {
	payloadDir, _ := packagePayloadDir(dir)
	raw, err := os.ReadFile(filepath.Join(payloadDir, "EVIDENCE_MANIFEST.txt"))
	if err != nil {
		return nil
	}
	var out []string
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if value := manifestField(line, "surface", "strategy"); value != "" {
			out = append(out, value)
		}
		if value := manifestField(line, "strategy", "kind"); value != "" {
			out = append(out, value)
		}
		if strings.HasPrefix(strings.ToLower(line), "claim ->") {
			break
		}
		if len(out) >= 4 {
			break
		}
	}
	return out
}

func manifestField(line, field, nextField string) string {
	low := strings.ToLower(line)
	startNeedle := field + "="
	start := strings.Index(low, startNeedle)
	if start < 0 {
		return ""
	}
	start += len(startNeedle)
	end := len(line)
	if nextField != "" {
		nextNeedle := " " + nextField + "="
		if idx := strings.Index(low[start:], nextNeedle); idx >= 0 {
			end = start + idx
		}
	}
	return strings.TrimSpace(line[start:end])
}

func addPackageIdentityKeys(keys map[string]bool, raw string) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return
	}
	for _, key := range []string{strings.ToLower(raw), compactLeadKey(raw)} {
		if key != "" {
			keys[key] = true
		}
	}
	for _, tok := range identityTokens(raw) {
		keys[tok] = true
	}
}

func (idx packageStageStatusList) Suppresses(node chainNode) bool {
	for _, pkg := range idx {
		if pkg.Matches(node) {
			return true
		}
	}
	return false
}

func (pkg packageStageStatus) Matches(node chainNode) bool {
	if len(pkg.Keys) == 0 {
		return false
	}
	return packageStageStatusExactMatch(pkg.Keys, node.LeadKey, node.Surface, node.Strategy)
}

func packageStageStatusExactMatch(keys map[string]bool, fields ...string) bool {
	for _, raw := range fields {
		low := strings.ToLower(strings.TrimSpace(raw))
		if low != "" && keys[low] {
			return true
		}
		if compact := compactLeadKey(raw); compact != "" && keys[compact] {
			return true
		}
	}
	return false
}

func packageFeedbackMatches(keys map[string]bool, r learning.FeedbackRecord) bool {
	fields := []string{r.Lead, r.Target, r.Input, r.Oracle, r.OracleResult, r.Artifact, r.MemoryWrite}
	for _, raw := range fields {
		low := strings.ToLower(strings.TrimSpace(raw))
		if low != "" && keys[low] {
			return true
		}
		if compact := compactLeadKey(raw); compact != "" && keys[compact] {
			return true
		}
	}
	// Legacy packages may lack a structured manifest, so retain a narrow fallback over
	// stable identity fields only. Artifact/evidence/next-action prose contains generic
	// runtime vocabulary and must never make an unrelated package suppress a live lead.
	return bountyTextOverlaps(keys, strings.Join(fields[:3], " "))
}

func packageFeedbackSuppresses(r learning.FeedbackRecord) bool {
	outcome := strings.ToLower(strings.TrimSpace(r.Outcome))
	failure := strings.ToLower(strings.TrimSpace(r.FailureClass))
	next := strings.ToLower(strings.TrimSpace(r.NextAction))
	text := strings.ToLower(strings.Join([]string{r.OracleResult, r.MemoryWrite}, " "))
	hardFailure := containsAny(failure, "no-distinct-victim", "reachability-wall", "self-boundary", "target-flag-provenance")
	chainOnly := containsAny(text, "do not package", "chain-only", "chain component", "metadata/path/history", "reject-before-triage")
	if containsAny(next, "suppress") && (hardFailure || chainOnly || containsAny(outcome, "rejected", "hold", "invalid")) {
		return true
	}
	return hardFailure && containsAny(outcome, "rejected", "hold", "invalid")
}

func yieldNextFromBountyIntel(opts yieldNextOptions) []yieldNextItem {
	manifest, err := intelligence.LoadResearchIntel(researchIntelManifestPath())
	if err != nil {
		return nil
	}
	state, err := intelligence.LoadResearchIntelState(researchIntelStatePath())
	if err != nil {
		return nil
	}
	rewards, err := loadAppleBountyRewards(appleBountyRewardsPath())
	if err != nil {
		return nil
	}
	rows := rankBountyLeads(manifest.Cues, rewards, state, opts.MinReward, bountyIntelCandidateLimit(opts))
	cuesByID := map[string]intelligence.ResearchIntelCue{}
	for _, cue := range manifest.Cues {
		cuesByID[cue.ID] = cue
	}
	transientInfraUnlocked := highRewardBountyTransientInfraRetryUnlocked()
	bountyFeedback := opts.bountyFeedback
	if len(bountyFeedback) == 0 {
		bountyFeedback = opts.feedback
	}
	bountyOutcomes := opts.bountyOutcomes
	if len(bountyOutcomes) == 0 {
		bountyOutcomes = opts.outcomes
	}
	bountyAttempts := newBountyAttemptIndex(bountyFeedback, bountyOutcomes, learning.CurrentBuild())
	items := make([]yieldNextItem, 0, len(rows))
	var highRewardBlockers []highRewardBountyNoProgressBlocker
	activeHighReward := 0
	for _, row := range rows {
		if bountyLeadLeaseActive(row) {
			continue
		}
		item := yieldNextItemForBountyRow(row, cuesByID[row.CueID])
		if status, note, ok := leadManifestHasNoProgressStatus(item.LeadKey); ok {
			item.Status = status
			item.StatusNote = note
			if isHighReward := highRewardBountyRow(row, item); isHighReward {
				highRewardBlockers = append(highRewardBlockers, highRewardBountyNoProgressBlocker{
					LeadKey: item.LeadKey,
					Reward:  maxInt(row.MaxRewardUSD, item.RewardCeilingUSD),
					Reason:  firstNonEmpty([]string{note}, status),
					Class:   bountyNoProgressGeneric,
				})
			}
			items = append(items, item)
			continue
		}
		if pccProvisioningCueNeedsAssetPreflight(cuesByID[row.CueID]) && !pccVREAssetPreflightReady(pccVREAssetRoot()) {
			applyPCCVREAssetPreflightGate(&item, row, cuesByID[row.CueID])
			items = append(items, item)
			continue
		}
		isHighReward := highRewardBountyRow(row, item)
		if row.MaxRewardUSD >= 1000000 && item.Kind == yieldQueueKindHighRewardLead {
			if ready, _ := researchIntelPreconditionReady(row, cuesByID[row.CueID], opts); !ready {
				applyBountyResearchIntelPreconditionGate(&item, row, cuesByID[row.CueID])
				items = append(items, item)
				continue
			}
		}
		if reason, class, ok := bountyAttempts.recentNoProgress(row, cuesByID[row.CueID]); ok {
			detail := bountyAttempts.latestBlockerDetail(row, cuesByID[row.CueID])
			item.FailureClass = detail.failureClass
			item.FailureSubtype = detail.failureSubtype
			item.NextAction = detail.nextAction
			item.BlockerClass = yieldNextBlockerClassForBountyNoProgress(class)
			if class == bountyNoProgressTransientInfraTart && highRewardBountyRow(row, item) &&
				bountyTartRetryUnlockedForLead(item.LeadKey, bountyFeedback, transientInfraUnlocked) {
				applyBountyTransientInfraTartRetry(&item, row, reason)
			} else if class == bountyNoProgressPrerequisiteMissing {
				applyBountyPrerequisiteMissingCooldown(&item, reason)
			} else if class == bountyNoProgressCurrentBuildWall {
				applyBountyCurrentBuildWallCooldown(&item, reason)
			} else {
				applyBountyNoProgressCooldown(&item, reason)
				if isHighReward {
					highRewardBlockers = append(highRewardBlockers, highRewardBountyNoProgressBlocker{
						LeadKey:        item.LeadKey,
						Reward:         maxInt(row.MaxRewardUSD, item.RewardCeilingUSD),
						Reason:         reason,
						Class:          class,
						FailureClass:   detail.failureClass,
						FailureSubtype: detail.failureSubtype,
						NextAction:     detail.nextAction,
					})
				}
			}
		}
		if isHighReward && !yieldNextNoProgressStatus(item.Status) {
			activeHighReward++
		}
		items = append(items, item)
	}
	if item, ok := yieldNextHighRewardBountyRecoveryItem(highRewardBlockers, activeHighReward); ok {
		if detail, backoff := highRewardBountyRecoveryBackoff(bountyFeedback); backoff {
			items = append(items, yieldNextHighRewardAdmissionDeltaItems(highRewardBlockers, bountyFeedback, detail)...)
			if backoffItem, ok := yieldNextHighRewardRecoveryPrerequisiteItem(highRewardBlockers, bountyFeedback, detail); ok {
				items = append(items, backoffItem)
			}
		} else {
			items = append(items, item)
		}
	}
	if item, ok := yieldNextHighRewardBoundaryRecoveryItem(highRewardBlockers, activeHighReward); ok {
		items = append(items, item)
	}
	if item, ok := yieldNextHighRewardArtifactlessRetackleItem(highRewardBlockers, bountyFeedback); ok {
		items = append(items, item)
	}
	return items
}

func yieldNextHighRewardBountyRecoveryItem(blockers []highRewardBountyNoProgressBlocker, activeHighReward int) (yieldNextItem, bool) {
	if activeHighReward > 0 || len(blockers) < 2 {
		return yieldNextItem{}, false
	}
	// Structural guard: the synthetic high-reward-recovery meta-lead must not be
	// regenerated indefinitely when its own workspace has already been closed with
	// a terminal hard-wall/rejected assessment. Without this, one long-running
	// meta-row sits at the front forever and starves variant-diff, package-repair,
	// hardware-synthesis, and finding-audit lanes. Underlying blocked bounty rows
	// still surface individually so they can be retried or retired on their own
	// merit; this only stops the shared recovery lane from monopolizing the queue.
	if info, err := learning.LeadWorkspaceForKey("high-reward-recovery:blocked-bounty"); err == nil {
		if dossier, ok := learning.LeadDossierFor(info); ok && dossier.Status == "closed" {
			reason := strings.ToLower(dossier.CloseReason)
			if strings.Contains(reason, "hard_wall:") || strings.Contains(reason, "neg") ||
				strings.Contains(reason, "rejected") || strings.Contains(reason, "no memory write") ||
				strings.Contains(reason, "duplicate target trigger") {
				return yieldNextItem{}, false
			}
		}
	}
	actionableBlocker := false
	for _, blocker := range blockers {
		if highRewardBountyRecoveryActionableBlocker(blocker) {
			actionableBlocker = true
			break
		}
	}
	if !actionableBlocker {
		return yieldNextItem{}, false
	}
	blockers = append([]highRewardBountyNoProgressBlocker(nil), blockers...)
	sort.SliceStable(blockers, func(i, j int) bool {
		if blockers[i].Reward != blockers[j].Reward {
			return blockers[i].Reward > blockers[j].Reward
		}
		if blockers[i].Class != blockers[j].Class {
			return string(blockers[i].Class) < string(blockers[j].Class)
		}
		return blockers[i].LeadKey < blockers[j].LeadKey
	})
	reasonCounts := map[string]int{}
	classCounts := map[string]int{}
	maxReward := 0
	for _, blocker := range blockers {
		maxReward = maxInt(maxReward, blocker.Reward)
		reason := strings.TrimSpace(blocker.Reason)
		if reason == "" {
			reason = "no-progress observation"
		}
		reasonCounts[reason]++
		classKey := string(blocker.Class)
		if classKey == "" {
			classKey = "generic"
		}
		classCounts[classKey]++
	}
	top := blockers[:minInt(len(blockers), 6)]
	leadBits := make([]string, 0, len(top))
	blockerBits := make([]string, 0, len(top))
	for _, blocker := range top {
		leadBits = append(leadBits, blocker.LeadKey)
		blockerBits = append(blockerBits, fmt.Sprintf("%s reward=$%d reason=%s", blocker.LeadKey, blocker.Reward, firstNonEmpty([]string{blocker.Reason}, "no-progress observation")))
	}
	lead := "high-reward-recovery:blocked-bounty"
	chosen := leadBits[0]
	if len(leadBits) == 0 {
		chosen = "none"
	}
	cheapFilter := "chosen lead is still in the listed blocked high-reward set and no newer admission delta or hard-wall observation already clears it"
	stopRule := fmt.Sprintf("paired observation names the chosen lead from %s and either advances target reach or records exact blocker/hard-wall fields", strings.Join(leadBits, ", "))
	progressMarker := fmt.Sprintf("blocked-bounty recovery state changes for %s or paired hard-wall/no-progress observation records exact blocker", compactLeadKey(chosen))
	return yieldNextItem{
		Kind:             yieldQueueKindHighRewardRecovery,
		Priority:         180 + highRewardCeilingScore(maxReward) + minInt(30, len(blockers)*3),
		LeadKey:          lead,
		RelatedLeadKeys:  leadBits,
		RewardCeilingUSD: maxReward,
		Skill:            yieldQueueKindHighRewardRecovery,
		NextCommand: fmt.Sprintf(
			"cat skills/high-reward-recovery/SKILL.md && ./bin/appleworm-mem research-intel proof-note -id %s && ./bin/appleworm-mem workspace -lead %s -fact 'blocked-bounty recovery target' && ./bin/appleworm-mem feedback action -lead %s -action-type verify -target %s -input %s -cheap-filter %s -oracle %s -expected-artifact %s -stop-rule %s -loop-kind proactive -loop-trigger feedback-row -progress-marker %s && ./bin/appleworm-mem feedback summary -n 80",
			shellQuote(chosen),
			shellQuote(chosen),
			shellQuote(lead),
			shellQuote("blocked high-reward bounty rows"),
			shellQuote(strings.Join(leadBits, ",")),
			shellQuote(cheapFilter),
			shellQuote(fmt.Sprintf("load skills/high-reward-recovery/SKILL.md and the surface skill for %s, materialize it via proof-note + workspace, run the cheap filter, and either advance to target reach or record a complete hard-wall/no-progress observation; do NOT open any surface outside these listed leads: %s", chosen, strings.Join(leadBits, ", "))),
			shellQuote(fmt.Sprintf("paired observation naming the chosen lead from %s, its blocker class, artifact path or exact hard-wall fields (primitive, target, failed step, alternate shaping, root cause)", strings.Join(leadBits, ", "))),
			shellQuote(stopRule),
			shellQuote(progressMarker),
		),
		Why: fmt.Sprintf("%d $500K+ bounty row(s) are cooled/no-progress and 0 active $500K+ bounty rows remain; blocker classes=%s reasons=%s; recover the blocker by retrying one of: %s",
			len(blockers), formatYieldCountMap(classCounts), formatYieldCountMap(reasonCounts), strings.Join(leadBits, ", ")),
		RequiredArtifact: fmt.Sprintf("paired feedback observation for high-reward-recovery:blocked-bounty that clears one top blocker and reruns one of these listed high-reward rows to target reach, or records exact hard-wall fields (primitive, target, failed step, alternate shaping, root cause) for one of: %s", strings.Join(leadBits, ", ")),
		RejectIf:         "ordinary cooled high-reward row is retried without first clearing or concretely retiring the latest no-progress blocker class, or a new surface outside the listed leads is opened",
		StopRule:         stopRule,
		LoopKind:         "proactive",
		LoopTrigger:      "feedback-row",
		ProgressMarker:   progressMarker,
		Status:           "blocked-high-reward-recovery",
		StatusNote:       fmt.Sprintf("%d blocked $500K+ row(s), max reward $%d", len(blockers), maxReward),
		Blockers:         blockerBits,
	}, true
}

func bountyIntelCandidateLimit(opts yieldNextOptions) int {
	limit := opts.Limit
	if limit <= 0 {
		limit = 10
	}
	scan := limit * 16
	if scan < 160 {
		scan = 160
	}
	if scan > 640 {
		scan = 640
	}
	return scan
}

func highRewardBountyRecoveryActionableBlocker(blocker highRewardBountyNoProgressBlocker) bool {
	switch blocker.Class {
	case bountyNoProgressTransientInfra, bountyNoProgressTransientInfraTart, bountyNoProgressGeneric:
	default:
		return false
	}
	reason := normalizeBountyAttemptState(blocker.Reason)
	if containsAny(reason, "no-distinct-victim", "self-boundary", "target-flag-provenance", "sip-artifact") {
		return false
	}
	return true
}

func yieldNextHighRewardRecoveryPrerequisiteItem(blockers []highRewardBountyNoProgressBlocker, records []learning.FeedbackRecord, backoffDetail string) (yieldNextItem, bool) {
	if len(blockers) == 0 {
		return yieldNextItem{}, false
	}
	blockers = append([]highRewardBountyNoProgressBlocker(nil), blockers...)
	sort.SliceStable(blockers, func(i, j int) bool {
		if blockers[i].Reward != blockers[j].Reward {
			return blockers[i].Reward > blockers[j].Reward
		}
		if blockers[i].Class != blockers[j].Class {
			return string(blockers[i].Class) < string(blockers[j].Class)
		}
		return blockers[i].LeadKey < blockers[j].LeadKey
	})
	maxReward := 0
	top := blockers[:minInt(len(blockers), 6)]
	leadBits := make([]string, 0, len(top))
	blockerBits := make([]string, 0, len(top))
	classCounts := map[string]int{}
	for _, blocker := range blockers {
		maxReward = maxInt(maxReward, blocker.Reward)
		classKey := string(blocker.Class)
		if classKey == "" {
			classKey = "generic"
		}
		classCounts[classKey]++
	}
	for _, blocker := range top {
		leadBits = append(leadBits, blocker.LeadKey)
		blockerBits = append(blockerBits, fmt.Sprintf("%s reward=$%d reason=%s", blocker.LeadKey, blocker.Reward, firstNonEmpty([]string{blocker.Reason}, "no-progress observation")))
	}
	lead := "high-reward-recovery:admission-delta-required"
	input := fmt.Sprintf("blocked=%s classes=%s backoff=%s", strings.Join(leadBits, ","), formatYieldCountMap(classCounts), backoffDetail)
	cheapFilter := "generic high-reward recovery is backed off and no related row has a newer typed admission delta"
	stopRule := "record one fresh admission delta for a related $500K+ row, or pair observation with typed prerequisite failure_subtype before retrying that row"
	progressMarker := "high-reward admission prerequisite state changes with new typed admission artifact or typed prerequisite blocker observation"
	item := yieldNextItem{
		Kind:            yieldQueueKindHighRewardRecovery,
		Priority:        118,
		LeadKey:         lead,
		RelatedLeadKeys: leadBits,
		Skill:           "feedback-loop-optimizer",
		NextCommand: fmt.Sprintf(
			"./bin/appleworm-mem feedback action -lead %s -action-type meta-evolve -target %s -input %s -cheap-filter %s -oracle %s -expected-artifact %s -stop-rule %s -loop-kind proactive -loop-trigger feedback-row -progress-marker %s && %s",
			shellQuote(lead),
			shellQuote("high-reward recovery admission prerequisites"),
			shellQuote(input),
			shellQuote(cheapFilter),
			shellQuote("produce one new admission delta before retrying a listed high-reward row: owned peer/session connected, valid signing/profile, retained victim candidate, build-bump diff, or new mediator artifact; otherwise record typed blocker and let other queues run"),
			shellQuote("artifact proving a fresh admission delta exists, or paired observation with typed failure_subtype explaining which prerequisite is absent"),
			shellQuote(stopRule),
			shellQuote(progressMarker),
			yieldNextNestedFetchCommand(),
		),
		Why:              fmt.Sprintf("generic high-reward recovery is saturated by recent structured non-progress observations (%s); require an admission delta before retrying ordinary high-reward rows", backoffDetail),
		RequiredArtifact: "new prerequisite/admission delta for one related $500K+ row: connected owned peer/session, valid signing/profile, retained candidate corpus, build-bump diff, or new mediator artifact; no target trigger without that delta",
		RejectIf:         "ordinary high-reward row is retried while latest recovery observations still have no typed admission delta or only repeat suppress/retry-later",
		StopRule:         stopRule,
		LoopKind:         "proactive",
		LoopTrigger:      "feedback-row",
		ProgressMarker:   progressMarker,
		Status:           "admission-delta-required",
		StatusNote:       fmt.Sprintf("%d blocked $500K+ row(s), generic recovery backed off, max reward $%d", len(blockers), maxReward),
		Blockers:         blockerBits,
	}
	if note, recent := recentHighRewardAdmissionService(records, lead); recent {
		item.Priority -= 48
		item.Status = "cooldown"
		item.StatusNote = note
		item.Why = note + "; rotate to another high-reward admission/conversion row before rerunning aggregate prerequisite inventory. " + item.Why
	}
	return item, true
}

type bountyFeedbackBlockerDetail struct {
	failureClass   string
	failureSubtype string
	nextAction     string
}

func latestBountyFeedbackBlockerDetail(row bountyRankRow, cue intelligence.ResearchIntelCue, records []learning.FeedbackRecord) bountyFeedbackBlockerDetail {
	keys := bountyLeadIdentitySet(row, cue)
	if len(keys) == 0 {
		return bountyFeedbackBlockerDetail{}
	}
	for i := len(records) - 1; i >= 0; i-- {
		r := records[i]
		if strings.ToLower(strings.TrimSpace(r.Kind)) != "observation" {
			continue
		}
		if !bountyFeedbackMatches(keys, r) || bountyFeedbackWatchdogOnlyNoOutcome(r) {
			continue
		}
		outcome := strings.ToLower(strings.TrimSpace(r.Outcome))
		failure := strings.ToLower(strings.TrimSpace(r.FailureClass))
		next := strings.ToLower(strings.TrimSpace(r.NextAction))
		if bountyFeedbackAttemptDisposition(outcome, failure, next) != bountyAttemptNoProgress {
			continue
		}
		return bountyFeedbackBlockerDetail{
			failureClass:   normalizeBountyAttemptState(r.FailureClass),
			failureSubtype: normalizeBountyAttemptState(r.FailureSubtype),
			nextAction:     normalizeBountyAttemptState(r.NextAction),
		}
	}
	return bountyFeedbackBlockerDetail{}
}

type highRewardAdmissionDeltaCategory string

const (
	highRewardAdmissionPeerSession     highRewardAdmissionDeltaCategory = "owned-peer-session"
	highRewardAdmissionSigningProfile  highRewardAdmissionDeltaCategory = "signing-profile"
	highRewardAdmissionVictimCandidate highRewardAdmissionDeltaCategory = "victim-candidate"
	highRewardAdmissionBuildOrMediator highRewardAdmissionDeltaCategory = "build-or-mediator"
)

func yieldNextHighRewardAdmissionDeltaItems(blockers []highRewardBountyNoProgressBlocker, records []learning.FeedbackRecord, backoffDetail string) []yieldNextItem {
	counts := highRewardAdmissionDeltaCategoryCounts(blockers, records)
	order := []highRewardAdmissionDeltaCategory{
		highRewardAdmissionPeerSession,
		highRewardAdmissionSigningProfile,
		highRewardAdmissionVictimCandidate,
		highRewardAdmissionBuildOrMediator,
	}
	var items []yieldNextItem
	for _, category := range order {
		count := counts[category]
		if count <= 0 {
			continue
		}
		if item, ok := yieldNextHighRewardAdmissionDeltaItem(category, count, backoffDetail); ok {
			if note, recent := recentHighRewardAdmissionService(records, item.LeadKey); recent {
				item.Priority -= 48
				item.Status = "cooldown"
				item.StatusNote = note
				item.Why = note + "; rotate to another high-reward admission/conversion row before retrying this prerequisite. " + item.Why
			}
			items = append(items, item)
		}
	}
	return items
}

func recentHighRewardAdmissionService(records []learning.FeedbackRecord, lead string) (string, bool) {
	want := strings.TrimPrefix(strings.TrimSpace(lead), "yield:")
	if want == "" {
		return "", false
	}
	for i := len(records) - 1; i >= 0; i-- {
		r := records[i]
		if strings.ToLower(strings.TrimSpace(r.Kind)) != "observation" {
			continue
		}
		got := strings.TrimPrefix(strings.TrimSpace(r.Lead), "yield:")
		if !strings.EqualFold(got, want) || bountyFeedbackWatchdogOnlyNoOutcome(r) {
			continue
		}
		parts := []string{"recent admission service"}
		if outcome := normalizeBountyAttemptState(r.Outcome); outcome != "" {
			parts = append(parts, "outcome="+outcome)
		}
		if failure := normalizeBountyAttemptState(r.FailureClass); failure != "" && failure != "none" {
			parts = append(parts, "failure_class="+failure)
		}
		if subtype := normalizeBountyAttemptState(r.FailureSubtype); subtype != "" {
			parts = append(parts, "failure_subtype="+subtype)
		}
		if next := normalizeBountyAttemptState(r.NextAction); next != "" {
			parts = append(parts, "next_action="+next)
		}
		return strings.Join(parts, "; "), true
	}
	return "", false
}

func highRewardAdmissionDeltaCategoryCounts(blockers []highRewardBountyNoProgressBlocker, records []learning.FeedbackRecord) map[highRewardAdmissionDeltaCategory]int {
	counts := map[highRewardAdmissionDeltaCategory]int{}
	add := func(subtype, failure string, class bountyNoProgressClass) {
		subtype = normalizeBountyAttemptState(subtype)
		failure = normalizeBountyAttemptState(failure)
		switch subtype {
		case "signing-profile":
			counts[highRewardAdmissionSigningProfile]++
		case "hardware-absent", "producer-absent", "gui-session", "session-absent", "consumer-absent", "device-absent", "companion-absent":
			counts[highRewardAdmissionPeerSession]++
		}
		switch failure {
		case "format-gate", "no-distinct-victim", "self-boundary", "target-flag-provenance":
			counts[highRewardAdmissionVictimCandidate]++
		case "reachability-wall":
			counts[highRewardAdmissionBuildOrMediator]++
		}
		if class == bountyNoProgressCurrentBuildWall {
			counts[highRewardAdmissionBuildOrMediator]++
		}
	}
	for _, blocker := range blockers {
		add(blocker.FailureSubtype, blocker.FailureClass, blocker.Class)
	}
	seen := 0
	for i := len(records) - 1; i >= 0 && seen < 12; i-- {
		r := records[i]
		if strings.ToLower(strings.TrimSpace(r.Kind)) != "observation" {
			continue
		}
		if normalizeBountyAttemptState(strings.TrimPrefix(strings.TrimSpace(r.Lead), "yield:")) != "high-reward-recovery:blocked-bounty" {
			continue
		}
		seen++
		add(r.FailureSubtype, r.FailureClass, bountyNoProgressClassForFeedback(r.FailureClass, r.FailureSubtype))
	}
	return counts
}

func yieldNextHighRewardAdmissionDeltaItem(category highRewardAdmissionDeltaCategory, count int, backoffDetail string) (yieldNextItem, bool) {
	lead := "high-reward-recovery:" + string(category) + "-admission"
	stopRule := "scan records a typed admission artifact for this high-reward prerequisite, or pairs a typed blocker observation before the related row is retried"
	progressMarker := highRewardAdmissionProgressMarker(lead)
	switch category {
	case highRewardAdmissionPeerSession:
		return yieldNextItem{
			Kind:             yieldQueueKindHighRewardRecovery,
			Priority:         136,
			LeadKey:          lead,
			Skill:            "wireless-proximity-chain",
			NextCommand:      highRewardAdmissionPeerSessionScanCommand(lead),
			StopRule:         stopRule,
			LoopKind:         "proactive",
			LoopTrigger:      "feedback-row",
			ProgressMarker:   progressMarker,
			Why:              fmt.Sprintf("high-reward recovery has %d structured peer/session prerequisite blocker(s); acquire or refute owned local peer/session before retrying zero-click/proximity rows (%s)", count, backoffDetail),
			RequiredArtifact: "pre-target artifact with named_owned_peer_session_count>0 backed by a typed record containing exact peer-session-admission=1, owned_peer, consumer_route, artifact, and ready=1 fields whose artifact path exists; otherwise paired observation failure_subtype=session-absent/companion-absent with no target trigger",
			RejectIf:         "ordinary wireless/proximity high-reward row is retried without a fresh peer/session artifact or typed peer/session blocker observation",
			Status:           "admission-delta-acquisition",
			StatusNote:       fmt.Sprintf("%d peer/session blocker signal(s)", count),
		}, true
	case highRewardAdmissionSigningProfile:
		return yieldNextItem{
			Kind:             yieldQueueKindHighRewardRecovery,
			Priority:         134,
			LeadKey:          lead,
			Skill:            "feedback-loop-optimizer",
			NextCommand:      highRewardAdmissionSigningProfileScanCommand(lead),
			StopRule:         stopRule,
			LoopKind:         "proactive",
			LoopTrigger:      "feedback-row",
			ProgressMarker:   progressMarker,
			Why:              fmt.Sprintf("high-reward recovery has %d structured signing/profile blocker(s); a local App-Sandbox producer needs no Developer ID, so measure ad-hoc producer capability before retrying app-boundary rows (%s)", count, backoffDetail),
			RequiredArtifact: "pre-target local artifact with valid_signing_identity_count>0 or adhoc_app_sandbox_producer=1, plus the measured adhoc_app_sandbox_producer_launch and adhoc_app_sandbox_producer_launch_verdict fields; an ad-hoc capable host unblocks every local App-Sandbox producer row",
			RejectIf:         "row re-records failure_subtype=signing-profile while adhoc_app_sandbox_producer=1, claims a signing blocker without an artifact showing the ad-hoc producer probe was run, parks producer admission as transient-infra while adhoc_app_sandbox_producer_launch=1 (that is a harness defect to repair against the measured recipe, not an absent host capability), or records a signing-profile/session-absent host blocker while adhoc_app_sandbox_producer_launch_verdict is deadline or container-minted (LaunchServices accepted the request, so that is contention or a harness defect; only verdict=refused names an absent host capability)",
			Status:           "admission-delta-acquisition",
			StatusNote:       fmt.Sprintf("%d signing/profile blocker signal(s)", count),
		}, true
	case highRewardAdmissionVictimCandidate:
		return yieldNextItem{
			Kind:             yieldQueueKindHighRewardRecovery,
			Priority:         132,
			LeadKey:          lead,
			Skill:            "reachability-harness-generator",
			NextCommand:      highRewardAdmissionVictimCandidateScanCommand(lead),
			StopRule:         stopRule,
			LoopKind:         "proactive",
			LoopTrigger:      "feedback-row",
			ProgressMarker:   progressMarker,
			Why:              fmt.Sprintf("high-reward recovery has %d structured victim/candidate admission blocker(s); inventory retained candidate artifacts before retrying distinct-victim rows (%s)", count, backoffDetail),
			RequiredArtifact: "pre-target artifact with named_qualified_candidate_count>0 backed by a typed record containing exact victim-candidate-admission=1, candidate_input, victim_process, artifact, provenance, and ready=1 fields whose artifact path exists; broad candidate_count is diagnostic only",
			RejectIf:         "QuickLook/thumbnail/media high-reward row is retried without retained candidate provenance or a typed format-gate/no-distinct-victim blocker",
			Status:           "admission-delta-acquisition",
			StatusNote:       fmt.Sprintf("%d victim/candidate blocker signal(s)", count),
		}, true
	case highRewardAdmissionBuildOrMediator:
		return yieldNextItem{
			Kind:             yieldQueueKindHighRewardRecovery,
			Priority:         126,
			LeadKey:          lead,
			Skill:            "privileged-sink-gap",
			NextCommand:      highRewardAdmissionBuildOrMediatorScanCommand(lead),
			StopRule:         stopRule,
			LoopKind:         "proactive",
			LoopTrigger:      "feedback-row",
			ProgressMarker:   progressMarker,
			Why:              fmt.Sprintf("high-reward recovery has %d structured current-build/reachability blocker(s); require build bump or new Apple mediator artifact before repeating task-port/WebKit/kernel-facing rows (%s)", count, backoffDetail),
			RequiredArtifact: "pre-target artifact with build_delta=1 or named_new_mediator_count>0 backed by a typed record containing exact mediator-admission=1, apple_mediator, consumer_route, artifact, and ready=1 fields whose artifact path exists; otherwise paired reachability-wall observation naming absent delta",
			RejectIf:         "same build and only coarse mediator filename hits are retried after prior reachability-wall without a named mediator/consumer route",
			Status:           "admission-delta-acquisition",
			StatusNote:       fmt.Sprintf("%d build/mediator blocker signal(s)", count),
		}, true
	default:
		return yieldNextItem{}, false
	}
}

func highRewardAdmissionProgressMarker(lead string) string {
	return fmt.Sprintf("%s typed admission artifact or typed blocker observation changes", compactLeadKey(lead))
}

func highRewardAdmissionInventoryCommand(lead, actionIDPrefix, target, input, cheapFilter, oracle, expectedArtifact, body, successTest, successResult, wallFailureClass, wallFailureSubtype, wallResult, successMemory, wallMemory string) string {
	artifactDir := "work/leads/high-reward-recovery_admission-delta-required/evidence"
	stopRule := expectedArtifact + "; success/failure branch must pair observation before any related high-reward row is retried"
	progressMarker := highRewardAdmissionProgressMarker(lead)
	return fmt.Sprintf(
		"id=%s-$(date -u +%%Y%%m%%dT%%H%%M%%SZ); artdir=%s; art=\"$artdir/$id.txt\"; mkdir -p \"$artdir\" && ./bin/appleworm-mem feedback action -id \"$id\" -lead %s -action-type meta-evolve -target %s -input %s -cheap-filter %s -oracle %s -expected-artifact \"$art\" -stop-rule %s -loop-kind proactive -loop-trigger feedback-row -progress-marker %s && { %s; } > \"$art\" 2>&1; if %s; then ./bin/appleworm-mem feedback observation -id \"$id\" -lead %s -outcome runnable -oracle-result %s -artifact \"$art\" -failure-class none -next-action extend -memory-write %s; else ./bin/appleworm-mem feedback observation -id \"$id\" -lead %s -outcome wall -oracle-result %s -artifact \"$art\" -failure-class %s -failure-subtype %s -next-action retry-later -memory-write %s; fi",
		shellQuote(actionIDPrefix),
		shellQuote(artifactDir),
		shellQuote(lead),
		shellQuote(target),
		shellQuote(input),
		shellQuote(cheapFilter),
		shellQuote(oracle),
		shellQuote(stopRule),
		shellQuote(progressMarker),
		body,
		successTest,
		shellQuote(lead),
		shellQuote(successResult),
		shellQuote(successMemory),
		shellQuote(lead),
		shellQuote(wallResult),
		shellQuote(wallFailureClass),
		shellQuote(wallFailureSubtype),
		shellQuote(wallMemory),
	)
}

func highRewardAdmissionPeerSessionScanCommand(lead string) string {
	return highRewardAdmissionInventoryCommand(
		lead,
		"high-reward-admission-peer-session",
		"owned local peer/session prerequisite",
		"pre-target AWDL/AirDrop/Bluetooth/Continuity local readiness inventory",
		"local interface/profile inventory only; no wireless target trigger",
		"artifact shows complete typed owned peer/session record with existing evidence or records typed session/companion absence; interface state is diagnostic only",
		"local peer/session admission inventory artifact",
		"./bin/appleworm-mem admission-scan -kind peer-session",
		"grep -Eq '^named_owned_peer_session_count=[1-9][0-9]*$' \"$art\"",
		"owned peer/session admission delta found; zero-click/proximity high-reward rows may now retry",
		"transient-infra",
		"session-absent",
		"no complete owned peer/session admission record exists; local interface state is diagnostic only; target trigger withheld",
		"retry wireless/proximity row only with complete peer-session-admission record plus existing artifact",
		"keep wireless/proximity rows prerequisite-gated until owned peer/session artifact exists",
	)
}

func highRewardAdmissionSigningProfileScanCommand(lead string) string {
	return highRewardAdmissionInventoryCommand(
		lead,
		"high-reward-admission-signing-profile",
		"codesigning and provisioning prerequisite",
		"pre-target signing identity/provisioning profile inventory",
		"local security/profiles inventory only; no Apple service trigger",
		"artifact shows valid signing identity/profile or records typed signing-profile absence",
		"local signing/profile admission inventory artifact",
		"./bin/appleworm-mem admission-scan -kind signing-profile",
		"grep -Eq '^(valid_signing_identity_count=[1-9][0-9]*|adhoc_app_sandbox_producer=1)$' \"$art\" && grep -Eq '^adhoc_app_sandbox_producer_launch=[01]$' \"$art\" && grep -Eq '^adhoc_app_sandbox_producer_launch_verdict=(launched|container-minted|deadline|refused|probe-error)$' \"$art\"",
		"local producer admission present (developer identity or ad-hoc App-Sandbox capability); app-boundary high-reward rows may now retry with an ad-hoc signed producer, and adhoc_app_sandbox_producer_launch_verdict names WHY: launched/container-minted prove the sandboxed producer executed, deadline means LaunchServices accepted under contention, and only refused is an absent host capability",
		"transient-infra",
		"signing-profile",
		"neither a valid codesigning identity nor ad-hoc App-Sandbox producer capability is available; target trigger withheld",
		"build the producer ad-hoc: codesign --force --sign - --entitlements sandbox.entitlements --timestamp=none Probe.app, then launch with /usr/bin/open -g -n Probe.app and poll the marker the producer writes under $HOME (its container Data dir); no Developer ID required, never wrap the launch in verify-gate, never direct-exec the signed binary",
		"keep signing/profile rows prerequisite-gated only while the ad-hoc producer probe also fails with adhoc_app_sandbox_producer_launch_verdict=refused; once launch=1, or the verdict is deadline/container-minted, a producer that still does not run is a harness or contention defect, not a host blocker",
	)
}

func highRewardAdmissionVictimCandidateScanCommand(lead string) string {
	return highRewardAdmissionInventoryCommand(
		lead,
		"high-reward-admission-victim-candidate",
		"retained victim candidate prerequisite",
		"pre-target retained candidate/crash/provenance inventory",
		"local file inventory only; no QuickLook/thumbnail/victim trigger",
		"artifact shows named_qualified_candidate_count>0 from complete typed victim-candidate-admission record with an existing artifact; broad candidate_count is diagnostic only",
		"retained victim candidate inventory artifact",
		"./bin/appleworm-mem admission-scan -kind victim-candidate",
		"grep -Eq '^named_qualified_candidate_count=[1-9][0-9]*$' \"$art\"",
		"structured retained candidate admission delta found; distinct-victim high-reward rows may now retry",
		"reachability-wall",
		"producer-absent",
		"no structured retained candidate admission delta found; broad file count not admission; victim trigger withheld",
		"retry distinct-victim high-reward row only with complete typed victim-candidate-admission record plus existing artifact",
		"keep victim-candidate rows gated until qualified retained candidate provenance exists",
	)
}

func highRewardAdmissionBuildOrMediatorScanCommand(lead string) string {
	return highRewardAdmissionInventoryCommand(
		lead,
		"high-reward-admission-build-mediator",
		"current build or Apple mediator prerequisite",
		"pre-target build/version new mediator inventory",
		"local build/intel/work inventory only; coarse filename hits are diagnostic only",
		"artifact shows build_delta=1 or named_new_mediator_count>0 from complete typed mediator-admission=1 record with apple_mediator, consumer_route, artifact, ready=1, and admission-scan-internal artifact_path=[ -f \"$artifact_path\" ] existence check; otherwise records typed current-build reachability wall",
		"build or mediator delta inventory artifact with mediator-admission=1 apple_mediator consumer_route artifact ready fields when named_new_mediator_count>0",
		"./bin/appleworm-mem admission-scan -kind build-mediator -artdir \"$artdir\"",
		"grep -Eq '^(build_delta=1|named_new_mediator_count=[1-9][0-9]*)$' \"$art\"",
		"structured build/mediator admission delta found; current-build-walled high-reward rows may now retry",
		"reachability-wall",
		"prerequisite-missing",
		"no structured build/mediator delta found; coarse filename hits not admission; repeated target trigger withheld",
		"retry current-build-walled high-reward row only with build_delta=1 or complete typed mediator-admission record plus existing artifact",
		"keep current-build reachability rows gated until build changes or named mediator route exists",
	)
}

func highRewardAdmissionPeerSessionCommand(lead string) string {
	body := "date -u; sw_vers; ifconfig awdl0 2>/dev/null || true; system_profiler SPAirPortDataType SPBluetoothDataType 2>/dev/null || true; named_owned_peer_session_count=$(find data/intel work/leads -type f -mtime -7 ! -path '*/high-reward-recovery_admission-delta-required/*' -exec sh -c 'for f do artifact_path=$(sed -n \"s/^artifact=//p\" \"$f\" | head -1); grep -Eq \"^peer-session-admission=1$\" \"$f\" && grep -Eq \"^owned_peer=[^[:space:]]\" \"$f\" && grep -Eq \"^consumer_route=[^[:space:]]\" \"$f\" && [ -n \"$artifact_path\" ] && [ -f \"$artifact_path\" ] && grep -Eq \"^ready=1$\" \"$f\" && printf \"%s\\n\" \"$f\"; done' sh {} + 2>/dev/null | tee /tmp/appleworm-admission-owned-peer-sessions.$$ | wc -l | tr -d ' '); echo named_owned_peer_session_count=${named_owned_peer_session_count:-0}; sed -n '1,80p' /tmp/appleworm-admission-owned-peer-sessions.$$ 2>/dev/null; rm -f /tmp/appleworm-admission-owned-peer-sessions.$$"
	return highRewardAdmissionInventoryCommand(
		lead,
		"high-reward-admission-peer-session",
		"owned local peer/session prerequisite",
		"pre-target AWDL/AirDrop/Bluetooth/Continuity local readiness inventory",
		"local interface/profile inventory only; no wireless target trigger",
		"artifact shows a complete typed owned peer/session record with existing evidence or records typed session/companion absence; interface state is diagnostic only",
		"local peer/session admission inventory artifact",
		body,
		"grep -Eq '^named_owned_peer_session_count=[1-9][0-9]*$' \"$art\"",
		"structured owned peer/session admission delta found; wireless high-reward rows may now retry",
		"transient-infra",
		"session-absent",
		"no active owned local peer/session readiness found; target trigger withheld",
		"retry wireless/proximity high-reward row only with complete typed peer-session-admission record plus existing artifact",
		"keep wireless/proximity rows prerequisite-gated until owned peer/session artifact exists",
	)
}

func highRewardAdmissionSigningProfileCommand(lead string) string {
	body := "date -u; sw_vers; security find-identity -v -p codesigning 2>&1 || true; profiles list -type provisioning 2>&1 || true"
	return highRewardAdmissionInventoryCommand(
		lead,
		"high-reward-admission-signing-profile",
		"codesigning and provisioning prerequisite",
		"pre-target signing identity/provisioning profile inventory",
		"local security/profiles inventory only; no Apple service trigger",
		"artifact shows valid signing identity/profile or records typed signing-profile absence",
		"local signing/profile admission inventory artifact",
		body,
		"grep -Eq '[1-9][0-9]* valid identities found' \"$art\"",
		"valid local codesigning identity present; signing/profile admission delta may now unblock app-boundary high-reward rows",
		"transient-infra",
		"signing-profile",
		"no valid local codesigning identity found; target trigger withheld",
		"retry signing-gated high-reward row only with this pre-target admission artifact",
		"keep signing/profile rows prerequisite-gated until a valid identity/profile artifact exists",
	)
}

func highRewardAdmissionVictimCandidateCommand(lead string) string {
	body := strings.Join([]string{
		"date -u; sw_vers;",
		"candidate_count=$(find work/leads submissions -maxdepth 4 -type f \\( -name '*.ips' -o -name '*.crash' -o -name '*.heic' -o -name '*.jpg' -o -name '*.jpeg' -o -name '*.png' -o -name '*.mov' -o -name '*.webarchive' \\) -print 2>/dev/null | head -200 | tee /tmp/appleworm-admission-candidates.$$ | wc -l | tr -d ' ');",
		"echo candidate_count=${candidate_count:-0};",
		"sed -n '1,80p' /tmp/appleworm-admission-candidates.$$ 2>/dev/null;",
		": > /tmp/appleworm-admission-qualified-candidates.$$;",
		"for f in data/intel/*admission*.txt(N.m-7) data/intel/*admission*.json(N.m-7) data/intel/victim-candidate-admissions/*(N.m-7) work/leads/*/*admission*.txt(N.m-7) work/leads/*/*admission*.json(N.m-7) work/leads/*/{evidence,notes}/*admission*.txt(N.m-7) work/leads/*/{evidence,notes}/*admission*.json(N.m-7); do",
		"[[ $f == */high-reward-recovery_admission-delta-required/* ]] && continue;",
		"artifact_path=$(sed -n 's/^artifact=//p' \"$f\" | head -1);",
		"grep -Eq '^victim-candidate-admission=1$' \"$f\" && grep -Eq '^candidate_input=[^[:space:]]' \"$f\" && grep -Eq '^victim_process=[^[:space:]]' \"$f\" && grep -Eq '^provenance=[^[:space:]]' \"$f\" && [ -n \"$artifact_path\" ] && [ -f \"$artifact_path\" ] && grep -Eq '^ready=1$' \"$f\" && printf '%s\\n' \"$f\" >> /tmp/appleworm-admission-qualified-candidates.$$;",
		"done;",
		"named_qualified_candidate_count=$(wc -l < /tmp/appleworm-admission-qualified-candidates.$$ | tr -d ' ');",
		"echo named_qualified_candidate_count=${named_qualified_candidate_count:-0};",
		"sed -n '1,80p' /tmp/appleworm-admission-qualified-candidates.$$ 2>/dev/null;",
		"rm -f /tmp/appleworm-admission-candidates.$$ /tmp/appleworm-admission-qualified-candidates.$$",
	}, " ")
	return highRewardAdmissionInventoryCommand(
		lead,
		"high-reward-admission-victim-candidate",
		"retained victim candidate prerequisite",
		"pre-target retained candidate/crash/provenance inventory",
		"local file inventory only; no QuickLook/thumbnail/victim trigger",
		"artifact shows named_qualified_candidate_count>0 from a complete typed victim-candidate-admission record with an existing artifact; broad candidate_count is diagnostic only",
		"retained victim candidate inventory artifact",
		body,
		"grep -Eq '^named_qualified_candidate_count=[1-9][0-9]*$' \"$art\"",
		"structured retained candidate admission delta found; distinct-victim high-reward rows may now retry",
		"reachability-wall",
		"producer-absent",
		"no structured retained candidate admission delta found; broad file count is not admission; victim trigger withheld",
		"retry distinct-victim high-reward row only with complete typed victim-candidate-admission record plus existing artifact",
		"keep victim-candidate rows gated until qualified retained candidate provenance exists",
	)
}

func highRewardAdmissionBuildOrMediatorCommand(lead string) string {
	body := "date -u; sw_vers; git rev-parse --short=12 HEAD; current_build=$(sw_vers -buildVersion 2>/dev/null || true); echo current_build=${current_build:-unknown}; prior_build=$(find \"$artdir\" -type f -name 'high-reward-admission-*.txt' ! -name \"$id.txt\" -exec awk -F= '/^(current_)?build=/{print $2}' {} + 2>/dev/null | tail -1); [ -n \"$prior_build\" ] || prior_build=\"$current_build\"; echo prior_build=${prior_build:-unknown}; if [ -n \"$current_build\" ] && [ -n \"$prior_build\" ] && [ \"$current_build\" != \"$prior_build\" ]; then echo build_delta=1; else echo build_delta=0; fi; named_new_mediator_count=$(find data/intel work/leads -type f -mtime -7 ! -path '*/high-reward-recovery_admission-delta-required/*' -exec sh -c 'for f do artifact_path=$(sed -n \"s/^artifact=//p\" \"$f\" | head -1); grep -Eq \"^mediator-admission=1$\" \"$f\" && grep -Eq \"^apple_mediator=[^[:space:]]\" \"$f\" && grep -Eq \"^consumer_route=[^[:space:]]\" \"$f\" && [ -n \"$artifact_path\" ] && [ -f \"$artifact_path\" ] && grep -Eq \"^ready=1$\" \"$f\" && printf \"%s\\n\" \"$f\"; done' sh {} + 2>/dev/null | tee /tmp/appleworm-admission-named-mediators.$$ | wc -l | tr -d ' '); echo named_new_mediator_count=${named_new_mediator_count:-0}; sed -n '1,80p' /tmp/appleworm-admission-named-mediators.$$ 2>/dev/null; coarse_mediator_count=$(find data/intel work/leads -type f \\( -iname '*mediator*' -o -iname '*entitlement*' -o -iname '*task-port*' -o -iname '*gpu*' \\) -mtime -3 2>/dev/null | tee /tmp/appleworm-admission-coarse-mediators.$$ | wc -l | tr -d ' '); echo coarse_mediator_count=${coarse_mediator_count:-0}; sed -n '1,40p' /tmp/appleworm-admission-coarse-mediators.$$ 2>/dev/null; rm -f /tmp/appleworm-admission-named-mediators.$$ /tmp/appleworm-admission-coarse-mediators.$$"
	return highRewardAdmissionInventoryCommand(
		lead,
		"high-reward-admission-build-mediator",
		"current build or Apple mediator prerequisite",
		"pre-target build/version and new mediator inventory",
		"local build/intel/work inventory only; coarse filename hits are diagnostic only",
		"artifact shows build_delta=1 or named_new_mediator_count>0 from a complete typed mediator-admission record with an existing artifact; otherwise records typed current-build reachability wall",
		"build or mediator delta inventory artifact",
		body,
		"grep -Eq '^(build_delta=1|named_new_mediator_count=[1-9][0-9]*)$' \"$art\"",
		"structured build/mediator admission delta found; current-build-walled high-reward rows may now retry",
		"reachability-wall",
		"prerequisite-missing",
		"no structured build/mediator delta found; coarse filename hits are not admission; repeated target trigger withheld",
		"retry current-build-walled high-reward row only with build_delta=1 or complete typed mediator-admission record plus existing artifact",
		"keep current-build reachability rows gated until build changes or named mediator route exists",
	)
}

func highRewardBountyRecoveryBackoff(records []learning.FeedbackRecord) (string, bool) {
	const lead = "high-reward-recovery:blocked-bounty"
	const maxRecent = 6
	total := 0
	nonProgress := 0
	deferCount := 0
	failureCounts := map[string]int{}
	subtypeCounts := map[string]int{}
	nextCounts := map[string]int{}
	for i := len(records) - 1; i >= 0 && total < maxRecent; i-- {
		r := records[i]
		if strings.ToLower(strings.TrimSpace(r.Kind)) != "observation" {
			continue
		}
		if normalizeBountyAttemptState(strings.TrimPrefix(strings.TrimSpace(r.Lead), "yield:")) != lead {
			continue
		}
		total++
		outcome := normalizeBountyAttemptState(r.Outcome)
		failure := normalizeBountyAttemptState(r.FailureClass)
		next := normalizeBountyAttemptState(r.NextAction)
		artifact := strings.TrimSpace(r.Artifact)
		if failure == "none" && artifact != "" && normalizeBountyAttemptState(artifact) != "none" && bountyFeedbackProgressOutcome(outcome) {
			return "", false
		}
		if failure == "" {
			failure = "(missing)"
		}
		if next == "" {
			next = "(missing)"
		}
		failureCounts[failure]++
		nextCounts[next]++
		if subtype := normalizeBountyAttemptState(r.FailureSubtype); subtype != "" {
			subtypeCounts[subtype]++
		}
		if failure != "none" {
			nonProgress++
		}
		switch next {
		case "suppress", "retry-later", "pivot":
			deferCount++
		}
	}
	if total < 3 || nonProgress < 3 || deferCount < 3 {
		return "", false
	}
	parts := []string{
		fmt.Sprintf("recent=%d", total),
		fmt.Sprintf("non_progress=%d", nonProgress),
		fmt.Sprintf("deferred=%d", deferCount),
		"failure_class=" + formatYieldCountMap(failureCounts),
		"next_action=" + formatYieldCountMap(nextCounts),
	}
	if len(subtypeCounts) > 0 {
		parts = append(parts, "failure_subtype="+formatYieldCountMap(subtypeCounts))
	}
	return strings.Join(parts, "; "), true
}

func yieldNextHighRewardArtifactlessRetackleItem(blockers []highRewardBountyNoProgressBlocker, records []learning.FeedbackRecord) (yieldNextItem, bool) {
	var retackle []highRewardBountyNoProgressBlocker
	for _, blocker := range blockers {
		if blocker.Class == bountyNoProgressArtifactlessTerminal {
			retackle = append(retackle, blocker)
		}
	}
	if len(retackle) == 0 {
		return yieldNextItem{}, false
	}
	sort.SliceStable(retackle, func(i, j int) bool {
		if retackle[i].Reward != retackle[j].Reward {
			return retackle[i].Reward > retackle[j].Reward
		}
		return retackle[i].LeadKey < retackle[j].LeadKey
	})
	maxReward := 0
	top := retackle[:minInt(len(retackle), 6)]
	leadBits := make([]string, 0, len(top))
	blockerBits := make([]string, 0, len(top))
	for _, blocker := range top {
		maxReward = maxInt(maxReward, blocker.Reward)
		leadBits = append(leadBits, blocker.LeadKey)
		blockerBits = append(blockerBits, fmt.Sprintf("%s reward=$%d reason=%s", blocker.LeadKey, blocker.Reward, firstNonEmpty([]string{blocker.Reason}, "artifactless terminal observation")))
	}
	primary := leadBits[0]
	lead := "high-reward-retackle:artifactless-terminal:" + compactLeadKey(primary)
	if leadAwaitingResourceDeltaForStage(lead, yieldQueueKindHighRewardRetackle, records) {
		return yieldNextItem{}, false
	}
	return yieldNextItem{
		Kind:             yieldQueueKindHighRewardRetackle,
		Priority:         88,
		LeadKey:          lead,
		RelatedLeadKeys:  leadBits,
		RewardCeilingUSD: maxReward,
		Skill:            "reachability-harness-generator",
		NextCommand: fmt.Sprintf(
			"./bin/appleworm-mem workspace -search %s && ./bin/appleworm-mem lease -key %s -surface %s -strategy bounty-artifactless-terminal-retackle -class high-reward-artifact-gap -method runtime-trace -location %s",
			shellQuote(primary),
			shellQuote(primary),
			shellQuote("high-reward artifactless terminal retackle"),
			shellQuote("stock Apple victim boundary"),
		),
		Why:              fmt.Sprintf("%d $500K+ bounty row(s) were terminal-moved without a durable artifact; retackle %s with one concrete stock-target experiment before accepting the wall", len(retackle), primary),
		RequiredArtifact: "for the first related_lead_keys entry, one concrete stock Apple victim/boundary experiment artifact path: runnable payload, victim-side crash/log/readback, or a hard_wall observation with primitive, target, failed step, alternate shaping, and root cause; workspace search alone is not sufficient",
		RejectIf:         "related high-reward lead is marked wall/rejected/hold/pivot again with artifact NONE or without complete hard-wall fields",
		Status:           "retackle-artifact-gap",
		StatusNote:       fmt.Sprintf("%d artifactless terminal $500K+ blocker(s), max reward $%d", len(retackle), maxReward),
		Blockers:         blockerBits,
	}, true
}

func yieldNextHighRewardBoundaryRecoveryItem(blockers []highRewardBountyNoProgressBlocker, activeHighReward int) (yieldNextItem, bool) {
	if activeHighReward > 0 {
		return yieldNextItem{}, false
	}
	victimBlockers := make([]highRewardBountyNoProgressBlocker, 0, len(blockers))
	for _, blocker := range blockers {
		if blocker.Class == bountyNoProgressDistinctVictim {
			victimBlockers = append(victimBlockers, blocker)
		}
	}
	if len(victimBlockers) < 2 {
		return yieldNextItem{}, false
	}
	sort.SliceStable(victimBlockers, func(i, j int) bool {
		if victimBlockers[i].Reward != victimBlockers[j].Reward {
			return victimBlockers[i].Reward > victimBlockers[j].Reward
		}
		return victimBlockers[i].LeadKey < victimBlockers[j].LeadKey
	})
	reasonCounts := map[string]int{}
	maxReward := 0
	for _, blocker := range victimBlockers {
		maxReward = maxInt(maxReward, blocker.Reward)
		reason := strings.TrimSpace(blocker.Reason)
		if reason == "" {
			reason = "no-distinct-victim observation"
		}
		reasonCounts[reason]++
	}
	top := victimBlockers[:minInt(len(victimBlockers), 6)]
	leadBits := make([]string, 0, len(top))
	blockerBits := make([]string, 0, len(top))
	for _, blocker := range top {
		leadBits = append(leadBits, blocker.LeadKey)
		blockerBits = append(blockerBits, fmt.Sprintf("%s reward=$%d reason=%s", blocker.LeadKey, blocker.Reward, firstNonEmpty([]string{blocker.Reason}, "no-distinct-victim observation")))
	}
	lead := "high-reward-boundary-recovery:distinct-victim"
	cheapFilter := "selected related row still lacks distinct Apple victim proof and no newer Gate-0 artifact already satisfies it"
	stopRule := "record SIP-on distinct Apple victim/consumer artifact for one listed lead, or pair hard-wall observation with primitive, target, failed conversion step, alternate shaping, and root cause"
	progressMarker := "distinct-victim recovery state changes with SIP-on victim artifact or paired delivery-boundary hard-wall observation"
	return yieldNextItem{
		Kind:             "high-reward-boundary-recovery",
		Priority:         190 + highRewardCeilingScore(maxReward) + minInt(24, len(victimBlockers)*2),
		LeadKey:          lead,
		RelatedLeadKeys:  leadBits,
		RewardCeilingUSD: maxReward,
		Skill:            "victim-boundary-conversion",
		NextCommand: fmt.Sprintf(
			"./bin/appleworm-mem feedback action -lead %s -action-type verify -target %s -input %s -cheap-filter %s -oracle %s -expected-artifact %s -stop-rule %s -loop-kind proactive -loop-trigger feedback-row -progress-marker %s && %s",
			shellQuote(lead),
			shellQuote("distinct Apple victim boundary proof for blocked high-reward rows"),
			shellQuote(strings.Join(leadBits, ",")),
			shellQuote(cheapFilter),
			shellQuote("produce one SIP-on victim/consumer artifact for a listed lead, or record exact delivery-boundary hard-wall fields"),
			shellQuote("IPS/log/readback where procName is not the harness and attacker input crosses a real delivery or privilege boundary"),
			shellQuote(stopRule),
			shellQuote(progressMarker),
			yieldNextNestedFetchCommand(),
		),
		Why: fmt.Sprintf("%d $500K+ bounty row(s) are blocked by victim-boundary/provenance failures and 0 active $500K+ bounty rows remain; reasons=%s; build the real Apple victim lane before retrying public-intel leads",
			len(victimBlockers), formatYieldCountMap(reasonCounts)),
		RequiredArtifact: "SIP-on distinct Apple victim/consumer artifact: procName is not the harness; attacker input crosses a real delivery or privilege boundary; artifact is crash IPS, privileged log, side-effect readback, or exact hard-wall fields naming primitive, target, failed conversion step, alternate shaping, and root cause",
		RejectIf:         "same-process harness, fake object/context, SIP-disabled run, or library self-corruption is treated as high-payout proof",
		StopRule:         stopRule,
		LoopKind:         "proactive",
		LoopTrigger:      "feedback-row",
		ProgressMarker:   progressMarker,
		Status:           "blocked-victim-boundary-recovery",
		StatusNote:       fmt.Sprintf("%d victim-boundary blocked $500K+ row(s), max reward $%d", len(victimBlockers), maxReward),
		Blockers:         blockerBits,
	}, true
}

func formatYieldCountMap(counts map[string]int) string {
	if len(counts) == 0 {
		return "none"
	}
	keys := make([]string, 0, len(counts))
	for key := range counts {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, key := range keys {
		parts = append(parts, fmt.Sprintf("%s=%d", key, counts[key]))
	}
	return strings.Join(parts, ",")
}

func yieldNextFromApprovedResearchScouts(opts yieldNextOptions) []yieldNextItem {
	manifest, err := intelligence.LoadResearchIntel(researchIntelManifestPath())
	if err != nil {
		return nil
	}
	state, err := intelligence.LoadResearchIntelState(researchIntelStatePath())
	if err != nil {
		return nil
	}
	ledger, err := intelligence.LoadResearchIntelRefreshLedger(researchIntelRefreshLedgerPath())
	if err != nil {
		return nil
	}
	approved := map[string]bool{}
	for _, row := range ledger.Entries {
		if !row.HumanApproved {
			continue
		}
		for _, id := range row.ExtractedCues {
			id = strings.TrimSpace(id)
			if id != "" {
				approved[id] = true
			}
		}
	}
	rewarded := map[string]bool{}
	if rewards, err := loadAppleBountyRewards(appleBountyRewardsPath()); err == nil {
		for _, row := range rankBountyLeads(manifest.Cues, rewards, state, opts.MinReward, 0) {
			rewarded[row.CueID] = true
		}
	}
	cues := append([]intelligence.ResearchIntelCue(nil), manifest.Cues...)
	sort.SliceStable(cues, func(i, j int) bool {
		if cues[i].Priority != cues[j].Priority {
			return cues[i].Priority > cues[j].Priority
		}
		return cues[i].ID < cues[j].ID
	})
	findingLeadKeys := confirmedFindingLeadKeysForYieldNext()
	var items []yieldNextItem
	for _, cue := range cues {
		id := strings.TrimSpace(cue.ID)
		leadKey := cue.LeadKey()
		// Operator-seeded cues are admitted by provenance: the operator's seed IS the approval,
		// so they do not need a human-approved refresh-ledger row the way feed cues do.
		operatorSeeded := intelligence.ResearchIntelCueOperatorSeeded(cue)
		if id == "" || (!approved[id] && !operatorSeeded) || rewarded[id] || findingLeadKeys[strings.ToLower(strings.TrimSpace(leadKey))] || cue.Priority < 90 || !researchIntelScoutStatusActive(cue.EffectiveStatus(state)) || !researchIntelCueIsBountyTarget(cue) {
			continue
		}
		if canonicalLeadWorkspaceClosed(leadKey) {
			continue
		}
		row := bountyRankRow{
			LeadKey: leadKey,
			CueID:   id,
			Title:   cue.Title,
		}
		if bountyLeadLeaseActive(row) {
			continue
		}
		// Feed scout rows rank at a flat 72 (unclassified by the reward model). An operator-seeded
		// cue is confirmed-live, tier-assigned knowledge, so rank it by its own priority: a Tier-A/B
		// memory lead must outrank feed scout noise, not sit beneath it.
		scoutPriority := 72
		scoutWhy := "approved high-priority research cue has no concrete bounty reward row yet; run one bounded scout: " + firstNonEmpty([]string{strings.TrimSpace(cue.Title), strings.TrimSpace(cue.Primitive)}, id)
		scoutStatusNote := "approved high-priority cue not classified by reward model; scout must bind to concrete target or retire measured no-help"
		if operatorSeeded {
			scoutPriority = int(cue.Priority)
			scoutWhy = "operator-seeded confirmed-live lead (provenance in cue notes); drive it to a Gate-0 artifact: " + firstNonEmpty([]string{strings.TrimSpace(cue.Title), strings.TrimSpace(cue.Primitive)}, id)
			scoutStatusNote = "operator-seeded manual lead admitted by provenance; bind a distinct-victim Gate-0 artifact or record a measured dead-end"
		}
		// Auto-harness bridge: a staged, ready-to-run harness command (compiled binary + verify-vm
		// invocation) is RUN after the lease instead of asking the hunter to rebuild it — the
		// operator/RE -> execution loop (srvsvc DCE-RPC case, 2026-10-16).
		nextCmd := fmt.Sprintf("./bin/appleworm-mem research-intel proof-note -id %s && ./bin/appleworm-mem lease -key %s -surface %s -strategy research-scout -class %s -method %s -location %s", shellQuote(id), shellQuote(cue.LeadKey()), shellQuote(cue.Component), shellQuote(researchCueCoverageClass(cue)), shellQuote(researchIntelMethod(cue)), shellQuote(cue.Component))
		if hc := strings.TrimSpace(cue.HarnessCmd); hc != "" {
			nextCmd = nextCmd + " && " + hc
			scoutStatusNote = "staged harness available; lease then RUN it (verify-vm) — do not rebuild"
		}
		item := yieldNextItem{
			Kind:             "new-surface-scout",
			Priority:         scoutPriority,
			LeadKey:          cue.LeadKey(),
			CueID:            id,
			Skill:            bountySkillForCue(row, cue),
			NextCommand:      nextCmd,
			Why:              scoutWhy,
			RequiredArtifact: "one-cycle scout: denied baseline, concrete Apple service/consumer target list, and either " + firstNonEmpty([]string{strings.TrimSpace(cue.ArtifactRequirement)}, "measured no-help reason explaining why this cue should be retired"),
			RejectIf:         "generic brainstorming or service enumeration runs without sandbox denied baseline, reachable Apple target identity, and paired feedback action/observation",
			Status:           "unmatched-bounty-scout",
			StatusNote:       scoutStatusNote,
		}
		if status, note, ok := leadManifestHasNoProgressStatus(leadKey); ok {
			item.Status = status
			item.StatusNote = note
		} else if class := researchCueCoverageClass(cue); learning.AdmissibleCoverageClass(class) != class {
			// A canonical lead-manifest lifecycle status (cooled/closed no-progress) outranks the
			// invalid-class hold; only open scouts are re-typed to the invalid-class blocker.
			item.Status = "hold"
			item.BlockerClass = "invalid-class"
			item.BlockerReason = "research cue has no admissible coverage class"
			item.NextAction = "modify"
			item.NextCommand = fmt.Sprintf("./bin/appleworm-mem research-intel proof-note -id %s", shellQuote(id))
		}
		items = append(items, item)
	}
	return items
}

func confirmedFindingLeadKeysForYieldNext() map[string]bool {
	out := map[string]bool{}
	for _, finding := range learning.ConfirmedFindings() {
		leadKey := strings.ToLower(strings.TrimSpace(finding.Lead))
		if leadKey != "" {
			out[leadKey] = true
		}
	}
	return out
}

func researchIntelScoutStatusActive(status string) bool {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "deferred", "dead", "covered":
		return false
	default:
		return true
	}
}

func applyBountyTransientInfraTartRetry(item *yieldNextItem, row bountyRankRow, reason string) {
	item.Priority = maxInt(item.Priority, highRewardBountyTransientInfraRetryPriority(row, *item))
	item.Why = fmt.Sprintf("%s; recent %s was blocked by transient lab infra; host-exact SIP-on/off Tart bases now protected, retry with stock verify-vm artifact", item.Why, reason)
}

// bountyTartRetryUnlockedForLead keeps the global Tart-capability probe from
// laundering an exact historical-build blocker into an executable retry. The
// current host's SIP-on/off bases prove only that Tart works in general; a lead
// parked on a missing historical victim stays parked until a newer structured
// tart-vm resource_delta proves that resource class changed.
func bountyTartRetryUnlockedForLead(leadKey string, records []learning.FeedbackRecord, globalUnlocked bool) bool {
	return globalUnlocked && !leadAwaitingResourceDelta(leadKey, records)
}

func applyBountyNoProgressCooldown(item *yieldNextItem, reason string) {
	item.Priority -= 45
	item.Status = "cooled-no-progress"
	item.StatusNote = reason
	item.Why = fmt.Sprintf("%s; recent %s already tried this public-intel lead, rotate to another lane unless new artifact/method", item.Why, reason)
}

func applyBountyPrerequisiteMissingCooldown(item *yieldNextItem, reason string) {
	item.Priority -= 120
	item.Status = "prerequisite-gated"
	item.StatusNote = reason
	item.HardwareGated = true
	item.Why = fmt.Sprintf("%s; recent %s is missing required external hardware/producer, retry only after structured availability changes or a new local-loopback/producer method is evidenced", item.Why, reason)
	item.RequiredArtifact = fmt.Sprintf("%s; re-entry prerequisite: structured hardware/producer availability marker or new trigger method that does not require the absent target", item.RequiredArtifact)
	item.RejectIf = fmt.Sprintf("re-enters same hardware/prerequisite wall without structured availability or new producer evidence; %s", item.RejectIf)
}

func applyBountyCurrentBuildWallCooldown(item *yieldNextItem, reason string) {
	item.Priority -= 90
	item.Status = "build-frozen-wall"
	item.StatusNote = reason
	item.Why = fmt.Sprintf("%s; current build has a paired reachability-wall result (%s), retry only after build change or a new concrete method/mediator", item.Why, reason)
	item.RequiredArtifact = fmt.Sprintf("%s; re-entry prerequisite: current build differs from the paired wall or a new concrete method/mediator is evidenced before repeating this lane", item.RequiredArtifact)
	item.RejectIf = fmt.Sprintf("re-enters same current-build reachability wall without build change or new method/mediator evidence; %s", item.RejectIf)
}

func applyBountyResearchIntelPreconditionGate(item *yieldNextItem, row bountyRankRow, cue intelligence.ResearchIntelCue) {
	item.Kind = "research-intel-precondition"
	// Scale with the gated bounty so $1M+ rows compete with chain-upgrade/conversion-pressure
	// instead of being buried behind stale-stage rows. Flat 45 caused recurring starvation.
	item.Priority = minInt(180, 60+rewardPriority(row.MaxRewardUSD)+tierPriority(row.BountyTier))
	item.Status = "precondition-missing"
	item.StatusNote = fmt.Sprintf("$%d public-intel row gated until a runtime precondition exists", row.MaxRewardUSD)
	component := firstNonEmpty([]string{strings.TrimSpace(row.Component), strings.TrimSpace(cue.Component)}, "unknown")
	// apple-cves matrix has no component filter and diff requires explicit old/new
	// inputs. Keep the generated command executable, then print the structured cue
	// component so the bounded review can correlate supported matrix output without
	// inventing CLI flags or silently skipping an rc=0 JSON null result.
	item.NextCommand = fmt.Sprintf("./bin/appleworm-mem apple-cves matrix -product all -status deferred -json -n 24 && ./bin/appleworm-mem apple-cves matrix -product all -status needs-diff -json -n 24 && printf 'component_context=%%s\\n' %s",
		shellQuote(component))
	item.RequiredArtifact = "one of: (1) Apple CVE diff cache or triage-ready row for this component, (2) promoted artifact/crash in feedback corpus with runnable/flagged/leaked outcome and failure-class=none, or (3) component build-diff evidence"
	item.RejectIf = "public-intel $1M+ row is hunted before a CVE diff cache, promoted artifact, or component build-diff exists"
	item.Why = fmt.Sprintf("%s; gated to bounded diff/RE because no runtime precondition is satisfied yet", item.Why)
}

func applyPCCVREAssetPreflightGate(item *yieldNextItem, row bountyRankRow, cue intelligence.ResearchIntelCue) {
	lead := firstNonEmpty([]string{row.LeadKey, cue.LeadKey(), "research-intel-pcc-darwin-init-cryptex-provisioning-path-traversal"}, "research-intel-pcc-darwin-init-cryptex-provisioning-path-traversal")
	root := filepath.ToSlash(pccVREAssetRoot())
	artifact := filepath.ToSlash(filepath.Join(root, "pcc_asset_preflight.txt"))
	manifest := filepath.ToSlash(filepath.Join(root, "manifest.json"))
	item.Kind = "pcc-asset-preflight"
	item.Priority = maxInt(item.Priority, 188)
	item.Status = "asset-cache-missing"
	item.StatusNote = "PCC affected/fixed VRE image cache missing"
	item.Skill = "pcc-service-safety"
	item.NextCommand = pccVREAssetPreflightNextCommand(lead, cue.ID, artifact, manifest)
	item.RequiredArtifact = "PCC VRE affected/fixed asset cache manifest with releases 37684/5E290.2 and 42442/5E290.3 or newer exact pair, including OS/PCS/HOST_TOOLS/DEBUG_SHELL hashes, sizes, and a saved ipsw release-info transcript; after cache exists, Gate-0 still requires darwin-init clean boot/service start plus a distinct Apple consumer side effect such as splunkloggingd telemetry; raw file write alone is HOLD"
	item.RejectIf = "PCC provisioning lead is leased before affected/fixed PCC VRE images are downloaded, hashed, and recorded in work/pcc-vre-assets/manifest.json"
	item.Why = fmt.Sprintf("%s; user-confirmed miss: PCC/VRE firmware images were never ingested/downloaded, so cache the affected/fixed darwin-init/cryptex bytes before hunting provisioning variants", item.Why)
}

func pccVREAssetPreflightNextCommand(lead, cueID, artifact, manifest string) string {
	if strings.TrimSpace(cueID) == "" {
		cueID = "pcc-darwin-init-cryptex-provisioning-path-traversal"
	}
	target := "PCC VRE affected/fixed image cache"
	input := "scripts/pcc-vre-asset-preflight.sh 37684 42442"
	oracle := "download and hash PCC VRE affected/fixed release assets; manifest includes OS/PCS/HOST_TOOLS/DEBUG_SHELL"
	stopRule := "manifest exists with affected/fixed PCC VRE hashes and paired observation records artifact_sha256; otherwise retry-later with typed pcc-asset-download blocker"
	return fmt.Sprintf(
		"id=pcc-vre-assets-$(date -u +%%Y%%m%%dT%%H%%M%%SZ); art=%s; manifest=%s; prov=\"source_rev=$(git rev-parse HEAD 2>/dev/null || echo UNKNOWN);target_build=PCC-5E290.2-to-5E290.3;input_sha256=NONE\"; ./bin/appleworm-mem feedback action -id \"$id\" -lead %s -action-type verify -target %s -input %s -cheap-filter %s -oracle %s -expected-artifact \"$manifest\" -stop-rule %s -provenance \"$prov\" && if bash scripts/pcc-vre-asset-preflight.sh 37684 42442; then ./bin/appleworm-mem feedback observation -id \"$id\" -lead %s -outcome runnable -oracle-result %s -artifact \"$manifest\" -failure-class none -failure-subtype external-admission -next-action extend -resource-delta -provenance \"$prov;artifact_sha256=$(shasum -a 256 \"$manifest\" 2>/dev/null | awk '{print $1}')\" -memory-write %s && ./bin/appleworm-mem research-intel proof-note -id %s; else rc=$?; ./bin/appleworm-mem feedback observation -id \"$id\" -lead %s -outcome hold -oracle-result \"PCC VRE asset preflight failed rc=$rc artifact=$art manifest=$manifest\" -artifact \"$art\" -failure-class transient-infra -failure-subtype pcc-asset-download -next-action retry-later -provenance \"$prov\" -memory-write %s; exit $rc; fi",
		shellQuote(artifact),
		shellQuote(manifest),
		shellQuote(lead),
		shellQuote(target),
		shellQuote(input),
		shellQuote("ipsw download pcc --urls lists release assets"),
		shellQuote(oracle),
		shellQuote(stopRule),
		shellQuote(lead),
		shellQuote("PCC VRE affected/fixed asset cache manifest present"),
		shellQuote("PCC VRE affected/fixed image cache present; darwin-init/cryptex provisioning lane may run"),
		shellQuote(cueID),
		shellQuote(lead),
		shellQuote("PCC VRE asset cache still missing; retry after CDN/storage/tooling blocker is fixed"),
	)
}

func pccVREAssetRoot() string {
	if root := strings.TrimSpace(os.Getenv("APPLEWORM_PCC_VRE_ASSET_ROOT")); root != "" {
		return root
	}
	return filepath.Join("work", "pcc-vre-assets")
}

func pccProvisioningCueNeedsAssetPreflight(cue intelligence.ResearchIntelCue) bool {
	if normalizeStructuredToken(cue.ID) == "pcc-darwin-init-cryptex-provisioning-path-traversal" {
		return true
	}
	return normalizeStructuredToken(cue.BugClass) == "pcc-provisioning-path-traversal" &&
		researchIntelCueHasTag(cue, "pcc") &&
		researchIntelCueHasTag(cue, "vre") &&
		researchIntelCueHasAllTags(cue, "darwin-init", "cryptex", "provisioning", "path-traversal")
}

func normalizeStructuredToken(value string) string {
	return strings.ToLower(strings.TrimSpace(value))
}

func researchIntelCueHasAllTags(cue intelligence.ResearchIntelCue, tags ...string) bool {
	for _, tag := range tags {
		if !researchIntelCueHasTag(cue, tag) {
			return false
		}
	}
	return true
}

type pccVREAssetManifest struct {
	Releases []pccVREAssetManifestRelease `json:"releases"`
}

type pccVREAssetManifestRelease struct {
	Index  string                     `json:"index"`
	Build  string                     `json:"build"`
	Assets []pccVREAssetManifestAsset `json:"assets"`
}

type pccVREAssetManifestAsset struct {
	Role   string `json:"role"`
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

func pccVREAssetPreflightReady(root string) bool {
	root = strings.TrimSpace(root)
	if root == "" {
		root = pccVREAssetRoot()
	}
	raw, err := os.ReadFile(filepath.Join(root, "manifest.json"))
	if err != nil {
		return false
	}
	var manifest pccVREAssetManifest
	if err := json.Unmarshal(raw, &manifest); err != nil {
		return false
	}
	ready := 0
	for _, release := range manifest.Releases {
		if !pccVREAssetReleaseReady(root, release) {
			continue
		}
		ready++
	}
	return ready >= 2
}

func pccVREAssetReleaseReady(root string, release pccVREAssetManifestRelease) bool {
	build := strings.TrimSpace(release.Build)
	if strings.TrimSpace(release.Index) == "" || build == "" || strings.EqualFold(build, "UNKNOWN") {
		return false
	}
	hasOS := false
	usable := 0
	for _, asset := range release.Assets {
		if strings.EqualFold(strings.TrimSpace(asset.Role), "OS") {
			hasOS = true
		}
		if strings.TrimSpace(asset.Path) == "" || strings.TrimSpace(asset.SHA256) == "" || asset.Size <= 0 {
			continue
		}
		if st, ok := statPCCVREAsset(root, asset.Path); !ok || st.IsDir() || st.Size() <= 0 {
			continue
		}
		usable++
	}
	return hasOS && usable >= 3
}

func statPCCVREAsset(root, path string) (os.FileInfo, bool) {
	path = strings.TrimSpace(path)
	if path == "" {
		return nil, false
	}
	if st, err := os.Stat(path); err == nil {
		return st, true
	}
	if filepath.IsAbs(path) || strings.TrimSpace(root) == "" {
		return nil, false
	}
	st, err := os.Stat(filepath.Join(root, path))
	return st, err == nil
}

func bountyLeadLeaseActive(row bountyRankRow) bool {
	return yieldNextLeadLeaseActive(row.LeadKey)
}

func yieldNextLeadLeaseActive(leadKey string) bool {
	for _, key := range bountyLeadLeaseIdentityVariants(leadKey) {
		if learning.ActiveLease(key) {
			return true
		}
	}
	return false
}

func recentNoProgressBountyAttempt(row bountyRankRow, cue intelligence.ResearchIntelCue) (string, bool) {
	return recentNoProgressBountyAttemptFromRecords(row, cue, feedbackRecordsForYieldNext(yieldNextBountyHistoryWindow), outcomeEventsForYieldNext(yieldNextOutcomeWindow))
}

func recentNoProgressBountyAttemptFromRecords(row bountyRankRow, cue intelligence.ResearchIntelCue, records []learning.FeedbackRecord, outcomes []learning.OutcomeEvent) (string, bool) {
	reason, _, ok := recentNoProgressBountyAttemptClassFromRecords(row, cue, records, outcomes)
	return reason, ok
}

type bountyNoProgressClass string

const (
	bountyNoProgressGeneric              bountyNoProgressClass = "generic"
	bountyNoProgressDistinctVictim       bountyNoProgressClass = "no-distinct-victim"
	bountyNoProgressTransientInfra       bountyNoProgressClass = "transient-infra"
	bountyNoProgressTransientInfraTart   bountyNoProgressClass = "transient-infra:tart-vm"
	bountyNoProgressArtifactlessTerminal bountyNoProgressClass = "artifactless-terminal"
	bountyNoProgressCurrentBuildWall     bountyNoProgressClass = "current-build-wall"
	bountyNoProgressPrerequisiteMissing  bountyNoProgressClass = "prerequisite-missing"
)

const bountyOutcomeFeedbackPairWindowSec int64 = 120

var bountySharedNoProgressLaneIDs = []string{"wireless-proximity-capture-rig"}

type bountyIndexedFeedbackSignal struct {
	record      learning.FeedbackRecord
	seq         int
	outcome     string
	failure     string
	next        string
	disposition bountyAttemptDisposition
	reason      string
	class       bountyNoProgressClass
}

type bountyIndexedOutcomeSignal struct {
	event       learning.OutcomeEvent
	seq         int
	outcome     string
	disposition bountyAttemptDisposition
	reason      string
	class       bountyNoProgressClass
}

type bountyAttemptIndex struct {
	currentBuild string
	feedback     map[string][]bountyIndexedFeedbackSignal
	outcomes     map[string][]bountyIndexedOutcomeSignal
	shared       map[string]bountyAttemptSignal
}

func newBountyAttemptIndex(records []learning.FeedbackRecord, outcomes []learning.OutcomeEvent, currentBuild string) bountyAttemptIndex {
	idx := bountyAttemptIndex{
		currentBuild: currentBuild,
		feedback:     map[string][]bountyIndexedFeedbackSignal{},
		outcomes:     map[string][]bountyIndexedOutcomeSignal{},
		shared:       map[string]bountyAttemptSignal{},
	}
	for i, r := range records {
		seq := i + 1
		if strings.ToLower(strings.TrimSpace(r.Kind)) != "observation" {
			continue
		}
		if bountyFeedbackWatchdogOnlyNoOutcome(r) {
			continue
		}
		outcome := strings.ToLower(strings.TrimSpace(r.Outcome))
		failure := strings.ToLower(strings.TrimSpace(r.FailureClass))
		next := strings.ToLower(strings.TrimSpace(r.NextAction))
		disposition := bountyFeedbackAttemptDisposition(outcome, failure, next)
		if disposition == bountyAttemptNeutral {
			continue
		}
		sig := bountyIndexedFeedbackSignal{
			record:      r,
			seq:         seq,
			outcome:     outcome,
			failure:     failure,
			next:        next,
			disposition: disposition,
			reason:      bountyNoProgressReason(outcome, failure, next),
			class:       bountyNoProgressClassForFeedback(failure, r.FailureSubtype),
		}
		for _, key := range bountyIdentityKeysFromFields(r.Lead, r.Target, r.Boundary, r.Input) {
			idx.feedback[key] = append(idx.feedback[key], sig)
		}
		if disposition == bountyAttemptNoProgress {
			for _, lane := range bountySharedNoProgressLaneIDs {
				reason, class, ok := bountyFeedbackSharedNoProgressSignal([]string{lane}, r, outcome, failure, next)
				if !ok {
					continue
				}
				candidate := bountyAttemptSignal{unix: r.Unix, seq: seq, disposition: bountyAttemptNoProgress, reason: reason, class: class}
				if newerBountyAttemptSignal(idx.shared[lane], candidate) {
					idx.shared[lane] = candidate
				}
			}
		}
	}
	baseOutcomeSeq := len(records)
	for i, event := range outcomes {
		seq := baseOutcomeSeq + i + 1
		outcome := strings.ToLower(strings.TrimSpace(event.Outcome))
		disposition := bountyOutcomeAttemptDisposition(outcome)
		sig := bountyIndexedOutcomeSignal{
			event:       event,
			seq:         seq,
			outcome:     outcome,
			disposition: disposition,
			reason:      strings.ReplaceAll(outcome, "_", "-") + " outcome",
			class:       bountyNoProgressClassForOutcome(outcome),
		}
		for _, key := range bountyIdentityKeysFromFields(event.Lead, event.Surface, event.Strategy, event.Location) {
			idx.outcomes[key] = append(idx.outcomes[key], sig)
		}
		for _, lane := range bountySharedNoProgressLaneIDs {
			reason, class, ok := bountyOutcomeSharedNoProgressSignal([]string{lane}, event, outcome)
			if !ok {
				continue
			}
			candidate := bountyAttemptSignal{unix: event.Unix, seq: seq, disposition: bountyAttemptNoProgress, reason: reason, class: class}
			if newerBountyAttemptSignal(idx.shared[lane], candidate) {
				idx.shared[lane] = candidate
			}
		}
	}
	return idx
}

func bountyIdentityKeysFromFields(fields ...string) []string {
	seen := map[string]bool{}
	var out []string
	for _, raw := range fields {
		for _, key := range bountyLeadIdentityVariants(raw) {
			if key == "" || seen[key] {
				continue
			}
			seen[key] = true
			out = append(out, key)
		}
	}
	return out
}

func (idx bountyAttemptIndex) feedbackSignals(keys map[string]bool) []bountyIndexedFeedbackSignal {
	seen := map[int]bool{}
	var out []bountyIndexedFeedbackSignal
	for key := range keys {
		for _, sig := range idx.feedback[key] {
			if seen[sig.seq] {
				continue
			}
			seen[sig.seq] = true
			out = append(out, sig)
		}
	}
	return out
}

func (idx bountyAttemptIndex) outcomeSignals(keys map[string]bool) []bountyIndexedOutcomeSignal {
	seen := map[int]bool{}
	var out []bountyIndexedOutcomeSignal
	for key := range keys {
		for _, sig := range idx.outcomes[key] {
			if seen[sig.seq] {
				continue
			}
			seen[sig.seq] = true
			out = append(out, sig)
		}
	}
	return out
}

func (idx bountyAttemptIndex) recentNoProgress(row bountyRankRow, cue intelligence.ResearchIntelCue) (string, bountyNoProgressClass, bool) {
	keys := bountyLeadIdentitySet(row, cue)
	if len(keys) == 0 {
		return "", "", false
	}
	sharedLanes := bountySharedNoProgressLanes(row, cue)
	var latest bountyAttemptSignal
	for _, sig := range idx.feedbackSignals(keys) {
		disposition := sig.disposition
		reason := sig.reason
		class := sig.class
		if disposition == bountyAttemptNoProgress {
			if normalizeBountyAttemptState(sig.failure) == "reachability-wall" && class != bountyNoProgressPrerequisiteMissing {
				switch idx.pairedOutcomeBuildRelation(keys, sig.record.Unix) {
				case bountyOutcomeBuildDifferent:
					continue
				case bountyOutcomeBuildCurrent:
					reason = "current-build reachability-wall observation"
					class = bountyNoProgressCurrentBuildWall
				}
			}
			if sharedReason, sharedClass, ok := bountyFeedbackSharedNoProgressSignal(sharedLanes, sig.record, sig.outcome, sig.failure, sig.next); ok {
				reason = sharedReason
				class = sharedClass
			} else if class == bountyNoProgressGeneric && bountyFeedbackArtifactlessTerminal(sig.record, sig.outcome, sig.failure, sig.next) {
				reason = "artifactless terminal " + reason
				class = bountyNoProgressArtifactlessTerminal
			}
		}
		candidate := bountyAttemptSignal{unix: sig.record.Unix, seq: sig.seq, disposition: disposition, reason: reason, class: class}
		if newerBountyAttemptSignal(latest, candidate) {
			latest = candidate
		}
	}
	for _, sig := range idx.outcomeSignals(keys) {
		disposition := sig.disposition
		reason := sig.reason
		class := sig.class
		if pairedReason, pairedClass, ok := idx.pairedFeedbackNoProgressForOutcome(keys, sig.event); ok {
			disposition = bountyAttemptNoProgress
			reason = pairedReason
			class = pairedClass
		}
		if disposition == bountyAttemptNoProgress && bountyOutcomeArtifactlessTerminal(sig.event, sig.outcome) {
			reason = "artifactless terminal " + reason
			class = bountyNoProgressArtifactlessTerminal
		}
		if sharedReason, sharedClass, ok := bountyOutcomeSharedNoProgressSignal(sharedLanes, sig.event, sig.outcome); ok {
			disposition = bountyAttemptNoProgress
			reason = sharedReason
			class = sharedClass
		}
		if disposition == bountyAttemptNeutral {
			continue
		}
		candidate := bountyAttemptSignal{unix: sig.event.Unix, seq: sig.seq, disposition: disposition, reason: reason, class: class}
		if newerBountyAttemptSignal(latest, candidate) {
			latest = candidate
		}
	}
	for _, lane := range sharedLanes {
		if shared, ok := idx.shared[lane]; ok && newerBountyAttemptSignal(latest, shared) {
			latest = shared
		}
	}
	if latest.disposition == bountyAttemptNoProgress {
		return latest.reason, latest.class, true
	}
	return "", "", false
}

func (idx bountyAttemptIndex) latestBlockerDetail(row bountyRankRow, cue intelligence.ResearchIntelCue) bountyFeedbackBlockerDetail {
	keys := bountyLeadIdentitySet(row, cue)
	if len(keys) == 0 {
		return bountyFeedbackBlockerDetail{}
	}
	var latest *bountyIndexedFeedbackSignal
	for _, sig := range idx.feedbackSignals(keys) {
		if sig.disposition != bountyAttemptNoProgress {
			continue
		}
		if latest == nil || sig.seq > latest.seq {
			candidate := sig
			latest = &candidate
		}
	}
	if latest == nil {
		return bountyFeedbackBlockerDetail{}
	}
	return bountyFeedbackBlockerDetail{
		failureClass:   normalizeBountyAttemptState(latest.record.FailureClass),
		failureSubtype: normalizeBountyAttemptState(latest.record.FailureSubtype),
		nextAction:     normalizeBountyAttemptState(latest.record.NextAction),
	}
}

func (idx bountyAttemptIndex) pairedOutcomeBuildRelation(keys map[string]bool, feedbackUnix int64) bountyOutcomeBuildRelation {
	relation := bountyOutcomeBuildUnknown
	for _, sig := range idx.outcomeSignals(keys) {
		if feedbackUnix > 0 && sig.event.Unix > 0 && absInt64(feedbackUnix-sig.event.Unix) > bountyOutcomeFeedbackPairWindowSec {
			continue
		}
		next := bountyOutcomeBuildRelationForEvent(sig.event, idx.currentBuild)
		if next == bountyOutcomeBuildCurrent {
			return next
		}
		if next == bountyOutcomeBuildDifferent {
			relation = next
		}
	}
	return relation
}

func (idx bountyAttemptIndex) pairedFeedbackNoProgressForOutcome(keys map[string]bool, event learning.OutcomeEvent) (string, bountyNoProgressClass, bool) {
	var latest bountyAttemptSignal
	for _, sig := range idx.feedbackSignals(keys) {
		if event.Unix > 0 && sig.record.Unix > 0 && absInt64(event.Unix-sig.record.Unix) > bountyOutcomeFeedbackPairWindowSec {
			continue
		}
		if sig.disposition != bountyAttemptNoProgress {
			continue
		}
		reason := sig.reason
		class := sig.class
		if normalizeBountyAttemptState(sig.failure) == "reachability-wall" && class != bountyNoProgressPrerequisiteMissing {
			switch bountyOutcomeBuildRelationForEvent(event, idx.currentBuild) {
			case bountyOutcomeBuildDifferent:
				continue
			case bountyOutcomeBuildCurrent:
				reason = "current-build reachability-wall observation"
				class = bountyNoProgressCurrentBuildWall
			}
		}
		candidate := bountyAttemptSignal{unix: sig.record.Unix, seq: sig.seq, disposition: bountyAttemptNoProgress, reason: reason, class: class}
		if newerBountyAttemptSignal(latest, candidate) {
			latest = candidate
		}
	}
	if latest.disposition == bountyAttemptNoProgress {
		return latest.reason, latest.class, true
	}
	return "", "", false
}

func recentNoProgressBountyAttemptClassFromRecords(row bountyRankRow, cue intelligence.ResearchIntelCue, records []learning.FeedbackRecord, outcomes []learning.OutcomeEvent) (string, bountyNoProgressClass, bool) {
	return recentNoProgressBountyAttemptClassFromRecordsOnBuild(row, cue, records, outcomes, learning.CurrentBuild())
}

func recentNoProgressBountyAttemptClassFromRecordsOnBuild(row bountyRankRow, cue intelligence.ResearchIntelCue, records []learning.FeedbackRecord, outcomes []learning.OutcomeEvent, currentBuild string) (string, bountyNoProgressClass, bool) {
	return newBountyAttemptIndex(records, outcomes, currentBuild).recentNoProgress(row, cue)
}

func recentNoProgressBountyAttemptClassFromRecordsOnBuildSlow(row bountyRankRow, cue intelligence.ResearchIntelCue, records []learning.FeedbackRecord, outcomes []learning.OutcomeEvent, currentBuild string) (string, bountyNoProgressClass, bool) {
	keys := bountyLeadIdentitySet(row, cue)
	if len(keys) == 0 {
		return "", "", false
	}
	sharedLanes := bountySharedNoProgressLanes(row, cue)
	var latest bountyAttemptSignal
	seq := 0
	for _, r := range records {
		seq++
		if strings.ToLower(strings.TrimSpace(r.Kind)) != "observation" {
			continue
		}
		if !bountyFeedbackMatches(keys, r) {
			continue
		}
		if bountyFeedbackWatchdogOnlyNoOutcome(r) {
			continue
		}
		outcome := strings.ToLower(strings.TrimSpace(r.Outcome))
		failure := strings.ToLower(strings.TrimSpace(r.FailureClass))
		next := strings.ToLower(strings.TrimSpace(r.NextAction))
		disposition := bountyFeedbackAttemptDisposition(outcome, failure, next)
		if disposition == bountyAttemptNeutral {
			continue
		}
		reason := bountyNoProgressReason(outcome, failure, next)
		class := bountyNoProgressClassForFeedback(failure, r.FailureSubtype)
		if disposition == bountyAttemptNoProgress {
			if normalizeBountyAttemptState(failure) == "reachability-wall" && class != bountyNoProgressPrerequisiteMissing {
				switch bountyPairedFeedbackOutcomeBuildRelation(keys, r, outcomes, currentBuild) {
				case bountyOutcomeBuildDifferent:
					continue
				case bountyOutcomeBuildCurrent:
					reason = "current-build reachability-wall observation"
					class = bountyNoProgressCurrentBuildWall
				}
			}
			if sharedReason, sharedClass, ok := bountyFeedbackSharedNoProgressSignal(sharedLanes, r, outcome, failure, next); ok {
				reason = sharedReason
				class = sharedClass
			} else if class == bountyNoProgressGeneric && bountyFeedbackArtifactlessTerminal(r, outcome, failure, next) {
				reason = "artifactless terminal " + reason
				class = bountyNoProgressArtifactlessTerminal
			}
		}
		candidate := bountyAttemptSignal{
			unix:        r.Unix,
			seq:         seq,
			disposition: disposition,
			reason:      reason,
			class:       class,
		}
		if newerBountyAttemptSignal(latest, candidate) {
			latest = candidate
		}
	}
	for _, event := range outcomes {
		seq++
		if !bountyOutcomeMatches(keys, event) {
			continue
		}
		outcome := strings.ToLower(strings.TrimSpace(event.Outcome))
		disposition := bountyOutcomeAttemptDisposition(outcome)
		reason := strings.ReplaceAll(outcome, "_", "-") + " outcome"
		class := bountyNoProgressClassForOutcome(outcome)
		if pairedReason, pairedClass, ok := bountyPairedFeedbackNoProgressForOutcome(keys, event, records, currentBuild); ok {
			disposition = bountyAttemptNoProgress
			reason = pairedReason
			class = pairedClass
		}
		if disposition == bountyAttemptNoProgress && bountyOutcomeArtifactlessTerminal(event, outcome) {
			reason = "artifactless terminal " + reason
			class = bountyNoProgressArtifactlessTerminal
		}
		if sharedReason, sharedClass, ok := bountyOutcomeSharedNoProgressSignal(sharedLanes, event, outcome); ok {
			disposition = bountyAttemptNoProgress
			reason = sharedReason
			class = sharedClass
		}
		if disposition == bountyAttemptNeutral {
			continue
		}
		candidate := bountyAttemptSignal{
			unix:        event.Unix,
			seq:         seq,
			disposition: disposition,
			reason:      reason,
			class:       class,
		}
		if newerBountyAttemptSignal(latest, candidate) {
			latest = candidate
		}
	}
	if shared, ok := recentNoProgressBountySharedLaneAttemptSignal(sharedLanes, records, outcomes); ok && newerBountyAttemptSignal(latest, shared) {
		latest = shared
	}
	if latest.disposition == bountyAttemptNoProgress {
		return latest.reason, latest.class, true
	}
	return "", "", false
}

func bountyPairedFeedbackNoProgressForOutcome(keys map[string]bool, event learning.OutcomeEvent, records []learning.FeedbackRecord, currentBuild string) (string, bountyNoProgressClass, bool) {
	var latest bountyAttemptSignal
	seq := 0
	for _, r := range records {
		seq++
		if strings.ToLower(strings.TrimSpace(r.Kind)) != "observation" {
			continue
		}
		if event.Unix > 0 && r.Unix > 0 && absInt64(event.Unix-r.Unix) > bountyOutcomeFeedbackPairWindowSec {
			continue
		}
		if !bountyFeedbackMatches(keys, r) {
			continue
		}
		if bountyFeedbackWatchdogOnlyNoOutcome(r) {
			continue
		}
		outcome := strings.ToLower(strings.TrimSpace(r.Outcome))
		failure := strings.ToLower(strings.TrimSpace(r.FailureClass))
		next := strings.ToLower(strings.TrimSpace(r.NextAction))
		if bountyFeedbackAttemptDisposition(outcome, failure, next) != bountyAttemptNoProgress {
			continue
		}
		reason := bountyNoProgressReason(outcome, failure, next)
		class := bountyNoProgressClassForFeedback(failure, r.FailureSubtype)
		if normalizeBountyAttemptState(failure) == "reachability-wall" && class != bountyNoProgressPrerequisiteMissing {
			switch bountyOutcomeBuildRelationForEvent(event, currentBuild) {
			case bountyOutcomeBuildDifferent:
				continue
			case bountyOutcomeBuildCurrent:
				reason = "current-build reachability-wall observation"
				class = bountyNoProgressCurrentBuildWall
			}
		}
		candidate := bountyAttemptSignal{unix: r.Unix, seq: seq, disposition: bountyAttemptNoProgress, reason: reason, class: class}
		if newerBountyAttemptSignal(latest, candidate) {
			latest = candidate
		}
	}
	if latest.disposition == bountyAttemptNoProgress {
		return latest.reason, latest.class, true
	}
	return "", "", false
}

type bountyOutcomeBuildRelation int

const (
	bountyOutcomeBuildUnknown bountyOutcomeBuildRelation = iota
	bountyOutcomeBuildCurrent
	bountyOutcomeBuildDifferent
)

func bountyPairedFeedbackOutcomeBuildRelation(keys map[string]bool, r learning.FeedbackRecord, outcomes []learning.OutcomeEvent, currentBuild string) bountyOutcomeBuildRelation {
	relation := bountyOutcomeBuildUnknown
	for _, event := range outcomes {
		if r.Unix > 0 && event.Unix > 0 && absInt64(event.Unix-r.Unix) > bountyOutcomeFeedbackPairWindowSec {
			continue
		}
		if !bountyOutcomeMatches(keys, event) {
			continue
		}
		next := bountyOutcomeBuildRelationForEvent(event, currentBuild)
		if next == bountyOutcomeBuildCurrent {
			return next
		}
		if next == bountyOutcomeBuildDifferent {
			relation = next
		}
	}
	return relation
}

func bountyOutcomeBuildRelationForEvent(event learning.OutcomeEvent, currentBuild string) bountyOutcomeBuildRelation {
	build := strings.TrimSpace(event.Build)
	currentBuild = strings.TrimSpace(currentBuild)
	if build == "" || currentBuild == "" || strings.EqualFold(build, "unknown-build") || strings.EqualFold(currentBuild, "unknown-build") {
		return bountyOutcomeBuildUnknown
	}
	if strings.EqualFold(build, currentBuild) {
		return bountyOutcomeBuildCurrent
	}
	return bountyOutcomeBuildDifferent
}

func absInt64(n int64) int64 {
	if n < 0 {
		return -n
	}
	return n
}

func recentNoProgressBountySharedLaneAttemptSignal(lanes []string, records []learning.FeedbackRecord, outcomes []learning.OutcomeEvent) (bountyAttemptSignal, bool) {
	if len(lanes) == 0 {
		return bountyAttemptSignal{}, false
	}
	var latest bountyAttemptSignal
	seq := 0
	for _, r := range records {
		seq++
		if strings.ToLower(strings.TrimSpace(r.Kind)) != "observation" {
			continue
		}
		if bountyFeedbackWatchdogOnlyNoOutcome(r) {
			continue
		}
		outcome := strings.ToLower(strings.TrimSpace(r.Outcome))
		failure := strings.ToLower(strings.TrimSpace(r.FailureClass))
		next := strings.ToLower(strings.TrimSpace(r.NextAction))
		reason, class, ok := bountyFeedbackSharedNoProgressSignal(lanes, r, outcome, failure, next)
		if !ok {
			continue
		}
		candidate := bountyAttemptSignal{
			unix:        r.Unix,
			seq:         seq,
			disposition: bountyAttemptNoProgress,
			reason:      reason,
			class:       class,
		}
		if newerBountyAttemptSignal(latest, candidate) {
			latest = candidate
		}
	}
	for _, event := range outcomes {
		seq++
		outcome := strings.ToLower(strings.TrimSpace(event.Outcome))
		reason, class, ok := bountyOutcomeSharedNoProgressSignal(lanes, event, outcome)
		if !ok {
			continue
		}
		candidate := bountyAttemptSignal{
			unix:        event.Unix,
			seq:         seq,
			disposition: bountyAttemptNoProgress,
			reason:      reason,
			class:       class,
		}
		if newerBountyAttemptSignal(latest, candidate) {
			latest = candidate
		}
	}
	return latest, latest.disposition == bountyAttemptNoProgress
}

func bountyFeedbackSharedNoProgressSignal(lanes []string, r learning.FeedbackRecord, outcome, failure, next string) (string, bountyNoProgressClass, bool) {
	lane, ok := bountyFeedbackSharedNoProgressLane(lanes, r)
	if !ok {
		return "", "", false
	}
	if bountyFeedbackAttemptDisposition(outcome, failure, next) != bountyAttemptNoProgress {
		return "", "", false
	}
	reason := bountyNoProgressReason(outcome, failure, next)
	return "shared " + lane + " " + reason, bountyNoProgressClassForFeedback(failure, r.FailureSubtype), true
}

func bountyOutcomeSharedNoProgressSignal(lanes []string, event learning.OutcomeEvent, outcome string) (string, bountyNoProgressClass, bool) {
	lane, ok := bountyOutcomeSharedNoProgressLane(lanes, event)
	if !ok {
		return "", "", false
	}
	if bountySharedLaneOutcomeAttemptDisposition(outcome) != bountyAttemptNoProgress {
		return "", "", false
	}
	reason := normalizeBountyAttemptState(outcome) + " outcome"
	return "shared " + lane + " " + reason, bountyNoProgressClassForOutcome(outcome), true
}

func bountySharedNoProgressLanes(row bountyRankRow, cue intelligence.ResearchIntelCue) []string {
	text := strings.ToLower(strings.Join([]string{
		row.LeadKey,
		row.CueID,
		row.Title,
		row.Component,
		row.BugClass,
		cue.ID,
		cue.Title,
		cue.Component,
		cue.BugClass,
		cue.Primitive,
		strings.Join(cue.Tags, " "),
	}, " "))
	var lanes []string
	if containsAny(text, "wireless-proximity", "awdl", "airdrop", "proximity frame", "proximity parser") {
		lanes = append(lanes, "wireless-proximity-capture-rig")
	}
	return lanes
}

func bountyFeedbackSharedNoProgressLane(lanes []string, r learning.FeedbackRecord) (string, bool) {
	for _, lane := range lanes {
		if bountyLaneIdentityMatches(lane, r.Lead, r.Target, r.Boundary, r.Input) {
			return lane, true
		}
	}
	return "", false
}

func bountyOutcomeSharedNoProgressLane(lanes []string, event learning.OutcomeEvent) (string, bool) {
	for _, lane := range lanes {
		if bountyLaneIdentityMatches(lane, event.Lead, event.Surface, event.Strategy, event.Location) {
			return lane, true
		}
	}
	return "", false
}

func bountyLaneIdentityMatches(lane string, fields ...string) bool {
	lane = strings.ToLower(strings.TrimSpace(lane))
	if lane == "" {
		return false
	}
	clusterLane := "chain-lane-cluster:" + lane
	compactLane := compactLeadKey(lane)
	compactClusterLane := compactLeadKey(clusterLane)
	for _, raw := range fields {
		field := strings.ToLower(strings.TrimSpace(raw))
		if field == "" {
			continue
		}
		if field == lane || field == clusterLane || strings.Contains(field, lane) || strings.Contains(field, clusterLane) {
			return true
		}
		compact := compactLeadKey(field)
		if compact == compactLane || compact == compactClusterLane || strings.Contains(compact, compactLane) || strings.Contains(compact, compactClusterLane) {
			return true
		}
	}
	return false
}

func bountyFeedbackWatchdogOnlyNoOutcome(r learning.FeedbackRecord) bool {
	// Structured signal first (CLAUDE.md HARD RULE). ReconcileStaleFeedbackActions
	// stamps every row it synthesizes with the StaleActionReconcilerOracle marker,
	// but its outcome/failure_class/next_action are caller-supplied and default to
	// loop-health/modify. Gating on failure_class=="transient-infra" plus prose
	// wording let a phantom absence-of-data row count as a REAL lead attempt.
	if learning.IsStaleActionReconcilerRecord(r) {
		return true
	}
	if normalizeBountyAttemptState(r.FailureClass) != "transient-infra" {
		return false
	}
	text := strings.ToLower(strings.Join([]string{
		r.OracleResult,
		r.MemoryWrite,
		r.Oracle,
	}, " "))
	if !strings.Contains(text, "no vulnerability outcome changed") {
		return false
	}
	return strings.Contains(text, "feedback stale-action reconciled") ||
		strings.Contains(text, "feedback stale-action reconciler") ||
		(strings.Contains(text, "feedback watchdog") && strings.Contains(text, "without matching observation"))
}

func bountyFeedbackArtifactlessTerminal(r learning.FeedbackRecord, outcome, failure, next string) bool {
	if bountyHasStructuredArtifact(r.Artifact) {
		return false
	}
	outcome = normalizeBountyAttemptState(outcome)
	next = normalizeBountyAttemptState(next)
	failure = normalizeBountyAttemptState(failure)
	if outcome != "wall" || next != "pivot" {
		return false
	}
	switch failure {
	case "transient-infra", "invalid-command", "package-lint", "doctor-health", "self-audit", "capability-health", "loop-health", "pipeline-alert":
		return false
	default:
		return true
	}
}

func bountyOutcomeArtifactlessTerminal(event learning.OutcomeEvent, outcome string) bool {
	if bountyHasStructuredArtifact(event.Artifact) || bountyHasStructuredArtifact(event.Evidence) {
		return false
	}
	switch normalizeBountyAttemptState(outcome) {
	case "wall", "rejected", "hold":
		return true
	default:
		return false
	}
}

func bountyHasStructuredArtifact(artifact string) bool {
	artifact = strings.TrimSpace(artifact)
	return artifact != "" && !strings.EqualFold(artifact, "NONE")
}

type bountyAttemptDisposition int

const (
	bountyAttemptNeutral bountyAttemptDisposition = iota
	bountyAttemptProgress
	bountyAttemptNoProgress
)

type bountyAttemptSignal struct {
	unix        int64
	seq         int
	disposition bountyAttemptDisposition
	reason      string
	class       bountyNoProgressClass
}

func newerBountyAttemptSignal(current, candidate bountyAttemptSignal) bool {
	if candidate.disposition == bountyAttemptNeutral {
		return false
	}
	if current.disposition == bountyAttemptNeutral {
		return true
	}
	if current.unix != candidate.unix {
		return candidate.unix > current.unix
	}
	return candidate.seq > current.seq
}

func bountyFeedbackAttemptDisposition(outcome, failure, next string) bountyAttemptDisposition {
	outcome = normalizeBountyAttemptState(outcome)
	failure = normalizeBountyAttemptState(failure)
	next = normalizeBountyAttemptState(next)
	if bountyFeedbackBlockerFailure(failure) || bountyFeedbackBlockerNextAction(next) || bountyFeedbackBlockerOutcome(outcome) {
		return bountyAttemptNoProgress
	}
	if bountyFeedbackProgressFailure(failure) && (bountyFeedbackProgressNextAction(next) || bountyFeedbackProgressOutcome(outcome)) {
		return bountyAttemptProgress
	}
	return bountyAttemptNeutral
}

func bountyOutcomeAttemptDisposition(outcome string) bountyAttemptDisposition {
	switch normalizeBountyAttemptState(outcome) {
	case "hold", "wall", "rejected", "infra-error", "invalid":
		return bountyAttemptNoProgress
	case "parsed", "runnable", "leaked", "crashed":
		return bountyAttemptProgress
	default:
		return bountyAttemptNeutral
	}
}

func bountySharedLaneOutcomeAttemptDisposition(outcome string) bountyAttemptDisposition {
	switch normalizeBountyAttemptState(outcome) {
	case "hold", "wall", "rejected", "infra-error", "invalid", "parsed":
		return bountyAttemptNoProgress
	default:
		return bountyAttemptNeutral
	}
}

func bountyFeedbackBlockerFailure(failure string) bool {
	switch failure {
	case "no-distinct-victim", "reachability-wall", "transient-infra", "submitted-duplicate", "self-boundary", "target-flag-provenance", "sip-artifact":
		return true
	default:
		return false
	}
}

func bountyFeedbackBlockerNextAction(next string) bool {
	switch next {
	case "retry-later", "suppress", "pivot":
		return true
	default:
		return false
	}
}

func bountyFeedbackBlockerOutcome(outcome string) bool {
	switch outcome {
	case "wall", "rejected":
		return true
	default:
		return false
	}
}

func bountyFeedbackProgressFailure(failure string) bool {
	return failure == "" || failure == "none"
}

func bountyFeedbackProgressNextAction(next string) bool {
	switch next {
	case "modify", "convert", "extend", "continue", "measure":
		return true
	default:
		return false
	}
}

func bountyFeedbackProgressOutcome(outcome string) bool {
	switch outcome {
	case "parsed", "runnable", "leaked", "crashed":
		return true
	default:
		return false
	}
}

func normalizeBountyAttemptState(s string) string {
	return strings.ReplaceAll(strings.ToLower(strings.TrimSpace(s)), "_", "-")
}

func bountyNoProgressClassForFeedback(failure, subtype string) bountyNoProgressClass {
	normSubtype := normalizeBountyAttemptState(subtype)
	switch normalizeBountyAttemptState(failure) {
	case "no-distinct-victim", "self-boundary", "target-flag-provenance", "sip-artifact":
		return bountyNoProgressDistinctVictim
	case "reachability-wall":
		if bountyNoProgressPrerequisiteSubtype(normSubtype) {
			return bountyNoProgressPrerequisiteMissing
		}
		return bountyNoProgressGeneric
	case "transient-infra":
		if normSubtype == "tart-vm" {
			return bountyNoProgressTransientInfraTart
		}
		if bountyNoProgressPrerequisiteSubtype(normSubtype) {
			return bountyNoProgressPrerequisiteMissing
		}
		return bountyNoProgressTransientInfra
	default:
		return bountyNoProgressGeneric
	}
}

// lab-base-absent is a PREREQUISITE subtype, not transient Tart health.
//
// BLOCKING_CALL_DEADLINE_CONTRACT requires an exact `tart.bases` inventory match
// before `verify-vm -base <name>`, and until now it told the hunter to record the
// absent-base case as transient-infra/tart-vm. That routed a typed INVENTORY GAP
// into the verification-lab blocker class, whose unlock oracle is a host-exact
// doctor + SIP-on/SIP-off verify-vm smoke. On a host whose own build IS staged
// that smoke passes, so the unlock reported a resource_delta, re-admitted the
// lead, and the lead re-derived the identical PRE_TARGET blocker: a tautological
// gate. Measured on the live escalation ledger: 12+ open rows parked on "exact
// <build> role=cve-victim absent from LAB INVENTORY; retry after exact base
// registration" while blocker-unlock:verification-lab reported 1 related row.
//
// Treating it as a prerequisite routes it to the external-admission class, whose
// unlock demands a structured resource delta -- here, registering and building
// the exact build+role base -- which is the only thing that can actually clear it.
func bountyNoProgressPrerequisiteSubtype(subtype string) bool {
	switch normalizeBountyAttemptState(subtype) {
	case "hardware-absent", "producer-absent", "prerequisite-missing", "gui-session", "session-absent", "consumer-absent", "device-absent", "companion-absent", "signing-profile", "external-admission", "host-policy", "lab-base-absent":
		return true
	default:
		return false
	}
}

func bountyNoProgressClassForOutcome(outcome string) bountyNoProgressClass {
	switch normalizeBountyAttemptState(outcome) {
	case "infra-error":
		return bountyNoProgressTransientInfra
	default:
		return bountyNoProgressGeneric
	}
}

func highRewardBountyRow(row bountyRankRow, item yieldNextItem) bool {
	if item.Kind != yieldQueueKindHighRewardLead {
		return false
	}
	return maxInt(row.MaxRewardUSD, item.RewardCeilingUSD) >= 500000
}

func highRewardBountyTransientInfraRetryPriority(row bountyRankRow, item yieldNextItem) int {
	switch reward := maxInt(row.MaxRewardUSD, item.RewardCeilingUSD); {
	case reward >= 1000000:
		return 146
	case reward >= 500000:
		return 130
	default:
		return item.Priority
	}
}

func highRewardBountyTransientInfraRetryUnlocked() bool {
	res, err := loadLabResources("")
	if err != nil {
		return false
	}
	host := hostOSForYieldNext()
	if strings.TrimSpace(host.Version) == "" || strings.TrimSpace(host.Build) == "" {
		return false
	}
	off, ok := selectedProtectedTartBase(res, res.Tart.SIPOffBase, "off")
	if !ok {
		return false
	}
	on, ok := selectedProtectedTartBase(res, res.Tart.SIPOnBase, "on")
	if !ok {
		return false
	}
	offBuild := strings.TrimSpace(off.Build)
	onBuild := strings.TrimSpace(on.Build)
	if offBuild == "" || onBuild == "" || offBuild != onBuild {
		return false
	}
	if offBuild != strings.TrimSpace(host.Build) {
		return false
	}
	offVersion := strings.TrimSpace(off.MacOSVersion)
	onVersion := strings.TrimSpace(on.MacOSVersion)
	return offVersion != "" && onVersion != "" && offVersion == onVersion && offVersion == strings.TrimSpace(host.Version)
}

func selectedProtectedTartBase(res labresources.Resources, name, wantSIP string) (labresources.Base, bool) {
	name = strings.TrimSpace(name)
	if name == "" {
		return labresources.Base{}, false
	}
	protected := map[string]bool{}
	for _, protectedName := range res.Tart.ProtectedBases {
		protected[strings.TrimSpace(protectedName)] = true
	}
	if !protected[name] {
		return labresources.Base{}, false
	}
	for _, base := range res.Tart.Bases {
		if strings.TrimSpace(base.Name) != name {
			continue
		}
		if strings.ToLower(strings.TrimSpace(base.SIP)) != wantSIP {
			return labresources.Base{}, false
		}
		if !strings.EqualFold(strings.TrimSpace(base.Status), "protected") {
			return labresources.Base{}, false
		}
		return base, true
	}
	return labresources.Base{}, false
}

func bountyLeadIdentitySet(row bountyRankRow, cue intelligence.ResearchIntelCue) map[string]bool {
	keys := map[string]bool{}
	for _, raw := range []string{row.LeadKey, row.CueID, cue.ID} {
		for _, key := range bountyLeadIdentityVariants(raw) {
			if key != "" {
				keys[key] = true
			}
		}
	}
	return keys
}

func bountyFeedbackMatches(keys map[string]bool, r learning.FeedbackRecord) bool {
	return bountyStructuredIdentityMatches(keys, r.Lead, r.Target, r.Boundary, r.Input)
}

func bountyOutcomeMatches(keys map[string]bool, e learning.OutcomeEvent) bool {
	return bountyStructuredIdentityMatches(keys, e.Lead, e.Surface, e.Strategy, e.Location)
}

func bountyStructuredIdentityMatches(keys map[string]bool, fields ...string) bool {
	for _, raw := range fields {
		for _, key := range bountyLeadIdentityVariants(raw) {
			if keys[key] {
				return true
			}
		}
	}
	return false
}

func bountyTextOverlaps(keys map[string]bool, text string) bool {
	overlap := 0
	seen := map[string]bool{}
	for _, tok := range identityTokens(text) {
		if seen[tok] {
			continue
		}
		seen[tok] = true
		if keys[tok] {
			overlap++
		}
	}
	return overlap >= 2
}

func bountyNoProgressReason(outcome, failure, next string) string {
	for _, part := range []string{failure, outcome, next} {
		part = strings.ReplaceAll(strings.TrimSpace(part), "_", "-")
		if part != "" {
			return part + " observation"
		}
	}
	return "no-progress observation"
}

func yieldNextItemForBountyRow(row bountyRankRow, cue intelligence.ResearchIntelCue) yieldNextItem {
	requiredArtifact := bountyRequiredArtifactForCue(row, cue)
	item := yieldNextItem{
		Kind:             yieldQueueKindHighRewardLead,
		Priority:         70 + rewardPriority(row.MaxRewardUSD) + int(row.ExpectedValue/10000),
		LeadKey:          row.LeadKey,
		CueID:            row.CueID,
		RewardCeilingUSD: row.MaxRewardUSD,
		ExpectedValue:    row.ExpectedValue,
		Skill:            bountySkillForCue(row, cue),
		NextCommand:      bountyNextCommandForRow(row, cue),
		Why:              bountyWhyForCue(row, cue),
		RequiredArtifact: bountyHighRewardRequiredArtifact(row.MaxRewardUSD, requiredArtifact),
		RejectIf:         bountyHighRewardRejectIf(row.MaxRewardUSD, "public research cue is treated as proof or pursued without a stock Gate-0 artifact"),
	}
	if bountyCueIsBonusOnly(cue) {
		item.Kind = yieldQueueKindBonusMultiplier
		item.Priority = 55 + int(row.ExpectedValue/20000)
		item.Skill = "beta-lockdown-differential"
		item.NextCommand = fmt.Sprintf("./bin/appleworm-mem yield-plan matrix -cue %s", shellQuote(row.CueID))
		item.RequiredArtifact = "base Gate-0 vulnerability artifact first, then beta/Lockdown differential with exact builds and same trigger"
		item.RejectIf = "bonus lane is pursued without an underlying valid high-impact vulnerability"
		if strings.TrimSpace(cue.Preconditions) != "" {
			item.Why = "bonus only: " + cue.Preconditions
		} else {
			item.Why = "bonus only; multiplier does not replace a base vulnerability"
		}
	}
	if bountyCueNeedsNewSurfaceScout(cue) {
		item.Kind = "new-surface-scout"
		item.Priority = minInt(item.Priority, 72)
		item.RequiredArtifact = "one-cycle scout only: Safari/quarantine baseline, spctl/unified-log evidence, and a concrete bypass/variant path before this can outrank proven APPLEWORM lanes"
		item.RejectIf = "Gatekeeper/quarantine public-intel cue is treated as project-proven work or packaged without a complete standard-open bypass artifact"
		item.Why = "scout unfamiliar surface: " + item.Why
	}
	if bountyCueNeedsTCCImpactUpgrade(row, cue) {
		item.Kind = yieldQueueKindImpactUpgrade
		item.Priority = minInt(item.Priority, 82)
		item.Skill = "sideeffect-to-impact-upgrade"
		item.RequiredArtifact = "TCC Target Flag/TCC.db mutation, App-Sandbox escape plus TCC flag, or a non-TCC chain impact; protected bytes without TCC Target Flag is low-ceiling macOS evidence"
		item.RejectIf = "macOS-only TCC side effect is treated as a $100K standalone sensitive-data bounty without Target Flag or chain upgrade"
		item.Why = "upgrade required: " + item.Why
	}
	return item
}

func bountyWhyForCue(row bountyRankRow, cue intelligence.ResearchIntelCue) string {
	summary := strings.TrimSpace(cue.Primitive)
	if summary == "" {
		summary = strings.TrimSpace(cue.HarnessIdea)
	}
	if summary == "" {
		summary = strings.TrimSpace(cue.Title)
	}
	if summary == "" {
		summary = strings.TrimSpace(row.NextUpgrade)
	}
	if title := strings.TrimSpace(cue.Title); title != "" && title != summary {
		summary = title + ": " + summary
	}
	summary = strings.Join(strings.Fields(summary), " ")
	return fmt.Sprintf("%s ceiling $%d EV %.0f; %s", row.BountyTier, row.MaxRewardUSD, row.ExpectedValue, summary)
}

func sortYieldNextItems(items []yieldNextItem) {
	sort.SliceStable(items, func(i, j int) bool {
		return yieldNextItemRanksAhead(items[i], items[j])
	})
}

func yieldNextItemRanksAhead(a, b yieldNextItem) bool {
	if yieldNextCriticalOutputStaleFrontWork(a) && !yieldNextCriticalOutputStaleProtectedPreceder(b) {
		return true
	}
	if yieldNextCriticalOutputStaleFrontWork(b) && !yieldNextCriticalOutputStaleProtectedPreceder(a) {
		return false
	}
	if yieldNextTypedExecutablePayoutWork(a) && yieldNextDisplayOnlyLeafAttributionWork(b) {
		return true
	}
	if yieldNextTypedExecutablePayoutWork(b) && yieldNextDisplayOnlyLeafAttributionWork(a) {
		return false
	}
	if yieldNextHasRunnableInstruction(a) && yieldNextAppleCVEVariantCommandlessContext(b) {
		return true
	}
	if yieldNextHasRunnableInstruction(b) && yieldNextAppleCVEVariantCommandlessContext(a) {
		return false
	}
	if yieldNextConcretePayoutFrontCandidate(a) && yieldNextContextualFrontWork(b) {
		return true
	}
	if yieldNextConcretePayoutFrontCandidate(b) && yieldNextContextualFrontWork(a) {
		return false
	}
	if yieldNextFreshHighRewardLead(a) && yieldNextHarnessInvalidCommandRepairWork(b) && !yieldNextCapabilityBlocksPayoutCandidate(b, a) {
		return true
	}
	if yieldNextFreshHighRewardLead(b) && yieldNextHarnessInvalidCommandRepairWork(a) && !yieldNextCapabilityBlocksPayoutCandidate(a, b) {
		return false
	}
	scoreA := yieldNextActionabilityScore(a)
	scoreB := yieldNextActionabilityScore(b)
	if scoreA != scoreB {
		return scoreA > scoreB
	}
	if a.Priority != b.Priority {
		return a.Priority > b.Priority
	}
	if a.RewardCeilingUSD != b.RewardCeilingUSD {
		return a.RewardCeilingUSD > b.RewardCeilingUSD
	}
	// Crit-steer Phase 2 (project-appleworm-crit-landing-funnel-diagnosis-2026-11-05):
	// among leads already tied on actionability score, priority, and reward
	// ceiling, prefer the flag-capable (crit-tier) class so an equal-tier tie
	// breaks toward a lead that can reach a Target-Flag capture rather than
	// flag-incapable codec/parser work. Tie-oriented only: it fires solely when
	// score, priority, and reward ceiling are all equal, so it can never invert
	// those orderings. Keyed off the single-source learning.FlagCapableClass set
	// via the same routing identity the verdict term rewards.
	if fa, fb := yieldNextItemFlagCapable(a), yieldNextItemFlagCapable(b); fa != fb {
		return fa
	}
	if a.ExpectedValue != b.ExpectedValue {
		return a.ExpectedValue > b.ExpectedValue
	}
	return yieldNextSortKey(a) < yieldNextSortKey(b)
}

// yieldNextItemFlagCapable reports whether a lead's routing-identity coverage
// class is flag-capable (can reach a Target-Flag capture / crit-tier payout
// rung). It uses the SAME skillCoverageClass identity the verdict term rewards
// (item.Skill, item.LeadKey, item.Vicinity) so selection steering and realized
// reward stay consistent, keyed off the single-source learning.IsFlagCapableClass
// set. [crit-steer Phase 2]
func yieldNextItemFlagCapable(item yieldNextItem) bool {
	return learning.IsFlagCapableClass(skillCoverageClass(item.Skill, item.LeadKey, item.Vicinity))
}

func yieldNextCriticalOutputStaleFrontWork(item yieldNextItem) bool {
	key := strings.TrimSpace(item.LeadKey)
	return item.Kind == yieldQueueKindCapabilityOpportunity &&
		(key == criticalOutputStaleLeadKey || strings.HasPrefix(key, criticalOutputStaleLeadKey+":")) &&
		item.Priority >= 200
}

func yieldNextCriticalOutputStaleProtectedPreceder(item yieldNextItem) bool {
	switch item.Kind {
	case "blocker-unlock", yieldQueueKindPackageUpgrade, yieldQueueKindPackageRepair:
		return true
	default:
		return yieldNextRuntimeMutationContinuationWork(item)
	}
}

func cloudCapModeActive() bool {
	info, err := os.Stat(filepath.Join("data", "learning", "pipeline_latest.json"))
	if err != nil {
		return false
	}
	if time.Since(info.ModTime()) > 2*time.Hour {
		return false
	}
	var doc struct {
		GeneratedAt string `json:"generated_at"`
		Metrics     struct {
			Hunter struct {
				Providers string `json:"providers"`
			} `json:"hunter"`
		} `json:"metrics"`
	}
	raw, err := os.ReadFile(filepath.Join("data", "learning", "pipeline_latest.json"))
	if err != nil || json.Unmarshal(raw, &doc) != nil {
		return false
	}
	if doc.GeneratedAt != "" {
		ts, err := time.Parse(time.RFC3339Nano, doc.GeneratedAt)
		if err != nil || time.Since(ts) > 2*time.Hour {
			return false
		}
	}
	status := hunterProviderStatuses(doc.Metrics.Hunter.Providers)
	if status["claude"] != "capped" && status["codex"] != "capped" {
		return false
	}
	// Claude is the primary hunter and K3 an independent cloud provider: while either is
	// healthy, preserve normal queue prioritization so high-reward hunts are not starved by
	// offline package work. A capped Codex alone is not a cloud cap.
	if status["claude"] == "ok" || status["k3"] == "ok" {
		return false
	}
	return true
}

// hunterProviderStatuses parses the runner's "providers=name:status/name:status" field into
// name -> status.
func hunterProviderStatuses(field string) map[string]string {
	field = strings.TrimPrefix(strings.ToLower(strings.TrimSpace(field)), "providers=")
	out := map[string]string{}
	for _, pair := range strings.Split(field, "/") {
		name, status, ok := strings.Cut(strings.TrimSpace(pair), ":")
		if ok {
			out[strings.TrimSpace(name)] = strings.TrimSpace(status)
		}
	}
	return out
}

func applyCloudCapModeShaping(items []yieldNextItem) []yieldNextItem {
	out := append([]yieldNextItem(nil), items...)
	sort.SliceStable(out, func(i, j int) bool {
		boostI := cloudCapModeBoost(out[i])
		boostJ := cloudCapModeBoost(out[j])
		if boostI != boostJ {
			return boostI > boostJ
		}
		return false
	})
	out = capYieldNextKindInFront(out, 10, yieldQueueKindPackageQuarantine, 2)
	out = capYieldNextKindInFront(out, 10, yieldQueueKindPackageRepair, 2)
	out = capYieldNextKindInFront(out, 10, yieldQueueKindPackageUpgrade, 2)
	return out
}

// cloudCapModeFinishingLaneBoost places the finishing lane (conversion-pressure) at the front of the
// deterministic tiers under a cloud cap. The finishing lane is the ONLY lane draining the measured
// primitive -> artifact cliff, and it is deterministic local work (drive a reached primitive to a
// distinct-victim artifact via disasm/harness), so a cloud cap must not bury it. It outranks the
// variant tier on actionability (named-victim finish-me ~263 vs variant ~183), so its boost must not
// sit below variantBoost either. Before this the switch had NO conversion-pressure case, so the lane
// scored 0 while every other live kind scored 70-90: live 2026-10-28, cloud-cap mode active
// (providers=claude:capped/...), applyCloudCapModeShaping moved the first finish-me row from rank 5
// to 160 and only the 1-slot floor ever reached the model window (first finish-me at rank 14 of 40).
const cloudCapModeFinishingLaneBoost = 90

func cloudCapModeBoost(item yieldNextItem) int {
	switch item.Kind {
	case yieldQueueKindConversionPressure:
		return cloudCapModeFinishingLaneBoost
	case yieldQueueKindCapabilityOpportunity:
		return 90
	case "webkit-sanitizer-lead":
		return 88
	case yieldQueueKindPackageQuarantine, yieldQueueKindPackageRepair, yieldQueueKindPackageUpgrade, yieldQueueKindPackageBlocker:
		return 86
	case yieldQueueKindVariantDiff, yieldQueueKindVariantMap, yieldQueueKindVariantMutation, yieldQueueKindVariantTriage, yieldQueueKindVariantNeedsDiff:
		return 84
	case yieldQueueKindVariantMissReview:
		return 70
	case "infra-watch":
		return 82
	case yieldQueueKindHardwareSynthesis, yieldQueueKindChainSynthesis, "new-surface-scout":
		return 78
	case "webkit-pattern-seed":
		return 76
	default:
		return 0
	}
}

// recentQueueService caches the latest pipeline telemetry so yield-plan next can
// rotate recently-served kinds out of the absolute front and let starved lanes run.
type recentQueueService struct {
	cyclesObserved   int
	starvationCycles int
	cyclesSince      map[string]int
}

func loadRecentQueueService() *recentQueueService {
	p := filepath.Join("data", "learning", "pipeline_latest.json")
	info, err := os.Stat(p)
	if err != nil {
		return nil
	}
	if time.Since(info.ModTime()) > 2*time.Hour {
		return nil
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		return nil
	}
	var doc struct {
		GeneratedAt string `json:"generated_at"`
		Metrics     struct {
			QueueService struct {
				CyclesObserved   int `json:"cycles_observed"`
				StarvationCycles int `json:"starvation_cycles"`
				ByKind           map[string]struct {
					CyclesSince int `json:"cycles_since"`
				} `json:"by_kind"`
			} `json:"queue_service"`
		} `json:"metrics"`
	}
	if json.Unmarshal(raw, &doc) != nil {
		return nil
	}
	if doc.GeneratedAt != "" {
		ts, err := time.Parse(time.RFC3339Nano, doc.GeneratedAt)
		if err != nil || time.Since(ts) > 2*time.Hour {
			return nil
		}
	}
	qs := doc.Metrics.QueueService
	out := &recentQueueService{
		cyclesObserved:   qs.CyclesObserved,
		starvationCycles: qs.StarvationCycles,
		cyclesSince:      make(map[string]int, len(qs.ByKind)),
	}
	for kind, rec := range qs.ByKind {
		out.cyclesSince[kind] = rec.CyclesSince
	}
	return out
}

// cyclesSinceForKind reports how many cycles ago a lane was last served.
//
// A lane with NO service record has never been served inside the observed
// window, which is MAXIMAL starvation, not "served this cycle". Reading the raw
// map returned Go's zero value 0 for an absent lane, so a never-served kind was
// indistinguishable from one served in the current cycle. That produced a
// self-reinforcing starvation trap in both directions: a never-served lane was
// skipped as a rotation candidate (`0 < recentThreshold` -> continue), and if it
// ever did reach the front it was immediately rotated away again as "recently
// served". Measured 2026-09-12 on 26A5425a: package-repair, package-upgrade,
// impact-upgrade, target-flag-upgrade, hardware-synthesis, chain-upgrade, and
// finding-audit held zero service records across 61 observed cycles while the
// pipeline kept firing "no service in 61 observed cycles" for them -- every one
// of those lanes converts Gate-0 artifacts into submissions.
//
// pipeline-metrics queueStarvationAlerts and adaptive-control starvedTargets
// already fall back to cycles_observed for a missing record; this makes the
// rotator agree with the detectors that keep alerting on it.
func (s *recentQueueService) cyclesSinceForKind(kind string) int {
	if s == nil {
		return 0
	}
	if v, ok := s.cyclesSince[kind]; ok {
		return v
	}
	return s.cyclesObserved
}

func enforceYieldNextServiceRotation(items []yieldNextItem, limit int) []yieldNextItem {
	if len(items) <= 1 || limit <= 1 {
		return items
	}
	if yieldNextFrontLocked(items[0]) {
		return items
	}
	svc := loadRecentQueueService()
	if svc == nil {
		return items
	}
	threshold := svc.starvationCycles
	if threshold <= 0 {
		threshold = 6
	}
	// A kind is "recently served" if it got a turn within the last third of the
	// starvation window. Rotate it out of the absolute front so other lanes run.
	recentThreshold := maxInt(1, threshold/3)
	frontKind := items[0].Kind
	frontCycles := svc.cyclesSinceForKind(frontKind)
	adminFront := frontKind == "blocker-unlock" && svc.cyclesObserved >= threshold
	if !adminFront && (frontCycles < 0 || frontCycles >= recentThreshold) {
		return items
	}
	window := minInt(limit, len(items))
	bestIdx := -1
	for i := 1; i < window; i++ {
		kind := items[i].Kind
		cycles := svc.cyclesSinceForKind(kind)
		if adminFront && (!yieldNextRunnableFrontCandidate(items[i]) || cycles < threshold) {
			continue
		}
		if !adminFront && cycles < recentThreshold {
			continue
		}
		if bestIdx < 0 || yieldNextItemRanksAhead(items[i], items[bestIdx]) {
			bestIdx = i
		}
	}
	if bestIdx < 0 {
		return items
	}
	return moveYieldNextItem(items, bestIdx, 0)
}

func yieldNextActionabilityScore(item yieldNextItem) int {
	status := strings.ToLower(strings.TrimSpace(item.Status))
	frontBlocked := yieldNextFrontBlockedStatus(item)
	score := item.Priority
	if yieldNextTypedExecutablePayoutWork(item) {
		score += 55
	}
	if yieldNextRuntimeMutationContinuationWork(item) {
		score += yieldNextRuntimeMutationContinuationBonus
	}
	if yieldNextFinishMeWork(item) {
		score += yieldNextFinishMeBonus
	}
	if strings.TrimSpace(item.CandidateVictim) != "" && strings.TrimSpace(item.BoundaryKind) != "" {
		score += yieldNextCandidateVictimBonus
	}
	if yieldNextAppleCVEVariantCommandlessContext(item) {
		score -= 40
	}
	if yieldNextDisplayOnlyLeafAttributionWork(item) {
		score -= 35
	}
	if !frontBlocked && item.Kind != "webkit-pattern-seed" {
		score += highRewardCeilingScore(item.RewardCeilingUSD)
	}
	if item.HardwareGated {
		score -= 180
	}
	statusPenalty := maxInt(yieldNextActionabilityStatusPenalty(item.Status), yieldNextActionabilityStatusPenalty(item.StatusSubstatus))
	if frontBlocked {
		statusPenalty = maxInt(statusPenalty, 140)
	}
	score -= statusPenalty
	score += yieldNextChainAdvisoryScore(item)
	hay := strings.ToLower(strings.Join([]string{
		item.Kind,
		item.LeadKey,
		item.Vicinity,
		item.Stage,
		item.Skill,
		item.NextCommand,
		item.Why,
		item.RequiredArtifact,
		item.RejectIf,
	}, " "))
	switch item.Kind {
	case yieldQueueKindChainSynthesis:
		score -= 35
	case yieldQueueKindZeroClickScout:
		// The scout producer already encodes reward and context in Priority. Do not
		// add another front bias; concrete conversion rows must break ties above it.
	case "blocker-unlock":
		score += 110
	case "webkit-sanitizer-lead":
		score += 18
	case "webkit-pattern-seed":
		score -= 10
	case yieldQueueKindChainBridge:
		score -= 55
	case yieldQueueKindPackageRepair:
		score += 12
		// Quarantined packages that need manual curation (EDIT placeholder,
		// uncurated scratch evidence, analyst reject, missing Gate-0 artifact)
		// cannot be fixed by mechanical package-quarantine-repair. Without this
		// penalty their $1M reward ceiling would keep them ahead of actionable
		// variant-diff / finding-audit rows and recreate queue starvation.
		if containsAny(hay, "edit placeholder", "uncurated strategy/work scratch evidence", "analyst: risk=", "no gate-0 runtime artifact") {
			score -= 75
		}
		score += 8
	case yieldQueueKindCapabilityOpportunity:
		score += 90
	case yieldQueueKindHighRewardRecovery:
		if status != "cooldown" {
			score += 75
		}
	case yieldQueueKindChainLaneCluster:
		if item.RewardCeilingUSD > 0 && item.RewardCeilingUSD < 500000 {
			score -= 20
		}
	case yieldQueueKindChainUpgrade, yieldQueueKindConversionPressure:
		score += 8
	case yieldQueueKindFirmwareStaticLead, yieldQueueKindBootromPatternReplay:
		score += 5
	case yieldQueueKindExplorationRecovery:
		if status == "interrupt" {
			score += 60
		} else {
			score -= 35
		}
	case yieldQueueKindStaleStage:
		score -= 20
	case yieldQueueKindHardwareSynthesis:
		score += 4
	case "known-wall":
		score -= 130
	}
	// Realized Apple verdicts reorder selection here too, not only in the bounty ranker. The term is
	// two-sided like learning.VerdictRealizedFactor and is withheld from blocked or hardware-gated rows,
	// so a class with a paid ticket can never lift a row past its own blocker and a struck class never
	// reorders rows that are already parked. A known-wall row is a report of a wall, not hunt work:
	// payout history must never move it.
	if !frontBlocked && !item.HardwareGated && item.Kind != "known-wall" {
		score += yieldNextVerdictScoreTerm(item)
	}
	if yieldNextSuppressTextPriorityBonuses(item) {
		return score
	}
	if containsAny(hay, "package-lint", "package lint", yieldQueueKindPackageBlocker, yieldQueueKindPackageRepair, yieldQueueKindPackageUpgrade) {
		score -= 12
	}
	if strings.Contains(hay, "quicklook") && (strings.Contains(hay, "fda") || strings.Contains(hay, "file-read") || strings.Contains(hay, "protected")) {
		score += 18
	} else if strings.Contains(hay, "fda") || strings.Contains(hay, "full disk access") || strings.Contains(hay, "tcc") || strings.Contains(hay, "confused-deputy") || strings.Contains(hay, "protected-data") || strings.Contains(hay, "backupd") {
		score += 14
	}
	if strings.Contains(hay, "iosurface") || strings.Contains(hay, "gpu") || strings.Contains(hay, "iokit") || strings.Contains(hay, "userclient") {
		score += 10
	}
	if strings.Contains(hay, "safari") || strings.Contains(hay, "webkit") || strings.Contains(hay, "webcontent") || strings.Contains(hay, "browser") {
		score += 8
	}
	return score
}

func yieldNextHarnessInvalidCommandRepairWork(item yieldNextItem) bool {
	return item.Kind == yieldQueueKindCapabilityOpportunity && strings.HasPrefix(strings.ToLower(strings.TrimSpace(item.LeadKey)), "capability-opportunity:harness-invalid-command-repair:")
}

func yieldNextFreshHighRewardLead(item yieldNextItem) bool {
	return item.Kind == yieldQueueKindHighRewardLead &&
		item.Priority >= 70 &&
		!item.HardwareGated &&
		!yieldNextFrontBlockedStatus(item)
}

func yieldNextHasRunnableInstruction(item yieldNextItem) bool {
	if strings.TrimSpace(item.NextCommand) != "" {
		return true
	}
	return item.ExecutionIntent != nil && strings.TrimSpace(item.ExecutionIntent.Kind) != ""
}

func yieldNextTypedExecutablePayoutWork(item yieldNextItem) bool {
	if item.ExecutionIntent == nil || strings.TrimSpace(item.ExecutionIntent.Kind) == "" {
		return false
	}
	if item.HardwareGated || yieldNextFrontBlockedStatus(item) {
		return false
	}
	switch item.Kind {
	case yieldQueueKindVariantMutation, yieldQueueKindVariantTriage, yieldQueueKindVariantDiff:
		return item.Priority >= 100 || item.RewardCeilingUSD >= 100000
	default:
		return item.RewardCeilingUSD >= 250000
	}
}

// yieldNextRuntimeMutationContinuationBonus is the actionability bonus a typed variant-mutation
// continuation earns: the breadth-continuation work a reached primitive has to compete with.
// yieldNextFinishMeBonus is defined AS that value, not as a second copy of 135, so the finishing lane
// stays comparable to the breadth it competes with and the two cannot drift apart silently. Before this
// term the lane scored a flat +8 (yieldQueueKindChainUpgrade/ConversionPressure case below), so a reached
// primitive with a named victim lost to every fresh breadth lead while the escalation ledger piled up
// 506 primitive-stage leads against 5 artifacts (discovery_backlog_gate.go).
const (
	yieldNextRuntimeMutationContinuationBonus = 135
	yieldNextFinishMeBonus                    = yieldNextRuntimeMutationContinuationBonus
	// yieldNextCandidateVictimBonus boosts a lead that names a typed distinct victim across a real
	// boundary (candidateVictimFamily) -- the property every realized Apple win shares -- so it outranks
	// a victimless lead of equal reward at SELECTION. Below the reached-primitive finish-me bonus (this
	// is an entry-time prior, not a reached primitive), comparable to the typed-payout bump.
	yieldNextCandidateVictimBonus = 60
)

// yieldNextFinishMeWork reports whether a row earns the finish-me bonus: a finishing-lane row (the
// typed FinishMe marker, never the Why text) that names its candidate victim and is neither blocked
// nor hardware-gated. A reached primitive with no named victim has nothing concrete to finish against
// yet, so it stays visible in the queue but earns no bonus.
func yieldNextFinishMeWork(item yieldNextItem) bool {
	return item.Kind == yieldQueueKindConversionPressure &&
		item.FinishMe &&
		strings.TrimSpace(item.FinishVictim) != "" &&
		!item.HardwareGated &&
		!yieldNextFrontBlockedStatus(item)
}

// yieldNextVerdictScoreWeight converts the multiplier learning.VerdictRealizedFactor reports (bounded
// [0.5, 1.6], two-sided) into actionability points: a class at the 1.6 ceiling earns +60, about one
// reward-ceiling tier (highRewardCeilingScore tops out at +65), and a reject-only class at the 0.5 floor
// loses 50, so realized Apple verdicts reorder rows without swamping the typed signals above (the
// finish-me bonus alone is 135).
const yieldNextVerdictScoreWeight = 100.0

// yieldNextVerdictFactorTTL bounds how long a class factor is reused. yieldNextActionabilityScore runs
// inside sort comparators (thousands of calls per queue build) and learning.VerdictRealizedFactor
// re-reads the whole verdict ledger on every call, so the factor is memoized per class and per data root.
const yieldNextVerdictFactorTTL = 2 * time.Second

var (
	// yieldNextVerdictFactorFor is swappable so tests can inject a ledger without file IO.
	yieldNextVerdictFactorFor = learning.VerdictRealizedFactor

	yieldNextVerdictFactorMu   sync.Mutex
	yieldNextVerdictFactors    = map[string]float64{}
	yieldNextVerdictFactorAt   time.Time
	yieldNextVerdictFactorRoot string
)

func yieldNextVerdictFactor(class string) float64 {
	root := learning.DataRoot()
	yieldNextVerdictFactorMu.Lock()
	defer yieldNextVerdictFactorMu.Unlock()
	if root != yieldNextVerdictFactorRoot || time.Since(yieldNextVerdictFactorAt) > yieldNextVerdictFactorTTL {
		yieldNextVerdictFactors = map[string]float64{}
		yieldNextVerdictFactorRoot = root
		yieldNextVerdictFactorAt = time.Now()
	}
	if factor, ok := yieldNextVerdictFactors[class]; ok {
		return factor
	}
	factor := yieldNextVerdictFactorFor(class)
	yieldNextVerdictFactors[class] = factor
	return factor
}

// yieldNextVerdictScoreTerm is the Go half of the realized-verdict feed: the same learning.VerdictRealizedFactor
// the bounty ranker multiplies lead EV by, applied to the row's coverage class. The class comes from the
// row's routing identity (skill, then lead key / vicinity) through the same win-class vocabulary the
// verdict ledger classifies surfaces with (skillCoverageClass; a row no class maps falls back to its skill
// name, which the ledger has no verdicts for). This is a bounded two-sided score term, never a gate: no
// verdict history yields 0, so an empty ledger leaves every ordering unchanged; paid/accepted classes rise
// and a class Apple keeps rejecting sinks exactly as far as the factor says, the same demotion the bounty,
// coverage and hot-target rankers already apply. It used to clamp factors below 1.0 to zero, a promote-only
// copy of the factor's contract that went stale when the factor became two-sided (b14384cc).
func yieldNextVerdictScoreTerm(item yieldNextItem) int {
	class := strings.TrimSpace(skillCoverageClass(item.Skill, item.LeadKey, item.Vicinity))
	if class == "" {
		return 0
	}
	return int(math.Round((yieldNextVerdictFactor(class) - 1.0) * yieldNextVerdictScoreWeight))
}

func yieldNextRuntimeMutationContinuationWork(item yieldNextItem) bool {
	if item.Kind != yieldQueueKindVariantMutation || !yieldNextTypedExecutablePayoutWork(item) {
		return false
	}
	intent := item.ExecutionIntent
	return intent != nil &&
		strings.EqualFold(strings.TrimSpace(intent.Kind), "apple-cve-variant-mutation") &&
		strings.TrimSpace(intent.LeadKey) != "" &&
		strings.TrimSpace(item.NextCommand) != ""
}

func yieldNextDisplayOnlyLeafAttributionWork(item yieldNextItem) bool {
	if item.ExecutionIntent != nil {
		return false
	}
	if item.Kind != yieldQueueKindVariantDiff || item.HardwareGated || yieldNextFrontBlockedStatus(item) {
		return false
	}
	stage := strings.ToLower(strings.TrimSpace(item.Stage))
	status := strings.ToLower(strings.TrimSpace(item.Status))
	return stage == "leaf-attribution" &&
		(status == "changed-leaf-required" || status == "needs-diff" || status == "diffed")
}

func yieldNextAppleCVEVariantCommandlessContext(item yieldNextItem) bool {
	if item.ExecutionIntent != nil && strings.TrimSpace(item.ExecutionIntent.Kind) != "" {
		return false
	}
	if strings.TrimSpace(item.NextCommand) != "" || !strings.HasPrefix(strings.TrimSpace(item.LeadKey), "apple-cve-") {
		return false
	}
	switch item.Kind {
	case yieldQueueKindVariantMap, yieldQueueKindVariantDiff, yieldQueueKindVariantTriage:
		return true
	default:
		return false
	}
}

func yieldNextChainAdvisoryScore(item yieldNextItem) int {
	if !yieldNextChainAdvisoryKind(item.Kind) {
		return 0
	}
	score := 0
	probability := chainClampProbability(item.ChainProbability)
	if probability > 0 {
		score += int(probability * 24)
	}
	if item.ConfirmationDebt > 0 && !yieldNextFrontBlockedStatus(item) {
		if item.RewardCeilingUSD >= 250000 {
			score += minInt(24, item.ConfirmationDebt*8)
		} else if item.RewardCeilingUSD >= 100000 {
			score += minInt(12, item.ConfirmationDebt*4)
		}
	}
	if item.ConfirmationDebt == 0 && probability >= 0.85 {
		score += 8
	}
	if probability > 0 && probability < 0.05 {
		score -= 8
	}
	return score
}

func yieldNextChainAdvisoryKind(kind string) bool {
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case yieldQueueKindChainAdmission, yieldQueueKindChainUpgrade, yieldQueueKindChainLaneCluster, yieldQueueKindChainBridge, yieldQueueKindChainCompose, yieldQueueKindConversionPressure:
		return true
	default:
		return false
	}
}

func yieldNextSuppressTextPriorityBonuses(item yieldNextItem) bool {
	if item.Kind == "webkit-pattern-seed" {
		return true
	}
	if item.Kind == memunsafeRadarKind {
		return true
	}
	lead := strings.ToLower(strings.TrimSpace(item.LeadKey))
	if item.Kind == yieldQueueKindHighRewardRecovery && strings.HasPrefix(lead, "high-reward-recovery:") && strings.HasSuffix(lead, "-admission") {
		return true
	}
	return item.Kind == yieldQueueKindHighRewardRecovery && strings.EqualFold(strings.TrimSpace(item.Status), "admission-delta-acquisition")
}

func highRewardCeilingScore(rewardCeilingUSD int) int {
	switch {
	case rewardCeilingUSD >= 2000000:
		return 65
	case rewardCeilingUSD >= 1000000:
		return 50
	case rewardCeilingUSD >= 500000:
		return 40
	case rewardCeilingUSD >= 250000:
		return 25
	default:
		return 0
	}
}

func yieldNextCurrentHostAppleCVEVariantDiff(item yieldNextItem, hostVersion string) bool {
	if item.Kind != yieldQueueKindVariantDiff || item.HardwareGated || yieldNextFrontBlockedStatus(item) {
		return false
	}
	if strings.ToLower(strings.TrimSpace(item.CVEProduct)) != "macos" {
		return false
	}
	if !appleCVEVersionSameLine(item.CVEVersion, hostVersion) {
		return false
	}
	return item.RewardCeilingUSD >= 100000 || item.Priority >= 180
}

func yieldNextCurrentHostVariantDiffPressure(items []yieldNextItem, hostVersion string) bool {
	count := 0
	for _, item := range items {
		if yieldNextCurrentHostAppleCVEVariantDiff(item, hostVersion) {
			count++
		}
	}
	return count >= 6
}

func yieldNextFocusSpec() string {
	raw := ""
	var doc struct {
		Focus string `json:"focus"`
	}
	if b, err := os.ReadFile(filepath.Join("data", "focus.json")); err == nil && json.Unmarshal(b, &doc) == nil {
		raw = doc.Focus
	}
	if strings.TrimSpace(raw) == "" {
		raw = os.Getenv("APPLEWORM_FOCUS")
	}
	return strings.ToLower(strings.TrimSpace(raw))
}

func yieldNextPreferMemoryFocusActive() bool {
	for _, part := range strings.Split(yieldNextFocusSpec(), ",") {
		switch strings.TrimSpace(part) {
		case "prefer-memory", "prefer-memcorrupt", "memory-lean", "memory-corruption", "memcorrupt", "memory", "memory-safety-codec", "integer-overflow", "type-confusion":
			return true
		}
	}
	return false
}

func yieldNextMemoryFocusCandidate(item yieldNextItem) bool {
	if item.HardwareGated || yieldNextFrontBlockedStatus(item) {
		return false
	}
	switch strings.TrimSpace(item.Kind) {
	case memunsafeRadarKind:
		return true
	case yieldQueueKindStaticLead:
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(item.LeadKey)), "static-lead:memunsafe-radar-") {
			return true
		}
	}
	switch strings.ToLower(strings.TrimSpace(item.Skill)) {
	case "memory-unsafe-radar", "memory-safety-codec", "pac-dataonly-escalation", "hardware-accelerator-kext":
		return true
	}
	if item.ConversionContract != nil && yieldNextMemoryPrimitivePattern(item.ConversionContract.PatternKind) {
		return true
	}
	return false
}

func yieldNextMemoryPrimitivePattern(pattern string) bool {
	switch strings.ToLower(strings.TrimSpace(pattern)) {
	case "trusted-length-index",
		"overflow-or-allocation-size-guard",
		"external-analyzer-memory-corruption",
		"oob-read",
		"oob-write",
		"stack-overflow",
		"integer-overflow",
		"memory-safety",
		"dynamic-type-assumption",
		"refcount-lifetime-window",
		"unlocked-shared-state":
		return true
	default:
		return false
	}
}

func promoteYieldNextMemoryFocusFront(items []yieldNextItem, limit int) []yieldNextItem {
	if !yieldNextPreferMemoryFocusActive() || len(items) <= 1 || limit <= 1 {
		return items
	}
	window := minInt(limit, len(items))
	protectedWindow := minInt(3, window)
	if yieldNextWindowHas(items, protectedWindow, yieldNextMemoryFocusCandidate) {
		return items
	}
	bestIdx := -1
	for idx := protectedWindow; idx < len(items); idx++ {
		if !yieldNextMemoryFocusCandidate(items[idx]) {
			continue
		}
		if bestIdx < 0 || yieldNextItemRanksAhead(items[idx], items[bestIdx]) {
			bestIdx = idx
		}
	}
	if bestIdx < 0 {
		return items
	}
	insertAt := yieldNextMemoryFocusInsertAt(items, window)
	if bestIdx <= insertAt {
		return items
	}
	return moveYieldNextItem(items, bestIdx, insertAt)
}

func yieldNextMemoryFocusInsertAt(items []yieldNextItem, window int) int {
	insertAt := 0
	maxProtectedPreceders := minInt(2, minInt(window, len(items)))
	for insertAt < maxProtectedPreceders && yieldNextMemoryFocusProtectedPreceder(items[insertAt]) {
		insertAt++
	}
	return insertAt
}

func yieldNextMemoryFocusProtectedPreceder(item yieldNextItem) bool {
	return item.Kind == "blocker-unlock" || yieldNextFrontLocked(item) || yieldNextConcretePayoutFrontCandidate(item)
}

func diversifyYieldNextItems(items []yieldNextItem, limit int) []yieldNextItem {
	if len(items) <= 1 {
		return items
	}
	if limit <= 0 || limit > len(items) {
		limit = len(items)
	}
	if limit <= 1 {
		return items
	}
	currentHostVersion := normalizeAppleCVEVariantVersion(hostOSForYieldNext().Version)
	currentHostVariantDiffPressure := yieldNextCurrentHostVariantDiffPressure(items, currentHostVersion)
	variantDiffFrontCap := 3
	variantDiffWindowCap := 4
	variantDiffTotalCap := 12
	if currentHostVariantDiffPressure {
		variantDiffFrontCap = minInt(10, limit)
		variantDiffWindowCap = minInt(12, limit)
		variantDiffTotalCap = 24
	}
	promotions := []struct {
		insertAt int
		match    func(yieldNextItem) bool
	}{
		{
			insertAt: minInt(1, limit-1),
			match: func(item yieldNextItem) bool {
				return currentHostVariantDiffPressure &&
					yieldNextCurrentHostAppleCVEVariantDiff(item, currentHostVersion)
			},
		},
		{
			insertAt: minInt(1, limit-1),
			match: func(item yieldNextItem) bool {
				return item.Kind == yieldQueueKindCombinedVicinity &&
					len(item.RelatedLeadKeys) >= 2 &&
					item.Priority >= 90 &&
					item.RewardCeilingUSD >= 500000
			},
		},
		{
			insertAt: minInt(2, limit-1),
			match: func(item yieldNextItem) bool {
				return item.Kind == yieldQueueKindHighRewardLead &&
					yieldNextHighPayoutFrontCandidate(item)
			},
		},
		{
			insertAt: minInt(3, limit-1),
			match: func(item yieldNextItem) bool {
				return item.Kind == "research-intel-precondition" &&
					item.Priority >= 90 &&
					item.RewardCeilingUSD >= 500000
			},
		},
		{
			insertAt: minInt(4, limit-1),
			match: func(item yieldNextItem) bool {
				return item.Kind == yieldQueueKindZeroClickScout &&
					item.Priority >= 70 &&
					item.RewardCeilingUSD >= 500000
			},
		},
		{
			insertAt: minInt(4, limit-1),
			match: func(item yieldNextItem) bool {
				return item.Kind == yieldQueueKindChainUpgrade &&
					yieldNextHighPayoutFrontCandidate(item)
			},
		},
		{
			insertAt: minInt(5, limit-1),
			match: func(item yieldNextItem) bool {
				return limit >= 6 &&
					item.Kind == yieldQueueKindExplorationRecovery &&
					item.Priority >= 70
			},
		},
		// Starved high-value lanes that sit behind the variant-diff / chain-upgrade
		// front for many cycles. A single slot each prevents queue starvation alerts
		// and keeps profit-adjacent work (submissions, CVE triage, chain synthesis)
		// from rotting while still leaving the absolute top actionability row first.
		{
			insertAt: minInt(2, limit-1),
			match: func(item yieldNextItem) bool {
				return item.Kind == yieldQueueKindVariantMutation &&
					item.Priority >= 100 &&
					item.RewardCeilingUSD >= 100000
			},
		},
		{
			insertAt: minInt(2, limit-1),
			match: func(item yieldNextItem) bool {
				return item.Kind == yieldQueueKindVariantTriage &&
					item.Priority >= 100 &&
					item.RewardCeilingUSD >= 100000
			},
		},
		{
			insertAt: minInt(3, limit-1),
			match: func(item yieldNextItem) bool {
				return item.Kind == yieldQueueKindPackageRepair &&
					item.Priority >= 90
			},
		},
		{
			insertAt: minInt(4, limit-1),
			match: func(item yieldNextItem) bool {
				return item.Kind == yieldQueueKindCombinedVicinity &&
					len(item.RelatedLeadKeys) >= 2 &&
					item.Priority >= 90 &&
					item.RewardCeilingUSD >= 100000
			},
		},
		{
			insertAt: minInt(5, limit-1),
			match: func(item yieldNextItem) bool {
				return item.Kind == yieldQueueKindChainSynthesis &&
					item.Priority >= 90
			},
		},
		{
			insertAt: minInt(6, limit-1),
			match: func(item yieldNextItem) bool {
				return limit >= 7 &&
					item.Kind == memunsafeRadarKind &&
					item.Priority >= 120
			},
		},
		{
			insertAt: minInt(6, limit-1),
			match: func(item yieldNextItem) bool {
				return item.Kind == yieldQueueKindVariantDiff &&
					!item.HardwareGated &&
					item.Priority >= 110 &&
					item.RewardCeilingUSD >= 250000 &&
					!yieldNextFrontBlockedStatus(item)
			},
		},
		{
			insertAt: minInt(7, limit-1),
			match: func(item yieldNextItem) bool {
				return item.Kind == yieldQueueKindChainLaneCluster &&
					item.Priority >= 85 &&
					item.RewardCeilingUSD >= 100000
			},
		},
		{
			insertAt: minInt(8, limit-1),
			match: func(item yieldNextItem) bool {
				return item.Kind == yieldQueueKindChainUpgrade &&
					item.Priority >= 90 &&
					item.RewardCeilingUSD >= 100000 &&
					!yieldNextHighPayoutFrontCandidate(item)
			},
		},
	}
	out := append([]yieldNextItem(nil), items...)
	for _, promotion := range promotions {
		prefixLimit := minInt(promotion.insertAt+1, limit)
		if yieldNextWindowHas(out, prefixLimit, promotion.match) {
			continue
		}
		idx := yieldNextFindAfter(out, prefixLimit, promotion.match)
		if idx < 0 {
			continue
		}
		item := out[idx]
		out = append(out[:idx], out[idx+1:]...)
		insertAt := minInt(promotion.insertAt, len(out))
		out = append(out, yieldNextItem{})
		copy(out[insertAt+1:], out[insertAt:])
		out[insertAt] = item
	}
	hardwareMatch := func(item yieldNextItem) bool {
		return item.Kind == yieldQueueKindHardwareSynthesis && item.Priority >= 80
	}
	if !yieldNextWindowHas(out, limit, hardwareMatch) {
		if insertAt := yieldNextHardwarePromotionInsertAt(out, limit); insertAt >= 0 {
			if idx := yieldNextFindAfter(out, limit, hardwareMatch); idx >= 0 {
				out = moveYieldNextItem(out, idx, insertAt)
			}
		}
	}
	out = promoteYieldNextKindCoverage(out, limit, yieldQueueKindHardwareSynthesis, 3, yieldNextHardwarePromotionInsertAt(out, limit))
	out = promoteYieldNextKindCoverage(out, limit, yieldQueueKindVariantDiff, 2, minInt(6, limit-1))
	out = capYieldNextKindInFront(out, limit, yieldQueueKindChainUpgrade, 3)
	out = capYieldNextKindInFront(out, limit, yieldQueueKindStaleStage, 2)
	out = capYieldNextKindInFront(out, limit, yieldQueueKindHardwareSynthesis, 1)
	out = capYieldNextKindInFront(out, limit, yieldQueueKindFirmwareStaticLead, 1)
	out = capYieldNextKindInFront(out, limit, yieldQueueKindBootromPatternReplay, 1)
	out = capYieldNextKindInFront(out, limit, yieldQueueKindVariantDiff, variantDiffFrontCap)
	out = capYieldNextKindInFront(out, limit, yieldQueueKindVariantMissReview, 1)
	// A single high-reward-recovery row at the front is enough; multiple rows of
	// this kind in the front window starve package-repair, hardware-synthesis,
	// firmware-static-lead, new-surface-scout, and finding-audit lanes that also
	// need service cycles to avoid queue-rot alerts.
	out = capYieldNextKindInFront(out, limit, yieldQueueKindHighRewardRecovery, 1)
	// The Apple CVE miss-review lane is the loop's own coverage-gap engine ("why
	// did APPLEWORM not find this CVE before publication"). Its rows rank below the
	// 20-row window that hunterYieldQueueFetchLimit and the pipeline collector
	// both observe, so with 3499 rows required and none complete the lane was
	// never served and every snapshot alerted "yield queue has no
	// cve-miss-review". Guarantee it the same single tail slot as known-wall.
	// Self-gating: a no-op when the lane has no backlog.
	out = reassertYieldNextTailCoverage(out, limit)
	out = capYieldNextNoProgressBridgesInFront(out, limit)
	out = promoteYieldNextPayoutAheadOfDeferrableWork(out, limit)
	out = restoreYieldNextBestActionabilityFront(out)
	out = promoteYieldNextRunnableAheadOfNoProgressFront(out)
	// Service-aware rotation: if the absolute front is a kind that already got a
	// turn recently, swap in the highest-priority starved lane. Without this, a
	// single long-running high-reward-recovery or heavy package row sits at #0
	// forever and every other lane rots with "queue starvation" alerts.
	out = enforceYieldNextServiceRotation(out, limit)
	// Final guard: high-volume low-actionability kinds must not be restored back into
	// the front after the earlier diversification passes.
	out = capYieldNextKindInFront(out, limit, yieldQueueKindFirmwareStaticLead, 1)
	out = capYieldNextKindInFront(out, limit, yieldQueueKindBootromPatternReplay, 1)
	out = capYieldNextKindInFront(out, limit, yieldQueueKindVariantDiff, variantDiffFrontCap)
	out = capYieldNextKindInFront(out, limit, yieldQueueKindVariantMissReview, 1)
	// Global ceiling across the whole yielded window so one static producer cannot
	// monopolize every slot that a worker might pick up.
	out = capYieldNextMatchInFront(out, limit, limit, 2, func(item yieldNextItem) bool {
		return item.Kind == yieldQueueKindFirmwareStaticLead
	})
	out = capYieldNextMatchInFront(out, limit, limit, 1, func(item yieldNextItem) bool {
		return item.Kind == yieldQueueKindBootromPatternReplay
	})
	out = capYieldNextMatchInFront(out, limit, limit, variantDiffWindowCap, func(item yieldNextItem) bool {
		return item.Kind == yieldQueueKindVariantDiff
	})
	out = promoteYieldNextMemoryFocusFront(out, limit)
	// Hard total ceilings on high-volume producers so one kind cannot monopolize
	// the autonomous window and starve other high-reward lanes. Keeps the highest-
	// priority rows of each kind because the input is already sorted.
	// Per-platform caps on variant-diff keep macOS, iOS, and iPadOS representation
	// now that cross-platform ID collisions no longer hide the mobile lanes.
	for _, platform := range []string{"macos", "ios", "ipados"} {
		prefix := "[" + platform + "]"
		out = limitYieldNextMatchTotal(out, func(item yieldNextItem) bool {
			return item.Kind == yieldQueueKindVariantDiff &&
				strings.HasPrefix(item.Why, prefix) &&
				!yieldNextCurrentHostAppleCVEVariantDiff(item, currentHostVersion)
		}, 4)
	}
	out = limitYieldNextKindTotal(out, yieldQueueKindVariantDiff, variantDiffTotalCap)
	// The producer emits a wider triage pool than this ceiling; trimming HERE, after the autonomous
	// filters and the actionability sort, keeps the best-ranked survivors instead of the head of line.
	out = limitYieldNextKindTotal(out, yieldQueueKindVariantTriage, yieldNextVariantTriageTotalCap())
	out = limitYieldNextKindTotal(out, yieldQueueKindFirmwareStaticLead, 5)
	out = limitYieldNextKindTotal(out, yieldQueueKindBootromPatternReplay, 2)
	out = limitYieldNextStaticBreadthTotal(out, limit)
	out = limitYieldNextKindTotal(out, yieldQueueKindChainUpgrade, 10)
	out = limitYieldNextKindTotal(out, yieldQueueKindStaleStage, 10)
	// Keep advisory capability work visible, but never let later actionability or
	// service-rotation passes restore it ahead of concrete executable hunt work.
	out = promoteYieldNextPayoutAheadOfDeferrableWork(out, minInt(limit, len(out)))
	out = promoteYieldNextInterruptCoverageRecovery(out, minInt(limit, len(out)))
	out = promoteYieldNextMemoryFocusFront(out, minInt(limit, len(out)))
	// Final re-assert: see reassertYieldNextTailCoverage. The single tail slot is
	// only durable if it is re-applied after EVERY reordering pass above.
	out = reassertYieldNextTailCoverage(out, limit)
	out = reassertYieldNextLifecycleReservations(out, limit)
	out = promoteYieldNextOutputConversionFront(out, limit)
	// The two floors only swap a row in from beyond the window for a displaceable back-half row, and
	// each protects the other's rows (see the victim predicates), so their order is immaterial and no
	// later pass can push either back out. The finish-me floor is the reservation for the ONLY lane
	// draining the primitive -> artifact cliff.
	out = reassertYieldNextFinishMeFloor(out, limit)
	out = reassertYieldNextVariantTriageFloor(out, limit)
	return out
}

func promoteYieldNextOutputConversionFront(items []yieldNextItem, limit int) []yieldNextItem {
	if len(items) <= 1 || limit <= 1 {
		return items
	}
	if limit > len(items) {
		limit = len(items)
	}
	insertAt := yieldNextOutputConversionInsertAt(items, limit)
	// Two defects fixed here, both measured live on 2026-10-28:
	//   (1) the loop returned as soon as it saw ANY candidate at or before insertAt, so a low-scored
	//       impact-upgrade row already at the front blocked the higher-actionability finish-me row
	//       behind it (front was impact-upgrade(164) while finish-me(288) sat at rank 4);
	//   (2) its candidate gate excluded the finishing lane entirely (priority 85 < 100), so the
	//       cliff-draining finish-me row could never win this pass.
	// Fixes: scan the whole slice past insertAt, and select the BEST-ranked candidate. A candidate is
	// eligible when it is a pre-existing output-conversion kind (package/impact/flag-upgrade -- this
	// pass deliberately fronts those ahead of broad scouting) OR a finishing-lane finish-me row that
	// actually yieldNextItemRanksAhead the row at insertAt. The ranksAhead guard on finish-me rows
	// keeps a low-scored finish-me row behind a genuinely higher-ranked front (fixture: finish-me 228
	// vs breadth 265) while still letting the live finish-me row (288 > impact 164) take the front.
	front := items[insertAt]
	bestIdx := -1
	for idx, item := range items {
		if idx <= insertAt || !yieldNextOutputConversionFrontCandidate(item) {
			continue
		}
		if yieldNextFinishMeWork(item) && !yieldNextItemRanksAhead(item, front) {
			continue
		}
		if bestIdx < 0 || yieldNextItemRanksAhead(item, items[bestIdx]) {
			bestIdx = idx
		}
	}
	if bestIdx < 0 {
		return items
	}
	return moveYieldNextItem(items, bestIdx, insertAt)
}

func yieldNextOutputConversionInsertAt(items []yieldNextItem, limit int) int {
	insertAt := 0
	maxProtectedPreceders := minInt(1, minInt(limit, len(items)))
	for insertAt < maxProtectedPreceders && yieldNextOutputConversionProtectedPreceder(items[insertAt]) {
		insertAt++
	}
	return insertAt
}

func yieldNextOutputConversionProtectedPreceder(item yieldNextItem) bool {
	return item.Kind == "blocker-unlock" ||
		yieldNextFrontLocked(item) ||
		yieldNextRuntimeMutationContinuationWork(item)
}

func yieldNextOutputConversionFrontCandidate(item yieldNextItem) bool {
	if item.HardwareGated || yieldNextFrontBlockedStatus(item) || item.Priority < 80 {
		return false
	}
	switch item.Kind {
	case yieldQueueKindPackageUpgrade:
		return yieldNextPackageUpgradeOutputConversionCandidate(item)
	case yieldQueueKindImpactUpgrade, yieldQueueKindTargetFlagUpgrade:
		return true
	case yieldQueueKindConversionPressure:
		// The finishing lane (a reached primitive driven to a distinct-victim artifact) reuses the
		// conversion-pressure kind but sits at priority ~85, so the >= 100 gate below excluded it from
		// THIS fronting pass while a score-164 impact-upgrade row got fronted above it. The typed
		// FinishMe marker is the lane identity; do not gate it on a priority that belongs to the older
		// conversion-pressure rows. Measured live 2026-10-28: at the model window (n=6) the front row
		// was impact-upgrade(score 164) while the finish-me row (score 288) sat at rank 4.
		if yieldNextFinishMeWork(item) {
			return true
		}
		return item.Priority >= 100 && item.RewardCeilingUSD >= 100000
	default:
		return false
	}
}

func yieldNextPackageUpgradeOutputConversionCandidate(item yieldNextItem) bool {
	switch strings.ToLower(strings.TrimSpace(item.BlockerClass)) {
	case "chain-review", "impact-upgrade", "target-flag", "maximality-review", "security-impact":
		return true
	}
	switch strings.ToLower(strings.TrimSpace(item.BlockerReason)) {
	case "impact-evidence-absent", "upgrade-review", "chain-review", "target-flag":
		return true
	default:
		return false
	}
}

const (
	staticBreadthMinTotal          = 3
	staticBreadthLimitDivisor      = 6
	staticBreadthCompetitorDivisor = 2
)

// limitYieldNextStaticBreadthTotal keeps broad static-audit backlogs visible
// without letting them consume the autonomous batch that conversion, package,
// CVE, and chain lanes need to produce Gate-0 artifacts. The cap is derived
// from the requested batch size and current non-static executable work; if
// static leads are the only runnable work, nothing is dropped.
func limitYieldNextStaticBreadthTotal(items []yieldNextItem, limit int) []yieldNextItem {
	if limit <= 1 || len(items) <= 1 {
		return items
	}
	staticCount := 0
	competitors := 0
	for _, item := range items {
		if item.Kind == yieldQueueKindStaticLead {
			staticCount++
			continue
		}
		if yieldNextStaticBreadthCompetitor(item) {
			competitors++
		}
	}
	if staticCount == 0 || competitors == 0 {
		return items
	}
	return limitYieldNextMatchTotal(items, func(item yieldNextItem) bool {
		return item.Kind == yieldQueueKindStaticLead
	}, yieldNextStaticBreadthTotalCap(limit, competitors))
}

func yieldNextStaticBreadthTotalCap(limit, competitors int) int {
	if limit <= 0 {
		return staticBreadthMinTotal
	}
	capByWindow := maxInt(staticBreadthMinTotal, limit/staticBreadthLimitDivisor)
	if competitors <= 0 {
		return capByWindow
	}
	capByCompetitors := maxInt(staticBreadthMinTotal, competitors/staticBreadthCompetitorDivisor)
	return minInt(capByWindow, capByCompetitors)
}

func yieldNextStaticBreadthCompetitor(item yieldNextItem) bool {
	if item.Kind == yieldQueueKindStaticLead {
		return false
	}
	if yieldNextRunnableFrontCandidate(item) {
		return true
	}
	switch item.Kind {
	case yieldQueueKindVariantMap, yieldQueueKindVariantMutation, yieldQueueKindVariantTriage, yieldQueueKindVariantDiff, yieldQueueKindVariantNeedsDiff, yieldQueueKindVariantMissReview,
		yieldQueueKindChainUpgrade, yieldQueueKindChainLaneCluster, yieldQueueKindCombinedVicinity, yieldQueueKindConversionPressure,
		yieldQueueKindPackageUpgrade, yieldQueueKindPackageRepair, yieldQueueKindCapabilityOpportunity, yieldQueueKindHighRewardLead,
		yieldQueueKindHighRewardRetackle, yieldQueueKindZeroClickScout, yieldQueueKindCVEMissReview:
		return !yieldNextFrontBlockedStatus(item)
	default:
		return false
	}
}

// yieldNextTailCoverageKinds are the low-rank lanes that are guaranteed exactly
// one slot at the tail of the served window. They are coverage engines, not
// payout lanes: they never out-rank concrete hunt work, so without an explicit
// guarantee they are always sorted past the window and never served.
// variant-map joined 2026-12-13: 52 actionable unmapped macOS 27.2/27.2.1 rows (root privesc,
// sandbox escapes, 15 CoreStorage kernel rows) ranked ~50+ against the hunter's 40-row fetch
// window, so the mapping entry point of the whole variant pipeline was never served and
// none of those CVEs reached needs-diff. See variant_map_tail_coverage_test.go.
var yieldNextTailCoverageKinds = []string{"known-wall", yieldQueueKindCVEMissReview, yieldQueueKindVariantNeedsDiff, yieldQueueKindVariantMissReview, yieldQueueKindVariantMap}

// reassertYieldNextTailCoverage re-applies the single-slot tail guarantees.
//
// Placing a coverage row at index limit-1 ONCE is not durable. Every later pass
// that inserts at the front — restoreYieldNextBestActionabilityFront (which
// scans the WHOLE slice, not just the window), enforceYieldNextServiceRotation,
// promoteYieldNextRunnableAheadOfNoProgressFront, promoteYieldNextPayoutAhead-
// OfDeferrableWork, promoteYieldNextInterruptCoverageRecovery — shifts the
// window down by one and silently evicts exactly the tail slot the coverage
// promotion just filled.
//
// Observed 2026-08-31 on 26A5421a: the plain queue served 6/20 cve-miss-review
// rows while the collector/hunter invocation
// `yield-plan next -n 20 -package-root submissions -autonomous` served 0, so the
// loop's own coverage-gap engine (3465 rows with miss_review_required) was never
// handed to a hunter and every pipeline snapshot fired "Apple CVE miss-review
// required N but yield queue has no cve-miss-review".
//
// Self-gating: a no-op when the lane already holds a slot or has no backlog.
func reassertYieldNextTailCoverage(items []yieldNextItem, limit int) []yieldNextItem {
	for _, kind := range yieldNextTailCoverageKinds {
		items = promoteYieldNextKindCoverage(items, limit, kind, 1, yieldNextTailCoveragePromotionInsertAt(items, limit))
	}
	return items
}

type yieldNextLifecycleReservation struct {
	kind       string
	minBacklog int
	slots      int
	insertAt   func(limit int) int
}

var yieldNextLifecycleReservations = []yieldNextLifecycleReservation{
	{kind: yieldQueueKindCVEMissReview, minBacklog: 8, slots: 3, insertAt: func(limit int) int { return yieldNextLifecycleReservationInsertAt(limit, 5) }},
	{kind: yieldQueueKindVariantNeedsDiff, minBacklog: 4, slots: 2, insertAt: func(limit int) int { return yieldNextLifecycleReservationInsertAt(limit, 2) }},
}

// reassertYieldNextLifecycleReservations gives high-debt learning/patch lanes
// more than a token tail slot only when the current queue actually contains a
// material backlog. The single-slot tail coverage guard proves the lane exists;
// this reservation makes the lane drain fast enough to teach APPLEWORM why published
// CVEs and patch-bypass opportunities were missed.
func reassertYieldNextLifecycleReservations(items []yieldNextItem, limit int) []yieldNextItem {
	if limit <= 1 || len(items) <= 1 {
		return items
	}
	for _, reservation := range yieldNextLifecycleReservations {
		slots := yieldNextLifecycleReservationSlots(reservation.slots, limit)
		if slots <= 1 || yieldNextKindBacklog(items, reservation.kind) < reservation.minBacklog {
			continue
		}
		insertAt := yieldNextLifecycleReservationInsertAt(limit, slots)
		if reservation.insertAt != nil {
			insertAt = reservation.insertAt(limit)
		}
		items = promoteYieldNextKindCoverage(items, limit, reservation.kind, slots, insertAt)
	}
	return items
}

// yieldNextLifecycleReservationWindow is the queue window the reservation slot counts are sized
// for. Smaller windows get proportionally fewer slots so the reservations cannot take most of the
// hunter runner's 8-row view; a share below two slots is left to the single-slot tail coverage.
const yieldNextLifecycleReservationWindow = 20

func yieldNextLifecycleReservationSlots(slots, limit int) int {
	return minInt(slots, slots*limit/yieldNextLifecycleReservationWindow)
}

func yieldNextKindBacklog(items []yieldNextItem, kind string) int {
	count := 0
	for _, item := range items {
		if yieldNextKindCoverageCandidate(item, kind) {
			count++
		}
	}
	return count
}

func yieldNextLifecycleReservationInsertAt(limit, tailSlots int) int {
	if limit <= 1 || tailSlots <= 0 {
		return -1
	}
	return maxInt(0, minInt(limit-tailSlots, limit-1))
}

// --- variant-triage floor ------------------------------------------------------------------------
//
// Measured on the runtime host: 166+ diffed rows carry diff evidence and a lead key (triage-ready) yet
// the autonomous queue served ~2 variant-triage, while cve-miss-review (3 reserved slots) and
// new-surface-scout (own producer) were served in volume. Two defects stack:
//
//  1. The apple-cves producer cut the ready list to a FIXED 8 rows, in newest-version-first matrix
//     order, BEFORE the autonomous filters ran. Those 8 are the rows the loop has hammered the
//     hardest (parked on a persistent blocker, manifest no-progress, leased by a sibling hunter), so
//     the filters removed most of them and the other ~150 triage-ready rows were never emitted. The
//     cut now draws a wider pool, and diversifyYieldNextItems trims back to the legacy 8 AFTER the
//     filters, so what survives is the best-ranked of a pool, not whatever sat at the head.
//  2. No lifecycle reservation covered the lane, so once other lanes outranked it the window carried
//     one promoted row at most. reassertYieldNextVariantTriageFloor guarantees a small floor.
//
// APPLEWORM_VARIANT_TRIAGE_FLOOR is that floor, in rows per served window (default 3). 0 turns the whole
// feature off and restores the legacy fixed-8 behaviour exactly.
const (
	yieldNextVariantTriageFloorEnv     = "APPLEWORM_VARIANT_TRIAGE_FLOOR"
	yieldNextVariantTriageFloorDefault = 3
	// yieldNextVariantTriageBaseCap is the legacy per-call emit cap and the post-filter ceiling.
	yieldNextVariantTriageBaseCap = 8
	// yieldNextVariantTriagePoolFactor sizes the producer pool: 4x the ceiling, because the operator
	// measured ~75% post-producer attrition (8 emitted, ~2 served).
	yieldNextVariantTriagePoolFactor = 4
	// yieldNextVariantTriageFloorRowPriority is the Apple-CVE matrix row priority that counts as
	// high priority for the floor.
	yieldNextVariantTriageFloorRowPriority = 90
)

// yieldNextVariantTriageFloor returns the floor in rows per served window. An unset, negative or
// unparsable value is the default; 0 is the explicit off switch.
func yieldNextVariantTriageFloor() int {
	raw := strings.TrimSpace(os.Getenv(yieldNextVariantTriageFloorEnv))
	if raw == "" {
		return yieldNextVariantTriageFloorDefault
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 0 {
		return yieldNextVariantTriageFloorDefault
	}
	return n
}

// yieldNextVariantTriageTotalCap is the most variant-triage rows the finished queue carries.
func yieldNextVariantTriageTotalCap() int {
	return maxInt(yieldNextVariantTriageBaseCap, yieldNextVariantTriageFloor())
}

// yieldNextVariantTriagePoolCap is how many triage-ready rows the producer may emit per call, before
// the autonomous filters and the post-filter trim.
func yieldNextVariantTriagePoolCap() int {
	if yieldNextVariantTriageFloor() <= 0 {
		return yieldNextVariantTriageBaseCap
	}
	return yieldNextVariantTriageTotalCap() * yieldNextVariantTriagePoolFactor
}

// yieldNextVariantTriageFloorSlots is the floor for a served window of `limit` rows: the configured
// count, never more than a quarter of the window, so every other lane keeps at least 3/4 of it. A
// window under four rows carries no floor.
func yieldNextVariantTriageFloorSlots(limit int) int {
	floor := yieldNextVariantTriageFloor()
	if floor <= 0 || limit < 4 {
		return 0
	}
	return minInt(floor, limit/4)
}

// yieldNextVariantTriageFloorMinPriority is the queue priority of a variant-triage row built from a
// matrix row at the high-priority line. It is DERIVED from appleCVEYieldPriority rather than restated,
// so a retune of that scoring moves the floor with it. CVSS and vuln-lookup boosts only ever add to it.
func yieldNextVariantTriageFloorMinPriority() int {
	return appleCVEYieldPriority(intelligence.AppleCVEMatrixRow{Priority: yieldNextVariantTriageFloorRowPriority}, yieldQueueKindVariantTriage)
}

// yieldNextVariantTriageFloorCandidate reports a runnable, high-priority variant-triage row. Rows
// demoted by the repeated-method gate (routed-no-progress) or gated on a missing lab are not runnable
// and never count toward the floor. Eligibility is the producer's evidence-readiness decision
// (kind=variant-triage), not the row's status_substatus, so needs-triage and auto-diff-join rows
// qualify alike.
func yieldNextVariantTriageFloorCandidate(item yieldNextItem) bool {
	return item.Kind == yieldQueueKindVariantTriage &&
		!item.HardwareGated &&
		!yieldNextFrontBlockedStatus(item) &&
		item.Priority >= yieldNextVariantTriageFloorMinPriority()
}

// yieldNextCoverageReservedKind reports a kind that owns a reserved slot (single-slot tail coverage or
// a lifecycle reservation). Derived from those tables so the floor can never evict a lane they protect.
func yieldNextCoverageReservedKind(kind string) bool {
	for _, k := range yieldNextTailCoverageKinds {
		if k == kind {
			return true
		}
	}
	for _, reservation := range yieldNextLifecycleReservations {
		if reservation.kind == kind {
			return true
		}
	}
	return false
}

// yieldNextVariantLifecycleKind reports the Apple-CVE variant lifecycle lanes the floor never takes a
// slot from: it moves triage work forward, it does not rob the stages that feed or follow it.
func yieldNextVariantLifecycleKind(kind string) bool {
	switch kind {
	case yieldQueueKindVariantMap, yieldQueueKindVariantDiff, yieldQueueKindVariantMutation, yieldQueueKindVariantTransactionalRollback:
		return true
	}
	return false
}

// yieldNextVariantTriageFloorVictim reports a window row the floor may displace. It also protects a
// named-victim finish-me row so the triage floor can never evict the finish-me floor (reassertYieldNext-
// FinishMeFloor) whichever runs first.
func yieldNextVariantTriageFloorVictim(item yieldNextItem) bool {
	if yieldNextVariantTriageFloorCandidate(item) {
		return false
	}
	if yieldNextFinishMeWork(item) {
		return false
	}
	if item.Kind == "blocker-unlock" || yieldNextFrontLocked(item) || yieldNextRuntimeMutationContinuationWork(item) {
		return false
	}
	return !yieldNextCoverageReservedKind(item.Kind) && !yieldNextVariantLifecycleKind(item.Kind)
}

// reassertYieldNextVariantTriageFloor guarantees the served window carries at least
// yieldNextVariantTriageFloorSlots(limit) runnable high-priority variant-triage rows when the queue
// holds that many. It is a FLOOR, not a pin:
//
//   - it SWAPS a row from beyond the window with the lowest-ranked displaceable row in the BACK HALF of
//     the window, so no other row moves and the front half keeps its ranking;
//   - it never displaces a floor row, a blocker-unlock/front-locked row, a runtime-mutation
//     continuation, a lane that owns a reserved slot (tail coverage, lifecycle reservations), or
//     another variant lifecycle stage (map, diff, mutation, rollback);
//   - it does nothing when the window already holds the floor, when nothing is queued beyond the
//     window, or when there are no triage rows at all, so it starves nothing.
func reassertYieldNextVariantTriageFloor(items []yieldNextItem, limit int) []yieldNextItem {
	slots := yieldNextVariantTriageFloorSlots(limit)
	if slots <= 0 || len(items) <= 1 {
		return items
	}
	window := minInt(limit, len(items))
	if window >= len(items) {
		return items
	}
	have := 0
	for i := 0; i < window; i++ {
		if yieldNextVariantTriageFloorCandidate(items[i]) {
			have++
		}
	}
	if have >= slots {
		return items
	}
	out := append([]yieldNextItem(nil), items...)
	backHalf := window / 2
	next := window
	for have < slots {
		candidate := -1
		for j := next; j < len(out); j++ {
			if yieldNextVariantTriageFloorCandidate(out[j]) {
				candidate = j
				break
			}
		}
		if candidate < 0 {
			break
		}
		victim := -1
		for i := window - 1; i >= backHalf; i-- {
			if yieldNextVariantTriageFloorVictim(out[i]) {
				victim = i
				break
			}
		}
		if victim < 0 {
			break
		}
		out[victim], out[candidate] = out[candidate], out[victim]
		have++
		next = candidate + 1
	}
	return out
}

func promoteYieldNextInterruptCoverageRecovery(items []yieldNextItem, limit int) []yieldNextItem {
	if limit <= 1 || len(items) <= 1 {
		return items
	}
	window := minInt(limit, len(items))
	idx := -1
	for i := 0; i < window; i++ {
		if yieldNextInterruptCoverageRecovery(items[i]) {
			idx = i
			break
		}
	}
	if idx < 0 {
		return items
	}
	insertAt := 0
	for insertAt < window && yieldNextCoverageRecoveryProtectedFront(items[insertAt]) {
		insertAt++
	}
	if idx == insertAt {
		return items
	}
	return moveYieldNextItem(items, idx, insertAt)
}

func yieldNextInterruptCoverageRecovery(item yieldNextItem) bool {
	return item.Kind == yieldQueueKindExplorationRecovery && strings.EqualFold(strings.TrimSpace(item.Status), "interrupt")
}

func yieldNextCoverageRecoveryProtectedFront(item yieldNextItem) bool {
	return item.Kind == "blocker-unlock" || (item.Kind == yieldQueueKindCapabilityOpportunity && item.Priority >= 230)
}

func restoreYieldNextBestActionabilityFront(items []yieldNextItem) []yieldNextItem {
	if len(items) <= 1 || yieldNextFrontLocked(items[0]) {
		return items
	}
	bestIdx := 0
	for idx := 1; idx < len(items); idx++ {
		if yieldNextItemRanksAhead(items[idx], items[bestIdx]) {
			bestIdx = idx
		}
	}
	if bestIdx <= 0 || !yieldNextItemRanksAhead(items[bestIdx], items[0]) {
		return items
	}
	return moveYieldNextItem(items, bestIdx, 0)
}

func yieldNextFrontLocked(item yieldNextItem) bool {
	if yieldNextCriticalOutputStaleFrontWork(item) {
		return true
	}
	if yieldNextHarnessInvalidCommandRepairWork(item) {
		return true
	}
	// exploration-recovery interrupt is meant to be a short preempt, not a
	// permanent front lock. Only keep it locked when its priority is high enough
	// to justify starving runnable high-reward work behind it; otherwise let
	// service rotation move a starved high-reward or package-repair item forward.
	if yieldNextInterruptCoverageRecovery(item) {
		return item.Priority >= 200
	}
	return item.Kind == yieldQueueKindCapabilityOpportunity && item.Priority >= 230
}

func promoteYieldNextPayoutAheadOfDeferrableWork(items []yieldNextItem, limit int) []yieldNextItem {
	if limit <= 1 || len(items) <= 1 || !yieldNextDeferrableFrontWork(items[0]) {
		return items
	}
	window := minInt(limit, len(items))
	if yieldNextCapabilityBlocksAnyPayoutCandidate(items[0], items[1:window]) {
		return items
	}
	for idx := 1; idx < window; idx++ {
		if yieldNextConcretePayoutFrontCandidate(items[idx]) {
			return moveYieldNextItem(items, idx, 0)
		}
	}
	for idx := 1; idx < window; idx++ {
		if yieldNextHighPayoutFrontCandidate(items[idx]) {
			return moveYieldNextItem(items, idx, 0)
		}
	}
	return items
}

func yieldNextDeferrableFrontWork(item yieldNextItem) bool {
	if yieldNextInterruptCoverageRecovery(item) {
		return false
	}
	if yieldNextCriticalOutputStaleFrontWork(item) {
		return false
	}
	if yieldNextNoProgressStatus(item.Status) {
		return true
	}
	if yieldNextFrontBlockedStatus(item) {
		return true
	}
	if yieldNextResourceGateItem(item) {
		return true
	}
	if yieldNextContextualFrontWork(item) {
		return true
	}
	if item.Kind == yieldQueueKindCapabilityOpportunity && item.RewardCeilingUSD == 0 && item.Priority < 230 {
		return true
	}
	return false
}

func yieldNextCapabilityBlocksAnyPayoutCandidate(blocker yieldNextItem, candidates []yieldNextItem) bool {
	for _, candidate := range candidates {
		if !yieldNextConcretePayoutFrontCandidate(candidate) && !yieldNextHighPayoutFrontCandidate(candidate) {
			continue
		}
		if yieldNextCapabilityBlocksPayoutCandidate(blocker, candidate) {
			return true
		}
	}
	return false
}

func yieldNextCapabilityBlocksPayoutCandidate(blocker, candidate yieldNextItem) bool {
	const repairPrefix = "capability-opportunity:harness-invalid-command-repair:"
	lead := strings.ToLower(strings.TrimSpace(blocker.LeadKey))
	if !strings.HasPrefix(lead, repairPrefix) {
		return false
	}
	repairKey := strings.TrimSpace(strings.TrimPrefix(lead, repairPrefix))
	if repairKey == "" {
		return false
	}
	for _, raw := range []string{candidate.LeadKey, candidate.CueID, candidate.Vicinity, candidate.Stage} {
		compact := compactLeadKey(raw)
		if compact == "" {
			continue
		}
		if compact == repairKey {
			return true
		}
	}
	return false
}

func promoteYieldNextRunnableAheadOfNoProgressFront(items []yieldNextItem) []yieldNextItem {
	if len(items) <= 1 || yieldNextFrontLocked(items[0]) {
		return items
	}
	first := items[0]
	if !yieldNextFrontBlockedStatus(first) && first.Kind != yieldQueueKindHardwareSynthesis && !first.HardwareGated {
		return items
	}
	bestIdx := -1
	for idx := 1; idx < len(items); idx++ {
		if !yieldNextRunnableFrontCandidate(items[idx]) {
			continue
		}
		if bestIdx < 0 || yieldNextItemRanksAhead(items[idx], items[bestIdx]) {
			bestIdx = idx
		}
	}
	if bestIdx < 0 {
		return items
	}
	return moveYieldNextItem(items, bestIdx, 0)
}

func prependYieldNextAllBlockedQueueRecovery(items []yieldNextItem) []yieldNextItem {
	if len(items) == 0 || yieldNextFrontLocked(items[0]) {
		return items
	}
	if !yieldNextAllBlockedQueue(items) {
		return items
	}
	recovery := yieldNextAllBlockedQueueRecoveryItem(items)
	// A recovery lane that has itself made no progress for many attempts is not more valuable
	// than a capability-opportunity / blocker-unlock lane queued behind it — those lanes are the
	// ones that can actually clear the blocked queue. Force-prepending the recovery row above them
	// every cycle starved the capability-opportunity lane for dozens of cycles (attempts_since_progress
	// reached 159 while capability-opportunity went unserved). When the recovery lane is proven stuck
	// AND such a beneficiary lane exists, demote the recovery row and insert it by rank so the
	// unblock lane surfaces to the front. The row stays visible, just no longer monopolizes rank 1.
	if yieldNextQueueRecoveryStuck() && yieldNextHasStarvedRecoveryBeneficiary(items) {
		recovery.Priority = yieldNextQueueRecoveryStuckPriority
		recovery.RewardCeilingUSD = 0
		recovery.Why = fmt.Sprintf("recovery lane stuck (no progress past %d attempts); yielding the front to the capability-opportunity/blocker-unlock lane it was starving — %s", yieldNextQueueRecoveryStuckThreshold, recovery.Why)
		return insertYieldNextByRank(items, recovery)
	}
	out := make([]yieldNextItem, 0, len(items)+1)
	out = append(out, recovery)
	out = append(out, items...)
	return out
}

// yieldNextQueueRecoveryStuck reports whether the recovery lane's own escalation has gone past the
// stuck threshold with no progress. Reads through the swappable escalationsForYieldNext var so tests
// can inject a deterministic attempt count.
func yieldNextQueueRecoveryStuck() bool {
	for _, e := range escalationsForYieldNext("open") {
		if strings.TrimSpace(e.LeadKey) == yieldNextQueueRecoveryLeadKey {
			return e.AttemptsSinceProgress > yieldNextQueueRecoveryStuckThreshold
		}
	}
	return false
}

// yieldNextHasStarvedRecoveryBeneficiary reports whether the blocked queue contains a lane that a
// stuck recovery row should yield the front to: a capability-opportunity or blocker-unlock row, both
// of which are themselves queue-unblock mechanisms.
func yieldNextHasStarvedRecoveryBeneficiary(items []yieldNextItem) bool {
	for _, it := range items {
		switch it.Kind {
		case yieldQueueKindCapabilityOpportunity, "blocker-unlock":
			return true
		}
	}
	return false
}

// insertYieldNextByRank inserts item into an already-ranked slice at the first position where it
// ranks ahead of an existing row, preserving the existing order otherwise. Used to place a demoted
// recovery row at its true rank instead of force-prepending it to the front.
func insertYieldNextByRank(items []yieldNextItem, item yieldNextItem) []yieldNextItem {
	idx := len(items)
	for i := range items {
		if yieldNextItemRanksAhead(item, items[i]) {
			idx = i
			break
		}
	}
	out := make([]yieldNextItem, 0, len(items)+1)
	out = append(out, items[:idx]...)
	out = append(out, item)
	out = append(out, items[idx:]...)
	return out
}

func yieldNextAllBlockedQueue(items []yieldNextItem) bool {
	if len(items) == 0 {
		return false
	}
	for _, item := range items {
		if yieldNextRunnableFrontCandidate(item) {
			return false
		}
	}
	return true
}

func yieldNextAllBlockedQueueRecoveryItem(blocked []yieldNextItem) yieldNextItem {
	input := fmt.Sprintf("blocked_rows=%d sample=%s", len(blocked), yieldNextBlockedQueueSample(blocked, 8))
	oracle := "LLM may steer which fresh lane to open, but final progress must be deterministic: run recall, bounty-rank, research-intel, crash-audit, and ignored-audit; choose one concrete Apple target with victim/consumer, boundary, controllable input, primitive hypothesis, and first verification command; persist an accepted runnable lead with ./bin/appleworm-mem chain record so yield-plan next can serve it, or record a typed blocker that changes the queue state."
	required := "one-cycle queue-recovery artifact under work/leads/queue-recovery:fresh-primitive-discovery naming concrete Apple victim/consumer, boundary, controllable input, primitive hypothesis, first verification command, and either a retained seed/crash/admission delta persisted as an open chain graph row or a typed blocker; paired feedback observation names the artifact path"
	rejectIf := "generic brainstorming only, repeats blocked bridge/no-progress lead without new admission/primitive delta, lacks Apple target/boundary/control field, LLM-only disposition, no artifact path, no paired feedback observation, or claims a runnable next lead without persisting it through appleworm-mem chain record"
	cheapFilter := "all visible autonomous yield rows are blocked/no-progress/cooldown and no runnable front candidate is available"
	stopRule := "persist one accepted runnable chain row with concrete Apple victim/boundary/input, or pair observation with typed blocker that changes queue state"
	progressMarker := "yield_queue gains a runnable non-recovery row or typed queue-recovery observation changes blocker state"
	return yieldNextItem{
		Kind:             "queue-recovery",
		Priority:         235,
		LeadKey:          yieldNextQueueRecoveryLeadKey,
		RewardCeilingUSD: 1000000,
		Skill:            "lead-brainstorm",
		NextCommand: fmt.Sprintf("./bin/appleworm-mem workspace -lead %s -surface 'fresh Apple primitive discovery' -strategy queue-recovery -json && ./bin/appleworm-mem feedback action -lead %s -action-type brainstorm -target 'all visible autonomous yield rows blocked/no-progress' -input %s -cheap-filter %s -oracle %s -expected-artifact %s -stop-rule %s -loop-kind proactive -loop-trigger event -progress-marker %s && ./bin/appleworm-mem recall -window 80 && ./bin/appleworm-mem bounty-rank leads -min-reward 100000 -n 25 && ./bin/appleworm-mem research-intel leads -status open -high-value -n 25 && ./bin/appleworm-mem crash-audit -n 25 -json && ./bin/appleworm-mem ignored-audit -n 25 -json",
			shellQuote(yieldNextQueueRecoveryLeadKey), shellQuote(yieldNextQueueRecoveryLeadKey), shellQuote(input), shellQuote(cheapFilter), shellQuote(oracle), shellQuote(required), shellQuote(stopRule), shellQuote(progressMarker)),
		Why:              fmt.Sprintf("all %d autonomous yield rows are no-progress, gated, or cooldown; open a fresh primitive/admission lane instead of cycling blocked bridge templates", len(blocked)),
		RequiredArtifact: required,
		RejectIf:         rejectIf,
		StopRule:         stopRule,
		LoopKind:         "proactive",
		LoopTrigger:      "event",
		ProgressMarker:   progressMarker,
		OracleContract: &yieldOracleContract{
			Kind:             "queue-recovery/fresh-primitive",
			Target:           yieldNextQueueRecoveryLeadKey,
			RequiredArtifact: required,
			RejectIf:         rejectIf,
			Oracle:           oracle,
			Metric:           "autonomous queue recovers when a fresh concrete lead, retained candidate artifact, or typed blocker enters the ledgers and yield-plan next has a runnable non-recovery row",
			SatisfiedBy: []string{
				"feedback observation for queue-recovery:fresh-primitive-discovery naming artifact path and next concrete lead plus matching open chain graph row",
				"open chain graph row persisted by appleworm-mem chain record with target/boundary/control/primitive/first-command evidence",
				"structured blocker feedback that changes a prerequisite gate, crash audit, ignored audit, or research-intel status",
			},
			HardWallFields: []string{"primitive", "target", "failed_step", "alternate_shaping", "root_cause"},
		},
	}
}

func yieldNextBlockedQueueSample(items []yieldNextItem, limit int) string {
	if limit <= 0 || len(items) == 0 {
		return ""
	}
	if limit > len(items) {
		limit = len(items)
	}
	parts := make([]string, 0, limit)
	for i := 0; i < limit; i++ {
		item := items[i]
		parts = append(parts, fmt.Sprintf("%s/%s/%s", strings.TrimSpace(item.Kind), strings.TrimSpace(item.Status), strings.TrimSpace(item.LeadKey)))
	}
	return compactYieldNextResourceDetail(strings.Join(parts, "; "), 500)
}

func yieldNextRunnableFrontCandidate(item yieldNextItem) bool {
	if item.HardwareGated || yieldNextFrontBlockedStatus(item) || yieldNextResourceGateItem(item) {
		return false
	}
	switch item.Kind {
	case yieldQueueKindExplorationRecovery:
		return yieldNextActionableInterruptCoverageRecovery(item)
	case yieldQueueKindHighRewardLead, yieldQueueKindChainUpgrade, yieldQueueKindConversionPressure, yieldQueueKindChainLaneCluster, yieldQueueKindCombinedVicinity, yieldQueueKindStaleStage:
		return true
	case yieldQueueKindPackageUpgrade, yieldQueueKindPackageRepair, yieldQueueKindPackageReady, yieldQueueKindFindingAudit, "crash-corpus-audit", "ignored-audit":
		return true
	case yieldQueueKindCapabilityOpportunity:
		return item.Priority >= 230
	default:
		return item.RewardCeilingUSD > 0 && strings.TrimSpace(item.NextCommand) != ""
	}
}

func yieldNextResourceGateKind(kind string) bool {
	switch kind {
	case yieldQueueKindHardwareSynthesis, yieldQueueKindExplorationRecovery:
		return true
	default:
		return false
	}
}

// yieldNextResourceGateItem is the single item-level resource-gate predicate. Kind alone
// is not sufficient: the coverage-flat exploration-recovery lane emits a deterministic
// experiment command derived from a real coverage cell, and the ranker deliberately
// front-locks it (yieldNextFrontLocked) and refuses to defer it
// (yieldNextDeferrableFrontWork). Classifying that row as a resource gate made every
// consumer of yieldNextRunnableFrontCandidate — including the doctor front-health check —
// report a permanent "no-progress front" WARN that no hunter action could clear. Every
// resource-gate decision goes through this function so the ranker and the health check
// cannot drift apart again.
func yieldNextResourceGateItem(item yieldNextItem) bool {
	if !yieldNextResourceGateKind(item.Kind) {
		return false
	}
	return !yieldNextActionableInterruptCoverageRecovery(item)
}

// yieldNextActionableInterruptCoverageRecovery admits a coverage-recovery interrupt only
// when it actually carries runnable work: a derived next command and the required
// artifact that the observation is scored against. An interrupt row missing either has
// nothing to run and stays gated.
func yieldNextActionableInterruptCoverageRecovery(item yieldNextItem) bool {
	return yieldNextInterruptCoverageRecovery(item) &&
		strings.TrimSpace(item.NextCommand) != "" &&
		strings.TrimSpace(item.RequiredArtifact) != ""
}

func yieldNextHighPayoutFrontCandidate(item yieldNextItem) bool {
	if item.HardwareGated {
		return false
	}
	if item.Priority < 70 {
		return false
	}
	if yieldNextFrontBlockedStatus(item) {
		return false
	}
	switch item.Kind {
	case yieldQueueKindHighRewardLead, yieldQueueKindChainLaneCluster, yieldQueueKindCombinedVicinity, yieldQueueKindStaticLead, yieldQueueKindFirmwareStaticLead, yieldQueueKindBootromPatternReplay:
		return item.RewardCeilingUSD >= 500000
	case yieldQueueKindZeroClickScout:
		return item.RewardCeilingUSD >= 500000
	case yieldQueueKindHighRewardRetackle:
		return item.RewardCeilingUSD >= 500000
	case yieldQueueKindChainUpgrade:
		return item.RewardCeilingUSD >= 250000
	case yieldQueueKindVariantDiff, yieldQueueKindVariantMutation:
		return item.RewardCeilingUSD >= 100000
	case yieldQueueKindConversionPressure:
		// The finishing lane (a reached primitive driven to a distinct-victim artifact) had no case here,
		// so the payout promotion pass jumped breadth rows it outranked over it. Admitted by its typed
		// FinishMe marker, never by priority, as in yieldNextOutputConversionFrontCandidate.
		return yieldNextFinishMeWork(item)
	default:
		return false
	}
}

func yieldNextConcretePayoutFrontCandidate(item yieldNextItem) bool {
	if !yieldNextHighPayoutFrontCandidate(item) || yieldNextContextualFrontWork(item) {
		return false
	}
	if item.ConversionContract != nil {
		return true
	}
	switch item.Kind {
	case yieldQueueKindHighRewardLead, yieldQueueKindChainLaneCluster, yieldQueueKindCombinedVicinity, yieldQueueKindChainUpgrade, yieldQueueKindHighRewardRetackle, yieldQueueKindVariantDiff, yieldQueueKindVariantMutation:
		return true
	case yieldQueueKindConversionPressure:
		return yieldNextFinishMeWork(item)
	default:
		return false
	}
}

func yieldNextContextualFrontWork(item yieldNextItem) bool {
	switch item.Kind {
	case "research-intel-precondition", yieldQueueKindZeroClickScout:
		return true
	default:
		return false
	}
}

func yieldNextNoProgressStatus(status string) bool {
	if yieldNextTerminalPackageStatus(status) {
		return true
	}
	if yieldNextLifecycleQuietPackageStatus(status) {
		return true
	}
	return yieldNextQueueNoProgressStatus(status)
}

func yieldNextQueueNoProgressStatus(status string) bool {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "blocked", "routed-no-progress", "cooled-no-progress", "cooldown", "build-frozen-wall", "missing-version-cache", "precondition-missing", "external-admission-blocked", "prerequisite-gated", "verification-lab-blocked", "producer-materialization-required", "quarantined":
		return true
	default:
		return false
	}
}

func yieldNextRowBlockerNoProgressStatus(item yieldNextItem) bool {
	return yieldNextNoProgressStatus(item.Status) || yieldNextQueueNoProgressStatus(item.StatusSubstatus)
}

func yieldNextEffectiveBlockerStatus(item yieldNextItem) string {
	if yieldNextNoProgressStatus(item.Status) {
		return normalizeBountyAttemptState(item.Status)
	}
	if yieldNextQueueNoProgressStatus(item.StatusSubstatus) {
		return normalizeBountyAttemptState(item.StatusSubstatus)
	}
	return normalizeBountyAttemptState(item.Status)
}

func yieldNextFrontBlockedStatus(item yieldNextItem) bool {
	return yieldNextNoProgressStatus(item.Status) ||
		yieldNextNoProgressStatus(item.StatusSubstatus) ||
		yieldNextHumanPackageHandoffStatus(item) ||
		yieldNextHumanPackageHandoffSubstatus(item) ||
		yieldNextRoutedLaneClusterStatus(item.Status) ||
		yieldNextRoutedLaneClusterStatus(item.StatusSubstatus)
}

func yieldNextActionabilityStatusPenalty(status string) int {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "routed-no-progress", "cooled-no-progress", "cooldown", "missing-version-cache", "precondition-missing", "external-admission-blocked", "prerequisite-gated", "verification-lab-blocked", "producer-materialization-required":
		return 55
	case "routed-lane-cluster", "build-frozen-wall":
		return 140
	default:
		return 0
	}
}

func yieldNextRoutedLaneClusterStatus(status string) bool {
	return strings.EqualFold(strings.TrimSpace(status), "routed-lane-cluster")
}

func yieldNextTerminalPackageStatus(status string) bool {
	canon, err := canonicalPackageStatus(status)
	if err != nil {
		return false
	}
	switch canon {
	case "sent", "suppressed", "duplicate-sent", "duplicate-suppressed":
		return true
	default:
		return false
	}
}

func yieldNextLifecycleQuietPackageStatus(status string) bool {
	switch canonicalYieldNextPackageStatus(status) {
	case "follow-up-evidence", "addendum-ready":
		return true
	default:
		return false
	}
}

func yieldNextHumanPackageHandoffStatus(item yieldNextItem) bool {
	return yieldNextHumanPackageHandoffForStatus(item, item.Status)
}

func yieldNextHumanPackageHandoffSubstatus(item yieldNextItem) bool {
	return yieldNextHumanPackageHandoffForStatus(item, item.StatusSubstatus)
}

func yieldNextHumanPackageHandoffForStatus(item yieldNextItem, status string) bool {
	canon, err := canonicalPackageStatus(status)
	if err != nil {
		return false
	}
	switch canon {
	case "submit-ready":
		return !packageReadyConversionRepairItem(item)
	case "hold", "gated-review":
		owner := strings.ToLower(strings.TrimSpace(item.Owner))
		return owner == "operator" || owner == "external"
	default:
		return false
	}
}

func promoteYieldNextKindCoverage(items []yieldNextItem, limit int, kind string, maxInWindow int, insertAt int) []yieldNextItem {
	if limit <= 0 || maxInWindow <= 0 || insertAt < 0 || len(items) <= 1 {
		return items
	}
	out := append([]yieldNextItem(nil), items...)
	window := minInt(limit, len(out))
	count := 0
	for i := 0; i < window; i++ {
		if yieldNextKindCoverageCandidate(out[i], kind) {
			count++
		}
	}
	for count < maxInWindow {
		idx := -1
		for j := window; j < len(out); j++ {
			if yieldNextKindCoverageCandidate(out[j], kind) {
				idx = j
				break
			}
		}
		if idx < 0 {
			return out
		}
		item := out[idx]
		out = append(out[:idx], out[idx+1:]...)
		pos := minInt(minInt(insertAt+count, limit-1), len(out))
		out = append(out, yieldNextItem{})
		copy(out[pos+1:], out[pos:])
		out[pos] = item
		count++
		window = minInt(limit, len(out))
	}
	return out
}

func yieldNextKindCoverageCandidate(item yieldNextItem, kind string) bool {
	if item.Kind != kind {
		return false
	}
	if kind == yieldQueueKindVariantDiff {
		return !yieldNextFrontBlockedStatus(item)
	}
	return true
}

func yieldNextHardwarePromotionInsertAt(items []yieldNextItem, limit int) int {
	if limit <= 1 || len(items) <= 1 {
		return -1
	}
	insertAt := minInt(5, limit-1)
	window := minInt(limit, len(items))
	for insertAt < window && yieldNextProtectsHardwarePromotion(items[insertAt]) {
		insertAt++
	}
	if insertAt >= window {
		return -1
	}
	return insertAt
}

func yieldNextProtectsHardwarePromotion(item yieldNextItem) bool {
	switch item.Kind {
	case yieldQueueKindChainUpgrade:
		return item.Priority >= 100 && item.RewardCeilingUSD >= 250000
	case yieldQueueKindHighRewardLead:
		return item.Priority >= 100 && item.RewardCeilingUSD >= 500000
	default:
		return false
	}
}

func yieldNextTailCoveragePromotionInsertAt(items []yieldNextItem, limit int) int {
	if limit <= 1 || len(items) <= 1 {
		return -1
	}
	window := minInt(limit, len(items))
	if window < 6 {
		return -1
	}
	return window - 1
}

func capYieldNextNoProgressBridgesInFront(items []yieldNextItem, limit int) []yieldNextItem {
	return capYieldNextMatchInFront(items, limit, 10, 0, yieldNextNoProgressBridgeItem)
}

func yieldNextNoProgressBridgeItem(item yieldNextItem) bool {
	return item.Kind == yieldQueueKindChainBridge && yieldNextFrontBlockedStatus(item)
}

func moveYieldNextItem(items []yieldNextItem, idx, insertAt int) []yieldNextItem {
	if idx < 0 || idx >= len(items) || insertAt < 0 || insertAt >= len(items) || idx == insertAt {
		return items
	}
	out := append([]yieldNextItem(nil), items...)
	item := out[idx]
	out = append(out[:idx], out[idx+1:]...)
	if insertAt > idx {
		insertAt--
	}
	if insertAt > len(out) {
		insertAt = len(out)
	}
	out = append(out, yieldNextItem{})
	copy(out[insertAt+1:], out[insertAt:])
	out[insertAt] = item
	return out
}

func capYieldNextKindInFront(items []yieldNextItem, limit int, kind string, maxInFront int) []yieldNextItem {
	if limit <= 1 || maxInFront <= 0 || len(items) <= 1 {
		return items
	}
	return capYieldNextMatchInFront(items, limit, 5, maxInFront, func(item yieldNextItem) bool {
		return item.Kind == kind
	})
}

func capYieldNextMatchInFront(items []yieldNextItem, limit, windowLimit, maxInFront int, match func(yieldNextItem) bool) []yieldNextItem {
	if limit <= 1 || maxInFront < 0 || len(items) <= 1 || match == nil {
		return items
	}
	out := append([]yieldNextItem(nil), items...)
	window := minInt(limit, len(out))
	if windowLimit > 0 {
		window = minInt(window, windowLimit)
	}
	count := 0
	for i := 0; i < window; i++ {
		if !match(out[i]) {
			continue
		}
		count++
		if count <= maxInFront {
			continue
		}
		replacement := -1
		for j := window; j < len(out); j++ {
			if match(out[j]) || yieldNextFrontBlockedStatus(out[j]) {
				continue
			}
			replacement = j
			break
		}
		if replacement < 0 {
			return out
		}
		item := out[replacement]
		copy(out[i+1:replacement+1], out[i:replacement])
		out[i] = item
	}
	return out
}

// limitYieldNextKindTotal drops items of the given kind beyond maxTotal,
// preserving the earliest (highest-priority) ones. This is a hard global ceiling,
// unlike capYieldNextMatchInFront which only rearranges within a window.
func limitYieldNextKindTotal(items []yieldNextItem, kind string, maxTotal int) []yieldNextItem {
	if maxTotal <= 0 || len(items) == 0 {
		return items
	}
	out := make([]yieldNextItem, 0, len(items))
	count := 0
	for _, item := range items {
		if item.Kind == kind {
			if count >= maxTotal {
				continue
			}
			count++
		}
		out = append(out, item)
	}
	return out
}

// limitYieldNextMatchTotal is like limitYieldNextKindTotal but uses an arbitrary
// match predicate. Used to bound high-volume subgroups (e.g. iOS variant-diff
// leads) so one platform cannot starve the others.
func limitYieldNextMatchTotal(items []yieldNextItem, match func(yieldNextItem) bool, maxTotal int) []yieldNextItem {
	if maxTotal <= 0 || len(items) == 0 || match == nil {
		return items
	}
	out := make([]yieldNextItem, 0, len(items))
	count := 0
	for _, item := range items {
		if match(item) {
			if count >= maxTotal {
				continue
			}
			count++
		}
		out = append(out, item)
	}
	return out
}

func yieldNextWindowHas(items []yieldNextItem, limit int, match func(yieldNextItem) bool) bool {
	end := minInt(limit, len(items))
	for i := 0; i < end; i++ {
		if match(items[i]) {
			return true
		}
	}
	return false
}

func yieldNextFindAfter(items []yieldNextItem, limit int, match func(yieldNextItem) bool) int {
	for i := minInt(limit, len(items)); i < len(items); i++ {
		if match(items[i]) {
			return i
		}
	}
	return -1
}

func dedupeYieldNextItems(items []yieldNextItem) []yieldNextItem {
	seen := map[string]int{}
	deduped := make([]yieldNextItem, 0, len(items))
	for _, item := range items {
		key := yieldNextDedupeKey(item)
		if key != "" {
			if idx, ok := seen[key]; ok {
				deduped[idx] = mergeDuplicateYieldNextItem(deduped[idx], item)
				continue
			}
			seen[key] = len(deduped)
		}
		deduped = append(deduped, item)
	}
	return deduped
}

func mergeDuplicateYieldNextItem(existing, duplicate yieldNextItem) yieldNextItem {
	if existing.Kind == yieldQueueKindStaleStage && duplicate.Kind == yieldQueueKindChainUpgrade {
		return duplicate
	}
	if existing.Kind != "known-wall" || duplicate.Kind != "known-wall" {
		return existing
	}
	existing.RelatedLeadKeys = appendYieldNextRelatedLeadKey(existing.RelatedLeadKeys, existing.LeadKey, duplicate.LeadKey)
	for _, key := range duplicate.RelatedLeadKeys {
		existing.RelatedLeadKeys = appendYieldNextRelatedLeadKey(existing.RelatedLeadKeys, existing.LeadKey, key)
	}
	return existing
}

func appendYieldNextRelatedLeadKey(keys []string, primary, candidate string) []string {
	candidate = strings.TrimSpace(candidate)
	if candidate == "" || candidate == strings.TrimSpace(primary) {
		return keys
	}
	for _, key := range keys {
		if key == candidate {
			return keys
		}
	}
	return append(keys, candidate)
}

func yieldNextDedupeKey(item yieldNextItem) string {
	// One sent-ticket addendum row per (sent package, escalation): never collapsed onto the package dir.
	if item.AddendumBasePackage != "" {
		return "addendum:" + item.LeaseKey
	}
	switch item.Kind {
	case "known-wall":
		if key := yieldNextKnownWallSignature(item); key != "" {
			return "known-wall:" + key
		}
		if item.LeadKey != "" {
			return "lead:" + item.LeadKey
		}
	case yieldQueueKindCombinedVicinity:
		if item.Vicinity != "" {
			return "vicinity:" + item.Vicinity
		}
		if item.LeadKey != "" {
			return "lead:" + item.LeadKey
		}
	case yieldQueueKindChainBridge:
		if key := yieldNextBridgePairKey(item); key != "" {
			return key
		}
		if item.LeadKey != "" {
			return "lead:" + item.LeadKey
		}
	case yieldQueueKindChainSynthesis, yieldQueueKindChainCompose, yieldQueueKindChainUpgrade, yieldQueueKindChainLaneCluster, yieldQueueKindConversionPressure, yieldQueueKindStaleStage, yieldQueueKindHardwareSynthesis, yieldQueueKindExplorationRecovery, yieldQueueKindHighRewardRecovery, yieldQueueKindHighRewardRetackle, yieldQueueKindFindingAudit:
		if item.LeadKey != "" {
			return "lead:" + item.LeadKey
		}
	case yieldQueueKindCapabilityOpportunity:
		if item.LeadKey != "" {
			return "lead:" + item.LeadKey
		}
	case yieldQueueKindHighRewardLead, yieldQueueKindBonusMultiplier:
		if item.CueID != "" {
			return "cue:" + item.CueID
		}
	case yieldQueueKindStaticLead, yieldQueueKindFirmwareStaticLead, yieldQueueKindBootromPatternReplay, yieldQueueKindVariantDiff, yieldQueueKindVariantMissReview:
		if item.LeadKey != "" {
			return "lead:" + item.LeadKey
		}
	case yieldQueueKindPackageReady, yieldQueueKindPackageRepair, yieldQueueKindPackageUpgrade, yieldQueueKindPackageQuarantine, yieldQueueKindPackageBlocker, yieldQueueKindTargetFlagUpgrade, yieldQueueKindImpactUpgrade, yieldQueueKindChainComponent:
		if item.PackageDir != "" {
			return "package:" + item.PackageDir
		}
	}
	return ""
}

func yieldNextKnownWallSignature(item yieldNextItem) string {
	parts := []string{}
	for _, value := range []string{item.Why, item.RequiredArtifact, item.RejectIf} {
		value = strings.ToLower(strings.Join(strings.Fields(strings.TrimSpace(value)), " "))
		if value != "" {
			parts = append(parts, value)
		}
	}
	if len(parts) == 0 {
		return ""
	}
	// Exact normalized wall-reason equality only; do not infer semantics from substrings.
	return strings.Join(parts, "\x00")
}

func yieldNextBridgePairKey(item yieldNextItem) string {
	if len(item.RelatedLeadKeys) < 2 {
		return ""
	}
	parts := make([]string, 0, len(item.RelatedLeadKeys))
	for _, key := range item.RelatedLeadKeys {
		key = strings.ToLower(strings.Join(strings.Fields(strings.TrimSpace(key)), " "))
		if key != "" {
			parts = append(parts, key)
		}
	}
	if len(parts) < 2 {
		return ""
	}
	sort.Strings(parts)
	artifact := strings.ToLower(strings.Join(strings.Fields(strings.TrimSpace(item.RequiredArtifact)), " "))
	return "bridge-pair:" + strings.Join(parts, "\x00") + "\x00artifact:" + artifact
}

func yieldNextSortKey(item yieldNextItem) string {
	return strings.Join([]string{item.Kind, item.LeadKey, item.CueID, item.PackageDir}, "\x00")
}

func printYieldNextItems(items []yieldNextItem) {
	if len(items) == 0 {
		fmt.Println("(no bounty-yield opportunities)")
		return
	}
	hidden := 0
	for _, item := range items {
		if yieldNextFrontBlockedStatus(item) {
			hidden++
			continue
		}
	}
	if hidden == len(items) {
		fmt.Println("(no runnable bounty-yield opportunities; all visible rows are gated/no-progress)")
		return
	}
	fmt.Println("Bounty-yield next actions. Pick the first row unless you can name a stronger runtime reason.")
	if hidden > 0 {
		fmt.Printf("(%d gated/no-progress row(s) hidden; use -json to list all)\n", hidden)
	}
	for _, item := range items {
		if yieldNextFrontBlockedStatus(item) {
			continue
		}
		fmt.Printf("%s priority=%d", item.Kind, item.Priority)
		if item.LeadKey != "" {
			fmt.Printf(" lead=%s", item.LeadKey)
		}
		if item.CueID != "" {
			fmt.Printf(" cue=%s", item.CueID)
		}
		if item.PackageDir != "" {
			fmt.Printf(" package=%s", item.PackageDir)
		}
		if item.Vicinity != "" {
			fmt.Printf(" vicinity=%s", item.Vicinity)
		}
		if item.RewardCeilingUSD > 0 {
			fmt.Printf(" reward=$%d", item.RewardCeilingUSD)
		}
		if item.ChainProbability > 0 {
			fmt.Printf(" chain_probability=%.2f", item.ChainProbability)
		}
		if item.ConfirmationDebt > 0 {
			fmt.Printf(" confirmation_debt=%d", item.ConfirmationDebt)
		}
		if item.Stage != "" {
			fmt.Printf(" stage=%s", item.Stage)
		}
		if item.Status != "" {
			fmt.Printf(" status=%s", item.Status)
		}
		fmt.Println()
		if item.Skill != "" {
			fmt.Printf("skill: %s\n", item.Skill)
		}
		if len(item.RelatedLeadKeys) > 0 {
			fmt.Printf("related: %s\n", strings.Join(limitStrings(item.RelatedLeadKeys, 6), ", "))
		}
		fmt.Printf("why: %s\n", item.Why)
		fmt.Printf("next-command: %s\n", item.NextCommand)
		fmt.Printf("required-artifact: %s\n", item.RequiredArtifact)
		if item.RejectIf != "" {
			fmt.Printf("reject-if: %s\n", item.RejectIf)
		}
	}
}

func packageDirHasReport(dir string) bool {
	return packageReadableReportPath(dir) != ""
}

// packageDirSuperseded reports whether a submission package directory carries an
// explicit SUPERSEDED marker. A superseded scaffold is an earlier/parallel
// duplicate of the canonical package for the same lead (same finding, same
// artifact); it deliberately has no PACKAGE_STATUS.json and can never satisfy a
// package-repair contract, so if the enumerator keeps ranking it as package
// work it wedges the yield-queue head and starves every real lead behind it.
// The marker file's presence alone is the signal; its prose names the canonical
// package. Honoring it here closes the whole class of superseded-duplicate
// starvation regardless of whether the dedup pass also relocates the directory.
func packageDirSuperseded(dir string) bool {
	for _, name := range []string{"SUPERSEDED.txt", "SUPERSEDED"} {
		if info, err := os.Stat(filepath.Join(dir, name)); err == nil && !info.IsDir() {
			return true
		}
	}
	return false
}

func packageReadableReportPath(dir string) string {
	payloadDir, _ := packagePayloadDir(dir)
	canonicalPath, _ := packageReportPath(payloadDir)
	if _, err := os.Stat(canonicalPath); err == nil {
		return canonicalPath
	}
	legacyPath := filepath.Join(dir, "REPORT.md")
	if _, err := os.Stat(legacyPath); err == nil {
		return legacyPath
	}
	return ""
}

func readPackageText(dir string) string {
	var parts []string
	payloadDir, _ := packagePayloadDir(dir)
	if reportPath, _ := packageReportPath(payloadDir); reportPath != "" {
		if raw, err := os.ReadFile(reportPath); err == nil {
			parts = append(parts, string(raw))
		}
	}
	for _, name := range []string{"COMPLETENESS.txt"} {
		if raw, err := os.ReadFile(filepath.Join(dir, name)); err == nil {
			parts = append(parts, string(raw))
		}
	}
	for _, name := range []string{"README.md", "README.txt", "EVIDENCE_MANIFEST.txt"} {
		if raw, err := os.ReadFile(filepath.Join(payloadDir, name)); err == nil {
			parts = append(parts, string(raw))
		}
	}
	return strings.Join(parts, "\n")
}

func readPackageClaimText(dir string) string {
	if reportPath := packageReadableReportPath(dir); reportPath != "" {
		if raw, err := os.ReadFile(reportPath); err == nil {
			return string(raw)
		}
	}
	return ""
}

func packageBlockPriority(issues []string, score yieldScore, review analystReview) int {
	return packageBlockPriorityForRecords(packageLintIssueRecordsForMessages(issues), score, review)
}

func packageBlockPriorityForRecords(records []packageLintIssue, score yieldScore, review analystReview) int {
	priority := 100 + review.RiskScore/2
	if score.LowCeiling {
		priority += 20
	}
	for _, rec := range records {
		switch rec.Code {
		case packageLintIssueEditPlaceholder,
			packageLintIssueUnboundedScope,
			packageLintIssueClaimContradiction,
			packageLintIssuePrimitiveRungOverclaim:
			priority += 25
		case packageLintIssueNoRuntimeArtifact,
			packageLintIssueMissingReferencedFile,
			packageLintIssueMissingManifestReference,
			packageLintIssueZipMissingReference,
			packageLintIssuePoCReturnCodeOnly,
			packageLintIssuePoCFixtureValidation,
			packageLintIssueSubmitReadySIPOnQA,
			packageLintIssueAppSandboxXcodeProject,
			packageLintIssueAppSandboxProof,
			packageLintIssueSandboxExecSimulation,
			packageLintIssueDocRevSIPOnContentAudit,
			packageLintIssueInsufficientImpact:
			priority += 30
		case packageLintIssueUncapturedTargetFlag,
			packageLintIssueTargetFlagStaleStatus,
			packageLintIssueTargetFlagNeedsCapture,
			packageLintIssueTargetFlagSelfRead,
			packageLintIssueTargetFlagInvalidProvenance,
			packageLintIssueTargetFlagDomainMismatch,
			packageLintIssuePrimitiveRungUpgrade,
			packageLintIssueAnalystReject,
			packageLintIssueAnalystBlocker,
			packageLintIssueYieldUpgrade,
			packageLintIssueYieldChainComponent:
			priority += 20
		}
	}
	return priority
}

func packageIssuesAreChainOnly(issues []string) bool {
	return packageIssueRecordsAreChainOnly(packageLintIssueRecordsForMessages(issues))
}

func packageIssueRecordsAreChainOnly(records []packageLintIssue) bool {
	if len(records) == 0 {
		return false
	}
	for _, rec := range records {
		if rec.Code != packageLintIssueYieldChainComponent {
			return false
		}
	}
	return true
}

func packageIssuesAreYieldUpgradeOnly(issues []string) bool {
	return packageIssueRecordsAreYieldUpgradeOnly(packageLintIssueRecordsForMessages(issues))
}

func packageIssueRecordsAreYieldUpgradeOnly(records []packageLintIssue) bool {
	if len(records) == 0 {
		return false
	}
	for _, rec := range records {
		if rec.Code != packageLintIssueYieldUpgrade {
			return false
		}
	}
	return true
}

func packageHoldNeedsArtifactUpgrade(rec packageStatusRecord, records []packageLintIssue) bool {
	return canonicalYieldNextPackageStatus(rec.Status) == "hold" &&
		packageStatusArtifactUpgradeOwnerAdmissible(rec) &&
		packageStatusHoldAwaitsNewArtifact(rec) &&
		strings.TrimSpace(rec.NextAction) != "" &&
		packageLintIssueRecordsContain(records, packageLintIssueMissingPoCSource)
}

func packageStatusArtifactUpgradeOwnerAdmissible(rec packageStatusRecord) bool {
	switch strings.ToLower(strings.TrimSpace(rec.Owner)) {
	case "operator", "external":
		return false
	default:
		return true
	}
}

// packageStatusHoldAwaitsNewArtifact keys on the typed blocker_class first and
// only falls back to the legacy reason token. Owner is checked separately so
// explicit operator/external package holds do not consume autonomous upgrade
// slots when the missing artifact requires human-provided PoC/evidence.
func packageStatusHoldAwaitsNewArtifact(rec packageStatusRecord) bool {
	switch strings.ToLower(strings.TrimSpace(rec.BlockerClass)) {
	case "poc-missing", "missing-poc-source", "producer-materialization":
		return true
	}
	return strings.TrimSpace(rec.Reason) == "missing-artifact"
}

func packageIssuesAreChainComponentCleanup(issues []string) bool {
	return packageIssueRecordsAreChainComponentCleanup(packageLintIssueRecordsForMessages(issues))
}

func packageIssueRecordsAreChainComponentCleanup(records []packageLintIssue) bool {
	if len(records) == 0 {
		return false
	}
	hasChainOnly := false
	hasCleanupScope := false
	for _, rec := range records {
		if rec.Code == packageLintIssueYieldChainComponent {
			hasChainOnly = true
			if rec.BlockerClass == "chain-only-metadata-cleanup" {
				hasCleanupScope = true
			}
			continue
		}
		switch rec.Code {
		case packageLintIssueEditPlaceholder,
			packageLintIssueUncapturedTargetFlag,
			packageLintIssueAnalystReject,
			packageLintIssueAnalystBlocker,
			packageLintIssueMissingRootZip:
			continue
		}
		return false
	}
	return hasChainOnly && hasCleanupScope
}

func packageHasChainComponentBlocker(issues []string) bool {
	return packageIssueRecordsHaveChainComponentBlocker(packageLintIssueRecordsForMessages(issues))
}

func packageIssueRecordsHaveChainComponentBlocker(records []packageLintIssue) bool {
	return packageLintIssueRecordsContain(records, packageLintIssueYieldChainComponent)
}

// packageIssuesRequireSIPOnContentAudit detects the DocumentRevisions SIP-on
// loopback blocker. It must be a hard package-blocker so the autonomous loop
// cannot route it to package-upgrade or treat it as a routine repair.
func packageIssuesRequireSIPOnContentAudit(issues []string) bool {
	return packageIssueRecordsRequireSIPOnContentAudit(packageLintIssueRecordsForMessages(issues))
}

func packageIssueRecordsRequireSIPOnContentAudit(records []packageLintIssue) bool {
	return packageLintIssueRecordsContain(records, packageLintIssueDocRevSIPOnContentAudit)
}

func packageQuarantinePriority(issues []string, review analystReview) int {
	return packageQuarantinePriorityForRecords(packageLintIssueRecordsForMessages(issues), review)
}

func packageQuarantinePriorityForRecords(records []packageLintIssue, review analystReview) int {
	priority := 55 + review.RiskScore/4
	for _, rec := range records {
		if rec.Terminal || rec.Code == packageLintIssueYieldChainComponent || rec.Code == packageLintIssueSubmittedDeadSurface {
			priority += 20
		}
	}
	return minInt(priority, 70)
}

func packageShouldQuarantine(issues []string, text string) bool {
	return packageShouldQuarantineRecords(packageLintIssueRecordsForMessages(issues), text)
}

func packageShouldQuarantineRecords(records []packageLintIssue, text string) bool {
	if packageIssueRecordsAreChainOnly(records) || packageIssueRecordsAreChainComponentCleanup(records) {
		return false
	}
	for _, rec := range records {
		switch rec.Code {
		case packageLintIssueSubmittedDeadSurface:
			return true
		case packageLintIssueAnalystReject:
			// Merit heuristic, not one of the five evidence-integrity quarantine
			// triggers; route to package-repair/upgrade instead of quarantine.
			continue
		case packageLintIssueYieldChainComponent:
			return packageHasHardYieldBlocker(text)
		}
		if rec.Terminal {
			return true
		}
	}
	return false
}

func packageRewardCeiling(text string) int {
	low := strings.ToLower(text)
	switch {
	case containsAny(low, "0-click", "zero-click", "imessage", "blastdoor", "airdrop", "kernel") || bountyTermMatch(low, "pac"):
		return 1000000
	case containsAny(low, "sandbox escape", "app sandbox", "tcc.db", "target flag", "contacts", "photos", "location"):
		return 100000
	case containsAny(low, "gatekeeper", "quarantine"):
		return 100000
	default:
		return 25000
	}
}

func packageRequiredArtifact(issues []string, score yieldScore, review analystReview) string {
	return packageRequiredArtifactForRecords(packageLintIssueRecordsForMessages(issues), score, review)
}

func packageRequiredArtifactForRecords(records []packageLintIssue, score yieldScore, review analystReview) string {
	switch {
	case packageLintIssueRecordsContain(records, packageLintIssueSubmittedDeadSurface):
		return "do not package this claim; revive only with tier-changing protected bytes, Target Flag, or distinct-victim control"
	case packageLintIssueRecordsContain(records, packageLintIssueInsufficientImpact):
		return "non-attacker-supplied sensitive user data, protected-state mutation, or explicit lower-tier HOLD/chain-component decision"
	case packageLintIssueRecordsContain(records, packageLintIssueYieldChainComponent) && score.LowCeiling:
		return "do not package this claim; revive only with tier-changing protected bytes, Target Flag, or distinct-victim control"
	case packageIssueRecordsHaveReportTemplatePlaceholder(records):
		return "filled impact/reproduction/platform fields tied to named raw evidence"
	case packageLintIssueRecordsContain(records, packageLintIssueMissingPoCSource):
		return "packaged PoC source under apple/poc or apple/xcode-poc"
	case packageLintIssueRecordsContain(records, packageLintIssueNoRuntimeArtifact):
		return "raw Gate-0 runtime artifact in the package and referenced by apple/REPORT.md"
	case packageLintIssueRecordsContain(records, packageLintIssueTargetFlagStaleStatus):
		return "audit captured commpage-user provenance, remove stale not_applicable/capture-required package text, update PACKAGE_STATUS/REDTEAM, refresh ZIP"
	case packageLintIssueRecordsAny(records, func(rec packageLintIssue) bool {
		return rec.BlockerClass == "target-flag" || rec.BlockerClass == "target-flag-invalid"
	}):
		return "real Target Flag capture, or FLAG_NOT_CAPTURED=hard_wall with primitive, target, failed conversion step, alternate shaping, and root cause"
	case packageLintIssueRecordsContain(records, packageLintIssueYieldChainComponent):
		return firstNonEmpty([]string{score.NextUpgrade}, "tier-changing protected bytes, Target Flag, distinct-victim control, or another concrete upgrade path")
	case review.RiskScore >= 70:
		return review.NextAction
	case score.PackageBlock:
		return score.NextUpgrade
	default:
		for _, rec := range records {
			if rec.RequiredArtifact != "" {
				return rec.RequiredArtifact
			}
		}
		return "package-lint clean output"
	}
}

func rewardPriority(reward int) int {
	switch {
	case reward >= 2000000:
		return 55
	case reward >= 1000000:
		return 45
	case reward >= 500000:
		return 35
	case reward >= 100000:
		return 25
	case reward >= 25000:
		return 10
	default:
		return 0
	}
}

func tierPriority(tier string) int {
	switch strings.ToUpper(strings.TrimSpace(tier)) {
	case "S":
		return 25
	case "A":
		return 18
	case "B":
		return 10
	default:
		return 0
	}
}

func skillForNextStage(text string) string {
	low := strings.ToLower(text)
	switch {
	case strings.Contains(low, "target flag"):
		return "apple-target-flags"
	case hasBrowserSandboxSemantics(low):
		return "browser-sandbox-chain"
	case strings.Contains(low, "wireless"):
		return "wireless-proximity-chain"
	case hasTCCOrAppSandboxSemantics(low):
		return "sandbox-tcc-bypass"
	case strings.Contains(low, "kernel") || containsWholeWord(low, "pac"):
		return "pac-dataonly-escalation"
	default:
		return "push-harder"
	}
}

func hasBrowserSandboxSemantics(low string) bool {
	low = strings.ToLower(low)
	if containsAny(low, "webcontent", "javascriptcore", "jsc") {
		return true
	}
	if containsAny(low, "browser-sandbox", "browser sandbox", "webcontent-sandbox", "webcontent sandbox", "sandbox-chain", "outside webcontent", "broker/gpu") {
		return containsAny(low, "browser", "safari", "webkit", "webcontent", "javascriptcore", "jsc")
	}
	if containsAny(low, "sandbox escape", "sandbox escaped", "renderer escape") {
		return containsAny(low, "browser", "safari", "webkit", "webcontent", "renderer")
	}
	if strings.Contains(low, "webkit") {
		return containsAny(low, "webcontent", "renderer", "sandbox-chain", "browser sandbox", "ipc", "broker", "gpu", "target flag", "target-flag")
	}
	if strings.Contains(low, "browser") {
		return containsAny(low, "webcontent", "renderer", "broker", "gpu", "target flag", "target-flag", "outside webcontent", "sandbox-chain", "browser sandbox")
	}
	return false
}

func hasTCCOrAppSandboxSemantics(low string) bool {
	low = strings.ToLower(low)
	if containsAny(low, "app sandbox", "app-sandbox", "seatbelt", "container escape", "sandbox escape", "tcc", "tccd", "tcc.db", "powerbox", "security-scoped-bookmark", "scopedbookmark") {
		return true
	}
	if containsAny(low, "camera", "microphone", "photos", "contacts", "location") {
		return containsAny(low, "permission", "prompt", "protected", "denied baseline", "app sandbox", "sandbox", "tcc", "privacy")
	}
	return false
}

func bountySkillForCue(row bountyRankRow, cue intelligence.ResearchIntelCue) string {
	cueCore := strings.ToLower(strings.Join([]string{
		cue.ID,
		cue.Title,
		cue.Component,
		cue.Boundary,
		cue.BugClass,
		cue.Primitive,
		strings.Join(cue.Tags, " "),
	}, " "))
	cueText := strings.ToLower(strings.Join([]string{
		cueCore,
		cue.HarnessIdea,
		cue.ArtifactRequirement,
	}, " "))
	rowText := strings.ToLower(strings.Join([]string{
		row.Scope,
		row.EntryPoint,
		row.EndPoint,
		row.BugClass,
		row.NextUpgrade,
	}, " "))
	cueClass := strings.ToLower(strings.Join([]string{cue.ID, cue.BugClass}, " "))
	text := strings.TrimSpace(cueText + " " + rowText)
	switch {
	case bountyCueIsBonusOnly(cue):
		return "beta-lockdown-differential"
	case containsAny(text, "pcc", "private cloud compute"):
		return "pcc-service-safety"
	case containsAny(cueClass, "xpc-jop", "xpc-lifetime", "xpc-sandbox"):
		return "xpc-lifetime-confusion"
	case containsAny(cueClass, "kernel-primitive-conversion", yieldQueueKindTargetFlagUpgrade):
		return "target-flag-harness-factory"
	case containsAny(cueCore, "gatekeeper", "quarantine", "notarization", "translocation"):
		return "gatekeeper-complete-bypass"
	case containsAny(cueClass, "privilege-escalation") ||
		containsAny(cueCore, "softwareupdate", "packagekit", "installer", "system_installd", "storagekit", "diskmanagementd", "root-owned", "sip-protected", "privileged path", "privileged write", "root privilege", "elevated privilege"):
		return "privileged-sink-gap"
	case containsAny(cueClass, "harness-capability") ||
		containsAny(cueCore, "ios-on-macos", "native fuzzing bridge", "harness only", "discovery accelerator"):
		return "harness-build"
	case containsAny(cueClass, "tcc-bypass"):
		return "sandbox-tcc-bypass"
	case containsAny(cueCore, "imessage", "blastdoor", "rcs", "facetime"):
		return "srd-ios-device-lane"
	case containsAny(cueClass, "webkit-source", "webkit-race", "webcontent-race", "pathcg") ||
		containsAny(cueCore, "webkit source", "webcontent race", "pathcg", "double-free", "shared scratch", "cgcontext race"):
		return "webkit-source-hunt"
	case containsAny(cueClass, "browser-sandbox", "webcontent-sandbox") || hasBrowserSandboxSemantics(cueCore):
		return "browser-sandbox-chain"
	case containsAny(cueCore, "quicklook", "thumbnail", "mdworker", "spotlight", "preview", "imageio", "coregraphics", "coretext", "font", "vtdecoder"):
		return "reachability-harness-generator"
	case containsAny(cueClass, "pac-bypass"):
		return "pac-dataonly-escalation"
	case containsAny(cueClass, "heap-grooming", "kernel-groom", "mach-port", "iosurface-pipe"):
		return "kernel-groom-matrix"
	case containsAny(cueCore, "heap-grooming", "iosurface", "ool-memory", "ool-ports", "ool descriptors", "ool allocation", "zone-gc", "mach-port", "mach port", "kalloc"):
		return "kernel-groom-matrix"
	case containsAny(cueCore, "task-port", "task_for_pid", "task_read_for_pid", "process-memory", "amfi", "entitlement-overgrant"):
		return "privileged-sink-gap"
	case containsAny(cueClass, "tcc-bypass"):
		return "sandbox-tcc-bypass"
	case containsAny(cueCore, "xpc-lifetime", "xpc lifetime", "xpc-jop", "xpc sandbox", "jop", "lifetime", "privileged-fd", "launchd-routed", "audit-token", "audit token", "mach service", "mach services", "mach/xpc", "mach message", "confused-deputy", "confused deputy"):
		return "xpc-lifetime-confusion"
	case containsAny(cueCore, "wireless", "airdrop", "awdl", "bluetooth", "proximity", "sharingd", "wirelessproxd", "rapportd"):
		return "wireless-proximity-chain"
	case hasTCCOrAppSandboxSemantics(cueCore):
		return "sandbox-tcc-bypass"
	case bountyTermMatch(cueCore, "pac") || containsAny(cueCore, "authenticated pointer", "controlled-call"):
		return "pac-dataonly-escalation"
	case containsAny(cueCore, "kernel", "xnu", "iokit", "driverkit"):
		return "pac-dataonly-escalation"
	case containsAny(text, "kernel", "task-port") || bountyTermMatch(text, "pac"):
		return "pac-dataonly-escalation"
	case hasTCCOrAppSandboxSemantics(cueCore):
		return "sandbox-tcc-bypass"
	case containsAny(text, "gatekeeper", "quarantine", "notarization"):
		return "gatekeeper-complete-bypass"
	default:
		return "lead-brainstorm"
	}
}

func bountyRequiredArtifactForCue(row bountyRankRow, cue intelligence.ResearchIntelCue) string {
	if strings.TrimSpace(cue.ArtifactRequirement) != "" {
		return cue.ArtifactRequirement
	}
	return row.RequiredArtifact
}

func bountyNextCommandForRow(row bountyRankRow, cue intelligence.ResearchIntelCue) string {
	parts := []string{}
	lead := firstNonEmpty([]string{row.LeadKey, cue.LeadKey(), row.CueID}, "high-reward-bounty")
	surface := firstNonEmpty([]string{cue.Component, row.Component, row.Scope}, "Apple high-reward bounty")
	if lead != "" {
		parts = append(parts, fmt.Sprintf("./bin/appleworm-mem workspace -lead %s -surface %s -strategy bounty-ranked -json", shellQuote(lead), shellQuote(surface)))
	}
	if strings.TrimSpace(row.CueID) != "" {
		parts = append(parts, fmt.Sprintf("./bin/appleworm-mem research-intel proof-note -id %s", shellQuote(row.CueID)))
	}
	if stageText := bountyStageTextForRow(row, cue); stageText != "" {
		parts = append(parts, fmt.Sprintf("./bin/appleworm-mem yield-plan stage -text %s", shellQuote(stageText)))
	}
	lease := strings.TrimSpace(row.LeaseCommand)
	if lease == "" {
		method := firstNonEmpty([]string{researchIntelMethod(cue)}, "runtime-trace")
		class := firstNonEmpty([]string{learning.AdmissibleCoverageClass(cue.BugClass, row.BugClass, row.RewardID, cue.ID, cue.Title, cue.Component, row.Component, row.Scope)}, firstNonEmpty([]string{cue.BugClass, row.BugClass, row.RewardID}, "bounty-ranked"))
		lease = fmt.Sprintf("./bin/appleworm-mem lease -key %s -surface %s -strategy bounty-ranked -class %s -method %s -location %s", shellQuote(lead), shellQuote(surface), shellQuote(class), shellQuote(method), shellQuote(surface))
	}
	parts = append(parts, lease)
	return strings.Join(parts, " && ")
}

func bountyStageTextForRow(row bountyRankRow, cue intelligence.ResearchIntelCue) string {
	parts := []string{
		row.Title,
		row.Component,
		row.BugClass,
		row.Scope,
		row.EntryPoint,
		row.EndPoint,
		row.NextUpgrade,
		bountyRequiredArtifactForCue(row, cue),
		cue.ID,
		cue.Title,
		cue.Component,
		cue.Boundary,
		cue.BugClass,
		cue.Primitive,
		cue.AttackerModel,
		cue.Preconditions,
		cue.HarnessIdea,
		strings.Join(cue.Tags, " "),
	}
	return strings.Join(strings.Fields(strings.Join(parts, " ")), " ")
}

func bountyHighRewardRequiredArtifact(reward int, artifact string) string {
	artifact = strings.TrimSpace(artifact)
	if reward < 500000 {
		return artifact
	}
	if artifact == "" {
		artifact = "stock Gate-0 artifact"
	}
	return "one-cycle conversion artifact from a concrete stock Apple target experiment: " + artifact + "; or a complete hard_wall observation naming primitive, target, failed conversion step, alternate shaping tried, and root cause"
}

func bountyHighRewardRejectIf(reward int, rejectIf string) string {
	rejectIf = strings.TrimSpace(rejectIf)
	if reward < 500000 {
		return rejectIf
	}
	prefix := "cycle ends with only lease/proof-note/workspace/stage output and no paired stock-target experiment artifact"
	if rejectIf == "" {
		return prefix
	}
	return prefix + "; " + rejectIf
}

func bountyCueIsBonusOnly(cue intelligence.ResearchIntelCue) bool {
	text := strings.ToLower(strings.Join([]string{
		cue.ID,
		cue.Title,
		cue.BugClass,
		cue.Primitive,
		cue.Preconditions,
		cue.RejectionRisk,
		strings.Join(cue.Tags, " "),
	}, " "))
	return strings.Contains(text, "bounty-multiplier") ||
		(strings.Contains(text, "bonus") && strings.Contains(text, "lockdown")) ||
		strings.Contains(text, "multiplier does not replace") ||
		strings.Contains(text, "need underlying valid vulnerability")
}

func bountyCueNeedsNewSurfaceScout(cue intelligence.ResearchIntelCue) bool {
	text := strings.ToLower(strings.Join([]string{
		cue.ID,
		cue.Title,
		cue.Component,
		cue.Boundary,
		cue.BugClass,
		cue.Primitive,
		strings.Join(cue.Tags, " "),
	}, " "))
	return containsAny(text, "gatekeeper", "quarantine", "notarization", "translocation")
}

func bountyCueNeedsTCCImpactUpgrade(row bountyRankRow, cue intelligence.ResearchIntelCue) bool {
	if row.RewardID != "app-sandbox-sensitive-data" {
		return false
	}
	text := strings.ToLower(strings.Join([]string{
		cue.ID,
		cue.Title,
		cue.Component,
		cue.Boundary,
		cue.BugClass,
		cue.Primitive,
		cue.ArtifactRequirement,
		cue.Preconditions,
		strings.Join(cue.Tags, " "),
	}, " "))
	if !hasTCCOrAppSandboxSemantics(text) {
		return false
	}
	return !containsAny(text, "target flag", "target-flag", "tcc.db", "integrity_flag", "database mutation", "db mutation")
}

func firstNonEmpty(values []string, fallback string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return fallback
}

func limitStrings(values []string, limit int) []string {
	if limit > 0 && len(values) > limit {
		return values[:limit]
	}
	return values
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func shellQuote(s string) string {
	if s == "" {
		return "''"
	}
	if strings.IndexFunc(s, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("_./:-", r))
	}) == -1 {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'"'"'`) + "'"
}

func shellPrintLine(s string) string {
	return fmt.Sprintf("printf '%%s\\n' %s", shellQuote(s))
}

// appleCVEMacOSAdjacentVariantPairSides derives the FULL typed variant pair for
// a row's fix version from the same manifest chain the stager already reads, as
// two `<version>/<build>` sides ready for ParseAppleCVEVariantPairSide.
//
// appleCVEMacOSAdjacentVariantBuildPair returns only the two builds, which is
// enough to decide "is this row diffable" but not enough to RECORD demand: the
// demand relation stores version and build per side. Callers that wanted to
// type a missing pair therefore had to restate, by hand, the two facts the
// chain already holds. That restatement is what the loop kept failing to do --
// measured on the live ledger, `apple-cves variant-demand -json` reported
// demand_rows=2 while 20 markdown files under work/overseer-source-requests/
// asked a human to stage pairs in prose, every one of them derived-anchored on
// the stager and therefore unretireable by any git oracle.
//
// Ordering matches the manifest: entries are newest-first, so the entry AFTER a
// match is its same-line predecessor (the N-1 / vulnerable side).
//
// Fails CLOSED on every unobservable input -- unreadable chain, version absent
// from the chain, no predecessor entry, or a side missing a build -- because a
// pair that cannot be fully named cannot be staged, and inventing one would put
// an unstageable row into the producer queue.
func appleCVEMacOSAdjacentVariantPairSides(version string) (string, string, bool) {
	targets, ok := appleCVEMacOSVariantChain()
	if !ok {
		return "", "", false
	}
	want := normalizeAppleCVEVariantVersion(version)
	if want == "" {
		return "", "", false
	}
	// Select the predecessor by VERSION ORDER, never by array adjacency. The
	// manifest is not a sorted list: scripts/variant-demand-stage.sh APPENDS each
	// newly admitted build, so the live file already ends
	// ...26.3.2/25D2140, 26.1/25B78, 26.2/25C56, 26.3/25D125. Array adjacency would
	// pair 26.3.2 with 26.1 and queue the wrong vulnerable side. The same-line
	// predecessor is the greatest chain version strictly older than the fix
	// version, which is derivable no matter what order the producer appends in.
	var newSide string
	var bestOlder appleCVEMacOSVariantChainEntry
	haveOlder := false
	for _, entry := range targets {
		entryVersion := normalizeAppleCVEVariantVersion(entry.Version)
		if entryVersion == "" {
			continue
		}
		if entryVersion == want && newSide == "" {
			newSide = fmt.Sprintf("%s/%s", strings.TrimSpace(entry.Version), strings.TrimSpace(entry.Build))
			continue
		}
		if !appleCVEVariantVersionOlder(entryVersion, want) {
			continue
		}
		if !haveOlder || appleCVEVariantVersionOlder(normalizeAppleCVEVariantVersion(bestOlder.Version), entryVersion) {
			bestOlder = entry
			haveOlder = true
		}
	}
	if newSide == "" || !haveOlder {
		return "", "", false
	}
	oldSide := fmt.Sprintf("%s/%s", strings.TrimSpace(bestOlder.Version), strings.TrimSpace(bestOlder.Build))
	if _, _, err := intelligence.ParseAppleCVEVariantPairSide(oldSide); err != nil {
		return "", "", false
	}
	if _, _, err := intelligence.ParseAppleCVEVariantPairSide(newSide); err != nil {
		return "", "", false
	}
	return oldSide, newSide, true
}

// researchCueCoverageClass returns the admissible coverage class a research-scout lease must carry.
// Falls back to the raw BugClass only when no candidate maps, so observe still reports the typed
// invalid-class reject instead of silently inventing a class.
func researchCueCoverageClass(cue intelligence.ResearchIntelCue) string {
	if got := learning.AdmissibleCoverageClass(cue.BugClass, cue.ID, cue.Title, cue.Component, cue.Primitive); got != "" {
		return got
	}
	return cue.BugClass
}

// skillCoverageClass maps a routing skill name (e.g. xpc-lifetime-confusion, pac-dataonly-escalation)
// onto the admissible coverage vocabulary for a `-class` flag; skill names are not coverage classes.
// Derivation order: skill name, typed lead hints (pattern kind / sink), the skill's own description
// from data/skill_index.json, then the surface. Falls back to the skill only when nothing maps, so
// observe still emits the typed invalid-class reject instead of an invented class.
func skillCoverageClass(skill, surface string, hints ...string) string {
	candidates := append([]string{skill}, hints...)
	candidates = append(candidates, skillIndexDescription(skill), surface)
	if got := learning.AdmissibleCoverageClass(candidates...); got != "" {
		return got
	}
	return skill
}

var (
	skillIndexDescOnce sync.Once
	skillIndexDescMap  map[string]string
)

func skillIndexDescription(skill string) string {
	skillIndexDescOnce.Do(func() {
		skillIndexDescMap = map[string]string{}
		b, err := os.ReadFile(defaultSkillIndexPath)
		if err != nil {
			return
		}
		var idx struct {
			Skills []struct {
				Name        string `json:"name"`
				Description string `json:"description"`
			} `json:"skills"`
		}
		if json.Unmarshal(b, &idx) != nil {
			return
		}
		for _, sk := range idx.Skills {
			skillIndexDescMap[strings.TrimSpace(sk.Name)] = sk.Description
		}
	})
	return skillIndexDescMap[strings.TrimSpace(skill)]
}

// --- finishing-lane reserved slot -----------------------------------------------------------------
//
// Live 2026-10-27 on a5ef3cfe. The finishing lane (yieldNextFromFinishingLane) is the ONLY lane
// aimed at the measured 506 -> 5 primitive -> artifact cliff (discovery_backlog_gate.go), yet it was
// the only structural lane with no reserved slot in the served window. Its rows ranked at 29 and 41
// of a 400-row queue but were ABSENT from the `-n 8 -autonomous` window the hunter actually serves
// (yieldNextSummary, PROMPT_YIELD_N=8), so a reached primitive was only worked when an agent happened
// to name it. variant-triage, cve-miss-review and variant-needs-diff each own a floor for exactly this
// reason. APPLEWORM_FINISH_ME_FLOOR is that reservation: a small floor, not a pin.
const (
	yieldNextFinishMeFloorEnv     = "APPLEWORM_FINISH_ME_FLOOR"
	yieldNextFinishMeFloorDefault = 3
	// yieldNextFinishMeFloorMinWindow is the window below which no slot is reserved. It is 2, not 6:
	// the live Codex prompt window is APPLEWORM_CODEX_PROMPT_YIELD_N=3 (run-autonomous.sh), so a window
	// gate at 6 switched the ONLY lane draining the primitive -> artifact cliff completely OFF at the
	// size the hunter actually serves (verified 2026-10-28: `yield-plan next -n 3` and `-n 4` emitted
	// ZERO finish-me rows; only -n >= 6 served any). A one-row window carries no floor (the single row
	// stays whichever lane won it).
	yieldNextFinishMeFloorMinWindow = 2
)

// yieldNextFinishMeFloor returns the floor in rows per served window. Unset/negative/unparsable is the
// default; 0 is the explicit off switch.
func yieldNextFinishMeFloor() int {
	raw := strings.TrimSpace(os.Getenv(yieldNextFinishMeFloorEnv))
	if raw == "" {
		return yieldNextFinishMeFloorDefault
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 0 {
		return yieldNextFinishMeFloorDefault
	}
	return n
}

// yieldNextFinishMeFloorSlots is the floor for a served window of `limit` rows: the configured count,
// but never more than a quarter of the window so the floor cannot take most of it.
//
// The quarter is rounded UP to at least one row (maxInt(1, limit/4)), not floor-divided to zero: a
// 2-3 row window must still reserve a slot, and limit/4 == 0 for anything under 4 (the live prompt
// window is 3). A window under yieldNextFinishMeFloorMinWindow carries no floor.
func yieldNextFinishMeFloorSlots(limit int) int {
	floor := yieldNextFinishMeFloor()
	if floor <= 0 || limit < yieldNextFinishMeFloorMinWindow {
		return 0
	}
	return minInt(floor, maxInt(1, limit/4))
}

// yieldNextFinishMeFloorVictim reports a window row the floor may displace. It never displaces a
// finish-me floor row, a blocker-unlock/front-locked/runtime-mutation row, a lane that owns a reserved
// slot (tail coverage, lifecycle reservations), another variant lifecycle stage, or a variant-triage
// floor row (so the two floors are durable regardless of which runs first).
func yieldNextFinishMeFloorVictim(item yieldNextItem) bool {
	if yieldNextFinishMeWork(item) {
		return false
	}
	if item.Kind == "blocker-unlock" || yieldNextFrontLocked(item) || yieldNextRuntimeMutationContinuationWork(item) {
		return false
	}
	if yieldNextCoverageReservedKind(item.Kind) || yieldNextVariantLifecycleKind(item.Kind) {
		return false
	}
	return !yieldNextVariantTriageFloorCandidate(item)
}

// reassertYieldNextFinishMeFloor guarantees the served window carries at least
// yieldNextFinishMeFloorSlots(limit) runnable named-victim finish-me rows when the queue holds that
// many. Floor, not pin: it SWAPS a row from beyond the window with the lowest-ranked displaceable row
// in the BACK HALF of the window, so no other row moves and the front half keeps its ranking.
func reassertYieldNextFinishMeFloor(items []yieldNextItem, limit int) []yieldNextItem {
	slots := yieldNextFinishMeFloorSlots(limit)
	if slots <= 0 || len(items) <= 1 {
		return items
	}
	window := minInt(limit, len(items))
	if window >= len(items) {
		return items
	}
	have := 0
	for i := 0; i < window; i++ {
		if yieldNextFinishMeWork(items[i]) {
			have++
		}
	}
	if have >= slots {
		return items
	}
	out := append([]yieldNextItem(nil), items...)
	backHalf := window / 2
	next := window
	for have < slots {
		candidate := -1
		for j := next; j < len(out); j++ {
			if yieldNextFinishMeWork(out[j]) {
				candidate = j
				break
			}
		}
		if candidate < 0 {
			break
		}
		// Prefer a displaceable row from the BACK half so the front half keeps its ranking and no
		// other row moves; fall back to the front half (pinning index 0) only when the back half is
		// entirely protected. At the live 3-5 row window the back half is one or two rows and is
		// routinely all blocker-unlock / variant-lifecycle (both protected), so without the fallback
		// the floor gave up and the ONLY cliff-draining lane served NOTHING -- verified 2026-10-28:
		// the fixed binary served a finish-me row at -n 3 but still emitted ZERO at -n 4.
		victim := -1
		for i := window - 1; i >= backHalf; i-- {
			if yieldNextFinishMeFloorVictim(out[i]) {
				victim = i
				break
			}
		}
		if victim < 0 {
			for i := backHalf - 1; i >= 1; i-- {
				if yieldNextFinishMeFloorVictim(out[i]) {
					victim = i
					break
				}
			}
		}
		if victim < 0 {
			break
		}
		out[victim], out[candidate] = out[candidate], out[victim]
		have++
		next = candidate + 1
	}
	return out
}

// sortFinishingLaneCandidates orders the finishing lane's candidates before its row cap. A known
// top-tier impact class (typed, learning.EscalationImpactClass) sorts first so the cap can never crowd
// a kernel/sandbox/TCC lead out behind unclassified rows; within a class the original order holds.
// Unknown class ranks 0, so nothing is hidden -- the lane only gains priority for known classes.
func sortFinishingLaneCandidates(cands []finishingLaneCandidate) {
	sort.SliceStable(cands, func(i, j int) bool {
		a, b := cands[i], cands[j]
		if ra, rb := learning.EscalationImpactClass(a.esc).Rank(), learning.EscalationImpactClass(b.esc).Rank(); ra != rb {
			return ra > rb
		}
		if (a.victim != "") != (b.victim != "") {
			return a.victim != ""
		}
		if a.priority != b.priority {
			return a.priority > b.priority
		}
		if a.esc.AttemptsSinceProgress != b.esc.AttemptsSinceProgress {
			return a.esc.AttemptsSinceProgress < b.esc.AttemptsSinceProgress
		}
		if a.esc.LastProgressUnix != b.esc.LastProgressUnix {
			return a.esc.LastProgressUnix > b.esc.LastProgressUnix
		}
		return a.key < b.key
	})
}
