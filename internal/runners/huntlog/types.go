package huntlog

import (
	"context"
	"encoding/json"
)

// HuntEvent is a single durable event in the hunt log. The payload is kept as
// json.RawMessage so the log layer can read and write events without knowing
// every concrete shape.
type HuntEvent struct {
	Seq     int64           `json:"seq"`
	TS      string          `json:"ts"`
	Unix    int64           `json:"unix"`
	Type    string          `json:"type"`
	Payload json.RawMessage `json:"payload"`
}

// Log is the seam for durable hunt event storage.
type Log interface {
	// Append writes a single event to the log. If event.Seq <= 0 the next
	// monotonic sequence number is assigned automatically; otherwise the
	// supplied sequence number is validated against the current tail.
	Append(ctx context.Context, event HuntEvent) error

	// AppendBatch writes events in one atomic log replacement. Sequence numbers
	// are assigned and validated in slice order.
	AppendBatch(ctx context.Context, events []HuntEvent) error

	// ReadSince returns all events with Seq > seq, in order.
	ReadSince(seq int64) ([]HuntEvent, error)

	// Project regenerates a derived read-model by applying the named projection
	// to the complete log and atomically writing the result to targetPath.
	Project(name string, targetPath string) error
}

// EventType is the vocabulary of durable hunt events.
type EventType string

const (
	CueDiscovered EventType = "cue/discovered"
	CueQueued     EventType = "cue/queued"
	CueDeferred   EventType = "cue/deferred"
	CueDead       EventType = "cue/dead"

	DiffStarted   EventType = "diff/started"
	DiffCompleted EventType = "diff/completed"

	ReachStarted   EventType = "reach/started"
	ReachCompleted EventType = "reach/completed"

	ThreatModelRecorded  EventType = "threat_model/recorded"
	EntryPointDiscovered EventType = "entrypoint/discovered"
	ContextEnriched      EventType = "context/enriched"
	HypothesisGenerated  EventType = "hypothesis/generated"
	HypothesisValidated  EventType = "hypothesis/validated"

	PocScheduled EventType = "poc/scheduled"
	PocStarted   EventType = "poc/started"
	PocCompleted EventType = "poc/completed"

	ArtifactRecorded EventType = "artifact/recorded"
	VerdictRecorded  EventType = "verdict/recorded"

	AuditTick                  EventType = "audit/tick"
	SurfaceSubmitted           EventType = "surface/submitted"
	SurfaceProtectionRetracted EventType = "surface/protection-retracted"
	FocusRotate                EventType = "focus/rotate"

	FuzzScheduled EventType = "fuzz/scheduled"
	FuzzStarted   EventType = "fuzz/started"
	FuzzCompleted EventType = "fuzz/completed"

	ProviderCallStarted   EventType = "provider_call/started"
	ProviderCallCompleted EventType = "provider_call/completed"
	ModelOutcomeRecorded  EventType = "model_outcome/recorded"

	AgentProposal            EventType = "agent/proposal"
	AgentCapabilityDemand    EventType = "capability/demanded"
	AgentSchedulerDecision   EventType = "agent/scheduler_decision"
	AgentTaskCompleted       EventType = "agent/task_completed"
	AgentTaskFailed          EventType = "agent/task_failed"
	AgentNoChange            EventType = "agent/nochange"
	AgentCVEBacktest         EventType = "agent/cve_backtest"
	AgentDomainObservation   EventType = "agent/domain_observation"
	AgentPlatformObservation EventType = "agent/platform_observation"
	AgentTaskStartedV2       EventType = "agent_task/started"
	AgentTaskCompletedV2     EventType = "agent_task/completed"
	AgentArtifactClaimed     EventType = "agent_artifact/claimed"
)

// CuePayload carries surface/lead lifecycle data.
type CuePayload struct {
	CueID    string   `json:"cue_id"`
	Surface  string   `json:"surface,omitempty"`
	Reason   string   `json:"reason,omitempty"`
	Tags     []string `json:"tags,omitempty"`
	Build    string   `json:"build,omitempty"`
	Coverage []string `json:"coverage,omitempty"`
}

// CueAdmissionPayload records the deterministic contract that moved external
// research intelligence into executable APPLEWORM work.
type CueAdmissionPayload struct {
	CueID                string   `json:"cue_id"`
	LeadKey              string   `json:"lead_key"`
	Priority             float64  `json:"priority"`
	Component            string   `json:"component"`
	Boundary             string   `json:"boundary"`
	BugClass             string   `json:"bug_class"`
	Method               string   `json:"method"`
	ExpectedArtifact     string   `json:"expected_artifact"`
	SourceIDs            []string `json:"source_ids,omitempty"`
	PassID               string   `json:"pass_id"`
	SourceManifestSHA256 string   `json:"source_manifest_sha256"`
	TargetBuild          string   `json:"target_build"`
	ProgressMarker       string   `json:"progress_marker"`
	StopRule             string   `json:"stop_rule"`
}

// PocPayload records a PoC run transition.
type PocPayload struct {
	RunID           string `json:"run_id"`
	TargetBuild     string `json:"target_build,omitempty"`
	TargetHost      string `json:"target_host,omitempty"`
	SemanticOracle  string `json:"semantic_oracle,omitempty"`
	ReadbackOracle  string `json:"readback_oracle,omitempty"`
	Verified        bool   `json:"verified,omitempty"`
	Crashed         bool   `json:"crashed,omitempty"`
	TimedOut        bool   `json:"timed_out,omitempty"`
	ExitCode        *int   `json:"exit_code,omitempty"`
	CrashReportPath string `json:"crash_report_path,omitempty"`
	Detail          string `json:"detail,omitempty"`
}

// FuzzPayload records a fuzz batch transition.
type FuzzPayload struct {
	Format           string `json:"format,omitempty"`
	Surface          string `json:"surface,omitempty"`
	AnchorFunction   string `json:"anchor_function,omitempty"`
	AnchorOffset     int    `json:"anchor_offset,omitempty"`
	TrustedField     string `json:"trusted_field,omitempty"`
	MutationStrategy string `json:"mutation_strategy,omitempty"`
	CoverageTarget   string `json:"coverage_target,omitempty"`
	ReplayOracle     string `json:"replay_oracle,omitempty"`
	SemanticOracle   string `json:"semantic_oracle,omitempty"`
	ReadbackOracle   string `json:"readback_oracle,omitempty"`
	SeedSHA256       string `json:"seed_sha256,omitempty"`
	Outcome          string `json:"outcome,omitempty"`
	Executed         int    `json:"executed,omitempty"`
	Crashed          bool   `json:"crashed,omitempty"`
	CrasherName      string `json:"crasher_name,omitempty"`
	FaultingFn       string `json:"faulting_fn,omitempty"`
	FAR              string `json:"far,omitempty"`
	VictimProcName   string `json:"victim_proc_name,omitempty"`
	CrashSignature   string `json:"crash_signature,omitempty"`
	Detail           string `json:"detail,omitempty"`
}

// ReviewProvenance pins the source/build/artifact identity for one
// agentic-review lane packet. Empty fields mean the packet is incomplete and
// cannot admit expensive verification.
type ReviewProvenance struct {
	SourceRoot     string `json:"source_root,omitempty"`
	SourceRev      string `json:"source_rev,omitempty"`
	TargetBuild    string `json:"target_build,omitempty"`
	InputSHA256    string `json:"input_sha256,omitempty"`
	ArtifactSHA256 string `json:"artifact_sha256,omitempty"`
	ProvenanceMode string `json:"mode,omitempty"`
}

// ThreatModelPayload records the first AVDH-style review lane packet: the
// boundary, victim, attacker input, scope, and proof target for a surface.
type ThreatModelPayload struct {
	LeadID                string           `json:"lead_id"`
	Surface               string           `json:"surface"`
	Boundary              string           `json:"boundary"`
	Victim                string           `json:"victim"`
	AttackerInput         string           `json:"attacker_input"`
	EntryPoints           []string         `json:"entrypoints,omitempty"`
	ExcludedPaths         []string         `json:"excluded_paths,omitempty"`
	ExpectedGate0Artifact string           `json:"expected_gate0_artifact"`
	Provenance            ReviewProvenance `json:"provenance"`
}

// EntryPointPayload records one reachable Apple entrypoint discovered during
// source/disasm/reachability review.
type EntryPointPayload struct {
	LeadID        string           `json:"lead_id"`
	EntryPointID  string           `json:"entrypoint_id"`
	Surface       string           `json:"surface,omitempty"`
	Type          string           `json:"type"`
	Binary        string           `json:"binary,omitempty"`
	Function      string           `json:"function,omitempty"`
	Selector      string           `json:"selector,omitempty"`
	Listener      string           `json:"listener,omitempty"`
	AttackerInput string           `json:"attacker_input,omitempty"`
	Boundary      string           `json:"boundary,omitempty"`
	Victim        string           `json:"victim,omitempty"`
	Provenance    ReviewProvenance `json:"provenance"`
}

// DisasmAnchor names the concrete source/disassembly location that grounds a
// hypothesis or enrichment packet.
type DisasmAnchor struct {
	Binary       string `json:"binary"`
	Function     string `json:"function"`
	Offset       string `json:"offset,omitempty"`
	TrustedField string `json:"trusted_field,omitempty"`
	FieldOffset  string `json:"field_offset,omitempty"`
	GuardStatus  string `json:"guard_status,omitempty"`
	Source       string `json:"source,omitempty"`
}

// ContextEnrichmentPayload gathers the caller/sink/sanitizer context needed to
// decide which validators should run for an entrypoint.
type ContextEnrichmentPayload struct {
	LeadID                 string           `json:"lead_id"`
	EntryPointID           string           `json:"entrypoint_id"`
	CallerChain            []string         `json:"caller_chain,omitempty"`
	SinkCandidates         []string         `json:"sink_candidates,omitempty"`
	Sanitizers             []string         `json:"sanitizers,omitempty"`
	PrivilegeBoundary      string           `json:"privilege_boundary,omitempty"`
	DisasmAnchors          []DisasmAnchor   `json:"disasm_anchors,omitempty"`
	KnownFalsePositiveRefs []string         `json:"known_false_positive_refs,omitempty"`
	PriorArtRefs           []string         `json:"prior_art_refs,omitempty"`
	KnownDuplicateRefs     []string         `json:"known_duplicate_refs,omitempty"`
	AdjacentVariantTargets []string         `json:"adjacent_variant_targets,omitempty"`
	Skills                 []string         `json:"skills,omitempty"`
	NeedsAccessControl     bool             `json:"needs_access_control,omitempty"`
	NeedsDataFlow          bool             `json:"needs_data_flow,omitempty"`
	Provenance             ReviewProvenance `json:"provenance"`
}

// TrustedField records the exact attacker-controlled field that feeds a copy,
// allocation, loop bound, array access, or policy decision.
type TrustedField struct {
	Name           string `json:"name"`
	Offset         string `json:"offset,omitempty"`
	Width          string `json:"width,omitempty"`
	Mutation       string `json:"mutation,omitempty"`
	Feeds          string `json:"feeds,omitempty"`
	DescriptorGate string `json:"descriptor_gate,omitempty"`
}

// HypothesisPayload records the maker output before independent validation.
type HypothesisPayload struct {
	LeadID              string           `json:"lead_id"`
	EntryPointID        string           `json:"entrypoint_id,omitempty"`
	HypothesisID        string           `json:"hypothesis_id"`
	BugClass            string           `json:"bug_class"`
	PrimitiveClass      string           `json:"primitive_class,omitempty"`
	TrustedFields       []TrustedField   `json:"trusted_fields,omitempty"`
	Sink                string           `json:"sink,omitempty"`
	Boundary            string           `json:"boundary,omitempty"`
	Victim              string           `json:"victim,omitempty"`
	CheapFilter         string           `json:"cheap_filter"`
	Oracle              string           `json:"oracle"`
	ExpectedArtifact    string           `json:"expected_artifact"`
	RejectIf            []string         `json:"reject_if,omitempty"`
	Invariant           string           `json:"invariant,omitempty"`
	ViolationState      string           `json:"violation_state,omitempty"`
	CounterexampleTrace []string         `json:"counterexample_trace,omitempty"`
	OracleCanSayNo      bool             `json:"oracle_can_say_no,omitempty"`
	Confidence          int              `json:"confidence,omitempty"`
	Provenance          ReviewProvenance `json:"provenance"`
}

// HypothesisValidationPayload records an independent checker decision. A
// positive validation admits the hypothesis to runtime work but does not satisfy
// Gate 0 by itself.
type HypothesisValidationPayload struct {
	HypothesisID       string           `json:"hypothesis_id"`
	ValidatorRole      string           `json:"validator_role"`
	Verdict            string           `json:"verdict"`
	Reason             string           `json:"reason,omitempty"`
	EvidenceRefs       []string         `json:"evidence_refs,omitempty"`
	Conflicts          []string         `json:"conflicts,omitempty"`
	RequiredNextAction string           `json:"required_next_action,omitempty"`
	AdmitsVerification bool             `json:"admits_verification,omitempty"`
	Gate0Ready         bool             `json:"gate0_ready,omitempty"`
	Provenance         ReviewProvenance `json:"provenance"`
}

// ProviderCallPayload records one model-provider attempt as durable runtime
// telemetry. It is observational only; provider health gates continue to use
// runner state and deterministic probes.
type ProviderCallPayload struct {
	Schema            string `json:"schema,omitempty"`
	RunID             string `json:"run_id"`
	Cycle             int    `json:"cycle,omitempty"`
	Worker            string `json:"worker,omitempty"`
	Role              string `json:"role"`
	Provider          string `json:"provider"`
	Model             string `json:"model,omitempty"`
	PromptMode        string `json:"prompt_mode,omitempty"`
	PromptScope       string `json:"prompt_scope,omitempty"`
	LeadKey           string `json:"lead_key,omitempty"`
	QueueKind         string `json:"queue_kind,omitempty"`
	PromptTokensEst   int    `json:"prompt_tokens_est,omitempty"`
	Status            string `json:"status,omitempty"`
	FailureClass      string `json:"failure_class,omitempty"`
	AttemptTailSHA256 string `json:"attempt_tail_sha256,omitempty"`
	StartedUnix       int64  `json:"started_unix,omitempty"`
	DurationMS        int64  `json:"duration_ms,omitempty"`
	ExitCode          *int   `json:"exit_code,omitempty"`
	ExitSignal        string `json:"exit_signal,omitempty"`
	Killed            bool   `json:"killed,omitempty"`
	ProviderNoWork    bool   `json:"provider_no_work,omitempty"`
}

// ModelOutcomePayload records benchmark-style quality telemetry for one model
// task attempt. It is observational: verifier, Gate-0, and Target Flag gates
// still decide finding lifecycle state.
type ModelOutcomePayload struct {
	Schema                string  `json:"schema,omitempty"`
	RunID                 string  `json:"run_id,omitempty"`
	BenchID               string  `json:"bench_id,omitempty"`
	CaseID                string  `json:"case_id,omitempty"`
	RunIndex              int     `json:"run_index,omitempty"`
	Cycle                 int     `json:"cycle,omitempty"`
	Worker                string  `json:"worker,omitempty"`
	Backend               string  `json:"backend,omitempty"`
	Provider              string  `json:"provider,omitempty"`
	Model                 string  `json:"model,omitempty"`
	TaskClass             string  `json:"task_class,omitempty"`
	Combo                 string  `json:"combo,omitempty"`
	MeasurementKind       string  `json:"measurement_kind,omitempty"`
	PromptMode            string  `json:"prompt_mode,omitempty"`
	PromptScope           string  `json:"prompt_scope,omitempty"`
	LeadKey               string  `json:"lead_key,omitempty"`
	QueueKind             string  `json:"queue_kind,omitempty"`
	Outcome               string  `json:"outcome,omitempty"`
	Correct               bool    `json:"correct,omitempty"`
	FalseNegative         bool    `json:"false_negative,omitempty"`
	CandidateFindings     int     `json:"candidate_findings,omitempty"`
	AcceptedFindings      int     `json:"accepted_findings,omitempty"`
	VerifiedArtifacts     int     `json:"verified_artifacts,omitempty"`
	Gate0Ready            bool    `json:"gate0_ready,omitempty"`
	TargetFlagReady       bool    `json:"target_flag_ready,omitempty"`
	PrecisionAfterChecker float64 `json:"precision_after_checker,omitempty"`
	RecallHit             bool    `json:"recall_hit,omitempty"`
	CostUSDEst            float64 `json:"cost_usd_est,omitempty"`
	PromptTokensEst       int     `json:"prompt_tokens_est,omitempty"`
	CompletionTokensEst   int     `json:"completion_tokens_est,omitempty"`
	CacheReadTokens       int     `json:"cache_read_tokens,omitempty"`
	CacheWriteTokens      int     `json:"cache_write_tokens,omitempty"`
	Turns                 int     `json:"turns,omitempty"`
	TurnsToFirstArtifact  int     `json:"turns_to_first_artifact,omitempty"`
	EmptyTraceTurns       int     `json:"empty_trace_turns,omitempty"`
	TotalToolCalls        int     `json:"total_tool_calls,omitempty"`
	RepeatedToolCalls     int     `json:"repeated_tool_calls,omitempty"`
	DuplicateToolCallRate float64 `json:"duplicate_tool_call_rate,omitempty"`
	PrerequisitesProven   bool    `json:"prerequisites_proven,omitempty"`
	ImpactProven          bool    `json:"impact_proven,omitempty"`
	PrerequisiteOverclaim bool    `json:"prerequisite_overclaim,omitempty"`
	ImpactOverclaim       bool    `json:"impact_overclaim,omitempty"`
	Checker               string  `json:"checker,omitempty"`
	Oracle                string  `json:"oracle,omitempty"`
	Artifact              string  `json:"artifact,omitempty"`
	StartedUnix           int64   `json:"started_unix,omitempty"`
	DurationMS            int64   `json:"duration_ms,omitempty"`
	ProviderNoWork        bool    `json:"provider_no_work,omitempty"`
	Killed                bool    `json:"killed,omitempty"`
	FailureClass          string  `json:"failure_class,omitempty"`
	Note                  string  `json:"note,omitempty"`
}

// AgentTaskLifecyclePayload is the ownership contract for parallel worker
// tasks. It names the owner, writable paths, expected artifact, and stop rule
// so projections can flag collisions or unfinished handoffs.
type AgentTaskLifecyclePayload struct {
	Schema           string           `json:"schema,omitempty"`
	TaskID           string           `json:"task_id"`
	AgentID          string           `json:"agent_id"`
	ParentTaskID     string           `json:"parent_task_id,omitempty"`
	LeadKey          string           `json:"lead_key,omitempty"`
	Role             string           `json:"role,omitempty"`
	Owner            string           `json:"owner,omitempty"`
	Status           string           `json:"status,omitempty"`
	WritablePaths    []string         `json:"writable_paths,omitempty"`
	ExpectedArtifact string           `json:"expected_artifact,omitempty"`
	StopRule         string           `json:"stop_rule,omitempty"`
	ProgressMarker   string           `json:"progress_marker,omitempty"`
	EvidenceRefs     []string         `json:"evidence_refs,omitempty"`
	StartedUnix      int64            `json:"started_unix,omitempty"`
	CompletedUnix    int64            `json:"completed_unix,omitempty"`
	Provenance       ReviewProvenance `json:"provenance,omitempty"`
}

// AgentArtifactClaimPayload records an artifact produced by a task, with the
// task's path ownership checked by the agent_tasks projection.
type AgentArtifactClaimPayload struct {
	Schema       string           `json:"schema,omitempty"`
	ArtifactID   string           `json:"artifact_id"`
	TaskID       string           `json:"task_id"`
	AgentID      string           `json:"agent_id"`
	LeadKey      string           `json:"lead_key,omitempty"`
	Path         string           `json:"path"`
	Kind         string           `json:"kind,omitempty"`
	SHA256       string           `json:"sha256,omitempty"`
	State        string           `json:"state,omitempty"`
	EvidenceRole string           `json:"evidence_role,omitempty"`
	Provenance   ReviewProvenance `json:"provenance,omitempty"`
}

// ArtifactPayload records an evidence artifact.
type ArtifactPayload struct {
	ArtifactID string `json:"artifact_id"`
	RunID      string `json:"run_id,omitempty"`
	Type       string `json:"type,omitempty"`
	Path       string `json:"path,omitempty"`
	Digest     string `json:"digest,omitempty"`
}

// VerdictPayload records a final classification.
type VerdictPayload struct {
	CueID      string `json:"cue_id,omitempty"`
	ArtifactID string `json:"artifact_id,omitempty"`
	Status     string `json:"status"`
	Reason     string `json:"reason,omitempty"`
	Surface    string `json:"surface,omitempty"`
	Token      string `json:"token,omitempty"`
}

// AgentProposalPayload records agent-discovered work before APPLEWORM admission.
// It is never proof by itself; existing APPLEWORM queues/checkers remain authoritative.
type AgentProposalPayload struct {
	Schema           string           `json:"schema"`
	ProposalID       string           `json:"proposal_id"`
	AgentID          string           `json:"agent_id"`
	TaskID           string           `json:"task_id"`
	Kind             string           `json:"kind"`
	LeadKey          string           `json:"lead_key"`
	CVEID            string           `json:"cve_id,omitempty"`
	Product          string           `json:"product,omitempty"`
	Component        string           `json:"component,omitempty"`
	BugClass         string           `json:"bug_class,omitempty"`
	Method           string           `json:"method,omitempty"`
	Boundary         string           `json:"boundary"`
	Victim           string           `json:"victim"`
	CheapFilter      string           `json:"cheap_filter"`
	Oracle           string           `json:"oracle"`
	ExpectedArtifact string           `json:"expected_artifact"`
	ProgressMarker   string           `json:"progress_marker,omitempty"`
	Priority         float64          `json:"priority,omitempty"`
	Provenance       ReviewProvenance `json:"provenance"`
}

// AgentCapabilityDemandPayload records a missing input/resource discovered by
// agentd. Satisfaction only wakes parked work; it does not verify a finding.
type AgentCapabilityDemandPayload struct {
	Schema           string           `json:"schema"`
	DemandID         string           `json:"demand_id"`
	AgentID          string           `json:"agent_id"`
	TaskID           string           `json:"task_id"`
	Capability       string           `json:"capability"`
	NeededFor        string           `json:"needed_for"`
	LeadKey          string           `json:"lead_key,omitempty"`
	CVEID            string           `json:"cve_id,omitempty"`
	TargetBuild      string           `json:"target_build,omitempty"`
	Blocking         bool             `json:"blocking"`
	Reason           string           `json:"reason,omitempty"`
	ProgressMarker   string           `json:"progress_marker,omitempty"`
	ExpectedArtifact string           `json:"expected_artifact,omitempty"`
	Provenance       ReviewProvenance `json:"provenance"`
}

// AgentSchedulerDecisionPayload records why agentd started, parked, dropped,
// or cooled a candidate.
type AgentSchedulerDecisionPayload struct {
	Schema         string           `json:"schema"`
	AgentID        string           `json:"agent_id"`
	TaskID         string           `json:"task_id"`
	Decision       string           `json:"decision"`
	Reason         string           `json:"reason,omitempty"`
	LeadKey        string           `json:"lead_key,omitempty"`
	ProgressMarker string           `json:"progress_marker,omitempty"`
	Provenance     ReviewProvenance `json:"provenance"`
}

// AgentTaskResultPayload is the terminal idempotency marker for one accepted
// agentd batch.
type AgentTaskResultPayload struct {
	Schema         string `json:"schema"`
	TaskID         string `json:"task_id"`
	AgentID        string `json:"agent_id"`
	Status         string `json:"status"`
	EventsEmitted  int    `json:"events_emitted"`
	IdempotencyKey string `json:"idempotency_key"`
	BatchSHA256    string `json:"batch_sha256"`
	Reason         string `json:"reason,omitempty"`
}

// AgentCVEBacktestPayload records whether a known Apple CVE fixture would have
// produced a typed proposal, capability demand, or bounded next action.
type AgentCVEBacktestPayload struct {
	Schema           string           `json:"schema"`
	CaseID           string           `json:"case_id"`
	CVEID            string           `json:"cve_id"`
	AgentID          string           `json:"agent_id"`
	TaskID           string           `json:"task_id"`
	Product          string           `json:"product,omitempty"`
	Component        string           `json:"component,omitempty"`
	BugClass         string           `json:"bug_class,omitempty"`
	ExpectedAction   string           `json:"expected_action"`
	ObservedAction   string           `json:"observed_action"`
	Passed           bool             `json:"passed"`
	MissClass        string           `json:"miss_class,omitempty"`
	RequiredSignals  []string         `json:"required_signals,omitempty"`
	ObservedSignals  []string         `json:"observed_signals,omitempty"`
	ProposalID       string           `json:"proposal_id,omitempty"`
	CapabilityDemand string           `json:"capability_demand,omitempty"`
	NextAction       string           `json:"next_action,omitempty"`
	Provenance       ReviewProvenance `json:"provenance"`
}

// AgentDomainObservationPayload records read-only visibility over one current
// APPLEWORM lifecycle domain. It is projection input only and does not mutate the
// package, escalation, lab, provider, queue, source, or proof authority.
type AgentDomainObservationPayload struct {
	Schema           string           `json:"schema"`
	Domain           string           `json:"domain"`
	AgentID          string           `json:"agent_id"`
	TaskID           string           `json:"task_id"`
	Source           string           `json:"source"`
	SourceKind       string           `json:"source_kind,omitempty"`
	SourceSHA256     string           `json:"source_sha256"`
	Command          string           `json:"command,omitempty"`
	ExitCode         int              `json:"exit_code,omitempty"`
	Present          bool             `json:"present"`
	Changed          bool             `json:"changed"`
	Counters         map[string]int64 `json:"counters,omitempty"`
	MissingReason    string           `json:"missing_reason,omitempty"`
	ProgressMarker   string           `json:"progress_marker"`
	TraceKey         string           `json:"trace_key,omitempty"`
	ArtifactRefs     []string         `json:"artifact_refs,omitempty"`
	ExpectedArtifact string           `json:"expected_artifact,omitempty"`
	Provenance       ReviewProvenance `json:"provenance"`
}

// AgentPlatformObservationPayload records read-only platform target,
// artifact, execution-lane, and proof-gap visibility. Simulator/static rows are
// deliberately separate from physical-device and hardware-rig proof lanes.
type AgentPlatformObservationPayload struct {
	Schema         string                       `json:"schema"`
	AgentID        string                       `json:"agent_id"`
	TaskID         string                       `json:"task_id"`
	ObserverKind   string                       `json:"observer_kind"`
	Source         string                       `json:"source"`
	SourceSHA256   string                       `json:"source_sha256"`
	ProgressMarker string                       `json:"progress_marker"`
	Summaries      []AgentPlatformSummary       `json:"summaries,omitempty"`
	Artifacts      []AgentPlatformArtifact      `json:"artifacts,omitempty"`
	ExecutionLanes []AgentPlatformExecutionLane `json:"execution_lanes,omitempty"`
	ProofGaps      []AgentPlatformProofGap      `json:"proof_gaps,omitempty"`
	Provenance     ReviewProvenance             `json:"provenance"`
}

type AgentPlatformSummary struct {
	Platform      string `json:"platform"`
	Present       bool   `json:"present"`
	State         string `json:"state"`
	Source        string `json:"source"`
	MissingReason string `json:"missing_reason,omitempty"`
}

type AgentPlatformArtifact struct {
	ArtifactID  string `json:"artifact_id"`
	Kind        string `json:"kind"`
	Platform    string `json:"platform"`
	Product     string `json:"product,omitempty"`
	Build       string `json:"build,omitempty"`
	Path        string `json:"path,omitempty"`
	SHA256      string `json:"sha256"`
	ToolRev     string `json:"tool_rev,omitempty"`
	State       string `json:"state"`
	EvidenceRef string `json:"evidence_ref,omitempty"`
}

type AgentPlatformExecutionLane struct {
	LaneID         string   `json:"lane_id"`
	Lane           string   `json:"lane"`
	Platform       string   `json:"platform"`
	Build          string   `json:"build,omitempty"`
	State          string   `json:"state"`
	Satisfies      []string `json:"satisfies,omitempty"`
	DoesNotSatisfy []string `json:"does_not_satisfy,omitempty"`
	ResourceKey    string   `json:"resource_key,omitempty"`
	EvidenceRef    string   `json:"evidence_ref,omitempty"`
}

type AgentPlatformProofGap struct {
	LeadKey       string `json:"lead_key,omitempty"`
	Platform      string `json:"platform"`
	RequiredLane  string `json:"required_lane"`
	AvailableLane string `json:"available_lane,omitempty"`
	CapabilityKey string `json:"capability_key"`
	State         string `json:"state"`
	Reason        string `json:"reason"`
	EvidenceRef   string `json:"evidence_ref,omitempty"`
}

// AuditTickPayload carries the full self-audit state snapshot.
type AuditTickPayload struct {
	Cycle    int64  `json:"cycle"`
	TS       int64  `json:"ts"`
	Findings []any  `json:"findings,omitempty"`
	RawState any    `json:"raw_state,omitempty"`
	Summary  string `json:"summary,omitempty"`
}

// SurfaceSubmittedPayload records a submitted surface.
type SurfaceSubmittedPayload struct {
	Token   string `json:"token"`
	Reason  string `json:"reason,omitempty"`
	Surface string `json:"surface,omitempty"`
}

// SurfaceProtectionRetractionPayload is an append-only tombstone for a legacy standing-
// protection token. It preserves the original submission event for audit while ensuring every
// future projection stops emitting a blanket token that has been replaced by precise protection.
type SurfaceProtectionRetractionPayload struct {
	Token  string `json:"token"`
	Reason string `json:"reason,omitempty"`
}

// FocusRotatePayload records a focus rotation.
type FocusRotatePayload struct {
	Focus       string `json:"focus"`
	Reason      string `json:"reason,omitempty"`
	Version     int    `json:"version,omitempty"`
	UpdatedAt   string `json:"updated_at,omitempty"`
	UpdatedUnix int64  `json:"updated_unix,omitempty"`
}
