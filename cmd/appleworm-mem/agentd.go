package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/hazcod/appleworm/internal/runners/huntlog"
	"gopkg.in/yaml.v3"
)

const (
	agentdRawResultSchema           = "appleworm.agent.result/v1"
	agentdResultBatchSchema         = "appleworm.agentd.result_batch/v1"
	agentdValidationSchema          = "appleworm.agentd.validation_result/v1"
	agentdAppendResultSchema        = "appleworm.agentd.append_result/v1"
	agentdCVEBacktestSchema         = "appleworm.agentd.cve_backtest/v1"
	agentdTraceSchema               = "appleworm.agentd.trace/v1"
	agentdRegistryRevSchema         = "appleworm.agentd.registry_rev/v1"
	agentdDoctorSchema              = "appleworm.agentd.doctor/v1"
	agentdParityFixtureSchema       = "appleworm.agentd.parity_fixture/v1"
	agentdPlatformFixtureSchema     = "appleworm.agentd.platform_fixture/v1"
	agentdReviewFixtureSchema       = "appleworm.agentd.review_fixture/v1"
	agentdTaskResultSchema          = "appleworm.agent.task_result/v1"
	agentdProposalSchema            = "appleworm.agent.proposal/v1"
	agentdCapabilitySchema          = "appleworm.agent.capability_demand/v1"
	agentdSchedulerSchema           = "appleworm.agent.scheduler_decision/v1"
	agentdCVEBacktestResultSchema   = "appleworm.agent.cve_backtest_result/v1"
	agentdDomainObservationSchema   = "appleworm.agent.domain_observation/v1"
	agentdPlatformObservationSchema = "appleworm.agent.platform_observation/v1"
)

var (
	errAgentdDuplicate           = errors.New("agentd duplicate batch")
	errAgentdIdempotencyConflict = errors.New("agentd idempotency conflict")
)

type agentdTask struct {
	TaskID            string `json:"task_id"`
	AgentID           string `json:"agent_id"`
	RunID             string `json:"run_id,omitempty"`
	Mode              string `json:"mode"`
	PermissionProfile string `json:"permission_profile"`
	RegistryRev       string `json:"registry_rev"`
	StartedEventSeq   int64  `json:"started_event_seq,omitempty"`
}

type agentdIdempotency struct {
	Key         string `json:"key"`
	Producer    string `json:"producer"`
	BatchSHA256 string `json:"batch_sha256"`
}

type agentdArtifact struct {
	ArtifactID string `json:"artifact_id"`
	Path       string `json:"path"`
	SHA256     string `json:"sha256"`
	DataClass  string `json:"data_class"`
	SourceURL  string `json:"source_url,omitempty"`
}

type agentdEvent struct {
	Type    string          `json:"type"`
	Payload json.RawMessage `json:"payload"`
	Seq     *int64          `json:"seq,omitempty"`
	TS      *string         `json:"ts,omitempty"`
	Unix    *int64          `json:"unix,omitempty"`
}

type agentdResultBatch struct {
	Schema        string                   `json:"schema"`
	Task          agentdTask               `json:"task"`
	Idempotency   agentdIdempotency        `json:"idempotency,omitempty"`
	Provenance    huntlog.ReviewProvenance `json:"provenance"`
	Artifacts     []agentdArtifact         `json:"artifacts,omitempty"`
	Events        []agentdEvent            `json:"events,omitempty"`
	TerminalEvent *agentdEvent             `json:"terminal_event,omitempty"`
}

type agentdValidationError struct {
	Code   string `json:"code"`
	Detail string `json:"detail,omitempty"`
}

type agentdValidationTask struct {
	AgentID           string `json:"agent_id,omitempty"`
	TaskID            string `json:"task_id,omitempty"`
	PermissionProfile string `json:"permission_profile,omitempty"`
}

type agentdValidationResult struct {
	Schema      string                  `json:"schema"`
	OK          bool                    `json:"ok"`
	Kind        string                  `json:"kind"`
	WouldAppend bool                    `json:"would_append"`
	RegistryRev string                  `json:"registry_rev,omitempty"`
	Task        agentdValidationTask    `json:"task,omitempty"`
	BatchSHA256 string                  `json:"batch_sha256,omitempty"`
	Errors      []agentdValidationError `json:"errors"`
}

type agentdAppendResult struct {
	Schema               string                  `json:"schema"`
	Status               string                  `json:"status"`
	IdempotencyKey       string                  `json:"idempotency_key,omitempty"`
	BatchSHA256          string                  `json:"batch_sha256,omitempty"`
	EventsAppended       int                     `json:"events_appended"`
	FirstSeq             int64                   `json:"first_seq"`
	LastSeq              int64                   `json:"last_seq"`
	AgentStatusProjected bool                    `json:"agent_status_projected"`
	Errors               []agentdValidationError `json:"errors"`
}

type agentdCVEBacktestInput struct {
	Schema      string                  `json:"schema"`
	SourceRoot  string                  `json:"source_root"`
	SourceRev   string                  `json:"source_rev"`
	TargetBuild string                  `json:"target_build"`
	Cases       []agentdCVEBacktestCase `json:"cases"`
}

type agentdCVEBacktestCase struct {
	CaseID          string   `json:"case_id"`
	CVEID           string   `json:"cve_id"`
	Product         string   `json:"product,omitempty"`
	Component       string   `json:"component,omitempty"`
	BugClass        string   `json:"bug_class,omitempty"`
	Method          string   `json:"method,omitempty"`
	LeadKey         string   `json:"lead_key,omitempty"`
	Boundary        string   `json:"boundary,omitempty"`
	Victim          string   `json:"victim,omitempty"`
	Priority        float64  `json:"priority,omitempty"`
	ExpectedAction  string   `json:"expected_action"`
	RequiredSignals []string `json:"required_signals,omitempty"`
	ObservedSignals []string `json:"observed_signals,omitempty"`
	NextAction      string   `json:"next_action,omitempty"`
	Capability      string   `json:"capability,omitempty"`
}

type agentdParityFixtureInput struct {
	Schema      string                    `json:"schema"`
	SourceRoot  string                    `json:"source_root"`
	SourceRev   string                    `json:"source_rev"`
	TargetBuild string                    `json:"target_build"`
	Domains     []agentdParityFixtureCase `json:"domains"`
}

type agentdParityFixtureCase struct {
	Domain           string                   `json:"domain"`
	AgentID          string                   `json:"agent_id"`
	Source           string                   `json:"source"`
	SourceKind       string                   `json:"source_kind,omitempty"`
	SourceSHA256     string                   `json:"source_sha256"`
	Command          string                   `json:"command,omitempty"`
	ExitCode         int                      `json:"exit_code,omitempty"`
	Present          bool                     `json:"present"`
	Changed          bool                     `json:"changed"`
	Counters         map[string]int64         `json:"counters,omitempty"`
	MissingReason    string                   `json:"missing_reason,omitempty"`
	ProgressMarker   string                   `json:"progress_marker"`
	TraceKey         string                   `json:"trace_key,omitempty"`
	ArtifactRefs     []string                 `json:"artifact_refs,omitempty"`
	ExpectedArtifact string                   `json:"expected_artifact,omitempty"`
	Capability       string                   `json:"capability,omitempty"`
	NeededFor        string                   `json:"needed_for,omitempty"`
	LeadKey          string                   `json:"lead_key,omitempty"`
	Provenance       huntlog.ReviewProvenance `json:"provenance,omitempty"`
}

type agentdPlatformFixtureInput struct {
	Schema      string                      `json:"schema"`
	SourceRoot  string                      `json:"source_root"`
	SourceRev   string                      `json:"source_rev"`
	TargetBuild string                      `json:"target_build"`
	Observers   []agentdPlatformFixtureCase `json:"observers"`
}

type agentdPlatformFixtureCase struct {
	ObserverKind   string                               `json:"observer_kind"`
	AgentID        string                               `json:"agent_id"`
	Source         string                               `json:"source"`
	SourceSHA256   string                               `json:"source_sha256"`
	ProgressMarker string                               `json:"progress_marker"`
	Summaries      []huntlog.AgentPlatformSummary       `json:"summaries,omitempty"`
	Artifacts      []huntlog.AgentPlatformArtifact      `json:"artifacts,omitempty"`
	ExecutionLanes []huntlog.AgentPlatformExecutionLane `json:"execution_lanes,omitempty"`
	ProofGaps      []huntlog.AgentPlatformProofGap      `json:"proof_gaps,omitempty"`
	Provenance     huntlog.ReviewProvenance             `json:"provenance,omitempty"`
}

type agentdReviewFixtureInput struct {
	Schema      string                    `json:"schema"`
	SourceRoot  string                    `json:"source_root"`
	SourceRev   string                    `json:"source_rev"`
	TargetBuild string                    `json:"target_build"`
	Cases       []agentdReviewFixtureCase `json:"cases"`
}

type agentdReviewFixtureCase struct {
	CaseID                string                   `json:"case_id"`
	AgentID               string                   `json:"agent_id"`
	Status                string                   `json:"status"`
	ProposalID            string                   `json:"proposal_id"`
	CueID                 string                   `json:"cue_id"`
	LeadKey               string                   `json:"lead_key"`
	Product               string                   `json:"product,omitempty"`
	Component             string                   `json:"component,omitempty"`
	Surface               string                   `json:"surface"`
	BugClass              string                   `json:"bug_class"`
	Method                string                   `json:"method"`
	Priority              float64                  `json:"priority"`
	Boundary              string                   `json:"boundary"`
	Victim                string                   `json:"victim"`
	AttackerInput         string                   `json:"attacker_input"`
	ExpectedGate0Artifact string                   `json:"expected_gate0_artifact"`
	EntryPointID          string                   `json:"entrypoint_id"`
	EntryPointType        string                   `json:"entrypoint_type"`
	Binary                string                   `json:"binary,omitempty"`
	Function              string                   `json:"function,omitempty"`
	Selector              string                   `json:"selector,omitempty"`
	Listener              string                   `json:"listener,omitempty"`
	CallerChain           []string                 `json:"caller_chain,omitempty"`
	SinkCandidates        []string                 `json:"sink_candidates,omitempty"`
	Sanitizers            []string                 `json:"sanitizers,omitempty"`
	DisasmAnchors         []huntlog.DisasmAnchor   `json:"disasm_anchors,omitempty"`
	HypothesisID          string                   `json:"hypothesis_id"`
	PrimitiveClass        string                   `json:"primitive_class,omitempty"`
	TrustedFields         []huntlog.TrustedField   `json:"trusted_fields,omitempty"`
	Sink                  string                   `json:"sink,omitempty"`
	CheapFilter           string                   `json:"cheap_filter"`
	Oracle                string                   `json:"oracle"`
	RejectIf              []string                 `json:"reject_if,omitempty"`
	ValidatorRole         string                   `json:"validator_role"`
	ValidationVerdict     string                   `json:"validation_verdict"`
	ValidationReason      string                   `json:"validation_reason,omitempty"`
	EvidenceRefs          []string                 `json:"evidence_refs,omitempty"`
	AdmitsVerification    bool                     `json:"admits_verification,omitempty"`
	Gate0Ready            bool                     `json:"gate0_ready,omitempty"`
	RequiredNextAction    string                   `json:"required_next_action,omitempty"`
	HoldReason            string                   `json:"hold_reason,omitempty"`
	Provenance            huntlog.ReviewProvenance `json:"provenance,omitempty"`
}

type agentdTraceQuery struct {
	Kind  string `json:"kind"`
	Value string `json:"value"`
}

type agentdTraceEvent struct {
	Seq          int64    `json:"seq"`
	TS           string   `json:"ts"`
	Type         string   `json:"type"`
	AgentID      string   `json:"agent_id,omitempty"`
	TaskID       string   `json:"task_id,omitempty"`
	LeadKey      string   `json:"lead_key,omitempty"`
	ProposalID   string   `json:"proposal_id,omitempty"`
	DemandID     string   `json:"demand_id,omitempty"`
	Domain       string   `json:"domain,omitempty"`
	Capability   string   `json:"capability,omitempty"`
	HandoffID    string   `json:"handoff_id,omitempty"`
	Status       string   `json:"status,omitempty"`
	ArtifactRefs []string `json:"artifact_refs,omitempty"`
	Redacted     bool     `json:"redacted"`
}

type agentdTraceBlocker struct {
	Kind               string `json:"kind"`
	ID                 string `json:"id"`
	State              string `json:"state"`
	NextRetryCondition string `json:"next_retry_condition,omitempty"`
	Seq                int64  `json:"seq"`
}

type agentdTraceAdmissionBridge struct {
	ProposalID  string `json:"proposal_id"`
	TargetOwner string `json:"target_owner"`
	State       string `json:"state"`
	EvidenceRef string `json:"evidence_ref,omitempty"`
}

type agentdTraceAPPLEWORMRefs struct {
	FeedbackActionIDs      []string `json:"feedback_action_ids"`
	FeedbackObservationIDs []string `json:"feedback_observation_ids"`
	LeaseKeys              []string `json:"lease_keys"`
	PackagePaths           []string `json:"package_paths"`
	EscalationIDs          []string `json:"escalation_ids"`
}

type agentdTraceError struct {
	Seq    int64  `json:"seq,omitempty"`
	Type   string `json:"type,omitempty"`
	Detail string `json:"detail"`
}

type agentdTraceResult struct {
	Schema          string                       `json:"schema"`
	Query           agentdTraceQuery             `json:"query"`
	Status          string                       `json:"status"`
	Timeline        []agentdTraceEvent           `json:"timeline"`
	Blockers        []agentdTraceBlocker         `json:"blockers"`
	AdmissionBridge []agentdTraceAdmissionBridge `json:"admission_bridge"`
	APPLEWORMRefs        agentdTraceAPPLEWORMRefs          `json:"appleworm_refs"`
	Errors          []agentdTraceError           `json:"errors"`
}

type agentdTraceRefs struct {
	AgentID      string
	TaskID       string
	LeadKey      string
	ProposalID   string
	DemandID     string
	Domain       string
	Capability   string
	HandoffID    string
	CVEID        string
	HypothesisID string
	Status       string
	ArtifactRefs []string
	Redacted     bool
}

type agentdRegistryRevResult struct {
	Schema      string                  `json:"schema"`
	OK          bool                    `json:"ok"`
	RegistryRev string                  `json:"registry_rev,omitempty"`
	Inputs      []agentdRegistryInput   `json:"inputs"`
	Errors      []agentdValidationError `json:"errors"`
}

type agentdRegistryInput struct {
	Path   string `json:"path"`
	Schema string `json:"schema"`
	SHA256 string `json:"sha256"`
	Items  int    `json:"items"`
}

type agentdDoctorResult struct {
	Schema string              `json:"schema"`
	OK     bool                `json:"ok"`
	Checks []agentdDoctorCheck `json:"checks"`
}

type agentdDoctorCheck struct {
	Name     string   `json:"name"`
	Status   string   `json:"status"`
	Detail   string   `json:"detail,omitempty"`
	Errors   []string `json:"errors,omitempty"`
	Warnings []string `json:"warnings,omitempty"`
}

type agentdRegistryPaths struct {
	Agents      string
	Capsules    string
	Observables string
}

type agentdAgentRegistry struct {
	Schema   string                      `yaml:"schema" json:"schema"`
	Defaults agentdAgentRegistryDefaults `yaml:"defaults" json:"defaults"`
	Agents   map[string]agentdAgentSpec  `yaml:"agents" json:"agents"`
}

type agentdAgentRegistryDefaults struct {
	Enabled                 bool   `yaml:"enabled" json:"enabled"`
	MaxParallelReadonly     int    `yaml:"max_parallel_readonly" json:"max_parallel_readonly"`
	MaxParallelNetwork      int    `yaml:"max_parallel_network" json:"max_parallel_network"`
	MaxParallelModel        int    `yaml:"max_parallel_model" json:"max_parallel_model"`
	MaxParallelMutating     int    `yaml:"max_parallel_mutating" json:"max_parallel_mutating"`
	HeartbeatSec            int    `yaml:"heartbeat_sec" json:"heartbeat_sec"`
	StaleAfterSec           int    `yaml:"stale_after_sec" json:"stale_after_sec"`
	DefaultCooldownSec      int    `yaml:"default_cooldown_sec" json:"default_cooldown_sec"`
	ArtifactRoot            string `yaml:"artifact_root" json:"artifact_root"`
	RegistryFailOnEnabled   bool   `yaml:"registry_fail_on_enabled" json:"registry_fail_on_enabled"`
	LocalRuntimeMaxMode     string `yaml:"local_runtime_max_mode" json:"local_runtime_max_mode"`
	RuntimeHostRequiredMode string `yaml:"runtime_host_required_mode" json:"runtime_host_required_mode"`
}

type agentdAgentSpec struct {
	Enabled           bool                    `yaml:"enabled" json:"enabled"`
	EnabledEnv        string                  `yaml:"enabled_env" json:"enabled_env"`
	Mode              string                  `yaml:"mode" json:"mode"`
	Role              string                  `yaml:"role" json:"role"`
	Runtime           string                  `yaml:"runtime" json:"runtime"`
	PermissionProfile string                  `yaml:"permission_profile" json:"permission_profile"`
	Triggers          []agentdRegistryTrigger `yaml:"triggers" json:"triggers"`
	Reads             agentdAgentReads        `yaml:"reads" json:"reads"`
	Writes            agentdAgentWrites       `yaml:"writes" json:"writes"`
	Commands          agentdCommandPolicy     `yaml:"commands" json:"commands"`
	Budget            agentdAgentBudget       `yaml:"budget" json:"budget"`
	ProgressMarker    string                  `yaml:"progress_marker" json:"progress_marker"`
	Checker           string                  `yaml:"checker" json:"checker"`
}

type agentdRegistryTrigger struct {
	Kind        string   `yaml:"kind" json:"kind"`
	IntervalSec int      `yaml:"interval_sec" json:"interval_sec"`
	JitterSec   int      `yaml:"jitter_sec" json:"jitter_sec"`
	Types       []string `yaml:"types" json:"types"`
	Filter      string   `yaml:"filter" json:"filter"`
}

type agentdAgentReads struct {
	Files   []string                  `yaml:"files" json:"files"`
	Network agentdNetworkReadContract `yaml:"network" json:"network"`
}

type agentdNetworkReadContract struct {
	AllowHosts []string `yaml:"allow_hosts" json:"allow_hosts"`
}

type agentdAgentWrites struct {
	Events []string `yaml:"events" json:"events"`
	Files  []string `yaml:"files" json:"files"`
}

type agentdCommandPolicy struct {
	Allow []string `yaml:"allow" json:"allow"`
	Deny  []string `yaml:"deny" json:"deny"`
}

type agentdAgentBudget struct {
	WallClockSec   int `yaml:"wall_clock_sec" json:"wall_clock_sec"`
	MaxOutputBytes int `yaml:"max_output_bytes" json:"max_output_bytes"`
	MaxEvents      int `yaml:"max_events" json:"max_events"`
}

type agentdCapsuleRegistry struct {
	Schema   string              `yaml:"schema" json:"schema"`
	Capsules []agentdCapsuleSpec `yaml:"capsules" json:"capsules"`
}

type agentdCapsuleSpec struct {
	ID              string   `yaml:"id" json:"id"`
	Owner           string   `yaml:"owner" json:"owner"`
	Command         []string `yaml:"command" json:"command"`
	Mode            string   `yaml:"mode" json:"mode"`
	DataClassOut    string   `yaml:"data_class_out" json:"data_class_out"`
	Mutates         []string `yaml:"mutates" json:"mutates"`
	Requires        []string `yaml:"requires" json:"requires"`
	ReturnsSchema   string   `yaml:"returns_schema" json:"returns_schema"`
	FailureClasses  []string `yaml:"failure_classes" json:"failure_classes"`
	AllowedProfiles []string `yaml:"allowed_profiles" json:"allowed_profiles"`
	Enabled         bool     `yaml:"enabled" json:"enabled"`
}

type agentdObservableRegistry struct {
	Schema            string                 `yaml:"schema" json:"schema"`
	RegistryRevInputs []string               `yaml:"registry_rev_inputs" json:"registry_rev_inputs"`
	Observables       []agentdObservableSpec `yaml:"observables" json:"observables"`
}

type agentdObservableSpec struct {
	ObservableID  string                        `yaml:"observable_id" json:"observable_id"`
	OwnerAgentID  string                        `yaml:"owner_agent_id" json:"owner_agent_id"`
	Producer      agentdObservableProducer      `yaml:"producer" json:"producer"`
	Consumer      agentdObservableConsumer      `yaml:"consumer" json:"consumer"`
	Threshold     agentdObservableThreshold     `yaml:"threshold" json:"threshold"`
	StopRule      agentdObservableStopRule      `yaml:"stop_rule" json:"stop_rule"`
	EffectMeasure agentdObservableEffectMeasure `yaml:"effect_measure" json:"effect_measure"`
	Retention     agentdObservableRetention     `yaml:"retention" json:"retention"`
	UI            agentdObservableUI            `yaml:"ui" json:"ui"`
}

type agentdObservableProducer struct {
	AgentID        string `yaml:"agent_id" json:"agent_id"`
	EventType      string `yaml:"event_type" json:"event_type"`
	ProjectionPath string `yaml:"projection_path" json:"projection_path"`
	Field          string `yaml:"field" json:"field"`
}

type agentdObservableConsumer struct {
	Kind   string `yaml:"kind" json:"kind"`
	Name   string `yaml:"name" json:"name"`
	Action string `yaml:"action" json:"action"`
}

type agentdObservableThreshold struct {
	WarnAfterSec int `yaml:"warn_after_sec" json:"warn_after_sec"`
	FailAfterSec int `yaml:"fail_after_sec" json:"fail_after_sec"`
}

type agentdObservableStopRule struct {
	Type    string `yaml:"type" json:"type"`
	Command string `yaml:"command" json:"command"`
}

type agentdObservableEffectMeasure struct {
	Field         string `yaml:"field" json:"field"`
	ExpectedDelta string `yaml:"expected_delta" json:"expected_delta"`
}

type agentdObservableRetention struct {
	TTLDays      int    `yaml:"ttl_days" json:"ttl_days"`
	CleanupOwner string `yaml:"cleanup_owner" json:"cleanup_owner"`
}

type agentdObservableUI struct {
	Panel   string `yaml:"panel" json:"panel"`
	Visible bool   `yaml:"visible" json:"visible"`
}

func cmdAgentd(args []string) {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "agentd: validate-result|normalize-result|append-batch|trace|registry-rev|doctor|cve-backtest|parity-fixture|platform-fixture|review-fixture required")
		os.Exit(2)
	}
	switch args[0] {
	case "validate-result":
		cmdAgentdValidateResult(args[1:])
	case "normalize-result":
		cmdAgentdNormalizeResult(args[1:])
	case "append-batch":
		cmdAgentdAppendBatch(args[1:])
	case "trace":
		cmdAgentdTrace(args[1:])
	case "registry-rev":
		cmdAgentdRegistryRev(args[1:])
	case "doctor":
		cmdAgentdDoctor(args[1:])
	case "cve-backtest":
		cmdAgentdCVEBacktest(args[1:])
	case "parity-fixture":
		cmdAgentdParityFixture(args[1:])
	case "platform-fixture":
		cmdAgentdPlatformFixture(args[1:])
	case "review-fixture":
		cmdAgentdReviewFixture(args[1:])
	default:
		fmt.Fprintf(os.Stderr, "agentd: unknown subcommand %q\n", args[0])
		os.Exit(2)
	}
}

func cmdAgentdValidateResult(args []string) {
	fs := flag.NewFlagSet("agentd validate-result", flag.ExitOnError)
	kind := fs.String("kind", "batch", "raw|batch")
	agentID := fs.String("agent-id", "", "expected agent id for raw results")
	taskID := fs.String("task-id", "", "expected task id for raw results")
	idempotencyKey := fs.String("idempotency-key", "", "expected idempotency key for batches")
	registryRev := fs.String("registry-rev", "", "expected registry revision")
	input := fs.String("input", "", "result JSON path")
	_ = fs.Parse(args)
	if strings.TrimSpace(*input) == "" {
		fmt.Fprintln(os.Stderr, "agentd validate-result: -input required")
		os.Exit(2)
	}
	result, err := agentdValidateFile(*kind, *input, agentdValidateOptions{
		AgentID: *agentID, TaskID: *taskID, IdempotencyKey: *idempotencyKey, RegistryRev: *registryRev,
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, "agentd validate-result:", err)
		os.Exit(1)
	}
	agentdPrintJSON(result)
}

func cmdAgentdNormalizeResult(args []string) {
	fs := flag.NewFlagSet("agentd normalize-result", flag.ExitOnError)
	agentID := fs.String("agent-id", "", "expected agent id")
	taskID := fs.String("task-id", "", "expected task id")
	registryRev := fs.String("registry-rev", "", "registry revision")
	input := fs.String("input", "", "raw result JSON path")
	output := fs.String("output", "", "batch output path; stdout when empty")
	_ = fs.Parse(args)
	if strings.TrimSpace(*input) == "" {
		fmt.Fprintln(os.Stderr, "agentd normalize-result: -input required")
		os.Exit(2)
	}
	rawBytes, err := os.ReadFile(*input)
	if err != nil {
		fmt.Fprintln(os.Stderr, "agentd normalize-result:", err)
		os.Exit(1)
	}
	var raw agentdResultBatch
	if err := json.Unmarshal(rawBytes, &raw); err != nil {
		fmt.Fprintln(os.Stderr, "agentd normalize-result: parse raw:", err)
		os.Exit(1)
	}
	if raw.Schema != agentdRawResultSchema {
		fmt.Fprintf(os.Stderr, "agentd normalize-result: schema %q rejected\n", raw.Schema)
		os.Exit(1)
	}
	raw.Task.AgentID = firstSet(raw.Task.AgentID, strings.TrimSpace(*agentID))
	raw.Task.TaskID = firstSet(raw.Task.TaskID, strings.TrimSpace(*taskID))
	raw.Task.RegistryRev = firstSet(raw.Task.RegistryRev, strings.TrimSpace(*registryRev))
	raw.Task.Mode = firstSet(raw.Task.Mode, "dry-run")
	raw.Task.PermissionProfile = firstSet(raw.Task.PermissionProfile, "readonly-local")
	raw.Idempotency = agentdIdempotency{}
	raw.Schema = agentdResultBatchSchema
	key := fmt.Sprintf("agentd/%s/%s/%s", raw.Task.AgentID, raw.Task.TaskID, agentdSHA256Hex(rawBytes)[:12])
	raw.Idempotency = agentdIdempotency{
		Key:      key,
		Producer: "cmd/appleworm-mem agentd normalize-result",
	}
	if raw.TerminalEvent == nil {
		typ := string(huntlog.AgentTaskCompleted)
		if len(raw.Events) == 0 {
			typ = string(huntlog.AgentNoChange)
		}
		raw.TerminalEvent = &agentdEvent{Type: typ}
	}
	hash, err := agentdBatchHash(raw)
	if err != nil {
		fmt.Fprintln(os.Stderr, "agentd normalize-result:", err)
		os.Exit(1)
	}
	raw.Idempotency.BatchSHA256 = hash
	if err := agentdSetTerminalPayload(&raw, hash); err != nil {
		fmt.Fprintln(os.Stderr, "agentd normalize-result:", err)
		os.Exit(1)
	}
	validation := agentdValidateBatch(raw, agentdValidateOptions{AgentID: *agentID, TaskID: *taskID, RegistryRev: *registryRev, IdempotencyKey: key})
	if !validation.OK {
		agentdPrintJSON(validation)
		os.Exit(1)
	}
	if strings.TrimSpace(*output) == "" {
		agentdPrintJSON(raw)
		return
	}
	if err := agentdWriteJSON(*output, raw); err != nil {
		fmt.Fprintln(os.Stderr, "agentd normalize-result:", err)
		os.Exit(1)
	}
}

func cmdAgentdAppendBatch(args []string) {
	fs := flag.NewFlagSet("agentd append-batch", flag.ExitOnError)
	idempotencyKey := fs.String("idempotency-key", "", "expected idempotency key")
	registryRev := fs.String("registry-rev", "", "expected registry revision")
	input := fs.String("input", "", "result batch JSON path")
	logPath := fs.String("log", "data/hunt_events.jsonl", "hunt_events.jsonl path")
	statusOut := fs.String("status-out", "", "agent_status output path; default next to log")
	_ = fs.Parse(args)
	if strings.TrimSpace(*input) == "" {
		fmt.Fprintln(os.Stderr, "agentd append-batch: -input required")
		os.Exit(2)
	}
	var batch agentdResultBatch
	if err := agentdReadJSON(*input, &batch); err != nil {
		fmt.Fprintln(os.Stderr, "agentd append-batch:", err)
		os.Exit(1)
	}
	validation := agentdValidateBatch(batch, agentdValidateOptions{IdempotencyKey: *idempotencyKey, RegistryRev: *registryRev})
	if !validation.OK {
		agentdPrintJSON(agentdAppendResult{
			Schema:         agentdAppendResultSchema,
			Status:         "rejected",
			IdempotencyKey: batch.Idempotency.Key,
			BatchSHA256:    batch.Idempotency.BatchSHA256,
			Errors:         validation.Errors,
		})
		os.Exit(1)
	}
	hl, err := huntlog.Open(*logPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "agentd append-batch:", err)
		os.Exit(1)
	}
	events := agentdHuntEvents(batch)
	checked, ok := hl.(interface {
		AppendBatchChecked(context.Context, []huntlog.HuntEvent, func([]huntlog.HuntEvent) error) error
	})
	if !ok {
		fmt.Fprintln(os.Stderr, "agentd append-batch: hunt log does not support atomic checked append")
		os.Exit(1)
	}
	err = checked.AppendBatchChecked(context.Background(), events, func(existing []huntlog.HuntEvent) error {
		dup, conflict := agentdFindIdempotency(existing, batch.Idempotency.Key, batch.Idempotency.BatchSHA256)
		if conflict {
			return errAgentdIdempotencyConflict
		}
		if dup {
			return errAgentdDuplicate
		}
		return nil
	})
	if errors.Is(err, errAgentdIdempotencyConflict) {
		agentdPrintJSON(agentdAppendResult{
			Schema:         agentdAppendResultSchema,
			Status:         "rejected",
			IdempotencyKey: batch.Idempotency.Key,
			BatchSHA256:    batch.Idempotency.BatchSHA256,
			Errors:         []agentdValidationError{{Code: "idempotency-conflict", Detail: "same key exists with different batch hash"}},
		})
		os.Exit(1)
	}
	if errors.Is(err, errAgentdDuplicate) {
		agentdPrintJSON(agentdAppendResult{
			Schema:         agentdAppendResultSchema,
			Status:         "duplicate",
			IdempotencyKey: batch.Idempotency.Key,
			BatchSHA256:    batch.Idempotency.BatchSHA256,
		})
		return
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "agentd append-batch:", err)
		os.Exit(1)
	}
	projectPath := strings.TrimSpace(*statusOut)
	if projectPath == "" {
		projectPath = filepath.Join(filepath.Dir(*logPath), "agent_status.json")
	}
	projected := false
	if err := hl.Project("agent_status", projectPath); err == nil {
		projected = true
	} else {
		fmt.Fprintln(os.Stderr, "agentd append-batch: project agent_status:", err)
	}
	firstSeq, lastSeq := int64(0), int64(0)
	if len(events) > 0 {
		firstSeq = events[0].Seq
		lastSeq = events[len(events)-1].Seq
	}
	agentdPrintJSON(agentdAppendResult{
		Schema:               agentdAppendResultSchema,
		Status:               "appended",
		IdempotencyKey:       batch.Idempotency.Key,
		BatchSHA256:          batch.Idempotency.BatchSHA256,
		EventsAppended:       len(events),
		FirstSeq:             firstSeq,
		LastSeq:              lastSeq,
		AgentStatusProjected: projected,
	})
}

func cmdAgentdTrace(args []string) {
	fs := flag.NewFlagSet("agentd trace", flag.ExitOnError)
	lead := fs.String("lead", "", "lead key")
	task := fs.String("task", "", "task id")
	proposal := fs.String("proposal", "", "proposal id")
	demand := fs.String("demand", "", "capability demand id")
	capability := fs.String("capability", "", "capability key")
	handoff := fs.String("handoff", "", "handoff id")
	logPath := fs.String("log", "data/hunt_events.jsonl", "hunt_events.jsonl path")
	_ = fs.Parse(args)
	kind, value, err := agentdTraceQueryFromFlags(map[string]string{
		"lead":       *lead,
		"task":       *task,
		"proposal":   *proposal,
		"demand":     *demand,
		"capability": *capability,
		"handoff":    *handoff,
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, "agentd trace:", err)
		os.Exit(2)
	}
	hl, err := huntlog.Open(*logPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "agentd trace:", err)
		os.Exit(1)
	}
	events, err := hl.ReadSince(0)
	if err != nil {
		fmt.Fprintln(os.Stderr, "agentd trace:", err)
		os.Exit(1)
	}
	agentdPrintJSON(agentdBuildTrace(kind, value, events))
}

func cmdAgentdRegistryRev(args []string) {
	fs := flag.NewFlagSet("agentd registry-rev", flag.ExitOnError)
	agents := fs.String("agents", "config/agentd-agents.yaml", "agent registry path")
	capsules := fs.String("capsules", "config/agentd-capsules.yaml", "capsule registry path")
	observables := fs.String("observables", "config/agentd-observables.yaml", "observable registry path")
	_ = fs.Parse(args)
	result := agentdLoadRegistryBundle(agentdRegistryPaths{Agents: *agents, Capsules: *capsules, Observables: *observables})
	agentdPrintJSON(result)
	if !result.OK {
		os.Exit(1)
	}
}

func cmdAgentdDoctor(args []string) {
	fs := flag.NewFlagSet("agentd doctor", flag.ExitOnError)
	check := fs.String("check", "all", "check name or all")
	logPath := fs.String("log", "data/hunt_events.jsonl", "hunt_events.jsonl path")
	agents := fs.String("agents", "config/agentd-agents.yaml", "agent registry path")
	capsules := fs.String("capsules", "config/agentd-capsules.yaml", "capsule registry path")
	observables := fs.String("observables", "config/agentd-observables.yaml", "observable registry path")
	_ = fs.Parse(args)
	result := agentdRunDoctor(*check, *logPath, agentdRegistryPaths{Agents: *agents, Capsules: *capsules, Observables: *observables})
	agentdPrintJSON(result)
	if !result.OK {
		os.Exit(1)
	}
}

func cmdAgentdParityFixture(args []string) {
	fs := flag.NewFlagSet("agentd parity-fixture", flag.ExitOnError)
	domain := fs.String("domain", "", "parity domain to replay")
	agentID := fs.String("agent-id", "", "expected agent id; fixture owner used when empty")
	taskID := fs.String("task-id", "", "task id")
	registryRev := fs.String("registry-rev", "", "registry revision")
	input := fs.String("input", "", "parity fixture JSON")
	output := fs.String("output", "", "batch output path; stdout when empty")
	_ = fs.Parse(args)
	if strings.TrimSpace(*input) == "" || strings.TrimSpace(*domain) == "" {
		fmt.Fprintln(os.Stderr, "agentd parity-fixture: -input and -domain required")
		os.Exit(2)
	}
	raw, err := os.ReadFile(*input)
	if err != nil {
		fmt.Fprintln(os.Stderr, "agentd parity-fixture:", err)
		os.Exit(1)
	}
	var fixture agentdParityFixtureInput
	if err := json.Unmarshal(raw, &fixture); err != nil {
		fmt.Fprintln(os.Stderr, "agentd parity-fixture: parse:", err)
		os.Exit(1)
	}
	if fixture.Schema != agentdParityFixtureSchema {
		fmt.Fprintf(os.Stderr, "agentd parity-fixture: schema %q rejected\n", fixture.Schema)
		os.Exit(1)
	}
	tc, ok := agentdFindParityCase(fixture, *domain, *agentID)
	if !ok {
		fmt.Fprintf(os.Stderr, "agentd parity-fixture: no fixture domain %q\n", *domain)
		os.Exit(1)
	}
	owner := firstSet(*agentID, tc.AgentID)
	task := strings.TrimSpace(*taskID)
	if task == "" {
		task = fmt.Sprintf("parity-fixture:%s:%s", tc.Domain, agentdSHA256Hex(raw)[:12])
	}
	prov := huntlog.ReviewProvenance{
		SourceRoot:     fixture.SourceRoot,
		SourceRev:      fixture.SourceRev,
		TargetBuild:    fixture.TargetBuild,
		InputSHA256:    "sha256:" + agentdSHA256Hex(raw),
		ArtifactSHA256: "PENDING",
		ProvenanceMode: "current",
	}
	events := agentdParityFixtureEvents(tc, owner, task, prov)
	terminalType := string(huntlog.AgentTaskCompleted)
	if !tc.Changed {
		terminalType = string(huntlog.AgentNoChange)
	}
	batch := agentdResultBatch{
		Schema: agentdResultBatchSchema,
		Task: agentdTask{
			TaskID:            task,
			AgentID:           owner,
			RunID:             task,
			Mode:              "sim",
			PermissionProfile: "readonly-local",
			RegistryRev:       strings.TrimSpace(*registryRev),
		},
		Idempotency: agentdIdempotency{
			Key:      fmt.Sprintf("agentd/%s/%s/%s", owner, task, agentdSHA256Hex(raw)[:12]),
			Producer: "cmd/appleworm-mem agentd parity-fixture",
		},
		Provenance:    prov,
		Events:        events,
		TerminalEvent: &agentdEvent{Type: terminalType},
	}
	hash, err := agentdBatchHash(batch)
	if err != nil {
		fmt.Fprintln(os.Stderr, "agentd parity-fixture:", err)
		os.Exit(1)
	}
	batch.Idempotency.BatchSHA256 = hash
	if err := agentdSetTerminalPayload(&batch, hash); err != nil {
		fmt.Fprintln(os.Stderr, "agentd parity-fixture:", err)
		os.Exit(1)
	}
	validation := agentdValidateBatch(batch, agentdValidateOptions{AgentID: owner, TaskID: task, RegistryRev: *registryRev, IdempotencyKey: batch.Idempotency.Key})
	if !validation.OK {
		agentdPrintJSON(validation)
		os.Exit(1)
	}
	if strings.TrimSpace(*output) == "" {
		agentdPrintJSON(batch)
		return
	}
	if err := agentdWriteJSON(*output, batch); err != nil {
		fmt.Fprintln(os.Stderr, "agentd parity-fixture:", err)
		os.Exit(1)
	}
}

func cmdAgentdPlatformFixture(args []string) {
	fs := flag.NewFlagSet("agentd platform-fixture", flag.ExitOnError)
	observer := fs.String("observer", "", "platform observer kind to replay")
	agentID := fs.String("agent-id", "", "expected agent id; fixture owner used when empty")
	taskID := fs.String("task-id", "", "task id")
	registryRev := fs.String("registry-rev", "", "registry revision")
	input := fs.String("input", "", "platform fixture JSON")
	output := fs.String("output", "", "batch output path; stdout when empty")
	_ = fs.Parse(args)
	if strings.TrimSpace(*input) == "" || strings.TrimSpace(*observer) == "" {
		fmt.Fprintln(os.Stderr, "agentd platform-fixture: -input and -observer required")
		os.Exit(2)
	}
	raw, err := os.ReadFile(*input)
	if err != nil {
		fmt.Fprintln(os.Stderr, "agentd platform-fixture:", err)
		os.Exit(1)
	}
	var fixture agentdPlatformFixtureInput
	if err := json.Unmarshal(raw, &fixture); err != nil {
		fmt.Fprintln(os.Stderr, "agentd platform-fixture: parse:", err)
		os.Exit(1)
	}
	if fixture.Schema != agentdPlatformFixtureSchema {
		fmt.Fprintf(os.Stderr, "agentd platform-fixture: schema %q rejected\n", fixture.Schema)
		os.Exit(1)
	}
	tc, ok := agentdFindPlatformCase(fixture, *observer, *agentID)
	if !ok {
		fmt.Fprintf(os.Stderr, "agentd platform-fixture: no fixture observer %q\n", *observer)
		os.Exit(1)
	}
	owner := firstSet(*agentID, tc.AgentID)
	task := strings.TrimSpace(*taskID)
	if task == "" {
		task = fmt.Sprintf("platform-fixture:%s:%s", tc.ObserverKind, agentdSHA256Hex(raw)[:12])
	}
	prov := huntlog.ReviewProvenance{
		SourceRoot:     fixture.SourceRoot,
		SourceRev:      fixture.SourceRev,
		TargetBuild:    fixture.TargetBuild,
		InputSHA256:    "sha256:" + agentdSHA256Hex(raw),
		ArtifactSHA256: "PENDING",
		ProvenanceMode: "current",
	}
	events := agentdPlatformFixtureEvents(tc, owner, task, prov)
	batch := agentdResultBatch{
		Schema: agentdResultBatchSchema,
		Task: agentdTask{
			TaskID:            task,
			AgentID:           owner,
			RunID:             task,
			Mode:              "sim",
			PermissionProfile: "readonly-local",
			RegistryRev:       strings.TrimSpace(*registryRev),
		},
		Idempotency: agentdIdempotency{
			Key:      fmt.Sprintf("agentd/%s/%s/%s", owner, task, agentdSHA256Hex(raw)[:12]),
			Producer: "cmd/appleworm-mem agentd platform-fixture",
		},
		Provenance:    prov,
		Events:        events,
		TerminalEvent: &agentdEvent{Type: string(huntlog.AgentTaskCompleted)},
	}
	hash, err := agentdBatchHash(batch)
	if err != nil {
		fmt.Fprintln(os.Stderr, "agentd platform-fixture:", err)
		os.Exit(1)
	}
	batch.Idempotency.BatchSHA256 = hash
	if err := agentdSetTerminalPayload(&batch, hash); err != nil {
		fmt.Fprintln(os.Stderr, "agentd platform-fixture:", err)
		os.Exit(1)
	}
	validation := agentdValidateBatch(batch, agentdValidateOptions{AgentID: owner, TaskID: task, RegistryRev: *registryRev, IdempotencyKey: batch.Idempotency.Key})
	if !validation.OK {
		agentdPrintJSON(validation)
		os.Exit(1)
	}
	if strings.TrimSpace(*output) == "" {
		agentdPrintJSON(batch)
		return
	}
	if err := agentdWriteJSON(*output, batch); err != nil {
		fmt.Fprintln(os.Stderr, "agentd platform-fixture:", err)
		os.Exit(1)
	}
}

func cmdAgentdReviewFixture(args []string) {
	fs := flag.NewFlagSet("agentd review-fixture", flag.ExitOnError)
	caseID := fs.String("case", "", "review fixture case to replay")
	agentID := fs.String("agent-id", "", "expected agent id; fixture owner used when empty")
	taskID := fs.String("task-id", "", "task id")
	registryRev := fs.String("registry-rev", "", "registry revision")
	input := fs.String("input", "", "review fixture JSON")
	output := fs.String("output", "", "batch output path; stdout when empty")
	_ = fs.Parse(args)
	if strings.TrimSpace(*input) == "" || strings.TrimSpace(*caseID) == "" {
		fmt.Fprintln(os.Stderr, "agentd review-fixture: -input and -case required")
		os.Exit(2)
	}
	raw, err := os.ReadFile(*input)
	if err != nil {
		fmt.Fprintln(os.Stderr, "agentd review-fixture:", err)
		os.Exit(1)
	}
	var fixture agentdReviewFixtureInput
	if err := json.Unmarshal(raw, &fixture); err != nil {
		fmt.Fprintln(os.Stderr, "agentd review-fixture: parse:", err)
		os.Exit(1)
	}
	if fixture.Schema != agentdReviewFixtureSchema {
		fmt.Fprintf(os.Stderr, "agentd review-fixture: schema %q rejected\n", fixture.Schema)
		os.Exit(1)
	}
	tc, ok := agentdFindReviewCase(fixture, *caseID, *agentID)
	if !ok {
		fmt.Fprintf(os.Stderr, "agentd review-fixture: no fixture case %q\n", *caseID)
		os.Exit(1)
	}
	owner := firstSet(*agentID, tc.AgentID, "review-lane-importer")
	task := strings.TrimSpace(*taskID)
	if task == "" {
		task = fmt.Sprintf("review-fixture:%s:%s", tc.CaseID, agentdSHA256Hex(raw)[:12])
	}
	prov := huntlog.ReviewProvenance{
		SourceRoot:     fixture.SourceRoot,
		SourceRev:      fixture.SourceRev,
		TargetBuild:    fixture.TargetBuild,
		InputSHA256:    "sha256:" + agentdSHA256Hex(raw),
		ArtifactSHA256: "PENDING",
		ProvenanceMode: "current",
	}
	events := agentdReviewFixtureEvents(tc, owner, task, prov)
	terminalType := string(huntlog.AgentTaskCompleted)
	if strings.EqualFold(strings.TrimSpace(tc.Status), "held") {
		terminalType = string(huntlog.AgentNoChange)
	}
	batch := agentdResultBatch{
		Schema: agentdResultBatchSchema,
		Task: agentdTask{
			TaskID:            task,
			AgentID:           owner,
			RunID:             task,
			Mode:              "admit",
			PermissionProfile: "admit-only",
			RegistryRev:       strings.TrimSpace(*registryRev),
		},
		Idempotency: agentdIdempotency{
			Key:      fmt.Sprintf("agentd/%s/%s/%s", owner, task, agentdSHA256Hex(raw)[:12]),
			Producer: "cmd/appleworm-mem agentd review-fixture",
		},
		Provenance:    prov,
		Events:        events,
		TerminalEvent: &agentdEvent{Type: terminalType},
	}
	hash, err := agentdBatchHash(batch)
	if err != nil {
		fmt.Fprintln(os.Stderr, "agentd review-fixture:", err)
		os.Exit(1)
	}
	batch.Idempotency.BatchSHA256 = hash
	if err := agentdSetTerminalPayload(&batch, hash); err != nil {
		fmt.Fprintln(os.Stderr, "agentd review-fixture:", err)
		os.Exit(1)
	}
	validation := agentdValidateBatch(batch, agentdValidateOptions{AgentID: owner, TaskID: task, RegistryRev: *registryRev, IdempotencyKey: batch.Idempotency.Key})
	if !validation.OK {
		agentdPrintJSON(validation)
		os.Exit(1)
	}
	if strings.TrimSpace(*output) == "" {
		agentdPrintJSON(batch)
		return
	}
	if err := agentdWriteJSON(*output, batch); err != nil {
		fmt.Fprintln(os.Stderr, "agentd review-fixture:", err)
		os.Exit(1)
	}
}

func cmdAgentdCVEBacktest(args []string) {
	fs := flag.NewFlagSet("agentd cve-backtest", flag.ExitOnError)
	agentID := fs.String("agent-id", "cve-miss-reviewer", "agent id")
	taskID := fs.String("task-id", "", "task id")
	registryRev := fs.String("registry-rev", "", "registry revision")
	input := fs.String("input", "", "known CVE fixture JSON")
	output := fs.String("output", "", "batch output path; stdout when empty")
	_ = fs.Parse(args)
	if strings.TrimSpace(*input) == "" {
		fmt.Fprintln(os.Stderr, "agentd cve-backtest: -input required")
		os.Exit(2)
	}
	raw, err := os.ReadFile(*input)
	if err != nil {
		fmt.Fprintln(os.Stderr, "agentd cve-backtest:", err)
		os.Exit(1)
	}
	var fixture agentdCVEBacktestInput
	if err := json.Unmarshal(raw, &fixture); err != nil {
		fmt.Fprintln(os.Stderr, "agentd cve-backtest: parse:", err)
		os.Exit(1)
	}
	if fixture.Schema != agentdCVEBacktestSchema {
		fmt.Fprintf(os.Stderr, "agentd cve-backtest: schema %q rejected\n", fixture.Schema)
		os.Exit(1)
	}
	task := strings.TrimSpace(*taskID)
	if task == "" {
		task = "cve-backtest:" + agentdSHA256Hex(raw)[:12]
	}
	prov := huntlog.ReviewProvenance{
		SourceRoot:     fixture.SourceRoot,
		SourceRev:      fixture.SourceRev,
		TargetBuild:    fixture.TargetBuild,
		InputSHA256:    "sha256:" + agentdSHA256Hex(raw),
		ArtifactSHA256: "PENDING",
		ProvenanceMode: "current",
	}
	events := agentdCVEBacktestEvents(fixture, *agentID, task, prov)
	batch := agentdResultBatch{
		Schema: agentdResultBatchSchema,
		Task: agentdTask{
			TaskID:            task,
			AgentID:           strings.TrimSpace(*agentID),
			RunID:             task,
			Mode:              "sim",
			PermissionProfile: "readonly-local",
			RegistryRev:       strings.TrimSpace(*registryRev),
		},
		Idempotency: agentdIdempotency{
			Key:      fmt.Sprintf("agentd/%s/%s/%s", strings.TrimSpace(*agentID), task, agentdSHA256Hex(raw)[:12]),
			Producer: "cmd/appleworm-mem agentd cve-backtest",
		},
		Provenance:    prov,
		Events:        events,
		TerminalEvent: &agentdEvent{Type: string(huntlog.AgentTaskCompleted)},
	}
	hash, err := agentdBatchHash(batch)
	if err != nil {
		fmt.Fprintln(os.Stderr, "agentd cve-backtest:", err)
		os.Exit(1)
	}
	batch.Idempotency.BatchSHA256 = hash
	if err := agentdSetTerminalPayload(&batch, hash); err != nil {
		fmt.Fprintln(os.Stderr, "agentd cve-backtest:", err)
		os.Exit(1)
	}
	validation := agentdValidateBatch(batch, agentdValidateOptions{AgentID: *agentID, TaskID: task, RegistryRev: *registryRev, IdempotencyKey: batch.Idempotency.Key})
	if !validation.OK {
		agentdPrintJSON(validation)
		os.Exit(1)
	}
	if strings.TrimSpace(*output) == "" {
		agentdPrintJSON(batch)
		return
	}
	if err := agentdWriteJSON(*output, batch); err != nil {
		fmt.Fprintln(os.Stderr, "agentd cve-backtest:", err)
		os.Exit(1)
	}
}

func agentdLoadRegistryBundle(paths agentdRegistryPaths) agentdRegistryRevResult {
	result := agentdRegistryRevResult{
		Schema: agentdRegistryRevSchema,
		OK:     true,
		Inputs: []agentdRegistryInput{},
		Errors: []agentdValidationError{},
	}
	agents, agentRaw, err := loadAgentRegistry(paths.Agents)
	if err != nil {
		result.Errors = append(result.Errors, agentdValidationError{Code: "registry-invalid", Detail: err.Error()})
	} else {
		result.Inputs = append(result.Inputs, agentdRegistryInput{Path: paths.Agents, Schema: agents.Schema, SHA256: "sha256:" + agentdSHA256Hex(agentRaw), Items: len(agents.Agents)})
		result.Errors = append(result.Errors, validateAgentRegistry(agents)...)
	}
	capsules, capsuleRaw, err := loadCapsuleRegistry(paths.Capsules)
	if err != nil {
		result.Errors = append(result.Errors, agentdValidationError{Code: "registry-invalid", Detail: err.Error()})
	} else {
		result.Inputs = append(result.Inputs, agentdRegistryInput{Path: paths.Capsules, Schema: capsules.Schema, SHA256: "sha256:" + agentdSHA256Hex(capsuleRaw), Items: len(capsules.Capsules)})
		result.Errors = append(result.Errors, validateCapsuleRegistry(capsules)...)
	}
	observables, observableRaw, err := loadObservableRegistry(paths.Observables)
	if err != nil {
		result.Errors = append(result.Errors, agentdValidationError{Code: "registry-invalid", Detail: err.Error()})
	} else {
		result.Inputs = append(result.Inputs, agentdRegistryInput{Path: paths.Observables, Schema: observables.Schema, SHA256: "sha256:" + agentdSHA256Hex(observableRaw), Items: len(observables.Observables)})
		result.Errors = append(result.Errors, validateObservableRegistry(observables)...)
	}
	if len(result.Errors) > 0 {
		result.OK = false
		return result
	}
	result.RegistryRev = agentdRegistryRevision(agentRaw, capsuleRaw, observableRaw)
	return result
}

func agentdRunDoctor(checkName, logPath string, paths agentdRegistryPaths) agentdDoctorResult {
	result := agentdDoctorResult{Schema: agentdDoctorSchema, OK: true, Checks: []agentdDoctorCheck{}}
	registry := agentdLoadRegistryBundle(paths)
	agents, _, agentErr := loadAgentRegistry(paths.Agents)
	events, eventErr := agentdReadTraceEvents(logPath)
	var status map[string]any
	var projectionCheck agentdDoctorCheck
	if agentdDoctorSelected(checkName, "agentd status projection") || agentdDoctorSelected(checkName, "agentd domain parity") {
		status, projectionCheck = agentdDoctorProjectStatus(logPath)
	}
	add := func(c agentdDoctorCheck) {
		if c.Name == "" || !agentdDoctorSelected(checkName, c.Name) {
			return
		}
		if c.Status == "" {
			c.Status = "pass"
		}
		result.Checks = append(result.Checks, c)
		if c.Status == "fail" {
			result.OK = false
		}
	}
	add(agentdDoctorRegistryCheck(registry))
	add(projectionCheck)
	add(agentdDoctorDomainParityCheck(status, agents))
	add(agentdDoctorOrphanObservableCheck(registry))
	add(agentdDoctorPermissionDriftCheck(agents, agentErr, events, eventErr))
	return result
}

func agentdDoctorSelected(requested, name string) bool {
	requested = agentdDoctorCheckKey(requested)
	if requested == "" || requested == "all" {
		return true
	}
	return requested == agentdDoctorCheckKey(name) || requested == agentdDoctorCheckKey(strings.TrimPrefix(name, "agentd "))
}

func agentdDoctorCheckKey(value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	value = strings.TrimPrefix(value, "agentd ")
	value = strings.ReplaceAll(value, " ", "-")
	value = strings.ReplaceAll(value, "_", "-")
	return value
}

func agentdDoctorRegistryCheck(registry agentdRegistryRevResult) agentdDoctorCheck {
	check := agentdDoctorCheck{Name: "agentd registry", Status: "pass"}
	if registry.OK {
		return check
	}
	check.Status = "fail"
	for _, err := range registry.Errors {
		check.Errors = append(check.Errors, err.Code+": "+err.Detail)
	}
	return check
}

func agentdDoctorProjectStatus(logPath string) (map[string]any, agentdDoctorCheck) {
	check := agentdDoctorCheck{Name: "agentd status projection", Status: "pass"}
	hl, err := huntlog.Open(logPath)
	if err != nil {
		check.Status = "fail"
		check.Errors = append(check.Errors, err.Error())
		return nil, check
	}
	tmp, err := os.CreateTemp("", "agentd-status-*.json")
	if err != nil {
		check.Status = "fail"
		check.Errors = append(check.Errors, err.Error())
		return nil, check
	}
	tmpPath := tmp.Name()
	_ = tmp.Close()
	defer os.Remove(tmpPath)
	if err := hl.Project("agent_status", tmpPath); err != nil {
		check.Status = "fail"
		check.Errors = append(check.Errors, err.Error())
		return nil, check
	}
	var status map[string]any
	if err := agentdReadJSON(tmpPath, &status); err != nil {
		check.Status = "fail"
		check.Errors = append(check.Errors, err.Error())
		return nil, check
	}
	return status, check
}

func agentdDoctorDomainParityCheck(status map[string]any, agents agentdAgentRegistry) agentdDoctorCheck {
	check := agentdDoctorCheck{Name: "agentd domain parity", Status: "pass"}
	if status == nil {
		check.Status = "skip"
		check.Detail = "agent_status unavailable"
		return check
	}
	domains, _ := status["domains"].(map[string]any)
	var missing []string
	var present int
	for _, name := range agentdParityDomainNames() {
		domain, _ := domains[name].(map[string]any)
		if domainPresent, _ := domain["present"].(bool); domainPresent {
			present++
			continue
		}
		missing = append(missing, name)
	}
	if len(missing) == 0 {
		return check
	}
	if present == 0 && agentdParityObserversDisabled(agents) {
		check.Detail = "live parity observers disabled by registry; offline fixture replay remains the enablement oracle"
		return check
	}
	check.Status = "warn"
	for _, name := range missing {
		check.Warnings = append(check.Warnings, name+" parity observer missing or placeholder-only")
	}
	return check
}

func agentdParityDomainNames() []string {
	return []string{"packages", "escalation", "resources", "providers", "coverage", "audits"}
}

func agentdParityObserversDisabled(agents agentdAgentRegistry) bool {
	required := []string{
		"package-steward",
		"escalation-driver",
		"resource-broker",
		"provider-model-broker",
		"coverage-corpus-curator",
		"crash-artifact-auditor",
	}
	for _, id := range required {
		agent, ok := agents.Agents[id]
		if !ok || agent.Role != "parity-observer" || agent.Enabled {
			return false
		}
	}
	return true
}

func agentdDoctorOrphanObservableCheck(registry agentdRegistryRevResult) agentdDoctorCheck {
	check := agentdDoctorCheck{Name: "agentd orphan observable", Status: "pass"}
	for _, err := range registry.Errors {
		if err.Code != "orphan-observable" {
			continue
		}
		check.Status = "warn"
		check.Warnings = append(check.Warnings, err.Detail)
	}
	return check
}

func agentdDoctorPermissionDriftCheck(agentRegistry agentdAgentRegistry, agentErr error, events []huntlog.HuntEvent, eventErr error) agentdDoctorCheck {
	check := agentdDoctorCheck{Name: "agentd permission drift", Status: "pass"}
	if agentErr != nil {
		check.Status = "fail"
		check.Errors = append(check.Errors, agentErr.Error())
		return check
	}
	if eventErr != nil {
		check.Status = "fail"
		check.Errors = append(check.Errors, eventErr.Error())
		return check
	}
	for _, ev := range events {
		refs, errs := agentdTraceRefsForEvent(ev)
		for _, err := range errs {
			check.Status = "fail"
			check.Errors = append(check.Errors, err.Detail)
		}
		if refs.AgentID == "" {
			continue
		}
		agent, ok := agentRegistry.Agents[refs.AgentID]
		if !ok {
			check.Status = "fail"
			check.Errors = append(check.Errors, fmt.Sprintf("event %d references unregistered agent %s", ev.Seq, refs.AgentID))
			continue
		}
		if !agentdStringInList(ev.Type, agent.Writes.Events) {
			check.Status = "fail"
			check.Errors = append(check.Errors, fmt.Sprintf("event %d type %s outside %s write allowlist", ev.Seq, ev.Type, refs.AgentID))
		}
	}
	return check
}

func agentdReadTraceEvents(logPath string) ([]huntlog.HuntEvent, error) {
	hl, err := huntlog.Open(logPath)
	if err != nil {
		return nil, err
	}
	return hl.ReadSince(0)
}

func agentdStringInList(value string, list []string) bool {
	for _, item := range list {
		if item == value {
			return true
		}
	}
	return false
}

func loadAgentRegistry(path string) (agentdAgentRegistry, []byte, error) {
	var registry agentdAgentRegistry
	raw, err := os.ReadFile(path)
	if err != nil {
		return registry, nil, fmt.Errorf("read agent registry: %w", err)
	}
	if err := yaml.Unmarshal(raw, &registry); err != nil {
		return registry, raw, fmt.Errorf("parse agent registry: %w", err)
	}
	return registry, raw, nil
}

func loadCapsuleRegistry(path string) (agentdCapsuleRegistry, []byte, error) {
	var registry agentdCapsuleRegistry
	raw, err := os.ReadFile(path)
	if err != nil {
		return registry, nil, fmt.Errorf("read capsule registry: %w", err)
	}
	if err := yaml.Unmarshal(raw, &registry); err != nil {
		return registry, raw, fmt.Errorf("parse capsule registry: %w", err)
	}
	return registry, raw, nil
}

func loadObservableRegistry(path string) (agentdObservableRegistry, []byte, error) {
	var registry agentdObservableRegistry
	raw, err := os.ReadFile(path)
	if err != nil {
		return registry, nil, fmt.Errorf("read observable registry: %w", err)
	}
	if err := yaml.Unmarshal(raw, &registry); err != nil {
		return registry, raw, fmt.Errorf("parse observable registry: %w", err)
	}
	return registry, raw, nil
}

func validateAgentRegistry(registry agentdAgentRegistry) []agentdValidationError {
	var errs []agentdValidationError
	errs = append(errs, agentdRequire(registry.Schema == "appleworm.agent.registry/v1", "registry-invalid", "agent registry schema rejected")...)
	errs = append(errs, agentdRequire(!registry.Defaults.Enabled, "permission-denied", "agent registry defaults must remain disabled")...)
	errs = append(errs, agentdRequire(registry.Defaults.MaxParallelMutating == 0, "permission-denied", "P0 mutating concurrency must be zero")...)
	errs = append(errs, agentdRequire(registry.Defaults.ArtifactRoot != "", "registry-invalid", "artifact_root required")...)
	for id, agent := range registry.Agents {
		if strings.TrimSpace(id) == "" {
			errs = append(errs, agentdValidationError{Code: "registry-invalid", Detail: "blank agent id"})
		}
		if agent.Enabled {
			errs = append(errs, agentdValidationError{Code: "permission-denied", Detail: id + " must be disabled by default"})
		}
		if !agentdAllowed(agent.Mode, "observe", "admit", "verify", "maintain") {
			errs = append(errs, agentdValidationError{Code: "registry-invalid", Detail: id + " mode rejected"})
		}
		if !agentdAllowed(agent.PermissionProfile, "readonly-local", "readonly-public-net", "analysis-model", "admit-only", "verification-adapter", "maintain") {
			errs = append(errs, agentdValidationError{Code: "permission-denied", Detail: id + " permission_profile rejected"})
		}
		if agent.ProgressMarker == "" || agent.Checker == "" {
			errs = append(errs, agentdValidationError{Code: "registry-invalid", Detail: id + " progress_marker and checker required"})
		}
		for _, eventType := range agent.Writes.Events {
			if agent.Mode == "observe" && !agentdAllowed(eventType, "agent/heartbeat", "agent/task_started", string(huntlog.AgentTaskStartedV2), string(huntlog.AgentTaskCompletedV2), string(huntlog.AgentArtifactClaimed), string(huntlog.AgentTaskCompleted), string(huntlog.AgentTaskFailed), string(huntlog.AgentProposal), string(huntlog.AgentNoChange), string(huntlog.AgentCapabilityDemand), string(huntlog.AgentSchedulerDecision), string(huntlog.AgentCVEBacktest), string(huntlog.AgentDomainObservation), string(huntlog.AgentPlatformObservation)) {
				errs = append(errs, agentdValidationError{Code: "permission-denied", Detail: id + " observe write denied: " + eventType})
			}
		}
		if agent.Budget.WallClockSec <= 0 || agent.Budget.MaxOutputBytes <= 0 || agent.Budget.MaxEvents <= 0 {
			errs = append(errs, agentdValidationError{Code: "registry-invalid", Detail: id + " budget required"})
		}
	}
	return errs
}

func validateCapsuleRegistry(registry agentdCapsuleRegistry) []agentdValidationError {
	var errs []agentdValidationError
	errs = append(errs, agentdRequire(registry.Schema == "appleworm.tool_capsules.registry/v1", "registry-invalid", "capsule registry schema rejected")...)
	seen := map[string]bool{}
	for _, capsule := range registry.Capsules {
		if capsule.ID == "" || capsule.Owner == "" || len(capsule.Command) == 0 {
			errs = append(errs, agentdValidationError{Code: "registry-invalid", Detail: "capsule id, owner, and command required"})
		}
		if seen[capsule.ID] {
			errs = append(errs, agentdValidationError{Code: "registry-invalid", Detail: "duplicate capsule " + capsule.ID})
		}
		seen[capsule.ID] = true
		if capsule.Enabled && agentdCapsuleMutates(capsule) {
			errs = append(errs, agentdValidationError{Code: "permission-denied", Detail: capsule.ID + " mutating capsule must be disabled"})
		}
		if !agentdAllowed(capsule.Mode, "observe", "admit", "verify", "maintain") {
			errs = append(errs, agentdValidationError{Code: "registry-invalid", Detail: capsule.ID + " mode rejected"})
		}
		if len(capsule.AllowedProfiles) == 0 || len(capsule.FailureClasses) == 0 {
			errs = append(errs, agentdValidationError{Code: "registry-invalid", Detail: capsule.ID + " profiles and failure classes required"})
		}
	}
	return errs
}

func validateObservableRegistry(registry agentdObservableRegistry) []agentdValidationError {
	var errs []agentdValidationError
	errs = append(errs, agentdRequire(registry.Schema == "appleworm.agentd.observables/v1", "registry-invalid", "observable registry schema rejected")...)
	seen := map[string]bool{}
	for _, observable := range registry.Observables {
		if observable.ObservableID == "" || observable.OwnerAgentID == "" {
			errs = append(errs, agentdValidationError{Code: "orphan-observable", Detail: "observable id and owner required"})
		}
		if seen[observable.ObservableID] {
			errs = append(errs, agentdValidationError{Code: "orphan-observable", Detail: "duplicate observable " + observable.ObservableID})
		}
		seen[observable.ObservableID] = true
		if observable.Consumer.Kind == "" || observable.Consumer.Name == "" || observable.Consumer.Action == "" {
			errs = append(errs, agentdValidationError{Code: "orphan-observable", Detail: observable.ObservableID + " consumer required"})
		}
		if observable.StopRule.Type == "" || observable.StopRule.Command == "" {
			errs = append(errs, agentdValidationError{Code: "orphan-observable", Detail: observable.ObservableID + " stop rule required"})
		}
		if observable.EffectMeasure.Field == "" || observable.EffectMeasure.ExpectedDelta == "" {
			errs = append(errs, agentdValidationError{Code: "orphan-observable", Detail: observable.ObservableID + " effect measure required"})
		}
		if observable.Producer.EventType == "" && observable.Producer.ProjectionPath == "" {
			errs = append(errs, agentdValidationError{Code: "orphan-observable", Detail: observable.ObservableID + " producer required"})
		}
	}
	return errs
}

func agentdCapsuleMutates(capsule agentdCapsuleSpec) bool {
	for _, item := range capsule.Mutates {
		if strings.TrimSpace(item) != "" && strings.TrimSpace(item) != "none" {
			return true
		}
	}
	return false
}

func agentdRegistryRevision(rawParts ...[]byte) string {
	sum := sha256.New()
	for _, raw := range rawParts {
		sum.Write([]byte(fmt.Sprintf("%d\n", len(raw))))
		sum.Write(raw)
		sum.Write([]byte{'\n'})
	}
	return "sha256:" + hex.EncodeToString(sum.Sum(nil))
}

func agentdTraceQueryFromFlags(values map[string]string) (string, string, error) {
	order := []string{"lead", "task", "proposal", "demand", "capability", "handoff"}
	var kind, value string
	for _, candidate := range order {
		v := strings.TrimSpace(values[candidate])
		if v == "" {
			continue
		}
		if kind != "" {
			return "", "", fmt.Errorf("exactly one trace selector is allowed")
		}
		kind, value = candidate, v
	}
	if kind == "" {
		return "", "", fmt.Errorf("one of -lead, -task, -proposal, -demand, -capability, or -handoff is required")
	}
	return kind, value, nil
}

func agentdBuildTrace(kind, value string, events []huntlog.HuntEvent) agentdTraceResult {
	refs := make([]agentdTraceRefs, len(events))
	result := agentdTraceResult{
		Schema:          agentdTraceSchema,
		Query:           agentdTraceQuery{Kind: kind, Value: value},
		Status:          "not-found",
		Timeline:        []agentdTraceEvent{},
		Blockers:        []agentdTraceBlocker{},
		AdmissionBridge: []agentdTraceAdmissionBridge{},
		APPLEWORMRefs: agentdTraceAPPLEWORMRefs{
			FeedbackActionIDs:      []string{},
			FeedbackObservationIDs: []string{},
			LeaseKeys:              []string{},
			PackagePaths:           []string{},
			EscalationIDs:          []string{},
		},
		Errors: []agentdTraceError{},
	}
	for i, ev := range events {
		var errs []agentdTraceError
		refs[i], errs = agentdTraceRefsForEvent(ev)
		result.Errors = append(result.Errors, errs...)
	}

	traceSet := newAgentdTraceSet(kind, value)
	included := make([]bool, len(events))
	for pass := 0; pass < 6; pass++ {
		changed := false
		for i, ref := range refs {
			if included[i] || !traceSet.matches(ref) {
				continue
			}
			included[i] = true
			traceSet.add(ref)
			changed = true
		}
		if !changed {
			break
		}
	}

	seenDemand := map[string]bool{}
	seenBridge := map[string]bool{}
	for i, ev := range events {
		if !included[i] {
			continue
		}
		ref := refs[i]
		result.Timeline = append(result.Timeline, agentdTraceEvent{
			Seq:          ev.Seq,
			TS:           ev.TS,
			Type:         ev.Type,
			AgentID:      ref.AgentID,
			TaskID:       ref.TaskID,
			LeadKey:      ref.LeadKey,
			ProposalID:   ref.ProposalID,
			DemandID:     ref.DemandID,
			Domain:       ref.Domain,
			Capability:   ref.Capability,
			HandoffID:    ref.HandoffID,
			Status:       ref.Status,
			ArtifactRefs: append([]string(nil), ref.ArtifactRefs...),
			Redacted:     ref.Redacted,
		})
		if ev.Type == string(huntlog.AgentCapabilityDemand) && ref.DemandID != "" && !seenDemand[ref.DemandID] {
			seenDemand[ref.DemandID] = true
			result.Blockers = append(result.Blockers, agentdTraceCapabilityBlocker(ev))
		}
		if ev.Type == string(huntlog.AgentProposal) && ref.ProposalID != "" && !seenBridge[ref.ProposalID] {
			seenBridge[ref.ProposalID] = true
			result.AdmissionBridge = append(result.AdmissionBridge, agentdTraceProposalBridge(ev, events))
		}
	}
	if len(result.Timeline) > 0 {
		result.Status = "found"
	}
	return result
}

type agentdTraceSet struct {
	leads        map[string]bool
	tasks        map[string]bool
	proposals    map[string]bool
	demands      map[string]bool
	capabilities map[string]bool
	handoffs     map[string]bool
	cves         map[string]bool
	hypotheses   map[string]bool
}

func newAgentdTraceSet(kind, value string) agentdTraceSet {
	s := agentdTraceSet{
		leads:        map[string]bool{},
		tasks:        map[string]bool{},
		proposals:    map[string]bool{},
		demands:      map[string]bool{},
		capabilities: map[string]bool{},
		handoffs:     map[string]bool{},
		cves:         map[string]bool{},
		hypotheses:   map[string]bool{},
	}
	switch kind {
	case "lead":
		s.leads[value] = true
	case "task":
		s.tasks[value] = true
	case "proposal":
		s.proposals[value] = true
	case "demand":
		s.demands[value] = true
	case "capability":
		s.capabilities[value] = true
	case "handoff":
		s.handoffs[value] = true
	}
	return s
}

func (s agentdTraceSet) matches(ref agentdTraceRefs) bool {
	return (ref.LeadKey != "" && s.leads[ref.LeadKey]) ||
		(ref.TaskID != "" && s.tasks[ref.TaskID]) ||
		(ref.ProposalID != "" && s.proposals[ref.ProposalID]) ||
		(ref.DemandID != "" && s.demands[ref.DemandID]) ||
		(ref.Capability != "" && s.capabilities[ref.Capability]) ||
		(ref.HandoffID != "" && s.handoffs[ref.HandoffID]) ||
		(ref.CVEID != "" && s.cves[ref.CVEID]) ||
		(ref.HypothesisID != "" && s.hypotheses[ref.HypothesisID])
}

func (s agentdTraceSet) add(ref agentdTraceRefs) {
	agentdTraceSetAdd(s.leads, ref.LeadKey)
	agentdTraceSetAdd(s.tasks, ref.TaskID)
	agentdTraceSetAdd(s.proposals, ref.ProposalID)
	agentdTraceSetAdd(s.demands, ref.DemandID)
	agentdTraceSetAdd(s.capabilities, ref.Capability)
	agentdTraceSetAdd(s.handoffs, ref.HandoffID)
	agentdTraceSetAdd(s.cves, ref.CVEID)
	agentdTraceSetAdd(s.hypotheses, ref.HypothesisID)
}

func agentdTraceSetAdd(values map[string]bool, value string) {
	if strings.TrimSpace(value) != "" {
		values[strings.TrimSpace(value)] = true
	}
}

func agentdTraceRefsForEvent(ev huntlog.HuntEvent) (agentdTraceRefs, []agentdTraceError) {
	switch ev.Type {
	case string(huntlog.AgentProposal):
		var p huntlog.AgentProposalPayload
		if err := json.Unmarshal(ev.Payload, &p); err != nil {
			return agentdTraceRefs{}, []agentdTraceError{agentdTraceParseError(ev, err)}
		}
		return agentdTraceRefs{AgentID: p.AgentID, TaskID: p.TaskID, LeadKey: p.LeadKey, ProposalID: p.ProposalID, CVEID: p.CVEID, Status: "admission-pending"}, nil
	case string(huntlog.AgentCapabilityDemand):
		var p huntlog.AgentCapabilityDemandPayload
		if err := json.Unmarshal(ev.Payload, &p); err != nil {
			return agentdTraceRefs{}, []agentdTraceError{agentdTraceParseError(ev, err)}
		}
		status := "demanded"
		if p.Blocking {
			status = "blocking"
		}
		return agentdTraceRefs{AgentID: p.AgentID, TaskID: p.TaskID, LeadKey: p.LeadKey, DemandID: p.DemandID, Capability: p.Capability, CVEID: p.CVEID, Status: status}, nil
	case string(huntlog.AgentSchedulerDecision):
		var p huntlog.AgentSchedulerDecisionPayload
		if err := json.Unmarshal(ev.Payload, &p); err != nil {
			return agentdTraceRefs{}, []agentdTraceError{agentdTraceParseError(ev, err)}
		}
		return agentdTraceRefs{AgentID: p.AgentID, TaskID: p.TaskID, LeadKey: p.LeadKey, Status: p.Decision}, nil
	case string(huntlog.AgentTaskCompleted), string(huntlog.AgentTaskFailed), string(huntlog.AgentNoChange):
		var p huntlog.AgentTaskResultPayload
		if err := json.Unmarshal(ev.Payload, &p); err != nil {
			return agentdTraceRefs{}, []agentdTraceError{agentdTraceParseError(ev, err)}
		}
		return agentdTraceRefs{AgentID: p.AgentID, TaskID: p.TaskID, Status: firstSet(p.Status, strings.TrimPrefix(ev.Type, "agent/task_"))}, nil
	case string(huntlog.AgentCVEBacktest):
		var p huntlog.AgentCVEBacktestPayload
		if err := json.Unmarshal(ev.Payload, &p); err != nil {
			return agentdTraceRefs{}, []agentdTraceError{agentdTraceParseError(ev, err)}
		}
		status := "missed"
		if p.Passed {
			status = "rediscovered"
		}
		return agentdTraceRefs{AgentID: p.AgentID, TaskID: p.TaskID, ProposalID: p.ProposalID, DemandID: p.CapabilityDemand, CVEID: p.CVEID, Status: status}, nil
	case string(huntlog.AgentDomainObservation):
		var p huntlog.AgentDomainObservationPayload
		if err := json.Unmarshal(ev.Payload, &p); err != nil {
			return agentdTraceRefs{}, []agentdTraceError{agentdTraceParseError(ev, err)}
		}
		status := "nochange"
		if p.Changed {
			status = "changed"
		}
		return agentdTraceRefs{AgentID: p.AgentID, TaskID: p.TaskID, LeadKey: p.TraceKey, Domain: p.Domain, Status: status, ArtifactRefs: append([]string(nil), p.ArtifactRefs...), Redacted: len(p.ArtifactRefs) > 0}, nil
	case string(huntlog.AgentPlatformObservation):
		var p huntlog.AgentPlatformObservationPayload
		if err := json.Unmarshal(ev.Payload, &p); err != nil {
			return agentdTraceRefs{}, []agentdTraceError{agentdTraceParseError(ev, err)}
		}
		refs := agentdPlatformArtifactRefs(p)
		return agentdTraceRefs{AgentID: p.AgentID, TaskID: p.TaskID, LeadKey: firstAgentdPlatformGapLead(p.ProofGaps), Status: "platform-observation:" + p.ObserverKind, ArtifactRefs: refs, Redacted: len(refs) > 0}, nil
	case string(huntlog.CueQueued):
		var p huntlog.CueAdmissionPayload
		if err := json.Unmarshal(ev.Payload, &p); err != nil {
			return agentdTraceRefs{}, []agentdTraceError{agentdTraceParseError(ev, err)}
		}
		return agentdTraceRefs{LeadKey: firstSet(p.LeadKey, p.CueID), Status: "queued"}, nil
	case string(huntlog.CueDiscovered), string(huntlog.CueDeferred), string(huntlog.CueDead):
		var p huntlog.CuePayload
		if err := json.Unmarshal(ev.Payload, &p); err != nil {
			return agentdTraceRefs{}, []agentdTraceError{agentdTraceParseError(ev, err)}
		}
		return agentdTraceRefs{LeadKey: p.CueID, Status: strings.TrimPrefix(ev.Type, "cue/")}, nil
	case string(huntlog.ThreatModelRecorded):
		var p huntlog.ThreatModelPayload
		if err := json.Unmarshal(ev.Payload, &p); err != nil {
			return agentdTraceRefs{}, []agentdTraceError{agentdTraceParseError(ev, err)}
		}
		return agentdTraceRefs{LeadKey: p.LeadID, Status: "threat-model"}, nil
	case string(huntlog.EntryPointDiscovered):
		var p huntlog.EntryPointPayload
		if err := json.Unmarshal(ev.Payload, &p); err != nil {
			return agentdTraceRefs{}, []agentdTraceError{agentdTraceParseError(ev, err)}
		}
		return agentdTraceRefs{LeadKey: p.LeadID, Status: "entrypoint"}, nil
	case string(huntlog.ContextEnriched):
		var p huntlog.ContextEnrichmentPayload
		if err := json.Unmarshal(ev.Payload, &p); err != nil {
			return agentdTraceRefs{}, []agentdTraceError{agentdTraceParseError(ev, err)}
		}
		return agentdTraceRefs{LeadKey: p.LeadID, Status: "context"}, nil
	case string(huntlog.HypothesisGenerated):
		var p huntlog.HypothesisPayload
		if err := json.Unmarshal(ev.Payload, &p); err != nil {
			return agentdTraceRefs{}, []agentdTraceError{agentdTraceParseError(ev, err)}
		}
		return agentdTraceRefs{LeadKey: p.LeadID, HypothesisID: p.HypothesisID, Status: "hypothesis"}, nil
	case string(huntlog.HypothesisValidated):
		var p huntlog.HypothesisValidationPayload
		if err := json.Unmarshal(ev.Payload, &p); err != nil {
			return agentdTraceRefs{}, []agentdTraceError{agentdTraceParseError(ev, err)}
		}
		return agentdTraceRefs{HypothesisID: p.HypothesisID, Status: firstSet(p.Verdict, "hypothesis-validated")}, nil
	case string(huntlog.ArtifactRecorded):
		var p huntlog.ArtifactPayload
		if err := json.Unmarshal(ev.Payload, &p); err != nil {
			return agentdTraceRefs{}, []agentdTraceError{agentdTraceParseError(ev, err)}
		}
		return agentdTraceRefs{LeadKey: firstSet(p.RunID, p.ArtifactID), Status: "artifact", ArtifactRefs: []string{p.Path}, Redacted: p.Path != ""}, nil
	case string(huntlog.VerdictRecorded):
		var p huntlog.VerdictPayload
		if err := json.Unmarshal(ev.Payload, &p); err != nil {
			return agentdTraceRefs{}, []agentdTraceError{agentdTraceParseError(ev, err)}
		}
		return agentdTraceRefs{LeadKey: firstSet(p.CueID, p.Token), Status: p.Status}, nil
	default:
		return agentdGenericTraceRefs(ev)
	}
}

func agentdGenericTraceRefs(ev huntlog.HuntEvent) (agentdTraceRefs, []agentdTraceError) {
	var body map[string]any
	if len(ev.Payload) == 0 || json.Unmarshal(ev.Payload, &body) != nil {
		return agentdTraceRefs{}, nil
	}
	refs := agentdTraceRefs{
		AgentID:    agentdMapString(body, "agent_id"),
		TaskID:     agentdMapString(body, "task_id"),
		LeadKey:    firstSet(agentdMapString(body, "lead_key"), agentdMapString(body, "lead_id"), agentdMapString(body, "cue_id")),
		ProposalID: agentdMapString(body, "proposal_id"),
		DemandID:   firstSet(agentdMapString(body, "demand_id"), agentdMapString(body, "capability_demand")),
		Domain:     agentdMapString(body, "domain"),
		Capability: agentdMapString(body, "capability"),
		HandoffID:  agentdMapString(body, "handoff_id"),
		CVEID:      agentdMapString(body, "cve_id"),
		Status:     firstSet(agentdMapString(body, "status"), agentdMapString(body, "state"), agentdMapString(body, "outcome")),
	}
	if path := firstSet(agentdMapString(body, "path"), agentdMapString(body, "artifact_path")); path != "" {
		refs.ArtifactRefs = []string{path}
		refs.Redacted = true
	}
	return refs, nil
}

func agentdTraceParseError(ev huntlog.HuntEvent, err error) agentdTraceError {
	return agentdTraceError{Seq: ev.Seq, Type: ev.Type, Detail: err.Error()}
}

func agentdTraceCapabilityBlocker(ev huntlog.HuntEvent) agentdTraceBlocker {
	var p huntlog.AgentCapabilityDemandPayload
	_ = json.Unmarshal(ev.Payload, &p)
	state := "open"
	if p.Blocking {
		state = "missing"
	}
	return agentdTraceBlocker{
		Kind:               "capability",
		ID:                 firstSet(p.DemandID, p.Capability),
		State:              state,
		NextRetryCondition: firstSet(p.ExpectedArtifact, "matching resource/state available before expiry"),
		Seq:                ev.Seq,
	}
}

func agentdTraceProposalBridge(ev huntlog.HuntEvent, events []huntlog.HuntEvent) agentdTraceAdmissionBridge {
	var proposal huntlog.AgentProposalPayload
	_ = json.Unmarshal(ev.Payload, &proposal)
	bridge := agentdTraceAdmissionBridge{
		ProposalID:  proposal.ProposalID,
		TargetOwner: "research-intel admit",
		State:       "proposal-only",
	}
	for _, candidate := range events {
		switch candidate.Type {
		case string(huntlog.CueQueued):
			var p huntlog.CueAdmissionPayload
			if json.Unmarshal(candidate.Payload, &p) == nil && firstSet(p.LeadKey, p.CueID) == proposal.LeadKey {
				bridge.State = "queued"
				bridge.EvidenceRef = fmt.Sprintf("hunt_events:%d", candidate.Seq)
			}
		case string(huntlog.CueDeferred):
			var p huntlog.CuePayload
			if json.Unmarshal(candidate.Payload, &p) == nil && p.CueID == proposal.LeadKey {
				bridge.State = "held"
				bridge.EvidenceRef = fmt.Sprintf("hunt_events:%d", candidate.Seq)
			}
		case string(huntlog.CueDead):
			var p huntlog.CuePayload
			if json.Unmarshal(candidate.Payload, &p) == nil && p.CueID == proposal.LeadKey {
				bridge.State = "rejected"
				bridge.EvidenceRef = fmt.Sprintf("hunt_events:%d", candidate.Seq)
			}
		}
	}
	return bridge
}

func agentdMapString(body map[string]any, key string) string {
	value, ok := body[key]
	if !ok {
		return ""
	}
	if s, ok := value.(string); ok {
		return strings.TrimSpace(s)
	}
	return ""
}

type agentdValidateOptions struct {
	AgentID        string
	TaskID         string
	IdempotencyKey string
	RegistryRev    string
}

func agentdValidateFile(kind, path string, opts agentdValidateOptions) (agentdValidationResult, error) {
	var batch agentdResultBatch
	if err := agentdReadJSON(path, &batch); err != nil {
		return agentdValidationResult{}, err
	}
	switch strings.TrimSpace(kind) {
	case "raw":
		return agentdValidateRaw(batch, opts), nil
	case "batch":
		return agentdValidateBatch(batch, opts), nil
	default:
		return agentdValidationResult{}, fmt.Errorf("unknown kind %q", kind)
	}
}

func agentdValidateRaw(raw agentdResultBatch, opts agentdValidateOptions) agentdValidationResult {
	result := agentdBaseValidation("raw", raw)
	if raw.Schema != agentdRawResultSchema {
		result.Errors = append(result.Errors, agentdValidationError{Code: "schema-invalid", Detail: "raw result must use " + agentdRawResultSchema})
	}
	result.Errors = append(result.Errors, agentdValidateTask(raw.Task, opts)...)
	result.Errors = append(result.Errors, agentdValidateProvenance(raw.Provenance)...)
	result.Errors = append(result.Errors, agentdValidateArtifacts(raw.Task.PermissionProfile, raw.Artifacts)...)
	for _, ev := range raw.Events {
		result.Errors = append(result.Errors, agentdValidateEvent(ev, raw.Task, raw.Provenance, false)...)
	}
	if raw.TerminalEvent != nil {
		result.Errors = append(result.Errors, agentdValidateEvent(*raw.TerminalEvent, raw.Task, raw.Provenance, true)...)
	}
	result.OK = len(result.Errors) == 0
	return result
}

func agentdValidateBatch(batch agentdResultBatch, opts agentdValidateOptions) agentdValidationResult {
	result := agentdBaseValidation("batch", batch)
	result.WouldAppend = true
	if batch.Schema != agentdResultBatchSchema {
		result.Errors = append(result.Errors, agentdValidationError{Code: "schema-invalid", Detail: "batch must use " + agentdResultBatchSchema})
	}
	result.Errors = append(result.Errors, agentdValidateTask(batch.Task, opts)...)
	if opts.IdempotencyKey != "" && batch.Idempotency.Key != opts.IdempotencyKey {
		result.Errors = append(result.Errors, agentdValidationError{Code: "schema-invalid", Detail: "idempotency key flag does not match batch"})
	}
	if batch.Idempotency.Key == "" {
		result.Errors = append(result.Errors, agentdValidationError{Code: "schema-invalid", Detail: "idempotency.key required"})
	}
	if batch.Idempotency.Producer == "" {
		result.Errors = append(result.Errors, agentdValidationError{Code: "schema-invalid", Detail: "idempotency.producer required"})
	}
	result.Errors = append(result.Errors, agentdValidateProvenance(batch.Provenance)...)
	result.Errors = append(result.Errors, agentdValidateArtifacts(batch.Task.PermissionProfile, batch.Artifacts)...)
	if batch.TerminalEvent == nil {
		result.Errors = append(result.Errors, agentdValidationError{Code: "schema-invalid", Detail: "terminal_event required"})
	}
	for _, ev := range batch.Events {
		result.Errors = append(result.Errors, agentdValidateEvent(ev, batch.Task, batch.Provenance, false)...)
	}
	if batch.TerminalEvent != nil {
		result.Errors = append(result.Errors, agentdValidateEvent(*batch.TerminalEvent, batch.Task, batch.Provenance, true)...)
	}
	hash, err := agentdBatchHash(batch)
	if err != nil {
		result.Errors = append(result.Errors, agentdValidationError{Code: "schema-invalid", Detail: err.Error()})
	} else {
		result.BatchSHA256 = hash
		if batch.Idempotency.BatchSHA256 != hash {
			result.Errors = append(result.Errors, agentdValidationError{Code: "schema-invalid", Detail: "batch_sha256 mismatch"})
		}
		if batch.TerminalEvent != nil {
			var p huntlog.AgentTaskResultPayload
			if json.Unmarshal(batch.TerminalEvent.Payload, &p) == nil && p.BatchSHA256 != hash {
				result.Errors = append(result.Errors, agentdValidationError{Code: "schema-invalid", Detail: "terminal_event batch_sha256 mismatch"})
			}
		}
	}
	result.OK = len(result.Errors) == 0
	return result
}

func agentdBaseValidation(kind string, batch agentdResultBatch) agentdValidationResult {
	return agentdValidationResult{
		Schema:      agentdValidationSchema,
		Kind:        kind,
		RegistryRev: batch.Task.RegistryRev,
		Task: agentdValidationTask{
			AgentID:           batch.Task.AgentID,
			TaskID:            batch.Task.TaskID,
			PermissionProfile: batch.Task.PermissionProfile,
		},
		Errors: []agentdValidationError{},
	}
}

func agentdValidateTask(task agentdTask, opts agentdValidateOptions) []agentdValidationError {
	var errs []agentdValidationError
	required := map[string]string{
		"task.agent_id":           task.AgentID,
		"task.task_id":            task.TaskID,
		"task.mode":               task.Mode,
		"task.permission_profile": task.PermissionProfile,
		"task.registry_rev":       task.RegistryRev,
	}
	for field, value := range required {
		if strings.TrimSpace(value) == "" {
			errs = append(errs, agentdValidationError{Code: "schema-invalid", Detail: field + " required"})
		}
	}
	if opts.AgentID != "" && task.AgentID != opts.AgentID {
		errs = append(errs, agentdValidationError{Code: "schema-invalid", Detail: "agent id flag does not match task"})
	}
	if opts.TaskID != "" && task.TaskID != opts.TaskID {
		errs = append(errs, agentdValidationError{Code: "schema-invalid", Detail: "task id flag does not match task"})
	}
	if opts.RegistryRev != "" && task.RegistryRev != opts.RegistryRev {
		errs = append(errs, agentdValidationError{Code: "stale-registry", Detail: "registry revision flag does not match task"})
	}
	if !agentdAllowed(task.Mode, "observe", "dry-run", "live", "sim", "admit") {
		errs = append(errs, agentdValidationError{Code: "schema-invalid", Detail: "unknown task.mode"})
	}
	if task.Mode == "live" && os.Getenv("APPLEWORM_AGENTD_LIVE_APPEND") != "1" {
		errs = append(errs, agentdValidationError{Code: "permission-denied", Detail: "live mode append disabled"})
	}
	if !agentdAllowed(task.PermissionProfile, "readonly-local", "readonly-public-net", "analysis-model", "admit-only") {
		errs = append(errs, agentdValidationError{Code: "permission-denied", Detail: "unknown permission_profile"})
	}
	return errs
}

func agentdValidateProvenance(p huntlog.ReviewProvenance) []agentdValidationError {
	var errs []agentdValidationError
	if strings.TrimSpace(p.SourceRev) == "" || strings.TrimSpace(p.TargetBuild) == "" {
		errs = append(errs, agentdValidationError{Code: "stale-provenance", Detail: "source_rev and target_build required"})
	}
	if !strings.EqualFold(strings.TrimSpace(p.ProvenanceMode), "current") {
		errs = append(errs, agentdValidationError{Code: "stale-provenance", Detail: "provenance mode must be current"})
	}
	return errs
}

func agentdValidateArtifacts(profile string, artifacts []agentdArtifact) []agentdValidationError {
	var errs []agentdValidationError
	for _, artifact := range artifacts {
		if strings.TrimSpace(artifact.ArtifactID) == "" || strings.TrimSpace(artifact.Path) == "" {
			errs = append(errs, agentdValidationError{Code: "artifact-missing", Detail: "artifact_id and path required"})
		}
		if !strings.HasPrefix(artifact.SHA256, "sha256:") {
			errs = append(errs, agentdValidationError{Code: "artifact-missing", Detail: "artifact sha256 required"})
		}
		if !agentdAllowed(artifact.DataClass, "public", "local-sensitive", "target-sensitive") {
			errs = append(errs, agentdValidationError{Code: "schema-invalid", Detail: "unknown artifact data_class"})
		}
		if agentdArtifactSensitiveForProfile(profile, artifact.DataClass) {
			errs = append(errs, agentdValidationError{Code: "sensitive-routing", Detail: artifact.ArtifactID + " data_class not allowed for " + profile})
		}
	}
	return errs
}

func agentdEventAllowedForTask(eventType string, task agentdTask) bool {
	if agentdAllowed(eventType, string(huntlog.AgentProposal), string(huntlog.AgentCapabilityDemand), string(huntlog.AgentSchedulerDecision), string(huntlog.AgentCVEBacktest), string(huntlog.AgentDomainObservation), string(huntlog.AgentPlatformObservation), string(huntlog.AgentTaskStartedV2), string(huntlog.AgentTaskCompletedV2), string(huntlog.AgentArtifactClaimed)) {
		return true
	}
	if task.PermissionProfile == "admit-only" && agentdAllowed(task.Mode, "admit", "sim", "dry-run") {
		return agentdAllowed(eventType,
			string(huntlog.CueDiscovered),
			string(huntlog.CueQueued),
			string(huntlog.CueDeferred),
			string(huntlog.ThreatModelRecorded),
			string(huntlog.EntryPointDiscovered),
			string(huntlog.ContextEnriched),
			string(huntlog.HypothesisGenerated),
			string(huntlog.HypothesisValidated),
		)
	}
	return false
}

func agentdValidateCueAdmission(p huntlog.CueAdmissionPayload) []agentdValidationError {
	var errs []agentdValidationError
	errs = append(errs, agentdRequire(p.CueID != "" && p.LeadKey != "" && p.Component != "" && p.Boundary != "" && p.BugClass != "" && p.Method != "" && p.ExpectedArtifact != "", "schema-invalid", "cue admission missing required fields")...)
	errs = append(errs, agentdRequire(p.PassID != "" && strings.HasPrefix(p.SourceManifestSHA256, "sha256:") && p.TargetBuild != "" && p.ProgressMarker != "" && p.StopRule != "", "stale-provenance", "cue admission provenance fields required")...)
	return errs
}

func agentdValidateThreatModel(p huntlog.ThreatModelPayload) []agentdValidationError {
	var errs []agentdValidationError
	errs = append(errs, agentdRequire(p.LeadID != "" && p.Surface != "" && p.Boundary != "" && p.Victim != "" && p.AttackerInput != "" && p.ExpectedGate0Artifact != "", "schema-invalid", "threat model missing required fields")...)
	errs = append(errs, agentdValidateProvenance(p.Provenance)...)
	return errs
}

func agentdValidateEntryPoint(p huntlog.EntryPointPayload) []agentdValidationError {
	var errs []agentdValidationError
	errs = append(errs, agentdRequire(p.LeadID != "" && p.EntryPointID != "" && p.Type != "" && p.AttackerInput != "" && p.Boundary != "" && p.Victim != "", "schema-invalid", "entrypoint missing required fields")...)
	errs = append(errs, agentdRequire(p.Binary != "" || p.Function != "" || p.Selector != "" || p.Listener != "", "schema-invalid", "entrypoint requires concrete binary/function/selector/listener")...)
	errs = append(errs, agentdValidateProvenance(p.Provenance)...)
	return errs
}

func agentdValidateContextEnrichment(p huntlog.ContextEnrichmentPayload) []agentdValidationError {
	var errs []agentdValidationError
	errs = append(errs, agentdRequire(p.LeadID != "" && p.EntryPointID != "" && p.PrivilegeBoundary != "", "schema-invalid", "context enrichment missing required fields")...)
	errs = append(errs, agentdRequire(len(p.CallerChain) > 0 && len(p.SinkCandidates) > 0 && len(p.DisasmAnchors) > 0, "schema-invalid", "context enrichment requires caller chain, sink candidate, and disasm anchor")...)
	errs = append(errs, agentdValidateProvenance(p.Provenance)...)
	return errs
}

func agentdValidateHypothesis(p huntlog.HypothesisPayload) []agentdValidationError {
	var errs []agentdValidationError
	errs = append(errs, agentdRequire(p.LeadID != "" && p.HypothesisID != "" && p.BugClass != "" && p.CheapFilter != "" && p.Oracle != "" && p.ExpectedArtifact != "", "schema-invalid", "hypothesis missing required fields")...)
	errs = append(errs, agentdRequire(len(p.TrustedFields) > 0 || p.Sink != "" || p.PrimitiveClass != "", "schema-invalid", "hypothesis requires trusted field, sink, or primitive class")...)
	errs = append(errs, agentdValidateProvenance(p.Provenance)...)
	return errs
}

func agentdValidateHypothesisValidation(p huntlog.HypothesisValidationPayload) []agentdValidationError {
	var errs []agentdValidationError
	errs = append(errs, agentdRequire(p.HypothesisID != "" && p.ValidatorRole != "" && p.Verdict != "", "schema-invalid", "hypothesis validation missing required fields")...)
	errs = append(errs, agentdRequire(agentdIndependentValidatorRole(p.ValidatorRole), "permission-denied", "hypothesis validation requires independent checker role")...)
	if p.AdmitsVerification {
		errs = append(errs, agentdRequire(len(p.EvidenceRefs) > 0, "schema-invalid", "verification admission requires evidence refs")...)
	}
	errs = append(errs, agentdRequire(!p.Gate0Ready, "permission-denied", "agentd review-lane validation cannot mark Gate-0 ready")...)
	errs = append(errs, agentdValidateProvenance(p.Provenance)...)
	return errs
}

func agentdIndependentValidatorRole(role string) bool {
	switch strings.ToLower(strings.TrimSpace(role)) {
	case "", "maker", "researcher", "generator", "worker":
		return false
	default:
		return true
	}
}

func agentdValidateEvent(ev agentdEvent, task agentdTask, prov huntlog.ReviewProvenance, terminal bool) []agentdValidationError {
	var errs []agentdValidationError
	if ev.Seq != nil || ev.TS != nil || ev.Unix != nil {
		errs = append(errs, agentdValidationError{Code: "top-level-seq-forbidden", Detail: ev.Type + " supplied seq/ts/unix"})
	}
	if strings.TrimSpace(ev.Type) == "" || len(ev.Payload) == 0 {
		errs = append(errs, agentdValidationError{Code: "schema-invalid", Detail: "event type and payload required"})
		return errs
	}
	if terminal && !agentdAllowed(ev.Type, string(huntlog.AgentTaskCompleted), string(huntlog.AgentTaskFailed), string(huntlog.AgentNoChange)) {
		return append(errs, agentdValidationError{Code: "schema-invalid", Detail: "terminal_event type rejected"})
	}
	if !terminal && !agentdEventAllowedForTask(ev.Type, task) {
		return append(errs, agentdValidationError{Code: "permission-denied", Detail: "event type outside agentd write scope: " + ev.Type})
	}
	switch ev.Type {
	case string(huntlog.AgentProposal):
		var p huntlog.AgentProposalPayload
		if err := json.Unmarshal(ev.Payload, &p); err != nil {
			return append(errs, agentdValidationError{Code: "schema-invalid", Detail: err.Error()})
		}
		errs = append(errs, agentdRequire(p.Schema == agentdProposalSchema, "schema-invalid", "proposal schema rejected")...)
		errs = append(errs, agentdRequire(p.ProposalID != "" && p.Kind != "" && p.LeadKey != "" && p.Boundary != "" && p.Victim != "" && p.CheapFilter != "" && p.Oracle != "" && p.ExpectedArtifact != "", "schema-invalid", "proposal missing required fields")...)
		errs = append(errs, agentdRequire(p.AgentID == task.AgentID && p.TaskID == task.TaskID, "schema-invalid", "proposal task identity mismatch")...)
		errs = append(errs, agentdValidateProvenance(p.Provenance)...)
	case string(huntlog.AgentCapabilityDemand):
		var p huntlog.AgentCapabilityDemandPayload
		if err := json.Unmarshal(ev.Payload, &p); err != nil {
			return append(errs, agentdValidationError{Code: "schema-invalid", Detail: err.Error()})
		}
		errs = append(errs, agentdRequire(p.Schema == agentdCapabilitySchema, "schema-invalid", "capability demand schema rejected")...)
		errs = append(errs, agentdRequire(p.DemandID != "" && p.Capability != "" && p.NeededFor != "", "schema-invalid", "capability demand missing required fields")...)
		errs = append(errs, agentdRequire(p.AgentID == task.AgentID && p.TaskID == task.TaskID, "schema-invalid", "capability demand task identity mismatch")...)
		errs = append(errs, agentdValidateProvenance(p.Provenance)...)
	case string(huntlog.AgentSchedulerDecision):
		var p huntlog.AgentSchedulerDecisionPayload
		if err := json.Unmarshal(ev.Payload, &p); err != nil {
			return append(errs, agentdValidationError{Code: "schema-invalid", Detail: err.Error()})
		}
		errs = append(errs, agentdRequire(p.Schema == agentdSchedulerSchema && p.Decision != "", "schema-invalid", "scheduler decision missing fields")...)
		errs = append(errs, agentdValidateProvenance(p.Provenance)...)
	case string(huntlog.AgentCVEBacktest):
		var p huntlog.AgentCVEBacktestPayload
		if err := json.Unmarshal(ev.Payload, &p); err != nil {
			return append(errs, agentdValidationError{Code: "schema-invalid", Detail: err.Error()})
		}
		errs = append(errs, agentdRequire(p.Schema == agentdCVEBacktestResultSchema, "schema-invalid", "cve backtest schema rejected")...)
		errs = append(errs, agentdRequire(p.CaseID != "" && p.CVEID != "" && p.ExpectedAction != "" && p.ObservedAction != "", "schema-invalid", "cve backtest missing fields")...)
		errs = append(errs, agentdRequire(p.AgentID == task.AgentID && p.TaskID == task.TaskID, "schema-invalid", "cve backtest task identity mismatch")...)
	case string(huntlog.AgentDomainObservation):
		var p huntlog.AgentDomainObservationPayload
		if err := json.Unmarshal(ev.Payload, &p); err != nil {
			return append(errs, agentdValidationError{Code: "schema-invalid", Detail: err.Error()})
		}
		errs = append(errs, agentdRequire(p.Schema == agentdDomainObservationSchema, "schema-invalid", "domain observation schema rejected")...)
		errs = append(errs, agentdRequire(agentdAllowed(p.Domain, "packages", "escalation", "resources", "providers", "coverage", "audits"), "schema-invalid", "domain observation domain rejected")...)
		errs = append(errs, agentdRequire(p.Source != "" && strings.HasPrefix(p.SourceSHA256, "sha256:") && p.ProgressMarker != "", "schema-invalid", "domain observation source hash progress marker required")...)
		errs = append(errs, agentdRequire(p.AgentID == task.AgentID && p.TaskID == task.TaskID, "schema-invalid", "domain observation task identity mismatch")...)
		errs = append(errs, agentdValidateProvenance(p.Provenance)...)
	case string(huntlog.AgentPlatformObservation):
		var p huntlog.AgentPlatformObservationPayload
		if err := json.Unmarshal(ev.Payload, &p); err != nil {
			return append(errs, agentdValidationError{Code: "schema-invalid", Detail: err.Error()})
		}
		errs = append(errs, agentdRequire(p.Schema == agentdPlatformObservationSchema, "schema-invalid", "platform observation schema rejected")...)
		errs = append(errs, agentdRequire(p.ObserverKind != "" && p.Source != "" && strings.HasPrefix(p.SourceSHA256, "sha256:") && p.ProgressMarker != "", "schema-invalid", "platform observation source hash progress marker required")...)
		errs = append(errs, agentdRequire(p.AgentID == task.AgentID && p.TaskID == task.TaskID, "schema-invalid", "platform observation task identity mismatch")...)
		errs = append(errs, agentdValidatePlatformObservation(p)...)
		errs = append(errs, agentdValidateProvenance(p.Provenance)...)
	case string(huntlog.CueDiscovered):
		var p huntlog.CuePayload
		if err := json.Unmarshal(ev.Payload, &p); err != nil {
			return append(errs, agentdValidationError{Code: "schema-invalid", Detail: err.Error()})
		}
		errs = append(errs, agentdRequire(p.CueID != "" && p.Surface != "", "schema-invalid", "cue discovered missing required fields")...)
	case string(huntlog.CueQueued):
		var p huntlog.CueAdmissionPayload
		if err := json.Unmarshal(ev.Payload, &p); err != nil {
			return append(errs, agentdValidationError{Code: "schema-invalid", Detail: err.Error()})
		}
		errs = append(errs, agentdValidateCueAdmission(p)...)
	case string(huntlog.CueDeferred):
		var p huntlog.CuePayload
		if err := json.Unmarshal(ev.Payload, &p); err != nil {
			return append(errs, agentdValidationError{Code: "schema-invalid", Detail: err.Error()})
		}
		errs = append(errs, agentdRequire(p.CueID != "" && p.Reason != "", "schema-invalid", "cue deferred missing required fields")...)
	case string(huntlog.ThreatModelRecorded):
		var p huntlog.ThreatModelPayload
		if err := json.Unmarshal(ev.Payload, &p); err != nil {
			return append(errs, agentdValidationError{Code: "schema-invalid", Detail: err.Error()})
		}
		errs = append(errs, agentdValidateThreatModel(p)...)
	case string(huntlog.EntryPointDiscovered):
		var p huntlog.EntryPointPayload
		if err := json.Unmarshal(ev.Payload, &p); err != nil {
			return append(errs, agentdValidationError{Code: "schema-invalid", Detail: err.Error()})
		}
		errs = append(errs, agentdValidateEntryPoint(p)...)
	case string(huntlog.ContextEnriched):
		var p huntlog.ContextEnrichmentPayload
		if err := json.Unmarshal(ev.Payload, &p); err != nil {
			return append(errs, agentdValidationError{Code: "schema-invalid", Detail: err.Error()})
		}
		errs = append(errs, agentdValidateContextEnrichment(p)...)
	case string(huntlog.HypothesisGenerated):
		var p huntlog.HypothesisPayload
		if err := json.Unmarshal(ev.Payload, &p); err != nil {
			return append(errs, agentdValidationError{Code: "schema-invalid", Detail: err.Error()})
		}
		errs = append(errs, agentdValidateHypothesis(p)...)
	case string(huntlog.HypothesisValidated):
		var p huntlog.HypothesisValidationPayload
		if err := json.Unmarshal(ev.Payload, &p); err != nil {
			return append(errs, agentdValidationError{Code: "schema-invalid", Detail: err.Error()})
		}
		errs = append(errs, agentdValidateHypothesisValidation(p)...)
	case string(huntlog.AgentTaskCompleted), string(huntlog.AgentTaskFailed), string(huntlog.AgentNoChange):
		var p huntlog.AgentTaskResultPayload
		if err := json.Unmarshal(ev.Payload, &p); err != nil {
			return append(errs, agentdValidationError{Code: "schema-invalid", Detail: err.Error()})
		}
		errs = append(errs, agentdRequire(p.Schema == agentdTaskResultSchema && p.TaskID == task.TaskID && p.AgentID == task.AgentID, "schema-invalid", "task result identity mismatch")...)
	}
	_ = prov
	return errs
}

func agentdRequire(ok bool, code, detail string) []agentdValidationError {
	if ok {
		return nil
	}
	return []agentdValidationError{{Code: code, Detail: detail}}
}

func agentdSetTerminalPayload(batch *agentdResultBatch, hash string) error {
	if batch.TerminalEvent == nil {
		return fmt.Errorf("terminal_event required")
	}
	status := "completed"
	switch batch.TerminalEvent.Type {
	case string(huntlog.AgentTaskFailed):
		status = "failed"
	case string(huntlog.AgentNoChange):
		status = "nochange"
	case string(huntlog.AgentTaskCompleted):
		status = "completed"
	default:
		return fmt.Errorf("terminal_event type rejected: %s", batch.TerminalEvent.Type)
	}
	payload := huntlog.AgentTaskResultPayload{
		Schema:         agentdTaskResultSchema,
		TaskID:         batch.Task.TaskID,
		AgentID:        batch.Task.AgentID,
		Status:         status,
		EventsEmitted:  len(batch.Events),
		IdempotencyKey: batch.Idempotency.Key,
		BatchSHA256:    hash,
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	batch.TerminalEvent.Payload = raw
	return nil
}

func agentdBatchHash(batch agentdResultBatch) (string, error) {
	copyBatch := batch
	copyBatch.Idempotency.BatchSHA256 = ""
	if batch.TerminalEvent != nil {
		terminal := *batch.TerminalEvent
		copyBatch.TerminalEvent = &terminal
		if err := agentdSetTerminalPayload(&copyBatch, ""); err != nil {
			return "", err
		}
	}
	raw, err := json.Marshal(copyBatch)
	if err != nil {
		return "", err
	}
	var canonical any
	if err := json.Unmarshal(raw, &canonical); err != nil {
		return "", err
	}
	raw, err = json.Marshal(canonical)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

func agentdHuntEvents(batch agentdResultBatch) []huntlog.HuntEvent {
	out := make([]huntlog.HuntEvent, 0, len(batch.Events)+1)
	for _, ev := range batch.Events {
		out = append(out, huntlog.HuntEvent{Type: ev.Type, Payload: ev.Payload})
	}
	if batch.TerminalEvent != nil {
		out = append(out, huntlog.HuntEvent{Type: batch.TerminalEvent.Type, Payload: batch.TerminalEvent.Payload})
	}
	return out
}

func agentdFindIdempotency(events []huntlog.HuntEvent, key, hash string) (bool, bool) {
	for _, ev := range events {
		if !agentdAllowed(ev.Type, string(huntlog.AgentTaskCompleted), string(huntlog.AgentTaskFailed), string(huntlog.AgentNoChange)) {
			continue
		}
		var p huntlog.AgentTaskResultPayload
		if json.Unmarshal(ev.Payload, &p) != nil {
			continue
		}
		if p.IdempotencyKey != key {
			continue
		}
		if p.BatchSHA256 == hash {
			return true, false
		}
		return false, true
	}
	return false, false
}

func agentdCVEBacktestEvents(fixture agentdCVEBacktestInput, agentID, taskID string, prov huntlog.ReviewProvenance) []agentdEvent {
	var events []agentdEvent
	for _, tc := range fixture.Cases {
		passed := agentdSignalsCover(tc.RequiredSignals, tc.ObservedSignals)
		observedAction := "miss"
		if passed {
			observedAction = strings.TrimSpace(tc.ExpectedAction)
		}
		proposalID := ""
		demandID := ""
		if passed && agentdAllowed(tc.ExpectedAction, "proposal", "cue", "miss-review") {
			proposalID = "proposal:" + strings.TrimSpace(agentID) + ":" + strings.TrimSpace(tc.CVEID)
		}
		if passed && agentdAllowed(tc.ExpectedAction, "capability-demand", "demand") {
			demandID = "demand:" + strings.TrimSpace(agentID) + ":" + strings.TrimSpace(tc.CVEID) + ":" + strings.TrimSpace(tc.Capability)
		}
		backtest := huntlog.AgentCVEBacktestPayload{
			Schema:           agentdCVEBacktestResultSchema,
			CaseID:           firstSet(tc.CaseID, tc.CVEID),
			CVEID:            tc.CVEID,
			AgentID:          agentID,
			TaskID:           taskID,
			Product:          tc.Product,
			Component:        tc.Component,
			BugClass:         tc.BugClass,
			ExpectedAction:   tc.ExpectedAction,
			ObservedAction:   observedAction,
			Passed:           passed,
			RequiredSignals:  append([]string(nil), tc.RequiredSignals...),
			ObservedSignals:  append([]string(nil), tc.ObservedSignals...),
			ProposalID:       proposalID,
			CapabilityDemand: demandID,
			NextAction:       tc.NextAction,
			Provenance:       prov,
		}
		if !passed {
			backtest.MissClass = "missing-required-signal"
		}
		events = append(events, agentdTypedEvent(string(huntlog.AgentCVEBacktest), backtest))
		if proposalID != "" {
			proposal := huntlog.AgentProposalPayload{
				Schema:           agentdProposalSchema,
				ProposalID:       proposalID,
				AgentID:          agentID,
				TaskID:           taskID,
				Kind:             "cue",
				LeadKey:          firstSet(tc.LeadKey, "apple-cve-miss-review-"+strings.ToLower(tc.CVEID)),
				CVEID:            tc.CVEID,
				Product:          tc.Product,
				Component:        tc.Component,
				BugClass:         tc.BugClass,
				Method:           tc.Method,
				Boundary:         firstSet(tc.Boundary, "Apple-owned component named by advisory"),
				Victim:           firstSet(tc.Victim, "HOLD until mapped to distinct victim"),
				CheapFilter:      "known-CVE backtest required signals matched typed features",
				Oracle:           "agentd cve-backtest fixture plus appleworm-mem agentd validate-result",
				ExpectedArtifact: "cue/queued or explicit miss-review hold",
				ProgressMarker:   "cve-backtest:" + tc.CVEID,
				Priority:         tc.Priority,
				Provenance:       prov,
			}
			events = append(events, agentdTypedEvent(string(huntlog.AgentProposal), proposal))
		}
		if demandID != "" {
			demand := huntlog.AgentCapabilityDemandPayload{
				Schema:           agentdCapabilitySchema,
				DemandID:         demandID,
				AgentID:          agentID,
				TaskID:           taskID,
				Capability:       tc.Capability,
				NeededFor:        "known-cve-rediscovery",
				LeadKey:          firstSet(tc.LeadKey, "apple-cve-miss-review-"+strings.ToLower(tc.CVEID)),
				CVEID:            tc.CVEID,
				TargetBuild:      fixture.TargetBuild,
				Blocking:         true,
				Reason:           "known CVE replay requires missing capability",
				ProgressMarker:   "capability-demand:" + tc.CVEID,
				ExpectedArtifact: "capability available or parked demand retained",
				Provenance:       prov,
			}
			events = append(events, agentdTypedEvent(string(huntlog.AgentCapabilityDemand), demand))
		}
	}
	return events
}

func agentdFindParityCase(fixture agentdParityFixtureInput, domain, agentID string) (agentdParityFixtureCase, bool) {
	domain = strings.TrimSpace(domain)
	agentID = strings.TrimSpace(agentID)
	for _, tc := range fixture.Domains {
		if strings.TrimSpace(tc.Domain) != domain {
			continue
		}
		if agentID != "" && strings.TrimSpace(tc.AgentID) != agentID {
			continue
		}
		return tc, true
	}
	return agentdParityFixtureCase{}, false
}

func agentdParityFixtureEvents(tc agentdParityFixtureCase, agentID, taskID string, prov huntlog.ReviewProvenance) []agentdEvent {
	domainProv := prov
	if strings.TrimSpace(tc.Provenance.SourceRev) != "" || strings.TrimSpace(tc.Provenance.TargetBuild) != "" {
		domainProv = tc.Provenance
	}
	observation := huntlog.AgentDomainObservationPayload{
		Schema:           agentdDomainObservationSchema,
		Domain:           strings.TrimSpace(tc.Domain),
		AgentID:          strings.TrimSpace(agentID),
		TaskID:           strings.TrimSpace(taskID),
		Source:           strings.TrimSpace(tc.Source),
		SourceKind:       strings.TrimSpace(tc.SourceKind),
		SourceSHA256:     strings.TrimSpace(tc.SourceSHA256),
		Command:          strings.TrimSpace(tc.Command),
		ExitCode:         tc.ExitCode,
		Present:          tc.Present,
		Changed:          tc.Changed,
		Counters:         agentdCopyCounters(tc.Counters),
		MissingReason:    strings.TrimSpace(tc.MissingReason),
		ProgressMarker:   strings.TrimSpace(tc.ProgressMarker),
		TraceKey:         strings.TrimSpace(tc.TraceKey),
		ArtifactRefs:     append([]string(nil), tc.ArtifactRefs...),
		ExpectedArtifact: strings.TrimSpace(tc.ExpectedArtifact),
		Provenance:       domainProv,
	}
	events := []agentdEvent{agentdTypedEvent(string(huntlog.AgentDomainObservation), observation)}
	if strings.TrimSpace(tc.Capability) != "" {
		demand := huntlog.AgentCapabilityDemandPayload{
			Schema:           agentdCapabilitySchema,
			DemandID:         fmt.Sprintf("demand:%s:%s:%s", agentID, tc.Domain, tc.Capability),
			AgentID:          agentID,
			TaskID:           taskID,
			Capability:       strings.TrimSpace(tc.Capability),
			NeededFor:        firstSet(tc.NeededFor, "domain-parity"),
			LeadKey:          strings.TrimSpace(tc.LeadKey),
			TargetBuild:      domainProv.TargetBuild,
			Blocking:         true,
			Reason:           firstSet(tc.MissingReason, "parity observer requires missing capability"),
			ProgressMarker:   "parity-capability:" + strings.TrimSpace(tc.Domain),
			ExpectedArtifact: firstSet(tc.ExpectedArtifact, "matching resource/state row"),
			Provenance:       domainProv,
		}
		events = append(events, agentdTypedEvent(string(huntlog.AgentCapabilityDemand), demand))
	}
	return events
}

func agentdFindPlatformCase(fixture agentdPlatformFixtureInput, observer, agentID string) (agentdPlatformFixtureCase, bool) {
	observer = strings.TrimSpace(observer)
	agentID = strings.TrimSpace(agentID)
	for _, tc := range fixture.Observers {
		if strings.TrimSpace(tc.ObserverKind) != observer {
			continue
		}
		if agentID != "" && strings.TrimSpace(tc.AgentID) != agentID {
			continue
		}
		return tc, true
	}
	return agentdPlatformFixtureCase{}, false
}

func agentdPlatformFixtureEvents(tc agentdPlatformFixtureCase, agentID, taskID string, prov huntlog.ReviewProvenance) []agentdEvent {
	platformProv := prov
	if strings.TrimSpace(tc.Provenance.SourceRev) != "" || strings.TrimSpace(tc.Provenance.TargetBuild) != "" {
		platformProv = tc.Provenance
	}
	observation := huntlog.AgentPlatformObservationPayload{
		Schema:         agentdPlatformObservationSchema,
		AgentID:        strings.TrimSpace(agentID),
		TaskID:         strings.TrimSpace(taskID),
		ObserverKind:   strings.TrimSpace(tc.ObserverKind),
		Source:         strings.TrimSpace(tc.Source),
		SourceSHA256:   strings.TrimSpace(tc.SourceSHA256),
		ProgressMarker: strings.TrimSpace(tc.ProgressMarker),
		Summaries:      append([]huntlog.AgentPlatformSummary(nil), tc.Summaries...),
		Artifacts:      append([]huntlog.AgentPlatformArtifact(nil), tc.Artifacts...),
		ExecutionLanes: append([]huntlog.AgentPlatformExecutionLane(nil), tc.ExecutionLanes...),
		ProofGaps:      append([]huntlog.AgentPlatformProofGap(nil), tc.ProofGaps...),
		Provenance:     platformProv,
	}
	events := []agentdEvent{agentdTypedEvent(string(huntlog.AgentPlatformObservation), observation)}
	seenDemands := map[string]bool{}
	for _, gap := range tc.ProofGaps {
		capability := strings.TrimSpace(gap.CapabilityKey)
		state := strings.ToLower(strings.TrimSpace(gap.State))
		if capability == "" || !agentdAllowed(state, "missing", "blocked") {
			continue
		}
		demandID := fmt.Sprintf("demand:%s:platform:%s:%s", agentID, strings.TrimSpace(gap.Platform), capability)
		if seenDemands[demandID] {
			continue
		}
		seenDemands[demandID] = true
		demand := huntlog.AgentCapabilityDemandPayload{
			Schema:           agentdCapabilitySchema,
			DemandID:         demandID,
			AgentID:          agentID,
			TaskID:           taskID,
			Capability:       capability,
			NeededFor:        firstSet("platform-proof-lane:"+strings.TrimSpace(gap.Platform)+":"+strings.TrimSpace(gap.RequiredLane), "platform-proof-lane"),
			LeadKey:          strings.TrimSpace(gap.LeadKey),
			TargetBuild:      platformProv.TargetBuild,
			Blocking:         true,
			Reason:           firstSet(strings.TrimSpace(gap.Reason), "platform proof lane requires missing capability"),
			ProgressMarker:   "platform-capability:" + strings.TrimSpace(gap.Platform) + ":" + capability,
			ExpectedArtifact: firstSet(strings.TrimSpace(gap.EvidenceRef), "matching resource/state row for "+capability),
			Provenance:       platformProv,
		}
		events = append(events, agentdTypedEvent(string(huntlog.AgentCapabilityDemand), demand))
	}
	return events
}

func agentdValidatePlatformObservation(p huntlog.AgentPlatformObservationPayload) []agentdValidationError {
	var errs []agentdValidationError
	totalRows := len(p.Summaries) + len(p.Artifacts) + len(p.ExecutionLanes) + len(p.ProofGaps)
	errs = append(errs, agentdRequire(totalRows > 0, "schema-invalid", "platform observation must carry at least one row")...)
	for _, summary := range p.Summaries {
		errs = append(errs, agentdRequire(agentdAllowed(summary.Platform, "macos", "ios", "ipados"), "schema-invalid", "platform summary platform rejected")...)
		errs = append(errs, agentdRequire(summary.State != "", "schema-invalid", "platform summary state required")...)
	}
	for _, artifact := range p.Artifacts {
		errs = append(errs, agentdRequire(artifact.ArtifactID != "" && artifact.Kind != "" && agentdAllowed(artifact.Platform, "macos", "ios", "ipados") && artifact.State != "", "schema-invalid", "platform artifact missing required fields")...)
		if strings.TrimSpace(artifact.SHA256) != "" {
			errs = append(errs, agentdRequire(strings.HasPrefix(artifact.SHA256, "sha256:"), "schema-invalid", "platform artifact sha256 rejected")...)
		}
		if strings.EqualFold(strings.TrimSpace(artifact.State), "present") {
			errs = append(errs, agentdRequire(artifact.Product != "" && artifact.Build != "" && artifact.Path != "" && strings.HasPrefix(artifact.SHA256, "sha256:") && artifact.ToolRev != "", "schema-invalid", "present platform artifact requires product/build/path/sha256/tool_rev")...)
		}
	}
	for _, lane := range p.ExecutionLanes {
		errs = append(errs, agentdRequire(lane.LaneID != "" && lane.Lane != "" && agentdAllowed(lane.Platform, "macos", "ios", "ipados") && lane.State != "", "schema-invalid", "platform execution lane missing required fields")...)
		if strings.EqualFold(strings.TrimSpace(lane.State), "available") {
			errs = append(errs, agentdRequire(lane.ResourceKey != "" && lane.EvidenceRef != "", "schema-invalid", "available platform execution lane requires resource_key and evidence_ref")...)
		}
	}
	for _, gap := range p.ProofGaps {
		errs = append(errs, agentdRequire(agentdAllowed(gap.Platform, "macos", "ios", "ipados") && gap.RequiredLane != "" && gap.State != "" && gap.Reason != "", "schema-invalid", "platform proof gap missing required fields")...)
		if agentdAllowed(strings.ToLower(strings.TrimSpace(gap.State)), "missing", "blocked") {
			errs = append(errs, agentdRequire(gap.CapabilityKey != "", "schema-invalid", "missing platform proof gap requires capability_key")...)
		}
	}
	return errs
}

func agentdPlatformArtifactRefs(p huntlog.AgentPlatformObservationPayload) []string {
	refs := make([]string, 0, len(p.Artifacts)+len(p.ExecutionLanes)+len(p.ProofGaps))
	for _, artifact := range p.Artifacts {
		refs = appendIfNotEmpty(refs, firstSet(artifact.Path, artifact.EvidenceRef))
	}
	for _, lane := range p.ExecutionLanes {
		refs = appendIfNotEmpty(refs, lane.EvidenceRef)
	}
	for _, gap := range p.ProofGaps {
		refs = appendIfNotEmpty(refs, gap.EvidenceRef)
	}
	return refs
}

func firstAgentdPlatformGapLead(gaps []huntlog.AgentPlatformProofGap) string {
	for _, gap := range gaps {
		if strings.TrimSpace(gap.LeadKey) != "" {
			return strings.TrimSpace(gap.LeadKey)
		}
	}
	return ""
}

func appendIfNotEmpty(items []string, value string) []string {
	value = strings.TrimSpace(value)
	if value == "" {
		return items
	}
	return append(items, value)
}

func agentdFindReviewCase(fixture agentdReviewFixtureInput, caseID, agentID string) (agentdReviewFixtureCase, bool) {
	caseID = strings.TrimSpace(caseID)
	agentID = strings.TrimSpace(agentID)
	for _, tc := range fixture.Cases {
		if strings.TrimSpace(tc.CaseID) != caseID {
			continue
		}
		if agentID != "" && strings.TrimSpace(tc.AgentID) != agentID {
			continue
		}
		return tc, true
	}
	return agentdReviewFixtureCase{}, false
}

func agentdReviewFixtureEvents(tc agentdReviewFixtureCase, agentID, taskID string, prov huntlog.ReviewProvenance) []agentdEvent {
	reviewProv := prov
	if strings.TrimSpace(tc.Provenance.SourceRev) != "" || strings.TrimSpace(tc.Provenance.TargetBuild) != "" {
		reviewProv = tc.Provenance
	}
	leadKey := firstSet(tc.LeadKey, tc.CueID, "agentd-review-"+strings.TrimSpace(tc.CaseID))
	cueID := firstSet(tc.CueID, leadKey)
	proposalID := firstSet(tc.ProposalID, "proposal:"+agentID+":"+leadKey)
	proposal := huntlog.AgentProposalPayload{
		Schema:           agentdProposalSchema,
		ProposalID:       proposalID,
		AgentID:          agentID,
		TaskID:           taskID,
		Kind:             "cue",
		LeadKey:          leadKey,
		Product:          tc.Product,
		Component:        tc.Component,
		BugClass:         tc.BugClass,
		Method:           tc.Method,
		Boundary:         tc.Boundary,
		Victim:           tc.Victim,
		CheapFilter:      tc.CheapFilter,
		Oracle:           tc.Oracle,
		ExpectedArtifact: firstSet(tc.ExpectedGate0Artifact, tc.RequiredNextAction, "review-lane packet chain"),
		ProgressMarker:   "review-fixture:" + strings.TrimSpace(tc.CaseID),
		Priority:         tc.Priority,
		Provenance:       reviewProv,
	}
	events := []agentdEvent{agentdTypedEvent(string(huntlog.AgentProposal), proposal)}
	if !agentdReviewCaseAdmits(tc, reviewProv) {
		decision := huntlog.AgentSchedulerDecisionPayload{
			Schema:         agentdSchedulerSchema,
			AgentID:        agentID,
			TaskID:         taskID,
			Decision:       "held",
			Reason:         firstSet(tc.HoldReason, "proposal held by admit-only review gate"),
			LeadKey:        leadKey,
			ProgressMarker: "review-fixture-held:" + strings.TrimSpace(tc.CaseID),
			Provenance:     reviewProv,
		}
		return append(events, agentdTypedEvent(string(huntlog.AgentSchedulerDecision), decision))
	}
	events = append(events,
		agentdTypedEvent(string(huntlog.CueDiscovered), huntlog.CuePayload{
			CueID:   cueID,
			Surface: tc.Surface,
			Reason:  "agentd admit-only review fixture",
			Tags:    []string{"agentd-review-lane", strings.TrimSpace(tc.BugClass)},
			Build:   reviewProv.TargetBuild,
		}),
		agentdTypedEvent(string(huntlog.CueQueued), huntlog.CueAdmissionPayload{
			CueID:                cueID,
			LeadKey:              leadKey,
			Priority:             tc.Priority,
			Component:            firstSet(tc.Component, tc.Surface),
			Boundary:             tc.Boundary,
			BugClass:             tc.BugClass,
			Method:               tc.Method,
			ExpectedArtifact:     firstSet(tc.ExpectedGate0Artifact, "review-lane packet chain; Gate-0 artifact still required"),
			SourceIDs:            []string{proposalID},
			PassID:               taskID,
			SourceManifestSHA256: firstSet(reviewProv.InputSHA256, reviewProv.ArtifactSHA256),
			TargetBuild:          reviewProv.TargetBuild,
			ProgressMarker:       "review-admitted:" + leadKey,
			StopRule:             "complete review-lane packets admit verification only; Gate-0 artifact required later",
		}),
		agentdTypedEvent(string(huntlog.ThreatModelRecorded), huntlog.ThreatModelPayload{
			LeadID:                leadKey,
			Surface:               tc.Surface,
			Boundary:              tc.Boundary,
			Victim:                tc.Victim,
			AttackerInput:         tc.AttackerInput,
			EntryPoints:           []string{tc.EntryPointID},
			ExpectedGate0Artifact: tc.ExpectedGate0Artifact,
			Provenance:            reviewProv,
		}),
		agentdTypedEvent(string(huntlog.EntryPointDiscovered), huntlog.EntryPointPayload{
			LeadID:        leadKey,
			EntryPointID:  tc.EntryPointID,
			Surface:       tc.Surface,
			Type:          tc.EntryPointType,
			Binary:        tc.Binary,
			Function:      tc.Function,
			Selector:      tc.Selector,
			Listener:      tc.Listener,
			AttackerInput: tc.AttackerInput,
			Boundary:      tc.Boundary,
			Victim:        tc.Victim,
			Provenance:    reviewProv,
		}),
		agentdTypedEvent(string(huntlog.ContextEnriched), huntlog.ContextEnrichmentPayload{
			LeadID:            leadKey,
			EntryPointID:      tc.EntryPointID,
			CallerChain:       append([]string(nil), tc.CallerChain...),
			SinkCandidates:    append([]string(nil), tc.SinkCandidates...),
			Sanitizers:        append([]string(nil), tc.Sanitizers...),
			PrivilegeBoundary: tc.Boundary,
			DisasmAnchors:     append([]huntlog.DisasmAnchor(nil), tc.DisasmAnchors...),
			Skills:            []string{"agentd-review-fixture"},
			Provenance:        reviewProv,
		}),
		agentdTypedEvent(string(huntlog.HypothesisGenerated), huntlog.HypothesisPayload{
			LeadID:           leadKey,
			EntryPointID:     tc.EntryPointID,
			HypothesisID:     tc.HypothesisID,
			BugClass:         tc.BugClass,
			PrimitiveClass:   tc.PrimitiveClass,
			TrustedFields:    append([]huntlog.TrustedField(nil), tc.TrustedFields...),
			Sink:             tc.Sink,
			Boundary:         tc.Boundary,
			Victim:           tc.Victim,
			CheapFilter:      tc.CheapFilter,
			Oracle:           tc.Oracle,
			ExpectedArtifact: tc.ExpectedGate0Artifact,
			RejectIf:         append([]string(nil), tc.RejectIf...),
			Provenance:       reviewProv,
		}),
		agentdTypedEvent(string(huntlog.HypothesisValidated), huntlog.HypothesisValidationPayload{
			HypothesisID:       tc.HypothesisID,
			ValidatorRole:      tc.ValidatorRole,
			Verdict:            firstSet(tc.ValidationVerdict, "admit-verification"),
			Reason:             tc.ValidationReason,
			EvidenceRefs:       append([]string(nil), tc.EvidenceRefs...),
			RequiredNextAction: firstSet(tc.RequiredNextAction, "existing APPLEWORM queue may schedule verification after normal gates"),
			AdmitsVerification: tc.AdmitsVerification,
			Gate0Ready:         tc.Gate0Ready,
			Provenance:         reviewProv,
		}),
	)
	return events
}

func agentdReviewCaseAdmits(tc agentdReviewFixtureCase, prov huntlog.ReviewProvenance) bool {
	return !strings.EqualFold(strings.TrimSpace(tc.Status), "held") &&
		strings.EqualFold(strings.TrimSpace(prov.ProvenanceMode), "current") &&
		strings.TrimSpace(prov.SourceRev) != "" &&
		strings.TrimSpace(prov.TargetBuild) != ""
}

func agentdCopyCounters(in map[string]int64) map[string]int64 {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]int64, len(in))
	for key, value := range in {
		out[key] = value
	}
	return out
}

func agentdTypedEvent(typ string, payload any) agentdEvent {
	raw, err := json.Marshal(payload)
	if err != nil {
		panic(err)
	}
	return agentdEvent{Type: typ, Payload: raw}
}

func agentdSignalsCover(required, observed []string) bool {
	seen := map[string]bool{}
	for _, signal := range observed {
		seen[strings.TrimSpace(signal)] = true
	}
	for _, signal := range required {
		if strings.TrimSpace(signal) == "" {
			continue
		}
		if !seen[strings.TrimSpace(signal)] {
			return false
		}
	}
	return true
}

func agentdAllowed(value string, allowed ...string) bool {
	for _, item := range allowed {
		if value == item {
			return true
		}
	}
	return false
}

func agentdArtifactSensitiveForProfile(profile, dataClass string) bool {
	switch profile {
	case "readonly-public-net", "analysis-model":
		return dataClass != "" && dataClass != "public"
	case "admit-only":
		return dataClass == "target-sensitive"
	default:
		return false
	}
}

func agentdReadJSON(path string, target any) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(raw, target); err != nil {
		return err
	}
	return nil
}

func agentdWriteJSON(path string, value any) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	return os.WriteFile(path, raw, 0o600)
}

func agentdPrintJSON(value any) {
	raw, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		fmt.Fprintln(os.Stderr, "agentd: marshal:", err)
		os.Exit(1)
	}
	fmt.Println(string(raw))
}

func firstSet(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return strings.TrimSpace(value)
		}
	}
	return ""
}

func agentdSHA256Hex(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}
