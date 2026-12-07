package types

import "time"

// AttackVector represents a potential vulnerability or attack surface
type AttackVector struct {
	Name             string   `json:"name"`
	Category         string   `json:"category"`
	EstimatedPayload float64  `json:"estimated_payload"`
	Confidence       float64  `json:"confidence"`
	Components       []string `json:"components"`
	Description      string   `json:"description,omitempty"`
}

// PriorityScore calculates confidence * payload as priority metric
func (av AttackVector) PriorityScore() float64 {
	return av.Confidence * av.EstimatedPayload
}

// HuntingPhase represents the phase of the vulnerability hunting process
type HuntingPhase string

const (
	PhaseReconnaissance  HuntingPhase = "reconnaissance"
	PhaseSignalDetection HuntingPhase = "signal_detection"
	PhaseDeepAnalysis    HuntingPhase = "deep_analysis"
	PhaseExploitation    HuntingPhase = "exploitation"
)

// String returns the display string for a HuntingPhase
func (hp HuntingPhase) String() string {
	switch hp {
	case PhaseReconnaissance:
		return "Reconnaissance"
	case PhaseSignalDetection:
		return "SignalDetection"
	case PhaseDeepAnalysis:
		return "DeepAnalysis"
	case PhaseExploitation:
		return "Exploitation"
	default:
		return string(hp)
	}
}

// CellStatus represents the status of a matrix cell
type CellStatus string

const (
	StatusPending       CellStatus = "pending"
	StatusInvestigating CellStatus = "investigating"
	StatusPromising     CellStatus = "promising"
	StatusCompleted     CellStatus = "completed"
	StatusDeadEnd       CellStatus = "dead_end"
)

// String returns the display string for a CellStatus
func (cs CellStatus) String() string {
	switch cs {
	case StatusPending:
		return "pending"
	case StatusInvestigating:
		return "investigating"
	case StatusPromising:
		return "promising"
	case StatusCompleted:
		return "completed"
	case StatusDeadEnd:
		return "dead_end"
	default:
		return "unknown"
	}
}

// MatrixCell represents a single cell in the hunting matrix
type MatrixCell struct {
	ID            string       `json:"id"`
	AttackVector  AttackVector `json:"attack_vector"`
	Phase         HuntingPhase `json:"phase"`
	Status        CellStatus   `json:"status"`
	CreatedAt     time.Time    `json:"created_at"`
	UpdatedAt     time.Time    `json:"updated_at"`
	AssignedAgent string       `json:"assigned_agent,omitempty"`
	Notes         string       `json:"notes,omitempty"`
	EvidenceLinks []string     `json:"evidence_links,omitempty"`
}

// AgentFinding represents a single finding from an agent
type AgentFinding struct {
	ID                    string       `json:"id"`
	AgentID               string       `json:"agent_id"`
	CellID                string       `json:"cell_id"`
	Timestamp             time.Time    `json:"timestamp"`
	Type                  string       `json:"type"`     // "info_leak", "crash", "poc", "signal", etc
	Severity              string       `json:"severity"` // "critical", "high", "medium", "low"
	Description           string       `json:"description"`
	Evidence              string       `json:"evidence,omitempty"` // raw output, log excerpt, etc
	IsPromising           bool         `json:"is_promising"`
	RecommendedPhase      HuntingPhase `json:"recommended_phase,omitempty"`
	Tags                  []string     `json:"tags,omitempty"`
	PayoutEstimate        string       `json:"apple_payout_estimate,omitempty"`
	PayoutTier            string       `json:"payout_tier,omitempty"`
	AppleSubmissionReady  bool         `json:"apple_submission_ready,omitempty"`
	VerificationStatus    string       `json:"verification_status,omitempty"`
	SIPVerificationStatus string       `json:"sip_verification_status,omitempty"`
	ReproductionSteps     []string     `json:"reproduction_steps,omitempty"`
	SubmissionMaterials   []string     `json:"submission_materials,omitempty"`
	NextSteps             []string     `json:"next_steps,omitempty"`
	Blockers              []string     `json:"blockers,omitempty"`

	// Verification (optional, exploitation phase): a self-contained PoC the daemon
	// runs on the disposable target host to produce a runtime artifact. VerifyResult
	// is filled in by the VerifyOnTargetHost activity.
	Verification *VerifySpec   `json:"verification,omitempty"`
	VerifyResult *VerifyResult `json:"verify_result,omitempty"`
}

// VerifySpec is a self-contained PoC the daemon can run on the target host to
// turn a static finding into a runtime artifact (the Gate-0 requirement). The
// agent supplies it; the daemon (not the model) executes it in a confined dir.
type VerifySpec struct {
	PocFiles          map[string]string `json:"poc_files"`                 // relative name -> content
	WitnessFiles      map[string]string `json:"witness_files,omitempty"`   // optional witness bytes traveling to the target host
	Setup             []string          `json:"setup"`                     // build/prepare commands (run in scratch dir)
	Trigger           string            `json:"trigger"`                   // command that triggers the bug
	ExpectCrashSubstr string            `json:"expect_crash_substr"`       // function/string expected in the new crash report
	SemanticOracle    string            `json:"semantic_oracle,omitempty"` // domain-state oracle for non-crash proof
	ReadbackOracle    string            `json:"readback_oracle,omitempty"` // concrete readback command/API proving state or leak
	WaitSeconds       int               `json:"wait_seconds"`              // how long to wait for the crash after trigger
	ScratchSubdir     string            `json:"scratch_subdir"`            // per-lead scratch isolation (set by the workflow, not the agent)
}

// VerifyResult reports whether a new crash report matching the expected crashing
// function appeared after the trigger. Verified=true => a genuine runtime artifact.
type VerifyResult struct {
	Verified      bool         `json:"verified"`
	NewReports    []string     `json:"new_reports"`
	MatchedReport string       `json:"matched_report"`
	ArtifactText  string       `json:"artifact_text"`
	TriggerStdout string       `json:"trigger_stdout"`
	Detail        string       `json:"detail"`
	Observation   *Observation `json:"observation,omitempty"`
}

// AgentResult represents the complete result from an agent run
type AgentResult struct {
	ID                  string            `json:"id"`
	AgentID             string            `json:"agent_id"`
	CellID              string            `json:"cell_id"`
	Provider            string            `json:"provider,omitempty"`
	Model               string            `json:"model,omitempty"`
	ProviderAttempts    []ProviderAttempt `json:"provider_attempts,omitempty"`
	StartTime           time.Time         `json:"start_time"`
	EndTime             time.Time         `json:"end_time"`
	Duration            time.Duration     `json:"duration"`
	Status              string            `json:"status"` // "success", "failure", "timeout", "blocked"
	Findings            []AgentFinding    `json:"findings"`
	RawOutput           string            `json:"raw_output,omitempty"`
	ErrorMessage        string            `json:"error_message,omitempty"`
	RecommendedDecision string            `json:"recommended_decision,omitempty"`
	Integrity           []IntegrityIssue  `json:"integrity,omitempty"`
}

// ProviderAttempt records each model backend attempt for fallback/compare mode.
// It lets the dashboard explain why a result came from Claude vs Codex.
type ProviderAttempt struct {
	Provider     string           `json:"provider"`
	Model        string           `json:"model,omitempty"`
	Status       string           `json:"status"`
	Findings     int              `json:"findings"`
	Score        int              `json:"score"`
	Selected     bool             `json:"selected"`
	Duration     time.Duration    `json:"duration"`
	ErrorMessage string           `json:"error_message,omitempty"`
	Integrity    []IntegrityIssue `json:"integrity,omitempty"`
}

// IntegrityIssue records hallucination, stall, stale-context, and unsupported
// claim signals detected in agent output. Agent output is proposal material
// only; these issues decide whether downstream verifiers may trust it enough
// to schedule local evidence collection.
type IntegrityIssue struct {
	Type        string    `json:"type"`
	Severity    string    `json:"severity"`
	Description string    `json:"description"`
	Evidence    string    `json:"evidence,omitempty"`
	DetectedAt  time.Time `json:"detected_at"`
}

// HuntingSession represents a complete hunting session
type HuntingSession struct {
	ID        string           `json:"id"`
	StartTime time.Time        `json:"start_time"`
	EndTime   time.Time        `json:"end_time,omitempty"`
	Status    string           `json:"status"` // "active", "paused", "completed"
	Matrix    []MatrixCell     `json:"matrix"`
	Results   []AgentResult    `json:"results"`
	Decisions []DecisionResult `json:"decisions,omitempty"`
	Findings  []AgentFinding   `json:"findings,omitempty"`
	Tags      []string         `json:"tags,omitempty"`
}

// DecisionResult represents a decision made by the decision system
type DecisionResult struct {
	ID               string       `json:"id"`
	Timestamp        time.Time    `json:"timestamp"`
	Decision         string       `json:"decision"` // escalate, descope, pivot, continue, etc
	Confidence       float64      `json:"confidence"`
	Reasoning        string       `json:"reasoning"`
	RecommendedPhase HuntingPhase `json:"recommended_phase,omitempty"`
	InputCellID      string       `json:"input_cell_id,omitempty"`
	TriggeredBy      string       `json:"triggered_by,omitempty"` // result_id or finding_id
}

// ShouldContinue returns true if decision is CONTINUE
func (dr DecisionResult) ShouldContinue() bool {
	return dr.Decision == "CONTINUE"
}

// Evidence represents evidence for a finding or vulnerability
type Evidence struct {
	ID          string  `json:"id"`
	Type        string  `json:"type"` // "exploit_success", "bypass_confirmed", "cve_match", etc
	Description string  `json:"description"`
	Confidence  float64 `json:"confidence"`
}

// CVEEvent represents a CVE or vulnerability disclosure event
type CVEEvent struct {
	ID              string    `json:"id"`
	CVENumber       string    `json:"cve_number"`
	Description     string    `json:"description"`
	AffectedOS      string    `json:"affected_os"`
	AffectedVersion string    `json:"affected_version,omitempty"`
	DisclosureDate  time.Time `json:"disclosure_date"`
	SeverityScore   float64   `json:"severity_score"`
	RelatedCells    []string  `json:"related_cells,omitempty"`
	RootCause       string    `json:"root_cause,omitempty"`
}

// VulnerabilityAssessment provides detailed assessment metrics for a finding
type VulnerabilityAssessment struct {
	Priority           string   `json:"priority"`           // "critical", "high", "medium", "low"
	OverallConfidence  float64  `json:"overall_confidence"` // 0.0-1.0
	RiskScore          float64  `json:"risk_score"`         // 0.0-1.0
	RecommendedActions []string `json:"recommended_actions"`
}

// VulnerabilityFinding represents a complete vulnerability finding with full assessment
type VulnerabilityFinding struct {
	ID          string                  `json:"id"`
	Category    string                  `json:"category"` // "privacy_bypass", "sandbox_escape", "privilege_escalation", etc.
	Severity    string                  `json:"severity"` // "critical", "high", "medium", "low"
	Assessment  VulnerabilityAssessment `json:"assessment"`
	Evidence    []Evidence              `json:"evidence"`
	Description string                  `json:"description,omitempty"`
	CreatedAt   time.Time               `json:"created_at"`
}

// VerificationResult represents the result of vulnerability verification
type VerificationResult struct {
	Status             string    `json:"status"` // "verified", "needs_verification", "insufficient_evidence", "no_findings"
	ConfidenceScore    float64   `json:"confidence_score"`
	VerificationSteps  []string  `json:"verification_steps"`
	SubmissionReady    bool      `json:"submission_ready"`
	VerificationReport string    `json:"verification_report"`
	Timestamp          time.Time `json:"timestamp"`
}
