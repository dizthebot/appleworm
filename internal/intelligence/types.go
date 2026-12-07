package intelligence

import "time"

// CVE represents a Common Vulnerabilities and Exposures entry with Apple research intelligence
// Spec: https://github.com/apple/appleworm-autonomous/docs/superpowers/specs/2026-04-13-cve-intelligence-pipeline-design.md
type CVE struct {
	// Core Identification
	ID        string    `json:"id"` // CVE-2024-12345
	Published time.Time `json:"published"`
	Modified  time.Time `json:"modified"`

	// Basic Vulnerability Information
	Description string   `json:"description"` // Full CVE description
	Severity    string   `json:"severity"`    // critical, high, medium, low
	CVSSScore   float64  `json:"cvss_score"`  // 9.8
	CWE         []string `json:"cwe"`         // ["CWE-787", "CWE-20"]

	// Apple Security Research Intelligence
	Category           string   `json:"category"`            // privilege_escalation, sandbox_escape, etc.
	EstimatedPayout    float64  `json:"estimated_payout"`    // 100000 (Apple bounty estimate)
	AffectedComponents []string `json:"affected_components"` // ["TCC", "Sandbox", "IOKit"]
	VulnClass          string   `json:"vuln_class"`          // "TOCTOU", "Buffer Overflow", "Race Condition"

	// Cross-Platform Variant Intelligence
	AffectedPlatforms []string `json:"affected_platforms"` // ["macOS", "iOS", "Linux", "Windows"]
	VariantIndicators []string `json:"variant_indicators"` // Patterns for finding sibling vulnerabilities
	RelatedCVEs       []string `json:"related_cves"`       // CVE IDs of similar vulnerabilities

	// External References and Research
	References     []string `json:"references"`      // URLs to security advisories
	ExploitRefs    []string `json:"exploit_refs"`    // Links to exploit code/PoCs
	ResearchRefs   []string `json:"research_refs"`   // Academic papers, blog posts
	PatchStatus    string   `json:"patch_status"`    // "patched", "unpatched", "partial"
	VendorAdvisory string   `json:"vendor_advisory"` // Apple security advisory ID

	// Metadata
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
	SourceAPI string    `json:"source_api"` // "nvd", "apple", "github"
}

// CVETarget represents a CVE selected as a hunting target
type CVETarget struct {
	CVE
	HuntingPriority float64    `json:"hunting_priority"` // 0.0-1.0 calculated priority
	LastHunted      *time.Time `json:"last_hunted"`      // When this target was last investigated
}

// TargetCriteria defines hunting criteria for CVE selection
type TargetCriteria struct {
	Categories         []string `json:"categories"`
	MinPayout          float64  `json:"min_payout"`
	MaxAge             int      `json:"max_age"` // Days since publication
	AppleSpecific      bool     `json:"apple_specific"`
	Platforms          []string `json:"platforms"` // macOS, iOS, tvOS, watchOS
	RequiresExploit    bool     `json:"requires_exploit"`
	VariantSearchDepth int      `json:"variant_search_depth"`       // How many related variants to search
	TrustBoundaries    []string `json:"trust_boundaries,omitempty"` // Filter for specific trust boundaries
	MinCVSSScore       float64  `json:"min_cvss_score,omitempty"`
	ExcludedKeywords   []string `json:"excluded_keywords,omitempty"`
}

// CVEMatch represents a CVE that matches hunting criteria
type CVEMatch struct {
	CVEID           string            `json:"cve_id"`
	Confidence      float64           `json:"confidence"` // 0.0-1.0
	MatchReason     string            `json:"match_reason"`
	VulnClass       string            `json:"vuln_class"`
	MatchedCriteria []string          `json:"matched_criteria"`
	HuntingPriority float64           `json:"hunting_priority"` // raw bounty ceiling; PriorityScore() = Confidence × this
	DiscoveredAt    time.Time         `json:"discovered_at"`
	MatchMetadata   map[string]string `json:"match_metadata,omitempty"`
}

// ValidationResult represents the result of validating a CVE finding
type ValidationResult struct {
	CVEID                string     `json:"cve_id"`
	IsValid              bool       `json:"is_valid"`
	ValidationTimestamp  time.Time  `json:"validation_timestamp"`
	VerificationMethod   string     `json:"verification_method"` // "poc_execution", "visual_confirmation", "code_analysis"
	VerificationDetails  string     `json:"verification_details"`
	BoundaryVerified     string     `json:"boundary_verified"` // Which trust boundary was actually crossed
	SIPStatus            string     `json:"sip_status"`        // "on", "off", "unknown"
	TCCPermissionsNeeded []string   `json:"tcc_permissions_needed"`
	ObservableEvidence   []string   `json:"observable_evidence"`
	RejectionReason      string     `json:"rejection_reason,omitempty"`
	AppleSecurity        bool       `json:"apple_security"` // Reported to Apple
	ReportedDate         *time.Time `json:"reported_date,omitempty"`
	AppleTracking        string     `json:"apple_tracking,omitempty"` // Apple case ID
}

// ExploitIntelligence contains information about exploitation characteristics
type ExploitIntelligence struct {
	CVEID                   string   `json:"cve_id"`
	ExploitComplexity       string   `json:"exploit_complexity"`        // low, medium, high
	ReliabilityRating       string   `json:"reliability_rating"`        // functional, unreliable, proof-of-concept
	PrivilegeEscalationGain string   `json:"privilege_escalation_gain"` // none, user_to_user, user_to_admin, user_to_kernel
	ConfidentialityImpact   string   `json:"confidentiality_impact"`    // none, low, high
	IntegrityImpact         string   `json:"integrity_impact"`          // none, low, high
	AvailabilityImpact      string   `json:"availability_impact"`       // none, low, high
	AttackVector            string   `json:"attack_vector"`             // network, adjacent, local, physical
	AttackRequirements      []string `json:"attack_requirements"`       // Preconditions
	SandboxEscapePotential  bool     `json:"sandbox_escape_potential"`
	KernelAccessPotential   bool     `json:"kernel_access_potential"`
	DataExfilPotential      []string `json:"data_exfil_potential"` // Protected data that could be exfiltrated
	PersistencePotential    bool     `json:"persistence_potential"`
	ChainableWith           []string `json:"chainable_with,omitempty"` // CVE IDs that could chain with this
}

// CVEStats represents aggregated statistics about CVE intelligence
type CVEStats struct {
	TotalCVEs              int            `json:"total_cves"`
	AppleSpecific          int            `json:"apple_specific"`
	ByCategory             map[string]int `json:"by_category"`
	BySeverity             map[string]int `json:"by_severity"`
	ByPlatform             map[string]int `json:"by_platform"`
	AverageConfidence      float64        `json:"average_confidence"`
	AverageEstimatedBounty float64        `json:"average_estimated_bounty"`
	HuntingTargets         int            `json:"hunting_targets"`
	ExploitedCVEs          int            `json:"exploited_cves"`
	LastUpdated            time.Time      `json:"last_updated"`
}

// SyncStatus tracks the synchronization state of CVE intelligence sources
type SyncStatus struct {
	DataSource         string        `json:"data_source"` // NVD, AppleAdvisories, GitHub, SecurityFocus, etc.
	LastSyncTime       time.Time     `json:"last_sync_time"`
	NextScheduledSync  time.Time     `json:"next_scheduled_sync"`
	SyncStatus         string        `json:"sync_status"` // success, failure, in_progress, stale
	RecordsSynced      int           `json:"records_synced"`
	RecordsAdded       int           `json:"records_added"`
	RecordsUpdated     int           `json:"records_updated"`
	ErrorMessage       string        `json:"error_message,omitempty"`
	SyncDuration       time.Duration `json:"sync_duration"`
	IsHealthy          bool          `json:"is_healthy"`
	LastSuccessfulSync time.Time     `json:"last_successful_sync"`
}

// CircuitState represents the state of a circuit breaker
type CircuitState int

const (
	CircuitClosed CircuitState = iota
	CircuitOpen
	CircuitHalfOpen
)

// String returns the string representation of the circuit state
func (cs CircuitState) String() string {
	switch cs {
	case CircuitClosed:
		return "closed"
	case CircuitOpen:
		return "open"
	case CircuitHalfOpen:
		return "half_open"
	default:
		return "unknown"
	}
}

// HuntingIntelligence represents the complete intelligence for a hunting session
type HuntingIntelligence struct {
	SessionID           string                  `json:"session_id"`
	CreatedAt           time.Time               `json:"created_at"`
	Criteria            TargetCriteria          `json:"criteria"`
	MatchedCVEs         []CVEMatch              `json:"matched_cves"`
	ValidatedFindings   []ValidationResult      `json:"validated_findings"`
	ExploitIntelligence []ExploitIntelligence   `json:"exploit_intelligence"`
	Stats               CVEStats                `json:"stats"`
	SyncStatuses        []SyncStatus            `json:"sync_statuses"`
	CircuitBreakers     map[string]CircuitState `json:"circuit_breakers"`
}

// ValidateCVSS returns true if CVSS score is in valid range
func (c *CVE) ValidateCVSS() bool {
	return c.CVSSScore >= 0.0 && c.CVSSScore <= 10.0
}

// ValidateConfidence returns true if confidence is in valid range
func (m *CVEMatch) ValidateConfidence() bool {
	return m.Confidence >= 0.0 && m.Confidence <= 1.0
}

// PriorityScore calculates hunting priority based on bounty and confidence
func (m *CVEMatch) PriorityScore() float64 {
	return m.Confidence * m.HuntingPriority
}

// IsSyncHealthy returns true if the data source sync is healthy
func (ss *SyncStatus) IsSyncHealthy() bool {
	return ss.IsHealthy && ss.SyncStatus == "success"
}

// RequiresSync returns true if sync is overdue
func (ss *SyncStatus) RequiresSync() bool {
	if ss.NextScheduledSync.IsZero() {
		return true
	}
	return time.Now().After(ss.NextScheduledSync)
}
