package types

// FindingCandidate is the structured shape the red-team gate judges before a finding
// may be submitted. The booleans are the load-bearing RoE facts; the text fields feed
// the keyword rules (DoS-without-boundary, hedged impact).
type FindingCandidate struct {
	Title              string `json:"title"`
	WorstCaseImpact    string `json:"worst_case_impact"`
	HasRuntimeArtifact bool   `json:"has_runtime_artifact"` // Gate 0: crash IPS / dtrace / observable side-effect
	SIPOnVerified      bool   `json:"sip_on_verified"`      // §2: ran on SIP-on, right OS version
	ReachProvenRuntime bool   `json:"reach_proven_runtime"` // §11: not static call-graph only
	AttackerInputLoopback bool `json:"attacker_input_loopback"` // §8: "leak" is the attacker's own input
	FAR                string `json:"far"`                  // crash fault address, for §9d
}

// RedTeamVerdict is the deterministic gate's decision.
type RedTeamVerdict string

const (
	RedTeamSubmit RedTeamVerdict = "submit"    // survived every deterministic angle
	RedTeamHold   RedTeamVerdict = "hold"      // fixable gap (no artifact / SIP-off / hedged) — not yet
	RedTeamNeg    RedTeamVerdict = "neg"       // out-of-scope class (DoS / static-reach / loopback) — never submit
	RedTeamDup    RedTeamVerdict = "duplicate" // already submitted/pending — re-submit is a standing strike
)

// RedTeamResult is the gate output: verdict + the angle(s) that decided it.
type RedTeamResult struct {
	Verdict RedTeamVerdict `json:"verdict"`
	Reasons []string       `json:"reasons"`
}
