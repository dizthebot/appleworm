package types

// SurfaceKind classifies an attack surface the probe loop targets. The loop is
// flexible — it hunts ANY reachable weakness on any kind, not one bug class.
type SurfaceKind string

const (
	SurfaceXPC         SurfaceKind = "xpc"         // a Mach/XPC service name
	SurfaceMach        SurfaceKind = "mach"        // a Mach service / MIG subsystem
	SurfaceIOKit       SurfaceKind = "iokit"       // an IOUserClient class
	SurfaceFramework   SurfaceKind = "framework"   // a framework API returning protected data/effect
	SurfaceParser      SurfaceKind = "parser"      // a file/stream decoder (memory-safety)
	SurfacePlugin      SurfaceKind = "plugin"      // mdimporter / qlgenerator / appex load path
	SurfaceDriver      SurfaceKind = "driver"      // a dext / kext entry reachable from userspace
	SurfaceEntitlement SurfaceKind = "entitlement" // an entitlement-gated capability
)

// Surface is one targetable attack surface entering the probe loop — the general
// analogue of LeadRef. Name is the concrete callable identity (XPC service
// "com.apple.x", IOKit class, API symbol, binary path). Hypothesis is the suspected
// weakness (free-form, may be "" for cold discovery).
type Surface struct {
	ID         string      `json:"id"`
	Kind       SurfaceKind `json:"kind"`
	Name       string      `json:"name"`       // concrete callable: service/class/api/path
	Binary     string      `json:"binary"`     // owning binary/daemon path, if known
	Hypothesis string      `json:"hypothesis"` // suspected weakness, or "" for cold
	Notes      string      `json:"notes"`      // recon evidence / recipe to follow
	// PositiveControl marks a known-good operator bug used to validate the harness
	// (analogue of the fuzzer's ctl000.exr). A control that fails to confirm means
	// the harness is broken, not that the surface is dead.
	PositiveControl bool `json:"positive_control,omitempty"`
}

// EffectKind is what the probe observably caused/obtained on the target.
type EffectKind string

const (
	EffectNone        EffectKind = "none"         // reached surface, no capability/crash
	EffectCrash       EffectKind = "crash"        // memory-safety fault
	EffectDataLeak    EffectKind = "data_leak"    // obtained data the caller shouldn't have
	EffectStateChange EffectKind = "state_change" // mutated state the caller shouldn't control
)

// ProbeObservation is the structured runtime result of one probe attempt — the
// critic extracts these signals from the probe's stdout/exit + any crash report.
// The gate (gateProbeVerdict) is a pure function of this struct.
type ProbeObservation struct {
	Ran    bool       `json:"ran"` // probe compiled AND executed (else infra)
	Effect EffectKind `json:"effect"`
	Detail string     `json:"detail"` // human description of the effect

	// Artifact is the runtime proof: for a leak the bytes obtained; for a state
	// change the readback delta; for a crash the IPS excerpt. Empty ⇒ no artifact.
	Artifact string `json:"artifact"`

	// --- differential / RoE signals ---
	AttackerSupplied     bool   `json:"attacker_supplied"`      // §8: output is the prober's own input (loopback)
	PublicAPIEquivalent  bool   `json:"public_api_equivalent"`  // §10: same uid gets it via a public API
	ReadbackConfirmed    bool   `json:"readback_confirmed"`     // §1: state change confirmed by readback, not return code
	RequiresEntitlement  string `json:"requires_entitlement"`   // gating entitlement the surface needs ("" if none)
	ProberHadEntitlement bool   `json:"prober_had_entitlement"` // did the prober hold it? (true ⇒ not a bypass)

	// --- crash (§9d) signals, when Effect == EffectCrash ---
	FAR           string `json:"far"`            // fault address ("0x..." or "")
	FARMapped     bool   `json:"far_mapped"`     // FAR lands in a mapped (heap) region, not wilderness/NULL
	AttackerValue bool   `json:"attacker_value"` // the faulting value is attacker-derived (not constant/zero)
	Recoverable   bool   `json:"recoverable"`    // process restarts clean, no boundary bypass (§14 DoS)
}

// ProbeVerdict is the gate's decision for one probe attempt.
type ProbeVerdict string

const (
	ProbeConfirmed   ProbeVerdict = "confirmed"    // unauthorized capability / controlled crash + artifact
	ProbeByDesign    ProbeVerdict = "by_design"    // public-API / loopback / held-entitlement / DoS — NEG, stop
	ProbeNeedsRefine ProbeVerdict = "needs_refine" // reached but unproven (return-code-only / infra) — iterate
	ProbeUnreachable ProbeVerdict = "unreachable"  // no observable effect — not reachable-to-effect
	ProbeDead        ProbeVerdict = "dead"         // exhausted, hard stop
)

// ProbeVerdictResult is the gate output + reason for one loop pass.
type ProbeVerdictResult struct {
	Iteration     int          `json:"iteration"`
	Verdict       ProbeVerdict `json:"verdict"`
	Reason        string       `json:"reason"`
	NextDirection string       `json:"next_direction"`
}

// ProbeSynthInput / ProbeCritiqueInput mirror the exploit-loop agent inputs.
type ProbeSynthInput struct {
	Surface     Surface             `json:"surface"`
	LastObs     *ProbeObservation   `json:"last_obs,omitempty"`
	LastVerdict *ProbeVerdictResult `json:"last_verdict,omitempty"`
	Iteration   int                 `json:"iteration"`
}

type ProbeCritiqueInput struct {
	Surface     Surface          `json:"surface"`
	Observation ProbeObservation `json:"observation"`
	Iteration   int              `json:"iteration"`
}
