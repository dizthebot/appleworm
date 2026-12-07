package types

import (
	"bytes"
	"encoding/json"
)

// LoopTelemetry is the real, loop-specific health the self-improvement cycle
// senses from the daemon's own logs — the signals that actually predicted every
// manual fix this session (synth refusals, outcome mix, convergence, dry seeders,
// target health), not generic WorkflowSuccessRate.
type LoopTelemetry struct {
	SynthRuns       int      `json:"synth_runs"`
	SynthRefusals   int      `json:"synth_refusals"`   // read-only refusals / "would violate" / Operation not permitted
	SynthTimeouts   int      `json:"synth_timeouts"`   // StartToClose timeouts on synth
	OutcomeParsed   int      `json:"outcome_parsed"`
	OutcomeCrashed  int      `json:"outcome_crashed"`
	OutcomeRejected int      `json:"outcome_rejected"`
	OutcomeInfraErr int      `json:"outcome_infra_err"`
	Verified        int      `json:"verified"`
	Dead            int      `json:"dead"`
	ZeroLeadAreas   int      `json:"zero_lead_areas"`  // variant-seed runs that produced 0 leads
	TargetResets    int      `json:"target_resets"`    // verify SSH broken-pipe / connection reset
	BootFailures    int      `json:"boot_failures"`    // self-deployed versions that compiled+tested but failed to BOOT (auto-reverted)
	DeadLeadIDs     []string `json:"dead_lead_ids"`    // leads that converged dead in-window
	Notable         []string `json:"notable"`          // recent WARN/ERROR log tails for the agent to read
	// CallDistribution = per-activity agent-call counts in-window, so the loop can
	// spot waste (e.g. a low-value workflow dominating the agent budget) and
	// disable it via a disable_workflow fix.
	CallDistribution map[string]int `json:"call_distribution,omitempty"`

	// --- operational / cross-subsystem signals: added so the loop self-diagnoses
	// SILENT blind spots beyond the exploit loop (detection gaps, ineffective
	// fuzzing, restart pileups, no-results) — none of which produce an ERROR line,
	// so only a derived counter reveals them. ---
	CrashReportsOnDisk    int      `json:"crash_reports_on_disk"`   // .ips in DiagnosticReports incl Retired
	CrashFindingsCaptured int      `json:"crash_findings_captured"` // "CRASH ARTIFACT CAPTURED" in window
	FuzzBatches           int      `json:"fuzz_batches"`
	FuzzRealCrashes       int      `json:"fuzz_real_crashes"` // fuzz crashes excluding the positive control
	ProbeRuns             int      `json:"probe_runs"`
	ProbeConfirmed        int      `json:"probe_confirmed"`
	DaemonInstances       int      `json:"daemon_instances"`
	Anomalies             []string `json:"anomalies"`             // SILENT operational blind spots for the diagnose agent
	DisabledButActive     []string `json:"disabled_but_active"`   // workflows on the disabled list STILL producing log activity (launch-guard bug)
}

// SelfTuneFix is the structured change the diagnosis agent proposes — the same
// kinds of fixes applied by hand this session. Data kinds hot-reload (no
// recompile); code_patch goes through the gated build+test+canary+rollback path.
type SelfTuneFix struct {
	Kind       string `json:"kind"`       // none | prompt | deadlist | variant_area | threshold | code_patch
	Target     string `json:"target"`     // prompt key (synth/critique/locate/variant) | lead id | threshold key | file path
	Rationale  string `json:"rationale"`  // why, grounded in the telemetry
	Value      string `json:"value"`      // prompt-append text | dead lead id | area JSON | threshold number (as string)
	Diff       string `json:"diff"`       // unified diff (code_patch only)
	Confidence string `json:"confidence"` // low | medium | high
}

// UnmarshalJSON tolerates the diagnosis agent emitting `value` as a JSON OBJECT (a
// variant_area) or `confidence` as a NUMBER — a plain string field rejects those
// with "cannot unmarshal object into ... of type string", which silently DROPS the
// entire fix at parse time (the loop then wastes cycles trying to code_patch this
// very bug, against a forbidden file). Object/array/number values are kept as their
// raw JSON text; variant_area re-parses value as JSON anyway, and threshold/prompt
// use it as a plain string.
func (f *SelfTuneFix) UnmarshalJSON(data []byte) error {
	var r struct {
		Kind       string          `json:"kind"`
		Target     string          `json:"target"`
		Rationale  string          `json:"rationale"`
		Value      json.RawMessage `json:"value"`
		Diff       string          `json:"diff"`
		Confidence json.RawMessage `json:"confidence"`
	}
	if err := json.Unmarshal(data, &r); err != nil {
		return err
	}
	f.Kind, f.Target, f.Rationale, f.Diff = r.Kind, r.Target, r.Rationale, r.Diff
	f.Value = coerceJSONString(r.Value)
	f.Confidence = coerceJSONString(r.Confidence)
	return nil
}

// coerceJSONString returns a JSON string's unquoted text, or for an object / array
// / number / bool the raw JSON text verbatim (never an unmarshal error).
func coerceJSONString(b json.RawMessage) string {
	t := bytes.TrimSpace(b)
	if len(t) == 0 || string(t) == "null" {
		return ""
	}
	if t[0] == '"' {
		var s string
		if json.Unmarshal(t, &s) == nil {
			return s
		}
	}
	return string(t)
}

// SelfTuneApplyResult reports what the apply step did.
type SelfTuneApplyResult struct {
	Applied         bool   `json:"applied"`
	Kind            string `json:"kind"`
	Detail          string `json:"detail"`
	RestartRequired bool   `json:"restart_required"`
	PatchPath       string `json:"patch_path,omitempty"`
}
