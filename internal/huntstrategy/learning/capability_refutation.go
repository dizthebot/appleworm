package learning

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// A typed resource-absence failure_subtype claims that a lead cannot reach its
// target because a HOST/FLEET resource is missing. That claim is only credible
// while the resource is actually absent. When the loop already MEASURES the
// capability the harness consumes and the measurement is positive, the blocker
// is false: the lead parks forever on a resource it already has, never emits the
// resource_delta that would unpark it, and the same blocker is re-recorded every
// cycle.
//
// Observed instance (2026-08-22): `quicklook-security-qlgenerator-oob-read-
// conversion` recorded transient-infra / signing-profile / retry-later three
// times with TARGET_TRIGGER_SENT=0, oracle_result "security find-identity: 0
// valid identities found". A LOCAL App-Sandbox producer needs no Developer ID —
// an ad-hoc `codesign --sign -` bundle carrying com.apple.security.app-sandbox
// mints and enforces a real container — and the admission-watch snapshot already
// measured adhoc_app_sandbox_producer=1. The cheap_filter demanded a resource the
// harness never consumed.
//
// The gate below is the STRUCTURAL fix for that whole class: it keys off the
// typed metric values in the admission-watch snapshot, never off report prose,
// and it applies at the single feedback-normalization choke point so every
// downstream park predicate (pre-target blocking, escalation resource parking,
// yield resource-absence classing, no-progress prerequisite classing) stops
// firing without needing its own copy of the rule.

// resourceSubtypeCapabilityRefutation maps a typed resource-absence subtype to
// the admission-watch metric that REFUTES it. A positive measured value means
// the capability the harness actually consumes is present, so the subtype is not
// an admissible blocker.
//
// Only subtypes whose capability the loop genuinely measures belong here. A
// subtype with no measured refuting capability (hardware-absent, tart-vm,
// device-absent, ...) keeps its historical unconditional blocker semantics.
//
// gui-session is refuted only by GUISessionAquaCapabilityMetric, never by
// adhoc_app_sandbox_producer: that metric is measured bare-metal/SIP-off and
// proves nothing about a SIP-on Tart guest's console/Aqua session.
var resourceSubtypeCapabilityRefutation = map[string]string{
	"signing-profile": "adhoc_app_sandbox_producer",
	"gui-session":     GUISessionAquaCapabilityMetric,
}

// admissionWatchSnapshotRelPath is the admission-watch state file, relative to
// the lead work root, holding the latest typed capability measurements.
var admissionWatchSnapshotRelPath = filepath.Join(
	"high-reward-recovery_admission-delta-required", "watch", "last.json")

// GUISessionAquaCapabilityMetric is the measured admission-capability key
// proving a SIP-on Tart base actually reached a logged-in Aqua/console
// session, as opposed to merely existing or booting headless.
const GUISessionAquaCapabilityMetric = "gui_capable_sipon_aqua_session"

// guiSessionCapabilitySnapshotRelPath is a file separate from
// admissionWatchSnapshotRelPath so a verify-vm Aqua proof can persist this one
// measurement without racing or clobbering admission-watch's own scan-and-save
// round trip (which overwrites last.json wholesale from its own scan kinds).
var guiSessionCapabilitySnapshotRelPath = filepath.Join(
	"high-reward-recovery_admission-delta-required", "watch", "gui-session-capability.json")

// TartSIPOnGuestExecCapabilityMetric is the measured admission-capability key
// proving a configured SIP-on Tart base booted and executed guest commands with
// SIP enabled and the guest OS matching the expected build -- the live fact a
// tart-vm park claims is absent. It is recorded by verify-vm (never by a
// lead-specific PoC outcome) in its own snapshot file, like gui-session.
const TartSIPOnGuestExecCapabilityMetric = "tart_sipon_guest_exec"

var tartSIPOnGuestExecSnapshotRelPath = filepath.Join(
	"high-reward-recovery_admission-delta-required", "watch", "tart-sipon-guest-exec-capability.json")

// RecordTartSIPOnGuestExecCapability persists the most recent live SIP-on Tart
// guest-exec result. ok reflects the CURRENT attempt only (a measurement, not a
// latch). Callers must record only for a configured SIP-on base and only for
// base/guest infrastructure outcomes, never for lead-specific PoC failures.
func RecordTartSIPOnGuestExecCapability(ok bool, now time.Time) error {
	return recordAdmissionCapability(tartSIPOnGuestExecSnapshotRelPath, TartSIPOnGuestExecCapabilityMetric, ok, now)
}

// RecordGUISessionAquaCapability persists the most recent live Aqua-session
// proof for a SIP-on Tart base (verifyVMGuestAquaProof's own result in
// cmd/appleworm-mem), so the resource-reprobe and capability-refutation gates can
// see it without forcing a new VM boot of their own. ok reflects the CURRENT
// attempt only -- a base that later regresses must flip this back to 0, so it
// is a measurement, never a one-way latch.
func RecordGUISessionAquaCapability(ok bool, now time.Time) error {
	return recordAdmissionCapability(guiSessionCapabilitySnapshotRelPath, GUISessionAquaCapabilityMetric, ok, now)
}

func recordAdmissionCapability(rel, metric string, ok bool, now time.Time) error {
	path := filepath.Join(leadRoot(), rel)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	value := 0
	if ok {
		value = 1
	}
	snap := admissionCapabilitySnapshot{Unix: now.Unix(), Values: map[string]int{metric: value}}
	b, err := json.MarshalIndent(snap, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(path, b, 0o644); err != nil {
		return err
	}
	ResetAdmissionCapabilityCache()
	return nil
}

type admissionCapabilitySnapshot struct {
	Unix   int64          `json:"unix"`
	Values map[string]int `json:"values"`
}

var (
	admissionCapabilityMu     sync.Mutex
	admissionCapabilityCache  map[string]int
	admissionCapabilityStamp  time.Time
	admissionCapabilityCached bool
)

const admissionCapabilityCacheTTL = 30 * time.Second

// AdmissionCapabilityValues returns the latest measured admission capability
// metrics. The snapshot is re-read at most once per TTL so bulk ledger
// normalization does not stat the file per row, while a capability that appears
// mid-run is still picked up promptly.
func AdmissionCapabilityValues() map[string]int {
	admissionCapabilityMu.Lock()
	defer admissionCapabilityMu.Unlock()
	if admissionCapabilityCached && time.Since(admissionCapabilityStamp) < admissionCapabilityCacheTTL {
		return admissionCapabilityCache
	}
	values := readAdmissionCapabilitySnapshot()
	admissionCapabilityCache = values
	admissionCapabilityStamp = time.Now()
	admissionCapabilityCached = true
	return values
}

// ResetAdmissionCapabilityCache drops the memoized snapshot. Tests that mutate
// the snapshot on disk call this so the next read observes the new measurement.
func ResetAdmissionCapabilityCache() {
	admissionCapabilityMu.Lock()
	defer admissionCapabilityMu.Unlock()
	admissionCapabilityCache = nil
	admissionCapabilityCached = false
	admissionCapabilityStamp = time.Time{}
}

// readAdmissionCapabilitySnapshot merges admission-watch's own scanned
// snapshot with the separate per-capability files (gui-session, tart SIP-on
// guest-exec) written by recordAdmissionCapability. The two never share a key, so the merge order does not matter.
func readAdmissionCapabilitySnapshot() map[string]int {
	values := map[string]int{}
	found := false
	for _, rel := range []string{admissionWatchSnapshotRelPath, guiSessionCapabilitySnapshotRelPath, tartSIPOnGuestExecSnapshotRelPath} {
		b, err := os.ReadFile(filepath.Join(leadRoot(), rel))
		if err != nil {
			continue
		}
		var snap admissionCapabilitySnapshot
		if json.Unmarshal(b, &snap) != nil {
			continue
		}
		found = true
		for k, v := range snap.Values {
			values[k] = v
		}
	}
	if !found {
		return nil
	}
	return values
}

// ResourceSubtypeRefutedByMeasuredCapability reports whether a typed
// resource-absence subtype is refuted by a positive measured capability, and
// names the metric that refutes it. An unmapped subtype, an absent snapshot, or
// a non-positive measurement leaves the subtype admissible.
func ResourceSubtypeRefutedByMeasuredCapability(subtype string) (string, bool) {
	metric, ok := resourceSubtypeCapabilityRefutation[strings.ToLower(strings.TrimSpace(subtype))]
	if !ok {
		return "", false
	}
	values := AdmissionCapabilityValues()
	if values == nil {
		return "", false
	}
	if values[metric] > 0 {
		return metric, true
	}
	return "", false
}

// applyFeedbackCapabilityRefutation clears a refuted resource-absence subtype and
// records WHY it was cleared in structured fields.
//
// Clearing the subtype (rather than special-casing each consumer) is what closes
// the class: every park predicate keys off the typed subtype string, so a blank
// subtype is uniformly "not an admission signal". The original claim is
// preserved in FailureSubtypeRefuted/FailureSubtypeRefutedBy so the row stays
// auditable and the false blocker is visible instead of silently dropped.
func applyFeedbackCapabilityRefutation(r FeedbackRecord) FeedbackRecord {
	if !strings.EqualFold(strings.TrimSpace(r.Kind), "observation") {
		return r
	}
	// A resource_delta row ANNOUNCES that the capability arrived; its subtype is
	// the broadcast key that unparks every lead waiting on that resource, not a
	// blocker claim. Clearing it would break the release path this gate depends
	// on, so delta rows are never refuted.
	if r.ResourceDelta {
		return r
	}
	subtype := strings.TrimSpace(r.FailureSubtype)
	if subtype == "" {
		return r
	}
	metric, refuted := ResourceSubtypeRefutedByMeasuredCapability(subtype)
	if !refuted {
		metric, refuted = selfContradictedProducerBlocker(subtype, r)
	}
	if !refuted {
		metric, refuted = selfContradictedObserverBlocker(subtype, r)
	}
	if !refuted {
		metric, refuted = labBaseDemandRegisteredRefutation(subtype, r)
	}
	if !refuted {
		return r
	}
	r.FailureSubtype = ""
	r.FailureSubtypeRefuted = strings.ToLower(subtype)
	r.FailureSubtypeRefutedBy = metric
	// Measurement outranks the claim: a refuted row is explicitly NOT pre-target
	// blocked, including a row that was persisted as blocked before the gate
	// existed or that asserted the flag on the command line.
	r.PreTargetBlocked = false
	r.PreTargetBlockedSet = true
	return r
}

// adhocProducerBlockerSubtype names the resource-absence subtypes that claim the
// LOCAL ad-hoc App-Sandbox producer could not run. Only these are refutable by
// the producer-launch measurement: an ad-hoc bundle that launched says nothing
// about a missing peer device, staged historical image, consumer app, or Tart
// base, so those subtypes keep their unconditional blocker semantics. In
// particular a `producer-absent` row about an absent IPSW/binary pair never
// emits the launch markers below and is therefore never touched here.
func adhocProducerBlockerSubtype(subtype string) bool {
	switch strings.ToLower(strings.TrimSpace(subtype)) {
	case "producer-absent", "signing-profile", "session-absent", "gui-session":
		return true
	default:
		return false
	}
}

// selfContradictedProducerBlocker refutes a host-absence blocker whose OWN
// structured evidence proves the ad-hoc App-Sandbox producer executed.
//
// `admission-scan -kind signing-profile` emits typed key=value markers that the
// hunter pastes into the observation. `adhoc_app_sandbox_producer_launch=1`, and
// the verdicts `launched` / `container-minted` / `deadline`, all mean
// LaunchServices ACCEPTED the request: launched and container-minted prove the
// sandboxed producer ran, deadline means it was accepted and nothing was seen
// inside the window (contention). Only `refused` names an absent host
// capability. A row that reports one of the accepted verdicts and still files a
// host blocker is contradicting its own measurement — the real defect is the
// harness or host contention, and parking the lead on a fleet resource it
// already has stalls it until a resource_delta that can never arrive.
//
// Observed 2026-08-23T03:28Z: quicklook-security-qlgenerator-oob-read-conversion
// recorded transient-infra/producer-absent/retry-later with
// `adhoc_app_sandbox_producer_launch=1 verdict=container-minted` in the same row,
// after ~24h and 28 of the last 250 outcome rows on that one lead.
func selfContradictedProducerBlocker(subtype string, r FeedbackRecord) (string, bool) {
	if !adhocProducerBlockerSubtype(subtype) {
		return "", false
	}
	text := strings.ToLower(strings.Join([]string{
		r.Target, r.Input, r.Oracle, r.OracleResult, r.Artifact, r.MemoryWrite,
	}, "\n"))
	if strings.Contains(text, "adhoc_app_sandbox_producer_launch=1") {
		return "adhoc_app_sandbox_producer_launch", true
	}
	for _, verdict := range []string{"launched", "container-minted", "deadline"} {
		if strings.Contains(text, "adhoc_app_sandbox_producer_launch_verdict="+verdict) ||
			strings.Contains(text, "verdict="+verdict) {
			return "adhoc_app_sandbox_producer_launch_verdict", true
		}
	}
	// The bare `adhoc_app_sandbox_producer_launch=0` is the COLLAPSED metric: it
	// fuses "LaunchServices REFUSED the bundle" (a real absent host capability)
	// with "LaunchServices ACCEPTED it and the marker missed the deadline"
	// (contention or a harness defect). admission-scan ALWAYS emits the
	// structured `adhoc_app_sandbox_producer_launch_verdict=` line beside it, so
	// a row that quotes the collapsed 0 while dropping the verdict has discarded
	// the only field that can admit the blocker — and the previous gate, which
	// only recognised the three accepted verdicts, let that shape through by
	// relabelling the subtype.
	//
	// Observed 2026-08-23: quicklook-security-qlgenerator-oob-read-conversion
	// (03:12Z) and apple-cve-cve-2026-28930-macos-26-5-spotlight (03:50Z) both
	// filed transient-infra/session-absent from
	// "adhoc_app_sandbox_producer=1 adhoc_app_sandbox_producer_launch=0" with no
	// verdict, while the fleet snapshot measured
	// adhoc_app_sandbox_producer_launch=1 on the same host and build.
	//
	// `refused` is the one verdict that names an absent host capability, and
	// `probe-error` means the measurement itself failed, so neither is a
	// self-contradiction and both keep their blocker semantics.
	if strings.Contains(text, "adhoc_app_sandbox_producer_launch=0") &&
		!strings.Contains(text, "verdict=refused") &&
		!strings.Contains(text, "verdict=probe-error") {
		return "adhoc_app_sandbox_producer_launch_verdict", true
	}
	return "", false
}

// observerArmBlockerSubtype names the resource-absence subtypes whose only
// credible evidence is an ARMED observer that then saw the host SESSION to be
// absent. `session-absent`/`gui-session` assert that no login/Aqua session
// exists — a claim the feedback-loop-optimizer skill says must be proven by the
// two live oracles (`stat -f %Su /dev/console` + `launchctl print gui/501`).
// device/hardware/companion absence are deliberately EXCLUDED: an observer can
// legitimately fail to arm BECAUSE the device is absent, so observer_armed=0 is
// not self-contradicting for those.
func observerArmBlockerSubtype(subtype string) bool {
	switch strings.ToLower(strings.TrimSpace(subtype)) {
	case "session-absent", "gui-session":
		return true
	default:
		return false
	}
}

// selfContradictedObserverBlocker refutes a SESSION-absence blocker whose OWN
// structured evidence shows the observer process never executed — not because
// the session was absent, but because the hunt sandbox DENIED a basic observer
// tool (rc=127 / EPERM / command-not-found). An observer that never ran cannot
// have measured the session to be absent, so the subtype has no evidentiary
// basis: the real state is a harness/sandbox defect (invalid-command), which
// must not park the lead on a fleet resource that no resource_delta will clear.
//
// Observed 2026-10-09: research-intel-iogpu-mdsid-datastream-gpuvirtualaddress-
// write-variants recorded transient-infra/session-absent/retry-later with
// oracle_result "/bin/ps denied Operation not permitted; rc=127; PID1 absent;
// OBSERVER_READY=0; TARGET_TRIGGER_SENT=0" — a sandbox denial of /bin/ps on a
// host (runtime-host.example) whose GUI session (gui/501) was demonstrably live. The row
// cheap-skipped 28 cycles because nothing re-checked whether the "absence" was
// real; the new beta Tart bases then re-woke it as a resource_delta and it
// re-fired the same "BLOCKED on hardware/state" banner.
//
// BOTH signals are required: the observer-never-armed marker AND an
// exec/permission-denial marker. observer_armed=0 alone is not enough (it can
// accompany a genuine absence); the denial marker is what proves the failure
// was the sandbox blocking the observer, orthogonal to session presence.
func selfContradictedObserverBlocker(subtype string, r FeedbackRecord) (string, bool) {
	if !observerArmBlockerSubtype(subtype) {
		return "", false
	}
	text := strings.ToLower(strings.Join([]string{
		r.Target, r.Input, r.Oracle, r.OracleResult, r.Artifact, r.MemoryWrite,
	}, "\n"))
	observerDidNotArm := strings.Contains(text, "observer_armed=0") ||
		strings.Contains(text, "observer_ready=0")
	if !observerDidNotArm {
		return "", false
	}
	for _, denial := range []string{"rc=127", "operation not permitted", "command not found", "permission denied"} {
		if strings.Contains(text, denial) {
			return "observer-exec-denied", true
		}
	}
	return "", false
}

// labBaseDemandRegisteredRefutation refutes a lab-base-absent claim whose OWN typed demand
// (RequiredBuild/RequiredBase/SIPEnabled) is now registered in config/lab-resources.yaml. It is the
// read-time mirror of applyFeedbackLabBaseAbsentRetype, which only types a row lab-base-absent while the
// demanded base is NOT registered: once the host auto-updates to that build (managed live-host bases) or
// the base is staged, the claim is false and must stop parking the lead and gating its verify actions.
// Nothing emits a lab-base resource_delta, so without this the 11 leads parked on 26C5056a while the host
// was older stayed parked after the host reached 26C5056a (2026-12-13).
func labBaseDemandRegisteredRefutation(subtype string, r FeedbackRecord) (string, bool) {
	if !strings.EqualFold(strings.TrimSpace(subtype), labBaseAbsentSubtype) {
		return "", false
	}
	if labBaseDemandRegistered(r) {
		return LabBaseRegisteredCapabilityMetric, true
	}
	return "", false
}
