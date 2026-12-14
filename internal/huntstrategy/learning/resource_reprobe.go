package learning

import (
	"encoding/json"
	"os"
	"sort"
	"strings"
	"time"
)

// Resource-park re-probe. filterAutonomousBlockedProducerRows removes every
// pre_target_blocked escalation from autonomous leasing, and a producer-absent
// park clears only via a lead-scoped resource delta that needs the lead
// re-leased -- a deadlock that freezes leads forever even after the host
// capability returns (see scripts/self_audit.py run_escalation_resource_rot_audit).
//
// This re-admits a BOUNDED batch of the oldest App-Sandbox-producer parks so each
// lead is leased once and records its OWN honest oracle result: if the producer
// still cannot run for that lead it re-parks (fresh LastAttemptUnix plus the
// ResourceReprobeUnix stamp keep it out of the next batch for a full rot window);
// if it runs it proceeds to the target. It does NOT assert a resource delta --
// that would lie for a mislabeled lead and is the 2026-08-22 ShareKit
// fleet-clear failure mode.
//
// All gates are typed: the capability gate reads a measured admission metric
// keyed PER SUBTYPE by resourceReprobeSubtypes (adhoc_app_sandbox_producer_launch
// for the App-Sandbox-producer family; GUISessionAquaCapabilityMetric for
// gui-session, a SIP-on Tart Aqua session being a different measured fact from
// a bare-metal ad-hoc launch), the subtype gate reads ResourceBlockerSubtype,
// and the build-pair exclusion reads the typed Strategy plus the queue-kind
// namespace prefix of the lead key. Hardware/peer parks carry their own
// subtypes (hardware-absent, device-absent, companion-absent) and are excluded
// by the subtype gate; a hardware lead mislabeled producer-absent costs one
// bounded retest and re-parks, which is the honest outcome.
//
// gui-session was missing from this allowlist entirely until 2026-10-18: 40
// real escalations (incl. CVE-2026-43652) parked on it and none were ever
// reprobed, most going 40-70+ days stale with no path back regardless of
// whether the underlying SIP-on Tart Aqua session became available.

const resourceReprobeCapabilityMetric = "adhoc_app_sandbox_producer_launch"

// LabBaseRegisteredCapabilityMetric is the PER-PARK capability for lab-base-absent: the exact Tart
// build/base this park's own typed demand names (Escalation.RequiredBuild/RequiredBase) is now
// registered in config/lab-resources.yaml. It is not a host-wide AdmissionCapabilityValues metric:
// a registered 26C5056a base re-admits only parks that demanded 26C5056a, never one waiting on an
// absent historical victim base, and an undeclared demand never re-admits.
const LabBaseRegisteredCapabilityMetric = "lab_base_registered_for_park"

// labBaseDemandRegistered reports whether a row's OWN typed lab-base demand is registered in the typed
// lab inventory. Undeclared demand or an unreadable inventory is never "registered".
var labBaseDemandRegistered = func(r FeedbackRecord) bool {
	registered, declared := FeedbackRequiredLabBaseRegistered(r)
	return declared && registered
}

var labBaseParkRegistered = func(e Escalation) bool {
	rec := FeedbackRecord{RequiredBuild: e.RequiredBuild, RequiredBase: e.RequiredBase, SIPEnabled: e.RequiredSIPOn}
	// The parking row's typed host build lets FeedbackRequiredLabBaseRegistered apply its single
	// hostExactRequirementSuperseded rule; a park without one never supersedes.
	if hb := strings.TrimSpace(e.RequiredHostBuild); hb != "" {
		rec.HostEnv = &HostEnv{Build: hb}
	}
	return labBaseDemandRegistered(rec)
}

func resourceReprobeCapabilityValue(values map[string]int, metric string, e Escalation) int {
	if metric == LabBaseRegisteredCapabilityMetric {
		if labBaseParkRegistered(e) {
			return 1
		}
		return 0
	}
	return values[metric]
}

// ResourceReprobeRow is one re-admitted (or candidate) lead.
type ResourceReprobeRow struct {
	Key           string `json:"key"`
	LeadKey       string `json:"lead_key"`
	Subtype       string `json:"subtype"`
	Surface       string `json:"surface"`
	AgeDays       int    `json:"age_days"`
	Capability    string `json:"capability"`
	CapabilityVal int    `json:"capability_value"`
}

// ResourceReprobeResult summarizes a re-probe pass. Capability/CapabilityVal
// are populated only when every subtype considered this pass required the
// SAME measured metric (the historical, still-common case); a pass that mixes
// subtypes gated by different capabilities leaves them blank rather than
// naming just one of several -- see each ResourceReprobeRow for the metric
// that actually gated or cleared that specific row.
type ResourceReprobeResult struct {
	MaxN            int                  `json:"max_n"`
	RotDays         float64              `json:"rot_days"`
	DryRun          bool                 `json:"dry_run"`
	Capability      string               `json:"capability"`
	CapabilityVal   int                  `json:"capability_value"`
	Gated           bool                 `json:"gated_noop"`
	Eligible        int                  `json:"eligible"`
	Young           int                  `json:"excluded_young"`
	BuildPair       int                  `json:"excluded_build_pair"`
	OutOfScope      int                  `json:"excluded_out_of_scope"`
	CapabilityGated int                  `json:"excluded_capability_gated"`
	Reprobed        []ResourceReprobeRow `json:"reprobed"`
}

// resourceReprobeSubtypes maps each reprobe-eligible resource-absence subtype
// to the measured admission-capability metric that must be positive before a
// park of that subtype may be re-admitted. producer-absent/consumer-absent/
// session-absent share resourceReprobeCapabilityMetric (the App-Sandbox-
// producer family); gui-session uses its own metric, because a SIP-on Tart
// base reaching a live Aqua/console session is a different measured fact than
// a bare-metal/SIP-off ad-hoc App-Sandbox launch, and reusing the wrong metric
// would re-admit a gui-session park on evidence that proves nothing about it.
var resourceReprobeSubtypes = map[string]string{
	"producer-absent": resourceReprobeCapabilityMetric,
	"consumer-absent": resourceReprobeCapabilityMetric,
	"session-absent":  resourceReprobeCapabilityMetric,
	"gui-session":     GUISessionAquaCapabilityMetric,
	// tart-vm: a live configured SIP-on base booting and executing a guest
	// (verify-vm) refutes "the Tart fleet is unavailable". Historical-pair
	// parks (N-1 victim base absent) are not refuted by it and stay excluded
	// via escalationLeadIsBuildPair.
	"tart-vm": TartSIPOnGuestExecCapabilityMetric,
	// lab-base-absent: gated PER PARK on its own typed demand (LabBaseRegisteredCapabilityMetric).
	"lab-base-absent": LabBaseRegisteredCapabilityMetric,
}

// ResourceReprobeSubtypes returns a copy of the subtype -> measured-capability
// map so non-Go consumers (scripts/self_audit.py) derive the reprobe-eligible
// set from this single definition instead of keeping a parallel copy.
func ResourceReprobeSubtypes() map[string]string {
	out := make(map[string]string, len(resourceReprobeSubtypes))
	for k, v := range resourceReprobeSubtypes {
		out[k] = v
	}
	return out
}

// Typed build-pair strategies: their producer-absent names a staged N-1 image,
// not an App-Sandbox producer, so launch=1 says nothing about them.
var resourceReprobeBuildPairStrategies = map[string]bool{
	"apple-cve-variant":        true,
	"variant-diff":             true,
	"disasm-diff":              true,
	"cve-miss-review":          true,
	"cve-variant":              true,
	"changed-leaf-attribution": true,
}

// Queue-kind namespaces of build-pair lead keys. These are structured key
// prefixes minted by the queue producers, not prose.
var resourceReprobeBuildPairKeyPrefixes = []string{
	"apple-cve-cve-",
	"ipsw-cross-version-diff:",
	"variant-diff:",
	"cve-miss-review:",
	"research-intel-apple-cve-variant-",
	"research-intel-apple-cve-target-map-",
}

// Queue-kind namespaces whose resource absence is NOT the local App-Sandbox
// producer: firmware-static-lead rows need an iOS/iPadOS device, and
// blocker-unlock rows are meta queue rows, not leads with a target.
var resourceReprobeOutOfScopeKeyPrefixes = []string{
	"fsl_",
	"bridge-fsl-",
	"chain-synthesis:fsl_",
	"blocker-unlock:",
}

// resourceReprobeCanonicalLead folds the yield alias namespaces onto one lead so
// a lead parked under both `X` and `yield:X` takes one batch slot and is
// re-admitted under every alias at once.
func resourceReprobeCanonicalLead(e Escalation, key string) string {
	lead := strings.TrimSpace(e.LeadKey)
	if lead == "" {
		lead = strings.TrimSpace(key)
	}
	lead = strings.ToLower(lead)
	for _, p := range []string{"yield:", "yield_"} {
		lead = strings.TrimPrefix(lead, p)
	}
	return lead
}

func escalationLeadOutOfReprobeScope(e Escalation, key string) bool {
	lead := resourceReprobeCanonicalLead(e, key)
	for _, p := range resourceReprobeOutOfScopeKeyPrefixes {
		if strings.HasPrefix(lead, p) {
			return true
		}
	}
	return false
}

// escalationLeadIsBuildPair excludes a staged-build-pair-diff lead from
// reprobe ONLY for the App-Sandbox-producer capability family: the exclusion
// exists because such leads were never really blocked by producer-launch in
// the first place (see the package comment), reasoning that does not transfer
// to an unrelated capability. A CVE-advisory lead keyed apple-cve-cve-* (e.g.
// CVE-2026-43652) can be genuinely, correctly gui-session-blocked for its own
// real reason, so it must not be folded into the build-pair exclusion meant
// for a different capability.
func escalationLeadIsBuildPair(e Escalation) bool {
	switch resourceReprobeRequiredCapability(e.ResourceBlockerSubtype) {
	case resourceReprobeCapabilityMetric, TartSIPOnGuestExecCapabilityMetric:
		// producer-absent family: build-pair leads were never producer-blocked.
		// tart-vm: a build-pair lead's blocker is an absent N-1 historical
		// victim base, which a healthy current SIP-on fleet does not refute.
	default:
		return false
	}
	if resourceReprobeBuildPairStrategies[strings.ToLower(strings.TrimSpace(e.Strategy))] {
		return true
	}
	key := resourceReprobeCanonicalLead(e, "")
	for _, p := range resourceReprobeBuildPairKeyPrefixes {
		if strings.HasPrefix(key, p) {
			return true
		}
	}
	return false
}

func escalationResourceParked(e Escalation) bool {
	_, ok := resourceReprobeSubtypes[strings.ToLower(strings.TrimSpace(e.ResourceBlockerSubtype))]
	return e.Status == StatusOpen && e.PreTargetBlocked && ok
}

// resourceReprobeRequiredCapability names the admission-capability metric that
// must be positive before a park of this subtype may be re-admitted. Empty
// means the subtype is not reprobe-eligible at all.
func resourceReprobeRequiredCapability(subtype string) string {
	return resourceReprobeSubtypes[strings.ToLower(strings.TrimSpace(subtype))]
}

func escalationParkAgeKey(e Escalation) int64 {
	if e.LastAttemptUnix > 0 {
		return e.LastAttemptUnix
	}
	if e.LastProgressUnix > 0 {
		return e.LastProgressUnix
	}
	return e.OpenedUnix
}

// ReprobeAppSandboxResourceParks re-admits up to maxN of the oldest App-Sandbox-
// producer parks older than rotDays for one honest retest. It is a no-op unless
// the measured capability adhoc_app_sandbox_producer_launch is positive. With
// dryRun it computes the selection without mutating the ledger.
func ReprobeAppSandboxResourceParks(maxN int, rotDays float64, dryRun bool) ResourceReprobeResult {
	return reprobeAppSandboxResourceParksAt(maxN, rotDays, dryRun, time.Now().Unix())
}

func reprobeAppSandboxResourceParksAt(maxN int, rotDays float64, dryRun bool, now int64) ResourceReprobeResult {
	if maxN <= 0 {
		maxN = 10
	}
	if rotDays <= 0 {
		rotDays = 7
	}
	res := ResourceReprobeResult{MaxN: maxN, RotDays: rotDays, DryRun: dryRun}
	values := AdmissionCapabilityValues()
	cutoff := now - int64(rotDays*86400)
	apply := func(m map[string]Escalation) bool {
		type group struct {
			lead string
			keys []string
			e    Escalation // oldest member: drives ordering and the report row
		}
		groups := map[string]*group{}
		blocked := map[string]bool{} // canonical leads with any too-young alias
		seenMetrics := map[string]bool{}
		for key, e := range m {
			if !escalationResourceParked(e) {
				continue
			}
			if escalationLeadIsBuildPair(e) {
				res.BuildPair++
				continue
			}
			if escalationLeadOutOfReprobeScope(e, key) {
				res.OutOfScope++
				continue
			}
			lead := resourceReprobeCanonicalLead(e, key)
			if escalationParkAgeKey(e) > cutoff || e.ResourceReprobeUnix > cutoff {
				res.Young++
				blocked[lead] = true
				continue
			}
			// Each subtype is gated by its OWN measured capability: a mixed
			// batch of (say) producer-absent and gui-session parks must not
			// let one shared capability value stand in for the other.
			metric := resourceReprobeRequiredCapability(e.ResourceBlockerSubtype)
			seenMetrics[metric] = true
			if resourceReprobeCapabilityValue(values, metric, e) <= 0 {
				res.CapabilityGated++
				blocked[lead] = true
				continue
			}
			g := groups[lead]
			if g == nil {
				g = &group{lead: lead, e: e}
				groups[lead] = g
			} else if escalationParkAgeKey(e) < escalationParkAgeKey(g.e) {
				g.e = e
			}
			g.keys = append(g.keys, key)
		}
		// Preserve the historical single-scalar summary when every row this
		// pass agreed on one capability; a mixed pass leaves it blank rather
		// than naming only one of several (see each row's own Capability).
		if len(seenMetrics) == 1 {
			for metric := range seenMetrics {
				res.Capability = metric
				res.CapabilityVal = values[metric]
			}
		}
		var cands []*group
		for lead, g := range groups {
			if blocked[lead] {
				continue
			}
			sort.Strings(g.keys)
			cands = append(cands, g)
		}
		res.Eligible = len(cands)
		res.Gated = res.Eligible == 0 && res.CapabilityGated > 0
		sort.SliceStable(cands, func(i, j int) bool {
			ai, aj := escalationParkAgeKey(cands[i].e), escalationParkAgeKey(cands[j].e)
			if ai != aj {
				return ai < aj
			}
			return cands[i].lead < cands[j].lead
		})
		if len(cands) > maxN {
			cands = cands[:maxN]
		}
		changed := false
		for _, g := range cands {
			metric := resourceReprobeRequiredCapability(g.e.ResourceBlockerSubtype)
			res.Reprobed = append(res.Reprobed, ResourceReprobeRow{
				Key:           strings.Join(g.keys, ","),
				LeadKey:       g.e.LeadKey,
				Subtype:       g.e.ResourceBlockerSubtype,
				Surface:       g.e.Surface,
				AgeDays:       int((now - escalationParkAgeKey(g.e)) / 86400),
				Capability:    metric,
				CapabilityVal: resourceReprobeCapabilityValue(values, metric, g.e),
			})
			if dryRun {
				continue
			}
			for _, key := range g.keys {
				e := m[key]
				e.PreTargetBlocked = false
				e.PreTargetBlockedSet = true
				e.ResourceBlockerSubtype = ""
				e.ResourceReprobeUnix = now
				m[key] = e
			}
			changed = true
		}
		return changed
	}
	if dryRun {
		m, _ := readEscalationsOnce()
		if m == nil {
			m = map[string]Escalation{}
		}
		apply(m)
		return res
	}
	withEscalationLock(func() {
		m := readEscalations()
		if apply(m) {
			writeEscalations(m)
		}
	})
	appendResourceReprobeLedger(res, now)
	return res
}

// ResourceReprobeLedgerFile is the typed audit trail of every re-admission.
func ResourceReprobeLedgerFile() string { return dataPath("escalation_reprobe.jsonl") }

type resourceReprobeLedgerRow struct {
	Unix          int64  `json:"unix"`
	Key           string `json:"key"`
	LeadKey       string `json:"lead_key"`
	Subtype       string `json:"cleared_subtype"`
	AgeDays       int    `json:"age_days"`
	Capability    string `json:"capability"`
	CapabilityVal int    `json:"capability_value"`
	Mechanism     string `json:"mechanism"`
}

func appendResourceReprobeLedger(res ResourceReprobeResult, now int64) {
	if res.DryRun || len(res.Reprobed) == 0 {
		return
	}
	f, err := os.OpenFile(ResourceReprobeLedgerFile(), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return
	}
	defer f.Close()
	enc := json.NewEncoder(f)
	for _, r := range res.Reprobed {
		_ = enc.Encode(resourceReprobeLedgerRow{
			Unix: now, Key: r.Key, LeadKey: r.LeadKey, Subtype: r.Subtype, AgeDays: r.AgeDays,
			Capability: r.Capability, CapabilityVal: r.CapabilityVal,
			Mechanism: "re-lease-honest-retest",
		})
	}
}
