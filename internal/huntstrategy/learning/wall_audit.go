package learning

import (
	"regexp"
	"sort"
	"strings"
	"time"
)

var preTargetWallRe = regexp.MustCompile(`(?i)\bfailed\s*=\s*PRE_TARGET\s+([a-z0-9-]+)\s*:`)

type WallAuditDecision string

const (
	WallAuditReopenNow       WallAuditDecision = "reopen_now"
	WallAuditRequeueResource WallAuditDecision = "requeue_on_resource"
	WallAuditNeedsHuman      WallAuditDecision = "needs_human"
	WallAuditStayWalled      WallAuditDecision = "stay_walled"
)

type WallAuditOptions struct {
	Apply bool
	Limit int
}

type WallAuditEntry struct {
	LeadKey         string            `json:"lead_key"`
	Surface         string            `json:"surface,omitempty"`
	Stage           Stage             `json:"stage,omitempty"`
	Decision        WallAuditDecision `json:"decision"`
	Category        string            `json:"category"`
	Reason          string            `json:"reason"`
	NextMutation    string            `json:"next_mutation,omitempty"`
	Attempts        int               `json:"attempts,omitempty"`
	ServicedSignals int               `json:"serviced_signals,omitempty"`
	Applied         bool              `json:"applied,omitempty"`
}

type WallAuditResult struct {
	Entries []WallAuditEntry `json:"entries"`
	Counts  map[string]int   `json:"counts"`
	Applied int              `json:"applied"`
}

func AuditWalledEscalations(opts WallAuditOptions) WallAuditResult {
	now := time.Now().Unix()
	active := activeFindingIdentities()
	serviced := servicedLeadAttempts()
	result := WallAuditResult{Counts: map[string]int{}}
	var release []string

	withEscalationLock(func() {
		m := readEscalations()
		for key, e := range m {
			if e.Status != StatusWalled {
				continue
			}
			entry := classifyWalledEscalation(key, e, active, serviced)
			result.Entries = append(result.Entries, entry)
		}
		sortWallAuditEntries(result.Entries)
		for _, entry := range result.Entries {
			result.Counts[string(entry.Decision)]++
			result.Counts["category:"+entry.Category]++
		}
		if !opts.Apply {
			return
		}
		limit := opts.Limit
		for i := range result.Entries {
			if limit > 0 && result.Applied >= limit {
				break
			}
			entry := &result.Entries[i]
			if entry.Decision != WallAuditReopenNow && entry.Decision != WallAuditRequeueResource {
				continue
			}
			e, ok := m[entry.LeadKey]
			if !ok || e.Status != StatusWalled {
				continue
			}
			e.Status = StatusOpen
			e.WallReason = ""
			e.NextMutation = entry.NextMutation
			e.LastAttemptUnix = now
			if entry.Decision == WallAuditReopenNow {
				e.AttemptsSinceProgress = 0
				e.PreTargetBlocked = false
				e.PreTargetBlockedSet = false
			} else {
				if e.AttemptsSinceProgress <= staleAttemptThreshold {
					e.AttemptsSinceProgress = staleAttemptThreshold + 1
				}
				e.PreTargetBlocked = true
				e.PreTargetBlockedSet = true
			}
			m[entry.LeadKey] = e
			entry.Applied = true
			result.Applied++
			release = append(release, entry.LeadKey)
		}
		if result.Applied > 0 {
			writeEscalations(m)
		}
	})

	for _, key := range release {
		ReleaseLead(key)
	}
	return result
}

func classifyWalledEscalation(key string, e Escalation, active findingIdentities, serviced map[string]int) WallAuditEntry {
	lead := strings.TrimSpace(e.LeadKey)
	if lead == "" {
		lead = strings.TrimSpace(key)
	}
	signals := serviced[escalationAliasKey(lead)]
	if signals == 0 {
		signals = serviced[escalationAliasKey(key)]
	}
	base := WallAuditEntry{
		LeadKey:         lead,
		Surface:         e.Surface,
		Stage:           e.Stage,
		Attempts:        e.Attempts,
		ServicedSignals: signals,
	}
	reason := strings.TrimSpace(e.WallReason)
	if strings.HasPrefix(strings.TrimSpace(e.LeadKey), "submissions/") || strings.HasPrefix(strings.ToLower(reason), "submitted:") {
		base.Decision = WallAuditStayWalled
		base.Category = "submitted-terminal"
		base.Reason = "submitted/package terminal row is not a wall-audit reopen candidate"
		return base
	}
	if isAdministrativeParkReason(reason) {
		if reason == autoBacklogDeferReason && signals > 0 {
			base.Decision = WallAuditReopenNow
			base.Category = "admin-park-serviced"
			base.Reason = "administrative backlog park conflicts with structured outcome/feedback service history"
			base.NextMutation = forcedWallAuditMutation("prior backlog park was false; structured outcomes/feedback show serviced attempts", reason)
			return base
		}
		if reason == autoQuarantineReason && activeEscalation(e, active) {
			base.Decision = WallAuditReopenNow
			base.Category = "admin-park-active"
			base.Reason = "administrative no-active-finding quarantine is false for this active escalation row"
			base.NextMutation = forcedWallAuditMutation("prior no-active-finding quarantine was false", reason)
			return base
		}
		base.Decision = WallAuditStayWalled
		base.Category = "admin-park-no-signal"
		base.Reason = "administrative park has no structured service/backing signal yet"
		return base
	}
	if subtype, ok := preTargetResourceWallSubtype(reason); ok {
		base.Decision = WallAuditRequeueResource
		base.Category = "resource-blocker:" + subtype
		base.Reason = "hard wall is a typed pre-target resource/admission blocker, not a semantic exploitability verdict"
		base.NextMutation = "RESOURCE_RECHECK: prior typed pre-target blocker failure_subtype=" + subtype + "; run cheap prerequisite/admission preflight first, then resume only if the resource is present. Prior wall: " + reason
		return base
	}
	if isHardwareStateOnlyWall(reason) {
		base.Decision = WallAuditRequeueResource
		base.Category = "resource-blocker"
		base.Reason = "wall names missing host/device/session state, not a semantic exploitability verdict"
		base.NextMutation = "RESOURCE_RECHECK: " + hardwareStateBlockedMutation(reason)
		return base
	}
	if !isRealHardWall(reason) {
		base.Decision = WallAuditReopenNow
		base.Category = "weak-hard-wall"
		base.Reason = "wall reason fails the hard-wall contract and must be retried or rewritten with full evidence"
		base.NextMutation = forcedWallAuditMutation("prior hard_wall was incomplete; produce a runtime artifact or a complete five-field hard wall", reason)
		return base
	}
	if strings.TrimSpace(e.Evidence) == "" {
		base.Decision = WallAuditNeedsHuman
		base.Category = "real-hard-wall-missing-evidence"
		base.Reason = "syntactically complete hard wall lacks a structured evidence path on the escalation row"
		return base
	}
	base.Decision = WallAuditStayWalled
	base.Category = "real-hard-wall"
	base.Reason = "complete hard wall stays closed until source/build/artifact provenance changes"
	return base
}

func preTargetResourceWallSubtype(reason string) (string, bool) {
	match := preTargetWallRe.FindStringSubmatch(reason)
	if len(match) != 2 {
		return "", false
	}
	subtype := strings.ToLower(strings.TrimSpace(match[1]))
	switch subtype {
	case "tart-vm", "producer-absent", "consumer-absent", "session-absent", "hardware-absent", "device-absent", "companion-absent", "gui-session", "signing-profile", "prerequisite-missing", "host-policy":
		return subtype, true
	default:
		return "", false
	}
}

func forcedWallAuditMutation(prefix, prior string) string {
	prior = strings.TrimSpace(prior)
	if prior != "" {
		prior = "; prior_wall=" + prior
	}
	return "FORCED_REVERIFY: " + strings.TrimSpace(prefix) + "; TARGET_TRIGGER_SENT only after observer armed; GATE0_ARTIFACT or complete FLAG_NOT_CAPTURED=hard_wall required" + prior
}

func sortWallAuditEntries(entries []WallAuditEntry) {
	sort.Slice(entries, func(i, j int) bool {
		pi, pj := wallAuditDecisionPriority(entries[i]), wallAuditDecisionPriority(entries[j])
		if pi != pj {
			return pi > pj
		}
		if entries[i].ServicedSignals != entries[j].ServicedSignals {
			return entries[i].ServicedSignals > entries[j].ServicedSignals
		}
		if entries[i].Attempts != entries[j].Attempts {
			return entries[i].Attempts > entries[j].Attempts
		}
		return entries[i].LeadKey < entries[j].LeadKey
	})
}

func wallAuditDecisionPriority(entry WallAuditEntry) int {
	switch entry.Decision {
	case WallAuditReopenNow:
		return 400
	case WallAuditRequeueResource:
		return 300
	case WallAuditNeedsHuman:
		return 200
	case WallAuditStayWalled:
		if entry.Category == "real-hard-wall" || entry.Category == "submitted-terminal" {
			return 0
		}
		return 100
	default:
		return 0
	}
}

// LeadDossierResourceParkSubtype returns the typed PRE_TARGET resource/admission
// blocker a CLOSED lead dossier names in its close_reason, if any.
//
// A dossier closed on such a blocker is an event-driven PARK, not a semantic
// exploitability verdict: no amount of elapsed time makes a Tart base, a staged
// producer pair, a live consumer, a signing identity, or a device exist, and the
// escalation layer already models that with ResourceBlockerSubtype /
// PreTargetBlocked, cleared by a typed resource_delta. The dossier layer had no
// such distinction, so an infra absence was written as a terminal closure and the
// closed-dossier suppressors (recall/lease eligibility, lead-budget block,
// bounty/research rank) deleted the lead permanently. That is the exact
// "an infra failure is retry-later, NEVER negative learning that marks the
// affected leads dead" rule inverted.
//
// Measured on 26A5425a: 204 of 388 closed dossiers carried a typed PRE_TARGET
// resource wall (producer-absent 103, tart-vm 77, consumer-absent 20,
// signing-profile 2, hardware-absent 2) and 20 of those had ALREADY had their
// escalation park cleared by a recorded resource_delta -- including
// project_webkit_cve43699_yarr_takebacktracks_oobwrite and
// apple-cve-cve-2026-64692-macos-26-6-heimdal -- while the stale closure kept
// suppressing them.
func LeadDossierResourceParkSubtype(m LeadWorkspaceManifest) (string, bool) {
	if !strings.EqualFold(strings.TrimSpace(m.Status), "closed") {
		return "", false
	}
	return preTargetResourceWallSubtype(m.CloseReason)
}

// leadResourceParkCleared reports whether the escalation layer has already
// recorded a typed resource_delta that un-parked this lead. Read lock-free on
// purpose: it is an advisory admission check that runs from inside
// escalation-locked and unlocked call paths alike, and a marginally stale read
// only delays re-admission by one cycle.
func leadResourceParkCleared(leadKey string) bool {
	keys := escalationResourceLeadKeys(leadKey)
	if len(keys) == 0 {
		return false
	}
	m, ok := readEscalationsOnce()
	if !ok {
		return false
	}
	want := map[string]bool{}
	for _, key := range keys {
		want[strings.ToLower(strings.TrimSpace(key))] = true
	}
	for key, e := range m {
		if !want[strings.ToLower(strings.TrimSpace(key))] &&
			!want[strings.ToLower(strings.TrimSpace(e.LeadKey))] {
			continue
		}
		if escalationResourceParkCleared(e) {
			return true
		}
	}
	return false
}

// escalationResourceParkCleared reports that this escalation row was explicitly
// parked on a resource and then explicitly un-parked by a typed resource_delta.
// An unset park state is NOT a clear: it means the resource was never proven
// present, so the closure keeps suppressing.
func escalationResourceParkCleared(e Escalation) bool {
	return e.PreTargetBlockedSet && !e.PreTargetBlocked
}

func leadDossierHasPostClosureOutcome(m LeadWorkspaceManifest) bool {
	if m.ClosedUnix <= 0 || m.UpdatedUnix <= m.ClosedUnix {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(m.LastOutcome)) {
	case "parsed", "rejected", "wall", "quarantined", "illegal", "covered", "submitted":
		return true
	default:
		return false
	}
}

// LeadDossierClosureSuppresses reports whether a closed lead dossier may act as a
// terminal suppressor for recall projection, leasing, lead-budget, and ranking.
//
// Semantic closures always suppress. A typed PRE_TARGET resource park suppresses
// only while the resource is still absent; once a typed resource_delta has
// cleared the escalation park for that lead, the stale closure must stop
// deleting the lead. Leads whose resource is still missing stay suppressed, so
// this cannot flood the queue with rows that would only re-derive the identical
// PRE_TARGET blocker.
func LeadDossierClosureSuppresses(leadKey string, m LeadWorkspaceManifest) bool {
	if !strings.EqualFold(strings.TrimSpace(m.Status), "closed") {
		return false
	}
	if leadDossierHasPostClosureOutcome(m) {
		return true
	}
	if _, ok := LeadDossierResourceParkSubtype(m); !ok {
		return true
	}
	key := strings.TrimSpace(leadKey)
	if key == "" {
		key = strings.TrimSpace(m.LeadKey)
	}
	return !leadResourceParkCleared(key)
}

// leadDossierClosureSuppressesEscalation is the lock-safe variant used from
// inside escalation-locked call paths, where the escalation row is already in
// hand and no second read of the store is warranted.
func leadDossierClosureSuppressesEscalation(e Escalation, m LeadWorkspaceManifest) bool {
	if !strings.EqualFold(strings.TrimSpace(m.Status), "closed") {
		return false
	}
	if leadDossierHasPostClosureOutcome(m) {
		return true
	}
	if _, ok := LeadDossierResourceParkSubtype(m); !ok {
		return true
	}
	return !escalationResourceParkCleared(e)
}
