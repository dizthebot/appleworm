package learning

import "testing"

const (
	tartVMResourceClosure   = "hard_wall:primitive=verify-vm;flag=not_applicable;failed=PRE_TARGET tart-vm: exact target artifact/consumer for browser:WebContent is not staged or available on M2;alternate=switch methodology or stage the artifact and reopen;root_cause=tart-vm methodology structurally requires a working Tart VM base for the exact target build"
	semanticHardWallClosure = "hard_wall:primitive=AppleJPEG JFIF trusted length OOB candidate;flag=not_applicable;failed=conversion bounded at aj_read_sof on 26A5425a;alternate=marker/table, entropy, restart shaping;root_cause=all attacker-controlled counts and strides are cross-checked before allocation"
)

func seedResourceParkedLead(t *testing.T, lead, closeReason string, blockedSet, blocked bool) {
	t.Helper()
	if _, err := LeadWorkspaceForKey(lead); err != nil {
		t.Fatalf("workspace for %s: %v", lead, err)
	}
	if err := CloseLeadWorkspace(lead, closeReason); err != nil {
		t.Fatalf("close %s: %v", lead, err)
	}
	withEscalationLock(func() {
		m := readEscalations()
		m[lead] = Escalation{
			LeadKey:                lead,
			Surface:                "browser:WebContent",
			Stage:                  StagePrimitive,
			Status:                 StatusOpen,
			Evidence:               "work/leads/" + lead + "/evidence/ips.txt",
			ResourceBlockerSubtype: "tart-vm",
			PreTargetBlocked:       blocked,
			PreTargetBlockedSet:    blockedSet,
		}
		writeEscalations(m)
	})
}

func updateLeadDossierForTest(t *testing.T, lead string, mutate func(*LeadWorkspaceManifest)) LeadWorkspaceManifest {
	t.Helper()
	info, err := LeadWorkspaceForKey(lead)
	if err != nil {
		t.Fatalf("workspace for %s: %v", lead, err)
	}
	dossier, ok := LeadDossierFor(info)
	if !ok {
		t.Fatalf("dossier missing for %s", lead)
	}
	mutate(&dossier)
	dossier.Paths = info
	if err := writeLeadManifest(info, dossier); err != nil {
		t.Fatalf("write dossier for %s: %v", lead, err)
	}
	return dossier
}

func openEscalationLeadKeys(t *testing.T) map[string]bool {
	t.Helper()
	out := map[string]bool{}
	for _, e := range ListEscalations("open") {
		out[e.LeadKey] = true
	}
	return out
}

// A dossier closed on a typed PRE_TARGET resource blocker whose escalation park a
// typed resource_delta already cleared must stop suppressing the lead: the
// resource is proven present again, so this is retry-later, not a dead lead.
func TestClearedResourceParkClosureStopsSuppressingLead(t *testing.T) {
	SetDataRoot(t.TempDir())
	const lead = "resource-park-cleared"
	seedResourceParkedLead(t, lead, tartVMResourceClosure, true, false)

	if !openEscalationLeadKeys(t)[lead] {
		t.Fatalf("cleared resource park stayed suppressed from recall/lease projection")
	}
	if block, ok := LeadDossierBudgetBlocked(lead, "race-toctou", "", ""); ok {
		t.Fatalf("cleared resource park still blocks the lease: %+v", block)
	}
	info, err := LeadWorkspaceForKey(lead)
	if err != nil {
		t.Fatalf("workspace: %v", err)
	}
	dossier, ok := LeadDossierFor(info)
	if !ok {
		t.Fatalf("dossier missing")
	}
	if subtype, ok := LeadDossierResourceParkSubtype(dossier); !ok || subtype != "tart-vm" {
		t.Fatalf("subtype=%q ok=%v want tart-vm", subtype, ok)
	}
	if LeadDossierClosureSuppresses(lead, dossier) {
		t.Fatalf("cleared resource park must not suppress")
	}
}

// Regression: a closed dossier may still carry an old PRE_TARGET resource close
// reason after a later, structured pass updated the manifest with real progress
// and left it closed. That is no longer a pure retry-later park. Resource recovery
// must not re-admit the stale escalation over the newer closed dossier state.
func TestPostClosureProgressKeepsClosedResourceParkOutOfRecall(t *testing.T) {
	SetDataRoot(t.TempDir())
	const lead = "closed-covered-resource-park"
	seedResourceParkedLead(t, lead, tartVMResourceClosure, true, false)
	dossier := updateLeadDossierForTest(t, lead, func(m *LeadWorkspaceManifest) {
		m.ClosedUnix = 100
		m.UpdatedUnix = 200
		m.LastOutcome = "parsed"
		m.LastEvidence = "work/leads/" + lead + "/evidence/current-build-triage.md"
		m.LastNote = "current-build triage left this historical instance closed"
	})

	if openEscalationLeadKeys(t)[lead] {
		t.Fatalf("closed post-closure dossier progress was re-admitted to recall")
	}
	if _, ok := LeadDossierBudgetBlocked(lead, "race-toctou", "", ""); !ok {
		t.Fatalf("closed post-closure dossier progress must stay lease-blocked")
	}
	if !LeadDossierClosureSuppresses(lead, dossier) {
		t.Fatalf("closed post-closure dossier progress must suppress")
	}
}

// Opposite edge 1: the resource is still absent. The lead must stay suppressed so
// it cannot re-enter the queue only to re-derive the identical PRE_TARGET blocker.
func TestStillParkedResourceClosureKeepsSuppressingLead(t *testing.T) {
	SetDataRoot(t.TempDir())
	const lead = "resource-park-still-blocked"
	seedResourceParkedLead(t, lead, tartVMResourceClosure, true, true)

	if openEscalationLeadKeys(t)[lead] {
		t.Fatalf("lead parked on an absent resource was re-admitted to recall/lease")
	}
	if _, ok := LeadDossierBudgetBlocked(lead, "race-toctou", "", ""); !ok {
		t.Fatalf("lead parked on an absent resource must stay lease-blocked")
	}
}

// Opposite edge 2: park state was never recorded. An unset park is not proof the
// resource returned, so the closure must keep suppressing.
func TestUnsetResourceParkClosureKeepsSuppressingLead(t *testing.T) {
	SetDataRoot(t.TempDir())
	const lead = "resource-park-unset"
	seedResourceParkedLead(t, lead, tartVMResourceClosure, false, false)

	if openEscalationLeadKeys(t)[lead] {
		t.Fatalf("unset park state was treated as a proven resource delta")
	}
	if _, ok := LeadDossierBudgetBlocked(lead, "race-toctou", "", ""); !ok {
		t.Fatalf("unset park state must stay lease-blocked")
	}
}

// Opposite edge 3: a real semantic hard wall must still suppress even when the
// escalation row happens to carry a cleared resource park. Only the typed
// PRE_TARGET resource closure is a park; an exploitability verdict is terminal.
func TestSemanticHardWallClosureStillSuppressesDespiteClearedPark(t *testing.T) {
	SetDataRoot(t.TempDir())
	const lead = "semantic-hard-wall"
	seedResourceParkedLead(t, lead, semanticHardWallClosure, true, false)

	if openEscalationLeadKeys(t)[lead] {
		t.Fatalf("semantic hard wall was re-admitted by the resource-park exemption")
	}
	if _, ok := LeadDossierBudgetBlocked(lead, "race-toctou", "", ""); !ok {
		t.Fatalf("semantic hard wall must stay lease-blocked")
	}
	info, err := LeadWorkspaceForKey(lead)
	if err != nil {
		t.Fatalf("workspace: %v", err)
	}
	dossier, _ := LeadDossierFor(info)
	if _, ok := LeadDossierResourceParkSubtype(dossier); ok {
		t.Fatalf("semantic hard wall must not classify as a typed resource park")
	}
	if !LeadDossierClosureSuppresses(lead, dossier) {
		t.Fatalf("semantic hard wall must suppress")
	}
}
