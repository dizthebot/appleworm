package learning

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// futureUnix is a package update stamp after any escalation row opened during the test.
func futureUnix() int64 { return time.Now().Unix() + 1000 }

func operatorWaitFixture(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	SetDataRoot(filepath.Join(root, "data", "learning"))
	ResetPackageStatusIndexCache()
	t.Cleanup(func() { SetDataRoot("data/learning"); ResetPackageStatusIndexCache() })
	return root
}

func writeTypedPackage(t *testing.T, root, name string, rec map[string]any) {
	t.Helper()
	dir := filepath.Join(root, "submissions", name)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(rec)
	if err := os.WriteFile(filepath.Join(dir, "PACKAGE_STATUS.json"), raw, 0o644); err != nil {
		t.Fatal(err)
	}
	ResetPackageStatusIndexCache()
}

func openEsc(t *testing.T, lead string, mutate func(*Escalation)) Escalation {
	t.Helper()
	OpenPrimitiveEscalation(lead, "surface", "", "note")
	for _, e := range ListEscalations("") {
		if e.LeadKey == lead {
			if mutate != nil {
				mutate(&e)
			}
			return e
		}
	}
	t.Fatalf("escalation %s missing", lead)
	return Escalation{}
}

func TestOperatorOwnedGatedReviewPackageMakesEscalationIneligible(t *testing.T) {
	root := operatorWaitFixture(t)
	const lead = "reachable-parser:quarantine_kext_xattr"
	writeTypedPackage(t, root, "1797213194-Quarantine-kext", map[string]any{
		"status": "gated-review", "owner": "operator", "lead": "yield:" + lead, "updated_unix": futureUnix(),
	})
	e := openEsc(t, lead, nil)
	if w, ok := EscalationAwaitingOperator(e); !ok || w.Kind != OperatorWaitPackageOwner {
		t.Fatalf("operator-owned gated-review must be awaiting-operator, got %+v ok=%v", w, ok)
	}
	if escalationLifecycleEligible(e) {
		t.Fatal("awaiting-operator escalation must not be lifecycle-eligible")
	}
	if _, ok := NextEscalation("w", 60); ok {
		t.Fatal("awaiting-operator escalation must not be leased by escalate-next")
	}
	if got := AwaitingOperatorEscalations(); len(got) != 1 || got[0].LeadKey != lead {
		t.Fatalf("typed awaiting list must expose the lead, got %+v", got)
	}
}

func TestAutonomousOwnedHoldPackageStaysEligible(t *testing.T) {
	root := operatorWaitFixture(t)
	const lead = "autonomous-hold-lead"
	writeTypedPackage(t, root, "1797000000-hold", map[string]any{
		"status": "hold", "owner": "autonomous", "lead": lead, "updated_unix": futureUnix(),
	})
	e := openEsc(t, lead, nil)
	if _, ok := EscalationAwaitingOperator(e); ok {
		t.Fatal("autonomous-owned hold must not be awaiting-operator")
	}
	if !escalationLifecycleEligible(e) {
		t.Fatal("autonomous-owned hold must stay eligible")
	}
}

func TestOperatorOwnedHoldWaitsButOwnerFlipReleases(t *testing.T) {
	root := operatorWaitFixture(t)
	const lead = "owner-flip-lead"
	writeTypedPackage(t, root, "1797000001-hold", map[string]any{
		"status": "hold", "owner": "operator", "lead": lead, "updated_unix": futureUnix(),
	})
	e := openEsc(t, lead, nil)
	if _, ok := EscalationAwaitingOperator(e); !ok {
		t.Fatal("operator-owned hold must be awaiting-operator")
	}
	writeTypedPackage(t, root, "1797000001-hold", map[string]any{
		"status": "hold", "owner": "autonomous", "lead": lead, "updated_unix": futureUnix(),
	})
	if _, ok := EscalationAwaitingOperator(e); ok || !escalationLifecycleEligible(e) {
		t.Fatal("owner back to autonomous must make the lead eligible again")
	}
}

func TestEscalationProgressNewerThanOperatorPackageReleasesLead(t *testing.T) {
	root := operatorWaitFixture(t)
	const lead = "progress-after-package"
	writeTypedPackage(t, root, "1797000002-pkg", map[string]any{
		"status": "gated-review", "owner": "operator", "lead": lead, "updated_unix": 2000,
	})
	e := openEsc(t, lead, func(e *Escalation) { e.LastProgressUnix = 1000 })
	if _, ok := EscalationAwaitingOperator(e); !ok {
		t.Fatal("package newer than progress must wait on the operator")
	}
	e.LastProgressUnix = 3000
	if _, ok := EscalationAwaitingOperator(e); ok {
		t.Fatal("escalation progress newer than the package update must release the lead")
	}
}

func sentTierChangeFixture(t *testing.T, root string) (Escalation, string) {
	t.Helper()
	const base = "1795097128-sent-icns"
	writeTypedPackage(t, root, base, map[string]any{"status": "sent", "owner": "operator", "lead": "sent-lead", "updated_unix": 1000})
	const lead = "leak|lead:icns-oob"
	OpenPrimitiveEscalation(lead, "icns", "", "note")
	if _, ok := SetEscalationBasePackage(lead, "submissions/"+base); !ok || !SetEscalationImpactTierChange(lead, true) {
		t.Fatal("typed base package / impact tier change must set")
	}
	for _, e := range ListEscalations("") {
		if e.LeadKey == lead {
			return e, "submissions/" + base
		}
	}
	t.Fatal("escalation missing")
	return Escalation{}, ""
}

func TestSentTierChangeWithoutAddendumStaysEligible(t *testing.T) {
	root := operatorWaitFixture(t)
	e, _ := sentTierChangeFixture(t, root)
	if _, ok := EscalationAwaitingOperator(e); ok {
		t.Fatal("no addendum yet: the addendum lane needs this escalation")
	}
	if !escalationLifecycleEligible(e) {
		t.Fatal("sent + ImpactTierChange without an addendum must stay eligible")
	}
}

func TestSentTierChangeWithNewerAddendumReadyIsAwaitingOperator(t *testing.T) {
	root := operatorWaitFixture(t)
	e, base := sentTierChangeFixture(t, root)
	e.LastProgressUnix = 1500
	writeTypedPackage(t, root, "1797213856-addendum", map[string]any{
		"status": "addendum-ready", "owner": "operator", "owner_reason": "portal-decision",
		"base_package": base, "updated_unix": 2000,
	})
	w, ok := EscalationAwaitingOperator(e)
	if !ok || w.Kind != OperatorWaitAddendumFiled {
		t.Fatalf("addendum-ready newer than progress must be awaiting-operator, got %+v ok=%v", w, ok)
	}
	if escalationLifecycleEligible(e) {
		t.Fatal("covered tier change must not be lifecycle-eligible")
	}
	// Escalation progress past the addendum re-opens the lead automatically.
	e.LastProgressUnix = 2500
	if _, ok := EscalationAwaitingOperator(e); ok {
		t.Fatal("progress newer than the addendum must release the lead")
	}
	if !escalationLifecycleEligible(e) {
		t.Fatal("progress newer than the addendum must make the lead eligible again")
	}
}
