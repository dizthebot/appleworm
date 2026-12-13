package learning

import (
	"encoding/json"
	"os"
	"testing"
	"time"
)

const reprobeNow = int64(2_000_000_000)
const reprobeOld = reprobeNow - 30*86400

func writeReprobeLedger(t *testing.T, rows map[string]Escalation) {
	t.Helper()
	b, err := json.Marshal(rows)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(escalationsFile(), b, 0o644); err != nil {
		t.Fatal(err)
	}
}

func reprobeSetup(t *testing.T, launch string, rows map[string]Escalation) {
	t.Helper()
	SetDataRoot(t.TempDir())
	t.Cleanup(func() { SetDataRoot("data/learning") })
	writeAdmissionSnapshot(t, `{"unix":1,"values":{"adhoc_app_sandbox_producer":1,"adhoc_app_sandbox_producer_launch":`+launch+`}}`)
	writeReprobeLedger(t, rows)
}

func parkedRow(leadKey, strategy, subtype string, lastAttempt int64) Escalation {
	return Escalation{
		LeadKey:                leadKey,
		Surface:                "Spotlight importer",
		Strategy:               strategy,
		Stage:                  StagePrimitive,
		Status:                 StatusOpen,
		Evidence:               "work/leads/x/evidence.txt",
		PreTargetBlocked:       true,
		PreTargetBlockedSet:    true,
		ResourceBlockerSubtype: subtype,
		LastAttemptUnix:        lastAttempt,
		OpenedUnix:             lastAttempt,
	}
}

func reprobeLedger(t *testing.T) map[string]Escalation {
	t.Helper()
	m, _ := readEscalationsOnce()
	return m
}

func TestReprobeReadmitsOnlyAppSandboxParks(t *testing.T) {
	reprobeSetup(t, "1", map[string]Escalation{
		"appsb":       parkedRow("reachable-parser:spotlight_importer-foo", "", "producer-absent", reprobeOld),
		"buildpair":   parkedRow("lead-a", "apple-cve-variant", "producer-absent", reprobeOld),
		"buildpairkn": parkedRow("ipsw-cross-version-diff:macos:foo", "", "producer-absent", reprobeOld),
		"buildpairri": parkedRow("yield:research-intel-apple-cve-target-map-cve-2025-1-macos", "", "producer-absent", reprobeOld),
		"tartvm":      parkedRow("reachable-parser:kext-foo", "", "tart-vm", reprobeOld),
		"hw":          parkedRow("ble-adv-walk", "", "hardware-absent", reprobeOld),
	})
	res := reprobeAppSandboxResourceParksAt(10, 7, false, reprobeNow)
	if res.Gated || res.Eligible != 1 || res.BuildPair != 3 {
		t.Fatalf("gated=%v eligible=%d buildpair=%d want false/1/3", res.Gated, res.Eligible, res.BuildPair)
	}
	m := reprobeLedger(t)
	if e := m["appsb"]; e.PreTargetBlocked || e.ResourceBlockerSubtype != "" || e.ResourceReprobeUnix != reprobeNow {
		t.Fatalf("App-Sandbox park must be re-admitted and stamped: %+v", e)
	}
	if !escalationImmediatelyEligible(m["appsb"], reprobeNow) {
		t.Fatalf("re-admitted lead must become immediately eligible for leasing")
	}
	for _, k := range []string{"buildpair", "buildpairkn", "buildpairri", "tartvm", "hw"} {
		if !m[k].PreTargetBlocked {
			t.Fatalf("%s must stay parked", k)
		}
	}
}

func TestReprobeNoOpWhenProducerDoesNotLaunch(t *testing.T) {
	reprobeSetup(t, "0", map[string]Escalation{
		"appsb": parkedRow("reachable-parser:a", "", "producer-absent", reprobeOld),
	})
	res := reprobeAppSandboxResourceParksAt(10, 7, false, reprobeNow)
	if !res.Gated || len(res.Reprobed) != 0 {
		t.Fatalf("launch=0 must be a gated no-op: %+v", res)
	}
	if !reprobeLedger(t)["appsb"].PreTargetBlocked {
		t.Fatalf("launch=0: park is correct and must stay")
	}
}

func TestReprobeBoundedOldestFirstAndSkipsYoung(t *testing.T) {
	reprobeSetup(t, "1", map[string]Escalation{
		"old":   parkedRow("reachable-parser:a", "", "consumer-absent", reprobeOld-200),
		"mid":   parkedRow("reachable-parser:b", "", "session-absent", reprobeOld-100),
		"newer": parkedRow("reachable-parser:c", "", "producer-absent", reprobeOld),
		"young": parkedRow("reachable-parser:d", "", "producer-absent", reprobeNow-86400),
	})
	res := reprobeAppSandboxResourceParksAt(2, 7, false, reprobeNow)
	if res.Eligible != 3 || res.Young != 1 || len(res.Reprobed) != 2 {
		t.Fatalf("eligible=%d young=%d reprobed=%d want 3/1/2", res.Eligible, res.Young, len(res.Reprobed))
	}
	if res.Reprobed[0].Key != "old" || res.Reprobed[1].Key != "mid" {
		t.Fatalf("want oldest two, got %+v", res.Reprobed)
	}
	m := reprobeLedger(t)
	if !m["newer"].PreTargetBlocked || !m["young"].PreTargetBlocked {
		t.Fatalf("over-bound and young parks must stay")
	}
}

func TestReprobeIdempotentAfterRepark(t *testing.T) {
	// A lead re-admitted then re-parked by its own retest WITHOUT updating
	// LastAttemptUnix must not be re-selected inside the rot window.
	row := parkedRow("reachable-parser:a", "", "producer-absent", reprobeOld)
	row.ResourceReprobeUnix = reprobeNow - 86400
	reprobeSetup(t, "1", map[string]Escalation{"a": row})
	res := reprobeAppSandboxResourceParksAt(10, 7, false, reprobeNow)
	if len(res.Reprobed) != 0 || res.Young != 1 {
		t.Fatalf("recently re-probed lead must not be re-selected: %+v", res)
	}
}

func TestReprobeDryRunDoesNotMutate(t *testing.T) {
	reprobeSetup(t, "1", map[string]Escalation{
		"appsb": parkedRow("quicklook_handler-foo", "", "producer-absent", reprobeOld),
	})
	res := reprobeAppSandboxResourceParksAt(10, 7, true, reprobeNow)
	if len(res.Reprobed) != 1 || !res.DryRun {
		t.Fatalf("dry-run must list the candidate: %+v", res)
	}
	if !reprobeLedger(t)["appsb"].PreTargetBlocked {
		t.Fatalf("dry-run must NOT clear the park")
	}
}

func TestReprobeFoldsAliasesAndSkipsFirmwareAndMeta(t *testing.T) {
	reprobeSetup(t, "1", map[string]Escalation{
		"x":       parkedRow("research-intel-foo", "", "session-absent", reprobeOld),
		"yield:x": parkedRow("yield:research-intel-foo", "", "session-absent", reprobeOld-50),
		"fsl":     parkedRow("bridge-fsl-ipados-23e254-foo", "", "consumer-absent", reprobeOld-500),
		"meta":    parkedRow("blocker-unlock:method-rotation:foo", "", "producer-absent", reprobeOld-500),
	})
	res := reprobeAppSandboxResourceParksAt(1, 7, false, reprobeNow)
	if res.Eligible != 1 || res.OutOfScope != 2 || len(res.Reprobed) != 1 {
		t.Fatalf("eligible=%d out_of_scope=%d reprobed=%d want 1/2/1", res.Eligible, res.OutOfScope, len(res.Reprobed))
	}
	m := reprobeLedger(t)
	if m["x"].PreTargetBlocked || m["yield:x"].PreTargetBlocked {
		t.Fatalf("both aliases must be re-admitted together in one slot")
	}
	if !m["fsl"].PreTargetBlocked || !m["meta"].PreTargetBlocked {
		t.Fatalf("firmware and meta rows must stay parked")
	}
}

// gui-session parks need a live SIP-on Aqua-session proof, not a bare-metal
// ad-hoc App-Sandbox launch. A high adhoc_app_sandbox_producer_launch alone
// must never clear them -- that was the bug: 40 real gui-session parks (incl.
// CVE-2026-43652) went stale for 40-70+ days because the subtype was missing
// from the reprobe allowlist entirely.
func TestReprobeGuiSessionGatedByOwnAquaCapabilityNotProducerLaunch(t *testing.T) {
	reprobeSetup(t, "1", map[string]Escalation{
		"gui": parkedRow("yield:apple-cve-cve-2026-43652-macos-26-5-sandbox", "", "gui-session", reprobeOld),
	})
	res := reprobeAppSandboxResourceParksAt(10, 7, false, reprobeNow)
	if len(res.Reprobed) != 0 {
		t.Fatalf("gui-session must stay parked while only producer_launch is positive: %+v", res)
	}
	if !reprobeLedger(t)["gui"].PreTargetBlocked {
		t.Fatalf("gui-session park must survive a pass gated only by producer_launch")
	}
}

func TestReprobeGuiSessionReadmittedWhenAquaCapabilityPositive(t *testing.T) {
	reprobeSetup(t, "0", map[string]Escalation{
		"gui": parkedRow("yield:apple-cve-cve-2026-43652-macos-26-5-sandbox", "", "gui-session", reprobeOld),
	})
	if err := RecordGUISessionAquaCapability(true, time.Unix(1, 0)); err != nil {
		t.Fatalf("record gui-session capability: %v", err)
	}
	res := reprobeAppSandboxResourceParksAt(10, 7, false, reprobeNow)
	if len(res.Reprobed) != 1 {
		t.Fatalf("gui-session must be readmitted once its own capability is positive, even with producer_launch=0: %+v", res)
	}
	if reprobeLedger(t)["gui"].PreTargetBlocked {
		t.Fatalf("gui-session park must be cleared")
	}
}

func TestReprobeMixedSubtypesEachGatedByOwnCapability(t *testing.T) {
	reprobeSetup(t, "1", map[string]Escalation{
		"producer": parkedRow("reachable-parser:a", "", "producer-absent", reprobeOld),
		"gui":      parkedRow("yield:apple-cve-cve-2026-43652-macos-26-5-sandbox", "", "gui-session", reprobeOld-10),
	})
	// gui-session's own capability is unmeasured (absent -> 0): only the
	// producer-absent row may clear this pass.
	res := reprobeAppSandboxResourceParksAt(10, 7, false, reprobeNow)
	if len(res.Reprobed) != 1 || res.Reprobed[0].Key != "producer" {
		t.Fatalf("only producer-absent should clear while gui-session capability is unmeasured: %+v", res)
	}
	m := reprobeLedger(t)
	if m["producer"].PreTargetBlocked {
		t.Fatalf("producer-absent must be cleared")
	}
	if !m["gui"].PreTargetBlocked {
		t.Fatalf("gui-session must still be parked")
	}
}

// The build-pair exclusion exists so a mislabeled producer-absent park on a
// staged variant-diff lead cannot be cleared by producer-launch capability,
// which says nothing about it. That reasoning is specific to the
// producer-launch family and must not swallow a REAL apple-cve-cve-* keyed
// lead that is genuinely, correctly gui-session-blocked (CVE-2026-43652's own
// escalation key matches this exact build-pair prefix while being a real
// primitive lead, not a staged diff).
func TestReprobeGuiSessionBypassesBuildPairKeyPrefixExclusion(t *testing.T) {
	reprobeSetup(t, "1", map[string]Escalation{
		"gui": parkedRow("yield:apple-cve-cve-2026-43652-macos-26-5-sandbox", "", "gui-session", reprobeOld),
	})
	if err := RecordGUISessionAquaCapability(true, time.Unix(1, 0)); err != nil {
		t.Fatalf("record gui-session capability: %v", err)
	}
	res := reprobeAppSandboxResourceParksAt(10, 7, false, reprobeNow)
	if res.BuildPair != 0 {
		t.Fatalf("a gui-session lead must not be excluded as a build-pair diff: %+v", res)
	}
	if len(res.Reprobed) != 1 {
		t.Fatalf("gui-session must be readmitted once its own capability is positive: %+v", res)
	}
	if reprobeLedger(t)["gui"].PreTargetBlocked {
		t.Fatalf("gui-session park must be cleared")
	}
}

// OPPOSITE EDGE: the same apple-cve-cve-* key prefix must still exclude a
// producer-absent (App-Sandbox-producer-family) lead as a build pair -- the
// scoping added for gui-session must not weaken the historical protection.
func TestReprobeProducerAbsentStillExcludedAsBuildPairOnCVEKey(t *testing.T) {
	reprobeSetup(t, "1", map[string]Escalation{
		"cve": parkedRow("yield:apple-cve-cve-2025-1-macos-sandbox", "", "producer-absent", reprobeOld),
	})
	res := reprobeAppSandboxResourceParksAt(10, 7, false, reprobeNow)
	if res.BuildPair != 1 || len(res.Reprobed) != 0 {
		t.Fatalf("a producer-absent lead on an apple-cve-cve-* key must stay excluded as a build pair: %+v", res)
	}
	if !reprobeLedger(t)["cve"].PreTargetBlocked {
		t.Fatalf("build-pair lead must stay parked")
	}
}

func TestReprobeTartVMGatedByOwnCapabilityNotProducerLaunch(t *testing.T) {
	reprobeSetup(t, "1", map[string]Escalation{
		"tart": parkedRow("reachable-parser:quicklook-x", "target-flag:info-leak", "tart-vm", reprobeOld),
	})
	res := reprobeAppSandboxResourceParksAt(10, 7, false, reprobeNow)
	if len(res.Reprobed) != 0 || !res.Gated {
		t.Fatalf("tart-vm must stay parked while only producer_launch is positive: %+v", res)
	}
	if !reprobeLedger(t)["tart"].PreTargetBlocked {
		t.Fatalf("tart-vm park must survive")
	}
}

func TestReprobeTartVMReadmittedWhenGuestExecPositive(t *testing.T) {
	reprobeSetup(t, "0", map[string]Escalation{
		"tart": parkedRow("reachable-parser:quicklook-x", "target-flag:info-leak", "tart-vm", reprobeOld),
		"hw":   parkedRow("ble-adv-walk", "", "hardware-absent", reprobeOld),
	})
	if err := RecordTartSIPOnGuestExecCapability(true, time.Unix(1, 0)); err != nil {
		t.Fatal(err)
	}
	res := reprobeAppSandboxResourceParksAt(10, 7, false, reprobeNow)
	if len(res.Reprobed) != 1 || res.Reprobed[0].Key != "tart" || res.Reprobed[0].Capability != TartSIPOnGuestExecCapabilityMetric {
		t.Fatalf("tart-vm must be readmitted by its own capability: %+v", res)
	}
	m := reprobeLedger(t)
	if m["tart"].PreTargetBlocked || m["tart"].ResourceReprobeUnix != reprobeNow {
		t.Fatalf("tart-vm park must be cleared and stamped: %+v", m["tart"])
	}
	if !m["hw"].PreTargetBlocked {
		t.Fatalf("hardware-absent must stay parked")
	}
	// A later failing measurement flips the gate closed again.
	if err := RecordTartSIPOnGuestExecCapability(false, time.Unix(2, 0)); err != nil {
		t.Fatal(err)
	}
	if AdmissionCapabilityValues()[TartSIPOnGuestExecCapabilityMetric] != 0 {
		t.Fatalf("capability must be a measurement, not a latch")
	}
}

func TestReprobeTartVMHistoricalPairStaysExcluded(t *testing.T) {
	reprobeSetup(t, "0", map[string]Escalation{
		"strategy": parkedRow("lead-a", "disasm-diff", "tart-vm", reprobeOld),
		"prefix":   parkedRow("yield:ipsw-cross-version-diff:macos:foo", "", "tart-vm", reprobeOld),
		"live":     parkedRow("reachable-parser:b", "", "tart-vm", reprobeOld),
	})
	if err := RecordTartSIPOnGuestExecCapability(true, time.Unix(1, 0)); err != nil {
		t.Fatal(err)
	}
	res := reprobeAppSandboxResourceParksAt(10, 7, false, reprobeNow)
	if res.BuildPair != 2 || len(res.Reprobed) != 1 || res.Reprobed[0].Key != "live" {
		t.Fatalf("historical-pair tart-vm parks must stay excluded: %+v", res)
	}
	m := reprobeLedger(t)
	if !m["strategy"].PreTargetBlocked || !m["prefix"].PreTargetBlocked {
		t.Fatalf("historical-pair rows must stay parked")
	}
}

func TestRecordTartSIPOnGuestExecDoesNotClobberOtherSnapshots(t *testing.T) {
	writeAdmissionSnapshot(t, `{"unix":1,"values":{"adhoc_app_sandbox_producer":1}}`)
	if err := RecordGUISessionAquaCapability(true, time.Unix(2, 0)); err != nil {
		t.Fatal(err)
	}
	if err := RecordTartSIPOnGuestExecCapability(true, time.Unix(3, 0)); err != nil {
		t.Fatal(err)
	}
	v := AdmissionCapabilityValues()
	if v["adhoc_app_sandbox_producer"] != 1 || v[GUISessionAquaCapabilityMetric] != 1 || v[TartSIPOnGuestExecCapabilityMetric] != 1 {
		t.Fatalf("three snapshot files must merge: %v", v)
	}
}

func TestResourceReprobeSubtypesExportsMapCopy(t *testing.T) {
	m := ResourceReprobeSubtypes()
	if m["tart-vm"] != TartSIPOnGuestExecCapabilityMetric || m["gui-session"] != GUISessionAquaCapabilityMetric {
		t.Fatalf("export missing entries: %v", m)
	}
	delete(m, "tart-vm")
	if ResourceReprobeSubtypes()["tart-vm"] == "" {
		t.Fatalf("export must be a copy")
	}
}
