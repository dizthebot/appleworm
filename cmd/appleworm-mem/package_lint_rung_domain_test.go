package main

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

// Apple award letter (2026-10, Wireless Proximity): the follow-up "commpage-kernel" capture
// faulted inside a sandboxed DriverKit userspace service, and a load through a corrupted pointer
// is 64-bit register control, not PC control or an arbitrary write at a chosen address. The
// package shipped at the lowest rung under a kernel label. These gates key off the parsed IPS,
// never the report wording.

const rungDomainDextPath = "/System/Library/DriverExtensions/com.apple.DriverKit-ExampleWLAN.dext/com.apple.DriverKit-ExampleWLAN"

func rungDomainIPS(procName, procPath, subtype string, esr, far, pc uint64) string {
	return fmt.Sprintf(`{"bug_type":"309","name":%q}
{"procName":%q,"procPath":%q,"userID":270,"exception":{"type":"EXC_BAD_ACCESS","signal":"SIGSEGV","subtype":%q},"faultingThread":0,"threads":[{"triggered":true,"frames":[{"imageOffset":36,"symbol":"VictimLeaf","imageIndex":0}],"threadState":{"x":[{"value":%d}],"pc":{"value":%d},"far":{"value":%d},"esr":{"value":%d}}}],"usedImages":[{"name":"Victim"}]}`,
		procName, procName, procPath, subtype, far-0x18, pc, far, esr)
}

// dextLoadIPS is the shape Apple paid as register control: a load through a corrupted pointer.
func dextLoadIPS() string {
	return rungDomainIPS("com.apple.DriverKit-ExampleWLAN", rungDomainDextPath, "KERN_INVALID_ADDRESS at 0xbf60e7fa45741446", 0x92000004, 0xbf60e7fa45741446, 0x190e3483c)
}

func dextBranchIPS() string {
	return rungDomainIPS("com.apple.DriverKit-ExampleWLAN", rungDomainDextPath, "KERN_INVALID_ADDRESS at 0x0000041414141414", 0x82000006, 0x41414141414, 0x41414141414)
}

func dextPACFailIPS() string {
	return rungDomainIPS("com.apple.DriverKit-ExampleWLAN", rungDomainDextPath, "KERN_INVALID_ADDRESS at 0x2000041414141414 -> 0x0000041414141414 (possible pointer authentication failure)", 0x82000006, 0x2000041414141414, 0x2000041414141414)
}

const kernelStorePanic = "{\"bug_type\":\"210\"}\n{\"panicString\":\"panic(cpu 0): Kernel data abort. cpsr: 0x60400204 esr: 0x96000047  far: 0xfffffe241032c000\"}"

func writeRungDomainPackage(t *testing.T, report, qa string, files map[string]string) string {
	t.Helper()
	pkg := t.TempDir()
	if err := writePackageLintTestFile(t, pkg, "REPORT.md", []byte(report), 0o644); err != nil {
		t.Fatal(err)
	}
	if qa != "" {
		if err := writePackageLintTestFile(t, pkg, packageQAStatusFilename, []byte(qa), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for name, body := range files {
		if err := writePackageLintTestFile(t, pkg, name, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return pkg
}

func rungDomainIssues(t *testing.T, pkg string) []string {
	t.Helper()
	payload := filepath.Join(pkg, packageApplePayloadDir)
	report, err := os.ReadFile(filepath.Join(payload, "REPORT.md"))
	if err != nil {
		t.Fatal(err)
	}
	return packageTargetFlagRungDomainIssues(pkg, payload, packageClaimsForPayload(payload), packageLintReviewText(pkg, payload, string(report), ""))
}

const kernelFlagReport = "# Finding\n\nTarget Flag: `FLAG_CAPTURED=commpage-kernel`\n\nRuntime artifact: evidence/victim.ips\n"

func TestTargetFlagDomainMismatchKernelFlagOnDriverKitVictim(t *testing.T) {
	pkg := writeRungDomainPackage(t, kernelFlagReport, "", map[string]string{"evidence/victim.ips": dextLoadIPS()})
	issues := rungDomainIssues(t, pkg)
	if !containsIssue(issues, "target-flag INVALID (domain mismatch)") || !containsIssue(issues, "driverkit") {
		t.Fatalf("kernel flag on a DriverKit victim must be a domain mismatch, got %v", issues)
	}
	if !containsIssue(packageLintIssues(pkg), "target-flag INVALID (domain mismatch)") {
		t.Fatal("domain gate must be wired into packageLintIssues")
	}
}

func TestTargetFlagDomainMatchKernelPanic(t *testing.T) {
	pkg := writeRungDomainPackage(t, kernelFlagReport, "", map[string]string{"evidence/panic-full.panic": kernelStorePanic})
	if issues := rungDomainIssues(t, pkg); containsIssue(issues, "domain mismatch") {
		t.Fatalf("kernel flag backed by a kernel panic must pass the domain gate, got %v", issues)
	}
}

func TestTargetFlagDomainMismatchTypedKindWinsOverWording(t *testing.T) {
	qa := `{"claims":{"target_flag":"captured","target_flag_kind":"commpage-kernel"}}`
	pkg := writeRungDomainPackage(t, "# Finding\n\nRuntime artifact: evidence/victim.ips\n", qa, map[string]string{"evidence/victim.ips": dextLoadIPS()})
	if issues := rungDomainIssues(t, pkg); !containsIssue(issues, "target-flag INVALID (domain mismatch)") {
		t.Fatalf("typed commpage-kernel kind on a userspace victim must mismatch, got %v", issues)
	}
}

func TestTargetFlagDomainMismatchUserFlagOnKernelPanic(t *testing.T) {
	qa := `{"claims":{"target_flag":"captured","target_flag_kind":"commpage-user","primitive_rung":"arbitrary-write"}}`
	pkg := writeRungDomainPackage(t, "# Finding\n\nRuntime artifact: evidence/panic-full.panic\n", qa, map[string]string{"evidence/panic-full.panic": kernelStorePanic})
	if issues := rungDomainIssues(t, pkg); !containsIssue(issues, "target-flag INVALID (domain mismatch)") || !containsIssue(issues, "commpage-kernel") {
		t.Fatalf("a kernel artifact filed as commpage-user under-claims the tier, got %v", issues)
	}
}

func TestPrimitiveRungOverclaim(t *testing.T) {
	qa := `{"claims":{"target_flag":"captured","target_flag_kind":"commpage-user","primitive_rung":"pc-control"}}`
	pkg := writeRungDomainPackage(t, "# Finding\n\nRuntime artifact: evidence/victim.ips\n", qa, map[string]string{"evidence/victim.ips": dextLoadIPS()})
	issues := rungDomainIssues(t, pkg)
	if !containsIssue(issues, "primitive rung OVERCLAIM") || !containsIssue(issues, "register-control") {
		t.Fatalf("pc-control claim on a load fault must be an overclaim, got %v", issues)
	}
}

func TestPrimitiveRungMarkerOverclaim(t *testing.T) {
	report := "# Finding\n\nTarget Flag: `FLAG_CAPTURED=commpage-user:jump-address`\n\nRuntime artifact: evidence/victim.ips\n"
	pkg := writeRungDomainPackage(t, report, "", map[string]string{"evidence/victim.ips": dextLoadIPS()})
	if issues := rungDomainIssues(t, pkg); !containsIssue(issues, "primitive rung OVERCLAIM") {
		t.Fatalf("FLAG_CAPTURED kind:rung marker must feed the rung claim, got %v", issues)
	}
}

func TestRegisterControlHeldForUpgrade(t *testing.T) {
	qa := `{"claims":{"target_flag":"captured","target_flag_kind":"commpage-user"}}`
	pkg := writeRungDomainPackage(t, "# Finding\n\nRuntime artifact: evidence/victim.ips\n", qa, map[string]string{"evidence/victim.ips": dextLoadIPS()})
	issues := rungDomainIssues(t, pkg)
	var upgrade string
	for _, is := range issues {
		if rec := packageLintIssueRecordFor(is); rec.Code == packageLintIssuePrimitiveRungUpgrade {
			upgrade = is
			if rec.Status != "hold" {
				t.Fatalf("rung upgrade must HOLD the package, got status %q", rec.Status)
			}
		}
	}
	if upgrade == "" {
		t.Fatalf("register-control-only capture must be held for PC/arbitrary-write conversion, got %v", issues)
	}
}

func TestRegisterControlWithCompleteHigherRungWallShips(t *testing.T) {
	qa := `{"claims":{"target_flag":"captured","target_flag_kind":"commpage-user","higher_rung_wall":{"evidence":"wall/pacfail.ips","alternate_shapings":2,"root_cause":"forged metaclass pointer fails PAC authentication before the virtual call"}}}`
	pkg := writeRungDomainPackage(t, "# Finding\n\nRuntime artifact: evidence/victim.ips\n", qa, map[string]string{"evidence/victim.ips": dextLoadIPS()})
	if err := os.MkdirAll(filepath.Join(pkg, "wall"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pkg, "wall", "pacfail.ips"), []byte(dextPACFailIPS()), 0o644); err != nil {
		t.Fatal(err)
	}
	if issues := rungDomainIssues(t, pkg); containsIssue(issues, "primitive rung UPGRADE") {
		t.Fatalf("a complete same-victim higher-rung wall lets register control ship, got %v", issues)
	}
}

func TestHigherRungWallMustBeComplete(t *testing.T) {
	cases := map[string]string{
		"missing evidence file": `{"evidence":"wall/absent.ips","alternate_shapings":2,"root_cause":"pac"}`,
		"no alternate shaping":  `{"evidence":"wall/pacfail.ips","alternate_shapings":0,"root_cause":"pac"}`,
		"no root cause":         `{"evidence":"wall/pacfail.ips","alternate_shapings":1,"root_cause":" "}`,
		"different victim":      `{"evidence":"wall/other.ips","alternate_shapings":1,"root_cause":"pac"}`,
		"escapes package root":  `{"evidence":"../pacfail.ips","alternate_shapings":1,"root_cause":"pac"}`,
	}
	for name, wall := range cases {
		qa := `{"claims":{"target_flag":"captured","target_flag_kind":"commpage-user","higher_rung_wall":` + wall + `}}`
		pkg := writeRungDomainPackage(t, "# Finding\n\nRuntime artifact: evidence/victim.ips\n", qa, map[string]string{"evidence/victim.ips": dextLoadIPS()})
		if err := os.MkdirAll(filepath.Join(pkg, "wall"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(pkg, "wall", "pacfail.ips"), []byte(dextPACFailIPS()), 0o644); err != nil {
			t.Fatal(err)
		}
		other := rungDomainIPS("QuickLookUIService", "/System/Library/Frameworks/QuickLookUI.framework/QuickLookUIService", "KERN_INVALID_ADDRESS at 0x0000041414141414", 0x82000006, 0x2000041414141414, 0x2000041414141414)
		if err := os.WriteFile(filepath.Join(pkg, "wall", "other.ips"), []byte(other), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(filepath.Dir(pkg), "pacfail.ips"), []byte(dextPACFailIPS()), 0o644); err != nil {
			t.Fatal(err)
		}
		if issues := rungDomainIssues(t, pkg); !containsIssue(issues, "higher_rung_wall incomplete") {
			t.Errorf("%s: incomplete wall must keep the upgrade hold, got %v", name, issues)
		}
	}
}

func TestHigherRungWallEvidenceThatProvesHigherRungIsPromoted(t *testing.T) {
	qa := `{"claims":{"target_flag":"captured","target_flag_kind":"commpage-user","higher_rung_wall":{"evidence":"wall/branch.ips","alternate_shapings":1,"root_cause":"thought it failed"}}}`
	pkg := writeRungDomainPackage(t, "# Finding\n\nRuntime artifact: evidence/victim.ips\n", qa, map[string]string{"evidence/victim.ips": dextLoadIPS()})
	if err := os.MkdirAll(filepath.Join(pkg, "wall"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pkg, "wall", "branch.ips"), []byte(dextBranchIPS()), 0o644); err != nil {
		t.Fatal(err)
	}
	if issues := rungDomainIssues(t, pkg); !containsIssue(issues, "proves pc-control") {
		t.Fatalf("a 'wall' artifact that proves PC control is the better submission, got %v", issues)
	}
}

func TestPCControlArtifactNotHeld(t *testing.T) {
	qa := `{"claims":{"target_flag":"captured","target_flag_kind":"commpage-user","primitive_rung":"pc-control"}}`
	pkg := writeRungDomainPackage(t, "# Finding\n\nRuntime artifact: evidence/victim.ips\n", qa, map[string]string{"evidence/victim.ips": dextBranchIPS()})
	if issues := rungDomainIssues(t, pkg); len(issues) != 0 {
		t.Fatalf("a userspace PC-control capture filed as commpage-user is clean, got %v", issues)
	}
}

func TestRungDomainGatesIgnoreNonFlagPackages(t *testing.T) {
	pkg := writeRungDomainPackage(t, "# Finding\n\nRuntime artifact: evidence/victim.ips\n", `{"claims":{"target_flag":"not_applicable"}}`, map[string]string{"evidence/victim.ips": dextLoadIPS()})
	if issues := rungDomainIssues(t, pkg); len(issues) != 0 {
		t.Fatalf("no Target Flag and no primitive_rung claim: rung/domain gates must stay silent, got %v", issues)
	}
}

func TestRungDomainIssueKinds(t *testing.T) {
	cases := []struct {
		msg    string
		code   packageLintIssueKind
		status string
	}{
		{"target-flag INVALID (domain mismatch): x", packageLintIssueTargetFlagDomainMismatch, "hold"},
		{"primitive rung OVERCLAIM: x", packageLintIssuePrimitiveRungOverclaim, "not-ready"},
		{"primitive rung UPGRADE: x", packageLintIssuePrimitiveRungUpgrade, "hold"},
	}
	for _, c := range cases {
		rec := packageLintIssueRecordFor(c.msg)
		if rec.Code != c.code || rec.Status != c.status || rec.RequiredArtifact == "" {
			t.Errorf("%q: got code=%q status=%q required=%q", c.msg, rec.Code, rec.Status, rec.RequiredArtifact)
		}
	}
	upgradeOnly := []packageLintIssue{packageLintIssueRecordFor("primitive rung UPGRADE: x")}
	if !packageIssueRecordsRequireTargetFlagConversion(upgradeOnly) || packageIssueRecordsHaveNonTargetFlagBlocker(upgradeOnly) {
		t.Fatal("a rung-upgrade-only package must route to the target-flag conversion lane, not the repair lane")
	}
}

// Auto-recovery: the rung hold rides the existing lint lifecycle. A submit-ready package is
// auto-blocked to hold (reason lint-auto-blocked, the marker packageAutoResolveCleanStatus keys
// on to release it), and the hold lifts with no operator step once the wall record is complete.
func TestRungUpgradeHoldAutoBlocksAndAutoClears(t *testing.T) {
	qa := `{"claims":{"target_flag":"captured","target_flag_kind":"commpage-user"}}`
	pkg := writeRungDomainPackage(t, "# Finding\n\nRuntime artifact: evidence/victim.ips\n", qa, map[string]string{"evidence/victim.ips": dextLoadIPS()})
	writePackageStatusFile(pkg, "submit-ready", "operator draft")
	issues := rungDomainIssues(t, pkg)
	if packageAutoResolveProblematicStatus(pkg, issues) == "" {
		t.Fatalf("register-control package must be auto-blocked, issues=%v", issues)
	}
	rec := readPackageStatusFile(pkg)
	if rec.Status != "hold" || !packageStatusWasAutoLintBlocked(rec) {
		t.Fatalf("auto-block must write a lint-auto-blocked hold the release path can lift, got %+v", rec)
	}
	wallQA := `{"claims":{"target_flag":"captured","target_flag_kind":"commpage-user","higher_rung_wall":{"evidence":"wall/pacfail.ips","alternate_shapings":1,"root_cause":"forged pointer fails authentication"}}}`
	if err := writePackageLintTestFile(t, pkg, packageQAStatusFilename, []byte(wallQA), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(pkg, "wall"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pkg, "wall", "pacfail.ips"), []byte(dextPACFailIPS()), 0o644); err != nil {
		t.Fatal(err)
	}
	if issues := rungDomainIssues(t, pkg); len(issues) != 0 {
		t.Fatalf("completing the wall must clear every rung/domain issue so the generic release path fires, got %v", issues)
	}
}

// A load that faults at the flag address is what Apple priced as register control. A
// "read-address"/arbitrary-read claim therefore needs a typed read-back, and without one the
// package is both an overclaim and a register-control capture held for conversion.
func TestArbitraryReadClaimNeedsTypedReadBack(t *testing.T) {
	report := "# Finding\n\nTarget Flag: `FLAG_CAPTURED=commpage-user:read-address`\n\nRuntime artifact: evidence/victim.ips\n"
	pkg := writeRungDomainPackage(t, report, "", map[string]string{"evidence/victim.ips": dextLoadIPS()})
	issues := rungDomainIssues(t, pkg)
	if !containsIssue(issues, "primitive rung OVERCLAIM") || !containsIssue(issues, "read-back") {
		t.Fatalf("crash-only read-address claim must be an overclaim, got %v", issues)
	}
	if !containsIssue(issues, "primitive rung UPGRADE") {
		t.Fatalf("crash-only read-address capture is register control and must be held, got %v", issues)
	}

	// A real arbitrary read (typed read-back) is a submission-tier read primitive: ship it and
	// hunt the write in parallel (rulebook OOB-read priority); it is not held.
	qa := `{"claims":{"target_flag":"captured","protected_bytes_read":true}}`
	pkg = writeRungDomainPackage(t, report, qa, map[string]string{"evidence/victim.ips": dextLoadIPS()})
	if issues := rungDomainIssues(t, pkg); len(issues) != 0 {
		t.Fatalf("arbitrary read with a typed read-back must pass, got %v", issues)
	}
}
