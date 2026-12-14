package learning

import "testing"

func hasObjective(rs []ObjectiveReach, o ImpactObjective, direct bool) bool {
	for _, r := range rs {
		if r.Objective == o && r.Direct == direct {
			return true
		}
	}
	return false
}

func TestObjectiveEnumIsClosedAndParses(t *testing.T) {
	if len(ImpactObjectives()) != 11 {
		t.Fatalf("want 11 objectives, got %v", ImpactObjectives())
	}
	for _, o := range ImpactObjectives() {
		if p, ok := ParseImpactObjective(string(o)); !ok || p != o {
			t.Fatalf("objective %q must parse", o)
		}
	}
	if _, ok := ParseImpactObjective("rce"); ok {
		t.Fatal("off-enum objective must not parse")
	}
}

func TestUID501CodeExecDoesNotSilentlyGiveTCCOrKeychain(t *testing.T) {
	rs := ObjectivesFor(PositionAppSandbox, EndState{Position: PositionUID501, Capability: CapabilityCodeExec})
	if !hasObjective(rs, ObjectiveSandboxEscapeCodeExec, true) || !hasObjective(rs, ObjectiveUserDataRead, true) {
		t.Fatalf("uid501 code-exec must directly give code-exec escape and user data: %+v", rs)
	}
	for _, o := range []ImpactObjective{ObjectiveTCCProtectedData, ObjectiveKeychainSecrets, ObjectiveRoot, ObjectiveSIPBypass} {
		if hasObjective(rs, o, true) {
			t.Fatalf("uid501 code-exec must NOT directly give %s", o)
		}
	}
	if !hasObjective(rs, ObjectiveTCCProtectedData, false) || !hasObjective(rs, ObjectiveKeychainSecrets, false) {
		t.Fatalf("tcc/keychain must be conversion hops from uid501 code-exec: %+v", rs)
	}
}

func TestRootDoesNotGiveTCCOrSIPBypass(t *testing.T) {
	rs := ObjectivesFor(PositionUID501, EndState{Position: PositionRoot, Capability: CapabilityCodeExec})
	if !hasObjective(rs, ObjectiveRoot, true) || !hasObjective(rs, ObjectivePersistenceSystem, true) {
		t.Fatalf("root must give root + system persistence: %+v", rs)
	}
	if hasObjective(rs, ObjectiveTCCProtectedData, true) || hasObjective(rs, ObjectiveSIPBypass, true) {
		t.Fatalf("root must NOT directly give tcc-protected-data or sip-bypass: %+v", rs)
	}
	sip := ObjectivesFor(PositionUID501, EndState{Position: PositionRootSIPProtected, Capability: CapabilityCodeExec})
	if !hasObjective(sip, ObjectiveTCCProtectedData, true) || !hasObjective(sip, ObjectiveSIPBypass, true) {
		t.Fatalf("root-sip-protected must give tcc-protected-data and sip-bypass: %+v", sip)
	}
}

func TestKernelRWIsDataOnlyRootKernelCodeExecNeedsMitigation(t *testing.T) {
	rw := ObjectivesFor(PositionUID501, EndState{Position: PositionKernel, Capability: CapabilityMemWrite, RW: true})
	var root, kce *ObjectiveReach
	for i := range rw {
		switch rw[i].Objective {
		case ObjectiveRoot:
			root = &rw[i]
		case ObjectiveKernelCodeExec:
			kce = &rw[i]
		}
	}
	if root == nil || !root.Direct || root.Route != RouteDataOnly || len(root.Needs) != 0 {
		t.Fatalf("kernel-rw must reach root directly by the data-only route with no mitigation need: %+v", root)
	}
	if !hasObjective(rw, ObjectiveKernelRW, true) {
		t.Fatalf("kernel R/W must be a direct objective: %+v", rw)
	}
	if kce == nil || kce.Direct {
		t.Fatalf("kernel-code-exec from kernel R/W is a conversion, never direct: %+v", kce)
	}
	if !containsStr(kce.Needs, NeedPCControl) || !containsStr(kce.Needs, NeedMitigationBypass) {
		t.Fatalf("kernel-code-exec needs pc-control plus a PAC/MIE bypass: %+v", kce)
	}
	ce := ObjectivesFor(PositionUID501, EndState{Position: PositionKernel, Capability: CapabilityCodeExec})
	for _, r := range ce {
		if r.Objective == ObjectiveKernelCodeExec && (!r.Direct || !containsStr(r.Needs, NeedMitigationBypass)) {
			t.Fatalf("kernel code-exec direct but still owes the mitigation bypass: %+v", r)
		}
	}
}

func TestFileAccessOnlyFromSandboxIsPartialEscapeTierC(t *testing.T) {
	rs := ObjectivesFor(PositionAppSandbox, EndState{Position: PositionUID501, Capability: CapabilityFileWrite})
	if !hasObjective(rs, ObjectiveSandboxEscapeFileAccess, true) {
		t.Fatalf("file access from the sandbox is a file-access escape: %+v", rs)
	}
	if hasObjective(rs, ObjectiveSandboxEscapeCodeExec, true) {
		t.Fatalf("file access must not be priced as code exec: %+v", rs)
	}
	if hasObjective(rs, ObjectiveSandboxEscapeCodeExec, false) == false {
		t.Fatalf("code exec stays reachable only as a conversion: %+v", rs)
	}
	if got := ObjectiveTier(PositionAppSandbox, ObjectiveSandboxEscapeFileAccess); got != "C" {
		t.Fatalf("file-access escape tier = %q want C", got)
	}
	if got := ObjectiveTier(PositionAppSandbox, ObjectiveSandboxEscapeCodeExec); got != "A" {
		t.Fatalf("code-exec escape tier = %q want A", got)
	}
	if got := ObjectiveTier(PositionRemoteNetwork, ObjectiveSandboxEscapeCodeExec); got != "S" {
		t.Fatalf("remote code exec tier = %q want S", got)
	}
}

func TestImpactClassCTierExistsButIsNotCritical(t *testing.T) {
	if ImpactPartialSandboxEscape.Tier() != "C" || ImpactPartialSandboxEscape.Rank() >= ImpactTCCBypass.Rank() || ImpactPartialSandboxEscape.Rank() <= 0 {
		t.Fatalf("partial sandbox escape must rank between 0 and B: %d", ImpactPartialSandboxEscape.Rank())
	}
	if ImpactPartialSandboxEscape.Critical() {
		t.Fatal("C is not a critical-lane class (S/A/B only)")
	}
}

func TestTierLadderDowngrade(t *testing.T) {
	cases := []struct {
		tier string
		n    int
		want string
	}{{"S", 0, "S"}, {"S", 1, "A"}, {"S", 2, "B"}, {"A", 2, "C"}, {"B", 2, "D"}, {"C", 5, "D"}}
	for _, c := range cases {
		if got := TierDown(c.tier, c.n); got != c.want {
			t.Fatalf("TierDown(%s,%d)=%s want %s", c.tier, c.n, got, c.want)
		}
	}
	if TierDown("", 1) != "" {
		t.Fatal("unpriced stays unpriced")
	}
}

func containsStr(s []string, v string) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}
