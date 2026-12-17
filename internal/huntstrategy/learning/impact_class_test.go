package learning

import "testing"

func TestImpactClassTierOrderFollowsGate1Payouts(t *testing.T) {
	if ImpactZeroClickRCE.Rank() <= ImpactKernelLPE.Rank() || ImpactKernelRCEPAC.Rank() <= ImpactKernelLPE.Rank() {
		t.Fatal("S tier (0-click RCE, kernel RCE+PAC) must outrank A tier")
	}
	if ImpactKernelLPE.Rank() <= ImpactTCCBypass.Rank() || ImpactSandboxEscape.Rank() <= ImpactRootPrivesc.Rank() {
		t.Fatal("A tier (kernel LPE, sandbox escape) must outrank B tier (TCC, root privesc)")
	}
	if ImpactClass("").Rank() != 0 || ImpactClass("bogus").Rank() != 0 || ImpactClass("").Critical() {
		t.Fatal("unknown class must rank 0 and never be critical (default-open)")
	}
	if ImpactTCCBypass.Tier() != "B" || ImpactKernelLPE.Tier() != "A" || ImpactZeroClickRCE.Tier() != "S" {
		t.Fatal("tier letters wrong")
	}
}

func TestDeriveImpactClassUsesTypedSignalsOnly(t *testing.T) {
	cases := []struct {
		name string
		in   ImpactSignals
		want ImpactClass
	}{
		{"kernel crash domain", ImpactSignals{ExecDomain: "kernel"}, ImpactKernelLPE},
		{"driverkit is not kernel", ImpactSignals{ExecDomain: "driverkit"}, ""},
		{"commpage-kernel flag", ImpactSignals{TargetFlag: "commpage-kernel"}, ImpactKernelLPE},
		{"tcc flag", ImpactSignals{TargetFlag: "tcc"}, ImpactTCCBypass},
		{"component table", ImpactSignals{ComponentClass: "kernel"}, ImpactKernelLPE},
		{"sandboxed attacker proven impact", ImpactSignals{AttackerSandboxed: true, SandboxImpact: "authorization-bypass"}, ImpactSandboxEscape},
		{"sandboxed attacker boundary only", ImpactSignals{AttackerSandboxed: true, SandboxImpact: "boundary-only"}, ""},
		{"uid501 to root", ImpactSignals{UIDsReported: true, AttackerUID: 501, VictimUID: 0}, ImpactRootPrivesc},
		{"same uid", ImpactSignals{UIDsReported: true, AttackerUID: 501, VictimUID: 501}, ""},
		{"unreported uids", ImpactSignals{AttackerUID: 0, VictimUID: 0}, ""},
		{"explicit wins", ImpactSignals{Explicit: "kernel-rce-pac", ExecDomain: "kernel"}, ImpactKernelRCEPAC},
		{"explicit invalid ignored", ImpactSignals{Explicit: "prose about kernel"}, ""},
		{"prose in component is not matched", ImpactSignals{ComponentClass: "kernel-adjacent helper"}, ""},
	}
	for _, c := range cases {
		if got := DeriveImpactClass(c.in); got != c.want {
			t.Errorf("%s: got %q want %q", c.name, got, c.want)
		}
	}
}

func TestImpactClassForCVEMatrixColumns(t *testing.T) {
	if got := ImpactClassForCVE("Kernel", "memory_corruption"); got != ImpactKernelLPE {
		t.Fatalf("kernel memory_corruption -> %q", got)
	}
	if got := ImpactClassForCVE("Foo", "sandbox_escape"); got != ImpactSandboxEscape {
		t.Fatalf("sandbox_escape -> %q", got)
	}
	if got := ImpactClassForCVE("tccd-like", "privacy_bypass"); got != ImpactTCCBypass {
		t.Fatalf("privacy_bypass -> %q", got)
	}
	if got := ImpactClassForCVE("Foo", "denial_of_service"); got != "" {
		t.Fatalf("dos must stay unknown, got %q", got)
	}
}

func TestEscalationImpactClassStoredBeatsDerivedAndNeverDowngrades(t *testing.T) {
	SetDataRoot(t.TempDir())
	routeEscalation(AttemptResult{Outcome: "hold", Lead: "k1", Surface: "kext x", Boundary: "user -> kernel", Evidence: "evidence/boundary.txt", ComponentClass: "kernel", Note: "reachability proven"})
	open := ListEscalations("open")
	if len(open) != 1 || open[0].ImpactClass != ImpactKernelLPE {
		t.Fatalf("producer must stamp typed impact class, got %+v", open)
	}
	routeEscalation(AttemptResult{Outcome: "hold", Lead: "k1", Surface: "kext x", Boundary: "user -> kernel", Evidence: "evidence/boundary.txt", ComponentClass: "other", Note: "again", ImpactClass: "tcc-bypass"})
	open = ListEscalations("open")
	if open[0].ImpactClass != ImpactKernelLPE {
		t.Fatalf("a lower tier must never replace a higher stored class, got %q", open[0].ImpactClass)
	}
	if got := EscalationImpactClass(Escalation{ComponentClass: "kernel"}); got != ImpactKernelLPE {
		t.Fatalf("unstamped row derives from typed component class, got %q", got)
	}
	if got := EscalationImpactClass(Escalation{Boundary: "user -> kernel"}); got != "" {
		t.Fatalf("prose boundary must not classify, got %q", got)
	}
}

func TestImpactClassFromOutcomeUsesTypedColumnsOnly(t *testing.T) {
	events := []OutcomeEvent{
		{Lead: "a", CrashVerdict: "kernel-panic"},
		{Lead: "b", CrashVerdict: "controlled-write-candidate"},
		{Lead: "c", Note: "kernel LPE in prose", Boundary: "user -> kernel"},
		{Lead: "d", ComponentClass: "kernel"},
	}
	got := ImpactClassByLead(events)
	if got[EscalationQueueKey("a")] != ImpactKernelLPE || got[EscalationQueueKey("d")] != ImpactKernelLPE {
		t.Fatalf("typed kernel signals must classify: %v", got)
	}
	if _, ok := got[EscalationQueueKey("b")]; ok {
		t.Fatal("a userspace verdict must not classify")
	}
	if _, ok := got[EscalationQueueKey("c")]; ok {
		t.Fatal("prose note/boundary must not classify")
	}
}

func TestComponentClassPathShapeClassifiesKextButNotProse(t *testing.T) {
	for in, want := range map[string]ImpactClass{
		"kernel/AppleRAID.kext+IOStorageFamily":           ImpactKernelLPE,
		"AppleBluetoothDriver.kext":                       ImpactKernelLPE,
		"kernel_task":                                     ImpactKernelLPE,
		"com.apple.filesystems.nfs kernel NFSv4.1 client": "",
		"kernel-usb-hub-driver":                           "",
		"com.apple.WebKit.WebContent":                     "",
	} {
		if got := DeriveImpactClass(ImpactSignals{ComponentClass: in}); got != want {
			t.Errorf("%q -> %q want %q", in, got, want)
		}
	}
}

func TestSetEscalationImpactClassExplicitStampsOpenRowOnce(t *testing.T) {
	SetDataRoot(t.TempDir())
	OpenPrimitiveEscalation("lead-z", "surface z", "runtime evidence", "primitive reached")
	if !SetEscalationImpactClassExplicit("lead-z", ImpactSandboxEscape) {
		t.Fatal("first stamp must change the row")
	}
	if SetEscalationImpactClassExplicit("lead-z", ImpactTCCBypass) {
		t.Fatal("a lower tier must not replace a higher stored class")
	}
	if SetEscalationImpactClassExplicit("lead-z", "bogus") {
		t.Fatal("an invalid class must be rejected")
	}
	if got := ListEscalations("open")[0]; got.ImpactClass != ImpactSandboxEscape || got.Attempts != 0 {
		t.Fatalf("stamp must not count as an attempt: %+v", got)
	}
}
