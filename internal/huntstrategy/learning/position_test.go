package learning

import (
	"strings"
	"testing"
)

func TestPositionSatisfiesLattice(t *testing.T) {
	yes := [][2]Position{
		{PositionKernel, PositionRootSIPProtected}, {PositionKernel, PositionRoot}, {PositionKernel, PositionUID501},
		{PositionRootSIPProtected, PositionRoot}, {PositionRoot, PositionUID501}, {PositionRoot, PositionAppSandbox},
		{PositionUID501, PositionAppSandbox}, {PositionAppSandbox, PositionBrowserRenderer}, {PositionUID501, PositionBrowserRenderer},
		{PositionOtherUIDDaemon, PositionOtherUIDDaemon},
		{PositionRoot, PositionOtherUIDDaemon}, {PositionKernel, PositionOtherUIDDaemon},
		{PositionRemoteNetwork, PositionRemoteNetwork}, {PositionPhysicalUSB, PositionPhysicalUSB}, {PositionAdjacentWireless, PositionAdjacentWireless},
	}
	for _, c := range yes {
		if !PositionSatisfies(c[0], c[1]) {
			t.Errorf("PositionSatisfies(%s,%s)=false, want true", c[0], c[1])
		}
	}
	no := [][2]Position{
		{PositionAppSandbox, PositionUID501}, {PositionUID501, PositionRoot}, {PositionRoot, PositionKernel}, {PositionBrowserRenderer, PositionAppSandbox},
		{PositionUID501, PositionOtherUIDDaemon}, {PositionOtherUIDDaemon, PositionRoot},
		{PositionOtherUIDDaemon, PositionUID501}, {PositionOtherUIDDaemon, PositionAppSandbox}, // sandboxed daemons never stand in for uid501
		{PositionKernel, PositionRemoteNetwork}, {PositionRoot, PositionPhysicalUSB}, {PositionRemoteNetwork, PositionUID501},
		{PositionRemoteNetwork, PositionAdjacentWireless}, {PositionPhysicalUSB, PositionAppSandbox},
		{PositionUnknown, PositionUnknown}, {PositionUnknown, PositionRoot}, {PositionKernel, PositionUnknown},
		{"", PositionRoot}, {PositionRoot, ""}, {"bogus", "bogus"},
	}
	for _, c := range no {
		if PositionSatisfies(c[0], c[1]) {
			t.Errorf("PositionSatisfies(%s,%s)=true, want false", c[0], c[1])
		}
	}
}

func TestParsePositionStrictClosedVocabulary(t *testing.T) {
	for _, p := range Positions() {
		got, ok := ParsePosition(string(p))
		if !ok || got != p {
			t.Errorf("ParsePosition(%q)=%q,%v", p, got, ok)
		}
	}
	if got, ok := ParsePosition("  ROOT "); !ok || got != PositionRoot {
		t.Errorf("case/space fold failed: %q %v", got, ok)
	}
	for _, bad := range []string{"", "uid501", "app sandbox", "sandbox", "rooot", "kernel;"} {
		if got, ok := ParsePosition(bad); ok || got != PositionUnknown {
			t.Errorf("ParsePosition(%q)=%q,%v want unknown,false", bad, got, ok)
		}
	}
	if PositionUnknown.Known() || Position("").Known() || !PositionKernel.Known() {
		t.Fatal("Known() wrong")
	}
}

func TestChainImpactClassMappings(t *testing.T) {
	cases := []struct {
		start, end Position
		want       ImpactClass
	}{
		{PositionAppSandbox, PositionKernel, ImpactKernelRCEPAC},
		{PositionBrowserRenderer, PositionKernel, ImpactKernelRCEPAC},
		{PositionAppSandbox, PositionUID501, ImpactSandboxEscape},
		{PositionAppSandbox, PositionRoot, ImpactSandboxEscape},
		{PositionBrowserRenderer, PositionRootSIPProtected, ImpactSandboxEscape},
		{PositionUID501, PositionKernel, ImpactKernelLPE},
		{PositionUID501, PositionRoot, ImpactRootPrivesc},
		{PositionOtherUIDDaemon, PositionKernel, ImpactKernelLPE},
		{PositionRoot, PositionKernel, ImpactKernelLPE},
		{PositionRoot, PositionRootSIPProtected, ImpactRootPrivesc},
		{PositionRemoteNetwork, PositionUID501, ImpactZeroClickRCE},
		{PositionRemoteNetwork, PositionKernel, ImpactZeroClickRCE},
		{PositionAdjacentWireless, PositionRoot, ImpactZeroClickRCE},
		{PositionPhysicalUSB, PositionKernel, ImpactKernelLPE},
		{PositionRemoteNetwork, PositionAppSandbox, ""},
		{PositionRemoteNetwork, PositionOtherUIDDaemon, ""},
		{PositionUID501, PositionAppSandbox, ""},
		{PositionUID501, PositionOtherUIDDaemon, ""},
		{PositionKernel, PositionRoot, ""},
		{PositionUnknown, PositionKernel, ""},
		{PositionUID501, PositionUnknown, ""},
		{"", "", ""},
	}
	for _, c := range cases {
		if got := ChainImpactClass(c.start, c.end); got != c.want {
			t.Errorf("ChainImpactClass(%s,%s)=%q want %q", c.start, c.end, got, c.want)
		}
	}
	// A full sandbox-to-kernel span must outrank each of its two links.
	span := ChainImpactClass(PositionAppSandbox, PositionKernel).Rank()
	if span <= ChainImpactClass(PositionAppSandbox, PositionUID501).Rank() || span <= ChainImpactClass(PositionUID501, PositionKernel).Rank() {
		t.Fatal("sandbox->kernel span must rank strictly above both links")
	}
}

func TestPositionsFromBoundaryTable(t *testing.T) {
	cases := []struct {
		boundary        string
		requires, grant Position
	}{
		{"uid-501 -> root storagekitd over com.apple.storagekitd.dm XPC", PositionUID501, PositionRoot},
		{"uid-501 -> kernel over AppleAVE2UserClient", PositionUID501, PositionKernel},
		{"remote SMB server -> kernel smbfs", PositionRemoteNetwork, PositionKernel},
		{"uid 502 non-admin -> root installd", PositionUID501, PositionRoot},
		{"root -> SIP-protected", PositionRoot, PositionRootSIPProtected},
		{"sandboxed process -> XPC", PositionAppSandbox, PositionUnknown},
		{"abstract", PositionUnknown, PositionUnknown},
		{"", PositionUnknown, PositionUnknown},
		{"ünïcödé bøundary → kérnel", PositionUnknown, PositionUnknown},
		{"ｕｉｄ－５０１ → ｒｏｏｔ", PositionUnknown, PositionUnknown},
		{"App Sandbox -> uid 501", PositionAppSandbox, PositionUID501},
		{"app-sandbox → uid501 unsandboxed", PositionAppSandbox, PositionUID501},
		{"sandboxed app => root daemon", PositionAppSandbox, PositionRoot},
		{"uid 501 -> uid 242 (_spotlight daemon)", PositionUID501, PositionOtherUIDDaemon},
		{"user -> _coreaudiod", PositionUID501, PositionOtherUIDDaemon},
		{"unprivileged user -> daemon", PositionUID501, PositionOtherUIDDaemon},
		{"USB device -> kernel IOUSBHost", PositionPhysicalUSB, PositionKernel},
		{"network -> uid 501 mDNSResponder", PositionRemoteNetwork, PositionUID501},
		{"Bluetooth peer -> root bluetoothd", PositionAdjacentWireless, PositionRoot},
		{"WebContent renderer -> app sandbox", PositionBrowserRenderer, PositionAppSandbox},
		{"app sandbox -> uid-501 -> root -> kernel", PositionAppSandbox, PositionKernel},
		{"uid 0 -> kext", PositionRoot, PositionKernel},
		{"no arrow but kernel", PositionKernel, PositionUnknown},
		{"uid-501 -> weird thing", PositionUID501, PositionUnknown},
	}
	for _, c := range cases {
		req, gr := PositionsFromBoundary(c.boundary)
		if req != c.requires || gr != c.grant {
			t.Errorf("PositionsFromBoundary(%q)=(%s,%s) want (%s,%s)", c.boundary, req, gr, c.requires, c.grant)
		}
	}
	if len(cases) < 20 {
		t.Fatal("backfill table must cover at least 20 shapes")
	}
}

func seedEscalations(t *testing.T, rows ...Escalation) {
	t.Helper()
	SetDataRoot(t.TempDir())
	t.Cleanup(func() { SetDataRoot("data/learning") })
	withEscalationLock(func() {
		m := map[string]Escalation{}
		for _, e := range rows {
			m[e.LeadKey] = e
		}
		writeEscalations(m)
	})
}

func readEscalationRow(key string) Escalation {
	var e Escalation
	withEscalationLock(func() { e = readEscalations()[key] })
	return e
}

func TestBackfillEscalationPositionsFillsIdempotentlyAndNeverOverwritesHunter(t *testing.T) {
	seedEscalations(t,
		Escalation{LeadKey: "a", Stage: StagePrimitive, Status: StatusOpen, Boundary: "uid-501 -> kernel over AppleAVE2UserClient"},
		Escalation{LeadKey: "b", Stage: StageBoundary, Status: StatusOpen, Boundary: "abstract"},
		Escalation{LeadKey: "c", Stage: StagePrimitive, Status: StatusOpen, Boundary: "uid-501 -> root", Requires: PositionAppSandbox, Grants: PositionKernel, PositionProvenance: PositionProvenanceHunter},
		Escalation{LeadKey: "d", Stage: StagePrimitive, Status: StatusOpen, Boundary: "app sandbox -> uid 501", Requires: PositionUID501},
	)
	dry := BackfillEscalationPositions(true)
	if dry.Examined != 4 || dry.SkippedHunter != 1 || dry.Filled != 2 || dry.Unknown != 1 {
		t.Fatalf("dry-run report=%+v", dry)
	}
	if got := readEscalationRow("a"); got.Requires != "" || got.PositionProvenance != "" {
		t.Fatalf("dry-run wrote: %+v", got)
	}
	rep := BackfillEscalationPositions(false)
	if rep != dry {
		t.Fatalf("report %+v != dry-run %+v", rep, dry)
	}
	a := readEscalationRow("a")
	if a.Requires != PositionUID501 || a.Grants != PositionKernel || a.PositionProvenance != PositionProvenanceBackfillV1 {
		t.Fatalf("a=%+v", a)
	}
	if b := readEscalationRow("b"); b.Requires != PositionUnknown || b.Grants != PositionUnknown {
		t.Fatalf("b=%+v", b)
	}
	c := readEscalationRow("c")
	if c.Requires != PositionAppSandbox || c.Grants != PositionKernel || c.PositionProvenance != PositionProvenanceHunter {
		t.Fatalf("hunter-typed row overwritten: %+v", c)
	}
	// Only the EMPTY side of a partially typed row is filled; the typed side stays.
	if d := readEscalationRow("d"); d.Requires != PositionUID501 || d.Grants != PositionUID501 {
		t.Fatalf("d=%+v", d)
	}
	second := BackfillEscalationPositions(false)
	if second.Filled != 0 || second.SkippedHunter != 1 {
		t.Fatalf("second pass must be a no-op: %+v", second)
	}
}

func TestBackfillRetypesBackfillUnknownWhenBoundaryLearnsAShape(t *testing.T) {
	seedEscalations(t, Escalation{LeadKey: "x", Stage: StagePrimitive, Status: StatusOpen, Boundary: "abstract"})
	BackfillEscalationPositions(false)
	withEscalationLock(func() {
		m := readEscalations()
		e := m["x"]
		e.Boundary = "uid 501 -> root"
		m["x"] = e
		writeEscalations(m)
	})
	BackfillEscalationPositions(false)
	if x := readEscalationRow("x"); x.Requires != PositionUID501 || x.Grants != PositionRoot {
		t.Fatalf("x=%+v", x)
	}
}

func TestSetEscalationIdentityRoutesHunterPositions(t *testing.T) {
	seedEscalations(t, Escalation{LeadKey: "lead-x", Stage: StagePrimitive, Status: StatusOpen, Boundary: "uid-501 -> root", Requires: PositionUID501, Grants: PositionRoot, PositionProvenance: PositionProvenanceBackfillV1})
	SetEscalationIdentity("lead-x", AttemptResult{Requires: "app-sandbox", Grants: "kernel", GrantRung: "Write"})
	e := readEscalationRow("lead-x")
	if e.Requires != PositionAppSandbox || e.Grants != PositionKernel || e.GrantRung != "arbitrary-write" || e.PositionProvenance != PositionProvenanceHunter {
		t.Fatalf("e=%+v", e)
	}
	// Invalid strings never become positions.
	SetEscalationIdentity("lead-x", AttemptResult{Requires: "banana", Grants: "unknown", GrantRung: "nope", Strategy: "s"})
	if e2 := readEscalationRow("lead-x"); e2.Requires != PositionAppSandbox || e2.Grants != PositionKernel || e2.GrantRung != "arbitrary-write" {
		t.Fatalf("invalid values leaked: %+v", e2)
	}
}

func TestEscalationPositionIndexPicksBestTwin(t *testing.T) {
	seedEscalations(t,
		Escalation{LeadKey: "leak|lead:leak|lead:X", Stage: StageBoundary, Status: StatusOpen},
		Escalation{LeadKey: "yield:x", Stage: StagePrimitive, Status: StatusOpen, Requires: PositionUID501, Grants: PositionKernel},
		Escalation{LeadKey: "x", Stage: StageArtifact, Status: StatusWalled, Requires: PositionUID501, Grants: PositionKernel},
	)
	row := EscalationPositionIndex()["x"]
	if row.LeadKey != "yield:x" {
		t.Fatalf("best twin = %+v", row)
	}
}

func TestStageIsLinkDepth(t *testing.T) {
	for _, s := range []Stage{StagePrimitive, StageArtifact, StageControl, StageFlag, StagePC, StageRCE} {
		if !StageIsLinkDepth(s) {
			t.Errorf("%s must be link depth", s)
		}
	}
	for _, s := range []Stage{StageBoundary, "", "bogus"} {
		if StageIsLinkDepth(s) {
			t.Errorf("%q must not be link depth", s)
		}
	}
}

func TestPositionVocabularyListsEveryPosition(t *testing.T) {
	v := PositionVocabulary()
	for _, p := range Positions() {
		if !strings.Contains(v, string(p)) {
			t.Errorf("vocabulary missing %s", p)
		}
	}
}
