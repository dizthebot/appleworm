package intelligence

import "testing"

const upstreamLedger = testLedgerHeader +
	"WebKit\tWebContent\tDOM GC marker\thtml\tmemory-safety-codec\tdisasm-diff\tqlmanage trigger on crafted file\tnote text here\tw\tcommpage-user\tv\tu\topen\twebkit-webcore-dom-gc-marker:dom\n" +
	"WebKit\tWebContent\tJSC wasm tier-up\twasm\tmemory-safety-codec\tdisasm-diff\tqlmanage trigger on crafted file\tnote text here\tw\tcommpage-user\tv\tu\topen\twebkit-jsc-wasm-tierup:retired-callee-repatch-uaf\n"

func TestDeriveAppleCVEPrescribedFixUsesUpstreamFixFiles(t *testing.T) {
	root, _ := writeTestReachableLedger(t, upstreamLedger)
	row := AppleCVEMatrixRow{CVEID: "CVE-2026-112623", Component: "WebKit", UpstreamFixFiles: []string{"Source/JavaScriptCore/wasm/WasmCalleeGroup.cpp"}}
	fix, reason := DeriveAppleCVEPrescribedFix(row, root)
	if reason != "" || fix.MatchKey != "webkit-jsc-wasm-tierup:retired-callee-repatch-uaf" {
		t.Fatalf("fix=%+v reason=%q", fix, reason)
	}
}

func TestDeriveAppleCVEPrescribedFixUpstreamSubsystemWithoutLaneSurfaces(t *testing.T) {
	root, _ := writeTestReachableLedger(t, upstreamLedger)
	row := AppleCVEMatrixRow{CVEID: "CVE-2026-1", Component: "WebKit", UpstreamFixFiles: []string{"Source/WebGPU/Shaders/Compiler.cpp"}}
	if fix, reason := DeriveAppleCVEPrescribedFix(row, root); reason != AppleCVEAppleObligationUnresolved || fix.MatchKey != "" {
		t.Fatalf("fix=%+v reason=%q, want unresolved", fix, reason)
	}
}

func TestResolveUpstreamFixCommitRejectsAtMainCommitNumber(t *testing.T) {
	commits := []UpstreamFixCommit{
		{SHA: "b5656aec9316", Message: "Other fix\nCanonical link: https://commits.webkit.org/323265@main"},
		{SHA: "d2b97df3e4b8", Message: "[JSC] Reuse retired BBQCallee\nhttps://bugs.webkit.org/show_bug.cgi?id=323265"},
	}
	c, ok := ResolveUpstreamFixCommit("323265", commits)
	if !ok || c.SHA != "d2b97df3e4b8" {
		t.Fatalf("got %+v ok=%v", c, ok)
	}
	if _, ok := ResolveUpstreamFixCommit("323265", commits[:1]); ok {
		t.Fatal("@main-only commit accepted")
	}
	if _, ok := ResolveUpstreamFixCommit("32326", commits[1:]); ok {
		t.Fatal("prefix id accepted")
	}
}
