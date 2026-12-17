package main

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hazcod/appleworm/internal/huntstrategy/learning"
)

func posNode(key string, req, grants learning.Position, rung, stage string) chainNode {
	return chainNode{LeadKey: key, Surface: key + " surface", Stage: "validated-primitive", Status: "open", Source: "test",
		Requires: req, Grants: grants, GrantRung: rung, LinkStage: stage, RewardCeiling: 100000}
}

func TestChainBridgeComposeAcceptsCapabilityChains(t *testing.T) {
	sandboxToUID := posNode("a-sandbox-escape", learning.PositionAppSandbox, learning.PositionUID501, "arbitrary-write", "primitive")
	uidToKernel := posNode("b-kernel-lpe", learning.PositionUID501, learning.PositionKernel, "arbitrary-write", "artifact")
	if v := chainBridgeCompose(sandboxToUID, uidToKernel); v.Reason != "" || v.Span != learning.ImpactKernelRCEPAC {
		t.Fatalf("sandbox->uid501 then uid501->kernel: %+v", v)
	}
	// Dominance: an A that grants ROOT satisfies a B that only requires uid501.
	sandboxToRoot := posNode("a-sandbox-root", learning.PositionAppSandbox, learning.PositionRoot, "arbitrary-write", "primitive")
	if v := chainBridgeCompose(sandboxToRoot, uidToKernel); v.Reason != "" || v.Span.Rank() <= chainNodeSelfSpan(uidToKernel).Rank() {
		t.Fatalf("root then uid501 via dominance: %+v", v)
	}
	if got := chainBridgeCandidates([]chainNode{sandboxToUID, uidToKernel}, 0); len(got) != 1 || got[0].Source.LeadKey != "a-sandbox-escape" {
		t.Fatalf("candidates=%+v", got)
	}
}

func TestChainBridgeComposeRejections(t *testing.T) {
	sandboxToUID := posNode("a", learning.PositionAppSandbox, learning.PositionUID501, "arbitrary-write", "primitive")
	uidToKernel := posNode("b", learning.PositionUID501, learning.PositionKernel, "arbitrary-write", "primitive")
	cases := []struct {
		name         string
		source, sink chainNode
		want         string
	}{
		{"reversed order: kernel satisfies sandbox but adds nothing", uidToKernel, sandboxToUID, chainRetireNoPrivGain},
		{"app-sandbox grant does not satisfy a uid501 requirement", posNode("a2", learning.PositionUID501, learning.PositionAppSandbox, "arbitrary-write", "primitive"), uidToKernel, chainRetireNotComposable},
		{"unknown source grant", posNode("a3", learning.PositionAppSandbox, learning.PositionUnknown, "arbitrary-write", "primitive"), uidToKernel, chainRetireUnknownPosition},
		{"unknown sink requirement", sandboxToUID, posNode("b3", learning.PositionUnknown, learning.PositionKernel, "arbitrary-write", "primitive"), chainRetireUnknownPosition},
		{"untyped node", chainNode{LeadKey: "legacy", LinkStage: "primitive"}, uidToKernel, chainRetireUnknownPosition},
		{"boundary-stage source is not a link", posNode("a4", learning.PositionAppSandbox, learning.PositionUID501, "arbitrary-write", "boundary"), uidToKernel, chainRetireStageTooShallow},
		{"boundary-stage sink is not a link", sandboxToUID, posNode("b4", learning.PositionUID501, learning.PositionKernel, "arbitrary-write", "boundary"), chainRetireStageTooShallow},
		{"no escalation stage at all", sandboxToUID, posNode("b5", learning.PositionUID501, learning.PositionKernel, "arbitrary-write", ""), chainRetireStageTooShallow},
		{"same lead through routing prefixes", posNode("leak|lead:leak|lead:x", learning.PositionAppSandbox, learning.PositionUID501, "arbitrary-write", "primitive"), posNode("yield:x", learning.PositionUID501, learning.PositionKernel, "arbitrary-write", "primitive"), chainRetireSameComponent},
		{"no privilege gain: the sink alone already reaches the span", posNode("a6", learning.PositionUID501, learning.PositionRoot, "arbitrary-write", "primitive"), uidToKernel, chainRetireNoPrivGain},
		{"no privilege gain: lateral grant", posNode("a7", learning.PositionUID501, learning.PositionUID501, "arbitrary-write", "primitive"), posNode("b7", learning.PositionUID501, learning.PositionUID501, "arbitrary-write", "primitive"), chainRetireNoPrivGain},
		{"entry positions only satisfy themselves", posNode("a8", learning.PositionRemoteNetwork, learning.PositionUID501, "arbitrary-write", "primitive"), posNode("b8", learning.PositionPhysicalUSB, learning.PositionKernel, "arbitrary-write", "primitive"), chainRetireNotComposable},
	}
	for _, c := range cases {
		if v := chainBridgeCompose(c.source, c.sink); v.Reason != c.want {
			t.Errorf("%s: reason=%q want %q", c.name, v.Reason, c.want)
		}
	}
}

// The three legacy bad pairs once their rows are typed from their real boundaries.
func TestChainBridgeComposeRejectsLegacyBadPairsEvenWhenTyped(t *testing.T) {
	gltf := posNode("reachable-parser:modelio_gltf", learning.PositionAppSandbox, learning.PositionOtherUIDDaemon, "register-control", "primitive")
	usb := posNode("appleusbhostbillboarddevice", learning.PositionPhysicalUSB, learning.PositionKernel, "arbitrary-read", "primitive")
	mdworker := posNode("crash|crashwatch:mdworker_shared", learning.PositionUID501, learning.PositionUID501, "register-control", "artifact")
	appleraid := posNode("crash|appleraid/applelvmgroup", learning.PositionUID501, learning.PositionKernel, "arbitrary-write", "artifact")
	quicklook := posNode("crash|quicklook handler", learning.PositionUID501, learning.PositionUID501, "register-control", "artifact")
	for name, p := range map[string][2]chainNode{
		"gltf->usb": {gltf, usb}, "mdworker->appleraid": {mdworker, appleraid}, "appleraid->quicklook": {appleraid, quicklook},
	} {
		if v := chainBridgeCompose(p[0], p[1]); v.Reason == "" {
			t.Errorf("%s composed: %+v", name, v)
		}
	}
}

func TestChainBridgeScorePenalizesWeakGrantRung(t *testing.T) {
	sink := posNode("sink", learning.PositionUID501, learning.PositionKernel, "arbitrary-write", "primitive")
	strong := chainBridgeCompose(posNode("src", learning.PositionAppSandbox, learning.PositionUID501, "arbitrary-write", "primitive"), sink)
	weak := chainBridgeCompose(posNode("src", learning.PositionAppSandbox, learning.PositionUID501, "register-control", "primitive"), sink)
	none := chainBridgeCompose(posNode("src", learning.PositionAppSandbox, learning.PositionUID501, "", "primitive"), sink)
	pc := chainBridgeCompose(posNode("src", learning.PositionAppSandbox, learning.PositionUID501, "pc-control", "primitive"), sink)
	if strong.Reason != "" || weak.Reason != "" || strong.Score-weak.Score != chainBridgeWeakRungPenalty || none.Score != weak.Score || pc.Score != strong.Score {
		t.Fatalf("strong=%+v weak=%+v none=%+v pc=%+v", strong, weak, none, pc)
	}
	deeper := chainBridgeCompose(posNode("src", learning.PositionAppSandbox, learning.PositionUID501, "arbitrary-write", "flag"), sink)
	if deeper.Score <= strong.Score {
		t.Fatalf("stage depth must add score: %d vs %d", deeper.Score, strong.Score)
	}
}

func TestChainBridgeDeterministicTextIsDerivedFromTypedPositions(t *testing.T) {
	src := posNode("src-lead", learning.PositionAppSandbox, learning.PositionUID501, "arbitrary-write", "primitive")
	sink := posNode("sink-lead", learning.PositionUID501, learning.PositionKernel, "arbitrary-write", "primitive")
	cands := chainBridgeCandidates([]chainNode{src, sink}, 0)
	bridges := deterministicChainBridges(cands, 3)
	if len(bridges) != 1 {
		t.Fatalf("bridges=%+v", bridges)
	}
	b := bridges[0]
	for _, want := range []string{"uid501-unsandboxed", "arbitrary-write", "ONE run", "kernel"} {
		if !strings.Contains(b.Hypothesis+b.Boundary+b.Probe+b.RequiredArtifact, want) {
			t.Errorf("text missing %q: %+v", want, b)
		}
	}
	if !strings.Contains(b.RejectIf, "A's grant simulated") && !strings.Contains(b.RejectIf, "grant simulated") {
		t.Errorf("reject_if=%q", b.RejectIf)
	}
	if !strings.Contains(b.RejectIf, "weaker position than uid501-unsandboxed") || !strings.Contains(b.Boundary, "app-sandbox -> uid501-unsandboxed -> kernel") {
		t.Errorf("typed derivation missing: boundary=%q reject=%q", b.Boundary, b.RejectIf)
	}
}

func TestValidateChainBridgesRejectsModelPairsComposerNeverProduced(t *testing.T) {
	src := posNode("src", learning.PositionAppSandbox, learning.PositionUID501, "arbitrary-write", "primitive")
	sink := posNode("sink", learning.PositionUID501, learning.PositionKernel, "arbitrary-write", "primitive")
	other := posNode("other", learning.PositionUID501, learning.PositionUID501, "arbitrary-write", "primitive")
	cands := chainBridgeCandidates([]chainNode{src, sink, other}, 0)
	mk := func(a, b string) chainBridge {
		return chainBridge{SourceLeadKey: a, SinkLeadKey: b, Hypothesis: "h", Target: "t", Probe: "p", RequiredArtifact: "victim crash log", RejectIf: "model reject", Boundary: "model prose"}
	}
	got := validateChainBridges([]chainBridge{mk("sink", "src"), mk("src", "other"), mk("src", "sink")}, cands, "m", "x")
	if len(got) != 1 || got[0].SourceLeadKey != "src" || got[0].SinkLeadKey != "sink" {
		t.Fatalf("got %+v", got)
	}
	if strings.Contains(got[0].Boundary, "model prose") || strings.Contains(got[0].RejectIf, "model reject") {
		t.Fatalf("model junction text must be replaced by typed text: %+v", got[0])
	}
}

func graphWithBridges(t *testing.T) chainGraph {
	t.Helper()
	src := posNode("good-src", learning.PositionAppSandbox, learning.PositionUID501, "arbitrary-write", "primitive")
	sink := posNode("good-sink", learning.PositionUID501, learning.PositionKernel, "arbitrary-write", "primitive")
	untyped := chainNode{LeadKey: "untyped-lead", Surface: "untyped surface", Status: "open"}
	shallow := posNode("shallow", learning.PositionUID501, learning.PositionKernel, "arbitrary-write", "boundary")
	sameA := posNode("twin-x", learning.PositionAppSandbox, learning.PositionUID501, "arbitrary-write", "primitive")
	sameB := posNode("leak|lead:twin-x", learning.PositionUID501, learning.PositionKernel, "arbitrary-write", "primitive")
	lateral := posNode("lateral", learning.PositionUID501, learning.PositionUID501, "arbitrary-write", "primitive")
	usb := posNode("usb", learning.PositionPhysicalUSB, learning.PositionKernel, "arbitrary-write", "primitive")
	mk := func(key, a, b string) chainBridge {
		return chainBridge{BridgeKey: key, SourceLeadKey: a, SinkLeadKey: b, RelatedLeadKeys: []string{a, b}, Target: key, Probe: "p", RequiredArtifact: "victim crash log", RejectIf: "r", Status: "open", Source: "deterministic-fallback", RewardCeiling: 250000, Confidence: 80}
	}
	return chainGraph{Version: 1, Nodes: []chainNode{src, sink, untyped, shallow, sameA, sameB, lateral, usb},
		Bridges: []chainBridge{
			mk("bridge-good", "good-src", "good-sink"),
			mk("bridge-unknown", "untyped-lead", "good-sink"),
			mk("bridge-missing-node", "good-src", "no-such-node"),
			mk("bridge-shallow", "good-src", "shallow"),
			mk("bridge-same", "twin-x", "leak|lead:twin-x"),
			mk("bridge-nogain", "lateral", "good-sink"),
			mk("bridge-notcomposable", "good-src", "usb"),
		}}
}

func TestReconcileChainBridgesRetiresNonComposableAndIsIdempotent(t *testing.T) {
	g := graphWithBridges(t)
	if n := reconcileChainBridges(&g); n != 6 {
		t.Fatalf("retired=%d want 6", n)
	}
	want := map[string]string{
		"bridge-good": "open", "bridge-unknown": chainRetireUnknownPosition, "bridge-missing-node": chainRetireUnknownPosition,
		"bridge-shallow": chainRetireStageTooShallow, "bridge-same": chainRetireSameComponent,
		"bridge-nogain": chainRetireNoPrivGain, "bridge-notcomposable": chainRetireNotComposable,
	}
	if len(g.Bridges) != 7 {
		t.Fatalf("rows must never be deleted: %d", len(g.Bridges))
	}
	for _, b := range g.Bridges {
		if w := want[b.BridgeKey]; w == "open" {
			if b.Status != "open" || b.RetireReason != "" {
				t.Errorf("%s=%+v", b.BridgeKey, b)
			}
		} else if b.Status != chainBridgeStatusRetired || b.RetireReason != w {
			t.Errorf("%s status=%q reason=%q want %q", b.BridgeKey, b.Status, b.RetireReason, w)
		}
	}
	if n := reconcileChainBridges(&g); n != 0 {
		t.Fatalf("second pass changed %d", n)
	}
}

func TestRetiredBridgeProducesNoYieldRow(t *testing.T) {
	dir := t.TempDir()
	setYieldNextFixtureEnv(t, dir)
	g := graphWithBridges(t)
	reconcileChainBridges(&g)
	saveChainGraph(g)
	items := yieldNextFromChainBridges(yieldNextOptions{})
	if len(items) != 1 || items[0].LeadKey != "bridge-good" {
		t.Fatalf("only the composable open bridge may yield: %+v", items)
	}
	// Defense in depth: an UNreconciled open bridge that no longer composes is skipped too.
	g2 := graphWithBridges(t)
	saveChainGraph(g2)
	items = yieldNextFromChainBridges(yieldNextOptions{})
	for _, it := range items {
		if it.LeadKey != "bridge-good" && it.LeadKey != "bridge-missing-node" {
			t.Fatalf("non-composable bridge yielded: %s", it.LeadKey)
		}
	}
}

func TestChainUpgradeRowsCollapseRoutingPrefixTwins(t *testing.T) {
	mk := func(key string, rank int, unix int64) chainComposition {
		return chainComposition{LeadKey: key, Surface: "StreamingUnzipService", Stage: "side-effect", linkStageRank: rank, evidenceUnix: unix}
	}
	rows := []chainComposition{
		mk("leak|lead:leak|lead:streamingunzip", 2, 100),
		mk("other-lead", 1, 1),
		mk("leak|lead:streamingunzip", 2, 300),
		mk("leak|lead:yield:streamingunzip", 2, 200),
		mk("streamingunzip", 2, 50),
	}
	got := dedupeChainRowsByRoutingIdentity(rows)
	if len(got) != 2 || got[0].LeadKey != "other-lead" || got[1].LeadKey != "leak|lead:streamingunzip" {
		t.Fatalf("freshest of equally deep twins must win: %+v", got)
	}
	rows[4].linkStageRank = 5 // deeper stage beats freshness
	got = dedupeChainRowsByRoutingIdentity(rows)
	if len(got) != 2 || got[1].LeadKey != "streamingunzip" {
		t.Fatalf("deepest stage must win: %+v", got)
	}
}

func TestUpsertChainNodeDoesNotMintRoutingPrefixTwins(t *testing.T) {
	g := chainGraph{}
	base := chainNode{LeadKey: "streamingunzip-lead", Surface: "s", Stage: "side-effect", Status: "open", Source: "generated", Artifact: "a"}
	if !upsertChainNode(&g, base) {
		t.Fatal("first upsert must add")
	}
	for _, key := range []string{"leak|lead:leak|lead:streamingunzip-lead", "leak|lead:streamingunzip-lead", "leak|lead:yield:streamingunzip-lead", "yield:streamingunzip-lead"} {
		twin := base
		twin.LeadKey, twin.Artifact = key, "different evidence text"
		if upsertChainNode(&g, twin) {
			t.Errorf("twin %q must not change the graph", key)
		}
	}
	if len(g.Nodes) != 1 || g.Nodes[0].LeadKey != "streamingunzip-lead" || g.Nodes[0].Artifact != "a" {
		t.Fatalf("nodes=%+v", g.Nodes)
	}
	// An exact-key refresh keeps the derived typed positions, so an unchanged node is not rewritten.
	g.Nodes[0].Requires, g.Nodes[0].Grants, g.Nodes[0].LinkStage = learning.PositionUID501, learning.PositionRoot, "primitive"
	if upsertChainNode(&g, base) {
		t.Fatal("re-upsert of an unchanged node must be a no-op even with typed positions on the stored node")
	}
}

func TestApplyChainNodePositionsCopiesFromEscalationByRoutingIdentity(t *testing.T) {
	g := chainGraph{Nodes: []chainNode{{LeadKey: "leak|lead:yield:Foo", Status: "open"}, {LeadKey: "bar", Status: "open"}}}
	idx := map[string]learning.PositionRow{"foo": {Requires: learning.PositionAppSandbox, Grants: learning.PositionUID501, GrantRung: "arbitrary-write", Stage: learning.StageArtifact}}
	if n := applyChainNodePositions(&g, idx); n != 1 {
		t.Fatalf("changed=%d", n)
	}
	if g.Nodes[0].Requires != learning.PositionAppSandbox || g.Nodes[0].LinkStage != "artifact" || g.Nodes[1].Requires != "" {
		t.Fatalf("nodes=%+v", g.Nodes)
	}
	if n := applyChainNodePositions(&g, idx); n != 0 {
		t.Fatalf("idempotent pass changed %d", n)
	}
}

func TestChainPositionsJSONRoundTripsThroughParsePosition(t *testing.T) {
	out := captureStdout(t, func() { cmdChainPositions([]string{"-json"}) })
	var exp chainPositionsExport
	if err := json.Unmarshal([]byte(out), &exp); err != nil {
		t.Fatalf("decode: %v\n%s", err, out)
	}
	if len(exp.Positions) != len(learning.Positions()) {
		t.Fatalf("positions=%v", exp.Positions)
	}
	for _, name := range exp.Positions {
		p, ok := learning.ParsePosition(name)
		if !ok || string(p) != name {
			t.Errorf("position %q does not round-trip", name)
		}
		for _, req := range exp.Satisfies[name] {
			rp, ok := learning.ParsePosition(req)
			if !ok || !learning.PositionSatisfies(p, rp) {
				t.Errorf("lattice entry %s -> %s invalid", name, req)
			}
		}
	}
	for _, e := range exp.ChainImpact {
		s, ok1 := learning.ParsePosition(e.Start)
		en, ok2 := learning.ParsePosition(e.End)
		if !ok1 || !ok2 || string(learning.ChainImpactClass(s, en)) != e.Class {
			t.Errorf("chain impact entry %+v invalid", e)
		}
	}
	if len(exp.Rungs) != 5 || exp.Rungs[0] != "register-control" {
		t.Errorf("rungs=%v", exp.Rungs)
	}
}

func TestValidateObservePositionFlags(t *testing.T) {
	if msg := validateObservePositionFlags("app-sandbox", "kernel", "arbitrary-write"); msg != "" {
		t.Fatalf("valid flags rejected: %s", msg)
	}
	if msg := validateObservePositionFlags("", "", ""); msg != "" {
		t.Fatalf("empty flags must be accepted: %s", msg)
	}
	for _, c := range []struct{ req, gr, rung, want string }{
		{"sandbox", "", "", "-requires"},
		{"", "unknown", "", "-grants"},
		{"", "rooot", "", "-grants"},
		{"", "", "godmode", "-grant-rung"},
	} {
		msg := validateObservePositionFlags(c.req, c.gr, c.rung)
		if !strings.Contains(msg, c.want) || (c.want != "-grant-rung" && !strings.Contains(msg, "uid501-unsandboxed")) || (c.want == "-grant-rung" && !strings.Contains(msg, "arbitrary-write")) {
			t.Errorf("%+v -> %q must name the flag and the vocabulary", c, msg)
		}
	}
}

func TestObserveHelper(t *testing.T) {
	if os.Getenv("APPLEWORM_TEST_OBSERVE_HELPER") != "1" {
		t.Skip("helper process")
	}
	for i, a := range os.Args {
		if a == "--" {
			cmdObserve(os.Args[i+1:])
			return
		}
	}
	t.Fatal("missing helper argv separator")
}

func runObserveHelper(t *testing.T, root string, args ...string) (string, int) {
	t.Helper()
	cmd := exec.Command(os.Args[0], append([]string{"-test.run=^TestObserveHelper$", "--"}, args...)...)
	cmd.Dir = root
	cmd.Env = append(os.Environ(), "APPLEWORM_TEST_OBSERVE_HELPER=1")
	out, err := cmd.CombinedOutput()
	if err == nil {
		return string(out), 0
	}
	if exit, ok := err.(*exec.ExitError); ok {
		return string(out), exit.ExitCode()
	}
	t.Fatalf("launch helper: %v", err)
	return "", -1
}

func TestObserveRejectsInvalidPositionFlagsWithExit2(t *testing.T) {
	for _, tc := range []struct{ flag, val, want string }{
		{"-requires", "sandbox", "uid501-unsandboxed"},
		{"-grants", "unknown", "uid501-unsandboxed"},
		{"-grant-rung", "godmode", "arbitrary-write"},
	} {
		root := t.TempDir()
		out, code := runObserveHelper(t, root, "-surface", "lead:x", "-outcome", "hold", "-lead", "x", tc.flag, tc.val)
		if code != 2 || !strings.Contains(out, "invalid "+tc.flag) || !strings.Contains(out, tc.want) {
			t.Errorf("%s=%s: exit=%d out=%q", tc.flag, tc.val, code, out)
		}
		if _, err := os.Stat(filepath.Join(root, "data")); !os.IsNotExist(err) {
			t.Errorf("rejected observe must not write state (%s)", tc.flag)
		}
	}
}

func TestObserveRoutesPositionsOntoTheEscalationRow(t *testing.T) {
	root := t.TempDir()
	out, code := runObserveHelper(t, root, "-surface", "lead:chain-pos-x", "-outcome", "hold", "-lead", "chain-pos-x",
		"-boundary", "uid-501 -> root over XPC", "-evidence", "XPC round-trip: fixture-daemon accepted the uid-501 request and returned a response", "-component-class", "fixture-daemon", "-class", "privileged-sink",
		"-note", "privileged victim ingested attacker input across the boundary and responded", "-requires", "app-sandbox", "-grants", "root", "-grant-rung", "write")
	if code != 0 {
		t.Fatalf("exit=%d out=%s", code, out)
	}
	raw, err := os.ReadFile(filepath.Join(root, "data", "learning", "escalations.json"))
	if err != nil {
		t.Fatalf("no escalation ledger: %v\n%s", err, out)
	}
	var rows map[string]learning.Escalation
	if err := json.Unmarshal(raw, &rows); err != nil {
		t.Fatal(err)
	}
	var found bool
	for _, e := range rows {
		if learning.LeadRoutingIdentity(e.LeadKey) != "chain-pos-x" {
			continue
		}
		found = true
		if e.Requires != learning.PositionAppSandbox || e.Grants != learning.PositionRoot || e.GrantRung != "arbitrary-write" || e.PositionProvenance != learning.PositionProvenanceHunter {
			t.Fatalf("row=%+v", e)
		}
	}
	if !found {
		t.Fatalf("no escalation row for the lead: %s", string(raw))
	}
}

func TestChainBridgeCandidatesCollapseRoutingPrefixTwinsAndSkipInfrastructure(t *testing.T) {
	src := posNode("x-src", learning.PositionAppSandbox, learning.PositionUID501, "arbitrary-write", "primitive")
	twin := posNode("yield:x-src", learning.PositionAppSandbox, learning.PositionUID501, "arbitrary-write", "primitive")
	twin2 := posNode("leak|lead:x-src", learning.PositionAppSandbox, learning.PositionUID501, "arbitrary-write", "artifact")
	sink := posNode("x-sink", learning.PositionUID501, learning.PositionKernel, "arbitrary-write", "primitive")
	infra := posNode("infra-blocker:meta", learning.PositionAppSandbox, learning.PositionUID501, "arbitrary-write", "primitive")
	got := chainBridgeCandidates([]chainNode{src, twin, twin2, sink, infra}, 0)
	if len(got) != 1 || learning.LeadRoutingIdentity(got[0].Source.LeadKey) != "x-src" || got[0].Source.LinkStage != "artifact" {
		t.Fatalf("want one candidate from the deepest twin: %+v", got)
	}
}

// The observe usage must not advertise a position value the validator rejects:
// -requires/-grants reject "unknown", so their help text must not list it.
func TestObserveHelpDoesNotAdvertiseRejectedUnknownPosition(t *testing.T) {
	out, _ := runObserveHelper(t, t.TempDir(), "-h")
	for _, flagName := range []string{"-requires", "-grants"} {
		i := strings.Index(out, "\n  "+flagName+" string")
		if i < 0 {
			t.Fatalf("%s missing from observe -h: %q", flagName, out)
		}
		line := out[i+1:]
		if j := strings.Index(line[1:], "\n  -"); j >= 0 {
			line = line[:j+1]
		}
		if strings.Contains(line, "unknown") || !strings.Contains(line, "uid501-unsandboxed") {
			t.Errorf("%s usage = %q", flagName, line)
		}
	}
}
