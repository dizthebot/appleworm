package learning

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// leakEvidence writes a real, readable side-effect artifact so the Gate-0
// artifact check passes and the killed-fp gate is the ONLY variable under test.
func leakEvidence(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "leak.log")
	body := "read 20971520 bytes from /Users/victim/Library/Group Containers/2BUA8C4S2C.com.1password/1password.sqlite\nSQLite format 3\n"
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatalf("write evidence: %v", err)
	}
	return path
}

// killedFPArm is the exact arm identity that banked reward +3.00 (novel/leaked)
// on 2026-08-20 roughly two hours before the SIP-on VM replay recorded it
// killed-fp. It is the third rename of the app-group cross-container arm.
const (
	killedFPLead     = "research-intel-appdata-tcc-container-manager-deputy"
	killedFPStrategy = "appgroup-entitlement-noteamid-crossaccess"
	killedFPSurface  = "Container Manager / AppData TCC / sandbox containers"
	// CLAUDE.md wall record (c): the build the disproof was proven on. The
	// SIP-on replay that disproved this arm ran on 26A5416b.
	killedFPBuild = "26A5416b"
)

func recordKilledFPArm(t *testing.T) {
	t.Helper()
	err := RecordFalsePositive(AttemptResult{
		Lead:     killedFPLead,
		Surface:  killedFPSurface,
		Strategy: killedFPStrategy,
		Build:    killedFPBuild,
	}, "foreign application-groups read of 1password.sqlite", "AMFI boot-arg fail-open; SIP-on 26A5416b replay REJECTED", 90)
	if err != nil {
		t.Fatalf("RecordFalsePositive: %v", err)
	}
}

// RED/GREEN pair: the SAME attempt banks a reward when the arm has never been
// disproved, and banks nothing once the killed-fp record exists. The only
// variable between the two halves is the false_positives.jsonl row.
func TestScoreDowngradesKilledFPArm(t *testing.T) {
	newAttempt := func(t *testing.T) AttemptResult {
		return AttemptResult{
			Lead:     killedFPLead,
			Surface:  killedFPSurface,
			Strategy: killedFPStrategy,
			Build:    killedFPBuild,
			Outcome:  "leaked",
			Novel:    true,
			Evidence: leakEvidence(t),
		}
	}

	// GREEN half: no killed-fp record => the arm is live and banks reward.
	SetDataRoot(t.TempDir())
	baseline := Observe(newAttempt(t))
	if baseline <= 0 {
		t.Fatalf("baseline arm must bank a positive reward, got %+.2f", baseline)
	}

	// RED half: identical attempt, but the arm is now recorded killed-fp.
	SetDataRoot(t.TempDir())
	recordKilledFPArm(t)
	r := newAttempt(t)
	if !FalsePositiveKilledArm(r) {
		t.Fatal("FalsePositiveKilledArm must match the exact killed-fp (lead, strategy) pair")
	}
	if got := Observe(r); got > 0 {
		t.Fatalf("killed-fp arm must bank reward <= 0 (baseline was %+.2f), got %+.2f", baseline, got)
	}
}

// Opposite edge 1: SAME lead, genuinely DIFFERENT method must stay huntable.
// One lead is legitimately recorded killed-fp under one strategy while another
// strategy on the same lead remains a live arm.
func TestScoreKeepsSameLeadDifferentStrategy(t *testing.T) {
	SetDataRoot(t.TempDir())
	recordKilledFPArm(t)

	r := AttemptResult{
		Lead:     killedFPLead,
		Surface:  killedFPSurface,
		Strategy: "containermanagerd-symlink-escape-oob",
		Outcome:  "leaked",
		Novel:    true,
		Evidence: leakEvidence(t),
	}
	if FalsePositiveKilledArm(r) {
		t.Fatal("a different strategy on the same lead must NOT be gated")
	}
	if got := Observe(r); got <= 0 {
		t.Fatalf("neighboring valid arm must still bank reward, got %+.2f", got)
	}
}

// Opposite edge 2: coarse strategies such as "variant-diff" are shared by
// hundreds of unrelated leads. A killed-fp on one lead must never suppress the
// same strategy on a different lead.
func TestScoreKeepsSameStrategyDifferentLead(t *testing.T) {
	SetDataRoot(t.TempDir())
	if err := RecordFalsePositive(AttemptResult{
		Lead:     "ipsw-cross-version-diff:macos:ipswxd-cb4ef7167c33ec39",
		Surface:  "WebKit",
		Strategy: "variant-diff",
	}, "guard-added codegen churn", "same guard exists in N-1", 20); err != nil {
		t.Fatalf("RecordFalsePositive: %v", err)
	}

	r := AttemptResult{
		Lead:     "ipsw-cross-version-diff:macos:ipswxd-0000000000000000",
		Surface:  killedFPSurface,
		Strategy: "variant-diff",
		Outcome:  "leaked",
		Novel:    true,
		Evidence: leakEvidence(t),
	}
	if FalsePositiveKilledArm(r) {
		t.Fatal("a different lead sharing a coarse strategy must NOT be gated")
	}
	if got := Observe(r); got <= 0 {
		t.Fatalf("unrelated lead on a shared strategy must still bank reward, got %+.2f", got)
	}
}

// The ledger stores the same lead both bare and under its "yield:" queue alias.
// Both spellings must gate the arm.
func TestFalsePositiveKilledArmNormalizesYieldAlias(t *testing.T) {
	SetDataRoot(t.TempDir())
	if err := RecordFalsePositive(AttemptResult{
		Lead:     "yield:ipsw-cross-version-diff:macos:ipswxd-53c80c54da831eb7",
		Surface:  "WebCore",
		Strategy: "changed-leaf-attribution",
		Build:    killedFPBuild,
	}, "benign lowering", "no attacker field", 15); err != nil {
		t.Fatalf("RecordFalsePositive: %v", err)
	}
	for _, lead := range []string{
		"ipsw-cross-version-diff:macos:ipswxd-53c80c54da831eb7",
		"yield:ipsw-cross-version-diff:macos:ipswxd-53c80c54da831eb7",
		"YIELD:IPSW-Cross-Version-Diff:macOS:ipswxd-53C80C54DA831EB7",
	} {
		if !FalsePositiveKilledArm(AttemptResult{Lead: lead, Strategy: "changed-leaf-attribution", Build: killedFPBuild}) {
			t.Fatalf("alias %q must be gated", lead)
		}
	}
}

// Must-still-fail guard: an under-specified killed-fp identity must never
// become a blanket suppressor. A record with no strategy, or an attempt with no
// strategy, gates nothing.
func TestFalsePositiveKilledArmRequiresBothFields(t *testing.T) {
	SetDataRoot(t.TempDir())
	if err := RecordFalsePositive(AttemptResult{
		Lead:    "lead-without-strategy",
		Surface: "some-surface",
	}, "artifact", "disproof", 5); err != nil {
		t.Fatalf("RecordFalsePositive: %v", err)
	}
	if FalsePositiveKilledArm(AttemptResult{Lead: "lead-without-strategy", Strategy: "any-method"}) {
		t.Fatal("a killed-fp row with no strategy must not gate an arm")
	}
	if FalsePositiveKilledArm(AttemptResult{Lead: "lead-without-strategy"}) {
		t.Fatal("an attempt with no strategy must not be gated")
	}
	// An attempt with no lead at all falls back to the surface-derived lead key;
	// it must not match the unrelated recorded row.
	if FalsePositiveKilledArm(AttemptResult{Surface: "unrelated", Strategy: "any-method"}) {
		t.Fatal("unrelated surface-derived lead must not be gated")
	}
}

func TestFalsePositiveKilledArmHonorsProvenanceWhenBothSidesNamed(t *testing.T) {
	SetDataRoot(t.TempDir())
	if err := RecordFalsePositive(AttemptResult{
		Lead: "webkit-schema-field", Surface: "WebKit", Strategy: "changed-leaf-attribution", Build: "25F80->25F84",
	}, "removed enum field", "field and guard were removed together", 4); err != nil {
		t.Fatalf("RecordFalsePositive: %v", err)
	}
	if !FalsePositiveKilledArm(AttemptResult{Lead: "webkit-schema-field", Strategy: "changed-leaf-attribution", Build: "25F80->25F84"}) {
		t.Fatal("same provenance must gate the killed-fp arm")
	}
	if FalsePositiveKilledArm(AttemptResult{Lead: "webkit-schema-field", Strategy: "changed-leaf-attribution", Build: "25F80->25F85"}) {
		t.Fatal("changed source/build provenance must remain eligible for re-check")
	}
}

func TestFalsePositiveKilledArmScopesTypedCoverageIdentity(t *testing.T) {
	SetDataRoot(t.TempDir())
	if err := RecordFalsePositiveClassified(AttemptResult{
		Lead:     "reachable-parser:audio-mdimporter-public-aifc",
		Surface:  "Audio.mdimporter",
		Strategy: "reachable-parser-hot-target",
		Build:    "26A428",
		Class:    "loopback",
		Method:   "static-file",
		Location: "AudioToolboxCore:AIFFAudioFile::GetInfoDictionary",
	}, "static NAME chunk", "loopback attacker supplied", "loopback-attacker-supplied", 30); err != nil {
		t.Fatalf("RecordFalsePositiveClassified: %v", err)
	}

	if FalsePositiveKilledArm(AttemptResult{
		Lead:     "reachable-parser:audio-mdimporter-public-aifc",
		Strategy: "reachable-parser-hot-target",
		Build:    "26A428",
		Class:    "race-toctou",
		Method:   "double-fetch",
		Location: "AudioToolboxCore:AIFFAudioFile::GetInfoDictionary",
	}) {
		t.Fatal("a killed static loopback class must not suppress a later race-toctou class on the same lead and strategy")
	}

	if !FalsePositiveKilledArm(AttemptResult{
		Lead:     "reachable-parser:audio-mdimporter-public-aifc",
		Strategy: "reachable-parser-hot-target",
		Build:    "26A428",
		Class:    "loopback",
		Method:   "static-file",
		Location: "AudioToolboxCore:AIFFAudioFile::GetInfoDictionary",
	}) {
		t.Fatal("an identical typed killed-fp identity must remain suppressed")
	}
}

// The downgrade must be auditable, not silent.
func TestScoreKilledFPArmRecordsAuditNote(t *testing.T) {
	SetDataRoot(t.TempDir())
	recordKilledFPArm(t)
	r := AttemptResult{
		Lead:     killedFPLead,
		Surface:  killedFPSurface,
		Strategy: killedFPStrategy,
		Build:    killedFPBuild,
		Outcome:  "leaked",
		Novel:    true,
		Evidence: leakEvidence(t),
	}
	Observe(r)
	var found bool
	for _, row := range AllOutcomeEvents() {
		if strings.Contains(row.Note, "killed-fp (false_positives.jsonl)") {
			found = true
		}
	}
	if !found {
		t.Fatal("downgrade must leave a structured audit note on the outcome row")
	}
}

// RED/GREEN for the CVE-2026-84572 miss class: a killed-fp row that never
// recorded the build its disproof was read from must NOT act as a dead verdict
// on a different build. CLAUDE.md requires "(c) the build the wall was proven
// on" and downgrades a wall record missing it to a build-bounded HOLD; an
// unanchored row is exactly that. Before this gate change the same call
// returned true and suppressed the arm on every build, forever.
//
// Measured at the time of the change: 187 of 703 ledger rows were unanchored
// while 13882 of 13882 outcome rows carried a build.
func TestFalsePositiveKilledArmDoesNotSuppressOnUnanchoredProvenance(t *testing.T) {
	SetDataRoot(t.TempDir())
	// The udf disproof cites a specific guard instruction pair. That pair IS
	// Apple's CVE-2026-84572 patch, so the reasoning only holds on the build it
	// was read from -- which this row never recorded.
	if err := RecordFalsePositive(AttemptResult{
		Lead:     "reachable-parser:udf_disk_image_mount-udffilenode-getstreamdir",
		Surface:  "com.apple.filesystems.udf",
		Strategy: "changed-leaf-attribution",
	}, "UDFDirIterator::GetFileName adds attacker-controlled L_IU to the entry buffer",
		"ReadCurEntry rejects stream_off+CurEntryLen above InformationLength (cmp x22,x0 / b.gt)", 45); err != nil {
		t.Fatalf("RecordFalsePositive: %v", err)
	}

	for _, build := range []string{"26A5388g", "25G76", "26A428"} {
		if FalsePositiveKilledArm(AttemptResult{
			Lead:     "reachable-parser:udf_disk_image_mount-udffilenode-getstreamdir",
			Strategy: "changed-leaf-attribution",
			Build:    build,
		}) {
			t.Fatalf("unanchored disproof must stay eligible for re-check on build %s", build)
		}
	}

	// Same asymmetry for the escalation lane, which shares the predicate.
	if FalsePositiveKilledEscalation(Escalation{
		LeadKey:  "reachable-parser:udf_disk_image_mount-udffilenode-getstreamdir",
		Strategy: "changed-leaf-attribution",
		Build:    "26A5388g",
	}) {
		t.Fatal("unanchored disproof must not park an open escalation on another build")
	}
}

// Opposite edge: the fix must only RE-OPEN unanchored arms. An anchored row
// still suppresses its own build exactly as before, so the EXR-class
// re-banking defence the gate exists for is not weakened.
func TestFalsePositiveKilledArmStillSuppressesAnchoredSameBuild(t *testing.T) {
	SetDataRoot(t.TempDir())
	if err := RecordFalsePositive(AttemptResult{
		Lead:     "research-intel-anchored-arm",
		Surface:  "Container Manager",
		Strategy: "appgroup-entitlement-noteamid-crossaccess",
		Build:    "26A5416b",
	}, "foreign application-groups read", "AMFI boot-arg fail-open; SIP-on replay REJECTED", 90); err != nil {
		t.Fatalf("RecordFalsePositive: %v", err)
	}
	if !FalsePositiveKilledArm(AttemptResult{
		Lead:     "research-intel-anchored-arm",
		Strategy: "appgroup-entitlement-noteamid-crossaccess",
		Build:    "26A5416b",
	}) {
		t.Fatal("an anchored disproof must still suppress its own build")
	}
	if !FalsePositiveKilledEscalation(Escalation{
		LeadKey:  "research-intel-anchored-arm",
		Strategy: "appgroup-entitlement-noteamid-crossaccess",
		Build:    "26A5416b",
	}) {
		t.Fatal("an anchored disproof must still park its own build's escalation")
	}
	// ...and must still release a genuinely different build.
	if FalsePositiveKilledArm(AttemptResult{
		Lead:     "research-intel-anchored-arm",
		Strategy: "appgroup-entitlement-noteamid-crossaccess",
		Build:    "26A428",
	}) {
		t.Fatal("a different build must remain eligible for re-check")
	}
}

// Regression (2026-10-16, 26A434): the WebThumbnailExtension webarchive cell was
// killed-fp with the disasm leaf as -location and a typed class, while HotTargets
// queried with no class and the queue row carries the registration location.
// Neither typed row could suppress the queue cell, so it re-leased at p195.
func TestFalsePositiveKilledArmHotTargetIgnoresLeafLocationKeepsClass(t *testing.T) {
	SetDataRoot(t.TempDir())
	lead := "reachable-parser:quicklook_handler-webthumbnailextension-webarchive"
	if err := RecordFalsePositiveClassified(AttemptResult{
		Lead: lead, Surface: "QuickLook handler", Strategy: "reachable-parser-hot-target", Build: "26A434",
		Class: "parser-memory-safety", Method: "static-audit", Location: "WebCore:LegacyWebArchive::create",
	}, "webarchive root class", "validated before use", "input-validated-before-use", 20); err != nil {
		t.Fatal(err)
	}
	queue := AttemptResult{Lead: lead, Strategy: "reachable-parser-hot-target", Build: "26A434", Class: "parser-memory-safety"}
	if !FalsePositiveKilledArm(queue) {
		t.Fatal("queue-side hot-target query must be suppressed by a same-class killed-fp recorded at the concrete leaf")
	}
	for _, other := range []AttemptResult{
		{Lead: lead, Strategy: queue.Strategy, Build: queue.Build, Class: "race-toctou"},
		{Lead: lead, Strategy: queue.Strategy, Build: "26A435", Class: queue.Class},
		{Lead: lead + "-sibling", Strategy: queue.Strategy, Build: queue.Build, Class: queue.Class},
		{Lead: lead, Strategy: queue.Strategy, Build: queue.Build, Class: queue.Class, Method: "double-fetch"},
	} {
		if FalsePositiveKilledArm(other) {
			t.Fatalf("different class/build/lead/concrete method must stay eligible: %+v", other)
		}
	}
	// Non-hot-target strategies keep exact typed location scoping.
	if err := RecordFalsePositiveClassified(AttemptResult{
		Lead: "ipsw-cross-version-diff:macos:x", Surface: "WebKit", Strategy: "variant-diff", Build: "26A434",
		Class: "parser-memory-safety", Location: "WebCore:A::b",
	}, "diff", "phantom", "input-validated-before-use", 5); err != nil {
		t.Fatal(err)
	}
	if FalsePositiveKilledArm(AttemptResult{Lead: "ipsw-cross-version-diff:macos:x", Strategy: "variant-diff", Build: "26A434", Class: "parser-memory-safety", Location: "WebCore:C::d"}) {
		t.Fatal("non-hot-target arm must keep location-scoped identity")
	}
}

// Regression (2026-12-03, iohsnobufferoverflow/billboard): a strategy-independent
// disproof class covers every strategy arm of the lead; method-bound classes
// and other builds must not.
func TestFalsePositiveKilledEscalationStrategyIndependentClass(t *testing.T) {
	SetDataRoot(t.TempDir())
	for lead, class := range map[string]string{"fp-indep-lead": "stale-provenance", "fp-bound-lead": "input-validated-before-use"} {
		if err := RecordFalsePositiveClassified(AttemptResult{Lead: lead, Surface: "s", Strategy: "conversion-pressure", Build: "26C5056a"},
			"artifact", "disproof", class, 5); err != nil {
			t.Fatalf("RecordFalsePositive: %v", err)
		}
	}
	if !FalsePositiveKilledEscalation(Escalation{LeadKey: "fp-indep-lead", Strategy: "size-fuzzing", Build: "26C5056a"}) {
		t.Fatal("stale-provenance disproof must cover a different strategy arm")
	}
	if FalsePositiveKilledEscalation(Escalation{LeadKey: "fp-bound-lead", Strategy: "size-fuzzing", Build: "26C5056a"}) {
		t.Fatal("method-bound disproof must stay strategy-scoped")
	}
	if FalsePositiveKilledEscalation(Escalation{LeadKey: "fp-indep-lead", Strategy: "size-fuzzing", Build: "26A428"}) {
		t.Fatal("provenance gate must still release another build")
	}
}

func TestNonOSBundleProvenance(t *testing.T) {
	dir := t.TempDir()
	app := dir + "/X.appex/Contents/MacOS"
	if err := os.MkdirAll(app, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(app+"/bin", []byte("abc"), 0o755); err != nil {
		t.Fatal(err)
	}
	// Outside /Applications: no sha provenance (keeps OS-build provenance).
	if got := NonOSBundleProvenance("registered-parser:auto path=" + dir + "/X.appex; x"); got != "" {
		t.Fatalf("temp path must not yield sha provenance, got %q", got)
	}
	if got := NonOSBundleProvenance("no path token"); got != "" {
		t.Fatalf("got %q", got)
	}
	if got := NonOSBundleProvenance("path=/Applications/Nonexistent.app/Contents/PlugIns/Y.appex;"); got != "" {
		t.Fatalf("missing bundle must yield empty, got %q", got)
	}
	// Same-kind exact match only; OS build never matches a sha row and vice versa.
	if !falsePositiveProvenanceCompatible("sha256:aa", "sha256:aa") {
		t.Fatal("same sha must match")
	}
	if falsePositiveProvenanceCompatible("sha256:bb", "sha256:aa") || falsePositiveProvenanceCompatible("sha256:aa", "26C5056a") {
		t.Fatal("changed bytes or mixed kind must not suppress")
	}
}
