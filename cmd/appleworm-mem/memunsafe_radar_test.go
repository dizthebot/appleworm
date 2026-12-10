package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/hazcod/appleworm/internal/huntstrategy/learning"
)

func TestMemunsafeRadarScanFindsBoundaryFieldSinkCluster(t *testing.T) {
	root := t.TempDir()
	bin := filepath.Join(root, "System", "Library", "PrivateFrameworks", "Foo.framework", "XPCServices", "com.apple.foo.xpc", "Contents", "MacOS", "foo")
	writeMemunsafeRadarFixture(t, bin, strings.Join([]string{
		"com.apple.foo.xpc",
		"xpc_connection_create_mach_service",
		"xpc_dictionary_get_data",
		"mach_msg",
		"payload length count index byteLength",
		"CFDataGetBytePtr NSData getBytes:length: memcpy memmove",
	}, "\x00"))

	report, err := scanMemunsafeRadar(memunsafeRadarScanOptions{
		Roots:        []string{root},
		OutPath:      filepath.Join(root, "radar.json"),
		Limit:        10,
		MaxFiles:     20,
		MaxFileBytes: 1024 * 1024,
		MaxReadBytes: 64 * 1024,
	})
	if err != nil {
		t.Fatalf("scanMemunsafeRadar: %v", err)
	}
	if report.CandidateCount != 1 {
		t.Fatalf("CandidateCount=%d, want 1; report=%+v", report.CandidateCount, report)
	}
	got := report.Findings[0]
	if got.PatternKind != "trusted-length-index" {
		t.Fatalf("PatternKind=%q, want trusted-length-index", got.PatternKind)
	}
	if !strings.Contains(got.BoundaryHypothesis, "XPC/Mach") {
		t.Fatalf("BoundaryHypothesis=%q, want XPC/Mach", got.BoundaryHypothesis)
	}
	if !strings.Contains(got.TrustedField, "length") {
		t.Fatalf("TrustedField=%q, want length cluster", got.TrustedField)
	}
	if !strings.Contains(got.Sink, "copy") {
		t.Fatalf("Sink=%q, want copy sink", got.Sink)
	}
	if !strings.Contains(got.RequiredRuntimeArtifact, "Gate-0 proof after RE anchoring") {
		t.Fatalf("RequiredRuntimeArtifact missing Gate-0 RE anchor: %q", got.RequiredRuntimeArtifact)
	}
}

// Bundled upstream trees ship in Apple's OS image, so they are Apple-delivered bounty scope.
func TestMemunsafeRadarScansAppleDeliveredBundledSourceTrees(t *testing.T) {
	root := t.TempDir()
	content := strings.Join([]string{
		"IOUserClient", "IOExternalMethod", "IOExternalMethodArguments",
		"descriptor bLength wTotalLength count", "IOMalloc memcpy CFDataGetBytePtr",
	}, "\x00")
	postfix := filepath.Join(root, "usr", "libexec", "postfix", "smtp-source")
	other := filepath.Join(root, "usr", "libexec", "airportd")
	writeMemunsafeRadarFixture(t, postfix, content)
	writeMemunsafeRadarFixture(t, other, content)
	for _, roots := range [][]string{{filepath.Join(root, "usr", "libexec")}, {filepath.Dir(postfix), other}} {
		report, err := scanMemunsafeRadar(memunsafeRadarScanOptions{
			Roots: roots, OutPath: filepath.Join(root, "radar.json"), Limit: 10,
			MaxFiles: 20, MaxFileBytes: 1024 * 1024, MaxReadBytes: 64 * 1024,
		})
		if err != nil {
			t.Fatal(err)
		}
		if report.CandidateCount != 2 {
			t.Fatalf("roots=%v findings=%+v", roots, report.Findings)
		}
	}
}

func TestMemunsafeRadarImportStaticLeadDedupesStableIDs(t *testing.T) {
	root := t.TempDir()
	learning.SetDataRoot(filepath.Join(root, "learning"))
	t.Cleanup(func() { learning.SetDataRoot("data/learning") })
	bin := filepath.Join(root, "System", "Library", "Extensions", "AppleFoo.kext", "Contents", "MacOS", "AppleFoo")
	writeMemunsafeRadarFixture(t, bin, strings.Join([]string{
		"IOUserClient",
		"IOExternalMethod",
		"IOExternalMethodArguments",
		"descriptor bLength wTotalLength count",
		"IOMalloc memcpy CFDataGetBytePtr",
	}, "\x00"))

	opts := memunsafeRadarScanOptions{
		Roots:        []string{root},
		OutPath:      filepath.Join(root, "radar.json"),
		Limit:        10,
		MaxFiles:     20,
		MaxFileBytes: 1024 * 1024,
		MaxReadBytes: 64 * 1024,
		ImportStatic: true,
		Now:          time.Unix(1234, 0).UTC(),
	}
	first, err := scanMemunsafeRadar(opts)
	if err != nil {
		t.Fatalf("first scan: %v", err)
	}
	if first.ImportedCount != 1 || first.DuplicateCount != 0 {
		t.Fatalf("first import counts imported=%d duplicate=%d", first.ImportedCount, first.DuplicateCount)
	}
	second, err := scanMemunsafeRadar(opts)
	if err != nil {
		t.Fatalf("second scan: %v", err)
	}
	if second.ImportedCount != 0 || second.DuplicateCount != 1 {
		t.Fatalf("second import counts imported=%d duplicate=%d", second.ImportedCount, second.DuplicateCount)
	}
	leads := learning.StaticLeads()
	if len(leads) != 1 {
		t.Fatalf("StaticLeads=%d, want 1: %+v", len(leads), leads)
	}
	lead := leads[0]
	if lead.Source != "memunsafe-radar" || lead.Skill != "pac-dataonly-escalation" {
		t.Fatalf("unexpected imported lead source/skill: %+v", lead)
	}
	if lead.RequiredRuntimeArtifact == "" || !strings.Contains(lead.DisasmArtifact, "RE exact leaf") {
		t.Fatalf("imported lead missing conversion guardrails: %+v", lead)
	}
}

func TestMemunsafeRadarImportDedupesImageAliasesButNotDifferentBytes(t *testing.T) {
	root := t.TempDir()
	learning.SetDataRoot(filepath.Join(root, "learning"))
	t.Cleanup(func() { learning.SetDataRoot("data/learning") })
	content := strings.Join([]string{
		"IOUserClient", "IOExternalMethod", "IOExternalMethodArguments",
		"descriptor bLength wTotalLength count", "IOMalloc memcpy CFDataGetBytePtr",
	}, "\x00")
	live := filepath.Join(root, "Library", "Apple", "Foo", "Contents", "MacOS", "Foo")
	mirror := filepath.Join(root, "System", "Library", "Templates", "Data", "Library", "Apple", "Foo", "Contents", "MacOS", "Foo")
	other := filepath.Join(root, "Library", "Apple", "Bar", "Contents", "MacOS", "Bar")
	writeMemunsafeRadarFixture(t, live, content)
	writeMemunsafeRadarFixture(t, mirror, content)
	writeMemunsafeRadarFixture(t, other, content+"\x00different")
	report, err := scanMemunsafeRadar(memunsafeRadarScanOptions{
		Roots: []string{live, mirror, other}, OutPath: filepath.Join(root, "radar.json"),
		Limit: 10, MaxFiles: 10, MaxFileBytes: 1024 * 1024, MaxReadBytes: 64 * 1024,
		ImportStatic: true, Now: time.Unix(1234, 0).UTC(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if report.ImportedCount != 2 || report.DuplicateCount != 1 || len(learning.StaticLeads()) != 2 {
		t.Fatalf("imported=%d duplicate=%d leads=%d", report.ImportedCount, report.DuplicateCount, len(learning.StaticLeads()))
	}
	for _, lead := range learning.StaticLeads() {
		if lead.ImagePath == mirror {
			t.Fatalf("template mirror imported instead of live image: %+v", lead)
		}
	}
}

func TestMemunsafeRadarImportLimitAdvancesPastExistingLeads(t *testing.T) {
	root := t.TempDir()
	learning.SetDataRoot(filepath.Join(root, "learning"))
	t.Cleanup(func() { learning.SetDataRoot("data/learning") })
	for _, name := range []string{"Foo", "Bar"} {
		bin := filepath.Join(root, name, "Contents", "MacOS", name)
		writeMemunsafeRadarFixture(t, bin, strings.Join([]string{
			"IOUserClient", "IOExternalMethod", "IOExternalMethodArguments",
			"descriptor bLength wTotalLength count", "IOMalloc memcpy CFDataGetBytePtr", name,
		}, "\x00"))
	}
	opts := memunsafeRadarScanOptions{Roots: []string{root}, OutPath: filepath.Join(root, "radar.json"),
		Limit: 1, MaxFiles: 20, MaxFileBytes: 1024 * 1024, MaxReadBytes: 64 * 1024,
		ImportStatic: true, Now: time.Unix(1234, 0).UTC()}
	first, err := scanMemunsafeRadar(opts)
	if err != nil || first.ImportedCount != 1 {
		t.Fatalf("first import: count=%d err=%v", first.ImportedCount, err)
	}
	second, err := scanMemunsafeRadar(opts)
	if err != nil || second.ImportedCount != 1 || second.DuplicateCount != 1 || first.Findings[0].ID == second.Findings[0].ID {
		t.Fatalf("second import failed to advance: first=%+v second=%+v err=%v", first, second, err)
	}
	third, err := scanMemunsafeRadar(opts)
	if err != nil || third.ImportedCount != 0 || third.DuplicateCount != 2 {
		t.Fatalf("exhausted import: %+v err=%v", third, err)
	}
	opts.ImportStatic = false
	plain, err := scanMemunsafeRadar(opts)
	if err != nil || plain.CandidateCount != 1 || plain.Findings[0].ID != first.Findings[0].ID {
		t.Fatalf("plain top-N changed: %+v err=%v", plain, err)
	}
}

func TestMemunsafeRadarPerRootBudgetReachesLaterRoots(t *testing.T) {
	root := t.TempDir()
	rootA := filepath.Join(root, "System", "Library", "PrivateFrameworks")
	rootB := filepath.Join(root, "System", "Library", "Extensions")
	for i := range 1100 {
		writeMemunsafeRadarFixture(t, filepath.Join(rootA, "Filler"+strconv.Itoa(i)+".dylib"), "ordinary binary strings")
	}
	target := filepath.Join(rootB, "AppleLater.kext", "Contents", "MacOS", "AppleLater")
	writeMemunsafeRadarFixture(t, target, strings.Join([]string{
		"IOUserClient",
		"IOExternalMethod",
		"IOExternalMethodArguments",
		"descriptor bLength wTotalLength count",
		"IOMalloc memcpy CFDataGetBytePtr",
	}, "\x00"))

	report, err := scanMemunsafeRadar(memunsafeRadarScanOptions{
		Roots:        []string{rootA, rootB},
		OutPath:      filepath.Join(root, "radar.json"),
		Limit:        10,
		MaxFiles:     20,
		MaxFileBytes: 1024 * 1024,
		MaxReadBytes: 64 * 1024,
	})
	if err != nil {
		t.Fatalf("scanMemunsafeRadar: %v", err)
	}
	if report.ScannedFiles > 20 {
		t.Fatalf("ScannedFiles=%d, want <= 20", report.ScannedFiles)
	}
	if report.ScannedFiles >= 20 {
		t.Fatalf("ScannedFiles=%d, first root drained global budget before later root", report.ScannedFiles)
	}
	for _, finding := range report.Findings {
		if finding.ImagePath == target {
			return
		}
	}
	t.Fatalf("later root finding missing after per-root budget; scanned=%d findings=%+v", report.ScannedFiles, report.Findings)
}

func TestMemunsafeRadarImportStaticLeadAppendsWhenProvenanceChanges(t *testing.T) {
	root := t.TempDir()
	learning.SetDataRoot(filepath.Join(root, "learning"))
	t.Cleanup(func() { learning.SetDataRoot("data/learning") })
	finding := memunsafeRadarFinding{
		ID:                      "memunsafe-radar-applefoo-abcdef123456",
		ImagePath:               "/System/Library/Extensions/AppleFoo.kext/Contents/MacOS/AppleFoo",
		ImageSHA256:             strings.Repeat("a", 64),
		SampleSHA256:            strings.Repeat("b", 64),
		PatternKind:             "trusted-length-index",
		TrustedField:            "attacker-controlled count field",
		Sink:                    "bounded copy/read sink",
		MissingCheck:            "missing bounds cross-check tying count to decoded buffer length",
		BoundaryHypothesis:      "stock SIP-on kernel/IOKit userclient or device-served parser",
		Skill:                   "pac-dataonly-escalation",
		RewardCeilingUSD:        500000,
		RequiredRuntimeArtifact: "Gate-0 proof after RE anchoring in a distinct Apple victim",
	}
	base := memunsafeRadarReport{
		Unix:        1000,
		RuleVersion: memunsafeRadarRuleVersion,
		TargetBuild: "26A5416b",
	}
	imported, duplicates, ids, err := importMemunsafeRadarStaticLeads([]memunsafeRadarFinding{finding}, base)
	if err != nil {
		t.Fatalf("first import: %v", err)
	}
	if imported != 1 || duplicates != 0 || len(ids) != 1 {
		t.Fatalf("first import counts imported=%d duplicates=%d ids=%v", imported, duplicates, ids)
	}
	imported, duplicates, _, err = importMemunsafeRadarStaticLeads([]memunsafeRadarFinding{finding}, base)
	if err != nil {
		t.Fatalf("same-provenance import: %v", err)
	}
	if imported != 0 || duplicates != 1 {
		t.Fatalf("same-provenance import counts imported=%d duplicates=%d", imported, duplicates)
	}

	newer := base
	newer.Unix = 1100
	newer.TargetBuild = "26A5425a"
	imported, duplicates, _, err = importMemunsafeRadarStaticLeads([]memunsafeRadarFinding{finding}, newer)
	if err != nil {
		t.Fatalf("new-provenance import: %v", err)
	}
	if imported != 1 || duplicates != 0 {
		t.Fatalf("new-provenance import counts imported=%d duplicates=%d", imported, duplicates)
	}
	got, ok := learning.StaticLeadByID("static-lead:" + finding.ID)
	if !ok {
		t.Fatal("latest static lead missing")
	}
	if got.TargetBuild != "26A5425a" || got.Unix != 1100 {
		t.Fatalf("latest static lead preserved stale provenance: %+v", got)
	}
	body, err := os.ReadFile(learning.StaticLeadFile())
	if err != nil {
		t.Fatal(err)
	}
	if rows := strings.Count(strings.TrimSpace(string(body)), "\n") + 1; rows != 2 {
		t.Fatalf("static lead ledger rows=%d, want 2; body=%s", rows, string(body))
	}
}

func TestYieldNextFromMemunsafeRadarRefreshFreshness(t *testing.T) {
	root := t.TempDir()
	learning.SetDataRoot(filepath.Join(root, "learning"))
	t.Cleanup(func() { learning.SetDataRoot("data/learning") })
	artifact := filepath.Join(root, "intel", "memunsafe_radar_latest.json")
	t.Setenv("APPLEWORM_MEMUNSAFE_RADAR_ARTIFACT", artifact)
	t.Setenv("APPLEWORM_MEMUNSAFE_RADAR_STALE_HOURS", "24")

	if got := yieldNextFromMemunsafeRadar(yieldNextOptions{Autonomous: false, MinReward: 1}); len(got) != 0 {
		t.Fatalf("manual yield got %d rows, want 0", len(got))
	}
	missing := yieldNextFromMemunsafeRadar(yieldNextOptions{Autonomous: true, MinReward: 1})
	if len(missing) != 1 {
		t.Fatalf("missing artifact yield got %d rows, want 1", len(missing))
	}
	if missing[0].Kind != memunsafeRadarKind || !strings.Contains(missing[0].NextCommand, "memunsafe-radar scan") || !strings.Contains(missing[0].NextCommand, "-import-static") {
		t.Fatalf("unexpected refresh item: %+v", missing[0])
	}
	assertFeedbackActionCommandHasLoopBounds(t, missing[0].NextCommand)
	if !strings.Contains(missing[0].NextCommand, "-memory-write './bin/appleworm-mem observe ") {
		t.Fatalf("refresh command must record a typed observe-command memory write, got %s", missing[0].NextCommand)
	}
	for _, want := range []string{"-class memory-safety-codec", "-method local-string-scan", "-location memunsafe-radar:refresh"} {
		if !strings.Contains(missing[0].NextCommand, want) {
			t.Fatalf("refresh command memory-write missing coverage field %q: %s", want, missing[0].NextCommand)
		}
	}
	if strings.Contains(missing[0].NextCommand, "-memory-write 'memunsafe radar refresh completed") {
		t.Fatalf("refresh command must not record prose-only memory_write, got %s", missing[0].NextCommand)
	}
	if out, err := exec.Command("zsh", "-n", "-c", missing[0].NextCommand).CombinedOutput(); err != nil {
		t.Fatalf("refresh command must be zsh-parseable: %v\n%s\n%s", err, string(out), missing[0].NextCommand)
	}
	if missing[0].Priority < 130 {
		t.Fatalf("refresh priority=%d, want front-window autonomous visibility", missing[0].Priority)
	}

	if err := os.MkdirAll(filepath.Dir(artifact), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := writeMemunsafeRadarReport(artifact, memunsafeRadarReport{
		TargetBuild: memunsafeRadarTargetBuild(),
		Findings:    []memunsafeRadarFinding{},
	}); err != nil {
		t.Fatal(err)
	}
	if got := yieldNextFromMemunsafeRadar(yieldNextOptions{Autonomous: true, MinReward: 1}); len(got) != 0 {
		t.Fatalf("fresh artifact yield got %d rows, want 0", len(got))
	}
	old := time.Now().Add(-25 * time.Hour)
	if err := os.Chtimes(artifact, old, old); err != nil {
		t.Fatal(err)
	}
	stale := yieldNextFromMemunsafeRadar(yieldNextOptions{Autonomous: true, MinReward: 1})
	if len(stale) != 1 {
		t.Fatalf("stale artifact yield got %d rows, want 1", len(stale))
	}
	if !strings.Contains(stale[0].Why, "artifact stale") {
		t.Fatalf("stale reason missing: %q", stale[0].Why)
	}
}

func TestMemunsafeRadarRefreshDueRequiresCurrentBuildProvenance(t *testing.T) {
	root := t.TempDir()
	artifact := filepath.Join(root, "intel", "memunsafe_radar_latest.json")
	now := time.Now()
	staleAfter := 24 * time.Hour

	if err := writeMemunsafeRadarReport(artifact, memunsafeRadarReport{
		TargetBuild: "26A434",
		Findings:    []memunsafeRadarFinding{},
	}); err != nil {
		t.Fatal(err)
	}
	due, reason := memunsafeRadarRefreshDueForBuild(artifact, now, staleAfter, "26A434")
	if due {
		t.Fatalf("current-build artifact unexpectedly due: %s", reason)
	}

	if err := writeMemunsafeRadarReport(artifact, memunsafeRadarReport{
		TargetBuild: "26A428",
		Findings:    []memunsafeRadarFinding{},
	}); err != nil {
		t.Fatal(err)
	}
	due, reason = memunsafeRadarRefreshDueForBuild(artifact, now, staleAfter, "26A434")
	if !due || !strings.Contains(reason, "target_build mismatch") {
		t.Fatalf("build-mismatched artifact due=%v reason=%q, want target_build mismatch", due, reason)
	}

	if err := writeMemunsafeRadarReport(artifact, memunsafeRadarReport{
		Findings: []memunsafeRadarFinding{},
	}); err != nil {
		t.Fatal(err)
	}
	due, reason = memunsafeRadarRefreshDueForBuild(artifact, now, staleAfter, "26A434")
	if !due || !strings.Contains(reason, "missing target_build") {
		t.Fatalf("missing-build artifact due=%v reason=%q, want missing target_build", due, reason)
	}
}

func writeMemunsafeRadarFixture(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
}

func TestMemunsafeRadarPatternKindStateOverrideNeedsEvidence(t *testing.T) {
	sink := memunsafeRadarSignalHit{ID: "alloc"}
	one := memunsafeRadarSignalHit{ID: "privacy", Matched: []string{"sandbox"}}
	two := memunsafeRadarSignalHit{ID: "privacy", Matched: []string{"sandbox", "entitlement"}}
	xpc := memunsafeRadarSignalHit{ID: "xpc"}
	if got := memunsafeRadarPatternKind(xpc, sink, memunsafeRadarSignalHit{}, one); got != "overflow-or-allocation-size-guard" {
		t.Fatalf("single incidental state string must fall through to sink, got %q", got)
	}
	if got := memunsafeRadarPatternKind(memunsafeRadarSignalHit{ID: "network"}, sink, memunsafeRadarSignalHit{}, two); got != "overflow-or-allocation-size-guard" {
		t.Fatalf("non-webkit/xpc boundary must fall through, got %q", got)
	}
	if got := memunsafeRadarPatternKind(xpc, sink, memunsafeRadarSignalHit{}, two); got != "authorization-state-confusion" {
		t.Fatalf("2 strings on xpc must keep authorization-state-confusion, got %q", got)
	}
}
