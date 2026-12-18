package variantdiff

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestFilterRemovedFunctionDataStarts(t *testing.T) {
	image := coreMediaImage
	old := []IPSWFunctionFingerprint{
		{Image: image, Symbol: "sub_1000", FingerprintSource: "function-start-size"},
		{Image: image, Symbol: "sub_2000", FingerprintSource: "function-start-size"},
		{Image: image, Symbol: "sub_3000", FingerprintSource: "function-start-size"},
		{Image: image, Symbol: "_parseReal", FingerprintSource: "symbol-size"},
	}
	newFns := []IPSWFunctionFingerprint{{Image: image, Symbol: "_survivor"}}
	got := filterRemovedFunctionDataStarts(old, newFns, func(fn IPSWFunctionFingerprint) (string, error) {
		switch fn.Symbol {
		case "sub_1000":
			return "0x1000:  0c 00 00 00   udf #0xc\n0x1004:  cc ff ff ff   .long 0xffffffcc", nil
		case "sub_2000":
			return "0x2000:  0c 00 00 00   udf #0xc\n0x2004:  c0 03 5f d6   ret", nil
		case "sub_3000":
			return "", errors.New("disassembler unavailable")
		}
		t.Fatalf("named function should not need disassembly: %s", fn.Symbol)
		return "", nil
	})
	if len(got) != 3 || got[0].Symbol != "sub_2000" || got[1].Symbol != "sub_3000" || got[2].Symbol != "_parseReal" {
		t.Fatalf("only positively decoded data body should be dropped: %#v", got)
	}
}

func TestFilterRemovedFunctionDataStartsDropsThreeByteUDFTable(t *testing.T) {
	image := "/System/Library/PrivateFrameworks/iCloudDriveCore.framework/iCloudDriveCore"
	old := []IPSWFunctionFingerprint{
		{Image: image, Symbol: "sub_255237d7c", Address: "0x255237d7c", FingerprintSource: "function-start-size"},
	}
	newFns := []IPSWFunctionFingerprint{{Image: image, Symbol: "_survivor"}}
	disasm := strings.Join([]string{
		"0x255237d7c: 05 00 00 #0x5a0",
		"0x255237d80: 00 00 00 #0xc",
		"0x255237de8: 02 00 00 udf #0x28c",
		"0x255237dec: 48 04 00 00 udf #0x448",
		"0x255237df0: 24 04 00 00 udf #0x424",
	}, "\n")
	got := filterRemovedFunctionDataStarts(old, newFns, func(fn IPSWFunctionFingerprint) (string, error) {
		if fn.Symbol != "sub_255237d7c" {
			t.Fatalf("unexpected disassembly request: %s", fn.Symbol)
		}
		return disasm, nil
	})
	if len(got) != 0 {
		t.Fatalf("iCloudDriveCore data/jump-table body must not seed removed-function lead: %#v", got)
	}
}

const coreMediaImage = "/System/Library/Frameworks/CoreMedia.framework/CoreMedia"

func TestRemovedFunctionSignatureChangeSurvives(t *testing.T) {
	image := "/System/Library/Frameworks/WebKit.framework/WebKit"
	old := []IPSWFunctionFingerprint{{Image: image, Symbol: "__ZN6WebKit21NetworkStorageManager9getRecordERKN7WebCore14IDBRequestDataE", Size: 256}}
	newFns := []IPSWFunctionFingerprint{{Image: image, Symbol: "__ZN6WebKit21NetworkStorageManager9getRecordERN3IPC10ConnectionERKN7WebCore14IDBRequestDataE", Size: 280}}
	input := applyIPSWLeadDefaults(IPSWCrossVersionDiffInput{OldBuild: "old", NewBuild: "new", TargetImages: []string{image}})
	if got := buildRemovedFunctionLeads(old, newFns, input); len(got) != 0 {
		t.Fatalf("re-mangled surviving method must not be removed: %#v", got)
	}
	old[0].Symbol = "__ZN6WebKit21NetworkStorageManager11decodeThingERKN7WebCore14IDBRequestDataE"
	if got := buildRemovedFunctionLeads(old, newFns, input); len(got) != 1 {
		t.Fatalf("distinct deleted method must remain visible: %#v", got)
	}
}

func TestRemovedFunctionIPCWrapperSignatureChangeSurvives(t *testing.T) {
	image := "/System/Library/Frameworks/WebKit.framework/WebKit"
	oldSymbol := "__ZN3IPC13handleMessageIN8Messages21NetworkStorageManager9GetRecordENS_10ConnectionEN6WebKit21NetworkStorageManagerES6_FvRKN7WebCore14IDBRequestDataERKNS7_16IDBGetRecordDataEEEEvRT0_RNS_7DecoderEPT1_MT2_T3_"
	newSymbol := strings.Replace(strings.Replace(oldSymbol, "FvRKN", "FvRS4_RKN", 1), "S7_16IDBGetRecordData", "S8_16IDBGetRecordData", 1)
	old := []IPSWFunctionFingerprint{{Image: image, Symbol: oldSymbol, Size: 256}}
	newFns := []IPSWFunctionFingerprint{{Image: image, Symbol: newSymbol, Size: 280}}
	input := applyIPSWLeadDefaults(IPSWCrossVersionDiffInput{OldBuild: "old", NewBuild: "new", TargetImages: []string{image}})
	if got := buildRemovedFunctionLeads(old, newFns, input); len(got) != 0 {
		t.Fatalf("re-mangled IPC wrapper must not be removed: %#v", got)
	}
	if oldID, newID := removedFunctionIdentity(oldSymbol), removedFunctionIdentity(newSymbol); oldID == "" || oldID != newID {
		t.Fatalf("stable message identity lost: old=%q new=%q", oldID, newID)
	}
}

func TestRemovedFunctionDemangledIdentity(t *testing.T) {
	old := "WebKit::NetworkStorageManager::openCursor(IDBRequestData const&, IDBCursorInfo const&)"
	newSymbol := "WebKit::NetworkStorageManager::openCursor(IPC::Connection&, IDBRequestData const&, IDBCursorInfo const&)"
	if got, want := removedFunctionIdentity(old), removedFunctionIdentity(newSymbol); got == "" || got != want {
		t.Fatalf("demangled signature change identity: old=%q new=%q", got, want)
	}
}

func TestSurvivingSiblingSymbolsPrefersReceiver(t *testing.T) {
	removed := IPSWFunctionFingerprint{Symbol: "WebKit::NetworkStorageManager::decodeRecord(int)"}
	survivors := []IPSWFunctionFingerprint{
		{Symbol: "Alpha::Other::decodeRecord(int)"},
		{Symbol: "WebKit::NetworkStorageManager::decodeCount(int)"},
	}
	got := survivingSiblingSymbols(removed, survivors, nil, 1)
	if len(got) != 1 || got[0] != survivors[1].Symbol {
		t.Fatalf("same receiver should win the bounded sibling slot: %v", got)
	}
	// A missing receiver match must still admit a genuine parser-family sibling.
	got = survivingSiblingSymbols(removed, survivors[:1], nil, 1)
	if len(got) != 1 || got[0] != survivors[0].Symbol {
		t.Fatalf("fallback parser sibling lost: %v", got)
	}
}

// TestBuildRemovedFunctionLeadsSurfacesDeletedParserLeaf is the RED case for the
// old-minus-new lane. Apple fixed CVE-2026-64752 by DELETING the CoreMedia warp
// atom parser: on the 25G76 -> 26A428 pair `_parseWarpAtom`,
// `_parseWarpInformationAtom`, and the `parseWarpAtom.atomDispatch` sub-atom
// table are old-only symbols while the sibling
// `_parseEquirectangularProjectionBox` survives. A differ that enumerates only
// the NEW side forms no pair for a deleted leaf and reports the pair clean.
func TestBuildRemovedFunctionLeadsSurfacesDeletedParserLeaf(t *testing.T) {
	oldFns := []IPSWFunctionFingerprint{
		{Image: coreMediaImage, Symbol: "_parseWarpAtom", Address: "0x18cf7d4b8", Size: 1200, BytesSHA256: "old-warp"},
		{Image: coreMediaImage, Symbol: "parseWarpAtom.atomDispatch", Address: "0x18cf7e000", Size: 64, BytesSHA256: "old-warp-table"},
		{Image: coreMediaImage, Symbol: "_parseWarpAtom.cold.1", Address: "0x18cf7e100", Size: 16, BytesSHA256: "old-outline"},
		{Image: coreMediaImage, Symbol: "_OBJC_CLASS_$_CMWarp", Address: "0x18cf7e200", Size: 8, BytesSHA256: "old-objc"},
		{Image: coreMediaImage, Symbol: "_parseEquirectangularProjectionBox", Address: "0x18cf7f000", Size: 800, BytesSHA256: "survivor"},
	}
	newFns := []IPSWFunctionFingerprint{
		{Image: coreMediaImage, Symbol: "_parseEquirectangularProjectionBox", Address: "0x18d001000", Size: 800, BytesSHA256: "survivor"},
	}

	leads := BuildIPSWCrossVersionLeads(oldFns, newFns, IPSWCrossVersionDiffInput{
		OldVersion:       "26.6.1",
		OldBuild:         "25G76",
		NewVersion:       "27.0",
		NewBuild:         "26A428",
		TargetImages:     []string{coreMediaImage},
		SecurityKeywords: []string{"parse", "video"},
		MaxLeads:         20,
	})

	removed := make([]LeadRef, 0, len(leads))
	for _, lead := range leads {
		if lead.LeadType == removedFunctionLeadType {
			removed = append(removed, lead)
		}
	}
	if len(removed) != 1 {
		t.Fatalf("expected exactly one removed-code lead for the deleted parser leaf, got %d: %#v", len(removed), removed)
	}
	lead := removed[0]
	if lead.TargetFunction != "_parseWarpAtom" || lead.ChangedFunction != "_parseWarpAtom" {
		t.Fatalf("removed-code lead must name the deleted leaf, got target=%q changed=%q", lead.TargetFunction, lead.ChangedFunction)
	}
	if lead.TargetBinary != coreMediaImage {
		t.Fatalf("removed-code lead must name the surviving image, got %q", lead.TargetBinary)
	}
	if !hasTag(lead.Tags, removedFunctionTag) {
		t.Fatalf("removed-code lead must carry the %q tag, got %v", removedFunctionTag, lead.Tags)
	}
	if lead.Metadata["removed_symbol"] != "_parseWarpAtom" {
		t.Fatalf("removed_symbol metadata must name the deleted leaf, got %#v", lead.Metadata)
	}
	if lead.Metadata["old_address"] != "0x18cf7d4b8" {
		t.Fatalf("removed-code lead must keep the N-1 address for disassembly, got %#v", lead.Metadata)
	}
	if got := lead.Metadata["removed_companion_symbols"]; !strings.Contains(got, "parseWarpAtom.atomDispatch") {
		t.Fatalf("the companion dispatch table must be attributed to the leaf, got %q", got)
	}
	if !hasTag(lead.Tags, "removed-dispatch-table") {
		t.Fatalf("a removed leaf plus its removed dispatch table is the top shape and must be tagged, got %v", lead.Tags)
	}
	for _, l := range removed {
		for _, noise := range []string{".cold.1", "_OBJC_CLASS_$_"} {
			if strings.Contains(l.TargetFunction, noise) {
				t.Fatalf("compiler outline / ObjC metadata symbol must never seed a removed-code lead: %q", l.TargetFunction)
			}
		}
	}
}

// TestBuildRemovedFunctionLeadsIgnoresUnchangedAndRemovedImages is the
// opposite-edge case: a pair where nothing was deleted must emit zero
// removed-code leads, and a whole image that disappeared is a different fact
// (removed surface) that must not flood the lane with every symbol it carried.
func TestBuildRemovedFunctionLeadsIgnoresUnchangedAndRemovedImages(t *testing.T) {
	survivors := []IPSWFunctionFingerprint{
		{Image: coreMediaImage, Symbol: "_parseEquirectangularProjectionBox", Address: "0x1000", Size: 800, BytesSHA256: "same"},
		{Image: coreMediaImage, Symbol: "_parseWarpAtom", Address: "0x2000", Size: 1200, BytesSHA256: "same-warp"},
	}
	input := IPSWCrossVersionDiffInput{
		OldVersion: "26.6.1", NewVersion: "27.0",
		TargetImages: []string{coreMediaImage}, SecurityKeywords: []string{"parse"}, MaxLeads: 20,
	}
	if got := buildRemovedFunctionLeads(survivors, survivors, applyIPSWLeadDefaults(input)); len(got) != 0 {
		t.Fatalf("an unchanged pair must emit zero removed-code leads, got %#v", got)
	}

	// Whole-image removal: every symbol of the dropped dylib is old-only.
	droppedImage := "/System/Library/PrivateFrameworks/Gone.framework/Gone"
	oldFns := append([]IPSWFunctionFingerprint(nil), survivors...)
	oldFns = append(oldFns,
		IPSWFunctionFingerprint{Image: droppedImage, Symbol: "_parseGoneThing", Address: "0x9000", Size: 100, BytesSHA256: "gone-a"},
		IPSWFunctionFingerprint{Image: droppedImage, Symbol: "_decodeGoneThing", Address: "0x9100", Size: 100, BytesSHA256: "gone-b"},
	)
	got := buildRemovedFunctionLeads(oldFns, survivors, applyIPSWLeadDefaults(input))
	for _, lead := range got {
		if lead.TargetBinary == droppedImage {
			t.Fatalf("a whole removed image must not seed per-symbol removed-code leads, got %#v", lead)
		}
	}
	if len(got) != 0 {
		t.Fatalf("expected no removed-code leads when only a whole image disappeared, got %#v", got)
	}
}

// TestRemovedFunctionLeadsDoNotStarveChangedFunctionLane pins the budget
// contract: the removed-code lane is bounded by its own reserve so a noisy
// changed-function pair still wins the majority of the lead budget, and the
// changed-function lane is never displaced by removals.
func TestRemovedFunctionLeadsDoNotStarveChangedFunctionLane(t *testing.T) {
	image := coreMediaImage
	var oldFns, newFns []IPSWFunctionFingerprint
	// 40 changed functions.
	for i := 0; i < 40; i++ {
		sym := "_parseChanged" + string(rune('A'+i%26)) + string(rune('a'+i/26))
		oldFns = append(oldFns, IPSWFunctionFingerprint{Image: image, Symbol: sym, Address: "0x1000", Size: 100, BytesSHA256: "old-" + sym})
		newFns = append(newFns, IPSWFunctionFingerprint{Image: image, Symbol: sym, Address: "0x1000", Size: 180, BytesSHA256: "new-" + sym})
	}
	// 40 removed functions on the same (surviving) image.
	for i := 0; i < 40; i++ {
		sym := "_parseRemoved" + string(rune('A'+i%26)) + string(rune('a'+i/26))
		oldFns = append(oldFns, IPSWFunctionFingerprint{Image: image, Symbol: sym, Address: "0x5000", Size: 100, BytesSHA256: "old-" + sym})
	}
	input := applyIPSWLeadDefaults(IPSWCrossVersionDiffInput{
		OldVersion: "26.6.1", NewVersion: "27.0",
		TargetImages: []string{image}, SecurityKeywords: []string{"parse"}, MaxLeads: 20,
	})
	leads, _, _ := buildIPSWCrossVersionLeadCandidates(oldFns, newFns, input)
	var changed, removed int
	for _, lead := range leads {
		switch lead.LeadType {
		case "patched_function":
			changed++
		case removedFunctionLeadType:
			removed++
		}
	}
	if removed == 0 {
		t.Fatalf("the removed-code lane must get a reserved share of the budget, got 0 of %d leads", len(leads))
	}
	if removed > changed {
		t.Fatalf("the removed-code lane must not starve the changed-function lane: changed=%d removed=%d", changed, removed)
	}
}

// TestRemovedFunctionLeadSurvivesGuardRefinement pins the refinement contract: a
// removed leaf has no NEW-side body by construction, so the guard-refinement
// pass (which pairs old/new disassembly) must pass removed-code leads through
// instead of dropping them for want of a change context. Both refinement exits
// are covered: the contexts-empty early return AND the main per-lead loop.
func TestRemovedFunctionLeadSurvivesGuardRefinement(t *testing.T) {
	change := ipswFunctionChange{
		Old:  IPSWFunctionFingerprint{Image: coreMediaImage, Symbol: "_parseSurvivor", Address: "0x100", Size: 100, BytesSHA256: "old"},
		New:  IPSWFunctionFingerprint{Image: coreMediaImage, Symbol: "_parseSurvivor", Address: "0x100", Size: 160, BytesSHA256: "new"},
		Rank: 0.8,
		Tags: []string{"ipsw", "parse"},
	}
	removedLead := removedFunctionLead(removedFunctionCandidate{
		Function: IPSWFunctionFingerprint{Image: coreMediaImage, Symbol: "_parseWarpAtom", Address: "0x18cf7d4b8", Size: 1200, BytesSHA256: "old-warp"},
		Rank:     0.9,
		Tags:     []string{"ipsw", "cross-version", removedFunctionTag},
	}, applyIPSWLeadDefaults(IPSWCrossVersionDiffInput{OldVersion: "26.6.1", NewVersion: "27.0"}))
	changedLead := changedIPSWLead(change, IPSWCrossVersionDiffInput{OldVersion: "26.6.1", NewVersion: "27.0"})

	cases := []struct {
		name        string
		disassemble func(string, IPSWFunctionFingerprint) (string, error)
	}{
		{
			// Identical old/new bodies produce no guard context at all: the
			// contexts-empty early return must still carry the removed-code lead.
			name: "contexts-empty",
			disassemble: func(_ string, _ IPSWFunctionFingerprint) (string, error) {
				return "0x100: ldr x0, [x1]\n0x104: ret", nil
			},
		},
		{
			// A real added bounds guard on the changed function builds a context,
			// so refinement walks its main per-lead loop. That loop keys on
			// functionKey(image, changed_function) and drops anything it cannot
			// find; the removed-code lead has no NEW-side body to key on.
			name: "main-loop",
			disassemble: func(label string, _ IPSWFunctionFingerprint) (string, error) {
				if label == "new" {
					return "0x100: ldr w9, [x1, #0x8]\n0x104: cmp w9, w10\n0x108: b.hi 0x200\n0x10c: ldr x0, [x1, w9, lsl #3]\n0x110: ret\n0x200: mov x0, #0\n0x204: ret", nil
				}
				return "0x100: ldr w9, [x1, #0x8]\n0x104: ldr x0, [x1, w9, lsl #3]\n0x108: ret", nil
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			refined, deliberate := refineIPSWCrossVersionLeadsWithDisassembly(
				[]LeadRef{removedLead, changedLead}, []ipswFunctionChange{change}, nil, tc.disassemble)
			if !deliberate {
				t.Fatal("refinement should have run deliberately")
			}
			var sawRemoved bool
			for _, lead := range refined {
				if lead.LeadType == removedFunctionLeadType {
					sawRemoved = true
				}
			}
			if !sawRemoved {
				t.Fatalf("a removed-code lead must survive guard refinement, got %#v", refined)
			}
		})
	}
}

// TestRemovedFunctionLeadKeepsRankThroughUnavailableRefinement is the
// opposite-edge case for the rank cap: the degraded byte-hash fallback caps
// patched_function/unpatched_sibling at unrefinedIPSWFunctionLeadRankCap because
// disassembly could have refined them. Removed-code leads are not refinable by
// construction, so capping them would bury the whole class below noise.
func TestRemovedFunctionLeadKeepsRankThroughUnavailableRefinement(t *testing.T) {
	input := applyIPSWLeadDefaults(IPSWCrossVersionDiffInput{OldVersion: "26.6.1", NewVersion: "27.0"})
	removedLead := removedFunctionLead(removedFunctionCandidate{
		Function: IPSWFunctionFingerprint{Image: coreMediaImage, Symbol: "_parseWarpAtom", Address: "0x18cf7d4b8", Size: 1200, BytesSHA256: "old-warp"},
		Rank:     0.9,
		Tags:     []string{"ipsw", "cross-version", removedFunctionTag},
	}, input)
	changedLead := changedIPSWLead(ipswFunctionChange{
		Old:  IPSWFunctionFingerprint{Image: coreMediaImage, Symbol: "_parseSurvivor", Address: "0x100", Size: 100, BytesSHA256: "old"},
		New:  IPSWFunctionFingerprint{Image: coreMediaImage, Symbol: "_parseSurvivor", Address: "0x100", Size: 160, BytesSHA256: "new"},
		Rank: 0.9,
	}, input)

	marked := markUnavailableIPSWGuardRefinement([]LeadRef{removedLead, changedLead})
	for _, lead := range marked {
		switch lead.LeadType {
		case removedFunctionLeadType:
			if lead.Rank != 0.9 {
				t.Fatalf("removed-code rank must survive the unavailable-refinement cap, got %v", lead.Rank)
			}
			if lead.Metadata["guard_refinement"] != "not-applicable" {
				t.Fatalf("removed-code guard_refinement must stay not-applicable, got %#v", lead.Metadata)
			}
		case "patched_function":
			if lead.Rank > unrefinedIPSWFunctionLeadRankCap {
				t.Fatalf("changed-function rank cap must still apply, got %v", lead.Rank)
			}
		}
	}
}

func TestRemovedFunctionSymbolIsNoise(t *testing.T) {
	noise := []string{
		"", "   ", "_parseWarpAtom.cold.1", "_parseWarpAtom.cold",
		"_OBJC_CLASS_$_CMWarp", "_OBJC_IVAR_$_CMWarp._x", "__OBJC_LABEL_PROTOCOL_$_X",
		"___parseWarp_block_invoke", "_MergedGlobals.7", "_swift_once.onceToken",
		"_CMWarpRegistry.once", "_Foo.typeID",
	}
	for _, sym := range noise {
		if !removedFunctionSymbolIsNoise(sym) {
			t.Fatalf("%q must be filtered as removed-code noise", sym)
		}
	}
	real := []string{
		"_parseWarpAtom", "parseWarpAtom.atomDispatch", "_objc_release",
		"_CMVideoFormatDescriptionCreate", "__ZN6WebKit7decodeEv",
	}
	for _, sym := range real {
		if removedFunctionSymbolIsNoise(sym) {
			t.Fatalf("%q is a real removed leaf and must NOT be filtered", sym)
		}
	}
}

// TestStagedDyldCacheSymlinkEscapeRejectsHostMutableBytes pins the staged-cache
// provenance gate. A build-labeled staging directory whose members symlink out
// to the live host cache serves whatever build the host currently runs, so
// admitting it diffs the new build against itself and returns a clean verdict.
// Observed on the runtime host: work/variant-diff/new/26A5388g__MacOS carried 38
// symlinks into /System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld/ with
// NO provenance sidecar, while some subcaches were real 26A5388g extractions —
// a mixed-build cache.
func TestStagedDyldCacheSymlinkEscapeRejectsHostMutableBytes(t *testing.T) {
	root := t.TempDir()
	staged := filepath.Join(root, "new", "26A5388g__MacOS")
	if err := os.MkdirAll(staged, 0o750); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(t.TempDir(), "host")
	if err := os.MkdirAll(outside, 0o750); err != nil {
		t.Fatal(err)
	}
	cache := filepath.Join(staged, "dyld_shared_cache_arm64e")
	writeCacheFile := func(path string) {
		if err := os.WriteFile(path, []byte("cache"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	writeCacheFile(cache)
	writeCacheFile(filepath.Join(staged, "dyld_shared_cache_arm64e.01"))
	writeCacheFile(filepath.Join(staged, "dyld_shared_cache_arm64e.03"))
	// Opposite edge FIRST: an all-real staged set, and a symlink that stays
	// INSIDE the staging root, must both stay admissible.
	if member, _, escapes := stagedDyldCacheSymlinkEscape(cache, root); escapes {
		t.Fatalf("an all-real staged cache set must be admissible, got escape on %q", member)
	}
	writeCacheFile(filepath.Join(root, "shared.05"))
	if err := os.Symlink(filepath.Join(root, "shared.05"), filepath.Join(staged, "dyld_shared_cache_arm64e.05")); err != nil {
		t.Fatal(err)
	}
	if member, target, escapes := stagedDyldCacheSymlinkEscape(cache, root); escapes {
		t.Fatalf("a symlink inside the staging root must stay admissible, got %q -> %q", member, target)
	}
	// Unrelated files in the same directory must not be inspected.
	if err := os.Symlink(filepath.Join(outside, "irrelevant"), filepath.Join(staged, "notes.txt")); err != nil {
		t.Fatal(err)
	}
	if member, _, escapes := stagedDyldCacheSymlinkEscape(cache, root); escapes {
		t.Fatalf("a non-cache sibling symlink must not gate admission, got %q", member)
	}

	// RED: a single escaping SUBCACHE poisons the whole set (the observed
	// mixed-build shape), even though the main file is real.
	hostSub := filepath.Join(outside, "dyld_shared_cache_arm64e.02")
	writeCacheFile(hostSub)
	if err := os.Symlink(hostSub, filepath.Join(staged, "dyld_shared_cache_arm64e.02")); err != nil {
		t.Fatal(err)
	}
	member, target, escapes := stagedDyldCacheSymlinkEscape(cache, root)
	if !escapes {
		t.Fatal("an escaping subcache symlink must make the staged set inadmissible")
	}
	if filepath.Base(member) != "dyld_shared_cache_arm64e.02" {
		t.Fatalf("the gate must name the escaping member, got %q", member)
	}
	wantTarget, err := filepath.EvalSymlinks(hostSub)
	if err != nil {
		t.Fatal(err)
	}
	if target != wantTarget {
		t.Fatalf("the gate must name the escape target, got %q want %q", target, wantTarget)
	}

	// A dangling symlink has undefined bytes and is inadmissible too.
	dangling := filepath.Join(staged, "dyld_shared_cache_arm64e.04")
	if err := os.Symlink(filepath.Join(outside, "gone"), dangling); err != nil {
		t.Fatal(err)
	}
	if _, _, escapes := stagedDyldCacheSymlinkEscape(cache, root); !escapes {
		t.Fatal("a dangling staged member must be inadmissible")
	}

	// An empty staging root disables the gate rather than rejecting everything.
	if _, _, escapes := stagedDyldCacheSymlinkEscape(cache, ""); escapes {
		t.Fatal("an empty staging root must not reject a cache")
	}
}

const webKitImage = "/System/Library/Frameworks/WebKit.framework/Versions/A/WebKit"

// mangled IPC::handleMessage<Messages::WebPage::ChangeFontAttributes, WebKit::WebPage, ...>
const handleMessageChangeFontAttributes = "__ZN3IPC13handleMessageIN8Messages7WebPage20ChangeFontAttributesEN6WebKit7WebPageEMS3_FvOS2_EEEvR7DecoderPT0_MT1_FvT_E"

// TestIsLocalIPCHandleMessageCodegenFunction is the matcher RED/GREEN pair.
func TestIsLocalIPCHandleMessageCodegenFunction(t *testing.T) {
	positives := []string{
		handleMessageChangeFontAttributes,
		"IPC::handleMessage<Messages::WebPage::ChangeFontAttributes>(IPC::Decoder&)",
		"IPC::handleMessageAsync<Messages::NetworkProcess::Foo>(IPC::Decoder&)",
	}
	for _, s := range positives {
		if !IsLocalIPCHandleMessageCodegenFunction(s) {
			t.Fatalf("handleMessage dispatch wrapper must be classified as codegen glue: %s", s)
		}
	}
	negatives := []string{
		"__ZN3IPC13ArgumentCoderIN6WebKit26WebsiteDataStoreParametersEE6decodeERNS_7DecoderE",
		"_WebPage__changeFontAttributes",
		"__ZN3IPC10Connection11cancelReplyIN8Messages12WebPageProxy19ModelElementIsMutedEE",
		"",
	}
	for _, s := range negatives {
		if IsLocalIPCHandleMessageCodegenFunction(s) {
			t.Fatalf("non-wrapper symbol must not be classified as handleMessage codegen: %s", s)
		}
	}
}

// TestIPCHandleMessageTypeExtractsFirstTemplateArg proves the message name (first template
// arg) is recovered from both mangled and demangled forms, not a trailing object/fn type.
func TestIPCHandleMessageTypeExtractsFirstTemplateArg(t *testing.T) {
	cases := map[string]string{
		handleMessageChangeFontAttributes: "changefontattributes",
		"IPC::handleMessage<Messages::WebPage::ChangeFontAttributes, WebKit::WebPage, void (WebKit::WebPage::*)(WebCore::FontAttributeChanges&&)>": "changefontattributes",
		"IPC::handleMessageAsync<Messages::NetworkProcess::RegisterBlobURLHandle>":                                                                 "registerbloburlhandle",
	}
	for sym, want := range cases {
		if got := ipcHandleMessageType(sym); got != want {
			t.Fatalf("ipcHandleMessageType(%q)=%q want %q", sym, got, want)
		}
	}
}

// TestRemovedFunctionDropsHandleMessageCodegenPhantom is the GREEN case: a vanished
// handleMessage<T> dispatch wrapper is pure glue and must not surface as a removed-code
// lead, while a genuinely deleted non-wrapper leaf on the same image still does.
func TestRemovedFunctionDropsHandleMessageCodegenPhantom(t *testing.T) {
	oldFns := []IPSWFunctionFingerprint{
		{Image: webKitImage, Symbol: handleMessageChangeFontAttributes, Address: "0x19e9c5d98", Size: 416, BytesSHA256: "old-wrapper"},
		{Image: webKitImage, Symbol: "_parseBlobURLRegistration", Address: "0x19e4ad81c", Size: 640, BytesSHA256: "old-real-leaf"},
		{Image: webKitImage, Symbol: "_survivorParser", Address: "0x19f44d084", Size: 800, BytesSHA256: "survivor"},
	}
	newFns := []IPSWFunctionFingerprint{
		{Image: webKitImage, Symbol: "_survivorParser", Address: "0x1a0000000", Size: 800, BytesSHA256: "survivor"},
	}
	leads := BuildIPSWCrossVersionLeads(oldFns, newFns, IPSWCrossVersionDiffInput{
		OldVersion: "26.5", OldBuild: "23F77", NewVersion: "26.5.2", NewBuild: "23F84",
		TargetImages: []string{webKitImage}, SecurityKeywords: []string{"parse", "blob"}, MaxLeads: 20,
	})
	sawWrapper := false
	sawReal := false
	for _, lead := range leads {
		if lead.LeadType != removedFunctionLeadType {
			continue
		}
		if lead.Metadata["removed_symbol"] == handleMessageChangeFontAttributes {
			sawWrapper = true
		}
		if lead.Metadata["removed_symbol"] == "_parseBlobURLRegistration" {
			sawReal = true
		}
	}
	if sawWrapper {
		t.Fatalf("handleMessage<T> dispatch wrapper must not surface as a removed-code lead")
	}
	if !sawReal {
		t.Fatalf("genuinely deleted non-wrapper leaf must still surface as a removed-code lead")
	}
}

// TestRemovedFunctionKeepsHandleMessageWhenMessageCoVanishes is the RED case: when the
// message's ArgumentCoder<T>::decode leaf also vanished (a genuine full-message removal),
// the wrapper row is preserved rather than silently suppressed.
func TestRemovedFunctionKeepsHandleMessageWhenMessageCoVanishes(t *testing.T) {
	oldFns := []IPSWFunctionFingerprint{
		{Image: webKitImage, Symbol: handleMessageChangeFontAttributes, Address: "0x19e9c5d98", Size: 416, BytesSHA256: "old-wrapper"},
		{Image: webKitImage, Symbol: "__ZN3IPC13ArgumentCoderIN8Messages7WebPage20ChangeFontAttributesEE6decodeERNS_7DecoderE", Address: "0x19e4ad81c", Size: 512, BytesSHA256: "old-decode"},
		{Image: webKitImage, Symbol: "_survivorParser", Address: "0x19f44d084", Size: 800, BytesSHA256: "survivor"},
	}
	newFns := []IPSWFunctionFingerprint{
		{Image: webKitImage, Symbol: "_survivorParser", Address: "0x1a0000000", Size: 800, BytesSHA256: "survivor"},
	}
	leads := BuildIPSWCrossVersionLeads(oldFns, newFns, IPSWCrossVersionDiffInput{
		OldVersion: "26.5", OldBuild: "23F77", NewVersion: "26.5.2", NewBuild: "23F84",
		TargetImages: []string{webKitImage}, SecurityKeywords: []string{"font", "decode"}, MaxLeads: 20,
	})
	sawWrapper := false
	for _, lead := range leads {
		if lead.LeadType == removedFunctionLeadType && lead.Metadata["removed_symbol"] == handleMessageChangeFontAttributes {
			sawWrapper = true
		}
	}
	if !sawWrapper {
		t.Fatalf("wrapper must be preserved when its ArgumentCoder<T>::decode co-vanishes (genuine full-message removal)")
	}
}

// TestRemovedFunctionLTOSuffixPhantomSurvives pins the LTO/local-symbol
// disambiguation-ordinal survivor check: _ZL...E.17561 on the old side and
// _ZL...E.17575 on the new side are the same function renumbered by a beta->GM
// rebuild and must NOT seed a removed_function lead.
func TestRemovedFunctionLTOSuffixPhantomSurvives(t *testing.T) {
	image := "/System/Library/Frameworks/Security.framework/Security"
	base := "__ZL15getField_Issuer23P8__CFDataPK10__cssm_dataRS0_P11CssmOwnedDataE"
	oldFns := []IPSWFunctionFingerprint{{Image: image, Symbol: base + ".17561", Address: "0x1846511f4", Size: 120}}
	newFns := []IPSWFunctionFingerprint{{Image: image, Symbol: base + ".17575", Address: "0x1846588bc", Size: 120}}
	input := applyIPSWLeadDefaults(IPSWCrossVersionDiffInput{
		OldVersion: "27.0", OldBuild: "26A5425a",
		NewVersion: "27.0", NewBuild: "26A428",
		TargetImages: []string{image}, SecurityKeywords: []string{"cssm"}, MaxLeads: 20,
	})
	if got := buildRemovedFunctionLeads(oldFns, newFns, input); len(got) != 0 {
		t.Fatalf("LTO-renumbered local symbol must not be reported as removed: %#v", got)
	}
	// Sanity: a genuinely removed local symbol (no stripped-base survivor) still emits
	// a lead on a true cross-version pair (seed->GA gate must not apply here).
	crossVersion := applyIPSWLeadDefaults(IPSWCrossVersionDiffInput{
		OldVersion: "26.6.1", OldBuild: "25G76",
		NewVersion: "27.0", NewBuild: "26A428",
		TargetImages: []string{image}, SecurityKeywords: []string{"cssm"}, MaxLeads: 20,
	})
	oldFns = append(oldFns, IPSWFunctionFingerprint{Image: image, Symbol: "__ZL15removedForGood23P8__CFDataPK10__cssm_dataRS0_P11CssmOwnedDataE.99999", Address: "0x184659000", Size: 120})
	leads := buildRemovedFunctionLeads(oldFns, newFns, crossVersion)
	if len(leads) != 1 || leads[0].TargetFunction != "__ZL15removedForGood23P8__CFDataPK10__cssm_dataRS0_P11CssmOwnedDataE.99999" {
		t.Fatalf("genuinely removed local symbol must still be reported: %#v", leads)
	}
}

// TestRemovedFunctionUnnamedRelocationPhantomSuppressed pins the relocation
// gate for synthesized unnamed functions. When an image relocates in the NEW
// cache, every func_/sub_ symbol in it loses its identity and would otherwise
// be reported as removed. The gate a2s the old vaddr against the NEW cache and
// suppresses the lead when the address now belongs to a different image.
func TestRemovedFunctionUnnamedRelocationPhantomSuppressed(t *testing.T) {
	imageA := "/System/Library/PrivateFrameworks/AppStoreDaemon.framework/AppStoreDaemon"
	imageB := "/System/Library/PrivateFrameworks/AddressBook.framework/AddressBook"
	addr := "0x1b7e5b75c"
	oldFns := []IPSWFunctionFingerprint{
		{Image: imageA, Symbol: "func_1b7e5b75c", Address: addr, Size: 320, BytesSHA256: "old-unnamed"},
	}
	newFns := []IPSWFunctionFingerprint{
		// Image A survives but the unnamed function is gone (its vaddr moved).
		{Image: imageA, Symbol: "func_1b7fc3d9c", Address: "0x1b7fc3d9c", Size: 320, BytesSHA256: "new-unnamed"},
		// The OLD vaddr now resolves into image B in the NEW cache.
		{Image: imageB, Symbol: "-[ABActionAddSuggestedValue .cxx_destruct]+56", Address: addr, Size: 64, BytesSHA256: "new-occupant"},
	}
	input := applyIPSWLeadDefaults(IPSWCrossVersionDiffInput{
		OldVersion: "26.6.1", OldBuild: "25G76",
		NewVersion: "27.0", NewBuild: "26A428",
		TargetImages: []string{imageA, imageB}, SecurityKeywords: []string{"parse"}, MaxLeads: 20,
	})
	if got := buildRemovedFunctionLeads(oldFns, newFns, input); len(got) != 0 {
		t.Fatalf("relocated unnamed function must not seed a removed-code lead, got %#v", got)
	}
	// Sanity: if the OLD vaddr resolves to the SAME image, the lead is still
	// emitted because the function genuinely vanished from that image.
	newFnsSameImage := []IPSWFunctionFingerprint{
		{Image: imageA, Symbol: "_otherFunctionAtSameAddress", Address: addr, Size: 64, BytesSHA256: "new-occupant-same-image"},
	}
	if got := buildRemovedFunctionLeads(oldFns, newFnsSameImage, input); len(got) != 1 {
		t.Fatalf("genuinely removed unnamed function must still emit a lead, got %#v", got)
	}
}

// TestRemovedFunctionSameVersionSeedToGASkipped pins the provenance gate: a
// pre-GA seed -> GA pair for the SAME marketing version is development churn,
// not a shipped vulnerability, so the removed-code lane must be skipped entirely.
func TestRemovedFunctionSameVersionSeedToGASkipped(t *testing.T) {
	image := "/System/Library/Frameworks/Security.framework/Security"
	oldFns := []IPSWFunctionFingerprint{
		{Image: image, Symbol: "_parseSeedOnlyChurn", Address: "0x1000", Size: 256},
	}
	newFns := []IPSWFunctionFingerprint{
		{Image: image, Symbol: "_survivor", Address: "0x2000", Size: 256},
	}
	input := applyIPSWLeadDefaults(IPSWCrossVersionDiffInput{
		OldVersion: "27.0", OldBuild: "26A5425a",
		NewVersion: "27.0", NewBuild: "26A428",
		TargetImages: []string{image}, SecurityKeywords: []string{"parse"}, MaxLeads: 20,
	})
	if got := buildRemovedFunctionLeads(oldFns, newFns, input); len(got) != 0 {
		t.Fatalf("same-version seed->GA pair must not emit removed-code leads, got %#v", got)
	}
	// Sanity: a true cross-version GA pair must still emit the lead.
	input.OldVersion = "26.6.1"
	input.OldBuild = "25G76"
	input.NewVersion = "27.0"
	input.NewBuild = "26A428"
	if got := buildRemovedFunctionLeads(oldFns, newFns, input); len(got) != 1 {
		t.Fatalf("true cross-version GA pair must still emit removed-code leads, got %#v", got)
	}
}

// Source request 2026-10-08-removed-function-unnamed-intra-image-relocation:
// CoreImage shifted +0x48108 inside its own range, so the old vaddr of every
// unnamed body still resolved to CoreImage and each read as removed.
func TestRemovedFunctionUnnamedIntraImageShiftIsNotARemoval(t *testing.T) {
	image := "/System/Library/Frameworks/CoreImage.framework/Versions/A/CoreImage"
	const shift = 0x48108
	oldFns := []IPSWFunctionFingerprint{
		{Image: image, Symbol: "_CIParseAnchorBefore", Address: "0x18e7af000", Size: 128, BytesSHA256: "a"},
		{Image: image, Symbol: "sub_18e7af5a4", Address: "0x18e7af5a4", Size: 0x230, BytesSHA256: "old-body"},
		{Image: image, Symbol: "_CIParseAnchorAfter", Address: "0x18e7b0000", Size: 64, BytesSHA256: "b"},
	}
	newFns := []IPSWFunctionFingerprint{
		{Image: image, Symbol: "_CIParseAnchorBefore", Address: fmt.Sprintf("0x%x", 0x18e7af000+shift), Size: 128, BytesSHA256: "a2"},
		{Image: image, Symbol: "sub_18e7f76ac", Address: fmt.Sprintf("0x%x", 0x18e7af5a4+shift), Size: 0x230, BytesSHA256: "new-body-regalloc"},
		{Image: image, Symbol: "_CIParseAnchorAfter", Address: fmt.Sprintf("0x%x", 0x18e7b0000+shift), Size: 64, BytesSHA256: "b2"},
	}
	input := applyIPSWLeadDefaults(IPSWCrossVersionDiffInput{
		OldVersion: "26.6.1", OldBuild: "25G76", NewVersion: "27.0", NewBuild: "26A428",
		TargetImages: []string{image}, SecurityKeywords: []string{"parse"}, MaxLeads: 20,
	})
	if got := buildRemovedFunctionLeads(oldFns, newFns, input); len(got) != 0 {
		t.Fatalf("intra-image shifted unnamed body must not seed a removed-code lead, got %#v", got)
	}

	// Following-anchor slide: code inserted between the anchors shifts only what
	// follows; the preceding anchor's delta misses, the following anchor's hits.
	newFnsInsert := []IPSWFunctionFingerprint{
		newFns[0],
		{Image: image, Symbol: "sub_moved", Address: fmt.Sprintf("0x%x", 0x18e7af5a4+shift+0x40), Size: 0x230},
		{Image: image, Symbol: "_CIParseAnchorAfter", Address: fmt.Sprintf("0x%x", 0x18e7b0000+shift+0x40), Size: 64},
	}
	if got := buildRemovedFunctionLeads(oldFns, newFnsInsert, input); len(got) != 0 {
		t.Fatalf("following-anchor slide must also fold the relocation, got %#v", got)
	}
}

// Opposite edges: a truly deleted unnamed body must still emit, both when the
// predicted slot is empty and when it holds a DIFFERENT-size function.
func TestRemovedFunctionUnnamedTrulyDeletedStillEmitsUnderShift(t *testing.T) {
	image := "/System/Library/Frameworks/CoreImage.framework/Versions/A/CoreImage"
	const shift = 0x48108
	oldFns := []IPSWFunctionFingerprint{
		{Image: image, Symbol: "_CIParseAnchorBefore", Address: "0x18e7af000", Size: 128},
		{Image: image, Symbol: "sub_18e7af5a4", Address: "0x18e7af5a4", Size: 0x230},
	}
	input := applyIPSWLeadDefaults(IPSWCrossVersionDiffInput{
		OldVersion: "26.6.1", OldBuild: "25G76", NewVersion: "27.0", NewBuild: "26A428",
		TargetImages: []string{image}, SecurityKeywords: []string{"parse"}, MaxLeads: 20,
	})
	empty := []IPSWFunctionFingerprint{
		{Image: image, Symbol: "_CIParseAnchorBefore", Address: fmt.Sprintf("0x%x", 0x18e7af000+shift), Size: 128},
	}
	if got := buildRemovedFunctionLeads(oldFns, empty, input); len(got) != 1 {
		t.Fatalf("deleted unnamed body with empty predicted slot must emit, got %#v", got)
	}
	differentSize := append(append([]IPSWFunctionFingerprint{}, empty...),
		IPSWFunctionFingerprint{Image: image, Symbol: "sub_other", Address: fmt.Sprintf("0x%x", 0x18e7af5a4+shift), Size: 0x40})
	if got := buildRemovedFunctionLeads(oldFns, differentSize, input); len(got) != 1 {
		t.Fatalf("different-size occupant at predicted slot must not fold the removal, got %#v", got)
	}
}

// Source request variantdiff-removed-function-rebase-phantom.md (26A428 ->
// 26A434 PDFKit): a one-page (+0x1000) rebase moved only the tail of the image
// (28 of 319 named symbols), so slides are MIXED: anchors before the insertion
// keep slide 0, anchors after it carry +0x1000. Unnamed bodies in the shifted
// tail, including one whose preceding anchor is still unshifted, must fold;
// a truly deleted unnamed body in the same shifted tail must still emit.
func TestRemovedFunctionUnnamedOnePageRebaseMixedSlides(t *testing.T) {
	image := "/System/Library/Frameworks/PDFKit.framework/Versions/A/PDFKit"
	const page = 0x1000
	oldFns := []IPSWFunctionFingerprint{
		{Image: image, Symbol: "_PDFParseHead", Address: "0x1b3890000", Size: 96},
		{Image: image, Symbol: "_PDFParseMid", Address: "0x1b3898000", Size: 96},
		{Image: image, Symbol: "sub_1b389c000", Address: "0x1b389c000", Size: 0x200},
		{Image: image, Symbol: "_PDFParseTailA", Address: "0x1b389e000", Size: 96},
		{Image: image, Symbol: "sub_1b389f390", Address: "0x1b389f390", Size: 6916},
		{Image: image, Symbol: "_PDFParseTailB", Address: "0x1b38a2000", Size: 96},
	}
	newFns := []IPSWFunctionFingerprint{
		{Image: image, Symbol: "_PDFParseHead", Address: "0x1b3890000", Size: 96},
		{Image: image, Symbol: "_PDFParseMid", Address: "0x1b3898000", Size: 96},
		{Image: image, Symbol: "sub_1b389d000", Address: fmt.Sprintf("0x%x", 0x1b389c000+page), Size: 0x200},
		{Image: image, Symbol: "_PDFParseTailA", Address: fmt.Sprintf("0x%x", 0x1b389e000+page), Size: 96},
		{Image: image, Symbol: "sub_1b38a0390", Address: fmt.Sprintf("0x%x", 0x1b389f390+page), Size: 6916},
		{Image: image, Symbol: "_PDFParseTailB", Address: fmt.Sprintf("0x%x", 0x1b38a2000+page), Size: 96},
	}
	input := applyIPSWLeadDefaults(IPSWCrossVersionDiffInput{
		OldVersion: "27.0", OldBuild: "26A428", NewVersion: "27.0.1", NewBuild: "26A434",
		TargetImages: []string{image}, SecurityKeywords: []string{"parse"}, MaxLeads: 20,
	})
	if got := buildRemovedFunctionLeads(oldFns, newFns, input); len(got) != 0 {
		t.Fatalf("one-page rebase phantoms must not seed removed-code leads, got %#v", got)
	}

	// Opposite edge: drop the shifted 6916-byte body from NEW; it is a real
	// removal and must still emit even though its neighbours all rebased.
	deleted := append([]IPSWFunctionFingerprint{}, newFns[:4]...)
	deleted = append(deleted, newFns[5])
	got := buildRemovedFunctionLeads(oldFns, deleted, input)
	if len(got) != 1 {
		t.Fatalf("truly deleted body inside rebased tail must emit exactly one lead, got %#v", got)
	}
}

func TestRemovedFunctionLeadIsSeedToGAChurn(t *testing.T) {
	cases := []struct {
		lead LeadRef
		want bool
	}{
		{LeadRef{LeadType: "removed_function", OldVersion: "27.0 (26A5425a)", NewVersion: "27.0 (26A428)"}, true},
		// Opposite edges: shipped GA->GA, cross-version seed->GA, other lead types, unparseable labels.
		{LeadRef{LeadType: "removed_function", OldVersion: "27.0 (26A428)", NewVersion: "27.0.1 (26A434)"}, false},
		{LeadRef{LeadType: "removed_function", OldVersion: "26.7 (25G229)", NewVersion: "27.0 (26A5388g)"}, false},
		{LeadRef{LeadType: "removed_function", OldVersion: "26.7 (25G5100a)", NewVersion: "27.0 (26A428)"}, false},
		{LeadRef{LeadType: "added_guard_string", OldVersion: "27.0 (26A5425a)", NewVersion: "27.0 (26A428)"}, false},
		{LeadRef{LeadType: "removed_function", OldVersion: "26A5425a", NewVersion: "26A428"}, false},
	}
	for i, tc := range cases {
		if got := RemovedFunctionLeadIsSeedToGAChurn(tc.lead); got != tc.want {
			t.Fatalf("case %d %+v: got %v want %v", i, tc.lead, got, tc.want)
		}
	}
}

// Source request 2026-10-09-removed-function-long-symbol-name-phantom: real
// local names over 256 chars (long ObjC initializers, libc++ __tree
// instantiations) were dropped by validSymbol, surfaced as sub_<addr>, and
// never matched by name across builds, so a pure +0x3000 shift emitted a
// removed_function phantom (14 Proximity rows on 26A428 -> 26A434).
func TestRemovedFunctionLongNamedSymbolShiftIsNotARemoval(t *testing.T) {
	image := "/System/Library/PrivateFrameworks/Proximity.framework/Versions/A/Proximity"
	longName := "-[PRRoseSolution initWithVariant:" + strings.Repeat("parameterLabel:", 20) + "]"
	if len(longName) <= 256 {
		t.Fatalf("fixture name must exceed 256 chars, got %d", len(longName))
	}
	textFor := func(addr uint64) string {
		return fmt.Sprintf("0x%x\n0x%x\n0x%x:  (__TEXT,__text) private\t%s\n", addr, addr+0x15c, addr, longName)
	}
	oldFns := parseIPSWTextFunctionFingerprints(image, textFor(0x2871e01b0))
	newFns := parseIPSWTextFunctionFingerprints(image, textFor(0x2871e31b0))
	foundNamed := false
	for _, fn := range oldFns {
		if fn.Symbol == longName {
			foundNamed = true
		}
	}
	if !foundNamed {
		t.Fatalf("long real symbol name must be kept for identity, got %#v", oldFns)
	}
	input := applyIPSWLeadDefaults(IPSWCrossVersionDiffInput{
		OldVersion: "27.0", OldBuild: "26A428", NewVersion: "27.0", NewBuild: "26A434",
		TargetImages: []string{image}, SecurityKeywords: []string{"init"}, MaxLeads: 20,
	})
	if got := buildRemovedFunctionLeads(oldFns, newFns, input); len(got) != 0 {
		t.Fatalf("shifted long-named function must not seed a removed-code lead, got %#v", got)
	}

	// Opposite edge: the long-named body is truly gone on the NEW side (the image
	// survives with a different function) and must still emit, by name.
	newGone := parseIPSWTextFunctionFingerprints(image, "0x2871f0000\n0x2871f0040\n0x2871f0000:  (__TEXT,__text) private\t-[PRRoseSolution unrelated]\n")
	got := buildRemovedFunctionLeads(oldFns, newGone, input)
	if len(got) == 0 {
		t.Fatalf("truly deleted long-named function must still emit a removed-code lead")
	}
	if !strings.Contains(fmt.Sprintf("%#v", got), "PRRoseSolution initWithVariant") {
		t.Fatalf("removed lead must carry the real long name, not a sub_ placeholder: %#v", got)
	}
}

func TestValidSymbolStillRejectsGarbage(t *testing.T) {
	if validSymbol(strings.Repeat("x", maxSymbolNameLen+1)) {
		t.Fatalf("names beyond the hard cap must still be rejected")
	}
	if validSymbol("a\nb") || validSymbol("") || validSymbol("/System/Library/Frameworks/Foo.framework/Foo") {
		t.Fatalf("multi-line, empty, and image-path tokens must still be rejected")
	}
	if !validSymbol(strings.Repeat("y", 300)) {
		t.Fatalf("300-char real symbol names must be accepted")
	}
}

func maskedSurvivorFixture() (oldFns, newFns []IPSWFunctionFingerprint, bodies map[string]string) {
	img := "/System/Library/PrivateFrameworks/PDFKit.framework/PDFKit"
	oldFns = []IPSWFunctionFingerprint{
		{Image: img, Symbol: "sub_1b38a16e4", Address: "0x1b38a16e4", Size: 12, BytesSHA256: "old-raw", FingerprintSource: "function-start-size"},
		// Named anchor across an insertion point: its slide (+0x2000) predicts
		// the wrong slot, so the anchor index cannot rescue the sub_ row.
		{Image: img, Symbol: "_PDFAnchor", Address: "0x1b38a0000", Size: 16, BytesSHA256: "a", FingerprintSource: "function-start-size"},
	}
	newFns = []IPSWFunctionFingerprint{
		{Image: img, Symbol: "sub_1b38a26e4", Address: "0x1b38a26e4", Size: 12, BytesSHA256: "new-raw", FingerprintSource: "function-start-size"},
		{Image: img, Symbol: "_PDFAnchor", Address: "0x1b38a2000", Size: 16, BytesSHA256: "a", FingerprintSource: "function-start-size"},
	}
	bodies = map[string]string{
		"old:0x1b38a16e4": "0x1b38a16e4:  70 f8 24 95   bl\tj_type metadata accessor for Foo\n0x1b38a16e8:  40 00 00 54   b.eq\tloc_1b38a16f0 ; ⤵ 0x8\n; loc_1b38a16f0\n0x1b38a16ec:  61 00 00 f0   adrp\tx1, 0x1b38b0000\n0x1b38a16f0:  f4 fd ff 17   b\t0x1b38a1030\n",
		"new:0x1b38a26e4": "0x1b38a26e4:  70 f4 24 95   bl\tj_type metadata accessor for Foo\n0x1b38a26e8:  40 00 00 54   b.eq\tloc_1b38a26f0 ; ⤵ 0x8\n; loc_1b38a26f0\n0x1b38a26ec:  61 00 00 f0   adrp\tx1, 0x1b38b1000\n0x1b38a26f0:  f4 fd ff 17   b\tsub_1b38a2030",
	}
	return oldFns, newFns, bodies
}

func TestMaskedBodySurvivorDropsSlidUnnamedFunction(t *testing.T) {
	oldFns, newFns, bodies := maskedSurvivorFixture()
	dis := func(side string) func(IPSWFunctionFingerprint) (string, error) {
		return func(fn IPSWFunctionFingerprint) (string, error) { return bodies[side+":"+fn.Address], nil }
	}
	input := IPSWCrossVersionDiffInput{OldVersion: "27.0", NewVersion: "27.0.1", OldBuild: "26A428", NewBuild: "26A434"}
	if got := buildRemovedFunctionLeads(oldFns, newFns, input); len(got) != 1 {
		t.Fatalf("precondition: unfiltered census should emit the phantom, got %d", len(got))
	}
	filtered := filterRemovedFunctionMaskedBodySurvivors(oldFns, newFns, dis("old"), dis("new"))
	if got := buildRemovedFunctionLeads(filtered, newFns, input); len(got) != 0 {
		t.Fatalf("slid sub_ with PC-relative-only body diff still emitted: %+v", got)
	}
}

func TestMaskedBodySurvivorKeepsRealBodyChangeAndInconclusiveDisasm(t *testing.T) {
	oldFns, newFns, bodies := maskedSurvivorFixture()
	// Same size, but a non-PC-relative instruction changed: a real patch shape.
	bodies["new:0x1b38a26e4"] = "0x1b38a26e4:  70 f4 24 95   bl\tj_type metadata accessor for Foo\n0x1b38a26e8:  1f 00 01 eb   cmp\tx0, x1\n0x1b38a26ec:  61 00 00 f0   adrp\tx1, 0x1b38b1000\n0x1b38a26f0:  f4 fd ff 17   b\tsub_1b38a2030"
	dis := func(side string) func(IPSWFunctionFingerprint) (string, error) {
		return func(fn IPSWFunctionFingerprint) (string, error) { return bodies[side+":"+fn.Address], nil }
	}
	input := IPSWCrossVersionDiffInput{OldVersion: "27.0", NewVersion: "27.0.1", OldBuild: "26A428", NewBuild: "26A434"}
	filtered := filterRemovedFunctionMaskedBodySurvivors(oldFns, newFns, dis("old"), dis("new"))
	if got := buildRemovedFunctionLeads(filtered, newFns, input); len(got) != 1 {
		t.Fatalf("real same-size body change must still emit removed_function, got %d", len(got))
	}
	failing := func(IPSWFunctionFingerprint) (string, error) { return "", fmt.Errorf("ipsw disass failed") }
	filtered = filterRemovedFunctionMaskedBodySurvivors(oldFns, newFns, failing, dis("new"))
	if got := buildRemovedFunctionLeads(filtered, newFns, input); len(got) != 1 {
		t.Fatalf("disassembly failure must be inconclusive and keep the row, got %d", len(got))
	}
	// Different size on the new side: never a survivor candidate.
	newFns[0].Size = 16
	filtered = filterRemovedFunctionMaskedBodySurvivors(oldFns, newFns, dis("old"), dis("new"))
	if got := buildRemovedFunctionLeads(filtered, newFns, input); len(got) != 1 {
		t.Fatalf("size-mismatched candidate must not suppress, got %d", len(got))
	}
}

func TestNormalizeDisassemblyKeepsNamedCalleeChange(t *testing.T) {
	a := normalizeDisassemblyForFingerprint("0x1000:  70 f8 24 95   bl\t_CFDataGetBytes\n0x1004:  f4 fd ff 17   b\tloc_1010 ; ⤵ 0x8")
	b := normalizeDisassemblyForFingerprint("0x2000:  70 f4 24 95   bl\t_CFDataGetBytePtr\n0x2004:  f4 fd ff 17   b\tloc_2010 ; ⤵ 0x8")
	if a == b {
		t.Fatalf("named callee change must survive normalization: %q", a)
	}
	c := normalizeDisassemblyForFingerprint("0x2000:  70 f4 24 95   bl\t_CFDataGetBytes\n0x2004:  f4 fd ff 17   b\t0x2010")
	if a != c {
		t.Fatalf("relocation-only change must normalize equal:\n%q\n%q", a, c)
	}
}

// TestRemovedFunctionDataOnlyLibarchiveXMLEndJumpTable replays the exact ipsw
// dsc disass body (tab before operand) of the 25G76 libarchive _xml_end inline
// jump table sub_1903b0168 that seeded three phantom removed_function rows.
func TestRemovedFunctionDataOnlyLibarchiveXMLEndJumpTable(t *testing.T) {
	body, err := os.ReadFile(filepath.Join("testdata", "libarchive_25G76_sub_1903b0168_disass.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if !removedFunctionDataOnlyBody(string(body)) {
		t.Fatalf("libarchive _xml_end 312-byte udf jump table must decode as data-only")
	}
	// Opposite edge: one real instruction inside the same table is code.
	mixed := string(body) + "0x1903b02a0:  c0 03 5f d6   ret\n"
	if removedFunctionDataOnlyBody(mixed) {
		t.Fatalf("a body with a real instruction must not be classified data-only")
	}
}

// TestRemovedFunctionUndecodedStartIsTypedAndDemoted covers the producer path
// that actually leaked the libarchive rows: the disassembler failed, the row
// was kept (correct: inconclusive), but nothing marked it. It must now carry
// typed old_body_decode=disasm-failed, the unverified tag, and rank below any
// decoded removed leaf, while a decoded-code row keeps its normal rank.
func TestRemovedFunctionUndecodedStartIsTypedAndDemoted(t *testing.T) {
	image := "/usr/lib/libarchive.2.dylib"
	old := []IPSWFunctionFingerprint{
		{Image: image, Symbol: "sub_1903b0168", Address: "0x1903b0168", Size: 312, BytesSHA256: "tbl", FingerprintSource: "function-start-size"},
		{Image: image, Symbol: "sub_1903c0000", Address: "0x1903c0000", Size: 312, BytesSHA256: "code", FingerprintSource: "function-start-size"},
		{Image: image, Symbol: "_survivor", Address: "0x1903d0000", Size: 64, BytesSHA256: "s"},
	}
	newFns := []IPSWFunctionFingerprint{{Image: image, Symbol: "_survivor", Address: "0x1904d0000", Size: 64, BytesSHA256: "s"}}
	filtered := filterRemovedFunctionDataStarts(old, newFns, func(fn IPSWFunctionFingerprint) (string, error) {
		if fn.Symbol == "sub_1903b0168" {
			return "", errors.New("ipsw dsc disass: deadline exceeded")
		}
		return "0x1903c0000:  fd 7b bf a9   stp\tx29, x30, [sp, #-0x10]!\n0x1903c0004:  c0 03 5f d6   ret", nil
	})
	if len(filtered) != 3 {
		t.Fatalf("disasm failure and decoded code must both be kept, got %#v", filtered)
	}
	leads := BuildIPSWCrossVersionLeads(filtered, newFns, IPSWCrossVersionDiffInput{
		OldBuild: "25G76", NewBuild: "26A428", TargetImages: []string{image}, MaxLeads: 20,
	})
	byFn := map[string]LeadRef{}
	for _, lead := range leads {
		if lead.LeadType == removedFunctionLeadType {
			byFn[lead.TargetFunction] = lead
		}
	}
	undecoded, ok := byFn["sub_1903b0168"]
	if !ok {
		t.Fatalf("undecoded row must still be emitted (inconclusive is not a drop): %#v", leads)
	}
	if undecoded.Metadata["old_body_decode"] != removedFunctionBodyDecodeFailed || !hasTag(undecoded.Tags, removedFunctionUndecodedTag) {
		t.Fatalf("undecoded row must be typed and tagged: %#v %v", undecoded.Metadata, undecoded.Tags)
	}
	if undecoded.Rank > removedFunctionUndecodedRankCap {
		t.Fatalf("undecoded row rank %v must be capped at %v", undecoded.Rank, removedFunctionUndecodedRankCap)
	}
	decoded, ok := byFn["sub_1903c0000"]
	if !ok {
		t.Fatalf("decoded code row must be emitted: %#v", leads)
	}
	if decoded.Metadata["old_body_decode"] != removedFunctionBodyDecodeCode || hasTag(decoded.Tags, removedFunctionUndecodedTag) {
		t.Fatalf("decoded row must be typed code and untagged: %#v %v", decoded.Metadata, decoded.Tags)
	}
	if decoded.Rank < undecoded.Rank {
		t.Fatalf("decoded row must not rank below undecoded row: %v < %v", decoded.Rank, undecoded.Rank)
	}
}

func TestFilterRemovedFunctionRenamedCalleeSuperset(t *testing.T) {
	const image = "/usr/lib/system/libxpc.dylib"
	oldBody := "0x1000: bl _access\n0x1004: bl _open\n0x1008: bl _fstat64\n0x100c: bl 0x2000 ; symbol stub for: _rootless_check_trusted_fd\n"
	mergedBody := oldBody + "0x1010: bl _xpc_realpath_fd\n0x1014: bl _xpc_strict_close\n"
	unrelatedBody := "0x1000: bl _malloc\n0x1004: bl _free\n0x1008: bl _memcpy\n"
	oldFn := IPSWFunctionFingerprint{Image: image, Symbol: "__resolve_and_stat_path", Address: "0x1000", Size: 64}
	merged := IPSWFunctionFingerprint{Image: image, Symbol: "__xpc_bundle_resolve_root_at_path", Address: "0x5000", Size: 96}
	unrelated := IPSWFunctionFingerprint{Image: image, Symbol: "__other_new", Address: "0x6000", Size: 64}
	survivor := IPSWFunctionFingerprint{Image: image, Symbol: "__kept", Address: "0x7000", Size: 64}
	bodies := map[string]string{
		functionKey(oldFn): oldBody, functionKey(merged): mergedBody, functionKey(unrelated): unrelatedBody,
	}
	dis := func(fn IPSWFunctionFingerprint) (string, error) { return bodies[functionKey(fn)], nil }

	got := filterRemovedFunctionRenamedCalleeSuperset([]IPSWFunctionFingerprint{oldFn, survivor}, []IPSWFunctionFingerprint{merged, unrelated, survivor}, dis, dis)
	if len(got) != 1 || got[0].Symbol != "__kept" {
		t.Fatalf("merged refactor must be dropped, survivor kept: %+v", got)
	}
	// Opposite edge: only an unrelated callee set exists, so the row must stay.
	got = filterRemovedFunctionRenamedCalleeSuperset([]IPSWFunctionFingerprint{oldFn}, []IPSWFunctionFingerprint{unrelated}, dis, dis)
	if len(got) != 1 {
		t.Fatalf("unrelated new function must not absorb the removed row: %+v", got)
	}
	// Disassembly failure is inconclusive and keeps the row.
	fail := func(IPSWFunctionFingerprint) (string, error) { return "", fmt.Errorf("boom") }
	got = filterRemovedFunctionRenamedCalleeSuperset([]IPSWFunctionFingerprint{oldFn}, []IPSWFunctionFingerprint{merged}, fail, fail)
	if len(got) != 1 {
		t.Fatalf("disasm failure must keep the row: %+v", got)
	}
}

func TestFilterRemovedFunctionObjCSelectorRename(t *testing.T) {
	const image = "/System/Library/Frameworks/CoreBluetooth.framework/CoreBluetooth"
	mk := func(sym, addr string) IPSWFunctionFingerprint {
		return IPSWFunctionFingerprint{Image: image, Symbol: sym, Address: addr, Size: 64}
	}
	oldSend := mk("+[CBDevice updateRemoteSendEvent:fromDeviceInfo:withDeviceKey:withCBXPCKey:]", "0x1000")
	oldOther := mk("+[CBDevice dropEverything:]", "0x2000")
	oldInst := mk("-[CBDevice updateRemoteSendEvent:x:]", "0x3000")
	newSend := mk("+[CBDevice updateRemoteSendEvent:fromDeviceData:]", "0x9000")
	got := filterRemovedFunctionObjCSelectorRename([]IPSWFunctionFingerprint{oldSend, oldOther, oldInst}, []IPSWFunctionFingerprint{newSend})
	if len(got) != 2 || got[0].Symbol != oldOther.Symbol || got[1].Symbol != oldInst.Symbol {
		t.Fatalf("only the same-class same-kind same-keyword rename must drop: %+v", got)
	}
	// Different class with the same keyword must not absorb the row.
	other := mk("+[CBPeer updateRemoteSendEvent:fromDeviceData:]", "0x9100")
	if got := filterRemovedFunctionObjCSelectorRename([]IPSWFunctionFingerprint{oldSend}, []IPSWFunctionFingerprint{other}); len(got) != 1 {
		t.Fatalf("different class must keep the row: %+v", got)
	}
	if _, _, ok := removedFunctionObjCSelectorKey("_memcpy"); ok {
		t.Fatal("non-ObjC symbol must not parse")
	}
}

func TestDropIPCTupleDecoderInliningPhantoms(t *testing.T) {
	dec := "__ZN3IPC7Decoder6decodeINSt3__15tupleIJN6WebKit27IDBDatabaseConnectionIdentifierENS2_21IDBResourceIdentifierEbEEEEENS1_8optionalIT_EEv"
	removed := []IPSWFunctionFingerprint{{Image: webKitImage, Symbol: dec}, {Image: webKitImage, Symbol: "_realLeaf"}}
	recv := "__ZN6WebKit21NetworkStorageManager25didFireVersionChangeEventEN6WebKit27IDBDatabaseConnectionIdentifierENS2_21IDBResourceIdentifierEb"
	got := dropIPCTupleDecoderInliningPhantoms(removed, []IPSWFunctionFingerprint{{Image: webKitImage, Symbol: recv}})
	if len(got) != 1 || got[0].Symbol != "_realLeaf" {
		t.Fatalf("tuple decoder with surviving consumer must drop, got %v", got)
	}
	got = dropIPCTupleDecoderInliningPhantoms(removed, []IPSWFunctionFingerprint{{Image: webKitImage, Symbol: "_unrelated"}})
	if len(got) != 2 {
		t.Fatalf("tuple decoder with no surviving consumer must be kept, got %v", got)
	}
}

func TestDropIPCTupleDecoderInliningPhantomsSingleElement(t *testing.T) {
	dec := "__ZN3IPC7Decoder6decodeINSt3__15tupleIJN7WebCore20ServiceWorkerJobDataEEEEEENS1_8optionalIT_EEv"
	removed := []IPSWFunctionFingerprint{{Image: webKitImage, Symbol: dec}}
	inner := "__ZN3IPC15ArgumentCoderIN7WebCore20ServiceWorkerJobDataEvE6decodeINS_7DecoderEEENSt3__18optionalIS2_EERT_"
	if got := dropIPCTupleDecoderInliningPhantoms(removed, []IPSWFunctionFingerprint{{Image: webKitImage, Symbol: inner}}); len(got) != 0 {
		t.Fatalf("single-element tuple decoder with surviving inner coder must drop, got %v", got)
	}
	if got := dropIPCTupleDecoderInliningPhantoms(removed, nil); len(got) != 1 {
		t.Fatalf("no surviving consumer must keep, got %v", got)
	}
}
