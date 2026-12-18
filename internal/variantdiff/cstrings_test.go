package variantdiff

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Fixture is real `ipsw dyld macho <cache> ImageIO --strings` output captured from the
// shipping arm64e cache on macOS Tahoe 26.6.2 (25G83) -- the build that FIXED
// CVE-2026-65346. The guard Apple added logs the overflowed expression verbatim.
const cve202665346Guard = "*** ERROR: dstRowBytes overflow: dstWidth=%zu * (bpp/8)=%u\n"

func loadStringFixture(t *testing.T) []IPSWStringFingerprint {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "imageio_25G83_strings.txt"))
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	return parseIPSWStrings("/System/Library/Frameworks/ImageIO.framework/ImageIO", string(raw))
}

func TestParseIPSWStringsReadsRealCstringSection(t *testing.T) {
	got := loadStringFixture(t)
	if len(got) == 0 {
		t.Fatal("parsed no strings from real ipsw output")
	}
	var sawGuard bool
	for _, s := range got {
		if s.Value == cve202665346Guard {
			sawGuard = true
			if s.Address != "0x18d9111a9" {
				t.Errorf("guard address = %q, want 0x18d9111a9", s.Address)
			}
		}
		// Swift/ObjC metadata sections churn on every rebuild; including them would
		// drown the channel in noise that has nothing to do with a patch.
		if s.Value == "dealloc" || s.Value == "removeAllObjects" {
			t.Errorf("parsed %q from a non-cstring section", s.Value)
		}
	}
	if !sawGuard {
		t.Fatalf("CVE-2026-65346 guard string not parsed out of real ipsw output")
	}
}

func TestClassifyGuardStringRanksTheOverflowGuardHighest(t *testing.T) {
	guard := classifyGuardString(cve202665346Guard)
	if guard.Class != "size-arithmetic-guard" {
		t.Errorf("class = %q, want size-arithmetic-guard", guard.Class)
	}
	// Ordinary literals from the same image must not compete with it.
	for _, noise := range []string{"IncidentAngle", "Allergies", "giff", "Invaild GIF Block", "IMAGEIO_USE_LIBJPEG"} {
		if got := classifyGuardString(noise); got.Score >= guard.Score {
			t.Errorf("noise %q scored %.2f >= guard %.2f", noise, got.Score, guard.Score)
		}
	}
	// A plain error string without arithmetic is a weaker signal than one that names
	// the guarded expression -- otherwise every ERROR line ranks the same.
	plainErr := classifyGuardString("*** ERROR: setupGeometry failed\n")
	if plainErr.Score >= guard.Score {
		t.Errorf("plain error scored %.2f >= arithmetic guard %.2f", plainErr.Score, guard.Score)
	}
}

func TestBuildIPSWStringDiffLeadsNormalizesWebKitMessageCheckBuildRoots(t *testing.T) {
	image := "/System/Library/Frameworks/WebKit.framework/WebKit"
	oldRoot := "/AppleInternal/Library/BuildRoots/4~OLD/Library/Caches/com.apple.xbs/TemporaryDirectory.Old/Sources/WebKit/"
	newRoot := "/AppleInternal/Library/BuildRoots/4~NEW/Library/Caches/com.apple.xbs/TemporaryDirectory.New/Sources/WebKit/"
	oldStrings := []IPSWStringFingerprint{{
		Image: image, Address: "0x1000",
		Value: oldRoot + "Source/WebKit/UIProcess/WebBackForwardList.cpp 123: Invalid message dispatched %s",
	}}
	newStrings := []IPSWStringFingerprint{{
		Image: image, Address: "0x2000",
		Value: newRoot + "Source/WebKit/UIProcess/WebBackForwardList.cpp 456: Invalid message dispatched %s",
	}}

	if leads := BuildIPSWStringDiffLeads(oldStrings, newStrings, IPSWCrossVersionDiffInput{}); len(leads) != 0 {
		t.Fatalf("build-root and __LINE__ churn produced %d false addition(s): %+v", len(leads), leads)
	}

	addedRaw := newRoot + "Source/WebKit/UIProcess/WebBackForwardList.cpp 999: Invalid message dispatched %s"
	newStrings = append(newStrings, IPSWStringFingerprint{Image: image, Address: "0x2001", Value: addedRaw})
	leads := BuildIPSWStringDiffLeads(oldStrings, newStrings, IPSWCrossVersionDiffInput{})
	if len(leads) != 1 {
		t.Fatalf("new MESSAGE_CHECK site produced %d lead(s), want 1: %+v", len(leads), leads)
	}
	if leads[0].Metadata["guard_string_class"] != "ipc-messagecheck-guard" {
		t.Fatalf("class=%q, want ipc-messagecheck-guard", leads[0].Metadata["guard_string_class"])
	}
	if leads[0].Metadata["guard_string"] != addedRaw {
		t.Fatalf("raw evidence was normalized away: %q", leads[0].Metadata["guard_string"])
	}
}

// The regression the channel exists for: on the real 25G76->25G83 pair the FUNCTION
// delta is dominated by unrelated GIF churn (CVE-2026-65347), so the ranked function
// leads point away from _CGImageCreateByScaling. The added literal points straight at it.
func TestBuildIPSWStringDiffLeadsSurfacesTheMissedGuard(t *testing.T) {
	newStrings := loadStringFixture(t)
	// The pre-patch build is the same image without the guard Apple added.
	var oldStrings []IPSWStringFingerprint
	for _, s := range newStrings {
		if s.Value == cve202665346Guard {
			continue
		}
		oldStrings = append(oldStrings, s)
	}

	leads := BuildIPSWStringDiffLeads(oldStrings, newStrings, IPSWCrossVersionDiffInput{
		OldVersion: "26.6.1/25G76",
		NewVersion: "26.6.2/25G83",
	})
	if len(leads) != 1 {
		t.Fatalf("leads = %d, want exactly the one added literal: %+v", len(leads), leads)
	}
	lead := leads[0]
	if lead.Metadata["guard_string"] != cve202665346Guard {
		t.Errorf("lead guard_string = %q", lead.Metadata["guard_string"])
	}
	if lead.LeadType != "added_guard_string" {
		t.Errorf("lead_type = %q", lead.LeadType)
	}
	if lead.Source != "variantdiff-cstring" {
		t.Errorf("source = %q", lead.Source)
	}
	if lead.Metadata["diff_channel"] != "cstring" {
		t.Errorf("diff_channel = %q", lead.Metadata["diff_channel"])
	}
	if !strings.Contains(lead.Evidence, "0x18d9111a9") {
		t.Errorf("evidence drops the literal address: %q", lead.Evidence)
	}
	if lead.Rank < 0.5 {
		t.Errorf("rank = %.2f, too low to survive ranking against function leads", lead.Rank)
	}
}

// A literal that only DISAPPEARED is not a patch marker: it says a code path went away,
// not that a still-shipping path gained a check.
func TestBuildIPSWStringDiffLeadsIgnoresRemovedLiterals(t *testing.T) {
	oldStrings := loadStringFixture(t)
	var newStrings []IPSWStringFingerprint
	for _, s := range oldStrings {
		if s.Value == cve202665346Guard {
			continue
		}
		newStrings = append(newStrings, s)
	}
	if leads := BuildIPSWStringDiffLeads(oldStrings, newStrings, IPSWCrossVersionDiffInput{}); len(leads) != 0 {
		t.Fatalf("removed literal produced %d lead(s): %+v", len(leads), leads)
	}
}

// An unfamiliar wording must still be emitted, one tier down. Filtering on our vocabulary
// would reintroduce exactly the blind spot this channel exists to remove.
func TestUnrecognisedLiteralIsStillEmitted(t *testing.T) {
	image := "/System/Library/Frameworks/ImageIO.framework/ImageIO"
	oldStrings := []IPSWStringFingerprint{{Image: image, Value: "existing"}}
	newStrings := append(oldStrings, IPSWStringFingerprint{
		Image: image, Address: "0x1", Value: "zoinks: the widget count did not add up",
	})
	leads := BuildIPSWStringDiffLeads(oldStrings, newStrings, IPSWCrossVersionDiffInput{})
	if len(leads) != 1 {
		t.Fatalf("leads = %d, want the unrecognised literal kept", len(leads))
	}
	if leads[0].Metadata["guard_string_class"] != "added-literal" {
		t.Errorf("class = %q, want added-literal", leads[0].Metadata["guard_string_class"])
	}
	if leads[0].Rank >= classifyGuardString(cve202665346Guard).Score {
		t.Errorf("unrecognised literal must rank below a named-expression guard")
	}
}

// The channel must survive the function channel filtering everything out -- that is the
// exact 25G76->25G83 situation.
func TestStringChannelIsMergedIndependentlyOfDisassemblyRefinement(t *testing.T) {
	src, err := os.ReadFile("diff.go")
	if err != nil {
		t.Fatalf("read diff.go: %v", err)
	}
	body := string(src)
	if strings.Count(body, "guardStringLeads") < 3 {
		t.Fatal("guardStringLeads must be collected and merged into BOTH return paths")
	}
	for _, want := range []string{
		"result := mergeLeadRefs(input.MaxLeads, policyLeads, guardStringLeads, refined)",
		"result := mergeLeadRefs(input.MaxLeads, policyLeads, guardStringLeads, markUnavailableIPSWGuardRefinement(base))",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("missing merge site: %s", want)
		}
	}
}

// MEASURED FALSE POSITIVE (iOS 23E254 vs 23F77, arm64e): WebKit's PDF annotation UA
// stylesheet was emitted as an `overflow-guard` lead at rank 0.40 because the CSS
// declaration `overflow: hidden` matched the bare `strings.Contains(lower, "overflow")`
// gate. Ground truth: the only referencing function,
// __ZNK6WebKit13PDFPluginBase15annotationStyleEv, is byte-identical across both builds
// apart from ADRP page drift and the ASCIILiteral length (0x32a -> 0x347). Zero guards
// added. CLAUDE.md forbids exactly this substring gate.
func TestCSSStylesheetIsNeverClassifiedAsAGuard(t *testing.T) {
	css := "#annotationContainer {    overflow: hidden;    position: absolute;}"
	sig := classifyGuardString(css)
	if sig.Class == "overflow-guard" {
		t.Fatalf("CSS declaration classified as overflow-guard: %+v", sig)
	}
	if sig.Class != "resource-literal" {
		t.Errorf("class = %q, want resource-literal", sig.Class)
	}
	// A shipped resource must rank BELOW an unrecognised literal, never above it.
	if plain := classifyGuardString("zoinks: the widget count did not add up"); sig.Score >= plain.Score {
		t.Errorf("resource literal scored %.2f >= unrecognised literal %.2f", sig.Score, plain.Score)
	}
	// Opposite edge: a real guard carrying the same token must keep its class.
	if got := classifyGuardString(cve202665346Guard); got.Class != "size-arithmetic-guard" {
		t.Errorf("real guard demoted to %q by the resource/diagnostic gate", got.Class)
	}
	// Opposite edge: a token in a genuine diagnostic with no printf conversion still
	// earns its guard class via the diagnostic marker.
	if got := classifyGuardString("*** ERROR: index out of range"); got.Class != "bounds-guard" {
		t.Errorf("marked diagnostic class = %q, want bounds-guard", got.Class)
	}
	// Opposite edge: prose containing a token but no diagnostic shape is demoted, not dropped.
	if got := classifyGuardString("Enable overflow menu for the toolbar"); got.Class != "added-literal" {
		t.Errorf("prose class = %q, want added-literal", got.Class)
	}
}

// An EDIT inside a literal re-keys the whole string, so exact-membership reported it as
// new and wrote "absent from <old>" about a literal that is present in the old build at
// 0x19f6cbee2. The channel must name the delta instead of asserting absence.
func TestEditedLiteralIsReportedAsAnEditNotAnAddition(t *testing.T) {
	image := "/System/Library/Frameworks/WebKit.framework/WebKit"
	oldStrings := []IPSWStringFingerprint{{Image: image, Address: "0x19f6cbee2", Value: "#c {overflow: hidden;}"}}
	newStrings := []IPSWStringFingerprint{{Image: image, Address: "0x1a0000000", Value: "#c {overflow: hidden; color-scheme: only light;}"}}

	leads := BuildIPSWStringDiffLeads(oldStrings, newStrings, IPSWCrossVersionDiffInput{
		OldVersion: "26.4.1/23E254", NewVersion: "26.5/23F77",
	})
	if len(leads) != 1 {
		t.Fatalf("leads = %d, want 1: %+v", len(leads), leads)
	}
	lead := leads[0]
	if lead.LeadType != "edited_guard_string" {
		t.Errorf("lead_type = %q, want edited_guard_string", lead.LeadType)
	}
	if strings.Contains(lead.Evidence, "absent from") {
		t.Errorf("evidence still claims absence for a literal present in the old build: %q", lead.Evidence)
	}
	if !strings.Contains(lead.Evidence, "color-scheme: only light") {
		t.Errorf("evidence does not name the inserted delta: %q", lead.Evidence)
	}
	if lead.Metadata["guard_string_class"] == "overflow-guard" {
		t.Errorf("edited stylesheet still carries a guard class: %+v", lead.Metadata)
	}
}

// Opposite edge for the nearest-neighbour lookup: a genuinely NEW literal that merely
// shares a short prefix with an unrelated old one must stay an addition, and the real
// added guard must keep its absence evidence.
func TestUnrelatedPrefixNeighbourStaysAnAddition(t *testing.T) {
	image := "/System/Library/Frameworks/ImageIO.framework/ImageIO"
	oldStrings := []IPSWStringFingerprint{
		{Image: image, Address: "0x1", Value: "*** ERROR: setupGeometry failed for the configured plane count"},
	}
	newStrings := append(append([]IPSWStringFingerprint{}, oldStrings...),
		IPSWStringFingerprint{Image: image, Address: "0x2", Value: "*** ERROR: dstRowBytes overflow: dstWidth=%zu * (bpp/8)=%u\n"})

	leads := BuildIPSWStringDiffLeads(oldStrings, newStrings, IPSWCrossVersionDiffInput{
		OldVersion: "26.6.1/25G76", NewVersion: "26.6.2/25G83",
	})
	if len(leads) != 1 {
		t.Fatalf("leads = %d, want 1: %+v", len(leads), leads)
	}
	if leads[0].LeadType != "added_guard_string" {
		t.Fatalf("unrelated prefix neighbour turned a real addition into %q", leads[0].LeadType)
	}
	if !strings.Contains(leads[0].Evidence, "absent from") {
		t.Errorf("a genuine addition must still state absence: %q", leads[0].Evidence)
	}
	if leads[0].Metadata["guard_string_class"] != "size-arithmetic-guard" {
		t.Errorf("class = %q, want size-arithmetic-guard", leads[0].Metadata["guard_string_class"])
	}
}

// PRODUCER DEFECT, measured 2026-09-05 on iOS 23E246 -> 23E254: the row
// string-guard-webkit-the-number-of-enabled-static-rulesets-exceeds-th shipped
// "cstring present in 26.4.1 (0x19f618cb3) and absent from 26.4" about a literal that
// resolves at the SAME address in BOTH caches. `ipsw dyld macho ... --strings` exits 0
// with PARTIAL output when the image's cstring data sits in a missing subcache, so a
// degenerate old side was diffed as a genuinely smaller old build and every new-side
// literal shipped as "added". No baseline, no absence claim.
func TestDegenerateOldSideBaselineEmitsNoAbsenceClaim(t *testing.T) {
	image := "/System/Library/Frameworks/WebKit.framework/WebKit"
	var newStrings []IPSWStringFingerprint
	for i := 0; i < 400; i++ {
		newStrings = append(newStrings, IPSWStringFingerprint{
			Image:   image,
			Address: fmt.Sprintf("0x19f6%04x", i),
			Value:   fmt.Sprintf("The number of enabled static rulesets exceeds the limit. Only %d", i),
		})
	}
	// The old side collected almost nothing: a partial subcache read, not a smaller build.
	oldStrings := newStrings[:3]

	leads := BuildIPSWStringDiffLeads(oldStrings, newStrings, IPSWCrossVersionDiffInput{
		OldVersion: "26.4/23E246", NewVersion: "26.4.1/23E254",
	})
	if len(leads) != 0 {
		t.Fatalf("degenerate old-side baseline produced %d absence claim(s), want 0: %+v", len(leads), leads[0])
	}
	// An empty old side is the same defect in its extreme form.
	if leads := BuildIPSWStringDiffLeads(nil, newStrings, IPSWCrossVersionDiffInput{
		OldVersion: "26.4/23E246", NewVersion: "26.4.1/23E254",
	}); len(leads) != 0 {
		t.Fatalf("empty old-side collection produced %d absence claim(s), want 0", len(leads))
	}
	// The skip must be recorded, not silent: absence of leads has to be distinguishable
	// from "the old build genuinely had these literals".
	degenerate := degenerateStringBaselineImages(oldStrings, newStrings)
	if len(degenerate) != 1 || degenerate[0] != image {
		t.Fatalf("degenerate baseline not recorded for the skipped image: %+v", degenerate)
	}
}

// OPPOSITE EDGE: a complete old-side baseline on a full-population image must still
// produce the addition lead, with the baseline census attached as provenance. A gate that
// suppressed this would destroy the channel it is meant to protect.
func TestCompleteBaselineStillEmitsTheAdditionWithProvenance(t *testing.T) {
	image := "/System/Library/Frameworks/ImageIO.framework/ImageIO"
	var oldStrings []IPSWStringFingerprint
	for i := 0; i < 400; i++ {
		oldStrings = append(oldStrings, IPSWStringFingerprint{
			Image: image, Address: fmt.Sprintf("0x18d9%04x", i),
			Value: fmt.Sprintf("IncidentAngle sample literal number %d", i),
		})
	}
	newStrings := append(append([]IPSWStringFingerprint{}, oldStrings...),
		IPSWStringFingerprint{Image: image, Address: "0x18d9111a9", Value: cve202665346Guard})

	leads := BuildIPSWStringDiffLeads(oldStrings, newStrings, IPSWCrossVersionDiffInput{
		OldVersion: "26.6.1/25G76", NewVersion: "26.6.2/25G83",
	})
	if len(leads) != 1 {
		t.Fatalf("leads = %d, want the genuine addition kept", len(leads))
	}
	if leads[0].Metadata["guard_string"] != cve202665346Guard {
		t.Fatalf("wrong lead survived the baseline gate: %+v", leads[0].Metadata)
	}
	if !strings.Contains(leads[0].Evidence, "absent from") {
		t.Errorf("a proven addition must still state absence: %q", leads[0].Evidence)
	}
	if leads[0].Metadata["old_side_literal_count"] != "400" || leads[0].Metadata["new_side_literal_count"] != "401" {
		t.Errorf("absence claim ships without its baseline census: %+v", leads[0].Metadata)
	}
	if got := degenerateStringBaselineImages(oldStrings, newStrings); len(got) != 0 {
		t.Errorf("complete baseline wrongly recorded as degenerate: %+v", got)
	}
	// A small fixture-scale image keeps working: the ratio test needs a population.
	small := []IPSWStringFingerprint{{Image: image, Value: "existing"}}
	if got := degenerateStringBaselineImages(small, append(append([]IPSWStringFingerprint{}, small...),
		IPSWStringFingerprint{Image: image, Address: "0x1", Value: "zoinks: the widget count did not add up"})); len(got) != 0 {
		t.Errorf("small non-empty baseline wrongly gated: %+v", got)
	}
}

func TestClassifyGuardStringIdentifierLiteralIsNotDiagnostic(t *testing.T) {
	for _, v := range []string{
		"6B1D2775-3EE0-4D81-91D7-9EF5E8EB6EE3",
		"{6b1d2775-3ee0-4d81-91d7-9ef5e8eb6ee3}",
		"92302559985e0a4a27486cc3abc47e135a84f95656bef588cb36558a1cd3fc5e",
		"0xDEADBEEFCAFEBABE",
	} {
		sig := classifyGuardString(v)
		if sig.Class != GuardStringClassIdentifier {
			t.Fatalf("%q: class=%q want identifier-literal", v, sig.Class)
		}
		if GuardStringClassIsDiagnostic(sig.Class) {
			t.Fatalf("%q: identifier must not be a diagnostic class", v)
		}
		if plain := classifyGuardString("zoinks: the widget count did not add up"); sig.Score >= plain.Score {
			t.Fatalf("%q: identifier score %.2f must rank below plain literal %.2f", v, sig.Score, plain.Score)
		}
	}
	// Opposite edge: a diagnostic that merely CONTAINS a UUID or hex value, and short hex,
	// must keep normal classification.
	if got := classifyGuardString("*** ERROR: index out of range for %s 6B1D2775-3EE0-4D81-91D7-9EF5E8EB6EE3"); got.Class == GuardStringClassIdentifier {
		t.Fatalf("diagnostic containing a UUID misclassified as identifier")
	}
	if got := classifyGuardString("deadbeef"); got.Class == GuardStringClassIdentifier {
		t.Fatalf("short hex word misclassified as identifier")
	}
	if !GuardStringClassIsDiagnostic(classifyGuardString(cve202665346Guard).Class) {
		t.Fatalf("size-arithmetic guard must remain diagnostic")
	}
	if !GuardStringClassIsDiagnostic("") {
		t.Fatalf("empty class must default to diagnostic (no silent demotion of legacy leads)")
	}
}

// Measured FP (source request 2026-10-08-variantdiff-printf-specifier-normalization):
// ImageIO 25G76 -> 26A428 retyped "[%ld * %ld]" to "[%u * %u]" while the guarding
// umull/tst/b.ne stayed byte-equivalent. A retyped interpolation is not a new guard.
func TestCStringRetypedPrintfSpecifierIsNotAnAddition(t *testing.T) {
	image := "/System/Library/Frameworks/ImageIO.framework/ImageIO"
	oldStrings := []IPSWStringFingerprint{
		{Image: image, Address: "0x18d9565a0", Value: "*** ERROR: lumaPlaneSize overflow [%ld * %ld]\n"},
		{Image: image, Address: "0x18d9565cf", Value: "*** ERROR: chromaPlaneSize overflow [%ld * %ld]\n"},
	}
	newStrings := []IPSWStringFingerprint{
		{Image: image, Address: "0x18d9665a0", Value: "*** ERROR: lumaPlaneSize overflow [%u * %u]\n"},
		{Image: image, Address: "0x18d9665cf", Value: "*** ERROR: chromaPlaneSize overflow [%u * %u]\n"},
	}
	if leads := BuildIPSWStringDiffLeads(oldStrings, newStrings, IPSWCrossVersionDiffInput{}); len(leads) != 0 {
		t.Fatalf("printf retype produced %d false addition(s): %+v", len(leads), leads)
	}
}

// Opposite edge: folding specifiers must not hide a genuinely new guard that carries
// specifiers, nor collapse a second site of the same message (multiset counts).
func TestCStringNewGuardWithSpecifiersStillEmitted(t *testing.T) {
	image := "/System/Library/Frameworks/ImageIO.framework/ImageIO"
	oldStrings := []IPSWStringFingerprint{
		{Image: image, Address: "0x1000", Value: "*** ERROR: lumaPlaneSize overflow [%ld * %ld]\n"},
	}
	added := "*** ERROR: dst buffer size calculation overflow (%zu * %zu)\n"
	newStrings := []IPSWStringFingerprint{
		{Image: image, Address: "0x2000", Value: "*** ERROR: lumaPlaneSize overflow [%u * %u]\n"},
		{Image: image, Address: "0x2001", Value: added},
		{Image: image, Address: "0x2002", Value: "*** ERROR: lumaPlaneSize overflow [%lu * %lu]\n"},
	}
	leads := BuildIPSWStringDiffLeads(oldStrings, newStrings, IPSWCrossVersionDiffInput{})
	if len(leads) != 2 {
		t.Fatalf("leads=%d, want the new guard plus the second lumaPlaneSize site: %+v", len(leads), leads)
	}
	seen := map[string]bool{}
	for _, l := range leads {
		seen[l.Metadata["guard_string"]] = true
	}
	if !seen[added] {
		t.Fatalf("new guard with specifiers was folded away: %+v", leads)
	}
	if normalizeGuardStringDiffKey("100%d") == normalizeGuardStringDiffKey("100%s") {
		t.Fatalf("string conversion must not be folded with integer conversion")
	}
}

func TestImageUnchangedByUUID(t *testing.T) {
	const u = "94EDB2A6-E9BA-38EC-8019-40264A474D26"
	if !imageUnchangedByUUID(u, strings.ToLower(u)) {
		t.Fatal("equal UUIDs must mark the image unchanged")
	}
	for _, c := range [][2]string{{u, "11111111-E9BA-38EC-8019-40264A474D26"}, {"", u}, {u, ""}, {"", ""}} {
		if imageUnchangedByUUID(c[0], c[1]) {
			t.Fatalf("%v must fail open", c)
		}
	}
}

func TestBuildIPSWStringDiffLeadsNormalizesInternalSDKAndMidLiteralBuildRoots(t *testing.T) {
	image := "/System/Library/Frameworks/WebKit.framework/WebKit"
	sdk := func(h string) string {
		return "/AppleInternal/Library/BuildRoots/" + h + "/Applications/Xcode.app/Contents/Developer/Platforms/MacOSX.platform/Developer/SDKs/MacOSX27.3.Internal.sdk/usr/local/include/WebKitAdditions/WebPageProxyAdditionsImpl.cpp 50: Invalid message dispatched %s"
	}
	stub := func(h, line string) string {
		return "Unimplemented at /AppleInternal/Library/BuildRoots/" + h + "/Library/Caches/com.apple.xbs/TemporaryDirectory.X/Sources/AppStoreDaemon/Stubs/ASDDownloadQueueRequestOptions_macOS.m:" + line + " : Not supported on macOS"
	}
	oldS := []IPSWStringFingerprint{{Image: image, Address: "0x1", Value: sdk("4~OLD")}, {Image: image, Address: "0x2", Value: stub("4~OLD", "18")}}
	newS := []IPSWStringFingerprint{{Image: image, Address: "0x1", Value: sdk("4~NEW")}, {Image: image, Address: "0x2", Value: stub("4~NEW", "24")}}
	if leads := BuildIPSWStringDiffLeads(oldS, newS, IPSWCrossVersionDiffInput{}); len(leads) != 0 {
		t.Fatalf("build-root churn produced %d false addition(s): %+v", len(leads), leads)
	}
	// must still fire: a genuinely new literal under the SDK root.
	newS = append(newS, IPSWStringFingerprint{Image: image, Address: "0x3", Value: strings.Replace(sdk("4~NEW"), "WebPageProxyAdditionsImpl.cpp 50", "Other.cpp 7", 1)})
	if leads := BuildIPSWStringDiffLeads(oldS, newS, IPSWCrossVersionDiffInput{}); len(leads) != 1 {
		t.Fatalf("new SDK-header literal produced %d lead(s), want 1", len(leads))
	}
}
