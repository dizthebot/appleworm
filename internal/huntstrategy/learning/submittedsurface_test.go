package learning

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func writeStandingProtectionLedgerForTest(t *testing.T, path, kind string, tokens ...string) {
	t.Helper()
	ledger := StandingProtectionLedger{Version: 1, Kind: kind}
	for _, token := range tokens {
		ledger.Entries = append(ledger.Entries, StandingProtectionEntry{Token: token})
	}
	raw, err := json.MarshalIndent(ledger, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, append(raw, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
}

func writeStandingProtectionEntriesForTest(t *testing.T, path, kind string, entries ...StandingProtectionEntry) {
	t.Helper()
	ledger := StandingProtectionLedger{Version: 1, Kind: kind, Entries: entries}
	raw, err := json.MarshalIndent(ledger, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, append(raw, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
}

// TestIsSubmittedSurface checks the crash/flag analogue leak suppress gate:
// exact surface/strategy tokens are suppressed, but lookalike substrings are not.
func TestIsSubmittedSurface(t *testing.T) {
	dir := t.TempDir()
	learnDir := filepath.Join(dir, "learning")
	if err := os.MkdirAll(learnDir, 0o755); err != nil {
		t.Fatal(err)
	}

	// submitted_surfaces.json lives one directory ABOVE learning store (data/).
	writeStandingProtectionLedgerForTest(t, filepath.Join(dir, "submitted_surfaces.json"), "submitted-surfaces", "exr_cc", "fuzz:exr dimprod", "cche")

	SetDataRoot(learnDir)
	defer SetDataRoot("data/learning")

	hit := []AttemptResult{
		{Surface: "crashwatch:exr_cc", Strategy: "out-of-process"},
		{Surface: "crashwatch:exr_cc", Strategy: "heap-spray-readback"},
		{Surface: "fuzz:exr", Strategy: "dimprod"},
		{Surface: "crypto-deserialize-underflow", Strategy: "cche"},
	}
	for _, r := range hit {
		if !IsSubmittedSurface(r) {
			t.Errorf("expected SUBMITTED match surface=%q strategy=%q", r.Surface, r.Strategy)
		}
	}

	miss := []AttemptResult{
		{Surface: "fuzz:exr", Strategy: "fresh-n-pull"},
		{Surface: "fuzz:exr", Strategy: "createdecompressedloc"},
		{Surface: "fuzz:exr", Strategy: "dimproductive"},
		{Surface: "crypto-deserialize-underflow", Strategy: "cche-v2"},
	}
	for _, r := range miss {
		if IsSubmittedSurface(r) {
			t.Errorf("expected NEW/UNSUBMITTED miss surface=%q strategy=%q", r.Surface, r.Strategy)
		}
	}
}

func TestSubmittedAppleRAIDAliasArmsStayScoped(t *testing.T) {
	SetDataRoot(filepath.Join("..", "..", "..", "data", "learning"))
	defer SetDataRoot("data/learning")
	for _, arm := range []AttemptResult{
		{Surface: "appleraid-lvg-diskimage", Strategy: "kernel-grammar-harness-lane"},
		{Surface: "AppleRAID", Strategy: "lve-adjacent-cstring-signature-v5"},
		// idx1024 volumeCount write re-fire of ticket OE900000000080 (both arm spellings).
		{Surface: "AppleRAID", Strategy: "initializevolumes-oobwrite-idx1024-rebuild-current-build"},
		{Surface: "appleraid-lvg-diskimage", Strategy: "initializevolumes-oobwrite-idx1024-rebuild-current-build"},
	} {
		if !IsSubmittedSurface(arm) {
			t.Errorf("submitted AppleRAID alias remains ungated: %+v", arm)
		}
	}
	for _, arm := range []AttemptResult{
		{Surface: "AppleRAID", Strategy: "new-independent-primitive"},
		{Surface: "appleraid-lvg-diskimage", Strategy: "distinct-volume-header-parser"},
		// Live draft packages on distinct primitives must stay huntable.
		{Surface: "AppleRAID", Strategy: "contenthint-array-oversized-header-overflow-oobread-v52"},
		{Surface: "appleraid-lvg-diskimage", Strategy: "type-confused-serialize"},
	} {
		if IsSubmittedSurface(arm) {
			t.Errorf("unrelated AppleRAID arm was gated: %+v", arm)
		}
	}
}

func TestIsSubmittedSurfaceReadsPortalImport(t *testing.T) {
	dir := t.TempDir()
	learnDir := filepath.Join(dir, "learning")
	if err := os.MkdirAll(learnDir, 0o755); err != nil {
		t.Fatal(err)
	}
	writeStandingProtectionLedgerForTest(t, filepath.Join(dir, "submitted_surfaces.json"), "submitted-surfaces")
	writeStandingProtectionLedgerForTest(t, filepath.Join(dir, "submitted_surfaces_portal_2026_07_10.json"), "submitted-surfaces-portal", "quicklook-usd-mail-attachment-pixels")
	SetDataRoot(learnDir)
	defer SetDataRoot("data/learning")
	if !IsSubmittedSurface(AttemptResult{Surface: "QuickLook USD Mail attachment", Strategy: "pixels"}) {
		t.Fatalf("expected submitted portal import token to gate matching surface/strategy")
	}
	if IsSubmittedSurface(AttemptResult{Surface: "QuickLook USD parser", Strategy: "fresh-hydra-oob"}) {
		t.Fatalf("expected unrelated QuickLook USD sibling to stay huntable")
	}
}

func TestSubmittedSurfaceGatesASOctaneDeputyAliasButKeepsNewPrimitives(t *testing.T) {
	SetDataRoot(filepath.Join("..", "..", "..", "data", "learning"))
	defer SetDataRoot("data/learning")

	refire := AttemptResult{Surface: "ios 23F84 ASOctaneSupport", Strategy: "trust-boundary-audit"}
	if !IsSubmittedSurface(refire) {
		t.Fatalf("expected submitted ASOctaneSupport deputy-read alias to be gated: %+v", refire)
	}

	for _, sibling := range []AttemptResult{
		{Surface: "ASOctaneSupport", Strategy: "memory-safety-oob"},
		{Surface: "ASOctaneSupport", Strategy: "xpc-write-primitive"},
		{Surface: "StoreKit", Strategy: "fresh-transaction-signature-bypass"},
	} {
		if IsSubmittedSurface(sibling) {
			t.Fatalf("expected distinct ASOctaneSupport/StoreKit sibling to remain huntable: %+v", sibling)
		}
	}
}

func TestIsSubmittedSurfaceMatchesStructuredComponentBoundaryPrimitive(t *testing.T) {
	dir := t.TempDir()
	learnDir := filepath.Join(dir, "learning")
	if err := os.MkdirAll(learnDir, 0o755); err != nil {
		t.Fatal(err)
	}
	writeStandingProtectionEntriesForTest(t, filepath.Join(dir, "submitted_surfaces.json"), "submitted-surfaces", StandingProtectionEntry{
		ComponentClass: "lsd/iconservicesagent",
		Boundary:       "sandboxed-app-to-icon-render-deputy",
		Primitive:      "cfbundleiconfile-path-traversal",
		Ticket:         "OE90000000000021",
	})

	SetDataRoot(learnDir)
	defer SetDataRoot("data/learning")

	refire := AttemptResult{
		Surface:        "thumbnail-preview-path-traversal-file-read",
		Strategy:       "literal-dotdot-info-plist",
		ComponentClass: "lsd/iconservicesagent",
		Boundary:       "sandboxed app -> icon render deputy",
		Primitive:      "CFBundleIconFile path traversal",
	}
	if !IsSubmittedSurface(refire) {
		t.Fatalf("expected structured component/boundary/primitive match to gate submitted IconServices refire")
	}

	sibling := refire
	sibling.Primitive = "vcard-photo-uri-deputy"
	if IsSubmittedSurface(sibling) {
		t.Fatalf("expected sibling primitive under the same component/boundary to stay huntable")
	}
}

func TestIsSubmittedSurfaceDistinguishesRootCauseLocation(t *testing.T) {
	dir := t.TempDir()
	learnDir := filepath.Join(dir, "learning")
	if err := os.MkdirAll(learnDir, 0o755); err != nil {
		t.Fatal(err)
	}
	writeStandingProtectionEntriesForTest(t, filepath.Join(dir, "submitted_surfaces.json"), "submitted-surfaces", StandingProtectionEntry{
		ComponentClass:    "lsd/iconservicesagent",
		Boundary:          "sandboxed-app-to-icon-render-deputy",
		Primitive:         "cfbundleiconfile-path-traversal",
		RootCauseLocation: "IconServices:symlink-resolution",
		Ticket:            "OE-SYMLINK",
	})

	SetDataRoot(learnDir)
	defer SetDataRoot("data/learning")

	exactRefire := AttemptResult{
		ComponentClass:    "lsd/iconservicesagent",
		Boundary:          "sandboxed app -> icon render deputy",
		Primitive:         "CFBundleIconFile path traversal",
		RootCauseLocation: "IconServices:symlink-resolution",
	}
	if !IsSubmittedSurface(exactRefire) {
		t.Fatal("exact root-cause refire must match submitted structured identity")
	}

	distinctRootCause := exactRefire
	distinctRootCause.RootCauseLocation = "LaunchServices:CFBundleIconFile literal-dotdot join"
	if IsSubmittedSurface(distinctRootCause) {
		t.Fatal("distinct root-cause location under the same component/boundary/primitive must stay huntable")
	}
}

func TestObserveDowngradesStructuredSubmittedSurfaceBeforeRewardAndEscalation(t *testing.T) {
	dir := t.TempDir()
	learnDir := filepath.Join(dir, "learning")
	if err := os.MkdirAll(learnDir, 0o755); err != nil {
		t.Fatal(err)
	}
	writeStandingProtectionEntriesForTest(t, filepath.Join(dir, "submitted_surfaces.json"), "submitted-surfaces", StandingProtectionEntry{
		ComponentClass: "lsd/iconservicesagent",
		Boundary:       "sandboxed-app-to-icon-render-deputy",
		Primitive:      "cfbundleiconfile-path-traversal",
		Ticket:         "OE90000000000021",
	})

	SetDataRoot(learnDir)
	defer SetDataRoot("data/learning")
	evidence := writeTextEvidence(t, "leak.log", "baseline denied; daemon returned protected value\n")

	refire := AttemptResult{
		Lead:           "zero-click-scout:iconservices-reworded-refire",
		Surface:        "iconservices-cfbundleiconfile-path-traversal-file-read",
		Strategy:       "literal-dotdot-info-plist",
		Outcome:        "leaked",
		Novel:          true,
		Converted:      true,
		Evidence:       evidence,
		ComponentClass: "lsd/iconservicesagent",
		Boundary:       "sandboxed app -> icon render deputy",
		Primitive:      "CFBundleIconFile path traversal",
	}
	if rw := Observe(refire); rw != 0 {
		t.Fatalf("submitted structured refire reward=%v, want 0", rw)
	}
	if got := ConfirmedFindings(); len(got) != 0 {
		t.Fatalf("submitted structured refire must not enter findings sink: %+v", got)
	}
	if got := ListEscalations("open"); len(got) != 0 {
		t.Fatalf("submitted structured refire must not open escalation: %+v", got)
	}

	sibling := AttemptResult{
		Lead:           "fresh-vcard-photo-deputy",
		Surface:        "contacts-service-file-read",
		Strategy:       "vcard-photo-uri",
		Outcome:        "leaked",
		Novel:          true,
		Evidence:       evidence,
		ComponentClass: "lsd/iconservicesagent",
		Boundary:       "sandboxed app -> icon render deputy",
		Primitive:      "vcard-photo-uri-deputy",
	}
	if rw := Observe(sibling); rw != RewardLeak {
		t.Fatalf("distinct sibling primitive reward=%v, want %v", rw, RewardLeak)
	}
	if got := ConfirmedFindings(); len(got) != 1 || got[0].Primitive != sibling.Primitive {
		t.Fatalf("distinct sibling primitive should bank one finding with structured identity: %+v", got)
	}
	if got := ListEscalations("open"); len(got) != 1 || got[0].Primitive != sibling.Primitive {
		t.Fatalf("distinct sibling primitive should open one structured escalation: %+v", got)
	}
}

func TestSubmittedSurfaceLiveDenylistGatesAppleH264SWNALCount(t *testing.T) {
	SetDataRoot(filepath.Join("..", "..", "..", "data", "learning"))
	defer SetDataRoot("data/learning")

	r := AttemptResult{Surface: "iokit:AppleH264SW", Strategy: "nal-count-oob"}
	if !IsSubmittedSurface(r) {
		t.Fatalf("expected triaged-dead AppleH264SW nal-count-oob arm to match data/submitted_surfaces.json")
	}

	sibling := AttemptResult{Surface: "video-codec", Strategy: "h264-syntax-guided"}
	if IsSubmittedSurface(sibling) {
		t.Fatalf("expected broader video-codec H264 sibling work to remain ungated")
	}
}

func TestSubmittedSurfaceLiveDenylistGatesDeadUsdcatArmOnly(t *testing.T) {
	SetDataRoot(filepath.Join("..", "..", "..", "data", "learning"))
	defer SetDataRoot("data/learning")

	refire := AttemptResult{Surface: "crashwatch:usdcat", Strategy: "out-of-process"}
	if !IsSubmittedSurface(refire) {
		t.Fatalf("expected definitively folded usdcat-only arm to be suppressed")
	}

	sibling := AttemptResult{Surface: "HydraRenderingService USD parser", Strategy: "out-of-process-memory-safety-oob"}
	if IsSubmittedSurface(sibling) {
		t.Fatalf("expected distinct-victim USD memory-safety sibling to remain huntable")
	}
}

// TestSubmittedSurfaceGatesInstalldPackagedRefire pins the de-dup gate for the fully-packaged
// installd/PKCoreShove ancestor-symlink privesc (pkg 1783718139, gated-review, blocked only on a
// Commpage Target Flag). The privesc mechanic is proven and packaged; re-demonstrating it banks
// reward 2.75 for zero net-new progress. The precise 4-token strategy needle
// "ancestor symlink to launchdaemon" gates ONLY that re-demo. The live unblocking work
// (target-flag:commpage-user) and net-new PackageKit siblings MUST stay ungated.
func TestSubmittedSurfaceGatesInstalldPackagedRefire(t *testing.T) {
	SetDataRoot(filepath.Join("..", "..", "..", "data", "learning"))
	defer SetDataRoot("data/learning")

	refire := AttemptResult{Surface: "PackageKit installd/PKCoreShove", Strategy: "logic-privesc:ancestor-symlink-to-launchdaemon"}
	if !IsSubmittedSurface(refire) {
		t.Fatalf("expected packaged installd ancestor-symlink-to-launchdaemon re-demo to be gated")
	}

	// The Commpage Target Flag capture is the one net-new blocker; it must stay huntable.
	flagArm := AttemptResult{Surface: "PackageKit installd/PKCoreShove", Strategy: "target-flag:commpage-user"}
	if IsSubmittedSurface(flagArm) {
		t.Fatalf("expected installd target-flag:commpage-user conversion arm to remain ungated")
	}

	// A genuinely new installd/PackageKit strategy must remain huntable.
	sibling := AttemptResult{Surface: "PackageKit installd/PKCoreShove", Strategy: "fresh-toctou-double-fetch"}
	if IsSubmittedSurface(sibling) {
		t.Fatalf("expected net-new installd sibling strategy to remain ungated")
	}
}

// TestSubmittedSurfaceGatesPkgkitSynchronizedSwapRefire pins the de-dup gate for the OTHER
// alias of the same fully-packaged installd/PKCoreShove root-code-exec bug (canonical pkg
// 1783718139). outcomes.jsonl unix 1784031559 banked leaked reward=5 (novel/converted) on
// surface="chain-upgrade" strategy="pkgkit-privileged-consumer-synchronized-swap"; the later
// duplicate rejection (unix 1784116293) only caught a DIFFERENT surface wording, so the reward-5
// re-fire arm's surface+strategy tokens matched NO denylist token. The precise contiguous 5-token
// needle "pkgkit-privileged-consumer-synchronized-swap" gates ONLY that re-fire; the still-live
// SIP-on reverify lane and net-new PackageKit siblings MUST stay ungated.
func TestSubmittedSurfaceGatesPkgkitSynchronizedSwapRefire(t *testing.T) {
	SetDataRoot(filepath.Join("..", "..", "..", "data", "learning"))
	defer SetDataRoot("data/learning")

	refire := AttemptResult{Surface: "chain-upgrade", Strategy: "pkgkit-privileged-consumer-synchronized-swap"}
	if !IsSubmittedSurface(refire) {
		t.Fatalf("expected chain-upgrade/pkgkit-privileged-consumer-synchronized-swap re-fire to be gated")
	}

	reverify := AttemptResult{Surface: "chain-upgrade", Strategy: "pkgkit-sipon-reverify"}
	if IsSubmittedSurface(reverify) {
		t.Fatalf("expected pkgkit-sipon-reverify conversion lane to remain ungated")
	}

	siponRetry := AttemptResult{Surface: "race-toctou", Strategy: "pkgkit-privileged-consumer-sipon"}
	if IsSubmittedSurface(siponRetry) {
		t.Fatalf("expected pkgkit-privileged-consumer-sipon retry arm to remain ungated")
	}

	sibling := AttemptResult{Surface: "chain-upgrade", Strategy: "pkgkit-unprivileged-consumer-double-fetch"}
	if IsSubmittedSurface(sibling) {
		t.Fatalf("expected net-new PackageKit sibling strategy to remain ungated")
	}
}

// TestSubmittedSurfaceGatesInstalldShoveArbitraryWriteRefire pins the de-dup gate for the THIRD
// alias of the same fully-packaged installd/PKCoreShove root-code-exec bug (canonical pkg
// 1783718139). The bandit banked leaked reward=5 (novel) + 2x reward=2 on
// surface="PackageKit installd/PKCoreShove (com.apple.installd)"
// strategy="installd-shove-ancestor-symlink-arbitrary-write". The pre-existing
// [ancestor,symlink,to,launchdaemon] needle does NOT match this strategy (it says
// "arbitrary-write", not "to launchdaemon"), and pkgkit-privileged-consumer-synchronized-swap
// only gates the chain-upgrade wording, so this arm matched NO denylist token (runtime probe
// 2026-07-16: GATED=false). The precise contiguous 5-token needle
// [installd,shove,ancestor,symlink,arbitrary] gates ONLY this re-fire.
func TestSubmittedSurfaceGatesInstalldShoveArbitraryWriteRefire(t *testing.T) {
	SetDataRoot(filepath.Join("..", "..", "..", "data", "learning"))
	defer SetDataRoot("data/learning")

	for _, refire := range []AttemptResult{
		{Surface: "PackageKit installd/PKCoreShove (com.apple.installd)", Strategy: "installd-shove-ancestor-symlink-arbitrary-write"},
		{Surface: "PackageKit installd/PKCoreShove", Strategy: "installd-shove-ancestor-symlink-arbitrary-write"},
	} {
		if !IsSubmittedSurface(refire) {
			t.Fatalf("expected installd-shove-ancestor-symlink-arbitrary-write re-fire to be gated: %+v", refire)
		}
	}

	// The Commpage Target Flag conversion arm is the one net-new blocker; it must stay huntable.
	flagArm := AttemptResult{Surface: "PackageKit installd/PKCoreShove", Strategy: "target-flag:commpage-user"}
	if IsSubmittedSurface(flagArm) {
		t.Fatalf("expected installd target-flag:commpage-user conversion arm to remain ungated")
	}

	sibling := AttemptResult{Surface: "PackageKit installd/PKCoreShove", Strategy: "fresh-toctou-double-fetch"}
	if IsSubmittedSurface(sibling) {
		t.Fatalf("expected net-new installd sibling strategy to remain ungated")
	}
}

// TestSubmittedSurfaceGatesInstalldDistinctInvokerRefire pins the de-dup gate for the FOURTH
// alias family of the same fully-packaged installd/PKCoreShove root-code-exec bug (canonical pkg
// 1783718139): the GUI-distinct-invoker re-demo. outcomes.jsonl unix 1784245798 banked leaked
// reward=5 (novel/converted) on surface="race-toctou" strategy="race-toctou-gui-distinct-invoker-rce",
// and unix 1784242562 banked reward=2 on surface="installd preinstall-script-window TOCTOU,
// GUI-authorized distinct-invoker" strategy="race-toctou-gui-distinct-invoker". Both notes
// self-identify the SAME installd root-cause ("still same installd root-cause as prior REJECTED
// race-toctou submission"); the only novelty is the GUI-invoker framing, which none of the prior
// installd tokens match. The precise contiguous 2-token needle [distinct,invoker] gates ONLY the
// installd GUI-distinct-invoker re-demo family; distinct-ACTOR / distinct-victim siblings and the
// target-flag:commpage-user conversion arm MUST stay ungated.
func TestSubmittedSurfaceGatesInstalldDistinctInvokerRefire(t *testing.T) {
	SetDataRoot(filepath.Join("..", "..", "..", "data", "learning"))
	defer SetDataRoot("data/learning")

	for _, refire := range []AttemptResult{
		{Surface: "race-toctou", Strategy: "race-toctou-gui-distinct-invoker-rce"},
		{Surface: "installd preinstall-script-window TOCTOU, GUI-authorized distinct-invoker", Strategy: "race-toctou-gui-distinct-invoker"},
		{Surface: "installd preinstall-script TOCTOU distinct-invoker reframe", Strategy: "distinct-invoker-reframe"},
	} {
		if !IsSubmittedSurface(refire) {
			t.Fatalf("expected installd GUI-distinct-invoker re-fire to be gated: %+v", refire)
		}
	}

	// The Commpage Target Flag conversion arm is the one net-new blocker; it must stay huntable.
	flagArm2 := AttemptResult{Surface: "PackageKit installd/PKCoreShove", Strategy: "target-flag:commpage-user"}
	if IsSubmittedSurface(flagArm2) {
		t.Fatalf("expected installd target-flag:commpage-user conversion arm to remain ungated")
	}

	// distinct-ACTOR and distinct-victim siblings are genuinely different arms; they must stay huntable.
	for _, sib := range []AttemptResult{
		{Surface: "race-toctou", Strategy: "race-toctou:ancestor-symlink-distinct-actor"},
		{Surface: "chain-upgrade", Strategy: "distinct-victim-boundary-scope"},
		{Surface: "corebluetooth", Strategy: "corebluetooth-distinct-peer-capability"},
	} {
		if IsSubmittedSurface(sib) {
			t.Fatalf("expected distinct-actor/distinct-victim sibling to remain ungated: %+v", sib)
		}
	}
}

// TestSubmittedSurfaceGatesSharingdSideeffectTccRefire pins the de-dup gate for the sharingd
// sideeffect:tcc lead whose package (1783719788-sharingd-sideeffect-tcc) is QUARANTINED dead
// (package-lint: EDIT placeholder + uncaptured Target Flag + chain-only metadata, analyst risk=75),
// yet the arm re-earned leaked reward=5 (novel) on surface="sharingd" strategy="sideeffect:tcc"
// (runtime probe 2026-07-16: GATED=false). Because "sideeffect:tcc" is a GENERIC surface shared by
// dozens of live daemons, the gate is the precise contiguous 3-token needle [sharingd,sideeffect,tcc]:
// it must gate ONLY this pair and leave every other daemon's sideeffect:tcc arm AND the un-shipped
// DRAFT sharingd/nsxpc-companion-manager (pkg 1783716151) huntable.
func TestSubmittedSurfaceGatesSharingdSideeffectTccRefire(t *testing.T) {
	SetDataRoot(filepath.Join("..", "..", "..", "data", "learning"))
	defer SetDataRoot("data/learning")

	refire := AttemptResult{Surface: "sharingd", Strategy: "sideeffect:tcc"}
	if !IsSubmittedSurface(refire) {
		t.Fatalf("expected sharingd/sideeffect:tcc quarantined-package re-fire to be gated")
	}

	// The un-shipped DRAFT sharingd arm must stay huntable.
	draft := AttemptResult{Surface: "sharingd", Strategy: "nsxpc-companion-manager"}
	if IsSubmittedSurface(draft) {
		t.Fatalf("expected un-shipped DRAFT sharingd/nsxpc-companion-manager to remain ungated")
	}

	// Every OTHER daemon's sideeffect:tcc arm must stay huntable (generic surface not over-suppressed).
	for _, other := range []AttemptResult{
		{Surface: "recentsd", Strategy: "sideeffect:tcc"},
		{Surface: "suggestd", Strategy: "sideeffect:tcc"},
		{Surface: "spotlight", Strategy: "spotlight-calendar-event-content"},
		{Surface: "sharingd", Strategy: "spoofed-injection:hotspot-enable"},
	} {
		if IsSubmittedSurface(other) {
			t.Fatalf("expected non-quarantined sideeffect:tcc arm to remain ungated: %+v", other)
		}
	}
}

func TestSubmittedSurfaceGatesCalaccessdCADObjectIDRefire(t *testing.T) {
	SetDataRoot(filepath.Join("..", "..", "..", "data", "learning"))
	defer SetDataRoot("data/learning")

	for _, refire := range []AttemptResult{
		{Surface: "sideeffect:tcc", Strategy: "calaccessd-forged-cadobjectid-write"},
		{Surface: "calaccessd", Strategy: "forged CADObjectID cross-entity write"},
		{Surface: "package-ready-calaccessd-forged-cadobjectid-write", Strategy: "submission-sync"},
	} {
		if !IsSubmittedSurface(refire) {
			t.Fatalf("expected submitted calaccessd forged-CADObjectID arm to be gated: %+v", refire)
		}
	}

	for _, sibling := range []AttemptResult{
		{Surface: "calaccessd", Strategy: "tcc-db-self-grant"},
		{Surface: "calaccessd", Strategy: "fresh-xpc-auth-bypass"},
		{Surface: "sideeffect:tcc", Strategy: "recentsd-forged-object-id"},
	} {
		if IsSubmittedSurface(sibling) {
			t.Fatalf("expected distinct calaccessd/TCC sibling to remain huntable: %+v", sibling)
		}
	}
}

// TestSubmittedSurfaceGatesDuplicateSelfAdmissionNote is the STRUCTURAL fix for the whole re-fire
// class: instead of chasing one surface/strategy token per alias AFTER a re-fire already banked +5
// (see the four installd + one sharingd tests above, each a reactive per-alias token), the gate now
// also reads the attempt NOTE. When a note self-admits the finding is the same already-submitted /
// rejected / packaged bug, it is gated regardless of what fresh surface/strategy alias it invents.
// The markers are high-precision multi-word phrases grounded in the real re-fire notes in
// data/learning/outcomes.jsonl; genuinely novel notes that merely reference prior context stay
// huntable.
func TestSubmittedSurfaceGatesDuplicateSelfAdmissionNote(t *testing.T) {
	SetDataRoot(filepath.Join("..", "..", "..", "data", "learning"))
	defer SetDataRoot("data/learning")

	// A re-fire under a BRAND-NEW surface/strategy that no denylist token matches, but whose note
	// self-admits the duplicate, must be gated by the note alone.
	for _, refire := range []AttemptResult{
		{Surface: "totally-fresh-surface-name", Strategy: "never-seen-alias-v9", Note: "Advanced ceiling for this variant; still same installd root-cause as prior REJECTED race-toctou submission so red-team folds it."},
		{Surface: "combined-vicinity", Strategy: "some-new-arc-alias", Note: "Class ceiling here is unchanged from submitted ticket 1783054645; corroborating sibling primitive, not a new ticket."},
		{Surface: "chain-upgrade", Strategy: "fresh-invoker-wording", Note: "matching the ceiling already demonstrated on the sibling ancestor-symlink ticket."},
		{Surface: "x", Strategy: "y", Note: "This is re-demonstrating the already-packaged installd mechanic."},
	} {
		if !IsSubmittedSurface(refire) {
			t.Fatalf("expected duplicate-self-admitting note to gate the re-fire regardless of surface/strategy: %+v", refire)
		}
	}

	// Genuinely NOVEL work must stay huntable even when it references prior context, a sibling, or a
	// ticket, as long as it does not admit being the same already-shipped bug.
	// NOTE: surfaces/strategies here are chosen to NOT match any live surface/strategy denylist token,
	// so the assertion isolates the note gate. (E.g. "AppleH264SW" would fail here because it is already
	// token-gated on line ~102 of submitted_surfaces.json, unrelated to the note gate under test.)
	for _, novel := range []AttemptResult{
		{Surface: "fresh-video-codec-x9", Strategy: "sei-oob-fresh", Note: "New OOB write in a sibling codec path; different faulting function than the submitted thumbnail ticket, distinct victim, novel primitive."},
		{Surface: "fresh-usd-primitive", Strategy: "hydra-heap-oob-new", Note: "Memory-safety OOB in a new arc string; not the confused-deputy leak, this corrupts the heap."},
		{Surface: "fresh-installer-surface", Strategy: "fresh-toctou-double-fetch", Note: "Distinct-actor double-fetch on a new field; separate root-cause from the ancestor-symlink write."},
		{Surface: "fresh-daemon-surface", Strategy: "nsxpc-new-entry", Note: "Un-shipped draft; still hunting the companion-manager XPC entry, no prior submission."},
		{Surface: "s-fresh", Strategy: "x-fresh", Note: ""},
	} {
		if IsSubmittedSurface(novel) {
			t.Fatalf("expected novel note (references prior context but no duplicate admission) to remain ungated: %+v", novel)
		}
	}

	// The gate's OWN downgrade annotation must not re-trigger the note gate (avoid self-feedback).
	downgraded := AttemptResult{Surface: "z", Strategy: "w", Note: "[gate: already-submitted surface (submitted_surfaces.json) — downgraded] not a new ticket wording that was appended earlier"}
	if IsSubmittedSurface(downgraded) {
		t.Fatalf("expected an already-downgraded note not to re-trigger the note gate: %+v", downgraded)
	}
}

// TestSubmittedSurfaceGatesAppleRAIDVolumeCountWriteDeliveryVariants pins the two delivery/grooming
// variants of the submitted AppleRAID LVG idx=1024 volumeCount OOB kernel-pointer write (package
// 1788888087, ticket OE900000000080, portal Reviewing) that previously banked ungated mean-reward 5.0
// (EXR CompressedInterleave4 re-fire class) because their token spellings — "volumecount" as one token
// and "donor holepunch writearm" — were not contiguous subsequences of any prior needle. The distinct
// AppleRAID OOB-READ draft arm must stay huntable.
func TestSubmittedSurfaceGatesAppleRAIDVolumeCountWriteDeliveryVariants(t *testing.T) {
	SetDataRoot(filepath.Join("..", "..", "..", "data", "learning"))
	defer SetDataRoot("data/learning")

	for _, refire := range []AttemptResult{
		{Surface: "appleraid-lvg-diskimage", Strategy: "appleraid-lvg-unclamped-volumecount"},
		{Surface: "appleraid-lvg-diskimage", Strategy: "appleraid-lvg-donor-holepunch-writearm"},
	} {
		if !IsSubmittedSurface(refire) {
			t.Fatalf("expected submitted AppleRAID volumeCount OOB-write delivery variant to be gated: %+v", refire)
		}
	}

	// Distinct AppleRAID OOB-READ primitive (pkg 1791172800) must remain huntable.
	for _, sibling := range []AttemptResult{
		{Surface: "AppleRAID", Strategy: "contenthint-array-oversized-header-overflow-oobread-v52"},
		{Surface: "appleraid-lvg-diskimage", Strategy: "contenthint-array-oversized-header-overflow-oobread"},
	} {
		if IsSubmittedSurface(sibling) {
			t.Fatalf("expected distinct AppleRAID OOB-READ sibling to remain huntable: %+v", sibling)
		}
	}
}
