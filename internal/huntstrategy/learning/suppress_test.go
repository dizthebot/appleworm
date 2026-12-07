package learning

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSuppressLiveDenylistGatesRawKeychainAliasOnly(t *testing.T) {
	SetDataRoot(filepath.Join("..", "..", "..", "data", "learning"))
	defer SetDataRoot("data/learning")

	refire := AttemptResult{Surface: "Sandboxed app reads raw Keychain files", Strategy: "v2-copy-observer-secret-recovery"}
	if !IsSuppressedLead(refire) {
		t.Fatalf("expected already-submitted VULN-23 raw-Keychain alias to be suppressed")
	}

	sibling := AttemptResult{Surface: "research-intel-keychain-material-leak", Strategy: "task-port-protected-process-memory-read"}
	if IsSuppressedLead(sibling) {
		t.Fatalf("expected unrelated Keychain process-memory sibling to remain huntable")
	}
}

func TestSuppressLiveDenylistGatesNehelperFreshAliasesOnly(t *testing.T) {
	SetDataRoot(filepath.Join("..", "..", "..", "data", "learning"))
	defer SetDataRoot("data/learning")

	refire := AttemptResult{Surface: "nehelper-CacheManager", Strategy: "fresh-packaged-runtime-proof"}
	if !IsSuppressedLead(refire) {
		t.Fatalf("expected submitted CacheManager command-1 fresh alias to be suppressed")
	}

	sibling := AttemptResult{Surface: "nehelper-CacheManager", Strategy: "cmd10-protected-data-control-upgrade"}
	if IsSuppressedLead(sibling) {
		t.Fatalf("expected CacheManager cmd10 protected-data sibling to remain huntable")
	}
}

func TestSuppressLiveDenylistGatesSubmittedUsdUVTextureProofFamilyOnly(t *testing.T) {
	SetDataRoot(filepath.Join("..", "..", "..", "data", "learning"))
	defer SetDataRoot("data/learning")

	refire := AttemptResult{Surface: "HydraRenderingService FDA file read bridge", Strategy: "appsandbox-qlthumbnail-usduvtexture-pixels"}
	if !IsSuppressedLead(refire) {
		t.Fatalf("expected submitted UsdUVTexture pixel-proof alias to be suppressed")
	}

	sibling := AttemptResult{Surface: "HydraRenderingService USD parser", Strategy: "usduvtexture-memory-safety-oob"}
	if IsSuppressedLead(sibling) {
		t.Fatalf("expected USD memory-safety sibling to remain huntable")
	}
}

func TestSuppressLeadReadsConfiguredStore(t *testing.T) {
	dir := t.TempDir()
	writeStandingProtectionLedgerForTest(t, filepath.Join(dir, "suppress.json"), "suppress", "exact-leak-arm")
	SetDataRoot(dir)
	defer SetDataRoot("data/learning")

	if !IsSuppressedLead(AttemptResult{Surface: "surface", Strategy: "exact-leak-arm"}) {
		t.Fatalf("expected configured suppress token to match")
	}
}

// TestSuppressLiveDenylistGatesWasmGCBrOnCastCoverageAliasOnly pins the
// separator-spelling gap that let the coverage-flat recovery lane re-fire an
// already-suppressed arm. suppress.json carried the hyphenated
// "javascriptcore-wasmgc-br-on-cast-reserved-bit" spelling, but the coverage
// ledger names the same primitive with colons ("JavaScriptCore:wasm-gc:..."),
// so Contains() never matched and the duplicate DoS-ceiling arm stayed ungated.
func TestSuppressLiveDenylistGatesWasmGCBrOnCastCoverageAliasOnly(t *testing.T) {
	SetDataRoot(filepath.Join("..", "..", "..", "data", "learning"))
	defer SetDataRoot("data/learning")

	// Exact surface string the coverage-flat recovery lane emits for this cell.
	refire := AttemptResult{
		Surface:  "coverage recovery / type-confusion / differential / JavaScriptCore:wasm-gc:br-on-cast-reserved-bit",
		Strategy: "coverage-flat-recovery",
	}
	if !IsSuppressedLead(refire) {
		t.Fatalf("expected duplicate WasmGC br_on_cast reserved-bit coverage alias to be suppressed")
	}

	// The original hyphenated spelling must keep matching too.
	if !IsSuppressedLead(AttemptResult{Surface: "javascriptcore-wasmgc-br-on-cast-reserved-bit", Strategy: "type-confusion-conversion"}) {
		t.Fatalf("expected original hyphenated WasmGC br_on_cast token to stay suppressed")
	}

	// Opposite edge: a different WasmGC opcode is a genuinely new primitive and
	// must stay huntable — the token may not swallow the whole WasmGC surface.
	sibling := AttemptResult{
		Surface:  "coverage recovery / type-confusion / differential / JavaScriptCore:wasm-gc:array-copy-bounds",
		Strategy: "coverage-flat-recovery",
	}
	if IsSuppressedLead(sibling) {
		t.Fatalf("expected unrelated WasmGC opcode sibling to remain huntable")
	}

	// Opposite edge: unrelated JavaScriptCore work stays huntable.
	jsc := AttemptResult{Surface: "JavaScriptCore:literal-parser", Strategy: "type-confusion-runtime"}
	if IsSuppressedLead(jsc) {
		t.Fatalf("expected unrelated JavaScriptCore surface to remain huntable")
	}
}

// TestStandingProtectionSurvivesPerCycleStrategyRenaming is the paired adversarial test for the
// standing-protection half of the arm-identity defect. The operator remedy for an already-submitted
// arm is "add a PRECISE surface/strategy token to the denylist". That remedy was unfollowable while
// the loop re-minted the strategy with a fresh cycle counter each run: the plain-substring gate
// (IsSuppressedLead) and the token-SEQUENCE gate (IsSubmittedSurface) both break on the interleaved
// counter, so the precise token never bites and the duplicate re-banks reward.
func TestStandingProtectionSurvivesPerCycleStrategyRenaming(t *testing.T) {
	dir := t.TempDir()
	learnDir := filepath.Join(dir, "learning")
	if err := os.MkdirAll(learnDir, 0o755); err != nil {
		t.Fatal(err)
	}
	writeStandingProtectionLedgerForTest(t, filepath.Join(learnDir, "suppress.json"), "suppress",
		"sipon-twelve-byte-boundary-leak")
	writeStandingProtectionLedgerForTest(t, filepath.Join(dir, "submitted_surfaces.json"), "submitted-surfaces",
		"sipon-twelve-byte-boundary-leak",
		"apple-cve-cve-2026-28943-macos-14-8-7-iohidfamily")
	SetDataRoot(learnDir)
	defer SetDataRoot("data/learning")

	surface := "smbfs xsym short-read uninitialized kalloc tail"

	// RED: every per-cycle respelling of the submitted strategy is gated by the ONE precise token.
	for _, strategy := range []string{
		"sipon-twelve-byte-boundary-leak",
		"sipon-twelve-byte-boundary-leak-cycle35",
	} {
		r := AttemptResult{Surface: surface, Strategy: strategy}
		if !IsSuppressedLead(r) {
			t.Errorf("IsSuppressedLead missed per-cycle alias %q", strategy)
		}
		if !IsSubmittedSurface(r) {
			t.Errorf("IsSubmittedSurface missed per-cycle alias %q", strategy)
		}
	}

	// GREEN / opposite edge: a genuinely different experiment on the SAME surface stays huntable,
	// otherwise the fix would silently kill live work.
	for _, strategy := range []string{
		"sipon-1055-twelve-byte-boundary-leak",
		"sipon-1099-twelve-byte-boundary-leak",
		"sipon-1101-eleven-byte-boundary-leak",
		"double-free-kfree-data-two-thread",
	} {
		r := AttemptResult{Surface: surface, Strategy: strategy}
		if IsSuppressedLead(r) {
			t.Errorf("IsSuppressedLead over-suppressed distinct experiment %q", strategy)
		}
		if IsSubmittedSurface(r) {
			t.Errorf("IsSubmittedSurface over-suppressed distinct experiment %q", strategy)
		}
	}

	// MUST-STILL-MATCH: a digit-bearing token keeps matching its raw haystack (needles are never
	// canonicalized, so no pre-existing gate can regress)...
	if !IsSubmittedSurface(AttemptResult{Surface: "apple-cve-cve-2026-28943-macos-14-8-7-iohidfamily", Strategy: "variant-diff"}) {
		t.Fatalf("digit-bearing submitted token regressed on its exact raw surface")
	}
	// ...and a NEIGHBOURING CVE row must not be swept up by digit stripping.
	if IsSubmittedSurface(AttemptResult{Surface: "apple-cve-cve-2026-28944-macos-14-8-7-iohidfamily", Strategy: "variant-diff"}) {
		t.Fatalf("distinct CVE row falsely suppressed — digit-tuple guard failed")
	}
}

// TestSuppressLeadMatchesLedgerTokenAcrossSurfaceStrategySeam pins the separator-seam class that
// made curated suppress.json tokens silently dead.
//
// Observed defect: suppress.json carries
// "nehelper-cachemanager-command8-controlled-boundary" (dash-joined, one identity). The live
// bandit arm is Surface="nehelper CacheManager" + Strategy="command8-controlled-boundary", so the
// haystack IsSuppressedLead built was "nehelper cachemanager command8-controlled-boundary" — the
// dash-joined token can never be a substring of it, because the surface/strategy join is a SPACE.
// The gate therefore never bit and the arm banked mean reward 5.00 over the live ledger while the
// operator believed it was suppressed. The crash/flag half of the same gate (IsSubmittedSurface)
// was already token-normalized and did not have this hole; only the leak half compared raw bytes.
//
// Measured on the live 1061-arm strategy ledger: IsSuppressedLead 1 -> 2 arms, and the single
// newly-gated arm is exactly the one suppress.json names. No other arm changed state.
func TestSuppressLeadMatchesLedgerTokenAcrossSurfaceStrategySeam(t *testing.T) {
	SetDataRoot(filepath.Join("..", "..", "..", "data", "learning"))
	defer SetDataRoot("data/learning")

	// RED before the fix: the dash-joined ledger token vs the space-joined surface/strategy seam.
	refire := AttemptResult{Surface: "nehelper CacheManager", Strategy: "command8-controlled-boundary"}
	if !IsSuppressedLead(refire) {
		t.Fatalf("expected suppress.json command8-controlled-boundary token to bite across the surface/strategy seam")
	}

	// Opposite edge 1: the sibling arms on the SAME surface are distinct experiments and must stay
	// huntable. A whole-surface blanket suppression here would be a worse defect than the leak.
	for _, strategy := range []string{
		"command8-current-negative-control",
		"sibling-command-audit",
		"cmd10-protected-data-control-upgrade",
	} {
		sibling := AttemptResult{Surface: "nehelper CacheManager", Strategy: strategy}
		if IsSuppressedLead(sibling) {
			t.Fatalf("expected sibling CacheManager arm %q to remain huntable", strategy)
		}
	}

	// Opposite edge 2: the token's words present but NOT contiguous must not match. Sequence
	// matching, never bag-of-words.
	scrambled := AttemptResult{Surface: "nehelper CacheManager", Strategy: "boundary-controlled-command8"}
	if IsSuppressedLead(scrambled) {
		t.Fatalf("expected non-contiguous token words to stay huntable")
	}
}

// TestSuppressLeadSeamNormalizationIsAdditiveOnly is the must-still-fail half: the new structured
// matcher may only ADD matches for multi-word needles that appear as a contiguous token sequence.
// A one-word needle keeps its pre-existing substring semantics and gains no new blast radius, and
// an unrelated surface must stay huntable with a populated ledger.
func TestSuppressLeadSeamNormalizationIsAdditiveOnly(t *testing.T) {
	dir := t.TempDir()
	writeStandingProtectionLedgerForTest(t, filepath.Join(dir, "suppress.json"), "suppress",
		"alpha-beta-gamma-sink")
	SetDataRoot(dir)
	defer SetDataRoot("data/learning")

	// Every separator spelling of the SAME identity is one identity.
	for _, r := range []AttemptResult{
		{Surface: "alpha beta", Strategy: "gamma-sink"},
		{Surface: "alpha/beta", Strategy: "gamma:sink"},
		{Surface: "alpha_beta_gamma_sink", Strategy: "replay"},
		{Surface: "lane", Strategy: "alpha-beta-gamma-sink-cycle12"},
	} {
		if !IsSuppressedLead(r) {
			t.Fatalf("expected seam spelling %q/%q to match one curated identity", r.Surface, r.Strategy)
		}
	}

	// Must still fail: a strict prefix of the needle is a different, narrower identity.
	if IsSuppressedLead(AttemptResult{Surface: "alpha beta", Strategy: "gamma-source"}) {
		t.Fatalf("expected partial-token overlap to stay huntable")
	}
	// Must still fail: unrelated work with a populated ledger is never suppressed.
	if IsSuppressedLead(AttemptResult{Surface: "delta", Strategy: "epsilon-probe"}) {
		t.Fatalf("expected unrelated arm to stay huntable")
	}
}

func TestSuppressLiveDenylistGatesSharedfilelistdCasefoldOnly(t *testing.T) {
	SetDataRoot(filepath.Join("..", "..", "..", "data", "learning"))
	defer SetDataRoot("data/learning")

	// Apple closed OE9000000000076 "unable to identify a security issue" for the
	// sharedfilelistd case-folding list-id gate bug (package 1788099527,
	// PACKAGE_STATUS=suppressed/apple-no-security-issue). The bandit re-earned reward
	// 5.00 on three ungated replay aliases because no precise needle named the strategy.
	for _, strat := range []string{
		"sharedfilelistd-casefold-current-build-replay",
		"sharedfilelistd-casefold-current-build-replay-bounded",
		"sharedfilelistd-casefold-current-build-replay-cycle35",
	} {
		refire := AttemptResult{Surface: "LaunchServices/TCC", Strategy: strat}
		if !IsSuppressedLead(refire) {
			t.Fatalf("expected triaged-dead sharedfilelistd casefold alias %q to be suppressed", strat)
		}
	}

	// A genuinely different primitive on the same daemon stays huntable: the precise
	// two-token needle must not blanket the whole sharedfilelistd surface.
	sibling := AttemptResult{Surface: "LaunchServices/TCC", Strategy: "sharedfilelistd-xpc-handler-oob-write"}
	if IsSuppressedLead(sibling) {
		t.Fatalf("expected sharedfilelistd memory-safety sibling to remain huntable")
	}
}

func TestSuppressLiveDenylistGatesTerminalRewardReFireArms(t *testing.T) {
	SetDataRoot(filepath.Join("..", "..", "..", "data", "learning"))
	defer SetDataRoot("data/learning")

	// Terminal (operator-suppressed / insufficient-impact) packages whose bandit arms
	// kept banking reward=5 because no precise needle named their strategy.
	gated := []AttemptResult{
		{Surface: "remotemanagementd-store-xpc", Strategy: "trust-boundary-audit"},
		{Surface: "sideeffect:tcc", Strategy: "documentrevisions-appsandbox-sipon-reestablish"},
	}
	for _, g := range gated {
		if !IsSuppressedLead(g) {
			t.Fatalf("expected terminal arm %s/%s to be suppressed", g.Surface, g.Strategy)
		}
	}

	// Open siblings must stay huntable: the store-xpc needle must not gate the ScreenSharing
	// RemoteManagement sibling-missing-caller-check-census hold, and the documentrevisions
	// needle must not gate a higher-impact non-replay strategy.
	open := []AttemptResult{
		{Surface: "ScreenSharing / RemoteManagement", Strategy: "sibling-missing-caller-check-census"},
		{Surface: "sideeffect:tcc", Strategy: "documentrevisions-protected-bytes-cross-user"},
	}
	for _, o := range open {
		if IsSuppressedLead(o) {
			t.Fatalf("expected open sibling %s/%s to remain huntable", o.Surface, o.Strategy)
		}
	}
}

// TestSuppressGatesSmbfsXsymLeakFamilyNotDosSibling verifies the 2026-10-03 curated
// suppress token collapses the whole smbfs XSym uninitialized-kalloc-tail LEAK family
// (13 byte-boundary arms twelve->one byte, all re-earning crash reward=5 from the
// incidental zone-bound DoS panic) with one seven-token needle, while leaving the
// distinct hostile-server cache-race / length-desync kernel-panic sibling huntable.
// The leak is KILLED-FP: oracle-tautology loopback + by-design zero-on-free tail.
func TestSuppressGatesSmbfsXsymLeakFamilyNotDosSibling(t *testing.T) {
	SetDataRoot(filepath.Join("..", "..", "..", "data", "learning"))
	defer SetDataRoot("data/learning")

	// Every byte-boundary variant of the disproved leak primitive must gate.
	for _, strat := range []string{
		"sipon-1055-twelve-byte-boundary-leak",
		"sipon-1060-seven-byte-boundary-leak",
		"sipon-1063-four-byte-boundary-leak",
		"sipon-1066-one-byte-boundary-leak",
		"sipon-9999-future-byte-boundary-leak", // sweep must not re-inflate on new boundaries
	} {
		r := AttemptResult{Surface: "smbfs xsym short-read uninitialized kalloc tail", Strategy: strat}
		if !IsSuppressedLead(r) {
			t.Fatalf("expected disproved leak arm %s/%s to be suppressed", r.Surface, r.Strategy)
		}
	}

	// Opposite edge: the distinct DoS/desync kernel-panic sibling (separate surface) and
	// an unrelated smbfs directory-parse arm must stay huntable.
	open := []AttemptResult{
		{Surface: "smbfs XSym hostile-server reply", Strategy: "vm-xsym-cache-race-bounded"},
		{Surface: "smbfs-xsym-symlink-cache-length-desync-kernel-panic", Strategy: "sipon-1055-boundary"},
		{Surface: "smbfs", Strategy: "smb2-query-directory-nextentryoffset-underflow"},
	}
	for _, o := range open {
		if IsSuppressedLead(o) {
			t.Fatalf("expected open sibling %s/%s to remain huntable", o.Surface, o.Strategy)
		}
	}
}
