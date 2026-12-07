package learning

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeAuditedCommpageReadEvidence(t *testing.T, mutate func(string) string) string {
	t.Helper()
	dir := t.TempDir()
	runPath := filepath.Join(dir, "run.txt")
	run := "BuildVersion: 26A5425a\nSystem Integrity Protection status: enabled.\n" +
		"TARGET_TRIGGER_SENT=1\nADAPTIVE_SECOND_TRIGGER peer_before=434\nADAPTIVE_SECOND_DONE peer_after=434\n" +
		"LEAKED_TARGET_VALUE=0x67dfbbd12c4a594e\nTRUTH_TARGET_VALUE=0x67dfbbd12c4a594e\n" +
		"TARGET_VALUE_MATCH=1 leaked=0x67dfbbd12c4a594e truth=0x67dfbbd12c4a594e\n" +
		"DISTINCT_VICTIM=ImageIOXPCService pid=434 alive=1\nCAPTURE_RESULT=COMMPAGE_ARBITRARY_READ\n"
	if err := os.WriteFile(runPath, []byte(run), 0o644); err != nil {
		t.Fatal(err)
	}
	runHash := fmt.Sprintf("%x", sha256.Sum256([]byte(run)))
	checks := []string{
		"sip-enabled", "guest-build-match", "dynamic-object-locator", "commpage-target-start",
		"unique-full-value-decode", "full-64-bit-leaked-value", "full-64-bit-truth-value",
		"leak-matches-independent-truth", "wrapper-match-oracle", "capture-result",
		"distinct-victim-alive", "same-victim-two-stage-read", "value-not-in-exploit-source",
		"value-not-in-wrapper-source", "value-not-in-seed", "exploit-does-not-call-truth-checker",
		"exploit-does-not-ingest-truth", "truth-check-runs-after-primitive", "package-provenance-match",
	}
	audit := "ETC_TARGET_FLAG_AUDIT=v1\nRUN_OUTPUT=" + runPath + "\nRUN_OUTPUT_SHA256=" + runHash + "\n" +
		"PACKAGE_SHA256=" + strings.Repeat("a", 64) + "\nEXPLOIT_SOURCE_SHA256=" + strings.Repeat("b", 64) +
		"\nWRAPPER_SOURCE_SHA256=" + strings.Repeat("c", 64) + "\nSEED_SHA256=" + strings.Repeat("d", 64) + "\n"
	for _, check := range checks {
		audit += "CHECK " + check + "=PASS\n"
	}
	audit += "CAPTURED_VALUE=0x67dfbbd12c4a594e\nCAPTURED_VICTIM_PID=434\nFLAG_CAPTURED=commpage-user:arbitrary-read\n"
	if mutate != nil {
		audit = mutate(audit)
	}
	auditPath := filepath.Join(dir, "audit.txt")
	if err := os.WriteFile(auditPath, []byte(audit), 0o644); err != nil {
		t.Fatal(err)
	}
	return auditPath
}

func TestAuditedCommpageArbitraryReadFlagAdmission(t *testing.T) {
	valid := writeAuditedCommpageReadEvidence(t, nil)
	r := AttemptResult{Outcome: "flagged", TargetFlag: "commpage-user", Primitive: "arbitrary-read", Evidence: valid, Note: "FLAG_CAPTURED=commpage-user:arbitrary-read"}
	if !HasArtifact(r) {
		t.Fatal("valid audited distinct-victim arbitrary read must be admitted without .ips")
	}

	untagged := r
	untagged.Primitive = ""
	if HasArtifact(untagged) {
		t.Fatal("audit transcript without typed arbitrary-read primitive must retain the .ips requirement")
	}

	badAudit := r
	badAudit.Evidence = writeAuditedCommpageReadEvidence(t, func(s string) string {
		return strings.Replace(s, "CHECK value-not-in-seed=PASS", "CHECK value-not-in-seed=FAIL", 1)
	})
	if HasArtifact(badAudit) {
		t.Fatal("audit with a failed anti-loopback check must be rejected")
	}

	mutations := []struct {
		name   string
		mutate func(string) string
	}{
		{"partial-width", func(s string) string {
			return strings.Replace(s, "CAPTURED_VALUE=0x67dfbbd12c4a594e", "CAPTURED_VALUE=0x2c4a594e", 1)
		}},
		{"victim-changed", func(s string) string {
			return strings.Replace(s, "CAPTURED_VICTIM_PID=434", "CAPTURED_VICTIM_PID=435", 1)
		}},
		{"missing-package-hash", func(s string) string {
			return strings.Replace(s, "PACKAGE_SHA256="+strings.Repeat("a", 64), "PACKAGE_SHA256=", 1)
		}},
		{"raw-hash-mismatch", func(s string) string {
			return strings.Replace(s, "RUN_OUTPUT_SHA256=", "RUN_OUTPUT_SHA256="+strings.Repeat("0", 64)+"\nORIGINAL_RUN_OUTPUT_SHA256=", 1)
		}},
	}
	for _, tc := range mutations {
		t.Run(tc.name, func(t *testing.T) {
			candidate := r
			candidate.Evidence = writeAuditedCommpageReadEvidence(t, tc.mutate)
			if HasArtifact(candidate) {
				t.Fatalf("invalid %s audit must be rejected", tc.name)
			}
		})
	}

	register := AttemptResult{Outcome: "flagged", TargetFlag: "commpage-user", Primitive: "register-control", Evidence: valid, Note: "FLAG_CAPTURED=commpage-user:register"}
	if HasArtifact(register) {
		t.Fatal("non-arbitrary-read commpage flag must still require a distinct-victim .ips")
	}
}

func TestReward(t *testing.T) {
	cases := []struct {
		name string
		r    AttemptResult
		want float64
	}{
		{"target flag captured", AttemptResult{Outcome: "flagged", Novel: true}, RewardTargetFlag},
		{"target flag converted known primitive", AttemptResult{Outcome: "flagged", Converted: true}, RewardTargetFlag},
		{"target flag re-confirm scores 0", AttemptResult{Outcome: "flagged"}, 0},
		{"novel crash", AttemptResult{Outcome: "crashed", Novel: true}, RewardNovelCrash},
		{"known crash re-fire scores 0 (anti-Goodhart)", AttemptResult{Outcome: "crashed"}, 0},
		{"known crash converted to higher impact", AttemptResult{Outcome: "crashed", Converted: true}, RewardConverted},
		{"novel leaked side-effect", AttemptResult{Outcome: "leaked", Novel: true}, RewardLeak},
		{"re-confirmed leak scores 0", AttemptResult{Outcome: "leaked"}, 0},
		{"leak converted to higher impact", AttemptResult{Outcome: "leaked", Converted: true}, RewardConverted},
		{"parsed", AttemptResult{Outcome: "parsed"}, RewardParsed},
		{"parsed+converted", AttemptResult{Outcome: "parsed", Converted: true}, RewardParsed + RewardConverted},
		{"runtime-positive hold (typed primitive)", AttemptResult{Outcome: "hold", Primitive: "arbitrary R/W"}, RewardHold},
		{"runtime-positive hold (typed boundary)", AttemptResult{Outcome: "hold", Boundary: "app-sandbox->root"}, RewardHold},
		{"bare hold scores nothing (no typed runtime-positive)", AttemptResult{Outcome: "hold"}, 0},
		{"rejected", AttemptResult{Outcome: "rejected"}, RewardRejected},
		{"infra excluded", AttemptResult{Outcome: "infra_error"}, 0},
		{"unknown excluded", AttemptResult{Outcome: "weird"}, 0},
	}
	for _, c := range cases {
		if got := Reward(c.r); got != c.want {
			t.Errorf("%s: Reward=%v want %v", c.name, got, c.want)
		}
	}
}

// Allocation must follow realized Apple outcomes. The realized verdict ledger holds zero accepted
// Target Flag submissions and two rejected ones (both loopback captures), while every realized win is a
// crash, leak, conversion, sandbox or TCC result. A captured flag therefore pays below a novel crash
// until Apple accepts a flag-backed submission; it stays positive because it is still a Gate-0 artifact.
func TestRewardTargetFlagBelowNovelCrashUntilAppleAcceptsAFlag(t *testing.T) {
	SetDataRoot(t.TempDir())
	flag := Reward(AttemptResult{Outcome: "flagged", Novel: true})
	crash := Reward(AttemptResult{Outcome: "crashed", Novel: true})
	if !(flag > 0 && flag < crash) {
		t.Fatalf("unproven flag reward %v must be positive and below novel crash %v", flag, crash)
	}
	if RewardTargetFlag >= RewardNovelCrash {
		t.Fatalf("RewardTargetFlag=%v must stay below RewardNovelCrash=%v", RewardTargetFlag, RewardNovelCrash)
	}
	// Rejected, pending and non-flag wins do not prove the flag class.
	RecordVerdict(AppleVerdict{Ticket: "OE-F1", Surface: "caf-channelmap", Status: "rejected", TargetFlag: "captured"})
	RecordVerdict(AppleVerdict{Ticket: "OE-F2", Surface: "avaudio-layout", Status: "pending", TargetFlag: "captured"})
	RecordVerdict(AppleVerdict{Ticket: "OE-C1", Surface: "h264-sw-oob", Status: "accepted", Tier: "B"})
	if got := Reward(AttemptResult{Outcome: "flagged", Novel: true}); got != flag {
		t.Fatalf("flag reward moved to %v without an accepted flag-backed verdict (was %v)", got, flag)
	}
}

func TestRewardTargetFlagRestoredOnceAppleAcceptsAFlagSubmission(t *testing.T) {
	SetDataRoot(t.TempDir())
	unproven := Reward(AttemptResult{Outcome: "flagged", Novel: true})
	RecordVerdict(AppleVerdict{Ticket: "OE-F3", Surface: "tcc-db-mutation", Status: "accepted", Tier: "B", TargetFlag: "captured"})
	if n := TargetFlagRealizedAccepts(); n != 1 {
		t.Fatalf("TargetFlagRealizedAccepts=%d, want 1", n)
	}
	proven := Reward(AttemptResult{Outcome: "flagged", Novel: true})
	if !(proven > RewardNovelCrash && proven > unproven) {
		t.Fatalf("a realized flag accept must restore the top reward: proven=%v unproven=%v crash=%v", proven, unproven, RewardNovelCrash)
	}
	if proven != RewardTargetFlagProven {
		t.Fatalf("proven flag reward=%v, want RewardTargetFlagProven=%v", proven, RewardTargetFlagProven)
	}
	// Converted known primitive follows the same rule; a bare re-confirm still scores 0.
	if got := Reward(AttemptResult{Outcome: "flagged", Converted: true}); got != RewardTargetFlagProven {
		t.Fatalf("converted flag reward=%v, want %v", got, RewardTargetFlagProven)
	}
	if got := Reward(AttemptResult{Outcome: "flagged"}); got != 0 {
		t.Fatalf("re-confirmed flag must score 0, got %v", got)
	}
}

// TargetFlag describes the submission, not a status row. A flag-backed ticket whose accepted row was
// hand-recorded without the field is still a flag accept, and a paid non-flag ticket never becomes one.
func TestTargetFlagRealizedAccepts_AttributeSticksToTicketAcrossStatusRows(t *testing.T) {
	SetDataRoot(t.TempDir())
	RecordVerdict(AppleVerdict{Unix: 100, Ticket: "OE-S1", Surface: "tcc-flag", Status: "pending", TargetFlag: "captured"})
	RecordVerdict(AppleVerdict{Unix: 200, Ticket: "OE-S1", Surface: "tcc-flag", Status: "accepted", Tier: "B"})
	RecordVerdict(AppleVerdict{Unix: 150, Ticket: "OE-S2", Surface: "leak-only", Status: "paid", Tier: "C", USD: 1000})
	if n := TargetFlagRealizedAccepts(); n != 1 {
		t.Fatalf("TargetFlagRealizedAccepts=%d, want exactly the flag-backed ticket (1)", n)
	}
	// Out-of-order ledger: the older row carries the flag, the newest row is the accept.
	SetDataRoot(t.TempDir())
	RecordVerdict(AppleVerdict{Unix: 500, Ticket: "OE-S3", Surface: "x", Status: "accepted", Tier: "C"})
	RecordVerdict(AppleVerdict{Unix: 400, Ticket: "OE-S3", Surface: "x", Status: "pending", TargetFlag: "Captured "})
	if n := TargetFlagRealizedAccepts(); n != 1 {
		t.Fatalf("out-of-order rows lost the flag attribute: TargetFlagRealizedAccepts=%d, want 1", n)
	}
}

func TestRecordAndTrend(t *testing.T) {
	SetDataRoot(t.TempDir())
	RecordOutcome(AttemptResult{Surface: "fuzz:exr", Strategy: "magic", Outcome: "parsed"})
	RecordOutcome(AttemptResult{Surface: "fuzz:exr", Strategy: "magic", Outcome: "crashed", Novel: true, FAR: "0x1234", Evidence: "crash.ips"})
	tr := RewardTrend(0)
	if tr.N != 2 {
		t.Fatalf("N=%d want 2", tr.N)
	}
	if tr.Crashes != 1 || tr.NovelCrashes != 1 {
		t.Fatalf("crashes=%d novel=%d want 1/1", tr.Crashes, tr.NovelCrashes)
	}
	if want := (RewardParsed + RewardNovelCrash) / 2; tr.MeanReward != want {
		t.Fatalf("mean=%v want %v", tr.MeanReward, want)
	}
	evs := readAll()
	if len(evs) != 2 || evs[1].FAR != "0x1234" || evs[1].Evidence != "crash.ips" {
		t.Fatalf("outcome evidence not persisted: %+v", evs)
	}
}

func TestOutcomeEventsForLeadUsesTrimmedExactLeadAndIsAppendIsolated(t *testing.T) {
	SetDataRoot(t.TempDir())
	RecordOutcome(AttemptResult{Surface: "s", Strategy: "a", Outcome: "parsed", Lead: " target-lead "})
	RecordOutcome(AttemptResult{Surface: "s", Strategy: "b", Outcome: "hold", Lead: "target-lead"})
	RecordOutcome(AttemptResult{Surface: "s", Strategy: "c", Outcome: "parsed", Lead: "target-lead-extra"})

	got := OutcomeEventsForLead(" target-lead ")
	if len(got) != 2 {
		t.Fatalf("events=%d want 2: %+v", len(got), got)
	}
	if got[0].Strategy != "a" || got[1].Strategy != "b" {
		t.Fatalf("wrong event order or scope: %+v", got)
	}

	got = append(got, OutcomeEvent{Lead: "target-lead", Strategy: "synthetic"})
	again := OutcomeEventsForLead("target-lead")
	if len(again) != 2 {
		t.Fatalf("append to returned slice mutated cached lead bucket: %+v", again)
	}
}

func TestRecordOutcomePersistsPreTargetBlocked(t *testing.T) {
	SetDataRoot(t.TempDir())
	RecordOutcome(AttemptResult{
		Surface:             "browser:WebKit",
		Strategy:            "leaf-selector-admission",
		Outcome:             "hold",
		Lead:                "apple-cve-cve-2026-28913-safari-26-5-webkit",
		Note:                "exact leaf selector missing before trigger",
		PreTargetBlocked:    true,
		PreTargetBlockedSet: true,
	})
	evs := readAll()
	if len(evs) != 1 {
		t.Fatalf("events=%d, want 1", len(evs))
	}
	if !evs[0].PreTargetBlockedSet || !evs[0].PreTargetBlocked {
		t.Fatalf("pre-target blocked state not persisted: %+v", evs[0])
	}
}

func TestRecordOutcomePersistsFailureSubtype(t *testing.T) {
	SetDataRoot(t.TempDir())
	RecordOutcome(AttemptResult{
		Surface:        "verify-vm",
		Strategy:       "runtime-admission",
		Outcome:        "infra_error",
		Lead:           "verify-vm:historical-base",
		FailureSubtype: "tart-vm",
	})
	evs := readAll()
	if len(evs) != 1 {
		t.Fatalf("events=%d, want 1", len(evs))
	}
	if evs[0].FailureSubtype != "tart-vm" {
		t.Fatalf("failure subtype=%q, want tart-vm", evs[0].FailureSubtype)
	}
}

func TestRecordOutcomePersistsStructuredDuplicateIdentity(t *testing.T) {
	SetDataRoot(t.TempDir())
	RecordOutcome(AttemptResult{
		Surface:           "iconservices-cfbundleiconfile-path-traversal-file-read",
		Strategy:          "literal-dotdot-info-plist",
		Outcome:           "parsed",
		ComponentClass:    "lsd/iconservicesagent",
		Boundary:          "sandboxed-app-to-icon-render-deputy",
		Primitive:         "cfbundleiconfile-path-traversal",
		RootCauseLocation: "LaunchServices:CFBundleIconFile-literal-dotdot-join",
	})
	evs := readAll()
	if len(evs) != 1 {
		t.Fatalf("events=%d, want 1", len(evs))
	}
	if evs[0].ComponentClass != "lsd/iconservicesagent" ||
		evs[0].Boundary != "sandboxed-app-to-icon-render-deputy" ||
		evs[0].Primitive != "cfbundleiconfile-path-traversal" ||
		evs[0].RootCauseLocation != "LaunchServices:CFBundleIconFile-literal-dotdot-join" {
		t.Fatalf("structured duplicate identity not persisted: %+v", evs[0])
	}
}

func TestFlaggedCountsAsArtifact(t *testing.T) {
	SetDataRoot(t.TempDir())
	RecordOutcome(AttemptResult{Surface: "targetflag:commpage", Strategy: "pc", Outcome: "flagged", Novel: true})
	tr := RewardTrend(0)
	if tr.Crashes != 1 || tr.NovelCrashes != 1 {
		t.Fatalf("flagged: artifacts=%d novel=%d want 1/1", tr.Crashes, tr.NovelCrashes)
	}
	if tr.MeanReward != RewardTargetFlag {
		t.Fatalf("flagged mean=%v want %v", tr.MeanReward, RewardTargetFlag)
	}
}

func TestLeakedCountsAsArtifact(t *testing.T) {
	SetDataRoot(t.TempDir())
	RecordOutcome(AttemptResult{Surface: "sideeffect:tcc", Strategy: "mdquery-gps", Outcome: "leaked", Novel: true})
	tr := RewardTrend(0)
	if tr.Crashes != 1 || tr.NovelCrashes != 1 {
		t.Fatalf("leaked: crashes=%d novel=%d want 1/1 (leaked must count as a Gate-0 artifact)", tr.Crashes, tr.NovelCrashes)
	}
	if tr.MeanReward != RewardLeak {
		t.Fatalf("leaked mean=%v want %v", tr.MeanReward, RewardLeak)
	}
}

// TestRewardTrendExcludesInfraError pins the Reward() doc contract: infra_error is a gridlocked-box
// outage, not a failed hunt lead (the false-wall rule), so it must not count toward the payoff mean or N.
func TestRewardTrendExcludesInfraError(t *testing.T) {
	SetDataRoot(t.TempDir())
	RecordOutcome(AttemptResult{Surface: "s", Strategy: "x", Outcome: "hold", Primitive: "reached primitive"})
	RecordOutcome(AttemptResult{Surface: "verify-vm", Strategy: "runtime", Outcome: "infra_error", FailureSubtype: "tart-vm"})
	tr := RewardTrend(0)
	if tr.N != 1 {
		t.Fatalf("N=%d, want 1 (infra_error must be excluded from the hunt trend)", tr.N)
	}
	if tr.MeanReward != RewardHold {
		t.Fatalf("mean=%v, want %v (infra_error zero must not drag the payoff mean)", tr.MeanReward, RewardHold)
	}
}

// TestRewardTrendKeepsRealNegatives is the opposite-edge guard: a genuine refused-input outcome
// (rejected, a real hunt attempt with negative reward) must STILL count, so the infra exclusion did not
// over-reach into legitimate negative learning.
func TestRewardTrendKeepsRealNegatives(t *testing.T) {
	SetDataRoot(t.TempDir())
	RecordOutcome(AttemptResult{Surface: "s", Strategy: "x", Outcome: "hold", Primitive: "reached primitive"})
	RecordOutcome(AttemptResult{Surface: "s", Strategy: "x", Outcome: "rejected"})
	tr := RewardTrend(0)
	if tr.N != 2 {
		t.Fatalf("N=%d, want 2 (rejected is a real hunt attempt and must count)", tr.N)
	}
	want := (RewardHold + RewardRejected) / 2
	if tr.MeanReward != want {
		t.Fatalf("mean=%v, want %v (rejected negative reward must remain in the mean)", tr.MeanReward, want)
	}
}

// TestRewardSinceExcludesInfraError pins the same exclusion on the scoped intervention-effectiveness
// path, so an infra outage after an intervention cannot confound its causal verdict.
func TestRewardSinceExcludesInfraError(t *testing.T) {
	SetDataRoot(t.TempDir())
	RecordOutcome(AttemptResult{Surface: "s", Strategy: "x", Outcome: "hold", Primitive: "reached primitive"})
	RecordOutcome(AttemptResult{Surface: "verify-vm", Strategy: "runtime", Outcome: "infra_error"})
	tr := RewardSince(0)
	if tr.N != 1 {
		t.Fatalf("N=%d, want 1 (infra_error must be excluded from intervention scoring)", tr.N)
	}
	if tr.MeanReward != RewardHold {
		t.Fatalf("mean=%v, want %v", tr.MeanReward, RewardHold)
	}
}

func TestOutcomeLedgerHandlesLongNotes(t *testing.T) {
	SetDataRoot(t.TempDir())
	longNote := strings.Repeat("runtime proof detail ", 70000)
	RecordOutcome(AttemptResult{Surface: "s", Strategy: "x", Outcome: "parsed", Note: longNote})
	evs := readAll()
	if len(evs) != 1 {
		t.Fatalf("expected one long-note outcome, got %d", len(evs))
	}
	if evs[0].Note != longNote {
		t.Fatalf("long outcome note was not preserved")
	}
}

func TestRewardTrendWindow(t *testing.T) {
	SetDataRoot(t.TempDir())
	for i := 0; i < 5; i++ {
		RecordOutcome(AttemptResult{Surface: "s", Strategy: "x", Outcome: "rejected"})
	}
	RecordOutcome(AttemptResult{Surface: "s", Strategy: "x", Outcome: "crashed", Novel: true})
	if tr := RewardTrend(1); tr.N != 1 || tr.NovelCrashes != 1 {
		t.Fatalf("window=1 got N=%d novel=%d want 1/1", tr.N, tr.NovelCrashes)
	}
}

// TestValidFARThreshold locks §9d: a fault address inside the reserved first page (< 0x1000) is a
// NULL / NULL+offset deref = recoverable DoS, never a controlled write. The old test accepted ANY
// non-zero hex, so far=0x2 (AppleH264SW nal-count-oob, 2026-06-14) banked reward-5.
func TestValidFARThreshold(t *testing.T) {
	cases := []struct {
		far  string
		want bool
	}{
		{"", false}, {"0x0", false}, {"0x2", false}, {"0xfff", false},
		{"0x1000", true}, {"0x1234", true}, {"0x171dd8020", true}, {"0xffffdcff", true},
		{"garbage", false},
	}
	for _, c := range cases {
		if got := validFAR(c.far); got != c.want {
			t.Errorf("validFAR(%q)=%v want %v", c.far, got, c.want)
		}
	}
}

// TestReadRecentOutcomeEventsReturnsNewestRows locks bounded recent-ledger order.
func TestReadRecentOutcomeEventsReturnsNewestRows(t *testing.T) {
	SetDataRoot(t.TempDir())
	for i := 0; i < 6; i++ {
		RecordOutcome(AttemptResult{Surface: "s", Strategy: string(rune('a' + i)), Outcome: "parsed"})
	}
	evs := readRecentOutcomeEvents(3)
	if len(evs) != 3 {
		t.Fatalf("expected 3 newest outcomes, got %d", len(evs))
	}
	got := evs[0].Strategy + evs[1].Strategy + evs[2].Strategy
	if got != "def" {
		t.Fatalf("expected newest outcomes in file order def, got %q", got)
	}
}

func TestReadRecentOutcomeEventsHandlesLongTailRows(t *testing.T) {
	SetDataRoot(t.TempDir())
	longNote := strings.Repeat("runtime proof detail ", 70000)
	RecordOutcome(AttemptResult{Surface: "s", Strategy: "old", Outcome: "parsed"})
	RecordOutcome(AttemptResult{Surface: "s", Strategy: "long", Outcome: "parsed", Note: longNote})
	RecordOutcome(AttemptResult{Surface: "s", Strategy: "new", Outcome: "crashed", Novel: true, FAR: "0x1234"})
	evs := readRecentOutcomeEvents(2)
	if len(evs) != 2 {
		t.Fatalf("expected 2 newest outcomes, got %d", len(evs))
	}
	got := evs[0].Strategy + evs[1].Strategy
	if got != "longnew" {
		t.Fatalf("expected long tail row plus newest row, got %q", got)
	}
	if evs[0].Note != longNote {
		t.Fatalf("long tail row note was not preserved")
	}
}

func TestReadRecentOutcomeEventsSkipsCorruptTailRows(t *testing.T) {
	SetDataRoot(t.TempDir())
	for i := 0; i < 4; i++ {
		RecordOutcome(AttemptResult{Surface: "s", Strategy: string(rune('a' + i)), Outcome: "parsed"})
	}
	f, err := os.OpenFile(outcomeFile(), os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString("{truncated-json\n")
	_ = f.Close()
	evs := readRecentOutcomeEvents(2)
	if len(evs) != 2 {
		t.Fatalf("expected 2 newest valid outcomes, got %d", len(evs))
	}
	got := evs[0].Strategy + evs[1].Strategy
	if got != "cd" {
		t.Fatalf("expected newest valid outcomes in file order cd, got %q", got)
	}
}

// TestCrashArtifactRejectsLowFAR locks low-FAR crash downgrading.
func TestCrashArtifactRejectsLowFAR(t *testing.T) {
	if HasArtifact(AttemptResult{Outcome: "crashed", FAR: "0x2", Novel: true}) {
		t.Fatalf("crashed FAR=0x2 must NOT be a Gate-0 artifact (NULL+offset deref, §9d)")
	}
	if HasArtifact(AttemptResult{Outcome: "crashed", FAR: "0x171dd8020", Novel: true}) {
		t.Fatalf("high FAR but NO .ips must NOT bank (fail-closed)")
	}
	if !HasArtifact(AttemptResult{Outcome: "crashed", FAR: "0x171dd8020", Novel: true, Evidence: writeCrashIPS(t)}) {
		t.Fatalf("high FAR WITH a distinct-victim .ips must be an artifact")
	}
}

func TestCrashArtifactAcceptsDistinctVictimControlledAddressRead(t *testing.T) {
	p := filepath.Join(t.TempDir(), "controlled-read.ips")
	raw := `{"bug_type":"309","incident_id":"TEST-CONTROLLED-READ"}` + "\n" +
		`{"procName":"ImageIOXPCService","procPath":"\/System\/Library\/Frameworks\/ImageIO.framework\/Versions\/A\/XPCServices\/ImageIOXPCService.xpc\/Contents\/MacOS\/ImageIOXPCService","faultingThread":0,"threads":[{"frames":[{"symbol":"CFRelease","imageIndex":0}],"threadState":{"far":{"value":4702111234474983753},"esr":{"value":2449473540}}}],"usedImages":[{"name":"CoreFoundation"}]}`
	if err := os.WriteFile(p, []byte(raw), 0o644); err != nil {
		t.Fatal(err)
	}
	if !HasArtifact(AttemptResult{Outcome: "crashed", FAR: "0x4141414141414149", Novel: true, Evidence: p}) {
		t.Fatalf("distinct-victim controlled-address read must clear crash Gate 0")
	}
}

// TestSipDependentHoldGate locks apple-verify-gates §2b: a SIP-dependent boundary finding
// (Gatekeeper / exec-policy / AMFI / SIP-gated) cannot bank a Gate-0 artifact from the
// permanently-SIP-off headless M2 unless it carries a genuine SIP-on verification marker.
// Prevents a headless SIP-off artifact (the 2026-07-10 Gatekeeper TOCTOU) being marked package-ready.
func TestSipDependentHoldGate(t *testing.T) {
	ips := writeCrashIPS(t)
	// A gatekeeper finding with an otherwise-valid distinct-victim crash artifact is HELD by §2b.
	gk := AttemptResult{Surface: "race-toctou-gatekeeper-quarantine-assess-exec-swap", Outcome: "crashed", FAR: "0x171dd8020", Novel: true, Evidence: ips}
	if HasArtifact(gk) {
		t.Fatalf("§2b: SIP-dependent (gatekeeper) finding w/o SIP-on verification must NOT bank an M2 artifact")
	}
	// The same finding, once verified on a real SIP-on target (operator marker), banks.
	gkVerified := gk
	gkVerified.Note = "reproduced on the real SIP-on GUI 25F84 Mac: SIP-ON VERIFIED, executed unattended"
	if !HasArtifact(gkVerified) {
		t.Fatalf("§2b: a SIP-on-verified gatekeeper finding with a valid artifact MUST bank")
	}
	// A non-SIP-dependent finding (App-Sandbox/TCC) with the same artifact is unaffected.
	sb := AttemptResult{Surface: "imk_xpc-appsandbox-keylog", Outcome: "crashed", FAR: "0x171dd8020", Novel: true, Evidence: ips}
	if !HasArtifact(sb) {
		t.Fatalf("§2b must NOT downgrade a non-SIP-dependent (App-Sandbox) finding with a valid artifact")
	}
	// Classifier unit: holds SIP-dependent identities, ignores App-Sandbox/TCC ones.
	for _, s := range []string{"gatekeeper", "syspolicyd-execpolicy", "amfi-bypass", "kext-load-race", "csrutil-toggle"} {
		if !sipDependentHold(AttemptResult{Surface: s}) {
			t.Errorf("sipDependentHold should hold SIP-dependent surface %q", s)
		}
	}
	for _, s := range []string{"imk_xpc-keylog", "airportd-gps-leak", "helpd-hiutil-file-read", "fuzz:exr"} {
		if sipDependentHold(AttemptResult{Surface: s}) {
			t.Errorf("sipDependentHold must NOT hold non-SIP-dependent surface %q", s)
		}
	}
}

func TestHasArtifactRejectsPlatformBinaryEntitlementArtifact(t *testing.T) {
	evidence := filepath.Join(t.TempDir(), "entitlement-readback.txt")
	if err := os.WriteFile(evidence, []byte("distinct Apple consumer readback\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	base := AttemptResult{
		Outcome:           "leaked",
		Novel:             true,
		Evidence:          evidence,
		Surface:           "Container Manager entitlement validation",
		AttackerSandboxed: true,
		EntitlementGated:  true,
	}
	platformBinary := base
	platformBinary.AttackerCSPlatformBinary = true
	if HasArtifact(platformBinary) {
		t.Fatal("an entitlement-gated artifact from a CS_PLATFORM_BINARY attacker must not bank")
	}
	if !HasArtifact(base) {
		t.Fatal("a non-platform-binary entitlement artifact with a real readback must remain admissible")
	}
	ordinarySandbox := platformBinary
	ordinarySandbox.EntitlementGated = false
	if !HasArtifact(ordinarySandbox) {
		t.Fatal("CS_PLATFORM_BINARY must not suppress unrelated non-entitlement sandbox findings")
	}
}

func TestSandboxLeakImpactProof(t *testing.T) {
	evidence := filepath.Join(t.TempDir(), "sandbox-readback.txt")
	if err := os.WriteFile(evidence, []byte("DIRECT_READ=DENIED\nXPC_READBACK=PRESENT\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	base := AttemptResult{
		Surface:           "App Sandbox confused deputy",
		Outcome:           "leaked",
		Novel:             true,
		Evidence:          evidence,
		AttackerSandboxed: true,
	}

	for _, impact := range []string{"", "unknown", "boundary-only", "attacker-controlled-fixture"} {
		attempt := base
		attempt.SandboxImpact = impact
		if sandboxLeakImpactProven(attempt) {
			t.Fatalf("sandbox impact %q must remain HOLD", impact)
		}
	}
	for _, impact := range []string{"victim-sensitive-data", "memory-disclosure", "security-state-change", "authorization-bypass"} {
		attempt := base
		attempt.SandboxImpact = impact
		if !sandboxLeakImpactProven(attempt) {
			t.Fatalf("real sandbox impact %q must remain admissible", impact)
		}
	}

	nonSandbox := base
	nonSandbox.AttackerSandboxed = false
	if !sandboxLeakImpactProven(nonSandbox) {
		t.Fatal("sandbox impact proof must not gate non-sandbox leak classes")
	}
}

// TestReadbackOracleHold catches the adi-killpath EACCES tautology (2026-08-16): a harness staged a
// root-owned victim at chmod 700, tested [[ -e victim ]] as uid 501, and banked the resulting
// "VICTIM_PRESENT=0" as a root-side delete. test -e returns false on EACCES, so the artifact was
// structurally true on every run — it survived 4 replays and DOUBLE_VERIFY. Only an explicit
// ORACLE_VALID assertion (the same uid+API sees the victim BEFORE the trigger) lifts the hold.
func TestReadbackOracleHold(t *testing.T) {
	cases := []struct {
		name string
		note string
		want bool
	}{
		{
			name: "absence claim with no oracle assertion",
			note: "DENIED_BASELINE=1 VICTIM_PRESENT=0 CONTROL_PRESENT=1 EFFECT=1 GATE0_ARTIFACT=ROOT_SIDE_SYMLINK_DELETE",
			want: true,
		},
		{
			name: "absence claim that proved its oracle",
			note: "ORACLE_VALID=1 DENIED_BASELINE=1 VICTIM_PRESENT=0 GATE0_ARTIFACT=ROOT_SIDE_SYMLINK_DELETE",
			want: false,
		},
		{
			name: "absence claim confirmed by a privileged oracle",
			note: "VICTIM_PRESENT=0; re-checked with a privileged-oracle-confirm pass via sudo test -e",
			want: false,
		},
		{
			name: "double-verify does not substitute for oracle validity",
			note: "DOUBLE_VERIFY=1 SIP-on replay: VICTIM_PRESENT=0 CONTROL_PRESENT=1",
			want: true,
		},
		{
			name: "positive-capture leak is unaffected",
			note: "captured 32 bytes of kernel heap: 0xffffff8012a4 — not attacker-supplied",
			want: false,
		},
		{
			name: "crash-style note is unaffected",
			note: "EXC_BAD_ACCESS in QuickLookThumbnailsAgent, FAR=0x171dd8020",
			want: false,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := readbackOracleHold(c.note, ""); got != c.want {
				t.Errorf("readbackOracleHold(%q)=%v want %v", c.note, got, c.want)
			}
		})
	}
}

// TestHasArtifactReadbackOracle proves the gate is wired into the Gate-0 mechanization: a leak whose
// only proof is an unvalidated absence readback must NOT bank even with a real evidence file.
func TestHasArtifactReadbackOracle(t *testing.T) {
	dir := t.TempDir()
	ev := filepath.Join(dir, "adi_boundary.txt")
	if err := os.WriteFile(ev, []byte("DENIED_BASELINE=1\nVICTIM_PRESENT=0 CONTROL_PRESENT=1 EFFECT=1\nGATE0_ARTIFACT=ROOT_SIDE_SYMLINK_DELETE\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	r := AttemptResult{Surface: "variant-map", Strategy: "adi-killpath-symlink", Outcome: "leaked", Evidence: ev}
	if HasArtifact(r) {
		t.Fatalf("§12: an absence readback with no ORACLE_VALID assertion must NOT bank as a Gate-0 artifact")
	}
	if got := artifactRejectionReason(r); !strings.Contains(got, "ORACLE_VALID") {
		t.Errorf("rejection reason should name the missing ORACLE_VALID assertion, got %q", got)
	}

	valid := filepath.Join(dir, "adi_oracle.txt")
	if err := os.WriteFile(valid, []byte("ORACLE_VALID=1 unprivileged test sees victim before trigger\nDENIED_BASELINE=1\nVICTIM_PRESENT=0 CONTROL_PRESENT=1\nGATE0_ARTIFACT=ROOT_SIDE_SYMLINK_DELETE\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	r.Evidence = valid
	if !HasArtifact(r) {
		t.Fatalf("§12: an absence readback that proved its oracle MUST still bank")
	}
}

// TestLeakSandboxSimulated catches the sandbox-exec airportd trap: a hand-rolled profile with
// (allow default) or an explicit mach-lookup grant is simulation, not a real App-Sandbox container.
func TestLeakSandboxSimulated(t *testing.T) {
	cases := []struct {
		name string
		note string
		want bool
	}{
		{
			name: "sandbox-exec with allow default",
			note: "Reproduced via sandbox-exec -p '(version 1)\n(allow default)\n' ./poc",
			want: true,
		},
		{
			name: "sandbox-exec with explicit mach-lookup grant",
			note: "sandbox-exec profile contains (allow mach-lookup (global-name \"com.apple.airportd\"))",
			want: true,
		},
		{
			name: "real App Sandbox app runtime proof",
			note: "Signed App-Sandbox .app reproduced the leak; codesign entitlements show com.apple.security.app-sandbox",
			want: false,
		},
		{
			name: "requires non-sandboxed helper",
			note: "Reach requires running the helper outside the sandbox; real container blocks the mach-lookup",
			want: true,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := leakSandboxSimulated(c.note, ""); got != c.want {
				t.Errorf("leakSandboxSimulated(%q)=%v want %v", c.note, got, c.want)
			}
		})
	}
}

// TestLeakSandboxSimulatedShippedProfileQuoteIsNotSimulation pins the FP fix: a verbatim quote
// of Apple's SHIPPED /System/Library/Sandbox/Profiles/application.sb grant stanza is primary-source
// proof the STOCK profile already allows the lookup, the OPPOSITE of a sandbox-exec simulation. It
// must NOT be flagged (it previously refused banking a real Gate-0 leak that cited it). The paired
// must-still-fail case keeps the same grant tokens behind an actual sandbox-exec custom profile
// flagged as simulation.
func TestLeakSandboxSimulatedShippedProfileQuoteIsNotSimulation(t *testing.T) {
	shipped := "Primary source: /System/Library/Sandbox/Profiles/application.sb contains\n(allow mach-lookup (global-name \"com.apple.logind\"))\nso the stock App Sandbox container already permits this lookup; no custom profile used."
	if leakSandboxSimulated(shipped, "") {
		t.Errorf("a quote of shipped application.sb (no sandbox-exec) must NOT be flagged as simulation: %q", shipped)
	}
	// Must-still-fail: the identical grant tokens under a real sandbox-exec custom profile remain a simulation.
	sim := "Reproduced via sandbox-exec -p '(version 1)\n(allow mach-lookup (global-name \"com.apple.logind\"))\n' ./poc"
	if !leakSandboxSimulated(sim, "") {
		t.Errorf("sandbox-exec custom-profile mach-lookup grant must still be flagged as simulation: %q", sim)
	}
}

// TestLeakSandboxSimulatedReadsEvidenceFile verifies the evidence-file scan path for the
// sandbox-exec (allow default) trap.
func TestLeakSandboxSimulatedReadsEvidenceFile(t *testing.T) {
	ev := filepath.Join(t.TempDir(), "evidence.log")
	if err := os.WriteFile(ev, []byte("Ran: sandbox-exec -p '(version 1)\n(allow default)\n' ./poc\nLeak observed.\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if !leakSandboxSimulated("see evidence.log", ev) {
		t.Fatal("expected sandbox-exec (allow default) evidence to be flagged as simulation")
	}
}

// TestDeviceServedNotPolicyDead ensures device-served parser findings are never
// downgraded by the policy-dead regex. Device-served USB/Thunderbolt/wireless
// descriptors parsed in kernel or DriverKit are real cross-boundary attacks; a
// kernel OOB read from a peripheral is a submission-tier KASLR-defeat primitive.
func TestDeviceServedNotPolicyDead(t *testing.T) {
	ips := writeCrashIPS(t)
	cases := []string{
		"device-served USB descriptor OOB read reaches unprivileged userspace",
		"loopback/device-served kernel parser subtracts attacker length from short descriptor",
		"AppleUSBHostBillboardDevice bNumberOfAlternateModes vs bLength OOB read",
		"Thunderbolt DROM getGenericEntry device-served info leak",
		"802.11 NAN attribute loopback/device served parser underflow",
	}
	for _, note := range cases {
		r := AttemptResult{Outcome: "crashed", Novel: true, FAR: "0x4141414141414149", Evidence: ips, Note: note}
		if !HasArtifact(r) {
			t.Errorf("device-served finding must NOT be policy-dead: %q", note)
		}
		if strings.Contains(artifactRejectionReason(r), "by-design") || strings.Contains(artifactRejectionReason(r), "policy-dead") {
			t.Errorf("device-served finding must not be rejected by policyDeadRe: %q -> %q", note, artifactRejectionReason(r))
		}
	}
}

// TestRenderLeakStructuredNonInputDisclosure pins the render-leak proof gate to a TYPED
// disclosure record instead of pixel-diff vocabulary. A QuickLook/thumbnail leak whose
// evidence file records, on one line, a non-zero non-input byte count together with the
// captured hex the stock victim returned has proven exactly what the pixel-diff rule asks
// for (the render carries content the caller did not supply), so it must bank. Evidence
// that only echoes attacker-supplied bytes, asserts a count with no captured value, or
// lives in prose with no readable evidence file must still be rejected.
func TestRenderLeakStructuredNonInputDisclosure(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}

	disclosed := write("groom.txt", "VERIFY_VM_STATUS=completed_no_crash\nSIP_ENABLED=true\nTARGET_TRIGGER_SENT=true\n"+
		"content_bytes=129 tail_byte=0x00 non_input=0 tail_hex=41414141414141414141414141414100\n"+
		"content_bytes=130 tail_byte=0xb0 non_input=1 tail_hex=4141414141414141414141414141c2b0\n")
	attackerOnly := write("attacker_only.txt", "TARGET_TRIGGER_SENT=true\n"+
		"content_bytes=129 tail_byte=0x00 non_input=0 tail_hex=41414141414141414141414141414100\n")
	countOnly := write("count_only.txt", "TARGET_TRIGGER_SENT=true\nnon_input=1 observed\n")

	base := AttemptResult{
		Surface:  "QuickLook Security.qlgenerator",
		Strategy: "alternate-allocation-groom",
		Outcome:  "leaked",
		Note:     "stock QuickLookUIService preview returned adjacent bytes on SIP-on 26A5416b",
	}

	r := base
	r.Evidence = disclosed
	if !HasArtifact(r) {
		t.Fatalf("typed non-input disclosure in a stock victim render MUST bank as a Gate-0 leak artifact; reason=%q", artifactRejectionReason(r))
	}

	r = base
	r.Evidence = attackerOnly
	if HasArtifact(r) {
		t.Fatal("render leak echoing only attacker-supplied bytes (non_input=0) must NOT bank")
	}
	if got := artifactRejectionReason(r); !strings.Contains(got, "pixel/content proof") {
		t.Errorf("attacker-only render leak should be rejected for missing content proof, got %q", got)
	}

	r = base
	r.Evidence = countOnly
	if HasArtifact(r) {
		t.Fatal("a non-input count with no captured bytes is an assertion, not a disclosure record; must NOT bank")
	}

	r = base
	r.Evidence = filepath.Join(dir, "does_not_exist.txt")
	r.Note = "non_input=1 tail_hex=c2b0 observed in the preview"
	if HasArtifact(r) {
		t.Fatal("disclosure markers in prose with no readable evidence file must NOT bank")
	}

	r = base
	r.Evidence = write("pixels.txt", "thumbnail returned\n")
	r.Note = "pixel diff vs gray icon control shows protected content"
	if !HasArtifact(r) {
		t.Fatal("the existing pixel-proof path must keep banking")
	}
}

// TestRecordOutcomeResolvesCrashVerdictFromIPS proves the typed §9d class is pinned into the
// ledger row at WRITE time, while the .ips is still on disk. DiagnosticReports rotates crash
// reports within hours (101 of 106 in one live window were already gone), so a downstream gate
// that re-parses `evidence` later cannot distinguish a write candidate from a NULL-deref DoS.
func TestRecordOutcomeResolvesCrashVerdictFromIPS(t *testing.T) {
	dir := t.TempDir()
	SetDataRoot(dir)
	ipsPath := filepath.Join(dir, "victimd-crash.ips")
	writeCrashVerdictIPS(t, ipsPath, "0x0000000000000010")
	RecordOutcome(AttemptResult{
		Surface:  "crashwatch:victimd",
		Strategy: "out-of-process",
		Outcome:  "crashed",
		Lead:     "crashwatch-victimd",
		Evidence: ipsPath,
	})
	evs := readAll()
	if len(evs) != 1 {
		t.Fatalf("events=%d, want 1", len(evs))
	}
	if evs[0].CrashVerdict != "null-deref-dos" {
		t.Fatalf("crash verdict=%q, want null-deref-dos", evs[0].CrashVerdict)
	}
	// The row survives rotation: deleting the .ips must not change the persisted verdict.
	if err := os.Remove(ipsPath); err != nil {
		t.Fatalf("remove ips: %v", err)
	}
	if evs = readAll(); evs[0].CrashVerdict != "null-deref-dos" {
		t.Fatalf("persisted verdict lost after rotation: %+v", evs[0])
	}
}

// TestRecordOutcomeKeepsExplicitCrashVerdictAndSkipsNonIPS is the opposite edge: a producer that
// already ran `appleworm-mem triage` passes the verdict structurally and it must win untouched, while
// a non-.ips evidence path (dtrace log, readback) must not invent one.
func TestRecordOutcomeKeepsExplicitCrashVerdictAndSkipsNonIPS(t *testing.T) {
	SetDataRoot(t.TempDir())
	RecordOutcome(AttemptResult{
		Surface:      "crashwatch:victimd",
		Strategy:     "out-of-process",
		Outcome:      "crashed",
		Lead:         "crashwatch-victimd",
		Evidence:     "/gone/rotated.ips",
		CrashVerdict: "controlled-write-candidate",
	})
	RecordOutcome(AttemptResult{
		Surface:  "cryptexd",
		Strategy: "rpc-reply",
		Outcome:  "crashed",
		Lead:     "cryptexd-uid501-rpc-reply-cferr",
		Evidence: "work/leads/cryptexd/evidence/uid501-rpc-reply-cferr.log",
	})
	evs := readAll()
	if len(evs) != 2 {
		t.Fatalf("events=%d, want 2", len(evs))
	}
	if evs[0].CrashVerdict != "controlled-write-candidate" {
		t.Fatalf("explicit crash verdict overwritten: %+v", evs[0])
	}
	if evs[1].CrashVerdict != "" {
		t.Fatalf("non-.ips evidence must not get a verdict: %+v", evs[1])
	}
}

func writeCrashVerdictIPS(t *testing.T, path, far string) {
	t.Helper()
	body := `{"app_name":"victimd","proc_name":"victimd","os_version":"macOS 27.0","build":"26A5416b"}
{"procName":"victimd","procPath":"\/usr\/libexec\/victimd","exception":{"type":"EXC_BAD_ACCESS","signal":"SIGSEGV","subtype":"KERN_INVALID_ADDRESS at ` + far + `"},"faultingThread":0,"vmRegionInfo":"` + far + ` is in region malloc_zone","threads":[{"triggered":true,"frames":[{"imageIndex":0,"symbol":"parse_leaf"}]}],"usedImages":[{"name":"victimd","path":"\/usr\/libexec\/victimd"}]}
`
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatalf("write ips: %v", err)
	}
}
