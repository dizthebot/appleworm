package learning

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

// useVerdictTestRoot points the learning store at a fresh temp dir for one test and restores the default
// afterwards, so a verdict test can never leak its root into an unrelated test.
func useVerdictTestRoot(t *testing.T) {
	t.Helper()
	SetDataRoot(t.TempDir())
	t.Cleanup(func() { SetDataRoot("data/learning") })
}

// writeSyncPackage writes <base>/<name>/PACKAGE_STATUS.json the way the package-status tooling does.
func writeSyncPackage(t *testing.T, base, name string, rec map[string]any) {
	t.Helper()
	dir := filepath.Join(base, name)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "PACKAGE_STATUS.json"), raw, 0o644); err != nil {
		t.Fatal(err)
	}
}

func syncRow(t *testing.T, res VerdictSyncResult, pkg string) VerdictSyncRow {
	t.Helper()
	for _, r := range res.Rows {
		if r.Package == pkg {
			return r
		}
	}
	t.Fatalf("no sync row for package %q in %+v", pkg, res.Rows)
	return VerdictSyncRow{}
}

func mustSync(t *testing.T, dir string, dryRun bool) VerdictSyncResult {
	t.Helper()
	res, err := SyncVerdictsFromPackages(dir, dryRun)
	if err != nil {
		t.Fatalf("SyncVerdictsFromPackages: %v", err)
	}
	return res
}

// A sent package whose note records an explicit Apple rejection plus an OE ticket becomes a rejected
// verdict keyed by that ticket, with the surface taken from the package identity (unix prefix stripped).
func TestVerdictSync_RejectedWithTicketRecorded(t *testing.T) {
	useVerdictTestRoot(t)
	subs := t.TempDir()
	writeSyncPackage(t, subs, "1788000000-smbfs-nextentry-oob-read", map[string]any{
		"status": "sent", "reason": "operator-set",
		"note": "Apple rejected OE9000000000071: malformed NextEntryOffset is not a security issue.",
	})
	res := mustSync(t, subs, false)
	if res.Recorded != 1 || res.Skipped != 0 || res.Scanned != 1 {
		t.Fatalf("want recorded=1 skipped=0 scanned=1, got %+v", res)
	}
	vs := LoadVerdicts()
	if len(vs) != 1 {
		t.Fatalf("want 1 ledger row, got %d: %+v", len(vs), vs)
	}
	v := vs[0]
	if v.Ticket != "OE9000000000071" || v.Status != "rejected" || v.Surface != "smbfs-nextentry-oob-read" {
		t.Fatalf("unexpected verdict row: %+v", v)
	}
	if v.Class == "" || v.Note == "" {
		t.Fatalf("class must be derived and the note must carry provenance, got %+v", v)
	}
	if r := syncRow(t, res, "1788000000-smbfs-nextentry-oob-read"); r.Action != VerdictSyncActionRecorded || r.Ticket != "OE9000000000071" {
		t.Fatalf("row not reported as recorded: %+v", r)
	}
}

// A bounty amount + tier in the note is a realized award: paid, tier and usd extracted. An accepted/
// addressed note without an amount stays accepted. Apple's own "Security Bounty" programme name in
// every submission note must NOT read as a payment.
func TestVerdictSync_PaidBountyTierAUSD(t *testing.T) {
	useVerdictTestRoot(t)
	subs := t.TempDir()
	writeSyncPackage(t, subs, "1788000001-paid-lead", map[string]any{
		"status": "sent", "reason": "operator-set",
		"note": "Apple Security Bounty: bounty $50000 tier A for OE9000000000031.",
	})
	writeSyncPackage(t, subs, "1788000002-comma-lead", map[string]any{
		"status": "submitted", "reason": "operator-set",
		"note": "Apple awarded $25,000 (Tier B) on OE9000000000032",
	})
	writeSyncPackage(t, subs, "1788000003-accepted-lead", map[string]any{
		"status": "sent", "reason": "operator-set",
		"note": "OE9000000000033 Addressed in macOS 27.0 beta 4; Apple accepted, Tier C.",
	})
	res := mustSync(t, subs, false)
	if res.Recorded != 3 {
		t.Fatalf("want 3 recorded, got %+v", res)
	}
	byTicket := map[string]AppleVerdict{}
	for _, v := range LoadVerdicts() {
		byTicket[v.Ticket] = v
	}
	if v := byTicket["OE9000000000031"]; v.Status != "paid" || v.Tier != "A" || v.USD != 50000 {
		t.Fatalf("bounty $50000 tier A must be paid/A/50000, got %+v", v)
	}
	if v := byTicket["OE9000000000032"]; v.Status != "paid" || v.Tier != "B" || v.USD != 25000 {
		t.Fatalf("awarded $25,000 tier B must be paid/B/25000, got %+v", v)
	}
	if v := byTicket["OE9000000000033"]; v.Status != "accepted" || v.Tier != "C" || v.USD != 0 {
		t.Fatalf("addressed/accepted without an amount must be accepted/C/0, got %+v", v)
	}
}

// No explicit disposition keyword => skipped, never invented. "Submitted to Apple Security Bounty" is
// the programme name, not a payout.
// Target Flag is a TYPED attribute of the submission: it comes from the package's structured claims sidecar
// (QA_STATUS.json claims.target_flag), never from the note prose. Only "captured" marks a flag-backed
// ticket; not_applicable, not_captured, a missing or an unreadable sidecar, and a note that merely says
// "target flag captured" all leave it empty, so a prose mention cannot launder the flag reward tier.
func TestVerdictSync_TargetFlagComesFromStructuredClaimsOnly(t *testing.T) {
	useVerdictTestRoot(t)
	subs := t.TempDir()
	write := func(name string, note string, qa string) {
		writeSyncPackage(t, subs, name, map[string]any{"status": "sent", "reason": "operator-set", "note": note})
		if qa != "" {
			if err := os.WriteFile(filepath.Join(subs, name, "QA_STATUS.json"), []byte(qa), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	write("1788000010-flag-backed", "OE9000000000039 Apple accepted, Tier B.", `{"claims":{"target_flag":"captured"}}`)
	write("1788000011-flag-na", "OE9000000000040 Apple accepted, Tier C.", `{"claims":{"target_flag":"not_applicable"}}`)
	write("1788000012-no-sidecar", "OE9000000000041 Apple accepted, Tier C. Target flag captured per the report.", "")
	write("1788000013-bad-sidecar", "OE9000000000042 Apple accepted, Tier C.", `{not json`)
	if res := mustSync(t, subs, false); res.Recorded != 4 {
		t.Fatalf("want 4 recorded, got %+v", res)
	}
	got := map[string]string{}
	for _, v := range LoadVerdicts() {
		got[v.Ticket] = v.TargetFlag
	}
	want := map[string]string{
		"OE9000000000039": VerdictTargetFlagCaptured,
		"OE9000000000040": "",
		"OE9000000000041": "",
		"OE9000000000042": "",
	}
	for ticket, w := range want {
		if got[ticket] != w {
			t.Errorf("ticket %s TargetFlag=%q, want %q", ticket, got[ticket], w)
		}
	}
	if n := TargetFlagRealizedAccepts(); n != 1 {
		t.Fatalf("TargetFlagRealizedAccepts=%d, want 1 (only the structured claim counts)", n)
	}
}

func TestVerdictSync_NoDispositionSkipped(t *testing.T) {
	useVerdictTestRoot(t)
	subs := t.TempDir()
	writeSyncPackage(t, subs, "1785988630-usb-lead", map[string]any{
		"status": "sent", "reason": "operator-set", "ticket": "OE900000000072",
		"note": "Submitted to Apple Security Bounty. Ticket/feedback ID: OE900000000072. Human operator confirmed prior portal upload; APPLEWORM status synchronized.",
	})
	res := mustSync(t, subs, false)
	if res.Recorded != 0 || res.Skipped != 1 {
		t.Fatalf("want recorded=0 skipped=1, got %+v", res)
	}
	r := syncRow(t, res, "1785988630-usb-lead")
	if r.Action != VerdictSyncActionSkipped || r.Reason != VerdictSyncSkipNoDisposition {
		t.Fatalf("want skipped/no-disposition, got %+v", r)
	}
	if r.Ticket != "OE900000000072" {
		t.Fatalf("a skipped row must still name the Apple ticket that lacks an outcome, got %+v", r)
	}
	if n := len(LoadVerdicts()); n != 0 {
		t.Fatalf("nothing may be invented into the ledger, got %d rows", n)
	}
}

// Re-running the sync is a no-op: the second pass records nothing and the ledger does not grow.
func TestVerdictSync_IdempotentRerun(t *testing.T) {
	useVerdictTestRoot(t)
	subs := t.TempDir()
	writeSyncPackage(t, subs, "1788000010-lead", map[string]any{
		"status": "sent", "reason": "operator-set", "note": "Apple rejected OE9000000000039 (not actionable).",
	})
	first := mustSync(t, subs, false)
	if first.Recorded != 1 {
		t.Fatalf("first pass must record, got %+v", first)
	}
	second := mustSync(t, subs, false)
	if second.Recorded != 0 || second.Skipped != 1 {
		t.Fatalf("second pass must record nothing, got %+v", second)
	}
	if r := syncRow(t, second, "1788000010-lead"); r.Reason != VerdictSyncSkipUnchanged {
		t.Fatalf("second pass must report unchanged, got %+v", r)
	}
	if n := len(LoadVerdicts()); n != 1 {
		t.Fatalf("ledger must not grow on re-run, got %d rows", n)
	}
}

// APPLEWORM's own duplicate bookkeeping ("duplicate-submitted-surface", status duplicate-sent) is NOT Apple
// declaring a duplicate. Recording it would plant a fake Apple verdict (and mark the surface negative).
func TestVerdictSync_InternalDuplicateIsNotAppleVerdict(t *testing.T) {
	useVerdictTestRoot(t)
	subs := t.TempDir()
	writeSyncPackage(t, subs, "1787841058-xpc-printuitool", map[string]any{
		"status": "submitted", "reason": "duplicate-submitted-surface", "ticket": "OE90000000079",
		"surface": "xpc:com.apple.printuitool.agent",
		"note":    "Surface already submitted Apple on 2026-09-04 as OE90000000079: App-Sandbox network escape via com.apple.security.print / printuitool verb-100 device-uri deputy. Marked terminal to suppress duplicate re-ranking; not fresh upload.",
	})
	writeSyncPackage(t, subs, "1790000000-dup-twin", map[string]any{
		"status": "duplicate-sent", "reason": "operator-set", "note": "Marked duplicate of canonical package OE90000000079 (already sent).",
	})
	res := mustSync(t, subs, false)
	if res.Recorded != 0 {
		t.Fatalf("internal duplicates must never become Apple verdicts, got %+v", res)
	}
	if SurfaceVerdictNegative("xpc:com.apple.printuitool.agent") {
		t.Fatal("internal duplicate bookkeeping must not mark the surface Apple-negative")
	}
	for _, name := range []string{"1787841058-xpc-printuitool", "1790000000-dup-twin"} {
		if r := syncRow(t, res, name); r.Action != VerdictSyncActionSkipped || r.Reason != VerdictSyncSkipInternalDup {
			t.Fatalf("%s: want skipped/internal-duplicate, got %+v", name, r)
		}
	}
}

// A duplicate-sent twin is bookkeeping: even when its note repeats the canonical package's Apple outcome it is
// skipped, so the ticket is recorded once (from the canonical package) and never double-counted.
func TestVerdictSync_DuplicateSentTwinNeverDoubleCountsTheTicket(t *testing.T) {
	useVerdictTestRoot(t)
	subs := t.TempDir()
	writeSyncPackage(t, subs, "1788000015-canonical", map[string]any{
		"status": "sent", "ticket": "OE9000000000043", "note": "Apple rejected it",
	})
	writeSyncPackage(t, subs, "1788000016-twin", map[string]any{
		"status": "duplicate-sent", "reason": "operator-set", "note": "Apple rejected OE9000000000043 (twin of the canonical package)",
	})
	res := mustSync(t, subs, false)
	if res.Recorded != 1 || res.Skipped != 1 {
		t.Fatalf("want one row for the ticket across canonical+twin, got %+v", res)
	}
	if n := len(LoadVerdicts()); n != 1 {
		t.Fatalf("twin double-counted the ticket: %d rows", n)
	}
}

// Sync only ever ADVANCES a ticket: pending -> any decision and accepted -> paid are recorded, but a
// decided ledger row (hand-recorded via `verdict record`) is never downgraded by a stale package note.
func TestVerdictSync_AdvancesButNeverDowngradesLedger(t *testing.T) {
	useVerdictTestRoot(t)
	subs := t.TempDir()
	RecordVerdict(AppleVerdict{Unix: 100, Ticket: "OE9000000000045", Surface: "s-pending", Status: "pending"})
	RecordVerdict(AppleVerdict{Unix: 100, Ticket: "OE9000000000046", Surface: "s-accepted", Status: "accepted", Tier: "B"})
	RecordVerdict(AppleVerdict{Unix: 100, Ticket: "OE9000000000047", Surface: "s-paid", Status: "paid", Tier: "A", USD: 50000})
	RecordVerdict(AppleVerdict{Unix: 100, Ticket: "OE9000000000048", Surface: "s-rejected", Status: "rejected"})
	writeSyncPackage(t, subs, "1788000020-a", map[string]any{"status": "sent", "note": "OE9000000000045 Apple rejected it"})
	writeSyncPackage(t, subs, "1788000021-b", map[string]any{"status": "sent", "note": "OE9000000000046 Apple bounty $30000 tier B paid"})
	writeSyncPackage(t, subs, "1788000022-c", map[string]any{"status": "sent", "note": "OE9000000000047 portal status Reviewing"})
	writeSyncPackage(t, subs, "1788000023-d", map[string]any{"status": "sent", "note": "OE9000000000048 Apple accepted after appeal"})
	res := mustSync(t, subs, false)
	if res.Recorded != 2 {
		t.Fatalf("want exactly the 2 advances recorded, got %+v", res)
	}
	if r := syncRow(t, res, "1788000020-a"); r.Action != VerdictSyncActionRecorded {
		t.Fatalf("pending -> rejected must record: %+v", r)
	}
	if r := syncRow(t, res, "1788000021-b"); r.Action != VerdictSyncActionRecorded {
		t.Fatalf("accepted -> paid must record: %+v", r)
	}
	if r := syncRow(t, res, "1788000022-c"); r.Action != VerdictSyncActionSkipped || r.Reason != VerdictSyncSkipLedgerAhead {
		t.Fatalf("paid -> pending must be refused as ledger-ahead: %+v", r)
	}
	if r := syncRow(t, res, "1788000023-d"); r.Action != VerdictSyncActionSkipped || r.Reason != VerdictSyncSkipLedgerAhead {
		t.Fatalf("a decided rejection is only changed by an explicit verdict record: %+v", r)
	}
	latest := latestVerdicts()
	if latest["OE9000000000047"].Status != "paid" || latest["OE9000000000048"].Status != "rejected" {
		t.Fatalf("decided ledger rows were rewritten: %+v", latest)
	}
}

// -dry-run reports what would be recorded and writes nothing.
func TestVerdictSync_DryRunWritesNothing(t *testing.T) {
	useVerdictTestRoot(t)
	subs := t.TempDir()
	writeSyncPackage(t, subs, "1788000030-lead", map[string]any{"status": "sent", "note": "Apple rejected OE9000000000050"})
	res := mustSync(t, subs, true)
	if !res.DryRun || res.Recorded != 0 || res.WouldRecord != 1 {
		t.Fatalf("dry run must report would-record=1 recorded=0, got %+v", res)
	}
	if r := syncRow(t, res, "1788000030-lead"); r.Action != VerdictSyncActionWouldRecord {
		t.Fatalf("dry-run row action: %+v", r)
	}
	if _, err := os.Stat(verdictFile()); !os.IsNotExist(err) {
		t.Fatalf("dry run must not create the ledger (stat err=%v)", err)
	}
}

// Only sent-state packages (sent / submitted / duplicate-sent) are candidates. Draft/hold/suppressed
// packages are not Apple submissions, whatever their notes say.
func TestVerdictSync_OnlySentStatesConsidered(t *testing.T) {
	useVerdictTestRoot(t)
	subs := t.TempDir()
	for i, st := range []string{"hold", "draft", "suppressed", "submit-ready", "not-ready", "quarantined", "triage-ready"} {
		writeSyncPackage(t, subs, fmt.Sprintf("1788000040-%d-x", i), map[string]any{
			"status": st, "note": fmt.Sprintf("Apple rejected OE900000000051%d", i),
		})
	}
	res := mustSync(t, subs, false)
	if res.Scanned != 0 || res.Recorded != 0 || len(res.Rows) != 0 {
		t.Fatalf("non-sent packages must not be candidates, got %+v", res)
	}
}

// A sent package that lives under submissions/quarantine or submissions/sent still owes the ledger an
// outcome (the doctor's own sent-state lookup spans the same three bases).
func TestVerdictSync_ScansQuarantineAndSentBases(t *testing.T) {
	useVerdictTestRoot(t)
	subs := t.TempDir()
	writeSyncPackage(t, filepath.Join(subs, "quarantine"), "1788093600-udf-lvd-partition-map-oob-read-26A5421a", map[string]any{
		"status": "sent", "reason": "operator-set",
		"note": "Apple ticket ID: OE9000000078; submitted September 3, 2026 at 18:45; portal status Reviewing as verified September 10, 2026.",
	})
	writeSyncPackage(t, filepath.Join(subs, "sent"), "1788000050-other", map[string]any{
		"status": "sent", "note": "OE9000000000052 Apple rejected",
	})
	res := mustSync(t, subs, false)
	if res.Scanned != 2 || res.Recorded != 2 {
		t.Fatalf("want both nested bases scanned and recorded, got %+v", res)
	}
	latest := latestVerdicts()
	if latest["OE9000000078"].Status != "pending" {
		t.Fatalf("portal status Reviewing must record pending, got %+v", latest["OE9000000078"])
	}
	if latest["OE9000000000052"].Status != "rejected" {
		t.Fatalf("sent/ base must be scanned, got %+v", latest["OE9000000000052"])
	}
}

// Negated and hypothetical mentions are not dispositions.
func TestVerdictSync_NegatedAndHypotheticalMentionsIgnored(t *testing.T) {
	useVerdictTestRoot(t)
	subs := t.TempDir()
	notes := map[string]string{
		"1788000060-a": "Apple has not rejected OE9000000000054 yet; awaiting triage",
		"1788000061-b": "no bounty awarded so far on OE9000000000055",
		"1788000062-c": "Estimated bounty $50000 if accepted (OE9000000000056)",
		"1788000063-d": "ticket not recorded, operator confirmed submitted Apple",
	}
	for name, note := range notes {
		writeSyncPackage(t, subs, name, map[string]any{"status": "sent", "note": note})
	}
	res := mustSync(t, subs, false)
	if res.Recorded != 0 {
		t.Fatalf("negated/hypothetical notes must not record, got %+v (ledger %+v)", res, LoadVerdicts())
	}
}

// Two different OE tickets with no structured ticket field is ambiguous: attributing the disposition
// to the wrong ticket would corrupt the ledger, so the package is skipped.
func TestVerdictSync_AmbiguousTicketSkipped(t *testing.T) {
	useVerdictTestRoot(t)
	subs := t.TempDir()
	writeSyncPackage(t, subs, "1788000070-amb", map[string]any{
		"status": "sent", "note": "Apple rejected OE9000000000057 as a variant of OE9000000000058",
	})
	res := mustSync(t, subs, false)
	if res.Recorded != 0 {
		t.Fatalf("ambiguous ticket must not record, got %+v", res)
	}
	if r := syncRow(t, res, "1788000070-amb"); r.Reason != VerdictSyncSkipAmbiguousTicket {
		t.Fatalf("want ambiguous-ticket, got %+v", r)
	}
}

// A structured ticket field outranks tickets merely mentioned in prose.
func TestVerdictSync_StructuredTicketPreferredOverProse(t *testing.T) {
	useVerdictTestRoot(t)
	subs := t.TempDir()
	writeSyncPackage(t, subs, "1788000080-st", map[string]any{
		"status": "sent", "apple_ticket": "OE9000000000059",
		"note": "Apple rejected this one; related to OE9000000000060 which is separate",
	})
	res := mustSync(t, subs, false)
	if res.Recorded != 1 {
		t.Fatalf("want recorded=1, got %+v", res)
	}
	if v := LoadVerdicts()[0]; v.Ticket != "OE9000000000059" || v.Status != "rejected" {
		t.Fatalf("structured ticket must win, got %+v", v)
	}
}

// Regression corpus: the real notes of every sent package on the live system at the time of writing.
// None records an Apple disposition except the UDF package ("portal status Reviewing"), and the
// printuitool duplicates are APPLEWORM-internal. A parser that records anything else is inventing verdicts.
func TestVerdictSync_RealNoteCorpusInventsNothing(t *testing.T) {
	useVerdictTestRoot(t)
	subs := t.TempDir()
	corpus := []struct {
		name, status, reason, note, ticket string
		wantPending                        bool
	}{
		{"1785988630-usb", "sent", "operator-set", "Submitted to Apple Security Bounty. Ticket/feedback ID: OE900000000072. Human operator confirmed prior portal upload; APPLEWORM status synchronized.", "OE900000000072", false},
		{"1786027429-variant", "sent", "operator-set", "operator-confirmed submitted Apple on 2026-08-10; OE ticket not provided in chat", "", false},
		{"1786170600-qlgenerator", "sent", "operator-set", "Operator confirmed submitted; Apple ticket ID not recorded in package.", "", false},
		{"1787841058-printuitool-a", "submitted", "duplicate-submitted-surface", "Surface already submitted Apple on 2026-09-04 as OE90000000079: App-Sandbox network escape via com.apple.security.print / printuitool verb-100 device-uri deputy. Marked terminal to suppress duplicate re-ranking; not fresh upload.", "OE90000000079", false},
		{"1788151139-trustd", "sent", "operator-set", "Apple ticket ID: OE9000000000069; operator confirmed trustd AIA caIssuers Sandbox Network Escape impact upgrade was submitted under this ticket.", "", false},
		{"1789022490-imageio", "sent", "operator-set", "Apple ticket ID: OE9000000000073; submitted 2026-09-13", "", false},
		{"1789170835-mdnsresponder", "sent", "operator-submitted", "Apple ticket ID: OE90000000000077; operator confirmed mDNSResponder Bonjour Sleep Proxy stale-record-buffer disclosure submitted on 2026-09-28.", "", false},
		{"1789619530-research-intel", "sent", "stale-triage-reminder-reconciled", "Already sent via Apple Security portal draft DRAFT1790061100715 on 2026-09-22T07:12:49Z; stale triage-ready reminder reviewed 2026-09-23; package-lint -structured-json clean; red-team confirms real network boundary/no local by-design duplicate; upload ZIP SHA-256 e80bea05568d37e5a74936bd085836e94e0a2eb59e2fc6b09627d829f15d574b.", "", false},
		{"1790059227-printuitool-b", "submitted", "duplicate-submitted-surface", "Surface already submitted Apple on 2026-09-04 as OE90000000079: App-Sandbox network escape via com.apple.security.print / printuitool verb-100 device-uri deputy. Marked terminal to suppress duplicate re-ranking; not fresh upload.", "OE90000000079", false},
		{"1790282733-printuitool-c", "submitted", "duplicate-submitted-surface", "Surface already submitted Apple on 2026-09-04 as OE90000000079: App-Sandbox network escape via com.apple.security.print / printuitool verb-100 device-uri deputy. Marked terminal to suppress duplicate re-ranking; not fresh upload.", "OE90000000079", false},
		{"1788093600-udf-lvd", "sent", "operator-set", "Apple ticket ID: OE9000000078; submitted September 3, 2026 at 18:45; portal status Reviewing as verified September 10, 2026.", "", true},
	}
	for _, c := range corpus {
		rec := map[string]any{"status": c.status, "reason": c.reason, "note": c.note}
		if c.ticket != "" {
			rec["ticket"] = c.ticket
		}
		writeSyncPackage(t, subs, c.name, rec)
	}
	res := mustSync(t, subs, false)
	if res.Scanned != len(corpus) || res.Recorded != 1 {
		t.Fatalf("real corpus must record exactly the one portal-Reviewing package, got %+v", res)
	}
	for _, c := range corpus {
		r := syncRow(t, res, c.name)
		if c.wantPending {
			if r.Action != VerdictSyncActionRecorded || r.Status != "pending" || r.Ticket != "OE9000000078" {
				t.Fatalf("%s: want recorded pending OE9000000078, got %+v", c.name, r)
			}
			continue
		}
		if r.Action != VerdictSyncActionSkipped {
			t.Fatalf("%s: real note without an Apple disposition must be skipped, got %+v", c.name, r)
		}
	}
	if SurfaceVerdictNegative("xpc:com.apple.printuitool.agent") || SurfaceVerdictNegative("printuitool") {
		t.Fatal("printuitool must not be marked Apple-negative from internal duplicate notes")
	}
}

// The doctor compares sent packages against RECORDED verdicts. Counting raw rows over-counts every
// ticket whose status advanced (pending -> accepted), masking the open loop; count distinct tickets.
func TestDistinctVerdictCount_DedupsTicketProgression(t *testing.T) {
	useVerdictTestRoot(t)
	if n := DistinctVerdictCount(); n != 0 {
		t.Fatalf("empty ledger must count 0, got %d", n)
	}
	RecordVerdict(AppleVerdict{Unix: 100, Ticket: "OE9000000000061", Surface: "a", Status: "pending"})
	RecordVerdict(AppleVerdict{Unix: 200, Ticket: "OE9000000000061", Surface: "a", Status: "accepted", Tier: "C"})
	RecordVerdict(AppleVerdict{Unix: 300, Ticket: "OE9000000000062", Surface: "b", Status: "rejected"})
	RecordVerdict(AppleVerdict{Unix: 400, Surface: "ticketless", Status: "pending"})
	RecordVerdict(AppleVerdict{Unix: 500, Surface: "Ticketless ", Status: "rejected"})
	if n := DistinctVerdictCount(); n != 3 {
		t.Fatalf("want 3 distinct (2 tickets + 1 ticketless surface), got %d", n)
	}
}

// parseVerdictDisposition is the only place free text is read. Pin its semantics case by case: what
// counts as a disposition, what is attributed to Apple vs APPLEWORM-internal prose, precedence, and the
// tier/usd ambiguity rules.
func TestParseVerdictDisposition_Table(t *testing.T) {
	cases := []struct {
		name   string
		text   string
		ok     bool
		status string
		tier   string
		usd    int
	}{
		{"apple rejected", "Apple rejected the report", true, "rejected", "", 0},
		{"portal not actionable", "Portal: Not Actionable", true, "rejected", "", 0},
		{"no security issue needs attribution", "closed: no security issue", false, "", "", 0},
		{"apple no security issue", "Apple closed it: no security issue", true, "rejected", "", 0},
		{"internal addressed prose", "red-team feedback addressed in the report", false, "", "", 0},
		{"internal not actionable prose", "lint finding is not actionable until the VM is back", false, "", "", 0},
		{"rulebook standing-strike prose", "NEG would add a standing strike so we held it", false, "", "", 0},
		{"rulebook standing-strike prose, no hypothetical word", "NEG means a standing strike", false, "", "", 0},
		{"apple removal threat", "Apple threatened removal from the bounty program over OE9000000000033", true, "threatened", "", 0},
		{"apple standing strike", "Apple issued a standing strike on OE9000000000033", true, "threatened", "", 0},
		{"bare status label is internal prose", "verify-vm status: in progress", false, "", "", 0},
		{"hyphenated duplicate token is bookkeeping", "Apple duplicate-submitted surface twin", false, "", "", 0},
		{"internal twin note", "Marked duplicate of canonical package OE9000000000034 (already sent)", false, "", "", 0},
		{"portal duplicate", "portal: Duplicate", true, "duplicate", "", 0},
		{"duplicate by apple", "closed as a duplicate by Apple (OE9000000000035)", true, "duplicate", "", 0},
		{"internal paid prose", "we paid attention to the lint output", false, "", "", 0},
		{"million suffix is not parsed as one dollar", "Apple awarded $1.5M", true, "paid", "", 1500000},
		{"bounty amount without Apple still reads as a payout", "bounty $50000 tier A", true, "paid", "A", 50000},
		{"amount beyond any plausible award is dropped", "Apple awarded $90M", true, "paid", "", 0},
		{"internal red-team prose is not Apple", "red-team rejected angle 3 before we sent it", false, "", "", 0},
		{"bundle id is not the word apple", "com.apple.securityd.xpc rejected the connection in our harness", false, "", "", 0},
		{"internal prose with an unrelated ticket in another sentence stays unattributed", "package-lint rejected the zip. Filed as OE9000000000063.", false, "", "", 0},
		{"accepted needs Apple attribution", "the operator accepted the lint warning", false, "", "", 0},
		{"apple accepted", "Apple accepted this report", true, "accepted", "", 0},
		{"portal Addressed is accepted", "portal status Addressed in macOS 27.0 beta 4", true, "accepted", "", 0},
		{"paid beats accepted", "Apple accepted and awarded $50000 (tier A)", true, "paid", "A", 50000},
		{"threatened beats paid", "Apple awarded $5000 but issued a standing strike warning", true, "threatened", "", 0},
		{"later outcome wins", "Apple rejected it; later accepted after appeal", true, "accepted", "", 0},
		{"reopened after rejection", "Apple rejected it; portal status Reviewing again", true, "pending", "", 0},
		{"programme name is not a payout", "Submitted to Apple Security Bounty. Ticket OE9000000000031", false, "", "", 0},
		{"negated", "Apple has not rejected it", false, "", "", 0},
		{"contraction negation", "Apple hasn't rejected it yet", false, "", "", 0},
		{"hypothetical amount", "Estimated bounty $50000 if accepted", false, "", "", 0},
		{"comma opens a new clause", "not a duplicate, Apple rejected it", true, "rejected", "", 0},
		{"tier range is ambiguous", "Apple awarded $25000 tier A/B", true, "paid", "", 25000},
		{"conflicting tiers are ambiguous", "Apple awarded $25000, tier A upgraded from tier B", true, "paid", "", 25000},
		{"multiple amounts are ambiguous", "Apple awarded $25,000 of a possible $100,000", true, "paid", "", 0},
		{"k suffix", "bounty $50k awarded", true, "paid", "", 50000},
		{"rejected carries no tier or usd", "Apple rejected it; would have been tier A $50000", true, "rejected", "", 0},
		{"unpaid is not paid", "Apple unpaid invoice reminder", false, "", "", 0},
		{"apple duplicate", "Apple marked it as a duplicate of OE9000000000032", true, "duplicate", "", 0},
		{"internal duplicate prose", "Marked terminal to suppress duplicate re-ranking; not fresh upload", false, "", "", 0},
	}
	for _, c := range cases {
		got, ok := parseVerdictDisposition(c.text)
		if ok != c.ok {
			t.Errorf("%s: ok=%v want %v (got %+v) for %q", c.name, ok, c.ok, got, c.text)
			continue
		}
		if !ok {
			continue
		}
		if got.Status != c.status || got.Tier != c.tier || got.USD != c.usd {
			t.Errorf("%s: got %+v want status=%q tier=%q usd=%d for %q", c.name, got, c.status, c.tier, c.usd, c.text)
		}
	}
}
