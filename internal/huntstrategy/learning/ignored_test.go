package learning

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestIgnoredSubmissionLedgerRecordsGateDowngradeReason(t *testing.T) {
	SetDataRoot(t.TempDir())

	rw := Observe(AttemptResult{
		Surface:  "targetflag:commpage",
		Strategy: "pc",
		Outcome:  "flagged",
		Novel:    true,
		Note:     "FLAG_CAPTURED=commpage-user but evidence is missing",
	})
	if rw != 0 {
		t.Fatalf("missing evidence flag must downgrade to reward 0, got %v", rw)
	}
	if got := ConfirmedFindings(); len(got) != 0 {
		t.Fatalf("downgraded candidate must not enter findings sink, got %d", len(got))
	}

	b, err := os.ReadFile(IgnoredSubmissionsFile())
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	if len(lines) != 1 {
		t.Fatalf("expected one ignored row, got %d: %q", len(lines), string(b))
	}
	var ev IgnoredSubmission
	if err := json.Unmarshal([]byte(lines[0]), &ev); err != nil {
		t.Fatal(err)
	}
	if ev.Surface != "targetflag:commpage" || ev.Strategy != "pc" || ev.Outcome != "flagged" {
		t.Fatalf("unexpected ignored event: %+v", ev)
	}
	if !strings.Contains(ev.Reason, "no runtime artifact") {
		t.Fatalf("ignored reason should explain the gate, got %q", ev.Reason)
	}
	if !strings.Contains(ev.Reason, "Target Flag claim missing evidence path") {
		t.Fatalf("ignored reason should include concrete cause, got %q", ev.Reason)
	}
	listed := ListIgnoredSubmissions(10)
	if len(listed) != 1 || listed[0].Reason != ev.Reason {
		t.Fatalf("ignored list should expose ledger rows, got %#v", listed)
	}
}

func TestObserveRecordsPersistedCrashDoSAsInvalidGate0NotMissingArtifact(t *testing.T) {
	SetDataRoot(t.TempDir())

	evidence := writeCrashReadDoSIPS(t)
	rw := Observe(AttemptResult{
		Lead:      "quicklook-security-qlgenerator-oob-read-conversion",
		Surface:   "QuickLook Security.qlgenerator",
		Strategy:  "sandbox-full-preview-reach",
		Outcome:   "crashed",
		Converted: true,
		FAR:       "0x11e400000",
		Evidence:  evidence,
		Note:      "SIP-on 26A5416b App-Sandbox producer full-preview delivery; procName=QuickLookSatellite; TARGET_TRIGGER_SENT=1 GATE0_ARTIFACT=crash; reach proof only, recoverable DoS/impact HOLD pending non-attacker byte exfil",
	})
	if rw != 0 {
		t.Fatalf("non-bankable crash DoS must score 0, got %v", rw)
	}
	rows := ListIgnoredSubmissions(10)
	if len(rows) != 1 {
		t.Fatalf("expected one ignored row, got %d: %+v", len(rows), rows)
	}
	if rows[0].ReasonClass != "invalid-gate0" {
		t.Fatalf("reason_class=%q, want invalid-gate0; reason=%q", rows[0].ReasonClass, rows[0].Reason)
	}
	if strings.Contains(strings.ToLower(rows[0].Reason), "no runtime artifact") {
		t.Fatalf("persisted crash IPS must not be mislabeled missing artifact: %q", rows[0].Reason)
	}
	audit := AuditIgnoredSubmissions(10)
	if audit.Suspicious != 0 {
		t.Fatalf("invalid-Gate0 crash DoS should not stay in missing-artifact audit: %+v", audit)
	}
}

func TestIgnoredSubmissionListHandlesLongNotes(t *testing.T) {
	SetDataRoot(t.TempDir())
	longNote := strings.Repeat("runtime-proof-detail ", 5000)
	Observe(AttemptResult{
		Surface:  "targetflag:tcc",
		Strategy: "db",
		Outcome:  "flagged",
		Novel:    true,
		Evidence: "/tmp/missing-tcc.log",
		Note:     longNote,
	})

	listed := ListIgnoredSubmissions(10)
	if len(listed) != 1 {
		t.Fatalf("expected long ignored row to be readable, got %d", len(listed))
	}
	if listed[0].Note != longNote {
		t.Fatalf("long note was not preserved")
	}
}

func writeCrashReadDoSIPS(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "quicklook-read-dos.ips")
	raw := `{"bug_type":"309","incident_id":"TEST-READ-DOS"}` + "\n" +
		`{"procName":"QuickLookSatellite","procPath":"\/System\/Library\/Frameworks\/QuickLook.framework\/Versions\/A\/XPCServices\/QuickLookSatellite.xpc\/Contents\/MacOS\/QuickLookSatellite","faultingThread":0,"threads":[{"frames":[{"symbol":"ParsedUnicodeStrings","imageIndex":1}],"threadState":{"far":{"value":4802478080},"esr":{"value":2449473543}}}],"usedImages":[{"name":"QuickLookSatellite"},{"name":"Security"}],"vmRegionInfo":"Malloc Large 11e000000-11e400000 [4096K] rw-\/rwx SM=PRV\n---> Guard 11e400000-12e400000 [256.0M] ---\/--- SM=NUL"}`
	if err := os.WriteFile(p, []byte(raw), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestIgnoredSubmissionListLimitReturnsNewestRows(t *testing.T) {
	SetDataRoot(t.TempDir())
	for i := 0; i < 6; i++ {
		recordIgnoredSubmission(AttemptResult{
			Surface:  "surface",
			Strategy: string(rune('a' + i)),
			Outcome:  "flagged",
		}, "no runtime artifact")
	}
	listed := ListIgnoredSubmissions(3)
	if len(listed) != 3 {
		t.Fatalf("expected 3 newest ignored rows, got %d", len(listed))
	}
	got := listed[0].Strategy + listed[1].Strategy + listed[2].Strategy
	if got != "def" {
		t.Fatalf("expected newest rows in file order def, got %q", got)
	}
}

func TestIgnoredSubmissionListLimitSkipsCorruptTailRows(t *testing.T) {
	SetDataRoot(t.TempDir())
	for i := 0; i < 4; i++ {
		recordIgnoredSubmission(AttemptResult{
			Surface:  "surface",
			Strategy: string(rune('a' + i)),
			Outcome:  "flagged",
		}, "no runtime artifact")
	}
	f, err := os.OpenFile(IgnoredSubmissionsFile(), os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString("{truncated-json\n")
	_ = f.Close()
	listed := ListIgnoredSubmissions(2)
	if len(listed) != 2 {
		t.Fatalf("expected 2 newest valid ignored rows, got %d", len(listed))
	}
	got := listed[0].Strategy + listed[1].Strategy
	if got != "cd" {
		t.Fatalf("expected newest valid rows in file order cd, got %q", got)
	}
}

func TestIgnoredSubmissionAuditSurfacesEvidenceBackedDowngrades(t *testing.T) {
	root := t.TempDir()
	SetDataRoot(root)
	evidenceDir := filepath.Join(root, "evidence-dir")
	if err := os.MkdirAll(evidenceDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(evidenceDir, "proof.log"), []byte("victim side-effect\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	duplicateEvidence := filepath.Join(root, "duplicate.log")
	if err := os.WriteFile(duplicateEvidence, []byte("already submitted\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	recordIgnoredSubmission(AttemptResult{
		Surface:  "real-leak",
		Strategy: "runtime-proof",
		Outcome:  "leaked",
		Evidence: evidenceDir,
		Lead:     "real-leak-lead",
	}, "no runtime artifact: leak side-effect evidence missing, empty, or path-like evidence file unreadable")
	recordIgnoredSubmission(AttemptResult{
		Surface:  "dupe",
		Strategy: "runtime-proof",
		Outcome:  "leaked",
		Evidence: duplicateEvidence,
		Lead:     "dupe-lead",
	}, "already-submitted surface matched data/submitted_surfaces.json")
	recordIgnoredSubmission(AttemptResult{
		Surface: "missing-evidence",
		Outcome: "leaked",
		Lead:    "missing-evidence-lead",
	}, "no runtime artifact: leak side-effect evidence missing, empty, or path-like evidence file unreadable")

	audit := AuditIgnoredSubmissions(10)
	if audit.Total != 3 || audit.Suspicious != 2 {
		t.Fatalf("audit total/suspicious = %d/%d, want 3/2: %+v", audit.Total, audit.Suspicious, audit.Rows)
	}
	if got := audit.Rows[0].Lead; got != "real-leak-lead" {
		t.Fatalf("suspicious lead=%q, want real-leak-lead", got)
	}
	if got := audit.Rows[1].Lead; got != "dupe-lead" {
		t.Fatalf("duplicate suspicious lead=%q, want dupe-lead", got)
	}
	if !containsString(audit.Rows[1].Signals, "duplicate-submitted") {
		t.Fatalf("duplicate row missing duplicate-submitted signal: %+v", audit.Rows[1])
	}
	if err := RecordIgnoredSubmissionAuditResolution(IgnoredSubmissionAuditResolution{
		Unix:        audit.Rows[1].Unix,
		Lead:        audit.Rows[1].Lead,
		Disposition: "duplicate-suppressed",
		Note:        "duplicate exists but canonical package is suppressed; keep unresolved rows visible unless re-opened separately",
	}); err != nil {
		t.Fatal(err)
	}
	after := AuditIgnoredSubmissions(10)
	if after.Suspicious != 1 || after.Resolved != 1 || after.Rows[0].Lead != "real-leak-lead" {
		t.Fatalf("after duplicate resolution suspicious/resolved=%d/%d rows=%+v", after.Suspicious, after.Resolved, after.Rows)
	}
	detail := audit.Detail(3)
	if !strings.Contains(detail, "real-leak-lead") || !strings.Contains(detail, "evidence-present") {
		t.Fatalf("audit detail missing row/signals: %q", detail)
	}
}

func TestIgnoredSubmissionEvidenceMutationReevaluatesCurrentArtifact(t *testing.T) {
	root := t.TempDir()
	SetDataRoot(root)
	unchanged := filepath.Join(root, "unchanged-invalid.log")
	if err := os.WriteFile(unchanged, []byte("sandbox-exec (allow default)\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	recordIgnoredSubmission(AttemptResult{
		Surface: "older-invalid", Outcome: "leaked", Evidence: unchanged, Lead: "older-invalid",
	}, "no runtime artifact: sandbox reachability proof used sandbox-exec simulation")
	evidence := filepath.Join(root, "gate0.log")
	if err := os.WriteFile(evidence, []byte("sandbox-exec (allow default)\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	recordIgnoredSubmission(AttemptResult{
		Surface:  "loginwindow-root-write",
		Strategy: "appsandbox-confused-deputy",
		Outcome:  "leaked",
		Evidence: evidence,
		Lead:     "ignored-upgraded-lead",
		Note:     "captured victim-side readback",
	}, "no runtime artifact: sandbox reachability proof used sandbox-exec simulation")

	rows := ListIgnoredSubmissions(10)
	if len(rows) != 2 || rows[1].EvidenceSHA256 == "" || rows[1].EvidenceMtimeUnix == 0 {
		t.Fatalf("judgement-time evidence identity missing: %+v", rows)
	}
	if err := os.WriteFile(evidence, []byte("ORACLE_VALID=1\nAPP_SANDBOX=1\nVICTIM_UID=0\nUNIQUE_MARKER=appleworm-current-proof\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	audit := AuditIgnoredSubmissions(10)
	if audit.Suspicious != 2 || len(audit.Rows) != 2 {
		t.Fatalf("mutated ignored row missing from audit: %+v", audit)
	}
	got := audit.Rows[0]
	if got.Lead != "ignored-upgraded-lead" {
		t.Fatalf("flipped verdict must rank first, got lead %q: %+v", got.Lead, audit.Rows)
	}
	if !containsString(got.Signals, "evidence-mutated-since-judgement") {
		t.Fatalf("mutated evidence signal missing: %+v", got.Signals)
	}
	if !containsString(got.Signals, "verdict-flipped-on-current-evidence") {
		t.Fatalf("current bankable evidence did not flip verdict: %+v", got.Signals)
	}
}

func TestIgnoredSubmissionEvidenceMutationDoesNotFlipInvalidArtifact(t *testing.T) {
	root := t.TempDir()
	SetDataRoot(root)
	evidence := filepath.Join(root, "still-invalid.log")
	if err := os.WriteFile(evidence, []byte("sandbox-exec (allow default)\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	recordIgnoredSubmission(AttemptResult{
		Surface:  "sandbox-leak",
		Strategy: "runtime-proof",
		Outcome:  "leaked",
		Evidence: evidence,
		Lead:     "ignored-still-invalid",
	}, "no runtime artifact: sandbox reachability proof used sandbox-exec simulation")
	if err := os.WriteFile(evidence, []byte("sandbox-exec allow mach-lookup global-name com.apple.fake\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	audit := AuditIgnoredSubmissions(10)
	if audit.Suspicious != 1 || len(audit.Rows) != 1 {
		t.Fatalf("mutated invalid row missing from audit: %+v", audit)
	}
	got := audit.Rows[0]
	if !containsString(got.Signals, "evidence-mutated-since-judgement") {
		t.Fatalf("mutated evidence signal missing: %+v", got.Signals)
	}
	if containsString(got.Signals, "verdict-flipped-on-current-evidence") {
		t.Fatalf("still-invalid current evidence must not flip verdict: %+v", got.Signals)
	}
}

func TestIgnoredSubmissionAuditSurfacesPACAutoNegAsHold(t *testing.T) {
	SetDataRoot(t.TempDir())
	recordIgnoredSubmission(AttemptResult{
		Surface: "crashwatch:usdcat",
		Outcome: "crashed",
		Lead:    "crashwatch-usdcat",
	}, "auto-triage NEG: pac-control-flow-crash (faulting_fn=Tf_DiagnosticHelper, far=0x34030002859838d4) not controlled write")

	audit := AuditIgnoredSubmissions(10)
	if audit.Suspicious != 1 {
		t.Fatalf("PAC auto-NEG should surface as suspicious HOLD material, got %+v", audit)
	}
	if !containsString(audit.Rows[0].Signals, "pac-control-flow-hold") {
		t.Fatalf("PAC audit signals=%v, want pac-control-flow-hold", audit.Rows[0].Signals)
	}
}

func TestIgnoredAuditAutoResolutionMatchesSubmittedSurface(t *testing.T) {
	root := t.TempDir()
	SetDataRoot(root)
	// Seed a submitted-surfaces JSON denylist one directory above the learning store.
	ledger := StandingProtectionLedger{
		Version: 1,
		Kind:    "submitted-surfaces",
		Entries: []StandingProtectionEntry{{Token: "diskimages2 aea wkms"}},
	}
	ledgerRaw, err := json.Marshal(ledger)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(filepath.Dir(root), "submitted_surfaces.json"), ledgerRaw, 0o644); err != nil {
		t.Fatal(err)
	}
	recordIgnoredSubmission(AttemptResult{
		Surface:  "DiskImages2 AEA WKMS key retriever",
		Strategy: "privileged-sink-gap:ssrf",
		Outcome:  "leaked",
		Lead:     "disk-image-mount-aea-wkms",
		Note:     "SIP-ON cross-port SSRF redirect chain confirmed",
	}, "no runtime artifact: leak side-effect evidence missing, empty, or path-like evidence file is unreadable")
	evidence := filepath.Join(root, "fresh-evidence.log")
	if err := os.WriteFile(evidence, []byte("victim side-effect\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	recordIgnoredSubmission(AttemptResult{
		Surface:  "fresh-surface",
		Strategy: "fresh-strategy",
		Outcome:  "leaked",
		Lead:     "fresh-lead",
		Evidence: evidence,
		Note:     "genuinely novel finding with no denylist match",
	}, "no runtime artifact: leak side-effect evidence missing, empty, or path-like evidence file is unreadable")

	before := AuditIgnoredSubmissions(10)
	if before.Suspicious != 2 {
		t.Fatalf("expected 2 suspicious rows before reconcile, got %d", before.Suspicious)
	}
	resolved, err := ReconcileIgnoredAuditAutoResolutions(10)
	if err != nil {
		t.Fatal(err)
	}
	if resolved != 1 {
		t.Fatalf("expected 1 auto-resolved row, got %d", resolved)
	}
	after := AuditIgnoredSubmissions(10)
	if after.Suspicious != 1 || after.Resolved != 1 || after.Rows[0].Lead != "fresh-lead" {
		t.Fatalf("after reconcile suspicious/resolved=%d/%d rows=%+v", after.Suspicious, after.Resolved, after.Rows)
	}
}

func TestIgnoredRowMatchesSentSubmissionCanonicalizesPackageStatusAliases(t *testing.T) {
	cases := []struct {
		name string
		raw  string
		want string
	}{
		{name: "submitted", raw: "submitted", want: "sent"},
		{name: "apple-submitted", raw: "apple-submitted", want: "sent"},
		{name: "duplicate-submitted", raw: "duplicate-submitted", want: "duplicate-sent"},
		{name: "quarantine", raw: "quarantine", want: "quarantined"},
	}
	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			SetDataRoot(filepath.Join(root, "data", "learning"))
			t.Chdir(root)
			id := int64(1786000000 + i)
			writePackageStatusForTest(t, filepath.Join(root, "submissions", strconv.FormatInt(id, 10)+"-alias-package"), tc.raw)

			got, ok := IgnoredRowMatchesSentSubmission(IgnoredSubmissionAuditRow{
				Lead: "ignored-refire-" + strconv.FormatInt(id, 10),
			})
			if !ok || got != tc.want {
				t.Fatalf("IgnoredRowMatchesSentSubmission(%q)=%q,%v; want %q,true", tc.raw, got, ok, tc.want)
			}
		})
	}
}

func TestIgnoredRowMatchesSentSubmissionMatchesExactPackageLeadOnlyWhenTerminal(t *testing.T) {
	root := t.TempDir()
	SetDataRoot(filepath.Join(root, "data", "learning"))
	t.Chdir(root)

	terminalDir := filepath.Join(root, "submissions", "1786000100-terminal-package")
	writePackageStatusForTest(t, terminalDir, "suppressed")
	terminalStatus := filepath.Join(terminalDir, "PACKAGE_STATUS.json")
	b, err := os.ReadFile(terminalStatus)
	if err != nil {
		t.Fatal(err)
	}
	var terminal map[string]any
	if err := json.Unmarshal(b, &terminal); err != nil {
		t.Fatal(err)
	}
	terminal["lead"] = "canonical-hydra-lead"
	b, err = json.Marshal(terminal)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(terminalStatus, b, 0o644); err != nil {
		t.Fatal(err)
	}

	holdDir := filepath.Join(root, "submissions", "1786000101-hold-package")
	writePackageStatusForTest(t, holdDir, "hold")
	holdStatus := filepath.Join(holdDir, "PACKAGE_STATUS.json")
	b, err = os.ReadFile(holdStatus)
	if err != nil {
		t.Fatal(err)
	}
	var hold map[string]any
	if err := json.Unmarshal(b, &hold); err != nil {
		t.Fatal(err)
	}
	hold["lead"] = "canonical-hold-lead"
	b, err = json.Marshal(hold)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(holdStatus, b, 0o644); err != nil {
		t.Fatal(err)
	}

	got, ok := IgnoredRowMatchesSentSubmission(IgnoredSubmissionAuditRow{Lead: "canonical-hydra-lead"})
	if !ok || got != "suppressed" {
		t.Fatalf("exact terminal package lead match=%q,%v; want suppressed,true", got, ok)
	}
	if got, ok := IgnoredRowMatchesSentSubmission(IgnoredSubmissionAuditRow{Lead: "canonical-hold-lead"}); ok {
		t.Fatalf("non-terminal package lead matched as %q; hold must remain suspicious", got)
	}
}

func TestIgnoredSubmissionAuditResolutionRemovesSuspiciousRow(t *testing.T) {
	root := t.TempDir()
	SetDataRoot(root)
	evidence := filepath.Join(root, "proof.log")
	if err := os.WriteFile(evidence, []byte("victim side-effect\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	recordIgnoredSubmission(AttemptResult{
		Surface:  "real-leak",
		Strategy: "runtime-proof",
		Outcome:  "leaked",
		Evidence: evidence,
		Lead:     "real-leak-lead",
	}, "no runtime artifact: leak side-effect evidence missing, empty, or path-like evidence file unreadable")
	before := AuditIgnoredSubmissions(10)
	if before.Suspicious != 1 || len(before.Rows) != 1 {
		t.Fatalf("before resolution suspicious=%d rows=%d", before.Suspicious, len(before.Rows))
	}
	if err := RecordIgnoredSubmissionAuditResolution(IgnoredSubmissionAuditResolution{
		Unix:        before.Rows[0].Unix,
		Lead:        before.Rows[0].Lead,
		Disposition: "duplicate-sent",
		Note:        "canonical package already sent; evidence preserved in sent bundle",
	}); err != nil {
		t.Fatal(err)
	}
	after := AuditIgnoredSubmissions(10)
	if after.Suspicious != 0 || after.Resolved != 1 {
		t.Fatalf("after resolution suspicious/resolved=%d/%d rows=%+v", after.Suspicious, after.Resolved, after.Rows)
	}
	if detail := after.Detail(3); !strings.Contains(detail, "0 suspicious") || !strings.Contains(detail, "1 resolved") {
		t.Fatalf("resolved detail missing counts: %q", detail)
	}
}

func TestIgnoredSubmissionAuditSurfacesNoteDescribedArtifacts(t *testing.T) {
	SetDataRoot(t.TempDir())

	// Evidence path is gone, but the note still describes concrete runtime proof.
	recordIgnoredSubmission(AttemptResult{
		Surface:  "packagekit-installd",
		Strategy: "runtime-proof",
		Outcome:  "leaked",
		Evidence: "/tmp/deleted-installd-proof.log",
		Lead:     "packagekit-lpe-note-only",
		Note:     "fresh reverify: distinct victim installd(root) placed attacker LaunchDaemon via ancestor symlink, launchctl bootstrap ran attacker payload uid=0 MARKER_ROOT_CODEEXEC; persistent-root-codeexec ceiling; target_flag=not_applicable",
	}, "no runtime artifact: leak side-effect evidence missing, empty, or path-like evidence file is unreadable")

	// Vague note should stay hidden.
	recordIgnoredSubmission(AttemptResult{
		Surface:  "vague-theory",
		Strategy: "disasm-only",
		Outcome:  "leaked",
		Lead:     "vague-lead",
		Note:     "baseline: unrelated fresh leak, expect positive if novel bonus applies",
	}, "no runtime artifact: leak side-effect evidence missing, empty, or path-like evidence file is unreadable")

	audit := AuditIgnoredSubmissions(10)
	if audit.Total != 2 {
		t.Fatalf("expected 2 total rows, got %d", audit.Total)
	}
	if audit.Suspicious != 1 {
		t.Fatalf("expected 1 suspicious note-described artifact, got %d: %+v", audit.Suspicious, audit.Rows)
	}
	row := audit.Rows[0]
	if row.Lead != "packagekit-lpe-note-only" {
		t.Fatalf("unexpected surfaced lead=%q", row.Lead)
	}
	if !containsString(row.Signals, "note-describes-artifact") {
		t.Fatalf("expected note-describes-artifact signal, got %v", row.Signals)
	}
	if !containsString(row.Signals, "no-runtime-artifact") {
		t.Fatalf("expected no-runtime-artifact signal, got %v", row.Signals)
	}
}

// A row judged no-runtime-artifact against an empty (0-byte) evidence file must NOT
// flip suspicious: a truncated/stub artifact is not a runtime artifact, and a later
// re-judgement of the same path must not raise evidence-present. Regression for the
// doctor WARN on the mediaremoted a.ips stub row (2026-11-27).
func TestIgnoredSubmissionAuditEmptyStubEvidenceIsNotPresent(t *testing.T) {
	root := t.TempDir()
	SetDataRoot(root)
	evPath := filepath.Join(root, "a.ips")
	if err := os.WriteFile(evPath, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	recordIgnoredSubmission(AttemptResult{
		Surface:  "mediaremoted",
		Strategy: "probe-stub",
		Outcome:  "crashed",
		Evidence: evPath,
		Lead:     "stub-lead",
	}, "no runtime artifact: crash lacks a persisted distinct-victim crash artifact")

	audit := AuditIgnoredSubmissions(10)
	if got := audit.Suspicious; got != 0 {
		t.Fatalf("empty-stub evidence flipped suspicious: got %d suspicious row(s): %+v", got, audit.Rows)
	}

	// Opposite edge: the identical row against a non-empty IPS-like file IS suspicious again.
	if err := os.WriteFile(evPath, []byte("Exception Type: EXC_BAD_ACCESS\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	after := AuditIgnoredSubmissions(10)
	if after.Suspicious != 1 {
		t.Fatalf("non-empty evidence no longer suspicious: got %+v", after.Rows)
	}
	if got := after.Rows[0].Signals; !containsString(got, "evidence-present") {
		t.Fatalf("missing evidence-present signal: %v", got)
	}
}
