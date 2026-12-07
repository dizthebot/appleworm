package main

import (
	"archive/zip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPackageStatusCanonicalAndRoundTrip(t *testing.T) {
	dir := t.TempDir()
	rec := writePackageStatusFile(dir, "sent", "OE9000000000001 uploaded")
	if rec.Status != "sent" {
		t.Fatalf("status=%q, want sent", rec.Status)
	}
	got := readPackageStatusFile(dir)
	if got.Status != "sent" {
		t.Fatalf("read status=%q, want sent", got.Status)
	}
	if got.Note != "OE9000000000001 uploaded" {
		t.Fatalf("note=%q", got.Note)
	}
	if got.UpdatedUnix == 0 || got.UpdatedAt == "" {
		t.Fatalf("timestamp fields not written: %+v", got)
	}
}

func TestPackageStatusReasonRoundTrip(t *testing.T) {
	dir := t.TempDir()
	rec := writePackageStatusFileWithReason(dir, "not-ready", "AUTO: blocked by lint", packageStatusReasonLintAutoBlocked)
	if rec.Reason != packageStatusReasonLintAutoBlocked {
		t.Fatalf("reason=%q, want %q", rec.Reason, packageStatusReasonLintAutoBlocked)
	}
	got := readPackageStatusFile(dir)
	if got.Status != "not-ready" || got.Reason != packageStatusReasonLintAutoBlocked {
		t.Fatalf("read rec=%+v, want not-ready with reason", got)
	}
}

func TestPackageStatusStructuredRoundTrip(t *testing.T) {
	dir := t.TempDir()
	rec := writePackageStatusRecord(dir, packageStatusRecord{
		Status:       "hold",
		Note:         "curated repackage needed",
		BlockerClass: "repackage-needed",
		Owner:        "autonomous",
		NextAction:   "./bin/appleworm-mem package-lint -dir submissions/pkg -fix",
	})
	if rec.JSONPath == "" {
		t.Fatalf("json path missing: %+v", rec)
	}
	got := readPackageStatusFile(dir)
	if got.Status != "hold" || got.BlockerClass != "repackage-needed" || got.Owner != "autonomous" {
		t.Fatalf("typed status did not round trip: %+v", got)
	}
	if got.NextAction != "./bin/appleworm-mem package-lint -dir submissions/pkg -fix" {
		t.Fatalf("next_action=%q", got.NextAction)
	}
	if _, err := os.Stat(filepath.Join(dir, packageStatusJSONFilename)); err != nil {
		t.Fatalf("PACKAGE_STATUS.json missing: %v", err)
	}
}

func TestPackageStatusOperatorHoldRequiresTypedHumanProvenance(t *testing.T) {
	dir := t.TempDir()
	statusPath := filepath.Join(dir, packageStatusJSONFilename)
	if err := os.WriteFile(statusPath, []byte(`{"status":"hold","blocker_class":"impact-evidence-absent","owner":"operator","next_action":"collect impact proof"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := readPackageStatusFile(dir); got.Owner != "autonomous" || packageStatusSuppressesPackageWork(got) {
		t.Fatalf("unattributed operator hold kept out of autonomous work: %+v", got)
	}
	if err := packageStatusCLITypedHoldError(dir, packageStatusRecord{Status: "hold", BlockerClass: "impact-evidence-absent", Owner: "operator", NextAction: "collect impact proof"}); err == nil {
		t.Fatal("CLI accepted operator ownership without a typed human prerequisite")
	}
	if err := os.WriteFile(statusPath, []byte(`{"status":"hold","blocker_class":"impact-evidence-absent","owner":"operator","owner_reason":"operator-claimed","owner_set_by":"operator","owner_set_unix":1792490000,"next_action":"operator review"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := readPackageStatusFile(dir); got.Owner != "operator" {
		t.Fatalf("attributed human claim lost operator ownership: %+v", got)
	}
	if err := os.WriteFile(statusPath, []byte(`{"status":"hold","blocker_class":"external-admission","owner":"operator","next_action":"connect an owned peer"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := readPackageStatusFile(dir); got.Owner != "external" || !packageStatusSuppressesPackageWork(got) {
		t.Fatalf("external resource blocker was requeued as local work: %+v", got)
	}
}

func TestPackageStatusSuppressionFollowsTypedOwnerAndBlocker(t *testing.T) {
	for _, status := range []string{"hold", "not-ready"} {
		rec := packageStatusRecord{Status: status, Reason: "awaiting-consent", BlockerClass: "impact-evidence-absent", Owner: "operator", OwnerReason: "consent", OwnerSetBy: "operator", OwnerSetUnix: 1792490000, NextAction: "obtain consent"}
		if !packageStatusSuppressesPackageWork(rec) {
			t.Fatalf("attributed operator %s must suppress autonomous work: %+v", status, rec)
		}
	}
	for _, reason := range []string{packageStatusReasonLabResourceHardwall, packageStatusReasonYieldScorePackageBlock, packageStatusReasonEvidenceIntegrityHold, packageStatusReasonPackageLintTerminal} {
		dir := t.TempDir()
		statusPath := filepath.Join(dir, packageStatusJSONFilename)
		if err := os.WriteFile(statusPath, []byte(`{"status":"hold","reason":"`+reason+`","blocker_class":"package-lint","owner":"operator","next_action":"repair package"}`), 0o644); err != nil {
			t.Fatal(err)
		}
		rec := readPackageStatusFile(dir)
		if packageStatusSuppressesPackageWork(rec) {
			t.Fatalf("autonomous code-actionable hold suppressed by legacy reason %q: %+v", reason, rec)
		}
	}
	for _, class := range []string{"known-wall", "duplicate-submitted", "no-security-issue"} {
		rec := packageStatusRecord{Status: "hold", BlockerClass: class, Owner: "autonomous"}
		if !packageStatusSuppressesPackageWork(rec) {
			t.Fatalf("dead verdict re-entered package work: %+v", rec)
		}
		if criticalOutputHoldAutonomouslyConvertible(rec) {
			t.Fatalf("dead verdict re-entered critical conversion: %+v", rec)
		}
	}
	for _, class := range []string{"insufficient-impact", "oracle-validity"} {
		rec := packageStatusRecord{Status: "hold", BlockerClass: class, Owner: "autonomous"}
		if packageStatusSuppressesPackageWork(rec) {
			t.Fatalf("autonomous conversion hold suppressed by broad dead category: %+v", rec)
		}
	}
	for _, class := range []string{"operator", "analyst-review"} {
		if packageStatusExternalResourceClass(class) {
			t.Fatalf("generic decision class treated as proven external resource: %s", class)
		}
	}
}

func TestPackageStatusReownershipPersistsPastNormalizedRead(t *testing.T) {
	dir := t.TempDir()
	statusPath := filepath.Join(dir, packageStatusJSONFilename)
	if err := os.WriteFile(statusPath, []byte(`{"status":"hold","blocker_class":"impact-evidence-absent","owner":"operator","next_action":"collect impact proof"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	writePackageStatusRecord(dir, packageStatusRecord{Status: "hold", BlockerClass: "impact-evidence-absent", Owner: "autonomous", NextAction: "collect impact proof"})
	raw, err := os.ReadFile(statusPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"owner": "autonomous"`) {
		t.Fatalf("reownership only changed the in-memory projection: %s", raw)
	}
}

func TestReadPackageStatusJSONTypedRepackageHoldBecomesAutonomous(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "PACKAGE_STATUS.json"), []byte(`{"status":"hold","note":"curated repackage needed","blocker_class":"repackage-needed","owner":"autonomous"}`+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	got := readPackageStatusFile(dir)
	if got.Status != "hold" {
		t.Fatalf("status=%q raw=%q", got.Status, got.RawStatus)
	}
	if got.Note != "curated repackage needed" {
		t.Fatalf("note=%q", got.Note)
	}
	if got.BlockerClass != "repackage-needed" || got.Owner != "autonomous" {
		t.Fatalf("repackage hold should preserve autonomous typed blocker: %+v", got)
	}
	if got.NextAction == "" {
		t.Fatalf("autonomous repackage hold should infer next_action: %+v", got)
	}
}

func TestPackageStatusTerminalSuppressedDoesNotInferNextAction(t *testing.T) {
	dir := t.TempDir()
	rec := writePackageStatusRecord(dir, packageStatusRecord{
		Status:       "suppressed",
		Reason:       "insufficient-impact",
		BlockerClass: "insufficient-impact",
		Owner:        "autonomous",
	})
	if rec.Status != "suppressed" {
		t.Fatalf("status=%q, want suppressed", rec.Status)
	}
	if rec.NextAction != "" {
		t.Fatalf("terminal suppressed status inferred next_action=%q", rec.NextAction)
	}
	got := readPackageStatusFile(dir)
	if got.NextAction != "" {
		t.Fatalf("terminal suppressed status read with next_action=%q", got.NextAction)
	}
}

func TestReadPackageStatusRejectsNonCanonicalJSONStatus(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "PACKAGE_STATUS.json"), []byte(`{"status":"HOLD curated repackage needed","blocker_class":"repackage-needed","owner":"autonomous"}`+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	got := readPackageStatusFile(dir)
	if got.Status != "" || got.RawStatus != "HOLD curated repackage needed" {
		t.Fatalf("non-canonical JSON status must not parse as a typed package state: %+v", got)
	}
}

func TestPackageStatusRequiredLabBaseFieldsRoundTripAndPreserve(t *testing.T) {
	dir := t.TempDir()
	rec := writePackageStatusRecord(dir, packageStatusRecord{
		Status:        "hold",
		Reason:        "target-exact-vm-base-missing",
		BlockerClass:  "lab-base-absent",
		Owner:         "autonomous",
		Lead:          "udf-childlifetime-uaf",
		RequiredBase:  "macos-27.0.1-26a434-sipon",
		RequiredBuild: "26A434",
		RequiredSIP:   "ON",
	})
	if rec.RequiredSIP != "on" {
		t.Fatalf("required_sip=%q, want normalized on", rec.RequiredSIP)
	}
	got := readPackageStatusFile(dir)
	if got.RequiredBase != "macos-27.0.1-26a434-sipon" || got.RequiredBuild != "26A434" || got.RequiredSIP != "on" {
		t.Fatalf("required lab-base fields did not round trip: %+v", got)
	}
	writePackageStatusRecord(dir, packageStatusRecord{Status: "hold", Reason: "awaiting-fresh-run"})
	got = readPackageStatusFile(dir)
	if got.Lead != "udf-childlifetime-uaf" || got.RequiredBase != "macos-27.0.1-26a434-sipon" || got.RequiredBuild != "26A434" || got.RequiredSIP != "on" {
		t.Fatalf("omitted write erased preserved fields: %+v", got)
	}
}

func TestPackageStatusTargetExactReasonInfersLabBaseBlocker(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "PACKAGE_STATUS.json"), []byte(`{"status":"hold","reason":"target-exact-vm-base-missing"}`+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	got := readPackageStatusFile(dir)
	if got.BlockerClass != "lab-base-absent" || got.Owner != "autonomous" {
		t.Fatalf("target-exact reason did not normalize to autonomous lab-base blocker: %+v", got)
	}
}

func TestCanonicalPackageStatusAliases(t *testing.T) {
	for _, tc := range []struct {
		raw  string
		want string
	}{
		{"submission-ready", "submit-ready"},
		{"submit-ready-followup", "submit-ready"},
		{"follow-up-ready", "submit-ready"},
		{"ready to submit", "submit-ready"},
		{"submitted", "sent"},
		{"blocked", "gated-review"},
		{"review_ready", "triage-ready"},
		{"follow-up", "follow-up-evidence"},
		{"addendum", "addendum-ready"},
		{"rejected", "suppressed"},
		{"no-security-issue", "suppressed"},
		{"apple-no-security-issue", "suppressed"},
		{"closed-no-security-issue", "suppressed"},
		{"non-viable", "suppressed"},
		{"nonviable", "suppressed"},
		{"not-viable", "suppressed"},
		{"Non-Viable", "suppressed"},
	} {
		got, err := canonicalPackageStatus(tc.raw)
		if err != nil {
			t.Fatalf("%q returned error: %v", tc.raw, err)
		}
		if got != tc.want {
			t.Fatalf("%q -> %q, want %q", tc.raw, got, tc.want)
		}
	}
	// Opposite edge: a genuinely unknown status must still be rejected, so the
	// non-viable alias did not widen the gate to accept arbitrary tokens.
	if _, err := canonicalPackageStatus("banana"); err == nil {
		t.Fatal("unknown status accepted")
	}
	if _, err := canonicalPackageStatus("viable"); err == nil {
		t.Fatal("non-terminal nonsense status 'viable' accepted")
	}
}

// TestNonViablePackageStatusIsTerminalAndDeranked locks the structural fix: a
// KILLED-FP package the hunter marked non-viable must normalize to a terminal
// status, be recognized as terminal by the yield queue, and stop emitting the
// "unknown status" package-lint issue that re-ranked it as top repair work.
func TestNonViablePackageStatusIsTerminalAndDeranked(t *testing.T) {
	dir := t.TempDir()
	body := `{"status":"non-viable","reason":"killed-fp-producer-bug","lead":"x"}` + "\n"
	if err := os.WriteFile(filepath.Join(dir, "PACKAGE_STATUS.json"), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	got := readPackageStatusFile(dir)
	if got.Status != "suppressed" {
		t.Fatalf("non-viable did not normalize to suppressed: %+v", got)
	}
	if got.RawStatus != "" {
		t.Fatalf("non-viable left an unrecognized RawStatus: %+v", got)
	}
	if !packageStatusTerminal(got.Status) {
		t.Fatal("normalized non-viable status is not terminal")
	}
	if !yieldNextTerminalPackageStatus("non-viable") {
		t.Fatal("yield queue does not treat non-viable as terminal; it would re-rank as active work")
	}
}

func TestReadPackageStatusAppleNoSecurityIssueReasonIsTerminalOperatorSuppression(t *testing.T) {
	dir := t.TempDir()
	body := `{"status":"suppressed","reason":"apple-no-security-issue"}` + "\n"
	if err := os.WriteFile(filepath.Join(dir, "PACKAGE_STATUS.json"), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	got := readPackageStatusFile(dir)
	if got.Status != "suppressed" || got.BlockerClass != "no-security-issue" || got.Owner != "operator" {
		t.Fatalf("Apple no-security issue status did not normalize terminal operator suppression: %+v", got)
	}
}

func TestReadPackageStatusRejectsLegacyEqualsSyntaxInJSON(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "PACKAGE_STATUS.json"), []byte("PACKAGE_STATUS=submit-ready-followup\nPurpose: latest OS follow-up\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	got := readPackageStatusFile(dir)
	if got.Status != "" || got.RawStatus != "invalid-json" {
		t.Fatalf("legacy status syntax must not parse from PACKAGE_STATUS.json: %+v", got)
	}
}

func TestPackageRefreshZipSkipsPackageStatus(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, packageApplePayloadDir), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, packageApplePayloadDir, "REPORT.md"), []byte("report"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "PACKAGE_STATUS.json"), []byte(`{"status":"submit-ready"}`+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	zipPath := filepath.Join(dir, "submission.zip")
	if err := os.WriteFile(zipPath, []byte{}, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := packageRefreshZip(dir, zipPath); err != nil {
		t.Fatal(err)
	}
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		t.Fatal(err)
	}
	defer zr.Close()
	gotReport := false
	for _, f := range zr.File {
		if f.Name == "PACKAGE_STATUS.json" {
			t.Fatalf("PACKAGE_STATUS.json included in refreshed zip: %+v", zr.File)
		}
		if f.Name == "REPORT.md" {
			gotReport = true
		}
	}
	if !gotReport {
		t.Fatalf("REPORT.md omitted refreshed zip: %+v", zr.File)
	}
}

func TestPackageRefreshZipSkipsInternalReviewFilesButKeepsEvidence(t *testing.T) {
	dir := t.TempDir()
	files := map[string]string{
		filepath.Join(packageApplePayloadDir, "REPORT.md"):               "report",
		filepath.Join(packageApplePayloadDir, "evidence", "runtime.log"): "runtime proof",
		"PACKAGE_STATUS.json":   `{"status":"submit-ready"}` + "\n",
		"QA_STATUS.json":        `{"sip_mode":"sip-off-only","reason":"unit test internal metadata for SIP-off-only waiver","evidence":["evidence/runtime.log"]}` + "\n",
		"COMPLETENESS.txt":      "internal completeness review",
		"REDTEAM_CHECKLIST.txt": "internal red-team review",
	}
	for name, contents := range files {
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(contents), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	zipPath := filepath.Join(dir, "submission.zip")
	if err := packageRefreshZip(dir, zipPath); err != nil {
		t.Fatal(err)
	}
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		t.Fatal(err)
	}
	defer zr.Close()
	got := make(map[string]bool)
	for _, f := range zr.File {
		got[f.Name] = true
	}
	for _, forbidden := range []string{"PACKAGE_STATUS.json", "QA_STATUS.json", "COMPLETENESS.txt", "REDTEAM_CHECKLIST.txt"} {
		if got[forbidden] {
			t.Fatalf("internal review file %q included in submission ZIP", forbidden)
		}
	}
	for _, required := range []string{"REPORT.md", "evidence/runtime.log"} {
		if !got[required] {
			t.Fatalf("submission evidence %q omitted from ZIP: %+v", required, got)
		}
	}
}

// TestPackageStatusLeadPersistsAcrossWriters pins the rename-proof dedup channel:
// a lead written once must survive every later status write that carries no lead
// (every internal writer, and `package-status` invoked without -lead). If it did
// not, a package would silently become lead-unaddressable and a later
// impact-upgrade run on the same lead would mint a second scaffold directory.
func TestPackageStatusLeadPersistsAcrossWriters(t *testing.T) {
	dir := t.TempDir()

	withLead := writePackageStatusRecord(dir, packageStatusRecord{
		Status: "draft",
		Note:   "Gate-4 incomplete",
		Lead:   "cd9660-rrip-handler-oob-read-impact-upgrade",
	})
	if withLead.Lead != "cd9660-rrip-handler-oob-read-impact-upgrade" {
		t.Fatalf("lead not persisted: %+v", withLead)
	}
	if got := readPackageStatusFile(dir); got.Lead != "cd9660-rrip-handler-oob-read-impact-upgrade" {
		t.Fatalf("lead not read back: %+v", got)
	}

	// A later lead-less writer (writePackageStatusFileWithReason, or -lead omitted)
	// must NOT erase it.
	writePackageStatusFileWithReason(dir, "hold", "held for red team", packageStatusReasonOperatorSet)
	got := readPackageStatusFile(dir)
	if got.Status != "hold" {
		t.Fatalf("status=%q, want hold", got.Status)
	}
	if got.Lead != "cd9660-rrip-handler-oob-read-impact-upgrade" {
		t.Fatalf("lead erased by a lead-less writer: %+v", got)
	}

	// Opposite edge: an explicit new lead must still overwrite, and a package that
	// never carried a lead must stay blank rather than inventing one.
	writePackageStatusRecord(dir, packageStatusRecord{Status: "hold", Note: "held for red team", Lead: "replacement-lead"})
	if got := readPackageStatusFile(dir); got.Lead != "replacement-lead" {
		t.Fatalf("explicit lead did not overwrite: %+v", got)
	}
	blank := t.TempDir()
	writePackageStatusFile(blank, "draft", "no lead here")
	if got := readPackageStatusFile(blank); got.Lead != "" {
		t.Fatalf("lead invented for a package that never carried one: %+v", got)
	}
}

func TestSentStatusRequiresStableLead(t *testing.T) {
	if packageStatusHasSentIdentity("sent", "", "") {
		t.Fatal("sent status admitted without a stable lead")
	}
	if !packageStatusHasSentIdentity("sent", "new-lead", "") || !packageStatusHasSentIdentity("sent", "", "recorded-lead") {
		t.Fatal("sent status rejected a supplied or preserved lead")
	}
	if !packageStatusHasSentIdentity("hold", "", "") {
		t.Fatal("nonterminal status incorrectly requires a lead")
	}
}

func TestPackageStatusValidationFailureAutofixesTypedBlocker(t *testing.T) {
	dir := t.TempDir()
	writePackageStatusRecord(dir, packageStatusRecord{
		Status:       "gated-review",
		Lead:         "lead-123",
		BlockerClass: "old-blocker",
		NextAction:   "old action",
	})
	issues := []string{"submit-ready: daemon_cache_state_mutation/sip_on_cache_deletion is a chain component without typed security impact; set target_flag=captured only after evidence proves that impact"}

	rec, ok := writePackageStatusValidationFailure(dir, "submit-ready", issues)
	if !ok {
		t.Fatal("expected validation failure to write auto-fix status")
	}
	if rec.Status == "submit-ready" || rec.Status == "" {
		t.Fatalf("status=%q, want repaired blocking status", rec.Status)
	}
	if rec.Reason != packageStatusReasonLintAutoBlocked {
		t.Fatalf("reason=%q, want %q", rec.Reason, packageStatusReasonLintAutoBlocked)
	}
	if !strings.Contains(rec.Note, "blocked prior submit-ready") || !strings.Contains(rec.Note, "chain component") {
		t.Fatalf("note=%q, want attempted status and issue summary", rec.Note)
	}
	if rec.BlockerClass == "" {
		t.Fatalf("missing typed blocker class: %+v", rec)
	}
	if rec.NextAction == "old action" {
		t.Fatalf("stale next_action preserved across blocker-class change: %+v", rec)
	}
	got := readPackageStatusFile(dir)
	if got.Status != rec.Status || got.Reason != rec.Reason || got.Lead != "lead-123" {
		t.Fatalf("persisted record mismatch: got=%+v rec=%+v", got, rec)
	}
}

func TestPackageStatusRequiresValidationCoversPortalReadyStates(t *testing.T) {
	for _, status := range []string{"triage-ready", "gated-review", "submit-ready", "follow-up-evidence", "addendum-ready", "sent"} {
		if !packageStatusRequiresValidation(status) {
			t.Fatalf("%s should require validation", status)
		}
	}
	for _, status := range []string{"draft", "hold", "not-ready", "suppressed", "duplicate-sent"} {
		if packageStatusRequiresValidation(status) {
			t.Fatalf("%s should not require ready-state validation", status)
		}
	}
}

// TestInferPackageStatusOwnerLintAutoResolvedIsOperator pins the structured owner
// signal for a Gate-4 content-complete, package-lint-clean gated-review package.
// By construction no autonomous repair remains (only human red-team/portal
// review), so the typed reason must infer owner=operator. Before this pin the
// owner inferred as "" and pipeline-metrics counted the quiet operator handoff
// as an active autonomous "submission package blocker" every pass.
func TestInferPackageStatusOwnerLintAutoResolvedIsOperator(t *testing.T) {
	// RED-before-fix: the auto-resolved gated-review reason is an operator handoff.
	if owner := inferPackageStatusOwner(packageStatusRecord{
		Status: "gated-review",
		Reason: packageStatusReasonLintAutoResolved,
	}); owner != "operator" {
		t.Fatalf("auto-resolved gated-review owner=%q, want operator", owner)
	}
	// End-to-end through the on-disk read path (inference runs in
	// normalizePackageStatusRecord), so legacy files written without an owner
	// are repaired on read with no migration.
	dir := t.TempDir()
	writePackageStatusFileWithReason(dir, "gated-review",
		"AUTO: Gate-4 content complete: package-lint clean after prior package-lint QA hold; human red-team/portal review required before submit-ready",
		packageStatusReasonLintAutoResolved)
	if got := readPackageStatusFile(dir); got.Owner != "operator" {
		t.Fatalf("read-path owner=%q, want operator (rec=%+v)", got.Owner, got)
	}
	// Opposite edge (must still work): a lint-auto-BLOCKED package still has an
	// autonomous repair lane and must not be handed to the operator.
	if owner := inferPackageStatusOwner(packageStatusRecord{
		Status: "not-ready",
		Reason: packageStatusReasonLintAutoBlocked,
	}); owner != "autonomous" {
		t.Fatalf("auto-blocked owner=%q, want autonomous", owner)
	}
}

// Explicit owner is authoritative. A human/operator may deliberately park a
// package on a typed blocker that APPLEWORM can usually fix, and that package must
// not be reopened into autonomous package-upgrade work behind their back.
func TestPackageStatusExplicitOperatorOwnerWinsOverAutonomousWorkClass(t *testing.T) {
	for _, class := range []string{"poc-missing", "sip-on-proof", "oracle-validity", "impact-conversion", "insufficient-impact", "repackage-needed"} {
		dir := t.TempDir()
		writePackageStatusRecord(dir, packageStatusRecord{
			Status:       "hold",
			Reason:       packageStatusReasonOperatorSet,
			BlockerClass: class,
			Owner:        "operator",
			OwnerReason:  "operator-claimed",
			OwnerSetBy:   "operator",
			OwnerSetUnix: 1792490000,
			NextAction:   "do the work",
		})
		rec := readPackageStatusFile(dir)
		if rec.Owner != "operator" {
			t.Fatalf("class=%s owner=%q, want operator", class, rec.Owner)
		}
		if !packageStatusSuppressesPackageWork(rec) {
			t.Fatalf("class=%s explicit operator hold must suppress autonomous package work: %+v", class, rec)
		}
		if !yieldNextHumanPackageHandoffForStatus(yieldNextItem{Status: rec.Status, Owner: rec.Owner}, rec.Status) {
			t.Fatalf("class=%s must remain a human handoff", class)
		}
	}
}

func TestPackageStatusInferredOperatorOwnerCanBecomeAutonomousForWorkClass(t *testing.T) {
	for _, class := range []string{"poc-missing", "sip-on-proof", "oracle-validity", "impact-conversion", "insufficient-impact", "repackage-needed"} {
		dir := t.TempDir()
		writePackageStatusRecord(dir, packageStatusRecord{
			Status:       "hold",
			Reason:       packageStatusReasonOperatorSet,
			BlockerClass: class,
			NextAction:   "do the work",
		})
		rec := readPackageStatusFile(dir)
		if rec.Owner != "autonomous" {
			t.Fatalf("class=%s inferred owner=%q, want autonomous", class, rec.Owner)
		}
		if packageStatusSuppressesPackageWork(rec) {
			t.Fatalf("class=%s inferred autonomous hold must stay visible to the hunter: %+v", class, rec)
		}
	}
}

func TestPackageStatusExternalClassKeepsOperatorOwner(t *testing.T) {
	for _, class := range []string{"external-admission", "target-flag", "redteam-loopback", ""} {
		dir := t.TempDir()
		writePackageStatusRecord(dir, packageStatusRecord{
			Status:       "hold",
			Reason:       packageStatusReasonOperatorSet,
			BlockerClass: class,
			Owner:        "operator",
			OwnerReason:  "operator-claimed",
			OwnerSetBy:   "operator",
			OwnerSetUnix: 1792490000,
			NextAction:   "operator decision",
		})
		rec := readPackageStatusFile(dir)
		if rec.Owner != "operator" {
			t.Fatalf("class=%q owner=%q, want operator", class, rec.Owner)
		}
		if !packageStatusSuppressesPackageWork(rec) {
			t.Fatalf("class=%q operator-set hold must stay suppressed: %+v", class, rec)
		}
	}
	// Terminal packages never get re-owned.
	dir := t.TempDir()
	writePackageStatusRecord(dir, packageStatusRecord{Status: "suppressed", BlockerClass: "poc-missing", Owner: "operator", Reason: "operator-set"})
	if rec := readPackageStatusFile(dir); rec.Owner != "operator" {
		t.Fatalf("terminal package owner changed: %q", rec.Owner)
	}
}

func TestPackageStatusCLITypedHoldErrorRejectsUntypedOperatorHold(t *testing.T) {
	dir := t.TempDir()
	// Default CLI reason operator-set infers owner=operator: a bare hold is limbo.
	if err := packageStatusCLITypedHoldError(dir, packageStatusRecord{Status: "hold", Reason: packageStatusReasonOperatorSet}); err == nil {
		t.Fatal("bare operator hold without blocker_class/next_action must be rejected")
	}
	if err := packageStatusCLITypedHoldError(dir, packageStatusRecord{Status: "not-ready", Owner: "external", BlockerClass: "external-admission"}); err == nil {
		t.Fatal("external not-ready with blocker_class but no next_action must be rejected")
	}
}

func TestPackageStatusCLITypedHoldErrorAllowsTypedAndNonBlocking(t *testing.T) {
	dir := t.TempDir()
	cases := []packageStatusRecord{
		{Status: "hold", Reason: packageStatusReasonOperatorSet, BlockerClass: "external-admission", NextAction: "log in an Aqua session and rerun"},
		{Status: "hold", Reason: "package-audit", Owner: "autonomous"},
		{Status: "hold", Reason: packageStatusReasonOperatorSet, BlockerClass: "repackage-needed"},
		{Status: "suppressed", Reason: packageStatusReasonOperatorSet},
		{Status: "draft", Reason: packageStatusReasonOperatorSet},
	}
	for i, rec := range cases {
		if err := packageStatusCLITypedHoldError(dir, rec); err != nil {
			t.Fatalf("case %d (%+v) must be allowed: %v", i, rec, err)
		}
	}
}
