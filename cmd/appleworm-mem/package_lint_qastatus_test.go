package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A package that honestly declares "user_privesc": false must NOT trip the
// target-flag/privesc contradiction gate. Before the fix, QA_STATUS.json was folded into
// the prose text and the key name "user_privesc" matched the "privesc" substring, so
// declaring the claim truthfully fired the gate while omitting it passed.
func TestQAStatusHonestPrivescFalseDoesNotTripTargetFlagGate(t *testing.T) {
	dir := t.TempDir()
	payload := filepath.Join(dir, "apple")
	if err := os.MkdirAll(payload, 0o755); err != nil {
		t.Fatal(err)
	}
	report := "## Target Flag\n\ntarget_flag: not_applicable — authorization bypass, no corruption primitive.\n"
	if err := os.WriteFile(filepath.Join(payload, "REPORT.md"), []byte(report), 0o644); err != nil {
		t.Fatal(err)
	}
	qa := `{"sip_mode":"sip_on","claims":{"target_flag":"not_applicable","user_privesc":false}}`
	if err := os.WriteFile(filepath.Join(dir, packageQAStatusFilename), []byte(qa), 0o644); err != nil {
		t.Fatal(err)
	}

	claims := packageClaimsForPayload(payload)
	if claims == nil {
		t.Fatal("QA_STATUS.json did not parse into packageClaims")
	}
	if claims.UserPrivesc == nil || *claims.UserPrivesc {
		t.Fatalf("expected structured user_privesc=false, got %v", claims.UserPrivesc)
	}
	reviewText := packageLintReviewText(dir, payload, report, "")
	if packageTargetFlagPrivescContradiction(claims, reviewText) {
		t.Fatal("honest user_privesc=false tripped the target-flag privesc gate")
	}
}

// The gate must still fire for a package that really does claim user-level privesc.
func TestQAStatusPrivescTrueStillTripsTargetFlagGate(t *testing.T) {
	dir := t.TempDir()
	payload := filepath.Join(dir, "apple")
	if err := os.MkdirAll(payload, 0o755); err != nil {
		t.Fatal(err)
	}
	report := "target_flag: not_applicable\n"
	if err := os.WriteFile(filepath.Join(payload, "REPORT.md"), []byte(report), 0o644); err != nil {
		t.Fatal(err)
	}
	qa := `{"sip_mode":"sip_on","claims":{"target_flag":"not_applicable","user_privesc":true}}`
	if err := os.WriteFile(filepath.Join(dir, packageQAStatusFilename), []byte(qa), 0o644); err != nil {
		t.Fatal(err)
	}
	claims := packageClaimsForPayload(payload)
	reviewText := packageLintReviewText(dir, payload, report, "")
	if !packageTargetFlagPrivescContradiction(claims, reviewText) {
		t.Fatal("user_privesc=true with not_applicable Target Flag should trip the gate")
	}
}

// Defence in depth: even if a caller feeds structured-claims text straight into the prose
// matcher, the claim KEY names must not be mistaken for the keywords they contain.
func TestPrivescProseIgnoresStructuredClaimKeyNames(t *testing.T) {
	raw := `{"claims":{"user_privesc":false,"app_sandbox_reach":true,"protected_bytes_read":false}}`
	if packageClaimsUserLevelPrivescProse(raw) {
		t.Fatal("claim key names matched the privesc keyword; honest declaration would fire the gate")
	}
	if !packageClaimsUserLevelPrivescProse("this report proves local privilege escalation to root") {
		t.Fatal("genuine privesc prose should still match")
	}
}

// The SIP-on QA gate must key off the packager's TYPED capture-run posture. The runtime host
// packages with SIP off while verify-vm guests capture with SIP on, so a host-derived stamp
// (or report prose saying "SIP DISABLED") used to bury a genuine SIP-on capture.
func TestCaptureSIPModeSIPOnRequiresZipEvidenceAndNoPackagingHostBleed(t *testing.T) {
	dir := t.TempDir()
	qa := `{"schema_version":2,"sip_mode":"sip-on","capture_sip_mode":"sip-on","sip_mode_source":"capture-run-evidence","packaging_host_sip_mode":"sip-off"}`
	if err := os.WriteFile(filepath.Join(dir, packageQAStatusFilename), []byte(qa), 0o644); err != nil {
		t.Fatal(err)
	}
	issues, decided := packageCaptureSIPModeQAIssues(dir)
	if !decided {
		t.Fatal("capture_sip_mode=sip-on must decide the SIP-on QA gate structurally")
	}
	// No ZIP present yet: the gate must still demand the SIP-on artifact in the ZIP.
	if len(issues) != 1 || !strings.Contains(issues[0], "root ZIP missing SIP-on QA evidence") {
		t.Fatalf("expected the missing-ZIP-artifact issue, got %v", issues)
	}
}

// Opposite edge: a genuinely SIP-off capture must NOT be silently promoted, and a package with
// no typed field must fall through to the legacy prose path rather than being auto-decided.
func TestCaptureSIPModeSIPOffAndMissingFieldDoNotDecideGate(t *testing.T) {
	for _, tc := range []struct {
		name string
		qa   string
	}{
		{"sip-off capture", `{"schema_version":2,"sip_mode":"sip-off","capture_sip_mode":"sip-off","sip_mode_source":"capture-run-evidence"}`},
		{"unknown capture", `{"schema_version":2,"sip_mode":"sip-off","capture_sip_mode":"unknown","sip_mode_source":"packaging-host"}`},
		{"legacy schema v1", `{"schema_version":1,"sip_mode":"sip-off"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, packageQAStatusFilename), []byte(tc.qa), 0o644); err != nil {
				t.Fatal(err)
			}
			if issues, decided := packageCaptureSIPModeQAIssues(dir); decided {
				t.Fatalf("capture_sip_mode must not decide the gate here, got issues=%v", issues)
			}
		})
	}
}

// Conflicting evidence must block submit-ready instead of resolving into a confident claim.
func TestCaptureSIPModeConflictedBlocksSubmitReady(t *testing.T) {
	dir := t.TempDir()
	qa := `{"schema_version":2,"sip_mode":"sip-off","capture_sip_mode":"conflicted","sip_mode_source":"packaging-host"}`
	if err := os.WriteFile(filepath.Join(dir, packageQAStatusFilename), []byte(qa), 0o644); err != nil {
		t.Fatal(err)
	}
	issues, decided := packageCaptureSIPModeQAIssues(dir)
	if !decided || len(issues) != 1 || !strings.Contains(issues[0], "capture_sip_mode=conflicted") {
		t.Fatalf("conflicted capture posture must block submit-ready, got decided=%v issues=%v", decided, issues)
	}
}

func TestTypedRootDaemonStateMutationDoesNotClearYieldChainOnly(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, packageApplePayloadDir), 0o755); err != nil {
		t.Fatal(err)
	}
	text := "macOS no TCC grant not same-process metadata path history"
	if issue := packageYieldIssue(text); issue == "" {
		t.Fatal("expected generic prose score to classify weak wording as chain-only")
	}
	qa := `{"claims":{"daemon_cache_state_mutation":true,"sip_on_cache_deletion":true}}`
	if err := os.WriteFile(filepath.Join(dir, packageQAStatusFilename), []byte(qa), 0o644); err != nil {
		t.Fatal(err)
	}
	if !packageHasTypedRootDaemonStateMutation(dir) {
		t.Fatal("typed root-daemon state mutation claim was not recognized")
	}
	if issue := packageYieldIssue(text); issue == "" {
		t.Fatal("typed SIP-on root-daemon cache mutation must not clear yield chain-only gate without proven privesc, protected-data, or security-decision impact")
	}
}

func TestSubmitReadyImpactGateTreatsCacheMutationAsChainComponent(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, packageApplePayloadDir), 0o755); err != nil {
		t.Fatal(err)
	}
	qa := `{"claims":{"daemon_cache_state_mutation":true,"sip_on_cache_deletion":true}}`
	if err := os.WriteFile(filepath.Join(dir, packageQAStatusFilename), []byte(qa), 0o644); err != nil {
		t.Fatal(err)
	}
	issues := packageSubmitReadyImpactClaimIssues(dir)
	if len(issues) != 1 || !strings.Contains(issues[0], "chain component") {
		t.Fatalf("cache mutation alone must stay chain component, got %v", issues)
	}
}

func TestSubmitReadyImpactGateAcceptsTypedSecurityImpact(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, packageApplePayloadDir), 0o755); err != nil {
		t.Fatal(err)
	}
	qa := `{"claims":{"daemon_cache_state_mutation":true,"sip_on_cache_deletion":true,"security_decision_impact":true}}`
	if err := os.WriteFile(filepath.Join(dir, packageQAStatusFilename), []byte(qa), 0o644); err != nil {
		t.Fatal(err)
	}
	if issues := packageSubmitReadyImpactClaimIssues(dir); len(issues) != 0 {
		t.Fatalf("typed security decision impact should clear submit-ready impact gate, got %v", issues)
	}
}

func TestSubmitReadyImpactGateBlocksControlEquivalentNoImpact(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, packageApplePayloadDir), 0o755); err != nil {
		t.Fatal(err)
	}
	qa := `{"claims":{"security_decision_impact":true,"control_equivalent_behavior":true,"control_artifact":"evidence/baseline-control.log"}}`
	if err := os.WriteFile(filepath.Join(dir, packageQAStatusFilename), []byte(qa), 0o644); err != nil {
		t.Fatal(err)
	}
	issues := packageSubmitReadyImpactClaimIssues(dir)
	if len(issues) != 1 || !strings.Contains(issues[0], "control_equivalent_behavior=true") {
		t.Fatalf("control-equivalent behavior must block submit-ready, got %v", issues)
	}
	rec := packageLintIssueRecordFor(issues[0])
	if rec.Code != packageLintIssueInsufficientImpact || rec.BlockerClass != "insufficient-impact" || rec.Status != "hold" {
		t.Fatalf("control-equivalent blocker classified incorrectly: %+v", rec)
	}
}

func TestSubmitReadyImpactGateAllowsDistinctControlImpact(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, packageApplePayloadDir), 0o755); err != nil {
		t.Fatal(err)
	}
	qa := `{"claims":{"security_decision_impact":true,"control_equivalent_behavior":false,"control_artifact":"evidence/baseline-control.log"}}`
	if err := os.WriteFile(filepath.Join(dir, packageQAStatusFilename), []byte(qa), 0o644); err != nil {
		t.Fatal(err)
	}
	if issues := packageSubmitReadyImpactClaimIssues(dir); len(issues) != 0 {
		t.Fatalf("distinct control behavior with typed security impact should pass impact gate, got %v", issues)
	}
}

// TestSIPOnLeakImpactRequiresForeignContentNotJustPrimitive: a SIP-on heap-disclosure claim
// (protected_bytes_read) is submit-ready only when the SIP-on run reproduced the IMPACT. The
// guard-fill oracle records FOREIGN_MARKER_HIT=<n>; a present-but-zero marker means only the
// attacker's own oversized loopback came back under SIP-on, so the claim is not SIP-on-valid.
// This caught pkg 1792282029 (Spotlight AIFC leak) over-claiming red-team angle 4.
func TestSIPOnLeakImpactRequiresForeignContentNotJustPrimitive(t *testing.T) {
	mkpkg := func(t *testing.T, evidence string) string {
		t.Helper()
		dir := t.TempDir()
		payload := filepath.Join(dir, "apple")
		if err := os.MkdirAll(filepath.Join(payload, "evidence"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(payload, "REPORT.md"), []byte("# report\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if evidence != "" {
			if err := os.WriteFile(filepath.Join(payload, "evidence", "sipon_bracket.txt"), []byte(evidence), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		return dir
	}
	protTrue := func() *packageClaims { b := true; return &packageClaims{ProtectedBytesRead: &b} }

	// RED: SIP-on run only reproduced the loopback (FOREIGN_MARKER_HIT=0) -> impact refuted.
	red := mkpkg(t, "GUARD=Q CTRL_HITS=0/5 ARMED_HITS=4/20 FOREIGN_MARKER_HIT=0\n")
	if confirmed, decided, _ := packageSIPOnLeakImpactConfirmed(red, protTrue()); !decided || confirmed {
		t.Fatalf("FOREIGN_MARKER_HIT=0 must refute impact: decided=%v confirmed=%v", decided, confirmed)
	}
	// GREEN: SIP-on run captured foreign content (FOREIGN_MARKER_HIT>=1) -> confirmed.
	green := mkpkg(t, "GUARD=Q ARMED_HITS=3/20 FOREIGN_MARKER_HIT=2\n")
	if confirmed, decided, _ := packageSIPOnLeakImpactConfirmed(green, protTrue()); !decided || !confirmed {
		t.Fatalf("FOREIGN_MARKER_HIT=2 must confirm impact: decided=%v confirmed=%v", decided, confirmed)
	}
	// Legacy: no oracle marker at all -> undecided, so the gate does not regress older packages.
	legacy := mkpkg(t, "some other evidence, no oracle marker\n")
	if _, decided, _ := packageSIPOnLeakImpactConfirmed(legacy, protTrue()); decided {
		t.Fatalf("absent marker must stay undecided (no regression): decided=%v", decided)
	}
	// Typed claim wins over a stale zero marker: explicit sipon_impact_confirmed=true passes.
	pt, sc := true, true
	typed := &packageClaims{ProtectedBytesRead: &pt, SIPOnImpactConfirmed: &sc}
	if confirmed, decided, structured := packageSIPOnLeakImpactConfirmed(red, typed); !decided || !confirmed || !structured {
		t.Fatalf("typed sipon_impact_confirmed=true must win: decided=%v confirmed=%v structured=%v", decided, confirmed, structured)
	}
	// Pure-function edge: a zero marker alongside a nonzero marker counts as a hit.
	if hit, zero := packageForeignMarkerSignal("FOREIGN_MARKER_HIT=0\nFOREIGN_MARKER_HIT=5\n"); !hit || zero {
		t.Fatalf("any nonzero marker is a hit: hit=%v zero=%v", hit, zero)
	}
}

// GATE 0 boundary clause: a package that claims a cross-boundary security impact
// (app_sandbox_reach / document_revisions_reach / protected_bytes_read /
// security_decision_impact) but whose victim_proc self-admits there is no distinct
// victim process is a self-contained/same-process effect, not a security boundary.
// It must be blocked at the impact-claim gate (which runs for every ready-ish status),
// so it never auto-promotes to triage-ready and pings a human.
func TestImpactClaimWithoutDistinctVictimIsBlocked(t *testing.T) {
	dir := t.TempDir()
	payload := filepath.Join(dir, "apple")
	if err := os.MkdirAll(payload, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(payload, "REPORT.md"), []byte("x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Real shape of 1793283988-sideeffect-tcc-filesystem-sidechannel-docrev-volfs:
	// every boundary boolean is true but victim_proc admits the victim is a file the
	// attacker's own unsandboxed setup step wrote — no distinct victim process.
	qa := `{"sip_mode":"sip-off","claims":{"target_flag":"not_applicable","app_sandbox_reach":true,"document_revisions_reach":true,"protected_bytes_read":true,"victim_proc":"self-contained (no distinct victim process; victim is file on disk written by a separate unsandboxed setup step)"}}`
	if err := os.WriteFile(filepath.Join(dir, packageQAStatusFilename), []byte(qa), 0o644); err != nil {
		t.Fatal(err)
	}
	issues := packageSubmitReadyImpactClaimIssues(dir)
	if len(issues) == 0 {
		t.Fatal("expected a distinct-victim blocker for a boundary impact claim with no distinct victim, got none")
	}
	if !strings.Contains(strings.ToLower(strings.Join(issues, " ")), "distinct victim") {
		t.Fatalf("expected a distinct-victim blocker, got: %v", issues)
	}
}

// Control: the same boundary impact claim with a real distinct victim process must pass.
func TestImpactClaimWithDistinctVictimPasses(t *testing.T) {
	dir := t.TempDir()
	payload := filepath.Join(dir, "apple")
	if err := os.MkdirAll(payload, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(payload, "REPORT.md"), []byte("x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	qa := `{"sip_mode":"sip-on","claims":{"target_flag":"not_applicable","app_sandbox_reach":true,"protected_bytes_read":true,"sipon_impact_confirmed":true,"victim_proc":"mdworker_shared (out-of-process Audio.mdimporter plug-in host)"}}`
	if err := os.WriteFile(filepath.Join(dir, packageQAStatusFilename), []byte(qa), 0o644); err != nil {
		t.Fatal(err)
	}
	if issues := packageSubmitReadyImpactClaimIssues(dir); len(issues) != 0 {
		t.Fatalf("a boundary impact claim with a real distinct victim must pass, got: %v", issues)
	}
}

// Structured signal wins: an explicit distinct_victim=false blocks even when victim_proc
// looks like a real process name (the producer affirmatively determined no boundary).
func TestImpactClaimDistinctVictimFalseStructuredBlocks(t *testing.T) {
	dir := t.TempDir()
	payload := filepath.Join(dir, "apple")
	if err := os.MkdirAll(payload, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(payload, "REPORT.md"), []byte("x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	qa := `{"sip_mode":"sip-on","claims":{"target_flag":"not_applicable","app_sandbox_reach":true,"protected_bytes_read":true,"distinct_victim":false,"victim_proc":"Music"}}`
	if err := os.WriteFile(filepath.Join(dir, packageQAStatusFilename), []byte(qa), 0o644); err != nil {
		t.Fatal(err)
	}
	if issues := packageSubmitReadyImpactClaimIssues(dir); len(issues) == 0 {
		t.Fatal("explicit distinct_victim=false must block the impact claim")
	}
}

func TestYieldIssueForDirTypedImpactIgnoresPathOnlyProse(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, packageApplePayloadDir), 0o755); err != nil {
		t.Fatal(err)
	}
	text := "macOS no TCC grant not same-process metadata path history; checking the workflow path only by string prefix"
	if packageYieldIssueForDir(dir, text) == "" {
		t.Fatal("without typed claims the prose gate must still fire")
	}
	qa := `{"claims":{"app_sandbox_reach":true,"sandbox_impact":"code-exec-outside-sandbox"}}`
	if err := os.WriteFile(filepath.Join(dir, packageQAStatusFilename), []byte(qa), 0o644); err != nil {
		t.Fatal(err)
	}
	if issue := packageYieldIssueForDir(dir, text); issue != "" {
		t.Fatalf("typed sandbox impact must clear prose yield gate, got %q", issue)
	}
	if issue := packageYieldIssueForDir(dir, text+"\nyield: hold"); issue == "" {
		t.Fatal("explicit yield line must still be honored")
	}
}
