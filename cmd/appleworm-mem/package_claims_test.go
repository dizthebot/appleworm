package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func boolPtr(b bool) *bool { return &b }

// The gates below used to decide tier and boundary by matching phrases in REPORT.md. A package
// that reworded its report silently stopped tripping them. The typed claim must win over the
// prose scan in both directions, so wording can neither create nor suppress a claim.
func TestPackageClaimStructuredOverridesProse(t *testing.T) {
	proseClaims := "proven sandboxed App Sandbox caller receives protected bytes"
	cases := []struct {
		name  string
		claim *packageClaims
		want  bool
	}{
		{"prose only", nil, true},
		{"structured false beats prose true", &packageClaims{AppSandboxReach: boolPtr(false)}, false},
		{"structured true", &packageClaims{AppSandboxReach: boolPtr(true)}, true},
	}
	for _, tc := range cases {
		got := packageClaimsAppSandboxReach(tc.claim, proseClaims)
		if got.Value != tc.want {
			t.Errorf("%s: got %v want %v", tc.name, got.Value, tc.want)
		}
		if wantStructured := tc.claim != nil; got.Structured != wantStructured {
			t.Errorf("%s: Structured=%v want %v", tc.name, got.Structured, wantStructured)
		}
	}
}

// Drift is reported only when a claim was actually decided by prose. A package that makes no
// such claim, or that declares one structurally, must not be nagged.
func TestPackageClaimDriftOnlyForProseDecidedClaims(t *testing.T) {
	prose := packageClaimsAppSandboxReach(nil, "proven sandboxed App Sandbox caller receives protected bytes")
	structured := packageClaimsAppSandboxReach(&packageClaims{AppSandboxReach: boolPtr(true)}, "irrelevant")
	absent := packageClaimsAppSandboxReach(nil, "a report making no such claim")

	if got := packageClaimDriftIssues(prose); len(got) != 1 || !strings.Contains(got[0], "app_sandbox_reach") {
		t.Errorf("prose-decided claim should drift once naming the field, got %v", got)
	}
	if got := packageClaimDriftIssues(structured); len(got) != 0 {
		t.Errorf("structured claim must not drift, got %v", got)
	}
	if got := packageClaimDriftIssues(absent); len(got) != 0 {
		t.Errorf("absent claim must not drift, got %v", got)
	}
}

// packageLintIssues is also the library predicate used by queue and overseer scans. Those
// callers must be able to evaluate many packages without flooding their process stderr;
// advisory rendering belongs to the human-facing CLI boundary.
func TestPackageLintIssuesDoesNotWriteAdvisoriesToStderr(t *testing.T) {
	root := t.TempDir()
	payload := filepath.Join(root, packageApplePayloadDir)
	if err := os.MkdirAll(payload, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(payload, "REPORT.md"), []byte("# Finding\nA proven sandboxed App Sandbox caller receives protected bytes.\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	_, stderr := captureStdoutStderr(t, func() {
		_ = packageLintIssues(root)
	})
	if strings.Contains(stderr, "package-lint advisory:") {
		t.Fatalf("library lint evaluation wrote a CLI advisory to stderr: %q", stderr)
	}
}

func TestPackageLintClaimDriftAdvisoriesPreservePlainCLISignal(t *testing.T) {
	root := t.TempDir()
	payload := filepath.Join(root, packageApplePayloadDir)
	if err := os.MkdirAll(payload, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(payload, "REPORT.md"), []byte("# Finding\nA proven sandboxed App Sandbox caller receives protected bytes.\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	advisories := strings.Join(packageLintClaimDriftAdvisories(root), "\n")
	for _, field := range []string{"app_sandbox_reach", "protected_bytes_read"} {
		if !strings.Contains(advisories, field) {
			t.Errorf("plain CLI advisory signal lost field %q: %s", field, advisories)
		}
	}
}

func TestPackageClaimsForPayloadReadsSidecar(t *testing.T) {
	root := t.TempDir()
	payload := filepath.Join(root, packageApplePayloadDir)
	if err := os.MkdirAll(payload, 0o755); err != nil {
		t.Fatal(err)
	}
	if got := packageClaimsForPayload(payload); got != nil {
		t.Fatalf("no sidecar should yield nil claims, got %#v", got)
	}
	body := `{"sip_mode":"sip-on","claims":{"app_sandbox_reach":false,"target_flag":"not_applicable","victim_proc":"QuickLookUIService"}}`
	if err := os.WriteFile(filepath.Join(root, packageQAStatusFilename), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	got := packageClaimsForPayload(payload)
	if got == nil || got.AppSandboxReach == nil || *got.AppSandboxReach {
		t.Fatalf("expected structured app_sandbox_reach=false, got %#v", got)
	}
	if got.TargetFlag != "not_applicable" || got.VictimProc != "QuickLookUIService" {
		t.Errorf("unexpected claims: %#v", got)
	}
}

// Target-Flag state was decided by wording: a report saying "captured" in an unrelated
// sentence tripped the captured gate, and a reworded disposition stopped tripping the
// not_applicable gate. The typed enum must decide both, in both directions.
func TestPackageTargetFlagStateFromTypedEnum(t *testing.T) {
	proseCaptured := "TARGET_FLAG_RESULT: FLAG_CAPTURED on the victim"
	proseNA := "Target Flag: not_applicable for this logic bug"
	cases := []struct {
		name         string
		claim        *packageClaims
		text         string
		wantCaptured bool
		wantNA       bool
	}{
		{"prose captured", nil, proseCaptured, true, false},
		{"prose not applicable", nil, proseNA, false, true},
		{"typed not_applicable beats captured prose", &packageClaims{TargetFlag: "not_applicable"}, proseCaptured, false, true},
		{"typed captured beats na prose", &packageClaims{TargetFlag: "captured"}, proseNA, true, false},
		{"typed not_captured suppresses both", &packageClaims{TargetFlag: "not_captured"}, proseCaptured, false, false},
		{"unknown enum falls back to prose", &packageClaims{TargetFlag: "banana"}, proseCaptured, true, false},
	}
	for _, tc := range cases {
		captured, na := packageTargetFlagState(tc.claim, tc.text)
		if captured.Value != tc.wantCaptured {
			t.Errorf("%s: captured=%v want %v", tc.name, captured.Value, tc.wantCaptured)
		}
		if na.Value != tc.wantNA {
			t.Errorf("%s: notApplicable=%v want %v", tc.name, na.Value, tc.wantNA)
		}
	}
}

// Feeding the structured claims file back through the prose scanners defeats the point of
// having typed fields: a package that honestly declared "user_privesc": false put the substring
// "privesc" into the scanned text and FIRED the gate, while declaring nothing passed it. The
// review text must never include QA_STATUS.json.
func TestPackageLintReviewTextExcludesClaimsSidecar(t *testing.T) {
	root := t.TempDir()
	payload := filepath.Join(root, packageApplePayloadDir)
	if err := os.MkdirAll(payload, 0o755); err != nil {
		t.Fatal(err)
	}
	sidecar := `{"sip_mode":"sip-on","claims":{"user_privesc":false,"app_sandbox_reach":false}}`
	if err := os.WriteFile(filepath.Join(root, packageQAStatusFilename), []byte(sidecar), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(payload, packageQAStatusFilename), []byte(sidecar), 0o644); err != nil {
		t.Fatal(err)
	}

	review := packageLintReviewText(root, payload, "# Finding\nA benign logic bug.\n", "")
	for _, key := range []string{"user_privesc", "app_sandbox_reach", "privesc"} {
		if strings.Contains(review, key) {
			t.Errorf("claims sidecar key %q leaked into the prose-scanned review text", key)
		}
	}
	// And the honest declaration must resolve to false rather than being inverted by its own key.
	if got := packageClaimsUserLevelPrivesc(packageClaimsForPayload(payload), strings.ToLower(review)); got.Value {
		t.Error("declaring user_privesc:false must not read as a privesc claim")
	}
}
