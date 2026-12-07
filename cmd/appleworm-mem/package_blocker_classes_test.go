package main

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// Every blocker class the Go package producers emit must be in the canonical
// vocabulary, or the shipping-blocker census reports it UNCLASSIFIED again.
func TestPackageBlockerClassVocabularyCoversGoProducers(t *testing.T) {
	re := regexp.MustCompile(`BlockerClass\s*=\s*"([a-z0-9-]+)"`)
	for _, f := range []string{"package_lint_issue_kind.go", "package_status.go"} {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range re.FindAllStringSubmatch(string(raw), -1) {
			if !packageBlockerClassKnown(m[1]) {
				t.Errorf("%s emits blocker_class %q missing from package_blocker_classes.json", f, m[1])
			}
		}
	}
	inferRe := regexp.MustCompile(`return "([a-z0-9-]+)"`)
	raw, _ := os.ReadFile("package_status.go")
	src := string(raw)
	i := strings.Index(src, "func inferPackageStatusBlockerClass")
	if i < 0 {
		t.Fatal("inferPackageStatusBlockerClass not found")
	}
	body := src[i:]
	if j := strings.Index(body[1:], "\nfunc "); j > 0 {
		body = body[:j+1]
	}
	for _, m := range inferRe.FindAllStringSubmatch(body, -1) {
		if !packageBlockerClassKnown(m[1]) {
			t.Errorf("inferPackageStatusBlockerClass returns %q missing from vocabulary", m[1])
		}
	}
}

func TestPackageStatusCLIRejectsUntypedHoldBlockerClass(t *testing.T) {
	dir := t.TempDir()
	err := packageStatusCLITypedHoldError(dir, packageStatusRecord{Status: "hold", BlockerClass: "impact-upgrade-pointer-leak-boundary-null", Owner: "autonomous", NextAction: "x"})
	if err == nil || !strings.Contains(err.Error(), "not in the typed vocabulary") {
		t.Fatalf("free-form hold blocker_class accepted: %v", err)
	}
	// opposite edges: typed classes, suffix families, empty class, and non-hold statuses still pass
	for _, bc := range []string{"target-flag", "impact-evidence-absent", "usb-hardware-absent", "companion-unavailable", ""} {
		if err := packageStatusCLITypedHoldError(dir, packageStatusRecord{Status: "hold", BlockerClass: bc, Owner: "autonomous", NextAction: "x"}); err != nil {
			t.Errorf("typed hold blocker_class %q rejected: %v", bc, err)
		}
	}
	if err := packageStatusCLITypedHoldError(dir, packageStatusRecord{Status: "suppressed", BlockerClass: "free-form-terminal"}); err != nil {
		t.Errorf("terminal status must not be vocabulary-gated: %v", err)
	}
	// operator-owned hold still needs class + next action
	if err := packageStatusCLITypedHoldError(dir, packageStatusRecord{Status: "hold", BlockerClass: "target-flag", Owner: "operator"}); err == nil {
		t.Errorf("operator hold without next_action accepted")
	}
}
