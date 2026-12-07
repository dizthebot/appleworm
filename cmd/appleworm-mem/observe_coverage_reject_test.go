package main

import (
	"strings"
	"testing"

	"github.com/hazcod/appleworm/internal/huntstrategy/learning"
)

// An ASSERTED class that the ledger refuses must exit non-zero. Exit 0 is what let the
// CVE-2026-43686 review believe three dropped `-class lifetime-uaf` cells had landed.
func TestCoverageRejectExitCodeIsNonZeroForAssertedClass(t *testing.T) {
	if got := coverageRejectExitCode("lifetime-uaf", learning.CoverageRejectNone); got != 0 {
		t.Fatalf("a written cell must exit 0, got %d", got)
	}
	for _, r := range []learning.CoverageReject{
		learning.CoverageRejectInvalidClass,
		learning.CoverageRejectInvalidMethod,
		learning.CoverageRejectIncompleteKey,
		learning.CoverageRejectStoreError,
	} {
		if got := coverageRejectExitCode("some-asserted-class", r); got == 0 {
			t.Errorf("asserted class + reject %q exited 0 — the drop is still silent", r)
		}
	}
}

// Opposite edge — the one that protects the loop from this change. 5534 of 13997 live outcome rows
// supply NO -class and salvage cannot derive one; coverage is best-effort for them by design. They
// must keep exit 0 (with the stderr line) or 45% of observe calls start reporting failure and every
// runner that shells out to observe logs a false error.
func TestCoverageRejectKeepsExitZeroWhenNoClassWasAsserted(t *testing.T) {
	for _, r := range []learning.CoverageReject{
		learning.CoverageRejectInvalidClass,
		learning.CoverageRejectInvalidMethod,
		learning.CoverageRejectIncompleteKey,
		learning.CoverageRejectStoreError,
	} {
		for _, flag := range []string{"", "   "} {
			if got := coverageRejectExitCode(flag, r); got != 0 {
				t.Errorf("omitted -class + reject %q exited %d — best-effort coverage must not fail the call", r, got)
			}
		}
	}
}

// The omitted-class path still has to SAY something, or the 5534-row blindness stays invisible.
func TestObserveCoverageRejectMessageCoversOmittedClass(t *testing.T) {
	// Both enums an omitted -class can produce must name the vocabulary. Live, the empty class makes
	// the KEY incomplete, so testing only the invalid-class enum would have missed the real path.
	for _, reject := range []learning.CoverageReject{learning.CoverageRejectInvalidClass, learning.CoverageRejectIncompleteKey} {
		msg := observeCoverageRejectMessage(learning.ObserveDiagnostics{
			CoverageReject: reject,
			CoverageClass:  "",
			CoverageMethod: "static-audit",
		})
		for _, want := range []string{"no -class was supplied", "lifetime-uaf", "NO coverage cell exists"} {
			if !strings.Contains(msg, want) {
				t.Errorf("omitted-class message for %q missing %q:\n%s", reject, want, msg)
			}
		}
	}
}

// The diagnostic must name the rejected value AND the admissible vocabulary, otherwise the agent
// has no way to repair the call. Measured cause of the drop: agents pass skill names
// (apple-verify-memsafety, webkit-source-hunt) as -class because the enum is undiscoverable.
func TestObserveCoverageRejectMessageNamesValueAndVocabulary(t *testing.T) {
	msg := observeCoverageRejectMessage(learning.ObserveDiagnostics{
		CoverageReject: learning.CoverageRejectInvalidClass,
		CoverageClass:  "apple-verify-memsafety",
		CoverageMethod: "static-audit",
		CoverageBuild:  "26A5416b",
	})
	for _, want := range []string{"invalid-class", "apple-verify-memsafety", "lifetime-uaf", "kernel-memory-corruption", "outcome row WAS written"} {
		if !strings.Contains(msg, want) {
			t.Errorf("message missing %q:\n%s", want, msg)
		}
	}

	mmsg := observeCoverageRejectMessage(learning.ObserveDiagnostics{
		CoverageReject: learning.CoverageRejectInvalidMethod,
		CoverageClass:  "lifetime-uaf",
		CoverageMethod: "vibes-audit",
	})
	for _, want := range []string{"invalid-method", "vibes-audit", "static-audit", "disasm-diff"} {
		if !strings.Contains(mmsg, want) {
			t.Errorf("method message missing %q:\n%s", want, mmsg)
		}
	}

	kmsg := observeCoverageRejectMessage(learning.ObserveDiagnostics{
		CoverageReject: learning.CoverageRejectIncompleteKey,
		CoverageClass:  "lifetime-uaf",
		CoverageMethod: "static-audit",
	})
	if !strings.Contains(kmsg, "incomplete") || !strings.Contains(kmsg, "-location") {
		t.Errorf("incomplete-key message must name the missing dimensions:\n%s", kmsg)
	}
}

// Opposite edge: the advertised vocabularies must be the ones the writer actually accepts, or the
// diagnostic sends the agent to a value that is rejected again.
func TestAdvertisedCoverageVocabulariesAreAccepted(t *testing.T) {
	learning.SetDataRoot(t.TempDir())
	for _, class := range learning.CoverageClassNames() {
		for _, method := range coverageMethodNamesSorted() {
			wrote, reject := learning.RecordCoverageScopedReason(class, method, "vocab:probe", "26A5416b", "", "parsed", false, "", "", 1)
			if !wrote || reject != learning.CoverageRejectNone {
				t.Fatalf("advertised pair (%q,%q) was rejected: %q", class, method, reject)
			}
		}
	}
}
