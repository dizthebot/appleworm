package learning

import (
	"testing"

	"github.com/hazcod/appleworm/internal/ips"
)

// Regression: a mitigation-caught trap in a distinct ROOT victim must be bankable as a finding.
//
// EXC_BREAKPOINT carries no fault address, so the validFAR() requirement in crashIPSProves could
// never pass for one. Observed 2026-07-31 on
// yield:apple-cve-cve-2025-24234-macos-13-7-5-accountpolicy: a uid=501 process stores an attacker
// policyContent string, a wrong-password `dscl . -authonly` makes ROOT opendirectoryd (userID 0,
// pid 802, SIP-on 25G72 VM) pass it as the FORMAT argument to +[NSPredicate predicateWithFormat:]
// and evaluate it, and Foundation's guard traps the CAST. Requiring a FAR asks a logic/injection
// finding to look like memory corruption, so it silently never banked and never escalated -- the
// observe warning reported exactly that: "a novel/converted crash needs a non-zero -far".
func TestPrivilegedVictimGate(t *testing.T) {
	// The real shape.
	root := ips.Report{Proc: "opendirectoryd", UserID: 0, SelfHarness: false,
		Verdict: "mitigation-detected-dos"}
	if !crashVictimIsPrivileged(root) {
		t.Error("root victim (userID 0) must qualify")
	}

	// An ordinary user-process abort must NOT qualify -- that is the case the FAR rule was
	// protecting against, and it must stay protected.
	user := ips.Report{Proc: "SomeApp", UserID: 501, Verdict: "mitigation-detected-dos"}
	if crashVictimIsPrivileged(user) {
		t.Error("uid 501 victim must not qualify as privileged")
	}

	// A report with no userID at all must not qualify: absence is not evidence of root.
	missing := ips.Report{Proc: "opendirectoryd", UserID: -1, Verdict: "mitigation-detected-dos"}
	if crashVictimIsPrivileged(missing) {
		t.Error("missing userID (-1) must not qualify")
	}

	// No identifiable victim at all.
	if crashVictimIsPrivileged(ips.Report{Proc: "", UserID: 0}) {
		t.Error("empty proc must not qualify")
	}
}

// The UserID field must actually parse from a real .ips body, or the gate is decorative.
func TestUserIDParsesFromReport(t *testing.T) {
	raw := `{"app_name":"opendirectoryd","incident_id":"X"}
{"procName":"opendirectoryd","procPath":"/usr/libexec/opendirectoryd","pid":802,"userID":0,
"exception":{"type":"EXC_BREAKPOINT"}}`
	rep := ips.Parse(raw)
	if rep.UserID != 0 {
		t.Errorf("UserID = %d, want 0 parsed from the report body", rep.UserID)
	}
	// A report without userID must yield -1, not a misleading 0.
	rep2 := ips.Parse(`{"procName":"x"}` + "\n" + `{"procName":"x","procPath":"/bin/x"}`)
	if rep2.UserID != -1 {
		t.Errorf("absent userID = %d, want -1", rep2.UserID)
	}
}
