package main

import (
	"strings"
	"testing"
)

const launchdPrintPoisoned = `user/501 = {
	type = user
	handle = 501
	active count = 412
	environment = {
		SSH_AUTH_SOCK => /private/tmp/com.apple.launchd.abc/Listeners
		DYLD_INSERT_LIBRARIES => /tmp/airdrop_legacy_hook.dylib
	}
	default environment = {
		PATH => /usr/bin:/bin
	}
}`

const launchdPrintClean = `user/501 = {
	type = user
	handle = 501
	environment = {
		SSH_AUTH_SOCK => /private/tmp/com.apple.launchd.abc/Listeners
		XPC_SERVICE_NAME => 0
	}
}`

func noPathExists(string) bool  { return false }
func allPathsExist(string) bool { return true }

// The exact failure that cost 207 fake outcome rows: a DYLD_INSERT_LIBRARIES pointing at a deleted
// dylib. Every launchd-spawned victim aborts at launch, so this must be a HARD doctor failure.
func TestLaunchEnvDetectsMissingInsertedDylib(t *testing.T) {
	ok, hard, detail := launchEnvInjection(launchdPrintPoisoned, noPathExists)
	if ok {
		t.Fatalf("a DYLD_INSERT_LIBRARIES naming a missing dylib must fail the check; detail=%q", detail)
	}
	if !hard {
		t.Fatalf("a missing inserted dylib aborts every victim launch and must be HARD; detail=%q", detail)
	}
	if !strings.Contains(detail, "DYLD_INSERT_LIBRARIES") || !strings.Contains(detail, "/tmp/airdrop_legacy_hook.dylib") {
		t.Fatalf("detail must name the offending variable and path, got %q", detail)
	}
	if !strings.Contains(detail, "MISSING") {
		t.Fatalf("detail must mark the path missing so the operator sees the launch-abort mode, got %q", detail)
	}
	if strings.Contains(detail, "sudo launchctl unsetenv") {
		t.Fatalf("detail must not prescribe sudo launchctl unsetenv: it does not clear the user bootstrap domain, got %q", detail)
	}
	if !strings.Contains(detail, "log the user session out and back in") {
		t.Fatalf("detail must name the verified user-domain recovery, got %q", detail)
	}
}

// Opposite edge #1: a clean per-user domain must PASS. If this ever fails the check is a false
// alarm generator and would train the operator to ignore the row.
func TestLaunchEnvCleanDomainPasses(t *testing.T) {
	ok, hard, detail := launchEnvInjection(launchdPrintClean, allPathsExist)
	if !ok || hard {
		t.Fatalf("a domain with no DYLD_* variables must pass, got ok=%v hard=%v detail=%q", ok, hard, detail)
	}
}

// Opposite edge #2: an inserted dylib that EXISTS still breaks Gate-0 (the victim no longer runs in
// its default runtime, TL;DR #8) but does not abort launches, so it warns rather than hard-fails.
func TestLaunchEnvPresentDylibWarnsButIsNotHard(t *testing.T) {
	ok, hard, detail := launchEnvInjection(launchdPrintPoisoned, allPathsExist)
	if ok {
		t.Fatalf("an injected dylib makes victim crashes contrived-runtime artifacts and must not pass; detail=%q", detail)
	}
	if hard {
		t.Fatalf("a loadable inserted dylib does not abort launches and must not be HARD; detail=%q", detail)
	}
}

// The check must key off the launchd domain environment only. A DYLD_ mention anywhere else in the
// print output (a job label, an argv, a path) is not a domain variable and must not fire.
func TestLaunchEnvIgnoresNonEnvironmentMentions(t *testing.T) {
	out := `user/501 = {
	services = {
		0	-	com.example.DYLD_INSERT_LIBRARIES.helper
	}
	path = /usr/lib/DYLD_LIBRARY_PATH.plist
}`
	ok, hard, detail := launchEnvInjection(out, noPathExists)
	if !ok || hard {
		t.Fatalf("a DYLD_ substring outside a `KEY => value` binding must not fire, got ok=%v hard=%v detail=%q", ok, hard, detail)
	}
}

// Multi-path variables: only the missing component escalates, and it must be named.
func TestLaunchEnvReportsMissingComponentOfPathList(t *testing.T) {
	out := "user/501 = {\n\tenvironment = {\n\t\tDYLD_LIBRARY_PATH => /usr/lib:/tmp/gone\n\t}\n}"
	exists := func(p string) bool { return p == "/usr/lib" }
	ok, hard, detail := launchEnvInjection(out, exists)
	if ok || !hard {
		t.Fatalf("a path list with a missing component must hard-fail, got ok=%v hard=%v", ok, hard)
	}
	if !strings.Contains(detail, "/tmp/gone") {
		t.Fatalf("detail must name the missing component, got %q", detail)
	}
	if strings.Contains(detail, "MISSING: /usr/lib") {
		t.Fatalf("an existing component must not be reported missing, got %q", detail)
	}
}

// verify-gate must fail closed before acquiring the target lock or launching a producer when the
// per-user bootstrap domain is poisoned. Doctor already knows this state is unusable; allowing the
// target command to run merely creates pre-target exit rows and can misclassify DYLD aborts as
// target behavior.
func TestVerifyGateLaunchEnvPreflightBlocksPoisonedDomain(t *testing.T) {
	blocked, detail := verifyGateLaunchEnvPreflight(func() (bool, bool, string) {
		return false, true, "user/501: DYLD_INSERT_LIBRARIES => /tmp/airdrop_legacy_hook.dylib (MISSING)"
	})
	if !blocked {
		t.Fatal("verify-gate must refuse a poisoned victim launch environment")
	}
	if !strings.Contains(detail, "APPLEWORM_VICTIM_LAUNCH_ENV_BLOCKED") ||
		!strings.Contains(detail, "DYLD_INSERT_LIBRARIES") ||
		!strings.Contains(detail, "TARGET_TRIGGER_SENT=0") {
		t.Fatalf("blocker must be typed and preserve the concrete cause, got %q", detail)
	}
}

func TestVerifyGateLaunchEnvPreflightAllowsCleanDomain(t *testing.T) {
	blocked, detail := verifyGateLaunchEnvPreflight(func() (bool, bool, string) {
		return true, false, "user/501: no DYLD_* variables in the per-user launchd domain"
	})
	if blocked || detail != "" {
		t.Fatalf("clean launch environment must remain runnable, got blocked=%v detail=%q", blocked, detail)
	}
}

func TestVerifyGateLaunchEnvPreflightOnlyAppliesToAutonomousRuns(t *testing.T) {
	if !verifyGateNeedsLaunchEnvPreflight("1") {
		t.Fatal("autonomous verify-gate runs must use the launch environment preflight")
	}
	for _, value := range []string{"", "0"} {
		if verifyGateNeedsLaunchEnvPreflight(value) {
			t.Fatalf("explicit operator verify-gate run %q must remain available for diagnosis", value)
		}
	}
}
