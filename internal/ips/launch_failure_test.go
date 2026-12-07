package ips

import "testing"

// Real shape of the 2026-08-22 pollution: 207 of the last 250 outcome rows were mdworker_shared .ips
// files whose process was halted by dyld (stale DYLD_INSERT_LIBRARIES in the user/501 launchd domain)
// BEFORE main() ran. far 0x0 fell into the `FAR < 0x1000` branch and each was banked as a
// null-deref-dos "crash" on a Spotlight victim that had never executed a single instruction of its own.
const dyldLaunchAbortIPS = `{"app_name":"mdworker_shared","bug_type":"309","os_version":"macOS 27.0 (26A5416b)"}
{"procName":"mdworker_shared","procPath":"\/System\/Library\/Frameworks\/CoreServices.framework\/Versions\/A\/Frameworks\/Metadata.framework\/Versions\/A\/Support\/mdworker_shared","userID":501,"faultingThread":0,"exception":{"codes":"0x0000000000000000, 0x0000000000000000","rawCodes":[0,0],"type":"EXC_CRASH","signal":"SIGABRT"},"termination":{"code":9,"flags":518,"namespace":"DYLD","reasons":["tried: '/tmp/airdrop_legacy_hook.dylib' (no such file)"]},"threads":[{"triggered":true,"id":1,"frames":[{"imageIndex":1,"imageOffset":23860,"symbol":"__abort_with_payload"},{"imageIndex":1,"imageOffset":227256,"symbol":"dyld4::halt(char const*, dyld4::StructuredError const*)"}]}],"usedImages":[{"name":"mdworker_shared"},{"name":"dyld"}]}`

func TestDyldLaunchAbortIsNotAMemoryFault(t *testing.T) {
	r := Parse(dyldLaunchAbortIPS)
	if r.TerminationNamespace != "DYLD" {
		t.Fatalf("termination namespace = %q, want DYLD", r.TerminationNamespace)
	}
	if !r.LaunchFailure {
		t.Fatalf("LaunchFailure = false, want true for a dyld halt")
	}
	if r.Verdict != "launch-abort-dos" {
		t.Fatalf("verdict = %q, want launch-abort-dos (was null-deref-dos before the fix)", r.Verdict)
	}
	if r.IsWriteCandidate() {
		t.Fatalf("a dyld launch abort must never be a write candidate")
	}
	if r.SelfHarness {
		t.Fatalf("victim is an Apple system binary; SelfHarness must stay false so the alarm path fires")
	}
}

// Opposite edge 1: a genuine EXC_BAD_ACCESS in the SAME victim process, with NO termination namespace,
// must still classify normally. The gate keys on the structured namespace, not on the process name.
func TestRealFaultInSameVictimStillClassifies(t *testing.T) {
	raw := `{"app_name":"mdworker_shared","bug_type":"309"}
{"procName":"mdworker_shared","procPath":"\/System\/Library\/Frameworks\/CoreServices.framework\/Versions\/A\/Support\/mdworker_shared","userID":501,"faultingThread":0,"exception":{"type":"EXC_BAD_ACCESS","signal":"SIGSEGV"},"threads":[{"triggered":true,"id":1,"threadState":{"far":{"value":140234000000016},"esr":{"value":2449473607}},"frames":[{"imageIndex":0,"imageOffset":4660,"symbol":"parseThing"}]}],"usedImages":[{"name":"CoreServices"}]}`
	r := Parse(raw)
	if r.LaunchFailure || r.Verdict == "launch-abort-dos" {
		t.Fatalf("a real fault with no DYLD termination must not be suppressed: verdict=%q launch=%v", r.Verdict, r.LaunchFailure)
	}
	if r.Verdict == "" || r.Verdict == "no-far" {
		t.Fatalf("real EXC_BAD_ACCESS lost its FAR-based verdict: %q", r.Verdict)
	}
}

// Opposite edge 2: a NON-DYLD termination namespace (e.g. SIGNAL/CODESIGNING) must NOT be swallowed by
// the launch-failure gate — only the dynamic-linker halt proves the target never ran.
func TestNonDyldTerminationNamespaceIsNotALaunchFailure(t *testing.T) {
	raw := `{"app_name":"qlmanage","bug_type":"309"}
{"procName":"qlmanage","procPath":"\/usr\/bin\/qlmanage","userID":501,"faultingThread":0,"exception":{"type":"EXC_CRASH","signal":"SIGABRT"},"termination":{"namespace":"SIGNAL","code":6},"threads":[{"triggered":true,"id":1,"frames":[{"imageIndex":0,"imageOffset":4660,"symbol":"__stack_chk_fail"}]}],"usedImages":[{"name":"libsystem"}]}`
	r := Parse(raw)
	if r.TerminationNamespace != "SIGNAL" {
		t.Fatalf("termination namespace = %q, want SIGNAL", r.TerminationNamespace)
	}
	if r.LaunchFailure || r.Verdict == "launch-abort-dos" {
		t.Fatalf("a SIGNAL-namespace stack-canary abort must keep its own verdict, got %q", r.Verdict)
	}
}

// Opposite edge 3: a kernel panic is triaged before any userspace logic and must be untouched.
func TestKernelPanicUnaffectedByLaunchFailureGate(t *testing.T) {
	r := Parse(`{"bug_type":"210"}
{"panicString":"panic(cpu 0): Kernel data abort"}`)
	if r.Verdict != "kernel-panic" {
		t.Fatalf("verdict = %q, want kernel-panic", r.Verdict)
	}
	if r.LaunchFailure {
		t.Fatalf("kernel panic must not be flagged as a launch failure")
	}
}
