package learning

import (
	"os"
	"path/filepath"
	"testing"
)

const dyldLaunchAbortIPSFixture = `{"app_name":"mdworker_shared","bug_type":"309","os_version":"macOS 27.0 (26A5416b)"}
{"procName":"mdworker_shared","procPath":"\/System\/Library\/Frameworks\/CoreServices.framework\/Versions\/A\/Support\/mdworker_shared","userID":501,"faultingThread":0,"exception":{"type":"EXC_CRASH","signal":"SIGABRT"},"termination":{"code":9,"flags":518,"namespace":"DYLD","reasons":["tried: '/tmp/airdrop_legacy_hook.dylib' (no such file)"]},"threads":[{"triggered":true,"id":1,"frames":[{"imageIndex":1,"imageOffset":23860,"symbol":"__abort_with_payload"}]}],"usedImages":[{"name":"mdworker_shared"},{"name":"dyld"}]}`

const realVictimFaultIPSFixture = `{"app_name":"qlmanage","bug_type":"309","os_version":"macOS 27.0 (26A5416b)"}
{"procName":"qlmanage","procPath":"\/usr\/bin\/qlmanage","userID":501,"faultingThread":0,"exception":{"type":"EXC_BAD_ACCESS","signal":"SIGSEGV"},"threads":[{"triggered":true,"id":1,"threadState":{"far":{"value":140234000000016}},"frames":[{"imageIndex":0,"imageOffset":4660,"symbol":"decodeTile"}]}],"usedImages":[{"name":"ImageIO"}],"vmRegionInfo":"0x7f8a00000010 is in MALLOC_SMALL heap region"}`

func writeFixtureIPS(t *testing.T, name, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatalf("write fixture: %v", err)
	}
	return p
}

// A dyld launch abort must be rejected by BOTH Gate-0 crash gates: it can never bank as a crash
// outcome and can never satisfy the distinct-victim artifact requirement.
func TestLaunchFailureIPSFailsBothCrashGates(t *testing.T) {
	p := writeFixtureIPS(t, "mdworker_shared-launch.ips", dyldLaunchAbortIPSFixture)
	if !crashIPSNeg(p) {
		t.Fatalf("crashIPSNeg = false; a dyld launch abort must be classified NEG")
	}
	if crashIPSProves(p, "0x0") {
		t.Fatalf("crashIPSProves = true; a victim halted before main() proves no boundary crossing")
	}
}

// Opposite edge (must-still-pass): a genuine heap-adjacent fault in a distinct Apple victim keeps
// passing the gates, so the new rule cannot silently kill real findings.
func TestRealVictimFaultStillPassesCrashGates(t *testing.T) {
	p := writeFixtureIPS(t, "qlmanage-fault.ips", realVictimFaultIPSFixture)
	if crashIPSNeg(p) {
		t.Fatalf("crashIPSNeg = true; a malloc-adjacent write candidate must not be NEG")
	}
	if !crashIPSProves(p, "0x7f8a00000010") {
		t.Fatalf("crashIPSProves = false; a real distinct-victim fault must still prove a Gate-0 artifact")
	}
}

// Must-still-fail: missing artifact stays rejected (the gate is fail-closed, not merely namespace-aware).
func TestMissingArtifactStillFailsCrashProves(t *testing.T) {
	if crashIPSProves(filepath.Join(t.TempDir(), "absent.ips"), "0x7f8a00000010") {
		t.Fatalf("crashIPSProves = true for a nonexistent .ips; gate must fail closed")
	}
}
