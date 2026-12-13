package learning

import (
	"strings"
	"testing"
)

// A uid-0 victim is a privilege boundary only when the system ran it as root. Live 2026-12-13 the
// only uid-0 crash in the corpus was qlmanage started by the harness's own bash (parentProc "bash")
// as root inside the guest: the attacker already held root, yet privilegedOOBReadPrimitive banked
// its recoverable OOB read as a "distinct ROOT victim" primitive.
func harnessElevated(parent string) string {
	return strings.Replace(privilegedOOBReadIPSFixture, `"procName":"coresymbolicationd"`, `"parentProc":"`+parent+`","procName":"coresymbolicationd"`, 1)
}

func TestHarnessElevatedRootVictimOOBReadDoesNotBank(t *testing.T) {
	for _, parent := range []string{"bash", "zsh", "sudo", "python3.12", "Python", "perl5.34", "osascript"} {
		p := writeFixtureIPS(t, "elevated-"+parent+".ips", harnessElevated(parent))
		if crashIPSProves(p, "0x0") {
			t.Fatalf("parentProc %q: a root victim the harness launched crosses no privilege boundary and must not bank", parent)
		}
	}
}

func TestSystemLaunchedRootVictimOOBReadStillBanks(t *testing.T) {
	for _, parent := range []string{"launchd", "sshd", "softwareupdated"} {
		p := writeFixtureIPS(t, "system-"+parent+".ips", harnessElevated(parent))
		if !crashIPSProves(p, "0x0") {
			t.Fatalf("parentProc %q: a system-launched root victim OOB read must still bank", parent)
		}
	}
}
