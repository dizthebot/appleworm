package variantdiff

import (
	"os"
	"testing"
)

// TestMain disables the ipsw guard's free-RAM preflight for the whole suite. The
// tests drive a fake `ipsw` shell script that uses essentially no memory, but the
// production default refuses to launch below 10 GB free (tuned for real
// dyld_shared_cache passes). On a host with <10 GB free that gate makes acquire()
// block until the per-command timeout, spuriously failing the collector tests.
func TestMain(m *testing.M) {
	ipswG.cfg.MinFreeKB = 0
	// Disasm prefetch is load-aware; pin host load to idle so worker-count tests are deterministic
	// and host-independent. Tests that exercise the backoff override hostLoad1 locally.
	hostLoad1 = func() float64 { return 0 }
	// Isolate the canonical lead-workspace root for the whole suite. miss_fix now
	// stamps the real lead's dossier row (stampLeadMissRetrospective); without an
	// isolated root that write would land in the repo's CWD-relative work/leads.
	leadWork, err := os.MkdirTemp("", "variantdiff-leadwork-")
	if err != nil {
		panic(err)
	}
	os.Setenv("APPLEWORM_LEAD_WORK_ROOT", leadWork)
	code := m.Run()
	os.RemoveAll(leadWork)
	os.Exit(code)
}
