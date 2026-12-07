package pocrunner

import (
	"testing"

	"github.com/hazcod/appleworm/internal/types"
)

func TestParseFaultingFunction(t *testing.T) {
	ips := "Thread 0 Crashed:\n0  ImageIO  CompressedInterleave4<unsigned int, 1, 1, 1, 0> + 452\n1 ..."
	if got := parseFaultingFunction(ips); got != "CompressedInterleave4<unsigned int, 1, 1, 1, 0>" {
		t.Fatalf("faulting fn = %q", got)
	}
}

func TestParseFAR(t *testing.T) {
	if got := parseFAR("... KERN_INVALID_ADDRESS at 0x000000016d8f0000 ..."); got != "0x000000016d8f0000" {
		t.Fatalf("far = %q", got)
	}
	if got := parseFAR("at 0x0000000000000000"); got != "0x0000000000000000" {
		t.Fatalf("far zero = %q", got)
	}
	if got := parseFAR("no address"); got != "" {
		t.Fatalf("far empty = %q", got)
	}
}

func TestClassifyOutcome(t *testing.T) {
	if classifyOutcome(true, "", "") != types.OutcomeCrashed {
		t.Fatal("crash => crashed")
	}
	if classifyOutcome(false, "thumbnail written", "") != types.OutcomeParsed {
		t.Fatal("output => parsed")
	}
	if classifyOutcome(false, "", "unsupported file / error -1") != types.OutcomeRejected {
		t.Fatal("error => rejected")
	}
	if classifyOutcome(false, "", "") != types.OutcomeParsed {
		t.Fatal("silent no-crash defaults to parsed")
	}
}

func TestTriggerDiedBySignal(t *testing.T) {
	cases := []struct {
		out     string
		wantCr  bool
		wantSig string
	}{
		{"some parser output\n__APPLEWORM_TRIG_EXIT=139\n", true, "SIGSEGV"},
		{"__APPLEWORM_TRIG_EXIT=134\n", true, "SIGABRT"},
		{"__APPLEWORM_TRIG_EXIT=138", true, "SIGBUS"},
		{"__APPLEWORM_TRIG_EXIT=137\n", false, ""}, // SIGKILL = watchdog/OOM, not a crash
		{"__APPLEWORM_TRIG_EXIT=0\n", false, ""},   // clean exit
		{"__APPLEWORM_TRIG_EXIT=-1\n", false, ""},  // we killed it (hang)
		{"__APPLEWORM_TRIG_EXIT=1\n", false, ""},   // normal error exit
		{"no marker here", false, ""},
	}
	for _, c := range cases {
		gotCr, gotSig := triggerDiedBySignal(c.out)
		if gotCr != c.wantCr || gotSig != c.wantSig {
			t.Errorf("triggerDiedBySignal(%q) = (%v,%q), want (%v,%q)", c.out, gotCr, gotSig, c.wantCr, c.wantSig)
		}
	}
}

func TestStripTrigExit(t *testing.T) {
	in := "parser said hello\n__APPLEWORM_TRIG_EXIT=139\ncrash tail"
	got := stripTrigExit(in)
	if got != "parser said hello\ncrash tail" {
		t.Errorf("stripTrigExit mangled output: %q", got)
	}
	if stripTrigExit("no marker") != "no marker" {
		t.Error("stripTrigExit should pass through when no marker")
	}
}
