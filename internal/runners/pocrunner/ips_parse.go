package pocrunner

import (
	"regexp"
	"strconv"
	"strings"

	"github.com/hazcod/appleworm/internal/types"
)

// triggerCapSeconds bounds how long a PoC trigger may run on the target before
// it is hard-killed (a malformed input can hang the parser, e.g. qlmanage).
const triggerCapSeconds = 150

var faultLineRe = regexp.MustCompile(`(?m)^\s*0\s+\S+\s+(.+?)\s+\+\s+\d+`)
var farRe = regexp.MustCompile(`at (0x[0-9a-fA-F]{6,16})`)

// parseFaultingFunction returns the symbol on frame 0 of the crashed thread.
func parseFaultingFunction(ips string) string {
	if i := strings.Index(ips, "Crashed:"); i >= 0 {
		ips = ips[i:]
	}
	if m := faultLineRe.FindStringSubmatch(ips); len(m) == 2 {
		return strings.TrimSpace(m[1])
	}
	return ""
}

// parseFAR returns the fault address ("0x...") or "".
func parseFAR(ips string) string {
	if m := farRe.FindStringSubmatch(ips); len(m) == 2 {
		return m[1]
	}
	return ""
}

// classifyOutcome maps the runtime signals to a coarse outcome class.
func classifyOutcome(crashed bool, stdout, stderr string) types.OutcomeClass {
	if crashed {
		return types.OutcomeCrashed
	}
	low := strings.ToLower(stderr)
	if strings.Contains(low, "error") || strings.Contains(low, "unsupported") ||
		strings.Contains(low, "cannot") || strings.Contains(low, "-1") {
		return types.OutcomeRejected
	}
	return types.OutcomeParsed
}

// triggerDiedBySignal parses the __APPLEWORM_TRIG_EXIT sentinel the verify cap-wrapper
// prints. A trigger child killed by a memory-safety signal exits 128+signal. We
// count the memory-safety signals as crashes; 137 (SIGKILL) is excluded because
// that is the watchdog killing a HANG or the OOM killer, not a parser fault.
// Returns (isCrash, "SIGxxx").
func triggerDiedBySignal(trigOut string) (bool, string) {
	const marker = "__APPLEWORM_TRIG_EXIT="
	idx := strings.Index(trigOut, marker)
	if idx < 0 {
		return false, ""
	}
	rest := trigOut[idx+len(marker):]
	if nl := strings.IndexAny(rest, "\r\n"); nl >= 0 {
		rest = rest[:nl]
	}
	code, err := strconv.Atoi(strings.TrimSpace(rest))
	if err != nil {
		return false, ""
	}
	switch code {
	case 132:
		return true, "SIGILL"
	case 133:
		return true, "SIGTRAP"
	case 134:
		return true, "SIGABRT" // includes fortify/_chk and stack-protector aborts
	case 136:
		return true, "SIGFPE"
	case 138:
		return true, "SIGBUS"
	case 139:
		return true, "SIGSEGV"
	}
	return false, ""
}

// stripTrigExit removes the __APPLEWORM_TRIG_EXIT sentinel line so the critic/synth see
// only the parser's own output.
func stripTrigExit(s string) string {
	const marker = "__APPLEWORM_TRIG_EXIT="
	idx := strings.Index(s, marker)
	if idx < 0 {
		return s
	}
	head := s[:idx] // keep text (and its newline) before the marker line
	rest := s[idx:]
	if nl := strings.IndexAny(rest, "\r\n"); nl >= 0 {
		return head + rest[nl+1:] // drop the marker line incl. its trailing newline
	}
	return strings.TrimRight(head, "\r\n")
}
