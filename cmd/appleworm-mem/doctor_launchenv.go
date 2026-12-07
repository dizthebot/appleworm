package main

import (
	"fmt"
	"os"
	"os/user"
	"regexp"
	"strings"
	"time"
)

// Victim consumers (mdworker_shared, QuickLookSatellite, qlmanage, sharingd, ...) are spawned by
// launchd in the per-user domain, so they inherit that domain's environment. A DYLD_* variable left
// there silently breaks EVERY experiment routed through those victims, in one of two ways:
//
//  1. the referenced dylib is missing -> dyld halts the process before main() runs. The .ips is a
//     termination.namespace=DYLD SIGABRT with far 0x0, which used to be classified null-deref-dos
//     and banked as a distinct-victim crash artifact. Observed 2026-08-22: a stale
//     DYLD_INSERT_LIBRARIES pointing at a deleted /tmp dylib aborted every mdworker_shared launch
//     and filled 207 of the last 250 outcome rows with fake crashes.
//  2. the referenced dylib loads -> the victim runs with injected code, so it is NOT the target's
//     default runtime and any crash it produces is a contrived-runner artifact (TL;DR #8), not a
//     Gate-0 artifact.
//
// Both modes are invisible from inside the loop, so this is a doctor row keyed off the STRUCTURED
// launchd domain environment rather than any report prose.

var reLaunchdDyldEnv = regexp.MustCompile(`(?m)^\s*(DYLD_[A-Z0-9_]+)\s*=>\s*(.*?)\s*$`)

// launchEnvInjection audits `launchctl print <domain>` output for DYLD_* injection variables.
// exists reports whether a filesystem path is present; it is injected so the check is unit-testable.
func launchEnvInjection(printOut string, exists func(string) bool) (ok bool, hard bool, detail string) {
	matches := reLaunchdDyldEnv.FindAllStringSubmatch(printOut, -1)
	if len(matches) == 0 {
		return true, false, "no DYLD_* variables in the per-user launchd domain"
	}
	var broken, injected []string
	for _, m := range matches {
		key, val := m[1], m[2]
		if val == "" {
			continue
		}
		var missing []string
		for _, p := range strings.Split(val, ":") {
			p = strings.TrimSpace(p)
			if p == "" {
				continue
			}
			if !exists(p) {
				missing = append(missing, p)
			}
		}
		if len(missing) > 0 {
			broken = append(broken, fmt.Sprintf("%s => %s (MISSING: %s)", key, val, strings.Join(missing, ", ")))
			continue
		}
		injected = append(injected, fmt.Sprintf("%s => %s", key, val))
	}
	if len(broken) == 0 && len(injected) == 0 {
		return true, false, "no DYLD_* variables in the per-user launchd domain"
	}
	parts := append(append([]string{}, broken...), injected...)
	detail = strings.Join(parts, "; ")
	if len(broken) > 0 {
		// Missing dylib => dyld halts every launchd-spawned victim before it runs. Every experiment
		// using those consumers is dead and every crash they emit is a launch abort, not a fault.
		return false, true, detail + "; every launchd-spawned victim aborts at launch (termination.namespace=DYLD). Clear the parent user bootstrap environment: log the user session out and back in"
	}
	return false, false, detail + "; launchd-spawned victims run with injected code, so their crashes are contrived-runtime artifacts, not Gate-0 (TL;DR #8). Clear the parent user bootstrap environment: log the user session out and back in"
}

// doctorVictimLaunchEnv reads the live per-user launchd domain and audits it.
func doctorVictimLaunchEnv() (ok bool, hard bool, detail string) {
	u, err := user.Current()
	if err != nil || strings.TrimSpace(u.Uid) == "" {
		return true, false, "skipped: current uid unavailable"
	}
	out, err := runDoctorCommand(10*time.Second, "launchctl", "print", "user/"+u.Uid)
	if err != nil && strings.TrimSpace(out) == "" {
		return true, false, "skipped: launchctl print user/" + u.Uid + " unavailable"
	}
	ok, hard, detail = launchEnvInjection(out, func(p string) bool {
		_, statErr := os.Stat(p)
		return statErr == nil
	})
	return ok, hard, "user/" + u.Uid + ": " + detail
}

// verifyGateLaunchEnvPreflight reuses the doctor oracle at the execution boundary. This prevents
// a known-bad launchd domain from producing target-looking exit/crash rows between doctor ticks.
func verifyGateLaunchEnvPreflight(check func() (bool, bool, string)) (blocked bool, detail string) {
	ok, _, launchDetail := check()
	if ok {
		return false, ""
	}
	return true, "APPLEWORM_VICTIM_LAUNCH_ENV_BLOCKED: " + launchDetail +
		"; TARGET_TRIGGER_SENT=0 GATE0_ARTIFACT=NONE; failure_class=transient-infra failure_subtype=host-policy next_action=retry-later after the user session is logged out and back in"
}

func verifyGateNeedsLaunchEnvPreflight(autonomous string) bool {
	return autonomous == "1"
}
