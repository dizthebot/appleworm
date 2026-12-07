package main

import "strings"

// observeHardWallProseWarning tells a producer that its `hard_wall:` NOTE did not, and no longer
// can, wall the lead. Until 2026-09-02 `routeEscalation` substring-matched the free-text -note and
// routed it into WallEscalation, so an observation that merely DESCRIBED a walled ceiling arm
// ("Lead stays open: package triage-ready") flipped the escalation to status=walled and made
// package-lint refuse an already lint-clean triage-ready package. The wall transition is now gated
// on the typed -wall-lead flag (CLAUDE.md "Structured signals, not substring matching"); this
// warning keeps the route discoverable instead of silently dropping an intended wall.
func observeHardWallProseWarning(note string, wallLead bool) string {
	if wallLead || !strings.Contains(strings.ToLower(note), "hard_wall") {
		return ""
	}
	return "observe: -note mentions hard_wall but the lead was NOT walled — the note is recorded verbatim and the lead stays open. " +
		"To actually terminate the lead use `appleworm-mem escalate-close -lead <key> -wall \"hard_wall:<primitive>; flag=<target>; failed=<step>; alternate=<shaping>; root_cause=<why>\"`, " +
		"or re-run this observe with -wall-lead. Describing a walled sub-arm/ceiling arm in prose is not a lead wall."
}
