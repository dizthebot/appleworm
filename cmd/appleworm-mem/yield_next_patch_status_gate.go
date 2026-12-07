package main

import (
	"os/exec"
	"strconv"
	"strings"

	"github.com/hazcod/appleworm/internal/huntstrategy/learning"
)

// Patch-status gate (operator 2026-10-15): the artifact-to-impact-upgrade lane must not
// spend conversion cycles on a primitive whose only runtime proof sits on a build OLDER
// than the newest build present in the lab. A bug patched on the newest build cannot be
// shipped at any impact tier, so re-verify liveness on the newest present build first.
// Everything keys off the structured OutcomeEvent.Build and the present-base builds.

// parseMacBuild splits an Apple build token (e.g. "26A434", "26B5101f", "26A5388g") into
// its comparable parts: darwin major, train letter, build number, and suffix.
func parseMacBuild(s string) (major int, letter string, num int, suffix string, ok bool) {
	s = strings.TrimSpace(s)
	i := 0
	for i < len(s) && s[i] >= '0' && s[i] <= '9' {
		i++
	}
	if i == 0 || i >= len(s) {
		return 0, "", 0, "", false
	}
	maj, err := strconv.Atoi(s[:i])
	if err != nil {
		return 0, "", 0, "", false
	}
	if !(s[i] >= 'A' && s[i] <= 'Z') {
		return 0, "", 0, "", false
	}
	let := string(s[i])
	i++
	j := i
	for j < len(s) && s[j] >= '0' && s[j] <= '9' {
		j++
	}
	if j == i {
		return 0, "", 0, "", false
	}
	n, err := strconv.Atoi(s[i:j])
	if err != nil {
		return 0, "", 0, "", false
	}
	return maj, let, n, strings.ToLower(s[j:]), true
}

// buildNewer reports whether build a is strictly newer than build b. Unparseable tokens
// are never "newer" (fail-safe: an unknown build cannot trigger the stale gate).
func buildNewer(a, b string) bool {
	am, al, an, as, aok := parseMacBuild(a)
	bm, bl, bn, bs, bok := parseMacBuild(b)
	if !aok || !bok {
		return false
	}
	if am != bm {
		return am > bm
	}
	if al != bl {
		return al > bl
	}
	if an != bn {
		return an > bn
	}
	return as > bs
}

// newestUpgradeableArtifactBuild returns the build of the most recent upgradeable runtime
// artifact recorded for lead, or "" if none carries a build.
func newestUpgradeableArtifactBuild(events []learning.OutcomeEvent, lead string) string {
	lead = strings.TrimSpace(lead)
	best := ""
	var bestUnix int64 = -1
	for _, e := range events {
		if strings.TrimSpace(e.Lead) != lead {
			continue
		}
		if !outcomeHasUpgradeableRuntimeArtifact(e) {
			continue
		}
		b := strings.TrimSpace(e.Build)
		if b == "" {
			continue
		}
		if e.Unix >= bestUnix {
			bestUnix = e.Unix
			best = b
		}
	}
	return best
}

// newestPresentBuildFn is the seam tests stub; production reads the lab.
var newestPresentBuildFn = defaultNewestPresentBuild

func newestPresentBuild() string { return newestPresentBuildFn() }

// defaultNewestPresentBuild returns the newest build among the present Tart bases and the
// bare-metal host (sw_vers). "Present" = a base/host the loop can actually verify against.
func defaultNewestPresentBuild() string {
	newest := ""
	consider := func(b string) {
		b = strings.TrimSpace(b)
		if b == "" {
			return
		}
		if newest == "" || buildNewer(b, newest) {
			newest = b
		}
	}
	if res, err := loadLabResources(""); err == nil {
		for _, base := range res.Tart.Bases {
			consider(base.Build)
		}
	}
	if out, err := exec.Command("sw_vers", "-buildVersion").Output(); err == nil {
		consider(string(out))
	}
	return newest
}
