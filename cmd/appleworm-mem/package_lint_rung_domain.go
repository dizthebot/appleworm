package main

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/hazcod/appleworm/internal/ips"
)

// Apple's award letter for a paid Wireless Proximity report (2026-10) priced the follow-up capture
// on three typed facts the package got wrong or left unconverted: the victim was a sandboxed
// DriverKit USERSPACE service (the report said commpage-kernel), and a load through a corrupted
// pointer is 64-bit register control, not program-counter redirection or an arbitrary write at a
// chosen address. "The best way to qualify for a higher award tier is to demonstrate primitives
// that achieve an arbitrary write at a chosen address or program counter control, and to keep the
// written impact analysis closely aligned with what is proven by the runtime evidence."
//
// The gates below derive domain and rung from the parsed distinct-victim crash artifacts
// (internal/ips), never from report wording, and compare them with what the package claims.

// Message prefixes: the single definition shared by the producer and packageLintIssueRecordFor.
const (
	packageLintTargetFlagDomainMismatchPrefix = "target-flag INVALID (domain mismatch): "
	packageLintPrimitiveRungOverclaimPrefix   = "primitive rung OVERCLAIM: "
	packageLintPrimitiveRungUpgradePrefix     = "primitive rung UPGRADE: "
)

// targetFlagCapturedMarkerRe reads the key=value marker flag harnesses emit,
// FLAG_CAPTURED=<family>[:<check>]. It is a producer marker, not report prose.
var targetFlagCapturedMarkerRe = regexp.MustCompile(`\bFLAG_CAPTURED=([A-Za-z_-]+)(?::([A-Za-z_-]+))?`)

// packageParsedCrashArtifact is one crash artifact found in a package payload.
type packageParsedCrashArtifact struct {
	Rel    string
	Report ips.Report
}

// packageIsCrashArtifact is the one definition of which files are crash artifacts.
func packageIsCrashArtifact(path string) bool {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".ips", ".crash", ".panic":
		return true
	}
	return false
}

// packageParsedCrashArtifacts parses every crash artifact under payloadDir, sorted by path.
func packageParsedCrashArtifacts(payloadDir string) []packageParsedCrashArtifact {
	var out []packageParsedCrashArtifact
	seen := map[string]bool{}
	_ = filepath.Walk(payloadDir, func(path string, info os.FileInfo, err error) error {
		if err != nil || info == nil || info.IsDir() || !packageIsCrashArtifact(path) {
			return nil
		}
		b, rerr := os.ReadFile(path)
		if rerr != nil {
			return nil
		}
		rel, relErr := filepath.Rel(payloadDir, path)
		if relErr != nil {
			rel = filepath.Base(path)
		}
		if seen[rel] {
			return nil
		}
		seen[rel] = true
		out = append(out, packageParsedCrashArtifact{Rel: rel, Report: ips.Parse(string(b))})
		return nil
	})
	sort.Slice(out, func(i, j int) bool { return out[i].Rel < out[j].Rel })
	return out
}

// packageArtifactIsDistinctVictim reports whether a parsed crash can carry a boundary claim.
func packageArtifactIsDistinctVictim(r ips.Report) bool {
	return !r.SelfHarness && !r.LaunchFailure && r.ExecDomain != ""
}

// packageDomainRank orders domains by privilege so a package's proven domain is its highest.
func packageDomainRank(domain string) int {
	switch domain {
	case ips.ExecDomainKernel:
		return 2
	case ips.ExecDomainDriverKit, ips.ExecDomainUserspace:
		return 1
	}
	return 0
}

// packageClaimedFlagShape collects the claimed flag families and rungs: the typed QA_STATUS fields
// plus every FLAG_CAPTURED marker. Both are checked, because Apple reads the report, not the sidecar.
func packageClaimedFlagShape(claims *packageClaims, text string) (kinds, rungs []string, invalid []string) {
	addUnique := func(list []string, v string) []string {
		for _, x := range list {
			if x == v {
				return list
			}
		}
		return append(list, v)
	}
	if claims != nil {
		if raw := strings.TrimSpace(claims.TargetFlagKind); raw != "" {
			if k := ips.NormalizeTargetFlagKind(raw); k != "" {
				kinds = addUnique(kinds, k)
			} else {
				invalid = append(invalid, fmt.Sprintf("claims.target_flag_kind=%q", raw))
			}
		}
		if raw := strings.TrimSpace(claims.PrimitiveRung); raw != "" {
			if r := ips.NormalizeRung(raw); r != "" {
				rungs = addUnique(rungs, r)
			} else {
				invalid = append(invalid, fmt.Sprintf("claims.primitive_rung=%q", raw))
			}
		}
	}
	for _, m := range targetFlagCapturedMarkerRe.FindAllStringSubmatch(text, -1) {
		if k := ips.NormalizeTargetFlagKind(m[1]); k != "" {
			kinds = addUnique(kinds, k)
		}
		if r := ips.NormalizeRung(m[2]); r != "" {
			rungs = addUnique(rungs, r)
		}
	}
	return kinds, rungs, invalid
}

// packageClaimsDeclareReadBack reports whether the package declares, in typed fields, that the
// attacker received the bytes it read. An arbitrary read is proven by that read-back: a load that
// faults at the chosen address is register control (Apple's verdict on exactly that shape).
func packageClaimsDeclareReadBack(claims *packageClaims) bool {
	if claims == nil {
		return false
	}
	return packageBoolClaimTrue(claims.ProtectedBytesRead) ||
		packageNormalizeSandboxImpact(claims.SandboxImpact) == packageSandboxImpactMemoryDisclosure
}

// packageTargetFlagRungDomainIssues returns the domain-mismatch, rung-overclaim and rung-upgrade
// issues for a package. pkgRoot is the package directory, payloadDir its apple/ upload directory.
func packageTargetFlagRungDomainIssues(pkgRoot, payloadDir string, claims *packageClaims, reviewText string) []string {
	flagCaptured := packageHasCapturedTargetFlag(claims, reviewText)
	kinds, claimedRungs, invalid := packageClaimedFlagShape(claims, reviewText)
	typedRung := claims != nil && strings.TrimSpace(claims.PrimitiveRung) != ""
	tccOnly := len(kinds) > 0
	for _, k := range kinds {
		if k != ips.TargetFlagKindTCC {
			tccOnly = false
		}
	}
	ladderClaim := typedRung || (flagCaptured && !tccOnly)
	if !ladderClaim && len(invalid) == 0 {
		return nil
	}

	// Strongest distinct-victim evidence: highest privilege domain, then highest provable rung.
	var victims []packageParsedCrashArtifact
	for _, a := range packageParsedCrashArtifacts(payloadDir) {
		if packageArtifactIsDistinctVictim(a.Report) {
			victims = append(victims, a)
		}
	}
	var domainArt, rungArt *packageParsedCrashArtifact
	for i := range victims {
		a := &victims[i]
		if domainArt == nil || packageDomainRank(a.Report.ExecDomain) > packageDomainRank(domainArt.Report.ExecDomain) {
			domainArt = a
		}
		if rung := a.Report.MaxProvableRung(); rung != "" && (rungArt == nil || ips.RungRank(rung) > ips.RungRank(rungArt.Report.MaxProvableRung())) {
			rungArt = a
		}
	}

	var issues []string
	for _, field := range invalid {
		issues = append(issues, fmt.Sprintf("%s%s is not a recognised value; use a Target Flag family (%s|%s|%s) and a rung on Apple's ladder (%s)",
			packageLintPrimitiveRungOverclaimPrefix, field,
			ips.TargetFlagKindCommpageUser, ips.TargetFlagKindCommpageKernel, ips.TargetFlagKindTCC,
			strings.Join(ips.RungLadder(), "|")))
	}

	if flagCaptured && domainArt != nil {
		want := ips.TargetFlagKindForDomain(domainArt.Report.ExecDomain)
		for _, k := range kinds {
			if k == ips.TargetFlagKindTCC || want == "" || k == want {
				continue
			}
			issues = append(issues, fmt.Sprintf("%sclaims %s but the distinct-victim artifact %s faulted in the %s domain (procName=%q); a %s capture is %s — relabel the flag, title and impact to the domain the evidence proves, or capture in the claimed domain",
				packageLintTargetFlagDomainMismatchPrefix, k, domainArt.Rel, domainArt.Report.ExecDomain, domainArt.Report.Proc, domainArt.Report.ExecDomain, want))
		}
	}

	provenRung := ""
	if rungArt != nil {
		provenRung = rungArt.Report.MaxProvableRung()
	}
	readBack := packageClaimsDeclareReadBack(claims)
	achieved := provenRung
	for _, c := range claimedRungs {
		switch {
		case c == ips.RungArbitraryRead && !readBack:
			issues = append(issues, fmt.Sprintf("%sclaims %s but declares no read-back of the leaked bytes (claims.protected_bytes_read or sandbox_impact=%s); a load that faults at the chosen address is %s",
				packageLintPrimitiveRungOverclaimPrefix, c, packageSandboxImpactMemoryDisclosure, ips.RungRegisterControl))
		case provenRung != "" && !ips.CrashProvesRung(c, provenRung):
			issues = append(issues, fmt.Sprintf("%sclaims %s but the strongest distinct-victim artifact %s proves only %s (fault_access=%s); downgrade the claim, title and impact to %s or capture the claimed rung",
				packageLintPrimitiveRungOverclaimPrefix, c, rungArt.Rel, provenRung, rungArt.Report.FaultAccess, provenRung))
		case provenRung == "" || c == ips.RungArbitraryRead:
			// No crash rung to compare, or a read proven by its typed read-back: the claim stands.
			if ips.RungRank(c) > ips.RungRank(achieved) {
				achieved = c
			}
		}
	}

	// Only register control is held: it is the rung Apple discounted and the one that most often
	// converts in the same object. A read proven by its read-back ships under the OOB-read priority
	// rule (hunt the write in parallel).
	heldFloor := achieved == ips.RungRegisterControl || achieved == ips.RungArbitraryWrite
	if !ladderClaim || !heldFloor {
		return issues
	}
	if achieved == ips.RungArbitraryWrite && packageClaimsDeclareWriteEffect(claims) {
		return issues
	}
	victimProc, evidence, access := "", "the package claims", ""
	if rungArt != nil {
		victimProc, evidence, access = rungArt.Report.Proc, rungArt.Rel, rungArt.Report.FaultAccess
	} else if claims != nil {
		victimProc = strings.TrimSpace(claims.VictimProc)
	}
	base := fmt.Sprintf("%scapture proves only %s (%s, procName=%q, fault_access=%s); Apple's higher tier needs %s or %s — drive the same primitive there in the same victim, or record claims.higher_rung_wall {evidence, alternate_shapings, root_cause}",
		packageLintPrimitiveRungUpgradePrefix, achieved, evidence, victimProc, firstNonEmpty([]string{access}, "-"), ips.RungPCControl, ips.RungArbitraryWrite)
	var wall *packageHigherRungWall
	if claims != nil {
		wall = claims.HigherRungWall
	}
	if wall == nil {
		return append(issues, base)
	}
	gaps, promoted := packageHigherRungWallGaps(pkgRoot, *wall, victimProc, achieved)
	switch {
	case promoted != "":
		issues = append(issues, fmt.Sprintf("%shigher_rung_wall evidence %s proves %s in the same victim (procName=%q); promote it to the primary Gate-0 artifact and claim that rung",
			packageLintPrimitiveRungUpgradePrefix, wall.Evidence, promoted, victimProc))
	case len(gaps) > 0:
		issues = append(issues, base+"; higher_rung_wall incomplete ("+strings.Join(gaps, "; ")+")")
	}
	return issues
}

// packageHigherRungWallGaps checks a GATE 0c hard-wall record for a conversion above `achieved`:
// a crash artifact from the failed conversion inside the package, faulting in the same victim,
// at least one alternate shaping, and a root cause. promoted is set when the "wall" artifact in
// fact proves a higher rung than the package claims.
func packageHigherRungWallGaps(pkgRoot string, wall packageHigherRungWall, victimProc, achieved string) (gaps []string, promoted string) {
	if wall.AlternateShapings < 1 {
		gaps = append(gaps, "alternate_shapings must be >= 1")
	}
	if strings.TrimSpace(wall.RootCause) == "" {
		gaps = append(gaps, "root_cause is empty")
	}
	rel := filepath.Clean(strings.TrimSpace(wall.Evidence))
	switch {
	case strings.TrimSpace(wall.Evidence) == "":
		return append(gaps, "evidence is empty"), ""
	case !filepath.IsLocal(rel):
		return append(gaps, fmt.Sprintf("evidence %q escapes the package root", wall.Evidence)), ""
	case !packageIsCrashArtifact(rel):
		return append(gaps, fmt.Sprintf("evidence %q is not a crash artifact (.ips/.crash/.panic) from the failed conversion run", wall.Evidence)), ""
	}
	b, err := os.ReadFile(filepath.Join(pkgRoot, rel))
	if err != nil {
		return append(gaps, fmt.Sprintf("evidence %q is not readable in the package", wall.Evidence)), ""
	}
	r := ips.Parse(string(b))
	switch {
	case !packageArtifactIsDistinctVictim(r):
		return append(gaps, fmt.Sprintf("evidence %q is not a distinct-victim fault", wall.Evidence)), ""
	case victimProc != "" && r.Proc != victimProc:
		return append(gaps, fmt.Sprintf("evidence %q faulted in %q, not the victim %q", wall.Evidence, r.Proc, victimProc)), ""
	}
	if rung := r.MaxProvableRung(); ips.RungRank(rung) > ips.RungRank(achieved) {
		return gaps, rung
	}
	return gaps, ""
}

// packageClaimsDeclareWriteEffect reports whether the package proves the controlled-address write
// changed privileged state: a privilege gain, a security decision, or a persistent daemon-cache
// mutation. A bare write FAULT (WnR=1) without one of these is the floor Apple pays ~$1K for, so
// it is held for conversion exactly like register control.
func packageClaimsDeclareWriteEffect(claims *packageClaims) bool {
	if claims == nil {
		return false
	}
	return packageBoolClaimTrue(claims.UserPrivesc) ||
		packageBoolClaimTrue(claims.SecurityDecisionImpact) ||
		packageBoolClaimTrue(claims.DaemonCacheStateMutation) ||
		packageBoolClaimTrue(claims.SIPOnCacheDeletion)
}
