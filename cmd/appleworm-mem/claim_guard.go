package main

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

// Claim guard: compare what a report CLAIMS against what its evidence SHOWS.
//
// Every existing package-lint check is structural — do referenced files exist, is the ZIP present,
// is the manifest bijective, is there an EDIT placeholder. project_kctl_reg_list_kaslr_leak passed
// all of them on 2026-07-31 and was still false: well-formed, internally consistent, externally
// wrong. Three distinct claim/evidence contradictions were present in the package and none was
// detectable by a structural linter:
//
//  1. DENIED BASELINE FROM ENOENT. The report argued "the front-door API vm.vm_kernel_slide is
//     denied in the same sandbox, so Apple intends this class blocked". The PoC's own log printed
//     `errno=2 (No such file or directory)`. errno 2 is ENOENT — the sysctl does not exist on
//     macOS 26.6 for root either. Nothing was denied and no gate was bypassed.
//
//  2. ASSERTED, NEVER COMPUTED. The report's mechanism was `slide = leaked_ptr - link_time_address`.
//     That subtraction was never performed. When performed by hand it resolved at slide 0x0.
//
//  3. INVARIANCE NEVER TESTED. Three PoC runs were captured and treated as corroboration, but all
//     three were from ONE boot, so they only proved determinism. A reboot showed the pointer set is
//     byte-identical across boots (md5 a45c04c9…), i.e. the values are unslid link-time addresses
//     that carry no ASLR information at all.
//
// These gate on evidence CONTENT, which is unavoidable — the whole point is reading what the
// artifacts say. They are deliberately conservative: each fires only on an explicit claim keyword
// paired with contradicting evidence, so a report that does not make the claim is never flagged.

var (
	// errno printed by a C PoC via strerror, e.g. "VM_KERNEL_SLIDE rc=-1 errno=2 (No such file...)".
	errnoRe = regexp.MustCompile(`(?i)errno\s*=\s*(\d+)`)
	// a computed slide: a hex value assigned to a slide, not the mere word "slide".
	computedSlideRe = regexp.MustCompile(`(?i)(?:^|[^_.\w])slide\s*[=:]\s*(0x[0-9a-fA-F]{4,})`)
	// claim keywords
	aslrClaimRe    = regexp.MustCompile(`(?i)defeat\w*\s+(?:kernel\s+)?a?k?aslr|defeats?\s+kernel\s+address|kaslr\s+(?:defeat|bypass)|recover\w*\s+the\s+(?:kernel\s+)?slide`)
	aslrDisclaimRe = regexp.MustCompile(`(?i)(?:does\s+not|do\s+not|did\s+not|doesn't|don't|didn't|no)\s+(?:claim|assert|demonstrate|prove)\b`)
	claimClauseRe  = regexp.MustCompile(`[.!?\n]+|\s+[—;]\s+`)
	deniedClaimRe  = regexp.MustCompile(`(?i)\bdenied\b|\bblocked\b|front-door`)
	invarianceRe   = regexp.MustCompile(`(?i)across\s+(?:two\s+|multiple\s+|separate\s+)?boots?|per-boot|reboot(?:ed)?|different\s+boots?`)
	sameBootHintRe = regexp.MustCompile(`(?i)three\s+(?:independent\s+)?(?:launches|runs)|3\s+runs|runs?\s*x\s*3`)
	// (4) A disasm "guard-absence" claim: the report asserts a shipping binary does NOT perform
	// some check/guard. Such a claim is only verifiable by disassembly, so it must ship disasm
	// evidence from the target build. This is the exact failure that let PackageKit 1797259408
	// reach triage-ready on 2026-12-17 with a false "neither function calls rootless_check" root
	// cause (_PKSIPOpenPathSafely was in the delete path all along). "no" alone is intentionally
	// excluded so "no user interaction" and similar prose do not trip the guard.
	guardAbsenceRe   = regexp.MustCompile(`(?i)\b(?:neither|does\s+not|do\s+not|doesn't|don't|did\s+not|didn't|never|lacks?|without|absent|missing|fails?\s+to)\b[^.\n]{0,60}?\b(?:calls?|checks?|guards?|validat\w*|verif\w*|rejects?|enforc\w*|rootless_check\w*|_isRestricted\w*|_PKSIP\w*|bounds[- ]?check\w*)\b`)
	disasmContextRe  = regexp.MustCompile(`0x[0-9a-fA-F]{4,}|-\[[A-Za-z_][\w: ]*\]|rootless_check|_isRestricted|_PKSIP|\bunlinkat\b|\bmemcpy\b|disassembl`)
	disasmEvidenceRe = regexp.MustCompile(`(?mi)^\s*0x[0-9a-fA-F]{4,}\s*:|disassembl|\.dis\b|\.s\b`)
)

// hasAffirmativeASLRClaim scopes polarity to the clause carrying the claim.
// A package may honestly disclaim a higher impact in one sentence while making
// a real ASLR claim elsewhere; a package-wide negation check would hide that
// neighboring positive claim.
func hasAffirmativeASLRClaim(report string) bool {
	for _, clause := range claimClauseRe.Split(report, -1) {
		if aslrClaimRe.MatchString(clause) && !aslrDisclaimRe.MatchString(clause) {
			return true
		}
	}
	return false
}

// ClaimGuardIssues returns claim/evidence contradictions. report is apple/REPORT.md; evidence is the
// concatenated text of the package's evidence files.
func ClaimGuardIssues(report, evidence string) []string {
	var issues []string
	combined := report + "\n" + evidence

	// (1) A denial claim whose only errno evidence is ENOENT proves absence, not enforcement.
	if deniedClaimRe.MatchString(report) {
		errnos := map[int]bool{}
		for _, m := range errnoRe.FindAllStringSubmatch(combined, -1) {
			if n, err := strconv.Atoi(m[1]); err == nil {
				errnos[n] = true
			}
		}
		if len(errnos) > 0 && !errnos[1] && !errnos[13] && errnos[2] {
			issues = append(issues,
				"apple/REPORT.md: claims a denied/blocked baseline but the only errno in evidence is 2 (ENOENT = "+
					"API absent), not 1/EPERM or 13/EACCES; an API that does not exist was never denied and no gate is bypassed")
		}
	}

	// (2) An ASLR-defeat claim must SHOW the derived slide, not assert the formula.
	if hasAffirmativeASLRClaim(report) {
		if !computedSlideRe.MatchString(combined) {
			issues = append(issues,
				"apple/REPORT.md: claims an ASLR/kASLR defeat but no evidence file contains a COMPUTED slide "+
					"(slide=0x...); asserting slide = leaked - link_time is not deriving it")
		}
		// (3) ...and must show the leaked values actually vary per boot.
		if !invarianceRe.MatchString(evidence) {
			extra := ""
			if sameBootHintRe.MatchString(combined) {
				extra = " (repeat runs within ONE boot prove determinism, not slide variance)"
			}
			issues = append(issues,
				"apple/REPORT.md: claims an ASLR/kASLR defeat but no evidence shows the disclosed values differ "+
					"ACROSS BOOTS"+extra+"; unslid link-time addresses are identical every boot and leak nothing")
		}
	}

	// (4) A disasm guard-absence claim must be backed by in-package disassembly from the target
	// build; "X does not call/check Y" about a shipping binary is unverifiable without it.
	if guardAbsenceRe.MatchString(report) && disasmContextRe.MatchString(report) &&
		!disasmEvidenceRe.MatchString(evidence) {
		issues = append(issues,
			"apple/REPORT.md: asserts a shipping binary does NOT perform a check/guard (a disasm "+
				"claim) but no disassembly evidence file backs it; a 'does not call / no check' root "+
				"cause requires in-package disasm from the target build (an unbacked guard-absence "+
				"claim reached triage-ready as a false root cause, PackageKit 1797259408 2026-12-17)")
	}
	return issues
}

// claimGuardSummary renders issues for the plain-text lint output.
func claimGuardSummary(issues []string) string {
	if len(issues) == 0 {
		return ""
	}
	return fmt.Sprintf("claim-guard: %d claim/evidence contradiction(s)\n  - %s",
		len(issues), strings.Join(issues, "\n  - "))
}

// packageEvidenceText concatenates the package's evidence files so claims can be tested against
// what the artifacts actually show. Bounded so a large capture cannot blow up lint.
func packageEvidenceText(payloadDir string) string {
	var b strings.Builder
	evDir := filepath.Join(payloadDir, "evidence")
	entries, err := os.ReadDir(evDir)
	if err != nil {
		return ""
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		info, ierr := e.Info()
		if ierr != nil || info.Size() > 2<<20 {
			continue
		}
		data, rerr := os.ReadFile(filepath.Join(evDir, e.Name()))
		if rerr != nil {
			continue
		}
		b.WriteString(e.Name())
		b.WriteString("\n")
		b.Write(data)
		b.WriteString("\n")
	}
	return b.String()
}
