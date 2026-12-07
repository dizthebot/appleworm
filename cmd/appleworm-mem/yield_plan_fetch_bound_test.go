package main

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// The hunter is handed YIELD_PLAN_FETCH_CONTRACT verbatim: "Never pass -n greater than 20", and
// "run '${MEM} yield-plan next -n 8 -autonomous' at most" for an on-cycle refresh. Two overseer
// source requests (2026-08-14-yield-plan-zero-click-scout-bound.md and
// 2026-08-14-zero-click-scout-forbidden-yield-bound.md) reported that a GENERATED next-command
// materialized a nested fetch above that bound, so the hunter's cheap filter rejected the whole
// row as invalid-command and the lead never progressed. The individual offender was rewritten,
// but nothing stopped the NEXT generator from reintroducing it -- so the class kept recurring.
//
// This is the class gate: every literal `yield-plan next -n N` a generator can emit must obey the
// contract. The bound is DERIVED by parsing runner/hunter-contracts.mjs, not hardcoded here, so
// the contract text the hunter actually receives stays the single source of truth and the two
// cannot drift apart.

var yieldPlanNestedFetchRe = regexp.MustCompile(`yield-plan next -n ([0-9]+)`)

// yieldPlanFetchContractBounds parses the live hunter contract for its two stated numbers.
func yieldPlanFetchContractBounds(t *testing.T) (max int, autonomousRefresh int) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "runner", "hunter-contracts.mjs"))
	if err != nil {
		t.Fatalf("read hunter-contracts.mjs: %v", err)
	}
	src := string(raw)
	idx := strings.Index(src, "YIELD_PLAN_FETCH_CONTRACT")
	if idx < 0 {
		t.Fatal("runner/hunter-contracts.mjs no longer exports YIELD_PLAN_FETCH_CONTRACT; the derived bound has no source of truth")
	}
	end := strings.Index(src[idx:], "`;")
	if end < 0 {
		t.Fatal("YIELD_PLAN_FETCH_CONTRACT template literal is unterminated")
	}
	contract := src[idx : idx+end]
	m := regexp.MustCompile(`greater than ([0-9]+)`).FindStringSubmatch(contract)
	if m == nil {
		t.Fatal("YIELD_PLAN_FETCH_CONTRACT no longer states a 'greater than N' ceiling; reword the contract and this parser together")
	}
	max, _ = strconv.Atoi(m[1])
	if r := yieldPlanNestedFetchRe.FindStringSubmatch(contract); r != nil {
		autonomousRefresh, _ = strconv.Atoi(r[1])
	}
	if max <= 0 || autonomousRefresh <= 0 || autonomousRefresh > max {
		t.Fatalf("derived contract bounds are unusable: max=%d autonomous_refresh=%d", max, autonomousRefresh)
	}
	return max, autonomousRefresh
}

// isWholeLineComment reports whether the line's first non-whitespace token opens a comment in any
// language this scanner walks (Go/JS `//`, shell/Python `#`, a `*` continuation inside a Go/JS block
// comment). Such a line is prose, never an emitted command.
func isWholeLineComment(line string) bool {
	t := strings.TrimSpace(line)
	return strings.HasPrefix(t, "//") || strings.HasPrefix(t, "#") ||
		strings.HasPrefix(t, "*") || strings.HasPrefix(t, "/*")
}

// yieldPlanFetchBoundViolations returns "path:line -n N" for every literal nested fetch above max.
// Each root is an absolute or working-dir-relative directory to walk.
func yieldPlanFetchBoundViolations(t *testing.T, roots []string, max int) (violations []string, scanned int, found int) {
	t.Helper()
	for _, root := range roots {
		dir := root
		err := filepath.Walk(dir, func(p string, info os.FileInfo, err error) error {
			if err != nil || info == nil || info.IsDir() {
				return nil
			}
			base := filepath.Base(p)
			// Test files legitimately quote over-bound strings as negative assertions, and *.prev
			// snapshots are not shipped generators.
			if strings.HasSuffix(base, "_test.go") || strings.HasPrefix(base, "test-") || strings.HasSuffix(base, ".prev") {
				return nil
			}
			raw, readErr := os.ReadFile(p)
			if readErr != nil {
				return nil
			}
			scanned++
			for i, line := range strings.Split(string(raw), "\n") {
				// A whole-line comment cannot emit a command; it is documentation ABOUT the
				// command shape. Scanning prose made the guard fire on
				// runner/pipeline-metrics.mjs:6915, a comment quoting `yield-plan next -n 40`
				// while explaining a variant-lane fix, with no generator emitting it. Only a
				// LEADING comment marker is stripped: a trailing `// note` after real code still
				// gets scanned, so a generator cannot hide an over-bound fetch behind a comment.
				if isWholeLineComment(line) {
					continue
				}
				for _, m := range yieldPlanNestedFetchRe.FindAllStringSubmatch(line, -1) {
					found++
					n, _ := strconv.Atoi(m[1])
					if n > max {
						violations = append(violations, fmt.Sprintf("%s:%d -n %d", p, i+1, n))
					}
				}
			}
			return nil
		})
		if err != nil {
			t.Fatalf("walk %s: %v", root, err)
		}
	}
	return violations, scanned, found
}

// RED case: any shipped generator emitting a nested fetch above the contract ceiling fails here.
func TestGeneratedYieldPlanFetchesObeyHunterContractBound(t *testing.T) {
	max, autonomousRefresh := yieldPlanFetchContractBounds(t)
	roots := []string{}
	for _, d := range []string{"cmd", "internal", "runner", "scripts"} {
		roots = append(roots, filepath.Join("..", "..", d))
	}
	violations, scanned, found := yieldPlanFetchBoundViolations(t, roots, max)
	if scanned == 0 {
		t.Fatal("scanner walked zero files; the guard would pass vacuously")
	}
	// The scanner must actually be finding the emitted fetches it is supposed to police.
	if found == 0 {
		t.Fatal("scanner matched zero `yield-plan next -n N` literals; the pattern no longer tracks the emitted command shape")
	}
	if len(violations) > 0 {
		t.Fatalf("generated next-commands exceed YIELD_PLAN_FETCH_CONTRACT max -n %d (on-cycle autonomous refresh is -n %d):\n  %s",
			max, autonomousRefresh, strings.Join(violations, "\n  "))
	}
}

// Opposite-edge case: the guard must reject an over-bound fetch and must NOT reject the
// contract-legal ones, so a future "fix" cannot silence it by weakening the matcher.
func TestYieldPlanFetchBoundGuardRejectsOverBoundAndKeepsLegalFetches(t *testing.T) {
	max, autonomousRefresh := yieldPlanFetchContractBounds(t)
	dir := t.TempDir()
	overBound := filepath.Join(dir, "generator.go")
	if err := os.WriteFile(overBound, []byte(fmt.Sprintf("x := \"./bin/appleworm-mem yield-plan next -n %d -autonomous\"\n", max+10)), 0o644); err != nil {
		t.Fatal(err)
	}
	legal := filepath.Join(dir, "legal.go")
	if err := os.WriteFile(legal, []byte(fmt.Sprintf("a := \"yield-plan next -n %d\"\nb := \"yield-plan next -n %d -autonomous\"\n", max, autonomousRefresh)), 0o644); err != nil {
		t.Fatal(err)
	}
	// Must-still-fail: the over-bound file is flagged.
	violations, _, found := yieldPlanFetchBoundViolations(t, []string{dir}, max)
	if found != 3 {
		t.Fatalf("expected 3 literal fetches in the fixture, matched %d", found)
	}
	if len(violations) != 1 {
		t.Fatalf("expected exactly the over-bound fixture to be flagged, got %v", violations)
	}
	if !strings.Contains(violations[0], fmt.Sprintf("-n %d", max+10)) {
		t.Fatalf("flagged the wrong fetch: %v", violations)
	}
	// Must-not-fire: at-bound and autonomous-refresh fetches stay legal.
	if err := os.Remove(overBound); err != nil {
		t.Fatal(err)
	}
	violations, _, found = yieldPlanFetchBoundViolations(t, []string{dir}, max)
	if found != 2 {
		t.Fatalf("expected the 2 legal fetches to still be matched, got %d", found)
	}
	if len(violations) != 0 {
		t.Fatalf("contract-legal fetches were flagged: %v", violations)
	}
}

// Paired adversarial case for the comment-stripping fix: documentation ABOUT an over-bound fetch is
// not a violation, but real code carrying one is — including when it hides behind a trailing
// comment. Without the second half, "skip comments" could be weakened into "skip any line
// containing //" and silently blind the guard.
func TestYieldPlanFetchBoundGuardIgnoresProseButNotTrailingCommentedCode(t *testing.T) {
	max, _ := yieldPlanFetchContractBounds(t)
	dir := t.TempDir()

	// Prose in every comment dialect the scanner walks: must NOT be a violation.
	prose := filepath.Join(dir, "prose.mjs")
	body := fmt.Sprintf(
		"// the queue itself: `yield-plan next -n %d` emits it\n"+
			"  # shell note: yield-plan next -n %d\n"+
			" * block-comment note: yield-plan next -n %d\n",
		max+20, max+20, max+20)
	if err := os.WriteFile(prose, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	if v, _, _ := yieldPlanFetchBoundViolations(t, []string{dir}, max); len(v) != 0 {
		t.Fatalf("comment prose reported as violations: %v", v)
	}

	// Real code with a trailing comment: MUST still be a violation.
	code := filepath.Join(dir, "gen.go")
	if err := os.WriteFile(code, []byte(fmt.Sprintf(
		"cmd := \"./bin/appleworm-mem yield-plan next -n %d\" // TODO: bound this\n", max+20)), 0o644); err != nil {
		t.Fatal(err)
	}
	v, _, _ := yieldPlanFetchBoundViolations(t, []string{dir}, max)
	if len(v) != 1 {
		t.Fatalf("over-bound fetch behind a trailing comment must still be caught; got %v", v)
	}
}
