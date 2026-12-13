package learning

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

// CoverageCell is one (class, method, location, build) coverage cell with a rolled-up result.
type CoverageCell struct {
	Class       string `json:"class"`
	Method      string `json:"method"`
	Location    string `json:"location"`
	CoverageKey string `json:"coverage_key,omitempty"`
	Build       string `json:"build"`
	OutcomeTier string `json:"outcome_tier"` // max VALUE tier seen
	Walled      bool   `json:"walled"`       // a real root-caused hard wall was recorded
	Attempts    int    `json:"attempts"`
	FirstUnix   int64  `json:"first_unix"`
	LastUnix    int64  `json:"last_unix"`
	Evidence    string `json:"evidence,omitempty"`
	Note        string `json:"note,omitempty"`
}

// CoverageMethodSpec is the SCHEMA for one entry of the controlled method vocabulary. The only
// property carried today is whether the method can be executed at all without driving the Apple
// target, because that is what decides whether a `TARGET_TRIGGER_SENT=0` attempt still covered
// ground. Making it a typed field (rather than a name test at the gate) keeps the structured-signal
// rule: gates read the field, never the method string.
type CoverageMethodSpec struct {
	// RequiresTargetTrigger is true when the method is only performed by RUNNING the Apple target
	// (fuzz the parser, trace the daemon, drive the protocol, escalate a live primitive). Such an
	// attempt that stopped pre-target covered nothing and must not stamp a cell.
	//
	// It is false for methods whose whole execution is offline analysis of an image the loop
	// already has (disassembly diff, static audit, string scan) plus the one-time historical
	// backfill. Those never send a target trigger BY CONSTRUCTION, so gating their coverage on a
	// trigger made the cell unreachable: measured on the live ledger, 598 `disasm-diff` and 523
	// `static-audit` outcome rows were written and then dropped from the matrix, which is what kept
	// `yield:self-audit:coverage-flat` demanding a "fresh current-build disasm-diff artifact" that
	// no cycle could ever satisfy.
	//
	// Default (unknown/new method) is the SAFE side: requiring a trigger, so an unclassified method
	// can never silently claim coverage it did not earn.
	RequiresTargetTrigger bool
}

const (
	DynamicParserTriageMethod   = "llm-directed-parser-triage"
	RenderMaterializationMethod = "render-materialization"
)

// CoverageMethodSpecs is the controlled vocabulary of attack techniques plus the schema above. A
// cell is only written for a method in this table so the matrix does not fragment into synonyms.
// "legacy-import" is reserved for the one-time backfill of pre-coverage outcome rows.
var CoverageMethodSpecs = map[string]CoverageMethodSpec{
	"structure-preserving-fuzz": {RequiresTargetTrigger: true},
	DynamicParserTriageMethod:   {RequiresTargetTrigger: true},
	RenderMaterializationMethod: {RequiresTargetTrigger: true},
	"caller-parameter-geometry": {RequiresTargetTrigger: true},
	"hostile-server-reply":      {RequiresTargetTrigger: true},
	"auth-state-machine":        {RequiresTargetTrigger: true},
	"disasm-diff + mdls-oracle": {RequiresTargetTrigger: true},
	"privacy-state-adjacent":    {RequiresTargetTrigger: true},
	"differential":              {RequiresTargetTrigger: true},
	"runtime-trace":             {RequiresTargetTrigger: true},
	"exploit-escalation":        {RequiresTargetTrigger: true},
	"local-string-scan":         {RequiresTargetTrigger: false},
	"disasm-diff":               {RequiresTargetTrigger: false},
	"static-audit":              {RequiresTargetTrigger: false},
	"omission-differential":     {RequiresTargetTrigger: false},
	"legacy-import":             {RequiresTargetTrigger: false},
}

// CoverageMethods is the membership view of CoverageMethodSpecs, DERIVED so the vocabulary can
// never drift between the two.
var CoverageMethods = func() map[string]bool {
	m := make(map[string]bool, len(CoverageMethodSpecs))
	for name := range CoverageMethodSpecs {
		m[name] = true
	}
	return m
}()

// coverageMethodRequiresTargetTrigger reports whether the method can only be executed by driving
// the Apple target. An unknown method fails CLOSED (true).
func coverageMethodRequiresTargetTrigger(method string) bool {
	spec, ok := CoverageMethodSpecs[strings.TrimSpace(method)]
	if !ok {
		return true
	}
	return spec.RequiresTargetTrigger
}

// coverageAdmitsPreTargetAttempt decides whether an attempt that stopped before the Apple target
// trigger STILL covered its cell. Two structured conditions, no prose:
//
//  1. the coverage method does not require a target trigger (typed schema field above), and
//  2. the attempt carries a persisted, non-empty evidence FILE — the same artifact test a leak
//     observation must clear, so a prose-only "I looked at it" can never stamp a cell.
//
// Reward, strategy/bandit updates, escalation routing, and Gate 0 are deliberately NOT relaxed:
// a pre-target attempt still banks reward 0 and still parks its escalation. This admits the
// EXPLORATION signal only, which is exactly what the coverage matrix is.
func coverageAdmitsPreTargetAttempt(r AttemptResult) bool {
	if !attemptStoppedPreTarget(r) {
		return false
	}
	if coverageMethodRequiresTargetTrigger(r.Method) {
		return false
	}
	return leakEvidenceOK(r.Evidence)
}

// coverageAdmitsPreTargetAttemptReplay is the HISTORICAL-REPLAY twin of the gate above, used only
// when rebuilding the matrix from the ledger.
//
// The live gate ends in os.Stat: "does this evidence file exist RIGHT NOW". That is the correct
// question at write time and the WRONG question months later, because lead workspaces are reaped
// on lease release. Re-asking it during a rebuild made every earned cell evaporate with its
// workspace — measured on the live ledger, 627 of 2305 pre-target rows (27%) already point at
// reaped files, and re-running `coverage -backfill` deleted their cells for good (3720 -> 1076).
//
// Resolution order is provenance-first, never filesystem-first:
//  1. the row carries the typed admission decision taken at write time -> trust it verbatim.
//  2. legacy rows written before that field existed -> fall back to the time-invariant half of
//     leakEvidenceOK (a recorded evidence PATH, not inline prose), which is the strongest signal
//     those rows preserved. The anti-fabrication property survives: prose-only evidence carries no
//     path, fails evidencePathLikeRe, and still stamps nothing.
func coverageAdmitsPreTargetAttemptReplay(r AttemptResult) bool {
	if !attemptStoppedPreTarget(r) {
		return false
	}
	if coverageMethodRequiresTargetTrigger(r.Method) {
		return false
	}
	if r.CoverageAdmittedSet {
		return r.CoverageAdmitted
	}
	return coverageEvidenceRecorded(r.Evidence)
}

// coverageEvidenceRecorded is the TIME-INVARIANT half of leakEvidenceOK: the attempt recorded a
// real evidence PATH rather than inline prose.
//
// Why it is not leakEvidenceOK: that predicate ends in os.Stat, i.e. it answers "does this file
// exist RIGHT NOW". Coverage is a historical exploration record rebuilt from the whole ledger, so
// asking a present-tense question of a months-old row means every cell silently evaporates the
// moment its lead workspace is reaped on lease release. Measured on the live ledger: 627 of 2305
// pre-target rows (27%) already point at reaped files, and re-running `coverage -backfill` deleted
// their cells for good (3720 -> 1076). A cell the ledger still proves was earned may not be
// destroyed by unrelated disk hygiene.
//
// The anti-fabrication half is kept intact and is the part that actually gates: a prose-only
// "I looked at it" carries no path, fails evidencePathLikeRe, and still stamps nothing. Gate 0,
// reward, escalation routing, and the leak artifact test are untouched — leakEvidenceOK remains
// the file-must-exist gate everywhere a runtime artifact is CLAIMED.
func coverageEvidenceRecorded(evidence string) bool {
	e := strings.TrimSpace(evidence)
	if e == "" || strings.ContainsAny(e, " \t\r\n") {
		return false
	}
	return evidencePathLikeRe.MatchString(e)
}

// coverageTierRank maps a stored tier to its value (higher = more valuable). Lifecycle state
// "walled" is tracked separately on the cell, not in this ordering.
func coverageTierRank(tier string) int {
	switch strings.ToLower(strings.TrimSpace(tier)) {
	case "clean-parse", "parsed":
		return 1
	case "rejected":
		return 2
	case "crashed-neg", "crashed":
		return 3
	case "leaked":
		return 4
	case "promoted", "flagged":
		return 5
	}
	return 0
}

// canonicalTier normalises an observe outcome string to the stored tier label.
func canonicalTier(outcome string) string {
	switch strings.ToLower(strings.TrimSpace(outcome)) {
	case "parsed":
		return "clean-parse"
	case "rejected":
		return "rejected"
	case "crashed":
		return "crashed-NEG"
	case "leaked":
		return "leaked"
	case "flagged":
		return "promoted"
	}
	return ""
}

// CoverageKey is the canonical map key for a cell.
func CoverageKey(class, method, location, build string) string {
	return ScopedCoverageKey(class, method, location, build, "")
}

func ScopedCoverageKey(class, method, location, build, coverageKey string) string {
	parts := []string{
		strings.TrimSpace(class), strings.TrimSpace(method),
		strings.TrimSpace(location), strings.TrimSpace(build),
	}
	if coverageKey = strings.TrimSpace(coverageKey); coverageKey != "" {
		parts = append(parts, coverageKey)
	}
	return strings.Join(parts, "|")
}

// coverageFile is the on-disk coverage rollup, sibling to strategy.json under the learning root.
func coverageFile() string { return dataPath("coverage.json") }

var coverageMu sync.Mutex

// loadCoverageLocked reads the matrix and FAILS LOUD on a corrupt/partial read.
//
// It used to ignore the unmarshal error and return an empty map. Every writer then upserted its
// one cell into that empty map and saveCoverageLocked persisted it, so a single truncated read
// replaced the entire historical matrix with one cell. That is a plausible mechanism for the
// measured 3720 -> 1076 cell regression, and it is silent by construction. A missing file is
// still a legitimate empty matrix (first run); only an unreadable/undecodable one is an error.
func loadCoverageLocked() (map[string]CoverageCell, error) {
	m := map[string]CoverageCell{}
	b, err := os.ReadFile(coverageFile())
	if err != nil {
		if os.IsNotExist(err) {
			return m, nil
		}
		return nil, fmt.Errorf("read coverage matrix %s: %w", coverageFile(), err)
	}
	if len(bytes.TrimSpace(b)) == 0 {
		return m, nil
	}
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, fmt.Errorf("decode coverage matrix %s (%d bytes): %w", coverageFile(), len(b), err)
	}
	return m, nil
}

func loadCoverage() map[string]CoverageCell {
	coverageMu.Lock()
	defer coverageMu.Unlock()
	m, err := loadCoverageLocked()
	if err != nil {
		// Readers degrade to "no cells"; they must never trigger a rewrite.
		fmt.Fprintf(os.Stderr, "coverage: %v\n", err)
		return map[string]CoverageCell{}
	}
	return m
}

func saveCoverageLocked(m map[string]CoverageCell) {
	_ = os.MkdirAll(dataPath(), 0o755)
	b, _ := json.Marshal(m) // compact: rewritten on every Observe; indentation is pure write-amp here
	_ = atomicWriteFile(coverageFile(), b, 0o644)
}

func validCoverageClass(class string) bool {
	class = strings.TrimSpace(class)
	for _, c := range winClasses {
		if c.name == class {
			return true
		}
	}
	return false
}

// CoverageReject is the TYPED reason a coverage write was refused. It exists because the refusal
// used to be a bare `false` that every caller discarded: `appleworm-mem observe` printed a reward, exited
// 0, wrote the outcome row and wrote NO cell, and the agent was told nothing. A silent typed-ledger
// drop is self-perpetuating — the class census feeds CLAUDE.md's wall-record field (b) "bug classes
// NOT attempted", so a class that cannot be written can never leave the (b) list and every later
// review re-derives the same gap. Structured enum, never prose: gates must key off this value.
type CoverageReject string

const (
	CoverageRejectNone                       CoverageReject = ""
	CoverageRejectIncompleteKey              CoverageReject = "incomplete-key"
	CoverageRejectInvalidClass               CoverageReject = "invalid-class"
	CoverageRejectInvalidMethod              CoverageReject = "invalid-method"
	CoverageRejectStoreError                 CoverageReject = "store-error"
	CoverageRejectSubmittedTicketOwnImage    CoverageReject = "submitted-ticket-own-image-missing"
	CoverageRejectSubmittedTicketWallRecordB CoverageReject = "submitted-ticket-wall-record-b-missing"
	CoverageRejectSubmittedTicketWallRecordD CoverageReject = "submitted-ticket-wall-record-d-missing"
)

// wallRecordFieldBRe matches CLAUDE.md / known-walls wall-record field (b):
// "bug classes NOT attempted". Field must carry non-empty content after the label.
var wallRecordFieldBRe = regexp.MustCompile(`(?is)(?:bug\s+classes\s+not\s+attempted|classes[-_\s]not[-_\s]attempted)[\s:=-]+\S`)

// wallRecordFieldDRe matches CLAUDE.md / known-walls wall-record field (d):
// a concrete reason a different bug class cannot live on the same surface.
var wallRecordFieldDRe = regexp.MustCompile(`(?is)(?:why\s+(?:a\s+different\s+bug\s+class|no\s+other\s+class|another\s+class)\s+(?:cannot|can\s*not|can't)\s+live|why[-_\s]no[-_\s]other[-_\s]class)[\s:=-]+\S`)

// wallRecordClassesNotAttempted reports whether note carries the required (b) field.
func wallRecordClassesNotAttempted(note string) bool { return wallRecordFieldBRe.MatchString(note) }

// wallRecordWhyNoOtherClass reports whether note carries the required (d) field.
func wallRecordWhyNoOtherClass(note string) bool { return wallRecordFieldDRe.MatchString(note) }

// coverageLocationBaseImage returns the image/binary portion of a coverage location.
// "Framework:selector" -> "Framework"; a bare path or name is returned as-is.
func coverageLocationBaseImage(location string) string {
	if i := strings.Index(location, ":"); i >= 0 {
		return strings.TrimSpace(location[:i])
	}
	return strings.TrimSpace(location)
}

// submittedSurfaceAdvisoryImage returns the CVE-advisory's OWN target image for a
// coverage location that matches a submitted-surface entry's component identity and
// that entry explicitly names an advisory_image. Empty return means the gate does
// not apply to this location.
func submittedSurfaceAdvisoryImage(location string) string {
	base := strings.TrimSpace(coverageLocationBaseImage(location))
	if base == "" {
		return ""
	}
	baseToks := tokenizeSurfaceStrategy(base)
	if len(baseToks) == 0 {
		return ""
	}
	for _, entry := range submittedSurfaceEntries() {
		for _, identity := range []string{entry.Token, entry.Component, entry.Surface} {
			hay := tokenizeSurfaceStrategy(identity)
			if tokenSequenceContains(hay, baseToks) {
				if img := strings.TrimSpace(entry.AdvisoryImage); img != "" {
					return img
				}
			}
		}
	}
	return ""
}

// advisoryImageHasCoverage reports whether the coverage matrix contains at least one
// cell on the advisory's own target image, across any class/method/build.
func advisoryImageHasCoverage(image string) bool {
	image = strings.TrimSpace(image)
	if image == "" {
		return false
	}
	return len(CoverageCells("", "", image, "")) > 0
}

// coverageGateSubmittedTicketWall enforces the structural coverage gate for
// components that carry a submitted Apple ticket: a terminal wall/dead/covered
// verdict on a SIBLING daemon image is refused unless (i) the CVE-advisory's own
// target image has >=1 coverage cell, and (ii) the wall record (b) and (d) fields
// are populated. Walling the advisory image itself is not gated by this rule.
// Returns (reject, true) when the gate blocks the write.
func coverageGateSubmittedTicketWall(location, note string) (CoverageReject, bool) {
	baseImage := strings.TrimSpace(coverageLocationBaseImage(location))
	advisoryImage := submittedSurfaceAdvisoryImage(location)
	if advisoryImage == "" || strings.EqualFold(baseImage, advisoryImage) {
		return CoverageRejectNone, false
	}
	if !advisoryImageHasCoverage(advisoryImage) {
		return CoverageRejectSubmittedTicketOwnImage, true
	}
	if !wallRecordClassesNotAttempted(note) {
		return CoverageRejectSubmittedTicketWallRecordB, true
	}
	if !wallRecordWhyNoOtherClass(note) {
		return CoverageRejectSubmittedTicketWallRecordD, true
	}
	return CoverageRejectNone, false
}

// RecordCoverage upserts the coverage cell for an attempt. Returns false (no write) if the key is
// incomplete or class/method are outside the controlled vocabularies, so partial attempts never
// pollute the matrix.
func RecordCoverage(class, method, location, build, outcome string, walled bool, evidence, note string, unix int64) bool {
	return RecordCoverageScoped(class, method, location, build, "", outcome, walled, evidence, note, unix)
}

// RecordCoverageScoped keeps the historical bool contract for existing callers. New callers that
// must not lose the refusal use RecordCoverageScopedReason.
func RecordCoverageScoped(class, method, location, build, coverageKey, outcome string, walled bool, evidence, note string, unix int64) bool {
	wrote, _ := RecordCoverageScopedReason(class, method, location, build, coverageKey, outcome, walled, evidence, note, unix)
	return wrote
}

// RecordCoverageScopedReason is RecordCoverageScoped with the refusal made observable. A caller that
// discards the second return value is re-introducing the silent-drop defect.
func RecordCoverageScopedReason(class, method, location, build, coverageKey, outcome string, walled bool, evidence, note string, unix int64) (bool, CoverageReject) {
	class = strings.TrimSpace(class)
	method = strings.TrimSpace(method)
	location = strings.TrimSpace(location)
	build = strings.TrimSpace(build)
	coverageKey = strings.TrimSpace(coverageKey)
	if class == "" || method == "" || location == "" || build == "" {
		return false, CoverageRejectIncompleteKey
	}
	if !validCoverageClass(class) {
		return false, CoverageRejectInvalidClass
	}
	if !CoverageMethods[method] {
		return false, CoverageRejectInvalidMethod
	}
	if walled {
		if reject, blocked := coverageGateSubmittedTicketWall(location, note); blocked {
			return false, reject
		}
	}
	tier := canonicalTier(outcome)

	coverageMu.Lock()
	defer coverageMu.Unlock()
	wrote := false
	if err := withStoreLock("coverage", func() error {
		m, err := loadCoverageLocked()
		if err != nil {
			// Refuse to write over an unreadable matrix: persisting our single cell here is
			// exactly how the whole history gets replaced. Leave the file intact for repair.
			return err
		}
		key := ScopedCoverageKey(class, method, location, build, coverageKey)
		c, ok := m[key]
		if !ok {
			c = CoverageCell{Class: class, Method: method, Location: location, CoverageKey: coverageKey, Build: build, FirstUnix: unix}
		}
		c.Attempts++
		c.LastUnix = unix
		if walled {
			c.Walled = true
		}
		if coverageTierRank(tier) > coverageTierRank(c.OutcomeTier) {
			c.OutcomeTier = tier
			if evidence != "" {
				c.Evidence = evidence
			}
			if note != "" {
				c.Note = note
			}
		}
		m[key] = c
		saveCoverageLocked(m)
		wrote = true
		return nil
	}); err != nil {
		return false, CoverageRejectStoreError
	}
	if !wrote {
		return false, CoverageRejectStoreError
	}
	return true, CoverageRejectNone
}

// ApplyCoverageDefaults fills missing coverage dimensions from structured attempt
// fields. Coverage is an exploration signal, not a safety gate: dropping a cell
// because an agent forgot -class/-method/-location makes the loop less resilient.
// Prefer explicit fields, then derive stable coarse cells from surface/strategy
// so the ledger still steers future cycles away from already-tried ground.
// Free-form notes are deliberately excluded: they often describe rejected
// alternates or future directions, not the class of the observed attempt.
func ApplyCoverageDefaults(r AttemptResult) AttemptResult {
	r = applyReachableTargetCoverageKey(r)
	if strings.TrimSpace(r.Class) == "" || !validCoverageClass(r.Class) {
		if c := classify(r.Class + " " + r.Surface + " " + r.Strategy); validCoverageClass(c) {
			r.Class = c
		}
	}
	if strings.TrimSpace(r.Method) == "" || !CoverageMethods[strings.TrimSpace(r.Method)] {
		r.Method = inferCoverageMethod(r)
	}
	if strings.TrimSpace(r.Location) == "" {
		r.Location = inferCoverageLocation(r)
	}
	return r
}

func inferCoverageMethod(r AttemptResult) string {
	txt := strings.ToLower(r.Surface + " " + r.Strategy + " " + r.Note)
	switch {
	case strings.Contains(txt, "blind"):
		return ""
	case strings.Contains(txt, "caller-parameter-geometry") ||
		strings.Contains(txt, "destination geometry") ||
		strings.Contains(txt, "dstwidth") ||
		strings.Contains(txt, "dstheight") ||
		strings.Contains(txt, "rowbytes") ||
		strings.Contains(txt, "maxpixelsize"):
		return "caller-parameter-geometry"
	case strings.Contains(txt, RenderMaterializationMethod) ||
		strings.Contains(txt, "materialization") ||
		strings.Contains(txt, "raster") ||
		strings.Contains(txt, "glyph render") ||
		strings.Contains(txt, "thumbnail render") ||
		strings.Contains(txt, "cgcontextdraw") ||
		strings.Contains(txt, "cgpdfpagedraw") ||
		strings.Contains(txt, "ctfontdrawglyphs") ||
		strings.Contains(txt, "avassetimagegenerator"):
		return RenderMaterializationMethod
	case strings.Contains(txt, "variant") || strings.Contains(txt, "patch") || strings.Contains(txt, "sibling") || strings.Contains(txt, "diff"):
		return "disasm-diff"
	case strings.Contains(txt, "static") || strings.Contains(txt, "audit") || strings.Contains(txt, "grep"):
		return "static-audit"
	case strings.Contains(txt, "dtrace") || strings.Contains(txt, "fs_usage") || strings.Contains(txt, "trace") || strings.Contains(txt, "probe"):
		return "runtime-trace"
	case strings.Contains(txt, "fuzz") || strings.Contains(txt, "mutat") || strings.Contains(txt, "codec") || strings.Contains(txt, "parser"):
		return "structure-preserving-fuzz"
	case strings.TrimSpace(r.Surface) != "" || strings.TrimSpace(r.Strategy) != "":
		return "runtime-trace"
	default:
		return ""
	}
}

func inferCoverageLocation(r AttemptResult) string {
	if loc := strings.TrimSpace(r.Location); loc != "" {
		return loc
	}
	// Typed classification, not a filename suffix: a kernel panic locates as kernel:<kext frame>.
	if kind, rep := classifyCrashArtifact(r.Evidence); kind != crashArtifactNone {
		{
			switch {
			case rep.Proc != "" && rep.FaultingFn != "":
				return rep.Proc + ":" + rep.FaultingFn
			case rep.FaultingFn != "":
				return rep.FaultingFn
			case rep.Proc != "":
				return rep.Proc
			}
		}
	}
	surface := strings.TrimSpace(r.Surface)
	strategy := strings.TrimSpace(r.Strategy)
	switch {
	case surface != "" && strategy != "":
		return surface + ":" + strategy
	case surface != "":
		return surface
	default:
		return strategy
	}
}

// deriveCoverageFromOutcomes replays the ledger into the coverage cells it implies.
//
// This is the single derivation used by BOTH the rebuild (which merges it into the matrix) and the
// drift oracle (which only compares). Keeping one implementation is what makes the drift number
// trustworthy: a second Python/JS re-derivation would encode its own copy of the class/method
// vocabulary and the pre-target admission rule, and would rot out of sync with this one silently.
func deriveCoverageFromOutcomes() map[string]CoverageCell {
	evs := readAll()
	m := map[string]CoverageCell{}
	for _, e := range evs {
		r := ApplyCoverageDefaults(AttemptResult{
			Surface:             e.Surface,
			Strategy:            e.Strategy,
			Lead:                e.Lead,
			Outcome:             e.Outcome,
			Novel:               e.Novel,
			FAR:                 e.FAR,
			Evidence:            e.Evidence,
			Note:                e.Note,
			Class:               e.Class,
			Method:              e.Method,
			Location:            e.Location,
			CoverageKey:         e.CoverageKey,
			PreTargetBlocked:    e.PreTargetBlocked,
			PreTargetBlockedSet: e.PreTargetBlockedSet,
			FailureSubtype:      e.FailureSubtype,
			CoverageAdmitted:    e.CoverageAdmitted,
			CoverageAdmittedSet: e.CoverageAdmittedSet,
		})
		r = normalizePreTargetBlocked(r)
		if attemptStoppedPreTarget(r) && !coverageAdmitsPreTargetAttemptReplay(r) {
			continue
		}
		if strings.TrimSpace(r.Class) == "" || strings.TrimSpace(r.Method) == "" || strings.TrimSpace(r.Location) == "" {
			continue
		}
		build := strings.TrimSpace(e.Build)
		if build == "" {
			build = CurrentBuild()
		}
		upsertCoverageCell(m, r.Class, r.Method, r.Location, build, r.CoverageKey, r.Outcome, false, r.Evidence, r.Note, e.Unix)
	}
	return m
}

// CoverageDriftReport measures how far the persisted matrix has fallen behind the ledger.
//
// Derived is the number of cells the ledger implies right now; Cells is what coverage.json actually
// holds; Absent is the count of derived cells with no persisted counterpart. Ratio = Absent/Derived
// is the objective progress marker: `coverage -gaps` can only re-open a surface whose cell exists,
// so every absent cell is a surface the loop can no longer rediscover. This is the metric that was
// at 0.83 when APPLEWORM missed CVE-2026-64760 on a kext it had already audited and closed.
type CoverageDriftReport struct {
	Cells   int     `json:"cells"`
	Derived int     `json:"derived"`
	Absent  int     `json:"absent"`
	Ratio   float64 `json:"ratio"`
}

// CoverageDrift compares the persisted matrix against the ledger WITHOUT mutating either.
func CoverageDrift() CoverageDriftReport {
	derived := deriveCoverageFromOutcomes()
	have := loadCoverage()
	rep := CoverageDriftReport{Cells: len(have), Derived: len(derived)}
	for k := range derived {
		if _, ok := have[k]; !ok {
			rep.Absent++
		}
	}
	if rep.Derived > 0 {
		rep.Ratio = float64(rep.Absent) / float64(rep.Derived)
	}
	return rep
}

// RebuildCoverageFromOutcomes merges the ledger-derived cells into coverage.json. The coverage
// file is derived state, so this is idempotent and useful when deploying a new coverage schema to
// an existing long-running hunter. It is a MERGE, never a replace: see the comment below.
func RebuildCoverageFromOutcomes() int {
	m := deriveCoverageFromOutcomes()
	coverageMu.Lock()
	defer coverageMu.Unlock()
	total := 0
	_ = withStoreLock("coverage", func() error {
		// MERGE, never replace. The rebuild is derived from outcomes.jsonl, which is itself
		// rotated/compacted; a replace therefore deletes every cell whose source row has aged out
		// of the ledger, and the loss is permanent and silent. Union keeps the matrix monotone:
		// a rebuild can only ever add coverage or refresh a cell it re-derived.
		existing, err := loadCoverageLocked()
		if err != nil {
			return err
		}
		for k, c := range m {
			if prev, ok := existing[k]; ok {
				if coverageTierRank(prev.OutcomeTier) > coverageTierRank(c.OutcomeTier) {
					c.OutcomeTier, c.Evidence, c.Note = prev.OutcomeTier, prev.Evidence, prev.Note
				}
				if prev.Walled {
					c.Walled = true
				}
				if prev.Attempts > c.Attempts {
					c.Attempts = prev.Attempts
				}
				if prev.FirstUnix != 0 && (c.FirstUnix == 0 || prev.FirstUnix < c.FirstUnix) {
					c.FirstUnix = prev.FirstUnix
				}
				if prev.LastUnix > c.LastUnix {
					c.LastUnix = prev.LastUnix
				}
			}
			existing[k] = c
		}
		total = len(existing)
		saveCoverageLocked(existing)
		return nil
	})
	return total
}

// RepairPreTargetCoverageProgress removes historical pre-target blocker rows
// from coverage-derived cells without rebuilding unrelated generated seeds.
func RepairPreTargetCoverageProgress() int {
	evs := readAll()
	affected := map[string]bool{}
	rebuilt := map[string]CoverageCell{}
	for _, e := range evs {
		r := normalizePreTargetBlocked(ApplyCoverageDefaults(AttemptResult{
			Surface:             e.Surface,
			Strategy:            e.Strategy,
			Lead:                e.Lead,
			Outcome:             e.Outcome,
			Novel:               e.Novel,
			FAR:                 e.FAR,
			Evidence:            e.Evidence,
			Note:                e.Note,
			Class:               e.Class,
			Method:              e.Method,
			Location:            e.Location,
			CoverageKey:         e.CoverageKey,
			PreTargetBlocked:    e.PreTargetBlocked,
			PreTargetBlockedSet: e.PreTargetBlockedSet,
			FailureSubtype:      e.FailureSubtype,
			CoverageAdmitted:    e.CoverageAdmitted,
			CoverageAdmittedSet: e.CoverageAdmittedSet,
		}))
		build := strings.TrimSpace(e.Build)
		if build == "" {
			build = CurrentBuild()
		}
		if !coverageCellWritable(r.Class, r.Method, r.Location, build) {
			continue
		}
		key := ScopedCoverageKey(r.Class, r.Method, r.Location, build, r.CoverageKey)
		if attemptStoppedPreTarget(r) && !coverageAdmitsPreTargetAttemptReplay(r) {
			affected[key] = true
			continue
		}
		upsertCoverageCell(rebuilt, r.Class, r.Method, r.Location, build, r.CoverageKey, r.Outcome, false, r.Evidence, r.Note, e.Unix)
	}
	if len(affected) == 0 {
		return 0
	}
	coverageMu.Lock()
	defer coverageMu.Unlock()
	_ = withStoreLock("coverage", func() error {
		m, err := loadCoverageLocked()
		if err != nil {
			return err
		}
		for key := range affected {
			if c, ok := rebuilt[key]; ok {
				m[key] = c
			} else {
				delete(m, key)
			}
		}
		saveCoverageLocked(m)
		return nil
	})
	return len(affected)
}

func upsertCoverageCell(m map[string]CoverageCell, class, method, location, build, coverageKey, outcome string, walled bool, evidence, note string, unix int64) bool {
	class = strings.TrimSpace(class)
	method = strings.TrimSpace(method)
	location = strings.TrimSpace(location)
	build = strings.TrimSpace(build)
	coverageKey = strings.TrimSpace(coverageKey)
	if !coverageCellWritable(class, method, location, build) {
		return false
	}
	tier := canonicalTier(outcome)
	key := ScopedCoverageKey(class, method, location, build, coverageKey)
	c, ok := m[key]
	if !ok {
		c = CoverageCell{Class: class, Method: method, Location: location, CoverageKey: coverageKey, Build: build, FirstUnix: unix}
	}
	c.Attempts++
	c.LastUnix = unix
	if walled {
		c.Walled = true
	}
	if coverageTierRank(tier) > coverageTierRank(c.OutcomeTier) {
		c.OutcomeTier = tier
		if evidence != "" {
			c.Evidence = evidence
		}
		if note != "" {
			c.Note = note
		}
	}
	m[key] = c
	return true
}

func coverageKeyComplete(class, method, location, build string) bool {
	return strings.TrimSpace(class) != "" &&
		strings.TrimSpace(method) != "" &&
		strings.TrimSpace(location) != "" &&
		strings.TrimSpace(build) != ""
}

func coverageCellWritable(class, method, location, build string) bool {
	return coverageKeyComplete(class, method, location, build) &&
		validCoverageClass(class) &&
		CoverageMethods[strings.TrimSpace(method)]
}

// CoverageCells returns all cells matching the non-empty filters (location is a substring match).
func CoverageCells(class, method, location, build string) []CoverageCell {
	m := loadCoverage()
	var out []CoverageCell
	for _, c := range m {
		if class != "" && c.Class != class {
			continue
		}
		if method != "" && c.Method != method {
			continue
		}
		if location != "" && !strings.Contains(c.Location, location) {
			continue
		}
		if build != "" && c.Build != build {
			continue
		}
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Class != out[j].Class {
			return out[i].Class < out[j].Class
		}
		return out[i].Location < out[j].Location
	})
	return out
}

func CoverageCellCount() int {
	return len(loadCoverage())
}

var (
	buildOnce sync.Once
	buildVal  string
)

const fallbackBuild = "unknown-build"

// CurrentBuild returns the host macOS build (e.g. "25F80"), cached for the process lifetime.
func CurrentBuild() string {
	buildOnce.Do(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		out, err := exec.CommandContext(ctx, "sw_vers", "-buildVersion").Output()
		if err == nil {
			buildVal = strings.TrimSpace(string(out))
		}
		if buildVal == "" {
			buildVal = fallbackBuild
		}
	})
	return buildVal
}

// CoverageReopened returns cells previously covered on an OLDER build with no sibling cell on the
// current build (same class/method/location) — the re-discovery candidates.
func CoverageReopened(currentBuild string) []CoverageCell {
	currentBuild = strings.TrimSpace(currentBuild)
	m := loadCoverage()
	onCurrent := map[string]bool{}
	for _, c := range m {
		if c.Build == currentBuild {
			onCurrent[c.Class+"|"+c.Method+"|"+c.Location] = true
		}
	}
	var out []CoverageCell
	for _, c := range m {
		if c.Build != currentBuild && !onCurrent[c.Class+"|"+c.Method+"|"+c.Location] {
			out = append(out, c)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].LastUnix > out[j].LastUnix })
	return out
}

// ExfilSinkSpec is the SCHEMA for one entry of the controlled exfil-sink vocabulary.
// It types the channel through which an OOB / uninitialized read returns
// attacker-non-suppliable bytes to a DISTINCT victim across a boundary. Gates read this
// typed field instead of substring-matching "exfil"/"sink"/"placement"/"no exfil channel"
// in free-text notes (CLAUDE.md "Structured signals, not substring matching"): the fold
// path kept auto-parking OOB-read leads whose prose happened to say "no exfil channel"
// even when a real distinct-victim sink existed, which is the exact miss the OOB-read
// priority rule forbids (AGENTS.md "an OOB read is a standalone submission-class primitive
// whenever a distinct Apple victim/consumer receives attacker-influenced bytes").
type ExfilSinkSpec struct {
	// DistinctVictim is true when the sink carries the read's bytes to a process or
	// boundary OTHER than the attacker harness — a real Gate-0 exfil channel. It is the
	// only property gated on today; a kind that leaks only inside the attacker's own
	// address space (or "none") is false and must not keep a lead open.
	DistinctVictim bool
}

const (
	// ExfilSinkReencodedDerivativePixel: an OOB read whose bytes land in a decoded image
	// that a DISTINCT consumer (QuickLookThumbnailsAgent / qlmanage / Photos / Preview)
	// re-encodes into a derivative (thumbnail, JPEG, resize), returning the leaked heap
	// bytes to the attacker as output pixels. Added 2026-10-05 after the Fortbridge
	// libheif remote-calibration write-up: a parser OOB read + a re-encode step IS a
	// submission-tier KASLR-defeat exfil sink, not "info-leak-w/o-chain".
	ExfilSinkReencodedDerivativePixel = "reencoded-derivative-pixel"
	// ExfilSinkNetworkEgress: an OOB read whose bytes the kernel or network stack itself
	// emits in an outgoing packet (fragment IP options, an ICMP error quote, a forwarded
	// frame), observable by a distinct host on the wire. No daemon is in the path, so
	// daemon-response does not describe it. Added 2026-10-16 after the PwnEscape write-up
	// (host bytes leaked as IPv4 options in fragments the host emitted).
	ExfilSinkNetworkEgress = "network-egress"
	// ExfilSinkNone is the explicit assertion, made AFTER enumerating the known kinds,
	// that no distinct-victim channel exists. It is the only value that lets the fold
	// path treat an OOB-read lead as terminal; unset/unknown fail closed (not "none").
	ExfilSinkNone = "none"
)

// ExfilSinkSpecs is the controlled vocabulary of distinct-victim exfil channels. Each
// entry is a boundary across which a read already demonstrated (or is credibly claimed)
// to return attacker-non-suppliable bytes to a consumer other than the attacker harness.
var ExfilSinkSpecs = map[string]ExfilSinkSpec{
	ExfilSinkReencodedDerivativePixel: {DistinctVictim: true},
	ExfilSinkNetworkEgress:            {DistinctVictim: true},
	"ioregistry-readback":             {DistinctVictim: true}, // device-served kernel read surfaced in IORegistry (e.g. AppleUSBHostBillboardDevice)
	"daemon-response":                 {DistinctVictim: true}, // pre-auth network-daemon reply copies past an allocation to a remote/unprivileged client
	"scan-result":                     {DistinctVictim: true}, // wireless/BT/USB scan result returned to an unprivileged client
	"syscall-output":                  {DistinctVictim: true}, // kernel read returned to userspace through a syscall out-buffer
	"file-content":                    {DistinctVictim: true}, // read bytes written into a file the attacker can later read back
	ExfilSinkNone:                     {DistinctVictim: false},
}

// ExfilSinks is the membership view over ExfilSinkSpecs, DERIVED so the two can never drift.
var ExfilSinks = func() map[string]bool {
	m := make(map[string]bool, len(ExfilSinkSpecs))
	for name := range ExfilSinkSpecs {
		m[name] = true
	}
	return m
}()

// ExfilSinkNames returns the vocabulary sorted, with ExfilSinkNone last because it is the
// assertion made AFTER enumerating the real kinds. Derived from ExfilSinkSpecs so CLI usage
// and error text cannot drift from the map the way the hand-copied lists did.
func ExfilSinkNames() []string {
	names := make([]string, 0, len(ExfilSinkSpecs))
	for name := range ExfilSinkSpecs {
		if name != ExfilSinkNone {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	return append(names, ExfilSinkNone)
}

// LeakSensitivity types what the leaked bytes actually CONTAIN, gating whether an OOB/uninit read
// with a real exfil sink is submission-worthy. Added 2026-10-16 after the AIFF/mdworker_shared case
// (1789714494): a genuine 60KB non-loopback heap leak with a real metadata-readback sink, but the
// bytes were Apple-Intelligence feature-availability JSON + framework names — no pointers, creds,
// or cross-user data, via a lossy CFString channel that cannot carry raw pointers. That is Tier-D /
// NEG, not a KASLR defeat; shipping it standalone risks a removal-threat strike. Before this, a real
// exfil sink alone kept such a lead "submission-class" on the fold path. These are the submission-
// worthy kinds; `low-sensitivity` is the explicit NEG assertion made AFTER inspecting the bytes.
const (
	// LeakSensitivityPointerASLR: leaked bytes contain kernel/heap pointers or a slide → defeats
	// ASLR/KASLR. Submission-worthy on its own (info-leak-enabling-chain, Tier-B/C).
	LeakSensitivityPointerASLR = "pointer-aslr"
	// LeakSensitivityCredential: keys, tokens, passwords, or other secrets. Submission-worthy.
	LeakSensitivityCredential = "credential"
	// LeakSensitivityCrossUserData: another user's / another security context's private data.
	LeakSensitivityCrossUserData = "cross-user-data"
	// LeakSensitivityLow: non-secret adjacent heap (framework names, feature flags, config JSON),
	// or a channel that cannot carry pointers. Asserted AFTER inspecting the bytes → NEG-tier.
	LeakSensitivityLow = "low-sensitivity"
)

// LeakSensitivitySpec schemas one entry of the controlled leak-sensitivity vocabulary.
type LeakSensitivitySpec struct {
	// SubmissionWorthy is true when a leak of this content, with a real exfil sink, is a
	// standalone submission-tier info leak (not a Tier-D/NEG low-value disclosure).
	SubmissionWorthy bool
}

// LeakSensitivitySpecs is the controlled vocabulary. Gates read this typed field instead of
// re-inspecting bytes or substring-matching notes.
var LeakSensitivitySpecs = map[string]LeakSensitivitySpec{
	LeakSensitivityPointerASLR:   {SubmissionWorthy: true},
	LeakSensitivityCredential:    {SubmissionWorthy: true},
	LeakSensitivityCrossUserData: {SubmissionWorthy: true},
	LeakSensitivityLow:           {SubmissionWorthy: false},
}

// LeakSensitivities is the membership view, DERIVED so the two cannot drift.
var LeakSensitivities = func() map[string]bool {
	m := make(map[string]bool, len(LeakSensitivitySpecs))
	for name := range LeakSensitivitySpecs {
		m[name] = true
	}
	return m
}()

// LeakSensitivityNames returns the vocabulary sorted, low-sensitivity last (the NEG assertion).
func LeakSensitivityNames() []string {
	names := make([]string, 0, len(LeakSensitivitySpecs))
	for name := range LeakSensitivitySpecs {
		if name != LeakSensitivityLow {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	return append(names, LeakSensitivityLow)
}

// leakSensitivityForbidsSubmission reports whether the leak's content is explicitly asserted to be
// NON-submission-worthy (low-sensitivity). Unknown/unset fails OPEN (false): an unclassified leak is
// never auto-downgraded, only an explicit `low-sensitivity` verdict folds it. A typed value outside
// the vocabulary also fails open.
func leakSensitivityForbidsSubmission(s string) bool {
	spec, ok := LeakSensitivitySpecs[strings.TrimSpace(s)]
	return ok && !spec.SubmissionWorthy
}

// hasRealExfilSink reports whether the typed field names a sink that carries a read's
// bytes to a DISTINCT victim. Unknown / unset / "none" fail CLOSED (false): the fold path
// must stay able to park a lead that has not asserted a real channel, and a typo must not
// silently keep a dead arm open. Producers validate the value against ExfilSinks at write
// time so only the controlled vocabulary ever reaches this predicate.
func hasRealExfilSink(sink string) bool {
	spec, ok := ExfilSinkSpecs[strings.TrimSpace(sink)]
	return ok && spec.DistinctVictim
}
