package variantdiff

import (
	"encoding/json"
	"fmt"
	"hash/fnv"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/hazcod/appleworm/internal/huntstrategy/learning"
)

// MissRetrospectiveClass is the typed root-cause bucket for a variant-diff miss.
// Every missed Apple patch must land in exactly one of these buckets so the fix
// is routed to a concrete, bounded code/data change instead of a prose note.
type MissRetrospectiveClass string

const (
	// MissClassMissingGuardPattern means APPLEWORM did not recognize the guard pattern
	// that Apple added, so the diff/static-audit never flagged the vulnerable path.
	// Fix: add the pattern to the guard-pattern watchlist.
	MissClassMissingGuardPattern MissRetrospectiveClass = "missing-guard-pattern"
	// MissClassMissingSurface means the vulnerable image/framework was not in the
	// variant-diff target image set or the hunter surface list.
	// Fix: add the image/keyword to the surface watchlist.
	MissClassMissingSurface MissRetrospectiveClass = "missing-surface"
	// MissClassMissingSymbol means the vulnerable function was in a covered image
	// but never made it into a static-audit or fuzz target list.
	// Fix: add the symbol to the surface watchlist.
	MissClassMissingSymbol MissRetrospectiveClass = "missing-symbol"
	// MissClassBenignCodegenFalseNegative means APPLEWORM classified a real patch as
	// benign compiler codegen and dropped it. Fix: record a classifier correction.
	MissClassBenignCodegenFalseNegative MissRetrospectiveClass = "benign-codegen-false-negative"
	// MissClassSemanticFalsePositive means exact source/disassembly disproved the
	// detector's semantic interpretation of this exact diff hypothesis (for
	// example, a constant-width type/lifetime change was labeled as an
	// attacker-controlled length guard). Fix: record the exact correction and
	// retire only that lead; siblings and genuine coverage gaps remain eligible.
	MissClassSemanticFalsePositive MissRetrospectiveClass = "semantic-false-positive"
	// MissClassNewAttackClass means the patch fixes a bug class APPLEWORM does not yet
	// hunt for (e.g. a new IPC primitive or a new kernel surface).
	// Fix: file a capability-opportunity feedback action.
	MissClassNewAttackClass MissRetrospectiveClass = "new-attack-class"
	// MissClassCoverageGap means the path was diffable but the fuzz/RE coverage
	// never reached it. Fix: file a capability-opportunity feedback action.
	MissClassCoverageGap MissRetrospectiveClass = "coverage-gap"
)

var knownMissClasses = map[MissRetrospectiveClass]bool{
	MissClassMissingGuardPattern:        true,
	MissClassMissingSurface:             true,
	MissClassMissingSymbol:              true,
	MissClassBenignCodegenFalseNegative: true,
	MissClassSemanticFalsePositive:      true,
	MissClassNewAttackClass:             true,
	MissClassCoverageGap:                true,
}

// MissFixEntry is a single append-only improvement record.
type MissFixEntry struct {
	Value     string `json:"value"`
	Why       string `json:"why"`
	AddedBy   string `json:"added_by"`
	AddedUnix int64  `json:"added_unix"`
}

// SurfaceBinaryEntry records a concrete executable/script path whose appearance
// in a new build should seed a first-class new-surface lead. Matching is exact
// on the normalized path; tags/frameworks/boundaries are structured metadata
// used for ranking and routing, not substring gates.
type SurfaceBinaryEntry struct {
	Value                string   `json:"value"`
	Surface              string   `json:"surface,omitempty"`
	Why                  string   `json:"why"`
	Frameworks           []string `json:"frameworks,omitempty"`
	Boundaries           []string `json:"boundaries,omitempty"`
	LaunchdLabels        []string `json:"launchd_labels,omitempty"`
	UnifiedLogSubsystems []string `json:"unified_log_subsystems,omitempty"`
	Tags                 []string `json:"tags,omitempty"`
	AddedBy              string   `json:"added_by"`
	AddedUnix            int64    `json:"added_unix"`
}

// GuardPatternEntry records a guard signature to detect in future disassembly.
type GuardPatternEntry struct {
	Pattern       string `json:"pattern"`
	SignatureGlob string `json:"signature_glob"`
	Why           string `json:"why"`
	AddedBy       string `json:"added_by"`
	AddedUnix     int64  `json:"added_unix"`
}

// GuardPatternWatchlist is the durable guard-pattern detector seed list.
type GuardPatternWatchlist struct {
	Patterns []GuardPatternEntry `json:"patterns"`
}

// SurfaceWatchlist extends the default target image set and security keywords.
type SurfaceWatchlist struct {
	Images      []MissFixEntry       `json:"images"`
	Symbols     []MissFixEntry       `json:"symbols"`
	Keywords    []MissFixEntry       `json:"keywords"`
	NewBinaries []SurfaceBinaryEntry `json:"new_binaries,omitempty"`
}

// BenignCodegenEntry records a known compiler-artifact pattern that should keep
// suppressing a class of false-positive guard diffs.
type BenignCodegenEntry struct {
	Name       string `json:"name"`
	SymbolGlob string `json:"symbol_glob"`
	DisasmGlob string `json:"disasm_glob"`
	OldBuild   string `json:"old_build,omitempty"`
	NewBuild   string `json:"new_build,omitempty"`
	Why        string `json:"why"`
	AddedBy    string `json:"added_by"`
	AddedUnix  int64  `json:"added_unix"`
}

// BenignCodegenWatchlist is the durable benign-codegen classifier seed list.
type BenignCodegenWatchlist struct {
	Patterns []BenignCodegenEntry `json:"patterns"`
}

// ClassifierCorrectionEntry records a real patch that was wrongly dropped as
// benign codegen, so the classifier can be refined.
type ClassifierCorrectionEntry struct {
	Symbol     string `json:"symbol"`
	LeadID     string `json:"lead_id,omitempty"`
	Kind       string `json:"kind,omitempty"` // empty means a real patch; benign-phantom is an erroneous correction
	DisasmHint string `json:"disasm_hint"`
	WhyWrong   string `json:"why_wrong"`
	AddedBy    string `json:"added_by"`
	AddedUnix  int64  `json:"added_unix"`
}

// ClassifierCorrectionWatchlist keeps the false-negative ledger for codegen.
type ClassifierCorrectionWatchlist struct {
	Corrections []ClassifierCorrectionEntry `json:"corrections"`
}

// SemanticFalsePositiveEntry records an exact diff hypothesis whose detector
// interpretation was falsified by exact source/disassembly evidence.
type SemanticFalsePositiveEntry struct {
	LeadID    string `json:"lead_id"`
	Symbol    string `json:"symbol"`
	Pattern   string `json:"pattern"`
	WhyWrong  string `json:"why_wrong"`
	AddedBy   string `json:"added_by"`
	AddedUnix int64  `json:"added_unix"`
}

// SemanticFalsePositiveWatchlist is exact-lead keyed so one disproven
// hypothesis cannot suppress a neighboring function or future build diff.
type SemanticFalsePositiveWatchlist struct {
	Patterns []SemanticFalsePositiveEntry `json:"patterns"`
}

// CapabilityGapEntry records a new attack class or coverage gap that needs a
// new APPLEWORM capability.
type CapabilityGapEntry struct {
	Class     string `json:"class"`
	Target    string `json:"target"`
	LeadID    string `json:"lead_id,omitempty"`
	Why       string `json:"why"`
	AddedBy   string `json:"added_by"`
	AddedUnix int64  `json:"added_unix"`
}

// CapabilityGapWatchlist records gaps that should become capability opportunities.
type CapabilityGapWatchlist struct {
	Gaps []CapabilityGapEntry `json:"gaps"`
}

// MissRetrospectiveFixInput carries the hunter's classification of a variant-diff miss.
type MissRetrospectiveFixInput struct {
	Lead       LeadRef
	Class      MissRetrospectiveClass
	Details    string
	Image      string
	Symbol     string
	Keyword    string
	Pattern    string
	Provenance string
	AddedBy    string
}

// ApplyMissRetrospectiveFix routes a classified variant-diff miss to a concrete,
// bounded change and returns the exact memory-write command that was applied.
func ApplyMissRetrospectiveFix(in MissRetrospectiveFixInput) (string, error) {
	if !knownMissClasses[in.Class] {
		return "", fmt.Errorf("unknown miss-retrospective class %q; known: %s", in.Class, strings.Join(missClassLabels(), ", "))
	}
	root := missFixDataRoot()
	if err := os.MkdirAll(root, 0o755); err != nil {
		return "", err
	}
	if strings.TrimSpace(in.AddedBy) == "" {
		in.AddedBy = "appleworm-variant-miss-fix"
	}
	now := time.Now().Unix()
	target := missFixTarget(in)
	details := firstNonEmpty(in.Details, "classified by hunter")

	switch in.Class {
	case MissClassMissingGuardPattern:
		pat := firstNonEmpty(in.Pattern, in.Symbol, target, "pattern")
		sigGlob := firstNonEmpty(in.Symbol, "*")
		wl, err := loadGuardPatternWatchlist(root)
		if err != nil {
			return "", err
		}
		if !hasGuardPattern(wl.Patterns, pat, sigGlob) {
			wl.Patterns = append(wl.Patterns, GuardPatternEntry{
				Pattern:       pat,
				SignatureGlob: sigGlob,
				Why:           fmt.Sprintf("miss-retrospective %s: %s", in.Class, details),
				AddedBy:       in.AddedBy,
				AddedUnix:     now,
			})
			if err := saveGuardPatternWatchlist(root, wl); err != nil {
				return "", err
			}
		}
		cmd := fmt.Sprintf("./bin/appleworm-mem variant-miss-fix -lead %s -class %s -pattern %q -details %q", safeLeadArg(in.Lead.ID), in.Class, pat, details)
		return cmd, recordMissFeedback(in, cmd, now)

	case MissClassMissingSurface:
		img := firstNonEmpty(in.Image, in.Lead.TargetBinary)
		key := firstNonEmpty(in.Keyword, imageToKeyword(img))
		wl, err := loadSurfaceWatchlist(root)
		if err != nil {
			return "", err
		}
		if img != "" && !hasMissFixValue(wl.Images, img) {
			wl.Images = append(wl.Images, MissFixEntry{Value: img, Why: details, AddedBy: in.AddedBy, AddedUnix: now})
		}
		if key != "" && !hasMissFixValue(wl.Keywords, key) {
			wl.Keywords = append(wl.Keywords, MissFixEntry{Value: key, Why: details, AddedBy: in.AddedBy, AddedUnix: now})
		}
		if err := saveSurfaceWatchlist(root, wl); err != nil {
			return "", err
		}
		cmd := fmt.Sprintf("./bin/appleworm-mem variant-miss-fix -lead %s -class %s -image %q -keyword %q -details %q", safeLeadArg(in.Lead.ID), in.Class, img, key, details)
		return cmd, recordMissFeedback(in, cmd, now)

	case MissClassMissingSymbol:
		sym := firstNonEmpty(in.Symbol, in.Lead.TargetFunction, in.Lead.SiblingFunction, target)
		wl, err := loadSurfaceWatchlist(root)
		if err != nil {
			return "", err
		}
		if sym != "" && !hasMissFixValue(wl.Symbols, sym) {
			wl.Symbols = append(wl.Symbols, MissFixEntry{Value: sym, Why: details, AddedBy: in.AddedBy, AddedUnix: now})
		}
		if err := saveSurfaceWatchlist(root, wl); err != nil {
			return "", err
		}
		cmd := fmt.Sprintf("./bin/appleworm-mem variant-miss-fix -lead %s -class %s -symbol %q -details %q", safeLeadArg(in.Lead.ID), in.Class, sym, details)
		return cmd, recordMissFeedback(in, cmd, now)

	case MissClassBenignCodegenFalseNegative:
		sym := firstNonEmpty(in.Symbol, in.Lead.TargetFunction, in.Lead.SiblingFunction, target)
		wl, err := loadClassifierCorrectionWatchlist(root)
		if err != nil {
			return "", err
		}
		if !hasClassifierCorrectionSymbol(wl.Corrections, sym) {
			wl.Corrections = append(wl.Corrections, ClassifierCorrectionEntry{
				Symbol:     sym,
				LeadID:     safeLeadArg(in.Lead.ID),
				DisasmHint: firstNonEmpty(in.Pattern, details),
				WhyWrong:   details,
				AddedBy:    in.AddedBy,
				AddedUnix:  now,
			})
			if err := saveClassifierCorrectionWatchlist(root, wl); err != nil {
				return "", err
			}
		}
		cmd := fmt.Sprintf("./bin/appleworm-mem variant-miss-fix -lead %s -class %s -symbol %q -pattern %q -details %q", safeLeadArg(in.Lead.ID), in.Class, sym, firstNonEmpty(in.Pattern, "-"), details)
		return cmd, recordMissFeedback(in, cmd, now)

	case MissClassSemanticFalsePositive:
		leadID := safeLeadArg(in.Lead.ID)
		sym := firstNonEmpty(in.Symbol, in.Lead.TargetFunction, in.Lead.SiblingFunction, target)
		wl, err := loadSemanticFalsePositiveWatchlist(root)
		if err != nil {
			return "", err
		}
		if !hasSemanticFalsePositiveLead(wl.Patterns, leadID) {
			wl.Patterns = append(wl.Patterns, SemanticFalsePositiveEntry{
				LeadID: leadID, Symbol: sym, Pattern: firstNonEmpty(in.Pattern, "semantic-mismatch"),
				WhyWrong: details, AddedBy: in.AddedBy, AddedUnix: now,
			})
			if err := saveSemanticFalsePositiveWatchlist(root, wl); err != nil {
				return "", err
			}
		}
		// A lead has exactly one authoritative class. If it was previously filed as a
		// capability gap (coverage-gap / new-attack-class), retract that superseded
		// entry so the capability-gap ledger does not accumulate stale classifications.
		if _, err := removeCapabilityGapByLeadID(root, leadID); err != nil {
			return "", err
		}
		cmd := fmt.Sprintf("./bin/appleworm-mem variant-miss-fix -lead %s -class %s -symbol %q -pattern %q -details %q", leadID, in.Class, sym, firstNonEmpty(in.Pattern, "semantic-mismatch"), details)
		return cmd, recordMissFeedback(in, cmd, now)

	case MissClassNewAttackClass, MissClassCoverageGap:
		leadID := safeLeadArg(in.Lead.ID)
		gap := CapabilityGapEntry{
			Class:     string(in.Class),
			Target:    target,
			LeadID:    leadID,
			Why:       details,
			AddedBy:   in.AddedBy,
			AddedUnix: now,
		}
		wl, err := loadCapabilityGapWatchlist(root)
		if err != nil {
			return "", err
		}
		// Ensure a lead has only one authoritative gap class. Re-classifying within
		// the gap family replaces the prior entry rather than appending a duplicate.
		wl.Gaps = removeCapabilityGapsByLeadIDFromList(wl.Gaps, leadID)
		wl.Gaps = append(wl.Gaps, gap)
		if err := saveCapabilityGapWatchlist(root, wl); err != nil {
			return "", err
		}
		cmd := fmt.Sprintf("./bin/appleworm-mem variant-miss-fix -lead %s -class %s -details %q", leadID, in.Class, details)
		return cmd, recordMissFeedback(in, cmd, now)
	}

	return "", fmt.Errorf("unhandled miss-retrospective class %q", in.Class)
}

func hasSemanticFalsePositiveLead(entries []SemanticFalsePositiveEntry, leadID string) bool {
	leadID = safeLeadArg(leadID)
	for _, entry := range entries {
		if safeLeadArg(entry.LeadID) == leadID {
			return true
		}
	}
	return false
}

func hasClassifierCorrectionSymbol(entries []ClassifierCorrectionEntry, symbol string) bool {
	symbol = strings.TrimSpace(symbol)
	for _, entry := range entries {
		if strings.TrimSpace(entry.Symbol) == symbol {
			return true
		}
	}
	return false
}

// recordMissFeedback writes a paired action/observation so the self-improvement
// loop can measure whether the same miss class repeats next diff cycle.
func recordMissFeedback(in MissRetrospectiveFixInput, memoryWrite string, now int64) error {
	lead := "variant-miss:" + string(in.Class) + ":" + safeLeadArg(in.Lead.ID)
	target := missFixTarget(in)
	action := learning.FeedbackRecord{
		Kind:             "action",
		Lead:             lead,
		ActionType:       "meta-evolve",
		Boundary:         "APPLEWORM variant-diff self-improvement",
		Target:           target,
		Input:            fmt.Sprintf("class=%s\nlead=%s\ndetails=%s\nprovenance=%s", in.Class, in.Lead.ID, in.Details, in.Provenance),
		CheapFilter:      "miss-retrospective class is one of the seven known buckets",
		Oracle:           "next-variant-diff-cycle",
		ExpectedArtifact: "same miss class does not recur for same target",
		StopRule:         "watchlist entry is present and next diff cycle scores the miss as prevented",
		Provenance:       in.Provenance,
	}
	action, err := learning.RecordFeedback(action)
	if err != nil {
		return err
	}
	obs := learning.FeedbackRecord{
		Kind:             "observation",
		ID:               action.ID,
		Lead:             lead,
		ActionType:       "meta-evolve",
		Boundary:         "APPLEWORM variant-diff self-improvement",
		Target:           target,
		Input:            action.Input,
		CheapFilter:      action.CheapFilter,
		Oracle:           "variant-miss-fix",
		ExpectedArtifact: action.ExpectedArtifact,
		StopRule:         action.StopRule,
		Outcome:          "parsed",
		OracleResult:     fmt.Sprintf("applied %s fix: %s", in.Class, memoryWrite),
		Artifact:         memoryWrite,
		FailureClass:     "none",
		NextAction:       "modify",
		MemoryWrite:      memoryWrite,
		Provenance:       in.Provenance,
	}
	if _, err = learning.RecordFeedback(obs); err != nil {
		return err
	}
	return stampLeadMissRetrospective(in, memoryWrite)
}

// stampLeadMissRetrospective records the classified variant-diff miss on the
// CANONICAL lead workspace row (in.Lead.ID), not just the synthetic
// "variant-miss:<class>:<lead>" feedback lead. Before this, ApplyMissRetrospectiveFix
// wrote the watchlist and the paired feedback action/observation but left the
// real lead's own runtime dossier untouched ("source lead metadata TBD"), so the
// exact lead row had to be corrected by hand every cycle. That manual toil was
// the pending pipeline memory-source-fix proposal and the p99
// capability-opportunity memory-source-implementation:internal/variantdiff/miss_fix.go.
// The fact is a typed, greppable marker ("variant-miss-retrospective class=...")
// so a readback oracle confirms the row via structured fields, not prose matching.
func stampLeadMissRetrospective(in MissRetrospectiveFixInput, memoryWrite string) error {
	leadID := strings.TrimSpace(in.Lead.ID)
	if leadID == "" {
		return nil
	}
	fact := fmt.Sprintf("variant-miss-retrospective class=%s routed=%q details=%s",
		in.Class, memoryWrite, firstNonEmpty(in.Details, "classified by hunter"))
	related := []string{"variant-miss:" + string(in.Class) + ":" + safeLeadArg(leadID)}
	return learning.AddLeadWorkspaceFact(leadID, fact, in.AddedBy, related)
}

// missFixTarget returns the most specific target string for a lead.
func missFixTarget(in MissRetrospectiveFixInput) string {
	parts := []string{in.Lead.TargetBinary, in.Lead.TargetFunction}
	if in.Lead.SiblingFunction != "" {
		parts = append(parts, "sibling="+in.Lead.SiblingFunction)
	}
	for i := range parts {
		if parts[i] != "" {
			return parts[i]
		}
	}
	return in.Lead.ID
}

// missClassLabels returns the known class strings for diagnostics.
func missClassLabels() []string {
	var out []string
	for c := range knownMissClasses {
		out = append(out, string(c))
	}
	return out
}

// missFixDataRoot returns the directory for variant-diff improvement ledgers.
func missFixDataRoot() string {
	return filepath.Join(applewormRepoRoot(), "data", "learning", "variantdiff")
}

func sourceIntelDataRoot() string {
	return filepath.Join(applewormRepoRoot(), "data", "intel")
}

func missFixReadRoots() []string {
	roots := []string{sourceIntelDataRoot(), missFixDataRoot()}
	seen := make(map[string]bool, len(roots))
	out := make([]string, 0, len(roots))
	for _, root := range roots {
		root = filepath.Clean(root)
		if root == "" || seen[root] {
			continue
		}
		seen[root] = true
		out = append(out, root)
	}
	return out
}

func guardPatternWatchlistPath(root string) string {
	return filepath.Join(root, "variantdiff_guard_patterns.json")
}
func surfaceWatchlistPath(root string) string {
	return filepath.Join(root, "variantdiff_surface_watchlist.json")
}
func benignCodegenWatchlistPath(root string) string {
	return filepath.Join(root, "variantdiff_benign_codegen.json")
}
func classifierCorrectionWatchlistPath(root string) string {
	return filepath.Join(root, "variantdiff_classifier_corrections.json")
}
func semanticFalsePositiveWatchlistPath(root string) string {
	return filepath.Join(root, "variantdiff_semantic_false_positives.json")
}
func capabilityGapWatchlistPath(root string) string {
	return filepath.Join(root, "variantdiff_capability_gaps.json")
}

// watchlistHash returns a short hash of all variant-diff improvement watchlist
// files. When any watchlist changes, the hash changes, so consumers can decide
// whether a cached diff result is still current or needs recomputation.
func watchlistHash() (string, error) {
	h := fnv.New32a()
	seen := make(map[string]bool)
	for _, root := range missFixReadRoots() {
		paths := []string{
			guardPatternWatchlistPath(root),
			surfaceWatchlistPath(root),
			benignCodegenWatchlistPath(root),
			classifierCorrectionWatchlistPath(root),
			semanticFalsePositiveWatchlistPath(root),
			capabilityGapWatchlistPath(root),
		}
		for _, p := range paths {
			p = filepath.Clean(p)
			if seen[p] {
				continue
			}
			seen[p] = true
			// Include the path so a missing file and an empty file do not hash the same,
			// and so source-intel and runtime-overlay files are independent inputs.
			_, _ = h.Write([]byte(p))
			_, _ = h.Write([]byte("\x00"))
			raw, err := os.ReadFile(p)
			if err != nil {
				if os.IsNotExist(err) {
					_, _ = h.Write([]byte("__missing__"))
					_, _ = h.Write([]byte("\x00"))
					continue
				}
				return "", err
			}
			_, _ = h.Write(raw)
			_, _ = h.Write([]byte("\x00"))
		}
	}
	return fmt.Sprintf("%08x", h.Sum32()), nil
}

func loadJSON(path string, v any) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if len(raw) == 0 {
		return nil
	}
	return json.Unmarshal(raw, v)
}

func saveJSON(path string, v any) error {
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return os.WriteFile(path, append(raw, '\n'), 0o644)
}

func loadGuardPatternWatchlist(root string) (*GuardPatternWatchlist, error) {
	wl := &GuardPatternWatchlist{}
	return wl, loadJSON(guardPatternWatchlistPath(root), wl)
}

func saveGuardPatternWatchlist(root string, wl *GuardPatternWatchlist) error {
	return saveJSON(guardPatternWatchlistPath(root), wl)
}

func loadSurfaceWatchlist(root string) (*SurfaceWatchlist, error) {
	wl := &SurfaceWatchlist{}
	return wl, loadJSON(surfaceWatchlistPath(root), wl)
}

func saveSurfaceWatchlist(root string, wl *SurfaceWatchlist) error {
	return saveJSON(surfaceWatchlistPath(root), wl)
}

func loadMergedSurfaceWatchlist() (*SurfaceWatchlist, error) {
	merged := &SurfaceWatchlist{}
	for _, root := range missFixReadRoots() {
		wl, err := loadSurfaceWatchlist(root)
		if err != nil {
			return nil, err
		}
		appendSurfaceWatchlist(merged, wl)
	}
	return merged, nil
}

func appendSurfaceWatchlist(dst, src *SurfaceWatchlist) {
	if dst == nil || src == nil {
		return
	}
	for _, e := range src.Images {
		if !hasMissFixValue(dst.Images, e.Value) {
			dst.Images = append(dst.Images, e)
		}
	}
	for _, e := range src.Symbols {
		if !hasMissFixValue(dst.Symbols, e.Value) {
			dst.Symbols = append(dst.Symbols, e)
		}
	}
	for _, e := range src.Keywords {
		if !hasMissFixValue(dst.Keywords, e.Value) {
			dst.Keywords = append(dst.Keywords, e)
		}
	}
	for _, e := range src.NewBinaries {
		if !hasSurfaceBinaryValue(dst.NewBinaries, e.Value) {
			dst.NewBinaries = append(dst.NewBinaries, e)
		}
	}
}

func loadBenignCodegenWatchlist(root string) (*BenignCodegenWatchlist, error) {
	wl := &BenignCodegenWatchlist{}
	return wl, loadJSON(benignCodegenWatchlistPath(root), wl)
}

func saveBenignCodegenWatchlist(root string, wl *BenignCodegenWatchlist) error {
	return saveJSON(benignCodegenWatchlistPath(root), wl)
}

func loadClassifierCorrectionWatchlist(root string) (*ClassifierCorrectionWatchlist, error) {
	wl := &ClassifierCorrectionWatchlist{}
	return wl, loadJSON(classifierCorrectionWatchlistPath(root), wl)
}

func saveClassifierCorrectionWatchlist(root string, wl *ClassifierCorrectionWatchlist) error {
	return saveJSON(classifierCorrectionWatchlistPath(root), wl)
}

func loadSemanticFalsePositiveWatchlist(root string) (*SemanticFalsePositiveWatchlist, error) {
	wl := &SemanticFalsePositiveWatchlist{}
	return wl, loadJSON(semanticFalsePositiveWatchlistPath(root), wl)
}

func saveSemanticFalsePositiveWatchlist(root string, wl *SemanticFalsePositiveWatchlist) error {
	return saveJSON(semanticFalsePositiveWatchlistPath(root), wl)
}

func loadCapabilityGapWatchlist(root string) (*CapabilityGapWatchlist, error) {
	wl := &CapabilityGapWatchlist{}
	return wl, loadJSON(capabilityGapWatchlistPath(root), wl)
}

func saveCapabilityGapWatchlist(root string, wl *CapabilityGapWatchlist) error {
	return saveJSON(capabilityGapWatchlistPath(root), wl)
}

func removeCapabilityGapsByLeadIDFromList(gaps []CapabilityGapEntry, leadID string) []CapabilityGapEntry {
	leadID = safeLeadArg(leadID)
	if leadID == "" {
		return gaps
	}
	out := make([]CapabilityGapEntry, 0, len(gaps))
	for _, g := range gaps {
		if safeLeadArg(g.LeadID) != leadID {
			out = append(out, g)
		}
	}
	return out
}

func removeCapabilityGapByLeadID(root, leadID string) (bool, error) {
	leadID = safeLeadArg(leadID)
	if leadID == "" {
		return false, nil
	}
	wl, err := loadCapabilityGapWatchlist(root)
	if err != nil {
		return false, err
	}
	before := len(wl.Gaps)
	wl.Gaps = removeCapabilityGapsByLeadIDFromList(wl.Gaps, leadID)
	if len(wl.Gaps) == before {
		return false, nil
	}
	if err := saveCapabilityGapWatchlist(root, wl); err != nil {
		return false, err
	}
	return true, nil
}

// MergeSurfaceWatchlistIntoInput merges watched images and keywords into the
// diff input so the next cycle automatically covers surfaces that produced a
// miss. Symbols are not added directly to TargetImages; they are surfaced via
// the security-keyword matcher.
//
// Watchlist images are appended ONLY when the input is using the default target
// image set (or was empty and therefore defaulted to it). If the operator passed
// an explicit -images list, that scope is honored exactly; otherwise a narrowly
// targeted diff would silently pull in every previously-missed surface and drown
// the requested image. Live 2026-08-01: `-images /usr/libexec/gamed` also produced
// WebKit/AudioToolboxCore/CoreText/libusd_ms leads because the watchlist appended
// those surfaces.
func MergeSurfaceWatchlistIntoInput(input *Input) {
	if input == nil {
		return
	}
	wl, err := loadMergedSurfaceWatchlist()
	if err != nil {
		return
	}
	// Honor explicit operator scoping: if the current image set is not the default
	// coverage set, do not add watchlist images. Keywords remain global and still
	// merge, because they only affect ranking/symbol-matching, not image scope.
	shouldMergeImages := len(input.TargetImages) == 0 || imageSetEqual(input.TargetImages, defaultIPSWTargetImages)
	seenImages := map[string]bool{}
	for _, img := range input.TargetImages {
		seenImages[img] = true
	}
	if shouldMergeImages {
		for _, e := range wl.Images {
			img := strings.TrimSpace(e.Value)
			if img != "" && !seenImages[img] {
				input.TargetImages = append(input.TargetImages, img)
				seenImages[img] = true
			}
		}
		for _, e := range wl.NewBinaries {
			img := strings.TrimSpace(e.Value)
			if img != "" && !seenImages[img] {
				input.TargetImages = append(input.TargetImages, img)
				seenImages[img] = true
			}
		}
	}
	seenKeywords := map[string]bool{}
	for _, k := range input.SecurityKeywords {
		seenKeywords[k] = true
	}
	for _, e := range wl.Keywords {
		k := strings.ToLower(strings.TrimSpace(e.Value))
		if k != "" && !seenKeywords[k] {
			input.SecurityKeywords = append(input.SecurityKeywords, k)
			seenKeywords[k] = true
		}
	}
}

// SurfaceBinaryWatchlistMatch returns the structured metadata for an exact
// watched new binary path. It intentionally does not substring-match names.
func SurfaceBinaryWatchlistMatch(image string) (*SurfaceBinaryEntry, bool) {
	wl, err := loadMergedSurfaceWatchlist()
	if err != nil {
		return nil, false
	}
	want := normalizeSurfaceBinaryPath(image)
	if want == "" {
		return nil, false
	}
	for i := range wl.NewBinaries {
		if normalizeSurfaceBinaryPath(wl.NewBinaries[i].Value) == want {
			return &wl.NewBinaries[i], true
		}
	}
	return nil, false
}

// BenignCodegenPatternInput registers a hunter-disproved compiler-codegen
// phantom so the differ stops re-emitting the same class of lead.
type BenignCodegenPatternInput struct {
	LeadID     string
	Symbol     string
	DisasmGlob string
	OldBuild   string
	NewBuild   string
	Why        string
	AddedBy    string
}

// benignCodegenGlobIsTooBroad rejects a suppression glob that would match
// essentially every symbol. A class-level suppressor is only safe when it is
// anchored on a concrete symbol; a bare wildcard would silently blind the
// differ to every guard diff.
func benignCodegenGlobIsTooBroad(glob string) bool {
	trimmed := strings.TrimSpace(glob)
	if trimmed == "" {
		return true
	}
	if strings.Trim(trimmed, "*?") == "" {
		return true
	}
	return false
}

// RecordBenignCodegenFalsePositive is the production writer for the
// benign-codegen watchlist that BenignCodegenWatchlistMatch consumes. Without
// it the suppressor can never learn: every hunter disproof of pure compiler
// codegen churn (if-chain lowering, ARC setter expansion, rebased address
// materialization) was recorded as KILLED-FP and thrown away, so the differ
// re-emitted the same phantom on the next build.
//
// It is deliberately fail-closed. An entry is only written when it is anchored
// on a concrete symbol, and never when that symbol already carries a classifier
// correction, i.e. a prior retrospective proved APPLEWORM was WRONG to call it
// benign. That keeps MissClassBenignCodegenFalseNegative the authoritative
// reversal channel and stops the suppressor from re-burying a real patch.
//
// A same-cycle self-conflict is exempted: variant-miss-fix may write a
// benign-codegen-false-negative correction for a lead, then a later step in the
// same pass may disproof the lead as a whole and try to teach the suppressor.
// Without the exemption the just-written correction blocks the very suppression
// that would stop the next build from re-emitting the phantom.

// benignCodegenSelfConflictWindow is how recently a correction must have been
// written by variant-miss-fix for the same lead to be treated as a same-pass
// self-correction rather than a cross-pass interlock.
const benignCodegenSelfConflictWindowSec = 600

func isBenignCodegenSamePassSelfConflict(correction ClassifierCorrectionEntry, in BenignCodegenPatternInput) bool {
	leadID := benignCodegenCorrectionLeadID(in.LeadID)
	if leadID == "" || benignCodegenCorrectionLeadID(correction.LeadID) != leadID {
		return false
	}
	if correction.AddedUnix == 0 {
		return false
	}
	return time.Now().Unix()-correction.AddedUnix < benignCodegenSelfConflictWindowSec
}

// The queue prefixes ipswxd lead IDs with its lane and platform, while the
// correction ledger stores the intrinsic ID. Strip only that known wrapper;
// unrelated lead namespaces must never inherit a correction exemption.
func benignCodegenCorrectionLeadID(id string) string {
	id = safeLeadArg(id)
	parts := strings.Split(id, ":")
	if len(parts) == 3 && parts[0] == "ipsw-cross-version-diff" && (parts[1] == "ios" || parts[1] == "macos") && strings.HasPrefix(parts[2], "ipswxd-") {
		return parts[2]
	}
	return id
}

func RecordBenignCodegenFalsePositive(in BenignCodegenPatternInput) (bool, error) {
	symbol := strings.TrimSpace(in.Symbol)
	if benignCodegenGlobIsTooBroad(symbol) {
		return false, fmt.Errorf("benign-codegen suppression needs a concrete symbol, got %q", in.Symbol)
	}
	if benignCodegenGlobIsTooBroad(in.DisasmGlob) && strings.TrimSpace(in.DisasmGlob) != "" {
		return false, fmt.Errorf("benign-codegen disasm glob %q is a bare wildcard", in.DisasmGlob)
	}
	if (strings.TrimSpace(in.OldBuild) == "") != (strings.TrimSpace(in.NewBuild) == "") {
		return false, fmt.Errorf("benign-codegen pair requires both old and new builds")
	}
	root := missFixDataRoot()
	if err := os.MkdirAll(root, 0o755); err != nil {
		return false, err
	}
	corrections, err := loadClassifierCorrectionWatchlist(root)
	if err != nil {
		return false, err
	}
	for _, correction := range corrections.Corrections {
		if strings.TrimSpace(correction.Symbol) != symbol {
			continue
		}
		// A later KILLED-FP disproof for this same retrospective lead can
		// reverse its initial classification, but only for a named build pair.
		// Legacy and other-lead corrections remain authoritative. A correction
		// written by variant-miss-fix in the same pass (same lead, recent timestamp)
		// is a self-conflict, not a prior-pass interlock, so it must not block the
		// suppressor from learning.
		isSamePassSelfConflict := isBenignCodegenSamePassSelfConflict(correction, in)
		isSameLeadExactPair := correction.LeadID != "" && benignCodegenCorrectionLeadID(correction.LeadID) == benignCodegenCorrectionLeadID(in.LeadID) && in.OldBuild != "" && in.NewBuild != ""
		if correction.Kind == "benign-phantom" {
			if strings.TrimSpace(in.OldBuild) == "" || strings.TrimSpace(in.NewBuild) == "" {
				return false, fmt.Errorf("symbol %q has a benign-phantom correction; exact old and new builds required", symbol)
			}
			continue
		}
		if !isSamePassSelfConflict && !isSameLeadExactPair {
			return false, fmt.Errorf("symbol %q carries a classifier correction: a prior retrospective proved it was NOT benign codegen; refusing to suppress it again", symbol)
		}
	}
	wl, err := loadBenignCodegenWatchlist(root)
	if err != nil {
		return false, err
	}
	disasmGlob := strings.TrimSpace(in.DisasmGlob)
	for _, p := range wl.Patterns {
		if strings.EqualFold(strings.TrimSpace(p.SymbolGlob), symbol) && strings.EqualFold(strings.TrimSpace(p.DisasmGlob), disasmGlob) && p.OldBuild == strings.TrimSpace(in.OldBuild) && p.NewBuild == strings.TrimSpace(in.NewBuild) {
			return false, nil
		}
	}
	addedBy := strings.TrimSpace(in.AddedBy)
	if addedBy == "" {
		addedBy = "appleworm-killed-fp"
	}
	why := strings.TrimSpace(in.Why)
	if why == "" {
		why = "hunter-disproved compiler-codegen phantom"
	}
	name := "killed-fp:" + symbol
	if lead := safeLeadArg(in.LeadID); lead != "" {
		name = "killed-fp:" + lead + ":" + symbol
	}
	wl.Patterns = append(wl.Patterns, BenignCodegenEntry{
		Name:       name,
		SymbolGlob: symbol,
		DisasmGlob: disasmGlob,
		OldBuild:   strings.TrimSpace(in.OldBuild),
		NewBuild:   strings.TrimSpace(in.NewBuild),
		Why:        why,
		AddedBy:    addedBy,
		AddedUnix:  time.Now().Unix(),
	})
	if err := saveBenignCodegenWatchlist(root, wl); err != nil {
		return false, err
	}
	return true, nil
}

// BenignCodegenWatchlistMatch reports whether a symbol/disasm pair matches a
// known benign-codegen pattern in the watchlist. Glob matching is intentionally
// simple: symbol_glob is matched case-insensitively; disasm_glob is matched
// case-insensitively against the whole disassembly text.
func BenignCodegenWatchlistMatch(symbol, disasm string, builds ...string) bool {
	wl, err := loadBenignCodegenWatchlist(missFixDataRoot())
	if err != nil {
		return false
	}
	for _, p := range wl.Patterns {
		if p.OldBuild != "" || p.NewBuild != "" {
			if len(builds) != 2 || p.OldBuild != variantBuildLabel(builds[0]) || p.NewBuild != variantBuildLabel(builds[1]) {
				continue
			}
		}
		if p.SymbolGlob != "" && !globMatch(strings.ToLower(symbol), strings.ToLower(p.SymbolGlob)) {
			continue
		}
		if p.DisasmGlob != "" && !globMatch(strings.ToLower(disasm), strings.ToLower(p.DisasmGlob)) {
			continue
		}
		if p.SymbolGlob == "" && p.DisasmGlob == "" {
			continue
		}
		return true
	}
	return false
}

func variantBuildLabel(label string) string {
	label = strings.TrimSpace(label)
	if strings.HasSuffix(label, ")") {
		if start := strings.LastIndex(label, "("); start >= 0 {
			return strings.TrimSpace(label[start+1 : len(label)-1])
		}
	}
	return label
}

// SemanticFalsePositiveWatchlistMatch reports whether a changed-function
// hypothesis was already falsified by exact source/disassembly evidence in a
// prior miss retrospective. Matching is exact on the lead id OR on the mangled
// symbol, and never globbed: a re-diff mints a fresh ipswxd-* lead id (and an
// apple-CVE row mints a whole different key namespace) for the same leaf, so
// lead-id-only matching never bites the case this ledger exists for, while an
// exact symbol leaves every neighbouring function on the same image untouched.
// Callers DEMOTE on a match instead of dropping the row, so a later build that
// really does patch the same symbol stays visible with the prior disproof
// attached rather than being silently deleted.
func SemanticFalsePositiveWatchlistMatch(leadID, symbol string) (*SemanticFalsePositiveEntry, bool) {
	wantLead := safeLeadArg(leadID)
	wantSymbol := strings.TrimSpace(symbol)
	if wantLead == "" && wantSymbol == "" {
		return nil, false
	}
	for _, root := range missFixReadRoots() {
		wl, err := loadSemanticFalsePositiveWatchlist(root)
		if err != nil {
			continue
		}
		for i := range wl.Patterns {
			if wantLead != "" && safeLeadArg(wl.Patterns[i].LeadID) == wantLead {
				return &wl.Patterns[i], true
			}
			if wantSymbol != "" && strings.TrimSpace(wl.Patterns[i].Symbol) == wantSymbol {
				return &wl.Patterns[i], true
			}
		}
	}
	return nil, false
}

// GuardPatternWatchlistMatch returns the first guard-pattern entry whose
// signature glob matches the given site signature.
func GuardPatternWatchlistMatch(signature string) (*GuardPatternEntry, bool) {
	wl, err := loadGuardPatternWatchlist(missFixDataRoot())
	if err != nil {
		return nil, false
	}
	for i := range wl.Patterns {
		if globMatch(signature, wl.Patterns[i].SignatureGlob) {
			return &wl.Patterns[i], true
		}
	}
	return nil, false
}

// globMatch reports whether s matches glob. It supports '*' (any non-empty
// substring) and '?' (any single rune). The empty glob only matches the empty
// string; a lone '*' does not match the empty string so empty signatures do not
// accidentally match wildcard guard patterns.
func globMatch(s, glob string) bool {
	if glob == "" {
		return s == ""
	}
	// Fast path for exact and prefix/suffix star matches.
	if glob == "*" {
		return s != ""
	}
	if strings.Contains(glob, "*") || strings.Contains(glob, "?") {
		return globMatchRec([]rune(s), []rune(glob))
	}
	return s == glob
}

func globMatchRec(s, g []rune) bool {
	for len(g) > 0 {
		switch g[0] {
		case '*':
			g = g[1:]
			if len(g) == 0 {
				return true
			}
			for i := 0; i <= len(s); i++ {
				if globMatchRec(s[i:], g) {
					return true
				}
			}
			return false
		case '?':
			if len(s) == 0 {
				return false
			}
			s, g = s[1:], g[1:]
		default:
			if len(s) == 0 || s[0] != g[0] {
				return false
			}
			s, g = s[1:], g[1:]
		}
	}
	return len(s) == 0
}

func hasMissFixValue(entries []MissFixEntry, value string) bool {
	value = strings.TrimSpace(value)
	for _, e := range entries {
		if strings.EqualFold(strings.TrimSpace(e.Value), value) {
			return true
		}
	}
	return false
}

func hasSurfaceBinaryValue(entries []SurfaceBinaryEntry, value string) bool {
	value = normalizeSurfaceBinaryPath(value)
	for _, e := range entries {
		if normalizeSurfaceBinaryPath(e.Value) == value {
			return true
		}
	}
	return false
}

func normalizeSurfaceBinaryPath(value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return ""
	}
	return strings.ToLower(filepath.Clean("/" + strings.TrimPrefix(value, "/")))
}

func hasGuardPattern(entries []GuardPatternEntry, pattern, signatureGlob string) bool {
	pattern = strings.TrimSpace(pattern)
	signatureGlob = strings.TrimSpace(signatureGlob)
	for _, e := range entries {
		if strings.EqualFold(strings.TrimSpace(e.Pattern), pattern) &&
			strings.EqualFold(strings.TrimSpace(e.SignatureGlob), signatureGlob) {
			return true
		}
	}
	return false
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" && strings.TrimSpace(v) != "-" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func imageToKeyword(image string) string {
	base := strings.ToLower(filepath.Base(image))
	base = strings.TrimSuffix(base, filepath.Ext(base))
	base = strings.TrimPrefix(base, "lib")
	return base
}

func safeLeadArg(id string) string {
	id = strings.TrimSpace(id)
	id = strings.ReplaceAll(id, "\n", " ")
	id = strings.ReplaceAll(id, "\r", " ")
	return id
}
