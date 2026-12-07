package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/hazcod/appleworm/internal/huntstrategy/learning"
	"github.com/hazcod/appleworm/internal/intelligence"
)

type appleCVEVariantMutationRecipeFile struct {
	Version int                             `json:"version,omitempty"`
	LeadKey string                          `json:"lead_key,omitempty"`
	Recipes []appleCVEVariantMutationRecipe `json:"recipes,omitempty"`
}

type appleCVEVariantMutationRecipe struct {
	LeadKey              string                          `json:"lead_key,omitempty"`
	MutationID           string                          `json:"mutation_id"`
	SourceArtifact       string                          `json:"source_artifact,omitempty"`
	SourceArtifactSHA256 string                          `json:"source_artifact_sha256,omitempty"`
	MutationRationale    string                          `json:"mutation_rationale,omitempty"`
	Boundary             string                          `json:"boundary,omitempty"`
	Target               string                          `json:"target,omitempty"`
	Input                string                          `json:"input,omitempty"`
	CheapFilter          string                          `json:"cheap_filter,omitempty"`
	ExpectedArtifact     string                          `json:"expected_artifact,omitempty"`
	StopRule             string                          `json:"stop_rule,omitempty"`
	OutputArtifact       string                          `json:"output_artifact,omitempty"`
	ExpectedMarkers      []string                        `json:"expected_markers,omitempty"`
	VerifyVM             appleCVEVariantMutationVerifyVM `json:"verify_vm"`
	DerivedSourcePath    string                          `json:"-"`
	DerivedBinaryPath    string                          `json:"-"`
	DerivedSourceBody    string                          `json:"-"`
}

type appleCVEVariantMutationVerifyVM struct {
	MemBin         string `json:"mem_bin,omitempty"`
	POC            string `json:"poc,omitempty"`
	Build          string `json:"build,omitempty"`
	Run            string `json:"run,omitempty"`
	Control        string `json:"control,omitempty"`
	Base           string `json:"base,omitempty"`
	SIPOn          *bool  `json:"sip_on,omitempty"`
	SIPOff         bool   `json:"sip_off,omitempty"`
	Profile        string `json:"profile,omitempty"`
	ExpectFn       string `json:"expect_fn,omitempty"`
	TimeoutSeconds int    `json:"timeout_seconds,omitempty"`
	BootSeconds    int    `json:"boot_seconds,omitempty"`
}

type appleCVEVariantMutationRunResult struct {
	Artifact string
	Status   string
}

type appleCVEVariantMutationCommandResult struct {
	Stdout   []byte
	Stderr   []byte
	ExitCode int
	TimedOut bool
}

var appleCVEVariantMutationCommandRunner = runAppleCVEVariantMutationCommand

var (
	appleCVEVariantMutationGoStringFlagRe    = regexp.MustCompile(`flag\.String\(\s*"([^"]+)"\s*,\s*"([^"]*)"`)
	appleCVEVariantMutationGoStringVarFlagRe = regexp.MustCompile(`flag\.StringVar\(\s*[^,]+,\s*"([^"]+)"\s*,\s*"([^"]*)"`)
	appleCVEVariantMutationGoBoolFlagRe      = regexp.MustCompile(`flag\.Bool(?:Var)?\(\s*(?:[^,]+,\s*)?"([^"]+)"`)
	appleCVEVariantMutationGoCaseValueRe     = regexp.MustCompile(`(?m)\bcase\s+"([^"]+)"\s*:`)
	appleCVEVariantMutationMarkerHintRe      = regexp.MustCompile(`\b[A-Z][A-Z0-9_]*_REQUESTED\b`)
)

const appleCVEVariantMutationMaxDerivedBaseName = 120

type appleCVEVariantMutationPoCCapability struct {
	SourcePath  string
	POCPath     string
	FlagName    string
	Default     string
	Values      []string
	HasTrigger  bool
	Profile     string
	MarkerHints []string
}

type appleCVEVariantMutationCandidate struct {
	Value             string
	MutationID        string
	SourcePath        string
	POCPath           string
	Build             string
	Run               string
	Rationale         string
	CheapFilterSuffix string
	DerivedSourcePath string
	DerivedBinaryPath string
	DerivedSourceBody string
}

const (
	appleCVEVariantMutationNoRecipeMissing   = "missing"
	appleCVEVariantMutationNoRecipeExhausted = "derived-space-exhausted"
)

func selectAppleCVEVariantMutationRecipe(intent *appleCVEVariantMutationIntent, source []byte) (appleCVEVariantMutationRecipe, string, bool, string, error) {
	records := feedbackRecordsForYieldNext(0)
	return selectAppleCVEVariantMutationRecipeWithRecords(intent, source, records)
}

func selectAppleCVEVariantMutationRecipeWithRecords(intent *appleCVEVariantMutationIntent, source []byte, records []learning.FeedbackRecord) (appleCVEVariantMutationRecipe, string, bool, string, error) {
	paths := appleCVEVariantMutationRecipeCandidatePaths(intent)
	sourceSHA := sha256HexBytes(source)
	for _, path := range paths {
		recipes, err := readAppleCVEVariantMutationRecipes(path)
		if err != nil {
			return appleCVEVariantMutationRecipe{}, path, false, appleCVEVariantMutationNoRecipeMissing, err
		}
		for _, recipe := range recipes {
			if !appleCVEVariantMutationRecipeMatches(intent, recipe, sourceSHA) {
				continue
			}
			if appleCVEVariantMutationRecipeAlreadyAttempted(intent.LeadKey, recipe.MutationID, records) {
				continue
			}
			return recipe, path, true, "", nil
		}
	}
	if recipe, recipePath, ok := deriveAppleCVEVariantMutationRecipe(intent, source, records, sourceSHA); ok {
		return recipe, recipePath, true, "", nil
	}
	if appleCVEVariantMutationDerivedSpaceExhausted(intent, source, records) {
		return appleCVEVariantMutationRecipe{}, "", false, appleCVEVariantMutationNoRecipeExhausted, nil
	}
	if len(paths) > 0 {
		return appleCVEVariantMutationRecipe{}, paths[0], false, appleCVEVariantMutationNoRecipeMissing, nil
	}
	return appleCVEVariantMutationRecipe{}, "", false, appleCVEVariantMutationNoRecipeMissing, nil
}

func appleCVEVariantMutationWorkspaceRoots(intent *appleCVEVariantMutationIntent) []string {
	if intent == nil {
		return nil
	}
	seen := map[string]bool{}
	var roots []string
	addRoot := func(path string) {
		path = strings.TrimSpace(filepath.Clean(path))
		if path == "." || path == "" {
			return
		}
		if seen["root:"+path] {
			return
		}
		seen["root:"+path] = true
		roots = append(roots, path)
	}
	addRoot(filepath.Join("work", "leads", strings.TrimSpace(intent.LeadKey)))
	addRoot(filepath.Join("work", "leads", compactLeadKey(intent.LeadKey)))
	if src := strings.TrimSpace(intent.SourceArtifact); src != "" {
		dir := filepath.Dir(src)
		addRoot(filepath.Dir(dir))
		addRoot(dir)
	}
	return roots
}

func appleCVEVariantMutationRecipeCandidatePaths(intent *appleCVEVariantMutationIntent) []string {
	roots := appleCVEVariantMutationWorkspaceRoots(intent)
	names := []string{
		"mutation-recipes.json",
		"mutation-recipe.json",
		"variant-mutation-recipes.json",
		filepath.Join("evidence", "APPLEWORM-VARIANT-MUTATION-RECIPE.json"),
	}
	seen := map[string]bool{}
	var out []string
	for _, root := range roots {
		for _, name := range names {
			path := filepath.Clean(filepath.Join(root, name))
			if seen[path] {
				continue
			}
			seen[path] = true
			if info, err := os.Stat(path); err == nil && info.Mode().IsRegular() {
				out = append(out, path)
			}
		}
	}
	return out
}

func deriveAppleCVEVariantMutationRecipe(intent *appleCVEVariantMutationIntent, source []byte, records []learning.FeedbackRecord, sourceSHA string) (appleCVEVariantMutationRecipe, string, bool) {
	if intent == nil || !appleCVEFeedbackArtifactShowsTargetTriggered(intent.SourceArtifact) {
		return appleCVEVariantMutationRecipe{}, "", false
	}
	for _, cap := range appleCVEVariantMutationPoCCapabilities(intent, source) {
		for _, candidate := range appleCVEVariantMutationCandidatesForCapability(intent, cap, source) {
			if appleCVEVariantMutationCapabilityAlreadyAttempted(intent.LeadKey, candidate.MutationID, cap.FlagName, candidate.Value, cap.Default, records) {
				continue
			}
			sipOn := true
			recipe := appleCVEVariantMutationRecipe{
				LeadKey:              strings.TrimSpace(intent.LeadKey),
				MutationID:           candidate.MutationID,
				SourceArtifact:       strings.TrimSpace(intent.SourceArtifact),
				SourceArtifactSHA256: sourceSHA,
				MutationRationale:    candidate.Rationale,
				Boundary:             firstNonEmpty([]string{intent.Boundary}, "prior verified runtime boundary"),
				Target:               firstNonEmpty([]string{intent.Target}, strings.TrimSpace(intent.LeadKey)),
				Input:                fmt.Sprintf("source_artifact=%s poc=%s flag=--%s value=%s mutation_id=%s", strings.TrimSpace(intent.SourceArtifact), candidate.POCPath, cap.FlagName, candidate.Value, candidate.MutationID),
				CheapFilter:          strings.TrimSpace("TARGET_TRIGGER_SENT=true and lead-local PoC exposes an unattempted enum-like mutation flag " + candidate.CheapFilterSuffix),
				ExpectedArtifact:     "SIP-on verify-vm JSON/run output with target_trigger_sent=true or typed blocker",
				StopRule:             "package on Gate-0 crash/leak; if completed_no_crash record parsed and continue with next unattempted mutation or typed blocker",
				ExpectedMarkers:      cap.MarkerHints,
				VerifyVM: appleCVEVariantMutationVerifyVM{
					POC:            candidate.POCPath,
					Build:          firstNonEmpty([]string{candidate.Build}, "chmod +x {{POC}}"),
					Run:            candidate.Run,
					SIPOn:          &sipOn,
					Profile:        cap.Profile,
					TimeoutSeconds: 150,
					BootSeconds:    180,
				},
				DerivedSourcePath: candidate.DerivedSourcePath,
				DerivedBinaryPath: candidate.DerivedBinaryPath,
				DerivedSourceBody: candidate.DerivedSourceBody,
			}
			return recipe, "derived:" + candidate.SourcePath + ":--" + cap.FlagName, true
		}
	}
	return appleCVEVariantMutationRecipe{}, "", false
}

func appleCVEVariantMutationDerivedSpaceExhausted(intent *appleCVEVariantMutationIntent, source []byte, records []learning.FeedbackRecord) bool {
	if intent == nil || !appleCVEFeedbackArtifactShowsTargetTriggered(intent.SourceArtifact) {
		return false
	}
	total := 0
	for _, cap := range appleCVEVariantMutationPoCCapabilities(intent, source) {
		for _, candidate := range appleCVEVariantMutationCandidatesForCapability(intent, cap, source) {
			total++
			if !appleCVEVariantMutationCapabilityAlreadyAttempted(intent.LeadKey, candidate.MutationID, cap.FlagName, candidate.Value, cap.Default, records) {
				return false
			}
		}
	}
	return total > 0
}

func appleCVEVariantMutationPoCCapabilities(intent *appleCVEVariantMutationIntent, source []byte) []appleCVEVariantMutationPoCCapability {
	var caps []appleCVEVariantMutationPoCCapability
	for _, root := range appleCVEVariantMutationWorkspaceRoots(intent) {
		pocRoot := filepath.Join(root, "poc")
		info, err := os.Stat(pocRoot)
		if err != nil || !info.IsDir() {
			continue
		}
		_ = filepath.WalkDir(pocRoot, func(path string, entry os.DirEntry, walkErr error) error {
			if walkErr != nil {
				return nil
			}
			if entry.IsDir() {
				switch entry.Name() {
				case ".git", "__pycache__", "node_modules":
					return filepath.SkipDir
				}
				if entry.Name() == ".appleworm-derived" && appleCVEVariantMutationGeneratedSourceDepth(path) > 1 {
					return filepath.SkipDir
				}
				if rel, err := filepath.Rel(pocRoot, path); err == nil && strings.Count(rel, string(os.PathSeparator)) > 4 {
					return filepath.SkipDir
				}
				return nil
			}
			if !appleCVEVariantMutationSourceCandidate(path) {
				return nil
			}
			if appleCVEVariantMutationGeneratedSourceDepth(path) > 1 {
				return nil
			}
			info, err := entry.Info()
			if err != nil || info.Size() <= 0 || info.Size() > 512*1024 {
				return nil
			}
			raw, err := os.ReadFile(path)
			if err != nil {
				return nil
			}
			pocPath, ok := appleCVEVariantMutationExecutableForSource(path)
			if !ok {
				return nil
			}
			caps = append(caps, appleCVEVariantMutationCapabilitiesFromSource(path, pocPath, string(raw), string(source))...)
			return nil
		})
	}
	sort.SliceStable(caps, func(i, j int) bool {
		iDepth := appleCVEVariantMutationGeneratedSourceDepth(caps[i].SourcePath)
		jDepth := appleCVEVariantMutationGeneratedSourceDepth(caps[j].SourcePath)
		if iDepth != jDepth {
			return iDepth < jDepth
		}
		if caps[i].SourcePath != caps[j].SourcePath {
			return caps[i].SourcePath < caps[j].SourcePath
		}
		return caps[i].FlagName < caps[j].FlagName
	})
	return caps
}

func appleCVEVariantMutationGeneratedSourceDepth(path string) int {
	depth := 0
	for _, part := range strings.Split(filepath.Clean(path), string(os.PathSeparator)) {
		if part == ".appleworm-derived" {
			depth++
		}
	}
	return depth
}

func appleCVEVariantMutationSourceCandidate(path string) bool {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".go", ".py", ".sh", ".zsh", ".m", ".c", ".cc", ".cpp", ".swift":
		return true
	default:
		return false
	}
}

func appleCVEVariantMutationExecutableForSource(path string) (string, bool) {
	ext := strings.ToLower(filepath.Ext(path))
	switch ext {
	case ".go", ".m", ".c", ".cc", ".cpp", ".swift":
		candidate := strings.TrimSuffix(path, filepath.Ext(path))
		if info, err := os.Stat(candidate); err == nil && info.Mode().IsRegular() {
			return candidate, true
		}
		return "", false
	case ".py", ".sh", ".zsh":
		if info, err := os.Stat(path); err == nil && info.Mode().IsRegular() {
			return path, true
		}
	}
	return "", false
}

func appleCVEVariantMutationCapabilitiesFromSource(sourcePath, pocPath, body, sourceArtifact string) []appleCVEVariantMutationPoCCapability {
	defaults := map[string]string{}
	for _, match := range appleCVEVariantMutationGoStringFlagRe.FindAllStringSubmatch(body, -1) {
		if len(match) == 3 {
			defaults[strings.TrimSpace(match[1])] = strings.TrimSpace(match[2])
		}
	}
	for _, match := range appleCVEVariantMutationGoStringVarFlagRe.FindAllStringSubmatch(body, -1) {
		if len(match) == 3 {
			defaults[strings.TrimSpace(match[1])] = strings.TrimSpace(match[2])
		}
	}
	boolFlags := map[string]bool{}
	for _, match := range appleCVEVariantMutationGoBoolFlagRe.FindAllStringSubmatch(body, -1) {
		if len(match) == 2 {
			boolFlags[strings.TrimSpace(match[1])] = true
		}
	}
	caseValues := appleCVEVariantMutationCaseValues(body)
	var caps []appleCVEVariantMutationPoCCapability
	for flagName, defaultValue := range defaults {
		if !appleCVEVariantMutationLikelyEnumFlag(flagName) {
			continue
		}
		values := append([]string{}, caseValues...)
		values = append(values, defaultValue)
		values = appleCVEVariantMutationOrderedValues(values, defaultValue)
		if len(values) == 0 {
			continue
		}
		caps = append(caps, appleCVEVariantMutationPoCCapability{
			SourcePath:  sourcePath,
			POCPath:     pocPath,
			FlagName:    flagName,
			Default:     defaultValue,
			Values:      values,
			HasTrigger:  boolFlags["trigger"],
			Profile:     appleCVEVariantMutationDerivedProfile(body, sourceArtifact),
			MarkerHints: appleCVEVariantMutationMarkerHints(body, sourceArtifact),
		})
	}
	return caps
}

func appleCVEVariantMutationCaseValues(body string) []string {
	var values []string
	for _, match := range appleCVEVariantMutationGoCaseValueRe.FindAllStringSubmatch(body, -1) {
		if len(match) == 2 && appleCVEVariantMutationLikelyEnumValue(match[1]) {
			values = append(values, strings.TrimSpace(match[1]))
		}
	}
	return uniqueNonEmptyStrings(values)
}

func appleCVEVariantMutationOrderedValues(values []string, defaultValue string) []string {
	defaultValue = strings.TrimSpace(defaultValue)
	var nonDefault []string
	for _, value := range uniqueNonEmptyStrings(values) {
		if !appleCVEVariantMutationLikelyEnumValue(value) {
			continue
		}
		if defaultValue != "" && value == defaultValue {
			continue
		}
		nonDefault = append(nonDefault, value)
	}
	if appleCVEVariantMutationLikelyEnumValue(defaultValue) {
		nonDefault = append(nonDefault, defaultValue)
	}
	return uniqueNonEmptyStrings(nonDefault)
}

func appleCVEVariantMutationLikelyEnumFlag(name string) bool {
	name = strings.ToLower(strings.TrimSpace(name))
	if name == "" {
		return false
	}
	for _, token := range []string{"variant", "mutation", "shape", "case", "mode"} {
		if strings.Contains(name, token) {
			return true
		}
	}
	return false
}

func appleCVEVariantMutationLikelyEnumValue(value string) bool {
	value = strings.TrimSpace(value)
	if value == "" || len(value) > 80 || strings.ContainsAny(value, " \t\n/\\") {
		return false
	}
	switch strings.ToLower(value) {
	case "true", "false", "yes", "no", "none", "default":
		return false
	}
	for _, r := range value {
		if r == '-' || r == '_' || (r >= '0' && r <= '9') {
			return true
		}
	}
	return false
}

func appleCVEVariantMutationDerivedProfile(body, sourceArtifact string) string {
	hay := strings.ToLower(body + "\n" + sourceArtifact)
	for _, token := range []string{"net.listen", `"listen"`, "127.0.0.1", "localhost", "tcp", "udp"} {
		if strings.Contains(hay, token) {
			return "network-victim"
		}
	}
	return ""
}

func appleCVEVariantMutationMarkerHints(body, sourceArtifact string) []string {
	hay := body + "\n" + sourceArtifact
	var markers []string
	for _, match := range appleCVEVariantMutationMarkerHintRe.FindAllString(hay, -1) {
		if strings.TrimSpace(match) != "" {
			markers = append(markers, match)
		}
	}
	return uniqueNonEmptyStrings(markers)
}

func appleCVEVariantMutationDerivedRunCommand(cap appleCVEVariantMutationPoCCapability, value string) string {
	parts := []string{"{{POC}}"}
	if cap.HasTrigger {
		parts = append(parts, "--trigger")
	}
	parts = append(parts, "--"+strings.TrimSpace(cap.FlagName), shellQuote(strings.TrimSpace(value)))
	return strings.Join(parts, " ")
}

func appleCVEVariantMutationCandidatesForCapability(intent *appleCVEVariantMutationIntent, cap appleCVEVariantMutationPoCCapability, source []byte) []appleCVEVariantMutationCandidate {
	var candidates []appleCVEVariantMutationCandidate
	for _, value := range cap.Values {
		mutationID := safeArtifactToken("derived-" + cap.FlagName + "-" + value)
		candidates = append(candidates, appleCVEVariantMutationCandidate{
			Value:      value,
			MutationID: mutationID,
			SourcePath: cap.SourcePath,
			POCPath:    cap.POCPath,
			Build:      "chmod +x {{POC}}",
			Run:        appleCVEVariantMutationDerivedRunCommand(cap, value),
			Rationale:  fmt.Sprintf("derived from lead-local PoC %s enum flag --%s=%s after TARGET_TRIGGER_SENT=true", cap.SourcePath, cap.FlagName, value),
		})
	}
	for _, candidate := range appleCVEVariantMutationGeneratedGoCandidates(intent, cap, source) {
		candidates = append(candidates, candidate)
	}
	return candidates
}

func appleCVEVariantMutationGeneratedGoCandidates(intent *appleCVEVariantMutationIntent, cap appleCVEVariantMutationPoCCapability, source []byte) []appleCVEVariantMutationCandidate {
	if intent == nil || strings.ToLower(filepath.Ext(cap.SourcePath)) != ".go" {
		return nil
	}
	raw, err := os.ReadFile(cap.SourcePath)
	if err != nil {
		return nil
	}
	body := string(raw)
	corpus := appleCVEVariantMutationEvidenceCorpus(intent, source)
	var candidates []appleCVEVariantMutationCandidate
	for _, derived := range appleCVEVariantMutationGoSIDListDerivedCases(body, corpus) {
		sourcePath, binPath := appleCVEVariantMutationDerivedGoPaths(cap.SourcePath, derived.Value)
		candidate := appleCVEVariantMutationCandidate{
			Value:             derived.Value,
			MutationID:        safeArtifactToken("derived-" + cap.FlagName + "-" + derived.Value),
			SourcePath:        sourcePath,
			POCPath:           binPath,
			Build:             "chmod +x {{POC}}",
			Run:               appleCVEVariantMutationDerivedRunCommand(cap, derived.Value),
			Rationale:         fmt.Sprintf("derived by extending lead-local Go PoC %s with evidence-backed mutation axes: %s", cap.SourcePath, derived.Rationale),
			CheapFilterSuffix: "and evidence/source names count/bytecount/subauthority axes for a generated Go variant",
			DerivedSourcePath: sourcePath,
			DerivedBinaryPath: binPath,
			DerivedSourceBody: derived.Body,
		}
		candidates = append(candidates, candidate)
	}
	for _, derived := range appleCVEVariantMutationGoLiteralAxisDerivedCases(body, corpus) {
		sourcePath, binPath := appleCVEVariantMutationDerivedGoPaths(cap.SourcePath, derived.Value)
		candidate := appleCVEVariantMutationCandidate{
			Value:             derived.Value,
			MutationID:        safeArtifactToken("derived-" + cap.FlagName + "-" + derived.Value),
			SourcePath:        sourcePath,
			POCPath:           binPath,
			Build:             "chmod +x {{POC}}",
			Run:               appleCVEVariantMutationDerivedRunCommand(cap, derived.Value),
			Rationale:         fmt.Sprintf("derived by mutating a numeric packet-shape axis in lead-local Go PoC %s: %s", cap.SourcePath, derived.Rationale),
			CheapFilterSuffix: "and evidence/source names a parser-shape numeric axis for a generated Go variant",
			DerivedSourcePath: sourcePath,
			DerivedBinaryPath: binPath,
			DerivedSourceBody: derived.Body,
		}
		candidates = append(candidates, candidate)
	}
	return candidates
}

type appleCVEVariantMutationGeneratedGoCase struct {
	Value     string
	Rationale string
	Body      string
}

func appleCVEVariantMutationGoSIDListDerivedCases(body, corpus string) []appleCVEVariantMutationGeneratedGoCase {
	hay := strings.ToLower(body + "\n" + corpus)
	if !strings.Contains(body, "func sid(") ||
		!strings.Contains(body, "put32(&b") ||
		!strings.Contains(hay, "subauth") ||
		!(strings.Contains(hay, "numberofsids") || strings.Contains(hay, "sidlistbytecount") || strings.Contains(hay, "sid-list byte") || strings.Contains(hay, "sid list byte")) {
		return nil
	}
	shapes := []struct {
		value      string
		rationale  string
		count      int
		byteCount  int
		prefixTail string
	}{
		{
			value:     "unixpair-oversized-count-tail",
			rationale: "two complete Unix-domain SIDs followed by a truncated SID header; oversized NumberOfSids keeps the parser iterating after valid user/group entries",
			count:     64,
			byteCount: 40,
			prefixTail: "\tb = append(b, sid(22, 1, 501)...)\n" +
				"\tb = append(b, sid(22, 2, 20)...)\n" +
				"\tb = append(b, []byte{1, 4, 0, 0, 0, 0, 0, 5}...)\n",
		},
		{
			value:     "unixpair-oversized-count-bytecount-tail",
			rationale: "two complete Unix-domain SIDs followed by a truncated SID header; both NumberOfSids and SidListByteCount are oversized",
			count:     64,
			byteCount: 4096,
			prefixTail: "\tb = append(b, sid(22, 1, 501)...)\n" +
				"\tb = append(b, sid(22, 2, 20)...)\n" +
				"\tb = append(b, []byte{1, 4, 0, 0, 0, 0, 0, 5}...)\n",
		},
	}
	var out []appleCVEVariantMutationGeneratedGoCase
	for _, shape := range shapes {
		if strings.Contains(body, `"`+shape.value+`"`) {
			continue
		}
		next, ok := appleCVEVariantMutationInjectGoSIDListCase(body, shape.value, shape.count, shape.byteCount, shape.prefixTail)
		if !ok {
			continue
		}
		out = append(out, appleCVEVariantMutationGeneratedGoCase{
			Value:     shape.value,
			Rationale: shape.rationale,
			Body:      next,
		})
	}
	return out
}

func appleCVEVariantMutationInjectGoSIDListCase(body, value string, count, byteCount int, sidTail string) (string, bool) {
	switchIdx := strings.Index(body, "switch variant {")
	if switchIdx < 0 {
		switchIdx = strings.Index(body, "switch *variant {")
	}
	if switchIdx < 0 {
		return "", false
	}
	funcStart := strings.LastIndex(body[:switchIdx], "\nfunc ")
	if funcStart < 0 {
		if strings.HasPrefix(body[:switchIdx], "func ") {
			funcStart = 0
		} else {
			return "", false
		}
	} else {
		funcStart++
	}
	nextFuncRel := strings.Index(body[switchIdx+1:], "\nfunc ")
	funcEnd := len(body)
	if nextFuncRel >= 0 {
		funcEnd = switchIdx + 1 + nextFuncRel
	}
	fn := body[funcStart:funcEnd]
	defaultRel := strings.Index(fn, "\n\tdefault:")
	if defaultRel < 0 {
		defaultRel = strings.Index(fn, "\n    default:")
	}
	if defaultRel < 0 {
		return "", false
	}
	caseBlock := fmt.Sprintf("\n\tcase %q:\n\t\tput32(&b, %d)\n\t\tput32(&b, %d)", value, count, byteCount)
	body = body[:funcStart+defaultRel] + caseBlock + body[funcStart+defaultRel:]
	funcEnd += len(caseBlock)
	fn = body[funcStart:funcEnd]
	pad := "\n\tput32(&b, 0)\n"
	padRel := strings.Index(fn, pad)
	if padRel < 0 {
		return "", false
	}
	insert := fmt.Sprintf("\tif variant == %q {\n%s\treturn b\n\t}\n", value, sidTail)
	insertAt := funcStart + padRel + len(pad)
	body = body[:insertAt] + insert + body[insertAt:]
	return body, true
}

type appleCVEVariantMutationGoCaseBlock struct {
	Value string
	Start int
	End   int
	Text  string
}

var (
	appleCVEVariantMutationGoPutNumericRe = regexp.MustCompile(`put(8|16|32|64)\(\s*&b\s*,\s*([0-9]+)\s*\)`)
	appleCVEVariantMutationGoCaseRe       = regexp.MustCompile(`(?m)(^[\t ]*case\s+"([^"]+)"\s*:\s*)`)
)

func appleCVEVariantMutationGoLiteralAxisDerivedCases(body, corpus string) []appleCVEVariantMutationGeneratedGoCase {
	if !appleCVEVariantMutationCorpusNamesNumericAxis(corpus) {
		return nil
	}
	_, fnStart, fnEnd, ok := appleCVEVariantMutationSwitchFunctionBounds(body)
	if !ok {
		return nil
	}
	cases := appleCVEVariantMutationGoCaseBlocks(body, fnStart, fnEnd)
	var out []appleCVEVariantMutationGeneratedGoCase
	for _, block := range cases {
		if strings.Contains(block.Value, "-literal-axis-") {
			continue
		}
		matches := appleCVEVariantMutationGoPutNumericRe.FindAllStringSubmatchIndex(block.Text, -1)
		for ordinal, match := range matches {
			if len(match) < 6 {
				continue
			}
			widthText := block.Text[match[2]:match[3]]
			valueText := block.Text[match[4]:match[5]]
			value, err := strconv.ParseUint(valueText, 10, 64)
			if err != nil {
				continue
			}
			for _, mutation := range appleCVEVariantMutationNumericAxisValues(widthText, value) {
				nextValue := fmt.Sprintf("%s-literal-axis-%d-%s", block.Value, ordinal, mutation.Name)
				if strings.Contains(body, `"`+nextValue+`"`) {
					continue
				}
				nextBody, ok := appleCVEVariantMutationInjectGoLiteralAxisCase(body, block.Value, nextValue, ordinal, mutation.Value)
				if !ok {
					continue
				}
				out = append(out, appleCVEVariantMutationGeneratedGoCase{
					Value:     nextValue,
					Rationale: fmt.Sprintf("cloned case %q and changed numeric write #%d from %d to %d", block.Value, ordinal, value, mutation.Value),
					Body:      nextBody,
				})
				if len(out) >= 4 {
					return out
				}
			}
		}
	}
	return out
}

func appleCVEVariantMutationCorpusNamesNumericAxis(corpus string) bool {
	low := strings.ToLower(corpus)
	return containsAny(low,
		"count", "bytecount", "byte count", "length", "len=", "size",
		"index", "offset", "subauthority", "subauth", "numberof")
}

type appleCVEVariantMutationNumericAxisValue struct {
	Name  string
	Value uint64
}

func appleCVEVariantMutationNumericAxisValues(widthText string, value uint64) []appleCVEVariantMutationNumericAxisValue {
	width, _ := strconv.Atoi(widthText)
	max := uint64(0xffffffff)
	switch width {
	case 8:
		max = 0xff
	case 16:
		max = 0xffff
	case 64:
		max = 0xffffffffffffffff
	}
	var out []appleCVEVariantMutationNumericAxisValue
	add := func(name string, v uint64) {
		if v == value || v > max {
			return
		}
		for _, existing := range out {
			if existing.Value == v {
				return
			}
		}
		out = append(out, appleCVEVariantMutationNumericAxisValue{Name: name, Value: v})
	}
	if value < max {
		add("plus1", value+1)
	}
	if value > 0 {
		add("minus1", value-1)
		add("zero", 0)
	}
	if value > 0 && value <= max/2 {
		add("double", value*2)
	}
	if max <= 0xffff {
		add("max", max)
	}
	return out
}

func appleCVEVariantMutationSwitchFunctionBounds(body string) (switchIdx, funcStart, funcEnd int, ok bool) {
	switchIdx = strings.Index(body, "switch variant {")
	if switchIdx < 0 {
		switchIdx = strings.Index(body, "switch *variant {")
	}
	if switchIdx < 0 {
		return 0, 0, 0, false
	}
	funcStart = strings.LastIndex(body[:switchIdx], "\nfunc ")
	if funcStart < 0 {
		if strings.HasPrefix(body[:switchIdx], "func ") {
			funcStart = 0
		} else {
			return 0, 0, 0, false
		}
	} else {
		funcStart++
	}
	nextFuncRel := strings.Index(body[switchIdx+1:], "\nfunc ")
	funcEnd = len(body)
	if nextFuncRel >= 0 {
		funcEnd = switchIdx + 1 + nextFuncRel
	}
	return switchIdx, funcStart, funcEnd, true
}

func appleCVEVariantMutationGoCaseBlocks(body string, fnStart, fnEnd int) []appleCVEVariantMutationGoCaseBlock {
	fn := body[fnStart:fnEnd]
	matches := appleCVEVariantMutationGoCaseRe.FindAllStringSubmatchIndex(fn, -1)
	var out []appleCVEVariantMutationGoCaseBlock
	for i, match := range matches {
		if len(match) < 6 {
			continue
		}
		start := fnStart + match[0]
		end := fnEnd
		if i+1 < len(matches) {
			end = fnStart + matches[i+1][0]
		} else if defaultRel := strings.Index(fn[match[1]:], "\n\tdefault:"); defaultRel >= 0 {
			end = fnStart + match[1] + defaultRel
		} else if defaultRel := strings.Index(fn[match[1]:], "\n    default:"); defaultRel >= 0 {
			end = fnStart + match[1] + defaultRel
		}
		value := fn[match[4]:match[5]]
		out = append(out, appleCVEVariantMutationGoCaseBlock{
			Value: value,
			Start: start,
			End:   end,
			Text:  body[start:end],
		})
	}
	return out
}

func appleCVEVariantMutationInjectGoLiteralAxisCase(body, baseValue, nextValue string, numericOrdinal int, newNumber uint64) (string, bool) {
	_, fnStart, fnEnd, ok := appleCVEVariantMutationSwitchFunctionBounds(body)
	if !ok {
		return "", false
	}
	var base *appleCVEVariantMutationGoCaseBlock
	for _, block := range appleCVEVariantMutationGoCaseBlocks(body, fnStart, fnEnd) {
		if block.Value == baseValue {
			blockCopy := block
			base = &blockCopy
			break
		}
	}
	if base == nil {
		return "", false
	}
	clone := strings.Replace(base.Text, `case "`+baseValue+`":`, `case "`+nextValue+`":`, 1)
	numericIdx := appleCVEVariantMutationGoPutNumericRe.FindAllStringSubmatchIndex(clone, -1)
	if numericOrdinal < 0 || numericOrdinal >= len(numericIdx) {
		return "", false
	}
	match := numericIdx[numericOrdinal]
	if len(match) < 6 {
		return "", false
	}
	clone = clone[:match[4]] + strconv.FormatUint(newNumber, 10) + clone[match[5]:]
	defaultAt := appleCVEVariantMutationDefaultInsertIndex(body, fnStart, fnEnd)
	if defaultAt < 0 {
		return "", false
	}
	if !strings.HasSuffix(clone, "\n") {
		clone += "\n"
	}
	next := body[:defaultAt] + clone + body[defaultAt:]
	if clonedIf, ok := appleCVEVariantMutationCloneVariantIfBlock(next, baseValue, nextValue); ok {
		next = clonedIf
	}
	return next, true
}

func appleCVEVariantMutationDefaultInsertIndex(body string, fnStart, fnEnd int) int {
	fn := body[fnStart:fnEnd]
	if rel := strings.Index(fn, "\n\tdefault:"); rel >= 0 {
		return fnStart + rel + 1
	}
	if rel := strings.Index(fn, "\n    default:"); rel >= 0 {
		return fnStart + rel + 1
	}
	return -1
}

func appleCVEVariantMutationCloneVariantIfBlock(body, baseValue, nextValue string) (string, bool) {
	for _, needle := range []string{
		`if variant == "` + baseValue + `" {`,
		`if *variant == "` + baseValue + `" {`,
	} {
		start := strings.Index(body, needle)
		if start < 0 {
			continue
		}
		open := strings.Index(body[start:], "{")
		if open < 0 {
			return "", false
		}
		open += start
		end, ok := appleCVEVariantMutationMatchingBrace(body, open)
		if !ok {
			return "", false
		}
		block := body[start : end+1]
		block = strings.ReplaceAll(block, `"`+baseValue+`"`, `"`+nextValue+`"`)
		if !strings.HasSuffix(block, "\n") {
			block += "\n"
		}
		insertAt := end + 1
		return body[:insertAt] + "\n" + block + body[insertAt:], true
	}
	return body, true
}

func appleCVEVariantMutationMatchingBrace(body string, open int) (int, bool) {
	if open < 0 || open >= len(body) || body[open] != '{' {
		return 0, false
	}
	depth := 0
	inString := false
	escaped := false
	for i := open; i < len(body); i++ {
		ch := body[i]
		if inString {
			if escaped {
				escaped = false
				continue
			}
			if ch == '\\' {
				escaped = true
				continue
			}
			if ch == '"' {
				inString = false
			}
			continue
		}
		if ch == '"' {
			inString = true
			continue
		}
		switch ch {
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return i, true
			}
		}
	}
	return 0, false
}

func appleCVEVariantMutationDerivedGoPaths(sourcePath, value string) (string, string) {
	dir := filepath.Dir(sourcePath)
	if filepath.Base(dir) != ".appleworm-derived" {
		dir = filepath.Join(dir, ".appleworm-derived")
	}
	name := appleCVEVariantMutationBoundedDerivedName(sourcePath, value)
	return filepath.Join(dir, name+".go"), filepath.Join(dir, name)
}

func appleCVEVariantMutationBoundedDerivedName(sourcePath, value string) string {
	sourceStem := safeArtifactToken(strings.TrimSuffix(filepath.Base(sourcePath), filepath.Ext(sourcePath)))
	valueToken := safeArtifactToken(value)
	raw := safeArtifactToken(sourceStem + "-" + valueToken)
	if len(raw) <= appleCVEVariantMutationMaxDerivedBaseName {
		return raw
	}
	sum := sha256HexBytes([]byte(raw))[:12]
	valueToken = appleCVEVariantMutationTokenPrefix(valueToken, 48)
	suffix := "-" + valueToken + "-" + sum
	prefixBudget := appleCVEVariantMutationMaxDerivedBaseName - len(suffix)
	if prefixBudget < 24 {
		valueBudget := appleCVEVariantMutationMaxDerivedBaseName - 24 - len(sum) - 2
		if valueBudget < 12 {
			valueBudget = 12
		}
		valueToken = appleCVEVariantMutationTokenPrefix(valueToken, valueBudget)
		suffix = "-" + valueToken + "-" + sum
		prefixBudget = appleCVEVariantMutationMaxDerivedBaseName - len(suffix)
	}
	prefix := appleCVEVariantMutationTokenPrefix(sourceStem, prefixBudget)
	if prefix == "" {
		prefix = "mutation"
	}
	return strings.Trim(safeArtifactToken(prefix+suffix), "-_.")
}

func appleCVEVariantMutationTokenPrefix(token string, maxLen int) string {
	token = safeArtifactToken(token)
	if maxLen <= 0 {
		return ""
	}
	if len(token) <= maxLen {
		return token
	}
	return strings.Trim(token[:maxLen], "-_.")
}

func appleCVEVariantMutationEvidenceCorpus(intent *appleCVEVariantMutationIntent, source []byte) string {
	if intent == nil {
		return string(source)
	}
	var chunks []string
	if len(source) > 0 {
		chunks = append(chunks, string(source))
	}
	seen := map[string]bool{}
	addFile := func(path string) {
		path = strings.TrimSpace(filepath.Clean(path))
		if path == "" || seen[path] {
			return
		}
		seen[path] = true
		info, err := os.Stat(path)
		if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > 1024*1024 {
			return
		}
		switch strings.ToLower(filepath.Ext(path)) {
		case ".md", ".txt", ".log", ".json":
		default:
			return
		}
		raw, err := os.ReadFile(path)
		if err == nil {
			chunks = append(chunks, string(raw))
		}
	}
	addFile(intent.SourceArtifact)
	addFile(intent.MutationPlanArtifact)
	for _, root := range appleCVEVariantMutationWorkspaceRoots(intent) {
		addFile(filepath.Join(root, "manifest.json"))
		evidenceRoot := filepath.Join(root, "evidence")
		entries, err := os.ReadDir(evidenceRoot)
		if err != nil {
			continue
		}
		for _, entry := range entries {
			if entry.IsDir() {
				continue
			}
			addFile(filepath.Join(evidenceRoot, entry.Name()))
		}
	}
	return strings.Join(chunks, "\n")
}

func appleCVEVariantMutationCapabilityAlreadyAttempted(lead, mutationID, flagName, value, defaultValue string, records []learning.FeedbackRecord) bool {
	leadKeys := leadKeyAliasesForResourceGate(lead)
	flagName = strings.TrimSpace(flagName)
	value = strings.TrimSpace(value)
	mutationNeedle := "mutation_id=" + strings.TrimSpace(mutationID)
	for _, record := range feedbackRecordsForLeads(records, leadKeysSlice(leadKeys)...) {
		if !leadKeys[strings.TrimSpace(record.Lead)] {
			continue
		}
		text := strings.Join([]string{record.Input, record.Target, record.OracleResult, record.Artifact, record.ProgressMarker}, "\n")
		if strings.Contains(text, mutationNeedle) ||
			appleCVEVariantMutationTextHasFlagValue(text, flagName, value) {
			return true
		}
	}
	if value != "" && value == strings.TrimSpace(defaultValue) {
		return appleCVEVariantMutationDefaultLikelyAttempted(leadKeys, records)
	}
	return false
}

func appleCVEVariantMutationTextHasFlagValue(text, flagName, value string) bool {
	text = strings.TrimSpace(text)
	flagName = strings.TrimSpace(flagName)
	value = strings.TrimSpace(value)
	if text == "" || flagName == "" || value == "" {
		return false
	}
	for _, needle := range []string{
		"--" + flagName + " " + value,
		"--" + flagName + "=" + value,
		flagName + "=" + value,
		"variant=" + value,
	} {
		if strings.Contains(text, needle) {
			return true
		}
	}
	return false
}

func appleCVEVariantMutationDefaultLikelyAttempted(leadKeys map[string]bool, records []learning.FeedbackRecord) bool {
	for _, record := range records {
		if !leadKeys[strings.TrimSpace(record.Lead)] || !strings.EqualFold(strings.TrimSpace(record.Kind), "observation") {
			continue
		}
		if !strings.EqualFold(strings.TrimSpace(record.FailureClass), "none") {
			continue
		}
		if !strings.EqualFold(strings.TrimSpace(record.NextAction), "modify") {
			continue
		}
		if appleCVEFeedbackArtifactShowsTargetTriggered(record.Artifact) || strings.Contains(strings.ToLower(record.OracleResult), "target_trigger_sent=true") {
			return true
		}
	}
	return false
}

func readAppleCVEVariantMutationRecipes(path string) ([]appleCVEVariantMutationRecipe, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var file appleCVEVariantMutationRecipeFile
	if err := json.Unmarshal(raw, &file); err == nil && len(file.Recipes) > 0 {
		for i := range file.Recipes {
			if file.Recipes[i].LeadKey == "" {
				file.Recipes[i].LeadKey = file.LeadKey
			}
		}
		return file.Recipes, nil
	}
	var list []appleCVEVariantMutationRecipe
	if err := json.Unmarshal(raw, &list); err == nil && len(list) > 0 {
		return list, nil
	}
	var single appleCVEVariantMutationRecipe
	if err := json.Unmarshal(raw, &single); err != nil {
		return nil, fmt.Errorf("read variant-mutation recipe %s: %w", path, err)
	}
	return []appleCVEVariantMutationRecipe{single}, nil
}

func appleCVEVariantMutationRecipeMatches(intent *appleCVEVariantMutationIntent, recipe appleCVEVariantMutationRecipe, sourceSHA string) bool {
	if intent == nil {
		return false
	}
	if strings.TrimSpace(recipe.MutationID) == "" {
		return false
	}
	if lead := strings.TrimSpace(recipe.LeadKey); lead != "" && !strings.EqualFold(lead, strings.TrimSpace(intent.LeadKey)) {
		return false
	}
	if source := strings.TrimSpace(recipe.SourceArtifact); source != "" && filepath.Clean(source) != filepath.Clean(strings.TrimSpace(intent.SourceArtifact)) {
		return false
	}
	if want := strings.TrimSpace(recipe.SourceArtifactSHA256); want != "" && !strings.EqualFold(want, sourceSHA) {
		return false
	}
	if strings.TrimSpace(recipe.VerifyVM.Run) == "" {
		return false
	}
	if strings.TrimSpace(recipe.VerifyVM.POC) == "" && strings.TrimSpace(recipe.VerifyVM.Build) != "" {
		return false
	}
	return true
}

func appleCVEVariantMutationRecipeAlreadyAttempted(lead, mutationID string, records []learning.FeedbackRecord) bool {
	mutationID = strings.TrimSpace(mutationID)
	if mutationID == "" {
		return false
	}
	leadKeys := leadKeyAliasesForResourceGate(lead)
	needle := "mutation_id=" + mutationID
	for _, record := range feedbackRecordsForLeads(records, leadKeysSlice(leadKeys)...) {
		if !leadKeys[strings.TrimSpace(record.Lead)] {
			continue
		}
		text := strings.Join([]string{record.Input, record.Target, record.OracleResult, record.Artifact, record.ProgressMarker}, "\n")
		if strings.Contains(text, needle) {
			return true
		}
	}
	return false
}

func recordAppleCVEVariantMutationNoRecipe(intent *appleCVEVariantMutationIntent, recipePath string, source []byte, noRecipeReason string) error {
	if intent == nil {
		return errors.New("nil variant-mutation intent")
	}
	artifact := strings.TrimSpace(intent.MutationPlanArtifact)
	provenance := appleCVEVariantMutationProvenance(intent, source, "", "")
	reason := "no mutation recipe file found"
	if strings.TrimSpace(recipePath) != "" {
		reason = "no unattempted mutation recipe in " + strings.TrimSpace(recipePath)
	}
	failureClass := "format-gate"
	failureSubtype := "mutation-recipe-missing"
	nextAction := "modify"
	memoryKey := compactLeadKey(intent.LeadKey) + "-mutation-recipe-missing"
	oracleSuffix := "no new target run executed"
	if noRecipeReason == appleCVEVariantMutationNoRecipeExhausted {
		reason = "all lead-local PoC enum mutation values already attempted; add a new structure-preserving mutation recipe or refresh the PoC"
		failureSubtype = "mutation-space-exhausted"
		memoryKey = compactLeadKey(intent.LeadKey) + "-mutation-recipe-exhausted"
		oracleSuffix = "TARGET_TRIGGER_SENT=true in source artifact; no unattempted derived mutation remains"
	}
	action, err := learning.RecordFeedback(learning.FeedbackRecord{
		Kind:               "action",
		Lead:               strings.TrimSpace(intent.LeadKey),
		ActionType:         "mutation",
		Boundary:           firstNonEmpty([]string{intent.Boundary}, "prior verified runtime boundary"),
		Target:             firstNonEmpty([]string{intent.Target}, strings.TrimSpace(intent.LeadKey)),
		Input:              "source_artifact=" + strings.TrimSpace(intent.SourceArtifact),
		CheapFilter:        "source artifact has TARGET_TRIGGER_SENT=true but no bounded mutation recipe is available",
		Oracle:             "variant-mutation recipe discovery",
		ExpectedArtifact:   artifact,
		StopRule:           "record typed blocker until a workspace mutation recipe or resource delta exists",
		ProgressMarker:     artifact,
		LoopKind:           "goal",
		LoopTrigger:        "lease",
		Provenance:         provenance,
		ReconcileAfterUnix: time.Now().Add(10 * time.Minute).Unix(),
	})
	if err != nil {
		return err
	}
	_, err = learning.RecordFeedback(learning.FeedbackRecord{
		ID:                  action.ID,
		Kind:                "observation",
		Lead:                strings.TrimSpace(intent.LeadKey),
		Outcome:             "hold",
		OracleResult:        reason + "; " + oracleSuffix,
		Artifact:            firstNonEmpty([]string{artifact}, "NONE"),
		FailureClass:        failureClass,
		FailureSubtype:      failureSubtype,
		NextAction:          nextAction,
		MemoryWrite:         "./bin/appleworm-mem learn -key " + shellQuote(memoryKey) + " -note " + shellQuote(reason),
		PreTargetBlocked:    true,
		PreTargetBlockedSet: true,
		Provenance:          provenance,
	})
	return err
}

func appleCVEVariantMutationNoRecipeStatus(noRecipeReason string) string {
	if noRecipeReason == appleCVEVariantMutationNoRecipeExhausted {
		return "mutation-recipe-exhausted"
	}
	return "mutation-recipe-missing"
}

func executeAppleCVEVariantMutationRecipe(ctx context.Context, intent *appleCVEVariantMutationIntent, recipe appleCVEVariantMutationRecipe, recipePath string, source []byte) (appleCVEVariantMutationRunResult, error) {
	if intent == nil {
		return appleCVEVariantMutationRunResult{}, errors.New("nil variant-mutation intent")
	}
	timeout := appleCVEVariantMutationRecipeTimeout(recipe)
	artifact := appleCVEVariantMutationRunArtifact(intent, recipe)
	if err := os.MkdirAll(filepath.Dir(artifact), 0o755); err != nil {
		return appleCVEVariantMutationRunResult{}, err
	}
	if err := prepareAppleCVEVariantMutationRecipe(recipe); err != nil {
		return appleCVEVariantMutationRunResult{}, err
	}
	argv, err := appleCVEVariantMutationVerifyVMArgv(recipe)
	if err != nil {
		return appleCVEVariantMutationRunResult{}, err
	}
	mutationID := strings.TrimSpace(recipe.MutationID)
	provenance := appleCVEVariantMutationProvenance(intent, source, recipePath, mutationID)
	action, err := learning.RecordFeedback(learning.FeedbackRecord{
		Kind:               "action",
		Lead:               strings.TrimSpace(intent.LeadKey),
		ActionType:         "mutation",
		Boundary:           firstNonEmpty([]string{recipe.Boundary, intent.Boundary}, "prior verified runtime boundary"),
		Target:             firstNonEmpty([]string{recipe.Target, intent.Target}, strings.TrimSpace(intent.LeadKey)),
		Input:              strings.TrimSpace("mutation_id=" + mutationID + " " + firstNonEmpty([]string{recipe.Input, intent.Input}, "")),
		CheapFilter:        firstNonEmpty([]string{recipe.CheapFilter}, "workspace mutation recipe matched current source artifact"),
		Oracle:             "appleworm-mem verify-vm",
		ExpectedArtifact:   firstNonEmpty([]string{recipe.ExpectedArtifact}, artifact),
		StopRule:           firstNonEmpty([]string{recipe.StopRule}, "one SIP-on verify-vm artifact or typed blocker is recorded for this mutation_id"),
		ProgressMarker:     artifact,
		LoopKind:           "goal",
		LoopTrigger:        "lease",
		Provenance:         provenance,
		ReconcileAfterUnix: time.Now().Add(timeout + 45*time.Minute).Unix(),
	})
	if err != nil {
		return appleCVEVariantMutationRunResult{}, err
	}
	runResult, runErr := appleCVEVariantMutationCommandRunner(ctx, argv, timeout)
	if writeErr := writeAppleCVEVariantMutationRunArtifact(artifact, recipe, argv, runResult, runErr); writeErr != nil {
		return appleCVEVariantMutationRunResult{}, writeErr
	}
	status, parsed := appleCVEVariantMutationRunStatus(runResult)
	outcome, failureClass, failureSubtype, nextAction, preTarget, preTargetSet := appleCVEVariantMutationObservationFields(status, runErr, parsed, artifact, recipe)
	oracleResult := appleCVEVariantMutationOracleResult(status, runResult, runErr, artifact, recipe)
	_, obsErr := learning.RecordFeedback(learning.FeedbackRecord{
		ID:                  action.ID,
		Kind:                "observation",
		Lead:                strings.TrimSpace(intent.LeadKey),
		Outcome:             outcome,
		OracleResult:        oracleResult,
		Artifact:            artifact,
		FailureClass:        failureClass,
		FailureSubtype:      failureSubtype,
		NextAction:          nextAction,
		MemoryWrite:         appleCVEVariantMutationMemoryWrite(intent, recipe, outcome, artifact),
		PreTargetBlocked:    preTarget,
		PreTargetBlockedSet: preTargetSet,
		Provenance:          appleCVEVariantMutationProvenanceWithArtifact(provenance, artifact),
	})
	if obsErr != nil {
		return appleCVEVariantMutationRunResult{Artifact: artifact, Status: status}, obsErr
	}
	if contStatus, contErr := recordAppleCVEVariantMutationPostRunContinuation(intent, recipe, recipePath, source, artifact, status, parsed); contErr != nil {
		return appleCVEVariantMutationRunResult{Artifact: artifact, Status: status}, contErr
	} else if contStatus != "" && status == "" {
		status = contStatus
	}
	if runErr != nil && preTarget {
		return appleCVEVariantMutationRunResult{Artifact: artifact, Status: status}, nil
	}
	return appleCVEVariantMutationRunResult{Artifact: artifact, Status: status}, nil
}

func recordAppleCVEVariantMutationPostRunContinuation(intent *appleCVEVariantMutationIntent, recipe appleCVEVariantMutationRecipe, recipePath string, priorSource []byte, artifact, status string, parsed map[string]any) (string, error) {
	if intent == nil || !strings.EqualFold(strings.TrimSpace(status), "completed_no_crash") {
		return "", nil
	}
	if !appleCVEVariantMutationTargetTriggered(parsed, artifact, recipe) {
		return "", nil
	}
	source, err := os.ReadFile(artifact)
	if err != nil {
		return "", fmt.Errorf("read post-run mutation artifact: %w", err)
	}
	if len(source) == 0 {
		return "", fmt.Errorf("post-run mutation artifact is empty: %s", artifact)
	}
	maxBytes := intent.MaxArtifactBytes
	if maxBytes <= 0 {
		maxBytes = 2 << 20
	}
	if len(source) > maxBytes {
		return "", fmt.Errorf("post-run mutation artifact exceeds %d bytes: %s", maxBytes, artifact)
	}
	nextIntent := *intent
	nextIntent.SourceArtifact = artifact
	nextIntent.Input = strings.TrimSpace("source_artifact=" + artifact)
	nextIntent.PreviousOracleResult = appleCVEVariantMutationOracleResult(status, appleCVEVariantMutationCommandResult{}, nil, artifact, recipe)
	nextIntent.Provenance = appleCVEVariantMutationProvenanceWithArtifact(appleCVEVariantMutationProvenance(intent, priorSource, recipePath, strings.TrimSpace(recipe.MutationID)), artifact)
	if err := writeAppleCVEVariantMutationContinuationPlan(&nextIntent, source, appleCVEVariantMutationRecipe{}, ""); err != nil {
		return "", err
	}
	nextRecipe, nextRecipePath, ok, noRecipeReason, err := selectAppleCVEVariantMutationRecipeWithRecords(&nextIntent, source, feedbackRecordsForYieldNext(0))
	if err != nil {
		return "", err
	}
	if !ok {
		if err := recordAppleCVEVariantMutationNoRecipe(&nextIntent, nextRecipePath, source, noRecipeReason); err != nil {
			return "", err
		}
		return appleCVEVariantMutationNoRecipeStatus(noRecipeReason), nil
	}
	if err := writeAppleCVEVariantMutationContinuationPlan(&nextIntent, source, nextRecipe, nextRecipePath); err != nil {
		return "", err
	}
	return "mutation-next-ready", nil
}

func writeAppleCVEVariantMutationContinuationPlan(intent *appleCVEVariantMutationIntent, source []byte, next appleCVEVariantMutationRecipe, recipePath string) error {
	if intent == nil || strings.TrimSpace(intent.MutationPlanArtifact) == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(intent.MutationPlanArtifact), 0o755); err != nil {
		return err
	}
	body := renderAppleCVEVariantMutationPlanArtifact(intelligence.AppleCVEMatrixRow{LeadKey: strings.TrimSpace(intent.LeadKey)}, intent, source)
	body = appendAppleCVEVariantMutationPlanNext(body, next, recipePath)
	return os.WriteFile(intent.MutationPlanArtifact, []byte(body), 0o644)
}

func appendAppleCVEVariantMutationPlanNext(body string, next appleCVEVariantMutationRecipe, recipePath string) string {
	if strings.TrimSpace(next.MutationID) == "" {
		return body
	}
	body += "\n## Next Mutation\n\n"
	body += "NEXT_MUTATION_ID: " + strings.TrimSpace(next.MutationID) + "\n"
	if strings.TrimSpace(recipePath) != "" {
		body += "NEXT_MUTATION_RECIPE: " + strings.TrimSpace(recipePath) + "\n"
	}
	if input := strings.TrimSpace(next.Input); input != "" {
		body += "NEXT_MUTATION_INPUT: " + singleLineForMutationPlan(input, 700) + "\n"
	}
	if rationale := strings.TrimSpace(next.MutationRationale); rationale != "" {
		body += "NEXT_MUTATION_RATIONALE: " + singleLineForMutationPlan(rationale, 700) + "\n"
	}
	return body
}

func prepareAppleCVEVariantMutationRecipe(recipe appleCVEVariantMutationRecipe) error {
	if strings.TrimSpace(recipe.DerivedSourceBody) == "" {
		return nil
	}
	sourcePath := strings.TrimSpace(recipe.DerivedSourcePath)
	binPath := strings.TrimSpace(recipe.DerivedBinaryPath)
	if sourcePath == "" || binPath == "" {
		return errors.New("derived mutation recipe missing generated source or binary path")
	}
	if err := os.MkdirAll(filepath.Dir(sourcePath), 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(sourcePath, []byte(recipe.DerivedSourceBody), 0o644); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(binPath), 0o755); err != nil {
		return err
	}
	cmd := exec.Command("go", "build", "-o", binPath, sourcePath)
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("build derived mutation PoC %s: %w: %s", sourcePath, err, singleLineForMutationPlan(out.String(), 1000))
	}
	return os.Chmod(binPath, 0o755)
}

func appleCVEVariantMutationVerifyVMArgv(recipe appleCVEVariantMutationRecipe) ([]string, error) {
	vm := recipe.VerifyVM
	mem := firstNonEmpty([]string{vm.MemBin, os.Getenv("APPLEWORM_MEM_BIN")}, "./bin/appleworm-mem")
	args := []string{mem, "verify-vm"}
	switch {
	case strings.TrimSpace(vm.Base) != "":
		args = append(args, "-base", strings.TrimSpace(vm.Base))
	case vm.SIPOff:
		args = append(args, "-sip-off")
	case vm.SIPOn == nil || *vm.SIPOn:
		args = append(args, "-sip-on")
	default:
		return nil, errors.New("variant-mutation recipe must request sip_on, sip_off, or explicit base")
	}
	if strings.TrimSpace(vm.Profile) != "" {
		args = append(args, "-profile", strings.TrimSpace(vm.Profile))
	}
	if strings.TrimSpace(vm.POC) != "" {
		args = append(args, "-poc", strings.TrimSpace(vm.POC))
	}
	if strings.TrimSpace(vm.Build) != "" {
		args = append(args, "-build", strings.TrimSpace(vm.Build))
	}
	if strings.TrimSpace(vm.Run) == "" {
		return nil, errors.New("variant-mutation recipe verify_vm.run required")
	}
	args = append(args, "-run", strings.TrimSpace(vm.Run))
	if strings.TrimSpace(vm.Control) != "" {
		args = append(args, "-control", strings.TrimSpace(vm.Control))
	}
	if strings.TrimSpace(vm.ExpectFn) != "" {
		args = append(args, "-expect-fn", strings.TrimSpace(vm.ExpectFn))
	}
	if vm.BootSeconds > 0 {
		args = append(args, "-boot", strconv.Itoa(vm.BootSeconds))
	}
	if vm.TimeoutSeconds > 0 {
		args = append(args, "-timeout", strconv.Itoa(vm.TimeoutSeconds))
	}
	return args, nil
}

func runAppleCVEVariantMutationCommand(ctx context.Context, argv []string, timeout time.Duration) (appleCVEVariantMutationCommandResult, error) {
	if len(argv) == 0 {
		return appleCVEVariantMutationCommandResult{ExitCode: -1}, errors.New("empty mutation command")
	}
	if timeout <= 0 {
		timeout = 20 * time.Minute
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(runCtx, argv[0], argv[1:]...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	res := appleCVEVariantMutationCommandResult{Stdout: stdout.Bytes(), Stderr: stderr.Bytes(), ExitCode: 0}
	if runCtx.Err() == context.DeadlineExceeded {
		res.TimedOut = true
		res.ExitCode = -1
		return res, runCtx.Err()
	}
	if err != nil {
		res.ExitCode = 1
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			res.ExitCode = exitErr.ExitCode()
		}
		return res, err
	}
	return res, nil
}

func writeAppleCVEVariantMutationRunArtifact(path string, recipe appleCVEVariantMutationRecipe, argv []string, res appleCVEVariantMutationCommandResult, runErr error) error {
	var b strings.Builder
	b.WriteString("APPLEWORM_VARIANT_MUTATION_RUN=1\n")
	b.WriteString("MUTATION_ID=" + strings.TrimSpace(recipe.MutationID) + "\n")
	b.WriteString("COMMAND_ARGV_JSON=")
	argvJSON, _ := json.Marshal(argv)
	b.Write(argvJSON)
	b.WriteString("\nEXIT_CODE=" + strconv.Itoa(res.ExitCode) + "\n")
	if res.TimedOut {
		b.WriteString("TIMED_OUT=true\n")
	}
	if runErr != nil {
		b.WriteString("RUN_ERROR=" + singleLineForMutationPlan(runErr.Error(), 500) + "\n")
	}
	b.WriteString("\n--- stdout ---\n")
	b.Write(res.Stdout)
	if len(res.Stdout) == 0 || res.Stdout[len(res.Stdout)-1] != '\n' {
		b.WriteByte('\n')
	}
	b.WriteString("\n--- stderr ---\n")
	b.Write(res.Stderr)
	if len(res.Stderr) == 0 || res.Stderr[len(res.Stderr)-1] != '\n' {
		b.WriteByte('\n')
	}
	return os.WriteFile(path, []byte(b.String()), 0o644)
}

func appleCVEVariantMutationRunStatus(res appleCVEVariantMutationCommandResult) (string, map[string]any) {
	parsed := appleCVEVariantMutationLastJSONObject(append(append([]byte{}, res.Stdout...), append([]byte("\n"), res.Stderr...)...))
	status := strings.TrimSpace(fmt.Sprint(parsed["status"]))
	if status == "" || status == "<nil>" {
		if res.TimedOut {
			status = "timeout"
		} else if res.ExitCode != 0 {
			status = "run_error"
		} else {
			status = "completed_no_crash"
		}
	}
	return status, parsed
}

func appleCVEVariantMutationObservationFields(status string, runErr error, parsed map[string]any, artifact string, recipe appleCVEVariantMutationRecipe) (outcome, failureClass, failureSubtype, nextAction string, preTarget, preTargetSet bool) {
	targetTriggered := appleCVEVariantMutationTargetTriggered(parsed, artifact, recipe)
	switch status {
	case "crashed":
		return "crashed", "none", "", "package", false, true
	case "completed_no_crash":
		if targetTriggered {
			return "parsed", "none", "", "modify", false, true
		}
		return "hold", "transient-infra", "prerequisite-missing", "retry-later", true, true
	case "crashed_unverified":
		return "rejected", "none", "", "modify", false, true
	case "build_failed", "run_error":
		if targetTriggered {
			return "invalid", "invalid-command", "", "modify", false, true
		}
		return "hold", "invalid-command", "", "retry-later", true, true
	case "timeout":
		if targetTriggered {
			return "hold", "transient-infra", "tart-vm", "modify", false, true
		}
		return "hold", "transient-infra", "tart-vm", "retry-later", true, true
	default:
		if runErr == nil && targetTriggered {
			return "parsed", "none", "", "modify", false, true
		}
		return "hold", "transient-infra", "prerequisite-missing", "retry-later", true, true
	}
}

func appleCVEVariantMutationTargetTriggered(parsed map[string]any, artifact string, recipe appleCVEVariantMutationRecipe) bool {
	if v, ok := appleCVEVariantMutationParsedTargetTrigger(parsed); ok {
		return v
	}
	if appleCVEFeedbackArtifactShowsTargetTriggered(artifact) {
		return appleCVEVariantMutationExpectedMarkersPresent(artifact, recipe.ExpectedMarkers)
	}
	return false
}

func appleCVEVariantMutationParsedTargetTrigger(parsed map[string]any) (bool, bool) {
	if len(parsed) == 0 {
		return false, false
	}
	value, ok := parsed["target_trigger_sent"]
	if !ok {
		return false, false
	}
	switch v := value.(type) {
	case bool:
		return v, true
	case string:
		switch strings.ToLower(strings.TrimSpace(v)) {
		case "1", "true", "yes", "sent":
			return true, true
		case "0", "false", "no", "not-sent":
			return false, true
		default:
			return false, false
		}
	case float64:
		return v != 0, true
	default:
		text := strings.ToLower(strings.TrimSpace(fmt.Sprint(v)))
		if text == "" || text == "<nil>" {
			return false, false
		}
		switch text {
		case "1", "true", "yes", "sent":
			return true, true
		case "0", "false", "no", "not-sent":
			return false, true
		default:
			return false, false
		}
	}
}

func appleCVEVariantMutationExpectedMarkersPresent(artifact string, markers []string) bool {
	markers = uniqueNonEmptyStrings(markers)
	if len(markers) == 0 {
		return true
	}
	raw, err := os.ReadFile(artifact)
	if err != nil {
		return false
	}
	text := string(raw)
	for _, marker := range markers {
		if !strings.Contains(text, marker) {
			return false
		}
	}
	return true
}

func appleCVEVariantMutationOracleResult(status string, res appleCVEVariantMutationCommandResult, runErr error, artifact string, recipe appleCVEVariantMutationRecipe) string {
	parts := []string{
		"mutation_id=" + strings.TrimSpace(recipe.MutationID),
		"status=" + strings.TrimSpace(status),
		"exit=" + strconv.Itoa(res.ExitCode),
		"artifact=" + strings.TrimSpace(artifact),
	}
	if res.TimedOut {
		parts = append(parts, "timed_out=true")
	}
	if runErr != nil {
		parts = append(parts, "error="+singleLineForMutationPlan(runErr.Error(), 240))
	}
	if len(recipe.ExpectedMarkers) > 0 {
		parts = append(parts, "expected_markers="+strings.Join(uniqueNonEmptyStrings(recipe.ExpectedMarkers), ","))
	}
	return strings.Join(parts, "; ")
}

func appleCVEVariantMutationMemoryWrite(intent *appleCVEVariantMutationIntent, recipe appleCVEVariantMutationRecipe, outcome, artifact string) string {
	lead := strings.TrimSpace(intent.LeadKey)
	location := firstNonEmpty([]string{recipe.Target, intent.Target}, lead)
	note := fmt.Sprintf("variant mutation %s outcome=%s artifact=%s", strings.TrimSpace(recipe.MutationID), strings.TrimSpace(outcome), strings.TrimSpace(artifact))
	return fmt.Sprintf("./bin/appleworm-mem observe -lead %s -surface %s -strategy %s -class memory-safety -method runtime-trace -location %s -outcome %s -evidence %s -note %s",
		shellQuote(lead),
		shellQuote("apple-cve-variant-mutation"),
		shellQuote("apple-cve-runtime-mutation"),
		shellQuote(location),
		shellQuote(outcome),
		shellQuote(artifact),
		shellQuote(note))
}

func appleCVEVariantMutationRunArtifact(intent *appleCVEVariantMutationIntent, recipe appleCVEVariantMutationRecipe) string {
	if out := strings.TrimSpace(recipe.OutputArtifact); out != "" {
		return out
	}
	root := appleCVEVariantMutationLeadWorkspace(intent)
	stamp := time.Now().UTC().Format("20060102T150405Z")
	name := "APPLEWORM-VARIANT-MUTATION-" + safeArtifactToken(recipe.MutationID) + "-" + stamp + ".log"
	return filepath.Join(root, "evidence", name)
}

func appleCVEVariantMutationLeadWorkspace(intent *appleCVEVariantMutationIntent) string {
	for _, root := range []string{
		filepath.Join("work", "leads", strings.TrimSpace(intent.LeadKey)),
		filepath.Join("work", "leads", compactLeadKey(intent.LeadKey)),
	} {
		if info, err := os.Stat(root); err == nil && info.IsDir() {
			return root
		}
	}
	return filepath.Join("work", "leads", compactLeadKey(intent.LeadKey))
}

func appleCVEVariantMutationRecipeTimeout(recipe appleCVEVariantMutationRecipe) time.Duration {
	secs := recipe.VerifyVM.TimeoutSeconds
	if secs <= 0 {
		secs = 20 * 60
	}
	return time.Duration(secs+120) * time.Second
}

func appleCVEVariantMutationProvenance(intent *appleCVEVariantMutationIntent, source []byte, recipePath, mutationID string) string {
	parts := []string{
		"source_rev=" + currentGitHead(),
		"target_build=" + firstNonEmpty([]string{hostOSForYieldNext().Build}, "current"),
		"source_artifact_sha256=" + sha256HexBytes(source),
	}
	if strings.TrimSpace(intent.Provenance) != "" {
		parts = append(parts, "prior_provenance_sha256="+sha256HexBytes([]byte(strings.TrimSpace(intent.Provenance))))
	}
	if strings.TrimSpace(recipePath) != "" {
		parts = append(parts, "recipe="+strings.TrimSpace(recipePath))
	}
	if strings.TrimSpace(mutationID) != "" {
		parts = append(parts, "mutation_id="+strings.TrimSpace(mutationID))
	}
	return strings.Join(parts, ";")
}

func appleCVEVariantMutationProvenanceWithArtifact(provenance, artifact string) string {
	raw, err := os.ReadFile(artifact)
	if err != nil {
		return provenance + ";artifact_sha256=UNKNOWN"
	}
	return provenance + ";artifact_sha256=" + sha256HexBytes(raw)
}

func appleCVEVariantMutationLastJSONObject(raw []byte) map[string]any {
	lines := strings.Split(string(raw), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		line := strings.TrimSpace(lines[i])
		if !strings.HasPrefix(line, "{") || !strings.HasSuffix(line, "}") {
			continue
		}
		var got map[string]any
		if json.Unmarshal([]byte(line), &got) == nil {
			return got
		}
	}
	return map[string]any{}
}

func sha256HexBytes(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func safeArtifactToken(value string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(strings.TrimSpace(value)) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		} else if b.Len() == 0 || !strings.HasSuffix(b.String(), "-") {
			b.WriteByte('-')
		}
	}
	out := strings.Trim(b.String(), "-_")
	if out == "" {
		return "mutation"
	}
	return out
}
