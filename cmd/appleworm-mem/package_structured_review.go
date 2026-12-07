package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/hazcod/appleworm/internal/huntstrategy/learning"
)

const packageMetadataFilename = "APPLEWORM_PACKAGE.json"
const packageEvidenceReviewFilename = "EVIDENCE_REVIEW.json"

type packageMetadata struct {
	SchemaVersion string                `json:"schema_version"`
	Surface       string                `json:"surface"`
	Component     string                `json:"component"`
	Strategy      string                `json:"strategy,omitempty"`
	Status        string                `json:"status"`
	Reason        string                `json:"reason,omitempty"`
	Substatus     string                `json:"substatus,omitempty"`
	Impact        packageMetadataImpact `json:"impact,omitempty"`
	Retackle      struct {
		Eligible   bool                       `json:"eligible"`
		Plan       string                     `json:"plan,omitempty"`
		Candidates []packageRetackleCandidate `json:"candidates,omitempty"`
	} `json:"retackle,omitempty"`
	Notes string `json:"notes,omitempty"`
}

type packageRetackleCandidate struct {
	ID               string `json:"id,omitempty"`
	Primitive        string `json:"primitive,omitempty"`
	NextAction       string `json:"next_action,omitempty"`
	RequiredArtifact string `json:"required_artifact,omitempty"`
	Checker          string `json:"checker,omitempty"`
	StopRule         string `json:"stop_rule,omitempty"`
}

type packageMetadataImpact struct {
	MemoryCorruption bool `json:"memory_corruption,omitempty"`
	LogicBug         bool `json:"logic_bug,omitempty"`
	DistinctVictim   bool `json:"distinct_victim,omitempty"`
	SIPOnStockCrash  bool `json:"sip_on_stock_crash,omitempty"`
	HardWall         bool `json:"hard_wall,omitempty"`
	PACBypass        bool `json:"pac_bypass,omitempty"`
	ArbitraryRW      bool `json:"arbitrary_rw,omitempty"`
	RCE              bool `json:"rce,omitempty"`
	SandboxEscape    bool `json:"sandbox_escape,omitempty"`
	TargetFlag       bool `json:"target_flag,omitempty"`
	ProtectedBytes   bool `json:"protected_bytes,omitempty"`
	TCCDBMutation    bool `json:"tcc_db_mutation,omitempty"`
	GatekeeperBypass bool `json:"gatekeeper_bypass,omitempty"`
	// ImpactCeilingReached is the STRUCTURED declaration that a finding is at the maximum
	// impact its bug class can reach. The retackle scanner only stopped on PAC bypass,
	// arbitrary R/W, RCE/sandbox-escape, a captured Target Flag, or a hard wall, so a
	// non-corruption finding (authorization/logic bug) satisfied none of them and was
	// re-queued for impact escalation on every scan forever. This plays the same role for a
	// completed finding that HardWall plays for a blocked one. Structured field only: the
	// runner never infers it from report prose.
	ImpactCeilingReached bool `json:"impact_ceiling_reached,omitempty"`
}

type packageEvidenceReview struct {
	SchemaVersion       string                         `json:"schema_version"`
	Reviewer            packageEvidenceReviewReviewer  `json:"reviewer"`
	ReviewedAt          string                         `json:"reviewed_at,omitempty"`
	ArtifactSetSHA256   string                         `json:"artifact_set_sha256"`
	Gate0               packageReviewVerdict           `json:"gate0"`
	TargetFlag          packageReviewVerdict           `json:"target_flag"`
	ClaimTruth          packageReviewVerdict           `json:"claim_truth"`
	SIPOnQA             packageReviewVerdict           `json:"sip_on_qa,omitempty"`
	AppSandbox          packageReviewVerdict           `json:"app_sandbox,omitempty"`
	PoC                 packageReviewVerdict           `json:"poc,omitempty"`
	EvidenceFiles       []packageEvidenceReviewFile    `json:"evidence_files,omitempty"`
	Blockers            []packageEvidenceReviewBlocker `json:"blockers,omitempty"`
	RequiredNextAction  string                         `json:"required_next_action,omitempty"`
	PackageReviewerNote string                         `json:"package_reviewer_note,omitempty"`
}

type packageEvidenceReviewReviewer struct {
	Kind  string `json:"kind"`
	Model string `json:"model,omitempty"`
}

type packageReviewVerdict struct {
	Verdict  string   `json:"verdict"`
	Reason   string   `json:"reason,omitempty"`
	Evidence []string `json:"evidence,omitempty"`
}

type packageEvidenceReviewFile struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	Role   string `json:"role,omitempty"`
}

type packageEvidenceReviewBlocker struct {
	Code          string `json:"code"`
	Summary       string `json:"summary,omitempty"`
	BlocksPackage bool   `json:"blocks_package"`
	Owner         string `json:"owner,omitempty"`
	NextAction    string `json:"next_action,omitempty"`
}

func readPackageMetadata(dir string) (packageMetadata, bool, error) {
	raw, err := os.ReadFile(filepath.Join(dir, packageMetadataFilename))
	if err != nil {
		return packageMetadata{}, false, err
	}
	var meta packageMetadata
	if err := json.Unmarshal(raw, &meta); err != nil {
		return packageMetadata{}, true, err
	}
	return meta, true, nil
}

func packageMetadataIssues(dir string) []string {
	meta, ok, err := readPackageMetadata(dir)
	if !ok {
		return []string{"APPLEWORM_PACKAGE.json: missing structured package metadata"}
	}
	if err != nil {
		return []string{fmt.Sprintf("APPLEWORM_PACKAGE.json: invalid JSON: %v", err)}
	}
	var issues []string
	if strings.TrimSpace(meta.SchemaVersion) == "" {
		issues = append(issues, "APPLEWORM_PACKAGE.json: missing schema_version")
	}
	if strings.TrimSpace(meta.Surface) == "" {
		issues = append(issues, "APPLEWORM_PACKAGE.json: missing surface")
	}
	if strings.TrimSpace(meta.Component) == "" {
		issues = append(issues, "APPLEWORM_PACKAGE.json: missing component")
	}
	if strings.TrimSpace(meta.Status) == "" {
		issues = append(issues, "APPLEWORM_PACKAGE.json: missing status")
	} else if _, err := canonicalPackageStatus(meta.Status); err != nil {
		issues = append(issues, fmt.Sprintf("APPLEWORM_PACKAGE.json: unknown status %q", meta.Status))
	}
	if strings.TrimSpace(meta.Reason) == "" && strings.TrimSpace(meta.Substatus) == "" {
		issues = append(issues, "APPLEWORM_PACKAGE.json: missing reason or substatus")
	}
	return issues
}

func packageMetadataIdentity(dir string) learning.PackageIdentity {
	meta, ok, err := readPackageMetadata(dir)
	if !ok || err != nil {
		return learning.PackageIdentity{Package: filepath.Base(filepath.Clean(dir))}
	}
	return learning.PackageIdentity{
		Package:   filepath.Base(filepath.Clean(dir)),
		Surface:   meta.Surface,
		Component: meta.Component,
		Strategy:  meta.Strategy,
	}
}

func packageStructuredMatchesStandingProtection(dir string) bool {
	id := packageMetadataIdentity(dir)
	return learning.PackageIdentityMatchesStandingProtection(id)
}

func readPackageEvidenceReview(dir string) (packageEvidenceReview, bool, error) {
	raw, err := os.ReadFile(filepath.Join(dir, packageEvidenceReviewFilename))
	if err != nil {
		return packageEvidenceReview{}, false, err
	}
	var review packageEvidenceReview
	if err := json.Unmarshal(raw, &review); err != nil {
		return packageEvidenceReview{}, true, err
	}
	return review, true, nil
}

func packageEvidenceReviewIssues(dir, payloadDir, status string) []string {
	review, ok, err := readPackageEvidenceReview(dir)
	if !ok {
		return []string{"EVIDENCE_REVIEW.json: missing LLM evidence review for package evidence decisions"}
	}
	if err != nil {
		return []string{fmt.Sprintf("EVIDENCE_REVIEW.json: invalid JSON: %v", err)}
	}
	var issues []string
	issues = append(issues, packageEvidenceReviewSchemaIssues(review)...)
	issues = append(issues, packageEvidenceReviewFreshnessIssues(payloadDir, review)...)
	issues = append(issues, packageEvidenceReviewFileIssues(payloadDir, review)...)
	issues = append(issues, packageEvidenceReviewDecisionIssues(status, review)...)
	return issues
}

func packageEvidenceReviewSchemaIssues(review packageEvidenceReview) []string {
	var issues []string
	if strings.TrimSpace(review.SchemaVersion) == "" {
		issues = append(issues, "EVIDENCE_REVIEW.json: missing schema_version")
	}
	if strings.ToLower(strings.TrimSpace(review.Reviewer.Kind)) != "llm" {
		issues = append(issues, "EVIDENCE_REVIEW.json: reviewer.kind must be llm")
	}
	if strings.TrimSpace(review.Reviewer.Model) == "" {
		issues = append(issues, "EVIDENCE_REVIEW.json: reviewer.model required")
	}
	for label, verdict := range map[string]packageReviewVerdict{
		"gate0":       review.Gate0,
		"target_flag": review.TargetFlag,
		"claim_truth": review.ClaimTruth,
		"sip_on_qa":   review.SIPOnQA,
		"app_sandbox": review.AppSandbox,
		"poc":         review.PoC,
	} {
		if !packageReviewVerdictAllowed(label, verdict.Verdict) {
			issues = append(issues, fmt.Sprintf("EVIDENCE_REVIEW.json: %s verdict %q is not a supported enum", label, verdict.Verdict))
		}
		if strings.TrimSpace(verdict.Verdict) != "" && strings.TrimSpace(verdict.Reason) == "" {
			issues = append(issues, fmt.Sprintf("EVIDENCE_REVIEW.json: %s verdict missing reason", label))
		}
	}
	return issues
}

func packageReviewVerdictAllowed(label, raw string) bool {
	v := strings.ToLower(strings.TrimSpace(raw))
	if v == "" {
		return label == "sip_on_qa" || label == "app_sandbox" || label == "poc"
	}
	switch label {
	case "gate0":
		return stringIn(v, "valid", "invalid", "unknown", "not-applicable")
	case "target_flag":
		return stringIn(v, "captured-valid", "captured-invalid", "required-missing", "not-applicable", "unknown", "hard-wall")
	case "claim_truth":
		return stringIn(v, "supported", "unsupported", "overclaimed", "unknown")
	case "sip_on_qa":
		return stringIn(v, "valid", "invalid", "unknown", "waived", "not-applicable")
	case "app_sandbox", "poc":
		return stringIn(v, "valid", "invalid", "unknown", "not-applicable")
	default:
		return false
	}
}

func packageEvidenceReviewFreshnessIssues(payloadDir string, review packageEvidenceReview) []string {
	want := strings.ToLower(strings.TrimSpace(review.ArtifactSetSHA256))
	if want == "" {
		return []string{"EVIDENCE_REVIEW.json: missing artifact_set_sha256"}
	}
	got, err := packageArtifactSetSHA256(payloadDir)
	if err != nil {
		return []string{fmt.Sprintf("EVIDENCE_REVIEW.json: cannot hash reviewed artifact set: %v", err)}
	}
	if want != got {
		return []string{fmt.Sprintf("EVIDENCE_REVIEW.json: stale artifact_set_sha256 %s; current apple/ artifact set is %s", want, got)}
	}
	return nil
}

func packageEvidenceReviewFileIssues(payloadDir string, review packageEvidenceReview) []string {
	var issues []string
	seen := map[string]bool{}
	for _, file := range review.EvidenceFiles {
		ref := filepath.ToSlash(filepath.Clean(strings.TrimSpace(file.Path)))
		if ref == "." || strings.HasPrefix(ref, "../") || strings.HasPrefix(ref, "/") {
			issues = append(issues, fmt.Sprintf("EVIDENCE_REVIEW.json: evidence file path outside apple/: %s", file.Path))
			continue
		}
		if seen[ref] {
			issues = append(issues, fmt.Sprintf("EVIDENCE_REVIEW.json: duplicate evidence file review entry: %s", ref))
			continue
		}
		seen[ref] = true
		path := filepath.Join(payloadDir, filepath.FromSlash(ref))
		got, err := sha256File(path)
		if err != nil {
			issues = append(issues, fmt.Sprintf("EVIDENCE_REVIEW.json: reviewed evidence file missing/unreadable: %s", ref))
			continue
		}
		want := strings.ToLower(strings.TrimSpace(file.SHA256))
		if want == "" {
			issues = append(issues, fmt.Sprintf("EVIDENCE_REVIEW.json: reviewed evidence file missing sha256: %s", ref))
			continue
		}
		if want != got {
			issues = append(issues, fmt.Sprintf("EVIDENCE_REVIEW.json: reviewed evidence file hash mismatch: %s", ref))
		}
	}
	return issues
}

func packageEvidenceReviewDecisionIssues(status string, review packageEvidenceReview) []string {
	var issues []string
	readyish := packageReadyishStatus(status) || strings.EqualFold(strings.TrimSpace(status), "submit-ready")
	gate0 := strings.ToLower(strings.TrimSpace(review.Gate0.Verdict))
	switch gate0 {
	case "valid":
	case "invalid", "unknown", "not-applicable":
		issues = append(issues, packageEvidenceReviewVerdictIssue("gate0", review.Gate0))
	case "":
		issues = append(issues, "EVIDENCE_REVIEW.json: gate0 verdict required")
	}
	targetFlag := strings.ToLower(strings.TrimSpace(review.TargetFlag.Verdict))
	switch targetFlag {
	case "captured-invalid", "required-missing":
		issues = append(issues, packageEvidenceReviewVerdictIssue("target_flag", review.TargetFlag))
	case "unknown":
		if readyish {
			issues = append(issues, packageEvidenceReviewVerdictIssue("target_flag", review.TargetFlag))
		}
	case "":
		issues = append(issues, "EVIDENCE_REVIEW.json: target_flag verdict required")
	}
	claim := strings.ToLower(strings.TrimSpace(review.ClaimTruth.Verdict))
	switch claim {
	case "supported":
	case "unsupported", "overclaimed":
		issues = append(issues, packageEvidenceReviewVerdictIssue("claim_truth", review.ClaimTruth))
	case "unknown":
		if readyish {
			issues = append(issues, packageEvidenceReviewVerdictIssue("claim_truth", review.ClaimTruth))
		}
	case "":
		issues = append(issues, "EVIDENCE_REVIEW.json: claim_truth verdict required")
	}
	sip := strings.ToLower(strings.TrimSpace(review.SIPOnQA.Verdict))
	if strings.EqualFold(strings.TrimSpace(status), "submit-ready") && sip != "valid" && sip != "waived" {
		issues = append(issues, packageEvidenceReviewVerdictIssue("sip_on_qa", review.SIPOnQA))
	}
	for _, field := range []struct {
		label   string
		verdict packageReviewVerdict
	}{
		{"app_sandbox", review.AppSandbox},
		{"poc", review.PoC},
	} {
		v := strings.ToLower(strings.TrimSpace(field.verdict.Verdict))
		if v == "invalid" || (readyish && v == "unknown") {
			issues = append(issues, packageEvidenceReviewVerdictIssue(field.label, field.verdict))
		}
	}
	for _, blocker := range review.Blockers {
		if !blocker.BlocksPackage {
			continue
		}
		code := strings.TrimSpace(blocker.Code)
		if code == "" {
			code = "unspecified"
		}
		summary := strings.TrimSpace(blocker.Summary)
		if summary == "" {
			summary = strings.TrimSpace(blocker.NextAction)
		}
		if summary == "" {
			summary = "LLM evidence review marked this package blocked"
		}
		issues = append(issues, fmt.Sprintf("EVIDENCE_REVIEW.json: blocker %s: %s", code, summary))
	}
	return issues
}

func packageEvidenceReviewVerdictIssue(label string, verdict packageReviewVerdict) string {
	v := strings.ToLower(strings.TrimSpace(verdict.Verdict))
	if v == "" {
		v = "missing"
	}
	reason := strings.TrimSpace(verdict.Reason)
	if reason == "" {
		return fmt.Sprintf("EVIDENCE_REVIEW.json: %s verdict %s", label, v)
	}
	return fmt.Sprintf("EVIDENCE_REVIEW.json: %s verdict %s: %s", label, v, reason)
}

func packageArtifactSetSHA256(payloadDir string) (string, error) {
	var files []string
	if err := filepath.WalkDir(payloadDir, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if path != payloadDir && packageZipSkipDir(d.Name()) {
				return filepath.SkipDir
			}
			return nil
		}
		if packageZipSkipFile(d.Name()) || strings.EqualFold(filepath.Ext(d.Name()), ".zip") {
			return nil
		}
		info, err := d.Info()
		if err != nil || !info.Mode().IsRegular() {
			return err
		}
		files = append(files, path)
		return nil
	}); err != nil {
		return "", err
	}
	sort.Strings(files)
	h := sha256.New()
	for _, path := range files {
		rel, err := filepath.Rel(payloadDir, path)
		if err != nil {
			return "", err
		}
		rel = filepath.ToSlash(rel)
		sum, err := sha256File(path)
		if err != nil {
			return "", err
		}
		_, _ = h.Write([]byte(rel))
		_, _ = h.Write([]byte{0})
		_, _ = h.Write([]byte(sum))
		_, _ = h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func sha256File(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func stringIn(v string, values ...string) bool {
	for _, item := range values {
		if v == item {
			return true
		}
	}
	return false
}
