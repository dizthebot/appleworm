package main

import "strings"

type packageLintIssueKind string

const (
	packageLintIssueUnknown packageLintIssueKind = "unknown"

	packageLintIssueMissingPayloadDir           packageLintIssueKind = "missing-payload-dir"
	packageLintIssuePayloadNotDir               packageLintIssueKind = "payload-not-directory"
	packageLintIssueLegacyLayout                packageLintIssueKind = "legacy-layout"
	packageLintIssueReportReadError             packageLintIssueKind = "report-read-error"
	packageLintIssueMissingReport               packageLintIssueKind = "missing-report"
	packageLintIssueMissingManifest             packageLintIssueKind = "missing-manifest"
	packageLintIssueUnknownStatus               packageLintIssueKind = "unknown-package-status"
	packageLintIssueEditPlaceholder             packageLintIssueKind = "edit-placeholder"
	packageLintIssueClaimContradiction          packageLintIssueKind = "claim-evidence-contradiction"
	packageLintIssueUncapturedTargetFlag        packageLintIssueKind = "uncaptured-target-flag"
	packageLintIssueEmptyManifest               packageLintIssueKind = "empty-manifest"
	packageLintIssueTargetFlagStaleStatus       packageLintIssueKind = "target-flag-stale-status"
	packageLintIssueTargetFlagNeedsCapture      packageLintIssueKind = "target-flag-needs-capture"
	packageLintIssueTargetFlagSelfRead          packageLintIssueKind = "target-flag-self-read-fabrication"
	packageLintIssueTargetFlagInvalidProvenance packageLintIssueKind = "target-flag-invalid-provenance"
	packageLintIssueTargetFlagNonUniqueValue    packageLintIssueKind = "target-flag-non-unique-value"
	packageLintIssueTargetFlagDomainMismatch    packageLintIssueKind = "target-flag-domain-mismatch"
	packageLintIssuePrimitiveRungOverclaim      packageLintIssueKind = "primitive-rung-overclaim"
	packageLintIssuePrimitiveRungUpgrade        packageLintIssueKind = "primitive-rung-upgrade"
	packageLintIssueNoRuntimeArtifact           packageLintIssueKind = "no-runtime-artifact"
	packageLintIssueMissingRootZip              packageLintIssueKind = "missing-root-zip"
	packageLintIssueMultipleRootZips            packageLintIssueKind = "multiple-root-zips"
	packageLintIssueUnreadableZip               packageLintIssueKind = "unreadable-zip"
	packageLintIssueZipLegacyLayout             packageLintIssueKind = "zip-legacy-layout"
	packageLintIssueZipInternalControlFile      packageLintIssueKind = "zip-internal-control-file"
	packageLintIssueZipMissingReport            packageLintIssueKind = "zip-missing-report"
	packageLintIssueStaleZip                    packageLintIssueKind = "stale-zip"
	packageLintIssueZipMissingReference         packageLintIssueKind = "zip-missing-reference"
	packageLintIssueUncuratedScratchEvidence    packageLintIssueKind = "uncurated-scratch-evidence"
	packageLintIssueMissingReferencedFile       packageLintIssueKind = "missing-referenced-file"
	packageLintIssueMissingManifestReference    packageLintIssueKind = "missing-manifest-reference"
	packageLintIssueMissingPoCSource            packageLintIssueKind = "missing-poc-source"
	packageLintIssuePoCReturnCodeOnly           packageLintIssueKind = "poc-return-code-only"
	packageLintIssuePoCFixtureValidation        packageLintIssueKind = "poc-fixture-validation"
	packageLintIssueSubmitReadySIPOnQA          packageLintIssueKind = "submit-ready-sip-on-qa"
	packageLintIssueSIPOffWaiver                packageLintIssueKind = "sip-off-waiver"
	packageLintIssueReportMissingSection        packageLintIssueKind = "report-missing-section"
	packageLintIssueReportTitleTooLong          packageLintIssueKind = "report-title-too-long"
	packageLintIssueReportMissingMetadata       packageLintIssueKind = "report-missing-metadata"
	packageLintIssueLegacyPlaintextHeadings     packageLintIssueKind = "legacy-plaintext-headings"
	packageLintIssueInternalTerminology         packageLintIssueKind = "internal-terminology"
	packageLintIssueUnboundedScope              packageLintIssueKind = "unbounded-scope"
	packageLintIssueAppleFacingFragment         packageLintIssueKind = "apple-facing-fragment"
	packageLintIssueXcodePlaceholder            packageLintIssueKind = "xcode-placeholder"
	packageLintIssueAppSandboxXcodeProject      packageLintIssueKind = "app-sandbox-xcode-project"
	packageLintIssueAppSandboxProof             packageLintIssueKind = "app-sandbox-proof"
	packageLintIssueSandboxExecSimulation       packageLintIssueKind = "sandbox-exec-simulation"
	packageLintIssueDocRevSIPOnContentAudit     packageLintIssueKind = "docrev-sip-on-content-audit"
	packageLintIssueInsufficientImpact          packageLintIssueKind = "insufficient-impact"
	packageLintIssueSubmittedDeadSurface        packageLintIssueKind = "submitted-dead-surface"
	packageLintIssueYieldUpgrade                packageLintIssueKind = "yield-upgrade"
	packageLintIssueYieldChainComponent         packageLintIssueKind = "yield-chain-component"
	packageLintIssueAnalystReject               packageLintIssueKind = "analyst-reject-before-triage"
	packageLintIssueAnalystBlocker              packageLintIssueKind = "analyst-blocker"
	packageLintIssueWalledWarning               packageLintIssueKind = "walled-package-warning"
	packageLintIssueWalledBlocker               packageLintIssueKind = "walled-package-blocker"
	packageLintIssueCompletenessMissing         packageLintIssueKind = "completeness-missing"
	packageLintIssueDuplicateAppleReport        packageLintIssueKind = "duplicate-apple-report"
)

type packageLintIssue struct {
	Code             packageLintIssueKind `json:"code"`
	Message          string               `json:"message"`
	LegacyText       string               `json:"legacy_text,omitempty"`
	Severity         string               `json:"severity"`
	BlockerClass     string               `json:"blocker_class,omitempty"`
	Owner            string               `json:"owner,omitempty"`
	Fixer            string               `json:"fixer,omitempty"`
	Terminal         bool                 `json:"terminal,omitempty"`
	Status           string               `json:"status,omitempty"`
	RequiredArtifact string               `json:"required_artifact,omitempty"`
}

func packageLintIssueKindFor(issue string) packageLintIssueKind {
	return packageLintIssueRecordFor(issue).Code
}

func packageLintIssueRecords(dir string) []packageLintIssue {
	return packageLintIssueRecordsForStatus(dir, "")
}

func packageLintIssueRecordsForStatus(dir, statusOverride string) []packageLintIssue {
	return packageLintIssueRecordsForMessages(packageLintIssuesForStatus(dir, statusOverride))
}

func packageLintIssueRecordsForMessages(issues []string) []packageLintIssue {
	records := make([]packageLintIssue, 0, len(issues))
	for _, issue := range issues {
		rec := packageLintIssueRecordFor(issue)
		if strings.TrimSpace(rec.Message) == "" {
			continue
		}
		records = append(records, rec)
	}
	return records
}

func packageLintIssueMessages(records []packageLintIssue) []string {
	issues := make([]string, 0, len(records))
	for _, rec := range records {
		if msg := strings.TrimSpace(rec.Message); msg != "" {
			issues = append(issues, msg)
		}
	}
	return issues
}

func packageLintIssueRecordCodes(records []packageLintIssue) []string {
	codes := make([]string, 0, len(records))
	for _, rec := range records {
		if rec.Code != "" && rec.Code != packageLintIssueUnknown {
			codes = append(codes, string(rec.Code))
		}
	}
	return codes
}

func packageLintIssueRecordFor(issue string) packageLintIssue {
	issue = strings.TrimSpace(issue)
	low := strings.ToLower(issue)
	rec := packageLintIssue{
		Code:         packageLintIssueUnknown,
		Message:      issue,
		LegacyText:   issue,
		Severity:     "fail",
		BlockerClass: "package-lint",
		Owner:        "autonomous",
		Status:       "not-ready",
	}
	switch {
	case issue == "":
		rec.Severity = ""
	case strings.HasPrefix(issue, packageLintLabResourceHoldPrefix):
		rec.BlockerClass = "lab-base-absent"
		rec.Status = "hold"
		rec.RequiredArtifact = "a runtime proof replayed on the required Tart base/build (SIP-on), then the typed requirement cleared with -required-build NONE"
	case strings.HasPrefix(issue, packageLintTargetFlagDomainMismatchPrefix):
		rec.Code = packageLintIssueTargetFlagDomainMismatch
		rec.BlockerClass = "target-flag-invalid"
		rec.Status = "hold"
		rec.RequiredArtifact = "Target Flag family matching the privilege domain the victim faulted in (DriverKit/userspace -> commpage-user, kernel panic -> commpage-kernel), or a capture in the claimed domain"
	case strings.HasPrefix(issue, packageLintPrimitiveRungOverclaimPrefix):
		rec.Code = packageLintIssuePrimitiveRungOverclaim
		rec.BlockerClass = "claim-contradiction"
		rec.RequiredArtifact = "distinct-victim artifact proving the claimed rung, or the claim downgraded to the rung the faulting access proves"
	case strings.HasPrefix(issue, packageLintPrimitiveRungUpgradePrefix):
		rec.Code = packageLintIssuePrimitiveRungUpgrade
		// impact-conversion is an autonomous-work class, so the hold-timeout enforcer and the
		// owner router treat this hold as loop work rather than an operator to-do.
		rec.BlockerClass = "impact-conversion"
		rec.Status = "hold"
		rec.RequiredArtifact = "same-victim PC-control or arbitrary-write-at-chosen-address artifact, or a complete claims.higher_rung_wall {evidence, alternate_shapings, root_cause}"
	case strings.HasPrefix(issue, packageLintRecoverableDoSNegPrefix):
		rec.Code = packageLintIssueRecoverableDoSNeg
		rec.BlockerClass = "insufficient-impact"
		rec.Status = "not-ready"
		rec.RequiredArtifact = "a distinct-victim artifact proving a primitive or a boundary bypass, or a typed impact claim (user_privesc / protected_bytes_read / security_decision_impact); otherwise do not submit -- recoverable DoS is NEG"
	case strings.HasPrefix(issue, packageLintHedgedImpactPrefix):
		rec.Code = packageLintIssueHedgedImpact
		rec.Severity = "warning"
		rec.BlockerClass = "report-accuracy"
		rec.Status = "gated-review"
	case issue == "package payload: missing apple/ upload directory":
		rec.Code = packageLintIssueMissingPayloadDir
		rec.BlockerClass = "legacy-layout"
		rec.Fixer = "package-lint -migrate-legacy"
	case issue == "package payload: apple/ is not a directory":
		rec.Code = packageLintIssuePayloadNotDir
		rec.BlockerClass = "legacy-layout"
	case strings.HasPrefix(low, "legacy root ") || strings.HasPrefix(low, "legacy apple/report.txt present"):
		rec.Code = packageLintIssueLegacyLayout
		rec.BlockerClass = "legacy-layout"
		rec.Fixer = "package-lint -migrate-legacy"
	case strings.HasPrefix(issue, "apple/REPORT.md: ") && strings.Contains(low, "no such file"):
		rec.Code = packageLintIssueMissingReport
		rec.BlockerClass = "content-missing"
		rec.RequiredArtifact = "apple/REPORT.md"
	case issue == "apple/REPORT.md: claims a packaged PoC/reproducer but apple/ contains no PoC source":
		rec.Code = packageLintIssueMissingPoCSource
		rec.BlockerClass = "poc-missing"
		rec.RequiredArtifact = "packaged PoC source under apple/poc or apple/xcode-poc"
	case issue == "apple/REPORT.md: states no packaged PoC/reproducer source is present":
		rec.Code = packageLintIssueMissingPoCSource
		rec.BlockerClass = "poc-missing"
		rec.RequiredArtifact = "packaged PoC source under apple/poc or apple/xcode-poc"
	case strings.HasPrefix(issue, "apple/REPORT.md: ") && strings.Contains(low, "claims "):
		rec.Code = packageLintIssueClaimContradiction
		rec.BlockerClass = "claim-contradiction"
		rec.RequiredArtifact = "evidence matching the report claim, or report downgraded to what evidence proves"
	case strings.HasPrefix(issue, "apple/EVIDENCE_MANIFEST.txt: missing:"):
		rec.Code = packageLintIssueMissingManifest
		rec.BlockerClass = "gate0-evidence"
		rec.RequiredArtifact = "non-empty apple/EVIDENCE_MANIFEST.txt with a bijective claim-to-evidence map"
	case issue == "apple/EVIDENCE_MANIFEST.txt: empty":
		rec.Code = packageLintIssueEmptyManifest
		rec.BlockerClass = "gate0-evidence"
		rec.RequiredArtifact = "non-empty apple/EVIDENCE_MANIFEST.txt with a bijective claim-to-evidence map"
	case strings.HasPrefix(issue, "apple/REPORT.md: ") &&
		(strings.Contains(low, "permission denied") ||
			strings.Contains(low, "is a directory") ||
			strings.Contains(low, "operation not permitted")):
		rec.Code = packageLintIssueReportReadError
		rec.BlockerClass = "content-missing"
	case strings.HasPrefix(issue, "PACKAGE_STATUS.json: unknown status "):
		rec.Code = packageLintIssueUnknownStatus
		rec.BlockerClass = "package-status"
		rec.Fixer = "package-status -status <canonical>"
	case issue == packageReportEditPlaceholderIssue:
		rec.Code = packageLintIssueEditPlaceholder
		rec.BlockerClass = "repackage-needed"
		rec.RequiredArtifact = "filled report text tied to named raw evidence"
	case issue == "apple/REPORT.md: exposes uncaptured/not-applicable Target Flag":
		rec.Code = packageLintIssueUncapturedTargetFlag
		rec.BlockerClass = "target-flag"
		rec.Status = "hold"
		rec.RequiredArtifact = "real Target Flag capture or FLAG_NOT_CAPTURED=hard_wall with complete conversion evidence"
	case issue == "EVIDENCE_MANIFEST.txt missing":
		rec.Code = packageLintIssueMissingManifest
		rec.BlockerClass = "gate0-evidence"
		rec.RequiredArtifact = "non-empty apple/EVIDENCE_MANIFEST.txt"
	case issue == "EVIDENCE_MANIFEST.txt empty":
		rec.Code = packageLintIssueEmptyManifest
		rec.BlockerClass = "gate0-evidence"
		rec.RequiredArtifact = "non-empty apple/EVIDENCE_MANIFEST.txt"
	case issue == "package zip: missing root submission ZIP":
		rec.Code = packageLintIssueMissingRootZip
		rec.Fixer = "package-lint -fix-zip-only"
	case issue == "package zip: multiple root ZIPs; keep exactly one submission ZIP":
		rec.Code = packageLintIssueMultipleRootZips
		rec.BlockerClass = "zip-layout"
	case strings.HasPrefix(issue, "package zip: unreadable "):
		rec.Code = packageLintIssueUnreadableZip
		rec.BlockerClass = "zip-layout"
	case issue == "package zip: contains legacy report.txt; migrate to REPORT.md and refresh ZIP":
		rec.Code = packageLintIssueZipLegacyLayout
		rec.BlockerClass = "legacy-layout"
		rec.Fixer = "package-lint -migrate-legacy"
	case strings.HasPrefix(issue, "package zip: contains internal QA/review file "):
		rec.Code = packageLintIssueZipInternalControlFile
		rec.Fixer = "package-lint -fix-zip-only"
	case issue == "package zip: missing REPORT.md":
		rec.Code = packageLintIssueZipMissingReport
		rec.Fixer = "package-lint -fix-zip-only"
	case strings.HasPrefix(issue, "package zip stale: referenced file present under apple/ on disk but absent from ZIP;"):
		rec.Code = packageLintIssueStaleZip
		rec.Fixer = "package-lint -fix-zip-only"
	case strings.HasPrefix(issue, "package zip: referenced file missing from ZIP: "):
		rec.Code = packageLintIssueZipMissingReference
		rec.BlockerClass = "gate0-evidence"
		rec.RequiredArtifact = "referenced package file exists under apple/ and is included in the root ZIP"
	case strings.HasPrefix(issue, "package zip: reference uses apple/ source prefix instead ZIP-root path: "):
		rec.Code = packageLintIssueZipMissingReference
		rec.BlockerClass = "zip-layout"
		rec.Fixer = "rewrite reference relative to ZIP root"
	case strings.HasPrefix(issue, "EVIDENCE_MANIFEST/report: uncurated strategy/work scratch evidence;"):
		rec.Code = packageLintIssueUncuratedScratchEvidence
		rec.Fixer = "package-lint -fix"
	case strings.HasPrefix(issue, "referenced file missing: "):
		rec.Code = packageLintIssueMissingReferencedFile
		rec.BlockerClass = "gate0-evidence"
		rec.RequiredArtifact = "referenced file produced under apple/"
	case strings.Contains(low, "manifest") && strings.Contains(low, "referenced file missing"):
		rec.Code = packageLintIssueMissingManifestReference
		rec.BlockerClass = "gate0-evidence"
		rec.RequiredArtifact = "manifest-referenced file produced under apple/"
	case strings.Contains(low, "resultcode/exit status") || strings.Contains(low, "resultcode") || strings.Contains(low, "return code"):
		rec.Code = packageLintIssuePoCReturnCodeOnly
		rec.BlockerClass = "gate0-evidence"
		rec.RequiredArtifact = "in-PoC observable side-effect verifier"
	case strings.Contains(low, "fixture") && strings.Contains(low, "fail-fast"):
		rec.Code = packageLintIssuePoCFixtureValidation
		rec.BlockerClass = "poc-validation"
		rec.RequiredArtifact = "fail-fast input existence validation before claimed success"
	case strings.HasPrefix(issue, "target-flag: stale package status/checklist contradicts captured commpage-user evidence"):
		rec.Code = packageLintIssueTargetFlagStaleStatus
		rec.BlockerClass = "target-flag"
		rec.Status = "hold"
		rec.RequiredArtifact = "captured commpage-user provenance audit reflected in package docs"
	case strings.HasPrefix(issue, "target-flag: user-level privilege escalation/root code execution package marked not_applicable"):
		rec.Code = packageLintIssueTargetFlagNeedsCapture
		rec.BlockerClass = "target-flag"
		rec.Status = "hold"
		rec.RequiredArtifact = "Commpage Target Flag crash log or explicit lower-tier exception"
	case strings.HasPrefix(issue, "target-flag INVALID (self-read fabrication):"):
		rec.Code = packageLintIssueTargetFlagSelfRead
		rec.BlockerClass = "target-flag-invalid"
		rec.Status = "hold"
		rec.RequiredArtifact = "distinct-victim target-flag capture or target_flag=not_applicable downgrade"
	case strings.HasPrefix(issue, "target-flag INVALID (non-unique flag value):"):
		rec.Code = packageLintIssueTargetFlagNonUniqueValue
		rec.BlockerClass = "target-flag-invalid"
		rec.Status = "hold"
		rec.RequiredArtifact = "per-target/per-boot unique flag capture, or target_flag=not_applicable with the primitive carrying the finding"
	case strings.HasPrefix(issue, "target-flag INVALID (invalid provenance):"):
		rec.Code = packageLintIssueTargetFlagInvalidProvenance
		rec.BlockerClass = "target-flag-invalid"
		rec.Status = "hold"
		rec.RequiredArtifact = "target flag provenance that does not read/embed commpage value into attacker input"
	case issue == "apple/REPORT.md: no Gate-0 runtime artifact named (.ips/.crash/.panic or marker-bearing log/txt/json/plist)":
		rec.Code = packageLintIssueNoRuntimeArtifact
		rec.BlockerClass = "gate0-evidence"
		rec.RequiredArtifact = "raw Gate-0 runtime artifact named from apple/REPORT.md"
	case strings.HasPrefix(issue, "submit-ready: root ZIP missing SIP-on QA evidence"):
		rec.Code = packageLintIssueSubmitReadySIPOnQA
		rec.BlockerClass = "sip-on-qa"
		rec.RequiredArtifact = "SIP-enabled verification artifact included in the root ZIP"
	case strings.HasPrefix(issue, "submit-ready: root ZIP missing SIP-off-only waiver") ||
		strings.HasPrefix(issue, "submit-ready: missing SIP-on QA evidence") ||
		strings.HasPrefix(issue, "submit-ready: QA_STATUS.json"):
		rec.Code = packageLintIssueSIPOffWaiver
		rec.BlockerClass = "sip-on-qa"
		rec.RequiredArtifact = "QA_STATUS.json SIP-off-only waiver with concrete Reason and Evidence, or SIP-on QA artifact"
	case strings.HasPrefix(issue, "apple/REPORT.md: title too long"):
		rec.Code = packageLintIssueReportTitleTooLong
		rec.BlockerClass = "report-structure"
		rec.RequiredArtifact = "a single-line title (<=140 chars) naming attacker, impact, and component"
	case strings.HasPrefix(issue, "apple/REPORT.md: missing required section "):
		rec.Code = packageLintIssueReportMissingSection
		rec.BlockerClass = "report-structure"
	case strings.HasPrefix(issue, "apple/REPORT.md: missing ") && strings.HasSuffix(issue, " metadata line"):
		rec.Code = packageLintIssueReportMissingMetadata
		rec.BlockerClass = "report-structure"
	case issue == "apple/REPORT.md: uses legacy plaintext headings instead of Apple package Markdown sections":
		rec.Code = packageLintIssueLegacyPlaintextHeadings
		rec.BlockerClass = "report-structure"
	case issue == "apple/REPORT.md: exposes internal APPLEWORM/Gate terminology":
		rec.Code = packageLintIssueInternalTerminology
		rec.BlockerClass = "report-structure"
	case strings.HasPrefix(issue, "apple/") && strings.Contains(issue, ": exposes internal/template language: "):
		rec.Code = packageLintIssueInternalTerminology
		rec.BlockerClass = "report-structure"
	case strings.HasPrefix(issue, "apple/") && strings.Contains(issue, ": exposes internal pipeline terminology: "):
		rec.Code = packageLintIssueInternalTerminology
		rec.BlockerClass = "report-structure"
	case strings.HasPrefix(issue, "apple/") && strings.Contains(issue, ": token-compressed Apple-facing text; "):
		rec.Code = packageLintIssueAppleFacingFragment
		rec.BlockerClass = "report-structure"
	case issue == "apple/REPORT.md: contains unbounded ANY/ever scope claim; narrow to proven evidence":
		rec.Code = packageLintIssueUnboundedScope
		rec.BlockerClass = "claim-scope"
	case strings.Contains(low, "xcode poc source contains placeholder marker") ||
		strings.Contains(low, "xcode-poc source contains placeholder marker"):
		rec.Code = packageLintIssueXcodePlaceholder
		rec.BlockerClass = "xcode-placeholder"
		rec.RequiredArtifact = "implemented Xcode PoC source without scaffold placeholders"
	case strings.Contains(low, "app sandbox reach package missing apple/xcode-poc"):
		rec.Code = packageLintIssueAppSandboxXcodeProject
		rec.BlockerClass = "app-sandbox-proof"
		rec.RequiredArtifact = "apple/xcode-poc Xcode project with source, entitlements, and build/run evidence"
	case strings.Contains(low, "app sandbox reach claim has xcode project but lacks real sandbox-enforcement proof"):
		rec.Code = packageLintIssueAppSandboxProof
		rec.BlockerClass = "app-sandbox-proof"
		rec.RequiredArtifact = "sandbox denied baseline evidence or explicit application.sb allow-list proof"
	case strings.Contains(low, "sandbox-exec simulation"):
		rec.Code = packageLintIssueSandboxExecSimulation
		rec.BlockerClass = "app-sandbox-proof"
		rec.RequiredArtifact = "real codesigned App Sandbox .app run or application.sb allow-list proof"
	case strings.Contains(low, "documentrevisions") && strings.Contains(low, "sip-on") && strings.Contains(low, "non-attacker-supplied"):
		rec.Code = packageLintIssueDocRevSIPOnContentAudit
		rec.BlockerClass = "sip-on-content-audit"
		rec.RequiredArtifact = "SIP-on distinct-app non-attacker-supplied content artifact"
	case strings.HasPrefix(issue, "app-sandbox protected-bytes claim lacks non-attacker-supplied sensitive content provenance:"):
		rec.Code = packageLintIssueInsufficientImpact
		rec.BlockerClass = "insufficient-impact"
		rec.Status = "hold"
		rec.RequiredArtifact = "non-attacker-supplied sensitive user data, protected-state mutation, or explicit lower-tier HOLD/chain-component decision"
	case strings.HasPrefix(issue, "app-sandbox impact claim missing structured sandbox_impact:") ||
		(strings.HasPrefix(issue, "app-sandbox impact ") && strings.Contains(issue, " is insufficient:")):
		rec.Code = packageLintIssueInsufficientImpact
		rec.BlockerClass = "insufficient-impact"
		rec.Status = "hold"
		rec.RequiredArtifact = "typed sandbox_impact victim-sensitive-data, memory-disclosure, security-state-change, authorization-bypass, or hold for conversion"

	case strings.HasPrefix(issue, "submit-ready: control_equivalent_behavior=true"):
		rec.Code = packageLintIssueInsufficientImpact
		rec.BlockerClass = "insufficient-impact"
		rec.Status = "hold"
		rec.RequiredArtifact = "new panic, leak, code-exec, protected-state mutation, or security-decision delta versus baseline/control"

	case strings.HasPrefix(issue, "submit-ready: leak/memory-disclosure claim lacks a valid leak oracle"):
		rec.Code = packageLintIssueInsufficientImpact
		rec.BlockerClass = "insufficient-impact"
		rec.Status = "hold"
		rec.RequiredArtifact = "guard-fill leak oracle proving the returned bytes are attacker-disjoint (claims.sipon_impact_confirmed=true or FOREIGN_MARKER_HIT>=1), or a HOLD/chain-component decision"

	case issue == "apple/REPORT.md: matches submitted/dead surface denylist":
		rec.Code = packageLintIssueSubmittedDeadSurface
		rec.BlockerClass = "submitted-duplicate"
		rec.Status = "suppressed"
		rec.Terminal = true
		rec.RequiredArtifact = "tier-changing protected bytes, Target Flag, or distinct-victim control"
	case strings.HasPrefix(low, "yield:"):
		rec.Code = packageLintIssueYieldUpgrade
		rec.BlockerClass = "yield-upgrade"
		rec.Status = "hold"
		rec.RequiredArtifact = "tier-changing artifact named by yield score"
		if strings.Contains(low, "do not package") && strings.Contains(low, "chain component") {
			rec.Code = packageLintIssueYieldChainComponent
			rec.BlockerClass = "chain-only"
			rec.RequiredArtifact = "protected bytes, Target Flag, distinct-victim control, or another chain-upgrade artifact"
			if strings.Contains(low, "metadata/path/history") {
				rec.BlockerClass = "chain-only-metadata-cleanup"
			}
		}
	case strings.HasPrefix(low, "analyst:"):
		rec.Code = packageLintIssueAnalystBlocker
		rec.BlockerClass = "analyst-review"
		rec.Status = "hold"
		rec.RequiredArtifact = "listed analyst rejection grounds fixed or explicit downgrade/quarantine"
		if strings.Contains(low, "verdict=reject-before-triage") && strings.Contains(low, "do not package") {
			// The analyst risk score is a substring-scored merit/tier heuristic whose
			// grounds (template placeholders, SIP-on replay, denied baseline) are
			// fixable upgrade work. It is NOT an evidence-integrity failure, so it is
			// neither terminal nor a quarantine trigger: a terminal analyst-reject
			// wrote hold+next_action=suppress that no actuator ever executes, leaving a
			// Gate-0 sandbox->root-deputy package in limbo past the 7d hold timeout
			// (1788649521-locked-device-LoginWindow-Siri, 2026-10-16).
			rec.Code = packageLintIssueAnalystReject
			rec.BlockerClass = "analyst-reject"
			rec.RequiredArtifact = "listed analyst rejection grounds fixed (filled report, SIP-on/default-runtime replay, denied baseline) or explicit lower-tier HOLD"
		}
	case strings.HasPrefix(low, "walled-package warning:"):
		rec.Code = packageLintIssueWalledWarning
		rec.Severity = "warning"
		rec.BlockerClass = "known-wall"
		rec.Status = "gated-review"
	case strings.Contains(low, " escalation lead ") && strings.Contains(low, " is walled"):
		rec.Code = packageLintIssueWalledBlocker
		rec.BlockerClass = "known-wall"
		rec.Status = "hold"
		rec.RequiredArtifact = "rewrite to proven ceiling or quarantine with structured wall reason"
	case strings.HasPrefix(issue, "COMPLETENESS.txt MISSING"):
		rec.Code = packageLintIssueCompletenessMissing
		rec.BlockerClass = "completeness-incomplete"
		rec.Status = "hold"
		rec.RequiredArtifact = "resolve all COMPLETENESS.txt MISSING items and re-run package-lint"
		if strings.Contains(low, "(poc blocker)") {
			rec.Code = packageLintIssueMissingPoCSource
			rec.BlockerClass = "poc-missing"
			rec.RequiredArtifact = "packaged PoC source + build/run command + runtime artifact; then re-run package-lint"
		}
	case strings.HasPrefix(issue, "package references already-submitted Apple report"):
		rec.Code = packageLintIssueDuplicateAppleReport
		rec.BlockerClass = "submitted-duplicate"
		rec.Status = "suppressed"
		rec.Terminal = true
		rec.RequiredArtifact = "tier-changing protected bytes, Target Flag, or distinct-victim control not covered by the existing report"
	}
	return rec
}

func packageLintIssueRecordsContain(records []packageLintIssue, codes ...packageLintIssueKind) bool {
	for _, rec := range records {
		for _, code := range codes {
			if rec.Code == code {
				return true
			}
		}
	}
	return false
}

func packageLintIssueRecordsAny(records []packageLintIssue, pred func(packageLintIssue) bool) bool {
	for _, rec := range records {
		if pred(rec) {
			return true
		}
	}
	return false
}

func packageLintIssueRecordsPrimaryBlockerClass(records []packageLintIssue) string {
	for _, rec := range records {
		if rec.Terminal && strings.TrimSpace(rec.BlockerClass) != "" {
			return rec.BlockerClass
		}
	}
	for _, rec := range records {
		switch rec.BlockerClass {
		case "target-flag-invalid", "submitted-duplicate", "analyst-reject", "gate0-evidence", "target-flag", "sip-on-content-audit":
			return rec.BlockerClass
		}
	}
	for _, rec := range records {
		if cls := strings.TrimSpace(rec.BlockerClass); cls != "" {
			return cls
		}
	}
	return ""
}

func packageLintIssueRecordsOwner(records []packageLintIssue) string {
	for _, rec := range records {
		if owner := strings.TrimSpace(rec.Owner); owner != "" {
			return owner
		}
	}
	return ""
}

func packageLintIssueRecordsAreInertScaffoldDraft(status string, records []packageLintIssue) bool {
	if strings.ToLower(strings.TrimSpace(status)) != "draft" || len(records) == 0 {
		return false
	}
	sawScaffoldResidue := false
	for _, rec := range records {
		if strings.TrimSpace(rec.Message) == "" {
			continue
		}
		switch rec.Code {
		case packageLintIssueEditPlaceholder, packageLintIssueMissingRootZip, packageLintIssueNoRuntimeArtifact, packageLintIssueXcodePlaceholder:
			sawScaffoldResidue = true
		case packageLintIssueUncapturedTargetFlag, packageLintIssueInternalTerminology, packageLintIssueAppleFacingFragment, packageLintIssueUncuratedScratchEvidence, packageLintIssueAnalystReject:
		default:
			return false
		}
	}
	return sawScaffoldResidue
}

func packageLintIssuesAreInertScaffoldDraft(status string, issues []string) bool {
	return packageLintIssueRecordsAreInertScaffoldDraft(status, packageLintIssueRecordsForMessages(issues))
}

func packageLintIssuesAreNonActionableFeedback(status string, issues []string) bool {
	records := packageLintIssueRecordsForMessages(issues)
	return packageLintIssueRecordsAreInertScaffoldDraft(status, records) ||
		packageIssueRecordsAreChainOnly(records) ||
		packageIssueRecordsAreChainComponentCleanup(records)
}
