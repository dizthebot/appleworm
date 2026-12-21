package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/hazcod/appleworm/internal/huntstrategy/learning"
)

const packageStatusJSONFilename = "PACKAGE_STATUS.json"
const packageStatusReasonOperatorSet = "operator-set"

// packageStatusReasonAutonomousSet is the reason a hunter cycle's CLI status write records.
// The CLI default (operator-set) claims a human decision; a hunter cycle never makes one.
const packageStatusReasonAutonomousSet = "autonomous-set"

// packageStatusCLIProvenance is the attribution a CLI status write records.
type packageStatusCLIProvenance struct {
	Reason     string
	OwnerSetBy string
	Warnings   []string
}

// packageStatusCLIActorProvenance derives who a CLI status write is attributed to from the
// execution context instead of from flags the caller may have copied from docs. A hunter cycle
// runs with APPLEWORM_WORKER set (hunt-orchestrator cycle env). It cannot author an operator decision,
// so the operator-set default or claim becomes autonomous-set, an operator-ownership escalation
// is attributed to the cycle, and an operator claim is refused. Outside a hunter cycle (worker
// empty) the flags are recorded unchanged.
func packageStatusCLIActorProvenance(worker, reason string, reasonExplicit bool, owner, ownerReason, ownerSetBy string) (packageStatusCLIProvenance, error) {
	worker = strings.TrimSpace(worker)
	out := packageStatusCLIProvenance{Reason: strings.TrimSpace(reason), OwnerSetBy: strings.TrimSpace(ownerSetBy)}
	if worker == "" {
		return out, nil
	}
	if strings.EqualFold(strings.TrimSpace(ownerReason), "operator-claimed") {
		return out, fmt.Errorf("hunter cycle %s cannot record owner-reason operator-claimed (only the operator claims a package); use a typed human prerequisite: consent|gui-seat|hardware|credentials|portal-decision", worker)
	}
	if !reasonExplicit || out.Reason == "" || out.Reason == packageStatusReasonOperatorSet {
		if reasonExplicit && out.Reason == packageStatusReasonOperatorSet {
			out.Warnings = append(out.Warnings, fmt.Sprintf("hunter cycle %s cannot record an operator decision; reason operator-set recorded as %s", worker, packageStatusReasonAutonomousSet))
		}
		out.Reason = packageStatusReasonAutonomousSet
	}
	if out.OwnerSetBy != "" || strings.EqualFold(strings.TrimSpace(owner), "operator") {
		attributed := "hunter:" + worker
		if out.OwnerSetBy != "" && out.OwnerSetBy != attributed {
			out.Warnings = append(out.Warnings, fmt.Sprintf("owner-set-by %q recorded as %q (a hunter cycle attributes ownership changes to itself)", out.OwnerSetBy, attributed))
		}
		out.OwnerSetBy = attributed
	}
	return out, nil
}

// packageStatusReasonRedTeamComplete is the typed lifecycle authority for a
// human-reviewed package whose evidence/maximality decision is final. Heuristic
// scoring may inform review, but must not reopen this decision.
const packageStatusReasonRedTeamComplete = "redteam-complete"
const packageStatusReasonLabResourceHardwall = "lab-resource-hardwall"
const packageStatusReasonYieldScorePackageBlock = "yield-score-package-block"
const packageStatusReasonEvidenceIntegrityHold = "evidence-integrity-hold"
const packageStatusReasonPackageLintTerminal = "package-lint-terminal"
const packageStatusReasonImpactEvidenceAbsent = "impact-evidence-absent"
const packageStatusReasonEffectEvidenceAbsent = "effect-evidence-absent"

type packageStatusRecord struct {
	Status string `json:"status"`
	// Lead is the stable lead key this package belongs to. It is the only
	// rename-proof, unix-proof, strategy-proof dedup channel: package-dedup's
	// packageLeadKeys reads it, so a package minted once stays addressable by
	// lead through any later directory rename and through a later impact-upgrade
	// run that carries a different finding unix and strategy. Without it, such a
	// run mints a second scaffold dir for a lead that is already packaged.
	Lead          string `json:"lead,omitempty"`
	RawStatus     string `json:"raw_status,omitempty"`
	Note          string `json:"note,omitempty"`
	Reason        string `json:"reason,omitempty"`
	BlockerClass  string `json:"blocker_class,omitempty"`
	Owner         string `json:"owner,omitempty"`
	OwnerReason   string `json:"owner_reason,omitempty"`
	OwnerSetBy    string `json:"owner_set_by,omitempty"`
	OwnerSetUnix  int64  `json:"owner_set_unix,omitempty"`
	NextAction    string `json:"next_action,omitempty"`
	RequiredBase  string `json:"required_base,omitempty"`
	RequiredBuild string `json:"required_build,omitempty"`
	RequiredSIP   string `json:"required_sip,omitempty"`
	// BasePackage is the typed link from an addendum package to the SENT package it extends
	// (submissions/<dir>). Defined once here; the JS readers pass it through as base_package.
	BasePackage string `json:"base_package,omitempty"`
	UpdatedUnix int64  `json:"updated_unix,omitempty"`
	UpdatedAt   string `json:"updated_at,omitempty"`
	Path        string `json:"path,omitempty"`
	JSONPath    string `json:"json_path,omitempty"`
}

func init() {
	// The learning package's escalation lifecycle reads package owner/status through this normalizing
	// reader, so owner inference and status canonicalisation stay defined once, here.
	learning.PackageStatusReader = func(dir string) learning.PackageStatusView {
		rec := readPackageStatusFile(dir)
		view := learning.PackageStatusView{
			Dir:         dir,
			Status:      canonicalYieldNextPackageStatus(rec.Status),
			Owner:       rec.Owner,
			Lead:        rec.Lead,
			BasePackage: rec.BasePackage,
		}
		if at := packageStatusUpdatedAt(rec); !at.IsZero() {
			view.UpdatedUnix = at.Unix()
		}
		return view
	}
}

func cmdPackageStatus(args []string) {
	for _, a := range args {
		if a == "-sweep-unstageable" || a == "--sweep-unstageable" {
			cmdPackageStatusSweepUnstageable(args)
			return
		}
	}
	fs := flag.NewFlagSet("package-status", flag.ExitOnError)
	dir := fs.String("dir", ".", "submission package directory")
	status := fs.String("status", "", "draft|triage-ready|submit-ready|gated-review|sent|hold|not-ready|suppressed|follow-up-evidence|addendum-ready")
	note := fs.String("note", "", "optional status note, e.g. Apple ticket after sent")
	reason := fs.String("reason", packageStatusReasonOperatorSet, "reason token for this status change (e.g. operator-set, redteam-complete, lab-resource-hardwall, evidence-integrity-hold)")
	blockerClass := fs.String("blocker-class", "", "typed blocker class, e.g. repackage-needed, target-flag, sip-on-proof")
	owner := fs.String("owner", "", "operator|autonomous|external")
	ownerReason := fs.String("owner-reason", "", "human prerequisite for operator-owned hold: consent|gui-seat|hardware|credentials|portal-decision|operator-claimed")
	ownerSetBy := fs.String("owner-set-by", "", "actor asserting operator ownership")
	lead := fs.String("lead", "", "stable lead key this package belongs to (kept for rename-proof package dedup; existing value is preserved when omitted)")
	leadFallback := fs.String("lead-fallback", "", "semantic dedup key to persist when -lead is empty or a package-dir path (keeps dedup off re-minted dir references)")
	nextAction := fs.String("next-action", "", "runnable next action for autonomous blockers")
	requiredBase := fs.String("required-base", "", "typed Tart base name required to clear lab-base blockers (NONE clears it)")
	requiredBuild := fs.String("required-build", "", "typed macOS build required to clear lab-base blockers (NONE clears it)")
	requiredSIP := fs.String("required-sip", "", "typed SIP state required to clear lab-base blockers: on|off (NONE clears it)")
	basePackage := fs.String("base-package", "", "addendum-ready only: the existing SENT package (submissions/<dir>) this addendum package extends")
	jsonOut := fs.Bool("json", false, "emit JSON")
	_ = fs.Parse(args)

	if strings.TrimSpace(*status) == "" {
		rec := readPackageStatusFile(*dir)
		if *jsonOut {
			_ = json.NewEncoder(os.Stdout).Encode(rec)
			return
		}
		if rec.Status == "" {
			fmt.Println("package-status: unset")
			return
		}
		fmt.Printf("package-status: %s\n", rec.Status)
		if rec.Note != "" {
			fmt.Printf("note: %s\n", rec.Note)
		}
		if rec.BlockerClass != "" {
			fmt.Printf("blocker-class: %s\n", rec.BlockerClass)
		}
		if rec.Owner != "" {
			fmt.Printf("owner: %s\n", rec.Owner)
		}
		if rec.NextAction != "" {
			fmt.Printf("next-action: %s\n", rec.NextAction)
		}
		if rec.Lead != "" {
			fmt.Printf("lead: %s\n", rec.Lead)
		}
		if rec.RequiredBase != "" {
			fmt.Printf("required-base: %s\n", rec.RequiredBase)
		}
		if rec.RequiredBuild != "" {
			fmt.Printf("required-build: %s\n", rec.RequiredBuild)
		}
		if rec.RequiredSIP != "" {
			fmt.Printf("required-sip: %s\n", rec.RequiredSIP)
		}
		return
	}

	canon, err := canonicalPackageStatus(*status)
	if err != nil {
		fmt.Fprintln(os.Stderr, "package-status:", err)
		os.Exit(2)
	}
	*lead = resolvePackageLead(*lead, *leadFallback)
	if !packageStatusHasSentIdentity(canon, *lead, readPackageStatusFile(*dir).Lead) {
		fmt.Fprintln(os.Stderr, "package-status: sent requires -lead (no stable lead is recorded for this package)")
		os.Exit(2)
	}
	if sip := strings.ToLower(strings.TrimSpace(*requiredSIP)); sip != "" && sip != "on" && sip != "off" {
		fmt.Fprintln(os.Stderr, "package-status: -required-sip must be on or off")
		os.Exit(2)
	}
	if packageStatusRequiresValidation(canon) {
		if issues := packageLintIssuesForStatusLead(*dir, canon, *lead); len(issues) > 0 {
			if rec, ok := writePackageStatusValidationFailure(*dir, canon, issues); ok {
				fmt.Fprintf(os.Stderr, "package-status: %s blocked by package QA; auto-fixed status=%s: %s\n", canon, rec.Status, packageLintIssueSummary(issues, 3))
			} else {
				fmt.Fprintf(os.Stderr, "package-status: %s blocked by package QA: %s\n", canon, packageLintIssueSummary(issues, 3))
			}
			os.Exit(1)
		}
	}
	reasonExplicit := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "reason" {
			reasonExplicit = true
		}
	})
	prov, err := packageStatusCLIActorProvenance(os.Getenv("APPLEWORM_WORKER"), *reason, reasonExplicit, *owner, *ownerReason, *ownerSetBy)
	if err != nil {
		fmt.Fprintln(os.Stderr, "package-status:", err)
		os.Exit(2)
	}
	for _, warning := range prov.Warnings {
		fmt.Fprintln(os.Stderr, "package-status:", warning)
	}
	if err := packageStatusCLITypedHoldError(*dir, packageStatusRecord{
		Status:       canon,
		Reason:       prov.Reason,
		BlockerClass: *blockerClass,
		Owner:        *owner,
		OwnerReason:  *ownerReason,
		OwnerSetBy:   prov.OwnerSetBy,
		NextAction:   *nextAction,
	}); err != nil {
		fmt.Fprintln(os.Stderr, "package-status:", err)
		os.Exit(2)
	}
	rec := writePackageStatusRecord(*dir, packageStatusRecord{
		Status:        canon,
		Note:          *note,
		Reason:        prov.Reason,
		BlockerClass:  *blockerClass,
		Owner:         *owner,
		OwnerReason:   *ownerReason,
		OwnerSetBy:    prov.OwnerSetBy,
		NextAction:    *nextAction,
		Lead:          *lead,
		RequiredBase:  *requiredBase,
		RequiredBuild: *requiredBuild,
		RequiredSIP:   *requiredSIP,
		BasePackage:   *basePackage,
	})
	if *jsonOut {
		_ = json.NewEncoder(os.Stdout).Encode(rec)
		return
	}
	fmt.Printf("package-status: %s\n", rec.Status)
	fmt.Printf("path: %s\n", rec.Path)
}

// packageStatusCLITypedHoldError refuses to mint an untyped operator/external
// hold. A non-terminal blocking status (hold, not-ready) owned by a human or an
// external party is only a valid overseer state when it names a typed
// blocker_class and a next_action (OVERSEER ACTION STATE INVARIANT); otherwise
// the package sits in unhealthy limbo that enforce_package_hold_timeout.py can
// only report as "operator-expired-untyped" days later. Autonomous holds are
// exempt: the package-upgrade router owns them and infers their next action.
func packageStatusCLITypedHoldError(dir string, rec packageStatusRecord) error {
	if strings.TrimSpace(rec.Owner) == "" && strings.TrimSpace(rec.Reason) == packageStatusReasonOperatorSet &&
		packageStatusBlockingOwnerState(rec.Status) &&
		strings.TrimSpace(rec.BlockerClass) == "" && strings.TrimSpace(rec.NextAction) == "" {
		return fmt.Errorf("%s with implicit operator-set reason requires -blocker-class and -next-action", rec.Status)
	}
	if strings.EqualFold(strings.TrimSpace(rec.Owner), "operator") && packageStatusBlockingOwnerState(rec.Status) &&
		(!packageStatusValidOperatorReason(rec.OwnerReason) || strings.TrimSpace(rec.OwnerSetBy) == "") {
		return fmt.Errorf("%s owner=operator requires -owner-reason (typed human prerequisite) and -owner-set-by", rec.Status)
	}
	if strings.EqualFold(strings.TrimSpace(rec.Owner), "operator") && packageStatusBlockingOwnerState(rec.Status) {
		rec.OwnerSetUnix = time.Now().Unix()
	}
	switch strings.ToLower(strings.TrimSpace(rec.Status)) {
	case "hold", "not-ready":
	default:
		return nil
	}
	normalizePackageStatusRecord(dir, &rec)
	if bc := strings.TrimSpace(rec.BlockerClass); bc != "" && !packageBlockerClassKnown(bc) {
		return fmt.Errorf("%s blocker_class %q is not in the typed vocabulary (cmd/appleworm-mem/package_blocker_classes.json; or a *-absent/*-unavailable resource class); an untyped class is invisible to the shipping-blocker census. Allowed: %s", rec.Status, bc, strings.Join(packageBlockerClassNames(), ","))
	}
	if rec.Owner != "operator" && rec.Owner != "external" {
		return nil
	}
	if rec.BlockerClass != "" && rec.NextAction != "" {
		return nil
	}
	return fmt.Errorf("%s owned by %s requires -blocker-class and -next-action (got blocker_class=%q next_action=%q); an untyped human-owned hold is limbo", rec.Status, rec.Owner, rec.BlockerClass, rec.NextAction)
}

func packageStatusBlockingOwnerState(status string) bool {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "hold", "not-ready":
		return true
	default:
		return false
	}
}

func packageStatusValidOperatorReason(reason string) bool {
	switch strings.ToLower(strings.TrimSpace(reason)) {
	case "consent", "gui-seat", "hardware", "credentials", "portal-decision", "operator-claimed":
		return true
	default:
		return false
	}
}

func packageStatusAttributedOperatorOwner(rec packageStatusRecord) bool {
	return strings.EqualFold(strings.TrimSpace(rec.Owner), "operator") &&
		packageStatusValidOperatorReason(rec.OwnerReason) && strings.TrimSpace(rec.OwnerSetBy) != "" && rec.OwnerSetUnix > 0
}

func packageStatusExternalResourceClass(class string) bool {
	bc := strings.ToLower(strings.TrimSpace(class))
	if category, known := packageBlockerClassCategories[bc]; known {
		return category == "hardware-gated" || bc == "external-admission" || bc == "lab-base-absent"
	}
	return strings.HasSuffix(bc, "-hardware-absent") || strings.HasSuffix(bc, "-absent") || strings.HasSuffix(bc, "-unavailable")
}

func packageStatusHasSentIdentity(status, suppliedLead, recordedLead string) bool {
	return status != "sent" || strings.TrimSpace(suppliedLead) != "" || strings.TrimSpace(recordedLead) != ""
}

func packageStatusRequiresValidation(status string) bool {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "triage-ready", "gated-review", "submit-ready", "follow-up-evidence", "addendum-ready", "sent":
		return true
	default:
		return false
	}
}

func writePackageStatusValidationFailure(dir, attemptedStatus string, issues []string) (packageStatusRecord, bool) {
	records := packageLintIssueRecordsForMessages(issues)
	newStatus := packageProblematicStatusForIssueRecords(records)
	if newStatus == "" {
		return packageStatusRecord{}, false
	}
	existing := readPackageStatusFile(dir)
	blockerClass := firstNonEmpty([]string{packageLintIssueRecordsPrimaryBlockerClass(records), existing.BlockerClass}, "")
	nextAction := existing.NextAction
	if strings.TrimSpace(existing.BlockerClass) != blockerClass {
		nextAction = ""
	}
	rec := packageStatusRecord{
		Status:       newStatus,
		Note:         packageAutoResolveNote(attemptedStatus, issues),
		Reason:       packageStatusReasonLintAutoBlocked,
		BlockerClass: blockerClass,
		Owner:        firstNonEmpty([]string{packageLintIssueRecordsOwner(records), existing.Owner}, ""),
		NextAction:   nextAction,
	}
	return writePackageStatusRecord(dir, rec), true
}

func canonicalPackageStatus(raw string) (string, error) {
	s := strings.ToLower(strings.TrimSpace(raw))
	s = strings.NewReplacer("_", "-", " ", "-").Replace(s)
	switch s {
	case "submit", "submit-ready", "submission-ready", "ready-to-submit", "submit-ready-followup", "submit-ready-follow-up", "followup-ready", "follow-up-ready":
		return "submit-ready", nil
	case "triage-ready", "review-ready":
		return "triage-ready", nil
	case "gated", "gated-review", "blocked":
		return "gated-review", nil
	case "sent", "submitted", "apple-submitted":
		return "sent", nil
	case "duplicate-sent", "duplicate-submitted":
		return "duplicate-sent", nil
	case "duplicate-suppressed":
		return "duplicate-suppressed", nil
	case "quarantine", "quarantined":
		return "quarantined", nil
	case "follow-up", "followup", "follow-up-evidence":
		return "follow-up-evidence", nil
	case "addendum", "addendum-ready":
		return "addendum-ready", nil
	case "draft", "hold", "not-ready", "suppressed":
		return s, nil
	case "rejected", "no-security-issue", "apple-no-security-issue", "closed-no-security-issue", "not-a-security-issue":
		return "suppressed", nil
	case "non-viable", "nonviable", "not-viable":
		// A KILLED-FP / non-submittable package is terminal and suppressed from
		// the submission queue. The learning layer (static_leads.go) and the
		// appleworm-submission-lifecycle skill already treat non-viable as terminal;
		// this chokepoint is where that recognition was missing, so a package the
		// hunter marked non-viable fell through to an unrecognized RawStatus and
		// re-ranked as top package-repair work (actionability rot). The reason
		// field (e.g. killed-fp-producer-bug, killed-fp-duplicate) carries the
		// distinction for analytics.
		return "suppressed", nil
	default:
		return "", fmt.Errorf("unknown status %q", raw)
	}
}

func canonicalPackageStatusLoose(raw string) (status, detail string, ok bool) {
	value := strings.TrimSpace(raw)
	if value == "" {
		return "", "", false
	}
	if canon, err := canonicalPackageStatus(value); err == nil {
		return canon, "", true
	}
	fields := strings.Fields(value)
	if len(fields) == 0 {
		return "", "", false
	}
	if canon, err := canonicalPackageStatus(fields[0]); err == nil {
		return canon, strings.TrimSpace(strings.TrimPrefix(value, fields[0])), true
	}
	return "", "", false
}

func readPackageStatusFile(dir string) packageStatusRecord {
	jsonPath := filepath.Join(dir, packageStatusJSONFilename)
	if raw, err := os.ReadFile(jsonPath); err == nil {
		var rec packageStatusRecord
		if json.Unmarshal(raw, &rec) == nil {
			rec.JSONPath = jsonPath
			rec.Path = jsonPath
			normalizePackageStatusRecord(dir, &rec)
			return rec
		}
		return packageStatusRecord{RawStatus: "invalid-json", Path: jsonPath, JSONPath: jsonPath}
	}
	return packageStatusRecord{Path: jsonPath, JSONPath: jsonPath}
}

func writePackageStatusFile(dir, status, note string) packageStatusRecord {
	return writePackageStatusFileWithReason(dir, status, note, "")
}

func writePackageStatusFileWithReason(dir, status, note, reason string) packageStatusRecord {
	return writePackageStatusRecord(dir, packageStatusRecord{
		Status: status,
		Note:   note,
		Reason: reason,
	})
}

func packageStatusRecordSemanticEqual(a, b packageStatusRecord) bool {
	return a.Status == b.Status &&
		a.RawStatus == b.RawStatus &&
		a.Note == b.Note &&
		a.Reason == b.Reason &&
		a.BlockerClass == b.BlockerClass &&
		a.Owner == b.Owner &&
		a.OwnerReason == b.OwnerReason &&
		a.OwnerSetBy == b.OwnerSetBy &&
		a.OwnerSetUnix == b.OwnerSetUnix &&
		a.NextAction == b.NextAction &&
		a.Lead == b.Lead &&
		a.RequiredBase == b.RequiredBase &&
		a.RequiredBuild == b.RequiredBuild &&
		a.RequiredSIP == b.RequiredSIP &&
		a.BasePackage == b.BasePackage
}

func writePackageStatusRecord(dir string, rec packageStatusRecord) packageStatusRecord {
	rec.Status = strings.TrimSpace(rec.Status)
	rec.RawStatus = strings.TrimSpace(rec.RawStatus)
	rec.Note = strings.TrimSpace(rec.Note)
	rec.Reason = strings.TrimSpace(rec.Reason)
	rec.BlockerClass = strings.TrimSpace(rec.BlockerClass)
	rec.Owner = strings.TrimSpace(rec.Owner)
	rec.OwnerReason = strings.TrimSpace(rec.OwnerReason)
	rec.OwnerSetBy = strings.TrimSpace(rec.OwnerSetBy)
	rec.NextAction = strings.TrimSpace(rec.NextAction)
	rec.Lead = strings.TrimSpace(rec.Lead)
	rec.RequiredBase = strings.TrimSpace(rec.RequiredBase)
	rec.RequiredBuild = strings.TrimSpace(rec.RequiredBuild)
	rec.RequiredSIP = strings.TrimSpace(rec.RequiredSIP)
	rec.BasePackage = learning.NormalizeBasePackage(rec.BasePackage)
	existing := readPackageStatusFile(dir)
	if rec.Owner == "operator" && rec.OwnerReason == "" && packageStatusAttributedOperatorOwner(existing) {
		rec.OwnerReason, rec.OwnerSetBy, rec.OwnerSetUnix = existing.OwnerReason, existing.OwnerSetBy, existing.OwnerSetUnix
	}
	if rec.Owner != "" && rec.OwnerSetBy != "" && rec.OwnerSetUnix == 0 {
		rec.OwnerSetUnix = time.Now().Unix()
	}
	// An omitted -lead (and every internal writer that does not carry one) must
	// never erase a lead already recorded for this package.
	if rec.Lead == "" {
		rec.Lead = strings.TrimSpace(existing.Lead)
	}
	if strings.EqualFold(rec.RequiredBase, packageStatusClearSentinel) {
		rec.RequiredBase = ""
	} else if rec.RequiredBase == "" {
		rec.RequiredBase = strings.TrimSpace(existing.RequiredBase)
	}
	if strings.EqualFold(rec.RequiredBuild, packageStatusClearSentinel) {
		rec.RequiredBuild = ""
	} else if rec.RequiredBuild == "" {
		rec.RequiredBuild = strings.TrimSpace(existing.RequiredBuild)
	}
	if strings.EqualFold(rec.RequiredSIP, packageStatusClearSentinel) {
		rec.RequiredSIP = ""
	} else if rec.RequiredSIP == "" {
		rec.RequiredSIP = strings.TrimSpace(existing.RequiredSIP)
	}
	if rec.BasePackage == "" {
		rec.BasePackage = learning.NormalizeBasePackage(existing.BasePackage)
	}
	rec.JSONPath = filepath.Join(dir, packageStatusJSONFilename)
	rec.Path = rec.JSONPath
	normalizePackageStatusRecord(dir, &rec)

	// Avoid rewriting the file (and bumping timestamps) when nothing meaningful
	// has changed. This stops autonomous loops from churning PACKAGE_STATUS.json
	// and re-triggering Slack readiness notifications.
	if existing.Path != "" && packageStatusRecordSemanticEqual(existing, rec) && !packageStatusDiskOwnerDiffers(dir, rec.Owner) {
		return existing
	}

	now := time.Now().UTC()
	rec.UpdatedUnix = now.Unix()
	rec.UpdatedAt = now.Format(time.RFC3339)
	if err := withPackageStatusLock(dir, func() error {
		j, err := json.MarshalIndent(rec, "", "  ")
		if err != nil {
			return err
		}
		return atomicWritePackageFile(rec.Path, append(j, '\n'), 0o644)
	}); err != nil {
		fmt.Fprintln(os.Stderr, "package-status:", err)
		os.Exit(1)
	}
	return rec
}

func packageStatusDiskOwnerDiffers(dir, normalizedOwner string) bool {
	raw, err := os.ReadFile(filepath.Join(dir, packageStatusJSONFilename))
	if err != nil {
		return false
	}
	var disk struct {
		Owner string `json:"owner"`
	}
	if json.Unmarshal(raw, &disk) != nil {
		return false
	}
	return strings.ToLower(strings.TrimSpace(disk.Owner)) != normalizedOwner
}

func normalizePackageStatusRecord(dir string, rec *packageStatusRecord) {
	status := strings.TrimSpace(rec.Status)
	explicitOwner := strings.TrimSpace(rec.Owner) != ""
	rec.Status = ""
	if status != "" {
		if canon, err := canonicalPackageStatus(status); err == nil {
			rec.Status = canon
		} else if rec.RawStatus == "" {
			rec.RawStatus = status
		}
	}
	rec.RawStatus = strings.TrimSpace(rec.RawStatus)
	rec.Reason = strings.TrimSpace(rec.Reason)
	rec.BlockerClass = strings.ToLower(strings.TrimSpace(rec.BlockerClass))
	rec.Owner = strings.ToLower(strings.TrimSpace(rec.Owner))
	rec.OwnerReason = strings.ToLower(strings.TrimSpace(rec.OwnerReason))
	rec.OwnerSetBy = strings.TrimSpace(rec.OwnerSetBy)
	rec.NextAction = strings.TrimSpace(rec.NextAction)
	rec.RequiredBase = strings.TrimSpace(rec.RequiredBase)
	rec.RequiredBuild = strings.TrimSpace(rec.RequiredBuild)
	rec.RequiredSIP = strings.ToLower(strings.TrimSpace(rec.RequiredSIP))
	if rec.BlockerClass == "" {
		rec.BlockerClass = inferPackageStatusBlockerClass(*rec)
	}
	if rec.Owner == "" {
		rec.Owner = inferPackageStatusOwner(*rec)
	}
	if packageStatusBlockingOwnerState(rec.Status) && rec.Owner == "operator" && !packageStatusAttributedOperatorOwner(*rec) {
		rec.Owner = "autonomous"
		if packageStatusExternalResourceClass(rec.BlockerClass) {
			rec.Owner = "external"
		}
		rec.OwnerReason, rec.OwnerSetBy, rec.OwnerSetUnix = "", "", 0
	}
	if !explicitOwner && !packageStatusTerminal(rec.Status) && (rec.Owner == "operator" || rec.Owner == "external") &&
		packageStatusAutonomousWorkBlockerClass(rec.BlockerClass) {
		// The typed blocker class names work APPLEWORM itself performs. An owner of
		// operator/external is only a contradiction when it was inferred from the
		// package-status CLI default -reason=operator-set. An explicit owner field
		// is authoritative and must not be reopened into autonomous package work.
		rec.Owner = "autonomous"
	}
	if rec.NextAction == "" && rec.Owner == "autonomous" && !packageStatusTerminal(rec.Status) {
		rec.NextAction = inferPackageStatusNextAction(dir, *rec)
	}
}

// packageStatusAutonomousWorkBlockerClass reports whether a typed package
// blocker class names work the autonomous loop performs (evidence/ZIP
// repackaging, PoC
// materialization, oracle validity, SIP-on replay on the Tart lab, impact
// conversion). External/operator classes (external-admission, hardware,
// credentials, target-flag provenance audit, operator review) are excluded and
// keep whatever owner was written. package-lint is excluded too: an operator
// may deliberately park pure lint churn (TestYieldNextSuppressesOperatorSetHold). Mirrored by AUTONOMOUS_WORK_BLOCKER_CLASSES
// in scripts/enforce_package_hold_timeout.py.
func packageStatusAutonomousWorkBlockerClass(class string) bool {
	switch strings.ToLower(strings.TrimSpace(class)) {
	case "repackage-needed", "poc-missing", "oracle-validity",
		"impact-conversion", "insufficient-impact", "sip-on-proof":
		return true
	default:
		return false
	}
}

func packageStatusTerminal(status string) bool {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "sent", "suppressed", "duplicate-sent", "duplicate-suppressed", "follow-up-evidence", "addendum-ready", "quarantined":
		return true
	default:
		return false
	}
}

func inferPackageStatusBlockerClass(rec packageStatusRecord) string {
	reason := strings.ToLower(strings.TrimSpace(rec.Reason))
	switch {
	case strings.TrimSpace(rec.Reason) == packageStatusReasonLintAutoBlocked:
		return "package-lint"
	case reason == "repackage-needed" || reason == "package-repair" || reason == "curated-repackage-needed":
		return "repackage-needed"
	case reason == "package-lint" || reason == "package-lint-blocker" || reason == "lint-auto-blocked":
		return "package-lint"
	case reason == "target-exact-vm-base-missing" || reason == "lab-base-absent":
		return "lab-base-absent"
	case reason == "target-flag" || reason == "target-flag-invalid" || reason == "target-flag-provenance":
		return "target-flag"
	case reason == "sip-on-proof" || reason == "sip-on-qa":
		return "sip-on-proof"
	case reason == "apple-no-security-issue" || reason == "no-security-issue" || reason == "closed-no-security-issue" || reason == "not-a-security-issue":
		return "no-security-issue"
	default:
		return ""
	}
}

func packageStatusTextNamesActivePackageLintBlocker(text string) bool {
	if containsAny(text, "package-lint clean", "package-lint ok", "package-lint pass", "package-lint resolved") {
		return false
	}
	return containsAny(text, "blocked", "blocker", "failed", "fail", "issue", "missing", "stale", "auto-blocked", "lint-auto-blocked")
}

func inferPackageStatusOwner(rec packageStatusRecord) string {
	reason := strings.TrimSpace(rec.Reason)
	switch {
	case reason == packageStatusReasonOperatorSet || reason == packageStatusReasonLabResourceHardwall || reason == packageStatusReasonYieldScorePackageBlock || reason == packageStatusReasonEvidenceIntegrityHold:
		return "operator"
	case reason == packageStatusReasonLintAutoResolved:
		// Gate-4 content complete + package-lint clean: by construction no
		// autonomous repair step remains, only human red-team / portal review
		// before submit-ready. Owner is the operator handoff. Without this the
		// gated-review row has owner="" and pipeline-metrics re-alerts it as an
		// active autonomous package blocker every pass (structured-owner signal,
		// not the brittle free-text note substring packageStatusReviewOnly uses).
		return "operator"
	case reason == "apple-no-security-issue" || reason == "no-security-issue" || reason == "closed-no-security-issue" || reason == "not-a-security-issue":
		return "operator"
	case reason == packageStatusReasonLintAutoBlocked || reason == packageStatusReasonPackageLintTerminal || reason == packageStatusReasonAutonomousSet || strings.HasPrefix(reason, "auto-blocked"):
		return "autonomous"
	}
	switch rec.BlockerClass {
	case "repackage-needed", "package-lint", "lab-base-absent":
		return "autonomous"
	}
	return ""
}

func inferPackageStatusNextAction(dir string, rec packageStatusRecord) string {
	switch rec.BlockerClass {
	case "repackage-needed", "package-lint":
		return fmt.Sprintf("./bin/appleworm-mem package-lint -dir %s -fix; ./bin/appleworm-mem package-lint -dir %s", shellQuote(dir), shellQuote(dir))
	case "insufficient-impact":
		requiredArtifact := "non-attacker-supplied sensitive user data, protected-state mutation, or explicit lower-tier HOLD/chain-component decision"
		return fmt.Sprintf("./bin/appleworm-mem yield-plan stage -text %s && ./bin/appleworm-mem workspace -lead %s -surface %s -json",
			shellQuote(filepath.Base(filepath.Clean(dir))+" "+requiredArtifact), shellQuote(filepath.Base(filepath.Clean(dir))), shellQuote(dir))
	default:
		return ""
	}
}

func withPackageStatusLock(dir string, fn func() error) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	lockPath := filepath.Join(dir, ".PACKAGE_STATUS.lock")
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o644)
	if err != nil {
		return err
	}
	defer f.Close()
	timeout := 15 * time.Second
	if raw := strings.TrimSpace(os.Getenv("APPLEWORM_PACKAGE_STATUS_LOCK_TIMEOUT_MS")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 {
			timeout = time.Duration(n) * time.Millisecond
		}
	}
	deadline := time.Now().Add(timeout)
	sleep := 25 * time.Millisecond
	for {
		err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			defer syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
			return fn()
		}
		if err != syscall.EWOULDBLOCK && err != syscall.EAGAIN {
			return err
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("lock timeout after %s: %s", timeout.Round(time.Millisecond), lockPath)
		}
		time.Sleep(sleep)
		if sleep < 250*time.Millisecond {
			sleep *= 2
		}
	}
}

func atomicWritePackageFile(path string, data []byte, perm os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}
