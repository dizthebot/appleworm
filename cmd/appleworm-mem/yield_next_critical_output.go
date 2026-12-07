package main

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const (
	criticalOutputStaleLeadKey      = "capability-opportunity:critical-output-stale"
	criticalOutputStaleBudgetDays   = 7
	criticalOutputStaleBasePriority = 94
	criticalOutputStalePriorityStep = 15
	criticalOutputStaleMaxPriority  = 220
	// A hold whose PACKAGE_STATUS moved inside this window is being worked by
	// its own lane; the stale-output row leaves it there instead of racing it.
	criticalOutputTargetActiveWindow = 24 * time.Hour
)

type criticalOutputTransition struct {
	status string
	target string
	unix   int64
}

// criticalOutputTarget is one autonomously convertible hold package. Each
// target gets its own lease key so two no-progress holds cool that package
// only and the stale-output row rotates to the next hold, instead of one
// shared key cooling the whole forcing function.
type criticalOutputTarget struct {
	dir          string
	blockerClass string
	nextAction   string
	unix         int64
}

func yieldNextFromCriticalOutputStale(opts yieldNextOptions) []yieldNextItem {
	root := strings.TrimSpace(opts.PackageRoot)
	if root == "" {
		return nil
	}
	latest, activeReady, ok := criticalOutputLatestPackageTransition(root)
	if !ok || activeReady > 0 {
		return nil
	}
	now := time.Now().Unix()
	if latest.unix <= 0 || now <= latest.unix {
		return nil
	}
	ageDays := int((now - latest.unix) / (24 * 60 * 60))
	if ageDays < criticalOutputStaleBudgetDays {
		return nil
	}
	if target, ok := criticalOutputNextConversionTarget(root, now); ok {
		return []yieldNextItem{criticalOutputTargetItem(target, latest, ageDays)}
	}

	input := fmt.Sprintf("critical-output age=%dd last=%s %s active_ready=%d", ageDays, latest.status, latest.target, activeReady)
	oracle := "PACKAGE_STATUS.json transitions to submit-ready/triage-ready/sent, or the blocking conversion/package lane records complete typed hard-wall evidence"
	expected := "PACKAGE_STATUS transition to submit-ready/triage-ready/sent, or feedback observation with primitive, target, failed_step, alternate_shaping, root_cause"
	stopRule := "critical-output age falls under 7d, active submit-ready/triage-ready/gated-review package exists, or complete typed hard-wall evidence is recorded"
	progressMarker := "critical-output package transition age or typed hard-wall evidence changes"
	return []yieldNextItem{{
		Kind:     yieldQueueKindCapabilityOpportunity,
		Priority: criticalOutputStalePriority(ageDays),
		LeadKey:  criticalOutputStaleLeadKey,
		Stage:    "critical-output",
		Skill:    "feedback-loop-optimizer",
		NextCommand: fmt.Sprintf("./bin/appleworm-mem feedback action -lead %s -action-type meta-evolve -target %s -input %s -cheap-filter %s -oracle %s -expected-artifact %s -stop-rule %s -loop-kind proactive -loop-trigger critical-output-stale -progress-marker %s",
			shellQuote(criticalOutputStaleLeadKey),
			shellQuote("critical-output-stale"),
			shellQuote(input),
			shellQuote("no active ready package and latest submit-ready/triage-ready/sent transition is older than 7d"),
			shellQuote(oracle),
			shellQuote(expected),
			shellQuote(stopRule),
			shellQuote(progressMarker),
		),
		Why:              fmt.Sprintf("no submit-ready/triage-ready/sent package transition in %dd; last=%s %s", ageDays, latest.status, latest.target),
		RequiredArtifact: expected,
		RejectIf:         "pass spends cycle on unrelated hygiene or broad scouting while no Gate-0 conversion/package lane has a typed hard-wall observation",
		OracleContract: &yieldOracleContract{
			Kind:             "critical-output-stale",
			Target:           criticalOutputStaleLeadKey,
			RequiredArtifact: expected,
			RejectIf:         "no PACKAGE_STATUS transition and no complete typed hard-wall evidence",
			Oracle:           oracle,
			Metric:           "critical-output age under 7d or active submit-ready/triage-ready/gated-review count nonzero",
		},
		StopRule:       stopRule,
		LoopKind:       "proactive",
		LoopTrigger:    "critical-output-stale",
		ProgressMarker: progressMarker,
	}}
}

func criticalOutputTargetItem(target criticalOutputTarget, latest criticalOutputTransition, ageDays int) yieldNextItem {
	leadKey := criticalOutputTargetLeadKey(target.dir)
	statusPath := filepath.Join(target.dir, packageStatusJSONFilename)
	input := fmt.Sprintf("critical-output age=%dd last=%s %s; convert hold %s blocker_class=%s next_action=%s", ageDays, latest.status, latest.target, target.dir, target.blockerClass, target.nextAction)
	oracle := fmt.Sprintf("%s transitions to submit-ready/triage-ready, or this lane records complete typed hard-wall evidence for the package", statusPath)
	expected := "PACKAGE_STATUS transition to submit-ready/triage-ready for this package backed by a Gate-0 artifact, or feedback observation with primitive, target, failed_step, alternate_shaping, root_cause"
	stopRule := "this package reaches submit-ready/triage-ready, records complete typed hard-wall evidence, or two consecutive no-progress holds rotate the stale-output row to the next autonomous hold"
	progressMarker := fmt.Sprintf("%s status/blocker_class or typed hard-wall evidence changes", statusPath)
	return yieldNextItem{
		Kind:       yieldQueueKindCapabilityOpportunity,
		Priority:   criticalOutputStalePriority(ageDays),
		LeadKey:    leadKey,
		Stage:      "critical-output",
		Skill:      "feedback-loop-optimizer",
		PackageDir: target.dir,
		NextCommand: fmt.Sprintf("./bin/appleworm-mem feedback action -lead %s -action-type verify -target %s -input %s -cheap-filter %s -oracle %s -expected-artifact %s -stop-rule %s -loop-kind proactive -loop-trigger critical-output-stale -progress-marker %s",
			shellQuote(leadKey),
			shellQuote(target.dir),
			shellQuote(input),
			shellQuote("package is still hold, owner is not operator, and next_action is not suppress/retry-later"),
			shellQuote(oracle),
			shellQuote(expected),
			shellQuote(stopRule),
			shellQuote(progressMarker),
		),
		Why:              fmt.Sprintf("no submit-ready/triage-ready/sent package transition in %dd (last=%s %s); stalest autonomous hold %s is blocked on %s; next: %s", ageDays, latest.status, latest.target, target.dir, target.blockerClass, target.nextAction),
		RequiredArtifact: expected,
		RejectIf:         "pass edits source/control-plane, re-packages without a new Gate-0 artifact, or leaves the hold unchanged without typed hard-wall fields",
		OracleContract: &yieldOracleContract{
			Kind:             "critical-output-stale",
			Target:           leadKey,
			RequiredArtifact: expected,
			RejectIf:         "no PACKAGE_STATUS transition for this package and no complete typed hard-wall evidence",
			Oracle:           oracle,
			Metric:           "package status leaves hold for submit-ready/triage-ready, or typed hard-wall evidence recorded",
		},
		StopRule:       stopRule,
		LoopKind:       "proactive",
		LoopTrigger:    "critical-output-stale",
		ProgressMarker: progressMarker,
	}
}

func criticalOutputTargetLeadKey(dir string) string {
	return criticalOutputStaleLeadKey + ":" + filepath.Base(dir)
}

// criticalOutputNextConversionTarget picks the stalest hold that the loop may
// convert on its own. Holds touched inside the active window, and holds whose
// per-target lease already cooled, are skipped so the row keeps rotating.
func criticalOutputNextConversionTarget(root string, now int64) (criticalOutputTarget, bool) {
	entries, err := os.ReadDir(root)
	if err != nil {
		return criticalOutputTarget{}, false
	}
	activeWindow := int64(criticalOutputTargetActiveWindow / time.Second)
	var targets []criticalOutputTarget
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		dir := filepath.Join(root, entry.Name())
		rec := readPackageStatusFile(dir)
		status := strings.ToLower(strings.TrimSpace(rec.Status))
		if canonical, err := canonicalPackageStatus(status); err == nil {
			status = canonical
		}
		if status != "hold" || !criticalOutputHoldAutonomouslyConvertible(rec) {
			continue
		}
		unix := criticalOutputPackageStatusUnix(rec)
		if unix > 0 && now-unix < activeWindow {
			continue
		}
		if _, _, blocked := leadManifestHasNoProgressStatus(criticalOutputTargetLeadKey(dir)); blocked {
			continue
		}
		targets = append(targets, criticalOutputTarget{
			dir:          dir,
			blockerClass: firstNonEmpty([]string{strings.TrimSpace(rec.BlockerClass)}, "unclassified"),
			nextAction:   firstNonEmpty([]string{strings.TrimSpace(rec.NextAction)}, "classify the package blocker from package-lint/status fields"),
			unix:         unix,
		})
	}
	if len(targets) == 0 {
		return criticalOutputTarget{}, false
	}
	sort.SliceStable(targets, func(i, j int) bool {
		if targets[i].unix != targets[j].unix {
			return targets[i].unix < targets[j].unix
		}
		return targets[i].dir < targets[j].dir
	})
	return targets[0], true
}

// Operator-owned holds wait on a human decision; suppress and retry-later
// holds already carry a terminal or new-evidence-only verdict.
func criticalOutputHoldAutonomouslyConvertible(rec packageStatusRecord) bool {
	if strings.EqualFold(strings.TrimSpace(rec.Owner), "operator") || strings.EqualFold(strings.TrimSpace(rec.Owner), "external") {
		return false
	}
	if packageBlockerClassCategories[strings.ToLower(strings.TrimSpace(rec.BlockerClass))] == "dead" && !packageStatusAutonomousWorkBlockerClass(rec.BlockerClass) {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(rec.NextAction)) {
	case "suppress", "retry-later":
		return false
	}
	return true
}

func criticalOutputStalePriority(ageDays int) int {
	priority := criticalOutputStaleBasePriority
	if ageDays > criticalOutputStaleBudgetDays {
		priority += (ageDays - criticalOutputStaleBudgetDays) * criticalOutputStalePriorityStep
	}
	if priority > criticalOutputStaleMaxPriority {
		return criticalOutputStaleMaxPriority
	}
	return priority
}

func criticalOutputLatestPackageTransition(root string) (criticalOutputTransition, int, bool) {
	entries, err := os.ReadDir(root)
	if err != nil {
		return criticalOutputTransition{}, 0, false
	}
	var latest criticalOutputTransition
	activeReady := 0
	ok := false
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		dir := filepath.Join(root, entry.Name())
		rec := readPackageStatusFile(dir)
		status := strings.ToLower(strings.TrimSpace(rec.Status))
		if canonical, err := canonicalPackageStatus(status); err == nil {
			status = canonical
		}
		switch status {
		case "submit-ready", "triage-ready", "gated-review":
			activeReady++
		}
		switch status {
		case "submit-ready", "triage-ready", "gated-review", "sent":
			unix := criticalOutputPackageStatusUnix(rec)
			if unix <= 0 {
				continue
			}
			if !ok || unix > latest.unix {
				latest = criticalOutputTransition{status: status, target: dir, unix: unix}
				ok = true
			}
		}
	}
	return latest, activeReady, ok
}

func criticalOutputPackageStatusUnix(rec packageStatusRecord) int64 {
	if rec.UpdatedUnix > 0 {
		return rec.UpdatedUnix
	}
	if ts := strings.TrimSpace(rec.UpdatedAt); ts != "" {
		if parsed, err := time.Parse(time.RFC3339, ts); err == nil {
			return parsed.Unix()
		}
	}
	if p := strings.TrimSpace(rec.JSONPath); p != "" {
		if st, err := os.Stat(p); err == nil {
			return st.ModTime().Unix()
		}
	}
	return 0
}
