package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/hazcod/appleworm/internal/huntstrategy/learning"
)

// Sent-ticket addendum lane.
//
// A finding Apple has already been sent can later reach a HIGHER-tier runtime artifact. Tier upgrades on
// a sent ticket are only paid if an addendum is filed before Apple sets the award, but every package
// upgrade producer targets HOLD packages. This file closes the loop with typed signals only:
//
//   - the link from an escalation to the sent package it builds on is Escalation.BasePackage
//     (observe -base-package / escalate-link-base-package), never inferred from prose;
//   - the addendum is ALWAYS a NEW package dir carrying PACKAGE_STATUS base_package; the sent
//     package's own status is never mutated;
//   - one impact-upgrade row is emitted per (sent package, linked escalation) until a newer
//     addendum-ready (or sent) package naming that base exists.

const addendumPackageRoot = "submissions"

// validateSentBasePackage resolves pkg under root and requires an existing package dir whose
// PACKAGE_STATUS is sent. It returns the normalized "submissions/<dir>" key.
func validateSentBasePackage(root, pkg string) (string, error) {
	key := learning.NormalizeBasePackage(pkg)
	if key == "" {
		return "", fmt.Errorf("base package is empty")
	}
	dir := filepath.Join(root, filepath.Base(key))
	info, err := os.Stat(dir)
	if err != nil || !info.IsDir() {
		return "", fmt.Errorf("base package %s does not exist under %s", key, root)
	}
	if status := canonicalYieldNextPackageStatus(readPackageStatusFile(dir).Status); status != "sent" {
		return "", fmt.Errorf("base package %s has status %q; only a sent package can be an addendum base", key, status)
	}
	return key, nil
}

// cmdEscalateLinkBasePackage sets or clears the typed escalation -> sent package link (backfill path).
func cmdEscalateLinkBasePackage(args []string) {
	fs := flag.NewFlagSet("escalate-link-base-package", flag.ExitOnError)
	lead := fs.String("lead", "", "escalation lead key to link")
	pkg := fs.String("package", "", "sent package dir (submissions/<dir>)")
	clearLink := fs.Bool("clear", false, "clear the link instead of setting it")
	dryRun := fs.Bool("dry-run", false, "validate and report the addendum row that would be emitted; write nothing")
	root := fs.String("package-root", addendumPackageRoot, "submissions root")
	_ = fs.Parse(args)
	if strings.TrimSpace(*lead) == "" {
		fmt.Fprintln(os.Stderr, "escalate-link-base-package: -lead required")
		os.Exit(2)
	}
	var target *learning.Escalation
	for _, e := range learning.ListEscalations("") {
		if e.LeadKey == strings.TrimSpace(*lead) {
			e := e
			target = &e
			break
		}
	}
	if target == nil {
		fmt.Fprintf(os.Stderr, "escalate-link-base-package: no escalation %q\n", *lead)
		os.Exit(1)
	}
	if *clearLink {
		if *dryRun {
			fmt.Printf("dry-run: would clear base_package on %s (was %q)\n", target.LeadKey, target.BasePackage)
			return
		}
		learning.SetEscalationBasePackage(target.LeadKey, "")
		fmt.Println("cleared")
		return
	}
	key, err := validateSentBasePackage(*root, *pkg)
	if err != nil {
		fmt.Fprintln(os.Stderr, "escalate-link-base-package:", err)
		os.Exit(2)
	}
	if *dryRun {
		preview := *target
		preview.BasePackage = key
		rows := sentPackageAddendumItems(*root, []learning.Escalation{preview})
		fmt.Printf("dry-run: would link %s -> %s (stage=%s last_progress_unix=%d)\n", target.LeadKey, key, target.Stage, target.LastProgressUnix)
		fmt.Printf("dry-run: addendum rows emitted by the producer after this link: %d\n", len(rows))
		for _, r := range rows {
			fmt.Printf("  kind=%s priority=%d lead_key=%s addendum_base_package=%s lease_key=%s\n", r.Kind, r.Priority, r.LeadKey, r.AddendumBasePackage, r.LeaseKey)
		}
		return
	}
	learning.SetEscalationBasePackage(target.LeadKey, key)
	fmt.Printf("linked %s -> %s\n", target.LeadKey, key)
}

// sentPackageAddendumItems is the producer. For each sent package it emits one impact-upgrade row per
// escalation that is typed-linked to it, sits at or above the artifact stage, progressed after the
// package's own status time, and has no newer addendum package naming the same base.
func sentPackageAddendumItems(root string, escalations []learning.Escalation) []yieldNextItem {
	entries, err := os.ReadDir(root)
	if err != nil || len(escalations) == 0 {
		return nil
	}
	type sentPkg struct {
		dir    string
		rec    packageStatusRecord
		sentAt int64
	}
	sent := map[string]sentPkg{}
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		dir := filepath.Join(root, entry.Name())
		rec := readPackageStatusFile(dir)
		status := canonicalYieldNextPackageStatus(rec.Status)
		key := packageYieldLeadKey(dir)
		if status == "sent" {
			sent[key] = sentPkg{dir: dir, rec: rec, sentAt: packageStatusUpdatedAt(rec).Unix()}
		}
	}
	var items []yieldNextItem
	for _, esc := range escalations {
		base := learning.NormalizeBasePackage(esc.BasePackage)
		if base == "" || !learning.StageAtOrAboveArtifact(esc.Stage) {
			continue
		}
		pkg, ok := sent[base]
		if !ok || esc.LastProgressUnix <= pkg.sentAt {
			continue
		}
		// A typed closure (escalate-addendum-close) at or after the latest progress means the progress was
		// reviewed and no new addendum is owed; later progress re-emits the row.
		if esc.AddendumClosedUnix > 0 && esc.AddendumClosedUnix >= esc.LastProgressUnix {
			continue
		}
		// One definition of "already covered by a newer addendum-ready/sent package": shared with the
		// escalation lifecycle predicate (learning.EscalationAwaitingOperator).
		if learning.PackageAddendumCovers(root, base, esc.LastProgressUnix) {
			continue
		}
		reward := packageRewardCeiling(readPackageText(pkg.dir))
		items = append(items, yieldNextItem{
			Kind:                yieldQueueKindImpactUpgrade,
			Priority:            190 + rewardPriority(reward),
			LeadKey:             base,
			LeaseKey:            "addendum:" + base + ":" + esc.LeadKey,
			RelatedLeadKeys:     []string{esc.LeadKey},
			PackageDir:          pkg.dir,
			AddendumBasePackage: base,
			RewardCeilingUSD:    reward,
			Skill:               "apple-submission-report",
			NextCommand: fmt.Sprintf("if the impact tier did NOT change, close with: ./bin/appleworm-mem escalate-addendum-close -lead %s ; if it DID change: ./bin/appleworm-mem workspace -lead %s -surface %s -json  # then build a NEW package dir and: ./bin/appleworm-mem package-status -dir <new-package-dir> -status addendum-ready -base-package %s",
				shellQuote(esc.LeadKey), shellQuote(esc.LeadKey), shellQuote(pkg.dir), shellQuote(base)),
			Why: fmt.Sprintf("sent package %s has a typed-linked escalation (%s, stage=%s) that progressed after the package was sent; a higher-tier artifact on a sent ticket is only paid if the addendum is filed before Apple sets the award",
				base, esc.LeadKey, esc.Stage),
			RequiredArtifact: "NEW package dir with PACKAGE_STATUS status=addendum-ready and base_package=" + base + ", carrying its own Gate-0 runtime artifact for the higher tier (package-lint + red-team), or a typed closure (escalate-addendum-close) recording the tier did not change",
			RejectIf:         "the sent package's status is mutated, the addendum reuses the base package's artifact, or the impact tier did not change",
			Status:           addendumRequiredStatus,
			Blockers:         []string{"addendum-base-package=" + base},
		})
	}
	sort.SliceStable(items, func(i, j int) bool { return items[i].LeaseKey < items[j].LeaseKey })
	return items
}

// addendumRequiredStatus is the queue-row status of an addendum work item. The BASE package is `sent`,
// but the work (build a NEW addendum package) is open, so the row must never carry a terminal package
// status: the hunter skips terminal-status rows, which left the lane emitting a row nobody could lease.
const addendumRequiredStatus = "addendum-required"

// yieldNextSentAddenda loads the escalation ledger only when the package root holds a sent package.
func yieldNextSentAddenda(root string) []yieldNextItem {
	return sentPackageAddendumItems(root, learning.ListEscalations(""))
}

// packageAddendumBaseIssues enforces the addendum-ready contract: it must name an existing sent base
// package. The second result reports whether the base is valid (callers then skip the same-surface
// duplicate gates, which an addendum on a sent finding necessarily trips).
func packageAddendumBaseIssues(dir, status string) ([]string, bool) {
	if canonicalYieldNextPackageStatus(status) != "addendum-ready" {
		return nil, false
	}
	base := strings.TrimSpace(readPackageStatusFile(dir).BasePackage)
	if base == "" {
		return []string{"PACKAGE_STATUS.json: addendum-ready requires base_package naming an existing sent package"}, false
	}
	root := filepath.Dir(filepath.Clean(dir))
	key, err := validateSentBasePackage(root, base)
	if err != nil {
		return []string{"PACKAGE_STATUS.json: addendum-ready base_package invalid: " + err.Error()}, false
	}
	if key == packageYieldLeadKey(dir) {
		return []string{"PACKAGE_STATUS.json: addendum-ready base_package must be a different package dir than the addendum itself"}, false
	}
	return nil, true
}

// cmdEscalateAddendumClose records the typed closure: the lane reviewed the escalation's latest
// progress and the impact tier did not change, so no new addendum is owed until it progresses again.
func cmdEscalateAddendumClose(args []string) {
	fs := flag.NewFlagSet("escalate-addendum-close", flag.ExitOnError)
	lead := fs.String("lead", "", "escalation lead key whose progress was reviewed without a tier change")
	_ = fs.Parse(args)
	if strings.TrimSpace(*lead) == "" {
		fmt.Fprintln(os.Stderr, "escalate-addendum-close: -lead required")
		os.Exit(2)
	}
	now := time.Now().Unix()
	esc, err := learning.CloseEscalationAddendum(*lead, now)
	if err != nil {
		fmt.Fprintln(os.Stderr, "escalate-addendum-close:", err)
		os.Exit(2)
	}
	fmt.Printf("addendum-closed: lead=%s addendum_closed_unix=%d\n", esc.LeadKey, esc.AddendumClosedUnix)
}
