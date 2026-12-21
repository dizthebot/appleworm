package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/hazcod/appleworm/internal/huntstrategy/learning"
	"github.com/hazcod/appleworm/internal/labresources"
)

// Unstageable required-base sweep.
//
// A hunter can hand-write a typed lab requirement (required_build/required_base) for a build
// no Tart base can ever be staged for on this host: the Tart SIP bases track the live host
// build and the host only moves to what its enrolled seed offers. Such a requirement is
// unsatisfiable, so the package rots. This sweep detects that from typed signals only and
// retargets an UNJUSTIFIED requirement to the host-build SIP-on base; a requirement justified
// by a linked advisory CVE fixed in that build stays held and is surfaced operator-gated.

const (
	packageStatusReasonRequiredBaseUnstageable   = "required-base-unstageable"
	packageStatusReasonNeedsSeedFinalTransition  = "needs-seed-final-transition"
	packageReadinessEventUnstageableDowngrade    = "required-base-unstageable-downgrade"
	unstageableSweepDowngradedBlockerClass       = "sip-on-proof"
	unstageableSweepDowngradedNextActionTemplate = "./bin/appleworm-mem verify-vm -base %s -smoke (required build %s was unstageable on this host; retargeted to the live host build)"
)

type unstageableFinding struct {
	Dir           string `json:"dir"`
	RequiredBuild string `json:"required_build"`
	RequiredBase  string `json:"required_base,omitempty"`
	Reason        string `json:"reason"`
}

type unstageableSweepResult struct {
	Stranded   []unstageableFinding `json:"stranded"`
	Downgraded []unstageableFinding `json:"downgraded"`
	Justified  []unstageableFinding `json:"justified"`
	Errors     []string             `json:"errors,omitempty"`
}

// packageRequiredBaseJustified reports whether the package's required_build is backed by a
// typed advisory link: a sufficient patch-sufficiency row carrying a CVE, keyed on the
// package's lead and anchored to exactly that build.
func packageRequiredBaseJustified(dir string, rec packageStatusRecord) bool {
	// operator-set is a typed human decision: a hunter cycle can never record it (the CLI
	// rewrites it to autonomous-set), so a required_* pinned under it is the operator's
	// deliberate hold and the sweep must never retarget it.
	if strings.TrimSpace(rec.Reason) == packageStatusReasonOperatorSet {
		return true
	}
	for _, lead := range []string{rec.Lead, packageYieldLeadKey(dir)} {
		if strings.TrimSpace(lead) == "" {
			continue
		}
		if ok, row := learning.PatchSufficiencyVerified(lead, rec.RequiredBuild); ok && strings.TrimSpace(row.CVE) != "" {
			return true
		}
	}
	return false
}

// sweepUnstageablePackages scans submissionsRoot/* for non-terminal packages whose typed
// required base/build can never be staged on this host. With apply it rewrites unjustified
// ones and surfaces justified ones; without it, it only reports.
func sweepUnstageablePackages(submissionsRoot string, apply bool) unstageableSweepResult {
	var out unstageableSweepResult
	res, err := labresources.LoadFromEnv()
	if err != nil {
		res, err = loadLabResources("")
	}
	if err != nil {
		out.Errors = append(out.Errors, "lab inventory unreadable (no verdicts made): "+err.Error())
		return out
	}
	hostVersion, hostBuild, err := labresources.LiveHostVersionBuild()
	hostBuild = labresources.NormalizeAppleBuild(hostBuild)
	if err != nil || hostBuild == "" {
		out.Errors = append(out.Errors, "live host build unreadable (no verdicts made)")
		return out
	}
	seedOffer := labresources.HostSeedOfferBuild()
	entries, _ := filepath.Glob(filepath.Join(submissionsRoot, "*", packageStatusJSONFilename))
	sort.Strings(entries)
	for _, statusPath := range entries {
		dir := filepath.Dir(statusPath)
		rec := readPackageStatusFile(dir)
		if rec.Status == "" || packageStatusTerminal(rec.Status) {
			continue
		}
		base, build := strings.TrimSpace(rec.RequiredBase), labresources.NormalizeAppleBuild(rec.RequiredBuild)
		if base == "" && build == "" {
			continue
		}
		if base != "" && res.TartBaseRegisteredByName(base) {
			continue
		}
		if build == "" {
			continue // base-name-only requirement: no build to judge stageability from
		}
		if strings.EqualFold(build, hostBuild) || res.BuildStageable(build, hostBuild, seedOffer) {
			continue
		}
		// A base-demand entry only has a pending producer when the build is stageable
		// (the sole producer, tart-base-refresh, builds host/seed builds), already covered above.
		finding := unstageableFinding{Dir: dir, RequiredBuild: build, RequiredBase: base}
		if packageRequiredBaseJustified(dir, rec) {
			if rec.Reason == packageStatusReasonNeedsSeedFinalTransition {
				out.Justified = append(out.Justified, finding) // already surfaced; idempotent
				continue
			}
			finding.Reason = packageStatusReasonNeedsSeedFinalTransition
			out.Justified = append(out.Justified, finding)
			if apply {
				if err := surfaceJustifiedHold(dir, rec); err != nil {
					out.Errors = append(out.Errors, fmt.Sprintf("%s: %v", dir, err))
				}
			}
			continue
		}
		finding.Reason = packageStatusReasonRequiredBaseUnstageable
		out.Stranded = append(out.Stranded, finding)
		if !apply {
			continue
		}
		if err := downgradeUnstageable(dir, rec, hostVersion, hostBuild, res); err != nil {
			out.Errors = append(out.Errors, fmt.Sprintf("%s: %v", dir, err))
			continue
		}
		out.Downgraded = append(out.Downgraded, finding)
	}
	return out
}

func downgradeUnstageable(dir string, prev packageStatusRecord, hostVersion, hostBuild string, res labresources.Resources) error {
	baseName := labresources.ManagedTartBaseName(hostVersion, hostBuild, "on")
	if b, ok := res.TartBaseForBuild(hostBuild, "on"); ok && strings.TrimSpace(b.Name) != "" {
		baseName = strings.TrimSpace(b.Name)
	}
	next := writePackageStatusRecord(dir, packageStatusRecord{
		Status:        prev.Status,
		Note:          prev.Note,
		Reason:        packageStatusReasonRequiredBaseUnstageable,
		BlockerClass:  unstageableSweepDowngradedBlockerClass,
		Owner:         "autonomous",
		NextAction:    fmt.Sprintf(unstageableSweepDowngradedNextActionTemplate, baseName, prev.RequiredBuild),
		Lead:          prev.Lead,
		RequiredBase:  baseName,
		RequiredBuild: hostBuild,
		RequiredSIP:   "on",
	})
	if next.RequiredBuild != hostBuild || next.Owner != "autonomous" {
		return fmt.Errorf("package-status rewrite did not take (required_build=%q owner=%q)", next.RequiredBuild, next.Owner)
	}
	return learning.AppendPackageReadinessEvent(map[string]any{
		"unix":                    time.Now().Unix(),
		"event":                   packageReadinessEventUnstageableDowngrade,
		"package":                 filepath.Base(dir),
		"path":                    filepath.ToSlash(dir),
		"status":                  next.Status,
		"blocker_class":           next.BlockerClass,
		"owner":                   next.Owner,
		"reason":                  next.Reason,
		"previous_required_build": prev.RequiredBuild,
		"previous_required_base":  prev.RequiredBase,
		"previous_blocker_class":  prev.BlockerClass,
		"previous_owner":          prev.Owner,
		"required_build":          next.RequiredBuild,
		"required_base":           next.RequiredBase,
		"required_sip":            next.RequiredSIP,
		"silent":                  true,
		"status_source":           packageStatusJSONFilename,
	})
}

// surfaceJustifiedHold keeps the justified requirement untouched and only stamps the typed
// reason so the hold is visible as awaiting the seed's final transition (operator-gated: it
// stays on the external/lab-base-absent lane, never autonomous).
func surfaceJustifiedHold(dir string, prev packageStatusRecord) error {
	owner := prev.Owner
	if owner == "autonomous" || owner == "" {
		owner = "external"
	}
	class := prev.BlockerClass
	if class == "" || packageBlockerClassCategories[class] == "vm-actionable" {
		class = "lab-base-absent"
	}
	next := packageStatusRecord{
		Status: prev.Status, Note: prev.Note, Reason: packageStatusReasonNeedsSeedFinalTransition,
		BlockerClass: class, Owner: owner, NextAction: prev.NextAction, Lead: prev.Lead,
		RequiredBase: prev.RequiredBase, RequiredBuild: prev.RequiredBuild, RequiredSIP: prev.RequiredSIP,
	}
	if next.NextAction == "" {
		next.NextAction = "wait for the enrolled seed to reach the advisory fix build " + prev.RequiredBuild + ", then replay the proof on its SIP-on base"
	}
	writePackageStatusRecord(dir, next)
	return nil
}

func cmdPackageStatusSweepUnstageable(args []string) {
	fs := flag.NewFlagSet("package-status -sweep-unstageable", flag.ExitOnError)
	_ = fs.Bool("sweep-unstageable", true, "scan packages for required_base/build that can never be staged on this host")
	apply := fs.Bool("apply", false, "rewrite stranded packages (default: report only)")
	root := fs.String("submissions", "submissions", "submissions root directory")
	jsonOut := fs.Bool("json", false, "emit JSON")
	_ = fs.Parse(args)
	res := sweepUnstageablePackages(*root, *apply)
	if *jsonOut {
		_ = json.NewEncoder(os.Stdout).Encode(res)
	} else {
		fmt.Printf("package-status sweep-unstageable: stranded=%d downgraded=%d justified-held=%d errors=%d apply=%v\n",
			len(res.Stranded), len(res.Downgraded), len(res.Justified), len(res.Errors), *apply)
		for _, f := range res.Stranded {
			fmt.Printf("  stranded %s required_build=%s required_base=%s\n", f.Dir, f.RequiredBuild, f.RequiredBase)
		}
		for _, f := range res.Justified {
			fmt.Printf("  justified-held %s required_build=%s reason=%s\n", f.Dir, f.RequiredBuild, f.Reason)
		}
		for _, e := range res.Errors {
			fmt.Fprintln(os.Stderr, "  error:", e)
		}
	}
	if len(res.Errors) > 0 {
		os.Exit(1)
	}
}
