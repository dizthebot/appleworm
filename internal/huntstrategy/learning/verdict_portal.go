package learning

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Portal verdict ingest closes a host split-brain in the realized-outcome feedback loop.
//
// The loop that lets Apple's REAL verdicts correct hunt allocation reads data/learning/apple_verdicts.jsonl.
// Two of its three sources are host-LOCAL: submissions/*/PACKAGE_STATUS.json and data/learning/* are
// gitignored and excluded from the deploy tarball, so the runtime host neither received the operator's
// submissions nor inherited their recorded outcomes. `verdict sync` therefore scans zero packages on the
// host, and every verdict-aware reward fix (VerdictRealizedFactor, TargetFlagRealizedAccepts) was structurally
// inert on the machine that hunts.
//
// The ONE realized-outcome source the host provably HAS is the versioned portal snapshot under data/ (it is
// tracked, so a deploy delivers it, and it already carries Apple's own disposition vocabulary per ticket).
// Ingesting it deterministically is what lets the host's ledger refill from a source it actually holds, so the
// loop can never again run with an empty reward channel. Advance-only + idempotent, so it is safe every pass.

// portalVerdictVerbs is the portal's own disposition vocabulary, scanned first-occurrence (longest phrase
// listed so a compound label wins over its shorter prefix). Mapped through canonicalVerdictStatus, the single
// source of truth for verb -> status, so this never maintains a parallel status table.
var portalVerdictVerbs = []string{
	"no security issue", "addressed/in beta", "addressed in beta",
	"in progress", "in beta", "reproduced", "reviewing", "received",
	"duplicate", "closed", "addressed", "sent",
}

// portalVerdictStatus derives the realized status from a portal reason line, or ("", false) when the line
// names no disposition (e.g. a pure alias or a bare surface note).
func portalVerdictStatus(reason string) (string, bool) {
	low := strings.ToLower(reason)
	best, bestAt := "", len(low)+1
	for _, v := range portalVerdictVerbs {
		if i := strings.Index(low, v); i >= 0 && i < bestAt {
			best, bestAt = v, i
		}
	}
	if best == "" {
		return "", false
	}
	// Normalize the portal's compound labels onto the canonicalVerdictStatus input vocabulary.
	switch best {
	case "addressed/in beta", "addressed in beta":
		best = "addressed"
	case "no security issue":
		best = "closed"
	}
	return canonicalVerdictStatus(best), true
}

// portalEntryTicket resolves the Apple ticket for a portal entry: the structured ticket field first, then the
// first OE id mentioned in the reason. Empty when the entry carries no ticket (surface-keyed upstream).
func portalEntryTicket(e StandingProtectionEntry) string {
	if m := verdictOERe.FindString(e.Ticket); m != "" {
		return strings.ToUpper(m)
	}
	if m := verdictOERe.FindString(e.Reason); m != "" {
		return strings.ToUpper(m)
	}
	return ""
}

// PortalVerdictSourceFiles returns every versioned portal snapshot, sorted for deterministic ingest order.
// Derived from the filename pattern (not a hardcoded list) so a future snapshot needs no code change.
func PortalVerdictSourceFiles() []string {
	paths, _ := filepath.Glob(filepath.Join(filepath.Dir(root()), "submitted_surfaces_portal_*.json"))
	sort.Strings(paths)
	return paths
}

// IngestPortalVerdicts records Apple dispositions from ONE portal snapshot into the verdict ledger. It is
// idempotent and advance-only (same rule as SyncVerdictsFromPackages), so a re-run never rewrites a decided
// row and a hand `verdict record` still outranks a stale snapshot. Entries without a ticket or without a
// disposition are skipped and reported, never silently dropped.
func IngestPortalVerdicts(path string, dryRun bool) (VerdictSyncResult, error) {
	res := VerdictSyncResult{Dir: path, DryRun: dryRun, Rows: []VerdictSyncRow{}}
	raw, err := os.ReadFile(path)
	if err != nil {
		return res, err
	}
	var led StandingProtectionLedger
	if err := json.Unmarshal(raw, &led); err != nil {
		return res, err
	}
	latest := latestVerdicts()
	for _, e := range led.Entries {
		res.Scanned++
		row := VerdictSyncRow{Package: e.Token, Action: VerdictSyncActionSkipped, Ticket: portalEntryTicket(e)}
		if row.Ticket == "" {
			row.Reason = VerdictSyncSkipNoTicket
			res.Skipped++
			res.Rows = append(res.Rows, row)
			continue
		}
		status, ok := portalVerdictStatus(e.Reason)
		if !ok {
			row.Reason = VerdictSyncSkipNoDisposition
			res.Skipped++
			res.Rows = append(res.Rows, row)
			continue
		}
		surface := firstNonEmpty(strings.TrimSpace(e.Surface), strings.TrimSpace(e.Token))
		cand := AppleVerdict{
			Ticket:  row.Ticket,
			Surface: surface,
			Class:   classify(surface + " " + e.Reason),
			Status:  status,
			Note:    "portal-ingest " + filepath.Base(path) + ": " + clipVerdictNote(e.Reason, 160),
		}
		if strings.EqualFold(strings.TrimSpace(e.Status), VerdictTargetFlagCaptured) {
			cand.TargetFlag = VerdictTargetFlagCaptured
		}
		row.Surface, row.Class, row.Status = cand.Surface, cand.Class, cand.Status
		key := verdictKey(cand)
		prev, hasPrev := latest[key]
		if advance, why := verdictSyncAdvances(prev, hasPrev, cand); !advance {
			row.Reason = why
			res.Skipped++
			res.Rows = append(res.Rows, row)
			continue
		}
		if dryRun {
			row.Action = VerdictSyncActionWouldRecord
			latest[key] = cand
			res.WouldRecord++
			res.Rows = append(res.Rows, row)
			continue
		}
		row.Action = VerdictSyncActionRecorded
		latest[key] = RecordVerdict(cand)
		res.Recorded++
		res.Rows = append(res.Rows, row)
	}
	return res, nil
}
