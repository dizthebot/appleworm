package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/hazcod/appleworm/internal/huntstrategy/learning"
	"github.com/hazcod/appleworm/internal/intelligence"
	"github.com/hazcod/appleworm/internal/runners/huntlog"
)

func cmdResearchIntel(args []string) {
	sub := "leads"
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		sub = args[0]
		args = args[1:]
	}

	manifestPath := researchIntelManifestPath()
	statePath := researchIntelStatePath()
	manifest, err := intelligence.LoadResearchIntel(manifestPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "research-intel:", err)
		os.Exit(1)
	}
	state, err := intelligence.LoadResearchIntelState(statePath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "research-intel:", err)
		os.Exit(1)
	}

	switch sub {
	case "summary":
		fs := flag.NewFlagSet("research-intel summary", flag.ExitOnError)
		jsonOut := fs.Bool("json", false, "emit JSON")
		_ = fs.Parse(args)
		summary := manifest.Summary(state)
		if *jsonOut {
			emitJSON(summary)
			return
		}
		fmt.Printf("research-intel: sources=%d cues=%d statuses=%v tags=%v updated=%s\n", summary.Sources, summary.Cues, summary.Statuses, summary.Tags, summary.UpdatedAt)
	case "sources":
		fs := flag.NewFlagSet("research-intel sources", flag.ExitOnError)
		tag := fs.String("tag", "", "tag filter")
		jsonOut := fs.Bool("json", false, "emit JSON")
		_ = fs.Parse(args)
		sources := filterResearchSources(manifest.Sources, *tag)
		if *jsonOut {
			emitJSON(sources)
			return
		}
		printResearchIntelSources(sources)
	case "leads":
		fs := flag.NewFlagSet("research-intel leads", flag.ExitOnError)
		status := fs.String("status", "open", "status filter: open|new|needs-run|researching|deferred|covered|dead|submitted|all")
		tag := fs.String("tag", "", "tag filter")
		class := fs.String("class", "", "APPLEWORM focus-class filter mapped to research tags")
		sourceID := fs.String("source", "", "source id filter")
		component := fs.String("component", "", "component or boundary substring filter")
		limit := fs.Int("n", 12, "maximum leads")
		highValue := fs.Bool("high-value", false, "show only S/A/B bounty-ceiling cues and rank by escalation value")
		includeClosed := fs.Bool("include-closed", false, "include cues whose canonical workspace is closed; intended for maintenance checks")
		jsonOut := fs.Bool("json", false, "emit JSON")
		_ = fs.Parse(args)
		tierFilter := researchIntelTierForClass(*class)
		if strings.TrimSpace(*tag) == "" {
			*tag = researchIntelTagForClass(*class)
		}
		rows := manifest.Query(intelligence.ResearchIntelQuery{
			Status:    *status,
			Tag:       *tag,
			SourceID:  *sourceID,
			Component: *component,
			Limit:     0,
		}, state)
		if !*includeClosed {
			rows = filterResearchIntelCanonicalOpen(rows)
		}
		rows = filterResearchIntelByYield(rows, tierFilter, *highValue)
		sortResearchIntelByYield(rows)
		rows = limitResearchIntelRows(rows, *limit)
		if *jsonOut {
			emitJSON(rows)
			return
		}
		printResearchIntelLeads(rows)
	case "mark":
		fs := flag.NewFlagSet("research-intel mark", flag.ExitOnError)
		id := fs.String("id", "", "research cue id")
		status := fs.String("status", "", "new status: new|needs-run|researching|deferred|covered|dead|submitted")
		evidence := fs.String("evidence", "", "evidence path or note")
		supersededBy := fs.String("superseded-by", "", "comma-separated lead keys whose OPEN escalations carry this umbrella cue's work (retires covered|dead without its own trajectory)")
		_ = fs.Parse(args)
		if strings.TrimSpace(*id) == "" || strings.TrimSpace(*status) == "" {
			fmt.Fprintln(os.Stderr, "research-intel mark: -id and -status required")
			os.Exit(2)
		}
		if !researchIntelCueExists(manifest.Cues, *id) {
			fmt.Fprintf(os.Stderr, "research-intel mark: unknown cue id %q\n", *id)
			os.Exit(2)
		}
		if researchIntelOmnibusGatedStatus(*status) {
			for _, c := range manifest.Cues {
				if c.ID != *id {
					continue
				}
				if miss := researchIntelOmnibusUncoveredMembers(c.Component, func(loc string) int { return len(learning.CoverageCells("", "", loc, "")) }); len(miss) > 0 {
					fmt.Fprintf(os.Stderr, "research-intel mark: omnibus cue %s has members with no coverage cell: %s; cover each (or split the cue) before -status %s\n", *id, strings.Join(miss, ", "), *status)
					os.Exit(1)
				}
			}
		}
		if researchIntelTrajectoryTerminalStatus(*status) {
			trajectory, err := checkResearchIntelTrajectory(*id, huntLogPath())
			if err != nil {
				fmt.Fprintln(os.Stderr, "research-intel mark: trajectory:", err)
				os.Exit(1)
			}
			if trajectory.Admitted && !trajectory.Complete && researchIntelKilledFPSatisfiesDead(*status, trajectory.LeadKey, learning.FalsePositives(), researchIntelTrajectoryHostBuild()) {
				fmt.Fprintf(os.Stderr, "research-intel mark: trajectory incomplete for %s but anchored killed-fp row on live build covers the dead verdict\n", *id)
			} else if trajectory.Admitted && !trajectory.Complete && researchIntelSupersededByOpenEscalations(*supersededBy, openEscalationKeys()) {
				fmt.Fprintf(os.Stderr, "research-intel mark: trajectory incomplete for %s but open escalation(s) %s carry the work\n", *id, *supersededBy)
			} else if trajectory.Admitted && !trajectory.Complete {
				fmt.Fprintf(os.Stderr, "research-intel mark: trajectory incomplete for %s: missing %s\n", *id, strings.Join(trajectory.Missing, ", "))
				os.Exit(1)
			}
		}
		if check, err := intelligence.CheckResearchIntelMarkEvidence(*status, *evidence); err != nil {
			fmt.Fprintln(os.Stderr, "research-intel mark:", err)
			os.Exit(1)
		} else if strings.TrimSpace(check.Warning) != "" {
			fmt.Fprintln(os.Stderr, "research-intel mark:", check.Warning)
		}
		if err := state.Mark(*id, *status, *evidence); err != nil {
			fmt.Fprintln(os.Stderr, "research-intel mark:", err)
			os.Exit(1)
		}
		if err := intelligence.SaveResearchIntelState(statePath, state); err != nil {
			fmt.Fprintln(os.Stderr, "research-intel mark:", err)
			os.Exit(1)
		}
		if err := appendResearchIntelCueLifecycle(*id, *status, *evidence, manifest.Cues); err != nil {
			fmt.Fprintln(os.Stderr, "research-intel mark: hunt log:", err)
			os.Exit(1)
		}
		if researchIntelTrajectoryTerminalStatus(*status) {
			if err := appendResearchIntelVerdict(*id, *status, *evidence, manifest.Cues); err != nil {
				fmt.Fprintln(os.Stderr, "research-intel mark: hunt log:", err)
				os.Exit(1)
			}
		}
		if strings.ToLower(strings.TrimSpace(*status)) == "submitted" {
			if err := projectSubmittedSurfaces(); err != nil {
				fmt.Fprintln(os.Stderr, "research-intel mark: projection:", err)
				os.Exit(1)
			}
		}
		fmt.Println("marked")
	case "admit":
		fs := flag.NewFlagSet("research-intel admit", flag.ExitOnError)
		priority := fs.Float64("priority", 90, "minimum cue priority to admit")
		targetBuild := fs.String("target-build", "", "exact target build; defaults to APPLEWORM_TARGET_BUILD or sw_vers")
		manifestOut := fs.String("manifest", filepath.Join("data", "intel", "research_intel_admission_manifest.json"), "admission manifest output path")
		limit := fs.Int("n", 0, "maximum cues to admit; zero means all eligible cues")
		dryRun := fs.Bool("dry-run", false, "render manifest without changing state or hunt log")
		jsonOut := fs.Bool("json", false, "emit JSON")
		_ = fs.Parse(args)
		result, err := admitResearchIntel(manifestPath, statePath, *manifestOut, manifest, state, researchIntelAdmissionOptions{
			MinimumPriority: *priority,
			TargetBuild:     *targetBuild,
			Limit:           *limit,
			DryRun:          *dryRun,
		})
		if err != nil {
			fmt.Fprintln(os.Stderr, "research-intel admit:", err)
			os.Exit(1)
		}
		if *jsonOut {
			emitJSON(result)
			return
		}
		fmt.Printf("research-intel admit: pass=%s eligible=%d queued=%d already_admitted=%d manifest=%s\n",
			result.PassID, result.Eligible, result.Queued, result.AlreadyAdmitted, result.ManifestPath)
	case "trajectory":
		fs := flag.NewFlagSet("research-intel trajectory", flag.ExitOnError)
		id := fs.String("id", "", "research cue id")
		strict := fs.Bool("strict", false, "exit non-zero when an admitted trajectory is incomplete")
		jsonOut := fs.Bool("json", false, "emit JSON")
		_ = fs.Parse(args)
		if strings.TrimSpace(*id) == "" {
			fmt.Fprintln(os.Stderr, "research-intel trajectory: -id required")
			os.Exit(2)
		}
		result, err := checkResearchIntelTrajectory(*id, huntLogPath())
		if err != nil {
			fmt.Fprintln(os.Stderr, "research-intel trajectory:", err)
			os.Exit(1)
		}
		if *jsonOut {
			emitJSON(result)
		} else {
			fmt.Printf("research-intel trajectory: cue=%s admitted=%v complete=%v missing=%v\n", result.CueID, result.Admitted, result.Complete, result.Missing)
		}
		if *strict && result.Admitted && !result.Complete {
			os.Exit(1)
		}
	case "verify":
		fs := flag.NewFlagSet("research-intel verify", flag.ExitOnError)
		jsonOut := fs.Bool("json", false, "emit JSON")
		strictLedger := fs.Bool("strict-ledger", false, "require every non-local public source to have a refresh-ledger row")
		_ = fs.Parse(args)
		issues, ledger := researchIntelVerifyAllIssues(manifest, time.Now().UTC())
		if ledger != nil && *strictLedger {
			issues = append(issues, researchIntelVerifyLedgerCoverageIssues(manifest, ledger)...)
		}
		if *jsonOut {
			emitJSON(issues)
		} else if len(issues) == 0 {
			fmt.Printf("research-intel verify: OK (%d sources, %d cues)\n", len(manifest.Sources), len(manifest.Cues))
		} else {
			for _, issue := range issues {
				fmt.Println(issue)
			}
		}
		if len(issues) > 0 {
			os.Exit(1)
		}
	case "refresh":
		fs := flag.NewFlagSet("research-intel refresh", flag.ExitOnError)
		jsonOut := fs.Bool("json", false, "emit JSON")
		_ = fs.Parse(args)
		ledger, err := intelligence.LoadResearchIntelRefreshLedger(researchIntelRefreshLedgerPath())
		if err != nil {
			fmt.Fprintln(os.Stderr, "research-intel refresh:", err)
			os.Exit(1)
		}
		client := &http.Client{Timeout: 30 * time.Second}
		result := refreshDueResearchIntelSources(context.Background(), manifest, ledger, time.Now().UTC(), client)
		if result.Refreshed > 0 {
			if err := intelligence.SaveResearchIntelRefreshLedger(researchIntelRefreshLedgerPath(), ledger); err != nil {
				fmt.Fprintln(os.Stderr, "research-intel refresh:", err)
				os.Exit(1)
			}
		}
		if *jsonOut {
			emitJSON(result)
		} else {
			fmt.Printf("research-intel refresh: attempted=%d refreshed=%d errors=%d\n", result.Attempted, result.Refreshed, len(result.Errors))
			for _, refreshErr := range result.Errors {
				fmt.Println(refreshErr)
			}
		}
		if len(result.Errors) > 0 {
			os.Exit(1)
		}
	case "proof-note":
		fs := flag.NewFlagSet("research-intel proof-note", flag.ExitOnError)
		id := fs.String("id", "", "cue id")
		class := fs.String("class", "", "class alias used to select a cue when -id is omitted")
		_ = fs.Parse(args)
		cue, ok := researchIntelProofCue(manifest.Cues, *id, researchIntelTagForClass(*class))
		if !ok {
			fmt.Fprintln(os.Stderr, "research-intel proof-note: cue not found; pass -id or -class")
			os.Exit(2)
		}
		printResearchIntelProofNote(cue)
	case "seed":
		cmdResearchIntelSeed(args, manifestPath)
	case "feed":
		cmdResearchIntelFeed(args, manifest)
	case "union":
		cmdResearchIntelUnion(args, manifestPath)
	default:
		fmt.Fprintln(os.Stderr, "research-intel: expected summary|sources|leads|mark|verify|refresh|proof-note|seed|feed|union")
		os.Exit(2)
	}
}

// cmdResearchIntelUnion restores rows that a prune or an absent-file rebuild dropped, by unioning a
// reference manifest/ledger read from git history into the live ones. It is the reproducible form of
// the 2026-10-27 recovery (the ad-hoc repair was a scratch script).
//
// Additive-only by design: UnionResearchIntel keeps the LIVE row on an id collision, so this can put
// back what vanished but never rewrites lifecycle progress the runtime advanced afterwards. Sources
// and cues are restored together, because Validate rejects a cue whose source is missing.
//
// The in-repo path comes from the ONE path constant, never a literal, so a custom
// APPLEWORM_RESEARCH_INTEL only changes where the LIVE copy is read, not what is looked up in git.
func cmdResearchIntelUnion(args []string, manifestPath string) {
	fs := flag.NewFlagSet("research-intel union", flag.ExitOnError)
	ref := fs.String("ref", "", "git revision holding the reference manifest/ledger (e.g. a commit that predates the loss); required")
	apply := fs.Bool("apply", false, "write the unioned manifest and ledger (default: dry run)")
	jsonOut := fs.Bool("json", false, "emit JSON")
	_ = fs.Parse(args)

	rev := strings.TrimSpace(*ref)
	if rev == "" {
		fmt.Fprintln(os.Stderr, "research-intel union: -ref <git-rev> required")
		os.Exit(2)
	}
	ledgerPath := researchIntelRefreshLedgerPath()

	reference, err := researchIntelLoadManifestAtRevision(rev, intelligence.DefaultAppleResearchIntelPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "research-intel union:", err)
		os.Exit(1)
	}
	referenceLedger, err := researchIntelLoadLedgerAtRevision(rev, intelligence.DefaultAppleResearchIntelRefreshLedgerPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "research-intel union:", err)
		os.Exit(1)
	}

	report := func(manifest *intelligence.ResearchIntelManifest, ledger *intelligence.ResearchIntelRefreshLedger, sourcesAdded, cuesAdded, rowsAdded int) {
		if *jsonOut {
			emitJSON(map[string]any{
				"ref":           rev,
				"applied":       *apply,
				"sources_added": sourcesAdded,
				"cues_added":    cuesAdded,
				"ledger_added":  rowsAdded,
				"sources":       len(manifest.Sources),
				"cues":          len(manifest.Cues),
				"ledger_rows":   len(ledger.Entries),
			})
			return
		}
		verb := "would add"
		if *apply {
			verb = "added"
		}
		fmt.Printf("research-intel union: ref=%s %s %d source(s), %d cue(s), %d ledger row(s); now %d source(s), %d cue(s), %d ledger row(s)\n",
			rev, verb, sourcesAdded, cuesAdded, rowsAdded, len(manifest.Sources), len(manifest.Cues), len(ledger.Entries))
		if !*apply && (sourcesAdded > 0 || cuesAdded > 0 || rowsAdded > 0) {
			fmt.Println("research-intel union: dry run; re-run with -apply to write")
		}
	}

	if !*apply {
		manifest, err := intelligence.LoadResearchIntel(manifestPath)
		if err != nil {
			fmt.Fprintln(os.Stderr, "research-intel union:", err)
			os.Exit(1)
		}
		ledger, err := intelligence.LoadResearchIntelRefreshLedger(ledgerPath)
		if err != nil {
			fmt.Fprintln(os.Stderr, "research-intel union:", err)
			os.Exit(1)
		}
		sourcesAdded, cuesAdded, err := manifest.UnionResearchIntel(reference)
		if err != nil {
			fmt.Fprintln(os.Stderr, "research-intel union:", err)
			os.Exit(1)
		}
		rowsAdded, err := ledger.UnionResearchIntelLedger(referenceLedger)
		if err != nil {
			fmt.Fprintln(os.Stderr, "research-intel union:", err)
			os.Exit(1)
		}
		report(manifest, ledger, sourcesAdded, cuesAdded, rowsAdded)
		return
	}

	err = intelligence.WithResearchIntelStoreLock(manifestPath, researchIntelLockTimeout(), func() error {
		manifest, err := loadResearchIntelManifestForUpdate(manifestPath)
		if err != nil {
			return err
		}
		ledger, err := loadResearchIntelRefreshLedgerForUpdate(ledgerPath)
		if err != nil {
			return err
		}
		sourcesAdded, cuesAdded, err := manifest.UnionResearchIntel(reference)
		if err != nil {
			return err
		}
		rowsAdded, err := ledger.UnionResearchIntelLedger(referenceLedger)
		if err != nil {
			return err
		}
		if sourcesAdded == 0 && cuesAdded == 0 && rowsAdded == 0 {
			report(manifest, ledger, 0, 0, 0)
			return nil
		}
		if err := intelligence.SaveResearchIntel(manifestPath, manifest); err != nil {
			return err
		}
		if err := intelligence.SaveResearchIntelRefreshLedger(ledgerPath, ledger); err != nil {
			return err
		}
		report(manifest, ledger, sourcesAdded, cuesAdded, rowsAdded)
		return nil
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, "research-intel union:", err)
		os.Exit(1)
	}
}

func researchIntelLoadManifestAtRevision(rev, repoRelPath string) (*intelligence.ResearchIntelManifest, error) {
	raw, err := researchIntelReadGitBlob(rev, repoRelPath)
	if err != nil {
		return nil, err
	}
	var manifest intelligence.ResearchIntelManifest
	if err := json.Unmarshal(raw, &manifest); err != nil {
		return nil, fmt.Errorf("parse %s:%s: %w", rev, repoRelPath, err)
	}
	if err := manifest.Validate(); err != nil {
		return nil, fmt.Errorf("%s:%s: %w", rev, repoRelPath, err)
	}
	return &manifest, nil
}

func researchIntelLoadLedgerAtRevision(rev, repoRelPath string) (*intelligence.ResearchIntelRefreshLedger, error) {
	raw, err := researchIntelReadGitBlob(rev, repoRelPath)
	if err != nil {
		return nil, err
	}
	var ledger intelligence.ResearchIntelRefreshLedger
	if err := json.Unmarshal(raw, &ledger); err != nil {
		return nil, fmt.Errorf("parse %s:%s: %w", rev, repoRelPath, err)
	}
	return &ledger, nil
}

func researchIntelReadGitBlob(rev, repoRelPath string) ([]byte, error) {
	cmd := exec.Command("git", "cat-file", "-p", rev+":"+repoRelPath)
	cmd.Dir = researchIntelRepoRoot()
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("git cat-file %s:%s: %w", rev, repoRelPath, err)
	}
	return out, nil
}

func appendResearchIntelCueLifecycle(cueID, status, evidence string, cues []intelligence.ResearchIntelCue) error {
	var eventType huntlog.EventType
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "needs-run":
		eventType = huntlog.CueQueued
	case "deferred":
		eventType = huntlog.CueDeferred
	case "dead":
		eventType = huntlog.CueDead
	default:
		return nil
	}
	surface := ""
	tags := []string(nil)
	for _, cue := range cues {
		if strings.EqualFold(cue.ID, cueID) {
			surface = cue.Component
			tags = append(tags, cue.Tags...)
			break
		}
	}
	build, _ := resolveResearchIntelTargetBuild("")
	payload, err := json.Marshal(huntlog.CuePayload{
		CueID:   cueID,
		Surface: surface,
		Reason:  evidence,
		Tags:    tags,
		Build:   build,
	})
	if err != nil {
		return err
	}
	hl, err := huntlog.Open(huntLogPath())
	if err != nil {
		return err
	}
	return hl.Append(context.Background(), huntlog.HuntEvent{Type: string(eventType), Payload: payload})
}

type researchIntelRefreshResult struct {
	Attempted int      `json:"attempted"`
	Refreshed int      `json:"refreshed"`
	Errors    []string `json:"errors,omitempty"`
}

func refreshDueResearchIntelSources(ctx context.Context, manifest *intelligence.ResearchIntelManifest, ledger *intelligence.ResearchIntelRefreshLedger, now time.Time, client *http.Client) researchIntelRefreshResult {
	result := researchIntelRefreshResult{}
	if manifest == nil || ledger == nil {
		result.Errors = append(result.Errors, "manifest or refresh ledger is nil")
		return result
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	rows := make(map[string]intelligence.ResearchIntelRefreshRow, len(ledger.Entries))
	for _, row := range ledger.Entries {
		rows[strings.TrimSpace(row.SourceID)] = row
	}
	for _, source := range manifest.Sources {
		maxAge, ok := researchIntelRefreshMaxAge(source.Refresh)
		if !ok || !researchIntelSourceNeedsLedger(source) {
			continue
		}
		row, exists := rows[source.ID]
		fetched, parsed := researchIntelParseLedgerTime(row.LastFetched)
		if exists && parsed && now.Sub(fetched) <= maxAge {
			continue
		}
		result.Attempted++
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, source.URL, nil)
		if err != nil {
			result.Errors = append(result.Errors, fmt.Sprintf("%s: %v", source.ID, err))
			continue
		}
		resp, err := client.Do(req)
		if err != nil {
			result.Errors = append(result.Errors, fmt.Sprintf("%s: %v", source.ID, err))
			continue
		}
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
		_ = resp.Body.Close()
		if readErr != nil || resp.StatusCode < 200 || resp.StatusCode >= 300 {
			if readErr != nil {
				result.Errors = append(result.Errors, fmt.Sprintf("%s: %v", source.ID, readErr))
			} else {
				result.Errors = append(result.Errors, fmt.Sprintf("%s: HTTP %d", source.ID, resp.StatusCode))
			}
			continue
		}
		sum := sha256.Sum256(body)
		row.SourceID = source.ID
		row.URL = source.URL
		row.LastFetched = now.Format(time.RFC3339)
		row.Trust = source.Trust
		row.MachineGenerated = true
		row.Notes = fmt.Sprintf("Autonomous bounded freshness fetch; page_sha256=%x.", sum)
		if err := ledger.UpsertRow(row); err != nil {
			result.Errors = append(result.Errors, fmt.Sprintf("%s: %v", source.ID, err))
			continue
		}
		rows[source.ID] = row
		result.Refreshed++
	}
	return result
}

func filterResearchIntelCanonicalOpen(rows []intelligence.ResearchIntelCue) []intelligence.ResearchIntelCue {
	out := make([]intelligence.ResearchIntelCue, 0, len(rows))
	for _, row := range rows {
		if canonicalLeadWorkspaceClosed(row.LeadKey()) {
			continue
		}
		out = append(out, row)
	}
	return out
}

func researchIntelManifestPath() string {
	if p := strings.TrimSpace(os.Getenv("APPLEWORM_RESEARCH_INTEL")); p != "" {
		return p
	}
	return intelligence.DefaultAppleResearchIntelPath
}

// operatorSeedTierPriority maps an operator-assigned payout tier to a cue priority. Seeded leads
// are confirmed-live operator knowledge, so even the lowest tier clears the scout admission floor
// (>= 90); a Tier-A/B lead outranks feed scout noise.
func operatorSeedTierPriority(tier string) float64 {
	switch strings.ToUpper(strings.TrimSpace(tier)) {
	case "S":
		return 170
	case "A":
		return 150
	case "B":
		return 130
	case "C":
		return 110
	case "D":
		return 95
	default:
		return 95
	}
}

// cmdResearchIntelSeed injects (or retires) an operator-authored manual lead under the dedicated
// operator-manual-lead source. This is the operator->autonomy bridge: confirmed-live leads that
// live only in memory (srvsvc uid501->root, calaccessd forged CADObjectID, ...) can now enter the
// hunt queue. Gate 0 is unchanged; a seeded cue is lead-shaping only and still needs a runtime
// artifact to ship.
func cmdResearchIntelSeed(args []string, manifestPath string) {
	fs := flag.NewFlagSet("research-intel seed", flag.ExitOnError)
	id := fs.String("id", "", "stable cue id (dedupe/update key); required")
	title := fs.String("title", "", "one-line lead title")
	tier := fs.String("tier", "", "payout tier S|A|B|C|D (sets priority when -priority omitted)")
	priority := fs.Float64("priority", 0, "explicit cue priority (overrides -tier)")
	surface := fs.String("surface", "", "component/surface")
	boundary := fs.String("boundary", "", "delivery/privilege boundary crossed")
	primitive := fs.String("primitive", "", "the concrete primitive")
	bugClass := fs.String("bug-class", "", "bug class")
	attacker := fs.String("attacker-model", "", "attacker position/model")
	next := fs.String("next", "", "next concrete hunt step / harness idea")
	harnessCmd := fs.String("harness-cmd", "", "ready-to-run command for a STAGED harness (e.g. a verify-vm invocation of a compiled binary); the scout row runs it instead of rebuilding")
	artifact := fs.String("artifact", "", "required Gate-0 artifact")
	source := fs.String("source", "", "provenance (e.g. memory:project_srvsvc_...); required")
	build := fs.String("build", "", "target build the lead was confirmed on")
	retire := fs.Bool("retire", false, "remove the operator-seeded cue named by -id")
	jsonOut := fs.Bool("json", false, "emit JSON")
	_ = fs.Parse(args)

	cueID := strings.TrimSpace(*id)
	if cueID == "" {
		fmt.Fprintln(os.Stderr, "research-intel seed: -id required")
		os.Exit(2)
	}

	var result map[string]any
	err := intelligence.WithResearchIntelStoreLock(manifestPath, researchIntelLockTimeout(), func() error {
		manifest, err := loadResearchIntelManifestForUpdate(manifestPath)
		if err != nil {
			return err
		}
		if *retire {
			kept := make([]intelligence.ResearchIntelCue, 0, len(manifest.Cues))
			removed := 0
			for _, cue := range manifest.Cues {
				if strings.EqualFold(strings.TrimSpace(cue.ID), cueID) && intelligence.ResearchIntelCueOperatorSeeded(cue) {
					removed++
					continue
				}
				kept = append(kept, cue)
			}
			if removed == 0 {
				return fmt.Errorf("no operator-seeded cue with id %q", cueID)
			}
			manifest.Cues = kept
			if err := manifest.Validate(); err != nil {
				return err
			}
			result = map[string]any{"action": "retire", "id": cueID, "removed": removed}
			return intelligence.SaveResearchIntel(manifestPath, manifest)
		}

		if strings.TrimSpace(*source) == "" {
			return fmt.Errorf("-source provenance required (e.g. memory:project_...)")
		}
		if strings.TrimSpace(*surface) == "" {
			return fmt.Errorf("-surface required (the component/surface; cues must name a component)")
		}
		prio := *priority
		if prio <= 0 {
			prio = operatorSeedTierPriority(*tier)
		}
		tags := []string{"operator-seeded"}
		if b := strings.TrimSpace(*build); b != "" {
			tags = append(tags, "build:"+b)
		}
		notes := fmt.Sprintf("operator-seeded manual lead (provenance %s)", strings.TrimSpace(*source))
		if b := strings.TrimSpace(*build); b != "" {
			notes += "; confirmed build " + b
		}
		cue := intelligence.ResearchIntelCue{
			ID:                  cueID,
			Title:               firstNonEmpty([]string{strings.TrimSpace(*title), strings.TrimSpace(*primitive), cueID}, cueID),
			Status:              "needs-run",
			Priority:            prio,
			Component:           strings.TrimSpace(*surface),
			Boundary:            strings.TrimSpace(*boundary),
			BugClass:            strings.TrimSpace(*bugClass),
			BugClassSource:      "typed-mark",
			Primitive:           strings.TrimSpace(*primitive),
			AttackerModel:       strings.TrimSpace(*attacker),
			HarnessIdea:         strings.TrimSpace(*next),
			HarnessCmd:          strings.TrimSpace(*harnessCmd),
			ArtifactRequirement: firstNonEmpty([]string{strings.TrimSpace(*artifact), "runtime Gate-0 artifact in a distinct victim across the boundary"}, ""),
			YieldTier:           strings.ToUpper(strings.TrimSpace(*tier)),
			Tags:                tags,
		}
		// Carry every other operator-seeded cue forward; emitting only the new/updated cue
		// updates it in place (MergeGeneratedSource preserves owned cues it does not re-emit).
		src := intelligence.ResearchIntelSource{
			ID:      intelligence.OperatorManualLeadSourceID,
			Name:    "Operator manual leads",
			URL:     "internal://appleworm/operator-manual-lead",
			Type:    "operator-seed",
			Trust:   "operator",
			Refresh: "manual",
			Notes:   "Operator-authored confirmed-live leads; never feed-generated, never auto-retired.",
		}
		if _, _, err := manifest.MergeGeneratedSource(src, []intelligence.ResearchIntelCue{cue}); err != nil {
			return err
		}
		result = map[string]any{"action": "seed", "id": cueID, "priority": prio, "tier": cue.YieldTier, "lead_key": cue.LeadKey()}
		return intelligence.SaveResearchIntel(manifestPath, manifest)
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, "research-intel seed:", err)
		os.Exit(1)
	}
	if *jsonOut {
		emitJSON(result)
		return
	}
	fmt.Printf("research-intel seed: %v\n", result)
}

func researchIntelStatePath() string {
	if p := strings.TrimSpace(os.Getenv("APPLEWORM_RESEARCH_INTEL_STATE")); p != "" {
		return p
	}
	return intelligence.DefaultAppleResearchIntelStatePath
}

func researchIntelRefreshLedgerPath() string {
	if p := strings.TrimSpace(os.Getenv("APPLEWORM_RESEARCH_INTEL_REFRESH_LEDGER")); p != "" {
		return p
	}
	return intelligence.DefaultAppleResearchIntelRefreshLedgerPath
}

func researchIntelCueExists(cues []intelligence.ResearchIntelCue, id string) bool {
	id = strings.TrimSpace(id)
	for _, cue := range cues {
		if cue.ID == id {
			return true
		}
	}
	return false
}

func researchIntelTagForClass(class string) string {
	switch strings.ToLower(strings.TrimSpace(class)) {
	case "tcc-db", "tcc-database", "tcc-target-flag":
		return "target-flag"
	case "tcc-bypass", "sandbox-tcc-bypass", "tcc":
		return "tcc"
	case "sandbox-escape", "app-sandbox", "sandbox", "sandbox-chain", "sandbox-to-user", "sandbox-full-chain":
		return "sandbox"
	case "privilege-escalation", "privileged-sink", "privileged-sink-gap", "lpe", "privesc", "privesc-chain", "root-chain":
		return "privilege-escalation"
	case "file-read", "path-traversal-file-read":
		return "file-read"
	case "spoofed-injection", "confused-deputy":
		return "confused-deputy"
	case "race", "toctou":
		return "race"
	case "memory-corruption", "memcorrupt", "integer-overflow-alloc", "type-confusion-deserialize":
		return "memory-corruption"
	case "primitive-conversion", "exploit-escalation", "target-flag-upgrade", "rw-upgrade":
		return "primitive-conversion"
	case "crash-oracle", "exploit-stability", "oracle", "remote-stability":
		return "crash-oracle"
	case "crash-to-controlled-primitive", "crash-primitive":
		return "crash-oracle"
	case "pac", "pac-bypass", "jop", "arm64e", "control-flow", "pac-dataonly", "pac-dataonly-escalation":
		return "pac"
	case "heap-grooming", "grooming", "iosurface", "ool-memory", "ool-ports", "kernel-groom-matrix":
		return "heap-grooming"
	case "xpc-lifetime-confusion", "xpc-lifetime", "xpc":
		return "xpc"
	case "task-port", "fake-port", "mach-port", "mach-ports", "ports", "pop", "push":
		return "task-port"
	case "one-shot", "blastpass", "image-chain":
		return "one-shot"
	case "logic-bug", "mitigation-independent":
		return "logic-bug"
	case "mte", "mie", "mie-bypass", "nonmte", "controlled-write":
		return "mte"
	case "submission-history", "standing-risk", "dedupe", "submitted", "duplicate":
		return "submission-history"
	case "caller-trace", "caller-defense":
		return "caller-trace"
	case "sideeffect", "side-effect", "denied-baseline", "sideeffect-to-impact-upgrade":
		return "sideeffect"
	case "jsc", "webkit-jsc", "fakeobj", "addrof":
		return "jsc"
	case "browser", "safari", "webkit", "webcontent", "browser-sandbox":
		return "browser"
	case "wireless", "wireless-proximity", "awdl", "airdrop", "proximity", "continuity":
		return "wireless"
	case "pcc", "private-cloud-compute", "apple-intelligence", "ai-privacy":
		return "pcc"
	case "siri", "lock-state":
		return "siri"
	case "differential-privacy", "differentialprivacy", "privacy-analytics":
		return "differential-privacy"
	case "baseband", "commcenter", "ari":
		return "baseband"
	case "findmy", "find-my", "offline-finding":
		return "findmy"
	case "endpoint-security", "endpointsecurity", "esf":
		return "endpoint-security"
	case "keychain", "passwords", "icloud-secrets":
		return "credentials"
	case "screensharing", "screen-sharing", "rfb", "vnc":
		return "screensharing"
	case "metal", "gpu":
		return "gpu"
	case "lockdown", "lockdown-mode":
		return "lockdown-mode"
	case "beta", "beta-regression":
		return "beta"
	case "thumbnail", "vtdecoder", "quicklook", "distinct-victim":
		return "thumbnail"
	case "shortcuts", "automation":
		return "shortcuts"
	case "softwareupdate":
		return "softwareupdate"
	case "storagekit":
		return "storagekit"
	case "smb", "dcerpc", "network", "remote-parser":
		return "network"
	case "credential-leak", "credentials", "netauth":
		return "credentials"
	case "reverse-engineering", "re", "mach-o", "macho", "lldb", "runtime-proof", "crash-triage":
		return "reverse-engineering"
	case "0-click", "zero-click", "zero-click-rce":
		return "0-click"
	case "kernel", "iokit", "kernel-rce", "kernel-code-exec", "kernel-target-flag":
		return "kernel"
	case "sip-bypass", "rootless":
		return "sip"
	case "gatekeeper-bypass", "gatekeeper":
		return "gatekeeper"
	case "code-signing-entitlement-bypass", "entitlements":
		return "entitlements"
	case "diskarbitrationd", "storagekitd", "mount":
		return "diskarbitrationd"
	case "0-click-parser-memory-corruption", "parser":
		return "parser"
	case "kernel-memory-corruption":
		return "kernel"
	default:
		return ""
	}
}

type researchIntelYield struct {
	Tier    string
	Score   int
	Upgrade string
}

func researchIntelTierForClass(class string) string {
	switch strings.ToLower(strings.TrimSpace(class)) {
	case "s", "s-tier", "tier-s", "top-tier", "highest-tier":
		return "S"
	case "a", "a-tier", "tier-a":
		return "A"
	case "b", "b-tier", "tier-b":
		return "B"
	case "zero-click", "0-click", "zero-click-rce":
		return "S"
	case "baseband", "commcenter", "ari", "wireless-proximity":
		return "S"
	case "kernel-rce", "kernel-code-exec", "kernel-target-flag":
		return "S"
	case "mie-bypass", "mitigation-bypass":
		return "S"
	case "sandbox-chain", "sandbox-full-chain":
		return "A"
	case "tcc-db", "tcc-database", "tcc-target-flag":
		return "B"
	default:
		return ""
	}
}

// researchIntelBountyYield prefers the cue's STRUCTURED yield_tier and only falls back to the
// keyword classifier for cues that predate the field. The classifier joins every field into one
// lowercase blob, so an incidental word anywhere in a cue moved its payout tier and renaming a
// component silently reclassified it; the rulebook requires scorers to key off typed fields.
func researchIntelBountyYield(cue intelligence.ResearchIntelCue) researchIntelYield {
	tier := strings.ToUpper(strings.TrimSpace(cue.YieldTier))
	switch tier {
	case "S", "A", "B", "C", "D":
	default:
		return researchIntelBountyYieldFromText(cue)
	}
	y := researchIntelBountyYieldFromText(cue)
	// Keep the classifier's narrative fields (upgrade action, reasoning) but let the declared
	// tier decide the score, so a producer cannot be overridden by wording.
	y.Tier = tier
	y.Score = researchIntelTierScore(tier)
	return y
}

// researchIntelTierScore maps the payout tier to the scheduler's numeric weight.
func researchIntelTierScore(tier string) int {
	switch strings.ToUpper(strings.TrimSpace(tier)) {
	case "S":
		return 5
	case "A":
		return 4
	case "B":
		return 3
	case "C":
		return 2
	default:
		return 1
	}
}

func researchIntelBountyYieldFromText(cue intelligence.ResearchIntelCue) researchIntelYield {
	low := strings.ToLower(strings.Join([]string{
		cue.Title,
		cue.Component,
		cue.Boundary,
		cue.BugClass,
		cue.Primitive,
		cue.AttackerModel,
		cue.Preconditions,
		cue.HarnessIdea,
		cue.ArtifactRequirement,
		strings.Join(cue.Tags, " "),
	}, " "))

	tier := "D"
	score := 1
	switch {
	case researchIntelHasTerm(low, "0-click") || strings.Contains(low, "zero-click") || strings.Contains(low, "blastdoor") || strings.Contains(low, "imessage") || strings.Contains(low, "one-shot"):
		tier, score = "S", 5
	case researchIntelHighCeilingRCE(low):
		tier, score = "S", 5
	case strings.Contains(low, "wireless") || strings.Contains(low, "awdl") || strings.Contains(low, "airdrop") || strings.Contains(low, "proximity") || strings.Contains(low, "pcc") || strings.Contains(low, "private cloud compute"):
		tier, score = "S", 5
	case strings.Contains(low, "browser") || strings.Contains(low, "safari") || strings.Contains(low, "webcontent") || strings.Contains(low, "webkit"):
		tier, score = "A", 4
	case strings.Contains(low, "kernel") && (strings.Contains(low, "target-flag") || strings.Contains(low, "task-port") || strings.Contains(low, "code-exec") || strings.Contains(low, "rce")):
		tier, score = "S", 5
	case strings.Contains(low, "kernel") || containsWholeWord(low, "pac") || containsWholeWord(low, "jop") || strings.Contains(low, "primitive-conversion") || strings.Contains(low, "heap-grooming"):
		tier, score = "A", 4
	case strings.Contains(low, "sandbox") && (strings.Contains(low, "escape") || strings.Contains(low, "root") || strings.Contains(low, "privilege-escalation") || strings.Contains(low, "full system")):
		tier, score = "A", 4
	case strings.Contains(low, "gatekeeper") || strings.Contains(low, "quarantine") || strings.Contains(low, "notarization"):
		tier, score = "B", 3
	case strings.Contains(low, "tcc") && (strings.Contains(low, "target-flag") || strings.Contains(low, "database") || researchIntelHasTerm(low, "db") || strings.Contains(low, "protected") || strings.Contains(low, "photos") || strings.Contains(low, "location") || strings.Contains(low, "camera") || strings.Contains(low, "microphone") || strings.Contains(low, "contacts") || strings.Contains(low, "fda")):
		tier, score = "B", 3
	case strings.Contains(low, "privilege-escalation") || researchIntelHasTerm(low, "privesc") || strings.Contains(low, "protected data") || strings.Contains(low, "tcc-bypass") || strings.Contains(low, "auth-bypass") || strings.Contains(low, "auth bypass"):
		tier, score = "B", 3
	case strings.Contains(low, "credential leak") || strings.Contains(low, "token replay") || strings.Contains(low, "keychain") || strings.Contains(low, "passwords.app"):
		tier, score = "B", 3
	case strings.Contains(low, "nehelper") || strings.Contains(low, "vpn configuration") || strings.Contains(low, "network extension configuration"):
		tier, score = "C", 2
	case strings.Contains(low, "sideeffect") || strings.Contains(low, "side-effect") || strings.Contains(low, "file-read") || strings.Contains(low, "metadata") || strings.Contains(low, "path"):
		tier, score = "C", 2
	}

	return researchIntelYield{
		Tier:    tier,
		Score:   score,
		Upgrade: researchIntelUpgradeAction(cue, tier),
	}
}

func researchIntelHighCeilingRCE(low string) bool {
	if !strings.Contains(low, "remote code execution") && !researchIntelHasTerm(low, "rce") {
		return false
	}
	return containsAny(low,
		"pre-auth",
		"preauth",
		"pre-authenticated",
		"zero-click",
		"0-click",
		"one-shot",
		"network pre-auth",
		"wireless",
		"proximity",
		"airdrop",
		"awdl",
		"imessage",
		"blastdoor",
		"screensharing",
		"screen sharing",
		"baseband",
	)
}

func researchIntelUpgradeAction(cue intelligence.ResearchIntelCue, tier string) string {
	low := strings.ToLower(strings.Join([]string{
		cue.Title,
		cue.Component,
		cue.Boundary,
		cue.BugClass,
		cue.Primitive,
		cue.ArtifactRequirement,
		strings.Join(cue.Tags, " "),
	}, " "))

	switch {
	case tier == "S":
		return "prove one-shot delivery or kernel Target Flag/PAC-resilient execution in the real victim"
	case strings.Contains(low, "kernel"):
		return "convert primitive to task-port, Target Flag, or PAC-resilient kernel code execution artifact"
	case containsWholeWord(low, "pac") || containsWholeWord(low, "jop") || strings.Contains(low, "heap-grooming") || strings.Contains(low, "primitive-conversion"):
		return "attach conversion to a real crash/RW primitive and show the mitigation-aware state change"
	case strings.Contains(low, "sandbox"):
		return "chain from sandbox to uid/root action, protected file write, or protected TCC data read with denied baseline"
	case strings.Contains(low, "tcc"):
		return "upgrade read side effect to protected bytes/pixels/location or TCC.db mutation with Target Flag"
	case strings.Contains(low, "crash") || strings.Contains(low, "memory") || strings.Contains(low, "parser"):
		return "turn crash into controlled read/write in a distinct Apple victim, then seek Target Flag or 0-click delivery"
	case strings.Contains(low, "sideeffect") || strings.Contains(low, "side-effect") || strings.Contains(low, "file-read") || strings.Contains(low, "metadata") || strings.Contains(low, "path"):
		return "upgrade metadata/path disclosure to protected content bytes, pixels, location, credentials, or TCC.db mutation"
	default:
		return "map to the highest Apple boundary first: 0-click, kernel, sandbox escape, TCC protected data, or privesc"
	}
}

func filterResearchIntelByYield(rows []intelligence.ResearchIntelCue, tierFilter string, highValue bool) []intelligence.ResearchIntelCue {
	tierFilter = strings.ToUpper(strings.TrimSpace(tierFilter))
	if tierFilter == "" && !highValue {
		return rows
	}
	out := make([]intelligence.ResearchIntelCue, 0, len(rows))
	for _, row := range rows {
		yield := researchIntelBountyYield(row)
		if tierFilter != "" && yield.Tier != tierFilter {
			continue
		}
		if highValue && yield.Score < 3 {
			continue
		}
		out = append(out, row)
	}
	return out
}

func sortResearchIntelByYield(rows []intelligence.ResearchIntelCue) {
	sort.SliceStable(rows, func(i, j int) bool {
		left := researchIntelBountyYield(rows[i])
		right := researchIntelBountyYield(rows[j])
		if left.Score != right.Score {
			return left.Score > right.Score
		}
		if rows[i].Priority != rows[j].Priority {
			return rows[i].Priority > rows[j].Priority
		}
		if rows[i].UpdatedAt != rows[j].UpdatedAt {
			return rows[i].UpdatedAt > rows[j].UpdatedAt
		}
		return rows[i].ID < rows[j].ID
	})
}

func limitResearchIntelRows(rows []intelligence.ResearchIntelCue, limit int) []intelligence.ResearchIntelCue {
	if limit > 0 && len(rows) > limit {
		return rows[:limit]
	}
	return rows
}

func filterResearchSources(sources []intelligence.ResearchIntelSource, tag string) []intelligence.ResearchIntelSource {
	tag = strings.ToLower(strings.TrimSpace(tag))
	if tag == "" {
		return sources
	}
	out := make([]intelligence.ResearchIntelSource, 0, len(sources))
	for _, source := range sources {
		for _, t := range source.Tags {
			if strings.ToLower(strings.TrimSpace(t)) == tag {
				out = append(out, source)
				break
			}
		}
	}
	return out
}

func printResearchIntelSources(sources []intelligence.ResearchIntelSource) {
	if len(sources) == 0 {
		fmt.Println("(no research intel sources)")
		return
	}
	for _, source := range sources {
		fmt.Printf("%s %-10s %-14s %s\n", source.ID, source.Type, source.Trust, source.URL)
		if strings.TrimSpace(source.Notes) != "" {
			fmt.Printf("  note: %s\n", source.Notes)
		}
	}
}

func printResearchIntelLeads(rows []intelligence.ResearchIntelCue) {
	if len(rows) == 0 {
		fmt.Println("(no public Apple research intel cues match)")
		return
	}
	fmt.Println("Public Apple research intel cues. Treat as lead-shaping only: Gate-0 runtime artifact still required.")
	for _, r := range rows {
		yield := researchIntelBountyYield(r)
		fmt.Printf("lead=%s id=%s status=%s tier=%s priority=%.0f component=%q class=%q\n", r.LeadKey(), r.ID, r.Status, yield.Tier, r.Priority, r.Component, r.BugClass)
		fmt.Printf("  upgrade: %s\n", yield.Upgrade)
		fmt.Printf("  boundary: %s\n", r.Boundary)
		fmt.Printf("  primitive: %s\n", r.Primitive)
		fmt.Printf("  lease: ./bin/appleworm-mem lease -key %s -surface %q -strategy public-apple-research -class %q -method %s -location %q\n",
			r.LeadKey(), r.Component, r.BugClass, researchIntelMethod(r), r.Component)
		if strings.TrimSpace(r.HarnessIdea) != "" {
			fmt.Printf("  harness: %s\n", r.HarnessIdea)
		}
		fmt.Printf("  artifact: %s\n", r.ArtifactRequirement)
		if strings.TrimSpace(r.RejectionRisk) != "" {
			fmt.Printf("  reject-risk: %s\n", r.RejectionRisk)
		}
		if len(r.URLs) > 0 {
			fmt.Printf("  urls: %s\n", strings.Join(r.URLs, " "))
		}
	}
}

// researchIntelVerifyCuratedSetIssues fails when the manifest is a bare generator echo: it holds
// cues, it declares the apple-cve-matrix generator source, and NOT ONE cue comes from any other
// source. That is the exact fingerprint of a rebuild-from-an-empty-file, because the generator is
// the only producer that can recreate its rows from scratch.
//
// Why this check exists: on 2026-10-27 the M2 deploy index-prune removed the manifest's index entry
// (scripts/deploy-m2.sh SOURCE_EXCLUDE_RE excludes it from the tarball, so nothing re-materialized
// it) and the next feed cycle started from EmptyResearchIntelManifest. 259 curated cues, 188
// sources and 158 ledger rows vanished, yet Validate() and `research-intel verify` both passed --
// nothing compared the manifest against a prior shape, so the loss was silent. Across the 60
// commits before the incident every manifest with cues kept a non-generator set (>=96 cues); only
// the two damaged commits had zero. The generator id comes from the ONE constant, never a literal.
func researchIntelVerifyCuratedSetIssues(manifest *intelligence.ResearchIntelManifest) []string {
	if manifest == nil || len(manifest.Cues) == 0 {
		return nil
	}
	generator := intelligence.DefaultAppleCVEResearchSourceID
	declaresGenerator := false
	for _, source := range manifest.Sources {
		if strings.TrimSpace(source.ID) == generator {
			declaresGenerator = true
			break
		}
	}
	if !declaresGenerator {
		return nil
	}
	for _, cue := range manifest.Cues {
		curated := false
		for _, sourceID := range cue.SourceIDs {
			if strings.TrimSpace(sourceID) != generator {
				curated = true
				break
			}
		}
		if curated {
			return nil
		}
	}
	return []string{fmt.Sprintf(
		"manifest: curated set is EMPTY -- all %d cues come from the %q generator only (%d source(s)); this is the rebuild-from-an-absent-file fingerprint (restore with `research-intel union -ref <rev>`)",
		len(manifest.Cues), generator, len(manifest.Sources))}
}

func researchIntelVerifyIssues(manifest *intelligence.ResearchIntelManifest) []string {
	if manifest == nil {
		return []string{"manifest: nil"}
	}
	var issues []string
	issues = append(issues, researchIntelVerifyCuratedSetIssues(manifest)...)
	sources := map[string]bool{}
	for _, source := range manifest.Sources {
		id := strings.TrimSpace(source.ID)
		if id == "" {
			issues = append(issues, "source: missing id")
			continue
		}
		if sources[id] {
			issues = append(issues, fmt.Sprintf("source %q: duplicate id", id))
		}
		sources[id] = true
		if strings.TrimSpace(source.URL) == "" {
			issues = append(issues, fmt.Sprintf("source %q: missing url", id))
		} else if path, ok := researchIntelResolvedFileSourcePath(source.URL); ok {
			if strings.TrimSpace(path) == "" {
				issues = append(issues, fmt.Sprintf("source %q: empty file source path", id))
			} else if _, err := os.Stat(path); err != nil {
				if os.IsNotExist(err) {
					issues = append(issues, fmt.Sprintf("source %q: missing file source %q", id, path))
				} else {
					issues = append(issues, fmt.Sprintf("source %q: file source %q not accessible: %v", id, path, err))
				}
			}
		}
	}
	cues := map[string]bool{}
	for _, cue := range manifest.Cues {
		id := strings.TrimSpace(cue.ID)
		if id == "" {
			issues = append(issues, "cue: missing id")
			continue
		}
		if cues[id] {
			issues = append(issues, fmt.Sprintf("cue %q: duplicate id", id))
		}
		cues[id] = true
		if len(cue.SourceIDs) == 0 {
			issues = append(issues, fmt.Sprintf("cue %q: missing source_ids", id))
		}
		for _, sourceID := range cue.SourceIDs {
			if !sources[strings.TrimSpace(sourceID)] {
				issues = append(issues, fmt.Sprintf("cue %q: unknown source %q", id, sourceID))
			}
		}
		if researchIntelWeakArtifact(cue.ArtifactRequirement) {
			issues = append(issues, fmt.Sprintf("cue %q: weak artifact_requirement", id))
		}
		method := researchIntelMethod(cue)
		if method == "static-audit" && researchIntelRequiresRuntime(cue) {
			issues = append(issues, fmt.Sprintf("cue %q: runtime/flag tag routes to static-audit", id))
		}
	}
	return issues
}

func researchIntelResolvedFileSourcePath(rawURL string) (string, bool) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || !strings.EqualFold(u.Scheme, "file") {
		return "", false
	}
	pathValue := u.Path
	if pathValue == "" {
		pathValue = u.Opaque
	}
	if unescaped, err := url.PathUnescape(pathValue); err == nil {
		pathValue = unescaped
	}
	pathValue = strings.TrimSpace(pathValue)
	if pathValue == "" {
		return "", true
	}
	if !filepath.IsAbs(pathValue) {
		pathValue = filepath.Join(researchIntelRepoRoot(), pathValue)
	}
	return filepath.Clean(pathValue), true
}

func researchIntelRepoRoot() string {
	wd, err := os.Getwd()
	if err != nil || strings.TrimSpace(wd) == "" {
		return "."
	}
	for dir := wd; ; dir = filepath.Dir(dir) {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			if _, err := os.Stat(filepath.Join(dir, "AGENTS.md")); err == nil {
				return dir
			}
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return wd
		}
	}
}

func researchIntelVerifyLedgerIssues(manifest *intelligence.ResearchIntelManifest, ledger *intelligence.ResearchIntelRefreshLedger) []string {
	if manifest == nil || ledger == nil {
		return nil
	}
	sourceByID := map[string]intelligence.ResearchIntelSource{}
	for _, source := range manifest.Sources {
		sourceByID[source.ID] = source
	}
	cueByID := map[string]bool{}
	for _, cue := range manifest.Cues {
		cueByID[cue.ID] = true
	}
	var issues []string
	for _, row := range ledger.Entries {
		source, ok := sourceByID[row.SourceID]
		if !ok {
			issues = append(issues, fmt.Sprintf("refresh-ledger source %q: not present in manifest", row.SourceID))
			continue
		}
		if strings.TrimSpace(row.URL) != strings.TrimSpace(source.URL) {
			issues = append(issues, fmt.Sprintf("refresh-ledger source %q: url mismatch", row.SourceID))
		}
		for _, cueID := range row.ExtractedCues {
			if !cueByID[strings.TrimSpace(cueID)] {
				issues = append(issues, fmt.Sprintf("refresh-ledger source %q: unknown extracted cue %q", row.SourceID, cueID))
			}
		}
	}
	return issues
}

func researchIntelVerifyLedgerCoverageIssues(manifest *intelligence.ResearchIntelManifest, ledger *intelligence.ResearchIntelRefreshLedger) []string {
	if manifest == nil || ledger == nil {
		return nil
	}
	covered := map[string]bool{}
	for _, row := range ledger.Entries {
		covered[strings.TrimSpace(row.SourceID)] = true
	}
	var issues []string
	for _, source := range manifest.Sources {
		if !researchIntelSourceNeedsLedger(source) {
			continue
		}
		if !covered[source.ID] {
			issues = append(issues, fmt.Sprintf("refresh-ledger source %q: missing strict ledger row", source.ID))
		}
	}
	return issues
}

func researchIntelVerifyRecentLedgerCoverageIssues(manifest *intelligence.ResearchIntelManifest, ledger *intelligence.ResearchIntelRefreshLedger, since string) []string {
	if manifest == nil || ledger == nil {
		return nil
	}
	since = strings.TrimSpace(since)
	if since == "" {
		return nil
	}
	coveredSource := map[string]bool{}
	coveredCue := map[string]bool{}
	for _, row := range ledger.Entries {
		coveredSource[strings.TrimSpace(row.SourceID)] = true
		for _, cueID := range row.ExtractedCues {
			coveredCue[strings.TrimSpace(cueID)] = true
		}
	}
	sourceByID := map[string]intelligence.ResearchIntelSource{}
	for _, source := range manifest.Sources {
		sourceByID[source.ID] = source
	}
	var issues []string
	missingRecentSource := map[string]bool{}
	for _, source := range manifest.Sources {
		if !researchIntelSourceNeedsLedger(source) || !researchIntelDateAtLeast(source.LastSeen, since) {
			continue
		}
		if !coveredSource[source.ID] {
			missingRecentSource[source.ID] = true
			issues = append(issues, fmt.Sprintf("refresh-ledger source %q: missing recent-source ledger row", source.ID))
		}
	}
	for _, cue := range manifest.Cues {
		if !researchIntelDateAtLeast(cue.UpdatedAt, since) {
			continue
		}
		needsCueLedger := researchIntelCueNeedsRecentLedger(cue, sourceByID)
		if needsCueLedger && !coveredCue[cue.ID] {
			issues = append(issues, fmt.Sprintf("refresh-ledger cue %q: missing recent-cue ledger extraction", cue.ID))
		}
		for _, sourceID := range cue.SourceIDs {
			sourceID = strings.TrimSpace(sourceID)
			source, ok := sourceByID[sourceID]
			if !ok || !researchIntelSourceNeedsLedger(source) {
				continue
			}
			if !coveredSource[sourceID] && !missingRecentSource[sourceID] {
				issues = append(issues, fmt.Sprintf("refresh-ledger cue %q: source %q missing recent-source ledger row", cue.ID, sourceID))
			}
		}
	}
	return issues
}

func researchIntelVerifyFreshnessIssues(manifest *intelligence.ResearchIntelManifest, ledger *intelligence.ResearchIntelRefreshLedger, now time.Time) []string {
	if manifest == nil || ledger == nil {
		return nil
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	rowBySource := map[string]intelligence.ResearchIntelRefreshRow{}
	for _, row := range ledger.Entries {
		rowBySource[strings.TrimSpace(row.SourceID)] = row
	}
	var issues []string
	for _, source := range manifest.Sources {
		maxAge, ok := researchIntelRefreshMaxAge(source.Refresh)
		if !ok || !researchIntelSourceNeedsLedger(source) {
			continue
		}
		row, ok := rowBySource[source.ID]
		if !ok {
			issues = append(issues, fmt.Sprintf("refresh-ledger source %q: missing %s freshness ledger row", source.ID, strings.TrimSpace(source.Refresh)))
			continue
		}
		fetched, ok := researchIntelParseLedgerTime(row.LastFetched)
		if !ok {
			issues = append(issues, fmt.Sprintf("refresh-ledger source %q: invalid last_fetched %q", source.ID, row.LastFetched))
			continue
		}
		if now.Sub(fetched) > maxAge {
			issues = append(issues, fmt.Sprintf("refresh-ledger source %q: overdue %s last_fetched %s older than %s", source.ID, strings.TrimSpace(source.Refresh), row.LastFetched, maxAge))
		}
	}
	return issues
}

func researchIntelCueNeedsRecentLedger(cue intelligence.ResearchIntelCue, sourceByID map[string]intelligence.ResearchIntelSource) bool {
	for _, sourceID := range cue.SourceIDs {
		sourceID = strings.TrimSpace(sourceID)
		source, ok := sourceByID[sourceID]
		if ok && researchIntelSourceNeedsLedger(source) {
			return true
		}
	}
	return false
}

func researchIntelSourceNeedsLedger(source intelligence.ResearchIntelSource) bool {
	url := strings.ToLower(strings.TrimSpace(source.URL))
	if !strings.HasPrefix(url, "http://") && !strings.HasPrefix(url, "https://") {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(source.Type)) {
	case "", "local-history":
		return false
	default:
		return true
	}
}

func researchIntelDateAtLeast(value, threshold string) bool {
	value = strings.TrimSpace(value)
	threshold = strings.TrimSpace(threshold)
	if value == "" || threshold == "" {
		return false
	}
	if len(value) > 10 {
		value = value[:10]
	}
	if len(threshold) > 10 {
		threshold = threshold[:10]
	}
	return value >= threshold
}

func researchIntelRefreshMaxAge(refresh string) (time.Duration, bool) {
	switch strings.ToLower(strings.TrimSpace(refresh)) {
	case "daily":
		return 36 * time.Hour, true
	case "weekly":
		return 8 * 24 * time.Hour, true
	default:
		return 0, false
	}
}

func researchIntelParseLedgerTime(value string) (time.Time, bool) {
	value = strings.TrimSpace(value)
	if value == "" {
		return time.Time{}, false
	}
	for _, layout := range []string{time.RFC3339, "2006-01-02"} {
		parsed, err := time.Parse(layout, value)
		if err == nil {
			return parsed.UTC(), true
		}
	}
	return time.Time{}, false
}

func researchIntelWeakArtifact(artifact string) bool {
	low := strings.ToLower(strings.TrimSpace(artifact))
	if len(low) < 40 {
		return true
	}
	switch low {
	case "todo", "tbd", "none", "n/a", "na", "proof", "runtime artifact", "log", "logs", "bytes", "crash":
		return true
	}
	if strings.Contains(low, "edit") || strings.Contains(low, "placeholder") {
		return true
	}
	return false
}

func researchIntelRequiresRuntime(cue intelligence.ResearchIntelCue) bool {
	for _, tag := range cue.Tags {
		switch strings.ToLower(strings.TrimSpace(tag)) {
		case "runtime-proof", "gate0", "crash-triage", "target-flag":
			return true
		}
	}
	return false
}

func researchIntelProofCue(cues []intelligence.ResearchIntelCue, id, classTag string) (intelligence.ResearchIntelCue, bool) {
	id = strings.TrimSpace(id)
	classTag = strings.ToLower(strings.TrimSpace(classTag))
	if id != "" {
		// Accept both the bare cue id and the canonical "research-intel-" lead-key
		// form: queue next_commands (high-reward-recovery) pass item.LeadKey, and
		// every lead key in the manifest is "research-intel-" + cue.ID.
		id = strings.TrimPrefix(strings.TrimPrefix(id, "yield:"), "research-intel-")
		for _, cue := range cues {
			if cue.ID == id {
				return cue, true
			}
		}
		return intelligence.ResearchIntelCue{}, false
	}
	if classTag == "" {
		return intelligence.ResearchIntelCue{}, false
	}
	var best intelligence.ResearchIntelCue
	ok := false
	for _, cue := range cues {
		if !researchIntelCueHasTag(cue, classTag) && !strings.Contains(strings.ToLower(cue.BugClass), classTag) {
			continue
		}
		if !ok || cue.Priority > best.Priority {
			best = cue
			ok = true
		}
	}
	return best, ok
}

func researchIntelCueHasTag(cue intelligence.ResearchIntelCue, tag string) bool {
	tag = strings.ToLower(strings.TrimSpace(tag))
	for _, cueTag := range cue.Tags {
		if strings.ToLower(strings.TrimSpace(cueTag)) == tag {
			return true
		}
	}
	return false
}

func printResearchIntelProofNote(cue intelligence.ResearchIntelCue) {
	fmt.Printf("proof_note: %s\n", cue.ID)
	fmt.Printf("component: %s\n", cue.Component)
	fmt.Printf("boundary: %s\n", cue.Boundary)
	fmt.Printf("method: %s\n", researchIntelMethod(cue))
	fmt.Println("target_profile: <bundle/helper/framework/XPC path, Info.plist route, code signature, entitlements, Mach-O imports/exports, ObjC/Swift symbols, local state>")
	fmt.Println("static_clue: <string/symbol/selector/branch/crash-offset and why it is only a lead>")
	fmt.Println("runtime_probe: <LLDB breakpoint/watchpoint/log/fs_usage/lsof/nettop/mock-server command and exact artifact path>")
	fmt.Println("observed_state: <caller args, registers, object identity, parsed size/path/selector, return value, process/PID>")
	fmt.Println("attacker_control: <which input field controls the observed state; exclude loopback bytes>")
	fmt.Println("victim_artifact: <distinct Apple victim procName or privileged side-effect; include .ips/log/readback path>")
	fmt.Printf("required_artifact: %s\n", cue.ArtifactRequirement)
	fmt.Printf("reject_if: %s\n", cue.RejectionRisk)
}

func researchIntelMethod(cue intelligence.ResearchIntelCue) string {
	low := strings.ToLower(cue.BugClass + " " + cue.Primitive + " " + strings.Join(cue.Tags, " "))
	switch {
	case researchIntelHasTerm(low, "agx") && (researchIntelHasTerm(low, "rtkit") || researchIntelHasTerm(low, "ttbr") || strings.Contains(low, "saved-state") || strings.Contains(low, "hibernation")):
		return "disasm-diff"
	case strings.Contains(low, "caller-trace") || strings.Contains(low, "caller-defense"):
		return "caller-trace"
	case strings.Contains(low, "sideeffect") || strings.Contains(low, "denied-baseline"):
		return "runtime-trace"
	case strings.Contains(low, "reverse-engineering") || strings.Contains(low, "runtime-proof") || strings.Contains(low, "crash-triage") || strings.Contains(low, "gate0") || strings.Contains(low, "mach-o") || strings.Contains(low, "macho") || researchIntelHasTerm(low, "lldb"):
		return "runtime-trace"
	case strings.Contains(low, "primitive-conversion") || researchIntelHasTerm(low, "pac") || strings.Contains(low, "heap-grooming") || strings.Contains(low, "target-flag") || strings.Contains(low, "task-port") || researchIntelHasTerm(low, "mte") || researchIntelHasTerm(low, "mie"):
		return "exploit-escalation"
	case strings.Contains(low, "submission-history") || strings.Contains(low, "dedupe") || strings.Contains(low, "standing-risk"):
		return "history-dedupe"
	case strings.Contains(low, "parser"):
		return learning.DynamicParserTriageMethod
	case strings.Contains(low, "memory") || strings.Contains(low, "uaf") || strings.Contains(low, "oob"):
		return "structure-preserving-fuzz"
	case strings.Contains(low, "xpc") || strings.Contains(low, "tcc") || strings.Contains(low, "sandbox") || strings.Contains(low, "confused"):
		return "runtime-trace"
	default:
		return "static-audit"
	}
}

func researchIntelHasTerm(text, term string) bool {
	replacer := strings.NewReplacer(
		"-", " ",
		"_", " ",
		"/", " ",
		",", " ",
		".", " ",
		":", " ",
		";", " ",
		"(", " ",
		")", " ",
		"[", " ",
		"]", " ",
	)
	return strings.Contains(" "+replacer.Replace(strings.ToLower(text))+" ", " "+strings.ToLower(term)+" ")
}

// huntLogPath returns the configured hunt log path, defaulting to the standard
// location relative to the current working directory.
func huntLogPath() string {
	if p := strings.TrimSpace(os.Getenv("APPLEWORM_HUNT_LOG")); p != "" {
		return p
	}
	return "data/hunt_events.jsonl"
}

// appendResearchIntelVerdict records terminal cue state in the append-only log.
func appendResearchIntelVerdict(cueID, status, evidence string, cues []intelligence.ResearchIntelCue) error {
	surface := ""
	title := ""
	for _, c := range cues {
		if strings.EqualFold(c.ID, cueID) {
			surface = c.Component
			title = c.Title
			break
		}
	}
	reason := evidence
	if reason == "" {
		reason = title
	}
	payload, err := json.Marshal(huntlog.VerdictPayload{
		CueID:   cueID,
		Status:  strings.ToLower(strings.TrimSpace(status)),
		Reason:  reason,
		Surface: surface,
		Token:   cueID,
	})
	if err != nil {
		return err
	}
	hl, err := huntlog.Open(huntLogPath())
	if err != nil {
		return err
	}
	return hl.Append(context.Background(), huntlog.HuntEvent{
		Type:    string(huntlog.VerdictRecorded),
		Payload: payload,
	})
}

// projectSubmittedSurfaces regenerates data/submitted_surfaces.json from the log.
func projectSubmittedSurfaces() error {
	hl, err := huntlog.Open(huntLogPath())
	if err != nil {
		return err
	}
	target := filepath.Join(filepath.Dir(huntLogPath()), "submitted_surfaces.json")
	return hl.Project("submitted_surfaces", target)
}

// researchIntelVerifyAllIssues is the single issue set shared by the `research-intel verify` CLI
// and the doctor check, so the two can never disagree. The ledger is returned (nil on load error)
// for callers that layer extra checks on top.
func researchIntelVerifyAllIssues(manifest *intelligence.ResearchIntelManifest, now time.Time) ([]string, *intelligence.ResearchIntelRefreshLedger) {
	issues := append([]string{}, researchIntelVerifyIssues(manifest)...)
	ledger, err := intelligence.LoadResearchIntelRefreshLedger(researchIntelRefreshLedgerPath())
	if err != nil {
		return append(issues, fmt.Sprintf("refresh-ledger: %v", err)), nil
	}
	issues = append(issues, researchIntelVerifyLedgerIssues(manifest, ledger)...)
	issues = append(issues, researchIntelVerifyFreshnessIssues(manifest, ledger, now)...)
	issues = append(issues, researchIntelVerifyRecentLedgerCoverageIssues(manifest, ledger, manifest.UpdatedAt)...)
	return issues, ledger
}
