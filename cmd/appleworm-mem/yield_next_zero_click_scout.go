package main

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/hazcod/appleworm/internal/huntstrategy/learning"
	"github.com/hazcod/appleworm/internal/intelligence"
)

const (
	zeroClickScoutMaxRows          = 3
	zeroClickScoutRecentWindow     = 12 * time.Hour
	zeroClickScoutMinRewardDefault = 500000
)

type zeroClickScoutSeed struct {
	row       bountyRankRow
	cue       intelligence.ResearchIntelCue
	focus     string
	text      string
	score     int
	recent    bool
	blocked   string
	blockedBy bountyNoProgressClass
	current   []string
	packages  []string
	findings  []string
	submitted int
}

type zeroClickScoutServiceState struct {
	detail    string
	recent    bool
	completed bool
	cooldown  bool
	active    bool
	unix      int64
}

type zeroClickScoutServiceIndex map[string]zeroClickScoutServiceState

func newZeroClickScoutServiceIndex(records []learning.FeedbackRecord) zeroClickScoutServiceIndex {
	now := time.Now().Unix()
	cutoff := time.Now().Add(-zeroClickScoutRecentWindow).Unix()
	actionsByID := map[string]learning.FeedbackRecord{}
	observationsByID := map[string]learning.FeedbackRecord{}
	for _, r := range records {
		id := strings.TrimSpace(r.ID)
		switch strings.ToLower(strings.TrimSpace(r.Kind)) {
		case "action":
			if id != "" {
				actionsByID[id] = r
			}
		case "observation":
			if id != "" {
				if prev, ok := observationsByID[id]; !ok || r.Unix >= prev.Unix {
					observationsByID[id] = r
				}
			}
		}
	}

	active := map[string]learning.FeedbackRecord{}
	latest := map[string]learning.FeedbackRecord{}
	for _, r := range records {
		lead := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(r.Lead), "yield:"))
		if lead == "" {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(r.Kind)) {
		case "action":
			if !zeroClickScoutServiceActionType(r.ActionType) || r.ReconcileAfterUnix <= now {
				continue
			}
			if obs, ok := observationsByID[strings.TrimSpace(r.ID)]; ok && obs.Unix >= r.Unix {
				continue
			}
			if prev, ok := active[lead]; !ok || r.Unix >= prev.Unix {
				active[lead] = r
			}
		case "observation":
			if (r.Unix > 0 && r.Unix < cutoff) || !zeroClickScoutServiceRecordType(r, actionsByID) {
				continue
			}
			if prev, ok := latest[lead]; !ok || r.Unix >= prev.Unix {
				latest[lead] = r
			}
		}
	}

	index := zeroClickScoutServiceIndex{}
	for lead, r := range latest {
		completed := zeroClickScoutServiceComplete(r)
		index[lead] = zeroClickScoutServiceState{
			detail:    zeroClickScoutServiceDetail(r, completed),
			recent:    true,
			completed: completed,
			cooldown:  zeroClickScoutServiceCooldown(r),
			unix:      r.Unix,
		}
	}
	for lead, r := range active {
		parts := []string{"active zero-click scout action"}
		if actionType := normalizeBountyAttemptState(r.ActionType); actionType != "" {
			parts = append(parts, "action_type="+actionType)
		}
		if r.ReconcileAfterUnix > 0 {
			parts = append(parts, fmt.Sprintf("reconcile_after_unix=%d", r.ReconcileAfterUnix))
		}
		if artifact := compactYieldNextResourceDetail(strings.TrimSpace(r.ExpectedArtifact), 120); artifact != "" {
			parts = append(parts, "expected_artifact="+artifact)
		}
		index[lead] = zeroClickScoutServiceState{detail: strings.Join(parts, "; "), recent: true, active: true, unix: r.Unix}
	}
	return index
}

func (index zeroClickScoutServiceIndex) lookup(lead string) zeroClickScoutServiceState {
	return index[strings.ToLower(strings.TrimPrefix(strings.TrimSpace(lead), "yield:"))]
}

func yieldNextFromZeroClickScouts(opts yieldNextOptions) []yieldNextItem {
	opts = opts.withLedgers()
	manifest, err := intelligence.LoadResearchIntel(researchIntelManifestPath())
	if err != nil {
		return nil
	}
	state, err := intelligence.LoadResearchIntelState(researchIntelStatePath())
	if err != nil {
		return nil
	}
	rewards, err := loadAppleBountyRewards(appleBountyRewardsPath())
	if err != nil {
		return nil
	}
	minReward := opts.MinReward
	if minReward < zeroClickScoutMinRewardDefault {
		minReward = zeroClickScoutMinRewardDefault
	}
	rows := rankBountyLeads(manifest.Cues, rewards, state, minReward, 0)
	cuesByID := map[string]intelligence.ResearchIntelCue{}
	for _, cue := range manifest.Cues {
		cuesByID[cue.ID] = cue
	}
	packages := zeroClickScoutPackageContext(opts.PackageRoot, 8)
	findings := zeroClickScoutFindingContext(learning.ConfirmedFindings(), 8)
	submitted := learning.SubmittedSurfaceTokenCount()
	bountyFeedback := opts.bountyFeedback
	if len(bountyFeedback) == 0 {
		bountyFeedback = opts.feedback
	}
	bountyOutcomes := opts.bountyOutcomes
	if len(bountyOutcomes) == 0 {
		bountyOutcomes = opts.outcomes
	}
	bountyAttempts := newBountyAttemptIndex(bountyFeedback, bountyOutcomes, learning.CurrentBuild())
	scoutService := newZeroClickScoutServiceIndex(bountyFeedback)
	var seeds []zeroClickScoutSeed
	for _, row := range rows {
		cue, ok := cuesByID[row.CueID]
		if !ok || bountyLeadLeaseActive(row) {
			continue
		}
		if bountyCueIsBonusOnly(cue) {
			continue
		}
		text := zeroClickScoutCandidateText(row, cue)
		score, focus := zeroClickScoutScore(text)
		if score <= 0 {
			continue
		}
		lead := zeroClickScoutLeadKey(row)
		if canonicalLeadWorkspaceClosed(lead) {
			continue
		}
		service := scoutService.lookup(lead)
		if service.active {
			continue
		}
		current := zeroClickScoutEscalationContext(opts.openEscalations, text, 8)
		if reason, class, blocked := bountyAttempts.recentNoProgress(row, cue); blocked {
			if service.cooldown {
				continue
			}
			if service.completed && !zeroClickScoutRelatedNoProgressAfter(bountyFeedback, bountyOutcomes, row, cue, service.unix) {
				continue
			}
			if !zeroClickScoutCanRotateNoProgress(class) {
				continue
			}
			current = append(current, fmt.Sprintf("no-progress:%s class=%s", reason, class))
			seeds = append(seeds, zeroClickScoutSeed{
				row:       row,
				cue:       cue,
				focus:     focus,
				text:      text,
				score:     maxInt(1, score-2),
				blocked:   reason,
				blockedBy: class,
				current:   limitStrings(current, 8),
				packages:  packages,
				findings:  findings,
				submitted: submitted,
			})
			continue
		}
		if service.recent {
			if service.completed || service.cooldown {
				continue
			}
			seeds = append(seeds, zeroClickScoutSeed{
				row:       row,
				cue:       cue,
				focus:     focus,
				text:      text,
				score:     score - 3,
				recent:    true,
				current:   []string{service.detail},
				packages:  packages,
				findings:  findings,
				submitted: submitted,
			})
			continue
		}
		seeds = append(seeds, zeroClickScoutSeed{
			row:       row,
			cue:       cue,
			focus:     focus,
			text:      text,
			score:     score,
			current:   current,
			packages:  packages,
			findings:  findings,
			submitted: submitted,
		})
	}
	sort.SliceStable(seeds, func(i, j int) bool {
		if seeds[i].score != seeds[j].score {
			return seeds[i].score > seeds[j].score
		}
		if seeds[i].row.MaxRewardUSD != seeds[j].row.MaxRewardUSD {
			return seeds[i].row.MaxRewardUSD > seeds[j].row.MaxRewardUSD
		}
		if seeds[i].row.ExpectedValue != seeds[j].row.ExpectedValue {
			return seeds[i].row.ExpectedValue > seeds[j].row.ExpectedValue
		}
		return seeds[i].row.LeadKey < seeds[j].row.LeadKey
	})
	if len(seeds) > zeroClickScoutMaxRows {
		seeds = seeds[:zeroClickScoutMaxRows]
	}
	items := make([]yieldNextItem, 0, len(seeds))
	for _, seed := range seeds {
		items = append(items, zeroClickScoutItem(seed))
	}
	return items
}

func zeroClickScoutItem(seed zeroClickScoutSeed) yieldNextItem {
	lead := zeroClickScoutLeadKey(seed.row)
	related := []string{seed.row.LeadKey}
	for _, current := range seed.current {
		if key := zeroClickScoutContextLeadKey(current); key != "" && !zeroClickContainsString(related, key) {
			related = append(related, key)
		}
	}
	priority := zeroClickScoutPriority(seed)
	contextSummary := fmt.Sprintf("research_intel=%s current_leads=%d previous_packages=%d previous_findings=%d submitted_surface_tokens=%d",
		seed.row.CueID, len(seed.current), len(seed.packages), len(seed.findings), seed.submitted)
	return yieldNextItem{
		Kind:             "zero-click-scout",
		Priority:         priority,
		LeadKey:          lead,
		RelatedLeadKeys:  related,
		CueID:            seed.row.CueID,
		RewardCeilingUSD: seed.row.MaxRewardUSD,
		ExpectedValue:    seed.row.ExpectedValue,
		Skill:            "zero-click-scout",
		Stage:            "contextual-scout",
		NextCommand:      zeroClickScoutNextCommand(seed, contextSummary),
		Why: fmt.Sprintf("plain-LLM contextual scout for %s; %s; uses active leads and previous submissions so fallback ideation cannot ignore known work",
			seed.focus, contextSummary),
		RequiredArtifact: "work/leads/zero-click-scout_*/zero_click_scout.md with 2-4 concrete candidates; each candidate must cite research intel cue, current lead/package/submission cross-check, Apple victim/consumer, attacker-controlled field, real delivery path, cheap proof command, expected Gate-0 artifact, and not-duplicate rationale",
		RejectIf:         "generic brainstorming; omits research intel/current leads/previous package or submitted-surface context; produces a verdict/package-ready claim; proposes blind fuzzing; fails to write paired feedback observation",
		Status:           "contextual-scout",
		StatusNote:       contextSummary,
		Blockers:         append(append([]string{}, seed.current...), append(seed.packages, seed.findings...)...),
	}
}

func zeroClickScoutPriority(seed zeroClickScoutSeed) int {
	priority := 78 +
		rewardPriority(seed.row.MaxRewardUSD) +
		minInt(36, maxInt(0, seed.score)*5) +
		minInt(18, int(seed.row.ExpectedValue/25000))
	switch {
	case seed.row.MaxRewardUSD >= 1000000:
		priority += 12
	case seed.row.MaxRewardUSD >= 500000:
		priority += 6
	}
	if tier := tierPriority(seed.row.BountyTier); tier > 0 {
		priority += minInt(12, tier/2)
	}
	if len(seed.current) > 0 {
		priority += 6
	}
	if len(seed.packages) > 0 || len(seed.findings) > 0 || seed.submitted > 0 {
		priority += 5
	}
	if seed.recent {
		priority -= 35
	}
	if seed.blocked != "" {
		priority -= 18
	}
	return minInt(190, priority)
}

func zeroClickScoutCanRotateNoProgress(class bountyNoProgressClass) bool {
	switch class {
	case bountyNoProgressPrerequisiteMissing, bountyNoProgressTransientInfraTart, bountyNoProgressCurrentBuildWall, bountyNoProgressArtifactlessTerminal:
		return false
	default:
		return true
	}
}

func zeroClickScoutNextCommand(seed zeroClickScoutSeed, contextSummary string) string {
	lead := zeroClickScoutLeadKey(seed.row)
	workDir := filepath.ToSlash(filepath.Join("work", "leads", "zero-click-scout_"+compactLeadKey(seed.row.CueID)))
	promptPath := filepath.ToSlash(filepath.Join(workDir, "zero_click_scout_prompt.md"))
	resultPath := filepath.ToSlash(filepath.Join(workDir, "zero_click_scout.md"))
	actionIDPrefix := "zero-click-scout-" + compactLeadKey(seed.row.CueID)
	coverageClass := zeroClickScoutCoverageClass(seed)
	coverageSurface := zeroClickScoutCoverageSurface(seed)
	successMemory := zeroClickScoutMemoryWriteCommand(lead, coverageSurface, coverageClass, "parsed", "llm-scout fallback completed; artifact="+resultPath)
	failureMemory := zeroClickScoutMemoryWriteCommand(lead, coverageSurface, coverageClass, "hold", "llm-scout failed or produced invalid candidate artifact; retry after output contract repair")
	noCandidateMemory := zeroClickScoutMemoryWriteCommand(lead, coverageSurface, coverageClass, "hold", "llm-scout validated typed no_candidate artifact; pivot until next_evidence_needed lands; artifact="+resultPath)
	outageMemory := zeroClickScoutMemoryWriteCommand(lead, coverageSurface, coverageClass, "hold", "llm-scout produced no artifact; retry after provider availability changes")
	contextLines := []string{
		"context_summary=" + contextSummary,
		"focus=" + seed.focus,
		"cue=" + seed.row.CueID,
		"lead=" + seed.row.LeadKey,
		"reward_ceiling_usd=" + fmt.Sprint(seed.row.MaxRewardUSD),
		"active_current_leads=" + strings.Join(zeroClickShellSafeList(seed.current), " | "),
		"previous_packages=" + strings.Join(zeroClickShellSafeList(seed.packages), " | "),
		"previous_findings=" + strings.Join(zeroClickShellSafeList(seed.findings), " | "),
		"submitted_surface_tokens=" + fmt.Sprint(seed.submitted),
	}
	contextPrint := zeroClickScoutPacketPrintCommand(contextLines)
	stopRule := "llm-scout artifact passes packet-linked candidate/next_skill count validation (or the typed no_candidate contract, which parks the row as hold/pivot) and paired observation records artifact_sha256; provider-only failure is transient-infra; output contract or command failure is invalid-command"
	return fmt.Sprintf(
		"mkdir -p %s && stamp=$(date -u +%%Y%%m%%dT%%H%%M%%SZ) && id=%s-$stamp && prompt=%s && out=%s && tmp=\"$out.tmp-$stamp\" && log=\"$out.log-$stamp\" && { cat skills/zero-click-scout/SKILL.md; %s; ./bin/appleworm-mem research-intel proof-note -id %s; ./bin/appleworm-mem bounty-rank leads -min-reward 500000 -n 30; find submissions -maxdepth 2 -name PACKAGE_STATUS.json -print -exec sh -c 'head -c 2000 \"$1\"' sh {} \\; 2>/dev/null | head -c 24000; } > \"$prompt\" && inputsha=$(shasum -a 256 \"$prompt\" 2>/dev/null | awk '{print $1}') && prov=\"source_rev=$(git rev-parse HEAD 2>/dev/null || echo UNKNOWN);target_build=$(sw_vers -buildVersion 2>/dev/null || echo UNKNOWN);input_sha256=${inputsha:-UNKNOWN};artifact_sha256=PENDING\" && ./bin/appleworm-mem feedback action -id \"$id\" -lead %s -action-type brainstorm -boundary %s -target %s -input %s -cheap-filter %s -oracle %s -expected-artifact \"$out\" -stop-rule %s -provenance \"$prov\" && rm -f \"$tmp\" \"$log\" && if APPLEWORM_CYCLES=1 APPLEWORM_MAX_TURNS=18 APPLEWORM_LLM_SCOUT_OUTPUT=\"$tmp\" node runner/llm-scout.mjs < \"$prompt\" > \"$log\" 2>&1 && test -s \"$tmp\" && node runner/llm-scout.mjs --validate-output \"$tmp\" \"$prompt\" && if rg -q '^[[:space:]]*no_candidate=' \"$tmp\"; then scout_kind=no-candidate; else scout_kind=candidates && candidate_count=$(rg -c '^candidate=' \"$tmp\") && next_skill_count=$(rg -c '^next_skill=' \"$tmp\") && test \"$candidate_count\" -ge 2 && test \"$candidate_count\" -le 4 && test \"$next_skill_count\" = \"$candidate_count\"; fi; then { test ! -e \"$out\" || cp -p \"$out\" \"$out.pre-$stamp\"; } && mv \"$tmp\" \"$out\" && cat \"$out\"; artsha=$(shasum -a 256 \"$out\" 2>/dev/null | awk '{print $1}'); if test \"$scout_kind\" = no-candidate; then ./bin/appleworm-mem feedback observation -id \"$id\" -lead %s -outcome hold -oracle-result %s -artifact \"$out\" -failure-class none -next-action pivot -provenance \"$prov;artifact_sha256=${artsha:-UNKNOWN}\" -memory-write %s; else ./bin/appleworm-mem feedback observation -id \"$id\" -lead %s -outcome runnable -oracle-result %s -artifact \"$out\" -failure-class none -next-action extend -provenance \"$prov;artifact_sha256=${artsha:-UNKNOWN}\" -memory-write %s; fi; else rc=$?; cat \"$log\" 2>/dev/null || true; cat \"$tmp\" 2>/dev/null || true; if test \"$(node runner/llm-scout.mjs --classify-failure \"$log\")\" != provider; then ./bin/appleworm-mem feedback observation -id \"$id\" -lead %s -outcome hold -oracle-result \"llm-scout produced invalid candidate artifact rc=$rc log=$log tmp=$tmp\" -artifact \"$tmp\" -failure-class invalid-command -next-action retry-later -provenance \"$prov\" -memory-write %s; else ./bin/appleworm-mem feedback observation -id \"$id\" -lead %s -outcome hold -oracle-result \"llm-scout provider outage rc=$rc log=$log tmp=$tmp\" -artifact \"$log\" -failure-class transient-infra -failure-subtype external-admission -next-action retry-later -provenance \"$prov\" -memory-write %s; fi; exit $rc; fi",
		shellQuote(workDir),
		actionIDPrefix,
		shellQuote(promptPath),
		shellQuote(resultPath),
		contextPrint,
		shellQuote(seed.row.CueID),
		shellQuote(lead),
		shellQuote("contextual LLM scout only; no target trigger"),
		shellQuote("zero-click contextual scout: "+seed.focus),
		shellQuote(contextSummary),
		shellQuote("read scout packet; do not trigger target until a candidate names victim, field, delivery path, cheap proof, and duplicate check"),
		shellQuote("llm-scout tries Claude, Codex, Kimi K3, then local MLX advisory fallback; output must be bounded candidates only"),
		shellQuote(stopRule),
		shellQuote(lead),
		shellQuote("llm-scout validated typed no_candidate artifact; artifact="+resultPath),
		shellQuote(noCandidateMemory),
		shellQuote(lead),
		shellQuote("llm-scout fallback completed; artifact="+resultPath),
		shellQuote(successMemory),
		shellQuote(lead),
		shellQuote(failureMemory),
		shellQuote(lead),
		shellQuote(outageMemory),
	)
}

func zeroClickScoutPacketPrintCommand(lines []string) string {
	parts := []string{"printf '\\n## Scout Packet\\n'"}
	if len(lines) == 0 {
		return strings.Join(parts, "; ")
	}
	quoted := make([]string, 0, len(lines))
	for _, line := range lines {
		quoted = append(quoted, shellQuote(line))
	}
	parts = append(parts, "printf '%s\\n' "+strings.Join(quoted, " "))
	return strings.Join(parts, "; ")
}

func zeroClickScoutMemoryWriteCommand(lead, surface, class, outcome, note string) string {
	return strings.Join([]string{
		"./bin/appleworm-mem observe",
		"-lead " + shellQuote(lead),
		"-surface " + shellQuote(surface),
		"-strategy zero-click-scout",
		"-class " + shellQuote(class),
		"-method runtime-trace",
		"-location " + shellQuote("zero-click-scout:"+surface),
		"-outcome " + shellQuote(outcome),
		"-note " + shellQuote(note),
	}, " ")
}

func zeroClickScoutCoverageClass(seed zeroClickScoutSeed) string {
	text := strings.Join([]string{
		seed.row.BugClass,
		seed.row.RewardID,
		seed.row.Title,
		seed.row.Component,
		seed.cue.BugClass,
		seed.cue.Title,
		seed.cue.Component,
		seed.cue.Boundary,
		strings.Join(seed.cue.Tags, " "),
	}, " ")
	if class := learning.ClassifySurface(text); generatedObserveCoverageClassValid(class) {
		return class
	}
	return "0-click-victim-artifact-template"
}

func zeroClickScoutCoverageSurface(seed zeroClickScoutSeed) string {
	text := zeroClickScoutCandidateText(seed.row, seed.cue)
	for _, candidate := range []struct {
		label string
		terms []string
	}{
		{"messages-blastdoor", []string{"blastdoor", "imessage", "messages", "rcs"}},
		{"wireless-proximity", []string{"airdrop", "awdl", "wireless", "proximity", "sharingd", "rapportd", "bluetooth", "corebluetooth", "ble"}},
		{"thumbnail-preview", []string{"quicklook", "thumbnail", "spotlight", "mdworker", "preview"}},
		{"mail-attachment", []string{"mail", "attachment", "message preview"}},
		{"media-parser", []string{"image", "video", "font", "pdf", "codec", "transcode", "imageio", "coretext"}},
	} {
		if containsAny(text, candidate.terms...) {
			return candidate.label
		}
	}
	if focus := strings.TrimSpace(seed.focus); focus != "" {
		return focus
	}
	if cue := compactLeadKey(seed.row.CueID); cue != "" {
		return cue
	}
	return "zero-click-scout"
}

func zeroClickScoutLeadKey(row bountyRankRow) string {
	return "zero-click-scout:" + compactLeadKey(row.LeadKey)
}

func zeroClickScoutCandidateText(row bountyRankRow, cue intelligence.ResearchIntelCue) string {
	return strings.ToLower(strings.Join([]string{
		row.LeadKey,
		row.CueID,
		row.Title,
		row.Component,
		row.BugClass,
		row.Scope,
		row.EntryPoint,
		row.EndPoint,
		row.NextUpgrade,
		row.RequiredArtifact,
		cue.ID,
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
}

func zeroClickScoutScore(text string) (int, string) {
	score := 0
	focus := "remote-attachment-media"
	add := func(points int, label string, terms ...string) {
		if containsAny(text, terms...) {
			score += points
			if focus == "remote-attachment-media" || points >= 4 {
				focus = label
			}
		}
	}
	add(6, "messages-blastdoor", "blastdoor", "imessage", "messages", "rcs")
	add(6, "wireless-proximity", "airdrop", "awdl", "wireless", "proximity", "sharingd", "rapportd", "bluetooth", "corebluetooth", "ble")
	add(5, "thumbnail-preview", "quicklook", "thumbnail", "spotlight", "mdworker", "preview")
	add(5, "mail-attachment", "mail", "attachment", "message preview")
	add(4, "media-parser", "image", "video", "font", "pdf", "codec", "transcode", "imageio", "coretext")
	add(4, "remote-no-click", "0-click", "zero-click", "no user interaction", "one-shot")
	if containsAny(text, "local-only", "requires local attacker", "physical only", "same-process") && score < 7 {
		return 0, ""
	}
	return score, focus
}

func zeroClickScoutEscalationContext(escalations []learning.Escalation, candidateText string, limit int) []string {
	var out []string
	for _, e := range escalations {
		text := strings.ToLower(strings.Join([]string{e.LeadKey, e.Surface, string(e.Stage), e.NextMutation, e.WallReason}, " "))
		if zeroClickScoutContextMatches(candidateText, text) {
			out = append(out, fmt.Sprintf("current-lead:%s stage=%s attempts=%d next=%s", e.LeadKey, e.Stage, e.Attempts, compactYieldNextResourceDetail(e.NextMutation, 120)))
		}
	}
	sort.Strings(out)
	return limitStrings(out, limit)
}

func zeroClickScoutPackageContext(root string, limit int) []string {
	if strings.TrimSpace(root) == "" {
		return nil
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		return nil
	}
	var out []string
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		dir := filepath.Join(root, entry.Name())
		rec := readPackageStatusFile(dir)
		status := strings.TrimSpace(rec.Status)
		if status == "" {
			continue
		}
		out = append(out, fmt.Sprintf("package:%s status=%s note=%s", filepath.Base(dir), status, compactYieldNextResourceDetail(rec.Note, 120)))
	}
	sort.Strings(out)
	return limitStrings(out, limit)
}

func zeroClickScoutFindingContext(findings []learning.Finding, limit int) []string {
	var out []string
	for _, f := range findings {
		text := strings.ToLower(strings.Join([]string{f.Lead, f.Surface, f.Strategy, f.Kind, f.Note}, " "))
		if score, _ := zeroClickScoutScore(text); score <= 0 {
			continue
		}
		out = append(out, fmt.Sprintf("finding:%s surface=%s kind=%s evidence=%s", firstNonEmpty([]string{f.Lead}, f.Surface), f.Surface, f.Kind, f.Evidence))
	}
	sort.Strings(out)
	return limitStrings(out, limit)
}

func zeroClickScoutContextMatches(candidateText, contextText string) bool {
	if strings.TrimSpace(contextText) == "" {
		return false
	}
	if score, _ := zeroClickScoutScore(contextText); score <= 0 {
		return false
	}
	return zeroClickScoutFamilies(candidateText)&zeroClickScoutFamilies(contextText) != 0
}

func zeroClickScoutFamilies(text string) uint32 {
	text = strings.ToLower(text)
	var families uint32
	add := func(bit uint32, terms ...string) {
		if containsAny(text, terms...) {
			families |= bit
		}
	}
	add(1<<0, "blastdoor", "imessage", "messages", "rcs")
	add(1<<1, "airdrop", "awdl", "wireless", "proximity", "sharingd", "rapportd", "bluetooth", "corebluetooth", "ble")
	add(1<<2, "quicklook", "thumbnail", "spotlight", "mdworker", "preview")
	add(1<<3, "mail", "attachment", "message preview")
	add(1<<4, "image", "video", "font", "pdf", "codec", "transcode", "imageio", "coretext", "media parser")
	return families
}

func zeroClickScoutContextLeadKey(context string) string {
	context = strings.TrimSpace(context)
	if !strings.HasPrefix(context, "current-lead:") {
		return ""
	}
	rest := strings.TrimPrefix(context, "current-lead:")
	if i := strings.Index(rest, " "); i >= 0 {
		rest = rest[:i]
	}
	return strings.TrimSpace(rest)
}

func recentZeroClickScoutService(records []learning.FeedbackRecord, lead string) zeroClickScoutServiceState {
	lead = strings.TrimPrefix(strings.TrimSpace(lead), "yield:")
	if lead == "" {
		return zeroClickScoutServiceState{}
	}
	now := time.Now().Unix()
	cutoff := time.Now().Add(-zeroClickScoutRecentWindow).Unix()
	actionsByID := map[string]learning.FeedbackRecord{}
	for _, r := range records {
		if strings.ToLower(strings.TrimSpace(r.Kind)) != "action" {
			continue
		}
		id := strings.TrimSpace(r.ID)
		if id != "" {
			actionsByID[id] = r
		}
	}
	observationsByID := map[string]learning.FeedbackRecord{}
	for _, r := range records {
		if strings.ToLower(strings.TrimSpace(r.Kind)) != "observation" {
			continue
		}
		id := strings.TrimSpace(r.ID)
		if id == "" {
			continue
		}
		prev, ok := observationsByID[id]
		if !ok || r.Unix >= prev.Unix {
			observationsByID[id] = r
		}
	}
	activeIndex := -1
	var active learning.FeedbackRecord
	for i, r := range records {
		if strings.ToLower(strings.TrimSpace(r.Kind)) != "action" {
			continue
		}
		if !zeroClickScoutServiceActionType(r.ActionType) {
			continue
		}
		if r.ReconcileAfterUnix <= now {
			continue
		}
		got := strings.TrimPrefix(strings.TrimSpace(r.Lead), "yield:")
		if !strings.EqualFold(got, lead) {
			continue
		}
		if id := strings.TrimSpace(r.ID); id != "" {
			if obs, ok := observationsByID[id]; ok && obs.Unix >= r.Unix {
				continue
			}
		}
		if activeIndex < 0 || r.Unix > active.Unix || (r.Unix == active.Unix && i > activeIndex) {
			activeIndex = i
			active = r
		}
	}
	if activeIndex >= 0 {
		parts := []string{"active zero-click scout action"}
		if actionType := normalizeBountyAttemptState(active.ActionType); actionType != "" {
			parts = append(parts, "action_type="+actionType)
		}
		if active.ReconcileAfterUnix > 0 {
			parts = append(parts, fmt.Sprintf("reconcile_after_unix=%d", active.ReconcileAfterUnix))
		}
		if artifact := compactYieldNextResourceDetail(strings.TrimSpace(active.ExpectedArtifact), 120); artifact != "" {
			parts = append(parts, "expected_artifact="+artifact)
		}
		return zeroClickScoutServiceState{
			detail: strings.Join(parts, "; "),
			recent: true,
			active: true,
			unix:   active.Unix,
		}
	}
	latestIndex := -1
	var latest learning.FeedbackRecord
	for i, r := range records {
		if strings.ToLower(strings.TrimSpace(r.Kind)) != "observation" {
			continue
		}
		if r.Unix > 0 && r.Unix < cutoff {
			continue
		}
		got := strings.TrimPrefix(strings.TrimSpace(r.Lead), "yield:")
		if !strings.EqualFold(got, lead) {
			continue
		}
		if !zeroClickScoutServiceRecordType(r, actionsByID) {
			continue
		}
		if latestIndex < 0 || r.Unix > latest.Unix || (r.Unix == latest.Unix && i > latestIndex) {
			latestIndex = i
			latest = r
		}
	}
	if latestIndex < 0 {
		return zeroClickScoutServiceState{}
	}
	completed := zeroClickScoutServiceComplete(latest)
	detail := zeroClickScoutServiceDetail(latest, completed)
	return zeroClickScoutServiceState{
		detail:    detail,
		recent:    true,
		completed: completed,
		cooldown:  zeroClickScoutServiceCooldown(latest),
		unix:      latest.Unix,
	}
}

func zeroClickScoutServiceRecordType(r learning.FeedbackRecord, actionsByID map[string]learning.FeedbackRecord) bool {
	if actionType := strings.TrimSpace(r.ActionType); actionType != "" {
		return zeroClickScoutServiceActionType(actionType)
	}
	if action, ok := actionsByID[strings.TrimSpace(r.ID)]; ok {
		return zeroClickScoutServiceActionType(action.ActionType)
	}
	return true
}

func zeroClickScoutServiceActionType(actionType string) bool {
	switch normalizeBountyAttemptState(actionType) {
	case "", "brainstorm", "static-audit":
		return true
	default:
		return false
	}
}

func zeroClickScoutRelatedNoProgressAfter(records []learning.FeedbackRecord, outcomes []learning.OutcomeEvent, row bountyRankRow, cue intelligence.ResearchIntelCue, unix int64) bool {
	if unix <= 0 {
		return true
	}
	keys := bountyLeadIdentitySet(row, cue)
	if len(keys) == 0 {
		return false
	}
	for _, r := range records {
		if r.Unix <= unix || strings.ToLower(strings.TrimSpace(r.Kind)) != "observation" || !bountyFeedbackMatches(keys, r) || bountyFeedbackWatchdogOnlyNoOutcome(r) {
			continue
		}
		if bountyFeedbackAttemptDisposition(r.Outcome, r.FailureClass, r.NextAction) == bountyAttemptNoProgress {
			return true
		}
	}
	for _, event := range outcomes {
		if event.Unix <= unix || !bountyOutcomeMatches(keys, event) {
			continue
		}
		if bountyOutcomeAttemptDisposition(event.Outcome) == bountyAttemptNoProgress {
			return true
		}
	}
	return false
}

func zeroClickScoutServiceComplete(r learning.FeedbackRecord) bool {
	if !feedbackFailureIsNone(r.FailureClass) {
		return false
	}
	if !zeroClickScoutArtifactReady(r.Artifact) {
		return false
	}
	if bountyFeedbackProgressOutcome(r.Outcome) {
		return true
	}
	return zeroClickScoutServiceTerminal(r)
}

func zeroClickScoutServiceTerminal(r learning.FeedbackRecord) bool {
	outcome := normalizeBountyAttemptState(r.Outcome)
	next := normalizeBountyAttemptState(r.NextAction)
	if next == "suppress" {
		return true
	}
	if next != "pivot" {
		return false
	}
	switch outcome {
	case "hold", "rejected":
		return true
	default:
		return false
	}
}

func zeroClickScoutServiceCooldown(r learning.FeedbackRecord) bool {
	if normalizeBountyAttemptState(r.FailureClass) != "invalid-command" {
		return false
	}
	return bountyFeedbackAttemptDisposition(r.Outcome, r.FailureClass, r.NextAction) == bountyAttemptNoProgress
}

func zeroClickScoutArtifactReady(artifact string) bool {
	artifact = strings.TrimSpace(artifact)
	if !bountyHasStructuredArtifact(artifact) {
		return false
	}
	info, err := os.Stat(artifact)
	return err == nil && !info.IsDir() && info.Size() > 0
}

func zeroClickScoutServiceDetail(r learning.FeedbackRecord, completed bool) string {
	parts := []string{"recent zero-click scout service"}
	if outcome := normalizeBountyAttemptState(r.Outcome); outcome != "" {
		parts = append(parts, "outcome="+outcome)
	}
	if failure := normalizeBountyAttemptState(r.FailureClass); failure != "" {
		parts = append(parts, "failure_class="+failure)
	}
	if next := normalizeBountyAttemptState(r.NextAction); next != "" {
		parts = append(parts, "next_action="+next)
	}
	if artifact := compactYieldNextResourceDetail(strings.TrimSpace(r.Artifact), 120); artifact != "" {
		parts = append(parts, "artifact="+artifact)
	}
	if completed {
		parts = append(parts, "artifact_status=present")
	} else if bountyFeedbackProgressOutcome(r.Outcome) && feedbackFailureIsNone(r.FailureClass) {
		parts = append(parts, "artifact_status=missing")
	}
	return strings.Join(parts, "; ")
}

func zeroClickShellSafeList(values []string) []string {
	out := make([]string, 0, len(values))
	for _, value := range values {
		value = strings.ReplaceAll(value, "\n", " ")
		value = strings.Join(strings.Fields(value), " ")
		if value != "" {
			out = append(out, value)
		}
	}
	return out
}

func zeroClickContainsString(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}
