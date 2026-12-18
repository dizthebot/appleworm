package main

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/hazcod/appleworm/internal/huntstrategy/learning"
)

const (
	reachableParserGenericSkill               = "reachability-harness-generator"
	reachableParserLLMReverserSkill           = "appleworm-llm-reverser"
	reachableParserRenderMaterializationSkill = "render-materialization"
)

const (
	reachableParserHotTargetMaxRows        = 12
	reachableParserHotTargetTopRows        = 6
	reachableParserHotTargetDiversityRows  = 4
	reachableParserHotTargetNetworkFSRows  = 4
	reachableParserHotTargetFilesystemRows = 2
	reachableParserHotTargetAuthRows       = 1
	reachableParserHotTargetMinScore       = 120
)

func yieldNextFromReachableParserHotTargets(opts yieldNextOptions) []yieldNextItem {
	opts = opts.withLedgers()
	hotTargets := learning.HotTargets(0)
	if len(hotTargets) == 0 {
		return nil
	}
	familySignals := reachableParserHotTargetFamilySignals(hotTargets, opts.bountyFeedback)
	candidates := make([]learning.HotTarget, 0, len(hotTargets))
	gates := make(map[string]reachableParserHotTargetGate)
	for _, hot := range hotTargets {
		if !strings.EqualFold(strings.TrimSpace(hot.Budget), "open") {
			continue
		}
		if hot.Score < reachableParserHotTargetMinScore {
			continue
		}
		if learning.IsStandingProtectedReachableTarget(hot.Target) {
			continue
		}
		lead := reachableParserHotTargetLeadKey(hot)
		resourceBlocked := leadAwaitingResourceDelta(lead, opts.bountyFeedback)
		resourceGate, hasResourceGate := reachableParserHotTargetResourceGate(lead, opts.bountyFeedback, resourceBlocked)
		if yieldNextLeadLeaseActive(lead) ||
			(resourceBlocked && !hasResourceGate) ||
			(reachableParserHotTargetFamilySignalAwaitingNewAnchor(hot.Target, familySignals) && !hasResourceGate) ||
			(reachableParserHotTargetAwaitingNewAnchor(lead, opts.bountyFeedback) && !hasResourceGate) {
			continue
		}
		reward := reachableParserHotTargetReward(hot)
		if opts.MinReward > 0 && reward < opts.MinReward {
			continue
		}
		if hasResourceGate {
			gates[lead] = resourceGate
		}
		candidates = append(candidates, hot)
	}
	items := selectReachableParserHotTargetItems(candidates, gates)
	sort.SliceStable(items, func(i, j int) bool {
		if items[i].Priority != items[j].Priority {
			return items[i].Priority > items[j].Priority
		}
		if items[i].RewardCeilingUSD != items[j].RewardCeilingUSD {
			return items[i].RewardCeilingUSD > items[j].RewardCeilingUSD
		}
		return items[i].LeadKey < items[j].LeadKey
	})
	return items
}

// selectReachableParserHotTargetItems runs the row cap separately over runnable and
// pre-target-blocked candidates. The autonomous queue drops pre-target-blocked rows after this
// producer returns, and gated targets keep their uncovered-current-build bonus precisely because
// they cannot be worked, so a single shared cap let them take every slot and emptied the lane
// (live M2 2026-10-09: 25 gated of 301 open candidates held all 12 slots). Blocked rows stay in
// the output, still capped, so blocker-unlock grouping and the operator view keep seeing them.
func selectReachableParserHotTargetItems(candidates []learning.HotTarget, gates map[string]reachableParserHotTargetGate) []yieldNextItem {
	built := make(map[string]yieldNextItem, len(candidates))
	var runnable, blocked []learning.HotTarget
	for _, hot := range candidates {
		item := reachableParserHotTargetItem(hot, gates)
		built[hot.Key] = item
		if yieldNextItemAutonomousPreTargetBlocked(item) {
			blocked = append(blocked, hot)
		} else {
			runnable = append(runnable, hot)
		}
	}
	selected := append(selectReachableParserHotTargets(runnable), selectReachableParserHotTargets(blocked)...)
	items := make([]yieldNextItem, 0, len(selected))
	for _, hot := range selected {
		items = append(items, built[hot.Key])
	}
	return items
}

func reachableParserHotTargetItem(hot learning.HotTarget, gates map[string]reachableParserHotTargetGate) yieldNextItem {
	lead := reachableParserHotTargetLeadKey(hot)
	reward := reachableParserHotTargetReward(hot)
	rejectIf := reachableParserHotTargetRejectIf(hot)
	item := yieldNextItem{
		Kind:               "high-reward-lead",
		Priority:           reachableParserHotTargetPriority(hot, reward),
		LeadKey:            lead,
		RewardCeilingUSD:   reward,
		ExpectedValue:      float64(reward) * reachableParserHotTargetEVFactor(hot),
		Skill:              reachableParserHotTargetSkill(hot.Target),
		Stage:              "reachable-parser-hot-target",
		NextCommand:        reachableParserHotTargetNextCommand(hot, lead),
		Why:                reachableParserHotTargetWhy(hot),
		RequiredArtifact:   reachableParserHotTargetRequiredArtifact(hot),
		RejectIf:           rejectIf,
		ConversionContract: reachableParserHotTargetConversionContract(hot, rejectIf),
		Status:             "open",
	}
	if gate, ok := gates[lead]; ok {
		item.FailureClass = gate.failureClass
		item.FailureSubtype = gate.failureSubtype
		item.NextAction = gate.nextAction
		// One typed pair, one class: the failure-pair mapping wins so
		// producer-absent/consumer-absent never split from the non-hot-target path.
		item.BlockerClass = yieldNextBlockerClassForFailure(gate.failureClass, gate.failureSubtype)
		if item.BlockerClass == "" {
			item.BlockerClass = yieldNextBlockerClassForBountyNoProgress(gate.class)
		}
		applyBountyPrerequisiteMissingCooldown(&item, gate.reason)
	}
	return item
}

func selectReachableParserHotTargets(candidates []learning.HotTarget) []learning.HotTarget {
	if len(candidates) == 0 {
		return nil
	}
	selected := make([]learning.HotTarget, 0, minInt(reachableParserHotTargetMaxRows, len(candidates)))
	seen := map[string]bool{}
	represented := map[string]bool{}
	familyRepresented := map[string]bool{}
	add := func(limit int, requireNewFamily bool, match func(learning.HotTarget) bool) {
		for _, hot := range candidates {
			if len(selected) >= reachableParserHotTargetMaxRows || limit <= 0 {
				return
			}
			if seen[hot.Key] || !match(hot) {
				continue
			}
			familyKey := reachableParserHotTargetFamilyKey(hot.Target)
			if requireNewFamily && familyKey != "" && familyRepresented[familyKey] {
				continue
			}
			selected = append(selected, hot)
			seen[hot.Key] = true
			if familyKey != "" {
				familyRepresented[familyKey] = true
			}
			if key := reachableParserHotTargetDiversityKey(hot.Target); key != "" {
				represented[key] = true
			}
			limit--
		}
	}
	addDiversity := func(limit int) {
		for _, hot := range candidates {
			if len(selected) >= reachableParserHotTargetMaxRows || limit <= 0 {
				return
			}
			key := reachableParserHotTargetDiversityKey(hot.Target)
			if key == "" || represented[key] || seen[hot.Key] {
				continue
			}
			selected = append(selected, hot)
			seen[hot.Key] = true
			if familyKey := reachableParserHotTargetFamilyKey(hot.Target); familyKey != "" {
				familyRepresented[familyKey] = true
			}
			represented[key] = true
			limit--
		}
	}
	add(reachableParserHotTargetTopRows, true, func(learning.HotTarget) bool { return true })
	addDiversity(reachableParserHotTargetDiversityRows)
	add(reachableParserHotTargetNetworkFSRows, false, func(hot learning.HotTarget) bool {
		return reachableParserHotTargetNetworkFS(hot.Target)
	})
	add(reachableParserHotTargetFilesystemRows, false, func(hot learning.HotTarget) bool {
		return reachableParserHotTargetFilesystemImage(hot.Target)
	})
	add(reachableParserHotTargetAuthRows, false, func(hot learning.HotTarget) bool {
		return reachableParserHotTargetAuthPreauth(hot.Target)
	})
	add(reachableParserHotTargetMaxRows-len(selected), false, func(learning.HotTarget) bool { return true })
	return selected
}

func reachableParserHotTargetLeadKey(hot learning.HotTarget) string {
	return "reachable-parser:" + hot.Key
}

type reachableParserHotTargetGate struct {
	reason         string
	class          bountyNoProgressClass
	failureClass   string
	failureSubtype string
	nextAction     string
}

func reachableParserHotTargetResourceGate(lead string, records []learning.FeedbackRecord, resourceBlocked bool) (reachableParserHotTargetGate, bool) {
	if !resourceBlocked {
		return reachableParserHotTargetGate{}, false
	}
	leadKeys := leadKeyAliasesForResourceGate(lead)
	var latestSignal bountyAttemptSignal
	var latestGate reachableParserHotTargetGate
	for seq, record := range feedbackRecordsForLeads(records, leadKeysSlice(leadKeys)...) {
		if !leadKeys[strings.TrimSpace(record.Lead)] ||
			!strings.EqualFold(strings.TrimSpace(record.Kind), "observation") ||
			record.ResourceDelta ||
			bountyFeedbackWatchdogOnlyNoOutcome(record) {
			continue
		}
		outcome := normalizeBountyAttemptState(record.Outcome)
		failure := normalizeBountyAttemptState(record.FailureClass)
		next := normalizeBountyAttemptState(record.NextAction)
		if bountyFeedbackAttemptDisposition(outcome, failure, next) != bountyAttemptNoProgress {
			continue
		}
		class := bountyNoProgressClassForFeedback(failure, record.FailureSubtype)
		if class != bountyNoProgressPrerequisiteMissing {
			continue
		}
		candidate := bountyAttemptSignal{
			unix:        record.Unix,
			seq:         seq,
			disposition: bountyAttemptNoProgress,
		}
		if !newerBountyAttemptSignal(latestSignal, candidate) {
			continue
		}
		latestSignal = candidate
		latestGate = reachableParserHotTargetGate{
			reason:         bountyNoProgressReason(outcome, failure, next),
			class:          class,
			failureClass:   failure,
			failureSubtype: normalizeBountyAttemptState(record.FailureSubtype),
			nextAction:     next,
		}
	}
	if latestSignal.disposition != bountyAttemptNoProgress {
		return reachableParserHotTargetGate{}, false
	}
	return latestGate, true
}

func reachableParserHotTargetAwaitingNewAnchor(lead string, records []learning.FeedbackRecord) bool {
	leadKeys := leadKeyAliasesForResourceGate(lead)
	var latest bountyAttemptSignal
	for seq, record := range records {
		if !leadKeys[strings.TrimSpace(record.Lead)] ||
			!strings.EqualFold(strings.TrimSpace(record.Kind), "observation") ||
			bountyFeedbackWatchdogOnlyNoOutcome(record) {
			continue
		}
		candidate := bountyAttemptSignal{
			unix:        record.Unix,
			seq:         seq,
			disposition: reachableParserHotTargetAnchorDisposition(record),
		}
		if newerBountyAttemptSignal(latest, candidate) {
			latest = candidate
		}
	}
	return latest.disposition == bountyAttemptNoProgress
}

func reachableParserHotTargetFamilySignalAwaitingNewAnchor(t learning.ReachableTarget, signals map[string]bountyAttemptSignal) bool {
	wantFamily := reachableParserHotTargetFamilyKey(t)
	if wantFamily == "" {
		return false
	}
	return signals[wantFamily].disposition == bountyAttemptNoProgress
}

func reachableParserHotTargetFamilySignals(hotTargets []learning.HotTarget, records []learning.FeedbackRecord) map[string]bountyAttemptSignal {
	if len(hotTargets) == 0 || len(records) == 0 {
		return nil
	}
	leadFamilies := reachableParserHotTargetLeadFamilies(hotTargets)
	if len(leadFamilies) == 0 {
		return nil
	}
	signals := map[string]bountyAttemptSignal{}
	for seq, record := range records {
		if !strings.EqualFold(strings.TrimSpace(record.Kind), "observation") ||
			bountyFeedbackWatchdogOnlyNoOutcome(record) {
			continue
		}
		familyKey := leadFamilies[reachableParserHotTargetNormalizeLeadRef(record.Lead)]
		if familyKey == "" {
			continue
		}
		disposition := reachableParserHotTargetAnchorDisposition(record)
		if disposition == bountyAttemptNoProgress &&
			!(normalizeBountyAttemptState(record.FailureClass) == "reachability-wall" &&
				normalizeBountyAttemptState(record.FailureSubtype) == "parser-leaf-absent") {
			disposition = bountyAttemptNeutral
		}
		candidate := bountyAttemptSignal{
			unix:        record.Unix,
			seq:         seq,
			disposition: disposition,
		}
		if newerBountyAttemptSignal(signals[familyKey], candidate) {
			signals[familyKey] = candidate
		}
	}
	return signals
}

func reachableParserHotTargetLeadFamilies(hotTargets []learning.HotTarget) map[string]string {
	out := map[string]string{}
	for _, hot := range hotTargets {
		familyKey := reachableParserHotTargetFamilyKey(hot.Target)
		if familyKey == "" {
			continue
		}
		base := strings.TrimSpace(hot.Key)
		lead := reachableParserHotTargetLeadKey(hot)
		for _, alias := range []string{base, lead, "yield:" + base, "yield:" + lead} {
			if alias != "" {
				out[reachableParserHotTargetNormalizeLeadRef(alias)] = familyKey
			}
		}
	}
	return out
}

func reachableParserHotTargetNormalizeLeadRef(lead string) string {
	return strings.ToLower(strings.TrimSpace(lead))
}

func reachableParserHotTargetAnchorDisposition(record learning.FeedbackRecord) bountyAttemptDisposition {
	if record.ResourceDelta {
		return bountyAttemptProgress
	}
	outcome := normalizeBountyAttemptState(record.Outcome)
	failure := normalizeBountyAttemptState(record.FailureClass)
	next := normalizeBountyAttemptState(record.NextAction)
	disposition := bountyFeedbackAttemptDisposition(outcome, failure, next)
	if disposition == bountyAttemptProgress {
		return bountyAttemptProgress
	}
	if failure == "invalid-command" &&
		(record.PreTargetBlocked || next == "modify" || next == "repair" || next == "retry-later" || outcome == "invalid" || outcome == "hold") {
		return bountyAttemptNoProgress
	}
	if disposition == bountyAttemptNoProgress && failure == "stale-evidence" && next == "retry-later" {
		return bountyAttemptNoProgress
	}
	if disposition == bountyAttemptNoProgress && failure == "format-gate" {
		return bountyAttemptNoProgress
	}
	if disposition == bountyAttemptNoProgress && failure == "reachability-wall" && (next == "suppress" || next == "pivot") {
		return bountyAttemptNoProgress
	}
	if disposition == bountyAttemptNoProgress && failure == "not-apple" && (next == "suppress" || next == "pivot") {
		return bountyAttemptNoProgress
	}
	if disposition == bountyAttemptNoProgress && failure == "public-api-differential" && (next == "retry-later" || next == "pivot" || next == "suppress") {
		return bountyAttemptNoProgress
	}
	if failure != "none" {
		return bountyAttemptNeutral
	}
	switch {
	case outcome == "hold" && next == "retry-later":
		return bountyAttemptNoProgress
	case outcome == "rejected" && next == "pivot":
		return bountyAttemptNoProgress
	default:
		return bountyAttemptNeutral
	}
}

func reachableParserHotTargetPriority(hot learning.HotTarget, reward int) int {
	priority := 78 + rewardPriority(reward) + hot.Readiness/2 + minInt(50, int(hot.Score/6))
	if reachableParserHotTargetKernelTarget(hot.Target) {
		priority += 8
	}
	if reachableParserHotTargetNetworkFS(hot.Target) {
		priority += 10
	}
	return minInt(195, priority)
}

func reachableParserHotTargetReward(hot learning.HotTarget) int {
	t := hot.Target
	if strings.EqualFold(strings.TrimSpace(t.TargetFlagClass), "commpage-kernel") {
		if reachableParserHotTargetNetworkFS(t) || reachableParserHotTargetDeviceServed(t) {
			return 1000000
		}
		return 500000
	}
	if strings.EqualFold(strings.TrimSpace(t.TargetFlagClass), "commpage-user") {
		if reachableParserHotTargetZeroClick(t) || reachableParserHotTargetAuthPreauth(t) {
			return 500000
		}
		return 250000
	}
	switch strings.TrimSpace(t.Class) {
	case "browser-sandbox-escape", "sandbox-escape", "kernel-memory-corruption", "kernel-primitive-conversion":
		return 1000000
	case "memory-safety-codec", learning.GenericParserCoverageClass, "integer-overflow", "type-confusion", "auth-bypass", "memory-safety-codec / auth-bypass":
		return 250000
	default:
		return 100000
	}
}

func reachableParserHotTargetEVFactor(hot learning.HotTarget) float64 {
	f := 0.08 + float64(hot.Readiness)/1000
	if hot.Score >= 250 {
		f += 0.04
	}
	if reachableParserHotTargetNetworkFS(hot.Target) {
		f += 0.04
	}
	return f
}

func reachableParserHotTargetSkill(t learning.ReachableTarget) string {
	if skill := reachableParserSkillTag(t.Note); reachableParserSkillAvailable(skill) {
		return skill
	}
	switch {
	case reachableParserHotTargetRenderMaterialization(t):
		return reachableParserRenderMaterializationSkill
	case reachableParserHotTargetNetworkFS(t):
		return "network-filesystem-client"
	case strings.EqualFold(strings.TrimSpace(t.Method), "auth-state-machine"):
		return "auth-bypass"
	case reachableParserHotTargetFilesystemImage(t):
		return "filesystem-kext"
	case reachableParserHotTargetDeviceServed(t):
		return "device-served-parser"
	default:
		return reachableParserGenericSkill
	}
}

func reachableParserSkillTag(note string) string {
	for _, field := range strings.Fields(note) {
		field = strings.Trim(field, " \t\r\n.,;()[]{}")
		if !strings.HasPrefix(field, "skill:") {
			continue
		}
		value := strings.TrimPrefix(field, "skill:")
		value = strings.Trim(value, " \t\r\n.,;()[]{}")
		if idx := strings.Index(value, ","); idx >= 0 {
			value = value[:idx]
		}
		if value != "" {
			return value
		}
	}
	return ""
}

func reachableParserSkillAvailable(skill string) bool {
	if !reachableParserSkillNameSafe(skill) {
		return false
	}
	if strings.EqualFold(strings.TrimSpace(skill), reachableParserLLMReverserSkill) {
		return false
	}
	rel := filepath.Join("skills", skill, "SKILL.md")
	if info, err := os.Stat(rel); err == nil && !info.IsDir() {
		return true
	}
	dir, err := os.Getwd()
	if err != nil {
		return false
	}
	for {
		path := filepath.Join(dir, rel)
		if info, err := os.Stat(path); err == nil && !info.IsDir() {
			return true
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	return false
}

func reachableParserSkillNameSafe(skill string) bool {
	skill = strings.TrimSpace(skill)
	if skill == "" {
		return false
	}
	for _, r := range skill {
		if r >= 'a' && r <= 'z' {
			continue
		}
		if r >= 'A' && r <= 'Z' {
			continue
		}
		if r >= '0' && r <= '9' {
			continue
		}
		if r == '-' || r == '_' {
			continue
		}
		return false
	}
	return true
}

func reachableParserHotTargetNextCommand(hot learning.HotTarget, lead string) string {
	t := hot.Target
	skill := reachableParserHotTargetSkill(t)
	skillPath := filepath.ToSlash(filepath.Join("skills", skill, "SKILL.md"))
	llmReverseSkillPath := filepath.ToSlash(filepath.Join("skills", reachableParserLLMReverserSkill, "SKILL.md"))
	parts := []string{
		"./bin/appleworm-mem hot-targets -n 40",
		fmt.Sprintf("./bin/appleworm-mem workspace -lead %s -surface %s -strategy reachable-parser-hot-target -class %s -method %s -location %s -json",
			shellQuote(lead), shellQuote(t.Boundary), shellQuote(t.Class), shellQuote(t.Method), shellQuote(t.Parser)),
		fmt.Sprintf("./bin/appleworm-mem lease -key %s -surface %s -strategy reachable-parser-hot-target -class %s -method %s -location %s -override-new-method",
			shellQuote(lead), shellQuote(t.Boundary), shellQuote(t.Class), shellQuote(t.Method), shellQuote(t.Parser)),
		fmt.Sprintf("sed -n '1,180p' %s", shellQuote(llmReverseSkillPath)),
		fmt.Sprintf("sed -n '1,180p' %s", shellQuote(skillPath)),
	}
	return strings.Join(parts, " && ")
}

func reachableParserHotTargetWhy(hot learning.HotTarget) string {
	t := hot.Target
	reasons := limitStrings(hot.Reasons, 5)
	return fmt.Sprintf("reachable parser hot target score %.0f readiness %d: %s -> %s (%s/%s); trigger=%s; %s",
		hot.Score,
		hot.Readiness,
		t.Boundary,
		t.Parser,
		t.Class,
		t.Method,
		compactYieldNextResourceDetail(t.Trigger, 160),
		compactYieldNextResourceDetail(strings.Join(reasons, "; "), 260),
	)
}

func reachableParserHotTargetRequiredArtifact(hot learning.HotTarget) string {
	t := hot.Target
	required := firstNonEmpty([]string{hot.RequiredArtifact, t.ArtifactWatcher}, "stock Gate-0 crash/log/readback")
	if reachableParserHotTargetPolicyQuery(t) {
		return fmt.Sprintf("bounded policy-query differential artifact: source/build provenance, attacker-selected query or selector, denied baseline for the exact protected resource or state, distinct Apple victim/consumer %s, first cheap proof command, and protected Gate-0 readback or side effect %s",
			firstNonEmpty([]string{t.VictimRunner, t.Process}, "stock Apple victim"),
			required,
		)
	}
	if reachableParserHotTargetCallerParameterGeometry(t) {
		return fmt.Sprintf("bounded caller-parameter geometry artifact: source/build provenance plus disasm/runtime admission note naming the file-derived dimension/box/count field, its byte offset in the %s input, the caller-supplied API parameter pair (dstWidth/dstHeight/rowBytes/maxPixelSize/crop/transform) and callsite, vulnerable Apple leaf %s, full render/materialization proof, distinct Apple victim/consumer %s, first cheap proof command, and Gate-0 observer %s; if mutation runs, mutate only the named file field plus bounded caller parameter sweep while preserving the surrounding %s structure",
			firstNonEmpty([]string{t.Format}, "target"),
			firstNonEmpty([]string{t.Parser}, "caller-parameter render leaf"),
			firstNonEmpty([]string{t.VictimRunner, t.Process}, "stock Apple victim"),
			required,
			firstNonEmpty([]string{t.Format}, "input"),
		)
	}
	if reachableParserHotTargetRenderMaterialization(t) {
		return fmt.Sprintf("bounded render-materialization artifact: source/build provenance plus parser acceptance, exact materializer leaf %s, attacker-controlled path/glyph/thumbnail/mesh/frame geometry fields in %s input, forced full output materialization, distinct Apple victim/consumer %s, first cheap proof command, Gate-0 observer %s; reject parser-only or metadata-only coverage",
			firstNonEmpty([]string{t.Parser}, "render/materialization leaf"),
			firstNonEmpty([]string{t.Format}, "target"),
			firstNonEmpty([]string{t.VictimRunner, t.Process}, "stock Apple victim"),
			required,
		)
	}
	return fmt.Sprintf("bounded reachable-parser conversion artifact: source/build provenance plus disasm/runtime admission note naming exact trusted length/count/index/type field, byte offset in the %s input, vulnerable Apple leaf %s, distinct Apple victim/consumer %s, first cheap proof command, and Gate-0 observer %s; if mutation runs, mutate only the named field while preserving the surrounding %s structure",
		firstNonEmpty([]string{t.Format}, "target"),
		firstNonEmpty([]string{t.Parser}, "target parser"),
		firstNonEmpty([]string{t.VictimRunner, t.Process}, "stock Apple victim"),
		required,
		firstNonEmpty([]string{t.Format}, "input"),
	)
}

func reachableParserHotTargetRejectIf(hot learning.HotTarget) string {
	t := hot.Target
	if reachableParserHotTargetPolicyQuery(t) {
		return "generic brainstorming only; missing denied baseline for the exact returned resource or state; same data or effect available through a public API; attacker-supplied loopback bytes counted as protected readback; no distinct Apple victim/consumer; LLM-only verdict; no paired feedback/outcome artifact"
	}
	reject := "generic brainstorming only; blind/random fuzzing; no exact trusted field and offset before mutation; static reach treated as runtime reach; same-process harness/self-corruption proof; LLM-only verdict; no paired feedback/outcome artifact"
	if reachableParserHotTargetCallerParameterGeometry(t) {
		reject += "; file-only fuzzing or retired file-resident campaign coverage treated as caller-parameter coverage; object creation without forcing full render/materialization; no named caller API parameter and callsite"
	}
	if reachableParserHotTargetRenderMaterialization(t) {
		reject += "; parser acceptance, metadata extraction, or object construction treated as renderer coverage; lazy thumbnail path skips materializer; no forced full output materialization in a distinct Apple victim"
	}
	if reachableParserHotTargetKernelTarget(t) {
		reject += "; userspace helper/server crash counted as kernel proof; no panic/log/readback from the kernel-side target"
	}
	return reject
}

func reachableParserHotTargetConversionContract(hot learning.HotTarget, rejectIf string) *yieldConversionContract {
	t := hot.Target
	if reachableParserHotTargetPolicyQuery(t) {
		return &yieldConversionContract{
			ChangedLeaf:    firstNonEmpty([]string{t.Parser}, "policy query entrypoint"),
			PatternKind:    "policy-query-differential",
			TrustedField:   "attacker-selected query, selector, scope, or resource identity plus an exact denied baseline for the returned resource or state",
			VariantScope:   firstNonEmpty([]string{t.Boundary + " / " + t.Format}, "same policy-query boundary"),
			Consumer:       firstNonEmpty([]string{t.VictimRunner, t.Process}, "distinct Apple victim/consumer"),
			InputShape:     "attacker-selected " + firstNonEmpty([]string{t.Format}, "policy query") + " delivered from the constrained caller",
			TriggerCommand: firstNonEmpty([]string{t.Trigger}, "materialize a stock Apple policy-query trigger") + "; arm denied baseline and observer first",
			Observer:       firstNonEmpty([]string{hot.RequiredArtifact, t.ArtifactWatcher}, "protected readback or privileged side-effect observer") + "; record source_rev,target_build,input_sha256,artifact_sha256",
			RejectIf:       rejectIf,
		}
	}
	if reachableParserHotTargetCallerParameterGeometry(t) {
		return &yieldConversionContract{
			ChangedLeaf:    firstNonEmpty([]string{t.Parser}, "caller-parameter render leaf"),
			PatternKind:    "caller-parameter-geometry",
			TrustedField:   "exact file-derived dimension/box/count field plus caller-supplied destination width/height/rowBytes/maxPixelSize/crop/transform; name byte offset, API argument, and callsite before mutation",
			VariantScope:   firstNonEmpty([]string{t.Boundary + " / " + t.Format}, "render/materialization boundary"),
			Consumer:       firstNonEmpty([]string{t.VictimRunner, t.Process}, "distinct Apple victim/consumer"),
			InputShape:     reachableParserHotTargetInputShape(t),
			TriggerCommand: firstNonEmpty([]string{t.Trigger}, "materialize parser output in a stock Apple consumer") + "; arm observer first; sweep only the named file field and caller parameter pair",
			Observer:       firstNonEmpty([]string{hot.RequiredArtifact, t.ArtifactWatcher}, "Gate-0 crash/log/readback observer") + "; record source_rev,target_build,input_sha256,artifact_sha256",
			RejectIf:       rejectIf,
		}
	}
	if reachableParserHotTargetRenderMaterialization(t) {
		return &yieldConversionContract{
			ChangedLeaf:    firstNonEmpty([]string{t.Parser}, "render/materialization leaf"),
			PatternKind:    "render-materialization",
			TrustedField:   "exact path/glyph/thumbnail/mesh/frame geometry, transform, count, stride, or bounds field that survives parse into the materializer",
			VariantScope:   firstNonEmpty([]string{t.Boundary + " / " + t.Format}, "same render/materialization boundary"),
			Consumer:       firstNonEmpty([]string{t.VictimRunner, t.Process}, "distinct Apple victim/consumer"),
			InputShape:     reachableParserHotTargetInputShape(t),
			TriggerCommand: firstNonEmpty([]string{t.Trigger}, "force full output materialization in stock Apple consumer") + "; arm observer first; mutate only named materialization axis",
			Observer:       firstNonEmpty([]string{hot.RequiredArtifact, t.ArtifactWatcher}, "Gate-0 crash/log/render-buffer observer") + "; record source_rev,target_build,input_sha256,artifact_sha256",
			RejectIf:       rejectIf,
		}
	}
	return &yieldConversionContract{
		ChangedLeaf:    firstNonEmpty([]string{t.Parser}, "reachable parser leaf"),
		PatternKind:    "trusted-length-index",
		TrustedField:   "exact trusted length/count/index/type field and byte offset must be named from disasm/runtime admission before mutation",
		VariantScope:   firstNonEmpty([]string{t.Boundary + " / " + t.Format}, "same reachable parser family"),
		Consumer:       firstNonEmpty([]string{t.VictimRunner, t.Process}, "distinct Apple victim/consumer"),
		InputShape:     reachableParserHotTargetInputShape(t),
		TriggerCommand: firstNonEmpty([]string{t.Trigger}, "materialize a stock Apple consumer trigger") + "; arm observer first; mutate only the named field",
		Observer:       firstNonEmpty([]string{hot.RequiredArtifact, t.ArtifactWatcher}, "Gate-0 crash/log/readback observer") + "; record source_rev,target_build,input_sha256,artifact_sha256",
		RejectIf:       rejectIf,
	}
}

func reachableParserHotTargetPolicyQuery(t learning.ReachableTarget) bool {
	return strings.EqualFold(strings.TrimSpace(t.Class), "tcc/sandbox-data") ||
		strings.EqualFold(strings.TrimSpace(t.Method), "runtime-trace")
}

func reachableParserHotTargetInputShape(t learning.ReachableTarget) string {
	switch {
	case reachableParserHotTargetNetworkFS(t):
		return "hostile server reply for " + firstNonEmpty([]string{t.Format}, "network filesystem protocol") + "; preserve negotiated session and message framing"
	case reachableParserHotTargetHostileServerReply(t):
		return "hostile server reply for " + firstNonEmpty([]string{t.Format}, "network protocol") + "; preserve protocol framing"
	case reachableParserHotTargetFilesystemImage(t):
		return "crafted filesystem image " + firstNonEmpty([]string{t.Format}, "filesystem image") + "; preserve mountable outer structures"
	case reachableParserHotTargetAuthPreauth(t):
		return "pre-auth peer transcript " + firstNonEmpty([]string{t.Format}, "protocol") + "; preserve handshake dispatch"
	case reachableParserHotTargetCallerParameterGeometry(t):
		return "attacker-controlled " + firstNonEmpty([]string{t.Format}, "input") + " plus bounded caller-supplied render geometry; preserve decode structure and force full output materialization"
	case reachableParserHotTargetRenderMaterialization(t):
		return "attacker-controlled " + firstNonEmpty([]string{t.Format}, "input") + " with bounded path/glyph/thumbnail/mesh/frame geometry; preserve parser structure and force full output materialization"
	default:
		return "attacker-controlled " + firstNonEmpty([]string{t.Format}, "input") + " delivered to the stock Apple consumer"
	}
}

func reachableParserHotTargetCallerParameterGeometry(t learning.ReachableTarget) bool {
	return strings.EqualFold(strings.TrimSpace(t.Method), "caller-parameter-geometry")
}

func reachableParserHotTargetRenderMaterialization(t learning.ReachableTarget) bool {
	return strings.EqualFold(strings.TrimSpace(t.Class), learning.RenderMaterializationCoverageClass) ||
		strings.EqualFold(strings.TrimSpace(t.Method), learning.RenderMaterializationMethod)
}

func reachableParserHotTargetDiversityKey(t learning.ReachableTarget) string {
	class := strings.ToLower(strings.TrimSpace(t.Class))
	method := strings.ToLower(strings.TrimSpace(t.Method))
	switch {
	case class != "" && method != "":
		return class + "\x00" + method
	case class != "":
		return class
	default:
		return method
	}
}

func reachableParserHotTargetFamilyKey(t learning.ReachableTarget) string {
	parser := reachableParserHotTargetParserFamily(t)
	class := strings.ToLower(strings.TrimSpace(t.Class))
	method := strings.ToLower(strings.TrimSpace(t.Method))
	parts := []string{}
	for _, part := range []string{parser, class, method} {
		if part != "" {
			parts = append(parts, part)
		}
	}
	return strings.Join(parts, "\x00")
}

func reachableParserHotTargetParserFamily(t learning.ReachableTarget) string {
	parser := strings.ToLower(strings.TrimSpace(t.Parser))
	if idx := strings.Index(parser, "["); idx >= 0 {
		parser = strings.TrimSpace(parser[:idx])
	}
	parserFields := strings.Fields(parser)
	if len(parserFields) > 0 && strings.Contains(parserFields[0], ".") {
		return parserFields[0]
	}
	return strings.Join(parserFields, " ")
}

func reachableParserHotTargetNetworkFS(t learning.ReachableTarget) bool {
	return reachableParserHotTargetHostileServerReply(t) && reachableParserHotTargetKernelTarget(t)
}

func reachableParserHotTargetHostileServerReply(t learning.ReachableTarget) bool {
	return strings.EqualFold(strings.TrimSpace(t.Method), "hostile-server-reply")
}

func reachableParserHotTargetFilesystemImage(t learning.ReachableTarget) bool {
	return strings.EqualFold(reachableParserSkillTag(t.Note), "filesystem-kext") ||
		strings.EqualFold(strings.TrimSpace(t.Method), "filesystem-image")
}

func reachableParserHotTargetDeviceServed(t learning.ReachableTarget) bool {
	return strings.EqualFold(strings.TrimSpace(t.Class), "device-served-parser")
}

func reachableParserHotTargetZeroClick(t learning.ReachableTarget) bool {
	boundary := strings.ToLower(strings.TrimSpace(t.Boundary))
	class := strings.ToLower(strings.TrimSpace(t.Class))
	method := strings.ToLower(strings.TrimSpace(t.Method))
	return strings.Contains(boundary, "0-click") ||
		strings.Contains(boundary, "zero-click") ||
		strings.Contains(class, "0-click") ||
		strings.Contains(class, "zero-click") ||
		strings.Contains(method, "0-click") ||
		strings.Contains(method, "zero-click")
}

func reachableParserHotTargetAuthPreauth(t learning.ReachableTarget) bool {
	return strings.EqualFold(strings.TrimSpace(t.Method), "auth-state-machine")
}

func reachableParserHotTargetKernelTarget(t learning.ReachableTarget) bool {
	if strings.EqualFold(strings.TrimSpace(t.TargetFlagClass), "commpage-kernel") {
		return true
	}
	switch strings.TrimSpace(t.Class) {
	case "kernel-memory-corruption", "kernel-primitive-conversion", "device-served-parser":
		return true
	default:
		return false
	}
}
