package main

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"

	"github.com/hazcod/appleworm/internal/huntstrategy/learning"
	"github.com/hazcod/appleworm/internal/intelligence"
)

func annotateYieldNextStructuralContracts(items []yieldNextItem) []yieldNextItem {
	out := append([]yieldNextItem(nil), items...)
	for i := range out {
		annotateYieldNextCandidateVictim(&out[i])
		annotateYieldNextVariantDiffContract(&out[i])
		annotateYieldNextRuntimeConversionContract(&out[i])
		annotateYieldNextRecursiveSynthesisGate(&out[i])
		annotateYieldNextBlockerContract(&out[i])
	}
	return out
}

func annotateYieldNextVariantDiffContract(item *yieldNextItem) {
	if item == nil || item.Kind != "variant-diff" || item.ConversionContract != nil {
		return
	}
	if strings.TrimSpace(item.ChangedLeaf) == "" {
		item.Status = intelligence.AppleCVESubstatusChangedLeafRequired
		item.Stage = "leaf-attribution"
		item.RequiredArtifact = "CVE-specific changed leaf (binary:function), N-1 vs N semantic diff evidence, trusted field, and one concrete runtime reach plan"
		item.RejectIf = firstNonEmpty([]string{item.RejectIf}, "generic advisory or size-only candidate is treated as a CVE-attributed changed leaf")
		return
	}
	consumer := "real Apple consumer that decodes attacker-controlled input across a boundary"
	inputShape := "structure-preserving sample that reaches the changed leaf with lengths/counts/types kept self-consistent"
	switch strings.TrimSpace(item.Skill) {
	case "browser-sandbox-chain":
		consumer = "Safari/WebContent or another Apple WebKit consumer, not a shell-only JSC harness"
		inputShape = "HTML/JS or WebKit resource sample delivered through the stock browser/WebContent path"
	case "iokit-userclient-reach", "pac-dataonly-escalation":
		consumer = "stock kernel/IOKit/GPU user-client path reached by an unprivileged client"
		inputShape = "ABI-correct request that preserves selector/structure layout while targeting the changed trusted field"
	case "xpc-lifetime-confusion":
		consumer = "stock Apple XPC service or broker that receives a client-controlled message across its real Mach/XPC boundary"
		inputShape = "schema-correct XPC message or serialized object that preserves message layout while targeting the changed trusted field"
	case "tcc-sandbox-data":
		consumer = "stock Apple TCC, privacy, or sandbox-mediated consumer reached by a denied-baseline client"
		inputShape = "denied-baseline request plus service-mediated request that preserves entitlement/path/account fields"
	case "sandbox-mount-trashes":
		consumer = "stock Apple sandbox, mount, file-provider, or trash mediator reached from a constrained client"
		inputShape = "path/container/mount request that preserves sandbox profile and file-system state while targeting the changed trusted field"
	case "image-codec-overflow", "usd-mesh-bounds":
		consumer = "QuickLookThumbnailsAgent, mdworker, Preview, or another stock Apple document/image consumer"
		inputShape = "valid document/image/font sample mutated at the changed count/size/type field"
	case "firmware-static-leads":
		consumer = "trustd, Security.framework caller, Mail/Profile installer, or another stock certificate/CMS consumer"
		inputShape = "valid certificate/CMS/blob sample mutated at the changed length/type/path field"
	}
	item.ConversionContract = &yieldConversionContract{
		ChangedLeaf:    yieldNextChangedLeafGuess(*item),
		TrustedField:   "RE before mutation: name the trusted length/count/index/type/entitlement/path field changed by the diff",
		Consumer:       consumer,
		InputShape:     inputShape,
		TriggerCommand: "must be materialized before PoC: stock consumer command or verify-vm run that sends the sample across the boundary",
		Observer:       "distinct-victim crash/log/protected readback/Target Flag observer armed before trigger",
		RejectIf:       firstNonEmpty([]string{item.RejectIf}, "static diff or same-process harness is treated as proof"),
	}
}

func yieldNextChangedLeafGuess(item yieldNextItem) string {
	if leaf := strings.TrimSpace(item.ChangedLeaf); leaf != "" {
		return compactYieldNextResourceDetail(leaf, 160)
	}
	raw := strings.TrimSpace(item.LeadKey)
	if raw != "" {
		return compactYieldNextResourceDetail(raw, 160)
	}
	return "changed leaf from variant-diff lead"
}

func annotateYieldNextRuntimeConversionContract(item *yieldNextItem) {
	if item == nil || item.ConversionContract != nil || item.RewardCeilingUSD < 100000 {
		return
	}
	switch item.Kind {
	case "chain-upgrade", "conversion-pressure", "high-reward-lead", "impact-upgrade", "bonus-multiplier", "chain-lane-cluster":
	default:
		return
	}
	consumer, inputShape := yieldNextRuntimeConsumerAndInput(*item)
	item.ConversionContract = &yieldConversionContract{
		ChangedLeaf:    yieldNextChangedLeafGuess(*item),
		TrustedField:   "derive the exact trusted length/count/index/type/entitlement/path field controlled by attacker input from prior disasm or runtime evidence before mutation",
		Consumer:       consumer,
		InputShape:     inputShape,
		TriggerCommand: "materialize a stock-consumer trigger command before running; do not treat setup success or kIOReturn alone as proof",
		Observer:       "arm distinct-victim crash/log/protected readback/Target Flag observer before trigger; prefer SIP-on unless the boundary is SIP-independent",
		RejectIf:       firstNonEmpty([]string{item.RejectIf}, "static diff, same-process harness, SIP-off-only run, BadArgument reach, public PoC source, or return-code-only evidence"),
	}
}

func yieldNextRuntimeConsumerAndInput(item yieldNextItem) (string, string) {
	text := strings.ToLower(strings.Join([]string{
		item.Kind,
		item.LeadKey,
		item.Skill,
		item.RequiredArtifact,
		item.Why,
	}, " "))
	switch {
	case strings.Contains(text, "iogpu") || strings.Contains(text, "ioaccelerator") || strings.Contains(text, "iokit") || strings.Contains(text, "kernel"):
		return "stock kernel/IOKit userclient or privileged kernel path reached by an unprivileged client",
			"ABI-correct request that first creates legal kernel objects/resources, then mutates the trusted field needed to reach the changed helper"
	case strings.Contains(text, "webkit") || strings.Contains(text, "jsc") || strings.Contains(text, "safari") || strings.Contains(text, "webcontent"):
		return "Safari/WebContent or another stock Apple WebKit consumer, not a shell-only JSC harness",
			"HTML/JS/resource sample delivered through stock browser/WebContent with parser state and object graph preserved"
	case strings.Contains(text, "tcc") || strings.Contains(text, "sandbox") || strings.Contains(text, "fda") || strings.Contains(text, "protected"):
		return "stock Apple TCC, sandbox, privacy, or app-container mediator reached by a denied-baseline client",
			"denied-baseline request plus mediated request preserving path, entitlement, audit-token, identity, and container fields"
	case strings.Contains(text, "imessage") || strings.Contains(text, "blastpass") || strings.Contains(text, "nskeyedunarchiver") || strings.Contains(text, "zero-click"):
		return "BlastDoor, Messages, IMTransferAgent, or another stock Apple auto-processing victim",
			"delivery-valid message/container/object graph that the victim accepts without same-process construction"
	case strings.Contains(text, "firmware") || strings.Contains(text, "iboot") || strings.Contains(text, "dfu") || strings.Contains(text, "lockdown"):
		return "real device/firmware/Lockdown/DFU path or a stock Apple host-device mediator, not public PoC source alone",
			"device/build-matched request or blob preserving protocol state, lengths, setup packets, and model/build identity"
	default:
		return "stock Apple consumer or privileged/default service that receives attacker-controlled input across a real boundary",
			"structure-preserving input that keeps the valid container/protocol state while mutating only the trusted field under test"
	}
}

func annotateYieldNextRecursiveSynthesisGate(item *yieldNextItem) {
	if item == nil || item.Kind != "chain-synthesis" {
		return
	}
	// Typed field first; the key-derived value covers only rows persisted before
	// yieldNextItem.SynthesisDepth existed.
	depth := item.SynthesisDepth
	if depth <= 0 {
		depth = chainSynthesisDepthFromKey(item.LeadKey)
	}
	if depth < 3 {
		return
	}
	if item.Status == "" {
		item.Status = "producer-materialization-required"
		item.StatusNote = fmt.Sprintf("recursive chain-synthesis depth=%d; materialize a real producer/consumer before more synthesis", depth)
	}
	item.Priority = minInt(item.Priority, 92)
	item.RequiredArtifact = fmt.Sprintf("%s; re-entry prerequisite: build-matched producer plus exact consumer/observer command that can make one source component reach the sink", item.RequiredArtifact)
	item.RejectIf = fmt.Sprintf("runs another chain synthesize pass before a producer/consumer trigger command exists; %s", item.RejectIf)
}

func annotateYieldNextBlockerContract(item *yieldNextItem) {
	if item == nil || !yieldNextRowBlockerNoProgressStatus(*item) {
		return
	}
	if item.BlockerClass == "" {
		item.BlockerClass = yieldNextBlockerClass(*item)
	}
	if item.MissingArtifact == "" {
		item.MissingArtifact = yieldNextMissingArtifact(*item)
	}
	if item.UnlockCondition == "" {
		item.UnlockCondition = yieldNextUnlockCondition(*item)
	}
	if item.LastFailedStep == "" {
		item.LastFailedStep = yieldNextLastFailedStep(*item)
	}
	if item.NextUnblockCommand == "" {
		item.NextUnblockCommand = yieldNextSpecificUnblockCommand(*item)
	}
	promoteYieldNextUnblockCommand(item)
}

// promoteYieldNextUnblockCommand makes the served headline action agree with the
// row's own blocker contract.
//
// A blocked no-progress row already carries unlock_condition ("show a new
// artifact, method, host, or boundary delta before retry") and a concrete
// next_unblock_command. Until now NextCommand kept the LANE command, so the row
// served the exact action that had already been run and recorded as no-progress.
// Observed on apple-cve-cve-2026-20701-macos-26-4-netauth: status
// routed-no-progress / blocker_class method-rotation, hunter had completed the
// scoped diff and rotated the disassembly to _NAUA_GetInternetCredentials, yet
// the queue re-served `sed -n '1,220p' <same artifact>` at rank 3 / priority 102.
// Repeating an action that supplies no delta can never satisfy the row's own
// unlock condition, so the row re-serves forever. Promoting the unblock command
// is the structural fix: the headline action becomes the only action that can
// change the row's state, and the lane command is preserved as context.
//
// NextCommandPivot rows are excluded because a lane-specific no-progress pivot
// already rewrote NextCommand into a delta-producing action (variant-needs-diff
// staging repair, chain-compose rotation). Those pivots are strictly better than
// the generic unblock command, so promotion must not clobber them.
//
// recent-service-cooldown is excluded on purpose: that row is waiting on TIME,
// not on a method delta, so re-running the lane command after the cooldown is
// the correct next action. yieldNextBlockerUnlockItems excludes the same class.
func promoteYieldNextUnblockCommand(item *yieldNextItem) {
	if item == nil || item.NextCommandPivot || item.BlockerClass == "recent-service-cooldown" {
		return
	}
	unblock := strings.TrimSpace(item.NextUnblockCommand)
	lane := strings.TrimSpace(item.NextCommand)
	if unblock == "" || lane == "" || unblock == lane {
		return
	}
	item.BlockedNextCommand = item.NextCommand
	item.NextCommand = item.NextUnblockCommand
}

func yieldNextBlockerClass(item yieldNextItem) string {
	status := yieldNextEffectiveBlockerStatus(item)
	if class := yieldNextBlockerClassForFailure(item.FailureClass, item.FailureSubtype); class != "" {
		return class
	}
	switch status {
	case "producer-materialization-required":
		return "producer-materialization"
	case "build-frozen-wall":
		return "build-bump-or-new-mediator"
	case "verification-lab-blocked":
		return "verification-lab"
	case "prerequisite-gated":
		if item.HardwareGated {
			return "external-admission"
		}
		return "admission-delta-required"
	case "routed-no-progress", "cooled-no-progress":
		return "method-rotation"
	case "cooldown":
		return "recent-service-cooldown"
	default:
		return "method-rotation"
	}
}

func yieldNextBlockerClassForFailure(failure, subtype string) string {
	failure = normalizeBountyAttemptState(failure)
	subtype = normalizeBountyAttemptState(subtype)
	switch failure {
	case "":
		return ""
	case "invalid-command":
		return "lane-command-repair"
	case "no-distinct-victim", "self-boundary", "target-flag-provenance", "sip-artifact", "format-gate":
		return "boundary-artifact"
	case "submitted-duplicate", "duplicate", "by-design":
		return "retire-or-tier-change"
	case "transient-infra":
		if subtype == "tart-vm" {
			return "verification-lab"
		}
		if bountyNoProgressPrerequisiteSubtype(subtype) {
			return "external-admission"
		}
		return "infra-retry"
	case "reachability-wall":
		if bountyNoProgressPrerequisiteSubtype(subtype) {
			if subtype == "producer-absent" || subtype == "consumer-absent" {
				return "producer-materialization"
			}
			return "external-admission"
		}
		return "build-bump-or-new-mediator"
	default:
		return ""
	}
}

func yieldNextBlockerClassForBountyNoProgress(class bountyNoProgressClass) string {
	switch class {
	case bountyNoProgressDistinctVictim:
		return "boundary-artifact"
	case bountyNoProgressTransientInfra:
		return "infra-retry"
	case bountyNoProgressTransientInfraTart:
		return "verification-lab"
	case bountyNoProgressArtifactlessTerminal:
		return "producer-materialization"
	case bountyNoProgressCurrentBuildWall:
		return "build-bump-or-new-mediator"
	case bountyNoProgressPrerequisiteMissing:
		return "external-admission"
	default:
		return ""
	}
}

// yieldNextLabBaseAbsent reports the typed inventory-gap refinement of an
// admission blocker: the lead needs a Tart base for an exact build+role that
// config/lab-resources.yaml does not register. It keys off the structured
// failure subtype only -- never row prose -- so a reworded note cannot change
// the unlock contract.
func yieldNextLabBaseAbsent(item yieldNextItem) bool {
	return normalizeBountyAttemptState(item.FailureSubtype) == "lab-base-absent"
}

func yieldNextMissingArtifact(item yieldNextItem) string {
	switch item.BlockerClass {
	case "lane-command-repair":
		return "fixed lane command contract plus a green cheap-filter run proving the command emits the expected artifact envelope"
	case "producer-materialization":
		return "build-matched producer/consumer trigger command with observer armed before payload delivery"
	case "admission-delta-required", "external-admission":
		if yieldNextLabBaseAbsent(item) {
			return "typed config/lab-resources.yaml tart.bases entry naming the exact build and role, plus that base built and smoke-verified; a host-exact smoke does not speak for a different build"
		}
		return "structured availability marker: connected owned peer/session, valid signing/profile, retained target candidate, or equivalent no-hardware trigger method"
	case "verification-lab":
		return "fresh host-exact verify-vm/Tart smoke artifact showing SIP state, uid, guest readiness, and JSON/output envelope"
	case "build-bump-or-new-mediator":
		return "new OS build evidence or a different concrete mediator/consumer that invalidates the paired current-build wall"
	case "boundary-artifact":
		return "distinct Apple victim artifact: crash/log/protected readback/Target Flag after attacker input crosses a real boundary"
	case "retire-or-tier-change":
		return "tier-changing new evidence or a typed terminal suppression/duplicate/NEG record"
	case "infra-retry":
		return "fresh run proving the transient lab blocker cleared, with no stale evidence hash mismatch"
	case "recent-service-cooldown":
		return "cooldown expiry plus a new artifact/method delta before retry"
	default:
		return firstNonEmpty([]string{item.RequiredArtifact}, "new artifact or method delta before retry")
	}
}

func yieldNextUnlockCondition(item yieldNextItem) string {
	switch item.BlockerClass {
	case "lane-command-repair":
		return "repair the lane/harness command first; retry the lead only after the command produces its expected artifact envelope"
	case "producer-materialization":
		return "materialize a concrete producer, consumer, trigger command, and observer before rerunning the lead"
	case "admission-delta-required", "external-admission":
		if yieldNextLabBaseAbsent(item) {
			return "register the exact build+role base in config/lab-resources.yaml tart.bases and build it, or retarget the lead to a staged build; do not retry on a passing host-exact verify-vm smoke"
		}
		return "record a structured admission delta or new no-hardware method before retrying the gated lead"
	case "verification-lab":
		return "rerun only after current doctor/verify-vm capability gates are healthy and the specific guest smoke is fresh"
	case "build-bump-or-new-mediator":
		return "rerun only after OS build changes or a new concrete mediator/consumer is evidenced"
	case "boundary-artifact":
		return "replace harness/static proof with distinct-victim boundary evidence"
	case "retire-or-tier-change":
		return "either record terminal retirement or attach tier-changing evidence that changes the prior decision"
	case "infra-retry":
		return "prove the transient blocker cleared and avoid reusing stale failed evidence"
	default:
		return "show a new artifact, method, host, or boundary delta before retry"
	}
}

func yieldNextLastFailedStep(item yieldNextItem) string {
	if item.StatusNote != "" {
		return compactYieldNextResourceDetail(item.StatusNote, 220)
	}
	if item.BlockerReason != "" {
		return compactYieldNextResourceDetail(item.BlockerReason, 220)
	}
	return compactYieldNextResourceDetail(firstNonEmpty([]string{item.Why}, item.Status), 220)
}

func yieldNextSpecificUnblockCommand(item yieldNextItem) string {
	lead := firstNonEmpty([]string{item.LeadKey, item.CueID, item.Kind}, "yield-blocker")
	unlockLead := learning.BlockerUnlockLead(item.BlockerClass + ":" + compactLeadKey(lead))
	input := fmt.Sprintf("blocked_lead=%s status=%s blocker_class=%s missing=%s failed_step=%s",
		lead, item.Status, item.BlockerClass, item.MissingArtifact, item.LastFailedStep)
	cheapFilter := yieldNextBlockerUnlockCheapFilter(item.BlockerClass, lead)
	oracle := fmt.Sprintf("Do not retry the blocked lead until this unlock condition is met: %s", item.UnlockCondition)
	expected := fmt.Sprintf("paired observation naming blocked_lead=%s, blocker_class=%s, artifact path or terminal blocker, and whether the lead may be retried", lead, item.BlockerClass)
	stopRule := expected + "; retry the blocked lead only after the unlock condition is observed, otherwise keep the typed blocker visible"
	if item.BlockerClass == "producer-materialization" {
		packetPath := fmt.Sprintf("work/producers/%s/producer-packet.json", compactLeadKey(lead))
		oracle = fmt.Sprintf("materialize a concrete producer/consumer/trigger/observer packet for %s using scripts/producer-materialize.sh; fill every TODO, arm observer before trigger, and attach the artifact path; do not retry the blocked lead until the packet is complete", lead)
		expected = fmt.Sprintf("producer/consumer/trigger/observer packet at %s with denied baseline and artifact path", packetPath)
		stopRule = expected + "; if packet validation fails, pair observation with exact TODO/missing artifact before retrying blocked lead"
		return fmt.Sprintf("./bin/appleworm-mem feedback action -lead %s -action-type meta-evolve -target %s -input %s -cheap-filter %s -oracle %s -expected-artifact %s -stop-rule %s && ./scripts/producer-materialize.sh --lead %s --out %s && ./scripts/producer-run.sh --packet %s && ./bin/appleworm-mem feedback summary -n 80",
			shellQuote(unlockLead),
			shellQuote("yield blocker "+item.BlockerClass),
			shellQuote(input),
			shellQuote(cheapFilter),
			shellQuote(oracle),
			shellQuote(expected),
			shellQuote(stopRule),
			shellQuote(lead),
			shellQuote(packetPath),
			shellQuote(packetPath))
	}
	if item.BlockerClass == "method-rotation" {
		// method-rotate owns the complete feedback lifecycle. Opening another
		// action here leaves it permanently unpaired because the oracle records
		// its own action/observation against the blocked lead.
		return fmt.Sprintf("./scripts/method-rotate.py --lead %s --blocker-class method-rotation && ./bin/appleworm-mem feedback summary -n 80",
			shellQuote(lead))
	}
	return fmt.Sprintf("./bin/appleworm-mem feedback action -lead %s -action-type meta-evolve -target %s -input %s -cheap-filter %s -oracle %s -expected-artifact %s -stop-rule %s && ./bin/appleworm-mem feedback summary -n 80",
		shellQuote(unlockLead),
		shellQuote("yield blocker "+item.BlockerClass),
		shellQuote(input),
		shellQuote(cheapFilter),
		shellQuote(oracle),
		shellQuote(expected),
		shellQuote(stopRule))
}

// yieldNextBlockerDisplayLeadKeys bounds only the OPERATOR-FACING projection of a
// blocker group's members. It must never bound a control decision: membership lives
// in yieldNextBlockerGroup.memberLeadKeys, which is complete by construction.
const yieldNextBlockerDisplayLeadKeys = 6

type yieldNextBlockerGroup struct {
	class     string
	count     int
	maxReward int
	// memberLeadKeys is the COMPLETE, authoritative member set of the group. The
	// resolution gate, method-rotation candidate selection, and the resolution-key
	// identity all read this field. A previous revision stored only the capped
	// display slice here, so any group larger than the cap silently dropped its tail
	// from all three decisions: a class whose only still-failing member sat past the
	// cap was declared resolved and its unlock row disappeared, stranding those leads
	// as permanently deferred with no unlock task.
	memberLeadKeys     []string
	methodRotationLead string
	sample             yieldNextItem
}

// displayLeadKeys is the bounded projection of memberLeadKeys used for operator text
// and the row's RelatedLeadKeys field. Presentation only.
func (g yieldNextBlockerGroup) displayLeadKeys() []string {
	if len(g.memberLeadKeys) <= yieldNextBlockerDisplayLeadKeys {
		return append([]string(nil), g.memberLeadKeys...)
	}
	return append([]string(nil), g.memberLeadKeys[:yieldNextBlockerDisplayLeadKeys]...)
}

// displayLeadKeysNote renders the projection and, when it truncates, discloses the
// cap so a bounded list never reads as complete coverage.
func (g yieldNextBlockerGroup) displayLeadKeysNote() string {
	shown := g.displayLeadKeys()
	joined := strings.Join(shown, ", ")
	if len(g.memberLeadKeys) > len(shown) {
		return fmt.Sprintf("%s (showing %d of %d)", joined, len(shown), len(g.memberLeadKeys))
	}
	return joined
}

func yieldNextBlockerUnlockItems(items []yieldNextItem, feedback []learning.FeedbackRecord) []yieldNextItem {
	groups := map[string]*yieldNextBlockerGroup{}
	for _, item := range items {
		if !yieldNextRowBlockerNoProgressStatus(item) || item.BlockerClass == "" || item.NextUnblockCommand == "" {
			continue
		}
		if item.BlockerClass == "recent-service-cooldown" {
			continue
		}
		if yieldNextBlockerLeadClassSatisfied(item, feedback) {
			continue
		}
		g := groups[item.BlockerClass]
		if g == nil {
			copyItem := item
			g = &yieldNextBlockerGroup{class: item.BlockerClass, sample: copyItem}
			groups[item.BlockerClass] = g
		}
		g.count++
		g.maxReward = maxInt(g.maxReward, item.RewardCeilingUSD)
		if lead := strings.TrimSpace(item.LeadKey); lead != "" {
			g.memberLeadKeys = append(g.memberLeadKeys, lead)
		}
	}
	if len(groups) == 0 {
		return nil
	}
	ordered := make([]*yieldNextBlockerGroup, 0, len(groups))
	for _, g := range groups {
		ordered = append(ordered, g)
	}
	sort.SliceStable(ordered, func(i, j int) bool {
		if ordered[i].maxReward != ordered[j].maxReward {
			return ordered[i].maxReward > ordered[j].maxReward
		}
		if ordered[i].count != ordered[j].count {
			return ordered[i].count > ordered[j].count
		}
		return ordered[i].class < ordered[j].class
	})
	if len(ordered) > 4 {
		ordered = ordered[:4]
	}
	out := make([]yieldNextItem, 0, len(ordered))
	for _, g := range ordered {
		if yieldNextBlockerUnlockGroupResolved(*g, feedback) {
			continue
		}
		if g.class == "method-rotation" {
			g.methodRotationLead = yieldNextMethodRotationLead(*g, feedback)
		}
		out = append(out, yieldNextBlockerUnlockItem(*g))
	}
	return out
}

func yieldNextBlockerUnlockGroupResolved(group yieldNextBlockerGroup, feedback []learning.FeedbackRecord) bool {
	resolvedAt := yieldNextBlockerClassResolvedAt(group.class, feedback)
	if resolvedAt == 0 {
		return false
	}
	related := make(map[string]struct{}, len(group.memberLeadKeys))
	for _, lead := range group.memberLeadKeys {
		related[strings.ToLower(strings.TrimPrefix(strings.TrimSpace(lead), "yield:"))] = struct{}{}
	}
	for _, record := range feedback {
		if record.Unix <= resolvedAt ||
			!strings.EqualFold(strings.TrimSpace(record.Kind), "observation") ||
			yieldNextFeedbackRecordBlockerClass(record) != group.class {
			continue
		}
		lead := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(record.Lead), "yield:"))
		if _, ok := related[lead]; ok {
			return false
		}
	}
	return true
}

func yieldNextBlockerLeadClassSatisfied(item yieldNextItem, feedback []learning.FeedbackRecord) bool {
	class := strings.TrimSpace(item.BlockerClass)
	lead := strings.TrimSpace(item.LeadKey)
	if class == "" || lead == "" {
		return false
	}
	if class == "producer-materialization" && yieldNextProducerPacketComplete(lead) {
		return true
	}
	resolvedAt := yieldNextBlockerLeadResolvedAt(class, lead, feedback)
	latestSameClassFailure := int64(0)
	latestLeadUnix := int64(0)
	latestLeadFailureNone := false
	latestLeadBlockerClass := ""
	key := yieldNextFeedbackLeadKey(lead)
	for _, record := range feedback {
		if !strings.EqualFold(strings.TrimSpace(record.Kind), "observation") || yieldNextFeedbackLeadKey(record.Lead) != key {
			continue
		}
		if record.Unix >= latestLeadUnix {
			latestLeadUnix = record.Unix
			latestLeadFailureNone = feedbackFailureIsNone(record.FailureClass)
			latestLeadBlockerClass = yieldNextFeedbackRecordBlockerClass(record)
		}
		if yieldNextFeedbackRecordBlockerClass(record) == class && record.Unix > latestSameClassFailure {
			latestSameClassFailure = record.Unix
		}
	}
	if latestLeadUnix > 0 && latestLeadFailureNone && latestLeadUnix >= latestSameClassFailure {
		return true
	}
	if class != "method-rotation" && latestLeadUnix > 0 && latestLeadBlockerClass != "" && latestLeadBlockerClass != class && latestLeadUnix >= latestSameClassFailure {
		return true
	}
	return resolvedAt > 0 && resolvedAt >= latestSameClassFailure
}

func yieldNextBlockerLeadResolvedAt(class, lead string, feedback []learning.FeedbackRecord) int64 {
	resolvedAt := yieldNextBlockerClassResolvedAt(class, feedback)
	for _, record := range feedback {
		if !yieldNextBlockerLeadResolutionObservation(record, class, lead) {
			continue
		}
		if record.Unix >= resolvedAt {
			resolvedAt = record.Unix
		}
	}
	return resolvedAt
}

func yieldNextBlockerClassResolvedAt(class string, feedback []learning.FeedbackRecord) int64 {
	resolvedAt := int64(0)
	for _, record := range feedback {
		if !yieldNextBlockerClassResolutionObservation(record, class) {
			continue
		}
		if record.Unix >= resolvedAt {
			resolvedAt = record.Unix
		}
	}
	return resolvedAt
}

func yieldNextBlockerClassResolutionObservation(record learning.FeedbackRecord, class string) bool {
	if !strings.EqualFold(strings.TrimSpace(record.Kind), "observation") {
		return false
	}
	if feedbackFailureIsNone(record.FailureClass) {
		return yieldNextBlockerUnlockResolutionKeyMatchesClass(record.ResolutionKey, class) && strings.TrimSpace(record.ResolvedBy) != ""
	}
	return yieldNextBlockerTerminalNoChangeObservation(record, class)
}

func yieldNextBlockerTerminalNoChangeObservation(record learning.FeedbackRecord, class string) bool {
	class = strings.TrimSpace(class)
	if class == "" || !yieldNextArtifactPathExists(record.Artifact) {
		return false
	}
	lead := yieldNextFeedbackLeadKey(record.Lead)
	classLead := learning.BlockerUnlockLead(class)
	if lead != classLead && !strings.HasPrefix(lead, classLead+":") &&
		!yieldNextBlockerUnlockResolutionKeyMatchesClass(record.ResolutionKey, class) {
		return false
	}
	failure := normalizeBountyAttemptState(record.FailureClass)
	if failure != "transient-infra" && failure != "reachability-wall" && yieldNextBlockerClassForFailure(failure, record.FailureSubtype) != class {
		return false
	}
	next := normalizeBountyAttemptState(record.NextAction)
	if next != "retry-later" && next != "pivot" && next != "suppress" {
		return false
	}
	text := strings.ToUpper(strings.Join([]string{record.OracleResult, record.MemoryWrite, record.StopRule}, " "))
	return strings.Contains(text, "TARGET_TRIGGER_SENT=0") &&
		yieldNextBlockerNoChangeText(text)
}

func yieldNextBlockerNoChangeText(text string) bool {
	return strings.Contains(text, "NO_CHANGE") ||
		strings.Contains(text, "NO-CHANGE") ||
		strings.Contains(text, "NO CHANGE") ||
		strings.Contains(text, "UNCHANGED") ||
		(strings.Contains(text, "NO") && strings.Contains(text, "DELTA"))
}

func yieldNextBlockerLeadResolutionObservation(record learning.FeedbackRecord, class, lead string) bool {
	if !strings.EqualFold(strings.TrimSpace(record.Kind), "observation") || !feedbackFailureIsNone(record.FailureClass) {
		return false
	}
	if !yieldNextBlockerUnlockLeadMatchesClassAndLead(record.Lead, class, lead) {
		return false
	}
	return yieldNextBlockerClassArtifactSatisfies(record, class, lead)
}

func yieldNextBlockerUnlockLeadMatchesClassAndLead(recordLead, class, lead string) bool {
	recordLead = yieldNextFeedbackLeadKey(recordLead)
	class = strings.TrimSpace(class)
	lead = strings.TrimSpace(lead)
	if recordLead == "" || class == "" || lead == "" {
		return false
	}
	prefix := learning.BlockerUnlockLead(class + ":")
	if !strings.HasPrefix(recordLead, prefix) {
		return false
	}
	suffix := strings.TrimPrefix(recordLead, prefix)
	return suffix == yieldNextFeedbackLeadKey(lead) || suffix == compactLeadKey(lead)
}

func yieldNextBlockerClassArtifactSatisfies(record learning.FeedbackRecord, class, lead string) bool {
	switch strings.TrimSpace(class) {
	case "producer-materialization":
		return yieldNextProducerPacketPathComplete(strings.TrimSpace(record.Artifact), lead) ||
			yieldNextProducerPacketAuditComplete(strings.TrimSpace(record.Artifact), lead)
	case "external-admission", "admission-delta-required":
		return record.ResourceDelta && yieldNextArtifactPathExists(record.Artifact)
	default:
		return false
	}
}

func yieldNextBlockerUnlockResolutionKeyMatchesClass(key, class string) bool {
	key = strings.TrimSpace(key)
	class = strings.TrimSpace(class)
	if key == "" || class == "" {
		return false
	}
	classKey := learning.BlockerUnlockLead(class)
	return key == classKey || strings.HasPrefix(key, classKey+":")
}

func yieldNextFeedbackRecordBlockerClass(record learning.FeedbackRecord) string {
	if feedbackFailureIsNone(record.FailureClass) {
		return ""
	}
	return yieldNextBlockerClassForFailure(record.FailureClass, record.FailureSubtype)
}

func feedbackFailureIsNone(failure string) bool {
	failure = strings.ToLower(strings.TrimSpace(failure))
	return failure == "" || failure == "none"
}

func yieldNextProducerPacketComplete(lead string) bool {
	path := fmt.Sprintf("work/producers/%s/producer-packet.json", compactLeadKey(lead))
	return yieldNextProducerPacketPathComplete(path, lead)
}

func yieldNextProducerPacketPathComplete(path, lead string) bool {
	path = strings.TrimSpace(path)
	if path == "" || strings.EqualFold(path, "NONE") {
		return false
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	var packet map[string]json.RawMessage
	if err := json.Unmarshal(data, &packet); err != nil {
		return false
	}
	schema, ok := yieldNextJSONRequiredString(packet, "schema")
	if !ok || schema != "producer-consumer-trigger-observer-v1" {
		return false
	}
	for _, field := range []string{
		"lead",
		"producer_command",
		"consumer_command",
		"input_shape",
		"trigger_command",
		"observer_command",
		"denied_baseline",
		"artifact_path",
	} {
		value, ok := yieldNextJSONRequiredString(packet, field)
		if !ok || strings.Contains(strings.ToUpper(value), "TODO") {
			return false
		}
	}
	if strings.TrimSpace(lead) != "" {
		packetLead, _ := yieldNextJSONRequiredString(packet, "lead")
		if yieldNextFeedbackLeadKey(packetLead) != yieldNextFeedbackLeadKey(lead) {
			return false
		}
	}
	return true
}

func yieldNextJSONRequiredString(packet map[string]json.RawMessage, field string) (string, bool) {
	raw, ok := packet[field]
	if !ok {
		return "", false
	}
	var value string
	if err := json.Unmarshal(raw, &value); err != nil {
		return "", false
	}
	value = strings.TrimSpace(value)
	return value, value != ""
}

func yieldNextProducerPacketAuditComplete(path, lead string) bool {
	path = strings.TrimSpace(path)
	if path == "" || strings.EqualFold(path, "NONE") {
		return false
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	var audit struct {
		YieldPlanRelated []struct {
			Packet  string   `json:"packet"`
			Valid   bool     `json:"valid"`
			Missing []string `json:"missing"`
		} `json:"yield_plan_related"`
	}
	if err := json.Unmarshal(data, &audit); err != nil {
		return false
	}
	if len(audit.YieldPlanRelated) == 0 {
		return false
	}
	for _, row := range audit.YieldPlanRelated {
		if !row.Valid || len(row.Missing) > 0 || strings.TrimSpace(row.Packet) == "" {
			return false
		}
	}
	if strings.TrimSpace(lead) == "" {
		return true
	}
	for _, row := range audit.YieldPlanRelated {
		if yieldNextProducerPacketPathComplete(row.Packet, lead) {
			return true
		}
	}
	return false
}

func yieldNextArtifactPathExists(path string) bool {
	path = strings.TrimSpace(path)
	if path == "" || strings.EqualFold(path, "NONE") {
		return false
	}
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}

func yieldNextMethodRotationLead(group yieldNextBlockerGroup, feedback []learning.FeedbackRecord) string {
	candidates := make([]string, 0, len(group.memberLeadKeys)+1)
	seen := map[string]bool{}
	add := func(lead string) {
		lead = strings.TrimSpace(lead)
		if lead == "" {
			return
		}
		key := yieldNextFeedbackLeadKey(lead)
		if seen[key] {
			return
		}
		seen[key] = true
		candidates = append(candidates, lead)
	}
	for _, lead := range group.memberLeadKeys {
		add(lead)
	}
	add(group.sample.LeadKey)

	fallback := ""
	for _, lead := range candidates {
		if yieldNextGeneratedMethodRotationLead(lead) {
			continue
		}
		if fallback == "" {
			fallback = lead
		}
		if yieldNextLeadHasRepeatedFailureMethod(lead, feedback) {
			return lead
		}
	}
	if fallback != "" {
		return fallback
	}
	if len(candidates) > 0 {
		return candidates[0]
	}
	return "yield-blocker"
}

func yieldNextGeneratedMethodRotationLead(lead string) bool {
	lead = yieldNextFeedbackLeadKey(lead)
	return strings.HasPrefix(lead, learning.BlockerUnlockLeadPrefix) || strings.Contains(lead, "blocker-unlock-method-rotation")
}

func yieldNextLeadHasRepeatedFailureMethod(lead string, feedback []learning.FeedbackRecord) bool {
	if len(feedback) == 0 {
		return false
	}
	key := yieldNextFeedbackLeadKey(lead)
	observations := make([]learning.FeedbackRecord, 0, 4)
	for _, record := range feedback {
		if !strings.EqualFold(strings.TrimSpace(record.Kind), "observation") || yieldNextFeedbackLeadKey(record.Lead) != key {
			continue
		}
		observations = append(observations, record)
	}
	if len(observations) < 2 {
		return false
	}
	sort.SliceStable(observations, func(i, j int) bool {
		return observations[i].Unix < observations[j].Unix
	})
	a := observations[len(observations)-2]
	b := observations[len(observations)-1]
	if !yieldNextFeedbackRecordHasFailureMethod(a) || !yieldNextFeedbackRecordHasFailureMethod(b) {
		return false
	}
	for _, value := range []struct {
		first  string
		second string
	}{
		{yieldNextMethodFieldValue(a.ActionType), yieldNextMethodFieldValue(b.ActionType)},
		{yieldNextMethodFieldValue(a.Boundary), yieldNextMethodFieldValue(b.Boundary)},
		{yieldNextMethodFieldValue(a.Target), yieldNextMethodFieldValue(b.Target)},
		{yieldNextFailureMethodValue(a.FailureClass), yieldNextFailureMethodValue(b.FailureClass)},
		{yieldNextFailureMethodValue(a.FailureSubtype), yieldNextFailureMethodValue(b.FailureSubtype)},
		{yieldNextMethodFieldValue(a.MemoryWrite), yieldNextMethodFieldValue(b.MemoryWrite)},
	} {
		if value.first != "" && value.first == value.second {
			return true
		}
	}
	return false
}

func yieldNextFeedbackLeadKey(lead string) string {
	lead = strings.ToLower(strings.TrimSpace(lead))
	for strings.HasPrefix(lead, "yield:") {
		lead = strings.TrimPrefix(lead, "yield:")
	}
	return lead
}

func yieldNextFailureMethodValue(value string) string {
	return yieldNextMethodFieldValue(value)
}

func yieldNextMethodFieldValue(value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	if value == "" || value == "none" || value == "n/a" || value == "-" {
		return ""
	}
	return value
}

func yieldNextFeedbackRecordHasFailureMethod(record learning.FeedbackRecord) bool {
	return yieldNextFailureMethodValue(record.FailureClass) != "" || yieldNextFailureMethodValue(record.FailureSubtype) != ""
}

func yieldNextBlockerUnlockItem(group yieldNextBlockerGroup) yieldNextItem {
	sample := group.sample
	lead := learning.BlockerUnlockLead(group.class)
	resolutionKey := yieldNextBlockerUnlockResolutionKey(group)
	playbook := yieldNextBlockerUnlockPlaybook(group.class)
	input := fmt.Sprintf("count=%d max_reward=%d related=%s sample_status=%s sample_failed_step=%s playbook=%s",
		group.count, group.maxReward, strings.Join(group.displayLeadKeys(), ","), sample.Status, sample.LastFailedStep, playbook)
	cheapFilter := yieldNextBlockerUnlockCheapFilter(group.class, strings.Join(group.displayLeadKeys(), ","))
	oracle := fmt.Sprintf("Resolve the %s actionable prerequisite/blocker class before retrying related rows. Split verified evidence from inference, and treat feasible user/device/session prerequisites as actions rather than terminal blockers. Unlock condition: %s. Playbook: %s", group.class, sample.UnlockCondition, playbook)
	expected := fmt.Sprintf("%s; %s", yieldNextBlockerUnlockExpected(group.class), fmt.Sprintf("clears/updates blocker_class=%s for at least one related lead", group.class))
	stopRule := expected + "; pair observation with resource delta or exact still-blocked class before reranking related leads"
	nextCommand := fmt.Sprintf("./bin/appleworm-mem feedback action -lead %s -action-type meta-evolve -target %s -input %s -cheap-filter %s -resolution-key %s -oracle %s -expected-artifact %s -stop-rule %s && %s",
		shellQuote(lead),
		shellQuote("yield blocker "+group.class),
		shellQuote(input),
		shellQuote(cheapFilter),
		shellQuote(resolutionKey),
		shellQuote(oracle),
		shellQuote(expected),
		shellQuote(stopRule),
		yieldNextNestedFetchCommand())
	if group.class == "method-rotation" && strings.TrimSpace(sample.NextUnblockCommand) != "" {
		lead := firstNonEmpty([]string{group.methodRotationLead}, yieldNextMethodRotationLead(group, nil))
		resolvedBy := fmt.Sprintf("scripts/method-rotate.py blocker_class=%s related_count=%d", group.class, group.count)
		nextCommand = fmt.Sprintf("./scripts/method-rotate.py --lead %s --blocker-class method-rotation --resolution-key %s --resolved-by %s && ./bin/appleworm-mem feedback summary -n 80 && %s",
			shellQuote(lead),
			shellQuote(resolutionKey),
			shellQuote(resolvedBy),
			yieldNextNestedFetchCommand())
	}
	return yieldNextItem{
		Kind:             "blocker-unlock",
		Priority:         198 + rewardPriority(group.maxReward) + minInt(24, group.count*2),
		LeadKey:          lead,
		RelatedLeadKeys:  group.displayLeadKeys(),
		RewardCeilingUSD: group.maxReward,
		Skill:            "feedback-loop-optimizer",
		NextCommand:      nextCommand,
		Why:              fmt.Sprintf("%d deferred high-value row(s) share blocker_class=%s; service this playbook before retrying stale leads: %s; related=%s", group.count, group.class, playbook, group.displayLeadKeysNote()),
		RequiredArtifact: expected,
		RejectIf:         yieldNextBlockerUnlockRejectIf(group.class),
		OracleContract: &yieldOracleContract{
			Kind:             "blocker-unlock",
			Target:           group.class,
			RequiredArtifact: expected,
			RejectIf:         yieldNextBlockerUnlockRejectIf(group.class),
			Oracle:           oracle,
			Metric:           yieldNextBlockerUnlockMetric(group.class),
			SatisfiedBy: []string{
				"class-specific playbook artifact with related_lead_keys and current build/source identity",
				"paired feedback observation naming blocker_class and related lead cleared",
				"artifact path proving producer/admission/lab/build/boundary delta",
				"verified/inferred split naming the command, log, typed row, or artifact behind each verified claim",
				"terminal observation with hard-wall fields only where no feasible prerequisite or unlock exists",
			},
			HardWallFields: []string{"primitive", "target", "failed_step", "alternate_shaping", "root_cause"},
		},
		Status:             "unlock-task",
		StatusNote:         fmt.Sprintf("%d related row(s), max reward $%d", group.count, group.maxReward),
		BlockerClass:       group.class,
		MissingArtifact:    sample.MissingArtifact,
		UnlockCondition:    sample.UnlockCondition,
		LastFailedStep:     sample.LastFailedStep,
		NextUnblockCommand: nextCommand,
		Blockers:           sample.Blockers,
	}
}

func yieldNextBlockerUnlockCheapFilter(class, lead string) string {
	class = strings.TrimSpace(class)
	lead = strings.TrimSpace(lead)
	lead = firstNonEmpty([]string{lead}, "related lead")
	switch class {
	case "producer-materialization":
		return fmt.Sprintf("confirm blocker_class=%s for %s still lacks a complete producer/consumer/trigger/observer packet", class, lead)
	case "method-rotation":
		return fmt.Sprintf("read last two observations for %s and proceed only if blocker_class=%s still repeats the same failed method", lead, class)
	case "external-admission":
		return fmt.Sprintf("confirm class=%s for %s still lacks a verified actionable prerequisite/resource delta", class, lead)
	case "build-bump-or-new-mediator":
		return fmt.Sprintf("confirm blocker_class=%s for %s still lacks a new build or concrete mediator/consumer delta", class, lead)
	case "verification-lab":
		return fmt.Sprintf("confirm blocker_class=%s for %s still lacks fresh doctor/verify-vm lab health", class, lead)
	default:
		return fmt.Sprintf("confirm blocker_class=%s is still active for %s before recording the unlock action", firstNonEmpty([]string{class}, "generic"), lead)
	}
}

func yieldNextBlockerUnlockResolutionKey(group yieldNextBlockerGroup) string {
	related := append([]string(nil), group.memberLeadKeys...)
	sort.Strings(related)
	sum := sha256.Sum256([]byte(strings.Join(related, "\x00")))
	return learning.BlockerUnlockLead(fmt.Sprintf("%s:%x", group.class, sum[:8]))
}

func yieldNextBlockerUnlockPlaybook(class string) string {
	switch class {
	case "method-rotation":
		return "choose one related lead, read its last two observations, name the repeated failed method, then run one different boundary/victim/observer method or record a hard-wall observation with primitive,target,failed_step,alternate_shaping,root_cause"
	case "producer-materialization":
		return "create a producer packet before payload delivery: run scripts/producer-materialize.sh --lead <lead> --out work/producers/<lead>/producer-packet.json, then fill producer command, stock Apple consumer/victim, trigger command, observer command, denied/benign baseline, and artifact path"
	case "build-bump-or-new-mediator":
		return "compare current wall build with host/staged builds, then either prove a new OS build or a different stock mediator/consumer; if neither exists, write terminal build-frozen observation without rerunning the same command"
	case "verification-lab":
		return "run doctor plus host-exact SIP-on/SIP-off verify-vm smoke or the required device/session preflight; record verified readiness artifact, or if a feasible user/device/session prerequisite is missing, route it as an actionable external-admission resource delta"
	case "external-admission", "admission-delta-required":
		return "materialize the missing feasible prerequisite: owned peer/device/session, signing profile, GUI login, consent state, entitlement baseline, or a no-hardware substitute method; record structured resource-delta with verified evidence before retry"
	case "boundary-artifact":
		return "replace static/same-process/SIP-off proof with a stock distinct-victim trigger and observer; reject unless attacker input crosses the real boundary"
	case "lane-command-repair":
		return "repair the generated lane command contract, run its cheap filter, and prove it emits the expected artifact envelope before touching target runtime"
	default:
		return "produce a new artifact, method, host, boundary, or terminal typed observation before retrying related rows"
	}
}

func yieldNextBlockerUnlockExpected(class string) string {
	switch class {
	case "method-rotation":
		return "one non-repeated method artifact or a complete hard-wall observation for a named related lead"
	case "producer-materialization":
		return "producer/consumer/trigger/observer packet with denied baseline and artifact path"
	case "build-bump-or-new-mediator":
		return "new build evidence, new mediator evidence, or terminal build-frozen observation naming the unchanged wall"
	case "verification-lab":
		return "fresh verify-vm/device/session readiness artifact, or actionable prerequisite resource-delta with verified evidence and failure_subtype"
	case "external-admission", "admission-delta-required":
		return "structured resource-delta/admission artifact for the exact related lead, with verified evidence and inferred assumptions split"
	case "boundary-artifact":
		return "distinct Apple victim crash/log/protected readback/Target Flag artifact"
	case "lane-command-repair":
		return "green cheap-filter output plus generated artifact envelope from the repaired command"
	default:
		return "new unlock artifact or terminal typed observation"
	}
}

func yieldNextBlockerUnlockRejectIf(class string) string {
	base := "retries related no-progress/prerequisite/build-frozen rows before clearing the class with a new artifact, verified admission/prerequisite delta, or terminal typed observation; calls a feasible user/device/session prerequisite a terminal blocker or hard wall"
	switch class {
	case "method-rotation":
		return base + "; repeats the same method/host/observer that produced the no-progress status"
	case "producer-materialization":
		return base + "; runs a leaf harness before materializing producer, stock consumer, trigger, and observer"
	case "build-bump-or-new-mediator":
		return base + "; reruns the same current-build wall without build delta or a different mediator"
	case "verification-lab":
		return base + "; spends target runtime while verify-vm/device/session readiness is stale or absent"
	default:
		return base
	}
}

func yieldNextBlockerUnlockMetric(class string) string {
	switch class {
	case "method-rotation":
		return "method-rotation blocker count falls or related rows gain fresh method/artifact/hard-wall observations without same-method churn"
	case "producer-materialization":
		return "producer-materialization blocker count falls and related rows gain producer/consumer/trigger/observer packets"
	case "build-bump-or-new-mediator":
		return "build-frozen-wall count falls only after build or mediator evidence, not same-build retries"
	case "verification-lab":
		return "verification-lab blocker count falls after fresh verify-vm/device/session readiness artifacts or typed external blockers"
	default:
		return "deferred queue shrinks when blocker_class counts fall or related leads gain fresh runnable status after paired observations"
	}
}
