package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/hazcod/appleworm/internal/huntstrategy/learning"
)

type deviceMigrationPlan struct {
	Lane             string   `json:"lane"`
	TargetReward     string   `json:"target_reward"`
	RewardCeilingUSD int      `json:"reward_ceiling_usd"`
	Skill            string   `json:"skill"`
	DeliveryPaths    []string `json:"delivery_paths"`
	RequiredEvidence []string `json:"required_evidence"`
	Blockers         []string `json:"blockers"`
	NextCommands     []string `json:"next_commands"`
}

type bonusMatrixJob struct {
	Surface          string   `json:"surface"`
	Applies          bool     `json:"applies"`
	BonusPotential   string   `json:"bonus_potential"`
	ReleaseRun       []string `json:"release_run"`
	BetaRun          []string `json:"beta_run"`
	LockdownOffRun   []string `json:"lockdown_off_run"`
	LockdownOnRun    []string `json:"lockdown_on_run"`
	RequiredEvidence []string `json:"required_evidence"`
	RejectIf         []string `json:"reject_if"`
}

type exploitStagePlan struct {
	LeadKey          string   `json:"lead_key,omitempty"`
	Stage            string   `json:"stage"`
	Index            int      `json:"index"`
	Score            int      `json:"score"`
	CurrentTier      string   `json:"current_tier"`
	TargetTier       string   `json:"target_tier"`
	RewardCeilingUSD int      `json:"reward_ceiling_usd"`
	NextStage        string   `json:"next_stage"`
	RequiredEvidence []string `json:"required_evidence"`
	Stale            bool     `json:"stale"`
	StaleReason      string   `json:"stale_reason,omitempty"`
	UpdatedAt        string   `json:"updated_at,omitempty"`
}

type analystReview struct {
	RiskScore   int      `json:"risk_score"`
	Verdict     string   `json:"verdict"`
	Findings    []string `json:"findings"`
	CounterCase []string `json:"counter_case"`
	NextAction  string   `json:"next_action"`
}

type xcodeHarnessPlan struct {
	Dir          string   `json:"dir"`
	Name         string   `json:"name"`
	BundleID     string   `json:"bundle_id"`
	Files        []string `json:"files"`
	BuildCommand string   `json:"build_command"`
	RunCommand   string   `json:"run_command"`
	EvidencePath string   `json:"evidence_path"`
	Written      bool     `json:"written"`
}

func cmdYieldMigrate(args []string) {
	fs := flag.NewFlagSet("yield-plan migrate", flag.ExitOnError)
	class := fs.String("class", "", "class/focus text")
	text := fs.String("text", "", "freeform candidate text")
	cueID := fs.String("cue", "", "research-intel cue id")
	jsonOut := fs.Bool("json", false, "emit JSON")
	_ = fs.Parse(args)
	plan := deviceMigrationPlanForText(yieldCandidateText(*class, *text, *cueID))
	if *jsonOut {
		emitJSON(plan)
		return
	}
	printDeviceMigrationPlan(plan)
}

func cmdYieldMatrix(args []string) {
	fs := flag.NewFlagSet("yield-plan matrix", flag.ExitOnError)
	class := fs.String("class", "", "class/focus text")
	text := fs.String("text", "", "freeform candidate text")
	cueID := fs.String("cue", "", "research-intel cue id")
	all := fs.Bool("all", false, "print all matrix surfaces")
	jsonOut := fs.Bool("json", false, "emit JSON")
	_ = fs.Parse(args)
	jobs := bonusMatrixJobsForText(yieldCandidateText(*class, *text, *cueID), *all)
	if *jsonOut {
		emitJSON(jobs)
		return
	}
	printBonusMatrixJobs(jobs)
}

func cmdYieldStage(args []string) {
	fs := flag.NewFlagSet("yield-plan stage", flag.ExitOnError)
	text := fs.String("text", "", "score a single candidate text instead of chain graph")
	limit := fs.Int("n", 8, "maximum chain rows")
	staleDays := fs.Int("stale-days", 3, "days without stage advancement before stale alert")
	packageRoot := fs.String("package-root", "submissions", "submission package root to suppress package-workflow nodes; empty disables")
	jsonOut := fs.Bool("json", false, "emit JSON")
	_ = fs.Parse(args)
	rows := yieldStageRows(*text, *staleDays, *packageRoot)
	if *limit > 0 && len(rows) > *limit {
		rows = rows[:*limit]
	}
	if *jsonOut {
		emitJSON(rows)
		return
	}
	printExploitStagePlans(rows)
}

func yieldStageRows(text string, staleDays int, packageRoot string) []exploitStagePlan {
	if strings.TrimSpace(text) != "" {
		return []exploitStagePlan{exploitStagePlanForText(text, "", "", time.Time{}, staleDays)}
	}
	graph, _ := mutateChainGraphCount(func(graph *chainGraph) int {
		return backfillChainGraph(graph)
	})
	openEscalations := learning.ListEscalations("open")
	packageIndex := loadPackageStageStatusIndex(packageRoot)
	var rows []exploitStagePlan
	for _, node := range filterChainNodes(graph.Nodes, "open", 0) {
		if packageIndex.Suppresses(node) {
			continue
		}
		planText, updatedRaw, updated := staleExploitStageInputs(node, openEscalations)
		rows = append(rows, exploitStagePlanForText(planText, node.LeadKey, updatedRaw, updated, staleDays))
	}
	sort.SliceStable(rows, func(i, j int) bool {
		if rows[i].Stale != rows[j].Stale {
			return rows[i].Stale
		}
		if rows[i].Score != rows[j].Score {
			return rows[i].Score > rows[j].Score
		}
		return rows[i].LeadKey < rows[j].LeadKey
	})
	return rows
}

func cmdYieldAnalyst(args []string) {
	fs := flag.NewFlagSet("yield-plan analyst", flag.ExitOnError)
	class := fs.String("class", "", "class/focus text")
	text := fs.String("text", "", "freeform candidate text")
	cueID := fs.String("cue", "", "research-intel cue id")
	jsonOut := fs.Bool("json", false, "emit JSON")
	_ = fs.Parse(args)
	review := analystReviewForText(yieldCandidateText(*class, *text, *cueID))
	if *jsonOut {
		emitJSON(review)
		return
	}
	printAnalystReview(review)
}

func cmdYieldXcode(args []string) {
	fs := flag.NewFlagSet("yield-plan xcode", flag.ExitOnError)
	dir := fs.String("dir", ".", "submission package or output directory")
	name := fs.String("name", defaultSandboxProbeName, "Xcode target/app name")
	bundle := fs.String("bundle", defaultSandboxProbeBundleID, "bundle identifier")
	text := fs.String("text", "", "finding summary embedded in generated harness comments")
	write := fs.Bool("write", false, "write scaffold files")
	jsonOut := fs.Bool("json", false, "emit JSON")
	_ = fs.Parse(args)
	plan, err := xcodeHarnessPlanForDir(*dir, *name, *bundle, *text, *write)
	if err != nil {
		fmt.Fprintln(os.Stderr, "yield-plan xcode:", err)
		os.Exit(1)
	}
	if *jsonOut {
		emitJSON(plan)
		return
	}
	printXcodeHarnessPlan(plan)
}

func deviceMigrationPlanForText(text string) deviceMigrationPlan {
	low := strings.ToLower(text)
	base := deviceMigrationPlan{
		Lane:             "srd-ios-device-lane",
		TargetReward:     "Network no-click or app-sandbox device-class chain",
		RewardCeilingUSD: 2000000,
		Skill:            "srd-ios-device-lane",
		DeliveryPaths:    []string{"SRD/iPhone stock-equivalent trigger", "device sysdiagnose/crash/panic collection", "public release versus beta where feasible"},
		RequiredEvidence: []string{"device model and exact build", "real Apple victim artifact", "Target Flag capture or hard-wall note when category requires it", "production-device relevance if SRD-only instrumentation used"},
		Blockers:         []string{"SRD-only entitlement is the reason reach works", "same-process helper is victim", "macOS-only side effect has no device analogue"},
		NextCommands:     []string{"yield-plan matrix -text <candidate>", "yield-plan flags -text <primitive>", "yield-plan stage -text <candidate>"},
	}
	switch {
	case containsAny(low, "pcc", "private cloud compute", "vre", "icloud", "cloudkit"):
		base.Lane = "pcc-vre-service-lane"
		base.TargetReward = "PCC/iCloud request-data or code-loading boundary"
		base.RewardCeilingUSD = 1000000
		base.Skill = "pcc-service-safety"
		base.DeliveryPaths = []string{"local VRE/safe request model", "Apple-owned service request constructor", "authorization decision trace"}
		base.RequiredEvidence = []string{"safe-environment proof", "request construction and identity trace", "cross-account/request-data/control impact", "no unsafe production probing"}
	case containsAny(low, "wireless", "awdl", "airdrop", "bluetooth", "ble", "proximity", "rapportd", "sharingd", "wirelessproxd"):
		base.Lane = "wireless-proximity-capture-rig"
		base.TargetReward = "Wireless proximity application-processor control"
		base.RewardCeilingUSD = 1000000
		base.Skill = "wireless-proximity-chain"
		base.DeliveryPaths = []string{"legal baseline proximity exchange", "structure-preserving replay/mutation", "sharingd/wirelessproxd/rapportd/bluetoothd victim artifact"}
		base.RequiredEvidence = []string{"packet/frame capture tied to victim", "daemon crash/log/side effect", "controlled primitive or Target Flag path", "no passive-only discoverability"}
	case hasBrowserSandboxSemantics(low):
		base.Lane = "browser-chain-lane"
		base.TargetReward = "Browser WebContent sandbox escape or browser-to-kernel"
		base.RewardCeilingUSD = 1000000
		base.Skill = "browser-sandbox-chain"
		base.DeliveryPaths = []string{"shipping Safari/WebContent trigger", "broker/GPU/UIProcess IPC pivot", "browser Target Flag or sandbox escape"}
		base.RequiredEvidence = []string{"Safari/WebContent victim artifact", "primitive classification", "reachable broker pivot attempt", "Target Flag or sandbox escape artifact"}
	case containsAny(low, "imessage", "messages", "blastdoor", "mail", "attachment", "font", "pdf", "image", "video", "quicklook", "spotlight", "mdworker"):
		base.Lane = "srd-ios-device-lane"
		base.TargetReward = "Identifier-addressed no-click userspace/kernel device chain"
		base.RewardCeilingUSD = 2000000
		base.Skill = "srd-ios-device-lane"
		base.DeliveryPaths = []string{"Messages/Mail/attachment preview on device", "Lockdown Mode off/on run", "sysdiagnose plus victim crash/log"}
		base.RequiredEvidence = []string{"no user interaction delivery transcript", "distinct victim artifact", "controlled userspace/kernel primitive or Target Flag", "release/beta matrix if new code path"}
	case hasTCCOrAppSandboxSemantics(low):
		base.Lane = "srd-ios-device-lane"
		base.TargetReward = "iOS app-sandbox escape to sensitive user data or kernel"
		base.RewardCeilingUSD = 500000
		base.Skill = "srd-ios-device-lane"
		base.DeliveryPaths = []string{"sandboxed iOS app analogue", "denied baseline for sensitive data/action", "Target Flag or device sensitive-data readback"}
		base.RequiredEvidence = []string{"real app sandbox container proof", "denied public API baseline", "sensitive user data readback or kernel path", "stock-equivalent device artifact"}
	}
	return base
}

func bonusMatrixJobsForText(text string, all bool) []bonusMatrixJob {
	low := strings.ToLower(text)
	templates := []bonusMatrixJob{
		matrixTemplate("browser/Safari/WebContent", "browser", "Safari/WebContent URL or file trigger"),
		matrixTemplate("Messages/BlastDoor/attachment", "messages", "identifier-addressed message or attachment trigger"),
		matrixTemplate("AirDrop/AWDL/wireless proximity", "wireless", "legal proximity capture/replay trigger"),
		matrixTemplate("QuickLook/Spotlight/preview parser", "quicklook", "file auto-processing trigger"),
		matrixTemplate("Mail/document/font/image/video attachment", "attachment", "mail/document attachment trigger"),
	}
	var out []bonusMatrixJob
	for _, job := range templates {
		match := all || matrixSurfaceMatches(low, job.Surface)
		job.Applies = match
		if match {
			out = append(out, job)
		}
	}
	if len(out) == 0 {
		generic := matrixTemplate("generic high-ceiling candidate", "generic", "same payload and trigger")
		generic.Applies = true
		out = append(out, generic)
	}
	return out
}

func matrixTemplate(surface, key, trigger string) bonusMatrixJob {
	return bonusMatrixJob{
		Surface:        surface,
		BonusPotential: "beta +50%, Lockdown Mode +100%, both +150% when base bug is valid and surface is protected",
		ReleaseRun:     []string{"record public release OS/build", "run " + trigger, "save crash/log/side-effect artifact"},
		BetaRun:        []string{"record beta OS/build", "run identical payload and trigger", "save artifact and diff against release"},
		LockdownOffRun: []string{"record Lockdown Mode disabled", "run identical payload and trigger", "save artifact"},
		LockdownOnRun:  []string{"enable Lockdown Mode when surface is protected", "run identical payload and trigger", "save bypass or blocked transcript"},
		RequiredEvidence: []string{
			"same payload across all runs",
			"exact OS build and setting proof",
			"base Gate-0 artifact still stands alone",
			"matrix notes divergence without changing trigger",
		},
		RejectIf: []string{"bonus chase without base vulnerability", "different payload between matrix cells", "Lockdown not expected to protect tested surface"},
	}
}

func matrixSurfaceMatches(low, surface string) bool {
	switch {
	case strings.Contains(surface, "browser"):
		return containsAny(low, "browser", "safari", "webkit", "webcontent", "jsc")
	case strings.Contains(surface, "Messages"):
		return containsAny(low, "messages", "imessage", "blastdoor", "rcs")
	case strings.Contains(surface, "AirDrop"):
		return containsAny(low, "airdrop", "awdl", "wireless", "bluetooth", "ble", "proximity")
	case strings.Contains(surface, "QuickLook"):
		return containsAny(low, "quicklook", "spotlight", "preview", "thumbnail", "mdworker")
	case strings.Contains(surface, "Mail"):
		return containsAny(low, "mail", "attachment", "font", "pdf", "image", "video", "document")
	default:
		return false
	}
}

func exploitStagePlanForText(text, leadKey, updatedRaw string, updated time.Time, staleDays int) exploitStagePlan {
	low := strings.ToLower(text)
	stage := "static-or-lab"
	idx := 0
	currentTier := "D"
	targetTier := "S"
	reward := 0
	next := "produce Gate-0 runtime artifact in distinct Apple victim"
	required := []string{"stock target run", "distinct victim or protected side effect", "build/run command and raw artifact"}
	switch {
	case containsAny(low, "rce", "code execution", "kernel control", "ap control"):
		stage, idx, currentTier, reward, next = "code-exec/control", 6, "S", 2000000, "stabilize, minimize, package with Target Flag and matrix evidence"
		required = []string{"full exploit transcript", "Target Flag when applicable", "mitigation bypass notes", "cleanup"}
	case containsAny(low, "sandbox escape", "escape", "privileged level"):
		stage, idx, currentTier, reward, next = "sandbox-escape", 5, "A", 500000, "chain to kernel/device or beta/Lockdown multiplier"
		required = []string{"denied baseline", "escaped capability readback", "victim/broker evidence"}
	case containsAny(low, "pc control", "program-counter", "rop", "jop", "pac bypass"):
		stage, idx, currentTier, reward, next = "pc-control", 4, "A", 500000, "convert to code execution or kernel/browser Target Flag"
		required = []string{"PC target proof", "PAC/mitigation plan", "repeatable trigger"}
	case containsAny(low, "flag_captured", "target-flag captured", "target flag captured"):
		stage, idx, currentTier, reward, next = "target-flag", 3, "B", 100000, "chain delivery to browser, wireless, app sandbox, or device class"
		required = []string{"capture-run audit", "real provenance", "no loopback/synthetic value"}
	case containsAny(low, "arbitrary write", "arbitrary read", "r/w", "controlled write", "controlled read", "task-port", "addrof", "fakeobj"):
		stage, idx, currentTier, reward, next = "controlled-primitive", 2, "B", 100000, "attempt Target Flag, PC control, or protected state readback"
		required = []string{"attacker-controlled address/value", "faulting instruction decode", "distinct-victim reach or lab plus victim artifact"}
	case containsAny(low, "crash", "panic", "leak", "side-effect", "side effect", "readback", "protected bytes"):
		stage, idx, currentTier, reward, next = "gate0-artifact", 1, "C", 25000, "advance to controlled primitive, Target Flag, or higher-reward delivery"
		required = []string{"raw IPS/log/readback", "denied baseline if privacy/sandbox", "double-run reproducibility"}
	}
	stale := false
	reason := ""
	if staleDays > 0 && !updated.IsZero() && idx < 3 {
		age := time.Since(updated)
		if age > time.Duration(staleDays)*24*time.Hour {
			stale = true
			reason = fmt.Sprintf("open stage %s has not advanced for %.0f day(s)", stage, age.Hours()/24)
		}
	}
	return exploitStagePlan{
		LeadKey:          leadKey,
		Stage:            stage,
		Index:            idx,
		Score:            idx * 20,
		CurrentTier:      currentTier,
		TargetTier:       targetTier,
		RewardCeilingUSD: reward,
		NextStage:        next,
		RequiredEvidence: required,
		Stale:            stale,
		StaleReason:      reason,
		UpdatedAt:        updatedRaw,
	}
}

func staleExploitStageCount(staleDays int) int {
	return staleExploitStageCountWithPackageRoot(staleDays, "submissions")
}

func staleExploitStageCountWithPackageRoot(staleDays int, packageRoot string) int {
	graph := loadChainGraph()
	openEscalations := learning.ListEscalations("open")
	packageIndex := loadPackageStageStatusIndex(packageRoot)
	count := 0
	for _, node := range filterChainNodes(graph.Nodes, "open", 0) {
		if packageIndex.Suppresses(node) {
			continue
		}
		text, updatedRaw, updated := staleExploitStageInputs(node, openEscalations)
		plan := exploitStagePlanForText(text, node.LeadKey, updatedRaw, updated, staleDays)
		if plan.Stale {
			count++
		}
	}
	return count
}

func retackleQueueCount() int {
	return retackleQueueCountWithPackageRoot("submissions")
}

func retackleQueueCountWithPackageRoot(packageRoot string) int {
	count := 0
	for _, item := range yieldNextFromChain(yieldNextOptions{StaleDays: 3, PackageRoot: packageRoot}) {
		switch item.Kind {
		case "stale-stage", "chain-upgrade":
			count++
		}
	}
	return count
}

func staleExploitStageInputs(node chainNode, openEscalations []learning.Escalation) (string, string, time.Time) {
	updatedRaw := node.UpdatedAt
	updated, _ := time.Parse(time.RFC3339, node.UpdatedAt)
	parts := []string{node.LeadKey, node.Surface, node.Strategy, node.Stage, node.Artifact}
	for _, esc := range openEscalations {
		if !chainNodeMatchesEscalation(node, esc) {
			continue
		}
		parts = append(parts, string(esc.Stage), escalationStageSignal(esc.Stage), esc.Evidence, esc.FAR)
		if esc.LastProgressUnix > 0 {
			updated = time.Unix(esc.LastProgressUnix, 0)
			updatedRaw = updated.UTC().Format(time.RFC3339)
		}
		break
	}
	return strings.Join(parts, " "), updatedRaw, updated
}

func escalationStageSignal(stage learning.Stage) string {
	switch stage {
	case learning.StageRCE:
		return "code execution"
	case learning.StagePC:
		return "pc control"
	case learning.StageFlag:
		return "target flag captured"
	case learning.StageControl:
		return "controlled write"
	default:
		return string(stage)
	}
}

// analystEvidence carries structured, file-derived truth about a package's runtime
// evidence. When Known is set, the Gate-0 term is decided by the artifacts that are
// actually packaged on disk, so report wording can neither fabricate the credit nor
// lose it. This is the CLAUDE.md HARD RULE: gates key off structured signals, never
// substring matching of free-text prose.
type analystEvidence struct {
	Known              bool
	HasRuntimeArtifact bool
}

// analystReviewForText reviews free text that has no package directory behind it
// (yield classes, cues, ad-hoc claims). The Gate-0 term falls back to naming.
func analystReviewForText(text string) analystReview {
	return analystReviewWithEvidence(text, analystEvidence{})
}

// analystReviewForPackage reviews a package using its packaged evidence files as the
// Gate-0 oracle instead of the report prose.
func analystReviewForPackage(dir, text string) analystReview {
	return analystReviewWithEvidence(text, analystEvidence{
		Known:              true,
		HasRuntimeArtifact: packageHasPackagedRuntimeArtifact(dir),
	})
}

// analystRuntimeArtifactExtRe matches a runtime-artifact file extension as an
// extension token. containsAny/containsAtWordStart cannot do this: it requires a
// non-alphanumeric byte before the needle, so ".panic" never matches inside a real
// filename such as "kernel-panic-26A5425a.panic".
var analystRuntimeArtifactExtRe = regexp.MustCompile(`\.(ips|crash|panic|log)\b`)

func analystTextNamesRuntimeArtifact(low string) bool {
	if analystRuntimeArtifactExtRe.MatchString(low) {
		return true
	}
	return containsAny(low, "runtime artifact", "gate-0", "readback", "flag_captured")
}

func analystReviewWithEvidence(text string, ev analystEvidence) analystReview {
	low := strings.ToLower(text)
	var findings []string
	var counter []string
	risk := 0
	add := func(n int, msg string) {
		risk += n
		findings = append(findings, msg)
	}
	ok := func(msg string) { counter = append(counter, msg) }
	if containsAny(low, "edit -", " edit ", "todo", "none yet") {
		add(20, "unfilled placeholder or missing-evidence marker")
	}
	if containsAny(low, "static-only", "static only") {
		add(35, "static-only proof")
	}
	if containsAny(low, "same-process", "self-corruption", "harness process") {
		add(30, "same-process/harness boundary weakness")
	}
	switch {
	case ev.Known && ev.HasRuntimeArtifact:
		ok("packaged Gate-0 runtime artifact file present in the package directory")
	case ev.Known:
		add(25, "no packaged Gate-0 runtime artifact file; report wording naming one does not substitute")
	case analystTextNamesRuntimeArtifact(low):
		ok("runtime artifact or side-effect evidence named")
	default:
		add(25, "no named Gate-0 runtime artifact")
	}
	if containsAny(low, "flag_not_captured", "target flag: not applicable", "target_flag=not_applicable") {
		add(20, "Target Flag negative volunteered in report body")
	}
	if containsAny(low, "sip disabled") && !containsAny(low, "sip enabled", "stock sip-on", "default runtime", "default-runtime", "replay", "recheck", "verify-gate", "verify-vm") && !hasDeniedBaselineProof(low) {
		add(15, "SIP-off proof without SIP-on/default-runtime counterweight")
	}
	// Quality gate (operator directive 2026-07-16): a sandbox/TCC-class finding proven only
	// SIP-off must earn a real SIP-on tart-VM confirmation before triage-ready. A denied baseline
	// proves the boundary is live but does NOT preempt Apple's repeated "SIP-off artifact /
	// by-design" rejection of the tcc/sandbox-data class (13 rejected on the portal). The M2 tart
	// SIP-on VM (appleworm-mem verify-vm -sip-on) exists exactly for this run; here the denied baseline
	// is necessary but not sufficient. Clears once a real SIP-on run stamps csrutil=enabled.
	if hasPrivacyOrSandboxClaim(low) &&
		containsAny(low, "sip disabled", "sip: disabled", "system integrity protection status: disabled", "csrutil status: disabled") &&
		!containsAny(low, "sip enabled", "sip: enabled", "csrutil=enabled", "csrutil status: enabled", "system integrity protection status: enabled", "sip-on verified", "stock sip-on", "sip-on replay") {
		add(35, "sandbox/TCC finding proven only SIP-off; run 'appleworm-mem verify-vm -sip-on' on the tart SIP-on VM (M2) to confirm before triage-ready - denied baseline alone does not clear Apple's SIP-off-artifact rejection for this class")
	}
	if hasPrivacyOrSandboxClaim(low) && !hasDeniedBaselineProof(low) {
		add(20, "privacy/sandbox claim lacks denied baseline")
	} else if hasDeniedBaselineProof(low) {
		ok("denied baseline present")
	}
	if containsAny(low, "jsc shell", "shell-only jsc") {
		add(25, "browser primitive lacks Safari/WebContent victim")
	}
	if containsAny(low, "metadata", "path leak", "history") && !containsAny(low, "protected bytes", "pixels", "credentials", "location", "readback", "tcc.db") {
		add(20, "metadata/path/history impact without higher-value protected data")
	}
	if hasDistinctVictimProof(low) || containsAny(low, "procname") {
		ok("distinct victim proof claimed")
	}
	if containsAny(low, "target flag", "flag_captured") {
		ok("Target Flag path considered")
	}
	if containsAny(low, "beta", "lockdown") {
		ok("bonus matrix considered")
	}
	verdict := "red-team-passable"
	next := "run apple-red-team and package-lint, then human review"
	switch {
	case risk >= 70:
		verdict = "reject-before-triage"
		next = "do not package; fix listed rejection grounds or use as chain component"
	case risk >= 35:
		verdict = "hold-upgrade"
		next = "upgrade evidence/impact, rerun yield-plan score and analyst"
	}
	return analystReview{RiskScore: risk, Verdict: verdict, Findings: findings, CounterCase: counter, NextAction: next}
}

// Default identity of the App Sandbox probe scaffold. Its files are copied into Apple-facing packages,
// so the defaults stay free of internal branding (package-lint packageAppleFacingPoCBrandingIssues).
const (
	defaultSandboxProbeName     = "SandboxProbe"
	defaultSandboxProbeBundleID = "com.example.SandboxProbe"
)

func xcodeHarnessPlanForDir(dir, name, bundle, summary string, write bool) (xcodeHarnessPlan, error) {
	if strings.TrimSpace(name) == "" {
		name = defaultSandboxProbeName
	}
	if strings.TrimSpace(bundle) == "" {
		bundle = defaultSandboxProbeBundleID
	}
	root := filepath.Join(dir, "xcode-poc")
	files := []string{
		filepath.Join(root, "project.yml"),
		filepath.Join(root, "Info.plist"),
		filepath.Join(root, "app_sandbox.entitlements"),
		filepath.Join(root, "Sources", "main.m"),
	}
	plan := xcodeHarnessPlan{
		Dir:          root,
		Name:         name,
		BundleID:     bundle,
		Files:        files,
		BuildCommand: fmt.Sprintf("cd xcode-poc && xcodegen generate && xcodebuild -scheme %s -configuration Release -derivedDataPath /tmp/%sDD build", shellToken(name), shellToken(name)),
		RunCommand:   fmt.Sprintf("/tmp/%sDD/Build/Products/Release/%s.app/Contents/MacOS/%s", shellToken(name), shellToken(name), shellToken(name)),
		EvidencePath: fmt.Sprintf("~/Library/Containers/%s/Data/Documents/appleworm_sandbox_probe_evidence.txt", bundle),
		Written:      write,
	}
	if !write {
		return plan, nil
	}
	if err := os.MkdirAll(filepath.Join(root, "Sources"), 0o755); err != nil {
		return plan, err
	}
	writes := map[string]string{
		filepath.Join(root, "project.yml"):              renderXcodeProjectYML(name, bundle),
		filepath.Join(root, "Info.plist"):               renderInfoPlist(bundle),
		filepath.Join(root, "app_sandbox.entitlements"): renderSandboxEntitlements(),
		filepath.Join(root, "Sources", "main.m"):        renderSandboxMain(name, bundle, summary),
	}
	for path, body := range writes {
		if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
			return plan, err
		}
	}
	return plan, nil
}

func renderXcodeProjectYML(name, bundle string) string {
	return fmt.Sprintf(`name: %s
options:
  deploymentTarget:
    macOS: "14.0"
targets:
  %s:
    type: application
    platform: macOS
    sources:
      - Sources
    settings:
      PRODUCT_BUNDLE_IDENTIFIER: %s
      INFOPLIST_FILE: Info.plist
      CODE_SIGN_ENTITLEMENTS: app_sandbox.entitlements
      CODE_SIGN_STYLE: Automatic
`, name, name, bundle)
}

func renderInfoPlist(bundle string) string {
	return fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleIdentifier</key>
  <string>%s</string>
  <key>CFBundleName</key>
  <string>Sandbox Probe</string>
  <key>CFBundlePackageType</key>
  <string>APPL</string>
  <key>NSPrincipalClass</key>
  <string>NSApplication</string>
</dict>
</plist>
`, bundle)
}

func renderSandboxEntitlements() string {
	return `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>com.apple.security.app-sandbox</key>
  <true/>
</dict>
</plist>
`
}

func renderSandboxMain(name, bundle, summary string) string {
	if strings.TrimSpace(summary) == "" {
		summary = "App Sandbox reachability harness"
	}
	summary = strings.ReplaceAll(summary, "*/", "* /")
	return fmt.Sprintf(`#import <Cocoa/Cocoa.h>
#import <Foundation/Foundation.h>
#import <sandbox.h>
#include <errno.h>
#include <fcntl.h>
#include <pwd.h>
#include <string.h>
#include <unistd.h>

#ifndef SANDBOX_FILTER_PATH
#define SANDBOX_FILTER_PATH 1
#endif
extern int sandbox_check(pid_t pid, const char *operation, int type, ...);

static NSString *RealHome(void) {
    struct passwd *pw = getpwuid(getuid());
    if (pw && pw->pw_dir) return [NSString stringWithUTF8String:pw->pw_dir];
    return NSHomeDirectory();
}

int main(int argc, const char *argv[]) {
    @autoreleasepool {
        NSMutableString *log = [NSMutableString string];
        [log appendFormat:@"harness=%%@ bundle=%%@\n", @"%s", @"%s"];
        [log appendFormat:@"summary=%%@\n", @"%s"];
        [log appendFormat:@"container_home=%%@\n", NSHomeDirectory()];
        NSString *realHome = RealHome();
        int sb = sandbox_check(getpid(), "file-read-data", SANDBOX_FILTER_PATH, [realHome fileSystemRepresentation]);
        int fd = open([realHome fileSystemRepresentation], O_RDONLY);
        int savedErrno = errno;
        if (fd >= 0) close(fd);
        [log appendFormat:@"real_home=%%@\n", realHome];
        [log appendFormat:@"sandbox_check_file_read_real_home=%%d\n", sb];
        [log appendFormat:@"open_real_home_fd=%%d errno=%%d (%%s)\n", fd, savedErrno, strerror(savedErrno)];
        [log appendString:@"trigger_status=replace this block with the finding trigger; keep denied baseline above and raw side effect below\n"];
        NSArray *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES);
        NSString *docDir = docs.firstObject ?: NSTemporaryDirectory();
        [[NSFileManager defaultManager] createDirectoryAtPath:docDir withIntermediateDirectories:YES attributes:nil error:nil];
        NSString *out = [docDir stringByAppendingPathComponent:@"appleworm_sandbox_probe_evidence.txt"];
        [log writeToFile:out atomically:YES encoding:NSUTF8StringEncoding error:nil];
        printf("evidence=%%s\n", [out fileSystemRepresentation]);
    }
    return 0;
}
`, name, bundle, summary)
}

func printDeviceMigrationPlan(plan deviceMigrationPlan) {
	fmt.Printf("migration lane=%s reward=$%d skill=%s\n", plan.Lane, plan.RewardCeilingUSD, plan.Skill)
	fmt.Printf("target: %s\n", plan.TargetReward)
	for _, p := range plan.DeliveryPaths {
		fmt.Printf("delivery: %s\n", p)
	}
	for _, e := range plan.RequiredEvidence {
		fmt.Printf("evidence: %s\n", e)
	}
	for _, b := range plan.Blockers {
		fmt.Printf("blocker: %s\n", b)
	}
	for _, c := range plan.NextCommands {
		fmt.Printf("next: %s\n", c)
	}
}

func printBonusMatrixJobs(jobs []bonusMatrixJob) {
	for _, job := range jobs {
		fmt.Printf("matrix surface=%s applies=%t bonus=%s\n", job.Surface, job.Applies, job.BonusPotential)
		for _, e := range job.RequiredEvidence {
			fmt.Printf("evidence: %s\n", e)
		}
		fmt.Printf("release: %s\n", strings.Join(job.ReleaseRun, " | "))
		fmt.Printf("beta: %s\n", strings.Join(job.BetaRun, " | "))
		fmt.Printf("lockdown-off: %s\n", strings.Join(job.LockdownOffRun, " | "))
		fmt.Printf("lockdown-on: %s\n", strings.Join(job.LockdownOnRun, " | "))
	}
}

func printExploitStagePlans(rows []exploitStagePlan) {
	if len(rows) == 0 {
		fmt.Println("(no exploit stages)")
		return
	}
	for _, row := range rows {
		if row.LeadKey != "" {
			fmt.Printf("lead=%s ", row.LeadKey)
		}
		fmt.Printf("stage=%s score=%d current=%s target=%s reward=$%d stale=%t\n", row.Stage, row.Score, row.CurrentTier, row.TargetTier, row.RewardCeilingUSD, row.Stale)
		if row.StaleReason != "" {
			fmt.Printf("stale-reason: %s\n", row.StaleReason)
		}
		fmt.Printf("next: %s\n", row.NextStage)
		for _, e := range row.RequiredEvidence {
			fmt.Printf("evidence: %s\n", e)
		}
	}
}

func printAnalystReview(review analystReview) {
	fmt.Printf("analyst-risk=%d verdict=%s\n", review.RiskScore, review.Verdict)
	for _, f := range review.Findings {
		fmt.Printf("finding: %s\n", f)
	}
	for _, c := range review.CounterCase {
		fmt.Printf("counter: %s\n", c)
	}
	fmt.Printf("next: %s\n", review.NextAction)
}

func printXcodeHarnessPlan(plan xcodeHarnessPlan) {
	fmt.Printf("xcode-poc dir=%s written=%t name=%s bundle=%s\n", plan.Dir, plan.Written, plan.Name, plan.BundleID)
	for _, f := range plan.Files {
		fmt.Printf("file: %s\n", f)
	}
	fmt.Printf("build: %s\n", plan.BuildCommand)
	fmt.Printf("run: %s\n", plan.RunCommand)
	fmt.Printf("evidence: %s\n", plan.EvidencePath)
}

func containsAny(text string, needles ...string) bool {
	for _, needle := range needles {
		if containsAtWordStart(text, needle) {
			return true
		}
	}
	return false
}

// containsAtWordStart reports whether needle occurs in text at a word-start
// boundary (not immediately preceded by an ASCII alphanumeric). This kills the
// dominant lossy-substring collision class - a short token matching inside an
// unrelated word ("rce" in "source", "ble" in "possible"/"enabled", "rop" in
// "drop", "sip disabled" in "gossip disabled") - while preserving the suffix/stem
// matching gates rely on ("reject" -> "rejected", "crash" -> "crashed").
func containsAtWordStart(text, needle string) bool {
	if needle == "" {
		return false
	}
	for start := 0; start <= len(text)-len(needle); {
		i := strings.Index(text[start:], needle)
		if i < 0 {
			return false
		}
		pos := start + i
		if pos == 0 || !isASCIIAlphanumeric(text[pos-1]) {
			return true
		}
		start = pos + 1
	}
	return false
}

func isASCIIAlphanumeric(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9')
}

// containsWholeWord reports whether needle occurs in text as a whole word - flanked
// on BOTH sides by a non-alphanumeric boundary (or string edge). Use for short tokens
// that are also PREFIXES of common words ("pac" in "package"/"packet", "jop" in
// "jopling") where the left-boundary containsAtWordStart is not enough.
func containsWholeWord(text, needle string) bool {
	if needle == "" {
		return false
	}
	for start := 0; start <= len(text)-len(needle); {
		i := strings.Index(text[start:], needle)
		if i < 0 {
			return false
		}
		pos := start + i
		leftOK := pos == 0 || !isASCIIAlphanumeric(text[pos-1])
		end := pos + len(needle)
		rightOK := end == len(text) || !isASCIIAlphanumeric(text[end])
		if leftOK && rightOK {
			return true
		}
		start = pos + 1
	}
	return false
}

func proofText(text string) string {
	replacer := strings.NewReplacer("-", " ", "_", " ", "/", " ", ".", " ")
	return replacer.Replace(strings.ToLower(text))
}

func hasDistinctVictimProof(text string) bool {
	n := proofText(text)
	if containsAny(n, "no distinct victim", "lacks distinct victim", "without distinct victim", "not a distinct victim") {
		return false
	}
	return containsAny(n,
		"distinct victim",
		"victim process",
		"distinct root process",
		"distinct root victim",
		"separate root process",
		"none caller",
		"not caller",
		"not harness",
	)
}

func hasDeniedBaselineProof(text string) bool {
	n := proofText(text)
	if containsAny(n, "no denied baseline", "lacks denied baseline", "without denied baseline", "missing denied baseline") {
		return false
	}
	return containsAny(n,
		"denied baseline",
		"baseline denial",
		"direct read denied",
		"direct attach denied",
		"denied direct attach",
		"denied direct read",
		"direct hdiutil attach fails",
		"direct hdiutil attach denied",
		"sandbox denies",
		"operation not permitted",
		"eperm",
		"cannot read",
		"direct read",
	)
}

func hasProtectedSideEffectProof(text string) bool {
	n := proofText(text)
	return hasDeniedBaselineProof(text) ||
		hasSensitiveNetworkConfigLeakProof(n) ||
		containsAny(n, "protected bytes", "readback", "observable side effect", "side effect output", "tcc db mutation")
}

func hasSensitiveNetworkConfigLeakProof(text string) bool {
	if !containsAny(text,
		"vpn configuration",
		"vpn config",
		"network extension configuration",
		"networkextension configuration",
		"nehelper cachemanager",
		"match domains",
		"included routes",
		"internal network topology",
	) {
		return false
	}
	return containsAny(text,
		"no entitlement",
		"no vpn capability",
		"no networkextension capability",
		"without entitlement",
		"public api returns zero",
		"documented networkextension api returns zero",
		"denied",
	)
}

func hasPrivacyOrSandboxClaim(text string) bool {
	n := proofText(text)
	if containsAny(n, "no tcc permission", "no tcc permissions", "without tcc permission", "without tcc permissions") {
		return containsAny(n, "sandbox", "app sandbox")
	}
	return containsAny(n, "sandbox", "app sandbox", "tcc", "photos", "contacts", "location", "camera", "microphone")
}

func hasTCCClaim(text string) bool {
	n := proofText(text)
	if containsAny(n, "no tcc permission", "no tcc permissions", "without tcc permission", "without tcc permissions") {
		return false
	}
	return containsAny(n, "tcc", "photos", "contacts", "camera", "microphone") || hasLocationPrivacyClaim(n)
}

func hasLocationPrivacyClaim(text string) bool {
	return containsAny(text,
		"precise location",
		"corelocation",
		"cllocation",
		"location services",
		"location permission",
		"location data",
		"location readback",
	)
}

func shellToken(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z':
			return r
		case r >= 'A' && r <= 'Z':
			return r
		case r >= '0' && r <= '9':
			return r
		default:
			return '_'
		}
	}, s)
}
