package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"math"
	"os"
	"sort"
	"strings"

	"github.com/hazcod/appleworm/internal/intelligence"
)

const defaultAppleYieldLanesPath = "data/intel/apple_yield_lanes.json"

type appleYieldLanes struct {
	Version   int         `json:"version"`
	UpdatedAt string      `json:"updated_at"`
	Sources   []string    `json:"sources"`
	Lanes     []yieldLane `json:"lanes"`
}

type yieldLane struct {
	ID                 string   `json:"id"`
	Title              string   `json:"title"`
	Scope              string   `json:"scope"`
	RewardIDs          []string `json:"reward_ids"`
	BonusIDs           []string `json:"bonus_ids"`
	RewardCeilingUSD   int      `json:"reward_ceiling_usd"`
	Skill              string   `json:"skill"`
	TargetFlagRequired bool     `json:"target_flag_required"`
	MatchAny           []string `json:"match_any"`
	MatchAll           []string `json:"match_all"`
	RequiredArtifacts  []string `json:"required_artifacts"`
	HarnessSteps       []string `json:"harness_steps"`
	RejectIf           []string `json:"reject_if"`
	NextUpgrade        string   `json:"next_upgrade"`
}

type yieldPlanRow struct {
	LaneID             string   `json:"lane_id"`
	Title              string   `json:"title"`
	Scope              string   `json:"scope"`
	RewardCeilingUSD   int      `json:"reward_ceiling_usd"`
	Skill              string   `json:"skill"`
	TargetFlagRequired bool     `json:"target_flag_required"`
	Score              int      `json:"score"`
	NextUpgrade        string   `json:"next_upgrade"`
	RequiredArtifacts  []string `json:"required_artifacts"`
	HarnessSteps       []string `json:"harness_steps,omitempty"`
	RejectIf           []string `json:"reject_if,omitempty"`
}

type yieldScore struct {
	Score        int      `json:"score"`
	Grade        string   `json:"grade"`
	Verdict      string   `json:"verdict"`
	Ups          []string `json:"ups"`
	Downs        []string `json:"downs"`
	NextUpgrade  string   `json:"next_upgrade"`
	LowCeiling   bool     `json:"low_ceiling"`
	PackageBlock bool     `json:"package_block"`
}

type flagPlan struct {
	Family       string   `json:"family"`
	Applies      bool     `json:"applies"`
	Required     []string `json:"required"`
	Invalid      []string `json:"invalid"`
	NextCommand  string   `json:"next_command"`
	HardWallNote string   `json:"hard_wall_note"`
}

func cmdYieldPlan(args []string) {
	sub := "for"
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		sub = args[0]
		args = args[1:]
	}
	if sub == "execute" {
		cmdYieldExecute(args)
		return
	}
	lanes, err := loadAppleYieldLanes(appleYieldLanesPath())
	if err != nil {
		fmt.Fprintln(os.Stderr, "yield-plan:", err)
		os.Exit(1)
	}
	switch sub {
	case "lanes":
		fs := flag.NewFlagSet("yield-plan lanes", flag.ExitOnError)
		limit := fs.Int("n", 0, "maximum lanes")
		jsonOut := fs.Bool("json", false, "emit JSON")
		_ = fs.Parse(args)
		rows := yieldLaneRows(lanes.Lanes, *limit)
		if *jsonOut {
			emitJSON(rows)
			return
		}
		printYieldPlanRows(rows)
	case "for":
		fs := flag.NewFlagSet("yield-plan for", flag.ExitOnError)
		class := fs.String("class", "", "class/focus text")
		text := fs.String("text", "", "freeform candidate text")
		cueID := fs.String("cue", "", "research-intel cue id")
		limit := fs.Int("n", 5, "maximum lanes")
		jsonOut := fs.Bool("json", false, "emit JSON")
		_ = fs.Parse(args)
		candidateText := yieldCandidateText(*class, *text, *cueID)
		rows := rankYieldLanes(candidateText, lanes.Lanes, *limit)
		if *jsonOut {
			emitJSON(rows)
			return
		}
		printYieldPlanRows(rows)
	case "harness":
		fs := flag.NewFlagSet("yield-plan harness", flag.ExitOnError)
		laneID := fs.String("lane", "", "lane id")
		jsonOut := fs.Bool("json", false, "emit JSON")
		_ = fs.Parse(args)
		lane, ok := findYieldLane(lanes.Lanes, *laneID)
		if !ok {
			fmt.Fprintf(os.Stderr, "yield-plan harness: unknown lane %q\n", *laneID)
			os.Exit(2)
		}
		row := yieldPlanRowFromLane(lane, 100)
		if *jsonOut {
			emitJSON(row)
			return
		}
		printYieldHarness(row)
	case "flags":
		fs := flag.NewFlagSet("yield-plan flags", flag.ExitOnError)
		class := fs.String("class", "", "class/focus text")
		text := fs.String("text", "", "freeform candidate text")
		cueID := fs.String("cue", "", "research-intel cue id")
		jsonOut := fs.Bool("json", false, "emit JSON")
		_ = fs.Parse(args)
		plan := targetFlagPlanForText(yieldCandidateText(*class, *text, *cueID))
		if *jsonOut {
			emitJSON(plan)
			return
		}
		printFlagPlan(plan)
	case "score":
		fs := flag.NewFlagSet("yield-plan score", flag.ExitOnError)
		class := fs.String("class", "", "class/focus text")
		text := fs.String("text", "", "freeform candidate text")
		cueID := fs.String("cue", "", "research-intel cue id")
		jsonOut := fs.Bool("json", false, "emit JSON")
		_ = fs.Parse(args)
		score := scoreYieldCandidate(yieldCandidateText(*class, *text, *cueID))
		if *jsonOut {
			emitJSON(score)
			return
		}
		printYieldScore(score)
	case "migrate":
		cmdYieldMigrate(args)
	case "matrix":
		cmdYieldMatrix(args)
	case "stage":
		cmdYieldStage(args)
	case "analyst":
		cmdYieldAnalyst(args)
	case "xcode":
		cmdYieldXcode(args)
	case "next":
		cmdYieldNext(args)
	default:
		fmt.Fprintln(os.Stderr, "yield-plan: expected lanes|for|harness|flags|score|migrate|matrix|stage|analyst|xcode|next|execute")
		os.Exit(2)
	}
}

func appleYieldLanesPath() string {
	if p := strings.TrimSpace(os.Getenv("APPLEWORM_YIELD_LANES")); p != "" {
		return p
	}
	return defaultAppleYieldLanesPath
}

func loadAppleYieldLanes(path string) (*appleYieldLanes, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var lanes appleYieldLanes
	if err := json.Unmarshal(raw, &lanes); err != nil {
		return nil, fmt.Errorf("parse yield lanes %s: %w", path, err)
	}
	if len(lanes.Lanes) == 0 {
		return nil, fmt.Errorf("yield lanes %s has no lanes", path)
	}
	return &lanes, nil
}

// laneIDHardwareGated reports whether a configured yield lane requires physical
// hardware (paired device or radios) that a headless host cannot provide.
func laneIDHardwareGated(laneID string) bool {
	lanes, err := loadAppleYieldLanes(appleYieldLanesPath())
	if err != nil {
		return false
	}
	for _, lane := range lanes.Lanes {
		if lane.ID == laneID {
			return laneScopeHardwareGated(lane.Scope)
		}
	}
	return false
}

func yieldCandidateText(class, text, cueID string) string {
	parts := []string{class, text}
	if strings.TrimSpace(cueID) != "" {
		if manifest, err := intelligence.LoadResearchIntel(researchIntelManifestPath()); err == nil {
			for _, cue := range manifest.Cues {
				if cue.ID == cueID {
					parts = append(parts, bountyCueText(cue))
					break
				}
			}
		}
	}
	return strings.ToLower(strings.Join(parts, " "))
}

func rankYieldLanes(text string, lanes []yieldLane, limit int) []yieldPlanRow {
	rows := make([]yieldPlanRow, 0, len(lanes))
	for _, lane := range lanes {
		score := yieldLaneMatchScore(text, lane)
		if score <= 0 {
			continue
		}
		rows = append(rows, yieldPlanRowFromLane(lane, score))
	}
	sort.SliceStable(rows, func(i, j int) bool {
		if rows[i].Score != rows[j].Score {
			return rows[i].Score > rows[j].Score
		}
		if rows[i].RewardCeilingUSD != rows[j].RewardCeilingUSD {
			return rows[i].RewardCeilingUSD > rows[j].RewardCeilingUSD
		}
		return rows[i].LaneID < rows[j].LaneID
	})
	if limit > 0 && len(rows) > limit {
		return rows[:limit]
	}
	return rows
}

func yieldLaneRows(lanes []yieldLane, limit int) []yieldPlanRow {
	rows := make([]yieldPlanRow, 0, len(lanes))
	for _, lane := range lanes {
		rows = append(rows, yieldPlanRowFromLane(lane, 0))
	}
	sort.SliceStable(rows, func(i, j int) bool {
		if rows[i].RewardCeilingUSD != rows[j].RewardCeilingUSD {
			return rows[i].RewardCeilingUSD > rows[j].RewardCeilingUSD
		}
		return rows[i].LaneID < rows[j].LaneID
	})
	if limit > 0 && len(rows) > limit {
		return rows[:limit]
	}
	return rows
}

func yieldLaneMatchScore(text string, lane yieldLane) int {
	text = strings.ToLower(text)
	if !yieldLaneSemanticGuard(text, lane) {
		return 0
	}
	score := 0
	if len(lane.MatchAny) > 0 {
		any := false
		for _, term := range lane.MatchAny {
			if bountyTermMatch(text, term) {
				any = true
				score += 2
			}
		}
		if !any {
			return 0
		}
	}
	for _, term := range lane.MatchAll {
		if !bountyTermMatch(text, term) {
			return 0
		}
		score += 4
	}
	score += int(math.Min(float64(lane.RewardCeilingUSD/100000), 10))
	if lane.TargetFlagRequired && strings.Contains(text, "target") {
		score += 2
	}
	return score
}

func yieldLaneSemanticGuard(text string, lane yieldLane) bool {
	switch lane.ID {
	case "target-flag-harness-factory":
		return hasTargetFlagHarnessSemantics(text)
	case "browser-chain-lane":
		return hasBrowserSandboxSemantics(text)
	case "pcc-provisioning-vre-lane":
		return hasPCCProvisioningSemantics(text)
	case "pcc-vre-service-lane":
		return hasPCCServiceSemantics(text)
	case "srd-ios-device-lane":
		return hasSRDDeviceSemantics(text)
	case "hardening-bypass-hunter-lane":
		return hasHardeningBypassSemantics(text)
	default:
		return true
	}
}

func hasHardeningBypassSemantics(text string) bool {
	return strings.Contains(text, "bypass") && containsAny(text,
		"hardening",
		"mitigation bypass",
		"gated-vs-ungated",
		"protection bypass",
		"mie",
		"memory integrity",
		"mte",
		"kalloc_type",
		"cfi",
		"lockdown-mode",
		"entitlement gap",
		"policy bypass",
	)
}

func hasTargetFlagHarnessSemantics(text string) bool {
	return containsAny(text,
		"target-flag-upgrade",
		"target-flag",
		"target flag",
		"flag_captured",
		"flag captured",
		"flag_not_captured",
		"target_flag=captured",
		"target_flag",
		"target flag captured",
		"asb target flag",
		"integrity_flag",
		"tcc.db",
		"tcc database mutation")
}

func hasPCCServiceSemantics(text string) bool {
	return containsAny(text,
		"pcc",
		"private cloud compute",
		"vre",
		"cloudkit",
		"request data",
		"cross-account",
		"apple service logic",
		"services-rce",
		"server-side",
		"icloud server")
}

func hasPCCProvisioningSemantics(text string) bool {
	return containsAny(text, "pcc", "private cloud compute", "vre") &&
		containsAny(text,
			"darwin-init",
			"cryptex",
			"provisioning",
			"archive extraction",
			"path traversal",
			"splunkloggingd",
			"attestation",
			"writable data-volume")
}

func hasSRDDeviceSemantics(text string) bool {
	return containsAny(text,
		"srd",
		"iphone",
		"ipad",
		"ipados",
		"ios ",
		" ios",
		"imessage",
		"blastdoor",
		"rcs",
		"facetime",
		"mobile safari")
}

func yieldPlanRowFromLane(lane yieldLane, score int) yieldPlanRow {
	return yieldPlanRow{
		LaneID:             lane.ID,
		Title:              lane.Title,
		Scope:              lane.Scope,
		RewardCeilingUSD:   lane.RewardCeilingUSD,
		Skill:              lane.Skill,
		TargetFlagRequired: lane.TargetFlagRequired,
		Score:              score,
		NextUpgrade:        lane.NextUpgrade,
		RequiredArtifacts:  lane.RequiredArtifacts,
		HarnessSteps:       lane.HarnessSteps,
		RejectIf:           lane.RejectIf,
	}
}

func findYieldLane(lanes []yieldLane, id string) (yieldLane, bool) {
	id = strings.TrimSpace(id)
	for _, lane := range lanes {
		if lane.ID == id {
			return lane, true
		}
	}
	return yieldLane{}, false
}

func targetFlagPlanForText(text string) flagPlan {
	low := strings.ToLower(text)
	plan := flagPlan{
		Family:  "not-applicable",
		Applies: false,
		Invalid: []string{
			"same-process fake context",
			"commpage value read directly by PoC",
			"synthetic TCC.db mutation",
			"SIP-disabled capture run",
		},
		HardWallNote: "hard_wall:<primitive>; flag=<target>; failed=<conversion step>; alternate=<shaping tried>; root_cause=<why semantics impossible>",
	}
	switch {
	case strings.Contains(low, "kernel") || strings.Contains(low, "task-port") || strings.Contains(low, "iokit") || strings.Contains(low, "xnu"):
		plan.Family = "kernel"
		plan.Applies = true
		plan.Required = []string{"real kernel primitive after boundary crossing", "readback or controlled state change", "kernel Target Flag capture or hard-wall conversion log"}
	case hasUserlandPrivilegeEscalationSemantics(low):
		plan.Family = "commpage-user"
		plan.Applies = true
		plan.Required = []string{"exploit-created privileged userspace execution path", "Commpage user Target Flag capture in crash log/register/FAR/PC from real path", "no in-process commpage read or attacker-loopback flag bytes", "FLAG_NOT_CAPTURED=hard_wall with primitive, target, failed step, alternate shaping, and root cause if semantics impossible"}
	case !hasTCCNonMutationDisposition(low) && (strings.Contains(low, "tcc.db") ||
		strings.Contains(low, "tcc database") ||
		(strings.Contains(low, "privacy database") && containsAny(low, "write", "mutate", "mutation", "modify", "update")) ||
		(strings.Contains(low, "tcc") && containsAny(low, "write", "mutate", "mutation", "modify", "update", "permission-state"))):
		plan.Family = "tcc"
		plan.Applies = true
		plan.Required = []string{"denied pre-state", "real primitive mutates user/system TCC.db", "tccutil/log/readback proving changed permission", "no direct DB edit"}
	case hasBrowserSandboxSemantics(low):
		plan.Family = "browser"
		plan.Applies = true
		plan.Required = []string{"Safari/WebContent victim", "sandbox escape or browser flag primitive", "default runtime proof"}
	case strings.Contains(low, "0-click") || strings.Contains(low, "zero-click") || strings.Contains(low, "remote") || strings.Contains(low, "imessage") || strings.Contains(low, "blastdoor"):
		plan.Family = "remote-userspace"
		plan.Applies = true
		plan.Required = []string{"identifier-addressed delivery", "no user interaction", "distinct victim processing", "flag capture or controlled userspace primitive"}
	}
	if plan.Applies {
		plan.NextCommand = "yield-plan harness -lane target-flag-harness-factory"
	}
	return plan
}

func scoreYieldCandidate(text string) yieldScore {
	low := strings.ToLower(text)
	score := 50
	var ups, downs []string
	add := func(n int, msg string) {
		score += n
		ups = append(ups, msg)
	}
	sub := func(n int, msg string) {
		score -= n
		downs = append(downs, msg)
	}
	if strings.Contains(low, "target-flag") || strings.Contains(low, "flag_captured") {
		add(30, "Target Flag or flag-adjacent artifact")
	}
	if hasDistinctVictimProof(low) {
		add(25, "distinct victim proof")
	}
	if hasProtectedSideEffectProof(low) {
		add(20, "observable protected side effect/readback")
	}
	if strings.Contains(low, "gatekeeper") && strings.Contains(low, "quarantine") {
		add(20, "Gatekeeper complete-bypass shape")
	}
	if strings.Contains(low, "beta") {
		add(10, "beta multiplier candidate")
	}
	if strings.Contains(low, "lockdown") {
		add(15, "Lockdown Mode multiplier candidate")
	}
	if strings.Contains(low, "kernel") || strings.Contains(low, "browser") || strings.Contains(low, "wireless") || strings.Contains(low, "pcc") {
		add(15, "high-ceiling Apple reward family")
	}
	if hasSensitiveNetworkConfigLeakProof(low) {
		add(15, "sensitive NetworkExtension/VPN configuration disclosure")
	}
	if strings.Contains(low, "static-only") || strings.Contains(low, "static only") {
		sub(50, "static-only evidence")
	}
	if strings.Contains(low, "same-process") || strings.Contains(low, "harness process") || strings.Contains(low, "self-corruption") {
		sub(35, "same-process/harness boundary weakness")
	}
	if strings.Contains(low, "crash-only") || strings.Contains(low, "null-far") || strings.Contains(low, "far=0") {
		sub(25, "crash-only or NULL-like crash")
	}
	if yieldScoreMetadataOnlyImpact(low) {
		sub(20, "metadata/path/history-only impact")
	}
	if strings.Contains(low, "macos") && hasTCCClaim(low) && !hasTargetFlagDisposition(low) {
		sub(25, "macOS TCC without Target Flag is low ceiling")
	}
	if yieldScoreNegativeDisposition(low) {
		sub(40, "duplicate/submitted/rejected surface risk")
	}
	if score < 0 {
		score = 0
	}
	if score > 100 {
		score = 100
	}
	grade := "hold"
	verdict := "keep escalating before package"
	switch {
	case score >= 85:
		grade = "package-candidate"
		verdict = "may package after Gate-0 and red-team pass"
	case score >= 65:
		grade = "strong-lead"
		verdict = "continue toward required artifact/flag"
	case score < 40:
		grade = "low-ceiling"
		verdict = "do not package; use only as chain component"
	}
	return yieldScore{
		Score:        score,
		Grade:        grade,
		Verdict:      verdict,
		Ups:          ups,
		Downs:        downs,
		NextUpgrade:  yieldScoreUpgrade(low),
		LowCeiling:   grade == "low-ceiling",
		PackageBlock: score < 85,
	}
}

func yieldScoreUpgrade(low string) string {
	switch {
	case yieldScoreMetadataOnlyImpact(low):
		return "upgrade metadata/path/history to protected bytes, pixels, location, credentials, or TCC.db mutation"
	case strings.Contains(low, "crash"):
		return "prove distinct victim and controlled read/write, then Target Flag or auto-processing delivery"
	case strings.Contains(low, "tcc") && !strings.Contains(low, "target"):
		return "attempt TCC.db mutation/Target Flag or App Sandbox sensitive-data chain"
	case strings.Contains(low, "browser") || strings.Contains(low, "webkit") || strings.Contains(low, "jsc"):
		return "chain WebContent primitive to sandbox escape, then kernel/Target Flag if possible"
	case strings.Contains(low, "gatekeeper"):
		return "prove Safari download, quarantine xattr, standard open, and Gatekeeper decision bypass"
	default:
		return "map to SRD/device, Target Flag, Gatekeeper, wireless, browser, beta/Lockdown, PCC, or sensitive-data chain"
	}
}

func yieldScoreMetadataOnlyImpact(low string) bool {
	if containsAny(low,
		"root code execution",
		"root-code-exec",
		"uid=0",
		"launchdaemon",
		"privilege escalation",
		"local privilege escalation",
		"arbitrary-file-write",
		"arbitrary file write",
	) {
		return false
	}
	return containsAny(low,
		"metadata/path/history",
		"metadata leak",
		"metadata-only",
		"metadata only",
		"path leak",
		"path disclosure",
		"path-only",
		"path only",
		"history leak",
		"history-only",
		"history only",
	)
}

func yieldScoreNegativeDisposition(low string) bool {
	if containsAny(low,
		"duplicate check clear",
		"duplicate check: clear",
		"duplicate - clear",
		"duplicate: clear",
		"not submitted",
		"never submitted",
	) {
		return false
	}
	return containsAny(low,
		"already submitted",
		"submitted already",
		"duplicate of",
		"duplicate/older",
		"duplicate older",
		"known duplicate",
		"rejected by apple",
		"apple rejected",
		"not actionable",
		"do not submit",
	)
}

func hasUserlandPrivilegeEscalationSemantics(low string) bool {
	return containsAny(low,
		"local privilege escalation",
		"privilege escalation",
		"root code execution",
		"root-code-exec",
		"standard user to root",
		"user to root",
		"uid=0",
		"persistent root",
		"launchdaemon",
		"privileged userspace execution",
		"exploit-created privileged execution",
	)
}

func hasTCCNonMutationDisposition(low string) bool {
	if !containsAny(low, "tcc.db", "tcc database", "tcc db", "tcc") {
		return false
	}
	return containsAny(low,
		"no tcc.db mutation",
		"no tcc db mutation",
		"does not modify tcc",
		"does not mutate tcc",
		"not modify tcc",
		"not mutate tcc",
		"tcc.db unmodified",
		"tcc database unmodified",
		"tcc db unmodified",
	)
}

func hasTargetFlagDisposition(low string) bool {
	return containsAny(low,
		"target-flag",
		"target_flag",
		"flag_captured",
		"flag_not_captured",
		"target flag not applicable",
		"target flag: not applicable",
		"target flag is not applicable",
	)
}

func printYieldPlanRows(rows []yieldPlanRow) {
	if len(rows) == 0 {
		fmt.Println("(no yield lanes match)")
		return
	}
	fmt.Println("Yield lanes. Pick the highest reward lane with a plausible runtime artifact path.")
	for _, row := range rows {
		fmt.Printf("lane=%s scope=%q reward=$%d skill=%s target_flag=%t score=%d\n", row.LaneID, row.Scope, row.RewardCeilingUSD, row.Skill, row.TargetFlagRequired, row.Score)
		fmt.Printf("  upgrade: %s\n", row.NextUpgrade)
		if len(row.RequiredArtifacts) > 0 {
			fmt.Printf("  artifact: %s\n", strings.Join(row.RequiredArtifacts, " | "))
		}
	}
}

func printYieldHarness(row yieldPlanRow) {
	fmt.Printf("harness lane=%s skill=%s reward=$%d target_flag=%t\n", row.LaneID, row.Skill, row.RewardCeilingUSD, row.TargetFlagRequired)
	fmt.Printf("upgrade: %s\n", row.NextUpgrade)
	for _, step := range row.HarnessSteps {
		fmt.Printf("step: %s\n", step)
	}
	for _, artifact := range row.RequiredArtifacts {
		fmt.Printf("artifact: %s\n", artifact)
	}
	for _, reject := range row.RejectIf {
		fmt.Printf("reject-if: %s\n", reject)
	}
}

func printFlagPlan(plan flagPlan) {
	fmt.Printf("flag family=%s applies=%t\n", plan.Family, plan.Applies)
	for _, req := range plan.Required {
		fmt.Printf("required: %s\n", req)
	}
	for _, invalid := range plan.Invalid {
		fmt.Printf("invalid: %s\n", invalid)
	}
	if plan.NextCommand != "" {
		fmt.Printf("next: %s\n", plan.NextCommand)
	}
	fmt.Printf("hard-wall: %s\n", plan.HardWallNote)
}

func printYieldScore(score yieldScore) {
	fmt.Printf("yield-score=%d grade=%s verdict=%s package_block=%t\n", score.Score, score.Grade, score.Verdict, score.PackageBlock)
	for _, up := range score.Ups {
		fmt.Printf("up: %s\n", up)
	}
	for _, down := range score.Downs {
		fmt.Printf("down: %s\n", down)
	}
	fmt.Printf("upgrade: %s\n", score.NextUpgrade)
}
