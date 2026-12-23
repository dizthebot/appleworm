// Command appleworm-mem is the thin, shell-callable interface to APPLEWORM's experiential
// memory spine (internal/huntstrategy/learning). It is the RUNTIME-AGNOSTIC way the
// hunting SKILLS remember: read prior learnings before a hunt (recall), and write
// outcomes / crashers / heuristics after each attempt. Deliberately a tiny CLI, not
// a workflow — the intelligence lives in the agent + skills; this only persists what
// paid off so the next run starts smarter instead of from a hardcoded list.
//
// Build: go build -o bin/appleworm-mem ./cmd/appleworm-mem
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/rand"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/hazcod/appleworm/internal/huntstrategy/learning"
	"github.com/hazcod/appleworm/internal/intelligence"
	"github.com/hazcod/appleworm/internal/ips"
)

// ensureToolPath prepends the standard Homebrew + system bin dirs to PATH when missing so tools
// like tart / afl-fuzz / ipsw resolve regardless of the launchd/cron PATH the binary was invoked
// with. Without it, `appleworm-mem doctor` run from a launchd job (e.g. self_audit) whose PATH lacks
// /opt/homebrew/bin reports "tart binary unavailable" and doctor goes red -- a PATH artifact, not
// a real capability gap. The overseer prepends these for its own process; doing it in the binary
// covers EVERY caller (self_audit, cron, manual).
func ensureToolPath() {
	cur := os.Getenv("PATH")
	have := map[string]bool{}
	for _, d := range strings.Split(cur, ":") {
		if d != "" {
			have[d] = true
		}
	}
	var prepend []string
	for _, d := range []string{"/opt/homebrew/bin", "/opt/homebrew/sbin", "/usr/local/bin"} {
		if !have[d] {
			prepend = append(prepend, d)
		}
	}
	if len(prepend) > 0 {
		if cur != "" {
			prepend = append(prepend, cur)
		}
		_ = os.Setenv("PATH", strings.Join(prepend, ":"))
	}
}

func main() {
	ensureToolPath()
	if d := strings.TrimSpace(os.Getenv("APPLEWORM_LEARNING_DIR")); d != "" {
		learning.SetDataRoot(d)
	}
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	releasePressureLock, err := acquireCommandPressureLock(os.Args[1:])
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	defer releasePressureLock()
	switch os.Args[1] {
	case "recall":
		cmdRecall(os.Args[2:])
	case "coverage":
		cmdCoverage(os.Args[2:])
	case "strategy":
		cmdStrategy(os.Args[2:])
	case "pretarget-repair":
		cmdPreTargetRepair(os.Args[2:])
	case "observe":
		cmdObserve(os.Args[2:])
	case "pick":
		cmdPick(os.Args[2:])
	case "promote":
		cmdPromote(os.Args[2:])
	case "seeds":
		cmdSeeds(os.Args[2:])
	case "learn":
		cmdLearn(os.Args[2:])
	case "killed-fp-retract":
		cmdKilledFPRetract(os.Args[2:])
	case "suggest":
		cmdSuggest(os.Args[2:])
	case "hot-targets":
		cmdHotTargets(os.Args[2:])
	case "lead-budget":
		cmdLeadBudget(os.Args[2:])
	case "corpus-hygiene":
		cmdCorpusHygiene(os.Args[2:])
	case "feedback":
		cmdFeedback(os.Args[2:])
	case "verification-evidence":
		cmdVerificationEvidence(os.Args[2:])
	case "subagent-policy":
		cmdSubagentPolicy(os.Args[2:])
	case "skill-usage":
		cmdSkillUsage(os.Args[2:])
	case "hunt-log":
		cmdHuntLog(os.Args[2:])
	case "agentd":
		cmdAgentd(os.Args[2:])
	case "ignored-list":
		cmdIgnoredList(os.Args[2:])
	case "ignored-audit":
		cmdIgnoredAudit(os.Args[2:])
	case "crash-audit":
		cmdCrashAudit(os.Args[2:])
	case "needs-audit":
		cmdNeedsAudit(os.Args[2:])
	case "webkit-leads":
		cmdWebKitLeads(os.Args[2:])
	case "intervene":
		cmdIntervene(os.Args[2:])
	case "effect":
		cmdEffect(os.Args[2:])
	case "verdict":
		cmdVerdict(os.Args[2:])
	case "fuzz-slo":
		cmdFuzzSLO(os.Args[2:])
	case "class-factors":
		cmdClassFactors(os.Args[2:])
	case "workspace":
		cmdWorkspace(os.Args[2:])
	case "lease":
		cmdLease(os.Args[2:])
	case "release":
		cmdRelease(os.Args[2:])
	case "release-worker":
		cmdReleaseWorker(os.Args[2:])
	case "renew-worker":
		cmdRenewWorker(os.Args[2:])
	case "release-prefix":
		cmdReleasePrefix(os.Args[2:])
	case "escalate-link-base-package":
		cmdEscalateLinkBasePackage(os.Args[2:])
	case "escalate-next":
		cmdEscalateNext(os.Args[2:])
	case "escalate-list":
		cmdEscalateList(os.Args[2:])
	case "escalate-backfill":
		cmdEscalateBackfill(os.Args[2:])
	case "escalate-reconcile":
		cmdEscalateReconcile(os.Args[2:])
	case "escalate-reprobe":
		cmdEscalateReprobe(os.Args[2:])
	case "escalate-close":
		cmdEscalateClose(os.Args[2:])
	case "escalate-submit":
		cmdEscalateSubmit(os.Args[2:])
	case "patch-sufficiency":
		cmdPatchSufficiency(os.Args[2:])
	case "falsifier":
		cmdFalsifier(os.Args[2:])
	case "model-agreement":
		cmdModelAgreement(os.Args[2:])
	case "regression-run":
		cmdRegressionRun(os.Args[2:])
	case "symbol-census":
		cmdSymbolCensus(os.Args[2:])
	case "reach-probe":
		cmdReachProbe(os.Args[2:])
	case "sent-artifact":
		cmdSentArtifact(os.Args[2:])
	case "escalate-artifact":
		cmdEscalateArtifact(os.Args[2:])
	case "reconcile-walled-twins":
		cmdReconcileWalledTwins(os.Args[2:])
	case "challenge-list":
		cmdChallengeList(os.Args[2:])
	case "escalate-reopen":
		cmdEscalateReopen(os.Args[2:])
	case "escalate-classify":
		cmdEscalateClassify(os.Args[2:])
	case "wall-audit":
		cmdWallAudit(os.Args[2:])
	case "escalate-impact-tier":
		cmdEscalateImpactTier(os.Args[2:])
	case "escalate-addendum-close":
		cmdEscalateAddendumClose(os.Args[2:])
	case "escalate-impact-change":
		cmdEscalateImpactChange(os.Args[2:])
	case "verify-gate":
		cmdVerifyGate(os.Args[2:])
	case "triage":
		cmdTriage(os.Args[2:])
	case "skill-index":
		cmdSkillIndex(os.Args[2:])
	case "runtime-dirty-filter":
		cmdRuntimeDirtyFilter(os.Args[2:])
	case "checkpoint-merge":
		cmdCheckpointMerge(os.Args[2:])
	case "verify-vm":
		cmdVerifyVM(os.Args[2:])
	case "lab-resources":
		cmdLabResources(os.Args[2:])
	case "doctor":
		cmdDoctor(os.Args[2:])
	case "tart-base-refresh":
		cmdTartBaseRefresh(os.Args[2:])
	case "tart-base-resolve":
		cmdTartBaseResolve(os.Args[2:])
	case "diff":
		cmdDiff(os.Args[2:])
	case "variant-materialize":
		cmdVariantMaterialize(os.Args[2:])
	case "re":
		cmdRE(os.Args[2:])
	case "variant-miss-fix":
		cmdVariantMissFix(os.Args[2:])
	case "variant-full-installer-stage":
		cmdVariantFullInstallerStage(os.Args[2:])
	case "variant-demand-stage":
		cmdVariantDemandStage(os.Args[2:])
	case "variant-ipsw-url":
		cmdVariantIPSWURL(os.Args[2:])
	case "variant-demand-app-bundles":
		cmdVariantDemandAppBundles(os.Args[2:])
	case "tokens":
		cmdTokens(os.Args[2:])
	case "intel":
		cmdIntel(os.Args[2:])
	case "apple-cves":
		cmdAppleCVEs(os.Args[2:])
	case "admission-scan":
		cmdAdmissionScan(os.Args[2:])
	case "admission-watch":
		cmdAdmissionWatch(os.Args[2:])
	case "memunsafe-radar":
		cmdMemunsafeRadar(os.Args[2:])
	case "capability-deputies":
		cmdCapabilityDeputies(os.Args[2:])
	case "pluginhost-pivot":
		cmdPluginHostPivot(os.Args[2:])
	case "research-intel":
		cmdResearchIntel(os.Args[2:])
	case "bounty-rank":
		cmdBountyRank(os.Args[2:])
	case "static-lead":
		cmdStaticLead(os.Args[2:])
	case "yield-plan":
		cmdYieldPlan(os.Args[2:])
	case "overseer":
		cmdOverseer(os.Args[2:])
	case "chain":
		cmdChain(os.Args[2:])
	case "pivot":
		cmdPivot(os.Args[2:])
	case "package-lint":
		cmdPackageLint(os.Args[2:])
	case "package-quarantine-meta":
		cmdPackageQuarantineMeta(os.Args[2:])
	case "quarantine-reconcile":
		cmdQuarantineReconcile(os.Args[2:])
	case "package-quarantine-repair":
		cmdPackageQuarantineRepair(os.Args[2:])
	case "package-status":
		cmdPackageStatus(os.Args[2:])
	case "disk":
		cmdDisk(os.Args[2:])
	case "import":
		cmdImport(os.Args[2:])
	default:
		usage()
		os.Exit(2)
	}
}

// cmdLease claims a lead key so concurrent cycles don't all work the same lead. Prints "ok" (claimed)
// or "busy" (another worker holds it → the caller should pick a different lead).
func cmdLease(args []string) {
	fs := flag.NewFlagSet("lease", flag.ExitOnError)
	key := fs.String("key", "", "lead key to claim (a stable slug for the lead)")
	worker := fs.String("worker", "", "worker id (default: $APPLEWORM_WORKER or pid)")
	ttl := fs.Int64("ttl", 1800, "lease seconds")
	surface := fs.String("surface", "", "candidate surface for same-wall budget check")
	strategy := fs.String("strategy", "", "candidate strategy for same-wall budget check")
	class := fs.String("class", "", "candidate bug class for same-wall budget check")
	method := fs.String("method", "", "candidate attack method for same-wall budget check")
	location := fs.String("location", "", "candidate binary[:function] for same-wall budget check")
	coverageKey := fs.String("coverage-key", "", "exact reachable-parser identity for same-wall budget check")
	_ = fs.String("note", "", "optional generated metadata accepted for compatibility")
	overrideNewMethod := fs.Bool("override-new-method", false, "claim despite budget block because method/input/boundary changed")
	_ = fs.Parse(args)
	if strings.TrimSpace(*key) == "" {
		fmt.Fprintln(os.Stderr, "lease: -key required")
		os.Exit(2)
	}
	candidateSurface := *surface
	candidateStrategy := *strategy
	candidateClass := *class
	candidateMethod := *method
	candidateLocation := *location
	candidateCoverageKey := *coverageKey
	explicitLocation := strings.TrimSpace(*location) != ""
	if target, ok := learning.ReachableTargetByKey(*key); ok {
		if strings.TrimSpace(candidateSurface) == "" {
			candidateSurface = target.Boundary
		}
		if strings.TrimSpace(candidateClass) == "" {
			candidateClass = target.Class
		}
		if strings.TrimSpace(candidateMethod) == "" {
			candidateMethod = target.Method
		}
		if strings.TrimSpace(candidateLocation) == "" {
			candidateLocation = target.Parser
		}
		if strings.TrimSpace(candidateCoverageKey) == "" {
			candidateCoverageKey = target.CoverageKey
		}
	}
	dossierLocation := ""
	if *overrideNewMethod && explicitLocation {
		dossierLocation = candidateLocation
	}
	if block, ok := learning.LeadDossierBudgetBlocked(*key, candidateClass, candidateMethod, dossierLocation); ok {
		fmt.Printf("blocked: %s / %s @%s x%d: %s\n", block.Surface, block.Strategy, block.Location, block.Count, block.Reason)
		return
	}
	if !*overrideNewMethod {
		if block, ok := learning.LeadBudgetBlockedForLead(*key, candidateSurface, candidateStrategy, candidateClass, candidateMethod, candidateLocation, candidateCoverageKey); ok {
			fmt.Printf("blocked: %s / %s @%s x%d: %s\n", block.Surface, block.Strategy, block.Location, block.Count, block.Reason)
			return
		}
	}
	w := *worker
	if w == "" {
		w = os.Getenv("APPLEWORM_WORKER")
	}
	if w == "" {
		w = fmt.Sprintf("pid-%d", os.Getpid())
	}
	if reason, overridable, blocked := learning.EscalationLeaseBlock(*key, w, time.Now().Unix()); blocked && !(overridable && *overrideNewMethod) {
		fmt.Printf("blocked: escalation %s: %s; pivot to the scheduled lead (escalate-next / yield-plan next) or clear the typed blocker\n", strings.TrimSpace(*key), reason)
		return
	}
	if learning.LeaseLead(*key, w, *ttl) {
		fmt.Println("ok")
	} else {
		fmt.Println("busy")
	}
}

func cmdRelease(args []string) {
	fs := flag.NewFlagSet("release", flag.ExitOnError)
	key := fs.String("key", "", "lead key to release")
	_ = fs.Parse(args)
	learning.ReleaseLead(*key)
	fmt.Println("released")
}

func cmdWorkspace(args []string) {
	fs := flag.NewFlagSet("workspace", flag.ExitOnError)
	lead := fs.String("lead", "", "stable lead key")
	surface := fs.String("surface", "", "surface")
	strategy := fs.String("strategy", "", "strategy")
	class := fs.String("class", "", "coverage bug-class")
	method := fs.String("method", "", "coverage attack-method")
	location := fs.String("location", "", "coverage location")
	fact := fs.String("fact", "", "durable fact to append to lead manifest")
	source := fs.String("source", "", "fact source path or note")
	related := fs.String("related", "", "comma-separated related/sibling lead keys")
	search := fs.String("search", "", "search lead workspace manifests/facts")
	limit := fs.Int("n", 20, "search result limit")
	closeWorkspace := fs.Bool("close", false, "close workspace and remove temp artifacts")
	reason := fs.String("reason", "", "close reason")
	asJSON := fs.Bool("json", false, "emit JSON")
	_ = fs.Parse(args)
	if strings.TrimSpace(*search) != "" {
		results := learning.SearchLeadWorkspaces(*search, *limit)
		if *asJSON {
			b, _ := json.MarshalIndent(results, "", " ")
			fmt.Println(string(b))
			return
		}
		for _, r := range results {
			fmt.Printf("%s score=%.0f status=%s root=%s\n", r.LeadKey, r.Score, r.Status, r.Root)
			if r.Fact != "" {
				fmt.Printf("  fact: %s\n", r.Fact)
			} else if r.Note != "" {
				fmt.Printf("  note: %s\n", r.Note)
			}
		}
		return
	}
	if strings.TrimSpace(*lead) == "" {
		fmt.Fprintln(os.Stderr, "workspace: -lead required")
		os.Exit(2)
	}
	if *closeWorkspace {
		if err := learning.CloseLeadWorkspace(*lead, *reason); err != nil {
			fmt.Fprintln(os.Stderr, "workspace close:", err)
			os.Exit(1)
		}
		fmt.Println("closed")
		return
	}
	if strings.TrimSpace(*fact) != "" || strings.TrimSpace(*related) != "" {
		if err := learning.AddLeadWorkspaceFact(*lead, *fact, *source, splitCSV(*related)); err != nil {
			fmt.Fprintln(os.Stderr, "workspace fact:", err)
			os.Exit(1)
		}
		fmt.Println("fact-recorded")
		return
	}
	info, err := learning.EnsureLeadWorkspace(learning.AttemptResult{
		Lead: *lead, Surface: *surface, Strategy: *strategy,
		Class: *class, Method: *method, Location: *location,
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, "workspace:", err)
		os.Exit(1)
	}
	if *asJSON {
		b, _ := json.MarshalIndent(info, "", " ")
		fmt.Println(string(b))
		if d, ok := learning.LeadDossierFor(info); ok {
			db, _ := json.MarshalIndent(d, "", " ")
			fmt.Println("DOSSIER (crash->primitive carry-forward — CONTINUE the conversion, do not re-derive; far, shaping_tried, next_mutation, recent):")
			fmt.Println(string(db))
		}
		return
	}
	fmt.Printf("lead=%s\nroot=%s\nrun=%s\nrun_tmp=%s\ntmp=%s\nevidence=%s\nnotes=%s\nmanifest=%s\n",
		info.LeadKey, info.Root, info.RunRoot, info.RunTmpDir, info.TmpDir,
		info.EvidenceDir, info.NotesDir, info.ManifestPath)
}

func liveLoopDoctorEnabled() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("APPLEWORM_DOCTOR_LIVE_LOOPS"))) {
	case "1", "true", "yes", "on":
		return true
	case "0", "false", "no", "off":
		return false
	}
	if len(hunterProcessIDs().pids) > 0 {
		return true
	}
	if len(overseerProcessIDs().pids) > 0 {
		return true
	}
	if doctorLaunchdProbesEnabled() {
		if ok, _ := huntLaunchdRunning(); ok {
			return true
		}
		if ok, _ := launchdRunning("system/com.appleworm.overseer"); ok {
			return true
		}
	}
	return false
}

func localCheckoutDisabled() bool {
	_, err := os.Stat(filepath.Join("data", "APPLEWORM_LOCAL_DISABLED"))
	return err == nil
}

func doctorLaunchdProbesEnabled() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("APPLEWORM_DOCTOR_LAUNCHD_PROBES"))) {
	case "1", "true", "yes", "on":
		return true
	default:
		return false
	}
}

func doctorPSProbesEnabled() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("APPLEWORM_DOCTOR_PS_PROBES"))) {
	case "1", "true", "yes", "on":
		return true
	default:
		return false
	}
}

func deployMaintenanceRestartActive(maxAge time.Duration) (bool, string) {
	if strings.TrimSpace(os.Getenv("APPLEWORM_DOCTOR_DEPLOY_STRICT")) == "1" {
		return false, ""
	}
	marker := filepath.Join("data", "APPLEWORM_MAINTENANCE_RESTART")
	info, err := os.Stat(marker)
	if err != nil {
		return false, ""
	}
	age := time.Since(info.ModTime())
	if age < 0 {
		age = 0
	}
	detail := fmt.Sprintf("deploy maintenance restart marker age=%s", age.Round(time.Second))
	if b, err := os.ReadFile(marker); err == nil {
		if s := strings.TrimSpace(string(b)); s != "" {
			detail += " " + s
		}
	}
	return age <= maxAge, detail
}

func launchdGUIUserID() string {
	for _, key := range []string{"APPLEWORM_DEPLOY_UID", "SUDO_UID"} {
		if v := strings.TrimSpace(os.Getenv(key)); v != "" {
			return v
		}
	}
	return strconv.Itoa(os.Getuid())
}

type procScanResult struct {
	pids        []string
	unavailable bool
	detail      string
}

const doctorProcessScanTimeout = 6 * time.Second

type launchdProcStatus struct {
	label   string
	running bool
	state   string
	pid     string
}

func doctorPSOutput() (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), doctorProcessScanTimeout)
	defer cancel()
	out, err := exec.CommandContext(ctx, "ps", "-axo", "pid=,command=").CombinedOutput()
	if ctx.Err() == context.DeadlineExceeded {
		return string(out), ctx.Err()
	}
	return string(out), err
}

func processIDs(pattern string) procScanResult {
	if !doctorPSProbesEnabled() {
		return pgrepProcessIDs(pattern)
	}
	psOut, psErr := doctorPSOutput()
	if psErr == nil {
		return procScanResult{pids: pidsFromPS(psOut, pattern)}
	}
	psDetail := strings.TrimSpace(psOut)
	if fallback := pgrepProcessIDs(pattern); len(fallback.pids) > 0 || fallback.unavailable {
		if psDetail != "" {
			fallback.detail = strings.TrimSpace(fallback.detail + "; ps: " + psDetail)
		}
		return fallback
	}
	if processProbeUnavailable(psErr, psDetail) {
		return procScanResult{unavailable: true, detail: psDetail}
	}
	return procScanResult{detail: psDetail}
}

func pgrepProcessIDs(pattern string) procScanResult {
	// macOS pgrep hides the caller and all its ancestors unless -a is given; a hunt-child seat's
	// own ancestor is the orchestrator, so runner/ entrypoints need -a. runnerCommandMatches below
	// still rejects ancestor shells whose argv merely contains the pattern text.
	flags := "-fl"
	if strings.HasPrefix(pattern, "runner/") {
		flags = "-afl"
	}
	out, err := runDoctorCommand(doctorProcessScanTimeout, "pgrep", flags, pattern)
	out = strings.TrimSpace(out)
	if err != nil && out == "" {
		if processProbeUnavailable(err, out) {
			return procScanResult{unavailable: true, detail: err.Error()}
		}
		return procScanResult{detail: err.Error()}
	}
	var ids []string
	self := strconv.Itoa(os.Getpid())
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if strings.Contains(line, "lockf") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 || fields[0] == self || !numericString(fields[0]) {
			continue
		}
		if strings.HasPrefix(pattern, "runner/") {
			if !runnerCommandMatches(fields[1:], pattern) {
				continue
			}
		} else if !strings.Contains(strings.Join(fields[1:], " "), pattern) {
			continue
		}
		ids = append(ids, fields[0])
	}
	return procScanResult{pids: ids, detail: "pgrep fallback"}
}

func numericString(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

func processProbeUnavailable(err error, detail string) bool {
	if err == nil {
		return false
	}
	s := strings.ToLower(detail + " " + err.Error())
	for _, needle := range []string{"cannot get process list", "operation not permitted", "sysmond", "sysmon request failed", "service not found", "context deadline exceeded"} {
		if strings.Contains(s, needle) {
			return true
		}
	}
	return false
}

func pidsFromPS(out, pattern string) []string {
	var ids []string
	self := strconv.Itoa(os.Getpid())
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		// `ps -axo pid=,command=` emits one line per process, but an argv carrying an embedded
		// newline (an inline awk/python program, a heredoc) prints continuation lines that this
		// loop would otherwise accept as processes. pgrepProcessIDs already required a numeric
		// first field; pidsFromPS did not, and doctor once banked
		// `live hunter singleton FAIL: 24 pid(s): 91177,NR,pid,parent[pid],line[pid],cmd,...`
		// -- a hard failure whose "pids" were awk tokens. A pid that is not a number is not a pid.
		if len(fields) < 3 || fields[0] == self || !numericString(fields[0]) || !runnerCommandMatches(fields[1:], pattern) {
			continue
		}
		ids = append(ids, fields[0])
	}
	return ids
}

func runnerCommandMatches(argv []string, pattern string) bool {
	if len(argv) < 2 || filepath.Base(argv[0]) != "node" {
		return false
	}
	for _, arg := range argv[1:] {
		arg = strings.Trim(arg, "'\"")
		if arg == pattern || strings.HasSuffix(arg, "/"+pattern) {
			return true
		}
	}
	return false
}

var hunterEntrypointPaths = []string{
	"runner/hunt-orchestrator.mjs",
	"runner/hunt-claude.mjs",
}

func hunterCommandMatches(argv []string) bool {
	for _, pattern := range hunterEntrypointPaths {
		if runnerCommandMatches(argv, pattern) {
			return true
		}
	}
	return false
}

func hunterProcessIDs() procScanResult {
	var result procScanResult
	allUnavailable := true
	seen := make(map[string]bool)
	var details []string
	for _, pattern := range hunterEntrypointPaths {
		scan := processIDs(pattern)
		allUnavailable = allUnavailable && scan.unavailable
		if scan.detail != "" {
			details = append(details, scan.detail)
		}
		for _, pid := range scan.pids {
			if !seen[pid] {
				seen[pid] = true
				result.pids = append(result.pids, pid)
			}
		}
	}
	result.unavailable = len(result.pids) == 0 && allUnavailable
	result.detail = strings.Join(details, "; ")
	return result
}

// hunterWorkerPIDs returns PIDs for active hunter backend worker processes (Claude, Codex, K3).
// The orchestrator (hunt-orchestrator.mjs) is tracked by liveSingletonOK/processIDs separately; this
// function intentionally does NOT count helpers as runners so doctor reports a clean singleton
// even when multiple workers are active.
func hunterWorkerPIDs() procScanResult {
	// Match both Homebrew/Codex.app installs and pip/npx-installed codex in ~/.local/bin.
	backendPatterns := []string{"claude -p", "/Codex.app/Contents/Resources/codex", "/bin/codex ", "runner/hunt-k3.mjs", "runner/hunt-codex.mjs"}
	if !doctorPSProbesEnabled() {
		return procScanResult{unavailable: true, detail: "ps probe disabled; set APPLEWORM_DOCTOR_PS_PROBES=1 for backend worker enumeration"}
	}
	psOut, psErr := doctorPSOutput()
	if psErr != nil {
		psDetail := strings.TrimSpace(psOut)
		if processProbeUnavailable(psErr, psDetail) {
			return procScanResult{unavailable: true, detail: psDetail}
		}
		return procScanResult{detail: psDetail}
	}
	var orchestratorIDs []string
	var backendIDs []string
	self := strconv.Itoa(os.Getpid())
	for _, line := range strings.Split(psOut, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 || fields[0] == self {
			continue
		}
		cmd := strings.Join(fields[1:], " ")
		if hunterCommandMatches(fields[1:]) {
			orchestratorIDs = append(orchestratorIDs, fields[0])
		}
		for _, pat := range backendPatterns {
			if strings.Contains(cmd, pat) {
				backendIDs = append(backendIDs, fields[0])
				break
			}
		}
	}
	return procScanResult{pids: backendIDs, detail: fmt.Sprintf("%d hunter runner pid(s): %s", len(orchestratorIDs), strings.Join(orchestratorIDs, ","))}
}

// wrapperProcessIDs returns PIDs for shell wrapper scripts such as
// scripts/run-overseer.sh. These are the persistent processes; the Node child
// (e.g. runner/overseer.mjs) is ephemeral and spawned inside the wrapper.
func wrapperProcessIDs(pattern string) procScanResult {
	if !doctorPSProbesEnabled() {
		return pgrepProcessIDs(pattern)
	}
	psOut, psErr := doctorPSOutput()
	if psErr == nil {
		return procScanResult{pids: wrapperPidsFromPS(psOut, pattern)}
	}
	psDetail := strings.TrimSpace(psOut)
	if fallback := pgrepProcessIDs(pattern); len(fallback.pids) > 0 || fallback.unavailable {
		if psDetail != "" {
			fallback.detail = strings.TrimSpace(fallback.detail + "; ps: " + psDetail)
		}
		return fallback
	}
	if processProbeUnavailable(psErr, psDetail) {
		return procScanResult{unavailable: true, detail: psDetail}
	}
	return procScanResult{detail: psDetail}
}

func wrapperPidsFromPS(out, pattern string) []string {
	var ids []string
	self := strconv.Itoa(os.Getpid())
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 || fields[0] == self {
			continue
		}
		// The lockf parent also contains the wrapper path; exclude it because
		// the actual wrapper is the zsh child it spawned.
		if filepath.Base(fields[1]) == "lockf" {
			continue
		}
		if wrapperCommandMatches(fields[1:], pattern) {
			ids = append(ids, fields[0])
		}
	}
	return ids
}

func wrapperCommandMatches(argv []string, pattern string) bool {
	if len(argv) < 2 {
		return false
	}
	switch filepath.Base(argv[0]) {
	case "sh", "bash", "zsh":
	default:
		return false
	}
	for _, arg := range argv[1:] {
		arg = strings.Trim(arg, "'\"")
		if arg == pattern || strings.HasSuffix(arg, "/"+pattern) {
			return true
		}
	}
	return false
}

func overseerPidsFromPS(out string) []string {
	// Prefer the actual Node runtime. The wrapper shell is just the parent
	// launcher; counting both makes the singleton check fail whenever the
	// wrapper remains alive while Node is running.
	nodePids := pidsFromPS(out, "runner/overseer.mjs")
	if len(nodePids) > 0 {
		return nodePids
	}
	return wrapperPidsFromPS(out, "scripts/run-overseer.sh")
}

func overseerProcessIDs() procScanResult {
	// pgrep can omit the script argument for an exec'd Node process on macOS.
	// This singleton probe is authoritative, so always use the bounded exact
	// argv scan even when optional backend-worker ps probes are disabled.
	psOut, psErr := doctorPSOutput()
	if psErr == nil {
		return procScanResult{pids: overseerPidsFromPS(psOut)}
	}
	runner := processIDs("runner/overseer.mjs")
	if len(runner.pids) > 0 {
		return runner
	}
	wrapper := wrapperProcessIDs("scripts/run-overseer.sh")
	return procScanResult{
		pids:        wrapper.pids,
		unavailable: runner.unavailable && wrapper.unavailable,
		detail:      joinDetails(strings.TrimSpace(psOut), runner.detail, wrapper.detail),
	}
}

func joinDetails(parts ...string) string {
	var kept []string
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" {
			kept = append(kept, p)
		}
	}
	return strings.Join(kept, "; ")
}

func liveSingletonOK(scan procScanResult, statuses []launchdProcStatus, allowLaunchdOnly ...bool) (bool, string) {
	if !scan.unavailable {
		if len(scan.pids) == 1 {
			return true, fmt.Sprintf("1 pid(s): %s", strings.Join(scan.pids, ","))
		}
		if len(scan.pids) == 0 && len(allowLaunchdOnly) > 0 && allowLaunchdOnly[0] {
			pids, labels, states := runningLaunchdPids(statuses)
			detail := fmt.Sprintf("0 runner pid(s); launchd wrapper pid(s): %s", strings.Join(labels, ","))
			if len(pids) == 1 {
				return true, detail
			}
			if len(states) > 0 {
				detail += "; states: " + strings.Join(states, ", ")
			}
			return false, detail
		}
		return false, fmt.Sprintf("%d pid(s): %s", len(scan.pids), strings.Join(scan.pids, ","))
	}
	pids, labels, states := runningLaunchdPids(statuses)
	detail := fmt.Sprintf("process probe unavailable (%s); launchd pid(s): %s", scan.detail, strings.Join(labels, ","))
	if len(pids) == 1 {
		return true, detail
	}
	if len(states) > 0 {
		detail += "; states: " + strings.Join(states, ", ")
	}
	return false, detail
}

// hunterRespawnGrace bounds how long a DEFINITE zero-runner-pid hunter observation may be
// explained by a launchd respawn window before doctor treats the loop as genuinely dead. The
// com.appleworm.hunt job carries RunAtLoad+KeepAlive with ThrottleInterval=30, so a clean exit is
// self-healing inside roughly a minute; five minutes of a frozen hunt.log with no runner pid is
// not.
const hunterRespawnGrace = 5 * time.Minute

// overseerRespawnGrace mirrors hunterRespawnGrace for com.appleworm.overseer. The overseer launcher
// is also KeepAlive + ThrottleInterval=30 and normally keeps a wrapper pid alive between Node
// passes; a zero-pid observation is acceptable only while launchd is actively respawning a
// recently-writing job.
const overseerRespawnGrace = 5 * time.Minute

// hunterSelfHealingRespawn reports whether a definite zero-runner-pid hunter observation is a
// bounded launchd respawn window rather than a dead hunter.
//
// It NEVER turns the singleton check green: liveSingletonOK still returns not-OK, the row still
// prints, and TestLiveSingletonDoesNotAllowLaunchdWrapperByDefault still holds. It only decides
// whether that row is a HARD failure (nothing will bring the hunter back, an operator must act)
// or a soft WARN (launchd owns the job and the loop was writing its log moments ago).
//
// Motivating incident 2026-09-03T13:14:25: com.appleworm.hunt was inside its 30s ThrottleInterval
// respawn gap. ps completed and truthfully saw 0 runner pids, so liveSingletonOK reported
// "0 pid(s):" while silently discarding the launchd statuses it had been handed, doctor exited 1,
// and the pipeline published `self-audit CRIT [runner]: hunt-orchestrator.mjs DEAD` for a hunter that
// was back 24s later as pid 2906. scripts/self_audit.py hardened this exact phantom-DEAD class
// with its tri-state probe_any(); doctor never got the same treatment and had banked 26
// `FAIL: 0 pid(s):` rows under resolution_key `doctor:live hunter singleton`.
//
// The predicate is structured, never prose-matched: scan completion, launchd loaded-state, and a
// measured hunt.log age. An unknown log age stays HARD -- absence of evidence never buys grace.
func hunterSelfHealingRespawn(scan procScanResult, statuses []launchdProcStatus, logAge time.Duration, logAgeKnown bool, grace time.Duration) (bool, string) {
	return launchdSelfHealingRespawn(scan, statuses, "hunt", "hunt.log", logAge, logAgeKnown, grace)
}

func overseerSelfHealingRespawn(scan procScanResult, statuses []launchdProcStatus, logAge time.Duration, logAgeKnown bool, grace time.Duration) (bool, string) {
	return launchdSelfHealingRespawn(scan, statuses, "overseer", "overseer log", logAge, logAgeKnown, grace)
}

func launchdSelfHealingRespawn(scan procScanResult, statuses []launchdProcStatus, jobName, logName string, logAge time.Duration, logAgeKnown bool, grace time.Duration) (bool, string) {
	if scan.unavailable || len(scan.pids) != 0 {
		return false, ""
	}
	subjectName := jobName
	if jobName == "hunt" {
		subjectName = "hunter"
	}
	var loadedState string
	for _, st := range statuses {
		if ok, state := launchdStatusLoaded(st); ok {
			loadedState = strings.TrimSpace(st.label + " " + state)
			break
		}
	}
	if loadedState == "" && statuses == nil && !doctorLaunchdProbesEnabled() {
		return false, fmt.Sprintf("launchd probe disabled in this seat; cannot tell whether a launchd %s job would respawn the %s", jobName, subjectName)
	}
	if loadedState == "" {
		return false, fmt.Sprintf("no launchd %s job is loaded, so nothing will respawn the %s", jobName, subjectName)
	}
	if !logAgeKnown {
		return false, fmt.Sprintf("launchd %s job loaded (%s) but %s age is unknown", jobName, loadedState, logName)
	}
	if logAge < 0 {
		logAge = 0
	}
	if logAge > grace {
		return false, fmt.Sprintf("launchd %s job loaded (%s) but %s has been frozen for %s (> %s respawn grace)", jobName, loadedState, logName, logAge.Round(time.Second), grace)
	}
	return true, fmt.Sprintf("bounded launchd respawn window: %s and %s was written %s ago (<= %s grace)", loadedState, logName, logAge.Round(time.Second), grace)
}

// hunterLogAge measures the newest mtime across the hunter's launchd stdout/stderr sinks. Both
// paths are consulted because the plist writes hunt.log at the repo root while some deploys
// relay into logs/hunt.log.
func hunterLogAge(paths ...string) (time.Duration, bool) {
	return newestFileAge(paths...)
}

func overseerLogAge(paths ...string) (time.Duration, bool) {
	return newestFileAge(paths...)
}

func newestFileAge(paths ...string) (time.Duration, bool) {
	best := time.Duration(0)
	found := false
	for _, path := range paths {
		info, err := os.Stat(path)
		if err != nil || info.IsDir() {
			continue
		}
		age := time.Since(info.ModTime())
		if age < 0 {
			age = 0
		}
		if !found || age < best {
			best = age
			found = true
		}
	}
	return best, found
}

func hunterWorkerHealth(scan procScanResult, hunterOK bool) (bool, string) {
	if scan.unavailable {
		if hunterOK {
			if strings.Contains(scan.detail, "ps probe disabled") {
				return true, "backend worker enumeration skipped: " + scan.detail + "; hunter singleton authoritative"
			}
			return true, "backend worker enumeration unavailable: " + scan.detail + "; hunter singleton authoritative"
		}
		return false, "process probe unavailable"
	}
	workerCount := len(scan.pids)
	detail := fmt.Sprintf("%d backend worker pid(s): %s", workerCount, strings.Join(scan.pids, ","))
	if strings.TrimSpace(scan.detail) != "" {
		detail += "; " + strings.TrimSpace(scan.detail)
	}
	return workerCount >= 1, detail
}

func runningLaunchdPids(statuses []launchdProcStatus) ([]string, []string, []string) {
	var pids []string
	var labels []string
	var states []string
	for _, st := range statuses {
		if st.state != "" {
			states = append(states, st.label+" "+st.state)
		}
		if st.running && st.pid != "" {
			pids = append(pids, st.pid)
			labels = append(labels, st.label+"="+st.pid)
		}
	}
	return pids, labels, states
}

func huntLaunchdStatuses() []launchdProcStatus {
	if !doctorLaunchdProbesEnabled() {
		return nil
	}
	return []launchdProcStatus{
		launchdProc("system/com.appleworm.hunt"),
		launchdProc("gui/" + launchdGUIUserID() + "/com.appleworm.hunt"),
	}
}

func huntLaunchdRunning() (bool, string) {
	if !doctorLaunchdProbesEnabled() {
		return true, "hunt launchd probe disabled; process singleton checks are authoritative"
	}
	var states []string
	for _, st := range huntLaunchdStatuses() {
		if st.running {
			return true, st.state
		}
		if st.state != "" {
			states = append(states, st.label+" "+st.state)
		}
	}
	return false, strings.Join(states, "; ")
}

func launchdRunning(label string) (bool, string) {
	if !doctorLaunchdProbesEnabled() {
		return true, label + " launchd probe disabled; process singleton checks are authoritative"
	}
	st := launchdProc(label)
	return st.running, st.state
}

func launchdLoaded(label string) (bool, string) {
	if !doctorLaunchdProbesEnabled() {
		return true, label + " launchd probe disabled; process singleton checks are authoritative"
	}
	return launchdStatusLoaded(launchdProc(label))
}

func launchdStatusLoaded(st launchdProcStatus) (bool, string) {
	if st.state == "" {
		return false, st.label + " state unknown"
	}
	if strings.Contains(st.state, "not loaded") {
		return false, st.state
	}
	return true, st.state
}

func selfAuditLaunchdLabel() string {
	return "gui/" + launchdGUIUserID() + "/com.appleworm.selfaudit"
}

// selfAuditJobLoaded reports the self-audit job loaded if EITHER its authoritative
// system LaunchDaemon (deploy-m2.sh ensure_single_selfaudit runs UserName=user) or
// the legacy gui/<uid> agent is loaded. The system placement supersedes the gui one,
// so checking only gui/<uid> is a false negative once ensure_single_selfaudit has run.
func selfAuditJobLoaded() (bool, string) {
	sysOK, sysState := launchdLoaded("system/com.appleworm.selfaudit")
	guiOK, guiState := launchdLoaded(selfAuditLaunchdLabel())
	return selfAuditAnyLoaded(sysOK, sysState, guiOK, guiState)
}

// selfAuditAnyLoaded is the pure selection over the two placements (system preferred).
func selfAuditAnyLoaded(sysOK bool, sysState string, guiOK bool, guiState string) (bool, string) {
	if sysOK {
		return true, sysState
	}
	if guiOK {
		return true, guiState
	}
	return false, sysState + "; " + guiState
}

func selfAuditSummaryFresh(summaryPath string, maxAge time.Duration) (bool, string) {
	info, err := os.Stat(summaryPath)
	if err != nil {
		return false, fmt.Sprintf("%s stat failed: %v", summaryPath, err)
	}
	if _, err := readSelfAuditSummaryText(summaryPath); err != nil {
		return false, fmt.Sprintf("%s JSON summary unreadable: %v", summaryPath, err)
	}
	age := time.Since(info.ModTime())
	if age < 0 {
		age = 0
	}
	detail := fmt.Sprintf("mtime=%s age=%s max=%s", info.ModTime().Format(time.RFC3339), age.Round(time.Second), maxAge)
	return age <= maxAge, detail
}

func readSelfAuditSummaryText(path string) (string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	var payload struct {
		SummaryText string `json:"summary_text"`
		Head        string `json:"head"`
		Health      string `json:"health"`
		Findings    []struct {
			Level  string `json:"level"`
			Key    string `json:"key"`
			Detail string `json:"detail"`
		} `json:"findings"`
		Actions []string `json:"actions"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		return "", err
	}
	if text := strings.TrimSpace(payload.SummaryText); text != "" {
		return text, nil
	}
	var lines []string
	if head := strings.TrimSpace(payload.Head); head != "" {
		lines = append(lines, head)
	} else if health := strings.TrimSpace(payload.Health); health != "" {
		lines = append(lines, "HEALTH "+strings.ToUpper(health))
	}
	for _, finding := range payload.Findings {
		level := strings.ToUpper(strings.TrimSpace(finding.Level))
		if level == "" || level == "OK" {
			continue
		}
		key := strings.TrimSpace(finding.Key)
		detail := strings.TrimSpace(finding.Detail)
		if key == "" {
			continue
		}
		lines = append(lines, fmt.Sprintf("%s:%s %s", level, key, detail))
	}
	if len(payload.Actions) > 0 {
		lines = append(lines, "self-audit actions: "+strings.Join(payload.Actions, "; "))
	}
	if len(lines) == 0 {
		return "", fmt.Errorf("missing summary_text/head in JSON summary")
	}
	return strings.Join(lines, "\n"), nil
}

func launchdProc(label string) launchdProcStatus {
	ctx, cancel := context.WithTimeout(context.Background(), doctorProcessScanTimeout)
	defer cancel()
	out, err := exec.CommandContext(ctx, "launchctl", "print", label).Output()
	if ctx.Err() == context.DeadlineExceeded {
		return launchdProcStatus{label: label, state: label + " launchctl probe timeout: " + ctx.Err().Error()}
	}
	if err != nil {
		return launchdProcStatus{label: label, state: label + " not loaded"}
	}
	return parseLaunchdProc(label, string(out))
}

func parseLaunchdProc(label string, out string) launchdProcStatus {
	st := launchdProcStatus{label: label}
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "state =") && st.state == "" {
			st.state = line
			st.running = line == "state = running"
		}
		if strings.HasPrefix(line, "pid =") && st.pid == "" {
			st.pid = strings.TrimSpace(strings.TrimPrefix(line, "pid ="))
		}
	}
	if st.state == "" {
		st.state = label + " state unknown"
	}
	return st
}

const doctorLockHeldExitCode = 75

// cmdDoctor self-checks the memory spine so the self-improve loop (and ops) can verify health before
// trusting a run or after a self-edit. Prints PASS/WARN/FAIL lines; exits non-zero on any FAIL.
const doctorYieldQueueLimit = 80
const doctorPipelineSnapshotMaxAge = 30 * time.Minute
const feedbackIssueLiveDoctorTimeout = 10 * time.Second
const feedbackIssueLivePipelineEnv = "APPLEWORM_FEEDBACK_LIVE_PIPELINE"
const feedbackIssuePipelineMetricsActiveEnv = "APPLEWORM_PIPELINE_METRICS_ACTIVE"
const feedbackIssueLivePipelineTimeoutEnv = "APPLEWORM_FEEDBACK_LIVE_PIPELINE_TIMEOUT_MS"

func doctorYieldNextRows() []yieldNextItem {
	return doctorYieldNextRowsFrom(
		filepath.Join("data", "learning", "pipeline_latest.json"),
		currentGitHead(),
		func(limit int) []yieldNextItem {
			return doctorYieldNextRowsWithPackageRootLimit("submissions", limit)
		},
	)
}

func doctorYieldNextRowsFrom(snapshotPath, gitHead string, liveRows func(limit int) []yieldNextItem) []yieldNextItem {
	if rows, ok := doctorYieldNextRowsFromPipelineSnapshot(snapshotPath, doctorPipelineSnapshotMaxAge, doctorYieldQueueLimit, gitHead); ok {
		// A derived snapshot can be fresh by clock while a queue-authority ledger
		// changes underneath it. Healthy cached fronts are safe to accept, but a
		// cached warning must be confirmed from live inputs before doctor routes a
		// false control-plane repair.
		executableRows := doctorExecutableYieldRows(rows)
		frontHealthy, _ := doctorYieldQueueFrontHealth(executableRows)
		commandHealthy, _ := doctorGeneratedFeedbackCommandHealth(executableRows)
		if frontHealthy && commandHealthy {
			return rows
		}
	}
	return liveRows(doctorYieldQueueLimit)
}

func doctorYieldNextRowsWithPackageRoot(packageRoot string) []yieldNextItem {
	return doctorYieldNextRowsWithPackageRootLimit(packageRoot, doctorYieldQueueLimit)
}

func doctorYieldNextRowsWithPackageRootLimit(packageRoot string, limit int) []yieldNextItem {
	return yieldNextItems(yieldNextOptions{
		Limit:       limit,
		MinReward:   100000,
		StaleDays:   3,
		PackageRoot: packageRoot,
		Autonomous:  true,
	})
}

// doctorExecutableYieldRows applies the same administrative/dependency
// projection as pipeline-metrics topHuntQueueRows. The persisted yield queue is
// intentionally complete, but doctor must not call its administrative head the
// executable hunt front or self-audit will route a false loop-health issue.
func doctorExecutableYieldRows(rows []yieldNextItem) []yieldNextItem {
	projected := make([]yieldNextItem, 0, len(rows))
	for _, row := range rows {
		switch strings.TrimSpace(row.Kind) {
		case "blocker-unlock", "capability-opportunity", "package-blocker":
			continue
		}
		if row.Kind == "variant-needs-diff" && (strings.EqualFold(strings.TrimSpace(row.Status), "missing-version-cache") || strings.EqualFold(strings.TrimSpace(row.StatusSubstatus), "missing-version-cache")) {
			continue
		}
		if yieldNextFrontBlockedStatus(row) {
			continue
		}
		projected = append(projected, row)
	}
	return projected
}

func doctorContextualScoutRow(row yieldNextItem) bool {
	return strings.EqualFold(strings.TrimSpace(row.Kind), "zero-click-scout") &&
		strings.EqualFold(strings.TrimSpace(row.Status), "contextual-scout")
}

func doctorConcreteActionableYieldRow(row yieldNextItem) bool {
	return doctorRunnableYieldRow(row) && !doctorContextualScoutRow(row)
}

func doctorRunnableYieldRow(row yieldNextItem) bool {
	if !doctorYieldRowHasRunnableInstruction(row) {
		return false
	}
	if yieldNextRunnableFrontCandidate(row) {
		return true
	}
	return !yieldNextFrontBlockedStatus(row) && !yieldNextResourceGateItem(row) && !row.HardwareGated
}

func doctorYieldRowHasRunnableInstruction(row yieldNextItem) bool {
	if strings.TrimSpace(row.NextCommand) != "" {
		return true
	}
	return row.ExecutionIntent != nil && strings.TrimSpace(row.ExecutionIntent.Kind) != ""
}

func doctorFirstConcreteActionableYieldRow(rows []yieldNextItem) (int, yieldNextItem, bool) {
	for idx, row := range rows {
		if doctorConcreteActionableYieldRow(row) {
			return idx, row, true
		}
	}
	return -1, yieldNextItem{}, false
}

func doctorYieldQueueDetail(rows []yieldNextItem) string {
	if len(rows) == 0 {
		return "0 autonomous row(s)"
	}
	first := rows[0]
	detail := fmt.Sprintf("%d autonomous row(s), first=%s", len(rows), first.Kind)
	if status := strings.TrimSpace(first.Status); status != "" {
		detail += " status=" + status
	}
	if idx, actionable, ok := doctorFirstConcreteActionableYieldRow(rows); ok && idx > 0 {
		detail += fmt.Sprintf(" front_actionable_rank=%d kind=%s lead=%s", idx+1, actionable.Kind, actionable.LeadKey)
	}
	return detail
}

func doctorYieldQueueFrontHealth(rows []yieldNextItem) (bool, string) {
	if len(rows) == 0 {
		return false, "0 autonomous row(s)"
	}
	first := rows[0]
	if doctorRunnableYieldRow(first) {
		return true, doctorYieldQueueDetail(rows)
	}
	for idx := 1; idx < len(rows); idx++ {
		if !doctorRunnableYieldRow(rows[idx]) {
			continue
		}
		return false, fmt.Sprintf("%d autonomous row(s), first=%s status=%s hides runnable rank=%d kind=%s lead=%s", len(rows), first.Kind, first.Status, idx+1, rows[idx].Kind, rows[idx].LeadKey)
	}
	return false, fmt.Sprintf("%d autonomous row(s), first=%s status=%s; no runnable row behind and %s fallback missing", len(rows), first.Kind, first.Status, yieldNextQueueRecoveryLeadKey)
}

func doctorBountyYieldHealth(localDisabled bool, queueRows func() []yieldNextItem) (bool, string, bool, string, bool, string) {
	if localDisabled {
		detail := "local disabled checkout; M2 runtime owns bounty-yield queue health"
		return true, detail, true, detail, true, detail
	}
	nextRows := doctorExecutableYieldRows(queueRows())
	nextDetail := doctorYieldQueueDetail(nextRows)
	queueFrontOK, queueFrontDetail := doctorYieldQueueFrontHealth(nextRows)
	// A queue row whose printed command the CLI would reject is a row nobody can act on:
	// the hunter pays a full attempt to learn the producer forgot a required field.
	cmdOK, cmdDetail := doctorGeneratedFeedbackCommandHealth(nextRows)
	return len(nextRows) > 0, nextDetail, queueFrontOK, queueFrontDetail, cmdOK, cmdDetail
}

func currentGitHead() string {
	out, err := exec.Command("git", "rev-parse", "HEAD").Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

func doctorYieldNextRowsFromPipelineSnapshot(path string, maxAge time.Duration, limit int, currentHead string) ([]yieldNextItem, bool) {
	info, err := os.Stat(path)
	if err != nil || info.IsDir() {
		return nil, false
	}
	if maxAge > 0 && time.Since(info.ModTime()) > maxAge {
		return nil, false
	}
	raw, err := os.ReadFile(path)
	if err != nil || len(raw) == 0 {
		return nil, false
	}
	var snapshot struct {
		GeneratedAt string `json:"generated_at"`
		Head        string `json:"head"`
		Metrics     struct {
			YieldQueue        []json.RawMessage `json:"yield_queue"`
			YieldQueueDisplay []json.RawMessage `json:"yield_queue_display"`
			TopHuntQueue      []json.RawMessage `json:"top_hunt_queue"`
		} `json:"metrics"`
	}
	if err := json.Unmarshal(raw, &snapshot); err != nil {
		return nil, false
	}
	// This is a bounded health snapshot, not source authority. Routine
	// autonomous commits can advance HEAD between snapshot generation and
	// doctor without invalidating queue-health evidence. Requiring exact HEAD
	// equality turns those commits into expensive live queue rebuilds that can
	// exceed the self-audit deadline. Freshness, valid JSON, and a non-empty
	// queue remain the admission contract.
	if maxAge > 0 && strings.TrimSpace(snapshot.GeneratedAt) != "" {
		generated, err := time.Parse(time.RFC3339Nano, snapshot.GeneratedAt)
		if err != nil || time.Since(generated) > maxAge {
			return nil, false
		}
	}
	queue := snapshot.Metrics.YieldQueue
	if len(queue) == 0 {
		queue = snapshot.Metrics.YieldQueueDisplay
	}
	rows, ok := doctorDecodeYieldSnapshotRows(queue)
	topRows, topOK := doctorDecodeYieldSnapshotRows(snapshot.Metrics.TopHuntQueue)
	if !ok && !topOK {
		return nil, false
	}
	if topOK {
		if ok {
			rows = doctorPreferYieldRows(topRows, rows)
		} else {
			rows = topRows
		}
	}
	if limit > 0 && len(rows) > limit {
		rows = rows[:limit]
	}
	return rows, true
}

func doctorDecodeYieldSnapshotRows(queue []json.RawMessage) ([]yieldNextItem, bool) {
	if len(queue) == 0 {
		return nil, false
	}
	rows := make([]yieldNextItem, 0, len(queue))
	for _, rawRow := range queue {
		var row yieldNextItem
		if err := json.Unmarshal(rawRow, &row); err != nil {
			return nil, false
		}
		if strings.TrimSpace(row.NextCommand) == "" {
			var pipelineFields struct {
				Next          string `json:"next"`
				NextTruncated bool   `json:"next_truncated"`
			}
			if err := json.Unmarshal(rawRow, &pipelineFields); err != nil {
				return nil, false
			}
			if !pipelineFields.NextTruncated {
				row.NextCommand = pipelineFields.Next
			}
		}
		rows = append(rows, row)
	}
	return rows, true
}

func doctorPreferYieldRows(preferred, rows []yieldNextItem) []yieldNextItem {
	if len(preferred) == 0 {
		return rows
	}
	out := make([]yieldNextItem, 0, len(preferred)+len(rows))
	seen := map[string]bool{}
	add := func(row yieldNextItem) {
		key := doctorYieldHeadKey(row)
		if key == "\x00" {
			out = append(out, row)
			return
		}
		if seen[key] {
			return
		}
		seen[key] = true
		out = append(out, row)
	}
	byKey := map[string]yieldNextItem{}
	for _, row := range rows {
		key := doctorYieldHeadKey(row)
		if key != "\x00" {
			byKey[key] = row
		}
	}
	for _, row := range preferred {
		if raw, ok := byKey[doctorYieldHeadKey(row)]; ok {
			row = doctorRehydrateYieldCommand(row, raw)
		}
		add(row)
	}
	for _, row := range rows {
		add(row)
	}
	return out
}

func doctorRehydrateYieldCommand(row, raw yieldNextItem) yieldNextItem {
	if strings.TrimSpace(raw.NextCommand) == "" {
		return row
	}
	if strings.TrimSpace(row.NextCommand) == "" || len(GeneratedFeedbackActionIssues(row.NextCommand)) > 0 {
		row.NextCommand = raw.NextCommand
	}
	return row
}

func doctorYieldSnapshotMatchesLiveHead(snapshotRows, liveRows []yieldNextItem) bool {
	if len(snapshotRows) == 0 {
		return false
	}
	if len(liveRows) == 0 {
		return true
	}
	return doctorYieldHeadKey(snapshotRows[0]) == doctorYieldHeadKey(liveRows[0])
}

func doctorYieldHeadKey(row yieldNextItem) string {
	return strings.Join([]string{
		strings.TrimSpace(row.Kind),
		strings.TrimSpace(row.LeadKey),
	}, "\x00")
}

// doctorRecallHasContent answers the health question with the smallest durable
// memory read first. Summary builds the complete hunter prompt (verdicts,
// escalations, coverage, corpus, and knowledge) and can take minutes once those
// stores are large; doctor only needs to know whether recall is empty. Preserve
// knowledge-only/bootstrap compatibility through the full-summary fallback, but
// never pay that cost on an established runtime with outcome rows.
func doctorRecallHasContent(
	recentOutcomes func(int) []learning.OutcomeEvent,
	fullSummary func(int) string,
) (bool, string) {
	if len(recentOutcomes(1)) > 0 {
		return true, "recent outcome ledger"
	}
	if strings.TrimSpace(fullSummary(1)) != "" {
		return true, "fallback summary"
	}
	return false, "no outcome or fallback memory content"
}

// acquireDoctorLock returns an open lock file, this process PID, and true if it
// successfully obtained the exclusive doctor lock. If another appleworm-mem doctor is
// already running, it returns the lock file (so the caller can close it), the
// other process PID read from the lock file (or "?"), and false.
//
// A held lock is considered stale if its mtime is older than doctorLockStaleAge
// or if the recorded PID is no longer alive; in that case the stale holder is
// terminated and the lock is claimed. This prevents a single hung doctor run
// from permanently blocking all health checks.
func acquireDoctorLock() (*os.File, string, bool) {
	const doctorLockStaleAge = 5 * time.Minute

	lockPath := filepath.Join("work", ".doctor-lock")
	_ = os.MkdirAll(filepath.Dir(lockPath), 0o755)
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o644)
	if err != nil {
		return nil, "?", false
	}
	tryLock := func() bool {
		return syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) == nil
	}
	if tryLock() {
		_ = f.Truncate(0)
		_, _ = fmt.Fprintf(f, "%d\n", os.Getpid())
		return f, fmt.Sprintf("%d", os.Getpid()), true
	}

	// Lock is held by another process.
	pidBytes := make([]byte, 32)
	n, _ := f.Read(pidBytes)
	otherPID := strings.TrimSpace(string(pidBytes[:n]))
	if otherPID == "" {
		otherPID = "?"
	}

	st, stErr := f.Stat()
	stale := stErr == nil && time.Since(st.ModTime()) > doctorLockStaleAge
	alive := false
	if pid, err := strconv.Atoi(otherPID); err == nil && pid > 0 {
		if p, err := os.FindProcess(pid); err == nil {
			alive = p.Signal(syscall.Signal(0)) == nil
		}
	}

	if stale || !alive {
		if alive {
			if pid, err := strconv.Atoi(otherPID); err == nil {
				_ = syscall.Kill(pid, syscall.SIGTERM)
				time.Sleep(100 * time.Millisecond)
			}
		}
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		_ = f.Truncate(0)
		if tryLock() {
			_, _ = fmt.Fprintf(f, "%d\n", os.Getpid())
			return f, fmt.Sprintf("%d", os.Getpid()), true
		}
	}
	return f, otherPID, false
}

func acquireDoctorLockWithWait(maxWait, interval time.Duration) (*os.File, string, bool) {
	if maxWait <= 0 {
		return acquireDoctorLock()
	}
	if interval <= 0 {
		interval = time.Second
	}
	deadline := time.Now().Add(maxWait)
	lastPID := "?"
	for {
		lockFile, otherPID, locked := acquireDoctorLock()
		if locked {
			return lockFile, otherPID, true
		}
		lastPID = otherPID
		if lockFile != nil {
			_ = lockFile.Close()
		}
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return nil, lastPID, false
		}
		sleepFor := interval
		if remaining < sleepFor {
			sleepFor = remaining
		}
		time.Sleep(sleepFor)
	}
}

func startDoctorLockHeartbeat(lockFile *os.File, interval time.Duration) func() {
	if lockFile == nil || interval <= 0 {
		return func() {}
	}
	touch := func() {
		now := time.Now()
		_ = os.Chtimes(lockFile.Name(), now, now)
	}
	touch()
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				touch()
			case <-stop:
				return
			}
		}
	}()
	return func() {
		close(stop)
		<-done
	}
}

func feedbackReconciledActionDoctorHealth(long, fresh learning.FeedbackStats) (bool, string) {
	longBad := long.Actions >= learning.FeedbackReconciledActionMinActions && long.ReconciledActionRate >= learning.FeedbackReconciledActionWatchThreshold
	freshBad := fresh.Actions >= learning.FeedbackReconciledActionMinActions && fresh.ReconciledActionRate >= learning.FeedbackReconciledActionWatchThreshold
	detail := fmt.Sprintf("historical %d/%d action(s) auto-closed by the stale-action watchdog (%.0f%%); fresh %d/%d (%.0f%%); warn at %.0f%% over >=%d actions when both windows exceed threshold",
		long.ReconciledActions, long.Actions, long.ReconciledActionRate*100,
		fresh.ReconciledActions, fresh.Actions, fresh.ReconciledActionRate*100,
		learning.FeedbackReconciledActionWatchThreshold*100, learning.FeedbackReconciledActionMinActions)
	if longBad && freshBad && len(long.ReconciledActionLeads) > 0 {
		detail += "; leads: " + strings.Join(long.ReconciledActionLeads, ", ")
	}
	return !longBad || !freshBad, detail
}

func doctorWaitLockDuration(args []string) time.Duration {
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	waitLockSec := fs.Int("wait-lock", 0, "wait up to this many seconds for the doctor lock")
	if err := fs.Parse(args); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	if fs.NArg() != 0 {
		fmt.Fprintf(os.Stderr, "doctor: unexpected argument %q\n", fs.Arg(0))
		os.Exit(2)
	}
	if *waitLockSec < 0 {
		fmt.Fprintln(os.Stderr, "doctor: -wait-lock must be non-negative seconds")
		os.Exit(2)
	}
	return time.Duration(*waitLockSec) * time.Second
}

func cmdDoctor(args []string) {
	const (
		doctorOutcomeWindow = 250
		doctorIgnoredWindow = 250
	)
	waitLock := doctorWaitLockDuration(args)
	lockFile, otherPID, locked := acquireDoctorLockWithWait(waitLock, time.Second)
	if lockFile != nil {
		defer lockFile.Close()
	}
	if !locked {
		fmt.Printf("[SKIP] doctor lock held by process %s; skipping overlapping run\n", otherPID)
		os.Exit(doctorLockHeldExitCode)
	}
	stopLockHeartbeat := startDoctorLockHeartbeat(lockFile, 30*time.Second)
	defer stopLockHeartbeat()
	defer syscall.Flock(int(lockFile.Fd()), syscall.LOCK_UN)
	fail := 0
	var lanes []doctorLaneResult
	ck := func(ok bool, hard bool, label, detail string) {
		tag := "PASS"
		if !ok {
			if hard {
				tag = "FAIL"
				fail++
			} else {
				tag = "WARN"
			}
			_, _ = learning.RecordFeedbackIssue(doctorFeedbackIssue(label, detail, tag, hard))
		}
		lanes = append(lanes, doctorLaneResult{Label: label, Status: tag, Detail: detail})
		fmt.Println(doctorLaneLine(tag, label, detail))
	}
	// data dir writable
	dir := filepath.Dir(learning.FindingsFile())
	probe := filepath.Join(dir, ".doctor-probe")
	werr := os.WriteFile(probe, []byte("ok"), 0o644)
	ck(werr == nil, true, "data dir writable", dir)
	_ = os.Remove(probe)
	binaryRevision, binaryModified := doctorRunningBuildState()
	binarySourceRevision := currentGitRevisionForPaths(".", doctorBinarySourcePaths)
	binaryParityOK, binaryParityDetail := doctorBinarySourceParityForRepo(".", binaryRevision, binarySourceRevision, binaryModified)
	ck(binaryParityOK, false, "appleworm-mem binary/source parity", binaryParityDetail)
	// Hard gate: the ON-DISK binary must be exec-usable. Parity above only inspects the RUNNING
	// build, so a 0-byte bin/appleworm-mem (interrupted deploy build) stayed invisible while the
	// launchd-loaded + warm-hunt.log combination made the crash loop look self-healing (2026-10-27:
	// 38 ENOEXEC launches, doctor green). HARD, because nothing downstream can run appleworm-mem.
	binaryOnDiskOK, binaryOnDiskDetail := doctorBinaryOnDiskReady(".")
	ck(binaryOnDiskOK, true, "appleworm-mem on-disk binary exec-usable", binaryOnDiskDetail)
	caseCollisionOK, caseCollisionDetail := trackedPathCaseCollisionHealth()
	ck(caseCollisionOK, true, "tracked path case collisions", caseCollisionDetail)
	// Recall non-empty. The full Summary is a prompt-generation operation, not a
	// bounded health probe; prefer one recent outcome and only fall back for a
	// knowledge-only/bootstrap store.
	recallOK, recallDetail := doctorRecallHasContent(learning.RecentOutcomeEvents, learning.Summary)
	ck(recallOK, false, "recall has content", recallDetail)
	// lease store round-trips
	leaseOK := learning.LeaseLead("__doctor__", "doctor", 5)
	learning.ReleaseLead("__doctor__")
	ck(leaseOK, true, "lease store round-trips", "")
	// findings sink readable
	findings := learning.ConfirmedFindings()
	needsAudit := learning.NeedsAuditStatsForFindings(findings)
	nonAuditPackages := learning.NonAuditFindingPackageStatusStats(findings)
	activeConfirmedFindings := nonAuditPackages.ActiveRows
	awaitingAppleOutcome := nonAuditPackages.AwaitingAppleOutcomeRows
	ck(true, false, "finding candidate rows", fmt.Sprintf("%d raw row(s); %d needs-audit overlap; %d non-audit row(s); %d active confirmed artifact(s); %d sent package(s) await Apple outcome; non-audit package status=%s", len(findings), needsAudit.MatchedFindingRows, nonAuditPackages.TotalNonAuditRows, activeConfirmedFindings, awaitingAppleOutcome, nonAuditPackages.StatusSummary(4)))
	ck(true, false, "needs-audit finding backlog", needsAudit.Detail(3, 3))
	// Payout loop: the reward model can only learn from real money once Apple's verdicts are recorded.
	// Warn (human-gated — never blocks a deploy) while confirmed artifacts outpace recorded
	// Apple outcomes for packages that actually reached the "sent" state. Draft/missing/hold
	// packages are package-decision debt, not Apple-outcome debt.
	// Compare against DISTINCT recorded outcomes (one per ticket), not raw ledger rows: the ledger is
	// append-only, so a ticket that advanced pending -> accepted holds two rows but is one outcome.
	recordedVerdicts := learning.DistinctVerdictCount()
	ck(!payoutLoopOpen(awaitingAppleOutcome, recordedVerdicts), false, "payout loop open",
		payoutLoopDetail(awaitingAppleOutcome, recordedVerdicts, len(findings), needsAudit.MatchedFindingRows, activeConfirmedFindings, nonAuditPackages.InactiveRows))
	ck(learning.SuppressTokenCount() > 0, true, "leak suppress denylist", "data/learning/suppress.json")
	ck(learning.SubmittedSurfaceTokenCount() > 0, true, "submitted-surface denylist", learning.SubmittedSurfaceFile())
	// Ledger hygiene: a bare single-token whole-surface needle carrying neither a ticket nor any
	// structured discriminator blocks EVERY future finding on that surface, regardless of leaf,
	// primitive, or CVE — the substring-matching failure mode CLAUDE.md's "Structured signals, not
	// substring matching" rule forbids. One such row (`coresymbolication`) silently refused a
	// proven distinct-victim root-daemon Gate-0 artifact on 2026-09-04 and cost a full hunt cycle
	// to find. WARN, never FAIL: these rows are real standing protection until an operator
	// re-scopes them to the primitive actually submitted, so blocking a deploy on them would be
	// worse than the rot. Surfacing them makes the backlog enumerable BEFORE the next finding is
	// lost instead of one burnt cycle at a time.
	//
	// The backlog is split by whether the ledger itself already carries the answer. A REDUNDANT row
	// is subsumed by a precise ticketed needle for the same surface, so the submitted primitive is
	// already protected and the bare token is mechanically droppable once confirmed against the
	// named ticket. An ORPHAN row has no precise sibling, so re-scoping it needs Apple ticket
	// archaeology and it must NOT be dropped on ledger evidence alone. Reporting one undifferentiated
	// count would hide that the two halves need completely different actions.
	blanketTokens := learning.UnscopedStandingProtectionTokens()
	redundantNames := make([]string, 0, len(blanketTokens))
	orphanNames := make([]string, 0, len(blanketTokens))
	for _, m := range blanketTokens {
		if len(m.SubsumedBy) > 0 {
			redundantNames = append(redundantNames, m.Token+"->"+m.SubsumedBy[0])
			continue
		}
		orphanNames = append(orphanNames, m.Token)
	}
	ck(len(blanketTokens) == 0, false, "submitted-surface tokens scoped",
		fmt.Sprintf("%d unscoped whole-surface token(s) blanket-block their entire surface (no ticket, no structured discriminator); %d REDUNDANT (already subsumed by a precise ticketed row, droppable after ticket confirmation): %v; %d ORPHAN (no precise sibling, needs the Apple ticket, do NOT drop on ledger evidence alone): %v",
			len(blanketTokens), len(redundantNames), limitStrings(redundantNames, 4), len(orphanNames), limitStrings(orphanNames, 6)))
	migratedControlFiles, migrateControlErr := repairOperationalPlaintextControlFiles(filepath.Join("work", "control-state-quarantine"))
	ck(migrateControlErr == nil, true, "structured control migration", fmt.Sprintf("migrated=%v err=%v", limitStrings(migratedControlFiles, 8), migrateControlErr))
	legacyControlFiles := operationalPlaintextControlFiles()
	ck(len(legacyControlFiles) == 0, true, "structured control state", fmt.Sprintf("legacy plaintext control files=%v migrated=%v", limitStrings(legacyControlFiles, 8), limitStrings(migratedControlFiles, 8)))
	findingsHandoff := findingsSlackHandoffChecks(learning.FindingsFile(), learning.FindingsFile()+".slack_cursor", localCheckoutDisabled())
	ck(findingsHandoff.CursorOK, findingsHandoff.CursorHard, "findings Slack handoff cursor", findingsHandoff.CursorDetail)
	ck(findingsHandoff.BacklogOK, findingsHandoff.BacklogHard, "findings Slack handoff backlog", findingsHandoff.BacklogDetail)
	fpOK, fpDetail := falsePositivesLedgerHealth()
	ck(fpOK, false, "false-positive ledger", fpDetail)
	// (manual-check handoff retired 2026-07-05: the PC/flag/PAC "needs conversion" signal is now a
	// HOLD/UPGRADE variant on the single finding action card, not a separate cursor/sweep.)
	ignoredCounter := ignoredSubmissionCounterChecks(learning.IgnoredSubmissionsFile(), learning.IgnoredSubmissionsFile()+".slack_cursor", localCheckoutDisabled())
	ck(ignoredCounter.CursorOK, ignoredCounter.CursorHard, "ignored-submission counter cursor", ignoredCounter.CursorDetail)
	ck(ignoredCounter.BacklogOK, ignoredCounter.BacklogHard, "ignored-submission counter backlog", ignoredCounter.BacklogDetail)
	var researchManifest *intelligence.ResearchIntelManifest
	if manifest, err := intelligence.LoadResearchIntel(researchIntelManifestPath()); err != nil {
		ck(false, true, "research-intel verify", err.Error())
	} else {
		researchManifest = manifest
		issues, ledger := researchIntelVerifyAllIssues(manifest, time.Now().UTC())
		if ledger != nil {
			strictIssues := researchIntelVerifyLedgerCoverageIssues(manifest, ledger)
			ck(len(strictIssues) == 0, false, "research-intel legacy ledger coverage", fmt.Sprintf("%d unledgered public source(s)", len(strictIssues)))
		}
		ck(len(issues) == 0, true, "research-intel verify", fmt.Sprintf("%d issue(s): %v", len(issues), limitStrings(issues, 3)))
	}
	var bountyRewards *appleBountyRewards
	if rewards, err := loadAppleBountyRewards(appleBountyRewardsPath()); err != nil {
		ck(false, true, "bounty reward model", err.Error())
	} else {
		bountyRewards = rewards
		ck(len(rewards.Rewards) > 0, true, "bounty reward model", fmt.Sprintf("%d reward row(s)", len(rewards.Rewards)))
	}
	var yieldLanes *appleYieldLanes
	if lanes, err := loadAppleYieldLanes(appleYieldLanesPath()); err != nil {
		ck(false, true, "yield lane model", err.Error())
	} else {
		yieldLanes = lanes
		ck(len(lanes.Lanes) > 0, true, "yield lane model", fmt.Sprintf("%d lane row(s)", len(lanes.Lanes)))
	}
	if researchManifest != nil && bountyRewards != nil && yieldLanes != nil {
		semanticIssues := yieldRouterSemanticCoverageIssues(yieldLanes, bountyRewards, researchManifest)
		ck(len(semanticIssues) == 0, true, "yield semantic coverage", summarizeIssues(semanticIssues, 4))
	}
	skillReport := skillLint("skills", "runner/hunt-orchestrator.mjs", defaultSkillIndexPath)
	skillDetail := summarizeIssues(skillReport.Issues, 4)
	if len(skillReport.Warnings) > 0 {
		skillDetail += "; warnings: " + summarizeIssues(skillReport.Warnings, 2)
	}
	ck(len(skillReport.Issues) == 0, true, "skill metadata", skillDetail)
	cov := learning.CoverageCellCount()
	tr := learning.RewardTrend(doctorOutcomeWindow)
	ck(cov > 0 || tr.N == 0, false, "coverage ledger", fmt.Sprintf("%d cells over recent %d outcomes", cov, tr.N))
	esc := len(learning.ListEscalations(""))
	ck(esc > 0 || len(findings) == 0, false, "escalation continuity", fmt.Sprintf("%d escalation rows for %d findings", esc, len(findings)))
	staleEsc := learning.StaleOpenEscalationCount()
	ck(staleEsc == 0, false, "stale escalation quarantine", fmt.Sprintf("%d open row(s) lack active finding", staleEsc))
	ovTotal, ovExact := learning.SubmittedOverlapAudit(learning.CurrentHostBuild())
	ck(ovExact == 0, true, "submitted-overlap sent-dups", fmt.Sprintf("%d open escalation(s) overlap a submitted surface; %d exact sent-dup(s) need a patch-sufficiency check (escalate-reconcile submitted-overlap)", ovTotal, ovExact))
	reopenSyms := learning.SymbolCensusReopenSymbols()
	ck(len(reopenSyms) == 0, true, "symbol-census reopen", fmt.Sprintf("%d gate symbol(s) non-const-false -> dead-code lead(s) must re-open: %v", len(reopenSyms), reopenSyms))
	staleStages := staleExploitStageCount(3)
	openEsc := len(learning.ListEscalations("open"))
	retackleRows := staleStages + retackleQueueCount()
	stageOK, stageDetail := exploitStageBacklogHealth(staleStages, retackleRows)
	ck(stageOK, false, "exploit stage upgrade backlog", stageDetail)
	retackleOK, retackleDetail := retackleQueueHealth(openEsc, retackleRows)
	ck(retackleOK, false, "retackle queue split-brain", retackleDetail)
	yieldQueueOK, nextDetail, queueFrontOK, queueFrontDetail, genCmdOK, genCmdDetail := doctorBountyYieldHealth(localCheckoutDisabled(), doctorYieldNextRows)
	ck(yieldQueueOK, false, "bounty-yield next queue", nextDetail)
	ck(queueFrontOK, false, "bounty-yield no-progress front", queueFrontDetail)
	ck(genCmdOK, false, "generated feedback-action commands", genCmdDetail)
	cveLifecycleOK, cveLifecycleDetail := appleCVELifecycleQueueHealth()
	ck(cveLifecycleOK, false, "Apple CVE lifecycle queue", cveLifecycleDetail)
	weak := learning.WeakConfirmedFindingCount()
	ck(true, false, "confirmed-finding weak-proof quarantine", fmt.Sprintf("%d ignored weak flag row(s)", weak))
	memWatch := learning.MemoryWatch(doctorIgnoredWindow)
	ck(memWatch.OK(), false, "memory anomaly watch", memWatch.Detail())
	ignored := learning.ListIgnoredSubmissions(doctorIgnoredWindow)
	ck(true, false, "ignored-submission recent audit", fmt.Sprintf("%d downgraded candidate row(s), window=%d", len(ignored), doctorIgnoredWindow))
	ignoredAudit := learning.AuditIgnoredSubmissions(doctorIgnoredWindow)
	ck(ignoredAudit.Suspicious == 0, false, "ignored-submission suspicious rows", ignoredAudit.Detail(5))
	crashAudit := learning.AuditCrashCorpus(learning.CrashCorpusAuditOptions{Limit: 25})
	ck(crashAudit.Suspicious == 0, false, "crash corpus suspicious signatures", crashAudit.Detail(5))
	regateSurfaced := learning.RegateSurfaced()
	regateDetail := fmt.Sprintf("%d banked crash artifact(s) fail the current gates", len(regateSurfaced))
	for i, r := range regateSurfaced {
		if i == 3 {
			break
		}
		regateDetail += fmt.Sprintf("; %s (%s/%s)", r.Lead, r.Proc, r.Verdict)
	}
	ck(len(regateSurfaced) == 0, false, "crash re-gate: banked artifacts failing current gates", regateDetail+"; review with `appleworm-mem escalate-reconcile regate -dry-run`")
	packageSweep := packageDoctorSweepSubmissions("submissions")
	ck(len(packageSweep.AutoResolved) == 0, false, "package ready QA drift", packageSweep.readyDetail())
	ck(len(packageSweep.ActiveLegacy) == 0, false, "legacy submission package shape", packageSweep.legacyDetail())
	_, _ = learning.ReconcileStaleFeedbackActions(learning.FeedbackReconcileOptions{
		MinAge:       30 * time.Minute,
		WindowLimit:  doctorIgnoredWindow,
		Reason:       "doctor feedback watchdog: action crossed pairing-debt grace without matching observation",
		FailureClass: "transient-infra",
		NextAction:   "retry-later",
	})
	fb := learning.FeedbackStatsFor(doctorIgnoredWindow)
	freshFB := learning.FeedbackStatsFor(feedbackInfraFreshWindow)
	fbOK := fb.Total > 0 && fb.MissingMemoryWrite == 0
	fbDetail := fmt.Sprintf("%d records, %d observations, %d missing id, %d unpaired actions, %d abandoned actions, %d unpaired observations, %d missing memory_write, %d reconciled actions", fb.Total, fb.Observations, fb.MissingID, fb.UnpairedActions, fb.AbandonedActions, fb.UnpairedObservations, fb.MissingMemoryWrite, fb.ReconciledActions)
	ck(fbOK, false, "feedback loop ledger", fbDetail)
	// An observation whose outcome ASSERTS a Gate-0 artifact but whose memory_write banks nothing is
	// a silently lost finding: no findings.jsonl row, no escalate-backfill row, so GATE 0c never
	// runs on it. Caught twice by hand on 2026-07-31 (the root-opendirectoryd predicate lead and the
	// StoreKit/ASOctaneSupportXPCService lead); both counters below already existed and were simply
	// never read, so the loop had no way to see its own loss. Gates on the typed MemoryWriteKind via
	// FeedbackStats, never on report prose.
	unbankedDetail := fmt.Sprintf("%d observation(s) asserting a finding that registered nothing", fb.UnregisteredFindingOutcome)
	if len(fb.UnregisteredFindingLeads) > 0 {
		unbankedDetail += "; rescue with `appleworm-mem observe -lead <lead> -novel -evidence <artifact>` for: " + strings.Join(fb.UnregisteredFindingLeads, ", ")
	}
	ck(fb.UnregisteredFindingOutcome == 0, false, "unbanked asserted findings", unbankedDetail)
	pairingDebt := fb.UnpairedActions + fb.UnpairedObservations
	ck(pairingDebt == 0, false, "feedback pairing debt", fmt.Sprintf("%d unpaired action/observation row(s)", pairingDebt))
	reconciledOK, reconciledDetail := feedbackReconciledActionDoctorHealth(fb, freshFB)
	ck(reconciledOK, false, "feedback stale-action reconciliation", reconciledDetail)
	infraItems := yieldNextFromFeedback()
	infraBlocking := false
	infraKind := ""
	for _, item := range infraItems {
		if item.LeadKey != "feedback-transient-infra" {
			continue
		}
		infraKind = item.Kind
		if item.Kind == "infra-blocker" {
			infraBlocking = true
		}
	}
	freshDominates := freshFB.Observations >= feedbackInfraFreshObservations && freshFB.TransientInfraRate >= feedbackInfraBlockThreshold
	transientOK := fb.Observations < feedbackInfraMinObservations || fb.TransientInfraRate < feedbackInfraWatchThreshold || !freshDominates || infraBlocking
	infraDetail := fmt.Sprintf("historical %d/%d transient-infra (%.0f%%); fresh %d/%d (%.0f%%)", fb.TransientInfra, fb.Observations, fb.TransientInfraRate*100, freshFB.TransientInfra, freshFB.Observations, freshFB.TransientInfraRate*100)
	if infraKind != "" {
		infraDetail += "; routed as yield-plan " + infraKind
	}
	ck(transientOK, false, "feedback transient-infra skew", infraDetail)
	tartOK, tartHard, tartDetail := doctorTartVMHealth()
	if !tartOK && localCheckoutDisabled() {
		tartOK = true
		tartHard = false
		tartDetail = "local Tart VM health skipped because data/APPLEWORM_LOCAL_DISABLED is present; M2 runtime doctor remains authoritative; local detail: " + tartDetail
	}
	ck(tartOK, tartHard, "Tart VM health", tartDetail)
	tartReconOK, tartReconHard, tartReconDetail := doctorTartInventoryReconciliation()
	if !tartReconOK && localCheckoutDisabled() {
		tartReconOK = true
		tartReconHard = false
		tartReconDetail = "local Tart inventory reconciliation skipped because data/APPLEWORM_LOCAL_DISABLED is present; M2 runtime doctor remains authoritative; local detail: " + tartReconDetail
	}
	ck(tartReconOK, tartReconHard, "Tart inventory reconciliation", tartReconDetail)
	tartContainmentOK, tartContainmentHard, tartContainmentDetail := doctorTartContainmentPosture()
	if !tartContainmentOK && localCheckoutDisabled() {
		tartContainmentOK = true
		tartContainmentHard = false
		tartContainmentDetail = "local Tart containment posture skipped because data/APPLEWORM_LOCAL_DISABLED is present; M2 runtime doctor remains authoritative; local detail: " + tartContainmentDetail
	}
	ck(tartContainmentOK, tartContainmentHard, "Tart VM containment posture", tartContainmentDetail)
	hostSIPOK, hostSIPHard, hostSIPDetail := doctorHostSIP()
	if !hostSIPOK && localCheckoutDisabled() {
		hostSIPOK = true
		hostSIPHard = false
		hostSIPDetail = "local bare-metal SIP state skipped because data/APPLEWORM_LOCAL_DISABLED is present; M2 runtime doctor remains authoritative; local detail: " + hostSIPDetail
	}
	ck(hostSIPOK, hostSIPHard, "bare-metal SIP state", hostSIPDetail)
	launchEnvOK, launchEnvHard, launchEnvDetail := doctorVictimLaunchEnv()
	ck(launchEnvOK, launchEnvHard, "victim launch environment", launchEnvDetail)
	pocTargetOK, pocTargetDetail := doctorPoCDeploymentTarget()
	ck(pocTargetOK, false, "PoC toolchain deployment target", pocTargetDetail)
	dirtyOK, dirtyDetail := runtimeGitClean()
	ck(dirtyOK, false, "runtime source dirty", dirtyDetail)
	// disk
	out, _ := exec.Command("bash", "-c", "df -g /System/Volumes/Data 2>/dev/null | awk 'NR==2{print $4}'").Output()
	freeGB, _ := strconv.Atoi(strings.TrimSpace(string(out)))
	ck(freeGB >= 10, freeGB < 5, fmt.Sprintf("disk free %dGB", freeGB), "crit<5 warn<10")
	if liveLoopDoctorEnabled() {
		livenessHard := true
		maintenanceActive, maintenanceDetail := deployMaintenanceRestartActive(15 * time.Minute)
		if maintenanceActive {
			livenessHard = false
		}
		deployDetail := func(detail string) string {
			if maintenanceActive && maintenanceDetail != "" {
				return detail + "; " + maintenanceDetail
			}
			return detail
		}
		hunterScan := hunterProcessIDs()
		hunterStatuses := huntLaunchdStatuses()
		hunterOK, hunterDetail := liveSingletonOK(hunterScan, hunterStatuses)
		hunterHard := livenessHard
		if !hunterOK {
			// A zero-pid hunter is only a HARD failure when nothing will bring it back. Decide
			// that from structured launchd loaded-state plus a measured hunt.log age, and always
			// print the reason so the row is diagnosable instead of a bare "0 pid(s):".
			logAge, logAgeKnown := hunterLogAge("hunt.log", filepath.Join("logs", "hunt.log"))
			selfHealing, respawnDetail := hunterSelfHealingRespawn(hunterScan, hunterStatuses, logAge, logAgeKnown, hunterRespawnGrace)
			if respawnDetail != "" {
				hunterDetail = strings.TrimSpace(hunterDetail) + "; " + respawnDetail
			}
			if selfHealing {
				hunterHard = false
			}
		}
		ck(hunterOK, hunterHard, "live hunter singleton", deployDetail(hunterDetail))
		workerScan := hunterWorkerPIDs()
		workerOK, workerDetail := hunterWorkerHealth(workerScan, hunterOK)
		ck(workerOK, false, "live hunter workers", workerDetail)
		overseerScan := overseerProcessIDs()
		overseerStatuses := []launchdProcStatus{launchdProc("system/com.appleworm.overseer")}
		overseerOK, overseerDetail := liveSingletonOK(overseerScan, overseerStatuses, true)
		overseerHard := livenessHard
		if !overseerOK {
			logAge, logAgeKnown := overseerLogAge(filepath.Join("logs", "overseer.out"), filepath.Join("logs", "overseer.err"))
			selfHealing, respawnDetail := overseerSelfHealingRespawn(overseerScan, overseerStatuses, logAge, logAgeKnown, overseerRespawnGrace)
			if respawnDetail != "" {
				overseerDetail = strings.TrimSpace(overseerDetail) + "; " + respawnDetail
			}
			if selfHealing {
				overseerHard = false
			}
		}
		ck(overseerOK, overseerHard, "live overseer singleton", deployDetail(overseerDetail))
		huntRunning, huntState := huntLaunchdRunning()
		ck(huntRunning, livenessHard, "launchd hunt job running", deployDetail(huntState))
		overseerLoaded, overseerState := launchdLoaded("system/com.appleworm.overseer")
		ck(overseerLoaded, livenessHard, "launchd overseer job loaded", deployDetail(overseerState))
		selfAuditLoaded, selfAuditState := selfAuditJobLoaded()
		ck(selfAuditLoaded, livenessHard, "launchd self-audit job loaded", deployDetail(selfAuditState))
		selfAuditFresh, selfAuditFreshDetail := selfAuditSummaryFresh(filepath.Join("data", "self_audit_summary.json"), 30*time.Minute)
		ck(selfAuditFresh, true, "self-audit summary fresh", selfAuditFreshDetail)
	}
	// Written only here, after every check ran, so the file always holds a complete lane set.
	if err := writeDoctorLaneSnapshot(doctorLaneSnapshotPath(), lanes, time.Now()); err != nil {
		fmt.Fprintf(os.Stderr, "doctor: lane snapshot not written: %v\n", err)
	}
	if fail > 0 {
		fmt.Printf("doctor: %d FAIL\n", fail)
		os.Exit(1)
	}
	fmt.Println("doctor: healthy")
}

// doctorLaneResult is one doctor check outcome. A finished doctor run persists
// every lane so feedback-issue resolution can tell a lane that passed from one
// the self-audit prose mirror never named.
type doctorLaneResult struct {
	Label  string `json:"label"`
	Status string `json:"status"`
	Detail string `json:"detail,omitempty"`
}

type doctorLaneSnapshot struct {
	Version       int                `json:"version"`
	GeneratedUnix int64              `json:"generated_unix"`
	Lanes         []doctorLaneResult `json:"lanes"`
}

func doctorLaneSnapshotPath() string {
	return filepath.Join("data", "learning", "doctor_latest.json")
}

func doctorLaneLine(status, label, detail string) string {
	if detail == "" {
		return fmt.Sprintf("[%s] %s", status, label)
	}
	return fmt.Sprintf("[%s] %s — %s", status, label, detail)
}

func writeDoctorLaneSnapshot(path string, lanes []doctorLaneResult, now time.Time) error {
	body, err := json.MarshalIndent(doctorLaneSnapshot{Version: 1, GeneratedUnix: now.Unix(), Lanes: lanes}, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(path, append(body, '\n'), 0o644)
}

func operationalPlaintextControlFiles() []string {
	checks := []string{
		filepath.Join("data", "submitted_surfaces.txt"),
		filepath.Join("data", "submitted_surfaces_portal_2026_07_10.txt"),
		filepath.Join("data", "focus"),
		filepath.Join("data", "self_audit_summary.txt"),
		filepath.Join("data", "active_methods.txt"),
		filepath.Join("data", "learning", "suppress.txt"),
		filepath.Join("data", "learning", "seen-crashes.txt"),
		filepath.Join("data", "self-tune", "seen-crashes.txt"),
	}
	var found []string
	for _, path := range checks {
		if info, err := os.Stat(path); err == nil && !info.IsDir() {
			found = append(found, path)
		}
	}
	_ = filepath.WalkDir("submissions", func(path string, d os.DirEntry, err error) error {
		if err != nil || d == nil || d.IsDir() {
			return nil
		}
		switch filepath.Base(path) {
		case "PACKAGE_STATUS.txt", "QA_STATUS.txt":
			found = append(found, filepath.ToSlash(path))
		}
		return nil
	})
	return found
}

// repairOperationalPlaintextControlFiles makes the structured-control contract
// self-healing without risking state loss. A legacy file is moved out of the
// operational namespace only after a valid JSON replacement exists. The sole
// legacy format that may still be authoritative, data/focus, is converted first.
// Unbacked or invalid state remains in place so the existing doctor check fails
// closed and names the operator-visible debt.
func repairOperationalPlaintextControlFiles(quarantineRoot string) ([]string, error) {
	legacy := operationalPlaintextControlFiles()
	migrated := make([]string, 0, len(legacy))
	for _, path := range legacy {
		structured := strings.TrimSuffix(path, filepath.Ext(path)) + ".json"
		if filepath.ToSlash(path) == "data/focus" {
			structured = filepath.Join("data", "focus.json")
			if _, err := os.Stat(structured); errors.Is(err, os.ErrNotExist) {
				raw, readErr := os.ReadFile(path)
				if readErr != nil {
					return migrated, fmt.Errorf("read legacy focus %s: %w", path, readErr)
				}
				focus := strings.TrimSpace(string(raw))
				if focus == "" {
					continue
				}
				body, marshalErr := json.MarshalIndent(map[string]any{
					"version":    1,
					"focus":      focus,
					"updated_at": time.Now().UTC().Format(time.RFC3339),
				}, "", "  ")
				if marshalErr != nil {
					return migrated, fmt.Errorf("encode structured focus: %w", marshalErr)
				}
				if writeErr := writeFileAtomic(structured, append(body, '\n'), 0o644); writeErr != nil {
					return migrated, fmt.Errorf("write structured focus %s: %w", structured, writeErr)
				}
			}
		}
		valid, validErr := validStructuredControlFile(structured)
		if validErr != nil {
			return migrated, validErr
		}
		if !valid {
			continue
		}
		if err := quarantineLegacyControlFile(path, quarantineRoot); err != nil {
			return migrated, err
		}
		migrated = append(migrated, filepath.ToSlash(path))
	}
	sort.Strings(migrated)
	return migrated, nil
}

func validStructuredControlFile(path string) (bool, error) {
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("read structured control %s: %w", path, err)
	}
	return json.Valid(raw), nil
}

func writeFileAtomic(path string, body []byte, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".appleworm-control-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(body); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpPath, path)
}

func quarantineLegacyControlFile(path, quarantineRoot string) error {
	destination := filepath.Join(quarantineRoot, filepath.Clean(path))
	if _, err := os.Stat(destination); err == nil {
		destination = fmt.Sprintf("%s.legacy-%d", destination, time.Now().UTC().UnixNano())
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("inspect control quarantine destination %s: %w", destination, err)
	}
	if err := os.MkdirAll(filepath.Dir(destination), 0o755); err != nil {
		return fmt.Errorf("create control quarantine directory: %w", err)
	}
	if err := os.Rename(path, destination); err != nil {
		return fmt.Errorf("quarantine legacy control %s: %w", path, err)
	}
	return nil
}

func doctorFeedbackIssue(label, detail, severity string, hard bool) learning.FeedbackIssue {
	observed := strings.TrimSpace(detail)
	if observed == "" {
		observed = "doctor check failed without extra detail; inspect the named check and rerun appleworm-mem doctor"
	}
	return learning.FeedbackIssue{
		Source:      "doctor",
		Severity:    severity,
		Label:       label,
		Detail:      observed,
		Fingerprint: label,
		Context:     doctorIssueContext(label, observed, hard),
		Reproduce:   doctorIssueReproduce(label),
		Resolver:    doctorIssueResolver(label, hard),
		Verify:      doctorIssueVerify(label, hard),
		Evidence:    doctorIssueEvidence(label),
	}
}

func doctorIssueContext(label, detail string, hard bool) string {
	impact := "WARN means APPLEWORM can keep hunting but the overseer must route a concrete repair before this warning becomes operator-only tribal knowledge."
	if hard {
		impact = "FAIL means APPLEWORM control-plane health is not trustworthy until the structural cause is repaired."
	}
	low := strings.ToLower(label)
	switch {
	case strings.Contains(low, "feedback"):
		return impact + " Feedback defects hide learning-loop failures; inspect the exact feedback rows, repair the producer or stale pairing, and record the repair observation."
	case strings.Contains(low, "ignored-submission"):
		return impact + " Ignored-submission handoff/backlog issues mean downgrade or quarantine context may not reach Slack/overseer; preserve the ledger row and cursor while repairing delivery."
	case strings.Contains(low, "crash corpus"):
		return impact + " Crash-corpus issues mean raw Apple victim crashes may be stuck outside finding/package ledgers; replay IPS evidence deterministically, then record conversion, duplicate, HOLD, or Gate-0 disposition."
	case strings.Contains(low, "submission"), strings.Contains(low, "package"), strings.Contains(low, "yield"), strings.Contains(low, "weak-proof"):
		return impact + " Submission/yield issues must include the affected package or candidate evidence so APPLEWORM can lint, quarantine, upgrade, or explicitly prove non-auto-resolvable."
	case strings.Contains(low, "tart"):
		return impact + " Tart VM drift means SIP-on QA and crash isolation may no longer reflect the runtime target; refresh configured SIP-on/SIP-off bases or lab metadata before trusting new package-ready decisions."
	case strings.Contains(low, "bare-metal sip"):
		return impact + " Bare-metal SIP drift invalidates host-side SIP-on capture claims; use the SIP-on VM lane until OS setup is restored."
	case strings.Contains(low, "disk"):
		return impact + " Disk pressure can stall Tart VMs and hunters; remove APPLEWORM-owned temporary artifacts while preserving configured base VMs, durable evidence, and active work."
	case strings.Contains(low, "hunter"), strings.Contains(low, "overseer"), strings.Contains(low, "launchd"), strings.Contains(low, "runtime source"):
		return impact + " Runtime-loop issues stop autonomous repair; inspect M2 launchd/process/source state and restart only after source and doctor health are verified."
	case strings.Contains(low, "research-intel"):
		return impact + " Research-intel defects make later leads re-hunt stale public information; repair manifest/ledger coverage and verify source provenance."
	default:
		return impact + " Doctor observed " + label + ": " + detail
	}
}

func doctorIssueReproduce(label string) string {
	low := strings.ToLower(label)
	switch {
	case strings.Contains(low, "feedback"):
		return "appleworm-mem feedback summary -n 250 && appleworm-mem feedback issues -n 20 && appleworm-mem doctor"
	case strings.Contains(low, "ignored-submission"):
		return "wc -l data/learning/ignored_submissions.jsonl data/learning/ignored_submissions.jsonl.slack_cursor 2>/dev/null; appleworm-mem doctor"
	case strings.Contains(low, "crash corpus"):
		return "appleworm-mem crash-audit -n 25 -json; appleworm-mem yield-plan next -package-root submissions -n 20 -autonomous; appleworm-mem doctor"
	case strings.Contains(low, "findings"):
		return "wc -l " + learning.FindingsFile() + " " + learning.FindingsFile() + ".slack_cursor 2>/dev/null; appleworm-mem doctor"
	case strings.Contains(low, "submission"), strings.Contains(low, "package"), strings.Contains(low, "yield"), strings.Contains(low, "weak-proof"):
		return "appleworm-mem yield-plan next -package-root submissions -n 10; find submissions -path '*/apple/REPORT.md'; appleworm-mem doctor"
	case strings.Contains(low, "tart"):
		return "appleworm-mem lab-resources -json; tart list; sw_vers -productVersion; sw_vers -buildVersion; appleworm-mem doctor"
	case strings.Contains(low, "bare-metal sip"):
		return "appleworm-mem lab-resources -json; csrutil status; appleworm-mem doctor"
	case strings.Contains(low, "disk"):
		return "df -g /System/Volumes/Data; appleworm-mem disk report -json -root .; appleworm-mem doctor"
	case strings.Contains(low, "hunter"), strings.Contains(low, "overseer"), strings.Contains(low, "launchd"):
		return "launchctl print system/com.appleworm.hunt 2>&1; launchctl print system/com.appleworm.overseer 2>&1; pgrep -fl 'runner/(hunt-(orchestrator|claude)|overseer).mjs'; appleworm-mem doctor"
	case strings.Contains(low, "runtime source"):
		return "git status --porcelain; git diff --stat; appleworm-mem doctor"
	case strings.Contains(low, "research-intel"):
		return "appleworm-mem research-intel summary -json; appleworm-mem doctor"
	default:
		return "appleworm-mem doctor"
	}
}

func doctorIssueResolver(label string, hard bool) string {
	low := strings.ToLower(label)
	switch {
	case strings.Contains(low, "feedback"):
		return "run appleworm-mem feedback issues and feedback summary; repair stale/missing paired feedback without changing vulnerability outcomes, or fix the producer that emits unpaired records"
	case strings.Contains(low, "crash corpus"):
		return "run appleworm-mem crash-audit -json; for each unresolved Apple victim signature inspect IPS verdict, package/submitted ledgers, Gate-0 boundary, then record crash-audit disposition or reopen escalation"
	case strings.Contains(low, "disk"):
		return "run host-reaper/resource audit; remove stale APPLEWORM-owned artifacts/caches while preserving configured Tart bases and durable evidence"
	case strings.Contains(low, "tart"):
		return "refresh or recreate the configured SIP-on/SIP-off Tart bases for the current host build, update config/lab-resources.yaml metadata, verify tart list contains protected bases, then run appleworm-mem verify-vm once per SIP mode"
	case strings.Contains(low, "bare-metal sip"):
		return "enable SIP from Recovery and reboot the runtime host, or keep SIP-dependent claims on verify-vm -sip-on until the host-side csrutil status matches hosts[].expected_sip"
	case strings.Contains(low, "hunter"), strings.Contains(low, "overseer"), strings.Contains(low, "launchd"), strings.Contains(low, "runtime source"):
		return "inspect launchd/process/git state on the M2 runtime; restart or repair the source/deploy path; verify with appleworm-mem doctor"
	case strings.Contains(low, "research-intel"), strings.Contains(low, "bounty"), strings.Contains(low, "yield"):
		return "repair the corresponding config/ledger/data file or refresh job, then rerun appleworm-mem doctor and record an intervention if source changed"
	case strings.Contains(low, "coverage"), strings.Contains(low, "cve"), strings.Contains(low, "escalation"), strings.Contains(low, "retackle"):
		return "inspect the queue/ledger command named by the issue, regenerate or reconcile stale rows, then verify the queue emits actionable next work"
	}
	if hard {
		return "root-cause this hard doctor failure before strategy work; fix, test, deploy, and rerun appleworm-mem doctor"
	}
	return "treat as overseer repair input: reproduce the WARN, fix the producer or route to a concrete queue, then verify with appleworm-mem doctor"
}

func doctorIssueVerify(label string, hard bool) string {
	severity := "WARN"
	if hard {
		severity = "FAIL"
	}
	return fmt.Sprintf("appleworm-mem doctor exits zero or no longer emits [%s] %s; if external state prevents repair, record a feedback observation naming the non-auto-resolvable blocker and evidence", severity, label)
}

func doctorIssueEvidence(label string) string {
	low := strings.ToLower(label)
	switch {
	case strings.Contains(low, "feedback"):
		return "data/learning/feedback.jsonl; appleworm-mem feedback summary -n 250; appleworm-mem feedback issues -n 20"
	case strings.Contains(low, "ignored-submission"):
		return learning.IgnoredSubmissionsFile() + "; " + learning.IgnoredSubmissionsFile() + ".slack_cursor"
	case strings.Contains(low, "crash corpus"):
		return learning.CrashCorpusAuditFile() + "; appleworm-mem crash-audit -json; ~/Library/Logs/DiagnosticReports; work/; submissions/; logs/"
	case strings.Contains(low, "findings"):
		return learning.FindingsFile() + "; " + learning.FindingsFile() + ".slack_cursor"
	case strings.Contains(low, "submission"), strings.Contains(low, "package"), strings.Contains(low, "yield"), strings.Contains(low, "weak-proof"):
		return "submissions/; submissions/quarantine/; data/learning/ignored_submissions.jsonl; package apple/REPORT.md, apple/EVIDENCE_MANIFEST.txt, COMPLETENESS.txt, QUARANTINE_REASON.txt and QUARANTINE_META.json when present"
	case strings.Contains(low, "tart"):
		return "config/lab-resources.yaml; tart list; sw_vers product/build; recent appleworm-mem verify-vm SIP-on/SIP-off outputs"
	case strings.Contains(low, "bare-metal sip"):
		return "config/lab-resources.yaml hosts[].expected_sip; csrutil status"
	case strings.Contains(low, "disk"):
		return "df -g /System/Volumes/Data; appleworm-mem disk report -json -root .; APPLEWORM-owned work/tmp/cache dirs only"
	case strings.Contains(low, "hunter"):
		return "hunt.log; logs/hunt.log; launchctl print system/com.appleworm.hunt; pgrep -fl 'runner/hunt-(orchestrator|claude).mjs'"
	case strings.Contains(low, "overseer"):
		return "logs/overseer.out; logs/overseer.err; launchctl print system/com.appleworm.overseer; pgrep -fl runner/overseer.mjs"
	case strings.Contains(low, "launchd"):
		return "launchctl print system/com.appleworm.hunt; launchctl print system/com.appleworm.overseer; ~/Library/LaunchAgents and /Library/LaunchDaemons APPLEWORM plists"
	case strings.Contains(low, "runtime source"):
		return "git status --porcelain; git diff --stat; current HEAD and M2 runtime checkout"
	case strings.Contains(low, "research-intel"):
		return "data/intel/apple_research_intel.json; data/intel/research_intel_refresh.jsonl; appleworm-mem research-intel summary -json"
	case strings.Contains(low, "coverage"), strings.Contains(low, "cve"), strings.Contains(low, "escalation"), strings.Contains(low, "retackle"):
		return "data/learning/ ledgers for the named queue plus appleworm-mem command named by reproduce"
	default:
		return "appleworm-mem doctor output; inspect the source check named by label"
	}
}

// cmdTriage parses a .ips and prints the §9d verdict as JSON (proc, faulting_fn, far, verdict, ...).
// Used by the crash-watcher to promote only controlled-write candidates and file DoS quietly.
func handoffCursorHealth(ledgerPath, cursorPath string) (ok bool, hard bool, detail string) {
	rows, err := countNonEmptyLines(ledgerPath)
	if os.IsNotExist(err) {
		return true, false, "no ledger"
	}
	if err != nil {
		return false, true, fmt.Sprintf("ledger read failed: %v", err)
	}
	raw, err := os.ReadFile(cursorPath)
	if os.IsNotExist(err) {
		if rows == 0 {
			return true, false, "empty ledger; no cursor"
		}
		return false, false, fmt.Sprintf("missing cursor for %d row(s)", rows)
	}
	if err != nil {
		return false, true, fmt.Sprintf("cursor read failed: %v", err)
	}
	cursor, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil {
		return false, true, fmt.Sprintf("invalid cursor %q", strings.TrimSpace(string(raw)))
	}
	if cursor < 0 || cursor > rows {
		return false, true, fmt.Sprintf("cursor %d outside 0..%d", cursor, rows)
	}
	return true, false, fmt.Sprintf("cursor=%d rows=%d", cursor, rows)
}

func handoffCursorLag(ledgerPath, cursorPath string) int {
	rows, err := countNonEmptyLines(ledgerPath)
	if err != nil || rows == 0 {
		return 0
	}
	raw, err := os.ReadFile(cursorPath)
	if err != nil {
		return rows
	}
	cursor, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil || cursor < 0 {
		return rows
	}
	if cursor > rows {
		return 0
	}
	return rows - cursor
}

type handoffCheckResult struct {
	CursorOK      bool
	CursorHard    bool
	CursorDetail  string
	BacklogOK     bool
	BacklogHard   bool
	BacklogDetail string
}

func findingsSlackHandoffChecks(ledgerPath, cursorPath string, localDisabled bool) handoffCheckResult {
	if localDisabled {
		detail := "local disabled checkout; M2 runtime owns findings Slack handoff"
		return handoffCheckResult{
			CursorOK:      true,
			CursorHard:    false,
			CursorDetail:  detail,
			BacklogOK:     true,
			BacklogHard:   false,
			BacklogDetail: detail,
		}
	}
	cursorOK, cursorHard, cursorDetail := handoffCursorHealth(ledgerPath, cursorPath)
	lag := handoffCursorLag(ledgerPath, cursorPath)
	return handoffCheckResult{
		CursorOK:      cursorOK,
		CursorHard:    cursorHard,
		CursorDetail:  cursorDetail,
		BacklogOK:     lag == 0,
		BacklogHard:   false,
		BacklogDetail: fmt.Sprintf("%d pending row(s)", lag),
	}
}

// ignored_submissions.jsonl is no longer a Slack delivery queue. The hunter
// consumes new rows only to update its next heartbeat's auto-rejected counter,
// so lag is expected between cycle boundaries and is informational. Cursor
// corruption or absence remains a separate doctor warning above.
func ignoredSubmissionCounterChecks(ledgerPath, cursorPath string, localDisabled bool) handoffCheckResult {
	if localDisabled {
		detail := "local disabled checkout; M2 runtime owns ignored-submission counter"
		return handoffCheckResult{
			CursorOK:      true,
			CursorHard:    false,
			CursorDetail:  detail,
			BacklogOK:     true,
			BacklogHard:   false,
			BacklogDetail: detail,
		}
	}
	cursorOK, cursorHard, cursorDetail := handoffCursorHealth(ledgerPath, cursorPath)
	lag := handoffCursorLag(ledgerPath, cursorPath)
	lagOK, lagHard, lagDetail := ignoredSubmissionCounterLagHealth(lag)
	return handoffCheckResult{
		CursorOK:      cursorOK,
		CursorHard:    cursorHard,
		CursorDetail:  cursorDetail,
		BacklogOK:     lagOK,
		BacklogHard:   lagHard,
		BacklogDetail: lagDetail,
	}
}

func ignoredSubmissionCounterLagHealth(lag int) (ok bool, hard bool, detail string) {
	if lag < 0 {
		lag = 0
	}
	return true, false, fmt.Sprintf("%d pending counter row(s)", lag)
}

// falsePositivesLedgerHealth checks that the false-positive ledger is parseable.
// A missing ledger is fine (created on demand); a corrupt ledger is not.
func falsePositivesLedgerHealth() (ok bool, detail string) {
	path := learning.FalsePositivesFile()
	_, err := os.Stat(path)
	if os.IsNotExist(err) {
		return true, "no false-positive ledger yet"
	}
	if err != nil {
		return false, fmt.Sprintf("stat failed: %v", err)
	}
	fps := learning.FalsePositives()
	return true, fmt.Sprintf("%d killed-fp row(s)", len(fps))
}

func runtimeGitClean() (bool, string) {
	// Refresh the index first so racy-git (files whose mtime changed but whose
	// content is byte-identical to HEAD, e.g. self_audit.py re-run every cycle)
	// is not reported as modified. Without this, `git status --porcelain`
	// surfaces a false "runtime source dirty" WARN every self-audit cycle,
	// burning a prompt WARN slot and masking a genuine dirty condition.
	// The refresh is best-effort: ignore its exit status (it returns nonzero
	// merely to signal that some paths needed updating) and let the following
	// status call report the true content-level state.
	_ = exec.Command("git", "update-index", "-q", "--refresh").Run()
	cmd := exec.Command("git", "status", "--porcelain")
	out, err := cmd.Output()
	if err != nil {
		return false, fmt.Sprintf("git status failed: %v", err)
	}
	text := strings.TrimSpace(string(out))
	lines := filteredRuntimeGitStatusLinesAt(".", text)
	if len(lines) == 0 {
		return true, "clean"
	}
	total := len(lines)
	detailLines := lines
	if len(detailLines) > 5 {
		detailLines = detailLines[:5]
		detailLines = append(detailLines, "...")
	}
	return false, fmt.Sprintf("%d dirty/untracked row(s): %s", total, strings.Join(detailLines, "; "))
}

func trackedPathCaseCollisionHealth() (bool, string) {
	out, err := exec.Command("git", "ls-files").Output()
	if err != nil {
		return false, fmt.Sprintf("git ls-files failed: %v", err)
	}
	return trackedPathCaseCollisionHealthFromList(strings.Split(string(out), "\n"))
}

func trackedPathCaseCollisionHealthFromList(paths []string) (bool, string) {
	groups := trackedPathCaseCollisionGroups(paths)
	if len(groups) == 0 {
		return true, "0 case-colliding tracked path group(s)"
	}
	detailGroups := groups
	if len(detailGroups) > 5 {
		detailGroups = detailGroups[:5]
	}
	var parts []string
	for _, group := range detailGroups {
		parts = append(parts, strings.Join(group, " | "))
	}
	if len(groups) > len(detailGroups) {
		parts = append(parts, "...")
	}
	return false, fmt.Sprintf("%d case-colliding tracked path group(s): %s", len(groups), strings.Join(parts, "; "))
}

func trackedPathCaseCollisionGroups(paths []string) [][]string {
	grouped := map[string][]string{}
	seenExact := map[string]map[string]bool{}
	for _, raw := range paths {
		path := strings.TrimPrefix(strings.TrimSpace(raw), "./")
		if path == "" {
			continue
		}
		key := strings.ToLower(path)
		if seenExact[key] == nil {
			seenExact[key] = map[string]bool{}
		}
		if seenExact[key][path] {
			continue
		}
		seenExact[key][path] = true
		grouped[key] = append(grouped[key], path)
	}
	keys := make([]string, 0, len(grouped))
	for key, group := range grouped {
		if len(group) > 1 {
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)
	groups := make([][]string, 0, len(keys))
	for _, key := range keys {
		group := append([]string(nil), grouped[key]...)
		sort.Strings(group)
		groups = append(groups, group)
	}
	return groups
}

func filteredRuntimeGitStatusLines(text string) []string {
	return filteredRuntimeGitStatusLinesAt("", text)
}

// filteredRuntimeGitStatusLinesAt is filteredRuntimeGitStatusLines plus the linked-worktree rule, which has to read the
// worktree pointers under root. An empty root skips that rule (pure-text callers).
func filteredRuntimeGitStatusLinesAt(root, text string) []string {
	var lines []string
	for _, raw := range strings.Split(strings.TrimSpace(text), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || runtimeNonSourceStatusRow(root, raw) {
			continue
		}
		lines = append(lines, line)
	}
	return lines
}

// runtimeNonSourceStatusRow is the one row-level classifier both authorities share (doctor "runtime source dirty" and the
// deploy dirty gate via runtime-dirty-filter): generated runtime state, or an untracked linked worktree of this checkout.
func runtimeNonSourceStatusRow(root, raw string) bool {
	path := runtimeGitStatusPath(raw)
	if runtimeGeneratedStatusPath(path) {
		return true
	}
	return root != "" && strings.HasPrefix(strings.TrimSpace(raw), "??") && linkedWorktreeStatusPath(root, path)
}

// linkedWorktreeStatusPath reports whether an untracked status path is a linked worktree of THIS checkout. The overseer
// parks owned workspaces inside the runtime root (.overseer-owned-chain/, work/overseer-*/); git shows each as an untracked
// directory, which pinned a permanent "runtime source dirty" WARN and made deploy refuse with DIRTY_SOURCE_REFUSED. A
// workspace is not source. Recognized by git's own two-way pointer, never by name: the directory's .git FILE must name
// <this .git>/worktrees/<name>, and that admin dir's gitdir file must name the same .git file back. Only `git worktree add`
// writes both halves, so a forged .git file (or a worktree of another repository) does not qualify.
func linkedWorktreeStatusPath(root, rel string) bool {
	rel = strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(rel), "./"), "/")
	if rel == "" || filepath.IsAbs(rel) || rel == ".." || strings.HasPrefix(rel, "../") {
		return false
	}
	var err error
	root, err = filepath.Abs(root)
	if err != nil {
		return false
	}
	dotGit := filepath.Join(root, rel, ".git")
	if info, err := os.Lstat(dotGit); err != nil || !info.Mode().IsRegular() {
		return false
	}
	raw, err := os.ReadFile(dotGit)
	if err != nil {
		return false
	}
	text := strings.TrimSpace(string(raw))
	if !strings.HasPrefix(text, "gitdir:") {
		return false
	}
	target := strings.TrimSpace(strings.TrimPrefix(text, "gitdir:"))
	if target == "" {
		return false
	}
	if !filepath.IsAbs(target) {
		target = filepath.Join(root, rel, target)
	}
	admin, err := filepath.EvalSymlinks(target)
	if err != nil {
		return false
	}
	common, err := filepath.EvalSymlinks(filepath.Join(root, ".git"))
	if err != nil {
		return false
	}
	if info, err := os.Stat(common); err != nil || !info.IsDir() {
		return false
	}
	if filepath.Dir(admin) != filepath.Join(common, "worktrees") {
		return false
	}
	back, err := os.ReadFile(filepath.Join(admin, "gitdir"))
	if err != nil {
		return false
	}
	backReal, err := filepath.EvalSymlinks(strings.TrimSpace(string(back)))
	if err != nil {
		return false
	}
	dotGitReal, err := filepath.EvalSymlinks(dotGit)
	return err == nil && backReal == dotGitReal
}

func runtimeGitStatusPath(line string) string {
	line = strings.TrimRight(line, "\r\n")
	if len(line) > 3 && line[2] == ' ' {
		line = strings.TrimSpace(line[3:])
	} else {
		line = strings.TrimSpace(line)
		if len(line) > 2 && line[1] == ' ' {
			line = strings.TrimSpace(line[2:])
		}
	}
	if i := strings.LastIndex(line, " -> "); i >= 0 {
		line = strings.TrimSpace(line[i+4:])
	}
	return strings.Trim(line, `"`)
}

// curatedGatedSourcePath lists paths that are ALWAYS source, even when they sit
// under a directory that otherwise holds runtime state. CLAUDE.md ledger hygiene
// requires the submitted-surfaces ledgers and the curated suppression denylist to
// exist, stay in sync, and be committed/clean before any deploy: a stale or dirty
// ledger silently disables the crash/flag gate and packageFinding dedup. This
// carve-out wins over every runtime rule below, so no future "ignore data/..."
// broadening can quietly drop the ledger gate again.
func curatedGatedSourcePath(path string) bool {
	if path == "data/learning/suppress.json" || path == "data/submitted_surfaces.json" {
		return true
	}
	if strings.HasPrefix(path, "data/submitted_surfaces_portal_") && strings.HasSuffix(path, ".json") {
		return true
	}
	return false
}

// runtimeGeneratedStatusPath is the single canonical runtime-vs-source path
// contract for this repository. Two authorities consume it:
//
//   - the appleworm-mem doctor "runtime source dirty" health row (below), and
//   - the deploy dirty gate in scripts/deploy-m2.sh, via the
//     `appleworm-mem runtime-dirty-filter` subcommand.
//
// They used to carry independent lists, which diverged: deploy treated all of
// data/learning/ as runtime state (dropping the ledger-hygiene gate on the
// curated suppress.json) while doctor treated the hunter's own bandit
// projections as source, so every cycle produced a permanent "runtime source
// dirty" WARN that burned the prompt's alert slot and masked genuine dirt, plus
// a stream of band-aid "persist learning ledger" commits. Keep this function the
// only place the classification lives.
func runtimeGeneratedStatusPath(path string) bool {
	path = strings.TrimPrefix(strings.TrimSpace(path), "./")
	if path == "" {
		return false
	}
	if curatedGatedSourcePath(path) {
		return false
	}
	for _, dir := range runtimeStateDirs {
		if path == dir || strings.HasPrefix(path, dir+"/") {
			return true
		}
	}
	if path == "data/APPLEWORM_LOCAL_DISABLED" {
		return true
	}
	if strings.HasPrefix(path, ".tmp-package-block-") {
		return true
	}
	if strings.HasSuffix(filepath.Base(path), ".ipsw.download") {
		return true
	}
	// Untracked runtime scratch under memory-snapshot/ (probe dirs, submission
	// scratch) is not source; tracked .md memory files remain real source.
	if strings.HasPrefix(path, "memory-snapshot/") && !strings.HasSuffix(path, ".md") {
		return true
	}
	// Runtime-mutated intelligence watchlists. The autonomous loop appends
	// classifier corrections, capability gaps, and guard patterns every cycle;
	// treating these as dirty source causes a self-healing rollback loop (the
	// overseer rolls back its own write, then re-writes it, then rolls back
	// again). They are data, not source.
	if (strings.HasPrefix(path, "data/intel/variantdiff_") || strings.HasPrefix(path, "data/learning/variantdiff/variantdiff_")) && strings.HasSuffix(path, ".json") {
		return true
	}
	for _, f := range runtimeStateFiles {
		if path == f {
			return true
		}
	}
	return false
}

// runtimeStateDirs hold process-generated state only: nothing under them is
// reviewable source, so neither doctor nor deploy may gate on their contents.
var runtimeStateDirs = []string{
	".cache",
	".gocache",
	".gocache-overseer",
	"__handlers__",
	"bin",
	"logs",
	"work",
	"submissions",
	"node_modules",
	"cmd/appleworm-mem/data",
	"internal/leadindex/data",
	"internal/slackbot/data",
	"desktop-archive/apple-security-research/build",
	"desktop-archive/apple-security-research/__pycache__",
}

// runtimeStateFiles are individual tracked files the running loop rewrites every
// cycle. They are committed for bootstrap/history, but a live edit to them is
// hunter output, not a source change: gating on them produces a permanent dirty
// WARN and recurring "persist learning ledger" commits. Curated ledgers that
// gate submissions are deliberately absent here (see curatedGatedSourcePath).
var runtimeStateFiles = []string{
	"data/intel/apple_research_intel.json",
	"data/intel/apple_research_refresh_ledger.json",
	"data/learning/coverage.json",
	"data/learning/strategy.json",
	"data/learning/knowledge.json",
	"data/learning/findings.jsonl",
}

// cmdRuntimeDirtyFilter reads `git status --porcelain` rows on stdin and echoes
// only the rows that represent dirty SOURCE, using the same contract as the
// doctor health row. scripts/deploy-m2.sh pipes its dirty check through this so
// the deploy gate and the doctor gate cannot drift apart.
func cmdRuntimeDirtyFilter(args []string) {
	fs := flag.NewFlagSet("runtime-dirty-filter", flag.ExitOnError)
	_ = fs.Parse(args)
	sc := bufio.NewScanner(os.Stdin)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	out := bufio.NewWriter(os.Stdout)
	defer out.Flush()
	for sc.Scan() {
		raw := sc.Text()
		if strings.TrimSpace(raw) == "" {
			continue
		}
		if runtimeNonSourceStatusRow(".", raw) {
			continue
		}
		fmt.Fprintln(out, raw)
	}
	if err := sc.Err(); err != nil {
		out.Flush()
		fmt.Fprintf(os.Stderr, "runtime-dirty-filter: read stdin: %v\n", err)
		os.Exit(2)
	}
}

func exploitStageBacklogHealth(staleStages, retackleRows int) (bool, string) {
	if staleStages == 0 {
		return true, "0 open row(s) need stage upgrade"
	}
	if retackleRows > 0 {
		return true, fmt.Sprintf("%d open row(s) need stage upgrade; %d retackle row(s) surfaced in yield-plan next/stage", staleStages, retackleRows)
	}
	return false, fmt.Sprintf("%d open row(s) need stage upgrade but none are surfaced in yield-plan next/stage", staleStages)
}

func retackleQueueHealth(openEsc, retackleRows int) (bool, string) {
	if openEsc > 0 || retackleRows == 0 {
		return true, fmt.Sprintf("escalate-list open=%d, yield retackle rows=%d", openEsc, retackleRows)
	}
	return true, fmt.Sprintf("escalate-list open=%d, yield retackle rows=%d; retackle work is intentionally routed through yield-plan next/stage", openEsc, retackleRows)
}

func countNonEmptyLines(path string) (int, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	n := 0
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if strings.TrimSpace(sc.Text()) != "" {
			n++
		}
	}
	if err := sc.Err(); err != nil {
		return 0, err
	}
	return n, nil
}

func cmdTriage(args []string) {
	fs := flag.NewFlagSet("triage", flag.ExitOnError)
	ipsPath := fs.String("ips", "", "path to a .ips crash report")
	_ = fs.Parse(args)
	b, err := os.ReadFile(*ipsPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "triage:", err)
		os.Exit(2)
	}
	out, _ := json.Marshal(ips.Parse(string(b)))
	fmt.Println(string(out))
}

func cmdReleaseWorker(args []string) {
	fs := flag.NewFlagSet("release-worker", flag.ExitOnError)
	worker := fs.String("worker", "", "free ALL leads held by this worker id")
	_ = fs.Parse(args)
	if strings.TrimSpace(*worker) != "" {
		learning.ReleaseWorker(*worker)
	}
	fmt.Println("released")
}

// cmdRenewWorker extends every live lease held by a running cycle (see learning.RenewWorker).
func cmdRenewWorker(args []string) {
	fs := flag.NewFlagSet("renew-worker", flag.ExitOnError)
	worker := fs.String("worker", "", "renew ALL unexpired leads held by this worker id")
	ttl := fs.Int64("ttl", 1800, "lease seconds from now")
	_ = fs.Parse(args)
	fmt.Printf("renewed %d\n", learning.RenewWorker(*worker, *ttl))
}

func cmdReleasePrefix(args []string) {
	fs := flag.NewFlagSet("release-prefix", flag.ExitOnError)
	prefix := fs.String("prefix", "", "free all lead leases whose keys begin with this prefix")
	_ = fs.Parse(args)
	if strings.TrimSpace(*prefix) != "" {
		learning.ReleasePrefix(*prefix)
	}
	fmt.Println("released")
}

// cmdEscalateNext prints the next OPEN confirmed lead to resume (as JSON) and leases it to the worker,
// or prints nothing when the queue is empty. The runner calls this BEFORE brainstorming (strict
// escalate-first); the daemon reads the queue directly via the learning package.
func cmdEscalateNext(args []string) {
	fs := flag.NewFlagSet("escalate-next", flag.ExitOnError)
	worker := fs.String("worker", "", "worker id (default $APPLEWORM_WORKER or pid)")
	ttl := fs.Int64("ttl", 1800, "lease seconds")
	var exclude repeatedStringFlag
	fs.Var(&exclude, "exclude", "lead key to skip (repeatable); also skips its yield:/alias twins")
	_ = fs.Parse(args)
	w := *worker
	if w == "" {
		w = os.Getenv("APPLEWORM_WORKER")
	}
	if w == "" {
		w = fmt.Sprintf("pid-%d", os.Getpid())
	}
	excluded := learning.EscalationExcludeAdmit(exclude)
	var researchManifest *intelligence.ResearchIntelManifest
	if manifest, err := intelligence.LoadResearchIntel(researchIntelManifestPath()); err == nil {
		researchManifest = manifest
	}
	e, ok := learning.NextEscalationMatching(w, *ttl, func(candidate learning.Escalation) bool {
		if excluded != nil && !excluded(candidate) {
			return false
		}
		return !escalationIsOverseerOwned(candidate, researchManifest)
	})
	if !ok {
		return // empty queue: print nothing, exit 0
	}
	b, _ := json.Marshal(e)
	fmt.Println(string(b))
}

// repeatedStringFlag collects a repeatable string flag verbatim (no comma splitting, so lead keys
// containing '|', ':' or ',' survive intact).
type repeatedStringFlag []string

func (r *repeatedStringFlag) String() string { return strings.Join(*r, " ") }

func (r *repeatedStringFlag) Set(v string) error {
	*r = append(*r, v)
	return nil
}

func escalationIsOverseerOwned(e learning.Escalation, manifest *intelligence.ResearchIntelManifest) bool {
	if manifest == nil {
		return false
	}
	lead := strings.ToLower(strings.TrimSpace(e.LeadKey))
	lead = strings.TrimPrefix(lead, "yield:")
	for _, cue := range manifest.Cues {
		cueLead := strings.ToLower(strings.TrimSpace(cue.LeadKey()))
		missReviewLead := ""
		if suffix, ok := strings.CutPrefix(strings.ToLower(strings.TrimSpace(cue.ID)), "apple-cve-miss-review-"); ok {
			missReviewLead = "apple-cve-" + suffix
		}
		if lead != cueLead && lead != missReviewLead {
			continue
		}
		for _, tag := range cue.Tags {
			switch strings.ToLower(strings.TrimSpace(tag)) {
			case "overseer-repair", "self-improvement":
				return true
			}
		}
	}
	return false
}

func cmdEscalateBackfill(args []string) {
	for _, a := range args {
		if a == "-dry" || a == "-n" {
			pos := learning.BackfillEscalationPositions(true)
			gr := learning.BackfillEscalationGrantRungs(true)
			fmt.Printf("DRY positions: filled=%d unknown=%d skipped-hunter=%d\n", pos.Filled, pos.Unknown, pos.SkippedHunter)
			fmt.Printf("DRY grant_rung: filled=%d recapped=%d unknown=%d skipped=%d\n", gr.Filled, gr.Recapped, gr.Unknown, gr.Skipped)
			return
		}
	}
	findings := learning.BackfillEscalationsFromFindings()
	discoveries := learning.BackfillBlockerUnlockDiscoveries()
	// The overseer parses the first "N new row(s)" it sees as the pass's backfill count, so the
	// headline carries the TOTAL (discovered rows are as much a recovered orphan as finding rows)
	// and the breakdown goes on a second line that deliberately omits that phrase.
	fmt.Printf("backfilled escalations: %d new row(s)\n", findings+discoveries)
	fmt.Printf("  from confirmed findings: %d; from blocker-unlock discoveries: %d\n", findings, discoveries)
	// Transitional producer: type the position fields of legacy/untyped rows. Deliberately omits the
	// "N new row(s)" phrase the overseer parses above.
	pos := learning.BackfillEscalationPositions(false)
	fmt.Printf("  positions typed: filled=%d unknown=%d skipped-hunter=%d\n", pos.Filled, pos.Unknown, pos.SkippedHunter)
	gr := learning.BackfillEscalationGrantRungs(false)
	fmt.Printf("  grant_rung: filled=%d recapped=%d unknown=%d skipped=%d\n", gr.Filled, gr.Recapped, gr.Unknown, gr.Skipped)
	// Chain candidates, steering bonuses and gap demand are recomputed from the CURRENT rows every pass
	// so they can never go stale. Also omits the "N new row(s)" phrase.
	cr := refreshChainCandidates(false)
	fmt.Printf("  chain candidates: %d (composable-now %d), demand rows set=%d cleared=%d, gaps=%d\n", len(cr.Candidates), chainComposableNow(cr.Candidates), cr.DemandSet, cr.DemandCleared, len(cr.Gaps))
}

func cmdEscalateReconcile(args []string) {
	if len(args) > 0 && escalateReconcileHelpArg(args[0]) {
		printEscalateReconcileUsage()
		return
	}
	if len(args) > 0 && args[0] == "backlog" {
		n := learning.DeferStaleBacklogRows(learning.BacklogDeferStaleThreshold)
		minAttempts, stale, hardAttempts := learning.StalledNoProgressThresholds()
		s := learning.DeferStalledNoProgressRows(minAttempts, stale, hardAttempts)
		fmt.Printf("reconciled backlog: %d stale zero-attempt row(s) deferred; %d stalled-no-progress row(s) deferred (recoverable, reopen on blocker-clear/build-bump)\n", n, s)
		return
	}
	if len(args) > 0 && args[0] == "aliases" {
		n, closed := learning.ReconcileEscalationAliases()
		for _, k := range closed {
			fmt.Printf("alias-closed %s\n", k)
		}
		fmt.Printf("reconciled aliases: %d open row(s) closed under an existing terminal or exact KILLED-FP verdict\n", n)
		return
	}
	if len(args) > 0 && args[0] == "regate" {
		cmdEscalateReconcileRegate(args[1:])
		return
	}
	if len(args) > 0 && args[0] == "submitted-overlap" {
		build := learning.CurrentHostBuild()
		if len(args) > 1 && args[1] == "-apply" {
			submitted, needs := learning.ApplySubmittedSurfaceOverlap(build)
			for _, k := range submitted {
				fmt.Printf("submitted-overlap-closed %s\n", k)
			}
			for _, k := range needs {
				fmt.Printf("submitted-overlap-needs-patch-check %s\n", k)
			}
			fmt.Printf("submitted-overlap: %d retired (patch-sufficient + ticketed), %d need a patch-sufficiency check\n", len(submitted), len(needs))
			return
		}
		rows := learning.OpenEscalationSubmittedSurfaceOverlap(build)
		for _, r := range rows {
			fmt.Printf("overlap lead=%s surface=%s parked=%v subtype=%s patch_sufficient=%v ticket=%s\n", r.LeadKey, r.Surface, r.PreTargetBlocked, r.ResourceBlockerSubtype, r.PatchSufficiencyVerified, r.Ticket)
		}
		fmt.Printf("submitted-overlap: %d open escalation(s) overlap a submitted surface; run with -apply to retire the patch-verified ones\n", len(rows))
		return
	}
	// Repair FIRST: re-open rows wrongly auto-quarantined despite a backing confirmed finding
	// (lead-key vs Surface-Strategy-key mismatch), then wall genuinely-orphaned open rows.
	repaired := learning.RepairWrongfulWalls()
	n := learning.ReconcileEscalationsWithFindings()
	fmt.Printf("reconciled escalations: %d wrongful wall/hint repair(s), %d stale row(s) walled\n", repaired, n)
	// Separate line: the overseer's reconcile regex reads only the line above.
	if clamped := learning.ClampUnprovenCeilingStages(); clamped > 0 {
		fmt.Printf("reconciled stages: %d open escalation(s) clamped to the highest typed-provable rung (%s)\n", clamped, learning.StageFlag)
	}
	// Re-gate crash artifacts against the CURRENT gates every pass: a gate/classifier fix heals rows the
	// old gate downgraded, and banked rows the new gate rejects are surfaced (never closed).
	printRegateReport(learning.RegateCrashArtifacts(learning.RegateOptions{}), false, false)
}

func cmdEscalateReconcileRegate(args []string) {
	fs := flag.NewFlagSet("escalate-reconcile regate", flag.ExitOnError)
	dry := fs.Bool("dry-run", false, "evaluate only: write no escalation, finding, cache, or surfaced state")
	jsonOut := fs.Bool("json", false, "emit JSON")
	_ = fs.Parse(args)
	printRegateReport(learning.RegateCrashArtifacts(learning.RegateOptions{DryRun: *dry}), *dry, *jsonOut)
}

// printRegateReport deliberately never prints the "N new row(s)" phrase the overseer's backfill parser
// matches, and its summary line is parsed separately by the overseer.
func printRegateReport(rep learning.RegateReport, dry, jsonOut bool) {
	if jsonOut {
		b, _ := json.MarshalIndent(rep, "", "  ")
		fmt.Println(string(b))
		return
	}
	verb := "routed"
	if dry {
		verb = "would route"
	}
	fmt.Printf("crash re-gate: %d %s, %d surfaced (%d scanned, cache_hit=%v)\n", rep.Routed, verb, rep.Surfaced, rep.Scanned, rep.CacheHit)
	for _, r := range rep.Rows {
		fmt.Printf("regate\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", r.Action, r.Lead, r.Proc, r.Verdict, r.FAR, r.Reason, r.Evidence)
	}
}

func escalateReconcileHelpArg(arg string) bool {
	switch strings.TrimSpace(arg) {
	case "-h", "-help", "--help", "help":
		return true
	default:
		return false
	}
}

func printEscalateReconcileUsage() {
	fmt.Println("usage: appleworm-mem escalate-reconcile [backlog|aliases]")
	fmt.Println("  no arg: wall stale open rows no longer backed by active findings")
	fmt.Println("  backlog: defer stale zero-attempt rows older than 48h + attempted-but-stalled non-resource-blocked rows (recoverable)")
	fmt.Println("  aliases: apply terminal verdicts to open alias twins and exact KILLED-FP matches")
}

// cmdEscalateList dumps the queue (optionally filtered by status) as JSON.
func cmdEscalateList(args []string) {
	fs := flag.NewFlagSet("escalate-list", flag.ExitOnError)
	status := fs.String("status", "", "open|captured|walled (empty = all)")
	_ = fs.Parse(args)
	rows := learning.ListEscalations(*status)
	type listedEscalation struct {
		learning.Escalation
		HardwareGated             bool   `json:"hardware_gated,omitempty"`
		HardwareLabel             string `json:"hardware_label,omitempty"`
		HardwareSynthesis         string `json:"hardware_synthesis,omitempty"`
		HardwareSynthesisResolved bool   `json:"hardware_synthesis_resolved,omitempty"`
		// StaleCooldownRemainingSec is the scheduler's own no-progress backoff
		// (learning.StaleCooldownRemaining, the same value lease/NextEscalation
		// enforce). Consumers such as the pipeline "escalation stuck" alert key off
		// this typed field so a parked-on-backoff lead is not reported as a lead
		// still burning cycles, without re-implementing the backoff in JS.
		StaleCooldownRemainingSec int64 `json:"stale_cooldown_remaining_sec,omitempty"`
	}
	out := make([]listedEscalation, 0, len(rows))
	recovered := recoveredHardwareSynthesisClasses()
	nowUnix := time.Now().Unix()
	for _, row := range rows {
		item := listedEscalation{Escalation: row}
		if row.Status == learning.StatusOpen {
			item.StaleCooldownRemainingSec = learning.EscalationStaleCooldownRemaining(row, nowUnix)
		}
		item.HardwareSynthesisResolved = hardwareSynthesisAuditResolved(row)
		if key, label := activeHardwareSynthesisClass(row, recovered); key != "" {
			item.HardwareGated = true
			item.HardwareLabel = label
			item.HardwareSynthesis = hardwareSynthesisRequiredArtifact(key)
		}
		out = append(out, item)
	}
	b, _ := json.MarshalIndent(out, "", "  ")
	fmt.Println(string(b))
}

func cmdIgnoredList(args []string) {
	fs := flag.NewFlagSet("ignored-list", flag.ExitOnError)
	n := fs.Int("n", 50, "maximum rows to show, newest last")
	_ = fs.Parse(args)
	b, _ := json.MarshalIndent(learning.ListIgnoredSubmissions(*n), "", "  ")
	fmt.Println(string(b))
}

type auditSteerPacket struct {
	Kind           string          `json:"kind"`
	Trust          string          `json:"trust"`
	Summary        interface{}     `json:"summary"`
	Rows           []auditSteerRow `json:"rows"`
	RequiredChecks []string        `json:"required_checks"`
	RejectIf       []string        `json:"reject_if"`
}

type auditSteerRow struct {
	RowKey       string   `json:"row_key,omitempty"`
	Unix         int64    `json:"unix,omitempty"`
	Path         string   `json:"path,omitempty"`
	Evidence     string   `json:"evidence,omitempty"`
	Lead         string   `json:"lead,omitempty"`
	Surface      string   `json:"surface,omitempty"`
	Strategy     string   `json:"strategy,omitempty"`
	Proc         string   `json:"proc,omitempty"`
	ProcPath     string   `json:"proc_path,omitempty"`
	FaultingFn   string   `json:"faulting_fn,omitempty"`
	Verdict      string   `json:"verdict,omitempty"`
	Disposition  string   `json:"disposition,omitempty"`
	Note         string   `json:"note,omitempty"`
	Reason       string   `json:"reason,omitempty"`
	Signals      []string `json:"signals,omitempty"`
	ResolvedUnix int64    `json:"resolved_unix,omitempty"`
	Priority     int      `json:"priority"`
	ReviewHint   string   `json:"review_hint"`
}

func auditSteerLimit(n int) int {
	if n <= 0 {
		return 50
	}
	if n > 250 {
		return 250
	}
	return n
}

func ignoredAuditSteerPacket(audit learning.IgnoredSubmissionAuditSummary, limit int) auditSteerPacket {
	limit = auditSteerLimit(limit)
	rows := make([]auditSteerRow, 0, minInt(limit, len(audit.Rows)))
	seen := map[string]bool{}
	for _, row := range audit.Rows {
		if len(rows) >= limit {
			break
		}
		key := strings.TrimSpace(row.RowKey)
		if key == "" {
			key = fmt.Sprintf("%d:%s:%s", row.Unix, row.Lead, row.Surface)
		}
		seen[key] = true
		rows = append(rows, auditSteerRow{
			RowKey:      row.RowKey,
			Unix:        row.Unix,
			Evidence:    row.Evidence,
			Lead:        row.Lead,
			Surface:     row.Surface,
			Strategy:    row.Strategy,
			Disposition: "unresolved",
			Note:        row.Reason,
			Signals:     row.Signals,
			Priority:    100,
			ReviewHint:  "unresolved suspicious ignored-submission row; replay evidence paths and package ledgers before writing ignored-audit record or reopening HOLD/escalation",
		})
	}
	resolutions := learning.IgnoredSubmissionAuditResolutions()
	sort.SliceStable(resolutions, func(i, j int) bool {
		if resolutions[i].ResolvedUnix != resolutions[j].ResolvedUnix {
			return resolutions[i].ResolvedUnix > resolutions[j].ResolvedUnix
		}
		return resolutions[i].RowKey < resolutions[j].RowKey
	})
	for _, row := range resolutions {
		if len(rows) >= limit {
			break
		}
		key := strings.TrimSpace(row.RowKey)
		if key == "" {
			key = fmt.Sprintf("%d:%s:%s", row.Unix, row.Lead, row.Surface)
		}
		if seen[key] {
			continue
		}
		seen[key] = true
		rows = append(rows, auditSteerRow{
			RowKey:       row.RowKey,
			Unix:         row.Unix,
			Evidence:     row.Evidence,
			Lead:         row.Lead,
			Surface:      row.Surface,
			Strategy:     row.Strategy,
			Disposition:  row.Disposition,
			Note:         row.Note,
			ResolvedUnix: row.ResolvedUnix,
			Priority:     ignoredAuditSteerPriority(row),
			ReviewHint:   ignoredAuditResolutionReviewHint(row),
		})
	}
	return auditSteerPacket{
		Kind:    "llm-steered-deterministic-ignored-audit",
		Trust:   "advisory-only: LLM ranks replay order; deterministic evidence and ledgers own final state",
		Summary: audit,
		Rows:    rows,
		RequiredChecks: []string{
			"open evidence path or package sidecar named by row",
			"check PACKAGE_STATUS/submitted-surface/needs_audit/escalation ledgers",
			"if crash evidence exists, parse IPS procPath/verdict and enforce Gate-0 distinct-victim boundary",
			"write ignored-audit record plus paired feedback observation for every resolved row",
		},
		RejectIf: []string{
			"LLM-only validity decision",
			"no concrete unix/lead/evidence row named",
			"no deterministic evidence/package/IPS check",
			"wrong prior downgrade not reopened into HOLD/escalation/package state",
		},
	}
}

func ignoredAuditSteerPriority(row learning.IgnoredSubmissionAuditResolution) int {
	switch strings.TrimSpace(row.Disposition) {
	case "invalid-gate0", "chain-only":
		return 85
	case "duplicate-suppressed", "duplicate-sent":
		return 70
	case "reopened-hold", "reopened-escalation", "converted-finding":
		return 60
	default:
		return 65
	}
}

func ignoredAuditResolutionReviewHint(row learning.IgnoredSubmissionAuditResolution) string {
	switch strings.TrimSpace(row.Disposition) {
	case "invalid-gate0":
		return "spot-check weakest invalid-Gate0 downgrade: verify evidence path, proc boundary, package status, and whether a real Apple victim/consumer was missed"
	case "duplicate-suppressed", "duplicate-sent":
		return "spot-check duplicate classification: verify submitted-surface/package match is exact and not suppressing a distinct primitive or impact upgrade"
	case "chain-only":
		return "spot-check chain-only downgrade: verify no standalone bounty impact or Target Flag conversion artifact was missed"
	default:
		return "spot-check prior ignored-audit disposition using deterministic evidence and ledgers"
	}
}

func crashAuditSteerPacket(audit learning.CrashCorpusAuditSummary, limit int) auditSteerPacket {
	limit = auditSteerLimit(limit)
	rows := make([]auditSteerRow, 0, minInt(limit, len(audit.Rows)))
	seen := map[string]bool{}
	for _, row := range audit.Rows {
		if len(rows) >= limit {
			break
		}
		key := strings.TrimSpace(row.RowKey)
		if key == "" {
			key = strings.TrimSpace(row.Path)
		}
		seen[key] = true
		rows = append(rows, auditSteerRow{
			RowKey:      row.RowKey,
			Path:        row.Path,
			Proc:        row.Proc,
			ProcPath:    row.ProcPath,
			FaultingFn:  row.FaultingFn,
			Verdict:     row.Verdict,
			Disposition: "unresolved",
			Reason:      row.Reason,
			Signals:     row.Signals,
			Priority:    100,
			ReviewHint:  "unresolved suspicious crash signature; parse IPS and package ledgers before recording disposition or reopening HOLD/escalation",
		})
	}
	resolutions := learning.CrashCorpusAuditResolutions()
	sort.SliceStable(resolutions, func(i, j int) bool {
		if resolutions[i].ResolvedUnix != resolutions[j].ResolvedUnix {
			return resolutions[i].ResolvedUnix > resolutions[j].ResolvedUnix
		}
		return resolutions[i].RowKey < resolutions[j].RowKey
	})
	for _, row := range resolutions {
		if len(rows) >= limit {
			break
		}
		key := strings.TrimSpace(row.RowKey)
		if key == "" {
			key = strings.TrimSpace(row.Path)
		}
		if seen[key] {
			continue
		}
		seen[key] = true
		rows = append(rows, auditSteerRow{
			RowKey:       row.RowKey,
			Path:         row.Path,
			Proc:         row.Proc,
			FaultingFn:   row.FaultingFn,
			Verdict:      row.Verdict,
			Disposition:  row.Disposition,
			Note:         row.Note,
			ResolvedUnix: row.ResolvedUnix,
			Priority:     crashAuditSteerPriority(row),
			ReviewHint:   crashAuditResolutionReviewHint(row),
		})
	}
	return auditSteerPacket{
		Kind:    "llm-steered-deterministic-crash-audit",
		Trust:   "advisory-only: LLM ranks crash replay order; deterministic IPS parser, Gate-0 boundary, and package ledgers own final state",
		Summary: audit,
		Rows:    rows,
		RequiredChecks: []string{
			"run ./bin/appleworm-mem triage -ips on the concrete crash path",
			"verify procPath and Gate-0 distinct-victim boundary",
			"check PACKAGE_STATUS/submitted-surface/needs_audit/escalation ledgers",
			"PAC/control-flow crashes stay HOLD unless a deterministic controlled write, Target Flag, or distinct-victim impact conversion exists",
			"write crash-audit record plus paired feedback observation for every resolved row",
		},
		RejectIf: []string{
			"LLM-only crash validity decision",
			"PAC promoted to write primitive without deterministic controlled-write evidence",
			"no concrete crash path/row_key named",
			"no IPS procPath/Gate-0/package-ledger check",
			"wrong prior disposition not reopened into HOLD/escalation/package state",
		},
	}
}

func crashAuditSteerPriority(row learning.CrashCorpusAuditResolution) int {
	if strings.TrimSpace(row.Verdict) == "pac-control-flow-crash" {
		return 95
	}
	switch strings.TrimSpace(row.Disposition) {
	case "invalid-gate0", "chain-only":
		return 85
	case "duplicate-suppressed", "duplicate-sent":
		return 75
	case "reopened-hold", "reopened-escalation", "converted-finding":
		return 60
	default:
		return 70
	}
}

func crashAuditResolutionReviewHint(row learning.CrashCorpusAuditResolution) string {
	if strings.TrimSpace(row.Verdict) == "pac-control-flow-crash" {
		return "spot-check PAC/control-flow disposition: re-parse IPS, verify FAR is branch/PC target not data-write proof, check stripped-target stability, distinct-victim replay, and package ledgers"
	}
	switch strings.TrimSpace(row.Disposition) {
	case "invalid-gate0":
		return "spot-check invalid-Gate0 disposition: verify procPath, victim boundary, and whether evidence actually crossed into a real Apple consumer"
	case "duplicate-suppressed", "duplicate-sent":
		return "spot-check duplicate classification: verify exact submitted-surface/package match and no distinct primitive or impact upgrade"
	case "chain-only":
		return "spot-check chain-only disposition: verify no standalone bounty artifact or Target Flag conversion was missed"
	default:
		return "spot-check prior crash-audit disposition using IPS parser and deterministic ledgers"
	}
}

func cmdIgnoredAudit(args []string) {
	if len(args) > 0 && args[0] == "record" {
		cmdIgnoredAuditRecord(args[1:])
		return
	}
	if len(args) > 0 && args[0] == "reconcile" {
		cmdIgnoredAuditReconcile(args[1:])
		return
	}
	fs := flag.NewFlagSet("ignored-audit", flag.ExitOnError)
	n := fs.Int("n", 250, "maximum recent ignored rows to audit")
	jsonOut := fs.Bool("json", false, "emit JSON")
	steerOut := fs.Bool("steer", false, "emit JSON steering packet for LLM-ranked deterministic review")
	_ = fs.Parse(args)
	audit := learning.AuditIgnoredSubmissions(*n)
	if *steerOut {
		b, _ := json.MarshalIndent(ignoredAuditSteerPacket(audit, *n), "", "  ")
		fmt.Println(string(b))
		return
	}
	if *jsonOut {
		b, _ := json.MarshalIndent(audit, "", "  ")
		fmt.Println(string(b))
		return
	}
	fmt.Println(audit.Detail(25))
	for _, row := range audit.Rows {
		lead := strings.TrimSpace(row.Lead)
		if lead == "" {
			lead = strings.TrimSpace(row.Surface)
		}
		fmt.Printf("%d\t%s\t%s\t%s\t%s\n", row.Unix, row.Outcome, lead, strings.Join(row.Signals, ","), row.Evidence)
	}
}

func cmdIgnoredAuditReconcile(args []string) {
	fs := flag.NewFlagSet("ignored-audit reconcile", flag.ExitOnError)
	n := fs.Int("n", 250, "maximum recent ignored rows to audit")
	dryRun := fs.Bool("dry-run", false, "print what would be resolved without writing")
	_ = fs.Parse(args)
	if *dryRun {
		audit := learning.AuditIgnoredSubmissions(*n)
		would := 0
		for _, row := range audit.Rows {
			r := learning.AttemptResult{
				Surface:  row.Surface,
				Strategy: row.Strategy,
				Lead:     row.Lead,
				Note:     row.Note,
			}
			if learning.IsSubmittedSurface(r) {
				fmt.Printf("would resolve %d %q as duplicate-suppressed (submitted_surface match)\n", row.Unix, row.Lead)
				would++
				continue
			}
			if status, ok := learning.IgnoredRowMatchesSentSubmission(row); ok {
				fmt.Printf("would resolve %d %q as duplicate-%s (submission dir match)\n", row.Unix, row.Lead, status)
				would++
			}
		}
		fmt.Printf("dry-run: %d rows would be auto-resolved\n", would)
		return
	}
	resolved, err := learning.ReconcileIgnoredAuditAutoResolutions(*n)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	fmt.Printf("auto-resolved %d ignored-audit row(s)\n", resolved)
}

func cmdCrashAuditReconcile(args []string) {
	fs := flag.NewFlagSet("crash-audit reconcile", flag.ExitOnError)
	maxFiles := fs.Int("max-files", 0, "maximum newest crash files to scan, default/env bounded")
	rootsArg := fs.String("roots", "", "path-list of crash roots; default work/submissions/logs plus DiagnosticReports")
	jsonOut := fs.Bool("json", false, "emit JSON")
	_ = fs.Parse(args)
	opts := learning.CrashCorpusAuditOptions{MaxFiles: *maxFiles}
	if r := strings.TrimSpace(*rootsArg); r != "" {
		opts.Roots = filepath.SplitList(r)
	}
	resolved, err := learning.ReconcileCrashCorpusAuditAutoResolutions(opts)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	if *jsonOut {
		b, _ := json.Marshal(map[string]int{"resolved": resolved})
		fmt.Println(string(b))
		return
	}
	fmt.Printf("auto-resolved %d crash-audit signature(s)\n", resolved)
}

func cmdIgnoredAuditRecord(args []string) {
	fs := flag.NewFlagSet("ignored-audit record", flag.ExitOnError)
	unix := fs.Int64("unix", 0, "ignored row unix timestamp")
	lead := fs.String("lead", "", "ignored row lead key")
	surface := fs.String("surface", "", "ignored row surface")
	strategy := fs.String("strategy", "", "ignored row strategy")
	evidence := fs.String("evidence", "", "ignored row evidence path, when needed to disambiguate")
	disposition := fs.String("disposition", "", "invalid-gate0|duplicate-sent|duplicate-suppressed|chain-only|reopened-hold|reopened-escalation")
	note := fs.String("note", "", "deterministic re-audit note")
	_ = fs.Parse(args)
	res := learning.IgnoredSubmissionAuditResolution{
		Unix:        *unix,
		Lead:        *lead,
		Surface:     *surface,
		Strategy:    *strategy,
		Evidence:    *evidence,
		Disposition: *disposition,
		Note:        *note,
	}
	if err := learning.RecordIgnoredSubmissionAuditResolution(res); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	fmt.Println("recorded")
}

func cmdCrashAudit(args []string) {
	if len(args) > 0 && args[0] == "record" {
		cmdCrashAuditRecord(args[1:])
		return
	}
	if len(args) > 0 && args[0] == "reconcile" {
		cmdCrashAuditReconcile(args[1:])
		return
	}
	fs := flag.NewFlagSet("crash-audit", flag.ExitOnError)
	n := fs.Int("n", 250, "maximum suspicious crash signatures show")
	maxFiles := fs.Int("max-files", 0, "maximum newest crash files scan, default/env bounded")
	rootsArg := fs.String("roots", "", "path-list of crash roots; default work/submissions/logs plus DiagnosticReports in runtime")
	jsonOut := fs.Bool("json", false, "emit JSON")
	steerOut := fs.Bool("steer", false, "emit JSON steering packet for LLM-ranked deterministic review")
	_ = fs.Parse(args)
	var roots []string
	if strings.TrimSpace(*rootsArg) != "" {
		roots = strings.Split(*rootsArg, string(os.PathListSeparator))
	}
	audit := learning.AuditCrashCorpus(learning.CrashCorpusAuditOptions{Roots: roots, Limit: *n, MaxFiles: *maxFiles})
	if *steerOut {
		b, _ := json.MarshalIndent(crashAuditSteerPacket(audit, *n), "", "  ")
		fmt.Println(string(b))
		return
	}
	if *jsonOut {
		b, _ := json.MarshalIndent(audit, "", "  ")
		fmt.Println(string(b))
		return
	}
	fmt.Println(audit.Detail(25))
	for _, row := range audit.Rows {
		fmt.Printf("%s\t%s\t%s\t%s\t%s\t%s\n", row.RowKey, row.Verdict, row.Proc, strings.Join(row.Signals, ","), row.Path, row.FaultingFn)
	}
}

func cmdCrashAuditRecord(args []string) {
	fs := flag.NewFlagSet("crash-audit record", flag.ExitOnError)
	rowKey := fs.String("row-key", "", "crash audit row key")
	path := fs.String("path", "", "crash path, when resolving one path or deriving row key")
	proc := fs.String("proc", "", "crashed process name")
	faultingFn := fs.String("faulting-fn", "", "faulting function")
	verdict := fs.String("verdict", "", "deterministic IPS verdict")
	disposition := fs.String("disposition", "", "invalid-gate0|duplicate-sent|duplicate-suppressed|chain-only|reopened-hold|reopened-escalation|converted-finding")
	note := fs.String("note", "", "deterministic re-audit note")
	_ = fs.Parse(args)
	res := learning.CrashCorpusAuditResolution{
		RowKey:      *rowKey,
		Path:        *path,
		Proc:        *proc,
		FaultingFn:  *faultingFn,
		Verdict:     *verdict,
		Disposition: *disposition,
		Note:        *note,
	}
	if err := learning.RecordCrashCorpusAuditResolution(res); err != nil {
		fmt.Fprintln(os.Stderr, "crash-audit record:", err)
		os.Exit(2)
	}
	fmt.Println("recorded")
}

// cmdEscalateClose walls a lead with a five-field hard-wall note. Prints "walled", or "kept-open" when
// the note is not a REAL hard wall (the lead stays open for the next cycle to resume — keep pushing).
func cmdHotTargets(args []string) {
	fs := flag.NewFlagSet("hot-targets", flag.ExitOnError)
	n := fs.Int("n", 12, "maximum targets")
	class := fs.String("class", "", "filter by bug class")
	asJSON := fs.Bool("json", false, "machine-readable JSON")
	_ = fs.Parse(args)
	rows := learning.HotTargets(0)
	classFilter := strings.TrimSpace(*class)
	if classFilter != "" {
		var filtered []learning.HotTarget
		for _, r := range rows {
			if r.Target.Class == classFilter {
				filtered = append(filtered, r)
			}
		}
		rows = filtered
	}
	if *n > 0 && len(rows) > *n {
		rows = rows[:*n]
	}
	if *asJSON {
		b, _ := json.MarshalIndent(rows, "", "  ")
		fmt.Println(string(b))
		return
	}
	if len(rows) == 0 {
		fmt.Println("(no hot targets)")
		return
	}
	fmt.Print(learning.FormatHotTargetSummary(rows))
}

func cmdLeadBudget(args []string) {
	fs := flag.NewFlagSet("lead-budget", flag.ExitOnError)
	n := fs.Int("n", 20, "maximum budget blocks")
	asJSON := fs.Bool("json", false, "machine-readable JSON")
	_ = fs.Parse(args)
	rows := learning.LeadBudgetBlocks(*n)
	if *asJSON {
		b, _ := json.MarshalIndent(rows, "", "  ")
		fmt.Println(string(b))
		return
	}
	if len(rows) == 0 {
		fmt.Println("(no repeated same-wall budget blocks)")
		return
	}
	for _, r := range rows {
		fmt.Printf("%s / %s @%s x%d: %s\n", r.Surface, r.Strategy, r.Location, r.Count, r.Reason)
	}
}

func cmdCorpusHygiene(args []string) {
	fs := flag.NewFlagSet("corpus-hygiene", flag.ExitOnError)
	maxPerFormat := fs.Int("max", 256, "maximum seeds per format")
	asJSON := fs.Bool("json", false, "machine-readable JSON")
	_ = fs.Parse(args)
	r := learning.CorpusHygiene(*maxPerFormat)
	if *asJSON {
		b, _ := json.MarshalIndent(r, "", "  ")
		fmt.Println(string(b))
		return
	}
	fmt.Printf("corpus hygiene: %d format(s), seeds %d -> %d, removed %d, max_per_format=%d\n",
		r.Formats, r.SeedsBefore, r.SeedsAfter, r.Removed, r.MaxPerFormat)
}

// cmdReconcileWalledTwins walls the open, no-FAR, same-class siblings of every hard-wall-closed
// lead (structured twin-closure). Dry-run by default; -apply writes; -json emits the result.
func cmdReconcileWalledTwins(args []string) {
	fs := flag.NewFlagSet("reconcile-walled-twins", flag.ExitOnError)
	apply := fs.Bool("apply", false, "close qualifying twins (default: dry-run preview)")
	asJSON := fs.Bool("json", false, "emit JSON")
	_ = fs.Parse(args)
	res := learning.ReconcileWalledTwins(*apply)
	if *asJSON {
		b, _ := json.MarshalIndent(res, "", "  ")
		fmt.Println(string(b))
		return
	}
	verb := "would close"
	if res.Applied {
		verb = "closed"
	}
	fmt.Printf("reconcile-walled-twins: scanned %d hard-wall origins, %s %d twin(s)\n", res.OriginsScanned, verb, len(res.Closed))
	for _, c := range res.Closed {
		fmt.Printf("  %s  <- %s (class=%s)\n", c.Twin, c.Origin, c.Class)
	}
}

func cmdEscalateClose(args []string) {
	fs := flag.NewFlagSet("escalate-close", flag.ExitOnError)
	lead := fs.String("lead", "", "lead key to wall")
	wall := fs.String("wall", "", "hard_wall:<primitive>; flag=..; failed=..; alternate=..; root_cause=..")
	invalid := fs.Bool("invalid-record", false, "TYPED revoke: the lead record itself is garbled input, not a target verdict; requires -evidence and a garbled row")
	invEvidence := fs.String("evidence", "", "evidence file proving the record is invalid (with -invalid-record)")
	_ = fs.Parse(args)
	if strings.TrimSpace(*lead) == "" {
		fmt.Fprintln(os.Stderr, "escalate-close: -lead required")
		os.Exit(2)
	}
	if *invalid {
		ok, reason := learning.RevokeInvalidRecordEscalation(*lead, *invEvidence)
		if !ok {
			fmt.Fprintln(os.Stderr, "escalate-close: invalid-record refused: "+reason)
			os.Exit(3)
		}
		learning.ReleaseLead(*lead)
		fmt.Println("revoked-invalid-record")
		return
	}
	switch learning.WallEscalationWithResult(*lead, *wall) {
	case learning.EscalationWallApplied:
		learning.ReleaseLead(*lead)
		fmt.Println("walled")
	case learning.EscalationWallNotFound:
		fmt.Fprintf(os.Stderr, "escalate-close: no-escalation-row for lead %q\n", strings.TrimSpace(*lead))
		os.Exit(3)
	default:
		fmt.Println("kept-open (not a real hard wall — keep pushing)")
	}
}

func cmdEscalateSubmit(args []string) {
	fs := flag.NewFlagSet("escalate-submit", flag.ExitOnError)
	lead := fs.String("lead", "", "lead key to mark submitted")
	ticket := fs.String("ticket", "", "Apple ticket ID (e.g., OE9000000000028)")
	note := fs.String("note", "", "optional note")
	asPatchedDup := fs.Bool("as-patched-dup", false, "TYPED disposition: retiring this lead as a duplicate of an already-patched CVE/submitted bug; requires a sufficient current-build patch-sufficiency row")
	submitBuild := fs.String("build", "", "target build anchoring the patch-sufficiency gate (defaults to the live host build)")
	_ = fs.Parse(args)
	if strings.TrimSpace(*lead) == "" {
		fmt.Fprintln(os.Stderr, "escalate-submit: -lead required")
		os.Exit(2)
	}
	if strings.TrimSpace(*ticket) == "" {
		fmt.Fprintln(os.Stderr, "escalate-submit: -ticket required")
		os.Exit(2)
	}
	b := strings.TrimSpace(*submitBuild)
	if b == "" {
		b = learning.CurrentHostBuild()
	}
	ok, reason := learning.SubmitEscalationGated(*lead, *ticket, *note, b, *asPatchedDup)
	if ok {
		learning.ReleaseLead(*lead)
		fmt.Println("submitted")
		return
	}
	if strings.HasPrefix(reason, "patch-sufficiency-unverified") {
		fmt.Fprintln(os.Stderr, "escalate-submit: "+reason)
		os.Exit(2)
	}
	fmt.Println(reason)
}

// cmdPatchSufficiency records/queries the typed patch-sufficiency ledger that
// gates retiring a CVE/submitted lead as patched (see learning.patch_sufficiency).
func cmdPatchSufficiency(args []string) {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "patch-sufficiency: subcommand required (record|status|check)")
		os.Exit(2)
	}
	switch args[0] {
	case "record":
		fs := flag.NewFlagSet("patch-sufficiency record", flag.ExitOnError)
		lead := fs.String("lead", "", "lead key the check covers")
		build := fs.String("build", "", "target build the check was run on (required; defaults to live host build)")
		cve := fs.String("cve", "", "CVE id")
		ticket := fs.String("ticket", "", "Apple ticket id")
		location := fs.String("location", "", "binary:function verified")
		evidence := fs.String("evidence", "", "evidence path")
		sourceRev := fs.String("source-rev", "", "source revision of the check")
		patchPresent := fs.Bool("patch-present", false, "the fix is present on the current build")
		incompleteSwept := fs.Bool("incomplete-fix-swept", false, "incomplete-fix siblings were enumerated and none reachable")
		verdict := fs.String("verdict", "", "sufficient|incomplete|unchecked")
		_ = fs.Parse(args[1:])
		b := strings.TrimSpace(*build)
		if b == "" {
			b = learning.CurrentHostBuild()
		}
		rec, err := learning.RecordPatchSufficiency(learning.PatchSufficiencyRecord{
			Lead: *lead, TargetBuild: b, CVE: *cve, Ticket: *ticket, Location: *location,
			Evidence: *evidence, SourceRev: *sourceRev, PatchPresent: *patchPresent,
			IncompleteFixSwept: *incompleteSwept, Verdict: *verdict,
		})
		if err != nil {
			fmt.Fprintln(os.Stderr, "patch-sufficiency record:", err)
			os.Exit(2)
		}
		fmt.Printf("recorded patch-sufficiency lead=%s build=%s verdict=%s\n", rec.Lead, rec.TargetBuild, rec.Verdict)
	case "check":
		fs := flag.NewFlagSet("patch-sufficiency check", flag.ExitOnError)
		lead := fs.String("lead", "", "lead key")
		build := fs.String("build", "", "target build (defaults to live host build)")
		_ = fs.Parse(args[1:])
		b := strings.TrimSpace(*build)
		if b == "" {
			b = learning.CurrentHostBuild()
		}
		ok, rec := learning.PatchSufficiencyVerified(*lead, b)
		if ok {
			fmt.Printf("verified lead=%s build=%s unix=%d evidence=%s\n", rec.Lead, rec.TargetBuild, rec.Unix, rec.Evidence)
		} else {
			fmt.Printf("unverified lead=%s build=%s\n", strings.TrimSpace(*lead), b)
			os.Exit(1)
		}
	case "status":
		fs := flag.NewFlagSet("patch-sufficiency status", flag.ExitOnError)
		lead := fs.String("lead", "", "filter by lead")
		asJSON := fs.Bool("json", false, "machine-readable JSON")
		_ = fs.Parse(args[1:])
		rows := learning.ReadPatchSufficiency()
		if strings.TrimSpace(*lead) != "" {
			var f []learning.PatchSufficiencyRecord
			for _, r := range rows {
				if strings.EqualFold(strings.TrimSpace(r.Lead), strings.TrimSpace(*lead)) {
					f = append(f, r)
				}
			}
			rows = f
		}
		if *asJSON {
			b, _ := json.MarshalIndent(rows, "", "  ")
			fmt.Println(string(b))
			return
		}
		for _, r := range rows {
			fmt.Printf("%d %s build=%s verdict=%s patch_present=%v swept=%v %s\n", r.Unix, r.Lead, r.TargetBuild, r.Verdict, r.PatchPresent, r.IncompleteFixSwept, r.CVE)
		}
	default:
		fmt.Fprintln(os.Stderr, "patch-sufficiency: unknown subcommand", args[0])
		os.Exit(2)
	}
}

// cmdFalsifier records/queries the adversarial falsifier verdict ledger. A
// falsifier verdict is a pre-verification filter: it can admit a lead for
// expensive runtime work, or disprove/hold it before VM/device time is spent.
func cmdFalsifier(args []string) {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "falsifier: subcommand required (record|check|status)")
		os.Exit(2)
	}
	switch args[0] {
	case "record":
		fs := flag.NewFlagSet("falsifier record", flag.ExitOnError)
		lead := fs.String("lead", "", "stable lead key")
		surface := fs.String("surface", "", "surface, e.g. fuzz:exr")
		build := fs.String("build", "", "target build (defaults to current host build)")
		verdict := fs.String("verdict", "", "admit-verification|disproved-guard|disproved-unreachable|disproved-self-boundary|disproved-by-design|disproved-missing-capability|hold-insufficient-evidence")
		reason := fs.String("reason", "", "one-line disproof or missing-evidence reason")
		backend := fs.String("backend", "", "backend that produced the verdict (claude|codex|venice|k3|mlx)")
		_ = fs.Parse(args[1:])
		var backends []string
		if strings.TrimSpace(*backend) != "" {
			backends = []string{strings.TrimSpace(*backend)}
		}
		b := strings.TrimSpace(*build)
		if b == "" {
			b = learning.CurrentHostBuild()
		}
		rec, err := learning.RecordFalsifierVerdict(learning.FalsifierVerdict{
			Lead:       strings.TrimSpace(*lead),
			Surface:    strings.TrimSpace(*surface),
			Build:      b,
			Verdict:    *verdict,
			Reason:     strings.TrimSpace(*reason),
			Backends:   backends,
			Provenance: b,
		})
		if err != nil {
			fmt.Fprintln(os.Stderr, "falsifier record:", err)
			os.Exit(2)
		}
		fmt.Printf("recorded falsifier lead=%s build=%s verdict=%s\n", rec.Lead, rec.Build, rec.Verdict)
	case "check":
		fs := flag.NewFlagSet("falsifier check", flag.ExitOnError)
		lead := fs.String("lead", "", "stable lead key")
		build := fs.String("build", "", "target build")
		_ = fs.Parse(args[1:])
		admit := learning.FalsifierVerdictAdmits(strings.TrimSpace(*lead), strings.TrimSpace(*build))
		disproved := learning.FalsifierVerdictDisproves(strings.TrimSpace(*lead), strings.TrimSpace(*build))
		fmt.Printf("admit=%v disproved=%v\n", admit, disproved)
		if !admit {
			os.Exit(1)
		}
	case "status":
		fs := flag.NewFlagSet("falsifier status", flag.ExitOnError)
		lead := fs.String("lead", "", "stable lead key (omit for all)")
		_ = fs.Parse(args[1:])
		var rows []learning.FalsifierVerdict
		if *lead != "" {
			rows = learning.FalsifierVerdictsForLead(strings.TrimSpace(*lead))
		} else {
			rows = learning.AllFalsifierVerdicts()
		}
		for _, r := range rows {
			fmt.Printf("%d %s build=%s verdict=%s reason=%q\n", r.Unix, r.Lead, r.Build, r.Verdict, r.Reason)
		}
	default:
		fmt.Fprintln(os.Stderr, "falsifier: unknown subcommand", args[0])
		os.Exit(2)
	}
}

// cmdModelAgreement records/queries the multi-model agreement ledger. A lead
// must be admitted by at least two distinct backends before a priority >= 90
// gate allows it to be leased for expensive runtime work.
func cmdModelAgreement(args []string) {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "model-agreement: subcommand required (record|check|status)")
		os.Exit(2)
	}
	switch args[0] {
	case "record":
		fs := flag.NewFlagSet("model-agreement record", flag.ExitOnError)
		lead := fs.String("lead", "", "stable lead key")
		surface := fs.String("surface", "", "surface, e.g. fuzz:exr")
		build := fs.String("build", "", "target build (defaults to current host build)")
		verdict := fs.String("verdict", "", "agree-admit|agree-hold|disagree")
		backend := fs.String("backend", "", "comma-separated backends that agree, e.g. claude,codex")
		_ = fs.Parse(args[1:])
		b := strings.TrimSpace(*build)
		if b == "" {
			b = learning.CurrentHostBuild()
		}
		var backends []string
		for _, s := range strings.Split(*backend, ",") {
			backends = append(backends, strings.TrimSpace(s))
		}
		rec, err := learning.RecordModelAgreement(learning.ModelAgreementRecord{
			Lead:     strings.TrimSpace(*lead),
			Surface:  strings.TrimSpace(*surface),
			Build:    b,
			Verdict:  *verdict,
			Backends: backends,
		})
		if err != nil {
			fmt.Fprintln(os.Stderr, "model-agreement record:", err)
			os.Exit(2)
		}
		fmt.Printf("recorded model-agreement lead=%s build=%s verdict=%s backends=%v agreed_count=%d\n", rec.Lead, rec.Build, rec.Verdict, rec.Backends, rec.AgreedCount)
	case "check":
		fs := flag.NewFlagSet("model-agreement check", flag.ExitOnError)
		lead := fs.String("lead", "", "stable lead key")
		build := fs.String("build", "", "target build")
		_ = fs.Parse(args[1:])
		if learning.ModelAgreementSatisfied(strings.TrimSpace(*lead), strings.TrimSpace(*build)) {
			fmt.Println("agreement=true")
			return
		}
		fmt.Println("agreement=false")
		os.Exit(1)
	case "status":
		fs := flag.NewFlagSet("model-agreement status", flag.ExitOnError)
		lead := fs.String("lead", "", "stable lead key (omit for all)")
		_ = fs.Parse(args[1:])
		var rows []learning.ModelAgreementRecord
		if *lead != "" {
			rows = learning.ModelAgreementsForLead(strings.TrimSpace(*lead))
		} else {
			rows = learning.AllModelAgreements()
		}
		for _, r := range rows {
			fmt.Printf("%d %s build=%s verdict=%s backends=%v agreed_count=%d\n", r.Unix, r.Lead, r.Build, r.Verdict, r.Backends, r.AgreedCount)
		}
	default:
		fmt.Fprintln(os.Stderr, "model-agreement: unknown subcommand", args[0])
		os.Exit(2)
	}
}

// cmdSymbolCensus records/queries the typed cross-GPU-family/build symbol-census
// ledger and its dead-code re-open trigger (see learning.symbol_census).
func cmdSymbolCensus(args []string) {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "symbol-census: subcommand required (record|status|reopen-check)")
		os.Exit(2)
	}
	switch args[0] {
	case "record":
		fs := flag.NewFlagSet("symbol-census record", flag.ExitOnError)
		symbol := fs.String("symbol", "", "symbol disassembled (e.g. __ZN14AGXAccelerator17isHWDSIDAvailableEh)")
		build := fs.String("build", "", "OS build")
		device := fs.String("device", "", "device model")
		gpu := fs.String("gpu-family", "", "GPU family (e.g. AGXG17X)")
		kext := fs.String("kext", "", "kext/image")
		verdict := fs.String("verdict", "", "const-false|const-true|non-const|absent|unchecked")
		disasm := fs.String("disasm", "", "the decisive instructions")
		evidence := fs.String("evidence", "", "evidence path")
		lead := fs.String("lead", "", "dead-code lead this census gates")
		_ = fs.Parse(args[1:])
		rec, err := learning.RecordSymbolCensus(learning.SymbolCensusRecord{
			Symbol: *symbol, Build: *build, Device: *device, GPUFamily: *gpu, Kext: *kext,
			Verdict: *verdict, Disasm: *disasm, Evidence: *evidence, Lead: *lead,
		})
		if err != nil {
			fmt.Fprintln(os.Stderr, "symbol-census record:", err)
			os.Exit(2)
		}
		fmt.Printf("recorded symbol-census %s build=%s gpu=%s verdict=%s\n", rec.Symbol, rec.Build, rec.GPUFamily, rec.Verdict)
	case "status":
		fs := flag.NewFlagSet("symbol-census status", flag.ExitOnError)
		symbol := fs.String("symbol", "", "filter by symbol")
		asJSON := fs.Bool("json", false, "machine-readable JSON")
		_ = fs.Parse(args[1:])
		rows := learning.SortedSymbolCensus(*symbol)
		if *asJSON {
			b, _ := json.MarshalIndent(rows, "", "  ")
			fmt.Println(string(b))
			return
		}
		for _, r := range rows {
			fmt.Printf("%s build=%s device=%s gpu=%s verdict=%s\n", r.Symbol, r.Build, r.Device, r.GPUFamily, r.Verdict)
		}
	case "reopen-check":
		fs := flag.NewFlagSet("symbol-census reopen-check", flag.ExitOnError)
		symbol := fs.String("symbol", "", "symbol to check")
		_ = fs.Parse(args[1:])
		live, rows := learning.SymbolEnabledAnywhere(*symbol)
		if live {
			fmt.Printf("REOPEN %s is non-const-false on %d target(s) — a dead-code lead gated by it must re-open:\n", strings.TrimSpace(*symbol), len(rows))
			for _, r := range rows {
				fmt.Printf("  build=%s device=%s gpu=%s verdict=%s\n", r.Build, r.Device, r.GPUFamily, r.Verdict)
			}
			return
		}
		fmt.Printf("no-reopen %s is const-false/absent on every recorded target\n", strings.TrimSpace(*symbol))
		os.Exit(1)
	default:
		fmt.Fprintln(os.Stderr, "symbol-census: unknown subcommand", args[0])
		os.Exit(2)
	}
}

// cmdSentArtifact records/queries the sent-artifact sha-to-ticket ledger (the exact
// identity half of sent-dup detection; see learning.sent_artifacts).
func cmdSentArtifact(args []string) {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "sent-artifact: subcommand required (record|status)")
		os.Exit(2)
	}
	switch args[0] {
	case "record":
		fs := flag.NewFlagSet("sent-artifact record", flag.ExitOnError)
		sha := fs.String("sha", "", "full 64-hex sha256 of the sent distinct-victim artifact")
		ticket := fs.String("ticket", "", "Apple ticket id")
		lead := fs.String("lead", "", "lead key")
		note := fs.String("note", "", "note")
		_ = fs.Parse(args[1:])
		rec, err := learning.RecordSentArtifact(learning.SentArtifactRecord{SHA256: *sha, Ticket: *ticket, Lead: *lead, Note: *note})
		if err != nil {
			fmt.Fprintln(os.Stderr, "sent-artifact record:", err)
			os.Exit(2)
		}
		fmt.Printf("recorded sent-artifact sha=%s ticket=%s\n", rec.SHA256, rec.Ticket)
	case "status":
		fs := flag.NewFlagSet("sent-artifact status", flag.ExitOnError)
		asJSON := fs.Bool("json", false, "machine-readable JSON")
		_ = fs.Parse(args[1:])
		rows := learning.ReadSentArtifacts()
		if *asJSON {
			b, _ := json.MarshalIndent(rows, "", "  ")
			fmt.Println(string(b))
			return
		}
		for _, r := range rows {
			fmt.Printf("%s ticket=%s lead=%s\n", r.SHA256, r.Ticket, r.Lead)
		}
	default:
		fmt.Fprintln(os.Stderr, "sent-artifact: unknown subcommand", args[0])
		os.Exit(2)
	}
}

// cmdEscalateArtifact sets an escalation's distinct-victim artifact sha so the
// precise sent-dup join can fire.
func cmdEscalateArtifact(args []string) {
	fs := flag.NewFlagSet("escalate-artifact", flag.ExitOnError)
	lead := fs.String("lead", "", "lead key")
	sha := fs.String("sha", "", "full 64-hex sha256 of the lead's distinct-victim artifact")
	_ = fs.Parse(args)
	if strings.TrimSpace(*lead) == "" || strings.TrimSpace(*sha) == "" {
		fmt.Fprintln(os.Stderr, "escalate-artifact: -lead and -sha required")
		os.Exit(2)
	}
	normalizedSHA, ok := learning.NormalizeSentArtifactSHA(*sha)
	if !ok {
		fmt.Fprintln(os.Stderr, "escalate-artifact: -sha must be a full 64-hex sha256")
		os.Exit(2)
	}
	if !learning.SetEscalationRetainedArtifact(*lead, normalizedSHA) {
		fmt.Fprintf(os.Stderr, "escalate-artifact: no escalation row matched lead=%s\n", strings.TrimSpace(*lead))
		os.Exit(1)
	}
	fmt.Printf("set retained-artifact lead=%s sha=%s\n", strings.TrimSpace(*lead), normalizedSHA)
}

// cmdReachProbe drives the opt-in read-only kernel-fbt reachability oracle
// (see learning.leaf_reachability). Default OFF (APPLEWORM_FBT_REACH_ENABLED=1).
func cmdReachProbe(args []string) {
	if len(args) > 0 && args[0] == "status" {
		fs := flag.NewFlagSet("reach-probe status", flag.ExitOnError)
		asJSON := fs.Bool("json", false, "machine-readable JSON")
		_ = fs.Parse(args[1:])
		rows := learning.ReadLeafReachability()
		if *asJSON {
			b, _ := json.MarshalIndent(rows, "", "  ")
			fmt.Println(string(b))
			return
		}
		for _, r := range rows {
			fmt.Printf("%d module=%s leaf=%s executed=%v count=%d build=%s lead=%s\n", r.Unix, r.Module, r.LeafGlob, r.Executed, r.Count, r.Build, r.Lead)
		}
		return
	}
	fs := flag.NewFlagSet("reach-probe", flag.ExitOnError)
	module := fs.String("module", "", "fbt module (e.g. com.apple.AGXG14X; empty = any)")
	leaf := fs.String("leaf", "", "fbt function glob (e.g. *getHWDSID*)")
	workload := fs.String("workload", "", "vetted harness command the leaf should run under (dtrace -c)")
	build := fs.String("build", "", "target build (defaults to live host build)")
	lead := fs.String("lead", "", "lead this reachability observation feeds")
	timeoutS := fs.Int("timeout", 180, "workload wall-clock timeout (seconds)")
	_ = fs.Parse(args)
	b := strings.TrimSpace(*build)
	if b == "" {
		b = learning.CurrentHostBuild()
	}
	rec, err := learning.RunLeafReachProbe(*module, *leaf, *workload, b, *lead, time.Duration(*timeoutS)*time.Second)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	fmt.Printf("reach-probe module=%s leaf=%s executed=%v count=%d build=%s\n", rec.Module, rec.LeafGlob, rec.Executed, rec.Count, rec.Build)
}

// cmdVerifyGate serializes on-target PoC execution across all concurrent cycles via a machine-wide
// exclusive flock, so parallel workers cannot wedge the single verify host (the WindowServer/load
// blowups the Go daemon hit). Usage: appleworm-mem verify-gate -- <cmd> [args...]
func cmdEscalateReopen(args []string) {
	fs := flag.NewFlagSet("escalate-reopen", flag.ExitOnError)
	lead := fs.String("lead", "", "lead key to reopen")
	reason := fs.String("reason", "", "why the prior wall was false")
	_ = fs.Parse(args)
	if strings.TrimSpace(*lead) == "" {
		fmt.Fprintln(os.Stderr, "escalate-reopen: -lead required")
		os.Exit(2)
	}
	if learning.ReopenEscalation(*lead, *reason) {
		fmt.Println("reopened")
	} else {
		fmt.Println("unchanged")
	}
}

func cmdWallAudit(args []string) {
	fs := flag.NewFlagSet("wall-audit", flag.ExitOnError)
	dryRun := fs.Bool("dry-run", false, "classify previous walls without changing the queue")
	apply := fs.Bool("apply", false, "apply high-confidence reopen/requeue decisions")
	limit := fs.Int("n", 0, "maximum reopen/requeue changes to apply (0 = all)")
	jsonOut := fs.Bool("json", false, "print full JSON result")
	_ = fs.Parse(args)
	opts := learning.WallAuditOptions{Apply: *apply && !*dryRun, Limit: *limit}
	result := learning.AuditWalledEscalations(opts)
	if *jsonOut {
		b, _ := json.MarshalIndent(result, "", "  ")
		fmt.Println(string(b))
		return
	}
	fmt.Printf("wall-audit: rows=%d applied=%d decisions=%s\n", len(result.Entries), result.Applied, formatStringIntMap(result.Counts))
	for _, entry := range result.Entries {
		fmt.Printf("%s\t%s\t%s\t%s\t%s\n", entry.Decision, entry.Category, entry.LeadKey, entry.Surface, entry.Reason)
	}
}

func formatStringIntMap(m map[string]int) string {
	if len(m) == 0 {
		return "{}"
	}
	keys := make([]string, 0, len(m))
	for key := range m {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, key := range keys {
		parts = append(parts, fmt.Sprintf("%s=%d", key, m[key]))
	}
	return strings.Join(parts, ",")
}

func cmdEscalateImpactTier(args []string) {
	fs := flag.NewFlagSet("escalate-impact-tier", flag.ExitOnError)
	lead := fs.String("lead", "", "lead key to update")
	active := fs.Bool("active", true, "whether a confirmed impact-tier change permits resuming a sent package")
	_ = fs.Parse(args)
	if strings.TrimSpace(*lead) == "" {
		fmt.Fprintln(os.Stderr, "escalate-impact-tier: -lead required")
		os.Exit(2)
	}
	if learning.SetEscalationImpactTierChange(*lead, *active) {
		fmt.Printf("impact-tier-change: %t\n", *active)
	} else {
		fmt.Println("unchanged")
	}
}

func cmdEscalateImpactChange(args []string) {
	fs := flag.NewFlagSet("escalate-impact-change", flag.ExitOnError)
	lead := fs.String("lead", "", "lead key to update")
	enabled := fs.Bool("enabled", true, "whether a confirmed impact-tier change permits sent-package re-entry")
	_ = fs.Parse(args)
	if strings.TrimSpace(*lead) == "" {
		fmt.Fprintln(os.Stderr, "escalate-impact-change: -lead required")
		return
	}
	if learning.SetEscalationImpactTierChange(*lead, *enabled) {
		fmt.Println("updated")
	} else {
		fmt.Println("unchanged")
	}
}

func cmdVerifyGate(args []string) {
	for len(args) > 0 && args[0] == "--" {
		args = args[1:]
	}
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "verify-gate: need a command after --")
		os.Exit(2)
	}
	var timeout time.Duration
	args, timeout, _ = normalizeVerifyGateCommand(args)
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "verify-gate: timeout wrapper missing command")
		os.Exit(2)
	}
	if verifyGateNeedsLaunchEnvPreflight(os.Getenv("APPLEWORM_RUN_AUTONOMOUS_LOCKED")) {
		if blocked, detail := verifyGateLaunchEnvPreflight(doctorVictimLaunchEnv); blocked {
			fmt.Fprintln(os.Stderr, detail)
			os.Exit(78)
		}
	}
	if !allowManagedHostQuickLook(os.Getenv("APPLEWORM_ALLOW_MANAGED_HOST_QLMANAGE"), os.Getenv("APPLEWORM_RUN_AUTONOMOUS_LOCKED")) {
		if reason, ok := verifyGateManagedQuickLookBlocker(args); ok {
			fmt.Fprintln(os.Stderr, reason)
			os.Exit(78)
		}
	}
	if os.Getenv("APPLEWORM_ALLOW_VERIFY_GATE_APP_LAUNCH") != "1" {
		if reason, ok := verifyGateLaunchServicesAppLaunchBlocker(args); ok {
			fmt.Fprintln(os.Stderr, reason)
			os.Exit(78)
		}
	}
	lp := verifyGateLockPath()
	if f, err := os.OpenFile(lp, os.O_CREATE|os.O_RDWR, 0o644); err == nil {
		defer f.Close()
		if syscall.Flock(int(f.Fd()), syscall.LOCK_EX) == nil {
			defer syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		}
	}
	var c *exec.Cmd
	var cancel context.CancelFunc
	if timeout > 0 {
		ctx, cf := context.WithTimeout(context.Background(), timeout)
		cancel = cf
		c = exec.CommandContext(ctx, args[0], args[1:]...)
	} else {
		c = exec.Command(args[0], args[1:]...)
	}
	c.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if cancel != nil {
		defer cancel()
	}
	c.Stdin, c.Stdout, c.Stderr = os.Stdin, os.Stdout, os.Stderr
	err := c.Run()
	verifyGateReapProcessGroup(c)
	if err != nil {
		if timeout > 0 && c.ProcessState != nil && !c.ProcessState.Exited() {
			fmt.Fprintf(os.Stderr, "verify-gate: command timed out after %s\n", timeout)
			os.Exit(124)
		}
		if timeout > 0 && strings.Contains(err.Error(), "signal: killed") {
			fmt.Fprintf(os.Stderr, "verify-gate: command timed out after %s\n", timeout)
			os.Exit(124)
		}
		if ee, ok := err.(*exec.ExitError); ok {
			os.Exit(ee.ExitCode())
		}
		fmt.Fprintln(os.Stderr, "verify-gate:", err)
		os.Exit(1)
	}
}

func verifyGateLockPath() string {
	if p := strings.TrimSpace(os.Getenv("APPLEWORM_VERIFY_GATE_LOCK")); p != "" {
		return p
	}
	return filepath.Join(os.TempDir(), "appleworm-verify.lock")
}

func verifyGateReapProcessGroup(c *exec.Cmd) {
	if c == nil || c.Process == nil || c.Process.Pid <= 0 {
		return
	}
	pgid := c.Process.Pid
	_ = syscall.Kill(-pgid, syscall.SIGTERM)
	time.Sleep(250 * time.Millisecond)
	_ = syscall.Kill(-pgid, syscall.SIGKILL)
}

func allowManagedHostQuickLook(override, autonomous string) bool {
	return override == "1" && autonomous != "1"
}

const verifyGateQuickLookManagedHostBlocker = "APPLEWORM_QUICKLOOK_MANAGED_HOST_BLOCKED: qlmanage thumbnail/preview requests are disabled under verify-gate on the managed headless M2 host because they repeatedly fail before target delivery with the sandbox path-filter schema error; use appleworm-mem verify-vm -sip-on or a signed GUI QuickLook producer lane; APPLEWORM_ALLOW_MANAGED_HOST_QLMANAGE=1 is accepted only for an explicit operator control outside an autonomous session"

const verifyGateQuickLookManagedHostClassification = "APPLEWORM_QUICKLOOK_MANAGED_HOST_CLASSIFICATION: record this as failure_class=invalid-command next_action=modify (deterministic managed-host harness-contract refusal before target delivery); it is not a target result and not transient-infra/retry-later, because retrying the same lane on this host is refused identically every time"

func verifyGateManagedQuickLookBlocker(args []string) (string, bool) {
	if !verifyGateCommandLooksLikeQuickLookVictimLaunch(args) {
		return "", false
	}
	msg := verifyGateQuickLookManagedHostBlocker + "\n" + verifyGateQuickLookManagedHostClassification
	if replacement, ok := verifyGateManagedQuickLookReplacement(args); ok {
		msg += "\nAPPLEWORM_QUICKLOOK_MANAGED_HOST_REPLACEMENT: " + replacement
	}
	return msg, true
}

// verify-gate reaps its entire process group with SIGTERM then SIGKILL on exit
// (verifyGateReapProcessGroup). An `open`-launched App-Sandbox .app is a member of
// that group, so the reap kills the GUI producer before it decodes the input and
// writes its container marker: OPEN_RC=0, no marker, no IPS, TARGET_TRIGGER_SENT=0.
// admission_scan.go already documents the measured-good recipe; this guard turns a
// silently-wasted run into a deterministic harness-contract refusal that points at
// that recipe, instead of the hunter re-discovering the SIGTERM trap every cycle.
const verifyGateLaunchServicesAppBlockedMsg = "APPLEWORM_VERIFY_GATE_LAUNCHSERVICES_APP_BLOCKED: verify-gate reaps its whole process group with SIGTERM then SIGKILL on exit, which kills an `open`-launched App-Sandbox .app before it can decode the input and write its marker (OPEN_RC=0, no marker, no fresh IPS, TARGET_TRIGGER_SENT=0). Do NOT wrap a LaunchServices .app launch in verify-gate."

const verifyGateLaunchServicesAppRecipeMsg = "APPLEWORM_VERIFY_GATE_LAUNCHSERVICES_APP_RECIPE: " + adhocProducerLaunchRecipe

const verifyGateLaunchServicesAppClassification = "APPLEWORM_VERIFY_GATE_LAUNCHSERVICES_APP_CLASSIFICATION: record this as failure_class=invalid-command next_action=modify (deterministic harness-contract refusal before target delivery); it is not a target result and not transient-infra/retry-later, because wrapping the same `open .app` launch in verify-gate is refused identically every run. APPLEWORM_ALLOW_VERIFY_GATE_APP_LAUNCH=1 is accepted only for an explicit operator control outside an autonomous session."

func verifyGateLaunchServicesAppLaunchBlocker(args []string) (string, bool) {
	if !verifyGateCommandLooksLikeLaunchServicesAppLaunch(args) {
		return "", false
	}
	return verifyGateLaunchServicesAppBlockedMsg + "\n" + verifyGateLaunchServicesAppRecipeMsg + "\n" + verifyGateLaunchServicesAppClassification, true
}

// verifyGateCommandLooksLikeLaunchServicesAppLaunch detects an `open`-launched GUI
// .app victim through the same bounded-command and shell wrappers verify-gate
// accepts. It deliberately does NOT trip on a plain `open file.ext` (no .app, no
// -a/-b app spec), which does not leave a long-lived GUI process in the group.
func verifyGateCommandLooksLikeLaunchServicesAppLaunch(args []string) bool {
	if len(args) == 0 {
		return false
	}
	if payload, ok := verifyGateBoundedCommandPayload(args); ok {
		return verifyGateCommandLooksLikeLaunchServicesAppLaunch(payload)
	}
	base := filepath.Base(args[0])
	if base == "open" {
		return openArgsLaunchApp(args[1:])
	}
	if verifyGateShellCommandBase(base) {
		for _, script := range verifyGateShellCommandStrings(args[1:]) {
			if shellScriptLooksLikeLaunchServicesAppLaunch(script) {
				return true
			}
		}
	}
	return false
}

// openArgsLaunchApp reports whether an `open` argv launches a GUI application: an
// explicit bundle/app selector (-a/-b) or a positional *.app path. A positional
// non-.app document (open small.ktx) is not an app launch and is not blocked.
func openArgsLaunchApp(args []string) bool {
	for i := 0; i < len(args); i++ {
		switch strings.TrimSpace(args[i]) {
		case "-a", "-b":
			return true
		}
		if strings.HasSuffix(strings.TrimSpace(args[i]), ".app") {
			return true
		}
	}
	return false
}

func shellScriptLooksLikeLaunchServicesAppLaunch(script string) bool {
	fields := strings.Fields(script)
	for i, raw := range fields {
		if filepath.Base(strings.Trim(raw, "'\"")) == "open" {
			if openArgsLaunchApp(fields[i+1:]) {
				return true
			}
		}
	}
	return false
}

// verifyGateManagedQuickLookReplacement derives the SIP-on VM command that replaces a
// blocked managed-host qlmanage victim launch. The payload path and every qlmanage flag
// come from the blocked argv, so the redirect stays derived from the caller's own command
// instead of a hardcoded recipe.
func verifyGateManagedQuickLookReplacement(args []string) (string, bool) {
	argv, ok := verifyGateQuickLookArgv(args)
	if !ok {
		return "", false
	}
	guest := make([]string, 0, len(argv))
	guest = append(guest, "qlmanage")
	poc := ""
	rest := argv[1:]
	for i := 0; i < len(rest); i++ {
		arg := rest[i]
		switch arg {
		case "-o", "-s", "-c", "-r", "-g":
			guest = append(guest, arg)
			if i+1 < len(rest) {
				i++
				guest = append(guest, rest[i])
			}
			continue
		}
		if strings.TrimSpace(arg) == "" {
			continue
		}
		if strings.HasPrefix(arg, "-") || poc != "" {
			guest = append(guest, arg)
			continue
		}
		poc = arg
		guest = append(guest, "{{POC}}")
	}
	if poc == "" {
		return "", false
	}
	return fmt.Sprintf("appleworm-mem verify-vm -sip-on -poc %s -run %q", poc, strings.Join(guest, " ")), true
}

// verifyGateQuickLookArgv unwraps the timeout/bounded-command/shell forms verify-gate
// accepts and returns the underlying qlmanage argv.
func verifyGateQuickLookArgv(args []string) ([]string, bool) {
	if len(args) == 0 {
		return nil, false
	}
	if payload, ok := verifyGateBoundedCommandPayload(args); ok {
		return verifyGateQuickLookArgv(payload)
	}
	if normalized, _, ok := normalizeVerifyGateCommand(args); ok {
		return verifyGateQuickLookArgv(normalized)
	}
	if filepath.Base(args[0]) == "qlmanage" {
		return args, true
	}
	if verifyGateShellCommandBase(filepath.Base(args[0])) {
		for _, script := range verifyGateShellCommandStrings(args[1:]) {
			if argv, ok := qlmanageArgvFromShellScript(script); ok {
				return argv, true
			}
		}
	}
	return nil, false
}

func qlmanageArgvFromShellScript(script string) ([]string, bool) {
	fields := strings.Fields(script)
	for i, raw := range fields {
		token := strings.Trim(raw, "\"'();")
		if filepath.Base(token) != "qlmanage" {
			continue
		}
		if i > 0 {
			prev := filepath.Base(strings.Trim(fields[i-1], "\"'();"))
			if prev == "echo" || prev == "printf" {
				continue
			}
		}
		if !qlmanageVictimLaunchArgs(fields[i+1:]) {
			continue
		}
		argv := make([]string, 0, len(fields)-i)
		for _, f := range fields[i:] {
			argv = append(argv, strings.Trim(f, "\"'();"))
		}
		return argv, true
	}
	return nil, false
}

func verifyGateCommandLooksLikeQuickLookVictimLaunch(args []string) bool {
	if len(args) == 0 {
		return false
	}
	if payload, ok := verifyGateBoundedCommandPayload(args); ok {
		return verifyGateCommandLooksLikeQuickLookVictimLaunch(payload)
	}
	base := filepath.Base(args[0])
	if base == "qlmanage" {
		return qlmanageVictimLaunchArgs(args[1:])
	}
	if verifyGateShellCommandBase(base) {
		for _, script := range verifyGateShellCommandStrings(args[1:]) {
			if shellScriptLooksLikeQuickLookVictimLaunch(script) {
				return true
			}
		}
	}
	return false
}

func verifyGateBoundedCommandPayload(args []string) ([]string, bool) {
	if len(args) == 0 || filepath.Base(args[0]) != "bounded-command.sh" {
		return nil, false
	}
	for i, arg := range args[1:] {
		if arg == "--" {
			payloadStart := i + 2
			if payloadStart < len(args) {
				return args[payloadStart:], true
			}
			return nil, false
		}
	}
	return nil, false
}

func qlmanageVictimLaunchArgs(args []string) bool {
	hasVictimMode := false
	inputs := 0
	for i := 0; i < len(args); i++ {
		arg := strings.TrimSpace(args[i])
		switch arg {
		case "-h", "--help", "-m":
			return false
		case "-t", "-p":
			hasVictimMode = true
			continue
		case "-o", "-s", "-c", "-r", "-g":
			if i+1 < len(args) {
				i++
			}
			continue
		}
		if strings.HasPrefix(arg, "-") {
			continue
		}
		if arg != "" {
			inputs++
		}
	}
	return hasVictimMode && inputs > 0
}

func verifyGateShellCommandBase(base string) bool {
	switch base {
	case "sh", "bash", "zsh":
		return true
	default:
		return false
	}
}

func verifyGateShellCommandStrings(args []string) []string {
	var scripts []string
	for i := 0; i < len(args); i++ {
		if args[i] == "-c" || args[i] == "-lc" {
			if i+1 < len(args) {
				scripts = append(scripts, args[i+1])
			}
			i++
			continue
		}
	}
	return scripts
}

func shellScriptLooksLikeQuickLookVictimLaunch(script string) bool {
	fields := strings.Fields(script)
	for i, raw := range fields {
		token := strings.Trim(raw, "\"'();")
		if filepath.Base(token) != "qlmanage" {
			continue
		}
		if i > 0 {
			prev := filepath.Base(strings.Trim(fields[i-1], "\"'();"))
			if prev == "echo" || prev == "printf" {
				continue
			}
		}
		if qlmanageVictimLaunchArgs(fields[i+1:]) {
			return true
		}
	}
	return false
}

func normalizeVerifyGateCommand(args []string) ([]string, time.Duration, bool) {
	if len(args) < 3 {
		return args, 0, false
	}
	base := filepath.Base(args[0])
	if base != "timeout" && base != "gtimeout" {
		return args, 0, false
	}
	d, consumed, ok := parseTimeoutWrapperArgs(args[1:])
	if !ok || len(args) <= 1+consumed {
		return args, 0, false
	}
	return args[1+consumed:], d, true
}

func parseTimeoutWrapperArgs(args []string) (time.Duration, int, bool) {
	for i := 0; i < len(args); i++ {
		arg := strings.TrimSpace(args[i])
		if arg == "" {
			continue
		}
		if arg == "--" {
			continue
		}
		if strings.HasPrefix(arg, "-") {
			if (arg == "-k" || arg == "--kill-after") && i+1 < len(args) {
				i++
			}
			continue
		}
		d, ok := parseVerifyGateTimeoutDuration(arg)
		return d, i + 1, ok
	}
	return 0, 0, false
}

func parseVerifyGateTimeoutDuration(raw string) (time.Duration, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, false
	}
	if n, err := strconv.ParseFloat(s, 64); err == nil && n > 0 {
		return time.Duration(n * float64(time.Second)), true
	}
	if strings.HasSuffix(s, "d") {
		n, err := strconv.ParseFloat(strings.TrimSuffix(s, "d"), 64)
		if err == nil && n > 0 {
			return time.Duration(n * 24 * float64(time.Hour)), true
		}
		return 0, false
	}
	d, err := time.ParseDuration(s)
	return d, err == nil && d > 0
}

func usage() {
	fmt.Fprint(os.Stderr, `appleworm-mem — experiential memory for the hunt skills

  recall  [-window N]                                 print the memory block to read BEFORE hunting
  observe -surface S -strategy X -outcome O [-novel] [-converted] [-note T] [-lead K] [-target-flag F]
coverage [-class C -method M -location L -build B -gaps -json] [-n N] [-backfill] report hunt coverage / re-discovery candidates
  strategy [-backfill]                                rebuild strategy.json from outcomes.jsonl
  pretarget-repair                                    remove pre-target blocker rows from coverage/strategy aggregates
                                                      score an attempt (O: flagged|crashed|leaked|parsed|hold|rejected|timeout|infra_error|killed-fp)
                                                      flagged = Apple Target Flag captured (Commpage/TCC) — highest-value Gate-0 artifact
                                                      leaked = a captured observable side-effect (info-leak / TCC bypass /
                                                      privileged data the caller cannot otherwise obtain) — a Gate-0 artifact
                                                      killed-fp = record a disproved convincing lead in the false-positive ledger
                                                      (requires -artifact, -disproof AND -build; a disproof that cites a
                                                      guard is valid only on that guard's build, so an unanchored row
                                                      suppresses nothing)
  pick    -surface S -candidates a,b,c [-epsilon F]   choose a strategy (epsilon-greedy bandit)
  promote -format F -file PATH [-note T]              promote a crasher input into the evolving corpus
  seeds   -format F -out DIR                          dump promoted crashers (to mutate from)
  learn   -surface S -claim "..." [-validated] [-reward F]   record a reusable heuristic (deduped)
  suggest [-n N]                                      ranked next-moves: highest-payoff arms + corpus + validated knowledge
  hot-targets [-n N] [-class C] [-json]               scored reachable-parser queue from coverage/outcomes/inventory
  lead-budget [-n N] [-json]                          repeated same-wall blocks; require new method/input before retry
  corpus-hygiene [-max N] [-json]                     prune/report promoted corpus cap per format
  feedback action [-id ID] -lead K -action-type T -cheap-filter C -oracle O -expected-artifact A -stop-rule S [-progress-marker M] [-loop-kind turn|goal|time|proactive] [-loop-trigger user-prompt|lease|timer|schedule|event|feedback-row|resource-delta] [-provenance P] [...]
                                                       record typed proposed action
  feedback observation [-id ID] -lead K -outcome O -oracle-result R -failure-class C -next-action A [-provenance P] -memory-write M [...]
                                                       record typed oracle feedback
  feedback summary [-n N]                              summarize typed action/observation loop hygiene
  feedback issue -source S -label L -detail D [-scope S] [...] record structured APPLEWORM issue feedback
  feedback issues [-n N]                                list structured issue feedback for overseer repair
  feedback reconcile-stale [-lead-prefix P] [-action-type T] [-min-age 90m] [-window-limit N] [-dry-run]
                                                         pair stale killed actions with transient-infra observations
  feedback ingest-logs [-logs a,b] [-n N] [-dry-run]   ingest loop log blockers as typed feedback pairs
  verification-evidence record -command C -exit-code N [-scope S] [-session ID]
                                                       passively record self-change verifier output; masked shell success is rejected
  verification-evidence status [-n N] [-json]           summarize verifier evidence ledger
  subagent-policy check -role R -category C [...]       enforce readonly/checker/mutator category, depth, concurrency, maker/checker limits
  skill-usage record -path skills/X/SKILL.md -action use|view|patch|archive|pin|unpin
                                                       update skill provenance/usage sidecar without mutating the skill
  skill-usage status [-json]                            print skill usage sidecar summary
  hunt-log append -type T [-payload JSON|-payload-file PATH] [-project a,b] [-log PATH]
	hunt-log project -name self_audit_state|submitted_surfaces|focus|primitive_graph|review_manifest|agent_status|provider_calls|agent_tasks [-log data/hunt_events.jsonl] [-out PATH] [-lock-timeout 20s] [-reuse-existing-max-age 2m]
                                                       regenerate a derived read-model with the canonical Go projection
  intervene -tier soft|skill|model -change "..."      record an Overseer self-change + baseline reward (effectiveness check)
  effect                                              judge whether each recorded intervention raised the payoff
  lease   -key K [-ttl N] [-surface S -strategy X -class C -method M -location L] [-override-new-method]
                                                       claim a lead so parallel cycles don't collide or repeat same-wall blocks; hot-target keys infer metadata; prints ok|busy|blocked
  release -key K                                      free a lead lease
  workspace -lead K [-surface S -strategy X -json]   create/print lead dirs; -fact/-related record knowledge; -search queries sibling facts
  ignored-list [-n N]                                 dump ignored submission candidates with gate reasons
  ignored-audit [-n N] [-json]                        surface suspicious ignored rows that need re-audit/HOLD conversion
  ignored-audit record -unix N -lead K -disposition D -note N
mark an ignored-audit row resolved after deterministic re-audit
  ignored-audit reconcile [-n N] [-dry-run]             auto-resolve rows matching submitted surfaces or sent submission dirs
crash-audit [-n N] [-max-files N] [-roots PATHLIST] [-json] scan crash corpus for unresolved Apple victim write/PAC/mitigation candidates
crash-audit record (-row-key K|-path P) -disposition D -note N
mark a crash-audit signature resolved after deterministic IPS/package/Gate-0 review
  webkit-leads scan [-root PATH]... [-artifact PATH]... [-json] ingest WebKit ASan/TSan/Fuzzilli/IPS artifacts into typed lead ledger
  webkit-leads list [-n N] [-json]                    list WebKit sanitizer/crash lead rows with disasm + variant anchors
  memunsafe-radar scan [-root PATH]... [-out PATH] [-import-static] [-limit N] [-json]
                                                       local deterministic macOS memory/state scanner; emits static leads, never proof
  memunsafe-radar list [-artifact PATH] [-n N] [-json] list the latest scanner artifact
  capability-deputies [-json] [-import-static] [-out PATH] [-build B] enumerate App-Sandbox-reachable capability-entitlement holders; emits static leads
  pluginhost-pivot [-json] [-import-static] [-build B]  enumerate disable-library-validation binaries that also carry a tcc.allow* entitlement (apple-target-flags §7 pivot route); emits static leads
  escalate-next -worker W [-ttl N] [-exclude KEY]...   print+lease the next OPEN confirmed lead to resume (empty if none)
  escalate-list [-status open|captured|walled|submitted] dump the depth-first escalation queue as JSON
  escalate-backfill                                    rebuild escalation rows from confirmed findings
  escalate-reconcile [backlog|aliases]                  wall stale open rows no longer backed by active findings; 'backlog' defers zero-attempt rows older than 48h + attempted-but-stalled non-resource-blocked rows (recoverable); 'aliases' applies terminal verdicts to open alias twins and exact KILLED-FP matches
  escalate-close -lead K -wall "<5-field note>"        wall a lead (rejected unless a REAL root-caused hard wall)
  escalate-submit -lead K -ticket OE# [-note "..."] [-as-patched-dup] [-build B]  mark an open escalation terminal-inactive after Apple submission; -as-patched-dup (or a CVE-id lead key) requires a sufficient current-build patch-sufficiency row
  patch-sufficiency record -lead K -build B -verdict V [-patch-present -incomplete-fix-swept -cve C -ticket OE# -location L -evidence P -source-rev R]  record a typed CVE-patch re-verification (sufficient requires BOTH checks)
  patch-sufficiency check -lead K [-build B]            exit 0 iff a sufficient current-build patch-sufficiency row exists
  patch-sufficiency status [-lead K] [-json]            list patch-sufficiency rows
  regression-run -sub enumerate [-build B] [-dry-run]    list leads whose stored PoC should be re-run on the target build
  regression-run -sub run -lead K -poc PATH -trigger PATH [-build B] [-provider P] [-ticket OE#] [-cve C] [-location L] [-dry-run]  re-run a stored PoC and record patch-sufficiency
  symbol-census record -symbol S -build B -verdict V [-device D -gpu-family F -kext K -disasm X -evidence P -lead L]  record a gate-symbol disassembly verdict across GPU families/builds
  symbol-census status [-symbol S] [-json]              list symbol-census rows
  symbol-census reopen-check -symbol S                  exit 0 + list iff the symbol is non-const-false anywhere (dead-code lead must re-open)
  reach-probe -module M -leaf GLOB -workload CMD [-timeout S -build B -lead L]  opt-in (APPLEWORM_FBT_REACH_ENABLED=1) read-only kernel-fbt entry-count oracle: does the leaf execute under the workload? (runtime reach != static reach)
  reach-probe status [-json]                            list leaf-reachability rows
  escalate-reopen -lead K -reason "..."                reopen a false wall without erasing attempt history
  wall-audit [-dry-run|-apply] [-n N] [-json]           classify previous walls and optionally reopen/requeue high-confidence false walls
	escalate-impact-tier -lead K [-active=true|false]     explicitly allow/deny sent-package re-entry after an impact-tier change
	escalate-addendum-close -lead K                       record that sent-ticket progress was reviewed with no impact-tier change (silences the addendum row until new progress)
	escalate-impact-change -lead K [-enabled=true]        compatibility alias for typed sent-package impact change
  verify-gate -- CMD [args...]                        run CMD holding a machine-wide lock (serializes on-target PoCs)
  triage  -ips PATH                                    parse a .ips → JSON {proc,faulting_fn,far,verdict} with the §9d call
  skill-index [-write] [-path data/skill_index.json]  generate/check deterministic skills catalog used by doctor/deploy
  doctor                                               self-check the memory spine (writable/recall/lease/disk); exit!=0 on FAIL
 verify-vm (-run CMD|-smoke) (-sip-off|-sip-on|-base VM) [-lab-config FILE -poc F -build CMD ...] run a PoC or resource smoke in a throwaway tart VM (panic isolates to the VM, not the host)
  lab-resources [-config FILE] (-json|-prompt|-base-demand [-json]|-demand [-json]|-sip-off-base|-sip-on-base|-clone-prefix|-protected-tart-bases|-protected-cve-victim-tart-bases|-refresh-tart-bases ...|-register-protected-tart-base -base-name VM -macos-version V -build B -sip on|off [-role cve-victim] [-notes TEXT]) print/update central lab inventory and typed resource-demand queues; registration is oracle-gated: the named guest must be RUNNING and its own sw_vers/csrutil must match -macos-version/-build/-sip or the write is refused; defaults to config/lab-resources.yaml unless flag/env overrides it
  tart-base-refresh [--force] [--dry-run] [--strict-ipsw] integrated Tart base refresh entrypoint; derives live host build and only treats missing IPSW as terminal when explicitly strict
  diff    -old V -new V [-old-cache P -new-cache P] [-top N] [-refresh]   macOS N-1 -> N dyld diff: ranked patched-function + unpatched-sibling leads (JSON), cached per release pair
  re emit-static-lead -image PATH -function FN -pattern-kind K -required-runtime-artifact TEXT [static fields...]  import typed RE/disasm output as a static lead
  tokens  track -tokens N [-rtk -rtk-savings N -workflow W] | report | total | daily [-date D] | k3-cost [-hours N]   record + report token usage / RTK savings; k3-cost estimates Kimi pay-as-you-go spend from headroom proxy logs
  intel   sync [-since-days N -api-key K] | stats | search [-category C -limit N]   CVE intelligence: pull recent NVD CVEs into a local store + query (bias surface choice)
  research-intel leads|sources|summary|mark|admit|trajectory|verify|proof-note
                                                                          curated public Apple research cues, admission manifest, trajectory gate, CI checks
  bounty-rank leads|rewards [-class C] [-min-reward USD] [-n N]            rank cues by Apple reward ceiling, Target Flag need, and upgrade artifact
  static-lead import|ingest-dir|import-wsolver|list|promote append/list/promote disasm/source-derived hypotheses; never confirmed proof
  yield-plan lanes|for|harness|flags|score|migrate|matrix|stage|analyst|xcode|next|execute [-class C|-cue ID] plan high-yield lane, queue, migration, bonus matrix, stage, rejection, harness, or execute a typed queue intent
  overseer run [-once] [-n N] [-workers N] [-dry-run] [-json]            Go autonomous control loop: select yield queue rows and execute typed intents with bounded goroutines
  chain candidates|gaps|pivots [-json]                                  ranked chains, missing hops, and unverified pivots by marginal EV
  pivot record -id ID -build B -verdict proven|refuted|blocked -artifact REF | pivot list [-json]
  chain suggest|list|compose|record|backfill [-n N]                        track confirmed artifacts as chain nodes and next higher-tier upgrade
  package-lint -dir DIR [-json|-structured-json] [-fix|-fix-zip-only|-migrate-legacy] lint/fix apple/REPORT.md, apple/evidence, and package metadata before Apple upload
  package-quarantine-meta [-root DIR] [-write] [-json]                       report/backfill legacy QUARANTINE_META.json sidecars for quarantined packages
  quarantine-reconcile [-root DIR] [-dry-run] [-json]                       auto-resolve duplicate quarantines and mark live twins of terminal quarantines suppressed
  package-quarantine-repair -dir DIR [-dry-run]                             lint-fix a recoverable quarantined package and promote it back to submissions/
  package-status -dir DIR [-status S] [-note N] [-json]                     set/read local PACKAGE_STATUS.json (draft|triage-ready|submit-ready|gated-review|sent|hold|not-ready|suppressed)
  import  -from DIR                                    merge another machine's hunt knowledge (heuristics + crasher corpus + suppress) into this store; idempotent, skips host-specific bandit state

  env APPLEWORM_LEARNING_DIR overrides the store root (default data/learning)
  env APPLEWORM_DIFF_WORKDIR overrides the variant-diff cache dir (default work/variant-diff)
`)
}

func cmdRecall(args []string) {
	fs := flag.NewFlagSet("recall", flag.ExitOnError)
	window := fs.Int("window", 50, "outcome window")
	_ = fs.Parse(args)
	s := learning.Summary(*window)
	if strings.TrimSpace(s) == "" {
		fmt.Println("(memory empty — nothing learned yet)")
		return
	}
	fmt.Print(s)
	if block := appleCVERecallBlock(8); block != "" {
		fmt.Print(block)
	}
}

// observeMissingFindingReason explains why a finding-asserting observe banked nothing. The Gate-0
// prerequisites it names are the ones recordFinding actually enforces: a novel/converted crash needs
// a fault address, a novel/converted flag/leak needs the captured artifact. Confirmed empirically on
// 2026-07-31 — `observe -outcome leaked -novel` without -evidence returns reward=0.00 and banks
// nothing, while the same call with -evidence returns reward=5.00 and banks.
func observeMissingFindingReason(outcome, far, evidence string) string {
	oc := strings.ToLower(strings.TrimSpace(outcome))
	switch {
	case oc == "crashed" && strings.TrimSpace(far) == "":
		// A FAR is NOT universally required. crashIPSProves is explicitly FAR-independent for a
		// kernel panic (an assertion panic has no fault address by construction) and for a
		// mitigation-detected DoS inside a privileged victim. Ask the same typed predicate the
		// banker used instead of guessing from the empty string: if the artifact already proves,
		// the missing FAR is not why nothing banked, and telling the hunter to supply one sends
		// it after a value that does not exist. Measured 2026-09-03: the NFSv4.1 mbuf
		// double-free banks with far="" and reward=5.00.
		if learning.HasArtifact(learning.AttemptResult{Outcome: "crashed", Evidence: evidence, FAR: far}) {
			break
		}
		return "a novel/converted crash needs a non-zero -far, or an -evidence artifact that proves without one (Gate-0 §9d)"
	case (oc == "leaked" || oc == "flagged") && strings.TrimSpace(evidence) == "":
		return "a novel/converted " + oc + " needs -evidence naming the captured artifact"
	}
	return "already banked/deduped, a suppressed-or-quarantined signature, or an already-submitted surface"
}

// observeStandingProtectionAttribution replaces the catch-all "already banked/deduped, a
// suppressed-or-quarantined signature, or an already-submitted surface" guess with the EXACT
// curated ledger row that refused this artifact, when a standing-protection gate is what fired.
//
// The catch-all is what made a real finding expensive to diagnose: on 2026-09-04 a proven
// distinct-victim Gate-0 crash in root coresymbolicationd printed finding_banked=false and nothing
// else, and recovering the cause took two `go test -overlay` probes into unexported gates plus an
// overseer source request. Thirty more unscoped whole-surface tokens with the same placeholder
// reason remain curated, so that cost was scheduled to recur. Asking the same typed predicates the
// banker used — never re-deriving policy here — turns it into one line of stderr.
func observeStandingProtectionAttribution(r learning.AttemptResult) string {
	oc := strings.ToLower(strings.TrimSpace(r.Outcome))
	if oc == "leaked" {
		if m, ok := learning.SuppressedLeadMatch(r); ok {
			return "suppressed by a curated standing-protection row: " + m.String()
		}
	}
	if oc == "flagged" || oc == "crashed" || oc == "leaked" {
		if m, ok := learning.SubmittedSurfaceMatch(r); ok {
			return "suppressed by a curated standing-protection row: " + m.String()
		}
	}
	return ""
}

func observePreTargetEvidenceError(preTargetBlockedSet, preTargetBlocked bool, evidence string) error {
	if preTargetBlockedSet && strings.TrimSpace(evidence) == "" {
		return fmt.Errorf("-pre-target-blocked=%t requires -evidence naming the preflight blocker or target-admission artifact", preTargetBlocked)
	}
	return nil
}

func observeFindingIntentLeadError(outcome string, novel, converted bool, far, evidence, lead string) error {
	if strings.TrimSpace(lead) != "" {
		return nil
	}
	oc := strings.ToLower(strings.TrimSpace(outcome))
	if !learning.FeedbackOutcomeAssertsFinding(oc) {
		return nil
	}
	if novel || converted || strings.TrimSpace(far) != "" || strings.TrimSpace(evidence) != "" {
		return fmt.Errorf("finding-asserting observe requires -lead when -novel, -converted, -far, or -evidence is present")
	}
	return nil
}

// observeImpactMetricsError validates that measured-impact fields are only used
// when the outcome actually asserts a Gate-0 finding, and that the numbers are
// internally consistent. This keeps severity calibration honest and prevents
// prose-only impact claims from reaching the red-team gate.
func observeImpactMetricsError(oc string, bytesLeaked, rowsExposed, requestsAmplified int64, amplificationFactor, keyHours float64, exfilSink, evidence string) error {
	oc = strings.ToLower(strings.TrimSpace(oc))
	assertsFinding := learning.FeedbackOutcomeAssertsFinding(oc)
	anyMetric := bytesLeaked != 0 || rowsExposed != 0 || requestsAmplified != 0 || amplificationFactor != 0 || keyHours != 0
	if anyMetric && !assertsFinding {
		return fmt.Errorf("impact metrics may only be recorded for finding-asserting outcomes (flagged|crashed|leaked), got %q", oc)
	}
	if amplificationFactor != 0 && amplificationFactor < 1.0 {
		return fmt.Errorf("-impact-amplification-factor must be >= 1.0, got %.2f", amplificationFactor)
	}
	if bytesLeaked != 0 {
		// bytes_leaked requires either a real exfil sink or a crash artifact as evidence.
		sink := strings.TrimSpace(exfilSink)
		hasRealSink := learning.ExfilSinks[sink] && sink != learning.ExfilSinkNone
		hasCrashEvidence := oc == "crashed" && strings.TrimSpace(evidence) != ""
		if !hasRealSink && !hasCrashEvidence {
			return fmt.Errorf("-impact-bytes-leaked requires a real -exfil-sink or a crashed artifact")
		}
	}
	return nil
}

func cmdObserve(args []string) {
	fs := flag.NewFlagSet("observe", flag.ExitOnError)
	surface := fs.String("surface", "", "surface, e.g. fuzz:exr")
	strategy := fs.String("strategy", "", "strategy label")
	outcome := fs.String("outcome", "", "flagged|crashed|leaked|parsed|hold|rejected|timeout|infra_error|killed-fp")
	novel := fs.Bool("novel", false, "first flag/crash/leak on this surface")
	converted := fs.Bool("converted", false, "lead advanced a stage / to higher impact")
	far := fs.String("far", "", "crash fault address (Gate-0 §9d). Required for a novel/converted crash UNLESS the -evidence artifact proves on its own: a kernel panic and a mitigation-detected DoS in a privileged victim are FAR-independent (outcome.go crashIPSProves), and an assertion panic has no FAR by construction")
	evidence := fs.String("evidence", "", "path to / inline proof of a captured Target Flag or side-effect (REQUIRED for a novel/converted flag/leak)")
	note := fs.String("note", "", "freeform note")
	lead := fs.String("lead", "", "stable lead key (== lease slug); unifies lease/escalation/outcome")
	targetFlag := fs.String("target-flag", "", "commpage-user|commpage-kernel|tcc|n/a (informational)")
	componentClass := fs.String("component-class", "", "structured duplicate identity: Apple component/victim class")
	boundary := fs.String("boundary", "", "structured duplicate identity: delivery/privilege boundary")
	requiresPos := fs.String("requires", "", "typed attacker position this lead must be triggered from (omit when not established): "+strings.Join(chainPositionNames(false), "|"))
	grantsPos := fs.String("grants", "", "typed position this lead's primitive grants once exploited (omit when not established): "+strings.Join(chainPositionNames(false), "|"))
	grantRung := fs.String("grant-rung", "", "primitive rung the grant is proven at: "+strings.Join(ips.RungLadder(), "|"))
	grantCapability := fs.String("grant-capability", "", "typed capability the grant gives at its position (file access is not code execution): "+learning.CapabilityVocabulary())
	requiresCapability := fs.String("requires-capability", "", "typed capability this lead needs from the previous link grant (default code-exec locally): "+learning.CapabilityVocabulary())
	interaction := fs.String("interaction", "", "what the victim must do for this hop to fire (chain pricing: one-click/preview cost a tier, multi-step two; unknown is priced as one-click): "+learning.InteractionVocabulary())
	defaultConfig := fs.String("default-config", "", "does this hop work on a stock configuration (non-default costs a tier): "+learning.DefaultConfigVocabulary())
	userVisible := fs.String("user-visible", "", "what the user sees when this hop fires (an approval prompt costs two tiers): "+learning.UserVisibleVocabulary())
	deliveryFlag := fs.String("delivery", "", "typed channel the attacker bytes reach this hop's victim through (feeds the pivot catalog): "+learning.DeliveryVocabulary())
	sipState := fs.String("sip-state", "", "SIP state of the run that produced this hop's artifact: "+learning.SIPStateVocabulary())
	mitigation := fs.String("mitigation", "", "PAC/MIE status of a kernel code-exec hop: "+learning.MitigationVocabulary())
	impactClass := fs.String("impact-class", "", "typed payout-impact class: "+impactClassFlagUsage()+" (optional; otherwise derived from typed fields)")
	primitive := fs.String("primitive", "", "structured duplicate identity: primitive/root cause")
	basePackage := fs.String("base-package", "", "typed link to the SENT package (submissions/<dir>) this lead builds on; enables the sent-ticket addendum lane")
	rootCauseLocation := fs.String("root-cause-location", "", "structured duplicate identity: exact selector/check/parser location")
	class := fs.String("class", "", "coverage bug-class (integer-overflow|type-confusion|parser-memory-safety|...)")
	method := fs.String("method", "", "coverage attack-method (llm-directed-parser-triage|structure-preserving-fuzz|disasm-diff|static-audit|differential|runtime-trace)")
	location := fs.String("location", "", "coverage location binary[:function]; auto-filled from the crash .ips when empty")
	coverageKey := fs.String("coverage-key", "", "exact reachable-parser identity; normally derived from -lead")
	build := fs.String("build", "", "target build exercised by this attempt; defaults to current host build")
	oldBuild := fs.String("old-build", "", "old build of a variant-diff pair for pair-scoped compiler-codegen disproof")
	walled := fs.Bool("walled", false, "this attempt recorded a root-caused hard wall on the cell")
	wallLead := fs.Bool("wall-lead", false, "TYPED opt-in: this observation terminates the LEAD (not just the coverage cell). Without it, `hard_wall:` prose in -note never walls a lead; prefer `escalate-close -lead K -wall \"...\"`")
	attackerUID := fs.Int("attacker-uid", -1, "uid the PoC/harness ran as (Gate-0 boundary; pair with -victim-uid)")
	victimUID := fs.Int("victim-uid", -1, "uid the VICTIM process ran as; equal uids = distinct process but no privilege boundary")
	attackerSandboxed := fs.Bool("attacker-sandboxed", false, "the attacker PoC/harness ran inside the App Sandbox; same-uid victim still crosses a sandbox boundary")
	sandboxImpact := fs.String("sandbox-impact", "", "typed App-Sandbox leak impact: victim-sensitive-data|memory-disclosure|security-state-change|authorization-bypass|attacker-controlled-fixture|boundary-only|unknown")
	entitlementGated := fs.Bool("entitlement-gated", false, "the claimed boundary depends on entitlement or code-signing validation")
	attackerCSPlatformBinary := fs.Bool("attacker-cs-platform-binary", false, "csops reported CS_PLATFORM_BINARY for the actual attacker process; entitlement-gated findings fail closed")
	preTargetBlocked := fs.String("pre-target-blocked", "", "typed prerequisite state: true|false; do not encode this scheduler signal in -note")
	failureSubtype := fs.String("failure-subtype", "", "typed failure refinement, e.g. tart-vm|session-absent|producer-absent")
	crashVerdict := fs.String("crash-verdict", "", "typed §9d/§9f crash class from `appleworm-mem triage` (e.g. controlled-write-candidate|null-deref-dos); resolved from the evidence .ips when omitted")
	exfilSink := fs.String("exfil-sink", "", "typed distinct-victim exfil channel for an OOB/uninit read: "+strings.Join(learning.ExfilSinkNames(), "|")+"; a real kind keeps the lead off the terminal-no-progress fold (OOB-read priority rule). Do not encode this in -note")
	leakSensitivity := fs.String("leak-sensitivity", "", "typed content classification of leaked bytes: "+strings.Join(learning.LeakSensitivityNames(), "|")+"; low-sensitivity folds the leak as Tier-D/NEG even with a real -exfil-sink. Assert AFTER inspecting the bytes; do not encode in -note")
	modelBackend := fs.String("model-backend", "", "agent backend that produced this observation: claude|codex|venice|k3|mlx|human")
	artifact := fs.String("artifact", "", "for killed-fp: what the lead looked like (pattern/sample/hash)")
	disproof := fs.String("disproof", "", "for killed-fp: why it is not a vulnerability")
	disproofClass := fs.String("disproof-class", "", "for killed-fp: typed cause, e.g. compiler-codegen-phantom|misidentified-data-as-code|input-validated-before-use|lifetime-disjoint|same-process-self-boundary|environment-side-effect|unknown")
	costMinutes := fs.Int("cost-minutes", 0, "for killed-fp: minutes spent disproving")
	impactBytesLeaked := fs.Int64("impact-bytes-leaked", 0, "measured bytes leaked to a distinct victim across a real boundary")
	impactRowsExposed := fs.Int64("impact-rows-exposed", 0, "measured rows/data items exposed by a primitive")
	impactRequestsAmplified := fs.Int64("impact-requests-amplified", 0, "measured request/call amplification count")
	impactAmplificationFactor := fs.Float64("impact-amplification-factor", 0, "measured amplification factor (>= 1.0)")
	impactKeyHoursStranded := fs.Float64("impact-key-hours-stranded", 0, "measured key-hours stranded")
	_ = fs.Parse(args)
	if *modelBackend == "" {
		*modelBackend = os.Getenv("APPLEWORM_MODEL_BACKEND")
	}
	if *modelBackend != "" {
		normalized := learning.NormalizeModelBackend(*modelBackend)
		if normalized == "" {
			fmt.Fprintf(os.Stderr, "observe: -model-backend must be one of claude|codex|venice|k3|mlx|human, got %q\n", *modelBackend)
			os.Exit(2)
		}
		*modelBackend = normalized
	}
	if *surface == "" || *outcome == "" {
		fmt.Fprintln(os.Stderr, "observe: -surface and -outcome required")
		os.Exit(2)
	}
	oc := strings.ToLower(strings.TrimSpace(*outcome))
	if oc == "killed-fp" {
		if strings.TrimSpace(*artifact) == "" {
			fmt.Fprintln(os.Stderr, "observe: -outcome killed-fp requires -artifact describing what the lead looked like")
			os.Exit(2)
		}
		if strings.TrimSpace(*disproof) == "" {
			fmt.Fprintln(os.Stderr, "observe: -outcome killed-fp requires -disproof explaining why it is not a vulnerability")
			os.Exit(2)
		}
		// CLAUDE.md wall record (c): the build the wall was proven on. A disproof
		// with no build is unanchored, so the gate can only treat it as a
		// build-bounded HOLD and the arm stays huntable forever. Refuse to mint
		// one instead of silently writing a row that can never suppress.
		if strings.TrimSpace(*build) == "" {
			fmt.Fprintln(os.Stderr, "observe: -outcome killed-fp requires -build naming the exact target build the disproof was read from (a disproof that cites a guard is valid only on that guard's build)")
			os.Exit(2)
		}
		// Every killed-fp must carry a typed disproof-class; an untyped kill suppresses
		// nothing and skews recurrence analytics (160 historical rows had none). Allow
		// "unknown" only as an explicit last resort.
		if strings.TrimSpace(*disproofClass) == "" {
			fmt.Fprintln(os.Stderr, "observe: -outcome killed-fp requires -disproof-class (typed cause, e.g. compiler-codegen-phantom|input-validated-before-use|by-design-constant); pass 'unknown' only as a last resort after enumerating the typed classes - an untyped kill suppresses nothing")
			os.Exit(2)
		}

		// A compiler-codegen-phantom only suppresses future churn when it carries a
		// binary:function location for the differ's benign-codegen suppressor to key on.
		// Refuse to mint an unanchored phantom (no function) that suppresses nothing and
		// re-fires every build (162 of 164 historical codegen-phantoms were unanchored).
		if learning.NormalizeFalsePositiveDisproofClass(*disproofClass) == "compiler-codegen-phantom" && killedFPBenignCodegenSymbol(*location) == "" {
			fmt.Fprintln(os.Stderr, "observe: compiler-codegen-phantom killed-fp requires -location 'binary:function' so the benign-codegen suppressor can key on it; an unanchored phantom suppresses nothing and re-fires every build")
			os.Exit(2)
		}
		err := learning.RecordFalsePositiveClassified(learning.AttemptResult{
			Surface: *surface, Strategy: *strategy, Lead: *lead, Build: *build,
			// Persist the typed coverage anchor the guard above already required.
			// Without this, a codegen-phantom kill that passed the -location guard
			// is still written with an empty location, so fp-suppression-health and
			// the location-keyed provenance suppressor count it unanchored (the
			// "investigate the producer bypassing it" self-audit hint pointed here).
			Class: *class, Method: *method, Location: *location,
		}, *artifact, *disproof, *disproofClass, *costMinutes)
		if err != nil {
			fmt.Fprintf(os.Stderr, "observe: failed to record false positive: %v\n", err)
			os.Exit(1)
		}
		// The false-positive ledger teaches the arm scorer, while the outcome
		// ledger is the typed admission signal for variant-diff yield rows.
		// Keep both on the exact lead and build recorded by this command.
		learning.RecordOutcome(learning.AttemptResult{
			Surface: *surface, Strategy: *strategy, Lead: *lead, Build: *build,
			Outcome: "killed-fp", Note: *disproof,
		})
		fmt.Println("false_positive_recorded=true")
		if line := routeKilledFPToBenignCodegen(*disproofClass, *lead, *location, *disproof, *oldBuild, *build); line != "" {
			fmt.Println(line)
		}
		return
	}
	if strings.EqualFold(strings.TrimSpace(*method), "blind-fuzz") {
		fmt.Fprintln(os.Stderr, "observe: blind-fuzz is banned; use structure-preserving-fuzz with coverage guidance and a decoding seed")
		os.Exit(2)
	}
	// Validate -exfil-sink against the controlled vocabulary and fail closed: an unknown
	// value would be treated as "no real sink" by the fold gate and silently park an
	// OOB-read lead, the exact prose-matching failure the typed field exists to end.
	if s := strings.TrimSpace(*exfilSink); s != "" && !learning.ExfilSinks[s] {
		fmt.Fprintln(os.Stderr, "observe: -exfil-sink must be one of "+strings.Join(learning.ExfilSinkNames(), "|"))
		os.Exit(2)
	}
	// Validate -leak-sensitivity against the controlled vocabulary (fail closed on a typo so a
	// low-sensitivity verdict can never be silently dropped and re-float a NEG leak).
	if s := strings.TrimSpace(*leakSensitivity); s != "" && !learning.LeakSensitivities[s] {
		fmt.Fprintln(os.Stderr, "observe: -leak-sensitivity must be one of "+strings.Join(learning.LeakSensitivityNames(), "|"))
		os.Exit(2)
	}
	preTargetBlockedSet := strings.TrimSpace(*preTargetBlocked) != ""
	preTargetBlockedValue := false
	if preTargetBlockedSet {
		var err error
		preTargetBlockedValue, err = strconv.ParseBool(strings.TrimSpace(*preTargetBlocked))
		if err != nil {
			fmt.Fprintln(os.Stderr, "observe: -pre-target-blocked must be true or false")
			os.Exit(2)
		}
	}
	if err := observePreTargetEvidenceError(preTargetBlockedSet, preTargetBlockedValue, *evidence); err != nil {
		fmt.Fprintf(os.Stderr, "observe: %v\n", err)
		os.Exit(2)
	}
	if err := observeFindingIntentLeadError(oc, *novel, *converted, *far, *evidence, *lead); err != nil {
		fmt.Fprintf(os.Stderr, "observe: %v\n", err)
		os.Exit(2)
	}
	if err := observeImpactMetricsError(oc, *impactBytesLeaked, *impactRowsExposed, *impactRequestsAmplified, *impactAmplificationFactor, *impactKeyHoursStranded, *exfilSink, *evidence); err != nil {
		fmt.Fprintf(os.Stderr, "observe: %v\n", err)
		os.Exit(2)
	}
	loc := *location
	selfHarness := false
	if oc == "crashed" && *evidence != "" {
		if raw, err := os.ReadFile(*evidence); err == nil {
			rep := ips.Parse(string(raw))
			selfHarness = rep.SelfHarness
			if loc == "" && rep.FaultingFn != "" {
				loc = rep.FaultingFn
			}
			*evidence = learning.SnapshotCrashEvidence(*evidence, raw)
		}
	}
	// Count confirmed findings around the call so we can report whether this claim actually banked
	// one, rather than inferring it from policy we would then have to keep in sync.
	bankedBefore := len(learning.ConfirmedFindings())
	if msg := validateObserveRedTeamFlags(*interaction, *defaultConfig, *userVisible, *deliveryFlag, *sipState, *mitigation); msg != "" {
		fmt.Fprintf(os.Stderr, "observe: %s\n", msg)
		os.Exit(2)
	}
	if msg := validateObserveCapabilityFlags(*grantCapability, *requiresCapability); msg != "" {
		fmt.Fprintf(os.Stderr, "observe: %s\n", msg)
		os.Exit(2)
	}
	if msg := validateObservePositionFlags(*requiresPos, *grantsPos, *grantRung); msg != "" {
		fmt.Fprintln(os.Stderr, "observe: "+msg)
		os.Exit(2)
	}
	if strings.TrimSpace(*impactClass) != "" {
		if _, ok := learning.ParseImpactClass(*impactClass); !ok {
			fmt.Fprintf(os.Stderr, "observe: invalid -impact-class %q (want one of %s)\n", *impactClass, impactClassFlagUsage())
			os.Exit(2)
		}
	}
	if strings.TrimSpace(*basePackage) != "" {
		key, err := validateSentBasePackage(addendumPackageRoot, *basePackage)
		if err != nil {
			fmt.Fprintf(os.Stderr, "observe: invalid -base-package: %v\n", err)
			os.Exit(2)
		}
		*basePackage = key
	}
	attempt := learning.AttemptResult{
		Surface: *surface, Strategy: *strategy, Outcome: *outcome,
		Novel: *novel, Converted: *converted, FAR: *far, Evidence: *evidence, Note: *note,
		Lead: *lead, TargetFlag: *targetFlag,
		ComponentClass: *componentClass, Boundary: *boundary, Primitive: *primitive, BasePackage: *basePackage, ImpactClass: *impactClass,
		Requires: strings.TrimSpace(*requiresPos), Grants: strings.TrimSpace(*grantsPos), GrantRung: strings.TrimSpace(*grantRung),
		GrantCapability: strings.TrimSpace(*grantCapability), RequiresCapability: strings.TrimSpace(*requiresCapability),
		Interaction: strings.TrimSpace(*interaction), DefaultConfig: strings.TrimSpace(*defaultConfig), UserVisible: strings.TrimSpace(*userVisible),
		Delivery: strings.TrimSpace(*deliveryFlag), SIPState: strings.TrimSpace(*sipState), Mitigation: strings.TrimSpace(*mitigation),
		RootCauseLocation: *rootCauseLocation,
		Class:             *class, Method: *method, Location: loc, CoverageKey: *coverageKey, Build: *build, Walled: *walled,
		WallLead:    *wallLead,
		SelfHarness: selfHarness,
		// Both uids must be supplied for the boundary check to mean anything; uid 0 is root, so the
		// -1 default (not 0) is what marks "not reported".
		BoundaryUIDsReported:      *attackerUID >= 0 && *victimUID >= 0,
		AttackerUID:               *attackerUID,
		VictimUID:                 *victimUID,
		AttackerSandboxed:         *attackerSandboxed,
		SandboxImpact:             *sandboxImpact,
		EntitlementGated:          *entitlementGated,
		AttackerCSPlatformBinary:  *attackerCSPlatformBinary,
		PreTargetBlocked:          preTargetBlockedValue,
		PreTargetBlockedSet:       preTargetBlockedSet,
		FailureSubtype:            *failureSubtype,
		CrashVerdict:              *crashVerdict,
		ExfilSink:                 *exfilSink,
		LeakSensitivity:           *leakSensitivity,
		ModelBackend:              *modelBackend,
		ImpactBytesLeaked:         *impactBytesLeaked,
		ImpactRowsExposed:         *impactRowsExposed,
		ImpactRequestsAmplified:   *impactRequestsAmplified,
		ImpactAmplificationFactor: *impactAmplificationFactor,
		ImpactKeyHoursStranded:    *impactKeyHoursStranded,
	}
	rw, diag := learning.ObserveWithDiagnostics(attempt)
	banked := len(learning.ConfirmedFindings()) > bankedBefore
	fmt.Printf("reward=%.2f finding_banked=%v\n", rw, banked)
	if w := observeHardWallProseWarning(*note, *wallLead); w != "" {
		fmt.Fprintln(os.Stderr, w)
	}
	// A REFUSED coverage cell used to be a bare discarded bool: the outcome row landed, the reward
	// printed, the command exited 0, and no cell was written. The agent then asserted coverage it
	// never earned (measured: the 2026-09-18 CVE-2026-43686 review filed three `-class lifetime-uaf`
	// rows and zero cells, then claimed the cell existed). Name the rejected triple, name the
	// admissible vocabulary, and exit non-zero so a requeue cannot be believed.
	if diag.CoverageReject != learning.CoverageRejectNone {
		fmt.Fprintln(os.Stderr, observeCoverageRejectMessage(diag))
		if code := coverageRejectExitCode(*class, diag.CoverageReject); code != 0 {
			os.Exit(code)
		}
	}

	// A claim that asserts a real artifact but banks no finding is the silent failure that cost
	// project_kctl_reg_list_kaslr_leak its escalation on 2026-07-31: no finding means
	// escalate-backfill creates no row, escalate-next never resumes the lead, and GATE 0c never
	// forces conversion — while the command still exits 0 and prints a reward like any other call.
	// Say so on stderr, and name the missing Gate-0 prerequisite when that is the likely cause.
	if !banked && (*novel || *converted) && learning.FeedbackOutcomeAssertsFinding(*outcome) {
		oc := strings.ToLower(strings.TrimSpace(*outcome))
		reason := observeMissingFindingReason(oc, *far, *evidence)
		if attr := observeStandingProtectionAttribution(attempt); attr != "" {
			reason = attr
		}
		fmt.Fprintf(os.Stderr,
			"observe: no finding banked for outcome=%s lead=%q — %s. "+
				"Without a finding there is no escalation row, so escalate-next will never resume this lead "+
				"and GATE 0c cannot force conversion.\n",
			oc, strings.TrimSpace(*lead), reason)
		// Fail loud when the reason is a MISSING required Gate-0 artifact field. This stops the
		// loop from silently emitting observe-incomplete commands: the agent sees exit code 2,
		// re-runs with -evidence/-far, and the finding actually banks. Other reasons (already
		// banked/deduped, suppressed signature, submitted surface) are benign and stay exit 0.
		if strings.HasPrefix(reason, "a novel/converted") {
			os.Exit(2)
		}
	}
}

// coverageRejectExitCode maps the TYPED coverage refusal to a process exit code. It switches on the
// refusal enum plus the typed "did the caller assert a class" signal, never on a substring.
//
// The split is MEASURED, not chosen. Replaying ApplyCoverageDefaults over all 13997 rows of the live
// data/learning/outcomes.jsonl: 6286 (44.9%) end with no admissible class and therefore wrote no
// cell. 5534 of those supplied no -class at all — for them coverage is the documented best-effort
// exploration signal ("dropping a cell because an agent forgot -class/-method/-location makes the
// loop less resilient", ApplyCoverageDefaults) — so they get the loud stderr line and keep exit 0;
// failing 45% of observe calls would wedge every runner that shells out to it. The remaining 752
// rows (5.4%) DID assert a class that the ledger then refused in silence. That is the measured
// defect (the CVE-2026-43686 review's three `-class lifetime-uaf` rows), and an assertion the
// ledger rejected must never exit 0.
func coverageRejectExitCode(classFlag string, r learning.CoverageReject) int {
	if r == learning.CoverageRejectNone {
		return 0
	}
	if strings.TrimSpace(classFlag) == "" {
		return 0
	}
	return 3
}

// observeCoverageRejectMessage names the rejected coverage triple AND the admissible vocabulary, so
// the agent can repair the call instead of guessing which of class/method/location/build was wrong.
func observeCoverageRejectMessage(d learning.ObserveDiagnostics) string {
	var detail string
	switch {
	case d.CoverageReject == learning.CoverageRejectInvalidClass && strings.TrimSpace(d.CoverageClass) == "":
		detail = fmt.Sprintf("no -class was supplied and none could be derived from surface/strategy. Pass -class from: %s",
			strings.Join(learning.CoverageClassNames(), ", "))
	case d.CoverageReject == learning.CoverageRejectInvalidClass:
		detail = fmt.Sprintf("-class %q is outside the admissible coverage vocabulary. Admissible classes: %s",
			d.CoverageClass, strings.Join(learning.CoverageClassNames(), ", "))
	case d.CoverageReject == learning.CoverageRejectInvalidMethod:
		detail = fmt.Sprintf("-method %q is outside the admissible coverage vocabulary. Admissible methods: %s",
			d.CoverageMethod, strings.Join(coverageMethodNamesSorted(), ", "))
	case d.CoverageReject == learning.CoverageRejectIncompleteKey && strings.TrimSpace(d.CoverageClass) == "":
		// The dominant live case (5534 of 13997 rows): no -class supplied and salvage could not
		// derive one, so the key is incomplete on the class dimension. Name the vocabulary here too
		// or the agent is told "class is required" without being told what a class may be.
		detail = fmt.Sprintf("the coverage key is incomplete: no -class was supplied and none could be derived from surface/strategy (method=%q build=%q). Pass -class from: %s",
			d.CoverageMethod, d.CoverageBuild, strings.Join(learning.CoverageClassNames(), ", "))
	case d.CoverageReject == learning.CoverageRejectIncompleteKey:
		detail = fmt.Sprintf("the coverage key is incomplete (class=%q method=%q build=%q); -class, -method, -location and -build are all required",
			d.CoverageClass, d.CoverageMethod, d.CoverageBuild)
	default:
		detail = "the coverage store refused the write; data/learning/coverage.json may be unreadable or locked"
	}
	return fmt.Sprintf("observe: coverage cell REJECTED (%s) — %s. "+
		"The outcome row WAS written and the reward above stands, but NO coverage cell exists for this attempt, "+
		"so the class census and every wall record computed from it still show this ground as untried. "+
		"Re-run observe with an admissible coverage triple.", d.CoverageReject, detail)
}

func coverageMethodNamesSorted() []string {
	names := make([]string, 0, len(learning.CoverageMethods))
	for name := range learning.CoverageMethods {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

func cmdPick(args []string) {
	fs := flag.NewFlagSet("pick", flag.ExitOnError)
	surface := fs.String("surface", "", "surface")
	cands := fs.String("candidates", "", "comma-separated strategy candidates")
	epsilon := fs.Float64("epsilon", 0.2, "exploration rate")
	_ = fs.Parse(args)
	list := splitCSV(*cands)
	if *surface == "" || len(list) == 0 {
		fmt.Fprintln(os.Stderr, "pick: -surface and -candidates required")
		os.Exit(2)
	}
	rng := rand.New(rand.NewSource(time.Now().UnixNano()))
	fmt.Println(learning.PickStrategy(*surface, list, *epsilon, rng))
}

func cmdPromote(args []string) {
	fs := flag.NewFlagSet("promote", flag.ExitOnError)
	format := fs.String("format", "", "format key, e.g. exr")
	file := fs.String("file", "", "crasher input path")
	note := fs.String("note", "", "note")
	_ = fs.Parse(args)
	if *format == "" || *file == "" {
		fmt.Fprintln(os.Stderr, "promote: -format and -file required")
		os.Exit(2)
	}
	data, err := os.ReadFile(*file)
	if err != nil {
		fmt.Fprintln(os.Stderr, "promote: read:", err)
		os.Exit(1)
	}
	added, err := learning.PromoteCrasher(*format, data, *note)
	if err != nil {
		fmt.Fprintln(os.Stderr, "promote:", err)
		os.Exit(1)
	}
	state := "duplicate"
	if added {
		state = "added"
	}
	fmt.Printf("%s (%d total for %s)\n", state, learning.CorpusStats(*format), *format)
}

func cmdSeeds(args []string) {
	fs := flag.NewFlagSet("seeds", flag.ExitOnError)
	format := fs.String("format", "", "format key")
	out := fs.String("out", "", "output dir")
	_ = fs.Parse(args)
	if *format == "" || *out == "" {
		fmt.Fprintln(os.Stderr, "seeds: -format and -out required")
		os.Exit(2)
	}
	if err := os.MkdirAll(*out, 0o755); err != nil {
		fmt.Fprintln(os.Stderr, "seeds:", err)
		os.Exit(1)
	}
	seeds := learning.LoadSeeds(*format)
	for i, s := range seeds {
		_ = os.WriteFile(filepath.Join(*out, fmt.Sprintf("seed_%03d", i)), s, 0o644)
	}
	fmt.Printf("%d seeds -> %s\n", len(seeds), *out)
}

func cmdLearn(args []string) {
	fs := flag.NewFlagSet("learn", flag.ExitOnError)
	surface := fs.String("surface", "", "surface")
	claim := fs.String("claim", "", "the reusable heuristic")
	validated := fs.Bool("validated", false, "backed by a real runtime outcome")
	reward := fs.Float64("reward", 0, "associated reward")
	_ = fs.Parse(args)
	if *claim == "" {
		fmt.Fprintln(os.Stderr, "learn: -claim required")
		os.Exit(2)
	}
	recorded, err := learning.RecordLearning(*surface, *claim, *validated, *reward)
	switch {
	case errors.Is(err, learning.ErrNoteEvicted):
		fmt.Fprintln(os.Stderr, "learn: NOT recorded — the note scored below the store cap and was evicted immediately. An unvalidated, zero-reward note is the weakest entry and is dropped by the next learn on a busy host. Record it in a durable ledger, or pass -validated/-reward ONLY if a real runtime outcome backs it.")
		os.Exit(3)
	case err != nil:
		fmt.Fprintf(os.Stderr, "learn: write failed, NOT recorded: %v\n", err)
		os.Exit(1)
	case recorded:
		fmt.Println("recorded (new)")
	default:
		fmt.Println("reinforced (already known)")
	}
}

func cmdSuggest(args []string) {
	fs := flag.NewFlagSet("suggest", flag.ExitOnError)
	n := fs.Int("n", 8, "max moves to suggest")
	_ = fs.Parse(args)
	arms := learning.TopArms(*n)
	if len(arms) == 0 {
		fmt.Println("(no learned arms yet — EXPLORE: pick untried strategies on diff-derived surfaces)")
	} else {
		fmt.Println("REPEAT (highest learned payoff):")
		for _, a := range arms {
			fmt.Printf("  %s / %s — mean %.2f over %d (%d crashes)\n", a.Surface, a.Strategy, a.MeanReward, a.Attempts, a.Crashes)
		}
	}
	if cs := learning.CorpusSummary(); cs != "" {
		fmt.Print("\n" + cs)
	}
	if kn := learning.KnowledgeSummary(); kn != "" {
		fmt.Print("\n" + kn)
	}
	if rc := learning.CoverageReopened(learning.CurrentBuild()); len(rc) > 0 {
		fmt.Printf("\nRE-DISCOVER (covered on an older build â re-hunt on %s):\n", learning.CurrentBuild())
		for i, c := range rc {
			if i >= 8 {
				break
			}
			fmt.Printf("  %s / %s / %s (was %s @%s)\n", c.Class, c.Method, c.Location, c.OutcomeTier, c.Build)
		}
	}
}

func cmdIntervene(args []string) {
	fs := flag.NewFlagSet("intervene", flag.ExitOnError)
	tier := fs.String("tier", "soft", "soft|skill|model|loop")
	change := fs.String("change", "", "what the overseer changed")
	scope := fs.String("scope", "", "win-class or surface substring the change targeted (empty=global); makes effectiveness causal")
	activeFrom := fs.Int64("active-from", 0, "unix time the change takes effect (skills load next session); 0=now")
	_ = fs.Parse(args)
	if *change == "" {
		fmt.Fprintln(os.Stderr, "intervene: -change required")
		os.Exit(2)
	}
	if strings.TrimSpace(*scope) == "" {
		fmt.Fprintln(os.Stderr, "intervene: WARNING — empty -scope measures effect GLOBALLY, which almost always reads NO-HELP (the self-improvement blind spot: a targeted change drowned in the whole-fleet mean). Pass -scope \"<win-class/surface the change targets>\" so `appleworm-mem effect` is causal.")
	}
	if err := learning.ValidateInterventionScope(*scope); err != nil {
		fmt.Fprintf(os.Stderr, "intervene: %v\n", err)
		os.Exit(2)
	}
	iv := learning.RecordInterventionScoped(*tier, *change, *scope, 0, *activeFrom)
	fmt.Printf("recorded [%s] scope=%q baseline mean=%.2f over %d attempts\n", iv.Tier, iv.Scope, iv.BaselineMean, iv.BaselineN)
}

type feedbackIssueCurrentState struct {
	doctorOK                  bool
	doctorLabels              map[string]bool
	doctorDeploySafeLabels    map[string]bool
	pipelineOK                bool
	pipelineAlertFingerprints map[string]bool
	selfAuditOK               bool
	selfAuditKeys             map[string]bool
	selfAuditDetails          map[string]map[string]bool
	selfAuditRoutedKeys       map[string]bool
	capabilityOK              bool
	healthyCapabilityKeys     map[string]bool
	cliOK                     bool
	healthyCLIProbeKeys       map[string]bool
}

const feedbackIssueAllCapabilitiesHealthyKey = "__all_capability_gates_healthy__"
const feedbackIssueAllCLIProbesHealthyKey = "__all_cli_probes_healthy__"

func feedbackIssueCurrentResolver() func(learning.FeedbackRecord) bool {
	head := currentGitHead()
	pipelineAlerts, healthyCaps, pipelineOK := feedbackIssueCurrentPipelineStateWithFallback(filepath.Join("data", "learning", "pipeline_latest.json"), doctorPipelineSnapshotMaxAge, head)
	doctorLabels, doctorDeploySafeLabels, doctorOK := feedbackIssueCurrentDoctorState()
	selfAuditKeys, selfAuditOK := feedbackIssueCurrentSelfAuditKeys()
	selfAuditDetails := feedbackIssueCurrentSelfAuditDetails()
	selfAuditRoutedKeys := feedbackIssueCurrentSelfAuditRoutedKeys()
	cliKeys, cliOK := feedbackIssueCurrentCLIProbeStateWithFallback(filepath.Join("data", "learning", "cli_probe_latest.json"), filepath.Join("logs", "overseer.out"), doctorPipelineSnapshotMaxAge, head)
	return feedbackIssueResolverFromState(feedbackIssueCurrentState{
		doctorOK:                  doctorOK,
		doctorLabels:              doctorLabels,
		doctorDeploySafeLabels:    doctorDeploySafeLabels,
		pipelineOK:                pipelineOK,
		pipelineAlertFingerprints: pipelineAlerts,
		selfAuditOK:               selfAuditOK,
		selfAuditKeys:             selfAuditKeys,
		selfAuditDetails:          selfAuditDetails,
		selfAuditRoutedKeys:       selfAuditRoutedKeys,
		capabilityOK:              pipelineOK,
		healthyCapabilityKeys:     healthyCaps,
		cliOK:                     cliOK,
		healthyCLIProbeKeys:       cliKeys,
	})
}

func feedbackIssueResolverFromState(state feedbackIssueCurrentState) func(learning.FeedbackRecord) bool {
	packageLintResolved := map[string]bool{}
	return func(r learning.FeedbackRecord) bool {
		source := feedbackIssueRecordSource(r)
		switch source {
		case "doctor":
			label := normalizedFeedbackIssueText(r.Target)
			if label == feedbackIssueTartVMHealthLabel && feedbackIssueTartVMHealthGoneOrDeploySafe(state) {
				return true
			}
			return state.doctorOK && label != "" && !state.doctorLabels[label]
		case "verify-vm":
			return feedbackIssueVerifyVMTartIssue(r) && feedbackIssueTartVMHealthGoneOrDeploySafe(state)
		case "pipeline":
			if fp := feedbackIssuePipelineIssueFingerprint(r); fp != "" {
				if feedbackIssueSelfAuditPipelineResolved(fp, state) {
					return true
				}
				if !state.pipelineOK {
					return false
				}
				return !feedbackIssuePipelineFingerprintActive(state.pipelineAlertFingerprints, fp)
			}
			if !state.pipelineOK {
				return false
			}
			if family := feedbackIssuePipelineIssueFamily(r); family != "" {
				return !feedbackIssuePipelineAlertFamilyActive(state.pipelineAlertFingerprints, family)
			}
			return len(state.pipelineAlertFingerprints) == 0
		case "self-audit":
			if label := feedbackIssueDoctorLabelFromSelfAuditMirror(r); label != "" {
				if label == feedbackIssueTartVMHealthLabel && feedbackIssueTartVMHealthGoneOrDeploySafe(state) {
					return true
				}
				return state.doctorOK && !state.doctorLabels[label]
			}
			key := feedbackIssueSelfAuditKey(r)
			if state.selfAuditOK && key != "" && state.selfAuditRoutedKeys[key] {
				return true
			}
			if state.selfAuditOK && key != "" && !state.selfAuditKeys[key] {
				return true
			}
			if state.selfAuditOK && key != "" && state.selfAuditKeys[key] {
				detail := feedbackIssueSelfAuditDetail(r)
				currentDetails := state.selfAuditDetails[key]
				if detail != "" && len(currentDetails) > 0 && !currentDetails[detail] {
					return true
				}
			}
			return false
		case "capability":
			key := feedbackIssueCapabilityKey(r)
			if key != "" {
				return state.capabilityOK && state.healthyCapabilityKeys[key]
			}
			if feedbackIssueGenericCapabilityLoopHealth(r) &&
				state.doctorOK && len(state.doctorLabels) == 0 &&
				state.selfAuditOK && len(state.selfAuditKeys) == 0 {
				return true
			}
			return state.capabilityOK &&
				state.healthyCapabilityKeys[feedbackIssueAllCapabilitiesHealthyKey] &&
				feedbackIssueGenericCapabilityLoopHealth(r)
		case "cli":
			if feedbackIssueFalsePositiveTaxonomyResolved(r) {
				return true
			}
			if feedbackIssueCoverageClassMissingResolved(r) {
				return true
			}
			if !state.cliOK {
				return false
			}
			key := feedbackIssueRecordFingerprint(r)
			if key != "" && state.healthyCLIProbeKeys[key] {
				return true
			}
			return state.healthyCLIProbeKeys[feedbackIssueAllCLIProbesHealthyKey]
		case "package-lint":
			return feedbackIssuePackageLintResolved(r, packageLintResolved)
		case "hunter":
			return feedbackIssueHunterIssueResolved(r)
		case "skill-command-contract":
			return state.selfAuditOK && !state.selfAuditKeys[normalizedFeedbackIssueText("skill-command-contract")]
		case "overseer":
			return feedbackIssueOverseerPriorSourceImplementationResolved(r)
		default:
			return false
		}
	}
}

func feedbackIssueSelfAuditPipelineResolved(fp string, state feedbackIssueCurrentState) bool {
	fp = feedbackIssueCanonicalPipelineFingerprint(fp)
	if !strings.HasPrefix(fp, "self-audit:") || !state.selfAuditOK {
		return false
	}
	key := normalizedFeedbackIssueText(strings.TrimPrefix(fp, "self-audit:"))
	if key == "" {
		return false
	}
	if state.selfAuditRoutedKeys[key] {
		return true
	}
	return !state.selfAuditKeys[key]
}

func feedbackIssueCoverageClassMissingResolved(r learning.FeedbackRecord) bool {
	text := normalizedFeedbackIssueText(strings.Join([]string{
		r.Lead,
		r.Target,
		r.OracleResult,
		r.Input,
		r.ResolutionKey,
		r.FailureClass,
		r.FailureSubtype,
	}, " "))
	if !strings.Contains(text, "coverage-class-missing") && !strings.Contains(text, "invalid-class") {
		return false
	}
	for _, class := range learning.CoverageClassNames() {
		nclass := normalizedFeedbackIssueText(class)
		if nclass == "" {
			continue
		}
		if strings.Contains(text, "-class "+nclass) ||
			strings.Contains(text, "class "+nclass) ||
			strings.Contains(text, nclass+" invalid-class") {
			return true
		}
	}
	return false
}

func feedbackIssueRecordSource(r learning.FeedbackRecord) string {
	source := normalizedFeedbackIssueText(r.Oracle)
	if strings.HasPrefix(source, "skills/") && normalizedFeedbackIssueText(r.Target) == "obsolete-command" {
		return "skill-command-contract"
	}
	if source == "overseer" && feedbackIssueOverseerSelfAuditStaleRecord(r) {
		return "self-audit"
	}
	switch source {
	case "doctor", "pipeline", "self-audit", "capability", "cli", "package-lint", "hunter":
		return source
	}
	key := normalizedFeedbackIssueText(r.ResolutionKey)
	if key == "" {
		key = normalizedFeedbackIssueText(feedbackIssueInputField(r.Input, "resolution_key"))
	}
	lead := normalizedFeedbackIssueText(r.Lead)
	switch {
	case strings.HasPrefix(key, "doctor:") || strings.HasPrefix(lead, "appleworm-issue:doctor-"):
		return "doctor"
	case strings.HasPrefix(key, "verify-vm:") || strings.HasPrefix(lead, "appleworm-issue:verify-vm-"):
		return "verify-vm"
	case strings.HasPrefix(key, "pipeline:") || strings.HasPrefix(lead, "appleworm-issue:pipeline-"):
		return "pipeline"
	case strings.HasPrefix(key, "self-audit:") || strings.HasPrefix(lead, "appleworm-issue:self-audit-"):
		return "self-audit"
	case strings.HasPrefix(key, "capability:") || strings.HasPrefix(lead, "appleworm-issue:capability-"):
		return "capability"
	case strings.HasPrefix(key, "cli:") || strings.HasPrefix(lead, "appleworm-issue:cli-"):
		return "cli"
	case strings.HasPrefix(key, "hunter:") || strings.HasPrefix(lead, "appleworm-issue:hunter-"):
		return "hunter"
	case strings.HasPrefix(key, "package-lint:") ||
		strings.HasPrefix(lead, "appleworm-issue:package-lint-") ||
		strings.HasPrefix(lead, "appleworm-issue:package_lint-"):
		return "package-lint"
	default:
		return source
	}
}

func feedbackIssueOverseerSelfAuditStaleRecord(r learning.FeedbackRecord) bool {
	key := normalizedFeedbackIssueText(r.ResolutionKey)
	if key == "" {
		key = normalizedFeedbackIssueText(feedbackIssueInputField(r.Input, "resolution_key"))
	}
	fp := feedbackIssueRecordFingerprint(r)
	lead := normalizedFeedbackIssueText(r.Lead)
	target := normalizedFeedbackIssueText(r.Target)
	return strings.HasPrefix(key, "overseer:self-audit-stale:") ||
		strings.HasPrefix(fp, "self-audit-stale:") ||
		strings.HasPrefix(lead, "appleworm-issue:overseer-stale_self-audit_") ||
		strings.HasPrefix(target, "stale self-audit ")
}

const feedbackIssueTartVMHealthLabel = "tart vm health"

func feedbackIssueTartVMHealthGoneOrDeploySafe(state feedbackIssueCurrentState) bool {
	if !state.doctorOK {
		return false
	}
	if !state.doctorLabels[feedbackIssueTartVMHealthLabel] {
		return true
	}
	return state.doctorDeploySafeLabels[feedbackIssueTartVMHealthLabel]
}

func feedbackIssueVerifyVMTartIssue(r learning.FeedbackRecord) bool {
	if strings.ToLower(strings.TrimSpace(r.FailureSubtype)) != "tart-vm" {
		return false
	}
	lead := normalizedFeedbackIssueText(r.Lead)
	return strings.HasPrefix(lead, "appleworm-issue:verify-vm-")
}

var (
	feedbackIssueCommitMentionRE             = regexp.MustCompile("(?i)\\b(?:commit\\s+)?`?([0-9a-f]{7,40})`?\\b")
	feedbackIssueCommitRefRE                 = regexp.MustCompile("^[0-9a-f]{7,40}$")
	feedbackIssueSourceVerificationRE        = regexp.MustCompile("(?i)\\b(?:regression|oracle|RED/GREEN|test(?:s|ed|ing)?|verified|verification)\\b")
	feedbackIssueWorkEvidenceArtifactRE      = regexp.MustCompile("(?i)\\b(?:durable reconciliation artifact|artifact|evidence)\\s*:\\s*(?:\\[[^\\]\\n]+\\]\\([^\\)\\n]*/work/[^\\)\\n]+\\)|(?:\\./|[^\\s\\)]*/)?work/)")
	feedbackIssueHunterPreTargetRepeatLeadRE = regexp.MustCompile(`(?i)\bescalate-next\s+re-selected\s+([^\s]+)\s+although\s+pre_target_blocked_set=true\b`)
	feedbackIssueOverseerSourcePrefixes      = []string{"cmd/", "internal/", "runner/", "scripts/", "skills/", "docs/", "config/", "campaigns/"}
)

func feedbackIssueFalsePositiveTaxonomyResolved(r learning.FeedbackRecord) bool {
	for _, key := range []string{r.ResolutionKey, feedbackIssueInputField(r.Input, "resolution_key")} {
		key = strings.TrimSpace(key)
		if !strings.HasPrefix(strings.ToLower(key), "fp-taxonomy:") {
			continue
		}
		class := strings.TrimSpace(key[len("fp-taxonomy:"):])
		if learning.NormalizeFalsePositiveDisproofClass(class) != "" {
			return true
		}
	}
	return false
}

func feedbackIssueHunterIssueResolved(r learning.FeedbackRecord) bool {
	lead := feedbackIssueHunterPreTargetRepeatLead(r)
	if lead == "" {
		return feedbackIssueHunterStaleEscalationMetadataResolved(r)
	}
	return feedbackIssueEscalationPreTargetParked(lead)
}

func feedbackIssueHunterStaleEscalationMetadataResolved(r learning.FeedbackRecord) bool {
	if normalizedFeedbackIssueText(r.Target) != "stale-escalation-metadata" {
		return false
	}
	lead := strings.TrimSpace(feedbackIssueInputField(r.Input, "scope"))
	if lead == "" {
		prefix := "appleworm-issue:hunter-stale-escalation-metadata:"
		if strings.HasPrefix(strings.TrimSpace(r.Lead), prefix) {
			lead = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(r.Lead), prefix))
		}
	}
	if lead == "" {
		return false
	}
	for _, row := range learning.ListEscalations("") {
		if strings.TrimSpace(row.LeadKey) != lead {
			continue
		}
		evidence := strings.TrimSpace(row.Evidence)
		if evidence == "" {
			return false
		}
		if st, err := os.Stat(evidence); err != nil || st.IsDir() {
			return false
		}
		issueText := strings.ToLower(strings.Join([]string{r.Input, r.OracleResult, r.ResolutionKey}, "\n"))
		if strings.Contains(issueText, "obsolete producer-absent") &&
			strings.Contains(strings.ToLower(row.NextMutation), "producer-absent") {
			return false
		}
		return true
	}
	return false
}

func feedbackIssueHunterPreTargetRepeatLead(r learning.FeedbackRecord) string {
	text := strings.Join([]string{r.ResolutionKey, r.Input, r.OracleResult}, "\n")
	for _, match := range feedbackIssueHunterPreTargetRepeatLeadRE.FindAllStringSubmatch(text, -1) {
		if len(match) >= 2 {
			return strings.TrimSpace(match[1])
		}
	}
	return ""
}

func feedbackIssueEscalationPreTargetParked(lead string) bool {
	lead = strings.TrimSpace(lead)
	if lead == "" {
		return false
	}
	for _, row := range learning.ListEscalations("") {
		if strings.TrimSpace(row.LeadKey) != lead {
			continue
		}
		if row.Status != learning.StatusOpen {
			return true
		}
		return row.PreTargetBlockedSet &&
			row.PreTargetBlocked &&
			strings.TrimSpace(row.ResourceBlockerSubtype) != ""
	}
	return false
}

func feedbackIssueOverseerPriorSourceImplementationResolved(r learning.FeedbackRecord) bool {
	return feedbackIssueOverseerPriorSourceImplementationResolvedWithLookup(r, feedbackIssueGitCommitPaths)
}

func feedbackIssueOverseerPriorSourceImplementationResolvedWithLookup(r learning.FeedbackRecord, commitPaths func(string) []string) bool {
	key := normalizedFeedbackIssueText(r.ResolutionKey)
	if key == "" {
		key = normalizedFeedbackIssueText(feedbackIssueInputField(r.Input, "resolution_key"))
	}
	target := normalizedFeedbackIssueText(r.Target)
	if key != "overseer:overseer:memory-only-source-fix" && target != "overseer source fix recorded without source commit" {
		return false
	}
	text := strings.Join([]string{r.OracleResult, r.Input, r.Artifact}, "\n")
	if !feedbackIssueSourceVerificationRE.MatchString(text) {
		return false
	}
	hasWorkEvidenceArtifact := feedbackIssueWorkEvidenceArtifactRE.MatchString(text)
	for _, m := range feedbackIssueCommitMentionRE.FindAllStringSubmatch(text, -1) {
		if len(m) < 2 {
			continue
		}
		sha := strings.ToLower(strings.TrimSpace(m[1]))
		if hasWorkEvidenceArtifact {
			for _, p := range commitPaths(sha) {
				if feedbackIssueOverseerEditableSourcePath(p) {
					return true
				}
			}
		}
		if feedbackIssueOverseerRetirementReceiptReferencesSourceImplementation(sha, commitPaths) {
			return true
		}
	}
	return false
}

type feedbackIssueSourceRequestRetirementReceipt struct {
	Applied                *bool    `json:"applied"`
	DeclaredClosureCommits []string `json:"declared_closure_commits"`
	FixingCommits          []string `json:"fixing_commits"`
	SourceRev              string   `json:"source_rev"`
}

func feedbackIssueOverseerRetirementReceiptReferencesSourceImplementation(sha string, commitPaths func(string) []string) bool {
	data, err := os.ReadFile(filepath.Join("work", "overseer-source-requests", "resolved", "RETIREMENT_RECEIPTS.jsonl"))
	if err != nil {
		return false
	}
	return feedbackIssueOverseerRetirementReceiptReferencesSourceImplementationFromText(sha, string(data), commitPaths)
}

func feedbackIssueOverseerRetirementReceiptReferencesSourceImplementationFromText(sha, receiptText string, commitPaths func(string) []string) bool {
	sha = strings.ToLower(strings.TrimSpace(sha))
	if !feedbackIssueCommitRefRE.MatchString(sha) || strings.TrimSpace(receiptText) == "" {
		return false
	}
	for _, line := range strings.Split(receiptText, "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var receipt feedbackIssueSourceRequestRetirementReceipt
		if err := json.Unmarshal([]byte(line), &receipt); err != nil {
			continue
		}
		if receipt.Applied != nil && !*receipt.Applied {
			continue
		}
		closureShas := feedbackIssueReceiptCommitRefs(append(receipt.DeclaredClosureCommits, receipt.SourceRev))
		matchesClosure := false
		for _, candidate := range closureShas {
			if feedbackIssueSourceRefsMatch(candidate, sha) {
				matchesClosure = true
				break
			}
		}
		if !matchesClosure {
			continue
		}
		for _, fixingSha := range feedbackIssueReceiptCommitRefs(receipt.FixingCommits) {
			if feedbackIssueSourceRefsMatch(fixingSha, sha) {
				continue
			}
			for _, p := range commitPaths(fixingSha) {
				if feedbackIssueOverseerEditableSourcePath(p) {
					return true
				}
			}
		}
	}
	return false
}

func feedbackIssueReceiptCommitRefs(values []string) []string {
	seen := map[string]bool{}
	var refs []string
	for _, value := range values {
		for _, m := range feedbackIssueCommitMentionRE.FindAllStringSubmatch(value, -1) {
			if len(m) < 2 {
				continue
			}
			ref := strings.ToLower(strings.TrimSpace(m[1]))
			if ref != "" && !seen[ref] {
				seen[ref] = true
				refs = append(refs, ref)
			}
		}
	}
	return refs
}

func feedbackIssueSourceRefsMatch(a, b string) bool {
	left := strings.ToLower(strings.TrimSpace(a))
	right := strings.ToLower(strings.TrimSpace(b))
	return len(left) >= 7 && len(right) >= 7 && (strings.HasPrefix(left, right) || strings.HasPrefix(right, left))
}

func feedbackIssueGitCommitPaths(sha string) []string {
	return feedbackIssueGitCommitPathsWithRunner(sha, func(args ...string) ([]byte, error) {
		return exec.Command("git", args...).Output()
	})
}

func feedbackIssueGitCommitPathsWithRunner(sha string, runGit func(args ...string) ([]byte, error)) []string {
	sha = strings.ToLower(strings.TrimSpace(sha))
	if sha == "" || !feedbackIssueCommitRefRE.MatchString(sha) {
		return nil
	}
	if _, err := runGit("cat-file", "-e", sha+"^{commit}"); err != nil {
		return nil
	}
	out, err := runGit("show", "--format=", "--name-only", sha+"^{commit}")
	if err != nil {
		return nil
	}
	var paths []string
	for _, line := range strings.Split(string(out), "\n") {
		p := strings.TrimSpace(line)
		if p != "" {
			paths = append(paths, p)
		}
	}
	return paths
}

func feedbackIssueOverseerEditableSourcePath(p string) bool {
	p = strings.TrimSpace(strings.TrimPrefix(p, "./"))
	for _, prefix := range feedbackIssueOverseerSourcePrefixes {
		if strings.HasPrefix(p, prefix) {
			return true
		}
	}
	return false
}

type feedbackIssueCLIProbeSnapshot struct {
	Unix        int64  `json:"unix"`
	GeneratedAt string `json:"generated_at"`
	Head        string `json:"head"`
	Probes      []struct {
		Name string `json:"name"`
		OK   bool   `json:"ok"`
	} `json:"probes"`
}

func feedbackIssueCurrentCLIProbeStateWithFallback(statePath, logPath string, maxAge time.Duration, currentHead string) (map[string]bool, bool) {
	if keys, ok := feedbackIssueCurrentCLIProbeStateFromFile(statePath, maxAge, currentHead); ok {
		return keys, true
	}
	return feedbackIssueCurrentCLIProbeState(logPath, maxAge, currentHead)
}

func feedbackIssueCurrentCLIProbeStateFromFile(path string, maxAge time.Duration, currentHead string) (map[string]bool, bool) {
	info, err := os.Stat(path)
	if err != nil || info.IsDir() {
		return nil, false
	}
	if maxAge > 0 && time.Since(info.ModTime()) > maxAge {
		return nil, false
	}
	raw, err := os.ReadFile(path)
	if err != nil || len(raw) == 0 {
		return nil, false
	}
	var snapshot feedbackIssueCLIProbeSnapshot
	if err := json.Unmarshal(raw, &snapshot); err != nil {
		return nil, false
	}
	if currentHead = strings.TrimSpace(currentHead); currentHead != "" && strings.TrimSpace(snapshot.Head) != "" && !sameGitHead(snapshot.Head, currentHead) {
		return nil, false
	}
	if maxAge > 0 {
		if snapshot.GeneratedAt != "" {
			generated, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(snapshot.GeneratedAt))
			if err != nil || time.Since(generated) > maxAge || time.Until(generated) > 5*time.Minute {
				return nil, false
			}
		} else if snapshot.Unix > 0 {
			generated := time.Unix(snapshot.Unix, 0)
			if time.Since(generated) > maxAge || time.Until(generated) > 5*time.Minute {
				return nil, false
			}
		}
	}
	keys := map[string]bool{}
	total := 0
	failed := false
	for _, probe := range snapshot.Probes {
		key := normalizedFeedbackIssueFingerprint(probe.Name)
		if key == "" {
			continue
		}
		total++
		if probe.OK {
			keys[key] = true
		} else {
			delete(keys, key)
			failed = true
		}
	}
	if total == 0 {
		return nil, false
	}
	if !failed {
		keys[feedbackIssueAllCLIProbesHealthyKey] = true
	}
	return keys, true
}

func feedbackIssueCurrentCLIProbeState(path string, maxAge time.Duration, currentHead string) (map[string]bool, bool) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, false
	}
	if maxAge > 0 && time.Since(info.ModTime()) > maxAge {
		return nil, false
	}
	raw, err := readFileTail(path, 1024*1024)
	if err != nil || len(raw) == 0 {
		return nil, false
	}
	keys := map[string]bool{}
	sessionMatches := currentHead == ""
	sessionHasProbeState := false
	seenCurrentSession := false
	for _, line := range strings.Split(string(raw), "\n") {
		if head := feedbackIssueOverseerSessionHead(line); head != "" {
			sessionMatches = currentHead == "" || sameGitHead(head, currentHead)
			if sessionMatches {
				seenCurrentSession = true
				sessionHasProbeState = false
			}
			continue
		}
		if !sessionMatches {
			continue
		}
		if ok, matched := feedbackIssueCLIProbeSummaryAllPass(line); matched {
			if !sessionHasProbeState {
				keys = map[string]bool{}
				sessionHasProbeState = true
			}
			if ok {
				keys[feedbackIssueAllCLIProbesHealthyKey] = true
			} else {
				delete(keys, feedbackIssueAllCLIProbesHealthyKey)
			}
			continue
		}
		if key, ok := feedbackIssueCLIProbeLinePass(line); ok {
			if !sessionHasProbeState {
				keys = map[string]bool{}
				sessionHasProbeState = true
			}
			keys[key] = true
		} else if key, fail := feedbackIssueCLIProbeLineFail(line); fail {
			if !sessionHasProbeState {
				keys = map[string]bool{}
				sessionHasProbeState = true
			}
			delete(keys, key)
			delete(keys, feedbackIssueAllCLIProbesHealthyKey)
		}
	}
	if currentHead != "" && !seenCurrentSession {
		return nil, false
	}
	return keys, len(keys) > 0
}

func readFileTail(path string, maxBytes int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	offset := int64(0)
	if maxBytes > 0 && info.Size() > maxBytes {
		offset = info.Size() - maxBytes
	}
	if _, err := f.Seek(offset, io.SeekStart); err != nil {
		return nil, err
	}
	return io.ReadAll(f)
}

func feedbackIssueOverseerSessionHead(line string) string {
	if !strings.Contains(line, "session-start") {
		return ""
	}
	i := strings.Index(line, "head=")
	if i < 0 {
		return ""
	}
	head := strings.TrimSpace(line[i+len("head="):])
	if head == "" {
		return ""
	}
	return strings.Fields(head)[0]
}

func sameGitHead(a, b string) bool {
	a = strings.TrimSpace(a)
	b = strings.TrimSpace(b)
	if a == "" || b == "" {
		return false
	}
	return a == b || strings.HasPrefix(a, b) || strings.HasPrefix(b, a)
}

func feedbackIssueCLIProbeSummaryAllPass(line string) (bool, bool) {
	if !strings.Contains(line, "cli flag probes:") {
		return false, false
	}
	parts := strings.Fields(line)
	for i, part := range parts {
		if strings.Contains(part, "/") {
			left, right, ok := strings.Cut(part, "/")
			if !ok {
				continue
			}
			pass, err1 := strconv.Atoi(strings.TrimSpace(left))
			totalText := strings.TrimRight(strings.TrimSpace(right), ":")
			total, err2 := strconv.Atoi(totalText)
			if err1 == nil && err2 == nil && total > 0 {
				return pass == total && i+1 < len(parts) && strings.EqualFold(parts[i+1], "PASS"), true
			}
		}
	}
	return false, true
}

func feedbackIssueCLIProbeLinePass(line string) (string, bool) {
	return feedbackIssueCLIProbeLineState(line, "PASS")
}

func feedbackIssueCLIProbeLineFail(line string) (string, bool) {
	return feedbackIssueCLIProbeLineState(line, "FAIL")
}

func feedbackIssueCLIProbeLineState(line, state string) (string, bool) {
	fields := strings.Fields(strings.TrimSpace(line))
	for i := 0; i+1 < len(fields); i++ {
		if strings.EqualFold(fields[i], state) && strings.HasSuffix(fields[i+1], ":") {
			key := strings.TrimSuffix(fields[i+1], ":")
			key = normalizedFeedbackIssueFingerprint(key)
			return key, key != ""
		}
	}
	return "", false
}

var feedbackIssueRunLiveDoctor = func(timeout time.Duration) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "doctor")
	cmd.Env = append(os.Environ(), "APPLEWORM_FEEDBACK_ISSUE_LIVE_DOCTOR=1")
	out, err := cmd.CombinedOutput()
	if ctx.Err() != nil {
		return out, ctx.Err()
	}
	return out, err
}

func feedbackIssueCurrentDoctorState() (map[string]bool, map[string]bool, bool) {
	if labels, deploySafe, ok := feedbackIssueDoctorSnapshotState(doctorLaneSnapshotPath(), doctorPipelineSnapshotMaxAge); ok {
		return labels, deploySafe, true
	}
	path := filepath.Join("data", "self_audit_summary.json")
	info, err := os.Stat(path)
	if err == nil && !info.IsDir() && time.Since(info.ModTime()) <= doctorPipelineSnapshotMaxAge {
		text, err := readSelfAuditSummaryText(path)
		if err == nil && strings.TrimSpace(text) != "" {
			// The prose mirror proves only a clean doctor. The lanes it names are never
			// the complete set (WARNs share one line, any FAIL hides them, eight at most),
			// so a named lane defers to a finished live doctor or stays unknown.
			if labels, ok := feedbackIssueDoctorLabelsFromSelfAuditSummary(text); ok && !feedbackIssueDoctorMirrorNeedsLiveCheck(labels) {
				return labels, feedbackIssueDoctorDeploySafeLabelsFromOutput(text), true
			}
		}
	}
	return feedbackIssueLiveDoctorState(feedbackIssueLiveDoctorTimeout)
}

// feedbackIssueDoctorSnapshotState reads the lane set a finished doctor run
// persisted. It lists every lane, so a lane absent from its WARN/FAIL set passed.
func feedbackIssueDoctorSnapshotState(path string, maxAge time.Duration) (map[string]bool, map[string]bool, bool) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, false
	}
	var snapshot doctorLaneSnapshot
	if err := json.Unmarshal(raw, &snapshot); err != nil || snapshot.Version != 1 || len(snapshot.Lanes) == 0 {
		return nil, nil, false
	}
	if time.Since(time.Unix(snapshot.GeneratedUnix, 0)) > maxAge {
		return nil, nil, false
	}
	var text strings.Builder
	for _, lane := range snapshot.Lanes {
		text.WriteString(doctorLaneLine(lane.Status, lane.Label, lane.Detail))
		text.WriteByte('\n')
	}
	return feedbackIssueDoctorLabelsFromOutput(text.String()), feedbackIssueDoctorDeploySafeLabelsFromOutput(text.String()), true
}

func feedbackIssueLiveDoctorState(timeout time.Duration) (map[string]bool, map[string]bool, bool) {
	if strings.TrimSpace(os.Getenv("APPLEWORM_FEEDBACK_ISSUE_LIVE_DOCTOR")) == "1" {
		return nil, nil, false
	}
	out, err := feedbackIssueRunLiveDoctor(timeout)
	if errors.Is(err, context.DeadlineExceeded) {
		// A killed probe printed only the lanes it reached; the rest are unknown, not passed.
		return nil, nil, false
	}
	text := string(out)
	labels := feedbackIssueDoctorLabelsFromOutput(text)
	if len(labels) > 0 || strings.Contains(strings.ToLower(text), "doctor: healthy") || err == nil {
		return labels, feedbackIssueDoctorDeploySafeLabelsFromOutput(text), true
	}
	return nil, nil, false
}

func feedbackIssueDoctorMirrorNeedsLiveCheck(labels map[string]bool) bool {
	return len(labels) > 0
}

func feedbackIssueCurrentDoctorLabels() (map[string]bool, bool) {
	labels, _, ok := feedbackIssueCurrentDoctorState()
	return labels, ok
}

func feedbackIssueCurrentDoctorDeploySafeLabels() map[string]bool {
	_, deploySafe, ok := feedbackIssueCurrentDoctorState()
	if !ok {
		return nil
	}
	return deploySafe
}

func feedbackIssueDoctorLabelsFromSelfAuditSummary(text string) (map[string]bool, bool) {
	trimmed := strings.TrimSpace(text)
	if strings.HasPrefix(strings.ToUpper(trimmed), "HEALTH OK") {
		return map[string]bool{}, true
	}
	labels := feedbackIssueDoctorLabelsFromOutput(text)
	if len(labels) > 0 {
		return labels, true
	}
	if strings.Contains(strings.ToLower(text), "appleworm-mem doctor") {
		// A doctor line naming no lane is an incomplete probe or an exit-only FAIL: unknown, not clean.
		return nil, false
	}
	if strings.HasPrefix(strings.ToUpper(trimmed), "HEALTH ") {
		return map[string]bool{}, true
	}
	return nil, false
}

func feedbackIssueDoctorDeploySafeLabelsFromOutput(text string) map[string]bool {
	labels := map[string]bool{}
	for _, line := range strings.Split(text, "\n") {
		level, label, ok := feedbackIssueDoctorLineLevelLabel(line)
		if !ok || level != "WARN" {
			continue
		}
		if label == feedbackIssueTartVMHealthLabel && feedbackIssueTartVMWarningDeploySafe(line) {
			labels[label] = true
		}
	}
	return labels
}

func feedbackIssueTartVMWarningDeploySafe(line string) bool {
	line = strings.ToLower(line)
	if strings.Contains(line, "guest-readiness transient") || strings.Contains(line, "guest environment proof incomplete") {
		return true
	}
	if strings.Contains(line, "routed blocker=host-exact-guest-agent-source-verify-failed") &&
		strings.Contains(line, "do not retry this source") &&
		strings.Contains(line, "first-boot ipsw") {
		return true
	}
	if !strings.Contains(line, "failure_subtype=tart-vm") {
		return false
	}
	return strings.Contains(line, "run-slot contention") ||
		strings.Contains(line, "tart fleet full") ||
		strings.Contains(line, "number of vms exceeds the system limit")
}

func feedbackIssueDoctorLabelsFromOutput(text string) map[string]bool {
	labels := map[string]bool{}
	for _, line := range strings.Split(text, "\n") {
		if _, label, ok := feedbackIssueDoctorLineLevelLabel(line); ok && label != "" {
			labels[label] = true
		}
	}
	return labels
}

func feedbackIssueDoctorLineLevelLabel(line string) (string, string, bool) {
	line = strings.TrimSpace(line)
	if !strings.HasPrefix(line, "[") {
		if idx := strings.Index(line, "["); idx >= 0 {
			line = strings.TrimSpace(line[idx:])
		} else {
			return "", "", false
		}
	}
	end := strings.Index(line, "]")
	if end <= 1 {
		return "", "", false
	}
	level := strings.ToUpper(strings.TrimSpace(line[1:end]))
	if level != "WARN" && level != "FAIL" && level != "CRIT" {
		return "", "", false
	}
	rest := strings.TrimSpace(line[end+1:])
	cut := len(rest)
	if i := strings.IndexRune(rest, '\u2014'); i >= 0 && i < cut {
		cut = i
	}
	if i := strings.Index(rest, " - "); i >= 0 && i < cut {
		cut = i
	}
	label := normalizedFeedbackIssueText(rest[:cut])
	if label == "" {
		return "", "", false
	}
	return level, label, true
}

func feedbackIssueCurrentSelfAuditKeys() (map[string]bool, bool) {
	raw, err := os.ReadFile(filepath.Join("data", "self_audit_findings.json"))
	if err == nil && len(raw) > 0 {
		var rows []struct {
			Level string `json:"level"`
			Key   string `json:"key"`
		}
		if json.Unmarshal(raw, &rows) == nil {
			keys := map[string]bool{}
			for _, row := range rows {
				level := strings.ToUpper(strings.TrimSpace(row.Level))
				if level == "WARN" || level == "FAIL" || level == "CRIT" {
					if key := normalizedFeedbackIssueText(row.Key); key != "" {
						keys[key] = true
					}
				}
			}
			return keys, true
		}
	}
	text, err := readSelfAuditSummaryText(filepath.Join("data", "self_audit_summary.json"))
	if err != nil {
		return nil, false
	}
	keys := map[string]bool{}
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		upper := strings.ToUpper(line)
		if !strings.HasPrefix(upper, "WARN:") && !strings.HasPrefix(upper, "FAIL:") && !strings.HasPrefix(upper, "CRIT:") {
			continue
		}
		_, rest, _ := strings.Cut(line, ":")
		fields := strings.Fields(strings.TrimSpace(rest))
		if len(fields) > 0 {
			keys[normalizedFeedbackIssueText(fields[0])] = true
		}
	}
	return keys, true
}

func feedbackIssueCurrentSelfAuditDetails() map[string]map[string]bool {
	details := map[string]map[string]bool{}
	raw, err := os.ReadFile(filepath.Join("data", "self_audit_findings.json"))
	if err == nil && len(raw) > 0 {
		var rows []struct {
			Level  string `json:"level"`
			Key    string `json:"key"`
			Detail string `json:"detail"`
		}
		if json.Unmarshal(raw, &rows) == nil {
			for _, row := range rows {
				level := strings.ToUpper(strings.TrimSpace(row.Level))
				if level != "WARN" && level != "FAIL" && level != "CRIT" {
					continue
				}
				addFeedbackIssueSelfAuditDetail(details, row.Key, row.Detail)
			}
			return details
		}
	}
	text, err := readSelfAuditSummaryText(filepath.Join("data", "self_audit_summary.json"))
	if err != nil {
		return details
	}
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		upper := strings.ToUpper(line)
		if !strings.HasPrefix(upper, "WARN:") && !strings.HasPrefix(upper, "FAIL:") && !strings.HasPrefix(upper, "CRIT:") {
			continue
		}
		_, rest, _ := strings.Cut(line, ":")
		rest = strings.TrimSpace(rest)
		fields := strings.Fields(rest)
		if len(fields) == 0 {
			continue
		}
		detail := strings.TrimSpace(strings.TrimPrefix(rest, fields[0]))
		addFeedbackIssueSelfAuditDetail(details, fields[0], detail)
	}
	return details
}

func addFeedbackIssueSelfAuditDetail(details map[string]map[string]bool, key, detail string) {
	nkey := normalizedFeedbackIssueText(key)
	ndetail := feedbackIssueNormalizeSelfAuditDetail(nkey, detail)
	if nkey == "" || ndetail == "" {
		return
	}
	if details[nkey] == nil {
		details[nkey] = map[string]bool{}
	}
	details[nkey][ndetail] = true
}

func feedbackIssueCurrentSelfAuditRoutedKeys() map[string]bool {
	keys := map[string]bool{}
	for _, item := range yieldNextFromSelfAudit() {
		if item.Kind == "exploration-recovery" && item.LeadKey == "self-audit:coverage-flat" {
			keys["exploration"] = true
		}
		if item.Kind == "exploration-recovery" && item.LeadKey == "self-audit:frame" {
			keys["frame"] = true
		}
	}
	return keys
}

type feedbackIssuePipelineSnapshot struct {
	GeneratedAt string `json:"generated_at"`
	Head        string `json:"head"`
	Metrics     struct {
		GeneratedAt     string   `json:"generated_at"`
		Alerts          []string `json:"alerts"`
		CapabilityGates struct {
			Rows []struct {
				Key         string `json:"key"`
				Label       string `json:"label"`
				Configured  string `json:"configured"`
				Present     bool   `json:"present"`
				LatestState string `json:"latest_state"`
			} `json:"rows"`
		} `json:"capability_gates"`
	} `json:"metrics"`
}

func feedbackIssueCurrentPipelineState(path string, maxAge time.Duration, currentHead string) (map[string]bool, map[string]bool, bool) {
	info, err := os.Stat(path)
	if err != nil || info.IsDir() {
		return nil, nil, false
	}
	if maxAge > 0 && time.Since(info.ModTime()) > maxAge {
		return nil, nil, false
	}
	raw, err := os.ReadFile(path)
	if err != nil || len(raw) == 0 {
		return nil, nil, false
	}
	return feedbackIssuePipelineStateFromJSON(raw, maxAge, currentHead)
}

func feedbackIssueCurrentPipelineStateWithFallback(path string, maxAge time.Duration, currentHead string) (map[string]bool, map[string]bool, bool) {
	alerts, healthyCaps, ok := feedbackIssueCurrentPipelineState(path, maxAge, currentHead)
	if ok {
		if feedbackIssueLivePipelineRefreshEnabled() && len(alerts) > 0 {
			liveAlerts, liveCaps, liveOK := feedbackIssueLivePipelineState(maxAge, currentHead)
			if liveOK {
				return liveAlerts, liveCaps, true
			}
		}
		return alerts, healthyCaps, true
	}
	if !feedbackIssueLivePipelineAllowedWhenCacheUnavailable() {
		return alerts, healthyCaps, ok
	}
	return feedbackIssueLivePipelineState(maxAge, currentHead)
}

func feedbackIssueLivePipelineAllowedWhenCacheUnavailable() bool {
	return feedbackIssueLivePipelineRefreshEnabled()
}

func feedbackIssueLivePipelineRefreshEnabled() bool {
	if strings.TrimSpace(os.Getenv(feedbackIssuePipelineMetricsActiveEnv)) == "1" {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(os.Getenv(feedbackIssueLivePipelineEnv))) {
	case "1", "true", "yes", "on":
		return true
	default:
		return false
	}
}

func feedbackIssueLivePipelineState(maxAge time.Duration, currentHead string) (map[string]bool, map[string]bool, bool) {
	if _, err := os.Stat(filepath.Join("runner", "pipeline-metrics.mjs")); err != nil {
		return nil, nil, false
	}
	mem := os.Args[0]
	if abs, err := filepath.Abs(mem); err == nil {
		mem = abs
	}
	js := `import("./runner/pipeline-metrics.mjs").then(m=>{const metrics=m.collectPipelineMetrics({root:process.cwd(),mem:process.argv[1]}); console.log(JSON.stringify({generated_at:new Date().toISOString(),head:process.argv[2]||"",metrics}));}).catch(e=>{console.error(e?.stack||e); process.exit(1);});`
	ctx, cancel := context.WithTimeout(context.Background(), feedbackIssueLivePipelineTimeout())
	defer cancel()
	cmd := exec.CommandContext(ctx, "node", "-e", js, mem, strings.TrimSpace(currentHead))
	cmd.Env = append(os.Environ(), feedbackIssuePipelineMetricsActiveEnv+"=1")
	out, err := cmd.Output()
	if err != nil || len(out) == 0 {
		return nil, nil, false
	}
	return feedbackIssuePipelineStateFromJSON(out, maxAge, currentHead)
}

func feedbackIssueLivePipelineTimeout() time.Duration {
	const fallback = 150 * time.Second
	raw := strings.TrimSpace(os.Getenv(feedbackIssueLivePipelineTimeoutEnv))
	if raw == "" {
		return fallback
	}
	ms, err := strconv.Atoi(raw)
	if err != nil || ms <= 0 {
		return fallback
	}
	return time.Duration(ms) * time.Millisecond
}

func feedbackIssuePipelineStateFromJSON(raw []byte, maxAge time.Duration, currentHead string) (map[string]bool, map[string]bool, bool) {
	var snapshot feedbackIssuePipelineSnapshot
	if err := json.Unmarshal(raw, &snapshot); err != nil {
		return nil, nil, false
	}
	if currentHead = strings.TrimSpace(currentHead); currentHead != "" && strings.TrimSpace(snapshot.Head) != "" && strings.TrimSpace(snapshot.Head) != currentHead {
		return nil, nil, false
	}
	generatedAt := strings.TrimSpace(snapshot.GeneratedAt)
	if generatedAt == "" {
		generatedAt = strings.TrimSpace(snapshot.Metrics.GeneratedAt)
	}
	if maxAge > 0 && generatedAt != "" {
		generated, err := time.Parse(time.RFC3339Nano, generatedAt)
		if err != nil || time.Since(generated) > maxAge || time.Until(generated) > 5*time.Minute {
			return nil, nil, false
		}
	}
	alerts := map[string]bool{}
	for _, alert := range snapshot.Metrics.Alerts {
		if fp := feedbackIssuePipelineAlertFingerprint(alert); fp != "" {
			alerts[feedbackIssueCanonicalPipelineFingerprint(fp)] = true
		}
	}
	healthyCaps := map[string]bool{}
	allCapabilityGatesHealthy := len(snapshot.Metrics.CapabilityGates.Rows) > 0
	for _, row := range snapshot.Metrics.CapabilityGates.Rows {
		if !row.Present || !strings.EqualFold(strings.TrimSpace(row.LatestState), "healthy") {
			allCapabilityGatesHealthy = false
			continue
		}
		for _, token := range feedbackIssueCapabilityTokens(row.Key + " " + row.Label + " " + row.Configured) {
			healthyCaps[token] = true
		}
	}
	if allCapabilityGatesHealthy {
		healthyCaps[feedbackIssueAllCapabilitiesHealthyKey] = true
	}
	return alerts, healthyCaps, true
}

func feedbackIssueRecordFingerprint(r learning.FeedbackRecord) string {
	if fp := feedbackIssueInputField(r.Input, "fingerprint"); fp != "" {
		return normalizedFeedbackIssueFingerprint(fp)
	}
	return ""
}

func feedbackIssuePipelineIssueFingerprint(r learning.FeedbackRecord) string {
	if fp := feedbackIssueInputField(r.Input, "fingerprint"); fp != "" {
		return feedbackIssueCanonicalPipelineFingerprint(fp)
	}
	if fp := feedbackIssueRecordFingerprint(r); fp != "" {
		return fp
	}
	for _, key := range []string{r.ResolutionKey, feedbackIssueInputField(r.Input, "resolution_key")} {
		if fp := feedbackIssuePipelineFingerprintFromResolutionKey(key); fp != "" {
			return fp
		}
	}
	for _, candidate := range feedbackIssuePipelineIssueAlertCandidates(r) {
		if fp := feedbackIssuePipelineIssueFingerprintFromText(candidate); fp != "" {
			return fp
		}
	}
	return ""
}

func feedbackIssuePipelineFingerprintFromResolutionKey(key string) string {
	key = strings.TrimSpace(key)
	if !strings.HasPrefix(strings.ToLower(key), "pipeline:") {
		return ""
	}
	fp := feedbackIssueCanonicalPipelineFingerprint(strings.TrimSpace(key[len("pipeline:"):]))
	if fp == "" || feedbackIssuePipelineAlertFingerprintFamily(fp) == "" {
		return ""
	}
	return fp
}

func feedbackIssuePipelineIssueFamily(r learning.FeedbackRecord) string {
	for _, candidate := range feedbackIssuePipelineIssueAlertCandidates(r) {
		if fp := feedbackIssuePipelineIssueFingerprintFromText(candidate); fp != "" {
			if family := feedbackIssuePipelineAlertFingerprintFamily(fp); family != "" {
				return family
			}
		}
	}
	text := normalizedFeedbackIssueText(strings.Join([]string{
		r.ResolutionKey,
		feedbackIssueInputField(r.Input, "resolution_key"),
		r.Lead,
		r.Target,
		r.FailureClass,
		r.FailureSubtype,
	}, " "))
	switch {
	case strings.Contains(text, "pipeline-hardware-synthesis") ||
		strings.Contains(text, "hardware-synthesis") ||
		strings.Contains(text, "hardware-gate"):
		return "hardware-gated"
	case strings.Contains(text, "pipeline-package") ||
		strings.Contains(text, "package-blocker") ||
		strings.Contains(text, "submission package"):
		return "package"
	case strings.Contains(text, "kernelcache"):
		return "kernelcache"
	case strings.Contains(text, "coverage-flat"):
		return "exploration"
	case strings.Contains(text, "variant"):
		return "variant"
	case strings.Contains(text, "queue"):
		return "queue"
	}
	return ""
}

func feedbackIssuePipelineAlertFamilyActive(fingerprints map[string]bool, family string) bool {
	family = normalizedFeedbackIssueText(family)
	if family == "" {
		return false
	}
	for fp, active := range fingerprints {
		if !active {
			continue
		}
		fp = feedbackIssueCanonicalPipelineFingerprint(fp)
		if feedbackIssuePipelineAlertFingerprintFamily(fp) == family {
			return true
		}
	}
	return false
}

func feedbackIssuePipelineFingerprintActive(fingerprints map[string]bool, fp string) bool {
	fp = feedbackIssueCanonicalPipelineFingerprint(fp)
	if fp == "" {
		return false
	}
	if fingerprints[fp] {
		return true
	}
	for current, active := range fingerprints {
		if active && feedbackIssueCanonicalPipelineFingerprint(current) == fp {
			return true
		}
	}
	if !strings.HasPrefix(fp, "queue-starvation:") || feedbackIssueQueueStarvationFingerprintSpecific(fp) {
		return false
	}
	prefix := fp + ":"
	for current, active := range fingerprints {
		current = feedbackIssueCanonicalPipelineFingerprint(current)
		if active && strings.HasPrefix(current, prefix) {
			return true
		}
	}
	return false
}

func feedbackIssueQueueStarvationFingerprintSpecific(fp string) bool {
	fp = feedbackIssueCanonicalPipelineFingerprint(fp)
	return strings.Contains(fp, ":target:") ||
		strings.Contains(fp, ":behind:") ||
		strings.HasSuffix(fp, ":top") ||
		strings.HasSuffix(fp, ":available")
}

func feedbackIssuePipelineIssueAlertCandidates(r learning.FeedbackRecord) []string {
	return []string{
		feedbackIssueInputField(r.Input, "detail"),
		r.OracleResult,
		feedbackIssueInputField(r.Input, "oracle_result"),
		feedbackIssueInputField(r.Input, "result"),
		feedbackIssueInputField(r.Input, "alert"),
		r.Input,
		r.Target,
		r.ExpectedArtifact,
		r.StopRule,
		r.CheapFilter,
	}
}

func feedbackIssuePipelineIssueFingerprintFromText(text string) string {
	text, hadStatus := feedbackIssuePipelineStripAlertStatus(text)
	if text == "" {
		return ""
	}
	if fp := feedbackIssuePipelineFingerprintFromEmbeddedKey(text); fp != "" {
		return fp
	}
	fp := feedbackIssuePipelineAlertFingerprint(text)
	if fp == "" {
		return ""
	}
	if hadStatus || feedbackIssuePipelineAlertFingerprintFamily(fp) != "" {
		return fp
	}
	return ""
}

func feedbackIssuePipelineStripAlertStatus(text string) (string, bool) {
	text = strings.TrimSpace(feedbackIssueSpaceRE.ReplaceAllString(text, " "))
	hadStatus := false
	for {
		upper := strings.ToUpper(text)
		matched := false
		for _, prefix := range []string{"WARN:", "FAIL:", "CRIT:", "ERROR:"} {
			if strings.HasPrefix(upper, prefix) {
				text = strings.TrimSpace(text[len(prefix):])
				hadStatus = true
				matched = true
				break
			}
		}
		if !matched {
			return text, hadStatus
		}
	}
}

func feedbackIssuePipelineAlertFingerprintFamily(fp string) string {
	fp = normalizedFeedbackIssueFingerprint(fp)
	switch {
	case fp == "":
		return ""
	case strings.HasPrefix(fp, "hardware-gated "):
		return "hardware-gated"
	case strings.HasPrefix(fp, "submission package blockers"):
		return "package"
	case strings.HasPrefix(fp, "macos kernelcache "):
		return "kernelcache"
	case strings.HasPrefix(fp, "macos last-five ") ||
		strings.HasPrefix(fp, "variant ") ||
		strings.HasPrefix(fp, "variant:") ||
		strings.HasPrefix(fp, "missing variant "):
		return "variant"
	case strings.HasPrefix(fp, "queue-starvation:") ||
		strings.HasPrefix(fp, "queue:") ||
		strings.HasPrefix(fp, "queue consistency "):
		return "queue"
	case strings.HasPrefix(fp, "capability-gate:") ||
		strings.HasPrefix(fp, "capability-opportunity:"):
		return "capability"
	case strings.HasPrefix(fp, "exploration:") ||
		strings.HasPrefix(fp, "exploration "):
		return "exploration"
	case strings.HasPrefix(fp, "self-audit:") ||
		strings.HasPrefix(fp, "self-audit "):
		return "self-audit"
	case strings.HasPrefix(fp, "recent-moved-item:"):
		return "recent-moved-item"
	case strings.HasPrefix(fp, "recent log "):
		return "log-telemetry"
	case strings.HasPrefix(fp, "hunter:") ||
		strings.HasPrefix(fp, "hunter "):
		return "hunter"
	case strings.HasPrefix(fp, "feedback ledger debt") ||
		strings.HasPrefix(fp, "recurring-feedback-error:"):
		return "feedback"
	case strings.HasPrefix(fp, "low positive conversion"):
		return "conversion"
	case strings.HasPrefix(fp, "mlx "):
		return "mlx"
	case strings.HasPrefix(fp, "model capability "):
		return "model-capability"
	case strings.HasPrefix(fp, "research-intel "):
		return "research-intel"
	case strings.HasPrefix(fp, "recent intervention "):
		return "history"
	}
	return ""
}

func feedbackIssueInputField(input, key string) string {
	key = strings.ToLower(strings.TrimSpace(key))
	if key == "" {
		return ""
	}
	for _, line := range strings.Split(input, "\n") {
		name, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		if strings.ToLower(strings.TrimSpace(name)) == key {
			return strings.TrimSpace(value)
		}
	}
	return ""
}

func feedbackIssuePackageLintResolved(r learning.FeedbackRecord, cache map[string]bool) bool {
	dir := feedbackIssuePackageLintDir(r)
	if dir == "" {
		return false
	}
	cacheKey := filepath.Clean(dir)
	if cache != nil {
		if resolved, ok := cache[cacheKey]; ok {
			return resolved
		}
	}
	resolved := feedbackIssuePackageLintDirResolved(dir)
	if cache != nil {
		cache[cacheKey] = resolved
	}
	return resolved
}

func feedbackIssuePackageLintDirResolved(dir string) bool {
	if !packageLintFeedbackIssueScope(dir) {
		return true
	}
	seen := false
	for _, candidate := range feedbackIssuePackageLintCandidateDirs(dir) {
		if packageQuarantineResolved(candidate) {
			return true
		}
		if packageQuarantineReasonOnlyNonPackageDir(candidate) {
			return true
		}
		statusRec := readPackageStatusFile(candidate)
		status := statusRec.Status
		if packageStatusSuppressesPackageWork(statusRec) {
			return true
		}
		info, err := os.Stat(candidate)
		if err != nil || !info.IsDir() {
			continue
		}
		seen = true
		target := packageLintTarget(candidate)
		if !target {
			return true
		}
		issues := packageLintIssues(candidate)
		if len(issues) == 0 {
			return true
		}
		if packageLintIssuesAreNonActionableFeedback(status, issues) {
			return true
		}
		if packageIdentityMatchesSubmittedSurface(candidate) {
			return true
		}
	}
	if !seen && feedbackIssuePackageLintSubmissionPath(dir) {
		return true
	}
	return false
}

func feedbackIssuePackageLintDir(r learning.FeedbackRecord) string {
	if key := strings.TrimSpace(r.ResolutionKey); strings.HasPrefix(key, "package-lint:") {
		return feedbackIssuePackageLintDirFromText(key)
	}
	if key := feedbackIssueInputField(r.Input, "resolution_key"); strings.HasPrefix(key, "package-lint:") {
		return feedbackIssuePackageLintDirFromText(key)
	}
	if scope := feedbackIssueInputField(r.Input, "scope"); scope != "" {
		return feedbackIssuePackageLintDirFromText(scope)
	}
	if fp := feedbackIssueRecordFingerprint(r); fp != "" {
		return feedbackIssuePackageLintDirFromText(fp)
	}
	if result := feedbackIssuePackageLintDirFromText(r.OracleResult); result != "" {
		return result
	}
	return ""
}

func feedbackIssuePackageLintDirFromText(text string) string {
	text = strings.TrimSpace(text)
	if text == "" {
		return ""
	}
	for _, prefix := range []string{"package-lint:", "package:"} {
		if strings.HasPrefix(text, prefix) {
			text = strings.TrimSpace(strings.TrimPrefix(text, prefix))
		}
	}
	upper := strings.ToUpper(text)
	for _, prefix := range []string{"FAIL:", "WARN:", "CRIT:"} {
		if strings.HasPrefix(upper, prefix) {
			text = strings.TrimSpace(text[len(prefix):])
			break
		}
	}
	if pkg := feedbackIssueSubmissionPackageRoot(text); pkg != "" {
		return pkg
	}
	return text
}

func feedbackIssueSubmissionPackageRoot(text string) string {
	normalized := strings.ReplaceAll(strings.TrimSpace(text), "\\", "/")
	start := feedbackIssueSubmissionPathStart(normalized)
	if start < 0 {
		return ""
	}
	rest := normalized[start+len("submissions/"):]
	first, rest, ok := feedbackIssueNextPathSegment(rest)
	if !ok {
		return ""
	}
	if first == "quarantine" {
		second, _, ok := feedbackIssueNextPathSegment(rest)
		if !ok {
			return "submissions/quarantine"
		}
		return "submissions/quarantine/" + second
	}
	if rest != "" {
		return ""
	}
	return "submissions/" + first
}

func feedbackIssueSubmissionPathStart(text string) int {
	offset := 0
	for {
		i := strings.Index(text[offset:], "submissions/")
		if i < 0 {
			return -1
		}
		start := offset + i
		if start == 0 || strings.ContainsRune("/= \t\n\r", rune(text[start-1])) {
			return start
		}
		offset = start + len("submissions/")
		if offset >= len(text) {
			return -1
		}
	}
}

func feedbackIssueNextPathSegment(text string) (string, string, bool) {
	if text == "" {
		return "", "", false
	}
	end := len(text)
	for i, r := range text {
		if r == '/' || r == ':' || r == ';' || r == '|' || r == ' ' || r == '\t' || r == '\n' || r == '\r' {
			end = i
			break
		}
	}
	if end == 0 {
		return "", "", false
	}
	segment := strings.TrimSpace(text[:end])
	if segment == "" {
		return "", "", false
	}
	if end < len(text) && text[end] == '/' {
		return segment, text[end+1:], true
	}
	return segment, "", true
}

func feedbackIssuePackageLintCandidateDirs(dir string) []string {
	clean := filepath.Clean(strings.TrimSpace(dir))
	if clean == "." || clean == "" {
		return nil
	}
	candidates := []string{clean}
	if quarantine := feedbackIssuePackageLintQuarantineCandidate(clean); quarantine != "" {
		candidates = append(candidates, quarantine)
	}
	return candidates
}

func feedbackIssuePackageLintQuarantineCandidate(clean string) string {
	parts := strings.Split(filepath.ToSlash(clean), "/")
	for i, part := range parts {
		if part != "submissions" {
			continue
		}
		if i+1 >= len(parts) || parts[i+1] == "quarantine" {
			return ""
		}
		out := append([]string{}, parts[:i+1]...)
		out = append(out, "quarantine", filepath.Base(clean))
		return filepath.FromSlash(strings.Join(out, "/"))
	}
	return ""
}

func feedbackIssuePackageLintSubmissionPath(dir string) bool {
	parts := strings.Split(filepath.ToSlash(filepath.Clean(strings.TrimSpace(dir))), "/")
	for i, part := range parts {
		if part != "submissions" || i+1 >= len(parts) {
			continue
		}
		if parts[i+1] == "quarantine" {
			return i+2 < len(parts) && i+3 == len(parts)
		}
		return i+2 == len(parts)
	}
	return false
}

func feedbackIssueSelfAuditKey(r learning.FeedbackRecord) string {
	fp := feedbackIssueRecordFingerprint(r)
	if strings.HasPrefix(fp, "self-audit:") {
		return normalizedFeedbackIssueText(strings.TrimPrefix(fp, "self-audit:"))
	}
	if strings.HasPrefix(fp, "self-audit-stale:") {
		return normalizedFeedbackIssueText(strings.TrimPrefix(fp, "self-audit-stale:"))
	}
	key := normalizedFeedbackIssueText(r.ResolutionKey)
	if key == "" {
		key = normalizedFeedbackIssueText(feedbackIssueInputField(r.Input, "resolution_key"))
	}
	if strings.HasPrefix(key, "overseer:self-audit-stale:") {
		return normalizedFeedbackIssueText(strings.TrimPrefix(key, "overseer:self-audit-stale:"))
	}
	target := normalizedFeedbackIssueText(r.Target)
	if strings.HasPrefix(target, "stale self-audit ") {
		return strings.TrimSpace(strings.TrimPrefix(target, "stale self-audit "))
	}
	return strings.TrimSpace(strings.TrimPrefix(target, "self-audit "))
}

func feedbackIssueSelfAuditDetail(r learning.FeedbackRecord) string {
	detail := feedbackIssueInputField(r.Input, "detail")
	if detail == "" {
		detail = r.OracleResult
	}
	return feedbackIssueNormalizeSelfAuditDetail(feedbackIssueSelfAuditKey(r), detail)
}

func feedbackIssueNormalizeSelfAuditDetail(key, detail string) string {
	detail = strings.TrimSpace(detail)
	if detail == "" {
		return ""
	}
	if before, after, ok := strings.Cut(detail, ":"); ok && normalizedFeedbackIssueText(before) == key {
		detail = strings.TrimSpace(after)
	}
	return normalizedFeedbackIssueText(detail)
}

func feedbackIssueDoctorLabelFromSelfAuditMirror(r learning.FeedbackRecord) string {
	if !strings.EqualFold(strings.TrimSpace(r.Oracle), "self-audit") {
		return ""
	}
	text := feedbackIssueInputField(r.Input, "detail")
	if text == "" {
		text = r.OracleResult
	}
	return feedbackIssueDoctorLabelFromSelfAuditText(text)
}

func feedbackIssueDoctorLabelFromSelfAuditText(text string) string {
	text = strings.TrimSpace(text)
	if text == "" {
		return ""
	}
	start := -1
	for _, level := range []string{"WARN", "FAIL", "CRIT"} {
		marker := "doctor " + level + ": [" + level + "] "
		if i := strings.Index(text, marker); i >= 0 {
			start = i + len(marker)
			break
		}
	}
	if start < 0 {
		return ""
	}
	label := strings.TrimSpace(text[start:])
	cut := len(label)
	for _, sep := range []string{" — ", " - ", " | ", "\n"} {
		if j := strings.Index(label, sep); j >= 0 && j < cut {
			cut = j
		}
	}
	return normalizedFeedbackIssueText(label[:cut])
}

func feedbackIssueCapabilityKey(r learning.FeedbackRecord) string {
	tokens := feedbackIssueCapabilityTokens(r.Target + " " + feedbackIssueRecordFingerprint(r))
	if len(tokens) == 0 {
		return ""
	}
	return tokens[0]
}

func feedbackIssueGenericCapabilityLoopHealth(r learning.FeedbackRecord) bool {
	if strings.EqualFold(strings.TrimSpace(r.FailureClass), "loop-health") {
		return true
	}
	target := normalizedFeedbackIssueText(r.Target)
	if target == "capability crit" || target == "capability fail" || target == "capability warn" {
		return true
	}
	if strings.HasPrefix(target, "capability ") &&
		(strings.Contains(target, "health warn/crit") ||
			strings.Contains(target, "health warn/fail") ||
			strings.Contains(target, "health fail/crit")) {
		return true
	}
	if strings.HasPrefix(target, "capability health crit") ||
		strings.HasPrefix(target, "capability health fail") ||
		strings.HasPrefix(target, "capability health warn") {
		return true
	}
	if target == "capability" {
		detail := normalizedFeedbackIssueText(r.OracleResult + " " + r.Input)
		return strings.Contains(detail, "health crit") ||
			strings.Contains(detail, "health fail") ||
			strings.Contains(detail, "health warn") ||
			(strings.Contains(detail, "runner hunt-orchestrator.mjs dead") || strings.Contains(detail, "runner hunt-claude.mjs dead"))
	}
	return false
}

func feedbackIssueCapabilityTokens(text string) []string {
	text = normalizedFeedbackIssueText(text)
	var tokens []string
	add := func(token string) {
		for _, existing := range tokens {
			if existing == token {
				return
			}
		}
		tokens = append(tokens, token)
	}
	if strings.Contains(text, "verify-vm") {
		add("verify-vm")
	}
	if strings.Contains(text, "sip-on") || strings.Contains(text, "sip off") || strings.Contains(text, "sip-off") || strings.Contains(text, "tart") {
		add("tart")
	}
	if strings.Contains(text, "ipsw") || strings.Contains(text, "variant-diff") {
		add("variant-diff")
	}
	if strings.Contains(text, "lab resources") || strings.Contains(text, "lab-resources") {
		add("lab-resources")
	}
	return tokens
}

func normalizedFeedbackIssueFingerprint(text string) string {
	return strings.ToLower(strings.TrimSpace(text))
}

func feedbackIssueCanonicalPipelineFingerprint(text string) string {
	text = strings.TrimSpace(text)
	if text == "" {
		return ""
	}
	fp := normalizedFeedbackIssueFingerprint(text)
	if feedbackIssueStructuredPipelineFingerprint(fp) {
		return fp
	}
	return feedbackIssueNormalizeAlertPart(text)
}

func feedbackIssueStructuredPipelineFingerprint(fp string) bool {
	fp = normalizedFeedbackIssueFingerprint(fp)
	return strings.HasPrefix(fp, "queue-starvation:") ||
		strings.HasPrefix(fp, "queue:") ||
		strings.HasPrefix(fp, "variant:") ||
		strings.HasPrefix(fp, "hardware-gated:") ||
		strings.HasPrefix(fp, "package:") ||
		strings.HasPrefix(fp, "kernelcache:") ||
		strings.HasPrefix(fp, "capability-gate:") ||
		strings.HasPrefix(fp, "capability-opportunity:") ||
		strings.HasPrefix(fp, "recurring-feedback-error:") ||
		strings.HasPrefix(fp, "recent-moved-item:") ||
		strings.HasPrefix(fp, "exploration:") ||
		strings.HasPrefix(fp, "self-audit:")
}

func normalizedFeedbackIssueText(text string) string {
	return strings.ToLower(strings.Join(strings.Fields(strings.TrimSpace(text)), " "))
}

var (
	feedbackIssueCapabilityGateAlertRE        = regexp.MustCompile(`(?i)^capability gate ([^:]+):`)
	feedbackIssueCapabilityOpportunityAlertRE = regexp.MustCompile(`(?i)^capability opportunity ([A-Za-z0-9._/-]+)\b`)
	feedbackIssueRecurringFeedbackAlertRE     = regexp.MustCompile(`(?i)^recurring feedback error \d+x/\d+\s+leads:\s*(.+)$`)
	feedbackIssueQueueStarvationAlertRE       = regexp.MustCompile(`(?i)^queue starvation:\s*([A-Za-z0-9._/-]+)(?:\s+target=("(?:\\.|[^"\\])*"|[^\s;]+))?`)
	feedbackIssueQueueStarvationBehindRE      = regexp.MustCompile(`(?i)\bbehind\s+([^;]+)`)
	feedbackIssueRecentMovedAlertRE           = regexp.MustCompile(`(?i)^recent moved-item review\s+([^:]+):(?:\s+([^\s]+))?`)
	feedbackIssueSelfAuditAlertRE             = regexp.MustCompile(`(?i)^self-audit\s+(?:WARN|CRIT|FAIL)\s+\[([^\]]+)\]:`)
	feedbackIssuePipelineTokenRE              = regexp.MustCompile(`(?i)\bpipeline:([A-Za-z0-9._/-]+(?::[A-Za-z0-9._/-]+)*)`)
	feedbackIssueLongHexRE                    = regexp.MustCompile(`(?i)\b[0-9a-f]{7,}\b`)
	feedbackIssueHexRE                        = regexp.MustCompile(`(?i)0x[0-9a-f]+`)
	feedbackIssuePathRE                       = regexp.MustCompile(`(^|[\s=:(\["'])/\S+`)
	feedbackIssueOrdinalRE                    = regexp.MustCompile(`#\d+`)
	feedbackIssueNumberRE                     = regexp.MustCompile(`\b\d+(?:\.\d+)?(?:x|ms|s|m|h|gb|%)?\b`)
	feedbackIssueSpaceRE                      = regexp.MustCompile(`\s+`)
)

func feedbackIssuePipelineAlertFingerprint(alert string) string {
	text := strings.TrimSpace(feedbackIssueSpaceRE.ReplaceAllString(alert, " "))
	if text == "" {
		return ""
	}
	if m := feedbackIssueSelfAuditAlertRE.FindStringSubmatch(text); len(m) > 1 {
		return "self-audit:" + normalizedFeedbackIssueText(m[1])
	}
	if m := feedbackIssueCapabilityGateAlertRE.FindStringSubmatch(text); len(m) > 1 {
		return "capability-gate:" + normalizedFeedbackIssueText(m[1])
	}
	if m := feedbackIssueCapabilityOpportunityAlertRE.FindStringSubmatch(text); len(m) > 1 {
		return "capability-opportunity:" + normalizedFeedbackIssueText(m[1])
	}
	if m := feedbackIssueRecurringFeedbackAlertRE.FindStringSubmatch(text); len(m) > 1 {
		return "recurring-feedback-error:" + feedbackIssueNormalizeAlertPart(m[1])
	}
	if m := feedbackIssueQueueStarvationAlertRE.FindStringSubmatch(text); len(m) > 1 {
		kind := normalizedFeedbackIssueText(m[1])
		if len(m) > 2 {
			if target := feedbackIssueParseQuotedToken(m[2]); target != "" {
				return "queue-starvation:" + kind + ":target:" + normalizedFeedbackIssueText(target)
			}
		}
		if behind := feedbackIssueQueueStarvationBehindRE.FindStringSubmatch(text); len(behind) > 1 {
			return "queue-starvation:" + kind + ":behind:" + normalizedFeedbackIssueText(behind[1])
		}
		low := strings.ToLower(text)
		if strings.Contains(low, "at top of yield queue") {
			return "queue-starvation:" + kind + ":top"
		}
		if strings.Contains(low, "available") {
			return "queue-starvation:" + kind + ":available"
		}
		return "queue-starvation:" + kind
	}
	if m := feedbackIssueRecentMovedAlertRE.FindStringSubmatch(text); len(m) > 1 {
		fingerprint := "recent-moved-item:" + feedbackIssueNormalizeAlertPart(m[1])
		if len(m) > 2 && strings.TrimSpace(m[2]) != "" {
			fingerprint += ":" + feedbackIssueNormalizeAlertPart(m[2])
		}
		return fingerprint
	}
	if strings.HasPrefix(strings.ToLower(text), "exploration coverage-flat") {
		return "exploration:coverage-flat"
	}
	if strings.HasPrefix(strings.ToLower(text), "variant actionable unmapped not queued") {
		return "variant:actionable-unmapped-not-queued"
	}
	return feedbackIssueNormalizeAlertPart(text)
}

func feedbackIssuePipelineFingerprintFromEmbeddedKey(text string) string {
	for _, m := range feedbackIssuePipelineTokenRE.FindAllStringSubmatch(text, -1) {
		if len(m) < 2 {
			continue
		}
		fp := feedbackIssueCanonicalPipelineFingerprint(m[1])
		if fp != "" && feedbackIssuePipelineAlertFingerprintFamily(fp) != "" {
			return fp
		}
	}
	return ""
}

func feedbackIssueParseQuotedToken(token string) string {
	token = strings.TrimSpace(token)
	if token == "" {
		return ""
	}
	if strings.HasPrefix(token, `"`) {
		if unquoted, err := strconv.Unquote(token); err == nil {
			return strings.TrimSpace(unquoted)
		}
		return strings.Trim(strings.TrimSpace(token), `"`)
	}
	return token
}

func feedbackIssueNormalizeAlertPart(text string) string {
	text = strings.ToLower(strings.TrimSpace(text))
	text = feedbackIssueHexRE.ReplaceAllString(text, "0xh")
	text = feedbackIssueLongHexRE.ReplaceAllString(text, "h")
	text = feedbackIssuePathRE.ReplaceAllString(text, "${1}p")
	text = feedbackIssueOrdinalRE.ReplaceAllString(text, "#n")
	text = feedbackIssueNumberRE.ReplaceAllString(text, "n")
	text = feedbackIssueSpaceRE.ReplaceAllString(text, " ")
	if len(text) > 160 {
		text = text[:160]
	}
	return strings.TrimSpace(text)
}

func cmdFeedback(args []string) {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "feedback: action|observation|summary|issue|issues required")
		os.Exit(2)
	}
	switch args[0] {
	case "summary":
		fs := flag.NewFlagSet("feedback summary", flag.ExitOnError)
		n := fs.Int("n", 80, "recent records to summarize; <=0 means all")
		healthProbe := fs.Bool("health-probe", false, "validate command flags without scanning the feedback ledger")
		_ = fs.Parse(args[1:])
		if *healthProbe {
			fmt.Printf("feedback summary health probe: n=%d\n", *n)
			return
		}
		fmt.Print(learning.FeedbackSummary(*n))
	case "issues":
		fs := flag.NewFlagSet("feedback issues", flag.ExitOnError)
		n := fs.Int("n", 20, "recent structured issue records to show")
		jsonOut := fs.Bool("json", false, "emit structured active/resolved issue records")
		_ = fs.Parse(args[1:])
		if *jsonOut {
			if err := json.NewEncoder(os.Stdout).Encode(learning.FeedbackIssueListFiltered(*n, feedbackIssueCurrentResolver())); err != nil {
				fmt.Fprintln(os.Stderr, "feedback issues:", err)
				os.Exit(1)
			}
			return
		}
		fmt.Print(learning.FeedbackIssueSummaryFiltered(*n, feedbackIssueCurrentResolver()))
	case "issue":
		fs := flag.NewFlagSet("feedback issue", flag.ExitOnError)
		source := fs.String("source", "", "issue source: doctor|self-audit|pipeline|capability|cli|overseer")
		severity := fs.String("severity", "WARN", "WARN|FAIL|CRIT|INFO")
		label := fs.String("label", "", "stable issue label")
		scope := fs.String("scope", "", "optional issue scope such as a package dir or campaign id")
		detail := fs.String("detail", "", "exact observed issue detail")
		fingerprint := fs.String("fingerprint", "", "optional stable dedupe key for dynamic issue details")
		resolutionKey := fs.String("resolution-key", "", "stable typed key used by a newer oracle observation to retire this issue")
		context := fs.String("context", "", "why this issue matters and current system state")
		reproduce := fs.String("reproduce", "", "exact command or steps to reproduce the issue")
		resolver := fs.String("resolver", "", "how APPLEWORM should resolve or prove non-auto-resolvable")
		verify := fs.String("verify", "", "exact command or condition proving the issue is resolved")
		evidence := fs.String("evidence", "", "evidence path/command/source")
		_ = fs.Parse(args[1:])
		wrote, err := learning.RecordFeedbackIssue(learning.FeedbackIssue{
			Source:        *source,
			Severity:      *severity,
			Label:         *label,
			Scope:         *scope,
			Detail:        *detail,
			Fingerprint:   *fingerprint,
			ResolutionKey: *resolutionKey,
			Context:       *context,
			Reproduce:     *reproduce,
			Resolver:      *resolver,
			Verify:        *verify,
			Evidence:      *evidence,
		})
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		if wrote {
			fmt.Println("recorded feedback issue")
		} else {
			fmt.Println("feedback issue already recorded recently")
		}
	case "reconcile-stale":
		fs := flag.NewFlagSet("feedback reconcile-stale", flag.ExitOnError)
		leadPrefix := fs.String("lead-prefix", "", "only reconcile actions whose lead starts with this prefix; empty matches all")
		actionType := fs.String("action-type", "", "only reconcile actions with this action type; empty matches all")
		minAge := fs.Duration("min-age", 90*time.Minute, "minimum age before an unobserved action is stale")
		limit := fs.Int("limit", 0, "maximum stale actions to reconcile; <=0 means all")
		windowLimit := fs.Int("window-limit", 0, "only inspect last N feedback records; <=0 means all")
		dryRun := fs.Bool("dry-run", false, "list candidates without writing observations")
		reason := fs.String("reason", "", "oracle-result reason for the synthetic observation")
		_ = fs.Parse(args[1:])
		res, err := learning.ReconcileStaleFeedbackActions(learning.FeedbackReconcileOptions{
			LeadPrefix:  *leadPrefix,
			ActionType:  *actionType,
			MinAge:      *minAge,
			Limit:       *limit,
			WindowLimit: *windowLimit,
			DryRun:      *dryRun,
			Reason:      *reason,
		})
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		action := "reconciled"
		if *dryRun {
			action = "would reconcile"
		}
		fmt.Printf("feedback reconcile-stale: %s %d action(s)\n", action, len(res.Candidates))
		for _, c := range res.Candidates {
			fmt.Printf("- id=%s age=%s lead=%s action=%s target=%s\n", c.ID, c.Age.Round(time.Second), c.Lead, c.ActionType, c.Target)
		}
	case "ingest-logs":
		fs := flag.NewFlagSet("feedback ingest-logs", flag.ExitOnError)
		logs := fs.String("logs", "hunt.log,logs/hunt.log,logs/overseer.out", "comma-separated log files to scan")
		n := fs.Int("n", 4000, "recent lines per log to scan")
		dryRun := fs.Bool("dry-run", false, "classify without writing feedback records")
		healthProbe := fs.Bool("health-probe", false, "validate command flags without scanning logs or the feedback ledger")
		_ = fs.Parse(args[1:])
		paths := splitCSV(*logs)
		if *healthProbe {
			fmt.Printf("feedback ingest-logs health probe: paths=%d n=%d dry_run=%t\n", len(paths), *n, *dryRun)
			return
		}
		records, err := learning.IngestLogFeedback(learning.LogFeedbackIngestOptions{Paths: paths, MaxLines: *n, DryRun: *dryRun})
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		pairs := len(records) / 2
		if *dryRun {
			fmt.Printf("dry-run log feedback: %d signature(s)\n", pairs)
		} else {
			fmt.Printf("ingested log feedback: %d signature(s)\n", pairs)
		}
	case "action", "observation":
		kind := args[0]
		fs := flag.NewFlagSet("feedback "+kind, flag.ExitOnError)
		id := fs.String("id", "", "correlation id shared by action and observation; generated for actions, inferred from latest lead action for observations")
		lead := fs.String("lead", "", "stable lead key")
		actionType := fs.String("action-type", "", "brainstorm|diff|static-audit|harness-build|mutation|verify|target-flag|package|meta-evolve")
		boundary := fs.String("boundary", "", "victim/delivery/privilege boundary")
		target := fs.String("target", "", "binary:function, service, parser, or package")
		input := fs.String("input", "", "file/corpus seed/field/PoC command/change")
		cheapFilter := fs.String("cheap-filter", "", "fast rejection check before expensive work")
		oracle := fs.String("oracle", "", "external checker deciding reality")
		expectedArtifact := fs.String("expected-artifact", "", "IPS/log/readback/FLAG/completeness/output")
		provenance := fs.String("provenance", "", "structured source/build/artifact identity for this action or observation")
		confirmationRole := fs.String("confirmation-role", "", "advisory verifier role: reachability-checker|dataflow-checker|gate0-checker")
		stopRule := fs.String("stop-rule", "", "what permits package, pivot, or hard wall")
		progressMarker := fs.String("progress-marker", "", "objective artifact/counter/state delta that proves a recurring loop iteration made progress")
		lane := fs.String("lane", "", "typed conversion lane this action/observation worked (the leased yield row recommended lane)")
		loopKind := fs.String("loop-kind", "", "loop type: turn|goal|time|proactive")
		loopTrigger := fs.String("loop-trigger", "", "loop trigger: user-prompt|lease|timer|schedule|event|feedback-row|resource-delta")
		outcome := fs.String("outcome", "", "invalid|illegal|runnable|parsed|rejected|crashed|flagged|leaked|quarantined|wall")
		oracleResult := fs.String("oracle-result", "", "one-line exact external result")
		artifact := fs.String("artifact", "", "artifact path or NONE")
		failureClass := fs.String("failure-class", "", "invalid-command|format-gate|legality-wall|reachability-wall|no-distinct-victim|self-boundary|sip-artifact|target-flag-provenance|public-api-differential|transient-infra|stale-evidence|not-apple|submitted-duplicate|none")
		failureSubtype := fs.String("failure-subtype", "", "typed failure-class refinement, e.g. tart-vm|lab-base-absent|gui-session|signing-profile|hardware-absent")
		requiredBase := fs.String("required-base", "", "exact typed tart base name this blocked row needs; a tart-vm row naming a base absent from typed tart.bases is retyped lab-base-absent")
		requiredBuild := fs.String("required-build", "", "exact macOS build of the victim guest this blocked row needs, e.g. 25F84; groups the lab-resources -base-demand queue")
		requiredCapability := fs.String("required-capability", "", "typed lab capability whose absence blocked this row; groups lab-resources -demand")
		requiredResource := fs.String("required-resource", "", "operator-facing hardware/device detail for the typed required capability")
		leadPriority := fs.Int("lead-priority", 0, "priority of the blocked lead for lab demand ranking")
		nextAction := fs.String("next-action", "", "extend|modify|revoke|reorder|convert|package|suppress|pivot|retry-later")
		memoryWrite := fs.String("memory-write", "", "exact appleworm-mem observe/learn/intervene command written or planned")
		resolutionKey := fs.String("resolution-key", "", "stable typed issue key this record opens or resolves")
		resolvedBy := fs.String("resolved-by", "", "oracle/command that resolved resolution-key; observation only")
		reconcileAfterUnix := fs.Int64("reconcile-after-unix", 0, "do not reconcile an in-flight action before this Unix timestamp")
		resourceDelta := fs.Bool("resource-delta", false, "observation proves a structured external resource/provider delta for this exact lead")
		preTargetBlocked := fs.String("pre-target-blocked", "", "typed prerequisite state for observations: true|false; do not encode this scheduler signal in -oracle-result prose")
		_ = fs.Parse(args[1:])
		// Go's flag parser stops at the first positional argument. Reject the
		// remainder before a partially parsed command can write feedback.
		if fs.NArg() > 0 {
			fmt.Fprintf(os.Stderr, "feedback %s: unexpected positional argument %q (bool flags take -flag=true or -flag=false)\n", kind, fs.Arg(0))
			os.Exit(2)
		}
		preTargetBlockedSet := strings.TrimSpace(*preTargetBlocked) != ""
		preTargetBlockedValue := false
		if preTargetBlockedSet {
			var err error
			preTargetBlockedValue, err = strconv.ParseBool(strings.TrimSpace(*preTargetBlocked))
			if err != nil {
				fmt.Fprintln(os.Stderr, "feedback observation: -pre-target-blocked must be true or false")
				os.Exit(2)
			}
		}
		rec, err := learning.RecordFeedback(learning.FeedbackRecord{
			Kind:                kind,
			ID:                  *id,
			Lead:                *lead,
			ActionType:          *actionType,
			Boundary:            *boundary,
			Target:              *target,
			Input:               *input,
			CheapFilter:         *cheapFilter,
			Oracle:              *oracle,
			ExpectedArtifact:    *expectedArtifact,
			Provenance:          *provenance,
			ConfirmationRole:    *confirmationRole,
			StopRule:            *stopRule,
			ProgressMarker:      *progressMarker,
			Lane:                strings.TrimSpace(*lane),
			LoopKind:            *loopKind,
			LoopTrigger:         *loopTrigger,
			Outcome:             *outcome,
			OracleResult:        *oracleResult,
			Artifact:            *artifact,
			FailureClass:        *failureClass,
			FailureSubtype:      *failureSubtype,
			RequiredBase:        *requiredBase,
			RequiredBuild:       *requiredBuild,
			RequiredCapability:  *requiredCapability,
			RequiredResource:    *requiredResource,
			LeadPriority:        *leadPriority,
			NextAction:          *nextAction,
			MemoryWrite:         *memoryWrite,
			ResolutionKey:       *resolutionKey,
			ResolvedBy:          *resolvedBy,
			ReconcileAfterUnix:  *reconcileAfterUnix,
			ResourceDelta:       *resourceDelta,
			PreTargetBlocked:    preTargetBlockedValue,
			PreTargetBlockedSet: preTargetBlockedSet,
		})
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		learning.ApplyFeedbackEscalationResourceState(rec)
		learning.ApplyFeedbackEscalationPreTargetState(rec)
		learning.ApplyFeedbackEscalationToolContractState(rec)
		if rec.ID != "" {
			fmt.Printf("recorded feedback %s id=%s\n", kind, rec.ID)
		} else {
			fmt.Printf("recorded feedback %s\n", kind)
		}
	default:
		fmt.Fprintln(os.Stderr, "feedback: action|observation|summary|issue|issues required")
		os.Exit(2)
	}
}

func cmdEffect(args []string) {
	_ = args
	if s := learning.JudgeInterventions(); s != "" {
		fmt.Print(s)
	} else {
		fmt.Println("(no interventions recorded)")
	}
}

// cmdVerdict records or lists realized Apple submission outcomes — the ground-truth reward channel that
// feeds recall (VerdictSummary) and lead EV (VerdictRealizedFactor). Usage:
//
//	appleworm-mem verdict record -ticket OE... -surface <lead> -status accepted|paid|rejected|duplicate|threatened [-tier S|A|B|C|D] [-usd N] [-note ...]
//	appleworm-mem verdict list [-json]
//	appleworm-mem verdict sync [-dir submissions] [-dry-run] [-json]
//	appleworm-mem verdict ingest-portal [-dry-run] [-json]
//
// `sync` is what populates the ledger without a human re-typing each outcome: it ingests the Apple
// dispositions already written into sent packages' PACKAGE_STATUS.json notes (see runVerdictSync).
func cmdVerdict(args []string) {
	sub := "list"
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		sub = args[0]
		args = args[1:]
	}
	switch sub {
	case "record":
		fs := flag.NewFlagSet("verdict record", flag.ExitOnError)
		ticket := fs.String("ticket", "", "Apple OE ticket id")
		surface := fs.String("surface", "", "lead/surface the submission covered")
		class := fs.String("class", "", "bug class (derived from surface if empty)")
		status := fs.String("status", "", "accepted|paid|rejected|duplicate|threatened|pending")
		tier := fs.String("tier", "", "S|A|B|C|D")
		usd := fs.Int("usd", 0, "realized or estimated payout USD")
		note := fs.String("note", "", "short note")
		awardFactors := fs.String("award-factors", "", "comma-separated typed reasons Apple gave for a reduced award: "+strings.Join(learning.AwardFactorNames(), ","))
		_ = fs.Parse(args)
		if strings.TrimSpace(*status) == "" || strings.TrimSpace(*surface) == "" {
			fmt.Fprintln(os.Stderr, "verdict record: -surface and -status required")
			os.Exit(2)
		}
		factors, err := learning.ParseAwardFactors(*awardFactors)
		if err != nil {
			fmt.Fprintln(os.Stderr, "verdict record:", err)
			os.Exit(2)
		}
		v := learning.RecordVerdict(learning.AppleVerdict{
			Ticket: *ticket, Surface: *surface, Class: *class, Status: *status, Tier: *tier, USD: *usd, Note: *note,
			AwardFactors: factors,
		})
		fmt.Printf("recorded verdict %s surface=%q class=%s status=%s usd=%d award_factors=%s\n", v.Ticket, v.Surface, v.Class, v.Status, v.USD, strings.Join(v.AwardFactors, ","))
	case "list":
		fs := flag.NewFlagSet("verdict list", flag.ExitOnError)
		jsonOut := fs.Bool("json", false, "emit JSON")
		_ = fs.Parse(args)
		vs := learning.LoadVerdicts()
		if *jsonOut {
			emitJSON(vs)
			return
		}
		if len(vs) == 0 {
			fmt.Println("(no Apple verdicts recorded)")
			return
		}
		for _, v := range vs {
			factors := ""
			if len(v.AwardFactors) > 0 {
				factors = " award_factors=" + strings.Join(v.AwardFactors, ",")
			}
			fmt.Printf("%s %-11s surface=%q class=%s tier=%s usd=%d%s %s\n", v.Ticket, v.Status, v.Surface, v.Class, v.Tier, v.USD, factors, v.Note)
		}
		if s := learning.VerdictSummary(); s != "" {
			fmt.Print("\n" + s)
		}
	case "sync":
		if code := runVerdictSync(args, os.Stdout, os.Stderr); code != 0 {
			os.Exit(code)
		}
	case "ingest-portal":
		if code := runVerdictIngestPortal(args, os.Stdout, os.Stderr); code != 0 {
			os.Exit(code)
		}
	default:
		fmt.Fprintln(os.Stderr, "verdict: expected record|list|sync|ingest-portal")
		os.Exit(2)
	}
}

// payoutLoopSyncThreshold is the sent-minus-recorded gap at which the payout-loop WARN stops being "a
// few submissions still in flight" and starts naming `appleworm-mem verdict sync` as the remediation. Mirrored
// by PAYOUT_LOOP_SYNC_THRESHOLD in scripts/self_audit.py.
const payoutLoopSyncThreshold = 3

// payoutLoopOpen: the loop is open while sent packages outnumber recorded Apple outcomes.
func payoutLoopOpen(sentAwaitingOutcome, recordedOutcomes int) bool {
	return sentAwaitingOutcome > 0 && recordedOutcomes < sentAwaitingOutcome
}

// payoutLoopDetail is the doctor WARN body. Once the gap is material it names the command that closes the
// loop for every outcome already written down; below that it keeps the original manual-record advice.
func payoutLoopDetail(awaiting, recorded, rawRows, needsAuditOverlap, activeRows, inactiveRows int) string {
	gap := awaiting - recorded
	if gap < 0 {
		gap = 0
	}
	remediation := "record outcomes via 'appleworm-mem verdict record' only after Apple returns a real verdict"
	if gap >= payoutLoopSyncThreshold {
		remediation = "run 'appleworm-mem verdict sync -dry-run' then 'appleworm-mem verdict sync' to ingest the Apple dispositions already recorded in submissions/*/PACKAGE_STATUS.json notes, then 'appleworm-mem verdict record' for any outcome not yet written down (record only what Apple actually returned)"
	}
	return fmt.Sprintf("%d sent package(s) await Apple outcome feedback; sent-without-verdict=%d; Apple verdict(s) recorded=%d; raw candidate rows=%d needs-audit overlap=%d active package-decision rows=%d non-audit inactive=%d; %s",
		awaiting, gap, recorded, rawRows, needsAuditOverlap, activeRows, inactiveRows, remediation)
}

// runVerdictSync implements `appleworm-mem verdict sync`. It returns the process exit code instead of exiting so
// the contract (header, per-ticket lines, -dry-run, -json, exit 2 on bad input) is testable.
func runVerdictSync(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("verdict sync", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("dir", "submissions", "submissions directory to scan (<dir>/*, <dir>/quarantine/*, <dir>/sent/*)")
	dryRun := fs.Bool("dry-run", false, "report what would be recorded; write nothing")
	jsonOut := fs.Bool("json", false, "emit JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	res, err := learning.SyncVerdictsFromPackages(*dir, *dryRun)
	if err != nil {
		fmt.Fprintln(stderr, "verdict sync:", err)
		return 2
	}
	if *jsonOut {
		b, _ := json.MarshalIndent(res, "", "  ")
		fmt.Fprintln(stdout, string(b))
		return 0
	}
	if res.DryRun {
		fmt.Fprintf(stdout, "verdict sync: recorded=%d skipped=%d would-record=%d (dry-run)\n", res.Recorded, res.Skipped, res.WouldRecord)
	} else {
		fmt.Fprintf(stdout, "verdict sync: recorded=%d skipped=%d\n", res.Recorded, res.Skipped)
	}
	for _, r := range res.Rows {
		if r.Action == learning.VerdictSyncActionSkipped {
			fmt.Fprintf(stdout, "  %-12s %s reason=%s ticket=%s\n", r.Action, r.Package, r.Reason, firstNonEmpty([]string{r.Ticket}, "-"))
			continue
		}
		fmt.Fprintf(stdout, "  %-12s %s %s surface=%q class=%s tier=%s usd=%d pkg=%s\n",
			r.Action, firstNonEmpty([]string{r.Ticket}, "(no-ticket)"), r.Status, r.Surface, r.Class, firstNonEmpty([]string{r.Tier}, "-"), r.USD, r.Package)
	}
	return 0
}

// runVerdictIngestPortal implements `appleworm-mem verdict ingest-portal`. It is the HOST-REACHABLE counterpart to
// `verdict sync`: submissions/* and data/learning/* are gitignored and deploy-excluded, so on the runtime host
// `verdict sync` scans zero packages, while the versioned portal snapshots under data/ ARE delivered. This
// ingests those snapshots so the realized-outcome loop refills from a source the host provably has.
func runVerdictIngestPortal(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("verdict ingest-portal", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dryRun := fs.Bool("dry-run", false, "report what would be recorded; write nothing")
	jsonOut := fs.Bool("json", false, "emit JSON")
	dir := fs.String("dir", "", "portal snapshot file (default: every data/submitted_surfaces_portal_*.json)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	paths := []string{*dir}
	if strings.TrimSpace(*dir) == "" {
		paths = learning.PortalVerdictSourceFiles()
	}
	if len(paths) == 0 {
		fmt.Fprintln(stderr, "verdict ingest-portal: no portal snapshot found under data/")
		return 2
	}
	total := learning.VerdictSyncResult{Dir: strings.Join(paths, ","), DryRun: *dryRun, Rows: []learning.VerdictSyncRow{}}
	for _, p := range paths {
		res, err := learning.IngestPortalVerdicts(p, *dryRun)
		if err != nil {
			fmt.Fprintln(stderr, "verdict ingest-portal:", err)
			return 2
		}
		total.Scanned += res.Scanned
		total.Recorded += res.Recorded
		total.WouldRecord += res.WouldRecord
		total.Skipped += res.Skipped
		total.Rows = append(total.Rows, res.Rows...)
	}
	if *jsonOut {
		b, _ := json.MarshalIndent(total, "", "  ")
		fmt.Fprintln(stdout, string(b))
		return 0
	}
	if *dryRun {
		fmt.Fprintf(stdout, "verdict ingest-portal: recorded=%d skipped=%d would-record=%d (dry-run)\n", total.Recorded, total.Skipped, total.WouldRecord)
	} else {
		fmt.Fprintf(stdout, "verdict ingest-portal: recorded=%d skipped=%d\n", total.Recorded, total.Skipped)
	}
	for _, r := range total.Rows {
		if r.Action == learning.VerdictSyncActionSkipped {
			fmt.Fprintf(stdout, "  %-12s %s reason=%s ticket=%s\n", r.Action, r.Package, r.Reason, firstNonEmpty([]string{r.Ticket}, "-"))
			continue
		}
		fmt.Fprintf(stdout, "  %-12s %s status=%s surface=%q class=%s pkg=%s\n",
			r.Action, firstNonEmpty([]string{r.Ticket}, "(no-ticket)"), r.Status, r.Surface, r.Class, r.Package)
	}
	return 0
}

func splitCSV(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func cmdCoverage(args []string) {
	fs := flag.NewFlagSet("coverage", flag.ExitOnError)
	class := fs.String("class", "", "filter by class")
	method := fs.String("method", "", "filter by method")
	location := fs.String("location", "", "filter by location substring")
	build := fs.String("build", "", "filter by build")
	n := fs.Int("n", 0, "maximum rows")
	gaps := fs.Bool("gaps", false, "show re-discovery candidates (covered on an older build, not the current one)")
	asJSON := fs.Bool("json", false, "machine-readable JSON")
	backfill := fs.Bool("backfill", false, "rebuild coverage.json from outcomes.jsonl")
	drift := fs.Bool("drift", false, "report how far coverage.json has fallen behind outcomes.jsonl (read-only)")
	_ = fs.Parse(args)

	if *drift {
		rep := learning.CoverageDrift()
		if *asJSON {
			b, _ := json.Marshal(rep)
			fmt.Println(string(b))
			return
		}
		fmt.Printf("coverage drift: %d/%d derived cell(s) absent from coverage.json (ratio %.4f; matrix holds %d)\n",
			rep.Absent, rep.Derived, rep.Ratio, rep.Cells)
		return
	}

	if *backfill {
		before := learning.CoverageCellCount()
		after := learning.RebuildCoverageFromOutcomes()
		if *asJSON {
			b, _ := json.Marshal(map[string]int{"before": before, "after": after, "added": after - before})
			fmt.Println(string(b))
			return
		}
		fmt.Printf("rebuilt coverage: %d cell(s) (was %d, +%d)\n", after, before, after-before)
		return
	}

	var cells []learning.CoverageCell
	if *gaps {
		cells = learning.CoverageReopened(learning.CurrentBuild())
	} else {
		cells = learning.CoverageCells(*class, *method, *location, *build)
	}
	cells = filterCoverageCells(cells, *class, *method, *location, *build)
	if *n > 0 && len(cells) > *n {
		cells = cells[:*n]
	}
	if *asJSON {
		b, _ := json.MarshalIndent(cells, "", "  ")
		fmt.Println(string(b))
		return
	}
	if len(cells) == 0 {
		if *gaps {
			fmt.Println("(no re-discovery candidates - nothing covered on an older build)")
		} else {
			fmt.Println("(no coverage cells match)")
		}
		return
	}
	if *gaps {
		fmt.Printf("RE-DISCOVERY CANDIDATES (current build %s):\n", learning.CurrentBuild())
	} else {
		fmt.Println("COVERAGE:")
	}
	for _, c := range cells {
		w := ""
		if c.Walled {
			w = " [walled]"
		}
		fmt.Printf("  %s / %s / %s @%s - %s x%d%s\n", c.Class, c.Method, c.Location, c.Build, c.OutcomeTier, c.Attempts, w)
	}
}

func cmdStrategy(args []string) {
	fs := flag.NewFlagSet("strategy", flag.ExitOnError)
	backfill := fs.Bool("backfill", false, "rebuild strategy.json from outcomes.jsonl")
	_ = fs.Parse(args)

	if *backfill {
		n := learning.RebuildStrategyFromOutcomes()
		fmt.Printf("rebuilt strategy: %d arm(s)\n", n)
		return
	}
	fmt.Fprintln(os.Stderr, "strategy: currently supports only -backfill")
	os.Exit(2)
}

func cmdPreTargetRepair(args []string) {
	fs := flag.NewFlagSet("pretarget-repair", flag.ExitOnError)
	_ = fs.Parse(args)
	coverage := learning.RepairPreTargetCoverageProgress()
	strategy := learning.RepairPreTargetStrategyProgress()
	fmt.Printf("repaired pre-target aggregate progress: coverage=%d strategy=%d\n", coverage, strategy)
}

func filterCoverageCells(cells []learning.CoverageCell, class, method, location, build string) []learning.CoverageCell {
	class = strings.TrimSpace(class)
	method = strings.TrimSpace(method)
	location = strings.TrimSpace(location)
	build = strings.TrimSpace(build)
	if class == "" && method == "" && location == "" && build == "" {
		return cells
	}
	out := make([]learning.CoverageCell, 0, len(cells))
	for _, c := range cells {
		if class != "" && c.Class != class {
			continue
		}
		if method != "" && c.Method != method {
			continue
		}
		if location != "" && !strings.Contains(c.Location, location) {
			continue
		}
		if build != "" && c.Build != build {
			continue
		}
		out = append(out, c)
	}
	return out
}

// cmdKilledFPRetract appends a typed retraction for a killed-fp row whose
// disproof was itself proven wrong, so escalation/arm suppressors stop
// honoring it. Identify the row by -sig, or by -lead/-surface/-artifact.
func cmdKilledFPRetract(args []string) {
	fs := flag.NewFlagSet("killed-fp-retract", flag.ExitOnError)
	sig := fs.String("sig", "", "exact row signature")
	lead := fs.String("lead", "", "lead key (with -surface and -artifact)")
	surface := fs.String("surface", "", "surface of the killed row")
	artifact := fs.String("artifact", "", "artifact string of the killed row")
	reason := fs.String("reason", "", "why the disproof is wrong (required)")
	evidence := fs.String("evidence", "", "path/hash proving it (required)")
	by := fs.String("by", "overseer", "actor")
	_ = fs.Parse(args)
	s := strings.TrimSpace(*sig)
	if s == "" && *surface != "" {
		s = learning.FalsePositiveSig(*lead, *surface, *artifact)
	}
	n, err := learning.RetractFalsePositive(s, *by, *reason, *evidence)
	if err != nil {
		fmt.Fprintln(os.Stderr, "killed-fp-retract:", err)
		os.Exit(2)
	}
	fmt.Printf("retracted %d killed-fp row(s) sig=%s\n", n, s)
}

// impactClassFlagUsage renders the typed class vocabulary from the single learning.ImpactClasses list.
func impactClassFlagUsage() string {
	names := make([]string, 0, 8)
	for _, c := range learning.ImpactClasses() {
		names = append(names, string(c))
	}
	return strings.Join(names, "|")
}

// cmdEscalateClassify stamps the TYPED impact class on an open escalation (backfill for rows opened
// before the producer derived it). It records no attempt and changes no stage.
func cmdEscalateClassify(args []string) {
	fs := flag.NewFlagSet("escalate-classify", flag.ExitOnError)
	lead := fs.String("lead", "", "lead key")
	class := fs.String("class", "", "impact class: "+impactClassFlagUsage())
	_ = fs.Parse(args)
	c, ok := learning.ParseImpactClass(*class)
	if strings.TrimSpace(*lead) == "" || !ok {
		fmt.Fprintf(os.Stderr, "escalate-classify: -lead and a valid -class (%s) are required\n", impactClassFlagUsage())
		os.Exit(2)
	}
	if learning.SetEscalationImpactClassExplicit(*lead, c) {
		fmt.Println("classified")
	} else {
		fmt.Println("unchanged")
	}
}
