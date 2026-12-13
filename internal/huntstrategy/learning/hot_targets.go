package learning

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

const stableLeadBuildRejectLimit = 5

// A lead dossier closed on a DIFFERENT build than the current one is a
// build-bounded HOLD, never a fresh lead. CLAUDE.md scopes a wall verdict to the
// methodology + bug class + BUILD that produced it, and re-opens it only when the
// component actually CHANGED -- not on any build bump. Before this, a closed
// dossier whose close_reason named an older build failed leadDossierMentionsBuild,
// dropped the block entirely, and the row re-entered the queue at full score with
// budget=open and no trace of the wall: quicklook_thumbnails-applejpeg-jpeg_jfif
// (status=closed, attempt_count=24, hard_wall close_reason on 26A5388g) ranked #1
// at score 278 with budget=open once the host moved to 26A5425a.
//
// The row stays ELIGIBLE (burying it would violate the re-open trigger), but it is
// typed build-bounded so the reachable-parser yield lane and the "pick first
// budget=open" contract stop treating it as an uncovered lead, and each attempt it
// already burned discounts it against a genuinely fresh row. The explicit exit is
// ReopenLeadWorkspace, which records why the wall no longer holds.
const (
	closedLeadDossierBudgetToken            = "blocked"
	closedLeadDossierBuildBoundedToken      = "build-bounded-reopen"
	closedLeadDossierSameBuildPenalty       = 180
	closedLeadDossierBuildBoundedPerAttempt = 6
	closedLeadDossierBuildBoundedMaxPenalty = 120
)

// ReachableTarget is a concrete attacker-byte boundary and parser pair.
// It is curated in data/reachable_parsers.tsv so target selection can improve
// without code edits.
type ReachableTarget struct {
	Boundary string `json:"boundary"`
	Process  string `json:"process"`
	Parser   string `json:"parser"`
	Format   string `json:"format"`
	Class    string `json:"class"`
	Method   string `json:"method"`
	Trigger  string `json:"trigger"`
	Note     string `json:"note,omitempty"`

	// Optional columns in data/reachable_parsers.tsv. They keep target selection
	// focused on leads that can become Gate-0 evidence in a real Apple victim.
	ArtifactWatcher          string `json:"artifact_watcher,omitempty"`
	TargetFlagClass          string `json:"target_flag_class,omitempty"`
	VictimRunner             string `json:"victim_runner,omitempty"`
	LastDistinctVictimResult string `json:"last_distinct_victim_result,omitempty"`
	HardWallStatus           string `json:"hard_wall_status,omitempty"`
	CoverageKey              string `json:"coverage_key,omitempty"`
}

type HotTarget struct {
	Key              string          `json:"key"`
	Score            float64         `json:"score"`
	Target           ReachableTarget `json:"target"`
	Readiness        int             `json:"readiness"`
	RequiredArtifact string          `json:"required_artifact,omitempty"`
	CurrentAttempts  int             `json:"current_attempts"`
	RecentAttempts   int             `json:"recent_attempts"`
	RecentRejects    int             `json:"recent_rejects"`
	SameWallCount    int             `json:"same_wall_count"`
	Budget           string          `json:"budget"`
	Reasons          []string        `json:"reasons"`
}

type LeadBudgetBlock struct {
	Lead        string `json:"lead,omitempty"`
	Surface     string `json:"surface"`
	Strategy    string `json:"strategy"`
	Class       string `json:"class,omitempty"`
	Method      string `json:"method,omitempty"`
	Location    string `json:"location,omitempty"`
	CoverageKey string `json:"coverage_key,omitempty"`
	Build       string `json:"build,omitempty"`
	Count       int    `json:"count"`
	LastUnix    int64  `json:"last_unix"`
	Reason      string `json:"reason"`
	Fingerprint string `json:"fingerprint"`
	// BuildBounded marks a block whose closed dossier does NOT name the current
	// build: the wall is real but only proven on the build that produced it.
	BuildBounded bool `json:"build_bounded,omitempty"`
}

type CorpusHygieneReport struct {
	Formats      int `json:"formats"`
	SeedsBefore  int `json:"seeds_before"`
	SeedsAfter   int `json:"seeds_after"`
	Removed      int `json:"removed"`
	MaxPerFormat int `json:"max_per_format"`
}

func ReachableParserFile() string {
	return filepath.Join(filepath.Dir(root()), "reachable_parsers.tsv")
}

var (
	reachableTargetsMu    sync.Mutex
	reachableTargetsVal   []ReachableTarget
	reachableTargetsKey   string
	reachableTargetsIndex map[string]string // hotTargetKey -> CoverageKey
)

// ReachableTargets parses data/reachable_parsers.tsv. HotTargets() and its
// per-event coverage-key resolution call this on hot inner loops, so the result
// is memoized for the process and invalidated when the file's path, mtime, or
// size changes. Without the cache each HotTargets() run re-read and re-parsed the
// whole TSV on the order of targets x events x targets times, which was the
// dominant cost that pushed `appleworm-mem hot-targets` past 60s and starved the top
// yield-queue lead whose next step runs it.
func ReachableTargets() []ReachableTarget {
	path := ReachableParserFile()
	key := path
	if fi, err := os.Stat(path); err == nil {
		key = fmt.Sprintf("%s|%d|%d", path, fi.ModTime().UnixNano(), fi.Size())
	}
	reachableTargetsMu.Lock()
	defer reachableTargetsMu.Unlock()
	if reachableTargetsVal != nil && reachableTargetsKey == key {
		return reachableTargetsVal
	}
	out := parseReachableTargets(path)
	idx := make(map[string]string, len(out))
	for _, t := range out {
		if k := hotTargetKey(t); k != "" {
			if _, exists := idx[k]; !exists {
				idx[k] = strings.TrimSpace(t.CoverageKey)
			}
		}
	}
	reachableTargetsVal = out
	reachableTargetsIndex = idx
	reachableTargetsKey = key
	return out
}

// reachableCoverageKeyForLead returns the CoverageKey for a reachable-target
// lead slug via the memoized hotTargetKey index, so the per-event coverage-key
// resolution in targetMatchesEvent is an O(1) map lookup instead of a full
// ReachableTargets() rescan that recomputes hotTargetKey for every row.
func reachableCoverageKeyForLead(lead string) (string, bool) {
	ReachableTargets() // ensure cache + index are current for the file state
	reachableTargetsMu.Lock()
	defer reachableTargetsMu.Unlock()
	ck, ok := reachableTargetsIndex[lead]
	return ck, ok
}

// reachablePlaceholderRow reports rows whose boundary/process/parser/trigger
// columns contain an empty or single-character
// placeholder (fixtures such as "x"). Such a row names no real surface and must
// not be promoted by the dynamic-candidate fallback into a leased hot target.
func reachablePlaceholderRow(cols []string) bool {
	for _, c := range cols {
		if len([]rune(strings.TrimSpace(c))) <= 1 {
			return true
		}
	}
	return false
}

func parseReachableTargets(path string) []ReachableTarget {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []ReachableTarget
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Split(line, "\t")
		if len(fields) < 8 {
			fields = strings.Split(line, "|")
		}
		if len(fields) < 8 {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(fields[0]), "boundary") {
			continue
		}
		if reachablePlaceholderRow([]string{fields[0], fields[1], fields[2], fields[6]}) {
			continue
		}
		t := ReachableTarget{
			Boundary: strings.TrimSpace(fields[0]),
			Process:  strings.TrimSpace(fields[1]),
			Parser:   strings.TrimSpace(fields[2]),
			Format:   strings.TrimSpace(fields[3]),
			Class:    strings.TrimSpace(fields[4]),
			Method:   strings.TrimSpace(fields[5]),
			Trigger:  strings.TrimSpace(fields[6]),
			Note:     strings.TrimSpace(fields[7]),
		}
		if len(fields) > 8 {
			t.ArtifactWatcher = strings.TrimSpace(fields[8])
		}
		if len(fields) > 9 {
			t.TargetFlagClass = strings.TrimSpace(fields[9])
		}
		if len(fields) > 10 {
			t.VictimRunner = strings.TrimSpace(fields[10])
		}
		if len(fields) > 11 {
			t.LastDistinctVictimResult = strings.TrimSpace(fields[11])
		}
		if len(fields) > 12 {
			t.HardWallStatus = strings.TrimSpace(fields[12])
		}
		if len(fields) > 13 {
			t.CoverageKey = strings.TrimSpace(fields[13])
		}
		t.Trigger = currentReachableParserTrigger(t)
		if !CoverageMethods[t.Method] {
			// Inventory rows may come from LLM-discovered parser/method hypotheses.
			// Keep them schedulable under a typed fail-closed method instead of
			// silently misclassifying the work as fuzzing.
			t.Method = DynamicParserTriageMethod
		}
		if !validCoverageClass(t.Class) {
			if c := classify(t.Class + " " + t.Parser + " " + t.Format + " " + t.Boundary + " " + t.Method); validCoverageClass(c) {
				t.Class = c
			}
		}
		if !validCoverageClass(t.Class) && reachableParserDynamicCandidate(t) {
			t.Class = GenericParserCoverageClass
		}
		out = append(out, t)
	}
	return out
}

func reachableParserDynamicCandidate(t ReachableTarget) bool {
	return strings.EqualFold(strings.TrimSpace(t.Method), DynamicParserTriageMethod)
}

// mdimportAbortingDebugLevel is the `mdimport -t -d2` form. On macOS 27.0.1
// (26A434) mdimport's own main raises -[NSNull length] and aborts (rc=134)
// for every input at -d2, so a hunter following it gets procName=mdimport
// harness IPS files that look like importer crashes. -d1/-d3 succeed. The
// rewrite is method-independent: generated and curated rows both carry it.
const mdimportAbortingDebugLevel = "mdimport -t -d2 "

func currentReachableParserTrigger(t ReachableTarget) string {
	t.Trigger = strings.ReplaceAll(t.Trigger, mdimportAbortingDebugLevel, "mdimport -t -d3 ")
	if t.Method != "inventory-derived-coverage-key" ||
		!strings.Contains(strings.ToLower(t.Boundary), "spotlight") ||
		!strings.HasPrefix(t.CoverageKey, "spotlight-importer-uti:") ||
		!strings.Contains(t.Trigger, "mdimport -t") ||
		!strings.Contains(t.Format, ".") {
		return t.Trigger
	}
	return fmt.Sprintf("mdimport -m -y %s -u <absolute-file-url>", t.Format)
}

func HotTargets(limit int) []HotTarget {
	targets := ReachableTargets()
	if len(targets) == 0 {
		return nil
	}
	current := CurrentBuild()
	cells := loadCoverage()
	events := readRecentOutcomeEvents(250)
	history := readAllCached()
	arms := TopArms(0)
	blocks := leadBudgetBlocks(0)
	now := time.Now().Unix()
	dossiers := hotTargetDossierCache{}
	out := make([]HotTarget, 0, len(targets))
	for _, t := range targets {
		h := HotTarget{
			Key:    hotTargetKey(t),
			Target: t,
			Score:  classBaseScore(t.Class) * VerdictRealizedFactor(t.Class),
			Budget: "open",
		}
		h.Reasons = append(h.Reasons, "reachable:"+t.Boundary, "class:"+t.Class, "method:"+t.Method)
		h.Score += methodScore(t.Method)
		r := targetReadiness(t)
		h.Score += r.Score
		h.Readiness = r.Readiness
		h.RequiredArtifact = r.RequiredArtifact
		h.Reasons = append(h.Reasons, r.Reasons...)
		if r.Budget != "" {
			h.Budget = r.Budget
		}
		// The reachable-parser queue scores a synthetic, fixed strategy arm rather
		// than an AttemptResult loaded from the bandit. Apply the same exact
		// lead+strategy+build KILLED-FP gate here so a disproved coverage cell does
		// not remain budget=open and get leased again. The lead includes format and
		// coverage key, so neighboring formats and parser fields remain eligible.
		armProvenance := current
		if p := NonOSBundleProvenance(t.Note); p != "" {
			// Handler bytes outside the OS volume do not change with OS seeds.
			armProvenance = p
		}
		if FalsePositiveKilledArm(AttemptResult{
			Lead:     "reachable-parser:" + h.Key,
			Surface:  t.Boundary,
			Strategy: "reachable-parser-hot-target",
			Build:    armProvenance,
			// Class scopes the disproof; without it every typed killed-fp row
			// (class recorded) was incompatible and never suppressed the cell.
			Class: t.Class,
		}) {
			h.Score -= 180
			h.Budget = "blocked"
			h.SameWallCount++
			h.Reasons = append(h.Reasons, "exact arm killed-fp on current provenance")
		}
		if block, ok := hotTargetClosedLeadDossierBudgetBlock(h.Key, t, current, dossiers); ok {
			if block.BuildBounded {
				// Eligible, but never as a fresh uncovered row: discount by the effort the
				// closed dossier already burned, capped below the same-build penalty, and
				// only downgrade budget when nothing stronger has claimed it.
				penalty := float64(block.Count * closedLeadDossierBuildBoundedPerAttempt)
				if penalty > closedLeadDossierBuildBoundedMaxPenalty {
					penalty = closedLeadDossierBuildBoundedMaxPenalty
				}
				h.Score -= penalty
				if h.Budget == "open" {
					h.Budget = closedLeadDossierBuildBoundedToken
				}
			} else {
				h.Score -= closedLeadDossierSameBuildPenalty
				h.Budget = closedLeadDossierBudgetToken
			}
			h.SameWallCount += block.Count
			h.Reasons = append(h.Reasons, block.Reason)
		}
		if count := stableLeadBuildRejectCount(h.Key, t, current, history); count >= stableLeadBuildRejectLimit {
			h.Score -= 180
			h.Budget = "blocked"
			h.SameWallCount += count
			h.Reasons = append(h.Reasons, "stable lead/build rejection budget exhausted; require changed build or a separately keyed concrete leaf")
		}
		currentCovered := false
		olderCovered := false
		for _, c := range cells {
			if !targetMatchesCell(t, c) {
				continue
			}
			if c.Build == current {
				currentCovered = true
				h.CurrentAttempts += c.Attempts
				switch c.OutcomeTier {
				case "flagged", "promoted", "leaked":
					h.Score -= 80
					h.Reasons = append(h.Reasons, "already produced artifact on current build")
				case "rejected":
					h.Score -= float64(8 * c.Attempts)
					h.Reasons = append(h.Reasons, fmt.Sprintf("current rejected x%d", c.Attempts))
				case "crashed", "crashed-neg":
					h.Score -= 20
					h.Reasons = append(h.Reasons, "current crash already explored")
				default:
					h.Score -= float64(4 * c.Attempts)
				}
				if c.Walled && c.Method == t.Method {
					h.Score -= 70
					h.Budget = "blocked"
					h.Reasons = append(h.Reasons, "hard wall recorded")
				} else if c.Walled {
					h.Reasons = append(h.Reasons, "hard wall recorded under method "+c.Method+" (method-scoped, not blocking)")
				}
			} else {
				olderCovered = true
			}
		}
		if !currentCovered {
			h.Score += 35
			h.Reasons = append(h.Reasons, "uncovered current build")
		}
		if olderCovered && !currentCovered {
			h.Score += 20
			h.Reasons = append(h.Reasons, "reopen older-build coverage")
		}
		if h.CurrentAttempts >= 3 {
			h.Score -= float64((h.CurrentAttempts - 2) * 18)
			h.Reasons = append(h.Reasons, fmt.Sprintf("budget used current x%d", h.CurrentAttempts))
			if h.CurrentAttempts >= 5 {
				h.Budget = "needs-new-method"
			}
		}
		for _, e := range events {
			if !targetMatchesEvent(t, e) {
				continue
			}
			h.RecentAttempts++
			if targetInvalidEvidenceEvent(e) {
				h.Score -= 45
				h.Reasons = append(h.Reasons, "prior invalid Gate-0 proof")
				if h.Budget == "open" {
					h.Budget = "needs-boundary"
				}
			}
			switch strings.ToLower(e.Outcome) {
			case "rejected", "timeout":
				h.RecentRejects++
				h.Score -= 7
			case "crashed", "flagged", "leaked":
				if e.Novel {
					h.Score -= 60
				}
			}
		}
		for _, b := range blocks {
			if targetMatchesBudget(t, b) {
				h.SameWallCount += b.Count
				h.Score -= 85
				h.Budget = "blocked"
				h.Reasons = append(h.Reasons, "same-wall repeated:"+b.Reason)
			}
		}
		if IsStandingProtectedReachableTarget(t) {
			h.Score -= 200
			h.Budget = "blocked"
			h.Reasons = append(h.Reasons, "exact submitted/dead identity")
		}
		if strings.TrimSpace(t.VictimRunner) != "" {
			// A declared DISTINCT VICTIM is exactly what Gate-0 (and every accepted memcorrupt
			// finding here) requires: the crash fires in a real consumer across a boundary, which an
			// in-process fuzz harness can never provide. Promote these fresh distinct-victim leads.
			h.Score += 30
			h.Reasons = append(h.Reasons, "distinct victim ready: "+t.VictimRunner)
		}
		if boost := strategyBoost(t, arms, now); boost != 0 {
			h.Score += boost
			h.Reasons = append(h.Reasons, fmt.Sprintf("strategy payoff %.1f", boost))
		}
		out = append(out, h)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Budget != out[j].Budget {
			return out[i].Budget == "open"
		}
		if out[i].Score != out[j].Score {
			return out[i].Score > out[j].Score
		}
		return out[i].Key < out[j].Key
	})
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out
}

// hotTargetDossierCache memoizes LeadWorkspaceForKey+LeadDossierFor lookups for
// the duration of a single HotTargets() computation, keyed by the resolved
// manifest path (the file readLeadManifest actually reads). The closed-lead
// dossier BFS below visits the same related-lead manifests across many targets;
// without this cache each HotTargets() call re-reads and re-parses thousands of
// manifest.json files under the global leadWorkspaceMu, which pushed
// `appleworm-mem hot-targets` past 60s and starved the top yield-queue lead whose
// next step runs it. The cache is request-scoped (never package-level) so it
// cannot serve a stale dossier to lifecycle writers.
type hotTargetDossierCache map[string]hotTargetDossierEntry

type hotTargetDossierEntry struct {
	manifest LeadWorkspaceManifest
	ok       bool
}

func (c hotTargetDossierCache) lookup(key string) (LeadWorkspaceManifest, bool) {
	info, err := LeadWorkspaceForKey(key)
	if err != nil {
		return LeadWorkspaceManifest{}, false
	}
	if c != nil {
		if e, seen := c[info.ManifestPath]; seen {
			return e.manifest, e.ok
		}
	}
	m, ok := LeadDossierFor(info)
	if c != nil {
		c[info.ManifestPath] = hotTargetDossierEntry{manifest: m, ok: ok}
	}
	return m, ok
}

func hotTargetClosedLeadDossierBudgetBlock(key string, target ReachableTarget, currentBuild string, dossiers hotTargetDossierCache) (LeadBudgetBlock, bool) {
	type candidate struct {
		key             string
		requireLocation bool
	}
	queue := []candidate{
		{key: key},
		{key: "reachable-parser:" + key},
		{key: "yield:reachable-parser:" + key},
	}
	seen := map[string]bool{}
	for len(queue) > 0 && len(seen) < 64 {
		next := queue[0]
		queue = queue[1:]
		next.key = strings.TrimSpace(next.key)
		canonical := safeName(next.key)
		if next.key == "" || seen[canonical] {
			continue
		}
		seen[canonical] = true
		manifest, ok := dossiers.lookup(next.key)
		if !ok {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(manifest.Status), "closed") &&
			(!next.requireLocation || relatedLeadDossierLocationMatches(manifest, target.Parser)) {
			if block, ok := closedLeadDossierBudgetBlock(next.key, target.Class, "", "", currentBuild); ok {
				return block, true
			}
		}
		for _, related := range manifest.RelatedLeads {
			queue = append(queue, candidate{key: related, requireLocation: true})
		}
	}
	return LeadBudgetBlock{}, false
}

var relatedLeadSymbolRE = regexp.MustCompile(`[A-Za-z_][A-Za-z0-9_]{5,}`)

func relatedLeadDossierLocationMatches(m LeadWorkspaceManifest, location string) bool {
	if leadDossierLocationMatches(m, location) {
		return true
	}
	want := map[string]bool{}
	for _, token := range relatedLeadSymbolRE.FindAllString(strings.ToLower(location), -1) {
		if strings.Contains(token, "_") {
			want[token] = true
		}
	}
	for _, candidate := range []string{m.Location, m.Surface, m.Strategy} {
		for _, token := range relatedLeadSymbolRE.FindAllString(strings.ToLower(candidate), -1) {
			if strings.Contains(token, "_") && want[token] {
				return true
			}
		}
	}
	return false
}

func stableLeadBuildRejectCount(key string, target ReachableTarget, build string, events []OutcomeEvent) int {
	wantKey := reachableTargetKeySlug(key)
	wantBuild := strings.TrimSpace(build)
	count := 0
	for _, event := range events {
		if reachableTargetKeySlug(event.Lead) != wantKey || strings.TrimSpace(event.Build) != wantBuild {
			continue
		}
		if strings.TrimSpace(event.Class) != target.Class || strings.ToLower(strings.TrimSpace(event.Outcome)) != "rejected" {
			continue
		}
		if event.Novel || event.Converted {
			continue
		}
		hay := strings.ToLower(strings.Join([]string{event.Surface, event.Location}, " "))
		if !anyNeedle(hay, target.Boundary, target.Parser, target.Format) {
			continue
		}
		count++
	}
	return count
}

func HotTargetSummary(limit int) string {
	return FormatHotTargetSummary(HotTargets(limit))
}

func FormatHotTargetSummary(rows []HotTarget) string {
	if len(rows) == 0 {
		return "HOT TARGETS: no matching reachable parser targets.\n"
	}
	var b strings.Builder
	b.WriteString("HOT TARGETS (scored reachable parser queue; pick first matching focus class with budget=open):\n")
	for _, h := range rows {
		fmt.Fprintf(&b, "- %.0f key=%s class=%s method=%s readiness=%d surface=%s location=%s format=%s coverage_key=%s budget=%s victim=%s artifact=%s target_flag=%s trigger=%s reasons=%s\n",
			h.Score, h.Key, h.Target.Class, h.Target.Method, h.Readiness, h.Target.Boundary, h.Target.Parser,
			h.Target.Format, displayDash(h.Target.CoverageKey), h.Budget, displayDash(firstNonEmpty(h.Target.VictimRunner, h.Target.Process)),
			displayDash(firstNonEmpty(h.RequiredArtifact, h.Target.ArtifactWatcher)), displayDash(h.Target.TargetFlagClass),
			h.Target.Trigger, strings.Join(firstStrings(h.Reasons, 6), "; "))
	}
	if blocks := LeadBudgetBlocks(5); len(blocks) > 0 {
		b.WriteString("BUDGET BLOCKS (do not lease again unless method/input class changes):\n")
		for _, x := range blocks {
			fmt.Fprintf(&b, "- %s / %s @%s x%d: %s\n", x.Surface, x.Strategy, x.Location, x.Count, x.Reason)
		}
	}
	return b.String()
}

func LeadBudgetBlocks(limit int) []LeadBudgetBlock {
	return leadBudgetBlocks(limit)
}

// LeadBudgetBlocked reports whether the proposed lead matches a repeated rejected/timeout
// root cause. It is intentionally conservative: callers must provide surface, strategy, or location
// metadata, and at least two useful fields must match before a lead is blocked.
func LeadBudgetBlocked(surface, strategy, class, method, location string) (LeadBudgetBlock, bool) {
	return LeadBudgetBlockedScoped(surface, strategy, class, method, location, "")
}

func LeadBudgetBlockedScoped(surface, strategy, class, method, location, coverageKey string) (LeadBudgetBlock, bool) {
	return LeadBudgetBlockedForLead("", surface, strategy, class, method, location, coverageKey)
}

// LeadBudgetBlockedForLead binds typed no-progress blocks to the exact lease
// identity. Legacy metadata-only callers continue through LeadBudgetBlockedScoped.
func LeadBudgetBlockedForLead(lead, surface, strategy, class, method, location, coverageKey string) (LeadBudgetBlock, bool) {
	q := LeadBudgetBlock{
		Lead:        strings.TrimSpace(lead),
		Surface:     strings.TrimSpace(surface),
		Strategy:    strings.TrimSpace(strategy),
		Class:       strings.TrimSpace(class),
		Method:      strings.TrimSpace(method),
		Location:    strings.TrimSpace(location),
		CoverageKey: strings.TrimSpace(coverageKey),
	}
	if q.Lead == "" && q.Surface == "" && q.Strategy == "" && q.Location == "" && q.CoverageKey == "" {
		return LeadBudgetBlock{}, false
	}
	for _, b := range leadBudgetBlocks(0) {
		if leadBudgetBlockMatches(q, b) {
			return b, true
		}
	}
	return LeadBudgetBlock{}, false
}

// LeadDossierBudgetBlocked reports whether a stable lead key is already closed on the current build.
// Unlike LeadBudgetBlocked, this is not a soft same-wall throttle and must not be bypassed by merely
// changing methods: a closed current-build dossier needs changed bytes or a named new leaf.
func LeadDossierBudgetBlocked(key, class, method, location string) (LeadBudgetBlock, bool) {
	return closedLeadDossierBudgetBlock(key, class, method, location, CurrentBuild())
}

func closedLeadDossierBudgetBlock(key, class, method, location, currentBuild string) (LeadBudgetBlock, bool) {
	key = strings.ToLower(strings.TrimSpace(key))
	if key == "" {
		return LeadBudgetBlock{}, false
	}
	info, err := LeadWorkspaceForKey(key)
	if err != nil {
		return LeadBudgetBlock{}, false
	}
	m, ok := LeadDossierFor(info)
	if !ok || strings.ToLower(strings.TrimSpace(m.Status)) != "closed" {
		return LeadBudgetBlock{}, false
	}
	// A closure that only names a typed PRE_TARGET resource/admission blocker is
	// an event-driven park. Once a typed resource_delta proves the resource is
	// back, the stale closure must not keep blocking the lease.
	if !LeadDossierClosureSuppresses(key, m) {
		return LeadBudgetBlock{}, false
	}
	if class = strings.TrimSpace(class); class != "" && strings.TrimSpace(m.Class) != "" && class != m.Class {
		return LeadBudgetBlock{}, false
	}
	if location = strings.TrimSpace(location); location != "" && !leadDossierLocationMatches(m, location) {
		return LeadBudgetBlock{}, false
	}
	// A closed dossier that does not name the current build is still a closed
	// dossier. Dropping the block here is what let a hard-walled lead re-enter the
	// queue as a fresh budget=open row on the next build bump.
	buildBounded := !leadDossierMentionsBuild(m, currentBuild)
	lastUnix := m.UpdatedUnix
	if m.ClosedUnix > lastUnix {
		lastUnix = m.ClosedUnix
	}
	count := m.AttemptCount
	if count < 1 {
		count = 1
	}
	fp := wallFingerprint(strings.TrimSpace(m.CloseReason + " " + m.LastNote))
	reason := "closed current-build lead dossier; require changed source/build bytes or a new concrete primitive/decoder leaf"
	if buildBounded {
		reason = fmt.Sprintf("build-bounded closed lead dossier (closed after %d attempt(s), close_reason does not name current build %s); re-probe only with proof the component CHANGED, then record an explicit reopen", count, strings.TrimSpace(currentBuild))
	}
	return LeadBudgetBlock{
		Surface:      firstNonEmpty(m.Surface, key),
		Strategy:     firstNonEmpty(m.Strategy, "closed-dossier"),
		Class:        firstNonEmpty(m.Class, class),
		Method:       firstNonEmpty(m.Method, method),
		Location:     firstNonEmpty(m.Location, location),
		Build:        strings.TrimSpace(currentBuild),
		Count:        count,
		LastUnix:     lastUnix,
		Reason:       reason,
		Fingerprint:  fp,
		BuildBounded: buildBounded,
	}, true
}

func leadDossierMentionsBuild(m LeadWorkspaceManifest, build string) bool {
	build = strings.ToLower(strings.TrimSpace(build))
	if build == "" {
		return false
	}
	if strings.Contains(strings.ToLower(strings.Join([]string{
		m.Location,
		m.CloseReason,
		m.LastEvidence,
		m.LastNote,
		m.NextMutation,
	}, " ")), build) {
		return true
	}
	for _, f := range m.Facts {
		if strings.Contains(strings.ToLower(f.Text+" "+f.Source), build) {
			return true
		}
	}
	for _, e := range m.Evidence {
		if strings.Contains(strings.ToLower(e.Source+" "+e.Path+" "+e.Note), build) {
			return true
		}
	}
	for _, r := range m.Recent {
		if strings.Contains(strings.ToLower(r.Evidence+" "+r.Note), build) {
			return true
		}
	}
	return false
}

func leadDossierLocationMatches(m LeadWorkspaceManifest, location string) bool {
	location = strings.ToLower(strings.TrimSpace(location))
	if location == "" {
		return true
	}
	for _, candidate := range []string{m.Location, m.Surface, m.Strategy} {
		candidate = strings.ToLower(strings.TrimSpace(candidate))
		if candidate != "" && (candidate == location || strings.Contains(candidate, location) || strings.Contains(location, candidate)) {
			return true
		}
	}
	return false
}

// leadBudgetNoProgressThreshold is how many non-progress outcomes on one typed lead identity + build
// (ignoring note prose) constitute a re-tread wall. Higher than the prose-fingerprint threshold (2)
// because this key is broader: any note, not one repeated root cause.
const leadBudgetNoProgressThreshold = 5

// leadBudgetScopeKey is the typed identity a block throttles, matching the fields
// LeadBudgetBlockedScoped queries on (surface/strategy/location/method/coverageKey), never the build or
// note. Used to dedup a typed no-progress block against a prose block for the same scope.
func leadBudgetScopeKey(b LeadBudgetBlock) string {
	return strings.ToLower(strings.Join([]string{b.Lead, b.Surface, b.Strategy, b.Location, b.Method, b.CoverageKey}, "\x00"))
}

func leadBudgetBlocks(limit int) []LeadBudgetBlock {
	events := readRecentOutcomeEvents(500)
	groups := map[string]*LeadBudgetBlock{}
	for _, e := range events {
		out := strings.ToLower(strings.TrimSpace(e.Outcome))
		coverageKey := strings.TrimSpace(e.CoverageKey)
		if coverageKey == "" {
			coverageKey = applyReachableTargetCoverageKey(AttemptResult{Lead: e.Lead}).CoverageKey
		}
		// Include the typed lead/build in the prose wall's identity. A later runtime
		// result clears only that lead's earlier wall, even when its note differs.
		scope := strings.ToLower(strings.Join([]string{e.Lead, e.Surface, e.Strategy, e.Location, e.Method, coverageKey, e.Build}, "\x00")) + "\x00"
		if e.Converted || e.Novel || out == "crashed" || out == "flagged" || out == "leaked" {
			for key := range groups {
				if strings.HasPrefix(key, scope) {
					delete(groups, key)
				}
			}
			continue
		}
		terminalHold := terminalNoProgressHoldEvent(e)
		if e.PreTargetBlocked || (out != "rejected" && out != "timeout" && !terminalHold) {
			continue
		}
		fp := wallFingerprint(e.Note)
		if terminalHold {
			fp = terminalNoProgressHoldFingerprint(e)
		}
		if fp == "" {
			fp = out
		}
		key := scope + fp
		g := groups[key]
		if g == nil {
			g = &LeadBudgetBlock{
				Surface: e.Surface, Strategy: e.Strategy, Class: e.Class, Method: e.Method,
				Location: e.Location, CoverageKey: coverageKey, Build: e.Build, Fingerprint: fp,
			}
			if terminalHold {
				g.Reason = "terminal HOLD/no-progress repeated; require source/build change or a new deterministic sink/placement"
			}
			groups[key] = g
		}
		g.Count++
		if e.Unix > g.LastUnix {
			g.LastUnix = e.Unix
		}
	}
	var out []LeadBudgetBlock
	for _, g := range groups {
		if g.Count < 2 {
			continue
		}
		if g.Reason == "" {
			g.Reason = "same rejected root cause repeated; require new method/seed/boundary"
		}
		out = append(out, *g)
	}
	// Typed per-lead/build no-progress pass, independent of note prose. The prose-keyed groups above split
	// on wallFingerprint(e.Note), so a lead rejected/held N times with N different notes made N groups of
	// Count=1 and never blocked (observed 2026-10-17 on the M2: 115 rejects -> 113 groups; 0 of 498 holds
	// folded; the hunter re-trod QuickLook/Spotlight/WebKit/GPU dead ends ~98% of cycles). This pass keys
	// only on typed identity + build, so repeated non-progress on one lead accrues regardless of wording;
	// a build bump or a new method resets the streak by changing the key.
	emittedScope := make(map[string]bool, len(out))
	for i := range out {
		emittedScope[leadBudgetScopeKey(out[i])] = true
	}
	typed := map[string]*LeadBudgetBlock{}
	for _, e := range events {
		o := strings.ToLower(strings.TrimSpace(e.Outcome))
		coverageKey := strings.TrimSpace(e.CoverageKey)
		if coverageKey == "" {
			coverageKey = applyReachableTargetCoverageKey(AttemptResult{Lead: e.Lead}).CoverageKey
		}
		// Strategy is free-form cycle prose. For a named lead the typed method,
		// location, coverage key and build identify the attempt class; keep the
		// strategy only for legacy rows without a lead key.
		strategyKey := e.Strategy
		if strings.TrimSpace(e.Lead) != "" {
			strategyKey = ""
		}
		key := strings.ToLower(strings.Join([]string{e.Lead, e.Surface, strategyKey, e.Location, e.Method, coverageKey, e.Build}, "\x00"))
		// Events arrive in ledger order. A real result ends the no-progress streak for
		// this exact lead and scope; historical holds cannot keep it parked forever.
		if e.Converted || e.Novel || o == "crashed" || o == "flagged" || o == "leaked" {
			delete(typed, key)
			continue
		}
		if o != "hold" && o != "rejected" && o != "timeout" && o != "parsed" && o != "killed-fp" {
			continue
		}
		if e.PreTargetBlocked {
			continue // infra/resource wait, not a re-tread
		}
		if hasRealExfilSink(e.ExfilSink) && !leakSensitivityForbidsSubmission(e.LeakSensitivity) {
			delete(typed, key) // submission-class OOB read, never a no-progress wall
			continue
		}
		g := typed[key]
		if g == nil {
			g = &LeadBudgetBlock{
				Lead:    e.Lead,
				Surface: e.Surface, Strategy: e.Strategy, Class: e.Class, Method: e.Method,
				Location: e.Location, CoverageKey: coverageKey, Build: e.Build,
				Fingerprint: "typed-no-progress",
				Reason:      "repeated no-progress outcomes on this lead/build with no artifact; require a new method, a build bump, or a deterministic sink before retry",
			}
			typed[key] = g
		}
		g.Count++
		if e.Unix > g.LastUnix {
			g.LastUnix = e.Unix
		}
	}
	for _, g := range typed {
		if g.Count < leadBudgetNoProgressThreshold {
			continue
		}
		if emittedScope[leadBudgetScopeKey(*g)] {
			continue // the prose pass already blocks this scope; don't double-emit
		}
		out = append(out, *g)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].LastUnix > out[j].LastUnix
	})
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out
}

func terminalNoProgressHoldEvent(e OutcomeEvent) bool {
	if strings.ToLower(strings.TrimSpace(e.Outcome)) != "hold" {
		return false
	}
	// A typed distinct-victim exfil sink is the structured assertion that this OOB /
	// uninitialized read has a live boundary channel. Per the OOB-read priority rule such
	// a lead is submission-class, never "no-progress": the prose sink/placement/exfil
	// match below must not auto-fold it. Only ExfilSinkNone (channel enumerated and ruled
	// out) or a converted artifact closes it. Replaces nothing yet matched here by prose;
	// it STOPS the prose match from firing when a real sink is declared (CLAUDE.md
	// "Structured signals, not substring matching").
	// A real exfil sink keeps the lead off the fold UNLESS the leaked bytes were inspected and
	// asserted low-sensitivity (no pointers/creds/cross-user data). That content is Tier-D/NEG, so
	// it may fold like any dead lead (AIFF/mdworker_shared 1789714494: real 60KB non-loopback leak,
	// but AI feature JSON via a CFString channel that cannot carry pointers). Unset/unknown
	// sensitivity fails open and still keeps the lead alive.
	if hasRealExfilSink(e.ExfilSink) && !leakSensitivityForbidsSubmission(e.LeakSensitivity) {
		return false
	}
	text := strings.ToLower(strings.Join([]string{
		e.Note,
		e.Evidence,
		e.FailureSubtype,
	}, " "))
	if text == "" {
		return false
	}
	noArtifact := strings.Contains(text, "target_trigger_sent=0") ||
		strings.Contains(text, "no ips/exfil/write/flag") ||
		strings.Contains(text, "no ips, exfiltration, write") ||
		(strings.Contains(text, "flag_captured=0") && strings.Contains(text, "memory_writes=none"))
	if !noArtifact {
		return false
	}
	externalDelta := strings.Contains(text, "retry only on source/build") ||
		strings.Contains(text, "retry on source/build") ||
		strings.Contains(text, "retry only on build/source") ||
		strings.Contains(text, "retry on build/source") ||
		strings.Contains(text, "re-audit on build bumps")
	if !externalDelta {
		return false
	}
	axesExhausted := strings.Contains(text, "all derived") ||
		strings.Contains(text, "all deterministic") ||
		strings.Contains(text, "no new deterministic conversion axis")
	if !axesExhausted {
		return false
	}
	return strings.Contains(text, "sink") ||
		strings.Contains(text, "placement") ||
		strings.Contains(text, "exfil") ||
		strings.Contains(text, "axes covered")
}

func terminalNoProgressHoldFingerprint(e OutcomeEvent) string {
	text := strings.ToLower(e.Note)
	parts := []string{"terminal HOLD/no-progress"}
	if strings.Contains(text, "target_trigger_sent=0") {
		parts = append(parts, "target-trigger-0")
	}
	if strings.Contains(text, "all derived") || strings.Contains(text, "all deterministic") || strings.Contains(text, "axes covered") {
		parts = append(parts, "axes-covered")
	}
	if strings.Contains(text, "source/build") || strings.Contains(text, "build/source") || strings.Contains(text, "build bumps") {
		parts = append(parts, "external-delta")
	}
	if strings.Contains(text, "sink") || strings.Contains(text, "placement") || strings.Contains(text, "exfil") {
		parts = append(parts, "new-sink-placement")
	}
	return strings.Join(parts, ":")
}

func leadBudgetBlockMatches(q, b LeadBudgetBlock) bool {
	matches := 0
	scopeMatches := 0
	if q.Lead != "" && b.Lead != "" {
		if !strings.EqualFold(q.Lead, b.Lead) {
			return false
		}
		matches++
		scopeMatches++
	}
	if q.CoverageKey != "" && b.CoverageKey != "" {
		if !strings.EqualFold(q.CoverageKey, b.CoverageKey) {
			return false
		}
		matches++
		scopeMatches++
	}
	if q.Class != "" && b.Class != "" {
		if q.Class != b.Class {
			return false
		}
		matches++
	}
	if q.Method != "" && b.Method != "" {
		if q.Method != b.Method {
			return false
		}
		matches++
	}
	if q.Surface != "" && b.Surface != "" && looseSame(q.Surface, b.Surface) {
		matches++
		scopeMatches++
	}
	if q.Strategy != "" && b.Strategy != "" && looseSame(q.Strategy, b.Strategy) {
		matches++
		scopeMatches++
	}
	if q.Location != "" && b.Location != "" && looseSame(q.Location, b.Location) {
		matches++
		scopeMatches++
	}
	return scopeMatches >= 1 && matches >= 2
}

func looseSame(a, b string) bool {
	a = strings.ToLower(strings.TrimSpace(a))
	b = strings.ToLower(strings.TrimSpace(b))
	if a == "" || b == "" {
		return false
	}
	if a == b {
		return true
	}
	if len(a) < 4 || len(b) < 4 {
		return false
	}
	return strings.Contains(a, b) || strings.Contains(b, a)
}

func CorpusHygiene(maxPerFormat int) CorpusHygieneReport {
	if maxPerFormat <= 0 {
		maxPerFormat = corpusCapPerFormat
	}
	r := CorpusHygieneReport{MaxPerFormat: maxPerFormat}
	corpusMu.Lock()
	defer corpusMu.Unlock()
	rootDir := dataPath("corpus")
	ents, err := os.ReadDir(rootDir)
	if err != nil {
		return r
	}
	for _, e := range ents {
		if !e.IsDir() {
			continue
		}
		r.Formats++
		dir := filepath.Join(rootDir, e.Name())
		before := len(seedPaths(dir))
		r.SeedsBefore += before
		evictOldest(dir, maxPerFormat)
		after := len(seedPaths(dir))
		r.SeedsAfter += after
		if before > after {
			r.Removed += before - after
		}
	}
	return r
}

func hotTargetKey(t ReachableTarget) string {
	key := t.Boundary + "-" + t.Parser + "-" + t.Format
	if strings.TrimSpace(t.CoverageKey) != "" {
		key += "-" + t.CoverageKey
	}
	return safeName(key)
}

func reachableTargetKeySlug(key string) string {
	key = strings.TrimSpace(key)
	key = strings.TrimPrefix(key, "yield:")
	key = strings.TrimPrefix(key, "reachable-parser:")
	return safeName(key)
}

// IsStandingProtectedReachableTarget applies standing protection only to an
// exact parser-leaf identity. Broad token containment must not bury sibling
// leaves that share a framework, importer, daemon, or file format.
func IsStandingProtectedReachableTarget(t ReachableTarget) bool {
	identity := AttemptResult{
		ComponentClass:    t.Process,
		Boundary:          t.Boundary,
		Primitive:         t.Class,
		RootCauseLocation: firstNonEmpty(t.CoverageKey, t.Parser),
	}
	aliases := []string{
		hotTargetKey(t),
		"reachable-parser:" + hotTargetKey(t),
		strings.TrimSpace(t.CoverageKey),
		strings.Join([]string{t.Parser, t.Format, t.CoverageKey}, " "),
		strings.Join([]string{t.Boundary, t.Process, t.Parser, t.Format, t.CoverageKey}, " "),
	}
	// A row with no separate coverage key is identified by its parser name alone, so a ledger
	// token naming that exact service (e.g. "keyboardservices textreplacement") must match it.
	if strings.TrimSpace(t.CoverageKey) == "" && strings.TrimSpace(t.Parser) != "" {
		aliases = append(aliases, strings.TrimSpace(t.Parser))
	}
	for _, sources := range [][]standingProtectionSource{submittedSurfaceSources(), suppressSources()} {
		for _, source := range sources {
			if submittedSurfaceStructuredMatch(identity, source.Entry) {
				return true
			}
			token := normalizeStructuredStandingProtectionIdentity(source.Entry.Token)
			if token == "" {
				continue
			}
			for _, alias := range aliases {
				if token == normalizeStructuredStandingProtectionIdentity(alias) {
					return true
				}
			}
		}
	}
	return false
}

func applyReachableTargetCoverageKey(r AttemptResult) AttemptResult {
	if strings.TrimSpace(r.CoverageKey) != "" {
		r.CoverageKey = strings.TrimSpace(r.CoverageKey)
		return r
	}
	lead := reachableTargetKeySlug(r.Lead)
	if lead == "" || lead == "unknown" {
		return r
	}
	if ck, ok := reachableCoverageKeyForLead(lead); ok {
		r.CoverageKey = ck
	}
	return r
}

func ReachableTargetByKey(key string) (ReachableTarget, bool) {
	if strings.TrimSpace(key) == "" {
		return ReachableTarget{}, false
	}
	want := reachableTargetKeySlug(key)
	for _, t := range ReachableTargets() {
		if hotTargetKey(t) == want {
			return t, true
		}
	}
	return ReachableTarget{}, false
}

func classBaseScore(class string) float64 {
	switch class {
	case "browser-sandbox-escape", "wireless-proximity-0click", "0-click-proximity-parser", "0-click-victim-artifact-template", "pcc-boundary-impact":
		return 130
	case "kernel-memory-corruption", "kernel-primitive-conversion", "kernel-groom-matrix", "kernel-grammar-harness", "mach-port-primitive-conversion", "heap-grooming":
		return 125
	case "xpc-jop-sandbox-pivot", "sandbox-escape":
		return 120
	case RenderMaterializationCoverageClass:
		return 118
	case "entitlement-confused-deputy", "kernel-reachability-workflow":
		return 115
	case "memory-safety-codec", GenericParserCoverageClass:
		return 110
	case "integer-overflow", "type-confusion":
		return 95
	case "privileged-sink", "spoofed-injection":
		return 85
	case "tcc/sandbox-data":
		return 80
	case "race-toctou", DeferredMetadataTrustInversionClass:
		return 75
	case "info-leak/aslr", "file-read/traversal":
		return 70
	default:
		return 50
	}
}

func methodScore(method string) float64 {
	// Ranked by what actually produced accepted/reproduced memcorrupt findings here: disasm-diff and
	// differential/CVE-variant RE won every time (CoreSymbolication LC_SEGMENT_64, AppleUSBFTDI
	// CVE-2026-43753, cche underflows); blind structure-preserving fuzzing of saturated codecs
	// produced 0 crashes over 73M+ execs. So disasm/differential/runtime-trace now outrank fuzz.
	// static-audit alone stays penalized (no runtime artifact => Gate-0 dead).
	switch method {
	case "disasm-diff":
		return 25
	case "hostile-server-reply":
		return 24
	case "caller-parameter-geometry":
		return 23
	case RenderMaterializationMethod:
		return 22
	case "differential":
		return 20
	case DynamicParserTriageMethod:
		return 19
	case "auth-state-machine":
		return 18
	case "runtime-trace":
		return 15
	case "disasm-diff + mdls-oracle":
		return 14
	case "privacy-state-adjacent":
		return 12
	case "structure-preserving-fuzz":
		return 8
	case "local-string-scan":
		return 4
	case "static-audit":
		return -10
	default:
		return 0
	}
}

type readinessScore struct {
	Score            float64
	Readiness        int
	RequiredArtifact string
	Budget           string
	Reasons          []string
}

func targetReadiness(t ReachableTarget) readinessScore {
	r := readinessScore{RequiredArtifact: requiredArtifactForTarget(t)}
	text := strings.ToLower(strings.Join([]string{
		t.Boundary,
		t.Process,
		t.Parser,
		t.Format,
		t.Class,
		t.Method,
		t.Trigger,
		t.Note,
		t.ArtifactWatcher,
		t.TargetFlagClass,
		t.VictimRunner,
		t.LastDistinctVictimResult,
		t.HardWallStatus,
	}, " "))

	if strings.TrimSpace(t.Trigger) != "" {
		r.Score += 8
		r.Readiness += 10
	}
	if strings.TrimSpace(t.Process) != "" {
		r.Score += 8
		r.Readiness += 10
	}
	if strings.TrimSpace(t.VictimRunner) != "" {
		r.Score += 25
		r.Readiness += 25
		r.Reasons = append(r.Reasons, "victim-runner ready")
	}
	if strings.TrimSpace(t.ArtifactWatcher) != "" {
		r.Score += 20
		r.Readiness += 20
		r.Reasons = append(r.Reasons, "artifact-watcher ready")
	}
	if targetFlagClassApplies(t.TargetFlagClass) {
		r.Score += 18
		r.Readiness += 15
		r.Reasons = append(r.Reasons, "target-flag class:"+t.TargetFlagClass)
	}
	if strings.EqualFold(strings.TrimSpace(t.Method), "caller-parameter-geometry") {
		r.Score += 26
		r.Readiness += 18
		r.Reasons = append(r.Reasons, "caller-parameter geometry coverage")
	}
	if strings.EqualFold(strings.TrimSpace(t.Method), RenderMaterializationMethod) || strings.EqualFold(strings.TrimSpace(t.Class), RenderMaterializationCoverageClass) {
		r.Score += 24
		r.Readiness += 18
		r.Reasons = append(r.Reasons, "render materialization coverage")
	}
	if distinctVictimVerified(text) {
		r.Score += 35
		r.Readiness += 25
		r.Reasons = append(r.Reasons, "distinct-victim verified")
	}
	if deliveryBoundaryReady(text) {
		r.Score += 12
		r.Readiness += 10
		r.Reasons = append(r.Reasons, "delivery-boundary ready")
	}
	if invalidBoundaryProof(text) {
		r.Score -= 70
		r.Readiness -= 35
		r.Budget = "needs-boundary"
		r.Reasons = append(r.Reasons, "needs real boundary proof")
	}
	if hardWallRecorded(text) {
		r.Score -= 140
		r.Readiness -= 60
		r.Budget = "blocked"
		r.Reasons = append(r.Reasons, "hard wall recorded")
	}
	if r.Readiness < 0 {
		r.Readiness = 0
	}
	if r.Readiness > 100 {
		r.Readiness = 100
	}
	if r.RequiredArtifact != "" {
		r.Reasons = append(r.Reasons, "artifact:"+r.RequiredArtifact)
	}
	return r
}

func targetFlagClassApplies(s string) bool {
	s = strings.ToLower(strings.TrimSpace(s))
	return s != "" && s != "n/a" && s != "none" && s != "no"
}

func requiredArtifactForTarget(t ReachableTarget) string {
	if targetFlagClassApplies(t.TargetFlagClass) {
		return "FLAG_CAPTURED evidence"
	}
	if s := strings.TrimSpace(t.ArtifactWatcher); s != "" {
		return s
	}
	text := strings.ToLower(t.Class + " " + t.Method + " " + t.Boundary + " " + t.Note)
	switch {
	case strings.Contains(text, "kernel") || strings.Contains(text, "panic"):
		return "panic .ips"
	case strings.Contains(text, "tcc") || strings.Contains(text, "sandbox") || strings.Contains(text, "sink") || strings.Contains(text, "leak"):
		return "protected side-effect readback"
	default:
		return "distinct-victim .ips"
	}
}

// These classifiers run per outcome event inside HotTargets()'s per-target loop.
// Compiling them at package scope (not per call) keeps that loop off the regexp
// compiler; the patterns are unchanged from the former in-function MustCompile calls.
var (
	reDVNeedsFresh     = regexp.MustCompile(`\b(candidate|needs fresh|needs run|needs repro)\b`)
	reDVVerified       = regexp.MustCompile(`\b(distinct[- ]victim verified|distinct[- ]victim confirmed|victim[- ]side (?:observed|verified|confirmed)|procname[=! ]+not|verified[- ]victim|gate[- ]0 verified|crash in victim)\b`)
	reDeliveryBoundary = regexp.MustCompile(`\b(0[- ]click|zero[- ]click|importer|preview|thumbnail|attachment|mach[- ]lookup|xpc|daemon|privilege boundary|delivery boundary|device[- ]served)\b`)
	reInvalidBoundary  = regexp.MustCompile(`\b(self[- ]harness|same[- ]process|same[- ]uid|fake object|fake context|harness constructs|simulated|loopback|sip[- ]off|sip disabled|no distinct victim|no boundary)\b`)
	reHardWallRecorded = regexp.MustCompile(`\b(hard_wall|hard wall|walled|audited neg|audited negative|known neg|submitted)\b`)
)

func distinctVictimVerified(text string) bool {
	if reDVNeedsFresh.MatchString(text) {
		return false
	}
	return reDVVerified.MatchString(text)
}

func deliveryBoundaryReady(text string) bool {
	return reDeliveryBoundary.MatchString(text)
}

func invalidBoundaryProof(text string) bool {
	return reInvalidBoundary.MatchString(text)
}

func hardWallRecorded(text string) bool {
	return reHardWallRecorded.MatchString(text)
}

func targetInvalidEvidenceEvent(e OutcomeEvent) bool {
	text := strings.ToLower(strings.Join([]string{e.Outcome, e.Note, e.Evidence}, " "))
	return invalidBoundaryProof(text) ||
		noteConfessesSimulation(e.Note) ||
		noteOrEvidenceMatches(e.Note, e.Evidence, policyDeadRe) ||
		leakSandboxSimulated(e.Note, e.Evidence) ||
		crashIPSNeg(e.Evidence)
}

// The coverage_key is the unique typed identity of a reachable-parser row. When
// both sides carry it, attempts recorded under the hunter's CONCRETE method
// (runtime-trace, static-audit, structure-preserving-fuzz, ...) are attempts on
// this cell even though the queue row scores a synthetic method such as
// llm-directed-parser-triage. Requiring method equality here made 15 recorded
// current-build cells on one coverage_key count as zero, so the row stayed
// "uncovered current build" with budget=open and re-leased every cycle. Class
// still has to match so a different bug class on the same cell stays fresh, and
// hard-wall blocking stays method-scoped in HotTargets (a wall is only valid for
// the methodology that produced it).
func targetMatchesCell(t ReachableTarget, c CoverageCell) bool {
	if c.Class != t.Class {
		return false
	}
	if targetKey := strings.TrimSpace(t.CoverageKey); targetKey != "" {
		if cellKey := strings.TrimSpace(c.CoverageKey); cellKey != "" {
			return strings.EqualFold(targetKey, cellKey)
		}
	}
	if c.Method != t.Method {
		return false
	}
	hay := strings.ToLower(c.Location + " " + c.Note + " " + c.Evidence)
	if !targetCoverageKeyMatches(t, hay) {
		return false
	}
	return anyNeedle(hay, t.Parser, t.Format, t.Process)
}

func targetMatchesEvent(t ReachableTarget, e OutcomeEvent) bool {
	if e.Class != "" && e.Class != t.Class {
		return false
	}
	// Exact typed coverage_key identity counts the event regardless of the
	// concrete method the hunter recorded (see targetMatchesCell).
	if targetKey := strings.TrimSpace(t.CoverageKey); targetKey != "" {
		eventKey := strings.TrimSpace(e.CoverageKey)
		if eventKey == "" {
			eventKey = applyReachableTargetCoverageKey(AttemptResult{Lead: e.Lead}).CoverageKey
		}
		if eventKey != "" {
			return strings.EqualFold(targetKey, eventKey)
		}
	}
	if e.Method != "" && e.Method != t.Method {
		return false
	}
	hay := strings.ToLower(strings.Join([]string{e.Surface, e.Strategy, e.Location, e.Note, e.Evidence}, " "))
	if !targetCoverageKeyMatches(t, hay) {
		return false
	}
	return anyNeedle(hay, t.Parser, t.Format, t.Process)
}

func targetMatchesBudget(t ReachableTarget, b LeadBudgetBlock) bool {
	if targetKey := strings.TrimSpace(t.CoverageKey); targetKey != "" {
		if budgetKey := strings.TrimSpace(b.CoverageKey); budgetKey != "" {
			return strings.EqualFold(targetKey, budgetKey)
		}
	}
	hay := strings.ToLower(strings.Join([]string{b.Surface, b.Strategy, b.Location, b.Fingerprint}, " "))
	if !targetCoverageKeyMatches(t, hay) {
		return false
	}
	return anyNeedle(hay, t.Parser, t.Format, t.Process)
}

func targetCoverageKeyMatches(t ReachableTarget, hay string) bool {
	key := strings.ToLower(strings.TrimSpace(t.CoverageKey))
	return key == "" || strings.Contains(hay, key)
}

// isNeedleSeparator matches the `[,\s/]+` token split anyNeedle used to run as a
// regexp. anyNeedle is on the per-target x per-event hot path in HotTargets();
// compiling and running that regexp on every call was the dominant cost that
// pushed `appleworm-mem hot-targets` past 60s. strings.FieldsFunc is allocation-light
// and compiles nothing. The separator set is Go regexp `\s` (ASCII) plus ',' '/'.
func isNeedleSeparator(r rune) bool {
	switch r {
	case ',', '/', ' ', '\t', '\n', '\f', '\r':
		return true
	}
	return false
}

func anyNeedle(hay string, values ...string) bool {
	for _, v := range values {
		for _, p := range strings.FieldsFunc(strings.ToLower(v), isNeedleSeparator) {
			if len(p) >= 4 && strings.Contains(hay, p) {
				return true
			}
		}
	}
	return false
}

func isMemcorruptClass(class string) bool {
	switch class {
	case "memory-safety-codec", GenericParserCoverageClass, RenderMaterializationCoverageClass, "integer-overflow", "type-confusion":
		return true
	}
	return false
}

func strategyBoost(t ReachableTarget, arms []StratStat, now int64) float64 {
	hay := strings.ToLower(t.Boundary + " " + t.Process + " " + t.Parser + " " + t.Format + " " + t.Method + " " + t.Class)
	matched := false
	best := 0.0
	for _, a := range arms {
		arm := strings.ToLower(a.Surface + " " + a.Strategy)
		if !anyNeedle(arm, t.Parser, t.Format, t.Class, t.Boundary, t.Process) && !anyNeedle(hay, a.Surface) {
			continue
		}
		mean := decayedMean(&a, now)
		boost := mean * 8
		if a.Attempts >= 5 && mean <= 0 {
			boost -= 20
		}
		if !matched || boost > best {
			best = boost
			matched = true
		}
	}
	// EV protection for the fat-tailed, highest-payout memcorrupt classes: a negative LEARNED
	// mean here was almost always earned by the WRONG method (blind fuzzing saturated codecs),
	// not the category itself. classBaseScore already ranks these top on payout ceiling ($250K+),
	// so floor how far a stale negative bandit mean can bury a memcorrupt target below cheap logic
	// leads -- keep it explorable via the disasm-first method (methodScore now favors disasm).
	if matched && best < -8 && isMemcorruptClass(t.Class) {
		best = -8
	}
	return best
}

var (
	reHex    = regexp.MustCompile(`0x[0-9a-f]+`)
	reNumber = regexp.MustCompile(`\b\d+\b`)
	reSpace  = regexp.MustCompile(`\s+`)
)

func wallFingerprint(note string) string {
	s := strings.ToLower(strings.TrimSpace(note))
	if s == "" {
		return ""
	}
	s = reHex.ReplaceAllString(s, "0xHEX")
	s = reNumber.ReplaceAllString(s, "N")
	s = reSpace.ReplaceAllString(s, " ")
	if len(s) > 160 {
		s = s[:160]
	}
	return s
}

func firstStrings(in []string, n int) []string {
	if n <= 0 || len(in) <= n {
		return in
	}
	return in[:n]
}

func displayDash(s string) string {
	if strings.TrimSpace(s) == "" {
		return "-"
	}
	return strings.TrimSpace(s)
}
