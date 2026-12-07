package learning

import (
	"encoding/json"
	"fmt"
	"math"
	"math/rand"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// rewardHalfLifeDays decays an arm's learned mean so a surface that paid months ago (and has since been
// patched) loses its stale high mean instead of ranking forever. The bandit already stores LastUnix; it
// was unused in ranking until now.
const rewardHalfLifeDays = 21.0

// decayedMean weights an arm's mean by an exponential half-life on its last-update age. now is passed in
// for determinism (tests). A just-updated arm decays ~0, so freshly-learned means are unchanged.
func decayedMean(e *StratStat, now int64) float64 {
	if e == nil || e.Attempts == 0 {
		return 0
	}
	if e.LastUnix <= 0 || now <= e.LastUnix {
		return e.MeanReward
	}
	ageDays := float64(now-e.LastUnix) / 86400.0
	return e.MeanReward * math.Pow(0.5, ageDays/rewardHalfLifeDays)
}

// ClassifySurface exposes the (unexported) win-class classifier so payout ranking in other packages can
// map a surface/cue to its learned bandit class.
func ClassifySurface(surface string) string { return classify(surface) }

// LearnedClassMean is the attempts-weighted, time-decayed mean reward across every bandit arm whose
// surface classifies to class. Returns (mean, totalAttempts); (0,0) when the class has no history.
func LearnedClassMean(class string, now int64) (float64, int) {
	class = strings.TrimSpace(class)
	if class == "" {
		return 0, 0
	}
	stratMu.Lock()
	m := loadStrategy()
	stratMu.Unlock()
	var sum float64
	var n int
	for _, e := range m {
		if classify(e.Surface) != class {
			continue
		}
		sum += decayedMean(e, now) * float64(e.Attempts)
		n += e.Attempts
	}
	if n == 0 {
		return 0, 0
	}
	return sum / float64(n), n
}

// LearnedClassFactor maps a class's learned decayed mean onto an EV multiplier in [0.5, 1.5], neutral
// 1.0 when the class has no learned attempts. This is the mechanism that finally lets the bandit's
// payoff RANK bounty leads — previously MeanReward was shown to the model but never fed the queue.
func LearnedClassFactor(class string, now int64) float64 {
	mean, n := LearnedClassMean(class, now)
	if n == 0 {
		return 1.0
	}
	f := 1.0 + mean/16.0 // mean spans ~[-0.25, 8]; keep the swing modest so payout ceiling still dominates
	if f < 0.5 {
		f = 0.5
	}
	if f > 1.5 {
		f = 1.5
	}
	return f
}

// StratStat is the learned payoff of applying one STRATEGY to one SURFACE — a
// bandit arm. The seeder/fuzzer EXPLOIT high-mean arms and EXPLORE untried ones,
// replacing uniform effort across a hardcoded target list.
type StratStat struct {
	Surface    string  `json:"surface"`
	Strategy   string  `json:"strategy"`
	Attempts   int     `json:"attempts"`
	Crashes    int     `json:"crashes"`
	SumReward  float64 `json:"sum_reward"`
	MeanReward float64 `json:"mean_reward"`
	LastUnix   int64   `json:"last_unix"`
}

// ucbScore returns the UCB1 upper-confidence bound for an arm, using decayed mean
// as the exploitation term. N is the total attempts across all candidates for the
// surface; n is this arm's attempts. Untried arms get an infinite bonus so they are
// preferred over known-negative arms.
func ucbScore(arm *StratStat, N int, now int64) float64 {
	if arm == nil || arm.Attempts == 0 || N <= 0 {
		return 1e9
	}
	mean := decayedMean(arm, now)
	exploration := math.Sqrt(2.0 * math.Log(float64(N)) / float64(arm.Attempts))
	return mean + exploration
}

const armSep = "\x00"

var stratMu sync.Mutex

func strategyFile() string { return dataPath("strategy.json") }

// UpdateStrategy folds one attempt's reward into the (surface,strategy) arm.
func UpdateStrategy(surface, strategy string, reward float64, crashed bool) {
	surface = strings.TrimSpace(surface)
	strategy = strings.TrimSpace(strategy)
	if surface == "" || strategy == "" {
		return
	}
	stratMu.Lock()
	defer stratMu.Unlock()
	_ = withStoreLock("strategy", func() error {
		m := loadStrategy()
		k := strategyKey(surface, strategy)
		e := m[k]
		if e == nil {
			e = &StratStat{Surface: surface, Strategy: canonicalRunKey(strategy)}
			m[k] = e
		}
		e.Attempts++
		if crashed {
			e.Crashes++
		}
		e.SumReward += reward
		e.MeanReward = e.SumReward / float64(e.Attempts)
		e.LastUnix = time.Now().Unix()
		saveStrategy(m)
		return nil
	})
}

// RebuildStrategyFromOutcomes regenerates strategy.json from the append-only
// outcome ledger. It preserves recorded rewards for historical scoring stability
// while excluding typed pre-target rows that never reached an Apple target.
func RebuildStrategyFromOutcomes() int {
	evs := readAll()
	m := map[string]*StratStat{}
	for _, e := range evs {
		r := AttemptResult{
			Surface:             e.Surface,
			Strategy:            e.Strategy,
			Note:                e.Note,
			PreTargetBlocked:    e.PreTargetBlocked,
			PreTargetBlockedSet: e.PreTargetBlockedSet,
			FailureSubtype:      e.FailureSubtype,
		}
		r = normalizePreTargetBlocked(r)
		if attemptStoppedPreTarget(r) {
			continue
		}
		upsertStrategyArm(m, e.Surface, e.Strategy, e.Reward, isArtifactOutcome(e.Outcome), e.Unix)
	}
	stratMu.Lock()
	defer stratMu.Unlock()
	_ = withStoreLock("strategy", func() error {
		saveStrategy(m)
		return nil
	})
	return len(m)
}

// RepairPreTargetStrategyProgress removes historical pre-target blocker rows
// from affected bandit arms without rewriting unrelated generated arms.
func RepairPreTargetStrategyProgress() int {
	evs := readAll()
	affected := map[string]bool{}
	rebuilt := map[string]*StratStat{}
	for _, e := range evs {
		r := normalizePreTargetBlocked(AttemptResult{
			Surface:             e.Surface,
			Strategy:            e.Strategy,
			Note:                e.Note,
			PreTargetBlocked:    e.PreTargetBlocked,
			PreTargetBlockedSet: e.PreTargetBlockedSet,
			FailureSubtype:      e.FailureSubtype,
		})
		key := strategyKey(e.Surface, e.Strategy)
		if key == "" {
			continue
		}
		if attemptStoppedPreTarget(r) {
			affected[key] = true
			continue
		}
		upsertStrategyArm(rebuilt, e.Surface, e.Strategy, e.Reward, isArtifactOutcome(e.Outcome), e.Unix)
	}
	if len(affected) == 0 {
		return 0
	}
	stratMu.Lock()
	defer stratMu.Unlock()
	_ = withStoreLock("strategy", func() error {
		m := loadStrategy()
		for key := range affected {
			if e, ok := rebuilt[key]; ok {
				m[key] = e
			} else {
				delete(m, key)
			}
		}
		saveStrategy(m)
		return nil
	})
	return len(affected)
}

func upsertStrategyArm(m map[string]*StratStat, surface, strategy string, reward float64, crashed bool, unix int64) {
	surface = strings.TrimSpace(surface)
	strategy = strings.TrimSpace(strategy)
	if surface == "" || strategy == "" {
		return
	}
	k := strategyKey(surface, strategy)
	e := m[k]
	if e == nil {
		e = &StratStat{Surface: surface, Strategy: canonicalRunKey(strategy)}
		m[k] = e
	}
	e.Attempts++
	if crashed {
		e.Crashes++
	}
	e.SumReward += reward
	e.MeanReward = e.SumReward / float64(e.Attempts)
	if unix > e.LastUnix {
		e.LastUnix = unix
	}
}

func strategyKey(surface, strategy string) string {
	surface = strings.TrimSpace(surface)
	strategy = strings.TrimSpace(strategy)
	if surface == "" || strategy == "" {
		return ""
	}
	return surface + armSep + canonicalRunKey(strategy)
}

// isLabelledRunCounter matches a segment that NAMES itself as run identity ("cycle35", "iter7",
// "run12"): a known run label immediately followed by digits.
func isLabelledRunCounter(seg string) bool {
	n := countTrailingDigits(seg)
	if n == 0 || n == len(seg) {
		return false
	}
	switch strings.ToLower(seg[:len(seg)-n]) {
	case "cycle", "iter", "iteration", "run", "pass", "attempt", "try", "seq", "rev":
		return true
	}
	return false
}

func countTrailingDigits(s string) int {
	n := 0
	for i := len(s) - 1; i >= 0; i-- {
		if s[i] < '0' || s[i] > '9' {
			break
		}
		n++
	}
	return n
}

// splitRunSegments splits on `-`/`_` only, keeping the separator that PRECEDED each segment, so a
// string with nothing to drop can be rebuilt byte-identically.
func splitRunSegments(s string) (segs []string, seps []byte) {
	seps = append(seps, 0)
	start := 0
	for i := 0; i < len(s); i++ {
		if s[i] != '-' && s[i] != '_' {
			continue
		}
		segs = append(segs, s[start:i])
		seps = append(seps, s[i])
		start = i + 1
	}
	segs = append(segs, s[start:])
	return segs, seps
}

// canonicalRunKey strips run-identity segments so one STRATEGY that a loop re-mints every cycle is
// ONE bandit arm and one denylist token instead of a fresh identity per run.
//
// Observed defect this closes: 3 arms for one sharedfilelistd replay
// ("...-replay", "...-replay-cycle35", "...-replay-cycle41"). Every such arm stays at attempts=1,
// so UCB never converges (ucbScore returns 1e9 for an untried arm, so a re-minted alias always
// outranks real new ground) and each mean is frozen at its first observation. It also makes a
// precise operator denylist token unfollowable, because the next cycle mints a spelling the token
// does not contain.
//
// Only explicitly labelled counters ("cycle35", "run12") are dropped. Bare numeric segments are
// preserved because their meaning cannot be inferred from spelling: the live SMB ledger uses
// 1055..1066 as response lengths paired with different leak sizes, while CVE and OS version
// segments are also semantically significant. Producers that need folding must label run identity.
//
// A string with no run-identity segment is returned byte-identical, so existing arm keys and
// ledger tokens do not re-key. Verified against the live 1037-arm ledger: 0 semantically distinct
// arms collide.
func canonicalRunKey(s string) string {
	if s == "" {
		return s
	}
	segs, seps := splitRunSegments(s)
	keep := make([]bool, len(segs))
	dropped := false
	for i, seg := range segs {
		keep[i] = true
		if isLabelledRunCounter(seg) {
			keep[i] = false
			dropped = true
		}
	}
	if !dropped {
		return s
	}
	var out strings.Builder
	out.Grow(len(s))
	wrote := false
	for i, seg := range segs {
		if !keep[i] {
			continue
		}
		if wrote && seps[i] != 0 {
			out.WriteByte(seps[i])
		}
		out.WriteString(seg)
		wrote = true
	}
	if !wrote {
		return s
	}
	return out.String()
}

func loadStrategy() map[string]*StratStat {
	m := map[string]*StratStat{}
	data, err := os.ReadFile(strategyFile())
	if err != nil {
		return m
	}
	_ = json.Unmarshal(data, &m)
	if m == nil {
		m = map[string]*StratStat{}
	}
	return m
}

func saveStrategy(m map[string]*StratStat) {
	_ = os.MkdirAll(filepath.Dir(strategyFile()), 0o755)
	data, err := json.Marshal(m) // compact: rewritten on every Observe; indentation is pure write-amp here
	if err != nil {
		return
	}
	_ = atomicWriteFile(strategyFile(), data, 0o644)
}

// RankStrategies returns the arms for a surface, best decayed mean reward first.
func RankStrategies(surface string) []StratStat {
	stratMu.Lock()
	defer stratMu.Unlock()
	m := loadStrategy()
	now := time.Now().Unix()
	var out []StratStat
	for _, e := range m {
		if e.Surface == surface {
			out = append(out, *e)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		mi := decayedMean(&out[i], now)
		mj := decayedMean(&out[j], now)
		if mi != mj {
			return mi > mj
		}
		return out[i].Attempts > out[j].Attempts
	})
	return out
}

// TopArms returns the n highest decayed-mean-reward arms across ALL surfaces — the
// exploit targets the seeder/brainstorm should repeat. Ties break toward more-proven
// (more attempts). This is the read-back that makes the next hunt's leads memory-derived.
func TopArms(n int) []StratStat {
	stratMu.Lock()
	defer stratMu.Unlock()
	m := loadStrategy()
	now := time.Now().Unix()
	arms := make([]StratStat, 0, len(m))
	for _, e := range m {
		arms = append(arms, *e)
	}
	sort.Slice(arms, func(i, j int) bool {
		mi := decayedMean(&arms[i], now)
		mj := decayedMean(&arms[j], now)
		if mi != mj {
			return mi > mj
		}
		return arms[i].Attempts > arms[j].Attempts
	})
	if n > 0 && len(arms) > n {
		arms = arms[:n]
	}
	return arms
}

// PickStrategy chooses among candidate strategies for a surface via epsilon-greedy:
// with prob epsilon, explore (prefer an UNTRIED candidate, else random); otherwise
// exploit the highest learned mean. Untried arms count as 0 under exploit, so a
// known-negative arm loses to an untried one (optimism toward the unknown). rng is
// caller-supplied for determinism.
func PickStrategy(surface string, candidates []string, epsilon float64, rng *rand.Rand) string {
	if len(candidates) == 0 {
		return ""
	}
	stratMu.Lock()
	m := loadStrategy()
	stratMu.Unlock()

	if rng != nil && rng.Float64() < epsilon {
		var untried []string
		for _, c := range candidates {
			if m[surface+armSep+c] == nil {
				untried = append(untried, c)
			}
		}
		if len(untried) > 0 {
			return untried[rng.Intn(len(untried))]
		}
		return candidates[rng.Intn(len(candidates))]
	}

	now := time.Now().Unix()
	// Total attempts across all candidates for this surface, for UCB normalization.
	N := 0
	for _, c := range candidates {
		if e := m[surface+armSep+c]; e != nil {
			N += e.Attempts
		}
	}
	best := candidates[0]
	bestScore := -1e9
	for _, c := range candidates {
		score := ucbScore(m[surface+armSep+c], N, now)
		if score > bestScore {
			bestScore = score
			best = c
		}
	}
	return best
}

// StrategySummary is a compact prompt digest of what's worked per surface. Arms are
// ranked by time-decayed mean so stale high-reward arms do not crowd out fresher work.
func StrategySummary() string {
	stratMu.Lock()
	defer stratMu.Unlock()
	m := loadStrategy()
	if len(m) == 0 {
		return ""
	}
	now := time.Now().Unix()
	arms := make([]StratStat, 0, len(m))
	for _, e := range m {
		arms = append(arms, *e)
	}
	sort.Slice(arms, func(i, j int) bool {
		mi := decayedMean(&arms[i], now)
		mj := decayedMean(&arms[j], now)
		return mi > mj
	})
	var b strings.Builder
	b.WriteString("STRATEGY MEMORY — learned payoff of (surface, strategy). Prefer high-reward arms; an arm not listed is unexplored. Decayed mean halves every 21 days.\n")
	for i, a := range arms {
		if i >= 30 {
			break
		}
		dm := decayedMean(&a, now)
		b.WriteString(fmt.Sprintf("- %s / %s: decayed-mean %.2f raw-mean %.2f over %d (%d crashes)\n", a.Surface, a.Strategy, dm, a.MeanReward, a.Attempts, a.Crashes))
	}
	return b.String()
}
