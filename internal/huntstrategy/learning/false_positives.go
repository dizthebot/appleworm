package learning

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// FalsePositive records a convincing lead that was investigated and disproved.
// It is separate from outcomes.jsonl (which scores attempts) and findings.jsonl
// (which banks wins). A false-positive ledger prevents the same artifact from
// being re-investigated in future scans or sessions.
type FalsePositive struct {
	Unix          int64  `json:"unix"`
	Lead          string `json:"lead,omitempty"`           // stable lead key
	Surface       string `json:"surface"`                  // surface string, e.g. fuzz:exr
	Strategy      string `json:"strategy,omitempty"`       // approach used
	Class         string `json:"class,omitempty"`          // typed coverage bug class
	Method        string `json:"method,omitempty"`         // typed coverage method
	Location      string `json:"location,omitempty"`       // typed coverage location
	Artifact      string `json:"artifact"`                 // what the lead looked like (pattern/sample/hash)
	Disproof      string `json:"disproof"`                 // why it is not a vulnerability
	DisproofClass string `json:"disproof_class,omitempty"` // typed root cause for self-correction and recurrence analysis
	CostMinutes   int    `json:"cost_minutes,omitempty"`   // investigation cost, for meta-learning
	Provenance    string `json:"provenance,omitempty"`     // source/build/artifact provenance string
	Sig           string `json:"sig"`                      // dedup signature
	// RetractsSig marks this row as a typed retraction of every EARLIER row
	// carrying that Sig (the disproof was itself proven wrong). Retraction rows
	// are consumed at read time and never returned; a later re-record of the
	// same Sig is live again.
	RetractsSig   string `json:"retracts_sig,omitempty"`
	RetractedBy   string `json:"retracted_by,omitempty"`
	RetractReason string `json:"retract_reason,omitempty"`
}

var falsePositiveMu sync.Mutex

type falsePositiveReadCache struct {
	path    string
	mtime   time.Time
	size    int64
	records []FalsePositive
	valid   bool
}

var falsePositiveCache falsePositiveReadCache

// FalsePositivesFile is the central false-positive ledger path.
func FalsePositivesFile() string { return dataPath("false_positives.jsonl") }

// falsePositiveSig builds a stable signature for a killed-fp record.
// FalsePositiveSig exposes the dedup signature for typed retraction.
func FalsePositiveSig(lead, surface, artifact string) string {
	return falsePositiveSig(lead, surface, artifact)
}

func falsePositiveSig(lead, surface, artifact string) string {
	lead = strings.ToLower(strings.TrimSpace(lead))
	surface = strings.ToLower(strings.TrimSpace(surface))
	artifact = strings.ToLower(strings.TrimSpace(artifact))
	if lead != "" {
		return "fp|" + lead + "|" + surface + "|" + artifact
	}
	return "fp|" + surface + "|" + artifact
}

// BenignCodegenLocationSymbol extracts the function symbol from a
// "binary:function" location string. A compiler-codegen-phantom killed-fp only
// teaches the differ's benign-codegen suppressor when it carries such a symbol;
// an empty return means the record would suppress nothing and re-fire every
// build. Shared so the CLI guard and the data-layer guard key on identical
// semantics.
func BenignCodegenLocationSymbol(location string) string {
	location = strings.TrimSpace(location)
	if location == "" {
		return ""
	}
	idx := strings.Index(location, ":")
	if idx <= 0 {
		return ""
	}
	symbol := strings.TrimSpace(location[idx+1:])
	if symbol == "" || strings.Trim(symbol, "*?") == "" {
		return ""
	}
	return symbol
}

// RecordFalsePositive appends a killed-fp record to the ledger. It deduplicates
// by signature so the same disproved artifact is recorded once. The artifact
// field should be a short, greppable pattern (e.g. a substring, file hash, or
// error signature), not a full payload or PII.
func RecordFalsePositive(r AttemptResult, artifact, disproof string, costMinutes int) error {
	return RecordFalsePositiveClassified(r, artifact, disproof, "", costMinutes)
}

// RecordFalsePositiveClassified appends a killed-fp record with an optional
// typed disproof class. The legacy disproof-text fallback is producer-side
// normalization only; downstream gates should consume DisproofClass.
func RecordFalsePositiveClassified(r AttemptResult, artifact, disproof, disproofClass string, costMinutes int) error {
	artifact = strings.TrimSpace(artifact)
	if artifact == "" {
		artifact = "unspecified"
	}
	classInput := strings.TrimSpace(disproofClass)
	disproofClass = NormalizeFalsePositiveDisproofClass(classInput)
	if classInput != "" && disproofClass == "" {
		return fmt.Errorf("invalid false-positive disproof_class %q", classInput)
	}
	if disproofClass == "" {
		disproofClass = ClassifyFalsePositiveDisproof(disproof)
	}
	// Data-layer invariant: a compiler-codegen-phantom only suppresses future
	// churn when it carries a binary:function location for the benign-codegen
	// suppressor to key on. Enforce it HERE, at the single chokepoint every
	// writer passes through, not only in the CLI guard. A CLI guard alone is
	// bypassed by a stale binary (deploy lag minted 26 unanchored rows in one
	// such window) or any future programmatic caller; enforcing at the record
	// layer makes an unanchored phantom row impossible regardless of caller or
	// binary version.
	if disproofClass == "compiler-codegen-phantom" && BenignCodegenLocationSymbol(r.Location) == "" {
		return fmt.Errorf("compiler-codegen-phantom killed-fp requires a binary:function location; an unanchored phantom suppresses nothing and re-fires every build")
	}
	lead := leadKey(r)
	sig := falsePositiveSig(lead, r.Surface, artifact)

	fp := FalsePositive{
		Unix:          time.Now().Unix(),
		Lead:          lead,
		Surface:       r.Surface,
		Strategy:      r.Strategy,
		Class:         r.Class,
		Method:        r.Method,
		Location:      r.Location,
		Artifact:      artifact,
		Disproof:      disproof,
		DisproofClass: disproofClass,
		CostMinutes:   costMinutes,
		Provenance:    r.Build,
		Sig:           sig,
	}

	falsePositiveMu.Lock()
	defer falsePositiveMu.Unlock()
	return withStoreFileLock(FalsePositivesFile()+".lock", func() error {
		for _, prev := range readFalsePositivesUnlocked() {
			if prev.Sig == sig {
				return nil
			}
		}
		line, err := json.Marshal(fp)
		if err != nil {
			return err
		}
		if err := appendLineUnlocked(FalsePositivesFile(), append(line, '\n')); err != nil {
			return err
		}
		invalidateFalsePositiveCacheUnlocked()
		return nil
	})
}

// RetractFalsePositive appends a typed retraction for every live killed-fp row
// with the given Sig, so FalsePositiveKilledEscalation, arm suppression and
// recurrence analytics stop honoring a disproof that was itself disproved.
// Returns the number of live rows retracted (0 = nothing to retract, no write).
func RetractFalsePositive(sig, by, reason, evidence string) (int, error) {
	sig = strings.TrimSpace(sig)
	if sig == "" || strings.TrimSpace(reason) == "" || strings.TrimSpace(evidence) == "" {
		return 0, fmt.Errorf("retract requires sig, reason and evidence")
	}
	falsePositiveMu.Lock()
	defer falsePositiveMu.Unlock()
	n := 0
	err := withStoreFileLock(FalsePositivesFile()+".lock", func() error {
		for _, prev := range readFalsePositivesUnlocked() {
			if prev.Sig == sig {
				n++
			}
		}
		if n == 0 {
			return nil
		}
		line, err := json.Marshal(FalsePositive{Unix: time.Now().Unix(), RetractsSig: sig, RetractedBy: by, RetractReason: reason, Artifact: evidence, Sig: "retract:" + sig})
		if err != nil {
			return err
		}
		if err := appendLineUnlocked(FalsePositivesFile(), append(line, '\n')); err != nil {
			return err
		}
		invalidateFalsePositiveCacheUnlocked()
		return nil
	})
	return n, err
}

// NormalizeFalsePositiveDisproofClass canonicalizes the small causal taxonomy
// used for KILLED-FP recurrence analysis.
func NormalizeFalsePositiveDisproofClass(class string) string {
	class = strings.ReplaceAll(strings.ToLower(strings.TrimSpace(class)), "_", "-")
	switch class {
	case "by-design-constant",
		"compiler-codegen-phantom",
		"misidentified-data-as-code",
		"symbol-remangle-phantom",
		"loopback-attacker-supplied",
		"same-process-self-boundary",
		"stale-provenance",
		"duplicate-submitted",
		"not-apple-boundary",
		"recoverable-dos",
		"environment-side-effect",
		"oracle-tautology",
		"input-validated-before-use",
		"lifetime-disjoint",
		"unknown":
		return class
	default:
		return ""
	}
}

// ClassifyFalsePositiveDisproof maps legacy exact disproof phrases to the typed
// taxonomy. It is intentionally narrow; producers should pass disproof_class for
// new records instead of relying on prose.
func ClassifyFalsePositiveDisproof(disproof string) string {
	normalized := strings.ToLower(strings.Join(strings.Fields(strings.TrimSpace(disproof)), " "))
	switch normalized {
	case "by-design", "by design", "fixed __text address printed by design":
		return "by-design-constant"
	case "loopback attacker supplied", "loopback-attacker-supplied":
		return "loopback-attacker-supplied"
	case "same-process self boundary", "same process self boundary", "same-process-self-boundary":
		return "same-process-self-boundary"
	case "stale provenance", "stale-provenance":
		return "stale-provenance"
	case "duplicate submitted", "duplicate-submitted":
		return "duplicate-submitted"
	case "not apple boundary", "not-apple-boundary":
		return "not-apple-boundary"
	case "recoverable dos", "recoverable-dos":
		return "recoverable-dos"
	case "smtp timeout", "smtp timeout not sql injection", "environment side effect", "environment-side-effect":
		return "environment-side-effect"
	case "oracle tautology", "oracle-tautology":
		return "oracle-tautology"
	default:
		return "unknown"
	}
}

// FalsePositives reads the central false-positive ledger (oldest first).
func FalsePositives() []FalsePositive {
	falsePositiveMu.Lock()
	defer falsePositiveMu.Unlock()
	return cloneFalsePositives(readFalsePositivesUnlocked())
}

// FalsePositiveBanked reports whether a killed-fp record with the same
// signature has already been recorded.
func FalsePositiveBanked(lead, surface, artifact string) bool {
	sig := falsePositiveSig(lead, surface, artifact)
	falsePositiveMu.Lock()
	defer falsePositiveMu.Unlock()
	for _, prev := range readFalsePositivesUnlocked() {
		if prev.Sig == sig {
			return true
		}
	}
	return false
}

// FalsePositiveBankedForArtifact reports whether any false-positive record
// contains the given artifact substring. This is the greppable lookup the
// Hunt Reflex recommends before re-investigating a lead.
func FalsePositiveBankedForArtifact(substr string) bool {
	substr = strings.ToLower(strings.TrimSpace(substr))
	if substr == "" {
		return false
	}
	falsePositiveMu.Lock()
	defer falsePositiveMu.Unlock()
	for _, prev := range readFalsePositivesUnlocked() {
		if strings.Contains(strings.ToLower(prev.Artifact), substr) {
			return true
		}
		if strings.Contains(strings.ToLower(prev.Disproof), substr) {
			return true
		}
	}
	return false
}

func readFalsePositivesUnlocked() []FalsePositive {
	path := FalsePositivesFile()
	mtime := time.Time{}
	size := int64(0)
	if fi, err := os.Stat(path); err == nil {
		mtime = fi.ModTime()
		size = fi.Size()
	} else if !os.IsNotExist(err) {
		if falsePositiveCache.valid && falsePositiveCache.path == path {
			return falsePositiveCache.records
		}
		return nil
	}
	if falsePositiveCache.valid &&
		falsePositiveCache.path == path &&
		falsePositiveCache.size == size &&
		falsePositiveCache.mtime.Equal(mtime) {
		return falsePositiveCache.records
	}

	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			falsePositiveCache = falsePositiveReadCache{path: path, mtime: mtime, size: size, valid: true}
		}
		return nil
	}
	defer f.Close()
	var out []FalsePositive
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var fp FalsePositive
		if json.Unmarshal([]byte(line), &fp) == nil {
			if fp.RetractsSig != "" {
				kept := out[:0]
				for _, prev := range out {
					if prev.Sig != fp.RetractsSig {
						kept = append(kept, prev)
					}
				}
				out = kept
				continue
			}
			out = append(out, fp)
		}
	}
	falsePositiveCache = falsePositiveReadCache{path: path, mtime: mtime, size: size, records: out, valid: true}
	return out
}

func invalidateFalsePositiveCacheUnlocked() {
	falsePositiveCache = falsePositiveReadCache{}
}

func cloneFalsePositives(records []FalsePositive) []FalsePositive {
	if len(records) == 0 {
		return nil
	}
	return append([]FalsePositive(nil), records...)
}

// normFalsePositiveArmField normalizes one half of a killed-fp arm identity.
// Lead keys are recorded both bare and under their "yield:" queue alias (the
// ledger contains both spellings for the same WebCore/WebKit leads), so the
// alias prefix is stripped exactly the way the queue-side comparators do it.
func normFalsePositiveArmField(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	for strings.HasPrefix(s, "yield:") {
		s = strings.TrimPrefix(s, "yield:")
	}
	return strings.TrimSpace(s)
}

// FalsePositiveKilledArm reports whether this attempt's exact (lead, strategy)
// arm was already investigated and disproved via `observe -outcome killed-fp`.
//
// This is the STRUCTURED gate behind CLAUDE.md's KILLED-FP rule ("Gates must key
// off the ledger, not prose"). Without it the killed-fp ledger is telemetry
// only: a disproved arm keeps its bandit mean and re-banks a novel artifact
// reward under its own exact identity until a human hand-writes a token into
// suppress.json / submitted_surfaces.json. That is the same failure mode the
// submitted-surface gate was added for (EXR CompressedInterleave4), and it fired
// again on 2026-08-20 when research-intel-appdata-tcc-container-manager-deputy /
// appgroup-entitlement-noteamid-crossaccess banked reward +3.00 (novel/leaked)
// roughly two hours BEFORE the SIP-on VM replay recorded it killed-fp — the
// third rename of an app-group cross-container arm whose two earlier spellings
// each needed their own hand-written token.
//
// Matching is deliberately keyed on lead AND strategy, both non-empty:
//   - Lead alone would be too broad: one lead is legitimately killed under one
//     method and still worth re-hunting under a genuinely different method
//     (apple-cve-cve-2025-24196-macos-15-4-kernel is recorded killed-fp under
//     both disasm-diff-provenance-audit and kernelcache-ptrauth-diff).
//   - Strategy alone would be far too broad: coarse strategies such as
//     "variant-diff" are shared by hundreds of unrelated leads.
//
// The pair is the precise arm identity the bandit actually scores, so a
// genuinely new bug on the same surface stays huntable.
func FalsePositiveKilledArm(r AttemptResult) bool {
	lead := normFalsePositiveArmField(leadKey(r))
	strategy := normFalsePositiveArmField(r.Strategy)
	if lead == "" || strategy == "" {
		return false
	}
	provenance := strings.TrimSpace(r.Build)
	// HotTargets scores a synthetic strategy, while observe records the concrete
	// leaf strategy. Its coverage-cell lead is the stable identity for this gate.
	hotTargetCell := strategy == "reachable-parser-hot-target" && strings.HasPrefix(lead, "reachable-parser:")
	falsePositiveMu.Lock()
	defer falsePositiveMu.Unlock()
	for _, prev := range readFalsePositivesUnlocked() {
		if !hotTargetCell && normFalsePositiveArmField(prev.Strategy) != strategy {
			continue
		}
		identity := prev
		if hotTargetCell {
			// The coverage-cell lead already encodes parser+format+coverage_key, so
			// the hunter's concrete disasm leaf (e.g. WebCore:LegacyWebArchive::create)
			// must not be compared against the queue row's registration location.
			// The queue-side query carries no concrete method; a hunter-side
			// attempt that names one is still method-scoped. Class always scopes.
			identity.Location = ""
			if strings.TrimSpace(r.Method) == "" {
				identity.Method = ""
			}
		}
		if normFalsePositiveArmField(prev.Lead) == lead &&
			falsePositiveTypedIdentityCompatible(r, identity) &&
			falsePositiveProvenanceCompatible(provenance, prev.Provenance) {
			return true
		}
	}
	return false
}

// falsePositiveTypedIdentityCompatible prevents a disproof for one structured
// bug class from suppressing a different class found later on the same bandit
// arm. Legacy rows predate these fields and retain their historical
// lead+strategy behavior. Once a producer records a typed field, the incoming
// attempt must name the same value; a missing incoming value is not proof of an
// exact match.
func falsePositiveTypedIdentityCompatible(current AttemptResult, recorded FalsePositive) bool {
	pairs := [][2]string{
		{recorded.Class, current.Class},
		{recorded.Method, current.Method},
		{recorded.Location, current.Location},
	}
	for _, pair := range pairs {
		recordedValue := normFalsePositiveArmField(pair[0])
		if recordedValue == "" {
			continue
		}
		if normFalsePositiveArmField(pair[1]) != recordedValue {
			return false
		}
	}
	return true
}

// falsePositiveProvenanceCompatible decides whether a recorded disproof is
// allowed to suppress the arm an attempt is running on THIS build.
//
// CLAUDE.md's wall record requires "(c) the build the wall was proven on", and
// states that a verdict missing that field is a build-bounded HOLD, not dead.
// The killed-fp ledger is the structured replacement that rule points at, so an
// UNANCHORED row (no recorded provenance) must not act as a dead verdict on
// every future build: it is a HOLD that stays eligible for re-check.
//
// This is not hypothetical. Measured on the 703-row ledger at the time of this
// change, 187 rows carry no provenance while 13882/13882 outcome rows carry a
// build, so the empty-recorded side was a permanent, build-blind suppressor and
// the empty-current side is effectively unreachable. The failure mode it
// produces is the CVE-2026-84572 miss: a disproof that cites a specific guard
// instruction is only valid on the build that guard was read from, and an
// unanchored row applies that build-specific reasoning to builds that never had
// the guard.
//
// The direction is deliberately asymmetric and monotonically safe: it only
// re-opens arms that were never anchored, and never widens suppression.
func falsePositiveProvenanceCompatible(current, recorded string) bool {
	current = strings.TrimSpace(current)
	recorded = strings.TrimSpace(recorded)
	if recorded == "" {
		return false
	}
	if current == "" {
		return true
	}
	return current == recorded
}

// FalsePositiveKilledEscalation reports whether an open escalation row should be
// hidden from scheduler-facing lanes because the exact arm was already recorded
// as KILLED-FP. New rows persist Strategy, so the normal path is exact
// lead+strategy(+provenance) matching. Older rows did not persist Strategy; for
// those, an exact lead match in the false-positive ledger is the only structured
// identity available, so the row is parked until a fresh attempt writes a new
// strategy/build identity onto it.
func FalsePositiveKilledEscalation(e Escalation) bool {
	lead := normFalsePositiveArmField(e.LeadKey)
	if lead == "" {
		return false
	}
	strategy := normFalsePositiveArmField(e.Strategy)
	provenance := strings.TrimSpace(e.Build)
	falsePositiveMu.Lock()
	defer falsePositiveMu.Unlock()
	for _, prev := range readFalsePositivesUnlocked() {
		if normFalsePositiveArmField(prev.Lead) != lead {
			continue
		}
		prevStrategy := normFalsePositiveArmField(prev.Strategy)
		if !falsePositiveStrategyIndependentClass(prev.DisproofClass) &&
			!falsePositiveEscalationStrategyCovered(strategy, prevStrategy) {
			continue
		}
		if !falsePositiveProvenanceCompatible(provenance, prev.Provenance) {
			continue
		}
		return true
	}
	return false
}

// falsePositiveStrategyIndependentClasses is the single definition of the
// disproof classes that prove the PRIMITIVE/LEAD itself is not a submittable
// bug (absent symbol, already submitted, not an Apple boundary, self-boundary,
// tautological oracle), so the disproof covers every strategy arm of the lead.
// Method-bound classes (input-validated-before-use, compiler-codegen-phantom,
// recoverable-dos, ...) stay strategy-scoped. Provenance gating still applies.
var falsePositiveStrategyIndependentClasses = map[string]bool{
	"duplicate-submitted":        true,
	"not-apple-boundary":         true,
	"stale-provenance":           true,
	"same-process-self-boundary": true,
	"oracle-tautology":           true,
}

func falsePositiveStrategyIndependentClass(class string) bool {
	return falsePositiveStrategyIndependentClasses[NormalizeFalsePositiveDisproofClass(class)]
}

func falsePositiveEscalationStrategyCovered(strategy, killedStrategy string) bool {
	if killedStrategy == "" {
		return false
	}
	if strategy == "" || strategy == killedStrategy {
		return true
	}
	switch strategy {
	case "provenance-correction":
		return true
	default:
		return false
	}
}

// NonOSBundleProvenance returns "sha256:<hex>" of the single main executable of
// a registered handler bundle that lives outside the OS volume (under
// /Applications, e.g. an Xcode-delivered appex), read from the structured
// `path=` token of a reachable-parser registration note. OS seeds do not change
// those bytes, so a KILLED-FP row recorded with this provenance stays valid
// across OS build bumps and is invalidated only when the bytes change. Returns
// "" for OS-volume bundles, missing/ambiguous executables, or no path token, in
// which case callers keep the OS-build provenance.
func NonOSBundleProvenance(note string) string {
	for _, tok := range strings.FieldsFunc(note, func(r rune) bool { return r == ' ' || r == ';' || r == '\t' }) {
		if !strings.HasPrefix(tok, "path=") {
			continue
		}
		bundle := filepath.Clean(strings.TrimPrefix(tok, "path="))
		if !strings.HasPrefix(bundle, "/Applications/") {
			return ""
		}
		matches, err := filepath.Glob(filepath.Join(bundle, "Contents", "MacOS", "*"))
		if err != nil || len(matches) != 1 {
			return ""
		}
		f, err := os.Open(matches[0])
		if err != nil {
			return ""
		}
		defer f.Close()
		h := sha256.New()
		if _, err := io.Copy(h, f); err != nil {
			return ""
		}
		return "sha256:" + hex.EncodeToString(h.Sum(nil))
	}
	return ""
}
