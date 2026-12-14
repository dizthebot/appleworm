package learning

import (
	"bufio"
	"encoding/json"
	"os"
	"strings"
	"sync"
	"time"
)

// Finding is a CONFIRMED Gate-0 artifact — a captured Target Flag, a novel crash,
// or a captured side-effect (leak / TCC bypass / privileged-data disclosure). This is the high-signal CENTRAL
// sink the operator and Slack read, deliberately distinct from outcomes.jsonl (which
// logs EVERY attempt, including walls, re-fires and infra errors). A row lands here
// only when a real new artifact was produced, so this file stays the curated win list.
type Finding struct {
	Unix                      int64   `json:"unix"`
	Lead                      string  `json:"lead,omitempty"` // stable lease/escalation identity; package dedup must survive strategy renames
	Surface                   string  `json:"surface"`
	Strategy                  string  `json:"strategy"`
	Kind                      string  `json:"kind"` // "flag" | "crash" | "leak"
	Reward                    float64 `json:"reward"`
	FAR                       string  `json:"far,omitempty"`
	Evidence                  string  `json:"evidence,omitempty"`
	Sig                       string  `json:"sig"` // dedup signature: one row per distinct bug, not per re-fire
	Note                      string  `json:"note,omitempty"`
	ComponentClass            string  `json:"component_class,omitempty"`
	Boundary                  string  `json:"boundary,omitempty"`
	Primitive                 string  `json:"primitive,omitempty"`
	BasePackage               string  `json:"base_package,omitempty"`
	ImpactBytesLeaked         int64   `json:"impact_bytes_leaked,omitempty"`
	ImpactRowsExposed         int64   `json:"impact_rows_exposed,omitempty"`
	ImpactRequestsAmplified   int64   `json:"impact_requests_amplified,omitempty"`
	ImpactAmplificationFactor float64 `json:"impact_amplification_factor,omitempty"`
	ImpactKeyHoursStranded    float64 `json:"impact_key_hours_stranded,omitempty"`
}

var findMu sync.Mutex

// FindingsFile is the central confirmed-artifact ledger path. Exported so the runner
// can tail it for the dedicated Slack alert.
func FindingsFile() string { return dataPath("findings.jsonl") }

// findingSig collapses a finding to its bug identity so a re-firing family lands ONCE. A crash is
// keyed by surface + faulting FUNCTION when a symbolicated .ips gives one (stable across heap/ASLR
// slides, so the same bug at a different run-to-run fault address still dedups and two distinct bugs
// that merely share a 64KB page no longer collapse); otherwise it falls back to surface + fault page
// (FAR high bits, since the low offset jitters run-to-run). A leak/flag is keyed by surface +
// strategy. This is what stops the 31-Hydra-style 🚨 spam (one bug, many .ips).
// findingLeadSigSep joins a finding kind to its stable lead ("leak|lead:<lead>"). Such signatures also
// reach the escalation queue as lead keys, so leadRoutingIdentity strips the same separator.
const findingLeadSigSep = "|lead:"

func findingSig(lead, surface, kind, far, strategy, faultFn string) string {
	if kind == "crash" {
		if fn := strings.ToLower(strings.TrimSpace(faultFn)); fn != "" {
			return "crash|" + strings.ToLower(surface) + "|fn:" + fn
		}
		f := strings.ToLower(strings.TrimSpace(far))
		f = strings.TrimPrefix(f, "0x")
		if len(f) > 4 {
			f = f[:len(f)-4] // drop the low 16 bits (intra-page jitter); same page == same bug
		}
		return "crash|" + strings.ToLower(surface) + "|" + f
	}
	if stableLead := strings.ToLower(strings.TrimSpace(lead)); stableLead != "" {
		return kind + findingLeadSigSep + stableLead
	}
	return kind + "|" + strings.ToLower(surface) + "|" + strings.ToLower(strategy)
}

// canonicalFindingSig upgrades legacy leak/flag rows that were persisted before findings carried
// a stable Lead. Comparing only the stored Sig lets the first post-upgrade strategy rename bypass
// dedup and scaffold a duplicate package. Crash identity remains evidence-derived and must retain
// its stored function/page signature.
func canonicalFindingSig(f Finding) string {
	if f.Kind == "crash" {
		return f.Sig
	}
	lead := leadKey(AttemptResult{Lead: f.Lead, Surface: f.Surface})
	return findingSig(lead, f.Surface, f.Kind, f.FAR, f.Strategy, "")
}

// healDegenerateCrashSig repairs a crash row whose stored signature carries NO bug identity.
//
// Rows banked before internal/ips could name the leaf of an UNSYMBOLICATED kernel panic have an
// empty faulting function, and an ASSERTION panic has no FAR by construction, so findingSig fell
// all the way through to "crash|<surface>|". That signature matches every other crash on the same
// surface, so recordFinding's dedup loop and findingSigBanked drop the NEXT distinct kernel bug on
// that surface silently -- degrading exactly the highest-payout class. Measured 2026-09-03 on the
// NFSv4.1 mbuf double-free (data/learning/findings.jsonl unix=1788453849).
//
// The repair is done at LOAD, not by rewriting the ledger, so every consumer of Finding.Sig
// (dedup, escalation, memory-watch, leadindex, chain) sees one healed identity, and so rows still
// being written by an older binary on another host are healed on read too. It is derived, never
// hardcoded: the leaf is re-parsed from the row's OWN evidence artifact. When the evidence is gone
// or still yields no leaf the row is returned untouched -- fails closed, never fabricates identity.
func healDegenerateCrashSig(f Finding) Finding {
	if f.Kind != "crash" || !crashSigDegenerate(f.Sig) {
		return f
	}
	fn := faultingFnFromEvidence(f.Evidence)
	if fn == "" {
		return f
	}
	f.Sig = findingSig(f.Lead, f.Surface, f.Kind, f.FAR, f.Strategy, fn)
	return f
}

// crashSigDegenerate reports whether a stored crash signature has an EMPTY identity component --
// neither a faulting leaf nor a fault page. Structural check on the signature's own shape, not a
// substring match against any surface name.
func crashSigDegenerate(sig string) bool {
	i := strings.LastIndex(sig, "|")
	return i >= 0 && strings.TrimSpace(sig[i+1:]) == ""
}

// faultingFnFromEvidence returns the faulting function from an attached crash artifact (symbolicated
// userspace .ips or kernel panic), "" if the evidence is not a readable, content-typed crash artifact.
// Used so crash signatures survive ASLR/heap slide (see findingSig).
func faultingFnFromEvidence(evidence string) string {
	// Typed classification, not a filename suffix: a kernel panic carries its faulting kext frame
	// too, and gating this on ".ips" gave every kernel-class crash an empty faulting function, so
	// its signature fell back to the slide-sensitive FAR and dedup/novelty degraded.
	kind, rep := classifyCrashArtifact(evidence)
	if kind == crashArtifactNone {
		return ""
	}
	return strings.TrimSpace(rep.FaultingFn)
}

// findingSigBanked reports whether a NON-WEAK confirmed finding with sig is already in the ledger.
// Used to verify novelty from the ledger for leaked/flagged claims: an agent re-asserting Novel on an
// artifact whose signature is already banked earns no fresh reward (closes the novelty reward-farm).
func findingSigBanked(sig string) bool {
	findMu.Lock()
	defer findMu.Unlock()
	for _, prev := range readFindingsUnlocked() {
		if findingHasWeakProof(prev) {
			continue
		}
		if canonicalFindingSig(prev) == sig {
			return true
		}
	}
	return false
}

// findingSigInactiveByStatus reports whether a finding with this bug signature was ALREADY banked and
// its packaged submission carries a structured TERMINAL-INACTIVE status (quarantined or suppressed).
// This is the STRUCTURED-field replacement (per CLAUDE.md HARD RULE) for the per-arm free-text token /
// self-admission-phrase denylists that the effect ledger recorded as ~11 consecutive NO-HELP one-off
// gate edits: instead of a human adding a token AFTER a dead arm re-banks +5, the reward gate reads the
// finding's own PACKAGE_STATUS.json (or a quarantine/ move) and de-ranks the WHOLE quarantined/suppressed
// class automatically. Keys off findingPackageStatus (structured status enum), never note/prose substrings.
// A finding still in a live status (sent, ready, draft, hold, missing) is intentionally NOT matched here,
// so a genuinely new re-confirmation or an in-flight lead keeps its reward.
func findingSigInactiveByStatus(sig string) bool {
	if strings.TrimSpace(sig) == "" {
		return false
	}
	findMu.Lock()
	defer findMu.Unlock()
	for _, prev := range readFindingsUnlocked() {
		if canonicalFindingSig(prev) != sig {
			continue
		}
		switch findingPackageStatus(prev) {
		case "quarantined", "suppressed":
			return true
		}
	}
	return false
}

// recordFinding appends a confirmed artifact to the central ledger. Only a NOVEL / CONVERTED Target
// Flag, NOVEL crash, or NOVEL / CONVERTED leak qualifies — and only the FIRST of each signature
// (re-fires of the same bug dedup).
func recordFinding(r AttemptResult, reward float64) {
	o := strings.ToLower(strings.TrimSpace(r.Outcome))
	var kind string
	switch {
	case o == "flagged" && (r.Novel || r.Converted):
		kind = "flag"
	case o == "crashed" && (r.Novel || r.Converted):
		kind = "crash"
	case o == "leaked" && (r.Novel || r.Converted):
		kind = "leak"
	default:
		return // re-fire / wall / noise — not a confirmed new artifact, keep the sink curated
	}
	faultFn := ""
	if kind == "crash" {
		faultFn = faultingFnFromEvidence(r.Evidence)
	}
	sig := findingSig(r.Lead, r.Surface, kind, r.FAR, r.Strategy, faultFn)
	findMu.Lock()
	defer findMu.Unlock()
	_ = withStoreFileLock(FindingsFile()+".lock", func() error {
		for _, prev := range readFindingsUnlocked() { // dedup: same bug already banked
			if findingHasWeakProof(prev) {
				continue
			}
			if canonicalFindingSig(prev) == sig {
				return nil
			}
		}
		ev := Finding{
			Unix: time.Now().Unix(), Lead: r.Lead, Surface: r.Surface, Strategy: r.Strategy,
			Kind: kind, Reward: reward, FAR: r.FAR, Evidence: r.Evidence, Sig: sig, Note: r.Note,
			ComponentClass: r.ComponentClass, Boundary: r.Boundary, Primitive: r.Primitive,
			BasePackage:               NormalizeBasePackage(r.BasePackage),
			ImpactBytesLeaked:         r.ImpactBytesLeaked,
			ImpactRowsExposed:         r.ImpactRowsExposed,
			ImpactRequestsAmplified:   r.ImpactRequestsAmplified,
			ImpactAmplificationFactor: r.ImpactAmplificationFactor,
			ImpactKeyHoursStranded:    r.ImpactKeyHoursStranded,
		}
		line, err := json.Marshal(ev)
		if err != nil {
			return err
		}
		return appendLineUnlocked(FindingsFile(), append(line, '\n'))
	})
}

// ConfirmedFindings reads the central ledger (oldest first). Empty if none yet.
func ConfirmedFindings() []Finding {
	findMu.Lock()
	defer findMu.Unlock()
	var out []Finding
	for _, f := range readFindingsUnlocked() {
		if findingHasWeakProof(f) {
			continue
		}
		out = append(out, f)
	}
	return out
}

// WeakConfirmedFindingCount reports confirmed Target Flag rows whose note or attached
// evidence still contains weak-proof language. Current Gate 0 rejects these, but old
// rows can survive in the append-only ledger and should be surfaced by doctor.
func WeakConfirmedFindingCount() int {
	n := 0
	findMu.Lock()
	defer findMu.Unlock()
	for _, f := range readFindingsUnlocked() {
		if findingHasWeakProof(f) {
			n++
		}
	}
	return n
}

// weakProofFindingKeys returns the needs_audit keys of RAW ledger findings that
// ConfirmedFindings() deliberately drops via findingHasWeakProof. The needs_audit
// resolver needs these because its finding-side fallback keys off the confirmed
// set: without this, a row whose only matching finding was excluded has no
// resolvable key and stays unresolved forever. Read-only; does not widen
// ConfirmedFindings().
func weakProofFindingKeys() map[string]bool {
	findMu.Lock()
	defer findMu.Unlock()
	out := map[string]bool{}
	for _, f := range readFindingsUnlocked() {
		if findingHasWeakProof(f) {
			out[needsAuditKey(f.Unix, f.Surface, f.Strategy)] = true
		}
	}
	return out
}

func findingHasWeakProof(f Finding) bool {
	// Retroactive half of the external-research-corpus gate (see ExternalResearchCorpusDirName):
	// rows banked BEFORE the admission gate landed stay in the append-only ledger, but a talk
	// transcript or slide dump is not proof of any kind, so those rows must not count as confirmed
	// findings, must not be re-packaged, and must not sit in the finding-audit backlog forever.
	if evidenceFromExternalResearchCorpus(f.Evidence) {
		return true
	}
	if f.Kind != "flag" {
		return false
	}
	return flagWeakProofRe.MatchString(flagEvidenceText(f.Note, f.Evidence))
}

// readFindingsUnlocked reads the ledger without taking findMu (callers hold it).
func readFindingsUnlocked() []Finding {
	f, err := os.Open(FindingsFile())
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []Finding
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var ev Finding
		if json.Unmarshal([]byte(line), &ev) == nil {
			out = append(out, healDegenerateCrashSig(ev))
		}
	}
	return out
}
