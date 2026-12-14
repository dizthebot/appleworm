package learning

import (
	"sort"
	"strings"
	"unicode"

	"github.com/hazcod/appleworm/internal/ips"
)

// Position is the TYPED attacker position a lead requires to be triggered and the position it grants
// once exploited. It is the single source of truth for the position enum and its dominance lattice;
// the chain-bridge composer, the escalation ledger and the `chain positions -json` export all import
// it, and nothing re-types the list. Gates read ONLY these typed fields, never Boundary prose.
type Position string

const (
	// Entry positions: where an attacker stands before any local code runs. They are satisfied only by
	// themselves (a kernel grant does not make an attacker "remote").
	PositionRemoteNetwork    Position = "remote-network"
	PositionAdjacentWireless Position = "adjacent-wireless"
	PositionPhysicalUSB      Position = "physical-usb"
	PositionBrowserRenderer  Position = "browser-renderer"
	PositionAppSandbox       Position = "app-sandbox"
	PositionUID501           Position = "uid501-unsandboxed"
	PositionOtherUIDDaemon   Position = "other-uid-daemon"
	PositionRoot             Position = "root"
	PositionRootSIPProtected Position = "root-sip-protected"
	PositionKernel           Position = "kernel"
	PositionUnknown          Position = "unknown"
)

// positionLadder is the linear privilege ladder, lowest first. Rank 0 = not on the ladder.
var positionLadder = map[Position]int{
	PositionBrowserRenderer:  1,
	PositionAppSandbox:       2,
	PositionUID501:           3,
	PositionRoot:             4,
	PositionRootSIPProtected: 5,
	PositionKernel:           6,
}

// Positions lists every value of the enum in a stable order (entries, ladder low to high, daemon, unknown).
func Positions() []Position {
	return []Position{
		PositionRemoteNetwork, PositionAdjacentWireless, PositionPhysicalUSB,
		PositionBrowserRenderer, PositionAppSandbox, PositionUID501, PositionOtherUIDDaemon,
		PositionRoot, PositionRootSIPProtected, PositionKernel, PositionUnknown,
	}
}

// ParsePosition is the STRICT closed-vocabulary parser: the exact enum string (case-folded, trimmed)
// or (PositionUnknown, false). "unknown" itself parses (it is an enum value) with ok=true; callers
// that must reject it (the observe flags) check for it explicitly.
func ParsePosition(s string) (Position, bool) {
	p := Position(strings.ToLower(strings.TrimSpace(s)))
	for _, v := range Positions() {
		if p == v {
			return p, true
		}
	}
	return PositionUnknown, false
}

// Known reports a real position: on the enum and not unknown. The empty (untyped) value is unknown.
func (p Position) Known() bool {
	v, ok := ParsePosition(string(p))
	return ok && v != PositionUnknown
}

// PositionVocabulary is the human-readable closed vocabulary for error messages.
func PositionVocabulary() string {
	var out []string
	for _, p := range Positions() {
		out = append(out, string(p))
	}
	return strings.Join(out, "|")
}

// PositionSatisfies reports whether an attacker who HOLDS grant can meet a requirement of require.
// It is a dominance lattice:
//
//	kernel >= root-sip-protected >= root >= uid501-unsandboxed >= app-sandbox >= browser-renderer
//
// other-uid-daemon satisfies ONLY itself: most other-uid daemons are sandboxed and cannot do what an
// unsandboxed uid-501 process can (attach a disk image, drive a uid-501 only API), so holding one never
// stands in for uid501-unsandboxed. root and above DO satisfy a requirement of other-uid-daemon (root
// can become any uid), but uid501 does not. The entry positions are satisfied only by themselves.
// unknown (or any value off the enum, including empty) never satisfies and is never satisfied.
func PositionSatisfies(grant, require Position) bool {
	g, gok := ParsePosition(string(grant))
	r, rok := ParsePosition(string(require))
	if !gok || !rok || g == PositionUnknown || r == PositionUnknown {
		return false
	}
	if g == r {
		return true
	}
	gr, rr := positionLadder[g], positionLadder[r]
	switch {
	case gr > 0 && rr > 0:
		return gr >= rr
	case r == PositionOtherUIDDaemon && gr > 0:
		return gr >= positionLadder[PositionRoot]
	}
	return false
}

// PositionSatisfiedBy lists, in enum order, every requirement a grant satisfies (including itself).
// Exported for the `chain positions -json` lattice dump.
func PositionSatisfiedBy(grant Position) []Position {
	var out []Position
	for _, r := range Positions() {
		if PositionSatisfies(grant, r) {
			out = append(out, r)
		}
	}
	return out
}

// ChainImpactClass is the payout class of a chain that STARTS from an attacker at start (the first
// link's Requires) and ENDS holding end (the last link's Grants). "" = unclassified (no privilege
// gain the Gate-1 tiers price, or an unknown end). Mappings, all derived from the existing
// ImpactClass tiers (impact_class.go), none invented:
//
//   - remote-network|adjacent-wireless -> any end >= uid501-unsandboxed (ladder rank, so kernel/root
//     included): zero-click-rce (S). Weaker ends and other-uid-daemon ends are unclassified.
//   - physical-usb -> kernel: kernel-lpe; -> root|root-sip-protected: root-privesc; else unclassified.
//   - app-sandbox|browser-renderer -> kernel: kernel-rce-pac (S). A sandboxed entry composed all the
//     way to the kernel is the full-chain bracket Apple prices at the top tier; it is the only class
//     that ranks STRICTLY above a sandbox-escape link plus a kernel-lpe link, which is what lets the
//     composer demand that chaining ADDS privilege. The class is the payout bracket of the span; PAC
//     proof still has to come from the artifact.
//   - app-sandbox|browser-renderer -> uid501|other-uid-daemon|root|root-sip-protected: sandbox-escape
//     (A), the higher-ranking of sandbox-escape and root-privesc (Rank() 4 vs 2).
//   - uid501|other-uid-daemon -> kernel: kernel-lpe (A); -> root|root-sip-protected: root-privesc (B);
//     -> uid501|other-uid-daemon|sandbox: unclassified (lateral or downward).
//   - root|root-sip-protected -> kernel: kernel-lpe (A); root -> root-sip-protected: root-privesc (B,
//     the SIP-protected boundary crossing); anything else unclassified.
func ChainImpactClass(start, end Position) ImpactClass {
	s, sok := ParsePosition(string(start))
	e, eok := ParsePosition(string(end))
	if !sok || !eok || s == PositionUnknown || e == PositionUnknown {
		return ""
	}
	switch s {
	case PositionRemoteNetwork, PositionAdjacentWireless:
		if positionLadder[e] >= positionLadder[PositionUID501] {
			return ImpactZeroClickRCE
		}
		return ""
	case PositionPhysicalUSB:
		switch e {
		case PositionKernel:
			return ImpactKernelLPE
		case PositionRoot, PositionRootSIPProtected:
			return ImpactRootPrivesc
		}
		return ""
	case PositionAppSandbox, PositionBrowserRenderer:
		switch e {
		case PositionKernel:
			return ImpactKernelRCEPAC
		case PositionUID501, PositionOtherUIDDaemon, PositionRoot, PositionRootSIPProtected:
			return MaxImpactClass(ImpactSandboxEscape, ImpactRootPrivesc)
		}
		return ""
	case PositionUID501, PositionOtherUIDDaemon:
		switch e {
		case PositionKernel:
			return ImpactKernelLPE
		case PositionRoot, PositionRootSIPProtected:
			return ImpactRootPrivesc
		}
		return ""
	case PositionRoot, PositionRootSIPProtected:
		switch e {
		case PositionKernel:
			return ImpactKernelLPE
		case PositionRootSIPProtected:
			if s == PositionRoot {
				return ImpactRootPrivesc
			}
		}
		return ""
	}
	return ""
}

// PositionProvenance values: who typed the position fields of an escalation row.
const (
	PositionProvenanceHunter     = "hunter"
	PositionProvenanceBackfillV1 = "backfill-v1"
)

// NormalizeGrantRung validates a grant rung against the internal/ips ladder (the single definition).
func NormalizeGrantRung(s string) string { return ips.NormalizeRung(s) }

// GrantRungBelowArbitraryWrite reports a grant rung that does not prove a write: register-control,
// arbitrary-read, or unproven/empty. Used to penalize a link whose handoff is weakly evidenced.
func GrantRungBelowArbitraryWrite(rung string) bool {
	return ips.RungRank(rung) < ips.RungRank(ips.RungArbitraryWrite)
}

// StageIsLinkDepth reports whether an escalation stage is deep enough to be a chain link: primitive
// or deeper. Boundary-stage (proven reach, no primitive) and unknown stages are not links.
func StageIsLinkDepth(s Stage) bool {
	switch s {
	case StagePrimitive, StageArtifact, StageControl, StageFlag, StagePC, StageRCE:
		return true
	}
	return false
}

// PositionRow is the typed position projection of one escalation row.
type PositionRow struct {
	LeadKey    string
	Requires   Position
	Grants     Position
	GrantRung  string
	Stage      Stage
	Status     EscStatus
	Provenance string
}

func (r PositionRow) typed() bool { return r.Requires.Known() && r.Grants.Known() }

func positionRowOf(e Escalation) PositionRow {
	return PositionRow{LeadKey: e.LeadKey, Requires: e.Requires, Grants: e.Grants, GrantRung: e.GrantRung, Stage: e.Stage, Status: e.Status, Provenance: e.PositionProvenance}
}

// betterPositionRow orders candidate rows of one routing identity: open over closed, typed over
// untyped, deeper stage, then the lexically smaller key (deterministic).
func betterPositionRow(a, b PositionRow) bool {
	if (a.Status == StatusOpen) != (b.Status == StatusOpen) {
		return a.Status == StatusOpen
	}
	if a.typed() != b.typed() {
		return a.typed()
	}
	if ra, rb := ImpactStageRank(a.Stage), ImpactStageRank(b.Stage); ra != rb {
		return ra > rb
	}
	return a.LeadKey < b.LeadKey
}

// EscalationPositionIndex projects every escalation row onto its typed positions, one row per
// LeadRoutingIdentity (the best twin wins). It reads the ledger raw (no dossier refresh) so the chain
// graph backfill stays cheap.
func EscalationPositionIndex() map[string]PositionRow {
	out := map[string]PositionRow{}
	withEscalationLock(func() {
		for _, e := range readEscalations() {
			id := leadRoutingIdentity(e.LeadKey)
			if id == "" {
				continue
			}
			row := positionRowOf(e)
			if cur, ok := out[id]; !ok || betterPositionRow(row, cur) {
				out[id] = row
			}
		}
	})
	return out
}

// PositionBackfillReport is the outcome of one BackfillEscalationPositions pass.
type PositionBackfillReport struct {
	Examined      int
	Filled        int // rows whose Requires/Grants gained a KNOWN value
	Unknown       int // rows (re)typed with an unknown side
	SkippedHunter int // rows already typed by the hunter, never touched
}

// Legacy free-text Boundary -> positions. TRANSITIONAL producer only: gates read the typed fields.
// positionPhrases is the ONE closed table; longest phrase wins at each word, leftmost match wins per side.
var positionPhrases = map[string]Position{
	"app sandbox":       PositionAppSandbox,
	"app sandboxed":     PositionAppSandbox,
	"sandboxed app":     PositionAppSandbox,
	"sandboxed process": PositionAppSandbox,
	"sandboxed":         PositionAppSandbox,
	"sandbox":           PositionAppSandbox,
	"browser renderer":  PositionBrowserRenderer,
	"renderer":          PositionBrowserRenderer,
	"webcontent":        PositionBrowserRenderer,
	"web content":       PositionBrowserRenderer,
	"uid 501":           PositionUID501,
	"uid501":            PositionUID501,
	"user":              PositionUID501,
	"unprivileged user": PositionUID501,
	"standard user":     PositionUID501,
	"local user":        PositionUID501,
	"unsandboxed":       PositionUID501,
	"unprivileged":      PositionUID501,
	"root":              PositionRoot,
	"uid 0":             PositionRoot,
	"uid0":              PositionRoot,
	"sip protected":     PositionRootSIPProtected,
	"kernel":            PositionKernel,
	"xnu":               PositionKernel,
	"kext":              PositionKernel,
	"remote":            PositionRemoteNetwork,
	"network":           PositionRemoteNetwork,
	"smb server":        PositionRemoteNetwork,
	"nfs server":        PositionRemoteNetwork,
	"wireless":          PositionAdjacentWireless,
	"bluetooth":         PositionAdjacentWireless,
	"awdl":              PositionAdjacentWireless,
	"nfc":               PositionAdjacentWireless,
	"usb":               PositionPhysicalUSB,
	"thunderbolt":       PositionPhysicalUSB,
	"daemon":            PositionOtherUIDDaemon,
	"system daemon":     PositionOtherUIDDaemon,
	"service account":   PositionOtherUIDDaemon,
}

const positionPhraseMaxWords = 3

// positionWords splits a lowercase side into [a-z0-9_] words; every other rune (all non-ASCII, the
// arrows, punctuation) is a separator, so look-alike Unicode never maps by accident.
func positionWords(s string) []string {
	return strings.FieldsFunc(strings.ToLower(s), func(r rune) bool {
		if r > unicode.MaxASCII {
			return true
		}
		return !(r == '_' || (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9'))
	})
}

func positionFromUIDNumber(tok string) (Position, bool) {
	n := 0
	if tok == "" || len(tok) > 6 {
		return "", false
	}
	for _, r := range tok {
		if r < '0' || r > '9' {
			return "", false
		}
		n = n*10 + int(r-'0')
	}
	switch {
	case n == 0:
		return PositionRoot, true
	case n >= 500:
		return PositionUID501, true // any interactive unprivileged account is the uid501 attacker
	default:
		return PositionOtherUIDDaemon, true // a system uid such as 242
	}
}

// positionOfSide maps one side of a legacy boundary to a position through the closed table.
func positionOfSide(side string) Position {
	words := positionWords(side)
	for i := 0; i < len(words); i++ {
		if words[i] == "uid" && i+1 < len(words) {
			if p, ok := positionFromUIDNumber(words[i+1]); ok {
				return p
			}
		}
		for n := positionPhraseMaxWords; n >= 1; n-- {
			if i+n > len(words) {
				continue
			}
			if p, ok := positionPhrases[strings.Join(words[i:i+n], " ")]; ok {
				return p
			}
		}
		if len(words[i]) > 1 && words[i][0] == '_' { // "_spotlight", "_coreaudiod": a role account
			return PositionOtherUIDDaemon
		}
	}
	return PositionUnknown
}

var positionArrows = strings.NewReplacer("→", "\x00", "=>", "\x00", "->", "\x00")

// PositionsFromBoundary derives (requires, grants) from a legacy "A -> B" boundary string. The first
// side is Requires, the last side is Grants; a boundary with no arrow types only Requires; anything
// unmapped is unknown.
func PositionsFromBoundary(boundary string) (requires, grants Position) {
	parts := strings.Split(positionArrows.Replace(boundary), "\x00")
	if len(parts) < 2 {
		return positionOfSide(boundary), PositionUnknown
	}
	return positionOfSide(parts[0]), positionOfSide(parts[len(parts)-1])
}

// BackfillEscalationPositions types every escalation row that lacks typed positions from its legacy
// Boundary prose. Deterministic and idempotent. It fills ONLY empty (or backfill-v1 "unknown") sides,
// never touches a hunter-typed row, and stamps PositionProvenance=backfill-v1. dryRun computes the
// report without writing.
// GrantRungBackfillReport is the outcome of one BackfillEscalationGrantRungs pass.
type GrantRungBackfillReport struct {
	Examined int
	Filled   int // crash-backed rows whose empty GrantRung gained the honest register-control floor
	Recapped int // crash-sourced rows whose over-claim was capped to register-control (incl. one-time retrofit)
	Unknown  int // rows with no decodable crash artifact to anchor a floor (retried when a crash lands)
	Skipped  int // already-correct crash rows, or non-crash / vetted rows (never touched)
}

// BackfillEscalationGrantRungs anchors crash-SOURCED GrantRung to the only rung a crash can honestly
// prove: register-control. A crash shows the leaf faulted at a controlled address -- the lowest rung. It
// does NOT prove the attacker value + chosen address an arbitrary-write needs, nor the readback an
// arbitrary-read needs, nor a chosen PC; ips.Report.MaxProvableRung's arbitrary-*/pc-control is a
// CANDIDATE for hunt targeting, never a composition grant (AppleRAID CVE-2026-43681: a WnR=1 crash that
// writes a PAC-signed pointer to a forward-bounded slot is NOT an arbitrary-write primitive). So an
// empty crash-backed row is stamped register-control with GrantRungSource=crash, and a crash-SOURCED row
// that still outranks register-control is capped down (defensive invariant). Composition-grade higher
// rungs come only from VETTED control facts (GrantRungSource observe / submitted-ledger, set by the
// hunter), and are NEVER touched here -- the gate is PROVENANCE, not a value match, so a vetted
// arbitrary-write that happens to coincide with its crash candidate still composes. One-time retrofit: a
// row carrying an outranking rung with NO source whose value equals its own crash candidate is a
// pre-provenance-field crash stamp (verified: no vetted outranking unsourced rung existed when the field
// was introduced; every new vetted stamp sets a source), so it is capped and marked crash, once.
// Idempotent: an artifact-less row stays Unknown and is retried when a crash lands.
func BackfillEscalationGrantRungs(dryRun bool) GrantRungBackfillReport {
	var rep GrantRungBackfillReport
	floor := ips.RungRegisterControl
	withEscalationLock(func() {
		m := readEscalations()
		keys := make([]string, 0, len(m))
		for k := range m {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		changed := false
		for _, k := range keys {
			e := m[k]
			rep.Examined++
			candidate := crashGrantCandidate(e)
			if candidate == "" {
				rep.Skipped++ // not crash-backed: leave any vetted rung (or empty) untouched
				continue
			}
			cur := strings.TrimSpace(e.GrantRung)
			switch {
			case cur == "":
				e.GrantRung = floor
				e.GrantRungSource = GrantRungSourceCrash
				rep.Filled++
			case e.GrantRungSource == GrantRungSourceCrash && ips.RungRank(cur) > ips.RungRank(floor):
				// crash-sourced over-claim: provenance-based cap (ongoing defensive invariant)
				e.GrantRung = floor
				rep.Recapped++
			case e.GrantRungSource == "" && cur == candidate && ips.RungRank(cur) > ips.RungRank(floor):
				// one-time retrofit of a pre-provenance-field crash stamp (see doc); marks it crash
				e.GrantRung = floor
				e.GrantRungSource = GrantRungSourceCrash
				rep.Recapped++
			default:
				rep.Skipped++ // already <= floor, or a vetted (sourced) rung -- never cap
				continue
			}
			m[k] = e
			changed = true
		}
		if changed && !dryRun {
			writeEscalations(m)
		}
	})
	return rep
}

// crashGrantCandidate returns the (over-generous) rung ips.MaxProvableRung derives from the row's linked
// crash artifact -- used ONLY to recognize a pre-provenance-field crash over-claim during the one-time
// retrofit, never stamped as a grant. "" when there is no decodable artifact at Evidence.
func crashGrantCandidate(e Escalation) string {
	ev := strings.TrimSpace(e.Evidence)
	if ev == "" {
		return ""
	}
	kind, rep := classifyCrashArtifact(ev)
	if kind == crashArtifactNone {
		return ""
	}
	return NormalizeGrantRung(rep.MaxProvableRung())
}

func BackfillEscalationPositions(dryRun bool) PositionBackfillReport {
	var rep PositionBackfillReport
	withEscalationLock(func() {
		m := readEscalations()
		keys := make([]string, 0, len(m))
		for k := range m {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		changed := false
		for _, k := range keys {
			e := m[k]
			rep.Examined++
			if e.PositionProvenance == PositionProvenanceHunter {
				rep.SkippedHunter++
				continue
			}
			fillable := func(p Position) bool {
				return p == "" || (p == PositionUnknown && e.PositionProvenance == PositionProvenanceBackfillV1)
			}
			if !fillable(e.Requires) && !fillable(e.Grants) {
				continue
			}
			req, gr := PositionsFromBoundary(e.Boundary)
			next := e
			if fillable(e.Requires) {
				next.Requires = req
			}
			if fillable(e.Grants) {
				next.Grants = gr
			}
			next.PositionProvenance = PositionProvenanceBackfillV1
			if next == e {
				continue
			}
			if (fillable(e.Requires) && req.Known()) || (fillable(e.Grants) && gr.Known()) {
				rep.Filled++
			}
			if !next.Requires.Known() || !next.Grants.Known() {
				rep.Unknown++
			}
			m[k] = next
			changed = true
		}
		if changed && !dryRun {
			writeEscalations(m)
		}
	})
	return rep
}
