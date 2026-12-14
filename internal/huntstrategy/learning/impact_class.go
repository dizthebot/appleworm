package learning

import "strings"

// ImpactClass is the TYPED payout-impact class of a lead (Gate 1 tiers). It is the single source of
// truth for the class enum, its tier order, and the component/category -> class tables. Every
// consumer (the escalation ledger, the yield queue's reserved critical-impact lane, the hunter via
// the yielded row's impact_class field) imports this; none re-types the list.
//
// Unknown is the empty value and is DEFAULT-OPEN: an unclassified lead stays visible in every
// existing lane. The class only ever ADDS priority to a known top-tier lead; it never hides one.
type ImpactClass string

const (
	// S tier ($250K+).
	ImpactZeroClickRCE ImpactClass = "zero-click-rce"
	ImpactKernelRCEPAC ImpactClass = "kernel-rce-pac"
	// A tier ($100K+).
	ImpactSandboxEscape ImpactClass = "sandbox-escape" // typed signals prove a sandbox crossing, not "full system"
	ImpactKernelLPE     ImpactClass = "kernel-lpe"
	// B tier ($50-100K).
	ImpactTCCBypass   ImpactClass = "tcc-bypass"
	ImpactRootPrivesc ImpactClass = "root-privesc"
	// C tier ($25-50K): a partial sandbox escape (file access, no code execution). Below B, so it is NOT
	// a critical-lane class (Critical() stays S/A/B only).
	ImpactPartialSandboxEscape ImpactClass = "partial-sandbox-escape"
)

// impactClassRank is the ONE tier order (higher = more payout). Absent = unknown = 0.
var impactClassRank = map[ImpactClass]int{
	ImpactZeroClickRCE:  6,
	ImpactKernelRCEPAC:  6,
	ImpactSandboxEscape: 4,
	ImpactKernelLPE:     4,
	ImpactTCCBypass:     2,
	ImpactRootPrivesc:   2,

	ImpactPartialSandboxEscape: 1,
}

// ImpactClasses lists every known class, highest tier first (stable order for exports and probes).
func ImpactClasses() []ImpactClass {
	return []ImpactClass{ImpactZeroClickRCE, ImpactKernelRCEPAC, ImpactSandboxEscape, ImpactKernelLPE, ImpactTCCBypass, ImpactRootPrivesc, ImpactPartialSandboxEscape}
}

// ParseImpactClass validates an explicit class string; anything not in the enum is unknown.
func ParseImpactClass(s string) (ImpactClass, bool) {
	c := ImpactClass(strings.ToLower(strings.TrimSpace(s)))
	_, ok := impactClassRank[c]
	return c, ok
}

// Rank is the tier rank (0 = unknown).
func (c ImpactClass) Rank() int { return impactClassRank[c] }

// Critical reports a known S/A/B class (C and below never enter the critical-impact lanes).
func (c ImpactClass) Critical() bool { return c.Rank() >= 2 }

// Tier is "S", "A", "B", or "" for unknown.
func (c ImpactClass) Tier() string {
	switch c.Rank() {
	case 6:
		return "S"
	case 4:
		return "A"
	case 2:
		return "B"
	case 1:
		return "C"
	}
	return ""
}

// MaxImpactClass keeps the higher tier (first argument wins ties) so a later lower-tier observation
// never downgrades a stored class.
func MaxImpactClass(a, b ImpactClass) ImpactClass {
	if b.Rank() > a.Rank() {
		return b
	}
	return a
}

// impactComponentClassTable maps the typed ComponentClass identity (exact, case-folded; never a
// substring) to a class. Kept deliberately small: only classes whose component identity alone proves
// the privilege domain.
var impactComponentClassTable = map[string]ImpactClass{
	"kernel":      ImpactKernelLPE,
	"xnu":         ImpactKernelLPE,
	"kernel_task": ImpactKernelLPE,
	"tccd":        ImpactTCCBypass,
}

// impactCVECategoryTable maps the Apple CVE matrix's typed Category column to a class.
var impactCVECategoryTable = map[string]ImpactClass{
	"sandbox_escape":       ImpactSandboxEscape,
	"privacy_bypass":       ImpactTCCBypass,
	"privilege_escalation": ImpactRootPrivesc,
}

// ImpactClassForCVE derives the class of an Apple CVE matrix row from its typed Component and
// Category columns through the same tables. A kernel component with a memory-corruption or
// privilege-escalation category is kernel LPE (user -> kernel).
func ImpactClassForCVE(component, category string) ImpactClass {
	comp := strings.ToLower(strings.TrimSpace(component))
	cat := strings.ToLower(strings.TrimSpace(category))
	if c, ok := impactComponentClassTable[comp]; ok && c == ImpactKernelLPE && (cat == "memory_corruption" || cat == "privilege_escalation") {
		return ImpactKernelLPE
	}
	return impactCVECategoryTable[cat]
}

// ImpactSignals are the typed inputs of the derivation. None is free-text prose.
type ImpactSignals struct {
	Explicit          string // the typed observe -impact-class value
	ExecDomain        string // ips.Report.ExecDomain of the attached crash artifact
	TargetFlag        string // commpage-user|commpage-kernel|tcc|n/a
	ComponentClass    string // typed component identity
	AttackerSandboxed bool
	SandboxImpact     string // typed security effect after a sandbox crossing
	UIDsReported      bool
	AttackerUID       int
	VictimUID         int
}

// DeriveImpactClass returns the highest class the typed signals prove, or "" (unknown).
func DeriveImpactClass(s ImpactSignals) ImpactClass {
	var out ImpactClass
	if c, ok := ParseImpactClass(s.Explicit); ok {
		out = MaxImpactClass(out, c)
	}
	if strings.EqualFold(strings.TrimSpace(s.ExecDomain), "kernel") {
		out = MaxImpactClass(out, ImpactKernelLPE)
	}
	switch strings.ToLower(strings.TrimSpace(s.TargetFlag)) {
	case "commpage-kernel":
		out = MaxImpactClass(out, ImpactKernelLPE)
	case "tcc":
		out = MaxImpactClass(out, ImpactTCCBypass)
	}
	if s.AttackerSandboxed {
		switch strings.ReplaceAll(strings.ToLower(strings.TrimSpace(s.SandboxImpact)), "_", "-") {
		case "victim-sensitive-data", "memory-disclosure", "security-state-change", "authorization-bypass":
			out = MaxImpactClass(out, ImpactSandboxEscape)
		}
	}
	if s.UIDsReported && s.AttackerUID != 0 && s.VictimUID == 0 {
		out = MaxImpactClass(out, ImpactRootPrivesc)
	}
	out = MaxImpactClass(out, impactClassForComponent(s.ComponentClass))
	return out
}

// impactClassForComponent classifies a typed ComponentClass identity STRUCTURALLY: the exact table
// entry, or a path-style identity ("kernel/AppleRAID.kext") whose first segment is a table entry or
// any segment carries the .kext bundle extension (the same bundle-extension technique ips uses for
// .dext). Free prose ("kernel NFSv4.1 client") has no such shape and stays unknown.
func impactClassForComponent(component string) ImpactClass {
	comp := strings.ToLower(strings.TrimSpace(component))
	if c, ok := impactComponentClassTable[comp]; ok {
		return c
	}
	if strings.ContainsAny(comp, " \t") {
		return ""
	}
	segs := strings.Split(comp, "/")
	if c, ok := impactComponentClassTable[segs[0]]; ok && len(segs) > 1 {
		return c
	}
	for _, seg := range segs {
		if strings.HasSuffix(seg, ".kext") {
			return ImpactKernelLPE
		}
	}
	return ""
}

func impactSignalsOfAttempt(r AttemptResult) ImpactSignals {
	s := ImpactSignals{
		Explicit: r.ImpactClass, TargetFlag: r.TargetFlag, ComponentClass: r.ComponentClass,
		AttackerSandboxed: r.AttackerSandboxed, SandboxImpact: r.SandboxImpact,
		UIDsReported: r.BoundaryUIDsReported, AttackerUID: r.AttackerUID, VictimUID: r.VictimUID,
	}
	if strings.TrimSpace(r.Evidence) != "" {
		if kind, rep := classifyCrashArtifact(r.Evidence); kind != crashArtifactNone {
			s.ExecDomain = rep.ExecDomain
		}
	}
	return s
}

// EscalationImpactClass is the class of an escalation row: the producer-stamped typed field, raised
// by whatever the row's other typed fields (TargetFlag, ComponentClass) prove. Prose (Boundary,
// Surface, NextMutation) is never read.
func EscalationImpactClass(e Escalation) ImpactClass {
	stored, _ := ParseImpactClass(string(e.ImpactClass))
	return MaxImpactClass(stored, DeriveImpactClass(ImpactSignals{TargetFlag: e.TargetFlag, ComponentClass: e.ComponentClass}))
}

// SetEscalationImpactClass is the PRODUCER: it stamps the class derived from an attempt's typed
// signals onto the (already open) escalation row, never downgrading a higher stored class.
func SetEscalationImpactClass(key string, r AttemptResult) {
	key = strings.TrimSpace(key)
	if key == "" {
		return
	}
	derived := DeriveImpactClass(impactSignalsOfAttempt(r))
	if !derived.Critical() {
		return
	}
	withEscalationLock(func() {
		m := readEscalations()
		e, ok := m[key]
		if !ok || e.Status != StatusOpen {
			return
		}
		if next := MaxImpactClass(e.ImpactClass, derived); next != e.ImpactClass {
			e.ImpactClass = next
			m[key] = e
			writeEscalations(m)
		}
	})
}

// ImpactStageRank orders escalation stages for the reserved critical-impact lane: higher = closer to
// a payable artifact. The proven-boundary rung (no primitive yet) is the lowest; unknown stage is 0.
func ImpactStageRank(s Stage) int {
	if s == "" || s == StageBoundary {
		return 0
	}
	return stageRank(s) + 1
}

// ImpactClassFromOutcome derives a class from one persisted outcome row's TYPED columns: the
// crash verdict (a kernel-panic verdict is a kernel-domain fault) and the typed component class.
// Used to classify escalation rows opened before the producer stamped the class.
func ImpactClassFromOutcome(ev OutcomeEvent) ImpactClass {
	var out ImpactClass
	switch strings.TrimSpace(ev.CrashVerdict) {
	case "kernel-panic", "kernel-panic-assertion-dos":
		out = ImpactKernelLPE
	}
	return MaxImpactClass(out, DeriveImpactClass(ImpactSignals{ComponentClass: ev.ComponentClass}))
}

// ImpactClassByLead folds outcome rows into the highest class per escalation queue key.
func ImpactClassByLead(events []OutcomeEvent) map[string]ImpactClass {
	out := map[string]ImpactClass{}
	for _, ev := range events {
		c := ImpactClassFromOutcome(ev)
		if !c.Critical() {
			continue
		}
		key := EscalationQueueKey(ev.Lead)
		if key == "" {
			continue
		}
		out[key] = MaxImpactClass(out[key], c)
	}
	return out
}

// SetEscalationImpactClassExplicit is the operator/hunter backfill: stamp an explicit typed class on
// an open row (never downgrading). Returns true when the stored class changed.
func SetEscalationImpactClassExplicit(key string, class ImpactClass) bool {
	key = strings.TrimSpace(key)
	if key == "" || !class.Critical() {
		return false
	}
	changed := false
	withEscalationLock(func() {
		m := readEscalations()
		for mk, e := range m {
			if e.Status != StatusOpen || EscalationQueueKey(e.LeadKey) != EscalationQueueKey(key) {
				continue
			}
			if next := MaxImpactClass(e.ImpactClass, class); next != e.ImpactClass {
				e.ImpactClass = next
				m[mk] = e
				changed = true
			}
		}
		if changed {
			writeEscalations(m)
		}
	})
	return changed
}
