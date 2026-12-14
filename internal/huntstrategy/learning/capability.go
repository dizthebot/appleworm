package learning

import (
	"strings"

	"github.com/hazcod/appleworm/internal/ips"
)

// Capability is the TYPED kind of power a link's grant gives the attacker AT its granted position. A
// position alone is not enough to chain: a link that grants file access outside the sandbox lands at
// uid501-unsandboxed-reach without giving code execution as that uid, so it cannot satisfy a next link
// that needs to RUN code there. Single source of truth for the enum; the observe flags, the composer
// and the hunter prompt all derive their vocabulary from here.
type Capability string

const (
	CapabilityCodeExec    Capability = "code-exec"
	CapabilityFileWrite   Capability = "file-write"
	CapabilityFileRead    Capability = "file-read"
	CapabilityMemWrite    Capability = "mem-write"
	CapabilityMemRead     Capability = "mem-read"
	CapabilityInfoLeak    Capability = "info-leak"
	CapabilityIPCDeputy   Capability = "ipc-deputy"
	CapabilityStateChange Capability = "state-change"
	CapabilityUnknown     Capability = "unknown"
)

// Capabilities lists every value of the enum in a stable order.
func Capabilities() []Capability {
	return []Capability{
		CapabilityCodeExec, CapabilityFileWrite, CapabilityFileRead, CapabilityMemWrite, CapabilityMemRead,
		CapabilityInfoLeak, CapabilityIPCDeputy, CapabilityStateChange, CapabilityUnknown,
	}
}

// ParseCapability is the strict closed-vocabulary parser (case-folded, trimmed).
func ParseCapability(s string) (Capability, bool) {
	c := Capability(strings.ToLower(strings.TrimSpace(s)))
	for _, v := range Capabilities() {
		if c == v {
			return c, true
		}
	}
	return CapabilityUnknown, false
}

// CapabilityVocabulary is the human-readable closed vocabulary (observe usage + error messages).
func CapabilityVocabulary() string {
	out := make([]string, 0, len(Capabilities()))
	for _, c := range Capabilities() {
		out = append(out, string(c))
	}
	return strings.Join(out, "|")
}

// CapabilityFromRung derives a grant capability from the TYPED internal/ips rung ONLY: code-exec and
// pc-control are code execution, arbitrary-write a memory write, arbitrary-read a memory read. Anything
// else (register-control, empty) is unknown: never inferred from prose.
func CapabilityFromRung(rung string) Capability {
	switch ips.NormalizeRung(rung) {
	case ips.RungCodeExec, ips.RungPCControl:
		return CapabilityCodeExec
	case ips.RungArbitraryWrite:
		return CapabilityMemWrite
	case ips.RungArbitraryRead:
		return CapabilityMemRead
	}
	return CapabilityUnknown
}

// positionIsEntry reports an entry position (the attacker stands there before any local code runs).
func positionIsEntry(p Position) bool {
	switch p {
	case PositionRemoteNetwork, PositionAdjacentWireless, PositionPhysicalUSB:
		return true
	}
	return false
}

// ResolveGrantCapability is the grant capability of an escalation row: the explicit typed field, else
// the one derived from the typed grant rung, else unknown.
func ResolveGrantCapability(explicit, rung string) Capability {
	if c, ok := ParseCapability(explicit); ok && c != CapabilityUnknown {
		return c
	}
	return CapabilityFromRung(rung)
}

// ResolveRequiresCapability is the capability a row needs from the PREVIOUS link's grant: the explicit
// typed field, else code-exec for a local position, else none ("") for an entry position.
func ResolveRequiresCapability(explicit string, requires Position) Capability {
	if c, ok := ParseCapability(explicit); ok && c != CapabilityUnknown {
		return c
	}
	if positionIsEntry(requires) {
		return ""
	}
	return CapabilityCodeExec
}

// CapabilityCompatible reports a STRICT match: nothing required, or the grant is code execution (which
// subsumes every other capability at that position), or the grant equals what is required. unknown
// never matches.
func CapabilityCompatible(grant, require Capability) bool {
	if require == "" {
		return true
	}
	if grant == "" || grant == CapabilityUnknown {
		return false
	}
	return grant == CapabilityCodeExec || grant == require
}
