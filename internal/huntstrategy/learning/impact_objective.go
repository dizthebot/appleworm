package learning

import "strings"

// ImpactObjective is the TYPED thing an attacker ends up able to do or read. It is the single source of
// truth for the objective enum, the end-state -> objective table (the macOS red-team facts), and the
// objective -> Gate-1 tier table. Chain pricing (chain_impact.go) reads ONLY these tables.
//
// The table never asserts what is uncertain: an objective that needs one more step from the typed end
// state is returned as a NON-direct reach (a conversion hop priced with a prior), never as an edge.
type ImpactObjective string

const (
	ObjectiveSandboxEscapeCodeExec   ImpactObjective = "sandbox-escape-code-exec"
	ObjectiveSandboxEscapeFileAccess ImpactObjective = "sandbox-escape-file-access"
	ObjectiveUserDataRead            ImpactObjective = "user-data-read"
	ObjectiveTCCProtectedData        ImpactObjective = "tcc-protected-data"
	ObjectiveKeychainSecrets         ImpactObjective = "keychain-secrets"
	ObjectivePersistenceUser         ImpactObjective = "persistence-user"
	ObjectivePersistenceSystem       ImpactObjective = "persistence-system"
	ObjectiveRoot                    ImpactObjective = "root"
	ObjectiveSIPBypass               ImpactObjective = "sip-bypass"
	ObjectiveKernelRW                ImpactObjective = "kernel-rw"
	ObjectiveKernelCodeExec          ImpactObjective = "kernel-code-exec"
)

// ImpactObjectives lists every objective in a stable order.
func ImpactObjectives() []ImpactObjective {
	return []ImpactObjective{
		ObjectiveSandboxEscapeCodeExec, ObjectiveSandboxEscapeFileAccess, ObjectiveUserDataRead,
		ObjectiveTCCProtectedData, ObjectiveKeychainSecrets, ObjectivePersistenceUser, ObjectivePersistenceSystem,
		ObjectiveRoot, ObjectiveSIPBypass, ObjectiveKernelRW, ObjectiveKernelCodeExec,
	}
}

// ParseImpactObjective is the strict closed-vocabulary parser.
func ParseImpactObjective(s string) (ImpactObjective, bool) {
	o := ImpactObjective(strings.ToLower(strings.TrimSpace(s)))
	for _, v := range ImpactObjectives() {
		if o == v {
			return o, true
		}
	}
	return "", false
}

// Routes and needs of an objective reach.
const (
	RouteDataOnly = "data-only" // kernel R/W -> root by data corruption: no PC control, no PAC/MIE bypass
	RouteCodeExec = "code-exec"

	NeedPCControl        = "pc-control"
	NeedMitigationBypass = "pac-or-mie-bypass"
)

// EndState is where an attacker stands after a chain: a position, the capability held there, and whether
// the kernel arbitrary R/W pair (leak + write) is held.
type EndState struct {
	Position   Position
	Capability Capability
	RW         bool
}

// ObjectiveReach is one objective an end state reaches. Direct=false is a conversion hop (priced with the
// conversion prior, never asserted). Needs lists what a direct reach still owes (mitigation proof).
type ObjectiveReach struct {
	Objective ImpactObjective `json:"objective"`
	Direct    bool            `json:"direct"`
	Route     string          `json:"route,omitempty"`
	Needs     []string        `json:"needs,omitempty"`
}

func startSandboxed(p Position) bool { return p == PositionAppSandbox || p == PositionBrowserRenderer }
func startRemote(p Position) bool {
	return p == PositionRemoteNetwork || p == PositionAdjacentWireless
}

// ObjectivesFor is the end-state table. Facts encoded (each tested):
//   - uid501 code exec gives code exec outside the sandbox, user data and user persistence; TCC-protected
//     data and keychain secrets are conversions (TCC binds the app, the keychain binds the user session).
//   - root gives root and system persistence, NOT tcc-protected-data (TCC binds root and TCC.db is SIP
//     protected) and NOT sip-bypass; root-sip-protected gives both.
//   - kernel R/W reaches root by the data-only route (no PAC bypass); kernel code exec needs PC control
//     plus a PAC/MIE bypass, so from kernel R/W it is a conversion and even direct it owes the bypass.
//   - file access from the sandbox is a file-access escape, not code exec.
func ObjectivesFor(start Position, end EndState) []ObjectiveReach {
	var out []ObjectiveReach
	add := func(o ImpactObjective, direct bool, route string, needs ...string) {
		out = append(out, ObjectiveReach{Objective: o, Direct: direct, Route: route, Needs: needs})
	}
	codeExec := end.Capability == CapabilityCodeExec
	escapes := startSandboxed(start) || startRemote(start)
	switch end.Position {
	case PositionUID501, PositionOtherUIDDaemon:
		user := end.Position == PositionUID501
		switch {
		case codeExec:
			if escapes {
				add(ObjectiveSandboxEscapeCodeExec, true, "")
			}
			if user {
				add(ObjectiveUserDataRead, true, "")
				add(ObjectivePersistenceUser, true, "")
				add(ObjectiveTCCProtectedData, false, "")
				add(ObjectiveKeychainSecrets, false, "")
			}
		case end.Capability == CapabilityFileRead && user:
			add(ObjectiveUserDataRead, true, "")
			if startSandboxed(start) {
				add(ObjectiveSandboxEscapeFileAccess, true, "")
			}
			add(ObjectiveSandboxEscapeCodeExec, false, "")
		case end.Capability == CapabilityFileWrite && user:
			if startSandboxed(start) {
				add(ObjectiveSandboxEscapeFileAccess, true, "")
			}
			add(ObjectivePersistenceUser, false, "")
			add(ObjectiveSandboxEscapeCodeExec, false, "")
		default:
			if escapes {
				add(ObjectiveSandboxEscapeCodeExec, false, "")
			}
		}
	case PositionRoot, PositionRootSIPProtected:
		sip := end.Position == PositionRootSIPProtected
		if codeExec {
			if escapes {
				add(ObjectiveSandboxEscapeCodeExec, true, "")
			}
			add(ObjectiveRoot, true, RouteCodeExec)
			add(ObjectivePersistenceSystem, true, "")
			add(ObjectiveUserDataRead, true, "")
			add(ObjectivePersistenceUser, true, "")
			add(ObjectiveTCCProtectedData, sip, "")
			add(ObjectiveSIPBypass, sip, "")
			add(ObjectiveKeychainSecrets, false, "")
		} else {
			add(ObjectiveRoot, false, "")
			add(ObjectivePersistenceSystem, false, "")
			if end.Capability == CapabilityFileRead {
				add(ObjectiveUserDataRead, true, "")
			}
		}
	case PositionKernel:
		switch {
		case codeExec:
			if escapes {
				add(ObjectiveSandboxEscapeCodeExec, true, "")
			}
			add(ObjectiveKernelCodeExec, true, RouteCodeExec, NeedMitigationBypass)
			add(ObjectiveKernelRW, true, "")
			add(ObjectiveRoot, true, RouteCodeExec)
			add(ObjectiveSIPBypass, true, "")
			add(ObjectiveTCCProtectedData, true, "")
			add(ObjectivePersistenceSystem, true, "")
			add(ObjectiveUserDataRead, true, "")
			add(ObjectiveKeychainSecrets, false, "")
		case end.Capability == CapabilityMemWrite || end.Capability == CapabilityMemRead:
			// A lone write (or lone read) is not the R/W pair: root by data corruption needs both halves, so
			// without the pair it is a conversion hop (the missing partner), never a direct edge.
			if escapes {
				add(ObjectiveSandboxEscapeCodeExec, end.RW, RouteDataOnly)
			}
			add(ObjectiveRoot, end.RW, RouteDataOnly)
			add(ObjectiveKernelRW, end.RW, "")
			add(ObjectiveKernelCodeExec, false, RouteCodeExec, NeedPCControl, NeedMitigationBypass)
		default:
			add(ObjectiveRoot, false, RouteDataOnly)
			add(ObjectiveKernelRW, false, "")
			add(ObjectiveKernelCodeExec, false, RouteCodeExec, NeedPCControl, NeedMitigationBypass)
		}
	}
	return out
}

// Gate-1 tier ladder, highest first: S $250K+, A $100K+, B $50-100K, C $25-50K, D $5-25K. No new dollar tiers.
var impactTierLadder = []string{"S", "A", "B", "C", "D"}

// ImpactTiers lists the Gate-1 tier letters, highest first.
func ImpactTiers() []string { return append([]string(nil), impactTierLadder...) }

func tierIndex(t string) int {
	for i, v := range impactTierLadder {
		if v == t {
			return i
		}
	}
	return -1
}

// TierDown lowers a tier by n steps, flooring at D. An unpriced ("" or unknown) tier stays unpriced.
func TierDown(tier string, n int) string {
	i := tierIndex(tier)
	if i < 0 {
		return ""
	}
	return impactTierLadder[min(i+max(n, 0), len(impactTierLadder)-1)]
}

// TierRank is the integer payout rank on the existing ImpactClass scale (S6 A4 B2 C1 D0).
func TierRank(tier string) int {
	switch tier {
	case "S":
		return 6
	case "A":
		return 4
	case "B":
		return 2
	case "C":
		return 1
	}
	return 0
}

// TierValue is the EV weight of a tier: the rank, with D worth half a C rather than nothing.
func TierValue(tier string) float64 {
	if tier == "D" {
		return 0.5
	}
	return float64(TierRank(tier))
}

// TierMax returns the higher of two tiers ("" is lowest).
func TierMax(a, b string) string {
	if tierIndex(a) < 0 {
		return b
	}
	if tierIndex(b) >= 0 && tierIndex(b) < tierIndex(a) {
		return b
	}
	return a
}

// ObjectiveTier is the Gate-1 tier of reaching an objective from a start position. "" = not priced from
// that start (a local user starting at uid501 gains no sandbox-escape payout, for example).
func ObjectiveTier(start Position, o ImpactObjective) string {
	sandboxed, remote := startSandboxed(start), startRemote(start)
	if remote {
		switch o {
		case ObjectiveUserDataRead, ObjectiveSandboxEscapeFileAccess:
			return "C"
		}
		return "S"
	}
	switch o {
	case ObjectiveSandboxEscapeCodeExec:
		if sandboxed {
			return "A"
		}
		return ""
	case ObjectiveSandboxEscapeFileAccess:
		if sandboxed {
			return "C"
		}
		return ""
	case ObjectiveUserDataRead:
		return "C"
	case ObjectivePersistenceUser:
		return "D"
	case ObjectiveRoot, ObjectiveSIPBypass, ObjectivePersistenceSystem:
		if sandboxed {
			return "A"
		}
		return "B"
	case ObjectiveTCCProtectedData, ObjectiveKeychainSecrets:
		return "B"
	case ObjectiveKernelRW:
		return "A"
	case ObjectiveKernelCodeExec:
		if sandboxed {
			return "S"
		}
		return "A"
	}
	return ""
}

// ImpactClassForObjective names the existing ImpactClass of an undowngraded objective reach ("" for tier D,
// which has no class).
func ImpactClassForObjective(start Position, o ImpactObjective) ImpactClass {
	switch ObjectiveTier(start, o) {
	case "S":
		if o == ObjectiveKernelCodeExec {
			return ImpactKernelRCEPAC
		}
		return ImpactZeroClickRCE
	case "A":
		switch o {
		case ObjectiveKernelRW, ObjectiveKernelCodeExec:
			return ImpactKernelLPE
		}
		return ImpactSandboxEscape
	case "B":
		switch o {
		case ObjectiveTCCProtectedData, ObjectiveKeychainSecrets:
			return ImpactTCCBypass
		}
		return ImpactRootPrivesc
	case "C":
		return ImpactPartialSandboxEscape
	}
	return ""
}
