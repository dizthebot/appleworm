package learning

import "strings"

// Red-team modifiers of a chain hop. Every enum is defined ONCE here; observe flags, the hunter contract
// (runner/lib/typed-positions.mjs parses `observe -h`), pricing and the per-hop verdicts all derive from it.
// An empty (untyped) value is `unknown`: default-open, never silently dropped, and priced conservatively.

func parseClosed[T ~string](vals []T, unknown T, s string) (T, bool) {
	v := T(strings.ToLower(strings.TrimSpace(s)))
	for _, c := range vals {
		if v == c {
			return v, true
		}
	}
	return unknown, false
}

func vocabOf[T ~string](vals []T) string {
	out := make([]string, len(vals))
	for i, v := range vals {
		out[i] = string(v)
	}
	return strings.Join(out, "|")
}

// Interaction is what the victim must do for the hop to fire.
type Interaction string

const (
	InteractionNone      Interaction = "none"
	InteractionPreview   Interaction = "preview"
	InteractionOneClick  Interaction = "one-click"
	InteractionMultiStep Interaction = "multi-step"
	InteractionPhysical  Interaction = "physical"
	InteractionUnknown   Interaction = "unknown"
)

func Interactions() []Interaction {
	return []Interaction{InteractionNone, InteractionPreview, InteractionOneClick, InteractionMultiStep, InteractionPhysical, InteractionUnknown}
}
func ParseInteraction(s string) (Interaction, bool) {
	v, ok := parseClosed(Interactions(), InteractionUnknown, s)
	return v, ok
}
func InteractionVocabulary() string { return vocabOf(Interactions()) }
func NormalizeInteraction(s string) Interaction {
	v, _ := ParseInteraction(s)
	return v
}

// DefaultConfig is whether the hop works on a stock configuration.
type DefaultConfig string

const (
	ConfigDefault    DefaultConfig = "default"
	ConfigNonDefault DefaultConfig = "non-default"
	ConfigUnknown    DefaultConfig = "unknown"
)

func DefaultConfigs() []DefaultConfig {
	return []DefaultConfig{ConfigDefault, ConfigNonDefault, ConfigUnknown}
}
func ParseDefaultConfig(s string) (DefaultConfig, bool) {
	v, ok := parseClosed(DefaultConfigs(), ConfigUnknown, s)
	return v, ok
}
func DefaultConfigVocabulary() string { return vocabOf(DefaultConfigs()) }
func NormalizeDefaultConfig(s string) DefaultConfig {
	v, _ := ParseDefaultConfig(s)
	return v
}

// UserVisible is what the user sees when the hop fires.
type UserVisible string

const (
	VisibleSilent         UserVisible = "silent"
	VisibleNotification   UserVisible = "notification"
	VisibleApprovalPrompt UserVisible = "approval-prompt"
	VisibleUnknown        UserVisible = "unknown"
)

func UserVisibles() []UserVisible {
	return []UserVisible{VisibleSilent, VisibleNotification, VisibleApprovalPrompt, VisibleUnknown}
}
func ParseUserVisible(s string) (UserVisible, bool) {
	v, ok := parseClosed(UserVisibles(), VisibleUnknown, s)
	return v, ok
}
func UserVisibleVocabulary() string { return vocabOf(UserVisibles()) }
func NormalizeUserVisible(s string) UserVisible {
	v, _ := ParseUserVisible(s)
	return v
}

// Delivery is the typed channel through which attacker bytes reach the hop's victim.
type Delivery string

const (
	DeliveryDiskImage       Delivery = "disk-image"
	DeliveryRemovableMedia  Delivery = "removable-media"
	DeliveryNetworkMount    Delivery = "network-mount"
	DeliveryNetworkPacket   Delivery = "network-packet"
	DeliveryWirelessFrame   Delivery = "wireless-frame"
	DeliveryUSBDevice       Delivery = "usb-device"
	DeliveryFileOpenHandler Delivery = "file-open-handler"
	DeliveryQuickLook       Delivery = "quicklook"
	DeliverySpotlightImport Delivery = "spotlight-import"
	DeliveryWebContent      Delivery = "web-content"
	DeliveryMessagesAttach  Delivery = "messages-attachment"
	DeliveryMailAttach      Delivery = "mail-attachment"
	DeliveryAirDrop         Delivery = "airdrop"
	DeliveryXPCMach         Delivery = "xpc-mach"
	DeliveryIOKitUserClient Delivery = "iokit-userclient"
	DeliverySyscall         Delivery = "syscall"
	DeliveryURLScheme       Delivery = "url-scheme"
	DeliveryUnknown         Delivery = "unknown"
)

func Deliveries() []Delivery {
	return []Delivery{DeliveryDiskImage, DeliveryRemovableMedia, DeliveryNetworkMount, DeliveryNetworkPacket, DeliveryWirelessFrame,
		DeliveryUSBDevice, DeliveryFileOpenHandler, DeliveryQuickLook, DeliverySpotlightImport, DeliveryWebContent,
		DeliveryMessagesAttach, DeliveryMailAttach, DeliveryAirDrop, DeliveryXPCMach, DeliveryIOKitUserClient,
		DeliverySyscall, DeliveryURLScheme, DeliveryUnknown}
}
func ParseDelivery(s string) (Delivery, bool) {
	v, ok := parseClosed(Deliveries(), DeliveryUnknown, s)
	return v, ok
}
func DeliveryVocabulary() string { return vocabOf(Deliveries()) }
func NormalizeDelivery(s string) Delivery {
	v, _ := ParseDelivery(s)
	return v
}

// SIPState is the SIP state of the run that produced the hop's artifact.
type SIPState string

const (
	SIPOn      SIPState = "on"
	SIPOff     SIPState = "off"
	SIPUnknown SIPState = "unknown"
)

func SIPStates() []SIPState { return []SIPState{SIPOn, SIPOff, SIPUnknown} }
func ParseSIPState(s string) (SIPState, bool) {
	v, ok := parseClosed(SIPStates(), SIPUnknown, s)
	return v, ok
}
func SIPStateVocabulary() string { return vocabOf(SIPStates()) }
func NormalizeSIPState(s string) SIPState {
	v, _ := ParseSIPState(s)
	return v
}

// Mitigation is how a kernel code-exec hop addressed PAC/MIE.
type Mitigation string

const (
	MitigationNoneNeeded  Mitigation = "none-needed"
	MitigationPACBypassed Mitigation = "pac-bypassed"
	MitigationMIEBypassed Mitigation = "mie-bypassed"
	MitigationUnknown     Mitigation = "unknown"
)

func Mitigations() []Mitigation {
	return []Mitigation{MitigationNoneNeeded, MitigationPACBypassed, MitigationMIEBypassed, MitigationUnknown}
}
func ParseMitigation(s string) (Mitigation, bool) {
	v, ok := parseClosed(Mitigations(), MitigationUnknown, s)
	return v, ok
}
func MitigationVocabulary() string { return vocabOf(Mitigations()) }
func NormalizeMitigation(s string) Mitigation {
	v, _ := ParseMitigation(s)
	return v
}

// Severity orders (worst last). unknown sits where its PRICE sits, so an unrecorded hop is never hidden by a
// recorded equal-cost one.
var (
	interactionSeverity = []Interaction{InteractionNone, InteractionPreview, InteractionOneClick, InteractionUnknown, InteractionMultiStep, InteractionPhysical}
	configSeverity      = []DefaultConfig{ConfigDefault, ConfigUnknown, ConfigNonDefault}
	visibleSeverity     = []UserVisible{VisibleSilent, VisibleNotification, VisibleUnknown, VisibleApprovalPrompt}
)

func worstOf[T ~string](order []T, unknown T, vals []T) T {
	if len(vals) == 0 {
		return unknown
	}
	best, bi := vals[0], -1
	for _, v := range vals {
		i := -1
		for j, o := range order {
			if o == v {
				i = j
			}
		}
		if i > bi {
			best, bi = v, i
		}
	}
	return best
}

// WorstInteraction is the chain interaction: the worst hop (no hops = unknown).
func WorstInteraction(vals ...Interaction) Interaction {
	for i, v := range vals {
		vals[i] = NormalizeInteraction(string(v))
	}
	return worstOf(interactionSeverity, InteractionUnknown, vals)
}
func WorstDefaultConfig(vals ...DefaultConfig) DefaultConfig {
	for i, v := range vals {
		vals[i] = NormalizeDefaultConfig(string(v))
	}
	return worstOf(configSeverity, ConfigUnknown, vals)
}
func WorstUserVisible(vals ...UserVisible) UserVisible {
	for i, v := range vals {
		vals[i] = NormalizeUserVisible(string(v))
	}
	return worstOf(visibleSeverity, VisibleUnknown, vals)
}

// InteractionSteps are the tiers an interaction costs below a 0-click chain: one-click and preview one,
// multi-step (and physical presence) two, unknown is priced as one-click until a hop records it.
func InteractionSteps(i Interaction) int {
	switch NormalizeInteraction(string(i)) {
	case InteractionNone:
		return 0
	case InteractionMultiStep, InteractionPhysical:
		return 2
	}
	return 1
}

// VisibleSteps: an approval prompt costs two tiers (the user must say yes); silent, notification and
// unknown cost nothing here (unknown is surfaced by the red-team check, not double-priced).
func VisibleSteps(v UserVisible) int {
	if NormalizeUserVisible(string(v)) == VisibleApprovalPrompt {
		return 2
	}
	return 0
}

// ConfigSteps: a non-default configuration costs one tier; unknown costs nothing until recorded.
func ConfigSteps(c DefaultConfig) int {
	if NormalizeDefaultConfig(string(c)) == ConfigNonDefault {
		return 1
	}
	return 0
}

// ChainDowngradeSteps is THE downgrade rule, defined once: the larger of the interaction and the
// approval-prompt cost, plus the non-default-config cost.
func ChainDowngradeSteps(i Interaction, c DefaultConfig, v UserVisible) int {
	return max(InteractionSteps(i), VisibleSteps(v)) + ConfigSteps(c)
}
