package learning

import (
	"strings"

	"github.com/hazcod/appleworm/internal/ips"
)

// Apple Security Bounty published category maxima (security.apple.com/bounty/categories,
// read 2026-12-22) — the SINGLE SOURCE OF TRUTH for a lead's reward ceiling in USD. Every ceiling
// function derives from THESE constants and ApplePayoutCeilingUSD; no site re-guesses a payout from
// a bug-class keyword. Apple prices by the DELIVERED reality — the endpoint reached, the delivery
// channel, and the proven rung — NOT by the vulnerability class, because the same class spans ~100x:
// a macOS App-Sandbox escape that lands at the user is $5K, but the SAME escape composed through to
// the kernel is $500K, and 0-click-network-to-kernel is $2M. The hunter's biggest payout leak is
// banking a floor primitive instead of driving it the last rungs to the kernel; this table lets the
// scorer SEE that gap.
const (
	PayoutZeroClickKernel = 2000000 // network attack, no user interaction -> kernel
	PayoutBrowserKernel   = 1000000 // browser -> kernel; wireless-proximity -> AP; network+interaction -> kernel; unauthorized iCloud
	PayoutUserspaceNetRCE = 350000  // network attack, no user interaction -> user space
	PayoutSandboxToKernel = 500000  // App Sandbox escape -> kernel (local entry)
	PayoutWebContentSBX   = 300000  // browser -> WebContent sandbox escape
	PayoutSandboxToData   = 100000  // App Sandbox escape -> sensitive user data; Gatekeeper bypass (standard interaction)
	PayoutRootPrivesc     = 150000  // local privilege escalation to root
	PayoutKASLRDefeat     = 100000  // kernel / sensitive information disclosure (KASLR defeat; chain component)
	PayoutTCCBypass       = 25000   // TCC / privacy bypass (Apple floor $5-10K; one bucket of head-room)
	PayoutFloor           = 25000   // logic bug / info-leak without sensitive data / macOS-only sandbox-to-user
)

// ApplePayoutCeilingUSD prices a lead from its TYPED signals (never prose). impact is the proven or
// composed ImpactClass (ChainImpactClass already folds the endpoint in — app-sandbox -> kernel is
// ImpactKernelRCEPAC, so the class alone distinguishes a sandbox escape that reaches the kernel from
// one that stops at the user). rung is the ips rung the artifact proves (a kernel bug below
// arbitrary-write is a KASLR-defeat / DoS, not the code-exec number). delivery+interaction lift a
// kernel code-exec class to the $1M browser / $2M zero-click-network brackets.
func ApplePayoutCeilingUSD(impact ImpactClass, rung string, delivery Delivery, interaction Interaction) int {
	switch impact {
	case ImpactZeroClickRCE:
		return PayoutZeroClickKernel
	case ImpactKernelRCEPAC:
		switch {
		case interaction == InteractionNone && DeliveryIsRemote(delivery):
			return PayoutZeroClickKernel // 2M: 0-click network -> kernel
		case delivery == DeliveryWebContent:
			return PayoutBrowserKernel // 1M: browser -> kernel
		default:
			return PayoutSandboxToKernel // 500k: local App-Sandbox -> kernel
		}
	case ImpactKernelLPE:
		// A KNOWN rung below arbitrary-write is a REALIZED KASLR-defeat / DoS, not the code-exec
		// number (GATE-0b rung honesty: a kernel read/register-control is not $500K). An UNKNOWN
		// rung ("") is an advisory / early lead whose rung is not yet measured — price it at the
		// kernel POTENTIAL so variant-hunting a kernel bug is not mistaken for a floor lead.
		if r := strings.TrimSpace(rung); r != "" && ips.RungRank(r) < ips.RungRank(ips.RungArbitraryWrite) {
			return PayoutKASLRDefeat // 100k: a proven kernel read / register-control
		}
		return PayoutSandboxToKernel // 500k: kernel write/exec, or unmeasured kernel potential
	case ImpactSandboxEscape:
		return PayoutSandboxToData // 100k: A-tier escape reaching user data (->kernel is ImpactKernelRCEPAC => 500k)
	case ImpactRootPrivesc:
		return PayoutRootPrivesc // 150k
	case ImpactTCCBypass:
		return PayoutTCCBypass // 25k floor
	case ImpactPartialSandboxEscape:
		return PayoutFloor // 25k floor
	default:
		return PayoutFloor
	}
}

// DeliveryIsRemote reports whether a delivery channel is a remote / 0-click-capable vector (the
// $350K user-space and $1-2M kernel network brackets require it). Local file / XPC / USB channels
// are not remote and never reach those brackets.
func DeliveryIsRemote(d Delivery) bool {
	switch d {
	case DeliveryNetworkPacket, DeliveryWirelessFrame, DeliveryMessagesAttach, DeliveryMailAttach, DeliveryAirDrop:
		return true
	default:
		return false
	}
}
