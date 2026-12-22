package learning

import (
	"testing"

	"github.com/hazcod/appleworm/internal/ips"
)

func TestApplePayoutCeilingUSD(t *testing.T) {
	cases := []struct {
		name        string
		impact      ImpactClass
		rung        string
		delivery    Delivery
		interaction Interaction
		want        int
	}{
		{"zero-click-rce", ImpactZeroClickRCE, "", DeliveryMessagesAttach, InteractionNone, PayoutZeroClickKernel},
		{"0click-net-to-kernel", ImpactKernelRCEPAC, ips.RungCodeExec, DeliveryNetworkPacket, InteractionNone, PayoutZeroClickKernel},
		{"browser-to-kernel", ImpactKernelRCEPAC, ips.RungCodeExec, DeliveryWebContent, InteractionPreview, PayoutBrowserKernel},
		{"local-sandbox-to-kernel", ImpactKernelRCEPAC, ips.RungCodeExec, DeliveryXPCMach, InteractionNone, PayoutSandboxToKernel},
		{"kernel-write-is-codeexec-tier", ImpactKernelLPE, ips.RungArbitraryWrite, DeliveryIOKitUserClient, InteractionNone, PayoutSandboxToKernel},
		{"kernel-read-is-kaslr-not-codeexec", ImpactKernelLPE, ips.RungArbitraryRead, DeliveryIOKitUserClient, InteractionNone, PayoutKASLRDefeat},
		{"kernel-register-control-caps-below-codeexec", ImpactKernelLPE, ips.RungRegisterControl, DeliveryIOKitUserClient, InteractionNone, PayoutKASLRDefeat},
		{"kernel-unmeasured-rung-prices-potential", ImpactKernelLPE, "", DeliveryIOKitUserClient, InteractionNone, PayoutSandboxToKernel},
		{"sandbox-escape-to-user-is-A-not-kernel", ImpactSandboxEscape, "", DeliveryXPCMach, InteractionNone, PayoutSandboxToData},
		{"root-privesc", ImpactRootPrivesc, "", DeliveryXPCMach, InteractionNone, PayoutRootPrivesc},
		{"tcc-is-floor", ImpactTCCBypass, "", DeliveryXPCMach, InteractionNone, PayoutTCCBypass},
		{"partial-sandbox-floor", ImpactPartialSandboxEscape, "", DeliveryFileOpenHandler, InteractionNone, PayoutFloor},
		{"unknown-floor", ImpactClass(""), "", DeliveryUnknown, InteractionUnknown, PayoutFloor},
		// A kernel code-exec class delivered LOCALLY stays at $500K — it is not the $2M 0-click bracket
		// just because the class is top-tier; the remote 0-click delivery is what unlocks $2M.
		{"local-kernel-rce-not-2M", ImpactKernelRCEPAC, ips.RungCodeExec, DeliveryFileOpenHandler, InteractionPreview, PayoutSandboxToKernel},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := ApplePayoutCeilingUSD(tc.impact, tc.rung, tc.delivery, tc.interaction); got != tc.want {
				t.Fatalf("ApplePayoutCeilingUSD(%q,%q,%q,%q)=%d, want %d", tc.impact, tc.rung, tc.delivery, tc.interaction, got, tc.want)
			}
		})
	}
}

// The ceiling must place floor classes strictly below A-tier strictly below kernel strictly below
// 0-click, so rewardPriority ranks a kernel-reaching conversion ABOVE a banked floor primitive —
// the whole point of the fix. If this ordering ever collapses, the loop goes back to farming floor.
func TestApplePayoutCeilingOrdering(t *testing.T) {
	floor := ApplePayoutCeilingUSD(ImpactTCCBypass, "", DeliveryXPCMach, InteractionNone)
	a := ApplePayoutCeilingUSD(ImpactSandboxEscape, "", DeliveryXPCMach, InteractionNone)
	kernel := ApplePayoutCeilingUSD(ImpactKernelRCEPAC, ips.RungCodeExec, DeliveryXPCMach, InteractionNone)
	zeroClick := ApplePayoutCeilingUSD(ImpactZeroClickRCE, ips.RungCodeExec, DeliveryMessagesAttach, InteractionNone)
	if !(floor < a && a < kernel && kernel < zeroClick) {
		t.Fatalf("ordering floor(%d) < A(%d) < kernel(%d) < 0click(%d) violated", floor, a, kernel, zeroClick)
	}
}

// DeliveryIsRemote gates the remote-only brackets. Local channels must never read as remote, or a
// local file-parse bug would be mispriced into the $2M 0-click network bracket.
func TestDeliveryIsRemote(t *testing.T) {
	remote := []Delivery{DeliveryNetworkPacket, DeliveryWirelessFrame, DeliveryMessagesAttach, DeliveryMailAttach, DeliveryAirDrop}
	local := []Delivery{DeliveryFileOpenHandler, DeliveryQuickLook, DeliveryXPCMach, DeliveryIOKitUserClient, DeliverySyscall, DeliveryUSBDevice, DeliveryUnknown}
	for _, d := range remote {
		if !DeliveryIsRemote(d) {
			t.Errorf("%q must be remote", d)
		}
	}
	for _, d := range local {
		if DeliveryIsRemote(d) {
			t.Errorf("%q must not be remote", d)
		}
	}
}
