package main

import "testing"

// The three live bogus pairs, as UNTYPED nodes (exactly what the persisted graph carries): the old
// keyword scorer paired them from prose alone. Uses only fields that predate typed positions, so it
// is the behavioural RED/GREEN check for the rule change.
func TestChainBridgeCandidatesRejectLegacyUntypedPairs(t *testing.T) {
	mdworker := chainNode{LeadKey: "crash|crashwatch:mdworker_shared|fn:_platform_memmove", Surface: "mdworker_shared crash", Strategy: "spotlight importer parser input attacker trigger xpc service", Stage: "crash", Artifact: "crash ips memory-safety oob", RewardCeiling: 100000, Status: "open"}
	appleraid := chainNode{LeadKey: "crash|appleraid/applelvmgroup|fn:com.apple.driver.appleraid+", Surface: "AppleRAID AppleLVMGroup", Strategy: "kernel panic memory-safety oob write", Stage: "crash", Artifact: "kernel panic ips oob overflow", RewardCeiling: 250000, Status: "open"}
	gltf := chainNode{LeadKey: "reachable-parser:modelio_gltf-libusd_ms_gltf_accessor_animat", Surface: "ModelIO glTF parser", Strategy: "parser input attacker reach xpc service", Stage: "validated-primitive", Artifact: "parser oob crash", RewardCeiling: 100000, Status: "open"}
	usb := chainNode{LeadKey: "appleusbhostbillboarddevice", Surface: "AppleUSBHostBillboardDevice", Strategy: "kernel device-served descriptor oob read", Stage: "validated-primitive", Artifact: "kernel oob read", RewardCeiling: 250000, Status: "open"}
	quicklook := chainNode{LeadKey: "crash|quicklook handler (com.apple.qlgenerator.office / qlma", Surface: "QuickLook office generator", Strategy: "sandbox xpc input attacker trigger", Stage: "crash", Artifact: "crash ips", RewardCeiling: 100000, Status: "open"}
	pairs := map[string][]chainNode{
		"gltf->usb-billboard":  {gltf, usb},
		"mdworker->appleraid":  {mdworker, appleraid},
		"appleraid->quicklook": {appleraid, quicklook},
	}
	for name, nodes := range pairs {
		if got := chainBridgeCandidates(nodes, 0); len(got) != 0 {
			t.Errorf("%s: untyped legacy pair produced %d candidate(s): %+v", name, len(got), got)
		}
	}
}
