#!/usr/bin/env node
import assert from "node:assert/strict";
import {
  dedupeEscalationsForHealth,
  hardwareGateLabel,
  hardwareSynthesisQueueCoverage,
  hardwareSynthesisPlan,
  injectHardwareSynthesisQueueRows,
  isHardwareGatedEscalation,
  partitionHardwareGatedSubmissionQueue,
  pipelineAlerts,
  resolvedHardwareSynthesisGate,
  submissionLeadPackageName,
  tartRecoveryServesRow,
} from "./pipeline-metrics.mjs";

const sharingdMetadataOnly = {
  surface: "package-blocker",
  next_mutation:
    "HOLD chain-only: only SIP-off deviceName/persistentDeviceID metadata, Tier-B selectors unreachable, scaffold PoC; no protected bytes, TCC.db mutation, or distinct-victim control",
};

assert.equal(isHardwareGatedEscalation(sharingdMetadataOnly), false);
assert.equal(hardwareGateLabel(sharingdMetadataOnly), "");

const rapportdMissingPhone = {
  surface: "rapportd-user RemoteTextInput.framework RTIInputSystemService",
  next_mutation:
    "PRE-LEASE STOP GATE re-check: no USB iPhone, no UC/CompanionLink/Mirroring proc, lockdown trust record persists but device not connected",
};

assert.equal(isHardwareGatedEscalation(rapportdMissingPhone), true);
assert.match(hardwareGateLabel(rapportdMissingPhone), /paired companion device|paired iPhone/);
assert.match(hardwareSynthesisPlan(rapportdMissingPhone), /real paired companion path/);

const rapportdRequiredPhone = {
  surface: "rapportd-user RemoteTextInput.framework RTIInputSystemService",
  next_mutation: "Physical paired UC/iPhone-Mirroring session is required to publish distinct consumer endpoint; replay/local shaping cannot reproduce capability provenance. Producer absent.",
};
assert.equal(isHardwareGatedEscalation(rapportdRequiredPhone), true);
assert.match(hardwareGateLabel(rapportdRequiredPhone), /paired companion device|paired iPhone/);

const liveCompanionProducerGate = {
  lead: "rapportd-rti-unconditional-accept",
  next_mutation:
    "25F84 shared producer gate: USB empty; sim/CoreDevice unavailable; rapport RTI active=0; AutoFill runs=0/rti-autofill active=0; no accepted remote-backed companion/session; payload_sent=0; retry only on producer/session",
};
assert.equal(isHardwareGatedEscalation(liveCompanionProducerGate), true);
assert.match(hardwareGateLabel(liveCompanionProducerGate), /paired companion device|paired iPhone/);

const liveCoreBluetoothGate = {
  lead: "yield:combined-vicinity:sharingd:continuity-wireless",
  next_mutation:
    "No controller, CoreBluetooth roles unsupported, no retained capture or accepted injector; replay cannot instantiate authenticated remote-backed peer/session state",
};
assert.equal(isHardwareGatedEscalation(liveCoreBluetoothGate), true);
assert.match(hardwareGateLabel(liveCoreBluetoothGate), /Bluetooth/);

const genericRequiredDevice = {
  surface: "queue documentation",
  next_mutation: "required artifact: device log proving distinct-victim side effect",
};
assert.equal(isHardwareGatedEscalation(genericRequiredDevice), false);
const airDropCompanion = {
  surface: "chain-upgrade",
  lead: "yield:AWDL / AirDrop / sharingd / wirelessproxd / rapportd / bluetoothd / Continuity",
  next_mutation: "HOLD: no paired iPhone/Mirroring/Universal Control companion state is active",
};

assert.match(hardwareGateLabel(airDropCompanion), /paired companion device|paired iPhone/);
assert.match(hardwareSynthesisPlan(airDropCompanion), /real paired companion path/);

const audioAccessory = {
  surface: "audioaccessoryd com.apple.BluetoothServices",
  next_mutation: "HW HOLD: SmartRouting needs a connected BT audio accessory; host has no connected Wx route",
};

assert.equal(isHardwareGatedEscalation(audioAccessory), true);
assert.equal(hardwareGateLabel(audioAccessory), "a connected Bluetooth audio accessory/peripheral");
assert.match(hardwareSynthesisPlan(audioAccessory), /synthesis audit required once/);

const bluetoothControllerOnly = {
	surface: "bluetoothd",
	next_mutation: "Bluetooth Controller: State: On; Transport: PCIe; supported services HFP AVRCP A2DP HID GATT",
};

assert.equal(isHardwareGatedEscalation(bluetoothControllerOnly), false);
assert.equal(hardwareGateLabel(bluetoothControllerOnly), "");

const continuityBuildOnlyGate = {
	lead_key: "hot:continuity_network__pre-auth_-cupairingsession_opack_tlv8_srp-opack_pairing",
	surface: "Continuity network (pre-auth)",
	next_mutation: "No re-diff trigger on current host state 2026-07-17: OPACK decoder + TLV8 + all 14 SRP states + _PairingSessionExchange per-state fields audited BOUNDED 3x on 25F84 AND 26.6-beta 25G5028f. RTI sub-lead hardware-gated (all no-hardware paths runtime-closed). Re-open ONLY on NEW build bump.",
};

assert.equal(isHardwareGatedEscalation(continuityBuildOnlyGate), false);
assert.equal(hardwareGateLabel(continuityBuildOnlyGate), "");

const continuityLiveBuildOnlyGate = {
	...continuityBuildOnlyGate,
	next_mutation: "No re-diff trigger on current host state 2026-07-17: OPACK decoder + TLV8 + all 14 SRP states + _PairingSessionExchange per-state fields audited BOUNDED 3x on 25F84 AND 26.6-beta 25G5028f. RTI sub-lead hardware-gated (all no-hardware paths runtime-closed). Re-open ONLY on a NEW build bump.",
};

assert.equal(isHardwareGatedEscalation(continuityLiveBuildOnlyGate), false);
assert.equal(hardwareGateLabel(continuityLiveBuildOnlyGate), "");

const cynthion = {
	surface: "FTDI OOB Cynthion",
	next_mutation: "hardware preflight failed: missing apollo and no /dev/cu.usbserial-* Cynthion device attached",
};

assert.equal(isHardwareGatedEscalation(cynthion), true);
assert.equal(hardwareGateLabel(cynthion), "a USB device");

const usbClassQueue = injectHardwareSynthesisQueueRows(
  [],
  [
    { lead: "usb-dfu-blocker", hardware_gated: true, hardware_label: "USB/DFU peripheral blocker" },
    { lead: "usb-device-blocker", hardware_gated: true, hardware_label: "a USB device" },
  ],
);
assert.equal(usbClassQueue.length, 1);
assert.equal(usbClassQueue[0].target, "hardware-synthesis:usb-device");
assert.ok(usbClassQueue[0].related_lead_keys.includes("usb-dfu-blocker"));
assert.ok(usbClassQueue[0].related_lead_keys.includes("usb-device-blocker"));

const usbClassCoverage = hardwareSynthesisQueueCoverage(
  [
    { lead: "usb-dfu-blocker", hardware_gated: true, hardware_label: "USB/DFU peripheral blocker" },
    { lead: "usb-device-blocker", hardware_gated: true, hardware_label: "a USB device" },
  ],
  [{ kind: "hardware-synthesis", target: "hardware-synthesis:usb-device" }],
);
assert.equal(usbClassCoverage.covered, 2);
assert.equal(usbClassCoverage.class_covered, 2);
assert.deepEqual(usbClassCoverage.covered_classes, ["usb-device"]);

const m2HardwareClassQueue = injectHardwareSynthesisQueueRows(
  [],
  [
    { lead: "m2-usb-dfu-blocker", hardware_gated: true, hardware_label: "USB/DFU peripheral blocker" },
    { lead: "m2-usb-device-blocker", hardware_gated: true, hardware_label: "a USB device" },
    { lead: "m2-specific-hardware", hardware_gated: true, hardware_label: "specific hardware" },
    { lead: "m2-specific-hardware-blocker", hardware_gated: true, hardware_label: "specific hardware blocker" },
    { lead: "m2-specific-blocker", hardware_gated: true, hardware_label: "specific blocker" },
  ],
);
assert.deepEqual(
  m2HardwareClassQueue.map((row) => row.target).sort(),
  ["hardware-synthesis:specific", "hardware-synthesis:usb-device"],
);

const m2AdminPollutedHardwareQueue = injectHardwareSynthesisQueueRows(
  [],
  [
    { lead: "real-usb-oob", hardware_gated: true, hardware_label: "USB/DFU peripheral blocker" },
    { lead: "hardware-synthesis:usb-device", hardware_gated: true, hardware_label: "USB/DFU peripheral blocker" },
    { lead: "capability-opportunity:feedback-failure-class-remediation:transient-infra:device-absent", hardware_gated: true, hardware_label: "USB/DFU peripheral blocker" },
    { lead: "blocker-unlock:infra-retry", hardware_gated: true, hardware_label: "specific hardware" },
  ],
);
assert.equal(m2AdminPollutedHardwareQueue.length, 1);
assert.equal(m2AdminPollutedHardwareQueue[0].target, "hardware-synthesis:usb-device");
assert.ok(m2AdminPollutedHardwareQueue[0].related_lead_keys.includes("real-usb-oob"));
assert.equal(m2AdminPollutedHardwareQueue[0].related_lead_keys.some((key) => /^(?:hardware-synthesis[:_]|yield-hardware-synthesis-|capability-opportunity[:_]|blocker-unlock[:_])/.test(key)), false);
assert.equal(/hardware-synthesis:usb-device|capability-opportunity:|blocker-unlock:/.test(m2AdminPollutedHardwareQueue[0].required_artifact), false);
assert.deepEqual(
  injectHardwareSynthesisQueueRows(
    [],
    [
      { lead: "hardware-synthesis:specific", hardware_gated: true, hardware_label: "specific hardware" },
      { lead: "capability-opportunity:feedback-failure-class-remediation:transient-infra:device-absent", hardware_gated: true, hardware_label: "USB/DFU peripheral blocker" },
      { lead: "blocker-unlock:infra-retry", hardware_gated: true, hardware_label: "specific hardware" },
    ],
  ),
  [],
);

const scrubbedExistingHardwareQueue = injectHardwareSynthesisQueueRows(
  [{
    kind: "hardware-synthesis",
    target: "hardware-synthesis:usb-device",
    related_lead_keys: [
      "real-usb-oob",
      "hardware-synthesis:usb-device",
      "hardware-synthesis_usb-device",
      "yield-hardware-synthesis-usb-device",
      "capability-opportunity:feedback-failure-class-remediation:transient-infra:device-absent",
      "capability-opportunity_feedback-failure-class-remediation_transient-infra_device-absent",
      "blocker-unlock:infra-retry",
      "blocker-unlock_infra-retry",
    ],
  }],
  [{ lead: "real-usb-oob", hardware_gated: true, hardware_label: "USB/DFU peripheral blocker" }],
);
assert.deepEqual(scrubbedExistingHardwareQueue[0].related_lead_keys, ["real-usb-oob"]);

const structuredSCSITaskHardwareGate = {
  lead: "yield:SCSITaskUserClient:iokit-externalmethod-doublefetch",
  surface: "SCSITaskUserClient provider topology",
  next_mutation: "parked for provider state; exact externalMethod wall is tracked separately",
  hardware_gated: true,
  hardware_label: "USB/DFU peripheral blocker",
  hardware_synthesis: "one USB synthesis audit: try virtual USB/IOUSBHost replay, fixture stub, exact attached-device-only reason",
};

assert.equal(isHardwareGatedEscalation(structuredSCSITaskHardwareGate), true);
assert.equal(hardwareGateLabel(structuredSCSITaskHardwareGate), "USB/DFU peripheral blocker");
assert.match(hardwareSynthesisPlan(structuredSCSITaskHardwareGate), /USB synthesis audit/);

const typedResolvedHardwareSynthesis = {
  lead: "yield:hardware-synthesis:specific",
  hardware_gated: true,
  hardware_label: "specific blocker",
  hardware_synthesis_resolved: true,
  next_mutation: "oracle completed without relying on a pipeline prose phrase",
};
assert.equal(resolvedHardwareSynthesisGate(typedResolvedHardwareSynthesis), true);
assert.equal(resolvedHardwareSynthesisGate({
  ...typedResolvedHardwareSynthesis,
  hardware_synthesis_resolved: false,
}), false);

const removableVolume = {
  surface: "stale-stage",
  next_mutation:
    "prerequisite absent: no external physical volume mounted; existing DMG proof is attacker-loopback/no-distinct-victim; retry with owned USB/SD Finder-planted unpredictable bytes",
};

assert.equal(isHardwareGatedEscalation(removableVolume), true);
assert.equal(hardwareGateLabel(removableVolume), "a physical removable volume with non-attacker-planted contents");
assert.match(hardwareSynthesisPlan(removableVolume), /synthetic preflight allowed/);

const managedDiskImageGate = {
  surface: "Disk image mount",
  next_mutation: "25F84 managed host pre-victim gate across two independent controls: hdiutil imageinfo/attach Device not configured; diskimagesiod absent; retry normal context or SIP-on GUI VM",
};
assert.equal(isHardwareGatedEscalation(managedDiskImageGate), true);
assert.equal(hardwareGateLabel(managedDiskImageGate), "an unlocked GUI/console session");
assert.match(hardwareSynthesisPlan(managedDiskImageGate), /locked\/unlocked GUI and keychain state/);

const tartPreGuestGate = {
  lead: "race-toctou-iokit-kc-extraction-iosurface-doublefetch",
  surface: "IOSurfaceRootUserClient::create_surface",
  next_mutation: "transient-infra: Tart clone failed after 3 retries with utimes(2) EPERM before guest execution; no payload delivered or target verdict",
};
assert.equal(isHardwareGatedEscalation(tartPreGuestGate), true);
assert.equal(hardwareGateLabel(tartPreGuestGate), "a healthy SIP-on Tart/verify-vm lane");
assert.match(hardwareSynthesisPlan(tartPreGuestGate), /doctor plus SIP-on\/off verify-vm smoke/);

const guiLockedGate = {
  lead: "xpc_endpoint_registry-imk_setxpcendpoint",
  surface: "IMK endpoint registry",
  next_mutation: "CGSSessionScreenIsLocked=1 persists; no unlock creds available to agent. Not a code wall -- environment/session gap. Resume when operator unlocks console.",
};
assert.equal(isHardwareGatedEscalation(guiLockedGate), true);
assert.equal(hardwareGateLabel(guiLockedGate), "an unlocked GUI/console session");
assert.match(hardwareSynthesisPlan(guiLockedGate), /locked\/unlocked GUI and keychain state/);

const managedVerifyGateGui = {
  lead: "sharingd-autounlock-ltk-oslog-cleartext",
  surface: "sharingd SDAutoUnlockAKSManager statedump",
  next_mutation: "25F84 managed verify-gate nested sandbox blocks pgrep/sysmond and log show exit64 before ambient query; rerun from normal unsandboxed GUI/operator session; not a target negative",
};
assert.equal(isHardwareGatedEscalation(managedVerifyGateGui), true);
assert.equal(hardwareGateLabel(managedVerifyGateGui), "an unlocked GUI/console session");

const smbNetAuth = {
  surface: "NetAuthSysAgent credential/FDA broker",
  next_mutation: "Retry only with live owned SMB server/session that makes a benign control reach NetAuthSysAgent; no SMB mount/listener on host",
};
assert.equal(isHardwareGatedEscalation(smbNetAuth), true);
assert.equal(hardwareGateLabel(smbNetAuth), "an SMB/NetAuth producer session");
assert.match(hardwareSynthesisPlan(smbNetAuth), /local\/VM\/container SMB producer/);

const liveNetAuthStaleGate = {
  lead: "research-intel-xpc-audit-token-confused-deputy",
  surface: "NetAuthSysAgent credential/FDA broker",
  next_mutation:
    "stale-action suppressed before target: no new owned SMB/session or endpoint delta since cycle-31; payloads=0 victims=0 protected_bytes=0",
};
assert.equal(isHardwareGatedEscalation(liveNetAuthStaleGate), true);
assert.equal(hardwareGateLabel(liveNetAuthStaleGate), "an SMB/NetAuth producer session");

const tartResourceBlocked = {
  lead: "verify-vm-target-flag-conversion",
  surface: "Tart verify-vm SIP-on proof lane",
  next_mutation: "transient-infra: clone failed before guest boot because available Tart bases have zero SIP-on VM lanes",
};
assert.equal(isHardwareGatedEscalation(tartResourceBlocked), true);
assert.equal(hardwareGateLabel(tartResourceBlocked), "a healthy SIP-on Tart/verify-vm lane");
assert.match(hardwareSynthesisPlan(tartResourceBlocked), /doctor plus SIP-on\/off verify-vm smoke/);

const guiSessionBlocked = {
  lead: "safari-profile-config-tcc-proxy",
  surface: "GUI/keychain signing lane",
  next_mutation: "errSecInternalComponent while screen locked; needs unlocked GUI session or operator-provided signing state",
};
assert.equal(isHardwareGatedEscalation(guiSessionBlocked), true);
assert.equal(hardwareGateLabel(guiSessionBlocked), "an unlocked GUI/console session");
assert.match(hardwareSynthesisPlan(guiSessionBlocked), /locked\/unlocked GUI and keychain state/);

assert.equal(submissionLeadPackageName("yield:submissions/quarantine/sample-hardware-package"), "sample-hardware-package");

const partitioned = partitionHardwareGatedSubmissionQueue(
  [
    { kind: "package-blocker", target: "submissions/sample-hardware-package" },
    { kind: "variant-triage", target: "apple-cve-sample" },
  ],
  [
    {
      lead: "yield:submissions/sample-hardware-package",
      surface: "audio service",
      next: "Needs connected Bluetooth peripheral; host lacks one",
    },
  ],
);

assert.deepEqual(partitioned.queue.map((r) => r.target), ["apple-cve-sample"]);
assert.deepEqual(partitioned.hardware_gated.map((r) => r.package_name), ["sample-hardware-package"]);
assert.deepEqual(partitioned.hardware_gated_queue_rows.map((r) => r.target), ["submissions/sample-hardware-package"]);

const deduped = dedupeEscalationsForHealth([
  {
    lead: "yield:submissions/1783719788-sharingd-sideeffect-tcc",
    surface: "package-blocker",
    since_progress: 112,
    last_attempt_unix: 100,
  },
  {
    lead: "submissions/1783719788-sharingd-sideeffect-tcc",
    surface: "package-blocker",
    since_progress: 14,
    last_attempt_unix: 200,
  },
  {
    lead: "rapportd-rti-unconditional-accept",
    surface: "rapportd-user RemoteTextInput.framework RTIInputSystemService",
    since_progress: 458,
    hardware_gated: true,
    last_attempt_unix: 300,
  },
]);

assert.equal(deduped.length, 2);
assert.equal(deduped.some((r) => r.lead === "yield:submissions/1783719788-sharingd-sideeffect-tcc"), false);
assert.equal(deduped.some((r) => r.lead === "submissions/1783719788-sharingd-sideeffect-tcc"), true);

const coverage = hardwareSynthesisQueueCoverage(
  [
    { lead: "rapportd-rti-unconditional-accept", hardware_gated: true },
    { lead: "audioaccessoryd-bluetoothservices-ungated-appsandbox", hardware_gated: true },
    { lead: "yield:trash-carveout-arbitrary-volume-read", hardware_gated: true },
  ],
  [
    { kind: "hardware-synthesis", related_lead_keys: ["rapportd-rti-unconditional-accept"] },
    {
      kind: "hardware-synthesis",
      related_lead_keys: [
        "audioaccessoryd-bluetoothservices-ungated-appsandbox",
        "yield:trash-carveout-arbitrary-volume-read",
      ],
    },
  ],
);
assert.equal(coverage.queued_classes, 2);
assert.equal(coverage.covered, 3);
assert.equal(coverage.exact_covered, 3);
assert.equal(coverage.class_covered, 0);
assert.equal(coverage.fully_covered, true);

const resolvedUsbGate = {
  lead: "yield:SCSITaskUserClient:iokit-externalmethod-doublefetch",
  hardware_gated: true,
  hardware_label: "USB/DFU peripheral blocker",
  next: "hardware-gated retry restored after synthesis audit: keep parked Cynthion/FaceDancer class08_06_50 provider state",
};
const resolvedCompanionGate = {
  lead: "rapportd-rti-unconditional-accept",
  hardware_gated: true,
  hardware_label: "paired companion iPhone/iPad blocker",
  next: "shared 25F84 synthesis audit: zero pairing records, CoreDevice/Simulator unavailable, no authenticated capture, payload_sent=0",
};
const resolvedSmbNetAuthGate = {
  lead: "research-intel-xpc-audit-token-confused-deputy",
  hardware_gated: true,
  hardware_label: "SMB/NetAuth producer-session blocker",
  next: "25F84 verify-gate cheap filter: no SMB mount; system and gui/501 com.apple.NetAuthSysAgent both Could not find service; payload_sent=0 victims=0 protected_bytes=0; retry only after owned SMB/session or endpoint delta",
};
const resolvedSmbSynthesisAuditGate = {
  lead: "research-intel-xpc-audit-token-confused-deputy",
  hardware_gated: true,
  hardware_label: "SMB/NetAuth producer-session blocker",
  next: "synthesis audit: no configured SMB service/listener; stock producers stop before NetAuthSysAgent; retry only with an owned SMB session",
};
assert.equal(resolvedHardwareSynthesisGate(resolvedUsbGate), true);
assert.equal(resolvedHardwareSynthesisGate(resolvedCompanionGate), true);
assert.equal(resolvedHardwareSynthesisGate(resolvedSmbNetAuthGate), true);
assert.equal(resolvedHardwareSynthesisGate(resolvedSmbSynthesisAuditGate), true);
const resolvedSmbCoverage = hardwareSynthesisQueueCoverage([resolvedSmbNetAuthGate], []);
assert.equal(resolvedSmbCoverage.total, 0);
assert.equal(resolvedSmbCoverage.covered, 0);
assert.equal(resolvedSmbCoverage.fully_covered, false);
assert.equal(resolvedHardwareSynthesisGate({
  lead: "new-smb-lead",
  hardware_gated: true,
  hardware_label: "SMB/NetAuth producer-session blocker",
  next: "no SMB mount; determine whether a local producer can activate NetAuthSysAgent",
}), false);
const resolvedCoverage = hardwareSynthesisQueueCoverage(
  [
    resolvedUsbGate,
    resolvedCompanionGate,
    { lead: "yield:rapportd-user-RTI:hardware-gated-pivot", hardware_gated: true, hardware_label: "paired companion iPhone/iPad blocker", next: "needs paired iPhone via lockdown; host lacks companion device" },
    { lead: "research-intel-xpc-audit-token-confused-deputy", hardware_gated: true, hardware_label: "SMB/NetAuth producer-session blocker" },
  ],
  [{ kind: "hardware-synthesis", target: "hardware-synthesis:smb-netauth", related_lead_keys: ["research-intel-xpc-audit-token-confused-deputy"] }],
);
assert.equal(resolvedCoverage.total, 1);
assert.equal(resolvedCoverage.covered, 1);
assert.equal(resolvedCoverage.fully_covered, true);

const partialCoverage = hardwareSynthesisQueueCoverage(
  [
    { lead: "rapportd-rti-unconditional-accept", hardware_gated: true },
    { lead: "missing-lead", hardware_gated: true },
  ],
  [{ kind: "hardware-synthesis", related_lead_keys: ["rapportd-rti-unconditional-accept"] }],
);
assert.equal(partialCoverage.covered, 1);
assert.equal(partialCoverage.exact_covered, 1);
assert.equal(partialCoverage.class_covered, 0);
assert.deepEqual(partialCoverage.uncovered, ["missing-lead"]);
assert.equal(partialCoverage.fully_covered, false);

const yieldAliasCoverage = hardwareSynthesisQueueCoverage(
  [{ lead: "combined-vicinity:rapportd:rti", hardware_gated: true }],
  [{ kind: "hardware-synthesis", related_lead_keys: ["yield:combined-vicinity:rapportd:rti"] }],
);
assert.equal(yieldAliasCoverage.covered, 1);
assert.equal(yieldAliasCoverage.exact_covered, 1);
assert.equal(yieldAliasCoverage.class_covered, 0);

const mixedCaseYieldAliasCoverage = hardwareSynthesisQueueCoverage(
  [{ lead: "ios-kernel-iogpu_gate0-conversion", hardware_gated: true }],
  [{ kind: "hardware-synthesis", related_lead_keys: ["yield:iOS-kernel-IOGPU:gate0-conversion"] }],
);
assert.equal(mixedCaseYieldAliasCoverage.covered, 1);
assert.equal(mixedCaseYieldAliasCoverage.exact_covered, 1);
assert.equal(mixedCaseYieldAliasCoverage.class_covered, 0);

const generatedAliasCoverage = hardwareSynthesisQueueCoverage(
  [
    { lead: "yield-hardware-synthesis-bluetooth", hardware_gated: true },
    { lead: "combined-vicinity_rapportd_rti", hardware_gated: true },
  ],
  [{
    kind: "hardware-synthesis",
    related_lead_keys: [
      "yield:hardware-synthesis:bluetooth",
      "combined-vicinity:rapportd:rti",
    ],
  }],
);
assert.equal(generatedAliasCoverage.total, 1);
assert.equal(generatedAliasCoverage.covered, 1);
assert.equal(generatedAliasCoverage.exact_covered, 1);
assert.equal(generatedAliasCoverage.class_covered, 0);

const classCoverage = hardwareSynthesisQueueCoverage(
  [
    { lead: "sharingd-nsxpc-airdrop-contacts-surface", hardware_gated: true, hardware_label: "a paired companion device (iPhone/iPad via Universal Control/Handoff)" },
    { lead: "combined-vicinity:rapportd", hardware_gated: true, hardware_label: "a paired iPhone" },
    { lead: "yield:AWDL-continuity-lane", hardware_gated: true, hardware_label: "a paired companion device (iPhone/iPad via Universal Control/Handoff)" },
  ],
  [{ kind: "hardware-synthesis", target: "hardware-synthesis:companion", related_lead_keys: ["sharingd-nsxpc-airdrop-contacts-surface"] }],
);
assert.equal(classCoverage.covered, 3);
assert.equal(classCoverage.exact_covered, 1);
assert.equal(classCoverage.class_covered, 2);
assert.deepEqual(classCoverage.class_covered_leads, ["combined-vicinity:rapportd", "yield:AWDL-continuity-lane"]);
assert.deepEqual(classCoverage.covered_classes, ["companion"]);
assert.deepEqual(classCoverage.uncovered, []);
assert.equal(classCoverage.fully_covered, true);

const enrichedClassQueue = injectHardwareSynthesisQueueRows(
  [{
    kind: "hardware-synthesis",
    target: "hardware-synthesis:companion",
    related_lead_keys: ["sharingd-nsxpc-airdrop-contacts-surface"],
    required_artifact: "preserve the existing synthesis contract",
  }],
  [
    { lead: "sharingd-nsxpc-airdrop-contacts-surface", hardware_gated: true, hardware_label: "a paired companion device (iPhone/iPad via Universal Control/Handoff)" },
    { lead: "combined-vicinity:rapportd", hardware_gated: true, hardware_label: "a paired iPhone" },
  ],
);
assert.equal(enrichedClassQueue.length, 1);
assert.equal(enrichedClassQueue[0].required_artifact, "preserve the existing synthesis contract");
assert.ok(enrichedClassQueue[0].related_lead_keys.includes("combined-vicinity:rapportd"));
const enrichedClassCoverage = hardwareSynthesisQueueCoverage(
  [
    { lead: "sharingd-nsxpc-airdrop-contacts-surface", hardware_gated: true, hardware_label: "a paired companion device (iPhone/iPad via Universal Control/Handoff)" },
    { lead: "combined-vicinity:rapportd", hardware_gated: true, hardware_label: "a paired iPhone" },
  ],
  enrichedClassQueue,
);
assert.equal(enrichedClassCoverage.exact_covered, 2);
assert.equal(enrichedClassCoverage.class_covered, 0);

const newClassQueue = injectHardwareSynthesisQueueRows(
  [],
  [{ lead: "new-smb-lead", hardware_gated: true, hardware_label: "an SMB/NetAuth producer session" }],
);
assert.equal(newClassQueue.length, 1);
assert.equal(newClassQueue[0].target, "hardware-synthesis:smb-netauth");
assert.ok(newClassQueue[0].related_lead_keys.includes("new-smb-lead"));
assert.match(newClassQueue[0].next_command, /^\.\/bin\/appleworm-mem workspace -search /);
assert.match(newClassQueue[0].next_command, / && \.\/bin\/appleworm-mem escalate-list -status open$/);
assert.notEqual(newClassQueue[0].next_command, newClassQueue[0].next, "hardware synthesis queue rows must not expose prose next text as executable next_command");

const smbClassCoverage = hardwareSynthesisQueueCoverage(
  [{ lead: "research-intel-xpc-audit-token-confused-deputy", hardware_gated: true, hardware_label: "an SMB/NetAuth producer session" }],
  [{ kind: "hardware-synthesis", target: "hardware-synthesis:smb-netauth", required_artifact: "one SMB/NetAuth synthesis audit" }],
);
assert.equal(smbClassCoverage.covered, 1);
assert.equal(smbClassCoverage.exact_covered, 0);
assert.equal(smbClassCoverage.class_covered, 1);
assert.deepEqual(smbClassCoverage.class_covered_leads, ["research-intel-xpc-audit-token-confused-deputy"]);
assert.deepEqual(smbClassCoverage.covered_classes, ["smb-netauth"]);
assert.deepEqual(smbClassCoverage.uncovered, []);

const tartClassCoverage = hardwareSynthesisQueueCoverage(
  [{ lead: "verify-vm-target-flag-conversion", hardware_gated: true, hardware_label: "a healthy SIP-on Tart/verify-vm lane" }],
  [{ kind: "hardware-synthesis", target: "hardware-synthesis:tart-vm", required_artifact: "one Tart resource-gate audit" }],
);
assert.equal(tartClassCoverage.covered, 1);
assert.deepEqual(tartClassCoverage.covered_classes, ["tart-vm"]);

const guiClassCoverage = hardwareSynthesisQueueCoverage(
  [{ lead: "safari-profile-config-tcc-proxy", hardware_gated: true, hardware_label: "an unlocked GUI/console session" }],
  [{ kind: "hardware-synthesis", target: "hardware-synthesis:gui-session", required_artifact: "one GUI/session resource-gate audit" }],
);
assert.equal(guiClassCoverage.covered, 1);
assert.deepEqual(guiClassCoverage.covered_classes, ["gui-session"]);

const baseMetrics = {
  variants: { statuses: {}, macos_coverage: {}, evidence: {}, needs_diff_actionability: {}, needs_diff_leads: [], diffed_leads: [], running: [] },
  queue_metrics: { by_kind: {}, package_blocker_reasons: {} },
  queue_consistency: {},
  queue_service: { cycles_observed: 0, by_kind: {} },
  capability_gates: { blocked: [] },
  submissions: { package_blockers: [], hardware_gated: [] },
  feedback: {},
  hunter: { cycles_window: 1, active: 1, window_min: 10 },
  hunter_time_health: {},
  mlx: {},
  model_capability: {},
  research_intel: { sources: 1 },
  history: {},
  log_telemetry: { counts: {} },
  capability_opportunities: [],
  conversion: { window: 0, positive_rate: 0 },
  recent_moved_items: { symptoms: [] },
};
assert.equal(
  pipelineAlerts({
    ...baseMetrics,
    escalations: [resolvedSmbNetAuthGate],
    yield_queue: [],
  }).some((a) => a.includes("hardware-gated escalations")),
  false,
);
assert.ok(pipelineAlerts({
  ...baseMetrics,
  escalations: [{
    lead: "new-smb-lead",
    hardware_gated: true,
    hardware_label: "SMB/NetAuth producer-session blocker",
    next: "no SMB mount; determine whether local producer can activate NetAuthSysAgent",
  }],
  yield_queue: [],
}).some((a) => a.includes("hardware-gated escalations 1; no synthesis queue coverage")));
const classOnlyHardwareAlerts = pipelineAlerts({
  ...baseMetrics,
  escalations: [
 { lead: "sharingd-nsxpc-airdrop-contacts-surface", hardware_gated: true, hardware_label: "a paired companion device (iPhone/iPad via Universal Control/Handoff)" },
 { lead: "combined-vicinity:rapportd", hardware_gated: true, hardware_label: "a paired iPhone" },
 ],
 yield_queue: [{ kind: "hardware-synthesis", target: "hardware-synthesis:companion", related_lead_keys: ["sharingd-nsxpc-airdrop-contacts-surface"] }],
});
assert.ok(classOnlyHardwareAlerts.some((a) => a.includes("class-only synthesis coverage 1/2 sample=combined-vicinity:rapportd; add exact related_lead_keys")));
assert.equal(pipelineAlerts({
  ...baseMetrics,
  escalations: [
    { lead: "sharingd-nsxpc-airdrop-contacts-surface", hardware_gated: true, hardware_label: "a paired companion device (iPhone/iPad via Universal Control/Handoff)" },
 { lead: "combined-vicinity:rapportd", hardware_gated: true, hardware_label: "a paired iPhone" },
  ],
  yield_queue: [{ kind: "hardware-synthesis", target: "hardware-synthesis:companion", related_lead_keys: ["sharingd-nsxpc-airdrop-contacts-surface", "combined-vicinity:rapportd"] }],
}).some((a) => a.includes("hardware-gated escalations")), false);
const recoveredTartMetrics = {
  ...baseMetrics,
  capability_gates: {
    rows: [
      { key: "sip-on-tart", configured: "macos-26.5.2-25f84-sipon", present: true, fresh: true, latest_state: "healthy" },
      { key: "verify-vm-tart", configured: "macos-26.5.2-25f84-sipoff", present: true, fresh: true, latest_state: "healthy" },
    ],
    blocked: [],
  },
  escalations: [
    { lead: "feedback-transient-infra", hardware_gated: true, hardware_label: "a healthy SIP-on Tart/verify-vm lane" },
    { lead: "race-toctou-iokit-kc-extraction-iosurface-doublefetch", hardware_gated: true, hardware_label: "a healthy SIP-on Tart/verify-vm lane" },
  ],
  yield_queue: [],
};
assert.equal(pipelineAlerts(recoveredTartMetrics).some((a) => a.includes("hardware-gated escalations")), false);
const unhealthyTartMetrics = structuredClone(recoveredTartMetrics);
unhealthyTartMetrics.capability_gates.rows[1].latest_state = "stalled";
assert.ok(pipelineAlerts(unhealthyTartMetrics).some((a) => a.includes("hardware-gated escalations 2; no synthesis queue coverage")));

// A Tart capability is a build+SIP+role SET, not one image. A green host-exact gate must not
// speak for a lead whose typed build the inventory does not serve.
// RED: absent instance -> the lead stays hardware-gated and the alert fires.
const absentInstanceTartMetrics = structuredClone(recoveredTartMetrics);
absentInstanceTartMetrics.capability_gates.served_builds = ["26a5425a"];
absentInstanceTartMetrics.escalations[0].build = "25F71";
absentInstanceTartMetrics.escalations[1].build = "23J30";
assert.ok(pipelineAlerts(absentInstanceTartMetrics).some((a) => a.includes("hardware-gated escalations 2; no synthesis queue coverage")));

// GREEN opposite edge 1: a typed build the inventory DOES serve is still recovered (case-insensitive).
const servedInstanceTartMetrics = structuredClone(recoveredTartMetrics);
servedInstanceTartMetrics.capability_gates.served_builds = ["26a5425a"];
servedInstanceTartMetrics.escalations[0].build = "26A5425a";
servedInstanceTartMetrics.escalations[1].build = "26a5425a";
assert.equal(pipelineAlerts(servedInstanceTartMetrics).some((a) => a.includes("hardware-gated escalations")), false);

// GREEN opposite edge 2: typed builds present but no readable inventory cannot refute recovery.
const noInventoryTartMetrics = structuredClone(recoveredTartMetrics);
noInventoryTartMetrics.escalations[0].build = "25F71";
noInventoryTartMetrics.escalations[1].build = "23J30";
assert.equal(pipelineAlerts(noInventoryTartMetrics).some((a) => a.includes("hardware-gated escalations")), false);

assert.equal(tartRecoveryServesRow({ build: "25F71" }, { served_builds: ["26a5425a"] }), false);
assert.equal(tartRecoveryServesRow({ build: "26A5425A" }, { served_builds: ["26a5425a"] }), true);
assert.equal(tartRecoveryServesRow({}, { served_builds: ["26a5425a"] }), true);
assert.equal(tartRecoveryServesRow({ build: "25F71" }, {}), true);

// A healthy, fresh gate whose blockers demand an unserved base must name that demand instead of
// reading as an unexplained "gate green, N blocked" contradiction.
const absentInstanceGateAlerts = pipelineAlerts({
  ...baseMetrics,
  capability_gates: {
    rows: [],
    served_builds: ["26a5425a"],
    blocked: [{
      key: "sip-on-tart",
      configured: "macos-27.0-26a5425a-sipon",
      present: true,
      fresh: true,
      latest_state: "healthy",
      blocked_count: 3,
      blocked: [{ lead: "cve-victim-lead", build: "25F71" }],
      absent_instance_blocked_count: 3,
      absent_instance_builds: [{ build: "25F71", blocked_count: 2 }, { build: "23J30", blocked_count: 1 }],
    }],
  },
});
assert.ok(absentInstanceGateAlerts.some((a) => a.includes("capability gate sip-on-tart: 3 blocker(s) need a lab base the inventory does not serve (25F71=2, 23J30=1)")));

// Opposite edge: same healthy gate with every blocker on a served build emits no demand alert.
const servedGateAlerts = pipelineAlerts({
  ...baseMetrics,
  capability_gates: {
    rows: [],
    served_builds: ["26a5425a"],
    blocked: [{
      key: "sip-on-tart",
      configured: "macos-27.0-26a5425a-sipon",
      present: true,
      fresh: true,
      latest_state: "healthy",
      blocked_count: 3,
      blocked: [{ lead: "host-exact-lead", build: "26A5425a" }],
      absent_instance_blocked_count: 0,
      absent_instance_builds: [],
    }],
  },
});
assert.equal(servedGateAlerts.some((a) => a.includes("does not serve")), false);
assert.equal(pipelineAlerts({
  ...baseMetrics,
  submissions: {
    package_blockers: [],
    hardware_gated: [{
      package_name: "sample-hardware-package",
      hardware_gated: true,
      hardware_label: "Bluetooth peripheral/accessory blocker",
      hardware_synthesis: "one Bluetooth synthesis audit: prove replay, local radio loop, or physical-only requirement",
    }],
  },
}).some((a) => a.includes("hardware-gated submissions parked")), false);
assert.ok(pipelineAlerts({
  ...baseMetrics,
  submissions: {
    package_blockers: [],
    hardware_gated: [{
      package_name: "sample-hardware-package",
      hardware_gated: true,
      hardware_label: "Bluetooth peripheral/accessory blocker",
    }],
  },
}).some((a) => a.includes("hardware-gated submissions parked 1; missing synthesis plan")));
assert.equal(pipelineAlerts({
  ...baseMetrics,
  escalations: [resolvedUsbGate, resolvedCompanionGate, { lead: "yield:rapportd-user-RTI:hardware-gated-pivot", hardware_gated: true, hardware_label: "paired companion iPhone/iPad blocker", next: "needs paired iPhone via lockdown; host lacks companion device" }],
  yield_queue: [],
}).some((a) => a.includes("hardware-gated escalations")), false);
assert.equal(pipelineAlerts({
  ...baseMetrics,
  escalations: [resolvedSmbNetAuthGate],
  yield_queue: [],
}).some((a) => a.includes("hardware-gated escalations")), false);
assert.ok(pipelineAlerts({
  ...baseMetrics,
  escalations: [{
    lead: "new-smb-lead",
    hardware_gated: true,
    hardware_label: "SMB/NetAuth producer-session blocker",
    next: "no SMB mount; determine whether a local producer can activate NetAuthSysAgent",
  }],
  yield_queue: [],
}).some((a) => a.includes("hardware-gated escalations 1; no synthesis queue coverage")));
assert.ok(pipelineAlerts({
  ...baseMetrics,
  escalations: [{ lead: "missing-lead", hardware_gated: true, hardware_label: "a paired iPhone" }],
  yield_queue: [],
}).some((a) => a.includes("hardware-gated escalations")));

console.log("ok - test-pipeline-metrics-hardware-gate");
