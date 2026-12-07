#!/usr/bin/env node
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { pipelineAlerts, recentMovedItems } from "./pipeline-metrics.mjs";

const root = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-recent-moved-"));
fs.mkdirSync(path.join(root, "data", "learning"), { recursive: true });
fs.mkdirSync(path.join(root, "submissions", "quarantine", "bad-package"), { recursive: true });
fs.mkdirSync(path.join(root, "work", "leads", "rapportd_m2_transfer"), { recursive: true });
fs.mkdirSync(path.join(root, "work", "leads", "mdimporter-rtfd-symlink-file-read-25f84"), { recursive: true });
fs.mkdirSync(path.join(root, "work", "leads", "yield_combined-vicinity_rapportd_rti", "evidence"), { recursive: true });
fs.mkdirSync(path.join(root, "work", "leads", "note_path", "evidence"), { recursive: true });
fs.mkdirSync(path.join(root, "work", "leads", "retryable-transient-paired-artifact"), { recursive: true });
fs.mkdirSync(path.join(root, "work", "leads", "workspace-manifest-terminal"), { recursive: true });
fs.mkdirSync(path.join(root, "work", "leads", "chain-lane-cluster_kernel-pac-escalation-lane"), { recursive: true });
fs.writeFileSync(path.join(root, "work", "leads", "rapportd_m2_transfer", "README.txt"), "transfer\n");
fs.writeFileSync(path.join(root, "work", "leads", "rapportd_m2_transfer", "rapportd-ledger-extract.jsonl"), "{}\n");
fs.writeFileSync(path.join(root, "work", "leads", "mdimporter-rtfd-symlink-file-read-25f84", "manifest.json"), "{}\n");
fs.writeFileSync(path.join(root, "work", "leads", "yield_combined-vicinity_rapportd_rti", "evidence", "structured.md"), "structured\n");
fs.writeFileSync(path.join(root, "work", "leads", "note_path", "evidence", "outcome.md"), "note artifact\n");
fs.writeFileSync(path.join(root, "work", "leads", "retryable-transient-paired-artifact", "manifest.json"), JSON.stringify({
  lead_key: "retryable-transient-paired-artifact",
  note: "pre-target transient-infra blocker; retry when external state clears",
}, null, 2));
fs.writeFileSync(path.join(root, "work", "leads", "workspace-manifest-terminal", "manifest.json"), JSON.stringify({
  lead_key: "workspace-manifest-terminal",
  last_outcome: "rejected",
  last_note: "negative audit recorded in manifest",
  outcome_counts: { rejected: 1 },
}, null, 2));
fs.writeFileSync(path.join(root, "work", "leads", "chain-lane-cluster_kernel-pac-escalation-lane", "manifest.json"), JSON.stringify({
  lead_key: "chain-lane-cluster_kernel-pac-escalation-lane",
  last_outcome: "hold",
  last_note: "shared preflight artifact recorded in sanitized workspace manifest",
  outcome_counts: { hold: 1 },
}, null, 2));
execFileSync("git", ["init"], { cwd: root, stdio: "ignore" });
execFileSync("git", ["config", "user.email", "test@example.invalid"], { cwd: root, stdio: "ignore" });
execFileSync("git", ["config", "user.name", "APPLEWORM Test"], { cwd: root, stdio: "ignore" });
fs.writeFileSync(path.join(root, "durable-source-change.txt"), "source change\n");
execFileSync("git", ["add", "durable-source-change.txt"], { cwd: root, stdio: "ignore" });
execFileSync("git", ["commit", "-m", "durable source change"], { cwd: root, stdio: "ignore" });
const sourceCommit = execFileSync("git", ["rev-parse", "--short", "HEAD"], { cwd: root, encoding: "utf8" }).trim();

const base = Math.floor(Date.now() / 1000);
const rows = [
  {
    unix: base - 5,
    kind: "observation",
    lead: "yield:combined-vicinity:rapportd",
    outcome: "rejected",
    failure_class: "reachability-wall",
    next_action: "retry-later",
    artifact: "work/leads/yield_combined-vicinity_rapportd/evidence/cycle-12-shared-conversion-plan.md",
    oracle_result: "shared blocker",
  },
  {
    unix: base - 4,
    kind: "observation",
    lead: "combined-vicinity:rapportd",
    outcome: "wall",
    failure_class: "transient-infra",
    next_action: "retry-later",
    artifact: "NONE",
    oracle_result: "self-ssh failed",
  },
  {
    unix: base - 3,
    kind: "observation",
    lead: "yield:combined-vicinity:rapportd:rti",
    outcome: "hold",
    failure_class: "reachability-wall",
    next_action: "retry-later",
    artifact: "work/leads/yield_combined-vicinity_rapportd_rti/evidence/structured.md",
    oracle_result: "shared RTI blocker",
  },
  {
    unix: base - 2,
    kind: "observation",
    lead: "rapportd-rti-unconditional-accept",
    outcome: "invalid",
    failure_class: "transient-infra",
    next_action: "retry-later",
    artifact: "NONE",
    oracle_result: "watchdog stale action",
  },
  {
    unix: base - 1,
    kind: "observation",
    lead: "verify-vm:macos-26.6-25g72-sipon",
    outcome: "hold",
    failure_class: "transient-infra",
    failure_subtype: "tart-vm",
    next_action: "retry-later",
    artifact: "NONE",
    oracle_result: "run-slot contention before target admission",
  },
  {
    unix: base - 1,
    kind: "observation",
    lead: "retryable-transient-with-artifact",
    outcome: "wall",
    failure_class: "transient-infra",
    next_action: "retry-later",
    artifact: "work/leads/retryable/evidence.txt",
    oracle_result: "retryable infra blocker with durable artifact",
  },
  {
    unix: base - 3,
    kind: "observation",
    lead: "appleworm-log-health:quicklook-managed-host-victim-launch-blocked",
    outcome: "invalid",
    failure_class: "transient-infra",
    next_action: "modify",
    artifact: "hunt.log",
    oracle_result: "quicklook-managed-host-victim-launch-blocked: old log-ingest classifier",
  },
  {
    unix: base - 1,
    kind: "observation",
    lead: "appleworm-log-health:quicklook-managed-host-victim-launch-blocked",
    outcome: "rejected",
    failure_class: "transient-infra",
    next_action: "retry-later",
    artifact: "hunt.log",
    oracle_result: "quicklook-managed-host-victim-launch-blocked: corrected log-ingest classifier keeps managed-host blocker parked",
  },
  {
    unix: base - 1,
    kind: "observation",
    lead: "retryable-transient-paired-artifact",
    outcome: "invalid",
    failure_class: "transient-infra",
    next_action: "retry-later",
    artifact: "NONE",
    oracle_result: "pre-target VM boot contention; target never executed",
  },
  {
    unix: base - 1,
    kind: "observation",
    lead: "retryable-transient-corrective-memory",
    outcome: "rejected",
    failure_class: "transient-infra",
    next_action: "retry-later",
    artifact: "NONE",
    oracle_result: "backend inaccessible before boundary",
    memory_write: "./bin/appleworm-mem observe -lead retryable-transient-corrective-memory -outcome parsed -note \"blocked before boundary; retry-later\"",
  },
  {
    unix: base - 1,
    kind: "observation",
    lead: "pairing-watchdog-resolved",
    outcome: "invalid",
    failure_class: "transient-infra",
    next_action: "retry-later",
    artifact: "NONE",
    oracle_result: "doctor feedback watchdog: action crossed pairing-debt grace without matching observation",
  },
  {
    unix: base - 3,
    kind: "observation",
    lead: "transient-infra-recovered-by-later-artifact",
    outcome: "invalid",
    failure_class: "transient-infra",
    next_action: "modify",
    artifact: "work/leads/note_path/evidence/outcome.md",
    oracle_result: "module cache blocked before target; rerun with workspace cache",
  },
  {
    unix: base - 1,
    kind: "observation",
    lead: "transient-infra-recovered-by-later-artifact",
    outcome: "parsed",
    failure_class: "",
    next_action: "",
    artifact: "work/leads/note_path/evidence/outcome.md",
    oracle_result: "rerun completed with durable final artifact",
  },
  {
    unix: base - 6,
    kind: "observation",
    lead: "yield:hardware-synthesis:bluetooth:audioaccessoryd",
    outcome: "hold",
    failure_class: "reachability-wall",
    next_action: "retry-later",
    artifact: "work/leads/yield_hardware-synthesis_bluetooth_audioaccessoryd/evidence/audit.md",
    oracle_result: "audioaccessoryd Bluetooth audit artifact",
  },
  {
    unix: base - 6,
    kind: "observation",
    lead: "yield:hardware-synthesis:bluetooth:sharingd",
    outcome: "hold",
    failure_class: "reachability-wall",
    next_action: "retry-later",
    artifact: "NONE",
    oracle_result: "sharingd Bluetooth row still lacks its own durable artifact",
  },
  {
    unix: base - 1,
    kind: "observation",
    lead: "overseer-contentguard-strategyglob",
    outcome: "quarantined",
    failure_class: "none",
    next_action: "package",
    artifact: "NONE",
    oracle_result: "guard replay dropped off-surface collisions",
    memory_write: `committed ${sourceCommit}; intervene LOOP recorded`,
  },
  {
    unix: base - 2,
    kind: "observation",
    lead: "suppress-paired-artifact",
    outcome: "wall",
    failure_class: "reachability-wall",
    next_action: "retry-later",
    artifact: "work/leads/note_path/evidence/outcome.md",
    oracle_result: "closed-cell build wall artifact",
  },
  {
    unix: base - 1,
    kind: "observation",
    lead: "suppress-paired-artifact",
    outcome: "rejected",
    failure_class: "reachability-wall",
    next_action: "suppress",
    artifact: "NONE",
    oracle_result: "build unchanged; suppress duplicate probe",
  },
  {
    unix: base - 2,
    kind: "observation",
    lead: "quicklook-transient-suppress-paired-artifact",
    outcome: "parsed",
    failure_class: "public-api-differential",
    next_action: "modify",
    artifact: "work/leads/quicklook_transient_suppress_paired_artifact/evidence/control_fs_usage.txt",
    oracle_result: "distinct MailQuickLookExtension victim reached; fs_usage recorded zero protected opens",
  },
  {
    unix: base - 1,
    kind: "observation",
    lead: "quicklook-transient-suppress-paired-artifact",
    outcome: "rejected",
    failure_class: "transient-infra",
    next_action: "suppress",
    artifact: "NONE",
    oracle_result: "Contacts AppleScript automation stalled before sentinel creation; no target run claimed for this shape",
  },
  {
    unix: base - 1,
    kind: "observation",
    lead: "yield:submissions/typed-package",
  outcome: "rejected",
  failure_class: "format-gate",
  next_action: "suppress",
  artifact: "NONE",
  oracle_result: "package-lint exit 1: EDIT placeholder; chain-only metadata/path/history; analyst risk=75 reject-before-triage",
 },
 {
  unix: base - 1,
  kind: "observation",
  lead: "yield:submissions/untyped-package",
  outcome: "rejected",
  failure_class: "format-gate",
  next_action: "suppress",
  artifact: "NONE",
  oracle_result: "manual rejection without lint blocker",
 },
];
fs.writeFileSync(path.join(root, "data", "learning", "feedback.jsonl"), rows.map((r) => JSON.stringify(r)).join("\n") + "\n");
fs.writeFileSync(path.join(root, "data", "learning", "outcomes.jsonl"), [
  { unix: base - 5, lead: "yield:combined-vicinity:rapportd", outcome: "hold", note: "paired feedback row has artifact" },
  { unix: base - 1, lead: "unpaired-terminal-outcome", outcome: "hold", note: "missing artifact should still warn" },
  { unix: base - 1, lead: "note-path-terminal-outcome", outcome: "hold", note: "audit written to work/leads/note_path/evidence/outcome.md" },
  { unix: base - 1, lead: "retryable-transient-paired-artifact", outcome: "parsed", evidence: "work/leads/retryable-transient-paired-artifact/manifest.json", note: "durable retry-later blocker manifest" },
  { unix: base - 1, lead: "workspace-manifest-terminal", outcome: "rejected", note: "negative audit recorded in manifest" },
  { unix: base - 1, lead: "chain-lane-cluster:kernel-pac-escalation-lane", outcome: "hold", note: "lane preflight wrote sanitized workspace manifest" },
].map((r) => JSON.stringify(r)).join("\n") + "\n");

const moved = recentMovedItems(root, {
  limit: 31,
  queue: [
    {
      kind: "combined-vicinity",
      target: "combined-vicinity:rapportd",
      required_artifact: "shared Gate-0 artifact or exact shared blocker",
      reject_if: "child lead retried alone",
    },
  ],
  escalations: [
    {
      lead: "rapportd-rti-unconditional-accept",
      hardware_gated: true,
      hardware_label: "paired companion",
      hardware_synthesis: "try CoreDevice/Mirroring substitutes first",
      last_attempt_unix: base - 2,
      next: "retry on owned hardware",
    },
  ],
});

assert.equal(moved.limit, 31);
assert.ok(moved.reviewed.length >= 5);
assert.equal(moved.reviewed.some((item) => item.type === "workspace-transfer" && item.key === "mdimporter-rtfd-symlink-file-read-25f84"), false);
assert.ok(moved.groups.some((g) => g.group_key === "combined-vicinity:rapportd" && g.count >= 3));
assert.ok(moved.groups.some((g) => g.group_key === "combined-vicinity:rapportd:rti" && g.count >= 1));
assert.ok(moved.groups.some((g) => g.group_key === "rapportd-rti-unconditional-accept" && g.count >= 2));
assert.ok(moved.symptoms.some((s) => s.code === "infra-verdict-needs-review" && s.group_key === "combined-vicinity:rapportd"));
assert.ok(moved.symptoms.some((s) => s.code === "infra-verdict-needs-review" && s.group_key === "rapportd-rti-unconditional-accept"));
assert.equal(moved.symptoms.some((s) => s.code === "infra-verdict-needs-review" && s.group_key === "retryable-transient-with-artifact"), false);
assert.equal(moved.symptoms.some((s) => s.code === "infra-verdict-needs-review" && s.group_key === "appleworm-log-health:quicklook-managed-host-victim-launch-blocked"), false);
assert.equal(moved.symptoms.some((s) => s.code === "infra-verdict-needs-review" && s.group_key === "retryable-transient-paired-artifact"), false);
assert.equal(moved.symptoms.some((s) => s.code === "infra-verdict-needs-review" && s.group_key === "retryable-transient-corrective-memory"), false);
assert.equal(moved.symptoms.some((s) => s.code === "infra-verdict-needs-review" && s.group_key === "pairing-watchdog-resolved"), false);
assert.equal(moved.symptoms.some((s) => s.code === "infra-verdict-needs-review" && s.group_key === "transient-infra-recovered-by-later-artifact"), false);
assert.equal(moved.symptoms.some((s) => s.code === "terminal-move-without-artifact" && s.group_key === "combined-vicinity:rapportd"), false);
assert.equal(moved.symptoms.some((s) => s.code === "terminal-move-without-artifact" && s.group_key === "verify-vm:macos-26.6-25g72-sipon"), false);
assert.equal(moved.symptoms.some((s) => s.code === "overlap-group-needs-single-steer" && s.group_key === "verify-vm:macos-26.6-25g72-sipon"), false);
assert.ok(moved.reviewed.some((item) => item.key === "overseer-contentguard-strategyglob" && item.artifact === `git:${sourceCommit}`));
assert.equal(moved.symptoms.some((s) => s.code === "terminal-move-without-artifact" && s.group_key === "overseer-contentguard-strategyglob"), false);
assert.ok(moved.symptoms.some((s) => s.code === "terminal-move-without-artifact" && s.group_key === "unpaired-terminal-outcome"));
assert.equal(moved.symptoms.some((s) => s.code === "terminal-move-without-artifact" && s.group_key === "note-path-terminal-outcome"), false);
assert.ok(moved.reviewed.some((item) => item.key === "workspace-manifest-terminal" && item.artifact === "work/leads/workspace-manifest-terminal/manifest.json"));
assert.equal(moved.symptoms.some((s) => s.code === "terminal-move-without-artifact" && s.group_key === "workspace-manifest-terminal"), false);
assert.ok(moved.reviewed.some((item) => item.key === "chain-lane-cluster:kernel-pac-escalation-lane" && item.artifact === "work/leads/chain-lane-cluster_kernel-pac-escalation-lane/manifest.json"));
assert.equal(moved.symptoms.some((s) => s.code === "terminal-move-without-artifact" && s.group_key === "chain-lane-cluster:kernel-pac-escalation-lane"), false);
assert.equal(moved.symptoms.some((s) => s.code === "terminal-hardwall-contract-weak" && s.group_key === "chain-lane-cluster:kernel-pac-escalation-lane"), false);
assert.ok(moved.symptoms.some((s) => s.code === "terminal-move-without-artifact" && s.key === "yield:hardware-synthesis:bluetooth:sharingd"));
assert.equal(moved.symptoms.some((s) => s.code === "suppress-without-artifact" && s.group_key === "suppress-paired-artifact"), false);
assert.equal(moved.symptoms.some((s) => s.code === "infra-verdict-needs-review" && s.group_key === "quicklook-transient-suppress-paired-artifact"), false);
assert.equal(moved.symptoms.some((s) => s.code === "suppress-without-artifact" && s.group_key === "quicklook-transient-suppress-paired-artifact"), false);
assert.equal(moved.symptoms.some((s) => s.code === "terminal-move-without-artifact" && s.group_key === "submission:typed-package"), false);
assert.equal(moved.symptoms.some((s) => s.code === "suppress-without-artifact" && s.group_key === "submission:typed-package"), false);
assert.ok(moved.symptoms.some((s) => s.code === "terminal-move-without-artifact" && s.group_key === "submission:untyped-package"));
assert.ok(moved.symptoms.some((s) => s.code === "suppress-without-artifact" && s.group_key === "submission:untyped-package"));
assert.ok(moved.symptoms.some((s) => s.code === "overlap-group-needs-single-steer" && s.group_key === "combined-vicinity:rapportd"));

const bulkyRecentRoot = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-recent-moved-bulky-"));
fs.mkdirSync(path.join(bulkyRecentRoot, "data", "learning"), { recursive: true });
fs.writeFileSync(path.join(bulkyRecentRoot, "data", "learning", "feedback.jsonl"), [
  {
    unix: base,
    kind: "observation",
    lead: "bulky-invalid-command-regression",
    outcome: "invalid",
    failure_class: "invalid-command",
    next_action: "modify",
    artifact: "NONE",
    input: `clang ${"input-noise ".repeat(500)}`,
    oracle_result: `clang: error: no such file or directory ${"compiler-output ".repeat(500)}`,
    memory_write: `./bin/appleworm-mem observe -lead bulky-invalid-command-regression ${"memory-write ".repeat(300)}`,
  },
].map((r) => JSON.stringify(r)).join("\n") + "\n");
const bulkyMoved = recentMovedItems(bulkyRecentRoot, { limit: 4, queue: [], escalations: [] });
assert.ok(
  bulkyMoved.symptoms.some((s) => s.code === "invalid-command-repair-needed" && s.group_key === "bulky-invalid-command-regression"),
  "recent moved-item compaction must not break invalid-command repair classification",
);
assert.ok(JSON.stringify(bulkyMoved.reviewed[0]).length < 2200, "reviewed moved items must be compacted before metrics JSON export");
assert.ok(JSON.stringify(bulkyMoved.groups[0]).length < 2400, "moved-item groups must not duplicate full latest payloads");
assert.match(bulkyMoved.reviewed[0].oracle_result, /clang: error/, "compacted moved item must retain the failure classifier prefix");

const hardWallContractRoot = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-recent-hardwall-contract-"));
fs.mkdirSync(path.join(hardWallContractRoot, "data", "learning"), { recursive: true });
fs.mkdirSync(path.join(hardWallContractRoot, "work", "leads", "weak-hardwall-retackle", "evidence"), { recursive: true });
fs.mkdirSync(path.join(hardWallContractRoot, "work", "leads", "strong-hardwall-retackle", "evidence"), { recursive: true });
fs.mkdirSync(path.join(hardWallContractRoot, "work", "leads", "target-flag-resteer", "evidence"), { recursive: true });
fs.mkdirSync(path.join(hardWallContractRoot, "work", "leads", "research-intel-pac-manifest-closure", "evidence"), { recursive: true });
fs.mkdirSync(path.join(hardWallContractRoot, "work", "leads", "yield_research-intel-pac-legacy-manifest-closure", "evidence"), { recursive: true });
fs.mkdirSync(path.join(hardWallContractRoot, "work", "leads", "research-intel-pac-weak-manifest-closure", "evidence"), { recursive: true });
fs.writeFileSync(
  path.join(hardWallContractRoot, "work", "leads", "weak-hardwall-retackle", "evidence", "wall.txt"),
  "hard_wall: generic conversion miss with no exact field contract\n",
);
fs.writeFileSync(
  path.join(hardWallContractRoot, "work", "leads", "strong-hardwall-retackle", "evidence", "wall.txt"),
  "FLAG_NOT_CAPTURED=hard_wall: primitive=controlled IOSurface row write; target=commpage-user; failed_step=Target Flag conversion; alternate_shaping=wrapped row and lifetime variants; root_cause=shipping 25F84 validates size before second read\n",
);
fs.writeFileSync(
  path.join(hardWallContractRoot, "work", "leads", "target-flag-resteer", "evidence", "reclassification.txt"),
  "Primitive reclassified as a bounded user-source copy with no observable exfiltration path; continue with a different conversion strategy.\n",
);
fs.writeFileSync(
  path.join(hardWallContractRoot, "work", "leads", "research-intel-pac-manifest-closure", "evidence", "oracle.txt"),
  "Runtime listener rejected the connection for a restricted entitlement.\n",
);
fs.writeFileSync(
  path.join(hardWallContractRoot, "work", "leads", "research-intel-pac-manifest-closure", "manifest.json"),
  JSON.stringify({
    lead_key: "research-intel-pac-manifest-closure",
    status: "closed",
    close_reason: "hard_wall:primitive=NONE_UNBOUND; target=restricted listener; failed_step=connection admission; alternate_shaping=direct helper and stock client; root_cause=platform entitlement gate",
  }),
);
fs.writeFileSync(
  path.join(hardWallContractRoot, "work", "leads", "yield_research-intel-pac-legacy-manifest-closure", "evidence", "oracle.txt"),
  "Runtime listener rejected the connection for a restricted entitlement.\n",
);
fs.writeFileSync(
  path.join(hardWallContractRoot, "work", "leads", "yield_research-intel-pac-legacy-manifest-closure", "manifest.json"),
  JSON.stringify({
    lead_key: "yield_research-intel-pac-legacy-manifest-closure",
    status: "closed",
    close_reason: "hard_wall:ScopedBookmarkAgent confused-deputy with no memory/kernel primitive; flag=not_applicable; failed=connection admission; alternate=direct helper and stock client; root_cause=platform entitlement gate",
  }),
);
fs.writeFileSync(
  path.join(hardWallContractRoot, "work", "leads", "research-intel-pac-weak-manifest-closure", "evidence", "oracle.txt"),
  "Runtime listener rejected the connection for a restricted entitlement.\n",
);
fs.writeFileSync(
  path.join(hardWallContractRoot, "work", "leads", "research-intel-pac-weak-manifest-closure", "manifest.json"),
  JSON.stringify({
    lead_key: "research-intel-pac-weak-manifest-closure",
    status: "closed",
    close_reason: "hard_wall: restricted listener rejected connection",
  }),
);
fs.writeFileSync(path.join(hardWallContractRoot, "data", "learning", "feedback.jsonl"), [
  {
    unix: base - 3,
    kind: "observation",
    lead: "yield:high-reward-retackle:artifactless-terminal:retryable-browser",
    outcome: "wall",
    failure_class: "reachability-wall",
    next_action: "retry-later",
    artifact: "work/leads/weak-hardwall-retackle/evidence/wall.txt",
    oracle_result: "pre-target prerequisite absent; retry after external state changes",
  },
  {
    unix: base - 2,
    kind: "observation",
    lead: "yield:high-reward-retackle:artifactless-terminal:weak-browser",
    outcome: "wall",
    failure_class: "reachability-wall",
    next_action: "suppress",
    artifact: "work/leads/weak-hardwall-retackle/evidence/wall.txt",
    oracle_result: "see weak artifact",
  },
  {
    unix: base - 1,
    kind: "observation",
    lead: "yield:high-reward-retackle:artifactless-terminal:strong-browser",
    outcome: "wall",
    failure_class: "reachability-wall",
    next_action: "suppress",
    artifact: "work/leads/strong-hardwall-retackle/evidence/wall.txt",
    oracle_result: "see complete artifact",
  },
  {
    unix: base,
    kind: "observation",
    lead: "research-intel-kernel-primitive-conversion-target-flag-upgrade",
    outcome: "rejected",
    failure_class: "no-distinct-victim",
    next_action: "modify",
    artifact: "work/leads/target-flag-resteer/evidence/reclassification.txt",
    oracle_result: "current conversion hypothesis rejected; lead remains eligible for a materially different strategy",
  },
  {
    unix: base + 1,
    kind: "observation",
    lead: "research-intel-pac-manifest-closure",
    outcome: "rejected",
    failure_class: "legality-wall",
    next_action: "suppress",
    artifact: "work/leads/research-intel-pac-manifest-closure/evidence/oracle.txt",
    oracle_result: "see runtime oracle",
  },
  {
    unix: base + 2,
    kind: "observation",
    lead: "yield:research-intel-pac-legacy-manifest-closure",
    outcome: "rejected",
    failure_class: "legality-wall",
    next_action: "suppress",
    artifact: "work/leads/yield_research-intel-pac-legacy-manifest-closure/evidence/oracle.txt",
    oracle_result: "see runtime oracle",
  },
  {
    unix: base + 3,
    kind: "observation",
    lead: "research-intel-pac-weak-manifest-closure",
    outcome: "rejected",
    failure_class: "legality-wall",
    next_action: "suppress",
    artifact: "work/leads/research-intel-pac-weak-manifest-closure/evidence/oracle.txt",
    oracle_result: "see runtime oracle",
  },
].map((r) => JSON.stringify(r)).join("\n") + "\n");
const hardWallContractMoved = recentMovedItems(hardWallContractRoot, { limit: 8, queue: [], escalations: [] });
assert.equal(hardWallContractMoved.symptoms.some((s) => s.code === "terminal-hardwall-contract-weak" && s.group_key === "high-reward-retackle:artifactless-terminal:retryable-browser"), false);
assert.ok(hardWallContractMoved.symptoms.some((s) => s.code === "terminal-hardwall-contract-weak" && s.group_key === "high-reward-retackle:artifactless-terminal:weak-browser"));
assert.equal(hardWallContractMoved.symptoms.some((s) => s.code === "terminal-hardwall-contract-weak" && s.group_key === "high-reward-retackle:artifactless-terminal:strong-browser"), false);
assert.equal(hardWallContractMoved.symptoms.some((s) => s.code === "terminal-hardwall-contract-weak" && s.group_key === "research-intel-kernel-primitive-conversion-target-flag-upgrade"), false);
assert.equal(hardWallContractMoved.symptoms.some((s) => s.code === "terminal-hardwall-contract-weak" && s.group_key === "research-intel-pac-manifest-closure"), false);
assert.equal(hardWallContractMoved.symptoms.some((s) => s.code === "terminal-hardwall-contract-weak" && s.group_key === "research-intel-pac-legacy-manifest-closure"), false);
assert.ok(hardWallContractMoved.symptoms.some((s) => s.code === "terminal-hardwall-contract-weak" && s.group_key === "research-intel-pac-weak-manifest-closure"));

const qlManagedLegacyRoot = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-recent-ql-managed-legacy-"));
fs.mkdirSync(path.join(qlManagedLegacyRoot, "data", "learning"), { recursive: true });
fs.writeFileSync(path.join(qlManagedLegacyRoot, "data", "learning", "feedback.jsonl"), [
  {
    unix: base - 1,
    kind: "observation",
    lead: "appleworm-log-health:quicklook-managed-host-victim-launch-blocked",
    outcome: "invalid",
    failure_class: "transient-infra",
    next_action: "modify",
    artifact: "hunt.log",
    oracle_result: "quicklook-managed-host-victim-launch-blocked: APPLEWORM_QUICKLOOK_MANAGED_HOST_BLOCKED recorded by old log-ingest classifier",
  },
].map((r) => JSON.stringify(r)).join("\n") + "\n");
const qlManagedLegacy = recentMovedItems(qlManagedLegacyRoot, { limit: 4, queue: [], escalations: [] });
assert.ok(qlManagedLegacy.reviewed.some((item) => item.key === "appleworm-log-health:quicklook-managed-host-victim-launch-blocked"));
assert.equal(qlManagedLegacy.symptoms.some((s) => s.code === "infra-verdict-needs-review"), false);

const transferRoot = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-recent-transfer-"));
fs.mkdirSync(path.join(transferRoot, "data", "learning"), { recursive: true });
fs.mkdirSync(path.join(transferRoot, "work", "leads", "import-legacy-workspace"), { recursive: true });
const transferReview = recentMovedItems(transferRoot, { limit: 4, queue: [], escalations: [] });
assert.ok(transferReview.symptoms.some((s) => s.code === "transfer-provenance-missing" && s.key === "import-legacy-workspace"));

const manifestTransferRoot = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-recent-transfer-manifest-"));
fs.mkdirSync(path.join(manifestTransferRoot, "data", "learning"), { recursive: true });
fs.mkdirSync(path.join(manifestTransferRoot, "work", "leads", "yield_research-intel-syzkaller-kernel-syscall-grammar-transfer", "evidence"), { recursive: true });
fs.mkdirSync(path.join(manifestTransferRoot, "work", "leads", "research-intel-syzkaller-kernel-syscall-grammar-transfer"), { recursive: true });
fs.writeFileSync(path.join(manifestTransferRoot, "work", "leads", "yield_research-intel-syzkaller-kernel-syscall-grammar-transfer", "manifest.json"), JSON.stringify({
  lead_key: "yield_research-intel-syzkaller-kernel-syscall-grammar-transfer",
  paths: { root: "work/leads/yield_research-intel-syzkaller-kernel-syscall-grammar-transfer" },
  facts: [{ text: "structured transfer provenance" }],
}) + "\n");
fs.writeFileSync(path.join(manifestTransferRoot, "work", "leads", "yield_research-intel-syzkaller-kernel-syscall-grammar-transfer", "evidence", "run.txt"), "target evidence\n");
const manifestTransferReview = recentMovedItems(manifestTransferRoot, { limit: 8, queue: [], escalations: [] });
assert.equal(manifestTransferReview.symptoms.some((s) => s.code === "transfer-provenance-missing" && s.key === "yield_research-intel-syzkaller-kernel-syscall-grammar-transfer"), false);
assert.equal(manifestTransferReview.symptoms.some((s) => s.code === "transfer-provenance-missing" && s.key === "research-intel-syzkaller-kernel-syscall-grammar-transfer"), false);

const limitedRoot = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-recent-moved-limit-"));
fs.mkdirSync(path.join(limitedRoot, "data", "learning"), { recursive: true });
fs.writeFileSync(path.join(limitedRoot, "data", "learning", "feedback.jsonl"), [
  { unix: base - 100, kind: "observation", lead: "yield:combined-vicinity:rapportd", outcome: "hold", artifact: "work/leads/yield_combined-vicinity_rapportd/evidence/older.md" },
  { unix: base - 3, kind: "observation", lead: "filler-a", outcome: "parsed", artifact: "NONE" },
  { unix: base - 2, kind: "observation", lead: "filler-b", outcome: "parsed", artifact: "NONE" },
].map((r) => JSON.stringify(r)).join("\n") + "\n");
fs.writeFileSync(path.join(limitedRoot, "data", "learning", "outcomes.jsonl"), [
  { unix: base - 1, lead: "yield:combined-vicinity:rapportd", outcome: "hold", note: "paired artifact outside reviewed limit" },
  { unix: base, lead: "unpaired-terminal-outcome", outcome: "hold", note: "missing artifact should still warn" },
].map((r) => JSON.stringify(r)).join("\n") + "\n");
const limited = recentMovedItems(limitedRoot, { limit: 2, queue: [], escalations: [] });
assert.equal(limited.reviewed.length, 2);
assert.equal(
  limited.symptoms.some((s) => s.code === "terminal-move-without-artifact" && s.group_key === "combined-vicinity:rapportd"),
  false,
);
assert.ok(limited.symptoms.some((s) => s.code === "terminal-move-without-artifact" && s.group_key === "unpaired-terminal-outcome"));

const exactSupportRoot = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-recent-moved-exact-support-"));
fs.mkdirSync(path.join(exactSupportRoot, "data", "learning"), { recursive: true });
fs.writeFileSync(path.join(exactSupportRoot, "data", "learning", "feedback.jsonl"), [
  {
    unix: base,
    kind: "observation",
    lead: "audioaccessoryd-bluetoothservices-ungated-appsandbox",
    outcome: "wall",
    failure_class: "reachability-wall",
    next_action: "retry-later",
    artifact: "NONE",
    oracle_result: "hard wall after synthesis audit",
  },
].map((r) => JSON.stringify(r)).join("\n") + "\n");
fs.writeFileSync(path.join(exactSupportRoot, "data", "learning", "outcomes.jsonl"), [
  {
    unix: base - 4 * 3600,
    lead: "audioaccessoryd-bluetoothservices-ungated-appsandbox",
    outcome: "hold",
    evidence: "work/leads/yield_hardware-synthesis_bluetooth/evidence/bluetooth_virtual_hci_replay_audit_cycle24_20260715.md",
    note: "hardware synthesis audit artifact supports later exact lead wall",
  },
].map((r) => JSON.stringify(r)).join("\n") + "\n");
const exactSupport = recentMovedItems(exactSupportRoot, { limit: 1, queue: [], escalations: [] });
assert.equal(exactSupport.reviewed.length, 1);
assert.equal(
  exactSupport.symptoms.some((s) => s.code === "terminal-move-without-artifact" && s.group_key === "audioaccessoryd-bluetoothservices-ungated-appsandbox"),
  false,
);

const staleExactSupportRoot = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-recent-moved-stale-exact-support-"));
fs.mkdirSync(path.join(staleExactSupportRoot, "data", "learning"), { recursive: true });
fs.writeFileSync(path.join(staleExactSupportRoot, "data", "learning", "feedback.jsonl"), [
  {
    unix: base,
    kind: "observation",
    lead: "audioaccessoryd-bluetoothservices-ungated-appsandbox",
    outcome: "wall",
    failure_class: "reachability-wall",
    next_action: "retry-later",
    artifact: "NONE",
    oracle_result: "hard wall after stale audit",
  },
].map((r) => JSON.stringify(r)).join("\n") + "\n");
fs.writeFileSync(path.join(staleExactSupportRoot, "data", "learning", "outcomes.jsonl"), [
  {
    unix: base - 25 * 3600,
    lead: "audioaccessoryd-bluetoothservices-ungated-appsandbox",
    outcome: "hold",
    evidence: "work/leads/yield_hardware-synthesis_bluetooth/evidence/stale_audit.md",
    note: "too old to support a new terminal move",
  },
].map((r) => JSON.stringify(r)).join("\n") + "\n");
const staleExactSupport = recentMovedItems(staleExactSupportRoot, { limit: 1, queue: [], escalations: [] });
assert.ok(
  staleExactSupport.symptoms.some((s) => s.code === "terminal-move-without-artifact" && s.group_key === "audioaccessoryd-bluetoothservices-ungated-appsandbox"),
);

const revokeRoot = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-recent-moved-revoke-"));
fs.mkdirSync(path.join(revokeRoot, "data", "learning"), { recursive: true });
fs.writeFileSync(path.join(revokeRoot, "data", "learning", "feedback.jsonl"), [
  { unix: base - 2, kind: "observation", lead: "open-transient-revoke", outcome: "invalid", failure_class: "transient-infra", next_action: "revoke", artifact: "work/leads/open-transient-revoke/evidence.txt" },
  { unix: base - 1, kind: "observation", lead: "closed-transient-revoke", outcome: "invalid", failure_class: "transient-infra", next_action: "revoke", artifact: "work/leads/closed-transient-revoke/evidence.txt" },
].map((r) => JSON.stringify(r)).join("\n") + "\n");
const revokeReview = recentMovedItems(revokeRoot, {
  limit: 4,
  queue: [],
  escalations: [{ lead_key: "open-transient-revoke", status: "open" }],
});
assert.equal(revokeReview.symptoms.some((s) => s.code === "infra-verdict-needs-review" && s.key === "open-transient-revoke"), false);
assert.ok(revokeReview.symptoms.some((s) => s.code === "infra-verdict-needs-review" && s.key === "closed-transient-revoke"));

const modifyResteerRoot = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-recent-moved-modify-"));
fs.mkdirSync(path.join(modifyResteerRoot, "data", "learning"), { recursive: true });
fs.writeFileSync(path.join(modifyResteerRoot, "data", "learning", "feedback.jsonl"), [
  { unix: base - 2, kind: "observation", lead: "open-transient-modify", outcome: "invalid", failure_class: "transient-infra", next_action: "modify", artifact: "NONE", oracle_result: "LaunchServices exited before app main; re-steer producer wrapper" },
  { unix: base - 1, kind: "observation", lead: "closed-transient-modify", outcome: "invalid", failure_class: "transient-infra", next_action: "modify", artifact: "NONE", oracle_result: "LaunchServices exited before app main; no open retry route" },
].map((r) => JSON.stringify(r)).join("\n") + "\n");
const modifyResteerReview = recentMovedItems(modifyResteerRoot, {
  limit: 4,
  queue: [],
  escalations: [{ lead_key: "open-transient-modify", status: "open" }],
});
assert.equal(modifyResteerReview.symptoms.some((s) => s.code === "infra-verdict-needs-review" && s.key === "open-transient-modify"), false);
assert.ok(modifyResteerReview.symptoms.some((s) => s.code === "infra-verdict-needs-review" && s.key === "closed-transient-modify"));

const alerts = pipelineAlerts({
  variants: { statuses: {}, macos_coverage: {}, evidence: {}, needs_diff_actionability: {}, needs_diff_leads: [], diffed_leads: [], running: [] },
  queue_metrics: { by_kind: {}, package_blocker_reasons: {} },
  queue_consistency: {},
  queue_service: { cycles_observed: 0, by_kind: {} },
  capability_gates: { blocked: [] },
  submissions: { package_blockers: [], hardware_gated: [] },
  escalations: [],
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
  recent_moved_items: moved,
});
assert.ok(alerts.some((a) => a.includes("recent moved-item review infra-verdict-needs-review: combined-vicinity:rapportd")));

const invalidCommandRoot = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-recent-invalid-command-"));
fs.mkdirSync(path.join(invalidCommandRoot, "data", "learning"), { recursive: true });
fs.writeFileSync(path.join(invalidCommandRoot, "data", "learning", "feedback.jsonl"), [
  {
    unix: base - 1,
    kind: "observation",
    lead: "race-toctou-coremidi-sendpacketlist-25f84",
    outcome: "invalid",
    failure_class: "invalid-command",
    next_action: "modify",
    artifact: "NONE",
    oracle_result: "clang rejected MIDIDestinationCreateWithProtocol: current SDK block API expects 5 arguments, harness supplied legacy callback shape; no target run",
  },
].map((r) => JSON.stringify(r)).join("\n") + "\n");
const invalidCommandMoved = recentMovedItems(invalidCommandRoot, { limit: 4, queue: [], escalations: [] });
assert.ok(invalidCommandMoved.symptoms.some((s) => s.code === "invalid-command-repair-needed" && s.group_key === "race-toctou-coremidi-sendpacketlist-25f84"));
assert.equal(invalidCommandMoved.symptoms.some((s) => s.code === "terminal-move-without-artifact"), false);

const invalidCommandHoldRoot = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-recent-invalid-command-hold-"));
fs.mkdirSync(path.join(invalidCommandHoldRoot, "data", "learning"), { recursive: true });
fs.writeFileSync(path.join(invalidCommandHoldRoot, "data", "learning", "feedback.jsonl"), [
  {
    unix: base - 1,
    kind: "observation",
    lead: "blocker-unlock:method-rotation:observer-denied",
    outcome: "hold",
    failure_class: "invalid-command",
    next_action: "modify",
    artifact: "NONE",
    oracle_result: "verify-gate denied mandatory observer before target; target trigger sent=0",
  },
].map((r) => JSON.stringify(r)).join("\n") + "\n");
const invalidCommandHoldMoved = recentMovedItems(invalidCommandHoldRoot, { limit: 4, queue: [], escalations: [] });
assert.ok(invalidCommandHoldMoved.symptoms.some((s) => s.code === "invalid-command-repair-needed"));
assert.equal(invalidCommandHoldMoved.symptoms.some((s) => s.code === "terminal-move-without-artifact"), false);

const legacyExternalBlockerRoot = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-recent-legacy-external-blocker-"));
fs.mkdirSync(path.join(legacyExternalBlockerRoot, "data", "learning"), { recursive: true });
fs.writeFileSync(path.join(legacyExternalBlockerRoot, "data", "learning", "feedback.jsonl"), [
  {
    unix: base - 1,
    kind: "observation",
    lead: "research-intel-siri-spotlight-lockstate-context-confusion",
    outcome: "invalid",
    failure_class: "invalid-command",
    failure_subtype: "session-absent",
    next_action: "modify",
    artifact: "work/leads/siri/evidence/session-preflight.txt",
    oracle_result: "locked Aqua session; /bin/ps exact-basename observer denied EPERM before target",
  },
].map((r) => JSON.stringify(r)).join("\n") + "\n");
const legacyExternalBlockerMoved = recentMovedItems(legacyExternalBlockerRoot, { limit: 4, queue: [], escalations: [] });
assert.equal(
  legacyExternalBlockerMoved.symptoms.some((s) => s.code === "invalid-command-repair-needed"),
  false,
  "typed external blocker must not be routed as an internal harness repair",
);

const hostPolicyExternalBlockerRoot = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-recent-host-policy-external-blocker-"));
fs.mkdirSync(path.join(hostPolicyExternalBlockerRoot, "data", "learning"), { recursive: true });
fs.writeFileSync(path.join(hostPolicyExternalBlockerRoot, "data", "learning", "feedback.jsonl"), [
  {
    unix: base - 1,
    kind: "observation",
    lead: "quicklook-security-qlgenerator-oob-read-conversion",
    outcome: "invalid",
    failure_class: "invalid-command",
    failure_subtype: "host-policy",
    next_action: "modify",
    artifact: "work/leads/quicklook/evidence/host-policy-preflight.txt",
    oracle_result: "managed host policy denied the GUI lane before target trigger",
  },
].map((r) => JSON.stringify(r)).join("\n") + "\n");
const hostPolicyExternalBlockerMoved = recentMovedItems(hostPolicyExternalBlockerRoot, { limit: 4, queue: [], escalations: [] });
assert.equal(
  hostPolicyExternalBlockerMoved.symptoms.some((s) => s.code === "invalid-command-repair-needed"),
  false,
  "typed host-policy blocker must not be routed as an internal harness repair",
);

const packageAliasRepairRoot = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-recent-package-alias-repair-"));
fs.mkdirSync(path.join(packageAliasRepairRoot, "data", "learning"), { recursive: true });
fs.mkdirSync(path.join(packageAliasRepairRoot, "submissions", "1786027429-variant-triage-cve-variant-diff"), { recursive: true });
fs.writeFileSync(path.join(packageAliasRepairRoot, "data", "learning", "feedback.jsonl"), [
  {
    unix: base - 2,
    kind: "observation",
    lead: "1786027429-variant-triage-cve-variant-diff",
    outcome: "invalid",
    failure_class: "transient-infra",
    failure_subtype: "gui-session",
    next_action: "retry-later",
    artifact: "work/leads/yield_submissions_1786027429-variant-triage-cve-variant-diff/evidence/locked-aqua.txt",
    oracle_result: "managed host exited before user code because the GUI API was unavailable; target trigger sent=0",
  },
  {
    unix: base - 1,
    kind: "observation",
    lead: "yield:submissions/1786027429-variant-triage-cve-variant-diff",
    outcome: "hold",
    failure_class: "transient-infra",
    failure_subtype: "gui-session",
    next_action: "retry-later",
    artifact: "work/leads/yield_submissions_1786027429-variant-triage-cve-variant-diff/evidence/locked-aqua-corrected.txt",
    oracle_result: "exact WindowServer observer present; console is locked; target trigger sent=0",
  },
].map((r) => JSON.stringify(r)).join("\n") + "\n");
const packageAliasRepairMoved = recentMovedItems(packageAliasRepairRoot, { limit: 4, queue: [], escalations: [] });
assert.equal(
  packageAliasRepairMoved.symptoms.some((s) => s.code === "invalid-command-repair-needed"),
  false,
  "bare package lead and yield:submissions alias must share lifecycle so a newer typed HOLD supersedes the stale invalid row",
);
assert.ok(packageAliasRepairMoved.groups.some((g) => g.group_key === "submission:1786027429-variant-triage-cve-variant-diff"));

const retryableStaleEvidenceRoot = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-recent-retryable-stale-evidence-"));
fs.mkdirSync(path.join(retryableStaleEvidenceRoot, "data", "learning"), { recursive: true });
fs.writeFileSync(path.join(retryableStaleEvidenceRoot, "data", "learning", "feedback.jsonl"), [
  {
    unix: base - 1,
    kind: "observation",
    lead: "capability-opportunity:recurring-feedback-error:stale-provenance",
    outcome: "hold",
    failure_class: "stale-evidence",
    next_action: "retry-later",
    artifact: "NONE",
    oracle_result: "action provenance rejected: artifact_sha256 did not match the named evidence bytes; reissue with measured hash",
  },
].map((r) => JSON.stringify(r)).join("\n") + "\n");
const retryableStaleEvidenceMoved = recentMovedItems(retryableStaleEvidenceRoot, { limit: 4, queue: [], escalations: [] });
assert.ok(retryableStaleEvidenceMoved.reviewed.some((item) => item.group_key === "capability-opportunity:recurring-feedback-error:stale-provenance"));
assert.equal(retryableStaleEvidenceMoved.symptoms.some((s) => s.code === "terminal-move-without-artifact"), false);

const highRewardAdmissionRepairRoot = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-recent-highreward-admission-repair-"));
fs.mkdirSync(path.join(highRewardAdmissionRepairRoot, "data", "learning"), { recursive: true });
fs.writeFileSync(path.join(highRewardAdmissionRepairRoot, "data", "learning", "feedback.jsonl"), [
  {
    unix: base - 2,
    kind: "observation",
    lead: "high-reward-recovery:owned-peer-session-admission",
    outcome: "invalid",
    failure_class: "invalid-command",
    next_action: "modify",
    artifact: "NONE",
    oracle_result: "prescribed compound shell stopped after feedback action; inventory artifact absent no target trigger sent",
  },
  {
    unix: base - 1,
    kind: "observation",
    lead: "high-reward-recovery-owned-peer-session-admission",
    outcome: "wall",
    failure_class: "transient-infra",
    failure_subtype: "session-absent",
    next_action: "retry-later",
    artifact: "work/leads/high-reward-recovery-owned-peer-session-admission/evidence/high-reward-admission-rg.txt",
    oracle_result: "bounded exact-field query completed zero peer-session-admission=1 typed records; target trigger withheld",
  },
].map((r) => JSON.stringify(r)).join("\n") + "\n");
const highRewardAdmissionRepairMoved = recentMovedItems(highRewardAdmissionRepairRoot, { limit: 4, queue: [], escalations: [] });
assert.equal(highRewardAdmissionRepairMoved.symptoms.some((s) => s.code === "invalid-command-repair-needed"), false);
assert.ok(highRewardAdmissionRepairMoved.groups.some((g) => g.group_key === "high-reward-recovery:owned-peer-session-admission"));

const pendingInvalidCommandRepairRoot = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-recent-invalid-command-action-pending-"));
fs.mkdirSync(path.join(pendingInvalidCommandRepairRoot, "data", "learning"), { recursive: true });
fs.writeFileSync(path.join(pendingInvalidCommandRepairRoot, "data", "learning", "feedback.jsonl"), [
  {
    unix: base - 2,
    kind: "observation",
    lead: "race-toctou-cvmserv-shmem-elementcreate",
    outcome: "invalid",
    failure_class: "invalid-command",
    next_action: "modify",
    artifact: "NONE",
    oracle_result: "clang link failed before target: ld: library 'xpc' not found; XPC symbols are provided by libSystem slots",
  },
  {
    unix: base - 1,
    kind: "action",
    lead: "race-toctou-cvmserv-shmem-elementcreate",
    action_type: "verify",
    oracle: "verify-gate corrected libSystem-linked handshake harness",
    expected_artifact: "observer armed marker or concrete target blocker",
  },
].map((r) => JSON.stringify(r)).join("\n") + "\n");
const pendingInvalidCommandRepairMoved = recentMovedItems(pendingInvalidCommandRepairRoot, { limit: 4, queue: [], escalations: [] });
assert.equal(pendingInvalidCommandRepairMoved.symptoms.some((s) => s.code === "invalid-command-repair-needed"), false);

const sameSecondInvalidCommandRepairRoot = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-recent-invalid-command-action-same-second-"));
fs.mkdirSync(path.join(sameSecondInvalidCommandRepairRoot, "data", "learning"), { recursive: true });
fs.writeFileSync(path.join(sameSecondInvalidCommandRepairRoot, "data", "learning", "feedback.jsonl"), [
  {
    unix: base - 1,
    kind: "observation",
    lead: "apple-cve-cve-2026-64728-macos-26-6-webkit",
    outcome: "invalid",
    failure_class: "invalid-command",
    next_action: "modify",
    artifact: "NONE",
    oracle_result: "action provenance misstated source_rev/build; no target run",
  },
  {
    unix: base - 1,
    kind: "action",
    lead: "apple-cve-cve-2026-64728-macos-26-6-webkit",
    action_type: "diff",
    oracle: "corrected exact source_rev and target_build provenance preflight",
    expected_artifact: "mapped function or typed blocker",
  },
].map((r) => JSON.stringify(r)).join("\n") + "\n");
const sameSecondInvalidCommandRepairMoved = recentMovedItems(sameSecondInvalidCommandRepairRoot, { limit: 4, queue: [], escalations: [] });
assert.equal(
  sameSecondInvalidCommandRepairMoved.symptoms.some((s) => s.code === "invalid-command-repair-needed"),
  false,
  "a corrected action appended later in the same second must clear repair pressure",
);

const sameSecondActionBeforeFailureRoot = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-recent-invalid-command-action-before-failure-"));
fs.mkdirSync(path.join(sameSecondActionBeforeFailureRoot, "data", "learning"), { recursive: true });
fs.writeFileSync(path.join(sameSecondActionBeforeFailureRoot, "data", "learning", "feedback.jsonl"), [
  {
    unix: base - 1,
    kind: "action",
    lead: "race-toctou-cvmserv-shmem-elementcreate",
    action_type: "verify",
    oracle: "original harness compile",
  },
  {
    unix: base - 1,
    kind: "observation",
    lead: "race-toctou-cvmserv-shmem-elementcreate",
    outcome: "invalid",
    failure_class: "invalid-command",
    next_action: "modify",
    artifact: "NONE",
    oracle_result: "original harness compile failed before target",
  },
].map((r) => JSON.stringify(r)).join("\n") + "\n");
const sameSecondActionBeforeFailureMoved = recentMovedItems(sameSecondActionBeforeFailureRoot, { limit: 4, queue: [], escalations: [] });
assert.ok(
  sameSecondActionBeforeFailureMoved.symptoms.some((s) => s.code === "invalid-command-repair-needed"),
  "an action appended before a same-second failure must not count as its repair",
);

const staleInvalidCommandRepairRoot = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-recent-invalid-command-action-stale-"));
fs.mkdirSync(path.join(staleInvalidCommandRepairRoot, "data", "learning"), { recursive: true });
fs.writeFileSync(path.join(staleInvalidCommandRepairRoot, "data", "learning", "feedback.jsonl"), [
  {
    unix: base - 3600,
    kind: "observation",
    lead: "race-toctou-cvmserv-shmem-elementcreate",
    outcome: "invalid",
    failure_class: "invalid-command",
    next_action: "modify",
    artifact: "NONE",
    oracle_result: "clang link failed before target: ld: library 'xpc' not found; XPC symbols are provided by libSystem slots",
  },
  {
    unix: base - 800,
    kind: "action",
    lead: "race-toctou-cvmserv-shmem-elementcreate",
    action_type: "verify",
    oracle: "verify-gate corrected libSystem-linked handshake harness",
  },
].map((r) => JSON.stringify(r)).join("\n") + "\n");
const staleInvalidCommandRepairMoved = recentMovedItems(staleInvalidCommandRepairRoot, { limit: 4, queue: [], escalations: [] });
assert.ok(staleInvalidCommandRepairMoved.symptoms.some((s) => s.code === "invalid-command-repair-needed"));

const runnableInvalidCommandRoot = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-recent-runnable-invalid-command-"));
fs.mkdirSync(path.join(runnableInvalidCommandRoot, "data", "learning"), { recursive: true });
fs.writeFileSync(path.join(runnableInvalidCommandRoot, "data", "learning", "feedback.jsonl"), [
  {
    unix: base - 1,
    kind: "observation",
    lead: "race-toctou-cvmserv-shmem-elementcreate",
    outcome: "runnable",
    failure_class: "invalid-command",
    next_action: "modify",
    artifact: "work/leads/race-toctou-cvmserv-shmem-elementcreate/runs/current/tmp/compiler_shmem.log",
    oracle_result: "CVMCompiler pid=34656 activated and harness returned 540x4, but LLDB armed after the first build dispatch; zero xpc_shmem_map/create hits",
  },
].map((r) => JSON.stringify(r)).join("\n") + "\n");
const runnableInvalidCommandMoved = recentMovedItems(runnableInvalidCommandRoot, { limit: 4, queue: [], escalations: [] });
assert.equal(runnableInvalidCommandMoved.symptoms.some((s) => s.code === "invalid-command-repair-needed"), false);

const duplicateInvalidCommandRoot = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-recent-invalid-command-overlap-"));
fs.mkdirSync(path.join(duplicateInvalidCommandRoot, "data", "learning"), { recursive: true });
fs.writeFileSync(path.join(duplicateInvalidCommandRoot, "data", "learning", "feedback.jsonl"), [
  {
    unix: base - 2,
    kind: "observation",
    lead: "app-sandbox-iohidresourcedeviceuserclient-externalmethod",
    outcome: "invalid",
    failure_class: "invalid-command",
    next_action: "modify",
    artifact: "NONE",
    oracle_result: "verify-vm rejected -boot 150s before clone: flag requires integer seconds",
  },
  {
    unix: base - 1,
    kind: "observation",
    lead: "app-sandbox-iohidresourcedeviceuserclient-externalmethod",
    outcome: "invalid",
    failure_class: "invalid-command",
    next_action: "modify",
    artifact: "NONE",
    oracle_result: "25F84 SIP-off guest booted; build failed before PoC: plutil Key path not found dotted entitlement key",
  },
].map((r) => JSON.stringify(r)).join("\n") + "\n");
const duplicateInvalidCommandMoved = recentMovedItems(duplicateInvalidCommandRoot, { limit: 4, queue: [], escalations: [] });
assert.ok(duplicateInvalidCommandMoved.symptoms.some((s) => s.code === "invalid-command-repair-needed"));
assert.equal(duplicateInvalidCommandMoved.symptoms.some((s) => s.code === "overlap-group-needs-single-steer"), false);

const concreteBlockerInvalidCommandRoot = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-recent-invalid-command-concrete-blocker-"));
fs.mkdirSync(path.join(concreteBlockerInvalidCommandRoot, "data", "learning"), { recursive: true });
fs.writeFileSync(path.join(concreteBlockerInvalidCommandRoot, "data", "learning", "feedback.jsonl"), [
  {
    unix: base - 3,
    kind: "observation",
    lead: "yield:shared-memory-xpc-shmem-double-fetch:allowlist-ungated-shmem-scan",
    outcome: "invalid",
    failure_class: "invalid-command",
    next_action: "modify",
    artifact: "NONE",
    oracle_result: "clang link failed: CGDataProviderCopyData/CGImageGetDataProvider/CGImageRelease undefined because CoreGraphics was omitted",
  },
  {
    unix: base - 2,
    kind: "observation",
    lead: "yield:shared-memory-xpc-shmem-double-fetch:allowlist-ungated-shmem-scan",
    outcome: "parsed",
    failure_class: "no-distinct-victim",
    next_action: "modify",
    artifact: "NONE",
    oracle_result: "corrected CoreGraphics link; valid BMP decoded but ImageIOXPCService stayed absent, so target ran and the blocker is no longer a build command",
  },
].map((r) => JSON.stringify(r)).join("\n") + "\n");
const concreteBlockerInvalidCommandMoved = recentMovedItems(concreteBlockerInvalidCommandRoot, { limit: 4, queue: [], escalations: [] });
assert.equal(concreteBlockerInvalidCommandMoved.symptoms.some((s) => s.code === "invalid-command-repair-needed"), false);

const pairedOutcomeNoteRoot = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-recent-paired-outcome-note-"));
fs.mkdirSync(path.join(pairedOutcomeNoteRoot, "data", "learning"), { recursive: true });
fs.writeFileSync(path.join(pairedOutcomeNoteRoot, "data", "learning", "feedback.jsonl"), [
  {
    unix: base - 2,
    kind: "observation",
    lead: "App-Sandbox -> IOHIDResourceDeviceUserClient externalMethod (base-sandbox-reachable):iokit-userclient-externalmethod-audit",
    outcome: "rejected",
    failure_class: "reachability-wall",
    next_action: "retry-later",
    artifact: "NONE",
    oracle_result: "25F84 SIP-disabled guest still SIGKILLed entitled hid_open before main; no descriptor reached kernel",
  },
].map((r) => JSON.stringify(r)).join("\n") + "\n");
fs.writeFileSync(path.join(pairedOutcomeNoteRoot, "data", "learning", "outcomes.jsonl"), [
  {
    unix: base - 1,
    lead: "App-Sandbox -> IOHIDResourceDeviceUserClient externalMethod (base-sandbox-reachable):iokit-userclient-externalmethod-audit",
    surface: "iokit:IOHIDResourceDeviceUserClient",
    strategy: "amfi-off-vm-entitled-createDevice",
    outcome: "parsed",
    note: "blocked before createDevice: guest is SIP-off but still AMFI-on; entitlement embedded exec killed rc=137 before main; no kernel parser execution",
  },
].map((r) => JSON.stringify(r)).join("\n") + "\n");
const pairedOutcomeNoteMoved = recentMovedItems(pairedOutcomeNoteRoot, { limit: 4, queue: [], escalations: [] });
assert.equal(pairedOutcomeNoteMoved.symptoms.some((s) => s.code === "terminal-move-without-artifact"), false);
assert.equal(pairedOutcomeNoteMoved.symptoms.some((s) => s.code === "overlap-group-needs-single-steer"), false);

const pairedRetryableInfraHoldRoot = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-recent-paired-retryable-infra-hold-"));
fs.mkdirSync(path.join(pairedRetryableInfraHoldRoot, "data", "learning"), { recursive: true });
fs.writeFileSync(path.join(pairedRetryableInfraHoldRoot, "data", "learning", "feedback.jsonl"), [
  {
    unix: base - 2,
    kind: "observation",
    lead: "agentic-login-items-inventory-auth0",
    outcome: "hold",
    failure_class: "transient-infra",
    failure_subtype: "producer-absent",
    next_action: "retry-later",
    artifact: "NONE",
    oracle_result: "registered actions exist but no saved stock workflow contains either action",
  },
].map((r) => JSON.stringify(r)).join("\n") + "\n");
fs.writeFileSync(path.join(pairedRetryableInfraHoldRoot, "data", "learning", "outcomes.jsonl"), [
  {
    unix: base - 2,
    lead: "agentic-login-items-inventory-auth0",
    surface: "LoginItemsIntentsExtension / BackgroundTaskManagement",
    strategy: "appintent-auth0-denied-baseline",
    outcome: "hold",
    note: "PRE_TARGET transient-infra/producer-absent; retry after materializing one stock saved workflow",
  },
].map((r) => JSON.stringify(r)).join("\n") + "\n");
const pairedRetryableInfraHoldMoved = recentMovedItems(pairedRetryableInfraHoldRoot, { limit: 4, queue: [], escalations: [] });
assert.equal(pairedRetryableInfraHoldMoved.symptoms.some((s) => s.code === "terminal-move-without-artifact"), false);
assert.equal(pairedRetryableInfraHoldMoved.symptoms.some((s) => s.code === "overlap-group-needs-single-steer"), false);

const watchdogReconcileRoot = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-recent-watchdog-reconcile-"));
fs.mkdirSync(path.join(watchdogReconcileRoot, "data", "learning"), { recursive: true });
fs.writeFileSync(path.join(watchdogReconcileRoot, "data", "learning", "feedback.jsonl"), [
  {
    unix: base - 1,
    kind: "observation",
    lead: "combined-vicinity:quicklook:fda-file-read",
    outcome: "invalid",
    failure_class: "transient-infra",
    next_action: "retry-later",
    artifact: "NONE",
    oracle_result: "doctor feedback watchdog: action crossed pairing-debt grace without matching observation after 30m14s; original oracle=./bin/appleworm-mem verify-gate -- read-only host/build/Tart state",
    memory_write: "feedback stale-action reconciled; no vulnerability outcome changed",
  },
].map((r) => JSON.stringify(r)).join("\n") + "\n");
const watchdogReconcileMoved = recentMovedItems(watchdogReconcileRoot, { limit: 4, queue: [], escalations: [] });
assert.equal(watchdogReconcileMoved.symptoms.some((s) => s.code === "invalid-command-repair-needed"), false);
const recoveredInvalidCommandRoot = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-recent-invalid-command-recovered-"));
fs.mkdirSync(path.join(recoveredInvalidCommandRoot, "data", "learning"), { recursive: true });
fs.writeFileSync(path.join(recoveredInvalidCommandRoot, "data", "learning", "feedback.jsonl"), [
{
unix: base - 4,
kind: "observation",
lead: "spotlight-ps-mdimporter-eps-boundingbox-token-length-25f84",
outcome: "invalid",
failure_class: "invalid-command",
next_action: "modify",
artifact: "NONE",
oracle_result: "mdimport rejected -d4: debug value must be integer 1..3; both inputs still identify as DSC EPS",
},
{
unix: base - 3,
kind: "observation",
lead: "spotlight-ps-mdimporter-eps-boundingbox-token-length-25f84",
outcome: "runnable",
failure_class: "none",
next_action: "extend",
artifact: "work/leads/spotlight-ps-mdimporter-eps-boundingbox-token-length-25f84/evidence/mdimport-debug-level-repair.txt",
oracle_result: "replacing only debug level with -d3 imported both DSC EPS inputs via PS.mdimporter rc=0 and returned 33 attributes",
},
{
unix: base - 2,
kind: "observation",
lead: "stale-stage:archive-service-consumer-conversion-protocol-probe",
outcome: "invalid",
failure_class: "invalid-command",
next_action: "modify",
artifact: "NONE",
oracle_result: "ditto -t is invalid; target did not run",
},
{
unix: base - 1,
kind: "observation",
lead: "stale-stage:archive-service-consumer-conversion-protocol-probe",
outcome: "rejected",
failure_class: "reachability-wall",
next_action: "retry-later",
artifact: "work/leads/stale-stage_archive-service-consumer-conversion-protocol-probe/evidence/nsworkspace_archive_consumer_oracle.txt",
oracle_result: "Archive Utility rejected as corrupt before document delivery; non-tool blocker recorded",
},
].map((r) => JSON.stringify(r)).join("\n") + "\n");
const recoveredInvalidCommandMoved = recentMovedItems(recoveredInvalidCommandRoot, { limit: 6, queue: [], escalations: [] });
assert.equal(recoveredInvalidCommandMoved.symptoms.some((s) => s.code === "invalid-command-repair-needed"), false);
assert.equal(recoveredInvalidCommandMoved.symptoms.some((s) => s.code === "overlap-group-needs-single-steer"), false);

const capabilityRepairRecoveryRoot = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-recent-capability-repair-recovered-"));
fs.mkdirSync(path.join(capabilityRepairRecoveryRoot, "data", "learning"), { recursive: true });
fs.writeFileSync(path.join(capabilityRepairRecoveryRoot, "data", "learning", "feedback.jsonl"), [
  {
    unix: base - 4,
    kind: "observation",
    lead: "high-reward-recovery:build-or-mediator-admission",
    outcome: "invalid",
    failure_class: "invalid-command",
    next_action: "modify",
    artifact: "work/leads/high-reward-recovery_admission-delta-required/evidence/broad-find-timeout.txt",
    oracle_result: "broad find-based mediator inventory timed out before typed count completed",
  },
  {
    unix: base - 3,
    kind: "observation",
    lead: "capability-opportunity:harness-invalid-command-repair:highrewardrecoverybuildormediatoradmission",
    outcome: "runnable",
    failure_class: "none",
    next_action: "reorder",
    artifact: "work/leads/capability-opportunity_harness-invalid-command-repair_highrewardrecoverybuildormediatoradmission/evidence/bounded-rg-repair.txt",
    oracle_result: "bounded rg inventory completed with BASELINE_COMPLETE=1 and named_new_mediator_real_count=0",
  },
  {
    unix: base - 2,
    kind: "observation",
    lead: "high-reward-recovery:build-or-mediator-admission-v2",
    outcome: "invalid",
    failure_class: "invalid-command",
    next_action: "modify",
    artifact: "NONE",
    oracle_result: "separate v2 inventory command still times out",
  },
].map((r) => JSON.stringify(r)).join("\n") + "\n");
const capabilityRepairRecoveryMoved = recentMovedItems(capabilityRepairRecoveryRoot, { limit: 8, queue: [], escalations: [] });
assert.equal(
  capabilityRepairRecoveryMoved.symptoms.some((s) => s.code === "invalid-command-repair-needed" && s.group_key === "high-reward-recovery:build-or-mediator-admission"),
  false,
  "a newer successful structured repair lead must retire its exact parent invalid-command alert",
);
assert.equal(
  capabilityRepairRecoveryMoved.symptoms.some((s) => s.code === "invalid-command-repair-needed" && s.group_key === "high-reward-recovery:build-or-mediator-admission-v2"),
  true,
  "a compact near-match must not retire an unrelated invalid-command alert",
);

const verifierChildRecoveryRoot = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-recent-verifier-child-recovery-"));
fs.mkdirSync(path.join(verifierChildRecoveryRoot, "data", "learning"), { recursive: true });
fs.writeFileSync(path.join(verifierChildRecoveryRoot, "data", "learning", "feedback.jsonl"), [
  {
    unix: base - 2,
    kind: "observation",
    lead: "crashwatch-usdcat",
    outcome: "invalid",
    failure_class: "invalid-command",
    next_action: "modify",
    artifact: "NONE",
    oracle_result: "SIP-on 25F84 exact seed hash/type passed; execution stopped at qlmanage before QL_WINDOW_COMPLETE, no fresh IPS/crash signal",
  },
  {
    unix: base - 1,
    kind: "observation",
    lead: "verify-vm:macos-26.5.2-25f84-sipon",
    outcome: "completed_no_crash",
    failure_class: "none",
    next_action: "continue mutation",
    artifact: "NONE",
    input: "work/leads/crashwatch-usdcat/runs/cycle-3/tmp/qlthumbnail_api_guest.zip",
    target: "/bin/zsh /tmp/appleworm-usdc-api/run_qlthumbnail_api_guest.sh",
    oracle_result: "verify-vm status=completed_no_crash vm=appleworm-vm-4312 evidence=<nil> SIP enabled control base=macos-26.5.2-25f84-sipon csrutil=enabled",
  },
].map((r) => JSON.stringify(r)).join("\n") + "\n");
const verifierChildRecoveryMoved = recentMovedItems(verifierChildRecoveryRoot, { limit: 6, queue: [], escalations: [] });
assert.ok(verifierChildRecoveryMoved.reviewed.some((r) => r.key.startsWith("verify-vm:") && r.group_key === "crashwatch-usdcat"), JSON.stringify(verifierChildRecoveryMoved.reviewed));
assert.equal(verifierChildRecoveryMoved.symptoms.some((s) => s.code === "invalid-command-repair-needed"), false, "successful child verify-vm run must retire parent invalid-command repair pressure");

const sameTimestampOutcomeRecoveryRoot = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-recent-invalid-command-same-ts-outcome-"));
fs.mkdirSync(path.join(sameTimestampOutcomeRecoveryRoot, "data", "learning"), { recursive: true });
fs.writeFileSync(path.join(sameTimestampOutcomeRecoveryRoot, "data", "learning", "feedback.jsonl"), [
  {
    unix: base - 1,
    kind: "observation",
    lead: "research-intel-keychain-material-leak",
    outcome: "runnable",
    failure_class: "invalid-command",
    next_action: "modify",
    artifact: "NONE",
    oracle_result: "disposable keychain created but direct security CLI baseline blocked awaiting auth",
  },
].map((r) => JSON.stringify(r)).join("\n") + "\n");
fs.writeFileSync(path.join(sameTimestampOutcomeRecoveryRoot, "data", "learning", "outcomes.jsonl"), [
  {
    unix: base - 1,
    lead: "research-intel-keychain-material-leak",
    outcome: "parsed",
    evidence: "work/leads/research-intel-keychain-material-leak/manifest.json",
    note: "canary setup runnable but direct security CLI baseline hung on auth UI before triggers; next=noninteractive SecItemCopyMatching with kSecUseAuthenticationUISkip",
  },
].map((r) => JSON.stringify(r)).join("\n") + "\n");
const sameTimestampOutcomeRecoveryMoved = recentMovedItems(sameTimestampOutcomeRecoveryRoot, { limit: 6, queue: [], escalations: [] });
assert.equal(sameTimestampOutcomeRecoveryMoved.symptoms.some((s) => s.code === "invalid-command-repair-needed"), false);

const atomicOutcomeRoot = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-recent-atomic-outcome-recovery-"));
fs.mkdirSync(path.join(atomicOutcomeRoot, "data", "learning"), { recursive: true });
fs.writeFileSync(path.join(atomicOutcomeRoot, "data", "learning", "feedback.jsonl"), JSON.stringify({
  unix: base, kind: "observation", lead: "1783651066-nehelper-cachemanager-unauth-cross-app-vpn-config-",
  outcome: "rejected", failure_class: "transient-infra", next_action: "modify", artifact: "NONE",
  oracle_result: "bounded log scan timed out before attribution",
}) + "\n");
fs.writeFileSync(path.join(atomicOutcomeRoot, "data", "learning", "outcomes.jsonl"), JSON.stringify({
  unix: base, lead: "1783651066-nehelper-cachemanager-unauth-cross-app-vpn-config-", surface: "nehelper-CacheManager",
  strategy: "bounded-unified-log-owner-attribution", outcome: "parsed",
  evidence: "work/leads/1783651066-nehelper-cachemanager-unauth-cross-app-vpn-config-/manifest.json",
  note: "timeout is infrastructure; retain the lead and narrow the oracle",
}) + "\n");
const atomicOutcomeMoved = recentMovedItems(atomicOutcomeRoot, { limit: 4, queue: [], escalations: [] });
assert.equal(atomicOutcomeMoved.symptoms.some((s) => s.code === "infra-verdict-needs-review"), false, "same-event parsed outcome ledger must reconcile its transient feedback row");
fs.writeFileSync(path.join(atomicOutcomeRoot, "data", "learning", "outcomes.jsonl"), JSON.stringify({
  unix: base, lead: "unrelated-lead", surface: "unrelated-lead", outcome: "parsed",
  evidence: "work/leads/unrelated-lead/manifest.json", note: "unrelated successful result",
}) + "\n");
const unmatchedAtomicOutcomeMoved = recentMovedItems(atomicOutcomeRoot, { limit: 4, queue: [], escalations: [] });
assert.equal(unmatchedAtomicOutcomeMoved.symptoms.some((s) => s.code === "infra-verdict-needs-review"), true, "unrelated same-time outcome must not mask a transient failure");
const invalidCommandAlerts = pipelineAlerts({
  variants: { statuses: {}, macos_coverage: {}, evidence: {}, needs_diff_actionability: {}, needs_diff_leads: [], diffed_leads: [], running: [] },
  queue_metrics: { by_kind: {}, package_blocker_reasons: {} },
  queue_consistency: {},
  queue_service: { cycles_observed: 0, by_kind: {} },
  capability_gates: { blocked: [] },
  submissions: { package_blockers: [], hardware_gated: [] },
  escalations: [],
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
  recent_moved_items: invalidCommandMoved,
});
assert.ok(invalidCommandAlerts.some((a) => a.includes("invalid-command-repair-needed: race-toctou-coremidi-sendpacketlist-25f84")));


// Structured retryable-hold admission: the paired feedback observation carries the typed
// retry signal (failure_class=transient-infra + next_action=retry-later) while its own outcome
// enum records how far the probe got (parsed). The durable ledger row parks the lead as hold.
// Live regression: apple-cve-cve-2024-44163-macos-14-7-sandbox (pipeline head 6513828b).
const typedRetryablePairRoot = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-recent-typed-retryable-pair-"));
const writeTypedRetryablePair = (dir, observation) => {
  fs.mkdirSync(path.join(dir, "data", "learning"), { recursive: true });
  fs.writeFileSync(path.join(dir, "data", "learning", "feedback.jsonl"), JSON.stringify({
    unix: base - 2,
    kind: "observation",
    lead: "apple-cve-cve-2024-44163-macos-14-7-sandbox",
    failure_subtype: "producer-absent",
    artifact: "NONE",
    oracle_result: "sqlite row status=deferred target_images=[]; exact 23G93__23H124 paths absent",
    ...observation,
  }) + "\n");
  fs.writeFileSync(path.join(dir, "data", "learning", "outcomes.jsonl"), JSON.stringify({
    unix: base - 1,
    lead: "apple-cve-cve-2024-44163-macos-14-7-sandbox",
    surface: "Sandbox",
    strategy: "exact-fix-window-admission",
    outcome: "hold",
    note: "authoritative row deferred with target_images=[]; TARGET_TRIGGER_SENT=0; next=retry after detached producer",
  }) + "\n");
  return recentMovedItems(dir, { limit: 4, queue: [], escalations: [] });
};
const typedRetryablePairMoved = writeTypedRetryablePair(typedRetryablePairRoot, {
  outcome: "parsed",
  failure_class: "transient-infra",
  next_action: "retry-later",
});
assert.equal(typedRetryablePairMoved.symptoms.some((s) => s.code === "terminal-move-without-artifact"), false);
assert.equal(typedRetryablePairMoved.symptoms.some((s) => s.code === "overlap-group-needs-single-steer"), false);

// Opposite edge 1: a paired observation that is itself a terminal negative verdict may NOT
// launder the parked ledger hold, even when it carries retry-later + transient-infra.
const terminalPairedWallRoot = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-recent-terminal-paired-wall-"));
const terminalPairedWallMoved = writeTypedRetryablePair(terminalPairedWallRoot, {
  outcome: "wall",
  failure_class: "transient-infra",
  next_action: "retry-later",
});
assert.ok(terminalPairedWallMoved.symptoms.some((s) => s.code === "terminal-move-without-artifact" && s.group_key === "apple-cve-cve-2024-44163-macos-14-7-sandbox"));

// Opposite edge 2: a non-retryable failure class may NOT launder the parked ledger hold.
const reachabilityPairedRoot = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-recent-reachability-paired-"));
const reachabilityPairedMoved = writeTypedRetryablePair(reachabilityPairedRoot, {
  outcome: "parsed",
  failure_class: "reachability-wall",
  next_action: "retry-later",
});
assert.ok(reachabilityPairedMoved.symptoms.some((s) => s.code === "terminal-move-without-artifact" && s.group_key === "apple-cve-cve-2024-44163-macos-14-7-sandbox"));

// Opposite edge 3: next_action=suppress is a terminal steer, not a retry; it may NOT launder.
const suppressPairedRoot = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-recent-suppress-paired-"));
const suppressPairedMoved = writeTypedRetryablePair(suppressPairedRoot, {
  outcome: "parsed",
  failure_class: "transient-infra",
  next_action: "suppress",
});
assert.ok(suppressPairedMoved.symptoms.some((s) => s.code === "terminal-move-without-artifact" && s.group_key === "apple-cve-cve-2024-44163-macos-14-7-sandbox"));

// Opposite edge 4: an untyped paired observation (no outcome enum) may NOT launder.
const untypedPairedRoot = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-recent-untyped-paired-"));
const untypedPairedMoved = writeTypedRetryablePair(untypedPairedRoot, {
  outcome: "",
  failure_class: "transient-infra",
  next_action: "retry-later",
});
assert.ok(untypedPairedMoved.symptoms.some((s) => s.code === "terminal-move-without-artifact" && s.group_key === "apple-cve-cve-2024-44163-macos-14-7-sandbox"));

console.log("ok: pipeline recent moved-item review");
