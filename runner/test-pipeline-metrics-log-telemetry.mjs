#!/usr/bin/env node
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { actionableLogLine, logStallLine, logTelemetry, operationalLogEvent, recentLogLine } from "./pipeline-metrics.mjs";

const ignored = [
  "[overseer] pipeline alerts: variant needs-diff backlog 8; recent log error signatures 17",
  "[intel] total 7202 CVEs (last 7d), apple-specific 0 | severity: critical 962, high 3059, medium 2282, low 184, unknown 715 | top categories: remote_code_execution 1772, authentication_bypass 1424",
  "[usage] usage health: 1184 cycles logged, 650 usage-cap backoffs, 0 codex-fallback windows, 1920 finding candidate rows/escalations",
  "[overseer] session-start unix=1784320000 iso=2026-07-18T00:00:00.000Z pid=123 head=abc123",
  "[overseer] error: Claude Code process exited with code 1",
  "[overseer] Claude usage-capped; running Codex fallback (gpt-5.1-codex-mini/low).",
  "[codex] cycle 12 on gpt-5.1-codex-mini/low (Claude usage cap active, sandbox=workspace-write)",
  "[provider] Claude already usage-capped at startup -> codex (gpt-5.1-sol/low) fallback; probing every 30m",
  "denied_baseline path=/Users/example/.ssh/id_rsa fd=3 errno=45(Undefined error: 45)",
  "You are APPLEWORM resuming a CONFIRMED lead. First read ./AGENTS.md",
  "MAXIMIZE IMPACT — never stop at the first win.",
  "MTE/SIP: this host reports FEAT_MTE=0 (the M2: MTE OFF, SIP OFF).",
  "/bin/zsh -lc \"/Users/example/appleworm/bin/appleworm-mem feedback observation -id sharingd-autounlock-ltk-standard-user-read-djwlvkvk1e1 -lead sharingd-autounlock\"",
  "You are APPLEWORM, an autonomous macOS vulnerability researcher. First read ./AGENTS.md",
  "SURFACE PRIORITY (operator directive — read first): hunt the 0-CLICK ATTACK SURFACE AS A WHOLE.",
  "BUILD YOUR OWN HARNESS — you have FULL tools (Write/Edit/Bash/clang/Task) and HOURS this cycle.",
  "YIELD PLAN — route every promising lead into the highest Apple bounty lane plausible.",
  "BOUNTY-YIELD RULE: D/C side effects must attempt upgrade to protected bytes/pixels/location/credentials or TCC.db mutation before packaging.",
  "ESCALATION INTEL RULE: If you reach crash-only, R/W, PC control, Target Flag-adjacent state, MTE tag-fault, heap-layout control, XPC lifetime confusion, or sandbox state, record it.",
  "When you record an attempt with '/Users/example/appleworm/bin/appleworm-mem observe', ALWAYS pass -class <bug-class>.",
  "SELF-AUDIT (health + GOAL-DIRECTED methodology state; READ IT AND ACT). goal MAXIMUM PAYOUT.",
  "(a) MEMORY-SAFETY OOB — ANY parser reached across a boundary (image/audio/VIDEO/font/doc/archive/mesh/container/USB).",
  "(d) TCC BYPASS — reach Contacts/Calendar/Photos/Location/Camera/Mic DATA from App Sandbox with NO prompt.",
  "LEAD WORKSPACE / KNOWLEDGEBASE: after leasing a lead, run '/Users/example/appleworm/bin/appleworm-mem workspace -lead <leased-slug>'.",
  "DISK DISCIPLINE (the box is disk-bound): write scratch under the printed run_tmp, not loose ./work/.",
  "HOST SAFETY (you run UNATTENDED on a headless Mac, and OTHER hunt cycles run CONCURRENTLY — avoid WEDGING it).",
  "Bootstrap loaded the mandatory skill protocol. I’m now reading the project rulebook plus the cycle-start feedback skill.",
  "STRATEGY MEMORY — learned payoff of (surface, strategy). Prefer high-reward arms.",
  "LEARNED HUNTING KNOWLEDGE — top reusable heuristics (full set on disk).",
  "SXPC: unsigned+no-ent=INVALIDATED, ad-hoc+icloud-container-ent=AMFI SIGKILL exit9, iconservices control=ACCEPTED.",
  "[[NSFileManager defaultManager] removeItemAtPath:app error:nil];",
  "[[NSFileManager defaultManager] createDirectoryAtPath:res withIntermediateDirectories:YES attributes:nil error:nil];",
  "[[NSFileManager defaultManager] createSymbolicLinkAtPath:link withDestinationPath:victim error:nil];",
  "[plist writeToFile:[contents stringByAppendingPathComponent:@\"Info.plist\"] atomically:YES encoding:NSUTF8StringEncoding error:nil];",
  "NSData *direct = [NSData dataWithContentsOfFile:victim options:0 error:&err];",
  "[stderr]   ✓ Load rules, required skills, and classify the target flag/boundary",
  "[stderr] diff --git a/work/leads/disk_image_mount-applearchive_aea___dmg-aea_dmg/runs/cycle-1-2/tmp/bundle_route_boundary.sh b/work/leads/disk_image_mount-applearchive_aea___dmg-aea_dmg/runs/cycle-1-2/tmp/bundle_route_boundary.sh",
  "[stderr] /caf\\u0000madd w2,count,#,# in sanitizeClientAudioChannelLayout is 32-bit truncating multiply; large mNumberChannelDescriptions wraps declared_size",
  "\"lead_key\": \"disk_image_mount-applearchive_aea___dmg-aea_dmg\",",
  "work/leads/yield_disk_image_mount_aea-dmg-header-parse/evidence/recovered-boundary-1/attack_open.txt",
  "work/leads/yield_disk_image_mount_aea-dmg-header-parse/evidence/recovered-boundary-1/control_xattr.txt",
  "-memory-write string",
  "description: Component dossier for rapportd / Continuity / Rapport.framework — the unauth-reachable pairing+OPACK 0-click surface.",
  "**Residual — NOW AUDITED BOUNDED (2026-07-12, 26G5f CoreUtils extracted `/tmp/cu_ex/CoreUtils`) — do NOT re-grind:** the per-state field-extract of `_PairingSessionEx` is bounded.",
  "**RUNTIME-CONFIRMED nil sink 2026-07-12 (lldb attach sharingd pid123, `work/rti_poc/sd_probe1.lldb`) — closes the last disasm-only inference:**",
  "**FORWARD-SOURCE GATE = ABSENT, static-resolved 2026-07-12 (runtime-host, disasm extracted `Sharing` 26G5f, lldb) — resolves HALF the last-mile thesis, do NOT re-derive:**",
  "Source memory: `project_rapportd_opack_0click_lead`.",
  "[stderr]   → Load the required APPLEWORM conversion and rapportd domain skills",
  "sysmon request failed with error: sysmond service not found",
  "CONVERSION LEAD (stage=primitive): you have a PROVEN primitive but NO distinct-victim Gate-0 artifact yet.",
  "\"root\": \"work/leads/disk_image_mount-applearchive_aea___dmg-aea_dmg\",",
  "\"run_root\": \"work/leads/disk_image_mount-applearchive_aea___dmg-aea_dmg/runs/cycle-1-2\",",
  "\"manifest_path\": \"work/leads/disk_image_mount-applearchive_aea___dmg-aea_dmg/manifest.json\"",
  "root=\"$PWD/work/leads/disk_image_mount-applearchive_aea___dmg-aea_dmg\"",
  "find \"$HOME/Library/Logs/DiagnosticReports\" /Library/Logs/DiagnosticReports -type f -newermt \"$before\" \\( -name 'DiskImageMounter*' -o -name 'diskimagesiod*' \\)",
  "pkill -x DiskImageMounter >/dev/null || true",
  "Error: EISDIR: illegal operation on a directory, open '/Users/example/appleworm/logs/claude-debug'",
  "fatal: pathspec 'work/missing' did not match any files",
  "+    catch { print(\"label=DENIED error=\\(error)\") }",
  "RUNTIME HOST FACT: if cwd is /Users/example/appleworm then use the live runtime host.",
  "Run every on-target PoC under '/Users/example/appleworm/bin/appleworm-mem verify-gate -- <cmd>'.",
  "7. Static call-graph reference != runtime reach. Need a panic IPS / log line from the privileged side.",
  "**WHEN error is deep in call stack:**",
  "| **1. Root Cause** | Read errors, reproduce, check changes, gather evidence |",
  "COST/DISK/HOST-SAFETY: route verbose output through rtk; bound qlmanage calls with timeout.",
  "NO-CHANGE: doctor and strict self-audit pass; the dominant verify-vm error is historical.",
  "**NO-CHANGE:** doctor healthy, git clean at `69a7036c`, source clean, feedback ledger 0-unpaired; both loops live singletons (hunter 65705, overseer 60944, fuzzer running 4d16h, log errors=0).",
  "[overseer] Confirms the picture: the one dominant recurring error (11x) is the `verify-gate-sip-disabled` on bridge-quicklook — known external blocker (host 25F84 SIP-disabled; only SIP-on base 25F71). No new fixable APPLEWORM source defect. No loop DOWN. ANTI-CHURN guard active.",
  "[overseer] error profile is unchanged from prior passes: only recurring cluster (11x) is `verify-gate-sip-disabled` on bridge-quicklook lead, confirmed external blocker. Doctor is healthy; both singletons running.",
  "Canonical rulebook for the APPLEWORM autonomous hunter, read at the start of every cycle.",
  "GATE 0 BOUNDARY CLAUSE: the crash IPS must fault inside a DISTINCT VICTIM process.",
  "work/leads/example/evidence/BLOCKER.txt:3:The host has zero valid signing identities and error output.",
  "catch { print(\"label=DENIED error=\\(error)\") }",
  "flagged|crashed|leaked|parsed|hold|rejected|timeout|infra_error",
  "[runner up] run=2026-07-12 pid=123 adaptive pool (<=3 workers, codex-timeout/stall=120000/60000ms, artifacts=abc)",
  "[PASS] feedback loop ledger — last 250 records: missing id 0, unpaired actions 0, unpaired observations 0",
  "[PASS] live hunter singleton — process probe unavailable (sysmon request failed with error: sysmond service not found)",
  "FEEDBACK LOOP LEDGER — last 250 records: missing id 0, unpaired actions 0, unpaired observations 0",
  "cmd/appleworm-mem/yield_next_test.go:42: {\"failure_class\":\"transient-infra\",\"next_action\":\"retry\"}",
  "internal/huntstrategy/learning/feedback_test.go:88: expected missing id 0 after repair",
  "submissions/1783073006-audioaccessoryd/evidence/sandbox_app_result.txt:10:proxy error: Error Domain=NSCocoaErrorDomain Code=4097",
  "./runner/overseer.mjs:914:1. READ the logs yourself: tail logs/overseer.err; grep for error|stall",
  "[stderr] {\"messages\":[{\"role\":\"user\",\"content\":\"Timeout.flush stack in saved prompt context\"}]}",
  "at Timeout.flush [as _onTimeout] (file:///Users/example/appleworm/runner/node_modules/@anthropic-ai/claude-agent-sdk/sdk.mjs:1:2)",
  "[-[SimDiskImageManager _onQueue_checkConnection:]:246] ERROR : simdiskimaged returned error (invalid), marking disconnected.",
  "[-[SimServiceContext initWithDeveloperDir:connectionType:error:]:450] WARN  : Unable to discover any Simulator runtimes. Developer Directory is /Applications/Xcode.app",
  "2026-07-12 19:01:00.000 simctl[123:456] Error Domain=NSPOSIXErrorDomain Code=61 \"Connection refused\" UserInfo={NSLocalizedDescription=CoreSimulatorService connection became invalid}",
  "Unable to locate device set: Error Domain=NSPOSIXErrorDomain Code=61 \"Connection refused\" UserInfo={NSLocalizedFailureReason=Failed to subscribe to notifications from CoreSimulatorService}",
  "ERROR   | core           | FacedancerApp failed to autodetect any Facedancer devices.",
  "ERROR   | core           | specifying backend with: BACKEND=\"<backend name>\" <your app>",
  "facedancer.errors.DeviceNotFoundError: FacedancerApp failed to autodetect any Facedancer devices.",
  "NSError *error = nil;",
  "OSLogStore *store = [OSLogStore localStoreAndReturnError:&error];",
  "python3 scripts/top-recurring-errors.py 20",
  "2x [4 leads] verify-vm producer exited or was killed before finish could emit observation",
  "| Linter clean | Linter output: 0 errors | Partial check, extrapolation |",
  "zsh:1: no such file or directory: /usr/bin/timeout",
  "/usr/bin/timeout 10 xcrun devicectl list devices",
  "jetsam memory limit (active, soft) = 512 MB",
  "jetsam memory limit (inactive, soft) = 256 MB",
  "mach_error_string(kr));",
  "Exact physical/session requirements were recorded separately for rapportd RTI, sharingd hotspot, and BluetoothServices.",
  "No payload was delivered and no runtime target was contacted.",
  "Scope: owned local M2 only. No pairing request, replay, payload, Bluetooth frame, proximity traffic, or third-party contact was attempted.",
  "The typed observation and reusable fact were recorded. Resume condition: attach an owned disposable USB mass-storage device.",
  "The bootstrap confirms skill-first execution. I’m now loading the project’s feedback-loop instructions.",
  "The memory oracle shows this exact queue item already has a cycle-4 audit from today.",
  "a615b48e Tighten log stall classification",
  "superpowers-codex use-skill <skill-name>   # Load a specific skill",
  "description: The GENERAL build-your-own-harness playbook — hunt ANY parser memory-safety bug without a per-format skill.",
  "✓ Load rules, required skills, and classify the XPC boundary/flag",
  "name: _reportmemoryexception",
  "dir: /var/db/reportmemoryexception",
  "gecos: ReportSystemMemory",
  "Fire the boundary once on a real, minimal, valid sample and watch what loads:",
  "The confirmed AppleH13SW 0-click OOB write was found exactly this way: leaf in an on-disk bundle.",
  "Report plaintext-form body < 1000 words, lead with impact, no hedging, no markdown tables.",
  "<!-- @inventory AirDrop receive (pre-accept)|sharingd|SDAirDropConnection /Ask -->",
  "submissions/quarantine/123-crashwatch-HydraRenderingService-out-of-process/evidence/report_proc_cross_process.txt:3:Worst-case impact: Any App Store app can walk",
  "You are APPLEWORM, autonomous macOS vulnerability researcher. First read ./AGENTS.md",
  "The bootstrap requires the systematic-debugging workflow for this infra blocker.",
  "• Run follow-up observation, record memory, verify cleanliness, and release lease",
  "/bin/zsh -lc \"./bin/appleworm-mem feedback observation -id feedback-transient-infra-x\"",
  "/bin/zsh -lc \"python3 scripts/top-recurring-errors.py 20 && git log -8 --oneline\"",
  "Thus retry-later/transient-infra no longer dominates either fresh observation window.",
  "`python3 scripts/top-recurring-errors.py 12` over the current feedback ledger ranks two producer signatures above all others.",
  "The root cause is already structurally addressed in commit `334c1b39`: serialized Tart clone/boot eliminated the former `utimes(2)` contention signature.",
  "Score the contract for hidden zeroes before deep RE/fuzzing: reachability, impact, novelty, proof.",
  "For Gatekeeper/delivery/red-team material, preserve provenance matrix rather than payload idea.",
  "CORRECTION (evidence: 2026-07-12 cycle pivoted to all three arms, ALL came up non-novel): unexplored is false.",
  "The artifact this skill is responsible for is REACHABILITY — the prerequisite the static-only rejection cost us: the target selector reaches the real handler body.",
  "Connection success, late-stage error, or service crash without capability is HOLD/NEG.",
  "The rulebook is confirmed in context. This is an IOKit/system-boundary path.",
  "static void on_alarm(int s) { (void)s; puts(\"TIMEOUT alarm\"); _exit(124); }",
  "kr, mach_error_string(kr), out_len, sout_cnt,",
  "When to use it: ANY lead whose trigger could panic or reboot — kernel, IOKit driver/user-client, MIG.",
  "Also: a panic in the VM is a distinct-victim kernel crash, which clears the Gate-0 boundary clause.",
  "A VM panic is a runtime artifact: `${MEM} observe -lead <slug> -surface <kernel/iokit/...>`",
  "An IOKit external-method selector returning an error is almost never a hard wall.",
  "The single biggest false-wall on stateful / hardware-backed clients (GPU/AGX, accelerators, keystore).",
  "description: Run any kernel / IOKit / driver / panic-class PoC inside a throwaway tart VM so a panic isolates to the VM instead of rebooting the headless host.",
  "The hunt host is headless and unattended, and other cycles run concurrently. A kernel/IOKit PoC that panics would reboot it.",
  "What it does (see cmd/appleworm-mem/verifyvm.go): with `-sip-off`, clones the configured SIP-off base.",
  "Flags: exactly one of `-sip-off`, `-sip-on`, or `-base <vm>` is required; there is no default base.",
  "Never leave a stray emulation/clone behind: it eats disk on a disk-bound box.",
  "On `kIOReturnNotPrivileged`, don't cross the surface off.",
  "✓ Load complete rules and all required conversion/domain skills",
  "// default        : double-fetch race, VM-ONLY (mutator swaps two coherent-length payloads).",
  "static uint8_t *build_payload(uint64_t width_val, int pad_pairs, size_t *out_len) {",
  "// yields, re-reads), a torn A/B mix yields a non-KERN_SUCCESS (tear detector) or a panic.",
  "while (atomic_load_explicit(&g_run, memory_order_relaxed)) {",
  "if (kr != KERN_SUCCESS) { fprintf(stderr, \"IOServiceOpen 0x%x %s\\n\", kr, mach_error_string(kr)); return 6; }",
  "puts(\"NO_CRASH_OR_PANIC: no Gate-0 race artifact run\");",
  "[poc][GATED diagnosticShow] proxy error: Error Domain=NSCocoaErrorDomain Code=4099 \"The connection to service named com.apple.BluetoothServices was invalidated\"",
  "Sharing[0x100] <+20>: bl     0x123456               ; objc_msgSend$errorWithDomain:code:userInfo:",
  "Hardware note (capture host): FEAT_MTE=0, SIP DISABLED. APPLEWORM runs on the M2.",
  "FRESH re-verify 25F84 sandboxed: persistentDeviceID=abc byte-matches on-disk StreamID",
  "<!-- No Target Flag section emitted: the flag was not captured for this finding. -->",
  "/bin/zsh -lc \"bin/appleworm-mem feedback observation -id submissions_123 -lead submissions/x -outcome parsed\"",
  "{\"unix\":1783900000,\"id\":\"submissions_123\",\"kind\":\"observation\",\"lead\":\"submissions/x\",\"outcome\":\"parsed\"}",
  "next:        com.apple.BluetoothServices (app-sandbox ungated allowlist L579) served by audioaccessoryd LaunchAgent uid501",
  "You can run BOTH methods on a parser that has NO dedicated skill — do not narrow to formats that happen to have a kit.",
  "The feedback action/observation, rejected outcome, and reusable fact were recorded. The lease was released.",
  "Bootstrap is active. I’m now loading the project’s feedback-loop and lead-brainstorm workflows.",
  "The bootstrap confirms the mandatory skill workflow. I’m using the project’s feedback-loop-optimizer and push-harder skills.",
  "Bootstrap is loaded. I’m now reading the mandatory feedback-loop and lead-combiner workflows.",
  "No stock virtual AudioAccessory/AirPods peer or accessory simulator was found.",
  "Software-substitute attempt completed. Generic BLE peripheral synthesis is available but is not protocol-equivalent.",
  "/bin/zsh -lc \"rg -n -i 'containermanagerd|MobileContainerManager|audit.?token|bundle.?id' work MEMORY.md\"",
  "__block int saw_error = 0;",
  "const char *desc = xpc_dictionary_get_string(event, XPC_ERROR_KEY_DESCRIPTION);",
  "const char* d = xpc_dictionary_get_string(ev, XPC_ERROR_KEY_DESCRIPTION);",
  "const char* d = xpc_dictionary_get_string(reply, XPC_ERROR_KEY_DESCRIPTION);",
  "} else if (event == XPC_ERROR_CONNECTION_INTERRUPTED) {",
  "withObject:^(id recordID, NSError *err) {",
  "saw_error = 1;",
  "return saw_error ? 1 : 0;",
  "REACH(com.apple.bird): ERROR Connection invalid",
  "REACH(com.apple.bird): reply-sync ERROR Connection invalid",
  "\"LimitLoadToSessionType\" => \"Background\"",
  "|   \"IOKitDiagnostics\" = {\"Instance allocation\"=1,\"Container allocation\"=2}",
  "WAIT 0 SAW_ERROR 1",
  "\"next_mutation\": \"Fresh verify-gate: SIP disabled; CoreDevice timeout\"",
  "\"surface\": \"Disk image mount\",",
  "\"evidence\": \"work/leads/yield_disk_image_mount_aea-dmg-header-parse/evidence/recovered-boundary-1\",",
  "--- evidence 2 ---",
];

for (const line of ignored) {
  assert.equal(actionableLogLine(line), false, line);
}

const kept = [
  "[overseer] tick error: Error: ENOSPC: no space left on device",
  "Error: ENOSPC: no space left on device, open '/Users/example/.claude/debug/log.txt'",
  "The application cannot be opened for an unexpected reason, error=Error Domain=NSOSStatusErrorDomain Code=-10827",
  "EVENT_ERROR Connection invalid",
];

for (const line of kept) {
  assert.equal(actionableLogLine(line), true, line);
}

const successfulVariantEvidenceRepair = '[overseer] variant evidence auto-repair: {"rows":3539,"issues":[{"kind":"missing-evidence-ref","severity":"error"}],"fixed_missing":1}';
const failedVariantEvidenceRepair = '[overseer] variant evidence auto-repair failed: {"issues":[{"kind":"missing-evidence-ref","severity":"error"}]}';
assert.equal(operationalLogEvent(successfulVariantEvidenceRepair), null);
assert.equal(operationalLogEvent(failedVariantEvidenceRepair)?.type, "error");

assert.equal(recentLogLine("2026-07-12T10:00:00.000000Z ERROR current failure", Date.parse("2026-07-12T12:00:00Z") / 1000), true);
assert.equal(recentLogLine("2026-07-11T10:00:00.000000Z ERROR stale failure", Date.parse("2026-07-12T12:00:00Z") / 1000), false);
const staleRoot = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-log-telemetry-stale-"));
fs.mkdirSync(path.join(staleRoot, "logs"), { recursive: true });
fs.writeFileSync(path.join(staleRoot, "logs", "overseer.err"), "Error: ENOSPC: no space left on device, open '/Users/example/.claude/debug/old.txt'\n");
fs.writeFileSync(path.join(staleRoot, "logs", "overseer.out"), "");
fs.writeFileSync(path.join(staleRoot, "hunt.log"), "");
const staleDate = new Date(Date.now() - 7 * 3600 * 1000);
fs.utimesSync(path.join(staleRoot, "logs", "overseer.err"), staleDate, staleDate);
assert.equal(logTelemetry(staleRoot).counts.errors, 0);
const freshDate = new Date();
fs.utimesSync(path.join(staleRoot, "logs", "overseer.err"), freshDate, freshDate);
let freshDebugENOSPC = logTelemetry(staleRoot);
assert.equal(freshDebugENOSPC.counts.errors, 1);
assert.equal(freshDebugENOSPC.counts.resource, 1);
fs.writeFileSync(path.join(staleRoot, "logs", "overseer.err"), "ERROR current operational failure\n");
assert.equal(logTelemetry(staleRoot).counts.errors, 1);

const sessionRoot = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-log-telemetry-session-"));
fs.mkdirSync(path.join(sessionRoot, "logs"), { recursive: true });
fs.writeFileSync(path.join(sessionRoot, "hunt.log"), "");
fs.writeFileSync(path.join(sessionRoot, "logs", "overseer.err"), [
  "[overseer] POST-CHANGE-ROLLBACK: python3 scripts/self_audit.py --strict failed before this process",
  "[overseer] session-start unix=1784320000 iso=2026-07-18T00:00:00.000Z pid=123 head=abc123",
  "[overseer] history unchanged prior passes: only stale rollback history",
].join("\n"));
fs.writeFileSync(path.join(sessionRoot, "logs", "overseer.out"), [
  "[overseer] UNCOMMITTED-SELF-CHANGE-REVERTED: old dirty source guard",
  "[overseer] session-start unix=1784320000 iso=2026-07-18T00:00:00.000Z pid=123 head=abc123",
  "[overseer] pipeline alerts: none",
].join("\n"));
assert.equal(logTelemetry(sessionRoot).counts.errors, 0);

fs.writeFileSync(path.join(sessionRoot, "logs", "overseer.out"), [
  "[overseer] POST-CHANGE-ROLLBACK: python3 scripts/self_audit.py --strict failed before this process",
  "[overseer] session-start unix=1784320000 iso=2026-07-18T00:00:00.000Z pid=123 head=abc123",
  "[overseer] POST-CHANGE-ROLLBACK: ./bin/appleworm-mem doctor failed after this process started",
].join("\n"));
assert.equal(logTelemetry(sessionRoot).counts.errors, 1);

fs.writeFileSync(path.join(sessionRoot, "logs", "overseer.out"), [
  "[overseer] VALIDATION-FAILED-SELF-CHANGE-ROLLED-BACK: runner/hunt-orchestrator.mjs, runner/test-yield-queue-lease.mjs; verification/commit failed.",
  "[overseer] POST-CHANGE-VALIDATED: runner/hunt-orchestrator.mjs, runner/test-yield-queue-lease.mjs passed 23 self-change check(s).",
].join("\n"));
assert.equal(logTelemetry(sessionRoot).counts.errors, 0, "same-path rollback is not an active log error after later POST-CHANGE-VALIDATED");

fs.writeFileSync(path.join(sessionRoot, "logs", "overseer.out"), [
  "[overseer] POST-CHANGE-VALIDATED: runner/hunt-orchestrator.mjs, runner/test-yield-queue-lease.mjs passed 23 self-change check(s).",
  "[overseer] VALIDATION-FAILED-SELF-CHANGE-ROLLED-BACK: runner/hunt-orchestrator.mjs, runner/test-yield-queue-lease.mjs; verification/commit failed.",
].join("\n"));
assert.equal(logTelemetry(sessionRoot).counts.errors, 1, "a rollback after validation remains active");

const transcriptRoot = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-log-telemetry-transcript-"));
fs.mkdirSync(path.join(transcriptRoot, "logs"), { recursive: true });
fs.writeFileSync(path.join(transcriptRoot, "logs", "overseer.out"), "");
fs.writeFileSync(path.join(transcriptRoot, "logs", "overseer.err"), "");
fs.writeFileSync(path.join(transcriptRoot, "hunt.log"), [
  "[cycle] ===== hunt cycle 8 =====",
  "[stderr]  succeeded in 0ms:",
  "[stderr] Usage: ipsw dyld a2f <DSC> [ADDR]",
  "[stderr] face\":\"integer-overflow/caf\",\"claim\":\"Error: target crash evidence ENOSPC\"}",
  "[stderr] panic: runtime error: invalid memory address or nil pointer dereference",
  "[stderr] goroutine 1 [running]:",
  "[stderr] github.com/blacktop/ipsw/internal/commands/dsc.DirectLookupSymbol(...) ",
  "[codex] cycle 8 completed",
  "[runner] PANIC: live control-plane failure",
].join("\n"));
const transcriptTelemetry = logTelemetry(transcriptRoot);
assert.equal(transcriptTelemetry.counts.errors, 1, "successful tool transcript panic must not hide or imitate a later runner panic");
assert.deepEqual(Object.keys(transcriptTelemetry.signatures), ["error:[runner] PANIC: live control-plane failure"]);

assert.equal(
  operationalLogEvent('[codex] cycle 11 ESCALATE lead_json="1788099527-smbfs-xsym-symlink-cache-length-desync-kernel-panic-26a5421a" lead=1788099527-smbfs-xsym-symlink-cache-length-desync-kernel-panic-26a5421a stage=artifact model=gpt-5.6-sol reasoning=low (Claude capped; codex escalation enabled)'),
  null,
  "provider ESCALATE lifecycle rows must not become errors when a lead id contains panic/error words",
);
assert.match(
  operationalLogEvent("[codex] error: escalation subprocess exited with code 1")?.signature || "",
  /^error:/,
  "explicit provider error records must remain visible",
);

fs.writeFileSync(path.join(transcriptRoot, "hunt.log"), [
  "[cycle] ===== hunt cycle 9 =====",
  "[stderr] failed in 2ms:",
  "Error: command transport failed",
].join("\n"));
assert.equal(logTelemetry(transcriptRoot).counts.errors, 1, "failed tool output must remain visible to loop health");

assert.equal(
  operationalLogEvent("[overseer] actionable signal(s): capability-backlog:recurring-feedback-error -> model pass"),
  null,
  "routing an error-remediation capability must not itself count as a live error",
);

assert.equal(logStallLine("next=install valid Apple Development identity/profile"), false);
assert.equal(logStallLine("at Timeout.flush [as _onTimeout]"), true);

const nonOperationalEvents = [
  "[overseer] POST-CHANGE-VALIDATED: scripts/top-recurring-errors.py passed 4 self-change check(s).",
  "panic.",
  "\"XPCErrorDescription\" => <string: 0x1234> { string cache = 0x1, length = 18, contents = \"Connection invalid\" }",
  "\"note\": \"Fresh verify-gate: Simulator/CoreDevice unavailable and not capability-equivalent; CoreDevice timeout\"",
  "context=detail=queue starvation: hardware-synthesis queued #7 behind combined-vicinity/high-reward-lead/chain-upgrade; last service 7 cycles ago | fingerprint=q",
  "verify=capHealth no longer reports the same STALLED/MISSING/NONE/DEAD/FAIL/CRIT line and appleworm-mem doctor stays clean",
  "**NO-CHANGE:** doctor healthy, git clean at `69a7036c`, source clean, feedback ledger 0-unpaired; log errors=0; historical ENOSPC is stale.",
  "[overseer] Confirms the picture: the one dominant recurring error (11x) is the `verify-gate-sip-disabled` on bridge-quicklook — known external blocker; No new fixable APPLEWORM source defect.",
  "[overseer] error profile is unchanged from prior passes: only recurring cluster is confirmed external blocker. Doctor is healthy.",
  "Evidence: [stock-target-run-1.md](/Users/example/appleworm/work/leads/yield_shared-memory_xpc_shmem_double-fetch_/evidence/stock-target-run-1.md)",
  "Required next conversion: recover an accepted service request/session constructor, then race the validat",
  "No victim parser execution, `xpc_shmem` mapping, crash, memory write, protected side effect, or Target Flag occurred.",
  "  [primitive] yield:hardware-synthesis:companion -- surface=hardware-synthesis next=Fresh verify-gate: CoreDevice timeout; Bluetooth controller nil",
  "## loop Before hunting this class: `appleworm-mem recall` for the live device-served walls. On real DEXT/panic IPS `appleworm-mem promote -format <usb-rx|nan-frame|drom> -file <crasher>`.",
  "target victim: run the trigger inside a throwaway VM via '/Users/example/appleworm/bin/appleworm-mem verify-vm -sip-off -poc <file>' (skills/tart-vm-isolation; panic artifacts only)",
  "The application /System/Applications/QuickTime Player.app cannot be opened for an unexpected reason, error=Error Domain=NSOSStatusErrorDomain Code=-10827 \"kLSNoExecutableErr\"",
  "EVENT_ERROR Connection invalid",
  "/Users/example/appleworm/bin/appleworm-mem verify-gate -- bash -lc 'set -o pipefail; timeout 12 ./work/airplay_xpc_probe 2>&1 | tee work/airplay_xpc_probe_25F84.log'",
  "at Timeout.flush [as _onTimeout] (file:///Users/example/appleworm/runner/node_modules/@anthropic-ai/claude-agent-sdk/sdk.mjs:7219:5)",
  "[runner] source changed on disk after process start; exiting so launchd reloads current code",
  "[codex] cycle 1 YIELD lead=shared-memory xpc_shmem double-fetch:allowlist-ungated-shmem-scan kind=chain-upgrade stage=sandbox-data-primitive starved=1 model=gpt-5.6-sol reasoning=low",
  "[codex] cycle 2 YIELD lead_json=\"ipsw-cross-version-diff:ios:string-guard-imageio-error-in-gtstripcontig-column-offset-d-exceeds\" lead=ipsw-cross-version-diff:ios:string-guard-imageio-error-in-gtstripcontig-column-offset-d-exceeds diagnostic=\"Error in gtStripContig: column offset %d exceeds image width %u\"",
  "[codex] cycle 2 completed lead=ipsw-cross-version-diff:ios:string-guard-imageio-error-in-gtstripcontig-column-offset-d-exceeds",
];
for (const line of nonOperationalEvents) {
  assert.equal(operationalLogEvent(line), null, line);
}

assert.ok(operationalLogEvent("[overseer] tick error: panic.").tags.includes("error"));
assert.ok(
  operationalLogEvent("[codex] cycle 2 error: command transport failed").tags.includes("error"),
  "explicit Codex runtime failures must remain visible",
);

for (const line of [
  "[overseer] POST-CHANGE-ROLLBACK: python3 scripts/self_audit.py --strict failed; restored runner/hunt-actionability.mjs.",
  "[overseer] UNCOMMITTED-SELF-CHANGE-REVERTED: runner/pipeline-metrics.mjs; overseer source edits must be verified and committed in-pass.",
  "[overseer] VALIDATION-FAILED-SELF-CHANGE-ROLLED-BACK: runner/pipeline-metrics.mjs; node runner/test-pipeline-metrics-log-telemetry.mjs failed.",
]) {
  assert.ok(operationalLogEvent(line).tags.includes("error"), line);
}

const enospc = operationalLogEvent("[overseer] tick error: Error: ENOSPC: no space left on device");
assert.ok(enospc.tags.includes("error"));
assert.ok(enospc.tags.includes("resource"));
assert.match(enospc.signature, /^error:\[overseer\] tick error: Error: ENOSPC/);
const memoryPressure = operationalLogEvent("[resource] memory pressure high; free memory=1GB; worker cap=1");
assert.equal(memoryPressure.type, "resource");
assert.deepEqual(memoryPressure.tags, ["resource"]);
assert.ok(operationalLogEvent("[overseer] tick error: error=Error Domain=NSOSStatusErrorDomain Code=-10827").tags.includes("error"));

console.log("ok - test-pipeline-metrics-log-telemetry");
