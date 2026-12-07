import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { existingPackageForFinding, crashSignatureFromText, crashSignatureDuplicatePackage } from "./package-dedup.mjs";

// Minimal .panic-shaped fixtures. Addresses/thread-ids/cpu differ run-to-run; the signature must
// normalize them away so two runs of the same bug collide while a different bug does not.
function udfMutexPanic({ addr = "0xfffffe31b1c3be10", tid = "0xfffffe204b8e05d0", cpu = 0, mod = "com.apple.filesystems.udf", line = 165 } = {}) {
  return `{"bug_type":"210"}\n{\n  "panicString" : "panic(cpu ${cpu} caller 0xfffffe001ae28994): Mutex ${addr} is unexpectedly owned by thread ${tid} @lock_mtx.c:${line}\\nPanicked task: pid 796: udf_race\\n      Kernel Extensions in backtrace:\\n         ${mod}(2.5)[C27B8B7A-22B0-3434-B53A-9F175CB70FCB]@0xfffffe001a47d8a0->0xfffffe001a4ae3a7\\n\\n",\n  "build" : "macOS 27.0.1 (26A434)"\n}\n`;
}

function writePanicPackage(root, name, panicText) {
  const dir = path.join(root, name);
  fs.mkdirSync(path.join(dir, "apple", "evidence"), { recursive: true });
  fs.writeFileSync(path.join(dir, "apple", "evidence", "victim.panic"), panicText);
  return dir;
}

test("crashSignatureFromText normalizes volatile addresses to a stable module+class signature", () => {
  const a = crashSignatureFromText(udfMutexPanic());
  const b = crashSignatureFromText(udfMutexPanic({ addr: "0xfffffe2f9f7d8190", tid: "0xfffffe2e994077b0", cpu: 3 }));
  assert.equal(a, "com.apple.filesystems.udf|mutex is unexpectedly owned by thread @lock_mtx.c:165");
  assert.equal(a, b); // two runs of the same bug collide despite different addresses/cpu
  // A generic assertion with no attributable kernel extension never yields a signature.
  assert.equal(crashSignatureFromText('{"panicString":"panic(cpu 0 caller 0x1): Mutex 0x2 is unexpectedly owned by thread 0x3 @lock_mtx.c:165\\n"}'), "");
  assert.equal(crashSignatureFromText(""), "");
});

test("crashSignatureDuplicatePackage detects a same-bug package under a different lead label", (t) => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-crashsig-"));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const canonical = writePanicPackage(root, "100-udf-race-toctou-getstreamdir", udfMutexPanic());
  const planned = path.join(root, "200-filesystem-kext-udf-namedstream-childlifetime-uaf");
  const sig = crashSignatureFromText(udfMutexPanic({ addr: "0xdeadbeef", tid: "0xcafef00d", cpu: 1 }));

  // Same faulting module + panic class, different lead label -> flagged as the canonical package.
  assert.equal(crashSignatureDuplicatePackage(root, sig, planned), canonical);

  // Different faulting module -> NOT a duplicate (distinct bug, must not be buried).
  const otherMod = crashSignatureFromText(udfMutexPanic({ mod: "com.apple.filesystems.hfs" }));
  assert.equal(crashSignatureDuplicatePackage(root, otherMod, planned), "");

  // Different panic class in the same module -> NOT a duplicate.
  const otherClass = crashSignatureFromText(udfMutexPanic({ line: 165 }).replace("Mutex", "Kernel data abort"));
  assert.equal(crashSignatureDuplicatePackage(root, otherClass, planned), "");

  // Empty / module-less signature never matches.
  assert.equal(crashSignatureDuplicatePackage(root, "", planned), "");
  assert.equal(crashSignatureDuplicatePackage(root, "|mutex is unexpectedly owned by thread @lock_mtx.c:165", planned), "");

  // The planned dir itself is excluded even if it already holds the artifact.
  writePanicPackage(root, path.basename(planned), udfMutexPanic());
  assert.equal(crashSignatureDuplicatePackage(root, sig, planned), canonical);
});

test("dedups a re-package against a sent package that carries no lead field", (t) => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-dedup-noLead-"));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  // A sent package whose PACKAGE_STATUS.json has no `lead` field, as the
  // submitted UDF sparing-table ticket OE9000000000075 package did. The lead it
  // was minted for survives only in the dir slug after the unix prefix.
  const sent = path.join(root, "1789091526-filesystem-kext-udf-sparingtable-reallocationtable");
  fs.mkdirSync(sent, { recursive: true });
  fs.writeFileSync(path.join(sent, "PACKAGE_STATUS.json"), JSON.stringify({ status: "sent", reason: "operator-set" }));

  // A fresh finding for the SAME surface, whose lead is the prefix-less slug,
  // must resolve to the already-sent package rather than minting a duplicate.
  const event = { lead: "filesystem-kext-udf-sparingtable-reallocationtable", unix: "1792092714" };
  assert.equal(existingPackageForFinding(root, event), sent);

  // A genuinely different surface must still mint its own package.
  assert.equal(existingPackageForFinding(root, { lead: "filesystem-kext-apfs-snapshot-oob", unix: "1792092800" }), "");
});

test("reuses a package across upgrade strategies only for shared evidence", (t) => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-package-dedup-"));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const existing = path.join(root, "existing");
  fs.mkdirSync(path.join(existing, "apple"), { recursive: true });
  fs.writeFileSync(path.join(existing, "COMPLETENESS.txt"), "surface=sample:leaf strategy=first-pass\n");
  fs.writeFileSync(path.join(existing, "apple", "EVIDENCE_MANIFEST.txt"), "- evidence/victim-panic.ips\n");
  const event = { surface: "sample:leaf", strategy: "upgrade-pass", evidence: "/work/victim-panic.ips" };
  assert.equal(existingPackageForFinding(root, event), existing);
  assert.equal(existingPackageForFinding(root, { ...event, evidence: "/work/other-panic.ips" }), "");
  assert.equal(existingPackageForFinding(root, { ...event, surface: "neighbor:leaf" }), "");
});

// 2026-11-05: the SceneKit __loadKTX finding minted FOUR packages because lead keys carry routing
// prefixes (yield:, leak|, lead:) that normalizeLeadKey left in place, so prefix variants of the
// same lead hashed to distinct keys. Stripping the routing sigils collapses them.
test("dedup strips routing-sigil prefixes so prefix variants of one lead collide", (t) => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-dedup-prefix-"));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const canonical = path.join(root, "1793867873-quicklook-ktx");
  fs.mkdirSync(canonical, { recursive: true });
  fs.writeFileSync(path.join(canonical, "PACKAGE_STATUS.json"), JSON.stringify({ status: "triage-ready", lead: "quicklook-messages-3d-scene-texture-load-reachable-parser-hot-target" }));

  // A re-emitted finding for the SAME lead under the leak|lead: routing prefix must resolve to it.
  const prefixed = { lead: "leak|lead:quicklook-messages-3d-scene-texture-load-reachable-parser-hot-target", unix: "1793868585" };
  assert.equal(existingPackageForFinding(root, prefixed), canonical);

  // The yield: routed form of a different slug must NOT collide with it (distinct lead stays distinct).
  const otherLead = { lead: "yield:reachable-parser:some-other-surface", unix: "1793868600" };
  assert.equal(existingPackageForFinding(root, otherLead), "");
});

test("prefix stripping does not merge a genuine slug that merely contains a routing word", (t) => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-dedup-noFalseMerge-"));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const pkg = path.join(root, "100-leak-detection-helper");
  fs.mkdirSync(pkg, { recursive: true });
  fs.writeFileSync(path.join(pkg, "PACKAGE_STATUS.json"), JSON.stringify({ status: "draft", lead: "leak-detection-helper-bypass" }));
  // "leak-detection-..." has no routing SIGIL (no leak| / leak:), so it is real slug content and
  // must not be stripped down to "detection-helper-bypass" and collide with a different lead.
  assert.equal(existingPackageForFinding(root, { lead: "detection-helper-bypass", unix: "200" }), "");
});

// Minimal modern .ips fixture (userspace crash). Two copies of the same bug must collide; a
// different victim process or a different faulting leaf must not.
function userspaceIps({ proc = "SceneKitQLThumbnailExtension", exc = "EXC_BAD_ACCESS", leaf = "_platform_memmove", off = 15296 } = {}) {
  const body = {
    procName: proc,
    exception: { type: exc, signal: "SIGBUS" },
    faultingThread: 0,
    threads: [{ triggered: true, frames: [{ imageIndex: 0, symbol: leaf, imageOffset: off }] }],
    usedImages: [{ name: "libsystem_platform.dylib" }],
  };
  return `{"bug_type":"309","procName":"${proc}"}\n${JSON.stringify(body)}\n`;
}

test("crashSignatureFromText derives a stable signature for a userspace .ips", () => {
  const a = crashSignatureFromText(userspaceIps());
  const b = crashSignatureFromText(userspaceIps({ off: 15296 }));
  assert.ok(a.includes("SceneKitQLThumbnailExtension") && a.includes("_platform_memmove"), `expected proc+leaf in signature, got ${a}`);
  assert.equal(a, b); // identical crash collides
  // Different victim process -> different signature (distinct boundary, must not be buried).
  assert.notEqual(a, crashSignatureFromText(userspaceIps({ proc: "qlmanage" })));
  // Different faulting leaf -> different signature (distinct bug in the same process).
  assert.notEqual(a, crashSignatureFromText(userspaceIps({ leaf: "nv::DecompressETC_EAC" })));
  // No exception at all -> no signature.
  assert.equal(crashSignatureFromText('{"bug_type":"309","procName":"x"}\n{"procName":"x"}\n'), "");
});

test("crashSignatureDuplicatePackage flags a same-crash userspace package under a different lead", (t) => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-crashsig-user-"));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const canonical = writePanicPackage(root, "1793867873-quicklook-ktx", userspaceIps());
  const planned = path.join(root, "1793867245-quicklook-ktx-appsandbox");
  assert.equal(crashSignatureDuplicatePackage(root, crashSignatureFromText(userspaceIps()), planned), canonical);
  // A different faulting process must not be flagged as this package's duplicate.
  assert.equal(crashSignatureDuplicatePackage(root, crashSignatureFromText(userspaceIps({ proc: "mdworker_shared" })), planned), "");
});
