#!/usr/bin/env node
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { ipadosVariantCoverage, macosVariantCoverage } from "./pipeline-metrics.mjs";

// Build strings here are real-shaped (<darwinMajor><letter><number>) and ordered
// newest-first, because pair readiness is derived from the build itself: an unparsable or
// inverted adjacency is an inadmissible pair and is excluded from the coverage denominator
// (see variantPairAdmissibility in pipeline-metrics.mjs). Placeholder names like "OLD"/"NEW"
// no longer stand in for builds.

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-pipeline-kernel-arch-"));

function writeMachO64(file, cpuType) {
  const header = Buffer.alloc(32);
  header.writeUInt32LE(0xfeedfacf, 0);
  header.writeUInt32LE(cpuType, 4);
  header.writeUInt32LE(0, 8);
  header.writeUInt32LE(2, 12);
  fs.writeFileSync(file, header);
}

function resetTargets(rows) {
  fs.writeFileSync(path.join(tmp, "data", "intel", "macos_variant_targets.json"), JSON.stringify(rows));
}

fs.mkdirSync(path.join(tmp, "data", "intel"), { recursive: true });
fs.mkdirSync(path.join(tmp, "work", "variant-kernel", "25G72"), { recursive: true });
fs.mkdirSync(path.join(tmp, "work", "variant-kernel", "25G83"), { recursive: true });
fs.mkdirSync(path.join(tmp, "work", "variant-kernel", "25G76"), { recursive: true });

writeMachO64(path.join(tmp, "work", "variant-kernel", "25G72", "kernelcache.release.test"), 0x0100000c);
writeMachO64(path.join(tmp, "work", "variant-kernel", "25G83", "kernel.live"), 0x01000007);
writeMachO64(path.join(tmp, "work", "variant-kernel", "25G76", "kernel.live"), 0x01000007);
writeMachO64(path.join(tmp, "work", "variant-kernel", "25G76", "kernelcache.release.test"), 0x0100000c);

resetTargets([
  { version: "test-new", build: "25G83", title: "macOS test invalid" },
  { version: "test-old", build: "25G72", title: "macOS test valid" },
]);

const coverage = macosVariantCoverage(tmp);
assert.equal(coverage.kernel_present_inputs, 2, "both kernel files should be present");
assert.equal(coverage.kernel_inputs, 1, "only arm64/arm64e kernel input should count as valid");
assert.equal(coverage.kernel_invalid_inputs, 1, "non-arm64 Mach-O should be counted invalid");
assert.equal(coverage.kernel_ready_pairs, 0, "pair with invalid side must not be ready");
assert.match(coverage.targets.find((t) => t.build === "25G83").kernel_reason, /arch-invalid/);

const mobileTmp = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-pipeline-kernel-platform-"));
fs.mkdirSync(path.join(mobileTmp, "data", "intel"), { recursive: true });
fs.mkdirSync(path.join(mobileTmp, "ipsw-ios", "26.6"), { recursive: true });
fs.mkdirSync(path.join(mobileTmp, "ipsw-ipados", "26.6"), { recursive: true });
fs.writeFileSync(path.join(mobileTmp, "ipsw-ios", "26.6", "iPhone17,1_26.6_23G71_Restore.ipsw"), "iphone");
fs.writeFileSync(path.join(mobileTmp, "ipsw-ipados", "26.6", "iPad_Pro_M4_26.6_23G71_Restore.ipsw"), "ipad");
process.env.APPLEWORM_IOS_IPSW_ROOT = path.join(mobileTmp, "ipsw-ios");
process.env.APPLEWORM_IPADOS_IPSW_ROOT = path.join(mobileTmp, "ipsw-ipados");
fs.writeFileSync(path.join(mobileTmp, "data", "intel", "ipados_variant_targets.json"), JSON.stringify([
  { version: "26.6", build: "23G71", title: "iPadOS raw IPSW", device: "iPad16,6" },
  { version: "26.5", build: "23F77", title: "iPadOS test", device: "iPad16,6" },
]));
fs.mkdirSync(path.join(mobileTmp, "work", "variant-kernel-ipados", "23F77", "23F77__iPhone17,1"), { recursive: true });
writeMachO64(path.join(mobileTmp, "work", "variant-kernel-ipados", "23F77", "23F77__iPhone17,1", "kernelcache.release.test"), 0x0100000c);
fs.mkdirSync(path.join(mobileTmp, "work", "variant-kernel-ipados", "diff"), { recursive: true });
fs.writeFileSync(
  path.join(mobileTmp, "work", "variant-kernel-ipados", "diff", "23F77__23G71.txt"),
  "# appleworm-kernel-variant-diff\nKERNEL_FUNC_DIFF_SYMBOLIZED=0 old_symbol_filesets=0 new_symbol_filesets=0\nKERNEL_FILESET_ENTRY_DELTA=26 fileset_compared=302\n"
);
const ipadosCoverage = ipadosVariantCoverage(mobileTmp);
assert.equal(ipadosCoverage.kernel_present_inputs, 1, "cross-device kernelcache is present but invalid");
assert.equal(ipadosCoverage.kernel_inputs, 0, "iPhone kernelcache must not count for iPadOS");
assert.equal(ipadosCoverage.kernel_ready_pairs, 0, "missing/invalid iPadOS kernel inputs must not make a ready pair");
assert.equal(ipadosCoverage.kernel_diffed_pairs, 0, "stale diff artifacts must not count without current valid kernel inputs");
assert.equal(ipadosCoverage.pairs[0].kernel_diffed, false, "pair-level diff coverage must require current valid kernel inputs");
assert.equal(
  ipadosCoverage.targets.find((t) => t.build === "23G71").input_path,
  path.join(mobileTmp, "ipsw-ipados", "26.6", "iPad_Pro_M4_26.6_23G71_Restore.ipsw"),
  "iPadOS metrics must prefer the iPadOS IPSW root and iPad* basename"
);
assert.doesNotMatch(
  ipadosCoverage.targets.find((t) => t.build === "23G71").input_path,
  /ipsw-ios|iPhone/,
  "iPadOS metrics must not count iOS IPSWs as usable iPadOS inputs"
);
assert.match(ipadosCoverage.targets.find((t) => t.build === "23F77").kernel_reason, /platform-mismatch/);

resetTargets([
  { version: "test-new", build: "25G76", title: "macOS mixed" },
  { version: "test-old", build: "25G72", title: "macOS test valid" },
]);

const mixedCoverage = macosVariantCoverage(tmp);
assert.equal(
  mixedCoverage.targets.find((t) => t.build === "25G76").kernel_arch_valid,
  true,
  "valid staged kernelcache must win over stale invalid symlink"
);
assert.equal(mixedCoverage.kernel_ready_pairs, 1, "mixed input with one valid arm64 kernel should be pair-ready");
assert.equal(mixedCoverage.kernel_diffed_pairs, 0, "staging alone must not count as kernel analysis");

const diffDir = path.join(tmp, "work", "variant-kernel", "diff");
fs.mkdirSync(diffDir, { recursive: true });
const pairArtifact = path.join(diffDir, "25G72__25G76.txt");
fs.writeFileSync(pairArtifact, "not a producer artifact\n");
assert.equal(
  macosVariantCoverage(tmp).kernel_diffed_pairs,
  0,
  "an arbitrary or truncated file must not count as a completed kernel diff"
);
// The producer header alone is NOT coverage. Measured 2026-09-02: four iOS/iPadOS
// artifacts carried this header over `# old=0 new=0 common text funcs`, because every
// shipped iOS/iPadOS kernelcache is stripped, and the guard read `kernel_diffed_pairs 4/4
// ok` over zero analyzed functions. An artifact predating the symbolization trailer cannot
// prove it analyzed anything, so it is neither counted nor excused: it stays non-terminal
// and the producer recomputes it.
fs.writeFileSync(pairArtifact, "# appleworm-kernel-variant-diff\n# provenance follows\n");
const preTrailer = macosVariantCoverage(tmp);
assert.equal(preTrailer.kernel_diffed_pairs, 0, "header without a symbolization trailer is not analysis");
assert.equal(preTrailer.kernel_unsymbolized_pairs, 0, "an untyped artifact is unknown, not proven unanalyzable");
assert.equal(preTrailer.kernel_analyzable_pairs, 1);

// Symbol-free is NOT terminal on its own. The producer runs TWO attribution routes: the
// symbol-table route (`KERNEL_FUNC_DIFF_SYMBOLIZED`) and the LC_FILESET_ENTRY route
// (`KERNEL_FILESET_ENTRY_DELTA`, scripts/variant-kernel-diff.py:248), which reads per-kext
// __TEXT_EXEC size deltas out of the load commands with no symbol table at all. An artifact
// that reports only the symbol trailer predates the fileset route: the second route is
// UNKNOWN, not empty, so the pair is non-terminal and the producer recomputes it. Counting
// it unsymbolized here would retire analyzable work on a stale artifact.
fs.writeFileSync(
  pairArtifact,
  "# appleworm-kernel-variant-diff\n# old=0 new=0 common text funcs; 0 GREW\nKERNEL_FUNC_DIFF_SYMBOLIZED=0 old_symbol_filesets=0 new_symbol_filesets=0\nXNU_CORE_UNANALYZED=0\n"
);
const legacyStripped = macosVariantCoverage(tmp);
assert.equal(legacyStripped.kernel_diffed_pairs, 0, "an unsymbolized pair must never count as diffed");
assert.equal(
  legacyStripped.kernel_unsymbolized_pairs,
  0,
  "a pre-fileset-trailer artifact leaves the second route unknown, so the pair is not proven unanalyzable"
);
assert.equal(legacyStripped.kernel_analyzable_pairs, 1, "unknown second route keeps the pair in the analyzable denominator");
assert.equal(legacyStripped.pairs[0].kernel_unsymbolized, false);

// BOTH routes reported and BOTH empty: now the pair is terminal. Counted as zero analysis,
// excluded from the analyzable denominator, never folded into diffed.
fs.writeFileSync(
  pairArtifact,
  "# appleworm-kernel-variant-diff\n# old=0 new=0 common text funcs; 0 GREW\nKERNEL_FUNC_DIFF_SYMBOLIZED=0 old_symbol_filesets=0 new_symbol_filesets=0\nKERNEL_FILESET_ENTRY_DELTA=0 fileset_compared=302\nXNU_CORE_UNANALYZED=0\n"
);
const strippedCoverage = macosVariantCoverage(tmp);
assert.equal(strippedCoverage.kernel_diffed_pairs, 0, "an unsymbolized pair must never count as diffed");
assert.equal(strippedCoverage.kernel_unsymbolized_pairs, 1, "the unanalyzable pair must be named, not hidden");
assert.equal(strippedCoverage.kernel_analyzable_pairs, 0);
assert.equal(strippedCoverage.pairs[0].kernel_unsymbolized, true);
assert.equal(strippedCoverage.kernel_xnu_core_analyzed_pairs, 0, "XNU_CORE_UNANALYZED=0 on an empty image is not analysis");

// Opposite edge for the same artifact shape: symbols still absent, but the fileset route
// attributed changed kexts. That is real analysis and must admit the pair as diffed, and it
// must clear the unsymbolized label so a covered pair is never reported as dead.
fs.writeFileSync(
  pairArtifact,
  "# appleworm-kernel-variant-diff\n# old=0 new=0 common text funcs; 0 GREW\nKERNEL_FUNC_DIFF_SYMBOLIZED=0 old_symbol_filesets=0 new_symbol_filesets=0\nKERNEL_FILESET_ENTRY_DELTA=26 fileset_compared=302\n"
);
const filesetCoverage = macosVariantCoverage(tmp);
assert.equal(filesetCoverage.kernel_diffed_pairs, 1, "symbol-free fileset attribution is analysis and must count as diffed");
assert.equal(filesetCoverage.pairs[0].kernel_diffed, true);
assert.equal(filesetCoverage.kernel_unsymbolized_pairs, 0, "a fileset-attributed pair is not unanalyzable");
assert.equal(
  filesetCoverage.kernel_xnu_core_analyzed_pairs,
  0,
  "XNU-core analysis is symbol-keyed: the fileset route must not grant it"
);

// Opposite edge: a symbolized artifact still counts, and a kext-only one still fails the
// XNU-core check.
fs.writeFileSync(
  pairArtifact,
  "# appleworm-kernel-variant-diff\nKERNEL_FUNC_DIFF_SYMBOLIZED=1 old_symbol_filesets=353 new_symbol_filesets=353\n"
);
const diffedCoverage = macosVariantCoverage(tmp);
assert.equal(diffedCoverage.kernel_diffed_pairs, 1, "symbolized producer artifact must admit the analyzed pair");
assert.equal(diffedCoverage.pairs[0].kernel_diffed, true);
assert.equal(diffedCoverage.kernel_unsymbolized_pairs, 0);
assert.equal(diffedCoverage.kernel_xnu_core_analyzed_pairs, 0, "kext-only artifact must not count as XNU-core analysis");

fs.writeFileSync(
  pairArtifact,
  "# appleworm-kernel-variant-diff\nKERNEL_FUNC_DIFF_SYMBOLIZED=1 old_symbol_filesets=353 new_symbol_filesets=353\nXNU_CORE_CALLSEQ_REGIONS_CHANGED=0\n"
);
const xnuCoverage = macosVariantCoverage(tmp);
assert.equal(xnuCoverage.kernel_xnu_core_analyzed_pairs, 1, "structured callseq marker must count as XNU-core analysis");
assert.equal(xnuCoverage.pairs[0].kernel_xnu_core_analyzed, true);
// Guard-blind distinction: a callseq-only artifact was produced by a pre-guard differ build.
// It is XNU-core-analyzed but carries no GUARD channel, so it must NOT count as guard coverage
// for the "improved bounds checking" CVE class.
assert.equal(xnuCoverage.kernel_guard_channel_pairs, 0, "a callseq-only (guard-blind) artifact must not count as guard coverage");
assert.equal(xnuCoverage.pairs[0].kernel_guard_channel, false);

fs.writeFileSync(
  pairArtifact,
  "# appleworm-kernel-variant-diff\nKERNEL_FUNC_DIFF_SYMBOLIZED=1 old_symbol_filesets=353 new_symbol_filesets=353\nXNU_CORE_GUARD_WRITE_CLASS=1\n",
);
const guardCoverage = macosVariantCoverage(tmp);
assert.equal(guardCoverage.kernel_xnu_core_analyzed_pairs, 1, "structured guard marker must count as XNU-core analysis");
assert.equal(guardCoverage.pairs[0].kernel_xnu_core_analyzed, true);
// Opposite edge: an artifact carrying a GUARD line was produced by a guard-aware differ and
// must count as guard coverage even when the guard count itself is 0.
assert.equal(guardCoverage.kernel_guard_channel_pairs, 1, "a GUARD-channel artifact must count as guard coverage");
assert.equal(guardCoverage.pairs[0].kernel_guard_channel, true);

// User-copy redaction channel: an information-disclosure fix adds a user-copy sink without
// changing exports, guards, or auth calls. A usercopy-only artifact must still count as
// XNU-core-analyzed so redaction-class CVE rows do not stay needs-diff forever.
fs.writeFileSync(
  pairArtifact,
  "# appleworm-kernel-variant-diff\nKERNEL_FUNC_DIFF_SYMBOLIZED=1 old_symbol_filesets=353 new_symbol_filesets=353\nXNU_CORE_USERCOPY_ANCHORS=1\n",
);
const usercopyCoverage = macosVariantCoverage(tmp);
assert.equal(usercopyCoverage.kernel_xnu_core_analyzed_pairs, 1, "structured usercopy-redaction marker must count as XNU-core analysis");
assert.equal(usercopyCoverage.pairs[0].kernel_xnu_core_analyzed, true);
// The usercopy channel is not the guard channel; guard coverage must stay 0.
assert.equal(usercopyCoverage.kernel_guard_channel_pairs, 0, "a usercopy-only artifact must not count as guard coverage");
assert.equal(usercopyCoverage.pairs[0].kernel_guard_channel, false);

// A callseq marker on an unsymbolized artifact is vacuous by construction and must not
// resurrect the false green through the XNU-core metric.
fs.writeFileSync(
  pairArtifact,
  "# appleworm-kernel-variant-diff\nKERNEL_FUNC_DIFF_SYMBOLIZED=0 old_symbol_filesets=0 new_symbol_filesets=0\nXNU_CORE_CALLSEQ_REGIONS_CHANGED=0\n"
);
assert.equal(
  macosVariantCoverage(tmp).kernel_xnu_core_analyzed_pairs,
  0,
  "an XNU-core marker on an unsymbolized image must not count as analysis"
);

// A GUARD marker on an unsymbolized artifact is likewise vacuous: no symbols means the
// differ could not attribute anything, so guard coverage must stay 0.
fs.writeFileSync(
  pairArtifact,
  "# appleworm-kernel-variant-diff\nKERNEL_FUNC_DIFF_SYMBOLIZED=0 old_symbol_filesets=0 new_symbol_filesets=0\nXNU_CORE_GUARD_WRITE_CLASS=1\n"
);
assert.equal(
  macosVariantCoverage(tmp).kernel_guard_channel_pairs,
  0,
  "a GUARD marker on an unsymbolized image must not count as guard coverage"
);

console.log("ok: pipeline metrics validates kernel architecture and symbolization-backed diff coverage");
