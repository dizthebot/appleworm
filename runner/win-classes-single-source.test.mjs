// Pins the JS win-class copies to the single source config/win_classes.json so they cannot drift
// from each other or from the Go/Python copies (2026-10-23 drift-audit cluster #5; CLAUDE.md
// single-source-of-truth HARD RULE). Run: node runner/win-classes-single-source.test.mjs
import assert from "node:assert";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { WIN_CLASSES as MLX_WIN_CLASSES } from "./mlx-ondemand.mjs";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const cfg = JSON.parse(fs.readFileSync(path.join(ROOT, "config", "win_classes.json"), "utf8"));

// 1. mlx-ondemand's exported WIN_CLASSES is the config, not a hand-copy (this is what had drifted
// to 10 classes while the others moved to 18).
assert.deepStrictEqual(MLX_WIN_CLASSES, cfg.focus_classes,
  "runner/mlx-ondemand.mjs WIN_CLASSES drifted from config/win_classes.json");

// 2. Neither JS orchestrator re-introduces a hardcoded class-array literal; both read the config.
for (const f of ["hunt-orchestrator.mjs", "mlx-ondemand.mjs"]) {
  const src = fs.readFileSync(path.join(ROOT, "runner", f), "utf8");
  assert.ok(!/(const|export const) WIN_CLASSES = \[/.test(src),
    `${f} re-introduced a hardcoded WIN_CLASSES array literal`);
  assert.ok(src.includes("win_classes.json"),
    `${f} no longer reads the single source config/win_classes.json`);
}
const ho = fs.readFileSync(path.join(ROOT, "runner", "hunt-orchestrator.mjs"), "utf8");
assert.ok(/WIN_CLASS_CONFIG\.focus_classes/.test(ho) && /WIN_CLASS_CONFIG\.memcorrupt_classes/.test(ho),
  "hunt-orchestrator.mjs must derive WIN_CLASSES and MEMCORRUPT_CLASSES from the config");

// 3. Apple-paid classes (2026-11-11 reward loop) stay focusable.
for (const c of cfg.paid_floor) {
  assert.ok(cfg.focus_classes.includes(c) && !cfg.rotation_dropped.includes(c),
    `paid_floor class ${c} is not focusable`);
}
// 4. The crit/paid classes the 2026-11-11 crit-steer added are present (regression guard).
for (const c of ["kernel-memory-corruption", "sandbox-escape", "lifetime-uaf", "browser-sandbox-escape", "wireless-proximity-0click"]) {
  assert.ok(cfg.focus_classes.includes(c), `drift-audit #5 regression: ${c} dropped from focus_classes`);
}
console.log(`ok win-classes-single-source: ${cfg.focus_classes.length} focus classes, ${cfg.focus_frames.length} frames, JS copies pinned`);
