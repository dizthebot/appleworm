#!/usr/bin/env node
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFileSync } from "node:child_process";

import { buildScratchReapCommand } from "./scratch-reaper.mjs";

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-scratch-reaper-"));
try {
  const work = path.join(tmp, "work");
  const protectedRoots = [
    "variant-kernel",
    "variant-kernel-ios",
    "variant-kernel-ipados",
    "variant-diff",
    "variant-diff-ios",
    "variant-diff-ipados",
  ];
  for (const root of protectedRoots) {
    const dir = path.join(work, root, "BUILD");
    fs.mkdirSync(dir, { recursive: true });
    fs.writeFileSync(path.join(dir, "staged.bin"), Buffer.alloc(26 * 1024 * 1024, 0x41));
  }

  const disposable = path.join(work, "ordinary-scratch");
  fs.mkdirSync(disposable, { recursive: true });
  const disposableFile = path.join(disposable, "stale.bin");
  fs.writeFileSync(disposableFile, Buffer.alloc(26 * 1024 * 1024, 0x42));

  const old = new Date(Date.now() - 2 * 60 * 60 * 1000);
  for (const root of protectedRoots) {
    fs.utimesSync(path.join(work, root, "BUILD", "staged.bin"), old, old);
  }
  fs.utimesSync(disposableFile, old, old);

  const command = buildScratchReapCommand(work, false);
  assert.doesNotMatch(command, /\s-delete(?:\s|$)/, "scratch reaper must not use find -delete with protected prunes");
  execFileSync("/bin/sh", ["-c", command]);

  for (const root of protectedRoots) {
    assert.ok(
      fs.existsSync(path.join(work, root, "BUILD", "staged.bin")),
      `${root} staged input must survive runner scratch reaping`,
    );
  }
  assert.equal(fs.existsSync(disposableFile), false, "ordinary stale scratch must still be reaped");
  assert.equal(fs.existsSync(disposable), false, "empty ordinary scratch directories must be reaped");
  console.log("scratch reaper variant asset regression: PASS");
} finally {
  fs.rmSync(tmp, { recursive: true, force: true });
}
