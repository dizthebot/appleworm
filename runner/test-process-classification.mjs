#!/usr/bin/env node
// Regression: resourcePosture classified processes by regex over the WHOLE command line. Hunter cycles run as
// `rtk proxy claude -p <prompt>` / `claude -p <prompt>`, and the prompt names `./bin/appleworm-mem verify-vm`,
// `tart run`, `clang`, `go test`, `afl-fuzz` and `mlx_lm.server`. Every active hunt cycle therefore counted as
// phantom VM/build/fuzz work (live 2026-12-14: verify_vm=13 build=10 with one real VM), which kept the overseer
// in a permanent resource-throttled preflight (13 checks skipped or trimmed in 301 passes) and trimmed the
// hunter worker cap under load. Classification must key off the executable (argv0) and its subcommand only.
import assert from "node:assert/strict";
import { resourcePosture } from "./adaptive-control.mjs";

const prompt = "WORK ORDER: run ./bin/appleworm-mem verify-vm -lead x -poc work/p; then /opt/homebrew/bin/tart run vm-1; tart clone a b; afl-fuzz -i in; honggfuzz; xcodebuild; swiftc a.swift; clang -c a.c; go test ./...; go build ./cmd/x; python -m mlx_lm.server --model q; mlx_lm.server";
const phantom = [
  `/Users/u/.local/bin/rtk proxy /Users/u/.local/bin/claude -p ${prompt}`,
  `/Users/u/.local/bin/claude -p ${prompt}`,
  `node runner/hunt-orchestrator.mjs ${prompt}`,
  `/bin/zsh -c ${prompt}`,
].join("\n");
const quiet = resourcePosture({ ncpu: 12, load1: 4, freeGB: 20, diskFreeGB: 100 }, { processText: phantom, maxWorkers: 7, memPerWorkerGB: 3 });
assert.deepEqual(
  { verify_vm: quiet.counts.verify_vm, fuzzing: quiet.counts.fuzzing, build: quiet.counts.build, mlx: quiet.counts.mlx },
  { verify_vm: 0, fuzzing: 0, build: 0, mlx: 0 },
  "prompt text inside a wrapper/agent argv must never count as heavy local work",
);
assert.equal(quiet.mode, "frontier");

const real = [
  "/Users/u/repo/bin/appleworm-mem verify-vm -lead x -poc work/p",
  "./bin/appleworm-mem verify-vm -lead y",
  "/opt/homebrew/bin/tart run appleworm-vm-123",
  "tart clone base appleworm-vm-9",
  "/opt/homebrew/bin/tart list",
  "afl-fuzz -i seeds -o out -- ./target @@",
  "/bin/bash scripts/run-afl-frida-parser.sh png",
  "/Users/u/src/jackalope/build/fuzzer -in in -out out",
  "/usr/bin/clang++ -c a.cc",
  "/opt/homebrew/bin/go build ./cmd/appleworm-mem",
  "go test ./internal/...",
  "/opt/homebrew/bin/go vet ./...",
  "python3 -m mlx_lm.server --model qwen",
  "mlx_lm.server --model qwen",
  "node runner/mlx-ondemand.mjs",
].join("\n");
const busy = resourcePosture({ ncpu: 12, load1: 4, freeGB: 20, diskFreeGB: 100 }, { processText: real, maxWorkers: 7, memPerWorkerGB: 3 });
assert.equal(busy.counts.verify_vm, 4, "two verify-vm runs + tart run + tart clone (tart list is not a VM run)");
assert.equal(busy.counts.fuzzing, 3, "afl-fuzz + fuzz script + jackalope fuzzer");
assert.equal(busy.counts.build, 3, "clang++ + go build + go test (go vet is not a build)");
assert.equal(busy.counts.mlx, 2, "python -m mlx_lm.server + mlx_lm.server entry point");
console.log("test-process-classification: ok");
