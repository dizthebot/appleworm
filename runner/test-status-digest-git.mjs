#!/usr/bin/env node
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import vm from "node:vm";
import { fileURLToPath } from "node:url";
import { readLogTailLines } from "./log-tail.mjs";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const source = fs.readFileSync(path.join(root, "runner", "status-digest.mjs"), "utf8");
const start = source.indexOf("function lines(");
const end = source.indexOf("const YIELD_QUEUE_TIMEOUT_MS", start);
assert.ok(start >= 0 && end > start, "could not locate status-digest git helper block");

const statusResponses = [
	[
		"?? internal/huntstrategy/learning/zz_overseer_gateaudit_test.go",
		" M data/learning/suppress.json",
		" M data/learning/coverage.json",
		" M data/learning/strategy.json",
		" M bin/appleworm-mem",
		"?? logs/status-digest.tmp",
		"?? __handlers__/generated.js",
		"?? work/status-digest/tmp",
		"?? submissions/generated/PACKAGE_STATUS.json",
		"?? node_modules/pkg/index.js",
		"?? cmd/appleworm-mem/data/tmp.json",
		"?? internal/leadindex/data/tmp.json",
		"?? internal/slackbot/data/tmp.json",
		"?? .cache/probe",
		"?? .gocache-overseer/ab/cdef-d",
	].join("\n"),
	"",
];
const calls = [];
const context = {
	fs,
	readLogTailLines,
	ROOT: fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-status-digest-test-")),
	path,
	statusResponses,
	calls,
	MEM: "/mock/appleworm-mem",
	initial: null,
	reconciled: null,
	kept: null,
	doctorCalls: 0,
	resolvedFromCleanGit: null,
	embeddedDigest: null,
	realDigest: null,
	sh: (cmd, args = [], opts = {}) => {
		calls.push([cmd, ...args].join(" "));
		if (cmd === context.MEM && args[0] === "runtime-dirty-filter") {
			const runtimeDirs = [
				".cache",
				".gocache",
				".gocache-overseer",
				"__handlers__",
				"bin",
				"logs",
				"work",
				"submissions",
				"node_modules",
				"cmd/appleworm-mem/data",
				"internal/leadindex/data",
				"internal/slackbot/data",
			];
			const runtimeFiles = new Set([
				"data/intel/apple_research_intel.json",
				"data/intel/apple_research_refresh_ledger.json",
				"data/learning/coverage.json",
				"data/learning/strategy.json",
				"data/learning/knowledge.json",
				"data/learning/findings.jsonl",
			]);
			return String(opts.input || "").split("\n").filter((line) => {
				let p = line.trimEnd();
				if (!p.trim()) return false;
				if (p.length > 3 && p[2] === " ") p = p.slice(3).trim();
				else {
					p = p.trim();
					if (p.length > 2 && p[1] === " ") p = p.slice(2).trim();
				}
				const moved = p.lastIndexOf(" -> ");
				if (moved >= 0) p = p.slice(moved + 4).trim();
				p = p.replace(/^"|"$/g, "").replace(/^\.\//, "");
				return !runtimeDirs.some((dir) => p === dir || p.startsWith(`${dir}/`))
					&& !runtimeFiles.has(p);
			}).join("\n");
		}
		if (cmd === "git" && args[0] === "status") return context.statusResponses.shift() ?? "";
		if (cmd === "git" && args[0] === "rev-parse") return "abc123";
		if (cmd === "git" && args[0] === "rev-list") return "0";
		return "";
	},
};

fs.writeFileSync(
	path.join(context.ROOT, "hunt.log"),
	[
		"[stderr] {\"metrics\":{\"hunter\":{\"line\":\"[digest 61m run=stale-run uptime=740m] 0 completed cycles, active=0, launched=167, providers=claude:capped/k3:cooldown/codex:auth-dead/mlx:ok\"}}}",
	].join("\n") + "\n",
);

vm.createContext(context);
vm.runInContext(`${source.slice(start, end)}
initial = gitState();
reconciled = reconcileGitWithDoctor(initial, { key: ["[PASS] runtime source dirty - clean"] });
kept = reconcileGitWithDoctor({ head: "abc123", dirty_count: 1, dirty: ["?? real.js"], ahead: 0 }, { key: ["[WARN] runtime source dirty - 1 row"] });
resolvedFromCleanGit = resolveDoctorState({
	git: { head: "abc123", dirty_count: 0, dirty: [], ahead: 0 },
	selfAudit: {
		healthy: false,
		active: false,
		source: "self-audit",
		warn: ["[WARN] appleworm-mem WARN: [WARN] 3 dirty/untracked runner/status-digest.mjs; scripts/test-control-plane-glue.sh; runner/test-status-digest-live-work.mjs"],
		key: ["[WARN] appleworm-mem WARN: [WARN] 3 dirty/untracked runner/status-digest.mjs; scripts/test-control-plane-glue.sh; runner/test-status-digest-live-work.mjs"],
	},
	doctor: () => {
		doctorCalls++;
		return { healthy: true, active: false, warn: [], key: ["[PASS] runtime source dirty - clean"] };
	},
});
embeddedDigest = lastDigest();
fs.appendFileSync(path.join(ROOT, "hunt.log"), "[digest 2m run=current-run uptime=2m] 1 completed cycles, active=0, launched=1, providers=claude:capped/k3:cooldown/codex:ok/mlx:ok\\n");
realDigest = lastDigest();
`, context);

assert.ok(context.calls.includes("git update-index -q --refresh"), "gitState should refresh the index before status");
assert.ok(context.calls.includes("/mock/appleworm-mem runtime-dirty-filter"), "status digest must delegate dirty filtering to appleworm-mem");
assert.equal(context.initial.dirty_count, 2, "initial gitState should keep real source rows and curated gated ledgers");
assert.equal(JSON.stringify(context.initial.dirty), JSON.stringify(["?? internal/huntstrategy/learning/zz_overseer_gateaudit_test.go", "M data/learning/suppress.json"]));
assert.equal(context.reconciled.dirty_count, 0, "doctor-clean should force one fresh git sample before reporting dirty");
assert.equal(JSON.stringify(context.reconciled.dirty_transient), JSON.stringify(["?? internal/huntstrategy/learning/zz_overseer_gateaudit_test.go", "M data/learning/suppress.json"]));
assert.equal(context.kept.dirty_count, 1, "non-clean doctor state must not clear dirty source");
assert.equal(context.doctorCalls, 0, "clean current git must suppress stale self-audit dirty without invoking slow doctor");
assert.equal(context.resolvedFromCleanGit.healthy, true, "stale self-audit dirty should become healthy when current filtered git is clean");
assert.equal(context.embeddedDigest.window_min, 0, "quoted digest telemetry must not become operator status");
assert.equal(context.embeddedDigest.providers, "", "quoted provider state must not drive status digest resource posture");
assert.equal(context.realDigest.window_min, 2, "real line-anchored digest should still be parsed");
assert.equal(context.realDigest.providers, "providers=claude:capped/k3:cooldown/codex:ok/mlx:ok");

console.log("ok: status digest git reconciliation");
