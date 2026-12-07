import fs from "node:fs";
import path from "node:path";
import { execFileSync } from "node:child_process";

// .git: on 2026-10-27 hunt children ran 20+ `git checkout -b` / `git commit` in the runtime repo
// (junk branches, an overseer lease swept into a hunter commit), so every overseer landing failed
// wrong-branch. Branch/commit/reset/stash all write .git; reads (status/log/diff) still work.
const PROTECTED_DIRS = [
  "runner", "scripts", "cmd", "internal", "skills", "config", "docs",
  "memory-snapshot", "usb-rce", ".git",
];
const PROTECTED_FILES = [
  "AGENTS.md", "CLAUDE.md", "Makefile", "go.mod", "go.sum",
  "package.json", "package-lock.json",
];

function canonicalPolicyPath(candidate) {
  const suffix = [];
  let cursor = path.resolve(candidate);
  while (!fs.existsSync(cursor)) {
    const parent = path.dirname(cursor);
    if (parent === cursor) break;
    suffix.unshift(path.basename(cursor));
    cursor = parent;
  }
  try {
    cursor = fs.realpathSync(cursor);
  } catch {}
  return path.join(cursor, ...suffix);
}

export function isHunterProtectedPath(root, candidate) {
  const canonicalRoot = fs.realpathSync(root);
  const target = canonicalPolicyPath(path.isAbsolute(candidate) ? candidate : path.join(canonicalRoot, candidate));
  for (const rel of PROTECTED_DIRS) {
    const protectedRoot = canonicalPolicyPath(path.join(canonicalRoot, rel));
    if (target === protectedRoot || target.startsWith(`${protectedRoot}${path.sep}`)) return true;
  }
  for (const rel of PROTECTED_FILES) {
    if (target === canonicalPolicyPath(path.join(canonicalRoot, rel))) return true;
  }
  return false;
}

export function hunterSourceWriteGate(root) {
  return (input) => {
    const tool = input?.tool_name;
    if (tool !== "Write" && tool !== "Edit") return {};
    const candidate = input?.tool_input?.file_path;
    if (candidate && isHunterRootStrayCreate(root, candidate)) {
      return {
        hookSpecificOutput: {
          hookEventName: "PreToolUse",
          permissionDecision: "deny",
          permissionDecisionReason: "HUNTER ROOT BOUNDARY: do not create new files at the runtime repo root; write artifacts under work/leads/<lead>/.",
        },
      };
    }
    if (!candidate || !isHunterProtectedPath(root, candidate)) return {};
    return {
      hookSpecificOutput: {
        hookEventName: "PreToolUse",
        permissionDecision: "deny",
        permissionDecisionReason: "HUNTER SOURCE BOUNDARY: hunt-cycle tools may write runtime artifacts only; route source/control-plane changes to the overseer.",
      },
    };
  };
}

// A hunt child must not create NEW top-level entries in the runtime root. Strays such as a 0-byte
// poc.pict, hs_err_pid*.log, or a `go build` binary there are not source, yet each one pins the
// doctor "runtime source dirty" WARN (and blocks deploy) until a human notices. Entries that already
// exist (work/, data/, logs/, .tmp/, ...) stay fully writable; only creation of a new direct child of
// the root is refused, so artifacts land under work/leads/<lead>/ where provenance tooling sees them.
export function isHunterRootStrayCreate(root, candidate) {
  if (!candidate) return false;
  const canonicalRoot = fs.realpathSync(root);
  const target = canonicalPolicyPath(path.isAbsolute(candidate) ? candidate : path.join(canonicalRoot, candidate));
  if (path.dirname(target) !== canonicalRoot) return false;
  return !fs.existsSync(target);
}

function sandboxRegexEscape(value) {
  return String(value).replace(/[.*+?^$(){}|[\]\\"]/g, "\\$&");
}

function sandboxQuote(value) {
  return `"${String(value).replaceAll("\\", "\\\\").replaceAll('"', '\\"')}"`;
}

export function hunterSourceSandboxProfile(root) {
  root = fs.realpathSync(root);
  const deny = [];
  for (const rel of PROTECTED_DIRS) {
    const target = path.join(root, rel);
    if (fs.existsSync(target)) deny.push(`(subpath ${sandboxQuote(target)})`);
  }
  for (const rel of PROTECTED_FILES) {
    const target = path.join(root, rel);
    if (fs.existsSync(target)) deny.push(`(literal ${sandboxQuote(target)})`);
  }
  // desktop-archive mixes curated source with generated build output. The existing end-of-cycle
  // guard covers that mixed tree without preventing legitimate generated artifacts.
  const rootChildren = `(regex #"^${sandboxRegexEscape(root)}/[^/]+$")`;
  return `(version 1)\n(allow default)\n(deny file-write* ${deny.join(" ")})\n(deny file-write-create ${rootChildren})\n`;
}

function memBin(root, env = process.env) {
  return env.APPLEWORM_MEM_BIN || path.join(root, "bin", "appleworm-mem");
}

export function subagentPolicyArgs(policy = {}) {
  if (!policy || !policy.role || !policy.category) return [];
  const args = [
    "subagent-policy", "check",
    "-role", String(policy.role),
    "-category", String(policy.category),
  ];
  const optional = [
    ["-agent", policy.agent],
    ["-maker", policy.maker],
    ["-checker", policy.checker],
    ["-depth", policy.depth],
    ["-active", policy.active],
    ["-max-depth", policy.maxDepth],
    ["-max-concurrent", policy.maxConcurrent],
  ];
  for (const [flag, value] of optional) {
    if (value === undefined || value === null || value === "") continue;
    args.push(flag, String(value));
  }
  return args;
}

export function enforceSubagentPolicy(root, env = process.env, policy = null) {
  const args = subagentPolicyArgs(policy);
  if (!args.length) return { enforced: false };
  const bin = memBin(root, env);
  try {
    const out = execFileSync(bin, args, {
      cwd: root,
      env,
      encoding: "utf8",
      timeout: Number(env.APPLEWORM_SUBAGENT_POLICY_TIMEOUT_MS || 10000),
      maxBuffer: 1024 * 1024,
    });
    return { enforced: true, allowed: true, detail: out.trim() };
  } catch (e) {
    const detail = String(e.stdout || e.stderr || e.message || "subagent policy denied").trim();
    throw new Error(`SUBAGENT POLICY DENIED: ${detail}`);
  }
}

export const HUNTER_SOURCE_SANDBOX_ENV = "APPLEWORM_HUNTER_SOURCE_SANDBOX";
export const HUNTER_SOURCE_SANDBOX_ENFORCED = "enforced";

export function hunterSandboxCommand(root, command, args = [], env = process.env, policy = null) {
  const policyDecision = enforceSubagentPolicy(root, env, policy);
  if (env.APPLEWORM_DISABLE_HUNTER_SOURCE_SANDBOX === "1" || process.platform !== "darwin") {
    return { command, args, enforced: false, policy: policyDecision };
  }
  const sandboxExec = "/usr/bin/sandbox-exec";
  if (!fs.existsSync(sandboxExec)) return { command, args, enforced: false, policy: policyDecision };
  // The protected-source profile carries deny rules, and macOS refuses sandbox_apply from a
  // process already confined by such a profile (sandbox-exec exits 71 "sandbox_apply: Operation
  // not permitted"; reproduced 2026-10-08 on runtime-host.example 26A434). Every nested sandbox-exec
  // denied baseline a hunt child runs therefore fails for an APPLEWORM-internal reason, and hunters
  // recorded it as an external host-policy park that no resource delta could ever clear. Export
  // the posture as a structured env field so appleworm-mem records it in host_env and the lease gate
  // can tell this self-inflicted block from a real host policy.
  return {
    command: sandboxExec,
    args: ["-p", hunterSourceSandboxProfile(root), "/usr/bin/env", `${HUNTER_SOURCE_SANDBOX_ENV}=${HUNTER_SOURCE_SANDBOX_ENFORCED}`, command, ...args],
    enforced: true,
    policy: policyDecision,
  };
}
