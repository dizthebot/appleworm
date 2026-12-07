import fs from "node:fs";
import os from "node:os";
import path from "node:path";

function positiveInt(value, fallback) {
  const n = Number(value);
  return Number.isFinite(n) && n > 0 ? Math.floor(n) : fallback;
}

function positiveFloat(value, fallback) {
  const n = Number(value);
  return Number.isFinite(n) && n > 0 ? n : fallback;
}

function uniqueExistingDirs(dirs) {
  const seen = new Set();
  const out = [];
  for (const dir of dirs) {
    const resolved = path.resolve(String(dir || ""));
    if (!resolved || seen.has(resolved)) continue;
    seen.add(resolved);
    try {
      if (fs.statSync(resolved).isDirectory()) out.push(resolved);
    } catch {
      // Missing debug dirs are normal on fresh hosts.
    }
  }
  return out;
}

function safeDebugDir(dir) {
  const base = path.basename(dir);
  const parent = path.basename(path.dirname(dir));
  return (base === "debug" && parent === ".claude") || base === "claude-debug";
}

export function claudeDebugDirs({ root = process.cwd(), home = os.homedir() } = {}) {
  const explicit = String(process.env.APPLEWORM_CLAUDE_DEBUG_DIRS || "")
    .split(":")
    .map((s) => s.trim())
    .filter(Boolean);
  return uniqueExistingDirs([
    ...explicit,
    process.env.APPLEWORM_CLAUDE_DEBUG_DIR || path.join(root, "logs", "claude-debug"),
    path.join(home, ".claude", "debug"),
  ]);
}

export function pruneClaudeDebugLogs({
  root = process.cwd(),
  home = os.homedir(),
  keep = positiveInt(process.env.APPLEWORM_CLAUDE_DEBUG_PREFLIGHT_KEEP, 80),
  capMB = positiveInt(process.env.APPLEWORM_CLAUDE_DEBUG_PREFLIGHT_CAP_MB, 32),
  ageDays = positiveFloat(process.env.APPLEWORM_CLAUDE_DEBUG_PREFLIGHT_AGE_D, 1),
  now = Date.now(),
} = {}) {
  const capBytes = capMB * 1024 * 1024;
  const ageMs = ageDays * 24 * 3600 * 1000;
  const result = { scanned: 0, removed: 0, bytesRemoved: 0, dirs: [] };
  for (const dir of claudeDebugDirs({ root, home })) {
    if (!safeDebugDir(dir)) continue;
    let entries = [];
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true })
        .filter((entry) => entry.isFile())
        .map((entry) => {
          const file = path.join(dir, entry.name);
          const st = fs.statSync(file);
          return { file, mtimeMs: st.mtimeMs, size: st.size };
        });
    } catch {
      continue;
    }
    entries.sort((a, b) => b.mtimeMs - a.mtimeMs);
    let total = entries.reduce((sum, entry) => sum + entry.size, 0);
    result.scanned += entries.length;
    result.dirs.push(dir);
    const removedFiles = new Set();
    const removeEntry = (entry) => {
      if (removedFiles.has(entry.file)) return false;
      try {
        fs.rmSync(entry.file, { force: true });
        removedFiles.add(entry.file);
        result.removed += 1;
        result.bytesRemoved += entry.size;
        total = Math.max(0, total - entry.size);
        return true;
      } catch {
        return false;
      }
    };
    entries.forEach((entry, idx) => {
      const stale = now - entry.mtimeMs > ageMs;
      const overKeep = idx >= keep;
      if (!stale && !overKeep) return;
      removeEntry(entry);
    });
    for (const entry of [...entries].reverse()) {
      if (total <= capBytes) break;
      removeEntry(entry);
    }
  }
  return result;
}
