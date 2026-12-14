// Shared reader for the concurrent Tart VM cap. Go owns the value (env override > lab-resources
// tart.max_concurrent > default); this helper only asks the binary, once per process.
import { spawnSync } from "node:child_process";
import path from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..");
let cached = null;

function defaultExec() {
  const bin = process.env.APPLEWORM_MEM_BIN || path.join(ROOT, "bin", "appleworm-mem");
  const r = spawnSync(bin, ["lab-resources", "-tart-max-concurrent"], { cwd: ROOT, encoding: "utf8", timeout: 10000 });
  if (r.error) throw r.error;
  if (r.status !== 0) throw new Error(`exit ${r.status}: ${String(r.stderr || "").trim().slice(0, 200)}`);
  return r.stdout;
}

export function tartMaxConcurrent({ exec = defaultExec, warn = (m) => console.error(m) } = {}) {
  if (cached !== null) return cached;
  let value = 1;
  try {
    const n = Number.parseInt(String(exec()).trim(), 10);
    if (Number.isInteger(n) && n >= 1) value = n;
    else warn(`WARN tart cap: unusable output from lab-resources -tart-max-concurrent; failing closed to 1`);
  } catch (e) {
    warn(`WARN tart cap: lab-resources -tart-max-concurrent failed (${String(e && e.message || e).slice(0, 160)}); failing closed to 1`);
  }
  cached = value;
  return cached;
}

export function resetTartMaxConcurrentCacheForTest() { cached = null; }
