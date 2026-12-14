// Typed chain positions for the hunter work order. The valid values for `appleworm-mem observe
// -requires / -grants / -grant-rung` are owned by the Go binary (learning.PositionVocabulary and the ips
// rung ladder); they are read from `observe -h` usage text here and never re-typed in JS.
import { spawnSync } from "node:child_process";

const TTL_MS = 10 * 60 * 1000;
const cache = new Map();

const FLAGS = { requires: "requires", grants: "grants", grantRung: "grant-rung", grantCapability: "grant-capability", requiresCapability: "requires-capability" };

export function parseObserveTypedEnums(usage) {
  const out = { requires: [], grants: [], grantRung: [], grantCapability: [], requiresCapability: [] };
  const lines = String(usage || "").split("\n");
  for (let i = 0; i < lines.length; i++) {
    const m = lines[i].match(/^\s*-([a-z-]+)\s+string\s*$/);
    if (!m) continue;
    const key = Object.keys(FLAGS).find((k) => FLAGS[k] === m[1]);
    if (!key) continue;
    const desc = lines[i + 1] || "";
    const tail = desc.slice(desc.lastIndexOf(": ") + 2).trim();
    const values = tail.split("|").map((v) => v.trim()).filter(Boolean);
    if (values.length > 1) out[key] = values;
  }
  return out;
}

export function loadObserveTypedEnums(memBin, { exec = null, now = Date.now } = {}) {
  const hit = cache.get(memBin);
  if (hit && now() - hit.at < TTL_MS) return hit.enums;
  let enums = { requires: [], grants: [], grantRung: [], grantCapability: [], requiresCapability: [] };
  try {
    const run = exec || (() => {
      // Go's flag package prints -h usage on stderr (rc 0), so read both streams.
      const r = spawnSync(memBin, ["observe", "-h"], { encoding: "utf8", timeout: 10000, stdio: ["ignore", "pipe", "pipe"] });
      return `${r.stdout || ""}\n${r.stderr || ""}`;
    });
    enums = parseObserveTypedEnums(run());
  } catch {}
  cache.set(memBin, { at: now(), enums });
  return enums;
}

export function typedPositionContract(enums) {
  const list = (v) => (v && v.length ? v.join("|") : "(run `observe -h` for the valid values)");
  return `TYPED CHAIN POSITIONS — the chain composer links leads only through typed positions, so an untyped primitive can never be chained. Whenever an 'observe' records a reached primitive (-primitive ... -boundary ... -component-class ...), a PROVEN boundary with no primitive, or a stage change that changes what the lead grants, ALSO pass:
  -requires <position the attacker must already hold to trigger it>: ${list(enums && enums.requires)}
  -grants <position the attacker holds afterwards>: ${list(enums && enums.grants)}
  -grant-rung <rung the grant is proven at, when known>: ${list(enums && enums.grantRung)}
  -grant-capability <what the grant gives the attacker AT that position; a file-access grant does not imply code execution>: ${list(enums && enums.grantCapability)}
  -requires-capability <what this lead needs from the previous link's grant; omit to use the default>: ${list(enums && enums.requiresCapability)}
Use only these values (an invalid value exits 2 and the observation is lost; rerun with a valid one). Use 'unknown' for a position you cannot yet establish rather than guessing; omit -grant-rung and -grant-capability when not proven.`;
}
