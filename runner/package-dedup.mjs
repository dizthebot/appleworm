import fs from "node:fs";
import path from "node:path";

// LEAD_ROUTING_SIGIL_PREFIXES are the channel/stage markers producers prepend to a lead key
// (observe outcome `leak|`, the `lead:` marker, the `yield:` queue marker, etc). They are routing
// metadata, not finding identity, so two prefix variants of one lead must dedup together. Each
// carries a sigil (`|` or `:`) a real slug does not, so stripping is precise — this is the dedup
// counterpart of chainBridgeEndpointIdentityPart in cmd/appleworm-mem/chain_synthesize.go (that set is
// for chain-bridge identity and omits `lead:`; keep this one authoritative for package dedup).
export const LEAD_ROUTING_SIGIL_PREFIXES = ["yield:", "leak|", "crash|", "flag|", "artifact|", "primitive|", "hold|", "lead:"];

function stripLeadRoutingPrefixes(value) {
  let raw = String(value || "").trim();
  for (;;) {
    const before = raw;
    for (const prefix of LEAD_ROUTING_SIGIL_PREFIXES) {
      if (raw.toLowerCase().startsWith(prefix)) raw = raw.slice(prefix.length).trim();
    }
    if (raw === before) return raw;
  }
}

function normalizeLeadKey(value) {
  return stripLeadRoutingPrefixes(value).toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "");
}

function leadKeysFromText(text) {
  const keys = new Set();
  for (const match of String(text || "").matchAll(/(?:^|[\/])work[\/]leads[\/]([^\/\s]+)/g)) {
    if (match[1]) keys.add(match[1]);
  }
  return keys;
}

function findingLeadKeys(event) {
  const keys = new Set();
  if (String(event?.lead || "").trim()) keys.add(String(event.lead).trim());
  for (const value of [event?.evidence, event?.artifact, event?.poc, event?.crash, event?.ips, event?.log]) {
    for (const key of leadKeysFromText(value)) keys.add(key);
  }
  return keys;
}

function findingArtifactBasenames(event) {
  const names = new Set();
  for (const value of [event?.evidence, event?.artifact, event?.poc, event?.crash, event?.ips, event?.log]) {
    const name = path.basename(String(value || "").trim());
    if (name && name !== ".") names.add(name.toLowerCase());
  }
  return names;
}

function packageManifestIdentity(dir) {
  let surface = "";
  let strategy = "";
  let manifestText = "";
  for (const rel of [path.join("apple", "EVIDENCE_MANIFEST.txt"), "EVIDENCE_MANIFEST.txt"]) {
    try {
      const text = fs.readFileSync(path.join(dir, rel), "utf8");
      surface ||= text.match(/\bsurface=(\S+)/)?.[1]?.toLowerCase() || "";
      strategy ||= text.match(/\bstrategy=(\S+)/)?.[1]?.toLowerCase() || "";
      manifestText += `\n${text.toLowerCase()}`;
    } catch {}
  }
  try {
    const text = fs.readFileSync(path.join(dir, "COMPLETENESS.txt"), "utf8");
    surface ||= text.match(/\bsurface=(\S+)/)?.[1]?.toLowerCase() || "";
    strategy ||= text.match(/\bstrategy=(\S+)/)?.[1]?.toLowerCase() || "";
  } catch {}
  return { surface, strategy, text: manifestText };
}

function manifestNamesArtifact(text, name) {
  const escaped = name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  return new RegExp(`(?:^|[\\s/])${escaped}(?=$|[\\s),])`, "m").test(text);
}

function packageLeadKeys(dir) {
  const base = path.basename(dir);
  const keys = new Set([normalizeLeadKey(base)]);
  // A package dir is <unix>-<lead-slug>. Older sent packages can carry no
  // PACKAGE_STATUS.lead (the submitted UDF sparing-table ticket OE9000000000075
  // did not), so the slug after the unix prefix is the only surviving record of
  // the lead the package was minted for. Keying only the prefixed basename means
  // a re-package whose lead is that prefix-less slug never matches, and the loop
  // mints a duplicate of an already-submitted surface. Add the prefix-stripped
  // slug as an additional key so the duplicate is caught.
  const unprefixed = base.replace(/^\d{8,}-/, "");
  if (unprefixed !== base) keys.add(normalizeLeadKey(unprefixed));
  try {
    const status = JSON.parse(fs.readFileSync(path.join(dir, "PACKAGE_STATUS.json"), "utf8"));
    if (String(status?.lead || "").trim()) keys.add(String(status.lead).trim());
  } catch {}
  for (const rel of [path.join("apple", "EVIDENCE_MANIFEST.txt"), "EVIDENCE_MANIFEST.txt"]) {
    try {
      for (const key of leadKeysFromText(fs.readFileSync(path.join(dir, rel), "utf8"))) keys.add(key);
    } catch {}
  }
  return keys;
}

function packageIsDraft(dir) {
  try {
    const status = JSON.parse(fs.readFileSync(path.join(dir, "PACKAGE_STATUS.json"), "utf8"));
    return String(status?.status || "").trim().toLowerCase() === "draft";
  } catch {
    return true;
  }
}

export function existingPackageForFinding(submissionsRoot, event, plannedDir = "") {
  const wanted = new Set([...findingLeadKeys(event)].map(normalizeLeadKey).filter(Boolean));
  const artifactNames = findingArtifactBasenames(event);
  const surface = String(event?.surface || "").trim().toLowerCase();
  if (wanted.size === 0 && artifactNames.size === 0) return "";
  let entries = [];
  try { entries = fs.readdirSync(submissionsRoot, { withFileTypes: true }); } catch { return ""; }
  const planned = plannedDir ? path.resolve(plannedDir) : "";
  for (const entry of entries) {
    if (!entry.isDirectory() || entry.name === "quarantine") continue;
    const dir = path.join(submissionsRoot, entry.name);
    if (planned && path.resolve(dir) === planned) continue;
    for (const key of packageLeadKeys(dir)) {
      if (wanted.has(normalizeLeadKey(key))) return dir;
    }
  }
  const findingUnix = String(event?.unix || "").trim();
  if (findingUnix) {
    const matches = entries
      .filter((entry) => entry.isDirectory() && entry.name !== "quarantine" && entry.name.startsWith(`${findingUnix}-`))
      .map((entry) => path.join(submissionsRoot, entry.name))
      .filter((dir) => !planned || path.resolve(dir) !== planned)
      .sort((a, b) => Number(packageIsDraft(a)) - Number(packageIsDraft(b)) || a.localeCompare(b));
    if (matches.length > 0) return matches[0];
  }
  for (const entry of entries) {
    if (!entry.isDirectory() || entry.name === "quarantine") continue;
    const dir = path.join(submissionsRoot, entry.name);
    if (planned && path.resolve(dir) === planned) continue;
    if (surface && artifactNames.size > 0) {
      const identity = packageManifestIdentity(dir);
      if (identity.surface === surface &&
          [...artifactNames].some((name) => manifestNamesArtifact(identity.text, name))) return dir;
    }
  }
  return "";
}

// Quarantine is a producer tombstone, not just a queue-display location. A replay of
// the same finding must not silently recreate an active scaffold after independent
// review moved its package out of submissions/. A genuinely new neighboring finding
// remains admissible because both the exact planned basename and structured identity
// checks below are finding-specific.
export function quarantinedPackageForFinding(submissionsRoot, event, plannedDir = "") {
  const quarantineRoot = path.join(submissionsRoot, "quarantine");
  const plannedName = path.basename(String(plannedDir || "").trim());
  if (plannedName) {
    const exact = path.join(quarantineRoot, plannedName);
    try { if (fs.statSync(exact).isDirectory()) return exact; } catch {}
  }
  return existingPackageForFinding(quarantineRoot, event);
}

// Crash-signature dedup. Lead key, surface, strategy, timestamp, and evidence filename are all
// PRODUCER-side labels: the same underlying kernel bug routinely spawns two differently-named
// leads (e.g. the UDF named-stream race surfaced once as `race-toctou-getstreamdir` and once as
// `namedstream-childlifetime-uaf`), and nothing above catches that they are the same finding, so
// two full packages get scaffolded and either both reach red-team or one gets suppressed by hand.
// The RUNTIME crash signature -- the faulting kernel extension plus the normalized panic/exception
// class -- is the ground-truth identity of a memory-safety finding and the structured signal the
// gates are supposed to key on, not the prose labels. This is advisory only: same faulting module
// + same panic class is a strong duplicate HINT, not proof (two distinct bugs can share a generic
// lock_mtx.c assertion site), so callers surface the candidate for review rather than auto-merging
// or burying a possibly-new neighbor.
const CRASH_SIG_SCAN_BYTES = 128 * 1024; // panicString / exception header sit near the top of a .panic/.ips

// crashSignatureFromUserspaceIps derives a signature for a modern userspace .ips (two-line JSON:
// header + body). A userspace crash has no "Kernel Extensions in backtrace:" list, so the kernel
// path yields nothing; its stable identity is the faulting PROCESS + exception type + the faulting
// thread's leaf frame (symbol if present, else its in-image offset, which is slide-independent).
// Returns "" when the text is not a parseable .ips with an exception. This is advisory-only
// (packageFinding never auto-skips on a crash signature), so a coarse match only over-surfaces a
// review candidate — it never buries a distinct bug.
function crashSignatureFromUserspaceIps(text) {
  const nl = text.indexOf("\n");
  if (nl < 0) return "";
  let obj;
  try {
    obj = JSON.parse(text.slice(nl + 1));
  } catch {
    return "";
  }
  if (!obj || typeof obj !== "object") return "";
  const exc = obj.exception && typeof obj.exception === "object" ? String(obj.exception.type || "").trim() : "";
  if (!exc) return "";
  const proc = String(obj.procName || "").trim();
  if (!proc) return "";
  let leaf = "";
  const ft = obj.faultingThread;
  const thread = Array.isArray(obj.threads) && typeof ft === "number" ? obj.threads[ft] : null;
  const frame = thread && Array.isArray(thread.frames) ? thread.frames[0] : null;
  if (frame && typeof frame === "object") {
    leaf = String(frame.symbol || "").trim() || (frame.imageOffset != null ? `off:${frame.imageOffset}` : "");
  }
  return `${proc}|${exc.toLowerCase()}|${leaf}`;
}

export function crashSignatureFromText(text) {
  const body = String(text || "");
  if (!body) return "";
  let cls = "";
  const panicMatch = body.match(/panic\([^)]*\):\s*([^\n\\]+)/i);
  if (panicMatch) {
    cls = panicMatch[1];
  } else {
    const exc = body.match(/"?(?:exception_type|Exception Type)"?\s*[:=]\s*"?([A-Z0-9_]+)/);
    if (exc) cls = exc[1];
    else return crashSignatureFromUserspaceIps(body);
  }
  if (!cls) return "";
  const normClass = cls
    .replace(/0x[0-9a-f]+/gi, "")   // addresses, thread ids, caller pointers
    .replace(/\bcpu\s+\d+\b/gi, "") // panicking cpu index
    .replace(/\s+/g, " ")
    .trim()
    .toLowerCase();
  if (!normClass) return "";
  // Faulting module: first Apple bundle id named in the backtrace's kext list, else the crashing
  // process image. Escaped-newline/whitespace between the header and the id is skipped by slicing.
  let mod = "";
  const kextIdx = body.indexOf("Kernel Extensions in backtrace:");
  if (kextIdx >= 0) {
    const after = body.slice(kextIdx, kextIdx + 2048);
    const m = after.match(/\b(com\.apple\.[A-Za-z0-9_.]+?)(?:\(|\[|@|\s|\\|$)/);
    if (m) mod = m[1].replace(/\.+$/, "");
  }
  const sig = `${mod}|${normClass}`;
  // Require a module so a bare generic assertion (no attributable image) never over-matches.
  return mod ? sig : "";
}

export function crashSignatureDuplicatePackage(submissionsRoot, signature, plannedDir = "") {
  const sig = String(signature || "").trim();
  if (!sig || !sig.includes("|") || sig.startsWith("|")) return "";
  let entries = [];
  try { entries = fs.readdirSync(submissionsRoot, { withFileTypes: true }); } catch { return ""; }
  const planned = plannedDir ? path.resolve(plannedDir) : "";
  for (const entry of entries) {
    if (!entry.isDirectory() || entry.name === "quarantine") continue;
    const dir = path.join(submissionsRoot, entry.name);
    if (planned && path.resolve(dir) === planned) continue;
    for (const evDir of [path.join(dir, "apple", "evidence"), path.join(dir, "evidence")]) {
      let names = [];
      try { names = fs.readdirSync(evDir); } catch { continue; }
      for (const name of names) {
        if (!/\.(?:panic|ips)$/i.test(name)) continue;
        let head = "";
        try {
          const fd = fs.openSync(path.join(evDir, name), "r");
          const buf = Buffer.alloc(CRASH_SIG_SCAN_BYTES);
          const read = fs.readSync(fd, buf, 0, CRASH_SIG_SCAN_BYTES, 0);
          fs.closeSync(fd);
          head = buf.subarray(0, read).toString("utf8");
        } catch { continue; }
        if (crashSignatureFromText(head) === sig) return dir;
      }
    }
  }
  return "";
}
