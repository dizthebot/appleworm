#!/usr/bin/env node
// APPLEWORM GameKit XPC path-traversal static-audit runner.
//
// Loads a YAML campaign config and drives scripts/gamekit-xpc-path-traversal-scan.py
// to scan a dyld shared cache for GameKit XPC handlers with asymmetric path
// validation. Each generated lead manifest is recorded via appleworm-mem observe and
// appended to an ingestion ledger.
//
// Usage:
//   node runner/gamekit-xpc-path-traversal.mjs --campaign config/campaigns/gamekit-xpc-path-traversal.yaml

import { spawnSync } from "node:child_process";
import { readFileSync, readdirSync, existsSync, appendFileSync, mkdirSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const MEM = process.env.APPLEWORM_MEM_BIN || path.join(ROOT, "bin", "appleworm-mem");
const INGEST_LEDGER = path.join(ROOT, "data", "learning", "gamekit_xpc_path_traversal.jsonl");

// Minimal YAML parser sufficient for campaign configs.
function parseSimpleYaml(text) {
  const lines = text.split(/\r?\n/);
  const root = {};
  const stack = [{ obj: root, indent: -1, kind: "object" }];
  let lastKey = null;

  function current() {
    return stack[stack.length - 1];
  }

  function popToIndent(indent) {
    while (stack.length > 1) {
      const top = current();
      if (top.kind === "pending") break;
      if (top.kind === "array" && top.indent === indent) break;
      if (top.indent < indent) break;
      stack.pop();
    }
  }

  function materializePending(kind, childIndent) {
    const pending = stack.pop();
    const parent = current().obj;
    const created = kind === "array" ? [] : {};
    parent[pending.key] = created;
    stack.push({
      obj: created,
      indent: kind === "array" ? childIndent : pending.indent,
      kind,
      isListItemObject: pending.isListItemObject,
    });
    return created;
  }

  function parseScalar(raw) {
    const v = raw.trim();
    if (v === "true") return true;
    if (v === "false") return false;
    if (v === "null" || v === "~") return null;
    if (/^-?\d+$/.test(v)) return parseInt(v, 10);
    if (/^-?\d+\.\d+$/.test(v)) return parseFloat(v);
    if (v.startsWith("[") && v.endsWith("]")) {
      const inner = v.slice(1, -1).trim();
      if (!inner) return [];
      return inner.split(",").map((s) => parseScalar(s.trim()));
    }
    if ((v.startsWith('"') && v.endsWith('"')) || (v.startsWith("'") && v.endsWith("'"))) {
      return v.slice(1, -1);
    }
    return v;
  }

  for (const rawLine of lines) {
    let stripped = "";
    let inSingle = false;
    let inDouble = false;
    for (let i = 0; i < rawLine.length; i++) {
      const ch = rawLine[i];
      if (ch === '"' && !inSingle) inDouble = !inDouble;
      else if (ch === "'" && !inDouble) inSingle = !inSingle;
      else if (ch === "#" && !inSingle && !inDouble) break;
      stripped += ch;
    }
    const line = stripped.replace(/\s+$/, "");
    if (!line.trim()) continue;

    const indent = line.search(/\S/);
    const content = line.trim();

    if (content.startsWith("- ")) {
      popToIndent(indent);
      if (current().kind === "pending") {
        materializePending("array", indent);
      }
      const parent = current();
      let arr;
      if (parent.kind === "array" && parent.indent === indent) {
        arr = parent.obj;
      } else {
        arr = [];
        parent.obj[lastKey] = arr;
        stack.push({ obj: arr, indent, kind: "array" });
      }

      const itemContent = content.slice(2).trim();
      if (itemContent.includes(":")) {
        const colonIdx = itemContent.indexOf(":");
        const k = itemContent.slice(0, colonIdx).trim();
        const rest = itemContent.slice(colonIdx + 1).trim();
        const item = {};
        arr.push(item);
        if (rest) {
          item[k] = parseScalar(rest);
        }
        stack.push({ obj: item, indent: indent + 2, kind: "object", isListItemObject: true });
        lastKey = k;
      } else {
        arr.push(parseScalar(itemContent));
      }
      continue;
    }

    if (!content.includes(":")) continue;
    const colonIdx = content.indexOf(":");
    const key = content.slice(0, colonIdx).trim();
    const rest = content.slice(colonIdx + 1).trim();

    popToIndent(indent);
    if (current().kind === "pending") {
      materializePending("object");
    }
    const parent = current().obj;

    if (!rest) {
      stack.push({ obj: null, indent, kind: "pending", key });
    } else {
      parent[key] = parseScalar(rest);
    }
    lastKey = key;
  }

  return root;
}

function parseArgs() {
  const idx = process.argv.indexOf("--campaign");
  if (idx === -1 || !process.argv[idx + 1]) {
    console.error("Usage: node runner/gamekit-xpc-path-traversal.mjs --campaign <config.yaml> [--skip-scanner]");
    process.exit(1);
  }
  return {
    campaign: path.resolve(process.argv[idx + 1]),
    skipScanner: process.argv.includes("--skip-scanner") || process.env.APPLEWORM_GAMEKIT_SKIP_SCANNER === "1",
  };
}

function resolvePath(configDir, p) {
  if (!p) return null;
  if (path.isAbsolute(p)) return p;
  return path.resolve(configDir, p);
}

function loadIngestedLeadKeys() {
  if (!existsSync(INGEST_LEDGER)) return new Set();
  const keys = new Set();
  for (const line of readFileSync(INGEST_LEDGER, "utf8").split(/\r?\n/)) {
    if (!line.trim()) continue;
    try {
      const rec = JSON.parse(line);
      if (rec.lead_key) keys.add(rec.lead_key);
    } catch {}
  }
  return keys;
}

function findLeadManifests(outputDir, build) {
  const prefix = `gamekit-xpt-${build}-`;
  if (!existsSync(outputDir)) return [];
  return readdirSync(outputDir)
    .filter((n) => n.startsWith(prefix))
    .map((n) => path.join(outputDir, n, "manifest.json"))
    .filter(existsSync);
}

function main() {
  const { campaign: campaignPath, skipScanner } = parseArgs();
  const configDir = path.dirname(campaignPath);
  const cfg = parseSimpleYaml(readFileSync(campaignPath, "utf8"));

  if (!cfg.platform || !cfg.build || !cfg.dyld_cache_path) {
    console.error("[gamekit-xpc-path-traversal] campaign must specify platform, build, and dyld_cache_path");
    process.exit(1);
  }

  const cachePath = resolvePath(configDir, cfg.dyld_cache_path);
  const outputLeadDir = resolvePath(configDir, cfg.output_lead_dir) || path.join(ROOT, "work", "leads");
  const summaryDir = resolvePath(configDir, cfg.summary_dir) || path.join(ROOT, "work", "gamekit-xpc-path-traversal");

  console.log(`[gamekit-xpc-path-traversal] campaign: ${campaignPath}`);
  console.log(`[gamekit-xpc-path-traversal] platform=${cfg.platform} build=${cfg.build}`);
  console.log(`[gamekit-xpc-path-traversal] dyld_cache_path=${cachePath}`);
  console.log(`[gamekit-xpc-path-traversal] output_lead_dir=${outputLeadDir}`);

  if (!existsSync(cachePath)) {
    console.error(`[gamekit-xpc-path-traversal] dyld cache does not exist: ${cachePath}`);
    process.exit(1);
  }

  if (!skipScanner) {
    const pythonArgs = [
      path.join(ROOT, "scripts", "gamekit-xpc-path-traversal-scan.py"),
      "--dyld-cache", cachePath,
      "--platform", cfg.platform,
      "--build", cfg.build,
      "--out", summaryDir,
    ];
    console.log(`[gamekit-xpc-path-traversal] spawning: python3 ${pythonArgs.map((a) => (a.includes(" ") ? `"${a}"` : a)).join(" ")}`);
    const scan = spawnSync("python3", pythonArgs, {
      cwd: ROOT,
      stdio: "inherit",
      timeout: 2 * 60 * 60 * 1000,
    });

    if (scan.status !== 0) {
      console.error(`[gamekit-xpc-path-traversal] scanner exited ${scan.status ?? scan.signal}`);
      process.exit(scan.status || 1);
    }
  } else {
    console.log("[gamekit-xpc-path-traversal] --skip-scanner: skipping scanner, ingesting existing manifests");
  }

  const manifests = findLeadManifests(outputLeadDir, cfg.build);
  console.log(`[gamekit-xpc-path-traversal] found ${manifests.length} lead manifests`);

  const ingested = loadIngestedLeadKeys();
  const records = [];
  let recorded = 0;
  let skipped = 0;

  for (const manifestPath of manifests) {
    let manifest;
    try {
      manifest = JSON.parse(readFileSync(manifestPath, "utf8"));
    } catch (err) {
      console.warn(`[gamekit-xpc-path-traversal] skipping invalid manifest ${manifestPath}: ${err.message}`);
      continue;
    }

    if (!manifest.lead_key || !manifest.surface || !manifest.strategy) {
      console.warn(`[gamekit-xpc-path-traversal] skipping incomplete manifest ${manifestPath}`);
      continue;
    }

    if (ingested.has(manifest.lead_key)) {
      console.log(`[gamekit-xpc-path-traversal] already ingested ${manifest.lead_key}; skipping`);
      skipped++;
      continue;
    }

    const note = [
      `GameKit XPC path-traversal lead ${manifest.lead_key}`,
      `class=${manifest.class || "unknown"}`,
      manifest.location || "",
      "HOLD pending real XPC delivery + captured bytes outside caller sandbox",
    ].filter(Boolean).join("; ");

    const observeArgs = [
      "observe",
      "-lead", manifest.lead_key,
      "-surface", manifest.surface,
      "-strategy", manifest.strategy,
      "-method", manifest.method || "static-audit",
      "-outcome", "parsed",
      "-note", note,
    ];
    if (manifest.location) {
      observeArgs.push("-location", manifest.location.slice(0, 400));
    }

    console.log(`[gamekit-xpc-path-traversal] recording ${manifest.lead_key}`);
    const r = spawnSync(MEM, observeArgs, {
      cwd: ROOT,
      encoding: "utf8",
      timeout: 30000,
      stdio: ["pipe", "pipe", "pipe"],
    });
    if (r.status !== 0) {
      console.error(`[gamekit-xpc-path-traversal] appleworm-mem observe failed for ${manifest.lead_key}: ${r.stderr || r.stdout || "(no output)"}`);
    } else {
      recorded++;
    }

    records.push({
      unix: Math.floor(Date.now() / 1000),
      lead_key: manifest.lead_key,
      surface: manifest.surface,
      strategy: manifest.strategy,
      method: manifest.method || "static-audit",
      class: manifest.class || "unknown",
      outcome: "parsed",
      note: note,
      location: manifest.location || "",
      manifest_path: path.relative(ROOT, manifestPath),
    });
  }

  if (records.length) {
    mkdirSync(path.dirname(INGEST_LEDGER), { recursive: true });
    appendFileSync(INGEST_LEDGER, records.map((r) => JSON.stringify(r)).join("\n") + "\n");
  }

  console.log(`[gamekit-xpc-path-traversal] done: recorded ${recorded}, skipped ${skipped}, total manifests ${manifests.length}`);
  console.log(`[gamekit-xpc-path-traversal] ledger: ${INGEST_LEDGER}`);
}

main();
