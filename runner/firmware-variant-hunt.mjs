#!/usr/bin/env node
// APPLEWORM firmware static variant-hunt runner.
//
// Loads a YAML campaign config and drives scripts/firmware-static-lead-generator.py
// to scan extracted firmware. Each generated lead manifest is parsed and recorded
// as an APPLEWORM outcome via appleworm-mem observe, plus an ingestion ledger entry in
// data/learning/firmware_static_leads.jsonl.
//
// Usage:
//   node runner/firmware-variant-hunt.mjs --campaign config/campaigns/firmware-static.yaml

import { spawnSync } from "node:child_process";
import { readFileSync, readdirSync, existsSync, appendFileSync, mkdirSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const MEM = process.env.APPLEWORM_MEM_BIN || path.join(ROOT, "bin", "appleworm-mem");
const INGEST_LEDGER = path.join(ROOT, "data", "learning", "firmware_static_leads.jsonl");

// Parse a small subset of YAML sufficient for campaign configs:
// top-level scalars, nested block lists, list-item maps, and inline arrays.
// Frames may be "pending" when a key has an empty value and we must wait for
// the next child line to decide whether it is an object or an array.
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
      if (top.isListItemObject && top.indent === indent) break;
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
      return inner.split(",").map(s => parseScalar(s.trim()));
    }
    if ((v.startsWith('"') && v.endsWith('"')) || (v.startsWith("'") && v.endsWith("'"))) {
      return v.slice(1, -1);
    }
    return v;
  }

  for (let rawLine of lines) {
    // Strip inline comments heuristically (avoid '#' inside quoted strings).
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
    console.error("Usage: node runner/firmware-variant-hunt.mjs --campaign <config.yaml> [--skip-generator] [--skip-filesystem]");
    process.exit(1);
  }
  return {
    campaign: path.resolve(process.argv[idx + 1]),
    skipGenerator: process.argv.includes("--skip-generator") || process.env.APPLEWORM_FIRMWARE_SKIP_GENERATOR === "1",
    skipFilesystem: process.argv.includes("--skip-filesystem") || process.env.APPLEWORM_FIRMWARE_SKIP_FILESYSTEM === "1",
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

function severityForLead(lead, patterns) {
  for (const pat of patterns || []) {
    if (pat.class && lead.class !== pat.class) continue;
    if (pat.keywords && pat.keywords.length) {
      const hay = JSON.stringify(lead.facts || []).toUpperCase();
      if (!pat.keywords.some(k => hay.includes(k.toUpperCase()))) continue;
    }
    return { weight: pat.weight || "medium", note: pat.note || "" };
  }
  return { weight: "low", note: "" };
}

function findLeadManifests(outputDir, platform, build) {
  const prefix = `fsl_${platform}_${build}_`;
  if (!existsSync(outputDir)) return [];
  return readdirSync(outputDir)
    .filter(n => n.startsWith(prefix))
    .map(n => path.join(outputDir, n, "manifest.json"))
    .filter(existsSync);
}

function main() {
  const { campaign: campaignPath, skipGenerator, skipFilesystem } = parseArgs();
  const configDir = path.dirname(campaignPath);
  const cfg = parseSimpleYaml(readFileSync(campaignPath, "utf8"));

  if (!cfg.platform || !cfg.build || !cfg.firmware_path) {
    console.error("[firmware-variant-hunt] campaign must specify platform, build, and firmware_path");
    process.exit(1);
  }

  const firmwarePath = resolvePath(configDir, cfg.firmware_path);
  const outputLeadDir = resolvePath(configDir, cfg.output_lead_dir) || path.join(ROOT, "work", "leads");
  const summaryDir = resolvePath(configDir, cfg.summary_dir) || path.join(ROOT, "work", "variant-firmware-static-leads");

  console.log(`[firmware-variant-hunt] campaign: ${campaignPath}`);
  console.log(`[firmware-variant-hunt] platform=${cfg.platform} build=${cfg.build}`);
  console.log(`[firmware-variant-hunt] firmware_path=${firmwarePath}`);
  console.log(`[firmware-variant-hunt] output_lead_dir=${outputLeadDir}`);

  if (!existsSync(firmwarePath)) {
    console.error(`[firmware-variant-hunt] firmware path does not exist: ${firmwarePath}`);
    process.exit(1);
  }

  if (!skipGenerator) {
    const pythonArgs = [
      path.join(ROOT, "scripts", "firmware-static-lead-generator.py"),
      "--firmware-root", firmwarePath,
      "--platform", cfg.platform,
      "--build", cfg.build,
      "--out", summaryDir,
    ];
    if (cfg.skip_filesystem || skipFilesystem) pythonArgs.push("--skip-filesystem");

    console.log(`[firmware-variant-hunt] spawning: python3 ${pythonArgs.map(a => a.includes(" ") ? `"${a}"` : a).join(" ")}`);
    const gen = spawnSync("python3", pythonArgs, {
      cwd: ROOT,
      stdio: "inherit",
      timeout: 4 * 60 * 60 * 1000,
    });

    if (gen.status !== 0) {
      console.error(`[firmware-variant-hunt] lead generator exited ${gen.status ?? gen.signal}`);
      process.exit(gen.status || 1);
    }
  } else {
    console.log("[firmware-variant-hunt] --skip-generator: skipping lead generator, ingesting existing manifests");
  }

  const manifests = findLeadManifests(outputLeadDir, cfg.platform, cfg.build);
  console.log(`[firmware-variant-hunt] found ${manifests.length} lead manifests`);

  const ingested = loadIngestedLeadKeys();
  const records = [];
  let recorded = 0;
  let skipped = 0;

  for (const manifestPath of manifests) {
    let manifest;
    try {
      manifest = JSON.parse(readFileSync(manifestPath, "utf8"));
    } catch (err) {
      console.warn(`[firmware-variant-hunt] skipping invalid manifest ${manifestPath}: ${err.message}`);
      continue;
    }

    if (!manifest.lead_key || !manifest.surface || !manifest.strategy) {
      console.warn(`[firmware-variant-hunt] skipping incomplete manifest ${manifestPath}`);
      continue;
    }

    if (ingested.has(manifest.lead_key)) {
      console.log(`[firmware-variant-hunt] already ingested ${manifest.lead_key}; skipping`);
      skipped++;
      continue;
    }

    const sev = severityForLead(manifest, cfg.known_severity_patterns);
    const note = [
      `Static firmware lead ${manifest.lead_key}`,
      `class=${manifest.class || "unknown"}`,
      `severity=${sev.weight}`,
      sev.note,
      manifest.location || "",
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

    console.log(`[firmware-variant-hunt] recording ${manifest.lead_key}`);
    const r = spawnSync(MEM, observeArgs, {
      cwd: ROOT,
      encoding: "utf8",
      timeout: 30000,
      stdio: ["pipe", "pipe", "pipe"],
    });
    if (r.status !== 0) {
      console.error(`[firmware-variant-hunt] appleworm-mem observe failed for ${manifest.lead_key}: ${r.stderr || r.stdout || "(no output)"}`);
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
      severity: sev.weight,
      outcome: "parsed",
      note: note,
      location: manifest.location || "",
      manifest_path: path.relative(ROOT, manifestPath),
    });
  }

  if (records.length) {
    mkdirSync(path.dirname(INGEST_LEDGER), { recursive: true });
    appendFileSync(INGEST_LEDGER, records.map(r => JSON.stringify(r)).join("\n") + "\n");
  }

  console.log(`[firmware-variant-hunt] done: recorded ${recorded}, skipped ${skipped}, total manifests ${manifests.length}`);
  console.log(`[firmware-variant-hunt] ledger: ${INGEST_LEDGER}`);
}

main();
