#!/usr/bin/env node
// APPLEWORM generic static-audit skill runner.
//
// Single entry point for all APPLEWORM static-audit campaigns. Supports two modes:
//   1. Target-list campaigns: config provides a `targets` array; the runner
//      writes a manifest per target and records each via appleworm-mem observe.
//   2. Scanner-delegation campaigns: config provides `scanner_script`; the runner
//      spawns the scanner and then ingests emitted lead manifests.
//
// Both modes may optionally reference a skill (`skill_path`) and severity
// patterns (`known_severity_patterns`).
//
// Usage:
//   node runner/static-audit-skill-runner.mjs --campaign config/campaigns/<name>.yaml

import { spawnSync } from "node:child_process";
import { readFileSync, existsSync, appendFileSync, mkdirSync, writeFileSync, readdirSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { parseSimpleYaml } from "./lib/yaml-parser.mjs";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const MEM = process.env.APPLEWORM_MEM_BIN || path.join(ROOT, "bin", "appleworm-mem");

function resolveBuild(explicitBuild) {
  if (explicitBuild) return explicitBuild;
  const sw = spawnSync("sw_vers", ["-buildVersion"], { encoding: "utf8", timeout: 10000 });
  if (sw.status === 0 && sw.stdout) {
    return sw.stdout.trim();
  }
  console.warn("[static-audit-skill-runner] sw_vers -buildVersion failed; using 'unknown' build");
  return "unknown";
}

function parseArgs() {
  const idx = process.argv.indexOf("--campaign");
  if (idx === -1 || !process.argv[idx + 1]) {
    console.error("Usage: node runner/static-audit-skill-runner.mjs --campaign <config.yaml> [--skip-scanner]");
    process.exit(1);
  }
  return {
    campaign: path.resolve(process.argv[idx + 1]),
    skipScanner: process.argv.includes("--skip-scanner"),
  };
}

function resolvePath(configDir, p) {
  if (!p) return null;
  if (path.isAbsolute(p)) return p;
  return path.resolve(configDir, p);
}

function loadIngestedLeadKeys(ledgerPath) {
  if (!existsSync(ledgerPath)) return new Set();
  const keys = new Set();
  for (const line of readFileSync(ledgerPath, "utf8").split(/\r?\n/)) {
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
      const hay = JSON.stringify([lead.surface, lead.strategy, lead.location, lead.note]).toUpperCase();
      if (!pat.keywords.some((k) => hay.includes(k.toUpperCase()))) continue;
    }
    return { weight: pat.weight || "medium", note: pat.note || "" };
  }
  return { weight: "low", note: "" };
}

function writeManifest(manifestDir, lead, cfg) {
  mkdirSync(manifestDir, { recursive: true });
  const manifestPath = path.join(manifestDir, "manifest.json");
  const manifest = {
    lead_key: lead.lead_key,
    surface: lead.surface,
    strategy: lead.strategy || cfg.strategy || "static-audit",
    method: lead.method || cfg.method || "static-audit",
    class: lead.class || cfg.class || "unknown",
    location: lead.location || "",
    note: lead.note || "",
    campaign: cfg.id,
    platform: cfg.platform,
    build: cfg.build,
    skill: cfg.skill_path || null,
  };
  writeFileSync(manifestPath, JSON.stringify(manifest, null, 2));
  return manifestPath;
}

function recordLead(lead, cfg, ingested, outputLeadDir, records, ledgerPath) {
  if (!lead.lead_key || !lead.surface) {
    console.warn("[static-audit-skill-runner] skipping incomplete lead", lead);
    return { recorded: 0, skipped: 0 };
  }

  const safeKey = String(lead.lead_key).replace(/[^a-zA-Z0-9_-]/g, "_");
  const manifestDir = path.join(outputLeadDir, `${cfg.id}-${cfg.build}-${safeKey}`);
  writeManifest(manifestDir, lead, cfg);

  if (ingested.has(lead.lead_key)) {
    console.log(`[static-audit-skill-runner] already ingested ${lead.lead_key}; skipping`);
    return { recorded: 0, skipped: 1 };
  }

  const sev = severityForLead(lead, cfg.known_severity_patterns);
  const note = [
    `${cfg.description} lead ${lead.lead_key}`,
    `class=${lead.class || cfg.class || "unknown"}`,
    `severity=${sev.weight}`,
    sev.note,
    lead.note || "",
    lead.location || "",
    cfg.skill_path ? `skill=${path.relative(ROOT, resolvePath(path.dirname(cfg._campaignPath), cfg.skill_path) || cfg.skill_path)}` : "",
  ].filter(Boolean).join("; ");

  const coverageClass = lead.coverage_class || cfg.coverage_class || lead.class || cfg.class || "privileged-sink";
  const observeArgs = [
    "observe",
    "-lead", lead.lead_key,
    "-surface", lead.surface,
    "-strategy", lead.strategy || cfg.strategy || "static-audit",
    "-method", lead.method || cfg.method || "static-audit",
    "-class", coverageClass,
    "-outcome", "parsed",
    "-note", note,
  ];
  if (lead.location) {
    observeArgs.push("-location", String(lead.location).slice(0, 400));
  }

  console.log(`[static-audit-skill-runner] recording ${lead.lead_key}`);
  const r = spawnSync(MEM, observeArgs, {
    cwd: ROOT,
    encoding: "utf8",
    timeout: 30000,
    stdio: ["pipe", "pipe", "pipe"],
  });
  if (r.status !== 0) {
    console.error(`[static-audit-skill-runner] appleworm-mem observe failed for ${lead.lead_key}: ${r.stderr || r.stdout || "(no output)"}`);
  }

  records.push({
    unix: Math.floor(Date.now() / 1000),
    lead_key: lead.lead_key,
    surface: lead.surface,
    strategy: lead.strategy || cfg.strategy || "static-audit",
    method: lead.method || cfg.method || "static-audit",
    class: lead.class || cfg.class || "unknown",
    severity: sev.weight,
    outcome: "parsed",
    note: note,
    location: lead.location || "",
    campaign: cfg.id,
    manifest_path: path.relative(ROOT, manifestDir),
  });

  return { recorded: r.status === 0 ? 1 : 0, skipped: 0 };
}

function findScannerManifests(outputDir, cfg) {
  const prefix = `${cfg.id}-${cfg.build}-`;
  if (!existsSync(outputDir)) return [];
  return readdirSync(outputDir)
    .filter((n) => n.startsWith(prefix))
    .map((n) => path.join(outputDir, n, "manifest.json"))
    .filter(existsSync);
}

function runScanner(cfg, configDir, summaryDir) {
  const scannerPath = resolvePath(configDir, cfg.scanner_script);
  if (!existsSync(scannerPath)) {
    console.error(`[static-audit-skill-runner] scanner script missing: ${scannerPath}`);
    process.exit(1);
  }

  const scannerArgs = (cfg.scanner_args || []).map((arg) => {
    if (typeof arg !== "string") return String(arg);
    // Expand a few placeholders so existing scanners can be wired in generically.
    return arg
      .replace(/\$\{ROOT\}/g, ROOT)
      .replace(/\$\{PLATFORM\}/g, cfg.platform)
      .replace(/\$\{BUILD\}/g, cfg.build)
      .replace(/\$\{SUMMARY_DIR\}/g, summaryDir)
      .replace(/\$\{DYLD_CACHE\}/g, resolvePath(configDir, cfg.dyld_cache_path) || "")
      .replace(/\$\{FIRMWARE_PATH\}/g, resolvePath(configDir, cfg.firmware_path) || "")
      .replace(/\$\{INPUT_PATH\}/g, resolvePath(configDir, cfg.input_path) || "");
  });

  console.log(`[static-audit-skill-runner] spawning scanner: python3 ${scannerPath} ${scannerArgs.map((a) => (a.includes(" ") ? `"${a}"` : a)).join(" ")}`);
  const scan = spawnSync("python3", [scannerPath, ...scannerArgs], {
    cwd: ROOT,
    stdio: "inherit",
    timeout: (cfg.scanner_timeout_hours || 4) * 60 * 60 * 1000,
  });

  if (scan.status !== 0) {
    console.error(`[static-audit-skill-runner] scanner exited ${scan.status ?? scan.signal}`);
    process.exit(scan.status || 1);
  }
}

function main() {
  const { campaign: campaignPath, skipScanner } = parseArgs();
  const configDir = path.dirname(campaignPath);
  const cfg = parseSimpleYaml(readFileSync(campaignPath, "utf8"));
  cfg._campaignPath = campaignPath;

  for (const key of ["id", "description", "method", "runner", "platform"]) {
    if (!cfg[key]) {
      console.error(`[static-audit-skill-runner] campaign missing required key: ${key}`);
      process.exit(1);
    }
  }
  cfg.build = resolveBuild(cfg.build);
  if (cfg.method !== "static-audit") {
    console.error(`[static-audit-skill-runner] campaign method must be static-audit, got ${cfg.method}`);
    process.exit(1);
  }

  const hasTargets = Array.isArray(cfg.targets) && cfg.targets.length > 0;
  const hasScanner = Boolean(cfg.scanner_script);
  if (!hasTargets && !hasScanner) {
    console.error("[static-audit-skill-runner] campaign must specify `targets` or `scanner_script`");
    process.exit(1);
  }

  if (cfg.skill_path) {
    const skillPath = resolvePath(configDir, cfg.skill_path);
    if (!existsSync(skillPath)) {
      console.error(`[static-audit-skill-runner] skill path does not exist: ${skillPath}`);
      process.exit(1);
    }
  }

  const outputLeadDir = resolvePath(configDir, cfg.output_lead_dir) || path.join(ROOT, "work", "leads");
  const summaryDir = resolvePath(configDir, cfg.summary_dir) || path.join(ROOT, "work", cfg.id);
  const ledgerPath = path.join(ROOT, "data", "learning", `${cfg.id.replace(/[^a-z0-9_-]/gi, "_")}.jsonl`);

  mkdirSync(outputLeadDir, { recursive: true });
  mkdirSync(summaryDir, { recursive: true });

  console.log(`[static-audit-skill-runner] campaign: ${campaignPath}`);
  console.log(`[static-audit-skill-runner] id=${cfg.id} platform=${cfg.platform} build=${cfg.build}`);
  console.log(`[static-audit-skill-runner] mode=${hasScanner ? "scanner-delegation" : "target-list"}`);
  if (cfg.skill_path) console.log(`[static-audit-skill-runner] skill=${cfg.skill_path}`);

  const ingested = loadIngestedLeadKeys(ledgerPath);
  const records = [];
  let totalLeads = 0;
  let recorded = 0;
  let skipped = 0;

  if (hasScanner && !skipScanner) {
    runScanner(cfg, configDir, summaryDir);
  } else if (hasScanner) {
    console.log("[static-audit-skill-runner] --skip-scanner: skipping scanner, ingesting existing manifests");
  }

  const leads = [];
  if (hasTargets) {
    leads.push(...cfg.targets);
  }
  if (hasScanner) {
    for (const manifestPath of findScannerManifests(outputLeadDir, cfg)) {
      try {
        const manifest = JSON.parse(readFileSync(manifestPath, "utf8"));
        if (manifest.lead_key && manifest.surface) {
          leads.push(manifest);
        }
      } catch (err) {
        console.warn(`[static-audit-skill-runner] skipping invalid manifest ${manifestPath}: ${err.message}`);
      }
    }
  }

  for (const lead of leads) {
    totalLeads++;
    const res = recordLead(lead, cfg, ingested, outputLeadDir, records, ledgerPath);
    recorded += res.recorded;
    skipped += res.skipped;
  }

  if (records.length) {
    mkdirSync(path.dirname(ledgerPath), { recursive: true });
    appendFileSync(ledgerPath, records.map((r) => JSON.stringify(r)).join("\n") + "\n");
  }

  const summary = {
    campaign: cfg.id,
    description: cfg.description,
    platform: cfg.platform,
    build: cfg.build,
    skill_path: cfg.skill_path || null,
    scanner_script: cfg.scanner_script || null,
    target_count: hasTargets ? cfg.targets.length : 0,
    scanner_manifest_count: hasScanner ? leads.length - (hasTargets ? cfg.targets.length : 0) : 0,
    total_leads: totalLeads,
    recorded,
    skipped,
    ledger: path.relative(ROOT, ledgerPath),
  };
  writeFileSync(path.join(summaryDir, `${cfg.id}-${cfg.build}-summary.json`), JSON.stringify(summary, null, 2));

  console.log(`[static-audit-skill-runner] done: recorded ${recorded}, skipped ${skipped}, total leads ${totalLeads}`);
  console.log(`[static-audit-skill-runner] ledger: ${ledgerPath}`);
}

main();
