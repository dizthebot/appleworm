#!/usr/bin/env node
// APPLEWORM Control Plane — live web dashboard. Read-only browser over the M2 runtime: overview/progress,
// leads backlog + worked leads (drill-down), live logs, components (daemon zoo), improvements log
// (meta-evolve + commits), pipeline/queue, and per-lead debug. Self-contained: reads files + shells to
// appleworm-mem. Bind on the tailnet so the operator can browse at http://<m2>:7070/.
import http from "node:http";
import fs from "node:fs";
import path from "node:path";
import os from "node:os";
import { fileURLToPath } from "node:url";
import { execFileSync } from "node:child_process";
import { collectPipelineMetrics } from "./pipeline-metrics.mjs";

const ROOT = process.env.APPLEWORM_ROOT || path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const REAL_HOME = process.env.HOME && fs.existsSync(process.env.HOME) ? process.env.HOME : os.userInfo().homedir;
const PORT = Number(process.env.APPLEWORM_WEB_PORT || 7070);
const LEADS = path.join(ROOT, "work", "leads");

// Live pipeline metrics (alerts/queue) computed fresh, cached to bound load — so the dashboard
// reflects the CURRENT pipeline, not the periodically-regenerated status.json snapshot.
let _pm = { t: 0, v: null };
async function freshPipeline() {
  if (Date.now() - _pm.t < 45000 && _pm.v) return _pm.v;
  try { _pm.v = await collectPipelineMetrics({ root: ROOT, mem: path.join(ROOT, "bin", "appleworm-mem") }); _pm.t = Date.now(); } catch {}
  return _pm.v || {};
}

// ---------- helpers ----------
const j = (res, obj, code = 200) => { res.writeHead(code, { "content-type": "application/json" }); res.end(JSON.stringify(obj)); };
function readJSON(p, def = null) { try { return JSON.parse(fs.readFileSync(p, "utf8")); } catch { return def; } }
function tailFile(p, lines = 200, maxBytes = 400000) {
  try {
    const fd = fs.openSync(p, "r"); const size = fs.fstatSync(fd).size;
    const start = Math.max(0, size - maxBytes); const buf = Buffer.alloc(size - start);
    fs.readSync(fd, buf, 0, buf.length, start); fs.closeSync(fd);
    const all = buf.toString("utf8").split("\n"); return all.slice(-lines).join("\n");
  } catch { return ""; }
}
function sh(bin, args, timeout = 8000) { try { return execFileSync(bin, args, { cwd: ROOT, timeout, encoding: "utf8", maxBuffer: 8e6 }); } catch (e) { return (e.stdout || "") + ""; } }
const mem = (args) => sh(path.join(ROOT, "bin", "appleworm-mem"), args);
const clip = (s, n) => { s = String(s ?? "").replace(/\s+/g, " ").trim(); return s.length > n ? s.slice(0, n) + "…" : s; };

// ---------- data ----------
function overview() {
  const st = readJSON(path.join(ROOT, "data", "status", "status.json"), {}) || {};
  let head = "?"; try { head = execFileSync("git", ["rev-parse", "--short", "HEAD"], { cwd: ROOT, encoding: "utf8" }).trim(); } catch {}
  const up = (name) => { try { execFileSync("pgrep", ["-f", name], { encoding: "utf8" }); return true; } catch { return false; } };
  // doctor: fast summary
  const doc = mem(["doctor"]);
  const fails = (doc.match(/^\[FAIL\]/gm) || []).length, warns = (doc.match(/^\[WARN\]/gm) || []).length;
  return {
    head, generated: st.generated || st.timestamp || null,
    hunter: up("hunt-(orchestrator|claude)\\.mjs"), overseer: up("overseer.mjs"),
    doctor: { fails, warns, exit: fails === 0 ? 0 : 1, lines: (doc.match(/^\[(FAIL|WARN)\][^\n]*/gm) || []).slice(0, 8) },
    runtime: st.runtime || st.hunter || null,
    pipeline: st.pipeline || null,
    counts: leadCounts(),
    alerts: (st.pipeline && st.pipeline.alerts) || st.alerts || [],
  };
}
function leadCounts() {
  let open = 0, closed = 0, withFar = 0, total = 0;
  try { for (const d of fs.readdirSync(LEADS)) { const m = readJSON(path.join(LEADS, d, "manifest.json")); if (!m) continue; total++; if (m.status === "closed") closed++; else open++; if (String(m.far || "").trim()) withFar++; } } catch {}
  return { total, open, closed, withFar };
}
function leadsList(q) {
  const status = (q.status || "all"), search = (q.q || "").toLowerCase(), cls = (q.class || ""), sort = q.sort || "updated";
  const rows = [];
  let dirs = []; try { dirs = fs.readdirSync(LEADS); } catch {}
  for (const d of dirs) {
    const m = readJSON(path.join(LEADS, d, "manifest.json")); if (!m) continue;
    if (status !== "all" && (status === "open" ? m.status === "closed" : m.status !== "closed")) continue;
    if (cls && m.class !== cls) continue;
    const hay = (m.lead_key + " " + (m.surface || "") + " " + (m.class || "") + " " + (m.last_note || "")).toLowerCase();
    if (search && !hay.includes(search)) continue;
    const oc = m.outcome_counts || {};
    rows.push({ key: m.lead_key || d, class: m.class || "", status: m.status || "open", attempts: m.attempt_count || 0,
      far: String(m.far || "").trim(), last_outcome: m.last_outcome || "", updated: m.updated_unix || 0,
      close_reason_type: m.close_reason ? String(m.close_reason).split(":")[0] : "",
      oc: { hold: oc.hold || 0, parsed: oc.parsed || 0, rejected: oc.rejected || 0, crashed: oc.crashed || 0 },
      note: clip(m.last_note, 160) });
  }
  const cmp = { updated: (a, b) => b.updated - a.updated, attempts: (a, b) => b.attempts - a.attempts, key: (a, b) => a.key.localeCompare(b.key) }[sort] || ((a, b) => b.updated - a.updated);
  rows.sort(cmp);
  const classes = [...new Set(rows.map(r => r.class).filter(Boolean))].sort();
  return { count: rows.length, classes, rows: rows.slice(0, 600) };
}
function leadDetail(key) {
  // SECURITY (do not revert — see appleworm-mem feedback issue webui-leadDetail-traversal):
  // `key` is attacker-controlled via /api/lead?key. Reject traversal (slashes /
  // absolute paths) and confirm the resolved path stays under LEADS before any fs
  // access. Especially important because the server binds 0.0.0.0 and sets
  // Access-Control-Allow-Origin:* — without this, any website can read arbitrary
  // manifest.json / evidence listings off the host. Regex blocks the `/` vector;
  // realpath catches the pure-dots (`..`) edge the regex alone would allow.
  if (typeof key !== "string" || !/^[A-Za-z0-9._-]+$/.test(key)) return { error: "bad key" };
  const dir = path.join(LEADS, key);
  try { if (!fs.realpathSync(dir).startsWith(fs.realpathSync(LEADS) + path.sep)) return { error: "bad key" }; }
  catch { return { error: "not found: " + key }; }
  const m = readJSON(path.join(dir, "manifest.json"));
  if (!m) return { error: "not found: " + key };
  // evidence file list
  let evidence = [];
  try { evidence = fs.readdirSync(path.join(dir, "evidence")).map(f => { const st = fs.statSync(path.join(dir, "evidence", f)); return { name: f, size: st.size, mtime: st.mtimeMs }; }); } catch {}
  return { key, manifest: m, evidence };
}
function logs(q) {
  const src = q.source || "hunt", n = Math.min(2000, Number(q.tail) || 300);
  const map = { hunt: path.join(ROOT, "hunt.log"), memwatch: path.join(ROOT, "logs", "mem-watchdog.log") };
  const p = map[src] || map.hunt;
  return { source: src, path: p, text: tailFile(p, n) };
}
function pgUp(pat) { try { execFileSync("pgrep", ["-f", pat], { encoding: "utf8" }); return true; } catch { return false; } }
function freshMin(p, mins) { try { return (Date.now() - fs.statSync(p).mtimeMs) / 6e4 < mins; } catch { return false; } }
function components() {
  // ACCURATE status: user-context `launchctl list` hides /Library/LaunchDaemons system daemons, so check
  // the real process (persistent daemons) or recent activity (periodic daemons), not just launchctl.
  const P = (d) => path.join(ROOT, d);
  const sysctlWired = (() => { try { return execFileSync("sysctl", ["-n", "iogpu.wired_limit_mb"], { encoding: "utf8" }).trim(); } catch { return "?"; } })();
  const defs = [
    { name: "overseer", kind: "persistent", up: pgUp("overseer.mjs"), purpose: "meta-evolve + auto-repair loop" },
    { name: "hunt", kind: "persistent", up: pgUp("hunt-(orchestrator|claude)\\.mjs"), purpose: "the hunter (vuln discovery)" },
    { name: "wedge-watchdog", kind: "persistent", up: pgUp("wedge_watchdog.py"), purpose: "stuck-loop recovery" },
    { name: "mem-watchdog", kind: "persistent", up: pgUp("mem_watchdog.py"), purpose: "kills runaway ipsw before memory panic" },
    { name: "host-reaper", kind: "persistent", up: pgUp("host_reaper.py"), purpose: "disk/host cleanup" },
    { name: "selfaudit", kind: "periodic 15m", up: freshMin(P("data/self_audit_summary.json"), 20), detail: "summary " + (freshMin(P("data/self_audit_summary.json"), 20) ? "fresh" : "STALE"), purpose: "periodic health audit" },
    { name: "variant-refresh", kind: "periodic 6h", up: freshMin(P("data/intel/apple_research_refresh_ledger.json"), 24 * 60) || freshMin(P("data/reachable_parsers.tsv"), 24 * 60), detail: "ledger age check", purpose: "CVE/variant target refresh" },
    { name: "iogpu-wired-limit", kind: "oneshot", up: sysctlWired === "20480", detail: "wired_limit_mb=" + sysctlWired, purpose: "GPU/MLX wired-mem cap (panic guard)" },
    { name: "mlx-ondemand", kind: "on-demand", up: pgUp("mlx"), purpose: "local MLX model server" },
    { name: "slackbot", kind: "persistent", up: pgUp("slackbot"), purpose: "Slack status/action cards" },
    { name: "fuzzilli", kind: "on-demand", up: pgUp("fuzzilli"), purpose: "JS engine fuzzer" },
  ];
  // plist presence (so we flag a daemon whose plist exists but isn't running)
  const plistOf = (nm) => { for (const base of ["/Library/LaunchDaemons/com.appleworm." + nm + ".plist", path.join(REAL_HOME, "Library/LaunchAgents/com.appleworm." + nm + ".plist")]) { try { fs.accessSync(base); return true; } catch {} } return false; };
  const rows = defs.map(d => ({ ...d, plist: plistOf(d.name), running: d.up }));
  return { rows, note: "status from real process/activity, not launchctl (which hides system daemons)" };
}
// Gaps: what APPLEWORM might be MISSING/stuck — the debug focus. Aggregates anomalies across components,
// leads, doctor, and the queue so the operator can see what is not being done.
async function gaps() {
  const out = [];
  // 1. components that should be up but are not (persistent/oneshot only)
  for (const c of components().rows) {
    if ((c.kind === "persistent" || c.kind === "oneshot" || c.kind.startsWith("periodic")) && !c.up) {
      out.push({ sev: c.kind === "persistent" ? "high" : "med", area: "component", what: `${c.name} not running`, detail: `${c.kind} · ${c.detail || c.purpose}${c.plist ? " · plist present" : " · NO plist"}` });
    }
  }
  // 2. doctor FAIL
  const doc = mem(["doctor"]); for (const l of (doc.match(/^\[FAIL\][^\n]*/gm) || [])) out.push({ sev: "high", area: "doctor", what: "doctor FAIL", detail: clip(l, 140) });
  // 3. stuck leads: open, high attempts, no FAR, stale
  let dirs = []; try { dirs = fs.readdirSync(LEADS); } catch {}
  const now = Date.now() / 1e3; let stuck = 0, stuckEx = [];
  for (const d of dirs) { const m = readJSON(path.join(LEADS, d, "manifest.json")); if (!m || m.status === "closed") continue; const oc = m.outcome_counts || {}; const holds = oc.hold || 0; const att = m.attempt_count || 0; const stale = now - (m.updated_unix || now) > 6 * 3600; if (att >= 40 && !String(m.far || "").trim() && holds > (oc.parsed || 0) && stale) { stuck++; if (stuckEx.length < 6) stuckEx.push(`${m.lead_key} (att${att}, ${Math.round((now - m.updated_unix) / 3600)}h)`); } }
  if (stuck) out.push({ sev: "med", area: "leads", what: `${stuck} stuck leads (att≥40, hold-dominated, no FAR, >6h idle)`, detail: stuckEx.join(" · ") });
  // 4. hunter not touching leads recently (stall)
  const touched = dirs.filter(d => freshMin(path.join(LEADS, d, "manifest.json"), 35)).length;
  if (!touched && pgUp("hunt-(orchestrator|claude)\\.mjs")) out.push({ sev: "high", area: "hunter", what: "hunter up but 0 leads touched in 35m", detail: "possible stall" });
  // 5. pipeline alerts computed LIVE (not the stale status.json snapshot)
  const pm = await freshPipeline(); const al = pm.alerts || [];
  for (const a of al.slice(0, 12)) out.push({ sev: "low", area: "queue", what: "pipeline alert", detail: clip(typeof a === "string" ? a : JSON.stringify(a), 160) });
  const order = { high: 0, med: 1, low: 2 }; out.sort((a, b) => order[a.sev] - order[b.sev]);
  return { count: out.length, gaps: out, touched_35m: touched };
}
function improvements(q) {
  const n = Math.min(300, Number(q.n) || 60);
  // recent meta-evolve actions from the feedback ledger
  const fb = tailFile(path.join(ROOT, "data", "learning", "feedback.jsonl"), 4000, 3e6).split("\n");
  const evolve = [];
  for (let i = fb.length - 1; i >= 0 && evolve.length < n; i--) {
    const l = fb[i].trim(); if (!l) continue;
    try { const d = JSON.parse(l); if (d.action_type === "meta-evolve" || (d.kind === "action" && /evolve|repair|fix|resil/.test(String(d.action_type)))) evolve.push({ unix: d.unix, boundary: clip(d.boundary, 90), target: clip(d.target, 90), input: clip(d.input, 90) }); } catch {}
  }
  // recent commits
  let commits = []; try { commits = execFileSync("git", ["log", "-40", "--format=%h\t%cr\t%s"], { cwd: ROOT, encoding: "utf8" }).trim().split("\n").map(l => { const [h, when, ...s] = l.split("\t"); return { h, when, subject: s.join("\t") }; }); } catch {}
  return { evolve, commits };
}
function pipeline() { const st = readJSON(path.join(ROOT, "data", "status", "status.json"), {}) || {}; return st.pipeline || st; }

// ---------- routes ----------
const server = http.createServer(async (req, res) => {
  res.setHeader("access-control-allow-origin", "*");
  res.setHeader("access-control-allow-methods", "GET, OPTIONS");
  res.setHeader("access-control-allow-headers", "*");
  if (req.method === "OPTIONS") { res.writeHead(204); return res.end(); }
  const u = new URL(req.url, "http://x"); const q = Object.fromEntries(u.searchParams);
  try {
    if (u.pathname === "/") { res.writeHead(200, { "content-type": "text/html; charset=utf-8" }); return res.end(PAGE); }
    if (u.pathname === "/api/overview") return j(res, await overview());
    if (u.pathname === "/api/leads") return j(res, leadsList(q));
    if (u.pathname === "/api/lead") return j(res, leadDetail(q.key || ""));
    if (u.pathname === "/api/logs") return j(res, logs(q));
    if (u.pathname === "/api/components") return j(res, components());
    if (u.pathname === "/api/gaps") return j(res, await gaps());
    if (u.pathname === "/api/improvements") return j(res, improvements(q));
    if (u.pathname === "/api/pipeline") return j(res, pipeline());
    if (u.pathname === "/api/doctor") return j(res, { text: mem(["doctor"]) });
    res.writeHead(404); res.end("not found");
  } catch (e) { j(res, { error: String(e && e.message || e) }, 500); }
});
server.listen(PORT, "0.0.0.0", () => console.log(`[appleworm-web] listening on http://0.0.0.0:${PORT}/  (root=${ROOT})`));

// ---------- the SPA ----------
const PAGE = String.raw`<!doctype html><html><head><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1">
<title>APPLEWORM Control Plane</title><style>
:root{--bg:#0d1117;--panel:#161b22;--bd:#30363d;--fg:#c9d1d9;--mut:#8b949e;--ok:#3fb950;--warn:#d29922;--bad:#f85149;--acc:#58a6ff}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:13px/1.5 ui-monospace,SFMono-Regular,Menlo,monospace}
header{padding:10px 16px;border-bottom:1px solid var(--bd);display:flex;gap:16px;align-items:center;flex-wrap:wrap;position:sticky;top:0;background:var(--bg);z-index:5}
h1{font-size:15px;margin:0;color:#fff}.pill{padding:2px 8px;border:1px solid var(--bd);border-radius:10px;font-size:11px}
.ok{color:var(--ok)}.warn{color:var(--warn)}.bad{color:var(--bad)}.mut{color:var(--mut)}.acc{color:var(--acc)}
nav{display:flex;gap:4px;flex-wrap:wrap}nav button{background:var(--panel);color:var(--fg);border:1px solid var(--bd);padding:5px 12px;border-radius:6px;cursor:pointer}
nav button.on{background:var(--acc);color:#000;border-color:var(--acc)}
main{padding:14px 16px}.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(230px,1fr));gap:10px}
.card{background:var(--panel);border:1px solid var(--bd);border-radius:8px;padding:10px 12px}
.card h3{margin:0 0 6px;font-size:11px;text-transform:uppercase;color:var(--mut);letter-spacing:.5px}
.big{font-size:22px;color:#fff}table{width:100%;border-collapse:collapse}
th,td{text-align:left;padding:5px 8px;border-bottom:1px solid var(--bd);vertical-align:top}th{color:var(--mut);font-weight:600;position:sticky;top:52px;background:var(--bg)}
tr:hover td{background:#1c2230}.k{color:var(--acc);cursor:pointer}.k:hover{text-decoration:underline}
input,select{background:var(--panel);color:var(--fg);border:1px solid var(--bd);border-radius:6px;padding:5px 8px}
pre{background:#010409;border:1px solid var(--bd);border-radius:8px;padding:10px;overflow:auto;max-height:70vh;white-space:pre-wrap;word-break:break-word}
.tag{display:inline-block;padding:1px 6px;border-radius:4px;font-size:11px;border:1px solid var(--bd)}
.controls{display:flex;gap:8px;margin-bottom:10px;flex-wrap:wrap;align-items:center}
.modal{position:fixed;inset:0;background:rgba(0,0,0,.7);display:none;z-index:20;padding:24px;overflow:auto}
.modal.on{display:block}.mbox{max-width:1000px;margin:0 auto;background:var(--panel);border:1px solid var(--bd);border-radius:10px;padding:16px}
.close{float:right;cursor:pointer;color:var(--mut);font-size:18px}.small{font-size:11px}.far{color:var(--bad);font-weight:700}
</style></head><body>
<header><h1>APPLEWORM Control Plane</h1><span id=hdr class=mut>loading…</span>
<nav id=nav></nav><span style=flex:1></span><label class=small><input type=checkbox id=auto checked> auto-refresh</label></header>
<main id=main></main>
<div class=modal id=modal><div class=mbox><span class=close onclick="closeModal()">×</span><div id=mbody></div></div></div>
<script>
const $=s=>document.querySelector(s), TABS=["gaps","overview","leads","logs","components","improvements","pipeline"];
let tab="gaps", timer=null;
const nav=$("#nav");TABS.forEach(t=>{const b=document.createElement("button");b.textContent=t;b.onclick=()=>go(t);b.id="t_"+t;nav.appendChild(b)});
function go(t){tab=t;TABS.forEach(x=>$("#t_"+x).className=x===t?"on":"");render()}
const api=p=>fetch(p).then(r=>r.json()).catch(e=>({error:String(e)}));
const esc=s=>String(s??"").replace(/[&<>]/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;"}[c]));
const ago=u=>{if(!u)return"";const s=Date.now()/1e3-u;if(s<60)return Math.round(s)+"s";if(s<3600)return Math.round(s/60)+"m";if(s<86400)return Math.round(s/3600)+"h";return Math.round(s/86400)+"d"};

async function render(){
  if(tab==="gaps")return renderGaps();
  if(tab==="overview")return renderOverview();
  if(tab==="leads")return renderLeads();
  if(tab==="logs")return renderLogs();
  if(tab==="components")return renderComponents();
  if(tab==="improvements")return renderImprovements();
  if(tab==="pipeline")return renderPipeline();
}
async function renderOverview(){
  const d=await api("/api/overview")||{};
  if(d.error){$("#main").innerHTML="<div class=card><span class=bad>overview error:</span> "+esc(d.error)+"</div>";return}
  const doc=d.doctor||{fails:0,warns:0,lines:[]};
  $("#hdr").innerHTML="head "+esc(d.head)+" · hunter "+dot(d.hunter)+" overseer "+dot(d.overseer)+" · doctor "+(doc.fails?("<span class=bad>"+doc.fails+" FAIL</span>"):"<span class=ok>OK</span>")+" "+(doc.warns?("<span class=warn>"+doc.warns+"W</span>"):"");
  const c=d.counts||{};
  let h="<div class=grid>";
  h+=card("Leads total",c.total);h+=card("Open backlog",c.open,"acc");h+=card("Worked (closed)",c.closed,"mut");h+=card("Leads with FAR",c.withFar,c.withFar?"bad":"mut");
  h+=card("Hunter",d.hunter?"up":"DOWN",d.hunter?"ok":"bad");h+=card("Overseer",d.overseer?"up":"DOWN",d.overseer?"ok":"bad");
  h+="</div>";
  if(doc.lines&&doc.lines.length){h+="<div class=card style=margin-top:10px><h3>Doctor</h3><pre class=small>"+esc(doc.lines.join("\n"))+"</pre></div>"}
  if(d.alerts&&d.alerts.length){h+="<div class=card style=margin-top:10px><h3>Pipeline Alerts ("+d.alerts.length+")</h3><ol class=small>"+d.alerts.slice(0,12).map(a=>"<li>"+esc(typeof a==="string"?a:JSON.stringify(a))+"</li>").join("")+"</ol></div>"}
  $("#main").innerHTML=h;
}
function card(t,v,cl){return "<div class=card><h3>"+esc(t)+"</h3><div class='big "+(cl||"")+"'>"+esc(v)+"</div></div>"}
function dot(b){return b?"<span class=ok>●</span>":"<span class=bad>●</span>"}

let leadState={status:"open",q:"",class:"",sort:"updated"};
async function renderLeads(){
  const p=new URLSearchParams(leadState);const d=await api("/api/leads?"+p);
  let h="<div class=controls>";
  h+="<select id=lstatus>"+["open","closed","all"].map(s=>"<option "+(s===leadState.status?"selected":"")+">"+s+"</option>").join("")+"</select>";
  h+="<select id=lclass><option value=''>all classes</option>"+(d.classes||[]).map(c=>"<option "+(c===leadState.class?"selected":"")+">"+esc(c)+"</option>").join("")+"</select>";
  h+="<select id=lsort>"+["updated","attempts","key"].map(s=>"<option "+(s===leadState.sort?"selected":"")+">"+s+"</option>").join("")+"</select>";
  h+="<input id=lq placeholder='search key/surface/note' value='"+esc(leadState.q)+"' style=min-width:220px>";
  h+="<span class=mut>"+d.count+" leads</span></div>";
  h+="<table><tr><th>lead</th><th>class</th><th>st</th><th>att</th><th>outcomes</th><th>FAR</th><th>upd</th><th>last note</th></tr>";
  h+=(d.rows||[]).map(r=>"<tr><td class=k onclick=\"openLead('"+esc(r.key)+"')\">"+esc(r.key)+"</td><td class=small>"+esc(r.class)+"</td><td class=small>"+(r.status==="closed"?"<span class=mut>"+esc(r.close_reason_type||"closed")+"</span>":"<span class=acc>open</span>")+"</td><td>"+r.attempts+"</td><td class=small>h"+r.oc.hold+" p"+r.oc.parsed+" r"+r.oc.rejected+(r.oc.crashed?" <span class=bad>c"+r.oc.crashed+"</span>":"")+"</td><td class=small>"+(r.far?"<span class=far>"+esc(r.far)+"</span>":"")+"</td><td class=small>"+ago(r.updated)+"</td><td class=small mut>"+esc(r.note)+"</td></tr>").join("");
  h+="</table>";$("#main").innerHTML=h;
  $("#lstatus").onchange=e=>{leadState.status=e.target.value;renderLeads()};
  $("#lclass").onchange=e=>{leadState.class=e.target.value;renderLeads()};
  $("#lsort").onchange=e=>{leadState.sort=e.target.value;renderLeads()};
  $("#lq").oninput=e=>{leadState.q=e.target.value;clearTimeout(window._lqt);window._lqt=setTimeout(renderLeads,300)};
}
async function openLead(key){
  const d=await api("/api/lead?key="+encodeURIComponent(key));const m=d.manifest||{};
  let h="<h2 style=margin-top:0>"+esc(key)+"</h2>";
  h+="<div class=small mut>class="+esc(m.class)+" · status="+esc(m.status)+" · attempts="+esc(m.attempt_count)+" · far="+esc(m.far||"none")+" · surface="+esc(m.surface||"")+"</div>";
  if(m.close_reason)h+="<p class=warn class=small><b>close:</b> "+esc(m.close_reason)+"</p>";
  if(m.last_note)h+="<div class=card><h3>last note</h3>"+esc(m.last_note)+"</div>";
  h+="<div class=small mut style=margin:8px_0>outcome_counts: "+esc(JSON.stringify(m.outcome_counts||{}))+"</div>";
  if(m.facts&&m.facts.length){h+="<div class=card><h3>facts ("+m.facts.length+")</h3><ol class=small>"+m.facts.slice(-12).map(f=>"<li>"+esc(f.text||"")+" <span class=mut>"+esc(f.source||"")+"</span></li>").join("")+"</ol></div>"}
  if(d.evidence&&d.evidence.length){h+="<div class=card><h3>evidence ("+d.evidence.length+")</h3><ul class=small>"+d.evidence.map(e=>"<li>"+esc(e.name)+" <span class=mut>"+e.size+"b "+ago(e.mtime/1e3)+"</span></li>").join("")+"</ul></div>"}
  if(m.related_leads&&m.related_leads.length){h+="<div class=card><h3>related_leads</h3><div class=small>"+m.related_leads.map(r=>"<span class=k onclick=\"openLead('"+esc(r)+"')\">"+esc(r)+"</span>").join(" · ")+"</div></div>"}
  if(m.recent&&m.recent.length){h+="<div class=card><h3>recent attempts</h3><pre class=small>"+esc(JSON.stringify(m.recent.slice(-8),null,1))+"</pre></div>"}
  $("#mbody").innerHTML=h;$("#modal").className="modal on";
}
function closeModal(){$("#modal").className="modal"}
let logState={source:"hunt",tail:400};
async function renderLogs(){
  const d=await api("/api/logs?source="+logState.source+"&tail="+logState.tail);
  let h="<div class=controls><select id=lsrc>"+["hunt","memwatch"].map(s=>"<option "+(s===logState.source?"selected":"")+">"+s+"</option>").join("")+"</select><select id=ltail>"+[200,400,800,1500].map(n=>"<option "+(n===logState.tail?"selected":"")+">"+n+" lines</option>").join("")+"</select><span class=mut>"+esc(d.path)+"</span></div>";
  h+="<pre id=logpre>"+esc(d.text||"(empty)")+"</pre>";$("#main").innerHTML=h;
  const pre=$("#logpre");pre.scrollTop=pre.scrollHeight;
  $("#lsrc").onchange=e=>{logState.source=e.target.value;renderLogs()};$("#ltail").onchange=e=>{logState.tail=+e.target.value;renderLogs()};
}
async function renderGaps(){
  const d=await api("/api/gaps");
  const sevc={high:"bad",med:"warn",low:"mut"};
  let h="<div class=controls><b>Debug: what APPLEWORM may be missing / not doing</b> <span class=mut>"+ (d.count||0) +" flags · "+esc(d.touched_35m)+" leads touched/35m</span></div>";
  if(!d.count){h+="<div class=card><span class=ok>● No gaps detected — components up, no stuck leads, hunter active, doctor clean.</span></div>"}
  else{h+="<table><tr><th>sev</th><th>area</th><th>what</th><th>detail</th></tr>"+(d.gaps||[]).map(g=>"<tr><td><span class="+(sevc[g.sev]||"mut")+">● "+esc(g.sev)+"</span></td><td class=small>"+esc(g.area)+"</td><td>"+esc(g.what)+"</td><td class='small mut'>"+esc(g.detail)+"</td></tr>").join("")+"</table>"}
  $("#main").innerHTML=h;
}
async function renderComponents(){
  const d=await api("/api/components");
  let h="<div class=small mut style=margin-bottom:8px>"+esc(d.note||"")+"</div>";
  h+="<table><tr><th>daemon</th><th>state</th><th>kind</th><th>detail / purpose</th><th>plist</th></tr>";
  h+=(d.rows||[]).map(r=>"<tr><td>com.appleworm.<b>"+esc(r.name)+"</b></td><td>"+(r.running?"<span class=ok>● up</span>":"<span class=bad>● down</span>")+"</td><td class=small>"+esc(r.kind)+"</td><td class='small mut'>"+esc(r.detail||r.purpose)+"</td><td class=small>"+(r.plist?"<span class=ok>yes</span>":"<span class=bad>MISSING</span>")+"</td></tr>").join("");
  h+="</table>";$("#main").innerHTML=h;
}
async function renderImprovements(){
  const d=await api("/api/improvements?n=80");
  let h="<div class=grid style=grid-template-columns:1fr>";
  h+="<div class=card><h3>recent commits (improvement history)</h3><table>"+(d.commits||[]).map(c=>"<tr><td class=acc>"+esc(c.h)+"</td><td class=small mut>"+esc(c.when)+"</td><td class=small>"+esc(c.subject)+"</td></tr>").join("")+"</table></div>";
  h+="<div class=card><h3>overseer meta-evolve actions ("+(d.evolve||[]).length+")</h3><table>"+(d.evolve||[]).map(e=>"<tr><td class=small>"+esc(e.boundary)+"</td><td class='small mut'>"+esc(e.target)+"</td></tr>").join("")+"</table></div>";
  h+="</div>";$("#main").innerHTML=h;
}
async function renderPipeline(){
  const d=await api("/api/pipeline");
  $("#main").innerHTML="<div class=card><h3>pipeline / queue snapshot (status.json)</h3><pre class=small>"+esc(JSON.stringify(d,null,2))+"</pre></div>";
}
function loop(){if($("#auto").checked&&(tab==="gaps"||tab==="overview"||tab==="logs"||tab==="components"))render()}
go("gaps");setInterval(loop,5000);
</script></body></html>`;
