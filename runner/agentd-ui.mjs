#!/usr/bin/env node
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

function parseArgs(argv) {
  const opts = {
    host: "127.0.0.1",
    port: Number(process.env.APPLEWORM_AGENTD_UI_PORT || "8765"),
    status: path.join(ROOT, "data", "agent_status.json"),
    log: path.join(ROOT, "data", "hunt_events.jsonl"),
  };
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "--host") opts.host = argv[++i];
    else if (arg === "--port") opts.port = Number(argv[++i]);
    else if (arg === "--status") opts.status = path.resolve(argv[++i]);
    else if (arg === "--log") opts.log = path.resolve(argv[++i]);
    else if (arg === "--help" || arg === "-h") {
      console.log("usage: node runner/agentd-ui.mjs [--host 127.0.0.1] [--port 8765] [--status path] [--log path]");
      process.exit(0);
    } else {
      throw new Error(`unknown argument ${arg}`);
    }
  }
  return opts;
}

function mem(args) {
  const env = { ...process.env, APPLEWORM_AGENTD_LIVE_APPEND: "0" };
  if (process.env.APPLEWORM_MEM_BIN) {
    return execFileSync(process.env.APPLEWORM_MEM_BIN, args, { cwd: ROOT, env, encoding: "utf8", maxBuffer: 16 * 1024 * 1024, timeout: 120000 });
  }
  return execFileSync("go", ["run", "./cmd/appleworm-mem", ...args], { cwd: ROOT, env, encoding: "utf8", maxBuffer: 16 * 1024 * 1024, timeout: 120000 });
}

function send(res, status, contentType, body) {
  res.writeHead(status, {
    "content-type": contentType,
    "cache-control": "no-store",
    "x-appleworm-agentd-readonly": "true",
  });
  res.end(body);
}

function traceArgs(url, logPath) {
  for (const key of ["lead", "task", "proposal", "demand", "capability", "handoff"]) {
    const value = url.searchParams.get(key);
    if (value) return ["agentd", "trace", `-${key}`, value, "-log", logPath];
  }
  return ["agentd", "trace", "-task", "__missing__", "-log", logPath];
}

function html() {
  return `<!doctype html>
<html>
<head>
  <meta charset="utf-8">
  <title>APPLEWORM agentd</title>
  <style>
    body { font-family: ui-sans-serif, system-ui, sans-serif; margin: 0; background: #f7f7f4; color: #20201c; }
    main { max-width: 1080px; margin: 0 auto; padding: 24px; }
    h1 { font-size: 24px; margin: 0 0 16px; }
    .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 12px; }
    a { display: block; padding: 12px; border: 1px solid #d6d4ca; border-radius: 6px; color: #17476b; text-decoration: none; background: #fff; }
    code { background: #eceae1; padding: 2px 4px; border-radius: 4px; }
  </style>
</head>
<body>
  <main>
    <h1>APPLEWORM agentd</h1>
    <div class="grid">
      <a href="/agent_status.json">agent_status.json</a>
      <a href="/trace?task=__missing__">trace task</a>
    </div>
  </main>
</body>
</html>`;
}

function createServer(opts) {
  return http.createServer((req, res) => {
    if (!["GET", "HEAD"].includes(req.method || "")) {
      send(res, 405, "application/json", JSON.stringify({ schema: "appleworm.agentd.ui_error/v1", error: "readonly-ui-rejects-mutation" }));
      return;
    }
    const url = new URL(req.url || "/", `http://${opts.host}:${opts.port}`);
    try {
      if (url.pathname === "/" || url.pathname === "/index.html") {
        send(res, 200, "text/html; charset=utf-8", req.method === "HEAD" ? "" : html());
        return;
      }
      if (url.pathname === "/agent_status.json") {
        const body = fs.existsSync(opts.status)
          ? fs.readFileSync(opts.status, "utf8")
          : JSON.stringify({ schema: "appleworm.agent_status/v1", missing: true, ui: { readonly: true } }, null, 2);
        send(res, 200, "application/json", req.method === "HEAD" ? "" : body);
        return;
      }
      if (url.pathname === "/trace") {
        const body = mem(traceArgs(url, opts.log));
        send(res, 200, "application/json", req.method === "HEAD" ? "" : body);
        return;
      }
      send(res, 404, "application/json", JSON.stringify({ schema: "appleworm.agentd.ui_error/v1", error: "not-found" }));
    } catch (err) {
      send(res, 500, "application/json", JSON.stringify({ schema: "appleworm.agentd.ui_error/v1", error: err.message }));
    }
  });
}

try {
  const opts = parseArgs(process.argv.slice(2));
  if (opts.host !== "127.0.0.1" && opts.host !== "localhost") {
    throw new Error("agentd UI must bind to 127.0.0.1/localhost");
  }
  const server = createServer(opts);
  server.listen(opts.port, opts.host, () => {
    const address = server.address();
    console.log(JSON.stringify({ schema: "appleworm.agentd.ui_ready/v1", readonly: true, url: `http://${opts.host}:${address.port}` }));
  });
} catch (err) {
  console.error(`agentd-ui: ${err.message}`);
  process.exit(1);
}
