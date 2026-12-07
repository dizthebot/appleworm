#!/usr/bin/env node
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { chainQueueConsistency } from "./pipeline-metrics.mjs";

const root = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-queue-consistency-"));
fs.mkdirSync(path.join(root, "data", "learning"), { recursive: true });
fs.writeFileSync(path.join(root, "data", "learning", "chain_graph.json"), JSON.stringify({
  version: 1,
  nodes: [
    {
      lead_key: "AudioToolbox AudioFile + ImageIO file parse:runtime-trace",
      surface: "AudioToolbox AudioFile + ImageIO file parse",
      strategy: "runtime-trace",
      status: "open",
      stage: "race-primitive",
      evidence: "work/audiofile_df",
    },
    {
      lead_key: "Apple XPC / Mach system services:bounty-ranked",
      surface: "Apple XPC / Mach system services",
      strategy: "bounty-ranked",
      status: "open",
      stage: "race-primitive",
    },
    {
      lead_key: "crash|type-confusion|addad4ea87cf",
      surface: "type-confusion",
      strategy: "webkit-wkwebviewconfiguration-usercontentcontroller-decode-confusion",
      status: "open",
      stage: "crash",
    },
    {
      lead_key: "FooService alpha beta runtime-trace",
      surface: "FooService",
      strategy: "alpha beta runtime-trace",
      status: "open",
      stage: "runtime-trace",
    },
  ],
}));
fs.writeFileSync(path.join(root, "data", "learning", "escalations.json"), JSON.stringify({
  "audiofile-mmap-double-fetch-size-flip": {
    lead_key: "audiofile-mmap-double-fetch-size-flip",
    surface: "AudioToolbox AudioFile + ImageIO file parse",
    status: "walled",
    evidence: "work/audiofile_df",
    wall_reason: "hard_wall:file-backed parser copies into heap",
  },
  "xpc-random-unrelated-wall": {
    lead_key: "xpc-random-unrelated-wall",
    surface: "Apple XPC / Mach system services",
    status: "walled",
  },
  "type-confusion-audiotoolbox-passkit-layout": {
    lead_key: "type-confusion-audiotoolbox-passkit-layout",
    surface: "type-confusion",
    status: "walled",
  },
  "fooservice-alpha-beta-wall": {
    lead_key: "fooservice-alpha-beta-wall",
    surface: "FooService",
    status: "walled",
  },
}));

const consistency = chainQueueConsistency(root);
assert.equal(consistency.open_nodes, 4);
assert.equal(consistency.walled_open_count, 1);
assert.equal(consistency.walled_open[0].lead, "AudioToolbox AudioFile + ImageIO file parse:runtime-trace");
assert.equal(consistency.walled_open[0].match, "surface+evidence");
assert.equal(consistency.possible_walled_open_count, 0);
assert.deepEqual(consistency.possible_walled_open, []);
assert.equal(consistency.missing_evidence_count, 1);
assert.equal(consistency.missing_evidence[0].evidence, "work/audiofile_df");
assert.ok(!consistency.walled_open.some((row) => row.lead === "Apple XPC / Mach system services:bounty-ranked"));
assert.ok(!consistency.walled_open.some((row) => row.lead === "crash|type-confusion|addad4ea87cf"));

console.log("ok: pipeline queue consistency");
