import assert from "node:assert/strict";
import { test } from "node:test";
import { leadWorkspacePrefetch } from "./lead-notebook-inject.mjs";

test("injects the dossier with a CONTINUE header and the fetched body", () => {
  const r = leadWorkspacePrefetch({ lead_key: "x", surface: "s" },
    { exec: (a) => (a[0] === "workspace" && a.includes("x") ? "DOSSIER: far=0x10 next_mutation=try UAF Y; shaping_tried=Z" : "WRONG") });
  assert.match(r, /PRE-FETCHED WORKSPACE DOSSIER for x/);
  assert.match(r, /far=0x10 next_mutation=try UAF Y/);
  assert.match(r, /CONTINUE it, do not re-derive/);
});

test("passes the correct workspace command (lead + surface + -json)", () => {
  let got;
  leadWorkspacePrefetch({ lead_key: "abc", surface: "WebKit" }, { exec: (a) => { got = a; return "d"; } });
  assert.deepEqual(got, ["workspace", "-lead", "abc", "-surface", "WebKit", "-json"]);
});

test("clips to maxChars with a marker", () => {
  const big = "A".repeat(5000);
  const r = leadWorkspacePrefetch({ lead_key: "x" }, { exec: () => big, maxChars: 100 });
  assert.ok(r.length < 500, "clipped");
  assert.match(r, /dossier clipped/);
});

test("fail-open: exec throws -> empty string (never blocks prompt assembly)", () => {
  assert.equal(leadWorkspacePrefetch({ lead_key: "x" }, { exec: () => { throw new Error("boom"); } }), "");
});

test("empty workspace output -> empty (no header noise)", () => {
  assert.equal(leadWorkspacePrefetch({ lead_key: "x" }, { exec: () => "   " }), "");
});

test("missing lead_key or missing exec -> empty", () => {
  assert.equal(leadWorkspacePrefetch({}, { exec: () => "x" }), "");
  assert.equal(leadWorkspacePrefetch({ lead_key: "x" }, {}), "");
  assert.equal(leadWorkspacePrefetch(null, { exec: () => "x" }), "");
});
