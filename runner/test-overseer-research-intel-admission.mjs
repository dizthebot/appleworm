#!/usr/bin/env node
import assert from "node:assert/strict";
import fs from "node:fs";

const source = fs.readFileSync(new URL("./overseer.mjs", import.meta.url), "utf8");

assert.match(source, /function researchIntelAdmissionAutoRepair\(\)/, "overseer must own deterministic research-intel admission");
assert.match(source, /research-intel["'],\s*["']admit/, "overseer must call research-intel admit");
assert.match(source, /APPLEWORM_RESEARCH_INTEL_ADMISSION_PRIORITY\s*\|\|\s*["']90["']/, "high-priority admission threshold must default to 90");
assert.match(source, /research_intel_admission_manifest\.json/, "admission must emit a persistent pass manifest");
assert.match(source, /researchIntelFreshnessAutoRepair\(\)[\s\S]{0,800}researchIntelAdmissionAutoRepair\(\)/, "admission must run after intel refresh");

console.log("ok test-overseer-research-intel-admission.mjs");
