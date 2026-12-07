#!/usr/bin/env node
// Backward-compatible entrypoint. New launchers and tests use hunt-orchestrator.mjs.
await import("./hunt-orchestrator.mjs");
