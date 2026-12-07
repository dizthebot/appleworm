#!/usr/bin/env node
import assert from "node:assert/strict";
import { parseOpenDeletedLsof } from "./pipeline-metrics.mjs";

const duplicateAndShared = `COMMAND PID USER FD TYPE DEVICE SIZE/OFF NLINK NODE NAME
applewormjob 101 user 3w REG 1,18 800000000 0 111 /tmp/appleworm-a
applewormjob 101 user 4w REG 1,18 800000000 0 111 /tmp/appleworm-a
helper 202 user txt REG 1,18 800000000 0 111 /tmp/appleworm-a
applewormjob 101 user 5w REG 1,18 300000000 0 222 /tmp/appleworm-b
systemd 303 user txt REG 1,18 700000000 0 333 /tmp/system-cache
`;
const parsed = parseOpenDeletedLsof(duplicateAndShared);
assert.equal(parsed.total_gb, 1.8);
assert.equal(parsed.count, 3);
assert.deepEqual(parsed.top.map(({ size_gb, holder_count }) => ({ size_gb, holder_count })), [
  { size_gb: 0.8, holder_count: 2 },
  { size_gb: 0.7, holder_count: 1 },
  { size_gb: 0.3, holder_count: 1 },
]);
assert.deepEqual(parsed.reapable_top.map(({ command, pid, size_gb }) => ({ command, pid, size_gb })), [
  { command: "systemd", pid: "303", size_gb: 0.7 },
  { command: "applewormjob", pid: "101", size_gb: 0.3 },
]);
assert.equal(parsed.reapable_max_gb, 0.7);

const distinctSameSize = `COMMAND PID USER FD TYPE DEVICE SIZE/OFF NLINK NODE NAME
worker 404 user 3w REG 1,18 600000000 0 444 /tmp/one
worker 404 user 4w REG 1,18 600000000 0 555 /tmp/two
`;
const opposite = parseOpenDeletedLsof(distinctSameSize);
assert.equal(opposite.total_gb, 1.2);
assert.equal(opposite.reapable_max_gb, 1.2);
console.log("ok - test-pipeline-metrics-open-deleted");
