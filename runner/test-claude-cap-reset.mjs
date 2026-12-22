#!/usr/bin/env node
// Unit test for claudeCapResetUntilFromText: parse the reset time out of a Claude CLI usage-cap notice so the
// hunter holds a capped subscription until its real reset instead of a blind 30m reprobe / flat 7-day TTL.
import assert from "node:assert/strict";
import { claudeCapResetUntilFromText } from "./codex-model.mjs";

// Deterministic "now": 2026-12-22 12:00 local (runtime host TZ = Europe/Brussels, same as the notice).
const now = new Date(2026, 11, 22, 12, 0, 0, 0).getTime();

// The real weekly-limit notice observed in M2 hunt.log.
const weekly = "You've hit your weekly limit \u00b7 resets Dec 24 at 4am (Europe/Brussels) \u00b7 out of usage credits";
const t1 = claudeCapResetUntilFromText(weekly, now);
assert.equal(t1, new Date(2026, 11, 24, 4, 0, 0, 0).getTime(), "weekly notice must parse to Dec 24 04:00 local");
assert.ok(t1 > now, "parsed reset must be in the future");

// Minute precision.
assert.equal(
  claudeCapResetUntilFromText("resets Dec 24 at 4:30am", now),
  new Date(2026, 11, 24, 4, 30, 0, 0).getTime(),
  "must parse H:MM",
);

// No date named, PM, still ahead today (15:00 > 12:00) -> today.
assert.equal(
  claudeCapResetUntilFromText("Your limit will reset - resets at 3pm", now),
  new Date(2026, 11, 22, 15, 0, 0, 0).getTime(),
  "no-date pm must build today when still ahead",
);
// No date named, time already past today (09:00 < 12:00) -> tomorrow.
assert.equal(
  claudeCapResetUntilFromText("resets at 9am", now),
  new Date(2026, 11, 23, 9, 0, 0, 0).getTime(),
  "no-date time already past must roll to tomorrow",
);

// Dec -> Jan year rollover: with a late-December now, a January reset is next year.
const decNow = new Date(2026, 11, 28, 12, 0, 0, 0).getTime();
assert.equal(
  claudeCapResetUntilFromText("resets Jan 2 at 4am", decNow),
  new Date(2027, 0, 2, 4, 0, 0, 0).getTime(),
  "a month earlier than now must roll to next year",
);

// Negatives -> 0 (caller falls back to the 7-day default TTL and the ordinary 30m reprobe).
assert.equal(claudeCapResetUntilFromText("some unrelated output", now), 0, "no reset phrase -> 0");
assert.equal(claudeCapResetUntilFromText("", now), 0, "empty -> 0");
assert.equal(claudeCapResetUntilFromText("resets soon", now), 0, "no time -> 0");
assert.equal(claudeCapResetUntilFromText(null, now), 0, "null -> 0");

console.log("ok - claudeCapResetUntilFromText parses Claude cap-notice reset times");
