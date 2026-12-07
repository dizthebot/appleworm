// Non-destructive blast-radius preservation.
//
// The hunter blast-radius guard reverts protected source edits with
// `git checkout HEAD -- <file>`. For a TRACKED file that operation is IRREVERSIBLE: the
// pre-revert bytes exist in no git object, index, stash, or reflog, so any guard misfire
// destroys work with no recovery path. The guard's original quarantine only ever saved
// UNTRACKED paths, so every tracked protected edit it reverted was simply gone.
//
// Observed live 2026-07-31T04:51Z: a 16-file fork-recovery merge (recovering 9 commits that
// had been dropped from origin/main) was annihilated in a single cycle-start guard run by a
// hunter (pid 18761) that had booted before lease support landed (d0162868, 03:19Z) and so
// could not see the overseer source lease at all. Only the one untracked file was quarantined.
//
// Ownership, lease and process-staleness bugs can be re-litigated later; deleted work cannot.
// Preserving the exact bytes first makes the ENTIRE class of guard misfire recoverable,
// regardless of which ownership signal failed. Containment is unchanged: the offending edit
// still leaves the working tree.
import fs from "node:fs";
import path from "node:path";

export const BLAST_RADIUS_QUARANTINE_DIR = path.join("work", "blast-radius-quarantine");

export function blastRadiusPreservedName(relPath, stamp) {
  return `${stamp}_reverted_${String(relPath).split("/").join("__")}`;
}

export function protectedSourceDiffersFromRef(root, relPath, { readRef = null } = {}) {
  const abs = path.join(root, relPath);
  let current = null;
  let ref = null;
  try {
    if (fs.existsSync(abs) && fs.statSync(abs).isFile()) current = fs.readFileSync(abs);
  } catch {}
  if (typeof readRef === "function") {
    try { ref = Buffer.from(readRef(relPath)); } catch { ref = null; }
  }
  if (current == null && ref == null) return fs.existsSync(abs);
  if (current == null || ref == null) return true;
  return Buffer.compare(current, ref) !== 0;
}

// Returns the repo-relative path of the preserved copy, or null when there was nothing to
// preserve (file absent, or working copy already identical to the ref being restored).
// `readRef` is injectable so the behaviour can be tested without a git repo.
export function preserveProtectedSourceBeforeRevert(root, relPath, {
  readRef = null,
  nowMs = Date.now(),
} = {}) {
  try {
    const abs = path.join(root, relPath);
    if (!fs.existsSync(abs)) return null;
    const current = fs.readFileSync(abs);
    let head = null;
    if (typeof readRef === "function") {
      try { head = readRef(relPath); } catch { head = null; }
    }
    if (head != null && Buffer.compare(Buffer.from(head), current) === 0) return null;
    const dir = path.join(root, BLAST_RADIUS_QUARANTINE_DIR);
    fs.mkdirSync(dir, { recursive: true });
    const stamp = new Date(nowMs).toISOString().replace(/[:.]/g, "-");
    const dest = path.join(dir, blastRadiusPreservedName(relPath, stamp));
    fs.writeFileSync(dest, current);
    return path.relative(root, dest);
  } catch {
    return null;
  }
}
