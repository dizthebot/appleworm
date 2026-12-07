# Runtime data

Appleworm writes learning ledgers, submission state, local target inventories,
generated research indexes, and parser backlogs under this directory. Those
files are machine-specific and are ignored by Git.

Only the deterministic `skill_index.json` catalog and public reference datasets
under `data/intel` are versioned. Back up the untracked runtime data separately
when moving an active installation.
