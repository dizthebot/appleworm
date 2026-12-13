package learning

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
)

// SnapshotCrashEvidence copies a crash artifact into the durable crash-evidence
// store (the same store crashwatch uses) and returns the durable path, so a
// verify-vm victim IPS cited by an observe row survives lead-workspace reaping.
// The name carries a content hash prefix so distinct artifacts with the same
// basename never collide. On any failure it returns the original path.
func SnapshotCrashEvidence(path string, raw []byte) string {
	if path == "" || len(raw) == 0 {
		return path
	}
	dir := crashEvidenceStoreDir()
	if inCrashEvidenceStore(path) {
		return path
	}
	sum := sha256.Sum256(raw)
	dst := filepath.Join(dir, hex.EncodeToString(sum[:4])+"-"+filepath.Base(path))
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return path
	}
	if st, err := os.Stat(dst); err != nil || st.Size() == 0 {
		if err := os.WriteFile(dst, raw, 0o644); err != nil {
			return path
		}
	}
	return dst
}

// crashEvidenceStoreDir is the durable crash-evidence store under the learning data root: the single
// definition SnapshotCrashEvidence writes into and crashIPSProves admits. DataRoot defaults to the
// repo-relative "data/learning", so a snapshotted artifact's path is relative too.
func crashEvidenceStoreDir() string {
	return filepath.Join(DataRoot(), "crash-evidence")
}

// inCrashEvidenceStore reports whether p names a file inside the durable crash-evidence store. Both
// sides resolve against the working directory, so a repo-relative row written by one process still
// matches in another process whose DataRoot was set absolute.
func inCrashEvidenceStore(p string) bool {
	p = strings.TrimSpace(p)
	if p == "" {
		return false
	}
	dir, err := filepath.Abs(crashEvidenceStoreDir())
	if err != nil {
		return false
	}
	path, err := filepath.Abs(p)
	if err != nil {
		return false
	}
	return strings.HasPrefix(path, dir+string(filepath.Separator))
}
