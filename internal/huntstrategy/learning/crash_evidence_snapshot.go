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
	dir := filepath.Join(DataRoot(), "crash-evidence")
	if strings.HasPrefix(filepath.Clean(path), filepath.Clean(dir)+string(filepath.Separator)) {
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
