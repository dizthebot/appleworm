package shared

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// SecureTempDir creates root with 0700 if missing, then creates a random
// subdirectory using crypto/rand, also mode 0700.
func SecureTempDir(root string) (string, error) {
	if root == "" {
		return "", errors.New("SecureTempDir: empty root")
	}
	if err := os.MkdirAll(root, 0o700); err != nil {
		return "", fmt.Errorf("SecureTempDir: mkdir %s: %w", root, err)
	}
	var buf [8]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", fmt.Errorf("SecureTempDir: rand: %w", err)
	}
	sub := filepath.Join(root, hex.EncodeToString(buf[:]))
	if err := os.MkdirAll(sub, 0o700); err != nil {
		return "", fmt.Errorf("SecureTempDir: mkdir %s: %w", sub, err)
	}
	return sub, nil
}

// SecureWriteFile creates parent directories with 0700 and writes path with
// mode 0600. If the file already exists it is overwritten atomically via a
// temp file in the same directory; O_EXCL is used only when the file does not
// exist to avoid following a pre-existing symlink.
func SecureWriteFile(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("SecureWriteFile: mkdir %s: %w", dir, err)
	}

	// If the file does not exist, create with O_EXCL so a symlink race cannot
	// redirect the write.
	fi, err := os.Lstat(path)
	if err == nil && fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("SecureWriteFile: path %s is a symlink; remove it first", path)
	}
	if os.IsNotExist(err) {
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return fmt.Errorf("SecureWriteFile: create %s: %w", path, err)
		}
		if _, err := f.Write(data); err != nil {
			_ = f.Close()
			return fmt.Errorf("SecureWriteFile: write %s: %w", path, err)
		}
		return f.Close()
	}

	// File exists: overwrite via temp+rename to keep the write atomic.
	tmp, err := os.CreateTemp(dir, ".swf-*")
	if err != nil {
		return fmt.Errorf("SecureWriteFile: createtemp %s: %w", path, err)
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return fmt.Errorf("SecureWriteFile: write %s: %w", tmpName, err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("SecureWriteFile: close %s: %w", tmpName, err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("SecureWriteFile: rename %s: %w", path, err)
	}
	return nil
}

// SecureRemove deletes path. If path is a symlink or junction it unlinks only
// the link; if it is a real directory it removes recursively. This avoids the
// common symlink-following hazard of rm -rf on an attacker-controlled path.
func SecureRemove(path string) error {
	fi, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("SecureRemove: lstat %s: %w", path, err)
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		if err := os.Remove(path); err != nil {
			return fmt.Errorf("SecureRemove: unlink symlink %s: %w", path, err)
		}
		return nil
	}
	if fi.IsDir() {
		if err := os.RemoveAll(path); err != nil {
			return fmt.Errorf("SecureRemove: rmdir %s: %w", path, err)
		}
		return nil
	}
	if err := os.Remove(path); err != nil {
		return fmt.Errorf("SecureRemove: remove %s: %w", path, err)
	}
	return nil
}

// ScrubEnv returns a copy of env with entries whose names contain KEY, SECRET,
// TOKEN, or PASSWORD removed. This prevents harness credentials from leaking
// into spawned command environments.
func ScrubEnv(env []string) []string {
	out := make([]string, 0, len(env))
	for _, e := range env {
		i := stringsIndexByte(e, '=')
		name := e
		if i >= 0 {
			name = e[:i]
		}
		up := toUpper(name)
		if containsAny(up, []string{"KEY", "SECRET", "TOKEN", "PASSWORD"}) {
			continue
		}
		out = append(out, e)
	}
	return out
}

func stringsIndexByte(s string, c byte) int {
	for i := 0; i < len(s); i++ {
		if s[i] == c {
			return i
		}
	}
	return -1
}

func toUpper(s string) string {
	b := make([]byte, len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'a' && c <= 'z' {
			c = c - ('a' - 'A')
		}
		b[i] = c
	}
	return string(b)
}

func containsAny(s string, subs []string) bool {
	for _, sub := range subs {
		for i := 0; i+len(sub) <= len(s); i++ {
			if s[i:i+len(sub)] == sub {
				return true
			}
		}
	}
	return false
}
