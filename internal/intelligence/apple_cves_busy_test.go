package intelligence

import (
	"errors"
	"path/filepath"
	"testing"

	sqlite3 "github.com/mattn/go-sqlite3"
)

func TestIsAppleCVEStoreBusyTypedOnly(t *testing.T) {
	if !IsAppleCVEStoreBusy(sqlite3.Error{Code: sqlite3.ErrBusy}) {
		t.Fatal("busy not detected")
	}
	if IsAppleCVEStoreBusy(errors.New("database is locked")) {
		t.Fatal("prose must not match")
	}
	if IsAppleCVEStoreBusy(sqlite3.Error{Code: sqlite3.ErrConstraint}) {
		t.Fatal("constraint is not busy")
	}
}

func TestNewAppleCVEStoreUsesWAL(t *testing.T) {
	s, err := NewAppleCVEStore(filepath.Join(t.TempDir(), "cve.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	var mode string
	if err := s.db.QueryRow(`PRAGMA journal_mode`).Scan(&mode); err != nil || mode != "wal" {
		t.Fatalf("mode=%q err=%v", mode, err)
	}
}
