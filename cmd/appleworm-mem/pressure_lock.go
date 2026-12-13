package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"syscall"
	"time"

	"github.com/hazcod/appleworm/internal/huntstrategy/learning"
)

// pressureLockDeadlineEnv bounds how long acquirePressureLock waits for a
// contended flock before giving up. A stuck exclusive holder (a slow or wedged
// `observe` write) must not wedge every subsequent control-plane writer
// indefinitely, so acquisition is a bounded poll, not a blocking LOCK_EX.
const pressureLockDeadlineEnv = "APPLEWORM_MEM_PRESSURE_LOCK_DEADLINE_SEC"

const (
	defaultPressureLockDeadline = 30 * time.Second
	pressureLockPollInterval    = 25 * time.Millisecond
)

// errPressureLockTimeout is a typed, transient-infra error: the lock remains
// held, possibly by a legitimate long diff. Callers must exit non-zero, and
// the loop must treat it as retry-later, never as a negative/dead verdict.
var errPressureLockTimeout = errors.New("acquisition timed out (transient-infra): pressure lock remains held; retry later")

func pressureLockDeadline() time.Duration {
	if v := os.Getenv(pressureLockDeadlineEnv); v != "" {
		if f, err := strconv.ParseFloat(v, 64); err == nil && f > 0 {
			return time.Duration(f * float64(time.Second))
		}
	}
	return defaultPressureLockDeadline
}

type pressureMode uint8

const (
	pressureNone pressureMode = iota
	pressureShared
	pressureExclusive
)

// commandPressureMode keeps the memory-heavy variant differ from overlapping
// short-lived control-plane writers. Writers share the lock with each other;
// only diff is exclusive, so normal feedback and lease concurrency is preserved.
func commandPressureMode(args []string) pressureMode {
	if len(args) == 0 {
		return pressureNone
	}
	switch args[0] {
	case "diff":
		// The diff computes for minutes before touching its cache. Its write
		// section acquires the exclusive lock in cmdDiff instead.
		return pressureNone
	case "feedback":
		if len(args) > 1 {
			switch args[1] {
			case "action", "observation", "issue", "summary", "issues":
				return pressureNone
			case "ingest-logs":
				for _, arg := range args[2:] {
					if arg == "-dry-run" || arg == "-health-probe" {
						return pressureNone
					}
				}
			}
		}
		return pressureShared
	case "release-prefix":
		// Startup cleanup uses the lease ledger's own lock. Waiting behind a
		// long exclusive variant diff here prevents the hunter from starting.
		return pressureNone
	case "lease", "release", "release-worker", "renew-worker":
		// Lease coordination is tiny and has its own ledger lock. Blocking it
		// behind a 15-minute variant diff makes hunters miss leases before any
		// target work starts.
		return pressureNone
	case "observe":
		// Observe writes use the learning store's own per-ledger locks. Blocking
		// them behind an out-of-cycle variant diff drops durable outcome rows
		// while feedback observations continue, splitting queue state from
		// learning state.
		return pressureNone
	case "learn", "intervene":
		// These writes use the learning store's per-ledger locks. A stuck
		// variant diff must not suppress outcome and intervention telemetry.
		return pressureNone
	default:
		return pressureNone
	}
}

func acquirePressureLock(path string, exclusive bool) (func(), error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o644)
	if err != nil {
		return nil, err
	}
	op := syscall.LOCK_SH
	if exclusive {
		op = syscall.LOCK_EX
	}
	deadline := time.Now().Add(pressureLockDeadline())
	for {
		err := syscall.Flock(int(f.Fd()), op|syscall.LOCK_NB)
		if err == nil {
			break
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) {
			_ = f.Close()
			return nil, err
		}
		if time.Now().After(deadline) {
			holder, _ := io.ReadAll(io.LimitReader(f, 256))
			_ = f.Close()
			if len(holder) > 0 {
				return nil, fmt.Errorf("%w: %s", errPressureLockTimeout, holder)
			}
			return nil, errPressureLockTimeout
		}
		time.Sleep(pressureLockPollInterval)
	}
	if exclusive {
		if err := f.Truncate(0); err != nil {
			_ = f.Close()
			return nil, err
		}
		if _, err := f.WriteAt([]byte(fmt.Sprintf("pid=%d started=%s", os.Getpid(), time.Now().UTC().Format(time.RFC3339))), 0); err != nil {
			_ = f.Close()
			return nil, err
		}
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			if exclusive {
				_ = f.Truncate(0)
			}
			_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
			_ = f.Close()
		})
	}, nil
}

func acquireCommandPressureLock(args []string) (func(), error) {
	mode := commandPressureMode(args)
	if mode == pressureNone {
		return func() {}, nil
	}
	path := filepath.Join(learning.DataRoot(), "appleworm-mem-pressure.lock")
	release, err := acquirePressureLock(path, mode == pressureExclusive)
	if err != nil {
		return nil, fmt.Errorf("appleworm-mem pressure lock: %w", err)
	}
	return release, nil
}

func acquireDiffWritePressureLock() (func(), error) {
	path := filepath.Join(learning.DataRoot(), "appleworm-mem-pressure.lock")
	release, err := acquirePressureLock(path, true)
	if err != nil {
		return nil, fmt.Errorf("appleworm-mem pressure lock: %w", err)
	}
	return release, nil
}
