package shared

import (
	"errors"
	"os"
	"syscall"
	"time"
)

// DisposeProcess terminates a process gracefully and then forcefully. It sends
// SIGTERM, waits up to termWait, sends SIGKILL if still alive, and waits up to
// killWait for the process to exit. The process must be a child or otherwise
// waitable by the caller.
func DisposeProcess(proc *os.Process) error {
	if proc == nil {
		return errors.New("DisposeProcess: nil process")
	}

	const termWait = 5 * time.Second
	const killWait = 5 * time.Second

	// Send SIGTERM and wait.
	_ = proc.Signal(syscall.SIGTERM)
	waitDone := make(chan error, 1)
	go func() { _, err := proc.Wait(); waitDone <- err }()

	select {
	case <-waitDone:
		return nil
	case <-time.After(termWait):
	}

	// Still running: force kill.
	_ = proc.Kill()
	select {
	case <-waitDone:
		return nil
	case <-time.After(killWait):
		return errors.New("DisposeProcess: process did not exit after SIGKILL")
	}
}
