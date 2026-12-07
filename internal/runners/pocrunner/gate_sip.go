package pocrunner

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"

	"github.com/hazcod/appleworm/internal/config"
)

// SIPGate is a pre-execute listener that rejects runs which require SIP to be
// enabled when the target reports SIP as disabled.
func SIPGate(event interface{}) error {
	e, ok := event.(PreExecuteEvent)
	if !ok {
		return nil
	}
	if !e.Run.SIPRequired {
		return nil
	}
	sipOn, err := sipStateEnabled(e.Run)
	if err != nil {
		return fmt.Errorf("SIP check failed: %w", err)
	}
	if !sipOn {
		return errors.New("SIP is off on target; run rejected")
	}
	return nil
}

// sipStateEnabled reports whether the target has System Integrity Protection
// enabled. For local targets it runs csrutil status. For remote targets it is
// run through the same ssh path via a helper runner.
func sipStateEnabled(run PocRun) (bool, error) {
	if run.SIPCheckOverride != nil {
		return *run.SIPCheckOverride, nil
	}
	if isLocalTarget(run.TargetHost) {
		out, err := exec.Command("csrutil", "status").CombinedOutput()
		if err != nil {
			return false, fmt.Errorf("csrutil status: %w", err)
		}
		return strings.Contains(string(out), "System Integrity Protection status: enabled."), nil
	}
	// Remote target: execute csrutil status over SSH using the same options the
	// runner would use. We construct a throwaway runner for this command.
	r := &localRunner{cfg: config.VerificationConfig{
		TargetHost: run.TargetHost,
		TargetUser: run.TargetUser,
		SSHKeyPath: run.SSHKeyPath,
		ConnectSec: run.ConnectSec,
	}}
	out, err := r.sshRun(context.Background(), r.cfg, "csrutil status")
	if err != nil {
		return false, fmt.Errorf("remote csrutil status: %w", err)
	}
	return strings.Contains(out, "System Integrity Protection status: enabled."), nil
}
