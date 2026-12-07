package main

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
)

// Real M2 process snapshot shape. pid, ppid, command.
//
// smb-xsym-probe: `tart run --no-graphics smb-xsym-probe` reparented to launchd (ppid 1)
// because the hunter that started it exited. This is the guest that produced 47 identical
// transient-infra/tart-vm feedback rows.
const psOrphanSnapshot = `
  501     1 /sbin/launchd
52816     1 /opt/homebrew/Cellar/tart/2.32.1/libexec/tart.app/Contents/MacOS/tart run --no-graphics smb-xsym-probe
77194  6714 /Users/example/.local/bin/claude -p Never invoke raw ` + "`tart run`" + ` in the background: it escapes the hunter process group
`

// EXACT FAILURE REPRO. Before this fix the guest was counted by the capacity wait but was
// invisible to reapOrphanClones (matches `<clonePrefix>-<pid>` only) and to
// stopRunningAPPLEWORMVMs (matches an `appleworm-` prefix only), so the fleet stayed full forever.
func TestUnownedOrphanGuestIsReaped(t *testing.T) {
	var stopped []string
	tart := func(_ int, args ...string) (string, error) {
		if len(args) > 0 && args[0] == "list" {
			return `[{"Name":"smb-xsym-probe","State":"running"}]`, nil
		}
		if len(args) == 2 && args[0] == "stop" {
			stopped = append(stopped, args[1])
			return "", nil
		}
		return "", nil
	}
	ev := reapUnownedRunningGuests(tart, func() (string, error) { return psOrphanSnapshot, nil })

	if len(stopped) != 1 || stopped[0] != "smb-xsym-probe" {
		t.Fatalf("orphan guest must be stopped to free the fleet slot, stopped=%v", stopped)
	}
	if !strings.Contains(ev, "stopped unowned guest smb-xsym-probe") {
		t.Errorf("reap must be recorded in evidence, got %q", ev)
	}
	// Never delete: a reap must cost at most a guest reboot.
	for _, name := range stopped {
		if name == "" {
			t.Error("empty guest name reaped")
		}
	}
}

// OPPOSITE EDGE 1. A guest whose `tart run` still has a live non-launchd parent is in
// active use by an operator shell or a live hunter and must NEVER be reaped.
func TestLiveOwnedGuestIsNeverReaped(t *testing.T) {
	ps := `
99001 77194 /opt/homebrew/Cellar/tart/2.32.1/libexec/tart.app/Contents/MacOS/tart run --no-graphics appleworm-vm-77194
77194  6714 /Users/example/.local/bin/claude -p hunting
`
	var stopped []string
	tart := func(_ int, args ...string) (string, error) {
		if len(args) > 0 && args[0] == "list" {
			return `[{"Name":"appleworm-vm-77194","State":"running"}]`, nil
		}
		if len(args) == 2 && args[0] == "stop" {
			stopped = append(stopped, args[1])
		}
		return "", nil
	}
	if ev := reapUnownedRunningGuests(tart, func() (string, error) { return ps, nil }); ev != "" {
		t.Errorf("a live-owned guest must not be reaped, got %q", ev)
	}
	if len(stopped) != 0 {
		t.Fatalf("live-owned guest was stopped: %v", stopped)
	}
}

// OPPOSITE EDGE 2. Ownership must be anchored to the tart executable. Hunter processes
// carry the whole APPLEWORM prompt in argv and that prompt contains the literal text
// "tart run", so a substring scan would attribute ownership to a hunter and make a real
// orphan look owned -- silently restoring the wedge this fix removes.
func TestHunterArgvIsNotMistakenForAGuestOwner(t *testing.T) {
	owners := parseTartRunOwners(psOrphanSnapshot)
	if ppid, ok := owners["smb-xsym-probe"]; !ok || ppid != 1 {
		t.Fatalf("orphan owner must parse as ppid 1, got ppid=%d ok=%v", ppid, ok)
	}
	for name := range owners {
		if strings.Contains(name, "background") || strings.Contains(name, "escapes") {
			t.Errorf("hunter prompt argv was parsed as a VM owner: %q", name)
		}
	}
	if len(owners) != 1 {
		t.Errorf("only the real tart run process may register ownership, got %v", owners)
	}
}

// FAIL-CLOSED. If the process snapshot fails, ownership is unprovable and nothing may be
// reaped: a false reap of a guest in active use is worse than waiting for the slot.
func TestReapIsFailClosedWhenOwnershipUnprovable(t *testing.T) {
	var stopped []string
	tart := func(_ int, args ...string) (string, error) {
		if len(args) > 0 && args[0] == "list" {
			return `[{"Name":"smb-xsym-probe","State":"running"}]`, nil
		}
		if len(args) == 2 && args[0] == "stop" {
			stopped = append(stopped, args[1])
		}
		return "", nil
	}
	if ev := reapUnownedRunningGuests(tart, func() (string, error) { return "", errors.New("ps failed") }); ev != "" {
		t.Errorf("must not reap when ownership cannot be proven, got %q", ev)
	}
	if len(stopped) != 0 {
		t.Fatalf("reaped without ownership proof: %v", stopped)
	}
}

// Stopped guests hold no fleet slot and must never be touched.
func TestStoppedGuestsAreNotReaped(t *testing.T) {
	var stopped []string
	tart := func(_ int, args ...string) (string, error) {
		if len(args) > 0 && args[0] == "list" {
			return `[{"Name":"macos-26.6-25g72-sipon","State":"stopped"},{"Name":"appleworm-vm-25f71-yarr","State":"stopped"}]`, nil
		}
		if len(args) == 2 && args[0] == "stop" {
			stopped = append(stopped, args[1])
		}
		return "", nil
	}
	if ev := reapUnownedRunningGuests(tart, func() (string, error) { return psOrphanSnapshot, nil }); ev != "" {
		t.Errorf("stopped guests hold no slot and must not be reaped, got %q", ev)
	}
	if len(stopped) != 0 {
		t.Fatalf("stopped guest was reaped: %v", stopped)
	}
}

func TestReapKillSwitch(t *testing.T) {
	t.Setenv("APPLEWORM_TART_ORPHAN_REAP", "0")
	called := false
	tart := func(_ int, _ ...string) (string, error) { called = true; return "", nil }
	if ev := reapUnownedRunningGuests(tart, func() (string, error) { return psOrphanSnapshot, nil }); ev != "" {
		t.Errorf("kill switch must disable the reap, got %q", ev)
	}
	if called {
		t.Error("kill switch must short-circuit before touching tart")
	}
}

// A guest with no `tart run` process at all is also unowned: nothing can ever free it.
func TestGuestWithNoOwnerProcessIsUnowned(t *testing.T) {
	got := unownedRunningGuests([]string{"ghost-vm"}, map[string]int{})
	if len(got) != 1 || got[0] != "ghost-vm" {
		t.Fatalf("a running guest with no owner process must be unowned, got %v", got)
	}
}

// ORDERING REGRESSION. The ownership reap must run after the name-keyed clone reap and
// before the authoritative capacity wait, otherwise the wait fails on a slot the reap
// would have freed -- the exact 2026-07-31 defect, re-introduced through a different door.
func TestUnownedGuestReapRunsBeforeAuthoritativeFleetWait(t *testing.T) {
	b, rerr := os.ReadFile("verifyvm.go")
	if rerr != nil {
		t.Fatalf("read verifyvm.go: %v", rerr)
	}
	src := string(b)

	cloneReap := strings.Index(src, "reapOrphanClones(strings.TrimSpace(lab.Tart.ClonePrefix)")
	ownerReap := strings.Index(src, "reapUnownedRunningGuests(tartCmd, hostProcessSnapshot)")
	fatalWait := strings.Index(src, "waitForTartFleetRunCapacity(verifyVMMaxConcurrent(), verifyVMFleetSlotTimeout()")

	if cloneReap < 0 || ownerReap < 0 || fatalWait < 0 {
		t.Fatalf("could not locate reap/wait call sites: clone=%d owner=%d wait=%d", cloneReap, ownerReap, fatalWait)
	}
	if !(cloneReap < ownerReap && ownerReap < fatalWait) {
		t.Errorf("required order is reapOrphanClones -> reapUnownedRunningGuests -> authoritative wait, got %d/%d/%d",
			cloneReap, ownerReap, fatalWait)
	}
}

// The reap must never delete a guest. Deleting an operator VM would be unrecoverable;
// stopping one costs a reboot.
func TestReapNeverDeletes(t *testing.T) {
	var verbs []string
	tart := func(_ int, args ...string) (string, error) {
		if len(args) > 0 {
			verbs = append(verbs, args[0])
		}
		if len(args) > 0 && args[0] == "list" {
			return `[{"Name":"smb-xsym-probe","State":"running"}]`, nil
		}
		return "", nil
	}
	_ = reapUnownedRunningGuests(tart, func() (string, error) { return psOrphanSnapshot, nil })
	for _, v := range verbs {
		if v == "delete" {
			t.Fatalf("reap must never delete a guest, verbs=%v", verbs)
		}
	}
	if fmt.Sprint(verbs) == "[]" {
		t.Error("expected the reap to interrogate tart")
	}
}
