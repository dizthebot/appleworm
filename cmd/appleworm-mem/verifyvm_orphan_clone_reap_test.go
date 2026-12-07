package main

import (
	"os"
	"strings"
	"testing"
)

// tartListFixture mirrors the real `tart list` shape observed on the M2 host, including the
// long-lived named bases and the refresh candidate that must NEVER be reaped.
const tartListFixture = `Source Name                                   Disk Size  State
local  macos-27.0-26a5416b-sipon              100  30    stopped
local  macos-27.0-26a5416b-sipoff             100  30    stopped
local  appleworm-28844                             100  30    stopped
local  appleworm-vm-36668                          100  4     running
local  appleworm-vm-25f71-yarr                     100  8     stopped
local  appleworm-vm-25e253-jsc-b4c9                100  8     stopped
local  appleworm-refresh-macos-27.0-26a5421a-sipon.15072 100 12 stopped
local  smb-xsym-probe                         100  9     running
`

func protectedFixture() map[string]bool {
	return map[string]bool{
		"macos-27.0-26a5416b-sipon":  true,
		"macos-27.0-26a5416b-sipoff": true,
	}
}

// RED: the exact production miss. `appleworm-28844` carries the APPLEWORM ownership prefix and a dead
// owner pid, but not the configured `appleworm-vm` clone prefix, so the only delete-capable
// reaper skipped it for nine days while it held 30 GB. That pushed the host under
// scripts/tart-base-refresh.sh MIN_FREE_DISK_GB and deadlocked every SIP-on base refresh.
func TestOrphanCloneCandidatesReapsAPPLEWORMOwnedCloneOutsideConfiguredPrefix(t *testing.T) {
	dead := func(int) bool { return false }
	got := orphanCloneCandidates(tartListFixture, "appleworm-vm", protectedFixture(), dead)
	if !contains(got, "appleworm-28844") {
		t.Fatalf("appleworm-28844 (APPLEWORM-owned, dead owner pid) must be reaped, got %v", got)
	}
	if !contains(got, "appleworm-vm-36668") {
		t.Fatalf("configured-prefix clones must still be reaped, got %v", got)
	}
}

// Opposite edge 1: a LIVE owner must never lose its clone, whichever prefix it carries.
// A false delete destroys a running verification; a missed delete only costs disk.
func TestOrphanCloneCandidatesNeverReapsLiveOwner(t *testing.T) {
	alive := func(int) bool { return true }
	if got := orphanCloneCandidates(tartListFixture, "appleworm-vm", protectedFixture(), alive); len(got) != 0 {
		t.Fatalf("no clone with a live owner may be reaped, got %v", got)
	}
}

// Opposite edge 2: names whose trailing segment is not a pid, protected bases, and non-APPLEWORM
// guests must survive even when every pid on the host is dead. This is the guard that keeps
// the widened prefix from eating the 100 GB SIP-on/SIP-off bases and the refresh candidate.
func TestOrphanCloneCandidatesSparesBasesRefreshCandidatesAndForeignGuests(t *testing.T) {
	dead := func(int) bool { return false }
	got := orphanCloneCandidates(tartListFixture, "appleworm-vm", protectedFixture(), dead)
	for _, keep := range []string{
		"macos-27.0-26a5416b-sipon",
		"macos-27.0-26a5416b-sipoff",
		"appleworm-vm-25f71-yarr",
		"appleworm-vm-25e253-jsc-b4c9",
		"appleworm-refresh-macos-27.0-26a5421a-sipon.15072",
		"smb-xsym-probe",
	} {
		if contains(got, keep) {
			t.Fatalf("%s must never be a reap candidate, got %v", keep, got)
		}
	}
}

// Opposite edge 3: an APPLEWORM-owned name that IS listed as protected must survive even with a
// dead pid suffix, so protection outranks the ownership prefix.
func TestOrphanCloneCandidatesHonoursProtectedAPPLEWORMName(t *testing.T) {
	dead := func(int) bool { return false }
	protected := protectedFixture()
	protected["appleworm-28844"] = true
	if got := orphanCloneCandidates(tartListFixture, "appleworm-vm", protected, dead); contains(got, "appleworm-28844") {
		t.Fatalf("a protected name must never be reaped, got %v", got)
	}
}

// pidAlive must fail SAFE: the ambiguous EPERM case (process exists, other user) counts as
// alive so the clone is kept. pid 1 (launchd, root) is the portable EPERM probe for uid!=0.
func TestPidAliveFailsSafeOnLiveAndAmbiguousProcesses(t *testing.T) {
	if !pidAlive(os.Getpid()) {
		t.Fatal("the current process must be reported alive")
	}
	if !pidAlive(1) {
		t.Fatal("launchd must be reported alive (EPERM must not read as dead)")
	}
	if pidAlive(1 << 30) {
		t.Fatal("an impossible pid must be reported dead")
	}
}

// The reaper must stay wired to the configured prefix AND the protected-base list, so a
// future config change cannot silently re-narrow or unprotect it.
func TestReapOrphanClonesCallSitePassesPrefixAndProtectedBases(t *testing.T) {
	src, err := os.ReadFile("verifyvm.go")
	if err != nil {
		t.Fatalf("read verifyvm.go: %v", err)
	}
	if !strings.Contains(string(src), "reapOrphanClones(strings.TrimSpace(lab.Tart.ClonePrefix), lab.Tart.ProtectedBases...)") {
		t.Fatal("reapOrphanClones must receive both the configured clone prefix and the protected bases")
	}
}

func contains(list []string, want string) bool {
	for _, v := range list {
		if v == want {
			return true
		}
	}
	return false
}
