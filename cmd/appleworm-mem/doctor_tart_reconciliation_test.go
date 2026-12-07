package main

import (
	"strings"
	"testing"
	"time"

	"github.com/hazcod/appleworm/internal/labresources"
)

// A historical pre-fix victim base is the artifact the lab-base-absent blocker class keeps
// asking for. Registering it under the standard managed name must be healthy, or the only way
// to satisfy the blocker is an off-convention name that every other tool mis-handles.
func TestTartVMHealthAllowsRegisteredCVEVictimUnderManagedSIPName(t *testing.T) {
	now := time.Now()
	writeDoctorFeedbackRows(t,
		doctorSmokeRecord("macos-26.5.2-25f84-sipon", "completed_no_crash", now.Unix()),
		doctorSmokeRecord("macos-26.5.2-25f84-sipoff", "completed_no_crash", now.Unix()),
		doctorSmokeRecord("macos-26.5-25f71-sipon", "completed_no_crash", now.Unix()),
	)
	lab := currentHostLabResources()
	lab.Tart.ProtectedBases = append(lab.Tart.ProtectedBases, "macos-26.5-25f71-sipon")
	lab.Tart.Bases = append(lab.Tart.Bases, labresources.Base{
		Name: "macos-26.5-25f71-sipon", MacOSVersion: "26.5", Build: "25F71",
		SIP: "on", Role: "cve-victim", Status: "protected",
	})
	ok, hard, detail := tartVMHealthFromInventory(lab, tartVMInventory{Names: map[string]bool{
		"macos-26.5.2-25f84-sipon": true, "macos-26.5.2-25f84-sipoff": true, "macos-26.5-25f71-sipon": true,
	}}, doctorHostOS{Version: "26.5.2", Build: "25F84"})
	if !ok || hard {
		t.Fatalf("registered protected cve-victim under managed name should be healthy, got ok=%v hard=%v detail=%q", ok, hard, detail)
	}
	if strings.Contains(detail, "unselected/stale APPLEWORM-managed macOS SIP base") {
		t.Fatalf("registered cve-victim must not be reported as stale drift: %s", detail)
	}
}

// Opposite edge: the exemption is keyed on COMPLETE registered cve-victim metadata, not on the
// name. A managed-name guest that is merely protected, or carries another role, is still stale
// drift and must stay a hard blocker.
func TestTartVMHealthStillBlocksManagedSIPNameWithoutCVEVictimRegistration(t *testing.T) {
	for _, tc := range []struct {
		name string
		base *labresources.Base
		prot bool
	}{
		{name: "unregistered"},
		{name: "protected-but-wrong-role", prot: true, base: &labresources.Base{
			Name: "macos-26.5-25f71-sipon", MacOSVersion: "26.5", Build: "25F71",
			SIP: "on", Role: "verify-sipon", Status: "protected"}},
		{name: "cve-victim-missing-build", prot: true, base: &labresources.Base{
			Name: "macos-26.5-25f71-sipon", MacOSVersion: "26.5",
			SIP: "on", Role: "cve-victim", Status: "protected"}},
		{name: "cve-victim-not-protected-status", prot: true, base: &labresources.Base{
			Name: "macos-26.5-25f71-sipon", MacOSVersion: "26.5", Build: "25F71",
			SIP: "on", Role: "cve-victim", Status: "candidate"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			now := time.Now()
			writeDoctorFeedbackRows(t,
				doctorSmokeRecord("macos-26.5.2-25f84-sipon", "completed_no_crash", now.Unix()),
				doctorSmokeRecord("macos-26.5.2-25f84-sipoff", "completed_no_crash", now.Unix()),
			)
			lab := currentHostLabResources()
			if tc.prot {
				lab.Tart.ProtectedBases = append(lab.Tart.ProtectedBases, "macos-26.5-25f71-sipon")
			}
			if tc.base != nil {
				lab.Tart.Bases = append(lab.Tart.Bases, *tc.base)
			}
			ok, hard, detail := tartVMHealthFromInventory(lab, tartVMInventory{Names: map[string]bool{
				"macos-26.5.2-25f84-sipon": true, "macos-26.5.2-25f84-sipoff": true, "macos-26.5-25f71-sipon": true,
			}}, doctorHostOS{Version: "26.5.2", Build: "25F84"})
			if ok || !hard {
				t.Fatalf("stale managed SIP base must stay a hard blocker, got ok=%v hard=%v detail=%q", ok, hard, detail)
			}
		})
	}
}

// A Packer IPSW build creates the final managed name before the guest is ready to be
// registered. Doctor must keep that in-progress state visible without declaring stale drift,
// or every legitimate historical victim build makes strict self-audit red for its full runtime.
func TestTartVMHealthAllowsActivelyBuildingHistoricalVictim(t *testing.T) {
	now := time.Now()
	writeDoctorFeedbackRows(t,
		doctorSmokeRecord("macos-27.0-26a428-sipon", "completed_no_crash", now.Unix()),
		doctorSmokeRecord("macos-27.0-26a428-sipoff", "completed_no_crash", now.Unix()),
	)
	lab := currentHostLabResources()
	lab.Tart.SIPOnBase = "macos-27.0-26a428-sipon"
	lab.Tart.SIPOffBase = "macos-27.0-26a428-sipoff"
	lab.Tart.ProtectedBases = []string{"macos-27.0-26a428-sipon", "macos-27.0-26a428-sipoff"}
	lab.Tart.Bases = []labresources.Base{
		{Name: "macos-27.0-26a428-sipon", MacOSVersion: "27.0", Build: "26A428", SIP: "on", Status: "protected"},
		{Name: "macos-27.0-26a428-sipoff", MacOSVersion: "27.0", Build: "26A428", SIP: "off", Status: "protected"},
	}
	inv := tartVMInventory{
		Names: map[string]bool{
			"macos-27.0-26a428-sipon": true, "macos-27.0-26a428-sipoff": true,
			"macos-26.5.2-25f84-sipon": true,
		},
		Running:        map[string]bool{"macos-26.5.2-25f84-sipon": true},
		ActiveBuilds:   map[string]bool{"macos-26.5.2-25f84-sipon": true},
		ManagedRunning: map[string]bool{},
		Guests:         map[string]tartGuest{},
	}
	ok, hard, detail := tartVMHealthFromInventory(lab, inv, doctorHostOS{Version: "27.0", Build: "26A428"})
	if !ok || hard {
		t.Fatalf("active historical victim build must be non-hard, got ok=%v hard=%v detail=%q", ok, hard, detail)
	}
	if !strings.Contains(detail, "active_build=macos-26.5.2-25f84-sipon") {
		t.Fatalf("active build must remain operator-visible: %s", detail)
	}

	delete(inv.ActiveBuilds, "macos-26.5.2-25f84-sipon")
	ok, hard, detail = tartVMHealthFromInventory(lab, inv, doctorHostOS{Version: "27.0", Build: "26A428"})
	if ok || !hard || !strings.Contains(detail, "unselected/stale APPLEWORM-managed macOS SIP base") {
		t.Fatalf("inactive unregistered historical base must remain hard, got ok=%v hard=%v detail=%q", ok, hard, detail)
	}
}

func TestActiveTartBaseBuildsFromPSRequiresExactPackerOwnership(t *testing.T) {
	ps := `/opt/homebrew/bin/packer build -force -var host_build=25F84 -var vm_name=macos-26.5.2-25f84-sipon scripts/tart-sipon-ipsw.pkr.hcl
/bin/zsh -c echo packer build -var vm_name=macos-26.4-25e253-sipon scripts/tart-sipon-ipsw.pkr.hcl
/opt/homebrew/bin/packer build -var vm_name=macos-26.3-25d60-sipon other-template.pkr.hcl`
	got := activeTartBaseBuildsFromPS(ps)
	if !got["macos-26.5.2-25f84-sipon"] || len(got) != 1 {
		t.Fatalf("only exact Packer Tart IPSW build should be admitted, got %#v", got)
	}
}

func TestActiveTartBaseBuildsFromPSAllowsAbsoluteTemplatePath(t *testing.T) {
	ps := `/opt/homebrew/bin/packer build -force -var host_version=26.5.2 -var host_build=25F84 -var ipsw_path=/Users/example/ipsw-macos/26.5.2/UniversalMac_26.5.2_25F84_Restore.ipsw -var vm_name=macos-26.5.2-25f84-sipon -var disk_size_gb=100 -var bootstrap_script_base64=abc /Users/example/appleworm/scripts/tart-sipon-ipsw.pkr.hcl`
	got := activeTartBaseBuildsFromPS(ps)
	if !got["macos-26.5.2-25f84-sipon"] || len(got) != 1 {
		t.Fatalf("absolute tart-sipon-ipsw template path should mark active build, got %#v", got)
	}
}

func reconcileGuest(name string, sizeGB int, idle time.Duration, running bool, now time.Time) tartGuest {
	return tartGuest{Name: name, SizeGB: sizeGB, Running: running, Accessed: now.Add(-idle), HasAccessed: true}
}

// The defect this check exists for: a real installed guest the typed inventory does not name is
// invisible, so every lead parks on lab-base-absent while the guest sits on disk.
func TestTartInventoryReconciliationReportsRetainedUnregisteredGuest(t *testing.T) {
	now := time.Now()
	lab := currentHostLabResources()
	inv := tartVMInventory{
		Names:   map[string]bool{"macos-26.5.2-25f84-sipon": true, "macos-26.5.2-25f84-sipoff": true, "appleworm-vm-25f71-yarr": true},
		Running: map[string]bool{},
		Guests: map[string]tartGuest{
			"macos-26.5.2-25f84-sipon":  reconcileGuest("macos-26.5.2-25f84-sipon", 31, time.Hour, false, now),
			"macos-26.5.2-25f84-sipoff": reconcileGuest("macos-26.5.2-25f84-sipoff", 28, time.Hour, false, now),
			"appleworm-vm-25f71-yarr":        reconcileGuest("appleworm-vm-25f71-yarr", 23, 17*24*time.Hour, false, now),
		},
	}
	ok, hard, detail := tartInventoryReconciliationFromInventory(lab, inv, now)
	if ok {
		t.Fatalf("retained unregistered guest must not reconcile clean: %s", detail)
	}
	if hard {
		t.Fatalf("unreconciled inventory is a warning, not a hard blocker: %s", detail)
	}
	for _, want := range []string{"appleworm-vm-25f71-yarr", "size=23GB", "idle=17d", "lab-base-absent"} {
		if !strings.Contains(detail, want) {
			t.Fatalf("detail missing %q: %s", want, detail)
		}
	}
}

// The regression this narrowing fixes: a retained guest's Accessed stamp is refreshed by the
// loop's own repeated FAILED attempts to use it, so a blanket freshness grace hid exactly the
// guests the lab-base-absent blocker class is parked on. Recent access is not evidence of an
// in-flight lifecycle for a name the lifecycle never mints.
func TestTartInventoryReconciliationReportsRecentlyTouchedRetainedGuest(t *testing.T) {
	now := time.Now()
	lab := currentHostLabResources()
	inv := tartVMInventory{
		Names:   map[string]bool{"macos-26.5.2-25f84-sipon": true, "macos-26.5.2-25f84-sipoff": true, "appleworm-vm-25e253-jsc-b4c9": true},
		Running: map[string]bool{},
		Guests: map[string]tartGuest{
			"macos-26.5.2-25f84-sipon":  reconcileGuest("macos-26.5.2-25f84-sipon", 31, time.Hour, false, now),
			"macos-26.5.2-25f84-sipoff": reconcileGuest("macos-26.5.2-25f84-sipoff", 28, time.Hour, false, now),
			"appleworm-vm-25e253-jsc-b4c9":   reconcileGuest("appleworm-vm-25e253-jsc-b4c9", 23, 21*time.Minute, false, now),
		},
	}
	ok, hard, detail := tartInventoryReconciliationFromInventory(lab, inv, now)
	if ok || hard {
		t.Fatalf("recently touched retained guest must warn, got ok=%v hard=%v detail=%q", ok, hard, detail)
	}
	if !strings.Contains(detail, "appleworm-vm-25e253-jsc-b4c9") || !strings.Contains(detail, "size=23GB") {
		t.Fatalf("detail missing recently touched retained guest: %s", detail)
	}
}

// Opposite edge to the narrowing: an ABANDONED base-refresh candidate is not shielded forever.
// Once it exceeds the idle window its lifecycle is presumed dead and it must be reported, or
// the exemption becomes a permanent hiding place under a producer-shaped name.
func TestTartInventoryReconciliationReportsStaleInFlightCandidate(t *testing.T) {
	now := time.Now()
	inv := tartVMInventory{
		Names:   map[string]bool{"macos-26.5.2-25f84-sipon": true, "macos-26.5.2-25f84-sipoff": true, "macos-27.0-26a5425a-sipon.candidate.9931": true},
		Running: map[string]bool{},
		Guests: map[string]tartGuest{
			"macos-26.5.2-25f84-sipon":                 reconcileGuest("macos-26.5.2-25f84-sipon", 31, time.Hour, false, now),
			"macos-26.5.2-25f84-sipoff":                reconcileGuest("macos-26.5.2-25f84-sipoff", 28, time.Hour, false, now),
			"macos-27.0-26a5425a-sipon.candidate.9931": reconcileGuest("macos-27.0-26a5425a-sipon.candidate.9931", 40, 9*24*time.Hour, false, now),
		},
	}
	ok, hard, detail := tartInventoryReconciliationFromInventory(currentHostLabResources(), inv, now)
	if ok || hard {
		t.Fatalf("stale in-flight candidate must warn, got ok=%v hard=%v detail=%q", ok, hard, detail)
	}
	if !strings.Contains(detail, "macos-27.0-26a5425a-sipon.candidate.9931") {
		t.Fatalf("stale candidate missing from detail: %s", detail)
	}
}

// The in-flight predicate is name-shaped, mirrored from scripts/tart-base-refresh.sh. It must
// admit exactly the two shapes that script mints and reject every retained-guest name, including
// the bare managed base names its delete-protection regex additionally covers.
func TestTartInFlightLifecycleGuestNameMirrorsRefreshProducer(t *testing.T) {
	for _, name := range []string{
		"macos-27.0-26a5425a-sipon.candidate.9931",
		"macos-26.5.2-25f84-sipoff.candidate.abc",
		"appleworm-refresh-macos-27.0-26a5425a-sipon.9931",
		"appleworm-refresh-macos-26.5-25f71-sipoff.tmp",
	} {
		if !tartInFlightLifecycleGuestName(name) {
			t.Fatalf("%s is a base-refresh lifecycle name and must be recognised", name)
		}
	}
	for _, name := range []string{
		"macos-27.0-26a5425a-sipon",
		"macos-26.5-25f71-sipoff",
		"appleworm-vm-25f71-yarr",
		"appleworm-vm-25e253-jsc-b4c9",
		"wvd-manual-2",
		"iogpu-uaf-25f71",
		"",
	} {
		if tartInFlightLifecycleGuestName(name) {
			t.Fatalf("%s is a retained guest name and must not get a lifecycle grace", name)
		}
	}
}

// Opposite edge: reconciliation must stay silent for every guest that is legitimately absent
// from tart.bases — registered bases, in-flight ephemeral `-<pid>` clones, running guests, and
// young base-refresh lifecycle candidates. A check that fires on those is noise and gets ignored.
func TestTartInventoryReconciliationIgnoresRegisteredClonesAndLiveGuests(t *testing.T) {
	now := time.Now()
	lab := currentHostLabResources()
	lab.Tart.ProtectedBases = append(lab.Tart.ProtectedBases, "iogpu-uaf-25f71")
	lab.Tart.Bases = append(lab.Tart.Bases, labresources.Base{
		Name: "iogpu-uaf-25f71", MacOSVersion: "26.5", Build: "25F71",
		SIP: "off", Role: "cve-victim", Status: "protected",
	})
	inv := tartVMInventory{
		Names: map[string]bool{
			"macos-26.5.2-25f84-sipon":  true,
			"macos-26.5.2-25f84-sipoff": true,
			"iogpu-uaf-25f71":           true,
			"appleworm-vm-60962":             true,
			"appleworm-vm-live-victim":       true,

			"macos-27.0-26a5425a-sipon.candidate.9931":    true,
			"appleworm-refresh-macos-27.0-26a5425a-sipoff.881": true,
		},
		Running: map[string]bool{"appleworm-vm-live-victim": true},
		Guests: map[string]tartGuest{
			"macos-26.5.2-25f84-sipon":  reconcileGuest("macos-26.5.2-25f84-sipon", 31, time.Hour, false, now),
			"macos-26.5.2-25f84-sipoff": reconcileGuest("macos-26.5.2-25f84-sipoff", 28, time.Hour, false, now),
			"iogpu-uaf-25f71":           reconcileGuest("iogpu-uaf-25f71", 23, 40*24*time.Hour, false, now),
			"appleworm-vm-60962":             reconcileGuest("appleworm-vm-60962", 30, 30*24*time.Hour, false, now),
			"appleworm-vm-live-victim":       reconcileGuest("appleworm-vm-live-victim", 23, 0, true, now),

			"macos-27.0-26a5425a-sipon.candidate.9931":    reconcileGuest("macos-27.0-26a5425a-sipon.candidate.9931", 40, time.Hour, false, now),
			"appleworm-refresh-macos-27.0-26a5425a-sipoff.881": reconcileGuest("appleworm-refresh-macos-27.0-26a5425a-sipoff.881", 40, 2*time.Hour, false, now),
		},
	}
	ok, hard, detail := tartInventoryReconciliationFromInventory(lab, inv, now)
	if !ok || hard {
		t.Fatalf("legitimately absent guests must reconcile clean, got ok=%v hard=%v detail=%q", ok, hard, detail)
	}
	if !strings.Contains(detail, "ephemeral_clones=1") {
		t.Fatalf("ephemeral clone accounting missing: %s", detail)
	}
}

// The reaper and the reconciliation must share one definition of "ephemeral clone" so a
// retained named guest can never be deleted by one and hidden by the other.
func TestEphemeralTartClonePIDSeparatesOwnerSegmentFromNamedGuest(t *testing.T) {
	if pid, ok := ephemeralTartClonePID("appleworm-vm-60962", "appleworm-vm"); !ok || pid != 60962 {
		t.Fatalf("owner-segment clone must be ephemeral, got pid=%d ok=%v", pid, ok)
	}
	if pid, ok := ephemeralTartClonePID("appleworm-28844", "appleworm-vm"); !ok || pid != 28844 {
		t.Fatalf("bare appleworm- ownership clone must be ephemeral, got pid=%d ok=%v", pid, ok)
	}
	for _, name := range []string{"appleworm-vm-25f71-yarr", "appleworm-vm-25e253-jsc-b4c9", "macos-27.0-26a5425a-sipon", "wvd-manual-2"} {
		if _, ok := ephemeralTartClonePID(name, "appleworm-vm"); ok {
			t.Fatalf("%s is a retained named guest, not an ephemeral clone", name)
		}
	}
}

// The plain-text `tart list` fallback carries no size/accessed columns. A retained guest must
// still be reported there, with unknown attributes, rather than silently dropped.
func TestTartInventoryReconciliationReportsGuestWithoutJSONDetail(t *testing.T) {
	now := time.Now()
	inv := parseTartVMInventory("Source Name State\nlocal macos-26.5.2-25f84-sipon stopped\nlocal macos-26.5.2-25f84-sipoff stopped\nlocal appleworm-vm-25f71-yarr stopped\n")
	ok, hard, detail := tartInventoryReconciliationFromInventory(currentHostLabResources(), inv, now)
	if ok || hard {
		t.Fatalf("plain-list retained guest must warn, got ok=%v hard=%v detail=%q", ok, hard, detail)
	}
	if !strings.Contains(detail, "appleworm-vm-25f71-yarr") {
		t.Fatalf("plain-list guest missing from detail: %s", detail)
	}
}

func TestParseTartVMInventoryCapturesGuestSizeAndAccessed(t *testing.T) {
	inv := parseTartVMInventory(`[{"Name":"appleworm-vm-25f71-yarr","State":"stopped","Running":false,"Size":23,"Disk":50,"Accessed":"2026-08-16T08:49:14Z"}]`)
	guest, ok := inv.Guests["appleworm-vm-25f71-yarr"]
	if !ok {
		t.Fatalf("guest detail missing: %#v", inv.Guests)
	}
	if guest.SizeGB != 23 || guest.Running || !guest.HasAccessed || guest.Accessed.UTC().Format(time.RFC3339) != "2026-08-16T08:49:14Z" {
		t.Fatalf("guest detail mismatch: %#v", guest)
	}
}
