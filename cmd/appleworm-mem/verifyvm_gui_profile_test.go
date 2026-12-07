package main

import (
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/hazcod/appleworm/internal/labresources"
)

// verify-vm booted every clone with a hardcoded --no-graphics, so the guest had
// no display, loginwindow never completed auto-login, and `gui/501` did not
// exist. Every LimitLoadToSessionType=Aqua victim (QuickLook/ExtensionKit
// hosts, LaunchServices GUI targets) was therefore unreachable SIP-on and read
// as a code wall. lab-resources already declared a gui-victim profile with
// graphics:true; nothing selected it.
func TestTartRunArgsHonourProfileGraphics(t *testing.T) {
	// The gui-victim case: no --no-graphics, so a display exists.
	if got, want := tartRunArgs("appleworm-vm-1", true), []string{"run", "appleworm-vm-1"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("graphics profile argv = %v, want %v", got, want)
	}
	// Opposite edge: the default headless lane MUST be unchanged. Every kernel /
	// parser PoC depends on it, and silently giving them a display would change
	// the runtime under findings that are already banked.
	if got, want := tartRunArgs("appleworm-vm-1", false), []string{"run", "appleworm-vm-1", "--no-graphics"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("headless profile argv = %v, want %v", got, want)
	}
}

func TestResolveTartVMProfile(t *testing.T) {
	lab := labresources.Resources{Tart: labresources.Tart{Profiles: []labresources.TartVMProfile{
		{ID: "headless-min", Default: true, Graphics: false, Network: "guest-agent-only"},
		{ID: "gui-victim", Graphics: true, Network: "guest-agent-only"},
	}}}

	// Empty id keeps the declared default, and that default stays headless.
	def, err := resolveTartVMProfile(lab, "")
	if err != nil {
		t.Fatalf("default profile: %v", err)
	}
	if def.ID != "headless-min" || def.Graphics {
		t.Fatalf("default profile = %+v, want headless-min without graphics", def)
	}

	gui, err := resolveTartVMProfile(lab, "gui-victim")
	if err != nil {
		t.Fatalf("gui-victim profile: %v", err)
	}
	if !gui.Graphics {
		t.Fatal("gui-victim must resolve with graphics enabled")
	}

	// Must still fail: an unknown id is an error, never a silent headless
	// fallback. A gui-victim lead handed a session-less guest would bank a false
	// negative against the victim instead of surfacing a config mistake.
	if _, err := resolveTartVMProfile(lab, "gui-victom"); err == nil {
		t.Fatal("unknown profile id must be rejected, not silently defaulted")
	} else if !strings.Contains(err.Error(), "gui-victim") {
		t.Fatalf("unknown-profile error must list the configured ids, got %v", err)
	}

	// A config with no default is a config error, not an implicit first-entry pick.
	noDefault := labresources.Resources{Tart: labresources.Tart{Profiles: []labresources.TartVMProfile{
		{ID: "gui-victim", Graphics: true},
	}}}
	if _, err := resolveTartVMProfile(noDefault, ""); err == nil {
		t.Fatal("a profile set with no default must be rejected")
	}
}

// Structural guard: the graphics decision must stay in tartRunArgs. If a new
// call site hardcodes --no-graphics again, the gui-victim profile silently stops
// working for that path and the class returns.
func TestVerifyVMHasNoHardcodedNoGraphicsBoot(t *testing.T) {
	src, err := os.ReadFile("verifyvm.go")
	if err != nil {
		t.Fatalf("read verifyvm.go: %v", err)
	}
	text := string(src)
	if strings.Count(text, `args = append(args, "--no-graphics")`) != 1 {
		t.Fatal("tartRunArgs must be the only place that adds --no-graphics")
	}
	if strings.Contains(text, `exec.Command("tart", "run", name, "--no-graphics")`) {
		t.Fatal("a tart run call site hardcodes --no-graphics; route it through tartRunArgs")
	}
}

// verify-vm was the ONLY place that ever computed a live Aqua-session proof
// for a SIP-on Tart base, and it threw the result away after one pass/fail
// decision. Nothing durable recorded whether the fix actually works, so the
// resource-reprobe and capability-refutation gates had no signal to key off
// and every gui-session park rotted forever (see resource_reprobe.go).
func TestVerifyVMRecordsGUISessionCapabilityExactlyOnce(t *testing.T) {
	src, err := os.ReadFile("verifyvm.go")
	if err != nil {
		t.Fatalf("read verifyvm.go: %v", err)
	}
	text := string(src)
	if strings.Count(text, "learning.RecordGUISessionAquaCapability(ok,") != 1 {
		t.Fatal("verifyVMGuestAquaProof's ok result must be persisted via learning.RecordGUISessionAquaCapability exactly once")
	}
}

// The clone reaper parses `ps -axo pid=,ppid=,command=` and previously only ever
// saw guests booted WITH --no-graphics. A graphics guest has one argv token
// fewer, so the reaper must still recognise it; otherwise a gui-victim run leaks
// a fleet slot that no name-keyed reaper can free.
func TestParseTartRunOwnersSeesGraphicsGuest(t *testing.T) {
	ps := strings.Join([]string{
		"1234 5678 /opt/homebrew/bin/tart run appleworm-vm-gui",
		"2345 6789 /opt/homebrew/bin/tart run appleworm-vm-headless --no-graphics",
	}, "\n")
	owners := parseTartRunOwners(ps)
	if got, ok := owners["appleworm-vm-gui"]; !ok || got != 5678 {
		t.Fatalf("graphics guest owner = %v ok=%v, want 5678 true", got, ok)
	}
	if got, ok := owners["appleworm-vm-headless"]; !ok || got != 6789 {
		t.Fatalf("headless guest owner = %v ok=%v, want 6789 true", got, ok)
	}
}
