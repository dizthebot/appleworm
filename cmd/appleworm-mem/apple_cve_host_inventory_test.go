package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hazcod/appleworm/internal/intelligence"
)

// useFakeHostInventory points the mapper at a fixture inventory under t.TempDir and pins the
// host build, and fails the test if anything tries to enumerate the host from the mapper.
func useFakeHostInventory(t *testing.T, inv *appleCVEHostInventory, hostBuild string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "apple_cve_host_inventory.json")
	if inv != nil {
		raw, err := json.Marshal(inv)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, raw, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	oldPath, oldEnum := appleCVEHostInventoryPath, appleCVEEnumerateHostInventory
	appleCVEHostInventoryPath = func() string { return path }
	appleCVEEnumerateHostInventory = func(string, string) (*appleCVEHostInventory, error) {
		t.Fatal("mapper must never enumerate the host; only the refresh entry point may")
		return nil, nil
	}
	t.Cleanup(func() { appleCVEHostInventoryPath, appleCVEEnumerateHostInventory = oldPath, oldEnum })
	stubHostOSForYieldNext(t, "27.2", hostBuild)
	return path
}

func fakeInventory(build string) *appleCVEHostInventory {
	return &appleCVEHostInventory{
		Build:        build,
		Schema:       appleCVEHostInventorySchema,
		AllKextNames: []string{"CoreStorage", "CoreStorageFsck", "IOStorageFamily", "AppleFoo", "AppleBar", "AppleBootless"},
		AppNames:     []string{"Calendar"},
		Kexts: []appleCVEInventoryKext{
			{BundleID: "com.apple.driver.CoreStorage", Names: []string{"CoreStorage"}},
			{BundleID: "com.apple.driver.CoreStorageFsck", Names: []string{"CoreStorageFsck"}},
			{BundleID: "com.apple.iokit.IOStorageFamily", Names: []string{"IOStorageFamily"}},
			{BundleID: "com.apple.driver.AppleFoo", Names: []string{"AppleFoo"}},
			{BundleID: "com.apple.driver.AppleBar", Names: []string{"AppleBar"}},
		},
		DSC: []string{
			"/System/Library/Frameworks/CoreImage.framework/Versions/A/CoreImage",
			"/System/Library/Frameworks/CoreImage.framework/CoreImage",
			"/usr/lib/libncurses.5.4.dylib",
			"/usr/lib/libcryptex.dylib",
			"/usr/lib/libcryptex_core.dylib",
			"/System/Library/Frameworks/Carbon.framework/Versions/A/Frameworks/CarbonCore.framework/Versions/A/CarbonCore",
			"/System/Library/Frameworks/Dup.framework/Dup",
			"/System/Library/PrivateFrameworks/Dup.framework/Dup",
		},
		OnDisk: []string{
			"/usr/libexec/configd",
			"/bin/zsh",
			"/usr/libexec/AppleBar",
			"/usr/libexec/CoreStorage",
			"/usr/bin/calendar",
			"/usr/libexec/AppleBootless",
		},
	}
}

func inventoryRow(component, vulnClass string) intelligence.AppleCVEMatrixRow {
	return intelligence.AppleCVEMatrixRow{
		CVEID: "CVE-2026-00001", Product: "macOS", Version: "27.2",
		Component: component, VulnClass: vulnClass, Status: "unmapped",
		LeadKey: "apple-cve-test-" + strings.ToLower(strings.ReplaceAll(component, " ", "-")),
	}
}

func TestAppleCVEInventoryMapsKernelClassRowToKextBundleID(t *testing.T) {
	useFakeHostInventory(t, fakeInventory("26C5056a"), "26C5056a")
	// CoreStorage also exists as a userspace executable in the fixture: the kernel guard must pick the kext only.
	got, build := appleCVEComponentTargetsForRow(inventoryRow("CoreStorage", "kernel memory corruption"))
	if len(got) != 1 || got[0] != "com.apple.driver.CoreStorage" || build != "26C5056a" {
		t.Fatalf("got=%#v build=%q, want [com.apple.driver.CoreStorage] build 26C5056a", got, build)
	}
	got, _ = appleCVEComponentTargetsForRow(inventoryRow("IOStorageFamily", "kernel memory disclosure"))
	if len(got) != 1 || got[0] != "com.apple.iokit.IOStorageFamily" {
		t.Fatalf("got=%#v", got)
	}
}

func TestAppleCVEInventoryMapsUserspaceRowToExecutableOrDSCImage(t *testing.T) {
	useFakeHostInventory(t, fakeInventory("26C5056a"), "26C5056a")
	cases := []struct{ component, class, want string }{
		{"configd", "privilege escalation", "/usr/libexec/configd"},
		{"zsh", "sandbox escape", "/bin/zsh"},
		{"ncurses", "memory safety", "/usr/lib/libncurses.5.4.dylib"},
		{"libcryptex", "path handling", "/usr/lib/libcryptex.dylib"},
		{"Carbon Core", "policy bypass", "/System/Library/Frameworks/Carbon.framework/Versions/A/Frameworks/CarbonCore.framework/Versions/A/CarbonCore"},
		// A framework and its own versioned binary are ONE image.
		{"Core Image", "memory safety", "/System/Library/Frameworks/CoreImage.framework/CoreImage"},
	}
	for _, c := range cases {
		got, _ := appleCVEComponentTargetsForRow(inventoryRow(c.component, c.class))
		if len(got) != 1 || got[0] != c.want {
			t.Errorf("%s: got=%#v want [%s]", c.component, got, c.want)
		}
	}
}

func TestAppleCVEInventoryKernelClassRefusesUserspaceOnlyMatch(t *testing.T) {
	useFakeHostInventory(t, fakeInventory("26C5056a"), "26C5056a")
	if got, _ := appleCVEComponentTargetsForRow(inventoryRow("configd", "kernel memory corruption")); len(got) != 0 {
		t.Fatalf("kernel-class row mapped to userspace image: %#v", got)
	}
}

func TestAppleCVEInventoryUserspaceRowIgnoresKextMatch(t *testing.T) {
	useFakeHostInventory(t, fakeInventory("26C5056a"), "26C5056a")
	if got, _ := appleCVEComponentTargetsForRow(inventoryRow("AppleFoo", "memory safety")); len(got) != 0 {
		t.Fatalf("userspace-class row mapped to a kext: %#v", got)
	}
}

func TestAppleCVEInventoryRefusesAmbiguousMatches(t *testing.T) {
	useFakeHostInventory(t, fakeInventory("26C5056a"), "26C5056a")
	// Two distinct DSC images share the base name Dup.
	if got, _ := appleCVEComponentTargetsForRow(inventoryRow("Dup", "memory safety")); len(got) != 0 {
		t.Fatalf("ambiguous userspace match mapped: %#v", got)
	}
	// Substring/contains matching is forbidden: "cryptex" is not "libcryptex_core" and "Core" is not CoreImage.
	if got, _ := appleCVEComponentTargetsForRow(inventoryRow("Core", "memory safety")); len(got) != 0 {
		t.Fatalf("substring match mapped: %#v", got)
	}
	// Kernel class, two kexts with the same normalized name.
	inv := fakeInventory("26C5056a")
	inv.Kexts = append(inv.Kexts, appleCVEInventoryKext{BundleID: "com.apple.driver.Other", Names: []string{"AppleFoo"}})
	useFakeHostInventory(t, inv, "26C5056a")
	if got, _ := appleCVEComponentTargetsForRow(inventoryRow("AppleFoo", "kernel")); len(got) != 0 {
		t.Fatalf("ambiguous kext match mapped: %#v", got)
	}
}

func TestAppleCVEInventoryMissingOrStaleFileMapsNothingWithoutEnumerating(t *testing.T) {
	useFakeHostInventory(t, nil, "26C5056a") // no file written
	if got, _ := appleCVEComponentTargetsForRow(inventoryRow("configd", "privilege escalation")); len(got) != 0 {
		t.Fatalf("missing inventory mapped: %#v", got)
	}
	useFakeHostInventory(t, fakeInventory("26C5056a"), "26C9999z") // stale: built on another host build
	if got, _ := appleCVEComponentTargetsForRow(inventoryRow("configd", "privilege escalation")); len(got) != 0 {
		t.Fatalf("stale inventory mapped: %#v", got)
	}
}

func TestAppleCVEInventoryNeverOverridesHandTable(t *testing.T) {
	inv := fakeInventory("26C5056a")
	inv.OnDisk = append(inv.OnDisk, "/usr/libexec/nehelper2")
	inv.DSC = append(inv.DSC, "/usr/lib/other/nehelper")
	useFakeHostInventory(t, inv, "26C5056a")
	got, build := appleCVEComponentTargetsForRow(inventoryRow("nehelper", "privilege escalation"))
	if len(got) != 1 || got[0] != "/usr/libexec/nehelper" || build != "" {
		t.Fatalf("switch case must win with no inventory provenance: got=%#v build=%q", got, build)
	}
}

func TestAppleCVEAutoMapEvidenceNamesInventoryProvenance(t *testing.T) {
	useFakeHostInventory(t, fakeInventory("26C5056a"), "26C5056a")
	images, evidence, ok := appleCVEAutoMapTarget(inventoryRow("CoreStorage", "kernel memory disclosure"))
	if !ok || len(images) != 1 || images[0] != "com.apple.driver.CoreStorage" {
		t.Fatalf("ok=%v images=%#v", ok, images)
	}
	if !strings.Contains(evidence, "host-inventory") || !strings.Contains(evidence, "inventory_build=26C5056a") {
		t.Fatalf("evidence lacks inventory provenance: %q", evidence)
	}
	_, hand, ok := appleCVEAutoMapTarget(inventoryRow("nehelper", "privilege escalation"))
	if !ok || strings.Contains(hand, "host-inventory") {
		t.Fatalf("hand-table evidence must not claim inventory provenance: ok=%v %q", ok, hand)
	}
}

func TestAppleCVEHostInventoryNameForms(t *testing.T) {
	if !appleCVEInventoryNameMatches("ncurses", "/usr/lib/libncurses.5.4.dylib") ||
		!appleCVEInventoryNameMatches("libncurses", "/usr/lib/libncurses.5.4.dylib") ||
		appleCVEInventoryNameMatches("curses", "/usr/lib/libncurses.5.4.dylib") {
		t.Fatal("dylib name forms wrong")
	}
	if !appleCVEInventoryNameMatches("Core Image", "/System/Library/Frameworks/CoreImage.framework/CoreImage") {
		t.Fatal("space normalization wrong")
	}
}

func TestAppleCVEInventoryNonKernelRowRefusesKextNameCollision(t *testing.T) {
	useFakeHostInventory(t, fakeInventory("26C5056a"), "26C5056a")
	// CoreStorage has a userspace executable AND a kext: a memory-safety row is a kernel panic, so refuse.
	if got, _ := appleCVEComponentTargetsForRow(inventoryRow("CoreStorage", "memory safety")); len(got) != 0 {
		t.Fatalf("non-kernel row with kext collision mapped: %#v", got)
	}
	// A non-boot-KC kext name (only in all_kext_names) vetoes too.
	if got, _ := appleCVEComponentTargetsForRow(inventoryRow("AppleBootless", "memory safety")); len(got) != 0 {
		t.Fatalf("all_kext_names veto ignored: %#v", got)
	}
	// Kernel-class rows keep mapping to the kext despite the userspace collision.
	got, _ := appleCVEComponentTargetsForRow(inventoryRow("CoreStorage", "kernel memory corruption"))
	if len(got) != 1 || got[0] != "com.apple.driver.CoreStorage" {
		t.Fatalf("kernel row: %#v", got)
	}
}

func TestAppleCVEInventoryAppNameVetoesEveryClass(t *testing.T) {
	useFakeHostInventory(t, fakeInventory("26C5056a"), "26C5056a")
	for _, class := range []string{"memory safety", "privacy bypass", "kernel memory disclosure"} {
		if got, _ := appleCVEComponentTargetsForRow(inventoryRow("Calendar", class)); len(got) != 0 {
			t.Fatalf("%s: app-named component mapped: %#v", class, got)
		}
	}
}

func TestAppleCVEInventorySchemaMismatchMapsNothing(t *testing.T) {
	inv := fakeInventory("26C5056a")
	inv.Schema = appleCVEHostInventorySchema + 1
	useFakeHostInventory(t, inv, "26C5056a")
	if got, _ := appleCVEComponentTargetsForRow(inventoryRow("configd", "privilege escalation")); len(got) != 0 {
		t.Fatalf("schema mismatch mapped: %#v", got)
	}
}

func TestAppleCVEInventoryRefreshIfStaleSkipsEnumerationWhenFresh(t *testing.T) {
	path := useFakeHostInventory(t, fakeInventory("26C5056a"), "26C5056a")
	_, fresh, err := refreshAppleCVEHostInventoryIfStale(path) // hook t.Fatal()s if called
	if err != nil || !fresh {
		t.Fatalf("fresh=%v err=%v", fresh, err)
	}
	// Stale build: must enumerate and rewrite.
	stubHostOSForYieldNext(t, "27.2", "26C9999z")
	called := false
	appleCVEEnumerateHostInventory = func(build, version string) (*appleCVEHostInventory, error) {
		called = true
		return &appleCVEHostInventory{Build: build, Schema: appleCVEHostInventorySchema}, nil
	}
	_, fresh, err = refreshAppleCVEHostInventoryIfStale(path)
	if err != nil || fresh || !called {
		t.Fatalf("fresh=%v called=%v err=%v", fresh, called, err)
	}
}
