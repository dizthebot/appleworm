package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The auto-map input-class resolver used to answer "on-disk component vs dyld_shared_cache pair"
// from a path allowlist alone. An allowlist only classifies the shapes somebody enumerated, so
// /System/Library/CoreServices/ReportCrash (MH_EXECUTE, no matching prefix, no bundle segment)
// was told to stage a dyld_shared_cache pair that can never carry it -- the row then parks as
// transient-infra/producer-absent forever. Reported in
// work/overseer-source-requests/applecves-automap-wrong-input-class-and-build-pair-2026-08-06.md
// defect 2, and still open per the 2026-08-29 status note on the sibling GA-release request.
//
// The oracle is now the file itself: a readable standalone Mach-O at the install-name path proves
// the input is an on-disk component, because the shared cache leaves no standalone file for the
// images it absorbs. These tests pin BOTH edges -- the new branch must fire on a real Mach-O and
// must NOT fire on anything else, and every previously-correct classification must be unchanged.

func writeInputClassFixture(t *testing.T, dir, name string, head []byte) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, append(head, make([]byte, 64)...), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestAppleCVEInputClassDerivesOnDiskComponentFromStandaloneMachO(t *testing.T) {
	dir := t.TempDir()
	// A path under none of the allowlisted prefixes: only the Mach-O header can classify it.
	for name, magic := range map[string][]byte{
		"thin64": {0xcf, 0xfa, 0xed, 0xfe}, // MH_MAGIC_64 little-endian
		"thin32": {0xce, 0xfa, 0xed, 0xfe}, // MH_MAGIC little-endian
		"fat":    {0xca, 0xfe, 0xba, 0xbe}, // FAT_MAGIC
	} {
		p := writeInputClassFixture(t, dir, name, magic)
		if !appleCVETargetStandaloneMachOOnHost(p) {
			t.Fatalf("%s: standalone Mach-O not recognized", name)
		}
		if !appleCVETargetRequiresOnDiskComponent(p) {
			t.Fatalf("%s: Mach-O target must route to an on-disk component input", name)
		}
	}
}

// Must-still-fail: the new branch must not fire on a path that is not a readable Mach-O, otherwise
// it would silently drag genuine dyld-cache targets out of the DSC lane.
func TestAppleCVEInputClassRejectsNonMachOAndAbsentTargets(t *testing.T) {
	dir := t.TempDir()
	notMachO := writeInputClassFixture(t, dir, "plist", []byte("<?xm"))
	if appleCVETargetStandaloneMachOOnHost(notMachO) {
		t.Fatal("non-Mach-O file must not be treated as a standalone component target")
	}
	if appleCVETargetRequiresOnDiskComponent(notMachO) {
		t.Fatal("non-Mach-O file must not route to an on-disk component input")
	}
	if appleCVETargetStandaloneMachOOnHost(filepath.Join(dir, "does-not-exist")) {
		t.Fatal("absent target must not be treated as a standalone component target")
	}
	if appleCVETargetStandaloneMachOOnHost(dir) {
		t.Fatal("directory must not be treated as a standalone component target")
	}
	if appleCVETargetStandaloneMachOOnHost("System/Library/relative") {
		t.Fatal("relative path must not be probed on the host")
	}
}

// Opposite edge: cache-resident install names and the historical path heuristic are unchanged.
func TestAppleCVEInputClassKeepsCacheAndHeuristicClassificationsUnchanged(t *testing.T) {
	cacheOnly := []string{
		"/System/Library/PrivateFrameworks/CoreUI.framework/CoreUI",
		"/System/Library/Frameworks/ModelIO.framework/ModelIO",
		"/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/LaunchServices",
		"/usr/lib/libnetsnmp.dylib",
	}
	for _, image := range cacheOnly {
		if _, err := os.Stat(image); err == nil {
			t.Skipf("%s exists standalone on this host; the cache-only premise does not hold here", image)
		}
		if appleCVETargetRequiresOnDiskComponent(image) {
			t.Fatalf("%s must stay on the dyld_shared_cache input lane", image)
		}
	}
	contract := appleCVEAutoMapInputContract(cacheOnly, "26.6", "25F84", "25G72")
	if !strings.Contains(contract, "dyld_shared_cache") || strings.Contains(contract, "components/") {
		t.Fatalf("cache-only targets must emit only the dyld_shared_cache hint: %q", contract)
	}

	// Targets absent from this host still classify via the path heuristic, exactly as before.
	for _, image := range []string{
		"/usr/libexec/some-removed-daemon",
		"/System/Library/Filesystems/NetFSPlugins/afp.bundle/Contents/MacOS/afp",
		"/System/Library/CoreServices/RemoteManagement/ARDAgent.app/Contents/MacOS/ARDAgent",
	} {
		if !appleCVETargetRequiresOnDiskComponent(image) {
			t.Fatalf("%s must stay on the on-disk component lane", image)
		}
	}
}

// The exact reported live misroute: an MH_EXECUTE under /System/Library/CoreServices that the
// allowlist had no rule for.
func TestAppleCVEInputClassRoutesReportCrashToOnDiskComponent(t *testing.T) {
	const image = "/System/Library/CoreServices/ReportCrash"
	if _, err := os.Stat(image); err != nil {
		t.Skipf("%s not present on this host", image)
	}
	if !appleCVETargetRequiresOnDiskComponent(image) {
		t.Fatalf("%s is a standalone MH_EXECUTE and must not be told to stage a dyld_shared_cache pair", image)
	}
	contract := appleCVEAutoMapInputContract([]string{image}, "26.6", "25F84", "25G72")
	if strings.Contains(contract, "dyld_shared_cache") {
		t.Fatalf("ReportCrash contract still demands an unsatisfiable cache pair: %q", contract)
	}
	if !strings.Contains(contract, "components/System/Library/CoreServices/ReportCrash") {
		t.Fatalf("ReportCrash contract must name the on-disk component path: %q", contract)
	}
}

func TestAppleCVEInputClassRoutesAFPFSFilesetToKernelcache(t *testing.T) {
	const fileset = "com.apple.filesystems.afpfs"
	if !appleCVETargetsRequireKernelcache([]string{fileset}) {
		t.Fatalf("%s must route to the kernelcache input lane", fileset)
	}
	contract := appleCVEAutoMapInputContract([]string{fileset}, "26.6", "25F84", "25G72")
	if strings.Contains(contract, "components/") {
		t.Fatalf("AFPFS fileset must not emit a userspace component contract: %q", contract)
	}
}
