package main

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

// The stager writes device-labelled roots (<build>__Mac14,5). Readiness must
// see them, or demand never drains while caches sit staged.
func TestAppleCVEMacOSStagedBuildRootsIncludesDeviceLabelledRoots(t *testing.T) {
	dir := t.TempDir()
	setYieldNextFixtureEnv(t, dir)
	base := filepath.Join(defaultDiffWorkDir(), "new")
	for _, d := range []string{"25G83__Mac14,5", "25G830__Mac14,5", "25G83__MacOS-mixed-provenance-x"} {
		if err := os.MkdirAll(filepath.Join(base, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(base, "25G83__MacOS.reason.txt"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	got := appleCVEMacOSStagedBuildRoots("new", "25G83")
	want := []string{filepath.Join(base, "25G83__MacOS"), filepath.Join(base, "25G83__Mac14,5")}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("roots=%v want %v", got, want)
	}
	if appleCVEMacOSStagedBuildRoots("new", "25G8*") != nil {
		t.Fatal("glob metacharacters in build must not expand")
	}
}

func TestAppleCVEMacOSStandaloneInputReadyDeviceLabelledRoot(t *testing.T) {
	dir := t.TempDir()
	setYieldNextFixtureEnv(t, dir)
	stubHostOSForYieldNext(t, "27.0", "26A999")
	image := "/usr/libexec/automountd"
	if appleCVEMacOSStandaloneInputReady("25G83", image) {
		t.Fatal("must-still-fail: nothing staged yet")
	}
	writeTestFile(t, filepath.Join(defaultDiffWorkDir(), "new", "25G83__Mac14,5", "components", "usr", "libexec", "automountd"), "bin")
	if !appleCVEMacOSStandaloneInputReady("25G83", image) {
		t.Fatal("component staged under device-labelled root not recognised")
	}
	if appleCVEMacOSStandaloneInputReady("25G83", "/usr/sbin/cupsd") {
		t.Fatal("must-still-fail: unrelated component absent")
	}
}

func TestAppleCVEVariantFrameworkMainBinaryRoutesToDyld(t *testing.T) {
	for _, image := range []string{
		"/System/Library/PrivateFrameworks/DiskImages2.framework/DiskImages2",
		"/System/Library/PrivateFrameworks/DiskImages.framework/Versions/A/DiskImages",
	} {
		if appleCVEVariantTargetNeedsComponentTree(image) {
			t.Fatalf("%s is a dyld-cache framework dylib, not a component", image)
		}
	}
	for _, image := range []string{
		"/System/Library/PrivateFrameworks/PrintingPrivate.framework/Versions/A/PrintUITool",
		"/System/Library/PrivateFrameworks/TCC.framework/Support/tccd",
		"/System/Library/PrivateFrameworks/PrintKit.framework/Versions/A/XPCServices/com.apple.PrintKit.PrinterTool.xpc/Contents/MacOS/com.apple.PrintKit.PrinterTool",
		"/usr/sbin/cupsd",
	} {
		if !appleCVEVariantTargetNeedsComponentTree(image) {
			t.Fatalf("%s must still need the component tree", image)
		}
	}
}
