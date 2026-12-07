package main

import (
	"os"
	"path/filepath"
	"testing"
)

func writeFakeInstallerApp(t *testing.T, app, platformVersion, platformBuild string, payload bool) {
	t.Helper()
	shared := filepath.Join(app, "Contents", "SharedSupport")
	if err := os.MkdirAll(shared, 0o755); err != nil {
		t.Fatal(err)
	}
	if payload {
		if err := os.WriteFile(filepath.Join(shared, "SharedSupport.dmg"), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	plist := `<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict>` +
		`<key>DTPlatformVersion</key><string>` + platformVersion + `</string>` +
		`<key>DTPlatformBuild</key><string>` + platformBuild + `</string></dict></plist>`
	if err := os.WriteFile(filepath.Join(app, "Contents", "Info.plist"), []byte(plist), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestFullInstallerAppServesVersionRejectsWrongVersionAndStub(t *testing.T) {
	tmp := t.TempDir()
	tahoe := filepath.Join(tmp, "Install macOS Tahoe.app")
	writeFakeInstallerApp(t, tahoe, "26.7", "25G229", true)
	unknown := filepath.Join(tmp, "Install macOS Unknown.app")
	writeFakeInstallerApp(t, unknown, "", "", true)
	stub := filepath.Join(tmp, "Install macOS Stub.app")
	writeFakeInstallerApp(t, stub, "15.8", "24H23", false)
	staleSequoia := filepath.Join(tmp, "Install macOS Sequoia Stale.app")
	writeFakeInstallerApp(t, staleSequoia, "15.8", "24H22", true)
	sequoia := filepath.Join(tmp, "Install macOS Sequoia.app")
	writeFakeInstallerApp(t, sequoia, "15.8", "24H23", true)
	sequoiaPatch := filepath.Join(tmp, "Install macOS Sequoia Patch.app")
	writeFakeInstallerApp(t, sequoiaPatch, "15.7", "24G830", true)

	// RED: a Tahoe 26.7 installer must not be offered for a 15.8 build.
	if fullInstallerAppServesVersion(tahoe, "15.8", "24H23") {
		t.Fatal("26.7 installer admitted for 15.8 request")
	}
	// RED: stub app with empty SharedSupport (failed postinstall) is never a root.
	if fullInstallerAppServesVersion(stub, "15.8", "24H23") {
		t.Fatal("stub installer with empty SharedSupport admitted")
	}
	if fullInstallerAppServesVersion(unknown, "15.8", "24H23") {
		t.Fatal("payload installer without platform version admitted for non-empty request")
	}
	if fullInstallerAppServesVersion(staleSequoia, "15.8", "24H23") {
		t.Fatal("15.8 installer with stale build admitted for 24H23 request")
	}
	// GREEN: matching version/build with payload is admitted.
	if !fullInstallerAppServesVersion(sequoia, "15.8", "24H23") {
		t.Fatal("matching 15.8 installer rejected")
	}
	if !fullInstallerAppServesVersion(sequoiaPatch, "15.7.9", "24G830") {
		t.Fatal("patch installer with exact build and coarse platform version rejected")
	}
	if !fullInstallerAppServesVersion(tahoe, "26.7", "25G229") {
		t.Fatal("matching 26.7 installer rejected")
	}
	// Unknown requested version/build keeps prior behavior for payload-bearing apps.
	if !fullInstallerAppServesVersion(tahoe, "", "") {
		t.Fatal("empty version/build must not filter a payload-bearing app")
	}
}

func TestFullInstallerInitialRootsExplicitRootStaysTrusted(t *testing.T) {
	tmp := t.TempDir()
	tahoe := filepath.Join(tmp, "Install macOS Tahoe.app")
	writeFakeInstallerApp(t, tahoe, "26.7", "25G229", false)
	roots := fullInstallerInitialRoots(tahoe, "15.8", "24H23")
	if len(roots) != 1 || roots[0] != tahoe {
		t.Fatalf("explicit operator root must be used as-is, got %v", roots)
	}
}

func TestFullInstallerAutoDiscoveredRootsCleanupAfterStage(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("HOME", tmp)
	t.Setenv("APPLEWORM_FULL_INSTALLER_APP_DIRS", filepath.Join(tmp, "Applications"))
	homeApp := filepath.Join(tmp, "Applications", "Install macOS Sequoia.app")
	writeFakeInstallerApp(t, homeApp, "15.8", "24H23", true)
	staleHomeApp := filepath.Join(tmp, "Applications", "Install macOS Sequoia Stale.app")
	writeFakeInstallerApp(t, staleHomeApp, "15.8", "24H22", true)

	candidates := fullInstallerInitialRootCandidates("", "15.8", "24H23")
	found := false
	for _, candidate := range candidates {
		if candidate.path == staleHomeApp {
			t.Fatalf("stale-build installer admitted: %+v", candidate)
		}
		if candidate.path == homeApp {
			found = true
			if !candidate.cleanupOnStage {
				t.Fatalf("auto-discovered installer must be marked cleanupOnStage: %+v", candidate)
			}
		}
	}
	if !found {
		t.Fatalf("matching HOME installer not discovered in %+v", candidates)
	}

	explicit := fullInstallerInitialRootCandidates(homeApp, "15.8", "24H23")
	if len(explicit) != 1 || explicit[0].path != homeApp || explicit[0].cleanupOnStage {
		t.Fatalf("explicit operator root must stay trusted and unowned by cleanup: %+v", explicit)
	}
}
