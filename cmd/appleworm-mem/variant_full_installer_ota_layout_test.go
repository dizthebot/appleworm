package main

import (
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"testing"
	"time"
)

func writeFullInstallerOTAFixtureRoot(t *testing.T, root string) {
	t.Helper()
	assetDir := filepath.Join(root, "com_apple_MobileAsset_MacSoftwareUpdate")
	if err := os.MkdirAll(assetDir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(assetDir, "asset.zip"), []byte("fixture"), 0o644); err != nil {
		t.Fatal(err)
	}
}

func fullInstallerTestExtractOutput(t *testing.T, args []string) string {
	t.Helper()
	for i := 0; i+1 < len(args); i++ {
		if args[i] == "--output" {
			return args[i+1]
		}
	}
	t.Fatalf("missing --output in %+v", args)
	return ""
}

func TestFullInstallerOTAComponentPatternAnchorsExactImages(t *testing.T) {
	re := regexp.MustCompile(fullInstallerOTAComponentPattern([]string{"/usr/libexec/gamed", "/usr/sbin/cupsd"}))
	for _, want := range []string{"usr/libexec/gamed", "./usr/libexec/gamed", "/usr/sbin/cupsd"} {
		if !re.MatchString(want) {
			t.Fatalf("pattern should match %q", want)
		}
	}
	for _, reject := range []string{"usr/libexec/gamedX", "usr/libexec/gamed.plist", "usr/libexec/gamexd", "usr/sbin/cupsd/child"} {
		if re.MatchString(reject) {
			t.Fatalf("pattern must not match %q", reject)
		}
	}
}

func TestFullInstallerMaterializesOTAArchiveComponents(t *testing.T) {
	tmp := t.TempDir()
	work := filepath.Join(tmp, "work", "variant-diff")
	t.Setenv("APPLEWORM_DIFF_WORKDIR", work)
	root := filepath.Join(tmp, "installer-root")
	writeFullInstallerOTAFixtureRoot(t, root)
	images := []string{"/usr/libexec/gamed", "/System/Library/PrivateFrameworks/TCC.framework/Support/tccd"}
	old := runFullInstallerIPSWOTAExtract
	t.Cleanup(func() { runFullInstallerIPSWOTAExtract = old })
	runFullInstallerIPSWOTAExtract = func(args []string, timeout time.Duration) error {
		out := fullInstallerTestExtractOutput(t, args)
		for _, image := range images {
			p := filepath.Join(out, "26A434__MacOS", image)
			if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
				return err
			}
			if err := os.WriteFile(p, []byte("macho"), 0o755); err != nil {
				return err
			}
		}
		return nil
	}
	opts := fullInstallerStageOptions{workDir: work, kernelDir: filepath.Join(tmp, "k"), timeout: time.Second}
	need := fullInstallerStageDemand{requiredInputs: map[string]bool{"components": true}, requiredImages: images}
	got, err := materializeFullInstallerFromRoot(opts, root, "26A434", need)
	if err != nil {
		t.Fatalf("materializeFullInstallerFromRoot: %v", err)
	}
	if len(fullInstallerMissingInputsAfterMaterialize(need, got)) != 0 {
		t.Fatalf("components not all reported staged: %+v", got)
	}
	for _, image := range images {
		if !appleCVEMacOSStandaloneInputReady("26A434", image) {
			t.Fatalf("staged component %s not admitted by appleCVEMacOSStandaloneInputReady", image)
		}
	}
	if _, err := os.Stat(filepath.Join(work, "new", "26A434__MacOS", "components", ".components_extracted")); err != nil {
		t.Fatalf("components marker missing: %v", err)
	}
}

func TestFullInstallerMaterializeFailureReasonsAreTyped(t *testing.T) {
	need := fullInstallerStageDemand{requiredInputs: map[string]bool{"components": true}, requiredImages: []string{"/usr/libexec/gamed"}}
	run := func(t *testing.T, withArchive bool, extract func([]string, time.Duration) error) string {
		tmp := t.TempDir()
		work := filepath.Join(tmp, "work", "variant-diff")
		t.Setenv("APPLEWORM_DIFF_WORKDIR", work)
		root := filepath.Join(tmp, "installer-root")
		if withArchive {
			writeFullInstallerOTAFixtureRoot(t, root)
		} else if err := os.MkdirAll(root, 0o750); err != nil {
			t.Fatal(err)
		}
		old := runFullInstallerIPSWOTAExtract
		t.Cleanup(func() { runFullInstallerIPSWOTAExtract = old })
		runFullInstallerIPSWOTAExtract = extract
		opts := fullInstallerStageOptions{workDir: work, kernelDir: filepath.Join(tmp, "k"), timeout: time.Second}
		_, err := materializeFullInstallerFromRoot(opts, root, "26A434", need)
		if err == nil {
			t.Fatal("expected failure")
		}
		return classifyFullInstallerStageError(err)
	}
	cases := []struct {
		name    string
		archive bool
		extract func([]string, time.Duration) error
		want    string
	}{
		{"no asset zip and no system root", false, func([]string, time.Duration) error { return nil }, fullInstallerReasonAssetLayoutUnknown},
		{"ipsw fails", true, func([]string, time.Duration) error { return errors.New("ipsw boom") }, fullInstallerReasonOTAExtractFailed},
		{"ipsw missing", true, func([]string, time.Duration) error { return errFullInstallerIPSWMissing }, fullInstallerReasonIPSWMissing},
		{"ipsw clean but payload lacks image", true, func([]string, time.Duration) error { return nil }, fullInstallerReasonComponentNotInPayload},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := run(t, tc.archive, tc.extract); got != tc.want {
				t.Fatalf("reason = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestFullInstallerMaterializeFailureDMGAttachTyped(t *testing.T) {
	need := fullInstallerStageDemand{requiredInputs: map[string]bool{"dyld": true}}
	diag := fullInstallerLayoutDiagnostics{dmgs: 1, attachErrs: []error{errors.New("SharedSupport.dmg: attach failed")}}
	err := classifyFullInstallerMaterializeFailure("root", need, fullInstallerMaterializeResult{}, diag)
	if got := classifyFullInstallerStageError(err); got != fullInstallerReasonDMGAttachFailed {
		t.Fatalf("reason = %q", got)
	}
}
