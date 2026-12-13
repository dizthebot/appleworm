package variantdiff

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Measured 2026-12-13 on the WebKit over-cap drain (26A434 -> 26B123, JavaScriptCore): the
// symbol-image fallback after a vaddr attribution mismatch ran `dsc disass --symbol sub_<hex>`,
// and ipsw answered "public symbol sub_1a53acca4 not found in image JavaScriptCore" every time
// (func_<hex> fails identically). Address-synthesized names are not public symbols, so that call
// can never succeed; it only burned an ipsw invocation per function per drain, and because errors
// are never memoized every retry of the drain paid it again.
func writeSyntheticFallbackFakeIPSW(t *testing.T) (tool, logPath string) {
	t.Helper()
	dir := t.TempDir()
	tool = filepath.Join(dir, "ipsw")
	logPath = filepath.Join(dir, "calls.log")
	script := `#!/bin/sh
printf '%s\n' "$*" >> "$IPSW_CALL_LOG"
case "$*" in
  *"dyld a2s"*)
    printf 'Address location dylib=/System/Library/Frameworks/JavaScriptCore.framework/Versions/A/JavaScriptCore section=__TEXT.__text\n'
    printf '0x1a53acca4: _ForeignNamedFunction + 352\n'
    ;;
  *"--symbol "*)
    printf 'public symbol not found in image JavaScriptCore\n' >&2
    exit 1
    ;;
  *) printf '{"sub_1a53acca4":[{"addr":7067061412,"op":"ret","disass":"ret"}]}\n' ;;
esac
`
	if err := os.WriteFile(tool, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("IPSW_CALL_LOG", logPath)
	return tool, logPath
}

func readSyntheticFallbackCalls(t *testing.T, logPath string) string {
	t.Helper()
	data, err := os.ReadFile(logPath)
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	return string(data)
}

func TestDisassembleIPSWFunctionSkipsSymbolFallbackForSyntheticName(t *testing.T) {
	tool, logPath := writeSyntheticFallbackFakeIPSW(t)
	_, err := disassembleIPSWFunction(context.Background(), tool, "/tmp/dyld_shared_cache_arm64e", IPSWFunctionFingerprint{
		Image:   "/System/Library/Frameworks/JavaScriptCore.framework/Versions/A/JavaScriptCore",
		Symbol:  "sub_1a53acca4",
		Address: "0x1a53acca4",
	}, IPSWCrossVersionDiffInput{CommandTimeout: fakeIPSWCommandTimeout})
	if err == nil {
		t.Fatal("a cross-symbol vaddr attribution must still be rejected: those bytes belong to another function")
	}
	if calls := readSyntheticFallbackCalls(t, logPath); strings.Contains(calls, "--symbol sub_1a53acca4") {
		t.Fatalf("an address-synthesized name can never resolve as a public symbol; the fallback call must be skipped, calls=%q", calls)
	}
}

func TestDisassembleIPSWFunctionSyntheticNameWithoutAddressRunsNoIPSW(t *testing.T) {
	tool, logPath := writeSyntheticFallbackFakeIPSW(t)
	_, err := disassembleIPSWFunction(context.Background(), tool, "/tmp/dyld_shared_cache_arm64e", IPSWFunctionFingerprint{
		Image:  "/System/Library/Frameworks/JavaScriptCore.framework/Versions/A/JavaScriptCore",
		Symbol: "func_1a53acca4",
	}, IPSWCrossVersionDiffInput{CommandTimeout: fakeIPSWCommandTimeout})
	if err == nil {
		t.Fatal("a synthetic name with no address has nothing ipsw can resolve; it must error")
	}
	if calls := readSyntheticFallbackCalls(t, logPath); strings.TrimSpace(calls) != "" {
		t.Fatalf("no ipsw call can resolve an address-synthesized name, calls=%q", calls)
	}
}

func TestDisassembleIPSWFunctionKeepsSymbolFallbackForRealSymbol(t *testing.T) {
	tool, logPath := writeSyntheticFallbackFakeIPSW(t)
	_, _ = disassembleIPSWFunction(context.Background(), tool, "/tmp/dyld_shared_cache_arm64e", IPSWFunctionFingerprint{
		Image:   "/System/Library/Frameworks/JavaScriptCore.framework/Versions/A/JavaScriptCore",
		Symbol:  "_sub_1a53acca4",
		Address: "0x1a53acca4",
	}, IPSWCrossVersionDiffInput{CommandTimeout: fakeIPSWCommandTimeout})
	if calls := readSyntheticFallbackCalls(t, logPath); !strings.Contains(calls, "--symbol _sub_1a53acca4") {
		t.Fatalf("a real (underscore-prefixed) symbol keeps the symbol-image fallback, calls=%q", calls)
	}
}

func TestSyntheticAddressSymbolHex(t *testing.T) {
	for name, want := range map[string]string{
		"sub_1a53acca4": "1a53acca4", "func_001000": "1000", "loc_ABC": "abc",
		"_sub_1000": "", "sub_": "", "sub_xyz": "", "_ExpectedSymbol": "",
	} {
		if got := syntheticAddressSymbolHex(name); got != want {
			t.Errorf("syntheticAddressSymbolHex(%q) = %q, want %q", name, got, want)
		}
	}
}
