package main

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

const variantIPSWURLFixture = `{"schema_version":1,"releases":[
{"os":"macOS","version":"27.2.1","build":"26B131","artifacts":[
 {"devices":["VirtualMac2,1","Mac14,5","Mac15,3"],"active_url":"https://cdn.example/UniversalMac_27.2.1_26B131_Restore.ipsw","sha256":"aa"}]},
{"os":"macOS","version":"27.2.1","build":"26B8132","artifacts":[
 {"devices":["Mac17,11","Mac17,12"],"active_url":"https://cdn.example/UniversalMac_27.2.1_26B8132_Restore.ipsw","sha256":"bb"}]},
{"os":"macOS","version":"27.2","build":"26B123","artifacts":[
 {"active_url":"https://cdn.example/UniversalMac_27.2_26B123_Restore.ipsw","sha256":"cc"}]}
]}`

func TestVariantIPSWURLResolve(t *testing.T) {
	path := filepath.Join(t.TempDir(), "appledb.json")
	if err := os.WriteFile(path, []byte(variantIPSWURLFixture), 0o600); err != nil {
		t.Fatal(err)
	}
	opts := variantDemandStageOptions{Platform: "macos", AppleDBJSON: path}
	cases := []struct {
		name, build, version, device string
		wantURL, wantReason          string
	}{
		{"exact build", "26B131", "", "", "https://cdn.example/UniversalMac_27.2.1_26B131_Restore.ipsw", ""},
		{"device covered", "26B131", "27.2.1", "VirtualMac2,1", "https://cdn.example/UniversalMac_27.2.1_26B131_Restore.ipsw", ""},
		{"device not covered", "26B131", "", "Mac17,11", "", variantIPSWReasonDeviceNotCovered},
		{"sibling build by device", "26B8132", "", "Mac17,12", "https://cdn.example/UniversalMac_27.2.1_26B8132_Restore.ipsw", ""},
		{"artifact without device list accepts any device", "26B123", "", "Mac14,5", "https://cdn.example/UniversalMac_27.2_26B123_Restore.ipsw", ""},
		{"no build", "26Z999", "", "", "", variantIPSWReasonBuildNotFound},
		{"version mismatch", "26B131", "27.2", "", "", variantIPSWReasonVersionMismatch},
	}
	for _, tc := range cases {
		img, reason, err := resolveVariantIPSWURL(context.Background(), opts, tc.build, tc.version, tc.device)
		if err != nil {
			t.Fatalf("%s: unexpected load error %v", tc.name, err)
		}
		if reason != tc.wantReason || img.URL != tc.wantURL {
			t.Errorf("%s: got url=%q reason=%q want url=%q reason=%q", tc.name, img.URL, reason, tc.wantURL, tc.wantReason)
		}
	}
}

func TestVariantIPSWURLFixtureMissing(t *testing.T) {
	opts := variantDemandStageOptions{Platform: "macos", AppleDBJSON: filepath.Join(t.TempDir(), "nope.json")}
	if _, _, err := resolveVariantIPSWURL(context.Background(), opts, "26B131", "", ""); err == nil {
		t.Fatal("want load error")
	}
}

// ipsw prints "• Querying AppleDB..." to stderr, and runVariantDemandStageCommand merges stderr
// into the captured bytes; the parser must survive that prefix (and a trailing line).
func TestVariantDemandStageAppleDBImagesToleratesProgressNoise(t *testing.T) {
	raw := []byte("   • Querying AppleDB...      \n" + variantIPSWURLFixture + "\n")
	if got := variantDemandStageAppleDBImages(raw); len(got) != 3 {
		t.Fatalf("got %d images, want 3", len(got))
	}
}

func TestAppleDBImagesSkipBracketInProgressNoise(t *testing.T) {
	raw := []byte("\x1b[34m•\x1b[0m [info] Querying AppleDB...\n" +
		`{"schema_version":1,"releases":[{"os":"macOS","version":"27.2","build":"26B123","artifacts":[{"kind":"ipsw","devices":["VirtualMac2,1"],"active_url":"https://updates.cdn-apple.com/x/UniversalMac_27.2_26B123_Restore.ipsw"}]}]}`)
	if imgs := variantDemandStageAppleDBImages(raw); len(imgs) != 1 || imgs[0].Build != "26B123" {
		t.Fatalf("a '[' inside the progress noise must not hide the JSON payload: %+v", imgs)
	}
}
