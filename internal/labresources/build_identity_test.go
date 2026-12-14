package labresources

import "testing"

func TestCanonicalAppleBuild(t *testing.T) {
	good := map[string][2]string{
		"26B118":          {"26B118", ""},
		" 26A5425a ":      {"26A5425a", ""},
		"27.2/26B118":     {"26B118", "27.2"},
		"27.2_26B118":     {"26B118", "27.2"},
		"26.7.2/25G332":   {"25G332", "26.7.2"},
		"27.2 26B118":     {"26B118", "27.2"},
		"27.2 (26B118)":   {"26B118", "27.2"},
		"27.3 / 26C5047e": {"26C5047e", "27.3"},
	}
	for in, want := range good {
		b, v, ok := CanonicalAppleBuild(in)
		if !ok || b != want[0] || v != want[1] {
			t.Errorf("CanonicalAppleBuild(%q) = %q,%q,%v want %v", in, b, v, ok, want)
		}
	}
	bad := []string{"", "SIP-off", "27.2", "27.2/", "/26B118", "27/26B118", "27.2/garbage",
		"role=cve-victim macOS 26.6.1/25G76", "26b118", "27.2/26B118/extra", "macos-27.2-26b118-sipon", "27.2-26B118"}
	for _, in := range bad {
		if b, v, ok := CanonicalAppleBuild(in); ok {
			t.Errorf("CanonicalAppleBuild(%q) accepted as %q,%q", in, b, v)
		}
	}
	if got := NormalizeAppleBuild("SIP-off"); got != "SIP-off" {
		t.Errorf("garbage must pass through, got %q", got)
	}
}

func TestTartBaseForBuildResolvesVersionedSpelling(t *testing.T) {
	r := Resources{Tart: Tart{Bases: []Base{{Name: "b", Build: "26B118", SIP: "on"}}}}
	for _, in := range []string{"26B118", "27.2/26B118", "27.2_26B118"} {
		if !r.TartBaseRegisteredForBuild(in, "") {
			t.Errorf("%q did not resolve", in)
		}
	}
	if r.TartBaseRegisteredForBuild("27.2/26B119", "") {
		t.Error("wrong build resolved")
	}
}
