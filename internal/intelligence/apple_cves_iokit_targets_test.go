package intelligence

import "testing"

func TestAppleCVEIOKitComponentIncludesKernelImage(t *testing.T) {
	got := appleCVEExactComponentTargets("IOKit")
	want := map[string]bool{"com.apple.iokit.IOKit": false, "com.apple.kernel": false}
	for _, g := range got {
		if _, ok := want[g]; ok {
			want[g] = true
		}
	}
	for k, v := range want {
		if !v {
			t.Fatalf("IOKit targets %v missing %s", got, k)
		}
	}
	// neighbouring exact map must stay single-image
	if k := appleCVEExactComponentTargets("IOSkywalkFamily"); len(k) != 1 {
		t.Fatalf("IOSkywalkFamily targets changed: %v", k)
	}
}
