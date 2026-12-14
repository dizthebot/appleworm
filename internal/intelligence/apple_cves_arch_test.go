package intelligence

import "testing"

func TestAppleCVEAffectedArch(t *testing.T) {
	cases := map[string]string{
		"A downgrade issue affecting Intel-based Mac computers was addressed": "intel",
		"Apple silicon devices may leak":                                      "apple-silicon",
		"A parsing issue was addressed":                                       "all",
		"affects Intel-based Mac computers and Apple silicon":                 "all",
	}
	for in, want := range cases {
		if got := AppleCVEAffectedArch("", in); got != want {
			t.Errorf("%q: got %s want %s", in, got, want)
		}
	}
	if c, err := NormalizeAppleCVEBlockerCode("arch-unsupported"); err != nil || c != "arch-unsupported" || !AppleCVEBlockerCodeBlocksDiff(c) {
		t.Errorf("arch-unsupported not accepted as diff blocker: %v", err)
	}
}
