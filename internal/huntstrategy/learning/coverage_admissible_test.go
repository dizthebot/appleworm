package learning

import "testing"

func TestAdmissibleCoverageClassMapsInvalidCueClasses(t *testing.T) {
	cases := []struct {
		name  string
		in    []string
		want  string
		valid bool
	}{
		{"exact vocabulary passes through", []string{"sandbox-escape", "kernel memory"}, "sandbox-escape", true},
		{"later exact hit beats earlier classify", []string{"xpc-lifetime-confusion", "lifetime-uaf"}, "lifetime-uaf", true},
		{"invalid raw class is classified", []string{"xpc-lifetime-confusion"}, "type-confusion", true},
		{"multiplier lane falls through to title", []string{"bounty-multiplier-differential", "beta-lockdown-bounty-multiplier-differential-lane", "Lockdown Mode sandbox escape differential"}, "sandbox-escape", true},
		{"nothing maps returns empty", []string{"bounty-multiplier-differential", ""}, "", false},
	}
	for _, tc := range cases {
		got := AdmissibleCoverageClass(tc.in...)
		if got != tc.want {
			t.Fatalf("%s: got %q want %q", tc.name, got, tc.want)
		}
		if validCoverageClass(got) != tc.valid {
			t.Fatalf("%s: admissibility of %q = %v want %v", tc.name, got, validCoverageClass(got), tc.valid)
		}
	}
}
