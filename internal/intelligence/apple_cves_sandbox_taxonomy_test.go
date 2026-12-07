package intelligence

import "testing"

// TestClassifyAppleCVESandboxBoundaryVocabulary pins the App Sandbox / Seatbelt confinement
// boundary against Apple's LIVE advisory vocabulary. Before appleCVESandboxBoundaryClass, the
// classifier matched only ("break out"|"outside of"|"escape")+"sandbox" and "read files outside",
// so five shipping phrasings covering 15 apple_cve_matrix rows classified as ("other","unknown")
// and parked at status_substatus=unclassified-taxonomy on APPLEWORM's highest-payout class.
//
// Every impact string below is a verbatim Apple advisory impact taken from the live matrix
// (data/intel/cve.db, status_substatus='unclassified-taxonomy'), not an invented sentence.
func TestClassifyAppleCVESandboxBoundaryVocabulary(t *testing.T) {
	cases := []struct {
		name      string
		component string
		impact    string
		category  string
		class     string
	}{
		{
			name:      "outside-the-sandbox-not-outside-of",
			component: "WebKit",
			impact:    "A malicious website may be able to process restricted web content outside the sandbox",
			category:  "sandbox_escape",
			class:     "sandbox escape",
		},
		{
			name:      "restrictions-not-received",
			component: "Security",
			impact:    "Third party app extensions may not receive the correct sandbox restrictions",
			category:  "sandbox_escape",
			class:     "sandbox restriction not applied",
		},
		{
			name:      "bypass-sandbox-restrictions",
			component: "Shortcuts",
			impact:    "A shortcut may be able to bypass sandbox restrictions",
			category:  "sandbox_escape",
			class:     "sandbox restriction bypass",
		},
		{
			name:      "circumvent-sandbox-restrictions",
			component: "CoreMedia",
			impact:    "A sandboxed process may be able to circumvent sandbox restrictions",
			category:  "sandbox_escape",
			class:     "sandbox restriction bypass",
		},
		{
			name:      "app-sandbox-launch-without-restrictions",
			component: "dyld",
			impact:    "Apps that appear to use App Sandbox may be able to launch without restrictions",
			category:  "sandbox_escape",
			class:     "sandbox restriction not applied",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gotCat, gotClass := classifyAppleCVE(tc.component, tc.impact, "")
			if gotCat != tc.category || gotClass != tc.class {
				t.Fatalf("classifyAppleCVE(%q) = (%q,%q), want (%q,%q)", tc.impact, gotCat, gotClass, tc.category, tc.class)
			}
			row := AppleCVEMatrixRow{Component: tc.component, Impact: tc.impact, Category: gotCat, VulnClass: gotClass}
			if appleCVEUnclassified(row) {
				t.Fatalf("row still counts as unclassified after classification: %+v", row)
			}
		})
	}
}

// TestClassifyAppleCVESandboxBoundaryDoesNotOverreach is the opposite-edge half: the widened
// sandbox vocabulary must not steal neighbouring valid classifications, and must not turn the
// classifier into a tautology that labels everything.
func TestClassifyAppleCVESandboxBoundaryDoesNotOverreach(t *testing.T) {
	cases := []struct {
		name      string
		component string
		impact    string
		category  string
		class     string
	}{
		{
			// The HTML iframe `sandbox` attribute is a different boundary and stays with the
			// earlier web_policy_bypass rule. shouldReplaceAppleCVETaxonomy carries a dedicated
			// repair for rows historically mislabelled sandbox_escape here; do not regress it.
			name:      "iframe-sandbox-attribute-stays-web-policy",
			component: "WebKit",
			impact:    "Processing maliciously crafted web content may violate iframe sandbox policy",
			category:  "web_policy_bypass",
			class:     "iframe sandbox policy bypass",
		},
		{
			// "escape"/"break out" without the sandbox boundary noun must not become a sandbox row.
			name:      "crash-without-sandbox-noun",
			component: "CoreAudio",
			impact:    "An app may be able to crash a system process",
			category:  "denial_of_service",
			class:     "availability",
		},
		{
			// "without restrictions" is only sandbox-bearing when App Sandbox is named. A bare
			// occurrence must NOT be claimed.
			name:      "without-restrictions-without-sandbox-noun",
			component: "Notes",
			impact:    "An app may be able to launch without restrictions",
			category:  "other",
			class:     "unknown",
		},
		{
			// Must-still-fail: an impact with no recognisable class stays unclassified so the
			// unclassified-taxonomy alert keeps firing for genuinely new vocabulary.
			name:      "unknown-vocabulary-stays-unclassified",
			component: "Foundation",
			impact:    "An issue was addressed with improved state management",
			category:  "other",
			class:     "unknown",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gotCat, gotClass := classifyAppleCVE(tc.component, tc.impact, "")
			if gotCat != tc.category || gotClass != tc.class {
				t.Fatalf("classifyAppleCVE(%q) = (%q,%q), want (%q,%q)", tc.impact, gotCat, gotClass, tc.category, tc.class)
			}
		})
	}
}

// TestAppleCVESandboxBoundaryPreservesLegacyPhrasings proves the two pre-existing sandbox rules
// still classify BYTE-IDENTICALLY, so the rewrite is strictly additive. This is the regression
// guard for the precedence note in appleCVESandboxBoundaryClass: 16 live matrix rows spell the
// file-read impact "outside OF its sandbox" and are stored as ("sandbox_escape","sandbox escape").
// shouldReplaceAppleCVETaxonomy refuses to rewrite an already-resolved taxonomy, so re-ordering
// the file-read arm ahead of the escape arm would split those rows against future identical
// advisories on a structured field the scorers key off.
func TestAppleCVESandboxBoundaryPreservesLegacyPhrasings(t *testing.T) {
	legacy := []struct {
		impact   string
		category string
		class    string
	}{
		{"An app may be able to break out of its sandbox", "sandbox_escape", "sandbox escape"},
		{"An app may be able to access files outside of its sandbox", "sandbox_escape", "sandbox escape"},
		{"An app may be able to read files outside of its sandbox", "sandbox_escape", "sandbox escape"},
		{"An app may be able to read and write files outside of its sandbox", "sandbox_escape", "sandbox escape"},
	}
	for _, tc := range legacy {
		gotCat, gotClass := classifyAppleCVE("Sandbox", tc.impact, "")
		if gotCat != tc.category || gotClass != tc.class {
			t.Errorf("legacy phrasing %q = (%q,%q), want (%q,%q)", tc.impact, gotCat, gotClass, tc.category, tc.class)
		}
	}
}
