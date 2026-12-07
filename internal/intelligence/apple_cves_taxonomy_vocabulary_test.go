package intelligence

import "testing"

// TestClassifyAppleCVEUnclassifiedVocabulary pins every advisory phrasing that was sitting at
// ("other","unknown") in the live matrix (data/intel/cve.db) when the pipeline raised
// "variant unclassified taxonomy 15". Each impact below is VERBATIM from that matrix, not an
// invented sentence. Unclassified rows are parked out of routing: appleCVEPriority scores them at
// the 10.0 floor and status_substatus pins them at unclassified-taxonomy, so a top-payout class
// (App Sandbox confinement, CSP, Private Relay) sat below chain floor purely on wording.
//
// The fix is structural: each arm crosses a boundary/feature NOUN with a violation/disclosure
// VOCABULARY instead of enumerating whole Apple sentences, so a reworded advisory in a future
// release stays classified.
func TestClassifyAppleCVEUnclassifiedVocabulary(t *testing.T) {
	cases := []struct {
		name      string
		component string
		impact    string
		category  string
		class     string
	}{
		{
			// Verb-less confinement crossing: no "bypass"/"escape"/"outside" anywhere, only the
			// confined subject plus a capability the container is supposed to deny.
			name:      "camera-extension-access-the-internet",
			component: "AppSandbox",
			impact:    "A camera extension may be able to access the internet",
			category:  "sandbox_escape",
			class:     "sandbox network confinement bypass",
		},
		{
			name:      "sandboxed-app-observes-system-wide-network",
			component: "libxpc",
			impact:    "A sandboxed app may be able to observe system-wide network connections",
			category:  "sandbox_escape",
			class:     "sandbox network confinement bypass",
		},
		{
			name:      "sandboxed-process-launches-any-installed-app",
			component: "MediaRemote",
			impact:    "A sandboxed process may be able to launch any installed app",
			category:  "sandbox_escape",
			class:     "sandbox launch confinement bypass",
		},
		{
			// The prior arm demanded "prevent"+"enforced" together; the shipped sentence says
			// "bypass". Policy noun x violation verb now covers both.
			name:      "content-security-policy-bypass",
			component: "WebKit",
			impact:    "Processing maliciously crafted web content may bypass Content Security Policy",
			category:  "web_policy_bypass",
			class:     "content security policy bypass",
		},
		{
			// The prior arms demanded "originating ip address" or "may not activate".
			name:      "private-relay-leaked-dns-queries",
			component: "WebKit",
			impact:    "A remote attacker may be able to view leaked DNS queries with Private Relay turned on",
			category:  "privacy_bypass",
			class:     "tracking protection bypass",
		},
		{
			// History sniffing: the leaked state is the user's visit history, written without any
			// of the access/read/view verbs the protected-data arm requires.
			name:      "visited-link-history-disclosure",
			component: "WebKit",
			impact:    "Websites may know if the user has visited a given link",
			category:  "privacy_bypass",
			class:     "browsing history disclosure",
		},
		{
			name:      "unexpected-url-redirection",
			component: "Safari",
			impact:    "Processing maliciously crafted web content may lead to unexpected URL redirection",
			category:  "web_policy_bypass",
			class:     "url redirection",
		},
		{
			// Apple shipped the FIX description in the impact column. The old rule was hardcoded to
			// componentName=="system", so the identical Sandbox rows stayed unclassified.
			name:      "fix-description-as-impact-any-component",
			component: "Sandbox",
			impact:    "An input validation issue was addressed",
			category:  "variant_analysis",
			class:     "input validation",
		},
		// The six rows below were sitting at ("other","unknown") in the live matrix when the
		// pipeline raised "variant unclassified taxonomy 17". Each impact is VERBATIM from
		// data/intel/cve.db. They are the ungated phrasings the existing app-inventory /
		// tracking / screen-capture arms did not cover.
		{
			// Bare "enumerate installed apps" without the possessive the sibling arm owns.
			name:      "enumerate-installed-apps",
			component: "LaunchServices",
			impact:    "A malicious app may be able to enumerate installed apps",
			category:  "privacy_bypass",
			class:     "privacy bypass",
		},
		{
			name:      "track-users-across-apps-and-websites",
			component: "Watch App",
			impact:    "An app may be able to track users across apps and websites without permission",
			category:  "privacy_bypass",
			class:     "tracking protection bypass",
		},
		{
			name:      "read-device-name",
			component: "CloudKit",
			impact:    "An app may be able to read device name",
			category:  "privacy_bypass",
			class:     "privacy bypass",
		},
		{
			name:      "capture-a-users-screen",
			component: "Status Bar",
			impact:    "An app may be able to capture a user's screen",
			category:  "privacy_bypass",
			class:     "screen capture authorization bypass",
		},
		{
			name:      "circumvent-app-privacy-report-logging",
			component: "Privacy",
			impact:    "An app may be able to circumvent App Privacy Report logging",
			category:  "privacy_bypass",
			class:     "privacy bypass",
		},
		{
			name:      "notifications-retained-after-deletion",
			component: "Notification Services",
			impact:    "Notifications marked for deletion could be unexpectedly retained on the device",
			category:  "privacy_bypass",
			class:     "privacy bypass",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gotCat, gotClass := classifyAppleCVE(tc.component, tc.impact, "")
			if gotCat != tc.category || gotClass != tc.class {
				t.Fatalf("classifyAppleCVE(%q,%q) = (%q,%q), want (%q,%q)", tc.component, tc.impact, gotCat, gotClass, tc.category, tc.class)
			}
			row := AppleCVEMatrixRow{Component: tc.component, Impact: tc.impact, Category: gotCat, VulnClass: gotClass}
			if appleCVEUnclassified(row) {
				t.Fatalf("row still counts as unclassified after classification: %+v", row)
			}
		})
	}
}

// TestClassifyAppleCVEUnclassifiedVocabularyDoesNotOverreach is the opposite edge: the widened
// vocabulary must not claim neighbouring rows, and must NOT become a tautology that classifies
// everything. The last two cases are must-still-fail: a row with no recognisable class has to stay
// ("other","unknown") so the unclassified-taxonomy alert keeps firing on genuinely new vocabulary.
func TestClassifyAppleCVEUnclassifiedVocabularyDoesNotOverreach(t *testing.T) {
	cases := []struct {
		name      string
		component string
		impact    string
		category  string
		class     string
	}{
		{
			// Capability without the confined-subject noun is NOT a confinement bypass.
			name:      "internet-access-without-confined-subject",
			component: "Notes",
			impact:    "An app may be able to access the internet",
			category:  "other",
			class:     "unknown",
		},
		{
			name:      "launch-any-app-without-confined-subject",
			component: "Notes",
			impact:    "An app may be able to launch any installed app",
			category:  "other",
			class:     "unknown",
		},
		{
			// The generic protected-data arm still owns the access-verb phrasing; the new
			// history-sniffing arm must not steal it.
			name:      "browsing-history-access-stays-protected-data",
			component: "Safari",
			impact:    "An app may be able to access browsing history",
			category:  "privacy_bypass",
			class:     "protected data access",
		},
		{
			// Web-content crash keeps its DoS classification despite the widened web arms.
			name:      "web-content-crash-stays-dos",
			component: "WebKit",
			impact:    "Processing maliciously crafted web content may lead to an unexpected process crash",
			category:  "denial_of_service",
			class:     "availability",
		},
		{
			// The fix-description arm sits immediately before default, so a fix description that a
			// real class arm already owns keeps that classification.
			name:      "memory-corruption-fix-description-keeps-its-class",
			component: "Kernel",
			impact:    "A memory corruption issue was addressed",
			category:  "memory_corruption",
			class:     "memory safety",
		},
		{
			// Must-still-fail: bare fix description, no noun phrase to derive a class from.
			name:      "bare-issue-was-addressed-stays-unclassified",
			component: "Foundation",
			impact:    "An issue was addressed",
			category:  "other",
			class:     "unknown",
		},
		{
			// Must-still-fail: the frame is not in suffix position, so nothing is derivable.
			name:      "issue-addressed-with-improved-x-stays-unclassified",
			component: "Foundation",
			impact:    "An issue was addressed with improved state management",
			category:  "other",
			class:     "unknown",
		},
		{
			// The possessive sibling stays "privacy bypass"; the new bare "enumerate installed
			// apps" arm must not reclassify it to "tracking protection bypass".
			name:      "enumerate-a-users-installed-apps-stays-privacy-bypass",
			component: "LaunchServices",
			impact:    "An app may be able to enumerate a user's installed apps",
			category:  "privacy_bypass",
			class:     "privacy bypass",
		},
		{
			// The determine-what-apps sibling keeps its tracking-protection class.
			name:      "determine-what-apps-installed-stays-tracking",
			component: "Safari",
			impact:    "A malicious website may be able to determine what apps a user has installed",
			category:  "privacy_bypass",
			class:     "tracking protection bypass",
		},
		{
			// "track users" without the across-apps/websites scope must not hit the new tracking
			// arm via it; the private-browsing sibling still owns this one.
			name:      "track-users-private-browsing-unchanged",
			component: "WebKit",
			impact:    "A malicious website may be able to track users in Safari private browsing mode",
			category:  "privacy_bypass",
			class:     "tracking protection bypass",
		},
		{
			// Must-still-fail: a device-name mention with no read/obtain verb has no basis to
			// classify, so it stays unclassified and keeps firing the alert.
			name:      "device-name-without-verb-stays-unclassified",
			component: "CloudKit",
			impact:    "An app displays the device name",
			category:  "other",
			class:     "unknown",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gotCat, gotClass := classifyAppleCVE(tc.component, tc.impact, "")
			if gotCat != tc.category || gotClass != tc.class {
				t.Fatalf("classifyAppleCVE(%q,%q) = (%q,%q), want (%q,%q)", tc.component, tc.impact, gotCat, gotClass, tc.category, tc.class)
			}
		})
	}
}
