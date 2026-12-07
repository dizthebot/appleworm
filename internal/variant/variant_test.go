package variant

import (
	"strings"
	"testing"
)

func TestExtractReleaseLinks(t *testing.T) {
	html := `<html><body>
<a href="/en-us/123456">About the security content of iOS 18.5 and iPadOS 18.5</a>
<a href="/en-us/127110">iOS 26.5 and iPadOS 26.5</a>
<a href="/en-us/127121">Safari 26.5</a>
<a href="/en-us/999999">Use your iPhone</a>
<a href="https://support.apple.com/en-us/777777">About the security content of macOS Sequoia 15.5</a>
<a href="/en-us/121012">Apple security updates (2022 to 2023)</a>
</body></html>`
	releases := ExtractReleaseLinks("https://support.apple.com/en-us/100100", []byte(html), 10, []string{"iOS", "macOS"})
	if len(releases) != 4 {
		t.Fatalf("expected 4 releases, got %d: %+v", len(releases), releases)
	}
	if releases[0].Platform != "iPadOS" && releases[0].Platform != "iOS" {
		t.Fatalf("unexpected platform: %+v", releases[0])
	}
	if !strings.HasPrefix(releases[0].URL, "https://support.apple.com/") {
		t.Fatalf("URL not absolutized: %s", releases[0].URL)
	}
}

func TestExtractCVEsAndBuildPlan(t *testing.T) {
	release := Release{
		Title:    "About the security content of iOS 18.5 and iPadOS 18.5",
		URL:      "https://support.apple.com/en-us/123456",
		Product:  "iOS 18.5",
		Platform: "iOS",
	}
	body := []byte(`<html><body>
<h2>Kernel</h2>
<p>Impact: An app may be able to execute arbitrary code with kernel privileges. Description: A use after free was addressed. CVE-2026-12345</p>
<h2>WebKit</h2><p>Impact: Processing web content may lead to memory corruption. CVE-2026-12346</p>
</body></html>`)
	cves := ExtractCVEs(release, body)
	if len(cves) != 2 {
		t.Fatalf("expected 2 CVEs, got %d: %+v", len(cves), cves)
	}
	release.CVEs = cves
	plan := BuildPlan("https://support.apple.com/en-us/100100", []Release{release}, 10)
	if plan.CVECount != 2 || len(plan.ComparableTargets) != 2 {
		t.Fatalf("bad plan: %+v", plan)
	}
	if plan.ComparableTargets[0].PayoutHint == "" || plan.ComparableTargets[0].WorkItem == "" {
		t.Fatalf("target missing hunting metadata: %+v", plan.ComparableTargets[0])
	}
}
