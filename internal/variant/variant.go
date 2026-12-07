package variant

import (
	"regexp"
	"sort"
	"strings"
	"time"

	"golang.org/x/net/html"
)

type Release struct {
	Title    string    `json:"title"`
	URL      string    `json:"url"`
	Product  string    `json:"product"`
	Platform string    `json:"platform"`
	Date     time.Time `json:"date,omitempty"`
	CVEs     []CVE     `json:"cves,omitempty"`
}

type CVE struct {
	ID          string   `json:"id"`
	Product     string   `json:"product,omitempty"`
	Component   string   `json:"component,omitempty"`
	Description string   `json:"description,omitempty"`
	URL         string   `json:"url,omitempty"`
	Platforms   []string `json:"platforms,omitempty"`
}

type ComparableTarget struct {
	CVEID         string   `json:"cve_id"`
	Product       string   `json:"product"`
	Component     string   `json:"component"`
	VulnClass     string   `json:"vuln_class"`
	Platforms     []string `json:"platforms"`
	LatestCompare string   `json:"latest_compare"`
	PayoutHint    string   `json:"payout_hint"`
	WorkItem      string   `json:"work_item"`
}

type Plan struct {
	GeneratedAt       string             `json:"generated_at"`
	SourceURL         string             `json:"source_url"`
	ReleaseCount      int                `json:"release_count"`
	CVECount          int                `json:"cve_count"`
	ComparableTargets []ComparableTarget `json:"comparable_targets"`
	IPSWQueue         []IPSWWorkItem     `json:"ipsw_queue,omitempty"`
}

type IPSWWorkItem struct {
	Platform string `json:"platform"`
	Product  string `json:"product"`
	Action   string `json:"action"`
}

var cveRE = regexp.MustCompile(`CVE-\d{4}-\d{4,8}`)

func ExtractReleaseLinks(sourceURL string, body []byte, max int, platforms []string) []Release {
	doc, err := html.Parse(strings.NewReader(string(body)))
	if err != nil {
		return nil
	}
	platformSet := platformSet(platforms)
	var releases []Release
	var walk func(*html.Node)
	walk = func(n *html.Node) {
		if n.Type == html.ElementNode && n.Data == "a" {
			title := strings.Join(strings.Fields(nodeText(n)), " ")
			href := attr(n, "href")
			if isAppleSecurityReleaseTitle(title) && platformAllowed(title, platformSet) {
				releases = append(releases, Release{
					Title:    title,
					URL:      absoluteAppleSupportURL(sourceURL, href),
					Product:  productFromTitle(title),
					Platform: platformFromTitle(title),
				})
			}
		}
		for child := n.FirstChild; child != nil; child = child.NextSibling {
			walk(child)
		}
	}
	walk(doc)
	releases = uniqueReleases(releases)
	if max > 0 && len(releases) > max {
		releases = releases[:max]
	}
	return releases
}

func ExtractCVEs(release Release, body []byte) []CVE {
	text := strings.Join(strings.Fields(htmlText(body)), " ")
	ids := cveRE.FindAllString(text, -1)
	seen := map[string]bool{}
	var cves []CVE
	for _, id := range ids {
		if seen[id] {
			continue
		}
		seen[id] = true
		desc := descriptionNear(text, id)
		cves = append(cves, CVE{
			ID:          id,
			Product:     release.Product,
			Component:   componentFromText(desc),
			Description: desc,
			URL:         release.URL,
			Platforms:   []string{release.Platform},
		})
	}
	return cves
}

func BuildPlan(sourceURL string, releases []Release, maxCVEs int) Plan {
	var cves []CVE
	for _, release := range releases {
		cves = append(cves, release.CVEs...)
	}
	sort.SliceStable(cves, func(i, j int) bool {
		return targetScore(cves[i]) > targetScore(cves[j])
	})
	if maxCVEs > 0 && len(cves) > maxCVEs {
		cves = cves[:maxCVEs]
	}
	targets := make([]ComparableTarget, 0, len(cves))
	for _, cve := range cves {
		targets = append(targets, ComparableTarget{
			CVEID:         cve.ID,
			Product:       cve.Product,
			Component:     empty(cve.Component, "unknown component"),
			VulnClass:     vulnClass(cve.Description),
			Platforms:     cve.Platforms,
			LatestCompare: latestCompare(cve),
			PayoutHint:    payoutHint(cve),
			WorkItem:      workItem(cve),
		})
	}
	return Plan{
		GeneratedAt:       time.Now().UTC().Format(time.RFC3339),
		SourceURL:         sourceURL,
		ReleaseCount:      len(releases),
		CVECount:          len(cves),
		ComparableTargets: targets,
		IPSWQueue:         buildIPSWQueue(releases),
	}
}

func htmlText(body []byte) string {
	doc, err := html.Parse(strings.NewReader(string(body)))
	if err != nil {
		return string(body)
	}
	return nodeText(doc)
}

func nodeText(n *html.Node) string {
	var b strings.Builder
	var walk func(*html.Node)
	walk = func(node *html.Node) {
		if node.Type == html.TextNode {
			b.WriteString(node.Data)
			b.WriteByte(' ')
		}
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			walk(child)
		}
	}
	walk(n)
	return b.String()
}

func attr(n *html.Node, name string) string {
	for _, a := range n.Attr {
		if strings.EqualFold(a.Key, name) {
			return a.Val
		}
	}
	return ""
}

func isAppleSecurityReleaseTitle(title string) bool {
	lower := strings.ToLower(title)
	if strings.Contains(lower, "apple security updates") ||
		strings.Contains(lower, "update the software") ||
		strings.Contains(lower, "get help") ||
		strings.Contains(lower, "submit your research") {
		return false
	}
	if strings.Contains(lower, "about the security content") {
		return true
	}
	return productTitleRE.MatchString(title)
}

var productTitleRE = regexp.MustCompile(`(?i)\b(iOS|iPadOS|macOS|watchOS|tvOS|visionOS|Safari)\s+\d`)

func platformSet(platforms []string) map[string]bool {
	set := map[string]bool{}
	for _, platform := range platforms {
		set[strings.ToLower(strings.TrimSpace(platform))] = true
	}
	return set
}

func platformAllowed(title string, set map[string]bool) bool {
	if len(set) == 0 {
		return true
	}
	lower := strings.ToLower(title)
	if strings.Contains(lower, "safari") && set["macos"] {
		return true
	}
	for platform := range set {
		if strings.Contains(lower, platform) {
			return true
		}
	}
	return false
}

func absoluteAppleSupportURL(sourceURL, href string) string {
	href = strings.TrimSpace(href)
	switch {
	case strings.HasPrefix(href, "https://"):
		return href
	case strings.HasPrefix(href, "/"):
		return "https://support.apple.com" + href
	case href != "":
		return strings.TrimRight(sourceURL, "/") + "/" + href
	default:
		return sourceURL
	}
}

func uniqueReleases(in []Release) []Release {
	seen := map[string]bool{}
	var out []Release
	for _, release := range in {
		key := release.URL + "\n" + release.Title
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, release)
	}
	return out
}

func productFromTitle(title string) string {
	title = strings.TrimPrefix(title, "About the security content of ")
	if idx := strings.Index(strings.ToLower(title), " and "); idx > 0 {
		return strings.TrimSpace(title[:idx])
	}
	return strings.TrimSpace(title)
}

func platformFromTitle(title string) string {
	lower := strings.ToLower(title)
	for _, platform := range []string{"visionOS", "iPadOS", "watchOS", "macOS", "tvOS", "iOS"} {
		if strings.Contains(lower, strings.ToLower(platform)) {
			return platform
		}
	}
	if strings.Contains(lower, "safari") {
		return "macOS"
	}
	return "Apple OS"
}

func descriptionNear(text, id string) string {
	idx := strings.Index(text, id)
	if idx < 0 {
		return id
	}
	start := idx - 220
	if start < 0 {
		start = 0
	}
	end := idx + 360
	if end > len(text) {
		end = len(text)
	}
	return strings.TrimSpace(text[start:end])
}

func componentFromText(text string) string {
	for _, component := range []string{
		"WebKit", "ImageIO", "CoreMedia", "CoreAudio", "Kernel", "IOKit", "Sandbox", "TCC",
		"libxml2", "libarchive", "Foundation", "Security", "Bluetooth", "Wi-Fi", "AirDrop",
		"AppleMobileFileIntegrity", "PackageKit", "dyld", "Spotlight", "Model I/O",
	} {
		if strings.Contains(strings.ToLower(text), strings.ToLower(component)) {
			return component
		}
	}
	return ""
}

func vulnClass(text string) string {
	lower := strings.ToLower(text)
	switch {
	case strings.Contains(lower, "use after free"):
		return "use_after_free"
	case strings.Contains(lower, "out-of-bounds") || strings.Contains(lower, "oob"):
		return "out_of_bounds"
	case strings.Contains(lower, "integer overflow"):
		return "integer_overflow"
	case strings.Contains(lower, "race") || strings.Contains(lower, "toctou"):
		return "race_condition"
	case strings.Contains(lower, "permission") || strings.Contains(lower, "privacy") || strings.Contains(lower, "tcc"):
		return "permission_bypass"
	case strings.Contains(lower, "memory corruption"):
		return "memory_corruption"
	default:
		return "unknown"
	}
}

func targetScore(cve CVE) int {
	score := 0
	lower := strings.ToLower(cve.Description + " " + cve.Component + " " + strings.Join(cve.Platforms, " "))
	for _, term := range []string{"kernel", "iokit", "webkit", "imageio", "coremedia", "sandbox", "tcc", "bluetooth", "wi-fi", "airdrop"} {
		if strings.Contains(lower, term) {
			score += 10
		}
	}
	for _, term := range []string{"memory corruption", "use after free", "out-of-bounds", "race", "permission"} {
		if strings.Contains(lower, term) {
			score += 7
		}
	}
	return score
}

func latestCompare(cve CVE) string {
	return "diff patched component against latest installed OS and sibling platform builds"
}

func payoutHint(cve CVE) string {
	lower := strings.ToLower(cve.Description + " " + cve.Component)
	switch {
	case strings.Contains(lower, "kernel") || strings.Contains(lower, "iokit"):
		return "$100K-$250K"
	case strings.Contains(lower, "webkit") || strings.Contains(lower, "sandbox"):
		return "$50K-$250K"
	case strings.Contains(lower, "tcc") || strings.Contains(lower, "privacy"):
		return "$25K-$100K"
	default:
		return "$5K-$50K"
	}
}

func workItem(cve CVE) string {
	return "extract patched binary from previous update/IPSW, compare with latest binary, search same bug class in sibling call paths"
}

func buildIPSWQueue(releases []Release) []IPSWWorkItem {
	seen := map[string]bool{}
	var out []IPSWWorkItem
	for _, release := range releases {
		platform := release.Platform
		if platform != "iOS" && platform != "iPadOS" && platform != "visionOS" && platform != "tvOS" && platform != "watchOS" {
			continue
		}
		key := platform + "\n" + release.Product
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, IPSWWorkItem{
			Platform: platform,
			Product:  release.Product,
			Action:   "resolve IPSW URL, cache manifest only, download when resource policy allows",
		})
	}
	return out
}

func empty(value, fallback string) string {
	if strings.TrimSpace(value) == "" {
		return fallback
	}
	return value
}
