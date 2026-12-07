package sources

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/hazcod/appleworm/internal/intelligence"
)

// NVDConnector implements CVE fetching from NVD (National Vulnerability Database) API 2.0
// Spec: https://nvd.nist.gov/developers/vulnerabilities
type NVDConnector struct {
	baseURL    string
	apiKey     string
	httpClient *http.Client
	pageSize   int
	maxRetries int
	retryDelay time.Duration
	// NVD rate limits: 5 requests per rolling 30 s without an API key, 50 with one; NVD asks clients to
	// sleep about 6 s between requests. pageDelay paces every request; rateLimitBackoff is the minimum
	// wait after a 429/403 so a retry lands outside the window.
	pageDelay        time.Duration
	rateLimitBackoff time.Duration
	lastRequest      time.Time
	sleep            func(time.Duration)
	now              func() time.Time
}

// ErrNVDRateLimited is wrapped by FetchCVEs/FetchCVEsRange errors when NVD kept rate-limiting after the
// retries. Pages fetched before the limit are still returned alongside the error.
var ErrNVDRateLimited = errors.New("rate limited by NVD API")

// nvdMaxPageSize is the NVD 2.0 maximum resultsPerPage for the CVE API.
const nvdMaxPageSize = 2000

// NewNVDConnector creates a new NVD API connector
func NewNVDConnector(baseURL, apiKey string) *NVDConnector {
	nc := &NVDConnector{
		baseURL:          baseURL,
		apiKey:           apiKey,
		httpClient:       &http.Client{Timeout: 60 * time.Second},
		pageSize:         nvdMaxPageSize,
		maxRetries:       3,
		retryDelay:       time.Second,
		pageDelay:        6 * time.Second,
		rateLimitBackoff: 35 * time.Second,
		sleep:            time.Sleep,
		now:              time.Now,
	}
	if apiKey != "" {
		nc.pageDelay = 600 * time.Millisecond
		nc.rateLimitBackoff = 6 * time.Second
	}
	return nc
}

// pace waits until pageDelay has passed since the previous request, across pages and windows.
func (nc *NVDConnector) pace() {
	if nc.sleep == nil {
		nc.sleep = time.Sleep
	}
	if nc.now == nil {
		nc.now = time.Now
	}
	if !nc.lastRequest.IsZero() && nc.pageDelay > 0 {
		if wait := nc.pageDelay - nc.now().Sub(nc.lastRequest); wait > 0 {
			nc.sleep(wait)
		}
	}
	nc.lastRequest = nc.now()
}

// nvdResponse represents the NVD API 2.0 response structure
type nvdResponse struct {
	ResultsPerPage  int                `json:"resultsPerPage"`
	StartIndex      int                `json:"startIndex"`
	TotalResults    int                `json:"totalResults"`
	Vulnerabilities []nvdVulnerability `json:"vulnerabilities"`
}

type nvdVulnerability struct {
	CVE nvdCVE `json:"cve"`
}

type nvdCVE struct {
	ID               string             `json:"id"`
	SourceIdentifier string             `json:"sourceIdentifier"`
	Configurations   []nvdConfiguration `json:"configurations"`
	Published        string             `json:"published"`
	LastModified     string             `json:"lastModified"`
	Descriptions     []nvdDescription   `json:"descriptions"`
	Metrics          nvdMetrics         `json:"metrics"`
	Weaknesses       []nvdWeakness      `json:"weaknesses"`
	References       []nvdReference     `json:"references"`
}

type nvdDescription struct {
	Lang  string `json:"lang"`
	Value string `json:"value"`
}

type nvdMetrics struct {
	CVSSMetricV31 []nvdCVSSMetric `json:"cvssMetricV31"`
	CVSSMetricV30 []nvdCVSSMetric `json:"cvssMetricV30"`
	CVSSMetricV2  []nvdCVSSMetric `json:"cvssMetricV2"`
}

type nvdCVSSMetric struct {
	CVSSData nvdCVSSData `json:"cvssData"`
}

type nvdCVSSData struct {
	BaseScore float64 `json:"baseScore"`
}

type nvdWeakness struct {
	Description []nvdDescription `json:"description"`
}

type nvdConfiguration struct {
	Nodes []nvdNode `json:"nodes"`
}

type nvdNode struct {
	CPEMatch []nvdCPEMatch `json:"cpeMatch"`
}

type nvdCPEMatch struct {
	Vulnerable bool   `json:"vulnerable"`
	Criteria   string `json:"criteria"`
}

// appleCNASourceIdentifier is the CNA identifier NVD records for Apple-assigned CVEs.
const appleCNASourceIdentifier = "product-security@apple.com"

// applePlatforms derives vendor-qualified platforms ("apple:<product>") from structured NVD fields: CPE
// criteria with vendor "apple", else "apple:cna" for an Apple-assigned CVE that NVD has not analyzed yet.
func applePlatforms(nvdCVE *nvdCVE) []string {
	var out []string
	seen := map[string]bool{}
	for _, cfg := range nvdCVE.Configurations {
		for _, node := range cfg.Nodes {
			for _, m := range node.CPEMatch {
				parts := strings.Split(m.Criteria, ":")
				// cpe:2.3:<part>:<vendor>:<product>:...
				if len(parts) < 5 || parts[3] != "apple" || parts[4] == "" || parts[4] == "*" {
					continue
				}
				p := "apple:" + parts[4]
				if !seen[p] {
					seen[p] = true
					out = append(out, p)
				}
			}
		}
	}
	if len(out) == 0 && strings.EqualFold(strings.TrimSpace(nvdCVE.SourceIdentifier), appleCNASourceIdentifier) {
		out = append(out, "apple:cna")
	}
	return out
}

type nvdReference struct {
	URL string `json:"url"`
}

// FetchCVEs fetches CVEs from NVD API since the given time
// Implements pagination and rate limiting
func (nc *NVDConnector) FetchCVEs(ctx context.Context, since time.Time) ([]*intelligence.CVE, error) {
	if nc.now == nil {
		nc.now = time.Now
	}
	start := since.UTC()
	end := nc.now().UTC()
	if end.Sub(start) > 120*24*time.Hour {
		end = start.Add(120 * 24 * time.Hour)
	}
	return nc.FetchCVEsRange(ctx, start, end)
}

// FetchCVEsRange fetches CVEs last modified in [start, end] (NVD caps a window at 120 days). On a
// mid-pagination failure it returns the CVEs already fetched together with the error.
func (nc *NVDConnector) FetchCVEsRange(ctx context.Context, start, end time.Time) ([]*intelligence.CVE, error) {
	var allCVEs []*intelligence.CVE
	startIndex := 0
	start, end = start.UTC(), end.UTC()

	for {
		// Build request URL with parameters. NVD 2.0 requires lastModStartDate and
		// lastModEndDate as a PAIR (start-date alone returns 404), with the window no
		// wider than 120 days. Use UTC without a timezone suffix (the form NVD accepts).
		const nvdTimeFmt = "2006-01-02T15:04:05.000"
		params := url.Values{}
		params.Set("lastModStartDate", start.Format(nvdTimeFmt))
		params.Set("lastModEndDate", end.Format(nvdTimeFmt))
		params.Set("resultsPerPage", fmt.Sprintf("%d", nc.pageSize))
		params.Set("startIndex", fmt.Sprintf("%d", startIndex))

		requestURL := nc.baseURL
		if !strings.HasSuffix(requestURL, "/") {
			requestURL += "/"
		}
		requestURL += "cves/2.0?" + params.Encode()

		// Fetch page with retries
		resp, err := nc.fetchWithRetry(ctx, requestURL)
		if err != nil {
			return allCVEs, fmt.Errorf("failed to fetch CVEs at startIndex=%d: %w", startIndex, err)
		}

		if resp.StatusCode != http.StatusOK {
			body, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			return allCVEs, fmt.Errorf("NVD API error: status %d, body: %s", resp.StatusCode, string(body))
		}

		// Parse response
		var nvdResp nvdResponse
		if err := json.NewDecoder(resp.Body).Decode(&nvdResp); err != nil {
			resp.Body.Close()
			return allCVEs, fmt.Errorf("failed to parse NVD response: %w", err)
		}
		resp.Body.Close()

		// Convert NVD CVEs to intelligence CVEs
		for _, vuln := range nvdResp.Vulnerabilities {
			cve := nc.convertNVDCVE(&vuln.CVE)
			allCVEs = append(allCVEs, &cve)
		}

		// Check if we need to fetch more pages (a zero-size page would never advance)
		if nvdResp.ResultsPerPage <= 0 || startIndex+nvdResp.ResultsPerPage >= nvdResp.TotalResults {
			break
		}

		startIndex += nvdResp.ResultsPerPage
	}

	return allCVEs, nil
}

// fetchWithRetry performs HTTP request with exponential backoff retry logic
func (nc *NVDConnector) fetchWithRetry(ctx context.Context, requestURL string) (*http.Response, error) {
	var lastErr error
	delay := nc.retryDelay

	if nc.sleep == nil {
		nc.sleep = time.Sleep
	}
	for attempt := 0; attempt < nc.maxRetries; attempt++ {
		nc.pace()
		req, err := http.NewRequestWithContext(ctx, "GET", requestURL, nil)
		if err != nil {
			return nil, err
		}

		// Add API key header if provided
		if nc.apiKey != "" {
			req.Header.Set("api-key", nc.apiKey)
		}
		req.Header.Set("User-Agent", "APPLEWORM-Autonomous/1.0")

		resp, err := nc.httpClient.Do(req)
		if err != nil {
			lastErr = err
			nc.sleep(delay)
			delay *= 2
			continue
		}

		// NVD signals its rate limit with 429, and with 403 for unauthenticated clients.
		rateLimited := resp.StatusCode == http.StatusTooManyRequests || (resp.StatusCode == http.StatusForbidden && nc.apiKey == "")
		// Success or non-retryable error
		if resp.StatusCode < 500 && !rateLimited {
			return resp, nil
		}

		resp.Body.Close()

		wait := delay
		if rateLimited {
			lastErr = fmt.Errorf("%w (status %d)", ErrNVDRateLimited, resp.StatusCode)
			if wait < nc.rateLimitBackoff {
				wait = nc.rateLimitBackoff
			}
		} else {
			lastErr = fmt.Errorf("server error: %d", resp.StatusCode)
		}

		if attempt+1 < nc.maxRetries {
			nc.sleep(wait)
		}
		delay *= 2
	}

	return nil, lastErr
}

// convertNVDCVE converts an NVD CVE to an intelligence CVE
func (nc *NVDConnector) convertNVDCVE(nvdCVE *nvdCVE) intelligence.CVE {
	cve := intelligence.CVE{
		ID:        nvdCVE.ID,
		Published: parseTime(nvdCVE.Published),
		Modified:  parseTime(nvdCVE.LastModified),
		CreatedAt: time.Now(),
		UpdatedAt: time.Now(),
		SourceAPI: "nvd",
	}

	// Extract description
	for _, desc := range nvdCVE.Descriptions {
		if desc.Lang == "en" {
			cve.Description = desc.Value
			break
		}
	}
	if cve.Description == "" && len(nvdCVE.Descriptions) > 0 {
		cve.Description = nvdCVE.Descriptions[0].Value
	}

	cve.AffectedPlatforms = applePlatforms(nvdCVE)

	// Extract CVSS score
	cve.CVSSScore = nc.extractCVSSScore(&nvdCVE.Metrics)
	cve.Severity = nc.mapCVSSToSeverity(cve.CVSSScore)

	// Extract CWE
	cve.CWE = nc.extractCWE(nvdCVE.Weaknesses)

	// Extract references
	for _, ref := range nvdCVE.References {
		cve.References = append(cve.References, ref.URL)
	}

	// Classify vulnerability and estimate payout
	cve.Category, cve.VulnClass = nc.classifyVulnerability(&cve)
	cve.EstimatedPayout = nc.estimateApplePayout(&cve)
	cve.AffectedComponents = nc.extractAffectedComponents(&cve)

	return cve
}

// extractCVSSScore extracts the CVSS score from metrics, preferring v3.1
func (nc *NVDConnector) extractCVSSScore(metrics *nvdMetrics) float64 {
	// Prefer CVSS v3.1
	if len(metrics.CVSSMetricV31) > 0 && metrics.CVSSMetricV31[0].CVSSData.BaseScore > 0 {
		return metrics.CVSSMetricV31[0].CVSSData.BaseScore
	}

	// Fall back to v3.0
	if len(metrics.CVSSMetricV30) > 0 && metrics.CVSSMetricV30[0].CVSSData.BaseScore > 0 {
		return metrics.CVSSMetricV30[0].CVSSData.BaseScore
	}

	// Fall back to v2
	if len(metrics.CVSSMetricV2) > 0 && metrics.CVSSMetricV2[0].CVSSData.BaseScore > 0 {
		return metrics.CVSSMetricV2[0].CVSSData.BaseScore
	}

	return 0.0
}

// mapCVSSToSeverity maps CVSS score to severity level
func (nc *NVDConnector) mapCVSSToSeverity(score float64) string {
	if score == 0.0 {
		return "unknown"
	}
	if score >= 9.0 {
		return "critical"
	}
	if score >= 7.0 {
		return "high"
	}
	if score >= 4.0 {
		return "medium"
	}
	return "low"
}

// extractCWE extracts CWE identifiers from weaknesses
func (nc *NVDConnector) extractCWE(weaknesses []nvdWeakness) []string {
	var cweList []string
	seen := make(map[string]bool)

	for _, weakness := range weaknesses {
		for _, desc := range weakness.Description {
			// CWE values are in format "CWE-123" or similar
			if strings.HasPrefix(desc.Value, "CWE-") && !seen[desc.Value] {
				cweList = append(cweList, desc.Value)
				seen[desc.Value] = true
			}
		}
	}

	return cweList
}

// classifyVulnerability determines vulnerability category and class
func (nc *NVDConnector) classifyVulnerability(cve *intelligence.CVE) (string, string) {
	desc := strings.ToLower(cve.Description)
	cwes := strings.Join(cve.CWE, ",")

	// Map CWE to vulnerability class
	vulnClass := nc.cweToVulnClass(cwes)

	// Determine category based on description and CWE
	category := nc.descriptionToCategory(desc, vulnClass)

	return category, vulnClass
}

// cweToVulnClass maps CWE codes to vulnerability classes
func (nc *NVDConnector) cweToVulnClass(cwes string) string {
	// Check common high-impact CWEs
	cweMap := map[string]string{
		"CWE-787": "Buffer Overflow",          // Out-of-bounds Write
		"CWE-119": "Buffer Overflow",          // Improper Restriction
		"CWE-125": "Buffer Overflow",          // Out-of-bounds Read
		"CWE-416": "Use-After-Free",           // Use After Free
		"CWE-476": "Null Pointer Dereference", // NULL Pointer Dereference
		"CWE-20":  "Input Validation",         // Improper Input Validation
		"CWE-269": "Improper Access Control",  // Improper Access Control
		"CWE-77":  "Command Injection",        // Improper Neutralization of Special
		"CWE-79":  "Cross-site Scripting",     // Improper Neutralization of Input
		"CWE-89":  "SQL Injection",            // SQL Injection
		"CWE-434": "Unrestricted Upload",      // Unrestricted Upload
		"CWE-522": "Weak Credentials",         // Insufficiently Protected Credentials
		"CWE-200": "Information Exposure",     // Exposure of Sensitive Information
	}

	for cwe, class := range cweMap {
		if strings.Contains(cwes, cwe) {
			return class
		}
	}

	// Default classification if no CWE matches
	if strings.Contains(cwes, "CWE-") {
		// Extract first CWE from the list
		parts := strings.Split(cwes, ",")
		if len(parts) > 0 {
			return strings.TrimSpace(parts[0])
		}
	}

	return "Unknown Vulnerability Class"
}

// descriptionToCategory maps description keywords to attack categories
func (nc *NVDConnector) descriptionToCategory(desc, vulnClass string) string {
	// Priority-ordered category detection
	categoryPatterns := []struct {
		keywords []string
		category string
	}{
		{[]string{"execution", "rce", "remote code"}, "remote_code_execution"},
		{[]string{"privilege", "escalation", "root", "uid=0", "kernel"}, "privilege_escalation"},
		{[]string{"sandbox", "escape", "breakout", "container"}, "sandbox_escape"},
		{[]string{"tcc", "privacy", "permission", "camera", "microphone", "location"}, "privacy_bypass"},
		{[]string{"buffer", "overflow", "heap", "stack", "memory", "corruption"}, "memory_corruption"},
		{[]string{"xpc", "ipc", "mach", "ipc_port", "mig"}, "ipc_bypass"},
		{[]string{"race", "toctou", "time-of-check-time-of-use"}, "race_condition"},
		{[]string{"authentication", "auth", "bypass"}, "authentication_bypass"},
		{[]string{"dos", "denial", "availability"}, "denial_of_service"},
		{[]string{"information", "leak", "disclosure", "exposure"}, "information_disclosure"},
	}

	for _, pattern := range categoryPatterns {
		for _, keyword := range pattern.keywords {
			if strings.Contains(desc, keyword) {
				return pattern.category
			}
		}
	}

	return "other"
}

// extractAffectedComponents extracts affected Apple components from description
func (nc *NVDConnector) extractAffectedComponents(cve *intelligence.CVE) []string {
	desc := strings.ToLower(cve.Description)
	components := []string{}
	seen := make(map[string]bool)

	// Map keywords to components
	componentMap := map[string]string{
		"kernel":        "Kernel",
		"iokit":         "IOKit",
		"tcc":           "TCC",
		"sandbox":       "Sandbox",
		"xpc":           "XPC",
		"frameworks":    "Frameworks",
		"secureenclave": "Secure Enclave",
		"audio":         "Audio",
		"media":         "Media",
		"graphics":      "Graphics",
		"networking":    "Networking",
		"crypto":        "Cryptography",
		"webkit":        "WebKit",
		"finder":        "Finder",
		"mail":          "Mail",
		"safari":        "Safari",
	}

	for keyword, component := range componentMap {
		if strings.Contains(desc, keyword) && !seen[component] {
			components = append(components, component)
			seen[component] = true
		}
	}

	// If no specific components found, use generic categories
	if len(components) == 0 {
		components = append(components, "System")
	}

	return components
}

// estimateApplePayout estimates Apple bounty payout based on CVE characteristics
func (nc *NVDConnector) estimateApplePayout(cve *intelligence.CVE) float64 {
	payout := 0.0

	// Base payout on severity and category
	basePayout := nc.basePayoutFromSeverity(cve.Severity)
	categoryBonus := nc.categoryPayoutBonus(cve.Category)

	payout = basePayout * (1.0 + categoryBonus)

	// Boost for specific CWEs indicating high-impact vulnerabilities
	for _, cwe := range cve.CWE {
		if strings.Contains(cwe, "787") || strings.Contains(cwe, "119") {
			// Buffer overflow
			payout *= 1.2
		} else if strings.Contains(cwe, "416") {
			// Use-after-free
			payout *= 1.3
		}
	}

	// Apply bounty tier minimums
	if cve.Category == "remote_code_execution" {
		if payout < 250000 {
			payout = 250000
		}
	} else if cve.Category == "privilege_escalation" || cve.Category == "sandbox_escape" {
		if payout < 100000 {
			payout = 100000
		}
	} else if cve.Category == "privacy_bypass" {
		if payout < 50000 {
			payout = 50000
		}
	}

	return payout
}

// basePayoutFromSeverity returns base payout based on CVSS severity
func (nc *NVDConnector) basePayoutFromSeverity(severity string) float64 {
	payouts := map[string]float64{
		"critical": 250000,
		"high":     100000,
		"medium":   50000,
		"low":      25000,
		"unknown":  25000,
	}

	if payout, exists := payouts[severity]; exists {
		return payout
	}
	return 25000
}

// categoryPayoutBonus returns multiplier bonus for vulnerability category
func (nc *NVDConnector) categoryPayoutBonus(category string) float64 {
	bonuses := map[string]float64{
		"remote_code_execution":  1.0,
		"privilege_escalation":   0.5,
		"sandbox_escape":         0.5,
		"privacy_bypass":         0.2,
		"memory_corruption":      0.3,
		"ipc_bypass":             0.3,
		"race_condition":         0.2,
		"authentication_bypass":  0.4,
		"denial_of_service":      0.0,
		"information_disclosure": 0.1,
	}

	if bonus, exists := bonuses[category]; exists {
		return bonus
	}
	return 0.0
}

// parseTime parses ISO 8601 timestamp from NVD API
func parseTime(timeStr string) time.Time {
	formats := []string{
		"2006-01-02T15:04:05.000Z07:00",
		"2006-01-02T15:04:05Z07:00",
		"2006-01-02T15:04:05.000Z",
		"2006-01-02T15:04:05Z",
		time.RFC3339,
		"2006-01-02",
	}

	for _, format := range formats {
		t, err := time.Parse(format, timeStr)
		if err == nil {
			return t
		}
	}

	// Default to current time if parsing fails
	return time.Now()
}
